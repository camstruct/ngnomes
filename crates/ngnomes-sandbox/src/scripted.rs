//! Test doubles: a sandbox that answers from rules and records calls.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_core::config::SandboxBackend;
use ngnomes_core::error::Result;

use crate::output::CommandOutput;
use crate::{ExecOptions, ResourceLimits, Sandbox, SandboxProvider, SandboxSpec, EVIDENCE_PREFIX};

/// (exit status, stderr) answers in order; `None` is a command that left
/// no exit status.
type Answers = std::collections::VecDeque<(Option<i32>, String)>;

/// What makes a command's standard output from the command and the
/// commands run before it.
type MakeStdout = dyn Fn(&str, &[String]) -> String + Send + Sync;

/// Standard output a test makes from the command and the commands run
/// before it (`ScriptedSandbox::on_stdout_fn`).
#[derive(Clone)]
pub struct StdoutFn(Arc<MakeStdout>);

impl std::fmt::Debug for StdoutFn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StdoutFn")
    }
}

#[derive(Debug, Default)]
pub struct ScriptedSandbox {
    /// (command substring, exit code, stderr). First match wins; no match = success.
    rules: Mutex<Vec<(String, i32, String)>>,
    /// (command substring, stdout) served for matching commands.
    stdout_rules: Mutex<Vec<(String, String)>>,
    /// (command substring, stdout made from the command and those before
    /// it), checked before `stdout_rules`.
    stdout_fns: Mutex<Vec<(String, StdoutFn)>>,
    /// (command substring, queue of (exit code or none, stderr)) consumed
    /// in order; checked before `rules`, so a command can fail once then
    /// succeed.
    seq_rules: Mutex<Vec<(String, Answers)>>,
    /// (path, contents) served by `read_file`.
    files: Mutex<Vec<(String, Vec<u8>)>>,
    /// Command substrings whose commands run out of time, as a real
    /// sandbox reports it: no exit code, `timed_out`.
    timeouts: Mutex<Vec<String>>,
    /// (command substring, milliseconds) a matching command takes; one
    /// millisecond otherwise.
    durations: Mutex<Vec<(String, u64)>>,
    calls: Mutex<Vec<String>>,
    /// The options each command ran with, parallel to `calls`.
    options: Mutex<Vec<ExecOptions>>,
    /// The paths `read_file` was asked for.
    reads: Mutex<Vec<String>>,
    /// (command substring, text): what a sanitizer's runtime writes to its
    /// log for a matching command run with one (`on_runtime_log`).
    runtime_rules: Mutex<Vec<(String, String)>>,
    /// (directory, text): what the runtimes of the last command run with a
    /// log in that directory wrote there.
    runtime_logs: Mutex<Vec<(String, String)>>,
    snapshots: Mutex<Vec<String>>,
    /// The limits `limit` was given, each with the number of commands run
    /// before it.
    limited: Mutex<Vec<(usize, ResourceLimits)>>,
    /// What the next calls of `limit` answer, in order (`Ok(true)` holds
    /// the limits, `Ok(false)` is a backend that holds none, `Err` fails);
    /// once they are taken, `limit` holds the limits.
    limit_answers: Mutex<std::collections::VecDeque<std::result::Result<bool, String>>>,
    /// How many commands had run before each call of `end_processes`.
    ended: Mutex<Vec<usize>>,
    /// What the next calls of `end_processes` answer, in order; once they
    /// are taken, nothing is left.
    end_answers: Mutex<std::collections::VecDeque<std::result::Result<bool, String>>>,
    destroyed: Mutex<bool>,
    pub allow_system_changes: bool,
    pub fresh: bool,
}

impl ScriptedSandbox {
    pub fn new() -> Self {
        Self { allow_system_changes: true, ..Default::default() }
    }
    pub fn on(&self, pattern: impl Into<String>, code: i32, stderr: impl Into<String>) -> &Self {
        self.rules.lock().unwrap().push((pattern.into(), code, stderr.into()));
        self
    }
    /// Commands containing `pattern` get these (exit code, stderr) answers
    /// in order, one per call; afterwards the ordinary rules apply.
    pub fn on_sequence(&self, pattern: impl Into<String>, answers: Vec<(i32, &str)>) -> &Self {
        self.on_exits(pattern, answers.into_iter().map(|(c, e)| (Some(c), e)).collect())
    }
    /// `on_sequence` with the exit status of each answer optional: `None`
    /// is a command that ended without one, as the Docker backend reports
    /// a client a signal ended, and did not run out of its time.
    pub fn on_exits(&self, pattern: impl Into<String>, answers: Vec<(Option<i32>, &str)>) -> &Self {
        self.seq_rules.lock().unwrap().push((pattern.into(), answers.into_iter().map(|(c, e)| (c, e.to_string())).collect()));
        self
    }
    /// Commands containing `pattern` run out of their time.
    pub fn on_timeout(&self, pattern: impl Into<String>) -> &Self {
        self.timeouts.lock().unwrap().push(pattern.into());
        self
    }
    /// Commands containing `pattern` take `ms` milliseconds.
    pub fn on_duration(&self, pattern: impl Into<String>, ms: u64) -> &Self {
        self.durations.lock().unwrap().push((pattern.into(), ms));
        self
    }
    /// Commands containing `pattern` print `stdout`.
    pub fn on_stdout(&self, pattern: impl Into<String>, stdout: impl Into<String>) -> &Self {
        self.stdout_rules.lock().unwrap().push((pattern.into(), stdout.into()));
        self
    }
    /// Commands containing `pattern` print what `f` makes of the command and
    /// of the commands run before it: an answer that depends on what the
    /// harness wrote earlier (a token it drew), checked before `on_stdout`.
    pub fn on_stdout_fn(&self, pattern: impl Into<String>, f: impl Fn(&str, &[String]) -> String + Send + Sync + 'static) -> &Self {
        self.stdout_fns.lock().unwrap().push((pattern.into(), StdoutFn(Arc::new(f))));
        self
    }
    /// Commands containing `pattern`, run with a sanitizer's runtime told
    /// to write its reports to a log (`log_path` in its options), have
    /// their runtimes write `text` there. Without such a rule a runtime
    /// writes what the command's scripted standard error holds, which in
    /// this double stands for what the runtimes print; a test of what a
    /// program prints itself says what its runtimes wrote. A later command
    /// that `cat`s the directory prints the log, and only its first N
    /// bytes where it pipes it to a `head -c N`.
    pub fn on_runtime_log(&self, pattern: impl Into<String>, text: impl Into<String>) -> &Self {
        self.runtime_rules.lock().unwrap().push((pattern.into(), text.into()));
        self
    }
    /// Commands recorded, excluding nGnomes' own evidence-collection commands.
    pub fn build_commands(&self) -> Vec<String> {
        self.commands().into_iter().filter(|c| !c.starts_with(EVIDENCE_PREFIX)).collect()
    }
    pub fn with_file(&self, path: impl Into<String>, contents: impl Into<Vec<u8>>) -> &Self {
        self.files.lock().unwrap().push((path.into(), contents.into()));
        self
    }
    pub fn commands(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
    /// Each command with the options it ran with (environment, timeout,
    /// working directory), in order.
    pub fn executed(&self) -> Vec<(String, ExecOptions)> {
        self.calls.lock().unwrap().iter().cloned().zip(self.options.lock().unwrap().iter().cloned()).collect()
    }
    /// The paths read out of the sandbox, in order.
    pub fn reads(&self) -> Vec<String> {
        self.reads.lock().unwrap().clone()
    }
    pub fn snapshots(&self) -> Vec<String> {
        self.snapshots.lock().unwrap().clone()
    }
    /// The limits the sandbox was held to after its creation, in order,
    /// each with how many commands had run before (`commands()[..n]`).
    pub fn limited(&self) -> Vec<(usize, ResourceLimits)> {
        self.limited.lock().unwrap().clone()
    }
    /// What the next calls of `limit` answer, in order: `Ok(false)` as a
    /// backend that holds no limits, `Err(why)` as one that failed to give
    /// them, `Ok(true)` as one that held them.
    pub fn limit_answers(&self, answers: impl IntoIterator<Item = std::result::Result<bool, String>>) -> &Self {
        self.limit_answers.lock().unwrap().extend(answers);
        self
    }
    /// When the sandbox's leftover processes were ended, as how many
    /// commands had run before each time (`commands()[..n]`).
    pub fn ended(&self) -> Vec<usize> {
        self.ended.lock().unwrap().clone()
    }
    /// What the next calls of `end_processes` answer, in order: `Ok(false)`
    /// as a backend that ends none, `Err(why)` as one a process outlived,
    /// `Ok(true)` as one that left none.
    pub fn end_answers(&self, answers: impl IntoIterator<Item = std::result::Result<bool, String>>) -> &Self {
        self.end_answers.lock().unwrap().extend(answers);
        self
    }
    pub fn is_destroyed(&self) -> bool {
        *self.destroyed.lock().unwrap()
    }
}

#[async_trait]
impl Sandbox for ScriptedSandbox {
    fn backend(&self) -> &str {
        "scripted"
    }
    fn workdir(&self) -> &str {
        "/work"
    }
    fn allows_system_changes(&self) -> bool {
        self.allow_system_changes
    }
    fn fresh(&self) -> bool {
        self.fresh
    }
    async fn exec(&self, command: &str, opts: &ExecOptions) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(command.to_string());
        self.options.lock().unwrap().push(opts.clone());
        let seq = self.seq_rules.lock().unwrap().iter_mut().find(|(p, q)| command.contains(p.as_str()) && !q.is_empty()).and_then(|(_, q)| q.pop_front());
        let rule = self.rules.lock().unwrap().iter().find(|(p, _, _)| command.contains(p.as_str())).cloned();
        let (code, stderr) = seq.or_else(|| rule.map(|(_, c, e)| (Some(c), e))).unwrap_or((Some(0), String::new()));
        let made = self.stdout_fns.lock().unwrap().iter().find(|(p, _)| command.contains(p.as_str())).map(|(_, f)| f.clone());
        let mut stdout = match made {
            Some(f) => {
                let before: Vec<String> = {
                    let calls = self.calls.lock().unwrap();
                    calls[..calls.len().saturating_sub(1)].to_vec()
                };
                (f.0)(command, &before)
            }
            None => self.stdout_rules.lock().unwrap().iter().find(|(p, _)| command.contains(p.as_str())).map(|(_, o)| o.clone()).unwrap_or_default(),
        };
        // A sanitizer's runtime told to write a log writes there; a later
        // command that names the log's directory reads it back.
        match log_dir(opts) {
            Some(dir) => {
                let text = self.runtime_rules.lock().unwrap().iter().find(|(p, _)| command.contains(p.as_str())).map(|(_, t)| t.clone()).unwrap_or_else(|| stderr.clone());
                let mut logs = self.runtime_logs.lock().unwrap();
                logs.retain(|(d, _)| *d != dir);
                logs.push((dir, text));
            }
            None => {
                if let Some((_, text)) = self.runtime_logs.lock().unwrap().iter().find(|(d, _)| command.contains(d.as_str()) && command.contains("cat ")) {
                    // The log as the command prints it: through a `head
                    // -c N` it pipes it to, its first N bytes.
                    stdout = match head_bytes(command) {
                        Some(n) => text[..floor_boundary(text, n)].to_string(),
                        None => text.clone(),
                    };
                }
            }
        }
        // What a real sandbox would hand back: the end of the stream,
        // as much of it as the caller asked to keep.
        let stdout = crate::output::tail(stdout.as_bytes(), opts.capture);
        let stderr = crate::output::tail(stderr.as_bytes(), opts.capture);
        let timed_out = self.timeouts.lock().unwrap().iter().any(|p| command.contains(p.as_str()));
        let duration_ms = self.durations.lock().unwrap().iter().find(|(p, _)| command.contains(p.as_str())).map_or(1, |(_, ms)| *ms);
        Ok(CommandOutput {
            command: command.to_string(),
            exit_code: if timed_out { None } else { code },
            timed_out,
            refused: false,
            stdout,
            stderr,
            duration_ms,
        })
    }
    async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.reads.lock().unwrap().push(path.to_string());
        self.files
            .lock()
            .unwrap()
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, c)| c.clone())
            .ok_or_else(|| ngnomes_core::error::Error::Other(format!("no such file in sandbox: {path}")))
    }
    async fn snapshot(&self, tag: &str) -> Result<Option<String>> {
        self.snapshots.lock().unwrap().push(tag.to_string());
        Ok(Some(tag.to_string()))
    }
    async fn limit(&self, limits: &ResourceLimits) -> Result<bool> {
        let ran = self.calls.lock().unwrap().len();
        self.limited.lock().unwrap().push((ran, limits.clone()));
        match self.limit_answers.lock().unwrap().pop_front() {
            None | Some(Ok(true)) => Ok(true),
            Some(Ok(false)) => Ok(false),
            Some(Err(why)) => Err(ngnomes_core::error::Error::Other(why)),
        }
    }
    async fn end_processes(&self) -> Result<bool> {
        let ran = self.calls.lock().unwrap().len();
        self.ended.lock().unwrap().push(ran);
        match self.end_answers.lock().unwrap().pop_front() {
            None | Some(Ok(true)) => Ok(true),
            Some(Ok(false)) => Ok(false),
            Some(Err(why)) => Err(ngnomes_core::error::Error::Other(why)),
        }
    }
    async fn destroy(&self) -> Result<()> {
        *self.destroyed.lock().unwrap() = true;
        Ok(())
    }
}

/// The byte count of a `head -c N` a command pipes its output to.
fn head_bytes(command: &str) -> Option<usize> {
    let rest = command.split("| head -c ").nth(1)?;
    rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// The largest character boundary of `text` at or below `n`.
fn floor_boundary(text: &str, n: usize) -> usize {
    let mut at = n.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// The directory a sanitizer's runtime is told to write its log in, by
/// the options a command runs with (`log_path=DIR/name`).
fn log_dir(opts: &ExecOptions) -> Option<String> {
    opts.env.iter().filter(|(k, _)| k.ends_with("SAN_OPTIONS")).find_map(|(_, v)| v.split(':').find_map(|o| o.strip_prefix("log_path="))).map(|p| p.rsplit_once('/').map_or(p, |(d, _)| d).to_string())
}

/// Hands out one shared [`ScriptedSandbox`] so tests can inspect it, or,
/// for the labels a test routes, another one of its own: a test that
/// drives two kinds of container tells their commands apart.
#[derive(Debug)]
pub struct ScriptedProvider {
    pub sandbox: Arc<ScriptedSandbox>,
    pub images: Mutex<Vec<String>>,
    pub specs: Mutex<Vec<SandboxSpec>>,
    /// (label prefix, sandbox): the first prefix a spec's label starts
    /// with decides; no match = `sandbox`.
    routes: Mutex<Vec<(String, Arc<ScriptedSandbox>)>>,
}

impl ScriptedProvider {
    pub fn new(sandbox: Arc<ScriptedSandbox>) -> Self {
        Self { sandbox, images: Mutex::new(vec![]), specs: Mutex::new(vec![]), routes: Mutex::new(vec![]) }
    }
    pub fn with_image(&self, image: impl Into<String>) -> &Self {
        self.images.lock().unwrap().push(image.into());
        self
    }
    /// Containers whose label starts with `label_prefix` are `sandbox`.
    /// Their specs are recorded with every other.
    pub fn route(&self, label_prefix: impl Into<String>, sandbox: Arc<ScriptedSandbox>) -> &Self {
        self.routes.lock().unwrap().push((label_prefix.into(), sandbox));
        self
    }
    pub fn specs(&self) -> Vec<SandboxSpec> {
        self.specs.lock().unwrap().clone()
    }
    fn sandbox_for(&self, label: &str) -> Arc<ScriptedSandbox> {
        self.routes.lock().unwrap().iter().find(|(p, _)| label.starts_with(p.as_str())).map(|(_, s)| Arc::clone(s)).unwrap_or_else(|| Arc::clone(&self.sandbox))
    }
}

#[async_trait]
impl SandboxProvider for ScriptedProvider {
    fn backend(&self) -> SandboxBackend {
        SandboxBackend::Docker
    }
    async fn create(&self, spec: &SandboxSpec) -> Result<Arc<dyn Sandbox>> {
        self.specs.lock().unwrap().push(spec.clone());
        Ok(self.sandbox_for(&spec.label))
    }
    /// An image exists when the test said so or a sandbox snapshotted it.
    async fn image_exists(&self, image: &str) -> Result<bool> {
        let routed = self.routes.lock().unwrap().iter().any(|(_, s)| s.snapshots().iter().any(|i| i == image));
        Ok(routed || self.images.lock().unwrap().iter().any(|i| i == image) || self.sandbox.snapshots().iter().any(|i| i == image))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[tokio::test]
    async fn a_scripted_provider_routes_by_label() {
        let (default, fuzz) = (Arc::new(ScriptedSandbox::new()), Arc::new(ScriptedSandbox::new()));
        let provider = ScriptedProvider::new(Arc::clone(&default));
        provider.route("fuzz-", Arc::clone(&fuzz));
        let spec = |label: &str| SandboxSpec::new(PathBuf::from("/src"), Some("img".into()), false, label);
        let a = provider.create(&spec("fuzz-rec_parse")).await.unwrap();
        let b = provider.create(&spec("repro-rec_parse")).await.unwrap();
        a.exec("clang h.c", &ExecOptions::timeout(5)).await.unwrap();
        b.exec("cc r.c", &ExecOptions::timeout(5)).await.unwrap();
        assert_eq!(fuzz.commands(), vec!["clang h.c"]);
        assert_eq!(default.commands(), vec!["cc r.c"]);
        let labels: Vec<String> = provider.specs().into_iter().map(|s| s.label).collect();
        assert_eq!(labels, vec!["fuzz-rec_parse", "repro-rec_parse"], "every spec is recorded");
        a.snapshot("ngnomes/x-fuzz:1").await.unwrap();
        assert!(provider.image_exists("ngnomes/x-fuzz:1").await.unwrap(), "a routed sandbox's snapshot exists");
        assert!(!provider.image_exists("ngnomes/x:1").await.unwrap());
    }

    /// A runtime's log is read back as the reading command prints it:
    /// whole, or its first N bytes through a `head -c N`; and a command can
    /// end with no exit status.
    #[tokio::test]
    async fn a_log_is_read_as_its_reader_prints_it_and_a_command_may_leave_no_status() {
        let sb = ScriptedSandbox::new();
        sb.on_runtime_log("./repro", "==1==ERROR: first\n==2==ERROR: second\n").on_exits("./repro", vec![(None, "")]);
        let env = [("ASAN_OPTIONS".to_string(), "log_path=/tmp/logs/r:detect_leaks=1".to_string())].into_iter().collect();
        let ran = sb.exec("./repro", &ExecOptions::timeout(5).with_env(env)).await.unwrap();
        assert!(ran.exit_code.is_none() && !ran.timed_out, "{ran:?}");
        let whole = sb.exec("cat -- '/tmp/logs'/r.* 2>/dev/null; true", &ExecOptions::timeout(5)).await.unwrap();
        assert_eq!(whole.stdout, "==1==ERROR: first\n==2==ERROR: second\n");
        let head = sb.exec("cat -- '/tmp/logs'/r.* 2>/dev/null | head -c 18; true", &ExecOptions::timeout(5)).await.unwrap();
        assert_eq!(head.stdout, "==1==ERROR: first\n");
        assert_eq!(sb.exec("./repro", &ExecOptions::timeout(5)).await.unwrap().exit_code, Some(0), "the ordinary rules after the answers");
    }
}
