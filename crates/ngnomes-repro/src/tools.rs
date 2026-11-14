//! Tools of the reproducer agent. `write_reproducer` screens and writes
//! files under `.ngnomes-repro/` in the container; `run_reproducer`
//! builds, executes (repeating for stateful families), parses the outcome,
//! collects coverage and decides by code whether the predicted signal was
//! observed in the predicted place; `submit_reproducer` is accepted only
//! after such a run. `test_examples` shows how the project's own tests and
//! harnesses call an API (entry information only; nothing is fuzzed).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{Tool, ToolResult};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::domain::{CweFamily, EntryKind, ReproOutcome, RunRecord, ScanId, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_discovery::graph::Graph;
use ngnomes_llm::ToolSpec;
use ngnomes_sandbox::{ExecOptions, Sandbox};
use ngnomes_store::Store;
use serde_json::{json, Value};

use crate::coverage;
use crate::outcome::{self, Observed};
use crate::sanitize::Variant;
use crate::screen;

/// Directory (relative to the work dir) holding reproducer files.
pub const REPRO_DIR: &str = ".ngnomes-repro";

/// What the agent is trying to hit.
#[derive(Debug, Clone)]
pub struct Target {
    pub candidate: VulnerabilityCandidate,
    pub file: String,
    pub function: String,
    pub range: (u32, u32),
    pub landmark_lines: Vec<u32>,
    /// The function, its path from the entry point and its callees: a
    /// signature frame in any of these counts as "the predicted place".
    pub scope_functions: Vec<String>,
    pub variant: Variant,
}

/// Limits and environment for runs.
#[derive(Debug, Clone)]
pub struct RunSettings {
    pub compile_timeout_secs: u64,
    pub run_timeout_secs: u64,
    pub repeat_runs: u32,
    pub tsan_repeat_runs: u32,
    pub coverage: bool,
    /// Sanitizer runtime options plus NGNOMES_CFLAGS / NGNOMES_LDFLAGS.
    pub env: BTreeMap<String, String>,
    /// The sanitized and plain build directories; a command that uses the
    /// plain one is refused, since its library is not instrumented and a
    /// patch rebuilt into the sanitized tree would never reach it.
    pub dirs: crate::sanitize::BuildDirs,
}

#[derive(Debug, Default)]
pub struct ReproState {
    pub iteration: u32,
    /// Latest content per path.
    pub files: Vec<(String, String)>,
    pub runs: Vec<RunRecord>,
    /// Every observation with a signal, parallel to `runs` by index.
    pub observed: Vec<Option<Observed>>,
    /// Index into `runs` of the most recent run that matched the prediction.
    pub last_matched: Option<usize>,
    pub artifacts: Vec<String>,
}

impl ReproState {
    pub fn last_run(&self) -> Option<&RunRecord> {
        self.runs.last()
    }
    /// Runs that showed a signal other than the predicted one.
    pub fn unexpected(&self) -> Vec<(RunRecord, Observed)> {
        self.runs.iter().zip(self.observed.iter()).filter(|(r, o)| !r.matched_expected && o.as_ref().map(|o| o.signature.is_some()).unwrap_or(false)).map(|(r, o)| (r.clone(), o.clone().unwrap())).collect()
    }
}

pub type SharedState = Arc<Mutex<ReproState>>;

/// Evidence sink: the store, the scan and who is writing.
#[derive(Clone)]
pub struct Evidence {
    pub store: Arc<dyn Store>,
    pub scan: ScanId,
    pub created_by: String,
}

impl Evidence {
    pub fn put(&self, kind: &str, bytes: &[u8]) -> Option<String> {
        self.store.put_artifact(self.scan, kind, &self.created_by, bytes).ok().map(|a| a.id)
    }
}

// ---- write_reproducer --------------------------------------------------------

pub struct WriteReproducer {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    /// Host-side project root and inventory, to refuse copies of project
    /// sources (a modified copy reproduces the modification, not the bug).
    pub root: std::path::PathBuf,
    pub inventory: Arc<ngnomes_core::domain::SourceInventory>,
}

impl WriteReproducer {
    fn copies_project_source(&self, path: &str, content: &str) -> Option<String> {
        let base = path.rsplit('/').next().unwrap_or(path);
        let stem = base.rsplit_once('.').map(|(s, _)| s).unwrap_or(base).to_ascii_lowercase();
        for src in &self.inventory.sources {
            let sb = src.file_name().map(|f| f.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            let ss = sb.rsplit_once('.').map(|(s, _)| s.to_string()).unwrap_or(sb.clone());
            let related = sb == base.to_ascii_lowercase() || ss == stem || content.len() > 4000;
            if !related {
                continue;
            }
            if let Ok(orig) = std::fs::read_to_string(self.root.join(src)) {
                if screen::is_copy_of(content, &orig) {
                    return Some(src.to_string_lossy().into_owned());
                }
            }
        }
        None
    }
}

/// Normalise a model-supplied path to `.ngnomes-repro/<name>`; refuse escapes.
pub fn repro_path(requested: &str) -> std::result::Result<String, String> {
    let p = requested.trim().trim_start_matches("./");
    if p.is_empty() || p.contains("..") || p.starts_with('/') || p.contains('\'') || p.contains('\n') {
        return Err(format!("path `{requested}` must be a relative file name without `..`"));
    }
    let rel = p.strip_prefix(&format!("{REPRO_DIR}/")).unwrap_or(p);
    Ok(format!("{REPRO_DIR}/{rel}"))
}

/// Shell that writes `content` to `path` (heredoc with a unique delimiter).
pub fn write_command(path: &str, content: &str) -> String {
    let delim = format!("NGNOMES_EOF_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or(".");
    let body = if content.ends_with('\n') { content.to_string() } else { format!("{content}\n") };
    format!("mkdir -p '{dir}' && cat > '{path}' <<'{delim}'\n{body}{delim}\n")
}

#[async_trait]
impl Tool for WriteReproducer {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "write_reproducer".into(),
            description: format!("Write a reproducer file under {REPRO_DIR}/ in the container (C/C++ driver, input file, shell script). Sources are screened: process spawning, sockets and dlopen are refused."),
            parameters: json!({"type":"object","properties":{"path":{"type":"string","description":"file name, e.g. repro.c or input.bin.hex"},"content":{"type":"string"}},"required":["path","content"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let path = match repro_path(args["path"].as_str().unwrap_or("")) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let content = args["content"].as_str().unwrap_or("");
        if content.trim().is_empty() {
            return Ok(ToolResult::error("content must not be empty"));
        }
        if let Some(bad) = screen::screen(&path, content) {
            return Ok(ToolResult::error(format!("refused: reproducers may not use {bad}; a minimal reproducer only calls the project's code")));
        }
        if let Some(src) = self.copies_project_source(&path, content) {
            return Ok(ToolResult::error(format!("refused: {path} is a copy of the project's {src}; reproducers call the project's code as built and never copy or modify it")));
        }
        let out = self.sandbox.exec(&write_command(&path, content), &ExecOptions::timeout(30)).await?;
        if !out.success() {
            return Ok(ToolResult::error(format!("could not write {path}: {}", out.stderr.trim())));
        }
        let mut st = self.state.lock().unwrap();
        match st.files.iter_mut().find(|(p, _)| *p == path) {
            Some((_, c)) => *c = content.to_string(),
            None => st.files.push((path.clone(), content.to_string())),
        }
        Ok(ToolResult::text(format!("wrote {} bytes to {path}", content.len())))
    }
}

// ---- run_reproducer ----------------------------------------------------------

pub struct RunReproducer {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    pub target: Arc<Target>,
    pub settings: RunSettings,
    pub evidence: Evidence,
}

/// One build+run cycle, shared by the tool and the layer's confirmation
/// re-run. Returns the record, the observation and the text the model sees.
#[allow(clippy::too_many_arguments)]
pub async fn execute_run(sandbox: &dyn Sandbox, target: &Target, settings: &RunSettings, evidence: &Evidence, iteration: u32, build: &str, run: &str, repeat: Option<u32>) -> Result<(RunRecord, Option<Observed>, String)> {
    let mut record = RunRecord { iteration, build_command: build.to_string(), run_command: run.to_string(), ..Default::default() };
    let mut report = String::new();
    if !build.trim().is_empty() {
        let out = sandbox.exec(build, &ExecOptions::timeout(settings.compile_timeout_secs).with_env(settings.env.clone())).await?;
        record.duration_ms += out.duration_ms;
        if let Some(id) = evidence.put("build-log", out.describe().as_bytes()) {
            record.artifacts.push(id);
        }
        if !out.success() {
            report.push_str("BUILD FAILED\n");
            report.push_str(&ngnomes_agent::truncate(&out.describe(), 10_000));
            return Ok((record, None, report));
        }
    }
    let family = target.candidate.family;
    let auto = match (target.variant, family) {
        (Variant::Thread, _) => settings.tsan_repeat_runs,
        (_, CweFamily::Temporal | CweFamily::Concurrency | CweFamily::Resource) => settings.repeat_runs,
        _ => 1,
    };
    let max = if target.variant == Variant::Thread { settings.tsan_repeat_runs } else { settings.repeat_runs.max(1) };
    let n = repeat.unwrap_or(auto).clamp(1, max.max(1));
    let markers: Vec<&str> = vec![sandbox.workdir(), REPRO_DIR];
    let mut observed: Option<Observed> = None;
    let mut last_out = None;
    for _ in 0..n {
        if settings.coverage {
            let _ = sandbox.exec(&coverage::reset_command(), &ExecOptions::timeout(120)).await;
        }
        let out = sandbox.exec(run, &ExecOptions::timeout(settings.run_timeout_secs).with_env(settings.env.clone())).await?;
        record.executions += 1;
        record.duration_ms += out.duration_ms;
        record.exit_code = out.exit_code;
        let obs = outcome::parse(&out, &markers);
        let hit = obs.outcome != ReproOutcome::NotReproduced;
        last_out = Some(out);
        observed = Some(obs);
        if hit {
            break;
        }
    }
    let obs = observed.unwrap_or(Observed { outcome: ReproOutcome::NotReproduced, signature: None, report: String::new() });
    if let Some(out) = &last_out {
        if let Some(id) = evidence.put("run-log", out.describe().as_bytes()) {
            record.artifacts.push(id);
        }
        if !obs.report.is_empty() {
            if let Some(id) = evidence.put("sanitizer-report", obs.report.as_bytes()) {
                record.artifacts.push(id);
            }
        }
    }
    // Coverage after the last execution.
    if settings.coverage {
        let dump = sandbox.exec(&coverage::dump_command(&target.file), &ExecOptions::timeout(300)).await?;
        let text = if dump.stdout.contains("DUMPED") { sandbox.read_file(coverage::DUMP_PATH).await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default() } else { String::new() };
        if let Some(r) = coverage::reachability(&text, &target.file, &target.function, target.range, &target.landmark_lines) {
            if let Some(id) = evidence.put("coverage", text.as_bytes()) {
                record.artifacts.push(id);
            }
            record.reachability = r;
        }
    }
    // Sanitizer frames also prove function-level reachability.
    if let Some(sig) = &obs.signature {
        if outcome::frame_in(sig, std::slice::from_ref(&target.function)) {
            record.reachability.function_reached = true;
            record.reachability.file_reached = true;
            if !record.reachability.known {
                record.reachability.known = true;
            }
        }
    }
    record.outcome = obs.outcome.clone();
    record.signature = obs.signature.clone();
    let (matched, why) = judge(target, &obs, &record.reachability);
    record.matched_expected = matched;

    report.push_str(&format!("outcome: {:?} (exit status {:?}, {} execution(s))\n", obs.outcome, record.exit_code, record.executions));
    if let Some(sig) = &obs.signature {
        report.push_str(&format!("signal: {} {} — {}\nframes: {}\n", sig.tool, sig.kind, sig.headline, if sig.frames.is_empty() { "(none in tree)".to_string() } else { sig.frames.join(" ← ") }));
    }
    report.push_str(&format!("prediction check: {}\n", why));
    report.push_str(&coverage::diagnose(&record.reachability, &target.file, &target.function));
    report.push('\n');
    if let Some(out) = &last_out {
        let text = if obs.report.is_empty() { out.describe() } else { obs.report.clone() };
        report.push_str("--- output ---\n");
        report.push_str(&ngnomes_agent::truncate(&text, 6000));
    }
    Ok((record, Some(obs), report))
}

/// Code's verdict on whether this observation reproduces the candidate.
/// `reach` is the run's coverage, used for the driver-assertion rule.
pub fn judge(target: &Target, obs: &Observed, reach: &ngnomes_core::domain::ReachabilitySignals) -> (bool, String) {
    use ngnomes_core::domain::ExpectedSignal;
    let c = &target.candidate;
    if obs.outcome == ReproOutcome::NotReproduced {
        return (false, "no signal observed".into());
    }
    let Some(sig) = &obs.signature else { return (false, "no signature".into()) };
    if obs.outcome == ReproOutcome::HangTimeout {
        // Only a predicted hang is one. A reproducer that hammers a race
        // under a sanitizer and runs out of time has shown that it is
        // slow, and a patch could never make that go away.
        let ok = c.expected_signal == ExpectedSignal::Hang;
        return (ok, if ok {
            "MATCH: hang observed as predicted (location cannot be checked for hangs)".into()
        } else {
            "the run exceeded its time limit, but this candidate does not predict a hang: running out of time proves nothing. Bound the reproducer's work so it finishes well inside the limit, do not redirect the target's output away, and let the sanitizer report the defect".into()
        });
    }
    // A failing assert() in the reproducer itself demonstrates a *logic*
    // defect only: the value the driver expected is the model's claim, so
    // it counts only when coverage proves the candidate's function ran and
    // the candidate is not a memory-safety prediction.
    if outcome::driver_raised(sig) {
        let logic_family = matches!(c.family, CweFamily::Input | CweFamily::Integer | CweFamily::Arithmetic | CweFamily::Resource | CweFamily::Logic);
        let logic_signal = matches!(c.expected_signal, ExpectedSignal::Assertion | ExpectedSignal::Ubsan | ExpectedSignal::Unknown);
        if obs.outcome != ReproOutcome::AssertionFailure || !(logic_family || logic_signal) {
            return (false, format!("the signal was raised by the reproducer's own code ({}), not by the target: a driver-side check cannot demonstrate a {} defect; make the target itself fail under the sanitizer", sig.frames.first().map(String::as_str).unwrap_or("?"), c.family.as_str()));
        }
        if !(reach.known && reach.function_reached) {
            return (false, format!("the assertion is in the reproducer's own code and coverage does not show {}() executing ({}), so it proves nothing about the target; make sure the target function runs (and is linked with $NGNOMES_CFLAGS/$NGNOMES_LDFLAGS so coverage is recorded)", target.function, if reach.known { "file reached, function not" } else { "no coverage data" }));
        }
        return (true, format!("MATCH (driver assertion): {}() executed and the reproducer's check on its result failed — accepted as a demonstration of a logic defect; the predicted signal was {}. submit_reproducer will be accepted for this exact build/run", target.function, crate::prompts::signal_text(c.expected_signal)));
    }
    if !outcome::signal_class_matches(c.expected_signal, c.family, obs) {
        return (false, format!("observed {:?} ({} {}) but the candidate predicts {} — a different signal class; this is NOT a reproduction of this candidate (recorded as a side observation)", obs.outcome, sig.tool, sig.kind, crate::prompts::signal_text(c.expected_signal)));
    }
    if sig.frames.iter().all(|f| outcome::is_driver_frame(f)) {
        return (false, "the signal carries no frames in the project's code, so the location cannot be checked: build with $NGNOMES_CFLAGS/$NGNOMES_LDFLAGS so reports are symbolised, and make the target itself fault".into());
    }
    // A data race is placed by its two accesses, not by whoever called
    // them: a frame of the candidate's file far up one stack is a caller
    // both threads share, and the race under it may be any other code's.
    let accesses = if sig.tool == "tsan" && sig.kind.contains("race") { outcome::race_accesses(&obs.report) } else { Vec::new() };
    if !accesses.is_empty() && !outcome::access_in(&accesses, &target.scope_functions, &target.file) {
        let racing: Vec<&str> = accesses.iter().filter_map(|a| a.first()).map(String::as_str).collect();
        return (false, format!("{} {} fits the prediction, but neither racing access ({}) is in {}, in its file or on its path: this race is between other code, not the predicted defect (side observation). Make the candidate's own unsynchronised access race", sig.tool, sig.kind, racing.join(" and "), target.function));
    }
    let in_place = outcome::frame_in(sig, &target.scope_functions) || outcome::frame_in_file(sig, &target.file);
    let family_ok = outcome::family_matches(c.family, obs);
    match (in_place, family_ok) {
        (true, true) => (true, format!("MATCH: {} {} with a frame in the predicted place; submit_reproducer will be accepted for this exact build/run", sig.tool, sig.kind)),
        (true, false) => (false, format!("{} {} in the predicted place, but that kind does not fit the {} family of this candidate — a different defect at the same spot (recorded as a side observation)", sig.tool, sig.kind, c.family.as_str())),
        (false, _) => (false, format!("{} {} fits the prediction but no project frame is in {} or on its path ({}); the fault is elsewhere (side observation)", sig.tool, sig.kind, target.function, target.scope_functions.iter().take(8).cloned().collect::<Vec<_>>().join(", "))),
    }
}

#[async_trait]
impl Tool for RunReproducer {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "run_reproducer".into(),
            description: "Build (optional) and run the reproducer in the container. Returns the outcome decided by code: parsed sanitizer/assertion/signal/timeout, the crash signature with in-tree frames, whether it matches the candidate's predicted signal and location, and hierarchical reachability (file/function/landmark lines) from coverage.".into(),
            parameters: json!({"type":"object","properties":{
                "build":{"type":"string","description":"shell to compile, e.g. cc $NGNOMES_CFLAGS -I. .ngnomes-repro/repro.c -o .ngnomes-repro/repro build/libfoo.a $NGNOMES_LDFLAGS; empty reuses this session's last build command (a fresh tree must be able to rebuild the driver), or nothing to build if there never was one"},
                "run":{"type":"string","description":"shell to execute, e.g. .ngnomes-repro/repro or sh .ngnomes-repro/run.sh"},
                "repeat":{"type":"integer","description":"executions (stateful bugs may need several); default chosen by family"}},
                "required":["run"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let mut build = args["build"].as_str().unwrap_or("").trim().to_string();
        let run = args["run"].as_str().unwrap_or("").trim().to_string();
        // An empty build after a compiled run reuses that run's build
        // command: the record must let a fresh tree rebuild the driver,
        // and the binary must match the sources as they are now.
        if build.is_empty() {
            if let Some(prev) = self.state.lock().unwrap().runs.iter().rev().find(|r| !r.build_command.trim().is_empty()) {
                build = prev.build_command.trim().to_string();
            }
        }
        if run.is_empty() {
            return Ok(ToolResult::error("run must not be empty"));
        }
        if let Some(bad) = screen::screen("run.sh", &format!("{build}\n{run}")) {
            return Ok(ToolResult::error(format!("refused: commands may not use {bad}")));
        }
        if let Some(plain) = self.settings.dirs.plain_used(&format!("{build}\n{run}")) {
            return Ok(ToolResult::error(format!(
                "refused: `{plain}` is the plain, uninstrumented build; link and run against the sanitized build in `{}` so the sanitizer sees the project's code and a patch rebuilt there reaches the reproducer",
                self.settings.dirs.sanitized.as_deref().unwrap_or("?")
            )));
        }
        if let Some(flag) = screen::screen_command(&build) {
            return Ok(ToolResult::error(format!("refused: `{flag}` changes how the project's sources are compiled; reproducers call the project's code as built (link the built library/objects, or compile the project's sources unchanged with $NGNOMES_CFLAGS)")));
        }
        let repeat = args["repeat"].as_u64().map(|n| n as u32);
        let iteration = self.state.lock().unwrap().iteration;
        let (record, obs, report) = execute_run(self.sandbox.as_ref(), &self.target, &self.settings, &self.evidence, iteration, &build, &run, repeat).await?;
        let mut st = self.state.lock().unwrap();
        st.artifacts.extend(record.artifacts.iter().cloned());
        let idx = st.runs.len();
        if record.matched_expected {
            st.last_matched = Some(idx);
        }
        st.runs.push(record);
        st.observed.push(obs);
        Ok(ToolResult::text(report))
    }
}

// ---- submit_reproducer -------------------------------------------------------

pub struct SubmitReproducer {
    pub state: SharedState,
}

#[async_trait]
impl Tool for SubmitReproducer {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_reproducer".into(),
            description: "Finish. Accepted only when the most recent run_reproducer produced the predicted signal in the predicted place, and `build`/`run` are exactly that run's commands.".into(),
            parameters: json!({"type":"object","properties":{"build":{"type":"string"},"run":{"type":"string"},"summary":{"type":"string","description":"what the reproducer does and why the defect fires"}},"required":["run","summary"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let st = self.state.lock().unwrap();
        let Some(last) = st.runs.last() else { return Ok(ToolResult::error("nothing has been run yet")) };
        if !last.matched_expected {
            return Ok(ToolResult::error("the most recent run did not produce the predicted signal in the predicted place; keep iterating (or stop when out of steps — the layer records what you have)"));
        }
        let build = args["build"].as_str().unwrap_or("").trim();
        let run = args["run"].as_str().unwrap_or("").trim();
        if build != last.build_command.trim() || run != last.run_command.trim() {
            return Ok(ToolResult::error(format!("build/run must be exactly the matched run's commands:\nbuild: {}\nrun: {}", last.build_command, last.run_command)));
        }
        Ok(ToolResult::finish("accepted", args))
    }
}

// ---- test_examples -----------------------------------------------------------

pub struct TestExamples {
    pub graph: Arc<Graph>,
    pub sources: Arc<SourceCache>,
}

#[async_trait]
impl Tool for TestExamples {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "test_examples".into(), description: "How the project's own tests, example programs and fuzz harnesses call the named API: source of up to three entry functions (main/test/harness) that call it. Entry information only.".into(), parameters: json!({"type":"object","properties":{"api":{"type":"string"}},"required":["api"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let api = args["api"].as_str().unwrap_or("").trim();
        if api.is_empty() {
            return Ok(ToolResult::error("api must not be empty"));
        }
        let mut hits: Vec<String> = Vec::new();
        for f in self.graph.functions.iter().filter(|f| matches!(f.entry, Some(EntryKind::TestProgram | EntryKind::FuzzHarness | EntryKind::Main))) {
            if f.calls.iter().any(|c| c == api) {
                hits.push(format!("// {} ({}:{}-{}) [{:?}]\n{}", f.name, f.file.display(), f.line_start, f.line_end, f.entry.unwrap(), ngnomes_context::sources::cap(&self.sources.function(f), 4000)));
                if hits.len() >= 3 {
                    break;
                }
            }
        }
        if hits.is_empty() {
            // Any caller at all, as a fallback.
            if let Some(f) = self.graph.find(api) {
                let callers: Vec<String> = self.graph.callers.get(&f.id).into_iter().flatten().filter_map(|id| self.graph.get(*id)).map(|c| format!("{} ({})", c.name, c.file.display())).take(10).collect();
                return Ok(ToolResult::text(format!("no test/example/harness entry calls {api} directly; in-tree callers: {}", if callers.is_empty() { "none".into() } else { callers.join(", ") })));
            }
            return Ok(ToolResult::text(format!("no test/example/harness entry calls {api}, and it is not a known function")));
        }
        Ok(ToolResult::text(hits.join("\n\n")))
    }
}

/// Test-usage hint for the task prompt: names of entry functions that call
/// the candidate's function or its public callers.
pub fn test_hint(graph: &Graph, function: &str) -> String {
    let mut names: Vec<String> = Vec::new();
    for f in graph.functions.iter().filter(|f| matches!(f.entry, Some(EntryKind::TestProgram | EntryKind::FuzzHarness))) {
        if f.calls.iter().any(|c| c == function) {
            names.push(format!("{} in {}", f.name, f.file.display()));
        }
    }
    names.truncate(4);
    if names.is_empty() { String::new() } else { format!("{} call {function} directly (use test_examples)", names.join(", ")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, ExpectedSignal, Severity};
    use ngnomes_sandbox::ScriptedSandbox;
    use ngnomes_store::MemoryStore;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn candidate() -> VulnerabilityCandidate {
        VulnerabilityCandidate {
            id: Uuid::new_v4(),
            title: "overflow in inflate".into(),
            cwe: None,
            family: CweFamily::Spatial,
            severity: Severity::High,
            primary_location: CodeLocation { file: PathBuf::from("inflate.c"), line_start: 600, line_end: 1300 },
            function: None,
            function_name: "inflate".into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Asan,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 0.9,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority: 90,
            created_at: now(),
        }
    }

    fn target() -> Arc<Target> {
        Arc::new(Target { candidate: candidate(), file: "inflate.c".into(), function: "inflate".into(), range: (600, 1300), landmark_lines: vec![650], scope_functions: vec!["inflate".into(), "uncompress".into()], variant: Variant::AddressUndefined })
    }

    fn settings() -> RunSettings {
        RunSettings { compile_timeout_secs: 60, run_timeout_secs: 10, repeat_runs: 3, tsan_repeat_runs: 5, coverage: true, env: BTreeMap::new(), dirs: crate::sanitize::BuildDirs { sanitized: Some(".ngnomes/build-asan".into()), plain: Some(".ngnomes/build".into()) } }
    }

    fn evidence() -> (Evidence, Arc<MemoryStore>) {
        let store = Arc::new(MemoryStore::new());
        (Evidence { store: store.clone(), scan: Uuid::new_v4(), created_by: "test".into() }, store)
    }

    const ASAN: &str = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6\nWRITE of size 1\n    #0 0x1 in inflate /work/inflate.c:1234:9\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:20\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow\n";
    const GCOV: &str = r#"{"files":[{"file":"inflate.c","functions":[{"name":"inflate","execution_count":1}],"lines":[{"line_number":650,"count":1}]}]}"#;

    #[test]
    fn running_out_of_time_is_a_hang_only_where_one_is_predicted() {
        let timeout = outcome::Observed { outcome: ReproOutcome::HangTimeout, signature: Some(ngnomes_core::domain::CrashSignature { tool: "timeout".into(), kind: "hang".into(), ..Default::default() }), report: String::new() };
        let reach = ngnomes_core::domain::ReachabilitySignals::default();
        let with = |family: CweFamily, expected: ExpectedSignal| {
            let mut t = (*target()).clone();
            t.candidate.family = family;
            t.candidate.expected_signal = expected;
            judge(&t, &timeout, &reach)
        };
        assert!(with(CweFamily::Resource, ExpectedSignal::Hang).0);
        assert!(with(CweFamily::Concurrency, ExpectedSignal::Hang).0, "a predicted deadlock");
        // A race hunted with a stress loop that is merely slow under the sanitizer.
        for expected in [ExpectedSignal::Tsan, ExpectedSignal::Asan] {
            let (ok, why) = with(CweFamily::Concurrency, expected);
            assert!(!ok && why.contains("does not predict a hang") && why.contains("Bound the reproducer's work"), "{why}");
        }
    }

    #[tokio::test]
    async fn write_screens_and_records_files() {
        let sb = Arc::new(ScriptedSandbox::new());
        let state: SharedState = Arc::default();
        let w = WriteReproducer { sandbox: sb.clone(), state: state.clone(), root: std::env::temp_dir(), inventory: Arc::new(Default::default()) };
        let r = w.call(json!({"path":"repro.c","content":"int main(){return 0;}"})).await.unwrap();
        assert!(r.content.contains("wrote"), "{}", r.content);
        assert!(sb.commands()[0].contains("cat > '.ngnomes-repro/repro.c' <<'NGNOMES_EOF_"));
        let r = w.call(json!({"path":"../x.c","content":"x"})).await.unwrap();
        assert!(r.content.contains("error"));
        let r = w.call(json!({"path":"bad.c","content":"int main(){ system(\"id\"); }"})).await.unwrap();
        assert!(r.content.contains("refused"));
        let r = w.call(json!({"path":".ngnomes-repro/repro.c","content":"int main(){return 1;}"})).await.unwrap();
        assert!(r.content.contains("wrote"));
        let st = state.lock().unwrap();
        assert_eq!(st.files.len(), 1, "same path replaced");
        assert!(st.files[0].1.contains("return 1"));
    }

    #[tokio::test]
    async fn run_matches_prediction_and_submit_requires_the_same_commands() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(".ngnomes-repro/repro", 1, ASAN);
        sb.on_stdout("gcov", "DUMPED");
        sb.with_file(coverage::DUMP_PATH, GCOV);
        let state: SharedState = Arc::default();
        let (ev, store) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"build":"cc repro.c -L.ngnomes/build -lfoo -o out","run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("refused") && r.content.contains(".ngnomes/build-asan"), "the plain build is refused: {}", r.content);
        let r = run.call(json!({"build":"cc repro.c -o out","run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("MATCH"), "{}", r.content);
        assert!(r.content.contains("landmark lines 650 ran"), "{}", r.content);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.last_matched, Some(0));
            assert_eq!(st.runs[0].executions, 1);
            assert!(st.runs[0].reachability.function_reached);
            assert!(st.runs[0].artifacts.len() >= 3, "build log, run log, report, coverage");
        }
        assert!(store.artifacts(run.evidence.scan).unwrap().iter().any(|a| a.kind == "sanitizer-report"));
        let submit = SubmitReproducer { state: state.clone() };
        let r = submit.call(json!({"build":"other","run":".ngnomes-repro/repro","summary":"s"})).await.unwrap();
        assert!(r.finish.is_none() && r.content.contains("exactly"));
        let r = submit.call(json!({"build":"cc repro.c -o out","run":".ngnomes-repro/repro","summary":"s"})).await.unwrap();
        assert!(r.finish.is_some());

        // A later run with an empty build carries the compile command
        // forward, so the record can rebuild the driver on a fresh tree.
        let r = run.call(json!({"build":"","run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("MATCH"), "{}", r.content);
        assert_eq!(state.lock().unwrap().runs.last().unwrap().build_command, "cc repro.c -o out");
        let r = submit.call(json!({"build":"","run":".ngnomes-repro/repro","summary":"s"})).await.unwrap();
        assert!(r.finish.is_none() && r.content.contains("cc repro.c -o out"), "{}", r.content);
    }

    #[tokio::test]
    async fn wrong_signal_is_a_side_observation_and_temporal_repeats() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(".ngnomes-repro/repro", 1, "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x6\n    #0 0x1 in inflate /work/inflate.c:1234:9\n");
        sb.on_stdout("gcov", "NO_GCDA");
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("does not fit the spatial family"), "{}", r.content);
        assert!(r.content.contains("reachability: unknown") || r.content.contains("inflate() executed"), "{}", r.content);
        {
            let st = state.lock().unwrap();
            assert!(st.last_matched.is_none());
            assert_eq!(st.unexpected().len(), 1);
        }
        let submit = SubmitReproducer { state: state.clone() };
        let r = submit.call(json!({"run":".ngnomes-repro/repro","summary":"s"})).await.unwrap();
        assert!(r.content.contains("did not produce"));

        // Temporal family with nothing observed: three executions.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_stdout("gcov", "NO_GCDA");
        let mut t = (*target()).clone();
        t.candidate.family = CweFamily::Temporal;
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: Arc::new(t), settings: settings(), evidence: ev };
        let r = run.call(json!({"run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("3 execution(s)"), "{}", r.content);
        assert_eq!(sb.commands().iter().filter(|c| c.as_str() == ".ngnomes-repro/repro").count(), 3);
    }

    #[tokio::test]
    async fn driver_assertions_need_coverage_and_a_logic_candidate() {
        use ngnomes_core::domain::ReachabilitySignals;
        let mut t = (*target()).clone();
        t.candidate.family = CweFamily::Input;
        t.candidate.expected_signal = ExpectedSignal::Assertion;
        let sig = ngnomes_core::domain::CrashSignature { tool: "assertion".into(), kind: "assertion".into(), frames: vec!["inflate .ngnomes-repro/repro.c:15".into()], headline: String::new() };
        let obs = Observed { outcome: ReproOutcome::AssertionFailure, signature: Some(sig), report: String::new() };
        let (ok, why) = judge(&t, &obs, &ReachabilitySignals::default());
        assert!(!ok && why.contains("coverage does not show"), "{why}");
        let reached = ReachabilitySignals { known: true, file_reached: true, function_reached: true, ..Default::default() };
        let (ok, why) = judge(&t, &obs, &reached);
        assert!(ok && why.contains("driver assertion"), "{why}");
        // A logic candidate is reproduced by the rule asserted in the
        // driver, with coverage; a sanitizer error on the way is another
        // defect, not this one.
        let mut l = (*target()).clone();
        l.candidate.family = CweFamily::Logic;
        l.candidate.expected_signal = ExpectedSignal::Assertion;
        assert!(!judge(&l, &obs, &ReachabilitySignals::default()).0);
        assert!(judge(&l, &obs, &reached).0);
        let overflow = ngnomes_core::domain::CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), frames: vec!["inflate inflate.c:10".into()], headline: String::new() };
        let (ok, why) = judge(&l, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(overflow), report: String::new() }, &reached);
        assert!(!ok && why.contains("different signal class"), "{why}");
        // Memory-safety prediction: a driver assert never counts.
        let mut m = (*target()).clone();
        m.candidate.family = CweFamily::Spatial;
        m.candidate.expected_signal = ExpectedSignal::Asan;
        let (ok, why) = judge(&m, &obs, &reached);
        assert!(!ok && why.contains("cannot demonstrate a spatial defect"), "{why}");
        // Pointer candidate, UAF in a callee named in the description: in place, family ok.
        let mut p = (*target()).clone();
        p.candidate.family = CweFamily::Pointer;
        p.scope_functions.push("suffix_object".into());
        let uaf = ngnomes_core::domain::CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), frames: vec!["suffix_object cJSON.c:2001".into(), "main .ngnomes-repro/repro.c:8".into()], headline: String::new() };
        let (ok, why) = judge(&p, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(uaf), report: String::new() }, &ReachabilitySignals::default());
        assert!(ok, "{why}");
    }

    #[test]
    fn a_race_is_placed_by_its_accesses_not_by_a_shared_caller() {
        let mut t = (*target()).clone();
        t.candidate.family = CweFamily::Concurrency;
        t.candidate.expected_signal = ExpectedSignal::Tsan;
        t.variant = Variant::Thread;
        // Both threads race below inflate(), in code the candidate does
        // not name: inflate() is only the caller they share.
        let report = "WARNING: ThreadSanitizer: data race (pid=1)\n  Read of size 4 at 0x7 by thread T2:\n    #0 match_config /work/url.c:608 (lib.so+0x1)\n    #1 match_conn /work/url.c:969 (lib.so+0x1)\n    #2 inflate /work/inflate.c:700 (lib.so+0x1)\n\n  Previous write of size 4 at 0x7 by thread T1:\n    #0 dns_connect /work/dns.c:321 (lib.so+0x1)\n    #1 conn_connect /work/connect.c:321 (lib.so+0x1)\n\nSUMMARY: ThreadSanitizer: data race /work/url.c:608 in match_config\n";
        let sig = ngnomes_core::domain::CrashSignature { tool: "tsan".into(), kind: "data-race".into(), frames: vec!["match_config url.c:608".into(), "match_conn url.c:969".into(), "inflate inflate.c:700".into()], headline: String::new() };
        let obs = Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig.clone()), report: report.into() };
        let (ok, why) = judge(&t, &obs, &ngnomes_core::domain::ReachabilitySignals::default());
        assert!(!ok && why.contains("neither racing access (match_config url.c:608 and dns_connect dns.c:321)"), "{why}");
        // The candidate's own access racing is the predicted defect.
        let own = report.replace("#0 dns_connect /work/dns.c:321", "#0 inflate /work/inflate.c:650");
        let (ok, why) = judge(&t, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig.clone()), report: own }, &ngnomes_core::domain::ReachabilitySignals::default());
        assert!(ok, "{why}");
        // Without the report text the frames decide, as before.
        let (ok, why) = judge(&t, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig), report: String::new() }, &ngnomes_core::domain::ReachabilitySignals::default());
        assert!(ok, "{why}");
    }

    #[test]
    fn a_header_never_ends_its_own_comment() {
        let c = candidate();
        let mut r = ngnomes_core::domain::Reproducer::new(c.id);
        r.build_and_run = "Build: cc $NGNOMES_CFLAGS r.c $(ls /usr/lib/*/libfoo.so* | head -1)\nRun:   ./r".into();
        let h = crate::agent::header(&c, &r, "-g", false, false);
        assert_eq!(h.matches("*/").count(), 1, "{h}");
        assert!(h.ends_with(" */\n") && h.contains("/usr/lib/*\\/libfoo.so*"), "{h}");
        // A script's header is line comments: nothing to protect.
        assert!(crate::agent::header(&c, &r, "-g", true, false).contains("/usr/lib/*/libfoo.so*"));
        // A stored file written before is made compilable again, once.
        let broken = format!("{}int main(void) {{ return 0; }} /* done */\n", h.replace("*\\/", "*/"));
        let fixed = crate::agent::repair_header(&broken);
        assert_eq!(fixed, format!("{h}int main(void) {{ return 0; }} /* done */\n"));
        assert_eq!(crate::agent::repair_header(&fixed), fixed);
        assert_eq!(crate::agent::repair_header("int x;\n"), "int x;\n");
    }

    #[tokio::test]
    async fn build_failure_is_reported_and_commands_are_screened() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("cc ", 1, "repro.c:3: error: expected ';'");
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"build":"cc repro.c","run":"./r"})).await.unwrap();
        assert!(r.content.contains("BUILD FAILED") && r.content.contains("expected ';'"));
        let r = run.call(json!({"build":"","run":"curl http://x"})).await.unwrap();
        assert!(r.content.contains("refused"));
        let r = run.call(json!({"build":"cc -include .ngnomes-repro/shim.h cJSON_Utils.c","run":"./r"})).await.unwrap();
        assert!(r.content.contains("changes how the project's sources are compiled"), "{}", r.content);
        assert_eq!(repro_path("foo/bar.c").unwrap(), ".ngnomes-repro/foo/bar.c");
        assert!(repro_path("/etc/x").is_err());
    }
}
