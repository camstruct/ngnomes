//! Docker backend: one long-lived container per sandbox, driven through the
//! `docker` CLI (no daemon-API dependency, easy to inspect by hand).
//!
//! Lifecycle: `docker create … sleep infinity` → `docker start` →
//! copy the project in (`docker cp`) → `docker exec` per command →
//! optionally `docker commit` → `docker rm -f`.
//!
//! Each command runs under coreutils `timeout` *inside* the container so a
//! runaway build is killed there, with an outer client-side timeout as a
//! backstop.

use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ngnomes_core::config::{MountMode, SandboxBackend, SandboxConfig};
use ngnomes_core::error::{Error, Result};

use crate::output::{tail, CommandOutput, CAPTURE_LIMIT};
use crate::{ExecOptions, ResourceLimits, Sandbox, SandboxProvider, SandboxSpec};

/// Label applied to every container and image nGnomes creates, so stray
/// resources can be found: `docker ps -a --filter label=ngnomes`.
pub const LABEL: &str = "ngnomes";

/// Commands longer than this are fed to the shell on stdin (`sh -s`)
/// rather than as an argument: Linux caps one argument at 128 KiB, and a
/// heredoc that writes a whole source file (xmlparse.c is 300 KB) is one
/// argument.
pub const STDIN_COMMAND_BYTES: usize = 64 * 1024;

async fn docker(args: &[String], timeout: Duration) -> Result<CommandOutput> {
    docker_with_stdin(args, None, timeout, CAPTURE_LIMIT).await
}

async fn docker_with_stdin(args: &[String], stdin: Option<&[u8]>, timeout: Duration, capture: usize) -> Result<CommandOutput> {
    let started = Instant::now();
    let mut child = tokio::process::Command::new("docker")
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| Error::Other(format!("cannot run `docker`: {e}. Is Docker installed and on PATH?")))?;
    if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
        use tokio::io::AsyncWriteExt;
        let bytes = bytes.to_vec();
        tokio::spawn(async move {
            let _ = pipe.write_all(&bytes).await;
            let _ = pipe.shutdown().await;
        });
    }
    let command = format!("docker {}", args.join(" "));
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(out) => {
            let out = out.map_err(|e| Error::Other(format!("waiting for `{command}`: {e}")))?;
            Ok(CommandOutput {
                command,
                exit_code: out.status.code(),
                timed_out: false,
                refused: false,
                stdout: tail(&out.stdout, capture),
                stderr: tail(&out.stderr, capture),
                duration_ms: started.elapsed().as_millis() as u64,
            })
        }
        Err(_) => Ok(CommandOutput {
            command,
            exit_code: None,
            timed_out: true,
            refused: false,
            stdout: String::new(),
            stderr: format!("docker client call exceeded {}s", timeout.as_secs()),
            duration_ms: started.elapsed().as_millis() as u64,
        }),
    }
}

/// Arguments for `docker create` — pure, so it can be unit-tested.
pub fn create_args(cfg: &SandboxConfig, spec: &SandboxSpec, name: &str) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "create".into(),
        "--name".into(),
        name.into(),
        "--label".into(),
        format!("{LABEL}=1"),
        "--label".into(),
        format!("{LABEL}.project={}", spec.label),
        "--workdir".into(),
        cfg.workdir.clone(),
        "--network".into(),
        if spec.network { "bridge".into() } else { "none".into() },
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--init".into(),
    ];
    let ResourceLimits { memory, cpus, pids_limit: pids } = resolved(&defaults(cfg), spec.limits.as_ref());
    if !memory.trim().is_empty() {
        a.push("--memory".into());
        a.push(memory);
    }
    if cpus > 0.0 {
        a.push("--cpus".into());
        a.push(format!("{cpus}"));
    }
    if pids > 0 {
        a.push("--pids-limit".into());
        a.push(pids.to_string());
    }
    // Scratch space in memory: bounded by its size and by the memory
    // limit its pages count against, and nothing in it can be executed.
    for (path, size) in &spec.scratch {
        a.push("--tmpfs".into());
        a.push(format!("{path}:rw,nosuid,nodev,noexec,size={size}"));
    }
    if cfg.mount == MountMode::Bind && spec.tree {
        a.push("-v".into());
        a.push(format!("{}:{}", spec.project_root.display(), cfg.workdir));
    }
    a.push(spec.image.clone().unwrap_or_else(|| cfg.image.clone()));
    a.push("sleep".into());
    a.push("infinity".into());
    a
}

/// The limits the configuration gives a container whose spec sets none.
fn defaults(cfg: &SandboxConfig) -> ResourceLimits {
    ResourceLimits { memory: cfg.memory.clone(), cpus: cfg.cpus, pids_limit: cfg.pids_limit }
}

/// The limits a container is held to: `limits` where they set a field,
/// the configuration's defaults where they do not (`create_args`, and
/// `Sandbox::limit` after it).
fn resolved(defaults: &ResourceLimits, limits: Option<&ResourceLimits>) -> ResourceLimits {
    ResourceLimits {
        memory: limits.map(|l| l.memory.clone()).filter(|m| !m.trim().is_empty()).unwrap_or_else(|| defaults.memory.clone()),
        cpus: limits.map(|l| l.cpus).filter(|c| *c > 0.0).unwrap_or(defaults.cpus),
        pids_limit: limits.map(|l| l.pids_limit).filter(|p| *p > 0).unwrap_or(defaults.pids_limit),
    }
}

/// Bytes of a Docker memory size, read as `--memory` reads it (go-units'
/// `RAMInBytes`): a number, then a space or nothing, then `b`, or one of
/// `k`, `m`, `g`, `t`, `p` (by 1024s) alone or followed by `b` or `ib`, in
/// any case; no other text around it. `None` for text Docker would not
/// take, and for a few spellings it reads that no configuration needs: a
/// number that is not finite, hexadecimal, or written with Go's digit
/// underscores (`1_024m`), and a unit only Unicode case folding makes one.
/// A refusal is an error at the update, never another size.
pub fn memory_bytes(size: &str) -> Option<u64> {
    // The number ends at the last digit, dot or space; a space there parts it from the unit.
    let sep = size.rfind(|c: char| c.is_ascii_digit() || c == '.' || c == ' ')?;
    let (number, unit) = if size.as_bytes()[sep] == b' ' { (&size[..sep], &size[sep + 1..]) } else { (&size[..=sep], &size[sep + 1..]) };
    if number.to_ascii_lowercase().contains('x') {
        return None;
    }
    let value: f64 = number.parse().ok().filter(|v: &f64| v.is_finite() && *v >= 0.0)?;
    if unit.is_empty() {
        return Some(value as u64);
    }
    if unit.len() > 3 {
        return None;
    }
    let unit = unit.to_ascii_lowercase();
    let b = unit.as_bytes();
    if b[0] == b'b' {
        return (b.len() == 1).then_some(value as u64);
    }
    let scale: u64 = match b[0] {
        b'k' => 1 << 10,
        b'm' => 1 << 20,
        b'g' => 1 << 30,
        b't' => 1 << 40,
        b'p' => 1 << 50,
        _ => return None,
    };
    match b.len() {
        2 if b[1] != b'b' => None,
        3 if &b[1..] != b"ib" => None,
        _ => Some((value * scale as f64) as u64),
    }
}

/// Arguments for `docker update` that hold a running container to
/// `limits` as `docker create` with them does: memory with memory and swap
/// twice it, which is what the daemon gives a container created with a
/// memory limit alone (or unlimited swap where the kernel cannot limit it,
/// which the daemon sets for an update as for a creation), CPUs and
/// processes. A field that is unset (no memory size, 0
/// CPUs or processes) is the configured default, which the container was
/// created with, and is left as it is; with every field unset there is no
/// flag, and nothing to update. A memory size of 0 bytes is refused: it is
/// no limit to `docker create`, and `docker update` cannot lift one. Pure,
/// so it can be unit-tested.
pub fn update_args(name: &str, limits: &ResourceLimits) -> Result<Vec<String>> {
    let mut a: Vec<String> = vec!["update".into()];
    if !limits.memory.trim().is_empty() {
        let bytes = memory_bytes(&limits.memory).ok_or_else(|| Error::Other(format!("`{}` is no memory size the harness reads", limits.memory)))?;
        if bytes == 0 {
            return Err(Error::Other(format!("a memory size of `{}` is no limit to docker create, and docker update cannot lift a running container's limit", limits.memory)));
        }
        let swap = bytes.checked_mul(2).ok_or_else(|| Error::Other(format!("`{}` is too large a memory size", limits.memory)))?;
        a.extend(["--memory".into(), bytes.to_string(), "--memory-swap".into(), swap.to_string()]);
    }
    if limits.cpus > 0.0 {
        a.extend(["--cpus".into(), format!("{}", limits.cpus)]);
    }
    if limits.pids_limit > 0 {
        a.extend(["--pids-limit".into(), limits.pids_limit.to_string()]);
    }
    a.push(name.into());
    Ok(a)
}

/// The shell functions `END_PROCESSES` reads the process table and the
/// kernel's own accounts with, which no process's name or doing can
/// mislead, none of which forks: `stat_of` gives the fields of `DIR/stat`
/// after the name, read whole (a name may hold a newline or a parenthesis,
/// and the kernel writes it there unescaped; what follows its last `)` is
/// the kernel's); `tasks_of` counts a process's tasks; `current_of` reads
/// how many tasks the container's cgroup holds (`pids.current`, every
/// task from its fork until it is reaped, a zombie's live threads
/// among them), failing where it cannot be read; and `ancestry_only`
/// says whether the kernel lets a process trace only its own descendants
/// (Yama's `ptrace_scope` at exactly 1: below it any process of the user
/// may trace another, above it the debugger cannot trace its child).
pub const PROCESS_TABLE: &str = r#"stat_of() {
  s=
  while IFS= read -r l; do s="$s$l "; done 2>/dev/null < "$1/stat"
  s=${s##*)}
}
tasks_of() {
  t=0
  for x in /proc/$1/task/[0-9]*; do [ -e "$x" ] && t=$((t+1)); done
}
current_of() {
  cur=
  read -r cur 2>/dev/null < /sys/fs/cgroup/pids.current || read -r cur 2>/dev/null < /sys/fs/cgroup/pids/pids.current
  case $cur in *[!0-9]*) return 1;; esac
  [ -n "$cur" ]
}
ancestry_only() {
  scope=
  read -r scope 2>/dev/null < "$1"
  [ "$scope" = 1 ]
}
"#;

/// The step that ends every process a container's commands left
/// running, fixed text run by `Sandbox::end_processes`. It holds only
/// where the kernel lets a process trace no process but its own
/// descendants (Yama's `ptrace_scope` at 1): below it a process the
/// commands left could have taken over one of the processes the step
/// spares, above it no debugger works; elsewhere the step says it cannot
/// hold and ends nothing, and so where the container's own count of its
/// tasks cannot be read. Every process of the container is stopped at once
/// (`kill -STOP -1`, which the kernel sends to every process of the
/// container's PID namespace but its init and the caller, under one lock;
/// a stop that fails is said), then each is killed but the container's
/// own (its init, and the command the init runs, which started with the
/// container and so is the oldest of the init's children: `--init` is
/// always given) and this step's own shell with the processes that
/// started it, which are let go on. The kernel can resume a stopped
/// process on its own (a process group orphaned by a kill, a parent's
/// death signal, a timer of the process's), and a resumed one can fork
/// past the list, so the step counts what is left by the kernel's account
/// of the container's tasks (`pids.current`, against the tasks of the
/// processes it spares), and while any is left stops and kills again from
/// a fresh list, up to fifty times. No line of it forks until the first
/// kill. It prints how many tasks are left, on one line and nothing else,
/// and ends with status 0 only then (`ended_verdict`).
pub fn end_processes_script() -> String {
    format!("{PROCESS_TABLE}{END_PROCESSES}")
}

/// The body of the step, after the process-table functions.
pub const END_PROCESSES: &str = r#"ancestry_only /proc/sys/kernel/yama/ptrace_scope || { echo "ngnomes-unsafe the kernel lets a process trace another of its user's that it did not start, or no debugger trace its child (Yama ptrace_scope ${scope:-absent}, not 1)"; exit 3; }
current_of || { echo "ngnomes-unsafe the container's count of its tasks (pids.current) cannot be read"; exit 3; }
kill -STOP -1 2>/dev/null || { echo "ngnomes-unsafe the container's processes could not be stopped"; exit 3; }
keep=" 1 $$ "
p=$$
while :; do
  stat_of /proc/$p
  set -f; set -- $s; set +f
  [ "${2:-0}" -gt 1 ] 2>/dev/null || break
  p=$2
  keep="$keep$p "
done
own= first=
for d in /proc/[0-9]*; do
  stat_of $d
  set -f; set -- $s; set +f
  [ "$2" = 1 ] && [ -n "${20}" ] || continue
  if [ -z "$first" ] || [ "${20}" -lt "$first" ] || { [ "${20}" -eq "$first" ] && [ "${d#/proc/}" -lt "$own" ]; }; then first=${20}; own=${d#/proc/}; fi
done
keep="$keep$own "
n=0
while :; do
  for d in /proc/[0-9]*; do
    p=${d#/proc/}
    case $keep in *" $p "*) continue;; esac
    kill -KILL $p 2>/dev/null
  done
  for p in $keep; do kill -CONT $p 2>/dev/null; done
  want=0
  for p in $keep; do tasks_of $p; want=$((want+t)); done
  current_of || { echo "ngnomes-unsafe the container's count of its tasks (pids.current) cannot be read"; exit 3; }
  left=$((cur-want))
  if [ $left -le 0 ] || [ $n -ge 50 ]; then break; fi
  n=$((n+1))
  sleep 0.1
  kill -STOP -1 2>/dev/null
done
[ $left -lt 0 ] && left=0
echo "ngnomes-left $left"
"#;

/// What the step said: how many tasks it left, where it ran to its end
/// (status 0, within its time) and its whole output is the one line it
/// writes; why not, where it said it cannot hold, did not finish, or
/// another process wrote into its output (a survivor that writes there,
/// or kills the step after writing, makes no verdict).
pub fn ended_verdict(out: &CommandOutput) -> std::result::Result<usize, String> {
    let text = out.stdout.as_str();
    if let Some(why) = text.strip_prefix("ngnomes-unsafe ").and_then(|r| r.strip_suffix('\n')).filter(|r| !r.contains('\n')) {
        return Err(why.trim().to_string());
    }
    let Some(n) = text.strip_prefix("ngnomes-left ").and_then(|r| r.strip_suffix('\n')).filter(|r| !r.contains('\n')) else {
        return Err(if text.contains("ngnomes-") { format!("the step's output is not the one line it writes: something other than the step wrote there ({:?})", text.chars().take(200).collect::<String>()) } else { format!("the step did not finish: {}", out.describe().trim()) });
    };
    if !out.success() || out.timed_out {
        return Err(format!("the step did not end on its own: {}", out.describe().trim()));
    }
    n.trim().parse().map_err(|_| format!("the step's count `{}` is no number", n.trim()))
}

/// Whether `create` copies the project into the container: in copy mode,
/// for a spec that holds the tree.
pub fn copies_tree(cfg: &SandboxConfig, spec: &SandboxSpec) -> bool {
    cfg.mount == MountMode::Copy && spec.tree
}

/// Arguments for `docker exec` — pure.
pub fn exec_args(name: &str, workdir: &str, command: &str, opts: &ExecOptions) -> Vec<String> {
    let via_stdin = command.len() > STDIN_COMMAND_BYTES;
    let mut a: Vec<String> = vec!["exec".into()];
    if via_stdin {
        a.push("-i".into());
    }
    a.push("-w".into());
    a.push(match &opts.cwd {
        Some(c) if Path::new(c).is_absolute() => c.clone(),
        Some(c) => format!("{}/{}", workdir.trim_end_matches('/'), c),
        None => workdir.to_string(),
    });
    for (k, v) in &opts.env {
        a.push("-e".into());
        a.push(format!("{k}={v}"));
    }
    a.push(name.into());
    // coreutils timeout inside the container: SIGTERM at the limit, SIGKILL 10s later.
    a.push("timeout".into());
    a.push("-k".into());
    a.push("10".into());
    a.push(opts.timeout.as_secs().max(1).to_string());
    a.push("sh".into());
    if via_stdin {
        a.push("-s".into());
    } else {
        a.push("-c".into());
        a.push(command.into());
    }
    a
}

/// Whether a command's exit was the in-container `timeout` ending it at
/// the limit. GNU timeout exits 124; busybox timeout passes the child's
/// status through (143 = SIGTERM, 137 = SIGKILL). A command that runs a
/// `timeout` of its own exits 124 too, when its own bound ends what it
/// bounds, and a build can die of SIGTERM for another reason: it is the
/// limit only when the wall clock agrees, as the host backend and the test
/// double report it.
pub fn ran_out(exit_code: Option<i32>, duration_ms: u64, limit: Duration) -> bool {
    matches!(exit_code, Some(124) | Some(137) | Some(143)) && duration_ms >= limit.as_millis() as u64 * 9 / 10
}

/// Why a container is no longer there to run commands, read from `docker
/// inspect -f {{.State.Running}}`: the daemon could not be reached, the
/// container is gone, or it stopped. `None` while it runs. The client's own
/// failure comes back as an exit status (1 when it cannot reach the daemon
/// or find the container), which read as the command's would be a run that
/// built and was silent.
pub fn container_gone(inspect: &CommandOutput) -> Option<String> {
    if inspect.success() && inspect.stdout.trim() == "true" {
        return None;
    }
    let said = inspect.stderr.trim().lines().next().unwrap_or("").trim();
    Some(if inspect.success() { "the container is no longer running".to_string() } else if said.is_empty() { format!("docker could not say whether the container runs (exit status {:?})", inspect.exit_code) } else { format!("docker could not say whether the container runs: {said}") })
}

pub struct DockerSandbox {
    name: String,
    workdir: String,
    fresh: bool,
    destroyed: AtomicBool,
    /// The configuration's limits, which a field `limit` leaves unset is.
    defaults: ResourceLimits,
}

impl DockerSandbox {
    pub fn container_name(&self) -> &str {
        &self.name
    }
}

#[async_trait]
impl Sandbox for DockerSandbox {
    fn backend(&self) -> &str {
        "docker"
    }
    fn workdir(&self) -> &str {
        &self.workdir
    }
    fn allows_system_changes(&self) -> bool {
        true
    }
    fn fresh(&self) -> bool {
        self.fresh
    }

    async fn exec(&self, command: &str, opts: &ExecOptions) -> Result<CommandOutput> {
        let args = exec_args(&self.name, &self.workdir, command, opts);
        let stdin = (command.len() > STDIN_COMMAND_BYTES).then_some(command.as_bytes());
        // Backstop: the in-container `timeout` should fire first.
        let mut out = docker_with_stdin(&args, stdin, opts.timeout + Duration::from_secs(30), opts.capture).await?;
        out.command = command.to_string();
        // A command that failed may not have run at all: the client exits
        // 1 of its own when it cannot reach the daemon or find the
        // container. That is no exit of the command's, and is an error.
        if !out.success() {
            let inspect = docker(&["inspect".to_string(), "-f".to_string(), "{{.State.Running}}".to_string(), self.name.clone()], Duration::from_secs(60)).await?;
            if let Some(why) = container_gone(&inspect) {
                return Err(Error::Other(format!("`{}` did not run in container {}: {why} (the client said: {})", command.lines().next().unwrap_or(command), self.name, out.stderr.trim().lines().last().unwrap_or("nothing"))));
            }
        }
        if ran_out(out.exit_code, out.duration_ms, opts.timeout) {
            out.timed_out = true;
            if out.stderr.trim().is_empty() {
                out.stderr = format!("command exceeded its {}s timeout", opts.timeout.as_secs());
            }
        }
        Ok(out)
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let full = if Path::new(path).is_absolute() {
            path.to_string()
        } else {
            format!("{}/{}", self.workdir.trim_end_matches('/'), path)
        };
        let args: Vec<String> = vec!["exec".into(), self.name.clone(), "cat".into(), full.clone()];
        let child = tokio::process::Command::new("docker")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| Error::Other(format!("cannot run `docker`: {e}")))?;
        let out = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
            .await
            .map_err(|_| Error::Other(format!("reading {full} from container timed out")))?
            .map_err(|e| Error::Other(format!("reading {full} from container: {e}")))?;
        if !out.status.success() {
            return Err(Error::Other(format!(
                "reading {full} from container failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(out.stdout)
    }

    async fn snapshot(&self, tag: &str) -> Result<Option<String>> {
        let args: Vec<String> = vec![
            "commit".into(),
            "-m".into(),
            "nGnomes validated build environment".into(),
            "-c".into(),
            format!("LABEL {LABEL}=1"),
            self.name.clone(),
            tag.into(),
        ];
        let out = docker(&args, Duration::from_secs(30 * 60)).await?;
        if !out.success() {
            return Err(Error::Other(format!("docker commit failed: {}", out.stderr.trim())));
        }
        Ok(Some(tag.to_string()))
    }

    async fn limit(&self, limits: &ResourceLimits) -> Result<bool> {
        let held = resolved(&self.defaults, Some(limits));
        let args = update_args(&self.name, &held)?;
        // No flag: every field is the configured default, which the
        // container was created with.
        if args.len() == 2 {
            return Ok(true);
        }
        // What the container's commands wrote is written back first, so
        // that the kernel can reclaim it under a lower memory limit rather
        // than end the container's processes to meet it.
        self.exec("sync", &ExecOptions::timeout(300)).await?;
        let out = docker(&args, Duration::from_secs(120)).await?;
        if !out.success() {
            return Err(Error::Other(format!("docker update of container {} failed: {}", self.name, out.stderr.trim())));
        }
        // An update that ended the container is said here, not by the next command.
        let inspect = docker(&["inspect".to_string(), "-f".to_string(), "{{.State.Running}}".to_string(), self.name.clone()], Duration::from_secs(60)).await?;
        if let Some(why) = container_gone(&inspect) {
            return Err(Error::Other(format!("container {} did not outlast being held to memory `{}`, {} CPU(s) and {} process(es): {why}", self.name, held.memory, held.cpus, held.pids_limit)));
        }
        Ok(true)
    }

    async fn end_processes(&self) -> Result<bool> {
        let out = self.exec(&end_processes_script(), &ExecOptions::timeout(60)).await?;
        match ended_verdict(&out) {
            Ok(0) => Ok(true),
            Ok(n) => Err(Error::Other(format!("{n} task(s) of the processes container {}'s commands left outlived the step that ends them", self.name))),
            Err(why) => Err(Error::Other(format!("the step that ends what container {}'s commands left does not hold: {why}", self.name))),
        }
    }

    async fn destroy(&self) -> Result<()> {
        if self.destroyed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let args: Vec<String> = vec!["rm".into(), "-f".into(), self.name.clone()];
        let out = docker(&args, Duration::from_secs(120)).await?;
        if !out.success() {
            return Err(Error::Other(format!("docker rm failed: {}", out.stderr.trim())));
        }
        Ok(())
    }
}

impl Drop for DockerSandbox {
    fn drop(&mut self) {
        if !self.destroyed.swap(true, Ordering::SeqCst) {
            // Synchronous and best effort: a panic or early return must not
            // leave a container behind, and `docker rm -f` takes well under a
            // second.
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &self.name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[derive(Debug, Clone)]
pub struct DockerProvider {
    cfg: SandboxConfig,
}

impl DockerProvider {
    pub fn new(cfg: SandboxConfig) -> Self {
        Self { cfg }
    }

    /// Fail with an actionable message if the daemon is unreachable.
    pub async fn check_available() -> Result<()> {
        let args: Vec<String> = vec!["version".into(), "--format".into(), "{{.Server.Version}}".into()];
        let out = docker(&args, Duration::from_secs(20)).await?;
        if out.success() && !out.stdout.trim().is_empty() {
            return Ok(());
        }
        Err(Error::Other(format!(
            "Docker is not reachable: {}\n\
             Start the daemon (`sudo systemctl enable --now docker`) and make sure your user can use it \
             (`sudo usermod -aG docker $USER`, then re-login), or run with `--sandbox host` to execute \
             directly on this machine without isolation.",
            out.stderr.trim().lines().next().unwrap_or("unknown error")
        )))
    }
}

#[async_trait]
impl SandboxProvider for DockerProvider {
    fn backend(&self) -> SandboxBackend {
        SandboxBackend::Docker
    }

    async fn create(&self, spec: &SandboxSpec) -> Result<Arc<dyn Sandbox>> {
        if let Some(problem) = spec.scratch_problem() {
            return Err(Error::Other(problem));
        }
        Self::check_available().await?;
        let name = format!(
            "ngnomes-{}-{}",
            spec.label.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(24).collect::<String>(),
            &uuid::Uuid::new_v4().to_string()[..8]
        );
        let create = docker(&create_args(&self.cfg, spec, &name), Duration::from_secs(30 * 60)).await?;
        if !create.success() {
            return Err(Error::Other(format!("docker create failed: {}", create.stderr.trim())));
        }
        let sb = DockerSandbox {
            name: name.clone(),
            workdir: self.cfg.workdir.clone(),
            // A copied-in tree built from the base image has no prior output;
            // a reused snapshot or a bind mount may, and a container without
            // the tree has no copy at all.
            fresh: self.cfg.mount == MountMode::Copy && spec.image.is_none() && spec.tree,
            destroyed: AtomicBool::new(false),
            defaults: defaults(&self.cfg),
        };

        let start = docker(&["start".to_string(), name.clone()], Duration::from_secs(120)).await?;
        if !start.success() {
            let _ = sb.destroy().await;
            return Err(Error::Other(format!("docker start failed: {}", start.stderr.trim())));
        }

        if self.cfg.mount == MountMode::Copy || !spec.tree {
            // The work dir exists either way: commands run in it.
            let mkdir = ExecOptions::timeout(60).in_dir("/");
            let _ = sb.exec(&format!("mkdir -p {}", self.cfg.workdir), &mkdir).await?;
        }
        if copies_tree(&self.cfg, spec) {
            let src = format!("{}/.", spec.project_root.display());
            let dst = format!("{name}:{}", self.cfg.workdir);
            let cp = docker(&["cp".to_string(), src, dst], Duration::from_secs(60 * 60)).await?;
            if !cp.success() {
                let _ = sb.destroy().await;
                return Err(Error::Other(format!("docker cp of the project failed: {}", cp.stderr.trim())));
            }
        }
        Ok(Arc::new(sb))
    }

    async fn image_exists(&self, image: &str) -> Result<bool> {
        let args: Vec<String> = vec!["image".into(), "inspect".into(), "--format".into(), "{{.Id}}".into(), image.into()];
        Ok(docker(&args, Duration::from_secs(30)).await.map(|o| o.success()).unwrap_or(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn spec() -> SandboxSpec {
        SandboxSpec::new(PathBuf::from("/src/foo"), None, false, "foo")
    }

    #[test]
    fn create_args_encode_isolation_settings() {
        let cfg = SandboxConfig::default();
        let a = create_args(&cfg, &spec(), "ngnomes-foo-1");
        let s = a.join(" ");
        assert!(s.starts_with("create --name ngnomes-foo-1 --label ngnomes=1"));
        assert!(s.contains("--network none"));
        assert!(s.contains("--security-opt no-new-privileges"));
        assert!(s.contains("--memory 8g"));
        assert!(s.contains("--pids-limit 4096"));
        assert!(!s.contains("--cpus"), "0 cpus = unlimited");
        assert!(!s.contains(" -v "), "copy mode never bind-mounts the checkout");
        assert!(s.ends_with("ubuntu:24.04 sleep infinity"));
        // The step that ends leftover processes spares the init's oldest
        // child as the container's own command: an init is always run.
        assert!(s.contains(" --init "), "{s}");

        let cfg = SandboxConfig { mount: MountMode::Bind, cpus: 2.5, memory: String::new(), ..SandboxConfig::default() };
        let mut sp = spec();
        sp.network = true;
        sp.image = Some("ngnomes/foo:abc".into());
        let s = create_args(&cfg, &sp, "n").join(" ");
        assert!(s.contains("--network bridge"));
        assert!(s.contains("-v /src/foo:/work"));
        assert!(s.contains("--cpus 2.5"));
        assert!(!s.contains("--memory"));
        assert!(s.contains(" ngnomes/foo:abc sleep infinity"));

        let sp = spec().with_limits(crate::ResourceLimits { memory: "1g".into(), cpus: 1.0, pids_limit: 256 });
        let s = create_args(&SandboxConfig::default(), &sp, "n").join(" ");
        assert!(s.contains("--memory 1g") && s.contains("--cpus 1") && s.contains("--pids-limit 256"), "{s}");
    }

    /// Scratch space is a size-capped tmpfs nothing in can be executed,
    /// and a container without the tree is never given one: no copy, no
    /// bind mount.
    #[test]
    fn tmpfs_and_treeless_containers() {
        let cfg = SandboxConfig::default();
        let sp = spec().with_scratch("/fuzz", "256m").with_scratch("/tmp", "64m");
        assert_eq!(sp.scratch_problem(), None);
        let s = create_args(&cfg, &sp, "n").join(" ");
        assert!(s.contains("--tmpfs /fuzz:rw,nosuid,nodev,noexec,size=256m --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m"), "{s}");
        assert!(!create_args(&cfg, &spec(), "n").join(" ").contains("--tmpfs"), "none unless asked for");
        assert!(copies_tree(&cfg, &spec()));
        assert!(!copies_tree(&cfg, &spec().without_tree()), "copy mode: a container without the tree is never copied into");
        let bind = SandboxConfig { mount: MountMode::Bind, ..SandboxConfig::default() };
        assert!(create_args(&bind, &spec(), "n").join(" ").contains("-v /src/foo:/work"));
        assert!(!create_args(&bind, &spec().without_tree(), "n").join(" ").contains(" -v "), "bind mode: nor bound");
        assert!(!copies_tree(&bind, &spec()));
        for (path, size) in [("fuzz", "256m"), ("/fuzz:x", "1m"), ("/fuzz,ro", "1m"), ("/a/../etc", "1m"), ("/", "1m"), ("/fuzz", ""), ("/fuzz", "1t"), ("/fuzz", "m"), ("/fuzz", "64mm"), ("/fuzz", "1,uid=0")] {
            assert!(spec().with_scratch(path, size).scratch_problem().is_some(), "{path} {size}");
        }
        assert_eq!(spec().with_scratch("/fuzz", "1024").scratch_problem(), None);
    }

    #[test]
    fn only_the_limit_is_the_containers_timeout() {
        let limit = Duration::from_secs(60);
        assert!(ran_out(Some(124), 60_050, limit) && ran_out(Some(143), 60_010, limit) && ran_out(Some(137), 70_000, limit));
        assert!(!ran_out(Some(124), 10_053, limit), "the command's own `timeout 10` ended what it bounded");
        assert!(!ran_out(Some(143), 2_000, limit), "a SIGTERM from elsewhere");
        assert!(!ran_out(Some(0), 60_100, limit) && !ran_out(None, 60_100, limit));
    }

    /// A failed command is the command's only while its container runs:
    /// a client that cannot reach the daemon, or a container that is gone,
    /// exits 1 of its own, and a replay would read that as a silent run.
    #[test]
    fn a_failed_command_is_the_commands_only_while_its_container_runs() {
        let inspect = |code: Option<i32>, stdout: &str, stderr: &str| CommandOutput { command: "docker inspect".into(), exit_code: code, timed_out: code.is_none(), refused: false, stdout: stdout.into(), stderr: stderr.into(), duration_ms: 5 };
        assert_eq!(container_gone(&inspect(Some(0), "true\n", "")), None);
        let unreachable = container_gone(&inspect(Some(1), "", "failed to connect to the docker API at unix:///nonexistent; check if the path is correct and if the daemon is running: dial unix /nonexistent: connect: no such file or directory\n"));
        assert!(unreachable.as_deref().is_some_and(|w| w.contains("failed to connect to the docker API")), "{unreachable:?}");
        assert!(container_gone(&inspect(Some(1), "", "Error: No such object: ngnomes-upstream-check-1\n")).is_some_and(|w| w.contains("No such object")));
        assert_eq!(container_gone(&inspect(Some(0), "false\n", "")).as_deref(), Some("the container is no longer running"));
        assert!(container_gone(&inspect(None, "", "")).is_some(), "an inspect that did not answer says nothing of the command");
    }

    #[test]
    fn exec_args_wrap_in_timeout_and_resolve_cwd() {
        let mut opts = ExecOptions::timeout(90);
        opts.env.insert("CC".into(), "clang".into());
        let a = exec_args("n", "/work", "make -j8", &opts);
        assert_eq!(a, vec!["exec", "-w", "/work", "-e", "CC=clang", "n", "timeout", "-k", "10", "90", "sh", "-c", "make -j8"]);
        let a = exec_args("n", "/work", "ls", &ExecOptions::timeout(1).in_dir("src"));
        assert_eq!(a[2], "/work/src");
        let a = exec_args("n", "/work", "ls", &ExecOptions::timeout(1).in_dir("/tmp"));
        assert_eq!(a[2], "/tmp");
        // A command past the argument limit goes to `sh -s` on stdin.
        let long = "x".repeat(STDIN_COMMAND_BYTES + 1);
        let a = exec_args("n", "/work", &long, &ExecOptions::timeout(1));
        assert_eq!(a[1], "-i");
        assert_eq!(&a[a.len() - 2..], ["sh", "-s"]);
        assert!(!a.iter().any(|x| x.len() > STDIN_COMMAND_BYTES));
    }

    /// Memory sizes are read as `--memory` reads them (go-units'
    /// `RAMInBytes`), by 1024s: a space may part the number from its unit,
    /// and nothing else may stand around them.
    #[test]
    fn memory_sizes_are_read_as_docker_reads_them() {
        assert_eq!(memory_bytes("1g"), Some(1 << 30));
        assert_eq!(memory_bytes("512m"), Some(512 << 20));
        assert_eq!(memory_bytes("1.5GiB"), Some(3 << 29));
        assert_eq!(memory_bytes("2gb"), Some(2 << 30));
        assert_eq!(memory_bytes("1073741824"), Some(1 << 30));
        assert_eq!(memory_bytes("256 M"), Some(256 << 20));
        assert_eq!(memory_bytes("4k"), Some(4096));
        assert_eq!(memory_bytes("7b"), Some(7));
        assert_eq!(memory_bytes("1e9"), Some(1_000_000_000));
        assert_eq!(memory_bytes("+1g"), Some(1 << 30));
        assert_eq!(memory_bytes("0"), Some(0));
        for refused in [" 256 M ", "1g ", " 1g", "512Mi", "1gbb", "1bb", "1x", "", "g", "-1g", "0x10", "inf", "1.5.2g"] {
            assert_eq!(memory_bytes(refused), None, "{refused:?}");
        }
    }

    /// A running container is held to limits as one created with them is:
    /// memory with twice it in memory and swap, CPUs and processes, and a
    /// field left unset is the configuration's, as at creation. With every
    /// field unset there is nothing to update; a memory size of 0, which no
    /// update can give, is refused.
    #[test]
    fn a_container_is_limited_as_one_created_with_the_limits() {
        let cfg = SandboxConfig { memory: "8g".into(), cpus: 0.0, pids_limit: 4096, ..SandboxConfig::default() };
        let l = resolved(&defaults(&cfg), Some(&ResourceLimits { memory: "1g".into(), cpus: 1.0, pids_limit: 256 }));
        assert_eq!(update_args("c1", &l).unwrap(), ["update", "--memory", "1073741824", "--memory-swap", "2147483648", "--cpus", "1", "--pids-limit", "256", "c1"]);
        let unset = resolved(&defaults(&cfg), Some(&ResourceLimits { memory: String::new(), cpus: 0.0, pids_limit: 0 }));
        assert_eq!(unset, ResourceLimits { memory: "8g".into(), cpus: 0.0, pids_limit: 4096 });
        assert_eq!(update_args("c1", &unset).unwrap(), ["update", "--memory", "8589934592", "--memory-swap", "17179869184", "--pids-limit", "4096", "c1"], "no CPU limit set is the configuration's none");
        let none = ResourceLimits { memory: String::new(), cpus: 0.0, pids_limit: 0 };
        assert_eq!(update_args("c1", &resolved(&none, Some(&none))).unwrap(), ["update", "c1"], "nothing to update");
        assert!(update_args("c1", &ResourceLimits { memory: "lots".into(), cpus: 0.0, pids_limit: 0 }).is_err());
        assert!(update_args("c1", &ResourceLimits { memory: "0".into(), cpus: 0.0, pids_limit: 0 }).is_err_and(|e| e.to_string().contains("cannot lift")));
        // Creation reads the same resolution.
        let created = create_args(&cfg, &SandboxSpec::new(PathBuf::from("/p"), None, false, "x").with_limits(ResourceLimits { memory: String::new(), cpus: 2.0, pids_limit: 0 }), "n").join(" ");
        assert!(created.contains("--memory 8g") && created.contains("--cpus 2") && created.contains("--pids-limit 4096"), "{created}");
    }

    /// The step's verdict is its own only where it ran to its end and
    /// said once what it left: a second line, a status other than 0, a
    /// run cut short or a word that it cannot hold is no verdict.
    #[test]
    fn the_step_says_once_what_it_left_and_holds_only_where_it_can() {
        let out = |code: i32, stdout: &str| CommandOutput { command: String::new(), exit_code: Some(code), timed_out: false, refused: false, stdout: stdout.into(), stderr: String::new(), duration_ms: 10 };
        assert_eq!(ended_verdict(&out(0, "ngnomes-left 0\n")), Ok(0));
        assert_eq!(ended_verdict(&out(0, "ngnomes-left 3\n")), Ok(3));
        assert!(ended_verdict(&out(0, "sh: 1: Cannot fork\n")).is_err(), "a step that did not finish says nothing");
        // Anything but the one line the step writes was written by another process.
        for forged in ["noise\nngnomes-left 3\n", "ngnomes-left 0\nngnomes-left 2\n", "ngnomes-left 2\nngnomes-left 0\n", "ngnomes-left 0\nXngnomes-left 3\n", "ngnomes-left 0", "ngnomes-left 0\n\n"] {
            assert!(ended_verdict(&out(0, forged)).is_err(), "{forged:?}");
        }
        // A step killed after a leftover wrote its line.
        assert!(ended_verdict(&out(137, "ngnomes-left 0\n")).is_err());
        assert!(ended_verdict(&CommandOutput { timed_out: true, ..out(0, "ngnomes-left 0\n") }).is_err());
        assert!(ended_verdict(&out(3, "ngnomes-unsafe the kernel lets a process trace another (Yama ptrace_scope 0)\n")).is_err_and(|e| e.contains("ptrace_scope 0")));
        // The kernel's own safeguard is asked first, and its count of the
        // container's tasks must be there; the stop is the form every shell
        // takes (dash reads `-s STOP -1` as an illegal option), and its
        // failure is said.
        let script = end_processes_script();
        let yama = script.find("ancestry_only /proc/sys/kernel/yama/ptrace_scope ||").unwrap();
        let count = script.find("current_of || {").unwrap();
        let stop = script.find("kill -STOP -1 2>/dev/null || {").unwrap();
        assert!(yama < count && count < stop && !script.contains("kill -s"), "{script}");
        // What is left is the kernel's count of the container's tasks, against
        // the tasks of the processes the step spares, and while any is left
        // the step stops and kills again from a fresh list.
        assert!(END_PROCESSES.contains("left=$((cur-want))") && END_PROCESSES.contains("  kill -STOP -1 2>/dev/null\ndone"), "{script}");
        // Nothing of it forks before every process is killed, and the only
        // external command waits for the end.
        let before_kill = &script[..script.find("kill -KILL").unwrap()];
        // (Arithmetic, `$((…))`, runs in the shell.)
        assert!(!before_kill.replace("$((", "").contains("$(") && !before_kill.contains('`') && !before_kill.replace("||", "").contains('|'), "{before_kill}");
        assert_eq!(script.matches("sleep").count(), 1);
        // A name cannot glob its way into the fields.
        assert_eq!(script.matches("set -- $s").count(), script.matches("set -f; set -- $s; set +f").count());
    }

    /// Live, under busybox (alpine) and dash (ubuntu): what a command left
    /// running is ended, the container's own processes are not, and the
    /// process table is read as the kernel keeps it. The leftovers are a
    /// daemon in a session of its own, a hopper (each instance starts the
    /// next and ends, faster than one pass over the table, which only
    /// stopping every process at once catches), and a process whose name
    /// holds a parenthesis and a newline.
    #[tokio::test]
    async fn live_what_commands_left_running_is_ended() {
        if DockerProvider::check_available().await.is_err() {
            eprintln!("skipping live docker test: daemon not reachable");
            return;
        }
        for image in ["alpine:3.20", "ubuntu:24.04"] {
            let root = std::env::temp_dir().join(format!("ngnomes-docker-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let provider = DockerProvider::new(SandboxConfig { image: image.into(), ..SandboxConfig::default() });
            let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
            let sb = provider.create(&SandboxSpec::new(root.clone(), None, false, format!("ended-{run}")).with_limits(ResourceLimits { memory: "256m".into(), cpus: 1.0, pids_limit: 128 })).await.unwrap();
            let count = "n=0; for d in /proc/[0-9]*; do n=$((n+1)); done; echo $n";
            let quiet = sb.exec(count, &ExecOptions::timeout(30)).await.unwrap().stdout;
            // The step's own stop line stops every process, in this image's shell.
            let stop = END_PROCESSES.lines().find(|l| l.starts_with("kill -") && l.contains("STOP")).unwrap();
            let stopped = sb.exec(&format!("sleep 100 & p=$!; sleep 0.2; {stop}\nst=$(grep State /proc/$p/status); kill -CONT -1; kill -KILL $p; echo \"$st\""), &ExecOptions::timeout(30)).await.unwrap();
            assert!(stopped.stdout.contains("T (stopped)"), "{image}: {}", stopped.describe());
            // The table read as the kernel keeps it: a name that holds `) Z` and a newline.
            // `echo -n` writes the name in one go (busybox's `printf` writes it in pieces).
            let named = format!("{PROCESS_TABLE}n=') Z\nx'; ( echo -n \"$n\" > /proc/self/comm; while :; do sleep 1; done ) & p=$!; sleep 0.3; stat_of /proc/$p; set -f; set -- $s; set +f; echo \"state=$1 ppid=$2 me=$$\"; case $(cat /proc/$p/comm) in *') Z'*) echo named;; esac; kill $p");
            let read = sb.exec(&named, &ExecOptions::timeout(30)).await.unwrap();
            let me = read.stdout.split("me=").nth(1).and_then(|r| r.split_whitespace().next()).unwrap_or("?").to_string();
            assert!(read.stdout.contains(&format!("state=S ppid={me} ")) && read.stdout.contains("named"), "{image}: {}", read.describe());
            // Only Yama's tracing by ancestry, and nothing else, lets the step hold.
            let gate = sb.exec(&format!("{PROCESS_TABLE}for v in 0 1 2 3; do printf $v > /tmp/scope; ancestry_only /tmp/scope && echo \"$v:yes\" || echo \"$v:no\"; done; rm -f /tmp/scope; ancestry_only /tmp/scope && echo none:yes || echo none:no; current_of && echo \"count:$cur\""), &ExecOptions::timeout(30)).await.unwrap();
            assert!(gate.stdout.contains("0:no\n1:yes\n2:no\n3:no\nnone:no\ncount:"), "{image}: {}", gate.describe());
            // A session leader with many children and a job that ignores the
            // hang-up and forks. (Without a terminal the shell makes no job
            // group, so the kernel resumes nothing here: the next test makes
            // it resume a process.)
            let jobs = "setsid sh -c 'set -m; i=0; while [ $i -lt 40 ]; do sleep 1000 & i=$((i+1)); done; ( trap \"\" HUP; while :; do sleep 1000 & sleep 0.05; done ) & wait' </dev/null >/dev/null 2>&1 &";
            let left = sb.exec(&format!("{jobs} setsid sh -c 'while :; do sleep 1; done' </dev/null >/dev/null 2>&1 & printf 'sh /tmp/hop &\\n' > /tmp/hop; (sh /tmp/hop </dev/null >/dev/null 2>&1 &); n=') Z\nx'; ( echo -n \"$n\" > /proc/self/comm; exec </dev/null >/dev/null 2>&1; while :; do sleep 1; done ) & sleep 0.8; echo started"), &ExecOptions::timeout(30)).await.unwrap();
            assert!(left.success(), "{image}: {}", left.describe());
            let busy = sb.exec(count, &ExecOptions::timeout(30)).await.unwrap().stdout;
            assert!(busy.trim().parse::<u32>().unwrap() > quiet.trim().parse::<u32>().unwrap(), "{image}: {quiet} then {busy}");
            assert!(sb.end_processes().await.unwrap(), "{image}");
            let after = sb.exec("for d in /proc/[0-9]*; do tr '\\0' ' ' < $d/cmdline; echo; done", &ExecOptions::timeout(30)).await.unwrap();
            assert!(after.success() && !after.stdout.contains("while :") && !after.stdout.contains("/tmp/hop") && !after.stdout.contains("sleep 1000") && after.stdout.contains("sleep infinity"), "{image}: {}", after.stdout);
            assert_eq!(sb.exec(count, &ExecOptions::timeout(30)).await.unwrap().stdout, quiet, "{image}: as many processes as before anything was left");
            sb.destroy().await.unwrap();
            std::fs::remove_dir_all(&root).ok();
        }
    }

    /// Live, under ubuntu (setpriv and perl): a process the kernel resumes
    /// after the step has stopped everything is ended with what it starts.
    /// Its parent, killed first in the step's list (every pid is made the
    /// same width, so the glob's order is the pids'), sends it SIGCONT as it
    /// dies (`--pdeathsig CONT`); it then starts three processes that the
    /// list does not hold, each of which leaves a mark. The step stops and
    /// kills again from a fresh list, so nothing is left; with one pass
    /// alone the three would outlive it. The child must run before the step
    /// reaches it in the list, so the container has a second CPU and the
    /// scenario is made again, up to three times, until the marks show the
    /// kernel resumed it in time; every attempt must end everything.
    #[tokio::test]
    async fn live_a_process_the_kernel_resumes_during_the_step_is_ended() {
        if DockerProvider::check_available().await.is_err() {
            eprintln!("skipping live docker test: daemon not reachable");
            return;
        }
        let root = std::env::temp_dir().join(format!("ngnomes-docker-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let provider = DockerProvider::new(SandboxConfig { image: "ubuntu:24.04".into(), ..SandboxConfig::default() });
        let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let sb = provider.create(&SandboxSpec::new(root.clone(), None, false, format!("resumed-{run}")).with_limits(ResourceLimits { memory: "256m".into(), cpus: 2.0, pids_limit: 512 })).await.unwrap();
        let count = "n=0; for d in /proc/[0-9]*; do n=$((n+1)); done; echo $n";
        let quiet = sb.exec(count, &ExecOptions::timeout(30)).await.unwrap().stdout;
        let scenario = r#"while [ "$(sh -c 'echo $$')" -lt 300 ]; do :; done
rm -f /tmp/resumed-* /tmp/ready
setsid sh -c '
  i=0; while [ $i -lt 120 ]; do sleep 1000 & i=$((i+1)); done
  setpriv --pdeathsig CONT perl -e '"'"'
    $SIG{HUP} = "IGNORE";
    $SIG{CONT} = sub { for (1..3) { if (!fork) { open(my $f, ">", "/tmp/resumed-$$"); close $f; sleep 1000 while 1; } } };
    open(my $r, ">", "/tmp/ready"); close $r;
    sleep 1000 while 1;
  '"'"' &
  wait
' </dev/null >/dev/null 2>&1 &
i=0; while [ ! -e /tmp/ready ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
[ -e /tmp/ready ] && echo ready"#;
        let mut resumed = false;
        for attempt in 1..=3 {
            let made = sb.exec(scenario, &ExecOptions::timeout(60)).await.unwrap();
            assert!(made.stdout.contains("ready"), "{}", made.describe());
            assert!(sb.end_processes().await.unwrap(), "attempt {attempt}");
            assert_eq!(sb.exec(count, &ExecOptions::timeout(30)).await.unwrap().stdout, quiet, "attempt {attempt}: as many processes as before anything was left");
            // The kernel did resume it, and it did start what the first list did not hold.
            let marks = sb.exec("ls /tmp/resumed-* 2>/dev/null | wc -l", &ExecOptions::timeout(30)).await.unwrap().stdout;
            if marks.trim() == "3" {
                resumed = true;
                break;
            }
        }
        assert!(resumed, "in three attempts the kernel never resumed the child before the step reached it");
        sb.destroy().await.unwrap();
        std::fs::remove_dir_all(&root).ok();
    }

    /// Live: a container created under the configuration's limits and then
    /// held to a reproducer's is held as one created with them is, in its
    /// cgroup (processes, memory, swap, CPU) and in its settings.
    #[tokio::test]
    async fn live_a_running_container_is_held_to_new_limits() {
        if DockerProvider::check_available().await.is_err() {
            eprintln!("skipping live docker test: daemon not reachable");
            return;
        }
        let root = std::env::temp_dir().join(format!("ngnomes-docker-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let cfg = SandboxConfig { image: "alpine:3.20".into(), memory: "2g".into(), cpus: 0.0, pids_limit: 4096, ..SandboxConfig::default() };
        let provider = DockerProvider::new(cfg);
        let limits = ResourceLimits { memory: "256m".into(), cpus: 1.0, pids_limit: 64 };
        // Labels of this run alone: another test process may run the same test.
        let run = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let (made_label, held_label) = (format!("limits-made-{run}"), format!("limits-held-{run}"));
        let made = provider.create(&SandboxSpec::new(root.clone(), None, false, made_label.clone()).with_limits(limits.clone())).await.unwrap();
        let held = provider.create(&SandboxSpec::new(root.clone(), None, false, held_label.clone())).await.unwrap();
        assert!(held.limit(&limits).await.unwrap());
        let cgroup = |sb: &Arc<dyn Sandbox>| {
            let sb = Arc::clone(sb);
            async move { sb.exec("cat /sys/fs/cgroup/pids.max /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max /sys/fs/cgroup/cpu.max", &ExecOptions::timeout(30)).await.unwrap() }
        };
        let (a, b) = (cgroup(&made).await, cgroup(&held).await);
        if a.success() && b.success() {
            assert_eq!(a.stdout, b.stdout, "the cgroup of a container held to the limits is that of one created with them");
            assert!(b.stdout.starts_with("64\n268435456\n268435456\n100000 100000"), "{}", b.stdout);
        } else {
            eprintln!("the cgroup's files cannot be read here (cgroup v1, or the host's namespace): only the settings are compared");
        }
        let settings = |label: String| async move {
            let ps = docker(&["ps".to_string(), "-q".to_string(), "--no-trunc".to_string(), "--filter".to_string(), format!("label={LABEL}.project={label}")], Duration::from_secs(60)).await.unwrap();
            let ids: Vec<String> = ps.stdout.lines().map(str::to_string).collect();
            assert!(ps.success() && ids.len() == 1, "one container of {label}: {}", ps.describe());
            let inspect = docker(&["inspect".to_string(), "-f".to_string(), "{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.NanoCpus}} {{.HostConfig.PidsLimit}}".to_string(), ids[0].clone()], Duration::from_secs(60)).await.unwrap();
            assert!(inspect.success() && !inspect.stdout.trim().is_empty(), "{}", inspect.describe());
            inspect.stdout
        };
        assert_eq!(settings(made_label).await, settings(held_label).await, "and so are its settings");
        made.destroy().await.unwrap();
        held.destroy().await.unwrap();
        std::fs::remove_dir_all(&root).ok();
    }

    /// Live test: runs only when a Docker daemon is reachable.
    #[tokio::test]
    async fn live_container_round_trip() {
        if DockerProvider::check_available().await.is_err() {
            eprintln!("skipping live docker test: daemon not reachable");
            return;
        }
        let root = std::env::temp_dir().join(format!("ngnomes-docker-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("hello.txt"), "hi from host").unwrap();
        let cfg = SandboxConfig { image: "alpine:3.20".into(), memory: "256m".into(), ..SandboxConfig::default() };
        let provider = DockerProvider::new(cfg);
        let sb = provider
            .create(&SandboxSpec::new(root.clone(), None, false, "test"))
            .await
            .unwrap();
        let out = sb.exec("cat hello.txt && echo changed > hello.txt", &ExecOptions::timeout(30)).await.unwrap();
        assert!(out.success(), "{}", out.describe());
        assert_eq!(out.stdout.trim(), "hi from host");
        assert_eq!(std::fs::read_to_string(root.join("hello.txt")).unwrap(), "hi from host", "copy mode: host untouched");
        assert_eq!(sb.read_file("hello.txt").await.unwrap(), b"changed\n");
        let t = sb.exec("sleep 30", &ExecOptions::timeout(1)).await.unwrap();
        assert!(t.timed_out, "{}", t.describe());
        // A heredoc writing a 300 KB file is one shell argument past the
        // kernel's limit; it must go through stdin and still work.
        let big = "0123456789abcdef\n".repeat(300 * 1024 / 17);
        let script = format!("cat > big.txt <<'NGNOMES_EOF'\n{big}NGNOMES_EOF\nwc -c < big.txt");
        assert!(script.len() > STDIN_COMMAND_BYTES);
        let w = sb.exec(&script, &ExecOptions::timeout(30)).await.unwrap();
        assert!(w.success(), "{}", w.describe());
        assert_eq!(w.stdout.trim(), big.len().to_string());
        assert_eq!(sb.read_file("big.txt").await.unwrap(), big.as_bytes());
        let net = sb.exec("wget -q -T 3 -O /dev/null http://example.com", &ExecOptions::timeout(15)).await.unwrap();
        assert!(!net.success(), "network must be off");
        let tag = format!("ngnomes/test:{}", &uuid::Uuid::new_v4().to_string()[..8]);
        assert_eq!(sb.snapshot(&tag).await.unwrap().as_deref(), Some(tag.as_str()));
        assert!(provider.image_exists(&tag).await.unwrap());
        sb.destroy().await.unwrap();
        let _ = docker(&["rmi".to_string(), tag], Duration::from_secs(60)).await;
        std::fs::remove_dir_all(&root).ok();
    }
}
