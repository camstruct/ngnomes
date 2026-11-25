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
use crate::{ExecOptions, Sandbox, SandboxProvider, SandboxSpec};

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
    let memory = spec.limits.as_ref().map(|l| l.memory.clone()).filter(|m| !m.trim().is_empty()).unwrap_or_else(|| cfg.memory.clone());
    let cpus = spec.limits.as_ref().map(|l| l.cpus).filter(|c| *c > 0.0).unwrap_or(cfg.cpus);
    let pids = spec.limits.as_ref().map(|l| l.pids_limit).filter(|p| *p > 0).unwrap_or(cfg.pids_limit);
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
