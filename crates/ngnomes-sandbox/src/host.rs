//! Host backend: commands run directly on the operator's machine.
//!
//! Opt-in only (`sandbox.backend = "host"` / `--sandbox host`). No isolation,
//! no package installation, builds happen in the real checkout.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use ngnomes_core::config::SandboxBackend;
use ngnomes_core::error::{Error, Result};

use crate::guard::system_change;
use crate::output::{tail, CommandOutput};
use crate::{ExecOptions, Sandbox, SandboxProvider, SandboxSpec};

#[derive(Debug, Clone)]
pub struct HostSandbox {
    root: PathBuf,
    workdir: String,
}

impl HostSandbox {
    pub fn new(root: &Path) -> Self {
        Self { root: root.to_path_buf(), workdir: root.to_string_lossy().to_string() }
    }

    fn resolve(&self, path: &str) -> PathBuf {
        let p = Path::new(path);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.root.join(p)
        }
    }
}

#[async_trait]
impl Sandbox for HostSandbox {
    fn backend(&self) -> &str {
        "host"
    }
    fn workdir(&self) -> &str {
        &self.workdir
    }
    fn allows_system_changes(&self) -> bool {
        false
    }
    fn fresh(&self) -> bool {
        false
    }

    async fn exec(&self, command: &str, opts: &ExecOptions) -> Result<CommandOutput> {
        if let Some(reason) = system_change(command) {
            return Ok(CommandOutput::refused(command, reason));
        }
        let cwd = opts.cwd.as_ref().map(|c| self.resolve(c)).unwrap_or_else(|| self.root.clone());
        let started = Instant::now();
        // Past the argument limit the script goes to `sh -s` on stdin.
        let via_stdin = command.len() > crate::docker::STDIN_COMMAND_BYTES;
        let mut cmd = tokio::process::Command::new("sh");
        if via_stdin {
            cmd.arg("-s");
        } else {
            cmd.arg("-c").arg(command);
        }
        cmd.current_dir(&cwd)
            .envs(&opts.env)
            .stdin(if via_stdin { std::process::Stdio::piped() } else { std::process::Stdio::null() })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| Error::Other(format!("spawning `{command}` in {}: {e}", cwd.display())))?;
        if via_stdin {
            if let Some(mut pipe) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let bytes = command.as_bytes().to_vec();
                tokio::spawn(async move {
                    let _ = pipe.write_all(&bytes).await;
                    let _ = pipe.shutdown().await;
                });
            }
        }
        // At the limit everything the command started ends with it, as the
        // in-container `timeout` of the Docker backend ends the command's
        // process group: read while the shell lives, then the shell.
        let root = child.id();
        let result = {
            let wait = child.wait_with_output();
            tokio::pin!(wait);
            tokio::select! {
                out = &mut wait => Ok(out),
                _ = tokio::time::sleep(opts.timeout) => {
                    if let Some(root) = root {
                        end(&descendants(root));
                    }
                    Err(())
                }
            }
            // The shell ends here, with its future (`kill_on_drop`).
        };
        let duration_ms = started.elapsed().as_millis() as u64;
        Ok(match result {
            Ok(out) => {
                let out = out.map_err(|e| Error::Other(format!("waiting for `{command}`: {e}")))?;
                CommandOutput {
                    command: command.to_string(),
                    exit_code: exit_status(out.status),
                    timed_out: false,
                    refused: false,
                    stdout: tail(&out.stdout, opts.capture),
                    stderr: tail(&out.stderr, opts.capture),
                    duration_ms,
                }
            }
            Err(_) => CommandOutput {
                command: command.to_string(),
                exit_code: None,
                timed_out: true,
                refused: false,
                stdout: String::new(),
                stderr: format!("command exceeded its {}s timeout", opts.timeout.as_secs()),
                duration_ms,
            },
        })
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let path = self.resolve(path);
        Ok(tokio::task::spawn_blocking(move || std::fs::read(path))
            .await
            .map_err(|e| Error::Other(format!("read task failed: {e}")))??)
    }

    async fn snapshot(&self, _tag: &str) -> Result<Option<String>> {
        Ok(None)
    }

    /// The host backend holds commands to no limits, at creation or after.
    async fn limit(&self, _limits: &crate::ResourceLimits) -> Result<bool> {
        Ok(false)
    }

    /// The host's processes are the user's own: none is ended here, and a
    /// process a command left outlives it.
    async fn end_processes(&self) -> Result<bool> {
        Ok(false)
    }

    async fn destroy(&self) -> Result<()> {
        Ok(())
    }
}

/// Every process descended from `root`, by the parent each one's
/// `/proc/PID/stat` names. Empty where there is no `/proc`.
fn descendants(root: u32) -> Vec<u32> {
    let parent = |pid: u32| -> Option<u32> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat[stat.rfind(')')? + 1..].split_whitespace().nth(1)?.parse().ok()
    };
    let pids: Vec<(u32, u32)> = std::fs::read_dir("/proc").map(|d| d.filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok()).filter_map(|pid| Some((pid, parent(pid)?))).collect()).unwrap_or_default();
    let mut out: Vec<u32> = Vec::new();
    let mut frontier = vec![root];
    while let Some(p) = frontier.pop() {
        let children: Vec<u32> = pids.iter().filter(|(c, pp)| *pp == p && !out.contains(c)).map(|(c, _)| *c).collect();
        out.extend(&children);
        frontier.extend(children);
    }
    out
}

/// End processes at once: the limit has passed.
fn end(pids: &[u32]) {
    if pids.is_empty() {
        return;
    }
    let _ = std::process::Command::new("kill").arg("-KILL").args(pids.iter().map(u32::to_string)).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
}

#[derive(Debug, Default, Clone, Copy)]
pub struct HostProvider;

#[async_trait]
impl SandboxProvider for HostProvider {
    fn backend(&self) -> SandboxBackend {
        SandboxBackend::Host
    }
    /// The checkout itself: there is no copy to leave out (`tree`) and no
    /// container to mount scratch space into (`scratch`).
    async fn create(&self, spec: &SandboxSpec) -> Result<Arc<dyn Sandbox>> {
        Ok(Arc::new(HostSandbox::new(&spec.project_root)))
    }
    async fn image_exists(&self, _image: &str) -> Result<bool> {
        Ok(false)
    }
}

/// A command's exit status as a shell reports it: its own, or 128 plus
/// the signal that ended it, as the Docker backend's in-container
/// `timeout` passes on what its shell reported. A shell that ran the
/// command as itself (`sh -c` of one simple command) died of the signal
/// with it and left no status of its own.
fn exit_status(status: std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.code().or_else(|| status.signal().map(|s| 128 + s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn sb() -> HostSandbox {
        HostSandbox::new(&std::env::temp_dir())
    }

    #[tokio::test]
    async fn captures_status_streams_and_cwd() {
        let out = sb().exec("echo out; echo err >&2; pwd; exit 3", &ExecOptions::timeout(5)).await.unwrap();
        assert_eq!(out.exit_code, Some(3));
        assert!(!out.success());
        assert!(out.stdout.starts_with("out\n"));
        assert_eq!(out.stderr.trim(), "err");
        let pwd = out.stdout.lines().nth(1).unwrap();
        assert_eq!(PathBuf::from(pwd).canonicalize().unwrap(), std::env::temp_dir().canonicalize().unwrap());
        assert!(out.describe().contains("exit code 3"));
    }

    #[tokio::test]
    async fn env_and_timeout_apply() {
        let mut opts = ExecOptions::timeout(5);
        opts.env.insert("NGNOMES_X".into(), "42".into());
        let out = sb().exec("echo $NGNOMES_X", &opts).await.unwrap();
        assert_eq!(out.stdout.trim(), "42");

        let started = Instant::now();
        let opts = ExecOptions { timeout: Duration::from_millis(300), ..ExecOptions::timeout(1) };
        let out = sb().exec("sleep 10", &opts).await.unwrap();
        assert!(out.timed_out && !out.success());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// The limit ends what the command started, not the shell alone, as
    /// the Docker backend's in-container `timeout` ends its process group;
    /// and a command's own `timeout` ending what it bounds is no timeout of
    /// the sandbox's, in either backend.
    #[tokio::test]
    async fn the_limit_ends_what_the_command_started_and_only_it_is_a_timeout() {
        let dir = std::env::temp_dir().join(format!("ngnomes-host-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let sb = HostSandbox::new(&dir);
        let out = sb.exec("sleep 30 & echo $! > started; sleep 30; echo never", &ExecOptions::timeout(1)).await.unwrap();
        assert!(out.timed_out && !out.stdout.contains("never"));
        let pid: u32 = std::fs::read_to_string(dir.join("started")).unwrap().trim().parse().unwrap();
        let gone = || std::fs::read_to_string(format!("/proc/{pid}/stat")).map(|s| s[s.rfind(')').unwrap() + 2..].starts_with('Z')).unwrap_or(true);
        let mut waited = 0;
        while !gone() && waited < 50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            waited += 1;
        }
        assert!(gone(), "the background process the command started outlived the limit");
        let own = sb.exec("timeout 1 sleep 5", &ExecOptions::timeout(10)).await.unwrap();
        assert!(!own.timed_out && own.exit_code == Some(124), "{}", own.describe());
        assert!(!crate::docker::ran_out(own.exit_code, own.duration_ms, Duration::from_secs(10)), "the Docker backend reads it the same way");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A command a signal ended reports 128 plus the signal, as a shell
    /// does, whether the shell or the program it ran as itself died of it.
    #[tokio::test]
    async fn a_command_a_signal_ended_reports_the_signal_as_a_shell_does() {
        let killed = sb().exec("kill -9 $$", &ExecOptions::timeout(5)).await.unwrap();
        assert_eq!(killed.exit_code, Some(137), "{}", killed.describe());
        let piped = sb().exec("sleep 5 & kill -PIPE $!; wait $!", &ExecOptions::timeout(5)).await.unwrap();
        assert_eq!(piped.exit_code, Some(141), "{}", piped.describe());
    }

    #[tokio::test]
    async fn refuses_system_changes_and_cannot_snapshot() {
        let out = sb().exec("sudo apt-get install -y cmake", &ExecOptions::timeout(5)).await.unwrap();
        assert!(out.refused && !out.success());
        assert!(out.stderr.contains("docker backend"));
        assert!(sb().snapshot("x").await.unwrap().is_none());
        assert!(!sb().allows_system_changes());
    }

    #[tokio::test]
    async fn reads_files_relative_to_the_root() {
        let dir = std::env::temp_dir().join(format!("ngnomes-host-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), "hello").unwrap();
        let sb = HostSandbox::new(&dir);
        assert_eq!(sb.read_file("f.txt").await.unwrap(), b"hello");
        assert!(sb.read_file("missing").await.is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
