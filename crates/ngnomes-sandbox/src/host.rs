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
        let result = tokio::time::timeout(opts.timeout, child.wait_with_output()).await;
        let duration_ms = started.elapsed().as_millis() as u64;
        Ok(match result {
            Ok(out) => {
                let out = out.map_err(|e| Error::Other(format!("waiting for `{command}`: {e}")))?;
                CommandOutput {
                    command: command.to_string(),
                    exit_code: out.status.code(),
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

    async fn destroy(&self) -> Result<()> {
        Ok(())
    }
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
