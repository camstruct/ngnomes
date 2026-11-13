//! The few host commands publishing needs (`git`, and the forge client
//! for a fork). They run on the host because that is where the
//! operator's credentials are, and only ever in the private clone under
//! the data directory. Every command line is built by code, argument by
//! argument, without a shell; nothing a model wrote is executed.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

pub trait Runner: Send + Sync {
    fn run(&self, cwd: &Path, argv: &[&str], stdin: Option<&str>, env: &[(&str, &str)]) -> Result<Output, String>;
}

pub struct HostRunner;

impl Runner for HostRunner {
    fn run(&self, cwd: &Path, argv: &[&str], stdin: Option<&str>, env: &[(&str, &str)]) -> Result<Output, String> {
        let (program, args) = argv.split_first().ok_or("empty command")?;
        let mut cmd = Command::new(program);
        // Never stop to ask for a password: a push that needs one fails.
        cmd.args(args).current_dir(cwd).env("GIT_TERMINAL_PROMPT", "0").stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().map_err(|e| format!("cannot run `{program}`: {e}"))?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(text.as_bytes()).map_err(|e| format!("`{program}`: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| format!("`{program}`: {e}"))?;
        Ok(Output { code: out.status.code(), stdout: String::from_utf8_lossy(&out.stdout).into_owned(), stderr: String::from_utf8_lossy(&out.stderr).into_owned() })
    }
}

/// Run git and return its stdout, or its complaint.
pub fn git(runner: &dyn Runner, cwd: &Path, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    let mut argv = vec!["git"];
    argv.extend_from_slice(args);
    let out = runner.run(cwd, &argv, stdin, &[])?;
    if out.ok() {
        Ok(out.stdout)
    } else {
        Err(format!("git {}: {}", args.iter().take(3).cloned().collect::<Vec<_>>().join(" "), if out.stderr.trim().is_empty() { out.stdout.trim() } else { out.stderr.trim() }))
    }
}
