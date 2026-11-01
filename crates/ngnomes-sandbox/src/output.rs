//! Captured command output.

use serde::{Deserialize, Serialize};

/// Keep at most this many bytes of each stream (the tail: that is where the
/// error usually is).
pub const CAPTURE_LIMIT: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandOutput {
    pub command: String,
    /// `None` when the process was killed by a signal.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    /// The sandbox refused to run the command (host backend, system change).
    pub refused: bool,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out && !self.refused
    }

    pub fn refused(command: &str, reason: String) -> Self {
        Self {
            command: command.to_string(),
            exit_code: Some(126),
            timed_out: false,
            refused: true,
            stdout: String::new(),
            stderr: format!("refused: {reason}"),
            duration_ms: 0,
        }
    }

    /// A compact description for prompts and logs.
    pub fn describe(&self) -> String {
        let status = if self.refused {
            "refused".to_string()
        } else if self.timed_out {
            "timed out".to_string()
        } else {
            match self.exit_code {
                Some(c) => format!("exit code {c}"),
                None => "killed by signal".to_string(),
            }
        };
        let mut s = format!("$ {}\n[{status}, {} ms]\n", self.command, self.duration_ms);
        if !self.stdout.trim().is_empty() {
            s.push_str("--- stdout (tail) ---\n");
            s.push_str(self.stdout.trim_end());
            s.push('\n');
        }
        if !self.stderr.trim().is_empty() {
            s.push_str("--- stderr (tail) ---\n");
            s.push_str(self.stderr.trim_end());
            s.push('\n');
        }
        s
    }
}

/// Keep the last `limit` bytes of `bytes` as lossy UTF-8.
pub fn tail(bytes: &[u8], limit: usize) -> String {
    if bytes.len() <= limit {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut start = bytes.len() - limit;
    while start < bytes.len() && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    format!("…[{} bytes truncated]\n{}", start, String::from_utf8_lossy(&bytes[start..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_keeps_the_end_and_respects_utf8() {
        let s = "aaaa€bbbb".as_bytes();
        let t = tail(s, 5);
        assert!(t.ends_with("bbbb"));
        assert!(t.contains("truncated"));
        assert_eq!(tail(b"short", 100), "short");
    }

    #[test]
    fn refused_output_is_a_failure_with_context() {
        let o = CommandOutput::refused("sudo x", "no".into());
        assert!(!o.success());
        assert!(o.describe().contains("refused"));
    }
}
