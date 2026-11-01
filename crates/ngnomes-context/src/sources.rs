//! Read-only access to source text, cached per layer run.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ngnomes_core::domain::FunctionRecord;

pub struct SourceCache {
    root: PathBuf,
    files: Mutex<HashMap<PathBuf, Arc<String>>>,
}

impl SourceCache {
    pub fn new(root: PathBuf) -> Self {
        Self { root, files: Mutex::new(HashMap::new()) }
    }

    pub fn file(&self, rel: &Path) -> Arc<String> {
        if let Some(s) = self.files.lock().unwrap().get(rel) {
            return Arc::clone(s);
        }
        let text = std::fs::read(self.root.join(rel)).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let arc = Arc::new(text);
        self.files.lock().unwrap().insert(rel.to_path_buf(), Arc::clone(&arc));
        arc
    }

    /// Lines `[line_start, line_end]` of a file, 1-based inclusive.
    pub fn span(&self, rel: &Path, line_start: u32, line_end: u32) -> String {
        let text = self.file(rel);
        text.lines()
            .skip(line_start.saturating_sub(1) as usize)
            .take((line_end.saturating_sub(line_start) + 1) as usize)
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn function(&self, f: &FunctionRecord) -> String {
        self.span(&f.file, f.line_start, f.line_end)
    }
}

/// Cut a string to at most `max` chars, keeping the head, with a marker.
pub fn cap(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max).collect();
    format!("{cut}\n…[truncated: {} more chars]", s.chars().count() - max)
}

/// Deserialize a string that a model may have returned as a list of
/// strings (joined with "; ") or as some other scalar.
pub fn flex_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    use serde::Deserialize;
    let v = serde_json::Value::deserialize(d)?;
    Ok(match v {
        serde_json::Value::String(s) => s,
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|i| match i {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join("; "),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    })
}

/// Deserialize a list that a model may have returned as a single string.
pub fn flex_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    use serde::Deserialize;
    let v = serde_json::Value::deserialize(d)?;
    Ok(match v {
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|i| match i {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            })
            .filter(|s| !s.trim().is_empty())
            .collect(),
        serde_json::Value::String(s) if !s.trim().is_empty() => vec![s],
        _ => vec![],
    })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}
