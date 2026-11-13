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

/// Shorten prose meant for a reader to at most `max` characters, ending
/// on a whole sentence where one ends in the second half, on a whole
/// word otherwise. Unlike [`cap`], which marks a cut for a model, the
/// result carries no marker beyond an ellipsis after a cut word.
pub fn clip(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max).collect();
    let sentence = cut.char_indices().filter(|(i, c)| matches!(c, '.' | '!' | '?') && cut[i + c.len_utf8()..].chars().next().map(|n| n.is_whitespace()).unwrap_or(true)).map(|(i, c)| i + c.len_utf8()).next_back();
    match sentence {
        Some(end) if end * 2 >= cut.len() => cut[..end].to_string(),
        _ => format!("{}…", cut[..cut.rfind(char::is_whitespace).unwrap_or(cut.len())].trim_end_matches([',', ';', ':', ' '])),
    }
}

/// Cut a string to at most `max` chars, keeping the head, with a marker.
/// For text a model reads; text a person reads goes through [`clip`].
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

#[cfg(test)]
mod clip_tests {
    use super::clip;

    #[test]
    fn prose_is_cut_on_a_sentence_or_a_word_without_a_marker() {
        assert_eq!(clip("  Short text.  ", 40), "Short text.");
        assert_eq!(clip("The anchor is stale. It points at a freed node. The next call reads it and more follows here.", 60), "The anchor is stale. It points at a freed node.");
        assert_eq!(clip("One. Then a very long sentence that never seems to come to an end at all", 50), "One. Then a very long sentence that never seems…");
        assert_eq!(clip("version 1.2.3 of the library, which is long enough to be cut somewhere", 30), "version 1.2.3 of the library…");
        assert!(!clip(&"word ".repeat(400), 100).contains("truncated"));
    }
}
