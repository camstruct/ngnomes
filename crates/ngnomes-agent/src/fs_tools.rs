//! Read-only file tools over a project checkout, shared by every agent
//! that needs to look at source: confined to the root, secret-looking
//! files denied, outputs bounded.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_core::domain::SourceInventory;
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use serde_json::{json, Value};

use crate::{Tool, ToolResult};

// ---- path confinement ------------------------------------------------------

const SECRET_MARKERS: &[&str] = &[".env", ".pem", ".key", "id_rsa", "id_ed25519", ".p12", ".pfx", "credentials", ".netrc", ".npmrc", ".pypirc", "secrets"];

fn looks_secret(rel: &Path) -> bool {
    rel.components().any(|c| {
        let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        SECRET_MARKERS.iter().any(|m| s == m.trim_start_matches('.') || s.ends_with(m) || s.starts_with(m))
    })
}

/// Resolve a model-supplied path under `root`, refusing escapes and secrets.
pub fn confine(root: &Path, requested: &str) -> std::result::Result<(PathBuf, PathBuf), String> {
    let req = Path::new(requested.trim());
    if req.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("path `{requested}` must not contain `..`"));
    }
    let rel: PathBuf = if req.is_absolute() {
        req.strip_prefix(root).map(|p| p.to_path_buf()).map_err(|_| format!("path `{requested}` is outside the project root"))?
    } else {
        req.to_path_buf()
    };
    let rel = if rel.as_os_str().is_empty() { PathBuf::from(".") } else { rel };
    if looks_secret(&rel) {
        return Err(format!("path `{requested}` looks like a secret and will not be read"));
    }
    let full = root.join(&rel);
    let canon_root = root.canonicalize().map_err(|e| format!("project root: {e}"))?;
    let canon = full.canonicalize().map_err(|e| format!("`{requested}`: {e}"))?;
    if !canon.starts_with(&canon_root) {
        return Err(format!("path `{requested}` resolves outside the project root"));
    }
    Ok((canon, rel))
}

// ---- list_dir ----------------------------------------------------------------

pub struct ListDir {
    pub root: PathBuf,
}

#[async_trait]
impl Tool for ListDir {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "list_dir".into(),
            description: "List entries of a directory in the project (relative to the project root). Directories end with '/'.".into(),
            parameters: json!({"type":"object","properties":{"path":{"type":"string","description":"directory path, '.' for the root"}},"required":["path"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let path = args["path"].as_str().unwrap_or(".");
        let (full, _) = match confine(&self.root, path) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let mut entries: Vec<String> = match std::fs::read_dir(&full) {
            Ok(rd) => rd
                .filter_map(|e| e.ok())
                .map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    if e.file_type().map(|t| t.is_dir()).unwrap_or(false) { format!("{name}/") } else { name }
                })
                .collect(),
            Err(e) => return Ok(ToolResult::error(format!("{path}: {e}"))),
        };
        entries.sort();
        let total = entries.len();
        entries.truncate(400);
        let mut out = entries.join("\n");
        if total > 400 {
            out.push_str(&format!("\n… {} more entries", total - 400));
        }
        Ok(ToolResult::text(if out.is_empty() { "(empty)".into() } else { out }))
    }
}

// ---- read_file ---------------------------------------------------------------

pub struct ReadFile {
    pub root: PathBuf,
}

#[async_trait]
impl Tool for ReadFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "read_file".into(),
            description: "Read a text file from the project (relative to the project root). Returns at most max_bytes from offset.".into(),
            parameters: json!({"type":"object","properties":{
                "path":{"type":"string"},
                "offset":{"type":"integer","description":"byte offset to start from (default 0)"},
                "max_bytes":{"type":"integer","description":"default 20000, max 100000"}},
                "required":["path"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let path = args["path"].as_str().unwrap_or("");
        let offset = args["offset"].as_u64().unwrap_or(0) as usize;
        let max = (args["max_bytes"].as_u64().unwrap_or(20_000) as usize).clamp(1, 100_000);
        let (full, _) = match confine(&self.root, path) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let bytes = match std::fs::read(&full) {
            Ok(b) => b,
            Err(e) => return Ok(ToolResult::error(format!("{path}: {e}"))),
        };
        if offset >= bytes.len() && !bytes.is_empty() {
            return Ok(ToolResult::error(format!("offset {offset} is past the end ({} bytes)", bytes.len())));
        }
        let end = (offset + max).min(bytes.len());
        let mut text = String::from_utf8_lossy(&bytes[offset..end]).into_owned();
        if end < bytes.len() {
            text.push_str(&format!("\n…[{} of {} bytes shown; continue with offset={}]", end - offset, bytes.len(), end));
        }
        Ok(ToolResult::text(text))
    }
}

// ---- grep --------------------------------------------------------------------

pub struct Grep {
    pub root: PathBuf,
    pub inventory: Arc<SourceInventory>,
}

#[async_trait]
impl Tool for Grep {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "grep".into(),
            description: "Case-insensitive substring search over the project's source, build and evidence files. Returns 'path:line: text' matches (max 200).".into(),
            parameters: json!({"type":"object","properties":{
                "pattern":{"type":"string"},
                "path_prefix":{"type":"string","description":"only search files under this relative path (optional)"}},
                "required":["pattern"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let pattern = args["pattern"].as_str().unwrap_or("").to_ascii_lowercase();
        if pattern.trim().is_empty() {
            return Ok(ToolResult::error("pattern must not be empty"));
        }
        let prefix = args["path_prefix"].as_str().map(|p| p.trim_start_matches("./").trim_end_matches('/').to_string());
        let mut hits = Vec::new();
        let files = self.inventory.build_files.iter().chain(self.inventory.evidence.iter()).chain(self.inventory.sources.iter());
        'files: for rel in files {
            if let Some(p) = &prefix {
                if !rel.starts_with(p) {
                    continue;
                }
            }
            if looks_secret(rel) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(self.root.join(rel)) else { continue };
            for (i, line) in text.lines().enumerate() {
                if line.to_ascii_lowercase().contains(&pattern) {
                    let shown: String = line.chars().take(240).collect();
                    hits.push(format!("{}:{}: {}", rel.display(), i + 1, shown.trim()));
                    if hits.len() >= 200 {
                        hits.push("… (truncated at 200 matches)".into());
                        break 'files;
                    }
                }
            }
        }
        Ok(ToolResult::text(if hits.is_empty() { "no matches".into() } else { hits.join("\n") }))
    }
}


// ---- grep over the whole tree ------------------------------------------------

/// `grep` over every text file under the root, not only the inventory:
/// a targeted scan's inventory leaves out the tests, which is exactly
/// what an agent studying the project's tests has to search.
pub struct GrepTree {
    pub root: PathBuf,
}

const TREE_MAX_FILES: usize = 20_000;
const TREE_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

fn walk(dir: &Path, rel: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        if out.len() >= TREE_MAX_FILES {
            return;
        }
        let name = e.file_name();
        let child = rel.join(&name);
        let Ok(kind) = e.file_type() else { continue };
        if kind.is_dir() {
            // VCS data, nGnomes' own data and build output are not the project.
            if !name.to_string_lossy().starts_with('.') {
                walk(&e.path(), &child, out);
            }
        } else if kind.is_file() && !looks_secret(&child) && e.metadata().map(|m| m.len() <= TREE_MAX_FILE_BYTES).unwrap_or(false) {
            out.push(child);
        }
    }
}

#[async_trait]
impl Tool for GrepTree {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "grep".into(),
            description: "Case-insensitive substring search over every text file of the project, tests and build files included. Returns 'path:line: text' matches (max 200). Narrow with path_prefix.".into(),
            parameters: json!({"type":"object","properties":{
                "pattern":{"type":"string"},
                "path_prefix":{"type":"string","description":"only search files under this relative path (optional)"}},
                "required":["pattern"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let pattern = args["pattern"].as_str().unwrap_or("").to_ascii_lowercase();
        if pattern.trim().is_empty() {
            return Ok(ToolResult::error("pattern must not be empty"));
        }
        let prefix = args["path_prefix"].as_str().map(|p| p.trim_start_matches("./").trim_end_matches('/').to_string()).filter(|p| !p.is_empty() && p != ".");
        let (start, rel) = match &prefix {
            Some(p) => match confine(&self.root, p) {
                Ok((full, rel)) => (full, rel),
                Err(e) => return Ok(ToolResult::error(e)),
            },
            None => (self.root.clone(), PathBuf::new()),
        };
        let mut files = Vec::new();
        if start.is_file() {
            files.push(rel);
        } else {
            walk(&start, &rel, &mut files);
        }
        let mut hits = Vec::new();
        'files: for rel in &files {
            let Ok(text) = std::fs::read_to_string(self.root.join(rel)) else { continue };
            for (i, line) in text.lines().enumerate() {
                if line.to_ascii_lowercase().contains(&pattern) {
                    let shown: String = line.chars().take(240).collect();
                    hits.push(format!("{}:{}: {}", rel.display(), i + 1, shown.trim()));
                    if hits.len() >= 200 {
                        hits.push("… (truncated at 200 matches; narrow with path_prefix)".into());
                        break 'files;
                    }
                }
            }
        }
        Ok(ToolResult::text(if hits.is_empty() { "no matches".into() } else { hits.join("\n") }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn grep_tree_reaches_files_outside_the_inventory() {
        let root = std::env::temp_dir().join(format!("ngnomes-greptree-{}", uuid::Uuid::new_v4()));
        for (p, body) in [("lib/a.c", "int a(void);\n"), ("tests/basic_tests.c", "START_TEST(test_a)\n  tcase_add_test(tc, test_a);\n"), (".git/config", "tcase_add_test\n"), ("tests/.env", "tcase_add_test\n")] {
            let full = root.join(p);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, body).unwrap();
        }
        let grep = GrepTree { root: root.clone() };
        let r = grep.call(json!({"pattern": "TCASE_ADD_TEST"})).await.unwrap();
        assert_eq!(r.content.trim(), "tests/basic_tests.c:2: tcase_add_test(tc, test_a);", "{}", r.content);
        let r = grep.call(json!({"pattern": "int a", "path_prefix": "tests"})).await.unwrap();
        assert_eq!(r.content, "no matches");
        let r = grep.call(json!({"pattern": "int a", "path_prefix": "lib/a.c"})).await.unwrap();
        assert!(r.content.starts_with("lib/a.c:1:"), "{}", r.content);
        let r = grep.call(json!({"pattern": "x", "path_prefix": "../etc"})).await.unwrap();
        assert!(r.content.contains("must not contain"), "{}", r.content);
        std::fs::remove_dir_all(&root).ok();
    }
}
