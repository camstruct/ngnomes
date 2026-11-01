//! The config editor: every setting as `key = value` under its section,
//! edited in place, validated by `Config::from_toml`, written to the
//! project's `.ngnomes/config.toml`. Keys never appear (the config names
//! the environment variable). A change applies to the next scan.

use std::path::{Path, PathBuf};

use ngnomes_core::config::{Config, CONFIG_FILE, PROJECT_DATA_DIR};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLine {
    /// "[section]" or "" for top level.
    pub section: String,
    pub key: String,
    pub value: String,
    /// Comment/section rows are not editable.
    pub editable: bool,
}

#[derive(Debug, Default)]
pub struct ConfigEditor {
    pub lines: Vec<ConfigLine>,
    pub selected: usize,
    pub editing: bool,
    pub buffer: String,
    pub path: PathBuf,
    pub message: String,
    pub dirty: bool,
}

impl ConfigEditor {
    pub fn from_config(cfg: &Config, root: &Path) -> Self {
        let text = cfg.to_toml().unwrap_or_default();
        let mut lines = Vec::new();
        if let Ok(table) = toml::from_str::<toml::Table>(&text) {
            flatten(&toml::Value::Table(table), "", &mut lines);
        }
        Self { lines, path: root.join(PROJECT_DATA_DIR).join(CONFIG_FILE), ..Default::default() }
    }

    pub fn rows(&self) -> Vec<String> {
        self.lines.iter().map(|l| if l.editable { format!("  {} = {}", l.key, l.value) } else { l.section.clone() }).collect()
    }

    pub fn start_edit(&mut self) {
        if let Some(l) = self.lines.get(self.selected) {
            if l.editable {
                self.editing = true;
                self.buffer = l.value.clone();
            } else {
                self.message = "select a setting, not a section".into();
            }
        }
    }

    /// Apply the buffer to the selected line if the whole document still
    /// parses as a valid config.
    pub fn commit_edit(&mut self) -> Result<(), String> {
        let Some(l) = self.lines.get(self.selected) else { return Err("nothing selected".into()) };
        let mut candidate = self.lines.clone();
        candidate[self.selected].value = self.buffer.trim().to_string();
        let text = render(&candidate);
        let cfg = Config::from_toml(&text).map_err(|e| e.to_string())?;
        cfg.validate().map_err(|e| e.to_string())?;
        let key = l.key.clone();
        self.lines = candidate;
        self.editing = false;
        self.dirty = true;
        self.message = format!("{key} set (unsaved; w writes {})", self.path.display());
        Ok(())
    }

    pub fn cancel_edit(&mut self) {
        self.editing = false;
        self.buffer.clear();
    }

    pub fn toml(&self) -> String {
        render(&self.lines)
    }

    pub fn save(&mut self) -> Result<(), String> {
        let text = self.toml();
        Config::from_toml(&text).map_err(|e| e.to_string())?;
        if let Some(p) = self.path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(&self.path, &text).map_err(|e| e.to_string())?;
        self.dirty = false;
        self.message = format!("written to {} (applies to the next scan)", self.path.display());
        Ok(())
    }
}

/// Scalars and arrays of a table first (inline), then its sub-tables as
/// `[a.b]` sections, recursively — the order `toml` needs.
fn flatten(value: &toml::Value, prefix: &str, out: &mut Vec<ConfigLine>) {
    let Some(table) = value.as_table() else { return };
    let section = if prefix.is_empty() { String::new() } else { format!("[{prefix}]") };
    if !prefix.is_empty() {
        out.push(ConfigLine { section: section.clone(), key: String::new(), value: String::new(), editable: false });
    }
    for (k, v) in table.iter().filter(|(_, v)| !v.is_table()) {
        out.push(ConfigLine { section: section.clone(), key: k.clone(), value: v.to_string(), editable: true });
    }
    for (k, v) in table.iter().filter(|(_, v)| v.is_table()) {
        let name = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
        flatten(v, &name, out);
    }
}

fn render(lines: &[ConfigLine]) -> String {
    let mut out = String::new();
    let mut current = String::new();
    for l in lines {
        if !l.editable {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&l.section);
            out.push('\n');
            current = l.section.clone();
            continue;
        }
        if l.section != current {
            current = l.section.clone();
            if !current.is_empty() {
                out.push_str(&format!("\n{current}\n"));
            }
        }
        out.push_str(&format!("{} = {}\n", l.key, l.value));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_exist_with_data_dir() {
        let cfg = Config { data_dir: Some(std::path::PathBuf::from("/tmp/x")), ..Default::default() };
        let ed = ConfigEditor::from_config(&cfg, Path::new("/tmp"));
        assert!(ed.lines.iter().any(|l| l.key == "max_parallel_agents"), "{:?}", ed.rows());
        assert!(ed.lines.iter().any(|l| l.key == "data_dir"));
    }

    #[test]
    fn edits_validate_and_round_trip() {
        let root = std::env::temp_dir().join(format!("ngnomes-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let mut ed = ConfigEditor::from_config(&Config::default(), &root);
        let i = ed.lines.iter().position(|l| l.key == "max_parallel_agents").expect("flattened settings");
        assert_eq!(ed.lines[i].section, "[pipeline]");
        ed.selected = i;
        ed.start_edit();
        ed.buffer = "9".into();
        ed.commit_edit().unwrap();
        assert!(ed.dirty);
        ed.start_edit();
        ed.buffer = "0".into();
        assert!(ed.commit_edit().is_err(), "0 agents is rejected by validation");
        ed.cancel_edit();
        ed.save().unwrap();
        let written = Config::load_file(&ed.path).unwrap().unwrap();
        assert_eq!(written.pipeline.max_parallel_agents, 9);
        assert!(!ed.toml().contains("api_key ="));
        assert!(ed.lines.iter().any(|l| l.key == "step_schedule" && l.value.starts_with('[')), "arrays stay inline");
        assert!(ed.lines.iter().any(|l| l.section == "[llm.tiers]" || l.section == "[pipeline.budgets]"), "nested tables become dotted sections");
        std::fs::remove_dir_all(&root).ok();
    }
}
