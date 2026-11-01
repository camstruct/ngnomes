//! Scan setup: target directory and targeted subtrees (navigated in the
//! UI), a subsystem picker from the last scan's Layer 2 result, hints,
//! authorization basis, provider and model. Produces what the CLI needs
//! to start a scan; executes nothing itself.

use std::path::{Path, PathBuf};

use ngnomes_core::config::Provider;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupResult {
    pub targeted: Vec<PathBuf>,
    pub subsystem: Option<String>,
    pub hints: Vec<String>,
    pub basis: String,
    pub provider: Provider,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Targets,
    Subsystem,
    Hints,
    Basis,
    Provider,
    Model,
    Start,
}

impl Field {
    pub const ALL: [Field; 7] = [Field::Targets, Field::Subsystem, Field::Hints, Field::Basis, Field::Provider, Field::Model, Field::Start];
    pub fn label(&self) -> &'static str {
        match self {
            Field::Targets => "Targeted subtrees (Enter: browse; empty = full scan)",
            Field::Subsystem => "Subsystem (from the last scan's Layer 2; Enter: pick)",
            Field::Hints => "Hints for the agents (Enter: edit; one per line)",
            Field::Basis => "Authorization basis (required: why you may test this target)",
            Field::Provider => "Provider (Enter: cycle)",
            Field::Model => "Model id (Enter: edit; empty = provider default)",
            Field::Start => "Start the scan",
        }
    }
}

/// A subsystem the last scan found, for the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsystemChoice {
    pub name: String,
    pub paths: Vec<PathBuf>,
    pub risk: String,
}

#[derive(Debug)]
pub struct Setup {
    pub root: PathBuf,
    pub field: usize,
    pub targeted: Vec<PathBuf>,
    pub subsystems: Vec<SubsystemChoice>,
    pub subsystem: Option<usize>,
    pub hints: String,
    pub basis: String,
    pub provider: Provider,
    pub model: String,
    /// Browsing the tree: current directory relative to root, its entries,
    /// and the cursor.
    pub browsing: bool,
    pub browse_dir: PathBuf,
    pub browse_entries: Vec<PathBuf>,
    pub browse_cursor: usize,
    pub picking: bool,
    pub pick_cursor: usize,
    pub editing: Option<Field>,
    pub buffer: String,
    pub message: String,
}

impl Setup {
    pub fn new(root: PathBuf, provider: Provider, model: Option<String>, basis: Option<String>, subsystems: Vec<SubsystemChoice>) -> Self {
        Self { root, field: 0, targeted: vec![], subsystems, subsystem: None, hints: String::new(), basis: basis.unwrap_or_default(), provider, model: model.unwrap_or_default(), browsing: false, browse_dir: PathBuf::new(), browse_entries: vec![], browse_cursor: 0, picking: false, pick_cursor: 0, editing: None, buffer: String::new(), message: String::new() }
    }

    pub fn field(&self) -> Field {
        Field::ALL[self.field]
    }

    pub fn values(&self) -> Vec<(Field, String)> {
        Field::ALL
            .iter()
            .map(|f| {
                let v = match f {
                    Field::Targets => if self.targeted.is_empty() { "(full scan)".to_string() } else { self.targeted.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(", ") },
                    Field::Subsystem => self.subsystem.and_then(|i| self.subsystems.get(i)).map(|s| format!("{} ({} path(s), risk {})", s.name, s.paths.len(), s.risk)).unwrap_or_else(|| if self.subsystems.is_empty() { "(none known yet: run a scan first)".into() } else { "(none)".into() }),
                    Field::Hints => if self.hints.trim().is_empty() { "(none)".into() } else { self.hints.replace('\n', " / ") },
                    Field::Basis => if self.basis.trim().is_empty() { "(required)".into() } else { self.basis.clone() },
                    Field::Provider => self.provider.as_str().to_string(),
                    Field::Model => if self.model.trim().is_empty() { "(provider default)".into() } else { self.model.clone() },
                    Field::Start => if self.ready() { "ready".into() } else { "fill in the authorization basis first".into() },
                };
                (*f, v)
            })
            .collect()
    }

    pub fn ready(&self) -> bool {
        !self.basis.trim().is_empty()
    }

    pub fn result(&self) -> Option<SetupResult> {
        if !self.ready() {
            return None;
        }
        let mut targeted = self.targeted.clone();
        if let Some(s) = self.subsystem.and_then(|i| self.subsystems.get(i)) {
            for p in &s.paths {
                if !targeted.contains(p) {
                    targeted.push(p.clone());
                }
            }
        }
        Some(SetupResult { targeted, subsystem: self.subsystem.and_then(|i| self.subsystems.get(i)).map(|s| s.name.clone()), hints: self.hints.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect(), basis: self.basis.trim().to_string(), provider: self.provider, model: if self.model.trim().is_empty() { None } else { Some(self.model.trim().to_string()) } })
    }

    // ---- browsing the tree
    pub fn browse(&mut self, rel: &Path) {
        let full = self.root.join(rel);
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&full)
            .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).map(|e| rel.join(e.file_name())).filter(|p| !p.file_name().map(|n| n.to_string_lossy().starts_with('.')).unwrap_or(false)).collect())
            .unwrap_or_default();
        entries.sort();
        self.browse_dir = rel.to_path_buf();
        self.browse_entries = entries;
        self.browse_cursor = 0;
        self.browsing = true;
    }

    pub fn browse_toggle_mark(&mut self) {
        if let Some(p) = self.browse_entries.get(self.browse_cursor).cloned() {
            if let Some(i) = self.targeted.iter().position(|t| *t == p) {
                self.targeted.remove(i);
            } else {
                self.targeted.push(p);
            }
        }
    }

    pub fn browse_descend(&mut self) {
        if let Some(p) = self.browse_entries.get(self.browse_cursor).cloned() {
            self.browse(&p);
        }
    }

    pub fn browse_up(&mut self) {
        let parent = self.browse_dir.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        if self.browse_dir.as_os_str().is_empty() {
            self.browsing = false;
        } else {
            self.browse(&parent);
        }
    }

    pub fn cycle_provider(&mut self) {
        let i = Provider::ALL.iter().position(|p| *p == self.provider).unwrap_or(0);
        self.provider = Provider::ALL[(i + 1) % Provider::ALL.len()];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_collects_targets_subsystem_hints_and_requires_a_basis() {
        let root = std::env::temp_dir().join(format!("ngnomes-setup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("src/net")).unwrap();
        std::fs::create_dir_all(root.join("lib")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        let subs = vec![SubsystemChoice { name: "tls".into(), paths: vec![PathBuf::from("src/net")], risk: "High".into() }];
        let mut s = Setup::new(root.clone(), Provider::ClaudeCode, None, None, subs);
        assert!(s.result().is_none(), "no basis yet");
        s.browse(Path::new(""));
        assert_eq!(s.browse_entries, vec![PathBuf::from("lib"), PathBuf::from("src")], "hidden dirs skipped, sorted");
        s.browse_cursor = 1;
        s.browse_descend();
        assert_eq!(s.browse_dir, PathBuf::from("src"));
        assert_eq!(s.browse_entries, vec![PathBuf::from("src/net")]);
        s.browse_toggle_mark();
        assert_eq!(s.targeted, vec![PathBuf::from("src/net")]);
        s.browse_toggle_mark();
        assert!(s.targeted.is_empty());
        s.browse_up();
        assert_eq!(s.browse_dir, PathBuf::from(""));
        s.browse_up();
        assert!(!s.browsing);
        s.subsystem = Some(0);
        s.hints = "look at the parser\n\n  and the allocator ".into();
        s.basis = "my own project".into();
        s.cycle_provider();
        let r = s.result().unwrap();
        assert_eq!(r.targeted, vec![PathBuf::from("src/net")], "subsystem paths become targets");
        assert_eq!(r.subsystem.as_deref(), Some("tls"));
        assert_eq!(r.hints, vec!["look at the parser", "and the allocator"]);
        assert_eq!(r.basis, "my own project");
        assert_ne!(r.provider, Provider::ClaudeCode);
        assert!(s.values().iter().any(|(f, v)| *f == Field::Start && v == "ready"));
        std::fs::remove_dir_all(&root).ok();
    }
}
