//! Entry points for C/C++ projects. Fuzz harnesses are read as entry
//! information like any other program; the analysis runs none of them
//! (Layer 4 may run one as a reproduction's `harness_file`).

use std::path::{Path, PathBuf};

use ngnomes_core::domain::EntryKind;

use crate::Facts;

fn in_test_dir(p: &Path) -> bool {
    p.components().any(|c| {
        let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        s == "test" || s == "tests" || s == "testing" || s == "t" || s.starts_with("unittest")
    })
}

fn in_fuzz_dir(p: &Path) -> bool {
    p.components().any(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase().contains("fuzz"))
}

/// Headers that look public: under `include/`, or at the top level, or in a
/// directory whose name contains "include" or "public".
pub fn looks_public_header(p: &Path) -> bool {
    let comps: Vec<String> = p.components().map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase()).collect();
    if comps.len() == 1 {
        return true;
    }
    comps[..comps.len() - 1].iter().any(|c| c.contains("include") || c == "public" || c == "api")
}

pub fn mark_entry_points(facts: &mut Facts, sources: &[PathBuf], hints: &[String]) {
    let decls = facts.declarations.clone();
    let public_headers: Vec<&PathBuf> = sources.iter().filter(|s| decls.by_file.contains_key(*s) && looks_public_header(s)).collect();
    // If nothing looks public, every header counts.
    let header_set: Vec<&PathBuf> = if public_headers.is_empty() { decls.by_file.keys().collect() } else { public_headers };
    let mut declared = std::collections::HashSet::new();
    for h in header_set {
        if let Some(names) = decls.by_file.get(h) {
            declared.extend(names.iter().cloned());
        }
    }

    for f in &mut facts.functions {
        f.entry = if hints.iter().any(|h| h == &f.name) {
            Some(EntryKind::Hint)
        } else if f.name == "LLVMFuzzerTestOneInput" || (in_fuzz_dir(&f.file) && f.name == "main") {
            Some(EntryKind::FuzzHarness)
        } else if f.name == "main" && in_test_dir(&f.file) {
            Some(EntryKind::TestProgram)
        } else if f.name == "main" {
            Some(EntryKind::Main)
        } else if !f.is_static && declared.contains(&f.name) && !in_test_dir(&f.file) {
            Some(EntryKind::PublicApi)
        } else {
            None
        };
    }
}
