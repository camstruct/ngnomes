//! Resolve the scan scope into a concrete [`SourceInventory`].
//!
//! Runs before Layer 1 so every later layer shares one view of what is in
//! scope: C/C++ sources and headers plus the build-system files Layer 1 will
//! study. Hidden entries (including the `.ngnomes` data directory and `.git`)
//! and anything matched by the project's `.gitignore` files are skipped, so a
//! previous build tree or vendored dependency does not pollute the scope. A
//! targeted scan takes its sources from the selected subtrees only, but its
//! build files and evidence from the whole tree: the project builds the same
//! way whatever part of it is scanned, so the build profile (and its cache
//! key) is shared with a full scan. So are the digests the layer keeps: of
//! every source of the tree, which the facts are read from. Every selected
//! path must exist inside the project root.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use ngnomes_core::domain::SourceInventory;
use ngnomes_core::error::{Error, Result};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ignore::WalkBuilder;

use crate::layer::{Layer, LayerContext, LayerReport};

pub const NAME: &str = "inventory";

const BUILD_FILE_NAMES: &[&str] = &[
    "CMakeLists.txt",
    "Makefile",
    "makefile",
    "GNUmakefile",
    "Makefile.am",
    "Makefile.in",
    "configure",
    "configure.ac",
    "configure.in",
    "meson.build",
    "meson_options.txt",
    "build.ninja",
    "BUILD",
    "BUILD.bazel",
    "WORKSPACE",
    "MODULE.bazel",
    "SConstruct",
    "SConscript",
    "Kconfig",
    "Kbuild",
    "Android.bp",
    "premake5.lua",
    "xmake.lua",
    "vcpkg.json",
    "conanfile.txt",
    "conanfile.py",
];

const BUILD_FILE_EXTENSIONS: &[&str] = &["mk", "cmake", "pro", "qbs", "ninja"];

/// Files that document or script how maintainers build: CI, containers,
/// install docs, top-level scripts. Collected as evidence for Layer 1.
const EVIDENCE_NAMES: &[&str] = &[
    ".gitlab-ci.yml",
    ".travis.yml",
    ".cirrus.yml",
    "appveyor.yml",
    "azure-pipelines.yml",
    "Jenkinsfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "Vagrantfile",
    "Brewfile",
];
const EVIDENCE_PREFIXES: &[&str] = &["Dockerfile", "INSTALL", "BUILD", "BUILDING", "README", "CONTRIBUTING", "HACKING", "COMPILING", "DEVELOP"];
/// Hidden directories that are nevertheless walked, because CI lives there.
const HIDDEN_ALLOWLIST: &[&str] = &[".github", ".gitlab", ".circleci", ".buildkite", ".woodpecker"];

fn is_evidence(rel: &Path) -> bool {
    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let depth = rel.components().count();
    if EVIDENCE_NAMES.contains(&name) {
        return true;
    }
    let stem_upper = name.to_ascii_uppercase();
    if depth == 1 && EVIDENCE_PREFIXES.iter().any(|p| stem_upper.starts_with(&p.to_ascii_uppercase())) {
        return true;
    }
    // Top-level shell scripts (build.sh, bootstrap, autogen.sh, …).
    if depth == 1 && (name.ends_with(".sh") || name == "bootstrap" || name == "autogen.sh") {
        return true;
    }
    // CI workflow definitions and OSS-Fuzz style build scripts.
    let s = rel.to_string_lossy();
    s.starts_with(".github/workflows/") || s.starts_with(".gitlab/") || s.starts_with(".circleci/")
        || (s.contains("oss-fuzz") && name.ends_with(".sh"))
        || (s.starts_with("ci/") && (name.ends_with(".sh") || name.ends_with(".yml") || name.ends_with(".yaml")))
}

fn hidden_allowed(name: &str) -> bool {
    HIDDEN_ALLOWLIST.contains(&name)
}

fn is_source(path: &Path) -> bool {
    ngnomes_core::scope::source_extension(path).is_some()
}

fn is_build_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if BUILD_FILE_NAMES.contains(&name) {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| BUILD_FILE_EXTENSIONS.contains(&e))
        .unwrap_or(false)
}

/// The subtrees whose sources are in scope, as absolute paths; `None` for
/// the whole tree.
fn source_roots(scope: &ScanScope) -> Result<Option<Vec<PathBuf>>> {
    match &scope.kind {
        ScanKind::Full => Ok(None),
        ScanKind::Targeted { paths, .. } => {
            let root = scope.root.canonicalize().map_err(|e| {
                Error::Other(format!("project root {}: {e}", scope.root.display()))
            })?;
            let mut out = Vec::new();
            for p in paths {
                let joined = if p.is_absolute() { p.clone() } else { root.join(p) };
                let abs = joined.canonicalize().map_err(|e| {
                    Error::Other(format!("targeted path {}: {e}", p.display()))
                })?;
                if !abs.starts_with(&root) {
                    return Err(Error::Other(format!(
                        "targeted path {} is outside the project root",
                        p.display()
                    )));
                }
                out.push(abs);
            }
            Ok(Some(out))
        }
    }
}

/// Build the inventory for a scope synchronously (pure filesystem work).
pub fn resolve(scope: &ScanScope) -> Result<SourceInventory> {
    let root = scope
        .root
        .canonicalize()
        .map_err(|e| Error::Other(format!("project root {}: {e}", scope.root.display())))?;
    let mut inv = SourceInventory::default();
    let source_roots = source_roots(scope)?;
    {
        let walk_root = &root;
        // Hidden entries and .gitignore rules apply even outside a git
        // checkout (require_git(false)).
        let mut builder = WalkBuilder::new(walk_root);
        builder
            .follow_links(false)
            // Hidden entries are filtered below so CI directories can be allowlisted.
            .hidden(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(false)
            .require_git(false)
            .parents(true)
            .filter_entry(|e| {
                let name = e.file_name().to_str().unwrap_or("");
                e.depth() == 0 || !name.starts_with('.') || hidden_allowed(name)
            });
        for entry in builder.build() {
            let entry = entry.map_err(|e| Error::Other(format!("walking {}: {e}", walk_root.display())))?;
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let path = entry.path();
            let rel = path.strip_prefix(&root).unwrap_or(path).to_path_buf();
            if is_source(path) {
                if source_roots.as_ref().map(|roots| roots.iter().any(|r| path.starts_with(r))).unwrap_or(true) {
                    inv.total_bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
                    inv.sources.push(rel);
                }
            } else if is_build_file(path) {
                inv.build_files.push(rel);
            } else if is_evidence(&rel) {
                inv.evidence.push(rel);
            }
        }
    }
    inv.sources.sort();
    inv.sources.dedup();
    inv.build_files.sort();
    inv.build_files.dedup();
    inv.evidence.sort();
    inv.evidence.dedup();
    Ok(inv)
}

/// The SHA-256 of each source of `inv`, read from the tree at `root`: kept
/// with the inventory so a later reader can tell whether the tree still
/// holds what the scan read. A source that cannot be read gets none.
pub fn digests(root: &Path, inv: &SourceInventory) -> std::collections::BTreeMap<PathBuf, String> {
    use sha2::{Digest, Sha256};
    inv.sources.iter().filter_map(|rel| std::fs::read(root.join(rel)).ok().map(|bytes| (rel.clone(), format!("{:x}", Sha256::digest(&bytes))))).collect()
}

/// Every source of the tree `scope` is rooted in, whatever it targets:
/// the sources the facts are read from (`ngnomes_context::facts`), and
/// those a later reader compares with what the scan read.
pub fn whole_tree(scope: &ScanScope) -> Result<SourceInventory> {
    resolve(&ScanScope { kind: ScanKind::Full, ..scope.clone() })
}

/// The inventory of `scope`, with the digest of every source of the tree:
/// those it lists and, for a targeted scope, every other source the walk
/// sees, since the facts are read from the whole tree and every container
/// copies it.
pub fn with_digests(scope: &ScanScope) -> Result<SourceInventory> {
    let mut inv = resolve(scope)?;
    inv.digests = match scope.kind {
        ScanKind::Full => digests(&scope.root, &inv),
        ScanKind::Targeted { .. } => digests(&scope.root, &whole_tree(scope)?),
    };
    Ok(inv)
}

/// The always-first layer: resolves and persists the inventory, with the
/// digest of every source of the tree (`with_digests`).
#[derive(Debug, Default, Clone, Copy)]
pub struct InventoryLayer;

#[async_trait]
impl Layer for InventoryLayer {
    fn name(&self) -> &str {
        NAME
    }

    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
        let scope = ctx.scope.clone();
        let inv = tokio::task::spawn_blocking(move || with_digests(&scope)).await.map_err(|e| Error::Other(format!("inventory task failed: {e}")))??;
        let summary = format!(
            "{} source file(s), {} build file(s), {} evidence file(s), {} KiB",
            inv.sources.len(),
            inv.build_files.len(),
            inv.evidence.len(),
            inv.total_bytes / 1024
        );
        ctx.store.put_inventory(ctx.scan, inv)?;
        Ok(LayerReport::new(summary))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;

    /// A throwaway project tree with sources, headers, build files, a hidden
    /// dir, and a nested subsystem.
    pub(crate) fn fixture_project() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ngnomes-inv-{}", uuid::Uuid::new_v4()));
        for (p, body) in [
            ("CMakeLists.txt", "project(foo C)"),
            ("src/main.c", "int main(void){return 0;}"),
            ("src/util.h", "#pragma once"),
            ("src/net/tcp.cpp", "// tcp"),
            ("src/net/Makefile", "all:"),
            ("docs/notes.md", "# notes"),
            (".git/config", "[core]"),
            (".ngnomes/config.toml", "[llm]\nmodel='x/y'"),
            (".github/workflows/ci.yml", "jobs: {}"),
            ("Dockerfile", "FROM ubuntu"),
            ("INSTALL.md", "run make"),
            ("build.sh", "#!/bin/sh"),
            ("src/README", "not top-level, not evidence"),
            ("build/gen.c", "// should still count: not hidden"),
            ("vendor/dep.c", "// ignored via .gitignore"),
            ("src/scratch.c", "// ignored via nested .gitignore"),
            (".gitignore", "vendor/\n"),
            ("src/.gitignore", "scratch.c\n"),
        ] {
            let full = dir.join(p);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, body).unwrap();
        }
        dir
    }

    pub(crate) fn scope(root: &Path, kind: ScanKind) -> ScanScope {
        ScanScope {
            root: root.to_path_buf(),
            kind,
            operator: "cam".into(),
        }
    }

    #[test]
    fn full_scan_finds_sources_and_build_files_and_skips_hidden() {
        let root = fixture_project();
        let inv = resolve(&scope(&root, ScanKind::Full)).unwrap();
        let srcs: Vec<_> = inv.sources.iter().map(|p| p.to_string_lossy().to_string()).collect();
        assert_eq!(srcs, vec!["build/gen.c", "src/main.c", "src/net/tcp.cpp", "src/util.h"]);
        let builds: Vec<_> = inv.build_files.iter().map(|p| p.to_string_lossy().to_string()).collect();
        assert_eq!(builds, vec!["CMakeLists.txt", "src/net/Makefile"]);
        let ev: Vec<_> = inv.evidence.iter().map(|p| p.to_string_lossy().to_string()).collect();
        assert_eq!(ev, vec![".github/workflows/ci.yml", "Dockerfile", "INSTALL.md", "build.sh"]);
        assert!(inv.total_bytes > 0);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn gitignore_rules_apply_without_a_git_checkout() {
        let root = fixture_project();
        let inv = resolve(&scope(&root, ScanKind::Full)).unwrap();
        assert!(!inv.sources.iter().any(|p| p.starts_with("vendor")));
        assert!(!inv.sources.iter().any(|p| p.ends_with("scratch.c")));
        // A targeted walk below a .gitignore still honors it (parents(true)).
        let kind = ScanKind::Targeted { paths: vec![PathBuf::from("src")], subsystem: None };
        let inv = resolve(&scope(&root, kind)).unwrap();
        assert!(!inv.sources.iter().any(|p| p.ends_with("scratch.c")));
        assert_eq!(inv.sources.len(), 3);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn targeted_scan_takes_sources_from_the_subtree_and_build_evidence_from_the_tree() {
        let root = fixture_project();
        let kind = ScanKind::Targeted { paths: vec![PathBuf::from("src/net")], subsystem: None };
        let inv = resolve(&scope(&root, kind)).unwrap();
        assert_eq!(inv.sources, vec![PathBuf::from("src/net/tcp.cpp")]);
        assert_eq!(inv.build_files, vec![PathBuf::from("CMakeLists.txt"), PathBuf::from("src/net/Makefile")]);
        assert_eq!(inv.evidence.len(), 4);
        fs::remove_dir_all(&root).ok();
    }

    /// The layer keeps the SHA-256 of every source of the tree, as it read
    /// it, so a later reader can tell that a tree still holds what the scan
    /// read: an edit that keeps a file's size changes its digest. A targeted
    /// scan lists the sources of its subtrees, and keeps the digests of the
    /// whole tree's all the same: its facts are read from all of them.
    #[tokio::test]
    async fn the_inventory_keeps_the_digest_of_every_source_of_the_tree() {
        use std::sync::Arc;
        let root = fixture_project();
        let layer = |kind: ScanKind| {
            let store = Arc::new(ngnomes_store::MemoryStore::new());
            let ctx = LayerContext::new(uuid::Uuid::new_v4(), scope(&root, kind), Arc::new(ngnomes_core::config::Config::default()), store.clone(), Arc::new(ngnomes_llm::MockProvider::new()), Arc::new(ngnomes_sandbox::ScriptedProvider::new(Arc::new(ngnomes_sandbox::ScriptedSandbox::new()))));
            async move {
                InventoryLayer.run(&ctx).await.unwrap();
                ngnomes_store::Store::inventory(store.as_ref(), ctx.scan).unwrap().unwrap()
            }
        };
        let inv = layer(ScanKind::Full).await;
        assert_eq!(inv.digests.keys().collect::<Vec<_>>(), inv.sources.iter().collect::<Vec<_>>(), "one digest a source");
        let targeted = layer(ScanKind::Targeted { paths: vec![PathBuf::from("src/net")], subsystem: None }).await;
        assert_eq!(targeted.sources, vec![PathBuf::from("src/net/tcp.cpp")]);
        assert_eq!(targeted.digests, inv.digests, "the whole tree's, as the facts read it");
        assert_eq!(whole_tree(&scope(&root, ScanKind::Targeted { paths: vec![PathBuf::from("src/net")], subsystem: None })).unwrap().sources, inv.sources);
        let main = PathBuf::from("src/main.c");
        let before = inv.digests[&main].clone();
        assert_eq!(before.len(), 64);
        let text = fs::read_to_string(root.join(&main)).unwrap();
        fs::write(root.join(&main), text.replacen('i', "j", 1)).unwrap();
        assert_eq!(fs::read_to_string(root.join(&main)).unwrap().len(), text.len());
        assert_ne!(digests(&root, &inv)[&main], before, "a change of the same size is seen");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn targeted_paths_must_exist_inside_root() {
        let root = fixture_project();
        let missing = ScanKind::Targeted { paths: vec![PathBuf::from("nope")], subsystem: None };
        assert!(resolve(&scope(&root, missing)).is_err());
        let escape = ScanKind::Targeted { paths: vec![PathBuf::from("..")], subsystem: None };
        assert!(resolve(&scope(&root, escape)).is_err());
        fs::remove_dir_all(&root).ok();
    }
}
