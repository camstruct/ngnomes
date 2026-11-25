//! Resolve the scan scope into a concrete [`SourceInventory`].
//!
//! Runs before Layer 1 so every later layer shares one view of what is in
//! scope: C/C++ sources and headers plus the build-system files Layer 1 will
//! study. Hidden entries (including the `.ngnomes` data directory and `.git`)
//! and anything the ignore files leave out are skipped, so a previous build
//! tree or vendored dependency does not pollute the scope. The ignore files
//! are each directory's `.gitignore` and `.ignore`, read the way git reads
//! its own: from the root of the checkout the project is part of, down. A
//! project in a subdirectory of a checkout keeps the checkout's rules above
//! it, and no rule above the checkout's root applies. A project that is a
//! checkout's root, that is in no checkout, or that its checkout's rules
//! leave out reads no rule above itself. A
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

/// The root of the git checkout the directory `dir` (canonical) is part
/// of, found as git finds it: the nearest directory at or above `dir` that
/// holds a `.git` (the directory, or the file a worktree or a submodule
/// has), without crossing into another file system. `None` in no checkout.
fn checkout_root(dir: &Path) -> Option<PathBuf> {
    let device = device_of(dir);
    for at in dir.ancestors() {
        if at.join(".git").exists() {
            return Some(at.to_path_buf());
        }
        if at.parent().is_some_and(|up| device_of(up) != device) {
            return None;
        }
    }
    None
}

#[cfg(unix)]
fn device_of(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.dev())
}

#[cfg(not(unix))]
fn device_of(_: &Path) -> Option<u64> {
    None
}

/// Walk the tree at `root` (canonical) from `from`, which is `root` itself
/// or the root of the checkout `root` is part of, and hand `take` every
/// file under `root` that the walk keeps: one that no ignore file leaves
/// out and that is under no hidden directory but the CI ones. The ignore
/// files are each directory's `.gitignore` and `.ignore` from `from` down,
/// applied even outside a checkout (`require_git(false)`). None above
/// `from` applies (`parents(false)`), and neither does `.git/info/exclude`
/// nor the user's excludes file. From a checkout's root the walk goes
/// down only the directories that lead to `root`. The result says whether
/// the walk got to `root`: it does not where the checkout's rules leave
/// out `root` or a directory on the way, or where a directory on the way
/// cannot be read.
fn walk(root: &Path, from: &Path, take: &mut impl FnMut(&ignore::DirEntry)) -> Result<bool> {
    let below = root.to_path_buf();
    let mut builder = WalkBuilder::new(from);
    builder
        .follow_links(false)
        // Hidden entries are filtered below so CI directories can be allowlisted.
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(false)
        .require_git(false)
        .parents(false)
        .filter_entry(move |e| {
            let path = e.path();
            if !path.starts_with(&below) {
                // On the way down to the project root, and nothing beside it.
                return below.starts_with(path);
            }
            let name = e.file_name().to_str().unwrap_or("");
            path == below || !name.starts_with('.') || hidden_allowed(name)
        });
    let (mut started, mut reached, mut above) = (false, false, None);
    for entry in builder.build() {
        let entry = match entry {
            Ok(entry) => entry,
            // The walker reads the ignore files above `from` whatever it is
            // told, and applies none of them. A rule there that it cannot
            // parse is reported before the first entry, and decides nothing
            // once that entry comes.
            Err(e) if !started => {
                above = Some(e);
                continue;
            }
            Err(_) if !reached => return Ok(false),
            Err(e) => return Err(Error::Other(format!("walking {}: {e}", root.display()))),
        };
        started = true;
        reached = reached || entry.path() == root;
        if entry.file_type().is_some_and(|t| t.is_file()) {
            take(&entry);
        }
    }
    match above {
        // No entry came: the walk's root itself could not be read.
        Some(e) if !started => Err(Error::Other(format!("walking {}: {e}", from.display()))),
        _ => Ok(reached),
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
    let mut take = |entry: &ignore::DirEntry| {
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
    };
    // A project in a subdirectory of a checkout is walked from the
    // checkout's root, so the checkout's rules above it apply as git
    // applies them. A project that is a checkout's root, that is in no
    // checkout, or that the walk from the checkout's root does not get to,
    // is walked alone: no rule above it applies.
    let reached = match checkout_root(&root) {
        Some(top) if top != root => walk(&root, &top, &mut take)?,
        _ => false,
    };
    if !reached {
        walk(&root, &root, &mut take)?;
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

/// The SHA-256 of every file of the tree at `root` a container's copy of
/// it receives (`docker cp` takes the tree whole): ignored and hidden files
/// included, `.git` and nGnomes' own directories aside (the data directory
/// `data_dir`, and the project's `.ngnomes`, which holds its configuration
/// and, by default, its data), which change as a scan runs and which no
/// build reads. A link is digested by its target's path, and a file that
/// cannot be read as unreadable. Each file is read in pieces, so a large
/// one never sits whole in memory.
pub fn file_digests(root: &Path, data_dir: Option<&Path>) -> Result<std::collections::BTreeMap<PathBuf, String>> {
    use sha2::{Digest, Sha256};
    let root = root.canonicalize().map_err(|e| Error::Other(format!("project root {}: {e}", root.display())))?;
    let data = data_dir.map(|d| d.canonicalize().unwrap_or_else(|_| d.to_path_buf()));
    let own = root.join(ngnomes_core::config::PROJECT_DATA_DIR);
    let mut out = std::collections::BTreeMap::new();
    let walker = WalkBuilder::new(&root).standard_filters(false).follow_links(false).filter_entry(move |e| e.file_name() != ".git" && e.path() != own && data.as_deref().is_none_or(|d| e.path() != d)).build();
    let digest_of = |path: &Path| -> std::io::Result<String> {
        let mut hasher = Sha256::new();
        std::io::copy(&mut std::fs::File::open(path)?, &mut hasher)?;
        Ok(format!("{:x}", hasher.finalize()))
    };
    for entry in walker {
        let entry = entry.map_err(|e| Error::Other(format!("walking {}: {e}", root.display())))?;
        let Some(kind) = entry.file_type() else { continue };
        let rel = entry.path().strip_prefix(&root).unwrap_or(entry.path()).to_path_buf();
        let digest = if kind.is_symlink() {
            std::fs::read_link(entry.path()).map(|t| format!("link:{:x}", Sha256::digest(t.to_string_lossy().as_bytes()))).unwrap_or_else(|_| "unreadable".into())
        } else if kind.is_file() {
            digest_of(entry.path()).unwrap_or_else(|_| "unreadable".into())
        } else {
            continue;
        };
        out.insert(rel, digest);
    }
    Ok(out)
}

/// How a tree was found to hold what a scan read (`held`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// Every file a container receives, by its digest, with none added or
    /// gone (`SourceInventory::files`).
    Files { files: usize },
    /// Every C and C++ source of the tree, by its digest, with none added
    /// or gone; the other files were not digested when the inventory was
    /// read (`SourceInventory::digests`).
    Sources { sources: usize },
}

/// Whether the tree at `scope`'s root holds what the scan whose inventory
/// is `inv` read, by the digests the inventory recorded: of every file a
/// container receives where it kept them, else of every source of the
/// tree. `Ok(None)`: the inventory recorded no digests, which says
/// nothing. `Err` says what differs. `data_dir` is the scan's data
/// directory, which no container receives.
pub fn held(scope: &ScanScope, inv: &SourceInventory, data_dir: Option<&Path>) -> std::result::Result<Option<Held>, String> {
    let root = &scope.root;
    if !inv.files.is_empty() {
        let now = file_digests(root, data_dir).map_err(|e| e.to_string())?;
        for (path, recorded) in &inv.files {
            match now.get(path) {
                None => return Err(format!("{} is not in {}, and was when the scan read the tree", path.display(), root.display())),
                Some(d) if d != recorded => return Err(format!("{} in {} does not hold what the scan read: its digest differs from the one its inventory recorded", path.display(), root.display())),
                Some(_) => {}
            }
        }
        if let Some(path) = now.keys().find(|p| !inv.files.contains_key(*p)) {
            return Err(format!("{} is in {}, and was not when the scan read the tree", path.display(), root.display()));
        }
        return Ok(Some(Held::Files { files: inv.files.len() }));
    }
    if inv.digests.is_empty() {
        return Ok(None);
    }
    if let Some(path) = inv.sources.iter().find(|p| !inv.digests.contains_key(*p)) {
        return Err(format!("the scan's inventory holds no digest of {}", path.display()));
    }
    // Every source of the tree the inventory read, the ones it lists among them.
    for (path, recorded) in &inv.digests {
        let now = match std::fs::read(root.join(path)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(format!("{} is not in {}, and the scan read it", path.display(), root.display())),
            Err(e) => return Err(format!("{} could not be read in {}: {e}", path.display(), root.display())),
        };
        use sha2::{Digest, Sha256};
        if format!("{:x}", Sha256::digest(&now)) != *recorded {
            return Err(format!("{} in {} does not hold what the scan read: its digest differs from the one its inventory recorded", path.display(), root.display()));
        }
    }
    // And nothing beside them: a source added since (a header found first on an include path) changes what is built.
    if let Some(path) = whole_tree(scope).map_err(|e| e.to_string())?.sources.iter().find(|p| !inv.digests.contains_key(*p)) {
        return Err(format!("{} is in {}, and was not when the scan read the tree", path.display(), root.display()));
    }
    Ok(Some(Held::Sources { sources: inv.digests.len() }))
}

/// The always-first layer: resolves and persists the inventory, with the
/// digest of every source of the tree (`with_digests`) and of every file a
/// container receives (`file_digests`). An inventory read again, in a
/// resume that runs this layer once more, keeps the digests the first read
/// recorded, and records none it did not: they describe the tree the
/// scan's other layers read, which a resume holds the tree to (`held`),
/// and digests read later would vouch for records made of another tree.
#[derive(Debug, Default, Clone, Copy)]
pub struct InventoryLayer;

#[async_trait]
impl Layer for InventoryLayer {
    fn name(&self) -> &str {
        NAME
    }

    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
        let scope = ctx.scope.clone();
        let data_dir = ctx.config.data_dir_for(&ctx.scope.root);
        let first = ctx.store.inventory(ctx.scan)?;
        let inv = tokio::task::spawn_blocking(move || -> Result<SourceInventory> {
            if let Some(first) = first {
                return Ok(SourceInventory { digests: first.digests, files: first.files, ..resolve(&scope)? });
            }
            let mut inv = with_digests(&scope)?;
            inv.files = file_digests(&scope.root, Some(&data_dir))?;
            Ok(inv)
        })
        .await
        .map_err(|e| Error::Other(format!("inventory task failed: {e}")))??;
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

    /// The tree is compared by every file a container receives: a table a
    /// source includes, a header the ignore rules hide, a file added where
    /// they hide it, are what a build reads as much as a source. `.git` and
    /// the data directory are no container's.
    #[test]
    fn a_tree_is_held_by_every_file_a_container_receives() {
        let root = fixture_project();
        for (p, body) in [("src/table.inc", "1, 2, 3, 4,"), ("vendor/limits.h", "#define LIMIT 4\n")] {
            fs::write(root.join(p), body).unwrap();
        }
        let data = root.join(".ngnomes");
        let sc = scope(&root, ScanKind::Full);
        let mut inv = with_digests(&sc).unwrap();
        inv.files = file_digests(&root, Some(&data)).unwrap();
        let has = |p: &str| inv.files.contains_key(&PathBuf::from(p));
        assert!(has("src/table.inc") && has("vendor/limits.h") && has("vendor/dep.c") && has(".gitignore") && has(".github/workflows/ci.yml"), "{:?}", inv.files.keys());
        assert!(!has(".git/config") && !has(".ngnomes/config.toml"), "{:?}", inv.files.keys());
        // The project's own `.ngnomes` holds its configuration wherever the data directory is.
        let elsewhere = file_digests(&root, Some(&std::env::temp_dir().join("ngnomes-data-elsewhere"))).unwrap();
        assert_eq!(elsewhere, inv.files);
        assert_eq!(held(&sc, &inv, Some(&data)), Ok(Some(Held::Files { files: inv.files.len() })));
        // The scan's own data changes as it runs: never compared.
        fs::write(data.join("events.jsonl"), "{}\n").unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        assert!(held(&sc, &inv, Some(&data)).is_ok());
        for (p, body) in [("src/table.inc", "1, 2,"), ("vendor/limits.h", "#define LIMIT 9\n")] {
            let before = fs::read_to_string(root.join(p)).unwrap();
            fs::write(root.join(p), body).unwrap();
            assert!(held(&sc, &inv, Some(&data)).unwrap_err().contains(&format!("{p} in")), "{p}");
            fs::write(root.join(p), before).unwrap();
        }
        fs::write(root.join("vendor/extra.c"), "int extra;\n").unwrap();
        assert!(held(&sc, &inv, Some(&data)).unwrap_err().contains("vendor/extra.c is in"));
        fs::remove_file(root.join("vendor/extra.c")).unwrap();
        // An inventory of the sources' digests alone compares the sources: the table is not one.
        inv.files.clear();
        fs::write(root.join("src/table.inc"), "9, 9,").unwrap();
        assert_eq!(held(&sc, &inv, Some(&data)), Ok(Some(Held::Sources { sources: inv.digests.len() })));
        inv.digests.clear();
        assert_eq!(held(&sc, &inv, Some(&data)), Ok(None));
        fs::remove_dir_all(&root).ok();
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
        // A targeted scan is walked from the project root too, so the
        // .gitignore files above its subtree still apply.
        let kind = ScanKind::Targeted { paths: vec![PathBuf::from("src")], subsystem: None };
        let inv = resolve(&scope(&root, kind)).unwrap();
        assert!(!inv.sources.iter().any(|p| p.ends_with("scratch.c")));
        assert_eq!(inv.sources.len(), 3);
        fs::remove_dir_all(&root).ok();
    }

    /// Writes each (path, body) under `dir`.
    fn write(dir: &Path, files: &[(&str, &str)]) {
        for (p, body) in files {
            let full = dir.join(p);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, body).unwrap();
        }
    }

    fn sources(root: &Path) -> Vec<String> {
        resolve(&scope(root, ScanKind::Full)).unwrap().sources.iter().map(|p| p.to_string_lossy().into_owned()).collect()
    }

    /// The ignore files of the directories above a checkout's root are no
    /// rules of the project: a `p.c` rule there once dropped `src/p.c`, and
    /// a home directory whose `.gitignore` says `*` left a project under it
    /// with no sources. That holds for a checkout whose `.git` is the file a
    /// worktree has, and for one in a subdirectory of a directory that has
    /// such rules.
    #[test]
    fn the_rules_above_a_checkout_s_root_leave_out_nothing() {
        let dir = std::env::temp_dir().join(format!("ngnomes-inv-{}", uuid::Uuid::new_v4()));
        write(&dir, &[
            (".gitignore", "p.c\n*\n"),
            (".ignore", "k.c\n"),
            ("proj/.git/HEAD", "ref: refs/heads/main\n"),
            ("proj/src/p.c", ""),
            ("proj/src/k.c", ""),
            ("worktree/.git", "gitdir: /elsewhere/.git/worktrees/w\n"),
            ("worktree/src/p.c", ""),
            ("home/repo/.git/HEAD", "ref: refs/heads/main\n"),
            ("home/repo/lib/proj/src/p.c", ""),
        ]);
        assert_eq!(sources(&dir.join("proj")), ["src/k.c", "src/p.c"]);
        assert_eq!(sources(&dir.join("worktree")), ["src/p.c"]);
        assert_eq!(sources(&dir.join("home/repo/lib/proj")), ["src/p.c"]);
        assert_eq!(checkout_root(&dir.join("home/repo/lib/proj").canonicalize().unwrap()), Some(dir.join("home/repo").canonicalize().unwrap()));
        fs::remove_dir_all(&dir).ok();
    }

    /// A project in a subdirectory of a checkout keeps the checkout's rules
    /// above it, as git applies them: each from its own directory (an
    /// anchored rule of the checkout's root names the path from there), a
    /// deeper rule before a shallower one (the project's `!r.c` takes back
    /// what the checkout's root leaves out), and a rule that leaves out a
    /// directory leaves out what is under it. `scripts/test_stagebench.py`
    /// lists the same tree with git, as `tree_sources` does, and gets the
    /// same sources.
    #[test]
    fn a_subdirectory_of_a_checkout_keeps_the_checkout_s_rules_above_it() {
        let dir = std::env::temp_dir().join(format!("ngnomes-inv-{}", uuid::Uuid::new_v4()));
        write(&dir, &[
            (".gitignore", "a.c\n"),
            ("repo/.git/HEAD", "ref: refs/heads/main\n"),
            ("repo/.gitignore", "q.c\nr.c\nbuild/\n/lib/proj/src/anchored.c\n"),
            ("repo/lib/.ignore", "x.c\n"),
            ("repo/lib/proj/src/.gitignore", "!r.c\n"),
            ("repo/lib/proj/src/a.c", ""),
            ("repo/lib/proj/src/q.c", ""),
            ("repo/lib/proj/src/r.c", ""),
            ("repo/lib/proj/src/x.c", ""),
            ("repo/lib/proj/src/anchored.c", ""),
            ("repo/lib/proj/build/b.c", ""),
            ("repo/anchored.c", ""),
        ]);
        assert_eq!(sources(&dir.join("repo/lib/proj")), ["src/a.c", "src/r.c"]);
        // The checkout's own walk is the same walk, and its rules apply there as they do below.
        assert_eq!(sources(&dir.join("repo")), ["anchored.c", "lib/proj/src/a.c", "lib/proj/src/r.c"]);
        // A targeted scan of the subdirectory reads the same rules.
        let kind = ScanKind::Targeted { paths: vec![PathBuf::from("src")], subsystem: None };
        let inv = resolve(&scope(&dir.join("repo/lib/proj"), kind)).unwrap();
        assert_eq!(inv.sources, vec![PathBuf::from("src/a.c"), PathBuf::from("src/r.c")]);
        fs::remove_dir_all(&dir).ok();
    }

    /// A project the rules of the checkout it sits in leave out (a tree
    /// unpacked into a directory the checkout ignores, a project under a
    /// home directory kept as a checkout whose `.gitignore` says `*`) is no
    /// part of that checkout: git would list none of it, and the scan was
    /// asked for it. It is walked alone, by its own rules.
    #[test]
    fn a_project_its_checkout_leaves_out_is_walked_by_its_own_rules() {
        let dir = std::env::temp_dir().join(format!("ngnomes-inv-{}", uuid::Uuid::new_v4()));
        write(&dir, &[
            ("repo/.git/HEAD", "ref: refs/heads/main\n"),
            ("repo/.gitignore", "/vendor/\nq.c\n"),
            ("repo/vendor/libdep/.gitignore", "gen.c\n"),
            ("repo/vendor/libdep/src/z.c", ""),
            ("repo/vendor/libdep/src/q.c", ""),
            ("repo/vendor/libdep/src/gen.c", ""),
            ("home/.git/HEAD", "ref: refs/heads/main\n"),
            ("home/.gitignore", "*\n!.profile\n"),
            ("home/src/proj/src/a.c", ""),
        ]);
        assert_eq!(sources(&dir.join("repo/vendor/libdep")), ["src/q.c", "src/z.c"]);
        assert_eq!(sources(&dir.join("home/src/proj")), ["src/a.c"]);
        fs::remove_dir_all(&dir).ok();
    }

    /// The walker reads the ignore files above where it starts whatever it
    /// is told. A rule there that it cannot parse (`{a,b`, which git reads as
    /// a name) once failed the inventory of every project below it; it is
    /// no rule of the project and decides nothing. In the checkout's own
    /// files, as in the project's, such a rule is passed over and the
    /// file's other rules apply.
    #[test]
    fn a_rule_the_walker_cannot_parse_fails_nothing() {
        let dir = std::env::temp_dir().join(format!("ngnomes-inv-{}", uuid::Uuid::new_v4()));
        write(&dir, &[
            (".gitignore", "{a,b\n"),
            ("proj/.git/HEAD", "ref: refs/heads/main\n"),
            ("proj/src/a.c", ""),
            ("repo/.git/HEAD", "ref: refs/heads/main\n"),
            ("repo/.gitignore", "{c,d\nq.c\n"),
            ("repo/lib/src/a.c", ""),
            ("repo/lib/src/q.c", ""),
        ]);
        assert_eq!(sources(&dir.join("proj")), ["src/a.c"]);
        assert_eq!(sources(&dir.join("repo/lib")), ["src/a.c"]);
        fs::remove_dir_all(&dir).ok();
    }

    /// A directory between the checkout's root and the project that can be
    /// passed through but not listed keeps the walk from getting down to
    /// the project from there, so the project is walked alone.
    #[cfg(unix)]
    #[test]
    fn a_directory_on_the_way_that_cannot_be_listed_leaves_the_project_walked_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ngnomes-inv-{}", uuid::Uuid::new_v4()));
        write(&dir, &[("repo/.git/HEAD", "ref: refs/heads/main\n"), ("repo/.gitignore", "q.c\n"), ("repo/lib/proj/src/a.c", ""), ("repo/lib/proj/src/q.c", "")]);
        let lib = dir.join("repo/lib");
        fs::set_permissions(&lib, fs::Permissions::from_mode(0o311)).unwrap();
        // Where permissions bind (not as root).
        if fs::read_dir(&lib).is_err() {
            assert_eq!(sources(&lib.join("proj")), ["src/a.c", "src/q.c"]);
        }
        fs::set_permissions(&lib, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&dir).ok();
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
