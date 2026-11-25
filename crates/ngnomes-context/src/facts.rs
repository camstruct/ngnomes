//! Pass 1: static facts into the store.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use ngnomes_analysis::clang::{self, CompileCommand};
use ngnomes_analysis::{extract_raw, finalize, Facts, FactsOptions};
use ngnomes_core::domain::SourceInventory;
use ngnomes_core::error::{Error, Result};
use ngnomes_orchestrator::LayerContext;
use ngnomes_sandbox::{ExecOptions, SandboxSpec};
use serde::Deserialize;

#[derive(Deserialize)]
struct CompileEntry {
    directory: Option<String>,
    file: String,
}

/// Files named in a compile database, as paths relative to the project
/// (the database was produced inside the container at `workdir`).
pub fn compiled_files(bytes: &[u8], workdir: &str) -> HashSet<PathBuf> {
    let entries: Vec<CompileEntry> = serde_json::from_slice(bytes).unwrap_or_default();
    let wd = workdir.trim_end_matches('/');
    entries
        .into_iter()
        .map(|e| {
            let p = Path::new(&e.file);
            let abs = if p.is_absolute() { p.to_path_buf() } else { Path::new(e.directory.as_deref().unwrap_or(wd)).join(p) };
            let s = abs.to_string_lossy().to_string();
            let rel = s.strip_prefix(&format!("{wd}/")).map(String::from).unwrap_or(s);
            PathBuf::from(normalize(&rel))
        })
        .collect()
}

fn normalize(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    out.join("/")
}

/// Operator hints of the form `entry: name1, name2`.
pub fn hint_entries(hints: Option<&str>) -> Vec<String> {
    hints
        .unwrap_or("")
        .lines()
        .filter_map(|l| l.trim().strip_prefix("entry:"))
        .flat_map(|names| names.split(',').map(|n| n.trim().to_string()))
        .filter(|n| !n.is_empty())
        .collect()
}

/// Compile commands whose translation unit is an in-scope source.
pub fn select_commands(cmds: Vec<CompileCommand>, inventory: &SourceInventory, workdir: &str, root: &Path) -> Vec<CompileCommand> {
    let wanted: HashSet<&PathBuf> = inventory.sources.iter().collect();
    cmds.into_iter()
        .filter(|c| {
            let abs = if Path::new(&c.file).is_absolute() { c.file.clone() } else { format!("{}/{}", c.directory.trim_end_matches('/'), c.file) };
            clang::relative(&abs, workdir, root).map(|r| wanted.contains(&r)).unwrap_or(false)
        })
        .collect()
}

/// What the clang pass did, for the layer summary.
#[derive(Debug, Default, Clone)]
pub struct ClangOutcome {
    pub ran: bool,
    pub note: String,
    pub stats: clang::MergeStats,
}

/// Run clang in the build container for every compiled in-scope file and
/// merge what it found. Never fails the layer: problems become the note.
async fn clang_pass(ctx: &LayerContext, facts: &mut Facts, inventory: &SourceInventory, image: Option<String>, db: &[u8]) -> ClangOutcome {
    let cfg = &ctx.config.context;
    let workdir = ctx.config.sandbox.workdir.clone();
    let cmds = select_commands(clang::compile_commands(db), inventory, &workdir, &ctx.scope.root);
    if cmds.is_empty() {
        return ClangOutcome { note: "no compile commands for in-scope files".into(), ..Default::default() };
    }
    let spec = SandboxSpec::new(ctx.scope.root.clone(), image, false, "clang-facts");
    let sandbox = match ctx.sandboxes.create(&spec).await {
        Ok(s) => s,
        Err(e) => return ClangOutcome { note: format!("sandbox unavailable: {e}"), ..Default::default() },
    };
    let probe = sandbox.exec("command -v clang >/dev/null 2>&1 && clang --version | head -1", &ExecOptions::timeout(30)).await;
    if !probe.as_ref().map(|o| o.success()).unwrap_or(false) {
        let _ = sandbox.destroy().await;
        return ClangOutcome { note: "clang not present in the build image (install clang in the sandbox image to enable)".into(), ..Default::default() };
    }
    let started = std::time::Instant::now();
    let mut found = Vec::new();
    let mut tables = Vec::new();
    let mut failed = 0usize;
    let mut done = 0usize;
    let mut units: Vec<String> = Vec::new();
    let out_path = "/tmp/ngnomes-ast.json";
    for cmd in &cmds {
        if started.elapsed().as_secs() > cfg.clang_timeout_secs || ctx.past(0.35) {
            break;
        }
        let line = clang::ast_dump_command(cmd, out_path);
        match sandbox.exec(&line, &ExecOptions::timeout(120)).await {
            Ok(o) if o.success() => match sandbox.read_file(out_path).await {
                Ok(bytes) => {
                    let parsed = clang::parse_ast_full(&String::from_utf8_lossy(&bytes));
                    if parsed.functions.is_empty() {
                        failed += 1;
                    }
                    let well_formed = parsed.well_formed;
                    found.extend(parsed.functions);
                    tables.extend(parsed.tables);
                    if well_formed {
                        units.push(if Path::new(&cmd.file).is_absolute() { cmd.file.clone() } else { format!("{}/{}", cmd.directory.trim_end_matches('/'), cmd.file) });
                    }
                    done += 1;
                }
                Err(_) => failed += 1,
            },
            _ => failed += 1,
        }
    }
    let _ = sandbox.destroy().await;
    let stats = clang::merge(facts, &found, &tables, &workdir, &ctx.scope.root);
    // Only a complete pass can say what the build leaves out: a function of
    // a file compiled twice may be in the unit that was not reached.
    let excluded = if done == cmds.len() { clang::mark_excluded(facts, &units, &workdir, &ctx.scope.root) } else { 0 };
    ctx.progress("clang facts", done as u64, cmds.len() as u64);
    ClangOutcome {
        ran: true,
        note: format!(
            "{done}/{} file(s){}, +{} function(s), +{} call(s), {excluded} definition(s) not in this build, {}s",
            cmds.len(),
            if failed > 0 { format!(" ({failed} failed)") } else { String::new() },
            stats.functions_added,
            stats.calls_added,
            started.elapsed().as_secs()
        ),
        stats,
    }
}

pub async fn run(ctx: &LayerContext, inventory: &SourceInventory) -> Result<(Facts, ClangOutcome)> {
    // Compile database: from this project's validated profile, by its key
    // (`ngnomes_build::scan_profile`), never another project's.
    let profile = ngnomes_build::scan_profile(ctx.store.as_ref(), &ctx.scope.root, inventory, &ctx.config.sandbox, |p| p.compile_db_export.is_some())?;
    let db_bytes = profile.as_ref().and_then(|p| std::fs::read(p.compile_db_export.clone().unwrap()).ok());
    let image = profile.as_ref().and_then(|p| p.image.clone());
    let compiled = db_bytes.as_ref().map(|bytes| compiled_files(bytes, &ctx.config.sandbox.workdir));

    let opts = FactsOptions { hint_entries: hint_entries(ctx.operator_hints.as_deref()), compiled_files: compiled };
    let root = ctx.scope.root.clone();
    // Facts always cover the whole tree: a targeted scan narrows what the
    // model looks at, not what the call graph knows about. The inventory
    // layer keeps the digests of the same sources (`whole_tree`).
    let inv = match &ctx.scope.kind {
        ngnomes_core::scope::ScanKind::Full => inventory.clone(),
        ngnomes_core::scope::ScanKind::Targeted { .. } => ngnomes_orchestrator::inventory::whole_tree(&ctx.scope).unwrap_or_else(|_| inventory.clone()),
    };
    let (root2, inv2) = (root.clone(), inv.clone());
    let mut facts = tokio::task::spawn_blocking(move || extract_raw(&root2, &inv2))
        .await
        .map_err(|e| Error::Other(format!("facts task failed: {e}")))??;
    let mut clang_outcome = match (&db_bytes, ctx.config.context.clang, image.is_some() || ctx.sandboxes.backend() == ngnomes_core::config::SandboxBackend::Host) {
        (Some(db), true, true) => clang_pass(ctx, &mut facts, &inv, image, db).await,
        (None, true, _) => ClangOutcome { note: "no compile database (Layer 1 did not record one)".into(), ..Default::default() },
        (_, false, _) => ClangOutcome { note: "disabled (context.clang = false)".into(), ..Default::default() },
        _ => ClangOutcome { note: "no build image to run clang in".into(), ..Default::default() },
    };
    // What the facts were read with: the profile whose database says what compiles.
    if let Some(p) = profile.as_ref().filter(|_| db_bytes.is_some()) {
        clang_outcome.note.push_str(&format!("; compile database of profile {}:{}", p.key.name, &p.key.content_hash[..p.key.content_hash.len().min(12)]));
    }
    finalize(&mut facts, &inv, &opts);

    for f in &facts.functions {
        ctx.store.put_function(ctx.scan, f.clone())?;
    }
    for t in &facts.types {
        ctx.store.put_type(ctx.scan, t.clone())?;
    }
    // Written whole, and when there are none: facts without the file were
    // made before typedef names were recorded.
    ctx.store.put_typedefs(ctx.scan, facts.typedefs.clone())?;
    for e in &facts.call_edges {
        ctx.store.put_call_edge(ctx.scan, e.clone())?;
    }
    Ok((facts, clang_outcome))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_db_paths_become_project_relative() {
        let db = br#"[{"directory":"/work/.ngnomes/build","file":"/work/src/a.c"},{"directory":"/work/.ngnomes/build","file":"../../src/b.c"},{"directory":"/work","file":"./lib/c.c"}]"#;
        let set = compiled_files(db, "/work");
        for p in ["src/a.c", "src/b.c", "lib/c.c"] {
            assert!(set.contains(&PathBuf::from(p)), "{p} in {set:?}");
        }
        assert!(compiled_files(b"garbage", "/work").is_empty());
    }

    #[test]
    fn only_in_scope_translation_units_are_selected() {
        let inv = SourceInventory { sources: vec![PathBuf::from("src/a.c"), PathBuf::from("src/b.c")], ..Default::default() };
        let cmds = vec![
            CompileCommand { directory: "/work/build".into(), file: "/work/src/a.c".into(), args: vec!["cc".into()] },
            CompileCommand { directory: "/work".into(), file: "src/b.c".into(), args: vec!["cc".into()] },
            CompileCommand { directory: "/work".into(), file: "tests/t.c".into(), args: vec!["cc".into()] },
        ];
        let sel = select_commands(cmds, &inv, "/work", Path::new("/host/proj"));
        assert_eq!(sel.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(), vec!["/work/src/a.c", "src/b.c"]);
    }

    #[test]
    fn entry_hints_are_parsed() {
        assert_eq!(hint_entries(Some("look at net\nentry: parse_packet, handle_req \nentry:x")), vec!["parse_packet", "handle_req", "x"]);
        assert!(hint_entries(None).is_empty());
    }
}
