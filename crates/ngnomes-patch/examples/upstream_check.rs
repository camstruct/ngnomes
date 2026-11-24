//! Put upstream fixes against the reproducers of a stored scan: which of
//! the scan's reproducers does each fix silence?
//!
//!   cargo run --release -p ngnomes-patch --example upstream_check -- DIR SCAN_ID FIXES.json OUT.json
//!
//! DIR is the scanned tree and SCAN_ID one of its scans that ran through
//! reproduction; DIR must be the tree the scan read, as it read it, or
//! nothing is run: its recorded root, and every C or C++ source of the
//! tree (the whole tree's, which the facts were read from, whatever the
//! scan targeted) by the digest the inventory recorded of each, with no
//! source added or gone since; or, for an inventory written before those
//! were kept, the bodies of the functions its facts recorded and the sizes
//! of the sources it lists. The check says which. A scan with neither
//! digests nor facts is refused. FIXES.json is what `scripts/casegen.py
//! fixed` writes for a scan set: per known defect, the files its fix
//! changes, each as it is in the scanned tree and as it is with the fix in
//! (`[{"case": "…", "changes": [{"path", "before", "after"}], "base": […]}]`).
//! A fix that applies only on top of earlier ones carries those as
//! `base`: a reproducer counts for it when it still fires with the base
//! in and no longer fires with the fix in as well; one silent with the
//! base in already is the earlier fixes' (`earlier`), one that could not
//! be run with the base in says nothing of the fix, and a base that does
//! not apply or build leaves the case unchecked.
//!
//! First the reproducers are run on the tree as it was scanned, in a
//! fresh, network-less container of each sanitizer image: that is the
//! control, and only a reproducer that fires there, on every replay,
//! counts for anything. Then, for each fix, the tree is rebuilt with it in
//! and those reproducers are run again (`ngnomes_patch::upstream`); a
//! silent one is replayed, and is silent only if it stays so. OUT.json
//! lists per case the reproducers the fix silences with the defect's
//! lines shown to run, read where the fix put them (`silenced`), those it
//! silences with the lines unreached, unknown or deleted by the fix
//! (`silent_unreached`), those that still fire (`still`) and those that
//! could not be run with the fix in (did not build, or ran out of time).
//! OUT.json is written, whole and in place of the last, after the control
//! and after each fix (`complete` once every fix is read): a check cut
//! short leaves what it read. A fix whose check failed in the sandbox is
//! recorded unchecked, with the error. The record names the binary that
//! wrote it (`binary`: its path, its SHA-256 and the pin beside it that
//! lists it, `ngnomes_patch::upstream::identity`), so a score of it is held
//! to the check its run was given. Needs Docker and the scan's images;
//! asks no model and writes nothing to the scan's store.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ngnomes_core::config::Config;
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_orchestrator::LayerContext;
use ngnomes_patch::diff::FileChange;
use ngnomes_patch::upstream::{check_all, identity, same_tree, KnownFix};
use ngnomes_store::{FileStore, Store};
use serde::Deserialize;

#[derive(Deserialize)]
struct Change {
    path: String,
    #[serde(default)]
    before: Option<String>,
    after: String,
}

#[derive(Deserialize)]
struct Fix {
    case: String,
    #[serde(default)]
    changes: Vec<Change>,
    #[serde(default)]
    base: Vec<Change>,
}

fn changes(of: &[Change]) -> Vec<FileChange> {
    of.iter().map(|c| FileChange { path: c.path.clone(), before: c.before.clone(), after: c.after.clone() }).collect()
}

/// Write the record whole, beside its place and then into it: a reader
/// never sees half of it, and a check cut short leaves what it had read.
/// It names the binary that wrote it (`binary`).
fn write(out: &Path, record: &serde_json::Value, binary: &serde_json::Value) -> std::io::Result<()> {
    let mut record = record.clone();
    if let Some(fields) = record.as_object_mut() {
        fields.insert("binary".into(), binary.clone());
    }
    let aside = out.with_extension("json.part");
    std::fs::write(&aside, serde_json::to_string_pretty(&record)?)?;
    std::fs::rename(&aside, out)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, scan, fixes, out, rest @ ..] = args.as_slice() else {
        eprintln!("usage: upstream_check DIR SCAN_ID FIXES.json OUT.json [CONFIG.toml]");
        std::process::exit(2);
    };
    let root = std::fs::canonicalize(PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let out = PathBuf::from(out);
    let config = Config::resolve(&root, rest.first().map(PathBuf::from).as_deref())?;
    let store: Arc<dyn Store> = Arc::new(FileStore::open(&config.data_dir_for(&root))?);
    let sandboxes = ngnomes_sandbox::provider_for(&config.sandbox);
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: std::env::var("USER").unwrap_or_else(|_| "operator".into()) };
    // No model is called, so none is set up: a call would fail, loudly.
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_llm::UnavailableProvider::new("the upstream check asks no model"));
    let ctx = LayerContext::new(scan, scope, Arc::new(config), Arc::clone(&store), llm, sandboxes);
    match same_tree(&ctx) {
        Ok(how) => eprintln!("{} holds what scan {scan} read ({how})", root.display()),
        Err(why) => {
            eprintln!("refusing to check scan {scan} against {}: {why}", root.display());
            std::process::exit(2);
        }
    }
    let fixes: Vec<Fix> = serde_json::from_str(&std::fs::read_to_string(fixes)?)?;
    let fixes: Vec<KnownFix> = fixes.iter().map(|f| KnownFix { case: f.case.clone(), changes: changes(&f.changes), base: changes(&f.base) }).collect();
    // What this check is, as the record names it: read once, before anything runs.
    let binary = identity(&std::env::current_exe()?);
    check_all(&ctx, &fixes, |record| write(&out, record, &binary)).await?;
    Ok(())
}
