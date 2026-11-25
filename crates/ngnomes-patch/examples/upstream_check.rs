//! Put upstream fixes against the reproducers of a stored scan: which of
//! the scan's reproducers does each fix silence?
//!
//!   cargo run --release -p ngnomes-patch --example upstream_check -- DIR SCAN_ID FIXES.json OUT.json
//!
//! DIR is the scanned tree and SCAN_ID one of its scans that ran through
//! reproduction; DIR must be the tree the scan read, as it read it, or
//! nothing is run: its recorded root, and every file of the tree a
//! container receives (the whole tree's, whatever the scan targeted) by
//! the digest the inventory recorded of each, with no file added or gone
//! since; for an inventory written before those were kept, in part, every
//! C or C++ source of the tree by its digest; or, for an inventory written
//! before any digest was kept, in part: the bodies and signatures of the
//! functions its facts recorded, the sizes of the sources it lists, and
//! the whole content of every file a stored record holds a digest of. The
//! check says which, and so does OUT.json (`tree`). A scan with neither
//! digests nor facts, or with facts and no whole file's digest, is
//! refused, and so is a sandbox whose containers are the checkout itself
//! (a bind mount, the host backend). FIXES.json is what `scripts/casegen.py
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
//! could not be run with the fix in (did not build, ran out of time, or did
//! not end on its own).
//! OUT.json is written, whole and in place of the last, after the control
//! and after each fix (`complete` once every fix is read): a check cut
//! short leaves what it read. The record an earlier check left there is
//! removed before anything is read, so a check that stops before its
//! control (a tree it refuses, fixes it cannot read, a sandbox it cannot
//! reach) leaves none. A fix whose check failed in the sandbox is
//! recorded unchecked, with the error. The record names the binary that
//! wrote it (`binary`: its path, its SHA-256 and the pin beside it that
//! lists it, `ngnomes_patch::upstream::identity`), so a score of it is held
//! to the check its run was given. Needs Docker and the scan's images;
//! asks no model and writes nothing to the scan's store.

use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::config::Config;
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_orchestrator::LayerContext;
use ngnomes_patch::upstream::{check_into, clear_record, identity, NotChecked};
use ngnomes_store::{FileStore, Store};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, scan, fixes, out, rest @ ..] = args.as_slice() else {
        eprintln!("usage: upstream_check DIR SCAN_ID FIXES.json OUT.json [CONFIG.toml]");
        std::process::exit(2);
    };
    // Before anything can fail: no earlier record outlives a check that stopped.
    let out = PathBuf::from(out);
    clear_record(&out)?;
    let root = std::fs::canonicalize(PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let config = Config::resolve(&root, rest.first().map(PathBuf::from).as_deref())?;
    let store: Arc<dyn Store> = Arc::new(FileStore::open(&config.data_dir_for(&root))?);
    let sandboxes = ngnomes_sandbox::provider_for(&config.sandbox);
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: std::env::var("USER").unwrap_or_else(|_| "operator".into()) };
    // No model is called, so none is set up: a call would fail, loudly.
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_llm::UnavailableProvider::new("the upstream check asks no model"));
    let ctx = LayerContext::new(scan, scope, Arc::new(config), Arc::clone(&store), llm, sandboxes);
    // What this check is, as its record names it: read once, before anything runs.
    let binary = identity(&std::env::current_exe()?);
    match check_into(&ctx, &PathBuf::from(fixes), &out, &binary).await {
        Ok(_) => Ok(()),
        Err(NotChecked::Refused(why)) => {
            eprintln!("refusing to check scan {scan} against {}: {why}", root.display());
            std::process::exit(2);
        }
        Err(NotChecked::Failed(why)) => {
            eprintln!("the check of scan {scan} could not be made: {why}");
            std::process::exit(1);
        }
    }
}
