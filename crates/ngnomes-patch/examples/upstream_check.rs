//! Put upstream fixes against the reproducers of a stored scan: which of
//! the scan's reproducers does each fix silence?
//!
//!   cargo run --release -p ngnomes-patch --example upstream_check -- DIR SCAN_ID FIXES.json OUT.json
//!
//! DIR is the scanned tree and SCAN_ID one of its scans that ran through
//! reproduction. FIXES.json is what `scripts/casegen.py fixed` writes for
//! a scan set: per known defect, the files its fix changes, each as it
//! is in the scanned tree and as it is with the fix in
//! (`[{"case": "…", "changes": [{"path", "before", "after"}], "base": […]}]`).
//! A fix that applies only on top of earlier ones carries those as
//! `base`: a reproducer counts for it when it still fires with the base
//! in and no longer fires with the fix in as well.
//!
//! First the reproducers are run on the tree as it was scanned, in a
//! fresh, network-less container of each sanitizer image: that is the
//! control, and only a reproducer that fires there counts for anything.
//! Then, for each fix, the tree is rebuilt with it in and the
//! reproducers are run again (`ngnomes_patch::upstream`). OUT.json lists
//! per case the reproducers the fix silences with the defect's lines
//! shown to run, read where the fix put them (`silenced`), those it
//! silences with the lines unreached, unknown or deleted by the fix
//! (`silent_unreached`), those that still fire (`still`) and those that
//! could not be run with the fix in (did not build, or ran out of time). Needs Docker and the scan's
//! images; asks no model and writes nothing to the scan's store.

use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::config::Config;
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_orchestrator::LayerContext;
use ngnomes_patch::diff::FileChange;
use ngnomes_patch::upstream::{check, replays, verdict, State};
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, scan, fixes, out, rest @ ..] = args.as_slice() else {
        eprintln!("usage: upstream_check DIR SCAN_ID FIXES.json OUT.json [CONFIG.toml]");
        std::process::exit(2);
    };
    let root = std::fs::canonicalize(PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let config = Config::resolve(&root, rest.first().map(PathBuf::from).as_deref())?;
    let store: Arc<dyn Store> = Arc::new(FileStore::open(&config.data_dir_for(&root))?);
    let sandboxes = ngnomes_sandbox::provider_for(&config.sandbox);
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: std::env::var("USER").unwrap_or_else(|_| "operator".into()) };
    // No model is called, so none is set up: a call would fail, loudly.
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_llm::UnavailableProvider::new("the upstream check asks no model"));
    let ctx = LayerContext::new(scan, scope, Arc::new(config), Arc::clone(&store), llm, sandboxes);
    let jobs = replays(&ctx).await?;
    let control = check(&ctx, &jobs, &[]).await?;
    let count = |state: State| control.runs.iter().filter(|r| r.state == state).count();
    eprintln!("{} cluster(s) with a matched reproducer; on the tree as scanned {} reproducer(s) fire, {} are silent and {} could not be run", jobs.len(), count(State::Fires), count(State::Silent), count(State::CouldNotRun));
    let fixes: Vec<Fix> = serde_json::from_str(&std::fs::read_to_string(fixes)?)?;
    let mut records = Vec::new();
    for fix in &fixes {
        if fix.changes.is_empty() || count(State::Fires) == 0 {
            records.push(serde_json::json!({"case": fix.case, "checked": false, "silenced": [], "silent_unreached": [], "still": [], "could_not_run": []}));
            continue;
        }
        // What the earlier fixes alone already silence is not this fix's doing.
        let before = if fix.base.is_empty() { Default::default() } else { verdict(&control, &check(&ctx, &jobs, &changes(&fix.base)).await?) };
        let fixed = check(&ctx, &jobs, &changes(&fix.changes)).await?;
        let mut v = verdict(&control, &fixed);
        v.silenced.retain(|id| !before.silenced.contains(id) && !before.silent_unreached.contains(id));
        v.silent_unreached.retain(|id| !before.silenced.contains(id) && !before.silent_unreached.contains(id));
        eprintln!("{}: {} silenced, {} silent with the defect's lines not shown to run, {} still firing, {} could not be run{}", fix.case, v.silenced.len(), v.silent_unreached.len(), v.still.len(), v.could_not_run.len(), if fixed.compiles { "" } else { " (the build with the fix in failed)" });
        records.push(serde_json::json!({
            "case": fix.case, "checked": true, "applies": fixed.applies, "compiles": fixed.compiles,
            "silenced": v.silenced, "silent_unreached": v.silent_unreached, "still": v.still, "could_not_run": v.could_not_run,
            "runs": fixed.runs, "report": fixed.report,
        }));
    }
    let live: Vec<_> = control.runs.iter().filter(|r| r.state == State::Fires).map(|r| r.reproducer).collect();
    std::fs::write(out, serde_json::to_string_pretty(&serde_json::json!({"control": {"fires": live, "runs": control.runs}, "fixes": records}))?)?;
    Ok(())
}
