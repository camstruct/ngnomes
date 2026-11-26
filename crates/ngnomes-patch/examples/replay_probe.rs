//! Replay chosen reproducers of a stored scan as the upstream check's
//! control does, and show what each run was: its record, what the parser
//! read, the text the agent would be shown and the run's logs.
//!
//!   cargo run --release -p ngnomes-patch --example replay_probe -- DIR SCAN_ID CONFIG.toml OUT_DIR ID_PREFIX...
//!
//! DIR must be the tree the scan read, as the check requires
//! (`ngnomes_patch::upstream::same_tree`); a record the control does not
//! run (one the reproduction layer found flaky, or whose files and commands
//! do not rebuild its reproducer) is named and not run. Each other
//! reproducer is put in a fresh, network-less container of its cluster's
//! sanitizer image, as the check's control puts it: the plain build's own
//! directory dropped, the variant built under the sandbox's own limits, the
//! container then held to the reproduction layer's
//! (`ngnomes_patch::upstream::run_limits`), the reproducer directory
//! emptied and its own files written, and the reproducer run once
//! (`ngnomes_repro::tools::execute_run`, the call the check's replays
//! make). OUT_DIR gets `<id>.record.json`, `<id>.output.txt` (the text the
//! agent is shown, its output cut short), the run's whole logs as the
//! reproduction layer stores them (`<id>.run-log.*.txt` holds the output
//! the run captured) and, where the variant did not build,
//! `<id>.build.txt`. Asks no model and writes nothing to the scan's store.
//! For diagnosis only: the check's verdicts come from `upstream_check`.

use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::config::Config;
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_orchestrator::LayerContext;
use ngnomes_patch::tools::{build_variant, prepare, ClusterJob};
use ngnomes_sandbox::{ExecOptions, SandboxSpec};
use ngnomes_store::{FileStore, Store};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, scan, config, out, ids @ ..] = args.as_slice() else {
        eprintln!("usage: replay_probe DIR SCAN_ID CONFIG.toml OUT_DIR ID_PREFIX...");
        std::process::exit(2);
    };
    let root = std::fs::canonicalize(PathBuf::from(dir))?;
    let out = PathBuf::from(out);
    std::fs::create_dir_all(&out)?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let config = Config::resolve(&root, Some(PathBuf::from(config).as_path()))?;
    if let Some(why) = ngnomes_patch::upstream::not_fresh(&config.sandbox) {
        eprintln!("refusing: {why}");
        std::process::exit(2);
    }
    let store: Arc<dyn Store> = Arc::new(FileStore::open(&config.data_dir_for(&root))?);
    let sandboxes = ngnomes_sandbox::provider_for(&config.sandbox);
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: std::env::var("USER").unwrap_or_else(|_| "operator".into()) };
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_llm::UnavailableProvider::new("the replay probe asks no model"));
    let ctx = LayerContext::new(scan, scope, Arc::new(config), Arc::clone(&store), llm, sandboxes);
    match ngnomes_patch::upstream::same_tree(&ctx) {
        Ok(compared) => println!("tree: {compared}"),
        Err(why) => {
            eprintln!("refusing to replay scan {scan} on {}: {why}", root.display());
            std::process::exit(2);
        }
    }
    let evidence = ngnomes_repro::tools::Evidence { store: Arc::new(ngnomes_store::MemoryStore::new()), scan, created_by: "replay-probe".into() };
    let jobs = ngnomes_patch::upstream::replays(&ctx).await?;
    let limits = ngnomes_patch::upstream::run_limits(&ctx);
    let opts = ExecOptions::timeout(120);
    for job in &jobs {
        for info in &job.reproducers {
            let id = info.repro.id.to_string();
            if !ids.iter().any(|p| id.starts_with(p.as_str())) {
                continue;
            }
            println!("== {id} cluster {} variant {} image {}", job.cluster.id, job.variant.name(), job.image);
            if info.repro.flaky || info.repro.not_self_contained {
                println!("   not run: the control never runs a record {}", if info.repro.flaky { "the reproduction layer found flaky (it reads as intermittent)" } else { "whose files and commands do not rebuild its reproducer (it reads as could not run)" });
                continue;
            }
            let sb = ctx.sandboxes.create(&SandboxSpec::new(ctx.scope.root.clone(), Some(job.image.clone()), false, "replay-probe")).await?;
            let result: Result<(), Box<dyn std::error::Error>> = async {
                if let Some(plain) = job.plain_dropped() {
                    println!("   dropping the plain build's directory {plain}");
                    sb.exec(&ngnomes_repro::tools::drop_command(plain), &opts).await?;
                }
                let (compiles, log) = build_variant(sb.as_ref(), job).await?;
                println!("   variant build: {}", if compiles { "ok" } else { "FAILED" });
                if !compiles {
                    std::fs::write(out.join(format!("{id}.build.txt")), &log)?;
                    return Ok(());
                }
                if !sb.limit(&limits).await? {
                    return Err(format!("the {} sandbox cannot hold the run to the reproduction layer's limits", sb.backend()).into());
                }
                sb.exec(&ngnomes_repro::tools::clear_command(), &opts).await?;
                let mut one = ClusterJob::clone(job);
                one.reproducers = vec![info.clone()];
                let one = prepare(sb.as_ref(), &one).await?.into_owned();
                let ri = &one.reproducers[0];
                let repeat = ngnomes_patch::replay_executions(&ri.repro).max(ngnomes_repro::tools::default_executions(&ri.target, &one.settings));
                println!("   build: {}\n   run: {}\n   executions asked: {repeat}", ri.build, ri.run);
                let (record, obs, text) = ngnomes_repro::tools::execute_run(sb.as_ref(), &ri.target, &one.settings, &evidence, 99, &ri.build, &ri.run, Some(repeat), ri.observe.as_ref(), ri.peer.as_ref()).await?;
                println!(
                    "   outcome {:?} matched {} exit {:?} executions {} unfinished {:?}",
                    record.outcome, record.matched_expected, record.exit_code, record.executions, record.unfinished
                );
                if let Some(sig) = &record.signature {
                    println!("   signature {} {} {:?}", sig.tool, sig.kind, sig.frames.iter().take(4).collect::<Vec<_>>());
                }
                if let Some(o) = &obs {
                    println!("   parsed {:?} {:?}", o.outcome, o.signature.as_ref().map(|s| (s.tool.clone(), s.kind.clone(), s.frames.iter().take(4).cloned().collect::<Vec<_>>())));
                }
                std::fs::write(out.join(format!("{id}.record.json")), serde_json::to_string_pretty(&record)?)?;
                std::fs::write(out.join(format!("{id}.output.txt")), &text)?;
                // The run's own logs, as the reproduction layer would store them.
                let kinds: std::collections::HashMap<String, String> = evidence.store.artifacts(scan)?.into_iter().map(|a| (a.id, a.kind)).collect();
                for a in &record.artifacts {
                    if let Some(bytes) = evidence.store.artifact_bytes(scan, a)? {
                        let kind = kinds.get(a).cloned().unwrap_or_else(|| "artifact".into());
                        std::fs::write(out.join(format!("{id}.{kind}.{}.txt", &a[..12])), bytes)?;
                    }
                }
                Ok(())
            }
            .await;
            let _ = sb.destroy().await;
            if let Err(e) = result {
                println!("   error: {e}");
            }
        }
    }
    Ok(())
}
