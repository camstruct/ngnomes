//! The reproductions of a stored scan that the provider's safeguards
//! ended, read as the reproduction layer reads them, and what a resume
//! with `reproduction.retry_refused` would make of each: the layer's own
//! plan (`cluster::plan`), under the configuration the resume would have.
//!
//! No model and no container.
//!
//!   cargo run -p ngnomes-repro --example refused -- DATA_DIR SCAN_ID [CONFIG]
//!
//! CONFIG is the file the resume would be given with `--config`; the
//! user's configuration and the scanned tree's are read as a scan reads
//! them. What the intake takes in (`only_functions`, `include_misuse`,
//! `include_plausible`) decides what is made again: a refused cluster is
//! made again as it was stored when any of its members is in the intake,
//! and is left as it is when none is. Where an earlier version stored
//! another cluster with the same representative, the representative is
//! reproduced in one of them, and its new record takes the place of each.
//!
//! A record written before `Reproducer::refused` existed is known by its
//! notes. A matched record is never refused, whatever its notes say: those
//! with refusals in their notes are counted apart, and so are records
//! whose attempts outlasted a refusal and concluded.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ngnomes_core::config::Config;
use ngnomes_core::domain::{Reproducer, VulnerabilityCandidate};
use ngnomes_repro::cluster;
use ngnomes_store::{FileStore, Store};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (dir, scan, explicit) = match args.as_slice() {
        [dir, scan] => (dir, scan, None),
        [dir, scan, config] => (dir, scan, Some(PathBuf::from(config))),
        _ => {
            eprintln!("usage: refused DATA_DIR SCAN_ID [CONFIG]");
            std::process::exit(2);
        }
    };
    let store = FileStore::open(&PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    // The configuration a resume of the scan would read, asked to make refused clusters again.
    let root = store.scan_run(scan)?.map(|run| run.scope.root).unwrap_or_else(|| Path::new(dir).parent().map(Path::to_path_buf).unwrap_or_default());
    let mut config = Config::resolve(&root, explicit.as_deref())?;
    config.reproduction.retry_refused = true;

    let all = store.candidates(scan)?;
    let candidates: HashMap<uuid::Uuid, &VulnerabilityCandidate> = all.iter().map(|c| (c.id, c)).collect();
    let clusters = store.clusters(scan)?;
    let records = store.reproducers(scan)?;
    let plan = cluster::plan(&all, &records, &clusters, &config.reproduction);
    let refusals = |r: &Reproducer| r.refused_iterations().len();
    let refused: Vec<&Reproducer> = records.iter().filter(|r| r.was_refused()).collect();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for r in &refused {
        // What the resume makes of it, as the layer would. Its candidate
        // reproduced in another cluster gets a new record that takes the
        // refused one's place, as it does in its own.
        let (kind, status) = if plan.stored.iter().any(|cl| Some(cl.id) == r.cluster) {
            ("again", "made again as stored")
        } else if plan.stored.iter().any(|cl| cl.representative == r.candidate) {
            ("elsewhere", "made again in another stored cluster with the same representative")
        } else if plan.fresh.iter().any(|c| c.id == r.candidate) {
            ("elsewhere", "made again in a cluster made afresh (its own is not stored)")
        } else if plan.done.contains(&r.candidate) {
            ("stands", "stands (another record stands for it)")
        } else if plan.taken.contains(&r.candidate) {
            ("left", "left as it is (no member of its cluster in the intake; a cluster made holds its candidate as a member)")
        } else {
            ("left", "left as it is (no member of its cluster in the intake)")
        };
        *counts.entry(kind).or_insert(0) += 1;
        let c = candidates.get(&r.candidate);
        let members = r.cluster.and_then(|id| clusters.iter().find(|cl| cl.id == id)).map(|cl| cl.members.len()).unwrap_or(1);
        let verdict = c.and_then(|c| c.verdict()).map(|v| format!("{v:?}").to_lowercase()).unwrap_or_else(|| "unverified".into());
        println!(
            "{}  {:<28} {:<10} {} candidate(s), {} of {} iteration(s) refused, {} file(s): {}  {}",
            &r.candidate.to_string()[..8],
            c.map(|c| c.function_name.as_str()).unwrap_or("?"),
            verdict,
            members,
            refusals(r),
            r.iterations,
            r.files.len(),
            status,
            c.map(|c| c.title.chars().take(70).collect::<String>()).unwrap_or_default()
        );
    }
    let flagged = refused.iter().filter(|r| r.refused).count();
    let matched = records.iter().filter(|r| r.expected_matched && refusals(r) > 0).count();
    let outlasted = records.iter().filter(|r| !r.expected_matched && refusals(r) > 0 && !r.was_refused()).count();
    println!(
        "{} record(s): {} refused ({} by the flag, {} by the notes of a record written before it); not refused: {} matched with refusals in their notes, {} not matched whose attempts outlasted a refusal",
        records.len(),
        refused.len(),
        flagged,
        refused.len() - flagged,
        matched,
        outlasted
    );
    let n = |k: &str| counts.get(k).copied().unwrap_or(0);
    println!(
        "a resume with reproduction.retry_refused = true makes {} of them again as stored and {} in another cluster, leaves {} as they are (no member of their cluster in the intake), and {} stand (another record stands for them)",
        n("again"),
        n("elsewhere"),
        n("left"),
        n("stands")
    );
    println!(
        "in all, that resume takes in {} candidate(s): it makes {} stored cluster(s) as they were stored, clusters {} candidate(s) afresh, and leaves {} stored cluster(s) that concluded nothing as they are",
        plan.ordered.len(),
        plan.stored.len(),
        plan.fresh.len(),
        plan.left.len()
    );
    Ok(())
}
