//! The reproductions of a stored scan that the provider's safeguards
//! ended, read as the reproduction layer reads them, and what a resume
//! with `reproduction.retry_refused` would make of each: the layer's own
//! plan (`cluster::plan`, `Plan::fate`), under the configuration the
//! resume would have.
//!
//! No model and no container.
//!
//!   cargo run -p ngnomes-repro --example refused -- DATA_DIR SCAN_ID [CONFIG]
//!
//! CONFIG is the file the resume would be given with `--config`; the
//! user's configuration and the scanned tree's are read as a scan reads
//! them. What the intake takes in (`only_functions`, `include_misuse`,
//! `include_plausible`) decides what is made again: a refused cluster is
//! made again as it was stored when the intake takes its representative
//! in and any of its members is in the intake, and is left as it is when
//! none is. Where an earlier version stored another cluster with the same
//! representative, the representative is reproduced in one of them, and
//! its new record takes the place of each. One whose candidate the intake
//! no longer takes in (rejected, a misuse it leaves out, no candidate any
//! more) is not made again. The layer reproduces the first
//! `max_clusters` clusters in intake order, those it clusters afresh
//! among them, so a refusal made again may fall beyond them this run; how
//! the model groups the fresh candidates decides some of that, and the
//! label says so.
//!
//! A record written before `Reproducer::refused` existed is known by its
//! notes. A matched record is never refused, whatever its notes say: those
//! with refusals in their notes are counted apart, and so are records
//! whose attempts outlasted a refusal and concluded.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ngnomes_core::config::{Config, ReproductionConfig};
use ngnomes_core::domain::{Reproducer, Verdict, VulnerabilityCandidate};
use ngnomes_repro::cluster::{self, Fate};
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
    let max = config.reproduction.max_clusters;
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for r in &refused {
        // What the resume makes of it, as the layer would. Its candidate
        // reproduced in another cluster gets a new record that takes the
        // refused one's place, as it does in its own.
        let fate = plan.fate(r);
        let (kind, status): (&str, String) = match fate {
            Fate::Again | Fate::Elsewhere | Fate::Fresh => {
                let (kind, made, reached) = match fate {
                    Fate::Again => ("again", "made again as stored", r.cluster.and_then(|id| plan.reached(id, max))),
                    Fate::Elsewhere => ("elsewhere", "made again in another stored cluster with the same representative", plan.stored.iter().find(|cl| cl.representative == r.candidate).and_then(|cl| plan.reached(cl.id, max))),
                    _ => ("elsewhere", "made again in a cluster made afresh (its own is not stored)", plan.reached_fresh(r.candidate, max)),
                };
                match reached {
                    Some(true) => (kind, made.to_string()),
                    Some(false) => ("beyond", format!("{made} on a later resume: beyond reproduction.max_clusters this run")),
                    None => ("maybe", format!("{made}, by this resume if it falls within reproduction.max_clusters as the candidates made afresh are clustered, else by a later one")),
                }
            }
            Fate::Left => ("left", "left as it is: its representative is outside reproduction.only_functions".into()),
            Fate::Held => ("left", "left as it is this run: a cluster made holds its candidate as a member, and its own cluster is not stored; the next resume clusters it afresh".into()),
            Fate::Dropped => ("dropped", format!("not made again: {}", why_not(candidates.get(&r.candidate).copied(), &config.reproduction))),
            Fate::Stands => ("stands", "stands (another record of its candidate stands)".into()),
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
    let said: Vec<String> = [
        ("again", "makes {} again as stored"),
        ("elsewhere", "makes {} again in another cluster"),
        ("beyond", "makes {} again only on a later resume (beyond reproduction.max_clusters)"),
        ("maybe", "makes {} again on this resume or a later one (as the candidates made afresh are clustered)"),
        ("left", "leaves {} as they are (outside reproduction.only_functions, or held by a cluster made)"),
        ("dropped", "does not make {} again (the intake no longer takes their candidates in)"),
        ("stands", "keeps {} (another record of their candidate stands)"),
    ]
    .iter()
    .filter_map(|(kind, text)| counts.get(kind).map(|n| text.replace("{}", &n.to_string())))
    .collect();
    if !said.is_empty() {
        println!("a resume with reproduction.retry_refused = true {}", said.join(", "));
    }
    println!(
        "in all, that resume takes in {} candidate(s): it makes {} stored cluster(s) as they were stored, clusters {} candidate(s) afresh, and leaves {} stored cluster(s) that concluded nothing as they are",
        plan.ordered.len(),
        plan.stored.len(),
        plan.fresh.len(),
        plan.left.len()
    );
    Ok(())
}

/// Why the intake does not take a candidate in (`cluster::intake_excluding`).
fn why_not(c: Option<&VulnerabilityCandidate>, cfg: &ReproductionConfig) -> &'static str {
    let Some(c) = c else { return "its candidate is no longer one of the scan's" };
    if c.sources.iter().any(|s| s == "reproduction") {
        "its candidate was promoted from a reproduction"
    } else if c.documented_misuse() {
        "its candidate is documented behaviour"
    } else if c.misuse_only() && !cfg.include_misuse {
        "its candidate is reached only by a misuse of the interface, which reproduction.include_misuse leaves out"
    } else {
        match c.verdict() {
            Some(Verdict::Rejected) => "its candidate is rejected",
            Some(Verdict::Plausible) => "its candidate is plausible, which reproduction.include_plausible leaves out",
            None => "its candidate is unverified",
            Some(Verdict::Confirmed) => "the intake no longer takes its candidate in",
        }
    }
}
