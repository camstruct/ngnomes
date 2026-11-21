//! The reproductions of a stored scan that the provider's safeguards
//! ended, read as the reproduction layer reads them: what a resume with
//! `reproduction.retry_refused` would make again.
//!
//! No model and no container.
//!
//!   cargo run -p ngnomes-repro --example refused -- DATA_DIR SCAN_ID
//!
//! A record written before `Reproducer::refused` existed is known by its
//! notes. A matched record is never refused, whatever its notes say: those
//! with refusals in their notes are counted apart, and so are records
//! whose attempts outlasted a refusal and concluded.

use std::collections::HashMap;
use std::path::PathBuf;

use ngnomes_core::domain::{Reproducer, VulnerabilityCandidate};
use ngnomes_store::{FileStore, Store};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, scan] = args.as_slice() else {
        eprintln!("usage: refused DATA_DIR SCAN_ID");
        std::process::exit(2);
    };
    let store = FileStore::open(&PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let candidates: HashMap<uuid::Uuid, VulnerabilityCandidate> = store.candidates(scan)?.into_iter().map(|c| (c.id, c)).collect();
    let clusters = store.clusters(scan)?;
    let records = store.reproducers(scan)?;
    let refusals = |r: &Reproducer| r.notes.matches(Reproducer::REFUSAL_NOTE).count();
    let refused: Vec<&Reproducer> = records.iter().filter(|r| r.was_refused()).collect();
    for r in &refused {
        let c = candidates.get(&r.candidate);
        let members = r.cluster.and_then(|id| clusters.iter().find(|cl| cl.id == id)).map(|cl| cl.members.len()).unwrap_or(1);
        let verdict = c.and_then(|c| c.verdict()).map(|v| format!("{v:?}").to_lowercase()).unwrap_or_else(|| "unverified".into());
        println!(
            "{}  {:<28} {:<10} {} candidate(s), {} of {} iteration(s) refused, {} file(s)  {}",
            &r.candidate.to_string()[..8],
            c.map(|c| c.function_name.as_str()).unwrap_or("?"),
            verdict,
            members,
            refusals(r),
            r.iterations,
            r.files.len(),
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
    Ok(())
}
