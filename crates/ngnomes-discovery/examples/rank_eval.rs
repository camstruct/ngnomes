//! Replay the verifier's queue of a stored scan under two orderings.
//!
//! No model is called. Every point that carries a verdict is taken, its
//! verdict is hidden, and the points are ordered twice: by likelihood
//! alone (the generator's score, or the triage estimate where there is
//! one), and by likelihood times the stake as the queue applies it
//! before a verdict (`priority::forecast`: who decides the trigger as
//! far as it was forecast, and what a defect of the point's class does,
//! both drawn in). The verdicts then say what each ordering would
//! have found with seats for a tenth, a fifth, a third and half of the
//! points: how many real defects, how many that input alone triggers,
//! how many of those are of a class that corrupts or reads memory or
//! breaks a boundary, and how much worth (`verify::value`).
//!
//! Read it for what it is. The points were chosen for verification by
//! an earlier ordering, so both replays work on its selection; and on a
//! scan stored before the trigger was asked for, the stake is the class
//! alone.
//!
//!   cargo run -p ngnomes-discovery --example rank_eval -- DATA_DIR SCAN_ID

use std::path::PathBuf;

use ngnomes_core::domain::{Impact, Trigger, VulnerabilityCandidate};
use ngnomes_discovery::priority::{forecast_factor, impact_factor};
use ngnomes_discovery::verify::{credit, value};
use ngnomes_store::{FileStore, Store};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, scan] = args.as_slice() else {
        eprintln!("usage: rank_eval DATA_DIR SCAN_ID");
        std::process::exit(2);
    };
    let store = FileStore::open(&PathBuf::from(dir))?;
    let all = store.candidates(uuid::Uuid::parse_str(scan)?)?;
    // Points a verifier judged, without the ones a reproduction ran into.
    let judged: Vec<&VulnerabilityCandidate> = all.iter().filter(|p| p.verification.as_ref().and_then(credit).is_some() && !p.sources.iter().any(|s| s == "reproduction")).collect();
    let real = |p: &VulnerabilityCandidate| p.verification.as_ref().and_then(credit).unwrap_or(0.0) > 0.0;
    let input = |p: &VulnerabilityCandidate| real(p) && p.decided_by() == Trigger::Input;
    let serious = |p: &VulnerabilityCandidate| input(p) && matches!(p.impact(), Impact::Memory | Impact::Boundary | Impact::Read);
    println!("{} point(s) with a verdict: {} real, {} of them triggered by input alone; worth in all {:.1}", judged.len(), judged.iter().filter(|p| real(p)).count(), judged.iter().filter(|p| input(p)).count(), judged.iter().filter_map(|p| value(p)).sum::<f32>());

    // What was known before the verdict: the stake as the queue applies
    // it then, a forecast of the trigger and the class, both drawn in.
    let likelihood = |p: &VulnerabilityCandidate| f64::from(p.rank_score());
    let before = |p: &VulnerabilityCandidate| {
        let t = p.triage.as_ref().map(|t| t.trigger).filter(|t| *t != Trigger::Unknown).unwrap_or(p.trigger);
        forecast_factor(t) * impact_factor(p.impact()).sqrt()
    };
    let known = judged.iter().filter(|p| p.trigger != Trigger::Unknown || p.triage.as_ref().map(|t| t.trigger != Trigger::Unknown).unwrap_or(false)).count();
    println!("the trigger was known before verification for {} of them{}", known, if known == 0 { " (a scan stored before it was asked for: the stake is the class alone)" } else { "" });

    let order = |key: &dyn Fn(&VulnerabilityCandidate) -> f64| {
        let mut v: Vec<&VulnerabilityCandidate> = judged.clone();
        v.sort_by(|a, b| key(b).partial_cmp(&key(a)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.id.cmp(&b.id)));
        v
    };
    let by_likelihood = order(&likelihood);
    let by_stake = order(&|p| likelihood(p) * before(p));
    println!("\nreal / triggered by input alone / of those, a memory, boundary or read class / worth");
    println!("{:>6}  {:<28}  {:<28}", "seats", "by likelihood", "by likelihood x stake");
    for share in [10, 20, 33, 50] {
        let seats = (judged.len() * share / 100).max(1);
        let found = |v: &[&VulnerabilityCandidate]| {
            let top: Vec<&&VulnerabilityCandidate> = v.iter().take(seats).collect();
            format!("{:>3} / {:>2} / {:>2} / {:>5.1}", top.iter().filter(|p| real(p)).count(), top.iter().filter(|p| input(p)).count(), top.iter().filter(|p| serious(p)).count(), top.iter().filter_map(|p| value(p)).sum::<f32>())
        };
        println!("{:>6}  {:<28}  {:<28}", seats, found(&by_likelihood), found(&by_stake));
    }
    Ok(())
}
