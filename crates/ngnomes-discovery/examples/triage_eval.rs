//! Measure the triage pass against verdicts a scan already has.
//!
//! Takes functions of a stored scan whose points were verified, hides
//! the verdicts, runs the triage pass over them and compares: how many
//! points the verifier found real did triage refute (a find pushed to
//! the back of the queue), how many it rejected did triage refute (a
//! verifier run saved), and does the triage estimate separate the two
//! better than the generator's score did. Nothing is written to the
//! store.
//!
//! The model calls are recorded in the scan's store like any other, so
//! point CONFIG at a file whose `data_dir` is a copy of the scan's data.
//!
//!   cargo run -p ngnomes-discovery --example triage_eval -- DIR SCAN_ID [PROVIDER] [FUNCTIONS] [CONFIG]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::config::{Config, Provider};
use ngnomes_core::domain::{Verdict, VulnerabilityCandidate};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_orchestrator::LayerContext;
use ngnomes_store::{FileStore, Store};

/// The share of (real, not real) pairs that a score orders correctly;
/// ties count half. 0.5 is no better than chance.
fn separation(real: &[f32], not: &[f32]) -> f64 {
    if real.is_empty() || not.is_empty() {
        return f64::NAN;
    }
    let mut won = 0.0;
    for r in real {
        for n in not {
            won += if r > n { 1.0 } else if r == n { 0.5 } else { 0.0 };
        }
    }
    won / (real.len() * not.len()) as f64
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, scan, rest @ ..] = args.as_slice() else {
        eprintln!("usage: triage_eval DIR SCAN_ID [PROVIDER] [FUNCTIONS] [CONFIG]");
        std::process::exit(2);
    };
    let root = std::fs::canonicalize(PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let explicit = rest.get(2).map(PathBuf::from);
    let mut config = Config::resolve(&root, explicit.as_deref())?;
    if let Some(p) = rest.first() {
        config.llm.provider = Provider::parse(p).ok_or_else(|| format!("unknown provider {p}"))?;
    }
    let functions: usize = rest.get(1).and_then(|n| n.parse().ok()).unwrap_or(40);
    config.discovery.triage_min_score = 0.0;
    let store: Arc<dyn Store> = Arc::new(FileStore::open(&config.data_dir_for(&root))?);
    let llm = ngnomes_llm::from_config(&config.llm)?;
    let sandboxes = ngnomes_sandbox::provider_for(&config.sandbox);
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: std::env::var("USER").unwrap_or_else(|_| "operator".into()) };
    let ctx = LayerContext::new(scan, scope, Arc::new(config), Arc::clone(&store), llm, sandboxes);
    let graph = Arc::new(ngnomes_discovery::graph::Graph::load(&ctx)?);
    let sources = Arc::new(ngnomes_context::sources::SourceCache::new(root.clone()));

    // Functions with a real verdict and functions with rejections only,
    // taken in turn so both kinds are measured.
    let all = store.candidates(scan)?;
    let credit = |p: &VulnerabilityCandidate| p.verification.as_ref().and_then(ngnomes_discovery::verify::credit);
    let mut by_function: BTreeMap<uuid::Uuid, Vec<&VulnerabilityCandidate>> = BTreeMap::new();
    for p in all.iter().filter(|p| p.function.is_some() && credit(p).is_some() && !p.sources.iter().any(|s| s == "reproduction")) {
        by_function.entry(p.function.unwrap()).or_default().push(p);
    }
    let (with_real, without): (Vec<_>, Vec<_>) = by_function.into_iter().partition(|(_, ps)| ps.iter().any(|p| p.verdict() != Some(Verdict::Rejected)));
    let mut chosen = Vec::new();
    let (mut a, mut b) = (with_real.into_iter(), without.into_iter());
    while chosen.len() < functions {
        match (a.next(), b.next()) {
            (None, None) => break,
            (x, y) => chosen.extend(x.into_iter().chain(y)),
        }
    }
    chosen.truncate(functions);
    // Every stored point of those functions is shown, as it would be in a
    // scan; only the ones with a verdict are scored.
    let ids: std::collections::BTreeSet<uuid::Uuid> = chosen.iter().map(|(id, _)| *id).collect();
    let truth: BTreeMap<uuid::Uuid, f32> = all.iter().filter_map(|p| credit(p).map(|c| (p.id, c))).collect();
    let mut points: Vec<VulnerabilityCandidate> = all.iter().filter(|p| p.function.map(|f| ids.contains(&f)).unwrap_or(false)).cloned().collect();
    for p in &mut points {
        p.verification = None;
        p.triage = None;
    }
    println!("{} function(s), {} point(s) shown, {} of them with a verdict", ids.len(), points.len(), points.iter().filter(|p| truth.contains_key(&p.id)).count());

    let out = ngnomes_discovery::triage::run_on(&ctx, &graph, &sources, &mut points, false).await?;
    println!("triage: {} call(s), {} point(s) triaged, {} refuted, {} rated above their generator's score, {} model error(s)", out.calls, out.triaged, out.refuted, out.raised, out.model_errors);

    let judged: Vec<(&VulnerabilityCandidate, f32)> = points.iter().filter(|p| p.triage.is_some()).filter_map(|p| truth.get(&p.id).map(|c| (p, *c))).collect();
    let real: Vec<&VulnerabilityCandidate> = judged.iter().filter(|(_, c)| *c > 0.0).map(|(p, _)| *p).collect();
    let not: Vec<&VulnerabilityCandidate> = judged.iter().filter(|(_, c)| *c == 0.0).map(|(p, _)| *p).collect();
    let refuted = |ps: &[&VulnerabilityCandidate]| ps.iter().filter(|p| p.refuted()).count();
    println!("\nverifier found real (confirmed or plausible): {}; triage refuted {} of them", real.len(), refuted(&real));
    for p in real.iter().filter(|p| p.refuted()) {
        let t = p.triage.as_ref().unwrap();
        println!("  wrongly refuted: {} in {} [{:?}] — quote: {} — {}", p.title, p.function_name, p.verdict(), t.quote, t.reason);
    }
    println!("verifier rejected: {}; triage refuted {} of them (verifier runs a refutation would have put last)", not.len(), refuted(&not));
    let score = |ps: &[&VulnerabilityCandidate], f: &dyn Fn(&VulnerabilityCandidate) -> f32| ps.iter().map(|p| f(p)).collect::<Vec<f32>>();
    println!("\nhow well each score orders a real point above a rejected one (0.5 = chance, 1.0 = always):");
    println!("  generator score: {:.2}", separation(&score(&real, &|p| p.score), &score(&not, &|p| p.score)));
    let ranked = |p: &VulnerabilityCandidate| if p.refuted() { p.rank_score() * 0.1 } else { p.rank_score() };
    println!("  triage rank score: {:.2}", separation(&score(&real, &ranked), &score(&not, &ranked)));
    let mean = |v: &[f32]| if v.is_empty() { f32::NAN } else { v.iter().sum::<f32>() / v.len() as f32 };
    println!("  mean triage estimate: real {:.2}, rejected {:.2}; mean generator score: real {:.2}, rejected {:.2}", mean(&score(&real, &|p| p.rank_score())), mean(&score(&not, &|p| p.rank_score())), mean(&score(&real, &|p| p.score)), mean(&score(&not, &|p| p.score)));
    // What a verifier with seats for a third of these points would have found, ranked each way.
    let seats = (judged.len() / 3).max(1);
    let found = |f: &dyn Fn(&VulnerabilityCandidate) -> f32| {
        let mut order: Vec<&(&VulnerabilityCandidate, f32)> = judged.iter().collect();
        order.sort_by(|a, b| f(b.0).partial_cmp(&f(a.0)).unwrap_or(std::cmp::Ordering::Equal));
        order.iter().take(seats).filter(|(_, c)| *c > 0.0).count()
    };
    println!("\nwith {} verifier seat(s) for these {} point(s): {} real found ranked by generator score, {} ranked by triage", seats, judged.len(), found(&|p| p.score), found(&|p| if p.refuted() { p.rank_score() * 0.1 } else { p.rank_score() }));
    println!("\ntokens: {:?}", ctx.tokens_used());
    Ok(())
}
