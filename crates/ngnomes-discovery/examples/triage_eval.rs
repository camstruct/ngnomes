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
//! It also compares who the triage pass says decides each trigger with
//! what the verifier found, and replays the queue under three orderings
//! (the generators' scores, the triage estimate, the estimate times the
//! stake as the queue applies it), with every sampled point standing
//! for the points of its kind that were not sampled.
//!
//!   cargo run -p ngnomes-discovery --example triage_eval -- DIR SCAN_ID [PROVIDER] [FUNCTIONS] [CONFIG]
//!
//! With `NGNOMES_EVAL_DUMP=FILE` the judged points are written out, and
//! `triage_eval --replay FILE` prints the comparison again without a
//! model call.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::config::{Config, Provider};
use ngnomes_core::domain::{Trigger, Verdict, VulnerabilityCandidate};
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

/// One judged point: what was known of it before a verifier ran, and
/// what the verifier then found.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Row {
    id: String,
    /// How many points of the scan this sampled one stands for.
    weight: f64,
    /// The generator's score.
    score: f64,
    /// The triage pass's rank: its estimate, a tenth of it when refuted.
    estimate: f64,
    /// Unused; rows written while a rule on estimates that rest on code
    /// not shown was being measured carry it.
    #[serde(default, skip_serializing)]
    raw: Option<f64>,
    /// Who decides the trigger, as triage (or the generator) said.
    said: Trigger,
    impact: ngnomes_core::domain::Impact,
    /// The verifier's verdict as a find: 1, 0.5 or 0.
    credit: f32,
    /// Who decides the trigger, as the verifier found.
    found: Trigger,
    /// `verify::value`: the credit times the stake the verifier established.
    worth: f64,
}

impl Row {
    fn real(&self) -> bool {
        self.credit > 0.0
    }
    fn input(&self) -> bool {
        self.real() && self.found == Trigger::Input
    }
    /// Real, triggered by input alone, and of a class that corrupts or
    /// reads memory or breaks a boundary.
    fn serious(&self) -> bool {
        use ngnomes_core::domain::Impact::{Boundary, Memory, Read};
        self.input() && matches!(self.impact, Memory | Boundary | Read)
    }
    /// The stake as the queue applies it before a verdict.
    fn forecast(&self) -> f64 {
        ngnomes_discovery::priority::forecast_factor(self.said) * ngnomes_discovery::priority::impact_factor(self.impact).sqrt()
    }
}

/// The trigger forecast against the verifier's finding, and the queue
/// replayed under three orderings, every sampled point standing for the
/// points of its kind that were not sampled. Ties go by id, which says
/// nothing about a point: the store's own order puts confirmed points
/// first and would flatter every ordering.
fn report(rows: &[Row]) {
    let w = |f: &dyn Fn(&Row) -> bool| rows.iter().filter(|r| f(r)).map(|r| r.weight).sum::<f64>();
    let total = w(&|_| true);
    println!("\n{} judged point(s), standing for {:.0}: {:.0} real, {:.0} triggered by input alone, {:.0} of those of a memory, boundary or read class; worth {:.1}", rows.len(), total, w(&|r| r.real()), w(&|r| r.input()), w(&|r| r.serious()), rows.iter().map(|r| r.worth * r.weight).sum::<f64>());

    println!("\nwho decides the trigger, for the points the verifier found real (weighted):");
    println!("  {:<22} {:>6} {:>22}", "the triage pass said", "real", "input per the verifier");
    for said in [Trigger::Input, Trigger::Caller, Trigger::Fault, Trigger::Unknown] {
        let n = w(&|r| r.real() && r.said == said);
        if n > 0.0 {
            println!("  {:<22} {:>6.0} {:>21.0}%", said.as_str(), n, 100.0 * w(&|r| r.input() && r.said == said) / n);
        }
    }
    println!("share found real, by what the triage pass said: {}", [Trigger::Input, Trigger::Caller, Trigger::Fault, Trigger::Unknown].iter().filter(|t| w(&|r| r.said == **t) > 0.0).map(|t| format!("{} {:.0}%", t.as_str(), 100.0 * w(&|r| r.real() && r.said == *t) / w(&|r| r.said == *t))).collect::<Vec<_>>().join(", "));

    println!("\nthe queue replayed: real / triggered by input alone / of those, a memory, boundary or read class / worth");
    type Key = fn(&Row) -> f64;
    let orderings: [(&str, Key); 3] = [("generator score", |r| r.score), ("triage estimate", |r| r.raw.unwrap_or(r.estimate)), ("triage estimate x stake", |r| r.raw.unwrap_or(r.estimate) * r.forecast())];
    for share in [10.0, 20.0, 33.0, 50.0] {
        let seats = total * share / 100.0;
        println!("  {:.0} seat(s), {:.0}% of the points:", seats, share);
        for (name, key) in orderings {
            let mut order: Vec<&Row> = rows.iter().collect();
            order.sort_by(|a, b| key(b).partial_cmp(&key(a)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.id.cmp(&b.id)));
            let (mut used, mut real, mut input, mut serious, mut worth) = (0.0, 0.0, 0.0, 0.0, 0.0);
            for r in order {
                if used >= seats {
                    break;
                }
                let weight = r.weight.min(seats - used);
                used += weight;
                real += if r.real() { weight } else { 0.0 };
                input += if r.input() { weight } else { 0.0 };
                serious += if r.serious() { weight } else { 0.0 };
                worth += r.worth * weight;
            }
            println!("    {:<24} {:>4.0} / {:>3.0} / {:>3.0} / {:>5.1}", name, real, input, serious, worth);
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Points a run wrote with NGNOMES_EVAL_DUMP, replayed without the model.
    if let [flag, path] = args.as_slice() {
        if flag == "--replay" {
            let rows: Vec<Row> = std::fs::read_to_string(path)?.lines().filter(|l| !l.trim().is_empty()).map(serde_json::from_str).collect::<Result<_, _>>()?;
            report(&rows);
            return Ok(());
        }
    }
    let [dir, scan, rest @ ..] = args.as_slice() else {
        eprintln!("usage: triage_eval DIR SCAN_ID [PROVIDER] [FUNCTIONS] [CONFIG]\n       triage_eval --replay POINTS.jsonl");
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
    // Three kinds of function take turns, so each is measured: one where
    // the verifier found a defect that input alone triggers, one where it
    // found a defect of another kind, one where it rejected everything.
    let real = |p: &&VulnerabilityCandidate| p.verdict() != Some(Verdict::Rejected);
    let (with_real, without): (Vec<_>, Vec<_>) = by_function.into_iter().partition(|(_, ps)| ps.iter().any(&real));
    let (with_input, with_other): (Vec<_>, Vec<_>) = with_real.into_iter().partition(|(_, ps)| ps.iter().any(|p| real(p) && p.decided_by() == Trigger::Input));
    // Each kind is sampled at its own rate, so a sampled function stands
    // for as many of its kind as were left out: the weights turn the
    // sample back into the scan.
    let sizes = [with_input.len(), with_other.len(), without.len()];
    let mut chosen = Vec::new();
    let mut kind_of: BTreeMap<uuid::Uuid, usize> = BTreeMap::new();
    let (mut a, mut b, mut c) = (with_input.into_iter(), with_other.into_iter(), without.into_iter());
    while chosen.len() < functions {
        let round = [a.next(), b.next(), c.next()];
        if round.iter().all(Option::is_none) {
            break;
        }
        for (kind, f) in round.into_iter().enumerate() {
            if let Some(f) = f.filter(|_| chosen.len() < functions) {
                kind_of.insert(f.0, kind);
                chosen.push(f);
            }
        }
    }
    let mut taken = [0usize; 3];
    for k in kind_of.values() {
        taken[*k] += 1;
    }
    let weight_of = |function: Option<uuid::Uuid>| function.and_then(|f| kind_of.get(&f)).map(|k| sizes[*k] as f64 / taken[*k].max(1) as f64).unwrap_or(1.0);
    println!("functions with a verdict: {} hold a defect input alone triggers, {} another real defect, {} rejections only; sampled {} / {} / {}", sizes[0], sizes[1], sizes[2], taken[0], taken[1], taken[2]);
    // Every stored point of those functions is shown, as it would be in a
    // scan; only the ones with a verdict are scored.
    let ids: std::collections::BTreeSet<uuid::Uuid> = chosen.iter().map(|(id, _)| *id).collect();
    let truth: BTreeMap<uuid::Uuid, f32> = all.iter().filter_map(|p| credit(p).map(|c| (p.id, c))).collect();
    // What the verifier made of each point, kept apart from the copies the triage pass is shown.
    let verified: BTreeMap<uuid::Uuid, &VulnerabilityCandidate> = all.iter().filter(|p| credit(p).is_some()).map(|p| (p.id, p)).collect();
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
    // What the triage pass said of each judged point, beside what the verifier found.
    let rows: Vec<Row> = judged
        .iter()
        .map(|(p, c)| {
            let v = verified.get(&p.id);
            Row {
                id: p.id.to_string(),
                weight: weight_of(p.function),
                score: f64::from(p.score),
                estimate: f64::from(ranked(p)),
                raw: None,
                said: p.decided_by(),
                impact: p.impact(),
                credit: *c,
                found: v.map(|v| v.decided_by()).unwrap_or_default(),
                worth: v.and_then(|v| ngnomes_discovery::verify::value(v)).map(f64::from).unwrap_or(0.0),
            }
        })
        .collect();
    if let Ok(path) = std::env::var("NGNOMES_EVAL_DUMP") {
        std::fs::write(&path, rows.iter().map(|r| serde_json::to_string(r).unwrap_or_default()).collect::<Vec<_>>().join("\n") + "\n")?;
        println!("\n{} judged point(s) written to {path}", rows.len());
    }
    report(&rows);
    println!("\ntokens: {:?}", ctx.tokens_used());
    Ok(())
}
