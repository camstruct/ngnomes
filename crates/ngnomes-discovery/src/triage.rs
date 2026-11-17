//! Triage: one cheap look at each function's points before any verifier.
//!
//! The generator scores every point alone, on a scale of its own, and a
//! verifier run costs as much as hunting a whole function: on a large
//! tree a few hundred verifications are all that thousands of points
//! get, and nine functions in ten that drew a point are never looked at.
//! Most rejections the verifier issues rest on a guard that stands in
//! the function itself or in a caller. That is a question one call can
//! settle with the code in front of it, for all of a function's points
//! at once.
//!
//! The pass issues no verdict. For each point it either quotes the line
//! that rules it out, and code checks that the line is in the source the
//! model was shown, or it lets the point stand and estimates how likely
//! a verifier is to find it real, with the other points of the function
//! in view. Verification then ranks by that estimate; a refuted point is
//! looked at last, not dropped, so a wrong refutation costs a place in
//! the queue and never a finding.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{FunctionRecord, Triage, Trigger, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;
use uuid::Uuid;

use crate::corpus::Corpus;
use crate::graph::Graph;
use crate::prompts::TRIAGE_SYSTEM;

/// Points of one function shown in one call.
const MAX_POINTS_PER_CALL: usize = 12;
/// Callers whose source is shown, and how much of each.
const MAX_CALLERS: usize = 4;
const CALLER_CHARS: usize = 2500;
/// A quoted line shorter than this identifies nothing.
const MIN_QUOTE_CHARS: usize = 12;
/// Triage starts no new function past this fraction of the layer budget:
/// what is left belongs to verification.
pub const TRIAGE_DEADLINE: f64 = 0.7;
/// Results are written to the store every this many functions.
const CHECKPOINT_EVERY: usize = 40;

#[derive(Debug, Default)]
pub struct TriageOutcome {
    pub functions: usize,
    pub calls: u32,
    pub triaged: usize,
    /// Points a quoted line rules out.
    pub refuted: usize,
    /// Points the pass rated above the generator's score.
    pub raised: usize,
    pub model_errors: usize,
    pub model_off: Option<String>,
    pub skipped_for_time: usize,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TriageJson {
    points: Vec<TriagePoint>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct TriagePoint {
    n: usize,
    stands: bool,
    likelihood: f32,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    quote: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    reason: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    trigger: String,
}

impl Default for TriagePoint {
    fn default() -> Self {
        Self { n: 0, stands: true, likelihood: 0.0, quote: String::new(), reason: String::new(), trigger: String::new() }
    }
}

fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Is a point one the pass should look at: unverified, not yet triaged,
/// and scored high enough to be worth a line of a prompt?
pub fn wants(p: &VulnerabilityCandidate, min_score: f32) -> bool {
    p.verification.is_none() && p.triage.is_none() && p.function.is_some() && p.score >= min_score
}

/// The points as the model is shown them, numbered from 1.
fn listing(points: &[&VulnerabilityCandidate]) -> String {
    let mut s = String::from("\n=== points raised against this function ===\n");
    for (n, p) in points.iter().enumerate() {
        s.push_str(&format!(
            "{}. [{}; raised by {}; generator score {:.2}] {}\n   where: {}\n   claim: {}\n",
            n + 1,
            p.family.as_str(),
            p.sources.join(", "),
            p.score,
            p.title,
            ngnomes_context::sources::cap(&p.landmarks, 400),
            ngnomes_context::sources::cap(&p.description, 900)
        ));
    }
    s
}

/// The source of the functions that call `f`, capped: a guarantee a
/// caller gives is the commonest reason a point does not hold.
fn callers(graph: &Graph, sources: &SourceCache, f: &FunctionRecord) -> String {
    let mut s = String::new();
    let mut seen = std::collections::BTreeSet::new();
    for c in graph.callers.get(&f.id).into_iter().flatten().filter_map(|id| graph.get(*id)).filter(|c| c.id != f.id) {
        if !seen.insert(c.id) || seen.len() > MAX_CALLERS {
            continue;
        }
        if s.is_empty() {
            s.push_str("\n=== functions that call it ===\n");
        }
        s.push_str(&format!("// {} ({}:{})\n{}\n", c.name, c.file.display(), c.line_start, ngnomes_context::sources::cap(&sources.function(c), CALLER_CHARS)));
    }
    s
}

/// What the answer makes of each point shown, in order. `shown` is the
/// source the model was given, without the points: a refutation counts
/// only when its quote is a line of that source. One without such a
/// quote changes nothing; a point the answer leaves out is not triaged.
pub fn read(answer: &str, points: &[&VulnerabilityCandidate], shown: &str) -> Vec<Option<Triage>> {
    let parsed: TriageJson = serde_json::from_str(ngnomes_llm::strip_code_fence(answer)).unwrap_or_default();
    let shown = squeeze(shown);
    points
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let t = parsed.points.iter().find(|t| t.n == i + 1)?;
            let likelihood = if t.likelihood.is_finite() { t.likelihood.clamp(0.0, 1.0) } else { p.score };
            let reason = ngnomes_context::sources::cap(t.reason.trim(), 300);
            // Who decides the trigger is a judgement of its own: it
            // stands whatever becomes of the refutation.
            let trigger = Trigger::parse(&t.trigger);
            if t.stands {
                return Some(Triage { stands: true, likelihood, quote: String::new(), reason, trigger });
            }
            let quote = squeeze(&t.quote);
            if quote.chars().count() >= MIN_QUOTE_CHARS && shown.contains(&quote) {
                Some(Triage { stands: false, likelihood, quote: ngnomes_context::sources::cap(&quote, 300), reason, trigger })
            } else {
                Some(Triage { stands: true, likelihood: p.score, quote: String::new(), reason: "refuted without a line of the code shown; left as the generator scored it".into(), trigger })
            }
        })
        .collect()
}

struct Shared {
    points: Vec<VulnerabilityCandidate>,
    out: TriageOutcome,
    succeeded: usize,
    first_error: Option<String>,
    error: Option<ngnomes_core::error::Error>,
}

/// Triage every function that has points waiting. Results land on the
/// points (`VulnerabilityCandidate::triage`) and are checkpointed to the
/// store, so a resumed run takes up where this one stopped.
pub async fn run(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, points: &mut [VulnerabilityCandidate]) -> Result<TriageOutcome> {
    run_on(ctx, graph, sources, points, true).await
}

/// `run`, with the store left alone when `checkpoint` is false: for a
/// measurement over points that are not the scan's own state.
pub async fn run_on(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, points: &mut [VulnerabilityCandidate], checkpoint: bool) -> Result<TriageOutcome> {
    let min = ctx.config.discovery.triage_min_score;
    let mut by_function: BTreeMap<Uuid, Vec<usize>> = BTreeMap::new();
    for (i, p) in points.iter().enumerate().filter(|(_, p)| wants(p, min)) {
        by_function.entry(p.function.unwrap_or_default()).or_default().push(i);
    }
    let mut jobs: Vec<(Uuid, Vec<usize>)> = Vec::new();
    for (id, mut idx) in by_function {
        idx.sort_by(|a, b| points[*b].score.partial_cmp(&points[*a].score).unwrap_or(std::cmp::Ordering::Equal));
        for chunk in idx.chunks(MAX_POINTS_PER_CALL) {
            jobs.push((id, chunk.to_vec()));
        }
    }
    if jobs.is_empty() {
        return Ok(TriageOutcome::default());
    }
    let facts = Arc::new(graph.as_facts());
    let corpus = Arc::new(Corpus::default());
    let shared = Arc::new(Mutex::new(Shared { points: points.to_vec(), out: TriageOutcome::default(), succeeded: 0, first_error: None, error: None }));
    let pool = ctx.pool("triage");
    let (ctx2, graph2, sources2, shared2) = (ctx.clone(), Arc::clone(graph), Arc::clone(sources), Arc::clone(&shared));
    let _ = pool
        .run_all(jobs, move |(id, idx)| {
            let (ctx, graph, sources, shared, facts, corpus) = (ctx2.clone(), Arc::clone(&graph2), Arc::clone(&sources2), Arc::clone(&shared2), Arc::clone(&facts), Arc::clone(&corpus));
            async move {
                if ctx.past(TRIAGE_DEADLINE) {
                    shared.lock().unwrap().out.skipped_for_time += 1;
                    return Ok(());
                }
                let Some(f) = graph.get(id) else { return Ok(()) };
                let batch: Vec<VulnerabilityCandidate> = {
                    let cp = shared.lock().unwrap();
                    idx.iter().map(|i| cp.points[*i].clone()).collect()
                };
                let refs: Vec<&VulnerabilityCandidate> = batch.iter().collect();
                let shown = format!("{}{}", crate::generate::function_prompt(&ctx, &graph, &facts, &sources, f, &corpus, None), callers(&graph, &sources, f));
                let req = ChatRequest::new(vec![ChatMessage::system(TRIAGE_SYSTEM), ChatMessage::user(format!("{shown}{}", listing(&refs)))]).expect_json();
                let resp = ctx.complete_tier(Tier::Main, req).await;
                let mut cp = shared.lock().unwrap();
                match resp {
                    Ok(resp) => {
                        cp.out.calls += 1;
                        cp.succeeded += 1;
                        for (i, t) in idx.iter().zip(read(&resp.content, &refs, &shown)) {
                            let Some(t) = t else { continue };
                            cp.out.triaged += 1;
                            if !t.stands {
                                cp.out.refuted += 1;
                            } else if t.likelihood > cp.points[*i].score {
                                cp.out.raised += 1;
                            }
                            cp.points[*i].triage = Some(t);
                        }
                        if checkpoint && cp.succeeded % CHECKPOINT_EVERY == 0 {
                            if let Err(e) = ctx.store.replace_candidates(ctx.scan, cp.points.clone()) {
                                ctx.note(format!("triage checkpoint not written: {e}"));
                            }
                        }
                    }
                    Err(e) => match crate::model_gate(&e) {
                        Some(m) => {
                            cp.out.model_errors += 1;
                            if cp.first_error.is_none() {
                                cp.first_error = Some(m);
                            }
                        }
                        None => {
                            if cp.error.is_none() {
                                cp.error = Some(e);
                            }
                        }
                    },
                }
                Ok::<(), ngnomes_core::error::Error>(())
            }
        })
        .await;
    let mut cp = shared.lock().unwrap();
    points.clone_from_slice(&cp.points);
    if let Some(e) = cp.error.take() {
        return Err(e);
    }
    let mut out = std::mem::take(&mut cp.out);
    out.functions = points.iter().filter(|p| p.triage.is_some()).filter_map(|p| p.function).collect::<std::collections::BTreeSet<_>>().len();
    if crate::generate::model_stopped(cp.succeeded, out.model_errors) {
        out.model_off = cp.first_error.take();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, CweFamily, ExpectedSignal, Severity, Verdict, Verification};

    fn point(title: &str, score: f32) -> VulnerabilityCandidate {
        VulnerabilityCandidate { id: Uuid::new_v4(), title: title.into(), cwe: None, family: CweFamily::Spatial, severity: Severity::Medium, primary_location: CodeLocation { file: "a.c".into(), line_start: 1, line_end: 9 }, function: Some(Uuid::new_v4()), function_name: "f".into(), landmarks: "the memcpy".into(), description: "n is not checked".into(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score, sources: vec!["generalist".into()], subsystem: None, verification: None, triage: None, trigger: Default::default(), priority: 1, created_at: now() }
    }

    const SHOWN: &str = "int f(struct b *p, const char *d, unsigned n) {\n    if (n > sizeof(p->buf))\n        return -1;\n    memcpy(p->buf, d, n);\n    return 0;\n}\n";

    #[test]
    fn a_refutation_counts_only_with_a_line_of_the_code_shown() {
        let (a, b, c, d) = (point("overflow", 0.5), point("off by one", 0.2), point("null p", 0.3), point("left out", 0.4));
        let points = vec![&a, &b, &c, &d];
        let answer = r#"{"points":[
            {"n":1,"stands":false,"likelihood":0.05,"quote":"if (n > sizeof(p->buf))\n        return -1;","reason":"the length is checked"},
            {"n":2,"stands":true,"likelihood":0.7,"reason":"the check lets n == sizeof through, which is fine, but the terminator is written after"},
            {"n":3,"stands":false,"likelihood":0.1,"quote":"the caller always passes a valid pointer","reason":"callers guarantee it"}]}"#;
        let t = read(answer, &points, SHOWN);
        // Refuted, with the guard quoted across a line break.
        let first = t[0].as_ref().unwrap();
        assert!(!first.stands && first.quote == "if (n > sizeof(p->buf)) return -1;", "{first:?}");
        // Stands, and rated above what its generator gave it.
        assert_eq!(t[1].as_ref().map(|t| (t.stands, t.likelihood)), Some((true, 0.7)));
        // A refutation that quotes nothing shown changes nothing.
        let third = t[2].as_ref().unwrap();
        assert!(third.stands && third.likelihood == 0.3 && third.reason.contains("left as the generator scored it"), "{third:?}");
        // A point the answer does not mention is not triaged.
        assert!(t[3].is_none());
        // No answer at all: nothing is triaged.
        assert!(read("not json", &points, SHOWN).iter().all(Option::is_none));
        // A quote too short to identify anything is no quote.
        let short = read(r#"{"points":[{"n":1,"stands":false,"likelihood":0.0,"quote":"return 0;"}]}"#, &points, SHOWN);
        assert!(short[0].as_ref().unwrap().stands);
    }

    #[test]
    fn the_rank_score_follows_the_triage_and_a_refuted_point_keeps_the_lower() {
        let mut p = point("x", 0.2);
        assert_eq!(p.rank_score(), 0.2);
        p.triage = Some(Triage { stands: true, likelihood: 0.6, ..Default::default() });
        assert_eq!(p.rank_score(), 0.6, "a point the generator undersold is lifted");
        assert!(!p.refuted());
        p.triage = Some(Triage { stands: false, likelihood: 0.9, quote: "a guard".into(), ..Default::default() });
        assert!(p.refuted() && p.rank_score() == 0.2);
        // Triaged or verified points are not triaged again; low scores not at all.
        assert!(!wants(&p, 0.1));
        let mut q = point("y", 0.05);
        assert!(!wants(&q, 0.1));
        q.score = 0.1;
        assert!(wants(&q, 0.1));
        q.verification = Some(Verification { verdict: Some(Verdict::Rejected), ..Default::default() });
        assert!(!wants(&q, 0.1));
    }

    #[test]
    fn the_listing_numbers_the_points_and_says_who_raised_each() {
        let (a, mut b) = (point("overflow in the copy", 0.5), point("stale length", 0.25));
        b.sources = vec!["generalist".into(), "specialist:integer".into()];
        let l = listing(&[&a, &b]);
        assert!(l.contains("1. [spatial; raised by generalist; generator score 0.50] overflow in the copy\n   where: the memcpy\n   claim: n is not checked\n"), "{l}");
        assert!(l.contains("2. [spatial; raised by generalist, specialist:integer; generator score 0.25] stale length"), "{l}");
    }
}
