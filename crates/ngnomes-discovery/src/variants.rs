//! Variants of what the scan itself has confirmed.
//!
//! A mistake is seldom made once. The fix-history pass looks for the
//! siblings of defects the project fixed before; a defect this scan has
//! just confirmed is a pattern as good as a past fix, and a fresher one:
//! the same setting-left-out, the same unchecked length, the same early
//! return, in the same function about another field or in the functions
//! that use the same things.
//!
//! After verification the confirmed points with the most at stake are
//! each generalised in one main-tier call (what is wrong, in terms that
//! apply to other code, and the identifiers it hangs on). Code keeps the
//! identifiers the facts know and picks the sites the way it does for a
//! past fix: the function the defect is in first, then the users of its
//! anchors. Each site gets one variant hunt. What it reports is a point
//! like any other, marked `variant:<id>`, and goes through triage and
//! verification. A variant is not itself a seed: the pass does not
//! chase its own tail.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use ngnomes_context::sources::{cap, SourceCache};
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{FixPattern, Verdict, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;
use uuid::Uuid;

use crate::corpus::Corpus;
use crate::graph::Graph;
use crate::history::{known_identifiers, pattern, plan, Fix, PatternJson};
use crate::points::{candidate, PointsJson};
use crate::prompts::{variant_system, VARIANT_PATTERN_SYSTEM};

/// A confirmed point is worth generalising when it would matter:
/// `priority::stake` of at least this.
pub(crate) const MIN_STAKE: f64 = 0.4;
/// The pass starts nothing past this fraction of the layer's budget.
pub const VARIANT_DEADLINE: f64 = 0.85;
/// Artifact kind marking a point whose variants were hunted;
/// `created_by` is `discovery/variant/<point id>`.
const SEEDED: &str = "variant-seed";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GeneralisedJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    flaw: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    anchors: Vec<String>,
}

/// The id a pattern goes by in prompts and in a point's source.
pub fn short(id: Uuid) -> String {
    id.to_string()[..8].to_string()
}

/// The confirmed points whose variants are worth hunting, best first:
/// confirmed by a verifier (not by a reproduction that ran into them),
/// with enough at stake, not reachable only by misuse, and not
/// themselves variants.
pub fn seeds(points: &[VulnerabilityCandidate], done: &BTreeSet<Uuid>, max: usize) -> Vec<usize> {
    let mut order: Vec<usize> = points
        .iter()
        .enumerate()
        .filter(|(_, p)| {
            p.verdict() == Some(Verdict::Confirmed)
                && !done.contains(&p.id)
                && !p.misuse_only()
                && !p.out_of_policy()
                && !p.sources.iter().any(|s| s.starts_with("variant:") || s == "reproduction")
                && crate::priority::stake(p) >= MIN_STAKE
        })
        .map(|(i, _)| i)
        .collect();
    order.sort_by(|&a, &b| points[b].priority.cmp(&points[a].priority).then_with(|| points[a].id.cmp(&points[b].id)));
    order.truncate(max);
    order
}

/// The seeds a site is hunted for, as the hunter is shown them.
fn brief(patterns: &[FixPattern], of_site: &[usize]) -> String {
    let mut out = String::from("=== defects confirmed in this project by this scan ===\n");
    for &i in of_site {
        let p = &patterns[i];
        out.push_str(&format!(
            "\n--- pattern {} ({}{})\nthe defect: {}\nin: {}\nwhat is wrong, in general: {}\nthe lines it rests on:\n{}\n",
            p.commit,
            p.family.map(|f| f.as_str()).unwrap_or("unclassified"),
            if p.cwe.is_empty() { String::new() } else { format!(", {}", p.cwe) },
            p.subject,
            p.fixed_functions.join(", "),
            p.flaw,
            p.diff
        ));
    }
    out
}

#[derive(Debug, Default)]
pub struct Variants {
    /// Confirmed points generalised now.
    pub seeds: usize,
    /// Functions hunted for their variants.
    pub sites: usize,
    pub calls: u32,
    /// Points raised now; they are in the store.
    pub fresh: Vec<VulnerabilityCandidate>,
    pub model_errors: usize,
    pub model_off: Option<String>,
    pub skipped_for_time: usize,
}

/// Hunt the variants of the scan's confirmed points in the functions of
/// `hunted`. New points are stored; the caller folds them into its own.
pub async fn run(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, hunted: &[Uuid], points: &[VulnerabilityCandidate]) -> Result<Variants> {
    let cfg = &ctx.config.discovery;
    let mut out = Variants::default();
    if cfg.variants == 0 || ctx.past(VARIANT_DEADLINE) {
        return Ok(out);
    }
    let done: BTreeSet<Uuid> = ctx.store.artifacts(ctx.scan)?.iter().filter(|a| a.kind == SEEDED).filter_map(|a| a.created_by.strip_prefix("discovery/variant/").and_then(|s| s.parse().ok())).collect();
    let chosen = seeds(points, &done, cfg.variants);
    if chosen.is_empty() {
        return Ok(out);
    }

    // ---- generalise each seed; anchors are kept as far as the facts know them
    let known = known_identifiers(graph);
    let model = ctx.config.llm.model_for(Tier::Main);
    let mut patterns: Vec<FixPattern> = Vec::new();
    let mut seeded: Vec<Uuid> = Vec::new();
    let mut succeeded = 0usize;
    for &i in &chosen {
        let p = &points[i];
        let v = p.verification.as_ref();
        let lines = v.map(|v| v.evidence.iter().map(|e| format!("  {}", cap(e, 400))).collect::<Vec<_>>().join("\n")).unwrap_or_default();
        let user = format!(
            "title: {}\nfunction: {} ({})\nfamily: {} {}\nwhere: {}\nthe defect: {}\nthe verifier's reasoning: {}\nthe lines it rests on:\n{}",
            p.title,
            p.function_name,
            p.primary_location.file.display(),
            p.family.as_str(),
            p.cwe.as_ref().map(|c| c.0.clone()).unwrap_or_default(),
            cap(&p.landmarks, 400),
            cap(&p.description, 1_500),
            v.map(|v| cap(&v.reasoning, 1_500)).unwrap_or_default(),
            lines
        );
        let req = ChatRequest::new(vec![ChatMessage::system(VARIANT_PATTERN_SYSTEM), ChatMessage::user(user)]).expect_json();
        match ctx.complete_tier(Tier::Main, req).await {
            Ok(resp) => {
                out.calls += 1;
                succeeded += 1;
                seeded.push(p.id);
                let g: GeneralisedJson = resp.json().unwrap_or_default();
                let fix = Fix { commit: short(p.id), subject: p.title.clone(), functions: vec![p.function_name.clone()], diff: lines, ..Default::default() };
                let answer = PatternJson { defect: true, family: p.family.as_str().to_string(), cwe: p.cwe.as_ref().map(|c| c.0.clone()).unwrap_or_default(), flaw: g.flaw, fix: String::new(), anchors: g.anchors };
                if let Some(pat) = pattern(&fix, &answer, &known, graph, &model) {
                    patterns.push(pat);
                }
            }
            Err(e) => match crate::model_gate(&e) {
                Some(m) => {
                    out.model_errors += 1;
                    out.model_off.get_or_insert(m);
                }
                None => return Err(e),
            },
        }
    }
    out.seeds = patterns.len();

    // ---- the sites, chosen by code as for a past fix
    let sites: HashMap<Uuid, Vec<usize>> = plan(&patterns, graph, hunted, cfg.history_max_sites);
    let mut jobs: Vec<(Uuid, Vec<usize>)> = sites.into_iter().collect();
    jobs.sort_by_key(|(id, _)| *id);
    out.sites = jobs.len();
    let facts = Arc::new(graph.as_facts());
    let corpus = Arc::new(Corpus::default());
    let patterns = Arc::new(patterns);
    let shared = Arc::new(Mutex::new((Vec::<VulnerabilityCandidate>::new(), 0u32, 0usize, 0usize, None::<String>, None::<ngnomes_core::error::Error>)));
    let pool = ctx.pool("variants");
    let (ctx2, graph2, sources2, shared2) = (ctx.clone(), Arc::clone(graph), Arc::clone(sources), Arc::clone(&shared));
    let _ = pool
        .run_all(jobs, move |(id, of_site)| {
            let (ctx, graph, sources, shared, facts, corpus, patterns) = (ctx2.clone(), Arc::clone(&graph2), Arc::clone(&sources2), Arc::clone(&shared2), Arc::clone(&facts), Arc::clone(&corpus), Arc::clone(&patterns));
            async move {
                let Some(f) = graph.get(id) else { return Ok(()) };
                if ctx.past(VARIANT_DEADLINE) {
                    shared.lock().unwrap().3 += 1;
                    return Ok(());
                }
                let user = format!("{}\n{}", brief(&patterns, &of_site), crate::generate::function_prompt(&ctx, &graph, &facts, &sources, f, &corpus, None));
                let req = ChatRequest::new(vec![ChatMessage::system(variant_system()), ChatMessage::user(user)]).expect_json();
                let resp = ctx.complete_tier(Tier::Main, req).await;
                let mut s = shared.lock().unwrap();
                match resp {
                    Ok(resp) => {
                        s.1 += 1;
                        let parsed: PointsJson = resp.json().unwrap_or_default();
                        let subsystem = graph.subsystem_of(f).map(|(n, _)| n.to_string());
                        for p in parsed.points {
                            // The pattern the point names, or the only one this site was hunted for.
                            let named = p.pattern.trim().to_ascii_lowercase();
                            let of = of_site.iter().map(|&i| &patterns[i]).find(|x| !named.is_empty() && x.commit.starts_with(&named)).or(if of_site.len() == 1 { patterns.get(of_site[0]) } else { None });
                            let Some(of) = of else { continue };
                            let hint = if ngnomes_core::domain::CweFamily::parse(&p.family).is_none() { of.family } else { None };
                            s.0.extend(candidate(p, f, &format!("variant:{}", of.commit), hint, subsystem.clone()));
                        }
                    }
                    Err(e) => match crate::model_gate(&e) {
                        Some(m) => {
                            s.2 += 1;
                            s.4.get_or_insert(m);
                        }
                        None => {
                            s.5.get_or_insert(e);
                        }
                    },
                }
                Ok::<(), ngnomes_core::error::Error>(())
            }
        })
        .await;
    let mut s = shared.lock().unwrap();
    if let Some(e) = s.5.take() {
        return Err(e);
    }
    out.calls += s.1;
    succeeded += s.1 as usize;
    out.model_errors += s.2;
    out.skipped_for_time = s.3;
    if let Some(m) = s.4.take() {
        out.model_off.get_or_insert(m);
    }
    if !crate::generate::model_stopped(succeeded, out.model_errors) {
        out.model_off = None;
    }
    for p in std::mem::take(&mut s.0) {
        ctx.store.put_candidate(ctx.scan, p.clone())?;
        out.fresh.push(p);
    }
    // A seed is hunted once, whatever its variants came to.
    if out.skipped_for_time == 0 {
        for id in seeded {
            ctx.store.put_artifact(ctx.scan, SEEDED, &format!("discovery/variant/{id}"), id.to_string().as_bytes())?;
        }
    }
    if out.seeds > 0 {
        ctx.note(format!("variants: {} confirmed defect(s) generalised, {} function(s) hunted for their siblings, {} point(s)", out.seeds, out.sites, out.fresh.len()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, Cwe, CweFamily, ExpectedSignal, Severity, Verification};

    fn confirmed(title: &str, cwe: &str, family: CweFamily, input: bool, priority: u32) -> VulnerabilityCandidate {
        VulnerabilityCandidate { id: Uuid::new_v4(), title: title.into(), cwe: Some(Cwe(cwe.into())), family, severity: Severity::Low, primary_location: CodeLocation { file: "a.c".into(), line_start: 1, line_end: 2 }, function: None, function_name: "f".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 0.5, sources: vec!["generalist".into()], subsystem: None, verification: Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["q".into()], attacker_reachable: input, ..Default::default() }), triage: None, trigger: Default::default(), priority, created_at: now() }
    }

    #[test]
    fn the_confirmed_points_with_the_most_at_stake_are_the_seeds() {
        let reuse = confirmed("a setting outside the compared structure", "CWE-1023", CweFamily::Logic, true, 110);
        let overflow = confirmed("copy past the buffer", "CWE-787", CweFamily::Spatial, true, 140);
        let leak = confirmed("leak on the error path", "CWE-401", CweFamily::Resource, false, 150);
        let mut misuse = confirmed("NULL from the caller", "CWE-476", CweFamily::Pointer, false, 160);
        misuse.verification.as_mut().unwrap().api_misuse_only = true;
        let mut plausible = confirmed("maybe", "CWE-787", CweFamily::Spatial, true, 170);
        plausible.verification.as_mut().unwrap().verdict = Some(Verdict::Plausible);
        let mut variant = confirmed("a sibling", "CWE-1023", CweFamily::Logic, true, 180);
        variant.sources = vec!["variant:abcd1234".into()];
        let mut seen = confirmed("seen by a reproducer", "CWE-787", CweFamily::Spatial, true, 190);
        seen.sources = vec!["reproduction".into()];
        let points = vec![reuse, overflow, leak, misuse, plausible, variant, seen];
        // By priority; a leak the caller causes, a misuse, an unconfirmed point, a variant and a point no verifier read are no seeds.
        assert_eq!(seeds(&points, &BTreeSet::new(), 8), vec![1, 0]);
        assert_eq!(seeds(&points, &BTreeSet::new(), 1), vec![1]);
        // A point is a seed once.
        assert_eq!(seeds(&points, &BTreeSet::from([points[1].id]), 8), vec![0]);
    }
}
