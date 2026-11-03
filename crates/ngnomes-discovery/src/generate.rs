//! Scheduling and the generation passes (generalist + specialists).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::{DiscoveryConfig, Tier};
use ngnomes_core::domain::{CweFamily, RiskLevel, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use uuid::Uuid;

use crate::corpus::Corpus;
use crate::graph::Graph;
use crate::points::{candidate, PointsJson};
use crate::prompts::{generalist_system, specialist_system};
use crate::signals;

pub struct Plan {
    /// Function ids in scheduling order (core pool first).
    pub functions: Vec<Uuid>,
    pub core: usize,
}

/// FuzzingBrain's matrix: core pool (subsystem entry/core functions,
/// touchers of the top shared objects, high-risk subsystems) first.
pub fn schedule(graph: &Graph, cfg: &DiscoveryConfig, in_scope: &BTreeSet<std::path::PathBuf>) -> Plan {
    let core_names: BTreeSet<&str> = graph.subsystems.iter().flat_map(|s| s.entry_functions.iter().chain(s.core_functions.iter()).map(String::as_str)).collect();
    let top_object_touchers: BTreeSet<Uuid> = graph.objects.iter().take(5).flat_map(|o| o.touched_by.iter().map(|t| t.function)).collect();
    let mut core = Vec::new();
    let mut general = Vec::new();
    for f in graph.functions.iter().filter(|f| graph.units.contains_key(&f.id) && in_scope.contains(&f.file)) {
        let high_risk = graph.subsystem_of(f).map(|(_, r)| r == RiskLevel::High).unwrap_or(false);
        if core_names.contains(f.name.as_str()) || top_object_touchers.contains(&f.id) || high_risk || f.entry.is_some() {
            core.push(f);
        } else {
            general.push(f);
        }
    }
    let depth = |f: &&ngnomes_core::domain::FunctionRecord| f.call_depth.unwrap_or(u32::MAX);
    core.sort_by_key(|f| (depth(f), f.name.clone()));
    general.sort_by_key(|f| (depth(f), f.name.clone()));
    let n_core = core.len();
    let mut functions: Vec<Uuid> = core.into_iter().chain(general).map(|f| f.id).collect();
    functions.truncate(cfg.max_functions);
    Plan { functions, core: n_core.min(cfg.max_functions) }
}

pub struct Generated {
    pub points: Vec<VulnerabilityCandidate>,
    /// Functions whose points were already in the store from an earlier,
    /// interrupted run of this scan and were not hunted again.
    pub resumed: usize,
    pub generalist_calls: u32,
    pub specialist_calls: u32,
    pub specialist_families: String,
    pub model_off: Option<String>,
    /// Functions not hunted because the time budget ran low.
    pub skipped_for_time: usize,
    /// Functions whose model call failed; a resumed run hunts them again.
    pub model_errors: usize,
}

enum FnResult {
    Points { points: Vec<VulnerabilityCandidate>, generalist_calls: u32, specialist_calls: u32, families: BTreeSet<CweFamily> },
    ModelOff(String),
    /// Not started: the layer's time budget is nearly spent.
    Skipped,
}

/// The per-function prompt body: Layer 2's self-contained context plus
/// the unit annotation and corpus examples.
fn function_prompt(ctx: &LayerContext, graph: &Graph, facts: &ngnomes_analysis::Facts, sources: &SourceCache, f: &ngnomes_core::domain::FunctionRecord, corpus: &Corpus, family: Option<CweFamily>) -> String {
    let briefing = graph.briefings.get(&f.file).map(|b| b.summary.as_str());
    let (context, _) = ngnomes_context::units::context_for(ctx, facts, sources, f, briefing);
    let mut p = String::new();
    if let Some(u) = graph.units.get(&f.id) {
        p.push_str("=== annotation (Layer 2) ===\n");
        p.push_str(&format!("purpose: {}\n", u.purpose));
        for i in &u.inputs {
            p.push_str(&format!("input {} [{:?}]: {}\n", i.name, i.trust, i.note));
        }
        for (label, items) in [("size relations", &u.size_relations), ("null assumptions", &u.null_assumptions), ("ownership", &u.ownership), ("side effects", &u.side_effects), ("error paths", &u.error_paths), ("risk notes", &u.risk_notes)] {
            if !items.is_empty() {
                p.push_str(&format!("{label}:\n  {}\n", items.join("\n  ")));
            }
        }
        for a in &u.assumes_of_callees {
            p.push_str(&format!("assumes of {}: {}\n", a.callee, a.assumption));
        }
    }
    if let Some((name, risk)) = graph.subsystem_of(f) {
        p.push_str(&format!("subsystem: {name} (risk {risk:?})\n"));
    }
    let path = graph.path_to_entry(f.id);
    if !path.is_empty() {
        p.push_str(&format!("path from entry point: {}\n", path.join(" → ")));
    }
    for o in graph.objects.iter().filter(|o| o.touched_by.iter().any(|t| t.function == f.id)).take(2) {
        if let Some(n) = &o.narrative {
            p.push_str(&format!("\nshared object {}: ownership: {}; invariants: {}; race-prone: {}\n", o.type_name, n.ownership, n.invariants.join("; "), n.race_prone_fields.join("; ")));
        }
    }
    let examples = corpus.examples(family, ctx.config.discovery.corpus_examples);
    if !examples.is_empty() {
        p.push_str("\n=== examples of confirmed points in this project/class (for calibration) ===\n");
        p.push_str(&examples);
    }
    p.push_str("\n=== context ===\n");
    p.push_str(&context);
    p
}

/// Whether provider failures mean the model is gone rather than that a
/// few calls failed: nothing succeeded at all, or more than a tenth of
/// the attempts (and at least three) failed. A lone failure among
/// thousands of calls leaves its function for a resumed run.
pub fn model_stopped(succeeded: usize, failed: usize) -> bool {
    failed > 0 && (succeeded == 0 || (failed >= 3 && failed * 10 >= succeeded + failed))
}

/// Generation stops starting new functions past this fraction of the
/// layer budget, leaving the rest for verification and persistence.
pub const GENERATION_DEADLINE: f64 = 0.6;

/// Artifact kind marking a hunted function that produced no points; its
/// `created_by` is `discovery/<function id>`.
const HUNTED_EMPTY: &str = "hunted-empty";

async fn hunt_one(ctx: &LayerContext, graph: &Graph, facts: &ngnomes_analysis::Facts, sources: &SourceCache, id: Uuid, corpus: &Corpus) -> Result<FnResult> {
    if ctx.past(GENERATION_DEADLINE) {
        return Ok(FnResult::Skipped);
    }
    let Some(f) = graph.get(id) else { return Ok(FnResult::Points { points: vec![], generalist_calls: 0, specialist_calls: 0, families: BTreeSet::new() }) };
    let subsystem = graph.subsystem_of(f).map(|(n, _)| n.to_string());
    let src = sources.function(f);
    let mut points = Vec::new();
    let mut families = signals::families(f, graph.units.get(&f.id), &src);
    let reentrant = graph.units.get(&f.id).map(|u| {
        let t = format!("{} {} {}", u.risk_notes.join(" "), u.side_effects.join(" "), u.assumes_of_callees.iter().map(|a| a.assumption.as_str()).collect::<Vec<_>>().join(" ")).to_ascii_lowercase();
        t.contains("re-entr") || t.contains("reentr") || t.contains("callback")
    }).unwrap_or(false);
    let keep_concurrency = graph.threaded || reentrant;
    if !keep_concurrency {
        families.remove(&CweFamily::Concurrency);
    }
    let mut generalist_calls = 0;
    let mut specialist_calls = 0;

    // Generalist (× ensemble).
    for run in 0..ctx.config.discovery.ensemble.max(1) {
        let req = ChatRequest::new(vec![ChatMessage::system(generalist_system()), ChatMessage::user(function_prompt(ctx, graph, facts, sources, f, corpus, None))]).expect_json();
        let resp = match ctx.complete_tier(Tier::Cheap, req).await {
            Ok(r) => r,
            Err(e) => return match crate::model_gate(&e) { Some(m) => Ok(FnResult::ModelOff(m)), None => Err(e) },
        };
        generalist_calls += 1;
        let parsed: PointsJson = resp.json().unwrap_or_default();
        for fam in parsed.families.iter().filter_map(|s| CweFamily::parse(s)) {
            if fam != CweFamily::Concurrency || keep_concurrency {
                families.insert(fam);
            }
        }
        let tag = if run == 0 { "generalist".to_string() } else { format!("ensemble:{}", run + 1) };
        points.extend(parsed.points.into_iter().filter_map(|p| candidate(p, f, &tag, None, subsystem.clone())));
    }

    // Specialists for flagged families.
    if ctx.config.discovery.specialists {
        for fam in families.iter().copied() {
            let req = ChatRequest::new(vec![ChatMessage::system(specialist_system(fam)), ChatMessage::user(function_prompt(ctx, graph, facts, sources, f, corpus, Some(fam)))]).expect_json();
            let resp = match ctx.complete_tier(Tier::Main, req).await {
                Ok(r) => r,
                Err(e) => return match crate::model_gate(&e) { Some(m) => Ok(FnResult::ModelOff(m)), None => Err(e) },
            };
            specialist_calls += 1;
            let parsed: PointsJson = resp.json().unwrap_or_default();
            points.extend(parsed.points.into_iter().filter_map(|p| candidate(p, f, &format!("specialist:{}", fam.as_str()), Some(fam), subsystem.clone())));
        }
    }
    if !graph.threaded {
        // What remains of the family in a single-threaded tree is misuse
        // or re-entrancy: verified after the rest, not never.
        for p in points.iter_mut().filter(|p| p.family == CweFamily::Concurrency) {
            p.score *= 0.5;
        }
    }
    // Checkpoint: a resumed run skips this function and keeps its points.
    // A function without points leaves a marker so it is not hunted again.
    for p in &points {
        ctx.store.put_candidate(ctx.scan, p.clone())?;
    }
    if points.is_empty() {
        ctx.store.put_artifact(ctx.scan, HUNTED_EMPTY, &format!("discovery/{}", f.id), f.id.to_string().as_bytes())?;
    }
    Ok(FnResult::Points { points, generalist_calls, specialist_calls, families })
}

pub async fn run(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, plan: &Plan, corpus: &Arc<Corpus>) -> Result<Generated> {
    let facts = Arc::new(graph.as_facts());
    // Points stored by an interrupted run of this scan: their functions
    // are not hunted again (a fresh run needs `candidates.jsonl` removed).
    let stored = ctx.store.candidates(ctx.scan)?;
    let mut hunted: BTreeSet<Uuid> = stored.iter().filter_map(|p| p.function).collect();
    for a in ctx.store.artifacts(ctx.scan)?.iter().filter(|a| a.kind == HUNTED_EMPTY) {
        if let Some(id) = a.created_by.strip_prefix("discovery/").and_then(|s| s.parse::<Uuid>().ok()) {
            hunted.insert(id);
        }
    }
    let to_hunt: Vec<Uuid> = plan.functions.iter().copied().filter(|id| !hunted.contains(id)).collect();
    let resumed = plan.functions.len() - to_hunt.len();
    if resumed > 0 {
        ctx.note(format!("resuming: {} function(s) already hunted ({} stored point(s)), {} to go", resumed, stored.len(), to_hunt.len()));
    }
    let pool = ctx.pool("generation");
    let (ctx2, graph2, sources2, corpus2, facts2) = (ctx.clone(), Arc::clone(graph), Arc::clone(sources), Arc::clone(corpus), Arc::clone(&facts));
    let results = pool
        .run_all(to_hunt, move |id| {
            let (ctx, graph, sources, corpus, facts) = (ctx2.clone(), Arc::clone(&graph2), Arc::clone(&sources2), Arc::clone(&corpus2), Arc::clone(&facts2));
            async move { hunt_one(&ctx, &graph, &facts, &sources, id, &corpus).await }
        })
        .await;
    let mut out = Generated { points: stored, resumed, generalist_calls: 0, specialist_calls: 0, specialist_families: String::new(), model_off: None, skipped_for_time: 0, model_errors: 0 };
    let mut fam_counts: BTreeMap<CweFamily, u32> = BTreeMap::new();
    let mut hunted_ok = 0usize;
    let mut first_error = None;
    for r in results {
        match r? {
            FnResult::Points { points, generalist_calls, specialist_calls, families } => {
                hunted_ok += 1;
                out.points.extend(points);
                out.generalist_calls += generalist_calls;
                out.specialist_calls += specialist_calls;
                for f in families {
                    *fam_counts.entry(f).or_insert(0) += 1;
                }
            }
            FnResult::ModelOff(m) => {
                out.model_errors += 1;
                if first_error.is_none() {
                    first_error = Some(m);
                }
            }
            FnResult::Skipped => out.skipped_for_time += 1,
        }
    }
    if model_stopped(hunted_ok, out.model_errors) {
        out.model_off = first_error;
    }
    out.specialist_families = fam_counts.iter().map(|(f, n)| format!("{}:{n}", f.as_str())).collect::<Vec<_>>().join(" ");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_few_failures_among_many_calls_do_not_stop_the_model() {
        assert!(!model_stopped(2858, 1));
        assert!(!model_stopped(100, 2));
        assert!(model_stopped(0, 1), "nothing worked at all");
        assert!(model_stopped(10, 3), "more than a tenth");
        assert!(!model_stopped(0, 0));
    }
}
