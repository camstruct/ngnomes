//! The adversarial verifier: a strong-tier agent with read-only tools.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::fs_tools::{Grep, ListDir, ReadFile};
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{SourceInventory, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::graph::Graph;
use crate::points::severity;
use crate::prompts::VERIFIER_SYSTEM;

// ---- facts tools (shared with Layer 4) ------------------------------------

pub struct Callers(pub Arc<Graph>);
#[async_trait]
impl Tool for Callers {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "callers".into(), description: "Functions that call the named function (from the static call graph), with files.".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
        let list: Vec<String> = self.0.callers.get(&f.id).into_iter().flatten().filter_map(|id| self.0.get(*id)).map(|c| format!("{} ({}:{}){}", c.name, c.file.display(), c.line_start, c.entry.map(|e| format!(" ENTRY:{e:?}")).unwrap_or_default())).collect();
        Ok(ToolResult::text(if list.is_empty() { "no callers in scope".into() } else { list.join("\n") }))
    }
}

pub struct Callees(pub Arc<Graph>);
#[async_trait]
impl Tool for Callees {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "callees".into(), description: "Functions the named function calls (resolved ones with files; unresolved are library/macro).".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
        let mut out: Vec<String> = Vec::new();
        for e in self.0.call_edges.iter().filter(|e| e.from == f.id) {
            match e.to.and_then(|id| self.0.get(id)) {
                Some(c) => out.push(format!("{} ({}:{})", c.name, c.file.display(), c.line_start)),
                None => out.push(format!("{} (unresolved)", e.callee)),
            }
        }
        out.sort();
        out.dedup();
        Ok(ToolResult::text(if out.is_empty() { "no calls".into() } else { out.join("\n") }))
    }
}

pub struct PathToEntry(pub Arc<Graph>);
#[async_trait]
impl Tool for PathToEntry {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "path_to_entry".into(), description: "Shortest call path from an entry point (public API, main, harness) to the named function, from the static call graph.".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
        let path = self.0.path_to_entry(f.id);
        Ok(ToolResult::text(if path.is_empty() { "not reachable from any known entry point (static graph; may still be reachable through function pointers or external callers)".into() } else { path.join(" → ") }))
    }
}

pub struct FunctionSource(pub Arc<Graph>, pub Arc<SourceCache>);
#[async_trait]
impl Tool for FunctionSource {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "function_source".into(), description: "Source code of the named function.".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
        Ok(ToolResult::text(format!("// {}:{}-{}\n{}", f.file.display(), f.line_start, f.line_end, self.1.function(f))))
    }
}

pub struct Annotation(pub Arc<Graph>);
#[async_trait]
impl Tool for Annotation {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "annotation".into(), description: "Layer 2's annotation of the named function (inputs and trust, size relations, null assumptions, ownership, error paths, assumptions about callees).".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
        match self.0.units.get(&f.id) {
            Some(u) => Ok(ToolResult::text(serde_json::to_string_pretty(u)?)),
            None => Ok(ToolResult::text("no annotation for this function (not in the annotated set)")),
        }
    }
}

pub struct ObjectLifespan(pub Arc<Graph>);
#[async_trait]
impl Tool for ObjectLifespan {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "object_lifespan".into(), description: "Every function that touches the named struct type (allocates, mutates fields, frees, locks), plus the lifespan narrative if one was written.".into(), parameters: json!({"type":"object","properties":{"type_name":{"type":"string"}},"required":["type_name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let t = args["type_name"].as_str().unwrap_or("").trim_start_matches("struct ").trim();
        match self.0.objects.iter().find(|o| o.type_name == t) {
            Some(o) => Ok(ToolResult::text(serde_json::to_string_pretty(o)?)),
            None => Ok(ToolResult::error(format!("no shared object named `{t}`; known: {}", self.0.objects.iter().map(|o| o.type_name.as_str()).take(30).collect::<Vec<_>>().join(", ")))),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct VerdictJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    verdict: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    evidence: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    reachability_path: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    corrected_description: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    trigger_scaffold: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    trigger_conditions: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    severity: String,
    confidence: f32,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    reasoning: String,
    attacker_reachable: Option<bool>,
    api_misuse_only: Option<bool>,
}

struct SubmitVerdict;
#[async_trait]
impl Tool for SubmitVerdict {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_verdict".into(),
            description: "Finish with your verdict. `rejected` requires evidence quotes of the code that prevents the defect; `confirmed` requires the reachability path and the quoted missing/wrong guard.".into(),
            parameters: json!({"type":"object","properties":{
                "verdict":{"type":"string","enum":["confirmed","plausible","rejected"]},
                "evidence":{"type":"array","items":{"type":"string"},"description":"verbatim code quotes with function names"},
                "reachability_path":{"type":"array","items":{"type":"string"},"description":"function names from an entry point to the location"},
                "corrected_description":{"type":"string","description":"set only if you corrected the description"},
                "trigger_scaffold":{"type":"string"},
                "trigger_conditions":{"type":"array","items":{"type":"string"}},
                "severity":{"type":"string","enum":["info","low","medium","high","critical"]},
                "confidence":{"type":"number"},
                "attacker_reachable":{"type":"boolean","description":"untrusted data can reach the defect through normal use"},
                "api_misuse_only":{"type":"boolean","description":"only reachable by calling the API outside its documented contract"},
                "reasoning":{"type":"string"}},
                "required":["verdict","reasoning","confidence","attacker_reachable","api_misuse_only"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let v = args["verdict"].as_str().unwrap_or("");
        let evidence = args["evidence"].as_array().map(|a| a.len()).unwrap_or(0);
        if v == "rejected" && evidence == 0 {
            return Ok(ToolResult::error("a rejection must quote the code that prevents the defect (evidence[]); otherwise use plausible"));
        }
        if v == "confirmed" && evidence == 0 {
            return Ok(ToolResult::error("a confirmation must quote the missing or wrong guard (evidence[])"));
        }
        Ok(ToolResult::finish("recorded", args))
    }
}

pub struct VerifyOutcome {
    /// Verdicts recorded by this run.
    pub verified: usize,
    /// Verdicts already in the store from an interrupted run of this scan.
    pub resumed: usize,
    /// Points whose verifier failed on the model; they stay unverified.
    pub model_errors: usize,
    pub model_off: Option<String>,
    /// Points not verified because the time budget ran low.
    pub skipped_for_time: usize,
}

/// Verdicts are written to the store every this many completions, so an
/// interrupted run keeps most of its strong-tier work.
const CHECKPOINT_EVERY: usize = 5;

/// Verification stops starting new points past this fraction of the budget.
pub const VERIFICATION_DEADLINE: f64 = 0.92;


fn point_prompt(graph: &Graph, p: &VulnerabilityCandidate) -> String {
    let path = p.function.map(|id| graph.path_to_entry(id)).unwrap_or_default();
    format!(
        "Suspicious point to verify:\ntitle: {}\nfunction: {} ({})\nfamily: {} {}\nlandmarks: {}\ndescription: {}\nexpected signal: {:?}\ngenerator score: {:.2}\nsources: {}\nstatic path from entry: {}\nproposed trigger scaffold: {}\nproposed trigger conditions: {}\n\nVerify it. Start with function_source and path_to_entry.",
        p.title,
        p.function_name,
        p.primary_location.file.display(),
        p.family.as_str(),
        p.cwe.as_ref().map(|c| c.0.clone()).unwrap_or_default(),
        p.landmarks,
        p.description,
        p.expected_signal,
        p.score,
        p.sources.join(", "),
        if path.is_empty() { "(none in static graph)".to_string() } else { path.join(" → ") },
        p.trigger_scaffold,
        p.trigger_conditions.join("; ")
    )
}

/// Points per function taken in the first pass of the selection; the
/// remaining slots go to the rest in priority order.
const PER_FUNCTION_FIRST: usize = 3;

/// Which points get a verifier run, as indices into `points`, in order.
/// Candidates at or above the score threshold are ranked by the
/// structural priority Layer 3 assigned before verification (score ×
/// subsystem risk × proximity to an entry point), score breaking ties,
/// so a cap that cuts inside a score band keeps the entry-near points of
/// risky subsystems rather than whichever file came first. No function
/// takes more than a few slots until every function has had its turn.
/// Points that already carry a verdict are not selected; the caller
/// lowers the cap by their number.
pub fn selection(points: &[VulnerabilityCandidate], min_score: f32, cap: usize) -> Vec<usize> {
    let mut ranked: Vec<usize> = (0..points.len()).filter(|&i| points[i].score >= min_score && points[i].verification.is_none()).collect();
    ranked.sort_by(|&a, &b| {
        points[b].priority.cmp(&points[a].priority).then_with(|| points[b].score.partial_cmp(&points[a].score).unwrap_or(std::cmp::Ordering::Equal))
    });
    let mut per_function: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut first = Vec::new();
    let mut rest = Vec::new();
    for i in ranked {
        let n = per_function.entry(points[i].function_name.as_str()).or_insert(0);
        if *n < PER_FUNCTION_FIRST {
            *n += 1;
            first.push(i);
        } else {
            rest.push(i);
        }
    }
    first.extend(rest);
    first.truncate(cap);
    first
}

pub async fn run(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, points: &mut [VulnerabilityCandidate]) -> Result<VerifyOutcome> {
    let cfg = &ctx.config.discovery;
    let resumed = points.iter().filter(|p| p.verification.is_some()).count();
    let order = selection(points, cfg.min_score_to_verify, cfg.max_points_verified.saturating_sub(resumed));
    if resumed > 0 {
        ctx.note(format!("resuming: {} verdict(s) already stored, {} point(s) to verify", resumed, order.len()));
    }

    let inventory = Arc::new(ctx.store.inventory(ctx.scan)?.unwrap_or_else(|| SourceInventory { sources: graph.functions.iter().map(|f| f.file.clone()).collect(), ..Default::default() }));
    let root = ctx.scope.root.clone();
    let tools: Vec<Arc<dyn Tool>> = vec![
        Arc::new(ListDir { root: root.clone() }),
        Arc::new(ReadFile { root: root.clone() }),
        Arc::new(Grep { root: root.clone(), inventory }),
        Arc::new(Callers(Arc::clone(graph))),
        Arc::new(Callees(Arc::clone(graph))),
        Arc::new(PathToEntry(Arc::clone(graph))),
        Arc::new(FunctionSource(Arc::clone(graph), Arc::clone(sources))),
        Arc::new(Annotation(Arc::clone(graph))),
        Arc::new(ObjectLifespan(Arc::clone(graph))),
        Arc::new(SubmitVerdict),
    ];
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_orchestrator::LedgeredLlm::new(ctx.clone(), Tier::Strong, 0));
    let tools = Arc::new(tools);
    let max_steps = cfg.verifier_max_steps;

    let mut out = VerifyOutcome { verified: 0, resumed, model_errors: 0, model_off: None, skipped_for_time: 0 };
    let skipped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let skipped2 = Arc::clone(&skipped);
    let ctx_for_deadline = ctx.clone();
    // Verify in parallel; verdicts land in a shared copy that is
    // checkpointed to the store and copied back at the end.
    let pool = ctx.pool("verification");
    let jobs: Vec<(usize, String, String)> = order.iter().map(|&i| (i, point_prompt(graph, &points[i]), format!("verify: {} / {}", points[i].function_name, points[i].family.as_str()))).collect();
    let (llm2, tools2) = (Arc::clone(&llm), Arc::clone(&tools));
    let shared: Arc<Mutex<Checkpoint>> = Arc::new(Mutex::new(Checkpoint { points: points.to_vec(), verified: 0, model_errors: 0, model_off: None, error: None }));
    let shared2 = Arc::clone(&shared);
    let model = ctx.config.llm.model_for(Tier::Strong);
    let _ = pool
        .run_all(jobs, move |(i, prompt, label)| {
            let (llm, tools, shared, skipped, ctx, model) = (Arc::clone(&llm2), Arc::clone(&tools2), Arc::clone(&shared2), Arc::clone(&skipped2), ctx_for_deadline.clone(), model.clone());
            async move {
                if ctx.past(VERIFICATION_DEADLINE) {
                    skipped.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return Ok(());
                }
                let agent = AgentLoop::new(llm, (*tools).clone(), AgentConfig { max_steps, ..AgentConfig::default() }.nudged(2).labelled(label).observed(ctx.agent_observer()).steered(ctx.agent_steering()));
                let r = agent.run(VERIFIER_SYSTEM, &prompt).await;
                let mut cp = shared.lock().unwrap();
                match r {
                    Ok(run) => {
                        apply(&mut cp.points[i], run, model);
                        cp.verified += 1;
                        if cp.verified % CHECKPOINT_EVERY == 0 {
                            if let Err(e) = ctx.store.replace_candidates(ctx.scan, cp.points.clone()) {
                                ctx.note(format!("verification checkpoint not written: {e}"));
                            }
                        }
                    }
                    Err(e) => match crate::model_gate(&e) {
                        Some(m) => {
                            cp.model_errors += 1;
                            if cp.model_off.is_none() {
                                cp.model_off = Some(m);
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

    out.skipped_for_time = skipped.load(std::sync::atomic::Ordering::SeqCst);
    let cp = std::mem::replace(&mut *shared.lock().unwrap(), Checkpoint { points: vec![], verified: 0, model_errors: 0, model_off: None, error: None });
    points.clone_from_slice(&cp.points);
    out.verified = cp.verified;
    out.model_errors = cp.model_errors;
    out.model_off = if crate::generate::model_stopped(cp.verified, cp.model_errors) { cp.model_off } else { None };
    if let Some(e) = cp.error {
        return Err(e);
    }
    Ok(out)
}

struct Checkpoint {
    points: Vec<VulnerabilityCandidate>,
    verified: usize,
    model_errors: usize,
    model_off: Option<String>,
    error: Option<ngnomes_core::error::Error>,
}

/// Record the verifier's outcome on the point.
fn apply(p: &mut VulnerabilityCandidate, run: ngnomes_agent::AgentRun, model: String) {
    p.verification = Some(match run.outcome {
        AgentOutcome::Finished(v) => {
            let j: VerdictJson = serde_json::from_value(v).unwrap_or_default();
            let verdict = match j.verdict.as_str() {
                "confirmed" => Verdict::Confirmed,
                "rejected" => Verdict::Rejected,
                _ => Verdict::Plausible,
            };
            if !j.corrected_description.trim().is_empty() {
                p.description = j.corrected_description.clone();
            }
            if !j.trigger_scaffold.trim().is_empty() {
                p.trigger_scaffold = j.trigger_scaffold.clone();
            }
            if !j.trigger_conditions.is_empty() {
                p.trigger_conditions = j.trigger_conditions.clone();
            }
            if !j.severity.trim().is_empty() {
                p.severity = severity(&j.severity);
            }
            Verification {
                verdict: Some(verdict),
                evidence: j.evidence,
                reachability_path: j.reachability_path,
                corrected: !j.corrected_description.trim().is_empty(),
                reasoning: j.reasoning,
                confidence: j.confidence.clamp(0.0, 1.0),
                attacker_reachable: j.attacker_reachable.unwrap_or(false),
                api_misuse_only: j.api_misuse_only.unwrap_or(false),
                model,
                agent_steps: run.steps,
            }
        }
        AgentOutcome::Answered(text) => Verification { verdict: Some(Verdict::Plausible), reasoning: format!("verifier stopped without a verdict: {}", text.chars().take(500).collect::<String>()), confidence: 0.3, model, agent_steps: run.steps, ..Default::default() },
        AgentOutcome::StepsExhausted => Verification { verdict: Some(Verdict::Plausible), reasoning: "verifier exhausted its step budget without a verdict".into(), confidence: 0.3, model, agent_steps: run.steps, ..Default::default() },
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(function: &str, score: f32, priority: u32) -> VulnerabilityCandidate {
        use ngnomes_core::domain::{CodeLocation, CweFamily, ExpectedSignal, Severity};
        VulnerabilityCandidate {
            id: uuid::Uuid::new_v4(),
            title: format!("bug in {function}"),
            cwe: None,
            family: CweFamily::Spatial,
            severity: Severity::Medium,
            primary_location: CodeLocation { file: std::path::PathBuf::from("a.c"), line_start: 1, line_end: 2 },
            function: None,
            function_name: function.into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Asan,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority,
            created_at: 0,
        }
    }

    #[test]
    fn selection_ranks_by_priority_then_score_and_spreads_across_functions() {
        let points = vec![
            point("a", 0.5, 40), // 0
            point("a", 0.5, 39), // 1
            point("a", 0.5, 38), // 2
            point("a", 0.5, 37), // 3  fourth of `a`: deferred behind other functions
            point("b", 0.3, 36), // 4
            point("c", 0.4, 10), // 5  low priority but still ahead of a's fourth? no: rest keeps priority order
            point("d", 0.1, 90), // 6  below the threshold
            point("b", 0.3, 36), // 7  tie with 4: equal score, stable order
        ];
        let order = selection(&points, 0.15, 10);
        assert_eq!(order, vec![0, 1, 2, 4, 7, 5, 3]);
        assert_eq!(selection(&points, 0.15, 4), vec![0, 1, 2, 4]);
        assert!(selection(&points, 0.15, 0).is_empty());
    }

    #[test]
    fn selection_falls_back_to_score_when_priorities_are_unset() {
        let points = vec![point("a", 0.2, 0), point("b", 0.9, 0), point("c", 0.5, 0)];
        assert_eq!(selection(&points, 0.0, 10), vec![1, 2, 0]);
    }
}
