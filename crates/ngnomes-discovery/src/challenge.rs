//! A second look at the rejections that would matter most.
//!
//! The verifier rejects three points in four, and a rejection ends a
//! point: nothing later looks at it again. Requiring quotes does not
//! make a rejection right. The one measured miss of this kind quoted
//! real code and inferred too much from it: the setting the point was
//! about was "derived from a mask that is compared", and a build-time
//! default set it as well. An agent asked to verify a point defends the
//! conclusion it reaches; an agent given the conclusion and asked to
//! break the argument reads the same code differently.
//!
//! So the rejected points with the highest stake are each handed, with
//! the rejection's argument and quotes, to a second agent that did not
//! write it. It may uphold the rejection, saying what it examined, or
//! overturn it with lines that code finds in the functions it names.
//! An overturned point is `plausible`, never `confirmed`: two readers
//! disagree, and reproduction decides.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_context::sources::{cap, SourceCache};
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{Challenge, Trigger, Verdict, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::graph::Graph;
use crate::priority::{impact_factor, trigger_factor};
use crate::prompts::CHALLENGER_SYSTEM;
use crate::verify::{in_function, lens, read_only_tools, squeeze, Lens, MIN_QUOTE_CHARS, VERIFICATION_DEADLINE};

/// A rejection is worth a second look when the point, if real, would
/// be worth at least this much (`priority::stake`'s scale): a memory or
/// boundary defect that is not known to need the caller, or anything
/// that input alone reaches and that at least stops the process.
const MIN_STAKE: f64 = 0.5;
/// How much more a point counts that rested on evidence outside the
/// model that raised it (a quoted rule, a fixing commit, lines an
/// investigation quoted).
const GROUNDED_BONUS: f64 = 1.5;
const CHECKPOINT_EVERY: usize = 5;

/// What a rejected point would be worth if the rejection is wrong. The
/// verdict says nothing about the trigger of a point it rejected, so
/// this is the triage pass's word, or the generator's.
fn stake_if_real(p: &VulnerabilityCandidate) -> f64 {
    trigger_factor(p.decided_by()) * impact_factor(p.impact())
}

/// The rejections to look at again, best first, as indices into `points`.
pub fn selection(points: &[VulnerabilityCandidate], max: usize) -> Vec<usize> {
    let key = |p: &VulnerabilityCandidate| stake_if_real(p) * f64::from(p.score.max(p.rank_score()).max(0.05)) * if lens(p) == Lens::Grounded { GROUNDED_BONUS } else { 1.0 };
    let mut ranked: Vec<usize> = points
        .iter()
        .enumerate()
        .filter(|(_, p)| {
            let Some(v) = &p.verification else { return false };
            v.verdict == Some(Verdict::Rejected) && v.challenge.is_none() && !v.evidence.is_empty() && stake_if_real(p) >= MIN_STAKE
        })
        .map(|(i, _)| i)
        .collect();
    ranked.sort_by(|&a, &b| key(&points[b]).partial_cmp(&key(&points[a])).unwrap_or(std::cmp::Ordering::Equal).then_with(|| points[a].id.cmp(&points[b].id)));
    ranked.truncate(max);
    ranked
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct LineJson {
    function: String,
    quote: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ChallengeJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    outcome: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    reasoning: String,
    evidence: Vec<LineJson>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    path: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    trigger: String,
}

struct SubmitChallenge {
    graph: Arc<Graph>,
    sources: Arc<SourceCache>,
}

#[async_trait]
impl Tool for SubmitChallenge {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_challenge".into(),
            description: "Finish. `overturned` needs evidence[]: the lines the counter-argument rests on, each a passage of the function it names. `upheld` needs the alternatives you examined in `reasoning`.".into(),
            parameters: json!({"type":"object","properties":{
                "outcome":{"type":"string","enum":["upheld","overturned"]},
                "reasoning":{"type":"string","description":"overturned: the path or state on which the rejection's argument fails; upheld: what you tried and why the argument holds"},
                "evidence":{"type":"array","items":{"type":"object","properties":{"function":{"type":"string"},"quote":{"type":"string","description":"contiguous lines of that function, verbatim"}},"required":["function","quote"]}},
                "path":{"type":"array","items":{"type":"string"},"description":"function names from an entry point to the location, on the path the guard does not cover"},
                "trigger":{"type":"string","enum":["input","caller","fault"],"description":"who decides that the path is taken"}},
                "required":["outcome","reasoning"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let j: ChallengeJson = serde_json::from_value(args.clone()).unwrap_or_default();
        if j.reasoning.trim().is_empty() {
            return Ok(ToolResult::error("say in `reasoning` what you examined"));
        }
        match j.outcome.as_str() {
            "upheld" => Ok(ToolResult::finish("recorded", args)),
            "overturned" => {
                if j.evidence.is_empty() {
                    return Ok(ToolResult::error("an overturn stands on lines: quote in evidence[] the code on the path the rejection's guard does not cover, each with its function. If you have none, the rejection is upheld."));
                }
                let bad: Vec<String> = j.evidence.iter().filter(|e| !in_function(&self.graph, &self.sources, &e.function, &e.quote)).map(|e| format!("`{}` is not a passage of `{}`", cap(&squeeze(&e.quote), 80), e.function.trim())).collect();
                if !bad.is_empty() {
                    return Ok(ToolResult::error(format!("{} (copy contiguous lines of that function verbatim, at least {MIN_QUOTE_CHARS} characters)", bad.join("; "))));
                }
                Ok(ToolResult::finish("recorded", args))
            }
            _ => Ok(ToolResult::error("outcome is `upheld` or `overturned`")),
        }
    }
}

fn task(graph: &Graph, p: &VulnerabilityCandidate) -> String {
    let v = p.verification.as_ref();
    let path = p.function.map(|id| graph.path_to_entry(id)).unwrap_or_default();
    format!(
        "THE POINT\ntitle: {}\nfunction: {} ({})\nfamily: {} {}\nlandmarks: {}\ndescription: {}\nraised by: {}\nstatic path from entry: {}\n\nTHE REJECTION\nargument: {}\nquotes it rests on:\n{}\n\nTest the argument. Start by reading each quote in its function.{}",
        p.title,
        p.function_name,
        p.primary_location.file.display(),
        p.family.as_str(),
        p.cwe.as_ref().map(|c| c.0.clone()).unwrap_or_default(),
        p.landmarks,
        p.description,
        p.sources.join(", "),
        if path.is_empty() { "(none in static graph)".to_string() } else { path.join(" → ") },
        v.map(|v| v.reasoning.as_str()).unwrap_or(""),
        v.map(|v| v.evidence.iter().map(|e| format!("  {}", cap(e, 600))).collect::<Vec<_>>().join("\n")).unwrap_or_default(),
        crate::verify::which_definition(graph, p),
    )
}

/// Record the second look on the point.
fn apply(p: &mut VulnerabilityCandidate, j: ChallengeJson, model: String) {
    let Some(v) = p.verification.as_mut() else { return };
    let overturned = j.outcome == "overturned";
    let evidence: Vec<String> = j.evidence.iter().map(|e| format!("{}: {}", e.function.trim(), cap(&squeeze(&e.quote), 400))).collect();
    let rejected_because = v.reasoning.clone();
    if overturned {
        // Two readers disagree: the point goes on as plausible, on the
        // second reader's lines, and reproduction decides.
        v.verdict = Some(Verdict::Plausible);
        v.reasoning = format!("A rejection of this point did not survive a second look. {}", j.reasoning.trim());
        v.evidence = evidence.clone();
        v.confidence = v.confidence.min(0.5);
        if !j.path.is_empty() {
            v.reachability_path = j.path.clone();
        }
        let trigger = Trigger::parse(&j.trigger);
        v.attacker_reachable = trigger == Trigger::Input;
        v.fault_only = trigger == Trigger::Fault;
        v.api_misuse_only = false;
        v.contract.clear();
    }
    v.challenge = Some(Challenge { overturned, reasoning: cap(j.reasoning.trim(), 2_000), evidence, rejected_because: if overturned { rejected_because } else { String::new() }, model });
}

#[derive(Debug, Default)]
pub struct Challenged {
    pub tried: usize,
    pub overturned: usize,
    /// Second looks that ended without a submission.
    pub unfinished: usize,
    pub model_errors: usize,
    pub model_off: Option<String>,
    pub skipped_for_time: usize,
}

struct Shared {
    points: Vec<VulnerabilityCandidate>,
    out: Challenged,
    error: Option<ngnomes_core::error::Error>,
}

/// Give the scan's most consequential rejections a second look, within
/// `discovery.challenges`; looks taken by an earlier run count.
pub async fn run(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, points: &mut [VulnerabilityCandidate]) -> Result<Challenged> {
    let cfg = &ctx.config.discovery;
    let already = points.iter().filter(|p| p.verification.as_ref().map(|v| v.challenge.is_some()).unwrap_or(false)).count();
    let order = selection(points, cfg.challenges.saturating_sub(already));
    if order.is_empty() {
        return Ok(Challenged::default());
    }
    let root = ctx.scope.root.clone();
    let tools = Arc::new(read_only_tools(&root, graph, sources));
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_orchestrator::LedgeredLlm::new(ctx.clone(), Tier::Strong, 0));
    let model = ctx.config.llm.model_for(Tier::Strong);
    let max_steps = cfg.verifier_max_steps;
    let shared = Arc::new(Mutex::new(Shared { points: points.to_vec(), out: Challenged::default(), error: None }));
    let jobs: Vec<(usize, String, String)> = order.iter().map(|&i| (i, task(graph, &points[i]), format!("second look: {} / {}", points[i].function_name, points[i].family.as_str()))).collect();
    let pool = ctx.pool("second look");
    let (ctx2, graph2, sources2, shared2) = (ctx.clone(), Arc::clone(graph), Arc::clone(sources), Arc::clone(&shared));
    let _ = pool
        .run_all(jobs, move |(i, task, label)| {
            let (ctx, graph, sources, shared, tools, llm, model) = (ctx2.clone(), Arc::clone(&graph2), Arc::clone(&sources2), Arc::clone(&shared2), Arc::clone(&tools), Arc::clone(&llm), model.clone());
            async move {
                if ctx.past(VERIFICATION_DEADLINE) {
                    shared.lock().unwrap().out.skipped_for_time += 1;
                    return Ok(());
                }
                let mut tools = tools.to_vec();
                tools.push(Arc::new(SubmitChallenge { graph, sources }));
                let agent = AgentLoop::new(llm, tools, AgentConfig { max_steps, ..AgentConfig::default() }.nudged(2).labelled(label).observed(ctx.agent_observer()).steered(ctx.agent_steering()));
                let run = agent.run(CHALLENGER_SYSTEM, &task).await;
                let mut s = shared.lock().unwrap();
                match run {
                    Ok(run) => {
                        s.out.tried += 1;
                        match run.outcome {
                            AgentOutcome::Finished(v) => {
                                let j: ChallengeJson = serde_json::from_value(v).unwrap_or_default();
                                if j.outcome == "overturned" {
                                    s.out.overturned += 1;
                                }
                                apply(&mut s.points[i], j, model);
                            }
                            // No submission: the rejection stands, and the look is recorded so it is not taken again.
                            _ => {
                                s.out.unfinished += 1;
                                apply(&mut s.points[i], ChallengeJson { outcome: "upheld".into(), reasoning: "the second look ended without a submission; the rejection stands".into(), ..Default::default() }, model);
                            }
                        }
                        if s.out.tried % CHECKPOINT_EVERY == 0 {
                            if let Err(e) = ctx.store.replace_candidates(ctx.scan, s.points.clone()) {
                                ctx.note(format!("second-look checkpoint not written: {e}"));
                            }
                        }
                    }
                    Err(e) => match crate::model_gate(&e) {
                        Some(m) => {
                            s.out.model_errors += 1;
                            if s.out.model_off.is_none() {
                                s.out.model_off = Some(m);
                            }
                        }
                        None => {
                            if s.error.is_none() {
                                s.error = Some(e);
                            }
                        }
                    },
                }
                Ok::<(), ngnomes_core::error::Error>(())
            }
        })
        .await;
    let mut s = shared.lock().unwrap();
    points.clone_from_slice(&s.points);
    if let Some(e) = s.error.take() {
        return Err(e);
    }
    let mut out = std::mem::take(&mut s.out);
    if !crate::generate::model_stopped(out.tried, out.model_errors) {
        out.model_off = None;
    }
    if out.tried > 0 {
        ctx.note(format!("second look: {} rejection(s) examined, {} overturned", out.tried, out.overturned));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, Cwe, CweFamily, ExpectedSignal, Severity, Verification};

    fn rejected(title: &str, cwe: &str, family: CweFamily, trigger: Trigger, score: f32) -> VulnerabilityCandidate {
        VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: title.into(), cwe: Some(Cwe(cwe.into())), family, severity: Severity::Low, primary_location: CodeLocation { file: "a.c".into(), line_start: 1, line_end: 2 }, function: None, function_name: "f".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score, sources: vec!["generalist".into()], subsystem: None, verification: Some(Verification { verdict: Some(Verdict::Rejected), evidence: vec!["if (n > cap) return;".into()], reasoning: "the length is checked".into(), ..Default::default() }), triage: None, trigger, priority: 0, created_at: now() }
    }

    #[test]
    fn the_rejections_that_would_matter_most_are_looked_at_again() {
        let overflow = rejected("overflow", "CWE-787", CweFamily::Spatial, Trigger::Input, 0.4);
        let leak = rejected("leak", "CWE-401", CweFamily::Resource, Trigger::Input, 0.9);
        let misuse = rejected("null from caller", "CWE-476", CweFamily::Pointer, Trigger::Caller, 0.9);
        let mut ruled = rejected("reuse ignores a setting", "CWE-1023", CweFamily::Logic, Trigger::Unknown, 0.3);
        ruled.sources = vec!["hunt:completeness".into()];
        let mut confirmed = rejected("real", "CWE-787", CweFamily::Spatial, Trigger::Input, 0.9);
        confirmed.verification.as_mut().unwrap().verdict = Some(Verdict::Confirmed);
        let mut looked = rejected("looked at", "CWE-787", CweFamily::Spatial, Trigger::Input, 0.9);
        looked.verification.as_mut().unwrap().challenge = Some(Challenge::default());
        let points = vec![leak, misuse, ruled, overflow, confirmed, looked];
        // The overflow input reaches, then the decision an investigation raised; a leak and a
        // crash only the caller can cause are not worth a second run, whatever they scored.
        assert_eq!(selection(&points, 10), vec![3, 2]);
        assert_eq!(selection(&points, 1), vec![3]);
    }

    #[test]
    fn an_overturned_rejection_is_plausible_on_the_second_readers_lines() {
        let mut p = rejected("overflow", "CWE-787", CweFamily::Spatial, Trigger::Unknown, 0.4);
        apply(&mut p, ChallengeJson { outcome: "upheld".into(), reasoning: "the only other caller passes a constant".into(), ..Default::default() }, "m".into());
        let v = p.verification.as_ref().unwrap();
        assert!(v.verdict == Some(Verdict::Rejected) && v.challenge.as_ref().map(|c| !c.overturned).unwrap_or(false) && v.reasoning == "the length is checked");

        let mut p = rejected("overflow", "CWE-787", CweFamily::Spatial, Trigger::Unknown, 0.4);
        apply(&mut p, ChallengeJson { outcome: "overturned".into(), reasoning: "retry() calls f without the check".into(), evidence: vec![LineJson { function: "retry".into(), quote: "return f(p,  n);".into() }], path: vec!["main".into(), "retry".into(), "f".into()], trigger: "input".into() }, "m".into());
        let v = p.verification.as_ref().unwrap();
        assert_eq!(v.verdict, Some(Verdict::Plausible), "never confirmed on a disagreement");
        assert!(v.attacker_reachable && v.evidence == vec!["retry: return f(p, n);".to_string()] && v.reachability_path == vec!["main", "retry", "f"]);
        let c = v.challenge.as_ref().unwrap();
        assert!(c.overturned && c.rejected_because == "the length is checked" && v.reasoning.starts_with("A rejection of this point did not survive a second look."));
        assert_eq!(p.decided_by(), Trigger::Input);
        assert!(selection(std::slice::from_ref(&p), 5).is_empty(), "a point is looked at again once");
    }
}
