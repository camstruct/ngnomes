//! Root-cause analysis before synthesis (AIxCC SoK). A strong-tier agent
//! with facts tools and the reproduction evidence; the finishing tool
//! checks the named functions exist and that a manifestation-site fix is
//! justified.

use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_agent::fs_tools::{Grep, ListDir, ReadFile};
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{RootCause, SourceInventory, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_discovery::graph::Graph;
use ngnomes_discovery::verify::{Annotation, Callees, Callers, FieldFlow, FunctionSource, ObjectLifespan, PathToEntry};
use ngnomes_llm::ToolSpec;
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::ledger::LedgeredLlm;
use serde::Deserialize;
use serde_json::{json, Value};

struct ReproEvidence(String);
#[async_trait]
impl Tool for ReproEvidence {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "reproduction_evidence".into(), description: "The reproducer source(s), the sanitizer report with allocation/free histories, and the coverage summary of the reproduced run.".into(), parameters: json!({"type":"object","properties":{}}) }
    }
    async fn call(&self, _args: Value) -> Result<ToolResult> {
        Ok(ToolResult::text(self.0.clone()))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RcJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    creation_site: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    creation_landmarks: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    manifestation_site: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    invariant_violated: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    fix_strategy: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    why_not_at_manifestation: String,
    confidence: f32,
}

struct Submit {
    graph: Arc<Graph>,
}
#[async_trait]
impl Tool for Submit {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_root_cause".into(),
            description: "Finish with the root-cause analysis. creation_site and manifestation_site are function names from the project.".into(),
            parameters: json!({"type":"object","properties":{
                "creation_site":{"type":"string"},
                "creation_landmarks":{"type":"string","description":"where inside the creation site, as control-flow landmarks"},
                "manifestation_site":{"type":"string"},
                "invariant_violated":{"type":"string"},
                "fix_strategy":{"type":"string"},
                "why_not_at_manifestation":{"type":"string","description":"required when creation_site differs from manifestation_site and you still propose fixing at the manifestation site; otherwise say what a usage-site check would miss"},
                "confidence":{"type":"number"}},
                "required":["creation_site","manifestation_site","invariant_violated","fix_strategy","confidence"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let j: RcJson = match serde_json::from_value(args.clone()) {
            Ok(j) => j,
            Err(e) => return Ok(ToolResult::error(format!("does not match the schema: {e}"))),
        };
        for (field, name) in [("creation_site", &j.creation_site), ("manifestation_site", &j.manifestation_site)] {
            let n = name.trim().trim_end_matches("()");
            if n.is_empty() || self.graph.find(n).is_none() {
                return Ok(ToolResult::error(format!("{field} `{n}` is not a function in this project's facts; name the function exactly")));
            }
        }
        if j.creation_site.trim() != j.manifestation_site.trim() && j.fix_strategy.to_ascii_lowercase().contains(&j.manifestation_site.to_ascii_lowercase()) && j.why_not_at_manifestation.trim().is_empty() && !j.fix_strategy.to_ascii_lowercase().contains(&j.creation_site.to_ascii_lowercase()) {
            return Ok(ToolResult::error("the fix strategy names only the manifestation site: either fix at the creation site or fill why_not_at_manifestation"));
        }
        Ok(ToolResult::finish("recorded", args))
    }
}

/// Run the analysis. Never fails the layer: an unavailable model yields a
/// low-confidence root cause centred on the candidate's own function.
pub async fn analyse(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, inventory: &Arc<SourceInventory>, c: &VulnerabilityCandidate, repro_summary: &str) -> Result<RootCause> {
    let root = ctx.scope.root.clone();
    let tools: Vec<Arc<dyn Tool>> = vec![
        Arc::new(ListDir { root: root.clone() }),
        Arc::new(ReadFile { root: root.clone() }),
        Arc::new(Grep { root: root.clone(), inventory: Arc::clone(inventory) }),
        Arc::new(Callers(Arc::clone(graph))),
        Arc::new(Callees(Arc::clone(graph))),
        Arc::new(PathToEntry(Arc::clone(graph))),
        Arc::new(FunctionSource(Arc::clone(graph), Arc::clone(sources))),
        Arc::new(Annotation(Arc::clone(graph))),
        Arc::new(ObjectLifespan(Arc::clone(graph))),
        // The value the faulting code trusted was written somewhere:
        // that producer is the candidate creation site.
        Arc::new(FieldFlow(Arc::clone(graph))),
        Arc::new(ReproEvidence(repro_summary.to_string())),
        Arc::new(Submit { graph: Arc::clone(graph) }),
    ];
    let cfg = &ctx.config.patch;
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(LedgeredLlm::new(ctx.clone(), Tier::Strong, cfg.max_tokens_per_cluster));
    let agent = AgentLoop::new(llm, tools, AgentConfig { max_steps: cfg.rca_max_steps, ..AgentConfig::default() }.nudged(2).labelled(format!("root cause: {}", c.function_name)).observed(ctx.agent_observer()).steered(ctx.agent_steering()));
    let function_source = graph.find(&c.function_name).map(|f| ngnomes_context::sources::cap(&sources.function(f), 10_000)).unwrap_or_default();
    let path = c.function.map(|id| graph.path_to_entry(id)).unwrap_or_default();
    let task = crate::prompts::rca_task(c, repro_summary, &function_source, &path);
    let model = ctx.model_for(Tier::Strong);
    let fallback = RootCause { creation_site: c.function_name.clone(), creation_landmarks: c.landmarks.clone(), manifestation_site: c.function_name.clone(), invariant_violated: c.description.clone(), fix_strategy: c.trigger_scaffold.clone(), confidence: 0.2, model: model.clone(), ..Default::default() };
    match agent.run(crate::prompts::RCA_SYSTEM, &task).await {
        Ok(run) => match run.outcome {
            AgentOutcome::Finished(v) => {
                let j: RcJson = serde_json::from_value(v).unwrap_or_default();
                Ok(RootCause {
                    creation_site: j.creation_site.trim().trim_end_matches("()").to_string(),
                    creation_landmarks: j.creation_landmarks,
                    manifestation_site: j.manifestation_site.trim().trim_end_matches("()").to_string(),
                    invariant_violated: j.invariant_violated,
                    fix_strategy: j.fix_strategy,
                    why_not_at_manifestation: j.why_not_at_manifestation,
                    confidence: j.confidence.clamp(0.0, 1.0),
                    model,
                })
            }
            _ => Ok(RootCause { why_not_at_manifestation: "RCA agent ended without a submission".into(), ..fallback }),
        },
        Err(e) if ngnomes_repro::ledger::is_budget(&e) || matches!(e, ngnomes_core::error::Error::Provider(_)) => Ok(RootCause { why_not_at_manifestation: format!("RCA unavailable: {e}"), ..fallback }),
        Err(e) => Err(e),
    }
}
