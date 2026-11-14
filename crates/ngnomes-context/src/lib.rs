//! # ngnomes-context — Layer 2, project relationship composition
//!
//! Seven passes, all store-mediated (see `docs/design.md`, "Layer 2 design
//! note"):
//!
//! 1. **Facts** (no model): tree-sitter functions, types, call graph, entry
//!    points, reachability, object touches — the evidence base.
//! 2. **File briefings** (cheap tier, parallel, cached by file hash): the
//!    Aisle-style per-file decomposition, given its file's static facts as
//!    context; claims that contradict the facts are recorded as
//!    discrepancies.
//! 3. **Subsystems** (strong tier, once): FuzzingBrain-style directions.
//! 4. **Function units** (main tier, one function per call, cached by body
//!    hash): OpenAnt-style self-contained units for entry-reachable
//!    functions and subsystem cores.
//! 5. **Object lifespans** (strong tier): narratives for the highest-priority
//!    shared objects.
//! 6. **API roles** (cheap tier, cached by body hash): which functions
//!    allocate and which release memory in this project; proposed by the
//!    model, kept only where the facts agree. Library names by name.
//! 7. **Edges**: structural edges from facts (calls, object touches, who
//!    writes the fields another function reads), semantic edges from the
//!    units' stated assumptions about callees.
//!
//! Without a model (or once the first call fails with a provider error) the
//! layer still completes with facts only and says so.

pub mod briefing;
pub mod edges;
pub mod facts;
pub mod objects;
pub mod prompts;
pub mod roles;
pub mod sources;
pub mod subsystems;
pub mod units;

use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_core::config::PipelineConfig;
use ngnomes_core::error::{Error, Result};
use ngnomes_orchestrator::{Layer, LayerContext, LayerReport};

pub const NAME: &str = "context";
pub const LAB_CATEGORY: &str = "context-summary";

#[derive(Debug, Default, Clone, Copy)]
pub struct ContextLayer;

impl ContextLayer {
    pub fn new() -> Self {
        Self
    }
}

/// Decides whether a model error should stop model passes for the rest of
/// the layer (provider unavailable) or fail the layer (anything else).
pub(crate) fn model_gate(e: &Error) -> Option<String> {
    match e {
        Error::Provider(msg) => Some(msg.clone()),
        _ => None,
    }
}

#[async_trait]
impl Layer for ContextLayer {
    fn name(&self) -> &str {
        NAME
    }

    fn budget_secs(&self, cfg: &PipelineConfig) -> u64 {
        cfg.budgets.relationships
    }

    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
        let inventory = ctx
            .store
            .inventory(ctx.scan)?
            .ok_or_else(|| Error::Other("no source inventory for this scan: the inventory layer must run first".into()))?;
        if inventory.sources.is_empty() {
            return Ok(LayerReport::new("no C/C++ sources in scope; nothing to analyze"));
        }

        // A re-run (resume after a cancel, `--only context`) replaces what
        // an earlier run of this layer stored; briefings and units replay
        // from the cross-scan caches.
        ctx.store.clear_context(ctx.scan)?;

        // ---- 1. facts (tree-sitter, then clang in the build image when possible)
        let (facts, clang) = facts::run(ctx, &inventory).await?;
        let sources = Arc::new(sources::SourceCache::new(ctx.scope.root.clone()));
        let mut summary = format!(
            "facts: {} functions ({} entry, {} reachable), {} types, {} call edges ({} unresolved), {} objects; clang: {}",
            facts.functions.len(),
            facts.entry_points().count(),
            facts.reachable().count(),
            facts.types.len(),
            facts.call_edges.len(),
            facts.unresolved_calls(),
            facts.objects.len(),
            clang.note
        );
        let facts = Arc::new(facts);
        let mut tasks = 0u32;

        // ---- 2. briefings
        let mut model_off: Option<String> = None;
        let b = briefing::run(ctx, &inventory, &facts, &sources).await?;
        tasks += b.calls;
        summary.push_str(&format!("; briefings: {} ({} cached, {} discrepancies)", b.units, b.cached, b.discrepancies));
        if let Some(reason) = b.model_off {
            model_off = Some(reason);
        }

        // ---- 3. subsystems
        let mut subsystems = Vec::new();
        if model_off.is_none() {
            match subsystems::run(ctx, &inventory, &facts).await {
                Ok(s) => {
                    tasks += 1;
                    summary.push_str(&format!("; subsystems: {}", s.len()));
                    subsystems = s;
                }
                Err(e) => match model_gate(&e) {
                    Some(reason) => model_off = Some(reason),
                    None => return Err(e),
                },
            }
        }

        // ---- 4. function units (targeted scans: only the targeted files;
        // skip_prefixes drop tests and the like from every scan)
        let in_scope: std::collections::BTreeSet<std::path::PathBuf> =
            inventory.sources.iter().filter(|p| !ctx.config.context.skips(p)).cloned().collect();
        let mut unit_ids = Vec::new();
        let mut annotated = std::collections::BTreeSet::new();
        if model_off.is_none() {
            let u = units::run(ctx, &facts, &subsystems, &sources, &in_scope).await?;
            tasks += u.calls;
            summary.push_str(&format!("; function units: {} of {} selected ({} cached)", u.units.len(), u.selected, u.cached));
            if let Some(reason) = u.model_off {
                model_off = Some(reason);
            }
            annotated = u.functions.iter().copied().collect();
            unit_ids = u.units;
        }

        // ---- 5. object narratives (objects are stored here, with or without)
        let o = objects::run(ctx, &facts, &sources, model_off.is_none(), &annotated).await?;
        tasks += o.calls;
        summary.push_str(&format!("; objects: {} stored, {} narrated", o.stored, o.narrated));
        if let Some(reason) = o.model_off {
            model_off = Some(reason);
        }

        // ---- 6. api roles (by name without a model)
        if ctx.config.context.roles {
            let r = roles::run(ctx, &facts, &sources, &in_scope, model_off.is_none()).await?;
            tasks += r.calls;
            summary.push_str(&format!("; {}", r.summary()));
            if let Some(reason) = r.model_off {
                model_off = Some(reason);
            }
        }

        // ---- 7. edges
        let e = edges::run(ctx, &facts, &unit_ids)?;
        summary.push_str(&format!("; edges: {} static, {} semantic", e.static_edges, e.semantic_edges));

        if let Some(reason) = model_off {
            summary.push_str(&format!("; MODEL PASSES SKIPPED: {reason}"));
        }
        ctx.publish(LAB_CATEGORY, &serde_json::json!({
            "functions": facts.functions.len(),
            "reachable": facts.reachable().count(),
            "objects": facts.objects.len(),
            "subsystems": subsystems.len(),
            "function_units": unit_ids.len(),
        }))?;
        Ok(LayerReport::new(summary).with_tasks(tasks))
    }
}
