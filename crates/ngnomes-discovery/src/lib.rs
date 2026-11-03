//! # ngnomes-discovery — Layer 3, candidate discovery
//!
//! Passes (see `docs/design.md`, "Layer 3 design note"):
//!
//! 1. **Schedule**: core pool (subsystem entry/core functions, touchers of
//!    the top shared objects, high-risk subsystems) before the general pool.
//! 2. **Generalist** (cheap tier, high recall): suspicious points per
//!    function against the README's CWE checklist, sanitizer-aware.
//! 3. **Specialists** (main tier): CWE-family few-shot prompts, only for
//!    families flagged by static signals or the generalist.
//! 4. **Dedup**: same function + family + overlapping landmarks merge.
//! 5. **Adversarial verification** (strong tier, tool-using agent): trace a
//!    path from an entry point, check every guard, correct or reject with
//!    quoted evidence, emit trigger scaffold and conditions.
//! 6. **Priority**: score × severity × verdict × subsystem risk × entry
//!    proximity. Rejected points are kept for the audit record at priority 0.
//!
//! Dynamic validation of trigger conditions is Layer 4's job.

pub mod corpus;
pub mod generate;
pub mod graph;
pub mod points;
pub mod priority;
pub mod prompts;
pub mod signals;
pub mod verify;

use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_core::config::PipelineConfig;
use ngnomes_core::domain::Verdict;
use ngnomes_core::error::{Error, Result};
use ngnomes_orchestrator::{Layer, LayerContext, LayerReport};

pub const NAME: &str = "discovery";

#[derive(Debug, Default, Clone, Copy)]
pub struct DiscoveryLayer;

impl DiscoveryLayer {
    pub fn new() -> Self {
        Self
    }
}

pub(crate) fn model_gate(e: &Error) -> Option<String> {
    match e {
        Error::Provider(msg) => Some(msg.clone()),
        _ => None,
    }
}

#[async_trait]
impl Layer for DiscoveryLayer {
    fn name(&self) -> &str {
        NAME
    }

    fn budget_secs(&self, cfg: &PipelineConfig) -> u64 {
        cfg.budgets.discovery
    }

    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
        let graph = Arc::new(graph::Graph::load(ctx)?);
        if graph.functions.is_empty() {
            return Ok(LayerReport::new("no functions in the store; the context layer must run first"));
        }
        if graph.units.is_empty() {
            return Ok(LayerReport::new(format!(
                "no function units available ({} functions); the context layer's model passes did not run, so there is nothing to hunt over",
                graph.functions.len()
            )));
        }
        let sources = Arc::new(ngnomes_context::sources::SourceCache::new(ctx.scope.root.clone()));
        let corpus = corpus::load(ctx)?;

        // ---- 1. schedule (targeted scans hunt only the targeted files;
        // skip_prefixes drop tests and the like from every scan)
        let in_scope: std::collections::BTreeSet<std::path::PathBuf> = ctx
            .store
            .inventory(ctx.scan)?
            .map(|i| i.sources.into_iter().collect())
            .unwrap_or_else(|| graph.functions.iter().map(|f| f.file.clone()).collect::<std::collections::BTreeSet<_>>())
            .into_iter()
            .filter(|p| !ctx.config.context.skips(p))
            .collect();
        let plan = generate::schedule(&graph, &ctx.config.discovery, &in_scope);
        let mut summary = format!("hunted {} functions ({} core)", plan.functions.len(), plan.core);

        // ---- 2+3. generate
        let t0 = ctx.tokens_used();
        let gen = generate::run(ctx, &graph, &sources, &plan, &corpus).await?;
        let t_gen = ctx.tokens_used().total() - t0.total();
        summary.push_str(&format!(
            "; generalist: {} call(s){}; specialists: {} call(s) [{}]; raw points: {}",
            gen.generalist_calls,
            if ctx.config.discovery.ensemble > 1 { format!(" ×{} ensemble", ctx.config.discovery.ensemble) } else { String::new() },
            gen.specialist_calls,
            gen.specialist_families,
            gen.points.len()
        ));
        let mut model_off = gen.model_off;
        if gen.resumed > 0 {
            summary.push_str(&format!("; {} function(s) resumed from stored points", gen.resumed));
        }
        if gen.skipped_for_time > 0 {
            summary.push_str(&format!("; {} function(s) skipped for time", gen.skipped_for_time));
        }
        if gen.model_errors > 0 {
            summary.push_str(&format!("; {} function(s) failed on the model (a resumed run hunts them again)", gen.model_errors));
        }

        // ---- 4. dedup (within function, across families, caller→callee)
        let mut points = points::dedup_with(gen.points, &graph.callers);
        summary.push_str(&format!("; deduped: {}", points.len()));
        // Persist now: a kill during verification keeps the generated points.
        priority::assign(&mut points, &graph);
        ctx.store.replace_candidates(ctx.scan, points.clone())?;

        // ---- 5. verify
        let mut verified = 0usize;
        let (mut confirmed, mut plausible, mut rejected) = (0usize, 0usize, 0usize);
        if model_off.is_none() {
            let t1 = ctx.tokens_used();
            let v = verify::run(ctx, &graph, &sources, &mut points).await?;
            let t_ver = ctx.tokens_used().total() - t1.total();
            summary.push_str(&format!("; tokens: generation {}k, verification {}k", t_gen / 1000, t_ver / 1000));
            verified = v.verified;
            model_off = v.model_off;
            for p in &points {
                match p.verdict() {
                    Some(Verdict::Confirmed) => confirmed += 1,
                    Some(Verdict::Plausible) => plausible += 1,
                    Some(Verdict::Rejected) => rejected += 1,
                    None => {}
                }
            }
            summary.push_str(&format!("; verified {verified}: {confirmed} confirmed, {plausible} plausible, {rejected} rejected"));
            if v.resumed > 0 {
                summary.push_str(&format!(" ({} verdict(s) kept from an earlier run)", v.resumed));
            }
            if v.skipped_for_time > 0 {
                summary.push_str(&format!(" ({} skipped for time)", v.skipped_for_time));
            }
            if v.model_errors > 0 {
                summary.push_str(&format!(" ({} failed on the model, left unverified)", v.model_errors));
            }
        }

        // ---- 6. priority + store + corpus
        priority::assign(&mut points, &graph);
        points.sort_by(|a, b| b.priority.cmp(&a.priority));
        ctx.store.replace_candidates(ctx.scan, points.clone())?;
        for p in points.iter().filter(|p| p.verdict().is_some()) {
            ctx.finding("candidate", p.id, format!("{:?}: {} in {} [{}]", p.verdict().unwrap(), p.title, p.function_name, p.family.as_str()));
        }
        corpus::publish(ctx, &points)?;
        if let Some(top) = points.first() {
            summary.push_str(&format!("; top: {} in {} (priority {})", top.title, top.function_name, top.priority));
        }
        if let Some(reason) = model_off {
            summary.push_str(&format!("; MODEL PASSES STOPPED: {reason}"));
        }
        Ok(LayerReport::new(summary).with_tasks((gen.generalist_calls + gen.specialist_calls + verified as u32).max(1)))
    }
}
