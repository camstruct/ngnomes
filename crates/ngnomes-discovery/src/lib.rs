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
//!    The **logic** family (a security decision that does not hold) is
//!    gated on what a function is called and is for, not on memory cues.
//!    **History** (main tier) runs beside them: the project's recent
//!    fixing commits, read through git in a network-less container and
//!    generalised into patterns; each is looked for in the functions that
//!    use what the fix touched, the fixed function included.
//!    The **rule ledger** starts from the other end: what the project's
//!    documents and the specifications they link to require, each rule
//!    quoted, checked against the functions it governs.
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
pub mod history;
pub mod points;
pub mod priority;
pub mod rules;
pub mod prompts;
pub mod signals;
pub mod triage;
pub mod verify;

use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_core::config::PipelineConfig;
use ngnomes_core::domain::Verdict;
use ngnomes_core::error::{Error, Result};
use ngnomes_orchestrator::{Layer, LayerContext, LayerReport};

pub const NAME: &str = "discovery";

#[derive(Clone)]
pub struct DiscoveryLayer {
    /// Reads the specifications a tree links to, when the operator
    /// allows pages outside the tree. Tests script their own.
    fetcher: Arc<dyn ngnomes_agent::fetch::Fetcher>,
}

impl Default for DiscoveryLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl DiscoveryLayer {
    pub fn new() -> Self {
        Self { fetcher: Arc::new(ngnomes_agent::fetch::HttpFetcher) }
    }
    pub fn with_fetcher(fetcher: Arc<dyn ngnomes_agent::fetch::Fetcher>) -> Self {
        Self { fetcher }
    }
}

/// How many functions the last finished discovery run of a scan hunted,
/// when it hunted every function it planned: its record succeeded and
/// its summary names none skipped for time or lost to the model. Such a
/// run left no function unhunted, whatever the store still shows.
pub fn hunted_in_full(stages: &[ngnomes_core::domain::StageRecord]) -> Option<usize> {
    let last = stages.iter().rev().find(|s| s.stage == NAME && matches!(s.outcome, ngnomes_core::domain::StageOutcome::Succeeded))?;
    if ["skipped for time", "failed on the model", "MODEL PASSES STOPPED"].iter().any(|w| last.summary.contains(w)) {
        return None;
    }
    last.summary.strip_prefix("hunted ")?.split_whitespace().next()?.parse().ok()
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
        let mut graph = graph::Graph::load(ctx)?;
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

        // ---- 1b. what the hunters are told beyond the function: the
        // project's memory roles (computed here for a scan whose context
        // layer predates them) and the patterns of its past fixes.
        if ctx.config.context.roles && graph.roles.is_empty() {
            let facts = Arc::new(graph.as_facts());
            let r = ngnomes_context::roles::run(ctx, &facts, &sources, &in_scope, true).await?;
            summary.push_str(&format!("; {}", r.summary()));
            graph.set_roles(r.roles);
        }
        let history = history::prepare(ctx, &graph, &in_scope, &plan.functions).await?;
        ctx.note(history.note.clone());
        let ledger = rules::prepare(ctx, &graph, &sources, &plan.functions, &self.fetcher).await?;
        ctx.note(ledger.note.clone());
        let lenses = Arc::new(generate::Lenses { history, ledger });
        let (history, ledger) = (&lenses.history, &lenses.ledger);
        let graph = Arc::new(graph);

        // ---- 2+3. generate
        let t0 = ctx.tokens_used();
        let gen = generate::run(ctx, &graph, &sources, &plan, &corpus, &lenses).await?;
        let t_gen = ctx.tokens_used().total() - t0.total();
        summary.push_str(&format!(
            "; generalist: {} call(s){}; specialists: {} call(s) [{}]; raw points: {}",
            gen.generalist_calls,
            if ctx.config.discovery.ensemble > 1 { format!(" ×{} ensemble", ctx.config.discovery.ensemble) } else { String::new() },
            gen.specialist_calls,
            gen.specialist_families,
            gen.points.len()
        ));
        if !history.patterns.is_empty() || gen.history_calls > 0 {
            summary.push_str(&format!("; {}, {} variant hunt(s)", history.note, gen.history_calls));
        }
        // Rules the checks quoted straight from a passage join the
        // ledger, so the verifier can hold a point to them.
        let quoted = std::mem::take(&mut *ledger.quoted.lock().unwrap());
        if !quoted.is_empty() {
            let mut all = ctx.store.project_rules(ctx.scan)?;
            for r in quoted {
                if !all.iter().any(|x| x.id == r.id) {
                    all.push(r);
                }
            }
            ctx.store.put_project_rules(ctx.scan, all)?;
        }
        if !ledger.rules.is_empty() || gen.rule_calls > 0 {
            summary.push_str(&format!("; {}, {} rule check(s)", ledger.note, gen.rule_calls));
        }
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
        let hunted_with_points: std::collections::BTreeSet<uuid::Uuid> = gen.points.iter().filter_map(|p| p.function).collect();
        // Stored points were deduplicated by the run that raised them.
        // With nothing new beside them there is nothing to merge, and a
        // second pass over its own output would fold away points that
        // the first one kept apart.
        let mut points = if gen.points.len() == gen.stored { gen.points } else { points::dedup_with(gen.points, &graph.callers) };
        summary.push_str(&format!("; deduped: {}", points.len()));
        // A function whose points all merged into a callee's has none of
        // its own left: without a marker a resumed run would hunt it again.
        generate::mark_merged(ctx, &hunted_with_points, &points)?;
        // Persist now: a kill during verification keeps the generated points.
        priority::assign(&mut points, &graph);
        ctx.store.replace_candidates(ctx.scan, points.clone())?;

        // ---- 4b. triage: each function's points together, on its code,
        // before any verifier run; what it finds re-ranks the queue.
        let mut triage_calls = 0u32;
        let t_before_triage = ctx.tokens_used().total();
        if model_off.is_none() && ctx.config.discovery.triage && ctx.config.discovery.max_points_verified > 0 {
            let t = triage::run(ctx, &graph, &sources, &mut points).await?;
            triage_calls = t.calls;
            if t.calls > 0 || t.model_errors > 0 {
                summary.push_str(&format!("; triage: {} point(s) in {} function(s), {} call(s): {} refuted by a quoted line, {} rated above their generator's score", t.triaged, t.functions, t.calls, t.refuted, t.raised));
                if t.skipped_for_time > 0 {
                    summary.push_str(&format!(" ({} call(s) skipped for time)", t.skipped_for_time));
                }
                if t.model_errors > 0 {
                    summary.push_str(&format!(" ({} failed on the model, left as scored)", t.model_errors));
                }
                priority::assign(&mut points, &graph);
                ctx.store.replace_candidates(ctx.scan, points.clone())?;
            }
            model_off = t.model_off;
        }

        let t_tri = ctx.tokens_used().total() - t_before_triage;

        // ---- 5. verify
        let mut verified = 0usize;
        let (mut confirmed, mut plausible, mut rejected) = (0usize, 0usize, 0usize);
        if model_off.is_none() {
            let t1 = ctx.tokens_used();
            let v = verify::run(ctx, &graph, &sources, &mut points).await?;
            let t_ver = ctx.tokens_used().total() - t1.total();
            summary.push_str(&format!("; tokens: generation {}k, triage {}k, verification {}k", t_gen / 1000, t_tri / 1000, t_ver / 1000));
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
            if !v.stopped.is_empty() {
                summary.push_str(&format!("; verification ended because {}", v.stopped));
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
        Ok(LayerReport::new(summary).with_tasks((gen.generalist_calls + gen.specialist_calls + gen.history_calls + history.calls + gen.rule_calls + ledger.calls + triage_calls + verified as u32).max(1)))
    }
}
