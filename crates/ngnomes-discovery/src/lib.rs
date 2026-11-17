//! # ngnomes-discovery — Layer 3, candidate discovery
//!
//! Passes (see `docs/design.md`, "Layer 3 design note"):
//!
//! 1. **Schedule**: core pool (subsystem entry/core functions, touchers of
//!    the top shared objects, high-risk subsystems) before the general pool.
//! 2. **Investigations** (strong tier, tool-using agents): a few
//!    questions no single function answers, about targets code picks
//!    from the facts: a security decision and what it should depend on,
//!    a comparison and the fields it leaves out, data from where it
//!    enters, an object through its life. A finding stands on lines code
//!    finds in the functions it names.
//! 3. **Generalist** (cheap tier, high recall): suspicious points per
//!    function against the README's CWE checklist, sanitizer-aware,
//!    each with who decides its trigger.
//! 4. **Specialists** (main tier): CWE-family few-shot prompts, only for
//!    families flagged by static signals or the generalist, and for the
//!    memory families only where data from outside is in play.
//!    The **logic** family (a security decision that does not hold) is
//!    gated on what a function is called and is for, not on memory cues.
//!    **History** (main tier) runs beside them: the project's recent
//!    fixing commits, read through git in a network-less container and
//!    generalised into patterns; each is looked for in the functions that
//!    use what the fix touched, the fixed function included.
//!    The **rule ledger** starts from the other end: what the project's
//!    documents and the specifications they link to require, each rule
//!    quoted, checked against the functions it governs.
//! 5. **Dedup**: same function + family + overlapping landmarks merge.
//! 6. **Triage** (main tier): each function's points together, refuted
//!    with a quoted line or given an estimate, and who decides the
//!    trigger.
//! 7. **Adversarial verification** (strong tier, tool-using agent): trace a
//!    path from an entry point, check every guard, correct or reject with
//!    quoted evidence, emit trigger scaffold and conditions; held to the
//!    project's documentation and to its own security policy by quote.
//!    Points are taken by likelihood times stake, in rounds, until the
//!    verdicts stop paying.
//! 8. **Second look**: the rejections with the most at stake are read
//!    by an agent that is given the argument and asked to break it.
//! 9. **Priority**: likelihood × stake × verdict × subsystem risk × entry
//!    proximity. Rejected points are kept for the audit record at priority 0.
//!
//! Dynamic validation of trigger conditions is Layer 4's job.

pub mod challenge;
pub mod corpus;
pub mod generate;
pub mod graph;
pub mod history;
pub mod hunt;
pub mod points;
pub mod policy;
pub mod priority;
pub mod rules;
pub mod prompts;
pub mod signals;
pub mod triage;
pub mod variants;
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
        ledger.join_quoted(ctx)?;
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
        // What an earlier run folded has been ranked, triaged or verified
        // since. It is not compared with itself again: a second pass over
        // its own output would fold away points that the first one kept
        // apart. What is still raw is folded into it: the points of the
        // functions hunted now, and what a run that was cut off before
        // this step had stored, whether or not this run added anything.
        let (seen, raw): (Vec<_>, Vec<_>) = gen.points.into_iter().partition(|p| p.priority > 0 || p.triage.is_some() || p.verification.is_some());
        let mut points = if raw.is_empty() { seen } else { points::absorb(seen, raw, &graph.callers) };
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

        let mut t_tri = ctx.tokens_used().total() - t_before_triage;

        // ---- 4c. investigations: the questions no single function
        // answers. They are few, each reads far more than a hunter does,
        // and what they find is seated first for verification; so they
        // come after the per-function passes and go where those point.
        let mut t_hunt = 0;
        let mut investigations = 0u32;
        if model_off.is_none() {
            let before = ctx.tokens_used().total();
            let hunted = hunt::run(ctx, &graph, &sources, &lenses, &in_scope, &points).await?;
            t_hunt = ctx.tokens_used().total() - before;
            investigations = hunted.run.values().sum::<usize>() as u32;
            if hunted.planned > 0 {
                summary.push_str(&format!("; {}", hunted.summary()));
            }
            model_off = hunted.model_off.clone();
            if !hunted.fresh.is_empty() {
                // Their points are folded into the stored ones, which stay as they are.
                let fresh: Vec<_> = ctx.store.candidates(ctx.scan)?.into_iter().filter(|p| hunted.fresh.contains(&p.id)).collect();
                points = points::absorb(std::mem::take(&mut points), fresh, &graph.callers);
                priority::assign(&mut points, &graph);
                ctx.store.replace_candidates(ctx.scan, points.clone())?;
                if model_off.is_none() && ctx.config.discovery.triage && ctx.config.discovery.max_points_verified > 0 {
                    let before = ctx.tokens_used().total();
                    let t = triage::run(ctx, &graph, &sources, &mut points).await?;
                    triage_calls += t.calls;
                    model_off = t.model_off;
                    priority::assign(&mut points, &graph);
                    ctx.store.replace_candidates(ctx.scan, points.clone())?;
                    t_tri += ctx.tokens_used().total() - before;
                }
            }
        }

        // ---- 5. verify
        let mut verified = 0usize;
        let mut challenged = 0u32;
        let (mut confirmed, mut plausible, mut rejected) = (0usize, 0usize, 0usize);
        let mut variant_calls = 0u32;
        let mut asked_again = 0u32;
        if model_off.is_none() {
            let t1 = ctx.tokens_used();
            // The queue leaves seats for what is raised after it; the
            // ones that stay unused are handed back below.
            let cfg = &ctx.config.discovery;
            let held = verify::held_back(cfg, points.iter().filter(|p| p.verification.is_some()).count());
            let mut carry = verify::Carry::default();
            let mut v = verify::run(ctx, &graph, &sources, &mut points, verify::Seats::Queue { held_back: held }, &mut carry).await?;
            model_off = v.model_off.clone();
            // What comes next chooses among the points by their priority,
            // and a priority is worth what it was computed from: with the
            // verdicts in, who decides each trigger is the verifier's
            // word and no longer a forecast.
            priority::assign(&mut points, &graph);
            // ---- 5a. variants of what was just confirmed: generalised,
            // hunted in the functions that use the same things, and
            // their points triaged and verified like any others. Only
            // when what they raise can still be verified: otherwise
            // nothing is marked as done, and a resumed scan with room does them.
            let mut variants_note = String::new();
            // A stop that a batch after the queue reports rests on a call
            // or a few, minutes after the queue's pass had its answers: it
            // ends the batches, and the verifier's next round is what
            // says whether the model is gone.
            let mut batch_off: Option<String> = None;
            // Whether a pass that came after the batches had a call answered.
            let mut answered = false;
            let room = cfg.max_points_verified > points.iter().filter(|p| p.verification.is_some()).count() && (cfg.verify_token_budget == 0 || carry.spent < cfg.verify_token_budget) && !ctx.past(verify::VERIFICATION_DEADLINE);
            if model_off.is_none() && cfg.variants > 0 && room {
                let var = variants::run(ctx, &graph, &sources, &plan.functions, &points).await?;
                variant_calls = var.calls;
                if var.seeds > 0 || var.model_errors > 0 {
                    variants_note = format!("; variants: {} confirmed defect(s) generalised, {} function(s) hunted for their siblings, {} point(s)", var.seeds, var.sites, var.fresh.len());
                    if var.model_errors > 0 {
                        variants_note.push_str(&format!(" ({} call(s) failed on the model)", var.model_errors));
                    }
                }
                batch_off = var.model_off.clone();
                let mut fresh = var.fresh;
                // ---- 5a'. the investigations whose question paid, asked
                // again with what is now known.
                if batch_off.is_none() {
                    let more = hunt::again(ctx, &graph, &sources, &lenses, &in_scope, &points).await?;
                    asked_again = more.run.values().sum::<usize>() as u32;
                    if asked_again > 0 || more.model_errors > 0 {
                        variants_note.push_str(&format!("; asked again: {asked_again} investigation(s) whose question had paid, {} finding(s)", more.fresh.len().saturating_sub(more.set_aside)));
                        for (n, what) in [(more.set_aside, "case(s) set aside and kept for the verifier"), (more.dropped, "finding(s) dropped for a quote not in its function"), (more.unfinished, "ended without submitting"), (more.skipped_for_time, "skipped for time"), (more.model_errors, "failed on the model")] {
                            if n > 0 {
                                variants_note.push_str(&format!(", {n} {what}"));
                            }
                        }
                    }
                    if !more.fresh.is_empty() {
                        fresh.extend(ctx.store.candidates(ctx.scan)?.into_iter().filter(|p| more.fresh.contains(&p.id)));
                    }
                    batch_off = more.model_off;
                }
                if !fresh.is_empty() {
                    // What this pass raised, or left its mark on, and no verifier has seen.
                    let marks: std::collections::HashMap<uuid::Uuid, usize> = points.iter().map(|p| (p.id, p.sources.len())).collect();
                    points = points::absorb(std::mem::take(&mut points), fresh, &graph.callers);
                    priority::assign(&mut points, &graph);
                    ctx.store.replace_candidates(ctx.scan, points.clone())?;
                    let raised: std::collections::HashSet<uuid::Uuid> = points.iter().filter(|p| p.verification.is_none() && marks.get(&p.id).map(|n| p.sources.len() > *n).unwrap_or(true)).map(|p| p.id).collect();
                    if !raised.is_empty() {
                        if cfg.triage && batch_off.is_none() {
                            let t = triage::run(ctx, &graph, &sources, &mut points).await?;
                            triage_calls += t.calls;
                            if t.model_errors > 0 {
                                variants_note.push_str(&format!("; {} triage call(s) for what was raised failed on the model, left as scored", t.model_errors));
                            }
                            batch_off = t.model_off;
                            priority::assign(&mut points, &graph);
                            ctx.store.replace_candidates(ctx.scan, points.clone())?;
                        }
                        let again = verify::run(ctx, &graph, &sources, &mut points, verify::Seats::Only(&raised), &mut carry).await?;
                        model_off = again.model_off.clone();
                        answered |= again.verified > 0;
                        v.absorb(again, false);
                        let unseated = points.iter().filter(|p| raised.contains(&p.id) && p.verification.is_none() && verify::eligible(p, cfg.min_score_to_verify)).count();
                        if unseated > 0 {
                            variants_note.push_str(&format!("; {unseated} point(s) raised after verification were left without a verifier"));
                        }
                    }
                }
            }
            // The seats that were held and not used go back to the queue,
            // which continues where it stopped.
            if v.seats_held && model_off.is_none() {
                let rest = verify::run(ctx, &graph, &sources, &mut points, verify::Seats::Queue { held_back: 0 }, &mut carry).await?;
                model_off = rest.model_off.clone();
                answered |= rest.verified > 0;
                v.absorb(rest, true);
            }
            let t_ver = ctx.tokens_used().total() - t1.total();
            summary.push_str(&format!("; tokens: generation {}k, triage {}k, investigations {}k, verification {}k", t_gen / 1000, t_tri / 1000, t_hunt / 1000, t_ver / 1000));
            summary.push_str(&variants_note);
            verified = v.verified;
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
            // ---- 5b. a second look at the rejections that would matter most
            if model_off.is_none() && ctx.config.discovery.challenges > 0 {
                let ch = challenge::run(ctx, &graph, &sources, &mut points).await?;
                if ch.tried > 0 || ch.model_errors > 0 {
                    summary.push_str(&format!("; second look at {} rejection(s): {} overturned", ch.tried, ch.overturned));
                    if ch.unfinished > 0 {
                        summary.push_str(&format!(" ({} ended without a submission)", ch.unfinished));
                    }
                    if ch.model_errors > 0 {
                        summary.push_str(&format!(" ({} failed on the model)", ch.model_errors));
                    }
                }
                challenged = ch.tried as u32;
                answered |= ch.tried > 0;
                model_off = ch.model_off;
            }
            // A batch that stopped and nothing answered since: that is all
            // that is known of the model.
            if model_off.is_none() && !answered {
                model_off = batch_off;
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
        Ok(LayerReport::new(summary).with_tasks((investigations + gen.generalist_calls + gen.specialist_calls + gen.history_calls + history.calls + gen.rule_calls + ledger.calls + triage_calls + variant_calls + asked_again + verified as u32 + challenged).max(1)))
    }
}
