//! # ngnomes-repro — Layer 4, minimal reproduction
//!
//! See `docs/design.md`, "Layer 4 design note". In pipeline order:
//!
//! 1. **Intake**: confirmed candidates by priority, then plausible.
//! 2. **Root-cause clustering** (`cluster`): the model proposes, the static
//!    graph confirms; one reproduction per cluster.
//! 3. **Sanitizer + coverage variant** (`sanitize`): built lazily from the
//!    Layer 1 snapshot, validated by evidence, committed as an image.
//! 4. **Reproduction** (`agent`, `tools`): a fresh network-less container
//!    per cluster, iterations with growing step caps, prior context kept,
//!    outcomes parsed by code (`outcome`), hierarchical reachability from
//!    gcov (`coverage`), reproducer sources screened (`screen`).
//! 5. **Unexpected signals** are promoted to new candidates (`source =
//!    reproduction`), with the run that showed them as their reproducer.
//!    Nothing a fuzzing campaign proposes is promoted: a candidate whose
//!    bytes decide may be reproduced by a bounded campaign (`fuzz`, off by
//!    default), whose input code replays as an ordinary run judged by the
//!    own-place rule, and what else a search ran into is recorded on the
//!    campaign only.
//!
//! Everything that executes goes through `Sandbox::exec`; nothing here lets
//! the model assert an outcome.

pub mod agent;
pub mod approach;
pub mod cluster;
pub mod coverage;
pub mod fuzz;
pub mod ledger;
pub mod observe;
pub mod outcome;
pub mod peer;
pub mod portable;
pub mod prompts;
pub mod sanitize;
pub mod screen;
pub mod tools;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_core::config::{PipelineConfig, SandboxBackend, Tier};
use ngnomes_core::domain::{now, CodeLocation, DefectCluster, Reproducer, Severity, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_core::error::{Error, Result};
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::{Layer, LayerContext, LayerReport};
use uuid::Uuid;

use crate::sanitize::Variant;

pub const NAME: &str = "reproduction";

#[derive(Debug, Default, Clone, Copy)]
pub struct ReproductionLayer;

impl ReproductionLayer {
    pub fn new() -> Self {
        Self
    }
}

/// Ask the cheap tier for root-cause clusters; fall back to code-only
/// grouping when the model is unavailable.
async fn propose_clusters(ctx: &LayerContext, ordered: &[VulnerabilityCandidate]) -> (cluster::Proposal, Option<String>) {
    if ordered.len() < 2 {
        return (cluster::fallback_proposal(ordered), None);
    }
    let listing: Vec<String> = ordered
        .iter()
        .map(|c| {
            let path = c.verification.as_ref().map(|v| v.reachability_path.join(" → ")).unwrap_or_default();
            format!("- id {} | {} | {} in {} | family {} | path: {} | {}", c.id, c.title, c.function_name, c.primary_location.file.display(), c.family.as_str(), path, ngnomes_context::sources::cap(&c.description, 300))
        })
        .collect();
    let req = ChatRequest::new(vec![ChatMessage::system(prompts::CLUSTER_SYSTEM), ChatMessage::user(format!("Candidates:\n{}", listing.join("\n")))]).expect_json();
    match ctx.complete_tier(Tier::Cheap, req).await {
        Ok(resp) => match resp.json::<cluster::Proposal>() {
            Ok(p) => (p, None),
            Err(_) => (cluster::fallback_proposal(ordered), Some("cluster proposal was not valid JSON; grouped by function".into())),
        },
        Err(Error::Provider(m)) => (cluster::fallback_proposal(ordered), Some(m)),
        Err(e) => (cluster::fallback_proposal(ordered), Some(e.to_string())),
    }
}

/// A candidate created from an unexpected signal observed while reproducing
/// another: execution evidence, confirmed by observation.
pub fn promote(functions: &[ngnomes_core::domain::FunctionRecord], from: &VulnerabilityCandidate, run: &ngnomes_core::domain::RunRecord, obs: &outcome::Observed) -> Option<VulnerabilityCandidate> {
    let sig = obs.signature.as_ref()?;
    // Only signals the *target* raised under a sanitizer are evidence of a
    // second defect: driver assertions are the model's claims, and leaks
    // from a driver that never frees are the driver's.
    if outcome::driver_raised(sig) || sig.tool == "assertion" || sig.tool == "lsan" || sig.tool == "timeout" {
        return None;
    }
    let frame = sig.frames.iter().find(|f| !f.starts_with("? ") && !outcome::is_driver_frame(f))?;
    let mut parts = frame.splitn(2, ' ');
    let func_name = parts.next().unwrap_or("?").to_string();
    // The same defect seen through another tool (UBSan null-pointer vs ASan
    // SEGV in the candidate's own function) is not a second finding.
    if func_name == from.function_name && outcome::family_for(sig) == from.family {
        return None;
    }
    let loc = parts.next().unwrap_or("");
    let (file, line) = loc.rsplit_once(':').map(|(f, l)| (f.to_string(), l.parse::<u32>().unwrap_or(0))).unwrap_or((loc.to_string(), 0));
    let f = functions.iter().find(|f| f.name == func_name);
    let family = outcome::family_for(sig);
    Some(VulnerabilityCandidate {
        id: Uuid::new_v4(),
        title: format!("{} {} observed in {} while reproducing \"{}\"", sig.tool, sig.kind, func_name, from.title),
        cwe: None,
        family,
        severity: if sig.tool == "lsan" { Severity::Low } else { Severity::Medium },
        primary_location: f.map(|f| CodeLocation { file: f.file.clone(), line_start: line.max(f.line_start), line_end: line.max(f.line_start) }).unwrap_or(CodeLocation { file: file.into(), line_start: line, line_end: line }),
        function: f.map(|f| f.id),
        function_name: func_name,
        landmarks: format!("frame: {frame}"),
        description: format!("Observed by execution: {}. Frames: {}. Found while reproducing candidate {} ({}); not predicted by Layer 3.", sig.headline, sig.frames.join(" ← "), from.id, from.title),
        expected_signal: outcome::signal_for(sig, &obs.outcome),
        trigger_scaffold: format!("build: {}\nrun: {}", run.build_command, run.run_command),
        trigger_conditions: vec![],
        supporting_units: vec![],
        score: 1.0,
        sources: vec!["reproduction".into()],
        subsystem: None,
        verification: Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec![sig.headline.clone()], reachability_path: vec![], corrected: false, reasoning: "observed during execution of a reproducer (not a static verdict); attacker reachability unassessed".into(), confidence: 0.9, attacker_reachable: false, api_misuse_only: false, contract: vec![], rule: vec![], external_rule: String::new(), observable: String::new(), fault_only: false, policy: vec![], configuration: String::new(), remaining_cases: vec![], challenge: None, model: "execution".into(), agent_steps: 0 }),
        priority: from.priority / 2,
        triage: None, trigger: Default::default(),
        created_at: now(),
    })
}

/// The layer's fuzzing campaigns, counted for its summary.
#[derive(Debug, Default)]
struct Campaigns {
    campaigns: usize,
    clusters: usize,
    seconds: u64,
    at_candidate: usize,
    replayed: usize,
    elsewhere: usize,
}

impl Campaigns {
    fn add(&mut self, fuzz: &[ngnomes_core::domain::FuzzCampaign]) {
        self.campaigns += fuzz.len();
        self.clusters += usize::from(!fuzz.is_empty());
        for c in fuzz {
            self.seconds += c.seconds_run;
            let Some(f) = &c.found else { continue };
            self.at_candidate += usize::from(f.at_candidate);
            self.replayed += usize::from(f.replay_matched == Some(true));
            self.elsewhere += usize::from(c.ended == ngnomes_core::domain::FuzzEnd::Crash && !f.at_candidate && !f.harness_fault);
        }
    }

    /// The summary's line; none where nothing was fuzzed.
    fn line(&self) -> Option<String> {
        (self.campaigns > 0).then(|| {
            format!(
                "fuzzing: {} campaign(s) in {} cluster(s), {} min; {} ended at the candidate, {} replayed as the candidate's; {} ended elsewhere (recorded, not replayed)",
                self.campaigns,
                self.clusters,
                self.seconds.div_ceil(60),
                self.at_candidate,
                self.replayed,
                self.elsewhere
            )
        })
    }
}

#[async_trait]
impl Layer for ReproductionLayer {
    fn name(&self) -> &str {
        NAME
    }

    fn budget_secs(&self, cfg: &PipelineConfig) -> u64 {
        // Per-candidate budget × clusters, bounded; the per-cluster loop
        // also watches the layer deadline.
        cfg.budgets.reproduction.saturating_mul(4)
    }

    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
        let cfg = ctx.config.reproduction.clone();
        let all = ctx.store.candidates(ctx.scan)?;
        // Resume-safe: candidates that already have a reproducer record (or
        // were promoted by one) are not reproduced again, unless the model
        // cut the attempt short: that one is still to be made. One the
        // provider's safeguards refused concluded nothing either, but made
        // again without new access it would most likely be refused again:
        // it stands unless the operator asks for it (`retry_refused`).
        let stored = ctx.store.reproducers(ctx.scan)?;
        let again = |r: &Reproducer| r.was_interrupted() || (cfg.retry_refused && r.was_refused());
        let cut: HashSet<Uuid> = stored.iter().filter(|r| r.was_interrupted()).map(|r| r.candidate).collect();
        let refused_before: HashSet<Uuid> = stored.iter().filter(|r| !r.was_interrupted() && r.was_refused()).map(|r| r.candidate).collect();
        let mut done: Vec<Uuid> = stored.iter().filter(|r| !again(r)).map(|r| r.candidate).collect();
        // A stored cluster whose representative was tried stands for its
        // members too; otherwise a resume re-clusters the members and tries
        // each as a representative of its own.
        let stored_clusters = ctx.store.clusters(ctx.scan)?;
        for cl in &stored_clusters {
            if done.contains(&cl.representative) {
                let extra: Vec<Uuid> = cl.members.iter().copied().filter(|m| !done.contains(m)).collect();
                done.extend(extra);
            }
        }
        // A cluster made again is the one stored, with its representative
        // and members: clustered afresh, another member could stand for it,
        // and the old record would not be replaced.
        let mut redo: Vec<DefectCluster> = stored_clusters.iter().filter(|cl| stored.iter().any(|r| again(r) && r.candidate == cl.representative && r.cluster == Some(cl.id))).cloned().collect();
        // What stays refused, and how to make it again.
        let kept_refused = if cfg.retry_refused { 0 } else { refused_before.len() };
        let kept_note = if kept_refused > 0 { format!("; {kept_refused} cluster(s) the provider's safeguards refused earlier are kept (reproduction.retry_refused = true and --resume {} --only reproduction make them again)", ctx.scan) } else { String::new() };
        let mut ordered = cluster::intake_excluding(&all, cfg.include_plausible, cfg.include_misuse, &done);
        // A run that asks about particular functions reproduces what was upheld there and nothing else.
        let upheld = ordered.len();
        ordered.retain(|c| cfg.only_functions.is_empty() || cfg.only_functions.contains(&c.function_name));
        if ordered.is_empty() {
            let narrowed = if upheld > 0 { format!("; {upheld} are outside the functions of reproduction.only_functions") } else { String::new() };
            return Ok(LayerReport::new(format!("nothing to reproduce ({} candidate(s), none confirmed{}{narrowed}){kept_note}", all.len(), if cfg.include_plausible { " or plausible" } else { "" })));
        }
        redo.retain(|cl| ordered.iter().any(|c| c.id == cl.representative));
        let redone: HashSet<Uuid> = redo.iter().flat_map(|cl| cl.members.iter().copied()).collect();
        if !ctx.config.build.enabled {
            return Ok(LayerReport::new(format!("skipped: {} candidate(s) to reproduce but Layer 1 was disabled (build.enabled = false); reproduction needs the validated build", ordered.len())));
        }
        if ctx.sandboxes.backend() != SandboxBackend::Docker {
            return Ok(LayerReport::new(format!("skipped: {} candidate(s) to reproduce but reproduction requires the Docker sandbox (network-less containers from the build snapshot); the host backend cannot provide that", ordered.len())));
        }
        let inventory = Arc::new(ctx.store.inventory(ctx.scan)?.ok_or_else(|| Error::Other("no source inventory for this scan".into()))?);
        let fingerprint = ngnomes_build::layer::env_fingerprint(&ctx.config.sandbox);
        let key = ngnomes_build::project_key(&ctx.scope.root, &inventory, &fingerprint)?;
        let Some(mut profile) = ctx.store.build_profile(&key)?.filter(|p| p.validated) else {
            return Ok(LayerReport::new(format!("skipped: {} candidate(s) to reproduce but no validated build profile for this tree", ordered.len())));
        };
        let graph = Arc::new(ngnomes_discovery::graph::Graph::load(ctx)?);
        let sources = Arc::new(ngnomes_context::sources::SourceCache::new(ctx.scope.root.clone()));

        // ---- clustering, of what no stored cluster made again holds
        let fresh: Vec<VulnerabilityCandidate> = ordered.iter().filter(|c| !redone.contains(&c.id)).cloned().collect();
        let closures: HashMap<Uuid, cluster::Closure> = fresh.iter().map(|c| (c.id, cluster::closure(&graph, c))).collect();
        let (proposal, cluster_note) = propose_clusters(ctx, &fresh).await;
        let mut clusters = cluster::confirm(&fresh, &closures, &proposal);
        let by_id: HashMap<Uuid, &VulnerabilityCandidate> = ordered.iter().map(|c| (c.id, c)).collect();
        for cl in &clusters {
            ctx.store.put_cluster(ctx.scan, cl.clone())?;
            if cl.members.len() > 1 {
                ctx.finding("cluster", cl.id, format!("{} candidates share a root cause ({})", cl.members.len(), by_id.get(&cl.representative).map(|c| c.function_name.as_str()).unwrap_or("?")));
            }
        }
        // Reproduction order follows the best member of each cluster, the
        // stored ones made again among them.
        clusters.extend(redo);
        clusters.sort_by_key(|cl| cl.members.iter().filter_map(|m| ordered.iter().position(|c| c.id == *m)).min().unwrap_or(usize::MAX));
        let merged = clusters.iter().filter(|c| c.members.len() > 1).count();
        let mut summary = format!("{} candidate(s) → {} root-cause cluster(s) ({} merged)", ordered.len(), clusters.len(), merged);
        if let Some(n) = cluster_note {
            summary.push_str(&format!(" [clustering fallback: {}]", n.lines().next().unwrap_or("")));
        }

        // ---- sanitizer variants, lazily
        let todo: Vec<&ngnomes_core::domain::DefectCluster> = clusters.iter().take(cfg.max_clusters.max(1)).collect();
        let mut images: HashMap<Variant, (String, bool)> = HashMap::new();
        let mut variant_notes: Vec<String> = Vec::new();
        for cl in &todo {
            let rep = by_id[&cl.representative];
            let v = Variant::for_family(rep.family);
            if images.contains_key(&v) || variant_notes.iter().any(|n| n.starts_with(v.name())) {
                continue;
            }
            match sanitize::ensure_image(ctx, &mut profile, v).await {
                Ok((Some(img), ev, note)) => {
                    variant_notes.push(format!("{}: {}", v.name(), note));
                    images.insert(v, (img, ev.coverage()));
                }
                Ok((None, _, note)) => variant_notes.push(format!("{}: FAILED — {}", v.name(), note.lines().next().unwrap_or(""))),
                Err(e) => variant_notes.push(format!("{}: error — {e}", v.name())),
            }
        }
        summary.push_str(&format!("; variants: {}", variant_notes.join(" | ")));

        // ---- a debugger in the address image, for states no sanitizer reports
        let mut observe_ready = false;
        if cfg.observe && todo.iter().any(|cl| observe::needs_debugger(by_id[&cl.representative].family)) {
            if let Some((img, _)) = images.get(&Variant::AddressUndefined) {
                match observe::ensure_debugger(ctx, &profile, img).await {
                    Ok(true) => observe_ready = true,
                    Ok(false) => ctx.note("no debugger with Python scripting in the address+undefined image and none could be installed: writes that stay inside an object or a pool block, and input used as a format, will not be observed"),
                    Err(e) => ctx.note(format!("the debugger check failed ({e}): states will not be observed")),
                }
            }
        }

        // ---- fuzzing campaigns, for the candidates whose bytes decide:
        // the toolchain, its probes and the fuzzing build, once per profile
        let offer = if cfg.fuzz.enabled && images.contains_key(&Variant::AddressUndefined) && todo.iter().any(|cl| fuzz::fits(by_id[&cl.representative])) {
            // What the setup costs, once per layer and in no cluster's
            // record: its wall time without held time, and the fresh tokens
            // of the fuzzing build's repair.
            let (began, held, spent) = (std::time::Instant::now(), ctx.control.held_time(), ctx.tokens_used().fresh());
            let ensured = fuzz::ensure(ctx, &mut profile).await;
            let setup = format!("; fuzzing's setup took {} s and {} fresh token(s)", began.elapsed().saturating_sub(ctx.control.held_time().saturating_sub(held)).as_secs(), ctx.tokens_used().fresh().saturating_sub(spent));
            let offer = match ensured {
                Ok(fuzz::Availability::Ready(site)) => {
                    summary.push_str(&format!("; fuzzing: image {} ({} UBSan check(s); left out: {})", site.image, site.checks.len(), if site.left_out.is_empty() { "none".to_string() } else { site.left_out.join(", ") }));
                    fuzz::Offer::Ready(Arc::new(fuzz::Shared::new(*site, cfg.fuzz.parallel)))
                }
                Ok(fuzz::Availability::Unavailable(why)) => {
                    summary.push_str(&format!("; fuzzing unavailable: {why}"));
                    fuzz::Offer::Unavailable(why)
                }
                Err(e) => {
                    let why = format!("the fuzzing toolchain could not be checked: {e}");
                    summary.push_str(&format!("; fuzzing unavailable: {why}"));
                    fuzz::Offer::Unavailable(why)
                }
            };
            summary.push_str(&setup);
            offer
        } else {
            fuzz::Offer::Off
        };

        // ---- reproduce, one container per cluster, bounded parallelism
        let pool = ctx.pool("clusters");
        let jobs: Vec<(ngnomes_core::domain::DefectCluster, VulnerabilityCandidate, String, Variant, bool, sanitize::BuildDirs, bool)> = todo
            .iter()
            .filter_map(|cl| {
                let rep = by_id[&cl.representative];
                let v = Variant::for_family(rep.family);
                images.get(&v).map(|(img, cov)| {
                    let dirs = sanitize::BuildDirs::of(&profile, &sanitize::plan(&profile, v, *cov));
                    ((*cl).clone(), rep.clone(), img.clone(), v, *cov, dirs, observe_ready)
                })
            })
            .collect();
        let skipped_no_variant = todo.len() - jobs.len();
        let n_jobs = jobs.len();
        let (ctx2, graph2, sources2, inv2, offer2) = (ctx.clone(), Arc::clone(&graph), Arc::clone(&sources), Arc::clone(&inventory), offer.clone());
        let results = pool
            .run_all(jobs, move |(cl, rep, img, v, cov, dirs, observe)| {
                let (ctx, graph, sources, inv, offer) = (ctx2.clone(), Arc::clone(&graph2), Arc::clone(&sources2), Arc::clone(&inv2), offer2.clone());
                async move {
                    if ctx.past(0.95) {
                        return Ok(None);
                    }
                    let res = agent::reproduce(&ctx, &graph, &sources, &inv, &cl, &rep, &img, v, cov, &dirs, observe, &offer).await?;
                    // Stored as soon as the cluster is decided, so a cancelled
                    // layer keeps every finished cluster and `watch` sees it.
                    let repro = &res.reproducer;
                    let said = if repro.reproduced() {
                        "reproduced"
                    } else if repro.non_viable {
                        "non-viable"
                    } else if repro.was_refused() {
                        "refused by the provider's safeguards, nothing concluded"
                    } else {
                        "not reproduced"
                    };
                    ctx.finding("reproducer", repro.id, format!("{}: {said}{}", rep.title, repro.signature.as_ref().map(|s| format!(" ({} {})", s.tool, s.kind)).unwrap_or_default()));
                    ctx.store.replace_interrupted_reproducer(ctx.scan, repro.clone())?;
                    Ok(Some((cl, rep, res)))
                }
            })
            .await;

        let (mut reproduced, mut flaky, mut non_viable, mut not_reproduced, mut skipped_time) = (0usize, 0usize, 0usize, 0usize, 0usize);
        let (mut interrupted, mut refused) = (0usize, 0usize);
        // Made again: attempts the model had cut short, and those the provider had refused.
        let (mut retried, mut refused_again) = (0usize, 0usize);
        let mut promoted = 0usize;
        let mut seen_signatures: HashSet<String> = HashSet::new();
        let mut top: Option<String> = None;
        let mut tokens = 0u64;
        let mut failed = 0usize;
        let mut campaigns = Campaigns::default();
        for r in results {
            let (cl, rep, res) = match r {
                Ok(Some(x)) => x,
                Ok(None) => {
                    skipped_time += 1;
                    continue;
                }
                Err(e) => {
                    failed += 1;
                    ctx.note(format!("a reproduction cluster failed: {e}"));
                    continue;
                }
            };
            tokens += res.tokens;
            retried += usize::from(cut.contains(&rep.id));
            refused_again += usize::from(refused_before.contains(&rep.id));
            let repro = res.reproducer;
            campaigns.add(&repro.fuzz);
            if repro.reproduced() {
                reproduced += 1;
                if let Some(s) = &repro.signature {
                    seen_signatures.insert(s.key());
                }
                if top.is_none() {
                    top = Some(format!("{} ({} {})", rep.title, repro.signature.as_ref().map(|s| s.tool.as_str()).unwrap_or("?"), repro.signature.as_ref().map(|s| s.kind.as_str()).unwrap_or("?")));
                }
                if repro.flaky {
                    flaky += 1;
                }
            } else if repro.non_viable {
                non_viable += 1;
            } else if repro.was_interrupted() {
                interrupted += 1;
            } else if repro.was_refused() {
                refused += 1;
            } else {
                not_reproduced += 1;
            }
            // Unexpected signals → new candidates with their own reproducer record.
            for (run, obs) in res.unexpected {
                let Some(sig) = &obs.signature else { continue };
                if !seen_signatures.insert(sig.key()) {
                    continue;
                }
                if let Some(cand) = promote(&graph.functions, &rep, &run, &obs) {
                    let mut r2 = Reproducer::new(cand.id);
                    r2.cluster = Some(cl.id);
                    r2.outcome = run.outcome.clone();
                    r2.signature = run.signature.clone();
                    r2.expected_matched = true;
                    r2.sanitizer = Variant::for_family(rep.family).name().into();
                    r2.iterations = run.iteration + 1;
                    r2.build_and_run = format!("Build: {}\nRun:   {}", run.build_command, run.run_command);
                    r2.reachability = run.reachability.clone();
                    r2.artifacts = run.artifacts.clone();
                    r2.runs = vec![run.clone()];
                    r2.notes = format!("promoted from an unexpected signal while reproducing {}", rep.id);
                    ctx.store.put_candidate(ctx.scan, cand)?;
                    ctx.store.put_reproducer(ctx.scan, r2)?;
                    promoted += 1;
                }
            }
        }
        summary.push_str(&format!("; reproduced {reproduced} of {n_jobs} cluster(s)"));
        if retried > 0 {
            summary.push_str(&format!(" ({retried} attempt(s) the model had cut short were made again)"));
        }
        if refused_again > 0 {
            summary.push_str(&format!(" ({refused_again} the provider's safeguards had refused were made again)"));
        }
        if interrupted > 0 {
            summary.push_str(&format!(", {interrupted} cut short by the model (a resumed scan tries them again)"));
        }
        if refused > 0 {
            summary.push_str(&format!(", {refused} refused by the provider's safeguards, nothing concluded (reproduction.retry_refused = true and --resume {} --only reproduction make them again)", ctx.scan));
        }
        if failed > 0 {
            summary.push_str(&format!(", {failed} failed (see notes)"));
        }
        if flaky > 0 {
            summary.push_str(&format!(" ({flaky} flaky)"));
        }
        if not_reproduced > 0 {
            summary.push_str(&format!(", {not_reproduced} not reproduced"));
        }
        if non_viable > 0 {
            summary.push_str(&format!(", {non_viable} non-viable (file never reached)"));
        }
        if skipped_time > 0 {
            summary.push_str(&format!(", {skipped_time} skipped for time"));
        }
        if skipped_no_variant > 0 {
            summary.push_str(&format!(", {skipped_no_variant} skipped (no sanitizer variant)"));
        }
        if clusters.len() > todo.len() {
            summary.push_str(&format!(", {} cluster(s) beyond reproduction.max_clusters", clusters.len() - todo.len()));
        }
        if promoted > 0 {
            summary.push_str(&format!("; {promoted} unexpected signal(s) promoted to candidates"));
        }
        if let Some(line) = campaigns.line() {
            summary.push_str(&format!("; {line}"));
        }
        if let Some(t) = top {
            summary.push_str(&format!("; first: {t}"));
        }
        summary.push_str(&kept_note);
        summary.push_str(&format!("; agent tokens {}k", tokens / 1000));
        Ok(LayerReport::new(summary).with_tasks(n_jobs as u32))
    }
}
