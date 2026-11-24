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
pub mod hang;
pub mod interface;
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
use ngnomes_core::config::{PipelineConfig, ReproductionConfig, SandboxBackend, Tier};
use ngnomes_core::domain::{now, CodeLocation, DefectCluster, Reproducer, Severity, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_core::error::{Error, Result};
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::{Layer, LayerContext, LayerReport};
use uuid::Uuid;

use crate::sanitize::Variant;

pub const NAME: &str = "reproduction";

#[derive(Debug, Default, Clone, Copy)]
pub struct ReproductionLayer;

/// What became of one cluster the layer set out to reproduce.
enum Job {
    /// Not started: the layer's deadline had come.
    Late,
    /// Started and cut short by the layer's deadline before it concluded
    /// anything: no record, so a resume that runs the layer again makes
    /// it again.
    Stopped,
    Done(Box<(DefectCluster, VulnerabilityCandidate, agent::ClusterResult)>),
}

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

/// The model a candidate's verdict names when no model gave it: the
/// verdict of a candidate promoted from an unexpected signal, which rests
/// on the run that showed the signal.
pub const BY_EXECUTION: &str = "execution";

/// A candidate created from an unexpected signal observed while reproducing
/// another: execution evidence, confirmed by observation. Only from a frame
/// of a function the project compiles, a definition of the facts in the
/// file the frame names: a frame read wrong (a word of a report format
/// taken for the function) or a name the build never compiles (a program
/// of the tree the driver's own function is named like) is no function a
/// defect can be in.
///
/// The signal came from the approach of the reproducer whose run raised
/// it, so the candidate carries what the verdict of that reproducer's
/// candidate (`from`) says of how its defect is reached: only by misusing
/// the interface (with the documentation that rule rests on), only when
/// the environment fails, and the configuration it needs. Who decides the
/// trigger was never asked of it, and stays unknown (`decided_by`).
pub fn promote(functions: &[ngnomes_core::domain::FunctionRecord], from: &VulnerabilityCandidate, run: &ngnomes_core::domain::RunRecord, obs: &outcome::Observed) -> Option<VulnerabilityCandidate> {
    let sig = obs.signature.as_ref()?;
    // Only signals the *target* raised under a sanitizer are evidence of a
    // second defect: driver assertions are the model's claims, and leaks
    // from a driver that never frees are the driver's.
    if outcome::driver_raised(sig) || sig.tool == "assertion" || sig.tool == "lsan" || sig.tool == "timeout" {
        return None;
    }
    let frame = sig.frames.iter().find(|f| !f.starts_with("? ") && !outcome::is_driver_frame(f))?;
    let (func_name, file, line) = outcome::frame_place(frame)?;
    // The same defect seen through another tool (UBSan null-pointer vs ASan
    // SEGV in the candidate's own function) is not a second finding.
    if func_name == from.function_name && outcome::family_for(sig) == from.family {
        return None;
    }
    // One definition per build configuration may share a file: the one
    // that holds the frame's line, where one does.
    let built: Vec<&ngnomes_core::domain::FunctionRecord> = functions.iter().filter(|f| f.name == func_name && !f.excluded && f.compiled != Some(false) && outcome::same_file(&f.file.to_string_lossy(), file)).collect();
    let f = *built.iter().find(|f| f.line_start <= line && line <= f.line_end).or(built.first())?;
    let func_name = func_name.to_string();
    let family = outcome::family_for(sig);
    let reached = from.verification.as_ref().filter(|v| v.verdict.is_some() && v.verdict != Some(Verdict::Rejected));
    let api_misuse_only = reached.is_some_and(|v| v.api_misuse_only);
    let contract = reached.filter(|v| v.api_misuse_only).map(|v| v.contract.clone()).unwrap_or_default();
    let fault_only = reached.is_some_and(|v| v.fault_only);
    let configuration = reached.map(|v| v.configuration.trim().to_string()).unwrap_or_default();
    let how: Vec<String> = [
        api_misuse_only.then(|| "only by misusing the interface".to_string()),
        fault_only.then(|| "only when an allocation or a system call fails".to_string()),
        (!configuration.is_empty()).then(|| format!("in a configuration that is not the default ({configuration})")),
    ]
    .into_iter()
    .flatten()
    .collect();
    let carried = if how.is_empty() { String::new() } else { format!("; reached as the reproducer of {} reaches that candidate's defect, by its verdict: {}", from.id, how.join(", ")) };
    Some(VulnerabilityCandidate {
        id: Uuid::new_v4(),
        title: format!("{} {} observed in {} while reproducing \"{}\"", sig.tool, sig.kind, func_name, from.title),
        cwe: None,
        family,
        severity: if sig.tool == "lsan" { Severity::Low } else { Severity::Medium },
        primary_location: CodeLocation { file: f.file.clone(), line_start: line.max(f.line_start), line_end: line.max(f.line_start) },
        function: Some(f.id),
        function_name: func_name,
        landmarks: format!("frame: {frame}"),
        description: format!("Observed by execution: {}. Frames: {}. Found while reproducing candidate {} ({}); not predicted by Layer 3.", sig.headline, outcome::shown(&sig.frames), from.id, from.title),
        expected_signal: outcome::signal_for(sig, &obs.outcome),
        trigger_scaffold: format!("build: {}\nrun: {}", run.build_command, run.run_command),
        trigger_conditions: vec![],
        supporting_units: vec![],
        score: 1.0,
        sources: vec!["reproduction".into()],
        subsystem: None,
        verification: Some(Verification {
            verdict: Some(Verdict::Confirmed),
            evidence: vec![sig.headline.clone()],
            reachability_path: vec![],
            corrected: false,
            reasoning: format!("observed during execution of a reproducer (not a static verdict); attacker reachability unassessed{carried}"),
            confidence: 0.9,
            attacker_reachable: false,
            api_misuse_only,
            contract,
            rule: vec![],
            external_rule: String::new(),
            observable: String::new(),
            predicted_report: String::new(),
            fault_only,
            policy: vec![],
            configuration,
            remaining_cases: vec![],
            challenge: None,
            model: BY_EXECUTION.into(),
            agent_steps: 0,
        }),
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

/// What the summary says of what earlier runs stored and this run does
/// not make: the refusals that stand, and what a resume asked to make
/// them again would do with each (`cluster::Plan::fate` under
/// `retry_refused`); the stored clusters left as they are; and the
/// records that concluded nothing whose candidate the intake no longer
/// takes in.
fn resume_note(ctx: &LayerContext, plan: &cluster::Plan, all: &[VulnerabilityCandidate], records: &[Reproducer], clusters: &[DefectCluster]) -> String {
    let cfg = &ctx.config.reproduction;
    let retry = if cfg.retry_refused { plan.clone() } else { cluster::plan(all, records, clusters, &ReproductionConfig { retry_refused: true, ..cfg.clone() }) };
    let (mut kept, mut kept_left, mut dropped) = (0usize, 0usize, 0usize);
    for r in records.iter().filter(|r| r.was_interrupted() || r.was_refused()) {
        let kept_refusal = !cfg.retry_refused && !r.was_interrupted();
        match retry.fate(r) {
            cluster::Fate::Dropped => dropped += 1,
            cluster::Fate::Left if kept_refusal => kept_left += 1,
            cluster::Fate::Again | cluster::Fate::Elsewhere | cluster::Fate::Fresh | cluster::Fate::Held if kept_refusal => kept += 1,
            _ => {}
        }
    }
    let mut note = String::new();
    if kept > 0 {
        note.push_str(&format!("; {kept} cluster(s) the provider's safeguards refused earlier are kept (reproduction.retry_refused = true and --resume {} --only reproduction make them again)", ctx.scan));
    }
    if kept_left > 0 {
        note.push_str(&format!("; {kept_left} cluster(s) the provider's safeguards refused earlier are kept, which a resume asked to make them again would leave as they are: their representatives are outside reproduction.only_functions"));
    }
    if !plan.left.is_empty() {
        note.push_str(&format!("; {} stored cluster(s) that concluded nothing are left as they are: their representatives are outside reproduction.only_functions", plan.left.len()));
    }
    if dropped > 0 {
        note.push_str(&format!("; {dropped} record(s) that concluded nothing are not made again: reproduction no longer takes their candidates in"));
    }
    note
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
        // Resume-safe (`cluster::plan`): a candidate whose record stands, or
        // that was promoted by one, is not reproduced again, nor are the
        // members of the cluster a standing record was made for. An attempt
        // the model cut short is still to be made. One the provider's
        // safeguards refused concluded nothing either, but made again
        // without new access it would most likely be refused again: it
        // stands unless the operator asks for it (`retry_refused`). What is
        // made again, and a stored cluster no run reached, is made as it
        // was stored; only what no stored cluster made holds is clustered.
        let records = ctx.store.reproducers(ctx.scan)?;
        let stored_clusters = ctx.store.clusters(ctx.scan)?;
        let plan = cluster::plan(&all, &records, &stored_clusters, &cfg);
        let cut: HashSet<Uuid> = records.iter().filter(|r| r.was_interrupted()).map(|r| r.candidate).collect();
        let refused_before: HashSet<Uuid> = records.iter().filter(|r| !r.was_interrupted() && r.was_refused()).map(|r| r.candidate).collect();
        let resume_note = resume_note(ctx, &plan, &all, &records, &stored_clusters);
        let cluster::Plan { ordered, upheld, stored: as_stored, fresh, .. } = plan;
        // A run that asks about particular functions reproduces what was
        // upheld there, and a stored cluster that concluded nothing with a
        // member there, under its own representative wherever that one is,
        // as long as the intake takes that one in: when there is nothing to
        // make, it says so.
        if ordered.is_empty() {
            let narrowed = if upheld > 0 { format!("; {upheld} are outside the functions of reproduction.only_functions") } else { String::new() };
            return Ok(LayerReport::new(format!("nothing to reproduce ({} candidate(s), none confirmed{}{narrowed}){resume_note}", all.len(), if cfg.include_plausible { " or plausible" } else { "" })));
        }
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

        // ---- clustering, of what no stored cluster holds
        let closures: HashMap<Uuid, cluster::Closure> = fresh.iter().map(|c| (c.id, cluster::closure(&graph, c))).collect();
        let (proposal, cluster_note) = propose_clusters(ctx, &fresh).await;
        let mut clusters = cluster::confirm(&fresh, &closures, &proposal);
        // Every candidate: a stored cluster's representative need not be in this run's intake.
        let by_id: HashMap<Uuid, &VulnerabilityCandidate> = all.iter().map(|c| (c.id, c)).collect();
        for cl in &clusters {
            ctx.store.put_cluster(ctx.scan, cl.clone())?;
            if cl.members.len() > 1 {
                ctx.finding("cluster", cl.id, format!("{} candidates share a root cause ({})", cl.members.len(), by_id.get(&cl.representative).map(|c| c.function_name.as_str()).unwrap_or("?")));
            }
        }
        // Reproduction order follows the best member of each cluster, the
        // stored ones among them (`cluster::place`, which `Plan::reached`
        // reads too).
        let made_as_stored = as_stored.len();
        clusters.extend(as_stored);
        let at: HashMap<Uuid, usize> = ordered.iter().enumerate().map(|(i, c)| (c.id, i)).collect();
        clusters.sort_by_key(|cl| cluster::place(cl, &at));
        let merged = clusters.iter().filter(|c| c.members.len() > 1).count();
        let as_before = if made_as_stored > 0 { format!(", {made_as_stored} as an earlier run stored it") } else { String::new() };
        let mut summary = format!("{} candidate(s) → {} root-cause cluster(s) ({} merged{as_before})", ordered.len(), clusters.len(), merged);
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
                match observe::ensure_debugger(ctx, &profile, img, "observing states no sanitizer reports").await {
                    Ok(true) => observe_ready = true,
                    Ok(false) => ctx.note("no debugger with Python scripting in the address+undefined image and none could be installed: writes that stay inside an object or a pool block, and input used as a format, will not be observed"),
                    Err(e) => ctx.note(format!("the debugger check failed ({e}): states will not be observed")),
                }
            }
        }
        // ---- a debugger in each image a hang is to be placed in: a hang is
        // placed only by stacks the debugger takes at the time limit
        for v in [Variant::AddressUndefined, Variant::Thread] {
            let hangs = todo.iter().any(|cl| {
                let rep = by_id[&cl.representative];
                rep.expected_signal == ngnomes_core::domain::ExpectedSignal::Hang && Variant::for_family(rep.family) == v
            });
            let Some((img, _)) = images.get(&v).filter(|_| hangs && !(v == Variant::AddressUndefined && observe_ready)) else { continue };
            match observe::ensure_debugger(ctx, &profile, img, "taking the stacks that place a hang").await {
                Ok(true) => {}
                Ok(false) => ctx.note(format!("no debugger with Python scripting in the {} image and none could be installed: no stack can be taken at a run's time limit there, so no hang is placed", v.name())),
                Err(e) => ctx.note(format!("the debugger check failed ({e}): no stack can be taken at a run's time limit in the {} image, so no hang is placed", v.name())),
            }
        }

        // ---- fuzzing campaigns, for the candidates whose bytes decide and
        // that a harness reaches through the interface (`fuzz::offered`),
        // decided once per cluster: the toolchain, its probes and the
        // fuzzing build, once per profile, and only for those
        let mut offered: HashSet<Uuid> = HashSet::new();
        if cfg.fuzz.enabled {
            let ways_in = interface::Interface::of(&graph);
            let (mut by_class, mut blocked) = (0usize, 0usize);
            let mut needed: std::collections::BTreeSet<String> = Default::default();
            for cl in &todo {
                let rep = by_id[&cl.representative];
                if !fuzz::fits(rep) {
                    continue;
                }
                by_class += 1;
                match ways_in.reach(&graph, rep) {
                    interface::Reach::Blocked { types, .. } => {
                        blocked += 1;
                        needed.extend(types);
                    }
                    interface::Reach::Silent | interface::Reach::Callable => {
                        offered.insert(cl.id);
                    }
                }
            }
            if blocked > 0 {
                const NAMED: usize = 4;
                let types: Vec<String> = needed.into_iter().collect();
                let more = if types.len() > NAMED { format!(" ({} more type(s))", types.len() - NAMED) } else { String::new() };
                summary.push_str(&format!("; fuzzing: {by_class} cluster(s) fit by class, {blocked} blocked by the interface (every interface function that reaches them takes {}{more}, which only code outside the tree makes)", interface::pointers(&types[..types.len().min(NAMED)])));
            }
            if by_class > 0 && !ways_in.applies {
                summary.push_str("; fuzzing: the facts were made before typedef names were recorded, so the interface does not decide who is offered a campaign (the context layer records them when it runs again)");
            }
        }
        let offer = if cfg.fuzz.enabled && images.contains_key(&Variant::AddressUndefined) && !offered.is_empty() {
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
        let (ctx2, graph2, sources2, inv2, offer2, offered2) = (ctx.clone(), Arc::clone(&graph), Arc::clone(&sources), Arc::clone(&inventory), offer.clone(), Arc::new(offered));
        let results = pool
            .run_all(jobs, move |(cl, rep, img, v, cov, dirs, observe)| {
                let (ctx, graph, sources, inv) = (ctx2.clone(), Arc::clone(&graph2), Arc::clone(&sources2), Arc::clone(&inv2));
                // A cluster whose representative is not offered a campaign
                // reproduces as it does with fuzzing off.
                let offer = if offered2.contains(&cl.id) { offer2.clone() } else { fuzz::Offer::Off };
                async move {
                    if ctx.control.cancelled() {
                        return Err(Error::Cancelled);
                    }
                    if ctx.past(0.95) {
                        return Ok(Job::Late);
                    }
                    let Some(res) = agent::reproduce(&ctx, &graph, &sources, &inv, &cl, &rep, &img, v, cov, &dirs, observe, &offer).await? else {
                        return Ok(Job::Stopped);
                    };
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
                    Ok(Job::Done(Box::new((cl, rep, res))))
                }
            })
            .await;

        let (mut reproduced, mut flaky, mut non_viable, mut not_reproduced, mut skipped_time) = (0usize, 0usize, 0usize, 0usize, 0usize);
        let (mut stopped_time, mut cancelled) = (0usize, 0usize);
        let (mut interrupted, mut refused, mut not_self_contained) = (0usize, 0usize, 0usize);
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
                Ok(Job::Done(done)) => *done,
                Ok(Job::Late) => {
                    skipped_time += 1;
                    continue;
                }
                Ok(Job::Stopped) => {
                    stopped_time += 1;
                    continue;
                }
                // Stopped by the operator's cancel, before it started or
                // during it: no record, and a resume makes it again.
                Err(Error::Cancelled) => {
                    cancelled += 1;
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
                if repro.not_self_contained {
                    not_self_contained += 1;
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
        if not_self_contained > 0 {
            summary.push_str(&format!(" ({not_self_contained} whose files and commands do not rebuild the reproducer on their own: a replay from the record cannot be made)"));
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
        // The summary is the record of a layer that finished in time, and a
        // resume skips a layer that succeeded: only one that runs it again
        // makes these clusters again.
        if stopped_time > 0 {
            summary.push_str(&format!(", {stopped_time} cut short by the layer's deadline, nothing concluded (--resume {} --only reproduction makes them again)", ctx.scan));
        }
        if cancelled > 0 {
            summary.push_str(&format!(", {cancelled} stopped by the operator's cancel (a resumed scan makes them again)"));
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
        summary.push_str(&resume_note);
        summary.push_str(&format!("; agent tokens {}k", tokens / 1000));
        Ok(LayerReport::new(summary).with_tasks(n_jobs as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{CrashSignature, CweFamily, ExpectedSignal, FunctionRecord, ReproOutcome, RunRecord};
    use std::path::PathBuf;

    fn function(name: &str, file: &str, lines: (u32, u32), compiled: Option<bool>, excluded: bool) -> FunctionRecord {
        FunctionRecord { id: Uuid::new_v4(), file: PathBuf::from(file), name: name.into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: lines.0, line_end: lines.1, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled, excluded, touches: vec![], arm_differences: vec![] }
    }

    /// A signal is promoted only from a frame of a function the project
    /// compiles: a definition of the facts, built, in the file the frame
    /// names. A frame read wrong (a word of a report's format taken for the
    /// function), a name of another file's, a program of the tree the build
    /// does not compile and a definition another configuration holds are
    /// none.
    #[test]
    fn a_signal_is_promoted_only_from_a_frame_of_a_compiled_function_of_its_own_file() {
        let functions = vec![
            function("rec_read", "src/rec_util.c", (50, 70), Some(true), false),
            function("rec_read", "src/legacy/rec_util.c", (50, 70), Some(true), true),
            function("main", "tools/rec_main.c", (5, 40), Some(false), false),
            function("rec_old", "src/rec.c", (1, 9), Some(true), true),
        ];
        let from = VulnerabilityCandidate {
            id: Uuid::new_v4(),
            title: "overflow in rec_body".into(),
            cwe: None,
            family: CweFamily::Spatial,
            severity: Severity::High,
            primary_location: CodeLocation { file: PathBuf::from("src/rec.c"), line_start: 6, line_end: 18 },
            function: None,
            function_name: "rec_body".into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Asan,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 0.9,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority: 90,
            triage: None,
            trigger: Default::default(),
            created_at: now(),
        };
        let promoted = |frame: &str| {
            let sig = CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), frames: vec![frame.into(), "main .ngnomes-repro/repro.c:9".into()], headline: "ERROR: AddressSanitizer: heap-use-after-free".into() };
            let obs = outcome::Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig), ..Default::default() };
            promote(&functions, &from, &RunRecord::default(), &obs)
        };
        let c = promoted("rec_read src/rec_util.c:60").expect("a compiled function of its file");
        assert_eq!((c.function, c.primary_location.file.clone(), c.verification.as_ref().map(|v| v.model.as_str())), (Some(functions[0].id), PathBuf::from("src/rec_util.c"), Some(BY_EXECUTION)));
        assert_eq!(c.expected_signal, ExpectedSignal::Asan);
        for frame in ["in rec_read /work/src/rec_util.c:60", "rec_read src/other.c:60", "main tools/rec_main.c:10", "rec_old src/rec.c:5", "rec_gone src/rec.c:5"] {
            assert!(promoted(frame).is_none(), "{frame}");
        }
    }

    /// A promoted signal came from the approach of the reproducer whose
    /// run raised it, so it carries what its candidate's verdict says of
    /// how the defect is reached: a misuse of the interface with the
    /// documentation it breaks, a failing environment, the configuration
    /// it needs. Nothing else of that verdict is its own: who decides its
    /// trigger was never asked, and stays unknown. A rejected verdict says
    /// nothing of how a defect is reached.
    #[test]
    fn a_promoted_signal_carries_how_its_reproducer_reached_the_defect() {
        use ngnomes_core::domain::{ContractQuote, Trigger};
        let functions = vec![function("rec_read", "src/rec_util.c", (50, 70), Some(true), false)];
        let quote = ContractQuote { file: "doc/rec.md".into(), quote: "A record must not be shared between threads.".into() };
        let verdict = Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["q".into()], attacker_reachable: true, api_misuse_only: true, contract: vec![quote.clone()], fault_only: true, configuration: " built with REC_SHARED=1 ".into(), policy: vec![quote.clone()], predicted_report: "data-race".into(), ..Default::default() };
        let from = VulnerabilityCandidate {
            id: Uuid::new_v4(),
            title: "race on rec->len".into(),
            cwe: None,
            family: CweFamily::Concurrency,
            severity: Severity::Medium,
            primary_location: CodeLocation { file: PathBuf::from("src/rec.c"), line_start: 6, line_end: 18 },
            function: None,
            function_name: "rec_body".into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Tsan,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 0.9,
            sources: vec!["specialist:concurrency".into()],
            subsystem: None,
            verification: Some(verdict),
            priority: 90,
            triage: None,
            trigger: Default::default(),
            created_at: now(),
        };
        let sig = CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), frames: vec!["rec_read src/rec_util.c:60".into(), "main .ngnomes-repro/repro.c:9".into()], headline: "ERROR: AddressSanitizer: heap-use-after-free".into() };
        let obs = outcome::Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig), ..Default::default() };
        let c = promote(&functions, &from, &RunRecord::default(), &obs).expect("a compiled function of its file");
        let v = c.verification.as_ref().unwrap();
        assert_eq!((v.api_misuse_only, v.contract.clone(), v.fault_only, v.configuration.as_str()), (true, vec![quote], true, "built with REC_SHARED=1"));
        assert!(c.documented_misuse() && c.misuse_only() && c.promoted(), "documented behaviour, as its reproducer's candidate is");
        assert_eq!(c.decided_by(), Trigger::Unknown, "who decides its trigger was never asked");
        assert!(!v.attacker_reachable && v.policy.is_empty() && v.predicted_report.is_empty(), "what the verdict says of the defect itself is not carried");
        assert!(v.reasoning.contains(&format!("reached as the reproducer of {} reaches that candidate's defect, by its verdict: only by misusing the interface, only when an allocation or a system call fails, in a configuration that is not the default (built with REC_SHARED=1)", from.id)), "{}", v.reasoning);
        let mut rejected = from.clone();
        rejected.verification.as_mut().unwrap().verdict = Some(Verdict::Rejected);
        let c = promote(&functions, &rejected, &RunRecord::default(), &obs).unwrap();
        let v = c.verification.as_ref().unwrap();
        assert!(!v.api_misuse_only && v.contract.is_empty() && !v.fault_only && v.configuration.is_empty() && !v.reasoning.contains("reached as"), "{v:?}");
    }
}
