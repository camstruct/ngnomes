//! An upstream fix put against a scan's reproducers.
//!
//! A bench knows, for a defect somebody else found, the commit that
//! fixed it. Whether a scan reproduced *that* defect is decided here by
//! code, the way a patch is validated: the fix is written into a fresh,
//! network-less container of the sanitizer build, the tree is rebuilt,
//! and the scan's matched reproducers are run again. A reproducer that
//! no longer fires reproduces something the fix removes; one that still
//! fires reproduces something else, however close its report reads.
//! The same replay with no change in is the control: only a reproducer
//! that fires there can be silenced by anything.
//!
//! Nothing is asked of a model and nothing is written to the scan's
//! store: a check that grades a scan leaves it as it found it. The fix
//! arrives as file contents (`diff::FileChange`), made by whoever knows
//! the commit: the code here never reads a history.
//!
//! A replay is read as Layer 4 made the reproduction: in a container of
//! the same limits, from the record's own files and commands alone, with
//! as many executions as the match needed. The plain build, where it has
//! a directory of its own, is not in the container: a reproducer that
//! links its uninstrumented library would fire on the unchanged code
//! under any fix rebuilt into the sanitized build. Each replay starts in
//! an emptied reproducer directory, so one whose build makes nothing runs
//! nothing, never a binary another cluster's replay left there. And a
//! reproducer is read by several replays (`REPLAYS`): on the tree as
//! scanned it fires only if it fires every time, and with a change in it
//! is silent only if it stays silent every time, so one whose signal
//! comes only sometimes is neither live by chance nor silenced by chance.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use ngnomes_core::domain::{Reproducer, VulnerabilityCandidate};
use ngnomes_core::error::{Error, Result};
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::sanitize::Variant;
use ngnomes_repro::tools::Evidence;
use ngnomes_sandbox::{ExecOptions, ResourceLimits, Sandbox, SandboxSpec};
use serde::Serialize;
use uuid::Uuid;

use crate::diff::FileChange;
use crate::tools::{build_variant, prepare, run_in_place, ClusterJob, ReproInfo};

/// How many times a reproducer is replayed on one tree before what it
/// shows is read: on the tree as scanned, every time (it fires only if it
/// fires each time); with a change in, while it stays silent (a run that
/// fires ends it). Fixed in code, so no run of the bench chooses it.
pub const REPLAYS: u32 = 3;

/// How `same_tree` found the tree to hold what the scan read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compared {
    /// By the SHA-256 of every file of the tree a container receives,
    /// recorded as the scan's inventory read them (ignored and hidden ones
    /// included); and no file is in the tree now that was not then.
    Files { files: usize },
    /// By the SHA-256 of every source of the tree, recorded as the scan's
    /// inventory read them: those it lists and, for a targeted scan, every
    /// other source the facts were read from; and no source is in the tree
    /// now that was not then. The inventory was written before the digests
    /// of the other files were kept: a table a source includes, a template
    /// a configure step fills, an ignored header, are not compared.
    Digests { sources: usize },
    /// The inventory was written before its digests were kept: by the body
    /// and the signature of every function the scan's facts recorded,
    /// extracted again from the tree as the facts were, the sizes of the
    /// sources the inventory lists, and the whole content of each file a
    /// stored record holds a digest of (`files`: the tree hash of the
    /// sources and build files the inventory lists, a briefed file's own).
    /// The rest of the tree (`unread`: its other sources, between their
    /// functions, and every header without one) nothing compares: this is
    /// a part of the tree, and the check's record says so.
    Bodies { functions: usize, files: usize, unread: usize },
}

impl Compared {
    /// Whether every file of the tree a container receives was compared
    /// whole: by the digest of each, not by its functions alone.
    pub fn whole(&self) -> bool {
        matches!(self, Compared::Files { .. })
    }
}

impl std::fmt::Display for Compared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Compared::Files { files } => write!(f, "compared by the digest of each of the {files} file(s) of the tree a container receives, recorded as its inventory read them, and no file added since"),
            Compared::Digests { sources } => write!(f, "compared in part: by the digest of each of the {sources} source(s) of the tree, recorded as its inventory read them, and no source added since; its other files are not compared: the inventory was written before their digests were kept"),
            Compared::Bodies { functions, files, unread } => write!(f, "compared in part: by the body and signature of each of the {functions} function(s) its facts recorded, read again from the tree, the sizes of the sources its inventory lists and the whole content of {files} file(s) a stored record holds a digest of; {unread} other source(s) of the tree are compared by their functions alone, and what lies between them by nothing: the inventory was written before the digests of its sources were kept"),
        }
    }
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

/// What a check binary is, for the record it writes (`binary`): its path,
/// the SHA-256 of its file, and the `pin.json` beside it
/// (`scripts/pin.sh`) where that pin lists this very file by its hash,
/// else "unpinned". A score of the record is held to the check a run was
/// given by it: a record written by another binary is not that check's.
/// A file that cannot be read has no hash, and so names no binary.
pub fn identity(exe: &std::path::Path) -> serde_json::Value {
    let hash = std::fs::read(exe).ok().map(|b| sha256(&b));
    let pin = hash.as_deref().and_then(|hash| {
        let name = exe.file_name()?.to_str()?;
        let text = std::fs::read_to_string(exe.parent()?.join("pin.json")).ok()?;
        let pin: serde_json::Value = serde_json::from_str(&text).ok()?;
        (pin.get("binaries")?.get(name)?.as_str()? == hash).then_some(pin)
    });
    serde_json::json!({"path": exe.display().to_string(), "sha256": hash, "pin": pin.unwrap_or_else(|| serde_json::Value::from("unpinned"))})
}

/// Whether a stored scan's records were made on this tree. A replay
/// copies the tree into each container, so on another tree the "control"
/// would be whatever that tree holds. The scan's recorded root, where the
/// store holds its run, must be this one, every source its inventory
/// lists must be here, and the tree must hold what the scan read: by the
/// digest of every file of the tree a container receives, recorded when
/// the inventory was read, with no file added since (`inventory::held`);
/// for an inventory written before those were kept, in part, by the
/// digest of every source of the tree (those it lists and, for a targeted
/// scan, every other source, which the facts were read from), with no
/// source added since; or, for an inventory written before any digest was
/// kept, in part, by the body of every
/// function the scan's facts recorded, extracted again from the tree as
/// the facts were extracted (a definition clang alone found is its lines),
/// with the listed sources' sizes beside them. A scan with no digests and
/// no facts cannot be shown to have read this tree and is refused.
/// Returns how the tree was compared, for the check to say.
pub fn same_tree(ctx: &LayerContext) -> std::result::Result<Compared, String> {
    let root = &ctx.scope.root;
    if let Some(run) = ctx.store.scan_run(ctx.scan).ok().flatten() {
        let recorded = std::fs::canonicalize(&run.scope.root).unwrap_or_else(|_| run.scope.root.clone());
        if recorded != *root {
            return Err(format!("the scan was made of {}, not of {}", run.scope.root.display(), root.display()));
        }
    }
    let inventory = ctx.store.inventory(ctx.scan).ok().flatten().ok_or_else(|| "the scan has no source inventory".to_string())?;
    let mut bytes = 0u64;
    for path in &inventory.sources {
        match std::fs::metadata(root.join(path)) {
            Ok(m) => bytes += m.len(),
            Err(_) => return Err(format!("{} is not in {}, and the scan read it", path.display(), root.display())),
        }
    }
    // The facts cover the whole tree, whatever the scan targeted, and every container copies it.
    let whole = || ngnomes_orchestrator::inventory::whole_tree(&ctx.scope).map_err(|e| e.to_string());
    match ngnomes_orchestrator::inventory::held(&ctx.scope, &inventory, Some(&ctx.config.data_dir_for(root)))? {
        Some(ngnomes_orchestrator::inventory::Held::Files { files }) => return Ok(Compared::Files { files }),
        Some(ngnomes_orchestrator::inventory::Held::Sources { sources }) => return Ok(Compared::Digests { sources }),
        None => {}
    }
    if bytes != inventory.total_bytes {
        return Err(format!("the {} source(s) the scan read hold {bytes} bytes in {}, and {} when it read them: the tree has changed", inventory.sources.len(), root.display(), inventory.total_bytes));
    }
    let stored: Vec<_> = ctx.store.functions(ctx.scan).map_err(|e| format!("the scan's facts could not be read: {e}"))?.into_iter().filter(|f| !f.body_hash.is_empty()).collect();
    if stored.is_empty() {
        return Err("the scan's inventory was written before the digests of its sources were kept, and the scan holds no facts to read them by: nothing shows that this is the tree it read".into());
    }
    // What lies between the functions is in no body: the whole content of
    // every file a stored record holds a digest of. The tree hash the
    // semantics, the test conventions and the guidelines were cached by
    // covers the sources and build files the inventory lists, and a
    // briefing holds its own file's.
    let mut files = 0;
    let tree_hash = [ctx.store.semantics(ctx.scan).ok().flatten().map(|s| s.tree_hash), ctx.store.test_conventions(ctx.scan).ok().flatten().map(|t| t.tree_hash), ctx.store.guidelines(ctx.scan).ok().flatten().map(|g| g.tree_hash)].into_iter().flatten().find(|h| !h.is_empty());
    if let Some(recorded) = &tree_hash {
        if ngnomes_guidelines::tree_hash(root, &inventory) != *recorded {
            return Err(format!("the sources and build files the scan's inventory lists do not hold, in {}, what the scan read: their tree hash differs from the one its records were made for", root.display()));
        }
        files += inventory.sources.len() + inventory.build_files.len();
    }
    let mut briefed: Vec<(std::path::PathBuf, String)> = ctx.store.units(ctx.scan).unwrap_or_default().into_iter().filter(|u| !u.file_hash.is_empty()).map(|u| (u.location.file, u.file_hash)).collect();
    briefed.sort();
    briefed.dedup();
    for (file, recorded) in &briefed {
        match std::fs::read(root.join(file)) {
            Ok(b) if sha256(&b) == *recorded => {}
            Ok(_) => return Err(format!("{} in {} does not hold what the scan read: its digest differs from the one its briefing recorded", file.display(), root.display())),
            Err(_) => return Err(format!("{} is not in {}, and the scan read it", file.display(), root.display())),
        }
    }
    let covered: std::collections::HashSet<&std::path::PathBuf> = briefed.iter().map(|(f, _)| f).chain(if tree_hash.is_some() { inventory.sources.iter().chain(inventory.build_files.iter()).collect::<Vec<_>>() } else { vec![] }).collect();
    files = files.max(covered.len());
    if covered.is_empty() {
        return Err("the scan's inventory was written before the digests of its sources were kept, and no record of the scan holds the digest of a file whole: the functions alone cannot show what lies between them".into());
    }
    // Read every source of the tree again, as the facts were read.
    let tree = whole()?;
    let facts = ngnomes_analysis::extract_raw(root, &tree).map_err(|e| format!("the tree's functions could not be read again: {e}"))?;
    let now: HashMap<Uuid, &ngnomes_core::domain::FunctionRecord> = facts.functions.iter().map(|f| (f.id, f)).collect();
    let mut lines: HashMap<std::path::PathBuf, Vec<String>> = HashMap::new();
    for f in &stored {
        let at = format!("{}() at {}:{}", f.name, f.file.display(), f.line_start);
        // Facts stored before a function's id was its place carry ids of
        // their own: such a record is found by its place.
        match now.get(&f.id).or_else(|| now.get(&ngnomes_analysis::function_id(&f.file, &f.name, f.line_start))) {
            Some(n) if n.body_hash != f.body_hash => return Err(format!("{at} does not hold what the scan read: its body differs from the one the facts recorded")),
            // A signature the facts recorded whole: its return type and its parameters are no body's.
            Some(n) if balanced(&f.signature) && squeezed(&n.signature) != squeezed(&f.signature) => return Err(format!("{at} does not hold what the scan read: its signature differs from the one the facts recorded")),
            Some(_) => {}
            None => {
                // A definition the facts took from clang alone: its body is its lines.
                let text = lines.entry(f.file.clone()).or_insert_with(|| std::fs::read_to_string(root.join(&f.file)).map(|s| s.lines().map(String::from).collect()).unwrap_or_default());
                let body = text.iter().skip(f.line_start.saturating_sub(1) as usize).take((f.line_end.saturating_sub(f.line_start) + 1) as usize).cloned().collect::<Vec<_>>().join("\n");
                if sha256(body.as_bytes()) != f.body_hash {
                    return Err(format!("{at}, as the scan's facts recorded it, is not in {}: the tree has changed", root.display()));
                }
            }
        }
    }
    let unread = tree.sources.iter().filter(|p| !covered.contains(p)).count();
    Ok(Compared::Bodies { functions: stored.len(), files, unread })
}

/// A declarator's text without the blanks between its words: how a line
/// break or an indent spells it says nothing of its types.
fn squeezed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether a signature's parentheses close: one recorded in part (cut at
/// its first line) says nothing of its last parameters.
fn balanced(text: &str) -> bool {
    let (opens, closes) = (text.matches('(').count(), text.matches(')').count());
    opens > 0 && opens == closes
}

/// Every cluster of the scan with a matched reproducer whose sanitizer
/// image exists, as the replay the patch layer would be handed: its
/// reproducers with their files and commands, the variant's build plan
/// and run settings. What a patch needs beyond a replay (semantics, test
/// conventions, the suite, the lint) is left empty.
pub async fn replays(ctx: &LayerContext) -> Result<Vec<Arc<ClusterJob>>> {
    let candidates: HashMap<Uuid, VulnerabilityCandidate> = ctx.store.candidates(ctx.scan)?.into_iter().map(|c| (c.id, c)).collect();
    let reproducers = ctx.store.reproducers(ctx.scan)?;
    let inventory = Arc::new(ctx.store.inventory(ctx.scan)?.ok_or_else(|| Error::Other("no source inventory for this scan".into()))?);
    let key = ngnomes_build::project_key(&ctx.scope.root, &inventory, &ngnomes_build::layer::env_fingerprint(&ctx.config.sandbox))?;
    let profile = ctx.store.build_profile(&key)?.filter(|p| p.validated).ok_or_else(|| Error::Other("no validated build profile for this tree".into()))?;
    let graph = Arc::new(ngnomes_discovery::graph::Graph::load(ctx)?);
    // The scan's releasing functions and their roles: a patch that takes one of their calls away answers for the block.
    let releases = Arc::new(crate::tools::releases_of(ctx.store.api_roles(ctx.scan).unwrap_or_default()));
    let sources = Arc::new(ngnomes_context::sources::SourceCache::new(ctx.scope.root.clone()));
    let kinds: HashMap<String, String> = ctx.store.artifacts(ctx.scan).ok().unwrap_or_default().into_iter().map(|a| (a.id, a.kind)).collect();
    let coverage = ctx.config.reproduction.coverage;
    let mut jobs = Vec::new();
    for cl in ctx.store.clusters(ctx.scan)? {
        let mine: Vec<Reproducer> = reproducers.iter().filter(|r| r.cluster == Some(cl.id) && r.reproduced() && crate::commands(r).is_some()).cloned().collect();
        // The candidate a reproducer matched for says which build it ran in.
        let Some(rep) = mine.iter().find_map(|r| candidates.get(&r.candidate)).or_else(|| candidates.get(&cl.representative)).cloned() else { continue };
        if mine.is_empty() {
            continue;
        }
        let variant = Variant::for_family(rep.family);
        let Some(image) = profile.sanitized_images.get(variant.name()).cloned() else { continue };
        // An image kept without coverage notes cannot say what a run reached.
        let coverage = coverage && ngnomes_repro::sanitize::image_has_coverage(&profile, variant);
        let plan = ngnomes_repro::sanitize::plan(&profile, variant, coverage);
        let settings = crate::tools::run_settings(ctx, variant, coverage, ngnomes_repro::sanitize::BuildDirs::of(&profile, &plan));
        let mut infos = Vec::new();
        for r in mine {
            let Some((build, run)) = crate::commands(&r) else { continue };
            let cand = candidates.get(&r.candidate).cloned().unwrap_or_else(|| rep.clone());
            // "Still fires" and "silenced" mean what they mean in Layer 4
            // and the patch layer: a replay of a campaign's input is placed
            // by the own-place rule.
            let target = Arc::new(ngnomes_repro::agent::target_for(&graph, &sources, &cand, variant).for_record(&r));
            let observe = r.observation.as_ref().map(ngnomes_repro::observe::Plan::of);
            infos.push(ReproInfo { files: crate::reproducer_files(ctx, &kinds, &r), report: crate::sanitizer_report(ctx, &kinds, &r), peer: r.peer.clone(), repro: r, build, run, target, observe });
        }
        let defect_files = vec![rep.primary_location.file.to_string_lossy().into_owned()];
        jobs.push(Arc::new(ClusterJob {
            cluster: cl,
            candidate: rep,
            functions: Arc::new(graph.functions.clone()),
            releases: Arc::clone(&releases),
            reproducers: infos,
            variant,
            image,
            plan,
            profile: profile.clone(),
            inventory: Arc::clone(&inventory),
            semantics: Default::default(),
            tests: Default::default(),
            paths: Default::default(),
            suite: Default::default(),
            guidelines: Default::default(),
            lint: Default::default(),
            lint_timeout_secs: 0,
            taken: Default::default(),
            prior: None,
            require_tests: false,
            defect_files,
            hang: false,
            settings,
            // The tree is rebuilt with the image's sanitizer build's
            // commands: never cut shorter than either layer's build of it.
            build_timeout_secs: ctx.config.reproduction.sanitizer_build_timeout_secs.max(ctx.config.patch.build_timeout_secs),
            test_timeout_secs: ctx.config.build.test_timeout_secs,
        }));
    }
    Ok(jobs)
}

/// What a reproducer did when it was run again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Its predicted signal came, in the predicted place: on the tree as
    /// scanned, on every replay.
    Fires,
    /// It built and ran, and the predicted signal did not come, on every
    /// replay.
    Silent,
    /// It did not build, its binary did not run, it ran out of time
    /// without predicting a hang, it did not end on its own (its own bound
    /// or a signal no report names ended it), or the state it watches for
    /// could not be observed: that says nothing either way. A reproducer
    /// that never finished is no evidence that the fix removed its defect.
    /// So is a
    /// record whose files and commands do not rebuild its reproducer on
    /// their own (`Reproducer::not_self_contained`), and it is not run.
    CouldNotRun,
    /// On the tree as scanned its signal came on some replays and not on
    /// others, or the reproduction layer found that it did not repeat
    /// (`Reproducer::flaky`, and then it is not run): it says nothing
    /// either way, and nothing can silence it.
    Intermittent,
}

/// One reproducer on one tree.
#[derive(Debug, Clone, Serialize)]
pub struct Replayed {
    pub reproducer: Uuid,
    pub cluster: Uuid,
    pub state: State,
    /// The landmark lines of the defect executed, read on the tree the
    /// run was on: with a fix in, the lines are moved through its hunks,
    /// and a line it rewrote is the lines it wrote in its place. `None`:
    /// no coverage dump said (a signal's frame shows the function ran, not
    /// its lines), or the fix deleted every landmark line. A fix that
    /// returns before the defect's lines leaves them unreached, and so does
    /// any other change that closes the path the reproducer takes: silence
    /// with the lines unreached does not say which. Of a silent reproducer,
    /// true only when every replay showed them run.
    pub landmarks_reached: Option<bool>,
    /// What each replay showed, in order; `state` is read from them.
    pub replays: Vec<State>,
}

/// The scan's reproducers on a tree with some changes in.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Checked {
    /// The changed files were written over the ones the scan saw.
    pub applies: bool,
    pub compiles: bool,
    pub runs: Vec<Replayed>,
    pub report: String,
}

/// What a fix did to the reproducers that fire without it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Verdict {
    /// Fire on the scanned tree, silent with the fix in, the defect's
    /// lines still run: they reproduce what the fix removes.
    pub silenced: Vec<Uuid>,
    /// Silent with the fix in, and nothing shows the defect's lines still
    /// run: they no longer do, or there was no coverage to say.
    pub silent_unreached: Vec<Uuid>,
    /// Fire with the fix in as well: they reproduce something else.
    pub still: Vec<Uuid>,
    /// Fire on the scanned tree and could not be run with the fix in, or,
    /// for a stacked fix, with the earlier fixes beneath it in: that says
    /// nothing of this fix.
    pub could_not_run: Vec<Uuid>,
    /// For a stacked fix: fire on the scanned tree and are silent with the
    /// earlier fixes beneath it in already. What silences them is theirs,
    /// not this fix's.
    pub earlier: Vec<Uuid>,
}

/// Read a fix against the control. Only a reproducer that fires on the
/// scanned tree today can be silenced: one that has stopped firing for a
/// reason of its own (it was flaky, it leaned on timing) would otherwise
/// count for every fix it is put against. Each run is read for itself: a
/// sanitizer image whose build failed with the fix in leaves its own runs
/// unable to run, not the other images' runs.
pub fn verdict(control: &Checked, fixed: &Checked) -> Verdict {
    let mut v = Verdict::default();
    for live in control.runs.iter().filter(|r| r.state == State::Fires) {
        let Some(now) = fixed.runs.iter().find(|r| r.reproducer == live.reproducer) else { continue };
        match (now.state, now.landmarks_reached) {
            (State::CouldNotRun | State::Intermittent, _) => v.could_not_run.push(live.reproducer),
            (State::Fires, _) => v.still.push(live.reproducer),
            (State::Silent, Some(true)) => v.silenced.push(live.reproducer),
            (State::Silent, _) => v.silent_unreached.push(live.reproducer),
        }
    }
    v
}

/// Read a fix that applies only on top of earlier fixes (its base, in
/// `base`) against the control. A reproducer counts for it only when it
/// still fires with the base in: one silent then is the earlier fixes'
/// (`earlier`), and one that could not be run then says nothing of this
/// fix (`could_not_run`). A base that did not apply or build is no base:
/// the caller records the case as not checked.
pub fn stacked_verdict(control: &Checked, base: &Checked, fixed: &Checked) -> Verdict {
    let before = verdict(control, base);
    let now = verdict(control, fixed);
    let live = |id: &Uuid| before.still.contains(id);
    let mut could_not_run = before.could_not_run.clone();
    could_not_run.extend(now.could_not_run.iter().filter(|id| live(id)));
    Verdict {
        silenced: now.silenced.into_iter().filter(live).collect(),
        silent_unreached: now.silent_unreached.into_iter().filter(live).collect(),
        still: now.still.into_iter().filter(live).collect(),
        could_not_run,
        earlier: before.silenced.into_iter().chain(before.silent_unreached).collect(),
    }
}

/// The replays of the reproducers that fire on the tree as scanned, for
/// the fixes: one that does not fire there counts for no fix.
pub fn firing(jobs: &[Arc<ClusterJob>], control: &Checked) -> Vec<Arc<ClusterJob>> {
    let live: Vec<Uuid> = control.runs.iter().filter(|r| r.state == State::Fires).map(|r| r.reproducer).collect();
    jobs.iter()
        .filter_map(|job| {
            let mut kept = (**job).clone();
            kept.reproducers.retain(|r| live.contains(&r.repro.id));
            (!kept.reproducers.is_empty()).then(|| Arc::new(kept))
        })
        .collect()
}

/// A container for replays, of the image a cluster's reproducers were
/// made in, network-less. It is created under the limits the image's
/// sanitizer build was made under, the sandbox's own, since the tree is
/// built in it first (with a fix in, or as scanned): a build under a
/// reproducer's limits can run out of memory or processes, and then
/// nothing in the container can be run (`run_limits` hold the runs).
async fn container(ctx: &LayerContext, job: &ClusterJob) -> Result<Arc<dyn Sandbox>> {
    ctx.sandboxes.create(&SandboxSpec::new(ctx.scope.root.clone(), Some(job.image.clone()), false, "upstream-check")).await
}

/// The limits the replays are held to once the tree is built: those the
/// reproducers were made under (the reproduction layer's, not the patch
/// layer's), so a signal that depends on memory or on the schedule is read
/// as it was when the reproducer was accepted.
pub fn run_limits(ctx: &LayerContext) -> ResourceLimits {
    let r = &ctx.config.reproduction;
    ResourceLimits { memory: r.memory.clone(), cpus: r.cpus, pids_limit: r.pids_limit }
}

/// What a replay of one record showed, as a state. A run that did not end
/// on its own (`RunRecord::unfinished`: its own bound, a signal no report
/// names, no exit status) never finished, whatever ended it, as one the
/// harness's limit ended did not.
fn state_of(record: &ngnomes_core::domain::RunRecord) -> State {
    let unobserved = record.observation.as_ref().is_some_and(|o| o.status == ngnomes_core::domain::ObservationStatus::Unobserved);
    let ran_out = (record.outcome == ngnomes_core::domain::ReproOutcome::HangTimeout || record.unfinished.is_some()) && !record.matched_expected;
    if record.executions == 0 || matches!(record.exit_code, Some(126) | Some(127)) || unobserved || ran_out {
        State::CouldNotRun
    } else if record.matched_expected {
        State::Fires
    } else {
        State::Silent
    }
}

/// What a reproducer's replays add up to. On the tree as scanned (the
/// control, every replay made): it fires only if it fired every time, is
/// silent only if it was silent every time, could not run if any replay
/// could not, and is intermittent otherwise. With a change in (replays
/// made while it stays silent): a replay that fired makes it still fire,
/// one that could not run says nothing, and it is silent only if it was
/// silent every time.
fn combined(control: bool, replays: &[State]) -> State {
    let any = |s: State| replays.contains(&s);
    if replays.is_empty() || any(State::CouldNotRun) {
        State::CouldNotRun
    } else if control && any(State::Fires) && any(State::Silent) {
        State::Intermittent
    } else if any(State::Fires) {
        State::Fires
    } else {
        State::Silent
    }
}

/// Where a line of a file before a diff is after it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Moved {
    To(u32),
    /// The diff rewrote it: the lines it wrote in its place.
    Replaced(Vec<u32>),
    /// The diff deleted it outright; the line that follows it is `at`.
    Gone { at: u32 },
}

/// Follow a line of `file` through a unified diff. The diff is read by
/// its hunks' counters (`tools::read_hunks`), and only the hunks of the
/// file of that path: both paths are relative to the tree. The way back
/// is `tools::line_before`.
fn moved(diff: &str, file: &str, line: u32) -> Moved {
    use crate::tools::{read_hunks, Body, Hunks};
    // The file's hunk lines in order: hunk, kind, number before and after.
    let mut seen: Vec<(usize, Body, u32, u32)> = Vec::new();
    let (mut ours, mut hunk) = (false, 0usize);
    read_hunks(diff, |e| match e {
        Hunks::File(path) => ours = path == file,
        Hunks::Hunk => hunk += 1,
        Hunks::Line(kind, old, new, _) if ours => seen.push((hunk, kind, old, new)),
        Hunks::Line(..) => {}
    });
    // The numbers of the next line before and after the diff, once the
    // hunk lines above `line` are read.
    let (mut old_next, mut new_next) = (0u32, 0u32);
    for (k, &(h, kind, old, new)) in seen.iter().enumerate() {
        match kind {
            Body::Context if old == line => return Moved::To(new),
            Body::Removed if old == line => {
                // A rewrite is a run of removed lines and the lines added right after it.
                let end = seen[k..].iter().position(|s| s.0 != h || s.1 != Body::Removed).map_or(seen.len(), |p| k + p);
                let wrote: Vec<u32> = seen[end..].iter().take_while(|s| s.0 == h && s.1 == Body::Added).map(|s| s.3).collect();
                return if wrote.is_empty() { Moved::Gone { at: new } } else { Moved::Replaced(wrote) };
            }
            // Below `line`; an added line is put before the line its first number names.
            _ if old > line => break,
            Body::Context => (old_next, new_next) = (old + 1, new + 1),
            Body::Removed => (old_next, new_next) = (old + 1, new),
            Body::Added => (old_next, new_next) = (old, new + 1),
        }
    }
    Moved::To((i64::from(line) + i64::from(new_next) - i64::from(old_next)).max(1) as u32)
}

/// A replay whose targets are read on the tree with the fix in
/// (`moved_target`), and whether the fix deleted every landmark line of
/// each (nothing is then known of them). The patch layer keeps the scanned
/// tree's landmark lines for its path criterion: there a check inserted
/// just before the faulty line would read as that line no longer running,
/// and refuse a common correct patch. The lines its judge places a report
/// by it moves through its patch as these are (`moved_ties`).
fn moved_job(job: &ClusterJob, diff: &str) -> (ClusterJob, Vec<bool>) {
    let mut moved_job = job.clone();
    let mut gone = Vec::new();
    for r in &mut moved_job.reproducers {
        let (target, lost) = moved_target(&r.target, diff);
        gone.push(lost);
        r.target = Arc::new(target);
        // An observed state's window is read on the tree with the fix in too.
        r.observe = r.observe.as_ref().map(|p| p.moved(|file, line| moved_lines(diff, file, line)));
    }
    (moved_job, gone)
}


/// A target read on the tree with the fix in: its function's range and its
/// landmark lines moved through the fix's hunks, and so are the lines that
/// tie a report to the candidate (`moved_ties`). Says too whether the fix
/// deleted every landmark line.
fn moved_target(t: &ngnomes_repro::tools::Target, diff: &str) -> (ngnomes_repro::tools::Target, bool) {
    let landmarks: Vec<u32> = t.landmark_lines.iter().flat_map(|l| moved_lines(diff, &t.file, *l)).collect();
    let lost = !t.landmark_lines.is_empty() && landmarks.is_empty();
    let mut target = moved_ties(t, diff);
    target.landmark_lines = landmarks;
    (target, lost)
}

/// A target whose report is judged on the tree with `diff` in, the patch
/// layer's patch or a known fix: the lines of the tree as scanned that
/// place a report by its line move through the diff's hunks, and a line it
/// rewrote is the lines it wrote in its place. That is the function's range
/// (a frame of a static folded into its caller, UBSan's own `file:line`),
/// the range of the function a corrected verdict names, and every line of
/// its `Ties`: its callers' calls of it and uses of what it returned, the
/// lines the verifier quoted, its landmark lines and the releases among
/// them. Its own landmark lines stay as they are: the patch layer reads
/// its path criterion on the scanned tree's lines, and the upstream check
/// moves them itself (`moved_target`).
pub(crate) fn moved_ties(t: &ngnomes_repro::tools::Target, diff: &str) -> ngnomes_repro::tools::Target {
    let range = |file: &str, (from, to): (u32, u32)| {
        let start = match moved(diff, file, from) {
            Moved::To(n) | Moved::Gone { at: n } => n,
            Moved::Replaced(v) => v[0],
        };
        let end = match moved(diff, file, to) {
            Moved::To(n) => n,
            Moved::Replaced(v) => *v.last().unwrap_or(&start),
            Moved::Gone { at } => at.saturating_sub(1),
        };
        (start, end.max(start))
    };
    let placed = |sites: &[(String, u32)]| sites.iter().flat_map(|(f, l)| moved_lines(diff, f, *l).into_iter().map(move |n| (f.clone(), n))).collect::<Vec<_>>();
    let own = |lines: &[u32]| lines.iter().flat_map(|l| moved_lines(diff, &t.file, *l)).collect::<Vec<_>>();
    let mut target = t.clone();
    target.range = range(&t.file, t.range);
    target.ties.calls = placed(&t.ties.calls);
    target.ties.returned = placed(&t.ties.returned);
    target.ties.quoted = placed(&t.ties.quoted);
    target.ties.landmarks = own(&t.ties.landmarks);
    target.ties.releases = own(&t.ties.releases);
    if let Some(c) = target.ties.corrected.as_mut() {
        c.range = range(&c.file, c.range);
    }
    target
}

/// Where a line of `file` stands with `diff` in: the line it moved to, the
/// lines written in its place, or none where the diff deleted it.
pub(crate) fn moved_lines(diff: &str, file: &str, line: u32) -> Vec<u32> {
    match moved(diff, file, line) {
        Moved::To(n) => vec![n],
        Moved::Replaced(v) => v,
        Moved::Gone { .. } => vec![],
    }
}

/// Run every replay on the tree with `changes` in; with none, on the
/// tree as the scan saw it, which is the control every fix is read
/// against. One container per sanitizer image: the plain build is dropped
/// where it is apart, the changes are written and the tree rebuilt once,
/// and the reproducers are replayed in it one at a time, each from an
/// emptied reproducer directory holding its own files alone (each run
/// clears the coverage counters). A reproducer the reproduction layer
/// found did not repeat is not run: it reads intermittent; nor is one
/// whose record does not rebuild it on its own: it reads could not run.
pub async fn check(ctx: &LayerContext, jobs: &[Arc<ClusterJob>], changes: &[FileChange]) -> Result<Checked> {
    // The runs' logs go to a store of their own, dropped with this call.
    let evidence = Evidence { store: Arc::new(ngnomes_store::MemoryStore::new()), scan: ctx.scan, created_by: "upstream-check".into() };
    let mut by_image: BTreeMap<String, Vec<&Arc<ClusterJob>>> = BTreeMap::new();
    for job in jobs {
        by_image.entry(job.image.clone()).or_default().push(job);
    }
    let diff = crate::diff::patch_text(changes);
    let control = changes.is_empty();
    let mut out = Checked { applies: true, compiles: true, ..Default::default() };
    for group in by_image.values() {
        let sb = container(ctx, group[0]).await?;
        let result: Result<()> = async {
            let opts = ExecOptions::timeout(120);
            if let Some(plain) = group[0].plain_dropped() {
                sb.exec(&ngnomes_repro::tools::drop_command(plain), &opts).await?;
            }
            let applies = crate::validate::apply(sb.as_ref(), changes, &mut out.report).await?;
            let (compiles, build_log) = build_variant(sb.as_ref(), group[0]).await?;
            if !compiles {
                out.report.push_str("build failed:\n");
                out.report.push_str(&ngnomes_agent::truncate(&build_log, 4000));
            }
            out.applies &= applies;
            out.compiles &= compiles;
            // Built under a build's limits; replayed under the reproduction's.
            if applies && compiles && !sb.limit(&run_limits(ctx)).await? {
                return Err(Error::Other(format!("the {} sandbox cannot hold the replays to the reproduction layer's limits", sb.backend())));
            }
            for job in group {
                for r in &job.reproducers {
                    let (reproducer, cluster) = (r.repro.id, job.cluster.id);
                    if !(applies && compiles) || r.repro.flaky || r.repro.not_self_contained {
                        let state = if applies && compiles && !r.repro.not_self_contained { State::Intermittent } else { State::CouldNotRun };
                        out.runs.push(Replayed { reproducer, cluster, state, landmarks_reached: None, replays: vec![] });
                        continue;
                    }
                    // This reproducer's files alone, in an emptied directory.
                    sb.exec(&ngnomes_repro::tools::clear_command(), &opts).await?;
                    let mut one = ClusterJob::clone(job);
                    one.reproducers = vec![r.clone()];
                    let scanned = prepare(sb.as_ref(), &one).await?;
                    // The defect's lines as they stand with the fix in.
                    let (mut one, gone) = if control { ((*scanned).clone(), vec![false]) } else { moved_job(&scanned, &diff) };
                    let (mut replays, mut lines) = (Vec::new(), Vec::new());
                    for _ in 0..REPLAYS {
                        let rr = run_in_place(sb.as_ref(), &one, &evidence, 99, &diff).await?;
                        out.report.push_str(&rr.report);
                        let Some(record) = rr.records.first() else { break };
                        let state = state_of(record);
                        replays.push(state);
                        lines.push(crate::tools::landmarks_reached(&one, &one.reproducers[0].target, &record.reachability).filter(|_| !gone[0]));
                        // The next replays run the binary this one built.
                        one.reproducers[0].build = String::new();
                        if !control && state != State::Silent {
                            break;
                        }
                    }
                    let state = combined(control, &replays);
                    let landmarks_reached = match state {
                        State::Silent if lines.iter().all(|l| *l == Some(true)) => Some(true),
                        State::Silent if lines.contains(&Some(false)) => Some(false),
                        State::Silent => None,
                        _ => lines.first().copied().flatten(),
                    };
                    out.runs.push(Replayed { reproducer, cluster, state, landmarks_reached, replays });
                }
            }
            Ok(())
        }
        .await;
        let _ = sb.destroy().await;
        result?;
    }
    Ok(out)
}

/// A known fix, as `scripts/casegen.py fixed` writes one: the files its
/// fix changes, and for a fix that applies only on top of earlier fixes,
/// what those change (`base`).
#[derive(Debug, Clone, Default)]
pub struct KnownFix {
    pub case: String,
    pub changes: Vec<FileChange>,
    pub base: Vec<FileChange>,
}

/// What a known fix did to the reproducers that fire on the tree as
/// scanned (`live`, `firing`), as the record the check writes for its
/// case. A fix that does not apply to the tree, or with nothing firing to
/// put it against, is not checked, and says why. A stacked fix is read
/// with its base in (`stacked_verdict`), and its record holds what the
/// base did; a base that did not apply or build leaves the case
/// unchecked.
pub async fn fix_record(ctx: &LayerContext, live: &[Arc<ClusterJob>], control: &Checked, fix: &KnownFix) -> Result<serde_json::Value> {
    use serde_json::json;
    let unchecked = |why: &str| json!({"case": fix.case, "checked": false, "why": why, "silenced": [], "silent_unreached": [], "still": [], "could_not_run": []});
    if fix.changes.is_empty() {
        return Ok(unchecked("the fix does not apply to the tree as scanned"));
    }
    if live.is_empty() {
        return Ok(unchecked("no reproducer fires on the tree as scanned"));
    }
    let base = if fix.base.is_empty() { None } else { Some(check(ctx, live, &fix.base).await?) };
    let base_record = base.as_ref().map(|b| json!({"applies": b.applies, "compiles": b.compiles, "runs": b.runs}));
    if let Some(b) = base.as_ref().filter(|b| !(b.applies && b.compiles)) {
        let mut rec = unchecked("the earlier fixes beneath it did not apply or build on the tree as scanned");
        rec["base"] = base_record.unwrap_or_default();
        rec["report"] = json!(b.report);
        return Ok(rec);
    }
    let fixed = check(ctx, live, &fix.changes).await?;
    let v = match &base {
        Some(b) => stacked_verdict(control, b, &fixed),
        None => verdict(control, &fixed),
    };
    let mut rec = json!({
        "case": fix.case, "checked": true, "applies": fixed.applies, "compiles": fixed.compiles,
        "silenced": v.silenced, "silent_unreached": v.silent_unreached, "still": v.still, "could_not_run": v.could_not_run, "earlier": v.earlier,
        "runs": fixed.runs, "report": fixed.report,
    });
    if let Some(b) = base_record {
        rec["base"] = b;
    }
    Ok(rec)
}

/// The record a check writes, whole: the control and the fixes read so
/// far, and whether every fix was read.
pub fn check_record(control: &Checked, fixes: &[serde_json::Value], complete: bool) -> serde_json::Value {
    let live: Vec<Uuid> = control.runs.iter().filter(|r| r.state == State::Fires).map(|r| r.reproducer).collect();
    serde_json::json!({"control": {"fires": live, "runs": control.runs}, "fixes": fixes, "complete": complete})
}

/// A known fix as `scripts/casegen.py fixed` writes it.
#[derive(serde::Deserialize)]
struct FixRecord {
    case: String,
    #[serde(default)]
    changes: Vec<ChangeRecord>,
    #[serde(default)]
    base: Vec<ChangeRecord>,
}

#[derive(serde::Deserialize)]
struct ChangeRecord {
    path: String,
    #[serde(default)]
    before: Option<String>,
    after: String,
}

/// The known fixes of a fixes file (`[{"case", "changes": [{"path",
/// "before", "after"}], "base": […]}]`).
pub fn known_fixes(text: &str) -> std::result::Result<Vec<KnownFix>, String> {
    let fixes: Vec<FixRecord> = serde_json::from_str(text).map_err(|e| format!("the fixes could not be read: {e}"))?;
    let changes = |of: &[ChangeRecord]| of.iter().map(|c| FileChange { path: c.path.clone(), before: c.before.clone(), after: c.after.clone() }).collect();
    Ok(fixes.iter().map(|f| KnownFix { case: f.case.clone(), changes: changes(&f.changes), base: changes(&f.base) }).collect())
}

/// Write a check's record whole, beside its place and then into it: a
/// reader never sees half of it, and a check cut short leaves what it had
/// read.
pub fn write_record(out: &std::path::Path, record: &serde_json::Value) -> std::io::Result<()> {
    let aside = out.with_extension("json.part");
    std::fs::write(&aside, serde_json::to_string_pretty(record)?)?;
    std::fs::rename(&aside, out)
}

/// Why the sandbox cannot give the check fresh containers, if it cannot:
/// each fix is written into its container, and the next fix is read in
/// another made from the tree as scanned. With the tree bind-mounted, or
/// with the host backend, a container is the checkout itself: every fix
/// would be written into it and stay there for the fixes after it.
pub fn not_fresh(cfg: &ngnomes_core::config::SandboxConfig) -> Option<String> {
    use ngnomes_core::config::{MountMode, SandboxBackend};
    match (cfg.backend, cfg.mount) {
        (SandboxBackend::Host, _) => Some("the host backend runs in the checkout itself: each fix would be written into it, and every fix after it read on a tree with the earlier ones in".into()),
        (SandboxBackend::Docker, MountMode::Bind) => Some("with `sandbox.mount = \"bind\"` every container holds the checkout itself: each fix would be written into it, and every fix after it read on a tree with the earlier ones in; check with the tree copied into each container (`mount = \"copy\"`)".into()),
        _ => None,
    }
}

/// Remove the record an earlier check left at `out`, and the part of one
/// it was writing: whatever stops the check before its control then leaves
/// no record a reader could take for its own.
pub fn clear_record(out: &std::path::Path) -> std::io::Result<()> {
    for stale in [out.to_path_buf(), out.with_extension("json.part")] {
        match std::fs::remove_file(&stale) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// Why a check of a scan was not made.
#[derive(Debug)]
pub enum NotChecked {
    /// The tree is not the one the scan read: nothing was run.
    Refused(String),
    /// The check could not be made: the record could not be cleared, the
    /// fixes could not be read, or what the control needs is missing.
    Failed(String),
}

/// The whole check of a scan into `out` (`check_all`), from the fixes file
/// at `fixes`, on the tree the scan read (`same_tree`). The record an
/// earlier check left at `out` is removed before anything is read: a check
/// that stops before its control (a tree it refuses, fixes it cannot read,
/// a sandbox it cannot reach, an image that is gone) leaves no record, and
/// none a reader could take for its own. Every record it writes names the
/// binary that made the check (`binary`, from `identity`), so a score of it
/// is held to the check its run was given. Returns how the tree was compared.
pub async fn check_into(ctx: &LayerContext, fixes: &std::path::Path, out: &std::path::Path, binary: &serde_json::Value) -> std::result::Result<Compared, NotChecked> {
    clear_record(out).map_err(|e| NotChecked::Failed(format!("the record an earlier check left at {} could not be removed: {e}", out.display())))?;
    if let Some(why) = not_fresh(&ctx.config.sandbox) {
        return Err(NotChecked::Refused(why));
    }
    let how = same_tree(ctx).map_err(NotChecked::Refused)?;
    eprintln!("{} holds what scan {} read ({how})", ctx.scope.root.display(), ctx.scan);
    let text = std::fs::read_to_string(fixes).map_err(|e| NotChecked::Failed(format!("{} could not be read: {e}", fixes.display())))?;
    let fixes = known_fixes(&text).map_err(NotChecked::Failed)?;
    // The record says how the tree was compared, and whether whole: a
    // reader can tell a check made on a tree compared in part.
    let tree = serde_json::json!({"compared": how.to_string(), "whole": how.whole()});
    check_all(ctx, &fixes, |record| {
        let mut record = record.clone();
        record["tree"] = tree.clone();
        record["binary"] = binary.clone();
        write_record(out, &record)
    })
    .await
    .map_err(|e| NotChecked::Failed(e.to_string()))?;
    Ok(how)
}

/// The whole check of a scan: the control, then every known fix in turn,
/// the record written after the control and after each fix
/// (`write(record)`), so a check cut short leaves what it read. A fix
/// whose check failed in the sandbox (a container that could not be made,
/// a copy that failed) is recorded unchecked with the error, and the
/// check goes on to the next. Returns the control and the records.
pub async fn check_all(ctx: &LayerContext, fixes: &[KnownFix], mut write: impl FnMut(&serde_json::Value) -> std::io::Result<()>) -> Result<(Checked, Vec<serde_json::Value>)> {
    let jobs = replays(ctx).await?;
    let control = check(ctx, &jobs, &[]).await?;
    let count = |state: State| control.runs.iter().filter(|r| r.state == state).count();
    eprintln!(
        "{} cluster(s) with a matched reproducer; on the tree as scanned {} reproducer(s) fire, {} are silent, {} fire only on some replays or did not repeat when they were made, and {} could not be run",
        jobs.len(),
        count(State::Fires),
        count(State::Silent),
        count(State::Intermittent),
        count(State::CouldNotRun)
    );
    let io = |e: std::io::Error| Error::Other(format!("the check's record could not be written: {e}"));
    let mut records = Vec::new();
    write(&check_record(&control, &records, false)).map_err(io)?;
    // Only what fires on the tree as scanned is run with a fix in.
    let live = firing(&jobs, &control);
    for fix in fixes {
        let rec = match fix_record(ctx, &live, &control, fix).await {
            Ok(rec) => rec,
            Err(e) => serde_json::json!({"case": fix.case, "checked": false, "why": "the check could not be made", "error": e.to_string(), "silenced": [], "silent_unreached": [], "still": [], "could_not_run": []}),
        };
        let list = |k: &str| rec[k].as_array().map_or(0, Vec::len);
        if rec["checked"] == true {
            eprintln!("{}: {} silenced, {} silent with the defect's lines not shown to run, {} still firing, {} could not be run, {} silent with the earlier fixes in already{}", fix.case, list("silenced"), list("silent_unreached"), list("still"), list("could_not_run"), list("earlier"), if rec["compiles"] == false { " (the build with the fix in failed)" } else { "" });
        } else {
            eprintln!("{}: not checked: {}{}", fix.case, rec["why"].as_str().unwrap_or("?"), rec["error"].as_str().map(|e| format!(" ({e})")).unwrap_or_default());
        }
        records.push(rec);
        write(&check_record(&control, &records, false)).map_err(io)?;
    }
    write(&check_record(&control, &records, true)).map_err(io)?;
    Ok((control, records))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_names_itself_by_its_hash_and_the_pin_that_lists_it() {
        let dir = std::env::temp_dir().join(format!("ngnomes-identity-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("upstream_check");
        std::fs::write(&exe, b"the check").unwrap();
        let hash = sha256(b"the check");
        let named = identity(&exe);
        assert_eq!((named["sha256"].as_str(), named["pin"].as_str()), (Some(hash.as_str()), Some("unpinned")), "no pin beside it");
        // A pin speaks for the binary only while it lists this file's hash.
        std::fs::write(dir.join("pin.json"), serde_json::json!({"name": "p", "commit": "c", "binaries": {"upstream_check": "another"}}).to_string()).unwrap();
        assert_eq!(identity(&exe)["pin"].as_str(), Some("unpinned"));
        std::fs::write(dir.join("pin.json"), serde_json::json!({"name": "p", "commit": "c", "binaries": {"upstream_check": hash}}).to_string()).unwrap();
        assert_eq!(identity(&exe)["pin"]["commit"].as_str(), Some("c"));
        assert_eq!(identity(&exe)["path"].as_str(), Some(exe.display().to_string().as_str()));
        // A file that cannot be read names no binary.
        assert!(identity(&dir.join("gone"))["sha256"].is_null());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A line of the scanned tree is read on the fixed tree where the fix
    /// put it: moved by the hunks above it, the lines a rewrite wrote in
    /// its place, nowhere when the fix deleted it.
    #[test]
    fn a_line_is_followed_through_the_fix() {
        // Line 9 gets a check before it, line 12 is rewritten, line 14 is deleted, line 30 sits below.
        let diff = "--- a/src/pkt.c\n+++ b/src/pkt.c\n@@ -8,7 +8,8 @@ int pkt_parse(pkt_t *p)\n     if (!ok(n)) return -1;\n+    if (n > 64) return -1;\n     memcpy(p->buf, d, n);\n     p->len = n;\n     x = 1;\n-    y = n;\n+    y = n - 1;\n+    z = n;\n     w = 0;\n-    v = 0;\n@@ -20,0 +22,1 @@\n+    added();\n";
        assert_eq!(moved(diff, "src/pkt.c", 3), Moved::To(3), "above every hunk");
        assert_eq!(moved(diff, "src/pkt.c", 8), Moved::To(8));
        assert_eq!(moved(diff, "src/pkt.c", 9), Moved::To(10), "below the inserted check");
        assert_eq!(moved(diff, "src/pkt.c", 12), Moved::Replaced(vec![13, 14]));
        assert_eq!(moved(diff, "src/pkt.c", 13), Moved::To(15));
        assert_eq!(moved(diff, "src/pkt.c", 14), Moved::Gone { at: 16 });
        assert_eq!(moved(diff, "src/pkt.c", 20), Moved::To(21), "the line a pure addition follows");
        assert_eq!(moved(diff, "src/pkt.c", 30), Moved::To(32), "below both hunks");
        assert_eq!(moved(diff, "src/other.c", 30), Moved::To(30), "another file");
    }

    /// An observed write's window is read on the tree with a fix in: its
    /// lines moved by the hunks above them, a rewritten line read at every
    /// line written in its place, and a deleted one nowhere, which leaves
    /// the window unreadable. A fix that puts the allocation's size on a
    /// line of its own before the call leaves the block made at the second
    /// line written, which is where the window reads it.
    #[test]
    fn a_windows_lines_are_followed_through_the_fix() {
        use ngnomes_core::domain::{BlockWindow, StatePrediction, WatchSide, WatchedObject};
        let diff = "--- a/src/pkt.c\n+++ b/src/pkt.c\n@@ -8,7 +8,8 @@ int pkt_parse(pkt_t *p)\n     if (!ok(n)) return -1;\n+    if (n > 64) return -1;\n     memcpy(p->buf, d, n);\n     p->len = n;\n     x = 1;\n-    y = n;\n+    y = n - 1;\n+    z = n;\n     w = 0;\n-    v = 0;\n";
        assert_eq!(moved_lines(diff, "src/pkt.c", 9), vec![10]);
        assert_eq!(moved_lines(diff, "src/pkt.c", 12), vec![13, 14]);
        assert!(moved_lines(diff, "src/pkt.c", 14).is_empty());
        let plan = |site: u32, line: u32| ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "pkt_parse".into(), object: WatchedObject::Block { allocator: "pool_alloc".into(), size: vec!["n".into()], cursor: "used".into(), base: Some("arena".into()) }, side: WatchSide::After }, control_run: "c".into(), window: Some(BlockWindow { block: 1, site_file: "src/pkt.c".into(), site_line: site, file: "src/pkt.c".into(), line, ..Default::default() }), window_gone: None };
        let moved_plan = plan(8, 9).moved(|file, line| moved_lines(diff, file, line));
        let w = moved_plan.window.clone().unwrap();
        assert_eq!((w.sites(), w.at(), moved_plan.window_gone), (vec![8], vec![10], None));
        let rewritten = plan(12, 9).moved(|file, line| moved_lines(diff, file, line)).window.unwrap();
        assert_eq!((rewritten.sites(), rewritten.at()), (vec![13, 14], vec![10]), "a rewritten site is every line written in its place");
        let gone = plan(8, 14).moved(|file, line| moved_lines(diff, file, line));
        assert!(gone.window_gone.is_some_and(|w| w.contains("src/pkt.c:14")), "a deleted line leaves the window unreadable");
        // The allocation's size put on a line of its own: the call is on the
        // second line written in the allocation's place.
        let sized = "--- a/src/x.c\n+++ b/src/x.c\n@@ -8,3 +8,4 @@ char *copy_name(const char *s, size_t len)\n {\n-    char *d = pool_alloc(len);\n+    size_t need = len + 1;\n+    char *d = pool_alloc(need);\n     memcpy(d, s, len);\n";
        let window = |site: u32, line: u32| ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "copy_name".into(), object: WatchedObject::Block { allocator: "pool_alloc".into(), size: vec!["n".into()], cursor: "used".into(), base: Some("arena".into()) }, side: WatchSide::After }, control_run: "c".into(), window: Some(BlockWindow { block: 1, site_file: "src/x.c".into(), site_line: site, file: "src/x.c".into(), line, ..Default::default() }), window_gone: None };
        let w = window(9, 10).moved(|file, line| moved_lines(sized, file, line)).window.unwrap();
        assert!(w.sites().contains(&10) && w.at() == vec![11], "{w:?}");
    }

    /// A target read on the tree with a fix in carries every line that
    /// places a report through the fix's hunks: its range and landmarks,
    /// and the lines that tie a report to it (a caller's call of it, a use
    /// of what it returned, the range of the function a corrected verdict
    /// names). A line the fix deleted ties nothing.
    #[test]
    fn a_targets_ties_are_followed_through_the_fix() {
        use ngnomes_repro::tools::{Place, Site, Target, Ties};
        let diff = "--- a/src/pkt.c\n+++ b/src/pkt.c\n@@ -8,7 +8,8 @@ int pkt_parse(pkt_t *p)\n     if (!ok(n)) return -1;\n+    if (n > 64) return -1;\n     memcpy(p->buf, d, n);\n     p->len = n;\n     x = 1;\n-    y = n;\n+    y = n - 1;\n+    z = n;\n     w = 0;\n-    v = 0;\n@@ -20,0 +22,1 @@\n+    added();\n";
        let ties = Ties {
            calls: vec![("src/pkt.c".into(), 9), ("src/other.c".into(), 9)],
            returned: vec![("src/pkt.c".into(), 14), ("src/pkt.c".into(), 30)],
            quoted: vec![("src/pkt.c".into(), 9), ("src/pkt.c".into(), 14)],
            landmarks: vec![12],
            releases: vec![12],
            corrected: Some(Site { function: "pkt_check".into(), file: "src/pkt.c".into(), range: (20, 30) }),
            ..Default::default()
        };
        use ngnomes_core::domain::{now, CodeLocation, CweFamily, ExpectedSignal, Severity, VulnerabilityCandidate};
        let candidate = VulnerabilityCandidate {
            id: uuid::Uuid::new_v4(), title: "t".into(), cwe: None, family: CweFamily::Spatial, severity: Severity::High,
            primary_location: CodeLocation { file: "src/pkt.c".into(), line_start: 7, line_end: 14 }, function: None, function_name: "pkt_parse".into(),
            landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![],
            supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: None, priority: 1, triage: None, trigger: Default::default(), created_at: now(),
        };
        let t = Target { candidate, file: "src/pkt.c".into(), function: "pkt_parse".into(), range: (7, 14), landmark_lines: vec![12], scope_functions: vec![], place: Place::Path, record_use: None, variant: ngnomes_repro::sanitize::Variant::AddressUndefined, facts: Default::default(), ties };
        let (moved, lost) = moved_target(&t, diff);
        assert_eq!((moved.range, moved.landmark_lines.clone(), lost), ((7, 15), vec![13, 14], false));
        assert_eq!(moved.ties.calls, vec![("src/pkt.c".to_string(), 10), ("src/other.c".to_string(), 9)]);
        assert_eq!(moved.ties.returned, vec![("src/pkt.c".to_string(), 32)], "the deleted line ties nothing");
        assert_eq!(moved.ties.quoted, vec![("src/pkt.c".to_string(), 10)], "a lock line the verifier quoted, and one the fix deleted");
        assert_eq!((moved.ties.landmarks.clone(), moved.ties.releases.clone()), (vec![13, 14], vec![13, 14]));
        assert_eq!(moved.ties.corrected.map(|c| c.range), Some((21, 32)));
        // The patch layer moves the ties alone: its path criterion reads the scanned tree's landmark lines.
        let tied = moved_ties(&t, diff);
        assert_eq!((tied.landmark_lines, tied.range, tied.ties.landmarks), (vec![12], (7, 15), vec![13, 14]));
    }

    /// The patch layer reads a line of the patched tree back to the tree as
    /// scanned (`tools::line_before`) from the same hunks: every line that
    /// moved comes back to where it was, and a line the fix wrote, alone or
    /// in place of another, stood nowhere.
    #[test]
    fn a_line_read_back_through_the_fix_is_where_it_was() {
        use crate::tools::line_before;
        let diff = "--- a/src/pkt.c\n+++ b/src/pkt.c\n@@ -8,7 +8,8 @@ int pkt_parse(pkt_t *p)\n     if (!ok(n)) return -1;\n+    if (n > 64) return -1;\n     memcpy(p->buf, d, n);\n     p->len = n;\n     x = 1;\n-    y = n;\n+    y = n - 1;\n+    z = n;\n     w = 0;\n-    v = 0;\n@@ -20,0 +22,1 @@\n+    added();\n";
        let mut wrote = Vec::new();
        for line in 1..=40 {
            match moved(diff, "src/pkt.c", line) {
                Moved::To(n) => assert_eq!(line_before(diff, "src/pkt.c", n), Some(line), "line {line}, now {n}"),
                Moved::Replaced(v) => wrote.extend(v),
                Moved::Gone { .. } => {}
            }
        }
        wrote.extend([9, 22]);
        for n in wrote {
            assert_eq!(line_before(diff, "src/pkt.c", n), None, "line {n} of the fixed tree is the fix's");
        }
        assert_eq!(line_before(diff, "src/other.c", 30), Some(30), "another file");
    }

    /// A diff is read by its hunks' counters and its paths exactly: a
    /// file of the same name in another directory is another file, a
    /// hunk that ends in deletions does not run on into the next file's
    /// headers, and an added line that begins `++ ` is a line.
    #[test]
    fn a_line_is_followed_through_its_own_file_only() {
        use crate::diff::{patch_text, FileChange};
        let lines = |n: u32, tag: &str| (1..=n).map(|i| format!("{tag} line {i}\n")).collect::<String>();
        let change = |path: &str, before: String, after: String| FileChange { path: path.into(), before: Some(before), after };
        // Five lines put at the top of lib/xinclude.c; a check before line 20 of xinclude.c.
        let (top, lib) = (lines(40, "top"), lines(40, "lib"));
        let mut changes = vec![change("lib/xinclude.c", lib.clone(), format!("{}{lib}", lines(5, "new"))), change("xinclude.c", top.clone(), top.replacen("top line 20\n", "check;\ntop line 20\n", 1))];
        for _ in 0..2 {
            let diff = patch_text(&changes);
            assert_eq!((moved(&diff, "xinclude.c", 3), moved(&diff, "xinclude.c", 28)), (Moved::To(3), Moved::To(29)), "{diff}");
            changes.reverse();
        }
        // a.c loses its last two lines; b.c follows in the same diff.
        let b = lines(5, "b");
        let diff = patch_text(&[change("a.c", lines(12, "a"), lines(10, "a")), change("b.c", b.clone(), b.replacen("b line 3\n", "b line 3x\n", 1))]);
        assert_eq!((moved(&diff, "a.c", 11), moved(&diff, "a.c", 12)), (Moved::Gone { at: 11 }, Moved::Gone { at: 11 }), "{diff}");
        // An added line whose text begins `++ `, then another hunk below it.
        let c = lines(40, "c");
        let diff = patch_text(&[change("c.c", c.clone(), c.replacen("c line 10\n", "c line 10\n++ counter;\n", 1).replacen("c line 30\n", "c line 30\nextra;\n", 1))]);
        assert_eq!(moved(&diff, "c.c", 35), Moved::To(37), "{diff}");
    }

    /// Each run is read for itself: an image whose build failed leaves
    /// only its own runs unable to run. A silent run counts as silenced
    /// only when its landmark lines are shown to run.
    #[test]
    fn each_run_is_read_for_itself() {
        let (a, b, c, d) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let run = |reproducer: Uuid, state: State, landmarks_reached: Option<bool>| Replayed { reproducer, cluster: Uuid::nil(), state, landmarks_reached, replays: vec![state] };
        let control = Checked { applies: true, compiles: true, runs: [a, b, c, d].iter().map(|id| run(*id, State::Fires, Some(true))).collect(), report: String::new() };
        let fixed = Checked { applies: true, compiles: false, runs: vec![run(a, State::Silent, Some(true)), run(b, State::CouldNotRun, None), run(c, State::Silent, None), run(d, State::Silent, Some(false))], report: String::new() };
        let v = verdict(&control, &fixed);
        assert_eq!((v.silenced, v.could_not_run, v.silent_unreached, v.still), (vec![a], vec![b], vec![c, d], vec![]));
    }

    /// A stacked fix is read against the tree with its base in: a
    /// reproducer counts for it only when it still fires with the base in.
    /// One silent with the base in is the earlier fixes', and one that
    /// could not be run with the base in says nothing of this fix, whatever
    /// the fix did to it.
    #[test]
    fn a_stacked_fix_counts_only_what_still_fires_with_its_base_in() {
        let ids: Vec<Uuid> = (0..6).map(|_| Uuid::new_v4()).collect();
        let run = |reproducer: Uuid, state: State| Replayed { reproducer, cluster: Uuid::nil(), state, landmarks_reached: Some(true), replays: vec![state] };
        let tree = |states: &[State]| Checked { applies: true, compiles: true, runs: ids.iter().zip(states).map(|(id, s)| run(*id, *s)).collect(), report: String::new() };
        let control = tree(&[State::Fires; 6]);
        use State::*;
        // 0 fires with the base and is silenced by the fix; 1 the base already silences; 2 could not run with the
        // base in and is silent with the fix; 3 fires through both; 4 fires with the base and could not run with
        // the fix; 5 is intermittent with the base in.
        let base = tree(&[Fires, Silent, CouldNotRun, Fires, Fires, Intermittent]);
        let fixed = tree(&[Silent, Silent, Silent, Fires, CouldNotRun, Silent]);
        let v = stacked_verdict(&control, &base, &fixed);
        assert_eq!(v.silenced, vec![ids[0]]);
        assert_eq!(v.earlier, vec![ids[1]]);
        assert_eq!(v.still, vec![ids[3]]);
        assert_eq!(v.could_not_run, vec![ids[2], ids[5], ids[4]]);
        assert!(v.silent_unreached.is_empty());
        // Unstacked, the same runs credit 1, 2 and 5 to the fix: the base is what keeps them out.
        assert_eq!(verdict(&control, &fixed).silenced, vec![ids[0], ids[1], ids[2], ids[5]]);
    }

    /// What several replays add up to. On the tree as scanned a reproducer
    /// fires only if it fired every time; with a change in, one that fired
    /// on any replay still fires, and it is silent only if it was silent
    /// every time.
    #[test]
    fn replays_add_up_to_one_state() {
        use State::*;
        assert_eq!(combined(true, &[Fires, Fires, Fires]), Fires);
        assert_eq!(combined(true, &[Fires, Silent, Fires]), Intermittent);
        assert_eq!(combined(true, &[Silent, Silent, Silent]), Silent);
        assert_eq!(combined(true, &[Fires, CouldNotRun, Fires]), CouldNotRun);
        assert_eq!(combined(false, &[Silent, Silent, Fires]), Fires, "one that fires once is not silenced");
        assert_eq!(combined(false, &[Silent, Silent, Silent]), Silent);
        assert_eq!(combined(false, &[Silent, CouldNotRun]), CouldNotRun);
        assert_eq!(combined(false, &[]), CouldNotRun);
    }
}
