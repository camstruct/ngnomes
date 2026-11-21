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

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use ngnomes_core::domain::{Reproducer, VulnerabilityCandidate};
use ngnomes_core::error::{Error, Result};
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::sanitize::Variant;
use ngnomes_repro::tools::Evidence;
use serde::Serialize;
use uuid::Uuid;

use crate::diff::FileChange;
use crate::tools::{build_variant, prepare, run_reproducers, ClusterJob, ReproInfo};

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
    // The scan's releasing functions: a patch that takes one of their calls away answers for the block.
    let releases: Arc<std::collections::BTreeSet<String>> = Arc::new(ctx.store.api_roles(ctx.scan).unwrap_or_default().into_iter().filter(|r| matches!(r.kind, ngnomes_core::domain::RoleKind::Deallocator | ngnomes_core::domain::RoleKind::Clears)).map(|r| r.name).collect());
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
            let target = Arc::new(ngnomes_repro::agent::target_for(&graph, &sources, &cand, variant));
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
            build_timeout_secs: ctx.config.patch.build_timeout_secs,
            test_timeout_secs: ctx.config.build.test_timeout_secs,
        }));
    }
    Ok(jobs)
}

/// What a reproducer did when it was run again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Its predicted signal came, in the predicted place.
    Fires,
    /// It built and ran, and the predicted signal did not come.
    Silent,
    /// It did not build, its binary did not run, or the state it watches
    /// for could not be observed: that says nothing either way.
    CouldNotRun,
}

/// One reproducer on one tree.
#[derive(Debug, Clone, Serialize)]
pub struct Replayed {
    pub reproducer: Uuid,
    pub cluster: Uuid,
    pub state: State,
    /// The landmark lines of the defect executed (`None`: no coverage).
    /// A fix that returns before the defect's lines leaves them
    /// unreached, and so does any other change that closes the path the
    /// reproducer takes: silence with the lines unreached does not say
    /// which.
    pub landmarks_reached: Option<bool>,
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
    /// Silent with the fix in, but the defect's lines no longer run.
    pub silent_unreached: Vec<Uuid>,
    /// Fire with the fix in as well: they reproduce something else.
    pub still: Vec<Uuid>,
    /// Fire on the scanned tree and could not be run with the fix in.
    pub could_not_run: Vec<Uuid>,
}

/// Read a fix against the control. Only a reproducer that fires on the
/// scanned tree today can be silenced: one that has stopped firing for a
/// reason of its own (it was flaky, it leaned on timing) would otherwise
/// count for every fix it is put against.
pub fn verdict(control: &Checked, fixed: &Checked) -> Verdict {
    let mut v = Verdict::default();
    for live in control.runs.iter().filter(|r| r.state == State::Fires) {
        let Some(now) = fixed.runs.iter().find(|r| r.reproducer == live.reproducer) else { continue };
        match (fixed.applies && fixed.compiles, now.state, now.landmarks_reached) {
            (false, _, _) | (true, State::CouldNotRun, _) => v.could_not_run.push(live.reproducer),
            (true, State::Fires, _) => v.still.push(live.reproducer),
            (true, State::Silent, Some(false)) => v.silent_unreached.push(live.reproducer),
            (true, State::Silent, _) => v.silenced.push(live.reproducer),
        }
    }
    v
}

/// Run every replay on the tree with `changes` in; with none, on the
/// tree as the scan saw it, which is the control every fix is read
/// against. One container per sanitizer image: the changes are written
/// and the tree rebuilt once, and the clusters' reproducers are run in
/// it in turn (each run clears the coverage counters and writes its own
/// files).
pub async fn check(ctx: &LayerContext, jobs: &[Arc<ClusterJob>], changes: &[FileChange]) -> Result<Checked> {
    // The runs' logs go to a store of their own, dropped with this call.
    let evidence = Evidence { store: Arc::new(ngnomes_store::MemoryStore::new()), scan: ctx.scan, created_by: "upstream-check".into() };
    let mut by_image: BTreeMap<String, Vec<&Arc<ClusterJob>>> = BTreeMap::new();
    for job in jobs {
        by_image.entry(job.image.clone()).or_default().push(job);
    }
    let diff = crate::diff::patch_text(changes);
    let mut out = Checked { applies: true, compiles: true, ..Default::default() };
    for group in by_image.values() {
        let sb = crate::validate::fresh(ctx, group[0], "upstream").await?;
        let result: Result<()> = async {
            let applies = crate::validate::apply(sb.as_ref(), changes, &mut out.report).await?;
            let (compiles, build_log) = build_variant(sb.as_ref(), group[0]).await?;
            if !compiles {
                out.report.push_str("build failed:\n");
                out.report.push_str(&ngnomes_agent::truncate(&build_log, 4000));
            }
            out.applies &= applies;
            out.compiles &= compiles;
            for job in group {
                if !(applies && compiles) {
                    out.runs.extend(job.reproducers.iter().map(|r| Replayed { reproducer: r.repro.id, cluster: job.cluster.id, state: State::CouldNotRun, landmarks_reached: None }));
                    continue;
                }
                prepare(sb.as_ref(), job).await?;
                let rr = run_reproducers(sb.as_ref(), job, &evidence, 99, &diff).await?;
                out.report.push_str(&rr.report);
                for (r, record) in job.reproducers.iter().zip(&rr.records) {
                    let unobserved = record.observation.as_ref().is_some_and(|o| o.status == ngnomes_core::domain::ObservationStatus::Unobserved);
                    let state = if record.executions == 0 || matches!(record.exit_code, Some(126) | Some(127)) || unobserved {
                        State::CouldNotRun
                    } else if record.matched_expected {
                        State::Fires
                    } else {
                        State::Silent
                    };
                    let reach = &record.reachability;
                    let landmarks_reached = reach.known.then_some(reach.function_reached && (reach.lines_expected.is_empty() || !reach.lines_reached.is_empty()));
                    out.runs.push(Replayed { reproducer: r.repro.id, cluster: job.cluster.id, state, landmarks_reached });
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
