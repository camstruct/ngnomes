//! # ngnomes-patch — Layer 5, root-cause patch + tests
//!
//! See `docs/design.md`, "Layer 5 design note". Once per tree: project
//! semantics (`semantics`), the project's own guidelines and lint
//! (`ngnomes_guidelines`) and its test conventions (`testing`); once per
//! sanitizer variant: how the project's suite runs against the patched
//! build (`suite`) and what its lint reports on the unpatched tree, each
//! measured in the layout of the variant's patch containers
//! (`suite::SuitePlan::plain_dropped`). Per reproduced cluster: root-cause analysis
//! (`rca`), a patch agent in a working container (`tools`, `agent`),
//! acceptance decided by code on fresh containers (`validate`, `screen`,
//! `diff`), and a reflection judge that can only reject (`judge`).
//! Patches stay in the data directory; nothing touches the checkout.

pub mod agent;
pub mod diff;
pub mod judge;
pub mod prompts;
pub mod rca;
pub mod rename;
pub mod screen;
pub mod semantics;
pub mod suite;
pub mod testing;
pub mod tools;
pub mod upstream;
pub mod validate;

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_core::config::{PipelineConfig, SandboxBackend};
use ngnomes_core::domain::{CweFamily, DefectCluster, ExpectedSignal, Reproducer, VulnerabilityCandidate};
use ngnomes_core::error::{Error, Result};
use ngnomes_orchestrator::{Layer, LayerContext, LayerReport};
use ngnomes_repro::sanitize::Variant;
use ngnomes_sandbox::SandboxSpec;
use uuid::Uuid;

use crate::tools::{ClusterJob, ReproInfo};

pub const NAME: &str = "patch";

#[derive(Debug, Default, Clone, Copy)]
pub struct PatchLayer;

impl PatchLayer {
    pub fn new() -> Self {
        Self
    }
}

/// Reproducer files from the artifact store, as they ran: an earlier
/// version stored each source and script with a header before its text
/// (one that pushed a script's `#!` line off the first, and shifted every
/// line a command edits by number), which is taken off
/// (`agent::without_header`). Artifacts of kind `reproducer-source` follow
/// `files` order.
pub(crate) fn reproducer_files(ctx: &LayerContext, kinds: &HashMap<String, String>, r: &Reproducer) -> Vec<(String, String)> {
    let sources: Vec<&String> = r.artifacts.iter().filter(|id| kinds.get(*id).map(|k| k == "reproducer-source").unwrap_or(false)).collect();
    r.files
        .iter()
        .zip(sources.iter())
        .filter_map(|(path, id)| ctx.store.artifact_bytes(ctx.scan, id).ok().flatten().map(|b| (path.clone(), ngnomes_repro::agent::without_header(&String::from_utf8_lossy(&b)))))
        .collect()
}

/// The sanitizer's report of the reproducer's last matched run: for a
/// race, the two access stacks the fix has to bring under one lock.
pub(crate) fn sanitizer_report(ctx: &LayerContext, kinds: &HashMap<String, String>, r: &Reproducer) -> String {
    r.runs
        .iter()
        .rev()
        .filter(|run| run.matched_expected)
        .flat_map(|run| run.artifacts.iter())
        .find(|id| kinds.get(*id).map(|k| k == "sanitizer-report" || k == "observation").unwrap_or(false))
        .and_then(|id| ctx.store.artifact_bytes(ctx.scan, id).ok().flatten())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

/// The matched run's build/run commands: the last matched run that
/// actually built something (a confirmation re-run recorded before it
/// built again has an empty build command and would leave the binary
/// uncompiled on a fresh tree), as `Reproducer::matched_run` picks it.
pub fn commands(r: &Reproducer) -> Option<(String, String)> {
    r.matched_run().map(|x| (x.build_command.clone(), x.run_command.clone()))
}

/// The executions a replay of a reproducer asks for at least: as many as
/// any of its matched runs was allowed or made. A run stops at the first
/// execution that shows its signal, so one that needed several to show it
/// is replayed with as many, never with fewer: fewer could read as silence.
pub fn replay_executions(r: &Reproducer) -> u32 {
    r.runs.iter().filter(|x| x.matched_expected).map(|x| x.repeat.unwrap_or(0).max(x.executions)).max().unwrap_or(0)
}

/// The test files and directories a regression test may land in.
pub fn touched_by_tests(tests: &ngnomes_core::domain::TestConventions) -> Vec<String> {
    tests.suites.iter().flat_map(|s| s.dirs.iter().chain(s.files.iter()).cloned()).collect()
}

#[async_trait]
impl Layer for PatchLayer {
    fn name(&self) -> &str {
        NAME
    }

    fn budget_secs(&self, cfg: &PipelineConfig) -> u64 {
        cfg.budgets.patching.saturating_mul(4)
    }

    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
        let cfg = ctx.config.patch.clone();
        let reproducers = ctx.store.reproducers(ctx.scan)?;
        let clusters = ctx.store.clusters(ctx.scan)?;
        let candidates: HashMap<Uuid, VulnerabilityCandidate> = ctx.store.candidates(ctx.scan)?.into_iter().map(|c| (c.id, c)).collect();
        let stored = ctx.store.patches(ctx.scan)?;
        // A patch the model or a token budget cut short concluded
        // nothing: its cluster is patched again, and the new record takes
        // its place.
        let existing: Vec<Uuid> = stored.iter().filter(|p| !p.was_interrupted()).filter_map(|p| p.cluster).collect();
        let retried = stored.iter().filter(|p| p.was_interrupted()).count();
        // New files the accepted patches create, by owner. Patches written
        // in parallel each take "the next free" test name; the first keeps
        // it and the later ones are written again under free names.
        let mut names: std::collections::BTreeMap<String, Uuid> = Default::default();
        let mut repair: HashMap<Uuid, ngnomes_core::domain::Patch> = HashMap::new();
        for p in stored.iter().filter(|p| p.validation.is_accepted()) {
            let Some(cluster) = p.cluster else { continue };
            for f in tools::created_files(&p.diff) {
                if *names.entry(f).or_insert(cluster) != cluster && cfg.resolve_collisions {
                    repair.insert(cluster, p.clone());
                }
            }
        }
        let taken: tools::Taken = Arc::new(std::sync::Mutex::new(names));
        // Clusters with a reproduced representative, in store order (priority).
        let mut todo: Vec<(DefectCluster, VulnerabilityCandidate, Vec<Reproducer>)> = Vec::new();
        for cl in &clusters {
            if existing.contains(&cl.id) && !repair.contains_key(&cl.id) {
                continue;
            }
            let Some(rep) = candidates.get(&cl.representative) else { continue };
            let mine: Vec<Reproducer> = reproducers.iter().filter(|r| r.cluster == Some(cl.id) && r.reproduced() && commands(r).is_some()).cloned().collect();
            if mine.iter().any(|r| r.candidate == rep.id) {
                todo.push((cl.clone(), rep.clone(), mine));
            }
        }
        if todo.is_empty() {
            return Ok(LayerReport::new(format!("nothing to patch ({} cluster(s), {} reproducer(s), none reproduced for a cluster representative{})", clusters.len(), reproducers.len(), if existing.is_empty() { "" } else { " without a patch already" })));
        }
        if ctx.sandboxes.backend() != SandboxBackend::Docker {
            return Ok(LayerReport::new(format!("skipped: {} cluster(s) to patch but patching requires the Docker sandbox", todo.len())));
        }
        let inventory = Arc::new(ctx.store.inventory(ctx.scan)?.ok_or_else(|| Error::Other("no source inventory for this scan".into()))?);
        let fingerprint = ngnomes_build::layer::env_fingerprint(&ctx.config.sandbox);
        let key = ngnomes_build::project_key(&ctx.scope.root, &inventory, &fingerprint)?;
        let Some(profile) = ctx.store.build_profile(&key)?.filter(|p| p.validated) else {
            return Ok(LayerReport::new(format!("skipped: {} cluster(s) to patch but no validated build profile for this tree", todo.len())));
        };
        let graph = Arc::new(ngnomes_discovery::graph::Graph::load(ctx)?);
        // The scan's releasing functions and their roles: a patch that takes one of their calls away answers for the block.
        let releases = Arc::new(tools::releases_of(ctx.store.api_roles(ctx.scan).unwrap_or_default()));
        let sources = Arc::new(ngnomes_context::sources::SourceCache::new(ctx.scope.root.clone()));

        // ---- semantics, once (container from the plain image for git history)
        let sem_image = profile.image.clone();
        let sem_spec = SandboxSpec::new(ctx.scope.root.clone(), sem_image, false, "semantics");
        let mut sem_sandbox = ctx.sandboxes.create(&sem_spec).await?;
        // An image made before git went into build images has no history
        // to show the semantics agent: install it once, by code.
        let no_git = sem_sandbox.exec("test -e .git && ! command -v git >/dev/null 2>&1 && echo no-git", &ngnomes_sandbox::ExecOptions::timeout(30)).await.map(|o| o.stdout.contains("no-git")).unwrap_or(false);
        if no_git && ngnomes_build::layer::backfill_tool(ctx, &profile, "git", "the patch layer's history tool").await? {
            let _ = sem_sandbox.destroy().await;
            sem_sandbox = ctx.sandboxes.create(&sem_spec).await?;
        }
        let sem = semantics::ensure(ctx, &inventory, &sem_sandbox).await;
        let _ = sem_sandbox.destroy().await;
        let (semantics, cached) = sem?;

        // ---- test conventions, once: where the fixes are about to land
        let mut areas: Vec<String> = todo.iter().map(|(_, rep, _)| rep.primary_location.file.to_string_lossy().into_owned()).collect();
        areas.sort();
        areas.dedup();
        let (tests, tests_cached) = testing::ensure(ctx, &inventory, &profile, &areas).await?;

        // ---- the project's own guidelines and lint, once (a container
        // holding the built project, no network). The lint has to cover
        // what patches change: the defect files and the tests.
        let mut touched = areas.clone();
        touched.extend(touched_by_tests(&tests));
        touched.sort();
        touched.dedup();
        let lint_sandbox = ctx.sandboxes.create(&SandboxSpec::new(ctx.scope.root.clone(), profile.image.clone(), false, "guidelines")).await?;
        let guide = ngnomes_guidelines::ensure(ctx, &inventory, Some((&lint_sandbox, &profile.plain.env)), &touched).await;
        let _ = lint_sandbox.destroy().await;
        let (guidelines, guidelines_cached) = guide?;
        let paths = testing::TestPaths::of(&tests);
        let require_tests = cfg.require_regression_test_with_framework && tests.known();
        let mut summary = format!(
            "{} cluster(s) to patch; semantics {}; test conventions {} ({})",
            todo.len(),
            if cached { "cached" } else { "mined" },
            if tests_cached { "cached" } else { "mined" },
            if tests.known() { format!("{} suite(s): {}", tests.suites.len(), tests.suites.iter().map(|s| s.name.clone()).collect::<Vec<_>>().join(", ")) } else { "none identified".into() }
        );
        if ctx.config.guidelines.enabled {
            summary.push_str(&format!(
                "; guidelines {} ({} rule(s) from {} document(s), {} external; lint: {})",
                if guidelines_cached { "cached" } else { "mined" },
                guidelines.rules.len(),
                guidelines.documents.len(),
                guidelines.documents.iter().filter(|d| d.external).count(),
                if guidelines.lint.is_empty() { "none".to_string() } else { guidelines.lint.iter().map(|l| l.name.clone()).collect::<Vec<_>>().join(", ") }
            ));
        }

        // ---- jobs
        let coverage = ctx.config.reproduction.coverage;
        let mut jobs: Vec<Arc<ClusterJob>> = Vec::new();
        let mut suites: HashMap<&'static str, suite::SuitePlan> = HashMap::new();
        let mut lints: HashMap<&'static str, ngnomes_guidelines::lint::LintPlan> = HashMap::new();
        let lint_timeout_secs = ctx.config.guidelines.lint_timeout_secs;
        let mut skipped_no_image = 0;
        for (cl, rep, mine) in todo.into_iter().take(cfg.max_clusters.max(1)) {
            let variant = Variant::for_family(rep.family);
            let Some(image) = profile.sanitized_images.get(variant.name()).cloned() else {
                skipped_no_image += 1;
                continue;
            };
            // Coverage as the image has it: one kept without it cannot say a landmark was not reached.
            let coverage = coverage && ngnomes_repro::sanitize::image_has_coverage(&profile, variant);
            let plan = ngnomes_repro::sanitize::plan(&profile, variant, coverage);
            let settings = tools::run_settings(ctx, variant, coverage, ngnomes_repro::sanitize::BuildDirs::of(&profile, &plan));
            // Measured once per variant on its pristine image.
            let suite = match suites.get(variant.name()) {
                Some(s) => s.clone(),
                None => {
                    let s = suite::plan(ctx, &profile, &plan, variant, &image, &inventory.sources).await?;
                    suites.insert(variant.name(), s.clone());
                    s
                }
            };
            // The lint likewise: what it reports on the unpatched tree in
            // this variant's containers, and whether it works there at all.
            // Measured in their layout: without the plain build's own
            // directory where they drop it, so a lint that reads the plain
            // build (its directory, its compile database) misses its probe
            // here and is left out, instead of failing every patch.
            let lint = match lints.get(variant.name()) {
                Some(l) => l.clone(),
                None => {
                    let l = if guidelines.lint.is_empty() {
                        Default::default()
                    } else {
                        let sb = validate::laid_out(ctx, &image, "lint-baseline", suite.plain_dropped(&settings.dirs, &inventory.sources)).await?;
                        let l = ngnomes_guidelines::lint::plan(sb.as_ref(), &guidelines.lint, lint_timeout_secs, &plan.env).await;
                        let _ = sb.destroy().await;
                        let l = l?;
                        for n in &l.notes {
                            ctx.note(format!("lint ({}): {n}", variant.name()));
                        }
                        l
                    };
                    lints.insert(variant.name(), l.clone());
                    l
                }
            };
            let mut defect_files: Vec<String> = cl.members.iter().filter_map(|id| candidates.get(id)).chain(std::iter::once(&rep)).map(|c| c.primary_location.file.to_string_lossy().into_owned()).collect();
            defect_files.sort();
            defect_files.dedup();
            let mut infos = Vec::new();
            let kinds: HashMap<String, String> = ctx.store.artifacts(ctx.scan).ok().unwrap_or_default().into_iter().map(|a| (a.id, a.kind)).collect();
            for r in mine {
                let Some((build, run)) = commands(&r) else { continue };
                let cand = candidates.get(&r.candidate).cloned().unwrap_or_else(|| rep.clone());
                // Placed by the record's own rule: the own-place rule for a
                // replay of a campaign's input, the path rule otherwise.
                let target = Arc::new(ngnomes_repro::agent::target_for(&graph, &sources, &cand, variant).for_record(&r));
                let observe = r.observation.as_ref().map(ngnomes_repro::observe::Plan::of);
                infos.push(ReproInfo { files: reproducer_files(ctx, &kinds, &r), report: sanitizer_report(ctx, &kinds, &r), peer: r.peer.clone(), repro: r, build, run, target, observe });
            }
            let hang = rep.expected_signal == ExpectedSignal::Hang || rep.family == CweFamily::Concurrency;
            let prior = repair.get(&cl.id).cloned();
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
                semantics: semantics.clone(),
                tests: tests.clone(),
                paths: paths.clone(),
                suite,
                guidelines: guidelines.clone(),
                lint,
                lint_timeout_secs,
                taken: Arc::clone(&taken),
                prior,
                require_tests,
                defect_files,
                hang,
                settings,
                build_timeout_secs: cfg.build_timeout_secs,
                test_timeout_secs: ctx.config.build.test_timeout_secs,
            }));
        }
        let jobs_repairs = jobs.iter().filter(|j| j.prior.is_some()).count();
        let n_jobs = jobs.len() - jobs_repairs;

        // ---- patch, bounded parallelism
        let pool = ctx.pool("clusters");
        let (ctx2, graph2, sources2, titles) = (ctx.clone(), Arc::clone(&graph), Arc::clone(&sources), Arc::new(candidates.iter().map(|(id, c)| (*id, c.title.clone())).collect::<HashMap<_, _>>()));
        let results = pool
            .run_all(jobs, move |job| {
                let (ctx, graph, sources, titles) = (ctx2.clone(), Arc::clone(&graph2), Arc::clone(&sources2), Arc::clone(&titles));
                async move {
                    if ctx.past(0.95) {
                        return Ok(None);
                    }
                    let prior = job.prior.clone();
                    let title = titles.get(&job.candidate.id).cloned().unwrap_or_default();
                    // A numbered name is changed by code: the fix stays the
                    // one that was validated.
                    match rename::by_number(&ctx.tagged(None, Some(job.cluster.id)), &job).await? {
                        rename::Renamed::Done(p) => {
                            ctx.finding("patch", p.id, format!("{title}: its new files were renumbered; rebuilt, linted and the suite re-run"));
                            ctx.store.replace_patch(ctx.scan, (*p).clone())?;
                            return Ok(Some(agent::ClusterResult { patch: *p, tokens: 0, renamed: Some(true) }));
                        }
                        rename::Renamed::Failed(why) => {
                            ctx.note(format!("{title}: renumbering its new files did not pass ({why}); the accepted patch is kept and still shares a file name with another"));
                            return Ok(Some(agent::ClusterResult { patch: prior.expect("only a patch with a prior is renamed"), tokens: 0, renamed: Some(false) }));
                        }
                        rename::Renamed::NotApplicable => {}
                    }
                    let mut res = agent::patch_cluster(&ctx, &graph, &sources, job).await?;
                    // Stored as soon as the cluster is decided, so a cancelled
                    // layer keeps every finished patch and `watch` sees it.
                    match prior {
                        // Written again for its file names: the accepted
                        // patch is replaced only by an accepted one.
                        Some(old) if res.patch.validation.is_accepted() => {
                            res.patch.id = old.id;
                            ctx.finding("patch", old.id, format!("{title}: accepted again under file names no other patch uses"));
                            ctx.store.replace_patch(ctx.scan, res.patch.clone())?;
                        }
                        Some(old) => {
                            ctx.note(format!("{title}: could not be written again under free file names ({}); the accepted patch is kept and still shares a file name with another", res.patch.why_not_accepted()));
                            res.patch = old;
                            res.renamed = Some(false);
                            return Ok(Some(res));
                        }
                        None => {
                            let p = &res.patch;
                            ctx.finding("patch", p.id, format!("{title}: {}", if p.validation.is_accepted() { "accepted".to_string() } else { format!("not accepted ({})", p.why_not_accepted()) }));
                            // In the place of an attempt the model cut short, or beside the others.
                            ctx.store.replace_patch(ctx.scan, p.clone())?;
                            return Ok(Some(res));
                        }
                    }
                    res.renamed = Some(true);
                    Ok(Some(res))
                }
            })
            .await;
        let (mut accepted, mut rejected, mut skipped_time, mut failed) = (0usize, 0usize, 0usize, 0usize);
        let (mut renamed, mut still_colliding) = (0usize, 0usize);
        let mut interrupted = 0usize;
        let n_repairs = jobs_repairs;
        let mut tokens = 0u64;
        let mut first: Option<String> = None;
        for r in results {
            let res = match r {
                Ok(Some(res)) => res,
                Ok(None) => {
                    skipped_time += 1;
                    continue;
                }
                Err(e) => {
                    // One cluster's failure (a sandbox error, a provider
                    // outage) is recorded, not inherited by the eleven others.
                    failed += 1;
                    ctx.note(format!("a patch cluster failed: {e}"));
                    continue;
                }
            };
            tokens += res.tokens;
            match res.renamed {
                Some(true) => {
                    renamed += 1;
                    continue;
                }
                Some(false) => {
                    still_colliding += 1;
                    continue;
                }
                None => {}
            }
            let p = res.patch;
            if p.was_interrupted() {
                interrupted += 1;
            } else if p.validation.is_accepted() {
                accepted += 1;
                if first.is_none() {
                    first = Some(format!("{} ({} file(s){})", candidates.get(&p.candidate).map(|c| c.title.clone()).unwrap_or_default(), p.files_changed.len(), if p.regression_test.is_some() { ", with regression test" } else { "" }));
                }
            } else {
                rejected += 1;
            }
        }
        summary.push_str(&format!("; accepted {accepted} of {n_jobs} patch(es)"));
        if retried > 0 {
            summary.push_str(&format!(" ({retried} the model or a token budget had cut short were tried again)"));
        }
        if rejected > 0 {
            summary.push_str(&format!(", {rejected} not accepted"));
        }
        if interrupted > 0 {
            summary.push_str(&format!(", {interrupted} cut short by the model or a token budget (a resumed scan patches them again)"));
        }
        if n_repairs > 0 {
            summary.push_str(&format!("; {renamed} of {n_repairs} patch(es) sharing a new file name with another written again under free names{}", if still_colliding > 0 { format!(", {still_colliding} kept as they were") } else { String::new() }));
        }
        if skipped_time > 0 {
            summary.push_str(&format!(", {skipped_time} skipped for time"));
        }
        if failed > 0 {
            summary.push_str(&format!(", {failed} failed (see notes)"));
        }
        if skipped_no_image > 0 {
            summary.push_str(&format!(", {skipped_no_image} skipped (no sanitizer image)"));
        }
        if let Some(f) = first {
            summary.push_str(&format!("; first: {f}"));
        }
        summary.push_str(&format!("; agent tokens {}k", tokens / 1000));
        Ok(LayerReport::new(summary).with_tasks(n_jobs as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::RunRecord;

    #[test]
    fn commands_prefer_a_matched_run_that_builds() {
        let mut r = Reproducer::new(Uuid::new_v4());
        r.runs = vec![
            RunRecord { build_command: "cc a.c".into(), run_command: "./a".into(), matched_expected: true, ..Default::default() },
            RunRecord { build_command: String::new(), run_command: "./a".into(), matched_expected: true, ..Default::default() },
        ];
        assert_eq!(commands(&r), Some(("cc a.c".into(), "./a".into())));
        r.runs[0].matched_expected = false;
        assert_eq!(commands(&r), Some((String::new(), "./a".into())));
        r.runs[1].matched_expected = false;
        assert_eq!(commands(&r), None);
    }
}
