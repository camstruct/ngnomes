//! Acceptance decided by code on fresh containers (design review #1,
//! PVBench): apply to an untouched tree, build, the project's lint
//! reports nothing new, reproducers silent with the path still executed,
//! suite not regressed, PoC+ regression test
//! fails-before / passes-after, circumvention screen. The judge runs
//! afterwards in `agent` and can only reject.
//!
//! A regression test in the project's suite is decided by the project's
//! own test command: the suite passes on the patched tree, and fails on
//! the unpatched tree once the patch's test changes alone are applied.

use ngnomes_core::domain::{PatchValidation, RegressionKind};
use ngnomes_core::error::Result;
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::tools::{write_command, Evidence};
use ngnomes_sandbox::{ExecOptions, ResourceLimits, Sandbox, SandboxSpec};

use crate::diff::FileChange;
use crate::screen::screen;
use crate::tools::{build_variant, prepare, run_reproducers, ClusterJob};

/// What decides the regression criterion of one validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Regression {
    /// No test was offered.
    None,
    /// The project's suite, with the patch's test changes in it.
    Suite,
    /// A standalone driver's own build-and-run command.
    Command(String),
}

fn limits(ctx: &LayerContext) -> ResourceLimits {
    let c = &ctx.config.patch;
    ResourceLimits { memory: c.memory.clone(), cpus: c.cpus, pids_limit: c.pids_limit }
}

/// A container of a variant's sanitizer image, with the patch layer's
/// limits and no network, without the directory `dropped` names (the
/// plain build's own, `SuitePlan::plain_dropped`): the layout of every
/// container of a variant's patch work, and of those its suite and its
/// lint are measured in.
pub(crate) async fn laid_out(ctx: &LayerContext, image: &str, label: impl Into<String>, dropped: Option<&str>) -> Result<std::sync::Arc<dyn Sandbox>> {
    let spec = SandboxSpec::new(ctx.scope.root.clone(), Some(image.to_string()), false, label).with_limits(limits(ctx));
    let sandbox = ctx.sandboxes.create(&spec).await?;
    if let Some(plain) = dropped {
        if let Err(e) = sandbox.exec(&ngnomes_repro::tools::drop_command(plain), &ExecOptions::timeout(120)).await {
            let _ = sandbox.destroy().await;
            return Err(e);
        }
    }
    Ok(sandbox)
}

/// A container for any of the cluster's patch work: the working
/// container, a validation, a rename's check. The plain build's own
/// directory is dropped from it unless the project's suite runs on the
/// plain build (`ClusterJob::plain_dropped`), so the reproducers, the
/// suite, the lint and a regression command run in one layout before a
/// patch and after it, in the layout the suite and the lint were measured
/// in, and in the one the reproduction layer made the reproducers in.
pub(crate) async fn fresh(ctx: &LayerContext, job: &ClusterJob, label: &str) -> Result<std::sync::Arc<dyn Sandbox>> {
    laid_out(ctx, &job.image, format!("patch-{label}"), job.plain_dropped()).await
}

/// Write changes into a container; `applies` fails when a file's pristine
/// content differs from what the agent edited (the tree drifted).
pub(crate) async fn apply(sandbox: &dyn Sandbox, changes: &[FileChange], log: &mut String) -> Result<bool> {
    let mut ok = true;
    for c in changes {
        if let Some(before) = &c.before {
            match sandbox.read_file(&c.path).await {
                Ok(b) if String::from_utf8_lossy(&b) == before.as_str() => {}
                Ok(_) => {
                    ok = false;
                    log.push_str(&format!("{}: pristine content differs from the base of the edit\n", c.path));
                }
                Err(e) => {
                    ok = false;
                    log.push_str(&format!("{}: {e}\n", c.path));
                }
            }
        }
        let out = sandbox.exec(&write_command(&c.path, &c.after), &ExecOptions::timeout(60)).await?;
        if !out.success() {
            ok = false;
            log.push_str(&format!("{}: write failed: {}\n", c.path, out.stderr.trim()));
        }
    }
    Ok(ok)
}

pub async fn validate(ctx: &LayerContext, job: &ClusterJob, changes: &[FileChange], regression: &Regression, evidence: &Evidence) -> Result<(PatchValidation, String, Vec<String>)> {
    let kind = match regression {
        Regression::None => None,
        Regression::Suite => Some(RegressionKind::ProjectSuite),
        Regression::Command(_) => Some(RegressionKind::Standalone),
    };
    let mut v = PatchValidation { regression_test_required: job.require_tests, regression_test_kind: kind, judge_required: ctx.config.patch.judge, ..Default::default() };
    let mut log = String::new();
    let mut artifacts: Vec<String> = Vec::new();
    let inventory = job.inventory_paths();
    v.circumvention_flags = screen(changes, &job.scope(&inventory));
    if job.require_tests && *regression == Regression::None {
        log.push_str("a regression test is required for this project (its test conventions are known) and none was offered\n");
    }

    // ---- patched tree
    let sb = fresh(ctx, job, "validate").await?;
    let result: Result<()> = async {
        v.applies = apply(sb.as_ref(), changes, &mut log).await?;
        let (built, blog) = build_variant(sb.as_ref(), job).await?;
        v.compiles = built;
        if !built {
            log.push_str("build failed:\n");
            log.push_str(&ngnomes_agent::truncate(&blog, 6000));
            return Ok(());
        }
        // The project's own lint, before anything is added to the tree.
        let lint = ngnomes_guidelines::lint::check(sb.as_ref(), &job.lint, job.lint_timeout_secs, &job.plan.env).await?;
        v.lint_clean = lint.clean;
        log.push_str(&lint.report);
        let job = prepare(sb.as_ref(), job).await?;
        let rr = run_reproducers(sb.as_ref(), &job, evidence, 99, &crate::diff::patch_text(changes)).await?;
        artifacts.extend(rr.records.iter().flat_map(|r| r.artifacts.iter().cloned()));
        v.repro_mitigated = rr.mitigated;
        v.no_new_signal = rr.no_new_signal;
        v.landmarks_still_reached = rr.landmarks_still_reached;
        log.push_str(&rr.report);
        // Signals elsewhere on the patched tree become candidates for the
        // next reproduction run (once each, by title).
        for (run, obs) in &rr.further {
            if let Some(cand) = ngnomes_repro::promote(&job.functions, &job.candidate, run, obs) {
                let known = ctx.store.candidates(ctx.scan)?.iter().any(|c| c.title == cand.title);
                if !known {
                    ctx.note(format!("further signal on the patched tree promoted to a candidate: {}", cand.title));
                    ctx.store.put_candidate(ctx.scan, cand.clone())?;
                }
                if !v.further_signals.contains(&cand.title) {
                    v.further_signals.push(cand.title);
                }
            }
        }
        let suite = crate::suite::run(sb.as_ref(), &job.suite, job.test_timeout_secs).await?;
        v.tests_pass = suite.ok;
        log.push_str(&format!("project suite on the patched tree ({}): {}\n", job.suite.mode, ngnomes_agent::truncate(&suite.log, 3000)));
        match regression {
            Regression::Suite => {
                // The one suite run serves both criteria.
                v.regression_test_passes_after = Some(suite.passed);
                log.push_str(&format!("regression test (in the project's suite) on the patched tree: {}\n", if suite.passed { "passes" } else { "FAILS" }));
            }
            Regression::Command(cmd) => {
                let out = sb.exec(cmd, &ExecOptions::timeout(job.test_timeout_secs).with_env(job.settings.env.clone())).await?;
                v.regression_test_passes_after = Some(out.success());
                log.push_str(&format!("regression test on the patched tree: {}\n{}\n", if out.success() { "passes" } else { "FAILS" }, ngnomes_agent::truncate(&out.describe(), 3000)));
            }
            Regression::None => {}
        }
        Ok(())
    }
    .await;
    let _ = sb.destroy().await;
    result?;

    // ---- unpatched tree + the test changes only: the regression test must fail.
    if *regression != Regression::None {
        let test_only = job.test_changes(changes);
        let sb = fresh(ctx, job, "baseline").await?;
        let result: Result<()> = async {
            apply(sb.as_ref(), &test_only, &mut log).await?;
            let (built, blog) = build_variant(sb.as_ref(), job).await?;
            if !built {
                log.push_str(&format!("unpatched tree with the test changes did not build (a test must compile against the unpatched sources):\n{}\n", ngnomes_agent::truncate(&blog, 2000)));
                v.regression_test_fails_before = Some(false);
                return Ok(());
            }
            let job = prepare(sb.as_ref(), job).await?;
            let (failed, output) = match regression {
                Regression::Suite => {
                    let run = crate::suite::run(sb.as_ref(), &job.suite, job.test_timeout_secs).await?;
                    (!run.passed, run.log)
                }
                Regression::Command(cmd) => {
                    let out = sb.exec(cmd, &ExecOptions::timeout(job.test_timeout_secs).with_env(job.settings.env.clone())).await?;
                    (!out.success(), out.describe())
                }
                Regression::None => return Ok(()),
            };
            v.regression_test_fails_before = Some(failed);
            log.push_str(&format!("regression test on the UNPATCHED tree: {}\n{}\n", if failed { "fails as required" } else { "passes (it does not detect the defect)" }, ngnomes_agent::truncate(&output, 2000)));
            Ok(())
        }
        .await;
        let _ = sb.destroy().await;
        result?;
    }
    Ok((v, log, artifacts))
}
