//! Acceptance decided by code on fresh containers (design review #1,
//! PVBench): apply to an untouched tree, build, reproducers silent with
//! the path still executed, suite not regressed, PoC+ regression test
//! fails-before / passes-after, circumvention screen. The judge runs
//! afterwards in `agent` and can only reject.

use ngnomes_core::domain::PatchValidation;
use ngnomes_core::error::Result;
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::tools::{write_command, Evidence};
use ngnomes_sandbox::{ExecOptions, ResourceLimits, Sandbox, SandboxSpec};

use crate::diff::FileChange;
use crate::screen::{is_test_path, screen};
use crate::tools::{build_variant, prepare, run_reproducers, run_tests, ClusterJob};

fn limits(ctx: &LayerContext) -> ResourceLimits {
    let c = &ctx.config.patch;
    ResourceLimits { memory: c.memory.clone(), cpus: c.cpus, pids_limit: c.pids_limit }
}

async fn fresh(ctx: &LayerContext, job: &ClusterJob, label: &str) -> Result<std::sync::Arc<dyn Sandbox>> {
    let spec = SandboxSpec::new(ctx.scope.root.clone(), Some(job.image.clone()), false, format!("patch-{label}")).with_limits(limits(ctx));
    ctx.sandboxes.create(&spec).await
}

/// Write changes into a container; `applies` fails when a file's pristine
/// content differs from what the agent edited (the tree drifted).
async fn apply(sandbox: &dyn Sandbox, changes: &[FileChange], log: &mut String) -> Result<bool> {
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

pub async fn validate(ctx: &LayerContext, job: &ClusterJob, changes: &[FileChange], regression: Option<&str>, require_regression: bool, evidence: &Evidence) -> Result<(PatchValidation, String, Vec<String>)> {
    let mut v = PatchValidation { regression_test_required: require_regression, ..Default::default() };
    let mut log = String::new();
    let mut artifacts: Vec<String> = Vec::new();
    v.circumvention_flags = screen(changes, &job.inventory_paths(), job.test_dir(), job.hang);
    if require_regression && regression.is_none() {
        log.push_str("a regression test command is required for this project (test framework known) and none was given\n");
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
        prepare(sb.as_ref(), job).await?;
        let rr = run_reproducers(sb.as_ref(), job, evidence, 99, &crate::diff::patch_text(changes)).await?;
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
        let (tests_ok, tlog) = run_tests(sb.as_ref(), job).await?;
        v.tests_pass = tests_ok;
        log.push_str(&ngnomes_agent::truncate(&tlog, 3000));
        log.push('\n');
        if let Some(cmd) = regression {
            let out = sb.exec(cmd, &ExecOptions::timeout(job.test_timeout_secs).with_env(job.settings.env.clone())).await?;
            v.regression_test_passes_after = Some(out.success());
            log.push_str(&format!("regression test on the patched tree: {}\n{}\n", if out.success() { "passes" } else { "FAILS" }, ngnomes_agent::truncate(&out.describe(), 3000)));
        }
        Ok(())
    }
    .await;
    let _ = sb.destroy().await;
    result?;

    // ---- unpatched tree + the test files only: the regression test must fail.
    if let Some(cmd) = regression {
        let test_only: Vec<FileChange> = changes.iter().filter(|c| is_test_path(&c.path, job.test_dir())).cloned().collect();
        let sb = fresh(ctx, job, "baseline").await?;
        let result: Result<()> = async {
            apply(sb.as_ref(), &test_only, &mut log).await?;
            let (built, _) = build_variant(sb.as_ref(), job).await?;
            if !built {
                log.push_str("unpatched tree with the test files did not build\n");
                v.regression_test_fails_before = Some(false);
                return Ok(());
            }
            prepare(sb.as_ref(), job).await?;
            let out = sb.exec(cmd, &ExecOptions::timeout(job.test_timeout_secs).with_env(job.settings.env.clone())).await?;
            v.regression_test_fails_before = Some(!out.success());
            log.push_str(&format!("regression test on the UNPATCHED tree: {}\n{}\n", if out.success() { "passes (it does not detect the defect)" } else { "fails as required" }, ngnomes_agent::truncate(&out.describe(), 2000)));
            Ok(())
        }
        .await;
        let _ = sb.destroy().await;
        result?;
    }
    Ok((v, log, artifacts))
}
