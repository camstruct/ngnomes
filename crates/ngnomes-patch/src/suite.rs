//! The project's own test suite inside patch containers. The variant
//! build is what a patch gets compiled into, so the suite must run
//! against that build: Layer 1's test command is retargeted from the
//! plain build directory to the variant's, and measured once on the
//! pristine variant image. When the suite cannot pass there (sanitizer
//! noise the project never cleaned up), leak detection is turned off,
//! and failing that the plain build is rebuilt with the patch and tested
//! instead. A test command that would run binaries built before the
//! patch is never used.

use std::collections::BTreeMap;

use ngnomes_core::domain::{BuildProfile, TestBaseline};
use ngnomes_core::error::Result;
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::sanitize::{BuildDirs, Plan, Variant};
use ngnomes_sandbox::{ExecOptions, ResourceLimits, Sandbox, SandboxSpec};

/// How the suite runs in this variant's containers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SuitePlan {
    /// Rebuild steps the tests need beyond the variant build.
    pub prepare: Vec<String>,
    pub commands: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// The result on the pristine tree, in this variant's image.
    pub baseline: Option<TestBaseline>,
    /// Which build the tests exercise, for the audit trail.
    pub mode: String,
}

impl SuitePlan {
    /// The suite passes on the pristine tree, so a failure after adding a
    /// test is that test's: the suite can decide the regression criterion.
    pub fn decides_regression(&self) -> bool {
        !self.commands.is_empty() && self.baseline.as_ref().map(|b| b.passed).unwrap_or(false)
    }

    pub fn command_line(&self) -> String {
        self.prepare.iter().chain(self.commands.iter()).cloned().collect::<Vec<_>>().join(" && ")
    }

    pub fn describe(&self) -> String {
        if self.commands.is_empty() {
            return "no test command in the build profile".into();
        }
        let state = match &self.baseline {
            Some(b) if b.passed => "passes on the unpatched tree".to_string(),
            Some(b) => format!("fails on the unpatched tree (exit {:?})", b.failing_exit_code),
            None => "baseline unknown".to_string(),
        };
        format!("`{}` against the {}; {state}", self.command_line(), self.mode)
    }
}

/// One run of the suite.
#[derive(Debug, Clone, Default)]
pub struct SuiteRun {
    /// Every command exited 0.
    pub passed: bool,
    /// No failure beyond the baseline.
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub log: String,
    pub duration_ms: u64,
}

/// Replace the path token `from` by `to` (`build` does not match
/// `build-asan` or `rebuild`).
pub fn retarget(text: &str, from: &str, to: &str) -> String {
    if from.is_empty() {
        return text.to_string();
    }
    let part = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.';
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    while let Some(pos) = text[done..].find(from) {
        let (start, end) = (done + pos, done + pos + from.len());
        let whole = !text[..start].chars().next_back().map(part).unwrap_or(false) && !text[end..].chars().next().map(part).unwrap_or(false);
        out.push_str(&text[done..start]);
        out.push_str(if whole { to } else { from });
        done = end;
    }
    out.push_str(&text[done..]);
    out
}

/// Run the suite; `baseline` decides whether a failure is a regression.
pub async fn run(sandbox: &dyn Sandbox, plan: &SuitePlan, timeout_secs: u64) -> Result<SuiteRun> {
    if plan.commands.is_empty() {
        return Ok(SuiteRun { passed: true, ok: true, log: "no test command in the build profile (suite check skipped)".into(), ..Default::default() });
    }
    let opts = ExecOptions::timeout(timeout_secs).with_env(plan.env.clone());
    let mut log = String::new();
    let mut failing: Option<i32> = None;
    let mut duration_ms = 0;
    for cmd in plan.prepare.iter().chain(plan.commands.iter()) {
        let out = sandbox.exec(cmd, &opts).await?;
        duration_ms += out.duration_ms;
        log.push_str(&out.describe());
        if !out.success() {
            failing = Some(out.exit_code.unwrap_or(-1));
            break;
        }
    }
    let ok = match (&plan.baseline, failing) {
        (_, None) => true,
        (Some(b), Some(code)) if !b.passed => b.failing_exit_code == Some(code),
        _ => false,
    };
    let verdict = match (ok, failing) {
        (_, None) => "tests pass".to_string(),
        (true, Some(c)) => format!("tests fail as they did in the baseline (exit {c}); not a regression"),
        (false, Some(c)) => format!("TESTS FAIL (exit {c}; baseline {})", plan.baseline.as_ref().map(|b| if b.passed { "passed".to_string() } else { format!("failed with exit {:?}", b.failing_exit_code) }).unwrap_or("unknown".into())),
    };
    Ok(SuiteRun { passed: failing.is_none(), ok, exit_code: failing, log: format!("{verdict}\n{}", ngnomes_agent::truncate(&log, 8000)), duration_ms })
}

/// The ways the suite can run in this variant, best first.
fn candidates(profile: &BuildProfile, plan: &Plan, variant: Variant) -> Vec<SuitePlan> {
    let dirs = BuildDirs::of(profile, plan);
    let mut env = plan.env.clone();
    env.extend(variant.runtime_env());
    let mut out = Vec::new();
    // The variant's own build: the test command as it is for in-tree
    // builds and shared directories, retargeted otherwise.
    let sanitized: Option<Vec<String>> = match (dirs.plain.as_deref(), dirs.sanitized.as_deref()) {
        (Some(p), Some(s)) if p != s => Some(profile.test.iter().map(|c| retarget(c, p, s)).collect()),
        (Some(_), Some(_)) | (None, None) => Some(profile.test.clone()),
        _ => None,
    };
    let separate = matches!((dirs.plain.as_deref(), dirs.sanitized.as_deref()), (Some(p), Some(s)) if p != s);
    if let Some(commands) = sanitized {
        // Retargeting changed nothing although the directories differ: the
        // command does not name the build directory, so it cannot be aimed
        // at the variant build.
        if !separate || commands != profile.test {
            out.push(SuitePlan { commands: commands.clone(), env: env.clone(), mode: format!("{} build", variant.name()), ..Default::default() });
            if let Some(asan) = env.get("ASAN_OPTIONS").filter(|o| o.contains("detect_leaks=1")) {
                let mut quiet = env.clone();
                quiet.insert("ASAN_OPTIONS".into(), asan.replace("detect_leaks=1", "detect_leaks=0"));
                out.push(SuitePlan { commands, env: quiet, mode: format!("{} build, leak detection off", variant.name()), ..Default::default() });
            }
        }
    }
    if separate {
        out.push(SuitePlan { prepare: profile.plain.build.clone(), commands: profile.test.clone(), env: profile.plain.env.clone(), mode: "plain build, rebuilt with the patch".into(), ..Default::default() });
    }
    out
}

/// Decide how the suite runs in this variant's containers by measuring
/// the candidates on the pristine variant image: the first that passes,
/// or the first with its failing baseline when none does.
pub async fn plan(ctx: &LayerContext, profile: &BuildProfile, variant_plan: &Plan, variant: Variant, image: &str) -> Result<SuitePlan> {
    if profile.test.is_empty() {
        return Ok(SuitePlan::default());
    }
    let cfg = &ctx.config.patch;
    let limits = ResourceLimits { memory: cfg.memory.clone(), cpus: cfg.cpus, pids_limit: cfg.pids_limit };
    let spec = SandboxSpec::new(ctx.scope.root.clone(), Some(image.to_string()), false, "suite-baseline").with_limits(limits);
    let sandbox = ctx.sandboxes.create(&spec).await?;
    let timeout = ctx.config.build.test_timeout_secs;
    let result: Result<SuitePlan> = async {
        let mut first: Option<SuitePlan> = None;
        for mut cand in candidates(profile, variant_plan, variant) {
            let r = run(sandbox.as_ref(), &cand, timeout).await?;
            cand.baseline = Some(TestBaseline { commands: cand.prepare.iter().chain(cand.commands.iter()).cloned().collect(), passed: r.passed, failing_exit_code: r.exit_code, output_tail: ngnomes_agent::truncate(&r.log, 4000), duration_ms: r.duration_ms });
            if r.passed {
                return Ok(cand);
            }
            first.get_or_insert(cand);
        }
        Ok(first.unwrap_or_default())
    }
    .await;
    let _ = sandbox.destroy().await;
    let chosen = result?;
    ctx.note(format!("project suite in {} containers: {}", variant.name(), chosen.describe()));
    Ok(chosen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::ProjectKey;
    use ngnomes_sandbox::ScriptedSandbox;

    fn cmake_profile() -> BuildProfile {
        let mut p = BuildProfile::empty(ProjectKey { name: "p".into(), content_hash: "h".into() });
        p.plain.configure = vec!["cmake -S . -B .ngnomes/build -G Ninja".into()];
        p.plain.build = vec!["cmake --build .ngnomes/build -j8".into()];
        p.test = vec!["ctest --test-dir .ngnomes/build -j8".into()];
        p
    }

    fn variant_plan() -> Plan {
        Plan { configure: vec!["cmake -S . -B .ngnomes/build-asan -G Ninja".into()], build: vec!["cmake --build .ngnomes/build-asan -j8".into()], env: BTreeMap::new() }
    }

    #[test]
    fn retargeting_replaces_whole_path_tokens_only() {
        assert_eq!(retarget("ctest --test-dir .ngnomes/build -j8", ".ngnomes/build", ".ngnomes/build-asan"), "ctest --test-dir .ngnomes/build-asan -j8");
        assert_eq!(retarget("cd build && ./build/runtests && ls rebuild build-old", "build", "out"), "cd out && ./out/runtests && ls rebuild build-old");
        assert_eq!(retarget("make check", "build", "out"), "make check");
    }

    #[test]
    fn candidates_prefer_the_variant_build_and_end_with_a_plain_rebuild() {
        let c = candidates(&cmake_profile(), &variant_plan(), Variant::AddressUndefined);
        let modes: Vec<&str> = c.iter().map(|p| p.mode.as_str()).collect();
        assert_eq!(modes, vec!["address+undefined build", "address+undefined build, leak detection off", "plain build, rebuilt with the patch"]);
        assert_eq!(c[0].commands, vec!["ctest --test-dir .ngnomes/build-asan -j8"]);
        assert!(c[0].env["ASAN_OPTIONS"].contains("detect_leaks=1") && c[1].env["ASAN_OPTIONS"].contains("detect_leaks=0"));
        assert_eq!(c[2].command_line(), "cmake --build .ngnomes/build -j8 && ctest --test-dir .ngnomes/build -j8");

        // In-tree: one build, the command unchanged, no separate plain rebuild.
        let mut make = BuildProfile::empty(ProjectKey { name: "p".into(), content_hash: "h".into() });
        make.plain.build = vec!["make".into()];
        make.test = vec!["make test".into()];
        let c = candidates(&make, &Plan { build: vec!["make".into()], ..Default::default() }, Variant::Thread);
        assert_eq!(c.iter().map(|p| p.command_line()).collect::<Vec<_>>(), vec!["make test"]);

        // A test command that does not name the build directory cannot be
        // aimed at the variant build: only the plain rebuild is left.
        let mut opaque = cmake_profile();
        opaque.test = vec!["sh run-tests.sh".into()];
        let c = candidates(&opaque, &variant_plan(), Variant::AddressUndefined);
        assert_eq!(c.iter().map(|p| p.mode.as_str()).collect::<Vec<_>>(), vec!["plain build, rebuilt with the patch"]);
    }

    #[tokio::test]
    async fn a_failure_is_a_regression_only_beyond_the_baseline() {
        let sb = ScriptedSandbox::new();
        sb.on("ctest", 8, "1 test failed");
        let mut plan = SuitePlan { commands: vec!["ctest --test-dir b".into()], baseline: Some(TestBaseline { commands: vec![], passed: true, failing_exit_code: None, output_tail: String::new(), duration_ms: 0 }), ..Default::default() };
        let r = run(&sb, &plan, 10).await.unwrap();
        assert!(!r.passed && !r.ok && r.log.starts_with("TESTS FAIL (exit 8; baseline passed)"), "{}", r.log);
        assert!(plan.decides_regression());
        plan.baseline.as_mut().unwrap().passed = false;
        plan.baseline.as_mut().unwrap().failing_exit_code = Some(8);
        let r = run(&sb, &plan, 10).await.unwrap();
        assert!(!r.passed && r.ok, "{}", r.log);
        assert!(!plan.decides_regression(), "a suite that fails before any test is added decides nothing");
        let r = run(&sb, &SuitePlan::default(), 10).await.unwrap();
        assert!(r.passed && r.ok && sb.commands().len() == 2);
    }
}
