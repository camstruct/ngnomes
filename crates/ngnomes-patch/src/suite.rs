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
    /// The tests run on the plain build, rebuilt with the patch: the
    /// containers they run in keep its directory. Every other plan runs
    /// on the variant's build, and its containers drop the plain build's
    /// own directory (`ClusterJob::plain_dropped`).
    pub plain_build: bool,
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
        out.push(SuitePlan { prepare: profile.plain.build.clone(), commands: profile.test.clone(), env: profile.plain.env.clone(), mode: "plain build, rebuilt with the patch".into(), plain_build: true, ..Default::default() });
    }
    out
}

/// Decide how the suite runs in this variant's containers by measuring
/// the candidates on the pristine variant image: the first that passes,
/// or the first with its failing baseline when none does. Each is
/// measured in a container laid out as those it would run in: one on the
/// variant's build without the plain build's own directory, where it has
/// one (`BuildDirs::plain_apart` over `sources`), one on the plain build
/// with it.
pub async fn plan(ctx: &LayerContext, profile: &BuildProfile, variant_plan: &Plan, variant: Variant, image: &str, sources: &[std::path::PathBuf]) -> Result<SuitePlan> {
    if profile.test.is_empty() {
        return Ok(SuitePlan::default());
    }
    let cfg = &ctx.config.patch;
    let limits = ResourceLimits { memory: cfg.memory.clone(), cpus: cfg.cpus, pids_limit: cfg.pids_limit };
    let spec = SandboxSpec::new(ctx.scope.root.clone(), Some(image.to_string()), false, "suite-baseline").with_limits(limits);
    let apart = BuildDirs::of(profile, variant_plan).plain_apart(sources).map(str::to_string);
    let timeout = ctx.config.build.test_timeout_secs;
    // The container the candidate before this one ran in, and whether it keeps the plain build.
    let mut held: Option<(bool, std::sync::Arc<dyn Sandbox>)> = None;
    let mut first: Option<SuitePlan> = None;
    let mut chosen: Option<SuitePlan> = None;
    let mut failed: Option<ngnomes_core::error::Error> = None;
    for mut cand in candidates(profile, variant_plan, variant) {
        let keep = cand.plain_build || apart.is_none();
        if held.as_ref().is_none_or(|(k, _)| *k != keep) {
            if let Some((_, old)) = held.take() {
                let _ = old.destroy().await;
            }
            let made: Result<std::sync::Arc<dyn Sandbox>> = async {
                let sb = ctx.sandboxes.create(&spec).await?;
                if let (false, Some(dir)) = (keep, apart.as_deref()) {
                    if let Err(e) = sb.exec(&ngnomes_repro::tools::drop_command(dir), &ExecOptions::timeout(120)).await {
                        let _ = sb.destroy().await;
                        return Err(e);
                    }
                }
                Ok(sb)
            }
            .await;
            match made {
                Ok(sb) => held = Some((keep, sb)),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        let Some((_, sandbox)) = held.as_ref() else { break };
        let r = match run(sandbox.as_ref(), &cand, timeout).await {
            Ok(r) => r,
            Err(e) => {
                failed = Some(e);
                break;
            }
        };
        cand.baseline = Some(TestBaseline { commands: cand.prepare.iter().chain(cand.commands.iter()).cloned().collect(), passed: r.passed, failing_exit_code: r.exit_code, output_tail: ngnomes_agent::truncate(&r.log, 4000), duration_ms: r.duration_ms });
        if r.passed {
            chosen = Some(cand);
            break;
        }
        first.get_or_insert(cand);
    }
    if let Some((_, sandbox)) = held {
        let _ = sandbox.destroy().await;
    }
    if let Some(e) = failed {
        return Err(e);
    }
    let chosen = chosen.or(first).unwrap_or_default();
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
        assert_eq!(c.iter().map(|p| p.plain_build).collect::<Vec<_>>(), vec![false, false, true], "only the plain rebuild runs on the plain build");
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

    /// Each way the suite could run is measured in a container laid out
    /// as those it would run in: on the variant's build without the plain
    /// build's own directory, on the plain build with it. Its baseline is
    /// then the result the patch containers compare with.
    #[tokio::test]
    async fn each_way_the_suite_runs_is_measured_where_it_would_run() {
        use std::sync::Arc;
        let sb = Arc::new(ScriptedSandbox::new());
        // Neither run on the sanitized build passes; the plain rebuild does.
        sb.on("ctest --test-dir .ngnomes/build-asan", 8, "1 test failed");
        let provider = Arc::new(ngnomes_sandbox::ScriptedProvider::new(sb.clone()));
        let scope = ngnomes_core::scope::ScanScope { root: std::path::PathBuf::from("."), kind: ngnomes_core::scope::ScanKind::Full, operator: "t".into() };
        let ctx = LayerContext::new(uuid::Uuid::new_v4(), scope, Arc::new(ngnomes_core::config::Config::default()), Arc::new(ngnomes_store::MemoryStore::new()), Arc::new(ngnomes_llm::MockProvider::new()), provider.clone());
        let chosen = plan(&ctx, &cmake_profile(), &variant_plan(), Variant::AddressUndefined, "img", &[std::path::PathBuf::from("src/a.c")]).await.unwrap();
        assert!(chosen.plain_build && chosen.baseline.as_ref().is_some_and(|b| b.passed), "{chosen:?}");
        let cmds = sb.commands();
        let at = |c: &str| cmds.iter().position(|x| x == c).unwrap_or_else(|| panic!("{c}: {cmds:#?}"));
        let (dropped, sanitized, plain) = (at("rm -rf -- '.ngnomes/build'"), at("ctest --test-dir .ngnomes/build-asan -j8"), at("cmake --build .ngnomes/build -j8"));
        assert!(dropped < sanitized && sanitized < plain, "{cmds:#?}");
        assert_eq!(cmds.iter().filter(|x| x.starts_with("rm -rf")).count(), 1, "the plain rebuild is measured where the plain build is: {cmds:#?}");
        assert_eq!(provider.specs().len(), 2, "a container for each layout");
        assert!(sb.is_destroyed());
        // A tree whose plain build shares the variant's directory has nothing to drop: one container.
        let sb = Arc::new(ScriptedSandbox::new());
        let provider = Arc::new(ngnomes_sandbox::ScriptedProvider::new(sb.clone()));
        let ctx = LayerContext::new(uuid::Uuid::new_v4(), ctx.scope.clone(), Arc::new(ngnomes_core::config::Config::default()), Arc::new(ngnomes_store::MemoryStore::new()), Arc::new(ngnomes_llm::MockProvider::new()), provider.clone());
        let mut make = BuildProfile::empty(ProjectKey { name: "p".into(), content_hash: "h".into() });
        make.plain.build = vec!["make".into()];
        make.test = vec!["make test".into()];
        let chosen = plan(&ctx, &make, &Plan { build: vec!["make".into()], ..Default::default() }, Variant::Thread, "img", &[]).await.unwrap();
        assert!(!chosen.plain_build && provider.specs().len() == 1 && !sb.commands().iter().any(|x| x.starts_with("rm -rf")), "{:?}", sb.commands());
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
