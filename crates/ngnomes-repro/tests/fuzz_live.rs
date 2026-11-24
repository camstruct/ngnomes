//! Live: fuzzing campaigns in real containers, under a real libFuzzer.
//!
//! Each test runs only when a Docker daemon answers and
//! `NGNOMES_LIVE_FUZZ_IMAGE` names an image with cc, gcov, clang and
//! libFuzzer's runtime: a build image after a scan's toolchain install, or
//! `FROM ubuntu:24.04` with `gcc libc6-dev binutils clang libclang-rt-18-dev`
//! installed. Whatever a test makes (containers, images) it removes. The
//! install of the toolchain into an image also needs
//! `NGNOMES_LIVE_TOOLCHAIN=1` and the network.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ngnomes_agent::Tool;
use ngnomes_analysis::{extract, FactsOptions};
use ngnomes_core::config::{Config, SandboxConfig};
use ngnomes_core::domain::{now, BuildProfile, CodeLocation, Cwe, CweFamily, ExpectedSignal, FuzzEnd, ProjectKey, ReproOutcome, Severity, SourceInventory, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_discovery::graph::Graph;
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::fuzz::{self, FuzzReproducer, FuzzSite, Shared, Site};
use ngnomes_repro::sanitize::{BuildDirs, Variant};
use ngnomes_repro::tools::{execute_run, write_command, Evidence, RunSettings, SubmitReproducer, Target, REPRO_DIR};
use ngnomes_sandbox::{DockerProvider, ExecOptions, ResourceLimits, Sandbox, SandboxProvider, SandboxSpec};
use ngnomes_store::MemoryStore;
use serde_json::json;
use uuid::Uuid;

/// What the replay links, written as the agent writes it.
const LINK: &str = "-Iinclude .ngnomes/build-asan/librec.a";

/// The image the tests run in, when they run at all.
async fn live_image(test: &str) -> Option<String> {
    let Ok(image) = std::env::var("NGNOMES_LIVE_FUZZ_IMAGE") else {
        eprintln!("skipping {test}: NGNOMES_LIVE_FUZZ_IMAGE is not set");
        return None;
    };
    if DockerProvider::check_available().await.is_err() {
        eprintln!("skipping {test}: the Docker daemon does not answer");
        return None;
    }
    Some(image)
}

/// An image a test made, removed when the test ends, however it ends.
struct Image(String);

impl Drop for Image {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker").args(["rmi", "-f", &self.0]).output();
    }
}

/// A copy of the fixture project, removed with the guard.
struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fuzz")
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixtures().join(name)).unwrap()
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for e in std::fs::read_dir(src).unwrap().flatten() {
        let to = dst.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), &to).unwrap();
        }
    }
}

/// The fixture project, with `extra` files of a test's own.
fn tree(extra: &[(&str, &str)]) -> Tree {
    let root = std::env::temp_dir().join(format!("ngnomes-fuzz-live-{}", Uuid::new_v4()));
    copy_dir(&fixtures().join("rec"), &root);
    for (path, body) in extra {
        std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        std::fs::write(root.join(path), body).unwrap();
    }
    Tree(root)
}

fn scope(root: &Path) -> ScanScope {
    ScanScope { root: root.to_path_buf(), kind: ScanKind::Full, operator: "test".into() }
}

/// Builds the fixture's library at the sanitized build's path, with the
/// compiler and flags given.
async fn build_rec(sb: &dyn Sandbox, cc: &str, flags: &str) {
    let d = ".ngnomes/build-asan";
    let cmd = format!("mkdir -p {d} && rm -f {d}/*.o {d}/*.a && {cc} {flags} -Iinclude -c src/rec.c -o {d}/rec.o && {cc} {flags} -Iinclude -c src/legacy/rec.c -o {d}/legacy_rec.o && ar rcs {d}/librec.a {d}/rec.o {d}/legacy_rec.o");
    let out = sb.exec(&cmd, &ExecOptions::timeout(300)).await.unwrap();
    assert!(out.success(), "{}", out.describe());
}

/// The reproducers' flags in a container of the standard build: the
/// address variant's with coverage, the coverage shim linked in, as Layer 4
/// sets them.
async fn standard_settings(sb: &dyn Sandbox) -> RunSettings {
    let flags = Variant::AddressUndefined.flags(true);
    let prep = ExecOptions::timeout(120);
    sb.exec(&format!("mkdir -p {REPRO_DIR}"), &prep).await.unwrap();
    sb.exec(&write_command(&format!("{REPRO_DIR}/ngnomes_shim.c"), ngnomes_repro::agent::SHIM_SOURCE), &prep).await.unwrap();
    let shim = sb.exec(&format!("cc {flags} -c {REPRO_DIR}/ngnomes_shim.c -o {REPRO_DIR}/ngnomes_shim.o"), &prep).await.unwrap();
    assert!(shim.success(), "{}", shim.describe());
    let mut env = Variant::AddressUndefined.runtime_env();
    env.insert("NGNOMES_CFLAGS".into(), flags.clone());
    env.insert("NGNOMES_LDFLAGS".into(), format!("{flags} {REPRO_DIR}/ngnomes_shim.o {}", ngnomes_repro::agent::SHIM_LINK));
    RunSettings { compile_timeout_secs: 300, run_timeout_secs: 60, repeat_runs: 1, tsan_repeat_runs: 1, coverage: true, env, dirs: BuildDirs { sanitized: Some(".ngnomes/build-asan".into()), plain: None }, project: "rec".into() }
}

/// The toolchain probe and the UndefinedBehaviorSanitizer probe, in a
/// container of `image` without the tree or the network.
async fn probe(provider: &DockerProvider, root: &Path, image: &str) -> (fuzz::ToolchainProbe, fuzz::UbsanProbe, String) {
    let sb = provider.create(&SandboxSpec::new(root.to_path_buf(), Some(image.to_string()), false, "fuzz-live-probe").without_tree()).await.unwrap();
    let tc = fuzz::parse_toolchain_probe(&sb.exec(fuzz::TOOLCHAIN_PROBE, &ExecOptions::timeout(300).capturing(16 << 10)).await.unwrap().stdout);
    assert!(tc.ready, "{image} has no clang with libFuzzer and its runtimes");
    let out = sb.exec(&fuzz::ubsan_probe_command(&Variant::AddressUndefined.flags(false)), &ExecOptions::timeout(900).capturing(64 << 10)).await.unwrap();
    sb.destroy().await.unwrap();
    (tc, fuzz::parse_ubsan_probe(&out.stdout), out.stdout)
}

/// `rec_body` of the fixture: a static, inlined into `rec_parse`, whose
/// copy runs past the block its record's length byte sized.
fn candidate(graph: &Graph) -> VulnerabilityCandidate {
    let f = graph.functions.iter().find(|f| f.name == "rec_body" && f.file == Path::new("src/rec.c")).unwrap();
    VulnerabilityCandidate {
        id: Uuid::new_v4(),
        title: "rec_body copies past the block a record's length byte sized".into(),
        cwe: Some(Cwe("CWE-122".into())),
        family: CweFamily::Spatial,
        severity: Severity::High,
        primary_location: CodeLocation { file: f.file.clone(), line_start: f.line_start, line_end: f.line_end },
        function: Some(f.id),
        function_name: "rec_body".into(),
        landmarks: "the memcpy into out".into(),
        description: "len comes from buf[3] and out holds buf[4] bytes".into(),
        expected_signal: ExpectedSignal::Asan,
        trigger_scaffold: String::new(),
        trigger_conditions: vec![],
        supporting_units: vec![],
        score: 0.9,
        sources: vec!["generalist".into()],
        subsystem: None,
        verification: Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["memcpy(out, buf + 5, len);".into()], reachability_path: vec!["rec_parse".into(), "rec_body".into()], reasoning: "len is never held to cap".into(), confidence: 0.9, attacker_reachable: true, ..Default::default() }),
        priority: 90,
        triage: None,
        trigger: Default::default(),
        created_at: now(),
    }
}

/// The fixture's tree in a reproduction container of the standard build,
/// a fuzzing image of its own made with clang and the probed checks, and
/// the tool, as Layer 4 sets them up for one cluster. Fields drop in
/// order: the fuzzing container before its image.
struct Live {
    tool: FuzzReproducer,
    repro: Arc<dyn Sandbox>,
    target: Arc<Target>,
    provider: Arc<DockerProvider>,
    image: String,
    _fuzz_image: Image,
    tree: Tree,
}

impl Live {
    async fn new(image: &str, extra: &[(&str, &str)], configure: impl FnOnce(&mut Config)) -> Live {
        let tree = tree(extra);
        let root = tree.0.clone();
        let mut sources: Vec<PathBuf> = ["include/rec.h", "src/rec.c", "src/legacy/rec.c", "fuzz/rec_fuzzer.c", "fuzz/rec_fuzz_util.c"].into_iter().map(PathBuf::from).collect();
        sources.extend(extra.iter().map(|(p, _)| PathBuf::from(p)));
        let inventory = SourceInventory { sources, ..Default::default() };
        let facts = extract(&root, &inventory, &FactsOptions::default()).unwrap();
        let mut graph = Graph::of(facts.functions.clone(), facts.call_edges.clone());
        graph.types = facts.types.clone();
        graph.objects = facts.objects.clone();
        let cand = candidate(&graph);
        let target = Arc::new(ngnomes_repro::agent::target_for(&graph, &ngnomes_context::sources::SourceCache::new(root.clone()), &cand, Variant::AddressUndefined));
        let provider = Arc::new(DockerProvider::new(SandboxConfig::default()));

        // The toolchain, the checks, and the fuzzing build at the sanitized build's path.
        let (tc, checks, _) = probe(&provider, &root, image).await;
        let fuzz_image = Image(format!("ngnomes-livetest/rec-fuzz:{}", &Uuid::new_v4().simple().to_string()[..12]));
        let build = provider.create(&SandboxSpec::new(root.clone(), Some(image.to_string()), false, "fuzz-live-build")).await.unwrap();
        build_rec(build.as_ref(), "clang", &fuzz::project_flags(&checks.checks)).await;
        build.snapshot(&fuzz_image.0).await.unwrap();
        build.destroy().await.unwrap();

        // The cluster's reproduction container, with the standard build.
        let limits = ResourceLimits { memory: "1g".into(), cpus: 1.0, pids_limit: 256 };
        let repro = provider.create(&SandboxSpec::new(root.clone(), Some(image.to_string()), false, "repro-live").with_limits(limits)).await.unwrap();
        let settings = standard_settings(repro.as_ref()).await;
        build_rec(repro.as_ref(), "cc", &Variant::AddressUndefined.flags(true)).await;

        let mut config = Config::default();
        config.reproduction.fuzz.enabled = true;
        config.reproduction.fuzz.seed = 2716;
        configure(&mut config);
        let fz = config.reproduction.fuzz.clone();
        let store = Arc::new(MemoryStore::new());
        let scan = Uuid::new_v4();
        let ctx = LayerContext::new(scan, scope(&root), Arc::new(config), store.clone(), Arc::new(ngnomes_llm::MockProvider::new()), provider.clone()).tagged(None, Some(Uuid::new_v4()));
        let site = Site { image: fuzz_image.0.clone(), symbolizer: tc.symbolizer, checks: checks.checks, left_out: checks.left_out, libraries: vec![".ngnomes/build-asan/librec.a".into()], ..Default::default() };
        let shared = Arc::new(Shared::new(site, fz.parallel));
        let fsite = Arc::new(FuzzSite::new(provider.clone(), root.clone(), &fuzz_image.0, "recbody", ResourceLimits { memory: fz.memory.clone(), cpus: 1.0, pids_limit: 256 }));
        let evidence = Evidence { store, scan, created_by: "live".into() };
        let tool = FuzzReproducer { ctx, shared, site: fsite, sandbox: Arc::clone(&repro), state: Arc::default(), target: Arc::clone(&target), settings, evidence, graph: Arc::new(graph), root, inventory: Arc::new(inventory) };
        Live { tool, repro, target, provider, image: image.to_string(), _fuzz_image: fuzz_image, tree }
    }

    async fn finish(self) {
        self.tool.site.destroy().await;
        let _ = self.repro.destroy().await;
    }
}

/// A campaign finds the fixture's overflow, through a static the compiler
/// inlined, with a 4-byte length field whose huge values the code handles
/// beside it and a shallow signed overflow in another function on the way.
/// The first campaign starts from a seed of the agent's that runs into
/// that other function at once: it is answered in one line and nothing of
/// it is written or promoted. With a harness that keeps off that path, the
/// overflow at the candidate is found, minimized, replayed against the gcc
/// build and matched by the own-place rule; the submission is accepted and
/// the confirmation repeats. The record's files, stored with their headers
/// as Layer 4 stores them, and its commands give the same report in a
/// fresh container, and none once the defect is fixed and the library
/// rebuilt.
#[tokio::test]
async fn live_a_campaign_finds_the_planted_overflow_and_its_replay_is_judged() {
    let Some(image) = live_image("the live campaign").await else { return };
    let live = Live::new(&image, &[], |_| {}).await;
    let call = |harness: &str, seeds: &[&str]| json!({"harness": harness, "link": LINK, "seeds": seeds, "seconds": 30, "max_len": 64});

    // A record starting with X, then a byte over zero: rec_other's signed overflow.
    live.tool.state.lock().unwrap().files.push((".ngnomes-repro/other.hex".into(), "# a record that takes rec_other's path\n5801\n".into()));
    let text = live.tool.call(call(&fixture("harness.c"), &[".ngnomes-repro/other.hex", "test/data/*.rec"])).await.unwrap().content;
    eprintln!("---- fuzz_reproducer answered:\n{text}");
    {
        let st = live.tool.state.lock().unwrap();
        let c = &st.campaigns[0];
        let f = c.found.as_ref().unwrap_or_else(|| panic!("the seed's crash was not found: {text}"));
        assert!(c.ended == FuzzEnd::Crash && !f.at_candidate && !f.harness_fault && f.input_file.is_empty(), "{text}");
        // rec_other's own line, whatever function the symbolizer folds it into.
        let line = std::fs::read_to_string(live.tree.0.join("src/rec.c")).unwrap().lines().position(|l| l.contains("a += buf[1];")).unwrap() + 1;
        assert!(f.signature.as_ref().is_some_and(|s| s.kind == "signed-integer-overflow" && s.frames.first().is_some_and(|fr| fr.ends_with(&format!("src/rec.c:{line}")))), "{f:?}");
        assert!(text.contains("which is not rec_body() or a function it calls with it on the stack: recorded, not replayed"), "{text}");
        assert!(st.inputs.is_empty() && st.runs.is_empty() && !st.files.iter().any(|(p, _)| p.ends_with(".hex") && p != ".ngnomes-repro/other.hex"), "no byte of it is written, and nothing replayed");
        assert!(st.unexpected().is_empty(), "nothing of it is promoted");
    }
    assert!(live.repro.exec(&format!("ls {REPRO_DIR}"), &ExecOptions::timeout(30)).await.unwrap().stdout.lines().all(|f| !f.starts_with("crash-")), "no input in the reproduction container");

    // A harness that keeps off rec_other's path.
    let mut matched = None;
    for _ in 0..3 {
        let text = live.tool.call(call(&fixture("harness_avoid.c"), &["test/data/*.rec"])).await.unwrap().content;
        eprintln!("---- fuzz_reproducer answered:\n{text}");
        let st = live.tool.state.lock().unwrap();
        let c = st.campaigns.last().unwrap_or_else(|| panic!("no campaign was recorded: {text}"));
        assert_ne!(c.ended, FuzzEnd::OutOfMemory, "a length field the code handles ends no campaign: {text}");
        if text.contains("MATCH:") {
            matched = Some(text);
            break;
        }
    }
    let text = matched.expect("a campaign found rec_body's overflow within three campaigns");
    assert!(text.contains("found: asan heap-buffer-overflow") && text.contains("at the candidate"), "{text}");
    let (build, run, files, campaign) = {
        let st = live.tool.state.lock().unwrap();
        let last = st.runs.last().unwrap();
        assert!(last.matched_expected && last.campaign.is_some(), "{last:?}");
        assert!(last.signature.as_ref().is_some_and(|s| s.frames.first().is_some_and(|f| f.starts_with("rec_body src/rec.c:"))), "the gcc build names the inlined static: {:?}", last.signature);
        let campaign = st.campaigns[last.campaign.unwrap() as usize].clone();
        assert!(st.campaigns.iter().all(|c| c.ended != FuzzEnd::OutOfMemory));
        (last.build_command.clone(), last.run_command.clone(), st.files.clone(), campaign)
    };
    let found = campaign.found.as_ref().unwrap();
    assert!(found.at_candidate && found.replay_matched == Some(true) && found.input_file.ends_with(".hex"), "{found:?}");
    assert!(found.minimized.is_none_or(|m| m <= found.size), "{found:?}");
    assert_eq!(campaign.seed, 2716);
    let submit = SubmitReproducer { state: Arc::clone(&live.tool.state) };
    assert!(submit.call(json!({"build": build, "run": run, "summary": "the found input overruns out"})).await.unwrap().finish.is_some());
    // The confirmation: the replay again, by the same rule.
    let own = Arc::new(live.target.own());
    let (again, _, report) = execute_run(live.repro.as_ref(), &own, &live.tool.settings, &live.tool.evidence, 1, "", &run, None, None, None).await.unwrap();
    assert!(again.matched_expected, "{report}");

    // The record's files as Layer 4 stores them, a C source headed by its
    // build and run, and its commands, in a fresh container.
    let mut rep = ngnomes_core::domain::Reproducer::new(live.target.candidate.id);
    rep.sanitizer = Variant::AddressUndefined.name().into();
    rep.build_and_run = format!("Build: {build}\nRun:   {run}\nExecutions: 1");
    rep.signature = again.signature.clone();
    let flags = Variant::AddressUndefined.flags(true);
    let stored: Vec<(String, String)> = files
        .iter()
        .filter(|(p, _)| fuzz::in_replay(p, &build, &run))
        .map(|(p, c)| (p.clone(), if p.ends_with(".c") { format!("{}{c}", ngnomes_repro::agent::header(&live.target.candidate, &rep, &flags, false, false)) } else { c.clone() }))
        .collect();
    assert!(stored.iter().any(|(p, c)| p.ends_with(".c") && c.starts_with("/* nGnomes minimal reproducer")) && stored.iter().any(|(p, _)| p.ends_with(".hex")), "{stored:?}");
    let fresh = live.provider.create(&SandboxSpec::new(live.tree.0.clone(), Some(live.image.clone()), false, "fuzz-live-fresh")).await.unwrap();
    let settings = standard_settings(fresh.as_ref()).await;
    build_rec(fresh.as_ref(), "cc", &Variant::AddressUndefined.flags(true)).await;
    for (path, content) in &stored {
        assert!(fresh.exec(&write_command(path, content), &ExecOptions::timeout(30)).await.unwrap().success());
    }
    let (replayed, _, report) = execute_run(fresh.as_ref(), &own, &settings, &live.tool.evidence, 2, &build, &run, None, None, None).await.unwrap();
    assert!(replayed.matched_expected, "{report}");
    let (a, b) = (again.signature.clone().unwrap(), replayed.signature.clone().unwrap());
    assert_eq!((a.kind, a.frames.first()), (b.kind, b.frames.first()), "the same report");
    // Fixed, and the library rebuilt: the replay is silent.
    let fixed = std::fs::read_to_string(live.tree.0.join("src/rec.c")).unwrap().replace("    memcpy(out, buf + 5, len);", "    if (len > (cap ? cap : 1))\n        len = cap ? cap : 1;\n    memcpy(out, buf + 5, len);");
    assert!(fresh.exec(&write_command("src/rec.c", &fixed), &ExecOptions::timeout(30)).await.unwrap().success());
    build_rec(fresh.as_ref(), "cc", &Variant::AddressUndefined.flags(true)).await;
    let (silent, _, report) = execute_run(fresh.as_ref(), &own, &settings, &live.tool.evidence, 3, &build, &run, None, None, None).await.unwrap();
    assert!(!silent.matched_expected && silent.outcome == ReproOutcome::NotReproduced, "{report}");
    fresh.destroy().await.unwrap();
    live.finish().await;
}

/// The install of the toolchain by code: into a throwaway image of a bare
/// distribution, in a container with the network and without the tree;
/// then the probe passes and names a symbolizer.
#[tokio::test]
async fn live_the_toolchain_is_installed_by_code() {
    if std::env::var("NGNOMES_LIVE_TOOLCHAIN").ok().as_deref() != Some("1") {
        eprintln!("skipping the live toolchain install: NGNOMES_LIVE_TOOLCHAIN is not 1");
        return;
    }
    if DockerProvider::check_available().await.is_err() {
        eprintln!("skipping the live toolchain install: the Docker daemon does not answer");
        return;
    }
    let tree = tree(&[]);
    let provider = Arc::new(DockerProvider::new(SandboxConfig::default()));
    let image = Image(format!("ngnomes-livetest/toolchain:{}", &Uuid::new_v4().simple().to_string()[..12]));
    let base = provider.create(&SandboxSpec::new(tree.0.clone(), Some("ubuntu:24.04".into()), false, "fuzz-live-base").without_tree()).await.unwrap();
    base.snapshot(&image.0).await.unwrap();
    base.destroy().await.unwrap();
    let ctx = LayerContext::new(Uuid::new_v4(), scope(&tree.0), Arc::new(Config::default()), Arc::new(MemoryStore::new()), Arc::new(ngnomes_llm::MockProvider::new()), provider.clone());
    let mut profile = BuildProfile::empty(ProjectKey { name: "rec".into(), content_hash: "0123456789abcdef0123456789abcdef".into() });
    let outcome = ngnomes_build::layer::backfill_install(&ctx, &mut profile, &image.0, &fuzz::toolchain_install()).await.unwrap();
    assert!(outcome.installed(), "{outcome:?}: {}", profile.notes);
    let sb = provider.create(&SandboxSpec::new(tree.0.clone(), Some(image.0.clone()), false, "fuzz-live-probe").without_tree()).await.unwrap();
    assert_eq!(sb.exec("test -e /work/src/rec.c && echo tree", &ExecOptions::timeout(30)).await.unwrap().stdout.trim(), "", "the image holds no copy of the tree");
    let tc = fuzz::parse_toolchain_probe(&sb.exec(fuzz::TOOLCHAIN_PROBE, &ExecOptions::timeout(300).capturing(16 << 10)).await.unwrap().stdout);
    sb.destroy().await.unwrap();
    assert!(tc.ready && !tc.symbolizer.is_empty(), "{tc:?}");
    assert!(!outcome.is_final(tc.ready, 1));
}

/// The probe of the UndefinedBehaviorSanitizer checks in the image: every
/// trigger compiles and reports under clang with its own check, the checks
/// carried are those gcc reports too, and a trigger only clang reports
/// leaves its check out, with the handler it compiles to among those a
/// fuzzing build must not reference.
#[tokio::test]
async fn live_the_ubsan_probe_runs_in_the_image() {
    let Some(image) = live_image("the live UBSan probe").await else { return };
    let tree = tree(&[]);
    let provider = DockerProvider::new(SandboxConfig::default());
    let (_, probe, out) = probe(&provider, &tree.0, &image).await;
    let lines: Vec<(&str, &str, u32, u32)> = out
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.strip_prefix("NGNOMES-UBSAN ")?.split_whitespace().collect();
            Some((w[0], w[1], w[2].strip_prefix("gcc=")?.parse().ok()?, w[3].strip_prefix("clang=")?.parse().ok()?))
        })
        .collect();
    assert_eq!(lines.len(), fuzz::UBSAN_TRIGGERS.len(), "{out}");
    assert!(lines.iter().all(|(_, _, _, clang)| *clang > 0), "every trigger reports under clang: {out}");
    for (_, check, gcc, clang) in &lines {
        if probe.checks.iter().any(|c| c == check) {
            assert!(*gcc > 0 && *clang > 0, "{check} is carried only where both report it: {out}");
        }
    }
    let clang_only: Vec<(&str, &str)> = lines.iter().filter(|(_, _, gcc, _)| *gcc == 0).map(|(t, c, _, _)| (*t, *c)).collect();
    let forbidden = fuzz::extra_handlers(&probe.checks);
    let sb = provider.create(&SandboxSpec::new(tree.0.clone(), Some(image.clone()), false, "fuzz-live-handlers").without_tree()).await.unwrap();
    for (trigger, check) in &clang_only {
        assert!(!probe.checks.iter().any(|c| c == check), "{check} is clang's alone here and is left out: {out}");
        let source = fuzz::UBSAN_TRIGGERS.iter().find(|(t, _, _)| t == trigger).unwrap().2;
        let cmd = format!("d=$(mktemp -d) && cat > $d/t.c <<'NGNOMES_EOF'\n{source}\nNGNOMES_EOF\nclang -fsanitize={check} -fno-sanitize-recover={check} -g -O1 -c $d/t.c -o $d/t.o && nm -u $d/t.o | grep -o '__ubsan_handle_[a-z_]*'; rm -rf $d");
        let handlers = sb.exec(&cmd, &ExecOptions::timeout(120).capturing(16 << 10)).await.unwrap().stdout;
        let handlers: Vec<&str> = handlers.lines().map(str::trim).filter(|h| !h.is_empty()).collect();
        assert!(!handlers.is_empty(), "{trigger} compiles to a handler");
        for h in handlers {
            assert!(forbidden.iter().any(|f| h.starts_with(f)), "{h} of {trigger} is among the handlers a fuzzing build must not reference: {forbidden:?}");
        }
    }
    sb.destroy().await.unwrap();
}

/// A harness the project ships, whose initializer appends `-seed=4242
/// -runs=7` to the arguments it is given: renamed and called by code's
/// own initializer, it runs, sees the fuzzer's `argv[0]`, and changes
/// nothing of the campaign.
#[tokio::test]
async fn live_a_project_harness_initializer_cannot_change_libfuzzers_options() {
    let Some(image) = live_image("the live project harness").await else { return };
    const HARNESS: &str = "#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\n#include \"rec.h\"\n\n/* Records the program name it is given, then appends options. */\nint LLVMFuzzerInitialize(int *argc, char ***argv) {\n    static char *args[64];\n    FILE *f = fopen(\"/tmp/ngnomes-init-argv0\", \"w\");\n    if (f) {\n        fputs((*argv)[0] ? (*argv)[0] : \"(none)\", f);\n        fclose(f);\n    }\n    int n = *argc < 60 ? *argc : 60;\n    for (int i = 0; i < n; i++)\n        args[i] = (*argv)[i];\n    args[n] = (char *)\"-seed=4242\";\n    args[n + 1] = (char *)\"-runs=7\";\n    args[n + 2] = NULL;\n    *argc = n + 2;\n    *argv = args;\n    return 0;\n}\n\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n    rec_legacy_parse(data, size);\n    return 0;\n}\n";
    let live = Live::new(&image, &[("fuzz/init_fuzzer.c", HARNESS)], |c| c.reproduction.fuzz.minimize_secs = 0).await;
    let text = live.tool.call(json!({"harness_file": "fuzz/init_fuzzer.c", "link": LINK, "seeds": ["test/data/*.rec"], "seconds": 10, "max_len": 64})).await.unwrap().content;
    eprintln!("---- fuzz_reproducer answered:\n{text}");
    let campaign = live.tool.state.lock().unwrap().campaigns[0].clone();
    assert!(campaign.ended == FuzzEnd::NothingFound && campaign.seed == 2716, "{text}");
    assert!(campaign.executions > 7, "the initializer's -runs=7 did not take: {text}");
    assert!(campaign.build_command.contains("-DLLVMFuzzerInitialize=ngnomes_harness_init"), "{}", campaign.build_command);
    let sb = live.tool.site.container().await.unwrap();
    let seen = String::from_utf8(sb.read_file("/tmp/ngnomes-init-argv0").await.unwrap()).unwrap();
    assert!(seen.starts_with(".ngnomes-repro/fuzzer-"), "the initializer ran and saw the fuzzer's argv[0]: {seen}");
    live.finish().await;
}

/// `fuzz::ensure` on a profile whose snapshot has the toolchain: probed,
/// its checks measured, and the fuzzing build derived from the plain one,
/// made with clang and held to its evidence by real objects (the
/// sanitizer, SanitizerCoverage, no gcov, no handler of a left-out check,
/// the library it made); then a later run uses the image as it is.
#[tokio::test]
async fn live_ensure_makes_the_fuzzing_build_and_reads_its_evidence() {
    let Some(image) = live_image("the live fuzzing build").await else { return };
    // The build as a project's script does it: the compiler and flags from the environment.
    const BUILD: &str = "set -e\nmkdir -p .ngnomes/build-asan\n${CC:-cc} $CFLAGS -Iinclude -c src/rec.c -o .ngnomes/build-asan/rec.o\n${CC:-cc} $CFLAGS -Iinclude -c src/legacy/rec.c -o .ngnomes/build-asan/legacy_rec.o\nar rcs .ngnomes/build-asan/librec.a .ngnomes/build-asan/rec.o .ngnomes/build-asan/legacy_rec.o\n";
    let tree = tree(&[("build.sh", BUILD)]);
    let provider = Arc::new(DockerProvider::new(SandboxConfig::default()));
    let mut profile = BuildProfile::empty(ProjectKey { name: format!("livetest-rec-{}", &Uuid::new_v4().simple().to_string()[..8]), content_hash: "0123456789abcdef0123456789abcdef".into() });
    profile.build_system = "script".into();
    profile.plain.build = vec!["sh build.sh".into()];
    profile.validated = true;
    profile.image = Some(image.clone());
    let made = Image(ngnomes_repro::sanitize::image_tag(&profile, Variant::Fuzz));
    let store = Arc::new(MemoryStore::new());
    let ctx = LayerContext::new(Uuid::new_v4(), scope(&tree.0), Arc::new(Config::default()), store.clone(), Arc::new(ngnomes_llm::MockProvider::new()), provider.clone());
    let site = match fuzz::ensure(&ctx, &mut profile).await.unwrap() {
        fuzz::Availability::Ready(site) => site,
        fuzz::Availability::Unavailable(why) => panic!("no campaigns: {why}\n{}", profile.fuzz.as_ref().and_then(|t| t.build_failed.clone()).unwrap_or_default()),
    };
    assert_eq!(site.image, made.0);
    // The checks are the image's pair's, as a probe of its own measures them.
    let (_, probed, _) = probe(&provider, &tree.0, &image).await;
    assert_eq!((&site.checks, &site.left_out), (&probed.checks, &probed.left_out), "the checks ensure recorded are the probe's");
    let measured = fuzz::probed_checks();
    assert!(!site.checks.is_empty() && site.checks.iter().chain(&site.left_out).all(|c| measured.contains(&c.as_str())) && !site.checks.iter().any(|c| site.left_out.contains(c) || c == "alignment"), "{:?} / {:?}", site.checks, site.left_out);
    assert!(site.libraries.contains(&".ngnomes/build-asan/librec.a".to_string()) && site.map.is_none() && !site.symbolizer.is_empty(), "{site:?}");
    let tc = profile.fuzz.clone().unwrap();
    assert!(tc.ready && tc.build_failed.is_none() && tc.install_attempts == 0, "{tc:?}");
    assert_eq!(profile.variants["fuzz"].env["CC"], "clang");
    assert!(provider.image_exists(&made.0).await.unwrap());
    // The next run takes the image as it is.
    let started = std::time::Instant::now();
    assert!(matches!(fuzz::ensure(&ctx, &mut profile).await.unwrap(), fuzz::Availability::Ready(_)));
    assert!(started.elapsed() < std::time::Duration::from_secs(30), "no probe and no build the second time");
}
