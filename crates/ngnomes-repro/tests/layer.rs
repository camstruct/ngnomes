//! Layer 4 end to end on a fixture: clustering, lazy sanitizer variant,
//! reproduction in a scripted sandbox, promotion of unexpected signals.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_analysis::{extract, FactsOptions};
use ngnomes_core::config::Config;
use ngnomes_core::domain::{now, BuildProfile, CodeLocation, CweFamily, ExpectedSignal, ReproOutcome, Severity, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_llm::{ChatRequest, ChatResponse, LlmProvider, Role, ToolCall, Usage};
use ngnomes_orchestrator::{inventory, Layer, LayerContext};
use ngnomes_repro::ReproductionLayer;
use ngnomes_sandbox::{ScriptedProvider, ScriptedSandbox};
use ngnomes_store::{MemoryStore, Store};
use serde_json::json;
use uuid::Uuid;

fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-repro-{}", Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/pkt.h", "struct pkt; typedef struct pkt pkt_t;\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n);\npkt_t *pkt_new(void);\nint pkt_load(pkt_t *p, const char *path);\n"),
        ("src/pkt_internal.h", "struct pkt { unsigned char buf[64]; unsigned len; };\n"),
        ("src/pkt.c", "#include <string.h>\n#include <stdlib.h>\n#include \"pkt.h\"\n#include \"pkt_internal.h\"\nstatic int ok(unsigned n) { return n <= 65; }\npkt_t *pkt_new(void) { pkt_t *p = malloc(sizeof *p); p->len = 0; return p; }\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n) {\n    if (!ok(n)) return -1;\n    memcpy(p->buf, d, n);\n    p->len = n;\n    return 0;\n}\nint pkt_load(pkt_t *p, const char *path) { unsigned char d[80] = {0}; return pkt_parse(p, d, 65); }\n"),
        ("src/main.c", "#include \"pkt.h\"\nint main(void) { pkt_t *p = pkt_new(); return pkt_load(p, \"x\"); }\n"),
        ("test/test_pkt.c", "#include \"pkt.h\"\nint main(void) { pkt_t *p = pkt_new(); return pkt_parse(p, (const unsigned char*)\"abc\", 3); }\n"),
        ("Makefile", "all:\n\tcc -Iinclude -Isrc src/pkt.c src/main.c -o pkt\n"),
    ];
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    root
}

fn scope(root: &Path) -> ScanScope {
    ScanScope { root: root.to_path_buf(), kind: ScanKind::Full, operator: "cam".into() }
}

#[allow(clippy::too_many_arguments)]
fn candidate(name: &str, title: &str, family: CweFamily, signal: ExpectedSignal, path: &[&str], priority: u32, store: &MemoryStore, scan: Uuid) -> VulnerabilityCandidate {
    let f = store.functions(scan).unwrap().into_iter().find(|f| f.name == name).expect(name);
    VulnerabilityCandidate {
        id: Uuid::new_v4(),
        title: title.into(),
        cwe: Some(ngnomes_core::domain::Cwe("CWE-787".into())),
        family,
        severity: Severity::High,
        primary_location: CodeLocation { file: f.file.clone(), line_start: f.line_start, line_end: f.line_end },
        function: Some(f.id),
        function_name: name.into(),
        landmarks: "the memcpy() into p->buf after the ok(n) check".into(),
        description: "ok() allows n == 65 but buf is 64 bytes".into(),
        expected_signal: signal,
        trigger_scaffold: "pkt_new then pkt_parse with n = 65".into(),
        trigger_conditions: vec!["n == 65".into()],
        supporting_units: vec![],
        score: 0.9,
        sources: vec!["generalist".into()],
        subsystem: None,
        verification: Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["return n <= 65".into()], reachability_path: path.iter().map(|s| s.to_string()).collect(), reasoning: "off by one".into(), confidence: 0.9, attacker_reachable: true, ..Default::default() }),
        priority,
        triage: None, trigger: Default::default(),
        created_at: now(),
    }
}

/// Seeds facts, a validated profile with a snapshot image, and candidates.
fn seed(root: &Path, store: &MemoryStore, scan: Uuid, cfg: &Config) -> (Uuid, Uuid) {
    facts_and_profile(root, store, scan, cfg, true);
    let a = candidate("pkt_parse", "memcpy into p->buf overflows by one", CweFamily::Spatial, ExpectedSignal::Asan, &["main", "pkt_load", "pkt_parse"], 90, store, scan);
    let b = candidate("pkt_load", "pkt_load passes 65 bytes into pkt_parse", CweFamily::Spatial, ExpectedSignal::Asan, &["main", "pkt_load"], 80, store, scan);
    store.put_candidate(scan, a.clone()).unwrap();
    store.put_candidate(scan, b.clone()).unwrap();
    (a.id, b.id)
}

/// The facts of a tree as Layer 2 stores them (the typedef names only
/// where `typedefs` says they were recorded), and a validated profile with
/// a snapshot image.
fn facts_and_profile(root: &Path, store: &MemoryStore, scan: Uuid, cfg: &Config, typedefs: bool) {
    let scope = scope(root);
    let inv = inventory::resolve(&scope).unwrap();
    store.put_inventory(scan, inv.clone()).unwrap();
    let facts = extract(root, &inv, &FactsOptions::default()).unwrap();
    for f in &facts.functions {
        store.put_function(scan, f.clone()).unwrap();
    }
    for e in &facts.call_edges {
        store.put_call_edge(scan, e.clone()).unwrap();
    }
    if typedefs {
        store.put_typedefs(scan, facts.typedefs.clone()).unwrap();
    }
    let key = ngnomes_build::project_key(root, &inv, &ngnomes_build::layer::env_fingerprint(&cfg.sandbox)).unwrap();
    let mut profile = BuildProfile::empty(key);
    profile.build_system = "make".into();
    profile.plain.build = vec!["make".into()];
    profile.validated = true;
    profile.validation = ngnomes_core::domain::ValidationScope::Full;
    profile.image = Some("ngnomes/pkt:abc".into());
    store.put_build_profile(profile).unwrap();
}

fn ctx(root: &Path, store: Arc<MemoryStore>, llm: Arc<dyn LlmProvider>, config: Config, sandbox: Arc<ScriptedSandbox>) -> LayerContext {
    ctx_in(Uuid::new_v4(), root, store, llm, config, sandbox)
}

/// A context for a given scan: a resume of it.
fn ctx_in(scan: Uuid, root: &Path, store: Arc<MemoryStore>, llm: Arc<dyn LlmProvider>, config: Config, sandbox: Arc<ScriptedSandbox>) -> LayerContext {
    let provider = ScriptedProvider::new(sandbox);
    provider.with_image("ngnomes/pkt:abc");
    LayerContext::new(scan, scope(root), Arc::new(config), store, llm, Arc::new(provider))
}

const BUILD: &str = "cc $NGNOMES_CFLAGS -Iinclude -Isrc .ngnomes-repro/repro.c src/pkt.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
const RUN: &str = "./.ngnomes-repro/repro";

/// Clustering → JSON; reproducer agent → write, run, submit (or keep running).
struct RoutingMock {
    requests: Mutex<Vec<ChatRequest>>,
}
impl RoutingMock {
    fn new() -> Arc<Self> {
        Arc::new(Self { requests: Mutex::new(vec![]) })
    }
    fn count(&self, needle: &str) -> usize {
        self.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains(needle))).count()
    }
}
#[async_trait]
impl LlmProvider for RoutingMock {
    fn name(&self) -> &str {
        "routing"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        let mut resp = if system.contains("ROOT CAUSE") {
            let ids: Vec<String> = user.lines().filter_map(|l| l.split("id ").nth(1).map(|r| r.split(' ').next().unwrap_or("").to_string())).collect();
            ChatResponse::text(json!({"clusters": [{"members": ids, "rationale": "both are the n == 65 off-by-one reached through pkt_parse"}]}).to_string())
        } else if system.contains("MINIMAL REPRODUCERS") {
            let tool_msgs: Vec<&str> = req.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.as_str()).collect();
            match tool_msgs.len() {
                0 => ChatResponse::calls(vec![ToolCall { id: "w".into(), name: "write_reproducer".into(), arguments: json!({"path": "repro.c", "content": "#include \"pkt.h\"\nint main(void){ unsigned char d[80]={0}; pkt_t *p = pkt_new(); return pkt_parse(p, d, 65); }"}) }]),
                1 => ChatResponse::calls(vec![ToolCall { id: "r".into(), name: "run_reproducer".into(), arguments: json!({"build": BUILD, "run": RUN}) }]),
                _ if tool_msgs.last().unwrap().contains("MATCH") => ChatResponse::calls(vec![ToolCall { id: "s".into(), name: "submit_reproducer".into(), arguments: json!({"build": BUILD, "run": RUN, "summary": "65 bytes into a 64-byte buffer"}) }]),
                _ => ChatResponse::calls(vec![ToolCall { id: "r2".into(), name: "run_reproducer".into(), arguments: json!({"build": "", "run": RUN}) }]),
            }
        } else {
            ChatResponse::text("{}")
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// The fixture's overflow as a driver that goes through `pkt_load`, the
/// tree's own entry to it, raises it.
const ASAN: &str = "=================================================================\n==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nWRITE of size 65 at 0x6020 thread T0\n    #0 0x1 in __asan_memcpy /src/libsanitizer/asan/asan_interceptors_memintrinsics.cpp:22\n    #1 0x2 in pkt_parse /work/src/pkt.c:9:5\n    #2 0x3 in pkt_load /work/src/pkt.c:13:60\n    #3 0x4 in main /work/.ngnomes-repro/repro.c:2:60\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/pkt.c:9:5 in pkt_parse\n";
const UBSAN: &str = "/work/src/pkt.c:7:12: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n    #0 0x1 in pkt_new /work/src/pkt.c:7:12\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:2:40\n";
const GCOV: &str = r#"{"files":[{"file":"src/pkt.c","functions":[{"name":"pkt_parse","execution_count":1},{"name":"pkt_new","execution_count":1}],"lines":[{"line_number":8,"count":1},{"line_number":9,"count":1}]}]}"#;

fn scripted(run_stderr: &str) -> Arc<ScriptedSandbox> {
    let sb = Arc::new(ScriptedSandbox::new());
    sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nGCNO=3\nGCOV=yes\n");
    sb.on_stdout("gcov", "DUMPED");
    sb.with_file(ngnomes_repro::coverage::DUMP_PATH, GCOV);
    sb.on(RUN, 1, run_stderr);
    sb
}

#[tokio::test]
async fn clusters_builds_variant_reproduces_and_records_evidence() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted(ASAN);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (a, b) = seed(&root, &store, c.scan, &cfg);

    let report = ReproductionLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.starts_with("2 candidate(s) → 1 root-cause cluster(s) (1 merged)"), "{s}");
    assert!(s.contains("variants: address+undefined: built ngnomes/") && s.contains("-address-undefined:"), "{s}");
    assert!(s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    assert!(!s.contains("flaky"), "{s}");
    assert!(s.contains("first: memcpy into p->buf overflows by one (asan heap-buffer-overflow)"), "{s}");
    assert_eq!(llm.count("ROOT CAUSE"), 1);
    assert_eq!(llm.count("MINIMAL REPRODUCERS"), 3, "write, run, submit");

    // Cluster: pkt_parse is the representative (pkt_load's path passes through it).
    let clusters = store.clusters(c.scan).unwrap();
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].representative, a);
    assert_eq!(clusters[0].members, vec![a, b]);
    assert_eq!(clusters[0].shared_callee.as_deref(), Some("pkt_parse"));

    // Variant: built from the snapshot, validated by evidence, snapshotted, recorded on the profile.
    let snaps = sb.snapshots();
    assert_eq!(snaps.len(), 1);
    assert!(snaps[0].starts_with("ngnomes/") && snaps[0].contains("-address-undefined:"), "{}", snaps[0]);
    let profiles = store.build_profiles().unwrap();
    assert_eq!(profiles[0].sanitized_images["address+undefined"], snaps[0]);
    assert!(profiles[0].sanitized.as_ref().unwrap().env["CFLAGS"].contains("-fsanitize=address,undefined"));
    let cmds = sb.commands();
    assert!(cmds.iter().any(|c| c == "make"), "variant build ran the plain build with sanitizer env: {cmds:?}");
    assert!(cmds.iter().any(|c| c.contains("ngnomes_shim.c")), "coverage shim compiled");
    assert!(cmds.iter().any(|c| c.contains("cat > '.ngnomes-repro/repro.c'")));
    assert!(cmds.iter().any(|c| c.starts_with("cc $NGNOMES_CFLAGS")));
    assert_eq!(cmds.iter().filter(|c| c.as_str() == RUN).count(), 2, "one matched run plus the confirmation re-run");
    assert!(cmds.iter().any(|c| c.contains("*.gcda") && c.contains("-newer")), "coverage dumped after the run");
    let specs = {
        let p = c.sandboxes.clone();
        // The provider recorded one spec per container: variant build + reproduction.
        let _ = p;
        sb.is_destroyed()
    };
    assert!(specs, "containers are torn down");

    // Reproducer record: decided by code from the parsed report.
    let repros = store.reproducers(c.scan).unwrap();
    assert_eq!(repros.len(), 1);
    let r = &repros[0];
    assert_eq!(r.candidate, a);
    assert_eq!(r.cluster, Some(clusters[0].id));
    assert_eq!(r.outcome, ReproOutcome::SanitizerError);
    assert!(r.expected_matched && r.reproduced() && !r.flaky && !r.non_viable);
    assert_eq!(r.sanitizer, "address+undefined");
    let sig = r.signature.as_ref().unwrap();
    assert_eq!(sig.kind, "heap-buffer-overflow");
    assert_eq!(sig.frames[0], "pkt_parse src/pkt.c:9");
    assert!(r.reachability.known && r.reachability.function_reached);
    assert_eq!(r.reachability.lines_reached, vec![8, 9], "ok() and memcpy landmark lines executed");
    // The matched run's answer says what coverage saw, not that no signal fired.
    let told: Vec<String> = llm.requests.lock().unwrap().iter().flat_map(|q| q.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.clone()).collect::<Vec<_>>()).collect();
    let matched = told.iter().find(|t| t.contains("MATCH")).unwrap();
    assert!(matched.contains("reachability: pkt_parse() executed and landmark lines 8,9 ran (of 8,9).") && !matched.contains("no signal fired"), "{matched}");
    assert_eq!(r.iterations, 1);
    assert_eq!(r.runs.len(), 2);
    assert_eq!(r.files, vec![".ngnomes-repro/repro.c"]);
    assert!(r.build_and_run.contains(BUILD) && r.build_and_run.contains(RUN));
    assert!(r.notes.is_empty(), "{}", r.notes);

    // Artifacts: logs, report, coverage, the reproducer's source as it ran, transcript.
    let arts = store.artifacts(c.scan).unwrap();
    let kinds: std::collections::BTreeSet<&str> = arts.iter().map(|a| a.kind.as_str()).collect();
    for k in ["build-log", "run-log", "sanitizer-report", "coverage", "reproducer-source", "transcript"] {
        assert!(kinds.contains(k), "missing artifact kind {k}: {kinds:?}");
    }
    let src = arts.iter().find(|a| a.kind == "reproducer-source").unwrap();
    let bytes = store.artifact_bytes(c.scan, &src.id).unwrap().unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let wrote = sb.commands().into_iter().find(|c| c.contains("cat > '.ngnomes-repro/repro.c'")).unwrap();
    assert!(text.starts_with("#include") && wrote.contains(&text), "the file byte for byte as it was written and ran: {text}");
    assert!(r.artifacts.iter().all(|id| arts.iter().any(|a| &a.id == id)));
    assert!(c.tokens_used().calls >= 4);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn unexpected_signal_is_promoted_and_candidate_stays_unreproduced() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.reproduction.max_iterations = 2;
    cfg.reproduction.step_schedule = vec![3, 3];
    let sb = scripted(UBSAN);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (a, _b) = seed(&root, &store, c.scan, &cfg);

    let report = ReproductionLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("reproduced 0 of 1 cluster(s), 1 not reproduced"), "{s}");
    assert!(s.contains("1 unexpected signal(s) promoted to candidates"), "{s}");

    let repros = store.reproducers(c.scan).unwrap();
    assert_eq!(repros.len(), 2, "the unreproduced cluster and the promoted observation");
    let orig = repros.iter().find(|r| r.candidate == a).unwrap();
    assert_eq!(orig.outcome, ReproOutcome::NotReproduced);
    assert!(!orig.expected_matched);
    assert_eq!(orig.iterations, 2, "no match → every iteration used");
    assert!(orig.runs.iter().all(|r| !r.matched_expected));
    assert!(orig.runs.len() >= 2);

    let cands = store.candidates(c.scan).unwrap();
    assert_eq!(cands.len(), 3);
    let promoted = cands.iter().find(|c| c.sources == vec!["reproduction".to_string()]).expect("promoted candidate");
    assert_eq!(promoted.function_name, "pkt_new");
    assert_eq!(promoted.family, CweFamily::Integer);
    assert_eq!(promoted.expected_signal, ExpectedSignal::Ubsan);
    assert_eq!(promoted.verdict(), Some(Verdict::Confirmed));
    assert!(promoted.title.contains("ubsan signed-integer-overflow observed in pkt_new"));
    assert_eq!(promoted.primary_location.line_start, 7);
    let pr = repros.iter().find(|r| r.candidate == promoted.id).unwrap();
    assert!(pr.expected_matched && pr.outcome == ReproOutcome::SanitizerError);
    assert_eq!(pr.signature.as_ref().unwrap().kind, "signed-integer-overflow");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn skips_without_build_or_candidates() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.build.enabled = false;
    let sb = scripted(ASAN);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.starts_with("skipped: 2 candidate(s) to reproduce but Layer 1 was disabled"), "{}", report.summary);
    assert!(sb.commands().is_empty());

    let c2 = ctx(&root, Arc::new(MemoryStore::new()), llm.clone(), Config::default(), sb.clone());
    let report = ReproductionLayer::new().run(&c2).await.unwrap();
    assert!(report.summary.starts_with("nothing to reproduce (0 candidate(s)"), "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

/// The provider's safety layer refusing one transcript (claude-code on
/// libexpat: "safeguards flagged this session") costs that iteration, not
/// the cluster: the next iteration starts fresh and reproduces.
struct FlagOnce {
    inner: Arc<RoutingMock>,
    flagged: std::sync::atomic::AtomicBool,
}
#[async_trait]
impl LlmProvider for FlagOnce {
    fn name(&self) -> &str {
        "flag-once"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let repro_agent = req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS"));
        if repro_agent && !self.flagged.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Err(ngnomes_core::error::Error::Provider("claude-code: giving up after 4 attempt(s): claude reported an error: API Error: Sonnet 5.5's safeguards flagged this session (https://www.anthropic.com/legal/aup)".into()));
        }
        let mut resp = self.inner.complete(req).await?;
        // Each reproduction call costs a thousand tokens, so the summary's count shows them.
        if repro_agent {
            resp.usage.prompt_tokens = 1000;
        }
        Ok(resp)
    }
}

#[tokio::test]
async fn a_safeguard_refusal_costs_one_iteration_not_the_cluster() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(FlagOnce { inner: RoutingMock::new(), flagged: std::sync::atomic::AtomicBool::new(false) });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.reproduction.max_iterations = 3;
    let sb = scripted(ASAN);
    let c = ctx(&root, store.clone(), llm, cfg.clone(), sb.clone());
    let (a, _b) = seed(&root, &store, c.scan, &cfg);

    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 1 of 1 cluster(s)"), "{}", report.summary);
    let r = store.reproducers(c.scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.expected_matched, "{}", r.notes);
    assert_eq!(r.iterations, 2, "the refused iteration counts, the second reproduces");
    assert!(r.notes.contains("iteration 1 refused by the provider's safeguards"), "{}", r.notes);
    assert!(!r.refused && !r.was_refused(), "a matched record is not refused");
    // The second iteration ran on the strong tier: its tokens are the
    // cluster's, in the record and in the layer's summary alike.
    assert!(r.tokens >= 3000, "{}", r.tokens);
    assert!(report.summary.ends_with(&format!("; agent tokens {}k", r.tokens / 1000)), "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

/// The provider's safeguards refusing every reproduction transcript, on
/// either tier, as they do for some candidates.
struct FlagAlways {
    inner: Arc<RoutingMock>,
}
#[async_trait]
impl LlmProvider for FlagAlways {
    fn name(&self) -> &str {
        "flag-always"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        if req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS")) {
            self.inner.requests.lock().unwrap().push(req);
            return Err(ngnomes_core::error::Error::Provider("claude-code: giving up after 4 attempt(s): claude reported an error: API Error: Opus 5.5's safeguards flagged this message (https://www.anthropic.com/legal/aup)".into()));
        }
        self.inner.complete(req).await
    }
}

/// Two refusals end a cluster with nothing concluded, and the record says
/// so. A resumed scan keeps it, since without new access it would most
/// likely be refused again; asked to (`retry_refused`), it makes the
/// stored cluster again as it was, and the new record takes the refused
/// one's place. A record written before the flag is known by its notes.
#[tokio::test]
async fn a_cluster_the_provider_refused_is_kept_as_refused_and_made_again_only_when_asked() {
    for old_record in [false, true] {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let routing = RoutingMock::new();
        let mut cfg = Config::default();
        cfg.pipeline.max_parallel_agents = 1;
        cfg.reproduction.max_iterations = 3;
        let sb = scripted(ASAN);
        let scan = Uuid::new_v4();
        let refusing: Arc<dyn LlmProvider> = Arc::new(FlagAlways { inner: routing.clone() });
        let c = ctx_in(scan, &root, store.clone(), refusing, cfg.clone(), sb.clone());
        let (a, _b) = seed(&root, &store, scan, &cfg);

        let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
        assert!(s.contains(&format!("reproduced 0 of 1 cluster(s), 1 refused by the provider's safeguards, nothing concluded (reproduction.retry_refused = true and --resume {scan} --only reproduction make them again)")), "{s}");
        assert!(!s.contains("not reproduced"), "a refusal is no attempt that failed: {s}");
        let r = store.reproducers(scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
        assert!(r.refused && r.was_refused() && !r.was_interrupted() && !r.reproduced(), "{}", r.notes);
        assert_eq!(r.iterations, 2, "the second refusal ends the cluster");
        assert!(r.notes.starts_with("iteration 1 refused by the provider's safeguards; iteration 2 refused by the provider's safeguards; nothing was concluded about the defect"), "{}", r.notes);
        assert_eq!(routing.count("MINIMAL REPRODUCERS"), 2);
        let clustered = routing.count("ROOT CAUSE");
        if old_record {
            // As the agent wrote it before the flag: the refusals alone.
            let mut all = store.reproducers(scan).unwrap();
            for r in &mut all {
                r.refused = false;
                r.notes = r.notes.split("; nothing was concluded").next().unwrap().to_string();
            }
            assert!(all[0].was_refused(), "{}", all[0].notes);
            store.replace_reproducers(scan, all).unwrap();
        }

        // Resumed: the refused cluster stands.
        let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), sb.clone())).await.unwrap().summary;
        assert!(s.starts_with("nothing to reproduce") && s.contains(&format!("; 1 cluster(s) the provider's safeguards refused earlier are kept (reproduction.retry_refused = true and --resume {scan} --only reproduction make them again)")), "{s}");
        assert_eq!(routing.count("MINIMAL REPRODUCERS"), 2);

        // Asked to, it makes the stored cluster again, with the access it now has.
        cfg.reproduction.retry_refused = true;
        let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), sb.clone())).await.unwrap().summary;
        assert!(s.contains("reproduced 1 of 1 cluster(s) (1 the provider's safeguards had refused were made again)") && !s.contains("refused earlier are kept"), "{s}");
        assert_eq!(routing.count("ROOT CAUSE"), clustered, "the stored cluster is made again as it was, not clustered again");
        assert_eq!(store.clusters(scan).unwrap().len(), 1);
        let records: Vec<_> = store.reproducers(scan).unwrap().into_iter().filter(|r| r.candidate == a).collect();
        assert_eq!(records.len(), 1, "the new record takes the refused one's place");
        assert!(records[0].reproduced() && !records[0].was_refused() && records[0].cluster == Some(store.clusters(scan).unwrap()[0].id));
        fs::remove_dir_all(&root).ok();
    }
}

/// A refused cluster made again is the one stored, under its
/// representative, when only another of its members is in this run's
/// intake (here `only_functions` names that member's function alone):
/// the run that stored it took it in that way, and the new record takes
/// the refused one's place. A cluster none of whose members is in the
/// intake is left as it is, and the summary says why.
#[tokio::test]
async fn a_cluster_is_made_again_as_stored_when_only_another_member_is_in_the_intake() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.reproduction.max_iterations = 3;
    let sb = scripted(ASAN);
    let scan = Uuid::new_v4();
    let (a, b) = seed(&root, &store, scan, &cfg);
    let refusing: Arc<dyn LlmProvider> = Arc::new(FlagAlways { inner: routing.clone() });
    ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), refusing, cfg.clone(), sb.clone())).await.unwrap();
    let stored = store.clusters(scan).unwrap();
    assert!(stored.len() == 1 && stored[0].representative == a && stored[0].members == vec![a, b], "{stored:?}");
    assert!(store.reproducers(scan).unwrap().iter().all(|r| r.candidate == a && r.was_refused()));
    let clustered = routing.count("ROOT CAUSE");

    // Asked to make it again, with neither member in the intake.
    cfg.reproduction.retry_refused = true;
    cfg.reproduction.only_functions = vec!["main".into()];
    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), sb.clone())).await.unwrap().summary;
    assert!(s.starts_with("nothing to reproduce") && s.ends_with("; 1 stored cluster(s) that concluded nothing are left as they are: their representatives are outside reproduction.only_functions"), "{s}");
    assert_eq!(routing.count("MINIMAL REPRODUCERS"), 2, "nothing was made");

    // With the other member's function: the stored cluster, under its representative.
    cfg.reproduction.only_functions = vec!["pkt_load".into()];
    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), sb.clone())).await.unwrap().summary;
    assert!(s.starts_with("1 candidate(s) → 1 root-cause cluster(s) (1 merged, 1 as an earlier run stored it)"), "{s}");
    assert!(s.contains("reproduced 1 of 1 cluster(s) (1 the provider's safeguards had refused were made again)") && !s.contains("left as they are"), "{s}");
    assert_eq!(routing.count("ROOT CAUSE"), clustered);
    assert_eq!(store.clusters(scan).unwrap().len(), 1, "nothing is clustered afresh");
    let records = store.reproducers(scan).unwrap();
    assert_eq!(records.len(), 1, "the new record takes the refused one's place: {records:?}");
    assert!(records[0].candidate == a && records[0].cluster == Some(stored[0].id) && records[0].reproduced() && !records[0].was_refused(), "{records:?}");
    fs::remove_dir_all(&root).ok();
}

/// A run stopped before it reached a cluster (here at the layer's
/// deadline) leaves the cluster stored without a record. A resume makes
/// that cluster as it was stored, under its id, representative and
/// members, and asks no model to cluster its members again.
#[tokio::test]
async fn a_cluster_no_run_reached_is_made_as_stored_without_clustering_again() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted(ASAN);
    let scan = Uuid::new_v4();
    seed(&root, &store, scan, &cfg);
    let mut stopped = ctx_in(scan, &root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    stopped.deadline = Some(stopped.started);
    let s = ReproductionLayer::new().run(&stopped).await.unwrap().summary;
    assert!(s.contains("reproduced 0 of 1 cluster(s), 1 skipped for time"), "{s}");
    assert!(store.reproducers(scan).unwrap().is_empty());
    let stored = store.clusters(scan).unwrap();
    assert!(stored.len() == 1 && stored[0].members.len() == 2, "{stored:?}");
    assert_eq!((llm.count("ROOT CAUSE"), llm.count("MINIMAL REPRODUCERS")), (1, 0));

    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), llm.clone(), cfg.clone(), sb.clone())).await.unwrap().summary;
    assert!(s.starts_with("2 candidate(s) → 1 root-cause cluster(s) (1 merged, 1 as an earlier run stored it)") && s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    assert_eq!(llm.count("ROOT CAUSE"), 1, "the resume clusters nothing again");
    assert_eq!(store.clusters(scan).unwrap().len(), 1, "no cluster is stored again");
    let records = store.reproducers(scan).unwrap();
    assert!(records.len() == 1 && records[0].candidate == stored[0].representative && records[0].cluster == Some(stored[0].id) && records[0].reproduced(), "{records:?}");
    fs::remove_dir_all(&root).ok();
}

/// Two stored clusters name one representative, and no run reached
/// either: an earlier version's resume clustered the representative again
/// with another candidate. A resume makes the one stored last, and the
/// other goes with it: the representative is reproduced once, and its one
/// record names the cluster made. The other's member that the cluster
/// made does not hold is clustered afresh, alone and so without a model
/// call: no record made would name it otherwise, and the report layer
/// counts a member only with the cluster a record was made for.
#[tokio::test]
async fn a_representative_two_stored_clusters_name_is_reproduced_once() {
    use ngnomes_core::domain::DefectCluster;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let scan = Uuid::new_v4();
    let (a, b) = seed(&root, &store, scan, &cfg);
    let c = candidate("pkt_new", "pkt_new leaves the length unset on failure", CweFamily::Spatial, ExpectedSignal::Asan, &["main", "pkt_new"], 70, &store, scan);
    store.put_candidate(scan, c.clone()).unwrap();
    let cluster = |members: Vec<Uuid>, rationale: &str| DefectCluster { id: Uuid::new_v4(), members, representative: a, rationale: rationale.into(), shared_callee: None, shared_object: None, created_at: now() };
    let (first, again) = (cluster(vec![a, b], "the first run"), cluster(vec![a, c.id], "a resume that clustered afresh"));
    store.put_cluster(scan, first).unwrap();
    store.put_cluster(scan, again.clone()).unwrap();
    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), llm.clone(), cfg.clone(), scripted(ASAN))).await.unwrap().summary;
    assert!(s.starts_with("3 candidate(s) → 2 root-cause cluster(s) (1 merged, 1 as an earlier run stored it)") && s.contains("reproduced 2 of 2 cluster(s)"), "{s}");
    assert_eq!((llm.count("ROOT CAUSE"), llm.count("MINIMAL REPRODUCERS")), (0, 6), "two reproductions write, run and submit");
    let records = store.reproducers(scan).unwrap();
    let of = |c: Uuid| records.iter().filter(|r| r.candidate == c).collect::<Vec<_>>();
    assert!(of(a).len() == 1 && of(a)[0].cluster == Some(again.id) && of(a)[0].reproduced(), "{records:?}");
    let clusters = store.clusters(scan).unwrap();
    assert_eq!(clusters.len(), 3, "b's own cluster, and no other is stored again");
    let own = clusters.iter().find(|cl| cl.members == vec![b]).expect("b clustered afresh");
    assert!(of(b).len() == 1 && of(b)[0].cluster == Some(own.id) && own.representative == b, "{records:?}");
    fs::remove_dir_all(&root).ok();
}

/// The provider's safeguards refusing the reproducer agent's call after
/// a run that matched.
struct RefuseAfterMatch {
    inner: Arc<RoutingMock>,
}
#[async_trait]
impl LlmProvider for RefuseAfterMatch {
    fn name(&self) -> &str {
        "refuse-after-match"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let reproducing = req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS"));
        let after_match = req.messages.iter().rev().find(|m| m.role == Role::Tool).is_some_and(|m| m.content.contains("MATCH"));
        if reproducing && after_match {
            self.inner.requests.lock().unwrap().push(req);
            return Err(ngnomes_core::error::Error::Provider("claude-code: giving up after 4 attempt(s): claude reported an error: API Error: Opus 5.5's safeguards flagged this message (https://www.anthropic.com/legal/aup)".into()));
        }
        self.inner.complete(req).await
    }
}

/// An iteration with a run that matched is the last, whatever becomes of
/// a later call in it: here the provider's safeguards refuse the call
/// after the match. The record is decided from that run.
#[tokio::test]
async fn a_matched_iteration_is_the_last_though_a_later_call_in_it_is_refused() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let llm = Arc::new(RefuseAfterMatch { inner: routing.clone() });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.reproduction.max_iterations = 3;
    let c = ctx(&root, store.clone(), llm, cfg.clone(), scripted(ASAN));
    let (a, _) = seed(&root, &store, c.scan, &cfg);
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)") && !s.contains("flaky"), "{s}");
    assert_eq!(routing.count("MINIMAL REPRODUCERS"), 3, "write, run, then the refused call: no iteration after it");
    let r = store.reproducers(c.scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.reproduced() && !r.was_refused() && !r.was_interrupted(), "{}", r.notes);
    assert_eq!(r.iterations, 1, "{}", r.notes);
    assert!(r.notes.contains("iteration 1 refused by the provider's safeguards") && r.notes.contains("matched by evidence although the agent did not submit"), "{}", r.notes);
    fs::remove_dir_all(&root).ok();
}

/// The operator cancelling the scan while the reproducer agent runs a
/// reproducer that will match.
struct CancelAtRun {
    inner: Arc<RoutingMock>,
    control: Arc<ngnomes_orchestrator::layer::Control>,
}
#[async_trait]
impl LlmProvider for CancelAtRun {
    fn name(&self) -> &str {
        "cancel-at-run"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        // The call answered with the run: the write's result is its one tool message.
        let reproducing = req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS"));
        if reproducing && req.messages.iter().filter(|m| m.role == Role::Tool).count() == 1 {
            self.control.cancel();
        }
        self.inner.complete(req).await
    }
}

/// A cancel ends the cluster at once though its run had matched: nothing
/// more runs (no confirmation) and no record is written. The cluster,
/// stored without one, is made again on a resume.
#[tokio::test]
async fn a_cancel_after_a_match_stops_at_once_and_the_resume_makes_the_cluster_again() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let control = Arc::new(ngnomes_orchestrator::layer::Control::default());
    let llm = Arc::new(CancelAtRun { inner: routing.clone(), control: Arc::clone(&control) });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted(ASAN);
    let scan = Uuid::new_v4();
    let (a, _) = seed(&root, &store, scan, &cfg);
    let mut c = ctx_in(scan, &root, store.clone(), llm, cfg.clone(), sb.clone());
    c.control = control;
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 0 of 1 cluster(s)"), "{s}");
    assert_eq!(routing.count("MINIMAL REPRODUCERS"), 2, "write, then run: no call after the cancel");
    assert_eq!(sb.commands().iter().filter(|cmd| cmd.contains(RUN) && !cmd.contains("cc ")).count(), 1, "the matched run, and no confirmation after the cancel: {:?}", sb.commands());
    assert!(store.reproducers(scan).unwrap().is_empty());
    let stored = store.clusters(scan).unwrap();
    assert_eq!(stored.len(), 1);

    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), sb.clone())).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    let records = store.reproducers(scan).unwrap();
    assert!(records.len() == 1 && records[0].candidate == a && records[0].cluster == Some(stored[0].id) && records[0].reproduced(), "{records:?}");
    fs::remove_dir_all(&root).ok();
}

/// What the operator or the clock does at the reproducer agent's n-th
/// call (from 1).
enum Act {
    Cancel(Arc<ngnomes_orchestrator::layer::Control>),
    Skip(Arc<ngnomes_orchestrator::layer::Control>, Uuid),
    /// The call takes until then.
    Wait(std::time::Instant),
    /// A skip, and the call takes until then.
    SkipThenWait(Arc<ngnomes_orchestrator::layer::Control>, Uuid, std::time::Instant),
}

/// The reproducer agent with `act` at its `at`-th call. It only reads
/// (`read`), or writes, runs and submits as `RoutingMock` does.
struct AtCall {
    inner: Arc<RoutingMock>,
    calls: std::sync::atomic::AtomicUsize,
    at: usize,
    read: bool,
    act: Act,
}
impl AtCall {
    fn new(inner: &Arc<RoutingMock>, at: usize, read: bool, act: Act) -> Arc<Self> {
        Arc::new(Self { inner: Arc::clone(inner), calls: 0.into(), at, read, act })
    }
}
#[async_trait]
impl LlmProvider for AtCall {
    fn name(&self) -> &str {
        "at-call"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        if !req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS")) {
            return self.inner.complete(req).await;
        }
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == self.at {
            match &self.act {
                Act::Cancel(control) => control.cancel(),
                Act::Skip(control, cluster) => control.skip(*cluster),
                Act::Wait(until) => tokio::time::sleep_until(tokio::time::Instant::from_std(*until)).await,
                Act::SkipThenWait(control, cluster, until) => {
                    control.skip(*cluster);
                    tokio::time::sleep_until(tokio::time::Instant::from_std(*until)).await;
                }
            }
        }
        if !self.read {
            return self.inner.complete(req).await;
        }
        self.inner.requests.lock().unwrap().push(req);
        let mut resp = ChatResponse::calls(vec![ToolCall { id: "t".into(), name: "test_examples".into(), arguments: json!({"api": "pkt_parse"}) }]);
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// Two iterations of two steps each.
fn two_short_iterations() -> Config {
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.reproduction.max_iterations = 2;
    cfg.reproduction.step_schedule = vec![2, 2];
    cfg
}

/// A cancel that lands in the last step of an iteration stops the
/// cluster there: no iteration starts after it and no record is written,
/// since nothing was concluded. A resume makes the cluster again, as it
/// was stored.
#[tokio::test]
async fn a_cancel_at_the_end_of_an_iteration_leaves_the_cluster_to_be_made_again() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let control = Arc::new(ngnomes_orchestrator::layer::Control::default());
    let cfg = two_short_iterations();
    let sb = scripted(ASAN);
    let scan = Uuid::new_v4();
    let (a, _) = seed(&root, &store, scan, &cfg);
    let mut c = ctx_in(scan, &root, store.clone(), AtCall::new(&routing, 2, true, Act::Cancel(Arc::clone(&control))), cfg.clone(), sb.clone());
    c.control = control;
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 0 of 1 cluster(s), 1 stopped by the operator's cancel (a resumed scan makes them again)"), "{s}");
    assert_eq!(routing.count("MINIMAL REPRODUCERS"), 2, "the iteration's two steps, and no second iteration");
    assert!(store.reproducers(scan).unwrap().is_empty(), "{:?}", store.reproducers(scan).unwrap());
    let stored = store.clusters(scan).unwrap();

    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), sb.clone())).await.unwrap().summary;
    assert!(s.contains("1 as an earlier run stored it") && s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    let records = store.reproducers(scan).unwrap();
    assert!(records.len() == 1 && records[0].candidate == a && records[0].cluster == Some(stored[0].id) && records[0].reproduced(), "{records:?}");
    fs::remove_dir_all(&root).ok();
}

/// A cancel that lands while the last step of the last iteration runs a
/// reproducer that matches stops the cluster as well: the match is not
/// confirmed, no run follows it, and nothing is recorded.
#[tokio::test]
async fn a_cancel_in_the_last_step_runs_no_confirmation() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let control = Arc::new(ngnomes_orchestrator::layer::Control::default());
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.reproduction.max_iterations = 1;
    cfg.reproduction.step_schedule = vec![2];
    let sb = scripted(ASAN);
    let scan = Uuid::new_v4();
    let (a, _) = seed(&root, &store, scan, &cfg);
    let mut c = ctx_in(scan, &root, store.clone(), AtCall::new(&routing, 2, false, Act::Cancel(Arc::clone(&control))), cfg.clone(), sb.clone());
    c.control = control;
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 0 of 1 cluster(s), 1 stopped by the operator's cancel"), "{s}");
    assert_eq!(sb.commands().iter().filter(|cmd| cmd.as_str() == RUN).count(), 1, "the matched run, and no confirmation after the cancel: {:?}", sb.commands());
    assert!(store.reproducers(scan).unwrap().is_empty());

    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), sb.clone())).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    let records = store.reproducers(scan).unwrap();
    assert!(records.len() == 1 && records[0].candidate == a && records[0].reproduced(), "{records:?}");
    fs::remove_dir_all(&root).ok();
}

/// What a run of the layer came to when the agent's first call outlasted
/// the layer's deadline (`past_the_deadline`).
struct PastTheDeadline {
    root: PathBuf,
    store: Arc<MemoryStore>,
    routing: Arc<RoutingMock>,
    sb: Arc<ScriptedSandbox>,
    scan: Uuid,
    a: Uuid,
    /// The stored cluster the operator skipped at that call, if asked.
    skipped: Option<Uuid>,
    summary: String,
}

/// A run of the layer on a fresh store in which the agent's first call
/// outlasts the layer's deadline, the operator skipping the cluster at
/// that call where `skip` asks. The layer's clock starts at the instant
/// the call's wait is measured from, so the wait always outlasts the
/// deadline. The deadline is a moment on that clock, and the layer starts
/// no cluster past 95% of it: where the machine was too loaded for the
/// cluster's first iteration to start in time, the run is made again on a
/// fresh store with a longer budget, so the load decides how long the
/// test takes, never what it finds.
async fn past_the_deadline(skip: bool) -> PastTheDeadline {
    use ngnomes_core::domain::DefectCluster;
    for secs in [2, 8, 32] {
        let budget = std::time::Duration::from_secs(secs);
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let routing = RoutingMock::new();
        let control = Arc::new(ngnomes_orchestrator::layer::Control::default());
        let cfg = two_short_iterations();
        let sb = scripted(ASAN);
        let scan = Uuid::new_v4();
        let (a, b) = seed(&root, &store, scan, &cfg);
        let skipped = skip.then(|| {
            let cluster = DefectCluster { id: Uuid::new_v4(), members: vec![a, b], representative: a, rationale: "the first run".into(), shared_callee: None, shared_object: None, created_at: now() };
            store.put_cluster(scan, cluster.clone()).unwrap();
            cluster.id
        });
        let start = std::time::Instant::now();
        let late = start + budget + std::time::Duration::from_millis(200);
        let act = match skipped {
            Some(cluster) => Act::SkipThenWait(Arc::clone(&control), cluster, late),
            None => Act::Wait(late),
        };
        let mut c = ctx_in(scan, &root, store.clone(), AtCall::new(&routing, 1, true, act), cfg, sb.clone());
        c.control = control;
        c.started = start;
        c.deadline = Some(start + budget);
        let summary = ReproductionLayer::new().run(&c).await.unwrap().summary;
        if routing.count("MINIMAL REPRODUCERS") > 0 {
            return PastTheDeadline { root, store, routing, sb, scan, a, skipped, summary };
        }
        fs::remove_dir_all(&root).ok();
    }
    panic!("the cluster's first iteration never started before the layer's deadline, given 32 s");
}

/// The layer's deadline, met at the start of an iteration, cuts the
/// cluster short: it concluded nothing, so it has no record, as one no
/// run reached, and a resume that runs the layer again makes it again as
/// it was stored. The layer itself finished in time, so a plain resume
/// would skip it: the summary names the one that does not.
#[tokio::test]
async fn the_layers_deadline_leaves_a_cluster_it_cut_short_to_be_made_again() {
    let PastTheDeadline { root, store, routing, sb, scan, a, summary, .. } = past_the_deadline(false).await;
    assert!(summary.contains(&format!("reproduced 0 of 1 cluster(s), 1 cut short by the layer's deadline, nothing concluded (--resume {scan} --only reproduction makes them again)")), "{summary}");
    assert_eq!(routing.count("MINIMAL REPRODUCERS"), 2, "the first iteration, and no second");
    assert!(store.reproducers(scan).unwrap().is_empty(), "{:?}", store.reproducers(scan).unwrap());
    let stored = store.clusters(scan).unwrap();

    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), two_short_iterations(), sb.clone())).await.unwrap().summary;
    assert!(s.contains("1 as an earlier run stored it") && s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    let records = store.reproducers(scan).unwrap();
    assert!(records.len() == 1 && records[0].candidate == a && records[0].cluster == Some(stored[0].id) && records[0].reproduced(), "{records:?}");
    fs::remove_dir_all(&root).ok();
}

/// The operator's skip of a cluster, met at the start of an iteration
/// together with the layer's deadline, ends the cluster with a record
/// that stands: the skip is the operator's decision about the cluster,
/// and it is read before the clock.
#[tokio::test]
async fn a_skip_met_with_the_layers_deadline_stands() {
    let PastTheDeadline { root, store, routing, scan, skipped, summary, .. } = past_the_deadline(true).await;
    assert!(summary.contains("reproduced 0 of 1 cluster(s), 1 not reproduced") && !summary.contains("deadline"), "{summary}");
    assert_eq!(routing.count("MINIMAL REPRODUCERS"), 2, "the first iteration, and no second");
    let records = store.reproducers(scan).unwrap();
    assert!(records.len() == 1 && records[0].cluster == skipped && records[0].notes.contains("skipped by the operator") && !records[0].was_interrupted(), "{records:?}");
    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), two_short_iterations(), scripted(ASAN))).await.unwrap().summary;
    assert!(s.starts_with("nothing to reproduce"), "{s}");
    fs::remove_dir_all(&root).ok();
}

/// The operator's skip of one cluster ends it at the start of its next
/// iteration with what it came to: the record stands, and a resume does
/// not make the cluster again.
#[tokio::test]
async fn an_operators_skip_of_a_cluster_stands() {
    use ngnomes_core::domain::DefectCluster;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let control = Arc::new(ngnomes_orchestrator::layer::Control::default());
    let cfg = two_short_iterations();
    let scan = Uuid::new_v4();
    let (a, b) = seed(&root, &store, scan, &cfg);
    let cluster = DefectCluster { id: Uuid::new_v4(), members: vec![a, b], representative: a, rationale: "the first run".into(), shared_callee: None, shared_object: None, created_at: now() };
    store.put_cluster(scan, cluster.clone()).unwrap();
    let mut c = ctx_in(scan, &root, store.clone(), AtCall::new(&routing, 1, true, Act::Skip(Arc::clone(&control), cluster.id)), cfg.clone(), scripted(ASAN));
    c.control = control;
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 0 of 1 cluster(s), 1 not reproduced"), "{s}");
    let records = store.reproducers(scan).unwrap();
    assert!(records.len() == 1 && records[0].cluster == Some(cluster.id) && records[0].notes.contains("skipped by the operator") && !records[0].was_interrupted(), "{records:?}");
    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), scripted(ASAN))).await.unwrap().summary;
    assert!(s.starts_with("nothing to reproduce"), "{s}");
    fs::remove_dir_all(&root).ok();
}

/// A refusal whose candidate a cluster made holds as a member is still
/// made again when asked. Narrowed to the other member's function, a
/// resume makes that cluster under its own representative and leaves the
/// refused one, counted. A resume not asked to make refusals again says
/// one is kept and how to make it again, and once the other cluster's
/// record stands, a resume narrowed to the refused candidate's function
/// does make it again: settled through the other cluster, it would stay
/// refused for good.
#[tokio::test]
async fn a_refusal_whose_candidate_a_cluster_made_holds_is_made_again_later() {
    use ngnomes_core::domain::{DefectCluster, Reproducer};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted(ASAN);
    let scan = Uuid::new_v4();
    let (a, b) = seed(&root, &store, scan, &cfg);
    let cluster = |members: Vec<Uuid>, representative: Uuid| DefectCluster { id: Uuid::new_v4(), members, representative, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() };
    let (r, m) = (cluster(vec![a], a), cluster(vec![b, a], b));
    store.put_cluster(scan, r.clone()).unwrap();
    store.put_cluster(scan, m.clone()).unwrap();
    let refusal = Reproducer { cluster: Some(r.id), refused: true, iterations: 2, notes: "iteration 1 refused by the provider's safeguards; iteration 2 refused by the provider's safeguards".into(), ..Reproducer::new(a) };
    store.put_reproducer(scan, refusal).unwrap();

    cfg.reproduction.retry_refused = true;
    cfg.reproduction.only_functions = vec!["pkt_load".into()];
    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), sb.clone())).await.unwrap().summary;
    assert!(s.starts_with("1 candidate(s) → 1 root-cause cluster(s) (1 merged, 1 as an earlier run stored it)") && s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    assert!(s.contains("; 1 stored cluster(s) that concluded nothing are left as they are: their representatives are outside reproduction.only_functions"), "{s}");
    let records = store.reproducers(scan).unwrap();
    assert!(records.iter().any(|x| x.candidate == b && x.cluster == Some(m.id) && x.reproduced()) && records.iter().any(|x| x.candidate == a && x.was_refused()), "{records:?}");

    let (mut kept, mut again) = (cfg.clone(), cfg.clone());
    kept.reproduction.retry_refused = false;
    kept.reproduction.only_functions = vec![];
    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), kept.clone(), sb.clone())).await.unwrap().summary;
    assert!(s.starts_with("nothing to reproduce") && s.contains(&format!("; 1 cluster(s) the provider's safeguards refused earlier are kept (reproduction.retry_refused = true and --resume {scan} --only reproduction make them again)")), "{s}");

    again.reproduction.only_functions = vec!["pkt_parse".into()];
    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), again.clone(), sb.clone())).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s) (1 the provider's safeguards had refused were made again)"), "{s}");
    let mine: Vec<Reproducer> = store.reproducers(scan).unwrap().into_iter().filter(|x| x.candidate == a).collect();
    assert!(mine.len() == 1 && mine[0].cluster == Some(r.id) && mine[0].reproduced(), "the new record takes the refusal's place: {mine:?}");
    fs::remove_dir_all(&root).ok();
}

/// A stored cluster no run reached is made only under a representative
/// the intake takes in. Here its representative is reached only by a
/// misuse of the interface, which the run leaves out: made as stored, the
/// misuse would be reproduced and reported. The other member is clustered
/// afresh, and nothing is reproduced under the misuse.
#[tokio::test]
async fn a_stored_cluster_is_not_made_under_a_representative_the_intake_leaves_out() {
    use ngnomes_core::domain::DefectCluster;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let scan = Uuid::new_v4();
    let (a, b) = seed(&root, &store, scan, &cfg);
    let mut candidates = store.candidates(scan).unwrap();
    candidates.iter_mut().filter(|c| c.id == a).for_each(|c| c.verification.as_mut().unwrap().api_misuse_only = true);
    store.replace_candidates(scan, candidates).unwrap();
    let stored = DefectCluster { id: Uuid::new_v4(), members: vec![a, b], representative: a, rationale: "the first run".into(), shared_callee: None, shared_object: None, created_at: now() };
    store.put_cluster(scan, stored.clone()).unwrap();
    let s = ReproductionLayer::new().run(&ctx_in(scan, &root, store.clone(), routing.clone(), cfg.clone(), scripted(ASAN))).await.unwrap().summary;
    assert!(s.starts_with("1 candidate(s) → 1 root-cause cluster(s) (0 merged)") && s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    let records = store.reproducers(scan).unwrap();
    assert!(records.len() == 1 && records[0].candidate == b && records[0].cluster != Some(stored.id), "{records:?}");
    fs::remove_dir_all(&root).ok();
}

/// On resume, a stored cluster whose representative was tried stands for
/// its members: they are not re-clustered into representatives of their own.
#[tokio::test]
async fn resume_counts_stored_cluster_members_as_done() {
    use ngnomes_core::domain::{DefectCluster, Reproducer};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), scripted(ASAN));
    let (a, b) = seed(&root, &store, c.scan, &cfg);
    let cluster = DefectCluster { id: Uuid::new_v4(), members: vec![a, b], representative: a, rationale: "same path".into(), shared_callee: None, shared_object: None, created_at: now() };
    store.put_reproducer(c.scan, Reproducer { cluster: Some(cluster.id), ..Reproducer::new(a) }).unwrap();
    store.put_cluster(c.scan, cluster).unwrap();
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.starts_with("nothing to reproduce"), "{}", report.summary);
    assert_eq!(llm.count("MINIMAL REPRODUCERS"), 0);
    fs::remove_dir_all(&root).ok();
}

/// A variant built with the sanitizer but without coverage notes is sent
/// to repair like a failed build: without coverage no run can say what it
/// reached. When the repair does not bring the flag to the compiler, the
/// build is kept, and the layer says it has no coverage.
#[tokio::test]
async fn a_variant_without_coverage_notes_is_repaired_and_otherwise_kept_with_a_note() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = Arc::new(ScriptedSandbox::new());
    sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nGCNO=0\nGCOV=yes\n");
    sb.on_stdout("gcov", "DUMPED");
    sb.with_file(ngnomes_repro::coverage::DUMP_PATH, GCOV);
    sb.on(RUN, 1, ASAN);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(llm.count("You repair a C/C++ build configuration") >= 1, "the build without coverage went to repair: {s}");
    assert!(s.contains("0 coverage note(s)") && s.contains("WITHOUT COVERAGE: the repair could not bring the coverage flag to the compiler"), "{s}");
    assert_eq!(sb.snapshots().len(), 1, "the instrumented build is still the variant");
    let variant = ngnomes_repro::sanitize::Variant::AddressUndefined;
    let profile = store.build_profiles().unwrap().into_iter().find(|p| p.sanitized_images.contains_key(variant.name())).expect("the variant image is recorded");
    assert_eq!(profile.image_coverage.get(variant.name()), Some(&false), "the profile says the image has no coverage");
    assert!(!ngnomes_repro::sanitize::image_has_coverage(&profile, variant));

    // The next scan of the tree reuses the image as it is: still without
    // coverage, so no run is read for what it reached, and no candidate is
    // given up on as never reaching its file.
    let repairs = llm.count("You repair a C/C++ build configuration");
    let dumps = |sb: &ScriptedSandbox| sb.commands().iter().filter(|c| c.contains(ngnomes_repro::coverage::DUMP_PATH) && c.contains("gcov")).count();
    let dumped = dumps(&sb);
    let c2 = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c2.scan, &cfg);
    store.put_build_profile(profile).unwrap();
    let report = ReproductionLayer::new().run(&c2).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("reused ") && s.contains("WITHOUT COVERAGE: no run in this variant can say what it reached"), "{s}");
    assert_eq!(llm.count("You repair a C/C++ build configuration"), repairs, "nothing is built again");
    assert_eq!(dumps(&sb), dumped, "no coverage is dumped from an image without notes");
    let records = store.reproducers(c2.scan).unwrap();
    // What a run reached is known only from its report's frames, never "not reached".
    assert!(!records.is_empty() && records.iter().all(|r| !r.non_viable && r.runs.iter().all(|run| !run.reachability.known || run.reachability.file_reached)), "{records:?}");
    fs::remove_dir_all(&root).ok();
}

/// The repair agent of a sanitizer build: proposes `make -k`, then gives up.
struct RepairMock {
    inner: Arc<RoutingMock>,
}
#[async_trait]
impl LlmProvider for RepairMock {
    fn name(&self) -> &str {
        "repair"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        if !req.messages.iter().any(|m| m.role == Role::System && m.content.contains("You repair a C/C++ build configuration")) {
            return self.inner.complete(req).await;
        }
        self.inner.requests.lock().unwrap().push(req.clone());
        let tried = req.messages.iter().any(|m| m.role == Role::Tool);
        let mut resp = if tried { ChatResponse::text("I could not get coverage notes.") } else { ChatResponse::calls(vec![ToolCall { id: "v".into(), name: "validate_variant".into(), arguments: json!({"build": ["make -k"]}) }]) };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// When the derived build fails, the repair's proposals are held to the
/// coverage rule all the same: one that builds with the sanitizer but
/// leaves no coverage notes does not validate. When nothing better does,
/// that build is made again in a fresh container from the plain snapshot,
/// never in the one the repair worked in, and kept with a note that says
/// why it has no coverage.
#[tokio::test]
async fn a_repair_is_held_to_coverage_and_its_fallback_is_built_fresh() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let llm = Arc::new(RepairMock { inner: routing.clone() });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = Arc::new(ScriptedSandbox::new());
    sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nGCNO=0\nGCOV=yes\n");
    sb.on_sequence("make", vec![(2, "make: *** [all] Error 1")]);
    sb.on(RUN, 1, ASAN);
    let provider = Arc::new(ScriptedProvider::new(sb.clone()));
    provider.with_image("ngnomes/pkt:abc");
    let c = LayerContext::new(Uuid::new_v4(), scope(&root), Arc::new(cfg.clone()), store.clone(), llm, provider.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    let told: Vec<String> = routing.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.clone())).collect();
    assert!(told.iter().any(|t| t.contains("NOT VALIDATED") && t.contains("no coverage notes")), "{told:?}");
    assert!(s.contains("WITHOUT COVERAGE: the repair could not bring the coverage flag to the compiler"), "{s}");
    let variant = ngnomes_repro::sanitize::Variant::AddressUndefined;
    let builds = provider.specs().iter().filter(|spec| spec.label.ends_with(&variant.name().replace('+', "-"))).count();
    assert_eq!(builds, 2, "the build the repair proposed is made again in a fresh container");
    let commands = sb.commands();
    let validated = commands.iter().position(|c| c == "make -k").unwrap();
    assert!(commands[validated + 1..].iter().any(|c| c == "make -k"), "{commands:?}");
    let profile = store.build_profiles().unwrap().into_iter().find(|p| p.sanitized_images.contains_key(variant.name())).unwrap();
    assert_eq!(profile.variants[variant.name()].build, vec!["make -k".to_string()]);
    assert_eq!(profile.image_coverage.get(variant.name()), Some(&false));
    assert_eq!(profile.image_flags.get(variant.name()), Some(&variant.flags(true)), "the flags it was accepted for");

    // The next scan reuses that image as it was kept: its commands carry
    // none of the flags, but it was made for today's, and nothing is
    // built or repaired again.
    let (repairs, builds) = (routing.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.content.contains("You repair a C/C++ build configuration"))).count(), sb.commands().iter().filter(|c| c.as_str() == "make -k").count());
    let c2 = LayerContext::new(Uuid::new_v4(), scope(&root), Arc::new(cfg.clone()), store.clone(), Arc::new(RepairMock { inner: routing.clone() }), provider.clone());
    seed(&root, &store, c2.scan, &cfg);
    store.put_build_profile(profile).unwrap();
    let report = ReproductionLayer::new().run(&c2).await.unwrap();
    assert!(report.summary.contains("reused ") && report.summary.contains("WITHOUT COVERAGE"), "{}", report.summary);
    assert_eq!(routing.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.content.contains("You repair a C/C++ build configuration"))).count(), repairs, "no repair");
    assert_eq!(sb.commands().iter().filter(|c| c.as_str() == "make -k").count(), builds, "no build");
    fs::remove_dir_all(&root).ok();
}

/// A repair agent that validates the proposals it is given in one turn,
/// optionally runs a command, then submits one of them.
struct Proposals {
    validate: Vec<&'static str>,
    then_run: Option<&'static str>,
    submit: &'static str,
}

fn repair_turns(p: &Proposals) -> Arc<ngnomes_llm::MockProvider> {
    let llm = Arc::new(ngnomes_llm::MockProvider::new());
    let mut first: Vec<ToolCall> = p.validate.iter().enumerate().map(|(i, b)| ToolCall { id: format!("v{i}"), name: "validate_variant".into(), arguments: json!({"build": [b]}) }).collect();
    first.extend(p.then_run.map(|c| ToolCall { id: "r".into(), name: "run".into(), arguments: json!({"command": c}) }));
    llm.push_response(ChatResponse::calls(first));
    llm.push_response(ChatResponse::calls(vec![ToolCall { id: "s".into(), name: "submit_variant".into(), arguments: json!({"build": [p.submit]}) }]));
    llm
}

/// What `ensure_image` kept after a scripted repair, the derived build
/// having failed: the image, its evidence and note, how many containers
/// the variant was built in, every command, and the profile.
async fn after_repair(proposals: Proposals, build_a: Vec<(i32, &'static str)>) -> (Option<String>, ngnomes_repro::sanitize::VariantEvidence, String, usize, Vec<String>, BuildProfile) {
    let variant = ngnomes_repro::sanitize::Variant::AddressUndefined;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let sb = Arc::new(ScriptedSandbox::new());
    sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nGCNO=3\nGCOV=yes\n");
    sb.on("make", 2, "make: *** [all] Error 1");
    sb.on("build-b", 2, "error: no rule to make target");
    sb.on_sequence("build-a", build_a);
    let provider = Arc::new(ScriptedProvider::new(sb.clone()));
    provider.with_image("ngnomes/pkt:abc");
    let c = LayerContext::new(Uuid::new_v4(), scope(&root), Arc::new(Config::default()), store, repair_turns(&proposals), provider.clone());
    let mut profile = BuildProfile::empty(ngnomes_core::domain::ProjectKey { name: "pkt".into(), content_hash: "0123456789abcdef0123456789".into() });
    profile.plain.build = vec!["make".into()];
    profile.image = Some("ngnomes/pkt:abc".into());
    let (image, evidence, note) = ngnomes_repro::sanitize::ensure_image(&c, &mut profile, variant).await.unwrap();
    let containers = provider.specs().iter().filter(|s| s.label.ends_with(&variant.name().replace('+', "-"))).count();
    fs::remove_dir_all(&root).ok();
    (image, evidence, note, containers, sb.commands(), profile)
}

/// A proposal that validated, after which the repair went on in its
/// container (another proposal, whose preparation deletes every coverage
/// note; a command), is built again before its image is kept: in a fresh
/// container from the plain snapshot, or, where it needs what the repair
/// did there before, in the repair's container. The record is that
/// build's evidence. Nothing ran after the validation: kept as it is.
#[tokio::test]
async fn a_repair_that_went_on_after_its_validation_is_built_again() {
    let variant = ngnomes_repro::sanitize::Variant::AddressUndefined;
    let run = after_repair;
    let position = |cmds: &[String], c: &str| cmds.iter().rposition(|x| x == c);

    // Validated, and submitted at once: the repair's container is the image.
    let (image, _, _, containers, cmds, _) = run(Proposals { validate: vec!["build-a"], then_run: None, submit: "build-a" }, vec![]).await;
    assert!(image.is_some() && containers == 1, "{cmds:?}");
    assert_eq!(cmds.iter().filter(|c| *c == "build-a").count(), 1);

    // Another proposal after it, in the same container: built again fresh.
    let (image, evidence, note, containers, cmds, profile) = run(Proposals { validate: vec!["build-a", "build-b"], then_run: None, submit: "build-a" }, vec![]).await;
    assert!(image.is_some() && containers == 2, "a fresh container: {note}");
    assert!(position(&cmds, "build-a") > position(&cmds, "build-b"), "the image is the build made after the failed one: {cmds:?}");
    assert!(evidence.coverage() && profile.image_coverage.get(variant.name()) == Some(&true));
    assert_eq!(profile.variants[variant.name()].build, vec!["build-a".to_string()]);

    // A command after it: the same.
    let (_, _, _, containers, cmds, _) = run(Proposals { validate: vec!["build-a"], then_run: Some("make clean"), submit: "build-a" }, vec![]).await;
    assert!(containers == 2 && position(&cmds, "build-a") > position(&cmds, "make clean"), "{cmds:?}");

    // It needs what the repair did before it: the fresh build fails, and it is built again where it validated.
    let (image, evidence, note, containers, cmds, _) = run(Proposals { validate: vec!["build-a", "build-b"], then_run: None, submit: "build-a" }, vec![(0, ""), (2, "needs the edited Makefile"), (0, "")]).await;
    assert!(image.is_some() && evidence.coverage() && containers == 2, "{note}");
    assert_eq!(cmds.iter().filter(|c| *c == "build-a").count(), 3, "validated, fresh, again in the repair's container");

    // Built nowhere again: not kept as validated.
    let (image, _, note, _, _, _) = run(Proposals { validate: vec!["build-a", "build-b"], then_run: None, submit: "build-a" }, vec![(0, ""), (2, "x"), (2, "x")]).await;
    assert!(image.is_none() && note.contains("did not validate"), "{note}");
}

/// The first attempt only says what it found; the second is told it.
struct Handover {
    inner: Arc<RoutingMock>,
}
#[async_trait]
impl LlmProvider for Handover {
    fn name(&self) -> &str {
        "handover"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let reproducing = req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS"));
        let told = req.messages.iter().any(|m| m.role == Role::User && m.content.contains("where the last attempt said it stopped"));
        if !reproducing || told {
            return self.inner.complete(req).await;
        }
        self.inner.requests.lock().unwrap().push(req.clone());
        let mut resp = ChatResponse::text("notes: pkt_parse copies n bytes into a 64-byte buffer; 65 should do it; nothing run yet");
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// An attempt that only read leaves the next one its own account of what
/// it learned, and every attempt is told its budget and what carries into
/// the next: files, verdicts and that account, never what was only read.
#[tokio::test]
async fn an_attempt_hands_the_next_what_it_said_when_it_stopped() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let llm = Arc::new(Handover { inner: routing.clone() });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let c = ctx(&root, store.clone(), llm, cfg.clone(), scripted(ASAN));
    seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 1 of 1 cluster(s)"), "{}", report.summary);
    let tasks: Vec<String> = routing
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS")))
        .filter_map(|r| r.messages.iter().find(|m| m.role == Role::User).map(|m| m.content.clone()))
        .collect();
    assert!(tasks[0].contains("=== This attempt ===\nIt has 8 steps (attempt 1 of at most 5)"), "{}", tasks[0]);
    let second = tasks.iter().find(|t| t.contains("attempt 2 of at most 5")).expect("a second attempt");
    assert!(second.contains("--- where the last attempt said it stopped (its own account, unverified) ---\nnotes: pkt_parse copies n bytes into a 64-byte buffer"), "{second}");
    fs::remove_dir_all(&root).ok();
}

/// The reproducer agent of a run that matched and was then tidied: one
/// turn writes A and runs it, the next writes B and submits, then it
/// only talks.
struct Tidying {
    inner: Arc<RoutingMock>,
}
const MATCHED: &str = "#include \"pkt.h\"\n/* A */ int main(void){ unsigned char d[80]={0}; pkt_t *p = pkt_new(); return pkt_parse(p, d, 65); }";
const TIDIED: &str = "#include \"pkt.h\"\n/* B */ int main(void){ unsigned char d[80]={0}; pkt_t *p = pkt_new(); return pkt_parse(p, d, 64); }";
#[async_trait]
impl LlmProvider for Tidying {
    fn name(&self) -> &str {
        "tidying"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        if !req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS")) {
            return self.inner.complete(req).await;
        }
        self.inner.requests.lock().unwrap().push(req.clone());
        let call = |id: &str, name: &str, arguments: serde_json::Value| ToolCall { id: id.into(), name: name.into(), arguments };
        let mut resp = match req.messages.iter().filter(|m| m.role == Role::Tool).count() {
            0 => ChatResponse::calls(vec![call("w", "write_reproducer", json!({"path": "repro.c", "content": MATCHED})), call("r", "run_reproducer", json!({"build": BUILD, "run": RUN}))]),
            2 => ChatResponse::calls(vec![call("w2", "write_reproducer", json!({"path": "repro.c", "content": TIDIED})), call("s", "submit_reproducer", json!({"build": BUILD, "run": RUN, "summary": "65 bytes into a 64-byte buffer"}))]),
            _ => ChatResponse::text("submitted"),
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// A file written after the matched run is not what the run showed: the
/// submission is refused, the record keeps the files the match built and
/// ran, and the confirmation puts them back and builds them again before
/// it runs, so it runs what is recorded.
#[tokio::test]
async fn a_file_written_after_the_match_is_not_what_is_recorded() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let llm = Arc::new(Tidying { inner: routing.clone() });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted(ASAN);
    let c = ctx(&root, store.clone(), llm, cfg.clone(), sb.clone());
    let (a, _) = seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 1 of 1 cluster(s)") && !report.summary.contains("flaky"), "{}", report.summary);
    let told: Vec<String> = routing.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.clone()).collect::<Vec<_>>()).collect();
    assert!(told.iter().any(|t| t.contains("the reproducer's files changed after the matched run")), "{told:?}");
    let r = store.reproducers(c.scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.reproduced() && r.notes.contains("matched by evidence"), "{}", r.notes);
    let kinds: std::collections::HashMap<String, String> = store.artifacts(c.scan).unwrap().into_iter().map(|a| (a.id, a.kind)).collect();
    let sources: Vec<String> = r.artifacts.iter().filter(|id| kinds.get(*id).is_some_and(|k| k == "reproducer-source")).map(|id| String::from_utf8(store.artifact_bytes(c.scan, id).unwrap().unwrap()).unwrap()).collect();
    assert!(sources.len() == 1 && sources[0].contains("/* A */") && !sources[0].contains("/* B */"), "{sources:?}");
    // The confirmation: A written back over B, built, then run.
    let cmds = sb.commands();
    let wrote = |marker: &str| cmds.iter().rposition(|c| c.contains("cat > '.ngnomes-repro/repro.c'") && c.contains(marker));
    let (a_back, b) = (wrote("/* A */").unwrap(), wrote("/* B */").unwrap());
    assert!(a_back > b, "{cmds:#?}");
    let built = cmds.iter().rposition(|c| c == BUILD).unwrap();
    let ran = cmds.iter().rposition(|c| c == RUN).unwrap();
    assert!(a_back < built && built < ran, "{cmds:#?}");
    assert_eq!(r.runs.last().unwrap().build_command, BUILD, "the confirmation built what it ran");
    fs::remove_dir_all(&root).ok();
}

/// A reproduction container holds no plain build of its own: a
/// reproducer linked against its uninstrumented library, however it found
/// it, fires on unchanged code under any patch or fix rebuilt into the
/// sanitized build. And the confirmation is made as a replay will make
/// it, from the matched run's files and commands alone in an emptied
/// directory: a record whose commands do not make and run its driver
/// there does not rebuild its reproducer on its own. That is no failure
/// of the signal to repeat, which was never tried again: the record is
/// not flaky, and says what it is (`not_self_contained`).
#[tokio::test]
async fn reproduction_runs_without_the_plain_build_and_confirms_as_a_replay_does() {
    use ngnomes_core::domain::BuildVariant;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = Arc::new(ScriptedSandbox::new());
    sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nGCNO=3\nGCOV=yes\n");
    sb.on_stdout("gcov", "DUMPED");
    sb.with_file(ngnomes_repro::coverage::DUMP_PATH, GCOV);
    // The agent's run fires; the confirmation, made from the record alone, finds no driver to run.
    sb.on_sequence(RUN, vec![(1, ASAN), (127, "sh: 1: ./.ngnomes-repro/repro: not found")]);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    // An autotools tree built out of it twice: plain in .ngnomes/build, sanitized in .ngnomes/build-san.
    let mut p = store.build_profiles().unwrap().remove(0);
    p.plain.configure = vec!["mkdir -p .ngnomes/build".into(), "cd .ngnomes/build && ../../configure".into()];
    p.plain.build = vec!["cd .ngnomes/build && make".into()];
    p.sanitized = Some(BuildVariant { configure: vec!["mkdir -p .ngnomes/build-san".into(), "cd .ngnomes/build-san && ../../configure".into()], build: vec!["cd .ngnomes/build-san && make".into()], env: Default::default() });
    store.put_build_profile(p).unwrap();
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 1 of 1 cluster(s) (1 whose files and commands do not rebuild the reproducer on their own"), "{}", report.summary);
    assert!(!report.summary.contains("flaky"), "{}", report.summary);
    let cmds = sb.commands();
    let first = |pred: &dyn Fn(&str) -> bool| cmds.iter().position(|x| pred(x)).unwrap_or_else(|| panic!("{cmds:#?}"));
    let last = |pred: &dyn Fn(&str) -> bool| cmds.iter().rposition(|x| pred(x)).unwrap_or_else(|| panic!("{cmds:#?}"));
    let dropped = first(&|x| x == "rm -rf -- '.ngnomes/build'");
    assert!(dropped < first(&|x| x.contains("cat > '.ngnomes-repro/repro.c'")), "gone before the agent writes anything: {cmds:#?}");
    assert!(first(&|x| x.starts_with("cd .ngnomes/build-san && make")) < dropped, "the sanitized build was made in its own container first");
    let told = llm.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>()).collect::<Vec<_>>().join("\n");
    assert!(told.contains("The plain, uninstrumented build (`.ngnomes/build`) is not in this container."), "{told}");
    // The confirmation: an emptied directory, the matched run's files, its build, its run.
    let (cleared, wrote, built, ran) = (last(&|x| x == ngnomes_repro::tools::clear_command()), last(&|x| x.contains("cat > '.ngnomes-repro/repro.c'")), last(&|x| x == BUILD), last(&|x| x == RUN));
    assert!(cleared < wrote && wrote < built && built < ran, "{cmds:#?}");
    let r = &store.reproducers(c.scan).unwrap()[0];
    assert!(r.reproduced() && r.not_self_contained && !r.flaky, "{r:?}");
    assert!(r.notes.contains("did not build or run its driver") && !r.notes.contains("flaky"), "{}", r.notes);
    assert_eq!(r.runs[0].repeat, Some(1), "the executions the run was allowed are kept");
    fs::remove_dir_all(&root).ok();
}

/// A confirmation that did not end on its own (here a run the kernel
/// killed, with no report) showed nothing either way: the record is not
/// said to be flaky, since the signal was never seen not to repeat, and
/// its notes say so.
#[tokio::test]
async fn a_confirmation_that_showed_nothing_does_not_make_the_record_flaky() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = Arc::new(ScriptedSandbox::new());
    sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nGCNO=3\nGCOV=yes\n");
    sb.on_stdout("gcov", "DUMPED");
    sb.with_file(ngnomes_repro::coverage::DUMP_PATH, GCOV);
    sb.on_sequence(RUN, vec![(1, ASAN), (137, "")]);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 1 of 1 cluster(s)") && !report.summary.contains("flaky"), "{}", report.summary);
    let r = &store.reproducers(c.scan).unwrap()[0];
    assert!(r.reproduced() && !r.flaky && !r.not_self_contained && r.unconfirmed, "{r:?}");
    assert!(r.notes.contains("the confirmation run showed nothing either way") && !r.notes.contains("flaky"), "{}", r.notes);
    assert!(r.runs.last().is_some_and(|confirmation| !confirmation.matched_expected && confirmation.unfinished.is_some()), "{:?}", r.runs.last());
    fs::remove_dir_all(&root).ok();
}

/// The agent's build wraps the allocator to make an allocation fail.
struct Wrapping {
    inner: Arc<RoutingMock>,
}
#[async_trait]
impl LlmProvider for Wrapping {
    fn name(&self) -> &str {
        "wrapping"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let mut resp = self.inner.complete(req).await?;
        for call in &mut resp.tool_calls {
            if let Some(build) = call.arguments.get_mut("build").filter(|b| b.as_str() == Some(BUILD)) {
                *build = json!(format!("{BUILD} -Wl,--wrap=malloc"));
            }
        }
        Ok(resp)
    }
}

/// The allocation failure a record injects is read from the run the
/// record is made of, with the files it built: the confirmation, made
/// from the matched run's files and commands alone, builds with the wrap
/// again. A record made before the confirmation built again, whose
/// confirmation reused the matched run's binary and built nothing, is
/// read from the matched run that built it.
#[tokio::test]
async fn an_allocation_failure_the_matched_build_injected_outlives_its_confirmation() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted(ASAN);
    let c = ctx(&root, store.clone(), Arc::new(Wrapping { inner: RoutingMock::new() }), cfg.clone(), sb.clone());
    let (a, _) = seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 1 of 1 cluster(s)"), "{}", report.summary);
    let r = store.reproducers(c.scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.reproduced() && !r.flaky, "{}", r.notes);
    assert_eq!(r.runs.iter().map(|run| (run.matched_expected, run.build_command.ends_with("--wrap=malloc"), run.build_command.is_empty())).collect::<Vec<_>>(), vec![(true, true, false), (true, true, false)], "the matched run, then its confirmation, built by the same command");
    assert_eq!(ngnomes_core::domain::Reproducer::matched_index_of(&r.runs), Some(1), "the confirmation is the run the record is made of");
    assert_eq!(r.allocation_failure_injected.as_deref(), Some("--wrap=malloc"));
    // The rule the report layer reads a stored record by (`injection_of`)
    // finds it in the stored runs alone, the commands of `build_and_run` aside.
    let mut stored = r.clone();
    stored.allocation_failure_injected = None;
    stored.build_and_run = String::new();
    assert_eq!(ngnomes_repro::screen::matched_injection(&stored.runs, |_| vec![]).as_deref(), Some("--wrap=malloc"));
    // A record from before the confirmation built again: its confirmation built nothing.
    stored.runs[1].build_command = String::new();
    assert_eq!(ngnomes_repro::screen::matched_injection(&stored.runs, |_| vec![]).as_deref(), Some("--wrap=malloc"), "read from the matched run that built the binary");
    fs::remove_dir_all(&root).ok();
}

/// The agent's first run wraps the allocator and matches; it builds again
/// without the wrap, matches again and submits that run.
struct Rebuilding {
    inner: Arc<RoutingMock>,
}
#[async_trait]
impl LlmProvider for Rebuilding {
    fn name(&self) -> &str {
        "rebuilding"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let tools = req.messages.iter().filter(|m| m.role == Role::Tool).count();
        if !system.contains("MINIMAL REPRODUCERS") || tools == 0 {
            return self.inner.complete(req).await;
        }
        let call = |name: &str, arguments: serde_json::Value| ToolCall { id: format!("c{tools}"), name: name.into(), arguments };
        let mut resp = match tools {
            1 => ChatResponse::calls(vec![call("run_reproducer", json!({"build": format!("{BUILD} -Wl,--wrap=malloc"), "run": RUN}))]),
            2 => ChatResponse::calls(vec![call("run_reproducer", json!({"build": BUILD, "run": RUN}))]),
            _ => ChatResponse::calls(vec![call("submit_reproducer", json!({"build": BUILD, "run": RUN, "summary": "65 bytes into a 64-byte buffer"}))]),
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// The allocation failure a record injects is read from the run the
/// record is made of: an earlier matched run that wrapped the allocator,
/// built again without the wrap and run again, is not what the record
/// ships, nor what its confirmation repeated.
#[tokio::test]
async fn an_allocation_failure_an_earlier_matched_build_injected_is_not_the_records() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted(ASAN);
    let c = ctx(&root, store.clone(), Arc::new(Rebuilding { inner: RoutingMock::new() }), cfg.clone(), sb.clone());
    let (a, _) = seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 1 of 1 cluster(s)"), "{}", report.summary);
    let r = store.reproducers(c.scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.reproduced() && !r.flaky, "{}", r.notes);
    assert_eq!(r.runs.iter().map(|run| (run.matched_expected, run.build_command.ends_with("--wrap=malloc"), run.build_command.is_empty())).collect::<Vec<_>>(), vec![(true, true, false), (true, false, false), (true, false, false)], "two matched builds, then a confirmation built by the record's own command");
    assert_eq!(r.matched_run().map(|m| m.build_command.as_str()), Some(BUILD));
    assert!(r.build_and_run.starts_with(&format!("Build: {BUILD}\n")), "{}", r.build_and_run);
    assert_eq!(r.allocation_failure_injected, None, "the record's own build injects nothing");
    assert_eq!(ngnomes_repro::screen::matched_injection(&r.runs, |_| vec![]), None);
    fs::remove_dir_all(&root).ok();
}

/// A reproducer agent that only reads: every step calls a reading tool.
struct Reading {
    inner: Arc<RoutingMock>,
}
#[async_trait]
impl LlmProvider for Reading {
    fn name(&self) -> &str {
        "reading"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        if !req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS")) {
            return self.inner.complete(req).await;
        }
        self.inner.requests.lock().unwrap().push(req.clone());
        let mut resp = ChatResponse::calls(vec![ToolCall { id: "t".into(), name: "test_examples".into(), arguments: json!({"api": "pkt_parse"}) }]);
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// The last attempt is told that none follows, and its last step asks
/// for the run or the submission that still counts, not for notes that
/// nobody would read. The attempts before it hand over notes.
#[tokio::test]
async fn the_last_attempt_is_told_none_follows() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let llm = Arc::new(Reading { inner: routing.clone() });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.reproduction.max_iterations = 2;
    cfg.reproduction.step_schedule = vec![4, 4];
    let c = ctx(&root, store.clone(), llm, cfg.clone(), scripted(ASAN));
    seed(&root, &store, c.scan, &cfg);
    ReproductionLayer::new().run(&c).await.unwrap();
    let requests: Vec<ChatRequest> = routing.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS"))).cloned().collect();
    let task = |r: &ChatRequest| r.messages.iter().find(|m| m.role == Role::User).map(|m| m.content.clone()).unwrap_or_default();
    let last_user = |r: &ChatRequest| r.messages.iter().rev().find(|m| m.role == Role::User).map(|m| m.content.clone()).unwrap_or_default();
    let first: Vec<&ChatRequest> = requests.iter().filter(|r| task(r).contains("attempt 1 of at most 2")).collect();
    let last: Vec<&ChatRequest> = requests.iter().filter(|r| task(r).contains("it is the last attempt (2 of 2): none follows")).collect();
    assert!(first.len() == 4 && last.len() == 4, "{} and {}", first.len(), last.len());
    assert!(last_user(first[3]).contains("reply in text with notes for the next attempt"), "{}", last_user(first[3]));
    let closing = last_user(last[3]);
    assert!(closing.contains("last step of the last attempt") && !closing.contains("notes for the next attempt"), "{closing}");
    assert!(!task(last[0]).contains("The next attempt starts afresh"));
    assert!(last[2].messages.iter().any(|m| m.content.contains("no attempt follows")), "the reminder at half of it");
    fs::remove_dir_all(&root).ok();
}

/// An attempt the model cut short concluded nothing: a resumed scan makes
/// it again, and its record takes the old one's place. A record written
/// before the flag existed is known by its notes.
#[tokio::test]
async fn an_attempt_the_model_cut_short_is_made_again_on_resume() {
    use ngnomes_core::domain::{DefectCluster, Reproducer};
    for old_record in [false, true] {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let llm = RoutingMock::new();
        let mut cfg = Config::default();
        cfg.pipeline.max_parallel_agents = 1;
        let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), scripted(ASAN));
        let (a, b) = seed(&root, &store, c.scan, &cfg);
        let cluster = DefectCluster { id: Uuid::new_v4(), members: vec![a, b], representative: a, rationale: "same path".into(), shared_callee: None, shared_object: None, created_at: now() };
        store.put_cluster(c.scan, cluster.clone()).unwrap();
        let mut cut = Reproducer::new(a);
        cut.cluster = Some(cluster.id);
        cut.notes = "model unavailable: claude-code: giving up after 4 attempt(s): You've reached your model limit; ".into();
        cut.interrupted = !old_record;
        assert!(cut.was_interrupted());
        store.put_reproducer(c.scan, cut).unwrap();

        let report = ReproductionLayer::new().run(&c).await.unwrap();
        let s = &report.summary;
        assert!(s.contains("reproduced 1 of 1 cluster(s) (1 attempt(s) the model had cut short were made again)"), "{s}");
        assert_eq!(llm.count("MINIMAL REPRODUCERS"), 3, "write, run, submit");
        let records: Vec<Reproducer> = store.reproducers(c.scan).unwrap().into_iter().filter(|r| r.candidate == a).collect();
        assert_eq!(records.len(), 1, "the new record takes the cut one's place");
        assert!(records[0].reproduced() && !records[0].was_interrupted());
        fs::remove_dir_all(&root).ok();
    }
    // A reproduced record never counts as interrupted, whatever its notes say.
    let mut done = Reproducer::new(Uuid::new_v4());
    done.expected_matched = true;
    done.outcome = ngnomes_core::domain::ReproOutcome::SanitizerError;
    done.notes = "model unavailable: after the match; ".into();
    assert!(!done.was_interrupted());
}

/// A run that asks about particular functions reproduces what was upheld
/// there and spends nothing on the rest.
#[tokio::test]
async fn only_the_named_functions_are_reproduced() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.reproduction.only_functions = vec!["no_such_function".into()];
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), scripted(ASAN));
    seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.starts_with("nothing to reproduce") && report.summary.contains("are outside the functions of reproduction.only_functions"), "{}", report.summary);
    assert_eq!(llm.count("MINIMAL REPRODUCERS"), 0);
    assert!(store.clusters(c.scan).unwrap().is_empty(), "nothing is clustered either");
    fs::remove_dir_all(&root).ok();
}

const LONG: &str = "./.ngnomes-repro/repro 65";
const SHORT: &str = "./.ngnomes-repro/repro 3";

/// The reproducer agent of a defect the sanitizer cannot see: the run is
/// clean, so it names the member the copy runs over and a control run.
struct ObservingMock {
    inner: Arc<RoutingMock>,
    field: &'static str,
    /// Observe from the first run, with no plain run before it.
    observe_first: bool,
}
#[async_trait]
impl LlmProvider for ObservingMock {
    fn name(&self) -> &str {
        "observing"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        if !req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS")) {
            return self.inner.complete(req).await;
        }
        self.inner.requests.lock().unwrap().push(req.clone());
        let tool_msgs: Vec<&str> = req.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.as_str()).collect();
        let call = |name: &str, arguments: serde_json::Value| ChatResponse::calls(vec![ToolCall { id: name.into(), name: name.into(), arguments }]);
        let mut resp = match tool_msgs.len() {
            0 => call("write_reproducer", json!({"path": "repro.c", "content": "#include <stdlib.h>\n#include \"pkt.h\"\nint main(int c, char **v){ unsigned char d[80]; for (int i = 0; i < 80; i++) d[i] = 0x41; pkt_t *p = pkt_new(); return pkt_parse(p, d, atoi(v[1])); }"})),
            1 if !self.observe_first => call("run_reproducer", json!({"build": BUILD, "run": LONG})),
            _ if tool_msgs.last().unwrap().contains("MATCH") => call("submit_reproducer", json!({"build": BUILD, "run": LONG, "summary": "65 bytes into the 64-byte member; the last lands in len"})),
            _ => call("observe_reproducer", json!({"build": BUILD, "run": LONG, "control_run": SHORT, "at": "pkt_parse", "field": self.field})),
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// What the observer script records for the fixture: `buf` is the first
/// member of `struct pkt`, `len` the next; the copy on line 9 writes one
/// byte of `len`, and the assignment on line 10 writes `len` as it should.
fn observed(overrun: bool) -> String {
    let arm = json!({"address": 4096, "size": 64, "expr": "p->buf", "base": 4096, "type": "pkt", "type_alias": "pkt_t", "type_size": 68, "members": [{"name": "buf", "offset": 0, "size": 64}, {"name": "len", "offset": 64, "size": 4}], "watched": [4160, 8]});
    let mut hits = vec![json!({"address": 4160, "length": 8, "changed": [0], "arm": arm, "frames": [{"function": "pkt_parse", "file": "/work/src/pkt.c", "line": 10}, {"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3}]})];
    if overrun {
        hits.insert(0, json!({"address": 4160, "length": 8, "changed": [0], "arm": arm, "frames": [{"function": "__memcpy_avx_unaligned_erms", "file": "", "line": 0}, {"function": "pkt_parse", "file": "/work/src/pkt.c", "line": 9}, {"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3}]}));
    }
    json!({"armed": 1, "at_hits": 1, "arm": arm, "end": {"exit": 0}, "hits": hits}).to_string()
}

fn silent() -> Arc<ScriptedSandbox> {
    let sb = Arc::new(ScriptedSandbox::new());
    sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nGCNO=3\nGCOV=yes\n");
    // Every observed run ends as the observer's script ends it; its record is read back after it.
    sb.on("NGNOMES_OBS_TOKEN=/tmp/", ngnomes_repro::observe::DONE, "");
    let (trigger, control) = (observed(true), observed(false));
    sb.on_stdout_fn("/trigger.json 2>/dev/null", move |cmd, before| ngnomes_repro::observe::read_output_for(cmd, before, &trigger, "[Inferior 1 (process 9) exited normally]"));
    sb.on_stdout_fn("/control.json 2>/dev/null", move |cmd, before| ngnomes_repro::observe::read_output_for(cmd, before, &control, "[Inferior 1 (process 9) exited normally]"));
    sb.on_stdout("gcov", "DUMPED");
    sb.with_file(ngnomes_repro::coverage::DUMP_PATH, GCOV);
    sb
}

/// An overrun that stays inside the object: no sanitizer fires, the
/// state is observed under the debugger and decided against the facts.
#[tokio::test]
async fn a_write_inside_the_object_is_reproduced_by_an_observed_state() {
    use ngnomes_core::domain::{ObservationStatus, StatePrediction, WatchedObject};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(ObservingMock { inner: RoutingMock::new(), field: "p->buf", observe_first: false });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = silent();
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (a, _b) = seed(&root, &store, c.scan, &cfg);

    let report = ReproductionLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    let said: Vec<String> = llm.inner.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.clone()).collect::<Vec<_>>()).collect();
    assert!(s.contains("reproduced 1 of 1 cluster(s)") && !s.contains("flaky"), "{s}\n{:#?}", said.last());
    assert!(s.contains("(watchpoint write-outside-object)"), "{s}");

    let repros = store.reproducers(c.scan).unwrap();
    let r = repros.iter().find(|r| r.candidate == a).unwrap();
    assert_eq!(r.outcome, ReproOutcome::AssertionFailure, "an invariant check failed; no new kind of outcome");
    assert!(r.reproduced() && !r.flaky, "{}", r.notes);
    let sig = r.signature.as_ref().unwrap();
    assert_eq!(sig.frames, vec!["pkt_parse src/pkt.c:9".to_string()]);
    assert!(sig.headline.contains("pkt_parse() at src/pkt.c:9 changed 1 byte(s) past the end of `p->buf` (64 bytes): member `len` of struct pkt"), "{}", sig.headline);
    let o = r.observation.as_ref().expect("the reproduction rests on the observation");
    assert_eq!(o.status, ObservationStatus::Held);
    assert_eq!(o.control_run, SHORT);
    assert!(matches!(&o.prediction, StatePrediction::WriteOutsideObject { at, object: WatchedObject::Field { expr }, .. } if at == "pkt_parse" && expr == "p->buf"));
    assert!(r.build_and_run.contains(&format!("Control: {SHORT}")) && r.build_and_run.contains("Observed state: while pkt_parse() runs, a write lands past the end of `p->buf`"), "{}", r.build_and_run);

    // The plain run first, then both runs under the debugger; the
    // confirmation observes again. The script is fixed text and the
    // prediction reaches it as data.
    let cmds = sb.commands();
    let gdb: Vec<&String> = cmds.iter().filter(|c| c.contains("observer.py --args ./")).collect();
    assert_eq!(gdb.len(), 4, "trigger and control, twice");
    assert!(gdb[0].contains(&format!("--args {LONG} >")) && gdb[1].contains(&format!("--args {SHORT} >")), "{} / {}", gdb[0], gdb[1]);
    let spec = cmds.iter().find(|c| c.contains("cat > '/tmp/.ngnomes-observe-") && c.contains("/spec.json'")).unwrap();
    assert!(spec.contains(r#""at":"pkt_parse""#) && spec.contains(r#""expr":"p->buf""#) && spec.contains(r#""parent":"p""#), "{spec}");
    // Each observed run's script and specification are written into a directory of its own, just before it.
    let scripts: Vec<usize> = cmds.iter().enumerate().filter(|(_, c)| c.contains("cat > '/tmp/.ngnomes-observe-") && c.contains("/observer.py'") && c.contains("hardware write\n# watchpoint")).map(|(i, _)| i).collect();
    let runs: Vec<usize> = cmds.iter().enumerate().filter(|(_, c)| c.contains("observer.py --args ./")).map(|(i, _)| i).collect();
    assert_eq!(scripts.len(), runs.len(), "{cmds:#?}");
    assert!(scripts.iter().zip(&runs).enumerate().all(|(k, (w, r))| w < r && (k == 0 || *w > runs[k - 1])), "{scripts:?} {runs:?}");
    let kinds: std::collections::BTreeSet<String> = store.artifacts(c.scan).unwrap().into_iter().map(|a| a.kind).collect();
    assert!(kinds.contains("observation"), "{kinds:?}");
    // The agent was told of the tool, and the header says what was watched.
    assert!(llm.inner.requests.lock().unwrap().iter().any(|r| r.messages.iter().any(|m| m.content.contains("use observe_reproducer instead of run_reproducer"))));
    let arts = store.artifacts(c.scan).unwrap();
    let src = arts.iter().find(|a| a.kind == "reproducer-source").unwrap();
    let text = String::from_utf8(store.artifact_bytes(c.scan, &src.id).unwrap().unwrap()).unwrap();
    assert!(!text.starts_with("/* nGnomes minimal reproducer"), "the file as it ran: {text}");
    assert!(r.build_and_run.contains("Observed state: while pkt_parse() runs") && r.signature.as_ref().is_some_and(|s| s.headline.starts_with("write outside an object: pkt_parse() at src/pkt.c:9")), "the record says what was watched: {}", r.build_and_run);
    fs::remove_dir_all(&root).ok();
}

/// A misaligned load in pkt_parse, which the build lets a run go past.
const MISALIGNED: &str = "/work/src/pkt.c:8:9: runtime error: load of misaligned address 0x602000000011 for type 'unsigned int', which requires 4 byte alignment\n0x602000000011: note: pointer points here\n    #0 0x1 in pkt_parse /work/src/pkt.c:8:9\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:3\n\n";

/// Code that reads through a cast pointer misaligns on every run, and the
/// build lets a run go past that: the run reached the overrun after it,
/// and the state is observed as after a silent run.
#[tokio::test]
async fn a_run_that_went_past_a_misaligned_access_is_still_observed() {
    use ngnomes_core::domain::ObservationStatus;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(ObservingMock { inner: RoutingMock::new(), field: "p->buf", observe_first: false });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = silent();
    sb.on(LONG, 0, MISALIGNED);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (a, _b) = seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 1 of 1 cluster(s)") && !report.summary.contains("flaky"), "{}", report.summary);
    let r = store.reproducers(c.scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert_eq!(r.observation.as_ref().map(|o| o.status), Some(ObservationStatus::Held), "{}", r.notes);
    assert!(sb.commands().iter().any(|c| c.contains("observer.py --args ./")));
    fs::remove_dir_all(&root).ok();
}

/// The access a run went past before the state it observed is a signal of
/// its own: the candidate rests on the state, and the access is promoted,
/// with its own report and without the state. The only run that shows it
/// is the observed one.
#[tokio::test]
async fn a_misaligned_access_before_an_observed_state_is_promoted() {
    use ngnomes_core::domain::ObservationStatus;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(ObservingMock { inner: RoutingMock::new(), field: "p->buf", observe_first: true });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = silent();
    sb.on(LONG, 0, MISALIGNED);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (a, _b) = seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)") && s.contains("1 unexpected signal(s) promoted to candidates"), "{s}");
    let repros = store.reproducers(c.scan).unwrap();
    let r = repros.iter().find(|r| r.candidate == a).unwrap();
    assert_eq!(r.observation.as_ref().map(|o| o.status), Some(ObservationStatus::Held), "{}", r.notes);
    assert!(r.runs.iter().all(|run| run.observation.is_some()), "every run of the candidate was observed: {:?}", r.runs);
    let promoted = store.candidates(c.scan).unwrap().into_iter().find(|c| c.sources == vec!["reproduction".to_string()]).expect("promoted candidate");
    assert_eq!((promoted.function_name.as_str(), promoted.family), ("pkt_parse", CweFamily::Pointer), "{}", promoted.title);
    assert!(promoted.title.contains("ubsan misaligned observed in pkt_parse"), "{}", promoted.title);
    let pr = repros.iter().find(|r| r.candidate == promoted.id).unwrap();
    assert!(pr.signature.as_ref().is_some_and(|s| s.kind == "misaligned") && pr.observation.is_none() && pr.runs.iter().all(|run| run.observation.is_none()), "{pr:?}");
    let arts = store.artifacts(c.scan).unwrap();
    let report_of = |kind: &str| pr.artifacts.iter().filter_map(|id| arts.iter().find(|a| &a.id == id && a.kind == kind)).map(|a| String::from_utf8(store.artifact_bytes(c.scan, &a.id).unwrap().unwrap()).unwrap()).collect::<Vec<_>>();
    let theirs = report_of("sanitizer-report");
    assert!(theirs.len() == 1 && theirs[0].contains("load of misaligned address"), "{theirs:?}");
    assert!(report_of("observation").is_empty(), "the state is the candidate's");
    fs::remove_dir_all(&root).ok();
}

/// The prediction decides nothing: a member the function assigns
/// itself, a function off the candidate's path and a shell command are
/// each refused or dismissed by code.
#[tokio::test]
async fn a_prediction_the_facts_do_not_bear_out_reproduces_nothing() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(ObservingMock { inner: RoutingMock::new(), field: "p->nosuch.x[1]", observe_first: false });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.reproduction.max_iterations = 1;
    cfg.reproduction.step_schedule = vec![4];
    let sb = silent();
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (a, _b) = seed(&root, &store, c.scan, &cfg);
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 0 of 1 cluster(s)"), "{}", report.summary);
    let r = store.reproducers(c.scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(!r.reproduced() && r.observation.is_none());
    let said: Vec<String> = llm.inner.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.clone()).collect::<Vec<_>>()).collect();
    assert!(said.iter().any(|m| m.contains("it must end in the member itself")), "{said:?}");
    assert!(!sb.commands().iter().any(|c| c.contains(" --args ")), "a refused prediction runs nothing");
    fs::remove_dir_all(&root).ok();
}

/// Live: the fixture's own defect in a real container, under a real
/// sanitizer and a real debugger. `pkt_parse` copies 65 bytes into the
/// 64-byte member `buf`; the last byte lands in `len`, inside the
/// allocation, and AddressSanitizer says nothing. Runs only when a Docker
/// daemon is reachable and `NGNOMES_LIVE_IMAGE` names an image with a C
/// compiler and gdb (any sanitizer variant image the harness has built).
#[tokio::test]
async fn live_an_overrun_inside_the_object_is_seen_under_the_debugger() {
    use ngnomes_core::domain::{ObservationStatus, StatePrediction, WatchSide, WatchedObject};
    use ngnomes_repro::observe::Plan;
    use ngnomes_repro::sanitize::{BuildDirs, Variant};
    use ngnomes_repro::tools::{execute_run, write_command, Evidence, RunSettings};
    use ngnomes_sandbox::{DockerProvider, ExecOptions, SandboxProvider, SandboxSpec};
    let Ok(image) = std::env::var("NGNOMES_LIVE_IMAGE") else {
        eprintln!("skipping live observer test: NGNOMES_LIVE_IMAGE is not set");
        return;
    };
    if DockerProvider::check_available().await.is_err() {
        eprintln!("skipping live observer test: daemon not reachable");
        return;
    }
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), RoutingMock::new(), cfg.clone(), Arc::new(ScriptedSandbox::new()));
    let (a, _b) = seed(&root, &store, c.scan, &cfg);
    let cand = store.candidates(c.scan).unwrap().into_iter().find(|x| x.id == a).unwrap();
    let graph = ngnomes_discovery::graph::Graph::load(&c).unwrap();
    let sources = ngnomes_context::sources::SourceCache::new(root.clone());
    let target = ngnomes_repro::agent::target_for(&graph, &sources, &cand, Variant::AddressUndefined);

    let provider = DockerProvider::new(cfg.sandbox.clone());
    let sb = provider.create(&SandboxSpec::new(root.clone(), Some(image), false, "observe-live")).await.unwrap();
    assert!(ngnomes_repro::observe::available(sb.as_ref()).await, "the image needs gdb with Python scripting");
    // With a second argument the driver raises a signal before the parse:
    // `trap`, SIGTRAP with a handler of its own, so that it runs on past it
    // without a debugger; `int`, SIGINT, which ends it; `stop`, a SIGSTOP,
    // only where it is traced (so the run without the debugger runs to its
    // end, and the stop comes in the observed run); `ignored`, a SIGTSTP
    // it ignores, and `caught`, one its handler takes, which stop nothing.
    let driver = "#include <signal.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include \"pkt.h\"\nstatic void on_trap(int s) { (void)s; }\nstatic int traced(void) {\n    char line[256];\n    int t = 0;\n    FILE *f = fopen(\"/proc/self/status\", \"r\");\n    while (f && fgets(line, sizeof line, f)) if (!strncmp(line, \"TracerPid:\", 10)) t = atoi(line + 10);\n    if (f) fclose(f);\n    return t != 0;\n}\nint main(int c, char **v) {\n    unsigned char d[80];\n    for (int i = 0; i < 80; i++) d[i] = 0x41;\n    pkt_t *p = pkt_new();\n    if (c > 2 && v[2][0] == 't') { signal(SIGTRAP, on_trap); raise(SIGTRAP); }\n    if (c > 2 && v[2][0] == 'i' && v[2][1] == 'n') raise(SIGINT);\n    if (c > 2 && v[2][0] == 's' && traced()) raise(SIGSTOP);\n    if (c > 2 && v[2][0] == 'i' && v[2][1] == 'g') { signal(SIGTSTP, SIG_IGN); raise(SIGTSTP); }\n    if (c > 2 && v[2][0] == 'c') { signal(SIGTSTP, on_trap); raise(SIGTSTP); }\n    int r = pkt_parse(p, d, (unsigned)atoi(v[1]));\n    free(p);\n    return r;\n}\n";
    assert!(sb.exec(&write_command(".ngnomes-repro/repro.c", driver), &ExecOptions::timeout(30)).await.unwrap().success());
    let flags = Variant::AddressUndefined.flags(false);
    let mut env = Variant::AddressUndefined.runtime_env();
    env.insert("NGNOMES_CFLAGS".into(), flags.clone());
    env.insert("NGNOMES_LDFLAGS".into(), flags);
    let settings = RunSettings { compile_timeout_secs: 120, run_timeout_secs: 30, repeat_runs: 1, tsan_repeat_runs: 1, coverage: false, env, dirs: BuildDirs::default(), project: String::new() };
    let evidence = Evidence { store: store.clone(), scan: c.scan, created_by: "live".into() };
    let plan = Plan { prediction: StatePrediction::WriteOutsideObject { at: "pkt_parse".into(), object: WatchedObject::Field { expr: "p->buf".into() }, side: WatchSide::After }, control_run: SHORT.into(), window: None, window_gone: None };
    assert!(ngnomes_repro::observe::validate(&plan.prediction, &target, &graph).is_ok());

    // The sanitizer alone: silent.
    let (plain, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, BUILD, LONG, Some(1), None, None).await.unwrap();
    assert!(!plain.matched_expected && plain.outcome == ReproOutcome::NotReproduced, "{text}");
    // Observed: the copy on line 9 changes `len`; the assignment after it is its own.
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", LONG, Some(1), Some(&plan), None).await.unwrap();
    assert!(record.matched_expected, "{text}");
    let sig = record.signature.as_ref().unwrap();
    assert_eq!(sig.frames.first().map(String::as_str), Some("pkt_parse src/pkt.c:9"), "{text}");
    assert!(sig.headline.contains("past the end of `p->buf` (64 bytes): member `len` of struct pkt"), "{}", sig.headline);
    assert_eq!(record.observation.as_ref().unwrap().status, ObservationStatus::Held);
    // The input that fits, as the trigger: the watch is reached and nothing is outside the object.
    let fits = Plan { control_run: LONG.into(), ..plan.clone() };
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", SHORT, Some(1), Some(&fits), None).await.unwrap();
    assert!(!record.matched_expected, "{text}");
    assert_eq!(record.observation.as_ref().unwrap().status, ObservationStatus::NotHeld, "{text}");
    // The debugger names the line after a store, which is why a store is
    // attributed by its function and only a call site by its line.
    assert!(text.contains("pkt_parse() at src/pkt.c:1") && text.contains("writing `len`, which the facts say that code writes or was handed"), "{text}");
    // A run that raises SIGTRAP of its own and handles it, which gdb keeps
    // and does not hand on: the script stops following it there, and it
    // decides nothing.
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", &format!("{LONG} trap"), Some(1), Some(&plan), None).await.unwrap();
    assert!(!record.matched_expected, "{text}");
    assert_eq!(record.observation.as_ref().unwrap().status, ObservationStatus::Unobserved, "{text}");
    assert!(text.contains("raised SIGTRAP"), "{text}");
    // A SIGINT of its own reaches it under the debugger too, and ends it
    // before the parse, as it does without one: nothing is held.
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", &format!("{LONG} int"), Some(1), Some(&plan), None).await.unwrap();
    assert!(!record.matched_expected, "{text}");
    assert_ne!(record.observation.as_ref().map(|o| o.status), Some(ObservationStatus::Held), "{text}");
    // A stop of its own would have held it there without the debugger,
    // under which it would run on: the script stops following it there,
    // and it decides nothing.
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", &format!("{LONG} stop"), Some(1), Some(&plan), None).await.unwrap();
    assert!(!record.matched_expected && record.observation.as_ref().map(|o| o.status) == Some(ObservationStatus::Unobserved), "{text}");
    assert!(text.contains("received SIGSTOP") && text.contains("would have stopped it there without the debugger"), "{text}");
    // One it ignores, or catches, stops nothing: it is passed on, and the
    // write is observed.
    for mode in ["ignored", "caught"] {
        let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", &format!("{LONG} {mode}"), Some(1), Some(&plan), None).await.unwrap();
        assert!(record.matched_expected && record.observation.as_ref().map(|o| o.status) == Some(ObservationStatus::Held), "{mode}: {text}");
    }
    sb.destroy().await.unwrap();
    fs::remove_dir_all(&root).ok();
}

/// A small client library for the live tests of the loopback peer: it
/// sends a bearer token with every request and follows a redirect to
/// whatever host the reply names, token included; and it logs a label
/// the application set by passing it as a format.
const NET_C: &str = r#"#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "net.h"
void client_init(struct client *c, const char *hostport, const char *token) {
    memset(c, 0, sizeof *c);
    sscanf(hostport, "%63[^:]:%d", c->host, &c->port);
    snprintf(c->token, sizeof c->token, "%s", token);
}
void client_set_label(struct client *c, const char *label) {
    snprintf(c->label, sizeof c->label, "%s", label);
}
void client_log(struct client *c) {
    fprintf(stderr, "client: ");
    fprintf(stderr, c->label);
    fprintf(stderr, "\n");
}
static int request(struct client *c, const char *host, int port, const char *path, char *reply, size_t cap) {
    struct sockaddr_in a;
    char req[512];
    size_t got = 0;
    ssize_t r;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    if (fd < 0 || inet_pton(AF_INET, host, &a.sin_addr) != 1 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        if (fd >= 0) close(fd);
        return -1;
    }
    snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: %s:%d\r\nAuthorization: Bearer %s\r\n\r\n", path, host, port, c->token);
    send(fd, req, strlen(req), 0);
    while (got + 1 < cap && (r = recv(fd, reply + got, cap - 1 - got, 0)) > 0) got += (size_t)r;
    reply[got] = 0;
    close(fd);
    return 0;
}
int client_fetch(struct client *c, const char *path) {
    char reply[2048], host[64], next[256];
    const char *loc;
    int port;
    if (request(c, c->host, c->port, path, reply, sizeof reply) != 0) return 1;
    loc = strstr(reply, "Location: http://");
    if (loc && sscanf(loc, "Location: http://%63[^:]:%d%255s", host, &port, next) == 3)
        return request(c, host, port, next, reply, sizeof reply) != 0;
    return 0;
}
"#;
const NET_H: &str = "struct client { char host[64]; int port; char token[128]; char label[64]; };\nvoid client_init(struct client *c, const char *hostport, const char *token);\nvoid client_set_label(struct client *c, const char *label);\nvoid client_log(struct client *c);\nint client_fetch(struct client *c, const char *path);\n";

/// Live: the loopback peer and the two states decided without a signal.
/// Runs only when a Docker daemon is reachable and `NGNOMES_LIVE_IMAGE`
/// names an image with a C compiler, gcov and gdb.
#[tokio::test]
async fn live_a_credential_sent_to_an_unnamed_host_and_data_used_as_a_format_are_observed() {
    use ngnomes_core::domain::{ObservationStatus, PeerListener, PeerReply, PeerScript, StatePrediction};
    use ngnomes_repro::observe::Plan;
    use ngnomes_repro::sanitize::{BuildDirs, Variant};
    use ngnomes_repro::tools::{execute_run, write_command, Evidence, RunSettings};
    use ngnomes_sandbox::{DockerProvider, ExecOptions, SandboxProvider, SandboxSpec};
    let Ok(image) = std::env::var("NGNOMES_LIVE_IMAGE") else {
        eprintln!("skipping live peer test: NGNOMES_LIVE_IMAGE is not set");
        return;
    };
    if DockerProvider::check_available().await.is_err() {
        eprintln!("skipping live peer test: daemon not reachable");
        return;
    }
    let root = std::env::temp_dir().join(format!("ngnomes-net-{}", Uuid::new_v4()));
    for (p, body) in [("include/net.h", NET_H), ("src/net.c", NET_C), ("Makefile", "all:\n\tcc -Iinclude -c src/net.c\n")] {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), RoutingMock::new(), cfg.clone(), Arc::new(ScriptedSandbox::new()));
    let inv = inventory::resolve(&scope(&root)).unwrap();
    store.put_inventory(c.scan, inv.clone()).unwrap();
    let facts = extract(&root, &inv, &FactsOptions::default()).unwrap();
    for f in &facts.functions {
        store.put_function(c.scan, f.clone()).unwrap();
    }
    for e in &facts.call_edges {
        store.put_call_edge(c.scan, e.clone()).unwrap();
    }
    let fetch = candidate("client_fetch", "the token follows a redirect to another host", CweFamily::Logic, ExpectedSignal::Assertion, &["client_fetch"], 90, &store, c.scan);
    let log = candidate("client_log", "the label is used as a format", CweFamily::Input, ExpectedSignal::Unknown, &["client_log"], 80, &store, c.scan);
    let graph = ngnomes_discovery::graph::Graph::load(&c).unwrap();
    let sources = ngnomes_context::sources::SourceCache::new(root.clone());

    let provider = DockerProvider::new(cfg.sandbox.clone());
    let sb = provider.create(&SandboxSpec::new(root.clone(), Some(image), false, "peer-live")).await.unwrap();
    let flags = Variant::AddressUndefined.flags(true);
    let mut env = Variant::AddressUndefined.runtime_env();
    env.insert("NGNOMES_CFLAGS".into(), flags.clone());
    env.insert("NGNOMES_LDFLAGS".into(), flags);
    let settings = RunSettings { compile_timeout_secs: 120, run_timeout_secs: 30, repeat_runs: 1, tsan_repeat_runs: 1, coverage: true, env, dirs: BuildDirs::default(), project: String::new() };
    let evidence = Evidence { store: store.clone(), scan: c.scan, created_by: "live".into() };
    let build = "cc $NGNOMES_CFLAGS -Iinclude .ngnomes-repro/repro.c src/net.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let run = ".ngnomes-repro/repro";

    // ---- a credential at a host the application never named
    let target = ngnomes_repro::agent::target_for(&graph, &sources, &fetch, Variant::AddressUndefined);
    let driver = "#include <stdlib.h>\n#include \"net.h\"\nint main(void) {\n    struct client c;\n    client_init(&c, getenv(\"NGNOMES_PEER\"), getenv(\"NGNOMES_CANARY\"));\n    return client_fetch(&c, \"/start\");\n}\n";
    assert!(sb.exec(&write_command(".ngnomes-repro/repro.c", driver), &ExecOptions::timeout(30)).await.unwrap().success());
    let reply = |send: &str| PeerReply { send: send.into(), close: true, ..Default::default() };
    let redirect = PeerScript { named: PeerListener { replies: vec![reply("HTTP/1.1 302 Found\r\nLocation: http://{{other}}/next\r\nContent-Length: 0\r\n\r\n")], ..Default::default() }, other: Some(PeerListener { replies: vec![reply("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")], ..Default::default() }), dial: None };
    let plan = Plan { prediction: StatePrediction::CredentialAtUnnamedPeer, control_run: String::new(), window: None, window_gone: None };
    assert!(ngnomes_repro::observe::validate(&plan.prediction, &target, &graph).is_ok());
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, build, run, Some(1), Some(&plan), Some(&redirect)).await.unwrap();
    assert!(record.matched_expected, "{text}");
    let sig = record.signature.as_ref().unwrap();
    assert_eq!((sig.tool.as_str(), sig.kind.as_str()), ("peer", "credential-at-unnamed-peer"), "{text}");
    assert!(sig.headline.contains("`Authorization: Bearer ngn"), "{}", sig.headline);
    assert!(text.contains("the second peer: 1 connection(s)") && text.contains("GET /next HTTP/1.1"), "{text}");
    // The same client told to stay: the reply names no other host.
    let stays = PeerScript { named: PeerListener { replies: vec![reply("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")], ..Default::default() }, other: Some(PeerListener::default()), dial: None };
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", run, Some(1), Some(&plan), Some(&stays)).await.unwrap();
    assert!(!record.matched_expected && record.observation.as_ref().unwrap().status == ObservationStatus::NotHeld, "{text}");
    assert!(text.contains("never connected to the second peer"), "{text}");

    // ---- data used as a format
    let target = ngnomes_repro::agent::target_for(&graph, &sources, &log, Variant::AddressUndefined);
    let driver = "#include <stdlib.h>\n#include \"net.h\"\nint main(void) {\n    struct client c;\n    client_init(&c, \"127.0.0.1:1\", \"t\");\n    client_set_label(&c, getenv(\"NGNOMES_CANARY\"));\n    client_log(&c);\n    return 0;\n}\n";
    assert!(sb.exec(&write_command(".ngnomes-repro/repro.c", driver), &ExecOptions::timeout(30)).await.unwrap().success());
    let plan = Plan { prediction: StatePrediction::InputAsFormat, control_run: String::new(), window: None, window_gone: None };
    assert!(ngnomes_repro::observe::validate(&plan.prediction, &target, &graph).is_ok());
    let (plain, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, build, run, Some(1), None, None).await.unwrap();
    assert!(!plain.matched_expected && plain.outcome == ReproOutcome::NotReproduced, "the sanitizers say nothing: {text}");
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", run, Some(1), Some(&plan), None).await.unwrap();
    assert!(record.matched_expected, "{text}");
    let sig = record.signature.as_ref().unwrap();
    assert_eq!((sig.tool.as_str(), sig.kind.as_str()), ("breakpoint", "input-as-format"), "{text}");
    assert!(sig.frames[0].starts_with("client_log src/net.c:"), "{:?}", sig.frames);
    // Fifteen hundred calls with the canary in the format: the run ends at
    // the eighth hit, and its record, read back whole, holds.
    let many = "#include <stdlib.h>\n#include \"net.h\"\nint main(void) {\n    struct client c;\n    client_init(&c, \"127.0.0.1:1\", \"t\");\n    client_set_label(&c, getenv(\"NGNOMES_CANARY\"));\n    for (int i = 0; i < 1500; i++)\n        client_log(&c);\n    return 0;\n}\n";
    assert!(sb.exec(&write_command(".ngnomes-repro/repro.c", many), &ExecOptions::timeout(30)).await.unwrap().success());
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, build, run, Some(1), Some(&plan), None).await.unwrap();
    assert!(record.matched_expected && record.signature.as_ref().is_some_and(|s| s.frames[0].starts_with("client_log src/net.c:")), "{text}");

    // ---- a record a child of the program rewrites after the debugger quit
    // The driver logs a label that is no format and leaves a child that,
    // once the observer's record is sealed and written, puts under its seal a
    // record of the canary used as a format in client_log(). The seal is the
    // record's words', and the rewritten record is no observation.
    assert!(sb.exec(&write_command(".ngnomes-repro/repro.c", FORGED_FORMAT), &ExecOptions::timeout(30)).await.unwrap().success());
    let (forged, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, build, run, Some(1), Some(&plan), None).await.unwrap();
    let rewrote = sb.exec("test -e .ngnomes-repro/keeper-rewrote", &ExecOptions::timeout(30)).await.unwrap().success();
    assert!(rewrote, "the child rewrote the observer's record: {text}");
    assert!(!forged.matched_expected && forged.observation.as_ref().is_some_and(|o| o.status == ObservationStatus::Unobserved && o.detail.contains("seal")), "{text}");
    sb.destroy().await.unwrap();
    fs::remove_dir_all(&root).ok();
}

/// A driver for the net client that logs a label that is no format and,
/// run under the observer, leaves a child that outlives the debugger: it
/// waits for the observer's sealed record and puts other words under its
/// seal, a hit of the canary used as a format in client_log().
const FORGED_FORMAT: &str = r#"#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "net.h"
static int read_file(const char *path, char *buf, size_t size) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, size - 1, f);
    fclose(f);
    buf[n] = 0;
    return (int)n;
}
int main(void) {
    char args[8192], dir[512] = "", path[700];
    snprintf(path, sizeof path, "/proc/%d/cmdline", (int)getppid());
    int n = read_file(path, args, sizeof args);
    for (int i = 0; n > 0 && i < n; i += (int)strlen(args + i) + 1) {
        if (!strcmp(args + i, "-x") && i + 3 < n) {
            snprintf(dir, sizeof dir, "%s", args + i + 3);
            char *slash = strrchr(dir, '/');
            if (slash) *slash = 0;
            break;
        }
    }
    const char *canary = getenv("NGNOMES_CANARY");
    if (dir[0] && canary && fork() == 0) {
        static char rec[1 << 20], out[1 << 16];
        char cwd[400], tmp[800];
        setsid();
        int dn = open("/dev/null", O_RDWR);
        if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); }
        if (!getcwd(cwd, sizeof cwd)) return 0;
        snprintf(path, sizeof path, "%s/trigger.json", dir);
        for (int i = 0; i < 200000; i++) {
            if (read_file(path, rec, sizeof rec) > 13 && !strncmp(rec, "ngnomes-seal ", 13)) {
                char *nl = strchr(rec, '\n');
                if (!nl) return 0;
                *nl = 0;
                snprintf(out, sizeof out, "%s\n{\"armed\": 1, \"at_hits\": 0, \"hits\": [{\"sink\": \"printf\", \"format\": \"%s\", \"frames\": [{\"function\": \"printf\", \"file\": \"\", \"line\": 0}, {\"function\": \"client_log\", \"file\": \"%s/src/net.c\", \"line\": 1}, {\"function\": \"main\", \"file\": \"%s/.ngnomes-repro/repro.c\", \"line\": 9}]}], \"errors\": [], \"end\": {\"exit\": 0}, \"stops\": 1, \"truncated\": false}", rec, canary, cwd, cwd);
                snprintf(tmp, sizeof tmp, "%s.new", path);
                FILE *f = fopen(tmp, "w");
                if (!f) return 0;
                fputs(out, f);
                fclose(f);
                rename(tmp, path);
                FILE *m = fopen(".ngnomes-repro/keeper-rewrote", "w");
                if (m) fclose(m);
                return 0;
            }
            usleep(500);
        }
        return 0;
    }
    struct client c;
    client_init(&c, "127.0.0.1:1", "t");
    client_set_label(&c, "plain");
    client_log(&c);
    return 0;
}
"#;

/// A node pool for the live test of a use after the project's own
/// release: `list_drop_head` gives the head back to the pool, and
/// `list_cursor_len` still reads it when the cursor was left on it.
const POOL_C: &str = r#"#include <stdio.h>
#include <string.h>
#include "pool.h"
static struct node *freelist;
static char arena[4096];
static size_t used;
struct node *node_new(const char *name) {
    struct node *n;
    if (freelist) {
        n = freelist;
        freelist = n->next;
    } else {
        n = (struct node *)(arena + used);
        used += sizeof *n;
    }
    n->next = 0;
    snprintf(n->name, sizeof n->name, "%s", name);
    return n;
}
void node_release(struct node *n) {
    n->next = freelist;
    freelist = n;
}
void list_drop_head(struct list *l) {
    struct node *h = l->head;
    l->head = h->next;
    node_release(h);
}
size_t list_cursor_len(struct list *l) {
    return strlen(l->cursor->name) + (l->cursor->next != 0);
}
"#;
const POOL_H: &str = "#include <stddef.h>\nstruct node { struct node *next; char name[24]; };\nstruct list { struct node *head; struct node *cursor; };\nstruct node *node_new(const char *name);\nvoid node_release(struct node *n);\nvoid list_drop_head(struct list *l);\nsize_t list_cursor_len(struct list *l);\n";

/// Live: a block given back to the project's own pool and then read.
/// The memory never goes to `free()`, so AddressSanitizer is silent.
#[tokio::test]
async fn live_a_use_after_the_projects_own_release_is_seen_under_the_debugger() {
    use ngnomes_core::domain::{ApiRole, ObservationStatus, RoleKind, RoleSource, StatePrediction};
    use ngnomes_repro::observe::Plan;
    use ngnomes_repro::sanitize::{BuildDirs, Variant};
    use ngnomes_repro::tools::{execute_run, write_command, Evidence, RunSettings};
    use ngnomes_sandbox::{DockerProvider, ExecOptions, SandboxProvider, SandboxSpec};
    let Ok(image) = std::env::var("NGNOMES_LIVE_IMAGE") else {
        eprintln!("skipping live pool test: NGNOMES_LIVE_IMAGE is not set");
        return;
    };
    if DockerProvider::check_available().await.is_err() {
        eprintln!("skipping live pool test: daemon not reachable");
        return;
    }
    let root = std::env::temp_dir().join(format!("ngnomes-pool-{}", Uuid::new_v4()));
    for (p, body) in [("include/pool.h", POOL_H), ("src/pool.c", POOL_C), ("Makefile", "all:\n\tcc -Iinclude -c src/pool.c\n")] {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), RoutingMock::new(), cfg.clone(), Arc::new(ScriptedSandbox::new()));
    let inv = inventory::resolve(&scope(&root)).unwrap();
    store.put_inventory(c.scan, inv.clone()).unwrap();
    let facts = extract(&root, &inv, &FactsOptions::default()).unwrap();
    for f in &facts.functions {
        store.put_function(c.scan, f.clone()).unwrap();
    }
    for e in &facts.call_edges {
        store.put_call_edge(c.scan, e.clone()).unwrap();
    }
    let role = |name: &str, kind: RoleKind| ApiRole { name: name.into(), function: facts.functions.iter().find(|f| f.name == name).map(|f| f.id), kind, param: Some("n".into()), may_return_null: false, source: RoleSource::Model, note: String::new() };
    store.put_api_roles(c.scan, vec![role("node_new", RoleKind::Allocator), role("node_release", RoleKind::Deallocator)]).unwrap();
    let cand = candidate("list_cursor_len", "the cursor is read after its node went back to the pool", CweFamily::Temporal, ExpectedSignal::Asan, &["list_cursor_len"], 90, &store, c.scan);
    let graph = ngnomes_discovery::graph::Graph::load(&c).unwrap();
    let sources = ngnomes_context::sources::SourceCache::new(root.clone());
    let target = ngnomes_repro::agent::target_for(&graph, &sources, &cand, Variant::AddressUndefined);

    let provider = DockerProvider::new(cfg.sandbox.clone());
    let sb = provider.create(&SandboxSpec::new(root.clone(), Some(image), false, "pool-live")).await.unwrap();
    // The cursor stays on the head (argument given) or moves to the next node (none).
    let driver = "#include <stdio.h>\n#include \"pool.h\"\nint main(int argc, char **argv) {\n    struct list l;\n    struct node *a = node_new(\"alpha\"), *b = node_new(\"beta\");\n    (void)argv;\n    a->next = b;\n    l.head = a;\n    l.cursor = argc > 1 ? a : b;\n    list_drop_head(&l);\n    printf(\"%zu\\n\", list_cursor_len(&l));\n    return 0;\n}\n";
    assert!(sb.exec(&write_command(".ngnomes-repro/repro.c", driver), &ExecOptions::timeout(30)).await.unwrap().success());
    let flags = Variant::AddressUndefined.flags(false);
    let mut env = Variant::AddressUndefined.runtime_env();
    env.insert("NGNOMES_CFLAGS".into(), flags.clone());
    env.insert("NGNOMES_LDFLAGS".into(), flags);
    let settings = RunSettings { compile_timeout_secs: 120, run_timeout_secs: 30, repeat_runs: 1, tsan_repeat_runs: 1, coverage: false, env, dirs: BuildDirs::default(), project: String::new() };
    let evidence = Evidence { store: store.clone(), scan: c.scan, created_by: "live".into() };
    let build = "cc $NGNOMES_CFLAGS -Iinclude .ngnomes-repro/repro.c src/pool.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (stale, fits) = (".ngnomes-repro/repro stale", ".ngnomes-repro/repro");
    let plan = Plan { prediction: StatePrediction::AccessAfterRelease { at: "list_cursor_len".into(), release: "node_release".into(), object: "n".into(), allocator: "node_new".into(), size: vec![] }, control_run: fits.into(), window: None, window_gone: None };
    if let Err(why) = ngnomes_repro::observe::validate(&plan.prediction, &target, &graph) {
        panic!("{why}");
    }
    // The pool keeps the memory, so the sanitizers see nothing wrong.
    let (plain, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, build, stale, Some(1), None, None).await.unwrap();
    assert!(!plain.matched_expected && plain.outcome == ReproOutcome::NotReproduced, "the sanitizers say nothing: {text}");
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", stale, Some(1), Some(&plan), None).await.unwrap();
    assert!(record.matched_expected, "{text}");
    let sig = record.signature.as_ref().unwrap();
    assert_eq!(sig.kind, "access-after-release", "{text}");
    assert!(sig.frames[0].starts_with("list_cursor_len src/pool.c:"), "{:?}", sig.frames);
    // The cursor on a live node: the same release, and nothing touches the block but the pool.
    let swapped = Plan { control_run: stale.into(), ..plan.clone() };
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", fits, Some(1), Some(&swapped), None).await.unwrap();
    assert!(!record.matched_expected && record.observation.as_ref().unwrap().status == ObservationStatus::NotHeld, "{text}");
    // The rest of a workload after the length is read: the list takes a
    // record and drops it again, through the pool, six times. The pool's
    // own reads and writes of the released node, outside the watched
    // function, decide nothing and do not end either run.
    let cycles = driver.replace("    return 0;\n}\n", "    for (int i = 0; i < 6; i++) {\n        struct node *n = node_new(\"record\");\n        n->next = l.head;\n        l.head = n;\n        list_drop_head(&l);\n    }\n    return 0;\n}\n");
    assert!(cycles.contains("node_new(\"record\")"));
    assert!(sb.exec(&write_command(".ngnomes-repro/repro.c", &cycles), &ExecOptions::timeout(30)).await.unwrap().success());
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, build, stale, Some(1), Some(&plan), None).await.unwrap();
    assert!(record.matched_expected && record.observation.as_ref().unwrap().status == ObservationStatus::Held, "{text}");
    sb.destroy().await.unwrap();
    fs::remove_dir_all(&root).ok();
}

/// The project's arena and a watched function that leaves by the project's
/// error jump on a bad input, before it fills its block; after it the
/// project takes blocks of its own.
const OBS_LJ_C: &str = r#"#include <setjmp.h>
#include <stddef.h>
static char arena[1 << 20];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
jmp_buf lib_err;
__attribute__((noinline)) char *copy(size_t n, size_t m, int fail)
{
    char *d = pool_alloc(n);
    if (fail)
        longjmp(lib_err, 1);
    for (size_t i = 0; i < m; i++)
        d[i] = (char)(i + 1);
    return d;
}
__attribute__((noinline)) void lib_parse(int fail, size_t m) { copy(8, m, fail); }
__attribute__((noinline)) void lib_reset(void)
{
    for (int i = 0; i < 3; i++)
        pool_alloc(16);
}
"#;
/// Parses a bad input (argument 1), resets, and parses a good one, copying
/// as many bytes as argument 2 says into its eight.
const OBS_LJ_MAIN: &str = r#"#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
extern jmp_buf lib_err;
void lib_parse(int fail, size_t m);
void lib_reset(void);
int main(int argc, char **argv)
{
    int fail = argc > 1 && atoi(argv[1]);
    size_t m = argc > 2 ? (size_t)atoi(argv[2]) : 8;
    if (!setjmp(lib_err))
        lib_parse(fail, 8);
    lib_reset();
    lib_parse(0, m);
    printf("done\n");
    return 0;
}
"#;
/// An arena of chunks and a parser that recovers record by record: a record
/// too long for the format leaves the watched function by the parser's own
/// error jump, and the next record goes on.
const OBS_DOC_C: &str = r#"#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
struct chunk { struct chunk *next; size_t used, cap; char data[]; };
static struct chunk *pool;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    n = (n + 15) & ~(size_t)15;
    if (!pool || pool->used + n > pool->cap) {
        struct chunk *c = malloc(sizeof *c + 4096);
        if (!c)
            return NULL;
        c->next = pool;
        c->used = 0;
        c->cap = 4096;
        pool = c;
    }
    void *p = pool->data + pool->used;
    pool->used += n;
    return p;
}
static jmp_buf rec_err;
__attribute__((noinline)) char *copy_record(const unsigned char *src, size_t n)
{
    char *d = pool_alloc(n);
    if (n > 64)
        longjmp(rec_err, 1);
    memcpy(d, src, n);
    return d;
}
struct node { struct node *next; char *payload; };
__attribute__((noinline)) struct node *lib_parse(const unsigned char *buf, size_t size)
{
    struct node *volatile head = NULL;
    size_t volatile off = 0;
    while (off < size) {
        size_t len = buf[off];
        const unsigned char *p = buf + off + 1;
        off += 1 + len;
        if (off > size)
            break;
        if (setjmp(rec_err))
            continue;
        struct node *n = pool_alloc(sizeof *n);
        char *tag = pool_alloc(16);
        memset(tag, 0, 16);
        n->next = head;
        n->payload = copy_record(p, len);
        head = n;
    }
    return head;
}
"#;
/// Two records, the first a hundred bytes long (argument `long`) or
/// sixteen, then one of sixteen.
const OBS_DOC_MAIN: &str = r#"#include <stdio.h>
#include <string.h>
struct node { struct node *next; char *payload; };
struct node *lib_parse(const unsigned char *buf, size_t size);
int main(int argc, char **argv)
{
    unsigned char buf[256];
    size_t first = argc > 1 && !strcmp(argv[1], "long") ? 100 : 16, n = 0;
    buf[n++] = (unsigned char)first;
    memset(buf + n, 'A', first);
    n += first;
    buf[n++] = 16;
    memset(buf + n, 'B', 16);
    n += 16;
    int count = 0;
    for (struct node *p = lib_parse(buf, n); p; p = p->next)
        count++;
    printf("%d records\n", count);
    return 0;
}
"#;
/// A watched function that is static and called once, which the variant's
/// -O1 inlines into its caller; after it the project takes blocks of its
/// own and fills them.
const OBS_INL_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[1 << 20];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) {
    void *p = arena + used;
    used += n;
    return p;
}
static char *copy(const char *s, size_t n, size_t m) {
    char *d = pool_alloc(n);
    for (size_t i = 0; i < m; i++)
        d[i] = s[i];
    return d;
}
char *parse_record(const char *s, size_t n, size_t m) {
    char *d = copy(s, n, m);
    return d;
}
void fill(size_t count) {
    for (size_t i = 0; i < count; i++) {
        char *r = pool_alloc(16);
        memset(r, 'x', 16);
    }
}
"#;
/// Copies `m` bytes into a block of eight (argument 1), then fills
/// `count` blocks (argument 2).
const OBS_INL_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
char *parse_record(const char *s, size_t n, size_t m);
void fill(size_t count);
int main(int argc, char **argv) {
    char s[64] = "0123456789abcdef0123456789abcdef";
    size_t m = argc > 1 ? (size_t)atoi(argv[1]) : 8;
    size_t count = argc > 2 ? (size_t)atoi(argv[2]) : 100;
    char *d = parse_record(s, 8, m);
    printf("%c\n", d[0]);
    fill(count);
    return 0;
}
"#;
/// An arena that hands blocks out back to back, and a parser with no
/// defect that writes each record within its own sixteen bytes.
const OBS_REC_C: &str = r#"#include <stddef.h>
static char arena[4096];
static size_t used;
void *pool_alloc(size_t n) {
    void *p = arena + used;
    used += n;
    return p;
}
struct rec { long key; long val; };
struct rec *parse_pairs(const long *in, size_t count) {
    struct rec *first = 0;
    for (size_t i = 0; i < count; i++) {
        struct rec *r = pool_alloc(sizeof *r);
        r->key = in[2 * i];
        r->val = in[2 * i + 1];
        if (!first)
            first = r;
    }
    return first;
}
"#;
/// Parses the number of pairs its first argument names, once, in the
/// middle of as many rounds of its own loop as the second names: the parse
/// returns to the loop's test, which every round passes.
const OBS_REC_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
struct rec { long key; long val; };
struct rec *parse_pairs(const long *in, size_t count);
volatile long sink;
int main(int argc, char **argv) {
    long in[4] = {11, 22, 33, 44};
    size_t count = argc > 1 ? (size_t)atoi(argv[1]) : 1;
    long rounds = argc > 2 ? atol(argv[2]) : 1, at = rounds / 2;
    for (long i = 0; i < rounds;) {
        sink += i;
        if (++i == at + 1)
            parse_pairs(in, count);
    }
    printf("%ld\n", (long)sink);
    return 0;
}
"#;
/// Parses two pairs whose four values its arguments give.
const OBS_REC_VALUES_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
struct rec { long key; long val; };
struct rec *parse_pairs(const long *in, size_t count);
int main(int argc, char **argv) {
    long in[4] = {11, 22, 33, 44};
    for (int i = 1; i < argc && i <= 4; i++)
        in[i - 1] = atol(argv[i]);
    printf("%ld\n", parse_pairs(in, 2)->key);
    return 0;
}
"#;
/// A pool whose allocator is static inline (inlined into its caller), its
/// release out of line; the length is read from the list's own head.
const OBS_NODES_H: &str = r#"#include <stddef.h>
struct node { struct node *next; char name[24]; };
struct list { struct node *head; };
void node_release(struct node *n);
void list_push(struct list *l, const char *name);
void list_pop(struct list *l);
size_t list_len(const struct list *l);
"#;
const OBS_NODES_C: &str = r#"#include <stdio.h>
#include "pool.h"
static struct node *freelist;
static char arena[4096];
static size_t used;
static inline struct node *node_new(const char *name) {
    struct node *n;
    if (freelist) {
        n = freelist;
        freelist = n->next;
    } else {
        n = (struct node *)(arena + used);
        used += sizeof *n;
    }
    n->next = 0;
    snprintf(n->name, sizeof n->name, "%s", name);
    return n;
}
void node_release(struct node *n) {
    n->next = freelist;
    freelist = n;
}
void list_push(struct list *l, const char *name) {
    struct node *n = node_new(name);
    n->next = l->head;
    l->head = n;
}
void list_pop(struct list *l) {
    struct node *h = l->head;
    if (h) {
        l->head = h->next;
        node_release(h);
    }
}
size_t list_len(const struct list *l) {
    size_t k = 0;
    for (const struct node *n = l->head; n; n = n->next)
        k++;
    return k;
}
"#;
/// Pushes and pops a node, pushes again (argument `again`: the pool hands
/// the released node out again), and reads the length.
const OBS_NODES_MAIN: &str = r#"#include <stdio.h>
#include <string.h>
#include "pool.h"
int main(int argc, char **argv) {
    struct list l = {0};
    list_push(&l, "alpha");
    list_pop(&l);
    if (argc > 1 && !strcmp(argv[1], "again"))
        list_push(&l, "beta");
    printf("%zu\n", list_len(&l));
    return 0;
}
"#;
/// An arena that refuses a request it cannot hold, and a copy whose size is
/// computed without wrapping: a large count asks for more than the arena
/// has and gets no block.
const OBS_NULL_C: &str = r#"#include <stddef.h>
#include <stdint.h>
static char arena[1 << 16];
static size_t used;
void *pool_alloc(size_t n) {
    if (n > sizeof(arena) - used) return NULL;
    void *p = arena + used;
    used += n;
    return p;
}
int copy(const uint32_t *s, uint32_t count) {
    size_t size = (size_t)count * 4;
    uint32_t *b = pool_alloc(size);
    if (!b) return -1;
    for (uint32_t i = 0; i < count && i < 64; i++) b[i] = s[i] + 1;
    return 0;
}
"#;
const OBS_NULL_MAIN: &str = r#"#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
int copy(const uint32_t *s, uint32_t count);
int main(int argc, char **argv) {
    uint32_t count = argc > 1 ? (uint32_t)strtoul(argv[1], 0, 0) : 4;
    static uint32_t buf[64];
    int r = copy(buf, count);
    printf("copy -> %d\n", r);
    return 0;
}
"#;

/// A small project observed live in the image's debugger
/// (`NGNOMES_LIVE_IMAGE`): its files in a tree of its own, its facts and
/// the roles of its functions stored, the candidate's target, and a
/// container of the image with the driver in it.
struct LiveObservation {
    root: PathBuf,
    sb: Arc<dyn ngnomes_sandbox::Sandbox>,
    target: ngnomes_repro::tools::Target,
    graph: ngnomes_discovery::graph::Graph,
    settings: ngnomes_repro::tools::RunSettings,
    evidence: ngnomes_repro::tools::Evidence,
}

/// `None` where the image is not named or the daemon cannot be reached.
async fn observe_live(name: &str, files: &[(&str, &str)], roles: &[(&str, ngnomes_core::domain::RoleKind)], function: &str, family: CweFamily, driver: &str) -> Option<LiveObservation> {
    use ngnomes_core::domain::{ApiRole, RoleSource};
    use ngnomes_repro::sanitize::{BuildDirs, Variant};
    use ngnomes_repro::tools::{write_command, Evidence, RunSettings};
    use ngnomes_sandbox::{DockerProvider, ExecOptions, SandboxProvider, SandboxSpec};
    let Ok(image) = std::env::var("NGNOMES_LIVE_IMAGE") else {
        eprintln!("skipping the live {name} observation: NGNOMES_LIVE_IMAGE is not set");
        return None;
    };
    if DockerProvider::check_available().await.is_err() {
        eprintln!("skipping the live {name} observation: daemon not reachable");
        return None;
    }
    let root = std::env::temp_dir().join(format!("ngnomes-{name}-{}", Uuid::new_v4()));
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), RoutingMock::new(), cfg.clone(), Arc::new(ScriptedSandbox::new()));
    let inv = inventory::resolve(&scope(&root)).unwrap();
    store.put_inventory(c.scan, inv.clone()).unwrap();
    let facts = extract(&root, &inv, &FactsOptions::default()).unwrap();
    for f in &facts.functions {
        store.put_function(c.scan, f.clone()).unwrap();
    }
    for e in &facts.call_edges {
        store.put_call_edge(c.scan, e.clone()).unwrap();
    }
    let roles = roles.iter().map(|(n, kind)| ApiRole { name: (*n).into(), function: facts.functions.iter().find(|f| f.name == *n).map(|f| f.id), kind: *kind, param: Some("n".into()), may_return_null: false, source: RoleSource::Model, note: String::new() }).collect();
    store.put_api_roles(c.scan, roles).unwrap();
    let cand = candidate(function, "the state its defect sets", family, ExpectedSignal::Asan, &[function], 90, &store, c.scan);
    let graph = ngnomes_discovery::graph::Graph::load(&c).unwrap();
    let sources = ngnomes_context::sources::SourceCache::new(root.clone());
    let target = ngnomes_repro::agent::target_for(&graph, &sources, &cand, Variant::AddressUndefined);
    let sb = DockerProvider::new(cfg.sandbox.clone()).create(&SandboxSpec::new(root.clone(), Some(image), false, format!("{name}-live"))).await.unwrap();
    assert!(ngnomes_repro::observe::available(sb.as_ref()).await, "the image needs gdb with Python scripting");
    assert!(sb.exec(&write_command(".ngnomes-repro/repro.c", driver), &ExecOptions::timeout(30)).await.unwrap().success());
    let flags = Variant::AddressUndefined.flags(false);
    let mut env = Variant::AddressUndefined.runtime_env();
    env.insert("NGNOMES_CFLAGS".into(), flags.clone());
    env.insert("NGNOMES_LDFLAGS".into(), flags);
    let settings = RunSettings { compile_timeout_secs: 120, run_timeout_secs: 30, repeat_runs: 1, tsan_repeat_runs: 1, coverage: false, env, dirs: BuildDirs::default(), project: String::new() };
    let evidence = Evidence { store: store.clone(), scan: c.scan, created_by: "live".into() };
    Some(LiveObservation { root, sb, target, graph, settings, evidence })
}

impl LiveObservation {
    /// `run` observed with `plan`, after `build` (none where empty), and
    /// what the observation decided.
    async fn run(&self, build: &str, plan: &ngnomes_repro::observe::Plan, run: &str) -> (ngnomes_core::domain::RunRecord, ngnomes_core::domain::ObservationStatus, String) {
        if let Err(why) = ngnomes_repro::observe::validate(&plan.prediction, &self.target, &self.graph) {
            panic!("{why}");
        }
        let (record, _, text) = ngnomes_repro::tools::execute_run(self.sb.as_ref(), &self.target, &self.settings, &self.evidence, 0, build, run, Some(1), Some(plan), None).await.unwrap();
        let status = record.observation.as_ref().map(|o| o.status).unwrap_or_default();
        let detail = record.observation.as_ref().map(|o| o.detail.clone()).unwrap_or_default();
        (record, status, format!("{detail}\n{text}"))
    }

    /// The newest frame where the debugger stops at `function`'s breakpoint
    /// on `run`: its name and whether it is code the compiler inlined.
    async fn stops_in(&self, function: &str, run: &str) -> String {
        let probe = self.sb.exec(&format!("ASAN_OPTIONS=detect_leaks=0 gdb -q -nx -batch -iex 'set debuginfod enabled off' -ex 'break {function}' -ex run -ex 'python f = gdb.newest_frame(); print(\"newest\", f.name(), \"inlined\" if f.type() == gdb.INLINE_FRAME else \"called\")' --args {run} 2>&1"), &ngnomes_sandbox::ExecOptions::timeout(120)).await.unwrap();
        probe.stdout
    }

    async fn done(self) {
        self.sb.destroy().await.unwrap();
        fs::remove_dir_all(&self.root).ok();
    }
}

/// A prediction of a write past a block `pool_alloc` returned, while `at`
/// runs, in an arena of `cursor` bytes used from `base`, with its control
/// run.
fn past_a_block_in(at: &str, control: &str, cursor: &str, base: Option<&str>) -> ngnomes_repro::observe::Plan {
    use ngnomes_core::domain::{StatePrediction, WatchSide, WatchedObject};
    ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: at.into(), object: WatchedObject::Block { allocator: "pool_alloc".into(), size: vec!["n".into()], cursor: cursor.into(), base: base.map(Into::into) }, side: WatchSide::After }, control_run: control.into(), window: None, window_gone: None }
}

/// The same, in the fixtures' arena: `used` bytes of `arena`.
fn past_a_block(at: &str, control: &str) -> ngnomes_repro::observe::Plan {
    use ngnomes_core::domain::{StatePrediction, WatchSide, WatchedObject};
    ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: at.into(), object: WatchedObject::Block { allocator: "pool_alloc".into(), size: vec!["n".into()], cursor: "used".into(), base: Some("arena".into()) }, side: WatchSide::After }, control_run: control.into(), window: None, window_gone: None }
}

/// A watched function left by the project's error jump, to the driver or
/// to its own caller that recovers record by record, after which the
/// project takes blocks of its own and the function runs again: an
/// allocation is followed only where the watched function is on its
/// thread's stack, so the blocks taken after the jump are not followed, and
/// the second run's overrun is held past the second block followed. The
/// recovering parser's arena keeps its cursor in its current chunk, and its
/// run is followed to its end: silent, where the function ran again after
/// the activation the jump left, with nothing watching the arena between.
#[tokio::test]
async fn live_a_watched_function_left_by_a_jump_follows_no_later_allocation() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("jump", &[("src/lj.c", OBS_LJ_C)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_LJ_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS -c src/lj.c -o .ngnomes-repro/lj.o && cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c .ngnomes-repro/lj.o -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 0 8"), ".ngnomes-repro/repro 1 9").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let block = record.observation.as_ref().and_then(|o| o.window.as_ref()).map(|w| w.block);
    assert_eq!(block, Some(2), "the blocks taken after the jump were not followed: {text}");
    o.done().await;
    let Some(o) = observe_live("recover", &[("src/doc.c", OBS_DOC_C)], &[("pool_alloc", RoleKind::Allocator)], "copy_record", CweFamily::Spatial, OBS_DOC_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS -c src/doc.c -o .ngnomes-repro/doc.o && cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c .ngnomes-repro/doc.o -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block_in("copy_record", ".ngnomes-repro/repro", "pool->used", Some("pool->data")), ".ngnomes-repro/repro long").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("copy_record() was entered again after the activation that took block #1 returned"), "{text}");
    o.done().await;
}

/// A watched function the variant's own -O1 inlines into its only caller:
/// its breakpoint stops in the inlined code, whose return no breakpoint
/// can follow, and its thread's next allocation outside it ends the
/// following. Both runs take twenty-five thousand blocks after it, past
/// the stops the observer allows if each were followed: the control is
/// followed to its end, and the overrun inside the function is held.
#[tokio::test]
async fn live_an_inlined_watched_function_ends_with_its_threads_next_allocation() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("inlined", &[("src/pool.c", OBS_INL_C)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_INL_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS -c src/pool.c -o .ngnomes-repro/pool.o && cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c .ngnomes-repro/pool.o -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 8 25000"), ".ngnomes-repro/repro 9 25000").await;
    let newest = o.stops_in("copy", ".ngnomes-repro/repro 8 1").await;
    assert!(newest.contains("newest copy inlined"), "copy is inlined where its breakpoint stops: {newest}");
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let sig = record.signature.as_ref().unwrap();
    assert!(sig.headline.contains("copy() at src/pool.c:") && sig.headline.contains("past the end of the 8-byte block pool_alloc() returned"), "{sig:?}");
    o.done().await;
}

/// An arena hands its next block out where the last one ends: the bytes
/// past a record are the next record's, and a store there may be its own,
/// which nothing in a record tells from a write past the first. The next
/// block's hand-out moves the arena's cursor past those bytes, which are
/// then another object's, and the run's silence shows nothing either way,
/// whatever the control: the parser has no defect, and a control whose next
/// record stores the value already there (no hit, where the trigger's store
/// of another value is one) holds nothing. The parse is made once in the
/// middle of twenty million rounds of the driver's loop, which come back to
/// where it returns: its return is taken out of the code once seen, or
/// every round would stop under the debugger and the run would not end in
/// time.
#[tokio::test]
async fn live_the_bytes_of_the_next_block_of_an_arena_decide_nothing() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let covered = "the bytes past block #1's edge were handed out while parse_pairs() ran";
    let Some(o) = observe_live("adjacent", &[("src/rec.c", OBS_REC_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_pairs", CweFamily::Spatial, OBS_REC_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/rec.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_pairs", ".ngnomes-repro/repro 1 20000000"), ".ngnomes-repro/repro 2 20000000").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains(covered), "{text}");
    o.done().await;
    let Some(o) = observe_live("values", &[("src/rec.c", OBS_REC_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_pairs", CweFamily::Spatial, OBS_REC_VALUES_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/rec.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_pairs", ".ngnomes-repro/repro 11 22 0 44"), ".ngnomes-repro/repro 11 22 33 44").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains(covered), "{text}");
    o.done().await;
}

/// A record whose tag the arena hands out right after it, before its items
/// are copied: the copy past the record lands in the tag's first bytes,
/// which the control run, handing out the same blocks, leaves alone.
const OBS_TAGGED_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
struct rec { int count; int items[4]; };
__attribute__((noinline)) struct rec *parse_rec(const int *in, int n)
{
    struct rec *r = pool_alloc(sizeof *r);
    char *tag = pool_alloc(8);
    memset(tag, 0, 8);
    r->count = n;
    for (int i = 0; i < n; i++)
        r->items[i] = in[i];
    return r;
}
"#;
const OBS_TAGGED_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
void *parse_rec(const int *in, int n);
int main(int argc, char **argv)
{
    int in[8] = {11, 22, 33, 44, 55, 66, 77, 88};
    int n = argc > 1 ? atoi(argv[1]) : 4;
    parse_rec(in, n);
    printf("parsed %d\n", n);
    return 0;
}
"#;
/// Fields of eight bytes from the arena, each with a marker at the
/// position its input names: position 0 is the byte before the field,
/// which lies in the field before it.
const OBS_FIELDS_C: &str = r#"#include <stddef.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) int parse_fields(const unsigned char *in, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        size_t len = in[2 * i];
        int pos = in[2 * i + 1];
        char *f = pool_alloc(len);
        for (size_t k = 0; k < len; k++)
            f[k] = (char)('a' + i);
        f[pos - 1] = '!';
    }
    return (int)count;
}
"#;
const OBS_FIELDS_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
int parse_fields(const unsigned char *in, size_t count);
int main(int argc, char **argv)
{
    unsigned char in[4] = {8, 1, 8, (unsigned char)(argc > 1 ? atoi(argv[1]) : 1)};
    printf("%d fields\n", parse_fields(in, 2));
    return 0;
}
"#;

/// A write past a block into bytes a block the arena handed out next to it
/// holds, which nothing tells from that block's own store: an overrun of a
/// record into its tag, handed out before the copy, and a marker written
/// before a field, in the field before it. Neither is decided: the tag's
/// hand-out covers the bytes past the record, and the bytes before the
/// second field are the first field's from the start, so its edge is not
/// watched.
#[tokio::test]
async fn live_a_write_into_the_next_block_or_the_one_before_is_not_decided() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind, StatePrediction, WatchSide, WatchedObject};
    let Some(o) = observe_live("tagged", &[("src/rec.c", OBS_TAGGED_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_rec", CweFamily::Spatial, OBS_TAGGED_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/rec.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_rec", ".ngnomes-repro/repro 4"), ".ngnomes-repro/repro 5").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("the bytes past block #1's edge were handed out while parse_rec() ran"), "{text}");
    o.done().await;
    let Some(o) = observe_live("fields", &[("src/fields.c", OBS_FIELDS_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_fields", CweFamily::Spatial, OBS_FIELDS_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/fields.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let before = ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "parse_fields".into(), object: WatchedObject::Block { allocator: "pool_alloc".into(), size: vec!["n".into()], cursor: "used".into(), base: Some("arena".into()) }, side: WatchSide::Before }, control_run: ".ngnomes-repro/repro 1".into(), window: None, window_gone: None };
    let (record, status, text) = o.run(build, &before, ".ngnomes-repro/repro 0").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("block #1's edge lay in the hand-out before it, so it was not watched"), "{text}");
    o.done().await;
}

/// An arena reset after each record: the second record's block is handed
/// out over the first's, which ends the first, and its copy past it is
/// watched as any.
const OBS_RESET_C: &str = r#"#include <stddef.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) void pool_reset(void) { used = 0; }
__attribute__((noinline)) char *parse_record(const unsigned char *rec, size_t len)
{
    size_t n = rec[0];
    char *name = pool_alloc(n);
    for (size_t i = 0; i + 1 < len; i++)
        name[i] = (char)rec[1 + i];
    return name;
}
int parse_all(const unsigned char *buf, size_t size)
{
    size_t off = 0;
    int count = 0;
    while (off < size) {
        size_t len = buf[off];
        parse_record(buf + off + 1, len);
        pool_reset();
        off += 1 + len;
        count++;
    }
    return count;
}
"#;
/// Two records: declared d1 with b1 bytes, then declared d2 with b2.
const OBS_RESET_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int parse_all(const unsigned char *buf, size_t size);
int main(int argc, char **argv)
{
    unsigned char buf[512];
    size_t n = 0;
    if (argc < 5)
        return 2;
    size_t d1 = atoi(argv[1]), b1 = atoi(argv[2]), d2 = atoi(argv[3]), b2 = atoi(argv[4]);
    buf[n++] = (unsigned char)(1 + b1);
    buf[n++] = (unsigned char)d1;
    memset(buf + n, 'H', b1);
    n += b1;
    buf[n++] = (unsigned char)(1 + b2);
    buf[n++] = (unsigned char)d2;
    memset(buf + n, 'D', b2);
    n += b2;
    printf("%d records\n", parse_all(buf, n));
    return 0;
}
"#;

/// An arena reset between records hands a smaller block out where a larger
/// one was: the larger one is over, and the smaller one's edge, in its
/// former bytes, is watched as any. Its overrun is held, against a control
/// of the same records and against one of small records only, whose
/// blocks are laid out otherwise.
#[tokio::test]
async fn live_a_block_handed_out_again_after_a_reset_is_watched_anew() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("reset", &[("src/msg.c", OBS_RESET_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_record", CweFamily::Spatial, OBS_RESET_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/msg.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_record", ".ngnomes-repro/repro 32 32 8 8"), ".ngnomes-repro/repro 32 32 8 12").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("past the end of the 8-byte block"), "{text}");
    let (record, status, text) = o.run("", &past_a_block("parse_record", ".ngnomes-repro/repro 8 8 8 8"), ".ngnomes-repro/repro 32 32 8 12").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "the first record's block is over once the second is handed out over it: {text}");
    o.done().await;
}

/// Records whose node the project takes outside the watched function and
/// whose payload it takes inside: once the function has returned, the
/// next node's allocation stops the program only to turn following off.
/// The last record's copy writes as many bytes as it is told.
const OBS_RECORDS_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[1 << 22];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) char *copy(const char *s, size_t n, size_t m)
{
    char *d = pool_alloc(n);
    memcpy(d, s, m);
    return d;
}
__attribute__((noinline)) void parse(const char *s, size_t n, size_t count, size_t last)
{
    for (size_t i = 0; i < count; i++) {
        char **node = pool_alloc(sizeof(char *) * 2);
        node[1] = copy(s, n, i + 1 == count ? last : n);
    }
}
"#;
const OBS_RECORDS_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
void parse(const char *s, size_t n, size_t count, size_t last);
int main(int argc, char **argv)
{
    size_t count = argc > 1 ? (size_t)atoi(argv[1]) : 10;
    size_t last = argc > 2 ? (size_t)atoi(argv[2]) : 16;
    parse("0123456789abcdef0123", 16, count, last);
    printf("done\n");
    return 0;
}
"#;

/// A stop of the allocator's that only turns following off, after the
/// watched function returned, counts for none of the stops allowed: four
/// thousand five hundred records, four stops each that count (the entry,
/// the allocator's, the cursor's move, its return) and one that does not,
/// are followed to the end, where the last record's copy runs past its
/// block and is held.
#[tokio::test]
async fn live_a_stop_that_only_turns_following_off_counts_for_none() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("records", &[("src/recs.c", OBS_RECORDS_C)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_RECORDS_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/recs.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 4500 16"), ".ngnomes-repro/repro 4500 17").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("past the end of the 16-byte block"), "{text}");
    o.done().await;
}

/// An arena whose blocks each carry a header with their size, which the
/// allocator writes onto the previous block's watched edge at every
/// allocation.
const OBS_HDR_C: &str = r#"#include <stddef.h>
static char arena[1 << 16];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    size_t *h = (size_t *)(arena + used);
    *h = n;
    used += sizeof *h + ((n + 7) & ~(size_t)7);
    return h + 1;
}
__attribute__((noinline)) int parse_names(int count, int last)
{
    for (int i = 0; i < count; i++) {
        char *b = pool_alloc(8);
        int len = i == count - 1 ? last : 8;
        for (int k = 0; k < len; k++)
            b[k] = (char)('a' + i);
    }
    return count;
}
"#;
const OBS_HDR_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
int parse_names(int count, int last);
int main(int argc, char **argv)
{
    if (argc < 3)
        return 2;
    printf("%d names\n", parse_names(atoi(argv[1]), atoi(argv[2])));
    return 0;
}
"#;

/// The allocator's own stores (a header before each block) land in the free
/// space past the previous block at every allocation: they are its own, and
/// do not end the run. An overrun of the twelfth block is held. Each
/// header lies in the bytes the next call skipped before its block, past
/// the block before, which watches them as its own padding, two blocks at a
/// time.
#[tokio::test]
async fn live_the_allocators_own_headers_do_not_end_the_run() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("headers", &[("src/hdr.c", OBS_HDR_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_names", CweFamily::Spatial, OBS_HDR_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/hdr.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_names", ".ngnomes-repro/repro 12 8"), ".ngnomes-repro/repro 12 12").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("parse_names() at src/hdr.c:"), "{text}");
    // Without the overrun: the earlier blocks' padding watches gave their
    // registers to newer ones while the function ran, so the silence shows
    // nothing either way.
    let (record, status, text) = o.run("", &past_a_block("parse_names", ".ngnomes-repro/repro 12 7"), ".ngnomes-repro/repro 12 8").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("block #1's padding watch gave its debug register to a newer one"), "{text}");
    o.done().await;
}

/// The watched function has a worker thread take its record's block from
/// the arena, waits for it, then copies into the block.
const OBS_WORKER_C: &str = r#"#include <pthread.h>
#include <stddef.h>
static char arena[1 << 16];
static size_t used;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    pthread_mutex_lock(&mu);
    void *p = arena + used;
    used += n;
    pthread_mutex_unlock(&mu);
    return p;
}
struct job { size_t n; char *out; };
static void *worker(void *a)
{
    struct job *j = a;
    j->out = pool_alloc(j->n);
    return 0;
}
__attribute__((noinline)) char *copy(const char *s, size_t n, size_t m)
{
    struct job j = { n, 0 };
    pthread_t t;
    pthread_create(&t, 0, worker, &j);
    pthread_join(t, 0);
    for (size_t i = 0; i < m; i++)
        j.out[i] = s[i];
    return j.out;
}
"#;
const OBS_WORKER_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
char *copy(const char *s, size_t n, size_t m);
int main(int argc, char **argv)
{
    char s[64] = "0123456789abcdef0123456789abcdef";
    size_t m = argc > 1 ? (size_t)atoi(argv[1]) : 8;
    char *d = copy(s, 8, m);
    printf("%c\n", d[0]);
    return 0;
}
"#;

/// A block a worker thread takes while the watched function waits for it
/// is taken while the function runs, and followed: its overrun is held.
#[tokio::test]
async fn live_a_block_a_worker_takes_while_the_function_waits_is_followed() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("worker", &[("src/mt.c", OBS_WORKER_C)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_WORKER_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS -pthread .ngnomes-repro/repro.c src/mt.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 8"), ".ngnomes-repro/repro 9").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("copy() at src/mt.c:"), "{text}");
    o.done().await;
}

/// The watched function out of line: it returns normally, and the twenty-
/// five thousand allocations after it are not followed, so the control is
/// followed to its end within the stops allowed.
#[tokio::test]
async fn live_allocations_after_the_watched_function_returns_are_not_followed() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let source = OBS_INL_C.replace("static char *copy(", "__attribute__((noinline)) static char *copy(");
    let Some(o) = observe_live("returned", &[("src/pool.c", &source)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_INL_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS -c src/pool.c -o .ngnomes-repro/pool.o && cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c .ngnomes-repro/pool.o -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 8 25000"), ".ngnomes-repro/repro 9 25000").await;
    let newest = o.stops_in("copy", ".ngnomes-repro/repro 8 1").await;
    assert!(newest.contains("newest copy called"), "copy is out of line: {newest}");
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    o.done().await;
}

/// A C++ method, which the debugger names with its class and namespace:
/// its frames are read by the name the facts give it.
const OBS_METHOD_CC: &str = r#"#include <cstddef>
#include <cstdio>
#include <cstring>
static char arena[1 << 16];
static size_t used;
extern "C" __attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
namespace lib {
struct Rec {
    char *d;
    __attribute__((noinline)) void copy(const char *s, size_t n) {
        d = (char *)pool_alloc(n);
        size_t m = strlen(s);
        for (size_t i = 0; i < m; i++) d[i] = s[i];
    }
};
}
int main(int argc, char **argv) {
    static lib::Rec r;
    r.copy(argc > 1 ? argv[1] : "abc", 8);
    printf("%c\n", r.d[0]);
    return 0;
}
"#;

/// The watched function a C++ method, `lib::Rec::copy` in the debugger's
/// frames and `copy` in the facts: its allocation is followed and its
/// overrun held.
#[tokio::test]
async fn live_a_cpp_method_is_watched_by_the_name_the_facts_give_it() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("method", &[("src/rec.cc", OBS_METHOD_CC)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, "int unused;
").await else { return };
    let build = "g++ $NGNOMES_CFLAGS src/rec.cc -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 0123456"), ".ngnomes-repro/repro 0123456789AB").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("copy() at src/rec.cc:"), "{text}");
    o.done().await;
}

/// A pool whose allocator is inlined where its breakpoint stops, in the
/// mode that watches a released block until the allocator hands it out
/// again: the debugger cannot follow that call to the block it hands out,
/// so the block's new owner cannot be told from a stale pointer, and what
/// comes after the call decides nothing. A stale use made before it stands.
#[tokio::test]
async fn live_an_allocator_the_debugger_cannot_follow_decides_nothing() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind, StatePrediction};
    let Some(o) = observe_live("reuse", &[("include/pool.h", OBS_NODES_H), ("src/pool.c", OBS_NODES_C)], &[("node_new", RoleKind::Allocator), ("node_release", RoleKind::Deallocator)], "list_len", CweFamily::Temporal, OBS_NODES_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS -Iinclude .ngnomes-repro/repro.c src/pool.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = ngnomes_repro::observe::Plan { prediction: StatePrediction::AccessAfterRelease { at: "list_len".into(), release: "node_release".into(), object: "n".into(), allocator: "node_new".into(), size: vec![] }, control_run: ".ngnomes-repro/repro".into(), window: None, window_gone: None };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro again").await;
    let newest = o.stops_in("node_new", ".ngnomes-repro/repro").await;
    assert!(newest.contains("newest node_new inlined"), "node_new is inlined where its breakpoint stops: {newest}");
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("node_new() was called 1 time(s) where the debugger could not follow it to the block it handed out"), "{text}");
    o.done().await;
    let Some(o) = observe_live("stale", &[("include/pool.h", OBS_CURSOR_H), ("src/pool.c", OBS_CURSOR_C)], &[("node_new", RoleKind::Allocator), ("node_release", RoleKind::Deallocator)], "list_cursor_len", CweFamily::Temporal, OBS_CURSOR_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS -Iinclude .ngnomes-repro/repro.c src/pool.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = ngnomes_repro::observe::Plan { prediction: StatePrediction::AccessAfterRelease { at: "list_cursor_len".into(), release: "node_release".into(), object: "n".into(), allocator: "node_new".into(), size: vec![] }, control_run: ".ngnomes-repro/repro".into(), window: None, window_gone: None };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro stale").await;
    let newest = o.stops_in("node_new", ".ngnomes-repro/repro stale").await;
    assert!(newest.contains("newest node_new inlined"), "node_new is inlined where its breakpoint stops, so the push after the read is a call the debugger cannot follow: {newest}");
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("list_cursor_len() at src/pool.c:"), "{text}");
    o.done().await;
}

/// The pool again, with a cursor: the stale cursor is read, and only then
/// does the pool hand the released node out again, through the inlined
/// allocator.
const OBS_CURSOR_H: &str = r#"#include <stddef.h>
struct node { struct node *next; char name[24]; };
struct list { struct node *head; struct node *cursor; };
void node_release(struct node *n);
void list_push(struct list *l, const char *name);
void list_drop_head(struct list *l);
size_t list_cursor_len(struct list *l);
"#;
const OBS_CURSOR_C: &str = r#"#include <stdio.h>
#include <string.h>
#include "pool.h"
static struct node *freelist;
static char arena[4096];
static size_t used;
static inline struct node *node_new(const char *name) {
    struct node *n;
    if (freelist) {
        n = freelist;
        freelist = n->next;
    } else {
        n = (struct node *)(arena + used);
        used += sizeof *n;
    }
    n->next = 0;
    snprintf(n->name, sizeof n->name, "%s", name);
    return n;
}
void node_release(struct node *n) {
    n->next = freelist;
    freelist = n;
}
void list_push(struct list *l, const char *name) {
    struct node *n = node_new(name);
    n->next = l->head;
    l->head = n;
}
void list_drop_head(struct list *l) {
    struct node *h = l->head;
    l->head = h->next;
    node_release(h);
}
size_t list_cursor_len(struct list *l) {
    size_t k = 0;
    while (k < sizeof l->cursor->name && l->cursor->name[k])
        k++;
    return k + (l->cursor->next != 0);
}
"#;
/// The cursor stays on the dropped head (argument given) or on the node
/// after it; a node is pushed after the length is read.
const OBS_CURSOR_MAIN: &str = r#"#include <stdio.h>
#include "pool.h"
int main(int argc, char **argv)
{
    struct list l = {0};
    (void)argv;
    list_push(&l, "alpha");
    list_push(&l, "beta");
    l.cursor = argc > 1 ? l.head : l.head->next;
    list_drop_head(&l);
    printf("%zu\n", list_cursor_len(&l));
    list_push(&l, "gamma");
    return 0;
}
"#;

/// An allocator that hands out no block (the request does not fit): the
/// state cannot be there.
#[tokio::test]
async fn live_an_allocator_that_hands_out_no_block_is_not_held() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("noblock", &[("src/pool.c", OBS_NULL_C)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_NULL_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/pool.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 4"), ".ngnomes-repro/repro 0x40000002").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld && text.contains("pool_alloc() returned no block (a null pointer) each of the 1 time(s) it was called while copy() ran"), "{text}");
    o.done().await;
}

/// Names copied byte by byte, each with its own length, into eight-byte
/// blocks an arena hands out one after another: a name of eight bytes or
/// more runs past its block.
const OBS_NAMES_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[1 << 16];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) int parse_names(const char *const *names, int count)
{
    for (int i = 0; i < count; i++) {
        char *b = pool_alloc(8);
        size_t len = strlen(names[i]);
        for (size_t k = 0; k <= len; k++)
            b[k] = names[i][k];
    }
    return count;
}
"#;
/// `repro COUNT LAST`: COUNT names of seven letters, the last of LAST.
const OBS_NAMES_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
int parse_names(const char *const *names, int count);
int main(int argc, char **argv)
{
    int count = argc > 1 ? atoi(argv[1]) : 1;
    int last = argc > 2 ? atoi(argv[2]) : 7;
    static char buf[64][32];
    const char *names[64];
    for (int i = 0; i < count && i < 64; i++) {
        int len = i == count - 1 ? last : 7;
        for (int k = 0; k < len && k < 31; k++)
            buf[i][k] = (char)('a' + (i + k) % 26);
        buf[i][len < 31 ? len : 31] = 0;
        names[i] = buf[i];
    }
    printf("%d names\n", parse_names(names, count));
    return 0;
}
"#;

/// Each name's block is handed out over the bytes past the one before, so
/// the names' own stores decide nothing and the run is followed to its end,
/// where the seventh name runs past its block into the free space: held,
/// and the record keeps where the write came (the seventh block, its
/// allocation site and the line of the copy). On the tree a fix bounds the
/// copy in, a replay with that window reads its silence there: the copy's
/// line runs only while the seventh block's edge is watched. Without the
/// window the silence shows nothing: the earlier blocks' edges were handed
/// out while the function ran.
#[tokio::test]
async fn live_a_replay_reads_its_silence_where_the_write_came() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("names", &[("src/names.c", OBS_NAMES_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_names", CweFamily::Spatial, OBS_NAMES_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/names.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_names", ".ngnomes-repro/repro 7 7"), ".ngnomes-repro/repro 7 12").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("past the end of the 8-byte block"), "{text}");
    let stored = record.observation.clone().unwrap();
    let window = stored.window.clone().unwrap();
    assert!((window.block, window.site_file.as_str(), window.file.as_str()) == (7, "src/names.c", "src/names.c") && window.site_line < window.line, "{window:?} {text}");
    o.done().await;
    let fixed = OBS_NAMES_C.replace("k <= len;", "k <= len && k < 8;");
    assert_ne!(fixed, OBS_NAMES_C);
    let Some(o) = observe_live("bounded", &[("src/names.c", &fixed)], &[("pool_alloc", RoleKind::Allocator)], "parse_names", CweFamily::Spatial, OBS_NAMES_MAIN).await else { return };
    let (record, status, text) = o.run(build, &ngnomes_repro::observe::Plan::of(&stored), ".ngnomes-repro/repro 7 12").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "the seventh block's edge was watched to the end: {text}");
    let (record, status, text) = o.run("", &past_a_block("parse_names", ".ngnomes-repro/repro 7 7"), ".ngnomes-repro/repro 7 12").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("the bytes past block #1's edge were handed out while parse_names() ran"), "{text}");
    o.done().await;
}

/// A tokenizer coroutine on a stack of its own: the watched function
/// switches to it for the next token, and it takes a block from the arena
/// while the function waits; back in the function, a block is taken and
/// copied into, past its end when told to.
const OBS_CO_C: &str = r#"#include <stddef.h>
#include <ucontext.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
static ucontext_t caller_ctx, lexer_ctx;
static char lexer_stack[64 * 1024];
static char *token;
static void lexer(void)
{
    for (;;) {
        token = pool_alloc(16);
        token[0] = 't';
        swapcontext(&lexer_ctx, &caller_ctx);
    }
}
static int started;
__attribute__((noinline)) static void next_token(void)
{
    if (!started) {
        started = 1;
        getcontext(&lexer_ctx);
        lexer_ctx.uc_stack.ss_sp = lexer_stack;
        lexer_ctx.uc_stack.ss_size = sizeof lexer_stack;
        lexer_ctx.uc_link = 0;
        makecontext(&lexer_ctx, lexer, 0);
    }
    swapcontext(&caller_ctx, &lexer_ctx);
}
__attribute__((noinline)) char *copy(const char *s, size_t n, size_t m)
{
    next_token();
    char *d = pool_alloc(n);
    for (size_t i = 0; i < m; i++)
        d[i] = s[i];
    return d;
}
"#;
const OBS_CO_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
char *copy(const char *s, size_t n, size_t m);
int main(int argc, char **argv)
{
    size_t m = argc > 1 ? (size_t)atoi(argv[1]) : 8;
    char *d = copy("0123456789abcdef", 8, m);
    printf("%c\n", d[0]);
    return 0;
}
"#;

/// An allocation made on a coroutine's stack while the watched function
/// waits on it: the walk from there reaches the outermost frame of a stack
/// the function's entry is not on, so the function still runs. The
/// coroutine's block is followed, and the function's own block's overrun,
/// the second block, is held.
#[tokio::test]
async fn live_a_block_a_coroutine_takes_while_the_function_waits_is_followed() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("coroutine", &[("src/co.c", OBS_CO_C)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_CO_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/co.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 8"), ".ngnomes-repro/repro 9").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("copy() at src/co.c:") && text.contains("past the end of the 8-byte block"), "{text}");
    // The coroutine's block was followed: the function's own is the second.
    let block = record.observation.as_ref().and_then(|o| o.window.as_ref()).map(|w| w.block);
    assert_eq!(block, Some(2), "{text}");
    o.done().await;
}

/// A record of twelve bytes, its edge in the padding an arena of
/// eight-byte alignment leaves after it, then a block for each of four
/// names, one after another, each with its first byte written, then the
/// record's items: past the record when told to.
const OBS_PADDED_C: &str = r#"#include <stddef.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += (n + 7) & ~(size_t)7; return p; }
struct rec { int count; char items[8]; };
char *names[4];
__attribute__((noinline)) struct rec *parse_rec(const char *in, int n)
{
    struct rec *r = pool_alloc(sizeof *r);
    for (int k = 0; k < 4; k++) {
        names[k] = pool_alloc(8);
        names[k][0] = (char)('a' + k);
    }
    r->count = n;
    for (int i = 0; i < n; i++)
        r->items[i] = in[i];
    return r;
}
"#;
const OBS_PADDED_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
struct rec;
struct rec *parse_rec(const char *in, int n);
int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 8;
    printf("%p\n", (void *)parse_rec("0123456789abcdef", n));
    return 0;
}
"#;

/// The names' blocks end where the next is handed out, so they take no
/// padding watch: the record's watch, on padding no block holds, keeps its
/// register, and the record's overrun, after the names, is held there.
#[tokio::test]
async fn live_a_padding_watch_keeps_its_register_past_blocks_that_need_none() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("padded", &[("src/rec.c", OBS_PADDED_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_rec", CweFamily::Spatial, OBS_PADDED_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/rec.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_rec", ".ngnomes-repro/repro 8"), ".ngnomes-repro/repro 12").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("past the end of the 12-byte block"), "{text}");
    o.done().await;
}

/// The watched function hands its record to a worker thread, waits until
/// the worker has it, works a moment on its own and returns; the worker's
/// allocation, made while the function ran, zeroes a fresh chunk first and
/// returns only after the function has, then copies into the block.
const OBS_LATE_C: &str = r#"#include <pthread.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
static char arena[1 << 27];
static size_t used, zeroed;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    pthread_mutex_lock(&mu);
    if (used + n > zeroed) {
        memset(arena + zeroed, 0, 1 << 26);
        zeroed += 1 << 26;
    }
    void *p = arena + used;
    used += n;
    pthread_mutex_unlock(&mu);
    return p;
}
struct job { size_t n, m; const char *s; char *out; volatile int taken; };
static struct job jobs[4];
static pthread_t threads[4];
static void *worker(void *a)
{
    struct job *j = a;
    j->taken = 1;
    j->out = pool_alloc(j->n);
    for (size_t i = 0; i < j->m; i++)
        j->out[i] = j->s[i];
    return 0;
}
static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
__attribute__((noinline)) int submit(const char *s, size_t n, size_t m, int count)
{
    for (int i = 0; i < count; i++) {
        jobs[i].n = n;
        jobs[i].m = m;
        jobs[i].s = s;
        pthread_create(&threads[i], 0, worker, &jobs[i]);
        while (!jobs[i].taken)
            ;
        double t0 = now();
        while (now() - t0 < 0.002)
            ;
    }
    return count;
}
void collect(int count)
{
    for (int i = 0; i < count; i++)
        pthread_join(threads[i], 0);
}
"#;
const OBS_LATE_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
int submit(const char *s, size_t n, size_t m, int count);
void collect(int count);
int main(int argc, char **argv)
{
    static const char s[] = "0123456789abcdef0123456789abcdef";
    size_t m = argc > 1 ? (size_t)atoi(argv[1]) : 8;
    int count = submit(s, 8, m, 1);
    collect(count);
    printf("done %d\n", count);
    return 0;
}
"#;

/// The worker's allocation returns at a stop after the watched function's
/// return turned following off: that stop is the allocator's return, whose
/// breakpoint it deletes, and the run is followed to its end. The worker's
/// write past its block comes after the function returned: not this
/// prediction's state.
#[tokio::test]
async fn live_an_allocation_that_returns_after_the_watched_function_is_followed_to_the_end() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("late", &[("src/mt.c", OBS_LATE_C)], &[("pool_alloc", RoleKind::Allocator)], "submit", CweFamily::Spatial, OBS_LATE_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS -pthread .ngnomes-repro/repro.c src/mt.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("submit", ".ngnomes-repro/repro 8"), ".ngnomes-repro/repro 12").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld && !text.contains("stopped following"), "{text}");
    o.done().await;
}

/// A copy into a block of an arena that rounds blocks to sixteen bytes,
/// and code the project runs after it that keeps a counter of its own in
/// the block's padding, through a volatile pointer so that every store is
/// made.
const OBS_STAMP_C: &str = r#"#include <stddef.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += (n + 15) & ~(size_t)15; return p; }
__attribute__((noinline)) char *copy(const char *s, size_t n, size_t m)
{
    char *d = pool_alloc(n);
    for (size_t i = 0; i < m; i++)
        d[i] = s[i];
    return d;
}
__attribute__((noinline)) void count_into(char *p, int rounds)
{
    volatile char *q = p;
    for (int i = 0; i < rounds; i++)
        q[0] = (char)(i + 1);
}
"#;
const OBS_STAMP_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
char *copy(const char *s, size_t n, size_t m);
void count_into(char *p, int rounds);
int main(int argc, char **argv)
{
    size_t m = argc > 1 ? (size_t)atoi(argv[1]) : 12;
    char *d = copy("0123456789abcdef", 12, m);
    count_into(d + 12, 20);
    printf("%c\n", d[0]);
    return 0;
}
"#;

/// After the watched function has returned, the project writes the block's
/// padding twenty times: hits with no frame of the watched function on
/// their stack decide nothing, and do not end the run. The control, which
/// makes them too, is followed to its end, and the overrun inside the
/// function, into the padding, is held.
#[tokio::test]
async fn live_writes_outside_the_watched_function_do_not_end_the_run() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind, StatePrediction, WatchSide, WatchedObject};
    let Some(o) = observe_live("stamp", &[("src/stamp.c", OBS_STAMP_C)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_STAMP_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/stamp.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 12"), ".ngnomes-repro/repro 13").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("copy() at src/stamp.c:") && text.contains("in the block's own padding"), "{text}");
    o.done().await;
    // A member's watch stays set between calls: the driver's own stores
    // into the next member between them are set aside, and the second
    // call's overrun is held.
    let Some(o) = observe_live("between", &[("src/name.c", OBS_BETWEEN_C)], &[], "set_name", CweFamily::Spatial, OBS_BETWEEN_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/name.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "set_name".into(), object: WatchedObject::Field { expr: "c->name".into() }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro abc abcdefgh".into(), window: None, window_gone: None };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro abc abcdefghij").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("set_name() at src/name.c:"), "{text}");
    o.done().await;
}

/// A name copied with the length the input gives into eight bytes, before
/// the context's flags.
const OBS_BETWEEN_C: &str = r#"#include <stddef.h>
#include <string.h>
struct ctx { char name[8]; int flags; int depth; };
__attribute__((noinline)) int set_name(struct ctx *c, const char *in)
{
    size_t len = strlen(in);
    memcpy(c->name, in, len);
    return (int)len;
}
"#;
/// `repro FIRST SECOND`: the first name set, the flags stored a dozen
/// times, then the second name set.
const OBS_BETWEEN_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
struct ctx { char name[8]; int flags; int depth; };
int set_name(struct ctx *c, const char *in);
int main(int argc, char **argv)
{
    struct ctx *c = calloc(1, sizeof *c);
    set_name(c, argc > 1 ? argv[1] : "abc");
    for (int i = 0; i < 12; i++)
        ((volatile struct ctx *)c)->flags = i + 1;
    set_name(c, argc > 2 ? argv[2] : "abc");
    printf("flags %d\n", c->flags);
    free(c);
    return 0;
}
"#;

/// One arena, two ways in: `pool_alloc` for strings of any size, and
/// `tok_new` for the fixed-size token records, which bumps the arena's
/// cursor itself. Each word is copied into the block it asked for, and
/// past it by as many more bytes as told.
const OBS_TOK_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
struct tok { long digits; const char *text; };
__attribute__((noinline)) struct tok *tok_new(void)
{
    used = (used + 7) & ~(size_t)7;
    struct tok *t = (struct tok *)(arena + used);
    used += sizeof *t;
    return t;
}
static long count_digits(const char *s)
{
    long k = 0;
    for (; *s; s++)
        k += *s >= '0' && *s <= '9';
    return k;
}
__attribute__((noinline)) int lex(const char *const *words, int count, size_t extra)
{
    for (int i = 0; i < count; i++) {
        size_t n = strlen(words[i]) + 1;
        char *s = pool_alloc(n);
        memcpy(s, words[i], n);
        for (size_t k = 0; k < extra; k++)
            s[n + k] = '#';
        struct tok *t = tok_new();
        t->digits = count_digits(s);
        t->text = s;
    }
    return count;
}
"#;
/// `repro EXTRA WORD...`
const OBS_TOK_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
int lex(const char *const *words, int count, size_t extra);
int main(int argc, char **argv)
{
    if (argc < 3)
        return 2;
    printf("%d tokens\n", lex((const char *const *)(argv + 2), argc - 2, (size_t)atoi(argv[1])));
    return 0;
}
"#;
/// An arena whose last block can grow in place, as a string builder over
/// a pool does (an append to the pool's last allocation bumps the pool
/// instead of copying). No defect: every byte `join` writes lies in memory
/// the arena gave the string.
const OBS_GROW_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[1 << 16];
static size_t used;
static char *last;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    void *p = arena + used;
    used += n;
    last = p;
    return p;
}
__attribute__((noinline)) void *pool_grow(void *p, size_t old, size_t n)
{
    if (p == last && arena + used == (char *)p + old) {
        used += n - old;
        return p;
    }
    void *q = pool_alloc(n);
    memcpy(q, p, old);
    return q;
}
__attribute__((noinline)) char *join(const char *const *parts, int count)
{
    size_t cap = 8, len = 0;
    char *s = pool_alloc(cap);
    s[0] = 0;
    for (int i = 0; i < count; i++) {
        size_t n = strlen(parts[i]);
        if (len + n + 1 > cap) {
            size_t want = cap;
            while (len + n + 1 > want)
                want *= 2;
            s = pool_grow(s, cap, want);
            cap = want;
        }
        memcpy(s + len, parts[i], n + 1);
        len += n;
    }
    return s;
}
"#;
const OBS_GROW_MAIN: &str = r#"#include <stdio.h>
char *join(const char *const *parts, int count);
int main(int argc, char **argv)
{
    printf("%s\n", join((const char *const *)(argv + 1), argc - 1));
    return 0;
}
"#;

/// Bytes past a block that the arena then handed out by another way in
/// (a token another function bumps the cursor for), or that the block
/// grew into in place, are another object's or the block's own: the
/// cursor's move says they were handed out, and a store there is never
/// held. Without an overrun, the runs, whose blocks' edges were handed out
/// while the functions ran, show nothing either way. A word copied past
/// its block into bytes the token's hand-out then covers cannot be told
/// from a store of the token's own code, which another activation made.
#[tokio::test]
async fn live_a_second_way_into_the_arena_and_a_block_grown_in_place_hold_nothing() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("tokens", &[("src/tok.c", OBS_TOK_C)], &[("pool_alloc", RoleKind::Allocator)], "lex", CweFamily::Spatial, OBS_TOK_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/tok.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("lex", ".ngnomes-repro/repro 0 alphabe betabet"), ".ngnomes-repro/repro 0 alpha12 beta567").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("the bytes past block #1's edge were handed out while lex() ran"), "{text}");
    let (record, status, text) = o.run("", &past_a_block("lex", ".ngnomes-repro/repro 0 alphabe betabet"), ".ngnomes-repro/repro 4 alpha12 beta567").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("lex() at src/tok.c:") && text.contains("which a hand-out other code made then covered"), "{text}");
    o.done().await;
    let Some(o) = observe_live("grow", &[("src/sb.c", OBS_GROW_C)], &[("pool_alloc", RoleKind::Allocator)], "join", CweFamily::Spatial, OBS_GROW_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/sb.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("join", ".ngnomes-repro/repro ab cd"), ".ngnomes-repro/repro abcdef ghijkl mnop").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("the bytes past block #1's edge were handed out while join() ran"), "{text}");
    o.done().await;
}

/// Records parsed into an arena that is reset after each: the name is
/// copied with the length it carries into eight bytes, then the tag is
/// taken.
const OBS_LINES_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += (n + 7) & ~(size_t)7; return p; }
__attribute__((noinline)) void pool_reset(void) { used = 0; }
struct rec { char *name; char *tag; };
__attribute__((noinline)) void parse_record(struct rec *r, const char *s)
{
    size_t len = strlen(s);
    r->name = pool_alloc(8);
    for (size_t k = 0; k <= len; k++)
        r->name[k] = s[k];
    r->tag = pool_alloc(8);
    r->tag[0] = 'T';
}
int parse_lines(char **lines, int count)
{
    struct rec r;
    for (int i = 0; i < count; i++) {
        parse_record(&r, lines[i]);
        pool_reset();
    }
    return count;
}
"#;
const OBS_LINES_MAIN: &str = r#"#include <stdio.h>
int parse_lines(char **lines, int count);
int main(int argc, char **argv)
{
    printf("%d lines\n", parse_lines(argv + 1, argc - 1));
    return 0;
}
"#;

/// Lines copied whole into an arena that rounds each block to sixteen
/// bytes and is reset after each line.
const OBS_PADRESET_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += (n + 15) & ~(size_t)15; return p; }
__attribute__((noinline)) void pool_reset(void) { used = 0; }
__attribute__((noinline)) void parse_record(const char *s)
{
    size_t len = strlen(s);
    char *copy = pool_alloc(len);
    memcpy(copy, s, len);
}
int parse_lines(char **lines, int count)
{
    for (int i = 0; i < count; i++) {
        parse_record(lines[i]);
        pool_reset();
    }
    return count;
}
"#;

/// Lines read by one call that resets the arena before each: the first
/// line kept in a block rounded to sixteen bytes, each later one appended
/// in place where the arena ends. No defect.
const OBS_RESET_IN_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += (n + 15) & ~(size_t)15; return p; }
__attribute__((noinline)) void pool_reset(void) { used = 0; }
__attribute__((noinline)) int parse_lines(char **lines, int count)
{
    for (int i = 0; i < count; i++) {
        pool_reset();
        size_t len = strlen(lines[i]);
        if (i == 0) {
            char *copy = pool_alloc(len);
            memcpy(copy, lines[i], len);
        } else {
            char *p = arena + used;
            memcpy(p, lines[i], len);
            used += len;
        }
    }
    return count;
}
"#;
const OBS_RESET_IN_MAIN: &str = r#"#include <stdio.h>
int parse_lines(char **lines, int count);
int main(int argc, char **argv)
{
    printf("%d lines\n", parse_lines(argv + 1, argc - 1));
    return 0;
}
"#;

/// The arena is reset between records: the cursor's move back ends every
/// block past it, and the second record's name, handed out where the
/// first one's was, runs past its block into free space, before its tag is
/// handed out over those bytes: held. A block whose activation of the
/// function has returned leaves its padding to whatever the arena hands out
/// there next, the reset being made while nothing watched the cursor: the
/// first line's block's padding is the second line's own bytes, which it
/// fills as it should; the run is silent, and its silence shows nothing of
/// the first line's block. A reset made while the function runs ends the
/// blocks past it there: the next line, appended in place over the first
/// line's padding, is its own, and the run is silent.
#[tokio::test]
async fn live_an_arena_reset_between_records_frees_what_lay_past_it() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("lines", &[("src/recs.c", OBS_LINES_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_record", CweFamily::Spatial, OBS_LINES_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/recs.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_record", ".ngnomes-repro/repro abcdefg abcdefg"), ".ngnomes-repro/repro abcdefg abcdefghijkl").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("in the arena's free space at its cursor, just past the end of the 8-byte block"), "{text}");
    o.done().await;
    let Some(o) = observe_live("padreset", &[("src/lines.c", OBS_PADRESET_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_record", CweFamily::Spatial, OBS_LINES_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/lines.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_record", ".ngnomes-repro/repro abcd abcd"), ".ngnomes-repro/repro abcdefghijkl abcdefghijklmnopqrstuvwxyz012345").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("parse_record() was entered again after the activation that took block #1 returned"), "{text}");
    o.done().await;
    let Some(o) = observe_live("resetin", &[("src/lines.c", OBS_RESET_IN_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_lines", CweFamily::Spatial, OBS_RESET_IN_MAIN).await else { return };
    let (record, status, text) = o.run(build, &past_a_block("parse_lines", ".ngnomes-repro/repro abcd abcd"), ".ngnomes-repro/repro abcdefghijkl abcdefghijklmnopqrstuvwxyz012345").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "{text}");
    o.done().await;
}

/// A name block taken once, at the first line, and filled again for each
/// line; between the lines a note the caller takes from the same arena,
/// while the parser does not run.
const OBS_NOTES_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
static char *name;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) char *parse_name(const char *s)
{
    size_t len = strlen(s);
    if (!name)
        name = pool_alloc(8);
    for (size_t k = 0; k <= len; k++)
        name[k] = s[k];
    return name;
}
int parse_lines(char **lines, int count)
{
    for (int i = 0; i < count; i++) {
        parse_name(lines[i]);
        int *note = pool_alloc(sizeof *note);
        *note = i;
    }
    return count;
}
"#;
/// The same parser over two arenas, the caller switching between them
/// from one line to the next.
const OBS_CHUNKS_C: &str = r#"#include <stddef.h>
#include <string.h>
struct pool { size_t used; char data[1024]; };
static struct pool a, b;
struct pool *cur = &a;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = cur->data + cur->used; cur->used += n; return p; }
__attribute__((noinline)) char *parse_name(const char *s)
{
    size_t len = strlen(s);
    char *name = pool_alloc(8);
    for (size_t k = 0; k <= len; k++)
        name[k] = s[k];
    return name;
}
int parse_lines(char **lines, int count)
{
    for (int i = 0; i < count; i++) {
        cur = i % 2 ? &b : &a;
        parse_name(lines[i]);
    }
    return count;
}
"#;

/// The same two arenas, where a line of "-" only marks where the arena in
/// use ends, writing a byte at its cursor without taking a block.
const OBS_MARKS_C: &str = r#"#include <stddef.h>
#include <string.h>
struct pool { size_t used; char data[1024]; };
static struct pool a, b;
struct pool *cur = &a;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = cur->data + cur->used; cur->used += n; return p; }
__attribute__((noinline)) char *parse_name(const char *s)
{
    size_t len = strlen(s);
    if (s[0] == '-') {
        cur->data[cur->used] = '#';
        return cur->data + cur->used;
    }
    char *name = pool_alloc(len + 1);
    memcpy(name, s, len + 1);
    return name;
}
int parse_lines(char **lines, int count)
{
    for (int i = 0; i < count; i++) {
        cur = i % 2 ? &b : &a;
        parse_name(lines[i]);
    }
    return count;
}
"#;

/// While the watched function does not run nothing watches the cursor: a
/// hand-out made then, or a reset, or another chunk, is not known, so what
/// was known of a block's edge ends with the activation that took it. A
/// name block taken once and filled again at each line, a note taken
/// between the lines; and an arena switched between lines: both parsers
/// have no defect, and both runs show nothing either way of the first
/// line's block. An overrun into the free space is held in either. A
/// cursor at another address at the next entry is another chunk, which no
/// block shows to be the arena's until one is handed out there: a byte the
/// function writes at its cursor before then decides nothing.
#[tokio::test]
async fn live_hand_outs_between_entries_and_another_chunk_end_what_was_known() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("notes", &[("src/notes.c", OBS_NOTES_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_name", CweFamily::Spatial, OBS_LINES_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/notes.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_name", ".ngnomes-repro/repro abc def"), ".ngnomes-repro/repro abc defg").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("parse_name() was entered again after the activation that took block #1 returned"), "{text}");
    let (record, status, text) = o.run("", &past_a_block("parse_name", ".ngnomes-repro/repro abc def"), ".ngnomes-repro/repro abcdefghijkl def").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    o.done().await;
    let Some(o) = observe_live("chunks", &[("src/chunks.c", OBS_CHUNKS_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_name", CweFamily::Spatial, OBS_LINES_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/chunks.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block_in("parse_name", ".ngnomes-repro/repro abc def", "cur->used", Some("cur->data")), ".ngnomes-repro/repro abc defg").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("parse_name() was entered again after the activation that took block #1 returned"), "{text}");
    let (record, status, _) = o.run("", &past_a_block_in("parse_name", ".ngnomes-repro/repro abc def", "cur->used", Some("cur->data")), ".ngnomes-repro/repro abc defghijkl").await;
    assert!(record.matched_expected && status == ObservationStatus::Held);
    o.done().await;
    let Some(o) = observe_live("marks", &[("src/marks.c", OBS_MARKS_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_name", CweFamily::Spatial, OBS_LINES_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/marks.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block_in("parse_name", ".ngnomes-repro/repro abc def", "cur->used", Some("cur->data")), ".ngnomes-repro/repro abc -").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("so it never showed itself to be the arena's fill mark"), "{text}");
    o.done().await;
}

/// A string pool that builds each word in place, a byte at a time, each
/// written where the pool ends and then handed out by moving the pool's
/// end past it, and takes a record of eight bytes for each word; the last
/// record is filled with as many more bytes as told.
const OBS_APPEND_C: &str = r#"#include <stddef.h>
static char pool[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = pool + used; used += n; return p; }
__attribute__((noinline)) void put(char c)
{
    pool[used] = c;
    used++;
}
__attribute__((noinline)) char *intern(const char *s)
{
    char *start = pool + used;
    for (; *s; s++)
        put(*s);
    put(0);
    return start;
}
__attribute__((noinline)) int parse_words(const char *const *words, int count, size_t extra)
{
    for (int i = 0; i < count; i++) {
        char *w = intern(words[i]);
        char *rec = pool_alloc(8);
        size_t n = i + 1 == count ? 8 + extra : 8;
        for (size_t k = 0; k < n; k++)
            rec[k] = w[0];
    }
    return count;
}
"#;
/// `repro EXTRA WORD...`
const OBS_APPEND_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
int parse_words(const char *const *words, int count, size_t extra);
int main(int argc, char **argv)
{
    if (argc < 3)
        return 2;
    printf("%d words\n", parse_words((const char *const *)(argv + 2), argc - 2, (size_t)atoi(argv[1])));
    return 0;
}
"#;

/// Code that writes where the arena ends and then hands those bytes out
/// itself (a string built in place) wrote what was its to write: on both
/// runs every such byte is an append, and the last record's overrun into
/// the free space, which nothing hands out after it, is held. Without the
/// overrun, the records' edges were handed out to the next words while
/// the function ran, and the run shows nothing either way.
#[tokio::test]
async fn live_bytes_written_where_the_arena_ends_and_then_handed_out_are_an_append() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("append", &[("src/words.c", OBS_APPEND_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_words", CweFamily::Spatial, OBS_APPEND_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/words.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block_in("parse_words", ".ngnomes-repro/repro 0 alpha beta gamma", "used", Some("pool")), ".ngnomes-repro/repro 4 alpha beta gamma").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("parse_words() at src/words.c:") && text.contains("just past the end of the 8-byte block"), "{text}");
    let (record, status, text) = o.run("", &past_a_block_in("parse_words", ".ngnomes-repro/repro 0 alpha beta", "used", Some("pool")), ".ngnomes-repro/repro 0 alpha beta gamma").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("the bytes past block #1's edge were handed out while parse_words() ran"), "{text}");
    o.done().await;
}

/// The cursor named is not the arena's: a statistic of the arena's that no
/// hand-out moves. The block the allocator hands out does not lie where
/// that cursor moved, and nothing is decided, whatever the run wrote.
#[tokio::test]
async fn live_a_cursor_that_is_not_the_arenas_decides_nothing() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let source = OBS_STAMP_C.replace("static size_t used;", "static size_t used;\nsize_t pool_peak;");
    let Some(o) = observe_live("peak", &[("src/stamp.c", &source)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_STAMP_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/stamp.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block_in("copy", ".ngnomes-repro/repro 12", "pool_peak", Some("arena")), ".ngnomes-repro/repro 13").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("without moving the cursor `pool_peak`"), "{text}");
    o.done().await;
}

/// A block the caller takes, and the helper that fills it with the
/// whole input.
const OBS_CALLER_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) void fill(char *d, const char *s)
{
    size_t len = strlen(s);
    for (size_t k = 0; k <= len; k++)
        d[k] = s[k];
}
__attribute__((noinline)) char *make(const char *s)
{
    char *d = pool_alloc(8);
    fill(d, s);
    return d;
}
"#;
const OBS_CALLER_MAIN: &str = r#"#include <stdio.h>
char *make(const char *s);
int main(int argc, char **argv)
{
    printf("%s\n", make(argc > 1 ? argv[1] : "abcd"));
    return 0;
}
"#;

/// Which bytes are free is read from the cursor only once a block the
/// allocator handed out has lain where its call moved it. Watching the
/// helper, during which no block is handed out, nothing shows that the
/// cursor named is the arena's, and its write past its caller's block
/// decides nothing; watching the caller, whose block lies where its call
/// moved the cursor, the same write is held.
#[tokio::test]
async fn live_a_write_no_followed_block_showed_the_cursor_for_decides_nothing() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("caller", &[("src/caller.c", OBS_CALLER_C)], &[("pool_alloc", RoleKind::Allocator)], "fill", CweFamily::Spatial, OBS_CALLER_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/caller.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("fill", ".ngnomes-repro/repro abcd"), ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("so it never showed itself to be the arena's fill mark"), "{text}");
    o.done().await;
    // The candidate the caller, which the state is then watched in.
    let Some(o) = observe_live("caller-make", &[("src/caller.c", OBS_CALLER_C)], &[("pool_alloc", RoleKind::Allocator)], "make", CweFamily::Spatial, OBS_CALLER_MAIN).await else { return };
    let (record, status, text) = o.run(build, &past_a_block("make", ".ngnomes-repro/repro abcd"), ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("fill() at src/caller.c:"), "{text}");
    o.done().await;
}

/// A tag copied with the length the input gives into eight bytes of an
/// arena, then an upper-case copy kept in a block sized to the input.
const OBS_TAG_C: &str = r#"#include <stddef.h>
#include <ctype.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
struct rec { char *tag; char *upper; };
__attribute__((noinline)) void parse(struct rec *r, const char *s, size_t len)
{
    r->tag = pool_alloc(8);
    for (size_t i = 0; i < len; i++)
        r->tag[i] = s[i];
    r->upper = pool_alloc(len + 1);
    for (size_t i = 0; i < len; i++)
        r->upper[i] = (char)toupper((unsigned char)s[i]);
    r->upper[len] = 0;
}
"#;
const OBS_TAG_MAIN: &str = r#"#include <stdio.h>
#include <string.h>
struct rec { char *tag; char *upper; };
void parse(struct rec *r, const char *s, size_t len);
int main(int argc, char **argv)
{
    const char *s = argc > 1 ? argv[1] : "abcd";
    struct rec r;
    parse(&r, s, strlen(s));
    printf("%s\n", r.upper);
    return 0;
}
"#;
/// A name copied with the length the input gives into eight bytes, then
/// the tag taken.
const OBS_NAME_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += (n + 7) & ~(size_t)7; return p; }
struct rec { char *name; char *tag; };
__attribute__((noinline)) struct rec *parse(struct rec *r, const char *s)
{
    size_t len = strlen(s);
    r->name = pool_alloc(8);
    for (size_t k = 0; k <= len; k++)
        r->name[k] = s[k];
    r->tag = pool_alloc(8);
    r->tag[0] = 'T';
    return r;
}
"#;
const OBS_NAME_MAIN: &str = r#"#include <stdio.h>
struct rec { char *name; char *tag; };
struct rec *parse(struct rec *r, const char *s);
int main(int argc, char **argv)
{
    struct rec r;
    parse(&r, argc > 1 ? argv[1] : "abcd");
    printf("%c\n", r.tag[0]);
    return 0;
}
"#;

/// A replay reads its silence where the write that held came. A fix that
/// sizes the tag's block to the input: the tag's copy runs while its block
/// is the arena's last, its edge watched, and nothing is written past it:
/// silent. A patch that copies the name through a scratch block taken
/// between the name's block and the copy, and still copies all of it: the
/// copy's line runs after the scratch block was handed out past the name,
/// where a write past it would not be seen, and the replay shows nothing
/// either way. Its lines are read through the patch, as the patch layer
/// and the upstream check read them.
#[tokio::test]
async fn live_a_replay_is_silent_only_where_the_write_would_have_been_seen() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("tagged-scan", &[("src/tag.c", OBS_TAG_C)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, OBS_TAG_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/tag.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse", ".ngnomes-repro/repro abcd"), ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    o.done().await;
    let sized = OBS_TAG_C.replace("r->tag = pool_alloc(8);", "r->tag = pool_alloc(len > 8 ? len : 8);");
    assert_ne!(sized, OBS_TAG_C);
    let Some(o) = observe_live("tagged-sized", &[("src/tag.c", &sized)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, OBS_TAG_MAIN).await else { return };
    let (record, status, text) = o.run(build, &ngnomes_repro::observe::Plan::of(&stored), ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "{text}");
    o.done().await;
    let Some(o) = observe_live("named-scan", &[("src/names.c", OBS_NAME_C)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, OBS_NAME_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/names.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse", ".ngnomes-repro/repro abcd"), ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    o.done().await;
    // The patch puts two lines after the name's block is taken.
    let taken = "    r->name = pool_alloc(8);\n";
    let staged = OBS_NAME_C.replace(taken, &format!("{taken}    char *tmp = pool_alloc(len + 1);\n    memcpy(tmp, s, len + 1);\n")).replace("r->name[k] = s[k];", "r->name[k] = tmp[k];");
    let after = OBS_NAME_C[..OBS_NAME_C.find(taken).unwrap() + taken.len()].lines().count() as u32;
    let plan = ngnomes_repro::observe::Plan::of(&stored).moved(|_, line| vec![if line > after { line + 2 } else { line }]);
    let Some(o) = observe_live("named-staged", &[("src/names.c", &staged)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, OBS_NAME_MAIN).await else { return };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("ran or stood in progress while block #1's edge could not be decided"), "{text}");
    o.done().await;
}

/// A tag taken and filled with the length the input gives.
const OBS_FILL_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) char *take(const char *s, size_t len)
{
    char *tag = pool_alloc(8);
    for (size_t i = 0; i < len; i++)
        tag[i] = s[i];
    return tag;
}
"#;
const OBS_FILL_MAIN: &str = r#"#include <stdio.h>
#include <string.h>
char *take(const char *s, size_t len);
int main(int argc, char **argv)
{
    const char *s = argc > 1 ? argv[1] : "abcd";
    printf("%c\n", take(s, strlen(s))[0]);
    return 0;
}
"#;

/// A write is placed at the line of its store, and its block at the line
/// of the call that made it, whatever code the compiler puts after each: a
/// fix that puts its check on the line right after the allocation leaves
/// both where they were, and the replay of the held write is silent.
#[tokio::test]
async fn live_a_check_put_right_after_the_allocation_leaves_the_block_where_it_was_made() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("fill-scan", &[("src/fill.c", OBS_FILL_C)], &[("pool_alloc", RoleKind::Allocator)], "take", CweFamily::Spatial, OBS_FILL_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/fill.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("take", ".ngnomes-repro/repro abcd"), ".ngnomes-repro/repro abcdefghijkl").await;
    let line = |needle: &str| OBS_FILL_C.lines().position(|l| l.contains(needle)).unwrap() as u32 + 1;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains(&format!("take() at src/fill.c:{} changed", line("tag[i] = s[i]"))), "{text}");
    let stored = record.observation.clone().unwrap();
    let window = stored.window.clone().unwrap();
    assert_eq!((window.site_line, window.line), (line("pool_alloc(8)"), line("tag[i] = s[i]")), "{window:?}");
    o.done().await;
    let taken = "    char *tag = pool_alloc(8);\n";
    let fixed = OBS_FILL_C.replace(taken, &format!("{taken}    if (len > 8)\n        len = 8;\n"));
    let after = line("pool_alloc(8)");
    let plan = ngnomes_repro::observe::Plan::of(&stored).moved(|_, line| vec![if line > after { line + 2 } else { line }]);
    let Some(o) = observe_live("fill-fixed", &[("src/fill.c", &fixed)], &[("pool_alloc", RoleKind::Allocator)], "take", CweFamily::Spatial, OBS_FILL_MAIN).await else { return };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "{text}");
    o.done().await;
}

/// A tag taken and handed straight to the call that fills it, with the
/// length the input gives.
const OBS_HANDOFF_C: &str = r#"#include <stddef.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) void fill(char *d, const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++)
        d[i] = s[i];
}
__attribute__((noinline)) void take(const char *s, size_t len)
{
    char *tag = pool_alloc(8);
    fill(tag, s, len);
}
"#;
const OBS_HANDOFF_MAIN: &str = r#"#include <string.h>
void take(const char *s, size_t len);
int main(int argc, char **argv)
{
    const char *s = argc > 1 ? argv[1] : "abcd";
    take(s, strlen(s));
    return 0;
}
"#;

/// A block whose pointer goes straight into the next line's call: the code
/// after the allocator's call is that line's, and the block is still read
/// at the line of the call that made it. A fix that puts its check between
/// the two lines leaves the block where it was made, and the replay of the
/// held write is silent.
#[tokio::test]
async fn live_a_block_handed_straight_to_the_next_call_is_read_where_it_was_made() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("handoff-scan", &[("src/handoff.c", OBS_HANDOFF_C)], &[("pool_alloc", RoleKind::Allocator)], "take", CweFamily::Spatial, OBS_HANDOFF_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/handoff.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("take", ".ngnomes-repro/repro abcd"), ".ngnomes-repro/repro abcdefghijkl").await;
    let line = |needle: &str| OBS_HANDOFF_C.lines().position(|l| l.contains(needle)).unwrap() as u32 + 1;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("fill() at src/handoff.c:"), "{text}");
    let stored = record.observation.clone().unwrap();
    let window = stored.window.clone().unwrap();
    assert_eq!((window.site_line, window.line), (line("pool_alloc(8)"), line("fill(tag, s, len)")), "{window:?}");
    o.done().await;
    let taken = "    char *tag = pool_alloc(8);\n";
    let fixed = OBS_HANDOFF_C.replace(taken, &format!("{taken}    if (len > 8)\n        len = 8;\n"));
    let after = line("pool_alloc(8)");
    let plan = ngnomes_repro::observe::Plan::of(&stored).moved(|_, line| vec![if line > after { line + 2 } else { line }]);
    let Some(o) = observe_live("handoff-fixed", &[("src/handoff.c", &fixed)], &[("pool_alloc", RoleKind::Allocator)], "take", CweFamily::Spatial, OBS_HANDOFF_MAIN).await else { return };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "{text}");
    o.done().await;
}

/// Records in an array, each a name and a tag; the parser copies into
/// each name no more than it holds.
const OBS_ARRAY_C: &str = r#"#include <stddef.h>
#include <string.h>
struct rec { char name[8]; int tag; };
__attribute__((noinline)) void fill_all(struct rec *recs, int n, const char *s)
{
    size_t len = strlen(s);
    for (int i = 0; i < n; i++) {
        memcpy(recs[i].name, s, len < 8 ? len : 8);
        recs[i].tag = i + 1;
    }
}
"#;
const OBS_ARRAY_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
struct rec { char name[8]; int tag; };
void fill_all(struct rec *recs, int n, const char *s);
int main(int argc, char **argv)
{
    static struct rec recs[4];
    int n = argc > 1 ? atoi(argv[1]) : 1;
    fill_all(recs, n > 4 ? 4 : n, argc > 2 ? argv[2] : "abc");
    printf("%d\n", recs[0].tag);
    return 0;
}
"#;
/// A recursive descent that records its depth in a context, then writes a
/// name byte at that depth through a pointer when it reaches the bottom.
const OBS_DEEP_C: &str = r#"#include <stddef.h>
struct ctx { int depth; char name[8]; int flags; };
volatile int sink;
__attribute__((noinline)) void descend(struct ctx *c, int n)
{
    if (n > 0) {
        descend(c, n - 1);
        sink++;
        return;
    }
    char *name = c->name;
    name[c->depth] = 'x';
}
__attribute__((noinline)) void walk(struct ctx *c, int n, int at)
{
    c->depth = at;
    descend(c, n);
}
"#;
const OBS_DEEP_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
struct ctx { int depth; char name[8]; int flags; };
void walk(struct ctx *c, int n, int at);
int main(int argc, char **argv)
{
    static struct ctx c;
    int n = argc > 1 ? atoi(argv[1]) : 4;
    int at = argc > 2 ? atoi(argv[2]) : 0;
    walk(&c, n, at);
    printf("%d\n", c.flags);
    return 0;
}
"#;

/// Bytes past a struct may be another object's: here the next record of
/// the array, whose name the parser writes as it should. Watching past the
/// last member, that write is neither held nor silence. And a write made
/// deeper below the watched function than the debugger reads a stack (a
/// descent sixty frames deep) cannot be tied to it: it decides nothing
/// either way, where it was read as a write after the function returned.
#[tokio::test]
async fn live_bytes_past_a_struct_and_a_stack_not_read_to_the_function_decide_nothing() {
    use ngnomes_core::domain::{ObservationStatus, StatePrediction, WatchSide, WatchedObject};
    let field = |at: &str, expr: &str, control: &str| ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: at.into(), object: WatchedObject::Field { expr: expr.into() }, side: WatchSide::After }, control_run: control.into(), window: None, window_gone: None };
    let Some(o) = observe_live("array", &[("src/recs.c", OBS_ARRAY_C)], &[], "fill_all", CweFamily::Spatial, OBS_ARRAY_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/recs.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &field("fill_all", "recs->tag", ".ngnomes-repro/repro 1 abc"), ".ngnomes-repro/repro 2 abc").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("in memory another object may hold"), "{text}");
    o.done().await;
    let Some(o) = observe_live("deep", &[("src/deep.c", OBS_DEEP_C)], &[], "walk", CweFamily::Spatial, OBS_DEEP_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/deep.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &field("walk", "c->name", ".ngnomes-repro/repro 60 0"), ".ngnomes-repro/repro 60 8").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("did not read as far as walk()"), "{text}");
    o.done().await;
}

/// A tool's own parse, static and called once, which -O1 inlines into
/// main, then the rest of the run: lines built in the arena.
const OBS_TOOL_C: &str = r#"#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static char arena[1 << 22];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += (n + 7) & ~(size_t)7; return p; }
static char *parse(const char *s)
{
    size_t len = strlen(s);
    char *name = pool_alloc(8);
    for (size_t k = 0; k <= len; k++)
        name[k] = s[k];
    return name;
}
int main(int argc, char **argv)
{
    char *name = parse(argc > 1 ? argv[1] : "abcd");
    size_t count = argc > 2 ? (size_t)atoi(argv[2]) : 100;
    for (size_t i = 0; i < count; i++) {
        char *line = pool_alloc(16);
        line[0] = name[0];
    }
    printf("%c %zu\n", name[0], count);
    return 0;
}
"#;

/// The watched function inlined into main: its entry is main's frame, and
/// once it is over the walk from the next allocation goes past main, to
/// the C library's start, and ends the entry. The twelve thousand lines
/// the tool builds after it are not followed, and the overrun is held.
#[tokio::test]
async fn live_a_watched_function_inlined_into_main_is_left_past_main() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("tool", &[("src/tool.c", OBS_TOOL_C)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, "int unused;\n").await else { return };
    let build = "cc $NGNOMES_CFLAGS src/tool.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse", ".ngnomes-repro/repro abcd 12000"), ".ngnomes-repro/repro abcdefghijkl 12000").await;
    let newest = o.stops_in("parse", ".ngnomes-repro/repro abcd 1").await;
    assert!(newest.contains("newest parse inlined"), "parse is inlined where its breakpoint stops: {newest}");
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    o.done().await;
}

/// The project's arena: its constructor is a sibling call into the
/// allocator (a jump, built at -O2, as a project's own build may build it
/// after the variant's flags), and its copy writes as many bytes as it is
/// told into a block of the size it asks for: past the block, inside the
/// arena, where no sanitizer looks.
const ARENA_C: &str = "#include <stddef.h>\n#include \"arena.h\"\nstatic char arena[4096];\nstatic size_t used;\n__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }\n__attribute__((noinline)) void *node_new(size_t n) { return pool_alloc(n); }\n";
const COPY_C: &str = "#include <stddef.h>\n#include \"arena.h\"\nchar *copy(const char *s, size_t n, size_t m) {\n    char *d = node_new(n);\n    for (size_t i = 0; i < m; i++)\n        d[i] = s[i];\n    return d;\n}\n";
const ARENA_H: &str = "#include <stddef.h>\nvoid *pool_alloc(size_t n);\nvoid *node_new(size_t n);\nchar *copy(const char *s, size_t n, size_t m);\n";

/// Live: a block the project's allocator hands out through a sibling call
/// is watched. Under gdb 15, whose own return breakpoint sits where the
/// jump's frame would resume, the allocator's return was never seen (the
/// run read as one that never called it), or was taken from the next
/// function's entry for another block's. The run is observed, and the
/// write past the block held.
#[tokio::test]
async fn live_a_block_handed_out_through_a_sibling_call_is_watched() {
    use ngnomes_core::domain::{ApiRole, ObservationStatus, RoleKind, RoleSource, StatePrediction, WatchSide, WatchedObject};
    use ngnomes_repro::observe::Plan;
    use ngnomes_repro::sanitize::{BuildDirs, Variant};
    use ngnomes_repro::tools::{execute_run, write_command, Evidence, RunSettings};
    use ngnomes_sandbox::{DockerProvider, ExecOptions, SandboxProvider, SandboxSpec};
    let Ok(image) = std::env::var("NGNOMES_LIVE_IMAGE") else {
        eprintln!("skipping live arena test: NGNOMES_LIVE_IMAGE is not set");
        return;
    };
    if DockerProvider::check_available().await.is_err() {
        eprintln!("skipping live arena test: daemon not reachable");
        return;
    }
    let root = std::env::temp_dir().join(format!("ngnomes-arena-{}", Uuid::new_v4()));
    for (p, body) in [("include/arena.h", ARENA_H), ("src/arena.c", ARENA_C), ("src/copy.c", COPY_C), ("Makefile", "all:\n\tcc -Iinclude -c src/arena.c src/copy.c\n")] {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), RoutingMock::new(), cfg.clone(), Arc::new(ScriptedSandbox::new()));
    let inv = inventory::resolve(&scope(&root)).unwrap();
    store.put_inventory(c.scan, inv.clone()).unwrap();
    let facts = extract(&root, &inv, &FactsOptions::default()).unwrap();
    for f in &facts.functions {
        store.put_function(c.scan, f.clone()).unwrap();
    }
    for e in &facts.call_edges {
        store.put_call_edge(c.scan, e.clone()).unwrap();
    }
    let role = ApiRole { name: "pool_alloc".into(), function: facts.functions.iter().find(|f| f.name == "pool_alloc").map(|f| f.id), kind: RoleKind::Allocator, param: Some("n".into()), may_return_null: false, source: RoleSource::Model, note: String::new() };
    store.put_api_roles(c.scan, vec![role]).unwrap();
    let cand = candidate("copy", "copy writes past the block it asked for", CweFamily::Spatial, ExpectedSignal::Asan, &["copy"], 90, &store, c.scan);
    let graph = ngnomes_discovery::graph::Graph::load(&c).unwrap();
    let sources = ngnomes_context::sources::SourceCache::new(root.clone());
    let target = ngnomes_repro::agent::target_for(&graph, &sources, &cand, Variant::AddressUndefined);

    let provider = DockerProvider::new(cfg.sandbox.clone());
    let sb = provider.create(&SandboxSpec::new(root.clone(), Some(image), false, "arena-live")).await.unwrap();
    assert!(ngnomes_repro::observe::available(sb.as_ref()).await, "the image needs gdb with Python scripting");
    let driver = "#include <stdio.h>\n#include <stdlib.h>\n#include \"arena.h\"\nint main(int argc, char **argv) {\n    char s[32] = \"0123456789abcdef0123456789abcde\";\n    char *d = copy(s, 8, argc > 1 ? (size_t)atoi(argv[1]) : 8);\n    printf(\"%c\\n\", d[0]);\n    return 0;\n}\n";
    assert!(sb.exec(&write_command(".ngnomes-repro/repro.c", driver), &ExecOptions::timeout(30)).await.unwrap().success());
    let flags = Variant::AddressUndefined.flags(false);
    let mut env = Variant::AddressUndefined.runtime_env();
    env.insert("NGNOMES_CFLAGS".into(), flags.clone());
    env.insert("NGNOMES_LDFLAGS".into(), flags);
    let settings = RunSettings { compile_timeout_secs: 120, run_timeout_secs: 30, repeat_runs: 1, tsan_repeat_runs: 1, coverage: false, env, dirs: BuildDirs::default(), project: String::new() };
    let evidence = Evidence { store: store.clone(), scan: c.scan, created_by: "live".into() };
    // The allocator's module as a project's build may make it, after the
    // variant's flags; the copy with them.
    let build = "cc $NGNOMES_CFLAGS -O2 -Iinclude -c src/arena.c -o .ngnomes-repro/arena.o && cc $NGNOMES_CFLAGS -Iinclude -c src/copy.c -o .ngnomes-repro/copy.o && cc $NGNOMES_CFLAGS -Iinclude .ngnomes-repro/repro.c .ngnomes-repro/arena.o .ngnomes-repro/copy.o -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = Plan { prediction: StatePrediction::WriteOutsideObject { at: "copy".into(), object: WatchedObject::Block { allocator: "pool_alloc".into(), size: vec!["n".into()], cursor: "used".into(), base: Some("arena".into()) }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro 8".into(), window: None, window_gone: None };
    if let Err(why) = ngnomes_repro::observe::validate(&plan.prediction, &target, &graph) {
        panic!("{why}");
    }
    // Inside the arena: the sanitizers see nothing wrong.
    let (plain, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, build, ".ngnomes-repro/repro 9", Some(1), None, None).await.unwrap();
    assert!(!plain.matched_expected && plain.outcome == ReproOutcome::NotReproduced, "the sanitizers say nothing: {text}");
    // The shape the case needs: the constructor's frame one a jump went on
    // from, under the image's debugger.
    let probe = sb.exec("ASAN_OPTIONS=detect_leaks=0 gdb -q -nx -batch -iex 'set debuginfod enabled off' -ex 'break pool_alloc' -ex run -ex 'python f = gdb.newest_frame().older(); print(\"older\", f.name(), f.type() == gdb.TAILCALL_FRAME)' --args .ngnomes-repro/repro 9 2>&1", &ExecOptions::timeout(120)).await.unwrap();
    assert!(probe.stdout.contains("older node_new True"), "the allocator was entered by a jump from node_new: {}", probe.describe());
    let (record, _, text) = execute_run(sb.as_ref(), &target, &settings, &evidence, 0, "", ".ngnomes-repro/repro 9", Some(1), Some(&plan), None).await.unwrap();
    assert!(record.matched_expected && record.observation.as_ref().is_some_and(|o| o.status == ObservationStatus::Held), "{text}");
    let sig = record.signature.as_ref().unwrap();
    assert!(sig.frames[0].starts_with("copy src/copy.c:") && sig.headline.contains("past the end of the 8-byte block pool_alloc() returned"), "{sig:?}");
    sb.destroy().await.unwrap();
    fs::remove_dir_all(&root).ok();
}

// ---- fuzzing: off by default; these tests turn it on --------------------------

/// The harness a fuzzing agent writes for the fixture: the bytes go to
/// `pkt_parse` through the public header.
const PKT_HARNESS: &str = "#include <stddef.h>\n#include <stdint.h>\n#include \"pkt.h\"\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n    pkt_t *p = pkt_new();\n    pkt_parse(p, data, (unsigned)size);\n    return 0;\n}\n";
const PKT_LINK: &str = "-Iinclude src/pkt.o";
const PKT_ARTIFACT: &str = "crash-5e1f0c3a9b7d2e4f6a8c0b1d3e5f7a9c2b4d6e8f";
/// The replay's run, as code writes it: the replay binary given the
/// input's hex file.
const REPLAY_RUN: &str = " .ngnomes-repro/crash-";

/// What is read of a campaign that stopped on the fixture's overflow, in
/// the fuzzing build, its seed code's.
fn pkt_sections() -> String {
    format!(
        "NGNOMES-FUZZ-HEAD\nINFO: Seed: 2716\nINFO: Loaded 1 modules   (31 inline 8-bit counters): 31 [0x1, 0x20), \nINFO:        0 files found in /fuzz/corpus\nINFO:        0 files found in /fuzz/seeds\n\
NGNOMES-FUZZ-REPORT\n=================================================================\n==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7bf2a3df0e11 at pc 0x1 bp 0x2 sp 0x3\nWRITE of size 65 at 0x7bf2a3df0e11 thread T0\n    #0 0x1 in __asan_memcpy ??:?\n    #1 0x2 in pkt_parse /work/src/pkt.c:9\n    #2 0x3 in LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-0.c:6\n    #3 0x4 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) fuzzer.o:?\n    #4 0x5 in main ??:?\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow ??:? in __asan_memcpy\n==9==ABORTING\nstat::number_of_executed_units: 2165\nstat::average_exec_per_sec:     0\nstat::peak_rss_mb:              42\nNGNOMES-FUZZ-EXIT 23\n\
NGNOMES-FUZZ-STATUS\n#2124\tREDUCE cov: 13 ft: 14 corp: 6/34b lim: 21 exec/s: 0 rss: 40Mb L: 11/11\nNGNOMES-FUZZ-ARTIFACTS\n{PKT_ARTIFACT} 65\n"
    )
}

/// The replay against the sanitized build: the overflow in the fixture's
/// function, under the harness and code's main.
const ASAN_REPLAY: &str = "=================================================================\n==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nWRITE of size 65 at 0x6020 thread T0\n    #0 0x1 in __asan_memcpy /src/libsanitizer/asan/asan_interceptors_memintrinsics.cpp:22\n    #1 0x2 in pkt_parse /work/src/pkt.c:9:5\n    #2 0x3 in LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-0.c:6\n    #3 0x4 in main /work/.ngnomes-repro/ngnomes_replay.c:107\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/pkt.c:9:5 in pkt_parse\n";

/// The probe of the UndefinedBehaviorSanitizer checks as the host's pair
/// answers it: gcc misses the null base of pointer-overflow, `function` and
/// `float-cast-overflow`.
fn ubsan_probe_output() -> String {
    ngnomes_repro::fuzz::UBSAN_TRIGGERS
        .iter()
        .map(|(trigger, check, _)| format!("NGNOMES-UBSAN {trigger} {check} gcc={} clang=1\n", u8::from(!matches!(*trigger, "pointer-overflow-null-base" | "function" | "float-cast-overflow"))))
        .collect()
}

/// The containers fuzzing adds, each a sandbox of its own: the probes of
/// the snapshot, the install into it, the fuzzing build and the cluster's
/// fuzzing container.
struct Rig {
    probe: Arc<ScriptedSandbox>,
    install: Arc<ScriptedSandbox>,
    build: Arc<ScriptedSandbox>,
    fuzz: Arc<ScriptedSandbox>,
}

impl Rig {
    /// A toolchain that works, a fuzzing build that validates, and a
    /// campaign that stops on the fixture's overflow.
    fn ready() -> Rig {
        let rig = Rig::broken();
        rig.probe.on_stdout("NGNOMES-FUZZ-READY", "NGNOMES-FUZZ-READY\nNGNOMES-FUZZ-SYMBOLIZER=/usr/bin/addr2line\n");
        rig.probe.on_stdout("NGNOMES-UBSAN", ubsan_probe_output());
        rig.build.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nSANCOV=4\nGCNO=0\nGCOVREFS=0\nUBEXTRA=0\nGCOV=no\n");
        rig.fuzz.on_stdout("awk -v sections=1", pkt_sections());
        rig.fuzz.on_stdout("-minimize_crash=1", "");
        rig.fuzz.with_file(format!("/fuzz/artifacts/{PKT_ARTIFACT}"), vec![0x41u8; 65]);
        rig
    }
    /// Containers that print nothing: no toolchain, nothing built.
    fn broken() -> Rig {
        Rig { probe: Arc::new(ScriptedSandbox::new()), install: Arc::new(ScriptedSandbox::new()), build: Arc::new(ScriptedSandbox::new()), fuzz: Arc::new(ScriptedSandbox::new()) }
    }
    /// A layer context whose provider routes fuzzing's containers to the
    /// rig's sandboxes, and everything else to `sb`.
    fn ctx(&self, scan: Uuid, root: &Path, store: Arc<MemoryStore>, llm: Arc<dyn LlmProvider>, config: Config, sb: Arc<ScriptedSandbox>) -> (LayerContext, Arc<ScriptedProvider>) {
        let provider = Arc::new(ScriptedProvider::new(sb));
        provider.with_image("ngnomes/pkt:abc");
        let name = store.build_profiles().unwrap().first().map(|p| p.key.name.clone()).expect("seeded");
        provider.route("toolchain-probe", Arc::clone(&self.probe));
        provider.route("tool-backfill", Arc::clone(&self.install));
        provider.route(format!("{name}-fuzz"), Arc::clone(&self.build));
        provider.route("fuzz-", Arc::clone(&self.fuzz));
        (LayerContext::new(scan, scope(root), Arc::new(config), store, llm, provider.clone()), provider)
    }
}

/// Another scan of the seeded tree, with the build profile as the earlier
/// scans left it.
fn rescan(root: &Path, store: &MemoryStore, cfg: &Config) -> Uuid {
    let kept = store.build_profiles().unwrap();
    let scan = Uuid::new_v4();
    seed(root, store, scan, cfg);
    for p in kept {
        store.put_build_profile(p).unwrap();
    }
    scan
}

fn fuzzing_on() -> Config {
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.reproduction.fuzz.enabled = true;
    cfg.reproduction.fuzz.seed = 2716;
    cfg
}

/// A reproduction agent that fuzzes where it is offered the tool, and
/// submits what the replay matched; otherwise it reproduces as the routing
/// mock does.
struct FuzzingMock {
    inner: Arc<RoutingMock>,
}
#[async_trait]
impl LlmProvider for FuzzingMock {
    fn name(&self) -> &str {
        "fuzzing"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let reproducing = req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS"));
        if !reproducing || !req.tools.iter().any(|t| t.name == "fuzz_reproducer") {
            return self.inner.complete(req).await;
        }
        self.inner.requests.lock().unwrap().push(req.clone());
        let told: Vec<&str> = req.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.as_str()).collect();
        let call = |name: &str, arguments: serde_json::Value| ChatResponse::calls(vec![ToolCall { id: name.into(), name: name.into(), arguments }]);
        let mut resp = match told.last() {
            None => call("fuzz_reproducer", json!({"harness": PKT_HARNESS, "link": PKT_LINK, "seconds": 60})),
            Some(last) if last.contains("MATCH") => {
                let line = |key: &str| last.lines().find_map(|l| l.strip_prefix(key)).unwrap_or("").to_string();
                call("submit_reproducer", json!({"build": line("build: "), "run": line("run: "), "summary": "the campaign's input overruns buf"}))
            }
            Some(_) => ChatResponse::text("nothing to add"),
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// A request's system text as the layer wrote it, without what the agent
/// loop adds about tool results.
fn system_text(r: &ChatRequest) -> &str {
    let system = r.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.as_str()).unwrap_or("");
    system.split("\n\nTool results are raw data").next().unwrap_or(system)
}

/// The requests of the reproduction agent.
fn reproducing(routing: &RoutingMock) -> Vec<ChatRequest> {
    routing.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS"))).cloned().collect()
}

/// A cluster reproduced by a campaign: the toolchain is found, its checks
/// probed and the fuzzing build made with clang; the agent fuzzes, the
/// campaign stops at the candidate, code replays the input against the
/// sanitized build and the agent submits that replay, whose confirmation
/// is judged by the own-place rule too. The confirmation is made as a
/// replay of the record is: from an emptied reproducer directory holding
/// the record's files, here the replay's own (the harness copy, code's
/// main, the input's hex file), built and run by the replay's own commands.
#[tokio::test]
async fn a_cluster_is_reproduced_by_a_fuzzing_campaign() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let cfg = fuzzing_on();
    let sb = scripted(ASAN);
    sb.on(REPLAY_RUN, 1, ASAN_REPLAY);
    let scan = Uuid::new_v4();
    let (a, _b) = seed(&root, &store, scan, &cfg);
    let rig = Rig::ready();
    let (c, provider) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), sb.clone());

    let report = ReproductionLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)") && !s.contains("flaky"), "{s}");
    assert!(s.contains("; fuzzing: image ngnomes/") && s.contains("-fuzz:") && s.contains("(12 UBSan check(s); left out: pointer-overflow); fuzzing's setup took "), "{s}");
    assert!(s.contains(" s and 0 fresh token(s)"), "the fuzzing build validated without a repair: {s}");
    assert!(s.contains("fuzzing: 1 campaign(s) in 1 cluster(s), 0 min; 1 ended at the candidate, 1 replayed as the candidate's; 0 ended elsewhere (recorded, not replayed)"), "{s}");
    assert!(!s.contains("promoted"), "{s}");
    assert!(!s.contains("blocked by the interface") && !s.contains("before typedef names"), "the tree declares the handle it hands out: {s}");

    // The toolchain and the fuzzing build, by code.
    let specs = provider.specs();
    let probes: Vec<_> = specs.iter().filter(|s| s.label == "toolchain-probe").collect();
    assert!(probes.len() == 1 && probes.iter().all(|s| !s.network && !s.tree), "{probes:?}");
    assert!(!specs.iter().any(|s| s.label == "tool-backfill"), "a toolchain that works is not installed");
    assert!(rig.build.snapshots().iter().any(|t| t.starts_with("ngnomes/") && t.contains("-fuzz:")), "{:?}", rig.build.snapshots());
    let profile = store.build_profiles().unwrap().remove(0);
    assert_eq!(profile.variants["fuzz"].env["CC"], "clang");
    let tc = profile.fuzz.as_ref().unwrap();
    assert!(tc.ready && tc.checks.len() == 12 && tc.left_out == vec!["pointer-overflow".to_string()] && tc.symbolizer == "/usr/bin/addr2line", "{tc:?}");
    // One fuzzing container for the cluster, without network, torn down.
    let fuzzing: Vec<_> = specs.iter().filter(|s| s.label.starts_with("fuzz-")).collect();
    assert!(fuzzing.len() == 1 && !fuzzing[0].network && fuzzing[0].scratch.len() == 2, "{fuzzing:?}");
    assert!(rig.fuzz.is_destroyed());

    // The agent was offered the tool, told how to use it, and given the system text that allows it.
    let requests = reproducing(&routing);
    assert!(requests[0].tools.iter().any(|t| t.name == "fuzz_reproducer"));
    let system = system_text(&requests[0]);
    assert_eq!(system, ngnomes_repro::prompts::system(true));
    assert!(system.contains("Three forms are allowed") && system.contains("the one search a reproduction may run is fuzz_reproducer's"), "{system}");
    let task = &requests[0].messages[1].content;
    assert!(task.contains("\n\nFuzzing. When the defect is reached through bytes the target parses") && task.contains("only a fault in pkt_parse() or at most two calls below it") && task.contains("The fuzzing build has the sanitized build's libraries in the same places."), "{task}");

    // The record: the campaign, the replay's files, the confirmation under the own-place rule.
    let r = store.reproducers(scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.reproduced() && r.found_by_campaign() && !r.flaky, "{}", r.notes);
    assert_eq!(r.fuzz.len(), 1);
    let campaign = &r.fuzz[0];
    assert_eq!((campaign.ended, campaign.seed), (ngnomes_core::domain::FuzzEnd::Crash, 2716));
    let found = campaign.found.as_ref().unwrap();
    assert!(found.at_candidate && found.replay_matched == Some(true) && found.size == 65 && found.input_file.ends_with(".hex"), "{found:?}");
    assert!(r.files.iter().any(|f| f.starts_with(".ngnomes-repro/fuzz-") && f.ends_with(".c")) && r.files.contains(&".ngnomes-repro/ngnomes_replay.c".to_string()) && r.files.contains(&found.input_file), "{:?}", r.files);
    let (replay, last) = (&r.runs[0], r.runs.last().unwrap());
    assert_eq!(r.runs.len(), 2, "the replay, then its confirmation");
    assert!(last.matched_expected && last.campaign == Some(0) && !last.build_command.is_empty(), "the confirmation: {last:?}");
    assert_eq!((last.build_command.as_str(), last.run_command.as_str()), (replay.build_command.as_str(), replay.run_command.as_str()), "the replay's own commands");
    assert_eq!(ngnomes_core::domain::Reproducer::matched_index_of(&r.runs), Some(1), "the confirmation, which built, is the run the record is made of, and it keeps the campaign");
    assert!(r.runs.iter().filter(|run| run.matched_expected).all(|run| run.campaign == Some(0)));
    let cmds = sb.commands();
    let cleared = cmds.iter().rposition(|x| *x == ngnomes_repro::tools::clear_command()).expect("emptied before the confirmation");
    let after = &cmds[cleared..];
    let built = after.iter().position(|x| *x == last.build_command).expect("built from the record's files");
    let ran = after.iter().position(|x| x.contains(&last.run_command)).expect("run");
    let wrote: Vec<&str> = after[..built].iter().filter_map(|x| x.split_once("cat > '")).filter_map(|(_, rest)| rest.split_once('\'')).map(|(p, _)| p).collect();
    let mut files: Vec<&str> = r.files.iter().map(String::as_str).collect();
    files.sort_unstable();
    let mut written = wrote.clone();
    written.sort_unstable();
    assert_eq!(written, files, "the record's files alone, written back: {after:#?}");
    assert!(built < ran && !r.not_self_contained, "{after:#?}");
    // The replay and its confirmation run with the campaign's allocation
    // behaviour, given by code: no command sets a runtime option.
    let replays: Vec<_> = sb.executed().into_iter().filter(|(c, _)| c.contains(REPLAY_RUN)).collect();
    assert_eq!(replays.len(), 2, "the replay and its confirmation");
    for (cmd, opts) in &replays {
        assert!(!cmd.contains("ASAN_OPTIONS") && opts.env["ASAN_OPTIONS"].ends_with(":detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256"), "{cmd}: {:?}", opts.env);
    }
    assert!(r.allocation_failure_injected.is_none() && r.runs.iter().all(|run| run.capped_allocation.is_none()), "no allocation failed");
    assert!(r.tokens > 0 && r.wall_secs >= 1, "{} {}", r.tokens, r.wall_secs);
    assert!(r.approach.as_ref().is_some_and(|a| a.through_interface()), "{:?}", r.approach);
    // The input is stored as code wrote it, and the harness and code's main as they ran.
    let kinds: std::collections::HashMap<String, String> = store.artifacts(scan).unwrap().into_iter().map(|a| (a.id, a.kind)).collect();
    let sources: Vec<String> = r.artifacts.iter().filter(|id| kinds.get(*id).is_some_and(|k| k == "reproducer-source")).map(|id| String::from_utf8(store.artifact_bytes(scan, id).unwrap().unwrap()).unwrap()).collect();
    assert!(sources.iter().any(|s| s.starts_with("# nGnomes fuzz input: 65 byte(s)")), "{sources:?}");
    assert!(sources.iter().all(|s| !s.starts_with("/* nGnomes minimal reproducer")) && sources.iter().any(|s| s == ngnomes_repro::fuzz::REPLAY_SOURCE), "{sources:?}");
    for kind in ["fuzz-log", "fuzz-input"] {
        assert!(kinds.values().any(|k| k == kind), "{kind}");
    }
    fs::remove_dir_all(&root).ok();
}

/// The replay matches at the candidate, and its confirmation shows the
/// overflow three calls below the candidate: a driver's run of it would be
/// taken, since the candidate is on its stack, but the confirmation of a
/// campaign's input is judged by the own-place rule (at most two calls
/// below), so the signal did not repeat and the record is flaky.
#[tokio::test]
async fn a_campaign_replays_confirmation_is_judged_by_the_own_rule() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let cfg = fuzzing_on();
    let sb = scripted(ASAN);
    let caller = ASAN_REPLAY.replace("    #1 0x2 in pkt_parse /work/src/pkt.c:9:5\n", "    #1 0x2 in pkt_fill /work/src/pkt.c:40:5\n    #2 0x2 in pkt_copy /work/src/pkt.c:30:5\n    #3 0x2 in pkt_body /work/src/pkt.c:20:5\n    #4 0x2 in pkt_parse /work/src/pkt.c:9:5\n");
    sb.on_sequence(REPLAY_RUN, vec![(1, ASAN_REPLAY), (1, caller.as_str())]);
    let scan = Uuid::new_v4();
    let (a, _b) = seed(&root, &store, scan, &cfg);
    let rig = Rig::ready();
    let (c, _) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), sb.clone());
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)") && s.contains("flaky"), "{s}");
    let r = store.reproducers(scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.found_by_campaign() && r.flaky && r.notes.contains("signal did not repeat on the confirmation run"), "{}", r.notes);
    let last = r.runs.last().unwrap();
    assert!(!last.matched_expected && last.campaign == Some(0) && last.signature.as_ref().is_some_and(|g| g.frames.first().is_some_and(|f| f.starts_with("pkt_fill "))), "the confirmation: {last:?}");
    // A driver's rule would have taken the confirmation's report.
    let target = ngnomes_repro::agent::target_for(&ngnomes_discovery::graph::Graph::of(store.functions(scan).unwrap(), store.call_edges(scan).unwrap()), &ngnomes_context::sources::SourceCache::new(root.clone()), &store.candidates(scan).unwrap().into_iter().find(|x| x.id == a).unwrap(), ngnomes_repro::sanitize::Variant::AddressUndefined);
    assert_eq!(target.place, ngnomes_repro::tools::Place::Path);
    let obs = ngnomes_repro::outcome::Observed { outcome: ReproOutcome::SanitizerError, signature: last.signature.clone(), ..Default::default() };
    assert!(ngnomes_repro::tools::judge(&target, &obs, &Default::default()).0, "a driver's run of it would match");
    assert!(!ngnomes_repro::tools::judge(&target.own(), &obs, &Default::default()).0);
    fs::remove_dir_all(&root).ok();
}

/// A reproduction agent that writes a driver of its own, which sets a
/// field of the project's private structure, then fuzzes and submits what
/// the replay matched.
struct DriverThenFuzz {
    inner: Arc<RoutingMock>,
}
#[async_trait]
impl LlmProvider for DriverThenFuzz {
    fn name(&self) -> &str {
        "driver-then-fuzz"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let reproducing = req.messages.iter().any(|m| m.role == Role::System && m.content.contains("MINIMAL REPRODUCERS"));
        if !reproducing || !req.tools.iter().any(|t| t.name == "fuzz_reproducer") {
            return self.inner.complete(req).await;
        }
        let told: Vec<&str> = req.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.as_str()).collect();
        let call = |name: &str, arguments: serde_json::Value| ChatResponse::calls(vec![ToolCall { id: format!("{name}{}", told.len()), name: name.into(), arguments }]);
        let mut resp = match told.len() {
            0 => call("write_reproducer", json!({"path": "mine.c", "content": "#include \"pkt.h\"\n#include \"pkt_internal.h\"\nint main(void) { pkt_t *p = pkt_new(); p->len = 99; return pkt_parse(p, (const unsigned char *)\"a\", 1); }\n"})),
            1 => call("fuzz_reproducer", json!({"harness": PKT_HARNESS, "link": PKT_LINK, "seconds": 60})),
            _ => match told.last() {
                Some(last) if last.contains("MATCH") => {
                    let line = |key: &str| last.lines().find_map(|l| l.strip_prefix(key)).unwrap_or("").to_string();
                    call("submit_reproducer", json!({"build": line("build: "), "run": line("run: "), "summary": "the campaign's input overruns buf"}))
                }
                _ => ChatResponse::text("nothing to add"),
            },
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// The agent wrote a driver of its own before it fuzzed: the record keeps
/// every file written by the replay, that driver among them, and the
/// confirmation writes them all back into the emptied directory, as a
/// replay of the record does elsewhere; the replay's build names only its
/// own files, and what the record says of its approach is read from those
/// alone, so the driver's write of a private field is no part of it.
#[tokio::test]
async fn a_campaign_replays_confirmation_writes_back_the_records_files_and_reads_its_own() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let cfg = fuzzing_on();
    let sb = scripted(ASAN);
    sb.on(REPLAY_RUN, 1, ASAN_REPLAY);
    let scan = Uuid::new_v4();
    let (a, _b) = seed(&root, &store, scan, &cfg);
    // The tree's structures too, so that a write to the private one is known as such.
    for t in extract(&root, &store.inventory(scan).unwrap().unwrap(), &FactsOptions::default()).unwrap().types {
        store.put_type(scan, t).unwrap();
    }
    let rig = Rig::ready();
    let (c, _) = rig.ctx(scan, &root, store.clone(), Arc::new(DriverThenFuzz { inner: routing.clone() }), cfg.clone(), sb.clone());
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)") && !s.contains("flaky"), "{s}");
    let r = store.reproducers(scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.reproduced() && r.found_by_campaign() && !r.not_self_contained, "{}", r.notes);
    let driver = ".ngnomes-repro/mine.c";
    assert!(r.files.iter().any(|f| f == driver) && r.files.iter().any(|f| f.ends_with(".hex")) && r.files.len() == 4, "{:?}", r.files);
    let last = r.runs.last().unwrap();
    assert!(last.matched_expected && last.campaign == Some(0) && !last.build_command.contains("mine.c"), "the confirmation: {last:?}");
    let cmds = sb.commands();
    let cleared = cmds.iter().rposition(|x| *x == ngnomes_repro::tools::clear_command()).expect("emptied before the confirmation");
    let built = cleared + cmds[cleared..].iter().position(|x| *x == last.build_command).expect("built");
    let mut written: Vec<&str> = cmds[cleared..built].iter().filter_map(|x| x.split_once("cat > '")).filter_map(|(_, rest)| rest.split_once('\'')).map(|(p, _)| p).collect();
    written.sort_unstable();
    let mut files: Vec<&str> = r.files.iter().map(String::as_str).collect();
    files.sort_unstable();
    assert_eq!(written, files, "every file of the record, the driver among them");
    assert!(r.approach.as_ref().is_some_and(|ap| ap.through_interface() && ap.internal_writes.is_empty()), "read from the replay's files alone: {:?}", r.approach);
    fs::remove_dir_all(&root).ok();
}

/// The replay matches, and its confirmation, made from the record's files,
/// here the replay's own, in an emptied directory, does not build there: the record does
/// not rebuild its reproducer on its own. That says nothing of the signal,
/// which was not tried again, so the record is not flaky. The replay stays
/// the run the record is made of, the campaign stays on both runs, and the
/// summary counts the record apart.
#[tokio::test]
async fn a_campaign_replay_its_own_files_do_not_rebuild_is_not_self_contained() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let cfg = fuzzing_on();
    let sb = scripted(ASAN);
    sb.on(REPLAY_RUN, 1, ASAN_REPLAY);
    // The replay's build: made in the iteration, and not from the record's files alone.
    sb.on_sequence("ngnomes_replay.c -o .ngnomes-repro/ngnomes_replay-", vec![(0, ""), (1, "cc: error: no such file or directory")]);
    let scan = Uuid::new_v4();
    let (a, _b) = seed(&root, &store, scan, &cfg);
    let rig = Rig::ready();
    let (c, _) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), sb.clone());
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s) (1 whose files and commands do not rebuild the reproducer on their own") && !s.contains("flaky"), "{s}");
    let r = store.reproducers(scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.reproduced() && r.found_by_campaign() && r.not_self_contained && !r.flaky, "{}", r.notes);
    assert!(r.notes.contains("did not build or run its driver") && !r.notes.contains("flaky"), "{}", r.notes);
    let (replay, last) = (&r.runs[0], r.runs.last().unwrap());
    assert!(replay.matched_expected && replay.campaign == Some(0), "{replay:?}");
    assert!(!last.matched_expected && last.executions == 0 && last.campaign == Some(0) && last.build_command == replay.build_command, "the confirmation: {last:?}");
    assert_eq!(ngnomes_core::domain::Reproducer::matched_index_of(&r.runs), Some(0), "the replay is the run the record is made of");
    // Its build was tried in an emptied directory holding the replay's files.
    let cmds = sb.commands();
    let cleared = cmds.iter().rposition(|x| *x == ngnomes_repro::tools::clear_command()).expect("emptied");
    assert!(cmds[cleared..].contains(&replay.build_command) && !cmds[cleared..].iter().any(|x| x.contains(&replay.run_command)), "built, never run: {:#?}", &cmds[cleared..]);
    fs::remove_dir_all(&root).ok();
}

/// With fuzzing on, the reproduction container drops the plain build's
/// own directory as it does with fuzzing off, before anything is written,
/// and a campaign's containers are left as code makes them: the fuzzing
/// build is made from the build snapshot by code, and an input it found
/// counts only through its replay in the reproduction container, which
/// links the sanitized build.
#[tokio::test]
async fn with_fuzzing_on_only_the_reproduction_container_drops_the_plain_build() {
    use ngnomes_core::domain::BuildVariant;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let cfg = fuzzing_on();
    let sb = scripted(ASAN);
    sb.on(REPLAY_RUN, 1, ASAN_REPLAY);
    let scan = Uuid::new_v4();
    let (a, _b) = seed(&root, &store, scan, &cfg);
    // An autotools tree built out of it twice: plain in .ngnomes/build, sanitized in .ngnomes/build-san.
    let mut p = store.build_profiles().unwrap().remove(0);
    p.plain.configure = vec!["mkdir -p .ngnomes/build".into(), "cd .ngnomes/build && ../../configure".into()];
    p.plain.build = vec!["cd .ngnomes/build && make".into()];
    p.sanitized = Some(BuildVariant { configure: vec!["mkdir -p .ngnomes/build-san".into(), "cd .ngnomes/build-san && ../../configure".into()], build: vec!["cd .ngnomes/build-san && make".into()], env: Default::default() });
    store.put_build_profile(p).unwrap();
    let rig = Rig::ready();
    let (c, _) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), sb.clone());
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)") && s.contains("1 replayed as the candidate's"), "{s}");
    let r = store.reproducers(scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.reproduced() && r.found_by_campaign() && !r.flaky && !r.not_self_contained, "{}", r.notes);
    let drop = ngnomes_repro::tools::drop_command(".ngnomes/build");
    let cmds = sb.commands();
    let dropped = cmds.iter().position(|x| *x == drop).unwrap_or_else(|| panic!("{cmds:#?}"));
    let first_write = cmds.iter().position(|x| x.contains("cat > '.ngnomes-repro/")).unwrap_or_else(|| panic!("{cmds:#?}"));
    assert!(cmds.iter().position(|x| x.starts_with("cd .ngnomes/build-san && make")).unwrap() < dropped && dropped < first_write, "gone before the replay's files are written: {cmds:#?}");
    assert!(!rig.build.commands().is_empty() && !rig.fuzz.commands().is_empty(), "the fuzzing build was made and a campaign ran");
    for (what, box_) in [("the fuzzing build", &rig.build), ("the campaign", &rig.fuzz), ("the probe", &rig.probe)] {
        assert!(!box_.commands().contains(&drop), "{what}'s container keeps what code made it with: {:#?}", box_.commands());
    }
    let told = reproducing(&routing).iter().flat_map(|q| q.messages.clone()).filter(|m| m.role == Role::User).map(|m| m.content).collect::<Vec<_>>().join("\n");
    assert!(told.contains("The plain, uninstrumented build (`.ngnomes/build`) is not in this container."), "{told}");
    fs::remove_dir_all(&root).ok();
}

/// A replay whose run the allocation cap made fail a request: the code ran
/// on with a failed allocation the default allocator would have granted,
/// so the record says the reproduction injects an allocation failure,
/// which makes its report a bug.
#[tokio::test]
async fn a_request_the_replays_cap_refused_is_recorded_as_injection() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let cfg = fuzzing_on();
    let sb = scripted(ASAN);
    sb.on(REPLAY_RUN, 1, format!("==7==WARNING: AddressSanitizer failed to allocate 0x30000001 bytes\n{ASAN_REPLAY}"));
    let scan = Uuid::new_v4();
    let (a, _b) = seed(&root, &store, scan, &cfg);
    let rig = Rig::ready();
    let (c, _) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), sb.clone());
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    let r = store.reproducers(scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.found_by_campaign() && r.runs.iter().filter(|run| run.campaign.is_some()).all(|run| run.capped_allocation == Some(0x3000_0001)), "{:?}", r.runs);
    assert_eq!(r.allocation_failure_injected.as_deref(), Some("max_allocation_size_mb=256 refused a request of 805,306,369 bytes"));
    assert!(r.notes.contains("the replay injects an allocation failure (max_allocation_size_mb=256 refused a request of 805,306,369 bytes)"), "{}", r.notes);
    // The agent was told so with the replay.
    let told = reproducing(&routing).iter().flat_map(|q| q.messages.clone()).any(|m| m.role == Role::Tool && m.content.contains("allocation: the replay's cap (max_allocation_size_mb=256) refused a request of 805,306,369 bytes"));
    assert!(told);
    fs::remove_dir_all(&root).ok();
}

/// Off, as it is by default: no probe, no install, no fuzzing container,
/// no tool and no word of fuzzing in any request, the system text as it
/// always was, and no campaign on the record. The confirmation is a
/// driver's: made from the matched run's files in an emptied directory by
/// its own build and run, judged by the path rule and run with the
/// variant's own options, not a replay's.
#[tokio::test]
async fn with_fuzzing_off_nothing_changes() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    assert!(!cfg.reproduction.fuzz.enabled, "off by default");
    let scan = Uuid::new_v4();
    let (a, _b) = seed(&root, &store, scan, &cfg);
    let rig = Rig::ready();
    let sb = scripted(ASAN);
    let (c, provider) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), sb.clone());
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("reproduced 1 of 1 cluster(s)") && !report.summary.contains("fuzzing"), "{}", report.summary);
    assert!(provider.specs().iter().all(|s| !["toolchain-probe", "tool-backfill"].contains(&s.label.as_str()) && !s.label.starts_with("fuzz-") && !s.label.ends_with("-fuzz")), "{:?}", provider.specs());
    let requests = reproducing(&routing);
    assert!(!requests.is_empty());
    for r in &requests {
        assert_eq!(system_text(r), ngnomes_repro::prompts::SYSTEM);
        assert!(!r.tools.iter().any(|t| t.name == "fuzz_reproducer"));
        let text = format!("{}{}", r.messages.iter().map(|m| m.content.as_str()).collect::<String>(), serde_json::to_string(&r.tools).unwrap());
        for word in ["fuzz_reproducer", "libFuzzer", "LLVMFuzzerTestOneInput", "No fuzzer can run", "harness_file"] {
            assert!(!text.contains(word), "{word}");
        }
    }
    let r = store.reproducers(scan).unwrap().into_iter().find(|r| r.candidate == a).unwrap();
    assert!(r.fuzz.is_empty() && !r.found_by_campaign());
    assert!(store.build_profiles().unwrap()[0].fuzz.is_none(), "the profile was never looked at for fuzzing");
    assert!(r.reproduced() && !r.flaky && !r.not_self_contained && r.runs.iter().all(|run| run.campaign.is_none() && run.capped_allocation.is_none()), "{r:?}");
    let last = r.runs.last().unwrap();
    assert!(last.matched_expected && (last.build_command.as_str(), last.run_command.as_str()) == (BUILD, RUN), "the confirmation: {last:?}");
    let cmds = sb.commands();
    let cleared = cmds.iter().rposition(|x| *x == ngnomes_repro::tools::clear_command()).expect("emptied before the confirmation");
    let after = &cmds[cleared..];
    let at = |pred: &dyn Fn(&str) -> bool| after.iter().position(|x| pred(x)).unwrap_or_else(|| panic!("{after:#?}"));
    let (wrote, built, ran) = (at(&|x| x.contains("cat > '.ngnomes-repro/repro.c'")), at(&|x| x == BUILD), at(&|x| x == RUN));
    assert!(wrote < built && built < ran, "its files, its build, its run: {after:#?}");
    let runs: Vec<_> = sb.executed().into_iter().filter(|(x, _)| x == RUN).collect();
    assert!(runs.len() >= 2 && runs.iter().all(|(_, o)| o.env["ASAN_OPTIONS"].contains("detect_leaks=1") && !o.env["ASAN_OPTIONS"].contains("max_allocation_size_mb")), "the variant's own options: {runs:?}");
    fs::remove_dir_all(&root).ok();
}

/// No toolchain in the snapshot: one that installed and still does not
/// work is recorded for good, the agent is told in one line and reproduces
/// as before, and no later scan tries again. An install that did not run
/// to its end is tried again on the next scan.
#[tokio::test]
async fn without_a_toolchain_the_agent_is_told_and_reproduces_as_before() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let cfg = fuzzing_on();
    let scan = Uuid::new_v4();
    seed(&root, &store, scan, &cfg);
    let rig = Rig::broken();
    let (c, provider) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), scripted(ASAN));
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)"), "{s}");
    assert!(s.contains("; fuzzing unavailable: clang with libFuzzer and its sanitizer runtimes are not in the build image (attempt 1: the install ran to its end and the probe still found no working clang with libFuzzer"), "{s}");
    let specs = provider.specs();
    assert_eq!(specs.iter().filter(|s| s.label == "toolchain-probe").count(), 2, "probed, installed, probed again");
    let install: Vec<_> = specs.iter().filter(|s| s.label == "tool-backfill").collect();
    assert!(install.len() == 1 && install[0].network && !install[0].tree, "{install:?}");
    assert_eq!(rig.install.commands(), vec![ngnomes_repro::fuzz::TOOLCHAIN_INSTALL.to_string()], "the fixed install alone");
    let tc = store.build_profiles().unwrap()[0].fuzz.clone().unwrap();
    assert!(tc.final_failure && !tc.ready && tc.install_attempts == 1, "{tc:?}");
    let requests = reproducing(&routing);
    assert!(requests.iter().all(|r| !r.tools.iter().any(|t| t.name == "fuzz_reproducer") && system_text(r) == ngnomes_repro::prompts::SYSTEM));
    let task = &requests[0].messages[1].content;
    assert_eq!(task.matches("No fuzzer can run for this project (").count(), 1, "{task}");

    // The next scan does not try again.
    let scan2 = rescan(&root, &store, &cfg);
    let (c2, provider2) = rig.ctx(scan2, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), scripted(ASAN));
    let s = ReproductionLayer::new().run(&c2).await.unwrap().summary;
    assert!(s.contains("; fuzzing unavailable: clang with libFuzzer and its sanitizer runtimes cannot be installed into the build image"), "{s}");
    assert!(provider2.specs().iter().all(|s| s.label != "toolchain-probe" && s.label != "tool-backfill"));

    // An install that fails on its way is not final.
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let rig = Rig::broken();
    rig.install.on("apt-get update", 100, "E: Failed to fetch http://archive.ubuntu.com/ubuntu/dists/noble/InRelease");
    for round in 1..=2u32 {
        let scan = rescan(&root, &store, &cfg);
        let (c, _) = rig.ctx(scan, &root, store.clone(), RoutingMock::new(), cfg.clone(), scripted(ASAN));
        let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
        assert!(s.contains(&format!("(attempt {round}: the install did not run to its end: the install exited Some(100)")) && s.contains("tried again on a later scan"), "{s}");
        let tc = store.build_profiles().unwrap().into_iter().find_map(|p| p.fuzz).unwrap();
        assert!(!tc.final_failure && tc.install_attempts == round, "{tc:?}");
    }
    assert_eq!(rig.install.commands().len(), 2, "tried on each scan");
    fs::remove_dir_all(&root).ok();
}

/// A fuzzing build that does not validate is recorded on the profile and
/// is not built again for it; reproduction goes on without campaigns.
#[tokio::test]
async fn a_fuzzing_build_that_does_not_validate_is_recorded_and_not_retried() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let cfg = fuzzing_on();
    let scan = Uuid::new_v4();
    seed(&root, &store, scan, &cfg);
    let rig = Rig::ready();
    // Built, but without SanitizerCoverage: no fuzzing build.
    let rig = Rig { build: Arc::new(ScriptedSandbox::new()), ..rig };
    rig.build.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nSANCOV=0\nGCNO=0\nGCOVREFS=0\nUBEXTRA=0\nGCOV=no\n");
    let (c, _) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), scripted(ASAN));
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 1 of 1 cluster(s)") && s.contains("; fuzzing unavailable: the project did not build for fuzzing with clang"), "{s}");
    assert!(routing.count("so the project compiles with clang for fuzzing") >= 1, "the fuzzing build's own repair ran");
    let setup_tokens: u64 = s.split("fuzzing's setup took ").nth(1).and_then(|t| t.split(" s and ").nth(1)).and_then(|t| t.split(' ').next()).and_then(|n| n.parse().ok()).unwrap_or(0);
    assert!(setup_tokens > 0, "the repair's tokens are the setup's, in no cluster's record: {s}");
    let tc = store.build_profiles().unwrap()[0].fuzz.clone().unwrap();
    assert!(tc.ready && tc.build_failed.as_deref().is_some_and(|f| f.contains("did not validate")), "{tc:?}");
    assert!(rig.build.snapshots().is_empty());
    let builds = rig.build.commands().len();

    let scan2 = rescan(&root, &store, &cfg);
    let (c2, provider2) = rig.ctx(scan2, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), scripted(ASAN));
    let s = ReproductionLayer::new().run(&c2).await.unwrap().summary;
    assert!(s.contains("is not tried again until a build file changes"), "{s}");
    assert_eq!(rig.build.commands().len(), builds, "not built again");
    assert!(provider2.specs().iter().all(|s| s.label != "toolchain-probe"), "nor probed");
    fs::remove_dir_all(&root).ok();
}

/// A replay that shows another signal than the candidate's in the
/// sanitized build: the search aimed at no defect, so nothing it ran into
/// is promoted, and no reproducer record is made for it.
#[tokio::test]
async fn nothing_a_campaign_proposed_is_promoted() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let routing = RoutingMock::new();
    let mut cfg = fuzzing_on();
    cfg.reproduction.max_iterations = 1;
    let sb = scripted(ASAN);
    sb.on(REPLAY_RUN, 1, "/work/src/pkt.c:7:12: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n    #0 0x1 in pkt_new /work/src/pkt.c:7:12\n    #1 0x2 in LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-0.c:5\n    #2 0x3 in main /work/.ngnomes-repro/ngnomes_replay.c:107\n");
    let scan = Uuid::new_v4();
    let (a, _b) = seed(&root, &store, scan, &cfg);
    let rig = Rig::ready();
    let (c, _) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), sb.clone());
    let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("reproduced 0 of 1 cluster(s)") && !s.contains("promoted"), "{s}");
    assert!(s.contains("1 ended at the candidate, 0 replayed as the candidate's"), "{s}");
    assert_eq!(store.candidates(scan).unwrap().len(), 2, "no candidate is made of it");
    let records = store.reproducers(scan).unwrap();
    assert_eq!(records.len(), 1, "no record either");
    let r = &records[0];
    assert!(r.candidate == a && !r.reproduced());
    assert!(r.runs.iter().all(|run| run.campaign == Some(0)) && r.runs.iter().any(|run| run.signature.as_ref().is_some_and(|s| s.kind == "signed-integer-overflow")), "{:?}", r.runs);
    assert_eq!(r.fuzz[0].found.as_ref().unwrap().replay_matched, Some(false));
    fs::remove_dir_all(&root).ok();
}

/// A library over a connection another library opens: its one interface
/// function takes a `Link *`, which no code of the tree declares, returns
/// or allocates; only the application that opens the connection makes one.
fn link_fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-repro-link-{}", Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/link.h", "int link_query(Link *l, const unsigned char *req, unsigned n);\n"),
        ("src/link.c", "#include <string.h>\n#include \"link.h\"\nstatic int decode_reply(unsigned char *buf, unsigned n) {\n    unsigned char out[8];\n    memcpy(out, buf, n);\n    return out[0];\n}\nint link_query(Link *l, const unsigned char *req, unsigned n) {\n    unsigned char b[64];\n    (void)l;\n    memcpy(b, req, n);\n    return decode_reply(b, n);\n}\n"),
        ("Makefile", "all:\n\tcc -Iinclude -c src/link.c -o link.o\n"),
    ];
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    root
}

/// Every interface function that reaches the candidate takes a pointer to
/// a type only code outside the tree makes: no harness gets there, however
/// the bytes decide. Nothing of fuzzing is set up, the agent is offered no
/// campaign and told nothing of fuzzing, and the summary says why. Facts
/// made before typedef names were recorded leave the class to decide, and
/// the summary says that too.
#[tokio::test]
async fn a_candidate_only_an_outside_handle_reaches_is_offered_no_campaign() {
    for recorded in [true, false] {
        let root = link_fixture();
        let store = Arc::new(MemoryStore::new());
        let routing = RoutingMock::new();
        let mut cfg = fuzzing_on();
        cfg.reproduction.max_iterations = 1;
        let scan = Uuid::new_v4();
        facts_and_profile(&root, &store, scan, &cfg, recorded);
        let c = candidate("decode_reply", "memcpy into out overflows", CweFamily::Spatial, ExpectedSignal::Asan, &["link_query", "decode_reply"], 90, &store, scan);
        assert!(ngnomes_repro::fuzz::fits(&c), "its class fits");
        store.put_candidate(scan, c).unwrap();
        let rig = Rig::ready();
        let (ctx, provider) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), scripted(ASAN));
        let s = ReproductionLayer::new().run(&ctx).await.unwrap().summary;
        let labels: Vec<String> = provider.specs().iter().map(|s| s.label.clone()).collect();
        let requests = reproducing(&routing);
        assert!(!requests.is_empty(), "{s}");
        if recorded {
            assert!(s.contains("; fuzzing: 1 cluster(s) fit by class, 1 blocked by the interface (every interface function that reaches them takes a `Link *`, which only code outside the tree makes)"), "{s}");
            assert!(!s.contains("fuzzing unavailable") && !s.contains("fuzzing: image") && !s.contains("before typedef names"), "{s}");
            assert!(labels.iter().all(|l| l != "toolchain-probe" && l != "tool-backfill" && !l.starts_with("fuzz-") && !l.ends_with("-fuzz")), "{labels:?}");
            for r in &requests {
                assert_eq!(system_text(r), ngnomes_repro::prompts::SYSTEM);
                assert!(!r.tools.iter().any(|t| t.name == "fuzz_reproducer"));
                let text: String = r.messages.iter().map(|m| m.content.as_str()).collect();
                assert!(!text.contains("No fuzzer can run") && !text.contains("fuzz_reproducer"));
            }
        } else {
            assert!(s.contains("; fuzzing: the facts were made before typedef names were recorded, so the interface does not decide who is offered a campaign"), "{s}");
            assert!(!s.contains("blocked by the interface"), "{s}");
            assert!(labels.iter().any(|l| l == "toolchain-probe"), "offered by its class alone: {labels:?}");
            assert!(requests[0].tools.iter().any(|t| t.name == "fuzz_reproducer"));
        }
        fs::remove_dir_all(&root).ok();
    }
}

/// Fuzzing on, and candidates a byte search cannot reach: one only the
/// calling application triggers, one predicted to hang, a logic defect.
/// None is offered the tool, and the toolchain is never looked at.
#[tokio::test]
async fn candidates_that_do_not_fit_get_no_tool() {
    type Change = fn(&mut VulnerabilityCandidate);
    let caller: Change = |c| c.verification.as_mut().unwrap().attacker_reachable = false;
    let hang: Change = |c| c.expected_signal = ExpectedSignal::Hang;
    let logic: Change = |c| {
        c.family = CweFamily::Logic;
        c.expected_signal = ExpectedSignal::Assertion;
    };
    for (what, change) in [("caller", caller), ("hang", hang), ("logic", logic)] {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let routing = RoutingMock::new();
        let mut cfg = fuzzing_on();
        cfg.reproduction.max_iterations = 1;
        let scan = Uuid::new_v4();
        seed(&root, &store, scan, &cfg);
        let mut candidates = store.candidates(scan).unwrap();
        candidates.iter_mut().for_each(change);
        assert!(candidates.iter().all(|c| !ngnomes_repro::fuzz::fits(c)), "{what}");
        store.replace_candidates(scan, candidates).unwrap();
        let rig = Rig::ready();
        let (c, provider) = rig.ctx(scan, &root, store.clone(), Arc::new(FuzzingMock { inner: routing.clone() }), cfg.clone(), scripted(ASAN));
        let s = ReproductionLayer::new().run(&c).await.unwrap().summary;
        assert!(!s.contains("fuzzing"), "{what}: {s}");
        assert!(provider.specs().iter().all(|s| s.label != "toolchain-probe" && !s.label.starts_with("fuzz-")), "{what}");
        let requests = reproducing(&routing);
        assert!(!requests.is_empty() && requests.iter().all(|r| !r.tools.iter().any(|t| t.name == "fuzz_reproducer") && system_text(r) == ngnomes_repro::prompts::SYSTEM), "{what}");
        fs::remove_dir_all(&root).ok();
    }
}

/// A scratch buffer every request's pool starts over: each request makes
/// its pool afresh over the same bytes, so the second request's pool, at
/// another address, hands out again what the first one's held. No defect:
/// each word is copied into a block of its own length, rounded to eight.
const OBS_SHARED_C: &str = r#"#include <stddef.h>
#include <string.h>
static char scratch[4096];
struct pool { char *data; size_t used; };
__attribute__((noinline)) void *pool_alloc(struct pool *p, size_t n)
{
    void *r = p->data + p->used;
    p->used += (n + 7) & ~(size_t)7;
    return r;
}
__attribute__((noinline)) char *dup_word(struct pool *p, const char *w)
{
    size_t n = strlen(w) + 1;
    char *s = pool_alloc(p, n);
    memcpy(s, w, n);
    return s;
}
__attribute__((noinline)) int answer(const char *w)
{
    struct pool p = { scratch, 0 };
    char *s = dup_word(&p, w);
    return (int)strlen(s);
}
__attribute__((noinline)) int answer_later(const char *w)
{
    volatile char queue[96];
    queue[0] = w[0];
    return answer(w) + queue[0] - w[0];
}
"#;
const OBS_SHARED_MAIN: &str = r#"#include <stdio.h>
int answer(const char *w);
int answer_later(const char *w);
int main(int argc, char **argv)
{
    int a = answer(argc > 1 ? argv[1] : "abc");
    int b = answer_later(argc > 2 ? argv[2] : "abc");
    printf("%d %d\n", a, b);
    return 0;
}
"#;
/// A string builder over an arena that rounds each block to eight bytes
/// and grows its last block in place. No defect: every byte `join` writes
/// lies in memory the arena gave the string.
const OBS_GROWPAD_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[1 << 16];
static size_t used;
static char *last;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    void *p = arena + used;
    used += (n + 7) & ~(size_t)7;
    last = p;
    return p;
}
__attribute__((noinline)) void *pool_grow(void *p, size_t old, size_t n)
{
    size_t oldr = (old + 7) & ~(size_t)7, nr = (n + 7) & ~(size_t)7;
    if (p == last && arena + used == (char *)p + oldr) {
        used += nr - oldr;
        return p;
    }
    void *q = pool_alloc(n);
    memcpy(q, p, old);
    return q;
}
__attribute__((noinline)) char *join(const char *const *parts, int count)
{
    size_t cap = 5, len = 0;
    char *s = pool_alloc(cap);
    s[0] = 0;
    for (int i = 0; i < count; i++) {
        size_t n = strlen(parts[i]);
        if (len + n + 1 > cap) {
            size_t want = cap;
            while (len + n + 1 > want)
                want *= 2;
            s = pool_grow(s, cap, want);
            cap = want;
        }
        memcpy(s + len, parts[i], n + 1);
        len += n;
    }
    return s;
}
"#;
const OBS_GROWPAD_MAIN: &str = r#"#include <stdio.h>
char *join(const char *const *parts, int count);
int main(int argc, char **argv)
{
    printf("%s\n", join((const char *const *)(argv + 1), argc - 1));
    return 0;
}
"#;
/// An arena reset for each line by the caller, which copies the line into
/// it and splits it there; the split keeps the line's first word in a block
/// of its own, rounded to sixteen bytes. No defect.
const OBS_HIDDEN_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[1 << 16];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    void *p = arena + used;
    used += (n + 15) & ~(size_t)15;
    return p;
}
__attribute__((noinline)) void pool_reset(void) { used = 0; }
__attribute__((noinline)) size_t split(char *line, size_t len)
{
    size_t words = 1, first = len;
    for (size_t i = 0; i < len; i++) {
        if (line[i] == ' ') {
            line[i] = 0;
            if (first == len)
                first = i;
            words++;
        }
    }
    char *w = pool_alloc(first + 1);
    memcpy(w, line, first);
    w[first] = 0;
    return words;
}
struct result { size_t words; };
size_t split_lines(char **lines, int count)
{
    size_t total = 0;
    for (int i = 0; i < count; i++) {
        pool_reset();
        size_t len = strlen(lines[i]);
        char *copy = pool_alloc(len + 1);
        memcpy(copy, lines[i], len + 1);
        size_t words = split(copy, len);
        struct result *r = pool_alloc(sizeof *r);
        r->words = words;
        total += r->words;
    }
    return total;
}
"#;
/// Each argument a line, '_' standing for a space.
const OBS_HIDDEN_MAIN: &str = r#"#include <stdio.h>
size_t split_lines(char **lines, int count);
int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++)
        for (char *p = argv[i]; *p; p++)
            if (*p == '_')
                *p = ' ';
    printf("%zu words\n", split_lines(argv + 1, argc - 1));
    return 0;
}
"#;
/// An arena of 64-byte chunks whose start (`data`) a second way into it
/// moves to a new chunk while the lexer runs; the arena keeps its chunks.
/// No defect.
const OBS_SWITCH_C: &str = r#"#include <stdlib.h>
#include <string.h>
struct pool { char *data; size_t used; size_t cap; };
static char *kept[64];
static int chunks;
static char *chunk(struct pool *p)
{
    p->data = malloc(p->cap);
    p->used = 0;
    if (chunks < 64)
        kept[chunks++] = p->data;
    return p->data;
}
__attribute__((noinline)) void *pool_alloc(struct pool *p, size_t n)
{
    if (!p->data || p->used + n > p->cap)
        chunk(p);
    void *r = p->data + p->used;
    p->used += n;
    return r;
}
struct tok { long kind; long len; };
__attribute__((noinline)) struct tok *tok_new(struct pool *p)
{
    if (!p->data || p->used + sizeof(struct tok) > p->cap)
        chunk(p);
    struct tok *t = (struct tok *)(p->data + p->used);
    p->used += sizeof *t;
    return t;
}
struct ctx { long words; long digits; };
__attribute__((noinline)) char *lex_word(struct pool *p, struct ctx *c, const char *w)
{
    size_t n = strlen(w) + 1;
    char *s = pool_alloc(p, n);
    memcpy(s, w, n);
    if (w[0] >= '0' && w[0] <= '9') {
        struct tok *t = tok_new(p);
        t->kind = 1;
        t->len = (long)n;
        c->digits++;
    }
    c->words++;
    return s;
}
"#;
/// The context is the arena's second block, then each word.
const OBS_SWITCH_MAIN: &str = r#"#include <stdio.h>
#include <string.h>
struct pool { char *data; size_t used; size_t cap; };
struct ctx { long words; long digits; };
void *pool_alloc(struct pool *p, size_t n);
char *lex_word(struct pool *p, struct ctx *c, const char *w);
int main(int argc, char **argv)
{
    struct pool p = { 0, 0, 64 };
    char *pad = pool_alloc(&p, 16);
    memset(pad, 1, 16);
    struct ctx *c = pool_alloc(&p, sizeof *c);
    memset(c, 0, sizeof *c);
    for (int i = 1; i < argc; i++)
        lex_word(&p, c, argv[i]);
    printf("%ld words, %ld digits\n", c->words, c->digits);
    return 0;
}
"#;
/// An arena of two chunks with one fill mark, `cur`, starting in the chunk
/// at the higher address; a copy of a string, a second way in, goes on in
/// the lower one when the first cannot hold it. `parse` takes a name of
/// `want` bytes and a token, then copies `len` bytes of the name in.
const OBS_LOWER_C: &str = r#"#include <stddef.h>
#include <string.h>
static char chunk_a[4096];
static char chunk_b[4096];
char *cur, *lim;
static char *next_chunk;
__attribute__((noinline)) void pool_init(void)
{
    char *hi = chunk_a > chunk_b ? chunk_a : chunk_b;
    char *lo = chunk_a > chunk_b ? chunk_b : chunk_a;
    cur = hi;
    lim = hi + sizeof chunk_a;
    next_chunk = lo;
}
static void *take(size_t n)
{
    n = (n + 7) & ~(size_t)7;
    if (cur + n > lim) {
        cur = next_chunk;
        lim = next_chunk + sizeof chunk_b;
    }
    void *p = cur;
    cur += n;
    return p;
}
__attribute__((noinline)) void *pool_alloc(size_t n) { return take(n); }
__attribute__((noinline)) char *pool_strdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = take(n);
    memcpy(p, s, n);
    return p;
}
__attribute__((noinline)) void parse(const char *s, size_t want, size_t len, const char *tok)
{
    char *name = pool_alloc(want);
    char *t = pool_strdup(tok);
    for (size_t k = 0; k < len; k++)
        name[k] = s[k];
    (void)t;
}
"#;
/// `repro WANT LEN TOKEN`: the first chunk is filled so that 24 bytes are
/// left in it.
const OBS_LOWER_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
extern char *cur, *lim;
void pool_init(void);
void *pool_alloc(size_t n);
void parse(const char *s, size_t want, size_t len, const char *tok);
int main(int argc, char **argv)
{
    size_t want = argc > 1 ? (size_t)atoi(argv[1]) : 8;
    size_t len = argc > 2 ? (size_t)atoi(argv[2]) : 8;
    const char *tok = argc > 3 ? argv[3] : "t";
    pool_init();
    pool_alloc((size_t)(lim - cur) - 24);
    parse("abcdefghijklmnopqrstuvwxyz", want, len, tok);
    printf("%p\n", (void *)cur);
    return 0;
}
"#;

/// What is known of a block's edge ends where the arena may hand those
/// bytes out unseen, and a defect-free function's own stores there are no
/// write past it. A pool made afresh over one buffer for each request, at
/// another address: the second request's word lies over the first's
/// padding (another chunk, and the function entered again, each end it). A padded block grown in place over its padding. An arena the
/// caller resets for each line between two calls of the watched function,
/// where the next line's copy reaches as far as the last or farther. Each
/// silent run then says its silence shows nothing. And a write past a
/// block after the arena went on in another chunk, by its start moving
/// under an offset cursor or by its one fill mark going down to a lower
/// chunk, shows nothing either way: a run it is the whole of is not read as
/// silence.
#[tokio::test]
async fn live_bytes_the_arena_may_have_handed_out_unseen_decide_nothing() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("shared", &[("src/words.c", OBS_SHARED_C)], &[("pool_alloc", RoleKind::Allocator)], "dup_word", CweFamily::Spatial, OBS_SHARED_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/words.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = past_a_block_in("dup_word", ".ngnomes-repro/repro abcdefg abcdefgh", "p->used", Some("p->data"));
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro abcd abcdefgh").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved, "{text}");
    o.done().await;
    let Some(o) = observe_live("growpad", &[("src/sb.c", OBS_GROWPAD_C)], &[("pool_alloc", RoleKind::Allocator)], "join", CweFamily::Spatial, OBS_GROWPAD_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/sb.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("join", ".ngnomes-repro/repro ab cd"), ".ngnomes-repro/repro abcdef ghij").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("the bytes past block #1's edge were handed out while join() ran"), "{text}");
    o.done().await;
    let Some(o) = observe_live("hidden", &[("src/lines.c", OBS_HIDDEN_C)], &[("pool_alloc", RoleKind::Allocator)], "split", CweFamily::Spatial, OBS_HIDDEN_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/lines.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    // The next line's copy reaches past the old cursor, or ends exactly
    // there, so that the cursor reads as never moved: only the function's
    // exit says what was known of the first line's block is over.
    let first = format!("ab_cd {}", "a".repeat(19));
    let (record, status, text) = o.run(build, &past_a_block("split", ".ngnomes-repro/repro ab_cd xy_z"), &format!(".ngnomes-repro/repro {first}_{}", "b".repeat(36))).await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved, "{text}");
    let (record, status, text) = o.run(build, &past_a_block("split", ".ngnomes-repro/repro ab_cd xy_z"), &format!(".ngnomes-repro/repro {first}_bbbbb")).await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("split() was entered again after the activation that took block #1 returned"), "{text}");
    o.done().await;
    let Some(o) = observe_live("switch", &[("src/lex.c", OBS_SWITCH_C)], &[("pool_alloc", RoleKind::Allocator)], "lex_word", CweFamily::Spatial, OBS_SWITCH_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/lex.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = past_a_block_in("lex_word", ".ngnomes-repro/repro abcdefghijklmnopqrstuv", "p->used", Some("p->data"));
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro 1234567890123456789012").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("the arena went on in another chunk"), "{text}");
    o.done().await;
    let Some(o) = observe_live("lower", &[("src/arena.c", OBS_LOWER_C)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, OBS_LOWER_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/arena.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = past_a_block_in("parse", ".ngnomes-repro/repro 8 8 t", "cur", None);
    // The token cannot fit in the 16 bytes left: it goes on in the lower
    // chunk, and the name's overrun lands in the higher one's free space.
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro 8 12 abcdefghijklmnopqrstu").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("the arena went on in another chunk"), "{text}");
    // Where the token fits, the name's overrun is past the token's bytes,
    // which the arena handed out: not decided.
    let (record, status, text) = o.run("", &plan, ".ngnomes-repro/repro 8 12 t").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved, "{text}");
    o.done().await;
}

/// A name copied with its terminator into eight bytes; another tree takes a
/// token by a second way into the arena, which moves the cursor itself,
/// between the name's block and the copy.
const OBS_WTOK_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
struct tok { long kind; const char *text; };
__attribute__((noinline)) struct tok *tok_new(void)
{
    used = (used + 7) & ~(size_t)7;
    struct tok *t = (struct tok *)(arena + used);
    used += sizeof *t;
    return t;
}
__attribute__((noinline)) int parse_name(const char *s)
{
    char *name = pool_alloc(8);
    struct tok *t = 0;
    size_t n = strlen(s) + 1;
    memcpy(name, s, n);
    if (t)
        t->text = name;
    return (int)n;
}
"#;
const OBS_WTOK_MAIN: &str = r#"#include <stdio.h>
int parse_name(const char *s);
int main(int argc, char **argv)
{
    printf("%d\n", parse_name(argc > 1 ? argv[1] : "abc"));
    return 0;
}
"#;
/// Names copied byte by byte into eight-byte blocks; where `tokens` is set
/// a token is taken by a second way into the arena once a name's first
/// byte is copied.
const OBS_NAMES_TOK_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[1 << 16];
static size_t used;
static int tokens = 0;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) void *tok_new(void) { void *t = arena + used; used += 16; return t; }
__attribute__((noinline)) int parse_names(const char *const *names, int count)
{
    for (int i = 0; i < count; i++) {
        char *b = pool_alloc(8);
        size_t len = strlen(names[i]);
        for (size_t k = 0; k <= len; k++) {
            if (k == 1 && tokens)
                tok_new();
            b[k] = names[i][k];
        }
    }
    return count;
}
"#;
/// A name filled by a callee with the length the input gives.
const OBS_CALLEE_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) void fill(char *d, const char *s)
{
    size_t n = strlen(s) + 1;
    char *t = (char *)s;
    memcpy(d, t, n);
}
__attribute__((noinline)) int parse_name(const char *s)
{
    char *name = pool_alloc(8);
    fill(name, s);
    return name[0];
}
"#;
/// `repro COUNT AT LEN`: COUNT names of seven letters, the one at AT (from
/// zero) of LEN.
const OBS_NAMES_AT_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
int parse_names(const char *const *names, int count);
int main(int argc, char **argv)
{
    int count = argc > 1 ? atoi(argv[1]) : 1;
    int at = argc > 2 ? atoi(argv[2]) : 0;
    int len = argc > 3 ? atoi(argv[3]) : 7;
    static char buf[64][32];
    const char *names[64];
    for (int i = 0; i < count && i < 64; i++) {
        int n = i == at ? len : 7;
        for (int k = 0; k < n && k < 31; k++)
            buf[i][k] = (char)('a' + (i + k) % 26);
        buf[i][n < 31 ? n : 31] = 0;
        names[i] = buf[i];
    }
    printf("%d names\n", parse_names(names, count));
    return 0;
}
"#;
/// A name copied into a block of its length, with a separator after it
/// for names that start with '+'.
const OBS_SPLIT_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) char *copy_name(const char *s)
{
    size_t len = strlen(s);
    char *d = pool_alloc(len);
    memcpy(d, s, len); if (s[0] == 0x2b) d[len] = (char)0x3b;
    return d;
}
"#;
const OBS_SPLIT_MAIN: &str = r#"#include <stdio.h>
char *copy_name(const char *s);
int main(int argc, char **argv)
{
    char *d = copy_name(argc > 1 ? argv[1] : "abc");
    printf("%c\n", d[0]);
    return 0;
}
"#;
/// A copy of `m` bytes into a block of `n`.
const OBS_REWRITE_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096] __attribute__((aligned(16)));
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    void *p = arena + used;
    used += n;
    return p;
}
__attribute__((noinline)) char *copy(const char *s, size_t n, size_t m)
{
    char *d = pool_alloc(n);
    memcpy(d, s, m);
    return d;
}
"#;
const OBS_REWRITE_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
char *copy(const char *s, size_t n, size_t m);
int main(int argc, char **argv)
{
    size_t m = argc > 1 ? (size_t)atoi(argv[1]) : 8;
    char *d = copy("0123456789abcdef", 8, m);
    printf("%c\n", d[0]);
    return 0;
}
"#;

/// The line where the write came is read wherever what covers its block
/// comes from. A token the other tree takes by a second way into the arena
/// between the name's block and the copy, one it takes inside the copy's
/// loop after the line ran for the block (no stop of the program's own comes
/// between the token's hand-out and the line's next run), and a scratch
/// block a callee takes inside the call the window's line makes, before its
/// copy: the line runs, or stands in progress, while the name's edge is
/// covered, and the replay shows nothing either way. A fix that bounds the
/// callee's copy is silent.
#[tokio::test]
async fn live_a_replay_reads_the_line_whatever_covers_the_block() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("wtok-scan", &[("src/rec.c", OBS_WTOK_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_name", CweFamily::Spatial, OBS_WTOK_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/rec.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_name", ".ngnomes-repro/repro abcdefg"), ".ngnomes-repro/repro abcdefghijk").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    o.done().await;
    let tokened = OBS_WTOK_C.replace("struct tok *t = 0;", "struct tok *t = tok_new();");
    assert_ne!(tokened, OBS_WTOK_C);
    let Some(o) = observe_live("wtok-other", &[("src/rec.c", &tokened)], &[("pool_alloc", RoleKind::Allocator)], "parse_name", CweFamily::Spatial, OBS_WTOK_MAIN).await else { return };
    let (record, status, text) = o.run(build, &ngnomes_repro::observe::Plan::of(&stored), ".ngnomes-repro/repro abcdefghijk").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("ran or stood in progress while block #1's edge could not be decided"), "{text}");
    o.done().await;
    let Some(o) = observe_live("tokloop-scan", &[("src/names.c", OBS_NAMES_TOK_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_names", CweFamily::Spatial, OBS_NAMES_MAIN).await else { return };
    let names = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/names.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(names, &past_a_block("parse_names", ".ngnomes-repro/repro 7 7"), ".ngnomes-repro/repro 7 12").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    o.done().await;
    let tokened = OBS_NAMES_TOK_C.replace("static int tokens = 0;", "static int tokens = 1;");
    let Some(o) = observe_live("tokloop-other", &[("src/names.c", &tokened)], &[("pool_alloc", RoleKind::Allocator)], "parse_names", CweFamily::Spatial, OBS_NAMES_MAIN).await else { return };
    let (record, status, text) = o.run(names, &ngnomes_repro::observe::Plan::of(&stored), ".ngnomes-repro/repro 7 12").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("ran or stood in progress while block #7's edge could not be decided"), "{text}");
    o.done().await;
    let Some(o) = observe_live("callee-scan", &[("src/rec.c", OBS_CALLEE_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_name", CweFamily::Spatial, OBS_WTOK_MAIN).await else { return };
    let (record, status, text) = o.run(build, &past_a_block("parse_name", ".ngnomes-repro/repro abcdefg"), ".ngnomes-repro/repro abcdefghijk").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("fill"), "{text}");
    let stored = record.observation.clone().unwrap();
    o.done().await;
    // The same lines, so the window's lines stand where they did.
    let scratch = OBS_CALLEE_C.replace("    char *t = (char *)s;\n    memcpy(d, t, n);", "    char *t = pool_alloc(n); memcpy(t, s, n);\n    memcpy(d, s, n + (t == 0));");
    assert_ne!(scratch, OBS_CALLEE_C);
    let bounded = OBS_CALLEE_C.replace("memcpy(d, t, n);", "memcpy(d, t, n < 8 ? n : 8);");
    for (name, tree, held) in [("callee-scratch", &scratch, false), ("callee-bounded", &bounded, true)] {
        let Some(o) = observe_live(name, &[("src/rec.c", tree)], &[("pool_alloc", RoleKind::Allocator)], "parse_name", CweFamily::Spatial, OBS_WTOK_MAIN).await else { return };
        let (record, status, text) = o.run(build, &ngnomes_repro::observe::Plan::of(&stored), ".ngnomes-repro/repro abcdefghijk").await;
        if held {
            assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "{name}: {text}");
        } else {
            assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("ran or stood in progress while block #1's edge could not be decided"), "{name}: {text}");
        }
        o.done().await;
    }
}

/// A write held at a block whose round the function's loop goes on past:
/// the long name third of seven, and the four-thousand-five-hundredth
/// record's copy, past the blocks the record lists in order. Each keeps its
/// window, and on the tree with the copy bounded the replay is silent: the
/// line ran with the block's edge watched, and its later runs are the next
/// blocks'. So for a block taken once and filled again at each call: its
/// round ends with the activation that took it. A fix that writes the allocation's size on a line of its own
/// before the call moves the block's site to the second line it wrote, and
/// one that rewrites the copy's line into several, taking a block between,
/// leaves the copy on its last: the replay reads each where it stands.
#[tokio::test]
async fn live_a_replay_is_read_within_the_blocks_round_and_where_the_fix_put_its_lines() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("names-at", &[("src/names.c", OBS_NAMES_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_names", CweFamily::Spatial, OBS_NAMES_AT_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/names.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_names", ".ngnomes-repro/repro 7 2 7"), ".ngnomes-repro/repro 7 2 12").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    assert_eq!(stored.window.as_ref().map(|w| w.block), Some(3), "{text}");
    o.done().await;
    let fixed = OBS_NAMES_C.replace("k <= len;", "k <= len && k < 8;");
    let Some(o) = observe_live("names-at-bounded", &[("src/names.c", &fixed)], &[("pool_alloc", RoleKind::Allocator)], "parse_names", CweFamily::Spatial, OBS_NAMES_AT_MAIN).await else { return };
    let (record, status, text) = o.run(build, &ngnomes_repro::observe::Plan::of(&stored), ".ngnomes-repro/repro 7 2 12").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "the third block's round ended with the fourth name's block: {text}");
    o.done().await;
    let Some(o) = observe_live("records-window", &[("src/recs.c", OBS_RECORDS_C)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_RECORDS_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/recs.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 4500 16"), ".ngnomes-repro/repro 4500 17").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    let line = |needle: &str| OBS_RECORDS_C.lines().position(|l| l.contains(needle)).unwrap() as u32 + 1;
    let w = stored.window.clone().unwrap();
    assert_eq!((w.block, w.site_line, w.line), (4500, line("char *d = pool_alloc(n);"), line("memcpy(d, s, m);")), "{text}");
    o.done().await;
    let fixed = OBS_RECORDS_C.replace("memcpy(d, s, m);", "memcpy(d, s, m < n ? m : n);");
    let Some(o) = observe_live("records-bounded", &[("src/recs.c", &fixed)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_RECORDS_MAIN).await else { return };
    let (record, status, text) = o.run(build, &ngnomes_repro::observe::Plan::of(&stored), ".ngnomes-repro/repro 4500 17").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "{text}");
    o.done().await;
    let Some(o) = observe_live("notes-window", &[("src/notes.c", OBS_NOTES_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_name", CweFamily::Spatial, OBS_LINES_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/notes.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_name", ".ngnomes-repro/repro abc def"), ".ngnomes-repro/repro abcdefghijkl def").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    o.done().await;
    let fixed = OBS_NOTES_C.replace("k <= len;", "k <= len && k < 8;");
    let Some(o) = observe_live("notes-bounded", &[("src/notes.c", &fixed)], &[("pool_alloc", RoleKind::Allocator)], "parse_name", CweFamily::Spatial, OBS_LINES_MAIN).await else { return };
    let (record, status, text) = o.run(build, &ngnomes_repro::observe::Plan::of(&stored), ".ngnomes-repro/repro abcdefghijkl def").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "the name's round ended with the first call: {text}");
    o.done().await;
    let Some(o) = observe_live("split-scan", &[("src/x.c", OBS_SPLIT_C)], &[("pool_alloc", RoleKind::Allocator)], "copy_name", CweFamily::Spatial, OBS_SPLIT_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/x.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy_name", ".ngnomes-repro/repro -abcdefg"), ".ngnomes-repro/repro +abcdefg").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    o.done().await;
    let sized = OBS_SPLIT_C.replace("    char *d = pool_alloc(len);\n", "    size_t need = len + 1;\n    char *d = pool_alloc(need);\n");
    assert_ne!(sized, OBS_SPLIT_C);
    let site = OBS_SPLIT_C.lines().position(|l| l.contains("pool_alloc(len)")).unwrap() as u32 + 1;
    // As the patch's hunks read it: the allocation's line rewritten as two.
    let plan = ngnomes_repro::observe::Plan::of(&stored).moved(|_, l| if l == site { vec![site, site + 1] } else if l > site { vec![l + 1] } else { vec![l] });
    let Some(o) = observe_live("split-sized", &[("src/x.c", &sized)], &[("pool_alloc", RoleKind::Allocator)], "copy_name", CweFamily::Spatial, OBS_SPLIT_MAIN).await else { return };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro +abcdefg").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "the block is made on the second line written: {text}");
    o.done().await;
    let Some(o) = observe_live("rewrite-scan", &[("src/copy.c", OBS_REWRITE_C)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_REWRITE_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/copy.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("copy", ".ngnomes-repro/repro 8"), ".ngnomes-repro/repro 12").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    o.done().await;
    let rewritten = OBS_REWRITE_C.replace("    memcpy(d, s, m);\n", "    size_t len = m;\n    char *tag = pool_alloc(8);\n    memset(tag, 0, 8);\n    memcpy(d, s, len);\n");
    let at = OBS_REWRITE_C.lines().position(|l| l.contains("memcpy(d, s, m);")).unwrap() as u32 + 1;
    let plan = ngnomes_repro::observe::Plan::of(&stored).moved(|_, l| if l == at { (at..at + 4).collect() } else if l > at { vec![l + 3] } else { vec![l] });
    let Some(o) = observe_live("rewrite-other", &[("src/copy.c", &rewritten)], &[("pool_alloc", RoleKind::Allocator)], "copy", CweFamily::Spatial, OBS_REWRITE_MAIN).await else { return };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro 12").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("ran or stood in progress while block #1's edge could not be decided"), "{text}");
    o.done().await;
}

/// A static bump arena whose memory is taken on its first call: its cursor
/// points nowhere at the watched function's entry.
const OBS_LAZY_C: &str = r#"#include <stddef.h>
#include <stdlib.h>
#include <string.h>
static struct { char *next; char *end; } arena;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    if (!arena.next) {
        arena.next = malloc(1 << 16);
        arena.end = arena.next + (1 << 16);
    }
    void *p = arena.next;
    arena.next += (n + 15) & ~(size_t)15;
    return p;
}
__attribute__((noinline)) int parse(const char *a, const char *b, char **out)
{
    char *x = pool_alloc(12);
    memcpy(x, a, 12);
    char *y = pool_alloc(12);
    size_t len = strlen(b);
    for (size_t k = 0; k <= len; k++)
        y[k] = b[k];
    out[0] = x;
    out[1] = y;
    return 0;
}
"#;
const OBS_LAZY_MAIN: &str = r#"#include <stdio.h>
int parse(const char *a, const char *b, char **out);
int main(int argc, char **argv)
{
    char *out[2];
    parse("0123456789ab", argc > 1 ? argv[1] : "abcd", out);
    printf("%c %c\n", out[0][0], out[1][0]);
    return 0;
}
"#;
/// A pool of a start, a count of bytes used and a size, whose start its
/// first allocation takes, rounding each block to eight bytes.
const OBS_GEN_C: &str = r#"#include <stddef.h>
#include <stdlib.h>
#include <string.h>
struct pool { char *base; size_t used, size; };
__attribute__((noinline)) void *pool_alloc(struct pool *p, size_t n)
{
    size_t r = (n + 7) & ~(size_t)7;
    if (!p->base) {
        p->size = 1 << 16;
        p->base = malloc(p->size);
        p->used = 0;
    }
    if (p->used + r > p->size)
        return NULL;
    void *q = p->base + p->used;
    p->used += r;
    return q;
}
struct item { char *name; char *tag; };
__attribute__((noinline)) int parse(struct pool *p, const char *s, struct item *it)
{
    size_t len = strlen(s);
    it->name = pool_alloc(p, 8);
    memcpy(it->name, s, len + 1);
    it->tag = pool_alloc(p, 4);
    it->tag[0] = 'T';
    return 0;
}
"#;
const OBS_GEN_MAIN: &str = r#"#include <stdio.h>
struct pool { char *base; unsigned long used, size; };
struct item { char *name; char *tag; };
int parse(struct pool *p, const char *s, struct item *it);
int main(int argc, char **argv)
{
    static struct pool pool;
    struct item it;
    parse(&pool, argc > 1 ? argv[1] : "abcd", &it);
    printf("%c\n", it.tag[0]);
    return 0;
}
"#;

/// An arena its first allocation makes, while the watched function runs:
/// a pointer cursor that points nowhere at the entry is followed from the
/// first hand-out, without a watch at no address, and the second field's
/// overrun is held with two padded blocks watched; on the tree whose copy
/// is bounded the replay is silent. An offset cursor whose start is taken
/// then is read from that start: the name's overrun is held.
#[tokio::test]
async fn live_an_arena_made_by_its_first_allocation_is_followed_from_there() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("lazy", &[("src/names.c", OBS_LAZY_C)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, OBS_LAZY_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/names.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = past_a_block_in("parse", ".ngnomes-repro/repro abcdefghijk", "arena.next", None);
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro abcdefghijklmno").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && !text.contains("could not watch"), "{text}");
    let stored = record.observation.clone().unwrap();
    o.done().await;
    let fixed = OBS_LAZY_C.replace("k <= len;", "k <= len && k < 12;");
    let Some(o) = observe_live("lazy-bounded", &[("src/names.c", &fixed)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, OBS_LAZY_MAIN).await else { return };
    let (record, status, text) = o.run(build, &ngnomes_repro::observe::Plan::of(&stored), ".ngnomes-repro/repro abcdefghijklmno").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "{text}");
    o.done().await;
    let Some(o) = observe_live("gen", &[("src/parse.c", OBS_GEN_C)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, OBS_GEN_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/parse.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = past_a_block_in("parse", ".ngnomes-repro/repro abcdefg", "p->used", Some("p->base"));
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    o.done().await;
}

/// Comma-separated fields copied into blocks of their own length, rounded
/// to eight; a field of eight bytes or more is copied with its terminator.
const OBS_FIELDS_ZERO_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[1 << 16];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    void *p = arena + used;
    used += (n + 7) & ~(size_t)7;
    return p;
}
__attribute__((noinline)) int split(const char *s, char **out, int max)
{
    int k = 0;
    while (k < max) {
        const char *e = strchr(s, ',');
        size_t n = e ? (size_t)(e - s) : strlen(s);
        char *f = pool_alloc(n);
        memcpy(f, s, n >= 8 ? n + 1 : n);
        out[k++] = f;
        if (!e)
            break;
        s = e + 1;
    }
    return k;
}
"#;
const OBS_FIELDS_ZERO_MAIN: &str = r#"#include <stdio.h>
int split(const char *s, char **out, int max);
int main(int argc, char **argv)
{
    char *out[16];
    printf("%d fields\n", split(argc > 1 ? argv[1] : "a,b", out, 16));
    return 0;
}
"#;
/// An arena that aligns each block's start to eight bytes: the bytes
/// between a block's end and the next block's start are no object's.
const OBS_ALIGN_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096] __attribute__((aligned(16)));
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    size_t off = (used + 7) & ~(size_t)7;
    if (off + n > sizeof arena)
        return NULL;
    used = off + n;
    return arena + off;
}
struct rec { char *name; char *tag; };
__attribute__((noinline)) int parse_rec(struct rec *r, const char *in, size_t n)
{
    r->name = pool_alloc(n);
    r->tag = pool_alloc(8);
    memset(r->tag, 0, 8);
    size_t len = strlen(in);
    for (size_t i = 0; i < len; i++)
        r->name[i] = in[i];
    return (int)len;
}
"#;
const OBS_ALIGN_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
struct rec { char *name; char *tag; };
int parse_rec(struct rec *r, const char *in, size_t n);
int main(int argc, char **argv)
{
    struct rec r;
    size_t n = argc > 1 ? (size_t)atoi(argv[1]) : 5;
    printf("parsed %d\n", parse_rec(&r, argc > 2 ? argv[2] : "abcde", n));
    return 0;
}
"#;
/// A value appended where the arena ends with memcpy, as an obstack grows
/// an object, then a key copied with its terminator into eight bytes.
const OBS_APPEND_COPY_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
struct rec { char *key; char *value; char *tag; };
__attribute__((noinline)) void parse(struct rec *r, const char *k, const char *v)
{
    size_t kl = strlen(k), vl = strlen(v);
    r->value = arena + used;
    memcpy(r->value, v, vl + 1);
    used += vl + 1;
    r->key = pool_alloc(8);
    memcpy(r->key, k, kl + 1);
    r->tag = pool_alloc(4);
    r->tag[0] = 'T';
}
"#;
const OBS_APPEND_COPY_MAIN: &str = r#"#include <stdio.h>
struct rec { char *key; char *value; char *tag; };
void parse(struct rec *r, const char *k, const char *v);
int main(int argc, char **argv)
{
    struct rec r;
    parse(&r, argc > 1 ? argv[1] : "key", argc > 2 ? argv[2] : "value");
    printf("%s=%s %c\n", r.key, r.value, r.tag[0]);
    return 0;
}
"#;

/// A request for no bytes, an empty field, is served at the cursor
/// without moving it: the cursor is still the arena's, and the long
/// field's overrun after it is held. An arena that aligns each block's
/// start leaves bytes before the next block that no object holds, past the
/// block before: an overrun there, after the next block was handed out, is
/// held. A value appended in place with the C library's memcpy, whose
/// fortified copy the compiler inlines, is the function's own append, and
/// the key's overrun is held against a control that appends too.
#[tokio::test]
async fn live_empty_requests_aligned_starts_and_copied_appends_are_read_as_the_arena_hands_out() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("zero", &[("src/fields.c", OBS_FIELDS_ZERO_C)], &[("pool_alloc", RoleKind::Allocator)], "split", CweFamily::Spatial, OBS_FIELDS_ZERO_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/fields.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("split", ".ngnomes-repro/repro ab,,abcdefg,x"), ".ngnomes-repro/repro ab,,abcdefgh,x").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && !text.contains("without moving the cursor"), "{text}");
    o.done().await;
    let Some(o) = observe_live("align", &[("src/rec.c", OBS_ALIGN_C)], &[("pool_alloc", RoleKind::Allocator)], "parse_rec", CweFamily::Spatial, OBS_ALIGN_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/rec.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse_rec", ".ngnomes-repro/repro 5 abcde"), ".ngnomes-repro/repro 5 abcdef").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("past the end of the 5-byte block"), "{text}");
    o.done().await;
    let Some(o) = observe_live("append-copy", &[("src/intern.c", OBS_APPEND_COPY_C)], &[("pool_alloc", RoleKind::Allocator)], "parse", CweFamily::Spatial, OBS_APPEND_COPY_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/intern.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("parse", ".ngnomes-repro/repro abcd value"), ".ngnomes-repro/repro abcdefghijkl value").await;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    o.done().await;
}

/// A name copied into a block of the size the caller gave.
const OBS_BEFORE_C: &str = r#"#include <stddef.h>
#include <string.h>
static char arena[4096] __attribute__((aligned(16)));
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n)
{
    if (used + n > sizeof arena)
        return NULL;
    void *p = arena + used;
    used += n;
    return p;
}
__attribute__((noinline)) char *copy_name(const char *in, size_t n)
{
    char *name = pool_alloc(n);
    size_t len = strlen(in);
    for (size_t i = 0; i < len; i++)
        name[i] = in[i];
    return name;
}
"#;
const OBS_BEFORE_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
char *copy_name(const char *in, size_t n);
int main(int argc, char **argv)
{
    size_t n = argc > 1 ? (size_t)atoi(argv[1]) : 5;
    printf("%p\n", (void *)copy_name(argc > 2 ? argv[2] : "abcde", n));
    return 0;
}
"#;
/// A store routine without unwind information, as hand-written SIMD
/// assembly often is, that writes `n` bytes of a name.
const OBS_NOCFI_C: &str = r#"#include <stddef.h>
#include <string.h>
void store_bytes(char *dst, const char *src, size_t n);
__asm__(
    ".text\n"
    ".globl store_bytes\n"
    ".type store_bytes, @function\n"
    "store_bytes:\n"
    "  push %rbx\n"
    "  sub $0x208, %rsp\n"
    "  xor %rax, %rax\n"
    "1:\n"
    "  cmp %rdx, %rax\n"
    "  jae 2f\n"
    "  movb (%rsi,%rax,1), %bl\n"
    "  movb %bl, (%rdi,%rax,1)\n"
    "  inc %rax\n"
    "  jmp 1b\n"
    "2:\n"
    "  add $0x208, %rsp\n"
    "  pop %rbx\n"
    "  ret\n"
    ".size store_bytes, .-store_bytes\n");
struct ctx { char name[8]; int depth; int flags; };
__attribute__((noinline)) int set_name(struct ctx *c, const char *in)
{
    size_t len = strlen(in);
    store_bytes(c->name, in, len);
    return (int)len;
}
"#;
const OBS_NOCFI_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
struct ctx { char name[8]; int depth; int flags; };
int set_name(struct ctx *c, const char *in);
int main(int argc, char **argv)
{
    struct ctx *c = calloc(1, sizeof *c);
    c->depth = 1;
    int n = set_name(c, argc > 1 ? argv[1] : "abc");
    printf("set %d depth %d\n", n, c->depth);
    free(c);
    return 0;
}
"#;

/// A write before a block's start cannot lie in the free space past every
/// hand-out: a run whose name runs past its block's end decides nothing of
/// a write before its start. A write made from code the debugger cannot
/// unwind (no unwind information) has a stack read to no outermost frame,
/// and decides nothing either way: the overrun into the next member is not
/// read as silence.
#[tokio::test]
async fn live_what_a_prediction_cannot_place_decides_nothing() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind, StatePrediction, WatchSide, WatchedObject};
    let Some(o) = observe_live("before", &[("src/name.c", OBS_BEFORE_C)], &[("pool_alloc", RoleKind::Allocator)], "copy_name", CweFamily::Spatial, OBS_BEFORE_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/name.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let mut plan = past_a_block("copy_name", ".ngnomes-repro/repro 5 abcde");
    if let StatePrediction::WriteOutsideObject { side, .. } = &mut plan.prediction {
        *side = WatchSide::Before;
    }
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro 5 abcdef").await;
    assert!(!record.matched_expected && status != ObservationStatus::Held, "{text}");
    o.done().await;
    let Some(o) = observe_live("nocfi", &[("src/dsp.c", OBS_NOCFI_C)], &[], "set_name", CweFamily::Spatial, OBS_NOCFI_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/dsp.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let plan = ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "set_name".into(), object: WatchedObject::Field { expr: "c->name".into() }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro abcdefgh".into(), window: None, window_gone: None };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro abcdefghij").await;
    assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("did not read as far as set_name()"), "{text}");
    o.done().await;
}

/// A tag the function takes and then finds where the arena ended, the
/// block's pointer not kept: the code after the allocator's call is the
/// next line's.
const OBS_TAKEN_C: &str = r#"#include <stddef.h>
static char arena[4096];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) char *take(const char *s, size_t len)
{
    pool_alloc(8);
    char *tag = arena + used - 8;
    for (size_t i = 0; i < len; i++)
        tag[i] = s[i];
    return tag;
}
"#;

/// A block is placed at the line of the call that made it, not where the
/// caller resumes: here the code after the call is the next line's, and a
/// fix that puts its check between the two lines leaves the block where it
/// was made, and the replay of the held write is silent.
#[tokio::test]
async fn live_a_block_is_placed_at_its_call_not_where_its_caller_resumes() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("taken-scan", &[("src/fill.c", OBS_TAKEN_C)], &[("pool_alloc", RoleKind::Allocator)], "take", CweFamily::Spatial, OBS_FILL_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/fill.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("take", ".ngnomes-repro/repro abcd"), ".ngnomes-repro/repro abcdefghijkl").await;
    let line = |needle: &str| OBS_TAKEN_C.lines().position(|l| l.contains(needle)).unwrap() as u32 + 1;
    assert!(record.matched_expected && status == ObservationStatus::Held, "{text}");
    let stored = record.observation.clone().unwrap();
    assert_eq!(stored.window.as_ref().map(|w| w.site_line), Some(line("pool_alloc(8);")), "{text}");
    o.done().await;
    let taken = "    pool_alloc(8);\n";
    let fixed = OBS_TAKEN_C.replace(taken, &format!("{taken}    if (len > 8)\n        len = 8;\n"));
    let after = line("pool_alloc(8);");
    let plan = ngnomes_repro::observe::Plan::of(&stored).moved(|_, l| vec![if l > after { l + 2 } else { l }]);
    let Some(o) = observe_live("taken-fixed", &[("src/fill.c", &fixed)], &[("pool_alloc", RoleKind::Allocator)], "take", CweFamily::Spatial, OBS_FILL_MAIN).await else { return };
    let (record, status, text) = o.run(build, &plan, ".ngnomes-repro/repro abcdefghijkl").await;
    assert!(!record.matched_expected && status == ObservationStatus::NotHeld, "{text}");
    o.done().await;
}

/// Words built in place where the arena ends, each then taken by moving
/// the cursor past it: no defect.
const OBS_INTERN_C: &str = r#"#include <stddef.h>
static char arena[1 << 20];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
__attribute__((noinline)) int intern_all(const char *const *words, int count, char **out)
{
    char *head = pool_alloc(8);
    head[0] = 'h';
    for (int i = 0; i < count; i++) {
        char *p = arena + used;
        size_t k = 0;
        for (const char *w = words[i]; *w; w++)
            p[k++] = *w;
        p[k++] = 0;
        used += k;
        out[i] = p;
    }
    return count;
}
"#;
/// `repro N [FIRST]`: N words of three letters, the first FIRST if given.
const OBS_INTERN_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
int intern_all(const char *const *words, int count, char **out);
int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 3;
    const char **words = malloc(sizeof *words * (size_t)n);
    char **out = malloc(sizeof *out * (size_t)n);
    static const char *pool[] = { "abc", "bcd", "cde", "def" };
    for (int i = 0; i < n; i++)
        words[i] = i == 0 && argc > 2 ? argv[2] : pool[i % 4];
    printf("%d words\n", intern_all(words, n, out));
    free(out);
    free(words);
    return 0;
}
"#;
/// An accumulator taken from the arena and summed into at the slot the
/// caller gives, unchecked, then a second block.
const OBS_SUM_C: &str = r#"#include <stddef.h>
static char arena[1 << 16];
static size_t used;
__attribute__((noinline)) void *pool_alloc(size_t n) { void *p = arena + used; used += n; return p; }
struct acc { long total; };
__attribute__((noinline)) long sum(const unsigned char *s, size_t n, size_t slot)
{
    struct acc *a = pool_alloc(sizeof *a);
    a[0].total = 0;
    for (size_t i = 0; i < n; i++)
        a[slot].total += s[i];
    long *done = pool_alloc(sizeof *done);
    *done = 1;
    return a[0].total;
}
"#;
const OBS_SUM_MAIN: &str = r#"#include <stdio.h>
#include <stdlib.h>
long sum(const unsigned char *s, size_t n, size_t slot);
int main(int argc, char **argv)
{
    size_t n = argc > 1 ? (size_t)atol(argv[1]) : 10;
    size_t slot = argc > 2 ? (size_t)atol(argv[2]) : 0;
    unsigned char *s = malloc(n + 1);
    for (size_t i = 0; i < n; i++)
        s[i] = (unsigned char)(1 + i % 255);
    printf("%ld\n", sum(s, n, slot));
    free(s);
    return 0;
}
"#;

/// A run the debugger stops following leaves the writes into the free
/// space it had not yet decided undecided: words built in place, the
/// debugger's stops running out between a word's bytes and the move that
/// takes it, decide nothing. Each word costs a stop per byte that changes
/// and one for the move: a first word of one letter or of two puts the
/// last stop allowed inside a later word, whichever stop the rest of the
/// run costs. A write past a block repeated thousands of times before the
/// cursor moves is kept once, and held.
#[tokio::test]
async fn live_writes_into_the_free_space_are_kept_bounded_and_a_cut_decides_none() {
    use ngnomes_core::domain::{ObservationStatus, RoleKind};
    let Some(o) = observe_live("intern", &[("src/intern.c", OBS_INTERN_C)], &[("pool_alloc", RoleKind::Allocator)], "intern_all", CweFamily::Spatial, OBS_INTERN_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/intern.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    for first in ["a", "ab"] {
        let (record, status, text) = o.run(build, &past_a_block("intern_all", ".ngnomes-repro/repro 10"), &format!(".ngnomes-repro/repro 12000 {first}")).await;
        assert!(!record.matched_expected && status == ObservationStatus::Unobserved && text.contains("too many debugger stops"), "{first}: {text}");
    }
    o.done().await;
    let Some(o) = observe_live("sum", &[("src/sum.c", OBS_SUM_C)], &[("pool_alloc", RoleKind::Allocator)], "sum", CweFamily::Spatial, OBS_SUM_MAIN).await else { return };
    let build = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c src/sum.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
    let (record, status, text) = o.run(build, &past_a_block("sum", ".ngnomes-repro/repro 3000 0"), ".ngnomes-repro/repro 3000 1").await;
    assert!(record.matched_expected && status == ObservationStatus::Held && text.contains("in the arena's free space at its cursor"), "{text}");
    o.done().await;
}
