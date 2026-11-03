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
        created_at: now(),
    }
}

/// Seeds facts, a validated profile with a snapshot image, and candidates.
fn seed(root: &Path, store: &MemoryStore, scan: Uuid, cfg: &Config) -> (Uuid, Uuid) {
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
    let key = ngnomes_build::project_key(root, &inv, &ngnomes_build::layer::env_fingerprint(&cfg.sandbox)).unwrap();
    let mut profile = BuildProfile::empty(key);
    profile.build_system = "make".into();
    profile.plain.build = vec!["make".into()];
    profile.validated = true;
    profile.validation = ngnomes_core::domain::ValidationScope::Full;
    profile.image = Some("ngnomes/pkt:abc".into());
    store.put_build_profile(profile).unwrap();
    let a = candidate("pkt_parse", "memcpy into p->buf overflows by one", CweFamily::Spatial, ExpectedSignal::Asan, &["main", "pkt_load", "pkt_parse"], 90, store, scan);
    let b = candidate("pkt_load", "pkt_load passes 65 bytes into pkt_parse", CweFamily::Spatial, ExpectedSignal::Asan, &["main", "pkt_load"], 80, store, scan);
    store.put_candidate(scan, a.clone()).unwrap();
    store.put_candidate(scan, b.clone()).unwrap();
    (a.id, b.id)
}

fn ctx(root: &Path, store: Arc<MemoryStore>, llm: Arc<dyn LlmProvider>, config: Config, sandbox: Arc<ScriptedSandbox>) -> LayerContext {
    let provider = ScriptedProvider::new(sandbox);
    provider.with_image("ngnomes/pkt:abc");
    LayerContext::new(Uuid::new_v4(), scope(root), Arc::new(config), store, llm, Arc::new(provider))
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

const ASAN: &str = "=================================================================\n==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nWRITE of size 65 at 0x6020 thread T0\n    #0 0x1 in __asan_memcpy /src/libsanitizer/asan/asan_interceptors_memintrinsics.cpp:22\n    #1 0x2 in pkt_parse /work/src/pkt.c:9:5\n    #2 0x3 in main /work/.ngnomes-repro/repro.c:2:60\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/pkt.c:9:5 in pkt_parse\n";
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
    assert_eq!(r.iterations, 1);
    assert_eq!(r.runs.len(), 2);
    assert_eq!(r.files, vec![".ngnomes-repro/repro.c"]);
    assert!(r.build_and_run.contains(BUILD) && r.build_and_run.contains(RUN));
    assert!(r.notes.is_empty(), "{}", r.notes);

    // Artifacts: logs, report, coverage, reproducer source with a code-generated header, transcript.
    let arts = store.artifacts(c.scan).unwrap();
    let kinds: std::collections::BTreeSet<&str> = arts.iter().map(|a| a.kind.as_str()).collect();
    for k in ["build-log", "run-log", "sanitizer-report", "coverage", "reproducer-source", "transcript"] {
        assert!(kinds.contains(k), "missing artifact kind {k}: {kinds:?}");
    }
    let src = arts.iter().find(|a| a.kind == "reproducer-source").unwrap();
    let bytes = store.artifact_bytes(c.scan, &src.id).unwrap().unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("/* nGnomes minimal reproducer — memcpy into p->buf overflows by one"), "{text}");
    assert!(text.contains(" * Build: cc $NGNOMES_CFLAGS") && text.contains(" * Observed: ==7==ERROR: AddressSanitizer: heap-buffer-overflow"), "{text}");
    assert!(text.contains("int main(void)"));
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
        self.inner.complete(req).await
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
    store.put_reproducer(c.scan, Reproducer::new(a)).unwrap();
    store
        .put_cluster(c.scan, DefectCluster { id: Uuid::new_v4(), members: vec![a, b], representative: a, rationale: "same path".into(), shared_callee: None, shared_object: None, created_at: now() })
        .unwrap();
    let report = ReproductionLayer::new().run(&c).await.unwrap();
    assert!(report.summary.starts_with("nothing to reproduce"), "{}", report.summary);
    assert_eq!(llm.count("MINIMAL REPRODUCERS"), 0);
    fs::remove_dir_all(&root).ok();
}
