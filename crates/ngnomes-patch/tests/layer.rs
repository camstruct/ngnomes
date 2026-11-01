//! Layer 5 end to end on a fixture: semantics, RCA, patch agent, fresh-tree
//! validation with a PoC+ regression test, judge, and the record.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_analysis::{extract, FactsOptions};
use ngnomes_core::config::Config;
use ngnomes_core::domain::{now, BuildProfile, CodeLocation, CrashSignature, CweFamily, DefectCluster, ExpectedSignal, ReachabilitySignals, ReproOutcome, Reproducer, RunRecord, Severity, TestBaseline, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_core::scope::{ScanKind, ScanScope, TargetAuthorization};
use ngnomes_llm::{ChatRequest, ChatResponse, LlmProvider, Role, ToolCall, Usage};
use ngnomes_orchestrator::{inventory, Layer, LayerContext};
use ngnomes_patch::PatchLayer;
use ngnomes_sandbox::{ScriptedProvider, ScriptedSandbox};
use ngnomes_store::{MemoryStore, Store};
use serde_json::json;
use uuid::Uuid;

const PKT_C: &str = "#include <string.h>\n#include <stdlib.h>\n#include \"pkt.h\"\n#include \"pkt_internal.h\"\nstatic int ok(unsigned n) { return n <= 65; }\npkt_t *pkt_new(void) { pkt_t *p = malloc(sizeof *p); p->len = 0; return p; }\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n) {\n    if (!ok(n)) return -1;\n    memcpy(p->buf, d, n);\n    p->len = n;\n    return 0;\n}\n";

fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-patch-{}", Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/pkt.h", "struct pkt; typedef struct pkt pkt_t;\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n);\npkt_t *pkt_new(void);\n"),
        ("src/pkt_internal.h", "struct pkt { unsigned char buf[64]; unsigned len; };\n"),
        ("src/pkt.c", PKT_C),
        ("src/main.c", "#include \"pkt.h\"\nint main(void) { pkt_t *p = pkt_new(); return pkt_parse(p, (const unsigned char*)\"x\", 1); }\n"),
        ("test/test_pkt.c", "#include \"pkt.h\"\nint main(void) { pkt_t *p = pkt_new(); return pkt_parse(p, (const unsigned char*)\"abc\", 3); }\n"),
        ("Makefile", "all:\n\tcc -Iinclude -Isrc src/pkt.c src/main.c -o pkt\ntest:\n\tcc -Iinclude -Isrc src/pkt.c test/test_pkt.c -o t && ./t\n"),
    ];
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    root
}

fn scope(root: &Path) -> ScanScope {
    ScanScope { root: root.to_path_buf(), kind: ScanKind::Full, authorization: TargetAuthorization { operator: "cam".into(), authorized: true, basis: "fixture".into(), coordinated_disclosure: true } }
}

const RUN: &str = "./.ngnomes-repro/repro";
const BUILD: &str = "cc $NGNOMES_CFLAGS -Iinclude -Isrc .ngnomes-repro/repro.c src/pkt.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS";
const REGRESS: &str = "cc -Iinclude -Isrc test/test_regress.c src/pkt.c -o /tmp/regress && /tmp/regress";

/// Facts, a validated profile with plain + sanitized images, one cluster
/// with a reproduced reproducer (source stored as an artifact).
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
    profile.test = vec!["make test".into()];
    profile.test_baseline = Some(TestBaseline { commands: vec!["make test".into()], passed: true, failing_exit_code: None, output_tail: String::new(), duration_ms: 1 });
    profile.validated = true;
    profile.validation = ngnomes_core::domain::ValidationScope::Full;
    profile.image = Some("ngnomes/pkt:abc".into());
    profile.sanitized_images.insert("address+undefined".into(), "ngnomes/pkt-address-undefined:abc".into());
    store.put_build_profile(profile).unwrap();

    let f = facts.functions.iter().find(|f| f.name == "pkt_parse").unwrap();
    let cand = VulnerabilityCandidate {
        id: Uuid::new_v4(),
        title: "memcpy into p->buf overflows by one".into(),
        cwe: Some(ngnomes_core::domain::Cwe("CWE-787".into())),
        family: CweFamily::Spatial,
        severity: Severity::High,
        primary_location: CodeLocation { file: f.file.clone(), line_start: f.line_start, line_end: f.line_end },
        function: Some(f.id),
        function_name: "pkt_parse".into(),
        landmarks: "the memcpy() into p->buf after the ok(n) check".into(),
        description: "ok() allows n == 65 but buf is 64 bytes".into(),
        expected_signal: ExpectedSignal::Asan,
        trigger_scaffold: String::new(),
        trigger_conditions: vec![],
        supporting_units: vec![],
        score: 0.9,
        sources: vec!["generalist".into()],
        subsystem: None,
        verification: Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["return n <= 65".into()], reachability_path: vec!["main", "pkt_parse"].into_iter().map(String::from).collect(), reasoning: "off by one".into(), confidence: 0.9, attacker_reachable: true, ..Default::default() }),
        priority: 90,
        created_at: now(),
    };
    store.put_candidate(scan, cand.clone()).unwrap();
    let cluster = DefectCluster { id: Uuid::new_v4(), members: vec![cand.id], representative: cand.id, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() };
    store.put_cluster(scan, cluster.clone()).unwrap();
    let src = store.put_artifact(scan, "reproducer-source", "test", b"/* header */\n#include \"pkt.h\"\nint main(void){ unsigned char d[80]={0}; pkt_t *p = pkt_new(); return pkt_parse(p, d, 65); }\n").unwrap();
    let sig = CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), frames: vec!["pkt_parse src/pkt.c:9".into()], headline: "ERROR: AddressSanitizer: heap-buffer-overflow".into() };
    let mut r = Reproducer::new(cand.id);
    r.cluster = Some(cluster.id);
    r.outcome = ReproOutcome::SanitizerError;
    r.expected_matched = true;
    r.signature = Some(sig.clone());
    r.sanitizer = "address+undefined".into();
    r.files = vec![".ngnomes-repro/repro.c".into()];
    r.artifacts = vec![src.id];
    r.reachability = ReachabilitySignals { known: true, file_reached: true, function_reached: true, lines_reached: vec![9], lines_expected: vec![9], ..Default::default() };
    r.runs = vec![RunRecord { iteration: 0, build_command: BUILD.into(), run_command: RUN.into(), executions: 1, exit_code: Some(1), outcome: ReproOutcome::SanitizerError, signature: Some(sig), matched_expected: true, reachability: r.reachability.clone(), artifacts: vec![], duration_ms: 1 }];
    r.build_and_run = format!("Build: {BUILD}\nRun:   {RUN}");
    store.put_reproducer(scan, r).unwrap();
    (cand.id, cluster.id)
}

fn ctx(root: &Path, store: Arc<MemoryStore>, llm: Arc<dyn LlmProvider>, config: Config, sandbox: Arc<ScriptedSandbox>) -> LayerContext {
    let provider = ScriptedProvider::new(sandbox);
    provider.with_image("ngnomes/pkt:abc").with_image("ngnomes/pkt-address-undefined:abc");
    LayerContext::new(Uuid::new_v4(), scope(root), Arc::new(config), store, llm, Arc::new(provider))
}

const GCOV: &str = r#"{"files":[{"file":"src/pkt.c","functions":[{"name":"pkt_parse","execution_count":1},{"name":"ok","execution_count":1}],"lines":[{"line_number":5,"count":1},{"line_number":8,"count":1},{"line_number":9,"count":1}]}]}"#;

/// Semantics, RCA, patch agent (edit → reproducers → test → validate → submit), judge.
struct RoutingMock {
    requests: Mutex<Vec<ChatRequest>>,
    judge_verdict: &'static str,
}
impl RoutingMock {
    fn new(judge_verdict: &'static str) -> Arc<Self> {
        Arc::new(Self { requests: Mutex::new(vec![]), judge_verdict })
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
        let tool_msgs: Vec<&str> = req.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.as_str()).collect();
        let mut resp = if system.contains("how its maintainers would want a bug fix") {
            ChatResponse::calls(vec![ToolCall { id: "s".into(), name: "submit_semantics".into(), arguments: json!({"style": ["4-space indent", "K&R braces"], "error_handling": ["return -1 on error"], "test_framework": {"name": "make test", "test_dir": "test", "how_to_add": "add test/test_<name>.c with a main returning 0 on success", "how_to_run": "make test", "example_file": "test/test_pkt.c"}, "contracts": ["pkt_parse accepts up to 64 bytes"], "fix_examples": []}) }])
        } else if system.contains("ROOT-CAUSE ANALYSIS") {
            match tool_msgs.len() {
                0 => ChatResponse::calls(vec![ToolCall { id: "e".into(), name: "reproduction_evidence".into(), arguments: json!({}) }]),
                1 => ChatResponse::calls(vec![ToolCall { id: "bad".into(), name: "submit_root_cause".into(), arguments: json!({"creation_site": "nonexistent_fn", "manifestation_site": "pkt_parse", "invariant_violated": "x", "fix_strategy": "y", "confidence": 0.5}) }]),
                _ => ChatResponse::calls(vec![ToolCall { id: "rc".into(), name: "submit_root_cause".into(), arguments: json!({"creation_site": "ok", "creation_landmarks": "the <= 65 comparison", "manifestation_site": "pkt_parse", "invariant_violated": "n must be <= sizeof buf (64)", "fix_strategy": "make ok() reject n > 64", "why_not_at_manifestation": "ok() is the single validation point every caller relies on", "confidence": 0.9}) }]),
            }
        } else if system.contains("ROOT-CAUSE PATCH") {
            let last = tool_msgs.last().copied().unwrap_or("");
            match tool_msgs.len() {
                0 => ChatResponse::calls(vec![ToolCall { id: "e1".into(), name: "edit_file".into(), arguments: json!({"path": "src/pkt.c", "find": "return n <= 65;", "replace": "return n <= 64;"}) }]),
                1 => ChatResponse::calls(vec![ToolCall { id: "r1".into(), name: "run_reproducers".into(), arguments: json!({}) }]),
                2 => ChatResponse::calls(vec![ToolCall { id: "w1".into(), name: "write_file".into(), arguments: json!({"path": "test/test_regress.c", "content": "#include \"pkt.h\"\nint main(void){ unsigned char d[80]={0}; pkt_t *p = pkt_new(); return pkt_parse(p, d, 65) == -1 ? 0 : 1; }\n"}) }]),
                3 => ChatResponse::calls(vec![ToolCall { id: "v1".into(), name: "validate_patch".into(), arguments: json!({"regression_test_command": REGRESS}) }]),
                _ if last.contains("VALIDATED.") => ChatResponse::calls(vec![ToolCall { id: "s1".into(), name: "submit_patch".into(), arguments: json!({"rationale": "ok() is the creation site: it admitted n == 65 for a 64-byte buffer; the test asserts pkt_parse rejects 65"}) }]),
                _ => ChatResponse::text("giving up"),
            }
        } else if system.contains("strict reviewer") {
            ChatResponse::text(json!({"verdict": self.judge_verdict, "reasoning": "quoted: return n <= 64;"}).to_string())
        } else {
            ChatResponse::text("{}")
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

fn scripted() -> Arc<ScriptedSandbox> {
    let sb = Arc::new(ScriptedSandbox::new());
    sb.with_file("src/pkt.c", PKT_C);
    sb.on_stdout("gcov", "DUMPED");
    sb.with_file(ngnomes_repro::coverage::DUMP_PATH, GCOV);
    // Regression command: passes on the patched tree (first call), fails on the unpatched one (second).
    sb.on_sequence("/tmp/regress", vec![(0, ""), (1, "regression: pkt_parse accepted 65 bytes")]);
    sb
}

#[tokio::test]
async fn patches_validates_on_fresh_trees_and_records_everything() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("root_cause");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (cand, cluster) = seed(&root, &store, c.scan, &cfg);

    let report = PatchLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.starts_with("1 cluster(s) to patch; semantics mined (tests: make test in test)"), "{s}");
    assert!(s.contains("accepted 1 of 1 patch(es)"), "{s}");
    assert!(s.contains("first: memcpy into p->buf overflows by one (2 file(s), with regression test)"), "{s}");
    assert_eq!(llm.count("how its maintainers"), 1);
    assert_eq!(llm.count("ROOT-CAUSE ANALYSIS"), 3, "evidence, a refused submission, the accepted one");
    assert_eq!(llm.count("ROOT-CAUSE PATCH"), 5, "edit, reproducers, test, validate, submit");
    assert_eq!(llm.count("strict reviewer"), 1);

    let patches = store.patches(c.scan).unwrap();
    assert_eq!(patches.len(), 1);
    let p = &patches[0];
    assert_eq!(p.candidate, cand);
    assert_eq!(p.cluster, Some(cluster));
    assert!(p.validation.is_accepted(), "{:?}", p.validation.failures());
    let v = &p.validation;
    assert!(v.applies && v.compiles && v.repro_mitigated && v.tests_pass && v.no_new_signal);
    assert_eq!(v.landmarks_still_reached, Some(true));
    assert!(v.regression_test_required);
    assert_eq!((v.regression_test_fails_before, v.regression_test_passes_after), (Some(true), Some(true)));
    assert!(v.circumvention_flags.is_empty());
    assert_eq!(v.judge.as_ref().unwrap().verdict, "root_cause");
    assert!(p.diff.contains("--- a/src/pkt.c\n+++ b/src/pkt.c") && p.diff.contains("-static int ok(unsigned n) { return n <= 65; }\n+static int ok(unsigned n) { return n <= 64; }"), "{}", p.diff);
    assert!(p.diff.contains("+++ b/test/test_regress.c"));
    assert_eq!(p.files_changed, vec!["src/pkt.c", "test/test_regress.c"]);
    assert_eq!(p.regression_test.as_deref(), Some("test/test_regress.c"));
    assert_eq!(p.regression_test_command.as_deref(), Some(REGRESS));
    let rc = p.root_cause.as_ref().unwrap();
    assert_eq!(rc.creation_site, "ok");
    assert!(p.rationale.contains("creation site"));
    assert_eq!(p.iterations, 1);
    assert!(p.notes.is_empty(), "{}", p.notes);

    // Semantics persisted and cached by tree hash.
    let sem = store.semantics(c.scan).unwrap().unwrap();
    assert_eq!(sem.test_framework.as_ref().unwrap().test_dir, "test");
    assert!(store.cached_semantics(&sem.tree_hash).unwrap().is_some());

    // Containers: semantics, working, validate (patched), baseline (test-only); every one torn down.
    let cmds = sb.commands();
    assert!(cmds.iter().filter(|c| c.as_str() == "make").count() >= 3, "variant builds in the working + two validation containers: {cmds:?}");
    assert_eq!(cmds.iter().filter(|c| c.contains("/tmp/regress")).count(), 2);
    assert!(cmds.iter().any(|c| c.contains("cat > 'test/test_regress.c'")));
    assert!(cmds.iter().any(|c| c.contains("cat > 'src/pkt.c'") && c.contains("n <= 64")));
    assert!(cmds.iter().any(|c| c.contains("make test")));
    assert!(sb.is_destroyed());

    // Artifacts.
    let kinds: std::collections::BTreeSet<String> = store.artifacts(c.scan).unwrap().into_iter().map(|a| a.kind).collect();
    for k in ["diff", "validation-log", "transcript", "run-log"] {
        assert!(kinds.contains(k), "{kinds:?}");
    }
    // Resume-safe: a second run finds nothing left.
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.starts_with("nothing to patch"), "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn judge_rejection_keeps_the_patch_unaccepted() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("superficial");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.patch.max_iterations = 1;
    let sb = scripted();
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("accepted 0 of 1 patch(es), 1 not accepted"), "{}", report.summary);
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(!p.validation.is_accepted());
    assert_eq!(p.validation.judge.as_ref().unwrap().verdict, "superficial");
    assert!(p.notes.contains("judge rejected iteration 1"), "{}", p.notes);
    assert!(!p.diff.is_empty(), "the diff is still recorded for the audit");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn skips_without_reproduced_clusters() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), Config::default(), scripted());
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.starts_with("nothing to patch (0 cluster(s)"), "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}
