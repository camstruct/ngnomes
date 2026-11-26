//! Layer 5 end to end on a fixture: semantics, test conventions, RCA,
//! patch agent, fresh-tree validation with a PoC+ regression test in the
//! project's suite (or a standalone driver where the suite cannot decide),
//! judge, and the record.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_analysis::{extract, FactsOptions};
use ngnomes_core::config::Config;
use ngnomes_core::domain::{now, BuildProfile, CodeLocation, CrashSignature, CweFamily, DefectCluster, ExpectedSignal, ReachabilitySignals, RegressionKind, ReproOutcome, Reproducer, RunRecord, Severity, TestBaseline, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_llm::{ChatRequest, ChatResponse, LlmProvider, Role, ToolCall, Usage};
use ngnomes_orchestrator::{inventory, Layer, LayerContext};
use ngnomes_patch::PatchLayer;
use ngnomes_sandbox::{ScriptedProvider, ScriptedSandbox};
use ngnomes_store::{MemoryStore, Store};
use serde_json::json;
use uuid::Uuid;

const PKT_C: &str = "#include <string.h>\n#include <stdlib.h>\n#include \"pkt.h\"\n#include \"pkt_internal.h\"\nstatic int ok(unsigned n) { return n <= 65; }\npkt_t *pkt_new(void) { pkt_t *p = malloc(sizeof *p); p->len = 0; return p; }\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n) {\n    if (!ok(n)) return -1;\n    memcpy(p->buf, d, n);\n    p->len = n;\n    return 0;\n}\n";

const TEST_C: &str = "#include \"pkt.h\"\nstatic int test_small(void) {\n    pkt_t *p = pkt_new();\n    return pkt_parse(p, (const unsigned char*)\"abc\", 3);\n}\nint main(void) {\n    int failed = 0;\n    failed += test_small() != 0;\n    return failed;\n}\n";
const NEW_TEST: &str = "static int test_too_long(void) {\n    unsigned char d[80] = {0};\n    pkt_t *p = pkt_new();\n    return pkt_parse(p, d, 65) == -1 ? 0 : 1;\n}\n";

fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-patch-{}", Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/pkt.h", "struct pkt; typedef struct pkt pkt_t;\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n);\npkt_t *pkt_new(void);\n"),
        ("src/pkt_internal.h", "struct pkt { unsigned char buf[64]; unsigned len; };\n"),
        ("src/pkt.c", PKT_C),
        ("src/main.c", "#include \"pkt.h\"\nint main(void) { pkt_t *p = pkt_new(); return pkt_parse(p, (const unsigned char*)\"x\", 1); }\n"),
        ("test/test_pkt.c", TEST_C),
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
    ScanScope { root: root.to_path_buf(), kind: ScanKind::Full, operator: "cam".into() }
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
        triage: None, trigger: Default::default(),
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
    r.runs = vec![RunRecord { iteration: 0, build_command: BUILD.into(), run_command: RUN.into(), executions: 1, repeat: Some(1), exit_code: Some(1), outcome: ReproOutcome::SanitizerError, signature: Some(sig), matched_expected: true, reachability: r.reachability.clone(), artifacts: vec![], duration_ms: 1, observation: None, peer: None, campaign: None, capped_allocation: None, unfinished: None }];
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

/// What the scripted agents do about tests.
#[derive(Clone, Copy, PartialEq)]
enum Tests {
    /// Conventions are found; the test is appended to the project's suite.
    InSuite,
    /// Conventions are found, but the suite passes on the unpatched tree
    /// with the test in it; a standalone driver follows.
    Fallback,
    /// The conventions agent never submits; a standalone driver.
    Unknown,
    /// Conventions are found and the test goes into the suite, but the
    /// patch agent stops without validating or submitting.
    Unchecked,
    /// The conventions agent keeps submitting one sound suite beside one
    /// the tree contradicts, until its steps run out.
    Salvage,
}

/// Semantics, test conventions, RCA, patch agent, judge.
struct RoutingMock {
    requests: Mutex<Vec<ChatRequest>>,
    judge_verdict: &'static str,
    tests: Tests,
    /// The guidelines agent finds a style document and a lint command.
    guidelines: bool,
    /// The lint command it proposes.
    lint: &'static str,
    /// The model stops answering at the first request `DownAt` names, and
    /// every call fails after it.
    outage: Option<(AtomicBool, DownAt)>,
}

/// Whether a request, by its system prompt and tool results, is the one
/// at which the model stops answering.
type DownAt = fn(&str, &[&str]) -> bool;
impl RoutingMock {
    fn new(judge_verdict: &'static str) -> Arc<Self> {
        Self::with(judge_verdict, Tests::InSuite)
    }
    fn with(judge_verdict: &'static str, tests: Tests) -> Arc<Self> {
        Arc::new(Self { requests: Mutex::new(vec![]), judge_verdict, tests, guidelines: false, lint: "make style", outage: None })
    }
    fn with_guidelines() -> Arc<Self> {
        Self::with_lint("make style", Tests::InSuite)
    }
    /// The guidelines agent proposes `lint`.
    fn with_lint(lint: &'static str, tests: Tests) -> Arc<Self> {
        Arc::new(Self { requests: Mutex::new(vec![]), judge_verdict: "root_cause", tests, guidelines: true, lint, outage: None })
    }
    fn down_when(tests: Tests, when: DownAt) -> Arc<Self> {
        Arc::new(Self { requests: Mutex::new(vec![]), judge_verdict: "root_cause", tests, guidelines: false, lint: "make style", outage: Some((AtomicBool::new(false), when)) })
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
        if let Some((down, when)) = &self.outage {
            if down.load(Ordering::SeqCst) || when(&system, &tool_msgs) {
                down.store(true, Ordering::SeqCst);
                return Err(ngnomes_core::error::Error::Provider("the model is not answering".into()));
            }
        }
        let mut resp = if system.contains("how its maintainers would want a bug fix") {
            ChatResponse::calls(vec![ToolCall { id: "s".into(), name: "submit_semantics".into(), arguments: json!({"style": ["4-space indent", "K&R braces"], "error_handling": ["return -1 on error"], "contracts": ["pkt_parse accepts up to 64 bytes"], "fix_examples": []}) }])
        } else if system.contains("ask of a contribution") && self.guidelines {
            match tool_msgs.len() {
                0 => ChatResponse::calls(vec![ToolCall { id: "l".into(), name: "try_lint".into(), arguments: json!({"name": "style", "command": self.lint, "covers": "src/ and test/", "probe_file": "src/pkt.c", "probe_text": "\tint tabbed;"}) }]),
                _ => ChatResponse::calls(vec![ToolCall { id: "g".into(), name: "submit_guidelines".into(), arguments: json!({"rules": [{"topic": "code_style", "rule": "Never call strcpy; use the bounded copy helpers.", "source": "docs/STYLE.md", "quote": "strcpy is banned in this code base."}], "lint": [{"command": self.lint}]}) }]),
            }
        } else if system.contains("write, organise and wire their tests") {
            let suite = |snippet: &str| json!({"suites": [{"name": "make test", "kind": "one C program of test functions", "covers": "src/pkt.c: parsing and lengths", "files": ["test/test_pkt.c"], "dirs": ["test"],
                "add_test": "add a static int test_<what>(void) returning 0 on success above main, and a `failed += test_<what>() != 0;` line in main", "new_file": "", "registration": ["Makefile"],
                "example": {"file": "test/test_pkt.c", "name": "test_small", "snippet": snippet}}]});
            match (self.tests, tool_msgs.len()) {
                (Tests::Unknown, _) => ChatResponse::text("the tests are in test/"),
                (Tests::Salvage, _) => {
                    let mut record = suite("static int test_small(void) {\n    pkt_t *p = pkt_new();\n    return pkt_parse(p, (const unsigned char*)\"abc\", 3);\n}");
                    let mut ghost = record["suites"][0].clone();
                    ghost["name"] = json!("fuzz corpus");
                    ghost["files"] = json!(["fuzz/regress.c"]);
                    record["suites"].as_array_mut().unwrap().push(ghost);
                    ChatResponse::calls(vec![ToolCall { id: "t".into(), name: "submit_test_conventions".into(), arguments: record }])
                }
                (_, 0) => ChatResponse::calls(vec![ToolCall { id: "g".into(), name: "grep".into(), arguments: json!({"pattern": "test_small", "path_prefix": "test"}) }]),
                // An invented example is refused; the quoted one is accepted.
                (_, 1) => ChatResponse::calls(vec![ToolCall { id: "t0".into(), name: "submit_test_conventions".into(), arguments: suite("static int test_null(void) {\n    return pkt_parse(NULL, NULL, 0) == -1 ? 0 : 1;\n}") }]),
                _ => ChatResponse::calls(vec![ToolCall { id: "t1".into(), name: "submit_test_conventions".into(), arguments: suite("static int test_small(void) {\n    pkt_t *p = pkt_new();\n    return pkt_parse(p, (const unsigned char*)\"abc\", 3);\n}") }]),
            }
        } else if system.contains("ROOT-CAUSE ANALYSIS") {
            match tool_msgs.len() {
                0 => ChatResponse::calls(vec![ToolCall { id: "e".into(), name: "reproduction_evidence".into(), arguments: json!({}) }]),
                1 => ChatResponse::calls(vec![ToolCall { id: "bad".into(), name: "submit_root_cause".into(), arguments: json!({"creation_site": "nonexistent_fn", "manifestation_site": "pkt_parse", "invariant_violated": "x", "fix_strategy": "y", "confidence": 0.5}) }]),
                _ => ChatResponse::calls(vec![ToolCall { id: "rc".into(), name: "submit_root_cause".into(), arguments: json!({"creation_site": "ok", "creation_landmarks": "the <= 65 comparison", "manifestation_site": "pkt_parse", "invariant_violated": "n must be <= sizeof buf (64)", "fix_strategy": "make ok() reject n > 64", "why_not_at_manifestation": "ok() is the single validation point every caller relies on", "confidence": 0.9}) }]),
            }
        } else if system.contains("ROOT-CAUSE PATCH") {
            let last = tool_msgs.last().copied().unwrap_or("");
            let call = |id: &str, name: &str, arguments: serde_json::Value| ChatResponse::calls(vec![ToolCall { id: id.into(), name: name.into(), arguments }]);
            let fix = || call("e1", "edit_file", json!({"path": "src/pkt.c", "find": "return n <= 65;", "replace": "return n <= 64;"}));
            let add = || call("t1", "edit_file", json!({"path": "test/test_pkt.c", "find": "int main(void) {", "replace": format!("{NEW_TEST}int main(void) {{")}));
            let register = || call("t2", "edit_file", json!({"path": "test/test_pkt.c", "find": "    return failed;", "replace": "    failed += test_too_long() != 0;\n    return failed;"}));
            let driver = || call("w1", "write_file", json!({"path": "test/test_regress.c", "content": "#include \"pkt.h\"\nint main(void){ unsigned char d[80]={0}; pkt_t *p = pkt_new(); return pkt_parse(p, d, 65) == -1 ? 0 : 1; }\n"}));
            let standalone = || call("v1", "validate_patch", json!({"regression_test_command": REGRESS}));
            let submit = || call("s1", "submit_patch", json!({"rationale": "ok() is the creation site: it admitted n == 65 for a 64-byte buffer; the test asserts pkt_parse rejects 65"}));
            let flow = if self.tests == Tests::Salvage { Tests::InSuite } else { self.tests };
            match (flow, tool_msgs.len()) {
                (_, 0) => fix(),
                (Tests::InSuite, 1) => call("r1", "run_reproducers", json!({})),
                // A standalone command is refused while the suite decides.
                (Tests::InSuite, 2) => standalone(),
                (Tests::InSuite, 3) => add(),
                (Tests::InSuite, 4) => register(),
                (Tests::InSuite, 5) => call("rt", "run_tests", json!({})),
                (Tests::InSuite, 6) => call("v2", "validate_patch", json!({})),
                (Tests::Unchecked, 1) => add(),
                (Tests::Unchecked, 2) => register(),
                (Tests::Fallback, 1) => add(),
                (Tests::Fallback, 2) => register(),
                (Tests::Fallback, 3) => call("v0", "validate_patch", json!({})),
                (Tests::Fallback, 4) => driver(),
                (Tests::Fallback, 5) => standalone(),
                (Tests::Unknown, 1) => call("r1", "run_reproducers", json!({})),
                (Tests::Unknown, 2) => driver(),
                (Tests::Unknown, 3) => standalone(),
                _ if last.contains("VALIDATED.") && !last.contains("NOT VALIDATED") => submit(),
                _ => ChatResponse::text("giving up"),
            }
        } else if system.contains("strict reviewer") {
            ChatResponse::text(json!({"verdict": self.judge_verdict, "reasoning": "quoted: return n <= 64;"}).to_string())
        } else {
            ChatResponse::text("{}")
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

fn scripted() -> Arc<ScriptedSandbox> {
    let sb = Arc::new(ScriptedSandbox::new());
    sb.with_file("src/pkt.c", PKT_C);
    sb.with_file("test/test_pkt.c", TEST_C);
    sb.on_stdout("gcov", "DUMPED");
    sb.with_file(ngnomes_repro::coverage::DUMP_PATH, GCOV);
    // A standalone driver: passes on the patched tree (first call), fails on the unpatched one (second).
    sb.on_sequence("/tmp/regress", vec![(0, ""), (1, "regression: pkt_parse accepted 65 bytes")]);
    sb
}

/// The cluster's reproducers fire on the unpatched tree, the first `times`
/// times one is run: the patch layer replays each there before any edit,
/// and only one that fires there can show that a patch silences it.
fn fires_unpatched(sb: &ScriptedSandbox, times: usize) {
    sb.on_sequence(RUN, vec![(1, OVERFLOW_AT_9); times]);
}

/// The project's suite with the new test in it: passes on the pristine
/// variant image, in the working container and on the patched tree, and
/// fails on the unpatched tree.
fn suite_detects(sb: &ScriptedSandbox) {
    sb.on_sequence("make test", vec![(0, ""), (0, ""), (0, ""), (2, "test_too_long failed")]);
}

#[tokio::test]
async fn patches_validates_on_fresh_trees_and_records_everything() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("root_cause");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    fires_unpatched(&sb, 1);
    suite_detects(&sb);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (cand, cluster) = seed(&root, &store, c.scan, &cfg);

    let report = PatchLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.starts_with("1 cluster(s) to patch; semantics mined; test conventions mined (1 suite(s): make test)"), "{s}");
    assert!(s.contains("accepted 1 of 1 patch(es)"), "{s}");
    assert!(s.contains("first: memcpy into p->buf overflows by one (2 file(s), with regression test)"), "{s}");
    assert_eq!(llm.count("would want a bug fix"), 1);
    assert_eq!(llm.count("write, organise and wire their tests"), 3, "a search, a refused record, the accepted one");
    assert_eq!(llm.count("ROOT-CAUSE ANALYSIS"), 3, "evidence, a refused submission, the accepted one");
    assert_eq!(llm.count("ROOT-CAUSE PATCH"), 8, "fix, reproducers, refused standalone command, test, registration, suite, validate, submit");
    assert_eq!(llm.count("strict reviewer"), 1);

    // The conventions are evidence from the tree, persisted and cached.
    let tests = store.test_conventions(c.scan).unwrap().unwrap();
    assert_eq!(tests.suites[0].files, vec!["test/test_pkt.c"]);
    assert!(tests.fingerprint.contains_key("test/test_pkt.c") && tests.fingerprint.contains_key("Makefile"));
    assert!(store.cached_test_conventions(&tests.tree_hash).unwrap().is_some());
    // The patch agent was told where and how this project tests.
    let task = llm.requests.lock().unwrap().iter().find(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("ROOT-CAUSE PATCH"))).unwrap().messages.iter().find(|m| m.role == Role::User).unwrap().content.clone();
    for needle in ["suite `make test`", "test files to append to: test/test_pkt.c", "failed += test_<what>() != 0;", "static int test_small(void) {", "REQUIRED, in one of these suites", "`make test` against the address+undefined build; passes on the unpatched tree"] {
        assert!(task.contains(needle), "{needle}: {task}");
    }
    let refused = llm.requests.lock().unwrap().iter().flat_map(|r| r.messages.clone()).any(|m| m.role == Role::Tool && m.content.contains("this project's own test command decides the regression test"));
    assert!(refused, "a standalone command is refused while the suite decides");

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
    assert_eq!(v.regression_test_kind, Some(RegressionKind::ProjectSuite));
    assert_eq!((v.regression_test_fails_before, v.regression_test_passes_after), (Some(true), Some(true)));
    assert!(v.circumvention_flags.is_empty(), "{:?}", v.circumvention_flags);
    assert_eq!(v.judge.as_ref().unwrap().verdict, "root_cause");
    assert!(p.diff.contains("--- a/src/pkt.c\n+++ b/src/pkt.c") && p.diff.contains("-static int ok(unsigned n) { return n <= 65; }\n+static int ok(unsigned n) { return n <= 64; }"), "{}", p.diff);
    assert!(p.diff.contains("--- a/test/test_pkt.c\n+++ b/test/test_pkt.c") && p.diff.contains("+static int test_too_long(void) {") && p.diff.contains("+    failed += test_too_long() != 0;"), "{}", p.diff);
    assert!(!p.diff.lines().any(|l| l.starts_with('-') && !l.starts_with("---") && l.contains("test_small")), "the existing test is untouched: {}", p.diff);
    assert_eq!(p.files_changed, vec!["src/pkt.c", "test/test_pkt.c"]);
    assert_eq!(p.regression_test.as_deref(), Some("test/test_pkt.c"));
    assert_eq!(p.regression_test_command.as_deref(), Some("make test"));
    let rc = p.root_cause.as_ref().unwrap();
    assert_eq!(rc.creation_site, "ok");
    assert!(p.rationale.contains("creation site"));
    assert_eq!(p.iterations, 1);
    assert!(p.notes.is_empty(), "{}", p.notes);

    // Semantics persisted and cached by tree hash.
    let sem = store.semantics(c.scan).unwrap().unwrap();
    assert_eq!(sem.style, vec!["4-space indent", "K&R braces"]);
    assert!(store.cached_semantics(&sem.tree_hash).unwrap().is_some());

    // Containers: semantics, suite baseline, working, validate (patched), baseline (test changes only); every one torn down.
    let cmds = sb.commands();
    assert!(cmds.iter().filter(|c| c.as_str() == "make").count() >= 3, "variant builds in the working + two validation containers: {cmds:?}");
    assert_eq!(cmds.iter().filter(|c| c.as_str() == "make test").count(), 4, "pristine image, working container, patched tree, unpatched tree: {cmds:?}");
    assert_eq!(cmds.iter().filter(|c| c.contains("/tmp/regress")).count(), 0, "no standalone driver ran");
    // The unpatched-tree check carries the test changes and not the fix:
    // the fix is written twice (working container, patched tree), the
    // finished test three times (working, patched, unpatched).
    assert_eq!(cmds.iter().filter(|c| c.contains("cat > 'src/pkt.c'") && c.contains("n <= 64")).count(), 2, "{cmds:?}");
    assert_eq!(cmds.iter().filter(|c| c.contains("cat > 'test/test_pkt.c'") && c.contains("failed += test_too_long")).count(), 3, "{cmds:?}");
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
async fn a_standalone_driver_is_accepted_only_after_the_suite_proved_unable() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::with("root_cause", Tests::Fallback);
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    // `make test` passes everywhere, the unpatched tree included.
    let sb = scripted();
    fires_unpatched(&sb, 1);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("accepted 1 of 1 patch(es)"), "{}", report.summary);
    let tool_results: Vec<String> = llm.requests.lock().unwrap().iter().flat_map(|r| r.messages.clone()).filter(|m| m.role == Role::Tool).map(|m| m.content).collect();
    assert!(tool_results.iter().any(|t| t.contains("NOT VALIDATED: regression test does not fail on the unpatched tree") && t.contains("a standalone driver is now accepted")), "{tool_results:?}");
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(p.validation.is_accepted(), "{:?}", p.validation.failures());
    assert_eq!(p.validation.regression_test_kind, Some(RegressionKind::Standalone));
    assert_eq!(p.regression_test_command.as_deref(), Some(REGRESS));
    assert_eq!(sb.commands().iter().filter(|c| c.contains("/tmp/regress")).count(), 2);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn a_run_that_ends_on_a_refused_record_keeps_the_suites_the_tree_bears_out() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::with("root_cause", Tests::Salvage);
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.patch.tests_max_steps = 3;
    let sb = scripted();
    fires_unpatched(&sb, 1);
    suite_detects(&sb);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("test conventions mined (1 suite(s): make test)") && report.summary.contains("accepted 1 of 1 patch(es)"), "{}", report.summary);
    let tests = store.test_conventions(c.scan).unwrap().unwrap();
    assert_eq!(tests.suites.len(), 1);
    assert!(tests.notes.contains("without what the tree contradicted: fuzz corpus: `fuzz/regress.c` is not a file in the tree"), "{}", tests.notes);
    assert!(store.cached_test_conventions(&tests.tree_hash).unwrap().is_some());
    assert_eq!(store.patches(c.scan).unwrap()[0].validation.regression_test_kind, Some(RegressionKind::ProjectSuite));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn without_conventions_the_test_is_best_effort_and_nothing_is_cached() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::with("root_cause", Tests::Unknown);
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    fires_unpatched(&sb, 1);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("test conventions mined (none identified)") && report.summary.contains("accepted 1 of 1 patch(es)"), "{}", report.summary);
    assert_eq!(llm.count("write, organise and wire their tests"), 3, "a text reply is answered with a reminder, twice");
    let tests = store.test_conventions(c.scan).unwrap().unwrap();
    assert!(!tests.known() && tests.notes.contains("ended without submitting"), "{}", tests.notes);
    assert!(store.cached_test_conventions(&tests.tree_hash).unwrap().is_none(), "a run that was cut short decides no later scan");
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(!p.validation.regression_test_required);
    assert_eq!(p.validation.regression_test_kind, Some(RegressionKind::Standalone));
    assert_eq!(p.regression_test.as_deref(), Some("test/test_regress.c"));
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
    fires_unpatched(&sb, 1);
    suite_detects(&sb);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("accepted 0 of 1 patch(es), 1 not accepted"), "{}", report.summary);
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(!p.validation.is_accepted());
    assert_eq!(p.validation.judge.as_ref().unwrap().verdict, "superficial");
    assert!(p.notes.contains("judge rejected iteration 1"), "{}", p.notes);
    assert_eq!(p.why_not_accepted(), "judge: superficial");
    let mut unchecked = ngnomes_core::domain::Patch::new(p.candidate);
    unchecked.notes = "edits were never validated".into();
    assert_eq!(unchecked.why_not_accepted(), "edits were never validated", "an empty record is not a failure of every criterion");
    assert!(!p.diff.is_empty(), "the diff is still recorded for the audit");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn the_next_iteration_is_given_the_last_validation_report() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("superficial");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.patch.max_iterations = 2;
    let sb = scripted();
    fires_unpatched(&sb, 1);
    suite_detects(&sb);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    PatchLayer::new().run(&c).await.unwrap();
    assert_eq!(store.patches(c.scan).unwrap()[0].iterations, 2);
    let tasks: Vec<String> = llm.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone())).collect();
    let second = tasks.iter().find(|t| t.contains("=== Prior iterations")).expect("a second iteration task");
    assert!(second.contains("Report of the last validation run"), "the second iteration sees what the first validation reported: {second}");
    assert!(second.contains("Reviewer critique of the last submission"));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn edits_the_agent_never_validated_are_validated_once_by_code() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::with("root_cause", Tests::Unchecked);
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.patch.max_iterations = 1;
    let sb = scripted();
    fires_unpatched(&sb, 1);
    // Pristine baseline, the patched tree, the unpatched tree with the test.
    sb.on_sequence("make test", vec![(0, ""), (0, ""), (2, "test_too_long failed")]);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = PatchLayer::new().run(&c).await.unwrap();
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(p.validation.is_accepted(), "{} / {:?} / {}", report.summary, p.validation.failures(), p.notes);
    assert!(p.rationale.contains("ran out of steps"), "{}", p.rationale);
    assert_eq!(p.validation.judge.as_ref().unwrap().verdict, "root_cause");
    fs::remove_dir_all(&root).ok();
}

/// A validation that passed but was never submitted (the steps ran out
/// right after it, or the agent answered in text) is not accepted on the
/// agent's silence: the judge reviews it as it would have on submission.
#[tokio::test]
async fn a_validation_the_agent_did_not_submit_still_goes_to_the_judge() {
    for (verdict, accepted) in [("superficial", false), ("root_cause", true)] {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let llm = RoutingMock::new(verdict);
        let mut cfg = Config::default();
        cfg.pipeline.max_parallel_agents = 1;
        cfg.patch.max_iterations = 1;
        // validate_patch is the seventh and last step; submit_patch would be the eighth.
        cfg.patch.step_schedule = vec![7];
        let sb = scripted();
        fires_unpatched(&sb, 1);
        suite_detects(&sb);
        let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
        seed(&root, &store, c.scan, &cfg);
        let report = PatchLayer::new().run(&c).await.unwrap();
        let p = &store.patches(c.scan).unwrap()[0];
        assert_eq!(llm.count("strict reviewer"), 1, "{verdict}: {}", report.summary);
        assert_eq!(p.validation.judge.as_ref().map(|j| j.verdict.as_str()), Some(verdict));
        assert_eq!(p.validation.is_accepted(), accepted, "{verdict}: {} / {}", report.summary, p.notes);
        assert!(report.summary.contains(if accepted { "accepted 1 of 1" } else { "accepted 0 of 1" }), "{}", report.summary);
        if accepted {
            assert!(p.rationale.contains("did not submit"), "{}", p.rationale);
        } else {
            assert!(p.notes.contains("judge rejected") && !p.notes.contains("validation did not pass"), "{}", p.notes);
            assert_eq!(p.why_not_accepted(), "judge: superficial");
        }
        fs::remove_dir_all(&root).ok();
    }
    // The judge rejects the first submission; the second iteration
    // validates again and stops before submitting. The rejection is not
    // lost: the edits are judged again.
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("superficial");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.patch.max_iterations = 2;
    cfg.patch.step_schedule = vec![8, 7];
    let sb = scripted();
    fires_unpatched(&sb, 1);
    // Pristine baseline; then per iteration the working container, the patched tree and the unpatched one.
    sb.on_sequence("make test", vec![(0, ""), (0, ""), (0, ""), (2, "test_too_long failed"), (0, ""), (0, ""), (2, "test_too_long failed")]);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = PatchLayer::new().run(&c).await.unwrap();
    let p = &store.patches(c.scan).unwrap()[0];
    assert_eq!((llm.count("strict reviewer"), p.iterations), (2, 2), "{}", report.summary);
    assert!(!p.validation.is_accepted() && report.summary.contains("accepted 0 of 1"), "{} / {}", report.summary, p.notes);
    assert_eq!(p.validation.judge.as_ref().map(|j| j.verdict.as_str()), Some("superficial"));
    fs::remove_dir_all(&root).ok();
}

/// The model stops answering right after the agent's edits validated,
/// before it could submit them. A judge asked after the model failed
/// abstains, which reads as a pass: the edits are not put to the judge,
/// and the patch is recorded as cut short, which a resumed scan makes
/// again. The cluster's own token cap stopping the agent there binds the
/// agent alone: the judge still reviews the edits it left, and they are
/// accepted on its verdict, so a capped cluster is decided and not made
/// again on every resume.
#[tokio::test]
async fn validated_edits_a_stopped_agent_left_are_judged_only_when_the_judge_can_be_asked() {
    for capped in [false, true] {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        // Down from the step that would submit the validated edits.
        let llm = if capped { RoutingMock::new("root_cause") } else { RoutingMock::down_when(Tests::InSuite, |system, tools| system.contains("ROOT-CAUSE PATCH") && tools.last().is_some_and(|m| m.contains("VALIDATED.") && !m.contains("NOT VALIDATED"))) };
        let mut cfg = Config::default();
        cfg.pipeline.max_parallel_agents = 1;
        cfg.patch.max_iterations = 1;
        if capped {
            // Seven steps of 120 fresh tokens: the cap is met at the step that would submit.
            cfg.patch.max_tokens_per_cluster = 7 * 120;
        }
        let sb = scripted();
        fires_unpatched(&sb, 1);
        suite_detects(&sb);
        let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
        seed(&root, &store, c.scan, &cfg);
        let report = PatchLayer::new().run(&c).await.unwrap();
        let p = &store.patches(c.scan).unwrap()[0];
        let why = format!("capped {capped}: {} / {}", report.summary, p.notes);
        assert!(p.validation.failures().is_empty(), "the validation passed: {why}");
        if capped {
            assert_eq!(llm.count("strict reviewer"), 1, "the judge reviews what a capped agent left: {why}");
            assert!(p.validation.is_accepted() && !p.was_interrupted(), "{why}");
            assert!(report.summary.contains("accepted 1 of 1"), "{why}");
        } else {
            assert_eq!(llm.count("strict reviewer"), 0, "{why}");
            assert!(p.validation.judge.is_none() && !p.validation.is_accepted() && p.was_interrupted() && p.rationale.is_empty(), "{why} / {}", p.rationale);
            assert!(report.summary.contains("accepted 0 of 1") && report.summary.contains("1 cut short"), "{why}");
        }
        fs::remove_dir_all(&root).ok();
    }
}

/// Edits the agent had not validated when the model stopped: with the
/// judge on they are neither checked nor judged, and the patch is made
/// again on resume; with it off the checks decide, as they would have on
/// a submission.
#[tokio::test]
async fn unvalidated_edits_a_stopped_model_left_are_accepted_only_on_the_checks() {
    for judge in [true, false] {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        // Down from the step after the last edit.
        let llm = RoutingMock::down_when(Tests::Unchecked, |system, tools| system.contains("ROOT-CAUSE PATCH") && tools.len() == 3);
        let mut cfg = Config::default();
        cfg.pipeline.max_parallel_agents = 1;
        cfg.patch.max_iterations = 1;
        cfg.patch.judge = judge;
        let sb = scripted();
        fires_unpatched(&sb, 1);
        // Pristine baseline, the patched tree, the unpatched tree with the test.
        sb.on_sequence("make test", vec![(0, ""), (0, ""), (2, "test_too_long failed")]);
        let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
        seed(&root, &store, c.scan, &cfg);
        let report = PatchLayer::new().run(&c).await.unwrap();
        let p = &store.patches(c.scan).unwrap()[0];
        let why = format!("judge {judge}: {} / {}", report.summary, p.notes);
        assert_eq!(llm.count("strict reviewer"), 0, "{why}");
        if judge {
            assert!(!p.validation.applies && !p.validation.is_accepted() && p.was_interrupted(), "neither checked nor judged, made again: {why}");
        } else {
            assert!(p.validation.is_accepted() && !p.was_interrupted() && p.rationale.contains("was stopped"), "{why} / {}", p.rationale);
        }
        fs::remove_dir_all(&root).ok();
    }
}

#[tokio::test]
async fn a_reproducer_that_does_not_build_on_the_unpatched_tree_ends_the_cluster() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("root_cause");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    suite_detects(&sb);
    // The stored driver does not compile, before any edit was made.
    sb.on(BUILD, 1, "repro.c:4:25: error: expected ';' before 'int'");
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("accepted 0 of 1 patch(es)"), "{}", report.summary);
    assert_eq!(llm.count("ROOT-CAUSE PATCH"), 0, "no patch can be validated, so none is attempted");
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(p.diff.is_empty() && !p.validation.is_accepted());
    assert!(p.notes.contains("does not build on the unpatched tree") && p.notes.contains("expected ';' before 'int'"), "{}", p.notes);
    fs::remove_dir_all(&root).ok();
}

/// A reproducer that builds and does not fire on the unpatched tree, in
/// the patch layer's own container (it found the plain library, its
/// signal needs other limits), shows nothing by its silence on a patched
/// tree: a patch that changes nothing would pass for one that mends the
/// defect. It is left out of the patch work, and with none left that
/// fires nothing is attempted.
#[tokio::test]
async fn a_reproducer_silent_on_the_unpatched_tree_shows_no_patch_works() {
    // Silent on the unpatched tree: nothing is attempted.
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("root_cause");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    suite_detects(&sb);
    sb.on(RUN, 0, "");
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("accepted 0 of 1 patch(es)"), "{}", report.summary);
    assert_eq!(llm.count("ROOT-CAUSE PATCH"), 0, "no patch could be shown to work, so none is attempted");
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(p.diff.is_empty() && !p.validation.is_accepted());
    assert!(p.notes.contains("no reproducer of the cluster fires on the unpatched tree") && p.notes.contains("NotReproduced, exit status Some(0)"), "{}", p.notes);
    fs::remove_dir_all(&root).ok();

    // Of two, the one that fires there is the patch's evidence, and the silent one is left out.
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::with("root_cause", Tests::Unknown), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    out_of_tree_with_a_sibling(&store, c.scan, vec![]);
    sb.on_sequence(RUN, vec![(1, OVERFLOW_AT_9), (0, "")]);
    sb.on(RUN, 0, "");
    let report = PatchLayer::new().run(&c).await.unwrap();
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(report.summary.contains("accepted 1 of 1 patch(es)"), "{} / {}", report.summary, p.notes);
    assert!(p.notes.contains("left out of the patch work, silent on the unpatched tree") && p.notes.contains("reproducer 2"), "{}", p.notes);
    // The replay on the unpatched tree ran both; the agent's and the validation's, the one that fired alone.
    let cmds = sb.commands();
    assert_eq!(cmds.iter().filter(|x| *x == "echo nobuild").count(), 1, "the silent one's build ran on the unpatched tree alone: {cmds:#?}");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn a_patch_is_held_to_the_projects_own_rules_and_lint() {
    let root = fixture();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::write(root.join("docs/STYLE.md"), "# Style\n\nstrcpy is banned in this code base.\n").unwrap();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::with_guidelines();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.patch.max_iterations = 2;
    let sb = scripted();
    fires_unpatched(&sb, 1);
    // Pristine baseline; then per iteration: the working container, the
    // patched tree, the unpatched tree with the test.
    sb.on_sequence("make test", vec![(0, ""), (0, ""), (0, ""), (2, "test_too_long failed"), (0, ""), (0, ""), (2, "test_too_long failed")]);
    // The guidelines agent's trial and the variant's baseline each run the
    // lint clean and then on the probe; the first validation finds the
    // patch's test in breach, the second finds nothing.
    sb.on_sequence("make style", vec![(0, ""), (1, "src/pkt.c:13: tab in indent"), (0, ""), (1, "src/pkt.c:13: tab in indent"), (1, "test/test_pkt.c:9: warning: use of strcpy is banned")]);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);

    let report = PatchLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("guidelines mined (1 rule(s) from 1 document(s), 0 external; lint: style)"), "{s}");
    let g = store.guidelines(c.scan).unwrap().unwrap();
    assert_eq!((g.lint[0].command.as_str(), g.lint_checked, g.external_allowed), ("make style", true, false));
    let tasks: Vec<String> = llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("ROOT-CAUSE PATCH"))).map(|r| r.messages.iter().find(|m| m.role == Role::User).unwrap().content.clone()).collect();
    for needle in ["The project's own rules for a change", "from docs/STYLE.md:\n- Never call strcpy; use the bounded copy helpers.", "The project's lint: `make style`."] {
        assert!(tasks[0].contains(needle), "{needle}: {}", tasks[0]);
    }
    // The first validation was refused for the lint alone, and the next
    // iteration was shown what the lint said.
    let refused = llm.requests.lock().unwrap().iter().flat_map(|r| r.messages.clone()).find(|m| m.role == Role::Tool && m.content.contains("NOT VALIDATED: the project")).unwrap().content;
    assert!(refused.contains("NOT VALIDATED: the project's lint reports new findings\n") && refused.contains("NEW FINDINGS") && refused.contains("use of strcpy is banned"), "{refused}");
    let second = tasks.last().unwrap();
    assert!(second.contains("Last validation failed on: the project's lint reports new findings") && second.contains("test/test_pkt.c:9: warning: use of strcpy is banned"), "{second}");
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(p.validation.is_accepted(), "{s} / {:?} / {}", p.validation.failures(), p.notes);
    assert_eq!((p.validation.lint_clean, p.iterations), (Some(true), 2));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn a_patch_sharing_a_new_file_name_with_another_is_written_again() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("root_cause");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    fires_unpatched(&sb, 1);
    suite_detects(&sb);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (cand, cluster) = seed(&root, &store, c.scan, &cfg);
    // Two accepted patches that both create test/test_next.c: another
    // cluster's, stored first, and this cluster's.
    let accepted = ngnomes_core::domain::PatchValidation { applies: true, compiles: true, repro_mitigated: true, tests_pass: true, no_new_signal: true, ..Default::default() };
    let diff = "--- a/src/pkt.c\n+++ b/src/pkt.c\n@@ -5 +5 @@\n-static int ok(unsigned n) { return n <= 65; }\n+static int ok(unsigned n) { return n <= 64; }\n--- /dev/null\n+++ b/test/test_next.c\n@@ -0,0 +1 @@\n+int main(void){ return 0; }\n";
    let mut other = ngnomes_core::domain::Patch::new(Uuid::new_v4());
    other.cluster = Some(Uuid::new_v4());
    other.diff = diff.into();
    other.validation = accepted.clone();
    store.put_patch(c.scan, other.clone()).unwrap();
    let mut mine = ngnomes_core::domain::Patch::new(cand);
    mine.cluster = Some(cluster);
    mine.diff = diff.into();
    mine.validation = accepted;
    mine.root_cause = Some(ngnomes_core::domain::RootCause { creation_site: "ok".into(), manifestation_site: "pkt_parse".into(), invariant_violated: "n <= 64".into(), fix_strategy: "tighten ok()".into(), ..Default::default() });
    store.put_patch(c.scan, mine.clone()).unwrap();

    let report = PatchLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("1 of 1 patch(es) sharing a new file name with another written again under free names"), "{s}");
    assert_eq!(llm.count("ROOT-CAUSE ANALYSIS"), 0, "the accepted patch keeps its analysis");
    let task = llm.requests.lock().unwrap().iter().find(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("ROOT-CAUSE PATCH"))).unwrap().messages.iter().find(|m| m.role == Role::User).unwrap().content.clone();
    assert!(task.contains("This defect already has an accepted patch") && task.contains("Its new file(s) test/test_next.c carry names") && task.contains("+int main(void){ return 0; }"), "{task}");
    // The record is replaced in place; the other patch is untouched.
    let patches = store.patches(c.scan).unwrap();
    assert_eq!(patches.len(), 2);
    assert_eq!((patches[0].id, patches[0].diff.as_str()), (other.id, diff));
    assert_eq!(patches[1].id, mine.id);
    assert!(patches[1].validation.is_accepted() && !patches[1].diff.contains("test_next.c") && patches[1].diff.contains("test_too_long"), "{}", patches[1].diff);
    // Nothing collides any more: a second run has nothing to do.
    let again = PatchLayer::new().run(&c).await.unwrap();
    assert!(again.summary.starts_with("nothing to patch"), "{}", again.summary);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn a_numbered_test_name_is_changed_by_code_and_only_the_rename_is_checked() {
    let root = fixture();
    fs::write(root.join("test/test707.c"), "int main(void){ return 0; }\n").unwrap();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("root_cause");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (cand, cluster) = seed(&root, &store, c.scan, &cfg);
    let accepted = ngnomes_core::domain::PatchValidation { applies: true, compiles: true, repro_mitigated: true, tests_pass: true, no_new_signal: true, ..Default::default() };
    let diff = ngnomes_patch::diff::patch_text(&[
        ngnomes_patch::diff::FileChange { path: "src/pkt.c".into(), before: Some(PKT_C.into()), after: PKT_C.replace("n <= 65", "n <= 64") },
        ngnomes_patch::diff::FileChange { path: "test/test708.c".into(), before: None, after: "/* test708 */\nint main(void){ return 8; }\n".into() },
    ]);
    let mut other = ngnomes_core::domain::Patch::new(Uuid::new_v4());
    other.cluster = Some(Uuid::new_v4());
    other.diff = diff.clone();
    other.validation = accepted.clone();
    store.put_patch(c.scan, other).unwrap();
    let mut mine = ngnomes_core::domain::Patch::new(cand);
    mine.cluster = Some(cluster);
    mine.diff = diff;
    mine.regression_test = Some("test/test708.c".into());
    mine.validation = accepted;
    store.put_patch(c.scan, mine.clone()).unwrap();

    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("1 of 1 patch(es) sharing a new file name with another written again under free names"), "{}", report.summary);
    assert_eq!(llm.count("ROOT-CAUSE PATCH") + llm.count("ROOT-CAUSE ANALYSIS"), 0, "no agent is needed to change a number");
    let p = &store.patches(c.scan).unwrap()[1];
    assert_eq!((p.id, p.regression_test.as_deref()), (mine.id, Some("test/test709.c")));
    assert!(p.diff.contains("+++ b/test/test709.c") && p.diff.contains("+/* test709 */") && p.diff.contains("return 8;") && p.diff.contains("+static int ok(unsigned n) { return n <= 64; }"), "{}", p.diff);
    assert!(p.notes.contains("renumbered by code (708 → 709)") && p.validation.is_accepted(), "{}", p.notes);
    // The renamed tree was built and the suite run once on it; no reproducer ran again.
    let commands = sb.commands();
    assert!(commands.iter().any(|c| c.contains("cat > 'test/test709.c'")) && !commands.iter().any(|c| c.contains(".ngnomes-repro/repro")), "{commands:?}");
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

/// A bench decides "the scan reproduced the defect that commit fixed" by
/// code: the reproducers are run on the tree as scanned (the control),
/// then the upstream fix goes into a fresh container, the tree is rebuilt
/// and they run again. Silent with the defect's lines still run is that
/// defect; still firing is another; and a reproducer that does not fire
/// in the control counts for nothing.
#[tokio::test]
async fn an_upstream_fix_is_put_against_the_scans_reproducers() {
    use ngnomes_patch::diff::FileChange;
    use ngnomes_patch::upstream::{check, replays, verdict, State};
    const REPORT: &str = "==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000050 at pc 0x000000401234 bp 0x7ffc00000000 sp 0x7ffc00000000\nWRITE of size 65 at 0x602000000050 thread T0\n    #0 0x401234 in memcpy (/work/.ngnomes-repro/repro+0x401234)\n    #1 0x401300 in pkt_parse /work/src/pkt.c:9\n    #2 0x401400 in main /work/.ngnomes-repro/repro.c:3\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/pkt.c:9 in pkt_parse\n";
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    let (_, cluster) = seed(&root, &store, c.scan, &cfg);
    let before = (store.artifacts(c.scan).unwrap().len(), store.reproducers(c.scan).unwrap().len());
    let jobs = replays(&c).await.unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!((jobs[0].cluster.id, jobs[0].reproducers.len(), jobs[0].image.as_str()), (cluster, 1, "ngnomes/pkt-address-undefined:abc"));
    let id = jobs[0].reproducers[0].repro.id;

    // The reproducer's replays, in turn: the control (three, it fires on
    // each), a change elsewhere (it fires on the first, which ends it), the
    // fix (three, silent on each), and a second control (silent on each).
    let (fires, quiet) = ((1, REPORT), (0, ""));
    sb.on_sequence(RUN, vec![fires, fires, fires, fires, quiet, quiet, quiet, quiet, quiet, quiet]);
    // The control: nothing changed, and the reproducer fires as it did in the scan, every time.
    let control = check(&c, &jobs, &[]).await.unwrap();
    assert!(control.applies && control.compiles, "{}", control.report);
    assert_eq!(control.runs.iter().map(|r| (r.reproducer, r.state, r.replays.len())).collect::<Vec<_>>(), vec![(id, State::Fires, 3)]);

    // A change elsewhere: the same report comes back, so this is not the defect that change is about.
    let other = vec![FileChange { path: "src/main.c".into(), before: None, after: "#include \"pkt.h\"\nint main(void) { return 0; }\n".into() }];
    let v = verdict(&control, &check(&c, &jobs, &other).await.unwrap());
    assert_eq!((v.silenced.len(), v.still.clone()), (0, vec![id]));

    // The fix that mends the check: the reproducer builds, runs and says nothing.
    let fix = vec![FileChange { path: "src/pkt.c".into(), before: Some(PKT_C.into()), after: PKT_C.replace("n <= 65", "n <= 64") }];
    let fixed = check(&c, &jobs, &fix).await.unwrap();
    assert!(fixed.applies && fixed.compiles, "{}", fixed.report);
    assert_eq!((fixed.runs[0].state, fixed.runs[0].landmarks_reached), (State::Silent, Some(true)));
    let v = verdict(&control, &fixed);
    assert_eq!((v.silenced.clone(), v.silent_unreached.len(), v.still.len()), (vec![id], 0, 0));
    let ran = sb.commands();
    assert!(ran.iter().any(|x| x.contains("src/pkt.c") && x.contains("n <= 64")), "the fix is written into the container");
    assert!(ran.iter().any(|x| x.contains("make")), "the tree is rebuilt with the fix in");
    assert!(ran.iter().any(|x| x.contains(RUN)), "the reproducer is run again");

    // A reproducer that is silent on the tree as scanned is silenced by nothing.
    let quiet = check(&c, &jobs, &[]).await.unwrap();
    assert_eq!(quiet.runs[0].state, State::Silent);
    let v = verdict(&quiet, &fixed);
    assert!(v.silenced.is_empty() && v.still.is_empty(), "{v:?}");

    // A reproducer that runs out of time with the fix in never finished: that says nothing of the fix.
    sb.on_timeout(RUN);
    let slow = check(&c, &jobs, &fix).await.unwrap();
    assert_eq!(slow.runs[0].state, State::CouldNotRun, "{}", slow.report);
    assert_eq!(verdict(&control, &slow).could_not_run, vec![id]);

    // A fix that does not build says nothing about any reproducer.
    sb.on("make", 2, "pkt.c:5: error: expected ';'");
    let broken = check(&c, &jobs, &fix).await.unwrap();
    assert!(!broken.compiles && broken.runs[0].state == State::CouldNotRun, "{}", broken.report);
    let v = verdict(&control, &broken);
    assert_eq!((v.silenced.len(), v.could_not_run.clone()), (0, vec![id]));

    // No model was asked, and the scan's store is as it was.
    assert_eq!(c.tokens_used().calls, 0);
    assert_eq!((store.artifacts(c.scan).unwrap().len(), store.reproducers(c.scan).unwrap().len()), before);
}

/// Only coverage says the defect's lines still ran. Without it, a run
/// that ends on another report framed in the defect's function is silent
/// with its lines unknown, not silenced: the frame says the function ran,
/// not which of its lines did. An image kept without coverage builds its
/// reproducers without the coverage shim, which links only with coverage.
#[tokio::test]
async fn without_coverage_a_silent_run_says_nothing_of_the_defects_lines() {
    use ngnomes_patch::diff::FileChange;
    use ngnomes_patch::upstream::{check, replays, verdict, State};
    const OVERFLOW: &str = "==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000050 at pc 0x401234 bp 0x7ffc sp 0x7ffc\nWRITE of size 65 at 0x602000000050 thread T0\n    #0 0x401234 in __asan_memcpy (/usr/lib/libasan.so.8+0x1)\n    #1 0x401300 in pkt_parse /work/src/pkt.c:9\n    #2 0x401400 in main /work/.ngnomes-repro/repro.c:3\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/pkt.c:9 in pkt_parse\n";
    // With the fix in, another report in pkt_parse, on its first line.
    const OTHER: &str = "/work/src/pkt.c:8:9: runtime error: load of null pointer of type 'unsigned char'\n    #0 0x401300 in pkt_parse /work/src/pkt.c:8\n    #1 0x401400 in main /work/.ngnomes-repro/repro.c:3\n\nSUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /work/src/pkt.c:8:9\n";
    let fix = vec![FileChange { path: "src/pkt.c".into(), before: Some(PKT_C.into()), after: PKT_C.replace("n <= 65", "n <= 64") }];
    // An image kept without coverage, and one with coverage whose dump comes back empty.
    for kept_without_coverage in [true, false] {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let cfg = Config::default();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.with_file("src/pkt.c", PKT_C);
        let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
        seed(&root, &store, c.scan, &cfg);
        if kept_without_coverage {
            let mut p = store.build_profiles().unwrap().remove(0);
            p.image_coverage.insert("address+undefined".into(), false);
            store.put_build_profile(p).unwrap();
        }
        let jobs = replays(&c).await.unwrap();
        assert_eq!((jobs[0].settings.coverage, jobs[0].links_shim()), (!kept_without_coverage, !kept_without_coverage), "{:?}", jobs[0].settings.env);
        sb.on_sequence(RUN, vec![(1, OVERFLOW), (1, OVERFLOW), (1, OVERFLOW), (1, OTHER), (1, OTHER), (1, OTHER)]);
        let control = check(&c, &jobs, &[]).await.unwrap();
        assert_eq!(control.runs[0].state, State::Fires, "{}", control.report);
        let fixed = check(&c, &jobs, &fix).await.unwrap();
        assert_eq!((fixed.runs[0].state, fixed.runs[0].landmarks_reached), (State::Silent, None), "{}", fixed.report);
        let v = verdict(&control, &fixed);
        assert!(v.silenced.is_empty() && v.silent_unreached.len() == 1, "{v:?}");
        assert!(!fixed.report.contains("landmark lines still execute") && fixed.report.contains("coverage unknown"), "{}", fixed.report);
        assert_eq!(sb.commands().iter().any(|c| c.contains("-c .ngnomes-repro/ngnomes_shim.c")), !kept_without_coverage, "the shim is compiled only where it is linked");
        fs::remove_dir_all(&root).ok();
    }
}

const OVERFLOW_AT_9: &str = "==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000050 at pc 0x000000401234 bp 0x7ffc00000000 sp 0x7ffc00000000\nWRITE of size 65 at 0x602000000050 thread T0\n    #0 0x401234 in memcpy (/work/.ngnomes-repro/repro+0x401234)\n    #1 0x401300 in pkt_parse /work/src/pkt.c:9\n    #2 0x401400 in main /work/.ngnomes-repro/repro.c:3\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/pkt.c:9 in pkt_parse\n";

/// The fix of the fixture's defect, as an upstream commit would make it.
fn the_fix() -> Vec<ngnomes_patch::diff::FileChange> {
    vec![ngnomes_patch::diff::FileChange { path: "src/pkt.c".into(), before: Some(PKT_C.into()), after: PKT_C.replace("n <= 65", "n <= 64") }]
}

/// A context whose sandbox provider the test keeps, to read the specs of
/// the containers it made.
fn ctx_with(root: &Path, store: Arc<MemoryStore>, cfg: &Config, sb: Arc<ScriptedSandbox>) -> (LayerContext, Arc<ScriptedProvider>) {
    let provider = Arc::new(ScriptedProvider::new(sb));
    provider.with_image("ngnomes/pkt:abc").with_image("ngnomes/pkt-address-undefined:abc");
    let c = LayerContext::new(Uuid::new_v4(), scope(root), Arc::new(cfg.clone()), store, RoutingMock::new("root_cause"), provider.clone());
    (c, provider)
}

/// A replay is read as the reproduction was made: in a container held to
/// the reproduction layer's limits once the tree was built under the
/// sandbox's own, with the plain build's own directory dropped, and each
/// reproducer from an emptied directory holding its own files alone. A
/// record whose build makes nothing then runs nothing: never the binary
/// another cluster's replay built.
#[tokio::test]
async fn a_replay_runs_its_own_files_alone_without_the_plain_build() {
    use ngnomes_core::domain::BuildVariant;
    use ngnomes_patch::upstream::{check, replays};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    cfg.patch.memory = "4g".into();
    // A patch build bounded more tightly than the sanitizer build the replays rebuild.
    cfg.patch.build_timeout_secs = 300;
    cfg.reproduction.sanitizer_build_timeout_secs = 1500;
    let sb = scripted();
    let (c, provider) = ctx_with(&root, store.clone(), &cfg, sb.clone());
    let (cand, _) = seed(&root, &store, c.scan, &cfg);
    // An autotools tree built out of it twice: plain in .ngnomes/build, sanitized in .ngnomes/build-san.
    let mut p = store.build_profiles().unwrap().remove(0);
    p.plain.configure = vec!["mkdir -p .ngnomes/build".into(), "cd .ngnomes/build && ../../configure".into()];
    p.plain.build = vec!["cd .ngnomes/build && make".into()];
    p.sanitized = Some(BuildVariant { configure: vec!["mkdir -p .ngnomes/build-san".into(), "cd .ngnomes/build-san && ../../configure".into()], build: vec!["cd .ngnomes/build-san && make".into()], env: Default::default() });
    store.put_build_profile(p).unwrap();
    // A second cluster, whose reproducer's matched run built nothing: its binary was one an earlier run left.
    let cluster = DefectCluster { id: Uuid::new_v4(), members: vec![cand], representative: cand, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() };
    store.put_cluster(c.scan, cluster.clone()).unwrap();
    let src = store.put_artifact(c.scan, "reproducer-source", "test", b"/* B */\nint main(void){ return 0; }\n").unwrap();
    let mut other = store.reproducers(c.scan).unwrap().remove(0);
    other.id = Uuid::new_v4();
    other.cluster = Some(cluster.id);
    other.artifacts = vec![src.id];
    other.runs[0].build_command = "echo nobuild".into();
    store.put_reproducer(c.scan, other.clone()).unwrap();
    // And a second reproducer of the first cluster, its files of the same name as the first's.
    let src = store.put_artifact(c.scan, "reproducer-source", "test", b"/* C */\nint main(void){ return 0; }\n").unwrap();
    let (mut sibling, first) = (other.clone(), store.reproducers(c.scan).unwrap().remove(0));
    (sibling.id, sibling.cluster, sibling.artifacts) = (Uuid::new_v4(), first.cluster, vec![src.id]);
    store.put_reproducer(c.scan, sibling).unwrap();
    let jobs = replays(&c).await.unwrap();
    assert_eq!((jobs.len(), jobs[0].reproducers.len()), (2, 2));
    // The tree is rebuilt within the longer of the two layers' build timeouts, as the image's sanitizer build was.
    assert!(jobs.iter().all(|j| j.build_timeout_secs == 1500), "{:?}", jobs.iter().map(|j| j.build_timeout_secs).collect::<Vec<_>>());
    assert_eq!(jobs[0].settings.dirs.plain_apart(&jobs[0].inventory.sources), Some(".ngnomes/build"));
    sb.on(RUN, 1, OVERFLOW_AT_9);
    let control = check(&c, &jobs, &[]).await.unwrap();
    assert!(control.runs.iter().all(|r| r.state == ngnomes_patch::upstream::State::Fires), "{:?}", control.runs);
    let cmds = sb.commands();
    let at = |pred: &dyn Fn(&str) -> bool| cmds.iter().position(|x| pred(x)).unwrap_or_else(|| panic!("{cmds:#?}"));
    let dropped = at(&|x| x == "rm -rf -- '.ngnomes/build'");
    let built = at(&|x| x.starts_with("cd .ngnomes/build-san && make"));
    assert!(dropped < built, "the plain build is gone before the tree is built: {cmds:#?}");
    // The replays of B (another cluster) and of C (A's own): each its own file after an emptied
    // directory, its build, its runs, and nothing of A's in between.
    for marker in ["/* B */", "/* C */"] {
        let file = at(&|x| x.contains("cat > '.ngnomes-repro/repro.c'") && x.contains(marker));
        let cleared = cmds[..file].iter().rposition(|x| *x == ngnomes_repro::tools::clear_command()).unwrap_or_else(|| panic!("cleared before {marker}'s files"));
        let ran = file + cmds[file..].iter().position(|x| x == RUN).unwrap();
        assert!(cmds[cleared..ran].iter().all(|x| x != BUILD && !x.contains("/* header */")), "{marker} runs what its own commands make: {:#?}", &cmds[cleared..ran]);
        assert!(cmds[cleared..ran].iter().any(|x| x == "echo nobuild"));
    }
    // Every container of the check is created under the sandbox's own
    // limits, as the image's sanitizer build was, and builds the tree
    // under them; it holds the replays to the reproduction layer's limits,
    // not the patch layer's, from after the build to before the first run.
    let specs = provider.specs();
    assert!(!specs.is_empty() && specs.iter().all(|s| s.limits.is_none()), "{specs:?}");
    let limited = sb.limited();
    let wanted = ngnomes_sandbox::ResourceLimits { memory: cfg.reproduction.memory.clone(), cpus: cfg.reproduction.cpus, pids_limit: cfg.reproduction.pids_limit };
    assert_eq!(limited.len(), specs.len(), "{limited:?}");
    assert!(limited.iter().all(|(_, l)| *l == wanted), "{limited:?}");
    let first_run = at(&|x| x == RUN);
    assert!(limited.iter().all(|(n, _)| built < *n && *n <= first_run), "the build before the limits, the runs after them: {limited:?} {cmds:#?}");
    fs::remove_dir_all(&root).ok();
}

/// An autotools profile built out of the tree twice: plain in
/// `.ngnomes/build`, sanitized in `.ngnomes/build-san`, with this test
/// command; and a second reproducer of the seeded cluster whose matched
/// run built nothing (`echo nobuild`), its file `/* C */`.
fn out_of_tree_with_a_sibling(store: &MemoryStore, scan: Uuid, test: Vec<String>) {
    use ngnomes_core::domain::BuildVariant;
    let mut p = store.build_profiles().unwrap().remove(0);
    p.plain.configure = vec!["mkdir -p .ngnomes/build".into(), "cd .ngnomes/build && ../../configure".into()];
    p.plain.build = vec!["cd .ngnomes/build && make".into()];
    p.sanitized = Some(BuildVariant { configure: vec!["mkdir -p .ngnomes/build-san".into(), "cd .ngnomes/build-san && ../../configure".into()], build: vec!["cd .ngnomes/build-san && make".into()], env: Default::default() });
    p.test = test;
    p.test_baseline = None;
    store.put_build_profile(p).unwrap();
    let src = store.put_artifact(scan, "reproducer-source", "test", b"/* C */\nint main(void){ return 0; }\n").unwrap();
    let mut sibling = store.reproducers(scan).unwrap().remove(0);
    (sibling.id, sibling.artifacts) = (Uuid::new_v4(), vec![src.id]);
    sibling.runs[0].build_command = "echo nobuild".into();
    store.put_reproducer(scan, sibling).unwrap();
}

/// Every replay of a reproducer in `cmds` was made alone: after the
/// reproducer directory was emptied, with one reproducer's files written
/// (`/* header */` is the seeded one's, built by `BUILD`; `/* C */` the
/// sibling's, built by `echo nobuild`) and that reproducer's build alone.
/// Returns how many replays there were.
fn every_replay_alone(cmds: &[String]) -> usize {
    let clear = ngnomes_repro::tools::clear_command();
    let runs: Vec<usize> = cmds.iter().enumerate().filter(|(_, x)| *x == RUN).map(|(i, _)| i).collect();
    for &ran in &runs {
        let cleared = cmds[..ran].iter().rposition(|x| *x == clear).unwrap_or_else(|| panic!("no emptied directory before the run at {ran}: {cmds:#?}"));
        let between = &cmds[cleared..ran];
        let wrote = |marker: &str| between.iter().any(|x| x.contains("cat > '.ngnomes-repro/repro.c'") && x.contains(marker));
        let (own, other) = if wrote("/* C */") { (("/* C */", "echo nobuild"), ("/* header */", BUILD)) } else { (("/* header */", BUILD), ("/* C */", "echo nobuild")) };
        assert!(wrote(own.0) && !wrote(other.0), "one reproducer's files before the run at {ran}: {between:#?}");
        assert!(between.iter().any(|x| x == own.1) && !between.iter().any(|x| x == other.1), "its own build alone before the run at {ran}: {between:#?}");
    }
    runs.len()
}

/// The patch layer reads a reproducer as the reproduction made it and as
/// the upstream check replays it. Its validation's container drops the
/// plain build's own directory, where the suite does not run on it: a
/// reproducer that found the uninstrumented library there (with `find`,
/// say) fired on code no patch rebuilds, and a correct patch never
/// mitigated it. And each reproducer of the cluster is replayed from an
/// emptied reproducer directory holding its own files alone, so one whose
/// build makes nothing runs nothing, never its sibling's binary. The
/// directory is left with every reproducer's files, as `prepare` left it.
/// A record an earlier version stored with a header before each source
/// and script is replayed as it ran: the header taken off, a script's `#!`
/// line its first again and every line where the commands that edit it by
/// number put it. A file stored as it ran is replayed byte for byte.
#[tokio::test]
async fn a_record_is_replayed_as_it_ran_whatever_header_it_was_stored_with() {
    use ngnomes_patch::upstream::replays;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), scripted());
    seed(&root, &store, c.scan, &cfg);
    let mut r = store.reproducers(c.scan).unwrap().remove(0);
    let cand = store.candidates(c.scan).unwrap().remove(0);
    let (source, script) = ("#include \"pkt.h\"\nint main(void){ unsigned char d[80]={0}; pkt_t *p = pkt_new(); return pkt_parse(p, d, 65); }\n", "#!/bin/bash\nset -euo pipefail\nexec ./.ngnomes-repro/repro\n");
    let head = |shell: bool| ngnomes_repro::agent::header(&cand, &r, "$NGNOMES_CFLAGS", shell, false);
    let stored = [format!("{}{source}", head(false)), format!("{}{script}", head(true))];
    r.files = vec![".ngnomes-repro/repro.c".into(), ".ngnomes-repro/run.sh".into()];
    r.artifacts = stored.iter().map(|s| store.put_artifact(c.scan, "reproducer-source", "test", s.as_bytes()).unwrap().id).collect();
    store.replace_reproducers(c.scan, vec![r.clone()]).unwrap();
    let job = replays(&c).await.unwrap().remove(0);
    let files: Vec<(String, String)> = job.reproducers[0].files.clone();
    assert_eq!(files, vec![(".ngnomes-repro/repro.c".to_string(), source.to_string()), (".ngnomes-repro/run.sh".to_string(), script.to_string())]);
    // Stored as it ran: replayed byte for byte.
    r.artifacts = [source, script].iter().map(|s| store.put_artifact(c.scan, "reproducer-source", "test", s.as_bytes()).unwrap().id).collect();
    store.replace_reproducers(c.scan, vec![r]).unwrap();
    assert_eq!(replays(&c).await.unwrap().remove(0).reproducers[0].files, files);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn a_patch_is_validated_without_the_plain_build_and_each_reproducer_alone() {
    use ngnomes_patch::upstream::replays;
    use ngnomes_repro::tools::Evidence;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let (c, _provider) = ctx_with(&root, store.clone(), &cfg, sb.clone());
    seed(&root, &store, c.scan, &cfg);
    out_of_tree_with_a_sibling(&store, c.scan, vec![]);
    let job = replays(&c).await.unwrap().remove(0);
    assert_eq!(job.reproducers.len(), 2);
    assert_eq!(job.plain_dropped(), Some(".ngnomes/build"));
    sb.on(RUN, 1, OVERFLOW_AT_9);
    let evidence = Evidence { store: Arc::new(MemoryStore::new()), scan: c.scan, created_by: "test".into() };
    let (v, log, _) = ngnomes_patch::validate::validate(&c, &job, &the_fix(), &ngnomes_patch::validate::Regression::None, &evidence).await.unwrap();
    assert!(v.applies && v.compiles && !v.repro_mitigated, "{log}");
    let cmds = sb.commands();
    let at = |pred: &dyn Fn(&str) -> bool| cmds.iter().position(|x| pred(x)).unwrap_or_else(|| panic!("{cmds:#?}"));
    let (dropped, built) = (at(&|x| x == "rm -rf -- '.ngnomes/build'"), at(&|x| x == "cd .ngnomes/build-san && make"));
    assert!(dropped < built, "the plain build is gone before the patched tree is built: {cmds:#?}");
    assert_eq!(every_replay_alone(&cmds), 2, "{cmds:#?}");
    // Left as `prepare` left it: every reproducer's files, nothing a replay built.
    let last = cmds.iter().rposition(|x| x == RUN).unwrap();
    let after = &cmds[last..];
    let cleared = after.iter().position(|x| *x == ngnomes_repro::tools::clear_command()).expect("emptied after the last replay");
    for marker in ["/* header */", "/* C */"] {
        assert!(after[cleared..].iter().any(|x| x.contains("cat > '.ngnomes-repro/repro.c'") && x.contains(marker)), "{marker} written back: {after:#?}");
    }
    fs::remove_dir_all(&root).ok();
}

/// The working container follows the same rule, so the replay of the
/// reproducers on the unpatched tree that comes before any edit (a
/// reproducer that cannot run there ends the cluster) reads each as the
/// validations will: with the plain build gone, and each replay alone. A
/// project whose suite runs only on the plain build keeps it, in every
/// container the suite runs in.
#[tokio::test]
async fn the_working_container_replays_as_the_validations_do() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    fires_unpatched(&sb, 2);
    let llm = RoutingMock::with("root_cause", Tests::Unknown);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    // No test command, as the libXi profile has none.
    out_of_tree_with_a_sibling(&store, c.scan, vec![]);
    sb.on(RUN, 0, "");
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("of 1 patch(es)"), "{}", report.summary);
    let cmds = sb.commands();
    let drop = "rm -rf -- '.ngnomes/build'";
    let (first_drop, first_run) = (cmds.iter().position(|x| x == drop), cmds.iter().position(|x| x == RUN));
    assert!(first_drop.is_some() && first_drop < first_run, "the plain build is gone before the replay on the unpatched tree: {cmds:#?}");
    // The working container, the patched tree's and the unpatched tree's: each drops it.
    assert_eq!(cmds.iter().filter(|x| *x == drop).count(), 3, "{cmds:#?}");
    // The replay on the unpatched tree, the agent's run_reproducers, the validation: two reproducers each, each alone.
    assert_eq!(every_replay_alone(&cmds), 6, "{cmds:#?}");
    fs::remove_dir_all(&root).ok();

    // A suite that runs only on the plain build: no container of the cluster's drops it.
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let sb = scripted();
    fires_unpatched(&sb, 2);
    let c = ctx(&root, store.clone(), RoutingMock::with("root_cause", Tests::Unknown), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    // `sh run-tests.sh` names no build directory: it cannot be aimed at the sanitized build.
    out_of_tree_with_a_sibling(&store, c.scan, vec!["sh run-tests.sh".into()]);
    sb.on(RUN, 0, "");
    PatchLayer::new().run(&c).await.unwrap();
    let cmds = sb.commands();
    assert!(cmds.iter().any(|x| x == "cd .ngnomes/build && make"), "the suite rebuilds the plain build: {cmds:#?}");
    assert!(!cmds.iter().any(|x| x == drop), "{cmds:#?}");
    assert_eq!(every_replay_alone(&cmds), 6, "{cmds:#?}");
    fs::remove_dir_all(&root).ok();
}

/// What a command `Laid` ran where the plain build was gone is recorded with.
const WITHOUT_PLAIN: &str = " # without .ngnomes/build";

/// A container of the shared scripted sandbox that knows whether the
/// plain build's own directory was dropped from it, and answers `make -C`
/// into that directory as make does once the directory is gone.
struct Laid {
    inner: Arc<ScriptedSandbox>,
    dropped: AtomicBool,
}

#[async_trait]
impl ngnomes_sandbox::Sandbox for Laid {
    fn backend(&self) -> &str {
        "scripted"
    }
    fn workdir(&self) -> &str {
        "/work"
    }
    fn allows_system_changes(&self) -> bool {
        true
    }
    fn fresh(&self) -> bool {
        false
    }
    async fn exec(&self, command: &str, opts: &ngnomes_sandbox::ExecOptions) -> ngnomes_core::error::Result<ngnomes_sandbox::CommandOutput> {
        if command == "rm -rf -- '.ngnomes/build'" {
            self.dropped.store(true, Ordering::SeqCst);
        }
        if command.starts_with("make -C .ngnomes/build ") && self.dropped.load(Ordering::SeqCst) {
            let mut out = self.inner.exec(&format!("{command}{WITHOUT_PLAIN}"), opts).await?;
            (out.command, out.exit_code, out.stdout) = (command.to_string(), Some(2), String::new());
            out.stderr = "make: *** .ngnomes/build: No such file or directory.  Stop.".into();
            return Ok(out);
        }
        self.inner.exec(command, opts).await
    }
    async fn read_file(&self, path: &str) -> ngnomes_core::error::Result<Vec<u8>> {
        self.inner.read_file(path).await
    }
    async fn snapshot(&self, tag: &str) -> ngnomes_core::error::Result<Option<String>> {
        self.inner.snapshot(tag).await
    }
    async fn limit(&self, limits: &ngnomes_sandbox::ResourceLimits) -> ngnomes_core::error::Result<bool> {
        self.inner.limit(limits).await
    }
    async fn end_processes(&self) -> ngnomes_core::error::Result<bool> {
        self.inner.end_processes().await
    }
    async fn destroy(&self) -> ngnomes_core::error::Result<()> {
        self.inner.destroy().await
    }
}

/// Every container a `Laid` over one scripted sandbox, the specs recorded.
struct LaidOut {
    inner: ScriptedProvider,
}

#[async_trait]
impl ngnomes_sandbox::SandboxProvider for LaidOut {
    fn backend(&self) -> ngnomes_core::config::SandboxBackend {
        self.inner.backend()
    }
    async fn create(&self, spec: &ngnomes_sandbox::SandboxSpec) -> ngnomes_core::error::Result<Arc<dyn ngnomes_sandbox::Sandbox>> {
        self.inner.create(spec).await?;
        Ok(Arc::new(Laid { inner: self.inner.sandbox.clone(), dropped: AtomicBool::new(false) }))
    }
    async fn image_exists(&self, image: &str) -> ngnomes_core::error::Result<bool> {
        self.inner.image_exists(image).await
    }
}

/// The lint is measured in the layout it is held in. Every container of
/// a cluster's patch work drops the plain build's own directory unless the
/// suite runs on the plain build, and so does the one each variant's lint
/// is measured in: a lint that reads the plain build (here `make -C
/// .ngnomes/build style`; equally a linter given the compile database
/// Layer 1 writes there) misses its probe there and is left out, with a
/// note that names it. Measured with the plain build in, it caught its
/// probe, and then failed on every patched tree, so no patch of the
/// variant could be accepted. Where the suite runs on the plain build,
/// every container keeps it, and the lint is measured and held with it.
#[tokio::test]
async fn the_lint_is_measured_in_the_layout_it_is_held_in() {
    use ngnomes_core::domain::BuildVariant;
    use ngnomes_core::events::{Event, VecSink};
    const LINT: &str = "make -C .ngnomes/build style";
    for suite_on_plain in [false, true] {
        let root = fixture();
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs/STYLE.md"), "# Style\n\nstrcpy is banned in this code base.\n").unwrap();
        let store = Arc::new(MemoryStore::new());
        let mut cfg = Config::default();
        cfg.pipeline.max_parallel_agents = 1;
        cfg.patch.max_iterations = 1;
        let sb = scripted();
        fires_unpatched(&sb, 1);
        // Clean on the tree and the probe caught, wherever the plain build is: the guidelines agent's trial and the variant's baseline.
        sb.on_sequence(LINT, vec![(0, ""), (1, "src/pkt.c:13: tab in indent"), (0, ""), (1, "src/pkt.c:13: tab in indent")]);
        sb.on(RUN, 0, "");
        let provider = ScriptedProvider::new(sb.clone());
        provider.with_image("ngnomes/pkt:abc").with_image("ngnomes/pkt-address-undefined:abc");
        let laid = Arc::new(LaidOut { inner: provider });
        let sink = Arc::new(VecSink::default());
        let mut c = LayerContext::new(Uuid::new_v4(), scope(&root), Arc::new(cfg.clone()), store.clone(), RoutingMock::with_lint(LINT, Tests::Unknown), laid.clone());
        c.emitter.sink = sink.clone();
        seed(&root, &store, c.scan, &cfg);
        // Out of the tree, as Layer 1 writes an autotools build: plain in .ngnomes/build, sanitized in .ngnomes/build-san.
        // `sh run-tests.sh` names no build directory: that suite runs only on the plain build.
        let mut p = store.build_profiles().unwrap().remove(0);
        p.plain.configure = vec!["mkdir -p .ngnomes/build".into(), "cd .ngnomes/build && ../../configure".into()];
        p.plain.build = vec!["cd .ngnomes/build && make".into()];
        p.sanitized = Some(BuildVariant { configure: vec!["mkdir -p .ngnomes/build-san".into(), "cd .ngnomes/build-san && ../../configure".into()], build: vec!["cd .ngnomes/build-san && make".into()], env: Default::default() });
        p.test = if suite_on_plain { vec!["sh run-tests.sh".into()] } else { vec![] };
        p.test_baseline = None;
        store.put_build_profile(p).unwrap();

        let report = PatchLayer::new().run(&c).await.unwrap();
        let g = store.guidelines(c.scan).unwrap().unwrap();
        assert_eq!(g.lint.iter().map(|l| l.command.as_str()).collect::<Vec<_>>(), vec![LINT], "established on the plain image, whose build it reads");
        assert!(laid.inner.specs().iter().any(|s| s.label == "lint-baseline"));
        let patch = &store.patches(c.scan).unwrap()[0];
        assert!(patch.validation.is_accepted() && report.summary.contains("accepted 1 of 1 patch(es)"), "suite on the plain build {suite_on_plain}: {} / {:?} / {}", report.summary, patch.validation.failures(), patch.notes);
        let notes: Vec<String> = sink.events().into_iter().filter_map(|e| if let Event::Note { text } = e.event { Some(text) } else { None }).collect();
        let left_out = format!("lint (address+undefined): `{LINT}` does not detect its probe in this build's containers; not used");
        let cmds = sb.commands();
        let without = cmds.iter().filter(|x| x.starts_with(LINT) && x.ends_with(WITHOUT_PLAIN)).count();
        if suite_on_plain {
            assert_eq!(patch.validation.lint_clean, Some(true), "held to it where it works: {}", patch.notes);
            assert!(!notes.contains(&left_out) && without == 0, "{notes:#?} / {cmds:#?}");
        } else {
            assert_eq!(patch.validation.lint_clean, None, "no lint holds the patch: {}", patch.notes);
            assert!(notes.contains(&left_out), "{notes:#?}");
            assert_eq!(without, 2, "its baseline and its probe, both without the plain build: {cmds:#?}");
        }
        fs::remove_dir_all(&root).ok();
    }
}

/// A reproducer whose signal comes only sometimes is read by several
/// replays: on the tree as scanned it fires only if it fires every time,
/// so one that does not is intermittent and counts for no fix; with a fix
/// in, one silent on its first replay and firing on a later one still
/// fires. A record the reproduction layer found did not repeat (flaky) is
/// not run, and reads intermittent.
#[tokio::test]
async fn a_reproducer_whose_signal_comes_only_sometimes_is_neither_live_nor_silenced() {
    use ngnomes_patch::upstream::{check, firing, replays, verdict, State};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let jobs = replays(&c).await.unwrap();
    let (fires, quiet) = ((1, OVERFLOW_AT_9), (0, ""));
    sb.on_sequence(RUN, vec![fires, quiet, fires]);
    let shaky = check(&c, &jobs, &[]).await.unwrap();
    assert_eq!((shaky.runs[0].state, shaky.runs[0].replays.clone()), (State::Intermittent, vec![State::Fires, State::Silent, State::Fires]));
    assert!(firing(&jobs, &shaky).is_empty(), "nothing a fix could silence");
    // Live on the tree as scanned, silent on the first replay with the fix in and firing on the next: not silenced.
    sb.on_sequence(RUN, vec![fires, fires, fires, quiet, fires]);
    let control = check(&c, &jobs, &[]).await.unwrap();
    assert_eq!(control.runs[0].state, State::Fires);
    let live = firing(&jobs, &control);
    let fixed = check(&c, &live, &the_fix()).await.unwrap();
    assert_eq!((fixed.runs[0].state, fixed.runs[0].replays.clone()), (State::Fires, vec![State::Silent, State::Fires]));
    let v = verdict(&control, &fixed);
    assert!(v.silenced.is_empty() && v.silent_unreached.is_empty() && v.still.len() == 1, "{v:?}");
    // A record that did not repeat when it was made is not run at all.
    let mut r = store.reproducers(c.scan).unwrap().remove(0);
    r.flaky = true;
    store.replace_reproducers(c.scan, vec![r]).unwrap();
    let jobs = replays(&c).await.unwrap();
    let before = sb.commands().iter().filter(|x| *x == RUN).count();
    let flaky = check(&c, &jobs, &[]).await.unwrap();
    assert_eq!((flaky.runs[0].state, flaky.runs[0].replays.len()), (State::Intermittent, 0));
    assert_eq!(sb.commands().iter().filter(|x| *x == RUN).count(), before, "a flaky record is not run");
    fs::remove_dir_all(&root).ok();
}

/// A record whose files and commands do not rebuild its reproducer on
/// their own (the reproduction layer's confirmation from an emptied
/// directory did not build or run its driver) cannot be replayed: the
/// upstream check reads it as could not run without running it, and the
/// patch layer, before any edit, ends the cluster saying why, since no
/// validation could show it silent.
#[tokio::test]
async fn a_record_that_does_not_rebuild_its_reproducer_could_not_run() {
    use ngnomes_patch::upstream::{check, replays, State};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    suite_detects(&sb);
    let llm = RoutingMock::new("root_cause");
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let mut r = store.reproducers(c.scan).unwrap().remove(0);
    r.not_self_contained = true;
    store.replace_reproducers(c.scan, vec![r]).unwrap();
    sb.on(RUN, 1, OVERFLOW_AT_9);
    let control = check(&c, &replays(&c).await.unwrap(), &[]).await.unwrap();
    assert_eq!((control.runs[0].state, control.runs[0].replays.len()), (State::CouldNotRun, 0));
    assert!(!sb.commands().iter().any(|x| x == RUN), "it is not run");
    let report = PatchLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("accepted 0 of 1 patch(es)"), "{}", report.summary);
    assert_eq!(llm.count("ROOT-CAUSE PATCH"), 0, "no patch can be validated, so none is attempted");
    assert!(!sb.commands().iter().any(|x| x == RUN), "nor is it run by the patch layer");
    let p = &store.patches(c.scan).unwrap()[0];
    assert!(p.notes.contains("a reproducer of the cluster cannot be replayed") && p.notes.contains("do not rebuild the reproducer on their own"), "{}", p.notes);
    fs::remove_dir_all(&root).ok();
}

/// A replay that did not end on its own never finished, whatever ended
/// it: the reproducer's own bound (`timeout 8 …`, exit status 124 well
/// inside the harness's limit), an alarm it set, the memory limit's
/// SIGKILL, a SIGTERM, a SIGPIPE, or what left no exit status at all.
/// With the fix in, such a replay could not run, as one the harness's
/// limit ended could not: it is no evidence that the fix removed the
/// defect, and the patch layer reads it as no mitigation.
#[tokio::test]
async fn a_replay_that_did_not_end_on_its_own_could_not_run() {
    use ngnomes_patch::upstream::{check, firing, replays, verdict, State};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let mut r = store.reproducers(c.scan).unwrap().remove(0);
    let bounded = format!("timeout 8 {RUN}");
    r.runs[0].run_command = bounded.clone();
    r.build_and_run = format!("Build: {BUILD}\nRun:   {bounded}");
    store.replace_reproducers(c.scan, vec![r]).unwrap();
    let jobs = replays(&c).await.unwrap();
    let id = jobs[0].reproducers[0].repro.id;
    sb.on_duration(RUN, 8_300);
    // `None`: the replay left no exit status at all.
    for code in [Some(124), Some(142), Some(137), Some(143), Some(141), None] {
        // Three replays fire on the tree as scanned; with the fix in, the first that could not run ends them.
        sb.on_exits(RUN, vec![(Some(1), OVERFLOW_AT_9), (Some(1), OVERFLOW_AT_9), (Some(1), OVERFLOW_AT_9), (code, "")]);
        let control = check(&c, &jobs, &[]).await.unwrap();
        assert_eq!(control.runs[0].state, State::Fires, "{}", control.report);
        let fixed = check(&c, &firing(&jobs, &control), &the_fix()).await.unwrap();
        assert_eq!((fixed.runs[0].state, fixed.runs[0].replays.clone()), (State::CouldNotRun, vec![State::CouldNotRun]), "exit {code:?}: {}", fixed.report);
        let v = verdict(&control, &fixed);
        assert!(v.silenced.is_empty() && v.silent_unreached.is_empty() && v.could_not_run == vec![id], "exit {code:?}: {v:?}");
        assert!(fixed.report.contains("DID NOT FINISH"), "{}", fixed.report);
    }
    fs::remove_dir_all(&root).ok();
}

/// A replay asks for as many executions as the reproduction needed to
/// show its signal: a run stops at the first execution that shows it, and
/// fewer executions than it needed could read as silence.
#[tokio::test]
async fn a_replay_asks_for_the_executions_its_match_needed() {
    use ngnomes_patch::upstream::{check, replays};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let count = || sb.commands().iter().filter(|x| *x == RUN).count();
    // Silent on every execution: each of the three replays runs as many executions as it is allowed.
    sb.on(RUN, 0, "");
    let before = count();
    check(&c, &replays(&c).await.unwrap(), &the_fix()).await.unwrap();
    assert_eq!(count() - before, 3, "one execution a replay, as the match needed");
    let mut r = store.reproducers(c.scan).unwrap().remove(0);
    (r.runs[0].executions, r.runs[0].repeat) = (2, Some(3));
    assert_eq!(ngnomes_patch::replay_executions(&r), 3);
    store.replace_reproducers(c.scan, vec![r]).unwrap();
    let before = count();
    check(&c, &replays(&c).await.unwrap(), &the_fix()).await.unwrap();
    assert_eq!(count() - before, 9, "three executions a replay, as the match was allowed");
    fs::remove_dir_all(&root).ok();
}

/// A fix that applies only on top of earlier fixes is read with them in:
/// a reproducer counts for it only when it still fires with its base in,
/// one silent with the base in is the earlier fixes', and a base that
/// does not build leaves the case unchecked. The record holds what the
/// base did.
#[tokio::test]
async fn a_stacked_fix_is_read_with_its_base_in() {
    use ngnomes_patch::diff::FileChange;
    use ngnomes_patch::upstream::{check, firing, fix_record, replays, KnownFix};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let jobs = replays(&c).await.unwrap();
    let id = jobs[0].reproducers[0].repro.id;
    let (fires, quiet) = ((1, OVERFLOW_AT_9), (0, ""));
    sb.on_sequence(RUN, vec![fires, fires, fires]);
    let control = check(&c, &jobs, &[]).await.unwrap();
    let live = firing(&jobs, &control);
    let elsewhere = vec![FileChange { path: "src/main.c".into(), before: None, after: "#include \"pkt.h\"\nint main(void) { return 0; }\n".into() }];
    // The base leaves it firing and the fix silences it: the fix's.
    sb.on_sequence(RUN, vec![fires, quiet, quiet, quiet]);
    let rec = fix_record(&c, &live, &control, &KnownFix { case: "on-top".into(), changes: the_fix(), base: elsewhere.clone() }).await.unwrap();
    assert_eq!((rec["checked"].as_bool(), rec["silenced"].clone(), rec["earlier"].clone()), (Some(true), serde_json::json!([id]), serde_json::json!([])), "{rec:#}");
    assert_eq!((rec["base"]["applies"].as_bool(), rec["base"]["runs"][0]["state"].as_str()), (Some(true), Some("fires")), "{rec:#}");
    // The base already silences it: the earlier fixes', not this fix's.
    sb.on_sequence(RUN, vec![quiet, quiet, quiet, quiet, quiet, quiet]);
    let rec = fix_record(&c, &live, &control, &KnownFix { case: "after-it".into(), changes: the_fix(), base: the_fix() }).await.unwrap();
    assert_eq!((rec["silenced"].clone(), rec["earlier"].clone()), (serde_json::json!([]), serde_json::json!([id])), "{rec:#}");
    // A base that does not build: nothing is said of the fix.
    sb.on("make", 2, "pkt.c:5: error: expected ';'");
    let rec = fix_record(&c, &live, &control, &KnownFix { case: "no-base".into(), changes: the_fix(), base: elsewhere }).await.unwrap();
    assert_eq!((rec["checked"].as_bool(), rec["base"]["compiles"].as_bool()), (Some(false), Some(false)), "{rec:#}");
    assert!(rec["why"].as_str().unwrap().contains("earlier fixes beneath it"), "{rec:#}");
    fs::remove_dir_all(&root).ok();
}

/// A sandbox that fails to make its third container, as a Docker daemon
/// that refuses one `create` does.
struct FailsAt {
    inner: ScriptedProvider,
    calls: std::sync::atomic::AtomicUsize,
    at: usize,
}

#[async_trait]
impl ngnomes_sandbox::SandboxProvider for FailsAt {
    fn backend(&self) -> ngnomes_core::config::SandboxBackend {
        self.inner.backend()
    }
    async fn create(&self, spec: &ngnomes_sandbox::SandboxSpec) -> ngnomes_core::error::Result<Arc<dyn ngnomes_sandbox::Sandbox>> {
        if self.calls.fetch_add(1, Ordering::SeqCst) + 1 == self.at {
            return Err(ngnomes_core::error::Error::Other("docker create failed: Error response from daemon: emulated failure".into()));
        }
        self.inner.create(spec).await
    }
    async fn image_exists(&self, image: &str) -> ngnomes_core::error::Result<bool> {
        self.inner.image_exists(image).await
    }
}

/// The check writes its record after the control and after each fix, so a
/// check cut short leaves what it read, and a fix whose check failed in
/// the sandbox is recorded unchecked with the error while the check goes
/// on to the next fix.
#[tokio::test]
async fn a_check_records_each_fix_as_it_goes_and_one_that_failed_as_unchecked() {
    use ngnomes_patch::upstream::{check_all, KnownFix};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let provider = FailsAt { inner: ScriptedProvider::new(sb.clone()), calls: Default::default(), at: 3 };
    provider.inner.with_image("ngnomes/pkt:abc").with_image("ngnomes/pkt-address-undefined:abc");
    let c = LayerContext::new(Uuid::new_v4(), scope(&root), Arc::new(cfg.clone()), store.clone(), RoutingMock::new("root_cause"), Arc::new(provider));
    seed(&root, &store, c.scan, &cfg);
    let (fires, quiet) = ((1, OVERFLOW_AT_9), (0, ""));
    sb.on_sequence(RUN, vec![fires, fires, fires, quiet, quiet, quiet, quiet, quiet, quiet]);
    let fixes: Vec<KnownFix> = ["first", "second", "third"].iter().map(|case| KnownFix { case: case.to_string(), changes: the_fix(), base: vec![] }).collect();
    let mut written = Vec::new();
    let (_, records) = check_all(&c, &fixes, |r| {
        written.push(r.clone());
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(written.len(), 5, "after the control, after each fix, and once complete");
    assert_eq!((written[0]["fixes"].as_array().unwrap().len(), written[0]["complete"].as_bool()), (0, Some(false)));
    assert_eq!(written.last().unwrap()["complete"].as_bool(), Some(true));
    let checked: Vec<Option<bool>> = records.iter().map(|r| r["checked"].as_bool()).collect();
    assert_eq!(checked, vec![Some(true), Some(false), Some(true)], "{records:#?}");
    assert!(records[1]["error"].as_str().unwrap().contains("emulated failure"), "{:#}", records[1]);
    fs::remove_dir_all(&root).ok();
}

/// A container the check cannot hold to the reproduction layer's limits
/// runs no replay: on the tree as scanned the check stops, saying why,
/// and a fix whose container failed so is recorded unchecked with the
/// error while the check goes on.
#[tokio::test]
async fn a_container_that_cannot_be_held_to_the_limits_runs_no_replay() {
    use ngnomes_patch::upstream::{check, check_all, replays, KnownFix};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let (c, _) = ctx_with(&root, store.clone(), &cfg, sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let jobs = replays(&c).await.unwrap();
    // A backend that holds no limits: the control is no control.
    sb.limit_answers([Ok(false)]);
    let why = check(&c, &jobs, &[]).await.unwrap_err().to_string();
    assert!(why.contains("cannot hold the replays to the reproduction layer's limits"), "{why}");
    assert!(!sb.commands().iter().any(|x| x == RUN), "no replay ran: {:#?}", sb.commands());
    // A failed update: the error is the check's.
    sb.limit_answers([Err("docker update of container c failed: emulated".to_string())]);
    let why = check(&c, &jobs, &[]).await.unwrap_err().to_string();
    assert!(why.contains("emulated"), "{why}");
    assert!(!sb.commands().iter().any(|x| x == RUN));
    // The control held, the first fix's container not: that fix is unchecked, the next one checked.
    let (fires, quiet) = ((1, OVERFLOW_AT_9), (0, ""));
    sb.on_sequence(RUN, vec![fires, fires, fires, quiet, quiet, quiet]);
    sb.limit_answers([Ok(true), Err("docker update of container c failed: emulated".to_string())]);
    let fixes: Vec<KnownFix> = ["first", "second"].iter().map(|case| KnownFix { case: case.to_string(), changes: the_fix(), base: vec![] }).collect();
    let (_, records) = check_all(&c, &fixes, |_| Ok(())).await.unwrap();
    let checked: Vec<Option<bool>> = records.iter().map(|r| r["checked"].as_bool()).collect();
    assert_eq!(checked, vec![Some(false), Some(true)], "{records:#?}");
    assert!(records[0]["error"].as_str().unwrap().contains("emulated"), "{:#}", records[0]);
    fs::remove_dir_all(&root).ok();
}

/// A scan whose inventory was written before its digests were kept is
/// compared in part, and says so: the body and the signature of every
/// function its facts recorded, the whole content of the files a stored
/// record holds a digest of, and nothing of what lies between the
/// functions of the other files, a header among them. Facts stored
/// before a function's id was its place are found by their place.
#[tokio::test]
async fn a_tree_compared_by_its_functions_is_compared_in_part() {
    use ngnomes_patch::upstream::{same_tree, Compared};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), scripted());
    seed(&root, &store, c.scan, &cfg);
    // A scan of one file: its inventory lists it alone, the facts are the whole tree's.
    let mut inv = store.inventory(c.scan).unwrap().unwrap();
    inv.sources = vec![PathBuf::from("src/pkt.c")];
    inv.total_bytes = PKT_C.len() as u64;
    store.put_inventory(c.scan, inv.clone()).unwrap();
    store.put_semantics(c.scan, ngnomes_core::domain::ProjectSemantics { tree_hash: ngnomes_guidelines::tree_hash(&root, &inv), ..Default::default() }).unwrap();
    let functions = store.functions(c.scan).unwrap().len();
    let whole = inventory::whole_tree(&scope(&root)).unwrap().sources.len();
    assert_eq!(same_tree(&c), Ok(Compared::Bodies { functions, files: 1 + inv.build_files.len(), unread: whole - 1 }));
    // A signature changed in a file the inventory does not list: no body shows it.
    fs::write(root.join("test/test_pkt.c"), TEST_C.replace("static int test_small(void)", "static long test_small(void)")).unwrap();
    let why = same_tree(&c).unwrap_err();
    assert!(why.contains("test_small() at test/test_pkt.c:2 does not hold what the scan read: its signature differs"), "{why}");
    fs::write(root.join("test/test_pkt.c"), TEST_C).unwrap();
    // What lies between the functions of a file no digest covers is not compared: a part of the tree, said so.
    fs::write(root.join("src/pkt_internal.h"), "struct pkt { unsigned char buf[65]; unsigned len; };\n").unwrap();
    assert!(matches!(same_tree(&c), Ok(Compared::Bodies { unread, .. }) if unread > 0));
    // Facts stored with ids of their own, before an id was a function's place.
    let rekeyed = Arc::new(MemoryStore::new());
    rekeyed.put_inventory(c.scan, inv.clone()).unwrap();
    rekeyed.put_semantics(c.scan, store.semantics(c.scan).unwrap().unwrap()).unwrap();
    for mut f in store.functions(c.scan).unwrap() {
        f.id = Uuid::new_v4();
        rekeyed.put_function(c.scan, f).unwrap();
    }
    let c2 = LayerContext::new(c.scan, scope(&root), Arc::new(cfg.clone()), rekeyed, RoutingMock::new("root_cause"), Arc::new(ScriptedProvider::new(scripted())));
    assert!(matches!(same_tree(&c2), Ok(Compared::Bodies { functions: n, .. }) if n == functions), "{:?}", same_tree(&c2));
    fs::remove_dir_all(&root).ok();
}

/// A check that stops before its control leaves no record: the record an
/// earlier check left is removed before anything is read, so a tree the
/// check refuses, fixes it cannot read, or a control it cannot make leave
/// none a reader could take for this check's. A check made writes its
/// record whole.
#[tokio::test]
async fn a_check_that_stops_before_its_control_leaves_no_record() {
    use ngnomes_patch::upstream::{check_into, NotChecked};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let inv = store.inventory(c.scan).unwrap().unwrap();
    store.put_semantics(c.scan, ngnomes_core::domain::ProjectSemantics { tree_hash: ngnomes_guidelines::tree_hash(&root, &inv), ..Default::default() }).unwrap();
    let dir = std::env::temp_dir().join(format!("ngnomes-check-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let (out, fixes) = (dir.join("scan.upstream.json"), dir.join("fixes.json"));
    let stale = r#"{"control":{"fires":["stale-from-an-earlier-run"],"runs":[]},"fixes":[],"complete":true}"#;
    // The check binary's identity, as the example reads it, which every record names.
    let binary = json!({"path": "/bin/upstream_check", "sha256": "abc", "pin": "unpinned"});
    // A tree the scan did not read.
    fs::write(&out, stale).unwrap();
    fs::write(&fixes, "[]").unwrap();
    fs::write(root.join("src/pkt.c"), PKT_C.replace("n <= 65", "n <= 64")).unwrap();
    assert!(matches!(check_into(&c, &fixes, &out, &binary).await, Err(NotChecked::Refused(_))));
    assert!(!out.exists(), "the earlier record outlived a refused check");
    fs::write(root.join("src/pkt.c"), PKT_C).unwrap();
    // Fixes that cannot be read.
    fs::write(&out, stale).unwrap();
    fs::write(&fixes, "not a list of fixes").unwrap();
    assert!(matches!(check_into(&c, &fixes, &out, &binary).await, Err(NotChecked::Failed(why)) if why.contains("the fixes could not be read")));
    assert!(!out.exists());
    // A control that cannot be made: the scan's build profile is not validated.
    fs::write(&out, stale).unwrap();
    fs::write(&fixes, "[]").unwrap();
    let mut p = store.build_profiles().unwrap().remove(0);
    p.validated = false;
    store.put_build_profile(p.clone()).unwrap();
    assert!(matches!(check_into(&c, &fixes, &out, &binary).await, Err(NotChecked::Failed(why)) if why.contains("no validated build profile")));
    assert!(!out.exists());
    // A sandbox whose containers are the checkout itself: every fix would be written into it.
    for (backend, mount) in [(ngnomes_core::config::SandboxBackend::Docker, ngnomes_core::config::MountMode::Bind), (ngnomes_core::config::SandboxBackend::Host, ngnomes_core::config::MountMode::Copy)] {
        let mut shared = cfg.clone();
        (shared.sandbox.backend, shared.sandbox.mount) = (backend, mount);
        let cs = LayerContext::new(c.scan, scope(&root), Arc::new(shared), store.clone(), RoutingMock::new("root_cause"), Arc::new(ScriptedProvider::new(scripted())));
        fs::write(&out, stale).unwrap();
        assert!(matches!(check_into(&cs, &fixes, &out, &binary).await, Err(NotChecked::Refused(why)) if why.contains("written into it")), "{backend:?} {mount:?}");
        assert!(!out.exists());
    }
    // A check made: its record, whole.
    p.validated = true;
    store.put_build_profile(p).unwrap();
    fs::write(&out, stale).unwrap();
    sb.on_sequence(RUN, vec![(1, OVERFLOW_AT_9); 3]);
    check_into(&c, &fixes, &out, &binary).await.unwrap();
    let record: serde_json::Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    let id = store.reproducers(c.scan).unwrap()[0].id;
    assert_eq!((record["complete"].as_bool(), record["control"]["fires"].clone()), (Some(true), json!([id])), "{record:#}");
    // With how the tree was compared: here, by the bodies of its functions, in part.
    assert_eq!(record["tree"]["whole"].as_bool(), Some(false), "{record:#}");
    assert!(record["tree"]["compared"].as_str().is_some_and(|c| c.starts_with("compared in part")), "{record:#}");
    // And with the binary that made it.
    assert_eq!(record["binary"], binary, "{record:#}");
    fs::remove_dir_all(&dir).ok();
    fs::remove_dir_all(&root).ok();
}

/// The check runs only on the tree the scan read: under the root the scan
/// recorded, with every source the inventory lists, holding what the scan
/// read. Each container is copied from the tree, so on another tree the
/// control would be whatever that tree holds. An edit that keeps a file's
/// size is seen: by the digest of each source where the inventory
/// recorded them, and, in an inventory from before they were kept, by the
/// bodies of the functions the facts recorded. The digests are of every
/// source of the tree, which the facts were read from, whatever the scan
/// targeted, and the tree may hold no source beside them. A scan with
/// neither digests nor facts cannot be shown to have read the tree.
#[tokio::test]
async fn a_check_refuses_a_tree_the_scan_did_not_read() {
    use ngnomes_patch::upstream::{same_tree, Compared};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), scripted());
    seed(&root, &store, c.scan, &cfg);
    // The seeded inventory has no digests, as one written before they were kept, and no record
    // holds a file's digest whole: the functions alone do not show what lies between them.
    let functions = store.functions(c.scan).unwrap().len();
    assert!(same_tree(&c).unwrap_err().contains("no record of the scan holds the digest of a file whole"));
    // The semantics were cached by the tree hash of the inventory's sources and build files.
    let inv = store.inventory(c.scan).unwrap().unwrap();
    let listed = inv.sources.len() + inv.build_files.len();
    store.put_semantics(c.scan, ngnomes_core::domain::ProjectSemantics { tree_hash: ngnomes_guidelines::tree_hash(&root, &inv), ..Default::default() }).unwrap();
    let held = same_tree(&c).unwrap();
    assert_eq!(held, Compared::Bodies { functions, files: listed, unread: 0 });
    assert!(!held.whole() && held.to_string().starts_with("compared in part"), "{held}");
    // The fix's own edit, which keeps the file's size.
    let fixed = PKT_C.replace("n <= 65", "n <= 64");
    assert_eq!(fixed.len(), PKT_C.len());
    fs::write(root.join("src/pkt.c"), &fixed).unwrap();
    let why = same_tree(&c).unwrap_err();
    assert!(why.contains("their tree hash differs"), "{why}");
    fs::write(root.join("src/pkt.c"), format!("{PKT_C}/* one more line */\n")).unwrap();
    assert!(same_tree(&c).unwrap_err().contains("the tree has changed"));
    fs::remove_file(root.join("src/pkt.c")).unwrap();
    assert!(same_tree(&c).unwrap_err().contains("src/pkt.c is not in"));
    fs::write(root.join("src/pkt.c"), PKT_C).unwrap();
    // An inventory that recorded the digest of each source, as the inventory layer now does.
    let mut inv = store.inventory(c.scan).unwrap().unwrap();
    inv.digests = ngnomes_orchestrator::inventory::digests(&root, &inv);
    store.put_inventory(c.scan, inv.clone()).unwrap();
    assert_eq!(same_tree(&c), Ok(Compared::Digests { sources: inv.sources.len() }));
    fs::write(root.join("src/pkt.c"), &fixed).unwrap();
    let why = same_tree(&c).unwrap_err();
    assert!(why.contains("src/pkt.c in") && why.contains("its digest differs"), "{why}");
    fs::write(root.join("src/pkt.c"), PKT_C).unwrap();
    // A scan of one file, as a set's is, read the facts of the whole tree: the inventory layer
    // keeps the digest of every source of it, and the check compares them all.
    let targeted = ScanScope { kind: ScanKind::Targeted { paths: vec![PathBuf::from("src/pkt.c")], subsystem: None }, ..scope(&root) };
    let first = Arc::new(MemoryStore::new());
    let ct = LayerContext::new(c.scan, targeted, Arc::new(cfg.clone()), first.clone(), RoutingMock::new("root_cause"), Arc::new(ScriptedProvider::new(scripted())));
    inventory::InventoryLayer.run(&ct).await.unwrap();
    let one = first.inventory(c.scan).unwrap().unwrap();
    store.put_inventory(c.scan, one.clone()).unwrap();
    assert_eq!(one.sources, vec![PathBuf::from("src/pkt.c")]);
    // And of every file a container receives, which the check compares whole.
    let files = one.files.len();
    assert!(one.files.contains_key(&PathBuf::from("Makefile")) && files > inv.sources.len(), "{:?}", one.files.keys());
    assert_eq!(same_tree(&c), Ok(Compared::Files { files }));
    assert!(same_tree(&c).unwrap().whole());
    // An edit of a source outside the scanned file, which keeps its size.
    let main = fs::read_to_string(root.join("src/main.c")).unwrap();
    fs::write(root.join("src/main.c"), main.replace("\"x\", 1", "\"y\", 1")).unwrap();
    let why = same_tree(&c).unwrap_err();
    assert!(why.contains("src/main.c in") && why.contains("its digest differs"), "{why}");
    fs::write(root.join("src/main.c"), &main).unwrap();
    // A source that was not in the tree the scan read, or one that is gone from it.
    fs::write(root.join("src/string.h"), "/* found first on the include path */\n").unwrap();
    let why = same_tree(&c).unwrap_err();
    assert!(why.contains("src/string.h is in") && why.contains("was not when the scan read the tree"), "{why}");
    fs::remove_file(root.join("src/string.h")).unwrap();
    fs::remove_file(root.join("test/test_pkt.c")).unwrap();
    assert!(same_tree(&c).unwrap_err().contains("test/test_pkt.c is not in"));
    fs::write(root.join("test/test_pkt.c"), TEST_C).unwrap();
    assert_eq!(same_tree(&c), Ok(Compared::Files { files }));
    // A file that is no source: what a build reads is all of it.
    fs::write(root.join("Makefile"), "all:\n\tcc -Iinclude -Isrc -DLIMIT=9 src/pkt.c src/main.c -o pkt\n").unwrap();
    assert!(same_tree(&c).unwrap_err().contains("Makefile in"));
    fs::write(root.join("Makefile"), "all:\n\tcc -Iinclude -Isrc src/pkt.c src/main.c -o pkt\ntest:\n\tcc -Iinclude -Isrc src/pkt.c test/test_pkt.c -o t && ./t\n").unwrap();
    assert_eq!(same_tree(&c), Ok(Compared::Files { files }));
    store.put_inventory(c.scan, inv.clone()).unwrap();
    // Neither digests nor facts: nothing shows what the scan read.
    let bare = Arc::new(MemoryStore::new());
    let c2 = ctx(&root, bare.clone(), RoutingMock::new("root_cause"), cfg.clone(), scripted());
    inv.digests.clear();
    bare.put_inventory(c2.scan, inv).unwrap();
    assert!(same_tree(&c2).unwrap_err().contains("holds no facts to read them by"));
    let mut run = ngnomes_core::domain::ScanRun::new(scope(&std::env::temp_dir()));
    run.id = c.scan;
    store.put_scan_run(run).unwrap();
    assert!(same_tree(&c).unwrap_err().contains("the scan was made of"));
    fs::remove_dir_all(&root).ok();
}

/// A leak seen on the patched tree counts against the patch when the
/// patch lost the block: a direct leak allocated under a function it
/// changed, whichever helper did the allocating. What a driver leaks by
/// never releasing its handle does not, however deep under the patched
/// code those blocks were allocated.
#[tokio::test]
async fn a_leak_on_the_patched_tree_counts_when_the_patch_lost_the_block() {
    use ngnomes_patch::diff::{patch_text, FileChange};
    use ngnomes_patch::tools::run_reproducers;
    use ngnomes_patch::upstream::replays;
    use ngnomes_repro::tools::Evidence;
    const HEAD: &str = "==9==ERROR: LeakSanitizer: detected memory leaks\n\n";
    const HANDLE: &str = "Direct leak of 72 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in pkt_new /work/src/pkt.c:6\n    #2 0x407 in main /work/.ngnomes-repro/repro.c:3\n\n";
    const HUNG_ON_IT: &str = "Indirect leak of 16 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x402 in grow /work/src/pkt.c:20\n    #2 0x403 in pkt_parse /work/src/pkt.c:9\n    #3 0x407 in main /work/.ngnomes-repro/repro.c:3\n\n";
    const DROPPED: &str = "Direct leak of 16 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x402 in grow /work/src/pkt.c:20\n    #2 0x403 in pkt_parse /work/src/pkt.c:9\n    #3 0x407 in main /work/.ngnomes-repro/repro.c:3\n\n";
    const SUMMARY: &str = "SUMMARY: AddressSanitizer: 88 byte(s) leaked in 2 allocation(s).\n";
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let job = replays(&c).await.unwrap().remove(0);
    let evidence = Evidence { store: Arc::new(MemoryStore::new()), scan: c.scan, created_by: "test".into() };
    // The patch changes pkt_parse, the defect's own function.
    let diff = patch_text(&[FileChange { path: "src/pkt.c".into(), before: Some(PKT_C.into()), after: PKT_C.replace("    memcpy(p->buf, d, n);", "    if (n > 64) return -1;\n    memcpy(p->buf, d, n);") }]);
    let (driver_only, hung, dropped) = (format!("{HEAD}{HANDLE}{SUMMARY}"), format!("{HEAD}{HANDLE}{HUNG_ON_IT}{SUMMARY}"), format!("{HEAD}{HANDLE}{DROPPED}{SUMMARY}"));
    // A report longer than what a run keeps: its first lines are gone.
    let cut = format!("…[2000000 bytes truncated]\n{HUNG_ON_IT}{SUMMARY}");
    sb.on_sequence(RUN, vec![(23, driver_only.as_str()), (23, hung.as_str()), (23, dropped.as_str()), (23, cut.as_str())]);

    // The driver never released the handle it was given.
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(rr.mitigated && rr.no_new_signal, "{}", rr.report);
    assert!(rr.report.contains("a further signal in pkt_new()") && rr.report.contains("is of a kind that is not recorded"), "{}", rr.report);
    // Blocks allocated under the patched function hang on that handle: still the driver's.
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(rr.mitigated && rr.no_new_signal, "{}", rr.report);
    // A block allocated by a helper under the patched function and pointed at by nothing: the patch's.
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(rr.mitigated && !rr.no_new_signal, "{}", rr.report);
    assert!(rr.report.contains("shows a NEW signal: lsan leak"), "{}", rr.report);
    // A leak report that was cut is not waved through on the records left in view.
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(!rr.no_new_signal, "{}", rr.report);

    // A cycle the patched function left behind has no direct block: every block was allocated under it.
    let node = |line: u32| format!("Indirect leak of 32 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x402 in grow /work/src/pkt.c:20\n    #2 0x403 in pkt_parse /work/src/pkt.c:{line}\n    #3 0x407 in main /work/.ngnomes-repro/repro.c:3\n\n");
    let cycle = format!("{HEAD}{}{}{SUMMARY}", node(9), node(10));
    // The patch's block comes after the driver's larger ones, past what a report keeps.
    let mut long = String::from(HEAD);
    for _ in 0..60 {
        long.push_str(HANDLE);
    }
    long.push_str(DROPPED);
    long.push_str(SUMMARY);
    assert!(long.find("grow /work/src/pkt.c").unwrap() > 6000);
    sb.on_sequence(RUN, vec![(23, cycle.as_str()), (23, long.as_str()), (23, driver_only.as_str())]);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(!rr.no_new_signal, "a leaked cycle: {}", rr.report);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(!rr.no_new_signal, "a long report: {}", rr.report);
    // A patch that takes a release away answers for a block the project allocated, the driver's handle included.
    let freed = PKT_C.replace("    p->len = n;\n", "    p->len = n;\n    free(p->scratch);\n");
    let taken = patch_text(&[FileChange { path: "src/pkt.c".into(), before: Some(freed.clone()), after: freed.replace("    free(p->scratch);\n", "") }]);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &taken).await.unwrap();
    assert!(!rr.no_new_signal, "a release taken away: {}", rr.report);
}

/// A free rewritten as a call to one of the scan's releasing functions is
/// no release taken away when that function frees the pointer it is
/// given, and is one when it only clears what the pointer owns: the roles
/// reach the patch layer from the scan's record with their kinds.
#[tokio::test]
async fn a_free_rewritten_as_a_function_that_clears_takes_the_release_away() {
    use ngnomes_core::domain::{ApiRole, RoleKind, RoleSource};
    use ngnomes_patch::diff::{patch_text, FileChange};
    use ngnomes_patch::tools::run_reproducers;
    use ngnomes_patch::upstream::replays;
    use ngnomes_repro::tools::Evidence;
    // What the driver leaks: the handle it never released.
    const HANDLE: &str = "==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 72 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in pkt_new /work/src/pkt.c:6\n    #2 0x407 in main /work/.ngnomes-repro/repro.c:3\n\nSUMMARY: AddressSanitizer: 72 byte(s) leaked in 1 allocation(s).\n";
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let role = |name: &str, kind| ApiRole { name: name.into(), function: None, kind, param: None, may_return_null: false, source: RoleSource::Name, note: String::new() };
    store.put_api_roles(c.scan, vec![role("pkt_release", RoleKind::Deallocator), role("pkt_reset", RoleKind::Clears)]).unwrap();
    let job = replays(&c).await.unwrap().remove(0);
    let evidence = Evidence { store: Arc::new(MemoryStore::new()), scan: c.scan, created_by: "test".into() };
    let freed = PKT_C.replace("    p->len = n;\n", "    p->len = n;\n    free(p->scratch);\n");
    let rewritten = |call: &str| patch_text(&[FileChange { path: "src/pkt.c".into(), before: Some(freed.clone()), after: freed.replace("    free(p->scratch);\n", &format!("    {call}(p->scratch);\n")) }]);
    sb.on(RUN, 23, HANDLE);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &rewritten("pkt_release")).await.unwrap();
    assert!(rr.no_new_signal && rr.report.contains("a further signal in pkt_new()"), "a deallocator frees the pointer: {}", rr.report);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &rewritten("pkt_reset")).await.unwrap();
    assert!(!rr.no_new_signal && rr.report.contains("NEW signal: lsan leak"), "a function that clears leaves the pointer to leak: {}", rr.report);
    fs::remove_dir_all(&root).ok();
}

/// A misaligned access is the one report the build lets a run go on
/// after, and code that reads a wire format through cast pointers shows
/// it before and after any patch: on the patched tree it counts against
/// the patch only on a line the patch wrote.
#[tokio::test]
async fn a_misaligned_access_counts_against_a_patch_only_on_a_line_it_wrote() {
    use ngnomes_patch::diff::{patch_text, FileChange};
    use ngnomes_patch::tools::run_reproducers;
    use ngnomes_patch::upstream::replays;
    use ngnomes_repro::tools::Evidence;
    let misaligned = |line: u32| format!("/work/src/pkt.c:{line}:5: runtime error: load of misaligned address 0x602000000011 for type 'unsigned int', which requires 4 byte alignment\n    #0 0x1 in pkt_parse /work/src/pkt.c:{line}:5\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:3\n");
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let job = replays(&c).await.unwrap().remove(0);
    let evidence = Evidence { store: Arc::new(MemoryStore::new()), scan: c.scan, created_by: "test".into() };
    // The patch writes its check on line 9.
    let diff = patch_text(&[FileChange { path: "src/pkt.c".into(), before: Some(PKT_C.into()), after: PKT_C.replace("    memcpy(p->buf, d, n);", "    if (n > 64) return -1;\n    memcpy(p->buf, d, n);") }]);
    let (before, written) = (misaligned(10), misaligned(9));
    sb.on_sequence(RUN, vec![(0, before.as_str()), (0, written.as_str())]);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(rr.mitigated && rr.no_new_signal, "{}", rr.report);
    assert!(rr.report.contains("a misaligned access at ? src/pkt.c:10"), "{}", rr.report);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(!rr.no_new_signal, "on the line the patch wrote: {}", rr.report);

    // Every access the run went past is read, wherever it stands and
    // whichever report ended the run. (Each report ends with the blank
    // line a sanitizer prints after its stack.)
    // A further defect in another file, which the patch does not touch.
    let segv = "==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x401300 bp 0x7ffc sp 0x7ffc T0)\n==7==The signal is caused by a READ memory access.\n    #0 0x401300 in helper /work/src/util.c:4\n    #1 0x401400 in main /work/.ngnomes-repro/repro.c:3\n\nSUMMARY: AddressSanitizer: SEGV /work/src/util.c:4 in helper\n";
    let old_then_written = format!("{before}\n{written}\n");
    let written_then_segv = format!("{written}\n{segv}");
    let old_then_segv = format!("{before}\n{segv}");
    sb.on_sequence(RUN, vec![(0, old_then_written.as_str()), (1, written_then_segv.as_str()), (1, old_then_segv.as_str())]);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(!rr.no_new_signal && rr.report.contains("a misaligned access on a line the patch wrote (src/pkt.c:9)"), "after one it did not write: {}", rr.report);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(!rr.no_new_signal && rr.further.is_empty() && rr.report.contains("src/pkt.c:9"), "before another signal that ended the run: {}", rr.report);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await.unwrap();
    assert!(rr.no_new_signal && rr.report.contains("a further signal in helper()"), "one it did not write, then a further signal: {}", rr.report);
}

/// A patch the model cut short concluded nothing: a resumed scan patches
/// the cluster again, and the new record takes the old one's place. A
/// record written before the flag existed is known by its notes.
#[tokio::test]
async fn a_patch_the_model_cut_short_is_made_again_on_resume() {
    use ngnomes_core::domain::Patch;
    for old_record in [false, true] {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let llm = RoutingMock::new("root_cause");
        let mut cfg = Config::default();
        cfg.pipeline.max_parallel_agents = 1;
        let sb = scripted();
        fires_unpatched(&sb, 1);
        suite_detects(&sb);
        let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
        let (cand, cluster) = seed(&root, &store, c.scan, &cfg);
        let mut cut = Patch::new(cand);
        cut.cluster = Some(cluster);
        cut.iterations = 1;
        cut.notes = "model unavailable: claude-code: giving up after 4 attempt(s): You've reached your model limit".into();
        cut.interrupted = !old_record;
        assert!(cut.was_interrupted());
        store.put_patch(c.scan, cut).unwrap();

        let report = PatchLayer::new().run(&c).await.unwrap();
        let s = &report.summary;
        assert!(s.contains("accepted 1 of 1 patch(es) (1 the model or a token budget had cut short were tried again)"), "{s}");
        let mine: Vec<Patch> = store.patches(c.scan).unwrap().into_iter().filter(|p| p.cluster == Some(cluster)).collect();
        assert_eq!(mine.len(), 1, "the new record takes the cut one's place");
        assert!(mine[0].validation.is_accepted() && !mine[0].was_interrupted());
        fs::remove_dir_all(&root).ok();
    }
}

// ---- a reproducer that replays an input a fuzzing campaign found ------------

const HARNESS_COPY: &str = ".ngnomes-repro/fuzz-1c9e04aa.c";
const HARNESS: &str = "#include <stddef.h>\n#include <stdint.h>\n#include \"pkt.h\"\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n    pkt_t *p = pkt_new();\n    pkt_parse(p, data, (unsigned)size);\n    return 0;\n}\n";
const INPUT_HEX: &str = ".ngnomes-repro/crash-3f9a1c2b7d10.hex";
const REPLAY_BUILD: &str = "cc $NGNOMES_CFLAGS .ngnomes-repro/fuzz-1c9e04aa.c .ngnomes-repro/ngnomes_replay.c -o .ngnomes-repro/ngnomes_replay-1c9e04aa -Iinclude src/pkt.o $NGNOMES_LDFLAGS";
const REPLAY_RUN: &str = ".ngnomes-repro/ngnomes_replay-1c9e04aa .ngnomes-repro/crash-3f9a1c2b7d10.hex";
/// The replay's run: the replay binary given the input's hex file.
const REPLAYED: &str = "ngnomes_replay-1c9e04aa .ngnomes-repro/crash-";

/// The fixture's defect as the replay shows it, and two reports that are
/// not it: an overflow in the candidate's file outside its function, and
/// another function's overflow on the patched tree.
fn replay_report(function: &str, line: u32, below: &[&str]) -> String {
    let mut frames = vec![format!("    #0 0x1 in __asan_memcpy /src/libsanitizer/asan/asan_interceptors_memintrinsics.cpp:22\n    #1 0x2 in {function} /work/src/pkt.c:{line}:5")];
    frames.extend(below.iter().enumerate().map(|(i, f)| format!("    #{} 0x3 in {f}", i + 2)));
    format!("=================================================================\n==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nWRITE of size 65 at 0x6020 thread T0\n{}\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/pkt.c:{line}:5 in {function}\n", frames.join("\n"))
}

/// The seeded record as a fuzzing campaign's: the replay of the input it
/// found through the harness and code's main, matched and confirmed under
/// the own-place rule. Returns the input's hex file as code wrote it.
fn campaign_record(store: &MemoryStore, scan: Uuid) -> String {
    use ngnomes_core::domain::{FuzzCampaign, FuzzEnd, FuzzFinding};
    let mut r = store.reproducers(scan).unwrap().remove(0);
    let hex = ngnomes_repro::fuzz::hex_file(&[0x41; 65], "crash found by libFuzzer in campaign 1, as found");
    let sources = [format!("/* nGnomes minimal reproducer — header */\n{HARNESS}"), format!("/* nGnomes minimal reproducer — header */\n{}", ngnomes_repro::fuzz::REPLAY_SOURCE), hex.clone()];
    r.files = vec![HARNESS_COPY.into(), ngnomes_repro::fuzz::REPLAY_PATH.into(), INPUT_HEX.into()];
    r.artifacts = sources.iter().map(|s| store.put_artifact(scan, "reproducer-source", "test", s.as_bytes()).unwrap().id).collect();
    let replay = RunRecord { build_command: REPLAY_BUILD.into(), run_command: REPLAY_RUN.into(), campaign: Some(0), ..r.runs[0].clone() };
    r.runs = vec![replay.clone(), RunRecord { build_command: String::new(), ..replay }];
    r.fuzz = vec![FuzzCampaign { harness: HARNESS_COPY.into(), ended: FuzzEnd::Crash, seconds_run: 37, executions: 1_204_332, found: Some(FuzzFinding { at_candidate: true, size: 65, input_file: INPUT_HEX.into(), replay_matched: Some(true), ..Default::default() }), ..Default::default() }];
    r.build_and_run = format!("Build: {REPLAY_BUILD}\nRun:   {REPLAY_RUN}");
    assert!(r.found_by_campaign());
    store.replace_reproducers(scan, vec![r]).unwrap();
    hex
}

/// Layer 5 replays a campaign's input as Layer 4 recorded it: the files
/// byte for byte, the hex file unchanged, the recorded build and run, and
/// the own-place rule. It still fires on the unpatched tree; a fault in
/// the candidate's file outside its function is not the candidate's for
/// it; and on the patched tree a further signal elsewhere is no finding
/// and does not count against the patch.
#[tokio::test]
async fn a_fuzzing_reproducer_replays_on_a_fresh_tree_under_the_own_rule() {
    use ngnomes_patch::diff::{patch_text, FileChange};
    use ngnomes_patch::tools::{prepare, run_reproducers};
    use ngnomes_patch::upstream::replays;
    use ngnomes_repro::tools::{Evidence, Place};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let hex = campaign_record(&store, c.scan);
    let job = replays(&c).await.unwrap().remove(0);
    let info = &job.reproducers[0];
    assert_eq!(info.target.place, Place::Own);
    assert_eq!((info.build.as_str(), info.run.as_str()), (REPLAY_BUILD, REPLAY_RUN), "the replay that built");
    let job = prepare(sb.as_ref(), &job).await.unwrap();
    let wrote = |path: &str| sb.commands().into_iter().find(|c| c.contains(&format!("cat > '{path}'"))).unwrap_or_default();
    assert!(wrote(INPUT_HEX).contains(&hex), "the hex file byte for byte");
    assert!(wrote(HARNESS_COPY).contains(HARNESS) && wrote(ngnomes_repro::fuzz::REPLAY_PATH).contains("LLVMFuzzerTestOneInput"));

    let at_candidate = replay_report("pkt_parse", 9, &["LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1c9e04aa.c:6", "main /work/.ngnomes-repro/ngnomes_replay.c:107"]);
    let beside = replay_report("pkt_new", 6, &["LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1c9e04aa.c:5", "main /work/.ngnomes-repro/ngnomes_replay.c:107"]);
    let further = "/work/src/pkt.c:6:30: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n    #0 0x1 in pkt_new /work/src/pkt.c:6:30\n    #1 0x2 in LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1c9e04aa.c:5\n    #2 0x3 in main /work/.ngnomes-repro/ngnomes_replay.c:107\n";
    sb.on_sequence(REPLAYED, vec![(1, at_candidate.as_str()), (1, beside.as_str()), (1, further)]);
    let evidence = Evidence { store: Arc::new(MemoryStore::new()), scan: c.scan, created_by: "test".into() };
    // The unpatched tree: it fires, built with the recorded command.
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, "").await.unwrap();
    assert!(!rr.mitigated && rr.report.contains("STILL FIRES"), "{}", rr.report);
    assert!(sb.commands().iter().any(|c| c == REPLAY_BUILD), "the recorded build");
    // In the candidate's file but not its function: the path rule would take it, the replay's rule does not.
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, "").await.unwrap();
    assert!(!rr.report.contains("STILL FIRES"), "{}", rr.report);
    // The patched tree: another function's report is not promoted and does not count.
    let fix = patch_text(&[FileChange { path: "src/pkt.c".into(), before: Some(PKT_C.into()), after: PKT_C.replace("n <= 65", "n <= 64") }]);
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &fix).await.unwrap();
    assert!(rr.mitigated && rr.no_new_signal && rr.further.is_empty(), "{}", rr.report);
    assert!(rr.report.contains("a further signal in pkt_new(), which the patch does not touch, is not recorded: the input was found by a fuzzing campaign, which reproduces and does not discover, and does not count against this patch"), "{}", rr.report);
    // Every replay ran with the campaign's allocation behaviour, given by
    // code from the record's rule, and the recorded command sets none.
    let replays: Vec<_> = sb.executed().into_iter().filter(|(c, _)| c == REPLAY_RUN).collect();
    assert_eq!(replays.len(), 3);
    assert!(replays.iter().all(|(_, o)| o.env["ASAN_OPTIONS"].ends_with(":detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256")), "{replays:?}");
    fs::remove_dir_all(&root).ok();
}

/// The patch layer places a campaign's replay by the record's own rule
/// when it builds its job, and promotes nothing it shows. On the patched
/// tree the replay faults in `pkt_new`, in the candidate's file outside
/// its function: the path rule would call that the defect still firing,
/// and a driver's further signal there would become a candidate. Neither
/// happens, and the patch is accepted.
#[tokio::test]
async fn the_patch_layer_judges_a_campaigns_replay_by_its_own_rule_and_promotes_nothing() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new("root_cause");
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let sb = scripted();
    suite_detects(&sb);
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone(), sb.clone());
    let (cand, _) = seed(&root, &store, c.scan, &cfg);
    campaign_record(&store, c.scan);
    let at_candidate = replay_report("pkt_parse", 9, &["LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1c9e04aa.c:6", "main /work/.ngnomes-repro/ngnomes_replay.c:107"]);
    let beside = replay_report("pkt_new", 6, &["LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1c9e04aa.c:5", "main /work/.ngnomes-repro/ngnomes_replay.c:107"]);
    // The unpatched tree first, then every patched one.
    sb.on_sequence(REPLAYED, vec![(1, at_candidate.as_str())]);
    sb.on(REPLAYED, 1, beside);
    let before = store.candidates(c.scan).unwrap().len();

    let s = PatchLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("accepted 1 of 1 patch(es)"), "{s}");
    let p = store.patches(c.scan).unwrap().remove(0);
    assert_eq!(p.candidate, cand);
    assert!(p.validation.is_accepted() && p.validation.repro_mitigated && p.validation.no_new_signal, "{:?}", p.validation.failures());
    assert!(p.validation.further_signals.is_empty(), "{:?}", p.validation.further_signals);
    assert_eq!(store.candidates(c.scan).unwrap().len(), before, "nothing a campaign's input showed became a candidate");
    let ran: Vec<_> = sb.executed().into_iter().filter(|(cmd, _)| cmd == REPLAY_RUN).collect();
    assert!(ran.len() >= 3 && ran.iter().all(|(_, o)| o.env["ASAN_OPTIONS"].ends_with("max_allocation_size_mb=256")), "the unpatched tree, the agent's run, the validation: {}", ran.len());
    fs::remove_dir_all(&root).ok();
}

/// The upstream check places a record as every other layer does: the
/// own-place rule for a replay of a campaign's input, the path rule for a
/// driver.
#[tokio::test]
async fn the_upstream_check_places_a_fuzz_record_by_its_own_rule() {
    use ngnomes_patch::upstream::replays;
    use ngnomes_repro::tools::Place;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), scripted());
    seed(&root, &store, c.scan, &cfg);
    assert_eq!(replays(&c).await.unwrap()[0].reproducers[0].target.place, Place::Path, "a driver");
    campaign_record(&store, c.scan);
    let jobs = replays(&c).await.unwrap();
    assert_eq!(jobs[0].reproducers[0].target.place, Place::Own, "a campaign's replay");
    assert_eq!(jobs[0].reproducers[0].run, REPLAY_RUN);
    fs::remove_dir_all(&root).ok();
}

/// The fixture's overflow as a driver shows it in `pkt_new`: in the
/// candidate's file, outside its function.
/// The frames of a fault three calls below the candidate, `pkt_parse`.
const THREE_BELOW: &[&str] = &["pkt_copy /work/src/pkt.c:30", "pkt_body /work/src/pkt.c:20", "pkt_parse /work/src/pkt.c:9"];

/// A driver's run that faults three calls below the candidate.
fn driver_deep() -> String {
    OVERFLOW_AT_9.replace("    #1 0x401300 in pkt_parse /work/src/pkt.c:9\n    #2 0x401400 in main", "    #1 0x401300 in pkt_fill /work/src/pkt.c:40\n    #2 0x401310 in pkt_copy /work/src/pkt.c:30\n    #3 0x401320 in pkt_body /work/src/pkt.c:20\n    #4 0x401330 in pkt_parse /work/src/pkt.c:9\n    #5 0x401400 in main").replace("/work/src/pkt.c:9 in pkt_parse", "/work/src/pkt.c:40 in pkt_fill")
}

/// The frames a replay's report has below the project's: the harness, then code's main.
const REPLAY_BELOW: &[&str] = &["LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1c9e04aa.c:6", "main /work/.ngnomes-repro/ngnomes_replay.c:107"];

/// Every replay of `run` in `cmds` was made alone: after the reproducer
/// directory was emptied, with `own` files written and none of `other`,
/// and `build` run with neither `other_build` nor another reproducer's
/// files. Returns how many there were.
fn replayed_alone(cmds: &[String], run: &str, build: &str, own: &[&str], other_build: &str, other: &[&str]) -> usize {
    let clear = ngnomes_repro::tools::clear_command();
    let runs: Vec<usize> = cmds.iter().enumerate().filter(|(_, x)| *x == run).map(|(i, _)| i).collect();
    for &ran in &runs {
        let cleared = cmds[..ran].iter().rposition(|x| *x == clear).unwrap_or_else(|| panic!("no emptied directory before {run}: {cmds:#?}"));
        let between = &cmds[cleared..ran];
        let wrote = |path: &str| between.iter().any(|x| x.contains(&format!("cat > '{path}'")));
        assert!(own.iter().all(|p| wrote(p)) && !other.iter().any(|p| wrote(p)), "its own files alone before {run}: {between:#?}");
        assert!(between.iter().any(|x| x == build) && !between.iter().any(|x| x == other_build), "its own build alone before {run}: {between:#?}");
    }
    runs.len()
}

/// A cluster whose reproducers are a campaign's replay and a driver: the
/// patch layer replays each alone, from an emptied reproducer directory
/// holding its own files (the harness copy, code's replay main and the
/// input's hex file; the driver's source) and built and run by its own
/// commands, and judges each by its own record's rule. A fault three calls
/// below the candidate still fires for the driver (whose report's own stack
/// holds the candidate, at any depth) and not for the replay (the own-place
/// rule, at most two calls below), which runs with the campaign's
/// allocation behaviour while the driver runs with the variant's own
/// options.
#[tokio::test]
async fn a_campaigns_replay_and_a_driver_are_each_replayed_alone_by_their_own_rule() {
    use ngnomes_patch::tools::{prepare, run_reproducers};
    use ngnomes_patch::upstream::replays;
    use ngnomes_repro::fuzz::REPLAY_PATH;
    use ngnomes_repro::tools::{Evidence, Place};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    let mut driver = store.reproducers(c.scan).unwrap().remove(0);
    campaign_record(&store, c.scan);
    driver.id = Uuid::new_v4();
    store.put_reproducer(c.scan, driver.clone()).unwrap();
    let job = replays(&c).await.unwrap().remove(0);
    assert_eq!(job.reproducers.len(), 2);
    let d = job.reproducers.iter().position(|r| r.repro.id == driver.id).unwrap();
    assert_eq!((job.reproducers[d].target.place, job.reproducers[1 - d].target.place), (Place::Path, Place::Own));
    let job = prepare(sb.as_ref(), &job).await.unwrap();
    sb.on(RUN, 1, driver_deep());
    let below: Vec<&str> = THREE_BELOW.iter().chain(REPLAY_BELOW).copied().collect();
    sb.on(REPLAYED, 1, replay_report("pkt_fill", 40, &below));
    let evidence = Evidence { store: Arc::new(MemoryStore::new()), scan: c.scan, created_by: "test".into() };
    let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, "").await.unwrap();
    let line = |i: usize| rr.report.lines().find(|l| l.starts_with(&format!("reproducer {} ", i + 1))).unwrap_or_default().to_string();
    assert!(line(d).contains("STILL FIRES") && !line(1 - d).contains("STILL FIRES"), "{}", rr.report);
    let cmds = sb.commands();
    let fuzzed = [HARNESS_COPY, REPLAY_PATH, INPUT_HEX];
    assert_eq!(replayed_alone(&cmds, REPLAY_RUN, REPLAY_BUILD, &fuzzed, BUILD, &[".ngnomes-repro/repro.c"]), 1);
    assert_eq!(replayed_alone(&cmds, RUN, BUILD, &[".ngnomes-repro/repro.c"], REPLAY_BUILD, &fuzzed), 1);
    let options = |run: &str| sb.executed().into_iter().find(|(x, _)| x == run).map(|(_, o)| o.env["ASAN_OPTIONS"].clone()).unwrap();
    assert!(options(REPLAY_RUN).ends_with(":detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256"), "{}", options(REPLAY_RUN));
    assert!(options(RUN).contains("detect_leaks=1") && !options(RUN).contains("max_allocation_size_mb"), "the variant's own: {}", options(RUN));
    fs::remove_dir_all(&root).ok();
}

/// The upstream check replays a campaign's record as Layer 4 confirmed it:
/// in a container without the plain build's own directory, from an emptied
/// reproducer directory holding the record's files, here the replay's own,
/// built by its own command once and replayed `REPLAYS` times with the
/// campaign's allocation behaviour, and judged by the own-place rule. The
/// candidate's fault fires on every replay of the tree as scanned; a fault
/// in its file outside its function is not the candidate's for the replay,
/// so it does not fire; and the fix silences it.
#[tokio::test]
async fn the_upstream_check_replays_a_campaigns_record_from_its_own_files_by_its_own_rule() {
    use ngnomes_core::domain::BuildVariant;
    use ngnomes_patch::upstream::{check, replays, verdict, State, REPLAYS};
    use ngnomes_repro::fuzz::REPLAY_PATH;
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let cfg = Config::default();
    let sb = scripted();
    let c = ctx(&root, store.clone(), RoutingMock::new("root_cause"), cfg.clone(), sb.clone());
    seed(&root, &store, c.scan, &cfg);
    campaign_record(&store, c.scan);
    // An autotools tree built out of it twice: plain in .ngnomes/build, sanitized in .ngnomes/build-san.
    let mut p = store.build_profiles().unwrap().remove(0);
    p.plain.configure = vec!["mkdir -p .ngnomes/build".into(), "cd .ngnomes/build && ../../configure".into()];
    p.plain.build = vec!["cd .ngnomes/build && make".into()];
    p.sanitized = Some(BuildVariant { configure: vec!["mkdir -p .ngnomes/build-san".into(), "cd .ngnomes/build-san && ../../configure".into()], build: vec!["cd .ngnomes/build-san && make".into()], env: Default::default() });
    store.put_build_profile(p).unwrap();
    let jobs = replays(&c).await.unwrap();
    assert_eq!(jobs[0].plain_dropped(), Some(".ngnomes/build"));
    let id = jobs[0].reproducers[0].repro.id;
    let (at, beside) = (replay_report("pkt_parse", 9, REPLAY_BELOW), replay_report("pkt_new", 6, REPLAY_BELOW));
    let n = REPLAYS as usize;
    let mut answers: Vec<(i32, &str)> = vec![(1, at.as_str()); n];
    answers.extend(vec![(1, beside.as_str()); n]);
    answers.extend(vec![(0, ""); n]);
    sb.on_sequence(REPLAYED, answers);
    // The tree as scanned: the candidate's fault, every time.
    let control = check(&c, &jobs, &[]).await.unwrap();
    assert!(control.applies && control.compiles, "{}", control.report);
    assert_eq!(control.runs.iter().map(|r| (r.reproducer, r.state, r.replays.len())).collect::<Vec<_>>(), vec![(id, State::Fires, n)]);
    let cmds = sb.commands();
    let at_ = |pred: &dyn Fn(&str) -> bool| cmds.iter().position(|x| pred(x)).unwrap_or_else(|| panic!("{cmds:#?}"));
    let (dropped, built) = (at_(&|x| x == "rm -rf -- '.ngnomes/build'"), at_(&|x| x.starts_with("cd .ngnomes/build-san && make")));
    assert!(dropped < built && built < at_(&|x| x == REPLAY_BUILD), "the plain build gone, the tree built, then the replay: {cmds:#?}");
    assert_eq!(replayed_alone(&cmds, REPLAY_RUN, REPLAY_BUILD, &[HARNESS_COPY, REPLAY_PATH, INPUT_HEX], BUILD, &[".ngnomes-repro/repro.c"]), n);
    assert_eq!(cmds.iter().filter(|x| *x == REPLAY_BUILD).count(), 1, "the later replays run the binary the first built");
    let replays_made: Vec<_> = sb.executed().into_iter().filter(|(x, _)| x == REPLAY_RUN).collect();
    assert!(replays_made.iter().all(|(_, o)| o.env["ASAN_OPTIONS"].ends_with(":detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256")), "{replays_made:?}");
    // In the candidate's file but not its function: no fire by the replay's rule.
    let beside_check = check(&c, &jobs, &[]).await.unwrap();
    assert_eq!(beside_check.runs[0].state, State::Silent, "{}", beside_check.report);
    // The fix: silent on every replay, and silenced.
    let fixed = check(&c, &jobs, &the_fix()).await.unwrap();
    assert_eq!((fixed.runs[0].state, fixed.runs[0].replays.len()), (State::Silent, n), "{}", fixed.report);
    let v = verdict(&control, &fixed);
    assert_eq!((v.silenced.clone(), v.silent_unreached.len(), v.still.len()), (vec![id], 0, 0), "{v:?}");
    fs::remove_dir_all(&root).ok();
}
