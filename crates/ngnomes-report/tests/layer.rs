//! Layer 6 end to end: records in → report directory, index and SARIF out;
//! the facts screen rejects a capability claim and the fallback works.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_core::config::Config;
use ngnomes_core::domain::{now, CodeLocation, CrashSignature, CweFamily, DefectCluster, EvidenceLevel, ExpectedSignal, FunctionRecord, Patch, PatchValidation, ReachabilitySignals, ReproOutcome, Reproducer, RootCause, RunRecord, Severity, SourceInventory, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_llm::{ChatRequest, ChatResponse, LlmProvider, Role, UnavailableProvider, Usage};
use ngnomes_orchestrator::{Layer, LayerContext};
use ngnomes_report::ReportLayer;
use ngnomes_sandbox::{ScriptedProvider, ScriptedSandbox};
use ngnomes_store::{MemoryStore, Store};
use serde_json::json;
use uuid::Uuid;

fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-report-{}", Uuid::new_v4()));
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join(".git/refs/heads")).unwrap();
    fs::write(root.join("src/pkt.c"), "static int ok(unsigned n) { return n <= 65; }\nint pkt_parse(void) { return ok(65); }\n").unwrap();
    fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(root.join(".git/refs/heads/main"), "abcdef0123456789abcdef0123456789abcdef01\n").unwrap();
    fs::write(root.join("CHANGELOG.md"), "1.0\n- Fix pkt_parse off-by-one on 64-byte input\n").unwrap();
    root
}

fn scope(root: &Path) -> ScanScope {
    ScanScope { root: root.to_path_buf(), kind: ScanKind::Full, operator: "cam".into() }
}

fn function(name: &str, line: u32) -> FunctionRecord {
    FunctionRecord { id: Uuid::new_v4(), file: PathBuf::from("src/pkt.c"), name: name.into(), signature: String::new(), params: vec![], return_type: "int".into(), line_start: line, line_end: line + 1, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: Some(1), compiled: None, excluded: false, touches: vec![], arm_differences: vec![] }
}

fn candidate(name: &str, title: &str, priority: u32) -> VulnerabilityCandidate {
    VulnerabilityCandidate { id: Uuid::new_v4(), title: title.into(), cwe: Some(ngnomes_core::domain::Cwe("CWE-787".into())), family: CweFamily::Spatial, severity: Severity::High, primary_location: CodeLocation { file: PathBuf::from("src/pkt.c"), line_start: 2, line_end: 3 }, function: None, function_name: name.into(), landmarks: "the memcpy after ok()".into(), description: "ok() admits 65 bytes for a 64-byte buffer".into(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 0.9, sources: vec!["generalist".into()], subsystem: None, verification: Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["return n <= 65".into()], reachability_path: vec!["main".into(), "pkt_parse".into()], reasoning: "off by one".into(), confidence: 0.9, attacker_reachable: true, ..Default::default() }), priority, triage: None, trigger: Default::default(), created_at: now() }
}

/// Facts, a reproduced cluster with a validated patch, and one unverified candidate.
fn seed(store: &MemoryStore, scan: Uuid) -> (Uuid, Uuid) {
    store.put_inventory(scan, SourceInventory { sources: vec![PathBuf::from("src/pkt.c")], ..Default::default() }).unwrap();
    for (n, l) in [("ok", 1), ("pkt_parse", 2), ("main", 5)] {
        store.put_function(scan, function(n, l)).unwrap();
    }
    let c = candidate("pkt_parse", "memcpy into p->buf overflows by one", 90);
    let other = candidate("ok", "ok() accepts 65", 40);
    store.put_candidate(scan, c.clone()).unwrap();
    store.put_candidate(scan, other).unwrap();
    let cl = DefectCluster { id: Uuid::new_v4(), members: vec![c.id], representative: c.id, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() };
    store.put_cluster(scan, cl.clone()).unwrap();
    let src = store.put_artifact(scan, "reproducer-source", "t", b"/* header */\nint main(void){return 0;}\n").unwrap();
    let report = store.put_artifact(scan, "sanitizer-report", "t", b"==1==ERROR: AddressSanitizer: heap-buffer-overflow\n").unwrap();
    let sig = CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), frames: vec!["pkt_parse src/pkt.c:2".into()], headline: "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6".into() };
    let mut r = Reproducer::new(c.id);
    r.cluster = Some(cl.id);
    r.outcome = ReproOutcome::SanitizerError;
    r.expected_matched = true;
    r.signature = Some(sig.clone());
    r.files = vec![".ngnomes-repro/repro.c".into()];
    r.artifacts = vec![src.id, report.id];
    r.build_and_run = "Build: cc repro.c\nRun:   ./repro".into();
    r.reachability = ReachabilitySignals { known: true, file_reached: true, function_reached: true, lines_reached: vec![2], lines_expected: vec![2], ..Default::default() };
    r.runs = vec![RunRecord { matched_expected: true, build_command: "cc repro.c".into(), run_command: "./repro".into(), executions: 1, signature: Some(sig), outcome: ReproOutcome::SanitizerError, ..Default::default() }];
    store.put_reproducer(scan, r).unwrap();
    let vlog = store.put_artifact(scan, "validation-log", "t", b"reproducer 1: silent; landmark lines still execute\n").unwrap();
    let mut p = Patch::new(c.id);
    p.cluster = Some(cl.id);
    p.diff = "--- a/src/pkt.c\n+++ b/src/pkt.c\n@@ -1,1 +1,1 @@\n-static int ok(unsigned n) { return n <= 65; }\n+static int ok(unsigned n) { return n <= 64; }\n--- /dev/null\n+++ b/tests/test_regress.c\n@@ -0,0 +1,1 @@\n+int main(void){return 0;}\n".into();
    p.rationale = "ok() is the creation site; the test asserts 65 bytes are rejected".into();
    p.root_cause = Some(RootCause { creation_site: "ok".into(), manifestation_site: "pkt_parse".into(), invariant_violated: "n must be <= 64".into(), fix_strategy: "tighten ok()".into(), ..Default::default() });
    p.files_changed = vec!["src/pkt.c".into(), "tests/test_regress.c".into()];
    p.regression_test = Some("tests/test_regress.c".into());
    p.validation = PatchValidation { applies: true, compiles: true, repro_mitigated: true, tests_pass: true, no_new_signal: true, landmarks_still_reached: Some(true), regression_test_required: true, regression_test_fails_before: Some(true), regression_test_passes_after: Some(true), ..Default::default() };
    p.artifacts = vec![vlog.id];
    store.put_patch(scan, p).unwrap();
    (c.id, cl.id)
}

fn ctx(root: &Path, store: Arc<MemoryStore>, llm: Arc<dyn LlmProvider>, config: Config) -> LayerContext {
    LayerContext::new(Uuid::new_v4(), scope(root), Arc::new(config), store, llm, Arc::new(ScriptedProvider::new(Arc::new(ScriptedSandbox::new()))))
}

/// First draft claims code execution; the retry is clean.
struct ProseMock {
    requests: Mutex<Vec<ChatRequest>>,
}
#[async_trait]
impl LlmProvider for ProseMock {
    fn name(&self) -> &str {
        "prose"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<String>();
        // A first draft that claims too much; the redraft after the refusal is sound.
        let text = if !user.contains("refused by the facts screen") {
            json!({"title": "Heap overflow in pkt_parse enables remote code execution", "description": "pkt_parse() copies 65 bytes into a 64-byte buffer, allowing remote code execution."})
        } else {
            json!({"title": "Off-by-one heap buffer overflow in pkt_parse", "description": "pkt_parse() in src/pkt.c copies up to 65 bytes into a 64-byte buffer because ok() admits n == 65. A caller passing 65 bytes triggers a heap-buffer-overflow under AddressSanitizer. The patch tightens ok() to n <= 64 and the regression test asserts that 65 bytes are rejected."})
        };
        let mut resp = ChatResponse::text(text.to_string());
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 50, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

#[tokio::test]
async fn writes_report_directory_index_and_sarif_with_screened_prose() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(ProseMock { requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let (cand, cluster) = seed(&store, c.scan);
    // What the patch layer learned from the project's documents.
    let rule = |topic: &str, rule: &str, source: &str| ngnomes_core::domain::GuidelineRule { topic: topic.into(), rule: rule.into(), source: source.into(), quote: String::new() };
    store
        .put_guidelines(c.scan, ngnomes_core::domain::ProjectGuidelines { rules: vec![rule("code_style", "Indent with two spaces.", "docs/STYLE.md"), rule("report", "Send the report privately to the security address, never to the public tracker.", "https://example.org/dev/security.html")], ..Default::default() })
        .unwrap();

    let report = ReportLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.starts_with("1 report(s) written to"), "{s}");
    let asked = llm.requests.lock().unwrap()[0].messages.iter().find(|m| m.role == Role::User).unwrap().content.clone();
    assert!(asked.contains("What this project asks of a vulnerability report") && asked.contains("from https://example.org/dev/security.html:\n- Send the report privately") && !asked.contains("two spaces"), "{asked}");
    assert!(s.contains("(1 unverified candidate(s) listed in INDEX.md)"), "{s}");
    assert!(s.contains("HIGH [reproduced; patch validated] Off-by-one heap buffer overflow in pkt_parse"), "{s}");
    assert_eq!(llm.requests.lock().unwrap().len(), 2, "first draft refused, second accepted");

    let reps = store.reports(c.scan).unwrap();
    assert_eq!(reps.len(), 1);
    let r = &reps[0];
    assert_eq!(r.candidate, cand);
    assert_eq!(r.cluster, Some(cluster));
    assert!(r.identifier.starts_with("NGNOMES-") && r.identifier.ends_with("-1"));
    assert_eq!(r.severity, Severity::High);
    assert_eq!(r.class, Some(ngnomes_core::domain::ReportClass::Vulnerability), "input reaches it, the reproducer keeps to the interface, nothing says otherwise");
    assert_eq!(r.evidence_level, EvidenceLevel::ReproducedPatchValidated);
    assert_eq!(r.commit.as_deref(), Some("abcdef0123456789abcdef0123456789abcdef01"));
    assert_eq!(r.cwes, vec!["CWE-787"]);
    assert!(r.coordinated_disclosure);
    assert!(r.screen_notes.iter().any(|n| n.contains("capability claim")), "{:?}", r.screen_notes);
    assert_eq!(r.duplicates.len(), 1, "CHANGELOG line mentioning pkt_parse: {:?}", r.duplicates);
    assert!(r.description.contains("heap-buffer-overflow"));

    let dir = data.join(&r.directory);
    let md = fs::read_to_string(dir.join("REPORT.md")).unwrap();
    assert!(md.contains("## Reporting to the Project") && md.contains("- Send the report privately to the security address, never to the public tracker. (<https://example.org/dev/security.html>)") && !md.contains("two spaces"), "{md}");
    for h in ["## Description", "## Severity", "## Timeline", "## Affected Products", "## Proof of Concept", "## Remediation", "## Possibly Already Known", "## Credits", "## References"] {
        assert!(md.contains(h), "missing {h}:\n{md}");
    }
    assert!(md.contains("embargoed") && md.contains("CVSS: not assessed") && md.contains("`pkt_parse`"), "{md}");
    assert!(md.contains("Build: cc repro.c"));
    assert!(md.contains("planned public disclosure: 90 days"));
    assert!(dir.join("fix.patch").exists() && dir.join("reproducer/repro.c").exists());
    assert!(dir.join("evidence/sanitizer-report.txt").exists() && dir.join("evidence/validation-log.txt").exists());
    let test_patch = fs::read_to_string(dir.join("tests/test_regress.c.patch")).unwrap();
    assert!(test_patch.starts_with("--- /dev/null\n+++ b/tests/test_regress.c"), "{test_patch}");
    let rj: serde_json::Value = serde_json::from_str(&fs::read_to_string(dir.join("report.json")).unwrap()).unwrap();
    assert_eq!(rj["report"]["identifier"], r.identifier);
    let scan_dir = dir.parent().unwrap();
    let index = fs::read_to_string(scan_dir.join("INDEX.md")).unwrap();
    assert!(index.contains(&r.identifier) && index.contains("## Unverified candidates") && index.contains("ok() accepts 65"), "{index}");
    let sarif: serde_json::Value = serde_json::from_str(&fs::read_to_string(scan_dir.join("findings.sarif")).unwrap()).unwrap();
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "CWE-787");
    assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");

    // Resume-safe: nothing new to write, index still regenerated.
    let again = ReportLayer::new().run(&c).await.unwrap();
    assert!(again.summary.starts_with("0 report(s) written"), "{}", again.summary);
    assert_eq!(store.reports(c.scan).unwrap().len(), 1);

    // The cluster's patch is replaced: the report is written again under
    // the identifier it had, not beside the old one.
    let mut newer = store.patches(c.scan).unwrap().into_iter().find(|p| p.cluster == Some(cluster)).unwrap();
    newer.id = Uuid::new_v4();
    newer.created_at += 10;
    newer.diff = newer.diff.replace("n <= 64", "n < 65");
    assert!(newer.diff.contains("n < 65"));
    store.put_patch(c.scan, newer.clone()).unwrap();
    let rewritten = ReportLayer::new().run(&c).await.unwrap();
    assert!(rewritten.summary.starts_with("1 report(s) written"), "{}", rewritten.summary);
    let reps = store.reports(c.scan).unwrap();
    assert_eq!(reps.len(), 1);
    assert_eq!((reps[0].identifier.as_str(), reps[0].patch), (r.identifier.as_str(), Some(newer.id)));
    assert!(fs::read_to_string(dir.join("fix.patch")).unwrap().contains("n < 65"));
    assert!(ReportLayer::new().run(&c).await.unwrap().summary.starts_with("0 report(s) written"));
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

/// Calls the defect a vulnerability first; says what happens on the redraft.
struct BugProseMock {
    requests: Mutex<Vec<ChatRequest>>,
}
#[async_trait]
impl LlmProvider for BugProseMock {
    fn name(&self) -> &str {
        "bug-prose"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<String>();
        let text = if !user.contains("refused by the facts screen") {
            json!({"title": "Heap overflow vulnerability in pkt_parse", "description": "pkt_parse() copies 65 bytes into a 64-byte buffer. An attacker who controls the length can corrupt the heap."})
        } else {
            json!({"title": "pkt_parse copies one byte past its buffer", "description": "pkt_parse() in src/pkt.c copies up to 65 bytes into a 64-byte buffer when the calling application passes a length of 65, because ok() admits it. AddressSanitizer reports a heap-buffer-overflow. The patch tightens ok() to n <= 64."})
        };
        let mut resp = ChatResponse::text(text.to_string());
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 50, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// Where the line runs between a bug and a vulnerability is read off
/// the records. The verifier found that the calling application decides
/// the trigger: the report is a bug report, says why, is not rated
/// High, is not embargoed, and may not call itself a vulnerability. A
/// candidate only a misuse of the interface reaches is listed apart.
#[tokio::test]
async fn a_defect_the_application_has_to_cause_is_reported_as_a_bug() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(BugProseMock { requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let (cand, _) = seed(&store, c.scan);
    let mut all = store.candidates(c.scan).unwrap();
    for p in all.iter_mut() {
        let v = p.verification.as_mut().unwrap();
        v.attacker_reachable = false;
        v.api_misuse_only = p.id != cand;
    }
    store.replace_candidates(c.scan, all).unwrap();
    // Guidelines already mined, so the only model calls are the prose.
    store.put_guidelines(c.scan, ngnomes_core::domain::ProjectGuidelines { rules: vec![ngnomes_core::domain::GuidelineRule { topic: "code_style".into(), rule: "Indent with two spaces.".into(), source: "docs/STYLE.md".into(), quote: String::new() }], ..Default::default() }).unwrap();

    let report = ReportLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains(": 0 vulnerabilities, 1 bug(s) (0 unverified candidate(s) listed in INDEX.md)") && s.contains("1 candidate(s) set aside as reachable only by misusing the interface"), "{s}");
    let r = &store.reports(c.scan).unwrap()[0];
    assert_eq!((r.class, r.severity), (Some(ngnomes_core::domain::ReportClass::Bug), Severity::Medium), "a heap overflow the application has to cause is a bug, and a bug is not rated High");
    assert!(r.class_reasons.iter().any(|w| w.contains("the calling application decides the trigger")), "{:?}", r.class_reasons);
    // The first draft called it a vulnerability and spoke of an attacker: refused, redrafted.
    assert_eq!(llm.requests.lock().unwrap().len(), 2);
    assert!(r.screen_notes.iter().any(|n| n.contains("classes this as a bug")), "{:?}", r.screen_notes);
    assert_eq!(r.title, "pkt_parse copies one byte past its buffer");
    let asked = llm.requests.lock().unwrap()[0].messages.iter().map(|m| m.content.clone()).collect::<String>();
    assert!(asked.contains("trigger decided by: the calling application") && asked.contains("class: BUG, not a vulnerability, because the calling application decides the trigger"), "{asked}");
    // The stored reproducer was written before the approach was recorded: it is read from its source now.
    let dir = data.join(&r.directory);
    let rj: serde_json::Value = serde_json::from_str(&fs::read_to_string(dir.join("report.json")).unwrap()).unwrap();
    assert_eq!(rj["reproducer"]["approach"]["internal_calls"], json!([]));
    let md = fs::read_to_string(dir.join("REPORT.md")).unwrap();
    assert!(md.contains("**Class** bug · **Status** DRAFT — a bug report") && !md.contains("embargoed"), "{md}");
    assert!(md.contains("**MEDIUM**") && md.contains("Trigger decided by: the calling application.") && md.contains("Classed as a bug, not as a vulnerability:\n\n- the calling application decides the trigger"), "{md}");
    let index = fs::read_to_string(data.join("reports").join(c.scan.to_string()).join("INDEX.md")).unwrap();
    assert!(index.contains("1 report(s): 0 vulnerabilities, 1 bug(s)") && index.contains("## Bugs") && !index.contains("## Vulnerabilities"), "{index}");
    assert!(index.contains("## Misuse of the interface (not reproduced, not reported)") && index.contains("| ok() accepts 65 |") && !index.contains("## Unverified candidates"), "{index}");
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

#[tokio::test]
async fn without_a_model_the_description_is_generated_by_code() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), cfg);
    seed(&store, c.scan);
    let report = ReportLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("MODEL PROSE UNAVAILABLE"), "{}", report.summary);
    let r = &store.reports(c.scan).unwrap()[0];
    assert_eq!(r.title, "memcpy into p->buf overflows by one");
    assert!(r.description.contains("Reproduced: asan heap-buffer-overflow"), "{}", r.description);
    assert!(r.screen_notes.iter().any(|n| n.contains("generated by code")));
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

/// A patch that failed validation is named with why, and nothing of it is
/// shipped: no `fix.patch`, no `tests/`, no validation log, no diff in
/// `report.json`. A report an earlier version wrote with such a
/// `fix.patch` is written again without it.
#[tokio::test]
async fn a_patch_that_was_not_accepted_is_not_shipped() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), cfg);
    let (_, cluster) = seed(&store, c.scan);
    let mut p = store.patches(c.scan).unwrap().into_iter().find(|p| p.cluster == Some(cluster)).unwrap();
    p.validation.compiles = false;
    assert!(!p.validation.is_accepted());
    store.replace_patch(c.scan, p.clone()).unwrap();

    assert!(ReportLayer::new().run(&c).await.unwrap().summary.starts_with("1 report(s) written"));
    let r = store.reports(c.scan).unwrap().remove(0);
    let dir = data.join(&r.directory);
    for gone in ["fix.patch", "tests", "evidence/validation-log.txt"] {
        assert!(!dir.join(gone).exists(), "{gone} shipped for a patch that was not accepted");
    }
    let md = fs::read_to_string(dir.join("REPORT.md")).unwrap();
    assert!(md.contains("A patch was attempted but did not pass validation (") && md.contains("so none is included"), "{md}");
    assert!(!md.contains("fix.patch"), "{md}");
    let rj: serde_json::Value = serde_json::from_str(&fs::read_to_string(dir.join("report.json")).unwrap()).unwrap();
    assert_eq!(rj["patch"]["id"], json!(p.id));
    assert_eq!((rj["patch"]["diff"].as_str(), rj["patch"]["rationale"].as_str()), (Some(""), Some("")));
    assert_eq!(rj["patch"]["validation"]["compiles"], json!(false));
    assert_eq!(r.patch, Some(p.id));
    assert!(ReportLayer::new().run(&c).await.unwrap().summary.starts_with("0 report(s) written"));

    // As an earlier version left it: the attempt shipped beside the report.
    fs::write(dir.join("fix.patch"), &p.diff).unwrap();
    assert!(ReportLayer::new().run(&c).await.unwrap().summary.starts_with("1 report(s) written"));
    let again = store.reports(c.scan).unwrap().remove(0);
    assert_eq!(again.identifier, r.identifier);
    assert!(!data.join(&again.directory).join("fix.patch").exists());
    assert!(ReportLayer::new().run(&c).await.unwrap().summary.starts_with("0 report(s) written"));
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

/// A hang's matched run keeps the stacks the harness's debugger took, no
/// sanitizer's report: they are evidence of their own (`hang-stacks.txt`),
/// which the advisory names, and a report another run of the session kept
/// stays a sanitizer's report.
#[tokio::test]
async fn a_hangs_stacks_are_evidence_of_their_own() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), cfg);
    seed(&store, c.scan);
    let mut all = store.reproducers(c.scan).unwrap();
    let r = &mut all[0];
    let earlier = r.artifacts[1].clone();
    // An attempt that ran out of time and placed nothing kept stacks of its own.
    let attempt = store.put_artifact(c.scan, "sanitizer-report", "t", b"Stacks taken under the debugger at the time limit: 2 stops, 10 s apart\n  thread 7: running: main .ngnomes-repro/repro.c:9 (the attempt the stacks refused)\n").unwrap();
    let stacks = store.put_artifact(c.scan, "sanitizer-report", "t", b"Stacks taken under the debugger at the time limit: 2 stops, 10 s apart\n").unwrap();
    let sig = CrashSignature { tool: ngnomes_repro::outcome::TIMEOUT_TOOL.into(), kind: "hang".into(), frames: vec!["pkt_parse src/pkt.c:2".into()], headline: "execution exceeded its time limit".into() };
    r.outcome = ReproOutcome::HangTimeout;
    r.signature = Some(sig.clone());
    r.artifacts.push(attempt.id.clone());
    r.artifacts.push(stacks.id.clone());
    let unmatched = RunRecord { build_command: "cc repro.c".into(), run_command: "./repro".into(), executions: 1, outcome: ReproOutcome::SanitizerError, artifacts: vec![earlier], ..Default::default() };
    let refused = RunRecord { build_command: "cc repro.c".into(), run_command: "./repro".into(), executions: 1, signature: Some(sig.clone()), outcome: ReproOutcome::HangTimeout, artifacts: vec![attempt.id.clone()], ..Default::default() };
    r.runs = vec![unmatched, refused, RunRecord { matched_expected: true, build_command: "cc repro.c".into(), run_command: "./repro".into(), executions: 1, signature: Some(sig), outcome: ReproOutcome::HangTimeout, artifacts: vec![stacks.id.clone()], ..Default::default() }];
    store.replace_reproducers(c.scan, all).unwrap();
    ReportLayer::new().run(&c).await.unwrap();
    let rep = store.reports(c.scan).unwrap().into_iter().next().unwrap();
    let dir = data.join(&rep.directory);
    let held = fs::read_to_string(dir.join("evidence/hang-stacks.txt")).unwrap();
    assert!(held.starts_with("Stacks taken under the debugger"), "{held}");
    let other = fs::read_to_string(dir.join("evidence/sanitizer-report.txt")).unwrap();
    assert!(other.contains("AddressSanitizer"), "the other run's report is a sanitizer's: {other}");
    // The stacks of an attempt that placed nothing are no evidence, and no sanitizer's report.
    for entry in fs::read_dir(dir.join("evidence")).unwrap() {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap_or_default();
        assert!(!text.contains("the attempt the stacks refused"), "{text}");
    }
    let md = fs::read_to_string(dir.join("REPORT.md")).unwrap();
    assert!(md.contains("`evidence/hang-stacks.txt`"), "{md}");
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

/// A cluster whose reproduction the provider's safeguards refused is
/// listed in the index apart from the candidates that did not reproduce,
/// with its members and where its last reproducer files are kept.
#[tokio::test]
async fn a_cluster_the_provider_refused_is_listed_apart_in_the_index() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), cfg);
    store.put_inventory(c.scan, SourceInventory { sources: vec![PathBuf::from("src/pkt.c")], ..Default::default() }).unwrap();
    for (n, l) in [("ok", 1), ("pkt_parse", 2)] {
        store.put_function(c.scan, function(n, l)).unwrap();
    }
    let rep = candidate("pkt_parse", "memcpy into p->buf overflows by one", 90);
    let member = candidate("ok", "ok() accepts 65", 40);
    let untried = candidate("pkt_parse", "length kept past the copy", 10);
    for x in [&rep, &member, &untried] {
        store.put_candidate(c.scan, x.clone()).unwrap();
    }
    let cl = DefectCluster { id: Uuid::new_v4(), members: vec![rep.id, member.id], representative: rep.id, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() };
    store.put_cluster(c.scan, cl.clone()).unwrap();
    let src = store.put_artifact(c.scan, "reproducer-source", "t", b"/* header */\nint main(void){return 0;}\n").unwrap();
    let mut r = Reproducer::new(rep.id);
    r.cluster = Some(cl.id);
    r.iterations = 2;
    r.refused = true;
    r.files = vec![".ngnomes-repro/repro.c".into()];
    r.artifacts = vec![src.id.clone()];
    store.put_reproducer(c.scan, r).unwrap();

    let s = ReportLayer::new().run(&c).await.unwrap().summary;
    assert!(s.contains("(1 unverified candidate(s) listed in INDEX.md); 1 cluster(s) the provider's safeguards refused, nothing concluded, listed apart in INDEX.md"), "{s}");
    let index = fs::read_to_string(data.join("reports").join(c.scan.to_string()).join("INDEX.md")).unwrap();
    let (unverified, refused) = (index.find("## Unverified candidates").unwrap(), index.find("## Refused by the provider (nothing concluded)").unwrap());
    let listed = &index[unverified..refused];
    assert!(listed.contains("length kept past the copy") && !listed.contains("ok() accepts 65") && !listed.contains("memcpy into p->buf"), "the refused cluster's members are not unverified: {index}");
    assert!(index[refused..].contains(&format!("| confirmed | memcpy into p->buf overflows by one | `src/pkt.c` `pkt_parse` | 2 | `repro.c` `{}` |", src.path.display())), "{index}");
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

/// A refusal that a resume would not make again is not listed with the
/// way to make it again: here its candidate was rejected since. The
/// cluster's other member, confirmed and not reproduced, is listed as
/// unverified, as a resume would cluster it afresh.
#[tokio::test]
async fn a_refusal_no_resume_would_make_again_is_not_listed_as_one() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), cfg);
    store.put_inventory(c.scan, SourceInventory { sources: vec![PathBuf::from("src/pkt.c")], ..Default::default() }).unwrap();
    for (n, l) in [("ok", 1), ("pkt_parse", 2)] {
        store.put_function(c.scan, function(n, l)).unwrap();
    }
    let mut rep = candidate("pkt_parse", "memcpy into p->buf overflows by one", 90);
    rep.verification.as_mut().unwrap().verdict = Some(Verdict::Rejected);
    let member = candidate("ok", "ok() accepts 65", 40);
    for x in [&rep, &member] {
        store.put_candidate(c.scan, x.clone()).unwrap();
    }
    let cl = DefectCluster { id: Uuid::new_v4(), members: vec![rep.id, member.id], representative: rep.id, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() };
    store.put_cluster(c.scan, cl.clone()).unwrap();
    store.put_reproducer(c.scan, Reproducer { cluster: Some(cl.id), iterations: 2, refused: true, ..Reproducer::new(rep.id) }).unwrap();

    let s = ReportLayer::new().run(&c).await.unwrap().summary;
    assert!(!s.contains("refused"), "{s}");
    let index = fs::read_to_string(data.join("reports").join(c.scan.to_string()).join("INDEX.md")).unwrap();
    assert!(!index.contains("## Refused by the provider") && index.contains("## Unverified candidates") && index.contains("ok() accepts 65"), "{index}");
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

/// Documented behaviour is never reported, whatever reproduced it: a
/// representative whose trigger breaks a rule the documentation states
/// gets no advisory, and the index lists it as documented behaviour with
/// the signal its reproduction showed. Its record shows the library
/// working as documented, so it counts no other member of its cluster as
/// reproduced: that one is listed as unverified. An advisory written
/// before the verdict said so is withdrawn, and says why.
#[tokio::test]
async fn documented_behaviour_gets_no_advisory_whatever_reproduced_it() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), cfg);
    let (cand, cluster) = seed(&store, c.scan);
    let first = ReportLayer::new().run(&c).await.unwrap();
    assert!(first.summary.starts_with("1 report(s) written"), "{}", first.summary);
    let written = store.reports(c.scan).unwrap()[0].clone();
    assert!(data.join(&written.directory).join("REPORT.md").exists());

    // The verifier finds the trigger breaks a documented rule; the
    // cluster also holds the other candidate.
    let mut all = store.candidates(c.scan).unwrap();
    let other = all.iter().find(|x| x.id != cand).unwrap().id;
    for x in all.iter_mut().filter(|x| x.id == cand) {
        let v = x.verification.as_mut().unwrap();
        v.api_misuse_only = true;
        v.contract = vec![ngnomes_core::domain::ContractQuote { file: "doc/pkt.md".into(), quote: "The caller must pass at most 64 bytes.".into() }];
    }
    store.replace_candidates(c.scan, all).unwrap();
    let mut cl = store.clusters(c.scan).unwrap().into_iter().find(|x| x.id == cluster).unwrap();
    cl.members.push(other);
    store.put_cluster(c.scan, cl).unwrap();

    let again = ReportLayer::new().run(&c).await.unwrap();
    let s = &again.summary;
    assert!(s.starts_with("0 report(s) written") && s.contains("(1 unverified candidate(s) listed in INDEX.md)"), "{s}");
    assert!(s.contains("1 candidate(s) set aside as documented behaviour (1 of them reproduced, and not reported all the same)") && s.contains("1 report(s) withdrawn as documented behaviour"), "{s}");
    assert!(store.reports(c.scan).unwrap().is_empty());
    assert!(!data.join(&written.directory).exists(), "the advisory's directory is removed");
    let index = fs::read_to_string(data.join("reports").join(c.scan.to_string()).join("INDEX.md")).unwrap();
    assert!(!index.contains(&written.identifier), "{index}");
    let (unverified, documented) = (index.find("## Unverified candidates").unwrap(), index.find("## Documented behaviour (not reported)").unwrap());
    assert!(index[unverified..documented].contains("ok() accepts 65"), "the member is not reproduced by documented behaviour: {index}");
    assert!(index[documented..].contains("| memcpy into p->buf overflows by one | `src/pkt.c` `pkt_parse` | `doc/pkt.md`: \"The caller must pass at most 64 bytes.\" | reproduced (asan heap-buffer-overflow) |"), "{index}");
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

/// A candidate promoted from a signal is listed by what its verdict says.
/// One that is documented behaviour (its verdict quotes the rule its
/// trigger breaks) is listed with its signal and never reported; one that
/// carries a misuse with no rule against it, as `promote` gives it, was
/// observed, not left out, and is not listed as a misuse reproduction
/// never took in. Neither keeps the representative's own record from its
/// advisory.
#[tokio::test]
async fn a_promoted_signal_is_listed_by_what_it_carries() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), cfg);
    let (_, cluster) = seed(&store, c.scan);
    let observed = |title: &str, rule: bool| {
        let mut x = candidate("ok", title, 45);
        x.sources = vec!["reproduction".into()];
        let v = x.verification.as_mut().unwrap();
        (v.model, v.attacker_reachable, v.api_misuse_only) = ("execution".into(), false, true);
        if rule {
            v.contract = vec![ngnomes_core::domain::ContractQuote { file: "doc/pkt.md".into(), quote: "The caller must pass at most 64 bytes.".into() }];
        }
        x
    };
    for (x, kind) in [(observed("asan heap-use-after-free observed in ok", true), "heap-use-after-free"), (observed("ubsan null-pointer observed in ok", false), "null-pointer")] {
        store.put_candidate(c.scan, x.clone()).unwrap();
        let mut r = Reproducer::new(x.id);
        (r.cluster, r.outcome, r.expected_matched) = (Some(cluster), ReproOutcome::SanitizerError, true);
        r.signature = Some(CrashSignature { tool: if kind == "null-pointer" { "ubsan" } else { "asan" }.into(), kind: kind.into(), ..Default::default() });
        store.put_reproducer(c.scan, r).unwrap();
    }
    let s = ReportLayer::new().run(&c).await.unwrap().summary;
    assert!(s.starts_with("1 report(s) written") && s.contains("1 candidate(s) set aside as documented behaviour (1 of them reproduced, and not reported all the same)") && !s.contains("misusing the interface"), "{s}");
    let index = fs::read_to_string(data.join("reports").join(c.scan.to_string()).join("INDEX.md")).unwrap();
    let documented = index.find("## Documented behaviour (not reported)").unwrap();
    assert!(index[documented..].contains("| asan heap-use-after-free observed in ok | `src/pkt.c` `ok` | `doc/pkt.md`: \"The caller must pass at most 64 bytes.\" | reproduced (asan heap-use-after-free) |"), "{index}");
    assert!(!index.contains("## Misuse of the interface") && !index.contains("ubsan null-pointer observed in ok"), "{index}");
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

#[tokio::test]
async fn nothing_to_report_without_findings() {
    let root = fixture();
    let c = ctx(&root, Arc::new(MemoryStore::new()), Arc::new(UnavailableProvider::new("no")), Config::default());
    let report = ReportLayer::new().run(&c).await.unwrap();
    assert!(report.summary.starts_with("nothing to report"), "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

/// A record whose matched run replays an input a fuzzing campaign found,
/// with an earlier driver of the agent's beside it that `capped` may say
/// the replay's own allocation cap refused a request in. Returns the
/// stored report, its REPORT.md, its directory, the input, its hex file,
/// and the guards' paths.
async fn fuzz_report(capped: Option<u64>) -> (ngnomes_core::domain::DisclosureReport, String, PathBuf, Vec<u8>, String, PathBuf, PathBuf) {
    use ngnomes_core::domain::{FuzzCampaign, FuzzEnd, FuzzFinding};
    const BUILD: &str = "cc $NGNOMES_CFLAGS .ngnomes-repro/fuzz-1c9e04aa.c .ngnomes-repro/ngnomes_replay.c -o .ngnomes-repro/ngnomes_replay-1c9e04aa -Iinclude src/pkt.o $NGNOMES_LDFLAGS";
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    let data = std::env::temp_dir().join(format!("ngnomes-report-data-{}", Uuid::new_v4()));
    cfg.data_dir = Some(data.clone());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), cfg);
    seed(&store, c.scan);
    // The input as found was 412 bytes; the one replayed, minimized, is 23.
    let input: Vec<u8> = (0u8..23).map(|b| b.wrapping_mul(37)).collect();
    let hex = ngnomes_repro::fuzz::hex_file(&input, "crash found by libFuzzer in campaign 1 (412 bytes) and minimized");
    let mut r = store.reproducers(c.scan).unwrap().remove(0);
    // An earlier driver that limited the address space: it did not match, and it is no part of the replay.
    let files = [(".ngnomes-repro/repro.c", "/* nGnomes minimal reproducer — an earlier driver */\n#include <sys/resource.h>\nint main(void){ struct rlimit l = {1 << 20, 1 << 20}; return setrlimit(RLIMIT_AS, &l); }\n".to_string()), (".ngnomes-repro/fuzz-1c9e04aa.c", "/* nGnomes minimal reproducer — the harness */\nint LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n".to_string()), (".ngnomes-repro/ngnomes_replay.c", format!("/* nGnomes minimal reproducer — code's main */\n{}", ngnomes_repro::fuzz::REPLAY_SOURCE)), (".ngnomes-repro/crash-5a1b.hex", hex.clone())];
    r.files = files.iter().map(|(p, _)| p.to_string()).collect();
    let others: Vec<String> = r.artifacts.iter().skip(1).cloned().collect();
    r.artifacts = files.iter().map(|(_, text)| store.put_artifact(c.scan, "reproducer-source", "t", text.as_bytes()).unwrap().id).collect();
    r.artifacts.extend(others);
    let replay = RunRecord { build_command: BUILD.into(), run_command: FUZZ_RUN.into(), campaign: Some(0), capped_allocation: capped, ..r.runs[0].clone() };
    r.runs = vec![RunRecord { build_command: "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro".into(), run_command: "./.ngnomes-repro/repro".into(), matched_expected: false, ..r.runs[0].clone() }, replay.clone(), RunRecord { build_command: String::new(), ..replay }];
    r.build_and_run = format!("Build: {BUILD}\nRun:   {FUZZ_RUN}");
    // As a record written before Layer 4 read these: the report layer decides them.
    r.allocation_failure_injected = None;
    r.approach = None;
    r.fuzz = vec![FuzzCampaign { harness: ".ngnomes-repro/fuzz-1c9e04aa.c".into(), ended: FuzzEnd::Crash, seconds_run: 37, executions: 1_204_332, found: Some(FuzzFinding { at_candidate: true, size: 412, minimized: Some(23), input_file: ".ngnomes-repro/crash-5a1b.hex".into(), replay_matched: Some(true), ..Default::default() }), ..Default::default() }];
    store.replace_reproducers(c.scan, vec![r]).unwrap();

    ReportLayer::new().run(&c).await.unwrap();
    let rep = store.reports(c.scan).unwrap().remove(0);
    let dir = data.join(&rep.directory);
    let md = fs::read_to_string(dir.join("REPORT.md")).unwrap();
    (rep, md, dir, input, hex, root, data)
}

const FUZZ_RUN: &str = ".ngnomes-repro/ngnomes_replay-1c9e04aa .ngnomes-repro/crash-5a1b.hex";

/// A reproducer that replays an input a fuzzing campaign found: the
/// advisory says how the input was found and what the replay is, gives the
/// replay's allocator options for a shell outside the harness, ships the
/// input's raw bytes beside the hex file the replay reads and only the
/// files the replay is made of, and classes it by the replay alone: the
/// earlier driver's address-space limit is no allocation failure the
/// replay injects.
#[tokio::test]
async fn a_fuzzing_reproducer_says_how_its_input_was_found_and_ships_the_bytes() {
    let (rep, md, dir, input, hex, root, data) = fuzz_report(None).await;
    assert!(md.contains("The input was found by a coverage-guided fuzzing campaign: libFuzzer ran the harness `reproducer/fuzz-1c9e04aa.c` for 37 s (1,204,332 executions) against the project built with clang, AddressSanitizer, UndefinedBehaviorSanitizer and SanitizerCoverage; the crashing input (412 bytes) was minimized to 23 bytes. `reproducer/ngnomes_replay.c` reads the input file and calls the harness once; the run above is that replay against the sanitized build, with AddressSanitizer's options as the campaign ran: leaks not looked for, and a request over 256 MB failing and returning NULL. The raw input is `reproducer/crash-5a1b.bin`."), "{md}");
    assert!(md.contains(&format!("\nRun:   ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256 {FUZZ_RUN}\n")), "the replay's options spelled out for a shell outside the harness: {md}");
    assert!(md.contains("— reproduced (asan heap-buffer-overflow), input found by a fuzzing campaign\n"), "{md}");
    assert_eq!(fs::read(dir.join("reproducer/crash-5a1b.bin")).unwrap(), input, "the raw bytes");
    assert_eq!(fs::read_to_string(dir.join("reproducer/crash-5a1b.hex")).unwrap(), hex, "the hex file as the replay reads it");
    assert!(dir.join("reproducer/fuzz-1c9e04aa.c").exists() && dir.join("reproducer/ngnomes_replay.c").exists());
    assert!(!dir.join("reproducer/repro.c").exists(), "the earlier driver is no part of the replay");
    assert_eq!((rep.class, rep.severity), (Some(ngnomes_core::domain::ReportClass::Vulnerability), Severity::High), "{:?}", rep.class_reasons);
    assert!(rep.class_reasons.is_empty() && !md.contains("setrlimit") && !md.contains("allocation failure"), "{:?}", rep.class_reasons);
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}

/// A replay in which the allocation cap refused a request the default
/// allocator would have granted ran on with a failed allocation: the
/// record injects an allocation failure, so the report is a bug, rated
/// no higher than Medium.
#[tokio::test]
async fn a_replay_the_allocation_cap_made_fail_a_request_is_a_bug() {
    let (rep, md, _, _, _, root, data) = fuzz_report(Some(0x3000_0001)).await;
    assert_eq!((rep.class, rep.severity), (Some(ngnomes_core::domain::ReportClass::Bug), Severity::Medium), "{:?}", rep.class_reasons);
    assert!(rep.class_reasons.iter().any(|w| w == "the reproducer injects an allocation failure (`max_allocation_size_mb=256 refused a request of 805,306,369 bytes`)"), "{:?}", rep.class_reasons);
    assert!(!md.contains("setrlimit"), "{md}");
    fs::remove_dir_all(&root).ok();
    fs::remove_dir_all(&data).ok();
}
