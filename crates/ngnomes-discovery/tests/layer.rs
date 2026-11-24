//! Layer 3 end to end on a fixture with a request-routing mock model.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_analysis::{extract, FactsOptions};
use ngnomes_core::config::Config;
use ngnomes_core::domain::{now, AnalysisUnit, CodeLocation, CweFamily, FunctionUnit, Verdict};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_discovery::DiscoveryLayer;
use ngnomes_llm::{ChatRequest, ChatResponse, LlmProvider, Role, ToolCall, UnavailableProvider, Usage};
use ngnomes_orchestrator::{inventory, Layer, LayerContext};
use ngnomes_sandbox::{ScriptedProvider, ScriptedSandbox};
use ngnomes_store::{MemoryStore, Store};
use serde_json::json;
use uuid::Uuid;

fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-disc-{}", Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/pkt.h", "struct pkt; typedef struct pkt pkt_t;\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n);\npkt_t *pkt_new(void);\n"),
        ("src/pkt_internal.h", "struct pkt { unsigned char buf[64]; unsigned len; };\n#define PKT_PARSE(p, d, n) \\\n  pkt_parse((p), (d), (n))\n#define PKT_MAX 64\n"),
        ("src/pkt.c", "#include <string.h>\n#include <stdlib.h>\n#include \"pkt.h\"\n#include \"pkt_internal.h\"\nstatic int ok(unsigned n) { return n <= 64; }\npkt_t *pkt_new(void) { pkt_t *p = malloc(sizeof *p); p->len = 0; return p; }\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n) { if (!ok(n)) return -1; memcpy(p->buf, d, n); p->len = n; return 0; }\n"),
        ("src/main.c", "#include \"pkt.h\"\nint main(void) { pkt_t *p = pkt_new(); return pkt_parse(p, (const unsigned char*)\"x\", 1); }\n"),
    ];
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    root
}

fn scope(root: &Path) -> ScanScope {
    ScanScope {
        root: root.to_path_buf(),
        kind: ScanKind::Full,
        operator: "cam".into(),
    }
}

/// Seeds the store with Layer 2 output: facts plus a unit for every
/// reachable function and a briefing per file.
fn seed(root: &Path, store: &MemoryStore, scan: Uuid) {
    seed_excluding(root, store, scan, None)
}

/// `seed`, with the definitions of one file marked as left out of the
/// build, as a clang pass marks them.
fn seed_excluding(root: &Path, store: &MemoryStore, scan: Uuid, excluded: Option<&Path>) {
    let scope = scope(root);
    let inv = inventory::resolve(&scope).unwrap();
    store.put_inventory(scan, inv.clone()).unwrap();
    let mut facts = extract(root, &inv, &FactsOptions::default()).unwrap();
    for f in facts.functions.iter_mut().filter(|f| Some(f.file.as_path()) == excluded) {
        f.excluded = true;
    }
    for f in &facts.functions {
        store.put_function(scan, f.clone()).unwrap();
        if f.reachable {
            store
                .put_function_unit(scan, FunctionUnit {
                    id: Uuid::new_v4(),
                    function: f.id,
                    name: f.name.clone(),
                    file: f.file.clone(),
                    body_hash: f.body_hash.clone(),
                    purpose: format!("{} does things", f.name),
                    inputs: vec![],
                    size_relations: if f.name == "pkt_parse" { vec!["n <= 64 checked by ok()".into()] } else { vec![] },
                    null_assumptions: vec![],
                    ownership: vec![],
                    side_effects: vec![],
                    error_paths: vec![],
                    assumes_of_callees: if f.name == "main" { vec![ngnomes_core::domain::CalleeAssumption { callee: "pkt_parse(p, d, n)".into(), assumption: "rejects a length the buffer cannot hold".into() }] } else { vec![] },
                    risk_notes: vec![],
                    context_functions: vec![],
                    model: "m".into(),
                    created_at: now(),
                })
                .unwrap();
        }
    }
    for t in &facts.types {
        store.put_type(scan, t.clone()).unwrap();
    }
    for e in &facts.call_edges {
        store.put_call_edge(scan, e.clone()).unwrap();
    }
    for o in &facts.objects {
        store.put_object(scan, o.clone()).unwrap();
    }
    for file in &inv.sources {
        store
            .put_unit(scan, AnalysisUnit {
                id: Uuid::new_v4(),
                location: CodeLocation { file: file.clone(), line_start: 1, line_end: 10 },
                file_hash: String::new(),
                summary: format!("{} briefing", file.display()),
                untrusted_inputs: vec![],
                fixed_size_buffers: vec![],
                nullable: vec![],
                calls: vec![],
                lifespan_notes: vec![],
                invariants: vec![],
                conventions: vec![],
                functions: vec![],
                discrepancies: vec![],
                model: "m".into(),
                created_at: now(),
            })
            .unwrap();
    }
}

fn ctx(root: &Path, store: Arc<MemoryStore>, llm: Arc<dyn LlmProvider>, config: Config) -> LayerContext {
    let sandboxes = Arc::new(ScriptedProvider::new(Arc::new(ScriptedSandbox::new())));
    let c = LayerContext::new(Uuid::new_v4(), scope(root), Arc::new(config), store.clone(), llm, sandboxes);
    seed(root, &store, c.scan);
    c
}

/// Answers by looking at the request: generalist/specialist prompts get
/// points, the verifier gets a tool call then a verdict.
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
        let usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        let mut resp = if system.contains("VERIFIER") {
            // Agent loop: first turn asks for source, second submits.
            let last_is_tool = req.messages.last().map(|m| m.role == Role::Tool).unwrap_or(false);
            if !last_is_tool {
                ChatResponse::calls(vec![ToolCall { id: "c1".into(), name: "function_source".into(), arguments: json!({"name": "pkt_parse"}) }])
            } else {
                let verdict = if user.contains("NULL deref of p") { "rejected" } else { "confirmed" };
                ChatResponse::calls(vec![ToolCall {
                    id: "c2".into(),
                    name: "submit_verdict".into(),
                    arguments: json!({
                        "verdict": verdict,
                        "evidence": ["if (!ok(n)) return -1;  // ok() checks n <= 64, buf is 64: n == 64 is allowed and fills buf exactly"],
                        "reachability_path": ["main", "pkt_parse"],
                        "trigger_scaffold": "call pkt_new() then pkt_parse(p, d, 64)",
                        "trigger_conditions": ["n == 64"],
                        "severity": "high",
                        "confidence": 0.8,
                        "attacker_reachable": true,
                        "api_misuse_only": false,
                        "remaining_cases": [],
                        "reasoning": "traced"
                    }),
                }])
            }
        } else if system.contains("You classify C/C++ functions") {
            ChatResponse::text(json!({"roles": [{"name": "pkt_new", "role": "allocator", "may_return_null": true, "note": "a new packet"}]}).to_string())
        } else if system.contains("You read ONE commit") {
            ChatResponse::text(json!({"defect": true, "family": "spatial", "cwe": "cwe-787", "flaw": "the length was accepted up to and including the buffer size before the copy", "fix": "reject a length equal to the capacity", "anchors": ["ok()", "memcpy", "not_in_the_tree"]}).to_string())
        } else if system.contains("variant analysis") {
            let pts = if user.contains("Function: pkt_parse") {
                json!({"points": [{"pattern": "abc123", "title": "length gate repeats the inclusive bound the earlier fix removed", "family": "", "cwe": "CWE-787", "landmarks": "the ok(n) gate ahead of the copy", "description": "same inclusive bound", "expected_signal": "asan", "severity": "high", "score": 0.6, "trigger_scaffold": "", "trigger_conditions": []}]})
            } else {
                json!({"points": []})
            };
            ChatResponse::text(pts.to_string())
        } else if system.contains("specialist in") {
            // Only the spatial specialist on pkt_parse returns a point.
            let pts = if user.contains("Function: pkt_parse") && system.contains("out-of-bounds reads and writes") {
                json!({"points": [{"title": "memcpy into p->buf may overflow", "family": "spatial", "cwe": "CWE-787", "landmarks": "the memcpy into p->buf after ok(n)", "description": "n up to 64 copies into buf[64]", "expected_signal": "asan", "severity": "high", "score": 0.7, "trigger_scaffold": "pkt_parse with n=64", "trigger_conditions": ["n = 64"]}]})
            } else {
                json!({"points": []})
            };
            ChatResponse::text(pts.to_string())
        } else {
            // Generalist: two points for pkt_parse (one overlaps the specialist's), none elsewhere.
            let pts = if user.contains("Function: pkt_parse") {
                json!({"families": ["spatial", "pointer"], "points": [
                    {"title": "overflow of p->buf in memcpy", "family": "spatial", "cwe": "CWE-787", "landmarks": "memcpy into p->buf after the ok(n) check", "description": "...", "expected_signal": "asan", "severity": "medium", "trigger": "input", "score": 0.5, "trigger_scaffold": "", "trigger_conditions": []},
                    {"title": "NULL deref of p", "family": "pointer", "cwe": "CWE-476", "landmarks": "p->buf without a NULL check", "description": "p may be NULL", "expected_signal": "crash", "severity": "low", "score": 0.35, "trigger_scaffold": "", "trigger_conditions": []}
                ]})
            } else {
                json!({"families": [], "points": []})
            };
            ChatResponse::text(pts.to_string())
        };
        resp.usage = usage;
        resp.model = "mock".into();
        Ok(resp)
    }
}

#[tokio::test]
async fn hunts_dedups_verifies_and_prioritises() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);

    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.starts_with("hunted 4 functions"), "{s}");
    assert!(s.contains("generalist: 4 call(s)"), "{s}");
    assert!(s.contains("raw points: 3"), "{s}");
    assert!(s.contains("deduped: 2"), "{s}");
    assert!(s.contains("verified 2: 1 confirmed, 0 plausible, 1 rejected"), "{s}");
    assert!(s.contains("top: memcpy into p->buf may overflow in pkt_parse"), "{s}");

    // Specialists ran only for flagged families, and only where data from
    // outside is in play: pkt_parse has memcpy (spatial) + generalist flags
    // (pointer) and a point that input alone triggers. No other function
    // takes outside data or drew such a point, whatever its static signals.
    let specialists = llm.count("specialist in");
    assert!((2..=8).contains(&specialists), "{specialists}");
    let asked_about = |name: &str| llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("specialist in")) && r.messages.iter().any(|m| m.role == Role::User && m.content.contains(&format!("Function: {name} ")))).count();
    assert!(asked_about("pkt_parse") >= 2 && asked_about("pkt_new") == 0 && asked_about("main") == 0, "{} {} {}", asked_about("pkt_parse"), asked_about("pkt_new"), asked_about("main"));
    assert!(llm.count("VERIFIER") >= 4, "two verifications, two turns each");

    let cands = store.candidates(c.scan).unwrap();
    assert_eq!(cands.len(), 2);
    let top = &cands[0];
    assert_eq!(top.family, CweFamily::Spatial);
    assert_eq!(top.score, 0.7, "higher specialist score survived the merge");
    assert_eq!(top.sources, vec!["generalist", "specialist:spatial"]);
    assert_eq!(top.verdict(), Some(Verdict::Confirmed));
    let v = top.verification.as_ref().unwrap();
    assert_eq!(v.reachability_path, vec!["main", "pkt_parse"]);
    assert!(!v.evidence.is_empty());
    assert_eq!(top.trigger_conditions, vec!["n == 64"], "verifier's conditions replace the generator's");
    assert!(top.priority > cands[1].priority);
    assert_eq!(cands[1].verdict(), Some(Verdict::Rejected));
    assert_eq!(cands[1].priority, 0, "rejected points are kept at priority 0 for the audit record");

    // Corpus: the confirmed point was published and persisted.
    assert_eq!(c.lab_entries("discovery:spatial").len(), 1);
    let corpus = root.join(".ngnomes/cache/corpus/spatial.jsonl");
    assert!(corpus.exists());
    assert!(c.tokens_used().calls >= 8);
    fs::remove_dir_all(&root).ok();
}

/// The routing mock with every point's trigger turned into the calling
/// application's: nothing it raises is reached by input alone.
struct CallerOnly(Arc<RoutingMock>);
#[async_trait]
impl LlmProvider for CallerOnly {
    fn name(&self) -> &str {
        "caller-only"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let mut resp = self.0.complete(req).await?;
        resp.content = resp.content.replace("\"trigger\":\"input\"", "\"trigger\":\"caller\"");
        Ok(resp)
    }
}

/// A memory-family specialist goes where data from outside is in play.
/// The fixture's annotations mark no input untrusted; with no point that
/// input alone triggers either, the copy in `pkt_parse` draws no
/// specialist, though its static signals flag two families. The gate is
/// a setting: switched off, the flagged families are asked about again.
#[tokio::test]
async fn specialists_go_where_outside_data_is_in_play() {
    let root = fixture();
    let specialists = |llm: &RoutingMock| llm.count("specialist in");
    let inner = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.max_points_verified = 0;
    let c = ctx(&root, Arc::new(MemoryStore::new()), Arc::new(CallerOnly(inner.clone())), cfg.clone());
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert_eq!(specialists(&inner), 0, "{}", report.summary);
    assert!(report.summary.contains("raw points: 2"), "the generalist's points stand on their own: {}", report.summary);

    let inner = RoutingMock::new();
    cfg.discovery.specialists_everywhere = true;
    let store = Arc::new(MemoryStore::new());
    let c = ctx(&root, store.clone(), Arc::new(CallerOnly(inner.clone())), cfg);
    DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(specialists(&inner) >= 2, "{}", specialists(&inner));
    assert!(store.candidates(c.scan).unwrap().iter().all(|p| p.trigger != ngnomes_core::domain::Trigger::Input));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn ensemble_runs_the_generalist_twice_and_unions() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.ensemble = 2;
    cfg.discovery.specialists = false;
    cfg.discovery.max_points_verified = 0;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("generalist: 8 call(s) ×2 ensemble"), "{}", report.summary);
    assert!(report.summary.contains("raw points: 4"), "{}", report.summary);
    assert!(report.summary.contains("deduped: 2"), "{}", report.summary);
    let cands = store.candidates(c.scan).unwrap();
    assert!(cands.iter().any(|p| p.sources.contains(&"ensemble:2".to_string())));
    assert!(cands.iter().all(|p| p.verification.is_none()), "nothing verified");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn an_interrupted_run_resumes_from_stored_points_and_verdicts() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.max_points_verified = 1;
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone());

    // First run: every function hunted, one verdict recorded.
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("generalist: 4 call(s)"), "{}", report.summary);
    assert!(report.summary.contains("verified 1:"), "{}", report.summary);
    let generalist_calls = llm.count("specialist in") + 4;
    let verifier_calls = llm.count("VERIFIER");
    assert!(verifier_calls >= 2);

    // Second run of the same scan with a wider cap: nothing is hunted
    // again, the stored verdict is kept and the remaining point verified.
    let mut cfg2 = cfg;
    cfg2.discovery.max_points_verified = 10;
    let c2 = LayerContext { config: Arc::new(cfg2), ..c.clone() };
    let report = DiscoveryLayer::new().run(&c2).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("4 function(s) resumed from stored points"), "{s}");
    assert!(s.contains("generalist: 0 call(s)"), "{s}");
    assert!(s.contains("deduped: 2"), "{s}");
    assert!(s.contains("verified 1: 1 confirmed, 0 plausible, 1 rejected (1 verdict(s) kept from an earlier run)"), "{s}");
    assert_eq!(llm.count("specialist in") + 4, generalist_calls, "no generation on resume");
    assert_eq!(llm.count("VERIFIER"), verifier_calls + 2, "one more verification, two turns");
    let cands = store.candidates(c.scan).unwrap();
    assert_eq!(cands.len(), 2);
    assert!(cands.iter().all(|p| p.verification.is_some()));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn an_expired_budget_skips_work_but_keeps_generated_points() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    let mut c = ctx(&root, store.clone(), llm.clone(), cfg);
    // A deadline already in the past: generation and verification both skip.
    c.started = std::time::Instant::now() - std::time::Duration::from_secs(10);
    c.deadline = Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("4 function(s) skipped for time"), "{}", report.summary);
    assert!(report.summary.contains("raw points: 0"), "{}", report.summary);
    assert_eq!(llm.count("VERIFIER"), 0);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn without_units_or_model_the_layer_explains_itself() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), Config::default());
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("MODEL PASSES STOPPED"), "{}", report.summary);
    assert!(store.candidates(c.scan).unwrap().is_empty());

    let empty = Arc::new(MemoryStore::new());
    let c2 = LayerContext { scan: Uuid::new_v4(), store: empty.clone(), ..c.clone() };
    let report = DiscoveryLayer::new().run(&c2).await.unwrap();
    assert!(report.summary.contains("context layer must run first"), "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

/// A limit's value is not in the code that tests against it. A targeted
/// scan hunts a file or two, and the limit is defined in a header it was
/// not pointed at: the definitions come from the whole tree, as the
/// facts do, and are shown with a function's source.
#[tokio::test]
async fn a_function_is_shown_what_its_limits_are_worth() {
    let root = fixture();
    fs::write(root.join("src/pkt_internal.h"), "struct pkt { unsigned char buf[64]; unsigned len; };\n#define PKT_MAX 64\n#define PKT_ROOM(n) (PKT_MAX - (n))\n#define PKT_LOG(x) note(x)\n").unwrap();
    fs::write(root.join("src/pkt.c"), "#include <string.h>\n#include <stdlib.h>\n#include \"pkt.h\"\n#include \"pkt_internal.h\"\npkt_t *pkt_new(void) { pkt_t *p = malloc(sizeof *p); p->len = 0; return p; }\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n) { if (n > PKT_MAX + 1) return -1; PKT_LOG(n); memcpy(p->buf, d, n); p->len = PKT_ROOM(n); return 0; }\n").unwrap();
    let store = Arc::new(MemoryStore::new());
    let mut c = ctx(&root, store.clone(), RoutingMock::new(), Config::default());
    seed(&root, &store, c.scan);
    // The scan itself was pointed at one source file.
    c.scope.kind = ScanKind::Targeted { paths: vec![PathBuf::from("src/pkt.c")], subsystem: None };
    store.put_inventory(c.scan, inventory::resolve(&c.scope).unwrap()).unwrap();
    assert!(!store.inventory(c.scan).unwrap().unwrap().sources.contains(&PathBuf::from("src/pkt_internal.h")));
    let graph = Arc::new(ngnomes_discovery::graph::Graph::load(&c).unwrap());
    assert_eq!(graph.macros["PKT_MAX"][0].text, "#define PKT_MAX 64", "read from a header outside the scan's files");
    let sources = Arc::new(ngnomes_context::sources::SourceCache::new(root.clone()));
    let tool = ngnomes_discovery::verify::FunctionSource(Arc::clone(&graph), sources);
    let r = ngnomes_agent::Tool::call(&tool, serde_json::json!({"name": "pkt_parse"})).await.unwrap();
    assert!(r.content.contains("// definitions of the constants and macros used here, as the tree defines them (a header's whether or not this file includes it; where a name has more than one, which applies depends on the build):\n//   #define PKT_MAX 64  [src/pkt_internal.h:2]\n//   #define PKT_ROOM(n) (PKT_MAX - (n))  [src/pkt_internal.h:3]"), "{}", r.content);
    assert!(!r.content.contains("PKT_LOG(x) note"), "a macro that only forwards is not a definition a size is judged by: {}", r.content);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn facts_tools_answer_a_macro_name_with_its_definition() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let c = ctx(&root, store.clone(), RoutingMock::new(), Config::default());
    seed(&root, &store, c.scan);
    let graph = Arc::new(ngnomes_discovery::graph::Graph::load(&c).unwrap());
    assert_eq!(graph.macros["PKT_MAX"][0].text, "#define PKT_MAX 64");
    let def = &graph.macros["PKT_PARSE"][0];
    assert_eq!((def.file.to_str().unwrap(), def.line), ("src/pkt_internal.h", 2));
    assert!(def.text.ends_with("pkt_parse((p), (d), (n))"), "{}", def.text);
    let tool = ngnomes_discovery::verify::Callers(Arc::clone(&graph));
    let r = ngnomes_agent::Tool::call(&tool, serde_json::json!({"name": "PKT_PARSE"})).await.unwrap();
    assert!(r.content.contains("is a macro") && r.content.contains("pkt_parse((p), (d), (n))"), "{}", r.content);
    let r = ngnomes_agent::Tool::call(&tool, serde_json::json!({"name": "nothing"})).await.unwrap();
    assert!(r.content.contains("no function named `nothing`"), "{}", r.content);
    fs::remove_dir_all(&root).ok();
}

const FIX_SHA: &str = "abc1230000000000000000000000000000000001";
const FIX_SHOW: &str = "pkt: reject a length equal to the capacity\n\n---ngnomes-diff---\ndiff --git a/src/pkt.c b/src/pkt.c\n--- a/src/pkt.c\n+++ b/src/pkt.c\n@@ -7,1 +7,1 @@ int pkt_copy(pkt_t *p, const unsigned char *d, unsigned n)\n-  if (!ok(n)) return -1;\n+  if (!ok(n) || n == 64) return -1;\n@@ -9,1 +9,1 @@ int pkt_parse(pkt_t *p, const unsigned char *d, unsigned n)\n   return 0;\n";

#[tokio::test]
async fn fix_history_is_mined_through_the_sandbox_and_checked_against_the_facts() {
    use ngnomes_discovery::{graph::Graph, history};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let c = ctx(&root, store.clone(), llm.clone(), Config::default());
    let graph = Graph::load(&c).unwrap();
    let scope: std::collections::BTreeSet<PathBuf> = store.inventory(c.scan).unwrap().unwrap().sources.into_iter().collect();

    let sb = Arc::new(ScriptedSandbox::new());
    sb.on_stdout("rev-parse", "false\n500\n");
    sb.on_stdout("log --no-merges", format!("{FIX_SHA}\tpkt: reject a length equal to the capacity\nnot-a-hash\tjunk\n"));
    sb.on_stdout("show --format", FIX_SHOW);
    let sandbox: Arc<dyn ngnomes_sandbox::Sandbox> = sb.clone();
    let mined = history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
    assert_eq!(mined.patterns.len(), 1, "{}", mined.note);
    let p = &mined.patterns[0];
    assert_eq!(p.commit, FIX_SHA);
    assert_eq!(p.anchors, vec!["ok", "memcpy"], "identifiers the facts do not know are dropped");
    assert_eq!(p.fixed_functions, vec!["pkt_parse"], "pkt_copy is in the hunk header but not in the tree");
    assert_eq!((p.family, p.cwe.as_str()), (Some(CweFamily::Spatial), "CWE-787"));
    assert!(p.diff.contains("n == 64"));
    assert_eq!(mined.calls, 1);
    assert!(mined.note.contains("1 read, 1 pattern(s)"), "{}", mined.note);
    assert!(sb.commands().iter().all(|cmd| cmd.starts_with("git -c safe.directory")), "{:?}", sb.commands());

    // The fixed function first, then whoever else uses an anchor.
    let hunted: Vec<Uuid> = graph.functions.iter().map(|f| f.id).collect();
    let sites = history::plan(&mined.patterns, &graph, &hunted, 12);
    let names: Vec<&str> = graph.functions.iter().filter(|f| sites.contains_key(&f.id)).map(|f| f.name.as_str()).collect();
    assert_eq!(names, vec!["ok", "pkt_parse"], "the fixed function, and the anchor itself; nothing else calls ok() or memcpy");

    // A commit is read once: the second scan answers from the cache.
    let again = history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
    assert_eq!((again.patterns.len(), again.calls), (1, 0));
    assert_eq!(llm.count("You read ONE commit"), 1);

    // A shallow clone has nothing to learn from.
    let shallow = Arc::new(ScriptedSandbox::new());
    shallow.on_stdout("rev-parse", "true\n1\n");
    let sandbox: Arc<dyn ngnomes_sandbox::Sandbox> = shallow;
    let none = history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
    assert!(none.patterns.is_empty() && none.note.contains("shallow clone"), "{}", none.note);
    // A long history is read back to the date of the commit a window
    // ago, not to `HEAD~N`, which a history of merges does not have.
    let long = Arc::new(ScriptedSandbox::new());
    long.on_stdout("rev-parse", "false\n6000\n");
    long.on_stdout("--skip=5000", "2024-01-02T03:04:05+00:00\n");
    let sandbox: Arc<dyn ngnomes_sandbox::Sandbox> = long.clone();
    history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
    let lists: Vec<String> = long.commands().into_iter().filter(|cmd| cmd.contains("log --no-merges")).collect();
    assert_eq!(lists.len(), history::KINDS.len());
    assert!(lists.iter().all(|cmd| cmd.contains("--since=2024-01-02T03:04:05+00:00 HEAD") && !cmd.contains("HEAD~")), "{lists:?}");

    // An image built before git went into build images says so.
    let stale = Arc::new(ScriptedSandbox::new());
    stale.on_stdout("test -e .git", "checkout\n");
    let sandbox: Arc<dyn ngnomes_sandbox::Sandbox> = stale;
    let none = history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
    assert!(none.patterns.is_empty() && none.note.contains("git is not installed in the build image"), "{}", none.note);
    fs::remove_dir_all(&root).ok();
}

const PKT_BEFORE: &str = "#include \"pkt.h\"\nint pkt_copy(pkt_t *p, const unsigned char *d, unsigned n)\n{\n  if (!ok(n)) return -1;\n  memcpy(p->buf, d, n);\n  return 0;\n}\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n)\n{\n  return pkt_copy(p, d, n);\n}\n";

/// How the model that tests a pattern on its own commit behaves.
#[derive(Clone, Copy, PartialEq)]
enum Statement {
    /// The first statement tells the code before the fix from the code after it.
    Sharp,
    /// No statement does: everything carries the defect.
    Loose,
    /// Only the restated one does.
    Mended,
    /// It answers in prose, never with the object asked for.
    Prose,
}

struct PatternTestMock {
    inner: Arc<RoutingMock>,
    statement: Statement,
}

#[async_trait]
impl LlmProvider for PatternTestMock {
    fn name(&self) -> &str {
        "pattern-test"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        let text = if system.contains("general statement of a defect") {
            let fixed = user.contains("n == 64");
            let carries = match self.statement {
                Statement::Sharp => !fixed,
                Statement::Loose => true,
                Statement::Mended => user.contains("an equal length passes the gate") && !fixed,
                Statement::Prose => {
                    self.inner.requests.lock().unwrap().push(req);
                    let mut resp = ChatResponse::text("The statement seems to describe the code, though I cannot be sure.");
                    resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
                    resp.model = "mock".into();
                    return Ok(resp);
                }
            };
            json!({"carries": carries, "why": "the gate"})
        } else if system.contains("You read ONE commit") && user.contains("A first statement of this flaw was tested") {
            json!({"defect": true, "family": "spatial", "cwe": "CWE-787", "flaw": "an equal length passes the gate ahead of the copy", "fix": "the gate refuses a length equal to the capacity", "anchors": ["ok"]})
        } else {
            return self.inner.complete(req).await;
        };
        self.inner.requests.lock().unwrap().push(req);
        let mut resp = ChatResponse::text(text.to_string());
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// A pattern is put to the commit it was made from: its statement of
/// the flaw must be true of the changed functions before the fix and
/// false of them after it. One that fails is restated once with the
/// result, and dropped if it fails again.
#[tokio::test]
async fn a_fix_pattern_is_tested_on_its_own_commit() {
    use ngnomes_discovery::{graph::Graph, history};
    let mine = |statement: Statement, testing: bool| async move {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let inner = RoutingMock::new();
        let mut cfg = Config::default();
        cfg.discovery.history_test = testing;
        let c = ctx(&root, store.clone(), Arc::new(PatternTestMock { inner: inner.clone(), statement }), cfg);
        let graph = Graph::load(&c).unwrap();
        let scope: std::collections::BTreeSet<PathBuf> = store.inventory(c.scan).unwrap().unwrap().sources.into_iter().collect();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_stdout("rev-parse", "false\n500\n");
        sb.on_stdout("log --no-merges", format!("{FIX_SHA}\tpkt: reject a length equal to the capacity\n"));
        sb.on_stdout("show --format", FIX_SHOW);
        sb.on_stdout(format!("show {FIX_SHA}^:src/pkt.c"), PKT_BEFORE);
        sb.on_stdout(format!("show {FIX_SHA}:src/pkt.c"), PKT_BEFORE.replace("if (!ok(n)) return -1;", "if (!ok(n) || n == 64) return -1;"));
        let sandbox: Arc<dyn ngnomes_sandbox::Sandbox> = sb.clone();
        let mined = history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
        let again = history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
        fs::remove_dir_all(&root).ok();
        (mined, again, inner, sb)
    };

    // The statement tells the two apart: the pattern is kept, and the result with it.
    let (mined, again, llm, sb) = mine(Statement::Sharp, true).await;
    assert_eq!((mined.patterns.len(), mined.calls), (1, 3), "{}", mined.note);
    assert!(mined.note.contains("1 pattern(s) (1 told their own fix from the code before it, 0 could not and were dropped)"), "{}", mined.note);
    assert_eq!((again.patterns.len(), again.calls), (1, 0), "a commit is tested once");
    // The test shows the statement and the changed function, never the diff or the commit's own words.
    let shown: Vec<String> = llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.content.contains("general statement of a defect"))).map(|r| r.messages[1].content.clone()).collect();
    assert_eq!(shown.len(), 2);
    assert!(shown[0].contains("what was wrong: the length was accepted up to and including the buffer size before the copy") && shown[0].contains("=== pkt_copy (src/pkt.c) ===\nint pkt_copy(") && shown[0].contains("if (!ok(n)) return -1;"), "{}", shown[0]);
    assert!(shown[1].contains("if (!ok(n) || n == 64) return -1;") && !shown[0].contains("pkt_parse(") && !shown[0].contains("diff --git") && !shown[0].contains("reject a length equal to the capacity\n\n"), "{}", shown[1]);
    assert!(sb.commands().iter().all(|cmd| cmd.starts_with("git -c safe.directory")), "{:?}", sb.commands());

    // A statement that is true of everything is restated once, then dropped.
    let (mined, again, llm, _) = mine(Statement::Loose, true).await;
    assert_eq!((mined.patterns.len(), mined.calls), (0, 6), "{}", mined.note);
    assert!(mined.note.contains("0 pattern(s) (0 told their own fix from the code before it, 1 could not and were dropped)"), "{}", mined.note);
    assert_eq!(llm.count("You read ONE commit"), 2);
    assert_eq!((again.patterns.len(), again.calls), (0, 0), "and is not tested again");

    // A restated statement that passes replaces the first.
    let (mined, _, _, _) = mine(Statement::Mended, true).await;
    assert_eq!((mined.patterns.len(), mined.calls), (1, 6), "{}", mined.note);
    assert_eq!((mined.patterns[0].flaw.as_str(), mined.patterns[0].anchors.clone()), ("an equal length passes the gate ahead of the copy", vec!["ok".to_string()]));

    // Switched off, a pattern is used as it was written.
    let (mined, _, llm, _) = mine(Statement::Loose, false).await;
    assert_eq!((mined.patterns.len(), mined.calls, llm.count("general statement of a defect")), (1, 1, 0), "{}", mined.note);
}

/// What the history pass reads, it reads whole. A command's output is
/// kept by its end unless the caller asks otherwise, and a listing, a
/// diff and a file are wanted from their start: the newest commits are
/// the first lines of a listing, and the function a fix changed may
/// stand anywhere in its file. A fix far down a long function is shown
/// where it is. And an answer that is not the one asked for fails
/// nothing: the pattern is kept, untested, for the next scan to try.
#[tokio::test]
async fn a_fix_is_read_whole_and_tested_where_it_changed() {
    use ngnomes_discovery::{graph::Graph, history};
    let after = |before: &str| before.replace("if (!ok(n)) return -1;", "if (!ok(n) || n == 64) return -1;");
    let mine = |statement: Statement, before: String, listing: String| async move {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let inner = RoutingMock::new();
        let c = ctx(&root, store.clone(), Arc::new(PatternTestMock { inner: inner.clone(), statement }), Config::default());
        let graph = Graph::load(&c).unwrap();
        let scope: std::collections::BTreeSet<PathBuf> = store.inventory(c.scan).unwrap().unwrap().sources.into_iter().collect();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_stdout("rev-parse", "false\n500\n");
        sb.on_stdout("log --no-merges", listing);
        sb.on_stdout("show --format", FIX_SHOW);
        sb.on_stdout(format!("show {FIX_SHA}^:src/pkt.c"), before.clone());
        sb.on_stdout(format!("show {FIX_SHA}:src/pkt.c"), after(&before));
        let sandbox: Arc<dyn ngnomes_sandbox::Sandbox> = sb.clone();
        let mined = history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
        let again = history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
        fs::remove_dir_all(&root).ok();
        (mined, again, inner)
    };
    let one = format!("{FIX_SHA}\tpkt: reject a length equal to the capacity\n");
    let shown = |llm: &RoutingMock| llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.content.contains("general statement of a defect"))).map(|r| r.messages[1].content.clone()).collect::<Vec<String>>();

    // The changed function at the top of a file many times longer than a command's kept output.
    let padding: String = (0..900).map(|i| format!("int pad_{i}(int x)\n{{\n  return x + {i};\n}}\n")).collect();
    assert!(padding.len() > 2 * ngnomes_sandbox::CAPTURE_LIMIT);
    let (mined, _, llm) = mine(Statement::Sharp, format!("{PKT_BEFORE}{padding}"), one.clone()).await;
    assert!(mined.note.contains("1 pattern(s) (1 told their own fix from the code before it, 0 could not and were dropped)"), "{}", mined.note);
    assert!(shown(&llm)[0].contains("=== pkt_copy (src/pkt.c) ===\nint pkt_copy(") && !shown(&llm)[0].contains("pad_"), "{}", shown(&llm)[0]);

    // The newest commit is the first line of a listing far longer than that, too.
    let older: String = (0..600).map(|i| format!("{:040x}\tan older fix of something else, number {i}\n", 0xdead0000u64 + i)).collect();
    let (mined, _, _) = mine(Statement::Sharp, PKT_BEFORE.to_string(), format!("{one}{older}")).await;
    // Only the newest commit has two sides to read here: that one passed its test says it was listed.
    assert!(mined.note.contains("601 commit(s) listed") && mined.note.contains("(1 told their own fix from the code before it, 0 could not and were dropped)"), "{}", mined.note);

    // A fix far down a long function: both sides are shown around what changed, with the first lines of the function.
    let long = PKT_BEFORE.replace("{\n  if (!ok(n)) return -1;", &format!("{{\n{}  if (!ok(n)) return -1;", "  p->seen += 1; /* bookkeeping the fix leaves alone */\n".repeat(400)));
    let (mined, _, llm) = mine(Statement::Sharp, long, one.clone()).await;
    assert_eq!(mined.patterns.len(), 1, "{}", mined.note);
    let texts = shown(&llm);
    assert!(texts[0].contains("int pkt_copy(pkt_t *p, const unsigned char *d, unsigned n)") && texts[0].contains("if (!ok(n)) return -1;") && texts[0].contains("line(s) … */"), "{}", texts[0]);
    assert!(texts[1].contains("if (!ok(n) || n == 64) return -1;") && texts[0].len() < 8_000, "{}", texts[1]);

    // The same fix with a second change far above it (a declaration given a value): both changes are shown, with what lies between left out.
    let two = PKT_BEFORE.replace("{\n  if (!ok(n)) return -1;", &format!("{{\n  int rc;\n{}  if (!ok(n)) return -1;", "  p->seen += 1; /* bookkeeping the fix leaves alone */\n".repeat(400)));
    let fixed = two.replace("int rc;", "int rc = 0;");
    let (mined, _, llm) = {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let inner = RoutingMock::new();
        let c = ctx(&root, store.clone(), Arc::new(PatternTestMock { inner: inner.clone(), statement: Statement::Sharp }), Config::default());
        let graph = Graph::load(&c).unwrap();
        let scope: std::collections::BTreeSet<PathBuf> = store.inventory(c.scan).unwrap().unwrap().sources.into_iter().collect();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_stdout("rev-parse", "false\n500\n");
        sb.on_stdout("log --no-merges", one.clone());
        sb.on_stdout("show --format", FIX_SHOW);
        sb.on_stdout(format!("show {FIX_SHA}^:src/pkt.c"), two.clone());
        sb.on_stdout(format!("show {FIX_SHA}:src/pkt.c"), after(&fixed));
        let sandbox: Arc<dyn ngnomes_sandbox::Sandbox> = sb.clone();
        let mined = history::mine(&c, &sandbox, &graph, &scope, 10).await.unwrap();
        fs::remove_dir_all(&root).ok();
        (mined, (), inner)
    };
    assert_eq!(mined.patterns.len(), 1, "{}", mined.note);
    let texts = shown(&llm);
    assert!(texts[0].contains("int rc;") && texts[0].contains("if (!ok(n)) return -1;") && texts[1].contains("int rc = 0;") && texts[1].contains("if (!ok(n) || n == 64) return -1;"), "{}\n---\n{}", texts[0], texts[1]);
    assert!(texts[0].matches("line(s) … */").count() >= 1 && texts[0].len() < 8_000, "{}", texts[0]);

    // Prose where an answer was asked for: asked once more, then left untested; nothing is dropped, and the next scan tries again.
    let (mined, again, llm) = mine(Statement::Prose, PKT_BEFORE.to_string(), one).await;
    assert_eq!(mined.patterns.len(), 1, "{}", mined.note);
    assert!(mined.note.contains("(1 could not be put to the test this time and were kept)") && !mined.note.contains("dropped"), "{}", mined.note);
    assert_eq!(shown(&llm).len(), 8, "each side asked twice, by each of the two scans");
    assert_eq!(again.patterns.len(), 1);
}

#[tokio::test]
async fn hunters_are_told_the_memory_roles_and_hunt_variants_of_past_fixes() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.specialists = false;
    cfg.discovery.max_points_verified = 0;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    // A pattern stored for this scan (as a resumed scan would find it).
    store
        .put_fix_patterns(c.scan, vec![ngnomes_core::domain::FixPattern { commit: FIX_SHA.into(), subject: "pkt: reject a length equal to the capacity".into(), family: Some(CweFamily::Spatial), flaw: "inclusive bound".into(), fix: "exclusive bound".into(), anchors: vec!["ok".into()], diff: "-  if (!ok(n)) return -1;".into(), ..Default::default() }])
        .unwrap();

    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    // Roles: computed here because the stored context has none.
    assert!(s.contains("api roles: 1 by name, 1 of 1 project function(s) (1 allocate"), "{s}");
    assert_eq!(store.api_roles(c.scan).unwrap().iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["malloc", "pkt_new"]);
    assert!(s.contains("fix history: 1 stored pattern(s), 2 function(s) to hunt for variants, 2 variant hunt(s)"), "{s}");

    let requests = llm.requests.lock().unwrap().clone();
    let user_of = |needle: &str, function: &str| {
        requests
            .iter()
            .find(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains(needle)) && r.messages.iter().any(|m| m.role == Role::User && m.content.contains(&format!("Function: {function}"))))
            .map(|r| r.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n"))
            .unwrap_or_default()
    };
    let main_prompt = user_of("vulnerability hunter screening", "main");
    assert!(main_prompt.contains("memory roles of the functions called here:\n  pkt_new: returns an object the caller owns; can return NULL\n"), "{main_prompt}");
    let new_prompt = user_of("vulnerability hunter screening", "pkt_new");
    assert!(new_prompt.contains("  malloc: returns an object the caller owns; can return NULL (by its name)"), "{new_prompt}");
    // The callee is told what its caller counts on.
    let parse_prompt = user_of("vulnerability hunter screening", "pkt_parse");
    assert!(parse_prompt.contains("what callers assume this function guarantees") && parse_prompt.contains("  main: rejects a length the buffer cannot hold\n"), "{parse_prompt}");
    assert!(!main_prompt.contains("what callers assume"), "nobody assumes anything of main");
    // The variant hunter saw the pattern and the function.
    let variant_prompt = user_of("variant analysis", "pkt_parse");
    assert!(variant_prompt.contains("--- pattern abc1230000 (spatial)") && variant_prompt.contains("what was wrong: inclusive bound"), "{variant_prompt}");
    assert_eq!(llm.count("variant analysis"), 2, "the anchor and its one caller, not the other two functions");

    let cands = store.candidates(c.scan).unwrap();
    let variant = cands.iter().find(|p| p.sources.iter().any(|s| s == "history:abc1230000")).expect("the variant point is a candidate");
    assert_eq!((variant.function_name.as_str(), variant.family), ("pkt_parse", CweFamily::Spatial));

    // With the features off the hunters get the plain prompt.
    let store2 = Arc::new(MemoryStore::new());
    let llm2 = RoutingMock::new();
    let mut off = Config::default();
    off.pipeline.max_parallel_agents = 1;
    off.discovery.specialists = false;
    off.discovery.max_points_verified = 0;
    off.discovery.history = false;
    off.discovery.logic = false;
    off.context.roles = false;
    let c2 = ctx(&root, store2.clone(), llm2.clone(), off);
    store2.put_fix_patterns(c2.scan, vec![ngnomes_core::domain::FixPattern { commit: FIX_SHA.into(), anchors: vec!["ok".into()], ..Default::default() }]).unwrap();
    let report = DiscoveryLayer::new().run(&c2).await.unwrap();
    assert!(!report.summary.contains("api roles") && !report.summary.contains("variant hunt"), "{}", report.summary);
    assert_eq!(llm2.count("variant analysis") + llm2.count("You classify"), 0);
    assert!(llm2.requests.lock().unwrap().iter().all(|r| r.messages.iter().all(|m| !m.content.contains("memory roles of the functions") && !m.content.contains("logic —"))));
    fs::remove_dir_all(&root).ok();
}

/// A generalist that ticks `logic` for one function and reports a scored
/// logic point for another.
struct LogicMock {
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for LogicMock {
    fn name(&self) -> &str {
        "logic"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        let body = if !system.contains("vulnerability hunter screening") {
            json!({"points": [], "roles": []})
        } else if user.contains("Function: main") {
            json!({"families": ["logic"], "points": [{"title": "status ignored", "family": "logic", "landmarks": "the return", "description": "d", "expected_signal": "crash", "severity": "low", "score": 0.1}]})
        } else if user.contains("Function: pkt_new") {
            json!({"families": ["logic"], "points": [{"title": "packet accepted without its length being set from the peer's", "family": "logic", "landmarks": "after malloc", "description": "d", "expected_signal": "asan", "severity": "medium", "score": 0.4}]})
        } else {
            json!({"families": [], "points": []})
        };
        let mut resp = ChatResponse::text(body.to_string());
        resp.model = "mock".into();
        Ok(resp)
    }
}

#[tokio::test]
async fn the_logic_specialist_follows_a_scored_point_not_a_tick() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(LogicMock { requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.max_points_verified = 0;
    cfg.discovery.history = false;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    DiscoveryLayer::new().run(&c).await.unwrap();
    let logic_runs: Vec<String> = llm
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("specialist in security decisions that do not hold")))
        .map(|r| r.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n"))
        .collect();
    assert_eq!(logic_runs.len(), 1, "main was only ticked, and its point scored 0.1");
    assert!(logic_runs[0].contains("Function: pkt_new"));
    let cands = store.candidates(c.scan).unwrap();
    let p = cands.iter().find(|p| p.function_name == "pkt_new").unwrap();
    assert_eq!((p.family, p.expected_signal), (CweFamily::Logic, ngnomes_core::domain::ExpectedSignal::Assertion), "a logic point has one signal, whatever the model wrote");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn a_function_whose_points_were_merged_away_is_not_hunted_again() {
    use ngnomes_discovery::{generate, points};
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let c = ctx(&root, store.clone(), RoutingMock::new(), Config::default());
    let fns = store.functions(c.scan).unwrap();
    let (a, b) = (&fns[0], &fns[1]);
    let kept = points::candidate(points::PointJson { title: "t".into(), ..Default::default() }, a, "generalist", None, None).unwrap();
    let raw: std::collections::BTreeSet<Uuid> = [a.id, b.id].into_iter().collect();
    assert_eq!(generate::mark_merged(&c, &raw, std::slice::from_ref(&kept)).unwrap(), 1);
    assert_eq!(generate::marked_hunted(&c).unwrap().into_iter().collect::<Vec<_>>(), vec![b.id]);
    assert_eq!(generate::mark_merged(&c, &raw, &[kept]).unwrap(), 0, "marked once");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn a_scan_whose_discovery_ran_to_the_end_is_not_hunted_again() {
    use ngnomes_core::domain::{ScanRun, StageOutcome, StageRecord};
    use ngnomes_discovery::hunted_in_full;
    let stage = |outcome: StageOutcome, summary: &str| StageRecord { stage: "discovery".into(), started_at: 0, finished_at: 1, outcome, summary: summary.into(), agent_tasks: 0, tokens: Default::default() };
    let done = stage(StageOutcome::Succeeded, "hunted 4 functions (3 core); generalist: 4 call(s); raw points: 3; deduped: 2");
    assert_eq!(hunted_in_full(std::slice::from_ref(&done)), Some(4));
    assert_eq!(hunted_in_full(&[done.clone(), stage(StageOutcome::Failed("cancelled by the operator".into()), "")]), Some(4), "a later cancelled run does not undo it");
    assert_eq!(hunted_in_full(&[stage(StageOutcome::Succeeded, "hunted 4 functions (3 core); 2 function(s) skipped for time")]), None);
    assert_eq!(hunted_in_full(&[stage(StageOutcome::Succeeded, "hunted 4 functions (3 core); 1 function(s) failed on the model (a resumed run hunts them again)")]), None);
    assert_eq!(hunted_in_full(&[stage(StageOutcome::Failed("x".into()), "hunted 4 functions")]), None);
    assert_eq!(hunted_in_full(&[StageRecord { stage: "context".into(), ..done.clone() }]), None);

    // A store as an earlier version left it: one function has a point,
    // the others have neither points nor marks, the record says all four
    // were hunted.
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.max_points_verified = 0;
    cfg.discovery.history = false;
    cfg.context.roles = false;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let fns = store.functions(c.scan).unwrap();
    let parse = fns.iter().find(|f| f.name == "pkt_parse").unwrap();
    store.put_candidate(c.scan, ngnomes_discovery::points::candidate(ngnomes_discovery::points::PointJson { title: "overflow".into(), score: 0.5, ..Default::default() }, parse, "generalist", None, None).unwrap()).unwrap();
    let mut run = ScanRun::new(scope(&root));
    run.id = c.scan;
    run.stages.push(done);
    store.put_scan_run(run).unwrap();

    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("generalist: 0 call(s)") && report.summary.contains("4 function(s) resumed"), "{}", report.summary);
    assert_eq!(llm.count("vulnerability hunter screening"), 0);
    assert_eq!(ngnomes_discovery::generate::marked_hunted(&c).unwrap().len(), 3);

    // Without that record the same store is an interrupted run: the rest is hunted.
    let store2 = Arc::new(MemoryStore::new());
    let llm2 = RoutingMock::new();
    let mut cfg2 = Config::default();
    cfg2.pipeline.max_parallel_agents = 1;
    cfg2.discovery.max_points_verified = 0;
    cfg2.discovery.history = false;
    cfg2.context.roles = false;
    let c2 = ctx(&root, store2.clone(), llm2.clone(), cfg2);
    let parse = store2.functions(c2.scan).unwrap().into_iter().find(|f| f.name == "pkt_parse").unwrap();
    store2.put_candidate(c2.scan, ngnomes_discovery::points::candidate(ngnomes_discovery::points::PointJson { title: "overflow".into(), score: 0.5, ..Default::default() }, &parse, "generalist", None, None).unwrap()).unwrap();
    let report = DiscoveryLayer::new().run(&c2).await.unwrap();
    assert!(report.summary.contains("generalist: 3 call(s)"), "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

/// A small library about sessions and tickets: nothing in it resembles a
/// project the pipeline has been run on.
fn session_fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-sess-{}", Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/sess.h", "struct sess { int opts; int strict_mode; int age; int state; };\nint sess_match(const struct sess *a, const struct sess *b);\nvoid sess_set_opts(struct sess *s, int o);\nvoid sess_default(struct sess *s);\nint ticket_resume(struct sess *s, int now);\n"),
        ("src/sess.c", "#include \"sess.h\"\nint sess_match(const struct sess *a, const struct sess *b) { return a->opts == b->opts; }\nvoid sess_set_opts(struct sess *s, int o) { s->opts = o; s->strict_mode = o & 1; }\nvoid sess_default(struct sess *s) { s->strict_mode = 1; s->state = 0; }\nint ticket_resume(struct sess *s, int now) { int lifetime = 10; if (s->age > 0) return 1; return now + lifetime; }\n"),
        ("src/main.c", "#include \"sess.h\"\nint main(void) { struct sess a = {0}, b = {0}; sess_set_opts(&a, 2); sess_default(&b); return sess_match(&a, &b) + ticket_resume(&a, 3); }\n"),
        ("docs/sessions.md", "# Sessions\n\nA ticket MUST NOT be used to resume a session after it has expired; the resume call must reject it.\n\nThe protocol is specified in https://specs.example.org/rfc9999 .\n"),
        ("docs/history.md", "# History\n\nThe library was first released long ago.\n"),
    ];
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    root
}

/// A verifier that rejects on an argument about a field the function
/// never touches, and then either accounts for the field's writers or
/// gives the point the benefit of the doubt.
struct DerivedFieldMock {
    complies: bool,
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for DerivedFieldMock {
    fn name(&self) -> &str {
        "derived"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        let mut resp = if system.contains("VERIFIER") {
            let owed = req.messages.last().map(|m| m.role == Role::Tool && m.content.contains("not yet accounted for")).unwrap_or(false);
            let mut verdict = json!({"verdict": "rejected", "evidence": ["return a->opts == b->opts;"], "confidence": 0.9, "attacker_reachable": false, "api_misuse_only": false, "remaining_cases": [],
                "reasoning": "strict_mode is always derived from opts in sess_set_opts, and opts is compared, so two matching sessions agree on strict_mode"});
            if owed && self.complies {
                verdict["writers_checked"] = json!([{"function": "sess_set_opts", "quote": "s->strict_mode = o & 1;"}, {"function": "sess_default", "quote": "s->strict_mode = 1;"}]);
            } else if owed {
                verdict["verdict"] = json!("plausible");
                verdict["reasoning"] = json!("sess_default sets the flag without touching opts, so equal opts do not make it equal");
            }
            ChatResponse::calls(vec![ToolCall { id: "c".into(), name: "submit_verdict".into(), arguments: verdict }])
        } else if system.contains("vulnerability hunter screening") && user.contains("Function: sess_match") {
            ChatResponse::text(json!({"families": [], "points": [{"title": "match ignores the strict flag", "family": "pointer", "landmarks": "the comparison", "description": "the flag is not compared", "expected_signal": "crash", "severity": "medium", "score": 0.6}]}).to_string())
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.model = "mock".into();
        Ok(resp)
    }
}

#[tokio::test]
async fn a_rejection_that_leans_on_a_field_must_account_for_its_writers() {
    use ngnomes_discovery::{graph::Graph, verify::outside_fields};
    let root = session_fixture();
    for complies in [false, true] {
        let store = Arc::new(MemoryStore::new());
        let llm = Arc::new(DerivedFieldMock { complies, requests: Mutex::new(vec![]) });
        let mut cfg = Config::default();
        cfg.pipeline.max_parallel_agents = 1;
        cfg.discovery.specialists = false;
        cfg.discovery.history = false;
        cfg.discovery.rules = false;
        let c = ctx(&root, store.clone(), llm.clone(), cfg);

        // By the facts: `strict_mode` is not touched by sess_match and has two writers; `opts` is its own.
        let graph = Graph::load(&c).unwrap();
        let m = graph.find("sess_match").unwrap().id;
        let outside = outside_fields(&graph, Some(m), "strict_mode is derived from opts, which is compared");
        assert_eq!(outside.iter().map(|o| (o.type_name.as_str(), o.field.as_str(), o.writers.clone())).collect::<Vec<_>>(), vec![("sess", "strict_mode", vec!["sess_default".to_string(), "sess_set_opts".to_string()])]);
        // A field called `state` is not meant by a sentence that uses the word; it is when written as a member.
        assert!(outside_fields(&graph, Some(m), "the state of the session plays no part in the comparison").is_empty());
        assert_eq!(outside_fields(&graph, Some(m), "s->state is always zero here").iter().map(|o| o.field.as_str()).collect::<Vec<_>>(), vec!["state"]);
        assert!(outside_fields(&graph, Some(m), "the two opts values are compared directly").is_empty());

        DiscoveryLayer::new().run(&c).await.unwrap();
        let cands = store.candidates(c.scan).unwrap();
        let p = cands.iter().find(|p| p.function_name == "sess_match").unwrap();
        let refused: Vec<String> = llm.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.clone()).collect::<Vec<_>>()).filter(|t| t.contains("not yet accounted for")).collect();
        assert!(refused.iter().any(|t| t.contains("`sess.strict_mode` is written by sess_default, sess_set_opts")), "{refused:?}");
        if complies {
            assert_eq!(p.verdict(), Some(Verdict::Rejected), "every writer quoted from its own source: the rejection stands");
        } else {
            assert_eq!(p.verdict(), Some(Verdict::Plausible), "{:?}", p.verification);
        }
    }
    fs::remove_dir_all(&root).ok();
}

/// Extracts rules from passages, checks a function against them, and
/// confirms against a rule of the ledger.
struct RuleMock {
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for RuleMock {
    fn name(&self) -> &str {
        "rules"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        let mut resp = if system.contains("VERIFIER") {
            ChatResponse::calls(vec![ToolCall { id: "c".into(), name: "submit_verdict".into(), arguments: json!({"verdict": "confirmed", "evidence": ["if (s->age > 0) return 1;"], "confidence": 0.9, "attacker_reachable": true, "api_misuse_only": false, "reasoning": "any positive age resumes",
                "rule": [{"file": "https://specs.example.org/rfc9999", "quote": "A client MUST reject a ticket whose age exceeds the lifetime the server stated"}]}) }])
        } else if system.contains("list what the passage REQUIRES") {
            let rules = if user.starts_with("Passage of `https://specs.example.org/rfc9999`") {
                json!([{"rule": "A ticket older than its lifetime is rejected.", "quote": "A client MUST reject a ticket whose age exceeds the lifetime the server stated", "subjects": ["ticket", "resume"]}])
            } else {
                json!([{"rule": "An expired ticket never resumes a session.", "quote": "A ticket MUST NOT be used to resume a session after it has expired", "subjects": ["ticket", "resume", "session"]},
                       {"rule": "Invented.", "quote": "Tickets MUST be rotated every hour by the server.", "subjects": ["ticket"]}])
            };
            ChatResponse::text(json!({"rules": rules}).to_string())
        } else if system.contains("against rules it is held to") {
            // The id of the rule that came from the specification.
            let id = user.split("--- rule ").filter(|part| part.contains("rfc9999")).filter_map(|part| part.split_whitespace().next()).next().unwrap_or("").to_string();
            ChatResponse::text(json!({"points": [
                {"rule": id, "title": "a ticket past its lifetime still resumes", "family": "", "landmarks": "the age test", "description": "any positive age is accepted", "expected_signal": "asan", "severity": "medium", "score": 0.7},
                {"rule": "", "passage_quote": "the session is then not resumed", "title": "refusal never reported to the caller", "family": "", "landmarks": "both return statements", "description": "no return value says the session was refused", "expected_signal": "assertion", "severity": "low", "score": 0.3},
                {"rule": "", "passage_quote": "a sentence that is in no passage shown at all", "title": "made up", "family": "", "landmarks": "nowhere", "description": "x", "expected_signal": "assertion", "severity": "low", "score": 0.9}
            ]}).to_string())
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": []}).to_string())
        };
        resp.model = "mock".into();
        Ok(resp)
    }
}

#[tokio::test]
async fn rules_are_collected_placed_checked_and_confirmed_against_the_ledger() {
    use ngnomes_agent::fetch::Scripted;
    let root = session_fixture();
    let spec = "1. Introduction\n\nThis document describes tickets.\n\n5.1 Resumption\n\nA client MUST reject a ticket whose age exceeds the lifetime\n   the server stated; the session is then not resumed.\n";
    let fetcher = Arc::new(Scripted::default().with("https://specs.example.org/rfc9999", "text/plain", spec));
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(RuleMock { requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.specialists = false;
    cfg.discovery.history = false;
    cfg.guidelines.fetch_external = true;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);

    let report = DiscoveryLayer::with_fetcher(fetcher.clone()).run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("rules: 1 of 1 document(s) read, 1 specification(s) fetched, 2 rule(s), 2 placed in 1 function(s), 0 about nothing the hunted code mentions, 1 rule check(s)"), "{s}");
    assert_eq!(*fetcher.asked.lock().unwrap(), vec!["https://specs.example.org/rfc9999".to_string()], "only the address the tree's own document gives");

    // The ledger: one rule from the tree, one from the specification, the invented quote dropped.
    let rules = store.project_rules(c.scan).unwrap();
    let mut by_source: Vec<(&str, bool)> = rules.iter().filter(|r| !r.subjects.is_empty()).map(|r| (r.source.as_str(), r.external)).collect();
    by_source.sort();
    assert_eq!(by_source, vec![("docs/sessions.md", false), ("https://specs.example.org/rfc9999", true)]);

    // A point may also stand on a sentence it quotes from a passage it
    // was shown: the sentence is found there by code and joins the ledger.
    // A quote that is in no passage leaves its point with nothing to stand on.
    let quoted: Vec<&ngnomes_core::domain::ProjectRule> = rules.iter().filter(|r| r.quote == "the session is then not resumed").collect();
    assert_eq!(quoted.len(), 1, "{rules:?}");
    assert!(quoted[0].external && quoted[0].source == "https://specs.example.org/rfc9999");
    assert_eq!(rules.len(), 3);
    let cands_all = store.candidates(c.scan).unwrap();
    assert!(cands_all.iter().any(|p| p.sources.contains(&format!("rule:{}", quoted[0].id)) && p.title == "refusal never reported to the caller"));
    assert!(!cands_all.iter().any(|p| p.title == "made up"));

    // The check ran on the function the rules are about, and only there.
    let checks: Vec<String> = llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("against rules it is held to"))).map(|r| r.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n")).collect();
    assert_eq!(checks.len(), 1);
    assert!(checks[0].contains("Function: ticket_resume") && checks[0].contains("passage: \"A ticket MUST NOT be used to resume a session after it has expired\""), "{}", checks[0]);
    assert!(checks[0].contains("=== passage of https://specs.example.org/rfc9999 (outside the tree), verbatim ===") && checks[0].contains("5.1 Resumption"), "{}", checks[0]);

    // The point carries its rule, is a logic point whatever the model wrote, and is confirmed against the ledger.
    let cands = store.candidates(c.scan).unwrap();
    let p = cands.iter().find(|p| p.sources.iter().any(|s| s.starts_with("rule:"))).expect("a rule point");
    assert_eq!((p.function_name.as_str(), p.family, p.expected_signal), ("ticket_resume", CweFamily::Logic, ngnomes_core::domain::ExpectedSignal::Assertion));
    assert!(p.description.contains("Rule (https://specs.example.org/rfc9999): \"A client MUST reject a ticket whose age exceeds the lifetime the server stated\""), "{}", p.description);
    assert_eq!(p.verdict(), Some(Verdict::Confirmed), "{:?}", p.verification);
    assert_eq!(p.verification.as_ref().unwrap().rule[0].file, "https://specs.example.org/rfc9999");

    // Without leave to read outside the tree nothing is fetched, and the tree's own rule still stands.
    let store2 = Arc::new(MemoryStore::new());
    let fetcher2 = Arc::new(Scripted::default().with("https://specs.example.org/rfc9999", "text/plain", spec));
    let mut offline = Config::default();
    offline.pipeline.max_parallel_agents = 1;
    offline.discovery.specialists = false;
    offline.discovery.history = false;
    offline.discovery.max_points_verified = 0;
    let c2 = ctx(&root, store2.clone(), Arc::new(RuleMock { requests: Mutex::new(vec![]) }), offline);
    let report = DiscoveryLayer::with_fetcher(fetcher2.clone()).run(&c2).await.unwrap();
    assert!(report.summary.contains("rules: 1 of 1 document(s) read, 1 rule(s)"), "{}", report.summary);
    assert!(fetcher2.asked.lock().unwrap().is_empty());
    fs::remove_dir_all(&root).ok();
}

/// Answers the triage pass with a fixed text and leaves every other call
/// to the routing mock.
struct TriagingMock {
    inner: Arc<RoutingMock>,
    answer: String,
}
#[async_trait]
impl LlmProvider for TriagingMock {
    fn name(&self) -> &str {
        "triaging"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        if !req.messages.iter().any(|m| m.role == Role::System && m.content.contains("You triage suspicious points")) {
            return self.inner.complete(req).await;
        }
        self.inner.requests.lock().unwrap().push(req);
        let mut resp = ChatResponse::text(self.answer.clone());
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// One call per function shows the function, its callers and all its
/// points. A refutation counts with a line of that code and moves the
/// point to the back of the queue without a verdict; a point that stands
/// is ranked by the triage pass's estimate, which can bring one the
/// generator undersold within reach of the verifier.
#[tokio::test]
async fn triage_reranks_a_functions_points_before_any_verifier_runs() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    // Point 1 is the overflow (score 0.7), point 2 the NULL dereference (0.35).
    let answer = json!({"points": [
        {"n": 1, "stands": false, "likelihood": 0.05, "quote": "if (!ok(n)) return -1;", "reason": "the length is checked before the copy"},
        {"n": 2, "stands": true, "likelihood": 0.8, "trigger": "caller", "reason": "nothing checks p"}]});
    let llm = Arc::new(TriagingMock { inner: RoutingMock::new(), answer: answer.to_string() });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.max_points_verified = 1;
    cfg.discovery.min_score_to_verify = 0.5;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("triage: 2 point(s) in 1 function(s), 1 call(s): 1 refuted by a quoted line, 1 rated above their generator's score"), "{s}");
    assert!(s.contains("verification ended because the ceiling of 1 verification(s) was reached"), "{s}");
    assert_eq!(llm.inner.count("You triage suspicious points"), 1, "one call for the one function with points");
    let shown = llm.inner.requests.lock().unwrap().iter().find(|r| r.messages.iter().any(|m| m.content.contains("You triage suspicious points"))).unwrap().messages.last().unwrap().content.clone();
    assert!(shown.contains("=== functions that call it ===") && shown.contains("// main (src/main.c:"), "the callers' source is shown: {shown}");
    assert!(shown.contains("=== points raised against this function ===\n1. [spatial; raised by generalist, specialist:spatial; generator score 0.70]") && shown.contains("\n2. [pointer; raised by generalist; generator score 0.35] NULL deref of p"), "{shown}");

    let cands = store.candidates(c.scan).unwrap();
    let overflow = cands.iter().find(|p| p.family == CweFamily::Spatial).unwrap();
    let null = cands.iter().find(|p| p.family == CweFamily::Pointer).unwrap();
    // The refuted point keeps its place in the store, without a verdict.
    let t = overflow.triage.as_ref().unwrap();
    assert!(!t.stands && t.quote == "if (!ok(n)) return -1;" && overflow.verification.is_none(), "{t:?}");
    assert!(overflow.refuted() && overflow.score == 0.7, "the generator's score is kept beside the triage");
    // The point the generator scored under the threshold was lifted and took the one seat.
    assert_eq!(null.triage.as_ref().map(|t| (t.stands, t.likelihood)), Some((true, 0.8)));
    // Who decides the trigger: the generator's word where triage gave none, triage's where it did.
    assert_eq!((overflow.trigger, overflow.decided_by()), (ngnomes_core::domain::Trigger::Input, ngnomes_core::domain::Trigger::Input));
    assert_eq!(null.triage.as_ref().unwrap().trigger, ngnomes_core::domain::Trigger::Caller);
    assert_eq!(null.verdict(), Some(Verdict::Rejected), "the verifier, not the triage pass, issued the verdict");

    // A refutation that quotes nothing from the code shown changes nothing.
    let store = Arc::new(MemoryStore::new());
    let answer = json!({"points": [{"n": 1, "stands": false, "likelihood": 0.0, "quote": "every caller validates the length first", "reason": "callers check"}]});
    let llm = Arc::new(TriagingMock { inner: RoutingMock::new(), answer: answer.to_string() });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.max_points_verified = 1;
    let c = ctx(&root, store.clone(), llm, cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("0 refuted by a quoted line"), "{}", report.summary);
    let cands = store.candidates(c.scan).unwrap();
    let overflow = cands.iter().find(|p| p.family == CweFamily::Spatial).unwrap();
    assert!(!overflow.refuted() && overflow.rank_score() == 0.7 && overflow.verdict() == Some(Verdict::Confirmed));

    // Switched off: no call, and the points are ranked as their generators scored them.
    let store = Arc::new(MemoryStore::new());
    let llm = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.triage = false;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(!report.summary.contains("triage:") && llm.count("You triage suspicious points") == 0, "{}", report.summary);
    assert!(store.candidates(c.scan).unwrap().iter().all(|p| p.triage.is_none()));
    fs::remove_dir_all(&root).ok();
}

/// A library that decides whether two configurations are the same and
/// reuses a connection when they are.
fn config_fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-cfg-{}", Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/cfg.h", "struct cfg { int port; int verify; int ca_set; int depth; };\nint cfg_same(const struct cfg *a, const struct cfg *b);\nint conn_reuse(const struct cfg *want, const struct cfg *have);\nvoid cfg_set_ca(struct cfg *c, int on);\n"),
        ("src/cfg.c", "#include \"cfg.h\"\nint cfg_same(const struct cfg *a, const struct cfg *b)\n{\n    return a->port == b->port\n        && a->verify == b->verify;\n}\nint conn_reuse(const struct cfg *want, const struct cfg *have) { return cfg_same(want, have); }\nvoid cfg_set_ca(struct cfg *c, int on) { c->ca_set = on; }\n"),
        ("src/main.c", "#include \"cfg.h\"\nint main(void) { struct cfg a = {0}, b = {0}; cfg_set_ca(&a, 1); return conn_reuse(&a, &b); }\n"),
        ("docs/options.md", "# Options\n\nCA_SET: when set, the peer is verified against the given certificates and no others.\n"),
    ];
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    root
}

/// Plays one investigation: reads the function, submits a finding
/// whose quote is not in the function it names, then mends it.
struct InvestigatorMock {
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for InvestigatorMock {
    fn name(&self) -> &str {
        "investigator"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let mut resp = if system.contains("investigating ONE question") {
            let finding = |quote: &str| {
                json!({"findings": [{
                    "function": "cfg_same", "title": "two configurations that differ in ca_set are the same", "family": "logic", "cwe": "CWE-1023",
                    "landmarks": "the two comparisons of the return statement", "description": "ca_set is never read, so a connection verified without the certificates is reused where they were asked for",
                    "trigger": "input", "score": 0.7, "expected_signal": "assertion", "severity": "medium",
                    "evidence": [{"function": "cfg_same", "quote": quote}, {"function": "cfg_set_ca", "quote": "c->ca_set = on;"}],
                    "rule": [{"file": "docs/options.md", "quote": "the peer is verified against the given certificates and no others"}]}],
                    "examined": "depth is not consulted when deciding reuse and nothing reads it"})
            };
            let tool_turns = req.messages.iter().filter(|m| m.role == Role::Tool).count();
            match tool_turns {
                0 => ChatResponse::calls(vec![ToolCall { id: "h1".into(), name: "function_source".into(), arguments: json!({"name": "cfg_same"}) }]),
                1 => ChatResponse::calls(vec![ToolCall { id: "h2".into(), name: "submit_findings".into(), arguments: finding("if (a->ca_set != b->ca_set) return 0;") }]),
                _ => ChatResponse::calls(vec![ToolCall { id: "h3".into(), name: "submit_findings".into(), arguments: finding("return a->port == b->port && a->verify == b->verify;") }]),
            }
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// Code finds the comparison by its shape and lists what it leaves out;
/// an agent is asked whether that matters and answers with lines that
/// code finds in the functions it names. Its finding is a point like
/// any other, and a finished investigation is not run again.
#[tokio::test]
async fn an_investigation_asks_what_a_comparison_leaves_out() {
    use ngnomes_discovery::{graph::Graph, hunt};
    let root = config_fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(InvestigatorMock { requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.history = false;
    cfg.discovery.rules = false;
    cfg.discovery.triage = false;
    cfg.discovery.max_points_verified = 0;
    cfg.discovery.hunts = 1;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);

    // By the facts alone: the one function that takes two `cfg` and reads some of its fields.
    let graph = Graph::load(&c).unwrap();
    let in_scope = store.inventory(c.scan).unwrap().unwrap().sources.into_iter().collect();
    let targets = hunt::plan(&graph, None, &Default::default(), &Default::default(), &in_scope, true, 8);
    let completeness: Vec<&hunt::Target> = targets.iter().filter(|t| t.kind == hunt::Kind::Completeness && !t.key.ends_with("#2")).collect();
    assert_eq!(completeness.len(), 1, "{targets:?}");
    // With room to spare, the same question is put a second time.
    assert_eq!(targets.iter().filter(|t| t.label == "completeness: cfg_same (second run)").count(), 1, "{targets:?}");
    assert_eq!(hunt::plan(&graph, None, &Default::default(), &Default::default(), &in_scope, true, 1).len(), 1);
    assert!(completeness[0].label == "completeness: cfg_same" && completeness[0].lead.contains("Fields it reads: port, verify\nFields it never touches: ca_set, depth"), "{}", completeness[0].lead);
    assert!(hunt::plan(&graph, None, &Default::default(), &Default::default(), &in_scope, false, 8).iter().all(|t| t.kind != hunt::Kind::Completeness), "with the logic class off, its questions are not asked");

    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("investigations: 1 run (1 completeness), 1 finding(s)"), "{}", report.summary);
    // The first submission was refused for the line that is not in cfg_same.
    let refused: Vec<String> = llm.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.clone()).collect::<Vec<_>>()).filter(|t| t.contains("is not a passage of `cfg_same`")).collect();
    assert!(!refused.is_empty());
    let task = llm.requests.lock().unwrap().iter().find(|r| r.messages.iter().any(|m| m.content.contains("investigating ONE question"))).unwrap().messages[1].content.clone();
    assert!(task.contains("QUESTION: is what this function leaves out safe to leave out?") && task.contains("Fields it never touches: ca_set, depth") && task.contains("=== cfg_same (src/cfg.c:"), "{task}");

    let cands = store.candidates(c.scan).unwrap();
    let p = cands.iter().find(|p| p.sources == vec!["hunt:completeness".to_string()]).expect("the finding is a point");
    assert_eq!((p.function_name.as_str(), p.family, p.trigger, p.impact()), ("cfg_same", CweFamily::Logic, ngnomes_core::domain::Trigger::Input, ngnomes_core::domain::Impact::Boundary));
    assert!(p.description.contains("Evidence (cfg_same): return a->port == b->port && a->verify == b->verify;") && p.description.contains("Evidence (cfg_set_ca): c->ca_set = on;"), "{}", p.description);
    assert!(p.description.contains("Rule (docs/options.md): \"the peer is verified against the given certificates and no others\""), "{}", p.description);
    // The function was still hunted by the per-function passes: a point from elsewhere does not stand in for them.
    assert!(llm.requests.lock().unwrap().iter().any(|r| r.messages.iter().any(|m| m.content.contains("vulnerability hunter screening")) && r.messages.iter().any(|m| m.content.contains("Function: cfg_same "))));

    // Run again: the investigation is finished, its point is kept, nothing is asked twice.
    let asked = |llm: &InvestigatorMock| llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.content.contains("investigating ONE question"))).count();
    let before = asked(&llm);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("investigations: 0 run (), 0 finding(s), 1 finished by an earlier run"), "{}", report.summary);
    assert_eq!(asked(&llm), before);
    assert_eq!(store.candidates(c.scan).unwrap().iter().filter(|p| p.sources.iter().any(|s| s.starts_with("hunt:"))).count(), 1);
    fs::remove_dir_all(&root).ok();
}

/// Plays hunters that raise two points in one function, and an
/// investigation that reports nothing.
struct LeadMock {
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for LeadMock {
    fn name(&self) -> &str {
        "lead"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        let mut resp = if system.contains("investigating ONE question") {
            ChatResponse::calls(vec![ToolCall { id: "h".into(), name: "submit_findings".into(), arguments: json!({"findings": [], "examined": "who calls cfg_set_ca and what reads ca_set"}) }])
        } else if system.contains("vulnerability hunter screening") && user.contains("Function: cfg_set_ca ") {
            let point = |title: &str, cwe: &str, landmarks: &str, score: f32| json!({"title": title, "family": "logic", "cwe": cwe, "landmarks": landmarks, "description": "the setting is stored and nothing that decides reuse reads it", "expected_signal": "assertion", "severity": "medium", "trigger": "input", "score": score, "trigger_scaffold": "", "trigger_conditions": []});
            ChatResponse::text(json!({"families": ["logic"], "points": [
                point("ca_set is stored and never consulted when a connection is reused", "CWE-295", "the assignment to c->ca_set", 0.4),
                point("verification can be switched off behind an established peer", "CWE-863", "no check of the caller's state", 0.3)]}).to_string())
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// Investigations come after the per-function passes and go where those
/// point: the one investigation this scan may run starts in the function
/// the hunters raised points in, not at the comparison the facts' shape
/// suggests, and it is shown what they raised.
#[tokio::test]
async fn investigations_go_where_the_hunters_point() {
    let root = config_fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(LeadMock { requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.history = false;
    cfg.discovery.rules = false;
    cfg.discovery.triage = false;
    cfg.discovery.max_points_verified = 0;
    cfg.discovery.hunts = 1;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("investigations: 1 run (1 decision), 0 finding(s)"), "{}", report.summary);

    let requests = llm.requests.lock().unwrap();
    let is = |r: &ChatRequest, what: &str| r.messages.iter().any(|m| m.role == Role::System && m.content.contains(what));
    let asked = requests.iter().position(|r| is(r, "investigating ONE question")).expect("an investigation ran");
    let hunted = requests.iter().rposition(|r| is(r, "vulnerability hunter screening")).expect("the functions were hunted");
    assert!(hunted < asked, "the investigation comes after the last function was hunted");
    let task = &requests[asked].messages[1].content;
    assert!(task.contains("QUESTION: does this decision hold on every path") && task.contains("`cfg_set_ca` (src/cfg.c): hunters that read it alone raised decisions here that may not hold."), "{task}");
    assert!(task.contains("WHAT THE HUNTERS RAISED HERE\n2 point(s) were raised in the starting function"), "{task}");
    let (first, second) = (task.find("- [logic, estimate 0.40, trigger: input] ca_set is stored and never consulted when a connection is reused").expect("the better point"), task.find("- [logic, estimate 0.30, trigger: input] verification can be switched off behind an established peer").expect("the other point"));
    assert!(first < second, "best first");
    drop(requests);
    fs::remove_dir_all(&root).ok();
}

/// Plays hunters and investigations that find nothing.
struct NothingMock {
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for NothingMock {
    fn name(&self) -> &str {
        "nothing"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let mut resp = if system.contains("investigating ONE question") {
            ChatResponse::calls(vec![ToolCall { id: "h".into(), name: "submit_findings".into(), arguments: json!({"findings": [], "examined": "the decision and what it calls"}) }])
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// A decision the ledger holds to rules calls the function one of them
/// is about, by its name: with `discovery.callee_targets` that function is
/// asked about next, as a decision of its own, with the rule that named it
/// first in its task. Off, as by default until a bench run shows those
/// seats pay, it is not.
#[tokio::test]
async fn the_callee_a_decisions_rules_name_is_asked_about_next() {
    use ngnomes_core::domain::ProjectRule;
    let root = std::env::temp_dir().join(format!("ngnomes-named-{}", Uuid::new_v4()));
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/cookie.c"),
        "#include <time.h>\nstruct cookie { long expires; };\n\nstatic int is_public_suffix(const struct cookie *co, const char *domain, const char *host)\n{\n    /* a domain that is a public suffix is not acceptable for this host */\n    return !psl_acceptable(domain, host);\n}\n\nstatic long expiry_clock(void)\n{\n    return (long)time(NULL);\n}\n\nint cookie_add(struct cookie *co, const char *domain, const char *host)\n{\n    if(is_public_suffix(co, domain, host))\n        return 1;\n    co->expires = expiry_clock();\n    return 0;\n}\n\nint main(void)\n{\n    struct cookie c;\n    return cookie_add(&c, \"example\", \"example\");\n}\n",
    )
    .unwrap();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(NothingMock { requests: Mutex::new(vec![]) });
    let mut cfg = investigation_config();
    assert!(!cfg.discovery.callee_targets, "off by default: a run turns it on");
    cfg.discovery.callee_targets = true;
    cfg.discovery.rules = true;
    cfg.discovery.specialists = false;
    cfg.discovery.max_points_verified = 0;
    cfg.discovery.hunts = 2;
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone());
    // A stored ledger, as a resumed scan has it: "cookie" is in nearly every rule, "public" and "suffix" in one.
    let rule = |id: &str, rule: &str, quote: &str| ProjectRule { id: id.into(), source: "docs/cookies.md".into(), external: false, quote: quote.into(), rule: rule.into(), subjects: vec![] };
    let mut rules = vec![
        rule("r0", "A cookie whose domain is a public suffix is ignored unless the domain is identical to the request host.", "If the domain-attribute is a public suffix and identical to the request-host, let the domain-attribute be the empty string; otherwise ignore the cookie entirely."),
        rule("r1", "A cookie whose expiry date has passed is removed from the jar.", "When the expiry date of a cookie is in the past, the cookie is removed from the cookie jar."),
    ];
    rules.extend((2..20).map(|i| rule(&format!("r{i}"), &format!("Header {i} of a cookie response is parsed in order."), "A cookie response header is parsed in the order it was sent.")));
    store.put_project_rules(c.scan, rules.clone()).unwrap();

    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("investigations: 2 run (2 decision; 1 of the decisions at a callee its caller's rules name), 0 finding(s)"), "{}", report.summary);
    let requests = llm.requests.lock().unwrap().clone();
    let tasks: Vec<&str> = requests.iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("investigating ONE question"))).map(|r| r.messages[1].content.as_str()).collect();
    let named = tasks.iter().find(|t| t.contains("WHAT THE FACTS SHOW\n`is_public_suffix`")).expect("the named callee was asked about");
    assert!(named.contains("`cookie_add` calls it and is held to rule(s) r0, and by its name this function is where they are enforced") && named.contains("the name carries \"public\", \"suffix\""), "{named}");
    let first = named.lines().find_map(|l| l.strip_prefix("--- rule ")).unwrap_or_default();
    assert!(first.starts_with("r0 "), "the rule that named it comes first: {named}");
    // `expiry_clock` carries the word of rule r1 too, but its body is about nothing in it.
    assert!(!tasks.iter().any(|t| t.contains("`cookie_add` calls it") && t.contains("`expiry_clock`")), "{tasks:?}");

    // Off, as by default: no callee is asked about for its caller's rules.
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(NothingMock { requests: Mutex::new(vec![]) });
    cfg.discovery.callee_targets = Config::default().discovery.callee_targets;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    store.put_project_rules(c.scan, rules).unwrap();
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains(" decision), ") && !report.summary.contains("at a callee its caller's rules name"), "{}", report.summary);
    assert!(llm.requests.lock().unwrap().iter().all(|r| r.messages.iter().all(|m| !m.content.contains("calls it and is held to rule(s)"))));
    fs::remove_dir_all(&root).ok();
}

/// Plays an investigation that reports one thing, sets another aside
/// as harmless, and is then put the same question a second time.
struct SecondRunMock {
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for SecondRunMock {
    fn name(&self) -> &str {
        "second-run"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let task = req.messages.iter().find(|m| m.role == Role::User).map(|m| m.content.clone()).unwrap_or_default();
        let mut resp = if system.contains("investigating ONE question") {
            let args = if task.contains("WHAT A FIRST RUN ALREADY TESTED") {
                json!({"findings": [], "examined": "who calls conn_reuse and what each does with the answer"})
            } else {
                json!({"findings": [{"function": "cfg_same", "title": "two configurations that differ in ca_set are the same", "family": "logic", "cwe": "CWE-1023", "landmarks": "the return statement", "description": "ca_set is never read",
                        "trigger": "input", "score": 0.7, "evidence": [{"function": "cfg_same", "quote": "return a->port == b->port && a->verify == b->verify;"}],
                        "rule": [{"file": "docs/options.md", "quote": "the peer is verified against the given certificates and no others"}]}],
                    "set_aside": [
                        {"function": "cfg_same", "quote": "&& a->verify == b->verify;", "case": "two configurations that differ only in depth compare equal", "why": "a deeper chain is only more work"},
                        {"function": "cfg_same", "quote": "if (a->depth != b->depth) return 0;", "case": "a line that is not in the function", "why": "x"},
                        {"function": "conn_reuse", "quote": "return cfg_same(want, have);", "case": "reuse is decided by the comparison alone", "why": "documented", "permitted_by": {"file": "docs/options.md", "quote": "the peer is verified against the given certificates and no others"}}],
                    "examined": "the fields the comparison reads against the fields of the type"})
            };
            ChatResponse::calls(vec![ToolCall { id: "h".into(), name: "submit_findings".into(), arguments: args }])
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// A case an investigation calls harmless is not closed by saying so:
/// it becomes a point for the verifier, unless the project's documents
/// permit it. And with investigations to spare, the second run of a
/// question comes after the first and is told what the first tested.
#[tokio::test]
async fn a_case_set_aside_is_kept_and_a_second_run_is_told_what_the_first_tested() {
    let root = config_fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(SecondRunMock { requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 4;
    cfg.discovery.history = false;
    cfg.discovery.rules = false;
    cfg.discovery.triage = false;
    cfg.discovery.max_points_verified = 0;
    cfg.discovery.hunts = 2;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("investigations: 2 run (2 completeness), 1 finding(s), 1 case(s) set aside and kept for the verifier"), "{}", report.summary);

    let tasks: Vec<String> = llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.content.contains("investigating ONE question"))).map(|r| r.messages[1].content.clone()).collect();
    assert_eq!(tasks.len(), 2);
    assert!(!tasks[0].contains("WHAT A FIRST RUN ALREADY TESTED"), "the first run is told nothing");
    assert!(tasks[1].contains("That run examined: the fields the comparison reads against the fields of the type") && tasks[1].contains("It reported: two configurations that differ in ca_set are the same") && tasks[1].contains("It set aside: two configurations that differ only in depth compare equal") && tasks[1].contains("State a different invariant"), "{}", tasks[1]);

    let cands = store.candidates(c.scan).unwrap();
    let aside: Vec<&ngnomes_core::domain::VulnerabilityCandidate> = cands.iter().filter(|p| p.sources.iter().any(|s| s == "aside:completeness")).collect();
    // The case with a line of the function is a point; the one whose line is not there and the one the documents permit are not.
    assert_eq!(aside.len(), 1, "{:?}", aside.iter().map(|p| &p.title).collect::<Vec<_>>());
    assert_eq!((aside[0].function_name.as_str(), aside[0].family, aside[0].title.as_str()), ("cfg_same", CweFamily::Logic, "two configurations that differ only in depth compare equal"));
    assert!(aside[0].description.contains("set it aside: a deeper chain is only more work") && aside[0].description.contains("Evidence (cfg_same): && a->verify == b->verify;"), "{}", aside[0].description);
    assert_eq!(cands.iter().filter(|p| p.sources.iter().any(|s| s == "hunt:completeness")).count(), 1);
    fs::remove_dir_all(&root).ok();
}

/// The configuration library with a second `cfg_same`, longer than the
/// first: a static helper of that name in another file, for builds
/// without the newer options. It is the one the name stands for.
fn twin_fixture() -> PathBuf {
    let root = config_fixture();
    let files: &[(&str, &str)] = &[
        ("include/cfg.h", "struct cfg { int port; int verify; int ca_set; int depth; };\nint cfg_same(const struct cfg *a, const struct cfg *b);\nint conn_reuse(const struct cfg *want, const struct cfg *have);\nint compat_reuse(const struct cfg *x, const struct cfg *y);\nvoid cfg_set_ca(struct cfg *c, int on);\n"),
        ("src/compat.c", "#include \"cfg.h\"\n/* builds without the newer options compare this way */\nstatic int cfg_same(const struct cfg *a, const struct cfg *b)\n{\n    int same = 1;\n    if (a->port != b->port)\n        same = 0;\n    if (a->verify != b->verify)\n        same = 0;\n    if (a->depth != b->depth)\n        same = 0;\n    return same;\n}\nint compat_reuse(const struct cfg *x, const struct cfg *y) { return cfg_same(x, y); }\n"),
        ("src/main.c", "#include \"cfg.h\"\nint main(void) { struct cfg a = {0}, b = {0}; cfg_set_ca(&a, 1); return conn_reuse(&a, &b) + compat_reuse(&a, &b); }\n"),
    ];
    for (p, body) in files {
        fs::write(root.join(p), body).unwrap();
    }
    root
}

/// Plays one investigation that reports a defect of `cfg_same` on the
/// lines given, and sets a case aside on a line, again and again.
struct TwinMock {
    evidence: Vec<String>,
    aside: String,
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for TwinMock {
    fn name(&self) -> &str {
        "twin"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let mut resp = if system.contains("investigating ONE question") {
            let evidence: Vec<serde_json::Value> = self.evidence.iter().map(|q| json!({"function": "cfg_same", "quote": q})).collect();
            ChatResponse::calls(vec![ToolCall {
                id: "t".into(),
                name: "submit_findings".into(),
                arguments: json!({"findings": [{"function": "cfg_same", "title": "two configurations that differ in ca_set are the same", "family": "logic", "cwe": "CWE-1023", "landmarks": "the comparison", "description": "ca_set is never read",
                        "trigger": "input", "score": 0.7, "evidence": evidence,
                        "rule": [{"file": "docs/options.md", "quote": "the peer is verified against the given certificates and no others"}]}],
                    "set_aside": [{"function": "cfg_same", "quote": self.aside, "case": "two configurations that differ only in depth compare equal", "why": "harmless"}],
                    "examined": "the fields the comparison reads"}),
            }])
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// What the investigation of `TwinMock` leaves: the layer's summary, each
/// point it raised as (mark, the definition it is filed under), and what
/// its tool answered when it refused a submission.
async fn investigate_twins(excluded: Option<&str>, evidence: &[&str], aside: &str) -> (String, Vec<(String, String)>, Vec<String>) {
    let root = twin_fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(TwinMock { evidence: evidence.iter().map(|q| q.to_string()).collect(), aside: aside.into(), requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.history = false;
    cfg.discovery.rules = false;
    cfg.discovery.triage = false;
    cfg.discovery.max_points_verified = 0;
    cfg.discovery.hunts = 1;
    let sandboxes = Arc::new(ScriptedProvider::new(Arc::new(ScriptedSandbox::new())));
    let c = LayerContext::new(Uuid::new_v4(), scope(&root), Arc::new(cfg), store.clone(), llm.clone(), sandboxes);
    seed_excluding(&root, &store, c.scan, excluded.map(Path::new));
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    let functions = store.functions(c.scan).unwrap();
    let mut filed: Vec<(String, String)> = store
        .candidates(c.scan)
        .unwrap()
        .into_iter()
        .filter(|p| p.sources.iter().any(|s| s.starts_with("hunt:") || s.starts_with("aside:")))
        .map(|p| {
            let rec = functions.iter().find(|f| Some(f.id) == p.function).expect("filed under a function of the facts");
            assert_eq!((rec.file.as_path(), rec.line_start), (p.primary_location.file.as_path(), p.primary_location.line_start), "the point's place is its function's");
            (p.sources.iter().find(|s| s.starts_with("hunt:") || s.starts_with("aside:")).unwrap().split(':').next().unwrap().to_string(), format!("{}:{}-{}", rec.file.display(), rec.line_start, rec.line_end))
        })
        .collect();
    filed.sort();
    let refused: Vec<String> = llm.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.clone()).collect::<Vec<_>>()).filter(|t| t.contains("Mend these")).collect();
    fs::remove_dir_all(&root).ok();
    (report.summary, filed, refused)
}

/// A name with a definition in each of two files: what an investigation
/// reports is filed under the definition that holds the lines it quotes,
/// not under the one the name stands for, and it is refused when that
/// definition is not built or when no one definition holds them all.
#[tokio::test]
async fn a_finding_is_filed_under_the_definition_its_lines_are_in() {
    // The lines are only in src/cfg.c; the longer compat.c stands for the name.
    let (summary, filed, refused) = investigate_twins(None, &["return a->port == b->port"], "return a->port == b->port").await;
    assert!(summary.contains("1 finding(s), 1 case(s) set aside"), "{summary}");
    assert_eq!(filed, vec![("aside".to_string(), "src/cfg.c:2-6".to_string()), ("hunt".to_string(), "src/cfg.c:2-6".to_string())]);
    assert!(refused.is_empty(), "{refused:?}");

    // The lines are only in a definition the build leaves out: refused, though the name has a built one.
    let (summary, filed, refused) = investigate_twins(Some("src/compat.c"), &["if (a->depth != b->depth)"], "if (a->depth != b->depth)").await;
    assert!(summary.contains("0 finding(s)") && summary.contains("1 finding(s) dropped"), "{summary}");
    assert!(filed.is_empty(), "{filed:?}");
    assert!(refused.iter().all(|r| r.contains("the definition of `cfg_same` your evidence is in (src/compat.c:3-13) is not compiled")), "{refused:?}");
    // The same the other way round: the built definition is the longer one.
    let (_, filed, refused) = investigate_twins(Some("src/cfg.c"), &["return a->port == b->port"], "return a->port == b->port").await;
    assert!(filed.is_empty() && !refused.is_empty() && refused[0].contains("(src/cfg.c:2-6) is not compiled"), "{filed:?} {refused:?}");

    // One line from each: no one definition holds them, and the refusal says which holds which.
    let (_, filed, refused) = investigate_twins(None, &["return a->port == b->port", "if (a->depth != b->depth)"], "if (a->depth != b->depth)").await;
    assert_eq!(filed, vec![("aside".to_string(), "src/compat.c:3-13".to_string())], "the case set aside stands on its own line");
    assert!(!refused.is_empty() && refused[0].contains("no one definition holds every line quoted from it (quote 1 is in src/cfg.c:2-6; quote 2 is in src/compat.c:3-13)"), "{refused:?}");
}

/// The tools read the definition a point names by its file; without a
/// file they read the one the name stands for and point at the others.
#[tokio::test]
async fn the_facts_tools_read_the_definition_in_the_file_given() {
    use ngnomes_agent::Tool;
    let root = twin_fixture();
    let store = Arc::new(MemoryStore::new());
    let c = ctx(&root, store.clone(), RoutingMock::new(), Config::default());
    let graph = Arc::new(ngnomes_discovery::graph::Graph::load(&c).unwrap());
    let sources = Arc::new(ngnomes_context::sources::SourceCache::new(root.clone()));
    let tool = ngnomes_discovery::verify::FunctionSource(Arc::clone(&graph), Arc::clone(&sources));
    let plain = tool.call(json!({"name": "cfg_same"})).await.unwrap().content;
    assert!(plain.starts_with("// src/compat.c:3-13\n") && plain.contains("// another function of this name: src/cfg.c:2-6 (function_source with file \"src/cfg.c\" shows it)"), "{plain}");
    let given = tool.call(json!({"name": "cfg_same", "file": "src/cfg.c"})).await.unwrap().content;
    assert!(given.starts_with("// src/cfg.c:2-6\n") && given.contains("return a->port == b->port") && given.contains("// another function of this name: src/compat.c:3-13"), "{given}");
    let callers = ngnomes_discovery::verify::Callers(Arc::clone(&graph));
    assert!(callers.call(json!({"name": "cfg_same", "file": "src/cfg.c"})).await.unwrap().content.starts_with("conn_reuse (src/cfg.c:"));
    assert!(callers.call(json!({"name": "cfg_same"})).await.unwrap().content.starts_with("compat_reuse (src/compat.c:"));
    fs::remove_dir_all(&root).ok();
}

/// Plays an investigation that finds one thing, a verifier that upholds
/// what it is shown, and the same investigation asked again.
struct AskedAgainMock {
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for AskedAgainMock {
    fn name(&self) -> &str {
        "asked-again"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let task = req.messages.iter().find(|m| m.role == Role::User).map(|m| m.content.clone()).unwrap_or_default();
        let rule = json!([{"file": "docs/options.md", "quote": "the peer is verified against the given certificates and no others"}]);
        let mut resp = if system.contains("investigating ONE question") {
            let finding = |function: &str, title: &str, quote: &str| {
                json!({"findings": [{"function": function, "title": title, "family": "logic", "cwe": "CWE-1023", "landmarks": "the return statement", "description": "a setting that changes what is verified is not consulted",
                    "trigger": "input", "score": 0.7, "evidence": [{"function": function, "quote": quote}], "rule": rule}], "examined": "the fields the comparison reads"})
            };
            let args = if task.contains("WHAT IS ALREADY KNOWN") {
                finding("conn_reuse", "reuse is decided by the comparison alone, whatever depth says", "return cfg_same(want, have);")
            } else {
                finding("cfg_same", "two configurations that differ in ca_set are the same", "return a->port == b->port && a->verify == b->verify;")
            };
            ChatResponse::calls(vec![ToolCall { id: "h".into(), name: "submit_findings".into(), arguments: args }])
        } else if system.contains("VERIFIER") {
            ChatResponse::calls(vec![ToolCall { id: "v".into(), name: "submit_verdict".into(), arguments: json!({"verdict": "confirmed", "evidence": ["cfg_same: return a->port == b->port && a->verify == b->verify;"], "reachability_path": ["main", "conn_reuse", "cfg_same"], "confidence": 0.9, "attacker_reachable": true, "api_misuse_only": false, "rule": rule, "reasoning": "the setting is never read"}) }])
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// A question that found one thing wrong has seldom found everything.
/// When the verifier upholds an investigation's finding, the same
/// question is put once more, with what is on record, and what it adds
/// is verified like any other point.
#[tokio::test]
async fn an_investigation_whose_finding_was_upheld_is_asked_again() {
    let root = config_fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(AskedAgainMock { requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.history = false;
    cfg.discovery.rules = false;
    cfg.discovery.triage = false;
    cfg.discovery.challenges = 0;
    cfg.discovery.hunts = 1;
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone());
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("investigations: 1 run (1 completeness), 1 finding(s)"), "{s}");
    assert!(s.contains("asked again: 1 investigation(s) whose question had paid, 1 finding(s)"), "{s}");
    assert!(s.contains("verified 2: 2 confirmed"), "what the second asking found was verified too: {s}");

    let asked = |llm: &AskedAgainMock| llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.content.contains("investigating ONE question"))).map(|r| r.messages[1].content.clone()).collect::<std::collections::BTreeSet<String>>();
    let tasks = asked(&llm);
    assert_eq!(tasks.len(), 2);
    let second = tasks.iter().find(|t| t.contains("WHAT IS ALREADY KNOWN")).unwrap();
    assert!(second.contains("- two configurations that differ in ca_set are the same (in cfg_same) [upheld by the verifier]") && second.contains("QUESTION: is what this function leaves out safe to leave out?"), "{second}");
    let cands = store.candidates(c.scan).unwrap();
    let found: Vec<(&str, Option<Verdict>)> = cands.iter().filter(|p| p.sources.iter().any(|s| s == "hunt:completeness")).map(|p| (p.function_name.as_str(), p.verdict())).collect();
    assert!(found.contains(&("cfg_same", Some(Verdict::Confirmed))) && found.contains(&("conn_reuse", Some(Verdict::Confirmed))), "{found:?}");

    // Run again: the question was asked twice and is not asked a third time.
    DiscoveryLayer::new().run(&c).await.unwrap();
    assert_eq!(asked(&llm).len(), 2);

    // With the variants pass off, nothing is asked again.
    let llm = Arc::new(AskedAgainMock { requests: Mutex::new(vec![]) });
    cfg.discovery.variants = 0;
    let c = ctx(&root, Arc::new(MemoryStore::new()), llm.clone(), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(!report.summary.contains("asked again") && asked(&llm).len() == 1, "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

/// A verifier that rejects everything on a guard it quotes, and a
/// second reader that finds the path the guard does not cover.
struct SecondLookMock {
    inner: Arc<RoutingMock>,
    overturns: bool,
}

#[async_trait]
impl LlmProvider for SecondLookMock {
    fn name(&self) -> &str {
        "second-look"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let tool_turns = req.messages.iter().filter(|m| m.role == Role::Tool).count();
        let mut resp = if system.contains("VERIFIER") {
            self.inner.requests.lock().unwrap().push(req);
            ChatResponse::calls(vec![ToolCall { id: "v".into(), name: "submit_verdict".into(), arguments: json!({"verdict": "rejected", "evidence": ["if (!ok(n)) return -1;"], "confidence": 0.9, "attacker_reachable": false, "api_misuse_only": false, "remaining_cases": [], "reasoning": "ok() bounds n before the copy"}) }])
        } else if system.contains("the argument with which a verifier REJECTED it") {
            self.inner.requests.lock().unwrap().push(req);
            let overturn = |quote: &str| json!({"outcome": "overturned", "reasoning": "ok() lets n == 64 through and the copy then fills buf to its last byte; the length field written after it is the next member", "evidence": [{"function": "ok", "quote": quote}], "path": ["main", "pkt_parse"], "trigger": "input"});
            match (self.overturns, tool_turns) {
                (_, 0) => ChatResponse::calls(vec![ToolCall { id: "s1".into(), name: "function_source".into(), arguments: json!({"name": "ok"}) }]),
                (false, _) => ChatResponse::calls(vec![ToolCall { id: "s2".into(), name: "submit_challenge".into(), arguments: json!({"outcome": "upheld", "reasoning": "ok() is the only caller-side guard and pkt_parse has one caller; the bound is inclusive and the buffer holds 64"}) }]),
                (true, 1) => ChatResponse::calls(vec![ToolCall { id: "s2".into(), name: "submit_challenge".into(), arguments: overturn("return n < 64;") }]),
                (true, _) => ChatResponse::calls(vec![ToolCall { id: "s3".into(), name: "submit_challenge".into(), arguments: overturn("return n <= 64;") }]),
            }
        } else {
            return self.inner.complete(req).await;
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// Plays investigations from a script: what a first asking submits,
/// what one that is told what is known submits, or prose and no
/// submission at all; a verifier that upholds whatever it is shown;
/// hunters that raise nothing.
struct ScriptedInvestigator {
    first: serde_json::Value,
    again: serde_json::Value,
    prose: bool,
    requests: Mutex<Vec<ChatRequest>>,
}

impl ScriptedInvestigator {
    fn finding(function: &str, title: &str, quote: &str) -> serde_json::Value {
        json!({"function": function, "title": title, "family": "logic", "cwe": "CWE-1023", "landmarks": "the return statement", "description": "a setting that changes what is verified is not consulted",
            "trigger": "input", "score": 0.7, "evidence": [{"function": function, "quote": quote}],
            "rule": [{"file": "docs/options.md", "quote": "the peer is verified against the given certificates and no others"}]})
    }
    fn new(first: Vec<serde_json::Value>, again: Vec<serde_json::Value>) -> Arc<Self> {
        Arc::new(Self { first: json!({"findings": first, "examined": "the fields the comparison reads"}), again: json!({"findings": again, "examined": "the other fields"}), prose: false, requests: Mutex::new(vec![]) })
    }
    fn asked(&self) -> usize {
        self.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("investigating ONE question"))).map(|r| r.messages[1].content.clone()).collect::<std::collections::BTreeSet<String>>().len()
    }
}

#[async_trait]
impl LlmProvider for ScriptedInvestigator {
    fn name(&self) -> &str {
        "scripted-investigator"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let task = req.messages.iter().find(|m| m.role == Role::User).map(|m| m.content.clone()).unwrap_or_default();
        let mut resp = if system.contains("investigating ONE question") {
            if self.prose {
                ChatResponse::text("I looked at the comparison and found nothing to report.")
            } else {
                let args = if task.contains("WHAT IS ALREADY KNOWN") { self.again.clone() } else { self.first.clone() };
                ChatResponse::calls(vec![ToolCall { id: "h".into(), name: "submit_findings".into(), arguments: args }])
            }
        } else if system.contains("VERIFIER") {
            ChatResponse::calls(vec![ToolCall { id: "v".into(), name: "submit_verdict".into(), arguments: json!({"verdict": "confirmed", "evidence": ["cfg_same: return a->port == b->port && a->verify == b->verify;"], "reachability_path": ["main", "conn_reuse", "cfg_same"], "confidence": 0.9, "attacker_reachable": true, "api_misuse_only": false,
                "rule": [{"file": "docs/options.md", "quote": "the peer is verified against the given certificates and no others"}], "reasoning": "the setting is never read"}) }])
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

fn investigation_config() -> Config {
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.history = false;
    cfg.discovery.rules = false;
    cfg.discovery.triage = false;
    cfg.discovery.challenges = 0;
    cfg.discovery.hunts = 1;
    cfg
}

/// A question that reports two fields of one comparison has reported
/// two defects, though their titles differ in a word: neither is folded
/// into the other, in one submission or when the second comes from
/// asking again beside a confirmed first.
#[tokio::test]
async fn two_findings_in_one_function_are_two_points() {
    let root = config_fixture();
    let line = "return a->port == b->port && a->verify == b->verify;";
    let ca = ScriptedInvestigator::finding("cfg_same", "two configurations that differ in ca_set are the same", line);
    let depth = ScriptedInvestigator::finding("cfg_same", "two configurations that differ in depth are the same", line);
    let titles = |store: &MemoryStore, scan: Uuid| {
        let mut t: Vec<(String, Option<Verdict>)> = store.candidates(scan).unwrap().into_iter().filter(|p| p.sources.iter().any(|s| s == "hunt:completeness")).map(|p| (p.title, p.verification.and_then(|v| v.verdict))).collect();
        t.sort();
        t
    };
    let both = vec![("two configurations that differ in ca_set are the same".to_string(), Some(Verdict::Confirmed)), ("two configurations that differ in depth are the same".to_string(), Some(Verdict::Confirmed))];

    // Asked again: the second finding lands beside the confirmed first.
    let (store, llm) = (Arc::new(MemoryStore::new()), ScriptedInvestigator::new(vec![ca.clone()], vec![depth.clone()]));
    let c = ctx(&root, store.clone(), llm.clone(), investigation_config());
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("asked again: 1 investigation(s) whose question had paid, 1 finding(s)") && report.summary.contains("verified 2: 2 confirmed"), "{}", report.summary);
    assert_eq!(titles(&store, c.scan), both);

    // One submission with both.
    let (store, llm) = (Arc::new(MemoryStore::new()), ScriptedInvestigator::new(vec![ca, depth], vec![]));
    let mut cfg = investigation_config();
    cfg.discovery.variants = 0;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("investigations: 1 run (1 completeness), 2 finding(s)") && report.summary.contains("verified 2: 2 confirmed"), "{}", report.summary);
    assert_eq!(titles(&store, c.scan), both);
    fs::remove_dir_all(&root).ok();
}

/// What is raised after the queue was verified still meets a verifier:
/// the queue leaves seats for it. And when no seat is left, nothing is
/// raised and nothing is marked as asked, so a later run with room does it.
#[tokio::test]
async fn points_raised_after_verification_have_seats() {
    let root = config_fixture();
    let line = "return a->port == b->port && a->verify == b->verify;";
    let ca = ScriptedInvestigator::finding("cfg_same", "two configurations that differ in ca_set are the same", line);
    let reuse = ScriptedInvestigator::finding("conn_reuse", "reuse is decided by the comparison alone, whatever depth says", "return cfg_same(want, have);");
    let verdicts = |store: &MemoryStore, scan: Uuid| store.candidates(scan).unwrap().iter().filter(|p| p.verification.is_some()).count();

    // A ceiling of two: one seat for the queue, one held for what follows.
    let (store, llm) = (Arc::new(MemoryStore::new()), ScriptedInvestigator::new(vec![ca.clone()], vec![reuse.clone()]));
    let mut cfg = investigation_config();
    cfg.discovery.max_points_verified = 2;
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone());
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("asked again: 1 investigation(s) whose question had paid, 1 finding(s)") && report.summary.contains("verified 2: 2 confirmed"), "{}", report.summary);
    assert!(report.summary.contains("verification ended because the ceiling of 2 verification(s) was reached") && !report.summary.contains("left without a verifier"), "{}", report.summary);
    assert_eq!(verdicts(&store, c.scan), 2);

    // A ceiling of one: the queue takes it, and nothing is asked again for no verifier to see.
    let (store, llm) = (Arc::new(MemoryStore::new()), ScriptedInvestigator::new(vec![ca.clone()], vec![reuse.clone()]));
    cfg.discovery.max_points_verified = 1;
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone());
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(!report.summary.contains("asked again") && report.summary.contains("verified 1: 1 confirmed"), "{}", report.summary);
    assert_eq!((llm.asked(), verdicts(&store, c.scan)), (1, 1));
    // The same scan run again with room: now the question is asked again, and what it finds is verified.
    cfg.discovery.max_points_verified = 3;
    let c2 = LayerContext { config: Arc::new(cfg.clone()), ..c.clone() };
    let report = DiscoveryLayer::new().run(&c2).await.unwrap();
    assert!(report.summary.contains("asked again: 1 investigation(s) whose question had paid, 1 finding(s)"), "{}", report.summary);
    assert_eq!((llm.asked(), verdicts(&store, c.scan)), (2, 2));

    // The token budget is the scan's: once it is spent, nothing more is raised for verification.
    let (store, llm) = (Arc::new(MemoryStore::new()), ScriptedInvestigator::new(vec![ca], vec![reuse]));
    cfg.discovery.max_points_verified = 60;
    cfg.discovery.verify_token_budget = 1;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(!report.summary.contains("asked again") && report.summary.contains("verified 1: 1 confirmed") && report.summary.contains("the verification budget of 0k tokens was spent"), "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

/// Plays hunters that raise four unlike points in every function, an
/// investigation that finds one thing and, asked again, another, and a
/// verifier that upholds everything but fails once on the provider when
/// it is shown the second finding.
struct OneFailureMock {
    failed: Mutex<bool>,
}

#[async_trait]
impl LlmProvider for OneFailureMock {
    fn name(&self) -> &str {
        "one-failure"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        let line = "return a->port == b->port && a->verify == b->verify;";
        let mut resp = if system.contains("investigating ONE question") {
            let finding = if user.contains("WHAT IS ALREADY KNOWN") { ScriptedInvestigator::finding("conn_reuse", "reuse is decided by the comparison alone, whatever depth says", "return cfg_same(want, have);") } else { ScriptedInvestigator::finding("cfg_same", "two configurations that differ in ca_set are the same", line) };
            ChatResponse::calls(vec![ToolCall { id: "h".into(), name: "submit_findings".into(), arguments: json!({"findings": [finding], "examined": "the fields the comparison reads"}) }])
        } else if system.contains("VERIFIER") {
            if user.contains("reuse is decided by the comparison alone") && !std::mem::replace(&mut *self.failed.lock().unwrap(), true) {
                return Err(ngnomes_core::error::Error::Provider("overloaded (scripted)".into()));
            }
            ChatResponse::calls(vec![ToolCall { id: "v".into(), name: "submit_verdict".into(), arguments: json!({"verdict": "confirmed", "evidence": [format!("cfg_same: {line}")], "reachability_path": ["main", "conn_reuse", "cfg_same"], "confidence": 0.9, "attacker_reachable": true, "api_misuse_only": false,
                "rule": [{"file": "docs/options.md", "quote": "the peer is verified against the given certificates and no others"}], "reasoning": "the setting is never read"}) }])
        } else if system.contains("vulnerability hunter screening") {
            // Four points per function with no word in common, here or in any other function, so that none is folded into another.
            let i = ["cfg_same", "conn_reuse", "cfg_set_ca", "main"].iter().position(|name| user.contains(&format!("Function: {name} "))).unwrap_or(9);
            let points: Vec<serde_json::Value> = (0..4)
                .map(|j| json!({"title": format!("qa{i}{j} zb{i}{j} xc{i}{j}"), "family": "", "cwe": format!("CWE-{}", [131, 415, 129, 682][j]), "landmarks": format!("wd{i}{j} ve{i}{j}"), "description": "a guess", "expected_signal": "asan", "severity": "low", "trigger": "input", "score": 0.5, "trigger_scaffold": "", "trigger_conditions": []}))
                .collect();
            ChatResponse::text(json!({"families": [], "points": points}).to_string())
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// One failed call among many answered ones is one failed call, in
/// whichever pass of the verification it falls: the model is not taken
/// to have stopped, and the seats held for what was raised after the
/// queue still go back to it.
#[tokio::test]
async fn a_lone_failure_after_the_queue_does_not_end_verification() {
    let root = config_fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = investigation_config();
    cfg.discovery.specialists = false;
    cfg.discovery.max_points_verified = 15;
    let c = ctx(&root, store.clone(), Arc::new(OneFailureMock { failed: Mutex::new(false) }), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("asked again: 1 investigation(s) whose question had paid, 1 finding(s)"), "{s}");
    // Twelve from the queue, the second finding's run fails, and the three seats held for it go back.
    assert!(s.contains("verified 15:") && s.contains("(1 failed on the model, left unverified)") && s.contains("verification ended because the ceiling of 15 verification(s) was reached"), "{s}");
    assert!(!s.contains("MODEL PASSES STOPPED"), "{s}");
    fs::remove_dir_all(&root).ok();
}

/// Plays hunters that raise scripted points per function, and fails
/// hard on one function while armed (as a scan's token cap does).
struct CutOffMock {
    points: std::collections::HashMap<&'static str, serde_json::Value>,
    stop_at: Mutex<Option<&'static str>>,
}

#[async_trait]
impl LlmProvider for CutOffMock {
    fn name(&self) -> &str {
        "cut-off"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        let mut resp = if system.contains("vulnerability hunter screening") {
            if let Some(name) = *self.stop_at.lock().unwrap() {
                if user.contains(&format!("Function: {name} ")) {
                    return Err(ngnomes_core::error::Error::Other("token budget exhausted (scripted)".into()));
                }
            }
            let points = self.points.iter().find(|(name, _)| user.contains(&format!("Function: {name} "))).map(|(_, p)| p.clone()).unwrap_or(json!([]));
            ChatResponse::text(json!({"families": [], "points": points}).to_string())
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// A resumed run folds what no run has folded, and nothing else. The
/// points a cut-off generation had stored are folded even when the
/// resumed run adds none; points an earlier run kept apart are not
/// compared with each other again when it does.
#[tokio::test]
async fn a_resumed_run_folds_only_what_is_still_raw() {
    let point = |title: &str, landmarks: &str, score: f32| json!({"title": title, "family": "logic", "cwe": "CWE-1023", "landmarks": landmarks, "description": "a guess", "expected_signal": "assertion", "severity": "low", "trigger": "input", "score": score, "trigger_scaffold": "", "trigger_conditions": []});
    let config = || {
        let mut cfg = investigation_config();
        cfg.discovery.hunts = 0;
        cfg.discovery.specialists = false;
        cfg.discovery.variants = 0;
        cfg.discovery.ensemble = 3;
        cfg.discovery.max_points_verified = 0;
        cfg
    };
    let two = json!([point("ca_set left out of what decides reuse", "the two comparisons", 0.9), point("depth ignored when matching configurations", "the equality chain", 0.8)]);

    // Generation is cut off after cfg_same: three runs of the generalist have stored the same two points.
    let root = config_fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(CutOffMock { points: [("cfg_same", two.clone())].into(), stop_at: Mutex::new(Some("main")) });
    let c = ctx(&root, store.clone(), llm.clone(), config());
    assert!(DiscoveryLayer::new().run(&c).await.is_err(), "generation was meant to be cut off");
    assert_eq!(store.candidates(c.scan).unwrap().len(), 6, "raw points, as stored function by function");
    // Resumed: the function that was left yields nothing, and the raw points are folded all the same.
    *llm.stop_at.lock().unwrap() = None;
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("deduped: 2"), "{}", report.summary);
    assert_eq!(store.candidates(c.scan).unwrap().len(), 2);
    fs::remove_dir_all(&root).ok();

    // An earlier run kept two points apart that read alike; a resumed run that hunts one more function leaves them two.
    let root = config_fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(CutOffMock { points: [("cfg_same", json!([point("ca_set left out of what decides reuse", "the two comparisons", 0.9)])), ("cfg_set_ca", json!([point("the setter accepts any value", "the assignment", 0.5)]))].into(), stop_at: Mutex::new(Some("cfg_set_ca")) });
    let mut cfg = config();
    cfg.discovery.ensemble = 1;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    assert!(DiscoveryLayer::new().run(&c).await.is_err());
    let mut kept = store.candidates(c.scan).unwrap();
    assert_eq!(kept.len(), 1, "{:?}", kept.iter().map(|p| &p.title).collect::<Vec<_>>());
    let mut alike = kept[0].clone();
    alike.id = Uuid::new_v4();
    alike.title = "ca_set left out of what decides reuse of a connection".into();
    kept.push(alike);
    kept.iter_mut().for_each(|p| p.priority = 50);
    store.replace_candidates(c.scan, kept).unwrap();
    *llm.stop_at.lock().unwrap() = None;
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    let titles: Vec<String> = store.candidates(c.scan).unwrap().into_iter().map(|p| p.title).collect();
    assert_eq!(titles.len(), 3, "{} / {titles:?}", report.summary);
    assert!(titles.iter().any(|t| t == "the setter accepts any value") && titles.iter().filter(|t| t.starts_with("ca_set left out")).count() == 2, "{titles:?}");
    fs::remove_dir_all(&root).ok();
}

/// Plays hunters that raise a point in every function they read, and
/// investigations that never find anything.
struct DryMock {
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for DryMock {
    fn name(&self) -> &str {
        "dry"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let mut resp = if system.contains("investigating ONE question") {
            ChatResponse::calls(vec![ToolCall { id: "h".into(), name: "submit_findings".into(), arguments: json!({"findings": [], "examined": "everything the question asks about"}) }])
        } else if system.contains("vulnerability hunter screening") {
            ChatResponse::text(json!({"families": ["logic"], "points": [{"title": "a setting that should bear on this is not consulted", "family": "logic", "cwe": "CWE-863", "landmarks": "the whole body", "description": "a guess", "expected_signal": "assertion", "severity": "low", "trigger": "input", "score": 0.4, "trigger_scaffold": "", "trigger_conditions": []}]}).to_string())
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// Investigations are taken best first, so a run of them that report
/// nothing ends the rest: the allowance is a ceiling, not a quota.
#[tokio::test]
async fn investigations_end_when_they_stop_finding_anything() {
    let root = config_fixture();
    let run = |limit: usize| {
        let root = root.clone();
        async move {
            let llm = Arc::new(DryMock { requests: Mutex::new(vec![]) });
            let mut cfg = investigation_config();
            cfg.discovery.hunts = 4;
            cfg.discovery.hunt_dry_limit = limit;
            cfg.discovery.max_points_verified = 0;
            let c = ctx(&root, Arc::new(MemoryStore::new()), llm.clone(), cfg);
            let report = DiscoveryLayer::new().run(&c).await.unwrap();
            let asked = llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("investigating ONE question"))).count();
            (report.summary, asked)
        }
    };
    // Every function drew a point, so there are at least four places to start.
    let (all, asked) = run(0).await;
    assert!(asked == 4 && all.contains("investigations: 4 run") && !all.contains("not started"), "{all}");
    let (some, asked) = run(2).await;
    assert_eq!(asked, 2, "{some}");
    assert!(some.contains("investigations: 2 run") && some.contains("2 not started, the ones before them having found nothing"), "{some}");
    fs::remove_dir_all(&root).ok();
}

/// An investigation that ends without submitting is finished all the
/// same, each under its own mark: a resumed scan asks none of them again.
#[tokio::test]
async fn an_investigation_that_ends_without_submitting_is_not_asked_again() {
    let root = config_fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(ScriptedInvestigator { first: json!({}), again: json!({}), prose: true, requests: Mutex::new(vec![]) });
    let mut cfg = investigation_config();
    cfg.discovery.hunts = 2;
    cfg.discovery.max_points_verified = 0;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("investigations: 2 run (2 completeness), 0 finding(s), 2 ended without submitting"), "{}", report.summary);
    let investigations = |llm: &ScriptedInvestigator| llm.requests.lock().unwrap().iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains("investigating ONE question"))).count();
    let before = investigations(&llm);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("investigations: 0 run (), 0 finding(s), 2 finished by an earlier run"), "{}", report.summary);
    assert_eq!(investigations(&llm), before);
    fs::remove_dir_all(&root).ok();
}

/// A rejection ends a point, so the ones with the most at stake are read
/// again by an agent that is given the argument and asked to break it.
/// It overturns only with lines code finds in the functions it names,
/// and what it overturns is plausible, not confirmed.
#[tokio::test]
async fn a_rejection_with_much_at_stake_gets_a_second_look() {
    let root = fixture();
    let second_looks = |llm: &RoutingMock| llm.count("the argument with which a verifier REJECTED it");
    for overturns in [true, false] {
        let store = Arc::new(MemoryStore::new());
        let inner = RoutingMock::new();
        let mut cfg = Config::default();
        cfg.pipeline.max_parallel_agents = 1;
        cfg.discovery.triage = false;
        let c = ctx(&root, store.clone(), Arc::new(SecondLookMock { inner: inner.clone(), overturns }), cfg);
        let report = DiscoveryLayer::new().run(&c).await.unwrap();
        let s = &report.summary;
        assert!(s.contains("verified 2: 0 confirmed, 0 plausible, 2 rejected"), "{s}");
        assert!(s.contains(&format!("second look at 1 rejection(s): {} overturned", u8::from(overturns))), "{s}");

        let cands = store.candidates(c.scan).unwrap();
        let overflow = cands.iter().find(|p| p.family == CweFamily::Spatial).unwrap();
        let null = cands.iter().find(|p| p.family == CweFamily::Pointer).unwrap();
        // The copy that input reaches was looked at again; the NULL an application would have to pass was not.
        assert!(null.verification.as_ref().unwrap().challenge.is_none() && null.verdict() == Some(Verdict::Rejected));
        let v = overflow.verification.as_ref().unwrap();
        let ch = v.challenge.as_ref().expect("looked at again");
        if overturns {
            assert_eq!(overflow.verdict(), Some(Verdict::Plausible), "two readers disagree: reproduction decides");
            assert!(ch.overturned && ch.rejected_because == "ok() bounds n before the copy" && v.evidence == vec!["ok: return n <= 64;".to_string()], "{v:?}");
            assert!(v.attacker_reachable && overflow.priority > 0);
            let refused = inner.requests.lock().unwrap().iter().flat_map(|r| r.messages.iter().filter(|m| m.role == Role::Tool).map(|m| m.content.clone()).collect::<Vec<_>>()).any(|t| t.contains("`return n < 64;` is not a passage of `ok`"));
            assert!(refused, "a line that is not in the function overturns nothing");
        } else {
            assert_eq!(overflow.verdict(), Some(Verdict::Rejected));
            assert!(!ch.overturned && ch.reasoning.contains("the bound is inclusive") && overflow.priority == 0);
        }
        // A rejection is looked at again once.
        let before = second_looks(&inner);
        DiscoveryLayer::new().run(&c).await.unwrap();
        assert_eq!(second_looks(&inner), before);
    }
    // Switched off, no rejection is read twice.
    let inner = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.challenges = 0;
    let c = ctx(&root, Arc::new(MemoryStore::new()), Arc::new(SecondLookMock { inner: inner.clone(), overturns: true }), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(!report.summary.contains("second look") && second_looks(&inner) == 0, "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

/// Generalises a confirmed defect and finds its sibling in the helper
/// the defect hangs on; every other call goes to the routing mock.
struct VariantMock {
    inner: Arc<RoutingMock>,
}

#[async_trait]
impl LlmProvider for VariantMock {
    fn name(&self) -> &str {
        "variant"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        let text = if system.contains("generalise it, so that the same mistake can be looked for") {
            json!({"flaw": "a length is accepted up to and including the capacity of the buffer it is then copied into", "anchors": ["ok()", "memcpy", "not_in_the_tree"]})
        } else if system.contains("A verifier confirmed the defects below in this project") {
            let id = user.split("--- pattern ").nth(1).and_then(|p| p.split_whitespace().next()).unwrap_or("").to_string();
            if user.contains("Function: ok ") {
                json!({"points": [{"pattern": id, "title": "the bound admits a length equal to the capacity", "family": "", "cwe": "CWE-193", "landmarks": "the comparison in the return statement", "description": "n <= 64 lets 64 through for every caller, not only the one already confirmed", "expected_signal": "asan", "severity": "medium", "trigger": "input", "score": 0.5, "trigger_scaffold": "", "trigger_conditions": []}]})
            } else {
                json!({"points": []})
            }
        } else {
            return self.inner.complete(req).await;
        };
        self.inner.requests.lock().unwrap().push(req);
        let mut resp = ChatResponse::text(text.to_string());
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// A mistake is seldom made once. A point the verifier confirmed is
/// generalised, code picks the functions that use what it hangs on, and
/// each is hunted for the same mistake; what is found is triaged and
/// verified like any other point, and a confirmed point is a seed once.
#[tokio::test]
async fn variants_of_a_confirmed_point_are_hunted_where_its_anchors_are_used() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let inner = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.triage = false;
    cfg.discovery.challenges = 0;
    let c = ctx(&root, store.clone(), Arc::new(VariantMock { inner: inner.clone() }), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("variants: 1 confirmed defect(s) generalised, 2 function(s) hunted for their siblings, 1 point(s)"), "{s}");
    assert!(s.contains("verified 3: 2 confirmed, 0 plausible, 1 rejected"), "the sibling was verified in a second pass: {s}");

    let cands = store.candidates(c.scan).unwrap();
    let seed = cands.iter().find(|p| p.function_name == "pkt_parse" && p.verdict() == Some(Verdict::Confirmed)).unwrap();
    let sibling = cands.iter().find(|p| p.function_name == "ok").expect("the sibling in the helper");
    assert_eq!(sibling.sources, vec![format!("variant:{}", &seed.id.to_string()[..8])]);
    assert_eq!((sibling.family, sibling.verdict()), (CweFamily::Spatial, Some(Verdict::Confirmed)), "the seed's family where the hunter gave none");
    // The hunter was shown the confirmed defect, its lines and the function to look in.
    let shown = inner.requests.lock().unwrap().iter().find(|r| r.messages.iter().any(|m| m.content.contains("A verifier confirmed the defects below")) && r.messages.iter().any(|m| m.content.contains("Function: ok "))).unwrap().messages.last().unwrap().content.clone();
    assert!(shown.contains("=== defects confirmed in this project by this scan ===") && shown.contains("what is wrong, in general: a length is accepted up to and including the capacity") && shown.contains("in: pkt_parse"), "{shown}");
    // Only the anchors the facts know were kept: `ok` selects the helper, nothing selects on a name that is not in the tree.
    let generalised = |llm: &RoutingMock| llm.count("generalise it, so that the same mistake can be looked for");
    assert_eq!(generalised(&inner), 1, "the rejected point and the low-stake ones are no seeds");

    // Run again: the seed was hunted, the sibling is a variant and no seed itself.
    DiscoveryLayer::new().run(&c).await.unwrap();
    assert_eq!(generalised(&inner), 1);
    assert_eq!(store.candidates(c.scan).unwrap().iter().filter(|p| p.sources.iter().any(|s| s.starts_with("variant:"))).count(), 1);

    // Switched off: nothing is generalised.
    let inner = RoutingMock::new();
    let mut cfg = Config::default();
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.variants = 0;
    let c = ctx(&root, Arc::new(MemoryStore::new()), Arc::new(VariantMock { inner: inner.clone() }), cfg);
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(!report.summary.contains("variants:") && generalised(&inner) == 0, "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

/// A client that dispatches on the kind of a peer's reply: the first arm
/// checks which way this side asked to go before it starts, the arms for
/// the replies that each imply a direction do not.
fn dispatch_fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-arms-{}", Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/client.h", "struct request { int sending; };\nstruct session { struct request req; int state; };\nint session_reply(struct session *s, int reply);\n"),
        ("src/client.c", "#include \"client.h\"\nstatic int start_send(struct session *s) { s->state = 1; return 0; }\nstatic int start_receive(struct session *s) { s->state = 2; return 0; }\nint session_reply(struct session *s, int reply)\n{\n  switch(reply) {\n  case 1:\n    if(s->req.sending)\n      return start_send(s);\n    return start_receive(s);\n  case 2:\n    return start_send(s);\n  case 3:\n    return start_receive(s);\n  }\n  return -1;\n}\n"),
        ("src/main.c", "#include \"client.h\"\nint main(void) { struct session s = {0}; return session_reply(&s, 2); }\n"),
    ];
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    root
}

/// The text shown as the tested line of the first arm difference in a
/// prompt: `(line N: `quote`)`.
fn shown_test(prompt: &str) -> Option<String> {
    let after = prompt.split_once("under a test of `")?.1;
    let quote = after.split_once(": `")?.1;
    Some(quote.split_once("`)")?.0.to_string())
}

/// Plays every reader of the dispatching function: the generalist raises
/// a decision there, the triage lets it stand, an investigation reports
/// it with the tested line as evidence and as the rule, and the verifier
/// confirms it on that line. Every quote is copied from the prompt.
struct ArmsMock {
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl LlmProvider for ArmsMock {
    fn name(&self) -> &str {
        "arms"
    }
    fn default_model(&self) -> &str {
        "mock"
    }
    async fn complete(&self, req: ChatRequest) -> ngnomes_core::error::Result<ChatResponse> {
        self.requests.lock().unwrap().push(req.clone());
        let system = req.messages.iter().find(|m| m.role == Role::System).map(|m| m.content.clone()).unwrap_or_default();
        let user = req.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        // Nothing shown, nothing quoted: the readers of the run without the lines find nothing to stand on.
        let shown = shown_test(&user);
        let test = shown.clone().unwrap_or_default();
        let tools = req.messages.iter().filter(|m| m.role == Role::Tool).count();
        let mut resp = if system.contains("investigating ONE question") && shown.is_none() {
            ChatResponse::calls(vec![ToolCall { id: "h".into(), name: "submit_findings".into(), arguments: json!({"findings": [], "examined": "the arms of the switch"}) }])
        } else if system.contains("VERIFIER") && tools > 0 && shown.is_none() {
            ChatResponse::calls(vec![ToolCall { id: "v2".into(), name: "submit_verdict".into(), arguments: json!({"verdict": "plausible", "evidence": ["case 2: return start_send(s);"], "reachability_path": ["main", "session_reply"], "severity": "medium", "confidence": 0.5, "attacker_reachable": true, "api_misuse_only": false, "reasoning": "no rule found"}) }])
        } else if system.contains("investigating ONE question") {
            ChatResponse::calls(vec![ToolCall {
                id: "h".into(),
                name: "submit_findings".into(),
                arguments: json!({"findings": [{
                    "function": "session_reply", "title": "a reply of the second kind starts sending whatever this side asked for", "family": "logic", "cwe": "CWE-841",
                    "landmarks": "case 2 of the switch on the reply", "description": "the first arm tests the direction this side asked for before it starts sending; the second starts on the peer's word alone",
                    "trigger": "input", "score": 0.7, "expected_signal": "assertion", "severity": "medium",
                    "evidence": [{"function": "session_reply", "quote": test}, {"function": "session_reply", "quote": "case 2: return start_send(s);"}],
                    "rule": [{"file": "src/client.c", "quote": test}]}],
                    "examined": "the arms of the switch"}),
            }])
        } else if system.contains("VERIFIER") {
            if tools == 0 {
                ChatResponse::calls(vec![ToolCall { id: "v1".into(), name: "function_source".into(), arguments: json!({"name": "session_reply"}) }])
            } else {
                ChatResponse::calls(vec![ToolCall {
                    id: "v2".into(),
                    name: "submit_verdict".into(),
                    arguments: json!({"verdict": "confirmed", "evidence": ["case 2: return start_send(s);"], "rule": [{"file": "src/client.c", "quote": test}], "reachability_path": ["main", "session_reply"], "severity": "medium", "confidence": 0.8, "attacker_reachable": true, "api_misuse_only": false, "remaining_cases": [], "reasoning": "the sibling arm tests the direction"}),
                }])
            }
        } else if system.contains("You triage suspicious points") {
            ChatResponse::text(json!({"points": [{"n": 1, "stands": true, "likelihood": 0.7, "trigger": "input", "reason": "the second arm does not test the direction"}]}).to_string())
        } else if system.contains("vulnerability hunter screening") && user.contains("Function: session_reply ") {
            ChatResponse::text(json!({"families": ["logic"], "points": [{"title": "the second kind of reply starts sending without the test the first arm makes", "family": "logic", "cwe": "CWE-841", "landmarks": "case 2 of the switch on the reply", "description": "a peer that answers with the second kind decides the direction", "expected_signal": "assertion", "severity": "medium", "trigger": "input", "score": 0.6, "trigger_scaffold": "", "trigger_conditions": []}]}).to_string())
        } else {
            ChatResponse::text(json!({"families": [], "points": [], "roles": [], "rules": []}).to_string())
        };
        resp.usage = Usage { prompt_tokens: 100, completion_tokens: 20, cached_tokens: 0 };
        resp.model = "mock".into();
        Ok(resp)
    }
}

/// The facts' arm differences are shown wherever the function is read:
/// by the per-function passes, the triage, the verifier of a point there
/// and an investigation that starts there. The tested line is shown as
/// the function has it, and a finding or a verdict that quotes it as the
/// code that enforces the rule on a sibling path stands on it. Off, as by
/// default until a bench run shows the lines help, no prompt shows them.
#[tokio::test]
async fn every_reader_of_a_dispatch_is_shown_its_arm_differences() {
    let root = dispatch_fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(ArmsMock { requests: Mutex::new(vec![]) });
    let mut cfg = Config::default();
    assert!(!cfg.discovery.arm_differences, "off by default: a run turns them on");
    cfg.discovery.arm_differences = true;
    cfg.pipeline.max_parallel_agents = 1;
    cfg.discovery.history = false;
    cfg.discovery.rules = false;
    cfg.discovery.variants = 0;
    cfg.discovery.challenges = 0;
    cfg.discovery.hunts = 1;
    let c = ctx(&root, store.clone(), llm.clone(), cfg.clone());
    let report = DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("investigations: 1 run"), "{}", report.summary);

    // The tested line's text is shown once, with the first line that tests it.
    let lines = "  `start_receive` is called in `case 1` under a test of `request.sending` (line 8: `if(s->req.sending)`) and in `case 3` (line 14) without one\n  `start_send` is called in `case 1` under a test of `request.sending` (line 8) and in `case 2` (line 12) without one\n";
    let requests = llm.requests.lock().unwrap().clone();
    // What each reader was given about the function: the prompt of a pass over it, of its point, of an investigation starting there.
    let shown_to = |what: &str, about: &str| requests.iter().filter(|r| r.messages.iter().any(|m| m.role == Role::System && m.content.contains(what))).map(|r| r.messages.iter().filter(|m| m.role == Role::User).map(|m| m.content.clone()).collect::<String>()).filter(|u| u.contains(about)).collect::<Vec<_>>();
    for (reader, about) in [("vulnerability hunter screening", "Function: session_reply "), ("You triage suspicious points", "Function: session_reply "), ("VERIFIER", "function: session_reply ("), ("investigating ONE question", "=== session_reply (")] {
        let prompts = shown_to(reader, about);
        assert!(!prompts.is_empty(), "{reader} read the function");
        for p in &prompts {
            assert!(p.contains(&format!("{}:\n{lines}", ngnomes_discovery::prompts::ARM_DIFFERENCES_HEADING)), "{reader}: {p}");
        }
    }
    assert!(shown_to("VERIFIER", "function: session_reply (").iter().chain(&shown_to("investigating ONE question", "=== session_reply (")).all(|p| p.contains("In `session_reply`, calls one arm of a dispatch")));
    // A function without a dispatch shows nothing of the kind.
    assert!(requests.iter().filter(|r| r.messages.iter().any(|m| m.role == Role::User && m.content.contains("Function: main "))).all(|r| r.messages.iter().all(|m| !m.content.contains("calls one arm of a dispatch"))));

    // The finding stands on the tested line, takes the place of the guess it restates, and is confirmed on that line.
    let cands = store.candidates(c.scan).unwrap();
    assert_eq!(cands.len(), 1, "{:?}", cands.iter().map(|p| (&p.title, &p.sources)).collect::<Vec<_>>());
    let finding = &cands[0];
    assert_eq!(finding.sources, vec!["hunt:decision".to_string(), "generalist".to_string()]);
    assert!(finding.description.contains("Evidence (session_reply): if(s->req.sending)") && finding.description.contains("Rule (src/client.c): \"if(s->req.sending)\""), "{}", finding.description);
    assert_eq!(finding.verdict(), Some(Verdict::Confirmed), "a logic point confirmed on the tested line keeps its verdict");
    assert_eq!(finding.verification.as_ref().unwrap().rule, vec![ngnomes_core::domain::ContractQuote { file: "src/client.c".into(), quote: "if(s->req.sending)".into() }]);

    // Off, as by default: none of the readers is shown the lines.
    let llm = Arc::new(ArmsMock { requests: Mutex::new(vec![]) });
    cfg.discovery.arm_differences = Config::default().discovery.arm_differences;
    let c = ctx(&root, Arc::new(MemoryStore::new()), llm.clone(), cfg);
    DiscoveryLayer::new().run(&c).await.unwrap();
    assert!(llm.requests.lock().unwrap().iter().all(|r| r.messages.iter().all(|m| !m.content.contains("calls one arm of a dispatch"))));
    fs::remove_dir_all(&root).ok();
}
