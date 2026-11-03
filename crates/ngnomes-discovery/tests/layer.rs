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
    let scope = scope(root);
    let inv = inventory::resolve(&scope).unwrap();
    store.put_inventory(scan, inv.clone()).unwrap();
    let facts = extract(root, &inv, &FactsOptions::default()).unwrap();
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
                    assumes_of_callees: vec![],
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
                        "reasoning": "traced"
                    }),
                }])
            }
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
                    {"title": "overflow of p->buf in memcpy", "family": "spatial", "cwe": "CWE-787", "landmarks": "memcpy into p->buf after the ok(n) check", "description": "...", "expected_signal": "asan", "severity": "medium", "score": 0.5, "trigger_scaffold": "", "trigger_conditions": []},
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

    // Specialists ran only for flagged families: pkt_parse has memcpy (spatial) + generalist flags (pointer);
    // pkt_new has malloc → temporal/resource; others none.
    let specialists = llm.count("specialist in");
    assert!((2..=8).contains(&specialists), "{specialists}");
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
