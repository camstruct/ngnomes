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
            let mut verdict = json!({"verdict": "rejected", "evidence": ["return a->opts == b->opts;"], "confidence": 0.9, "attacker_reachable": false, "api_misuse_only": false,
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
        {"n": 2, "stands": true, "likelihood": 0.8, "reason": "nothing checks p"}]});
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
