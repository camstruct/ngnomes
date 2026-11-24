//! Layer 2 end to end on a fixture project with a scripted model.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ngnomes_context::ContextLayer;
use ngnomes_core::config::{Annotate, Config};
use ngnomes_core::domain::{EdgeSource, RoleKind, RoleSource};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_llm::{ChatResponse, LlmProvider, MockProvider, UnavailableProvider, Usage};
use ngnomes_orchestrator::{inventory, Layer, LayerContext};
use ngnomes_sandbox::{ScriptedProvider, ScriptedSandbox};
use ngnomes_store::{MemoryStore, Store};
use serde_json::json;
use uuid::Uuid;

fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(format!("ngnomes-ctx-{}", Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/pkt.h", "struct pkt; typedef struct pkt pkt_t;\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n);\npkt_t *pkt_new(void);\n"),
        ("src/pkt_internal.h", "struct pkt { unsigned char buf[64]; unsigned len; };\n"),
        ("src/pkt.c", "#include <string.h>\n#include <stdlib.h>\n#include \"pkt.h\"\n#include \"pkt_internal.h\"\nstatic int ok(unsigned n) { return n <= 64; }\npkt_t *pkt_new(void) { pkt_t *p = malloc(sizeof *p); p->len = 0; return p; }\nint pkt_parse(pkt_t *p, const unsigned char *d, unsigned n) { if (!ok(n)) return -1; memcpy(p->buf, d, n); p->len = n; return 0; }\n"),
        ("src/unused.c", "static int lonely(void) { return 1; }\nint orphan(void) { return lonely(); }\n"),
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

fn ctx(root: &Path, store: Arc<MemoryStore>, llm: Arc<dyn LlmProvider>, config: Config) -> LayerContext {
    let sandboxes = Arc::new(ScriptedProvider::new(Arc::new(ScriptedSandbox::new())));
    let mut c = LayerContext::new(Uuid::new_v4(), scope(root), Arc::new(config), store.clone(), llm, sandboxes);
    c.operator_hints = Some("entry: orphan".into());
    store.put_inventory(c.scan, inventory::resolve(&c.scope).unwrap()).unwrap();
    c
}

fn with_usage(content: serde_json::Value) -> ChatResponse {
    ChatResponse { model: "mock".into(), content: content.to_string(), usage: Usage { prompt_tokens: 50, completion_tokens: 10, cached_tokens: 0 }, tool_calls: vec![] }
}

/// A model that answers every pass with plausible JSON, keyed on the system prompt.
fn scripted_model() -> Arc<MockProvider> {
    let m = MockProvider::new();
    // Order of calls is not deterministic across the pool, so the mock must
    // answer by request content; MockProvider is FIFO, so we instead make one
    // universal answer that satisfies every schema.
    m.push_response(with_usage(json!({
        "summary": "Parses packets into a fixed buffer.",
        "untrusted_inputs": ["pkt_parse(d, n)"],
        "fixed_size_buffers": ["pkt.buf[64]"],
        "nullable": ["p"],
        "calls": ["memcpy", "totally_made_up_fn"],
        "lifespan_notes": ["pkt is malloc'd in pkt_new"],
        "invariants": ["len <= 64"],
        "conventions": ["returns -1 on error"],
        "functions": [{"name": "pkt_parse", "summary": "copies d into buf"}],
        "subsystems": [{"name": "packet parsing", "description": "parses packets", "entry_functions": ["pkt_parse"], "core_functions": ["ok", "orphan"], "paths": ["src"], "risk_level": "high", "risk_reason": "untrusted input into fixed buffer"}],
        "purpose": "copies input into the packet buffer",
        "inputs": [{"name": "d", "trust": "untrusted", "note": "caller data"}],
        "size_relations": ["n must be <= 64; checked via ok(n)"],
        "null_assumptions": ["p non-NULL, unchecked"],
        "ownership": ["p owned by caller"],
        "side_effects": ["writes p->buf, p->len"],
        "error_paths": ["returns -1 if n > 64"],
        "assumes_of_callees": [{"callee": "ok", "assumption": "ok(n) rejects n > 64"}, {"callee": "nonexistent", "assumption": "x"}],
        "risk_notes": ["memcpy length comes from n"],
        "off_path_mutators": ["pkt_new sets len"],
        "race_prone_fields": ["buf/len"],
        "roles": [{"name": "pkt_new", "role": "allocator", "may_return_null": true, "note": "a new packet"}, {"name": "pkt_parse", "role": "deallocator", "param": "p"}],
        "notes": "n/a"
    })));
    Arc::new(m)
}

#[tokio::test]
async fn full_layer_with_a_model_then_cached_rescan() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = scripted_model();
    let c = ctx(&root, store.clone(), llm.clone(), Config::default());

    let report = ContextLayer::new().run(&c).await.unwrap();
    let s = &report.summary;
    assert!(s.contains("facts: 6 functions (4 entry, 6 reachable)"), "{s}");
    // Every file's briefing lists `totally_made_up_fn`; four of five also list
    // `memcpy`, which only pkt.c really calls.
    assert!(s.contains("briefings: 5 (0 cached, 9 discrepancies)"), "{s}");
    assert!(s.contains("subsystems: 1"), "{s}");
    assert!(s.contains("function units: 6 of 6 selected (0 cached)"), "{s}");
    assert!(s.contains("objects: 1 stored, 1 narrated"), "{s}");
    assert!(s.contains("edges:"), "{s}");
    assert!(!s.contains("SKIPPED"), "{s}");

    // Facts in the store, with the operator's hint applied.
    let fns = store.functions(c.scan).unwrap();
    assert_eq!(fns.len(), 6);
    assert_eq!(fns.iter().filter(|f| f.entry.is_some()).count(), 4, "pkt_parse, pkt_new (public), main, orphan (hint)");
    assert!(fns.iter().find(|f| f.name == "lonely").unwrap().reachable, "hint made orphan an entry so lonely is reachable");
    assert_eq!(store.types(c.scan).unwrap().len(), 1);
    let typedefs = store.typedefs(c.scan).unwrap().expect("recorded");
    assert_eq!(typedefs.iter().map(|t| (t.name.as_str(), t.target.as_str())).collect::<Vec<_>>(), vec![("pkt_t", "struct pkt")]);

    // Briefings carry discrepancies for calls the facts do not have.
    let units = store.units(c.scan).unwrap();
    assert_eq!(units.len(), 5);
    assert!(units.iter().all(|u| u.discrepancies.iter().any(|d| d.contains("totally_made_up_fn"))), "{:?}", units[0].discrepancies);
    assert!(units.iter().all(|u| !u.file_hash.is_empty()));

    // Function units for every reachable function, and semantic edges from assumptions.
    let fus = store.function_units(c.scan).unwrap();
    assert_eq!(fus.len(), 6);
    assert_eq!(fus[0].inputs[0].trust, ngnomes_core::domain::Trust::Untrusted);
    let edges = store.edges(c.scan).unwrap();
    let semantic: Vec<_> = edges.iter().filter(|e| e.source == EdgeSource::Model).collect();
    assert!(!semantic.is_empty());
    assert!(semantic.iter().all(|e| e.kind == "assumes"));
    let static_kinds: std::collections::BTreeSet<_> = edges.iter().filter(|e| e.source == EdgeSource::Static).map(|e| e.kind.as_str()).collect();
    assert!(static_kinds.contains("call") && static_kinds.contains("mutates"), "{static_kinds:?}");

    // Object narrative and subsystem.
    let objs = store.objects(c.scan).unwrap();
    assert_eq!(objs[0].type_name, "pkt");
    assert_eq!(objs[0].narrative.as_ref().unwrap().race_prone_fields, vec!["buf/len"]);
    assert_eq!(store.subsystems(c.scan).unwrap()[0].name, "packet parsing");

    // API roles: malloc by its name; pkt_new proposed by the model and
    // kept because it returns a pointer and reaches malloc. The claim
    // about pkt_parse, which was never asked about, goes nowhere.
    assert!(s.contains("api roles: 1 by name, 1 of 1 project function(s) (1 allocate, 0 release, 0 clear; 0 cached, 0 refused by the facts)"), "{s}");
    let roles = store.api_roles(c.scan).unwrap();
    assert_eq!(roles.iter().map(|r| (r.name.as_str(), r.kind, r.source)).collect::<Vec<_>>(), vec![("malloc", RoleKind::Allocator, RoleSource::Name), ("pkt_new", RoleKind::Allocator, RoleSource::Model)]);
    assert!(roles[1].may_return_null && roles[1].function.is_some());

    // Tokens were accounted: 5 briefings + 1 subsystems + 6 units + 1 object + 1 roles batch.
    let used = c.tokens_used();
    assert_eq!(used.calls, 14, "{used:?}");
    assert_eq!(used.total(), 14 * 60);
    assert_eq!(report.agent_tasks, 14);

    // ---- Second scan of the same tree: briefings and units come from cache.
    let before = llm.call_count();
    let c2 = ctx(&root, store.clone(), llm.clone(), Config::default());
    let r2 = ContextLayer::new().run(&c2).await.unwrap();
    assert!(r2.summary.contains("briefings: 5 (5 cached"), "{}", r2.summary);
    assert!(r2.summary.contains("function units: 6 of 6 selected (6 cached)"), "{}", r2.summary);
    assert_eq!(llm.call_count() - before, 2, "only subsystems and the object narrative are re-asked");
    assert!(r2.summary.contains("1 of 1 project function(s) (1 allocate, 0 release, 0 clear; 1 cached"), "{}", r2.summary);

    // ---- Edit one function: only it is re-annotated.
    fs::write(root.join("src/unused.c"), "static int lonely(void) { return 2; }\nint orphan(void) { return lonely(); }\n").unwrap();
    let before = llm.call_count();
    let c3 = ctx(&root, store.clone(), llm.clone(), Config::default());
    let r3 = ContextLayer::new().run(&c3).await.unwrap();
    assert!(r3.summary.contains("briefings: 5 (4 cached"), "{}", r3.summary);
    assert!(r3.summary.contains("function units: 6 of 6 selected (5 cached)"), "{}", r3.summary);
    assert_eq!(llm.call_count() - before, 4, "1 briefing + 1 unit (lonely) + subsystems + object");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn a_scan_can_be_narrowed_to_named_functions() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = scripted_model();
    let mut cfg = Config::default();
    cfg.context.only_functions = vec!["lonely".into(), "no_such_function".into()];
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let report = ContextLayer::new().run(&c).await.unwrap();
    assert!(report.summary.contains("facts: 6 functions"), "the facts still cover the tree: {}", report.summary);
    assert!(report.summary.contains("function units: 1 of 1 selected"), "{}", report.summary);
    assert_eq!(store.function_units(c.scan).unwrap().iter().map(|u| u.name.as_str()).collect::<Vec<_>>(), vec!["lonely"]);
    // `lonely` touches no struct, so no object narrative would ever be read: none is written.
    assert!(report.summary.contains("objects: 1 stored, 0 narrated"), "{}", report.summary);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn without_a_model_the_layer_still_delivers_facts() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let c = ctx(&root, store.clone(), Arc::new(UnavailableProvider::new("no key")), Config::default());
    let report = ContextLayer::new().run(&c).await.unwrap();
    assert!(report.summary.starts_with("facts: 6 functions"), "{}", report.summary);
    assert!(report.summary.contains("MODEL PASSES SKIPPED: LLM provider unavailable"), "{}", report.summary);
    assert!(report.summary.contains("objects: 1 stored, 0 narrated"), "{}", report.summary);
    assert_eq!(store.units(c.scan).unwrap().len(), 0);
    assert!(store.edges(c.scan).unwrap().iter().all(|e| e.source == EdgeSource::Static));
    assert_eq!(c.tokens_used().calls, 0);

    // A re-run of the layer on the same scan (a resume) replaces its output
    // and reproduces the same function ids, so nothing that refers to a
    // function is left pointing at a stale generation.
    let ids = |s: &MemoryStore| s.functions(c.scan).unwrap().iter().map(|f| f.id).collect::<std::collections::BTreeSet<_>>();
    let (first, edges, objects) = (ids(&store), store.call_edges(c.scan).unwrap().len(), store.objects(c.scan).unwrap().len());
    assert_eq!(first.len(), 6, "ids are distinct");
    ContextLayer::new().run(&c).await.unwrap();
    assert_eq!(store.functions(c.scan).unwrap().len(), 6);
    assert_eq!(ids(&store), first);
    assert_eq!(store.call_edges(c.scan).unwrap().len(), edges);
    assert_eq!(store.objects(c.scan).unwrap().len(), objects);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn annotation_mode_controls_function_units() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let llm = scripted_model();
    let mut cfg = Config::default();
    cfg.context.annotate = Annotate::None;
    let c = ctx(&root, store.clone(), llm.clone(), cfg);
    let r = ContextLayer::new().run(&c).await.unwrap();
    assert!(r.summary.contains("function units: 0 of 0 selected"), "{}", r.summary);

    let mut cfg = Config::default();
    cfg.context.annotate = Annotate::All;
    cfg.context.max_functions_annotated = 2;
    let c = ctx(&root, Arc::new(MemoryStore::new()), llm, cfg);
    let r = ContextLayer::new().run(&c).await.unwrap();
    assert!(r.summary.contains("function units: 2 of 2 selected"), "{}", r.summary);
    let names: Vec<_> = store.function_units(c.scan).unwrap().iter().map(|u| u.name.clone()).collect();
    assert!(names.is_empty(), "stored in the other store");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn a_token_cap_stops_the_layer_cleanly() {
    let root = fixture();
    let store = Arc::new(MemoryStore::new());
    let mut cfg = Config::default();
    cfg.pipeline.max_tokens_per_scan = 100;
    let c = ctx(&root, store.clone(), scripted_model(), cfg);
    let err = ContextLayer::new().run(&c).await.unwrap_err();
    assert!(err.to_string().contains("token budget exhausted"), "{err}");
    assert!(!store.functions(c.scan).unwrap().is_empty(), "facts were stored before the cap hit");
    fs::remove_dir_all(&root).ok();
}
