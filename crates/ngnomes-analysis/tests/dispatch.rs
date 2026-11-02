//! Facts on a tree shaped like expat's tokenizer: one source stamped out
//! under a name macro, dispatched through tables of function pointers.

use std::fs;
use std::path::PathBuf;

use ngnomes_analysis::{extract, FactsOptions};
use ngnomes_core::domain::SourceInventory;

fn fixture() -> (PathBuf, SourceInventory) {
    let root = std::env::temp_dir().join(format!("ngnomes-dispatch-{}", uuid::Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("lib/tok.h", "int tok_run(const char *p, int n);\nint tok_other(const char *p);\n"),
        ("lib/tok_impl.c", r#"
static int PREFIX(scanLt)(const char *p, int n) {
    return n > 0 ? p[0] : PREFIX(scanEnd)(p, n);
}
static int PREFIX(scanEnd)(const char *p, int n) {
    return p[n];
}
"#),
        ("lib/tok.c", r#"
#include "tok.h"
struct vtable { int (*scan)(const char *, int); int (*end)(const char *, int); };
#define PREFIX(name) normal_##name
#include "tok_impl.c"
#undef PREFIX
static int unused_direct(const char *p) { return p[0]; }
static int registered(const char *p, int n) { return p[n - 1]; }
static const struct vtable normal_table = { PREFIX(scanLt), registered };
static const struct vtable *tables[] = { &normal_table };
int tok_run(const char *p, int n) {
    const struct vtable *t = tables[0];
    return t->scan(p, n);
}
int tok_other(const char *p) {
    int (*cb)(const char *) = unused_direct;
    return cb(p);
}
"#),
    ];
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, body).unwrap();
    }
    let inv = SourceInventory { sources: files.iter().map(|(p, _)| PathBuf::from(p)).collect(), ..Default::default() };
    (root, inv)
}

#[test]
fn name_macros_are_seen_through_and_pointer_tables_keep_functions_reachable() {
    let (root, inv) = fixture();
    let facts = extract(&root, &inv, &FactsOptions::default()).unwrap();
    let f = |name: &str| facts.functions.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {name}: {:?}", facts.functions.iter().map(|f| &f.name).collect::<Vec<_>>()));

    // `PREFIX(scanLt)` is recorded as `scanLt`, and its wrapped call resolves.
    let lt = f("scanLt");
    assert!(lt.is_static);
    assert_eq!(lt.calls, vec!["scanEnd"]);
    assert!(!facts.functions.iter().any(|f| f.name == "PREFIX"));
    let direct = facts.call_edges.iter().find(|e| e.from == lt.id && e.callee == "scanEnd").unwrap();
    assert_eq!(direct.to, Some(f("scanEnd").id));
    assert!(!direct.indirect);

    // The table names scanLt (wrapped) and registered; tok_run references
    // the table of tables; both functions become reachable through it.
    let run = f("tok_run");
    assert!(run.entry.is_some(), "public header prototype");
    let via_table: Vec<_> = facts.call_edges.iter().filter(|e| e.from == run.id && e.indirect).map(|e| e.callee.as_str()).collect();
    assert_eq!(via_table, vec!["scanLt", "registered"], "{via_table:?}");
    assert!(lt.reachable && f("scanEnd").reachable && f("registered").reachable);
    assert_eq!(lt.call_depth, Some(1));
    assert_eq!(f("scanEnd").call_depth, Some(2));

    // A function assigned to a pointer variable is reachable from the assigner.
    let other = f("tok_other");
    let cb = facts.call_edges.iter().find(|e| e.from == other.id && e.callee == "unused_direct").unwrap();
    assert!(cb.indirect && cb.to == Some(f("unused_direct").id));
    assert!(f("unused_direct").reachable);
    fs::remove_dir_all(&root).ok();
}
