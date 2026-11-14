//! End-to-end facts extraction on a small C project.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use ngnomes_analysis::{extract, FactsOptions};
use ngnomes_core::domain::{EntryKind, SourceInventory, TouchKind, TypeKind};

fn fixture() -> (PathBuf, SourceInventory) {
    let root = std::env::temp_dir().join(format!("ngnomes-facts-{}", uuid::Uuid::new_v4()));
    let files: &[(&str, &str)] = &[
        ("include/pkt.h", r#"
#ifndef PKT_H
#define PKT_H
#include <stddef.h>
struct pkt;
typedef struct pkt pkt_t;
int pkt_parse(pkt_t *p, const unsigned char *data, size_t n);
pkt_t *pkt_new(void);
void pkt_free(pkt_t *p);
#endif
"#),
        ("src/pkt_internal.h", r#"
struct pkt {
    unsigned char buf[256];
    size_t len;
    int *owner;
};
static inline int internal_helper(int x) { return x + 1; }
"#),
        ("src/pkt.c", r#"
#include <stdlib.h>
#include <string.h>
#include "pkt.h"
#include "pkt_internal.h"

static int check_len(size_t n) {
    return n <= 256;
}

pkt_t *pkt_new(void) {
    pkt_t *p = (pkt_t *)malloc(sizeof(*p));
    p->len = 0;
    return p;
}

void pkt_free(pkt_t *p) {
    free(p);
}

int pkt_parse(pkt_t *p, const unsigned char *data, size_t n) {
    if (!check_len(n))
        return -1;
    memcpy(p->buf, data, n);
    p->len = n;
    p->buf[0] = data[0];
    return (int)p->len;
}
"#),
        ("src/state.c", r#"
#include "pkt.h"
#include "pkt_internal.h"
#include <pthread.h>
static pthread_mutex_t m;
void state_reset(struct pkt *p) {
    pthread_mutex_lock(&m);
    p->len = 0;
    pthread_mutex_unlock(&m);
}
size_t state_peek(const struct pkt *p) {
    return p->len;
}
"#),
        ("src/main.c", r#"
#include "pkt.h"
int main(int argc, char **argv) {
    pkt_t *p = pkt_new();
    pkt_parse(p, (const unsigned char *)"x", 1);
    pkt_free(p);
    return 0;
}
"#),
        ("tests/test_pkt.c", r#"
#include "pkt.h"
int main(void) { return pkt_parse(0, 0, 0); }
"#),
        ("fuzz/fuzz_pkt.c", r#"
#include "pkt.h"
int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n) { pkt_t *p = pkt_new(); pkt_parse(p, d, n); pkt_free(p); return 0; }
"#),
        ("src/unused.c", r#"
static void never_called(void) {}
void orphan(void) { never_called(); }
"#),
        ("src/cxx_bits.cpp", r#"
namespace ng { class Ring { public: int push(int v) { count_ += 1; return v; } private: int count_; }; }
int use_ring() { ng::Ring r; return r.push(1); }
"#),
        ("include/old.h", r#"
#define OF(args) args
ZEXTERN int ZEXPORT old_api OF((int x));
#define local static
"#),
        ("src/old.c", r#"
#include "old.h"
#define FAR
#define NEEDBITS(n) do { while (bits < (unsigned)(n)) PULLBYTE(); } while (0)
local int old_helper(x)
int x;
{
    return x + 1;
}
/* zlib-style K&R definition with a macro in a parameter declaration: this
   is what makes tree-sitter give up on the rest of inflate.c. */
local void fixedtables(state)
struct inflate_state FAR *state;
{
#ifdef BUILDFIXED
    static int virgin = 1;
    if (virgin) { virgin = 0; }
#else /* !BUILDFIXED */
#   include "inffixed.h"
#endif /* BUILDFIXED */
    state->lencode = 0;
}
int ZEXPORT old_api(x)
int x;
{
    NEEDBITS(16);
    return old_helper(x) + pkt_parse(0, 0, 0);
}
"#),
    ];
    let mut inv = SourceInventory::default();
    for (p, body) in files {
        let full = root.join(p);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, body).unwrap();
        inv.sources.push(PathBuf::from(p));
    }
    (root, inv)
}

#[test]
fn extracts_functions_types_calls_entries_reachability_and_touches() {
    let (root, inv) = fixture();
    let compiled: HashSet<PathBuf> = ["src/pkt.c", "src/state.c", "src/main.c"].iter().map(PathBuf::from).collect();
    let facts = extract(&root, &inv, &FactsOptions { hint_entries: vec!["state_reset".into()], compiled_files: Some(compiled) }).unwrap();
    assert!(facts.problems.is_empty(), "{:?}", facts.problems);
    assert_eq!(facts.files_parsed, 11);

    let f = |name: &str| facts.functions.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no function {name}"));

    // Definitions, static-ness, parameters, signature.
    let parse = f("pkt_parse");
    assert!(!parse.is_static);
    assert_eq!(parse.params.len(), 3);
    assert_eq!(parse.params[1].name, "data");
    assert!(parse.signature.starts_with("int pkt_parse("), "{}", parse.signature);
    assert!(f("check_len").is_static);
    assert_eq!(f("check_len").return_type, "int");
    assert!(f("internal_helper").is_static, "inline static in header");

    // Types: struct pkt with three fields; typedef alias resolves.
    let pkt = facts.types.iter().find(|t| t.name == "pkt").unwrap();
    assert_eq!(pkt.kind, TypeKind::Struct);
    let names: Vec<_> = pkt.fields.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, vec!["buf", "len", "owner"]);
    assert!(pkt.fields[0].type_text.contains("[256]"), "{}", pkt.fields[0].type_text);
    assert_eq!(facts.typedef_aliases.get("pkt_t").map(String::as_str), Some("pkt"));
    assert!(facts.types.iter().any(|t| t.name == "Ring" && t.kind == TypeKind::Class));

    // Calls and resolution.
    assert_eq!(parse.calls, vec!["check_len", "memcpy"]);
    let edges: Vec<_> = facts.call_edges.iter().filter(|e| e.from == parse.id).collect();
    let check = edges.iter().find(|e| e.callee == "check_len").unwrap();
    assert_eq!(check.to, Some(f("check_len").id));
    assert!(edges.iter().find(|e| e.callee == "memcpy").unwrap().to.is_none(), "libc is unresolved");
    assert!(facts.unresolved_calls() >= 3);

    // Entry points.
    assert_eq!(parse.entry, Some(EntryKind::PublicApi), "declared in include/pkt.h");
    assert_eq!(f("pkt_new").entry, Some(EntryKind::PublicApi));
    assert_eq!(f("check_len").entry, None, "static");
    assert_eq!(f("orphan").entry, None, "not declared in a public header");
    assert_eq!(f("state_reset").entry, Some(EntryKind::Hint));
    assert_eq!(f("LLVMFuzzerTestOneInput").entry, Some(EntryKind::FuzzHarness));
    let mains: Vec<_> = facts.functions.iter().filter(|x| x.name == "main").collect();
    assert_eq!(mains.len(), 2);
    assert!(mains.iter().any(|m| m.entry == Some(EntryKind::Main) && m.file == std::path::Path::new("src/main.c")));
    assert!(mains.iter().any(|m| m.entry == Some(EntryKind::TestProgram) && m.file == std::path::Path::new("tests/test_pkt.c")));

    // Reachability and depth.
    assert!(f("check_len").reachable);
    assert_eq!(f("check_len").call_depth, Some(1), "entry → pkt_parse(0) → check_len(1)");
    assert!(!f("never_called").reachable);
    assert!(!f("orphan").reachable);
    assert_eq!(f("never_called").call_depth, None);

    // Compile database membership.
    assert_eq!(f("pkt_parse").compiled, Some(true));
    assert_eq!(f("orphan").compiled, Some(false));

    // Touches: writes vs reads, alloc, free, lock.
    let has = |fun: &str, kind: TouchKind, field: Option<&str>| f(fun).touches.iter().any(|t| t.kind == kind && t.field.as_deref() == field && (t.type_name == "pkt_t" || t.type_name == "pkt"));
    assert!(has("pkt_parse", TouchKind::Write, Some("len")), "{:?}", f("pkt_parse").touches);
    assert!(has("pkt_parse", TouchKind::Write, Some("buf")), "p->buf[0] = … is a write: {:?}", f("pkt_parse").touches);
    assert!(has("pkt_parse", TouchKind::Read, Some("len")));
    assert!(has("pkt_new", TouchKind::Alloc, None), "{:?}", f("pkt_new").touches);
    assert!(has("pkt_free", TouchKind::Free, None), "{:?}", f("pkt_free").touches);
    assert!(has("state_peek", TouchKind::Read, Some("len")));
    assert!(f("state_reset").touches.iter().any(|t| t.kind == TouchKind::Lock));
    assert!(f("state_reset").touches.iter().any(|t| t.kind == TouchKind::Unlock));

    // Macro-tolerant recovery: every definition ends up in the facts even
    // when the grammar gives up on the file, and OF(()) prototypes count.
    let old = f("old_api");
    assert_eq!(old.entry, Some(EntryKind::PublicApi), "declared via OF(()) in include/old.h");
    assert!(old.calls.contains(&"old_helper".to_string()) && old.calls.contains(&"pkt_parse".to_string()), "{:?}", old.calls);
    assert!(f("old_helper").reachable);
    let ft = f("fixedtables");
    assert!(ft.is_static, "the tree defines `local` as static, so a recovered `local` definition is static");
    assert!(ft.line_start > f("old_helper").line_end);
    // (Whether tree-sitter or the fallback scanner produced these records is
    // version-dependent; `fallback::tests` covers the scanner on the zlib
    // shape, and `examples/parse_report.rs` shows it on the real inflate.c.)

    // Shared objects: pkt aggregated across files, alias-resolved, prioritised.
    let obj = facts.objects.iter().find(|o| o.type_name == "pkt").expect("pkt object");
    let touchers: Vec<_> = obj.touched_by.iter().map(|t| t.name.as_str()).collect();
    for n in ["pkt_new", "pkt_free", "pkt_parse", "state_reset", "state_peek"] {
        assert!(touchers.contains(&n), "{n} missing from {touchers:?}");
    }
    assert!(obj.alloc_sites.iter().any(|s| s.starts_with("pkt_new:")));
    assert!(obj.free_sites.iter().any(|s| s.starts_with("pkt_free:")));
    assert_eq!(obj.lock_functions, vec!["state_reset"]);
    assert_eq!(facts.objects[0].type_name, "pkt", "highest priority first");
    assert!(obj.priority > 20, "{}", obj.priority);
    assert!(facts.objects.iter().all(|o| o.type_name != "<lock>"));

    fs::remove_dir_all(&root).ok();
}
