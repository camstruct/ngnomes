//! How a reproducer gets at the defect: through the project's interface,
//! or by building a state by hand.
//!
//! A reproducer is a caller of the project, and a sanitizer report says
//! only that its calls fault. Maintainers ask the next question first:
//! can an application that uses the interface get there? Two things in
//! a driver's source answer "not shown" without anyone's opinion: a call
//! to a function that is not part of the interface (it can only be
//! linked by reaching past the public headers), and a write to a field
//! of a structure the project defines outside them. Code reads both
//! from the driver with the same parser that reads the project.
//!
//! A write to a field of a structure the interface itself defines is
//! recorded and not judged: one library's interface is used exactly
//! that way, another's forbids it, and only its documentation says
//! which.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ngnomes_analysis::entry::looks_public_header;
use ngnomes_core::domain::{ReproApproach, TouchKind, TypeRecord};
use ngnomes_discovery::graph::Graph;

fn is_source(name: &str) -> bool {
    [".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"].iter().any(|e| name.ends_with(e))
}

fn is_header(p: &Path) -> bool {
    ngnomes_core::scope::is_header(p)
}

/// The project structure a driver means by `written.field`: the type
/// of that name, or, when the driver declares its variable through a
/// typedef, the structure the project's own code reaches by that name.
fn record_for<'a>(graph: &'a Graph, written: &str, field: &str) -> Option<&'a TypeRecord> {
    let has = |t: &&TypeRecord| t.fields.iter().any(|f| f.name == field);
    let written = graph.canonical_type(written);
    graph.types.iter().filter(|t| t.name == written).find(has).or_else(|| {
        let user = graph.functions.iter().find(|f| f.touches.iter().any(|t| t.type_name == written && t.field.as_deref() == Some(field)))?;
        graph.objects.iter().filter(|o| o.touched_by.iter().any(|t| t.function == user.id && t.fields.iter().any(|x| x == field))).filter_map(|o| graph.types.iter().find(|t| Some(t.id) == o.type_id || t.name == o.type_name)).find(has)
    })
}

/// The files of the tree a driver includes by name: `#include "x/y.h"`
/// names the tree file whose path ends in those components (leading
/// `../` and `./` dropped). A system header names none.
fn included<'a>(text: &str, tree_sources: &'a [PathBuf]) -> Vec<&'a PathBuf> {
    let mut out: Vec<&PathBuf> = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix('#').map(str::trim_start).and_then(|r| r.strip_prefix("include")) else { continue };
        let Some(name) = rest.trim_start().strip_prefix('"').and_then(|r| r.split('"').next()) else { continue };
        let parts: Vec<&str> = name.split('/').filter(|c| !c.is_empty() && *c != "." && *c != "..").collect();
        if parts.is_empty() {
            continue;
        }
        for s in tree_sources {
            let comps: Vec<String> = s.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
            if comps.len() >= parts.len() && comps[comps.len() - parts.len()..].iter().map(String::as_str).eq(parts.iter().copied()) && !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// The functions a driver declares without defining them: prototypes at
/// file scope. A statement inside a function body is not one, whatever
/// it looks like.
fn prototypes(path: &Path, text: &str) -> Vec<String> {
    use ngnomes_analysis::parse::{declared_name, function_declarator, lang_for, parse, walk};
    let Some(tree) = lang_for(path).and_then(|lang| parse(lang, text.as_bytes())) else { return Vec::new() };
    let mut out = Vec::new();
    walk(tree.root_node(), &mut |n| match n.kind() {
        // Nothing declared inside a body is a prototype the driver reaches with.
        "function_definition" | "compound_statement" => false,
        "declaration" => {
            if let Some(name) = n.child_by_field_name("declarator").and_then(function_declarator).and_then(|fd| declared_name(fd, text.as_bytes())) {
                out.push(name);
            }
            false
        }
        _ => true,
    });
    out
}

/// Read the approach from a reproducer's files (`(path, text)`).
/// `tree_sources` are the scanned tree's files, for telling its public
/// headers from the rest, and `tree_text` reads one of them.
///
/// "Not part of the interface" is said on evidence in the driver, never
/// on the absence of an entry mark: the facts miss public functions (a
/// prototype behind an attribute, a generated header), and a name the
/// tree happens to define may be the C library's in the driver. A call
/// counts when the driver had to reach for it: it declares the function
/// itself, or it includes a file of the tree that is no public header
/// and that declares or defines it. A write counts for a structure the
/// driver does not define itself, whose definition it could only have
/// from such a file.
pub fn of<'a>(graph: &Graph, tree_sources: &[PathBuf], tree_text: &dyn Fn(&Path) -> Option<String>, files: impl IntoIterator<Item = (&'a str, &'a str)>) -> ReproApproach {
    read(graph, tree_sources, tree_text, files, false).0
}

/// What a fuzz harness reaches the project by that is not its interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PastInterface {
    /// Functions it calls that it had to reach past the public headers for.
    pub calls: Vec<String>,
    /// Fields it reads or writes of structures defined outside them, as
    /// `type.field`.
    pub fields: Vec<String>,
}

impl PastInterface {
    pub fn is_empty(&self) -> bool {
        self.calls.is_empty() && self.fields.is_empty()
    }

    /// One clause for a refusal.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.calls.is_empty() {
            parts.push(format!("it calls {}, which {} not part of the project's interface", self.calls.join(", "), if self.calls.len() == 1 { "is" } else { "are" }));
        }
        if !self.fields.is_empty() {
            parts.push(format!("it reads or sets {} of a structure the project keeps to itself", self.fields.join(", ")));
        }
        parts.join("; ")
    }
}

/// `of` for a fuzz harness, which reaches the project only through its
/// interface: a call it reached past the public headers for, and a read
/// as well as a write of a field of a structure defined outside them, is
/// reaching past it. The internals are where a harness would steer a
/// search toward a property of its own choosing, and a finding through
/// them is a bug by its approach anyway.
pub fn harness_reach<'a>(graph: &Graph, tree_sources: &[PathBuf], tree_text: &dyn Fn(&Path) -> Option<String>, files: impl IntoIterator<Item = (&'a str, &'a str)>) -> PastInterface {
    let (a, reads) = read(graph, tree_sources, tree_text, files, true);
    let mut fields = a.internal_writes;
    for r in reads {
        if !fields.contains(&r) {
            fields.push(r);
        }
    }
    fields.sort();
    PastInterface { calls: a.internal_calls, fields }
}

/// The approach, and with `reads` the fields of private structures the
/// files read as well.
fn read<'a>(graph: &Graph, tree_sources: &[PathBuf], tree_text: &dyn Fn(&Path) -> Option<String>, files: impl IntoIterator<Item = (&'a str, &'a str)>, reads: bool) -> (ReproApproach, Vec<String>) {
    let texts: Vec<(PathBuf, Vec<u8>)> = files.into_iter().filter(|(name, _)| is_source(name)).map(|(name, text)| (PathBuf::from(name), text.as_bytes().to_vec())).collect();
    let mut driver = ngnomes_analysis::extract::extract_texts(&texts);
    // The structures the driver defines itself: a write to one of those
    // is its own business, whatever the tree calls a struct of its own.
    let own_types: BTreeSet<String> = driver.types.iter().map(|t| t.name.clone()).collect();
    // A write one step down (`d->root->kind = 7`) is a write to the
    // structure that member points to: which one is known only with the
    // tree's types beside the driver's own.
    driver.typedef_aliases.extend(graph.types.iter().flat_map(|t| t.aliases.iter().map(|a| (a.clone(), t.name.clone()))));
    driver.types.extend(graph.types.iter().cloned());
    ngnomes_analysis::extract::resolve_chains(&mut driver);
    ngnomes_analysis::extract::name_types(&mut driver);
    let own: BTreeSet<&str> = driver.functions.iter().map(|f| f.name.as_str()).collect();
    // As the entry marking has it: where no header looks public, every header is.
    let any_public = tree_sources.iter().any(|s| is_header(s) && looks_public_header(s));
    let public = |p: &Path| is_header(p) && (!any_public || looks_public_header(p));
    let interface = |t: &TypeRecord| public(&t.file);

    // What the driver reached for: the functions it declares itself, and
    // the tree files it includes that are no public header, with what
    // those declare.
    let driver_texts: Vec<String> = texts.iter().map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned()).collect();
    let declared: BTreeSet<String> = texts.iter().zip(&driver_texts).flat_map(|((path, _), t)| prototypes(path, t)).filter(|n| !own.contains(n.as_str())).collect();
    let inside: Vec<&PathBuf> = driver_texts.iter().flat_map(|t| included(t, tree_sources)).filter(|p| !public(p)).collect();
    // A header's prototypes; of an included source file, the functions it defines count below.
    let declared_inside: BTreeSet<String> = inside.iter().filter(|p| is_header(p)).filter_map(|p| tree_text(p)).flat_map(|t| ngnomes_analysis::fallback::scan_prototypes(&t)).collect();

    let mut out = ReproApproach::default();
    let mut internal_reads: Vec<String> = Vec::new();
    for f in &driver.functions {
        for call in f.calls.iter().filter(|c: &&String| !own.contains(c.as_str())) {
            let defs: Vec<_> = graph.by_name.get(call).into_iter().flatten().map(|&i| &graph.functions[i]).collect();
            // Something a driver can link, that no entry mark claims for the interface.
            let candidate = defs.iter().any(|d| !d.is_static) && defs.iter().all(|d| d.entry.is_none());
            let reached = declared.contains(call) || declared_inside.contains(call) || defs.iter().any(|d| inside.contains(&&d.file));
            if candidate && reached && !out.internal_calls.contains(call) {
                out.internal_calls.push(call.clone());
            }
        }
        for t in f.touches.iter().filter(|t| t.kind == TouchKind::Write || (reads && t.kind == TouchKind::Read)) {
            let Some(field) = t.field.as_deref() else { continue };
            if own_types.contains(&t.type_name) {
                continue;
            }
            let Some(record) = record_for(graph, &t.type_name, field) else { continue };
            let name = format!("{}.{field}", record.name);
            let private = !interface(record) && (is_header(&record.file) || inside.contains(&&record.file));
            let list = if t.kind == TouchKind::Read {
                if !private {
                    continue;
                }
                &mut internal_reads
            } else if interface(record) {
                &mut out.interface_writes
            } else if private {
                &mut out.internal_writes
            } else {
                // Defined in a source file the driver does not include: the
                // driver cannot name its fields, and means something else.
                continue;
            };
            if !list.contains(&name) {
                list.push(name);
            }
        }
    }
    out.internal_calls.sort();
    out.internal_writes.sort();
    out.interface_writes.sort();
    internal_reads.sort();
    (out, internal_reads)
}

/// One sentence for a report, or nothing when the reproducer keeps to
/// the interface and writes none of its structures.
pub fn describe(a: &ReproApproach) -> String {
    let mut parts = Vec::new();
    if !a.internal_calls.is_empty() {
        parts.push(format!("calls {} directly, which {} not part of the project's interface", a.internal_calls.join(", "), if a.internal_calls.len() == 1 { "is" } else { "are" }));
    }
    if !a.internal_writes.is_empty() {
        parts.push(format!("sets {} by hand, in a structure the project keeps to itself", a.internal_writes.join(", ")));
    }
    if !a.interface_writes.is_empty() {
        parts.push(format!("sets {} of the interface's own structures directly", a.interface_writes.join(", ")));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("The reproducer {}.", parts.join("; it "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_analysis::{extract, FactsOptions};
    use ngnomes_core::domain::SourceInventory;

    fn tree() -> (PathBuf, Graph, Vec<PathBuf>) {
        let root = std::env::temp_dir().join(format!("ngnomes-approach-{}", uuid::Uuid::new_v4()));
        let files: &[(&str, &str)] = &[
            ("include/doc.h", "struct doc { int flags; struct node *root; };\nstruct doc *doc_parse(const char *text, int len);\nvoid doc_free(struct doc *d);\n"),
            ("src/node.h", "struct node { int kind; struct node *next; };\nvoid node_unlink(struct node *n);\n"),
            ("src/doc.c", "#include \"doc.h\"\n#include \"node.h\"\nvoid node_unlink(struct node *n) { n->next = 0; n->kind = 0; }\nstruct doc *doc_parse(const char *text, int len) { static struct doc d; d.flags = len; return &d; }\nvoid doc_free(struct doc *d) { if (d->root) node_unlink(d->root); d->flags = 0; }\n"),
        ];
        for (p, body) in files {
            let full = root.join(p);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, body).unwrap();
        }
        let sources: Vec<PathBuf> = files.iter().map(|(p, _)| PathBuf::from(p)).collect();
        let inv = SourceInventory { sources: sources.clone(), ..Default::default() };
        let facts = extract(&root, &inv, &FactsOptions::default()).unwrap();
        let mut graph = Graph::of(facts.functions.clone(), facts.call_edges.clone());
        graph.types = facts.types.clone();
        graph.objects = facts.objects.clone();
        (root, graph, sources)
    }

    #[test]
    fn a_driver_that_reaches_past_the_interface_is_known_by_its_source() {
        let (root, graph, sources) = tree();
        assert!(graph.find("doc_parse").unwrap().entry.is_some() && graph.find("node_unlink").unwrap().entry.is_none());

        // Input through the public entry: nothing to say.
        let clean = "#include \"doc.h\"\nstatic void feed(const char *t) { struct doc *d = doc_parse(t, 3); doc_free(d); }\nint main(void) { feed(\"<a>\"); return 0; }\n";
        let read = |p: &Path| std::fs::read_to_string(root.join(p)).ok();
        let a = of(&graph, &sources, &read, [("driver.c", clean)]);
        assert_eq!(a, ReproApproach::default());
        assert!(a.through_interface() && describe(&a).is_empty());

        // An internal function called, a private structure built by hand, a public one set.
        let poking = "#include \"doc.h\"\n#include \"../src/node.h\"\nint main(void) { struct node n; struct doc *d = doc_parse(\"x\", 1); n.next = &n; d->root = &n; node_unlink(&n); doc_free(d); return 0; }\n";
        let a = of(&graph, &sources, &read, [("driver.c", poking), ("run.sh", "./driver")]);
        assert_eq!(a.internal_calls, vec!["node_unlink".to_string()]);
        assert_eq!(a.internal_writes, vec!["node.next".to_string()]);
        assert_eq!(a.interface_writes, vec!["doc.root".to_string()], "allowed by some interfaces: stated, not judged");
        assert!(!a.through_interface());
        assert_eq!(describe(&a), "The reproducer calls node_unlink directly, which is not part of the project's interface; it sets node.next by hand, in a structure the project keeps to itself; it sets doc.root of the interface's own structures directly.");

        // A private structure reached through a member of a public one is written by hand all the same.
        let nested = "#include \"doc.h\"\n#include \"../src/node.h\"\nint main(void) { struct doc *d = doc_parse(\"x\", 1); d->root->kind = 7; doc_free(d); return 0; }\n";
        let a = of(&graph, &sources, &read, [("driver.c", nested)]);
        assert_eq!((a.internal_writes.clone(), a.interface_writes.clone()), (vec!["node.kind".to_string()], vec![]), "{a:?}");

        // An input file and a script have no driver to read.
        assert!(of(&graph, &sources, &read, [("input.xml", "<a/>"), ("run.sh", "./tool input.xml")]).through_interface());

        // A missing entry mark decides nothing. The facts can miss a public function (here the mark is
        // taken away), and a driver that only includes the public header and calls it keeps to the interface.
        let mut unmarked = Graph::of(graph.functions.iter().cloned().map(|mut f| { f.entry = None; f }).collect(), vec![]);
        unmarked.types = graph.types.clone();
        unmarked.objects = graph.objects.clone();
        assert!(of(&unmarked, &sources, &read, [("driver.c", clean)]).through_interface());
        // Declaring the function oneself is reaching past the interface, whatever is included.
        let declares = "#include \"doc.h\"\nvoid node_unlink(struct node *n);\nint main(void) { struct doc *d = doc_parse(\"x\", 1); node_unlink(d->root); doc_free(d); return 0; }\n";
        assert_eq!(of(&graph, &sources, &read, [("driver.c", declares)]).internal_calls, vec!["node_unlink".to_string()]);
        // A structure the driver defines itself is its own, though the tree has one of that name; and a
        // name the tree defines only for itself (a static) is, in the driver, somebody else's function.
        let own = "#include \"doc.h\"\nstruct node { int kind; struct node *next; };\nstatic struct node keep;\nint main(void) { keep.kind = 3; keep.next = 0; doc_free(doc_parse(\"x\", 1)); return keep.kind; }\n";
        assert!(of(&graph, &sources, &read, [("driver.c", own)]).through_interface());
        std::fs::remove_dir_all(&root).ok();
    }

    /// A fuzz harness keeps to the interface: an internal call, or a read
    /// as well as a write of a private structure's field, is reaching past
    /// it; the interface's own structures are its to read.
    #[test]
    fn a_harness_reaches_the_project_through_its_interface_only() {
        let (root, graph, sources) = tree();
        let read = |p: &Path| std::fs::read_to_string(root.join(p)).ok();
        let harness = |body: &str| format!("#include <stddef.h>\n#include <stdint.h>\n#include \"doc.h\"\n{body}\n");
        let clean = harness("int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { struct doc *x = doc_parse((const char *)d, (int)n); if (x && x->flags) doc_free(x); return 0; }");
        let past = harness_reach(&graph, &sources, &read, [(".ngnomes-repro/fuzz-1.c", clean.as_str())]);
        assert!(past.is_empty(), "{past:?}");
        // Steering by a private structure's field is reaching past it, read or written.
        let steer = format!("#include \"../src/node.h\"\n{}", harness("int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { struct doc *x = doc_parse((const char *)d, (int)n); if (x && x->root && x->root->kind == 7) doc_free(x); return 0; }"));
        let past = harness_reach(&graph, &sources, &read, [(".ngnomes-repro/fuzz-2.c", steer.as_str())]);
        assert_eq!((past.calls.clone(), past.fields.clone()), (vec![], vec!["node.kind".to_string()]), "{past:?}");
        assert!(past.describe().contains("reads or sets node.kind of a structure the project keeps to itself"));
        // The same read in a driver says nothing: a driver's approach is about what it sets.
        assert!(of(&graph, &sources, &read, [("driver.c", steer.as_str())]).through_interface());
        let call = format!("#include \"../src/node.h\"\n{}", harness("int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { struct doc *x = doc_parse((const char *)d, (int)n); if (x && x->root) node_unlink(x->root); return 0; }"));
        assert_eq!(harness_reach(&graph, &sources, &read, [(".ngnomes-repro/fuzz-3.c", call.as_str())]).calls, vec!["node_unlink".to_string()]);
        std::fs::remove_dir_all(&root).ok();
    }
}
