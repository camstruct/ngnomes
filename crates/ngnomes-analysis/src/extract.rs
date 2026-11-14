//! Per-file extraction: functions, declarations, types, calls, touches.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use ngnomes_core::domain::{FunctionRecord, ObjectTouch, Param, TouchKind, TypeKind, TypeRecord};
use ngnomes_core::error::Result;
use sha2::{Digest, Sha256};
use tree_sitter::Node;
use uuid::Uuid;

use crate::parse::{base_type, declarator_name, declared_name, function_declarator, is_macro_like, lang_for, lines, macro_wrapped_name, parse, text, walk, Lang};
use crate::Facts;

/// Function prototypes seen per file (for public-API detection).
#[derive(Debug, Default, Clone)]
pub struct Declarations {
    /// header file → declared function names
    pub by_file: HashMap<PathBuf, HashSet<String>>,
}

pub struct Extracted {
    pub facts: Facts,
    pub declarations: Declarations,
}

const ALLOC_NAMES: &[&str] = &["malloc", "calloc", "realloc", "strdup", "strndup", "aligned_alloc", "xmalloc", "xcalloc", "kmalloc", "kzalloc", "kcalloc"];
const FREE_NAMES: &[&str] = &["free", "kfree", "xfree"];

fn is_alloc_name(n: &str) -> bool {
    ALLOC_NAMES.contains(&n) || n.ends_with("_new") || n.ends_with("_alloc") || n.ends_with("_create") || n.ends_with("_init") || n.ends_with("_dup")
}
fn is_free_name(n: &str) -> bool {
    FREE_NAMES.contains(&n) || n.ends_with("_free") || n.ends_with("_destroy") || n.ends_with("_release") || n.ends_with("_del") || n.ends_with("_put")
}
fn lock_kind(n: &str) -> Option<TouchKind> {
    let l = n.to_ascii_lowercase();
    if l.contains("unlock") || l.ends_with("_release") && l.contains("lock") {
        Some(TouchKind::Unlock)
    } else if l.contains("lock") || l.contains("mutex_enter") || l.contains("spin_") && l.contains("acquire") {
        Some(TouchKind::Lock)
    } else {
        None
    }
}

/// Parse every source in the inventory and collect raw facts (unresolved).
pub fn extract_all(root: &Path, sources: &[PathBuf]) -> Result<Facts> {
    let Extracted { mut facts, declarations } = extract_files(root, sources)?;
    facts.problems.sort();
    facts.declarations = declarations;
    Ok(facts)
}

pub fn extract_files(root: &Path, sources: &[PathBuf]) -> Result<Extracted> {
    let mut facts = Facts::default();
    let mut declarations = Declarations::default();
    let mut aliases: HashSet<String> = HashSet::new();
    for rel in sources {
        let Some(lang) = lang_for(rel) else { continue };
        let bytes = match std::fs::read(root.join(rel)) {
            Ok(b) => b,
            Err(e) => {
                facts.problems.push((rel.clone(), e.to_string()));
                continue;
            }
        };
        aliases.extend(static_aliases(&String::from_utf8_lossy(&bytes)));
        let Some(tree) = parse(lang, &bytes) else {
            facts.problems.push((rel.clone(), "parse failed".into()));
            continue;
        };
        facts.files_parsed += 1;
        extract_file(rel, lang, &bytes, tree.root_node(), &mut facts, &mut declarations);
        recover_missing(rel, &bytes, &mut facts, &mut declarations);
    }
    apply_static_aliases(&mut facts.functions, &aliases);
    Ok(Extracted { facts, declarations })
}

/// Add definitions and prototypes the grammar missed (K&R style, macro
/// decoration, error recovery swallowing the rest of a file).
fn recover_missing(rel: &Path, bytes: &[u8], facts: &mut Facts, decls: &mut Declarations) {
    let src = String::from_utf8_lossy(bytes);
    let is_header = matches!(rel.extension().and_then(|e| e.to_str()), Some("h" | "hh" | "hpp" | "hxx" | "h++" | "inl"));
    if is_header {
        let names = crate::fallback::scan_prototypes(&src);
        if !names.is_empty() {
            decls.by_file.entry(rel.to_path_buf()).or_default().extend(names);
        }
    }
    let covered: Vec<(u32, u32)> = facts.functions.iter().filter(|f| f.file == rel).map(|f| (f.line_start, f.line_end)).collect();
    let known: HashSet<String> = facts.functions.iter().filter(|f| f.file == rel).map(|f| f.name.clone()).collect();
    for d in crate::fallback::scan_definitions(&src) {
        let overlaps = covered.iter().any(|&(s, e)| d.line_start <= e && d.line_end >= s);
        if overlaps || known.contains(&d.name) {
            continue;
        }
        facts.recovered_functions += 1;
        facts.functions.push(FunctionRecord {
            id: crate::function_id(rel, &d.name, d.line_start),
            file: rel.to_path_buf(),
            name: d.name.clone(),
            signature: d.signature,
            params: d.params.iter().map(|p| Param { name: p.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("").to_string(), type_text: p.clone() }).collect(),
            return_type: String::new(),
            line_start: d.line_start,
            line_end: d.line_end,
            body_hash: hash(d.body.as_bytes()),
            is_static: d.is_static,
            calls: crate::fallback::callees(&d.body),
            entry: None,
            reachable: false,
            call_depth: None,
            compiled: None,
            excluded: false,
            touches: vec![],
        });
    }
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn extract_file(rel: &Path, lang: Lang, src: &[u8], root: Node, facts: &mut Facts, decls: &mut Declarations) {
    let is_header = matches!(rel.extension().and_then(|e| e.to_str()), Some("h" | "hh" | "hpp" | "hxx" | "h++" | "inl"));
    walk(root, &mut |n| {
        match n.kind() {
            "function_definition" => {
                if let Some(f) = function_record(rel, lang, src, n, &mut facts.refs) {
                    facts.functions.push(f);
                }
                false
            }
            "declaration" => {
                // Prototypes: `int f(int);` possibly several declarators.
                let mut cur = n.walk();
                for c in n.named_children(&mut cur) {
                    if c.kind().ends_with("declarator") {
                        if let Some(fd) = function_declarator(c) {
                            if let Some(name) = declared_name(fd, src) {
                                if is_header {
                                    decls.by_file.entry(rel.to_path_buf()).or_default().insert(name);
                                }
                            }
                        }
                    }
                    // File-scope initializers: `static const struct enc big2 = { f, g }`.
                    if c.kind() == "init_declarator" {
                        if let (Some(d), Some(v)) = (c.child_by_field_name("declarator"), c.child_by_field_name("value")) {
                            if let Some(name) = declarator_name(d, src) {
                                let idents = identifiers_in(v, src);
                                if !idents.is_empty() {
                                    facts.tables.insert((rel.to_path_buf(), name), idents);
                                }
                            }
                        }
                    }
                }
                true
            }
            "struct_specifier" | "union_specifier" | "enum_specifier" | "class_specifier" => {
                if let Some(t) = type_record(rel, src, n) {
                    facts.types.push(t);
                }
                true
            }
            "type_definition" => {
                // typedef struct foo foo_t;  /  typedef struct { ... } foo_t;
                let alias = n.child_by_field_name("declarator").and_then(|d| declarator_name(d, src));
                let ty = n.child_by_field_name("type");
                if let (Some(alias), Some(ty)) = (alias, ty) {
                    match ty.kind() {
                        "struct_specifier" | "union_specifier" | "enum_specifier" | "class_specifier" => {
                            match ty.child_by_field_name("name") {
                                Some(name) => {
                                    facts.typedef_aliases.insert(alias, text(name, src).to_string());
                                }
                                None => {
                                    // Anonymous: the alias *is* the type's name.
                                    if let Some(mut t) = type_record(rel, src, ty) {
                                        t.name = alias.clone();
                                        facts.types.push(t);
                                    }
                                }
                            }
                        }
                        _ => {
                            let target = base_type(text(ty, src));
                            if !target.is_empty() && target != alias {
                                facts.typedef_aliases.insert(alias, target);
                            }
                        }
                    }
                }
                true
            }
            _ => true,
        }
    });
}

fn type_record(rel: &Path, src: &[u8], n: Node) -> Option<TypeRecord> {
    let body = n.child_by_field_name("body")?;
    let name = n.child_by_field_name("name").map(|x| text(x, src).to_string())?;
    let kind = match n.kind() {
        "struct_specifier" => TypeKind::Struct,
        "union_specifier" => TypeKind::Union,
        "enum_specifier" => TypeKind::Enum,
        _ => TypeKind::Class,
    };
    let mut fields = Vec::new();
    let mut cur = body.walk();
    for c in body.named_children(&mut cur) {
        match c.kind() {
            "field_declaration" => {
                let ty = c.child_by_field_name("type").map(|t| text(t, src).to_string()).unwrap_or_default();
                let mut dc = c.walk();
                for d in c.named_children(&mut dc) {
                    if d.kind().ends_with("declarator") || d.kind() == "field_identifier" {
                        if let Some(nm) = declarator_name(d, src) {
                            let decl_text = text(d, src);
                            let suffix = decl_text.strip_prefix(&nm).unwrap_or("");
                            let stars = decl_text.chars().take_while(|c| *c == '*').count();
                            fields.push(Param { name: nm.clone(), type_text: format!("{}{}{}", ty, "*".repeat(stars), suffix).trim().to_string() });
                        }
                    }
                }
            }
            "enumerator" => {
                if let Some(nm) = c.child_by_field_name("name") {
                    fields.push(Param { name: text(nm, src).to_string(), type_text: "enumerator".into() });
                }
            }
            _ => {}
        }
    }
    let (ls, le) = lines(n);
    Some(TypeRecord { id: Uuid::new_v4(), file: rel.to_path_buf(), name, kind, fields, line_start: ls, line_end: le })
}

fn function_record(rel: &Path, _lang: Lang, src: &[u8], n: Node, refs_out: &mut HashMap<Uuid, Vec<String>>) -> Option<FunctionRecord> {
    let body = n.child_by_field_name("body")?;
    let declarator = n.child_by_field_name("declarator")?;
    let fd = function_declarator(declarator)?;
    let name = declared_name(fd, src)?;
    let return_type = n.child_by_field_name("type").map(|t| text(t, src).to_string()).unwrap_or_default();
    let signature = text(n, src)[..body.start_byte().saturating_sub(n.start_byte())].split_whitespace().collect::<Vec<_>>().join(" ");
    let is_static = {
        let mut c = n.walk();
        let kids: Vec<Node> = n.children(&mut c).collect();
        kids.iter().any(|ch| ch.kind() == "storage_class_specifier" && text(*ch, src) == "static")
    };

    // Parameters and the local type environment.
    let mut params = Vec::new();
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    if let Some(pl) = fd.child_by_field_name("parameters") {
        let mut c = pl.walk();
        for p in pl.named_children(&mut c) {
            if p.kind() == "parameter_declaration" || p.kind() == "optional_parameter_declaration" {
                let ty = p.child_by_field_name("type").map(|t| text(t, src).to_string()).unwrap_or_default();
                let nm = p.child_by_field_name("declarator").and_then(|d| declarator_name(d, src)).unwrap_or_default();
                let full = text(p, src).to_string();
                if !nm.is_empty() {
                    env.insert(nm.clone(), base_type(&ty));
                }
                params.push(Param { name: nm, type_text: full });
            }
        }
    }
    // Locals.
    walk(body, &mut |d| {
        if d.kind() == "declaration" {
            let ty = d.child_by_field_name("type").map(|t| base_type(text(t, src))).unwrap_or_default();
            let mut c = d.walk();
            for ch in d.named_children(&mut c) {
                if ch.kind().ends_with("declarator") {
                    let target = if ch.kind() == "init_declarator" { ch.child_by_field_name("declarator") } else { Some(ch) };
                    if let Some(nm) = target.and_then(|t| declarator_name(t, src)) {
                        env.entry(nm).or_insert_with(|| ty.clone());
                    }
                }
            }
        }
        true
    });

    // Calls and touches.
    let mut calls: Vec<String> = Vec::new();
    let mut seen_calls: HashSet<String> = HashSet::new();
    let mut touches: Vec<ObjectTouch> = Vec::new();
    let mut touch_seen: HashSet<(String, Option<String>, TouchKind)> = HashSet::new();
    let mut push_touch = |touches: &mut Vec<ObjectTouch>, t: ObjectTouch| {
        if t.type_name.is_empty() {
            return;
        }
        if touch_seen.insert((t.type_name.clone(), t.field.clone(), t.kind)) {
            touches.push(t);
        }
    };
    let type_of = |ident: &str| -> Option<String> { env.get(ident).cloned().filter(|t| !t.is_empty()) };

    let mut refs: Vec<String> = Vec::new();
    let mut seen_refs: HashSet<String> = HashSet::new();
    walk(body, &mut |x| {
        match x.kind() {
            "call_expression" => {
                // `MACRO(name)(args)`: the inner call-shaped node wraps the
                // name; the outer one is the call.
                if is_name_wrapper(x) {
                    return true;
                }
                let Some(fun) = x.child_by_field_name("function") else { return true };
                let callee = match fun.kind() {
                    "identifier" => text(fun, src).to_string(),
                    "call_expression" => macro_wrapped_name(fun, src).unwrap_or_default(),
                    "field_expression" => fun.child_by_field_name("field").map(|f| text(f, src).to_string()).unwrap_or_default(),
                    "qualified_identifier" | "scoped_identifier" => text(fun, src).rsplit("::").next().unwrap_or("").to_string(),
                    "template_function" => fun.child_by_field_name("name").map(|f| text(f, src).to_string()).unwrap_or_default(),
                    _ => String::new(),
                };
                if callee.is_empty() {
                    return true;
                }
                if seen_calls.insert(callee.clone()) {
                    calls.push(callee.clone());
                }
                let (line, _) = lines(x);
                // Arguments: struct-typed identifiers passed whole; free/lock by name.
                if let Some(args) = x.child_by_field_name("arguments") {
                    let mut c = args.walk();
                    for a in args.named_children(&mut c) {
                        if a.kind() == "identifier" {
                            if let Some(t) = type_of(text(a, src)) {
                                let kind = if is_free_name(&callee) {
                                    TouchKind::Free
                                } else if let Some(k) = lock_kind(&callee) {
                                    k
                                } else {
                                    TouchKind::PassedToCall
                                };
                                push_touch(&mut touches, ObjectTouch { type_name: t, field: None, kind, line });
                            }
                        }
                    }
                }
                if let Some(k) = lock_kind(&callee) {
                    push_touch(&mut touches, ObjectTouch { type_name: "<lock>".into(), field: Some(callee.clone()), kind: k, line });
                }
                true
            }
            "field_expression" => {
                let arg = x.child_by_field_name("argument");
                let field = x.child_by_field_name("field").map(|f| text(f, src).to_string());
                if let (Some(arg), Some(field)) = (arg, field) {
                    if arg.kind() == "identifier" {
                        if let Some(t) = type_of(text(arg, src)) {
                            let kind = if is_write_position(x) { TouchKind::Write } else { TouchKind::Read };
                            let (line, _) = lines(x);
                            push_touch(&mut touches, ObjectTouch { type_name: t, field: Some(field), kind, line });
                        }
                    }
                }
                true
            }
            "identifier" => {
                let s = text(x, src);
                if !env.contains_key(s) && !is_macro_like(s) && !in_call_position(x) && seen_refs.insert(s.to_string()) {
                    refs.push(s.to_string());
                }
                true
            }
            "assignment_expression" | "init_declarator" => {
                // `p = malloc(...)` / `struct foo *p = foo_new(...)`: Alloc on p's type.
                let (lhs, rhs) = if x.kind() == "assignment_expression" {
                    (x.child_by_field_name("left"), x.child_by_field_name("right"))
                } else {
                    (x.child_by_field_name("declarator"), x.child_by_field_name("value"))
                };
                if let (Some(lhs), Some(rhs)) = (lhs, rhs) {
                    let rhs = if rhs.kind() == "cast_expression" { rhs.child_by_field_name("value").unwrap_or(rhs) } else { rhs };
                    if rhs.kind() == "call_expression" {
                        let callee = rhs.child_by_field_name("function").map(|f| text(f, src).to_string()).unwrap_or_default();
                        if is_alloc_name(&callee) {
                            if let Some(nm) = declarator_name(lhs, src) {
                                if let Some(t) = type_of(&nm) {
                                    let (line, _) = lines(x);
                                    push_touch(&mut touches, ObjectTouch { type_name: t, field: None, kind: TouchKind::Alloc, line });
                                }
                            }
                        }
                    }
                }
                true
            }
            _ => true,
        }
    });

    let (ls, le) = lines(n);
    let id = crate::function_id(rel, &name, ls);
    if !refs.is_empty() {
        refs_out.insert(id, refs);
    }
    Some(FunctionRecord {
        id,
        file: rel.to_path_buf(),
        name,
        signature,
        params,
        return_type,
        line_start: ls,
        line_end: le,
        body_hash: hash(text(body, src).as_bytes()),
        is_static,
        calls,
        entry: None,
        reachable: false,
        call_depth: None,
        compiled: None,
        excluded: false,
        touches,
    })
}

/// A call-shaped node that only wraps a name: the `function` of an
/// enclosing call (`PREFIX(f)(args)`).
fn is_name_wrapper(x: Node) -> bool {
    x.parent().map(|p| p.kind() == "call_expression" && p.child_by_field_name("function").map(|f| f.id() == x.id()).unwrap_or(false)).unwrap_or(false)
}

/// An identifier that names what is being called, or the name inside a
/// macro wrapper (`PREFIX(f)`), rather than a value being referenced.
fn in_call_position(id: Node) -> bool {
    let Some(p) = id.parent() else { return false };
    if p.kind() == "call_expression" {
        return p.child_by_field_name("function").map(|f| f.id() == id.id()).unwrap_or(false);
    }
    p.kind() == "argument_list" && p.parent().map(is_name_wrapper).unwrap_or(false)
}

/// Identifiers referenced in an initializer, deduplicated, macro-like
/// names and callees excluded.
fn identifiers_in<'a>(v: Node<'a>, src: &'a [u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    walk(v, &mut |x| {
        if x.kind() == "identifier" {
            let s = text(x, src);
            if !is_macro_like(s) && !in_call_position(x) && seen.insert(s.to_string()) {
                out.push(s.to_string());
            }
        }
        true
    });
    out
}

/// Names a tree defines as `static` (`#define local static`, `#define
/// PRIVATE static inline`). Projects hide the keyword behind a word of
/// their own; which word is theirs to choose, so it is read from their
/// `#define`s and never guessed.
pub fn static_aliases(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix('#').map(str::trim_start).and_then(|r| r.strip_prefix("define")) else { continue };
        let mut words = rest.split_whitespace();
        let (Some(name), Some(value)) = (words.next(), words.next()) else { continue };
        if value == "static" && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            out.push(name.to_string());
        }
    }
    out
}

/// A definition written with one of the tree's aliases for `static`
/// before its name is static.
pub fn apply_static_aliases(functions: &mut [FunctionRecord], aliases: &HashSet<String>) {
    if aliases.is_empty() {
        return;
    }
    for f in functions.iter_mut().filter(|f| !f.is_static) {
        let head = f.signature.split(f.name.as_str()).next().unwrap_or("");
        if head.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| aliases.contains(w)) {
            f.is_static = true;
        }
    }
}

/// Is this field expression being assigned to (or ++/--, or compound-assigned)?
fn is_write_position(x: Node) -> bool {
    let mut cur = x;
    while let Some(p) = cur.parent() {
        match p.kind() {
            "assignment_expression" => return p.child_by_field_name("left").map(|l| l.id() == cur.id()).unwrap_or(false),
            "update_expression" => return true,
            // Index into a field array: still a write if the subscript is on the left.
            "subscript_expression" | "parenthesized_expression" | "pointer_expression" => cur = p,
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trees_own_word_for_static_is_read_from_its_defines() {
        let text = "#define local static\n#  define PRIVATE static inline\n#define EXPORT __attribute__((visibility(\"default\")))\n#define STATIC\n#define f(x) static\n#define N 4\n";
        assert_eq!(static_aliases(text), vec!["local", "PRIVATE"]);
        let func = |name: &str, signature: &str| FunctionRecord {
            id: uuid::Uuid::new_v4(), file: PathBuf::from("a.c"), name: name.into(), signature: signature.into(), params: vec![], return_type: String::new(), line_start: 1, line_end: 2, body_hash: String::new(), is_static: false,
            calls: vec![], entry: None, reachable: false, call_depth: None, compiled: None, excluded: false, touches: vec![],
        };
        let mut fns = vec![func("check", "local int check(strm)"), func("api", "int EXPORT api(int x)"), func("helper", "PRIVATE void helper(void)"), func("localize", "int localize(int local_x)"), func("guess", "STATIC int guess(void)")];
        apply_static_aliases(&mut fns, &static_aliases(text).into_iter().collect());
        let stat: Vec<&str> = fns.iter().filter(|f| f.is_static).map(|f| f.name.as_str()).collect();
        assert_eq!(stat, vec!["check", "helper"], "only what the tree defines as static; a conventional-looking word it defines otherwise is not guessed at");
    }
}
