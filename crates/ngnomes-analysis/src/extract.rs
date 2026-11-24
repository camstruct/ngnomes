//! Per-file extraction: functions, declarations, types, calls, touches.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use ngnomes_core::domain::{FunctionRecord, ObjectTouch, Param, TouchKind, TypeKind, TypeRecord, TypedefRecord};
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

/// A member access more than one step deep: `data->state.ctx` is the
/// fields `state`, `ctx` from an identifier of type `base`. The touch it
/// stands for is on the struct the last field belongs to, which only
/// the tree's type records can say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub base: String,
    pub fields: Vec<String>,
    pub kind: TouchKind,
    pub line: u32,
    pub callee: Option<String>,
}

/// The identifier a member access starts from and the fields it goes
/// through: `a->b.c[i].d` is `a` and `b`, `c`, `d`.
fn chain_of<'a>(x: Node<'a>, src: &'a [u8]) -> Option<(&'a str, Vec<String>)> {
    let mut fields = Vec::new();
    let mut cur = x;
    loop {
        match cur.kind() {
            "field_expression" => {
                fields.push(text(cur.child_by_field_name("field")?, src).to_string());
                cur = cur.child_by_field_name("argument")?;
            }
            "subscript_expression" => cur = cur.child_by_field_name("argument")?,
            "parenthesized_expression" => cur = cur.named_child(0)?,
            "identifier" => {
                fields.reverse();
                return (!fields.is_empty()).then(|| (text(cur, src), fields));
            }
            _ => return None,
        }
    }
}

/// Turn the member chains extraction recorded into touches, now that
/// the types of the whole tree are known: each step is looked up in the
/// struct the step before it names. A chain through a type the tree
/// does not define (a library's struct, a field declared by a macro) is
/// dropped where it stops being known.
pub fn resolve_chains(facts: &mut Facts) {
    if facts.chains.is_empty() {
        return;
    }
    let mut members: HashMap<&str, HashMap<&str, String>> = HashMap::new();
    for t in &facts.types {
        let fields = members.entry(t.name.as_str()).or_default();
        for f in &t.fields {
            // A member whose type is written in place (`struct { struct
            // node *head; } q;`) is of no named type: what stands before
            // the brace is all there is, not the first type inside it.
            fields.entry(f.name.as_str()).or_insert_with(|| base_type(f.type_text.split('{').next().unwrap_or("")));
        }
    }
    let canonical = |name: &str| -> String {
        let mut cur = name.to_string();
        // A typedef names a struct; a few steps at most.
        for _ in 0..4 {
            if members.contains_key(cur.as_str()) {
                break;
            }
            match facts.typedef_aliases.get(&cur) {
                Some(next) if *next != cur => cur = next.clone(),
                _ => break,
            }
        }
        cur
    };
    let mut resolved: HashMap<Uuid, Vec<ObjectTouch>> = HashMap::new();
    for (id, chains) in &facts.chains {
        for c in chains {
            let mut owner = canonical(&c.base);
            let (last, through) = c.fields.split_last().expect("a chain has fields");
            let mut known = true;
            for field in through {
                match members.get(owner.as_str()).and_then(|fs| fs.get(field.as_str())) {
                    Some(next) if !next.is_empty() => owner = canonical(next),
                    _ => {
                        known = false;
                        break;
                    }
                }
            }
            if known && members.get(owner.as_str()).map(|fs| fs.contains_key(last.as_str())).unwrap_or(false) {
                resolved.entry(*id).or_default().push(ObjectTouch { type_name: owner, field: Some(last.clone()), kind: c.kind, line: c.line, callee: c.callee.clone() });
            }
        }
    }
    for f in &mut facts.functions {
        let Some(found) = resolved.remove(&f.id) else { continue };
        for t in found {
            if !f.touches.iter().any(|o| o.type_name == t.type_name && o.field == t.field && o.kind == t.kind && o.callee == t.callee) {
                f.touches.push(t);
            }
        }
    }
    facts.chains.clear();
}

/// One name for each struct, in every touch. A direct access is filed
/// under the type its variable is declared with, which in a tree that
/// declares through typedefs is one of several names for one struct
/// (`struct _doc`, `doc_t`, `docPtr`); a member chain is filed under the
/// struct's own. Left so, the writers of a field under one name never
/// meet its readers under another. Every touch gets the name the
/// struct's record carries, and the record lists the names that lead to
/// it, for whoever has a declaration to resolve.
pub fn name_types(facts: &mut Facts) {
    let records: HashSet<String> = facts.types.iter().map(|t| t.name.clone()).collect();
    let canonical = |name: &str| -> String {
        let mut cur = name;
        // A typedef of a typedef of a pointer to a struct: a few steps at most.
        for _ in 0..8 {
            if records.contains(cur) {
                break;
            }
            match facts.typedef_aliases.get(cur) {
                Some(next) if next != cur => cur = next,
                _ => break,
            }
        }
        cur.to_string()
    };
    for f in &mut facts.functions {
        let mut seen: HashSet<(String, Option<String>, TouchKind, Option<String>)> = HashSet::new();
        let mut renamed = false;
        for t in &mut f.touches {
            if !records.contains(t.type_name.as_str()) {
                let name = canonical(&t.type_name);
                if name != t.type_name {
                    t.type_name = name;
                    renamed = true;
                }
            }
        }
        // Two accesses that differed only in the name of the type are one.
        if renamed {
            f.touches.retain(|t| seen.insert((t.type_name.clone(), t.field.clone(), t.kind, t.callee.clone())));
        }
    }
    let mut names: HashMap<String, Vec<String>> = HashMap::new();
    for alias in facts.typedef_aliases.keys() {
        let name = canonical(alias);
        if name != *alias && records.contains(name.as_str()) {
            names.entry(name).or_default().push(alias.clone());
        }
    }
    for t in &mut facts.types {
        if let Some(mut aliases) = names.get(&t.name).cloned() {
            aliases.sort();
            t.aliases = aliases;
        }
    }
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
        if lang_for(rel).is_none() {
            continue;
        }
        match std::fs::read(root.join(rel)) {
            Ok(bytes) => extract_bytes(rel, &bytes, &mut facts, &mut declarations, &mut aliases),
            Err(e) => facts.problems.push((rel.clone(), e.to_string())),
        }
    }
    apply_static_aliases(&mut facts.functions, &aliases);
    Ok(Extracted { facts, declarations })
}

/// The raw facts of sources held in memory, by the names given: for
/// text that is not a file of the tree (a reproducer's driver).
pub fn extract_texts(sources: &[(PathBuf, Vec<u8>)]) -> Facts {
    let mut facts = Facts::default();
    let mut declarations = Declarations::default();
    let mut aliases: HashSet<String> = HashSet::new();
    for (rel, bytes) in sources {
        extract_bytes(rel, bytes, &mut facts, &mut declarations, &mut aliases);
    }
    apply_static_aliases(&mut facts.functions, &aliases);
    facts.declarations = declarations;
    facts
}

fn extract_bytes(rel: &Path, bytes: &[u8], facts: &mut Facts, declarations: &mut Declarations, aliases: &mut HashSet<String>) {
    let Some(lang) = lang_for(rel) else { return };
    // A source in another encoding (an accented name in a comment of a
    // file saved as Latin-1) is read with each stray byte replaced.
    // Line numbers stay as they are, and every node's text is then
    // text: a node holding such a byte would otherwise read as empty,
    // and with it the signature and the hash of the function around it.
    let decoded;
    let bytes = match std::str::from_utf8(bytes) {
        Ok(_) => bytes,
        Err(_) => {
            decoded = String::from_utf8_lossy(bytes).into_owned().into_bytes();
            &decoded
        }
    };
    aliases.extend(static_aliases(&String::from_utf8_lossy(bytes)));
    let Some(tree) = parse(lang, bytes) else {
        facts.problems.push((rel.to_path_buf(), "parse failed".into()));
        return;
    };
    facts.files_parsed += 1;
    extract_file(rel, lang, bytes, tree.root_node(), facts, declarations);
    facts.callees.read(bytes, tree.root_node());
    recover_missing(rel, lang, bytes, facts, declarations);
}

/// `src` with the conditional-compilation directives inside the given
/// line ranges blanked (line numbers kept). With `first_branch`, the code
/// of every `#else` and `#elif` branch goes too, so that alternatives
/// which each open a block leave one of them.
fn without_conditionals(src: &str, ranges: &[(u32, u32)], first_branch: bool) -> String {
    let mut out = String::with_capacity(src.len());
    // One entry per open conditional: whether a later branch has begun.
    let mut open: Vec<bool> = Vec::new();
    let mut continued = false;
    for (i, line) in src.split_inclusive('\n').enumerate() {
        let n = i as u32 + 1;
        let inside = ranges.iter().any(|&(s, e)| n >= s && n <= e);
        let t = line.trim_start();
        let directive = t.strip_prefix('#').map(|r| r.trim_start()).and_then(|r| ["ifdef", "ifndef", "if", "elif", "else", "endif"].into_iter().find(|d| r.starts_with(d) && !r[d.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')));
        let mut blank = false;
        if inside && continued {
            blank = true;
        } else if inside {
            if let Some(d) = directive {
                match d {
                    "if" | "ifdef" | "ifndef" => open.push(false),
                    "elif" | "else" => {
                        if let Some(later) = open.last_mut() {
                            *later = true;
                        }
                    }
                    _ => {
                        open.pop();
                    }
                }
                blank = true;
            } else if first_branch && open.iter().any(|later| *later) {
                blank = true;
            }
        } else {
            open.clear();
        }
        continued = blank && inside && line.trim_end().ends_with('\\') && (continued || directive.is_some());
        if blank {
            out.extend(line.chars().map(|c| if c == '\n' || c == '\r' { c } else { ' ' }));
        } else {
            out.push_str(line);
        }
    }
    out
}

/// The functions the grammar gave up on, each read again on its own.
/// What loses a function is usually not in it: an earlier construct
/// derails the parse of the file and error recovery swallows what
/// follows. Alone, most such functions parse. Those that still do not
/// are tried with the conditional compilation inside them taken out (a
/// directive in the middle of an expression, branches that each open a
/// block): both branches kept where that parses, otherwise the first.
/// These are the functions that most need their facts: the portable,
/// configurable core of a project.
///
/// One result per definition, in order. Each is read from the first
/// line of its declaration, which may be above the line the scanner
/// found its name on (`static int` on a line of its own), and only its
/// own lines are parsed: the line numbers are put right afterwards. What
/// it holds beside the record (its member chains, its references, its
/// dispatches) goes under the record's id.
fn reparse(rel: &Path, lang: Lang, src: &str, defs: &[crate::fallback::ScannedDef], chains_out: &mut HashMap<Uuid, Vec<Chain>>, refs_out: &mut HashMap<Uuid, Vec<String>>, arms_out: &mut HashMap<Uuid, crate::arms::FunctionArms>) -> Vec<Option<FunctionRecord>> {
    let lines_of: Vec<&str> = src.split_inclusive('\n').collect();
    // A line above the name that is part of the declaration: not blank,
    // not a directive, not the end of something else, not a comment's end.
    let leads_in = |line: &str| {
        let t = line.trim();
        !(t.is_empty() || t.starts_with('#') || t.ends_with(';') || t.ends_with('}') || t.ends_with('{') || t.ends_with("*/") || t.starts_with("//"))
    };
    defs.iter()
        .map(|d| {
            let name_line = (d.line_start as usize).saturating_sub(1);
            let to = (d.line_end as usize).min(lines_of.len());
            if name_line >= to {
                return None;
            }
            let mut from = name_line;
            while from > 0 && name_line - from < MAX_LEAD_IN && leads_in(lines_of[from - 1]) {
                from -= 1;
            }
            let alone: String = lines_of[from..to].concat();
            let span = [(1, (to - from) as u32)];
            for reading in 0..3 {
                let text = match reading {
                    0 => alone.clone(),
                    1 => without_conditionals(&alone, &span, false),
                    _ => without_conditionals(&alone, &span, true),
                };
                if reading > 0 && text == alone {
                    // No conditional in it: there is nothing else to try.
                    break;
                }
                let Some(tree) = parse(lang, text.as_bytes()) else { continue };
                let (mut refs, mut chains) = (HashMap::new(), HashMap::new());
                let mut got: Option<FunctionRecord> = None;
                let mut arms = None;
                walk(tree.root_node(), &mut |n| {
                    if n.kind() != "function_definition" || got.is_some() {
                        return got.is_none();
                    }
                    let (_, le) = lines(n);
                    if let Some(f) = function_record(rel, lang, text.as_bytes(), n, &mut refs, &mut chains) {
                        // The whole function, not a piece error recovery cut off.
                        if f.name == d.name && le as usize + from + 2 >= d.line_end as usize {
                            arms = crate::arms::of_definition(n, text.as_bytes());
                            got = Some(f);
                        }
                    }
                    false
                });
                let Some(mut f) = got else { continue };
                // Under the id the scanner's span gives the function, on the lines it has in the file.
                let id = crate::function_id(rel, &d.name, d.line_start);
                let shift = from as u32;
                if let Some(mut c) = chains.remove(&f.id) {
                    c.iter_mut().for_each(|c| c.line += shift);
                    chains_out.insert(id, c);
                }
                if let Some(r) = refs.remove(&f.id) {
                    refs_out.insert(id, r);
                }
                if let Some(mut a) = arms {
                    a.shift(shift);
                    a.recovered = true;
                    arms_out.insert(id, a);
                }
                f.id = id;
                f.line_start += shift;
                f.line_end += shift;
                f.touches.iter_mut().for_each(|t| t.line += shift);
                return Some(f);
            }
            None
        })
        .collect()
}

/// Lines above its name a declaration may begin on.
const MAX_LEAD_IN: usize = 4;

/// Add definitions and prototypes the grammar missed (K&R style, macro
/// decoration, error recovery swallowing the rest of a file).
fn recover_missing(rel: &Path, lang: Lang, bytes: &[u8], facts: &mut Facts, decls: &mut Declarations) {
    let src = String::from_utf8_lossy(bytes);
    let is_header = ngnomes_core::scope::is_header(rel);
    if is_header {
        let names = crate::fallback::scan_prototypes(&src);
        if !names.is_empty() {
            decls.by_file.entry(rel.to_path_buf()).or_default().extend(names);
        }
    }
    let mut covered: Vec<(u32, u32)> = facts.functions.iter().filter(|f| f.file == rel).map(|f| (f.line_start, f.line_end)).collect();
    // A definition is one the grammar missed when no function it found
    // lies on the same lines. A name the file already has does not rule
    // it out: a file that defines a function once per branch of a
    // conditional (the implementation, and a stub for the build without
    // it) has the name twice, and the grammar often reads only the stub.
    // Such alternatives have a conditional directive between them; a
    // macro used again and again down a file (a test per use, a table
    // per use) does not, and is one name as before.
    let directives: Vec<u32> = src.lines().enumerate().filter(|(_, l)| l.trim_start().strip_prefix('#').map(|r| r.trim_start()).is_some_and(|r| r.starts_with("if") || r.starts_with("el") || r.starts_with("endif"))).map(|(i, _)| i as u32 + 1).collect();
    let named: Vec<(String, u32, u32)> = facts.functions.iter().filter(|f| f.file == rel).map(|f| (f.name.clone(), f.line_start, f.line_end)).collect();
    let alternative = |d: &crate::fallback::ScannedDef| named.iter().filter(|(name, _, _)| name == &d.name).all(|&(_, s, e)| {
        let (from, to) = if e < d.line_start { (e, d.line_start) } else { (d.line_end, s) };
        directives.iter().any(|n| from < *n && *n < to)
    });
    let unseen = |d: &crate::fallback::ScannedDef, covered: &[(u32, u32)]| !covered.iter().any(|&(s, e)| d.line_start <= e && d.line_end >= s) && alternative(d);
    let mut missed: Vec<crate::fallback::ScannedDef> = crate::fallback::scan_definitions(&src).into_iter().filter(|d| unseen(d, &covered)).collect();
    // The scanner matches braces over every branch of a conditional. A
    // function whose alternatives each open a block (`#if A` / `if(x) {`
    // / `#else` / `if(y) {` / `#endif`) has one brace too many and no
    // end it can find: such a function is in no list yet. The text with
    // the first branch of every conditional alone has it.
    covered.extend(missed.iter().map(|d| (d.line_start, d.line_end)));
    // The text the calls of a definition found in the first branch alone
    // are read from, by its place in `missed`.
    let mut calls_from: HashMap<usize, String> = HashMap::new();
    let first_branch = without_conditionals(&src, &[(1, u32::MAX)], true);
    if first_branch != src {
        let lines_of: Vec<&str> = src.split_inclusive('\n').collect();
        let first_lines: Vec<&str> = first_branch.split_inclusive('\n').collect();
        for mut d in crate::fallback::scan_definitions(&first_branch) {
            if !unseen(&d, &covered) || missed.iter().any(|m| m.name == d.name) {
                continue;
            }
            // Its body as the file has it: what is hashed is the function,
            // with every branch.
            let (from, to) = ((d.line_start as usize).saturating_sub(1), (d.line_end as usize).min(lines_of.len()));
            if from >= to {
                continue;
            }
            let whole = lines_of[from..to].concat();
            let code = crate::fallback::blank_noise(&whole);
            // A signature written once per branch (`#ifdef W` / `int f(…) {`
            // / `#else` / `int f(…) {`) leaves the later ones inside the body
            // as the file has it, where they would read as calls of the
            // function's own name. Its calls are read from its code, every
            // branch of it, without those lines (code of a later branch that
            // opens a definition of the name) and without its comments and
            // literals: a call of the name in any branch stays one, and a
            // comment that names the function is none.
            let mut calls_text = String::with_capacity(code.len());
            for (i, line) in code.split_inclusive('\n').enumerate() {
                let later = first_lines.get(from + i).is_some_and(|l| l.trim().is_empty()) && !line.trim().is_empty() && !line.trim_start().starts_with('#');
                if later && crate::fallback::opens_definition_of(line, &d.name) {
                    calls_text.extend(line.chars().map(|c| if c == '\n' || c == '\r' { c.to_string() } else { " ".repeat(c.len_utf8()) }));
                } else {
                    calls_text.push_str(line);
                }
            }
            // From its opening brace, the first outside a comment or a
            // string: the name in its own signature is no call of it.
            match code.find('{') {
                Some(at) => {
                    calls_from.insert(missed.len(), calls_text[at..].to_string());
                    d.body = whole[at..].to_string();
                }
                None => {
                    calls_from.insert(missed.len(), calls_text);
                    d.body = whole;
                }
            }
            covered.push((d.line_start, d.line_end));
            missed.push(d);
        }
    }
    if missed.is_empty() {
        return;
    }
    let read = reparse(rel, lang, &src, &missed, &mut facts.chains, &mut facts.refs, &mut facts.arms);
    for (n, (d, again)) in missed.into_iter().zip(read).enumerate() {
        facts.recovered_functions += 1;
        // The scanner's span, name and body hash stand; what the second
        // reading adds is what the scanner cannot see: typed parameters
        // and touches, and calls the token scan missed.
        let mut calls = crate::fallback::callees(calls_from.get(&n).unwrap_or(&d.body));
        let (params, return_type, touches, is_static) = match again {
            Some(f) => {
                for c in f.calls {
                    if !calls.contains(&c) {
                        calls.push(c);
                    }
                }
                (f.params, f.return_type, f.touches, f.is_static)
            }
            None => (d.params.iter().map(|p| Param { name: p.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("").to_string(), type_text: p.clone() }).collect(), String::new(), vec![], false),
        };
        facts.functions.push(FunctionRecord {
            id: crate::function_id(rel, &d.name, d.line_start),
            file: rel.to_path_buf(),
            name: d.name.clone(),
            signature: d.signature,
            params,
            return_type,
            line_start: d.line_start,
            line_end: d.line_end,
            body_hash: hash(d.body.as_bytes()),
            is_static: d.is_static || is_static,
            calls,
            entry: None,
            reachable: false,
            call_depth: None,
            compiled: None,
            excluded: false,
            touches,
            arm_differences: vec![],
        });
    }
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn extract_file(rel: &Path, lang: Lang, src: &[u8], root: Node, facts: &mut Facts, decls: &mut Declarations) {
    let is_header = ngnomes_core::scope::is_header(rel);
    walk(root, &mut |n| {
        match n.kind() {
            "function_definition" => {
                if let Some(f) = function_record(rel, lang, src, n, &mut facts.refs, &mut facts.chains) {
                    if let Some(a) = crate::arms::of_definition(n, src) {
                        facts.arms.insert(f.id, a);
                    }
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
            "alias_declaration" => {
                // C++ `using foo_t = struct foo;`: a type name like a typedef's.
                if let (Some(name), Some(ty)) = (n.child_by_field_name("name"), n.child_by_field_name("type")) {
                    let (line, _) = lines(n);
                    facts.typedefs.push(TypedefRecord { name: text(name, src).to_string(), target: squeezed(text(ty, src)), file: rel.to_path_buf(), line });
                }
                true
            }
            "type_definition" => {
                facts.typedefs.extend(typedef_records(rel, src, n));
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
                                    // No tag: the alias *is* the type's name.
                                    if let Some(t) = type_record_as(rel, src, ty, Some(alias.clone())) {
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
    type_record_as(rel, src, n, None)
}

/// Text with its runs of white space made one space.
fn squeezed(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The names a `typedef` declares, one record per declarator, function
/// types and pointers to them included: `typedef const struct link *link_p,
/// link_t[2];` is `link_p` for `const struct link *` and `link_t` for
/// `const struct link [2]`. A struct, union or enum the typedef defines is
/// its keyword and tag in the target, not its body.
fn typedef_records(rel: &Path, src: &[u8], n: Node) -> Vec<TypedefRecord> {
    let Some(ty) = n.child_by_field_name("type") else { return Vec::new() };
    let specifier = match ty.kind() {
        "struct_specifier" | "union_specifier" | "enum_specifier" | "class_specifier" if ty.child_by_field_name("body").is_some() => {
            let keyword = ty.kind().trim_end_matches("_specifier");
            match ty.child_by_field_name("name") {
                Some(tag) => format!("{keyword} {}", text(tag, src)),
                None => keyword.to_string(),
            }
        }
        _ => squeezed(text(ty, src)),
    };
    // Qualifiers are children of the typedef beside its type (`typedef const char *cstr;`).
    let mut cur = n.walk();
    let qualifiers: Vec<String> = n.children(&mut cur).filter(|c| c.kind() == "type_qualifier").map(|c| text(c, src).to_string()).collect();
    let base = qualifiers.into_iter().chain(std::iter::once(specifier)).collect::<Vec<_>>().join(" ");
    let (line, _) = lines(n);
    let mut cur = n.walk();
    n.children_by_field_name("declarator", &mut cur)
        .filter_map(|d| {
            let name = declarator_name(d, src)?;
            let written = text(d, src);
            // The declarator without its name: what it adds to the type.
            let at = written.match_indices(name.as_str()).find(|(i, _)| {
                let before = written[..*i].chars().next_back();
                let after = written[i + name.len()..].chars().next();
                !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            });
            let rest = match at {
                Some((i, _)) => squeezed(&format!("{}{}", &written[..i], &written[i + name.len()..])),
                None => String::new(),
            };
            let target = if rest.is_empty() { base.clone() } else { format!("{base} {rest}") };
            Some(TypedefRecord { name, target, file: rel.to_path_buf(), line })
        })
        .collect()
}

/// The record of a struct, union, enum or class with a body, under its
/// own tag or, for one that has none (`typedef struct { … } name_t;`),
/// under the name its typedef gives it. Much C is written the second
/// way, and a type without a record has no object, no comparison and no
/// member chain through it.
fn type_record_as(rel: &Path, src: &[u8], n: Node, known_as: Option<String>) -> Option<TypeRecord> {
    let body = n.child_by_field_name("body")?;
    let name = n.child_by_field_name("name").map(|x| text(x, src).to_string()).or(known_as)?;
    let kind = match n.kind() {
        "struct_specifier" => TypeKind::Struct,
        "union_specifier" => TypeKind::Union,
        "enum_specifier" => TypeKind::Enum,
        _ => TypeKind::Class,
    };
    let mut fields = Vec::new();
    collect_fields(body, src, &mut fields);
    let (ls, le) = lines(n);
    Some(TypeRecord { id: Uuid::new_v4(), file: rel.to_path_buf(), name, kind, fields, line_start: ls, line_end: le, aliases: vec![] })
}

/// The members declared in a struct, union or enum body. A member inside
/// a conditional-compilation block is a member in some build, so every
/// branch is read: which build this is, the facts do not say here.
fn collect_fields(body: Node, src: &[u8], fields: &mut Vec<Param>) {
    let mut cur = body.walk();
    for c in body.named_children(&mut cur) {
        match c.kind() {
            "field_declaration" => {
                let ty = c.child_by_field_name("type").map(|t| text(t, src).to_string()).unwrap_or_default();
                // Whether the declaration names a member at all, new or
                // seen before in another branch of a conditional.
                let mut declared = false;
                let mut dc = c.walk();
                for d in c.named_children(&mut dc) {
                    if d.kind().ends_with("declarator") || d.kind() == "field_identifier" {
                        if let Some(nm) = declarator_name(d, src) {
                            declared = true;
                            let decl_text = text(d, src);
                            let suffix = decl_text.strip_prefix(&nm).unwrap_or("");
                            let stars = decl_text.chars().take_while(|c| *c == '*').count();
                            if !fields.iter().any(|f| f.name == nm) {
                                fields.push(Param { name: nm.clone(), type_text: format!("{}{}{}", ty, "*".repeat(stars), suffix).trim().to_string() });
                            }
                        }
                    }
                }
                // A member declared through a macro that takes its name
                // (`BIT(x);` for `unsigned x:1`): no declarator, and
                // the macro's one argument is the member.
                if !declared {
                    if let Some(m) = c.child_by_field_name("type").filter(|t| t.kind() == "macro_type_specifier") {
                        let mut mc = m.walk();
                        let arg = m.named_children(&mut mc).find(|x| x.kind() == "type_descriptor").map(|x| text(x, src).trim().to_string());
                        if let Some(nm) = arg.filter(|a| !a.is_empty() && a.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') && !a.chars().next().map(|ch| ch.is_ascii_digit()).unwrap_or(true)) {
                            if !fields.iter().any(|f| f.name == nm) {
                                fields.push(Param { name: nm, type_text: ty.trim().to_string() });
                            }
                        }
                    }
                }
            }
            "enumerator" => {
                if let Some(nm) = c.child_by_field_name("name") {
                    fields.push(Param { name: text(nm, src).to_string(), type_text: "enumerator".into() });
                }
            }
            k if k.starts_with("preproc_") => collect_fields(c, src, fields),
            _ => {}
        }
    }
}

fn function_record(rel: &Path, _lang: Lang, src: &[u8], n: Node, refs_out: &mut HashMap<Uuid, Vec<String>>, chains_out: &mut HashMap<Uuid, Vec<Chain>>) -> Option<FunctionRecord> {
    let body = n.child_by_field_name("body")?;
    let declarator = n.child_by_field_name("declarator")?;
    let fd = function_declarator(declarator)?;
    let name = declared_name(fd, src)?;
    let return_type = n.child_by_field_name("type").map(|t| text(t, src).to_string()).unwrap_or_default();
    let whole = text(n, src);
    let signature = whole.get(..body.start_byte().saturating_sub(n.start_byte())).unwrap_or(whole).split_whitespace().collect::<Vec<_>>().join(" ");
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
            // Every declarator of the declaration, by its field: a plain
            // `struct foo x;` declares through a bare identifier, which
            // no node kind ending in `declarator` names.
            let mut c = d.walk();
            for ch in d.children_by_field_name("declarator", &mut c) {
                let target = if ch.kind() == "init_declarator" { ch.child_by_field_name("declarator") } else { Some(ch) };
                let name = target.and_then(|t| if t.kind() == "identifier" { Some(text(t, src).to_string()) } else { declarator_name(t, src) });
                if let Some(nm) = name {
                    env.entry(nm).or_insert_with(|| ty.clone());
                }
            }
        }
        true
    });

    // Calls and touches.
    let mut calls: Vec<String> = Vec::new();
    let mut seen_calls: HashSet<String> = HashSet::new();
    let mut touches: Vec<ObjectTouch> = Vec::new();
    let mut touch_seen: HashSet<(String, Option<String>, TouchKind, Option<String>)> = HashSet::new();
    let mut push_touch = |touches: &mut Vec<ObjectTouch>, t: ObjectTouch| {
        if t.type_name.is_empty() {
            return;
        }
        if touch_seen.insert((t.type_name.clone(), t.field.clone(), t.kind, t.callee.clone())) {
            touches.push(t);
        }
    };
    let mut chains: Vec<Chain> = Vec::new();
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
                // Arguments: struct-typed identifiers passed whole, and
                // members handed on (`f(p->buf)`, `f(a->b.c)`); free/lock by name.
                if let Some(args) = x.child_by_field_name("arguments") {
                    let mut c = args.walk();
                    for a in args.named_children(&mut c) {
                        let a = if a.kind() == "cast_expression" { a.child_by_field_name("value").unwrap_or(a) } else { a };
                        let handed = if is_free_name(&callee) { TouchKind::Free } else { TouchKind::PassedToCall };
                        if a.kind() == "identifier" {
                            if let Some(t) = type_of(text(a, src)) {
                                let kind = if handed == TouchKind::Free { handed } else { lock_kind(&callee).unwrap_or(handed) };
                                push_touch(&mut touches, ObjectTouch { type_name: t, field: None, kind, line, callee: Some(callee.clone()) });
                            }
                        } else if let Some((root, mut fields)) = chain_of(a, src) {
                            if let Some(t) = type_of(root) {
                                if fields.len() == 1 {
                                    push_touch(&mut touches, ObjectTouch { type_name: t, field: fields.pop(), kind: handed, line, callee: Some(callee.clone()) });
                                } else {
                                    chains.push(Chain { base: t, fields, kind: handed, line, callee: Some(callee.clone()) });
                                }
                            }
                        }
                    }
                }
                if let Some(k) = lock_kind(&callee) {
                    push_touch(&mut touches, ObjectTouch { type_name: "<lock>".into(), field: Some(callee.clone()), kind: k, line, callee: None });
                }
                true
            }
            "field_expression" => {
                let arg = x.child_by_field_name("argument");
                let field = x.child_by_field_name("field").map(|f| text(f, src).to_string());
                if let (Some(arg), Some(field)) = (arg, field) {
                    let kind = if is_write_position(x) { TouchKind::Write } else { TouchKind::Read };
                    let (line, _) = lines(x);
                    if arg.kind() == "identifier" {
                        if let Some(t) = type_of(text(arg, src)) {
                            push_touch(&mut touches, ObjectTouch { type_name: t, field: Some(field), kind, line, callee: None });
                        }
                    } else if let Some((root, fields)) = chain_of(x, src) {
                        // `a->b.c`: which struct `c` is a member of is
                        // settled when the tree's types are all known.
                        if let Some(t) = type_of(root) {
                            if fields.len() > 1 && !chains.iter().any(|c| c.base == t && c.fields == fields && c.kind == kind && c.callee.is_none()) {
                                chains.push(Chain { base: t, fields, kind, line, callee: None });
                            }
                        }
                    }
                }
                true
            }
            "identifier" => {
                let s = text(x, src);
                if !env.contains_key(s) && !is_macro_like(s) && !in_call_position(x) && !declared_function(x) && seen_refs.insert(s.to_string()) {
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
                                    push_touch(&mut touches, ObjectTouch { type_name: t, field: None, kind: TouchKind::Alloc, line, callee: None });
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
    if !chains.is_empty() {
        chains_out.insert(id, chains);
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
        arm_differences: vec![],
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

/// Whether an identifier is the name a declaration or a definition
/// declares: a prototype inside a body, a signature written once per
/// branch of a conditional that the grammar reads as a definition inside
/// the first, or a later function that error recovery took into the body.
/// The name may stand in parentheses of its own (`int (f)(void)`), and the
/// return type may wrap the function's declarator in others (`char
/// *f(void)`, `struct s **f(void)`, `int *(f)(void)`). Declaring a name
/// takes no function's address. A function declarator inside a parameter
/// list is left alone: in a body it is a call the grammar misread (`else
/// if (f(x) == 0) {` behind a conditional, read as the definition of a
/// function named `if`), and a reference is all the facts then have of
/// the call.
fn declared_function(id: Node) -> bool {
    let mut name = id;
    while let Some(p) = name.parent().filter(|p| p.kind() == "parenthesized_declarator") {
        name = p;
    }
    let Some(function) = name.parent().filter(|p| p.kind() == "function_declarator" && p.child_by_field_name("declarator").is_some_and(|d| d.id() == name.id())) else {
        return false;
    };
    let mut inner = function;
    while let Some(outer) = inner.parent() {
        match outer.kind() {
            "pointer_declarator" | "parenthesized_declarator" | "attributed_declarator" | "reference_declarator" if outer.child_by_field_name("declarator").is_none_or(|d| d.id() == inner.id()) => inner = outer,
            "function_definition" | "declaration" => return true,
            _ => return false,
        }
    }
    false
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
            calls: vec![], entry: None, reachable: false, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![],
        };
        let mut fns = vec![func("check", "local int check(strm)"), func("api", "int EXPORT api(int x)"), func("helper", "PRIVATE void helper(void)"), func("localize", "int localize(int local_x)"), func("guess", "STATIC int guess(void)")];
        apply_static_aliases(&mut fns, &static_aliases(text).into_iter().collect());
        let stat: Vec<&str> = fns.iter().filter(|f| f.is_static).map(|f| f.name.as_str()).collect();
        assert_eq!(stat, vec!["check", "helper"], "only what the tree defines as static; a conventional-looking word it defines otherwise is not guessed at");
    }
}

#[cfg(test)]
mod member_tests {
    use super::*;

    /// A member declared through a macro (`BIT(x);` for `unsigned x:1`)
    /// is a member: a comparison that leaves it out leaves a field out.
    #[test]
    fn a_member_declared_through_a_macro_is_a_field() {
        let src = b"#define BIT(x) unsigned x:1\nstruct cfg {\n  char *name;\n  BIT(verify);\n  BIT(cache);\n  int n;\n  struct cfg *next, **prev;\n};\n";
        let tree = parse(Lang::C, src).unwrap();
        let mut found = None;
        walk(tree.root_node(), &mut |n| {
            if n.kind() == "struct_specifier" {
                // The members' own `struct cfg` are references, without a body.
                found = type_record(Path::new("a.h"), src, n).or(found.take());
            }
            true
        });
        let t = found.unwrap();
        assert_eq!(t.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), vec!["name", "verify", "cache", "n", "next", "prev"]);
        assert_eq!(t.fields[1].type_text, "BIT(verify)");
        // A member under one name in two branches, the second through a macro that takes a type: one member, and the macro's argument is not another.
        let facts = extract_texts(&[(PathBuf::from("a.h"), b"struct item {\n#ifdef A\n  struct item *link;\n#else\n  ENTRY(conn) link;\n#endif\n  int n;\n};\n".to_vec())]);
        let item = facts.types.iter().find(|t| t.name == "item").unwrap();
        assert_eq!(item.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), vec!["link", "n"]);
        // A chain through a member whose type is written in place stops there: it is not filed under a type named inside the braces.
        let text = "struct node { int len; };\nstruct list { struct { struct node *head; int len; } q; };\nvoid list_clear(struct list *l) { l->q.len = 0; }\n";
        let mut facts = extract_texts(&[(PathBuf::from("a.c"), text.as_bytes().to_vec())]);
        resolve_chains(&mut facts);
        let f = facts.functions.iter().find(|f| f.name == "list_clear").unwrap();
        assert!(f.touches.iter().all(|t| t.type_name != "node"), "{:?}", f.touches);
    }
    #[test]
    fn members_reached_through_other_members_are_touched_in_their_own_struct() {
        let text = "struct ctx { int n; };\nstruct state {\n#ifdef USE_X\n  struct ctx *libctx;\n#else\n  int nothing;\n#endif\n  char *url; int count; };\nstruct conn { struct ctx *held; };\nstruct easy { struct state state; struct conn *conn; struct conn *pool[4]; };\ntypedef struct easy easy_t;\nvoid lib_free(struct ctx *c);\nvoid use(struct ctx *c);\nvoid easy_close(easy_t *data) { lib_free(data->state.libctx); free((void *)data->state.url); data->state.count = 0; }\nvoid conn_setup(struct easy *data, int i) { use(data->state.libctx); data->conn->held = data->state.libctx; data->pool[i]->held = 0; use(data->unknown.thing); }\n";
        let mut facts = extract_texts(&[(PathBuf::from("a.c"), text.as_bytes().to_vec())]);
        resolve_chains(&mut facts);
        let touches = |name: &str| -> Vec<(String, String, TouchKind, Option<String>)> {
            let f = facts.functions.iter().find(|f| f.name == name).unwrap();
            let mut v: Vec<_> = f.touches.iter().filter_map(|t| t.field.clone().map(|field| (t.type_name.clone(), field, t.kind, t.callee.clone()))).collect();
            v.sort_by(|a, b| (&a.0, &a.1, a.2 as u8, &a.3).cmp(&(&b.0, &b.1, b.2 as u8, &b.3)));
            v
        };
        let t = |ty: &str, field: &str, kind: TouchKind, callee: Option<&str>| (ty.to_string(), field.to_string(), kind, callee.map(str::to_string));
        use TouchKind::{Free, PassedToCall, Read, Write};
        // Through a typedef of the outer struct, into the embedded one: the
        // member is released, by the function it is handed to.
        assert_eq!(touches("easy_close"), vec![t("easy_t", "state", Read, None), t("state", "count", Write, None), t("state", "libctx", Read, None), t("state", "libctx", Free, Some("lib_free")), t("state", "url", Read, None), t("state", "url", Free, Some("free"))]);
        // Handed on, stored in another object through a pointer member and
        // through an array of them; a member of nothing the tree defines is dropped.
        assert_eq!(touches("conn_setup"), vec![t("conn", "held", Write, None), t("easy", "conn", Read, None), t("easy", "pool", Read, None), t("easy", "state", Read, None), t("easy", "unknown", Read, None), t("state", "libctx", Read, None), t("state", "libctx", PassedToCall, Some("use"))]);
        assert!(facts.chains.is_empty());
        // A member declared under a conditional is a member, whichever branch it is in.
        let state = facts.types.iter().find(|t| t.name == "state").unwrap();
        assert_eq!(state.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), vec!["libctx", "nothing", "url", "count"]);
    }
    #[test]
    fn a_conditional_inside_an_expression_does_not_hide_what_is_handed_on() {
        let text = "struct ctx { int n; };\nstruct state { struct ctx *libctx; char *propq; };\nstruct easy { struct state state; };\nstruct octx { void *ssl_ctx; };\nint init(struct octx *octx, struct easy *data, int m)\n{\n  octx->ssl_ctx =\n#ifdef HAS_PROVIDERS\n    data->state.libctx ?\n    SSL_CTX_new_ex(data->state.libctx, data->state.propq, m):\n#endif\n    SSL_CTX_new(m);\n  return 0;\n}\n";
        let mut facts = extract_texts(&[(PathBuf::from("a.c"), text.as_bytes().to_vec())]);
        resolve_chains(&mut facts);
        let f = facts.functions.iter().find(|f| f.name == "init").unwrap();
        assert!(f.calls.contains(&"SSL_CTX_new_ex".to_string()) && f.calls.contains(&"SSL_CTX_new".to_string()), "{:?}", f.calls);
        let handed: Vec<(&str, &str)> = f.touches.iter().filter(|t| t.kind == TouchKind::PassedToCall).filter_map(|t| Some((t.field.as_deref()?, t.callee.as_deref()?))).collect();
        assert_eq!(handed, vec![("libctx", "SSL_CTX_new_ex"), ("propq", "SSL_CTX_new_ex")], "{:?}", f.touches);
    }
    #[test]
    fn a_function_the_grammar_gives_up_on_is_read_again_without_its_conditionals() {
        // What the scanner hands over is a name and a span. The lines
        // before the function are broken on purpose: alone, with its own
        // branches that each open a block reduced to the first, it parses.
        let text = "struct ctx { int n; };\nstruct state { struct ctx *libctx; };\nstruct easy { struct state state; int flags; };\nint broken(int m) { if(m) { {{ return 1;\nint init(struct easy *data, int m)\n{\n#ifdef A\n  if(m) {\n#else\n  if(!m) {\n#endif\n    use_new(data->state.libctx);\n    data->flags = 1;\n  }\n  return 0;\n}\n";
        let def = crate::fallback::ScannedDef { name: "init".into(), line_start: 5, line_end: 16, is_static: false, signature: String::new(), params: vec![], body: String::new() };
        let (mut chains, mut refs) = (HashMap::new(), HashMap::new());
        let read = reparse(Path::new("a.c"), Lang::C, text, std::slice::from_ref(&def), &mut chains, &mut refs, &mut HashMap::new());
        let f = read[0].as_ref().expect("the function is read on its own");
        assert_eq!((f.line_start, f.line_end), (5, 16), "on the lines it has in the file");
        assert_eq!(f.params.iter().map(|p| (p.name.as_str(), p.type_text.as_str())).collect::<Vec<_>>(), vec![("data", "struct easy *data"), ("m", "int m")]);
        assert_eq!(f.calls, vec!["use_new"]);
        assert!(f.touches.iter().any(|t| t.type_name == "easy" && t.field.as_deref() == Some("flags") && t.kind == TouchKind::Write), "{:?}", f.touches);
        // The member one step down is a chain, filed under the id the scanner's span gives the function.
        let id = crate::function_id(Path::new("a.c"), "init", 5);
        assert_eq!(chains.get(&id).map(|c| c.iter().map(|c| (c.fields.join("."), c.kind, c.line, c.callee.clone())).collect::<Vec<_>>()), Some(vec![("state.libctx".to_string(), TouchKind::PassedToCall, 12, Some("use_new".to_string())), ("state.libctx".to_string(), TouchKind::Read, 12, None)]));
        // A span that holds no function yields nothing.
        let nothing = crate::fallback::ScannedDef { name: "absent".into(), line_start: 1, line_end: 3, ..def.clone() };
        assert_eq!(reparse(Path::new("a.c"), Lang::C, text, &[nothing], &mut chains, &mut refs, &mut HashMap::new()).iter().flatten().count(), 0);
        // Directives are blanked in place: a continued one whole, an else branch only when asked.
        let src = "a\n#if X && \\\n   Y\nb\n#else\nc\n#endif\nd\n";
        assert_eq!(without_conditionals(src, &[(1, 8)], false).lines().map(str::trim).collect::<Vec<_>>(), vec!["a", "", "", "b", "", "c", "", "d"]);
        assert_eq!(without_conditionals(src, &[(1, 8)], true).lines().map(str::trim).collect::<Vec<_>>(), vec!["a", "", "", "b", "", "", "", "d"]);
        assert_eq!(without_conditionals(src, &[(8, 8)], true), src, "outside the function nothing is touched");
    }

    /// The scanner finds a function by the line its name is on; its
    /// declaration may begin above it. And a function whose alternatives
    /// each open a block is one the scanner cannot close: it is found in
    /// the text that keeps the first branch only.
    #[test]
    fn a_recovered_function_is_read_from_where_its_declaration_begins() {
        let text = "struct ctx { int n; int flags; };\nvoid note(void *);\n/* a comment */\nstatic int\nparse_try(struct ctx *c, int terminate) {\n  c->n = terminate;\n  note(parse_try);\n  return 0;\n}\n";
        // As the scanner reports it: the name's line, and no `static` on it.
        let def = crate::fallback::ScannedDef { name: "parse_try".into(), line_start: 5, line_end: 9, is_static: false, signature: String::new(), params: vec![], body: String::new() };
        let (mut chains, mut refs) = (HashMap::new(), HashMap::new());
        let read = reparse(Path::new("a.c"), Lang::C, text, std::slice::from_ref(&def), &mut chains, &mut refs, &mut HashMap::new());
        let f = read[0].as_ref().expect("read with the line above its name");
        assert_eq!((f.return_type.as_str(), f.is_static, f.line_start, f.id), ("int", true, 4, crate::function_id(Path::new("a.c"), "parse_try", 5)));
        assert!(f.touches.iter().any(|t| t.type_name == "ctx" && t.field.as_deref() == Some("n") && t.kind == TouchKind::Write && t.line == 6), "{:?}", f.touches);
        // What it refers to outside a call is kept, under the same id.
        assert_eq!(refs.get(&f.id), Some(&vec!["parse_try".to_string()]));
        // Two definitions of one name (the arms of a conditional) are two readings.
        let twice = "int pick(int a)\n{\n  return a;\n}\nint pick(int a, int b)\n{\n  return b;\n}\n";
        let defs = [crate::fallback::ScannedDef { name: "pick".into(), line_start: 1, line_end: 4, ..def.clone() }, crate::fallback::ScannedDef { name: "pick".into(), line_start: 5, line_end: 8, ..def.clone() }];
        let read = reparse(Path::new("a.c"), Lang::C, twice, &defs, &mut chains, &mut refs, &mut HashMap::new());
        assert_eq!(read.iter().map(|f| f.as_ref().map(|f| (f.line_start, f.params.len()))).collect::<Vec<_>>(), vec![Some((1, 1)), Some((5, 2))]);

        // Through the whole extraction: braces that balance only branch by branch.
        let text = "struct ctx { int n; int flags; };\nint init(struct ctx *c, int m)\n{\n#ifdef A\n  if(m) {\n#else\n  if(!m) {\n#endif\n    c->flags = 1;\n    setup(c);\n  }\n  return 0;\n}\nint after(struct ctx *c) { return c->n; }\n";
        let facts = extract_texts(&[(PathBuf::from("a.c"), text.as_bytes().to_vec())]);
        let names: Vec<(&str, u32, u32)> = facts.functions.iter().map(|f| (f.name.as_str(), f.line_start, f.line_end)).collect();
        assert!(names.contains(&("init", 2, 13)) && names.contains(&("after", 14, 14)), "{names:?}");
        let init = facts.functions.iter().find(|f| f.name == "init").unwrap();
        assert!(init.calls.contains(&"setup".to_string()) && init.touches.iter().any(|t| t.type_name == "ctx" && t.field.as_deref() == Some("flags") && t.kind == TouchKind::Write), "{:?} {:?}", init.calls, init.touches);
        assert_eq!(init.params.iter().map(|p| p.type_text.as_str()).collect::<Vec<_>>(), vec!["struct ctx *c", "int m"]);
    }

    /// A file may define a function once per branch of a conditional:
    /// the implementation, and a stub for the build without it. Both are
    /// functions of the tree, also when the grammar reads only the stub,
    /// and a call to the name reaches each: otherwise the implementation
    /// has no caller and what only it calls is not reachable.
    #[test]
    fn a_function_defined_once_per_branch_is_two_functions_and_a_call_reaches_both() {
        // The implementation's braces balance only branch by branch, so
        // the grammar gives up on it and reads the stub.
        let text = "struct ctx { int n; };\nstatic int helper(struct ctx *c) { return c->n; }\n#ifndef NO_FEATURE\nint work(struct ctx *c, int m)\n{\n#ifdef A\n  if(m) {\n#else\n  if(!m) {\n#endif\n    helper(c);\n  }\n  return 0;\n}\n#else\nint work(struct ctx *c, int m)\n{\n  (void)c; (void)m;\n  return 1;\n}\n#endif\nint api(struct ctx *c) { return work(c, 1); }\n";
        let mut facts = extract_texts(&[(PathBuf::from("a.c"), text.as_bytes().to_vec())]);
        let works: Vec<(u32, u32, Vec<String>)> = facts.functions.iter().filter(|f| f.name == "work").map(|f| (f.line_start, f.line_end, f.calls.clone())).collect();
        assert_eq!(works.len(), 2, "{:?}", facts.functions.iter().map(|f| (&f.name, f.line_start, f.line_end)).collect::<Vec<_>>());
        assert!(works.contains(&(4, 14, vec!["helper".to_string()])) && works.contains(&(16, 20, vec![])), "its own name in its signature is no call: {works:?}");
        crate::graph::resolve_calls(&mut facts);
        let id = |name: &str, line: u32| facts.functions.iter().find(|f| f.name == name && f.line_start == line).map(|f| f.id).unwrap();
        let (api, real, stub, helper) = (id("api", 22), id("work", 4), id("work", 16), id("helper", 2));
        let edge = |from, to| facts.call_edges.iter().any(|e| e.from == from && e.to == Some(to));
        assert!(edge(api, stub) && edge(api, real), "the call reaches whichever was built");
        assert!(edge(real, helper));
        assert_eq!(facts.call_edges.iter().filter(|e| e.from == api).count(), 2);
    }

    /// A function whose signature is written once per branch, and whose
    /// braces balance only branch by branch, holds its later signatures
    /// in its body as the file has it. They are no calls of its own name:
    /// the implementation calls neither its stub nor itself. A call of its
    /// own name in the first branch is one, and so is nothing a comment
    /// in its declaration says.
    #[test]
    fn a_signature_written_once_per_branch_is_no_call_of_the_function() {
        let text = "struct ctx { int n; };\nstatic int helper(struct ctx *c) { return c->n; }\n#ifndef NO_FEATURE\n#ifdef WIDE\nint work(struct ctx *c, int m) /* { see note() */ {\n#else\nint work(struct ctx *c, long m) {\n#endif\n#ifdef A\n  if(m) {\n#else\n  if(!m) {\n#endif\n    helper(c);\n  }\n  return 0;\n}\n#else\nint work(struct ctx *c, int m)\n{\n  (void)c; (void)m;\n  return 1;\n}\n#endif\nint api(struct ctx *c) { return work(c, 1); }\n";
        let mut facts = extract_texts(&[(PathBuf::from("a.c"), text.as_bytes().to_vec())]);
        assert!(facts.recovered_functions > 0, "the implementation is one the scanner recovers");
        let works: Vec<(u32, u32, Vec<String>)> = facts.functions.iter().filter(|f| f.name == "work").map(|f| (f.line_start, f.line_end, f.calls.clone())).collect();
        assert!(works.contains(&(5, 17, vec!["helper".to_string()])) && works.contains(&(19, 23, vec![])), "{works:?}");
        crate::graph::resolve_calls(&mut facts);
        let id = |name: &str, line: u32| facts.functions.iter().find(|f| f.name == name && f.line_start == line).map(|f| f.id).unwrap();
        let (api, real, stub) = (id("api", 25), id("work", 5), id("work", 19));
        let edge = |from, to| facts.call_edges.iter().any(|e| e.from == from && e.to == Some(to));
        assert!(edge(api, real) && edge(api, stub));
        assert!(!edge(real, stub) && !edge(real, real), "{:?}", facts.call_edges.iter().filter(|e| e.from == real).collect::<Vec<_>>());

        // Without the stub, no edge to itself either; and a function that
        // calls itself in the first branch keeps the call.
        let text = "struct node { struct node *next; };\nstatic int helper(struct node *n) { return n != 0; }\n#ifdef WIDE\nint work(struct node *n, int m) {\n#else\nint work(struct node *n, long m) {\n#endif\n#ifdef A\n  if(m) {\n#else\n  if(!m) {\n#endif\n    helper(n);\n  }\n  return 0;\n}\n#ifdef WIDE\nint walk(struct node *n, int d) {\n#else\nint walk(struct node *n, long d) {\n#endif\n#ifdef A\n  if(n->next) {\n#else\n  if(n->next && d) {\n#endif\n    walk(n->next, d - 1);\n  }\n  return 0;\n}\n";
        let mut facts = extract_texts(&[(PathBuf::from("b.c"), text.as_bytes().to_vec())]);
        let calls = |name: &str| facts.functions.iter().find(|f| f.name == name).map(|f| f.calls.clone()).unwrap_or_else(|| panic!("{name}: {:?}", facts.functions.iter().map(|f| (&f.name, f.line_start)).collect::<Vec<_>>()));
        assert_eq!((calls("work"), calls("walk")), (vec!["helper".to_string()], vec!["walk".to_string()]));
        crate::graph::resolve_calls(&mut facts);
        let work = id_of(&facts, "work");
        assert!(facts.call_edges.iter().all(|e| !(e.from == work && e.to == Some(work))), "{:?}", facts.call_edges);

        // Nor does a prototype inside a body take the address of what it
        // declares, nor a later definition that error recovery takes into
        // a body left open. A function declarator inside a parameter list
        // stays a reference: in a body it is most often a call the grammar
        // misread, and the reference is all the facts have of it.
        let text = "int setup(void)\n{\n  int later(int);\n  return 0;\n}\nint later(int x) { return x; }\nint first(int x)\n{\n  if (x) {\n    return 1;\n  return 0;\n}\nint second(int y) { return y; }\nint third(int z) { int helper(int cb(int)); return z; }\n";
        let mut facts = extract_texts(&[(PathBuf::from("c.c"), text.as_bytes().to_vec())]);
        let refs = |name: &str| facts.refs.get(&id_of(&facts, name)).cloned().unwrap_or_default();
        let first = refs("first");
        assert!(refs("setup").is_empty() && first.contains(&"cb".to_string()) && !["second", "third", "helper"].iter().any(|n| first.contains(&n.to_string())), "{:?}", facts.refs);
        crate::graph::resolve_calls(&mut facts);
        assert!(facts.call_edges.iter().all(|e| e.to.is_none()), "{:?}", facts.call_edges);
    }

    /// A name a declaration declares is no reference however its
    /// declarator is written: behind the pointer of a return type, in
    /// parentheses of its own, or both. The signature written once per
    /// branch, the later definitions error recovery takes into a body and
    /// a prototype inside a body are the same with `char *` returned as
    /// with `int`. A declarator inside a parameter list stays a reference,
    /// a pointer around it or not.
    #[test]
    fn a_name_declared_through_its_return_type_is_no_reference() {
        let text = "struct ctx { int n; };\nstatic int helper(struct ctx *c) { return c->n; }\n#ifndef NO_FEATURE\n#ifdef WIDE\nchar *work(struct ctx *c, int m) /* { see note() */ {\n#else\nchar *work(struct ctx *c, long m) {\n#endif\n#ifdef A\n  if(m) {\n#else\n  if(!m) {\n#endif\n    helper(c);\n  }\n  return 0;\n}\n#else\nchar *work(struct ctx *c, int m)\n{\n  (void)c; (void)m;\n  return 0;\n}\n#endif\nint api(struct ctx *c) { return work(c, 1) != 0; }\n";
        let mut facts = extract_texts(&[(PathBuf::from("a.c"), text.as_bytes().to_vec())]);
        let real = facts.functions.iter().find(|f| f.name == "work" && f.line_start == 5).map(|f| f.id).expect("the implementation is recovered");
        let stub = facts.functions.iter().find(|f| f.name == "work" && f.line_start == 19).map(|f| f.id).unwrap();
        assert!(facts.refs.get(&real).is_none_or(|r| !r.contains(&"work".to_string())), "{:?}", facts.refs.get(&real));
        crate::graph::resolve_calls(&mut facts);
        assert!(!facts.call_edges.iter().any(|e| e.from == real && (e.to == Some(stub) || e.to == Some(real))), "{:?}", facts.call_edges.iter().filter(|e| e.from == real).collect::<Vec<_>>());

        let text = "int setup(void)\n{\n  char *later(int);\n  return 0;\n}\nchar *later(int x) { return 0; }\nint first(int x)\n{\n  if (x) {\n    return 1;\n  return 0;\n}\nchar *second(int y) { return 0; }\nstruct s *third(int z) { return 0; }\nint (fourth)(int w) { return w; }\nint *(fifth)(int v) { return 0; }\nchar **sixth(int u);\nint seventh(int t) { int helper(char *cb(int)); return t; }\n";
        let mut facts = extract_texts(&[(PathBuf::from("c.c"), text.as_bytes().to_vec())]);
        let refs = |name: &str| facts.refs.get(&id_of(&facts, name)).cloned().unwrap_or_default();
        let first = refs("first");
        assert!(refs("setup").is_empty(), "{:?}", refs("setup"));
        assert!(first.contains(&"cb".to_string()) && !["second", "third", "fourth", "fifth", "sixth", "seventh", "helper"].iter().any(|n| first.contains(&n.to_string())), "{first:?}");
        crate::graph::resolve_calls(&mut facts);
        assert!(facts.call_edges.iter().all(|e| e.to.is_none()), "{:?}", facts.call_edges);
    }

    /// The later signatures of a function written once per branch are no
    /// call of it, but a call of its own name in a later branch is: the
    /// build of that branch makes it. A comment that names a function is
    /// no call of it.
    #[test]
    fn a_call_of_its_own_name_in_a_later_branch_is_a_call() {
        let text = "struct node { struct node *next; };\nstatic int helper(struct node *n) { return n != 0; }\n#ifdef WIDE\nint walk(struct node *n, int d) {\n#else\nint walk(struct node *n, long d) {\n#endif\n#ifdef A\n  if(n->next) {\n    helper(n);\n#else\n  if(n->next && d) {\n    walk(n->next, d - 1);\n#endif\n  }\n  return 0;\n}\n#ifdef WIDE\nint scan(struct node *n, int d) {\n#else\nint scan(struct node *n, long d) {\n#endif\n  /* scan() is not called again here, nor walk() */\n#ifdef A\n  if(n->next) {\n#else\n  if(n->next && d) {\n#endif\n    helper(n);\n  }\n  return 0;\n}\n";
        let mut facts = extract_texts(&[(PathBuf::from("b.c"), text.as_bytes().to_vec())]);
        assert!(facts.recovered_functions > 1, "both are functions the scanner recovers");
        let calls = |name: &str| {
            let mut calls = facts.functions.iter().find(|f| f.name == name).map(|f| f.calls.clone()).unwrap_or_else(|| panic!("{name}"));
            calls.sort();
            calls
        };
        assert_eq!((calls("walk"), calls("scan")), (vec!["helper".to_string(), "walk".to_string()], vec!["helper".to_string()]));
        crate::graph::resolve_calls(&mut facts);
        let (walk, scan) = (id_of(&facts, "walk"), id_of(&facts, "scan"));
        assert!(facts.call_edges.iter().any(|e| e.from == walk && e.to == Some(walk)), "{:?}", facts.call_edges);
        assert!(!facts.call_edges.iter().any(|e| e.from == scan && (e.to == Some(scan) || e.to == Some(walk))), "{:?}", facts.call_edges);
    }

    fn id_of(facts: &Facts, name: &str) -> Uuid {
        facts.functions.iter().find(|f| f.name == name).map(|f| f.id).unwrap()
    }

    /// A file in another encoding is read, not skipped and not a panic.
    #[test]
    fn a_source_that_is_not_utf8_is_read_with_its_stray_bytes_replaced() {
        let mut src = b"struct A { int x; };\nint f(struct A *a)\n{\n  puts(\"na".to_vec();
        src.push(0xef);
        src.extend_from_slice(b"ve\");\n  return a->x;\n}\nint g(struct A *a)\n{\n  puts(\"caf");
        src.push(0xe9);
        src.extend_from_slice(b"\");\n  a->x = 1;\n  return 0;\n}\n");
        let facts = extract_texts(&[(PathBuf::from("a.c"), src)]);
        let f = facts.functions.iter().find(|f| f.name == "f").expect("f is read");
        let g = facts.functions.iter().find(|f| f.name == "g").expect("g is read");
        assert_eq!((f.signature.as_str(), f.line_start, f.line_end, g.line_start), ("int f(struct A *a)", 2, 6, 7));
        assert!(f.touches.iter().any(|t| t.type_name == "A" && t.field.as_deref() == Some("x") && t.kind == TouchKind::Read));
        assert_ne!(f.body_hash, g.body_hash, "each function has its own hash");
    }

    /// Every touch of a struct carries the struct's own name, whichever
    /// of its names the variable was declared with, and the struct lists
    /// the others.
    #[test]
    fn a_struct_has_one_name_in_every_touch() {
        let text = "typedef struct _node { int len; } node_t;\ntypedef node_t *nodePtr;\ntypedef struct { int n; } plain_t;\nstruct list { node_t head; };\nvoid list_set(struct list *l) { l->head.len = 1; }\nvoid node_init(node_t *n) { n->len = 0; }\nint node_get(nodePtr n) { return n->len; }\nint node_both(node_t *a, struct _node *b) { return a->len + b->len; }\nint plain_get(plain_t *p) { return p->n; }\nint other(struct elsewhere *e) { return e->x; }\n";
        let mut facts = extract_texts(&[(PathBuf::from("a.c"), text.as_bytes().to_vec())]);
        resolve_chains(&mut facts);
        name_types(&mut facts);
        let on_len = |name: &str| -> Vec<(String, TouchKind)> { facts.functions.iter().find(|f| f.name == name).unwrap().touches.iter().filter(|t| t.field.as_deref() == Some("len")).map(|t| (t.type_name.clone(), t.kind)).collect() };
        use TouchKind::{Read, Write};
        assert_eq!(on_len("list_set"), vec![("_node".to_string(), Write)]);
        assert_eq!(on_len("node_init"), vec![("_node".to_string(), Write)]);
        assert_eq!(on_len("node_get"), vec![("_node".to_string(), Read)]);
        assert_eq!(on_len("node_both"), vec![("_node".to_string(), Read)], "two names for one struct are one access");
        let node = facts.types.iter().find(|t| t.name == "_node").unwrap();
        assert_eq!(node.aliases, vec!["nodePtr", "node_t"]);
        // A struct with no tag is known by its typedef, and has a record under it; a type the tree does not define keeps the name it was written with.
        let touched = |name: &str| facts.functions.iter().find(|f| f.name == name).unwrap().touches.iter().map(|t| t.type_name.clone()).collect::<Vec<_>>();
        assert_eq!((touched("plain_get"), touched("other")), (vec!["plain_t".to_string()], vec!["elsewhere".to_string()]));
        let plain = facts.types.iter().filter(|t| t.name == "plain_t").collect::<Vec<_>>();
        assert_eq!(plain.len(), 1, "one record, under the typedef's name");
        assert_eq!((plain[0].kind, plain[0].fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>()), (TypeKind::Struct, vec!["n"]));
        // The writers of a field meet its readers.
        let flows = crate::flows::FieldFlows::build(&facts.functions);
        assert_eq!((flows.writers("_node", "len"), flows.readers("_node", "len")), (vec!["list_set".to_string(), "node_init".to_string()], vec!["node_both".to_string(), "node_get".to_string()]));
    }
    /// Every name a typedef declares is recorded, one per declarator, with
    /// the type it stands for as written: scalars, structs with and without
    /// a body, function types and pointers to them, a C++ `using` alias,
    /// and names inside conditional compilation.
    #[test]
    fn every_typedef_name_is_recorded_with_its_target() {
        let text = "typedef unsigned char byte_t;
typedef const char *cstr;
typedef struct link *link_p, link_t[2];
typedef struct rec { int n; } rec_t, *rec_p;
typedef struct { int a; } anon_t;
typedef int (*cb_t)(void *arg);
typedef void handler_fn(int);
#ifdef WIDE
typedef long word_t;
#else
typedef int word_t;
#endif
int use(link_p l, byte_t *b) { return b[0]; }
";
        let facts = extract_texts(&[(PathBuf::from("inc/t.h"), text.as_bytes().to_vec())]);
        let got: Vec<(&str, &str, u32)> = facts.typedefs.iter().map(|t| (t.name.as_str(), t.target.as_str(), t.line)).collect();
        assert_eq!(
            got,
            vec![
                ("byte_t", "unsigned char", 1),
                ("cstr", "const char *", 2),
                ("link_p", "struct link *", 3),
                ("link_t", "struct link [2]", 3),
                ("rec_t", "struct rec", 4),
                ("rec_p", "struct rec *", 4),
                ("anon_t", "struct", 5),
                ("cb_t", "int (*)(void *arg)", 6),
                ("handler_fn", "void (int)", 7),
                ("word_t", "long", 9),
                ("word_t", "int", 11),
            ]
        );
        assert!(facts.typedefs.iter().all(|t| t.file == Path::new("inc/t.h")));
        // The records beside them stand as they were.
        assert!(facts.types.iter().any(|t| t.name == "rec") && facts.types.iter().any(|t| t.name == "anon_t"));
        let cpp = extract_texts(&[(PathBuf::from("a.cpp"), b"struct node { int v; };
using node_ptr = node *;
typedef node *raw_ptr;
".to_vec())]);
        let got: Vec<(&str, &str)> = cpp.typedefs.iter().map(|t| (t.name.as_str(), t.target.as_str())).collect();
        assert_eq!(got, vec![("node_ptr", "node *"), ("raw_ptr", "node *")]);
    }
}
