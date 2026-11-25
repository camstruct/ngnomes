//! Clang-backed facts (design review #5): function definitions and call
//! edges from `clang -fsyntax-only -Xclang -ast-dump=json`, run inside the
//! build container with the compile database's own flags, so macros and
//! conditional compilation are resolved the way the real build sees them.
//! Tree-sitter stays the source of types and touches; clang adds the
//! definitions and calls it missed and marks what was compiled.
//!
//! No model is involved. The JSON walk is sequential because clang omits
//! `loc.file` when it equals the previous node's. Neither the dump's
//! reading nor its walk recurses on its depth: a parser's `else if`
//! ladder or a long chain of `+` nests a unit's dump past any fixed limit
//! (`read_json`, and every walk keeps its own list of nodes).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use ngnomes_core::domain::{FunctionRecord, Param};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::Facts;

/// A function definition as clang saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClangFunction {
    pub name: String,
    /// Absolute path as clang reports it.
    pub file: String,
    pub line_start: u32,
    pub line_end: u32,
    pub is_static: bool,
    /// Callee names in body order, deduplicated.
    pub calls: Vec<String>,
    /// Functions whose address the body takes (named outside a call).
    pub refs: Vec<String>,
}

/// A file-scope variable whose initializer names functions: a dispatch
/// table, as clang sees it after preprocessing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClangTable {
    pub name: String,
    pub file: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct ClangAst {
    pub functions: Vec<ClangFunction>,
    pub tables: Vec<ClangTable>,
    /// The dump was a well-formed AST (an empty unit is still one).
    pub well_formed: bool,
}

/// Walk the AST JSON; return definitions (declarations with a body).
pub fn parse_ast(json: &str) -> Vec<ClangFunction> {
    parse_ast_full(json).functions
}

/// Functions and file-scope dispatch tables from an `-ast-dump=json` dump.
pub fn parse_ast_full(json: &str) -> ClangAst {
    let Some(root) = read_json(json) else { return ClangAst::default() };
    let mut out = ClangAst { well_formed: root.get("kind").and_then(Value::as_str) == Some("TranslationUnitDecl"), ..Default::default() };
    let mut file = String::new();
    walk(&root, &mut file, &mut out);
    dismantle(root);
    out
}

/// A JSON document, however deep it nests. serde_json reads one by
/// recursion and refuses past 128 levels, two to each level of a clang
/// AST: about sixty nested statements (an `else if` ladder of a parser)
/// would drop the whole unit's facts. A document within the limit is read
/// by serde_json; a deeper one by `read_deep`, which keeps its own list of
/// what is open. `None` for text that is not one JSON document.
pub fn read_json(text: &str) -> Option<Value> {
    match serde_json::from_str::<Value>(text) {
        Ok(v) => Some(v),
        Err(e) if e.to_string().contains("recursion limit") => read_deep(text),
        Err(_) => None,
    }
}

/// `read_json` without recursion: containers are kept on a list of their
/// own, and strings, numbers and literals are each read by serde_json.
fn read_deep(text: &str) -> Option<Value> {
    enum Open {
        Array(Vec<Value>),
        Object(serde_json::Map<String, Value>, Option<String>),
    }
    let b = text.as_bytes();
    let (mut i, mut open, mut root): (usize, Vec<Open>, Option<Value>) = (0, Vec::new(), None);
    // A value of an object where it has its key; any key where it has none.
    let wants_key = |open: &[Open]| matches!(open.last(), Some(Open::Object(_, None)));
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let Some(&c) = b.get(i) else { break };
        let value = match c {
            b'{' | b'[' => {
                open.push(if c == b'{' { Open::Object(serde_json::Map::new(), None) } else { Open::Array(Vec::new()) });
                i += 1;
                continue;
            }
            b'}' => match open.pop()? {
                Open::Object(m, None) => Value::Object(m),
                _ => return None,
            },
            b']' => match open.pop()? {
                Open::Array(a) => Value::Array(a),
                _ => return None,
            },
            b',' | b':' => {
                i += 1;
                continue;
            }
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                let s: String = serde_json::from_str(text.get(i..=j)?).ok()?;
                i = j + 1;
                if wants_key(&open) {
                    if let Some(Open::Object(_, key)) = open.last_mut() {
                        *key = Some(s);
                    }
                    continue;
                }
                Value::String(s)
            }
            _ => {
                let mut j = i;
                while j < b.len() && !matches!(b[j], b',' | b']' | b'}' | b':') && !b[j].is_ascii_whitespace() {
                    j += 1;
                }
                let v: Value = serde_json::from_str(text.get(i..j)?).ok()?;
                i = j;
                v
            }
        };
        if matches!(c, b'}' | b']') {
            i += 1;
        }
        match open.last_mut() {
            None if root.is_none() => root = Some(value),
            None => return None,
            Some(Open::Array(a)) => a.push(value),
            Some(Open::Object(m, key)) => {
                m.insert(key.take()?, value);
            }
        }
    }
    if open.is_empty() {
        root
    } else {
        None
    }
}

/// Drop a value with a list of its own, not by the recursion of its
/// destructor, which a deep document would take past the stack.
fn dismantle(root: Value) {
    let mut left = vec![root];
    while let Some(v) = left.pop() {
        match v {
            Value::Array(a) => left.extend(a),
            Value::Object(m) => left.extend(m.into_iter().map(|(_, v)| v)),
            _ => {}
        }
    }
}

/// A node's children, as the dump lists them.
fn children(node: &Value) -> &[Value] {
    node.get("inner").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

fn kind(node: &Value) -> Option<&str> {
    node.get("kind").and_then(Value::as_str)
}

fn update_file(node: &Value, file: &mut String) {
    if let Some(loc) = node.get("loc") {
        for key in ["file", "spellingLoc", "expansionLoc"] {
            match (key, loc.get(key)) {
                ("file", Some(Value::String(f))) => *file = f.clone(),
                (_, Some(Value::Object(inner))) => {
                    if let Some(Value::String(f)) = inner.get("file") {
                        *file = f.clone();
                    }
                }
                _ => {}
            }
        }
    }
}

fn line_of(loc: Option<&Value>) -> Option<u32> {
    let loc = loc?;
    if let Some(l) = loc.get("line").and_then(Value::as_u64) {
        return Some(l as u32);
    }
    // A name produced by a macro is spelled at the macro's definition and
    // expanded where the function is written: the expansion is the line
    // the source and tree-sitter know.
    for key in ["expansionLoc", "spellingLoc"] {
        if let Some(l) = loc.get(key).and_then(|x| x.get("line")).and_then(Value::as_u64) {
            return Some(l as u32);
        }
    }
    None
}

/// The dump's nodes in document order, each once (`update_file` is read
/// in that order): a variable at file scope gives a table of the
/// functions its initializer names, and a function definition its calls
/// and the functions it takes the address of. A definition's body and a
/// variable's initializer are not walked further.
fn walk(root: &Value, file: &mut String, out: &mut ClangAst) {
    let mut left = vec![root];
    while let Some(node) = left.pop() {
        update_file(node, file);
        let kind = kind(node);
        if kind == Some("VarDecl") {
            // Only reached at file scope: function bodies are not descended into.
            if let Some(name) = node.get("name").and_then(Value::as_str) {
                let mut functions = Vec::new();
                collect_refs(node, &mut functions);
                if !functions.is_empty() {
                    out.tables.push(ClangTable { name: name.to_string(), file: file.clone(), functions });
                }
            }
            continue;
        }
        if kind == Some("FunctionDecl") && node.get("isImplicit").and_then(Value::as_bool) != Some(true) {
            let body = children(node).iter().find(|c| self::kind(c) == Some("CompoundStmt"));
            if let (Some(body), Some(name)) = (body, node.get("name").and_then(Value::as_str)) {
                let start = line_of(node.get("loc")).or_else(|| line_of(node.get("range").and_then(|r| r.get("begin")))).unwrap_or(0);
                let end = line_of(node.get("range").and_then(|r| r.get("end"))).or_else(|| line_of(body.get("range").and_then(|r| r.get("end")))).unwrap_or(start);
                let mut calls = Vec::new();
                collect_calls(body, &mut calls);
                let mut refs = Vec::new();
                collect_refs(body, &mut refs);
                out.functions.push(ClangFunction { name: name.to_string(), file: file.clone(), line_start: start, line_end: end.max(start), is_static: node.get("storageClass").and_then(Value::as_str) == Some("static"), calls, refs });
                // Parameters' default/initialisers do not contain calls worth walking; done.
                continue;
            }
        }
        left.extend(children(node).iter().rev());
    }
}

/// Callee of a CallExpr: the first DeclRefExpr under its first child
/// (through implicit casts / parens); nested calls are collected too, in
/// body order.
fn collect_calls(root: &Value, out: &mut Vec<String>) {
    let mut left = vec![root];
    while let Some(node) = left.pop() {
        if kind(node) == Some("CallExpr") {
            if let Some(callee) = children(node).first().and_then(first_declref) {
                if !out.contains(&callee) {
                    out.push(callee);
                }
            }
        }
        left.extend(children(node).iter().rev());
    }
}

/// Functions referenced outside a callee position: the address-taken
/// ones. Each node is walked with the callee DeclRefExpr of the call it
/// is in, which is no reference of that kind.
fn collect_refs(root: &Value, out: &mut Vec<String>) {
    let mut left: Vec<(&Value, Option<&Value>)> = vec![(root, None)];
    while let Some((node, skip)) = left.pop() {
        if kind(node) == Some("DeclRefExpr") {
            if skip.is_some_and(|s| std::ptr::eq(s, node)) {
                continue;
            }
            let decl = node.get("referencedDecl");
            if decl.and_then(|d| d.get("kind")).and_then(Value::as_str) == Some("FunctionDecl") {
                if let Some(name) = decl.and_then(|d| d.get("name")).and_then(Value::as_str) {
                    if !out.iter().any(|n| n == name) {
                        out.push(name.to_string());
                    }
                }
            }
            continue;
        }
        let callee = if kind(node) == Some("CallExpr") { children(node).first().and_then(first_declref_node) } else { None };
        let skip = callee.or(skip);
        left.extend(children(node).iter().rev().map(|c| (c, skip)));
    }
}

/// The first DeclRefExpr under a node, in document order, the node
/// itself included; a DeclRefExpr's own children are not looked in.
fn first_declref_node(root: &Value) -> Option<&Value> {
    let mut left = vec![root];
    while let Some(node) = left.pop() {
        if kind(node) == Some("DeclRefExpr") {
            return Some(node);
        }
        left.extend(children(node).iter().rev());
    }
    None
}

/// The name of the first DeclRefExpr under a node that names what it
/// refers to, in document order.
fn first_declref(root: &Value) -> Option<String> {
    let mut left = vec![root];
    while let Some(node) = left.pop() {
        if kind(node) == Some("DeclRefExpr") {
            if let Some(name) = node.get("referencedDecl").and_then(|d| d.get("name")).and_then(Value::as_str) {
                return Some(name.to_string());
            }
            continue;
        }
        left.extend(children(node).iter().rev());
    }
    None
}

// ---- compile database ------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileCommand {
    pub directory: String,
    pub file: String,
    /// The compiler invocation, split.
    pub args: Vec<String>,
}

#[derive(Deserialize)]
struct Entry {
    directory: Option<String>,
    file: String,
    command: Option<String>,
    arguments: Option<Vec<String>>,
}

pub fn compile_commands(bytes: &[u8]) -> Vec<CompileCommand> {
    let entries: Vec<Entry> = serde_json::from_slice(bytes).unwrap_or_default();
    entries
        .into_iter()
        .filter_map(|e| {
            let args = match (e.arguments, e.command) {
                (Some(a), _) => a,
                (None, Some(c)) => shell_split(&c),
                _ => return None,
            };
            Some(CompileCommand { directory: e.directory.unwrap_or_else(|| ".".into()), file: e.file, args })
        })
        .collect()
}

/// POSIX-ish word splitting with quotes and backslashes.
pub fn shell_split(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();
    let mut has = false;
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), ch) if ch == q => quote = None,
            (Some('"'), '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            (Some(_), ch) => cur.push(ch),
            (None, '"') | (None, '\'') => {
                quote = Some(c);
                has = true;
            }
            (None, '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                    has = true;
                }
            }
            (None, ch) if ch.is_whitespace() => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            (None, ch) => {
                cur.push(ch);
                has = true;
            }
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A path as the build wrote it, made absolute against the directory the
/// command ran in and with its `.` and `..` steps folded, by its text
/// alone (the files are in a container this code does not see).
fn lexical(directory: &str, path: &str) -> PathBuf {
    let joined = if Path::new(path).is_absolute() { PathBuf::from(path) } else { Path::new(directory).join(path) };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Turn a compile command into a clang syntax-only AST dump of the same
/// translation unit: drop the compiler, `-o X`, `-c`, outputs and
/// dependency flags; keep includes, defines, standards, sysroots.
pub fn ast_dump_args(cmd: &CompileCommand) -> Vec<String> {
    let mut out: Vec<String> = vec!["clang".into()];
    let mut it = cmd.args.iter().skip(1).peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "-MF" | "-MT" | "-MQ" => {
                it.next();
            }
            "-c" | "-MD" | "-MMD" | "-M" | "-MM" | "-MP" | "-pipe" => {}
            x if x.starts_with("-o") && x.len() > 2 && !x.starts_with("-objc") => {}
            x if x.starts_with("-W") && !x.starts_with("-Wp,") => {}
            x if x.starts_with("-f") && (x.contains("sanitize") || x == "--coverage" || x.starts_with("-fprofile") || x.starts_with("-flto") || x.starts_with("-fstack-clash")) => {}
            "--coverage" => {}
            x if x.starts_with("-m") && (x.starts_with("-march") || x.starts_with("-mtune")) => out.push(x.to_string()),
            // The unit itself, however the build spelled it: a build
            // outside the source tree names it relative to its own
            // directory (`../../src/a.c`) where the database's `file`
            // is absolute. Left in, clang is handed the file twice and
            // prints two trees, which is no JSON document.
            x if !x.starts_with('-') && lexical(&cmd.directory, x) == lexical(&cmd.directory, &cmd.file) => {}
            x => out.push(x.to_string()),
        }
    }
    out.extend(["-w", "-fsyntax-only", "-Wno-everything", "-Xclang", "-ast-dump=json"].iter().map(|s| s.to_string()));
    out.push(cmd.file.clone());
    out
}

/// Shell line to run inside the container; the JSON goes to `out_path`.
pub fn ast_dump_command(cmd: &CompileCommand, out_path: &str) -> String {
    let args: Vec<String> = ast_dump_args(cmd).iter().map(|a| shell_quote(a)).collect();
    format!("cd {} && {} > {} 2>/tmp/ngnomes-clang.err", shell_quote(&cmd.directory), args.join(" "), shell_quote(out_path))
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./=+:,@%".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

// ---- merge -----------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MergeStats {
    pub files: usize,
    pub functions_seen: usize,
    pub functions_added: usize,
    pub calls_added: usize,
    pub marked_compiled: usize,
}

/// Map a clang absolute path to a project-relative path: strip `workdir`
/// (the container's project root) or `host_root`.
pub fn relative(file: &str, workdir: &str, host_root: &Path) -> Option<PathBuf> {
    let wd = format!("{}/", workdir.trim_end_matches('/'));
    if let Some(rest) = file.strip_prefix(&wd) {
        return Some(PathBuf::from(normalize(rest)));
    }
    let hr = format!("{}/", host_root.to_string_lossy().trim_end_matches('/'));
    file.strip_prefix(&hr).map(|r| PathBuf::from(normalize(r)))
}

fn normalize(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    out.join("/")
}

/// Merge clang's definitions into tree-sitter's facts. Call before the
/// graph is resolved (`finalize`).
pub fn merge(facts: &mut Facts, found: &[ClangFunction], tables: &[ClangTable], workdir: &str, host_root: &Path) -> MergeStats {
    for t in tables {
        let Some(rel) = relative(&t.file, workdir, host_root) else { continue };
        let entry = facts.tables.entry((rel, t.name.clone())).or_default();
        for f in &t.functions {
            if !entry.contains(f) {
                entry.push(f.clone());
            }
        }
    }
    let mut stats = MergeStats::default();
    let mut files: HashSet<String> = HashSet::new();
    let mut index: HashMap<(PathBuf, String), usize> = facts.functions.iter().enumerate().map(|(i, f)| ((f.file.clone(), f.name.clone()), i)).collect();
    // A definition stamped out under a macro (`PREFIX(scan)` included three
    // times) has one textual record but several clang names: match those
    // by position. clang locates a function at its name, tree-sitter at
    // the first token of the definition, so the match is by line range.
    let mut by_file: HashMap<PathBuf, Vec<(u32, u32, usize)>> = HashMap::new();
    for (i, f) in facts.functions.iter().enumerate() {
        by_file.entry(f.file.clone()).or_default().push((f.line_start, f.line_end, i));
    }
    let by_range = |rel: &PathBuf, line: u32| -> Option<usize> {
        by_file.get(rel)?.iter().filter(|(s, e, _)| *s <= line && line <= *e).min_by_key(|(s, e, _)| e - s).map(|&(_, _, i)| i)
    };
    let mut sources: HashMap<PathBuf, Vec<String>> = HashMap::new();
    for cf in found {
        let Some(rel) = relative(&cf.file, workdir, host_root) else { continue };
        files.insert(cf.file.clone());
        stats.functions_seen += 1;
        // Both arms of an `#ifdef` can define the same name: the record at
        // clang's line is the one that was compiled, not the last by name.
        let at_line = by_range(&rel, cf.line_start);
        let hit = match at_line {
            Some(i) if facts.functions[i].name == cf.name => Some(i),
            _ => index.get(&(rel.clone(), cf.name.clone())).copied().or(at_line),
        };
        match hit {
            Some(i) => {
                let f = &mut facts.functions[i];
                if f.name != cf.name {
                    // The same definition under another expansion of its
                    // name macro: calls and tables use the expanded name.
                    facts.name_aliases.insert(cf.name.clone(), f.id);
                }
                for c in &cf.calls {
                    if !f.calls.contains(c) {
                        f.calls.push(c.clone());
                        stats.calls_added += 1;
                    }
                }
                if !cf.refs.is_empty() {
                    let refs = facts.refs.entry(f.id).or_default();
                    for r in &cf.refs {
                        if !refs.contains(r) {
                            refs.push(r.clone());
                        }
                    }
                }
                if f.compiled != Some(true) {
                    f.compiled = Some(true);
                    stats.marked_compiled += 1;
                }
                if cf.is_static {
                    f.is_static = true;
                }
            }
            None => {
                let lines = sources.entry(rel.clone()).or_insert_with(|| std::fs::read_to_string(host_root.join(&rel)).map(|s| s.lines().map(String::from).collect()).unwrap_or_default());
                let body: String = lines.iter().skip(cf.line_start.saturating_sub(1) as usize).take((cf.line_end.saturating_sub(cf.line_start) + 1) as usize).cloned().collect::<Vec<_>>().join("\n");
                let signature = lines.get(cf.line_start.saturating_sub(1) as usize).cloned().unwrap_or_else(|| cf.name.clone());
                facts.functions.push(FunctionRecord {
                    id: crate::function_id(&rel, &cf.name, cf.line_start),
                    file: rel.clone(),
                    name: cf.name.clone(),
                    signature: signature.trim().to_string(),
                    params: Vec::<Param>::new(),
                    return_type: String::new(),
                    line_start: cf.line_start,
                    line_end: cf.line_end,
                    body_hash: format!("{:x}", Sha256::digest(body.as_bytes())),
                    is_static: cf.is_static,
                    calls: cf.calls.clone(),
                    entry: None,
                    reachable: false,
                    call_depth: None,
                    compiled: Some(true),
                    excluded: false,
                    touches: vec![],
                    arm_differences: vec![],
                });
                index.insert((rel, cf.name.clone()), facts.functions.len() - 1);
                stats.functions_added += 1;
                stats.calls_added += cf.calls.len();
                facts.recovered_functions += 1;
            }
        }
    }
    stats.files = files.len();
    stats
}

/// Mark the definitions the preprocessor removed. `units` are the files
/// clang parsed without error as translation units (absolute paths); call
/// after [`merge`], which marks every definition clang saw. What is left
/// unmarked in such a file exists in the text but not in the build: the
/// other arm of an `#ifdef`, a backend this configuration leaves out.
/// Files clang did not parse as a unit (headers, sources included into
/// others, failed units) are left alone.
pub fn mark_excluded(facts: &mut Facts, units: &[String], workdir: &str, host_root: &Path) -> usize {
    let parsed: HashSet<PathBuf> = units.iter().filter_map(|u| relative(u, workdir, host_root)).collect();
    let mut n = 0;
    for f in &mut facts.functions {
        if f.compiled != Some(true) && parsed.contains(&f.file) {
            f.compiled = Some(false);
            f.excluded = true;
            n += 1;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions_absent_from_a_parsed_unit_are_excluded() {
        let root = PathBuf::from("/nonexistent");
        let rec = |file: &str, name: &str, a: u32, b: u32| FunctionRecord { id: uuid::Uuid::new_v4(), file: PathBuf::from(file), name: name.into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: a, line_end: b, body_hash: "x".into(), is_static: false, calls: vec![], entry: None, reachable: false, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] };
        let mut facts = Facts::default();
        // tls.c: `send` defined in both arms of an #ifdef, `other_backend` only without the feature.
        facts.functions.push(rec("lib/tls.c", "send", 10, 20));
        facts.functions.push(rec("lib/tls.c", "send", 30, 40));
        facts.functions.push(rec("lib/tls.c", "other_backend", 50, 60));
        // Not parsed as a unit: an included source and a unit that failed.
        facts.functions.push(rec("lib/impl.inc.c", "stamped", 1, 5));
        facts.functions.push(rec("lib/broken.c", "f", 1, 5));
        let found = vec![ClangFunction { file: "/work/lib/tls.c".into(), name: "send".into(), line_start: 11, line_end: 20, is_static: false, calls: vec![], refs: vec![] }];
        merge(&mut facts, &found, &[], "/work", &root);
        let n = mark_excluded(&mut facts, &["/work/lib/tls.c".into()], "/work", &root);
        assert_eq!(n, 2);
        let state: Vec<(u32, Option<bool>, bool)> = facts.functions.iter().map(|f| (f.line_start, f.compiled, f.excluded)).collect();
        assert_eq!(state, vec![(10, Some(true), false), (30, Some(false), true), (50, Some(false), true), (1, None, false), (1, None, false)]);
        // The file-level mark from the compile database does not undo it.
        let opts = crate::FactsOptions { compiled_files: Some([PathBuf::from("lib/tls.c"), PathBuf::from("lib/broken.c")].into_iter().collect()), ..Default::default() };
        crate::finalize(&mut facts, &Default::default(), &opts);
        let f = |line: u32, file: &str| facts.functions.iter().find(|f| f.line_start == line && f.file == Path::new(file)).unwrap().clone();
        assert!(f(30, "lib/tls.c").excluded && f(30, "lib/tls.c").compiled == Some(false));
        assert_eq!(f(1, "lib/broken.c").compiled, Some(true));
        assert_eq!(f(1, "lib/impl.inc.c").compiled, Some(false));
        assert!(!f(1, "lib/impl.inc.c").excluded);
    }

    const AST: &str = r#"{"kind":"TranslationUnitDecl","inner":[
      {"kind":"FunctionDecl","name":"memcpy","loc":{"file":"/usr/include/string.h","line":47},"storageClass":"extern"},
      {"kind":"FunctionDecl","name":"helper","loc":{"file":"/work/src/t.c","line":4,"col":11},"range":{"begin":{},"end":{"line":4}},"storageClass":"static","inner":[
        {"kind":"ParmVarDecl","name":"n"},
        {"kind":"CompoundStmt","range":{"begin":{"line":4},"end":{"line":4}},"inner":[{"kind":"ReturnStmt","inner":[{"kind":"BinaryOperator","inner":[{"kind":"ImplicitCastExpr","inner":[{"kind":"DeclRefExpr","referencedDecl":{"name":"n"}}]}]}]}]}]},
      {"kind":"FunctionDecl","name":"entry","loc":{"line":5,"col":5},"range":{"begin":{},"end":{"line":10}},"inner":[
        {"kind":"CompoundStmt","range":{"begin":{"line":6},"end":{"line":10}},"inner":[
          {"kind":"IfStmt","inner":[{"kind":"BinaryOperator","inner":[{"kind":"CallExpr","inner":[{"kind":"ImplicitCastExpr","inner":[{"kind":"DeclRefExpr","referencedDecl":{"name":"helper"}}]},{"kind":"IntegerLiteral"}]}]},
            {"kind":"CallExpr","range":{"begin":{"line":8}},"inner":[{"kind":"ImplicitCastExpr","inner":[{"kind":"DeclRefExpr","referencedDecl":{"name":"memcpy"}}]},{"kind":"MemberExpr","name":"buf","inner":[{"kind":"DeclRefExpr","referencedDecl":{"name":"p"}}]}]}]},
          {"kind":"ReturnStmt","inner":[{"kind":"CallExpr","inner":[{"kind":"ImplicitCastExpr","inner":[{"kind":"DeclRefExpr","referencedDecl":{"name":"helper"}}]}]}]}]}]},
      {"kind":"FunctionDecl","name":"prototype_only","loc":{"line":12}}
    ]}"#;

    #[test]
    fn parses_definitions_calls_files_and_storage() {
        let fns = parse_ast(AST);
        assert_eq!(fns.len(), 2, "{fns:?}");
        assert_eq!(fns[0], ClangFunction { name: "helper".into(), file: "/work/src/t.c".into(), line_start: 4, line_end: 4, is_static: true, calls: vec![], refs: vec![] });
        assert_eq!(fns[1].name, "entry");
        assert_eq!(fns[1].file, "/work/src/t.c", "file inherited from the previous node");
        assert_eq!((fns[1].line_start, fns[1].line_end), (5, 10));
        assert_eq!(fns[1].calls, vec!["helper", "memcpy"]);
        assert!(!fns[1].is_static);
        assert!(parse_ast("not json").is_empty());
    }

    #[test]
    fn compile_commands_become_syntax_only_dumps() {
        let db = br#"[{"directory":"/work/.ngnomes/build","command":"/usr/bin/cc -DX=1 -I/work/include -std=c89 -Wall -Werror -g -fPIC -o CMakeFiles/a.dir/a.c.o -c /work/a.c","file":"/work/a.c"},{"directory":"/work","arguments":["gcc","-I.","-c","b.c","-o","b.o"],"file":"b.c"}]"#;
        let cmds = compile_commands(db);
        assert_eq!(cmds.len(), 2);
        let args = ast_dump_args(&cmds[0]);
        assert_eq!(args[0], "clang");
        assert!(args.contains(&"-DX=1".to_string()) && args.contains(&"-I/work/include".to_string()) && args.contains(&"-std=c89".to_string()));
        assert!(!args.iter().any(|a| a == "-o" || a == "-c" || a.starts_with("-W") && a != "-Wno-everything" || a == "CMakeFiles/a.dir/a.c.o"), "{args:?}");
        assert!(args.ends_with(&["-Xclang".to_string(), "-ast-dump=json".to_string(), "/work/a.c".to_string()]), "{args:?}");
        let line = ast_dump_command(&cmds[1], "/tmp/ast.json");
        assert!(line.starts_with("cd /work && clang -I. ") && line.contains("-fsyntax-only") && line.ends_with("b.c > /tmp/ast.json 2>/tmp/ngnomes-clang.err"), "{line}");
        assert_eq!(shell_split(r#"cc -DMSG="hello world" 'a b' c\ d"#), vec!["cc", "-DMSG=hello world", "a b", "c d"]);
        // A build outside the source tree names the unit relative to its
        // own directory; the database's `file` is absolute. It is the
        // same file and goes into the command once.
        let out_of_tree = br#"[{"directory":"/work/.ngnomes/build/src","arguments":["gcc","-DHAVE_CONFIG_H","-I.","-I../../../src","-I../../../include","-g","-O0","-fPIC","-DPIC","-c","-o",".libs/a.o","../../../src/a.c"],"file":"/work/src/a.c"},{"directory":"/work/build","arguments":["cc","-I..","-c","./../lib/./b.c"],"file":"../lib/b.c"}]"#;
        let cmds = compile_commands(out_of_tree);
        let args = ast_dump_args(&cmds[0]);
        assert_eq!(args.iter().filter(|a| a.ends_with("a.c")).collect::<Vec<_>>(), vec!["/work/src/a.c"], "{args:?}");
        assert!(args.contains(&"-I../../../src".to_string()) && !args.iter().any(|a| a == ".libs/a.o"), "{args:?}");
        assert_eq!(ast_dump_args(&cmds[1]).iter().filter(|a| a.ends_with("b.c")).count(), 1);
        assert_eq!(lexical("/work/build/src", "../../src/./a.c"), PathBuf::from("/work/src/a.c"));
    }

    #[test]
    fn merge_adds_missing_definitions_and_calls() {
        let root = std::env::temp_dir().join(format!("ngnomes-clang-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/t.c"), "#include <string.h>\n#define LOCAL static\nstruct pkt { char buf[8]; };\nLOCAL int helper(int n) { return n + 1; }\nint entry(struct pkt *p, const char *s)\n{\n    if (helper(1) > 0)\n        memcpy(p->buf, s, 8);\n    return helper(2);\n}\n").unwrap();
        let mut facts = Facts::default();
        // Tree-sitter saw `entry` but not the macro-prefixed `helper`, and missed one call.
        facts.functions.push(FunctionRecord { id: uuid::Uuid::new_v4(), file: PathBuf::from("src/t.c"), name: "entry".into(), signature: "int entry(struct pkt *p, const char *s)".into(), params: vec![], return_type: "int".into(), line_start: 5, line_end: 10, body_hash: "x".into(), is_static: false, calls: vec!["memcpy".into()], entry: None, reachable: false, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] });
        let found = parse_ast(AST);
        let stats = merge(&mut facts, &found, &[], "/work", &root);
        assert_eq!(stats, MergeStats { files: 1, functions_seen: 2, functions_added: 1, calls_added: 1, marked_compiled: 1 });
        let helper = facts.functions.iter().find(|f| f.name == "helper").unwrap();
        assert!(helper.is_static && helper.compiled == Some(true) && helper.file == Path::new("src/t.c"));
        assert_eq!(helper.signature, "LOCAL int helper(int n) { return n + 1; }");
        assert!(!helper.body_hash.is_empty() && helper.body_hash != "x");
        let entry = facts.functions.iter().find(|f| f.name == "entry").unwrap();
        assert_eq!(entry.calls, vec!["memcpy", "helper"]);
        assert_eq!(relative("/work/a/../b.c", "/work", &root), Some(PathBuf::from("b.c")));
        assert_eq!(relative("/elsewhere/b.c", "/work", &root), None);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn address_taken_functions_and_tables_are_parsed_and_merged_by_line() {
        let ast = r#"{"kind":"TranslationUnitDecl","inner":[
          {"kind":"FunctionDecl","name":"normal_scanLt","loc":{"spellingLoc":{"file":"/work/lib/tok.c","line":4},"expansionLoc":{"file":"/work/lib/tok_impl.c","line":3}},"range":{"begin":{},"end":{"line":4}},"storageClass":"static","inner":[
            {"kind":"CompoundStmt","range":{"begin":{"line":2},"end":{"line":4}},"inner":[
              {"kind":"CallExpr","inner":[{"kind":"ImplicitCastExpr","inner":[{"kind":"DeclRefExpr","referencedDecl":{"kind":"FunctionDecl","name":"normal_scanEnd"}}]}]},
              {"kind":"BinaryOperator","inner":[{"kind":"DeclRefExpr","referencedDecl":{"kind":"VarDecl","name":"cb"}},{"kind":"ImplicitCastExpr","inner":[{"kind":"DeclRefExpr","referencedDecl":{"kind":"FunctionDecl","name":"handler"}}]}]}]}]},
          {"kind":"VarDecl","name":"normal_table","loc":{"file":"/work/lib/tok.c","line":9},"inner":[
            {"kind":"InitListExpr","inner":[{"kind":"ImplicitCastExpr","inner":[{"kind":"DeclRefExpr","referencedDecl":{"kind":"FunctionDecl","name":"normal_scanLt"}}]},{"kind":"ImplicitCastExpr","inner":[{"kind":"DeclRefExpr","referencedDecl":{"kind":"FunctionDecl","name":"registered"}}]}]}]},
          {"kind":"VarDecl","name":"plain_int","inner":[{"kind":"IntegerLiteral"}]}
        ]}"#;
        let ast = parse_ast_full(ast);
        assert_eq!(ast.functions.len(), 1);
        assert_eq!((ast.functions[0].file.as_str(), ast.functions[0].line_start), ("/work/lib/tok_impl.c", 3), "expansion, not spelling");
        assert_eq!(ast.functions[0].calls, vec!["normal_scanEnd"]);
        assert_eq!(ast.functions[0].refs, vec!["handler"], "the callee is not a reference");
        assert_eq!(ast.tables, vec![ClangTable { name: "normal_table".into(), file: "/work/lib/tok.c".into(), functions: vec!["normal_scanLt".into(), "registered".into()] }]);

        let root = std::env::temp_dir().join(format!("ngnomes-clang-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("lib")).unwrap();
        std::fs::write(root.join("lib/tok_impl.c"), "
static int PREFIX(scanLt)(int n) {
  return n;
}
").unwrap();
        let mut facts = Facts::default();
        let id = uuid::Uuid::new_v4();
        facts.functions.push(FunctionRecord { id, file: PathBuf::from("lib/tok_impl.c"), name: "scanLt".into(), signature: "static int PREFIX(scanLt)(int n)".into(), params: vec![], return_type: "int".into(), line_start: 2, line_end: 4, body_hash: "x".into(), is_static: true, calls: vec!["scanEnd".into()], entry: None, reachable: false, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] });
        let stats = merge(&mut facts, &ast.functions, &ast.tables, "/work", &root);
        assert_eq!(stats.functions_added, 0, "matched by line range, not duplicated");
        assert_eq!(facts.functions.len(), 1);
        assert_eq!(facts.name_aliases.get("normal_scanLt"), Some(&id));
        assert_eq!(facts.functions[0].calls, vec!["scanEnd", "normal_scanEnd"]);
        assert_eq!(facts.refs.get(&id).cloned().unwrap_or_default(), vec!["handler"]);
        assert_eq!(facts.tables.get(&(PathBuf::from("lib/tok.c"), "normal_table".into())).cloned().unwrap_or_default(), vec!["normal_scanLt", "registered"]);
        std::fs::remove_dir_all(&root).ok();
    }

    /// Live: only when clang is on the host.
    #[test]
    fn host_clang_dump_parses() {
        let Ok(out) = std::process::Command::new("clang").arg("--version").output() else { return };
        if !out.status.success() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("ngnomes-clang-live-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("t.c");
        std::fs::write(&src, "#include <string.h>\n#define LOCAL static\nstruct pkt { char buf[8]; };\nLOCAL int helper(int n) { return n + 1; }\nint entry(struct pkt *p, const char *s)\n{\n    if (helper(1) > 0)\n        memcpy(p->buf, s, 8);\n    return helper(2);\n}\n").unwrap();
        let cmd = CompileCommand { directory: dir.to_string_lossy().into_owned(), file: src.to_string_lossy().into_owned(), args: vec!["cc".into(), "-c".into(), src.to_string_lossy().into_owned(), "-o".into(), "t.o".into()] };
        let args = ast_dump_args(&cmd);
        let out = std::process::Command::new(&args[0]).args(&args[1..]).output().unwrap();
        let fns = parse_ast(&String::from_utf8_lossy(&out.stdout));
        let names: Vec<&str> = fns.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["helper", "entry"], "{:?}", String::from_utf8_lossy(&out.stderr));
        assert!(fns[0].is_static);
        assert_eq!(fns[1].calls, vec!["helper", "memcpy"]);
        assert_eq!((fns[1].line_start, fns[1].line_end), (5, 10));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A unit's dump that nests past serde_json's limit of 128 (an `else
    /// if` ladder of 70 branches) is read whole, every function and call
    /// of it, and walked without recursion however deep it is.
    #[test]
    fn a_dump_deeper_than_any_limit_is_read_whole() {
        let call = |name: &str| format!(r#"{{"kind":"CallExpr","inner":[{{"kind":"ImplicitCastExpr","inner":[{{"kind":"DeclRefExpr","referencedDecl":{{"kind":"FunctionDecl","name":"{name}"}}}}]}}]}}"#);
        let deep = |levels: usize| {
            let mut body = call("leaf");
            for _ in 0..levels {
                body = format!(r#"{{"kind":"IfStmt","inner":[{},{body}]}}"#, call("test"));
            }
            body
        };
        let function = |name: &str, line: u32, body: &str| format!(r#"{{"kind":"FunctionDecl","name":"{name}","loc":{{"file":"/work/src/ladder.c","line":{line}}},"range":{{"begin":{{"line":{line}}},"end":{{"line":{}}}}},"inner":[{{"kind":"CompoundStmt","inner":[{body}]}}]}}"#, line + 1);
        for levels in [70, 5000] {
            let dump = format!(r#"{{"kind":"TranslationUnitDecl","inner":[{},{}]}}"#, function("small", 1, &call("other")), function("ladder", 3, &deep(levels)));
            assert!(serde_json::from_str::<Value>(&dump).unwrap_err().to_string().contains("recursion limit"), "deeper than serde_json reads");
            let ast = parse_ast_full(&dump);
            assert!(ast.well_formed);
            let found: Vec<(&str, Vec<String>)> = ast.functions.iter().map(|f| (f.name.as_str(), f.calls.clone())).collect();
            assert_eq!(found, vec![("small", vec!["other".to_string()]), ("ladder", vec!["test".to_string(), "leaf".to_string()])], "{levels}");
        }
        assert!(read_json("{\"a\": [1, 2,").is_none() && read_json("{} {}").is_none() && read_json(&format!("{}{}", "[".repeat(200), "]".repeat(199))).is_none(), "no document");
        assert_eq!(read_json(&format!("{}\"x\\u00e9\"{}", "[".repeat(200), "]".repeat(200))).map(|v| v.to_string().contains("xé")), Some(true));
        // As clang dumps one, where a host clang can.
        let Ok(out) = std::process::Command::new("clang").arg("--version").output() else { return };
        if !out.status.success() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("ngnomes-clang-deep-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("ladder.c");
        let ladder: String = (1..70).map(|k| format!("    else if (c == {k}) return small({k});\n")).collect();
        std::fs::write(&src, format!("int small(int x) {{ return x + 1; }}\nint ladder(int c)\n{{\n    if (c == 0) return small(0);\n{ladder}    return -1;\n}}\n")).unwrap();
        let cmd = CompileCommand { directory: dir.to_string_lossy().into_owned(), file: src.to_string_lossy().into_owned(), args: vec!["cc".into(), "-c".into(), src.to_string_lossy().into_owned()] };
        let args = ast_dump_args(&cmd);
        let out = std::process::Command::new(&args[0]).args(&args[1..]).output().unwrap();
        let dump = String::from_utf8_lossy(&out.stdout);
        assert!(serde_json::from_str::<Value>(&dump).is_err(), "the ladder nests past serde_json's limit");
        let fns = parse_ast(&dump);
        assert_eq!(fns.iter().map(|f| (f.name.as_str(), f.calls.clone())).collect::<Vec<_>>(), vec![("small", vec![]), ("ladder", vec!["small".to_string()])]);
        std::fs::remove_dir_all(&dir).ok();
    }
}
