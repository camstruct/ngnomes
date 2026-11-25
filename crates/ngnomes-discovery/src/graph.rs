//! Everything Layer 2 left in the store, indexed for Layer 3.

use std::collections::{HashMap, HashSet, VecDeque};

use ngnomes_analysis::Facts;
use ngnomes_analysis::flows::FieldFlows;
use ngnomes_analysis::parse::code_of;
use ngnomes_core::domain::{AnalysisUnit, ApiRole, CallEdge, FunctionRecord, FunctionUnit, RiskLevel, RoleKind, SharedObject, Subsystem, TypeRecord, TypedefRecord, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_orchestrator::LayerContext;
use uuid::Uuid;

pub struct Graph {
    pub functions: Vec<FunctionRecord>,
    pub by_id: HashMap<Uuid, usize>,
    pub by_name: HashMap<String, Vec<usize>>,
    pub call_edges: Vec<CallEdge>,
    pub callers: HashMap<Uuid, Vec<Uuid>>,
    pub callees: HashMap<Uuid, Vec<Uuid>>,
    pub units: HashMap<Uuid, FunctionUnit>,
    pub briefings: HashMap<std::path::PathBuf, AnalysisUnit>,
    pub objects: Vec<SharedObject>,
    pub subsystems: Vec<Subsystem>,
    pub types: Vec<TypeRecord>,
    /// The names the tree's typedefs declare; `None` for facts made before
    /// they were recorded (and for a graph made of functions and edges
    /// alone), which is not a tree that declares none.
    pub typedefs: Option<Vec<TypedefRecord>>,
    /// `#define` lines by name, so a tool asked about a macro (expat's
    /// `XmlAttributeValueTok`) can show what it expands to instead of
    /// reporting that no such function exists.
    pub macros: HashMap<String, Vec<MacroDef>>,
    /// Whether any function in the tree uses threads or locks. A
    /// single-threaded library (libexpat) still drew 139 concurrency
    /// specialist runs and 73 of 300 verifications, confirming only API
    /// misuse; without threads the family is re-entrancy at most.
    pub threaded: bool,
    /// Memory roles by function name: the project's own allocators and
    /// deallocators and the library ones it calls.
    pub roles: HashMap<String, Vec<ApiRole>>,
    /// Who writes and who reads each struct field.
    pub flows: FieldFlows,
    /// Struct members handed to a call, by member: who hands it, and to
    /// what. A release is a hand-off to a function that frees.
    pub handed: HashMap<(String, String), Vec<Handed>>,
    /// What callers say they assume of a function, by its name:
    /// `(caller, assumption)`, from Layer 2's annotations of the callers.
    pub assumed: HashMap<String, Vec<(String, String)>>,
    /// Every name a struct is declared by, to the name its record
    /// carries: `canonical_type`'s index, made from `types` on first use.
    type_names: std::sync::OnceLock<HashMap<String, String>>,
}

/// One hand-off of a struct member to a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handed {
    pub function: Uuid,
    /// The call was to a function that releases, by its name.
    pub freed: bool,
    pub callee: String,
}

/// A member a function hands on while another function releases it:
/// whoever keeps the pointer must not outlive that release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub type_name: String,
    pub field: String,
    /// The calls this function hands the member to.
    pub handed_to: Vec<String>,
    /// The other functions that release it.
    pub released_in: Vec<String>,
}

/// State the callers of a function test, which the function sets only
/// through something it calls: the shape of a step guarded by a flag.
/// If some path through the function does not reach the write, the
/// callers find the flag as it was and run the step again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetBelow {
    pub type_name: String,
    pub field: String,
    /// The callers that read the field.
    pub tested_by: Vec<String>,
    /// The functions below this one that write it; nothing else does.
    pub written_in: Vec<String>,
}

/// A field with more writers than this is not one step's to set.
const MAX_GUARD_WRITERS: usize = 2;

fn handed_members(functions: &[FunctionRecord]) -> HashMap<(String, String), Vec<Handed>> {
    use ngnomes_core::domain::TouchKind;
    let mut out: HashMap<(String, String), Vec<Handed>> = HashMap::new();
    for f in functions {
        for t in f.touches.iter().filter(|t| matches!(t.kind, TouchKind::Free | TouchKind::PassedToCall)) {
            if let (Some(field), Some(callee)) = (&t.field, &t.callee) {
                out.entry((t.type_name.clone(), field.clone())).or_default().push(Handed { function: f.id, freed: t.kind == TouchKind::Free, callee: callee.clone() });
            }
        }
    }
    out
}

/// Whether a constant's replacement holds a size: a number written out
/// (not a digit inside a name or a string) other than 0 and 1, which
/// make a flag, a truth value or a null and tell a reader nothing a
/// name does not.
fn holds_a_size(replacement: &str) -> bool {
    let code = code_of(replacement);
    let flag = |t: &str| matches!(t.trim_end_matches(['u', 'U', 'l', 'L']), "0" | "1" | "0x0" | "0x1");
    code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')).any(|t| t.starts_with(|c: char| c.is_ascii_digit()) && !flag(t))
}

/// Whether a macro's replacement computes: an arithmetic, bitwise or
/// comparison operator with an operand on each side. A cast, an address
/// taken, a member reached and an assignment are not computations, and
/// neither is the `0` of `do { … } while(0)`.
fn has_binary_operator(replacement: &str) -> bool {
    let code = code_of(replacement).replace("->", "  ");
    let chars: Vec<char> = code.chars().collect();
    let operand_end = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | ')' | ']');
    let operand_start = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '(');
    let mut i = 0;
    while i < chars.len() {
        let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        let len = if matches!(two.as_str(), "<<" | ">>" | "<=" | ">=" | "==" | "!=" | "&&" | "||") { 2 } else if matches!(chars[i], '+' | '-' | '*' | '/' | '%' | '<' | '>' | '&' | '|' | '^') { 1 } else { 0 };
        if len > 0 {
            let before = chars[..i].iter().rev().find(|c| !c.is_whitespace()).copied();
            let after = chars[i + len..].iter().find(|c| !c.is_whitespace()).copied();
            // `(type *)(p)`: the star closes a cast. `&&`/`||` join tests and compute nothing by themselves.
            let cast = chars[i] == '*' && after == Some(')');
            if !cast && !matches!(two.as_str(), "&&" | "||") && before.is_some_and(operand_end) && after.is_some_and(operand_start) {
                return true;
            }
            i += len;
        } else {
            i += 1;
        }
    }
    false
}

/// One `#define`, with its continuation lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroDef {
    pub file: std::path::PathBuf,
    pub line: u32,
    pub text: String,
    /// Made only where the name is not defined yet (`#ifndef NAME`, `#if
    /// !defined(NAME)`, the `#else` of `#ifdef NAME`): a default, which a
    /// definition met before it (a header's, the system's, the build's)
    /// takes the place of.
    pub default: bool,
}

/// An open conditional of a file, as far as it says whether a name is
/// defined: the name it tests, whether its first branch is the one where
/// the name is not defined, and whether a later branch has begun.
struct Guard {
    name: Option<String>,
    undefined_first: bool,
    later: bool,
}

/// The name a conditional directive tests by itself, and whether its
/// first branch is where that name is not defined: `ifndef X`, `if
/// !defined(X)` and `if !defined X` are, `ifdef X`, `if defined(X)` and
/// `if defined X` are not. A condition that tests more is no guard.
fn guard_of(directive: &str) -> Option<(String, bool)> {
    let word = |s: &str| (!s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then(|| s.to_string());
    if let Some(r) = directive.strip_prefix("ifndef").filter(|r| r.starts_with(char::is_whitespace)) {
        return word(r.trim()).map(|n| (n, true));
    }
    if let Some(r) = directive.strip_prefix("ifdef").filter(|r| r.starts_with(char::is_whitespace)) {
        return word(r.trim()).map(|n| (n, false));
    }
    let cond = directive.strip_prefix("if").filter(|r| r.starts_with(|c: char| c.is_whitespace() || c == '!' || c == '('))?.trim();
    let (negated, cond) = match cond.strip_prefix('!') {
        Some(r) => (true, r.trim_start()),
        None => (false, cond),
    };
    let inner = cond.strip_prefix("defined")?.trim();
    let inner = match inner.strip_prefix('(') {
        Some(r) => r.strip_suffix(')')?.trim(),
        None => inner,
    };
    word(inner).map(|n| (n, negated))
}

/// Function-like and object-like macro definitions in `text`.
pub fn macro_defs(file: &std::path::Path, text: &str) -> Vec<(String, MacroDef)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut open: Vec<Guard> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i].trim_start();
        let directive = l.strip_prefix('#').map(|r| code_of(r).trim().to_string());
        let name = directive
            .as_deref()
            .and_then(|r| r.strip_prefix("define"))
            .filter(|r| r.starts_with(char::is_whitespace))
            .map(str::trim_start)
            .map(|r| r.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("").to_string())
            .filter(|n| !n.is_empty());
        match directive.as_deref().and_then(|d| d.split(|c: char| !c.is_ascii_alphanumeric()).next()) {
            Some("if" | "ifdef" | "ifndef") => {
                let guard = guard_of(directive.as_deref().unwrap_or(""));
                open.push(Guard { undefined_first: guard.as_ref().is_some_and(|g| g.1), name: guard.map(|g| g.0), later: false });
            }
            Some("elif" | "elifdef" | "elifndef" | "else") => {
                if let Some(g) = open.last_mut() {
                    g.later = true;
                }
            }
            Some("endif") => {
                open.pop();
            }
            _ => {}
        }
        if let Some(name) = name {
            let mut end = i;
            while end + 1 < lines.len() && lines[end].trim_end().ends_with('\\') && end - i < 12 {
                end += 1;
            }
            let default = open.iter().any(|g| g.name.as_deref() == Some(name.as_str()) && g.undefined_first != g.later);
            out.push((name, MacroDef { file: file.to_path_buf(), line: i as u32 + 1, text: lines[i..=end].join("\n"), default }));
            i = end;
        }
        i += 1;
    }
    out
}

impl Graph {
    /// A graph of nothing, for code that ranks points without a tree.
    pub fn empty() -> Self {
        Self::of(Vec::new(), Vec::new())
    }

    /// A graph of functions and call edges alone.
    pub fn of(functions: Vec<FunctionRecord>, call_edges: Vec<CallEdge>) -> Self {
        let by_id: HashMap<Uuid, usize> = functions.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, f) in functions.iter().enumerate() {
            by_name.entry(f.name.clone()).or_default().push(i);
        }
        let mut callers: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        let mut callees: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for e in &call_edges {
            if let Some(to) = e.to {
                callers.entry(to).or_default().push(e.from);
                callees.entry(e.from).or_default().push(to);
            }
        }
        let flows = FieldFlows::build(&functions);
        let handed = handed_members(&functions);
        Self { functions, by_id, by_name, call_edges, callers, callees, units: HashMap::new(), briefings: HashMap::new(), objects: Vec::new(), subsystems: Vec::new(), types: Vec::new(), typedefs: None, macros: HashMap::new(), threaded: false, roles: HashMap::new(), flows, handed, assumed: HashMap::new(), type_names: Default::default() }
    }

    /// The definitions a piece of source needs to be read with, one line
    /// each, at most `max`: what a limit is worth and what a macro
    /// computes are not in the code that uses them, and a size cannot be
    /// judged against a name. Shown are the constants whose definition
    /// holds a number (or names one that does), in the order the source
    /// meets them, then the function-like macros that compute something
    /// (an arithmetic or bitwise operator, an index, a `sizeof`). Left
    /// out: a macro that only renames or forwards, one with nothing
    /// after its name, and a name that is also a function of the tree.
    ///
    /// A word of the source is taken for a macro only where the macro
    /// can be meant: a function-like one where the word is followed by
    /// its arguments, and a definition made in a source file only for
    /// code of that file. Where the function's own file defines the
    /// name, its own definitions are the only ones considered: they are
    /// what its code means, and a header's of that name is either not
    /// included there or overridden (a file's `MAX_LEVEL 4` is not the
    /// 64 of an unrelated header that sorts first). Otherwise the
    /// headers' are, which reach whoever includes them, and which
    /// headers a file includes is not looked into; where the tree
    /// defines the name more than once (a definition per build
    /// configuration), two are shown. A definition made only where the
    /// name is not defined yet (`#ifndef NAME`) is a default, and says
    /// so: a header included before it, or the system's, gives the value
    /// in force. Where the file's own definitions are all defaults, the
    /// headers' are shown after them.
    pub fn definitions_used(&self, file: &std::path::Path, source: &str, max: usize) -> Vec<String> {
        // Whether `word` is somewhere followed by an opening parenthesis.
        let invoked = |word: &str| {
            source.match_indices(word).any(|(at, _)| {
                let before = source[..at].chars().next_back();
                let after = source[at + word.len()..].trim_start().chars().next();
                !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') && after == Some('(')
            })
        };
        // `#define NAME[(params)] replacement` on one line: (the line, the replacement, takes parameters).
        let read = |word: &str, d: &MacroDef| {
            let line = d.text.replace("\\\n", " ").split_whitespace().collect::<Vec<_>>().join(" ");
            let after = line.split_once(word).map(|(_, r)| r.to_string()).unwrap_or_default();
            let function_like = after.starts_with('(');
            let replacement = if function_like { after.split_once(')').map(|(_, r)| r).unwrap_or("") } else { after.as_str() }.trim().to_string();
            (line, replacement, function_like)
        };
        let numeric = |replacement: &str| holds_a_size(replacement);
        // A constant defined as another constant is that constant's limit.
        let names_a_number = |replacement: &str| {
            let inner = replacement.trim_matches(|c: char| c == '(' || c == ')' || c.is_whitespace());
            !inner.is_empty() && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && self.macros.get(inner).is_some_and(|defs| defs.iter().any(|d| numeric(&read(inner, d).1)))
        };
        let computes = |replacement: &str| replacement.contains("sizeof") || replacement.contains('[') || has_binary_operator(replacement);
        let mut seen: HashSet<&str> = HashSet::new();
        let mut found: Vec<(u8, usize, String)> = Vec::new();
        for (at, word) in source.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).enumerate() {
            if !seen.insert(word) || self.by_name.contains_key(word) {
                continue;
            }
            let Some(defs) = self.macros.get(word) else { continue };
            let own: Vec<&MacroDef> = defs.iter().filter(|d| d.file == file).collect();
            let defaults_only = own.iter().all(|d| d.default);
            let headers = defs.iter().filter(|d| defaults_only && d.file != file && ngnomes_core::scope::is_header(&d.file));
            let mut texts: Vec<String> = Vec::new();
            for d in own.iter().copied().chain(headers) {
                let (line, replacement, function_like) = read(word, d);
                if function_like && !invoked(word) {
                    continue;
                }
                let wanted = if function_like { computes(&replacement) } else { numeric(&replacement) || names_a_number(&replacement) };
                let line = ngnomes_context::sources::cap(&line, 240);
                if !wanted || texts.len() == 2 || texts.contains(&line) {
                    continue;
                }
                found.push((u8::from(function_like), at, format!("{line}  [{}:{}{}]", d.file.display(), d.line, if d.default { ", only if not defined before" } else { "" })));
                texts.push(line);
            }
        }
        found.sort_by_key(|(rank, at, _)| (*rank, *at));
        found.into_iter().take(max).map(|(_, _, text)| text).collect()
    }

    /// The reply for a name that is not a function: the macro definition
    /// when there is one, else the plain miss.
    pub fn not_found(&self, name: &str) -> String {
        match self.macros.get(name) {
            Some(defs) => {
                let shown: Vec<String> = defs.iter().take(3).map(|d| format!("{}:{}:\n{}", d.file.display(), d.line, d.text)).collect();
                format!("`{name}` is not a function in the facts; it is a macro. Definition:\n{}\nLook up the function it expands to.", shown.join("\n"))
            }
            None => format!("no function named `{name}` in the facts"),
        }
    }

    pub fn load(ctx: &LayerContext) -> Result<Self> {
        let mut macros: HashMap<String, Vec<MacroDef>> = HashMap::new();
        if let Some(inv) = ctx.store.inventory(ctx.scan)? {
            // Of the whole tree, as the facts are: a targeted scan hunts a
            // few files, and the limits they test against are defined in
            // headers it was not pointed at.
            let whole = match &ctx.scope.kind {
                ngnomes_core::scope::ScanKind::Full => None,
                _ => ngnomes_orchestrator::inventory::resolve(&ngnomes_core::scope::ScanScope { root: ctx.scope.root.clone(), kind: ngnomes_core::scope::ScanKind::Full, operator: ctx.scope.operator.clone() }).ok(),
            };
            for rel in &whole.as_ref().unwrap_or(&inv).sources {
                if let Ok(text) = std::fs::read_to_string(ctx.scope.root.join(rel)) {
                    for (name, def) in macro_defs(rel, &text) {
                        macros.entry(name).or_default().push(def);
                    }
                }
            }
        }
        let functions = ctx.store.functions(ctx.scan)?;
        let call_edges = ctx.store.call_edges(ctx.scan)?;
        let by_id: HashMap<Uuid, usize> = functions.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, f) in functions.iter().enumerate() {
            by_name.entry(f.name.clone()).or_default().push(i);
        }
        let mut callers: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        let mut callees: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for e in &call_edges {
            if let Some(to) = e.to {
                callers.entry(to).or_default().push(e.from);
                callees.entry(e.from).or_default().push(to);
            }
        }
        let units: HashMap<Uuid, FunctionUnit> = ctx.store.function_units(ctx.scan)?.into_iter().map(|u| (u.function, u)).collect();
        let mut assumed: HashMap<String, Vec<(String, String)>> = HashMap::new();
        for u in units.values() {
            for a in &u.assumes_of_callees {
                let callee = a.callee.split('(').next().unwrap_or(&a.callee).trim();
                if !callee.is_empty() && callee != u.name && !a.assumption.trim().is_empty() {
                    assumed.entry(callee.to_string()).or_default().push((u.name.clone(), a.assumption.trim().to_string()));
                }
            }
        }
        for list in assumed.values_mut() {
            list.sort();
            list.dedup();
        }
        let threaded = functions.iter().any(|f| {
            f.touches.iter().any(|t| matches!(t.kind, ngnomes_core::domain::TouchKind::Lock | ngnomes_core::domain::TouchKind::Unlock))
                || f.calls.iter().any(|c| c.starts_with("pthread_") || c.starts_with("thrd_") || c.starts_with("mtx_") || c.starts_with("atomic_") || c.starts_with("__sync_") || c.starts_with("__atomic_") || c == "CreateThread" || c == "_beginthreadex")
        });
        let briefings = ctx.store.units(ctx.scan)?.into_iter().map(|u| (u.location.file.clone(), u)).collect();
        let flows = FieldFlows::build(&functions);
        let handed = handed_members(&functions);
        let mut roles: HashMap<String, Vec<ApiRole>> = HashMap::new();
        for r in ctx.store.api_roles(ctx.scan)? {
            roles.entry(r.name.clone()).or_default().push(r);
        }
        Ok(Self {
            functions,
            by_id,
            by_name,
            call_edges,
            callers,
            callees,
            units,
            briefings,
            objects: ctx.store.objects(ctx.scan)?,
            subsystems: ctx.store.subsystems(ctx.scan)?,
            types: ctx.store.types(ctx.scan)?,
            typedefs: ctx.store.typedefs(ctx.scan)?,
            macros,
            threaded,
            roles,
            flows,
            handed,
            assumed,
            type_names: Default::default(),
        })
    }

    /// The name the facts file a struct's touches under, for a type as a
    /// declaration writes it: itself when the tree defines a struct of
    /// that name, else the struct it is a typedef of (or of a pointer
    /// to), else the name unchanged.
    ///
    /// The index behind it is made once, from `types` as they are when
    /// it is first asked: a planner asks for every parameter of every
    /// function, and a scan of the type list each time is a product of
    /// the two.
    pub fn canonical_type<'a>(&'a self, written: &'a str) -> &'a str {
        let names = self.type_names.get_or_init(|| {
            let mut names: HashMap<String, String> = HashMap::new();
            for t in &self.types {
                for alias in &t.aliases {
                    names.entry(alias.clone()).or_insert_with(|| t.name.clone());
                }
            }
            // A struct's own name is its name, whatever another struct's typedef is spelled like.
            for t in &self.types {
                names.insert(t.name.clone(), t.name.clone());
            }
            names
        });
        names.get(written).map(String::as_str).unwrap_or(written)
    }

    pub fn set_roles(&mut self, roles: Vec<ApiRole>) {
        self.roles.clear();
        for r in roles {
            self.roles.entry(r.name.clone()).or_default().push(r);
        }
    }

    /// Whether `name` releases memory (the object or what it owns).
    pub fn releases(&self, name: &str) -> bool {
        self.roles.get(name).map(|rs| rs.iter().any(|r| matches!(r.kind, RoleKind::Deallocator | RoleKind::Clears))).unwrap_or(false)
    }

    /// The functions that release a struct member: the ones that hand it
    /// to a function that frees by its name, or that has a releasing role.
    pub fn released_in(&self, type_name: &str, field: &str) -> Vec<Uuid> {
        // By the code of the build that is scanned: a test program's
        // teardown, or a function this build leaves out, releases nothing in it.
        let built = |id: &Uuid| self.get(*id).map(|f| !f.excluded && f.entry != Some(ngnomes_core::domain::EntryKind::TestProgram)).unwrap_or(false);
        let mut out: Vec<Uuid> = self.handed.get(&(type_name.to_string(), field.to_string())).into_iter().flatten().filter(|h| h.freed || self.releases(&h.callee)).map(|h| h.function).filter(built).collect();
        out.sort();
        out.dedup();
        out
    }

    /// The members `f` hands to a call that does not release them, while
    /// it never releases them itself and some other function does. The
    /// ones with the fewest releasers first: a member one teardown frees
    /// says more than a buffer every function resets.
    pub fn held_by(&self, f: &FunctionRecord, max: usize) -> Vec<Held> {
        use ngnomes_core::domain::TouchKind;
        let mut out: Vec<Held> = Vec::new();
        for t in f.touches.iter().filter(|t| t.kind == TouchKind::PassedToCall) {
            let (Some(field), Some(callee)) = (&t.field, &t.callee) else { continue };
            if self.releases(callee) {
                continue;
            }
            if let Some(h) = out.iter_mut().find(|h| h.type_name == t.type_name && h.field == *field) {
                if !h.handed_to.contains(callee) {
                    h.handed_to.push(callee.clone());
                }
                continue;
            }
            let releasers = self.released_in(&t.type_name, field);
            if releasers.is_empty() || releasers.contains(&f.id) {
                continue;
            }
            let mut released_in: Vec<String> = releasers.iter().filter_map(|id| self.get(*id)).map(|r| r.name.clone()).collect();
            released_in.sort();
            released_in.dedup();
            out.push(Held { type_name: t.type_name.clone(), field: field.clone(), handed_to: vec![callee.clone()], released_in });
        }
        out.sort_by(|a, b| (a.released_in.len(), &a.type_name, &a.field).cmp(&(b.released_in.len(), &b.type_name, &b.field)));
        out.truncate(max);
        out
    }

    /// The fields the callers of `f` read that `f` never writes itself
    /// and that are written only in functions `f` reaches within two
    /// calls: at most `max`, the ones most callers test first.
    pub fn set_below(&self, f: &FunctionRecord, max: usize) -> Vec<SetBelow> {
        use ngnomes_core::domain::TouchKind;
        let callers: Vec<&FunctionRecord> = self.callers.get(&f.id).into_iter().flatten().filter_map(|id| self.get(*id)).filter(|c| c.id != f.id).collect();
        if callers.is_empty() {
            return Vec::new();
        }
        let own: std::collections::HashSet<(&str, &str)> = f.touches.iter().filter(|t| t.kind == TouchKind::Write).filter_map(|t| Some((t.type_name.as_str(), t.field.as_deref()?))).collect();
        // What `f` reaches within two calls, worked out only if a caller reads anything.
        let mut below: Option<std::collections::HashSet<Uuid>> = None;
        let mut out: Vec<SetBelow> = Vec::new();
        for c in &callers {
            for t in c.touches.iter().filter(|t| t.kind == TouchKind::Read && t.type_name != "<lock>") {
                let Some(field) = t.field.as_deref() else { continue };
                if own.contains(&(t.type_name.as_str(), field)) {
                    continue;
                }
                if let Some(seen) = out.iter_mut().find(|s| s.type_name == t.type_name && s.field == field) {
                    if !seen.tested_by.contains(&c.name) {
                        seen.tested_by.push(c.name.clone());
                    }
                    continue;
                }
                let writers = self.flows.writer_ids(&t.type_name, field);
                if writers.is_empty() || writers.len() > MAX_GUARD_WRITERS || writers.contains(&c.id) {
                    continue;
                }
                let reach = below.get_or_insert_with(|| {
                    let mut reach = std::collections::HashSet::new();
                    for a in self.callees.get(&f.id).into_iter().flatten() {
                        reach.insert(*a);
                        reach.extend(self.callees.get(a).into_iter().flatten().copied());
                    }
                    reach
                });
                if writers.iter().all(|w| reach.contains(w)) {
                    let mut written_in: Vec<String> = writers.iter().filter_map(|w| self.get(*w)).map(|w| w.name.clone()).collect();
                    written_in.sort();
                    out.push(SetBelow { type_name: t.type_name.clone(), field: field.to_string(), tested_by: vec![c.name.clone()], written_in });
                }
            }
        }
        for s in &mut out {
            s.tested_by.sort();
        }
        out.sort_by(|a, b| (std::cmp::Reverse(a.tested_by.len()), &a.type_name, &a.field).cmp(&(std::cmp::Reverse(b.tested_by.len()), &b.type_name, &b.field)));
        out.truncate(max);
        out
    }

    /// The roles of the functions `f` calls, one line each, in call order.
    pub fn callee_roles(&self, f: &FunctionRecord) -> Vec<String> {
        f.calls.iter().filter_map(|c| self.roles.get(c)).flatten().map(ApiRole::describe).collect()
    }

    pub fn get(&self, id: Uuid) -> Option<&FunctionRecord> {
        self.by_id.get(&id).map(|&i| &self.functions[i])
    }

    /// The function a name stands for. A name can have several
    /// definitions: one per branch of a conditional in a file (the
    /// implementation, and a stub for the build without it), or a static
    /// helper of that name in more than one file. The one that is in this
    /// build stands for the name (neither `excluded` nor in a file the
    /// build does not compile, `compiled == Some(false)`), and among those
    /// the longest, since a stub is short; the first of equals.
    pub fn find(&self, name: &str) -> Option<&FunctionRecord> {
        self.named(name).into_iter().next()
    }

    /// Every definition of a name, the one that stands for it first.
    pub fn named(&self, name: &str) -> Vec<&FunctionRecord> {
        let mut all: Vec<&FunctionRecord> = self.by_name.get(name).into_iter().flatten().map(|&i| &self.functions[i]).collect();
        all.sort_by_key(|f| (f.excluded || f.compiled == Some(false), std::cmp::Reverse(f.line_end.saturating_sub(f.line_start))));
        all
    }

    /// Every definition of a name, those in `file` first: what a point
    /// or a quote is about is the definition in its own file, which need
    /// not be the one that stands for the name. `file` is a path from the
    /// project root, or its last components; without one this is `named`.
    pub fn named_in(&self, name: &str, file: Option<&str>) -> Vec<&FunctionRecord> {
        let mut all = self.named(name);
        if let Some(file) = file.map(|f| f.trim().trim_start_matches("./")).filter(|f| !f.is_empty()) {
            let file = std::path::Path::new(file);
            all.sort_by_key(|f| !f.file.ends_with(file));
        }
        all
    }

    /// The definition of a name in `file`, else the one that stands for it.
    pub fn find_in(&self, name: &str, file: Option<&str>) -> Option<&FunctionRecord> {
        self.named_in(name, file).into_iter().next()
    }

    /// The function a point is in: its own record, else the definition
    /// of its name in the file the point is filed in, else the one its
    /// name stands for (a point stored before ids were kept, or with an
    /// id facts made since no longer have).
    pub fn function_of(&self, p: &VulnerabilityCandidate) -> Option<&FunctionRecord> {
        p.function.and_then(|id| self.get(id)).or_else(|| self.find_in(&p.function_name, p.primary_location.file.to_str()))
    }

    /// Function names from an entry point down to `id`, shortest path over
    /// resolved call edges (empty if unreachable).
    pub fn path_to_entry(&self, id: Uuid) -> Vec<String> {
        let mut prev: HashMap<Uuid, Uuid> = HashMap::new();
        let mut seen: HashSet<Uuid> = HashSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(id);
        seen.insert(id);
        let mut found = None;
        while let Some(cur) = queue.pop_front() {
            if self.get(cur).map(|f| f.entry.is_some()).unwrap_or(false) {
                found = Some(cur);
                break;
            }
            for &c in self.callers.get(&cur).into_iter().flatten() {
                if seen.insert(c) {
                    prev.insert(c, cur);
                    queue.push_back(c);
                }
            }
        }
        let Some(mut cur) = found else { return vec![] };
        let mut path = vec![];
        loop {
            path.push(self.get(cur).map(|f| f.name.clone()).unwrap_or_default());
            match prev.get(&cur) {
                Some(&n) => cur = n,
                None => break,
            }
        }
        path
    }

    /// Subsystem (name, risk) a function belongs to, if any lists it.
    pub fn subsystem_of(&self, f: &FunctionRecord) -> Option<(&str, RiskLevel)> {
        self.subsystems
            .iter()
            .find(|s| s.entry_functions.iter().chain(s.core_functions.iter()).any(|n| n == &f.name) || s.paths.iter().any(|p| f.file.starts_with(p)))
            .map(|s| (s.name.as_str(), s.risk_level))
    }

    /// A `Facts` view for reusing Layer 2's context builder.
    pub fn as_facts(&self) -> Facts {
        Facts {
            functions: self.functions.clone(),
            types: self.types.clone(),
            call_edges: self.call_edges.clone(),
            objects: self.objects.clone(),
            typedef_aliases: self.types.iter().flat_map(|t| t.aliases.iter().map(|a| (a.clone(), t.name.clone()))).collect(),
            typedefs: self.typedefs.clone().unwrap_or_default(),
            problems: vec![],
            files_parsed: 0,
            recovered_functions: 0,
            declarations: Default::default(),
            refs: Default::default(),
            tables: Default::default(),
            chains: Default::default(),
            name_aliases: Default::default(),
            arms: Default::default(),
            callees: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name stands for its definition in this build: a longer one in a
    /// file the build never compiles (a program shipped beside the
    /// library, an example) does not stand for it, as one the build
    /// excludes does not.
    #[test]
    fn a_name_stands_for_its_definition_in_this_build() {
        let def = |file: &str, lines: (u32, u32), compiled: Option<bool>, excluded: bool| FunctionRecord { id: Uuid::new_v4(), file: file.into(), name: "free_list".into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: lines.0, line_end: lines.1, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled, excluded, touches: vec![], arm_differences: vec![] };
        let (unbuilt, built) = (def("src/extra/free.c", (1, 40), Some(false), false), def("src/list.c", (10, 20), Some(true), false));
        let graph = Graph::of(vec![unbuilt.clone(), built.clone()], vec![]);
        assert_eq!(graph.find("free_list").map(|f| f.id), Some(built.id));
        assert_eq!(graph.named("free_list").iter().map(|f| f.id).collect::<Vec<_>>(), vec![built.id, unbuilt.id]);
        // What compiles is not known: the longest stands for it.
        let unknown = def("src/other.c", (1, 60), None, false);
        let graph = Graph::of(vec![built.clone(), unknown.clone()], vec![]);
        assert_eq!(graph.find("free_list").map(|f| f.id), Some(unknown.id));
        let excluded = def("src/stub.c", (1, 80), None, true);
        assert_eq!(Graph::of(vec![excluded, built.clone()], vec![]).find("free_list").map(|f| f.id), Some(built.id));
    }

    /// A bound is judged against a number, and the number is in a
    /// definition the function's source does not hold.
    #[test]
    fn the_definitions_a_function_uses_are_shown_limits_first() {
        let header = "#ifndef LIMITS_H\n#define LIMITS_H\n#define MAX_LINE 5000\n#define MAX_NAME (MAX_LINE - \\\n   904)\n#define NEXT(x) (((x) + 1) & 0xffff)\n#define API_EXPORT\n#define LOG_PREFIX \"jar: \"\n#ifdef WIDE\n#define WIDTH 8\n#else\n#define WIDTH 4\n#endif\n#define load(a) load_impl(a)\n#define FIELDS WIDTH\n#define CHECK(x) assert(x)\n#endif\n";
        let load = FunctionRecord { id: Uuid::new_v4(), file: "jar.c".into(), name: "load".into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: 1, line_end: 8, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] };
        let mut graph = Graph::of(vec![load], vec![]);
        for (name, def) in macro_defs(std::path::Path::new("limits.h"), header) {
            graph.macros.entry(name).or_default().push(def);
        }
        let source = "API_EXPORT int load(struct jar *j)\n{\n  char line[MAX_LINE];\n  unsigned n = NEXT(j->count);\n  if(j->len > MAX_NAME || n > WIDTH)\n    return fail(LOG_PREFIX);\n  CHECK(n < FIELDS);\n  return NEXT(n) + MAX_LINE;\n}\n";
        let shown = graph.definitions_used(std::path::Path::new("jar.c"), source, 12);
        assert_eq!(
            shown,
            vec![
                "#define MAX_LINE 5000  [limits.h:3]",
                "#define MAX_NAME (MAX_LINE - 904)  [limits.h:4]",
                "#define WIDTH 8  [limits.h:10]",
                "#define WIDTH 4  [limits.h:12]",
                "#define FIELDS WIDTH  [limits.h:15]",
                "#define NEXT(x) (((x) + 1) & 0xffff)  [limits.h:6]",
            ],
            "constants in the order the function meets them, then what computes; a definition per configuration is two lines, and a constant named after another is its limit too. Left out: a macro with nothing after its name, a string, one that only forwards, and a name that is a function of the tree"
        );
        assert_eq!(graph.definitions_used(std::path::Path::new("jar.c"), source, 2).len(), 2);
        assert!(graph.definitions_used(std::path::Path::new("jar.c"), "int f(void) { return 0; }", 12).is_empty());
        // A word is a macro only where the macro can be meant.
        for (name, def) in macro_defs(std::path::Path::new("aes.c"), "#define s(x, c) x[c]\n#define ROUNDS 14\n#define TRUE (1==1)\n") {
            graph.macros.entry(name).or_default().push(def);
        }
        let other = "int sum(const char *s, int n)\n{\n  return s[0] + n + ROUNDS + TRUE;\n}\n";
        assert!(graph.definitions_used(std::path::Path::new("jar.c"), other, 12).is_empty(), "a variable named like another file's macro, a constant of another source file, a truth value");
        assert_eq!(graph.definitions_used(std::path::Path::new("aes.c"), "int r(char *t) { return s(t, 2) + ROUNDS; }", 12), vec!["#define ROUNDS 14  [aes.c:2]", "#define s(x, c) x[c]  [aes.c:1]"]);
    }

    /// A name the function's own file defines means that definition:
    /// headers elsewhere in the tree that define it too, and sort first,
    /// are either not included there or overridden. Where the file's own
    /// definition is not one a reader is shown, nothing of that name is.
    #[test]
    fn a_files_own_definition_is_the_one_its_code_means() {
        let parse = FunctionRecord { id: Uuid::new_v4(), file: "fmt/ts.c".into(), name: "parse_descr".into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: 3, line_end: 12, body_hash: String::new(), is_static: true, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] };
        let mut graph = Graph::of(vec![parse], vec![]);
        for (file, text) in [("codec/rl.h", "#define MAX_LEVEL 64\n#define X(i) XX[i]\n#define FRAC_BITS 23\n"), ("filter/lut.h", "#define MAX_LEVEL 256\n"), ("fmt/ts.c", "#define MAX_LEVEL 4\n#define X(name) case TYPE_##name: return #name;\n")] {
            for (name, def) in macro_defs(std::path::Path::new(file), text) {
                graph.macros.entry(name).or_default().push(def);
            }
        }
        let source = "static int parse_descr(struct ctx *d, int t)\n{\n  if (d->level++ >= MAX_LEVEL)\n    return -1;\n  switch (t) {\n  X(PADDING)\n  }\n  return d->bits << FRAC_BITS;\n}\n";
        assert_eq!(
            graph.definitions_used(std::path::Path::new("fmt/ts.c"), source, 12),
            vec!["#define MAX_LEVEL 4  [fmt/ts.c:1]", "#define FRAC_BITS 23  [codec/rl.h:3]"],
            "the file's own bound, not two headers'; its own case-label macro hides a header's index macro; a name it does not define is a header's"
        );
        // Code of another file that defines none of them is shown the headers' as before.
        assert_eq!(graph.definitions_used(std::path::Path::new("fmt/other.c"), source, 12), vec!["#define MAX_LEVEL 64  [codec/rl.h:1]", "#define MAX_LEVEL 256  [filter/lut.h:1]", "#define FRAC_BITS 23  [codec/rl.h:3]", "#define X(i) XX[i]  [codec/rl.h:2]"]);
    }

    /// A point whose id the facts do not know (none was kept, or the
    /// facts were made again since) is in the definition of its name in
    /// the file it is filed in, not in the one the name stands for; a
    /// point filed nowhere is in that one.
    #[test]
    fn a_point_without_a_known_id_is_in_its_own_files_definition() {
        let def = |file: &str, lines: (u32, u32)| FunctionRecord { id: Uuid::new_v4(), file: file.into(), name: "cfg_same".into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: lines.0, line_end: lines.1, body_hash: String::new(), is_static: true, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] };
        let (own, longer) = (def("src/cfg.c", (1, 5)), def("src/compat.c", (1, 9)));
        let graph = Graph::of(vec![own.clone(), longer.clone()], vec![]);
        let point = crate::points::PointJson { title: "two configurations compare equal".into(), family: "logic".into(), score: 0.5, ..Default::default() };
        let mut c = crate::points::candidate(point, &own, "generalist", None, None).unwrap();
        let of = |c: &VulnerabilityCandidate| graph.function_of(c).map(|f| f.id);
        assert_eq!(of(&c), Some(own.id));
        c.function = None;
        assert_eq!(of(&c), Some(own.id), "no id");
        c.function = Some(Uuid::new_v4());
        assert_eq!(of(&c), Some(own.id), "an id of facts made before");
        c.primary_location.file = std::path::PathBuf::new();
        assert_eq!(of(&c), Some(longer.id), "filed nowhere: the definition the name stands for");
    }

    /// A definition made only where the name is not defined yet is a
    /// default: a header included before it, or the system, gives the
    /// value in force. It is shown as a default, and where a file's own
    /// definitions of a name are all defaults the headers' are shown
    /// after them.
    #[test]
    fn a_files_default_is_shown_as_one_beside_the_headers() {
        let conn = FunctionRecord { id: Uuid::new_v4(), file: "lib/conn.c".into(), name: "conn_name".into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: 20, line_end: 30, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] };
        let mut graph = Graph::of(vec![conn], vec![]);
        let own = "#include \"config.h\"\n#ifndef NAME_MAX_LEN\n#define NAME_MAX_LEN 64\n#endif\n#if !defined(PATH_LEN)\n/* room for the longest */\n#  define PATH_LEN 4096\n#endif\n#if ! defined HOST_LEN\n#define HOST_LEN 256\n#endif\n#ifdef PORT_MAX\n#define PORT_LIMIT PORT_MAX\n#else\n#define PORT_MAX 65535\n#endif\n#ifndef BUF_LEN\n#define BUF_LEN 512\n#endif\n#undef BUF_LEN\n#define BUF_LEN 128\n";
        for (file, text) in [("lib/config.h", "#ifndef CONFIG_H\n#define CONFIG_H\n#define NAME_MAX_LEN 1024\n#define PATH_LEN 1024\n#define BUF_LEN 2048\n#ifdef BIG\n#define PORT_MAX 1024\n#endif\n#endif\n"), ("lib/conn.c", own)] {
            for (name, def) in macro_defs(std::path::Path::new(file), text) {
                graph.macros.entry(name).or_default().push(def);
            }
        }
        let defaults: Vec<(&str, bool)> = ["NAME_MAX_LEN", "PATH_LEN", "HOST_LEN", "PORT_MAX", "PORT_LIMIT", "BUF_LEN", "CONFIG_H"].iter().flat_map(|n| graph.macros[*n].iter().filter(|d| d.file == std::path::Path::new("lib/conn.c")).map(move |d| (*n, d.default))).collect();
        assert_eq!(defaults, vec![("NAME_MAX_LEN", true), ("PATH_LEN", true), ("HOST_LEN", true), ("PORT_MAX", true), ("PORT_LIMIT", false), ("BUF_LEN", true), ("BUF_LEN", false)], "a guard of the name itself, in any of its spellings; the other branch of a test that it is defined");
        assert!(graph.macros["CONFIG_H"][0].default && !graph.macros["NAME_MAX_LEN"][0].default, "a header's own guard says nothing of what it defines");
        let source = "int conn_name(char *out, const char *in, unsigned n)\n{\n  char path[PATH_LEN];\n  if (n >= NAME_MAX_LEN || n > HOST_LEN || n > PORT_MAX)\n    return -1;\n  memcpy(out, in, n + BUF_LEN);\n  return 0;\n}\n";
        assert_eq!(
            graph.definitions_used(std::path::Path::new("lib/conn.c"), source, 12),
            vec![
                "# define PATH_LEN 4096  [lib/conn.c:7, only if not defined before]",
                "#define PATH_LEN 1024  [lib/config.h:4]",
                "#define NAME_MAX_LEN 64  [lib/conn.c:3, only if not defined before]",
                "#define NAME_MAX_LEN 1024  [lib/config.h:3]",
                "#define HOST_LEN 256  [lib/conn.c:10, only if not defined before]",
                "#define PORT_MAX 65535  [lib/conn.c:15, only if not defined before]",
                "#define PORT_MAX 1024  [lib/config.h:7]",
                "#define BUF_LEN 512  [lib/conn.c:18, only if not defined before]",
                "#define BUF_LEN 128  [lib/conn.c:21]",
            ],
            "a default first, then a header's; a name the file also defines outright is the file's alone"
        );
        // Another file is shown the header's alone, as before.
        assert_eq!(graph.definitions_used(std::path::Path::new("lib/other.c"), source, 12), vec!["#define PATH_LEN 1024  [lib/config.h:4]", "#define NAME_MAX_LEN 1024  [lib/config.h:3]", "#define PORT_MAX 1024  [lib/config.h:7]", "#define BUF_LEN 2048  [lib/config.h:5]"]);
    }
}
