//! Everything Layer 2 left in the store, indexed for Layer 3.

use std::collections::{HashMap, HashSet, VecDeque};

use ngnomes_analysis::Facts;
use ngnomes_analysis::flows::FieldFlows;
use ngnomes_core::domain::{AnalysisUnit, ApiRole, CallEdge, FunctionRecord, FunctionUnit, RiskLevel, RoleKind, SharedObject, Subsystem, TypeRecord};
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

/// One `#define`, with its continuation lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroDef {
    pub file: std::path::PathBuf,
    pub line: u32,
    pub text: String,
}

/// Function-like and object-like macro definitions in `text`.
pub fn macro_defs(file: &std::path::Path, text: &str) -> Vec<(String, MacroDef)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i].trim_start();
        let name = l
            .strip_prefix('#')
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix("define"))
            .filter(|r| r.starts_with(char::is_whitespace))
            .map(str::trim_start)
            .map(|r| r.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("").to_string())
            .filter(|n| !n.is_empty());
        if let Some(name) = name {
            let mut end = i;
            while end + 1 < lines.len() && lines[end].trim_end().ends_with('\\') && end - i < 12 {
                end += 1;
            }
            out.push((name, MacroDef { file: file.to_path_buf(), line: i as u32 + 1, text: lines[i..=end].join("\n") }));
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
        Self { functions, by_id, by_name, call_edges, callers, callees, units: HashMap::new(), briefings: HashMap::new(), objects: Vec::new(), subsystems: Vec::new(), types: Vec::new(), macros: HashMap::new(), threaded: false, roles: HashMap::new(), flows, handed, assumed: HashMap::new(), type_names: Default::default() }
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
            for rel in &inv.sources {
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
    /// build stands for the name, and among those the longest, since a
    /// stub is short; the first of equals.
    pub fn find(&self, name: &str) -> Option<&FunctionRecord> {
        self.named(name).into_iter().next()
    }

    /// Every definition of a name, the one that stands for it first.
    pub fn named(&self, name: &str) -> Vec<&FunctionRecord> {
        let mut all: Vec<&FunctionRecord> = self.by_name.get(name).into_iter().flatten().map(|&i| &self.functions[i]).collect();
        all.sort_by_key(|f| (f.excluded, std::cmp::Reverse(f.line_end.saturating_sub(f.line_start))));
        all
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
            problems: vec![],
            files_parsed: 0,
            recovered_functions: 0,
            declarations: Default::default(),
            refs: Default::default(),
            tables: Default::default(),
            chains: Default::default(),
            name_aliases: Default::default(),
        }
    }
}
