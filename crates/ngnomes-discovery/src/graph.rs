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
    /// What callers say they assume of a function, by its name:
    /// `(caller, assumption)`, from Layer 2's annotations of the callers.
    pub assumed: HashMap<String, Vec<(String, String)>>,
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
            assumed,
        })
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

    /// The roles of the functions `f` calls, one line each, in call order.
    pub fn callee_roles(&self, f: &FunctionRecord) -> Vec<String> {
        f.calls.iter().filter_map(|c| self.roles.get(c)).flatten().map(ApiRole::describe).collect()
    }

    pub fn get(&self, id: Uuid) -> Option<&FunctionRecord> {
        self.by_id.get(&id).map(|&i| &self.functions[i])
    }

    pub fn find(&self, name: &str) -> Option<&FunctionRecord> {
        self.by_name.get(name).and_then(|v| v.first()).map(|&i| &self.functions[i])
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
            typedef_aliases: Default::default(),
            problems: vec![],
            files_parsed: 0,
            recovered_functions: 0,
            declarations: Default::default(),
            refs: Default::default(),
            tables: Default::default(),
            name_aliases: Default::default(),
        }
    }
}
