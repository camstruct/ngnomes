//! Everything Layer 2 left in the store, indexed for Layer 3.

use std::collections::{HashMap, HashSet, VecDeque};

use ngnomes_analysis::Facts;
use ngnomes_core::domain::{AnalysisUnit, CallEdge, FunctionRecord, FunctionUnit, RiskLevel, SharedObject, Subsystem, TypeRecord};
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
}

impl Graph {
    pub fn load(ctx: &LayerContext) -> Result<Self> {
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
        let units = ctx.store.function_units(ctx.scan)?.into_iter().map(|u| (u.function, u)).collect();
        let briefings = ctx.store.units(ctx.scan)?.into_iter().map(|u| (u.location.file.clone(), u)).collect();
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
        })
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
