//! Call resolution and reachability.

use std::collections::{HashMap, HashSet, VecDeque};

use ngnomes_core::domain::CallEdge;
use uuid::Uuid;

use crate::Facts;

/// Resolve callee names to definitions: a static function in the same file
/// wins, then any non-static definition, then any definition.
pub fn resolve_calls(facts: &mut Facts) {
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, f) in facts.functions.iter().enumerate() {
        by_name.entry(f.name.as_str()).or_default().push(i);
    }
    let mut edges = Vec::new();
    for (i, f) in facts.functions.iter().enumerate() {
        let mut counts: HashMap<&str, u32> = HashMap::new();
        for c in &f.calls {
            *counts.entry(c.as_str()).or_insert(0) += 1;
        }
        for c in &f.calls {
            let candidates = by_name.get(c.as_str());
            let target = candidates.and_then(|cands| {
                cands
                    .iter()
                    .copied()
                    .find(|&j| j != i && facts.functions[j].file == f.file)
                    .or_else(|| cands.iter().copied().find(|&j| !facts.functions[j].is_static))
                    .or_else(|| cands.iter().copied().find(|&j| j != i))
                    .or_else(|| cands.first().copied())
            });
            edges.push(CallEdge { from: f.id, to: target.map(|j| facts.functions[j].id), callee: c.clone(), sites: counts[c.as_str()] });
        }
    }
    facts.call_edges = edges;
}

/// BFS from entry points over resolved edges.
pub fn mark_reachability(facts: &mut Facts) {
    let index: HashMap<Uuid, usize> = facts.functions.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
    let mut adj: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for e in &facts.call_edges {
        if let Some(to) = e.to {
            adj.entry(e.from).or_default().push(to);
        }
    }
    let mut depth: HashMap<Uuid, u32> = HashMap::new();
    let mut queue = VecDeque::new();
    for f in &facts.functions {
        if f.entry.is_some() {
            depth.insert(f.id, 0);
            queue.push_back(f.id);
        }
    }
    let mut seen: HashSet<Uuid> = depth.keys().copied().collect();
    while let Some(id) = queue.pop_front() {
        let d = depth[&id];
        if let Some(next) = adj.get(&id) {
            for &n in next {
                if seen.insert(n) {
                    depth.insert(n, d + 1);
                    queue.push_back(n);
                }
            }
        }
    }
    for (id, d) in depth {
        if let Some(&i) = index.get(&id) {
            facts.functions[i].reachable = true;
            facts.functions[i].call_depth = Some(d);
        }
    }
}
