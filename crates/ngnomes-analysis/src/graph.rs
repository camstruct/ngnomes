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
    let index: HashMap<Uuid, usize> = facts.functions.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
    for (alias, id) in &facts.name_aliases {
        if let Some(&i) = index.get(id) {
            by_name.entry(alias.as_str()).or_default().push(i);
        }
    }
    let mut edges = Vec::new();
    let mut seen_pairs: HashSet<(Uuid, Uuid)> = HashSet::new();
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
            let Some(j) = target else {
                edges.push(CallEdge { from: f.id, to: None, callee: c.clone(), sites: counts[c.as_str()], indirect: false });
                continue;
            };
            // A file that defines the callee once per branch of a
            // conditional (the implementation, and a stub for the build
            // without it) defines one function: the call reaches
            // whichever was built, so it reaches each.
            let file = &facts.functions[j].file;
            let alternatives = candidates.into_iter().flatten().copied().filter(|&k| k == j || (k != i && facts.functions[k].name == facts.functions[j].name && &facts.functions[k].file == file));
            for k in alternatives {
                let t = facts.functions[k].id;
                if seen_pairs.insert((f.id, t)) {
                    edges.push(CallEdge { from: f.id, to: Some(t), callee: c.clone(), sites: counts[c.as_str()], indirect: false });
                }
            }
        }
    }
    let (indirect, kept_refs) = indirect_edges(facts, &by_name, &seen_pairs);
    edges.extend(indirect);
    facts.refs = kept_refs;
    facts.call_edges = edges;
}

/// Edges for address-taken functions: a function named outside a call
/// position, directly (`cb = handler`) or through a file-scope table
/// (`static const struct enc e = { scanProlog, scanContent }` referenced
/// as `&e`), may be called through the pointer, so it stays reachable from
/// whoever takes the address. Tables that reference other tables are
/// followed. The references that resolved are kept in `facts.refs`; the
/// rest are dropped.
fn indirect_edges(facts: &Facts, by_name: &HashMap<&str, Vec<usize>>, seen_pairs: &HashSet<(Uuid, Uuid)>) -> (Vec<CallEdge>, HashMap<Uuid, Vec<String>>) {
    // Each table's functions, transitively through other tables.
    let mut tables_by_name: HashMap<&str, Vec<&(std::path::PathBuf, String)>> = HashMap::new();
    for key in facts.tables.keys() {
        tables_by_name.entry(key.1.as_str()).or_default().push(key);
    }
    let mut table_funcs: HashMap<&(std::path::PathBuf, String), Vec<usize>> = HashMap::new();
    for (key, idents) in &facts.tables {
        let mut out = Vec::new();
        let mut seen: HashSet<&(std::path::PathBuf, String)> = HashSet::from([key]);
        let mut queue: Vec<&(std::path::PathBuf, String)> = vec![key];
        while let Some(k) = queue.pop() {
            let Some(ids) = facts.tables.get(k) else { continue };
            for id in ids {
                if let Some(cands) = by_name.get(id.as_str()) {
                    // A static definition in the table's file wins.
                    let j = cands.iter().copied().find(|&j| facts.functions[j].file == k.0).or_else(|| cands.first().copied());
                    if let Some(j) = j {
                        if !out.contains(&j) {
                            out.push(j);
                        }
                    }
                } else if let Some(ts) = tables_by_name.get(id.as_str()) {
                    for t in ts {
                        if seen.insert(t) {
                            queue.push(t);
                        }
                    }
                }
            }
        }
        let _ = idents;
        table_funcs.insert(key, out);
    }

    let mut edges = Vec::new();
    let mut kept_refs: HashMap<Uuid, Vec<String>> = HashMap::new();
    for (i, f) in facts.functions.iter().enumerate() {
        let Some(refs) = facts.refs.get(&f.id) else { continue };
        let mut targets: Vec<(usize, String)> = Vec::new();
        for r in refs {
            if let Some(cands) = by_name.get(r.as_str()) {
                let j = cands
                    .iter()
                    .copied()
                    .find(|&j| j != i && facts.functions[j].file == f.file)
                    .or_else(|| cands.iter().copied().find(|&j| !facts.functions[j].is_static))
                    .or_else(|| cands.iter().copied().find(|&j| j != i));
                if let Some(j) = j {
                    targets.push((j, r.clone()));
                    kept_refs.entry(f.id).or_default().push(r.clone());
                }
            } else if let Some(ts) = tables_by_name.get(r.as_str()) {
                let t = ts.iter().find(|t| t.0 == f.file).or_else(|| ts.first());
                if let Some(t) = t {
                    if let Some(fs) = table_funcs.get(t) {
                        for &j in fs {
                            targets.push((j, facts.functions[j].name.clone()));
                        }
                        kept_refs.entry(f.id).or_default().push(r.clone());
                    }
                }
            }
        }
        let direct: HashSet<&str> = f.calls.iter().map(String::as_str).collect();
        let mut seen: HashSet<usize> = HashSet::new();
        for (j, callee) in targets {
            if j == i || direct.contains(callee.as_str()) || !seen.insert(j) || seen_pairs.contains(&(f.id, facts.functions[j].id)) {
                continue;
            }
            edges.push(CallEdge { from: f.id, to: Some(facts.functions[j].id), callee, sites: 1, indirect: true });
        }
    }
    (edges, kept_refs)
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

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{EntryKind, FunctionRecord};
    use std::path::PathBuf;

    fn func(file: &str, name: &str, calls: &[&str], entry: bool) -> FunctionRecord {
        FunctionRecord {
            id: Uuid::new_v4(),
            file: PathBuf::from(file),
            name: name.into(),
            signature: String::new(),
            params: vec![],
            return_type: String::new(),
            line_start: 1,
            line_end: 2,
            body_hash: String::new(),
            is_static: false,
            calls: calls.iter().map(|s| s.to_string()).collect(),
            entry: entry.then_some(EntryKind::PublicApi),
            reachable: false,
            call_depth: None,
            compiled: None,
            excluded: false,
            touches: vec![],
        }
    }

    /// clang's expanded names reach the tree-sitter records through the
    /// aliases, in calls and in tables alike; duplicate pairs collapse.
    #[test]
    fn aliases_resolve_expanded_names_and_tables_give_indirect_edges() {
        let mut facts = Facts::default();
        let run = func("lib/tok.c", "tok_run", &[], true);
        let lt = func("lib/tok_impl.c", "scanLt", &["scanEnd", "normal_scanEnd"], false);
        let end = func("lib/tok_impl.c", "scanEnd", &[], false);
        let (run_id, lt_id, end_id) = (run.id, lt.id, end.id);
        facts.functions.extend([run, lt, end]);
        facts.name_aliases.insert("normal_scanLt".into(), lt_id);
        facts.name_aliases.insert("normal_scanEnd".into(), end_id);
        facts.tables.insert((PathBuf::from("lib/tok.c"), "normal_table".into()), vec!["normal_scanLt".into()]);
        facts.tables.insert((PathBuf::from("lib/tok.c"), "tables".into()), vec!["normal_table".into()]);
        facts.refs.insert(run_id, vec!["tables".into(), "nothing_known".into()]);

        resolve_calls(&mut facts);
        mark_reachability(&mut facts);

        let edges: Vec<(Uuid, Option<Uuid>, bool)> = facts.call_edges.iter().map(|e| (e.from, e.to, e.indirect)).collect();
        assert_eq!(edges, vec![(lt_id, Some(end_id), false), (run_id, Some(lt_id), true)], "one direct edge (the alias duplicate collapsed), one indirect through two tables");
        assert_eq!(facts.refs.get(&run_id).cloned().unwrap_or_default(), vec!["tables"], "unknown references are dropped");
        let depth = |id| facts.functions.iter().find(|f| f.id == id).unwrap().call_depth;
        assert_eq!((depth(run_id), depth(lt_id), depth(end_id)), (Some(0), Some(1), Some(2)));
    }
}
