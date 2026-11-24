//! Call resolution and reachability.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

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
            for k in alternatives(facts, candidates.map(Vec::as_slice).unwrap_or_default(), j, Some(i)) {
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

/// The definition `j` a use of its name resolved to, and every other
/// definition of that name in its file. A file that defines a function
/// once per branch of a conditional (the implementation, and a stub for
/// the build without it) defines one function: a call reaches whichever
/// was built, and so does a pointer to it, so a use reaches each. `user`
/// is the function that uses the name, which is no alternative of itself.
fn alternatives<'a>(facts: &'a Facts, candidates: &'a [usize], j: usize, user: Option<usize>) -> impl Iterator<Item = usize> + 'a {
    let (name, file) = (&facts.functions[j].name, &facts.functions[j].file);
    candidates.iter().copied().filter(move |&k| k == j || (Some(k) != user && &facts.functions[k].name == name && &facts.functions[k].file == file))
}

/// A file-scope table: the file that defines it and its name.
type Table = (PathBuf, String);

/// Edges for address-taken functions: a function named outside a call
/// position, directly (`cb = handler`) or through a file-scope table
/// (`static const struct enc e = { scanProlog, scanContent }` referenced
/// as `&e`), may be called through the pointer, so it stays reachable from
/// whoever takes the address. Tables that reference other tables are
/// followed. A name that its file defines once per build configuration
/// is each of those definitions, as it is for a call. The references
/// that resolved are kept in `facts.refs`; the rest are dropped.
fn indirect_edges(facts: &Facts, by_name: &HashMap<&str, Vec<usize>>, seen_pairs: &HashSet<(Uuid, Uuid)>) -> (Vec<CallEdge>, HashMap<Uuid, Vec<String>>) {
    let mut tables_by_name: HashMap<&str, Vec<&Table>> = HashMap::new();
    for key in facts.tables.keys() {
        tables_by_name.entry(key.1.as_str()).or_default().push(key);
    }
    // Files that each define a table of one name (one per backend) are
    // taken in path order, as definitions of a function are: in the
    // order of a map, a reference from a third file went to a different
    // backend each time the facts were made.
    for tables in tables_by_name.values_mut() {
        tables.sort();
    }
    // Each table's functions, by the file whose copy of it is used.
    let mut table_funcs: HashMap<(&Table, &Path), Vec<usize>> = HashMap::new();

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
                    targets.extend(alternatives(facts, cands, j, Some(i)).map(|k| (k, r.clone())));
                    kept_refs.entry(f.id).or_default().push(r.clone());
                }
            } else if let Some(ts) = tables_by_name.get(r.as_str()) {
                let t = ts.iter().find(|t| t.0 == f.file).or_else(|| ts.first());
                if let Some(&t) = t {
                    let unit = copy_in(&t.0, &f.file);
                    let fs = table_funcs.entry((t, unit)).or_insert_with(|| table_members(facts, by_name, &tables_by_name, t, unit));
                    for &j in fs.iter() {
                        targets.push((j, facts.functions[j].name.clone()));
                    }
                    kept_refs.entry(f.id).or_default().push(r.clone());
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

/// The file whose copy of a table a use in `user` means. A table a
/// header defines is a copy in every file that includes the header, each
/// naming that file's own functions; any other table is its file's.
fn copy_in<'a>(table: &'a Path, user: &'a Path) -> &'a Path {
    if ngnomes_core::scope::is_header(table) {
        user
    } else {
        table
    }
}

/// The functions a table holds, transitively through the tables it
/// names, in the copy of it that `unit` has. A member is resolved as a
/// call is: a definition in the table's own file, then one in the file
/// whose copy this is, then a definition that is not static, then any.
/// A static function of another file is not what a table names while
/// some other definition can be.
fn table_members<'a>(facts: &'a Facts, by_name: &HashMap<&str, Vec<usize>>, tables_by_name: &HashMap<&str, Vec<&'a Table>>, key: &'a Table, unit: &'a Path) -> Vec<usize> {
    let mut out = Vec::new();
    let mut seen: HashSet<(&Table, &Path)> = HashSet::from([(key, unit)]);
    let mut queue: Vec<(&Table, &Path)> = vec![(key, unit)];
    while let Some((k, at)) = queue.pop() {
        let Some(ids) = facts.tables.get(k) else { continue };
        for id in ids {
            if let Some(cands) = by_name.get(id.as_str()) {
                let in_file = |file: &Path| cands.iter().copied().find(|&j| facts.functions[j].file == file);
                let j = in_file(&k.0).or_else(|| in_file(at)).or_else(|| cands.iter().copied().find(|&j| !facts.functions[j].is_static)).or_else(|| cands.first().copied());
                for j in j.into_iter().flat_map(|j| alternatives(facts, cands, j, None)) {
                    if !out.contains(&j) {
                        out.push(j);
                    }
                }
            } else if let Some(ts) = tables_by_name.get(id.as_str()) {
                for &t in ts {
                    let next = (t, copy_in(&t.0, at));
                    if seen.insert(next) {
                        queue.push(next);
                    }
                }
            }
        }
    }
    out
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
    use std::path::{Path, PathBuf};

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
            arm_differences: vec![],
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

    /// A pointer to a function its file defines once per branch of a
    /// conditional reaches every one of those definitions, as a call does:
    /// whichever the build compiles is reached through the table that
    /// holds its address, and through a variable it is stored in. A static
    /// function of that name in another file is another function.
    #[test]
    fn an_address_taken_reaches_every_definition_its_file_has() {
        let text = "struct ctx { int n; };\nstruct handler { int (*run)(struct ctx *c); };\n#ifdef NO_FEATURE\nstatic int feature_run(struct ctx *c)\n{\n  (void)c;\n  return -1;\n}\n#else\nstatic int feature_run(struct ctx *c)\n{\n  c->n++;\n  return c->n;\n}\n#endif\nstatic const struct handler feature = { feature_run };\nconst struct handler *lookup(void) { return &feature; }\nvoid install(struct handler *h) { h->run = feature_run; }\nint api_direct(struct ctx *c) { return feature_run(c); }\n";
        let other = "static int feature_run(void *p) { return p != 0; }\nint other_api(void *p) { return feature_run(p); }\n";
        let mut facts = crate::extract::extract_texts(&[(PathBuf::from("lib/feat.c"), text.as_bytes().to_vec()), (PathBuf::from("lib/other.c"), other.as_bytes().to_vec())]);
        for f in facts.functions.iter_mut().filter(|f| f.name == "lookup" || f.name == "install") {
            f.entry = Some(EntryKind::PublicApi);
        }
        resolve_calls(&mut facts);
        mark_reachability(&mut facts);
        let at = |file: &str, name: &str, line: u32| facts.functions.iter().find(|f| f.file == Path::new(file) && f.name == name && f.line_start == line).unwrap_or_else(|| panic!("{name}@{line}: {:?}", facts.functions.iter().map(|f| (&f.name, f.line_start)).collect::<Vec<_>>()));
        let (stub, real, elsewhere) = (at("lib/feat.c", "feature_run", 4).id, at("lib/feat.c", "feature_run", 10).id, at("lib/other.c", "feature_run", 1).id);
        let reaches = |from: &str| -> Vec<(Uuid, bool)> {
            let from = facts.functions.iter().find(|f| f.name == from).unwrap().id;
            let mut to: Vec<(Uuid, bool)> = facts.call_edges.iter().filter(|e| e.from == from).filter_map(|e| e.to.map(|t| (t, e.indirect))).collect();
            to.sort();
            to
        };
        let both = |indirect: bool| {
            let mut v = vec![(stub, indirect), (real, indirect)];
            v.sort();
            v
        };
        assert_eq!(reaches("lookup"), both(true), "through the table");
        assert_eq!(reaches("install"), both(true), "through a pointer stored");
        assert_eq!(reaches("api_direct"), both(false), "through a call");
        assert_eq!(reaches("other_api"), vec![(elsewhere, false)]);
        assert!(at("lib/feat.c", "feature_run", 10).reachable, "the implementation is reached from the entry points that only take its address");
    }

    /// A table's members are resolved as calls are. A table a header
    /// defines is a copy in each file that includes it, and each copy
    /// names that file's static function; a table that names a function
    /// another file defines means the one that is not static, never an
    /// unrelated file's static function of that name. Through a table
    /// named by another, the same holds.
    #[test]
    fn a_table_names_the_function_its_file_can_see() {
        let ops_h = "struct ops { int (*open)(void); };\nstatic int foo_open(void);\nstatic const struct ops my_ops = { foo_open };\nstatic const struct ops *all_ops[] = { &my_ops };\n";
        let a_c = "#include \"ops.h\"\nstatic int foo_open(void) { return 1; }\nconst struct ops *a_ops(void) { return &my_ops; }\n";
        let b_c = "#include \"ops.h\"\nstatic int foo_open(void) { return 2; }\nconst struct ops *b_ops(void) { return &my_ops; }\nconst struct ops **b_all(void) { return all_ops; }\n";
        let z_c = "int foo_open(void) { return 3; }\n";
        let x_c = "struct ops { int (*open)(void); };\nint handler(void);\nstatic const struct ops tbl = { handler };\nconst struct ops *x_ops(void) { return &tbl; }\n";
        let y_c = "int handler(void) { return 7; }\n";
        let w_c = "static int handler(void) { return 0; }\nint w_user(void) { return handler(); }\n";
        let files: Vec<(PathBuf, Vec<u8>)> = [("lib/a.c", a_c), ("lib/b.c", b_c), ("lib/ops.h", ops_h), ("lib/z.c", z_c), ("lib/w.c", w_c), ("lib/x.c", x_c), ("lib/y.c", y_c)].iter().map(|(p, t)| (PathBuf::from(p), t.as_bytes().to_vec())).collect();
        let mut facts = crate::extract::extract_texts(&files);
        resolve_calls(&mut facts);
        let at = |file: &str, name: &str| facts.functions.iter().find(|f| f.file == Path::new(file) && f.name == name).map(|f| f.id).unwrap_or_else(|| panic!("{file}:{name}"));
        let reaches = |file: &str, name: &str| -> Vec<Uuid> { facts.call_edges.iter().filter(|e| e.from == at(file, name)).filter_map(|e| e.to).collect() };
        assert_eq!(reaches("lib/a.c", "a_ops"), vec![at("lib/a.c", "foo_open")]);
        assert_eq!(reaches("lib/b.c", "b_ops"), vec![at("lib/b.c", "foo_open")], "b.c's copy of the header's table names b.c's own function");
        assert_eq!(reaches("lib/b.c", "b_all"), vec![at("lib/b.c", "foo_open")], "and so does the copy reached through another table of the header");
        assert_eq!(reaches("lib/x.c", "x_ops"), vec![at("lib/y.c", "handler")], "the function the table's file declares and another file defines");
        assert_eq!(reaches("lib/w.c", "w_user"), vec![at("lib/w.c", "handler")]);
    }

    /// A table that several files define (one per backend), referred to
    /// from a third file, is the one of the first file in path order: the
    /// same facts every time they are made, whatever order a map holds
    /// the tables in.
    #[test]
    fn a_table_several_files_define_is_taken_in_path_order() {
        for _ in 0..16 {
            let mut facts = Facts::default();
            let user = func("lib/kdf.c", "enc_name", &[], true);
            let (first, second) = (func("lib/a/aes.c", "aes_encrypt", &[], false), func("lib/b/aes.c", "aes_encrypt", &[], false));
            let (user_id, first_id) = (user.id, first.id);
            facts.functions.extend([user, first, second]);
            for file in ["lib/b/aes.c", "lib/a/aes.c"] {
                facts.tables.insert((PathBuf::from(file), "enc_aes".into()), vec!["aes_encrypt".into()]);
            }
            facts.refs.insert(user_id, vec!["enc_aes".into()]);
            resolve_calls(&mut facts);
            assert_eq!(facts.call_edges.iter().filter(|e| e.from == user_id).map(|e| e.to).collect::<Vec<_>>(), vec![Some(first_id)]);
        }
    }
}
