//! Measurement aid: `cargo run -p ngnomes-analysis --example arms_report -- DIR [--files A,B,...] [--json OUT] [--list]`
//! reads every source of a tree and reports, for the C files given (every
//! `.c` file of the tree without `--files`), the selection statements
//! (`switch`, `if`/`else if` ladders) in which one callee is called from
//! two arms and one arm tests a struct member on the way that a sibling
//! arm does not (`ngnomes_analysis::arms`). Members are named by the
//! struct they belong to, from the types of the whole tree; callees that
//! take a format and a variable argument list, and tests of a value the
//! call is handed itself, are left out. Eight readings are counted: the
//! one listed with `--list` (an earlier `if` that leaves the block counts
//! as a test), enclosing conditions only, nothing left out, members the
//! function only reads (`R` in the list), pairs of the same call (`S`),
//! both, and the first and the fourth with the function's own parameters
//! and locals counted as members. `--json` writes a row per file and per pair, the pair's
//! selection named `switch`, `if/else` or `else-if chain`, so that any
//! set of files or kinds can be counted from the rows. No model.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ngnomes_analysis::arms::{self, FunctionArms, Options, Selection, SelectionKind, Uneven};
use ngnomes_analysis::parse::{lang_for, parse, Lang};
use ngnomes_core::scope::{ScanKind, ScanScope};

/// One reading's count over the files reported.
#[derive(Default)]
struct Tally {
    pairs: usize,
    functions: BTreeSet<(PathBuf, u32)>,
    by_kind: BTreeMap<&'static str, usize>,
}

/// A pair as `--list` prints it.
struct Listed {
    file: PathBuf,
    function: String,
    line: u32,
    head: String,
    selection_line: u32,
    arms: usize,
    kind: &'static str,
    with: Vec<String>,
    without: Vec<String>,
    pair: Uneven,
}

/// A `switch`, an `if` with an `else` (one condition), or a chain of
/// `else if` (two conditions or more).
fn kind_name(s: &Selection) -> &'static str {
    match (s.kind, s.heads.len()) {
        (SelectionKind::Switch, _) => "switch",
        (SelectionKind::Ladder, 0 | 1) => "if/else",
        _ => "else-if chain",
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(args.next().expect("usage: arms_report DIR [--files A,B,...] [--json OUT]"));
    let (mut only, mut json, mut list): (Option<BTreeSet<PathBuf>>, Option<PathBuf>, bool) = (None, None, false);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--files" => only = Some(args.next().expect("--files A,B").split(',').filter(|s| !s.is_empty()).map(PathBuf::from).collect()),
            "--json" => json = Some(PathBuf::from(args.next().expect("--json OUT"))),
            "--list" => list = true,
            other => panic!("unknown argument {other}"),
        }
    }
    let started = Instant::now();
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "arms_report".into() };
    let inventory = ngnomes_orchestrator::inventory::resolve(&scope).expect("inventory");
    // The tree's types, for naming members by their struct.
    let facts = ngnomes_analysis::extract_raw(&root, &inventory).expect("facts");
    let types = arms::MemberTypes::new(&facts.types, &facts.typedef_aliases);
    let reported = |rel: &Path| match &only {
        Some(files) => files.contains(rel),
        None => rel.extension().and_then(|e| e.to_str()) == Some("c"),
    };
    let facts_functions = facts.functions.iter().filter(|f| reported(&f.file)).count();
    let facts_secs = started.elapsed().as_secs_f64();

    // One parse per source: the formats of the whole tree, the arms of the reported files.
    let mut formats = arms::Formats::default();
    let mut read: Vec<(PathBuf, Vec<FunctionArms>)> = Vec::new();
    let mut errors = 0usize;
    for rel in &inventory.sources {
        let Some(lang) = lang_for(rel) else { continue };
        let Ok(bytes) = std::fs::read(root.join(rel)) else { continue };
        let bytes = match std::str::from_utf8(&bytes) {
            Ok(_) => bytes,
            Err(_) => String::from_utf8_lossy(&bytes).into_owned().into_bytes(),
        };
        let Some(tree) = parse(lang, &bytes) else { continue };
        formats.read(&bytes, tree.root_node());
        if reported(rel) && lang == Lang::C {
            errors += usize::from(tree.root_node().has_error());
            read.push((rel.clone(), arms::of_file(&bytes, tree.root_node())));
        }
    }
    formats.settle();
    if let Some(files) = &only {
        let found: HashSet<&PathBuf> = read.iter().map(|(f, _)| f).collect();
        for f in files.iter().filter(|f| !found.contains(f)) {
            eprintln!("not read: {}", f.display());
        }
    }

    let readings = [
        ("shown", Options::default()),
        ("enclosing only", Options { guards: false, ..Options::default() }),
        ("nothing left out", Options { handed: true, formats: true, ..Options::default() }),
        ("read-only members", Options { read_only: true, ..Options::default() }),
        ("same call", Options { same_call: true, ..Options::default() }),
        ("read-only members, same call", Options { read_only: true, same_call: true, ..Options::default() }),
        ("parameters and locals too", Options { values: true, ..Options::default() }),
        ("parameters and locals too, read-only", Options { values: true, read_only: true, ..Options::default() }),
    ];
    let mut tallies: Vec<Tally> = readings.iter().map(|_| Tally::default()).collect();
    let (mut functions, mut with_selection, mut selections, mut two_arm_pairs) = (0usize, 0usize, BTreeMap::<&str, usize>::new(), 0usize);
    let mut shown: Vec<Listed> = Vec::new();
    let mut out = json.as_ref().map(|p| std::io::BufWriter::new(std::fs::File::create(p).expect("json file")));
    let tree_name = root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    for (file, fns) in &read {
        // Per file, so that any set of files can be counted from the rows.
        let (mut file_selections, mut file_pairs) = (BTreeMap::<&str, usize>::new(), 0usize);
        for f in fns {
            functions += 1;
            with_selection += usize::from(!f.selections.is_empty());
            for s in &f.selections {
                *selections.entry(kind_name(s)).or_default() += 1;
                *file_selections.entry(kind_name(s)).or_default() += 1;
                let mut callees: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
                for (k, a) in s.arms.iter().enumerate() {
                    for site in &a.sites {
                        callees.entry(site.callee.as_str()).or_default().insert(k);
                    }
                }
                let two = callees.values().filter(|arms| arms.len() >= 2).count();
                two_arm_pairs += two;
                file_pairs += two;
                // Every reading's pairs, by (callee, member).
                let mut found: BTreeMap<(String, String), (Uneven, Vec<&str>)> = BTreeMap::new();
                for (i, (name, opts)) in readings.iter().enumerate() {
                    let us = arms::uneven(f, s, opts, &|m| types.key(m), &|c| formats.takes_format(c));
                    let callees: BTreeSet<&str> = us.iter().map(|u| u.callee.as_str()).collect();
                    tallies[i].pairs += callees.len();
                    if !callees.is_empty() {
                        tallies[i].functions.insert((file.clone(), f.line_start));
                        *tallies[i].by_kind.entry(kind_name(s)).or_default() += callees.len();
                    }
                    for u in us {
                        found.entry((u.callee.clone(), u.member.clone())).or_insert_with(|| (u.clone(), Vec::new())).1.push(name);
                    }
                }
                for ((callee, member), (u, in_readings)) in found {
                    let labels = |ks: Vec<usize>| ks.into_iter().map(|k| s.arms[k].label.clone()).collect::<Vec<_>>();
                    if let Some(out) = out.as_mut() {
                        let row = serde_json::json!({
                            "row": "pair", "tree": tree_name, "file": file, "function": f.name, "line_start": f.line_start, "line_end": f.line_end,
                            "selection": kind_name(s), "selection_line": s.line, "head": s.head, "arms": s.arms.len(), "heads": s.heads.len(),
                            "callee": callee, "member": member, "written": u.written,
                            "with": u.with.iter().map(|(k, call, test)| serde_json::json!({"arm": s.arms[*k].label, "call": call, "test": test})).collect::<Vec<_>>(),
                            "without": u.without.iter().map(|(k, call)| serde_json::json!({"arm": s.arms[*k].label, "call": call})).collect::<Vec<_>>(),
                            "readings": in_readings,
                            "takes_format": formats.takes_format(&callee),
                        });
                        writeln!(out, "{row}").expect("write json");
                    }
                    if list && in_readings.contains(&"shown") {
                        let with = labels(u.with.iter().map(|w| w.0).collect());
                        let without = labels(u.without.iter().map(|w| w.0).collect());
                        let tags = format!("{}{}", if in_readings.contains(&"read-only members") { "R" } else { "-" }, if in_readings.contains(&"same call") { "S" } else { "-" });
                        shown.push(Listed { file: file.clone(), function: f.name.clone(), line: f.line_start, head: format!("[{tags}] {}", s.head), selection_line: s.line, arms: s.arms.len(), kind: kind_name(s), with, without, pair: u });
                    }
                }
            }
        }
        if let Some(out) = out.as_mut() {
            let row = serde_json::json!({"row": "file", "tree": tree_name, "file": file, "functions": fns.len(), "with_selection": fns.iter().filter(|f| !f.selections.is_empty()).count(), "selections": file_selections, "two_arm_pairs": file_pairs});
            writeln!(out, "{row}").expect("write json");
        }
    }
    let per_k = |n: usize| if functions == 0 { 0.0 } else { n as f64 * 1000.0 / functions as f64 };
    println!(
        "{tree_name}: {} file(s) reported ({} with parse errors), {functions} function definitions read ({facts_functions} in the facts), {with_selection} with a selection; selections: {}; {two_arm_pairs} (selection, callee) pairs with the callee in two or more arms ({:.1} per thousand functions); facts {facts_secs:.1}s, all {:.1}s",
        read.len(),
        errors,
        selections.iter().map(|(k, n)| format!("{k} {n}")).collect::<Vec<_>>().join(", "),
        per_k(two_arm_pairs),
        started.elapsed().as_secs_f64()
    );
    for ((name, _), t) in readings.iter().zip(&tallies) {
        println!(
            "  uneven, {name}: {} pair(s) in {} function(s) ({:.1} pairs and {:.1} functions per thousand functions); {}",
            t.pairs,
            t.functions.len(),
            per_k(t.pairs),
            per_k(t.functions.len()),
            t.by_kind.iter().map(|(k, n)| format!("{k} {n}")).collect::<Vec<_>>().join(", ")
        );
    }
    for l in &shown {
        let u = &l.pair;
        println!(
            "  {}:{} {} | {} {} L{} ({} arms) | {} | {} ({}) tested in {} | not in {}",
            l.file.display(),
            l.line,
            l.function,
            l.kind,
            l.head,
            l.selection_line,
            l.arms,
            u.callee,
            u.member,
            u.written,
            l.with.iter().zip(&u.with).map(|(a, (_, call, test))| format!("{a} (call L{call}, test L{test})")).collect::<Vec<_>>().join(", "),
            l.without.iter().zip(&u.without).map(|(a, (_, call))| format!("{a} (call L{call})")).collect::<Vec<_>>().join(", ")
        );
    }
}
