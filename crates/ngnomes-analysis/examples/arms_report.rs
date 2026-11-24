//! Measurement aid: `cargo run --release -p ngnomes-analysis --example arms_report -- DIR [--files A,B,...] [--json OUT] [--list] [--values]`
//! runs the facts pass over a tree (the inventory resolved as a full scan,
//! `extract_raw` then `finalize`) and counts the arm differences the facts
//! record with each function (`FunctionRecord::arm_differences`): a call
//! one arm of a `switch` or an `else if` chain makes under a test of a
//! struct member and a sibling arm makes without one. It counts them over
//! every `.c` file of the tree, and over the files given with `--files` (a
//! scan set's files). Beside the facts' reading it counts, from what
//! extraction read before `finalize` drops it, the same reading before its
//! two noise rules (a test through a local copy of a member is a test of
//! the member; a function-like macro that calls nothing is no action) and
//! without each of them, and with `--values` the reading that also counts
//! the function's own parameters and locals. Definitions the grammar lost and the pass read
//! again on their own are counted apart. A pair is a (selection, callee).
//! `--list` prints each difference the facts record in the files given
//! (every `.c` file without `--files`), marked `+` where the noise rules
//! made it, and each one the rules took away, marked `-`. `--json` writes
//! a row per file and per difference of the whole tree. No model.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ngnomes_analysis::arms::{self, Options};
use ngnomes_core::domain::{ArmCall, ArmDifference, FunctionRecord};
use ngnomes_core::scope::{ScanKind, ScanScope};
use uuid::Uuid;

/// A difference as counted: the function it is in and the difference.
type Found<'a> = (&'a FunctionRecord, &'a ArmDifference);
/// The files a count is over, by name.
type Scope = (String, Box<dyn Fn(&Path) -> bool>);

/// Pairs (selection, callee), functions, and differences (selection, callee, member).
fn count(found: &[Found]) -> (usize, usize, usize) {
    let pairs: BTreeSet<(&Path, u32, u32, &str)> = found.iter().map(|(f, d)| (f.file.as_path(), f.line_start, d.selection_line, d.callee.as_str())).collect();
    let functions: BTreeSet<(&Path, u32)> = found.iter().map(|(f, _)| (f.file.as_path(), f.line_start)).collect();
    (pairs.len(), functions.len(), found.len())
}

/// What tells one difference from another across readings.
fn identity(f: &FunctionRecord, d: &ArmDifference) -> (PathBuf, u32, u32, String, String) {
    (f.file.clone(), f.line_start, d.selection_line, d.callee.clone(), d.member())
}

/// What a reading has that `base` does not, and what `base` has that it does not.
fn changed<'a>(now: &[Found<'a>], base: &[Found<'a>]) -> (Vec<Found<'a>>, Vec<Found<'a>>) {
    let now_ids: HashSet<_> = now.iter().map(|(f, d)| identity(f, d)).collect();
    let base_ids: HashSet<_> = base.iter().map(|(f, d)| identity(f, d)).collect();
    let added = now.iter().copied().filter(|(f, d)| !base_ids.contains(&identity(f, d))).collect();
    let taken = base.iter().copied().filter(|(f, d)| !now_ids.contains(&identity(f, d))).collect();
    (added, taken)
}

fn arms_text(arms: &[ArmCall]) -> String {
    arms.iter().map(|a| format!("{} (call L{}{})", a.arm, a.call_line, a.test_line.map(|t| format!(", test L{t}")).unwrap_or_default())).collect::<Vec<_>>().join(", ")
}

fn main() {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(args.next().expect("usage: arms_report DIR [--files A,B,...] [--json OUT] [--list] [--values]"));
    let (mut only, mut json, mut list, mut values): (Option<BTreeSet<PathBuf>>, Option<PathBuf>, bool, bool) = (None, None, false, false);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--files" => only = Some(args.next().expect("--files A,B").split(',').filter(|s| !s.is_empty()).map(PathBuf::from).collect()),
            "--json" => json = Some(PathBuf::from(args.next().expect("--json OUT"))),
            "--list" => list = true,
            "--values" => values = true,
            other => panic!("unknown argument {other}"),
        }
    }
    let started = Instant::now();
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "arms_report".into() };
    let inventory = ngnomes_orchestrator::inventory::resolve(&scope).expect("inventory");
    let mut facts = ngnomes_analysis::extract_raw(&root, &inventory).expect("facts");
    let extract_secs = started.elapsed().as_secs_f64();

    // The other readings, from what extraction read; `finalize` records
    // the facts' own and drops what was read.
    let mut callees = facts.callees.clone();
    callees.settle();
    let types = arms::MemberTypes::new(&facts.types, &facts.typedef_aliases);
    let mut readings: Vec<(&str, Options)> = vec![
        ("facts, recomputed", Options::default()),
        ("before the noise rules", Options { copies: false, inert: false, ..Options::default() }),
        ("without the copy rule", Options { copies: false, ..Options::default() }),
        ("without the macro rule", Options { inert: false, ..Options::default() }),
    ];
    if values {
        readings.push(("parameters and locals too", Options { values: true, ..Options::default() }));
    }
    let computed: Vec<HashMap<Uuid, Vec<ArmDifference>>> = readings.iter().map(|(_, opts)| facts.arms.iter().map(|(id, a)| (*id, arms::differences(a, &types, &callees, opts))).collect()).collect();
    let recovered: HashSet<Uuid> = facts.arms.iter().filter(|(_, a)| a.recovered).map(|(id, _)| *id).collect();
    let read = facts.arms.len();
    let finalize_started = Instant::now();
    ngnomes_analysis::finalize(&mut facts, &inventory, &ngnomes_analysis::FactsOptions::default());
    let finalize_secs = finalize_started.elapsed().as_secs_f64();

    // What the facts record is what the reading computes.
    let mismatched = facts.functions.iter().filter(|f| computed[0].get(&f.id).map(Vec::as_slice).unwrap_or_default() != f.arm_differences.as_slice()).count();
    let tree_name = root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    println!(
        "{tree_name}: {} function(s) in the facts ({} recovered by the fallback); {read} definition(s) kept for their dispatches; extract {extract_secs:.1}s, finalize {finalize_secs:.1}s, all {:.1}s; {mismatched} function(s) whose recorded differences are not the reading's",
        facts.functions.len(),
        facts.recovered_functions,
        started.elapsed().as_secs_f64()
    );
    if let Some(files) = &only {
        let found: HashSet<&Path> = facts.functions.iter().map(|f| f.file.as_path()).collect();
        for f in files.iter().filter(|f| !found.contains(f.as_path())) {
            eprintln!("no function read in {}", f.display());
        }
    }
    let c_file = |rel: &Path| rel.extension().and_then(|e| e.to_str()) == Some("c");
    let mut scopes: Vec<Scope> = vec![("every .c file".into(), Box::new(c_file))];
    if let Some(files) = only.clone() {
        scopes.push((format!("the {} file(s) given", files.len()), Box::new(move |rel: &Path| files.contains(rel))));
    }
    for (k, (scope_name, in_scope)) in scopes.iter().enumerate() {
        let functions: Vec<&FunctionRecord> = facts.functions.iter().filter(|f| in_scope(&f.file)).collect();
        let per_k = |n: usize| if functions.is_empty() { 0.0 } else { n as f64 * 1000.0 / functions.len() as f64 };
        let files: BTreeSet<&Path> = functions.iter().map(|f| f.file.as_path()).collect();
        println!("  over {scope_name}: {} file(s), {} function(s)", files.len(), functions.len());
        let recorded: Vec<Found> = functions.iter().flat_map(|f| f.arm_differences.iter().map(move |d| (*f, d))).collect();
        let line = |name: &str, found: &[Found]| {
            let (pairs, fns, rows) = count(found);
            let lost: Vec<Found> = found.iter().copied().filter(|(f, _)| recovered.contains(&f.id)).collect();
            let (lost_pairs, lost_fns, _) = count(&lost);
            println!("    {name}: {pairs} pair(s) in {fns} function(s) ({:.1} pairs and {:.1} functions per thousand functions), {rows} (callee, member) difference(s); in recovered definitions {lost_pairs} pair(s) in {lost_fns} function(s)", per_k(pairs), per_k(fns));
        };
        line("recorded by the facts", &recorded);
        let mut others: Vec<Vec<Found>> = Vec::new();
        for ((name, _), map) in readings.iter().zip(&computed).skip(1) {
            let found: Vec<Found> = functions.iter().flat_map(|f| map.get(&f.id).into_iter().flatten().map(move |d| (*f, d))).collect();
            line(name, &found);
            others.push(found);
        }
        // What the noise rules changed: both, against the reading without
        // either, and each against the facts without it.
        for (name, base) in [("the noise rules", &others[0]), ("the copy rule", &others[1]), ("the macro rule", &others[2])] {
            let (added, taken) = changed(&recorded, base);
            let (ap, af, ar) = count(&added);
            let (tp, tf, tr) = count(&taken);
            println!("    {name} added {ar} difference(s) ({ap} pair(s) in {af} function(s)) and took away {tr} ({tp} pair(s) in {tf} function(s))");
        }
        let before: &[Found] = &others[0];
        let before_ids: HashSet<_> = before.iter().map(|(f, d)| identity(f, d)).collect();
        let taken: Vec<Found> = changed(&recorded, before).1;
        // The list is of the files given, or of the whole tree without them.
        if list && k + 1 == scopes.len() {
            let mut shown: Vec<(char, Found)> = recorded.iter().map(|x| (if before_ids.contains(&identity(x.0, x.1)) { ' ' } else { '+' }, *x)).collect();
            shown.extend(taken.iter().map(|x| ('-', *x)));
            shown.sort_by(|a, b| (a.1 .0.file.as_path(), a.1 .0.line_start, a.1 .1.selection_line, &a.1 .1.callee, a.1 .1.member()).cmp(&(b.1 .0.file.as_path(), b.1 .0.line_start, b.1 .1.selection_line, &b.1 .1.callee, b.1 .1.member())));
            for (mark, (f, d)) in shown {
                println!(
                    "    {mark} {}:{} {}{} | selection L{} | {} | {} ({}{}) tested in {} | not in {}",
                    f.file.display(),
                    f.line_start,
                    f.name,
                    if recovered.contains(&f.id) { " [recovered]" } else { "" },
                    d.selection_line,
                    d.callee,
                    d.member(),
                    d.written,
                    d.through.as_ref().map(|l| format!(", through {l}")).unwrap_or_default(),
                    arms_text(&d.with),
                    arms_text(&d.without)
                );
            }
        }
    }
    if let Some(path) = json {
        let mut out = std::io::BufWriter::new(std::fs::File::create(path).expect("json file"));
        let mut per_file: BTreeMap<&Path, usize> = BTreeMap::new();
        for f in &facts.functions {
            *per_file.entry(f.file.as_path()).or_default() += 1;
        }
        for (file, n) in per_file {
            writeln!(out, "{}", serde_json::json!({"row": "file", "tree": tree_name, "file": file, "functions": n})).expect("write json");
        }
        let all: Vec<&FunctionRecord> = facts.functions.iter().collect();
        let mut rows: Vec<(&str, Vec<Found>)> = vec![("facts", all.iter().flat_map(|f| f.arm_differences.iter().map(move |d| (*f, d))).collect())];
        for ((name, _), map) in readings.iter().zip(&computed).skip(1) {
            rows.push((name, all.iter().flat_map(|f| map.get(&f.id).into_iter().flatten().map(move |d| (*f, d))).collect()));
        }
        for (reading, found) in rows {
            for (f, d) in found {
                let row = serde_json::json!({
                    "row": "difference", "reading": reading, "tree": tree_name, "file": f.file, "function": f.name, "line_start": f.line_start, "line_end": f.line_end,
                    "recovered": recovered.contains(&f.id), "selection_line": d.selection_line, "callee": d.callee, "type_name": d.type_name, "field": d.field, "member": d.member(), "written": d.written, "through": d.through,
                    "with": d.with, "without": d.without,
                });
                writeln!(out, "{row}").expect("write json");
            }
        }
    }
}
