//! Debugging aid: `cargo run -p ngnomes-analysis --example facts_report -- DIR [FILE]`
//! runs the model-free facts pass over a tree (the inventory resolved as a
//! full scan) and prints the totals, the per-file counts, and for FILE the
//! functions with their reachability, callers and arm differences. With `--twice` in place
//! of FILE it lists the names a file defines more than once (a definition
//! per build configuration), each with its lines.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ngnomes_core::scope::{ScanKind, ScanScope};

fn main() {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(args.next().expect("usage: facts_report DIR [FILE]"));
    let focus = args.next().map(PathBuf::from);
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "facts_report".into() };
    let inventory = ngnomes_orchestrator::inventory::resolve(&scope).expect("inventory");
    let mut facts = ngnomes_analysis::extract_raw(&root, &inventory).expect("facts");
    ngnomes_analysis::finalize(&mut facts, &inventory, &ngnomes_analysis::FactsOptions::default());

    let entries = facts.functions.iter().filter(|f| f.entry.is_some()).count();
    let reachable = facts.functions.iter().filter(|f| f.reachable).count();
    let indirect = facts.call_edges.iter().filter(|e| e.indirect).count();
    println!(
        "{} files, {} functions ({} entry, {} reachable), {} call edges ({} indirect, {} unresolved), {} tables, {} types",
        facts.files_parsed,
        facts.functions.len(),
        entries,
        reachable,
        facts.call_edges.len(),
        indirect,
        facts.unresolved_calls(),
        facts.tables.len(),
        facts.types.len()
    );
    let mut twice: BTreeMap<(&Path, &str), Vec<(u32, u32)>> = BTreeMap::new();
    for f in &facts.functions {
        twice.entry((f.file.as_path(), f.name.as_str())).or_default().push((f.line_start, f.line_end));
    }
    twice.retain(|_, spans| spans.len() > 1);
    println!("{} name(s) defined more than once in a file, {} definition(s) in all", twice.len(), twice.values().map(Vec::len).sum::<usize>());
    let uneven = facts.functions.iter().filter(|f| !f.arm_differences.is_empty()).count();
    println!("{} arm difference(s) in {uneven} function(s): a call one arm of a dispatch makes under a test of a member and a sibling arm makes without one", facts.functions.iter().map(|f| f.arm_differences.len()).sum::<usize>());
    if focus.as_deref() == Some(Path::new("--twice")) {
        for ((file, name), spans) in &twice {
            println!("  {} {}: {}", file.display(), name, spans.iter().map(|(a, b)| format!("{a}-{b}")).collect::<Vec<_>>().join(", "));
        }
        return;
    }
    let mut per_file: BTreeMap<&Path, (usize, usize, usize)> = BTreeMap::new();
    for f in &facts.functions {
        let e = per_file.entry(f.file.as_path()).or_default();
        e.0 += 1;
        e.1 += f.entry.is_some() as usize;
        e.2 += f.reachable as usize;
    }
    println!("{:>5} {:>5} {:>5}  file", "funcs", "entry", "reach");
    for (file, (n, e, r)) in &per_file {
        println!("{n:>5} {e:>5} {r:>5}  {}", file.display());
    }
    if let Some(focus) = focus {
        let names: BTreeMap<uuid::Uuid, &str> = facts.functions.iter().map(|f| (f.id, f.name.as_str())).collect();
        println!("\n{}:", focus.display());
        for f in facts.functions.iter().filter(|f| f.file == focus) {
            let callers: Vec<String> = facts
                .call_edges
                .iter()
                .filter(|e| e.to == Some(f.id))
                .map(|e| format!("{}{}", names.get(&e.from).copied().unwrap_or("?"), if e.indirect { "*" } else { "" }))
                .collect();
            println!(
                "  {:<28} L{:<5} {:<9} depth {:<3} callers: {}",
                f.name,
                f.line_start,
                if f.entry.is_some() { "entry" } else if f.reachable { "reachable" } else { "-" },
                f.call_depth.map(|d| d.to_string()).unwrap_or_else(|| "-".into()),
                callers.join(" ")
            );
            for d in &f.arm_differences {
                let arms = |arms: &[ngnomes_core::domain::ArmCall]| arms.iter().map(|a| format!("{} (L{})", a.arm, a.test_line.unwrap_or(a.call_line))).collect::<Vec<_>>().join(", ");
                println!("      {} under a test of {} in {}; without in {}", d.callee, d.member(), arms(&d.with), arms(&d.without));
            }
        }
    }
}
