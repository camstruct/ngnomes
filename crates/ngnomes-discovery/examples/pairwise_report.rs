//! The shapes the facts can see in a tree that an investigation starts
//! from, before the scan's scope and annotations narrow them. No model.
//!
//! Comparisons and copies: functions that take two objects of one
//! struct type and read, or copy, some of its fields, with the fields
//! each leaves out (kind `completeness`).
//!
//! Hand-offs: functions that pass a struct member to code whose name
//! says it may keep it, do not release the member themselves, while
//! another function does (kind `holding`). A release is known here by
//! the callee's name alone; a scan also knows the project's own release
//! functions by their role.
//!
//!   cargo run -p ngnomes-discovery --example pairwise_report -- DIR [PREFIX]
//!
//! With PREFIX only functions in files under it are listed (`lib/`).

use std::path::PathBuf;

use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_discovery::graph::Graph;
use ngnomes_discovery::hunt::pairwise;

fn main() {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(args.next().unwrap_or_else(|| {
        eprintln!("usage: pairwise_report DIR [PREFIX]");
        std::process::exit(2);
    }));
    let prefix = args.next().unwrap_or_default();
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "pairwise_report".into() };
    let inventory = ngnomes_orchestrator::inventory::resolve(&scope).expect("inventory");
    let mut facts = ngnomes_analysis::extract_raw(&root, &inventory).expect("facts");
    ngnomes_analysis::finalize(&mut facts, &inventory, &ngnomes_analysis::FactsOptions::default());
    let mut graph = Graph::of(facts.functions.clone(), facts.call_edges.clone());
    graph.types = facts.types.clone();
    graph.objects = facts.objects.clone();

    let listed: Vec<_> = graph.functions.iter().filter(|f| f.file.starts_with(&prefix) || prefix.is_empty()).collect();
    let mut found: Vec<_> = listed.iter().filter_map(|f| pairwise(&graph, f).map(|p| (f, p))).collect();
    found.sort_by_key(|(f, p)| (p.copies, std::cmp::Reverse(p.dealt_with.len()), f.name.clone()));
    let copies = found.iter().filter(|(_, p)| p.copies).count();
    println!("{} function(s), {} comparison(s) and {} cop(ies) of two objects of one struct type", listed.len(), found.len() - copies, copies);
    for (f, p) in &found {
        println!(
            "  {} {} ({}): two `{}`, {} {} field(s), leaves out {}{}",
            if p.copies { "copy   " } else { "compare" },
            f.name,
            f.file.display(),
            p.type_name,
            if p.copies { "writes" } else { "reads" },
            p.dealt_with.len(),
            p.left_out.len(),
            if p.left_out.is_empty() { String::new() } else { format!(": {}", p.left_out.iter().take(8).cloned().collect::<Vec<_>>().join(", ")) }
        );
    }

    let mut holding: Vec<_> = listed.iter().map(|f| (f, graph.held_by(f, 8).into_iter().filter(|h| h.handed_to.iter().any(|c| ngnomes_discovery::signals::keeps(c))).collect::<Vec<_>>())).filter(|(_, h)| !h.is_empty()).collect();
    holding.sort_by_key(|(f, h)| (std::cmp::Reverse(h.len()), f.name.clone()));
    println!("\n{} function(s) hand a member to code that may keep it while another function releases it", holding.len());
    for (f, held) in &holding {
        println!("  {} ({})", f.name, f.file.display());
        for h in held {
            println!("      {}.{} → {}; released in {}", h.type_name, h.field, h.handed_to.join(", "), h.released_in.iter().take(5).cloned().collect::<Vec<_>>().join(", "));
        }
    }
}
