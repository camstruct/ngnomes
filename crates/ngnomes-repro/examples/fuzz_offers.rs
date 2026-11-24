//! Who a stored scan's reproduction would offer a fuzzing campaign, by the
//! layer's own rule (`fuzz::offered`): for each cluster's representative,
//! whether its class fits (`fuzz::fits`), what the facts say of the way in
//! (`interface::Interface::reach`) and why. No model and no container.
//!
//!   cargo run --release -p ngnomes-repro --example fuzz_offers -- DATA_DIR SCAN_ID [--typedefs | --fresh] [--tree ROOT] [--points]
//!
//! The facts are the scan's own. A scan made before typedef names were
//! recorded has none, and the rule does not apply to it: `--typedefs`
//! reads the tree's typedef names with today's analysis and puts them
//! beside the stored facts, and `--fresh` makes every fact again from the
//! tree as the context layer would, without a compile database. `--tree`
//! names the tree where it no longer is where the scan found it.
//! `--points` lists every upheld point (confirmed or plausible, and not a
//! signal a reproduction ran into), not only the representatives of the
//! stored clusters, with the totals over them.
//!
//! The tree is only read. The store is opened as the pipeline opens it,
//! which lays out a data directory where its folders are missing: give it
//! a copy of a store that must not change.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ngnomes_core::domain::{Verdict, VulnerabilityCandidate};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_discovery::graph::Graph;
use ngnomes_repro::fuzz;
use ngnomes_repro::interface::{self, Interface, Reach};
use ngnomes_store::{FileStore, Store};

#[derive(PartialEq)]
enum Facts {
    Stored,
    Typedefs,
    Fresh,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = "usage: fuzz_offers DATA_DIR SCAN_ID [--typedefs | --fresh] [--tree ROOT] [--points]";
    let (mut positional, mut facts, mut tree, mut points) = (Vec::new(), Facts::Stored, None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--typedefs" => facts = Facts::Typedefs,
            "--fresh" => facts = Facts::Fresh,
            "--points" => points = true,
            "--tree" => tree = Some(PathBuf::from(it.next().ok_or(usage)?)),
            _ => positional.push(a.clone()),
        }
    }
    let [dir, scan] = positional.as_slice() else {
        eprintln!("{usage}");
        std::process::exit(2);
    };
    let store = FileStore::open(Path::new(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let root = match tree {
        Some(t) => t,
        None => store.scan_run(scan)?.map(|r| r.scope.root).ok_or("the scan has no run record: give --tree")?,
    };
    // The tree's sources as the facts read them: the whole tree.
    let inventory = || ngnomes_orchestrator::inventory::resolve(&ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "fuzz_offers".into() });
    let mut graph = match facts {
        Facts::Fresh => {
            let made = ngnomes_analysis::extract(&root, &inventory()?, &ngnomes_analysis::FactsOptions::default())?;
            let mut g = Graph::of(made.functions, made.call_edges);
            g.types = made.types;
            g.typedefs = Some(made.typedefs);
            g
        }
        Facts::Stored | Facts::Typedefs => {
            let mut g = Graph::of(store.functions(scan)?, store.call_edges(scan)?);
            g.types = store.types(scan)?;
            g.typedefs = if facts == Facts::Typedefs { Some(ngnomes_analysis::extract_raw(&root, &inventory()?)?.typedefs) } else { store.typedefs(scan)? };
            g
        }
    };
    // The tree's `#define`s, as the layer's graph has them.
    if let Ok(inv) = inventory() {
        for rel in &inv.sources {
            if let Ok(text) = std::fs::read_to_string(root.join(rel)) {
                for (name, def) in ngnomes_discovery::graph::macro_defs(rel, &text) {
                    graph.macros.entry(name).or_default().push(def);
                }
            }
        }
    }
    let ways_in = Interface::of(&graph);
    let source = match facts {
        Facts::Stored => "the scan's facts",
        Facts::Typedefs => "the scan's facts with the tree's typedef names read today",
        Facts::Fresh => "facts made again from the tree",
    };
    println!("{} ({source}): {} functions, {} edges, {} typedef names", root.display(), graph.functions.len(), graph.call_edges.len(), graph.typedefs.as_ref().map(|t| t.len().to_string()).unwrap_or_else(|| "no".into()));
    if !ways_in.applies {
        println!("the facts were made before typedef names were recorded: the interface does not decide (--typedefs or --fresh read them from the tree)");
    }
    let interface_count = ways_in.callable.len() + ways_in.needs.len();
    let blocked_functions = graph.functions.iter().filter(|f| ways_in.from_interface.contains(&f.id) && !ways_in.from_callable.contains(&f.id)).count();
    let mut needed: HashMap<&str, usize> = HashMap::new();
    for types in ways_in.needs.values() {
        for t in types {
            *needed.entry(t.as_str()).or_default() += 1;
        }
    }
    let mut needed: Vec<(&str, usize)> = needed.into_iter().collect();
    needed.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let shown: Vec<String> = needed.iter().take(6).map(|(t, n)| format!("{t} *: {n}")).collect();
    println!(
        "interface: {interface_count} function(s), {} callable; {} need a type only code outside the tree makes{}",
        ways_in.callable.len(),
        ways_in.needs.len(),
        if shown.is_empty() { String::new() } else { format!(" ({})", shown.join(", ")) }
    );
    println!("functions out of a harness's reach: {blocked_functions} of {} ({:.1}%)", graph.functions.len(), 100.0 * blocked_functions as f64 / graph.functions.len().max(1) as f64);

    let candidates = store.candidates(scan)?;
    let by_id: HashMap<uuid::Uuid, &VulnerabilityCandidate> = candidates.iter().map(|c| (c.id, c)).collect();
    let line = |c: &VulnerabilityCandidate| {
        let reach = ways_in.reach(&graph, c);
        let class = if fuzz::fits(c) { "fits" } else { "-" };
        let way = match &reach {
            Reach::Silent => "silent".to_string(),
            Reach::Callable => "callable".to_string(),
            Reach::Blocked { .. } => format!("blocked: {}", reach.reason()),
        };
        let offered = if fuzz::offered(c, &ways_in, &graph) { "OFFERED" } else { "-" };
        format!("{offered:7} {class:4} {:8} {} {} {}:{}  {way}", c.family.as_str(), c.function_name, c.decided_by().as_str(), c.primary_location.file.display(), c.primary_location.line_start)
    };
    let clusters = store.clusters(scan)?;
    if !clusters.is_empty() {
        println!("\nclusters ({}), by representative:", clusters.len());
        let mut seen = std::collections::HashSet::new();
        for cl in &clusters {
            if !seen.insert(cl.representative) {
                continue;
            }
            match by_id.get(&cl.representative) {
                Some(c) => println!("  {}", line(c)),
                None => println!("  (representative {} is not among the candidates)", cl.representative),
            }
        }
    }
    let upheld: Vec<&VulnerabilityCandidate> = candidates.iter().filter(|c| c.verification.as_ref().and_then(|v| v.verdict).is_some_and(|v| matches!(v, Verdict::Confirmed | Verdict::Plausible)) && !c.promoted()).collect();
    if points {
        println!("\nupheld points ({}):", upheld.len());
        for c in &upheld {
            println!("  {}", line(c));
        }
    }
    let fit: Vec<&&VulnerabilityCandidate> = upheld.iter().filter(|c| fuzz::fits(c)).collect();
    let blocked = |c: &VulnerabilityCandidate| ways_in.reach(&graph, c).blocked();
    let silent = |c: &VulnerabilityCandidate| ways_in.reach(&graph, c) == Reach::Silent;
    println!(
        "\nupheld {}: {} fit by class, {} offered; blocked {} of the upheld, {} of those that fit; silent {} of those that fit",
        upheld.len(),
        fit.len(),
        fit.iter().filter(|c| fuzz::offered(c, &ways_in, &graph)).count(),
        upheld.iter().filter(|c| blocked(c)).count(),
        fit.iter().filter(|c| blocked(c)).count(),
        fit.iter().filter(|c| silent(c)).count(),
    );
    let types: Vec<String> = needed.iter().map(|(t, _)| t.to_string()).collect();
    if !types.is_empty() {
        println!("(a harness cannot make {})", interface::pointers(&types[..types.len().min(4)]));
    }
    Ok(())
}
