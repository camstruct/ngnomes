//! What a stored scan's investigations would be, without a model.
//!
//! Investigations are few and each costs what several verifications do,
//! so which questions get asked decides what a scan can find. This loads
//! the facts and annotations of a stored scan and prints the plan code
//! makes from them: how many targets there are of each kind, the ones a
//! budget of N would take, and, for functions you name, whether each is
//! a target and how far down the list. A function that is no target is
//! still hunted by the per-function passes; it is only never asked a
//! question that crosses functions.
//!
//! The plan is aimed by the points the scan's per-function passes have
//! stored, as the layer's own is; `--static` leaves them out and shows
//! what the facts alone would pick. The rule ledger is left out
//! (collecting it calls a model), so the decisions listed are the ones a
//! function's name, purpose or points mark. A scan with
//! `discovery.rules` on has more.
//!
//!   cargo run -p ngnomes-discovery --example hunt_plan -- DIR SCAN_ID [N] [FUNCTION,FUNCTION…] [CONFIG] [--static]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::config::Config;
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_discovery::graph::Graph;
use ngnomes_discovery::hunt::{targets, Kind, Leads};
use ngnomes_orchestrator::LayerContext;
use ngnomes_store::{FileStore, Store};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let by_facts_alone = args.iter().any(|a| a == "--static");
    args.retain(|a| a != "--static");
    let [dir, scan, rest @ ..] = args.as_slice() else {
        eprintln!("usage: hunt_plan DIR SCAN_ID [N] [FUNCTION,FUNCTION…] [CONFIG] [--static]");
        std::process::exit(2);
    };
    let root = std::fs::canonicalize(PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let config = Config::resolve(&root, rest.get(2).map(PathBuf::from).as_deref())?;
    let budget: usize = rest.first().and_then(|n| n.parse().ok()).unwrap_or(config.discovery.hunts);
    let asked: Vec<&str> = rest.get(1).map(|s| s.split(',').map(str::trim).filter(|s| !s.is_empty()).collect()).unwrap_or_default();
    let store: Arc<dyn Store> = Arc::new(FileStore::open(&config.data_dir_for(&root))?);
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "hunt_plan".into() };
    let skips = config.context.clone();
    let logic = config.discovery.logic;
    let ctx = LayerContext::new(scan, scope, Arc::new(config), Arc::clone(&store), Arc::new(ngnomes_llm::UnavailableProvider::new("hunt_plan calls no model")), ngnomes_sandbox::provider_for(&Default::default()));
    let graph = Graph::load(&ctx)?;
    let in_scope: BTreeSet<PathBuf> = store.inventory(scan)?.map(|i| i.sources.into_iter().collect()).unwrap_or_else(|| graph.functions.iter().map(|f| f.file.clone()).collect::<BTreeSet<_>>()).into_iter().filter(|p| !skips.skips(p)).collect();

    // Every target there is, in the order the plan takes them.
    let leads = if by_facts_alone { Leads::default() } else { Leads::of(&store.candidates(scan)?) };
    let all = targets(&graph, &Default::default(), &leads, &in_scope, logic);
    let mut by_kind: BTreeMap<Kind, usize> = BTreeMap::new();
    for t in &all {
        *by_kind.entry(t.kind).or_insert(0) += 1;
    }
    println!("{} function(s) annotated in scope, {} investigation target(s): {}", graph.functions.iter().filter(|f| in_scope.contains(&f.file) && graph.units.contains_key(&f.id)).count(), all.len(), Kind::ALL.iter().map(|k| format!("{} {}", by_kind.get(k).copied().unwrap_or(0), k.as_str())).collect::<Vec<_>>().join(", "));
    println!("\nwith {budget} investigation(s):");
    for (i, t) in all.iter().take(budget).enumerate() {
        println!("  {:>3}. {}", i + 1, t.label);
    }
    if !asked.is_empty() {
        println!("\nthe functions asked about:");
        for name in asked {
            let ids: BTreeSet<uuid::Uuid> = graph.functions.iter().filter(|f| f.name == name).map(|f| f.id).collect();
            if ids.is_empty() {
                println!("  {name}: not a function of this scan");
                continue;
            }
            let places: Vec<String> = all.iter().enumerate().filter(|(_, t)| t.function.map(|id| ids.contains(&id)).unwrap_or(false)).map(|(i, t)| format!("{} at {}", t.kind.as_str(), i + 1)).collect();
            let annotated = ids.iter().any(|id| graph.units.contains_key(id));
            println!("  {name}: {}", if !places.is_empty() { places.join(", ") } else if annotated { "no target (hunted by the per-function passes only)".to_string() } else { "not annotated, so not hunted at all".to_string() });
        }
    }
    Ok(())
}
