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
//! what the facts alone would pick. The rule ledger is the scan's own:
//! its stored rules and the passages they were read from, placed on the
//! hunted functions as the layer places them (`rules::prepare` reuses
//! what is stored and calls no model). A scan that stored no rules has
//! no ledger here, since collecting one calls a model, and its decisions
//! are only the ones a function's name, purpose or points mark.
//!
//! A decision whose rules name one of its callees brings that callee in
//! right after it (`hunt::at_callees`) where `discovery.callee_targets`
//! is on, which it is not by default. The plan is printed with them,
//! and after it what they add within the budget and what they displace
//! from it (a target of the hunters' list, one of the facts' shape, or
//! the second run of a question when there are fewer targets than
//! investigations): the plan without them is the one a scan makes with
//! the setting off. `--floors` measures the tests by which
//! a rule names a callee (`rules::Floors`): how many callees the decision
//! targets would bring in under the strict tests and with each test
//! loosened or tightened, what the shares come to in rules and names,
//! and for every callee the strict tests name, by which words and how
//! rare those are; then the same with the rules placed on the whole tree.
//!
//! The store is opened where the configuration puts it. Point CONFIG at
//! a copy of a scan's records to leave the original untouched: opening a
//! store creates its directories.
//!
//!   cargo run -p ngnomes-discovery --example hunt_plan -- DIR SCAN_ID [N] [FUNCTION,FUNCTION…] [CONFIG] [--static] [--floors]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_agent::fetch::{Fetcher, Scripted};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Config;
use ngnomes_core::domain::{EntryKind, FunctionRecord};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_discovery::graph::Graph;
use ngnomes_discovery::hunt::{named_among, plan, readable_from, targets, Kind, Leads, NamedCallee, Seat, Target};
use ngnomes_discovery::rules::{self, CalleeNaming, Floors, Ledger};
use ngnomes_orchestrator::LayerContext;
use ngnomes_store::{FileStore, Store};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let by_facts_alone = args.iter().any(|a| a == "--static");
    let measure_floors = args.iter().any(|a| a == "--floors");
    args.retain(|a| a != "--static" && a != "--floors");
    let [dir, scan, rest @ ..] = args.as_slice() else {
        eprintln!("usage: hunt_plan DIR SCAN_ID [N] [FUNCTION,FUNCTION…] [CONFIG] [--static] [--floors]");
        std::process::exit(2);
    };
    let root = std::fs::canonicalize(PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let config = Config::resolve(&root, rest.get(2).filter(|c| !c.is_empty()).map(PathBuf::from).as_deref())?;
    let budget: usize = rest.first().and_then(|n| n.parse().ok()).unwrap_or(config.discovery.hunts);
    let asked: Vec<&str> = rest.get(1).map(|s| s.split(',').map(str::trim).filter(|s| !s.is_empty()).collect()).unwrap_or_default();
    let store: Arc<dyn Store> = Arc::new(FileStore::open(&config.data_dir_for(&root))?);
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "hunt_plan".into() };
    let ctx = LayerContext::new(scan, scope, Arc::new(config), Arc::clone(&store), Arc::new(ngnomes_llm::UnavailableProvider::new("hunt_plan calls no model")), ngnomes_sandbox::provider_for(&Default::default()));
    let (logic, skips) = (ctx.config.discovery.logic, ctx.config.context.clone());
    let graph = Graph::load(&ctx)?;
    let in_scope: BTreeSet<PathBuf> = store.inventory(scan)?.map(|i| i.sources.into_iter().collect()).unwrap_or_else(|| graph.functions.iter().map(|f| f.file.clone()).collect::<BTreeSet<_>>()).into_iter().filter(|p| !skips.skips(p)).collect();
    let sources = SourceCache::new(root.clone());
    let hunted = ngnomes_discovery::generate::schedule(&graph, &ctx.config.discovery, &in_scope).functions;

    // The bodies are read from DIR: it must be the tree the scan read. A
    // function's id is its file, name and first line, so the files read
    // again give the stored ids with the stored bodies, or the tree moved.
    let files: BTreeSet<&PathBuf> = hunted.iter().filter_map(|id| graph.get(*id)).map(|f| &f.file).collect();
    let texts: Vec<(PathBuf, Vec<u8>)> = files.iter().filter_map(|f| Some(((*f).clone(), std::fs::read(root.join(f)).ok()?))).collect();
    let now: HashMap<uuid::Uuid, String> = ngnomes_analysis::extract::extract_texts(&texts).functions.into_iter().map(|f| (f.id, f.body_hash)).collect();
    let astray = hunted.iter().filter_map(|id| graph.get(*id)).filter(|f| now.get(&f.id) != Some(&f.body_hash)).count();
    if astray > 0 {
        println!("warning: {astray} of the {} hunted function(s) are not in {} as the scan read them", hunted.len(), root.display());
    }

    // The scan's ledger, as the layer would make it on a resumed run.
    let ledger = if store.project_rules(scan)?.is_empty() {
        Ledger::default()
    } else {
        let fetcher: Arc<dyn Fetcher> = Arc::new(Scripted::default());
        tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(rules::prepare(&ctx, &graph, &sources, &hunted, &fetcher))?
    };
    println!("{}", if ledger.note.is_empty() { "rules: none stored".to_string() } else { ledger.note.clone() });

    // Every target there is, in the order the plan takes them, and the
    // plan the allowance makes of it, with the callees the rules of a
    // decision name and without them.
    let leads = if by_facts_alone { Leads::default() } else { Leads::of(&store.candidates(scan)?) };
    let all = targets(&graph, Some(&sources), &ledger, &leads, &in_scope, logic);
    let without = targets(&graph, None, &ledger, &leads, &in_scope, logic);
    let (planned, planned_without) = (plan(&graph, Some(&sources), &ledger, &leads, &in_scope, logic, budget), plan(&graph, None, &ledger, &leads, &in_scope, logic, budget));
    let mut by_kind: BTreeMap<Kind, usize> = BTreeMap::new();
    for t in &all {
        *by_kind.entry(t.kind).or_insert(0) += 1;
    }
    let name_of = |id: uuid::Uuid| graph.get(id).map(|f| f.name.clone()).unwrap_or_default();
    let ids = |t: &Target| t.rules.iter().filter_map(|&i| ledger.rules.get(i)).map(|r| r.id.as_str()).collect::<Vec<_>>().join(",");
    println!("{} function(s) annotated in scope, {} investigation target(s): {}", graph.functions.iter().filter(|f| in_scope.contains(&f.file) && graph.units.contains_key(&f.id)).count(), all.len(), Kind::ALL.iter().map(|k| format!("{} {}", by_kind.get(k).copied().unwrap_or(0), k.as_str())).collect::<Vec<_>>().join(", "));
    println!(
        "\nwith {budget} investigation(s), the callees a decision's rules name seated ({}):",
        if ctx.config.discovery.callee_targets { "discovery.callee_targets is on: the plan of this configuration" } else { "discovery.callee_targets is off, as by default: this configuration plans without them" }
    );
    for (i, t) in planned.iter().enumerate() {
        match t.seat {
            Seat::Named(by) => println!("  {:>3}. {}  [named by the rules of {}: {}]", i + 1, t.label, name_of(by), ids(t)),
            _ => println!("  {:>3}. {}", i + 1, t.label),
        }
    }

    // What the callees a rule names add within the allowance, and what
    // they displace: a target of the hunters' list, one of the facts'
    // shape, or the second run of a question when there are fewer targets
    // than investigations.
    let place = |list: &[Target], key: &str| list.iter().position(|t| t.key == key);
    let keys = |list: &[Target]| list.iter().map(|t| t.key.clone()).collect::<BTreeSet<String>>();
    let (within, within_without) = (keys(&planned), keys(&planned_without));
    let named: Vec<(usize, &Target)> = all.iter().enumerate().filter(|(_, t)| matches!(t.seat, Seat::Named(_))).collect();
    let added: Vec<&Target> = planned.iter().filter(|t| matches!(t.seat, Seat::Named(_)) && !t.key.contains('#') && !within_without.contains(&t.key)).collect();
    let moved = planned.iter().filter(|t| matches!(t.seat, Seat::Named(_)) && !t.key.contains('#')).count() - added.len();
    println!("\ncallees the rules of a decision name: {} target(s); within {budget}: {} added, {moved} asked within it anyway", named.len(), added.len());
    for (i, t) in &named {
        let Seat::Named(by) = t.seat else { continue };
        let was = place(&without, &t.key).map(|p| format!("{} without", p + 1)).unwrap_or_else(|| "no target without".into());
        println!("  {:>3}. {} (after {}; {was})\n       {}", i + 1, t.label, name_of(by), t.lead);
    }
    let displaced: Vec<&Target> = planned_without.iter().filter(|t| !within.contains(&t.key)).collect();
    let second = |t: &Target| t.key.contains('#');
    let shape = displaced.iter().filter(|t| !second(t) && t.seat == Seat::Shape).count();
    let lead = displaced.iter().filter(|t| !second(t) && t.seat == Seat::Lead).count();
    let again = displaced.iter().filter(|t| second(t)).count();
    println!("displaced from the {budget}: {shape} shape target(s), {lead} lead target(s), {again} second run(s)");
    for t in &displaced {
        let now = place(&all, &t.key).map(|p| format!("now {}", p + 1)).unwrap_or_else(|| "now none".into());
        println!("       {} ({}; {now})", t.label, if second(t) { "second run" } else if t.seat == Seat::Lead { "lead" } else { "shape" });
    }
    // A named callee the allowance held anyway leaves the seat it had to
    // the next target of its list.
    let came_in: Vec<&Target> = planned.iter().filter(|t| !matches!(t.seat, Seat::Named(_)) && !within_without.contains(&t.key)).collect();
    if !came_in.is_empty() {
        println!("in their place besides the named callees: {}", came_in.iter().map(|t| t.label.as_str()).collect::<Vec<_>>().join(", "));
    }
    println!("replay: budget={budget} targets={} named={} added={} moved={moved} came_in={} displaced_shape={shape} displaced_lead={lead} displaced_second={again}", all.len(), named.len(), added.len(), came_in.len());

    if !asked.is_empty() {
        println!("\nthe functions asked about:");
        for name in asked {
            let ids: BTreeSet<uuid::Uuid> = graph.functions.iter().filter(|f| f.name == name).map(|f| f.id).collect();
            if ids.is_empty() {
                println!("  {name}: not a function of this scan");
                continue;
            }
            let at = |list: &[Target]| list.iter().enumerate().filter(|(_, t)| t.function.map(|id| ids.contains(&id)).unwrap_or(false)).map(|(i, t)| format!("{} at {}{}", t.kind.as_str(), i + 1, if i < budget { "" } else { " (beyond the allowance)" })).collect::<Vec<_>>();
            let (places, before) = (at(&all), at(&without));
            let annotated = ids.iter().any(|id| graph.units.contains_key(id));
            let then = if before != places && !before.is_empty() { format!(" (without the named callees: {})", before.join(", ")) } else { String::new() };
            println!("  {name}: {}{then}", if !places.is_empty() { places.join(", ") } else if annotated { "no target (hunted by the per-function passes only)".to_string() } else { "not annotated, so not hunted at all".to_string() });
        }
    }

    if measure_floors {
        floors(&graph, &sources, &ledger, &in_scope, &all);
    }
    Ok(())
}

/// What a caller can read (`hunt::readable_from`), and its rules.
type Read<'g> = (Vec<(&'g FunctionRecord, String)>, Vec<usize>);

fn read_all<'g>(graph: &'g Graph, sources: &SourceCache, in_scope: &BTreeSet<PathBuf>, of: &[(&'g FunctionRecord, Vec<usize>)]) -> Vec<Read<'g>> {
    of.iter().map(|(f, rs)| (readable_from(graph, sources, in_scope, f), rs.clone())).collect()
}

/// How the callees named depend on the tests. Measured twice: on the
/// decision targets held to rules, every callee they name, whether or not
/// the scan hunts it (the ones it hunts become targets); and, to see the
/// tests at the scale of the tree, with the ledger's rules placed on
/// every function that is built, with no cap on the number of checks.
fn floors(graph: &Graph, sources: &SourceCache, ledger: &Ledger, in_scope: &BTreeSet<PathBuf>, all: &[Target]) {
    let callers: Vec<(&FunctionRecord, Vec<usize>)> = all
        .iter()
        .filter(|t| t.kind == Kind::Decision && !matches!(t.seat, Seat::Named(_)))
        .filter_map(|t| graph.get(t.function?))
        .filter_map(|f| Some((f, ledger.sites.get(&f.id).filter(|s| !s.is_empty())?.clone())))
        .collect();
    let built: Vec<uuid::Uuid> = graph.functions.iter().filter(|f| !f.excluded && f.entry != Some(EntryKind::TestProgram)).map(|f| f.id).collect();
    let placed = rules::plan(&ledger.rules, graph, sources, &built, usize::MAX);
    let mut tree: Vec<(&FunctionRecord, Vec<usize>)> = placed.iter().filter_map(|(id, rs)| Some((graph.get(*id)?, rs.clone()))).collect();
    tree.sort_by(|a, b| (&a.0.name, &a.0.file, a.0.line_start).cmp(&(&b.0.name, &b.0.file, b.0.line_start)));
    let names = || graph.functions.iter().map(|f| f.name.as_str());
    let s = Floors::STRICT;
    let variants = [
        ("strict", s),
        ("rules x0.5", Floors { in_rules: s.in_rules * 0.5, ..s }),
        ("rules x2", Floors { in_rules: s.in_rules * 2.0, ..s }),
        ("rules x4", Floors { in_rules: s.in_rules * 4.0, ..s }),
        ("names x0.5", Floors { in_names: s.in_names * 0.5, ..s }),
        ("names x2", Floors { in_names: s.in_names * 2.0, ..s }),
        ("names x4", Floors { in_names: s.in_names * 4.0, ..s }),
        ("body 2", Floors { body_words: 2, ..s }),
        ("body 4", Floors { body_words: 4, ..s }),
        ("body 5", Floors { body_words: 5, ..s }),
    ];
    println!(
        "\nfloors: {} rule(s), {} function name(s); {} decision target(s) held to rules; on the whole tree {} built function(s), {} with a rule placed",
        ledger.rules.len(),
        graph.functions.len(),
        callers.len(),
        built.len(),
        tree.len()
    );
    // What the shares come to here: a word may be used by this many rules
    // and carried by this many names (at least one name always may).
    let most = |f: Floors| (ledger.rules.len() as f64 * f.in_rules, (graph.functions.len() as f64 * f.in_names).max(1.0));
    // What each caller can read, read once for every variant.
    let (callers, tree) = (read_all(graph, sources, in_scope, &callers), read_all(graph, sources, in_scope, &tree));
    // (caller, callee) → what names it.
    let named_in = |naming: &CalleeNaming, of: &[Read]| -> BTreeMap<(uuid::Uuid, uuid::Uuid), NamedCallee> {
        let mut out = BTreeMap::new();
        for (readable, rs) in of {
            let Some(from) = readable.first().map(|(f, _)| f.id) else { continue };
            for c in named_among(naming, readable, rs) {
                out.insert((from, c.function), c);
            }
        }
        out
    };
    let hunted = |id: &uuid::Uuid| graph.get(*id).is_some_and(|f| in_scope.contains(&f.file) && !f.excluded && graph.units.contains_key(&f.id) && f.entry != Some(EntryKind::TestProgram));
    let name_of = |id: uuid::Uuid| graph.get(id).map(|f| f.name.clone()).unwrap_or_default();
    let strict = CalleeNaming::with_floors(&ledger.rules, names(), s);
    let (base, tree_base) = (named_in(&strict, &callers), named_in(&strict, &tree));
    for (label, f) in variants {
        let naming = CalleeNaming::with_floors(&ledger.rules, names(), f);
        let pairs: BTreeSet<(uuid::Uuid, uuid::Uuid)> = if f == s { base.keys().copied().collect() } else { named_in(&naming, &callers).into_keys().collect() };
        let whole: BTreeSet<(uuid::Uuid, uuid::Uuid)> = if f == s { tree_base.keys().copied().collect() } else { named_in(&naming, &tree).into_keys().collect() };
        let strict_pairs: BTreeSet<(uuid::Uuid, uuid::Uuid)> = base.keys().copied().collect();
        let callees: BTreeSet<uuid::Uuid> = pairs.iter().map(|p| p.1).collect();
        let (gained, lost): (Vec<_>, Vec<_>) = (pairs.difference(&strict_pairs).collect(), strict_pairs.difference(&pairs).collect());
        let arrows = |list: &[&(uuid::Uuid, uuid::Uuid)]| list.iter().map(|(a, b)| format!("{}→{}", name_of(*a), name_of(*b))).collect::<Vec<_>>().join(", ");
        println!(
            "  {label:<11} rules <= {:.2}% ({:.1}), names <= {:.2}% ({:.1}), body >= {}: plan {} pair(s), {} callee(s), {} hunted; tree {} pair(s) from {} caller(s), {} callee(s){}{}",
            f.in_rules * 100.0,
            most(f).0,
            f.in_names * 100.0,
            most(f).1,
            f.body_words,
            pairs.len(),
            callees.len(),
            callees.iter().filter(|c| hunted(c)).count(),
            whole.len(),
            whole.iter().map(|p| p.0).collect::<BTreeSet<_>>().len(),
            whole.iter().map(|p| p.1).collect::<BTreeSet<_>>().len(),
            if gained.is_empty() { String::new() } else { format!("; plan adds {}", arrows(&gained)) },
            if lost.is_empty() { String::new() } else { format!("; plan drops {}", arrows(&lost)) },
        );
    }
    // Each callee the strict tests name: by which words, how rare, and how
    // much of the rule its body holds.
    let (rules_n, names_n) = (ledger.rules.len(), graph.functions.len());
    let explain = |from: uuid::Uuid, c: &NamedCallee| -> String {
        let Some(callee) = graph.get(c.function) else { return String::new() };
        let body = sources.function(callee);
        let why: Vec<String> = c
            .rules
            .iter()
            .map(|&r| {
                let words: Vec<String> = strict
                    .words(r, &callee.name)
                    .into_iter()
                    .filter(|w| c.words.contains(w))
                    .map(|w| {
                        let (in_rules, in_names) = strict.rarity(&w);
                        format!("{w} ({in_rules}/{rules_n} rules = {:.1}%, {in_names}/{names_n} names = {:.2}%)", in_rules as f64 * 100.0 / rules_n.max(1) as f64, in_names as f64 * 100.0 / names_n.max(1) as f64)
                    })
                    .collect();
                format!("rule {} by {}; body shares {}", ledger.rules[r].id, words.join(", "), strict.shared_with_body(r, &body))
            })
            .collect();
        format!("{} → {}{}: {}", name_of(from), callee.name, if hunted(&c.function) { "" } else { " (not hunted)" }, why.join(" | "))
    };
    println!("  the plan's, under the strict tests:");
    for ((from, _), c) in &base {
        println!("    {}", explain(*from, c));
    }
    // The words the whole tree's are named by, most used first.
    let mut by_word: BTreeMap<&str, usize> = BTreeMap::new();
    for c in tree_base.values() {
        for w in &c.words {
            *by_word.entry(w.as_str()).or_insert(0) += 1;
        }
    }
    let mut by_word: Vec<(&str, usize)> = by_word.into_iter().collect();
    by_word.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    println!(
        "  the whole tree's, under the strict tests, by word (pairs; names that carry it, rules that use it): {}",
        by_word
            .iter()
            .map(|(w, n)| {
                let (in_rules, in_names) = strict.rarity(w);
                format!("{w} {n} ({in_names}, {in_rules})")
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    const SHOWN: usize = 60;
    for ((from, _), c) in tree_base.iter().take(SHOWN) {
        println!("    {}", explain(*from, c));
    }
    if tree_base.len() > SHOWN {
        println!("    … and {} more", tree_base.len() - SHOWN);
    }
}
