//! Which functions the rules of a stored scan's ledger name, without a model.
//!
//! The rule check gives each function the rules that share most words with
//! its name and text (`rules::plan`, eighteen at most, the functions with the
//! strongest match first within the check cap). A rule *names* a function
//! when it uses what the function's own name says (`rules::named`): by its
//! name, the function is where the rule is enforced. This replays both on a
//! stored scan, reads the rule checks the scan ran from its stored prompts,
//! and prints for each way of naming: the functions and rules it selects,
//! how many of them the function's own check had already shown and at which
//! place, how many fall to functions the check cap left unchecked, how many
//! are in the functions a known defect is in, and the size of the checks the
//! selected functions had.
//!
//! The scan directory is read as files; nothing is written to it.
//!
//!   cargo run -p ngnomes-discovery --example rule_names -- SCAN_DIR [--rules N] [--files A,B] [--known F,G] [--functions F,G] [--rule ID] [--list]
//!
//! `--rules N` keeps the first N rules: the ledger as generation saw it,
//! before the rules its checks quoted were added. `--files` hunts every
//! function the facts define in those files instead of the scan's annotated
//! ones (a stored scan narrowed to one function, read as a scan of its
//! files would hunt). `--known` names the functions a known defect is in;
//! `--functions` the ones to show in full; `--rule` a rule to follow.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Config;
use ngnomes_core::domain::{FunctionRecord, ProjectRule};
use ngnomes_discovery::graph::Graph;
use ngnomes_discovery::rules::{named, plan, Naming};
use uuid::Uuid;

/// One rule check the scan ran, as its stored prompt shows it.
struct Check {
    function: String,
    file: String,
    line: u32,
    rules: Vec<String>,
    prompt_tokens: u64,
}

fn read_lines<T: serde::de::DeserializeOwned>(path: &Path) -> (Vec<T>, usize) {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut out = Vec::new();
    let mut bad = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        match serde_json::from_str(line) {
            Ok(v) => out.push(v),
            Err(_) => bad += 1,
        }
    }
    (out, bad)
}

/// The rule checks among the scan's model calls: the prompts whose system
/// text opens as the rule check's does.
fn stored_checks(dir: &Path) -> Vec<Check> {
    let system = ngnomes_discovery::prompts::rule_check_system();
    let opening = system.split_once(". ").map(|(a, _)| a).unwrap_or(&system).to_string();
    let (events, _) = read_lines::<serde_json::Value>(&dir.join("events.jsonl"));
    let mut out = Vec::new();
    for e in events.iter().filter(|e| e["event"] == "model_call" && e["layer"] == "discovery") {
        let Some(id) = e["prompt_artifact"].as_str().filter(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_hexdigit())) else { continue };
        let Ok(bytes) = std::fs::read(dir.join("artifacts").join(id)) else { continue };
        let text = String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&bytes)).into_owned();
        let Some((system_part, user)) = text.split_once("=== user ===") else { continue };
        if !system_part.contains(&opening) {
            continue;
        }
        let Some(head) = user.lines().find_map(|l| l.strip_prefix("Function: ")) else { continue };
        let (name, place) = head.split_once(char::is_whitespace).unwrap_or((head, ""));
        let place = place.trim().trim_start_matches('(').trim_end_matches(')');
        let (file, lines) = place.rsplit_once(':').unwrap_or((place, ""));
        let line = lines.split('-').next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let rules = user.lines().filter_map(|l| l.strip_prefix("--- rule ")).filter_map(|l| l.split_whitespace().next()).map(String::from).collect();
        out.push(Check { function: name.to_string(), file: file.to_string(), line, rules, prompt_tokens: e["prompt_tokens"].as_u64().unwrap_or(0) });
    }
    out
}

fn list(arg: Option<&String>) -> Vec<String> {
    arg.map(|s| s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()).unwrap_or_default()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1));
    let Some(dir) = args.first().filter(|a| !a.starts_with("--")).map(PathBuf::from) else {
        eprintln!("usage: rule_names SCAN_DIR [--rules N] [--files A,B] [--known F,G] [--functions F,G] [--rule ID] [--list]");
        std::process::exit(2);
    };
    let (functions, bad) = read_lines::<FunctionRecord>(&dir.join("functions.jsonl"));
    if bad > 0 {
        eprintln!("warning: {bad} line(s) of functions.jsonl could not be read");
    }
    let mut rules: Vec<ProjectRule> = serde_json::from_slice(&std::fs::read(dir.join("project_rules.json"))?)?;
    if let Some(n) = flag("--rules").and_then(|n| n.parse::<usize>().ok()) {
        rules.truncate(n);
    }
    let run: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("run.json"))?)?;
    let root = PathBuf::from(run["scope"]["root"].as_str().unwrap_or("."));
    let inventory: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("inventory.json")).unwrap_or_default()).unwrap_or_default();
    let config = Config::default();
    let files = list(flag("--files"));
    let hunted: Vec<Uuid> = if !files.is_empty() {
        functions.iter().filter(|f| !f.excluded && files.iter().any(|x| f.file.as_path() == Path::new(x))).map(|f| f.id).collect()
    } else {
        let (units, _) = read_lines::<serde_json::Value>(&dir.join("function_units.jsonl"));
        let annotated: BTreeSet<Uuid> = units.iter().filter_map(|u| u["function"].as_str().and_then(|s| s.parse().ok())).collect();
        let in_scope: BTreeSet<PathBuf> = inventory["sources"].as_array().into_iter().flatten().filter_map(|s| s.as_str()).map(PathBuf::from).filter(|p| !config.context.skips(p)).collect();
        functions.iter().filter(|f| annotated.contains(&f.id) && in_scope.contains(&f.file)).map(|f| f.id).collect()
    };
    let graph = Graph::of(functions, vec![]);
    let sources = SourceCache::new(root.clone());
    let known: BTreeSet<String> = list(flag("--known")).into_iter().collect();
    let asked = list(flag("--functions"));
    let followed = flag("--rule").cloned();
    let show_all = args.iter().any(|a| a == "--list");
    let name_of = |id: &Uuid| graph.get(*id).map(|f| f.name.clone()).unwrap_or_default();

    // The scan's own placement, replayed, and the checks it ran.
    let sites = plan(&rules, &graph, &sources, &hunted, config.discovery.rules_max_checks);
    let placed = plan(&rules, &graph, &sources, &hunted, usize::MAX);
    let checks = stored_checks(&dir);
    let at: HashMap<(String, PathBuf, u32), Uuid> = hunted.iter().filter_map(|id| graph.get(*id)).map(|f| ((f.name.clone(), f.file.clone(), f.line_start), f.id)).collect();
    let mut shown: HashMap<Uuid, &Check> = HashMap::new();
    let mut replayed = 0;
    for c in &checks {
        let Some(id) = at.get(&(c.function.clone(), PathBuf::from(&c.file), c.line)) else { continue };
        shown.insert(*id, c);
        let mine: Vec<&str> = sites.get(id).into_iter().flatten().map(|&i| rules[i].id.as_str()).collect();
        replayed += usize::from(mine == c.rules.iter().map(String::as_str).collect::<Vec<_>>());
    }
    let mean_tokens = if shown.is_empty() { 0 } else { shown.values().map(|c| c.prompt_tokens).sum::<u64>() / shown.len() as u64 };
    println!(
        "{} rule(s), {} function(s) hunted ({} known-defect), {} with a rule placed, {} within the check cap; {} rule check(s) in the stored prompts, {} of them matched to a hunted function, {} with the replay's rules in the replay's order; mean prompt {} tokens",
        rules.len(),
        hunted.len(),
        hunted.iter().filter(|id| known.contains(&name_of(id))).count(),
        placed.len(),
        sites.len(),
        checks.len(),
        shown.len(),
        replayed,
        mean_tokens
    );

    let ways = [
        ("word: <=5% of rules (the proposal as stated)", Naming::WORD),
        ("word: <=5% of rules, <=2 names", Naming { names: Some(2), ..Naming::WORD }),
        ("phrase: <=5% of rules", Naming { names: None, ..Naming::PHRASE }),
        ("phrase: <=5% of rules, <=2 names", Naming::PHRASE),
    ];
    for (label, naming) in ways {
        let all = named(&rules, &graph, &sources, &hunted, &Naming { max: usize::MAX, ..naming });
        let sel: BTreeMap<String, (Uuid, Vec<usize>)> = all.iter().map(|(id, rs)| (format!("{}#{id}", name_of(id)), (*id, rs.iter().copied().take(naming.max).collect()))).collect();
        let pairs: usize = sel.values().map(|(_, rs)| rs.len()).sum();
        let mut per: BTreeMap<usize, usize> = BTreeMap::new();
        let mut place: BTreeMap<&str, usize> = BTreeMap::new();
        let (mut known_fns, mut known_pairs, mut unchecked_fns) = (0, 0, 0);
        let mut tokens = 0u64;
        let mut undefined = 0usize;
        for (id, rs) in sel.values() {
            *per.entry(rs.len()).or_insert(0) += 1;
            if known.contains(&name_of(id)) {
                known_fns += 1;
                known_pairs += rs.len();
            }
            match shown.get(id) {
                Some(c) => tokens += c.prompt_tokens,
                None => {
                    unchecked_fns += 1;
                    tokens += mean_tokens;
                }
            }
            if let Some(f) = graph.get(*id) {
                let callees: BTreeSet<&String> = f.calls.iter().filter(|c| graph.find(c).is_none() && c.chars().any(|ch| ch.is_ascii_lowercase())).collect();
                undefined += callees.len();
            }
            for &i in rs {
                let k = match shown.get(id) {
                    None => "no check",
                    Some(c) => match c.rules.iter().position(|r| *r == rules[i].id) {
                        None => "absent from its check",
                        Some(p) if p < 4 => "in its check at 1-4",
                        Some(p) if p < 9 => "in its check at 5-9",
                        Some(_) => "in its check at 10-18",
                    },
                };
                *place.entry(k).or_insert(0) += 1;
            }
        }
        let more = all.values().filter(|rs| rs.len() > naming.max).count();
        let distinct: BTreeSet<usize> = sel.values().flat_map(|(_, rs)| rs.iter().copied()).collect();
        println!("\n{label}");
        println!(
            "  {} function(s) of {} named, {} pair(s), {} distinct rule(s) of {} (per function {}; {} had more than {}); {} of the named function(s) hold a known defect ({} pair(s)), {} do not",
            sel.len(),
            hunted.len(),
            pairs,
            distinct.len(),
            rules.len(),
            per.iter().map(|(n, k)| format!("{n}:{k}")).collect::<Vec<_>>().join(" "),
            more,
            naming.max,
            known_fns,
            known_pairs,
            sel.len() - known_fns
        );
        println!("  against the stored checks: {}; {} named function(s) had no check", place.iter().map(|(k, n)| format!("{k} {n}")).collect::<Vec<_>>().join(", "), unchecked_fns);
        println!(
            "  one check each: {} call(s), about {}k prompt tokens at the size of the stored checks; {:.1} callee(s) per function with no definition in the facts (macros aside)",
            sel.len(),
            tokens / 1000,
            if sel.is_empty() { 0.0 } else { undefined as f64 / sel.len() as f64 }
        );
        if let Some(r) = &followed {
            if let Some(i) = rules.iter().position(|x| x.id == *r) {
                let by: Vec<String> = sel.values().filter(|(_, rs)| rs.contains(&i)).map(|(id, _)| name_of(id)).collect();
                println!("  rule {r} names: {}", if by.is_empty() { "nothing".to_string() } else { by.join(", ") });
            }
        }
        let describe = |id: &Uuid, rs: &[usize]| -> String {
            rs.iter()
                .map(|&i| {
                    let where_ = match shown.get(id) {
                        None => "no check".to_string(),
                        Some(c) => c.rules.iter().position(|r| *r == rules[i].id).map(|p| format!("{} of {} in its check", p + 1, c.rules.len())).unwrap_or_else(|| "absent from its check".into()),
                    };
                    format!("{} [{}] {}", rules[i].id, where_, ngnomes_context::sources::clip(&rules[i].rule, 90))
                })
                .collect::<Vec<_>>()
                .join("\n      ")
        };
        for name in &asked {
            for f in graph.named(name).into_iter().filter(|f| hunted.contains(&f.id)) {
                match sel.values().find(|(id, _)| *id == f.id) {
                    Some((id, rs)) => println!("  {name}: named by {} rule(s), kept {}:\n      {}", all[id].len(), rs.len(), describe(id, rs)),
                    None => {
                        let had = followed.as_ref().and_then(|r| shown.get(&f.id).and_then(|c| c.rules.iter().position(|x| x == r)).map(|p| format!("; its check had {r} at {}", p + 1)));
                        println!("  {name}: named by no rule{}", had.unwrap_or_default());
                    }
                }
            }
        }
        if show_all {
            for (id, rs) in sel.values() {
                println!("  {}{} ({}):\n      {}", name_of(id), if known.contains(&name_of(id)) { " [known]" } else { "" }, graph.get(*id).map(|f| f.file.display().to_string()).unwrap_or_default(), describe(id, rs));
            }
        }
    }
    Ok(())
}
