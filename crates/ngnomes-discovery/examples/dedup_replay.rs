//! Replay dedup over the raw points of a stored scan.
//!
//! No model is called. A scan stores its points after they were folded;
//! what the per-function passes raised before that is still in the
//! responses the scan kept. This reads those responses back, builds the
//! points the way the layer does, and folds them twice: by the rule as it
//! runs (`points::dedup_with`, a kept point compared by the words of its
//! own text) and by the rule as it once ran (`points::dedup_grown`, a
//! kept point compared by the words of everything it has absorbed). For
//! each it prints how many points are kept, how many raw points the
//! largest survivors stand for and from how many functions, and how many
//! claims of each family no longer have a text of their own.
//!
//! Read it for what it is. The order the points are folded in is the
//! order the scan's calls were made in, which is close to the layer's and
//! not the same; a specialist's family is taken from its prompt where the
//! text still matches this build's, and from the point's own word
//! otherwise.
//!
//!   cargo run --release -p ngnomes-discovery --example dedup_replay -- DATA_DIR SCAN_ID [FUNCTION]
//!
//! With FUNCTION, the survivors in that function are listed under each
//! rule with the titles they absorbed.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use ngnomes_core::domain::{CweFamily, FunctionRecord, VulnerabilityCandidate};
use ngnomes_core::events::Event;
use ngnomes_discovery::points::{candidate, dedup_grown, dedup_with, PointsJson};
use ngnomes_discovery::prompts;
use ngnomes_store::{FileStore, Store};
use uuid::Uuid;

/// `Function: name  (file:first-last)`, as every per-function prompt names its subject.
fn subject(prompt: &str) -> Option<(String, String, u32)> {
    let line = prompt.lines().find_map(|l| l.strip_prefix("Function: "))?;
    let (name, rest) = line.split_once(char::is_whitespace)?;
    let place = rest.trim().strip_prefix('(')?;
    let (file, lines) = place.rsplit_once(':')?;
    let first = lines.split('-').next()?.parse().ok()?;
    Some((name.to_string(), file.to_string(), first))
}

/// Which per-function pass a prompt belongs to, by the words it opens
/// with: (the source a point of it carries, the family the pass imposes).
fn pass(prompt: &str, run: usize) -> Option<(String, Option<CweFamily>)> {
    let opens = |text: &str| text.chars().take(60).collect::<String>();
    if prompt.contains(&opens(&prompts::generalist_system(true))) {
        return Some((if run == 0 { "generalist".into() } else { format!("ensemble:{}", run + 1) }, None));
    }
    if prompt.contains(&opens(&prompts::rule_check_system())) {
        return Some(("rule".into(), None));
    }
    if prompt.contains("You are a specialist in ") {
        // The family as this build words it, where the stored prompt still reads so.
        let family = CweFamily::ALL.iter().copied().find(|f| prompt.contains(&prompts::specialist_system(*f).chars().take(90).collect::<String>()));
        return Some((family.map(|f| format!("specialist:{}", f.as_str())).unwrap_or_else(|| "specialist".into()), family));
    }
    None
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, scan, rest @ ..] = args.as_slice() else {
        eprintln!("usage: dedup_replay DATA_DIR SCAN_ID [FUNCTION]");
        std::process::exit(2);
    };
    let store = FileStore::open(&PathBuf::from(dir))?;
    let scan = Uuid::parse_str(scan)?;
    let functions = store.functions(scan)?;
    let by_place: HashMap<(String, String, u32), &FunctionRecord> = functions.iter().map(|f| ((f.name.clone(), f.file.to_string_lossy().into_owned(), f.line_start), f)).collect();
    let mut callers: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for e in store.call_edges(scan)? {
        if let Some(to) = e.to {
            callers.entry(to).or_default().push(e.from);
        }
    }
    // Model prompts and answers are stored compressed.
    let text = |id: &str| store.artifact_bytes(scan, id).ok().flatten().map(|b| String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&b)).into_owned());

    // The raw points, per function in the order its calls were made.
    let mut order: Vec<Uuid> = Vec::new();
    let mut raised: HashMap<Uuid, Vec<VulnerabilityCandidate>> = HashMap::new();
    let mut generalist_runs: HashMap<Uuid, usize> = HashMap::new();
    let (mut calls, mut unread) = (0usize, 0usize);
    for event in store.events(scan)? {
        if event.layer != "discovery" {
            continue;
        }
        let Event::ModelCall { prompt_artifact: Some(prompt), response_artifact: Some(response), .. } = &event.event else { continue };
        let Some(prompt) = text(prompt) else { continue };
        let Some(f) = subject(&prompt).and_then(|place| by_place.get(&place).copied()) else { continue };
        let run = generalist_runs.get(&f.id).copied().unwrap_or(0);
        let Some((source, family)) = pass(&prompt, run) else { continue };
        if source == "generalist" || source.starts_with("ensemble:") {
            *generalist_runs.entry(f.id).or_default() += 1;
        }
        calls += 1;
        let Some(parsed) = text(response).and_then(|t| serde_json::from_str::<PointsJson>(ngnomes_llm::strip_code_fence(&t)).ok()) else {
            unread += 1;
            continue;
        };
        if !raised.contains_key(&f.id) {
            order.push(f.id);
        }
        let points = raised.entry(f.id).or_default();
        for p in parsed.points {
            // A rule check's point without its rule is dropped by the layer too.
            if source == "rule" && p.rule.trim().is_empty() && p.passage_quote.trim().is_empty() {
                continue;
            }
            let hint = family.or(if source == "rule" && CweFamily::parse(&p.family).is_none() { Some(CweFamily::Logic) } else { None });
            points.extend(candidate(p, f, &source, hint, None));
        }
    }
    let raw: Vec<VulnerabilityCandidate> = order.iter().flat_map(|id| raised.remove(id).unwrap_or_default()).collect();
    println!("{} per-function call(s) read back ({} with an answer that does not parse), {} raw point(s) in {} function(s); the scan stored {} point(s)", calls, unread, raw.len(), order.len(), store.candidates(scan)?.len());
    if raw.is_empty() {
        return Ok(());
    }

    // Which raw points a survivor stands for cannot be read from it: it
    // keeps one text. So each rule is run on points that carry their own
    // number as a trigger condition, which every merge unions.
    let numbered: Vec<VulnerabilityCandidate> = raw.iter().enumerate().map(|(i, p)| VulnerabilityCandidate { trigger_conditions: vec![format!("#{i}")], ..p.clone() }).collect();
    let listed = rest.first();
    for (name, kept) in [("a kept point compared by its own words (the rule as it runs)", dedup_with(numbered.clone(), &callers)), ("by the words of everything it absorbed (the rule as it once ran)", dedup_grown(numbered.clone(), &callers))] {
        let members = |p: &VulnerabilityCandidate| p.trigger_conditions.iter().filter_map(|c| c.strip_prefix('#').and_then(|n| n.parse::<usize>().ok())).collect::<Vec<_>>();
        let mut sizes: Vec<(usize, usize, &str)> = kept.iter().map(|p| {
            let m = members(p);
            let mut from: Vec<Option<Uuid>> = m.iter().map(|i| raw[*i].function).collect();
            from.sort();
            from.dedup();
            (m.len(), from.len(), p.function_name.as_str())
        }).collect();
        sizes.sort_by(|a, b| b.cmp(a));
        // A claim has lost its text when the survivor it went into reads otherwise.
        let mut lost: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
        for p in &kept {
            for i in members(p) {
                let entry = lost.entry(raw[i].family.as_str()).or_default();
                entry.1 += 1;
                if raw[i].title != p.title {
                    entry.0 += 1;
                }
            }
        }
        let mut per_function: HashMap<Option<Uuid>, usize> = HashMap::new();
        for p in &kept {
            *per_function.entry(p.function).or_default() += 1;
        }
        println!("\n{name}");
        println!("  kept {} point(s); in a function at most {}, more than three in {} of {}", kept.len(), per_function.values().max().copied().unwrap_or(0), per_function.values().filter(|n| **n > 3).count(), per_function.len());
        println!("  the largest survivors stand for {} raw point(s); {} survivor(s) hold points of more than one function", sizes.iter().take(4).map(|s| format!("{} (from {} function(s), now in {})", s.0, s.1, s.2)).collect::<Vec<_>>().join(", "), sizes.iter().filter(|s| s.1 > 1).count());
        println!("  claims without a text of their own, by family: {}", lost.iter().map(|(f, (gone, all))| format!("{f} {gone}/{all}")).collect::<Vec<_>>().join(", "));
        if let Some(function) = listed {
            for p in kept.iter().filter(|p| &p.function_name == function) {
                println!("  [{}] {} (score {:.2}; {} raw)", p.family.as_str(), p.title, p.score, members(p).len());
                for i in members(p).into_iter().filter(|i| raw[*i].title != p.title) {
                    println!("        absorbed: [{}] {} ({})", raw[i].family.as_str(), raw[i].title, raw[i].function_name);
                }
            }
        }
    }
    Ok(())
}
