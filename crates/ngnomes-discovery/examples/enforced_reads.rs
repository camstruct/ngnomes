//! Whether a stored scan's decision investigations read the functions
//! their rules name.
//!
//! No model is called and nothing is written: the scan's directory is
//! read as files, not opened as a store, so it can be pointed at a
//! bench's cache or at a scan that is still running. For every decision
//! investigation the scan ran, this finds its task among the stored
//! prompts, takes the rules the task carried, and lists the starting
//! function's direct callees that one of those rules names
//! (`rules::CalleeNaming`), with what the agent had done with each when it
//! first submitted: read it (`function_source`, or a `read_file` range
//! that holds all of it), seen part of it, or not opened it. It ends with
//! how many investigations left a named function unread, and how many
//! functions would be decision targets of their own if every named callee
//! that started no decision investigation of the scan became one.
//!
//!   cargo run -p ngnomes-discovery --example enforced_reads -- SCAN_DIR [--all]
//!
//! `--all` lists every investigation, not only those that left a named
//! function unread.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use ngnomes_context::sources::SourceCache;
use ngnomes_core::domain::{CallEdge, FunctionRecord, ProjectRule};
use ngnomes_core::events::{Event, ScanEvent};
use ngnomes_discovery::graph::Graph;
use ngnomes_discovery::prompts::HUNT_SYSTEM;
use ngnomes_discovery::rules::{CalleeNaming, Readable};
use serde_json::Value;
use uuid::Uuid;

fn lines<T: serde::de::DeserializeOwned>(path: &Path) -> Vec<T> {
    std::fs::read_to_string(path).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// What the agent had done with a function when it first submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Seen {
    Read,
    Part,
    Unread,
}

struct Investigation {
    seq: u64,
    label: String,
    first_tool: u64,
    tools: Vec<(String, Value, String, Option<String>)>,
    tokens: u64,
    steps: u32,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let all = args.iter().any(|a| a == "--all");
    let Some(dir) = args.iter().find(|a| !a.starts_with("--")) else {
        eprintln!("usage: enforced_reads SCAN_DIR [--all]");
        std::process::exit(2);
    };
    let dir = PathBuf::from(dir);
    let run: Value = serde_json::from_slice(&std::fs::read(dir.join("run.json"))?)?;
    let root = PathBuf::from(run["scope"]["root"].as_str().unwrap_or("."));
    let functions: Vec<FunctionRecord> = lines(&dir.join("functions.jsonl"));
    let edges: Vec<CallEdge> = lines(&dir.join("call_edges.jsonl"));
    let rules: Vec<ProjectRule> = serde_json::from_slice(&std::fs::read(dir.join("project_rules.json")).unwrap_or_default()).unwrap_or_default();
    let events: Vec<ScanEvent> = lines(&dir.join("events.jsonl"));
    let graph = Graph::of(functions, edges);
    let sources = SourceCache::new(root.clone());
    let naming = CalleeNaming::new(&rules, graph.functions.iter().map(|f| f.name.as_str()));
    let rule_at: HashMap<&str, usize> = rules.iter().enumerate().map(|(i, r)| (r.id.as_str(), i)).collect();
    let text = |id: &str| -> Option<String> {
        let safe: String = id.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        let bytes = std::fs::read(dir.join("artifacts").join(safe)).ok()?;
        Some(String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&bytes)).into_owned())
    };

    // The decision investigations, their tool calls, and the scan's model calls.
    let mut runs: BTreeMap<Uuid, Investigation> = BTreeMap::new();
    let mut calls: Vec<(u64, String)> = Vec::new();
    let mut scan_starts: Vec<u64> = Vec::new();
    for e in &events {
        match (&e.event, e.agent) {
            (Event::AgentStarted { label, .. }, Some(agent)) if label.starts_with("investigate decision: ") => {
                runs.insert(agent, Investigation { seq: e.seq, label: label.clone(), first_tool: u64::MAX, tools: Vec::new(), tokens: 0, steps: 0 });
            }
            (Event::ToolCall { tool, args, result, result_artifact, .. }, Some(agent)) => {
                if let Some(r) = runs.get_mut(&agent) {
                    r.first_tool = r.first_tool.min(e.seq);
                    r.tools.push((tool.clone(), serde_json::from_str(args).unwrap_or(Value::Null), result.clone(), result_artifact.clone()));
                }
            }
            (Event::AgentFinished { steps, tokens, .. }, Some(agent)) => {
                if let Some(r) = runs.get_mut(&agent) {
                    (r.steps, r.tokens) = (*steps, *tokens);
                }
            }
            (Event::ModelCall { prompt_artifact: Some(p), .. }, _) if e.layer == "discovery" => calls.push((e.seq, p.clone())),
            (Event::ScanStarted { .. }, _) => scan_starts.push(e.seq),
            _ => {}
        }
    }
    for r in runs.values_mut().filter(|r| r.first_tool == u64::MAX) {
        r.first_tool = scan_starts.iter().copied().find(|s| *s > r.seq).unwrap_or(u64::MAX - 1);
    }
    // An agent's first tool call answers its own first model call: the
    // agents are matched in the order of that tool call, each to the
    // latest first-call prompt of its question before it.
    let opening: String = HUNT_SYSTEM.chars().take(60).collect();
    let mut order: Vec<&Investigation> = runs.values().collect();
    order.sort_by_key(|r| r.first_tool);
    let mut used: HashSet<u64> = HashSet::new();
    let mut tasks: Vec<(&Investigation, String)> = Vec::new();
    for r in order {
        let name = r.label.trim_start_matches("investigate decision: ");
        let (name, again, second) = match (name.strip_suffix(" (asked again)"), name.strip_suffix(" (second run)")) {
            (Some(n), _) => (n, true, false),
            (_, Some(n)) => (n, false, true),
            _ => (name, false, false),
        };
        let found = calls.iter().rev().filter(|(seq, _)| *seq > r.seq && *seq <= r.first_tool && !used.contains(seq)).find_map(|(seq, p)| {
            let t = text(p)?;
            let user = t.split_once("\n=== user ===\n")?.1.to_string();
            let first = t.contains(&opening) && !t.contains("\n=== assistant ===\n") && user.contains(&format!("WHAT THE FACTS SHOW\n`{name}` ("));
            // A second run that started beside the first was told nothing of it.
            let fits = again == user.contains("WHAT IS ALREADY KNOWN") && (second || !user.contains("WHAT A FIRST RUN ALREADY TESTED"));
            (first && fits).then_some((*seq, user))
        });
        if let Some((seq, user)) = found {
            used.insert(seq);
            tasks.push((r, user));
        }
    }
    tasks.sort_by_key(|(r, _)| r.seq);

    // Every function of a file, for the ranges `read_file` and `grep` show.
    let mut in_file: HashMap<&Path, Vec<&FunctionRecord>> = HashMap::new();
    for f in &graph.functions {
        in_file.entry(f.file.as_path()).or_default().push(f);
    }
    let range = |f: &FunctionRecord| -> Option<(usize, usize, usize)> {
        let bytes = std::fs::read(root.join(&f.file)).ok()?;
        let starts: Vec<usize> = std::iter::once(0).chain(bytes.iter().enumerate().filter(|(_, b)| **b == b'\n').map(|(i, _)| i + 1)).collect();
        let from = *starts.get((f.line_start as usize).checked_sub(1)?)?;
        Some((from, starts.get(f.line_end as usize).copied().unwrap_or(bytes.len()), bytes.len()))
    };
    let (mut sites, mut unread, mut refused, mut submitted) = (0usize, 0usize, 0usize, 0usize);
    let mut starts: BTreeSet<String> = BTreeSet::new();
    let mut named: BTreeSet<String> = BTreeSet::new();
    let mut shown: Vec<String> = Vec::new();
    for (r, task) in &tasks {
        let Some(submit) = r.tools.iter().position(|t| t.0 == "submit_findings") else { continue };
        // The function the task shows in full is the last one it heads.
        let Some(start) = task.lines().rev().find_map(|l| {
            let (name, place) = l.strip_prefix("=== ")?.strip_suffix(" ===")?.split_once(" (")?;
            let (file, lines) = place.strip_suffix(')')?.rsplit_once(':')?;
            let first: u32 = lines.split('-').next()?.parse().ok()?;
            graph.functions.iter().find(|f| f.name == name && f.file == Path::new(file) && f.line_start == first)
        }) else {
            continue;
        };
        submitted += 1;
        starts.insert(start.name.clone());
        let brief = task.find("=== rules this code is held to").map(|at| &task[at..]).unwrap_or("");
        let held: Vec<usize> = brief.lines().filter_map(|l| l.strip_prefix("--- rule ")?.split_once(' ')).filter_map(|(id, _)| rule_at.get(id).copied()).collect();
        let mut readable_ids: Vec<Uuid> = vec![start.id];
        for c in graph.callees.get(&start.id).into_iter().flatten() {
            if !readable_ids.contains(c) {
                readable_ids.push(*c);
            }
        }
        let bodies: Vec<(Uuid, &str, String)> = readable_ids.iter().filter_map(|id| graph.get(*id)).map(|f| (f.id, f.name.as_str(), sources.function(f))).collect();
        let readable: Vec<Readable> = bodies.iter().map(|(id, name, body)| Readable { id: *id, name, body }).collect();
        let enforced = naming.enforced_in(&held, &readable);

        // What the agent had read when it first submitted.
        let mut seen: HashMap<Uuid, Seen> = HashMap::new();
        let mut note = |id: Uuid, s: Seen| {
            let e = seen.entry(id).or_insert(s);
            *e = (*e).min(s);
        };
        for (tool, args, result, artifact) in &r.tools[..submit] {
            match tool.as_str() {
                "function_source" => {
                    let all = graph.named_in(args["name"].as_str().unwrap_or("").trim(), args["file"].as_str());
                    if let Some(first) = all.first() {
                        for f in all.iter().take(5).filter(|f| f.file == first.file) {
                            note(f.id, Seen::Read);
                        }
                    }
                }
                "read_file" => {
                    let path = args["path"].as_str().unwrap_or("").trim().trim_start_matches("./");
                    let offset = args["offset"].as_u64().unwrap_or(0) as usize;
                    let max = (args["max_bytes"].as_u64().unwrap_or(20_000) as usize).clamp(1, 100_000);
                    for f in in_file.get(Path::new(path)).into_iter().flatten() {
                        if let Some((from, to, len)) = range(f) {
                            let end = (offset + max).min(len);
                            if offset <= from && to <= end {
                                note(f.id, Seen::Read);
                            } else if from < end && offset < to {
                                note(f.id, Seen::Part);
                            }
                        }
                    }
                }
                "grep" => {
                    let full = artifact.as_deref().and_then(&text).unwrap_or_else(|| result.clone());
                    for hit in full.lines() {
                        let mut parts = hit.splitn(3, ':');
                        let (Some(path), Some(line)) = (parts.next(), parts.next().and_then(|n| n.trim().parse::<u32>().ok())) else { continue };
                        for f in in_file.get(Path::new(path)).into_iter().flatten().filter(|f| f.line_start <= line && line <= f.line_end) {
                            note(f.id, Seen::Part);
                        }
                    }
                }
                _ => {}
            }
        }
        let mut lines_out: Vec<String> = Vec::new();
        let mut left = 0usize;
        let mut by_function: BTreeMap<Uuid, (Vec<&str>, BTreeSet<&str>)> = BTreeMap::new();
        for e in enforced.iter().filter(|e| e.function != start.id) {
            let entry = by_function.entry(e.function).or_default();
            entry.0.push(rules[e.rule].id.as_str());
            entry.1.extend(e.words.iter().map(String::as_str));
        }
        for (id, (ids, words)) in &by_function {
            let Some(f) = graph.get(*id) else { continue };
            let s = seen.get(id).copied().unwrap_or(Seen::Unread);
            sites += 1;
            named.insert(f.name.clone());
            if s != Seen::Read {
                unread += 1;
                left += 1;
            }
            lines_out.push(format!("      {:<34} {:<6} rules {} by {}", f.name, match s { Seen::Read => "read", Seen::Part => "part", Seen::Unread => "unread" }, ids.join(","), words.iter().copied().collect::<Vec<_>>().join(",")));
        }
        refused += usize::from(left > 0);
        if all || left > 0 {
            shown.push(format!("  {} ({} rules in the task, {} callees, {} named, {} not read; {} steps, {}k tokens)\n{}", r.label, held.len(), readable.len() - 1, by_function.len(), left, r.steps, r.tokens / 1000, lines_out.join("\n")));
        }
    }
    println!("{} decision investigation(s) with a task and a submission; {} named callee site(s), {} not read when the agent first submitted; {} investigation(s) left one unread", submitted, sites, unread, refused);
    let followups: Vec<&String> = named.iter().filter(|n| !starts.contains(*n)).collect();
    println!("{} function(s) named; {} started no decision investigation of this scan: {}", named.len(), followups.len(), followups.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "));
    for s in shown {
        println!("{s}");
    }
    Ok(())
}
