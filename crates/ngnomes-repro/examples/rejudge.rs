//! Judge a stored scan's reproduction runs again with the code as it is.
//!
//! No model and no container. Every run a reproduction agent made is
//! kept as a log; this reads each one back, parses it with today's
//! `outcome::parse` and judges it with today's `tools::judge` against the
//! candidate the run was for, and prints where the verdict now differs
//! from the one stored. A change to how output is read or a match is
//! decided can then be seen on real runs before it ships.
//!
//!   cargo run --release -p ngnomes-repro --example rejudge -- DATA_DIR SCAN_ID TREE [--all]
//!
//! TREE is the scanned tree (for the candidates' source). Runs judged
//! under the debugger or the peer's record are reported as they were:
//! their verdict is not in the log. A run that replays an input a fuzzing
//! campaign found is judged by the own-place rule, as every layer judges
//! one, and any other run by the path rule. With --all every run is listed.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::domain::{ReproOutcome, VulnerabilityCandidate};
use ngnomes_repro::outcome;
use ngnomes_repro::sanitize::Variant;
use ngnomes_repro::tools::{judge, REPRO_DIR};
use ngnomes_sandbox::CommandOutput;
use ngnomes_store::{FileStore, Store};

/// A run log as `CommandOutput::describe` wrote it, back into its parts.
fn output_of(log: &str) -> CommandOutput {
    let mut out = CommandOutput { command: String::new(), exit_code: None, timed_out: false, refused: false, stdout: String::new(), stderr: String::new(), duration_ms: 0 };
    let mut lines = log.lines();
    if let Some(first) = lines.next() {
        out.command = first.trim_start_matches("$ ").to_string();
    }
    if let Some(status) = lines.next() {
        out.timed_out = status.contains("timed out");
        out.exit_code = status.split("exit code ").nth(1).and_then(|r| r.split(|c: char| !(c.is_ascii_digit() || c == '-')).next()).and_then(|n| n.parse().ok());
    }
    let mut into: Option<&mut String> = None;
    for line in lines {
        match line {
            "--- stdout (tail) ---" => into = Some(&mut out.stdout),
            "--- stderr (tail) ---" => into = Some(&mut out.stderr),
            _ => {
                if let Some(s) = into.as_deref_mut() {
                    s.push_str(line);
                    s.push('\n');
                }
            }
        }
    }
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let all = args.iter().any(|a| a == "--all");
    let args: Vec<&String> = args.iter().filter(|a| *a != "--all").collect();
    let [dir, scan, tree] = args.as_slice() else {
        eprintln!("usage: rejudge DATA_DIR SCAN_ID TREE [--all]");
        std::process::exit(2);
    };
    let store = FileStore::open(&PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let graph = ngnomes_discovery::graph::Graph::of(store.functions(scan)?, store.call_edges(scan)?);
    let sources = ngnomes_context::sources::SourceCache::new(PathBuf::from(tree));
    let candidates: HashMap<uuid::Uuid, VulnerabilityCandidate> = store.candidates(scan)?.into_iter().map(|c| (c.id, c)).collect();
    let kinds: HashMap<String, String> = store.artifacts(scan)?.into_iter().map(|a| (a.id, a.kind)).collect();
    let (mut runs, mut was, mut now, mut changed) = (0usize, 0usize, 0usize, 0usize);
    let mut clusters_now: Vec<String> = Vec::new();
    for r in store.reproducers(scan)? {
        let Some(c) = candidates.get(&r.candidate) else { continue };
        let variant = if r.sanitizer == "thread" { Variant::Thread } else { Variant::AddressUndefined };
        let path = Arc::new(ngnomes_repro::agent::target_for(&graph, &sources, c, variant));
        let own = Arc::new(path.own());
        let mut cluster_matches = false;
        for run in &r.runs {
            let target = if run.campaign.is_some() { &own } else { &path };
            if run.observation.is_some() || run.peer.as_ref().is_some_and(|_| run.signature.as_ref().is_some_and(|s| s.tool == "peer")) {
                continue;
            }
            let Some(log) = run.artifacts.iter().find(|a| kinds.get(*a).map(String::as_str) == Some("run-log")).and_then(|a| store.artifact_bytes(scan, a).ok().flatten()) else { continue };
            let text = String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&log)).into_owned();
            let out = output_of(&text);
            let mut markers: Vec<&str> = vec!["/work", REPRO_DIR, target.file.as_str()];
            markers.extend(target.facts.files().iter().map(String::as_str));
            let obs = outcome::parse(&out, &markers);
            let (matched, why) = if obs.outcome == ReproOutcome::NotReproduced { (false, "no signal".to_string()) } else { judge(target, &obs, &run.reachability) };
            runs += 1;
            was += usize::from(run.matched_expected);
            now += usize::from(matched);
            cluster_matches |= matched;
            if matched != run.matched_expected || all {
                changed += usize::from(matched != run.matched_expected);
                println!(
                    "{} {} run {} ({}): stored {}, now {} — {} | frames: {}",
                    if matched != run.matched_expected { "CHANGED" } else { "       " },
                    &r.candidate.to_string()[..8],
                    run.iteration,
                    c.function_name,
                    if run.matched_expected { "MATCH" } else { "no match" },
                    if matched { "MATCH" } else { "no match" },
                    why.chars().take(140).collect::<String>(),
                    obs.signature.as_ref().map(|s| s.frames.iter().take(3).cloned().collect::<Vec<_>>().join(" ← ")).unwrap_or_default()
                );
            }
        }
        if cluster_matches && !r.reproduced() {
            clusters_now.push(format!("{} ({})", c.function_name, &r.candidate.to_string()[..8]));
        }
    }
    println!("\n{runs} run(s) judged again: {was} matched as stored, {now} match now, {changed} changed");
    println!("records not reproduced as stored that have a run that matches now: {} {}", clusters_now.len(), clusters_now.join(", "));
    Ok(())
}
