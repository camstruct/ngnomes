//! Judge a stored scan's reproduction runs again with the code as it is.
//!
//! No model and no container. Every run a reproduction agent made is
//! kept as a log; this reads each one back, parses it with today's
//! `outcome::parse` and judges it with today's `tools::judge` against the
//! candidate the run was for (the report that ended the run, then each
//! misaligned access it went past, as a run is judged), and prints where
//! the verdict now differs from the one stored. A change to how output is
//! read or a match is decided can then be seen on real runs before it
//! ships.
//!
//!   cargo run --release -p ngnomes-repro --example rejudge -- DATA_DIR SCAN_ID TREE [--all] [--stand-in | --stand-in-any] [--pool] [--limit SECS]
//!
//! TREE is the scanned tree (for the candidates' source, and the lines
//! that tie a report to a candidate). Runs judged under the debugger or the
//! peer's record are reported as they were: their verdict is not in the
//! log. A run that replays an input a fuzzing campaign found is judged by
//! the own-place rule, as every layer judges one, and any other run by the
//! path rule and the report's own stacks. A run the sampler stopped at
//! its limit (twice, the run lasting to the first stop; it exits 124 well
//! within the sandbox's own time) is placed by
//! the stacks the sampler stored (`hang-record`, kept only once its seal
//! matched the run's token), read with the gap and held to the timer's
//! times of the scan's run limit (`--limit`, 60 s by default, the
//! configuration's own default); a record stored before records were sealed was kept
//! unchecked and places nothing, as a run today refuses it, and so does one
//! made under the script's earlier rules (`hang::Raw::version`): before it
//! read each stack to its end, its stacks were cut at 96 frames with no mark
//! and a call under one the compiler inlined was not followed (and before
//! that, the driver's frames with no line information were not marked); a
//! later one keyed a call under a sibling call by a frame no call site
//! changes, read no stack past main and took a frame's file from its
//! function's own only where the line table named a file outside the tree;
//! and one of version 2 took watches out of the running program (a trap
//! left in a shared object's code read as the program's own), followed
//! returns by gdb's finish breakpoints (deleted at a stop in another
//! thread), followed no callback that went on by a jump past it and read a
//! frame named after inlined code that went on by a jump at the file it was
//! inlined into; and one of version 3 left a return it had seen in the code
//! until the program's next stop, holding a loop that passed its address
//! under the debugger at each pass. A run today would read each otherwise. Where a
//! frame of the program's own code with no line information is the
//! driver's, the run's own reading of the driver's sources says
//! (`hang::DRIVER_CODE`, kept with its record), else the record's sources;
//! a run that ran
//! out of time and stored none is refused, as a run is today; and one whose exit
//! status 124 came well before its limit with no record of a stop is the
//! reproducer's own `timeout`, no timeout of the sandbox's. A run's coverage is its stored
//! dump read again for the candidate, as a run reads it today (whether the
//! dump held the project's counters among it, each document's paths read
//! in the directory its unit was compiled in), and the report's frames; a
//! run that stored no dump keeps the coverage it recorded. With --all every
//! run is listed.
//!
//! `--stand-in` measures what a verdict's predicted report would change
//! before any verdict has named one: a candidate the verifier did not
//! reject, and whose verdict names no report, is given the first report
//! its claim's text names in a sanitizer's own words ("misaligned", "use
//! after free", "null pointer"), and every run that matches only so is
//! listed as FLIP with the report it matched on. `--stand-in-any` tries
//! every report the text names. The words are a measurement's stand-in
//! for the verifier's answer, never the mechanism: a scan reads the
//! report from the verdict. A candidate promoted from a run's unexpected
//! signal has no verdict to name one, and gets none. `--pool` lists every
//! report a run showed, past or ending, that a verdict predicting exactly
//! it would turn into a match: the most a prediction could add.
//!
//! A run whose build or run command set the runtimes' options, or chose
//! sanitizer checks beyond the variant's (both of which the screen now
//! refuses), is marked `[options: …]` or `[checks: …]`, and counted: its
//! verdict was reached under options or checks the reproducer chose.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::domain::{ReachabilitySignals, ReportKind, ReproOutcome, Verdict, VulnerabilityCandidate};
use ngnomes_repro::hang;
use ngnomes_repro::outcome::{self, Observed};
use ngnomes_repro::sanitize::Variant;
use ngnomes_repro::tools::{judge, judge_went_past, ran_by_frames, Target, REPRO_DIR};
use ngnomes_repro::coverage;
use ngnomes_sandbox::CommandOutput;
use ngnomes_store::{FileStore, Store};

/// Where the tree is in the containers the runs were made in: their
/// frames name it, and the units of their coverage were compiled there.
const WORKDIR: &str = "/work";

/// A sanitizer's words for a report, as a claim may use them, and the
/// report they name.
const WORDS: &[(&str, &str)] = &[
    ("misaligned", "ubsan misaligned"),
    ("signed integer overflow", "ubsan signed-integer-overflow"),
    ("shift exponent", "ubsan shift"),
    ("left shift of", "ubsan shift"),
    ("division by zero", "ubsan division-by-zero"),
    ("index out of bounds", "ubsan index-out-of-bounds"),
    ("insufficient space for an object", "ubsan object-size"),
    ("pointer index expression", "ubsan pointer-overflow"),
    ("pointer overflow", "ubsan pointer-overflow"),
    ("null pointer", "ubsan null-pointer"),
    ("not a valid value", "ubsan invalid-value"),
    ("variable length array bound", "ubsan vla-bound"),
    ("without returning a value", "ubsan missing-return"),
    ("heap-buffer-overflow", "asan heap-buffer-overflow"),
    ("heap buffer overflow", "asan heap-buffer-overflow"),
    ("stack-buffer-overflow", "asan stack-buffer-overflow"),
    ("stack buffer overflow", "asan stack-buffer-overflow"),
    ("stack-buffer-underflow", "asan stack-buffer-underflow"),
    ("global-buffer-overflow", "asan global-buffer-overflow"),
    ("global buffer overflow", "asan global-buffer-overflow"),
    ("container-overflow", "asan container-overflow"),
    ("use-after-poison", "asan use-after-poison"),
    ("use after free", "asan heap-use-after-free"),
    ("use-after-free", "asan heap-use-after-free"),
    ("stack-use-after-return", "asan stack-use-after-return"),
    ("stack-use-after-scope", "asan stack-use-after-scope"),
    ("double free", "asan double-free"),
    ("double-free", "asan double-free"),
    ("not malloc()-ed", "asan bad-free"),
    ("alloc-dealloc-mismatch", "asan alloc-dealloc-mismatch"),
    ("memcpy-param-overlap", "asan memcpy-param-overlap"),
    ("negative-size-param", "asan negative-size-param"),
    ("requested allocation size", "asan requested-allocation-size"),
    ("allocation-size-too-big", "asan requested-allocation-size"),
    ("stack overflow", "asan stack-overflow"),
    ("stack-overflow", "asan stack-overflow"),
    ("segv", "asan SEGV"),
    ("memory leak", "lsan leak"),
    ("data race", "tsan data-race"),
    ("lock-order-inversion", "tsan lock-order-inversion"),
    ("thread leak", "tsan thread-leak"),
    ("assertion", "assertion"),
];

/// The reports a claim's own text names, in the order it names them.
fn named_reports(c: &VulnerabilityCandidate) -> Vec<&'static str> {
    let text = format!("{} {}", c.title, c.description).to_ascii_lowercase();
    let mut at: Vec<(usize, &'static str)> = WORDS.iter().filter_map(|(w, k)| text.find(w).map(|i| (i, *k))).collect();
    at.sort();
    let mut out: Vec<&'static str> = Vec::new();
    for (_, k) in at {
        if !out.contains(&k) {
            out.push(k);
        }
    }
    out
}

/// A run log as `CommandOutput::describe` wrote it, back into its parts.
/// `exit_code` is the one the run recorded: a log of a run that timed out
/// shows none.
fn output_of(log: &str, exit_code: Option<i32>) -> CommandOutput {
    let mut out = CommandOutput { command: String::new(), exit_code: None, timed_out: false, refused: false, stdout: String::new(), stderr: String::new(), duration_ms: 0 };
    let mut lines = log.lines();
    if let Some(first) = lines.next() {
        out.command = first.trim_start_matches("$ ").to_string();
    }
    if let Some(status) = lines.next() {
        out.timed_out = status.contains("timed out");
        out.exit_code = status.split("exit code ").nth(1).and_then(|r| r.split(|c: char| !(c.is_ascii_digit() || c == '-')).next()).and_then(|n| n.parse().ok());
        out.duration_ms = status.rsplit(", ").next().and_then(|r| r.trim_end_matches(']').trim_end_matches(" ms").parse().ok()).unwrap_or(0);
    }
    // A run the Docker backend once called timed out on its exit status 124
    // alone, well before its limit: the reproducer's own `timeout` ended it,
    // and the sandbox reads it as that now (`docker::ran_out`).
    let limit = log.split("exceeded its ").nth(1).and_then(|r| r.split("s timeout").next()).and_then(|n| n.parse::<u64>().ok());
    if let (true, Some(limit), Some(124)) = (out.timed_out, limit, exit_code) {
        if !ngnomes_sandbox::docker::ran_out(Some(124), out.duration_ms, std::time::Duration::from_secs(limit)) {
            (out.timed_out, out.exit_code) = (false, Some(124));
        }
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

/// A run judged as `execute_run` judges it: the report that ended it,
/// then each misaligned access it went past, with the run's coverage as
/// `reach` reads it. Returns the verdict, why, and the report it matched on.
fn judged(target: &Target, obs: &Observed, reach: &ReachabilitySignals) -> (bool, String, Option<Observed>) {
    if obs.outcome == ReproOutcome::NotReproduced {
        return (false, "no signal".into(), None);
    }
    let (matched, why) = judge(target, obs, reach);
    if matched {
        return (true, why, Some(obs.clone()));
    }
    match judge_went_past(target, obs, reach) {
        Some((k, w)) => (true, format!("{w} (a misaligned access the run went past)"), Some(outcome::went_past(obs, k))),
        None => (false, why, None),
    }
}

fn frames(obs: &Observed) -> String {
    obs.signature.as_ref().map(|s| s.frames.iter().take(4).cloned().collect::<Vec<_>>().join(" ← ")).unwrap_or_default()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let all = args.iter().any(|a| a == "--all");
    let any = args.iter().any(|a| a == "--stand-in-any");
    let stand_in = any || args.iter().any(|a| a == "--stand-in");
    let pool = args.iter().any(|a| a == "--pool");
    // The run limit the scan's reproductions ran under, which the sampler's times count to.
    let limit: u64 = args.iter().position(|a| a == "--limit").and_then(|i| args.get(i + 1)).map(|v| v.parse().expect("--limit takes seconds")).unwrap_or(60);
    let args: Vec<String> = args.iter().enumerate().filter(|(i, _)| args.get(i.wrapping_sub(1)).is_none_or(|p| p != "--limit")).map(|(_, a)| a.clone()).collect();
    let mut pooled = 0usize;
    let args: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let [dir, scan, tree] = args.as_slice() else {
        eprintln!("usage: rejudge DATA_DIR SCAN_ID TREE [--all] [--stand-in | --stand-in-any] [--pool] [--limit SECS]");
        std::process::exit(2);
    };
    let store = FileStore::open(&PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let mut graph = ngnomes_discovery::graph::Graph::of(store.functions(scan)?, store.call_edges(scan)?);
    // The API roles, as the layer's graph holds them: a release line a
    // dropped reference skipped is one that calls a releasing function.
    for r in store.api_roles(scan)? {
        graph.roles.entry(r.name.clone()).or_default().push(r);
    }
    let sources = ngnomes_context::sources::SourceCache::new(PathBuf::from(tree));
    let candidates: HashMap<uuid::Uuid, VulnerabilityCandidate> = store.candidates(scan)?.into_iter().map(|c| (c.id, c)).collect();
    let kinds: HashMap<String, String> = store.artifacts(scan)?.into_iter().map(|a| (a.id, a.kind)).collect();
    let (mut runs, mut was, mut now, mut changed, mut flips) = (0usize, 0usize, 0usize, 0usize, 0usize);
    // Runs whose commands set the runtimes' options, and runs whose
    // commands chose the sanitizer's checks: all, matched as stored, matching now.
    let (mut optioned, mut optioned_was, mut optioned_now) = (0usize, 0usize, 0usize);
    let (mut checked, mut checked_was, mut checked_now) = (0usize, 0usize, 0usize);
    let mut clusters_now: Vec<String> = Vec::new();
    let mut clusters_with: Vec<String> = Vec::new();
    let mut named = 0usize;
    for r in store.reproducers(scan)? {
        let Some(c) = candidates.get(&r.candidate) else { continue };
        let variant = if r.sanitizer == "thread" { Variant::Thread } else { Variant::AddressUndefined };
        let path = Arc::new(ngnomes_repro::agent::target_for(&graph, &sources, c, variant));
        let own = Arc::new(path.own());
        // The candidates the stand-in gives a report: one per report
        // its claim names (the first only, without --stand-in-any).
        let standing = c.verification.as_ref().is_some_and(|v| v.verdict != Some(Verdict::Rejected) && v.predicted_report.is_empty() && v.model != "execution");
        let reports: Vec<&str> = if stand_in && standing { named_reports(c).into_iter().take(if any { usize::MAX } else { 1 }).collect() } else { Vec::new() };
        named += usize::from(!reports.is_empty());
        let with: Vec<(&str, Target)> = reports
            .iter()
            .map(|k| {
                let mut t = (*path).clone();
                if let Some(v) = t.candidate.verification.as_mut() {
                    v.predicted_report = k.to_string();
                }
                (*k, t)
            })
            .collect();
        let (mut cluster_matches, mut cluster_with) = (false, false);
        // The functions the record's own sources define, for a run that
        // kept no reading of its own: a frame of the program's own code
        // with no line information is the driver's where one of them
        // defines its function. The record's sources are the matched run's,
        // or the last written, which an earlier run may not have had.
        let ids = r.artifacts.iter().filter(|id| kinds.get(*id).map(String::as_str) == Some("reproducer-source"));
        let sources: Vec<(String, String)> = r.files.iter().zip(ids).filter_map(|(p, id)| store.artifact_bytes(scan, id).ok().flatten().map(|b| (p.clone(), String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&b)).into_owned()))).collect();
        let record_driver = hang::DriverCode::of(sources.iter().map(|(p, t)| (p.as_str(), t.as_str())));
        for run in &r.runs {
            // A replay of a campaign's input by its own rule, as every layer judges it.
            let target: &Target = if run.campaign.is_some() { &own } else { &path };
            if run.observation.is_some() || run.peer.as_ref().is_some_and(|_| run.signature.as_ref().is_some_and(|s| s.tool == "peer")) {
                continue;
            }
            let Some(log) = run.artifacts.iter().find(|a| kinds.get(*a).map(String::as_str) == Some("run-log")).and_then(|a| store.artifact_bytes(scan, a).ok().flatten()) else { continue };
            let text = String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&log)).into_owned();
            let out = output_of(&text, run.exit_code);
            let mut markers: Vec<&str> = vec![WORKDIR, REPRO_DIR, target.file.as_str()];
            markers.extend(target.facts.files().iter().map(String::as_str));
            // A run made with the runtimes' log is read as it was: its
            // reports from the log alone.
            let (out, log) = match outcome::split_log(&out) {
                Some((out, log)) => (out, Some(log)),
                None => (out, None),
            };
            let mut obs = match &log {
                Some(log) => outcome::parse_logged(&out, log, &markers),
                None => outcome::parse(&out, &markers),
            };
            // A hang as a run reads it today: a run the sampler stopped is
            // placed by the stacks it stored, whatever its exit status reads
            // as alone (a stop exits 124 within the sandbox's time), where
            // the record carries the seal the run found matched and its
            // stops came at the timer's times; and a timeout by what its
            // command waited on. The driver's functions are the ones the run
            // read with that record, where it kept them.
            let driver = run.artifacts.iter().find(|a| kinds.get(*a).map(String::as_str) == Some(hang::DRIVER_CODE)).and_then(|a| store.artifact_bytes(scan, a).ok().flatten()).map(|b| hang::DriverCode::read(&String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&b)))).unwrap_or_else(|| record_driver.clone());
            let text = run.artifacts.iter().find(|a| kinds.get(*a).map(String::as_str) == Some("hang-record")).and_then(|a| store.artifact_bytes(scan, a).ok().flatten()).map(|b| String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&b)).into_owned());
            let raw = text.as_deref().and_then(ngnomes_repro::seal::sealed_body).and_then(hang::parse);
            // Stopped by the timer twice, in a run that lasted to its first
            // stop, as `tools::execute_run` reads it: a record the sampler
            // ended early, with whatever stops it took, places nothing, nor
            // does one of a program that raised a trap of its own or that a
            // stop not the timer's held; one whose program ran on a moment
            // past the limit is read by its stacks alone. A record made
            // under the script's earlier rules (`Raw::version`) places
            // nothing: its stacks and calls are not read as a run reads them
            // today.
            let first_stop_ms = limit.saturating_sub(hang::gap(limit)) * 1000;
            if let Some(raw) = raw.filter(|r| r.version.is_some_and(|v| v >= hang::VERSION) && r.stopped() && r.traps == 0 && r.held == 0 && out.duration_ms >= first_stop_ms) {
                let stall = match hang::timed(&raw, limit) {
                    Ok(()) => hang::stall(&raw, &markers, &driver, hang::gap(limit)),
                    Err(why) => hang::Stall::unsampled(format!("the stacks the debugger took are not at the timer's times: {why}")),
                };
                obs = ngnomes_repro::tools::sampled_stall(&out, log.as_deref(), &markers, &raw, stall);
            }
            if obs.outcome == ReproOutcome::HangTimeout {
                if let Some(stall) = obs.stall.as_mut() {
                    stall.waiting = hang::waiting_elsewhere(&run.run_command, &[], None, None);
                }
            }
            // The run's coverage as a run reads it today: the dump it
            // stored, read for this target, then the report's frames. A
            // run that stored no dump keeps what it recorded.
            let mut reach = run.reachability.clone();
            let dump = run.artifacts.iter().rev().find(|a| kinds.get(*a).map(String::as_str) == Some("coverage")).and_then(|a| store.artifact_bytes(scan, a).ok().flatten());
            if let Some(r) = dump.and_then(|d| coverage::reachability(&String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&d)), &target.file, &target.function, target.range, &target.coverage_lines(), &target.tree_files(), WORKDIR)) {
                reach = r;
            }
            ran_by_frames(target, &obs, &mut reach);
            let (matched, why, _) = judged(target, &obs, &reach);
            runs += 1;
            was += usize::from(run.matched_expected);
            now += usize::from(matched);
            cluster_matches |= matched;
            cluster_with |= matched;
            let commands = format!("{}\n{}", run.build_command, run.run_command);
            let options = ngnomes_repro::screen::runtime_options(&commands);
            if options.is_some() {
                optioned += 1;
                optioned_was += usize::from(run.matched_expected);
                optioned_now += usize::from(matched);
            }
            let checks = ngnomes_repro::screen::chosen_checks(&commands, &variant.flags(true));
            if checks.is_some() {
                checked += 1;
                checked_was += usize::from(run.matched_expected);
                checked_now += usize::from(matched);
            }
            let marked = format!("{}{}", options.map(|o| format!(" [options: {o}]")).unwrap_or_default(), checks.map(|o| format!(" [checks: {o}]")).unwrap_or_default());
            if matched != run.matched_expected || all {
                changed += usize::from(matched != run.matched_expected);
                println!(
                    "{} {} run {} ({}){marked}: stored {}, now {} — {} | frames: {}",
                    if matched != run.matched_expected { "CHANGED" } else { "       " },
                    &r.candidate.to_string()[..8],
                    run.iteration,
                    c.function_name,
                    if run.matched_expected { "MATCH" } else { "no match" },
                    if matched { "MATCH" } else { "no match" },
                    why.chars().take(140).collect::<String>(),
                    frames(&obs)
                );
            }
            if matched {
                continue;
            }
            if pool && c.verification.as_ref().is_some_and(|v| v.verdict != Some(Verdict::Rejected) && v.model != "execution") {
                // Every report the run showed (the one that ended it, then
                // each access it went past) that a prediction of exactly that
                // report would turn into a match: the most any verdict could add.
                let shown = obs.signature.iter().map(|_| obs.clone()).chain((0..obs.recovered.len()).map(|k| outcome::went_past(&obs, k)));
                for o in shown {
                    let Some(k) = o.signature.as_ref().and_then(|s| ReportKind::named(&if s.tool == s.kind { s.kind.clone() } else { format!("{} {}", s.tool, s.kind) })) else { continue };
                    let mut t = (*target).clone();
                    if let Some(v) = t.candidate.verification.as_mut() {
                        v.predicted_report = k.name();
                    }
                    if judge(&t, &o, &reach).0 {
                        pooled += 1;
                        println!("POOL    {} run {} ({}, {}){marked}: report `{}` | frames: {}", &r.candidate.to_string()[..8], run.iteration, c.function_name, c.family.as_str(), k.name(), frames(&o));
                    }
                }
            }
            for (k, t) in &with {
                let t = if run.campaign.is_some() { t.own() } else { t.clone() };
                let (ok, why, on) = judged(&t, &obs, &reach);
                if !ok {
                    continue;
                }
                flips += 1;
                cluster_with = true;
                let on = on.unwrap_or_default();
                println!(
                    "FLIP    {} run {} ({}, {} {:?}, stand-in `{k}`){marked}: {} | on: {} | frames: {}",
                    &r.candidate.to_string()[..8],
                    run.iteration,
                    c.function_name,
                    c.family.as_str(),
                    c.verification.as_ref().and_then(|v| v.verdict),
                    why.chars().take(160).collect::<String>(),
                    on.signature.as_ref().map(|s| s.headline.chars().take(200).collect::<String>()).unwrap_or_default(),
                    frames(&on)
                );
                break;
            }
        }
        if cluster_matches && !r.reproduced() {
            clusters_now.push(format!("{} ({})", c.function_name, &r.candidate.to_string()[..8]));
        }
        if cluster_with && !cluster_matches {
            clusters_with.push(format!("{} ({})", c.function_name, &r.candidate.to_string()[..8]));
        }
    }
    println!("\n{runs} run(s) judged again: {was} matched as stored, {now} match now, {changed} changed");
    println!("runs whose commands set the runtimes' options: {optioned} ({optioned_was} matched as stored, {optioned_now} match now)");
    println!("runs whose commands chose the sanitizer's checks: {checked} ({checked_was} matched as stored, {checked_now} match now)");
    println!("records not reproduced as stored that have a run that matches now: {} {}", clusters_now.len(), clusters_now.join(", "));
    if stand_in {
        println!("stand-in: {named} record(s) whose claim names a report; {flips} run(s) match only with it; records that match only with it: {} {}", clusters_with.len(), clusters_with.join(", "));
    }
    if pool {
        println!("pool: {pooled} report(s) a prediction of exactly that report would turn into a match");
    }
    Ok(())
}
