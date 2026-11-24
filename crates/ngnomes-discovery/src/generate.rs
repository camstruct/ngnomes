//! Scheduling and the generation passes (generalist + specialists).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::{DiscoveryConfig, Tier};
use ngnomes_core::domain::{CweFamily, RiskLevel, Trigger, Trust, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use uuid::Uuid;

use crate::corpus::Corpus;
use crate::graph::Graph;
use crate::history::History;
use crate::rules::Ledger;
use crate::points::{candidate, PointsJson};
use crate::prompts::{arm_difference_line, generalist_system, history_system, rule_check_system, specialist_system, ARM_DIFFERENCES_HEADING};
use crate::signals;

pub struct Plan {
    /// Function ids in scheduling order (core pool first).
    pub functions: Vec<Uuid>,
    pub core: usize,
}

/// FuzzingBrain's matrix: core pool (subsystem entry/core functions,
/// touchers of the top shared objects, high-risk subsystems) first.
pub fn schedule(graph: &Graph, cfg: &DiscoveryConfig, in_scope: &BTreeSet<std::path::PathBuf>) -> Plan {
    let core_names: BTreeSet<&str> = graph.subsystems.iter().flat_map(|s| s.entry_functions.iter().chain(s.core_functions.iter()).map(String::as_str)).collect();
    let top_object_touchers: BTreeSet<Uuid> = graph.objects.iter().take(5).flat_map(|o| o.touched_by.iter().map(|t| t.function)).collect();
    let mut core = Vec::new();
    let mut general = Vec::new();
    for f in graph.functions.iter().filter(|f| graph.units.contains_key(&f.id) && in_scope.contains(&f.file)) {
        let high_risk = graph.subsystem_of(f).map(|(_, r)| r == RiskLevel::High).unwrap_or(false);
        if core_names.contains(f.name.as_str()) || top_object_touchers.contains(&f.id) || high_risk || f.entry.is_some() {
            core.push(f);
        } else {
            general.push(f);
        }
    }
    let depth = |f: &&ngnomes_core::domain::FunctionRecord| f.call_depth.unwrap_or(u32::MAX);
    core.sort_by_key(|f| (depth(f), f.name.clone()));
    general.sort_by_key(|f| (depth(f), f.name.clone()));
    let n_core = core.len();
    let mut functions: Vec<Uuid> = core.into_iter().chain(general).map(|f| f.id).collect();
    functions.truncate(cfg.max_functions);
    Plan { functions, core: n_core.min(cfg.max_functions) }
}

pub struct Generated {
    /// The stored points of this scan, then the ones raised now.
    pub points: Vec<VulnerabilityCandidate>,
    /// Functions whose points were already in the store from an earlier,
    /// interrupted run of this scan and were not hunted again.
    pub resumed: usize,
    pub generalist_calls: u32,
    pub specialist_calls: u32,
    pub specialist_families: String,
    /// Variant hunts against the project's past fixes.
    pub history_calls: u32,
    /// Functions checked against the rules that govern them.
    pub rule_calls: u32,
    pub model_off: Option<String>,
    /// Functions not hunted because the time budget ran low.
    pub skipped_for_time: usize,
    /// Functions whose model call failed; a resumed run hunts them again.
    pub model_errors: usize,
}

enum FnResult {
    Points { points: Vec<VulnerabilityCandidate>, generalist_calls: u32, specialist_calls: u32, history_calls: u32, rule_calls: u32, families: BTreeSet<CweFamily> },
    ModelOff(String),
    /// Not started: the layer's time budget is nearly spent.
    Skipped,
}

/// The per-function prompt body: Layer 2's self-contained context plus
/// the unit annotation and corpus examples.
pub(crate) fn function_prompt(ctx: &LayerContext, graph: &Graph, facts: &ngnomes_analysis::Facts, sources: &SourceCache, f: &ngnomes_core::domain::FunctionRecord, corpus: &Corpus, family: Option<CweFamily>) -> String {
    let briefing = graph.briefings.get(&f.file).map(|b| b.summary.as_str());
    let (context, _) = ngnomes_context::units::context_for(ctx, facts, sources, f, briefing);
    let mut p = String::new();
    if let Some(u) = graph.units.get(&f.id) {
        p.push_str("=== annotation (Layer 2) ===\n");
        p.push_str(&format!("purpose: {}\n", u.purpose));
        for i in &u.inputs {
            p.push_str(&format!("input {} [{:?}]: {}\n", i.name, i.trust, i.note));
        }
        for (label, items) in [("size relations", &u.size_relations), ("null assumptions", &u.null_assumptions), ("ownership", &u.ownership), ("side effects", &u.side_effects), ("error paths", &u.error_paths), ("risk notes", &u.risk_notes)] {
            if !items.is_empty() {
                p.push_str(&format!("{label}:\n  {}\n", items.join("\n  ")));
            }
        }
        for a in &u.assumes_of_callees {
            p.push_str(&format!("assumes of {}: {}\n", a.callee, a.assumption));
        }
    }
    if let Some((name, risk)) = graph.subsystem_of(f) {
        p.push_str(&format!("subsystem: {name} (risk {risk:?})\n"));
    }
    let path = graph.path_to_entry(f.id);
    if !path.is_empty() {
        p.push_str(&format!("path from entry point: {}\n", path.join(" → ")));
    }
    // What the callees do with memory in this project: without it a call
    // to the project's own `free` reads like any other call.
    if ctx.config.context.roles {
        let roles = graph.callee_roles(f);
        if !roles.is_empty() {
            p.push_str("memory roles of the functions called here:\n");
            for r in roles.iter().take(MAX_ROLE_LINES) {
                p.push_str(&format!("  {r}\n"));
            }
        }
    }
    // What the callers count on. Each caller was annotated alone and
    // wrote down what it takes this function to guarantee; whether the
    // function does is a question only this side can answer.
    if let Some(assumed) = graph.assumed.get(&f.name) {
        p.push_str("what callers assume this function guarantees (each stated by a caller that relies on it; check whether the code below really does):\n");
        for (caller, assumption) in assumed.iter().take(MAX_ASSUMPTION_LINES) {
            p.push_str(&format!("  {caller}: {}\n", ngnomes_context::sources::cap(assumption, 300)));
        }
    }
    // Who produced the state this function trusts.
    if ctx.config.discovery.field_flows {
        let flows = graph.flows.consumed_by(f, MAX_FLOW_LINES);
        if !flows.is_empty() {
            p.push_str("fields read here and written elsewhere (the writer decides whether the value can be trusted):\n");
            for fl in &flows {
                p.push_str(&format!("  {}.{} ← {}\n", fl.type_name, fl.field, fl.writers.join(", ")));
            }
        }
    }
    // And who counts on the state this function leaves behind.
    if ctx.config.discovery.field_flows {
        let made = graph.flows.produced_by(f, MAX_FLOW_LINES);
        if !made.is_empty() {
            p.push_str("fields written here and read elsewhere (each reader counts on the value on every path that leaves this function, the ones that do not write it included):\n");
            for m in &made {
                p.push_str(&format!("  {}.{} → {}{}\n", m.type_name, m.field, m.readers.iter().take(5).cloned().collect::<Vec<_>>().join(", "), if m.sole_writer { " (written nowhere else)" } else { "" }));
            }
        }
    }
    // A step its callers guard with a flag it sets only further down.
    if ctx.config.discovery.field_flows {
        let guarded = graph.set_below(f, MAX_GUARD_LINES);
        if !guarded.is_empty() {
            p.push_str("state the callers test before calling this function, which it sets only through a function it calls (does every path through this function reach that write, and what do the callers do when it does not?):\n");
            for g in &guarded {
                p.push_str(&format!("  {}.{}: tested by {}; written only in {}\n", g.type_name, g.field, g.tested_by.iter().take(4).cloned().collect::<Vec<_>>().join(", "), g.written_in.join(", ")));
            }
        }
    }
    // What this function hands on that someone else will release.
    if ctx.config.discovery.field_flows {
        let held = graph.held_by(f, MAX_HELD_LINES);
        if !held.is_empty() {
            p.push_str("members handed on here that another function releases (whatever keeps the pointer must not outlive that release):\n");
            for h in &held {
                p.push_str(&format!("  {}.{} → {}; released in {}\n", h.type_name, h.field, h.handed_to.join(", "), h.released_in.iter().take(4).cloned().collect::<Vec<_>>().join(", ")));
            }
        }
    }
    // A check of this side's own state that one arm of a dispatch makes on
    // the way to a call and a sibling arm does not.
    if ctx.config.discovery.arm_differences {
        p.push_str(&arms_block(sources, f));
    }
    // What the names it tests against are worth. A bound cannot be
    // judged against a name: whether a length fits a buffer, or a count
    // an array, is in a definition somewhere else in the tree.
    if ctx.config.discovery.definitions {
        let defined = graph.definitions_used(&f.file, &sources.function(f), MAX_DEFINITION_LINES);
        if !defined.is_empty() {
            p.push_str(&format!("{DEFINITIONS_HEADING}:\n"));
            for d in &defined {
                p.push_str(&format!("  {d}\n"));
            }
        }
    }
    for o in graph.objects.iter().filter(|o| o.touched_by.iter().any(|t| t.function == f.id)).take(2) {
        if let Some(n) = &o.narrative {
            p.push_str(&format!("\nshared object {}: ownership: {}; invariants: {}; race-prone: {}\n", o.type_name, n.ownership, n.invariants.join("; "), n.race_prone_fields.join("; ")));
        }
    }
    let examples = corpus.examples(family, ctx.config.discovery.corpus_examples);
    if !examples.is_empty() {
        p.push_str("\n=== points confirmed earlier in this project (for calibration of detail and score only: they are not a list of what to look for, and most defects look like none of them) ===\n");
        p.push_str(&examples);
    }
    p.push_str("\n=== context ===\n");
    p.push_str(&context);
    p
}

/// Arm differences shown with one function, at most: a bound on the
/// prompt, which no function of the trees the display was replayed on
/// reaches (the largest had 34).
pub const MAX_ARM_LINES: usize = 40;
/// Lines a quote of a test may run to while it is too short to quote.
const MAX_QUOTE_LINES: u32 = 3;
/// Characters of a quoted test shown.
const MAX_QUOTE_CHARS: usize = 200;

/// Lines of a function from `line` on, as the prompts quote them:
/// whitespace collapsed, the one line or, while that is shorter than a
/// quote must be (`verify::MIN_QUOTE_CHARS`), the lines after it too,
/// never past the function's end. A finding or a verdict that copies it
/// is a passage code finds in the function (`verify::in_function`) and in
/// its file. Empty for a line outside the function.
pub(crate) fn quotable(sources: &SourceCache, f: &ngnomes_core::domain::FunctionRecord, line: u32) -> String {
    if line < f.line_start || line > f.line_end {
        return String::new();
    }
    let mut end = line;
    loop {
        let text = crate::verify::squeeze(&sources.span(&f.file, line, end));
        if text.chars().count() >= crate::verify::MIN_QUOTE_CHARS || end >= f.line_end || end - line + 1 >= MAX_QUOTE_LINES {
            // The head of a long line is a passage of it all the same.
            return text.chars().take(MAX_QUOTE_CHARS).collect::<String>().trim_end().to_string();
        }
        end += 1;
    }
}

/// A function's arm differences as the prompts show them: every one, up
/// to `max`, in the order the facts record them, each with the line of
/// the test one arm makes and that line's text the first time it is
/// shown. Past `max`, the differences kept are those whose call the
/// smallest share of its arms makes without the test (a check most arms
/// make and one leaves out, before a check one arm makes and most never
/// need), then the earliest; the count of the rest is returned with the
/// lines.
pub(crate) fn arm_lines(sources: &SourceCache, f: &ngnomes_core::domain::FunctionRecord, max: usize) -> (Vec<String>, usize) {
    let shown: Vec<&ngnomes_core::domain::ArmDifference> = f.arm_differences.iter().filter(|d| !d.with.is_empty() && !d.without.is_empty()).collect();
    let mut kept: Vec<usize> = (0..shown.len()).collect();
    if shown.len() > max {
        // A share compared without division: a/(a+b) < c/(c+d) as a(c+d) < c(a+b).
        let share = |d: &ngnomes_core::domain::ArmDifference| (d.without.len(), d.with.len() + d.without.len());
        kept.sort_by(|&a, &b| {
            let ((wa, na), (wb, nb)) = (share(shown[a]), share(shown[b]));
            (wa * nb).cmp(&(wb * na)).then(a.cmp(&b))
        });
        kept.truncate(max);
        kept.sort_unstable();
    }
    let mut quoted = std::collections::HashSet::new();
    let lines = kept
        .iter()
        .map(|&k| {
            let d = shown[k];
            let first = &d.with[0];
            let line = first.test_line.unwrap_or(first.call_line);
            let quote = if quoted.insert(line) { quotable(sources, f, line) } else { String::new() };
            arm_difference_line(d, &quote)
        })
        .collect();
    (lines, shown.len() - kept.len())
}

/// The heading and the lines of a function's arm differences, or nothing
/// when it has none: for the per-function passes, the triage, the
/// verifier and an investigation that starts in the function. Every
/// difference is shown, up to `MAX_ARM_LINES`, and the block says how
/// many it leaves out.
pub fn arms_block(sources: &SourceCache, f: &ngnomes_core::domain::FunctionRecord) -> String {
    arms_block_with(sources, f, MAX_ARM_LINES)
}

/// `arms_block` with at most `max` lines.
fn arms_block_with(sources: &SourceCache, f: &ngnomes_core::domain::FunctionRecord, max: usize) -> String {
    let (lines, left_out) = arm_lines(sources, f, max);
    if lines.is_empty() {
        return String::new();
    }
    let mut s = format!("{ARM_DIFFERENCES_HEADING}:\n");
    for l in lines {
        s.push_str(&format!("  {l}\n"));
    }
    if left_out > 0 {
        s.push_str(&format!("  (and {left_out} more, not shown: calls that a larger share of their arms make without the test)\n"));
    }
    s
}

/// A logic point the generalist scored at least this much sends the
/// function to the logic specialist, whatever the function is called.
pub const LOGIC_POINT_SCORE: f32 = 0.3;

/// Lines of callee roles and of field producers in one function prompt.
const MAX_ROLE_LINES: usize = 16;
const MAX_FLOW_LINES: usize = 8;
/// Definitions of the macros a function uses, shown with it.
pub(crate) const MAX_DEFINITION_LINES: usize = 12;
/// What those definitions are. They are read from the tree, not from the
/// build: the function's own file's where it has one, else a header's,
/// whether or not the file includes it, and nothing says which of a
/// name's definitions the build configuration chose.
pub(crate) const DEFINITIONS_HEADING: &str = "definitions of the constants and macros used here, as the tree defines them (a header's whether or not this file includes it; where a name has more than one, which applies depends on the build)";
/// Fields a function's callers test and it sets only further down, shown per function.
const MAX_GUARD_LINES: usize = 3;
/// Members handed on while another function releases them, shown per function.
const MAX_HELD_LINES: usize = 6;
const MAX_ASSUMPTION_LINES: usize = 8;

/// Whether provider failures mean the model is gone rather than that a
/// few calls failed: nothing succeeded at all, or more than a tenth of
/// the attempts (and at least three) failed. A lone failure among
/// thousands of calls leaves its function for a resumed run.
pub fn model_stopped(succeeded: usize, failed: usize) -> bool {
    failed > 0 && (succeeded == 0 || (failed >= 3 && failed * 10 >= succeeded + failed))
}

/// Generation stops starting new functions past this fraction of the
/// layer budget, leaving the rest for verification and persistence.
pub const GENERATION_DEADLINE: f64 = 0.6;

/// Artifact kind marking a hunted function that has no points in the
/// store (it produced none, or dedup merged them all into another
/// function's); its `created_by` is `discovery/<function id>`.
const HUNTED_EMPTY: &str = "hunted-empty";

/// Functions marked as hunted without a stored point.
pub fn marked_hunted(ctx: &LayerContext) -> Result<BTreeSet<Uuid>> {
    Ok(ctx.store.artifacts(ctx.scan)?.iter().filter(|a| a.kind == HUNTED_EMPTY).filter_map(|a| a.created_by.strip_prefix("discovery/").and_then(|s| s.parse::<Uuid>().ok())).collect())
}

/// Keep the functions whose points dedup merged away from being hunted
/// again by a resumed run: `raw` are the points before dedup, `kept`
/// after. Returns how many were marked.
pub fn mark_merged(ctx: &LayerContext, raw: &BTreeSet<Uuid>, kept: &[VulnerabilityCandidate]) -> Result<usize> {
    let kept: BTreeSet<Uuid> = kept.iter().filter_map(|p| p.function).collect();
    let marked = marked_hunted(ctx)?;
    let mut n = 0;
    for id in raw.iter().filter(|id| !kept.contains(id) && !marked.contains(id)) {
        ctx.store.put_artifact(ctx.scan, HUNTED_EMPTY, &format!("discovery/{id}"), id.to_string().as_bytes())?;
        n += 1;
    }
    Ok(n)
}

/// What the hunters are given beyond the function itself.
pub struct Lenses {
    pub history: History,
    pub ledger: Ledger,
}

async fn hunt_one(ctx: &LayerContext, graph: &Graph, facts: &ngnomes_analysis::Facts, sources: &SourceCache, id: Uuid, corpus: &Corpus, lenses: &Lenses) -> Result<FnResult> {
    let history = &lenses.history;
    if ctx.past(GENERATION_DEADLINE) {
        return Ok(FnResult::Skipped);
    }
    let Some(f) = graph.get(id) else { return Ok(FnResult::Points { points: vec![], generalist_calls: 0, specialist_calls: 0, history_calls: 0, rule_calls: 0, families: BTreeSet::new() }) };
    let subsystem = graph.subsystem_of(f).map(|(n, _)| n.to_string());
    let src = sources.function(f);
    let mut points = Vec::new();
    let mut families = signals::families(f, graph.units.get(&f.id), &src, &|name| graph.releases(name));
    let logic = ctx.config.discovery.logic;
    if !logic {
        families.remove(&CweFamily::Logic);
    }
    let reentrant = graph.units.get(&f.id).map(|u| {
        let t = format!("{} {} {}", u.risk_notes.join(" "), u.side_effects.join(" "), u.assumes_of_callees.iter().map(|a| a.assumption.as_str()).collect::<Vec<_>>().join(" ")).to_ascii_lowercase();
        t.contains("re-entr") || t.contains("reentr") || t.contains("callback")
    }).unwrap_or(false);
    let keep_concurrency = graph.threaded || reentrant;
    if !keep_concurrency {
        families.remove(&CweFamily::Concurrency);
    }
    let mut generalist_calls = 0;
    let mut specialist_calls = 0;

    // Generalist (× ensemble).
    for run in 0..ctx.config.discovery.ensemble.max(1) {
        let req = ChatRequest::new(vec![ChatMessage::system(generalist_system(logic)), ChatMessage::user(function_prompt(ctx, graph, facts, sources, f, corpus, None))]).expect_json();
        let resp = match ctx.complete_tier(Tier::Cheap, req).await {
            Ok(r) => r,
            Err(e) => return match crate::model_gate(&e) { Some(m) => Ok(FnResult::ModelOff(m)), None => Err(e) },
        };
        generalist_calls += 1;
        let parsed: PointsJson = resp.json().unwrap_or_default();
        for fam in parsed.families.iter().filter_map(|s| CweFamily::parse(s)) {
            // The generalist ticks `logic` for any functional oddity (37
            // of 43 curl protocol handlers): a tick is no signal. A logic
            // point it scored is.
            if (fam != CweFamily::Concurrency || keep_concurrency) && fam != CweFamily::Logic {
                families.insert(fam);
            }
        }
        if logic && parsed.points.iter().any(|p| CweFamily::parse(&p.family) == Some(CweFamily::Logic) && p.score >= LOGIC_POINT_SCORE) {
            families.insert(CweFamily::Logic);
        }
        let tag = if run == 0 { "generalist".to_string() } else { format!("ensemble:{}", run + 1) };
        points.extend(parsed.points.into_iter().filter_map(|p| candidate(p, f, &tag, None, subsystem.clone())));
    }

    // A memory-family specialist goes where data from outside is in
    // play: Layer 2 marked an input of this function untrusted, or the
    // generalist just raised a point here that input alone triggers.
    // Elsewhere a specialist restates what the generalist said: on three
    // stored scans the specialists outside such functions were the only
    // source of a fifth to two fifths of all points and of ten of the
    // 367 a verifier found real, none of them reachable by input.
    let outside = graph.units.get(&f.id).map(|u| u.inputs.iter().any(|i| i.trust == Trust::Untrusted)).unwrap_or(false) || points.iter().any(|p| p.trigger == Trigger::Input);
    if !ctx.config.discovery.specialists_everywhere && !outside {
        families.retain(|fam| *fam == CweFamily::Logic);
    }

    // Specialists for flagged families.
    if ctx.config.discovery.specialists {
        for fam in families.iter().copied() {
            let req = ChatRequest::new(vec![ChatMessage::system(specialist_system(fam)), ChatMessage::user(function_prompt(ctx, graph, facts, sources, f, corpus, Some(fam)))]).expect_json();
            let resp = match ctx.complete_tier(Tier::Main, req).await {
                Ok(r) => r,
                Err(e) => return match crate::model_gate(&e) { Some(m) => Ok(FnResult::ModelOff(m)), None => Err(e) },
            };
            specialist_calls += 1;
            let parsed: PointsJson = resp.json().unwrap_or_default();
            points.extend(parsed.points.into_iter().filter_map(|p| candidate(p, f, &format!("specialist:{}", fam.as_str()), Some(fam), subsystem.clone())));
        }
    }
    // Variants of the project's past fixes, where this function uses what
    // a fix touched.
    let mut history_calls = 0;
    if let Some(brief) = history.brief(f.id) {
        let user = format!("{brief}\n{}", function_prompt(ctx, graph, facts, sources, f, corpus, None));
        let req = ChatRequest::new(vec![ChatMessage::system(history_system()), ChatMessage::user(user)]).expect_json();
        let resp = match ctx.complete_tier(Tier::Main, req).await {
            Ok(r) => r,
            Err(e) => return match crate::model_gate(&e) { Some(m) => Ok(FnResult::ModelOff(m)), None => Err(e) },
        };
        history_calls += 1;
        let parsed: PointsJson = resp.json().unwrap_or_default();
        let patterns: Vec<&ngnomes_core::domain::FixPattern> = history.sites.get(&f.id).into_iter().flatten().map(|&i| &history.patterns[i]).collect();
        for p in parsed.points {
            // The pattern the point names, or the only one there is.
            let named = p.pattern.trim().to_ascii_lowercase();
            let of = patterns.iter().find(|x| !named.is_empty() && x.commit.starts_with(&named)).or(if patterns.len() == 1 { patterns.first() } else { None });
            let source = match of {
                Some(x) => format!("history:{}", crate::history::short(&x.commit)),
                None => "history".to_string(),
            };
            let hint = if CweFamily::parse(&p.family).is_none() { of.and_then(|x| x.family) } else { None };
            points.extend(candidate(p, f, &source, hint, subsystem.clone()));
        }
    }
    // The rules this function is held to: the one hunter that starts
    // from what the code should do.
    let mut rule_calls = 0;
    if let Some(brief) = lenses.ledger.brief(f.id).filter(|_| logic) {
        let user = format!("{brief}\n{}", function_prompt(ctx, graph, facts, sources, f, corpus, None));
        let req = ChatRequest::new(vec![ChatMessage::system(rule_check_system()), ChatMessage::user(user)]).expect_json();
        let resp = match ctx.complete_tier(Tier::Main, req).await {
            Ok(r) => r,
            Err(e) => return match crate::model_gate(&e) { Some(m) => Ok(FnResult::ModelOff(m)), None => Err(e) },
        };
        rule_calls += 1;
        let parsed: PointsJson = resp.json().unwrap_or_default();
        let of_function: Vec<&ngnomes_core::domain::ProjectRule> = lenses.ledger.sites.get(&f.id).into_iter().flatten().map(|&i| &lenses.ledger.rules[i]).collect();
        for mut p in parsed.points {
            // A point stands on one of this function's rules, or on a
            // sentence it quotes from one of the passages it was shown
            // (which code finds there); otherwise on nothing.
            let listed = of_function.iter().find(|r| r.id == p.rule.trim()).map(|r| (*r).clone());
            let quoted = if listed.is_none() { lenses.ledger.quote(f.id, &p.passage_quote, &p.title) } else { None };
            let only = if of_function.len() == 1 && p.passage_quote.trim().is_empty() { of_function.first().map(|r| (*r).clone()) } else { None };
            let Some(rule) = listed.or(quoted).or(only) else { continue };
            p.description = format!("{}\nRule ({}): \"{}\"", p.description.trim(), rule.source, rule.quote);
            let hint = if CweFamily::parse(&p.family).is_none() { Some(CweFamily::Logic) } else { None };
            points.extend(candidate(p, f, &format!("rule:{}", rule.id), hint, subsystem.clone()));
        }
    }
    if !logic {
        // A point the generalist filed under a class that is switched off.
        points.retain(|p| p.family != CweFamily::Logic);
    }
    if !graph.threaded {
        // What remains of the family in a single-threaded tree is misuse
        // or re-entrancy: verified after the rest, not never.
        for p in points.iter_mut().filter(|p| p.family == CweFamily::Concurrency) {
            p.score *= 0.5;
        }
    }
    // Checkpoint: a resumed run skips this function and keeps its points.
    // A function without points leaves a marker so it is not hunted again.
    for p in &points {
        ctx.store.put_candidate(ctx.scan, p.clone())?;
    }
    if points.is_empty() {
        ctx.store.put_artifact(ctx.scan, HUNTED_EMPTY, &format!("discovery/{}", f.id), f.id.to_string().as_bytes())?;
    }
    Ok(FnResult::Points { points, generalist_calls, specialist_calls, history_calls, rule_calls, families })
}

pub async fn run(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, plan: &Plan, corpus: &Arc<Corpus>, lenses: &Arc<Lenses>) -> Result<Generated> {
    let facts = Arc::new(graph.as_facts());
    // Points stored by an interrupted run of this scan: their functions
    // are not hunted again (a fresh run needs `candidates.jsonl` removed).
    let stored = ctx.store.candidates(ctx.scan)?;
    // A point an investigation or a variant hunt raised, or one a
    // reproduction ran into, says nothing about whether its function
    // was hunted.
    let elsewhere = |p: &&VulnerabilityCandidate| !p.sources.is_empty() && p.sources.iter().all(|s| s.starts_with("hunt:") || s.starts_with("aside:") || s.starts_with("variant:") || s == "reproduction");
    let mut hunted: BTreeSet<Uuid> = stored.iter().filter(|p| !elsewhere(p)).filter_map(|p| p.function).collect();
    hunted.extend(marked_hunted(ctx)?);
    let mut to_hunt: Vec<Uuid> = plan.functions.iter().copied().filter(|id| !hunted.contains(id)).collect();
    // A scan whose discovery already ran to the end hunted all of these:
    // their points were merged into other functions' by its dedup, at a
    // time when that left no mark. Mark them now instead of paying for
    // them twice.
    if !to_hunt.is_empty() && !stored.is_empty() {
        let before = ctx.store.scan_run(ctx.scan)?.and_then(|r| crate::hunted_in_full(&r.stages));
        if before.map(|n| n >= plan.functions.len()).unwrap_or(false) {
            for id in &to_hunt {
                ctx.store.put_artifact(ctx.scan, HUNTED_EMPTY, &format!("discovery/{id}"), id.to_string().as_bytes())?;
            }
            ctx.note(format!("{} function(s) without stored points were hunted by this scan's earlier, complete discovery run (their points merged into other functions'); marked, not hunted again", to_hunt.len()));
            to_hunt.clear();
        }
    }
    let resumed = plan.functions.len() - to_hunt.len();
    if resumed > 0 {
        ctx.note(format!("resuming: {} function(s) already hunted ({} stored point(s)), {} to go", resumed, stored.len(), to_hunt.len()));
    }
    let pool = ctx.pool("generation");
    let (ctx2, graph2, sources2, corpus2, facts2, history2) = (ctx.clone(), Arc::clone(graph), Arc::clone(sources), Arc::clone(corpus), Arc::clone(&facts), Arc::clone(lenses));
    let results = pool
        .run_all(to_hunt, move |id| {
            let (ctx, graph, sources, corpus, facts, lenses) = (ctx2.clone(), Arc::clone(&graph2), Arc::clone(&sources2), Arc::clone(&corpus2), Arc::clone(&facts2), Arc::clone(&history2));
            async move { hunt_one(&ctx, &graph, &facts, &sources, id, &corpus, &lenses).await }
        })
        .await;
    let mut out = Generated { points: stored, resumed, generalist_calls: 0, specialist_calls: 0, specialist_families: String::new(), history_calls: 0, rule_calls: 0, model_off: None, skipped_for_time: 0, model_errors: 0 };
    let mut fam_counts: BTreeMap<CweFamily, u32> = BTreeMap::new();
    let mut hunted_ok = 0usize;
    let mut first_error = None;
    for r in results {
        match r? {
            FnResult::Points { points, generalist_calls, specialist_calls, history_calls, rule_calls, families } => {
                out.history_calls += history_calls;
                out.rule_calls += rule_calls;
                hunted_ok += 1;
                out.points.extend(points);
                out.generalist_calls += generalist_calls;
                out.specialist_calls += specialist_calls;
                for f in families {
                    *fam_counts.entry(f).or_insert(0) += 1;
                }
            }
            FnResult::ModelOff(m) => {
                out.model_errors += 1;
                if first_error.is_none() {
                    first_error = Some(m);
                }
            }
            FnResult::Skipped => out.skipped_for_time += 1,
        }
    }
    if model_stopped(hunted_ok, out.model_errors) {
        out.model_off = first_error;
    }
    out.specialist_families = fam_counts.iter().map(|(f, n)| format!("{}:{n}", f.as_str())).collect::<Vec<_>>().join(" ");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_few_failures_among_many_calls_do_not_stop_the_model() {
        assert!(!model_stopped(2858, 1));
        assert!(!model_stopped(100, 2));
        assert!(model_stopped(0, 1), "nothing worked at all");
        assert!(model_stopped(10, 3), "more than a tenth");
        assert!(!model_stopped(0, 0));
    }

    /// What the prompts show of an arm difference: the callee, the arms by
    /// their labels, the member under its struct's name and the tested
    /// line as the function has it. A finding or a verdict can quote that
    /// text as the code that enforces the rule on a sibling path: code
    /// finds it in the function and in its file. A test too short to quote
    /// is shown with the lines after it.
    #[test]
    fn an_arm_difference_is_shown_with_a_test_line_that_can_be_quoted() {
        let root = std::env::temp_dir().join(format!("ngnomes-arms-{}", Uuid::new_v4()));
        let src = "struct request { int sending; };\nstruct session { struct request req; };\nint start_send(struct session *s);\nint start_receive(struct session *s);\nint on_reply(struct session *s, int reply)\n{\n  int up = s->req.sending;\n  switch(reply) {\n  case R_OPTIONS:\n    if(s->req.sending)\n      return start_send(s);\n    return 0;\n  case R_ACK:\n    return start_send(s);\n  case R_DATA:\n    return start_receive(s);\n  case R_MORE:\n    if(!up)\n      return start_receive(s);\n    return 1;\n  }\n  return 0;\n}\nint quiet(struct session *s) { return start_send(s); }\n";
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/client.c"), src).unwrap();
        let inventory = ngnomes_core::domain::SourceInventory { sources: vec!["src/client.c".into()], ..Default::default() };
        let facts = ngnomes_analysis::extract(&root, &inventory, &Default::default()).unwrap();
        let graph = Graph::of(facts.functions.clone(), facts.call_edges.clone());
        let sources = SourceCache::new(root.clone());
        let f = graph.find("on_reply").unwrap();
        assert_eq!(
            arm_lines(&sources, f, MAX_ARM_LINES),
            (
                vec![
                    "`start_receive` is called in `case R_MORE` under a test of `request.sending` (line 18, through `up`: `if(!up) return start_receive(s);`) and in `case R_DATA` (line 16) without one".to_string(),
                    "`start_send` is called in `case R_OPTIONS` under a test of `request.sending` (line 10: `if(s->req.sending)`) and in `case R_ACK` (line 14) without one".to_string(),
                ],
                0
            )
        );
        for (line, quote) in [(10, "if(s->req.sending)"), (18, "if(!up) return start_receive(s);")] {
            assert_eq!(quotable(&sources, f, line), quote);
            assert!(crate::verify::in_function(&graph, &sources, "on_reply", quote), "{quote}");
            let rule = ngnomes_core::domain::ContractQuote { file: "src/client.c".into(), quote: quote.into() };
            assert!(crate::verify::quote_problems(&root, "rule", &[rule]).is_empty(), "{quote}");
        }
        assert_eq!(quotable(&sources, f, 2), "", "a line outside the function is no quote of it");
        let block = arms_block(&sources, f);
        assert!(block.starts_with(&format!("{ARM_DIFFERENCES_HEADING}:\n  `start_receive` is called")), "{block}");
        assert_eq!(arms_block(&sources, graph.find("quiet").unwrap()), "", "a function without a dispatch shows nothing");
        std::fs::remove_dir_all(&root).ok();
    }

    /// Every arm difference of a function is shown, a tested line's text
    /// once, in the order the facts record them; past the bound, the ones
    /// kept are those whose call the fewest of its arms make without the
    /// test, and the block says how many it leaves out.
    #[test]
    fn every_arm_difference_is_shown_and_what_is_left_out_is_counted() {
        let root = std::env::temp_dir().join(format!("ngnomes-arms-all-{}", Uuid::new_v4()));
        let src = "struct conn { int ready; int mode; };\nint a(struct conn *c);\nint b(struct conn *c);\nint d(struct conn *c);\nint e(struct conn *c);\nint f(struct conn *c);\nint g(struct conn *c);\nint handle(struct conn *c, int kind)\n{\n  switch(kind) {\n  case 1:\n    if(c->ready) {\n      a(c); b(c); d(c); f(c); g(c);\n    }\n    return 0;\n  case 2:\n    return a(c);\n  case 3:\n    return b(c);\n  case 4:\n    if(c->mode)\n      return e(c);\n    return 3;\n  case 5:\n    e(c);\n    return d(c);\n  case 6:\n    if(c->mode)\n      return e(c);\n    return 5;\n  case 7:\n    a(c);\n    return b(c);\n  case 8:\n    f(c);\n    return g(c);\n  }\n  return 0;\n}\n";
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/conn.c"), src).unwrap();
        let inventory = ngnomes_core::domain::SourceInventory { sources: vec!["src/conn.c".into()], ..Default::default() };
        let facts = ngnomes_analysis::extract(&root, &inventory, &Default::default()).unwrap();
        let graph = Graph::of(facts.functions.clone(), facts.call_edges.clone());
        let sources = SourceCache::new(root.clone());
        let h = graph.find("handle").unwrap();
        let callees = |lines: &[String]| lines.iter().map(|l| l.split('`').nth(1).unwrap_or("").to_string()).collect::<Vec<_>>();
        // More than the four lines a function once showed, every one of them.
        let (all, left_out) = arm_lines(&sources, h, MAX_ARM_LINES);
        assert_eq!((callees(&all), left_out), (["a", "b", "d", "e", "f", "g"].map(String::from).to_vec(), 0), "{all:#?}");
        // The test the five callees of `case 1` share is quoted once.
        assert_eq!(all.iter().filter(|l| l.contains("`if(c->ready) {")).count(), 1, "{all:#?}");
        assert!(all[1].contains("under a test of `conn.ready` (line 12) and in"), "{all:#?}");
        let block = arms_block(&sources, h);
        assert!(!block.contains("not shown") && block.lines().count() == 7, "{block}");
        // Past a bound: `e` is called without its test in one of its three
        // arms, `d`, `f` and `g` in one of two, `a` and `b` in two of three.
        let (kept, left_out) = arm_lines(&sources, h, 2);
        assert_eq!((callees(&kept), left_out), (vec!["d".to_string(), "e".to_string()], 4), "{kept:#?}");
        assert!(kept[0].contains("`if(c->ready) {"), "the first line shown quotes its test: {kept:#?}");
        let capped = arms_block_with(&sources, h, 2);
        assert!(capped.ends_with("  (and 4 more, not shown: calls that a larger share of their arms make without the test)\n"), "{capped}");
        std::fs::remove_dir_all(&root).ok();
    }
}
