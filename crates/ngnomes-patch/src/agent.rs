//! One cluster's patch work: a working container, root-cause analysis,
//! iterations of the patch agent with carried context, the judge, and the
//! final record.

use std::sync::{Arc, Mutex};

use ngnomes_agent::fs_tools::{Grep, ListDir, ReadFile};
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{FunctionRecord, Patch, RootCause, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_discovery::graph::Graph;
use ngnomes_discovery::verify::{Callees, Callers, FunctionSource, PathToEntry};
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::ledger::{is_budget, LedgeredLlm};

use crate::tools::{evidence_for, prepare, run_reproducers, Build, ClusterJob, EditFile, PatchState, RunLint, RunReproducers, RunTests, SharedState, SubmitPatch, ValidatePatch, WriteFile};
use crate::{judge, prompts, rca};

pub struct ClusterResult {
    pub patch: Patch,
    pub tokens: u64,
    /// For a patch written again for its file names: whether it was.
    pub renamed: Option<bool>,
}

/// Reproduction evidence text for the RCA and patch prompts.
pub fn repro_summary(job: &ClusterJob) -> String {
    let mut s = String::new();
    for (i, r) in job.reproducers.iter().enumerate() {
        let rep = &r.repro;
        s.push_str(&format!("--- reproducer {} for \"{}\": outcome {:?}{}\n", i + 1, r.target.candidate.title, rep.outcome, rep.signature.as_ref().map(|g| format!(", {} {} at {}", g.tool, g.kind, g.frames.iter().take(3).cloned().collect::<Vec<_>>().join(" ← "))).unwrap_or_default()));
        s.push_str(&format!("{}\n", rep.build_and_run));
        if rep.reachability.known {
            s.push_str(&format!("landmark lines executed: {:?} of {:?}\n", rep.reachability.lines_reached, rep.reachability.lines_expected));
        }
        if !r.report.is_empty() {
            s.push_str(&format!("sanitizer report of that run:\n{}\n", ngnomes_agent::truncate(&ngnomes_repro::outcome::digest(&r.report), 5000)));
        }
        for (p, content) in &r.files {
            s.push_str(&format!("[{p}]\n{}\n", ngnomes_agent::truncate(content, 3000)));
        }
    }
    s
}

/// What the replay on the unpatched tree leaves the cluster's patch work:
/// the job with the reproducers that fire there, why nothing can be
/// attempted (a reproducer that does not build or cannot be replayed, or
/// none that fires), and a note of those left out for being silent there.
fn baseline_firing(job: &Arc<ClusterJob>, baseline: &crate::tools::ReproResults) -> (Arc<ClusterJob>, Option<String>, String) {
    if let Some(why) = baseline.unbuilt.first() {
        let reason = if why == crate::tools::NOT_SELF_CONTAINED {
            format!("a reproducer of the cluster cannot be replayed: {why}")
        } else {
            let last = why.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
            format!("the reproducer does not build on the unpatched tree ({})", ngnomes_agent::truncate(last, 300))
        };
        return (Arc::clone(job), Some(reason), String::new());
    }
    let fires: Vec<bool> = job.reproducers.iter().enumerate().map(|(i, _)| baseline.records.get(i).is_some_and(|r| r.matched_expected)).collect();
    let showed = |i: usize| {
        let r = &baseline.records[i];
        let what = r.unfinished.clone().or_else(|| r.signature.as_ref().map(|s| format!("it raised {} {}", s.tool, s.kind))).unwrap_or_else(|| format!("{:?}, exit status {:?}", r.outcome, r.exit_code));
        format!("reproducer {} ({}: {what})", i + 1, job.reproducers[i].target.candidate.title)
    };
    let silent: Vec<String> = (0..fires.len()).filter(|i| !fires[*i] && *i < baseline.records.len()).map(showed).collect();
    if !fires.iter().any(|f| *f) {
        return (Arc::clone(job), Some(format!("no reproducer of the cluster fires on the unpatched tree in the patch layer's container ({}): its silence on a patched tree would show nothing", silent.join("; "))), String::new());
    }
    if silent.is_empty() {
        return (Arc::clone(job), None, String::new());
    }
    let mut kept = (**job).clone();
    kept.reproducers = job.reproducers.iter().zip(&fires).filter(|(_, f)| **f).map(|(r, _)| r.clone()).collect();
    (Arc::new(kept), None, format!("left out of the patch work, silent on the unpatched tree in the patch layer's container, where silence on a patched tree would show nothing: {}; ", silent.join("; ")))
}

/// The function whose source the patch prompt shows: the candidate's
/// own when the root cause is in its function, else the definition the
/// root cause's creation site names, the one in the candidate's file
/// before any other, else the candidate's own.
fn creation_site<'a>(graph: &'a Graph, candidate: &VulnerabilityCandidate, site: &str) -> Option<&'a FunctionRecord> {
    let own = graph.function_of(candidate);
    if site == candidate.function_name {
        return own;
    }
    graph.find_in(site, own.and_then(|f| f.file.to_str())).or(own)
}

#[allow(clippy::too_many_arguments)]
pub async fn patch_cluster(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, job: Arc<ClusterJob>) -> Result<ClusterResult> {
    let cfg = ctx.config.patch.clone();
    let ctx = &ctx.tagged(None, Some(job.cluster.id));
    let evidence = evidence_for(Arc::clone(&ctx.store), ctx.scan, &job.cluster);
    let summary = repro_summary(&job);

    // ---- root cause first (strong tier, read-only)
    // A patch written again for its file names keeps its analysis.
    let rc: RootCause = match job.prior.as_ref().and_then(|p| p.root_cause.clone()) {
        Some(rc) => rc,
        None => rca::analyse(ctx, graph, sources, &job.inventory, &job.candidate, &summary).await?,
    };

    // ---- working container, laid out as the validations' are: the
    // reproducers replayed on the unpatched tree here are read as they
    // will be read on the patched one.
    let label = job.candidate.function_name.chars().filter(|c| c.is_ascii_alphanumeric()).take(16).collect::<String>();
    let sandbox = crate::validate::fresh(ctx, &job, &label).await?;
    let result = run_in(ctx, &sandbox, graph, sources, &job, rc, &summary, &evidence, &cfg).await;
    let _ = sandbox.destroy().await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_in(ctx: &LayerContext, sandbox: &Arc<dyn ngnomes_sandbox::Sandbox>, graph: &Arc<Graph>, sources: &Arc<SourceCache>, job: &Arc<ClusterJob>, rc: RootCause, summary: &str, evidence: &ngnomes_repro::tools::Evidence, cfg: &ngnomes_core::config::PatchConfig) -> Result<ClusterResult> {
    // The job as the image runs it, the coverage shim left out of the
    // link where it does not compile; the validations inherit it.
    let job = &match prepare(sandbox.as_ref(), job).await? {
        std::borrow::Cow::Borrowed(_) => Arc::clone(job),
        std::borrow::Cow::Owned(j) => Arc::new(j),
    };
    // A reproducer that does not build on the unpatched tree can never be
    // shown silent on a patched one: no patch would be accepted, whatever
    // it changed. Nor can one whose record does not rebuild it on its own.
    // And one that builds and does not fire on the unpatched tree, here,
    // shows nothing by its silence on a patched one: any patch, one that
    // changes nothing among them, would read as mitigating it. Such a one
    // is left out of the cluster's patch work; with none left that fires,
    // nothing could show a patch works. Say so instead of spending the
    // iterations.
    let baseline = run_reproducers(sandbox.as_ref(), job, evidence, 0, "").await?;
    let (job, stop, left_out) = baseline_firing(job, &baseline);
    let job = &job;
    let state: SharedState = Arc::new(Mutex::new(PatchState::default()));
    let root = ctx.scope.root.clone();
    let tools: Vec<Arc<dyn Tool>> = vec![
        Arc::new(ListDir { root: root.clone() }),
        Arc::new(ReadFile { root: root.clone() }),
        Arc::new(Grep { root: root.clone(), inventory: Arc::clone(&job.inventory) }),
        Arc::new(Callers(Arc::clone(graph))),
        Arc::new(Callees(Arc::clone(graph))),
        Arc::new(PathToEntry(Arc::clone(graph))),
        Arc::new(FunctionSource(Arc::clone(graph), Arc::clone(sources))),
        Arc::new(EditFile { sandbox: Arc::clone(sandbox), state: Arc::clone(&state), job: Arc::clone(job) }),
        Arc::new(WriteFile { sandbox: Arc::clone(sandbox), state: Arc::clone(&state), job: Arc::clone(job) }),
        Arc::new(Build { sandbox: Arc::clone(sandbox), state: Arc::clone(&state), job: Arc::clone(job) }),
        Arc::new(RunReproducers { sandbox: Arc::clone(sandbox), state: Arc::clone(&state), job: Arc::clone(job), evidence: evidence.clone() }),
        Arc::new(RunTests { sandbox: Arc::clone(sandbox), state: Arc::clone(&state), job: Arc::clone(job) }),
        Arc::new(RunLint { sandbox: Arc::clone(sandbox), job: Arc::clone(job) }),
        Arc::new(ValidatePatch { ctx: ctx.clone(), state: Arc::clone(&state), job: Arc::clone(job), evidence: evidence.clone() }),
        Arc::new(SubmitPatch { state: Arc::clone(&state) }),
    ];
    let llm = Arc::new(LedgeredLlm::new(ctx.clone(), Tier::Main, cfg.max_tokens_per_cluster));
    let llm_dyn: Arc<dyn ngnomes_llm::LlmProvider> = llm.clone();
    let semantics = format!("{}{}", prompts::semantics_summary(&job.semantics), prompts::guidelines_summary(&job.guidelines, &job.lint));
    let tests = prompts::tests_summary(&job.tests, &job.suite, job.require_tests);
    let function_source = creation_site(graph, &job.candidate, &rc.creation_site).map(|f| ngnomes_context::sources::cap(&sources.function(f), 12_000)).unwrap_or_default();

    let mut patch = Patch::new(job.candidate.id);
    patch.cluster = Some(job.cluster.id);
    patch.root_cause = Some(rc.clone());
    let mut note = String::new();
    let mut critique = String::new();
    // The closing text of an iteration that ended without submitting.
    let mut handover = String::new();
    let mut transcripts: Vec<String> = Vec::new();
    let mut rationale = String::new();
    let mut accepted = false;
    let mut iterations = 0;
    // Writing an accepted patch again is a small job; it does not get the
    // budget of an open one.
    let mut max_iterations = if job.prior.is_some() { cfg.max_iterations.clamp(1, 2) } else { cfg.max_iterations.max(1) };
    if let Some(reason) = &stop {
        ctx.note(format!("{}: {reason}, so no patch could be validated; nothing was attempted", job.candidate.function_name));
        note.push_str(&format!("{reason}, so no patch could be validated and none was attempted; "));
        max_iterations = 0;
    }
    note.push_str(&left_out);
    // The model stopped answering, or a token budget stopped the agent.
    let mut stopped = false;
    // A stop that binds the judge too: the model is down, or the scan's
    // budget is spent. The cluster's own cap binds only this agent.
    let mut judge_bound = false;
    for i in 0..max_iterations {
        if ctx.skip_requested() {
            note.push_str("skipped by the operator; ");
            break;
        }
        if ctx.past(0.95) {
            note.push_str("layer deadline reached; ");
            break;
        }
        let steps = cfg.step_schedule.get(i as usize).or(cfg.step_schedule.last()).copied().unwrap_or(16).max(4);
        state.lock().unwrap().iteration = i;
        let prior = if i == 0 {
            job.prior.as_ref().map(|p| {
                let taken = job.taken.lock().unwrap();
                let colliding: Vec<String> = crate::tools::created_files(&p.diff).into_iter().filter(|f| taken.get(f).map(|o| *o != job.cluster.id).unwrap_or(false)).collect();
                prompts::collision_context(&p.diff, &colliding)
            }).unwrap_or_default()
        } else {
            let st = state.lock().unwrap();
            let failures = st.last_validation.as_ref().map(|v| v.failures()).unwrap_or_default();
            prompts::prior_context(i, &st.diff(), &failures, &st.validation_log, &handover, &critique)
        };
        let task = prompts::patch_task(&job.candidate, &rc, &semantics, summary, &function_source, &tests, &prior);
        let agent = AgentLoop::new(Arc::clone(&llm_dyn), tools.clone(), AgentConfig { max_steps: steps, ..AgentConfig::default() }.nudged(2).labelled(format!("patch: {} (iteration {})", job.candidate.function_name, i + 1)).observed(ctx.agent_observer()).steered(ctx.agent_steering()).closing(prompts::CLOSING));
        iterations = i + 1;
        let run = match agent.run(prompts::PATCH_SYSTEM, &task).await {
            Ok(r) => r,
            Err(e) if is_budget(&e) => {
                note.push_str(&format!("stopped: {e}; "));
                stopped = true;
                judge_bound = !ngnomes_orchestrator::llm::is_task_cap(&e);
                break;
            }
            Err(ngnomes_core::error::Error::Provider(m)) => {
                note.push_str(&format!("model unavailable: {m}; "));
                stopped = true;
                judge_bound = true;
                break;
            }
            Err(e) => return Err(e),
        };
        transcripts.push(serde_json::to_string(&run.transcript).unwrap_or_default());
        handover.clear();
        let submitted = match run.outcome {
            AgentOutcome::Finished(v) => {
                rationale = v["rationale"].as_str().unwrap_or("").to_string();
                true
            }
            AgentOutcome::Answered(text) => {
                handover = text;
                false
            }
            AgentOutcome::StepsExhausted => false,
        };
        if !submitted {
            continue;
        }
        // Judge (can only reject).
        let diff = state.lock().unwrap().diff();
        if cfg.judge {
            let verdict = judge::judge(ctx, &job.candidate, &rc, &diff, &job.semantics.contracts).await;
            let ok = verdict.verdict == "root_cause";
            critique = if ok { String::new() } else { format!("{}: {}", verdict.verdict, verdict.reasoning) };
            if let Some(v) = state.lock().unwrap().last_validation.as_mut() {
                v.judge = Some(verdict);
            }
            if !ok {
                note.push_str(&format!("judge rejected iteration {}: {}; ", i + 1, critique.lines().next().unwrap_or("")));
                continue;
            }
        }
        accepted = true;
        break;
    }

    // After a stop that binds the judge too, the judge is not asked: asked
    // of the model that just failed it abstains, which reads as a pass, and
    // asked after the scan's budget ran out it spends past it. With the
    // judge on, edits the agent left unsubmitted are then not reviewed at
    // all: the patch is recorded as cut short, and a resumed scan makes it
    // again. The cluster's own cap does not bind the judge, which reviews
    // what the agent left as it always did: otherwise a cluster that
    // reaches its cap before submitting would be made again on every
    // resume, spending the cap each time and never decided.
    let unreviewable = judge_bound && cfg.judge;
    let mut left_unreviewed = false;

    // The agent ran out of steps with edits it never checked. What those
    // edits are worth is the code's call, so the code makes it once: the
    // record then says what the checks found, and a patch that passes
    // them and the judge is accepted like any other.
    let unchecked = !accepted && {
        let st = state.lock().unwrap();
        !st.changes.is_empty() && st.last_validation.is_none()
    };
    if unchecked && unreviewable {
        note.push_str("the agent was stopped with edits it never validated, and the judge is not asked after a stop; a resumed scan makes the patch again; ");
        left_unreviewed = true;
    } else if unchecked && !ctx.skip_requested() && !ctx.past(0.95) {
        ctx.note(format!("{}: the agent stopped with unvalidated edits; validating them once", job.candidate.function_name));
        // A standalone command only where the suite was already shown
        // unable to detect the defect.
        let command = {
            let st = state.lock().unwrap();
            st.regression_command.clone().filter(|c| st.suite_attempt_failed && *c != job.suite.command_line())
        };
        let check = ValidatePatch { ctx: ctx.clone(), state: Arc::clone(&state), job: Arc::clone(job), evidence: evidence.clone() };
        let args = command.map(|c| serde_json::json!({ "regression_test_command": c })).unwrap_or_else(|| serde_json::json!({}));
        match check.call(args).await {
            Ok(_) => {
                let passed = state.lock().unwrap().last_validation.as_ref().map(|v| v.failures().is_empty());
                match passed {
                    Some(true) => {
                        let diff = state.lock().unwrap().diff();
                        let verdict = if cfg.judge { Some(judge::judge(ctx, &job.candidate, &rc, &diff, &job.semantics.contracts).await) } else { None };
                        let ok = verdict.as_ref().map(|v| v.verdict == "root_cause").unwrap_or(true);
                        if let Some(v) = verdict {
                            if !ok {
                                note.push_str(&format!("judge rejected the final edits: {}; ", v.verdict));
                            }
                            if let Some(val) = state.lock().unwrap().last_validation.as_mut() {
                                val.judge = Some(v);
                            }
                        }
                        if ok {
                            accepted = true;
                            rationale = if stopped { "The agent was stopped before it validated its last edits; the harness validated them." } else { "The agent ran out of steps before submitting; the harness validated its last edits." }.into();
                        }
                    }
                    Some(false) => note.push_str("the agent stopped before validating; the final validation did not pass; "),
                    // The tool refused to run (no test where one is required).
                    None => note.push_str("edits were never validated; "),
                }
            }
            Err(e) => note.push_str(&format!("edits were never validated (final validation failed to run: {e}); ")),
        }
    }
    // A validation that passed and was never submitted: the steps ran out
    // right after it, or the agent answered in text. Not submitting says
    // nothing of the edits, so the judge reviews them as it would have on
    // submission; one it could not review is recorded as unreviewed.
    let unsubmitted = !accepted && state.lock().unwrap().last_validation.as_ref().is_some_and(|v| v.failures().is_empty() && v.judge.is_none());
    if unsubmitted {
        if !cfg.judge {
            accepted = true;
            rationale = "The agent validated its last edits but did not submit them; they passed every check.".into();
        } else if unreviewable {
            note.push_str("the agent was stopped after its last edits validated and before it submitted them, and the judge is not asked after a stop; a resumed scan makes the patch again; ");
            left_unreviewed = true;
        } else if ctx.skip_requested() || ctx.past(0.95) {
            note.push_str("the agent validated its last edits but did not submit them, and the cluster was stopped before the judge could review them; ");
        } else {
            let diff = state.lock().unwrap().diff();
            let verdict = judge::judge(ctx, &job.candidate, &rc, &diff, &job.semantics.contracts).await;
            if verdict.verdict == "root_cause" {
                accepted = true;
                rationale = "The agent validated its last edits but did not submit them; the harness had the judge review them.".into();
            } else {
                note.push_str(&format!("judge rejected the validated edits the agent did not submit: {}; ", verdict.verdict));
            }
            if let Some(v) = state.lock().unwrap().last_validation.as_mut() {
                v.judge = Some(verdict);
            }
        }
    }

    let st = state.lock().unwrap();
    patch.diff = st.diff();
    patch.rationale = rationale;
    patch.files_changed = st.changes.iter().map(|c| c.path.clone()).collect();
    // The test file the patch adds to or creates: one in the project's
    // suites first, any other test file otherwise.
    let test_files: Vec<&str> = st.changes.iter().map(|c| c.path.as_str()).filter(|p| job.paths.is_test(p) && !job.paths.is_registration(p) && !job.defect_files.iter().any(|f| f == p)).collect();
    patch.regression_test = test_files.iter().find(|p| job.paths.recorded(p)).or(test_files.first()).map(|p| p.to_string());
    patch.regression_test_command = st.regression_command.clone();
    patch.validation = st.last_validation.clone().unwrap_or_default();
    patch.iterations = iterations;
    patch.artifacts = st.artifacts.clone();
    if !patch.diff.is_empty() {
        if let Some(id) = evidence.put("diff", patch.diff.as_bytes()) {
            patch.artifacts.push(id);
        }
    }
    if !st.validation_log.is_empty() {
        if let Some(id) = evidence.put("validation-log", st.validation_log.as_bytes()) {
            patch.artifacts.push(id);
        }
    }
    for t in &transcripts {
        if let Some(id) = evidence.put("transcript", t.as_bytes()) {
            patch.artifacts.push(id);
        }
    }
    if !accepted && note.is_empty() {
        note.push_str(if patch.diff.is_empty() { "no edits were made; " } else if st.last_validation.is_none() { "edits were never validated; " } else { "validation did not pass; " });
    }
    // The model stopped answering, or a stop left edits the judge never
    // saw: nothing was concluded about the cluster.
    patch.interrupted = !accepted && (note.contains("model unavailable:") || left_unreviewed);
    patch.notes = note.trim_end_matches("; ").to_string();
    Ok(ClusterResult { patch, tokens: llm.used(), renamed: None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn def(file: &str, name: &str, lines: (u32, u32)) -> FunctionRecord {
        FunctionRecord { id: Uuid::new_v4(), file: file.into(), name: name.into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: lines.0, line_end: lines.1, body_hash: String::new(), is_static: true, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] }
    }

    /// A creation site named by a bare function name is the definition in
    /// the candidate's own file, where the candidate's file has one, not
    /// the longest definition of the name elsewhere; a name the facts do
    /// not know is the candidate's own function.
    #[test]
    fn a_creation_site_is_read_in_the_candidates_file_first() {
        let (parse, make_here, make_there) = (def("lib/tls.c", "tls_parse", (40, 90)), def("lib/tls.c", "make_ctx", (10, 20)), def("lib/quic.c", "make_ctx", (5, 80)));
        let graph = Graph::of(vec![parse.clone(), make_here.clone(), make_there.clone()], vec![]);
        let candidate = VulnerabilityCandidate {
            id: Uuid::new_v4(), title: "t".into(), cwe: None, family: ngnomes_core::domain::CweFamily::Temporal, severity: ngnomes_core::domain::Severity::High,
            primary_location: ngnomes_core::domain::CodeLocation { file: "lib/tls.c".into(), line_start: 40, line_end: 90 }, function: Some(parse.id), function_name: "tls_parse".into(),
            landmarks: String::new(), description: String::new(), expected_signal: ngnomes_core::domain::ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![],
            supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: None, priority: 1, triage: None, trigger: Default::default(), created_at: ngnomes_core::domain::now(),
        };
        let site = |name: &str| creation_site(&graph, &candidate, name).map(|f| f.id);
        assert_eq!(site("make_ctx"), Some(make_here.id), "the candidate's file before the longest definition of the name");
        assert_eq!(site("tls_parse"), Some(parse.id));
        assert_eq!(site("nothing_known"), Some(parse.id));
    }
}
