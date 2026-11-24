//! Tools of the reproducer agent. `write_reproducer` screens and writes
//! files under `.ngnomes-repro/` in the container; `run_reproducer`
//! builds, executes (repeating for stateful families), parses the outcome,
//! collects coverage and decides by code whether the predicted signal was
//! observed in the predicted place; `submit_reproducer` is accepted only
//! after such a run. `observe_reproducer` is the same run for a defect no
//! sanitizer reports: the agent predicts a state, and `observe` watches
//! for it under the debugger and decides. `test_examples` shows how the
//! project's own tests and harnesses call an API (entry information only;
//! nothing is fuzzed).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{Tool, ToolResult};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::domain::{CweFamily, EntryKind, ObservationStatus, PeerListener, PeerReply, PeerScript, ReproOutcome, RunRecord, ScanId, StatePrediction, Verification, VulnerabilityCandidate, WatchSide, WatchedObject};
use ngnomes_core::error::Result;
use ngnomes_discovery::graph::Graph;
use ngnomes_llm::ToolSpec;
use ngnomes_sandbox::{ExecOptions, Sandbox};
use ngnomes_store::Store;
use serde_json::{json, Value};

use crate::outcome::{self, Observed};
use crate::{coverage, observe, peer};
use crate::sanitize::Variant;
use crate::screen;

/// Directory (relative to the work dir) holding reproducer files.
pub const REPRO_DIR: &str = ".ngnomes-repro";

/// Bytes of each stream kept of a reproducer run.
pub const RUN_CAPTURE: usize = 1 << 20;

/// What the agent is trying to hit.
#[derive(Debug, Clone)]
pub struct Target {
    pub candidate: VulnerabilityCandidate,
    pub file: String,
    pub function: String,
    pub range: (u32, u32),
    pub landmark_lines: Vec<u32>,
    /// The function, its path from the entry point and its callees: a
    /// signature frame in any of these counts as "the predicted place".
    pub scope_functions: Vec<String>,
    pub variant: Variant,
    /// The static facts an observed state is decided against.
    pub facts: Arc<observe::Facts>,
}

/// Limits and environment for runs.
#[derive(Debug, Clone)]
pub struct RunSettings {
    pub compile_timeout_secs: u64,
    pub run_timeout_secs: u64,
    pub repeat_runs: u32,
    pub tsan_repeat_runs: u32,
    pub coverage: bool,
    /// Sanitizer runtime options plus NGNOMES_CFLAGS / NGNOMES_LDFLAGS.
    pub env: BTreeMap<String, String>,
    /// The sanitized and plain build directories; a command that uses the
    /// plain one is refused, since its library is not instrumented and a
    /// patch rebuilt into the sanitized tree would never reach it.
    pub dirs: crate::sanitize::BuildDirs,
    /// The scanned project's name: its own binary is not the network
    /// tool of the same name.
    pub project: String,
}

#[derive(Debug, Default)]
pub struct ReproState {
    pub iteration: u32,
    /// Latest content per path.
    pub files: Vec<(String, String)>,
    pub runs: Vec<RunRecord>,
    /// Every observation with a signal, parallel to `runs` by index.
    pub observed: Vec<Option<Observed>>,
    /// The reproducer's files as each run built and ran them, parallel to
    /// `runs`: a file written after a run is not what that run showed.
    pub run_files: Vec<Vec<(String, String)>>,
    /// Index into `runs` of the most recent run that matched the prediction.
    pub last_matched: Option<usize>,
    pub artifacts: Vec<String>,
}

impl ReproState {
    pub fn last_run(&self) -> Option<&RunRecord> {
        self.runs.last()
    }
    /// Runs that showed a signal other than the predicted one, and the
    /// other signal a matched run showed (`Observed::further`): the report
    /// it ended on when it matched on a misaligned access it went past, or
    /// the access it went past when it matched on a state observed after
    /// it. The state is the matched run's, and goes with it.
    pub fn unexpected(&self) -> Vec<(RunRecord, Observed)> {
        let mut out = Vec::new();
        for (r, o) in self.runs.iter().zip(self.observed.iter()) {
            let Some(o) = o else { continue };
            if !r.matched_expected {
                if o.signature.is_some() {
                    out.push((r.clone(), o.clone()));
                }
            } else if let Some(f) = o.further.as_deref().filter(|f| f.observed.signature.is_some()) {
                let run = RunRecord { matched_expected: false, outcome: f.observed.outcome.clone(), signature: f.observed.signature.clone(), artifacts: f.artifacts.clone(), observation: None, ..r.clone() };
                out.push((run, f.observed.clone()));
            }
        }
        out
    }
}

pub type SharedState = Arc<Mutex<ReproState>>;

/// Evidence sink: the store, the scan and who is writing.
#[derive(Clone)]
pub struct Evidence {
    pub store: Arc<dyn Store>,
    pub scan: ScanId,
    pub created_by: String,
}

impl Evidence {
    pub fn put(&self, kind: &str, bytes: &[u8]) -> Option<String> {
        self.store.put_artifact(self.scan, kind, &self.created_by, bytes).ok().map(|a| a.id)
    }
}

// ---- write_reproducer --------------------------------------------------------

pub struct WriteReproducer {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    /// Host-side project root and inventory, to refuse copies of project
    /// sources (a modified copy reproduces the modification, not the bug).
    pub root: std::path::PathBuf,
    pub inventory: Arc<ngnomes_core::domain::SourceInventory>,
}

impl WriteReproducer {
    fn copies_project_source(&self, path: &str, content: &str) -> Option<String> {
        let base = path.rsplit('/').next().unwrap_or(path);
        let stem = base.rsplit_once('.').map(|(s, _)| s).unwrap_or(base).to_ascii_lowercase();
        for src in &self.inventory.sources {
            let sb = src.file_name().map(|f| f.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            let ss = sb.rsplit_once('.').map(|(s, _)| s.to_string()).unwrap_or(sb.clone());
            let related = sb == base.to_ascii_lowercase() || ss == stem || content.len() > 4000;
            if !related {
                continue;
            }
            if let Ok(orig) = std::fs::read_to_string(self.root.join(src)) {
                if screen::is_copy_of(content, &orig) {
                    return Some(src.to_string_lossy().into_owned());
                }
            }
        }
        None
    }
}

/// Normalise a model-supplied path to `.ngnomes-repro/<name>`; refuse escapes.
pub fn repro_path(requested: &str) -> std::result::Result<String, String> {
    let p = requested.trim().trim_start_matches("./");
    if p.is_empty() || p.contains("..") || p.starts_with('/') || p.contains('\'') || p.contains('\n') {
        return Err(format!("path `{requested}` must be a relative file name without `..`"));
    }
    let rel = p.strip_prefix(&format!("{REPRO_DIR}/")).unwrap_or(p);
    Ok(format!("{REPRO_DIR}/{rel}"))
}

/// Shell that writes `content` to `path` (heredoc with a unique delimiter).
pub fn write_command(path: &str, content: &str) -> String {
    let delim = format!("NGNOMES_EOF_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or(".");
    let body = if content.ends_with('\n') { content.to_string() } else { format!("{content}\n") };
    format!("mkdir -p '{dir}' && cat > '{path}' <<'{delim}'\n{body}{delim}\n")
}

#[async_trait]
impl Tool for WriteReproducer {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "write_reproducer".into(),
            description: format!("Write a reproducer file under {REPRO_DIR}/ in the container (C/C++ driver, input file, shell script). Sources are screened: process spawning, sockets, dlopen, the sanitizer and coverage runtimes' own interfaces and options, sanitizer checks other than the variant's, and names a link makes another (linker scripts, --defsym) are refused."),
            parameters: json!({"type":"object","properties":{"path":{"type":"string","description":"file name, e.g. repro.c or input.bin.hex"},"content":{"type":"string"}},"required":["path","content"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let path = match repro_path(args["path"].as_str().unwrap_or("")) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let content = args["content"].as_str().unwrap_or("");
        if content.trim().is_empty() {
            return Ok(ToolResult::error("content must not be empty"));
        }
        if let Some(bad) = screen::screen(&path, content) {
            return Ok(ToolResult::error(format!("refused: reproducers may not use {bad}; a minimal reproducer only calls the project's code")));
        }
        if let Some(private) = peer_private(content) {
            return Ok(ToolResult::error(format!("refused: `{private}` is the harness's own; the reproducer is given $NGNOMES_PEER and may read $NGNOMES_PEER_RECORD")));
        }
        if let Some(src) = self.copies_project_source(&path, content) {
            return Ok(ToolResult::error(format!("refused: {path} is a copy of the project's {src}; reproducers call the project's code as built and never copy or modify it")));
        }
        let out = self.sandbox.exec(&write_command(&path, content), &ExecOptions::timeout(30)).await?;
        if !out.success() {
            return Ok(ToolResult::error(format!("could not write {path}: {}", out.stderr.trim())));
        }
        let mut st = self.state.lock().unwrap();
        match st.files.iter_mut().find(|(p, _)| *p == path) {
            Some((_, c)) => *c = content.to_string(),
            None => st.files.push((path.clone(), content.to_string())),
        }
        Ok(ToolResult::text(format!("wrote {} bytes to {path}", content.len())))
    }
}

// ---- run_reproducer ----------------------------------------------------------

pub struct RunReproducer {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    pub target: Arc<Target>,
    pub settings: RunSettings,
    pub evidence: Evidence,
}

/// One build+run cycle, shared by the tool and the layer's confirmation
/// re-run. Returns the record, the observation and the text the model sees.
/// With `observation`, a run that raised no signal is observed for the
/// predicted state, and the state decides. With `script`, the harness's
/// loopback peer is up around every execution and what it received is
/// part of the answer.
#[allow(clippy::too_many_arguments)]
pub async fn execute_run(sandbox: &dyn Sandbox, target: &Target, settings: &RunSettings, evidence: &Evidence, iteration: u32, build: &str, run: &str, repeat: Option<u32>, observation: Option<&observe::Plan>, script: Option<&PeerScript>) -> Result<(RunRecord, Option<Observed>, String)> {
    let mut record = RunRecord { iteration, build_command: build.to_string(), run_command: run.to_string(), peer: script.cloned(), ..Default::default() };
    let mut report = String::new();
    if !build.trim().is_empty() {
        let out = sandbox.exec(build, &ExecOptions::timeout(settings.compile_timeout_secs).with_env(settings.env.clone())).await?;
        record.duration_ms += out.duration_ms;
        if let Some(id) = evidence.put("build-log", out.describe().as_bytes()) {
            record.artifacts.push(id);
        }
        if !out.success() {
            report.push_str("BUILD FAILED\n");
            report.push_str(&ngnomes_agent::truncate(&out.describe(), 10_000));
            return Ok((record, None, report));
        }
    }
    let family = target.candidate.family;
    let auto = match (target.variant, family) {
        (Variant::Thread, _) => settings.tsan_repeat_runs,
        (_, CweFamily::Temporal | CweFamily::Concurrency | CweFamily::Resource) => settings.repeat_runs,
        _ => 1,
    };
    let max = if target.variant == Variant::Thread { settings.tsan_repeat_runs } else { settings.repeat_runs.max(1) };
    let n = repeat.unwrap_or(auto).clamp(1, max.max(1));
    // What is the project's: the work dir, the reproducer's own files (told
    // apart later as the driver's), and the tree's source files, which a
    // build outside the tree names relative to its own directory
    // (`../../src/a.c`) and a top-level compile by their relative path.
    let mut markers: Vec<&str> = vec![sandbox.workdir(), REPRO_DIR, target.file.as_str()];
    markers.extend(target.facts.files().iter().map(String::as_str));
    // This run's canary and, with a peer, its addresses: drawn now, so
    // nothing written before the run can hold them.
    let session = peer::Session::draw(script);
    let mut env = settings.env.clone();
    env.extend(session.env(script.is_some()));
    if let Some(script) = script {
        if let Err(why) = peer::prepare(sandbox, script, &session).await? {
            report.push_str(&format!("PEER FAILED\n{why}\n"));
            return Ok((record, None, report));
        }
    }
    let command = match script {
        Some(_) => peer::wrap(run, settings.run_timeout_secs + 5),
        None => run.to_string(),
    };
    let mut observed: Option<Observed> = None;
    let mut last_out = None;
    // An execution that only went past misaligned accesses ran on after
    // them, and has not shown what a stateful defect may take several
    // executions to show: the next one is made. When none shows more, the
    // first such execution is what the run showed.
    let hit = |o: &Observed| o.outcome != ReproOutcome::NotReproduced && !o.signature.as_ref().is_some_and(outcome::recoverable);
    let mut went_past_only: Option<(Observed, ngnomes_sandbox::CommandOutput)> = None;
    for _ in 0..n {
        if settings.coverage {
            let _ = sandbox.exec(&coverage::reset_command(), &ExecOptions::timeout(120)).await;
        }
        // The run's output is read as data: a sanitizer's report is known by
        // its first line, which is the first thing a kept tail would drop.
        let out = sandbox.exec(&command, &ExecOptions::timeout(settings.run_timeout_secs).with_env(env.clone()).capturing(RUN_CAPTURE)).await?;
        record.executions += 1;
        record.duration_ms += out.duration_ms;
        let obs = outcome::parse(&out, &markers);
        let done = hit(&obs);
        if went_past_only.is_none() && obs.outcome != ReproOutcome::NotReproduced && !done {
            went_past_only = Some((obs.clone(), out.clone()));
        }
        last_out = Some(out);
        observed = Some(obs);
        if done {
            break;
        }
    }
    if !observed.as_ref().is_some_and(hit) {
        if let Some((obs, out)) = went_past_only {
            (observed, last_out) = (Some(obs), Some(out));
        }
    }
    record.exit_code = last_out.as_ref().and_then(|o| o.exit_code);
    let mut obs = observed.unwrap_or(Observed { outcome: ReproOutcome::NotReproduced, signature: None, report: String::new(), ..Default::default() });
    if let Some(out) = &last_out {
        if let Some(id) = evidence.put("run-log", out.describe().as_bytes()) {
            record.artifacts.push(id);
        }
    }
    // What the peer saw of the last execution.
    let heard = match script {
        Some(_) => {
            let heard = peer::record(sandbox).await?;
            if let Some(id) = evidence.put("peer-record", heard.describe().as_bytes()) {
                record.artifacts.push(id);
            }
            Some(heard)
        }
        None => None,
    };
    // Coverage after the last execution.
    if settings.coverage {
        let dump = sandbox.exec(&coverage::dump_command(&target.file), &ExecOptions::timeout(300)).await?;
        let text = if dump.stdout.contains("DUMPED") { sandbox.read_file(coverage::DUMP_PATH).await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default() } else { String::new() };
        if let Some(r) = coverage::reachability(&text, &target.file, &target.function, target.range, &target.landmark_lines) {
            if let Some(id) = evidence.put("coverage", text.as_bytes()) {
                record.artifacts.push(id);
            }
            record.reachability = r;
        }
    }
    // Sanitizer frames also prove function-level reachability.
    if let Some(sig) = &obs.signature {
        if outcome::frame_in(sig, std::slice::from_ref(&target.function)) {
            record.reachability.function_reached = true;
            record.reachability.file_reached = true;
            if !record.reachability.known {
                record.reachability.known = true;
            }
        }
    }
    let (mut matched, mut why) = judge(target, &obs, &record.reachability);
    // A misaligned access the run went past may be the defect itself,
    // when the run went on to end on another report. The run is then
    // recorded with that access's own report, and the report it ended on
    // is a signal of its own, kept with its own evidence.
    if !matched {
        if let Some((k, w)) = judge_went_past(target, &obs, &record.reachability) {
            let went_past = outcome::went_past(&obs, k);
            (matched, why) = (true, format!("{w} (a misaligned access the run went past before it ended on {})", obs.signature.as_ref().map(|s| format!("{} {}", s.tool, s.kind)).unwrap_or_default()));
            let mut artifacts = record.artifacts.clone();
            if !obs.report.is_empty() {
                artifacts.extend(evidence.put("sanitizer-report", obs.report.as_bytes()));
            }
            let ended = Observed { outcome: obs.outcome.clone(), signature: obs.signature.take(), report: std::mem::take(&mut obs.report), ..Default::default() };
            obs.further = Some(Box::new(outcome::Further { observed: ended, artifacts }));
            obs.recovered.remove(k);
            if k < obs.recovered_reports.len() {
                obs.recovered_reports.remove(k);
            }
            (obs.outcome, obs.signature, obs.report) = (went_past.outcome, went_past.signature, went_past.report);
        }
    }
    // A run that ran out of time while the peer had nothing left to say
    // was waiting for an answer: the script is too short, and the target
    // did what any client does when the other side falls silent.
    if obs.outcome == ReproOutcome::HangTimeout {
        if let (Some(heard), Some(script)) = (heard.as_ref(), script) {
            if heard.left_waiting(script).is_none() && heard.reply_due(script) {
                why.push_str(" (the run ended while the peer still had a reply due: the target sent without the pause the peer answers after)");
            }
        }
        if let Some((l, said)) = heard.as_ref().zip(script).and_then(|(h, s)| h.left_waiting(s)) {
            let who = ["the peer", "the second peer", "the target you dial"][l];
            matched = false;
            why = format!(
                "the run ran out of time WAITING ON THE PEER, not in the target: after {who}'s last reply ({} sent) the target sent {} more byte(s) that no reply answered, and waited. A client that waits for an answer is not hanging. Give the peer a reply for each message the target sends (the bytes are below, in order) until it reaches the code the candidate is about. Unanswered, starting with: {}",
                heard.as_ref().map(|h| h.sent[l]).unwrap_or(0),
                said.len(),
                peer::hex(&said[..said.len().min(96)])
            );
        }
    }
    // A defect no sanitizer reports: the run is repeated under the
    // debugger, and the predicted state decides. A run that raised a
    // signal is not observed; the signal is what it showed. A run that
    // only went past misaligned accesses ran on to the code after them,
    // and is observed like a silent one; when the state holds, the access
    // it went past is a signal of its own, kept with its own evidence.
    let mut held = false;
    if let Some(plan) = observation.filter(|_| !matched) {
        let at_peer = plan.prediction == StatePrediction::CredentialAtUnnamedPeer;
        let went_past = obs.signature.as_ref().is_some_and(outcome::recoverable);
        let decision = if obs.outcome != ReproOutcome::NotReproduced && !went_past {
            observe::Decision { status: ObservationStatus::Unobserved, why: format!("the run raised a signal before any state could be observed ({why})"), signature: None, report: String::new() }
        } else if at_peer {
            match &heard {
                Some(heard) => observe::decide_credential(target, heard, &session.canary, &record.reachability),
                None => observe::Decision { status: ObservationStatus::Unobserved, why: "there was no peer to receive anything".into(), signature: None, report: String::new() },
            }
        } else {
            observe::run(sandbox, target, settings, &observe::Around { env: &env, peer: script.is_some(), canary: &session.canary }, plan, run).await?
        };
        record.observation = Some(observe::observation(plan, &decision));
        if decision.held() {
            let mut further = None;
            if went_past {
                let mut artifacts = record.artifacts.clone();
                if !obs.report.is_empty() {
                    artifacts.extend(evidence.put("sanitizer-report", obs.report.as_bytes()));
                }
                further = Some(Box::new(outcome::Further { observed: std::mem::take(&mut obs), artifacts }));
            }
            if let Some(id) = evidence.put("observation", decision.report.as_bytes()) {
                record.artifacts.push(id);
            }
            obs = Observed { outcome: ReproOutcome::AssertionFailure, signature: decision.signature.clone(), report: decision.report.clone(), further, ..Default::default() };
            if !at_peer {
                // The debugger's stack placed the state in the function.
                record.reachability.function_reached = true;
                record.reachability.file_reached = true;
                record.reachability.known = true;
            }
            (matched, held) = (true, true);
        }
        why = match decision.status {
            ObservationStatus::Held => decision.why,
            ObservationStatus::NotHeld => format!("{}, and the predicted state was not observed: {}", if went_past { "only misaligned accesses the run went past" } else { "no sanitizer signal" }, decision.why),
            ObservationStatus::Unobserved => format!("COULD NOT OBSERVE the predicted state: {}", decision.why),
        };
    }
    // The sanitizer's report of what the run is recorded as; a state that
    // held is recorded by the observer's own report, stored above.
    if !held && !obs.report.is_empty() {
        record.artifacts.extend(evidence.put("sanitizer-report", obs.report.as_bytes()));
    }
    record.outcome = obs.outcome.clone();
    record.signature = obs.signature.clone();
    record.matched_expected = matched;

    report.push_str(&format!("outcome: {:?} (exit status {:?}, {} execution(s))\n", obs.outcome, record.exit_code, record.executions));
    if let Some(sig) = &obs.signature {
        report.push_str(&format!("signal: {} {} — {}\nframes: {}\n", sig.tool, sig.kind, sig.headline, if sig.frames.is_empty() { "(none in tree)".to_string() } else { sig.frames.join(" ← ") }));
    }
    report.push_str(&format!("prediction check: {}\n", why));
    report.push_str(&coverage::diagnose(&record.reachability, &target.file, &target.function));
    report.push('\n');
    if let Some(heard) = &heard {
        report.push_str("--- what the loopback peer saw ---\n");
        report.push_str(&ngnomes_agent::truncate(&heard.describe(), 3000));
    }
    if let Some(out) = &last_out {
        let text = if obs.report.is_empty() { out.describe() } else { obs.report.clone() };
        report.push_str("--- output ---\n");
        report.push_str(&ngnomes_agent::truncate(&text, 6000));
    }
    if let Some(f) = obs.further.as_deref().filter(|f| !f.observed.report.is_empty()) {
        let what = if f.observed.signature.as_ref().is_some_and(outcome::recoverable) { "a misaligned access the run went past" } else { "the report the run ended on" };
        report.push_str(&format!("\n--- {what} ---\n"));
        report.push_str(&ngnomes_agent::truncate(&f.observed.report, 3000));
    }
    Ok((record, Some(obs), report))
}

/// Code's verdict on whether this observation reproduces the candidate.
/// `reach` is the run's coverage, used for the driver-assertion rule.
pub fn judge(target: &Target, obs: &Observed, reach: &ngnomes_core::domain::ReachabilitySignals) -> (bool, String) {
    use ngnomes_core::domain::ExpectedSignal;
    let c = &target.candidate;
    if obs.outcome == ReproOutcome::NotReproduced {
        return (false, "no signal observed".into());
    }
    let Some(sig) = &obs.signature else { return (false, "no signature".into()) };
    if obs.outcome == ReproOutcome::HangTimeout {
        // Only a predicted hang is one. A reproducer that hammers a race
        // under a sanitizer and runs out of time has shown that it is
        // slow, and a patch could never make that go away.
        let ok = c.expected_signal == ExpectedSignal::Hang;
        return (ok, if ok {
            "MATCH: hang observed as predicted (location cannot be checked for hangs)".into()
        } else {
            "the run exceeded its time limit, but this candidate does not predict a hang: running out of time proves nothing. Bound the reproducer's work so it finishes well inside the limit, do not redirect the target's output away, and let the sanitizer report the defect".into()
        });
    }
    // A failing assert() in the reproducer itself demonstrates a *logic*
    // defect only: the value the driver expected is the model's claim, so
    // it counts only when coverage proves the candidate's function ran and
    // the candidate is not a memory-safety prediction.
    if outcome::driver_raised(sig) {
        let logic_family = matches!(c.family, CweFamily::Input | CweFamily::Integer | CweFamily::Arithmetic | CweFamily::Resource | CweFamily::Logic);
        let logic_signal = matches!(c.expected_signal, ExpectedSignal::Assertion | ExpectedSignal::Ubsan | ExpectedSignal::Unknown);
        if obs.outcome != ReproOutcome::AssertionFailure || !(logic_family || logic_signal) {
            return (false, format!("the signal was raised by the reproducer's own code ({}), not by the target: a driver-side check cannot demonstrate a {} defect; make the target itself fail under the sanitizer", sig.frames.first().map(String::as_str).unwrap_or("?"), c.family.as_str()));
        }
        if !(reach.known && reach.function_reached) {
            return (false, format!("the assertion is in the reproducer's own code and coverage does not show {}() executing ({}), so it proves nothing about the target; make sure the target function runs (and is linked with $NGNOMES_CFLAGS/$NGNOMES_LDFLAGS so coverage is recorded)", target.function, if reach.known { "file reached, function not" } else { "no coverage data" }));
        }
        return (true, format!("MATCH (driver assertion): {}() executed and the reproducer's check on its result failed — accepted as a demonstration of a logic defect; the predicted signal was {}. submit_reproducer will be accepted for this exact build/run", target.function, crate::prompts::signal_text(c.expected_signal)));
    }
    if !outcome::signal_class_matches(c.expected_signal, c.family, obs) {
        return (false, format!("observed {:?} ({} {}) but the candidate predicts {} — a different signal class; this is NOT a reproduction of this candidate (recorded as a side observation)", obs.outcome, sig.tool, sig.kind, crate::prompts::signal_text(c.expected_signal)));
    }
    if sig.frames.iter().all(|f| outcome::is_driver_frame(f)) {
        return (false, "the signal carries no frames in the project's code, so the location cannot be checked: build with $NGNOMES_CFLAGS/$NGNOMES_LDFLAGS so reports are symbolised, and make the target itself fault".into());
    }
    // A data race is placed by its two accesses, not by whoever called
    // them: a frame of the candidate's file far up one stack is a caller
    // both threads share, and the race under it may be any other code's.
    let accesses = if sig.tool == "tsan" && sig.kind.contains("race") { outcome::race_accesses(&obs.report) } else { Vec::new() };
    if !accesses.is_empty() && !outcome::access_in(&accesses, &target.scope_functions, &target.file) {
        let racing: Vec<&str> = accesses.iter().filter_map(|a| a.first()).map(String::as_str).collect();
        return (false, format!("{} {} fits the prediction, but neither racing access ({}) is in {}, in its file or on its path: this race is between other code, not the predicted defect (side observation). Make the candidate's own unsynchronised access race", sig.tool, sig.kind, racing.join(" and "), target.function));
    }
    let in_place = outcome::frame_in(sig, &target.scope_functions) || outcome::frame_in_file(sig, &target.file);
    let family_ok = outcome::family_matches(c.family, obs);
    // The report the verified claim predicts, named before reproduction:
    // that report, and no other, counts whether or not the family's kinds
    // take it in, where the claim's own function raises it. A report the
    // family leaves out may be ambient (code that reads a format through
    // cast pointers misaligns on every message, and a callback misaligns
    // in whichever function it is reached through), so a frame elsewhere
    // in the file or on the path does not place it. A logic defect is
    // shown by its rule's assertion alone.
    let predicted = c.verification.as_ref().and_then(Verification::predicts);
    let as_predicted = c.family != CweFamily::Logic && predicted.is_some_and(|k| k.is(sig));
    let own = outcome::innermost_in(sig, &target.function, &target.file, target.range);
    match (in_place, family_ok, as_predicted) {
        (true, true, _) => (true, format!("MATCH: {} {} with a frame in the predicted place; submit_reproducer will be accepted for this exact build/run", sig.tool, sig.kind)),
        (true, false, true) if own => (true, format!("MATCH: {} {}, the report the verified claim predicts, raised in {}; submit_reproducer will be accepted for this exact build/run", sig.tool, sig.kind, target.function)),
        (true, false, true) => (false, format!(
            "{} {} is the report the verified claim predicts, but it was raised in {}, not in {}: outside the {} family that report counts only where the claim's own function raises it (side observation). Make the defect happen in {}",
            sig.tool,
            sig.kind,
            sig.frames.iter().find(|f| !outcome::is_driver_frame(f)).map(String::as_str).unwrap_or("?"),
            target.function,
            c.family.as_str(),
            target.function
        )),
        (true, false, false) => (false, format!("{} {} in the predicted place, but that kind does not fit the {} family of this candidate{} — a different defect at the same spot (recorded as a side observation)", sig.tool, sig.kind, c.family.as_str(), predicted.map(|k| format!(" and is not the report its verified claim predicts ({})", k.name())).unwrap_or_default())),
        (false, ..) => (false, format!("{} {} fits the prediction but no project frame is in {} or on its path ({}); the fault is elsewhere (side observation)", sig.tool, sig.kind, target.function, target.scope_functions.iter().take(8).cloned().collect::<Vec<_>>().join(", "))),
    }
}

/// The first misaligned access a run went past that matches the
/// candidate, with code's verdict on it: one may be the defect itself,
/// when the run went on to end on another report.
pub fn judge_went_past(target: &Target, obs: &Observed, reach: &ngnomes_core::domain::ReachabilitySignals) -> Option<(usize, String)> {
    (0..obs.recovered.len()).find_map(|k| match judge(target, &outcome::went_past(obs, k), reach) {
        (true, why) => Some((k, why)),
        (false, _) => None,
    })
}

/// The peer's specification and log hold the second listener's address,
/// which a reproducer must not learn. Returns the file a text names.
pub fn peer_private(text: &str) -> Option<&'static str> {
    [".peer/spec", ".peer/log", ".peer/peer"].into_iter().find(|p| text.contains(p))
}

/// Why a build/run pair is refused, if it is.
fn refused(settings: &RunSettings, build: &str, run: &str) -> Option<String> {
    if run.is_empty() {
        return Some("run must not be empty".into());
    }
    if let Some(bad) = screen::screen_run(&format!("{build}\n{run}"), &settings.project) {
        return Some(format!("refused: commands may not use {bad}"));
    }
    if let Some(plain) = settings.dirs.plain_used(&format!("{build}\n{run}")) {
        return Some(format!(
            "refused: `{plain}` is the plain, uninstrumented build; link and run against the sanitized build in `{}` so the sanitizer sees the project's code and a patch rebuilt there reaches the reproducer",
            settings.dirs.sanitized.as_deref().unwrap_or("?")
        ));
    }
    if let Some(private) = peer_private(&format!("{build}\n{run}")) {
        return Some(format!("refused: `{private}` is the harness's own; the reproducer is given $NGNOMES_PEER and may read $NGNOMES_PEER_RECORD"));
    }
    if let Some(words) = screen::forged_report(&format!("{build}\n{run}")) {
        return Some(format!("refused: the commands carry `{words}`, words a report begins with; a run is judged on the reports it prints, so a reproducer prints none of its own"));
    }
    if let Some(setting) = screen::runtime_options(&format!("{build}\n{run}")) {
        return Some(runtime_options_refused(settings, &setting, &format!("{build}\n{run}")));
    }
    if let Some(bad) = screen::runtime_reached(&format!("{build}\n{run}")) {
        return Some(format!("refused: the commands use {bad}"));
    }
    if let Some(option) = screen::chosen_checks(&format!("{build}\n{run}"), own_flags(settings)) {
        return Some(chosen_checks_refused(settings, &option, "the commands give"));
    }
    if let Some(flag) = screen::screen_command(build).or_else(|| screen::screen_compiles(run)) {
        if screen::overrides_language(&flag) {
            return Some(format!("refused: `{flag}` makes the compiler read a file under other rules than its name gives it (a language, an assembler or LLVM source, options from a file, a standard without `//` comments, options past the driver): every file named as C or C++ is held to the C rules, so name each source by what it is and give the compiler its options on the command line"));
        }
        if screen::defines_denied_name(&flag) {
            return Some(format!("refused: `{flag}` defines a name for a function a reproducer may not use"));
        }
        return Some(format!("refused: `{flag}` changes how the project's sources are compiled; reproducers call the project's code as built (link the built library/objects, or compile the project's sources unchanged with $NGNOMES_CFLAGS)"));
    }
    None
}

/// Why a command that names a runtime setting is refused, with the
/// harness's own way: the variant's options, which every run is made
/// with, and allocation-failure injection for an allocation that is to
/// fail.
fn runtime_options_refused(settings: &RunSettings, setting: &str, commands: &str) -> String {
    let own: Vec<String> = settings.env.iter().filter(|(k, _)| screen::is_runtime_setting(k)).map(|(k, v)| format!("{k}={v}")).collect();
    let own = if own.is_empty() { String::new() } else { format!(" ({})", own.join(" ")) };
    let failing = if screen::limits_allocator(commands) {
        ". To make an allocation fail, fail it from the reproducer, as allocation-failure injection is done and recorded: an allocator it hands the project's own allocator interface, or an address-space limit it sets; under the variant's options a refused allocation returns NULL"
    } else {
        ""
    };
    format!("refused: `{setting}`: the runtimes' options are the harness's. Every run is made with the variant's own{own}, and a report is judged as they produce it, so a command sets, changes, clears and reads none of them{failing}")
}

/// The flags the variant builds with, as the reproducer is given them.
fn own_flags(settings: &RunSettings) -> &str {
    settings.env.get("NGNOMES_CFLAGS").map(String::as_str).unwrap_or("")
}

/// Why a command or a file that chooses the sanitizer's checks is refused.
fn chosen_checks_refused(settings: &RunSettings, option: &str, holder: &str) -> String {
    format!(
        "refused: {holder} `{option}`: the sanitizer's checks are the variant's (`{}`, in $NGNOMES_CFLAGS and $NGNOMES_LDFLAGS), and a run is judged under them, so a reproducer adds no check, turns none off or leaves it out, and changes none of how they report: a report of a check the variant does not enable is not one of its build, and code built with fewer is not what a patch is validated against. Build with the variant's flags as given, and change a driver whose own code trips a check rather than the check",
        own_flags(settings)
    )
}

/// What a run would do with the reproducer's files that the screen of
/// each file alone does not see: a source includes one screened as data
/// (`unscreened_include`), a command hands one to the linker, which reads
/// a text file as a script of its own, or a script chooses the
/// sanitizer's checks.
pub(crate) fn files_refused(settings: &RunSettings, build: &str, run: &str, files: &[(String, String)]) -> Option<String> {
    if let Some(why) = unscreened_include(files) {
        return Some(why);
    }
    let written: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
    let scripts = files.iter().filter(|(p, _)| !screen::is_c_file(p));
    for (holder, text) in std::iter::once(("the commands give".to_string(), format!("{build}\n{run}"))).chain(scripts.clone().map(|(p, c)| (format!("{p} gives"), c.clone()))) {
        if let Some(input) = screen::link_inputs(&text, &written) {
            return Some(format!("refused: {holder} the linker `{input}`, one of the reproducer's files that is not named as a C or C++ file: the linker reads a text file it cannot take as an object as a script of its own, which can define one name as another, and the C rules were never applied to it. A reproducer's own code is a C or C++ source; its inputs are read at run time"));
        }
    }
    scripts.into_iter().find_map(|(p, c)| screen::chosen_checks(c, own_flags(settings)).map(|o| chosen_checks_refused(settings, &o, &format!("{p} gives"))))
}

/// A source of the reproducer's that includes, by its file name, one of
/// its files that is not named as a C or C++ file. What an include names
/// is compiled as C, and such a file was screened under the rules of a
/// script or an input, which do not refuse calls. Found by the name alone,
/// whatever the directory and include path a build gives.
pub(crate) fn unscreened_include(files: &[(String, String)]) -> Option<String> {
    let plain: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).filter(|p| !screen::is_c_file(p)).collect();
    for (path, content) in files.iter().filter(|(p, _)| screen::is_c_file(p)) {
        for inc in screen::included_files(content) {
            let base = inc.rsplit('/').next().unwrap_or(&inc);
            if let Some(f) = plain.iter().find(|p| p.rsplit('/').next() == Some(base)) {
                return Some(format!("refused: {path} includes `{inc}`, which names {f}: what an include names is compiled as C, and {f} is not named as a C or C++ file, so the C rules were never applied to it; name it as one (a header, `.h`), or have the reproducer read it at run time as data"));
            }
        }
    }
    None
}

/// An empty build after a compiled run reuses that run's build command:
/// the record must let a fresh tree rebuild the driver, and the binary
/// must match the sources as they are now.
fn build_or_last(state: &SharedState, build: &str) -> String {
    let build = build.trim();
    if !build.is_empty() {
        return build.to_string();
    }
    state.lock().unwrap().runs.iter().rev().find(|r| !r.build_command.trim().is_empty()).map(|r| r.build_command.trim().to_string()).unwrap_or_default()
}

/// Record a run with the files it built and ran.
fn record_run(state: &SharedState, record: RunRecord, obs: Option<Observed>, files: Vec<(String, String)>) {
    let mut st = state.lock().unwrap();
    st.artifacts.extend(record.artifacts.iter().cloned());
    let idx = st.runs.len();
    if record.matched_expected {
        st.last_matched = Some(idx);
    }
    st.runs.push(record);
    st.observed.push(obs);
    st.run_files.push(files);
}

/// The reproducer's files as they are now.
fn current_files(state: &SharedState) -> Vec<(String, String)> {
    state.lock().unwrap().files.clone()
}

#[async_trait]
impl Tool for RunReproducer {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "run_reproducer".into(),
            description: "Build (optional) and run the reproducer in the container. Returns the outcome decided by code: parsed sanitizer/assertion/signal/timeout, the crash signature with in-tree frames, whether it matches the candidate's predicted signal and location, and hierarchical reachability (file/function/landmark lines) from coverage. With `peer`, the harness's loopback peer is up during the run and the answer shows what it received; a driver may read those bytes from the file named by $NGNOMES_PEER_RECORD (and $NGNOMES_PEER_OTHER_RECORD) to assert a rule on what the target sent.".into(),
            parameters: json!({"type":"object","properties":{
                "build":{"type":"string","description":"shell to compile, e.g. cc $NGNOMES_CFLAGS -I. .ngnomes-repro/repro.c -o .ngnomes-repro/repro build/libfoo.a $NGNOMES_LDFLAGS; empty reuses this session's last build command (a fresh tree must be able to rebuild the driver), or nothing to build if there never was one"},
                "run":{"type":"string","description":"shell to execute, e.g. .ngnomes-repro/repro or sh .ngnomes-repro/run.sh"},
                "repeat":{"type":"integer","description":"executions (stateful bugs may need several); default chosen by family"},
                "peer": peer_schema()},
                "required":["run"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let build = build_or_last(&self.state, args["build"].as_str().unwrap_or(""));
        let run = args["run"].as_str().unwrap_or("").trim().to_string();
        if let Some(why) = refused(&self.settings, &build, &run).or_else(|| files_refused(&self.settings, &build, &run, &current_files(&self.state))) {
            return Ok(ToolResult::error(why));
        }
        let script = match peer_of(&args) {
            Ok(s) => s,
            Err(why) => return Ok(ToolResult::error(why)),
        };
        let repeat = args["repeat"].as_u64().map(|n| n as u32);
        let iteration = self.state.lock().unwrap().iteration;
        let files = current_files(&self.state);
        let (record, obs, report) = execute_run(self.sandbox.as_ref(), &self.target, &self.settings, &self.evidence, iteration, &build, &run, repeat, None, script.as_ref()).await?;
        record_run(&self.state, record, obs, files);
        Ok(ToolResult::text(report))
    }
}

// ---- observe_reproducer ------------------------------------------------------

/// `run_reproducer` for a defect no sanitizer reports: the agent names
/// the object a write should leave, and code watches for it.
pub struct ObserveReproducer {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    pub target: Arc<Target>,
    pub settings: RunSettings,
    pub evidence: Evidence,
    pub graph: Arc<Graph>,
    /// The image holds a debugger. Without one only a state the peer
    /// records can be observed.
    pub debugger: bool,
}

/// The prediction a tool call states, or what is wrong with it.
pub fn prediction_of(args: &Value) -> std::result::Result<StatePrediction, String> {
    let text = |k: &str| args[k].as_str().unwrap_or("").trim().to_string();
    match text("predict").as_str() {
        "input_as_format" => return Ok(StatePrediction::InputAsFormat),
        "access_after_release" => {
            let names = |k: &str| -> Vec<String> {
                match &args[k] {
                    Value::String(s) => vec![s.trim().to_string()],
                    Value::Array(a) => a.iter().filter_map(|v| v.as_str()).map(|s| s.trim().to_string()).collect(),
                    _ => Vec::new(),
                }
            };
            let (at, release, object, allocator) = (text("at"), text("release"), text("object"), text("allocator"));
            if at.is_empty() || release.is_empty() || object.is_empty() || allocator.is_empty() {
                return Err("access_after_release needs `at` (the function that uses the stale pointer), `release` (the project function that releases the block), `object` (the pointer it is given, as it reads at its entry) and `allocator` (the project function that hands released blocks out again)".into());
            }
            return Ok(StatePrediction::AccessAfterRelease { at, release, object, allocator, size: names("size") });
        }
        "credential_at_unnamed_peer" => return Ok(StatePrediction::CredentialAtUnnamedPeer),
        "" | "write_outside_object" => {}
        other => return Err(format!("`{other}` is not a state that can be predicted: write_outside_object, access_after_release, input_as_format or credential_at_unnamed_peer")),
    }
    let at = text("at");
    if at.is_empty() {
        return Err("`at` (the function during which the object is watched) is required".into());
    }
    let side = match text("side").as_str() {
        "" | "after" => WatchSide::After,
        "before" => WatchSide::Before,
        other => return Err(format!("side `{other}` is neither `after` nor `before`")),
    };
    let (field, allocator) = (text("field"), text("allocator"));
    let object = match (field.is_empty(), allocator.is_empty()) {
        (false, true) => WatchedObject::Field { expr: field },
        (true, false) => {
            let size: Vec<String> = match &args["size"] {
                Value::String(s) => vec![s.trim().to_string()],
                Value::Array(a) => a.iter().filter_map(|v| v.as_str()).map(|s| s.trim().to_string()).collect(),
                _ => Vec::new(),
            };
            WatchedObject::Block { allocator, size }
        }
        _ => return Err("name the object once: either `field` (a struct member) or `allocator` with `size` (a block the project's allocator returns)".into()),
    };
    Ok(StatePrediction::WriteOutsideObject { at, object, side })
}

/// The peer a tool call scripts, if any, or what is wrong with it. Hex is
/// kept as the plain digits of the bytes it gives (`peer::hex_bytes`, then
/// `peer::canonical`), so that the record and every replay hold what the
/// peer sends; a field of the wrong type is refused, never read as empty.
pub fn peer_of(args: &Value) -> std::result::Result<Option<PeerScript>, String> {
    let p = &args["peer"];
    if p.is_null() {
        return Ok(None);
    }
    let text = |v: &Value, field: &str, what: &str| -> std::result::Result<String, String> {
        match &v[field] {
            Value::Null => Ok(String::new()),
            Value::String(t) => Ok(t.clone()),
            _ => Err(format!("{what}: `{field}` is text, a JSON string")),
        }
    };
    let hex_field = |v: &Value, field: &str, what: &str| -> std::result::Result<String, String> {
        match &v[field] {
            Value::Null => Ok(String::new()),
            Value::String(h) => peer::hex_bytes(h).map(|b| peer::canonical(&b)).map_err(|e| format!("{what}: `{field}` is not hex: {e} ({})", peer::HEX_FORM)),
            _ => Err(format!("{what}: `{field}` is a string of hex digits, as \"0a 1b 2c 3d\"")),
        }
    };
    let listener = |v: &Value, name: &str| -> std::result::Result<PeerListener, String> {
        let list = match &v["replies"] {
            Value::Null => &[][..],
            Value::Array(a) => a.as_slice(),
            _ => return Err(format!("`replies` of {name} is a list: [{{\"send\": text, \"hex\": bytes, \"close\": bool}}, …]")),
        };
        let mut replies = Vec::new();
        for (i, r) in list.iter().enumerate() {
            let what = format!("reply {} of {name}", i + 1);
            match r {
                Value::String(send) => replies.push(PeerReply { send: send.clone(), ..Default::default() }),
                Value::Object(_) => {
                    let close = match &r["close"] {
                        Value::Null => false,
                        Value::Bool(b) => *b,
                        _ => return Err(format!("{what}: `close` is true or false")),
                    };
                    replies.push(PeerReply { send: text(r, "send", &what)?, hex: hex_field(r, "hex", &what)?, close });
                }
                _ => return Err(format!("{what}: a reply is text, or {{\"send\": text, \"hex\": bytes, \"close\": bool}}")),
            }
        }
        Ok(PeerListener { greeting: text(v, "greeting", &format!("the greeting of {name}"))?, greeting_hex: hex_field(v, "greeting_hex", &format!("the greeting of {name}"))?, replies })
    };
    if !p.is_object() {
        return Err("`peer` is an object: {\"greeting\": text, \"replies\": [{\"send\": text, \"close\": bool}], \"other\": {…}}".into());
    }
    let section = |key: &str, name: &str| match &p[key] {
        Value::Null => Ok(None),
        v @ Value::Object(_) => listener(v, name).map(Some),
        _ => Err(format!("{name} is an object, as the peer itself is: {{\"greeting\": …, \"replies\": […]}}")),
    };
    let script = PeerScript { named: listener(p, "the first listener")?, other: section("other", "`other`")?, dial: section("dial", "`dial`")? };
    peer::check(&script)?;
    Ok(Some(script))
}

const PEER_SCHEMA: &str = r#"{"type":"object","description":"Start the harness's loopback peer around the run. The reproducer opens no socket: it gives the target the address in $NGNOMES_PEER (also $NGNOMES_PEER_HOST, $NGNOMES_PEER_PORT). The peer answers each message it receives with the next reply, records every byte, and interprets nothing. In the text, {{peer}} and {{other}} are the two listeners' host:port and {{canary}} is $NGNOMES_CANARY.","properties":{"greeting":{"type":"string","description":"sent when a connection is accepted, for a server that speaks first"},"greeting_hex":{"type":"string","description":"greeting bytes as hex, for a protocol that is not text, written as a reply's `hex`"},"replies":{"type":"array","items":{"type":"object","properties":{"send":{"type":"string","description":"text to send"},"hex":{"type":"string","description":"bytes to send, as hex (after `send` if both are given): use it for a binary protocol, where a byte above 0x7f cannot be written as text. Two hex digits per byte; spaces and line breaks may stand between bytes, never inside one; `00*100` writes 100 bytes of 00"},"close":{"type":"boolean","description":"close the connection after sending"}}}},"other":{"type":"object","description":"a second listener on another loopback host. The reproducer is never told its address: the target can only learn it from a reply of the first that contains {{other}} (a redirect, a referral)","properties":{"greeting":{"type":"string"},"greeting_hex":{"type":"string","description":"greeting bytes as hex, as in the first listener's replies"},"replies":{"type":"array","items":{"type":"object","properties":{"send":{"type":"string"},"hex":{"type":"string","description":"bytes as hex, as in the first listener's replies"},"close":{"type":"boolean"}}}}}},"dial":{"type":"object","description":"for a target that is itself a server: the peer connects to it. Make the target listen on $NGNOMES_TARGET_PORT (127.0.0.1; also $NGNOMES_TARGET as host:port) and return when the connection ends; the peer keeps trying until the target answers, sends `greeting` on connecting when the client speaks first, and then one reply per message the target sends","properties":{"greeting":{"type":"string"},"greeting_hex":{"type":"string","description":"greeting bytes as hex, as in the first listener's replies"},"replies":{"type":"array","items":{"type":"object","properties":{"send":{"type":"string"},"hex":{"type":"string","description":"bytes as hex, as in the first listener's replies"},"close":{"type":"boolean"}}}}}}}}"#;

fn peer_schema() -> Value {
    serde_json::from_str(PEER_SCHEMA).unwrap_or(Value::Null)
}

#[async_trait]
impl Tool for ObserveReproducer {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "observe_reproducer".into(),
            description: "For a defect that raises no signal. Builds and runs like run_reproducer; when nothing fires, code looks for the state you predict and decides. \
`write_outside_object` (spatial, integer, arithmetic): a write that stays inside memory the process owns, past a struct member into the next member or past a block handed out by the project's own pool or arena allocator. The run is repeated under a debugger with a write watchpoint on the first byte(s) next to the object you name, while the function `at` runs. The write must come from the project's code under `at`, must not be the neighbouring member's own writer or the allocator's bookkeeping, and `control_run` (the same program on an input that fits) must reach the same watch without it. \
`access_after_release` (temporal, pointer): a block that a pool or arena of the project keeps is used after the project's own release function gave it back. The memory stays allocated, so AddressSanitizer says nothing. Name `release` (the releasing function), `object` (the pointer it is given, or an array member of what it is given, as it reads at its entry: `n`, `pool->start`, `n->name`), `allocator` (the project function that hands such blocks out again, which ends the watch) and `at` (the function that uses the stale pointer); give a `control_run`. The first eight bytes of what `object` points to are watched for reads and writes after `release` returns; the release function's and the allocator's own accesses do not count, nor does an access by the reproducer. A release function that hands its memory to free() is refused: that use AddressSanitizer reports. \
`input_as_format` (input): bytes the target received as data are used as the format of a printf-family call. Plant $NGNOMES_CANARY where the project takes data (or {{canary}} in a peer's reply); the run is repeated under a debugger that stops at every formatted-output call and reads its format. A function that takes a format itself, called by the reproducer with the canary as that format, shows nothing. \
`credential_at_unnamed_peer` (logic, input): the target sends a credential to a host the application never named. Needs `peer` with `other`. Give the target $NGNOMES_CANARY as the credential for $NGNOMES_PEER through its API; the first peer's reply sends the target to {{other}}. The state holds when both peers receive the canary in a credential position (an Authorization, Proxy-Authorization or Cookie header; a PASS, AUTH or LOGIN command) and coverage shows the candidate's function ran. An option of the project that is documented to forward credentials shows documented behaviour, not a defect. \
Under the debugger, `run` (and `control_run`) must be the program and plain arguments, no shell syntax.".into(),
            parameters: json!({"type":"object","properties":{
                "predict":{"type":"string","enum":["write_outside_object","access_after_release","input_as_format","credential_at_unnamed_peer"],"description":"default write_outside_object"},
                "build":{"type":"string","description":"as for run_reproducer"},
                "run":{"type":"string","description":"the triggering run: program and plain arguments, e.g. .ngnomes-repro/repro .ngnomes-repro/long.txt"},
                "control_run":{"type":"string","description":"write_outside_object and access_after_release: the same program on a benign input that takes the same path without the defect"},
                "at":{"type":"string","description":"a function of the candidate's path. write_outside_object: the object is located when it is entered and writes count while it is on the stack. access_after_release: accesses count while it is on the stack"},
                "release":{"type":"string","description":"access_after_release: the project function that releases the block"},
                "object":{"type":"string","description":"access_after_release: the pointer released, as it reads at the entry of `release` (`n`, `pool->start`), or an array member of it (`n->name`)"},
                "field":{"type":"string","description":"write_outside_object: the struct member overrun, as it reads inside `at` at its entry: `ctx->name`, `p->items[2].label` (only ->, . and [number])"},
                "allocator":{"type":"string","description":"write_outside_object, instead of `field`: the project function that returns the block overrun, called while `at` runs. access_after_release: the project function that hands released blocks out again"},
                "size":{"type":"array","items":{"type":"string"},"description":"with `allocator`: the name of its parameter that is the block's size in bytes (two names when the size is their product); optional for access_after_release"},
                "side":{"type":"string","enum":["after","before"],"description":"which edge the write crosses; default after"},
                "peer": peer_schema()},
                "required":["run"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let build = build_or_last(&self.state, args["build"].as_str().unwrap_or(""));
        let run = args["run"].as_str().unwrap_or("").trim().to_string();
        if let Some(why) = refused(&self.settings, &build, &run).or_else(|| files_refused(&self.settings, &build, &run, &current_files(&self.state))) {
            return Ok(ToolResult::error(why));
        }
        let prediction = match prediction_of(&args).and_then(|p| observe::validate(&p, &self.target, &self.graph).map(|_| p)) {
            Ok(p) => p,
            Err(why) => return Ok(ToolResult::error(why)),
        };
        let script = match peer_of(&args) {
            Ok(s) => s,
            Err(why) => return Ok(ToolResult::error(why)),
        };
        let at_peer = prediction == StatePrediction::CredentialAtUnnamedPeer;
        if at_peer && script.as_ref().and_then(|s| s.other.as_ref()).is_none() {
            return Ok(ToolResult::error("credential_at_unnamed_peer needs `peer` with `other`: the second listener is the host the application never named"));
        }
        if !at_peer && !self.debugger {
            return Ok(ToolResult::error("this image has no debugger, so this state cannot be observed here"));
        }
        let control_run = if prediction.needs_control() { args["control_run"].as_str().unwrap_or("").trim().to_string() } else { String::new() };
        if prediction.needs_control() {
            if let Some(why) = refused(&self.settings, "", &control_run) {
                return Ok(ToolResult::error(format!("control_run: {why}")));
            }
            if let Err(why) = observe::direct(&control_run) {
                return Ok(ToolResult::error(why));
            }
            if run.split(' ').next() != control_run.split(' ').next() {
                return Ok(ToolResult::error("run and control_run must start the same program: only the input differs"));
            }
            if run == control_run {
                return Ok(ToolResult::error("control_run must differ from run: it is the benign input"));
            }
        }
        if !at_peer {
            if let Err(why) = observe::direct(&run) {
                return Ok(ToolResult::error(why));
            }
        }
        let plan = observe::Plan { prediction, control_run };
        let iteration = self.state.lock().unwrap().iteration;
        let files = current_files(&self.state);
        let (record, obs, report) = execute_run(self.sandbox.as_ref(), &self.target, &self.settings, &self.evidence, iteration, &build, &run, Some(1), Some(&plan), script.as_ref()).await?;
        record_run(&self.state, record, obs, files);
        Ok(ToolResult::text(report))
    }
}

// ---- submit_reproducer -------------------------------------------------------

pub struct SubmitReproducer {
    pub state: SharedState,
}

#[async_trait]
impl Tool for SubmitReproducer {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_reproducer".into(),
            description: "Finish. Accepted only when the most recent run_reproducer produced the predicted signal in the predicted place, `build`/`run` are exactly that run's commands, and the reproducer's files are the ones that run built and ran.".into(),
            parameters: json!({"type":"object","properties":{"build":{"type":"string"},"run":{"type":"string"},"summary":{"type":"string","description":"what the reproducer does and why the defect fires"}},"required":["run","summary"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let st = self.state.lock().unwrap();
        let Some(last) = st.runs.last() else { return Ok(ToolResult::error("nothing has been run yet")) };
        if !last.matched_expected {
            return Ok(ToolResult::error("the most recent run did not produce the predicted signal in the predicted place; keep iterating (when the steps run out, the layer records the most recent run that matched, with the files that run built)"));
        }
        let build = args["build"].as_str().unwrap_or("").trim();
        let run = args["run"].as_str().unwrap_or("").trim();
        if build != last.build_command.trim() || run != last.run_command.trim() {
            return Ok(ToolResult::error(format!("build/run must be exactly the matched run's commands:\nbuild: {}\nrun: {}", last.build_command, last.run_command)));
        }
        if st.run_files.last().is_some_and(|ran| *ran != st.files) {
            let changed: Vec<&str> = st.files.iter().filter(|f| !st.run_files.last().is_some_and(|ran| ran.contains(f))).map(|(p, _)| p.as_str()).collect();
            return Ok(ToolResult::error(format!("the reproducer's files changed after the matched run ({}): what is recorded is what a run built and ran. Run the reproducer again as it is now, or write back the version that matched", changed.join(", "))));
        }
        Ok(ToolResult::finish("accepted", args))
    }
}

// ---- test_examples -----------------------------------------------------------

pub struct TestExamples {
    pub graph: Arc<Graph>,
    pub sources: Arc<SourceCache>,
}

#[async_trait]
impl Tool for TestExamples {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "test_examples".into(), description: "How the project's own tests, example programs and fuzz harnesses call the named API: source of up to three entry functions (main/test/harness) that call it. Entry information only.".into(), parameters: json!({"type":"object","properties":{"api":{"type":"string"}},"required":["api"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let api = args["api"].as_str().unwrap_or("").trim();
        if api.is_empty() {
            return Ok(ToolResult::error("api must not be empty"));
        }
        let mut hits: Vec<String> = Vec::new();
        for f in self.graph.functions.iter().filter(|f| matches!(f.entry, Some(EntryKind::TestProgram | EntryKind::FuzzHarness | EntryKind::Main))) {
            if f.calls.iter().any(|c| c == api) {
                hits.push(format!("// {} ({}:{}-{}) [{:?}]\n{}", f.name, f.file.display(), f.line_start, f.line_end, f.entry.unwrap(), ngnomes_context::sources::cap(&self.sources.function(f), 4000)));
                if hits.len() >= 3 {
                    break;
                }
            }
        }
        if hits.is_empty() {
            // Any caller at all, as a fallback.
            if let Some(f) = self.graph.find(api) {
                let callers: Vec<String> = self.graph.callers.get(&f.id).into_iter().flatten().filter_map(|id| self.graph.get(*id)).map(|c| format!("{} ({})", c.name, c.file.display())).take(10).collect();
                return Ok(ToolResult::text(format!("no test/example/harness entry calls {api} directly; in-tree callers: {}", if callers.is_empty() { "none".into() } else { callers.join(", ") })));
            }
            return Ok(ToolResult::text(format!("no test/example/harness entry calls {api}, and it is not a known function")));
        }
        Ok(ToolResult::text(hits.join("\n\n")))
    }
}

/// Test-usage hint for the task prompt: names of entry functions that call
/// the candidate's function or its public callers.
pub fn test_hint(graph: &Graph, function: &str) -> String {
    let mut names: Vec<String> = Vec::new();
    for f in graph.functions.iter().filter(|f| matches!(f.entry, Some(EntryKind::TestProgram | EntryKind::FuzzHarness))) {
        if f.calls.iter().any(|c| c == function) {
            names.push(format!("{} in {}", f.name, f.file.display()));
        }
    }
    names.truncate(4);
    if names.is_empty() { String::new() } else { format!("{} call {function} directly (use test_examples)", names.join(", ")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, ExpectedSignal, Severity};
    use ngnomes_sandbox::ScriptedSandbox;
    use ngnomes_store::MemoryStore;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn candidate() -> VulnerabilityCandidate {
        VulnerabilityCandidate {
            id: Uuid::new_v4(),
            title: "overflow in inflate".into(),
            cwe: None,
            family: CweFamily::Spatial,
            severity: Severity::High,
            primary_location: CodeLocation { file: PathBuf::from("inflate.c"), line_start: 600, line_end: 1300 },
            function: None,
            function_name: "inflate".into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Asan,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 0.9,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority: 90,
            triage: None, trigger: Default::default(),
            created_at: now(),
        }
    }

    fn target() -> Arc<Target> {
        Arc::new(Target { candidate: candidate(), file: "inflate.c".into(), function: "inflate".into(), range: (600, 1300), landmark_lines: vec![650], scope_functions: vec!["inflate".into(), "uncompress".into()], variant: Variant::AddressUndefined, facts: Default::default() })
    }

    fn settings() -> RunSettings {
        RunSettings { compile_timeout_secs: 60, run_timeout_secs: 10, repeat_runs: 3, tsan_repeat_runs: 5, coverage: true, env: BTreeMap::new(), dirs: crate::sanitize::BuildDirs { sanitized: Some(".ngnomes/build-asan".into()), plain: Some(".ngnomes/build".into()) }, project: "zlib".into() }
    }

    fn evidence() -> (Evidence, Arc<MemoryStore>) {
        let store = Arc::new(MemoryStore::new());
        (Evidence { store: store.clone(), scan: Uuid::new_v4(), created_by: "test".into() }, store)
    }

    const ASAN: &str = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6\nWRITE of size 1\n    #0 0x1 in inflate /work/inflate.c:1234:9\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:20\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow\n";
    const GCOV: &str = r#"{"files":[{"file":"inflate.c","functions":[{"name":"inflate","execution_count":1}],"lines":[{"line_number":650,"count":1}]}]}"#;

    #[test]
    fn running_out_of_time_is_a_hang_only_where_one_is_predicted() {
        let timeout = outcome::Observed { outcome: ReproOutcome::HangTimeout, signature: Some(ngnomes_core::domain::CrashSignature { tool: "timeout".into(), kind: "hang".into(), ..Default::default() }), report: String::new(), ..Default::default() };
        let reach = ngnomes_core::domain::ReachabilitySignals::default();
        let with = |family: CweFamily, expected: ExpectedSignal| {
            let mut t = (*target()).clone();
            t.candidate.family = family;
            t.candidate.expected_signal = expected;
            judge(&t, &timeout, &reach)
        };
        assert!(with(CweFamily::Resource, ExpectedSignal::Hang).0);
        assert!(with(CweFamily::Concurrency, ExpectedSignal::Hang).0, "a predicted deadlock");
        // A race hunted with a stress loop that is merely slow under the sanitizer.
        for expected in [ExpectedSignal::Tsan, ExpectedSignal::Asan] {
            let (ok, why) = with(CweFamily::Concurrency, expected);
            assert!(!ok && why.contains("does not predict a hang") && why.contains("Bound the reproducer's work"), "{why}");
        }
    }

    #[test]
    fn a_tool_call_states_a_prediction_and_a_peer_as_data() {
        let p = prediction_of(&json!({"at": "fill", "field": "r->name"})).unwrap();
        assert!(matches!(p, StatePrediction::WriteOutsideObject { .. }));
        assert_eq!(prediction_of(&json!({"predict": "input_as_format"})).unwrap(), StatePrediction::InputAsFormat);
        assert_eq!(prediction_of(&json!({"predict": "credential_at_unnamed_peer"})).unwrap(), StatePrediction::CredentialAtUnnamedPeer);
        assert!(prediction_of(&json!({"predict": "shell"})).is_err());
        let p = prediction_of(&json!({"predict": "access_after_release", "at": "use", "release": "node_release", "object": "n->name", "allocator": "node_new"})).unwrap();
        assert!(matches!(&p, StatePrediction::AccessAfterRelease { release, size, .. } if release == "node_release" && size.is_empty()));
        assert!(prediction_of(&json!({"predict": "access_after_release", "at": "use"})).unwrap_err().contains("`release`"));
        assert!(prediction_of(&json!({"predict": "write_outside_object"})).unwrap_err().contains("`at`"));

        assert_eq!(peer_of(&json!({})).unwrap(), None);
        let script = peer_of(&json!({"peer": {"greeting": "220 ready\r\n", "replies": ["331 pass\r\n", {"send": "HTTP/1.1 302 Found\r\nLocation: http://{{other}}/\r\n\r\n", "close": true}], "other": {"replies": [{"send": "ok"}]}}})).unwrap().unwrap();
        assert_eq!(script.named.greeting, "220 ready\r\n");
        assert_eq!((script.named.replies.len(), script.named.replies[0].close, script.named.replies[1].close), (2, false, true));
        assert_eq!(script.other.unwrap().replies[0].send, "ok");
        assert!(peer_of(&json!({"peer": "127.0.0.1"})).is_err());
        assert!(peer_of(&json!({"peer": {}})).unwrap_err().contains("nothing to say"));
        // Hex written as a dump, with spaces and line breaks between bytes
        // and repeats, is kept as the plain digits of the bytes it gives.
        let dump = peer_of(&json!({"peer": {"greeting_hex": "ff 00", "replies": [{"hex": "01 00 0b 00\n1d 00*3"}]}})).unwrap().unwrap();
        assert_eq!((dump.named.greeting_hex.as_str(), dump.named.replies[0].hex.as_str()), ("ff00", "01000b001d000000"));
        let odd = peer_of(&json!({"peer": {"replies": [{"hex": "01 00 0b 0"}]}})).unwrap_err();
        assert!(odd.starts_with("reply 1 of the first listener: `hex` is not hex: group 4 (`0`, at character 10) has 1 digit"), "{odd}");
        // Bytes given as anything but a string are refused, not sent as none.
        assert!(peer_of(&json!({"peer": {"replies": [{"hex": [1, 0, 11]}]}})).unwrap_err().starts_with("reply 1 of the first listener: `hex` is a string of hex digits"));
        assert!(peer_of(&json!({"peer": {"replies": ["x"], "other": {"greeting_hex": 7}}})).unwrap_err().starts_with("the greeting of `other`: `greeting_hex` is a string"));
        // So is every other field of the wrong type: none is read as empty.
        for (bad, says) in [
            (json!({"replies": [{"send": 5, "hex": "00"}]}), "reply 1 of the first listener: `send` is text"),
            (json!({"replies": [{"send": "a", "close": "true"}]}), "reply 1 of the first listener: `close` is true or false"),
            (json!({"replies": {"send": "a"}}), "`replies` of the first listener is a list"),
            (json!({"replies": ["a"], "other": ["x"]}), "`other` is an object"),
            (json!({"replies": ["a"], "dial": "x"}), "`dial` is an object"),
            (json!({"replies": [7]}), "reply 1 of the first listener: a reply is text"),
        ] {
            let e = peer_of(&json!({"peer": bad})).unwrap_err();
            assert!(e.starts_with(says), "{e}");
        }
        // Long runs are kept as repeats, so a record stays the size of what was written.
        let runs = peer_of(&json!({"peer": {"replies": [{"hex": "1d 00*4000 ff"}]}})).unwrap().unwrap();
        assert_eq!(runs.named.replies[0].hex, "1d 00*4000 ff");
        // The schema the run tools show parses: without it they would offer no `peer`.
        let schema = peer_schema();
        assert!(schema["properties"]["replies"]["items"]["properties"]["hex"]["description"].as_str().unwrap().contains("`00*100` writes 100 bytes of 00"));
        // The examples a model is shown are bytes of no protocol, and read as they say.
        let typed = peer_of(&json!({"peer": {"replies": [{"hex": [1, 0, 11]}]}})).unwrap_err();
        let example = typed.rsplit("as \"").next().unwrap().trim_end_matches('"');
        assert_eq!((example, peer::hex_bytes(example).unwrap()), ("0a 1b 2c 3d", vec![0x0a, 0x1b, 0x2c, 0x3d]), "{typed}");
        assert!(peer::HEX_FORM.contains("`00*100` writes 100 bytes of 00") && peer::hex_bytes("00*100").unwrap() == vec![0; 100]);
        assert!(schema["properties"]["other"]["properties"]["greeting_hex"].is_object() && schema["properties"]["dial"]["properties"]["greeting_hex"]["description"].is_string());
        // The files that hold the second listener's address are the harness's own.
        assert_eq!(peer_private("cat .ngnomes-repro/.peer/spec"), Some(".peer/spec"));
        assert_eq!(peer_private("fopen(getenv(\"NGNOMES_PEER_RECORD\"), \"rb\")"), None);
        assert!(refused(&settings(), "", "sh -c 'grep listen .ngnomes-repro/.peer/log'").unwrap().contains("the harness's own"));
    }

    /// A run with a peer: the peer is compiled once, started around the
    /// run with the run's own exit status kept, and what it received is
    /// part of the answer. The reproducer's environment names the first
    /// listener only.
    #[tokio::test]
    async fn a_run_that_waits_on_the_peer_is_not_a_hang() {
        // A candidate that predicts a hang, and a run that runs out of time.
        let hang = Arc::new(Target { candidate: VulnerabilityCandidate { expected_signal: ngnomes_core::domain::ExpectedSignal::Hang, family: CweFamily::Resource, ..candidate() }, ..(*target()).clone() });
        let left_waiting = "NGNOMES-PEER-RECORD\nready\nopen 0 0\nrecv 0 0 6c000b00\nsent 0 0 32\nrecv 0 0 62000500\n";
        let answered = "NGNOMES-PEER-RECORD\nready\nopen 0 0\nrecv 0 0 6c000b00\nsent 0 0 32\n";
        for (log, waits) in [(left_waiting, true), (answered, false)] {
            let sb = Arc::new(ScriptedSandbox::new());
            sb.on("test -x", 1, "");
            sb.on_stdout("NGNOMES-PEER-RECORD", log);
            sb.on_stdout("gcov", "NO_GCDA");
            sb.on_timeout("( .ngnomes-repro/repro )");
            let (ev, _) = evidence();
            let run = RunReproducer { sandbox: sb.clone(), state: Arc::default(), target: Arc::clone(&hang), settings: settings(), evidence: ev };
            let r = run.call(json!({"build": "cc repro.c -o out", "run": ".ngnomes-repro/repro", "peer": {"replies": [{"hex": "01000b00"}]}})).await.unwrap();
            if waits {
                assert!(!r.content.contains("MATCH") && r.content.contains("WAITING ON THE PEER") && r.content.contains("Unanswered, starting with: 62000500"), "{}", r.content);
            } else {
                assert!(r.content.contains("MATCH: hang observed as predicted"), "every message answered, the target still did not finish: a hang. {}", r.content);
            }
        }
        // A script written as a dump reaches the peer, and the record, as
        // the bytes it gives.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("test -x", 1, "");
        sb.on_stdout("NGNOMES-PEER-RECORD", answered);
        sb.on_stdout("gcov", "NO_GCDA");
        let (ev, _) = evidence();
        let state = SharedState::default();
        let run = RunReproducer { sandbox: sb.clone(), state: Arc::clone(&state), target: Arc::clone(&hang), settings: settings(), evidence: ev };
        run.call(json!({"build": "cc repro.c -o out", "run": ".ngnomes-repro/repro", "peer": {"replies": [{"hex": "01 00 0b 00\n1d 00*3"}]}})).await.unwrap();
        assert!(sb.commands().iter().any(|c| c.contains(".peer/spec") && c.contains("reply 0 01000b001d000000\n")), "{:?}", sb.commands());
        assert_eq!(state.lock().unwrap().runs[0].peer.as_ref().map(|p| p.named.replies[0].hex.clone()), Some("01000b001d000000".to_string()));
        // The record keeps what was said after the last reply, per connection.
        let one = PeerScript { named: PeerListener { replies: vec![PeerReply::default()], ..Default::default() }, other: Some(PeerListener { replies: vec![PeerReply::default()], ..Default::default() }), ..Default::default() };
        let rec = peer::parse_log("ready\nopen 0 0\nrecv 0 0 aa\nsent 0 0 1\nrecv 0 0 bbcc\nopen 1 0\nrecv 1 0 dd\nsent 1 0 1\n");
        assert_eq!(rec.left_waiting(&one), Some((0, &[0xbb, 0xcc][..])));
        assert_eq!(peer::parse_log("ready\nopen 0 0\nrecv 0 0 aa\nsent 0 0 1\n").left_waiting(&one), None);
        // A request on a second connection is not answered by the reply on the first.
        let two = peer::parse_log("ready\nopen 0 0\nopen 0 1\nrecv 0 0 aa\nrecv 0 1 bb\nsent 0 0 1\n");
        assert_eq!(two.left_waiting(&one), Some((0, &[0xbb][..])));
        // A connection the target closed after its last words waits on nothing.
        let closed = peer::parse_log("ready\nopen 0 0\nrecv 0 0 aa\nsent 0 0 1\nrecv 0 0 515549540d0a\nclose 0 0\n");
        assert_eq!(closed.left_waiting(&one), None);
        // With replies left in the script the peer was still to answer: no claim, a reply was due.
        let three = PeerScript { named: PeerListener { replies: vec![PeerReply::default(); 3], ..Default::default() }, ..Default::default() };
        let due = peer::parse_log("ready\nopen 0 0\nrecv 0 0 aa\nsent 0 0 1\nrecv 0 0 bb\n");
        assert_eq!(due.left_waiting(&three), None);
        assert!(due.reply_due(&three) && !due.reply_due(&one));
        // A log whose end was not read says nothing of it.
        let mut cut = peer::parse_log("ready\nopen 0 0\nrecv 0 0 aa\nsent 0 0 1\nrecv 0 0 bb\n");
        cut.cut = true;
        assert_eq!(cut.left_waiting(&one), None);
    }

    #[tokio::test]
    async fn a_run_with_a_peer_starts_it_around_the_run_and_reports_what_it_heard() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("test -x", 1, "");
        sb.on_stdout("NGNOMES-PEER-RECORD", "NGNOMES-PEER-RECORD\nready\nopen 0 0\nrecv 0 0 474554202f20485454502f312e310d0a0d0a\nsent 0 0 19\n");
        sb.on_stdout("gcov", "NO_GCDA");
        let state: SharedState = Arc::default();
        let (ev, store) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"build": "cc repro.c -o out", "run": ".ngnomes-repro/repro", "peer": {"replies": [{"send": "HTTP/1.1 200 OK\r\n\r\n", "close": true}]}})).await.unwrap();
        assert!(r.content.contains("--- what the loopback peer saw ---\nthe peer: 1 connection(s), 1 repl(y/ies) sent\n  connection 1 received 18 byte(s):\n    GET / HTTP/1.1"), "{}", r.content);
        let cmds = sb.commands();
        assert!(cmds.iter().any(|c| c.contains("cat > '.ngnomes-repro/.peer/peer.c'") && c.contains("nGnomes loopback peer")));
        assert!(cmds.iter().any(|c| c == "cc -O1 -o .ngnomes-repro/.peer/peer .ngnomes-repro/.peer/peer.c"));
        let spec = cmds.iter().find(|c| c.contains("cat > '.ngnomes-repro/.peer/spec'")).unwrap();
        assert!(spec.contains("\nlisten 127.0.0.1 ") && spec.contains("\nreply 1 485454502f312e3120323030204f4b0d0a0d0a\n") && spec.matches("listen ").count() == 1, "{spec}");
        assert!(cmds.iter().any(|c| c.contains(".peer/received 15 & ngnomes_peer=$!") && c.contains("( .ngnomes-repro/repro ); ngnomes_rc=$?")), "the run inside the peer's lifetime");
        let st = state.lock().unwrap();
        assert_eq!(st.runs[0].run_command, ".ngnomes-repro/repro", "the record keeps the reproducer's own command");
        assert!(st.runs[0].peer.is_some());
        assert!(store.artifacts(run.evidence.scan).unwrap().iter().any(|a| a.kind == "peer-record"));
    }

    #[tokio::test]
    async fn write_screens_and_records_files() {
        let sb = Arc::new(ScriptedSandbox::new());
        let state: SharedState = Arc::default();
        let w = WriteReproducer { sandbox: sb.clone(), state: state.clone(), root: std::env::temp_dir(), inventory: Arc::new(Default::default()) };
        let r = w.call(json!({"path":"repro.c","content":"int main(){return 0;}"})).await.unwrap();
        assert!(r.content.contains("wrote"), "{}", r.content);
        assert!(sb.commands()[0].contains("cat > '.ngnomes-repro/repro.c' <<'NGNOMES_EOF_"));
        let r = w.call(json!({"path":"../x.c","content":"x"})).await.unwrap();
        assert!(r.content.contains("error"));
        let r = w.call(json!({"path":"bad.c","content":"int main(){ system(\"id\"); }"})).await.unwrap();
        assert!(r.content.contains("refused"));
        let r = w.call(json!({"path":".ngnomes-repro/repro.c","content":"int main(){return 1;}"})).await.unwrap();
        assert!(r.content.contains("wrote"));
        let st = state.lock().unwrap();
        assert_eq!(st.files.len(), 1, "same path replaced");
        assert!(st.files[0].1.contains("return 1"));
    }

    #[tokio::test]
    async fn run_matches_prediction_and_submit_requires_the_same_commands() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(".ngnomes-repro/repro", 1, ASAN);
        sb.on_stdout("gcov", "DUMPED");
        sb.with_file(coverage::DUMP_PATH, GCOV);
        let state: SharedState = Arc::default();
        let (ev, store) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"build":"cc repro.c -L.ngnomes/build -lfoo -o out","run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("refused") && r.content.contains(".ngnomes/build-asan"), "the plain build is refused: {}", r.content);
        let r = run.call(json!({"build":"cc repro.c -o out","run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("MATCH"), "{}", r.content);
        assert!(r.content.contains("landmark lines 650 ran"), "{}", r.content);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.last_matched, Some(0));
            assert_eq!(st.runs[0].executions, 1);
            assert!(st.runs[0].reachability.function_reached);
            assert!(st.runs[0].artifacts.len() >= 3, "build log, run log, report, coverage");
        }
        assert!(store.artifacts(run.evidence.scan).unwrap().iter().any(|a| a.kind == "sanitizer-report"));
        let submit = SubmitReproducer { state: state.clone() };
        let r = submit.call(json!({"build":"other","run":".ngnomes-repro/repro","summary":"s"})).await.unwrap();
        assert!(r.finish.is_none() && r.content.contains("exactly"));
        let r = submit.call(json!({"build":"cc repro.c -o out","run":".ngnomes-repro/repro","summary":"s"})).await.unwrap();
        assert!(r.finish.is_some());

        // A later run with an empty build carries the compile command
        // forward, so the record can rebuild the driver on a fresh tree.
        let r = run.call(json!({"build":"","run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("MATCH"), "{}", r.content);
        assert_eq!(state.lock().unwrap().runs.last().unwrap().build_command, "cc repro.c -o out");
        let r = submit.call(json!({"build":"","run":".ngnomes-repro/repro","summary":"s"})).await.unwrap();
        assert!(r.finish.is_none() && r.content.contains("cc repro.c -o out"), "{}", r.content);
    }

    #[tokio::test]
    async fn wrong_signal_is_a_side_observation_and_temporal_repeats() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(".ngnomes-repro/repro", 1, "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x6\n    #0 0x1 in inflate /work/inflate.c:1234:9\n");
        sb.on_stdout("gcov", "NO_GCDA");
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("does not fit the spatial family"), "{}", r.content);
        assert!(r.content.contains("reachability: unknown") || r.content.contains("inflate() executed"), "{}", r.content);
        {
            let st = state.lock().unwrap();
            assert!(st.last_matched.is_none());
            assert_eq!(st.unexpected().len(), 1);
        }
        let submit = SubmitReproducer { state: state.clone() };
        let r = submit.call(json!({"run":".ngnomes-repro/repro","summary":"s"})).await.unwrap();
        assert!(r.content.contains("did not produce"));

        // Temporal family with nothing observed: three executions.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_stdout("gcov", "NO_GCDA");
        let mut t = (*target()).clone();
        t.candidate.family = CweFamily::Temporal;
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: Arc::new(t), settings: settings(), evidence: ev };
        let r = run.call(json!({"run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("3 execution(s)"), "{}", r.content);
        assert_eq!(sb.commands().iter().filter(|c| c.as_str() == ".ngnomes-repro/repro").count(), 3);
    }

    // Real UBSan stacks end with a blank line.
    const MISALIGNED: &str = "/work/inflate.c:650:9: runtime error: load of misaligned address 0x602000000011 for type 'int', which requires 4 byte alignment\n0x602000000011: note: pointer points here\n    #0 0x1 in inflate /work/inflate.c:650:9\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:9\n\n";
    const SEGV: &str = "==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)\n==7==The signal is caused by a READ memory access.\n    #0 0x1 in other /work/zutil.c:9:5\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:12\n\nSUMMARY: AddressSanitizer: SEGV /work/zutil.c:9:5 in other\n";

    fn reports(store: &MemoryStore, scan: ScanId, ids: &[String]) -> Vec<String> {
        let arts = store.artifacts(scan).unwrap();
        ids.iter().filter(|id| arts.iter().any(|a| &a.id == *id && a.kind == "sanitizer-report")).map(|id| String::from_utf8(store.artifact_bytes(scan, id).unwrap().unwrap()).unwrap()).collect()
    }

    /// A misaligned access the run went past matches a candidate about
    /// one, though the run ended on another report. The run is recorded
    /// with that access's report, and the report it ended on is a signal
    /// of its own, with its own report.
    #[tokio::test]
    async fn a_misaligned_access_the_run_went_past_can_be_the_defect() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_stdout("gcov", "NO_GCDA");
        sb.on(".ngnomes-repro/repro", 1, format!("{MISALIGNED}{SEGV}"));
        let mut t = (*target()).clone();
        t.candidate.family = CweFamily::Pointer;
        t.candidate.expected_signal = ExpectedSignal::Ubsan;
        let state: SharedState = Arc::default();
        let (ev, store) = evidence();
        let scan = ev.scan;
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: Arc::new(t), settings: settings(), evidence: ev };
        let r = run.call(json!({"run":".ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("MATCH") && r.content.contains("a misaligned access the run went past"), "{}", r.content);
        let output = r.content.split("--- output ---").nth(1).unwrap();
        assert!(output.contains("misaligned address") && output.contains("--- the report the run ended on ---\n==7==ERROR: AddressSanitizer: SEGV"), "{output}");
        let st = state.lock().unwrap();
        let matched = &st.runs[0];
        assert_eq!(matched.signature.as_ref().map(|s| s.kind.as_str()), Some("misaligned"));
        let stored = reports(&store, scan, &matched.artifacts);
        assert_eq!(stored.len(), 1, "{stored:?}");
        assert!(stored[0].contains("misaligned address") && !stored[0].contains("SEGV"), "the matched run's report is the access it matched on: {}", stored[0]);
        // The report the run ended on is a signal of its own, shown by its own report.
        let unexpected = st.unexpected();
        assert_eq!(unexpected.len(), 1);
        let (further, obs) = &unexpected[0];
        assert!(!further.matched_expected && further.signature.as_ref().is_some_and(|s| s.kind == "SEGV") && obs.signature == further.signature);
        let theirs = reports(&store, scan, &further.artifacts);
        assert!(theirs.len() == 1 && theirs[0].starts_with("==7==ERROR: AddressSanitizer: SEGV"), "{theirs:?}");
        assert!(further.artifacts.iter().any(|id| matched.artifacts.contains(id)), "the run log is the run's");
    }

    /// A spatial candidate whose verified claim predicts the report.
    fn predicting(report: &str) -> Target {
        let mut t = (*target()).clone();
        t.candidate.expected_signal = ExpectedSignal::Ubsan;
        t.candidate.verification = Some(Verification { verdict: Some(ngnomes_core::domain::Verdict::Confirmed), predicted_report: report.into(), ..Default::default() });
        t
    }

    fn sanitizer(tool: &str, kind: &str, frame: &str) -> Observed {
        Observed { outcome: ReproOutcome::SanitizerError, signature: Some(ngnomes_core::domain::CrashSignature { tool: tool.into(), kind: kind.into(), frames: vec![frame.into(), "main .ngnomes-repro/repro.c:9".into()], headline: format!("{tool} {kind}") }), ..Default::default() }
    }

    /// The report a verified claim predicts reproduces it in the predicted
    /// place, though the family's kinds leave it out. The same report
    /// elsewhere, another kind in the place, a claim that predicts no
    /// report and one that names none are judged as before, and the
    /// signal class still comes first.
    #[test]
    fn the_report_a_verified_claim_predicts_matches_in_the_predicted_place() {
        let reach = ngnomes_core::domain::ReachabilitySignals::default();
        let here = sanitizer("ubsan", "misaligned", "inflate inflate.c:650");
        let (ok, why) = judge(&predicting(""), &here, &reach);
        assert!(!ok && why.contains("does not fit the spatial family of this candidate — a different defect"), "{why}");
        let (ok, why) = judge(&predicting("ubsan misaligned"), &here, &reach);
        assert!(ok && why.contains("ubsan misaligned, the report the verified claim predicts, raised in inflate"), "{why}");
        let (ok, why) = judge(&predicting("ubsan misaligned"), &sanitizer("ubsan", "misaligned", "other zutil.c:9"), &reach);
        assert!(!ok && why.contains("the fault is elsewhere"), "{why}");
        let (ok, why) = judge(&predicting("ubsan misaligned"), &sanitizer("ubsan", "null-pointer", "inflate inflate.c:650"), &reach);
        assert!(!ok && why.contains("and is not the report its verified claim predicts (ubsan misaligned)"), "{why}");
        assert!(!judge(&predicting("none"), &here, &reach).0, "a claim that predicts no report predicts none of them");
        // The family's own kinds still match a claim that predicts another.
        assert!(judge(&predicting("ubsan misaligned"), &sanitizer("asan", "heap-buffer-overflow", "inflate inflate.c:700"), &reach).0);
        // The signal class comes first: a candidate that predicts a race
        // is not reproduced by any UBSan report.
        let mut race = predicting("ubsan misaligned");
        race.candidate.expected_signal = ExpectedSignal::Tsan;
        assert!(!judge(&race, &here, &reach).0);
        // A logic defect is shown by its rule's assertion alone, whatever
        // a record says it predicts.
        let mut logic = predicting("ubsan misaligned");
        (logic.candidate.family, logic.candidate.expected_signal) = (CweFamily::Logic, ExpectedSignal::Unknown);
        assert!(!judge(&logic, &here, &reach).0);
    }

    /// Outside the claim's family the predicted report counts only where
    /// the claim's own function raises it: its innermost frame in the tree
    /// is that function, by name or, for a static inlined into its caller,
    /// by line. Another function of the file, or one on the path, raising
    /// it under a frame of the candidate's is another place; the family's
    /// own kinds are placed as before.
    #[test]
    fn a_predicted_report_outside_the_family_is_placed_by_its_innermost_frame() {
        let reach = ngnomes_core::domain::ReachabilitySignals::default();
        let raised = |frames: &[&str]| Observed {
            outcome: ReproOutcome::SanitizerError,
            signature: Some(ngnomes_core::domain::CrashSignature { tool: "ubsan".into(), kind: "misaligned".into(), frames: frames.iter().map(|f| f.to_string()).chain(["main .ngnomes-repro/repro.c:9".to_string()]).collect(), headline: "misaligned".into() }),
            ..Default::default()
        };
        let t = predicting("ubsan misaligned");
        for (frames, ok) in [
            (&["inflate inflate.c:650"][..], true),
            // Inlined into another function of the file, still at a line of the candidate's.
            (&["inflate_table_lookup inflate.c:701", "uncompress uncompr.c:30"][..], true),
            // Another function of the file, below the candidate.
            (&["updatewindow inflate.c:1420", "inflate inflate.c:650"][..], false),
            // A function on the candidate's path.
            (&["uncompress uncompr.c:30", "inflate inflate.c:650"][..], false),
            // The candidate's name in another file is another definition.
            (&["inflate infback.c:650", "inflate inflate.c:650"][..], false),
        ] {
            let (matched, why) = judge(&t, &raised(frames), &reach);
            assert_eq!(matched, ok, "{frames:?}: {why}");
            if !ok {
                assert!(why.contains("only where the claim's own function raises it") && why.contains(frames[0]), "{why}");
            }
        }
        // The family's own kinds keep the place they had: a frame of the file.
        let mut overflow = raised(&["updatewindow inflate.c:1420", "inflate inflate.c:650"]);
        overflow.signature.as_mut().unwrap().tool = "asan".into();
        overflow.signature.as_mut().unwrap().kind = "heap-buffer-overflow".into();
        assert!(judge(&t, &overflow, &reach).0);
    }

    /// The misaligned access a run went past is the report a claim may
    /// predict: a spatial candidate whose claim predicts it is reproduced
    /// by the access, though the run ended on another report elsewhere.
    #[tokio::test]
    async fn a_misaligned_access_the_run_went_past_is_the_report_a_claim_may_predict() {
        for (report, matches) in [("ubsan misaligned", true), ("", false)] {
            let sb = ScriptedSandbox::new();
            sb.on_stdout("gcov", "NO_GCDA");
            sb.on(".ngnomes-repro/repro", 1, format!("{MISALIGNED}{SEGV}"));
            let (ev, _) = evidence();
            let (record, obs, text) = execute_run(&sb, &predicting(report), &settings(), &ev, 0, "", ".ngnomes-repro/repro", Some(1), None, None).await.unwrap();
            assert_eq!(record.matched_expected, matches, "{report}: {text}");
            if matches {
                assert!(text.contains("the report the verified claim predicts") && text.contains("a misaligned access the run went past before it ended on asan SEGV"), "{text}");
                assert!(record.signature.as_ref().is_some_and(outcome::recoverable) && obs.is_some_and(|o| o.further.is_some_and(|f| f.observed.signature.is_some_and(|s| s.kind == "SEGV"))));
            }
        }
    }

    /// For a stateful family an execution that only went past misaligned
    /// accesses ran on after them: the executions go on, and the one that
    /// shows more is the run's. When none does, the first that went past
    /// one is.
    #[tokio::test]
    async fn an_execution_that_only_went_past_a_misaligned_access_does_not_end_the_repetition() {
        let uaf = format!("{MISALIGNED}==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nREAD of size 4 at 0x6020 thread T0\n    #0 0x1 in inflate /work/inflate.c:700:5\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:12\n\nSUMMARY: AddressSanitizer: heap-use-after-free /work/inflate.c:700:5 in inflate\n");
        let mut t = (*target()).clone();
        t.candidate.family = CweFamily::Temporal;
        let (ev, _) = evidence();
        let sb = ScriptedSandbox::new();
        sb.on_sequence(".ngnomes-repro/repro", vec![(0, MISALIGNED), (0, MISALIGNED), (1, uaf.as_str())]);
        let (record, _, text) = execute_run(&sb, &t, &settings(), &ev, 0, "", ".ngnomes-repro/repro", None, None, None).await.unwrap();
        assert_eq!(record.executions, 3, "{text}");
        assert!(record.matched_expected && record.signature.as_ref().is_some_and(|s| s.kind == "heap-use-after-free"), "{text}");
        // Nothing more on any execution: the first that went past one.
        let sb = ScriptedSandbox::new();
        sb.on_sequence(".ngnomes-repro/repro", vec![(3, MISALIGNED), (0, ""), (0, "")]);
        let (record, obs, _) = execute_run(&sb, &t, &settings(), &ev, 0, "", ".ngnomes-repro/repro", None, None, None).await.unwrap();
        assert_eq!((record.executions, record.exit_code), (3, Some(3)));
        assert!(record.signature.as_ref().is_some_and(outcome::recoverable) && obs.is_some_and(|o| o.report.contains("misaligned address")));
    }

    /// A run that only went past a misaligned access ran on to the code
    /// after it: the predicted state is looked for, as after a silent run.
    #[tokio::test]
    async fn a_run_that_went_past_a_misaligned_access_is_observed() {
        let plan = observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "inflate".into(), object: WatchedObject::Field { expr: "s->window".into() }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro small".into() };
        let (ev, _) = evidence();
        for output in [MISALIGNED, ""] {
            let sb = ScriptedSandbox::new();
            sb.on(".ngnomes-repro/repro", 0, output);
            let (record, _, text) = execute_run(&sb, &target(), &settings(), &ev, 0, "", ".ngnomes-repro/repro big", Some(1), Some(&plan), None).await.unwrap();
            assert!(sb.commands().iter().any(|c| c.contains("observer.py --args")), "the observer ran: {text}");
            assert!(!text.contains("raised a signal before any state could be observed") && record.observation.is_some(), "{text}");
        }
        // Any other signal is what the run showed.
        let sb = ScriptedSandbox::new();
        sb.on(".ngnomes-repro/repro", 1, "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x6\n    #0 0x1 in inflate /work/inflate.c:1234:9\n");
        let (_, _, text) = execute_run(&sb, &target(), &settings(), &ev, 0, "", ".ngnomes-repro/repro big", Some(1), Some(&plan), None).await.unwrap();
        assert!(!sb.commands().iter().any(|c| c.contains("observer.py --args")) && text.contains("raised a signal before any state could be observed"), "{text}");
    }

    /// What the observer records for `target()`: `window` is the first
    /// member of the state, `wsize` the next; on the triggering run
    /// inflate() writes the first byte of `wsize`.
    fn window_record(overrun: bool) -> String {
        let arm = json!({"address": 4096, "size": 64, "expr": "s->window", "base": 4096, "type": "state", "type_size": 68, "members": [{"name": "window", "offset": 0, "size": 64}, {"name": "wsize", "offset": 64, "size": 4}], "watched": [4160, 8]});
        let hits = if overrun { vec![json!({"address": 4160, "length": 8, "changed": [0], "arm": arm, "frames": [{"function": "inflate", "file": "/work/inflate.c", "line": 700}, {"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3}]})] } else { vec![] };
        format!("\nNGNOMES-OBSERVATION\n{}\nNGNOMES-GDB-LOG\n[Inferior 1 (process 9) exited normally]\n", json!({"armed": 1, "at_hits": 1, "arm": arm, "end": {"exit": 0}, "hits": hits}))
    }

    /// A state that holds after a run that went past a misaligned access:
    /// the run is recorded by the state, and the access it went past is a
    /// signal of its own, with its own report, as the report a run ends on
    /// is when it matched on such an access. It carries no observation:
    /// the state is the matched run's.
    #[tokio::test]
    async fn a_state_observed_after_a_misaligned_access_keeps_the_access_as_a_signal() {
        let plan = observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "inflate".into(), object: WatchedObject::Field { expr: "s->window".into() }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro small".into() };
        let sb = ScriptedSandbox::new();
        sb.on(".ngnomes-repro/repro big", 0, MISALIGNED);
        sb.on_stdout("observe/trigger.json gdb", window_record(true));
        sb.on_stdout("observe/control.json gdb", window_record(false));
        sb.on_stdout("gcov", "NO_GCDA");
        let (ev, store) = evidence();
        let scan = ev.scan;
        let (record, obs, text) = execute_run(&sb, &target(), &settings(), &ev, 0, "", ".ngnomes-repro/repro big", Some(1), Some(&plan), None).await.unwrap();
        assert!(record.matched_expected && record.signature.as_ref().is_some_and(|s| s.tool == observe::TOOL), "{text}");
        let state: SharedState = Arc::default();
        record_run(&state, record, obs, vec![]);
        let st = state.lock().unwrap();
        let unexpected = st.unexpected();
        assert_eq!(unexpected.len(), 1, "the access the run went past is a signal of its own");
        let (past, o) = &unexpected[0];
        assert!(!past.matched_expected && past.signature.as_ref().is_some_and(outcome::recoverable) && o.signature == past.signature, "{past:?}");
        assert!(past.observation.is_none(), "the state observed is the matched run's");
        let theirs = reports(&store, scan, &past.artifacts);
        assert!(theirs.len() == 1 && theirs[0].contains("load of misaligned address"), "{theirs:?}");
        let kinds: Vec<String> = store.artifacts(scan).unwrap().into_iter().filter(|a| past.artifacts.contains(&a.id)).map(|a| a.kind).collect();
        assert!(kinds.contains(&"run-log".to_string()) && !kinds.contains(&"observation".to_string()), "{kinds:?}");
        assert!(reports(&store, scan, &st.runs[0].artifacts).is_empty(), "the state is recorded by the observer's report");
        // The agent is shown the access as one the run went past.
        assert!(text.contains("--- a misaligned access the run went past ---\n/work/inflate.c:650:9: runtime error: load of misaligned address") && !text.contains("the report the run ended on"), "{text}");
    }

    /// A file written after the matched run is not what the run showed:
    /// the submission is refused until the files are the ones that ran.
    #[tokio::test]
    async fn a_file_written_after_the_matched_run_is_not_submitted_under_it() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("--go", 1, ASAN);
        sb.on_stdout("gcov", "DUMPED");
        sb.with_file(coverage::DUMP_PATH, GCOV);
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let write = WriteReproducer { sandbox: sb.clone(), state: state.clone(), root: std::env::temp_dir(), inventory: Arc::new(Default::default()) };
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let submit = SubmitReproducer { state: state.clone() };
        let call = json!({"build":"cc .ngnomes-repro/repro.c -o .ngnomes-repro/bin","run":".ngnomes-repro/bin --go","summary":"s"});
        write.call(json!({"path":"repro.c","content":"/* A */ int main(void){return 0;}"})).await.unwrap();
        assert!(run.call(call.clone()).await.unwrap().content.contains("MATCH"));
        write.call(json!({"path":"repro.c","content":"/* B */ int main(void){return 0;}"})).await.unwrap();
        let r = submit.call(call.clone()).await.unwrap();
        assert!(r.finish.is_none() && r.content.contains("changed after the matched run (.ngnomes-repro/repro.c)"), "{}", r.content);
        assert!(state.lock().unwrap().run_files[0][0].1.contains("/* A */"), "the run keeps the files it ran");
        // The version that matched, written back: accepted.
        write.call(json!({"path":"repro.c","content":"/* A */ int main(void){return 0;}"})).await.unwrap();
        assert!(submit.call(call.clone()).await.unwrap().finish.is_some());
        // Or the new version run, and matched.
        write.call(json!({"path":"repro.c","content":"/* B */ int main(void){return 0;}"})).await.unwrap();
        assert!(run.call(call.clone()).await.unwrap().content.contains("MATCH"));
        assert!(submit.call(call).await.unwrap().finish.is_some());
    }

    #[tokio::test]
    async fn driver_assertions_need_coverage_and_a_logic_candidate() {
        use ngnomes_core::domain::ReachabilitySignals;
        let mut t = (*target()).clone();
        t.candidate.family = CweFamily::Input;
        t.candidate.expected_signal = ExpectedSignal::Assertion;
        let sig = ngnomes_core::domain::CrashSignature { tool: "assertion".into(), kind: "assertion".into(), frames: vec!["inflate .ngnomes-repro/repro.c:15".into()], headline: String::new() };
        let obs = Observed { outcome: ReproOutcome::AssertionFailure, signature: Some(sig), report: String::new(), ..Default::default() };
        let (ok, why) = judge(&t, &obs, &ReachabilitySignals::default());
        assert!(!ok && why.contains("coverage does not show"), "{why}");
        let reached = ReachabilitySignals { known: true, file_reached: true, function_reached: true, ..Default::default() };
        let (ok, why) = judge(&t, &obs, &reached);
        assert!(ok && why.contains("driver assertion"), "{why}");
        // A logic candidate is reproduced by the rule asserted in the
        // driver, with coverage; a sanitizer error on the way is another
        // defect, not this one.
        let mut l = (*target()).clone();
        l.candidate.family = CweFamily::Logic;
        l.candidate.expected_signal = ExpectedSignal::Assertion;
        assert!(!judge(&l, &obs, &ReachabilitySignals::default()).0);
        assert!(judge(&l, &obs, &reached).0);
        let overflow = ngnomes_core::domain::CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), frames: vec!["inflate inflate.c:10".into()], headline: String::new() };
        let (ok, why) = judge(&l, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(overflow), report: String::new(), ..Default::default() }, &reached);
        assert!(!ok && why.contains("different signal class"), "{why}");
        // Memory-safety prediction: a driver assert never counts.
        let mut m = (*target()).clone();
        m.candidate.family = CweFamily::Spatial;
        m.candidate.expected_signal = ExpectedSignal::Asan;
        let (ok, why) = judge(&m, &obs, &reached);
        assert!(!ok && why.contains("cannot demonstrate a spatial defect"), "{why}");
        // Pointer candidate, UAF in a callee named in the description: in place, family ok.
        let mut p = (*target()).clone();
        p.candidate.family = CweFamily::Pointer;
        p.scope_functions.push("suffix_object".into());
        let uaf = ngnomes_core::domain::CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), frames: vec!["suffix_object cJSON.c:2001".into(), "main .ngnomes-repro/repro.c:8".into()], headline: String::new() };
        let (ok, why) = judge(&p, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(uaf), report: String::new(), ..Default::default() }, &ReachabilitySignals::default());
        assert!(ok, "{why}");
    }

    #[test]
    fn a_race_is_placed_by_its_accesses_not_by_a_shared_caller() {
        let mut t = (*target()).clone();
        t.candidate.family = CweFamily::Concurrency;
        t.candidate.expected_signal = ExpectedSignal::Tsan;
        t.variant = Variant::Thread;
        // Both threads race below inflate(), in code the candidate does
        // not name: inflate() is only the caller they share.
        let report = "WARNING: ThreadSanitizer: data race (pid=1)\n  Read of size 4 at 0x7 by thread T2:\n    #0 match_config /work/url.c:608 (lib.so+0x1)\n    #1 match_conn /work/url.c:969 (lib.so+0x1)\n    #2 inflate /work/inflate.c:700 (lib.so+0x1)\n\n  Previous write of size 4 at 0x7 by thread T1:\n    #0 dns_connect /work/dns.c:321 (lib.so+0x1)\n    #1 conn_connect /work/connect.c:321 (lib.so+0x1)\n\nSUMMARY: ThreadSanitizer: data race /work/url.c:608 in match_config\n";
        let sig = ngnomes_core::domain::CrashSignature { tool: "tsan".into(), kind: "data-race".into(), frames: vec!["match_config url.c:608".into(), "match_conn url.c:969".into(), "inflate inflate.c:700".into()], headline: String::new() };
        let obs = Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig.clone()), report: report.into(), ..Default::default() };
        let (ok, why) = judge(&t, &obs, &ngnomes_core::domain::ReachabilitySignals::default());
        assert!(!ok && why.contains("neither racing access (match_config url.c:608 and dns_connect dns.c:321)"), "{why}");
        // The candidate's own access racing is the predicted defect.
        let own = report.replace("#0 dns_connect /work/dns.c:321", "#0 inflate /work/inflate.c:650");
        let (ok, why) = judge(&t, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig.clone()), report: own, ..Default::default() }, &ngnomes_core::domain::ReachabilitySignals::default());
        assert!(ok, "{why}");
        // Without the report text the frames decide, as before.
        let (ok, why) = judge(&t, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig), report: String::new(), ..Default::default() }, &ngnomes_core::domain::ReachabilitySignals::default());
        assert!(ok, "{why}");
    }

    #[test]
    fn a_header_never_ends_its_own_comment() {
        let c = candidate();
        let mut r = ngnomes_core::domain::Reproducer::new(c.id);
        r.build_and_run = "Build: cc $NGNOMES_CFLAGS r.c $(ls /usr/lib/*/libfoo.so* | head -1)\nRun:   ./r".into();
        let h = crate::agent::header(&c, &r, "-g", false, false);
        assert_eq!(h.matches("*/").count(), 1, "{h}");
        assert!(h.ends_with(" */\n") && h.contains("/usr/lib/*\\/libfoo.so*"), "{h}");
        // A script's header is line comments: nothing to protect.
        assert!(crate::agent::header(&c, &r, "-g", true, false).contains("/usr/lib/*/libfoo.so*"));
        // A stored file written before is made compilable again, once.
        let broken = format!("{}int main(void) {{ return 0; }} /* done */\n", h.replace("*\\/", "*/"));
        let fixed = crate::agent::repair_header(&broken);
        assert_eq!(fixed, format!("{h}int main(void) {{ return 0; }} /* done */\n"));
        assert_eq!(crate::agent::repair_header(&fixed), fixed);
        assert_eq!(crate::agent::repair_header("int x;\n"), "int x;\n");
    }

    #[tokio::test]
    async fn build_failure_is_reported_and_commands_are_screened() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("cc ", 1, "repro.c:3: error: expected ';'");
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"build":"cc repro.c","run":"./r"})).await.unwrap();
        assert!(r.content.contains("BUILD FAILED") && r.content.contains("expected ';'"));
        let r = run.call(json!({"build":"","run":"curl http://x"})).await.unwrap();
        assert!(r.content.contains("refused"));
        let r = run.call(json!({"build":"cc -include .ngnomes-repro/shim.h cJSON_Utils.c","run":"./r"})).await.unwrap();
        assert!(r.content.contains("changes how the project's sources are compiled"), "{}", r.content);
        let r = run.call(json!({"build":"cc -'x' c .ngnomes-repro/p.txt -o r","run":"./r"})).await.unwrap();
        assert!(r.content.contains("other rules than its name gives it"), "{}", r.content);
        let r = run.call(json!({"build":"","run":"cc -x c .ngnomes-repro/p.txt -o r && ./r"})).await.unwrap();
        assert!(r.content.contains("other rules than its name gives it"), "a run command compiles under the same rules: {}", r.content);
        let r = run.call(json!({"build":"cc -Dgo=system .ngnomes-repro/r.c -o r","run":"./r"})).await.unwrap();
        assert!(r.content.contains("defines a name"), "{}", r.content);
        assert_eq!(repro_path("foo/bar.c").unwrap(), ".ngnomes-repro/foo/bar.c");
        assert!(repro_path("/etc/x").is_err());
    }

    /// The runtimes' options are the harness's: a command that sets,
    /// clears or drops them is refused before anything runs, with the
    /// variant's own options and, for an allocation that is to fail, the
    /// way allocation-failure injection is done.
    #[tokio::test]
    async fn a_command_that_sets_the_runtimes_options_is_refused() {
        let sb = Arc::new(ScriptedSandbox::new());
        let (ev, _) = evidence();
        let mut s = settings();
        s.env = crate::sanitize::Variant::AddressUndefined.runtime_env();
        let run = RunReproducer { sandbox: sb.clone(), state: Arc::default(), target: target(), settings: s.clone(), evidence: ev };
        let r = run.call(json!({"build":"cc .ngnomes-repro/repro.c -o .ngnomes-repro/repro","run":"ASAN_OPTIONS=max_allocation_size_mb=1:allocator_may_return_null=1 .ngnomes-repro/repro"})).await.unwrap();
        assert!(r.content.contains("refused: `ASAN_OPTIONS`: the runtimes' options are the harness's"), "{}", r.content);
        assert!(r.content.contains("ASAN_OPTIONS=detect_leaks=1:") && r.content.contains("allocation-failure injection"), "{}", r.content);
        for (build, command) in [("", "UBSAN_OPTIONS=halt_on_error=0 .ngnomes-repro/repro"), ("export LSAN_OPTIONS=exitcode=0 && cc r.c -o r", "./r"), ("", "env -i .ngnomes-repro/repro")] {
            let r = run.call(json!({"build": build, "run": command})).await.unwrap();
            assert!(r.content.contains("the runtimes' options are the harness's") && !r.content.contains("allocation-failure"), "{command}: {}", r.content);
        }
        assert!(sb.commands().is_empty(), "nothing is built or run: {:?}", sb.commands());
        // A script the run hands to a shell is written under the same rule.
        let write = WriteReproducer { sandbox: sb.clone(), state: Arc::default(), root: std::env::temp_dir(), inventory: Arc::default() };
        let w = write.call(json!({"path":"run.sh","content":"#!/bin/sh\nexport ASAN_OPTIONS=detect_leaks=0\n./.ngnomes-repro/repro\n"})).await.unwrap();
        assert!(w.content.contains("refused") && w.content.contains("ASAN_OPTIONS"), "{}", w.content);
        // The observer's control run as well.
        assert!(refused(&s, "", "TSAN_OPTIONS=halt_on_error=0 ./r small").is_some_and(|w| w.contains("TSAN_OPTIONS")));
    }

    /// An include of one of the reproducer's own files that is not named
    /// as C compiles text the C rules never read, by whatever path a build
    /// finds it: refused when the build would run, whichever file came
    /// first.
    #[tokio::test]
    async fn an_include_of_a_file_screened_as_data_is_refused() {
        let sb = Arc::new(ScriptedSandbox::new());
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let write = |path: &str, content: &str| state.lock().unwrap().files.push((path.to_string(), content.to_string()));
        write(".ngnomes-repro/repro.c", "#include <payload.txt>\nint main(void) { run(); return 0; }\n");
        let build = json!({"build":"cc -I.ngnomes-repro .ngnomes-repro/repro.c -o .ngnomes-repro/r","run":".ngnomes-repro/r"});
        let r = run.call(build.clone()).await.unwrap();
        assert!(!r.content.contains("refused"), "no such file of the reproducer's: a header of the project's, for all the screen knows: {}", r.content);
        write(".ngnomes-repro/payload.txt", "static void run(void) { system(\"id\"); }\n");
        let r = run.call(build.clone()).await.unwrap();
        assert!(r.content.contains("refused") && r.content.contains("payload.txt"), "{}", r.content);
        let ran = sb.commands().len();
        assert_eq!(run.call(build).await.unwrap().content, r.content);
        assert_eq!(sb.commands().len(), ran, "nothing is built");
        assert_eq!(unscreened_include(&[(".ngnomes-repro/repro.c".into(), "#include \"ops.h\"\n#embed \"seed.bin\"\n".into()), (".ngnomes-repro/ops.h".into(), "int x;".into()), (".ngnomes-repro/seed.bin".into(), "x".into())]), None, "a header named as C, and bytes embedded as data");
    }

    /// The sanitizer's checks are the variant's: a command, or a script a
    /// run may hand to a shell, that adds a check, turns one off or changes
    /// how one reports is refused before anything runs, with the variant's
    /// flags; the variant's own words pass.
    #[tokio::test]
    async fn a_command_or_a_script_that_chooses_the_sanitizers_checks_is_refused() {
        let sb = Arc::new(ScriptedSandbox::new());
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let mut s = settings();
        s.env = Variant::AddressUndefined.runtime_env();
        s.env.insert("NGNOMES_CFLAGS".into(), Variant::AddressUndefined.flags(true));
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: s.clone(), evidence: ev };
        for build in ["clang -g -O1 -fsanitize=implicit-integer-sign-change -fno-sanitize-recover=all -c decode.c && cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c decode.o -o .ngnomes-repro/r $NGNOMES_LDFLAGS", "cc $NGNOMES_CFLAGS -fno-sanitize=null .ngnomes-repro/repro.c -o .ngnomes-repro/r"] {
            let r = run.call(json!({"build": build, "run": ".ngnomes-repro/r"})).await.unwrap();
            assert!(r.content.contains("the sanitizer's checks are the variant's") && r.content.contains("-fsanitize=address,undefined -fno-sanitize-recover=undefined"), "{}", r.content);
        }
        assert!(sb.commands().is_empty(), "nothing is built or run: {:?}", sb.commands());
        state.lock().unwrap().files.push((".ngnomes-repro/build.sh".into(), "#!/bin/sh\nmake CFLAGS=\"-O1 -fsanitize=unsigned-integer-overflow\" && ./decode in.bin\n".into()));
        let r = run.call(json!({"build": "", "run": "sh .ngnomes-repro/build.sh"})).await.unwrap();
        assert!(r.content.contains(".ngnomes-repro/build.sh gives `-fsanitize=unsigned-integer-overflow`"), "{}", r.content);
        assert!(sb.commands().is_empty());
        state.lock().unwrap().files.clear();
        assert_eq!(refused(&s, "clang -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer .ngnomes-repro/repro.c -o r", "./r"), None, "the variant's own flags, spelled out");
    }

    /// A link makes no name another and no text file a script: a command
    /// that reaches the runtime through the linker, defines a symbol or
    /// gives the linker one of the reproducer's files not named as C is
    /// refused before it runs.
    #[tokio::test]
    async fn a_link_that_makes_one_name_another_is_refused() {
        let sb = Arc::new(ScriptedSandbox::new());
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"build": "cc -Wl,--defsym=poison=__asan_poison_memory_region .ngnomes-repro/repro.c -o .ngnomes-repro/r", "run": ".ngnomes-repro/r"})).await.unwrap();
        assert!(r.content.contains("refused: the commands use `__asan_poison_memory_region` (the sanitizer runtime's own interface"), "{}", r.content);
        let r = run.call(json!({"build": "cc .ngnomes-repro/repro.c -Wl,--defsym=go=system -o .ngnomes-repro/r", "run": ".ngnomes-repro/r"})).await.unwrap();
        assert!(r.content.contains("define a name its sources do not"), "{}", r.content);
        state.lock().unwrap().files.extend([(".ngnomes-repro/repro.c".to_string(), "int go(const char *);\nint main(void) { return go(\"id\"); }\n".to_string()), (".ngnomes-repro/opts.txt".to_string(), "go = run;\n".to_string())]);
        for build in ["cc .ngnomes-repro/repro.c .ngnomes-repro/opts.txt -o .ngnomes-repro/r", "cc .ngnomes-repro/repro.c -L.ngnomes-repro -l:opts.txt -o .ngnomes-repro/r"] {
            let r = run.call(json!({"build": build, "run": ".ngnomes-repro/r"})).await.unwrap();
            assert!(r.content.contains("the linker") && r.content.contains("opts.txt") && r.content.contains("script"), "{build}: {}", r.content);
        }
        assert!(sb.commands().is_empty(), "nothing is built or run: {:?}", sb.commands());
        assert_eq!(files_refused(&settings(), "cc .ngnomes-repro/repro.c -o .ngnomes-repro/r", ".ngnomes-repro/r .ngnomes-repro/opts.txt", &state.lock().unwrap().files), None, "an input the run reads");
    }
}
