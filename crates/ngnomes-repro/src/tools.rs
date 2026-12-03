//! Tools of the reproducer agent. `write_reproducer` screens and writes
//! files under `.ngnomes-repro/` in the container; `run_reproducer`
//! builds, executes (repeating for stateful families), parses the outcome,
//! collects coverage and decides by code whether the predicted signal was
//! observed in the predicted place; `submit_reproducer` is accepted only
//! after such a run. `observe_reproducer` is the same run for a defect no
//! sanitizer reports: the agent predicts a state, and `observe` watches
//! for it under the debugger and decides. `test_examples` shows how the
//! project's own tests and harnesses call an API. A fuzzing campaign
//! (`fuzz::FuzzReproducer`) only proposes an input: code replays it as a
//! run of this module's, judged by the own-place rule.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{Tool, ToolResult};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::domain::{CrashSignature, CweFamily, EntryKind, ObservationStatus, PeerListener, PeerReply, PeerScript, ReproOutcome, RunRecord, ScanId, StatePrediction, TouchKind, Verification, VulnerabilityCandidate, WatchSide, WatchedObject};
use ngnomes_core::error::Result;
use ngnomes_discovery::graph::Graph;
use ngnomes_llm::ToolSpec;
use ngnomes_sandbox::{ExecOptions, Sandbox};
use ngnomes_store::Store;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::outcome::{self, Observed};
use crate::{coverage, hang, observe, peer};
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
    /// How a signal is placed against the candidate.
    pub place: Place,
    /// Where the stored record a run repeats matched a use after free by
    /// the stack that released the block: the function its use faulted
    /// in. A later run whose use faults there again still fires, wherever
    /// its block was released then: a change that moves the release and
    /// leaves the stale use has not removed the defect.
    pub record_use: Option<String>,
    pub variant: Variant,
    /// The static facts an observed state is decided against.
    pub facts: Arc<observe::Facts>,
    /// What else ties a report to the candidate, read from the verdict,
    /// the facts and the source when the target is made.
    pub ties: Ties,
}

/// A function's place: its name, its file and its lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Site {
    pub function: String,
    pub file: String,
    pub range: (u32, u32),
}

impl Site {
    /// Where the function is, for `outcome::on_stack`; `files` are the
    /// tree's source files.
    pub fn spot<'a>(&'a self, files: &'a [String]) -> outcome::Spot<'a> {
        outcome::Spot { function: &self.function, file: &self.file, range: self.range, files }
    }
}

/// What ties a driver's report to the candidate besides the candidate's
/// own frame on its stack. Each is read by code before any run: from the
/// verdict, the call graph, the facts' touches and the tree's source.
#[derive(Debug, Clone, Default)]
pub struct Ties {
    /// The function the verifier corrected the claim to, when its verdict
    /// is corrected and its first evidence quote names another function
    /// of the facts: the defect is there, wherever the point is filed.
    pub corrected: Option<Site>,
    /// The candidate was promoted from an unexpected signal: the run its
    /// record stands on was made for another candidate, and that run's
    /// coverage was taken for that candidate's file.
    pub promoted: bool,
    /// The lines of the candidate's direct callers that call it, each with
    /// its file.
    pub calls: Vec<(String, u32)>,
    /// The lines of the candidate's direct callers that the verifier
    /// quoted and that use what the candidate returned to them: they read
    /// the variable the caller assigned from an earlier call of it. A
    /// call's own line runs its arguments before the candidate does, and
    /// counts only where it reads such a variable besides assigning it.
    pub returned: Vec<(String, u32)>,
    /// The functions that read a member (its struct and field, by the
    /// facts) that the candidate or a function it calls, to depth two,
    /// writes.
    pub readers: Vec<Reader>,
    /// The lines of the candidate and of what it calls, to depth two, that
    /// the verifier quoted, each with its file: a lock a thread is blocked
    /// on at a hang's limit is one the claim names where such a line took it.
    pub quoted: Vec<(String, u32)>,
    /// The candidate's landmark lines in its file, as the judge reads them
    /// (`coverage::landmark_lines`, as the target's own are read): coverage
    /// that one of them ran ties an assertion raised outside the tree.
    pub landmarks: Vec<u32>,
    /// Those of them that call a release, by code: the C library's `free`
    /// or `realloc`, or a function the API roles give a releasing role (a
    /// deallocator, or one that frees what its argument owns). A leak is a
    /// reference dropped before its release only where coverage shows such
    /// a line did not run; a landmark that releases nothing (an early exit,
    /// the faulty statement) says nothing of a release.
    pub releases: Vec<u32>,
}

/// A function that reads a member the candidate's code writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reader {
    pub function: String,
    pub file: String,
    /// `struct.field`, as the facts file the touch.
    pub member: String,
}

impl Ties {
    /// What ties a report to candidate `c`, read from its verdict, the
    /// facts in `graph` and the tree's source.
    pub fn of(graph: &Graph, sources: &SourceCache, c: &VulnerabilityCandidate) -> Ties {
        let v = c.verification.as_ref();
        let mut ties = Ties { promoted: v.is_some_and(|v| v.model == crate::BY_EXECUTION), ..Default::default() };
        // A corrected verdict's first evidence quote names the function the
        // defect is in, as `function: quote`.
        ties.corrected = v
            .filter(|v| v.corrected)
            .and_then(|v| v.evidence.first())
            .and_then(|e| quoted_function(e))
            .filter(|n| *n != c.function_name)
            .and_then(|n| graph.find_in(n, c.primary_location.file.to_str()))
            .map(|f| Site { function: f.name.clone(), file: f.file.to_string_lossy().into_owned(), range: (f.line_start, f.line_end) });
        let Some(f) = graph.function_of(c) else { return ties };
        // The candidate's landmark lines, and those of them that release.
        let body = sources.function(f);
        ties.landmarks = crate::coverage::landmark_lines(&body, f.line_start, &c.landmarks);
        let body_code = blanked(&body);
        let body_lines: Vec<&str> = body_code.lines().collect();
        let line_of = |n: u32| n.checked_sub(f.line_start).and_then(|i| body_lines.get(i as usize).copied());
        ties.releases = ties.landmarks.iter().copied().filter(|n| line_of(*n).is_some_and(|line| calls_release(graph, line))).collect();
        // The callers' lines that call the candidate, and those the
        // verifier quoted that read what an earlier call of it returned: a
        // variable the caller assigned from the call. The call's own line
        // reads none of what it returns (its arguments run before the
        // candidate does), only a variable an earlier call filled, besides
        // the one it assigns itself. Read without comments and literals;
        // whitespace is no part of a quote.
        let quoted: Vec<String> = v.map(|v| v.evidence.iter().map(|e| unspaced(&e.replace("\\n", "\n"))).collect()).unwrap_or_default();
        let mut callers: Vec<Uuid> = graph.callers.get(&f.id).cloned().unwrap_or_default();
        callers.sort();
        callers.dedup();
        for g in callers.iter().filter_map(|id| graph.get(*id)) {
            let file = g.file.to_string_lossy().into_owned();
            let source = sources.function(g);
            let code = blanked(&source);
            let mut holding: Vec<String> = Vec::new();
            for (i, (line, code)) in source.lines().zip(code.lines()).enumerate() {
                let n = g.line_start + i as u32;
                if call_at(code, &f.name).is_some() {
                    ties.calls.push((file.clone(), n));
                }
                let target = assigned(code);
                let reads = holding.iter().any(|h| occurrences(code, h) > usize::from(target.as_deref() == Some(h.as_str())));
                let text = unspaced(line);
                if reads && text.len() >= MIN_QUOTED && quoted.iter().any(|q| q.contains(&text)) {
                    ties.returned.push((file.clone(), n));
                }
                holding.extend(assigned_from(code, &f.name));
            }
        }
        // The members the candidate and what it calls, to depth two, write,
        // and every function that reads one of them.
        let mut reached = vec![f.id];
        let mut frontier = vec![f.id];
        for _ in 0..2 {
            let next: Vec<Uuid> = frontier.iter().flat_map(|id| graph.callees.get(id).into_iter().flatten().copied()).filter(|id| !reached.contains(id)).collect();
            for id in &next {
                if !reached.contains(id) {
                    reached.push(*id);
                }
            }
            frontier = next;
        }
        for g in reached.iter().filter_map(|id| graph.get(*id)) {
            let file = g.file.to_string_lossy().into_owned();
            for (i, line) in sources.function(g).lines().enumerate() {
                let text = unspaced(line);
                if text.len() >= MIN_QUOTED && quoted.iter().any(|q| q.contains(&text)) {
                    ties.quoted.push((file.clone(), g.line_start + i as u32));
                }
            }
        }
        let member = |t: &ngnomes_core::domain::ObjectTouch| t.field.as_ref().filter(|_| !t.type_name.is_empty() && t.type_name != "<lock>").map(|field| (t.type_name.clone(), field.clone()));
        let written: std::collections::BTreeSet<(String, String)> = reached.iter().filter_map(|id| graph.get(*id)).flat_map(|g| g.touches.iter().filter(|t| t.kind == TouchKind::Write).filter_map(member)).collect();
        if written.is_empty() {
            return ties;
        }
        for g in graph.functions.iter().filter(|g| !g.excluded) {
            if let Some((type_name, field)) = g.touches.iter().filter(|t| t.kind == TouchKind::Read).filter_map(member).find(|m| written.contains(m)) {
                ties.readers.push(Reader { function: g.name.clone(), file: g.file.to_string_lossy().into_owned(), member: format!("{type_name}.{field}") });
            }
        }
        ties
    }
}

/// The fewest characters, blanks left out, a line must have for a quote
/// that holds it to be a quote of that line: `}` and `break;` are in
/// every function.
const MIN_QUOTED: usize = 6;

/// Text without its blanks: how a line and a quote of it are compared.
fn unspaced(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// The function an evidence quote names, as `function: quote` or
/// `function(): quote`.
fn quoted_function(evidence: &str) -> Option<&str> {
    let s = evidence.trim_start();
    let end = s.find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')).unwrap_or(s.len());
    let (name, rest) = s.split_at(end);
    if name.is_empty() || name.starts_with(|ch: char| ch.is_ascii_digit()) {
        return None;
    }
    let rest = rest.trim_start();
    let rest = rest.strip_prefix("()").map(str::trim_start).unwrap_or(rest);
    (rest.starts_with(':') && !rest.starts_with("::")).then_some(name)
}

/// How many times `word` is in `line` as a whole identifier.
fn occurrences(line: &str, word: &str) -> usize {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(word).filter(|(i, _)| !line[..*i].ends_with(ident) && !line[i + word.len()..].starts_with(ident)).count()
}

/// The variable a line's plain assignment writes (`n = …`, `T *n = …`,
/// `*p = …`): the name right before its first `=` that is no comparison
/// and no compound assignment, which reads its target too. None where the
/// target is an element (`a[i] = …`).
fn assigned(line: &str) -> Option<String> {
    let b = line.as_bytes();
    let eq = (0..b.len()).find(|&i| b[i] == b'=' && b.get(i + 1) != Some(&b'=') && (i == 0 || !b"=!<>+-*/%&|^".contains(&b[i - 1])))?;
    let lhs = line[..eq].trim_end();
    let start = lhs.rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).map_or(0, |i| i + 1);
    let var = &lhs[start..];
    (!var.is_empty() && !var.starts_with(|c: char| c.is_ascii_digit())).then(|| var.to_string())
}

/// C source with its comments and its string and character literals
/// blanked, line for line: what of it is code.
fn blanked(source: &str) -> String {
    #[derive(Clone, Copy, PartialEq)]
    enum In {
        Code,
        Line,
        Block,
        Literal(char),
    }
    let mut out = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    let mut at = In::Code;
    let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
    while let Some(c) = chars.next() {
        match at {
            In::Code if c == '/' && matches!(chars.peek(), Some('/' | '*')) => {
                at = if chars.next() == Some('/') { In::Line } else { In::Block };
                out.push_str("  ");
            }
            In::Code if c == '"' || c == '\'' => {
                at = In::Literal(c);
                out.push(c);
            }
            In::Code => out.push(c),
            In::Line if c == '\n' => {
                at = In::Code;
                out.push('\n');
            }
            In::Block if c == '*' && chars.peek() == Some(&'/') => {
                chars.next();
                at = In::Code;
                out.push_str("  ");
            }
            In::Line | In::Block => out.push(blank(c)),
            In::Literal(_) if c == '\\' => {
                out.push(' ');
                if let Some(n) = chars.next() {
                    out.push(blank(n));
                }
            }
            In::Literal(q) if c == q || c == '\n' => {
                at = In::Code;
                out.push(c);
            }
            In::Literal(_) => out.push(' '),
        }
    }
    out
}

/// Where `line` calls `function`: the name as a whole identifier,
/// followed by its argument list.
fn call_at(line: &str, function: &str) -> Option<usize> {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(function).map(|(i, _)| i).find(|&i| !line[..i].ends_with(ident) && line[i + function.len()..].trim_start().starts_with('('))
}

/// The names a line of code calls: identifiers followed by an argument
/// list.
fn called(line: &str) -> impl Iterator<Item = &str> {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(|c: char| c.is_ascii_alphabetic() || c == '_').filter(move |(i, _)| !line[..*i].ends_with(ident)).filter_map(move |(i, _)| {
        let end = line[i..].find(|c: char| !ident(c)).map_or(line.len(), |k| i + k);
        line[end..].trim_start().starts_with('(').then_some(&line[i..end])
    })
}

/// Whether a line of code calls a release: the C library's `free` or
/// `realloc` (`reallocarray` is `realloc` with its size in two
/// arguments), or a function the API roles give a releasing role.
fn calls_release(graph: &Graph, line: &str) -> bool {
    use ngnomes_core::domain::RoleKind;
    called(line).any(|name| matches!(name, "free" | "realloc" | "reallocarray") || graph.roles.get(name).is_some_and(|roles| roles.iter().any(|r| matches!(r.kind, RoleKind::Deallocator | RoleKind::Clears))))
}

/// The variable `line` assigns what its call of `function` returns to:
/// `n = f(…)`, `T *n = g(f(…))`; not a comparison, nor a compound
/// assignment.
fn assigned_from(line: &str, function: &str) -> Option<String> {
    let before = &line[..call_at(line, function)?];
    // The last `=` before the call, with no statement between them.
    let eq = before.rfind('=')?;
    if before[eq + 1..].contains(';') {
        return None;
    }
    // `==`, `!=`, `<=` and `>=` compare; `+=` and the like leave no name
    // right before the `=`.
    let lhs = before[..eq].trim_end();
    if lhs.ends_with(['=', '!', '<', '>']) {
        return None;
    }
    let start = lhs.rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).map_or(0, |i| i + 1);
    let var = &lhs[start..];
    (!var.is_empty() && !var.starts_with(|c: char| c.is_ascii_digit())).then(|| var.to_string())
}

/// How a run's signal is placed against the candidate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Place {
    /// A driver aims at one defect: a frame among the first in the
    /// project that is on the candidate's path from its entry, among its
    /// callees, named by its text, or in its file places the signal.
    #[default]
    Path,
    /// An input a fuzzing campaign found, which aimed at no defect: the
    /// innermost frame in the project must be the candidate's, or a
    /// function at most two calls below it on the same stack; a use after
    /// release of the temporal family may be placed by the stack that
    /// released the block instead; the kind must be the family's own, and
    /// a hang or a leak is never a match.
    Own,
}

impl Target {
    /// The same target judged by the own-place rule.
    pub fn own(&self) -> Target {
        Target { place: Place::Own, ..self.clone() }
    }

    /// The target a stored record is judged against wherever it is run
    /// again: by the own-place rule when its matched run replays an input
    /// a campaign found, and by the path rule otherwise. A replay that
    /// matched a use after free by the stack that released its block (its
    /// own stack is not at the candidate) is judged again by its use too
    /// (`record_use`).
    pub fn for_record(self, record: &ngnomes_core::domain::Reproducer) -> Target {
        let place = if record.found_by_campaign() { Place::Own } else { Place::Path };
        let mut t = Target { place, record_use: None, ..self };
        if place == Place::Own && t.candidate.family == CweFamily::Temporal {
            let used = record.matched_run().and_then(|r| r.signature.as_ref()).filter(|s| s.tool == "asan" && s.kind == "heap-use-after-free");
            t.record_use = used.and_then(|s| match outcome::at_candidate(s, &t.spot()) {
                outcome::Innermost::Elsewhere(frame) => Some(outcome::frame_function(&frame).to_string()),
                _ => None,
            });
        }
        t
    }

    /// Where the candidate is, for `outcome::at_candidate`.
    pub fn spot(&self) -> outcome::Spot<'_> {
        outcome::Spot { function: &self.function, file: &self.file, range: self.range, files: self.facts.files() }
    }

    /// The candidate's place and, where the verifier corrected the claim
    /// to another function, that function's: a frame of either is the
    /// candidate's on a driver's report.
    pub fn places(&self) -> Vec<outcome::Spot<'_>> {
        std::iter::once(self.spot()).chain(self.ties.corrected.as_ref().map(|c| c.spot(self.facts.files()))).collect()
    }

    /// The lines of the candidate's file a run's coverage reports on: its
    /// landmark lines, and those the ties read where they stand elsewhere.
    /// The patch layer keeps the landmark lines of the tree as scanned for
    /// its path criterion and moves the ties' through its patch, so both
    /// are read from one dump; elsewhere they are the same lines.
    pub fn coverage_lines(&self) -> Vec<u32> {
        let mut lines = self.landmark_lines.clone();
        lines.extend(self.ties.landmarks.iter().filter(|l| !self.landmark_lines.contains(l)));
        lines
    }

    /// The tree's source files, the candidate's own among them.
    pub fn tree_files(&self) -> Vec<&str> {
        std::iter::once(self.file.as_str()).chain(self.facts.files().iter().map(String::as_str)).collect()
    }

    /// Whether a run's coverage can say that the candidate did or did not
    /// run: the dump held the project's counters, it was taken for this
    /// candidate (not for the one a promoted candidate's run was made
    /// for), and the claim was not corrected to a function in another
    /// file, of which the candidate's file says nothing.
    pub fn coverage_valid(&self, reach: &ngnomes_core::domain::ReachabilitySignals) -> bool {
        reach.known && reach.project_counters && !self.ties.promoted && self.ties.corrected.as_ref().is_none_or(|c| c.file == self.file)
    }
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
    /// Every fuzz harness a campaign built, as (copy, content): a harness
    /// enters `files` only when an input it found is replayed.
    pub harnesses: Vec<(String, String)>,
    /// The fuzzing campaigns run, in order; a run's `campaign` indexes them.
    pub campaigns: Vec<ngnomes_core::domain::FuzzCampaign>,
    /// The inputs campaigns found that code wrote for their replays.
    pub inputs: Vec<CampaignInput>,
}

/// An input a fuzzing campaign found, as code wrote it for its replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignInput {
    /// Its hex file.
    pub path: String,
    /// The campaign that found it.
    pub campaign: u32,
    pub bytes: Vec<u8>,
    /// Code's replay of it: the harness that found it and code's main,
    /// built and run against the sanitized build. The only way it runs.
    pub build: String,
    pub run: String,
}

impl ReproState {
    pub fn last_run(&self) -> Option<&RunRecord> {
        self.runs.last()
    }

    /// The campaign whose input a run reads, as far as code can tell: its
    /// build or run command, or a file of the reproducer's, names the hex
    /// file code wrote for a campaign's input or code's replay main, or a
    /// file they name holds such an input's bytes, raw or as hex, under
    /// another name. Bytes copied into a driver's own source are not
    /// recognised. Such a run is code's replay or is refused
    /// (`not_a_replay`); it is judged by the own-place rule, and nothing it
    /// shows is promoted.
    pub fn campaign_named(&self, build: &str, run: &str) -> Option<u32> {
        let latest = self.inputs.last()?.campaign;
        let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
        let texts = || [build, run].into_iter().chain(self.files.iter().map(|(_, c)| c.as_str()));
        for input in self.inputs.iter().rev() {
            let name = base(&input.path);
            if texts().any(|t| t.contains(&name)) {
                return Some(input.campaign);
            }
        }
        for (path, content) in &self.files {
            if self.inputs.iter().any(|i| i.path == *path) || !texts().any(|t| t.contains(&base(path))) {
                continue;
            }
            let decoded = crate::fuzz::unhex(content).ok();
            if let Some(input) = self.inputs.iter().rev().find(|i| content.as_bytes() == i.bytes.as_slice() || decoded.as_deref() == Some(i.bytes.as_slice())) {
                return Some(input.campaign);
            }
        }
        texts().any(|t| t.contains(crate::fuzz::REPLAY_NAME)).then_some(latest)
    }

    /// Why a run that reads campaign `k`'s input is refused, if it is: the
    /// input runs only as code's replay of it, build and run as code
    /// composed them. Another harness, a driver of the agent's, or code's
    /// main given another input would be recorded as the campaign's find
    /// with a harness or an input the campaign never ran.
    pub fn not_a_replay(&self, k: u32, build: &str, run: &str) -> Option<String> {
        if self.inputs.iter().any(|i| i.build == build && i.run == run) {
            return None;
        }
        let replays: Vec<String> = self.inputs.iter().filter(|i| i.campaign == k).map(|i| format!("build: {}\nrun: {}", i.build, i.run)).collect();
        let again = if replays.is_empty() { String::new() } else { format!(" Run code's replay again as it is:\n{}", replays.join("\n")) };
        Some(format!("refused: this run reads the input fuzzing campaign {} found, and a campaign's input runs only as code's replay of it, through the harness that found it and code's main: a run of it by another harness, by a driver of yours or with code's main and another input would be recorded as what the campaign found. A driver of your own reproduces from an input you construct, never one a campaign found.{again}", k + 1))
    }

    /// Whether code wrote `path` for a fuzzing campaign's replay: the
    /// harness copy a campaign built, an input's hex file, code's main
    /// and initializer, or a copy of a project file. Such a file stays as
    /// code wrote it, since the record says the campaign ran it.
    pub fn code_wrote(&self, path: &str) -> bool {
        let fuzzed = !self.campaigns.is_empty();
        self.inputs.iter().any(|i| i.path == path)
            || self.harnesses.iter().any(|(h, _)| h == path)
            || fuzzed && (path == crate::fuzz::REPLAY_PATH || path == crate::fuzz::INIT_PATH || path.starts_with(&format!("{REPRO_DIR}/tree-")))
    }

    /// Runs that showed a signal other than the predicted one, and the
    /// other signal a matched run showed (`Observed::further`): the report
    /// it ended on when it matched on a misaligned access it went past, or
    /// the access it went past when it matched on a state observed after
    /// it. The state is the matched run's, and goes with it.
    ///
    /// A run that replays an input a fuzzing campaign found shows none: a
    /// search aims at no defect, and what it ran into is not promoted.
    pub fn unexpected(&self) -> Vec<(RunRecord, Observed)> {
        self.unexpected_injected().into_iter().map(|(r, o, _)| (r, o)).collect()
    }

    /// `unexpected`, each with the allocation failure its own run injected
    /// (`screen::allocation_failure_injection` over the files that run built
    /// and ran, and its commands): a promoted signal's failing environment
    /// is its run's, not what another candidate's verdict says.
    pub fn unexpected_injected(&self) -> Vec<(RunRecord, Observed, Option<String>)> {
        let mut out = Vec::new();
        for (i, (r, o)) in self.runs.iter().zip(self.observed.iter()).enumerate() {
            let Some(o) = o else { continue };
            if r.campaign.is_some() {
                continue;
            }
            let injected = || screen::allocation_failure_injection(self.run_files.get(i).into_iter().flatten().map(|(_, c)| c.as_str()), &r.build_command, &r.run_command);
            if !r.matched_expected {
                if o.signature.is_some() {
                    out.push((r.clone(), o.clone(), injected()));
                }
            } else if let Some(f) = o.further.as_deref().filter(|f| f.observed.signature.is_some()) {
                let run = RunRecord { matched_expected: false, outcome: f.observed.outcome.clone(), signature: f.observed.signature.clone(), artifacts: f.artifacts.clone(), observation: None, ..r.clone() };
                out.push((run, f.observed.clone(), injected()));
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
        copies_project_source(&self.root, &self.inventory, path, content)
    }
}

/// The project source a reproducer's file copies, if it copies one: a
/// modified copy reproduces the modification, not the bug.
pub(crate) fn copies_project_source(root: &std::path::Path, inventory: &ngnomes_core::domain::SourceInventory, path: &str, content: &str) -> Option<String> {
    let base = path.rsplit('/').next().unwrap_or(path);
    let stem = base.rsplit_once('.').map(|(s, _)| s).unwrap_or(base).to_ascii_lowercase();
    for src in &inventory.sources {
        let sb = src.file_name().map(|f| f.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let ss = sb.rsplit_once('.').map(|(s, _)| s.to_string()).unwrap_or(sb.clone());
        let related = sb == base.to_ascii_lowercase() || ss == stem || content.len() > 4000;
        if !related {
            continue;
        }
        if let Ok(orig) = std::fs::read_to_string(root.join(src)) {
            if screen::is_copy_of(content, &orig) {
                return Some(src.to_string_lossy().into_owned());
            }
        }
    }
    None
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
        if self.state.lock().unwrap().code_wrote(&path) {
            return Ok(ToolResult::error(format!("refused: {path} is code's own file for a fuzzing campaign's replay (the harness that found an input, code's main, the input's hex file or a copy of a project file), and it stays as code wrote it: the record says the campaign ran it. Write your own files under other names")));
        }
        if let Some(bad) = screen::screen(&path, content) {
            return Ok(ToolResult::error(format!("refused: reproducers may not use {bad}; a minimal reproducer only calls the project's code")));
        }
        if let Some(private) = harness_private(content) {
            return Ok(ToolResult::error(harness_private_refused(private)));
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

/// The executions a run is allowed: `repeat` (the agent's, or what a
/// replay asks for), or the family's default (several for a stateful
/// family, more under ThreadSanitizer), within the layer's limit. A run
/// stops at the first execution that shows its signal.
pub fn executions(target: &Target, settings: &RunSettings, repeat: Option<u32>) -> u32 {
    let max = if target.variant == Variant::Thread { settings.tsan_repeat_runs } else { settings.repeat_runs.max(1) };
    repeat.unwrap_or_else(|| default_executions(target, settings)).clamp(1, max.max(1))
}

/// The executions a run of this target is allowed when nothing asks for
/// more: one, or `repeat_runs` for a stateful family, or `tsan_repeat_runs`
/// under ThreadSanitizer.
pub fn default_executions(target: &Target, settings: &RunSettings) -> u32 {
    match (target.variant, target.candidate.family) {
        (Variant::Thread, _) => settings.tsan_repeat_runs,
        (_, CweFamily::Temporal | CweFamily::Concurrency | CweFamily::Resource) => settings.repeat_runs,
        _ => 1,
    }
}

/// Empty the reproducer directory but for the coverage shim the
/// container's links take: what a replay of one record starts from, so
/// that it builds and runs what its own files and commands make, and
/// never a binary another run left there.
pub fn clear_command() -> String {
    format!("mkdir -p {REPRO_DIR} && find {REPRO_DIR} -mindepth 1 -maxdepth 1 ! -name ngnomes_shim.c ! -name ngnomes_shim.o -exec rm -rf -- {{}} +")
}

/// Drop a directory from a container (`BuildDirs::plain_apart` gives one
/// safe to drop).
pub fn drop_command(dir: &str) -> String {
    format!("rm -rf -- '{dir}'")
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
    let n = executions(target, settings, repeat);
    record.repeat = Some(n);
    let markers = tree_markers(sandbox.workdir(), target);
    // This run's canary and, with a peer, its addresses: drawn now, so
    // nothing written before the run can hold them.
    let session = peer::Session::draw(script);
    // A replay of a campaign's input runs as the campaign did: code's
    // options, never a command's.
    let mut env = if target.place == Place::Own { crate::fuzz::replay_env(&settings.env) } else { settings.env.clone() };
    env.extend(session.env(script.is_some()));
    // A run of a candidate that predicts a hang starts its program as the
    // debugger's child, which takes every thread's stack before the limit
    // and at it (`hang`): running out of time alone places nothing.
    let limit = settings.run_timeout_secs;
    let sampled = hang::wanted(target) && hang::startable(run).is_ok();
    // Why the execution the run is read by was not sampled, where it was not.
    let mut not_sampled: Option<String> = None;
    let mut hang_record: Option<String> = None;
    // The driver's functions as that record was read.
    let mut hang_driver: Option<hang::DriverCode> = None;
    // What the peer saw of the last execution.
    let mut heard: Option<peer::Record> = None;
    let mut observed: Option<Observed> = None;
    let mut last_out = None;
    // An execution that only went past misaligned accesses ran on after
    // them, and has not shown what a stateful defect may take several
    // executions to show: the next one is made. When none shows more, the
    // first such execution is what the run showed.
    let hit = |o: &Observed| o.outcome != ReproOutcome::NotReproduced && !o.signature.as_ref().is_some_and(outcome::recoverable);
    let mut went_past_only: Option<(Observed, ngnomes_sandbox::CommandOutput)> = None;
    // The first execution that no report ended and that did not end on
    // its own, or that may never have started the driver: what it would
    // have shown is not known.
    let mut unfinished: Option<String> = None;
    // A run that builds (in its command, or in a script it runs) can fail
    // in its build: an execution of it that exited with a failure and no
    // report showed nothing of a driver that may never have run.
    let scripts = scripts_run(sandbox, run).await;
    let builds = screen::runs_build(run).or_else(|| scripts.iter().find_map(|s| screen::runs_build(s)));
    // A report that is not the predicted one ends its execution, not the
    // run: a defect a stateful family is repeated for may show on a later
    // execution, and a run that stopped at the first other report would
    // read as silence it never showed. The first such report is kept, with
    // the coverage of its own execution, for a run in which no execution
    // shows the predicted one. A timeout ends the run, as before.
    let mut other: Option<(Observed, ngnomes_sandbox::CommandOutput, Option<String>)> = None;
    // Where the run's environment carries a sanitizer's options, the
    // runtimes write their reports to a log of the harness's, a directory
    // drawn for this run and emptied before each execution, and a report
    // counts only there: one the program prints, or a command of the run
    // does, is its own words (`outcome::parse_logged`).
    // A run whose commands or scripts set the runtimes' options themselves
    // (a stored record's, made before that was refused) gives its runtimes
    // no log of the harness's, and is read as it was made: from its output.
    let own_options = screen::runtime_options(&format!("{build}\n{run}")).is_some() || scripts.iter().any(|s| screen::runtime_options(s).is_some());
    let log_dir = (logged(&env) && !own_options).then(|| format!("{RUNTIME_LOG_PREFIX}{}", &uuid::Uuid::new_v4().simple().to_string()[..16]));
    let run_env = match &log_dir {
        Some(dir) => with_log_path(&env, dir),
        None => env.clone(),
    };
    // The first line of the program's own output that reads as a report
    // no runtime wrote, for the agent.
    let mut printed: Option<String> = None;
    for k in 0..n {
        // A sampled execution's site holds a token only the debugger's
        // script may read: from here until the script has read it, nothing
        // of the reproducer's runs in the container (`hang::Site`).
        let cleared = if sampled { Some(sandbox.end_processes().await) } else { None };
        if settings.coverage {
            let _ = sandbox.exec(&coverage::reset_command(), &ExecOptions::timeout(120)).await;
        }
        if let Some(dir) = &log_dir {
            sandbox.exec(&format!("rm -rf -- '{dir}' && mkdir -p -- '{dir}'"), &ExecOptions::timeout(30)).await?;
        }
        // The peer, compiled for this execution in a place of its own.
        let place = match script {
            Some(script) => {
                let place = peer::Place::draw();
                if let Err(why) = peer::prepare(sandbox, script, &session, &place).await? {
                    let _ = sandbox.exec(&peer::remove_command(&place), &ExecOptions::timeout(30)).await;
                    report.push_str(&format!("PEER FAILED\n{why}\n"));
                    if k == 0 {
                        return Ok((record, None, report));
                    }
                    // A later execution's peer could not be prepared: the run
                    // is what its executions showed, and showed nothing more.
                    unfinished.get_or_insert(format!("the loopback peer could not be prepared for execution {} of the run ({why}), and what it would have shown is not known", k + 1));
                    break;
                }
                Some(place)
            }
            None => None,
        };
        // A sampled execution has a site of its own, written just before it.
        let site = match cleared {
            Some(Ok(_)) => {
                let site = hang::Site::draw();
                if hang::install(sandbox, &site).await? {
                    not_sampled = None;
                    Some(site)
                } else {
                    not_sampled = Some("the debugger's script could not be written into the container".into());
                    let _ = sandbox.exec(&hang::remove_command(&site), &ExecOptions::timeout(30)).await;
                    None
                }
            }
            Some(Err(e)) => {
                not_sampled = Some(format!("what the reproducer left running in the container could not all be ended before the debugger's token was written ({e})"));
                None
            }
            None => None,
        };
        let wrapped = |inner: String, allowed: u64| match &place {
            Some(place) => peer::wrap(&inner, allowed + 5, place),
            None => inner,
        };
        let (command, allowed) = match &site {
            Some(site) => (wrapped(hang::command(run, sandbox.workdir(), limit, site), hang::exec_timeout(limit)), hang::exec_timeout(limit)),
            None => (wrapped(run.to_string(), limit), limit),
        };
        // The run's output is read as data: a sanitizer's report is known by
        // its first line, which is the first thing a kept tail would drop.
        let out = sandbox.exec(&command, &ExecOptions::timeout(allowed).with_env(run_env.clone()).capturing(RUN_CAPTURE)).await?;
        record.executions += 1;
        record.duration_ms += out.duration_ms;
        let log = match &log_dir {
            // From its start, where the report that ended the run is.
            Some(dir) => Some(sandbox.exec(&format!("cat -- '{dir}'/r.* 2>/dev/null | head -c {RUN_CAPTURE}; true"), &ExecOptions::timeout(60).capturing(RUN_CAPTURE)).await?.stdout),
            None => None,
        };
        if let Some(place) = &place {
            heard = Some(peer::record(sandbox, place).await?);
            let _ = sandbox.exec(&peer::remove_command(place), &ExecOptions::timeout(30)).await;
        }
        let (obs, debugged) = if let Some(site) = &site {
            let s = sampled_outcome(sandbox, &out, log.as_deref(), &markers, limit, site).await?;
            let _ = sandbox.exec(&hang::remove_command(site), &ExecOptions::timeout(30)).await;
            if s.record.is_some() {
                hang_record = s.record;
                hang_driver = s.driver;
            }
            if let Some(why) = s.unfinished {
                unfinished.get_or_insert(why);
            }
            if let Some(why) = s.not_own {
                not_sampled = Some(why);
            }
            (s.observed, s.debugged)
        } else {
            let obs = match &log {
                Some(log) => outcome::parse_logged(&out, log, &markers),
                None => outcome::parse(&out, &markers),
            };
            (obs, false)
        };
        if log.is_some() {
            if printed.is_none() && obs.signature.is_none() {
                printed = outcome::report_printed(&out);
            }
            if unfinished.is_none() && obs.outcome == ReproOutcome::NotReproduced && outcome::log_unwritable(&out) {
                unfinished = Some("the sanitizers' runtimes could not open the log the harness gave them, and a report they would have written is not known".into());
            }
        }
        // The output kept of the execution: the program's, and the log.
        let out = match &log {
            Some(log) => outcome::with_log(out, log),
            None => out,
        };
        // A sampled execution is kept under the reproducer's own command:
        // the sampler around it is the harness's and no part of what the
        // reproducer wrote. It says it ran under the debugger only where
        // the sampler's own record says the debugger had it.
        let out = match &site {
            Some(_) => ngnomes_sandbox::CommandOutput { command: if debugged { format!("{}   (run under the harness's debugger, which stops it at the time limit)", run.trim()) } else { run.trim().to_string() }, ..out },
            None => out,
        };
        let done = hit(&obs);
        if went_past_only.is_none() && obs.outcome != ReproOutcome::NotReproduced && !done {
            went_past_only = Some((obs.clone(), out.clone()));
        }
        if unfinished.is_none() && !done {
            unfinished = outcome::unfinished(&out, &obs).or_else(|| failed_in_build(builds.as_deref(), &out, &obs));
        }
        if done && k + 1 < n && obs.outcome != ReproOutcome::HangTimeout && !predicted_by(target, &obs) {
            if other.is_none() {
                let coverage = if settings.coverage { Some(dumped(sandbox, target).await?) } else { None };
                other = Some((obs, out, coverage));
            }
            continue;
        }
        last_out = Some(out);
        observed = Some(obs);
        if done {
            break;
        }
    }
    if let Some(dir) = &log_dir {
        let _ = sandbox.exec(&format!("rm -rf -- '{dir}'"), &ExecOptions::timeout(30)).await;
    }
    // Coverage after the last execution: the predicted report there is the
    // run's, by the same judge the record is made with.
    let mut dump = if settings.coverage { Some(dumped(sandbox, target).await?) } else { None };
    let last_matched = observed.as_ref().is_some_and(|o| hit(o) && {
        let mut reach = dump.as_deref().and_then(|text| coverage::reachability(text, &target.file, &target.function, target.range, &target.coverage_lines(), &target.tree_files(), sandbox.workdir())).unwrap_or_default();
        ran_by_frames(target, o, &mut reach);
        judge(target, o, &reach).0 || judge_went_past(target, o, &reach).is_some()
    });
    // No execution showed the predicted report: the first other report is
    // what the run showed, with its own execution's coverage; else, where
    // the last execution showed no report, the first that only went past
    // misaligned accesses.
    if !last_matched {
        if let Some((obs, out, coverage)) = other.take() {
            (observed, last_out, dump) = (Some(obs), Some(out), coverage);
        } else if !observed.as_ref().is_some_and(hit) {
            if let Some((obs, out)) = went_past_only {
                (observed, last_out) = (Some(obs), Some(out));
            }
        }
    }
    record.exit_code = last_out.as_ref().and_then(|o| o.exit_code);
    // A request the replay's cap refused: the code went on with a failed
    // allocation the default allocator would have granted.
    if target.place == Place::Own {
        record.capped_allocation = last_out.as_ref().and_then(|o| crate::fuzz::capped_allocation(&format!("{}\n{}", o.stderr, o.stdout)));
    }
    let mut obs = observed.unwrap_or(Observed { outcome: ReproOutcome::NotReproduced, signature: None, report: String::new(), ..Default::default() });
    if let Some(out) = &last_out {
        if let Some(id) = evidence.put("run-log", out.describe().as_bytes()) {
            record.artifacts.push(id);
        }
    }
    // What the peer saw of the last execution.
    if let Some(id) = heard.as_ref().and_then(|heard| evidence.put("peer-record", heard.describe().as_bytes())) {
        record.artifacts.push(id);
    }
    // What code reads of a run that ran out of time before any stack: it
    // waited on the peer, ran a build, or bounded itself; and, for a run
    // that was not sampled, why no stack was taken.
    if obs.outcome == ReproOutcome::HangTimeout {
        let scripts = scripts_run(sandbox, run).await;
        let waiting = hang::waiting_elsewhere(run, &scripts, heard.as_ref(), script);
        let stall = obs.stall.get_or_insert_with(|| hang::Stall::unsampled(hang::NOT_STOPPED));
        stall.waiting = waiting;
        // The reason this run's execution was not sampled, where the stall
        // carries none of its own.
        if hang::wanted(target) && stall.unsampled.as_deref() == Some(hang::NOT_STOPPED) {
            if let Some(why) = hang::startable(run).err().or_else(|| not_sampled.clone()) {
                stall.unsampled = Some(why);
            }
        }
        if let Some(id) = hang_record.as_ref().and_then(|text| evidence.put("hang-record", text.as_bytes())) {
            record.artifacts.push(id);
            // What the run read of the driver's sources, which a later
            // reading of the record reads again (the example `rejudge`).
            if let Some(id) = hang_driver.as_ref().and_then(|d| evidence.put(hang::DRIVER_CODE, d.describe().as_bytes())) {
                record.artifacts.push(id);
            }
        }
    }
    // The coverage of the execution the run is recorded as.
    if let Some(text) = &dump {
        if let Some(r) = coverage::reachability(text, &target.file, &target.function, target.range, &target.coverage_lines(), &target.tree_files(), sandbox.workdir()) {
            if let Some(id) = evidence.put("coverage", text.as_bytes()) {
                record.artifacts.push(id);
            }
            record.reachability = r;
        }
    }
    ran_by_frames(target, &obs, &mut record.reachability);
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
    // A matched run an earlier execution of which ended on another report:
    // that report is a signal of its own, kept with its own evidence, as it
    // would have been had the run ended there.
    let mut went_on = None;
    if let Some((o, out, _)) = other.take() {
        went_on = o.signature.as_ref().map(|s| format!("{} {}", s.tool, s.kind));
        if obs.further.is_none() {
            let mut artifacts = record.artifacts.clone();
            artifacts.extend(evidence.put("run-log", out.describe().as_bytes()));
            if !o.report.is_empty() {
                artifacts.extend(evidence.put("sanitizer-report", o.report.as_bytes()));
            }
            obs.further = Some(Box::new(outcome::Further { observed: o, artifacts }));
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
            observe::Decision { status: ObservationStatus::Unobserved, why: format!("the run raised a signal before any state could be observed ({why})"), signature: None, report: String::new(), window: None }
        } else if at_peer {
            match &heard {
                Some(heard) => observe::decide_credential(target, heard, script.unwrap_or(&PeerScript::default()), &session.canary, &record.reachability),
                None => observe::Decision { status: ObservationStatus::Unobserved, why: "there was no peer to receive anything".into(), signature: None, report: String::new(), window: None },
            }
        } else {
            observe::run(sandbox, target, settings, &observe::Around { env: &env, peer: script.map(|s| (s, &session)), canary: &session.canary }, plan, run).await?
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
    // A run that did not match, an execution of which did not end on its
    // own, is no silence: what it would have shown is not known.
    record.unfinished = unfinished.filter(|_| !matched);

    report.push_str(&format!("outcome: {:?} (exit status {:?}, {} execution(s))\n", obs.outcome, record.exit_code, record.executions));
    if let Some(note) = last_out.as_ref().and_then(|o| own_timeout_note(o, run, limit)) {
        report.push_str(&note);
    }
    if let Some(other) = &went_on {
        report.push_str(&format!("note: an earlier execution ended on {other}, which is not the predicted report: the run went on to its next execution, and that report is kept as a signal of its own\n"));
    }
    if let Some(line) = printed.as_ref().filter(|_| obs.signature.is_none()) {
        report.push_str(&format!("note: the program's output carries `{line}`, which reads as a report's first line, but no sanitizer's runtime wrote it: the runtimes write their reports to the harness's own log, and a run is judged on those alone\n"));
    }
    if let Some(why) = &record.unfinished {
        report.push_str(&format!("unfinished: {why}; a run that did not end on its own shows nothing either way, and is never read as silence\n"));
    }
    if let Some(sig) = &obs.signature {
        report.push_str(&format!("signal: {} {} — {}\nframes: {}\n", sig.tool, sig.kind, sig.headline, if sig.frames.is_empty() { "(none in tree)".to_string() } else { outcome::shown(&sig.frames) }));
    }
    report.push_str(&format!("prediction check: {}\n", why));
    if let Some(n) = record.capped_allocation {
        report.push_str(&format!(
            "allocation: the replay's cap (max_allocation_size_mb={}) refused a request of {} bytes, and the code ran on with the failed allocation: what follows is a failure path the default allocator would not have taken, and a reproduction through it is recorded as allocation-failure injection\n",
            crate::fuzz::ALLOCATION_CAP_MB,
            crate::fuzz::grouped(n)
        ));
    }
    report.push_str(&coverage::diagnose(&record.reachability, &target.file, &target.function, coverage::Showed::of(&record)));
    report.push('\n');
    if let Some(heard) = &heard {
        report.push_str("--- what the loopback peer saw ---\n");
        report.push_str(&ngnomes_agent::truncate(&heard.describe(), 3000));
    }
    // A hang's stacks, and the program's own output beside them.
    let stacks = obs.stall.as_ref().filter(|s| !s.samples.is_empty());
    if let Some(stall) = stacks {
        report.push_str("--- the stacks at the time limit ---\n");
        report.push_str(&ngnomes_agent::truncate(&hang::render(stall), 4000));
    }
    if let Some(out) = &last_out {
        let text = if obs.report.is_empty() || stacks.is_some() { out.describe() } else { obs.report.clone() };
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

/// Why an execution of a run that builds (`tool`, in its command or a
/// script it runs) shows nothing of its driver: it exited with a failure
/// and no report, which its build may have been, before the driver ran.
fn failed_in_build(tool: Option<&str>, out: &ngnomes_sandbox::CommandOutput, obs: &Observed) -> Option<String> {
    let tool = tool?;
    let code = out.exit_code.filter(|c| *c != 0)?;
    (obs.outcome == ReproOutcome::NotReproduced && !out.timed_out).then(|| format!("the run builds (`{tool}`) and exited {code} with no report: its build may have failed before the driver ran, and what the driver would have shown is not known. Build in the build command, and run only the program"))
}

/// The sanitizers' options a run's environment may carry: each runtime
/// reads its own, and the common ones (`log_path` among them) from any.
const RUNTIME_OPTIONS: &[&str] = &["ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS", "TSAN_OPTIONS", "MSAN_OPTIONS"];

/// Whether a run's environment carries a sanitizer's options, as every
/// reproducer's run does (`Variant::run_env`): its runtimes can then be
/// given a log of the harness's.
fn logged(env: &BTreeMap<String, String>) -> bool {
    RUNTIME_OPTIONS.iter().any(|k| env.contains_key(*k))
}

/// The environment with each sanitizer's runtime told to write its
/// reports to `dir` (`log_path`, the file `r.<pid>` of each process), in
/// every option set of the address build (address, undefined, leak) or of
/// the thread one, and in none it does not have.
fn with_log_path(env: &BTreeMap<String, String>, dir: &str) -> BTreeMap<String, String> {
    let mut out = env.clone();
    let keys: &[&str] = if env.contains_key("TSAN_OPTIONS") { &["TSAN_OPTIONS"] } else { &["ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS"] };
    for key in keys.iter().copied().chain(RUNTIME_OPTIONS.iter().copied().filter(|k| env.contains_key(*k))) {
        let kept: Vec<&str> = out.get(key).map(String::as_str).unwrap_or("").split(':').filter(|o| !o.is_empty() && !o.starts_with("log_path=")).collect();
        let value = std::iter::once(format!("log_path={dir}/r")).chain(kept.into_iter().map(str::to_string)).collect::<Vec<_>>().join(":");
        out.insert(key.to_string(), value);
    }
    out
}

/// Whether an execution's report is the one the candidate predicts, as far
/// as the judge can say without the coverage only the run's end dumps: an
/// execution that it is not is no reason to end a run whose executions are
/// there because the defect may show only on some of them.
fn predicted_by(target: &Target, obs: &Observed) -> bool {
    let mut reach = ngnomes_core::domain::ReachabilitySignals::default();
    ran_by_frames(target, obs, &mut reach);
    judge(target, obs, &reach).0 || judge_went_past(target, obs, &reach).is_some()
}

/// The coverage dump of the execution just made, as text: empty where the
/// build wrote none.
async fn dumped(sandbox: &dyn Sandbox, target: &Target) -> Result<String> {
    let dump = sandbox.exec(&coverage::dump_command(&target.file), &ExecOptions::timeout(300)).await?;
    Ok(if dump.stdout.contains("DUMPED") { sandbox.read_file(coverage::DUMP_PATH).await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default() } else { String::new() })
}

/// What a sampled execution showed, read with its site.
struct Sampled {
    observed: Observed,
    /// The sampler's own record, kept as the run's evidence.
    record: Option<String>,
    /// Why the execution showed nothing either way, where it did not: the
    /// start script never reached the program, or the sampler ended the
    /// program before it ended or reached its limit.
    unfinished: Option<String>,
    /// Why what stood in the record's place was no record of the
    /// sampler's (`hang::own`).
    not_own: Option<String>,
    /// The record is the sampler's own: the debugger had the program.
    debugged: bool,
    /// The functions the driver's sources defined as the record was read
    /// (`hang::DriverCode`), kept with it.
    driver: Option<hang::DriverCode>,
}

/// Read a sampled execution: its site once (`hang::read_command`), and its
/// stacks only from the sampler's own record (`hang::own`). A record that
/// says the program was stopped at the limit, from a run that lasted to
/// the timer's first stop, places the timeout by its stacks where its
/// stops came at the timer's times (`hang::timed`); a record of a program
/// that ended first leaves the run read as any run; a record the run's
/// program could have written is no record, and a timeout then has no
/// stack, with why. Where the container has no debugger, nothing could
/// write the sampler's record. A start script that never reached the
/// program, and a program the sampler itself ended first, are said, and
/// the execution showed nothing.
async fn sampled_outcome(sandbox: &dyn Sandbox, out: &ngnomes_sandbox::CommandOutput, log: Option<&str>, markers: &[&str], limit: u64, site: &hang::Site) -> Result<Sampled> {
    let read = sandbox.exec(&hang::read_command(site), &ExecOptions::timeout(60).capturing(hang::RECORD_CAP + (64 << 10))).await?;
    let read = hang::read(&read.stdout);
    let first_stop_ms = limit.saturating_sub(hang::gap(limit)) * 1000;
    let parse = |out: &ngnomes_sandbox::CommandOutput| match log {
        Some(log) => outcome::parse_logged(out, log, markers),
        None => outcome::parse(out, markers),
    };
    let mut s = Sampled { observed: parse(out), record: None, unfinished: None, not_own: None, debugged: false, driver: None };
    // A debugger that never gave the timer a pid started nothing, and
    // without a debugger the program ran as it is: what stands in the
    // record's place is no record of the sampler's, and the site says why.
    let no_debugger = read.unsampled.as_deref().filter(|u| u.starts_with(hang::NO_DEBUGGER) || u.starts_with(hang::NO_TIMER));
    if let Some(why) = no_debugger {
        // The program ran as it is: its own end is the run's, and no record
        // could be the sampler's.
        if s.observed.outcome == ReproOutcome::HangTimeout {
            s.observed.stall = Some(hang::Stall::unsampled(ngnomes_agent::truncate(why, 300)));
        }
        return Ok(s);
    }
    if read.pid.is_none() || read.record.is_none() {
        // The debugger was to have the program and left no record of its
        // own (it could not start the program, the program emptied its pid
        // file, or it ended of a signal or a quit): the run's status is the
        // debugger's end, not the program's, and only a report a runtime
        // wrote stands.
        s.observed = parse(&ngnomes_sandbox::CommandOutput { exit_code: None, ..out.clone() });
        let why = match read.unsampled.as_deref().filter(|u| u.starts_with(hang::NOT_STARTED)) {
            Some(why) => ngnomes_agent::truncate(why, 600),
            None => "the debugger was to have the program and ended without writing its record".to_string(),
        };
        if s.observed.outcome == ReproOutcome::HangTimeout {
            s.observed.stall = Some(hang::Stall::unsampled(why.clone()));
        }
        // Unless a runtime's own report stands, it showed nothing either way.
        if matches!(s.observed.outcome, ReproOutcome::NotReproduced | ReproOutcome::HangTimeout) {
            s.unfinished = Some(format!("{why}, and the execution showed nothing either way"));
        }
        return Ok(s);
    }
    match hang::own(&read, out, site) {
        Ok(raw) => {
            s.record = read.record.clone();
            s.debugged = true;
            let said = if read.log.is_empty() { String::new() } else { format!(" (the debugger said: {})", ngnomes_agent::truncate(&read.log, 400)) };
            if raw.traps > 0 || raw.held > 0 {
                // A trap the program raised, which the debugger keeps and does
                // not hand on, or a SIGSTOP the timer did not send, which would
                // have held it: the script stopped following the program there,
                // so neither its end nor its stacks are the run's.
                let why = match raw.held_by.as_deref() {
                    _ if raw.traps > 0 => "the program raised SIGTRAP, which the debugger keeps for its breakpoints and does not hand on: under the debugger the run past it is not the one the program makes without it (its handler, or the default action that ends it, never runs), so the sampler stops following it there, and the execution showed nothing either way".to_string(),
                    Some(stop) if stop != "SIGSTOP" => format!("the program received {stop}, a stop of job control it neither catches nor ignores: without the debugger it would have stopped the program there, and under it the program would run on, so the sampler stops following it there, and the execution showed nothing either way"),
                    _ => "a SIGSTOP the harness's timer did not send stopped the program (its own, or one a process it started sent): without the debugger it would have held the program there, and under it the program would run on, so the sampler stops following it there, and the execution showed nothing either way".to_string(),
                };
                s.observed = parse(&ngnomes_sandbox::CommandOutput { exit_code: None, ..out.clone() });
                if s.observed.outcome == ReproOutcome::HangTimeout {
                    s.observed.stall = Some(hang::Stall::unsampled(why.clone()));
                }
                if matches!(s.observed.outcome, ReproOutcome::NotReproduced | ReproOutcome::HangTimeout) {
                    s.unfinished = Some(why);
                }
            } else if raw.started == Some(false) && matches!(raw.status(), 126 | 127) {
                s.unfinished = Some(format!("the sampler's start script could not execute the run's program (status {}: not found, not executable, or a `#!` line naming an interpreter that is not there){said}: build it, or run the program the build makes. The execution showed nothing of it", raw.status()));
            } else if raw.started == Some(false) {
                s.unfinished = Some(format!("the run's program never became another than the sampler's start script{said}: a script that starts the driver as a child of its own, rather than becoming it by `exec`, keeps the debugger on the script; run the driver itself. The execution showed nothing of it"));
            } else if raw.stopped() && out.duration_ms >= first_stop_ms {
                // Stopped by the timer twice: the run reached its limit.
                // A frame of the program's own code with no line information is
                // the driver's where the driver's sources define its function.
                let driver = if raw.samples.iter().flat_map(|s| &s.threads).flat_map(|t| &t.frames).any(hang::RawFrame::unlined) { driver_code(sandbox).await? } else { hang::DriverCode::default() };
                let stall = match hang::timed(&raw, limit) {
                    Ok(()) => hang::stall(&raw, markers, &driver, hang::gap(limit)),
                    Err(why) => hang::Stall::unsampled(format!("the stacks the debugger took are not at the timer's times: {why}")),
                };
                s.observed = sampled_stall(out, log, markers, &raw, stall);
                s.driver = Some(driver);
            } else if !raw.ended() {
                // The sampler ended the program itself, before it ended or
                // was stopped at the limit (whatever stops it took).
                let errors = if raw.errors.is_empty() { String::new() } else { format!(": {}", ngnomes_agent::truncate(&raw.errors.join("; "), 400)) };
                s.unfinished = Some(format!("the sampler ended the program before it ended on its own or reached its limit, with {} of the timer's two stacks taken{errors}{said}. The execution showed nothing of it", raw.samples.len()));
                s.observed = parse(&ngnomes_sandbox::CommandOutput { exit_code: None, ..out.clone() });
            }
        }
        Err(why) => {
            let why = format!("what stood in the place of the sampler's record is not its own: {why}");
            // The run's status is the debugger's end, which no record of its
            // own explains (a fault of its own, a signal the program sent
            // it): only a report a runtime wrote stands.
            s.observed = parse(&ngnomes_sandbox::CommandOutput { exit_code: None, ..out.clone() });
            if s.observed.outcome == ReproOutcome::HangTimeout {
                s.observed.stall = Some(hang::Stall::unsampled(why.clone()));
            }
            // With no report of its own, the execution showed nothing:
            // where the program was when it ended is not known.
            if matches!(s.observed.outcome, ReproOutcome::NotReproduced | ReproOutcome::HangTimeout) {
                s.unfinished = Some(format!("{why}. The execution showed nothing either way"));
            }
            s.not_own = Some(why);
        }
    }
    Ok(s)
}

/// A run the timer stopped at its limit, read with the stacks taken there.
/// Where the script let the program run on a moment past the limit (a
/// callback of the driver's was running there, `Raw::after_from`), what
/// the program wrote then is past the run's end, which a plain run's limit
/// makes: a report raised then, whether the program ended in that moment
/// or the moment ended with the report still being written, is no part of
/// the run, which is read as the stacks at the limit say (its streams and
/// log set aside: the stored output keeps them).
pub fn sampled_stall(out: &ngnomes_sandbox::CommandOutput, log: Option<&str>, markers: &[&str], raw: &hang::Raw, stall: hang::Stall) -> Observed {
    if raw.after_from.is_some() || raw.after_end.is_some() {
        return outcome::stalled(&ngnomes_sandbox::CommandOutput { stdout: String::new(), stderr: String::new(), ..out.clone() }, None, markers, stall);
    }
    outcome::stalled(out, log, markers, stall)
}

/// How many of the reproducer's sources `driver_code` reads, and how many
/// bytes of them in all: past either, they were not all read.
const DRIVER_FILES: usize = 1024;
const DRIVER_BYTES: usize = 32 << 20;
/// The line that heads each source `driver_code` reads, before its path.
const DRIVER_MARK: &str = "\n\u{1}ngnomes-source ";
/// The line that ends what `driver_code` read, inside the bytes it keeps: a
/// reading without it was cut short.
const DRIVER_END: &str = "\n\u{1}ngnomes-end\n";

/// What the reproducer's own sources define (`hang::DriverCode`), read from
/// its directory in the container by one command: every file the compilers
/// take as C, C++ or Objective-C (`screen::C_EXTENSIONS`, by name, before
/// any is counted), in the order of their paths, the first `DRIVER_FILES`
/// of them and `DRIVER_BYTES` in all, as the files hold them (the count is
/// of their bytes, not of the text a stray byte decodes to). Where there
/// were more, they were not all read, and the code says so
/// (`DriverCode::unread`).
async fn driver_code(sandbox: &dyn Sandbox) -> Result<hang::DriverCode> {
    // By name in either case, as `-name` reads it in every `find` (busybox
    // builds may lack `-iname`): `*.[cC][pP][pP]`.
    let names: Vec<String> = screen::C_EXTENSIONS.iter().map(|e| format!("-name '*.{}'", e.chars().map(|c| if c.is_ascii_alphabetic() { format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase()) } else { c.to_string() }).collect::<String>())).collect();
    let command = format!(
        "{{ find {REPRO_DIR} -type f \\( {} \\) 2>/dev/null | LC_ALL=C sort | head -n {} | while IFS= read -r f; do printf '\\n\\001ngnomes-source %s\\n' \"$f\"; cat -- \"$f\" 2>/dev/null; done; printf '\\n\\001ngnomes-end\\n'; }} | head -c {}; true",
        names.join(" -o "),
        DRIVER_FILES + 1,
        DRIVER_BYTES + DRIVER_END.len()
    );
    let out = sandbox.exec(&command, &ExecOptions::timeout(60).capturing(DRIVER_BYTES + (64 << 10))).await?;
    Ok(driver_sources(&out.stdout))
}

/// The driver's functions from what `driver_code`'s command printed: read
/// whole only where its end line is there, inside the bytes the command
/// keeps.
fn driver_sources(text: &str) -> hang::DriverCode {
    let whole = text.strip_suffix(DRIVER_END);
    let files: Vec<(&str, &str)> = whole.unwrap_or(text).split(DRIVER_MARK).skip(1).filter_map(|chunk| chunk.split_once('\n').or(Some((chunk, "")))).map(|(path, body)| (path.trim(), body)).filter(|(path, _)| !path.is_empty()).collect();
    let code = hang::DriverCode::of(files.iter().take(DRIVER_FILES).copied());
    if files.len() > DRIVER_FILES {
        return code.with_unread(format!("the reproducer's directory holds more than the {DRIVER_FILES} sources the harness reads"));
    }
    if whole.is_none() {
        return code.with_unread(format!("its sources were not read whole: they hold more than the {} MiB the harness reads, or the reading did not end", DRIVER_BYTES >> 20));
    }
    code
}

/// The reproducer's scripts that a run command runs: files of its
/// directory that the command hands to a shell (`sh F`, `. F`), that are
/// named `.sh`, or that begin with `#!`. A check of the command reads them
/// too.
async fn scripts_run(sandbox: &dyn Sandbox, run: &str) -> Vec<String> {
    let words: Vec<&str> = run.split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '<' | '>' | '\'' | '"')).filter(|w| !w.is_empty()).collect();
    let mut out = Vec::new();
    for (k, word) in words.iter().enumerate().filter(|(_, w)| w.contains(REPRO_DIR)).take(4) {
        let shelled = k > 0 && matches!(words[k - 1].rsplit('/').next(), Some("sh" | "bash" | "dash" | "." | "source"));
        let Ok(bytes) = sandbox.read_file(word.trim_start_matches("./")).await else { continue };
        if bytes.len() > 64 << 10 || bytes.contains(&0) {
            continue;
        }
        if shelled || word.ends_with(".sh") || bytes.starts_with(b"#!") {
            out.push(String::from_utf8_lossy(&bytes).into_owned());
        }
    }
    out
}

/// What the agent is told of a run that ended on exit status 124 well
/// before its limit while it ran `timeout` itself: that bound was the
/// reproducer's own, and no time limit of the harness's.
fn own_timeout_note(out: &ngnomes_sandbox::CommandOutput, run: &str, limit: u64) -> Option<String> {
    let under = out.duration_ms < limit * 1000 * 9 / 10;
    (out.exit_code == Some(124) && !out.timed_out && under && screen::time_bound(run).is_some()).then(|| format!("note: exit status 124 after {} ms, well under the run's {limit} s limit, is what the reproducer's own `timeout` returns when its bound ends the program: no time limit of the harness's was reached, and a hang is shown only by the harness's stacks at its own limit\n", out.duration_ms))
}

/// Sanitizer frames prove function-level reachability too: a frame of the
/// report that is the candidate's (its name in its file, or a line of its
/// range there, `outcome::on_stack`) shows that it ran, whatever the
/// coverage dump says. A function of the same name in another file (a
/// static each file defines) shows nothing of the candidate. It never
/// makes the dump's counters the project's
/// (`ReachabilitySignals::project_counters`).
pub fn ran_by_frames(target: &Target, obs: &Observed, reach: &mut ngnomes_core::domain::ReachabilitySignals) {
    if obs.signature.as_ref().is_some_and(|sig| outcome::on_stack(&sig.frames, &target.spot())) {
        reach.function_reached = true;
        reach.file_reached = true;
        reach.known = true;
    }
}

/// What is the project's in a run's output: the work dir, the reproducer's
/// own files (told apart later as the driver's), and the tree's source
/// files, which a build outside the tree names relative to its own
/// directory (`../../src/a.c`) and a top-level compile by their relative
/// path.
pub(crate) fn tree_markers<'a>(workdir: &'a str, target: &'a Target) -> Vec<&'a str> {
    let mut markers: Vec<&str> = vec![workdir, REPRO_DIR, target.file.as_str()];
    markers.extend(target.facts.files().iter().map(String::as_str));
    markers
}

/// Code's verdict on whether this observation reproduces the candidate.
/// `reach` is the run's coverage, used for the driver-assertion rule, the
/// coverage veto and the places only coverage can tie to the candidate.
///
/// A driver's run (`Place::Path`) matches when its signal is of the class
/// the candidate predicts and of its family (or the report its verdict
/// predicts, raised in the candidate's own function), a frame lies on the
/// candidate's path or in its file, and the report's own stacks place it
/// at the candidate (`placed_by_stacks`). Coverage that holds the
/// project's counters and says the candidate never ran refuses any run
/// first (`never_ran`).
pub fn judge(target: &Target, obs: &Observed, reach: &ngnomes_core::domain::ReachabilitySignals) -> (bool, String) {
    use ngnomes_core::domain::ExpectedSignal;
    let c = &target.candidate;
    if obs.outcome == ReproOutcome::NotReproduced {
        return (false, "no signal observed".into());
    }
    let Some(sig) = &obs.signature else { return (false, "no signature".into()) };
    if target.place == Place::Own {
        return judge_own(target, obs, sig);
    }
    if let Some(why) = never_ran(target, obs, sig, reach) {
        return (false, why);
    }
    if obs.outcome == ReproOutcome::HangTimeout {
        // Only a predicted hang is one. A reproducer that hammers a race
        // under a sanitizer and runs out of time has shown that it is
        // slow, and a patch could never make that go away.
        if c.expected_signal != ExpectedSignal::Hang {
            return (false, "the run exceeded its time limit, but this candidate does not predict a hang: running out of time proves nothing. Bound the reproducer's work so it finishes well inside the limit, do not redirect the target's output away, and let the sanitizer report the defect".into());
        }
        // A predicted hang is the candidate's only where the stacks taken
        // at the limit place it there (`hang::decide`).
        return match hang::decide(target, obs.stall.as_ref()) {
            Ok(how) => (true, format!("MATCH: {how}; submit_reproducer will be accepted for this exact build/run")),
            Err(why) => (false, why),
        };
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
    // A SEGV on the zero page is a pointer read as NULL (CWE-476), never a
    // use after free: AddressSanitizer reports a freed block's use as one,
    // predicted or not, as the own-place rule reads it. An access out of
    // bounds through a base that is NULL is still the spatial family's.
    if outcome::zero_page(sig, &obs.report) && c.family == CweFamily::Temporal {
        return (false, format!("{} {} on the zero page is a NULL dereference, not a use after free: a different defect (side observation)", sig.tool, sig.kind));
    }
    // A data race is placed by its two accesses, not by whoever called
    // them: a frame of the candidate's file far up one stack is a caller
    // both threads share, and the race under it may be any other code's.
    let accesses: Vec<Vec<String>> = if sig.tool == "tsan" && sig.kind.contains("race") { outcome::accesses_of(obs).into_iter().map(|s| s.into_iter().take(2).collect()).collect() } else { Vec::new() };
    if !accesses.is_empty() && !outcome::access_in(&accesses, &target.scope_functions, &target.file, target.facts.files()) {
        let racing: Vec<&str> = accesses.iter().filter_map(|a| a.first()).map(String::as_str).collect();
        return (false, format!("{} {} fits the prediction, but neither racing access ({}) is in {}, in its file or on its path: this race is between other code, not the predicted defect (side observation). Make the candidate's own unsynchronised access race", sig.tool, sig.kind, racing.join(" and "), target.function));
    }
    // The function a corrected verdict names is in the predicted place too.
    let corrected = target.ties.corrected.as_ref().is_some_and(|s| outcome::on_stack(&sig.frames, &s.spot(target.facts.files())));
    let in_place = outcome::frame_in(sig, &target.scope_functions) || outcome::frame_in_file(sig, &target.file, target.facts.files()) || corrected;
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
    let own = outcome::innermost_in(sig, &target.function, &target.file, target.range, target.facts.files());
    let accepted = "submit_reproducer will be accepted for this exact build/run";
    let placed = |what: String| match placed_by_stacks(target, obs, sig, reach) {
        Ok(None) => (true, format!("MATCH: {what}; {accepted}")),
        Ok(Some(tie)) => (true, format!("MATCH: {what}, {tie}; {accepted}")),
        Err(why) => (false, why),
    };
    match (in_place, family_ok, as_predicted) {
        (true, true, _) => placed(format!("{} {} with a frame in the predicted place", sig.tool, sig.kind)),
        (true, false, true) if own => placed(format!("{} {}, the report the verified claim predicts, raised in {}", sig.tool, sig.kind, target.function)),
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

/// Which of a report's stacks place it at the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stacks {
    /// The allocation stacks of its leak records.
    Leak,
    /// The two access stacks of a data race.
    Race,
    /// The use, release and allocation stacks of a use after free or a
    /// double free.
    Temporal,
    /// The report's own stack.
    Own,
}

impl Stacks {
    fn of(sig: &CrashSignature) -> Stacks {
        match (sig.tool.as_str(), sig.kind.as_str()) {
            ("lsan", _) => Stacks::Leak,
            ("tsan", kind) if kind.contains("race") => Stacks::Race,
            ("asan" | "tsan", "heap-use-after-free") | ("asan", "double-free") => Stacks::Temporal,
            _ => Stacks::Own,
        }
    }
}

/// Every stack a report gives: its own, the release and allocation stacks
/// of its block, and the allocation stack of each leak record.
fn every_stack<'a>(obs: &'a Observed, sig: &'a CrashSignature) -> Vec<&'a [String]> {
    [&sig.frames[..], &obs.released, &obs.allocated].into_iter().chain(obs.leaks.records.iter().map(|r| r.frames.as_slice())).collect()
}

/// Why a driver's run is refused whatever it raised: valid coverage
/// (`Target::coverage_valid`) says the candidate's function never ran. Not
/// where a frame of the candidate is on a stack of the report, which shows
/// it ran and the coverage wrong, nor where a frame of its file is while
/// the coverage says the file never ran: then the file's counters are not
/// the run's.
fn never_ran(target: &Target, obs: &Observed, sig: &CrashSignature, reach: &ngnomes_core::domain::ReachabilitySignals) -> Option<String> {
    if !target.coverage_valid(reach) || reach.function_reached {
        return None;
    }
    let stacks = every_stack(obs, sig);
    if target.places().iter().any(|p| stacks.iter().any(|s| outcome::on_stack(s, p))) {
        return None;
    }
    if !reach.file_reached && stacks.iter().any(|s| s.iter().any(|f| !outcome::is_driver_frame(f) && outcome::in_file(f, &target.file, target.facts.files()))) {
        return None;
    }
    let how = if reach.file_reached { "its file ran and the function did not" } else { "its file never ran" };
    Some(format!(
        "the run's coverage holds counters of the project's code and shows that {}() never ran ({how}), so the {} {} it raised is not the candidate's defect (side observation). Make the reproducer reach {}() and the defect in it",
        target.function, sig.tool, sig.kind, target.function
    ))
}

/// A function on `frames` that reads a member the candidate's code
/// writes, by the facts, and the member.
fn reader_on<'a>(target: &'a Target, frames: &[String]) -> Option<&'a Reader> {
    frames.iter().filter(|f| !outcome::is_driver_frame(f)).find_map(|f| target.ties.readers.iter().find(|r| outcome::frame_function(f) == r.function && outcome::in_file(f, &r.file, target.facts.files())))
}

/// The stack a use after free used the block on: AddressSanitizer's own
/// stack, ThreadSanitizer's first access.
fn use_stack(obs: &Observed, sig: &CrashSignature) -> Vec<String> {
    if sig.tool == "tsan" {
        if let Some(first) = outcome::accesses_of(obs).into_iter().next() {
            return first;
        }
    }
    sig.frames.clone()
}

/// A SEGV whose program counter is zero: a call through a null function
/// pointer, which faults fetching the instruction at address zero.
fn called_null(sig: &CrashSignature) -> bool {
    matches!(sig.tool.as_str(), "asan" | "signal")
        && sig.kind == "SEGV"
        && sig.headline.split("(pc ").nth(1).and_then(|r| r.split_whitespace().next()).and_then(|pc| pc.strip_prefix("0x")).is_some_and(|hex| !hex.is_empty() && hex.chars().all(|c| c == '0'))
}

/// How a driver's report, once the path rule placed it on the candidate's
/// path or in its file, is placed at the candidate by the stacks the report
/// itself gives. A driver is written for one claim, so what it raises is
/// that claim's only where the candidate's function, or the one a
/// corrected verdict names, is on those stacks, at any depth (the
/// own-place rule a fuzzing campaign is held to is stricter: a search aims
/// at no defect). Which stacks depends on the report:
///
/// - a leak, by the allocation stacks of its records: a direct record's
///   where one has a frame of the project's, otherwise every record's that
///   has one. LeakSanitizer names where a block was allocated and never
///   the code that dropped the last pointer to it, so a leak also counts
///   where valid coverage shows the candidate ran and none of its landmark
///   lines that call a release (`Ties::releases`, found by code) did, and
///   a record with a frame of the project's is direct. A landmark that
///   releases nothing says nothing of a release.
/// - a data race, by its two access stacks.
/// - a use after free or a double free, by its use, release and
///   allocation stacks. A use after free also counts where valid coverage
///   shows the candidate ran and a function on the use stack reads a
///   member, by the facts, that the candidate or a function it calls to
///   depth two writes: the pointer was left stale and used later.
/// - any other report, by its own stack, or by what ties it to the
///   candidate where the candidate cannot be on it: (a) the fault is in a
///   direct caller of the candidate, on a line the verifier quoted that
///   uses what the candidate returned; (b) a call through a null function
///   pointer, whose calling frame the frame-pointer unwinder drops, is
///   made under a line that calls the candidate; (c) an assertion raised
///   outside the tree, with no frame of the project on its stack, in a run
///   whose valid coverage shows the candidate's landmark lines ran; (d) a
///   null-pointer access, with valid coverage that the candidate ran, is on
///   a stack where a function reads a member the candidate or a function
///   it calls to depth two writes.
///
/// `Ok(None)`: the candidate's own frame is on them; `Ok(Some(tie))`:
/// what else ties them to it; `Err(why)`: they do not place it.
fn placed_by_stacks(target: &Target, obs: &Observed, sig: &CrashSignature, reach: &ngnomes_core::domain::ReachabilitySignals) -> std::result::Result<Option<String>, String> {
    let places = target.places();
    let at = |frames: &[String]| places.iter().any(|p| outcome::on_stack(frames, p));
    let (what, name) = (format!("{} {}", sig.tool, sig.kind), &target.function);
    let or = target.ties.corrected.as_ref().map(|c| format!(" (nor {}(), which the corrected verdict names)", c.function)).unwrap_or_default();
    let ran = target.coverage_valid(reach) && reach.function_reached;
    let member = |r: &Reader| format!("{}() on the stack reads {}, which {name}() or a function it calls writes", r.function, r.member);
    match Stacks::of(sig) {
        Stacks::Leak => {
            let leaks = &obs.leaks;
            if leaks.cut {
                return Err(format!("{what}: the report was cut, so its records cannot say whose blocks leaked"));
            }
            let files = target.tree_files();
            let project = |f: &String| !outcome::is_driver_frame(f) && outcome::frame_path(f).is_some_and(|p| outcome::tree_file(p, &files).is_some());
            let records: Vec<&outcome::LeakRecord> = leaks.records.iter().filter(|r| r.frames.iter().any(project)).collect();
            if records.is_empty() {
                return Err(format!("{what}: no leak record was allocated in the project's code, so the blocks are the driver's (side observation)"));
            }
            let direct: Vec<&&outcome::LeakRecord> = records.iter().filter(|r| r.direct).collect();
            let placed = if direct.is_empty() { records.iter().all(|r| at(&r.frames)) } else { direct.iter().any(|r| at(&r.frames)) };
            if placed {
                return Ok(None);
            }
            let releases = &target.ties.releases;
            if ran && !releases.is_empty() && releases.iter().all(|l| reach.lines_expected.contains(l) && !reach.lines_reached.contains(l)) && !direct.is_empty() {
                return Ok(Some(format!("placed by a reference dropped before its release: coverage shows {name}() ran and its release at line {} did not", releases.iter().map(u32::to_string).collect::<Vec<_>>().join(","))));
            }
            let which = if direct.is_empty() { "every leak record" } else { "a direct leak record" };
            Err(format!("{what}: {name}() is on the allocation stack of no record that places the leak ({which} must hold it){or}: those blocks were allocated elsewhere (side observation). Make the block {name}() is responsible for leak"))
        }
        Stacks::Race => {
            if at(&sig.frames) {
                return Ok(None);
            }
            Err(format!("{what} fits the prediction, but neither access's stack passes through {name}(){or}: the race is between code the candidate does not run (side observation). Make {name}()'s own unsynchronised access race"))
        }
        Stacks::Temporal => {
            if at(&sig.frames) || at(&obs.released) || at(&obs.allocated) {
                return Ok(None);
            }
            if sig.kind == "heap-use-after-free" && ran {
                if let Some(r) = reader_on(target, &use_stack(obs, sig)) {
                    return Ok(Some(format!("placed by a pointer left stale before the use: coverage shows {name}() ran, and {}", member(r))));
                }
            }
            Err(format!("{what} fits the prediction, but {name}(){or} is on none of its stacks, the use, the release or the allocation of the block: another use after free (side observation). Make the block's life go wrong in {name}()"))
        }
        Stacks::Own => {
            if at(&sig.frames) {
                return Ok(None);
            }
            let inner = outcome::innermost_project(&sig.frames);
            let lies_at = |lines: &[(String, u32)]| inner.and_then(outcome::frame_place).is_some_and(|(_, file, line)| lines.iter().any(|(f, l)| *l == line && outcome::same_file(f, file)));
            if lies_at(&target.ties.returned) {
                return Ok(Some(format!("placed by the value {name}() returned: the fault is in its caller, on a line the verifier quoted that uses that value")));
            }
            if called_null(sig) && lies_at(&target.ties.calls) {
                return Ok(Some(format!("placed by a call through a null function pointer: the unwinder drops the frame that made it, and the innermost frame is the call into {name}()")));
            }
            let outside = sig.tool == "assertion" && sig.frames.first().is_some_and(|f| !outcome::is_driver_frame(f) && outcome::frame_path(f).is_none_or(|p| outcome::tree_file(p, &target.tree_files()).is_none())) && sig.frames.iter().skip(1).all(|f| outcome::is_driver_frame(f));
            let landmarks_ran: Vec<String> = target.ties.landmarks.iter().filter(|l| reach.lines_reached.contains(l)).map(u32::to_string).collect();
            if outside && target.coverage_valid(reach) && !landmarks_ran.is_empty() {
                return Ok(Some(format!("placed by coverage: the assertion was raised outside the tree, in a run where {name}()'s landmark lines {} ran", landmarks_ran.join(","))));
            }
            if sig.tool == "ubsan" && sig.kind == "null-pointer" && ran {
                if let Some(r) = reader_on(target, &sig.frames) {
                    return Ok(Some(format!("placed by a member left NULL: coverage shows {name}() ran, and {}", member(r))));
                }
            }
            Err(format!(
                "{what} at {}, but {name}(){or} is not on the report's own stack: a driver's report counts only where the candidate's function is on it, faulting itself or in what it called (side observation). Make the defect happen in {name}()",
                inner.unwrap_or("?")
            ))
        }
    }
}

/// `judge` by the own-place rule, for an input a fuzzing campaign found:
/// the search aimed at no defect, so the first fault anywhere under the
/// entry is no evidence of this one. A hang, a leak and a fault the
/// harness raised never match; the signal class is checked as for any
/// run; the innermost frame in the project must be the candidate's, or a
/// function at most two calls below it on the same stack
/// (`outcome::at_candidate`). A use after release of the temporal family
/// may instead be placed by the stack that released the block, read the
/// same way (`outcome::released_at`): the stale pointer is used in a later
/// user the candidate need not call, and a release made too early is the
/// class's defect. Not where the harness asked for the release
/// (`release_asked`). The kind must be the family's own, with no family that
/// takes every kind, a SEGV on the zero page only for the pointer family,
/// the one a NULL dereference belongs to, and a stack exhausted by
/// recursion only for the resource family, whose one class a campaign is
/// offered (unbounded recursion, CWE-674) shows as nothing else. The
/// report the verified claim predicts counts whatever the family's kinds,
/// as in `judge`, where the candidate's own function is the innermost
/// frame.
fn judge_own(target: &Target, obs: &Observed, sig: &ngnomes_core::domain::CrashSignature) -> (bool, String) {
    let c = &target.candidate;
    let what = format!("{} {}", sig.tool, sig.kind);
    if obs.outcome == ReproOutcome::HangTimeout {
        return (false, "the run ran out of time: an input a fuzzing campaign found is replayed for a fault, and a hang shows no place".into());
    }
    if sig.tool == "lsan" {
        return (false, "a leak report: an input a fuzzing campaign found is replayed for a fault, and a leak is not one".into());
    }
    let at = outcome::at_candidate(sig, &target.spot());
    if let outcome::Innermost::Driver(frame) = &at {
        return (false, format!("{what} raised by the harness itself ({frame} is the innermost frame), not by the target"));
    }
    if !outcome::signal_class_matches(c.expected_signal, c.family, obs) {
        return (false, format!("observed {:?} ({what}) but the candidate predicts {} — a different signal class; this is NOT a reproduction of this candidate", obs.outcome, crate::prompts::signal_text(c.expected_signal)));
    }
    let Some(frame) = at.frame().map(str::to_string) else {
        return (false, format!("{what} carries no frame in the project's code, so its place cannot be checked"));
    };
    let release = c.family == CweFamily::Temporal && sig.tool == "asan" && sig.kind == "heap-use-after-free";
    let by_release = if release && !at.at_candidate() { Some(outcome::released_at(obs, &target.spot())).filter(outcome::Innermost::at_candidate) } else { None };
    let asked = by_release.as_ref().and_then(|_| release_asked(target, obs, sig));
    let released = by_release.filter(|_| asked.is_none());
    // The use the record matched by its release stack, faulting there
    // again: the defect still fires, wherever its block went back now.
    let again = release && asked.is_none() && released.is_none() && !at.at_candidate() && target.record_use.as_deref().is_some_and(|f| at.frame().is_some_and(|fr| outcome::frame_function(fr) == f));
    if !at.at_candidate() && released.is_none() && !again {
        let freed = match &asked {
            Some(why) => format!(", and {why}"),
            None if release => format!(", and the block was not released by {}() or at most two calls below it: the fault is elsewhere", target.function),
            None => ": the fault is elsewhere".to_string(),
        };
        return (false, format!("{what} at {frame}, which is not {}() or a function at most two calls below it on the stack{freed}", target.function));
    }
    let zero_page = outcome::zero_page(sig, &obs.report) && c.family != CweFamily::Pointer;
    // AddressSanitizer's stack-overflow is the stack exhausted by
    // recursion (CWE-674), not a write past a buffer on it; and that is
    // the one kind the resource family's recursion shows as.
    let exhausted = sig.kind == "stack-overflow";
    // The report the verified claim predicts counts whatever the family's
    // kinds, as it does for any run, where the candidate's own function
    // raises it: innermost, not in a function below it. A NULL dereference
    // is still no defect but a pointer's.
    let as_predicted = c.family != CweFamily::Logic && matches!(at, outcome::Innermost::Candidate(_)) && c.verification.as_ref().and_then(Verification::predicts).is_some_and(|k| k.is(sig));
    let kind_ok = as_predicted
        || match c.family {
            CweFamily::Input => false,
            CweFamily::Resource => exhausted,
            family => !exhausted && outcome::family_matches(family, obs),
        };
    if zero_page || !kind_ok {
        let why = if zero_page {
            format!("a SEGV on the zero page is a NULL dereference, not a {} defect", c.family.as_str())
        } else if exhausted {
            format!("a stack overflow is the stack exhausted by unbounded recursion (the resource family's CWE-674), not a {} defect", c.family.as_str())
        } else if c.family == CweFamily::Resource {
            "unbounded recursion (CWE-674) shows as the stack exhausted, and this is another kind".to_string()
        } else {
            format!("that kind does not fit the {} family of this candidate", c.family.as_str())
        };
        return (false, format!("{what} at the candidate's place ({frame}), but {why} — a different defect at the same spot"));
    }
    let place = match (&at, &released) {
        (_, Some(outcome::Innermost::Below { frame: by, at: under })) => format!("in {frame}, of a block released in {by}, below {under}"),
        (_, Some(by)) => format!("in {frame}, of a block released in {}", by.frame().unwrap_or("?")),
        _ if again => format!("in {frame}, the use the record matched, of a block now released elsewhere"),
        (outcome::Innermost::Below { at, .. }, None) => format!("in {frame}, below {at}"),
        _ => format!("at {frame}"),
    };
    let predicted = if as_predicted { ", the report the verified claim predicts," } else { "" };
    (true, format!("MATCH: {what}{predicted} {place}, the candidate's own place; submit_reproducer will be accepted for this exact build/run"))
}

/// Why the stack that released a block may not place a use of it: the
/// harness asked for the release. Placed by it, a use after release is
/// the candidate's only where the stack shows the call of the harness's
/// it ran under, and that call was not to a function whose role is to
/// release what it is given (a deallocator by the facts), unless the use
/// ran inside the same call: a harness that closes a handle through the
/// interface and then uses it has made the use itself. Both stacks are
/// read to the depth the rule was made for (`OWN_FRAMES`).
pub(crate) fn release_asked(target: &Target, obs: &Observed, sig: &ngnomes_core::domain::CrashSignature) -> Option<String> {
    let kept = |frames: &[String]| frames.len().min(OWN_FRAMES);
    let (released, used) = (&obs.released[..kept(&obs.released)], &sig.frames[..kept(&sig.frames)]);
    let Some((call, entry)) = outcome::harness_call(released) else {
        return Some("the stack that released the block does not show the harness's call it ran under, so whether the harness asked for the release cannot be told".into());
    };
    (target.facts.deallocates(entry) && !used.iter().any(|f| f == call)).then(|| format!("the block was released when the harness called {entry}(), which releases what it is given, and used after that call returned: the harness made that use itself"))
}

/// The in-tree frames of a stack the own-place rule reads for the
/// harness's call a release and a use ran under: the depth the report's
/// parse kept when the rule was made. A stack is now read whole for every
/// other rule; read so here, a harness frame further out than the rule
/// ever looked would answer who asked for a release it could not tell,
/// and would let a campaign's input match where the rule refused it.
pub const OWN_FRAMES: usize = 8;

/// The first misaligned access a run went past that matches the
/// candidate, with code's verdict on it: one may be the defect itself,
/// when the run went on to end on another report.
pub fn judge_went_past(target: &Target, obs: &Observed, reach: &ngnomes_core::domain::ReachabilitySignals) -> Option<(usize, String)> {
    (0..obs.recovered.len()).find_map(|k| match judge(target, &outcome::went_past(obs, k), reach) {
        (true, why) => Some((k, why)),
        (false, _) => None,
    })
}

/// The peer's place holds its program, its specification (the second
/// listener's address, which a reproducer must not learn) and its log.
/// Returns the name a text gives it.
pub fn peer_private(text: &str) -> Option<&'static str> {
    let drawn = peer::PLACE_PREFIX.rsplit('/').next().unwrap_or(peer::PLACE_PREFIX);
    text.contains(drawn).then_some(drawn)
}

/// Where each run's sanitizer log is drawn (`execute_run`).
pub const RUNTIME_LOG_PREFIX: &str = "/tmp/.ngnomes-runtime-";

/// Where the kernel lists the container's sockets, the loopback peer's
/// listeners among them, the second's too, whose address no reproducer is
/// told. A reproducer's file or command that names them is refused, which
/// keeps that line visible; a name put together at run time passes, and
/// the credential observation holds only against a reproducer that does
/// not point the target there itself (a known limit). Returns the name.
pub fn socket_tables(text: &str) -> Option<&'static str> {
    // `/proc/net`, and a process's view of it, whatever names the process:
    // `/proc/self/net`, `/proc/1/net`, `/proc/%d/net`, `/proc/$p/net`.
    let mut rest = text;
    while let Some(i) = rest.find("/proc/") {
        let after = &rest[i + "/proc/".len()..];
        if after.starts_with("net") {
            return Some("/proc/net");
        }
        if let Some(slash) = after.find('/').filter(|k| *k > 0 && !after[..*k].contains(char::is_whitespace)) {
            if after[slash + 1..].starts_with("net") {
                return Some("/proc/<process>/net");
            }
        }
        rest = after;
    }
    None
}

/// What a reproducer's file or command may not name: the harness's own
/// files and settings, which hold what a reproducer must not learn (the
/// peer's second listener) or the evidence code decides a run by (the
/// debuggers' scripts and records, the sanitizers' log), by the names
/// their directories are drawn under and the settings that carry them.
/// Returns the name.
pub fn harness_private(text: &str) -> Option<&'static str> {
    let drawn = |prefix: &'static str| prefix.rsplit('/').next().unwrap_or(prefix);
    peer_private(text).or_else(|| [drawn(hang::SITE_PREFIX), drawn(observe::SITE_PREFIX), drawn(RUNTIME_LOG_PREFIX), "NGNOMES_HANG_", "NGNOMES_OBS_"].into_iter().find(|p| text.contains(p))).or_else(|| socket_tables(text))
}

/// Why a reproducer's file or command that names `private` is refused.
pub fn harness_private_refused(private: &str) -> String {
    format!("refused: `{private}` names the harness's own files or settings (its loopback peer's, its debuggers', its sanitizers' log) or the kernel's socket tables where its peer's listeners show, which a reproducer neither reads nor writes; the reproducer is given $NGNOMES_PEER and may read $NGNOMES_PEER_RECORD")
}

/// Why a build/run pair is refused, if it is.
pub(crate) fn refused(settings: &RunSettings, build: &str, run: &str) -> Option<String> {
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
    if let Some(private) = harness_private(&format!("{build}\n{run}")) {
        return Some(harness_private_refused(private));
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
        if screen::renames_files(&flag) {
            return Some(format!("refused: `{flag}` renames the files the debugging information names, and a run's report is placed by them: a reproducer's code is reported where it is"));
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
/// each file alone does not see: the run, or a script of the reproducer's
/// it runs, hands the output of a program it starts to another command
/// (`screen::output_taken`), a source includes one screened as data
/// (`unscreened_include`), a command hands one to the linker, which reads
/// a text file as a script of its own, or a script chooses the
/// sanitizer's checks.
pub(crate) fn files_refused(settings: &RunSettings, build: &str, run: &str, files: &[(String, String)]) -> Option<String> {
    if let Some(how) = screen::output_taken(build, run, files) {
        return Some(format!("refused: {how}: {}", screen::OUTPUT_OWN));
    }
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
pub(crate) fn record_run(state: &SharedState, record: RunRecord, obs: Option<Observed>, files: Vec<(String, String)>) {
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
pub(crate) fn current_files(state: &SharedState) -> Vec<(String, String)> {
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
                "run":{"type":"string","description":"shell to execute, e.g. .ngnomes-repro/repro or sh .ngnomes-repro/run.sh. The harness reads the program's output whole, as it wrote it: hand it to no other command (no pipe, `$(…)`, `tee`, or a file another command reads); input piped into the program is fine"},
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
        let (iteration, campaign) = {
            let st = self.state.lock().unwrap();
            (st.iteration, st.campaign_named(&build, &run))
        };
        // A campaign's input runs only as code's replay of it: through the
        // harness that found it and code's main, as the record and the
        // advisory say it was.
        if let Some(k) = campaign {
            if let Some(why) = self.state.lock().unwrap().not_a_replay(k, &build, &run) {
                return Ok(ToolResult::error(why));
            }
        }
        let files = current_files(&self.state);
        // Code's replay of what a campaign found is the campaign's, whoever starts it.
        let target = match campaign {
            Some(_) => Arc::new(self.target.own()),
            None => Arc::clone(&self.target),
        };
        let (mut record, obs, mut report) = execute_run(self.sandbox.as_ref(), &target, &self.settings, &self.evidence, iteration, &build, &run, repeat, None, script.as_ref()).await?;
        if let Some(k) = campaign {
            record.campaign = Some(k);
            report = format!("This run replays an input fuzzing campaign {} found: it is judged by the own-place rule, and nothing else it shows is recorded as a candidate.\n{report}", k + 1);
        }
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
            let base = text("base");
            WatchedObject::Block { allocator, size, cursor: text("cursor"), base: (!base.is_empty()).then_some(base) }
        }
        _ => return Err("name the object once: either `field` (a struct member) or `allocator` with `size` and `cursor` (a block the project's arena allocator returns)".into()),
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
`write_outside_object` (spatial, integer, arithmetic): a write that stays inside memory the process owns, past a struct member into the next member or past a block handed out by the project's own pool or arena allocator. The run is repeated under a debugger with a write watchpoint on the first byte(s) next to the object you name, while the function `at` runs. The write must come from the project's code under `at`, must not be the neighbouring member's own writer or the allocator's bookkeeping, and `control_run` (the same program on an input that fits) must reach the same watch without it. A block of the project's arena needs the arena's `cursor`, its fill mark as it reads in `at` (a pointer to the first free byte, or an offset from `base`, the arena's start): only bytes no object holds are watched, the free space at the cursor and a block's own padding, so a write into another block the arena handed out is not seen, and a write counts only once a block the allocator hands out while `at` runs lies where its call moved the cursor, and only while the activation of `at` that took the block runs; the arena must exist when `at` is entered. \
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
                "cursor":{"type":"string","description":"write_outside_object with `allocator`: the arena's fill mark as it reads in `at` at its entry, the variable every hand-out of the arena moves: a pointer to the first free byte (`pool->next`) or an offset from the arena's start (`used`, with `base`)"},
                "base":{"type":"string","description":"with an offset `cursor`: the arena's start as it reads in `at` (`arena`, `pool->data`)"},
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
        if self.state.lock().unwrap().campaign_named(&build, &format!("{run}\n{control_run}")).is_some() {
            return Ok(ToolResult::error("this runs an input a fuzzing campaign found, which is replayed for a sanitizer's fault only: run_reproducer runs it, judged by the own-place rule; no state is observed in it"));
        }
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
        let plan = observe::Plan { prediction, control_run, window: None, window_gone: None };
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
    /// `fuzz_reproducer` is offered, and can run a harness this lists.
    pub fuzz: bool,
}

#[async_trait]
impl Tool for TestExamples {
    fn spec(&self) -> ToolSpec {
        let description = if self.fuzz {
            "How the project's own tests, example programs and fuzz harnesses (fuzz_reproducer can run one as `harness_file`) call the named API: source of up to three entry functions (main/test/harness) that call it. Entry information only."
        } else {
            "How the project's own tests, example programs and fuzz harnesses call the named API: source of up to three entry functions (main/test/harness) that call it. Entry information only."
        };
        ToolSpec { name: "test_examples".into(), description: description.into(), parameters: json!({"type":"object","properties":{"api":{"type":"string"}},"required":["api"]}) }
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
        Arc::new(Target { candidate: candidate(), file: "inflate.c".into(), function: "inflate".into(), range: (600, 1300), landmark_lines: vec![650], scope_functions: vec!["inflate".into(), "uncompress".into()], place: Place::Path, record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() })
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

    /// Two stops of one thread running in `frame` under the driver's
    /// `main`, the call into it followed from the first and, with
    /// `returned`, returning before the second.
    fn running_in(frame: &str, returned: bool) -> hang::Stall {
        let function = frame.split(' ').next().unwrap_or("").to_string();
        // The driver's frame where it was at both stops: the call it made is the one followed.
        let main = Some((0x7ffd_0000_1000, 0x5555_0000_1234));
        let at = |cpu| hang::Thread { lwp: 7, frames: vec![frame.to_string(), "main .ngnomes-repro/repro.c:3".to_string()], inner: vec![], cpu: Some(cpu), syscall: Some(-1), places: vec![Some((0x7ffd_0000_0f00, 0x5555_0000_2000)), main], blind: None, cut: false, cut_by: String::new() };
        let call = hang::Call { lwp: 7, function, caller: "main .ngnomes-repro/repro.c:3".into(), at: main, via: String::new(), inline: false };
        hang::Stall { samples: vec![hang::Sample { threads: vec![at(100)], unread: 0 }, hang::Sample { threads: vec![at(200)], unread: 0 }], armed: vec![call.clone()], returned: if returned { vec![call] } else { vec![] }, gap_secs: 2, ..Default::default() }
    }

    /// The record the sampler's script writes of a run it stopped at the
    /// limit: one thread running in `function` of `file` under `main`.
    fn hang_record(function: &str, file: &str, returned: bool) -> String {
        // Each frame where it is: the driver's `main` where it was at both stops.
        let frames = format!(r#"[{{"function": "{function}", "file": "/work/{file}", "line": 700, "sp": 140737488347000, "pc": 93824992235000}}, {{"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3, "sp": 140737488347136, "pc": 93824992236000}}]"#);
        let call = format!(r#"{{"lwp": 7, "function": "{function}", "file": "/work/{file}", "caller": {{"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3, "sp": 140737488347136, "pc": 93824992236000}}}}"#);
        let thread = |cpu: u32| format!(r#"{{"lwp": 7, "cpu": {cpu}, "syscall": -1, "frames": {frames}}}"#);
        // The timer's times for the tests' limit of 10 s: 8 s, then 2 s later.
        format!(r#"{{"pid": 7, "samples": [{{"threads": [{}], "at": 8010}}, {{"threads": [{}], "at": 10020}}], "sent": [8002, 10003], "armed": [{call}], "returned": [{}], "end": {{"stopped": true}}, "errors": []}}"#, thread(100), thread(200), if returned { call.as_str() } else { "" })
    }

    /// The driver's sources are read by one command, every file of the C
    /// family by its name: a function of an `.inc` a source includes counts,
    /// and so does one of an Objective-C++ source, read as C++. Past the
    /// files or the bytes the harness reads, the reading says it was not
    /// whole: it is whole only to its end line, which the command writes
    /// inside the bytes it keeps, so a source of stray bytes, whose text is
    /// longer than its bytes, read whole is whole.
    #[test]
    fn the_drivers_sources_are_read_whole_or_said_not_to_be() {
        let (mark, end) = (DRIVER_MARK, DRIVER_END);
        let text = format!("{mark}.ngnomes-repro/a.c\nint main(void) {{ return helper(); }}\n{mark}.ngnomes-repro/work.inc\nstatic void *worker(void *a) {{ return a; }}\n{mark}.ngnomes-repro/k.mm\nvoid objc_cb(void) {{}}\n{mark}.ngnomes-repro/notes.txt\nvoid not_code(void) {{}}\n{end}");
        let code = driver_sources(&text);
        assert!(code.defines("main") && code.defines("worker") && code.defines("objc_cb") && !code.defines("not_code") && code.unread().is_none(), "{code:?}");
        let many: String = (0..=DRIVER_FILES).map(|i| format!("{mark}.ngnomes-repro/f{i}.c\nvoid f{i}(void) {{}}\n")).collect::<String>() + end;
        assert!(driver_sources(&many).unread().is_some_and(|u| u.contains("more than the 1024 sources")));
        // Cut short by the command's bound: no end line.
        let big = format!("{mark}.ngnomes-repro/big.c\nvoid big(void) {{}}\n{}", "x".repeat(DRIVER_BYTES));
        let read = driver_sources(&big);
        assert!(read.defines("big") && read.unread().is_some_and(|u| u.contains("not read whole") && u.contains("32 MiB")), "{read:?}");
        // Eleven MiB of stray bytes, each read as a replacement character of
        // three: past 32 MiB of text, and whole.
        let stray = format!("{mark}.ngnomes-repro/blob.inc\n{}\n{mark}.ngnomes-repro/cb.c\nvoid wait_cb(void) {{}}\n{end}", "\u{FFFD}".repeat(11 << 20));
        assert!(stray.len() > DRIVER_BYTES);
        let read = driver_sources(&stray);
        assert!(read.defines("wait_cb") && read.unread().is_none(), "{:?}", read.unread());
    }

    /// The sampler's record is its own only under the seal the site's token
    /// gives it and where it agrees with the run: a record without the seal
    /// (one the program wrote) places nothing, whatever the run's status,
    /// and neither does one the run's status or the timer's pid contradicts,
    /// one where the container has no debugger that can run the timer, or
    /// one whose first stop was sent late; a start script that never reached
    /// the program, a program the sampler ended itself, a program that
    /// raised a trap the debugger kept, and a debugger whose end no record
    /// of its own explains, leave the run unfinished.
    /// Each execution of a run has a site of its own, written before it,
    /// once what the reproducer left running is ended, and removed after
    /// it; an execution whose leftover processes could not all be ended is
    /// not sampled.
    #[tokio::test]
    async fn only_the_samplers_own_record_places_a_hang() {
        let hang = Target { candidate: VulnerabilityCandidate { expected_signal: ExpectedSignal::Hang, family: CweFamily::Resource, ..candidate() }, ..(*target()).clone() };
        let sampler = "/hang.py --args";
        let run = |sb: Arc<ScriptedSandbox>, n: u32| {
            let hang = hang.clone();
            async move {
                let (ev, _) = evidence();
                let (record, obs, text) = execute_run(sb.as_ref(), &hang, &settings(), &ev, 0, "", ".ngnomes-repro/repro", Some(n), None, None).await.unwrap();
                (record, obs.unwrap(), text)
            }
        };
        let spinning = hang_record("inflate", "inflate.c", false);
        // A record of a stop the program wrote, without the token, in a run that ended as a stop ends.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 124, "").on_duration(sampler, 10_500).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout(hang::READ_RECORD, hang::read_output(Some(7), None, "", Some(&spinning)));
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && obs.outcome != ReproOutcome::HangTimeout && !text.contains("MATCH"), "{text}");
        assert!(!text.contains("run under the harness's debugger"), "a record not the sampler's own says nothing of the debugger: {text}");
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_timeout(sampler).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout(hang::READ_RECORD, hang::read_output(Some(7), None, "", Some(&spinning)));
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && obs.stall.as_ref().is_some_and(|s| s.unsampled.as_deref().is_some_and(|w| w.contains("is not its own") && w.contains("seal"))), "{text}");
        // A record that is not the sampler's, from a debugger that died of a
        // fault (139) or was aborted (134): the status is the debugger's,
        // not the program's crash, and the execution showed nothing.
        for status in [139, 134] {
            let sb = Arc::new(ScriptedSandbox::new());
            sb.on(sampler, status, "").on_stdout("gcov", "NO_GCDA");
            sb.on_stdout(hang::READ_RECORD, hang::read_output(Some(7), None, "", Some(&spinning)));
            let (record, obs, text) = run(Arc::clone(&sb), 1).await;
            assert!(obs.outcome == ReproOutcome::NotReproduced && record.unfinished.as_deref().is_some_and(|u| u.contains("is not its own")), "{status}: {:?} {:?} {text}", obs.outcome, record.unfinished);
        }
        // A program that raised SIGTRAP, where the sampler stopped following
        // it (as the script writes it: the trap counted, no end, status 125):
        // neither its stacks nor its end are the run's.
        let trapped = r#"{"pid": 7, "samples": [], "sent": [], "armed": [], "returned": [], "end": null, "started": true, "errors": [], "traps": 1}"#.to_string();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 125, "").on_duration(sampler, 900).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&trapped)));
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && record.unfinished.as_deref().is_some_and(|u| u.contains("raised SIGTRAP") && u.contains("stops following it there")), "{:?} {text}", record.unfinished);
        assert!(obs.outcome != ReproOutcome::HangTimeout && obs.stall.as_ref().is_none_or(|s| s.samples.is_empty()), "no stack of such a run places anything: {text}");
        // A SIGSTOP the timer did not send stopped the program (as the script
        // writes it: counted, no end, status 125): without the debugger it
        // would have been held there, and the execution showed nothing.
        let held = r#"{"pid": 7, "samples": [], "sent": [], "armed": [], "returned": [], "end": null, "started": true, "errors": [], "held": 1}"#.to_string();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 125, "").on_duration(sampler, 900).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&held)));
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && obs.outcome != ReproOutcome::HangTimeout && record.unfinished.as_deref().is_some_and(|u| u.contains("SIGSTOP the harness's timer did not send")), "{:?} {text}", record.unfinished);
        // So did a stop of job control it neither catches nor ignores.
        let stopped = r#"{"pid": 7, "samples": [], "sent": [], "armed": [], "returned": [], "end": null, "started": true, "errors": [], "held": 1, "held_by": "SIGTSTP"}"#.to_string();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 125, "").on_duration(sampler, 900).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&stopped)));
        let (record, _, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && record.unfinished.as_deref().is_some_and(|u| u.contains("received SIGTSTP, a stop of job control it neither catches nor ignores")), "{:?} {text}", record.unfinished);
        // A debugger whose Python runs no thread while the program runs:
        // the program ran as it is, and the site says why.
        let plain = spinning.clone();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_timeout(sampler).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), Some(hang::NO_TIMER), "", Some(&plain)));
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && obs.stall.as_ref().is_some_and(|s| s.unsampled.as_deref() == Some(hang::NO_TIMER)), "{text}");
        // The script's own record, where the container has no debugger: the
        // program ran as it is, and nothing could have written that record.
        let plain = spinning.clone();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_timeout(sampler).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), Some(hang::NO_DEBUGGER), "", Some(&plain)));
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && obs.stall.as_ref().is_some_and(|s| s.unsampled.as_deref() == Some(hang::NO_DEBUGGER)), "{text}");
        // A timer held back (its debugger paused) sent its first stop late:
        // the stacks say nothing of what the program did when it was due.
        let early = spinning.replace("\"sent\": [8002, 10003]", "\"sent\": [9400, 10003]");
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 124, "").on_duration(sampler, 10_500).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&early)));
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && obs.stall.as_ref().is_some_and(|s| s.unsampled.as_deref().is_some_and(|w| w.contains("not at the timer's times") && w.contains("9.4 s") && w.contains("held back"))), "{text}");
        // The sampler ended the program itself (its own stops ran out, or
        // the debugger failed): the execution showed nothing either way. The
        // script's kill is reported by gdb as an exit with no status, and a
        // script that disconnected its exit handler first leaves no end.
        for end in [r#"{"exit": null}"#, "null"] {
            let sb = Arc::new(ScriptedSandbox::new());
            sb.on(sampler, 125, "").on_stdout("gcov", "NO_GCDA");
            let rec = format!(r#"{{"pid": 7, "samples": [], "end": {end}, "started": true, "errors": ["sampler: the stops ran out"]}}"#);
            sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&rec)));
            let (record, obs, _) = run(Arc::clone(&sb), 1).await;
            assert!(obs.outcome == ReproOutcome::NotReproduced && record.unfinished.as_deref().is_some_and(|u| u.contains("the sampler ended the program") && u.contains("the stops ran out")), "{end}: {:?}", record.unfinished);
        }
        // One stop, then the sampler gave up: the execution showed nothing either way.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 125, "").on_duration(sampler, 10_500).on_stdout("gcov", "NO_GCDA");
        let one = r#"{"pid": 7, "samples": [{"threads": [], "at": 8010}], "sent": [8002], "end": {"exit": null}, "started": true, "errors": ["sampler: the debugger failed"]}"#;
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(one)));
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && obs.outcome == ReproOutcome::NotReproduced && record.unfinished.as_deref().is_some_and(|u| u.contains("with 1 of the timer's two stacks taken") && u.contains("the debugger failed")), "{:?} {text}", record.unfinished);
        // The debugger had the program and ended without its record (a
        // SIGTERM makes gdb quit 0; a fault signal of its own, or one the
        // program sent it, ends it 128 and more): the run's status is the
        // debugger's, not the program's, and the execution showed nothing.
        for status in [0, 139, 134] {
            let sb = Arc::new(ScriptedSandbox::new());
            sb.on(sampler, status, "").on_stdout("gcov", "NO_GCDA");
            sb.on_stdout_fn(hang::READ_RECORD, |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", None));
            let (record, obs, _) = run(Arc::clone(&sb), 1).await;
            assert!(obs.outcome == ReproOutcome::NotReproduced && record.unfinished.as_deref().is_some_and(|u| u.contains("ended without writing its record")), "{status}: {:?} {:?}", obs.outcome, record.unfinished);
        }
        // The start script could not execute the program: said as such.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 127, "").on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "start.sh: exec: .ngnomes-repro/repro: not found", Some(r#"{"pid": 7, "samples": [], "end": {"exit": 127}, "started": false}"#)));
        let (record, _, _) = run(Arc::clone(&sb), 1).await;
        assert!(record.unfinished.as_deref().is_some_and(|u| u.contains("could not execute the run's program (status 127") && u.contains("not found")), "{:?}", record.unfinished);
        // The script's own record, from a run whose status or pid it does not give.
        let killed = spinning.clone();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 137, "").on_duration(sampler, 10_500).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&killed)));
        let (record, _, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && !text.contains("MATCH"), "{text}");
        let other = spinning.clone();
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 124, "").on_duration(sampler, 10_500).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(8), None, "", Some(&other)));
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!record.matched_expected && obs.outcome != ReproOutcome::HangTimeout, "a stop that is not the sampler's is no timeout: {text}");
        // And with no report of its own, the execution showed nothing either way, and says why.
        assert!(record.unfinished.as_deref().is_some_and(|u| u.contains("is not its own") && u.contains("not the one the timer was given")), "{:?}", record.unfinished);
        // The start script never reached the program: the execution showed nothing of it.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 2, "").on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "sh: 0: cannot open start.sh", Some(r#"{"pid": 7, "samples": [], "end": {"exit": 2}, "started": false}"#)));
        let (record, _, _) = run(Arc::clone(&sb), 1).await;
        assert!(record.unfinished.as_deref().is_some_and(|u| u.contains("never became another than the sampler's start script") && u.contains("cannot open start.sh")), "{:?}", record.unfinished);
        // A debugger that never gave the timer a pid: the site's own reason is kept, and the execution showed nothing.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_timeout(sampler).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout(hang::READ_RECORD, hang::read_output(None, Some("the debugger could not start the program: Python Exception"), "", Some(r#"{"pid": 0, "started": false}"#)));
        let (record, obs, _) = run(Arc::clone(&sb), 1).await;
        assert_eq!(obs.stall.and_then(|s| s.unsampled).as_deref(), Some("the debugger could not start the program: Python Exception"));
        assert!(record.unfinished.as_deref().is_some_and(|u| u.contains("could not start the program") && u.contains("showed nothing")), "{:?}", record.unfinished);
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 0, "").on_stdout("gcov", "NO_GCDA");
        sb.on_stdout(hang::READ_RECORD, hang::read_output(None, Some("the debugger could not start the program: ptrace: Operation not permitted"), "", None));
        let (record, obs, _) = run(Arc::clone(&sb), 1).await;
        assert!(obs.outcome == ReproOutcome::NotReproduced && record.unfinished.is_some(), "an execution with no program is never read as silence: {:?}", record.unfinished);
        // Two executions, two sites: each written just before its execution,
        // once what the reproducer left running is ended, and removed after it.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 0, "").on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(r#"{"pid": 7, "samples": [], "end": {"exit": 0}, "started": true}"#)));
        let _ = run(Arc::clone(&sb), 2).await;
        let cmds = sb.commands();
        let ended = sb.ended();
        assert_eq!(ended.len(), 2, "{ended:?}");
        let runs: Vec<usize> = cmds.iter().enumerate().filter(|(_, c)| c.contains(sampler)).map(|(i, _)| i).collect();
        let sites: Vec<String> = runs.iter().map(|&i| cmds[i].split(" -x ").nth(1).and_then(|r| r.split("/hang.py").next()).unwrap().to_string()).collect();
        assert!(runs.len() == 2 && sites[0] != sites[1], "{sites:?}");
        for (k, site) in sites.iter().enumerate() {
            let written = cmds.iter().position(|c| c.contains(&format!("cat > '{site}/hang.py'"))).unwrap();
            let token = cmds.iter().position(|c| c.contains(&format!("cat > '{site}/token'"))).unwrap();
            let removed = cmds.iter().position(|c| *c == format!("rm -rf -- '{site}'")).unwrap();
            assert!(written < runs[k] && token < runs[k] && runs[k] < removed && (k == 0 || (written > runs[k - 1] && token > runs[k - 1])), "{k}: written {written}, token {token}, run {}, removed {removed}", runs[k]);
            // Nothing of the reproducer's ran between the step that ended what it left and the token.
            assert!(ended[k] <= written && (k == 0 || ended[k] > runs[k - 1]), "{k}: ended before command {}, written {written}", ended[k]);
            assert!(cmds[ended[k]..token].iter().all(|c| !c.contains(".ngnomes-repro/repro")), "{:?}", &cmds[ended[k]..token]);
        }
        // Where what the reproducer left could not all be ended, no token is written and the execution is not sampled.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.end_answers([Err("1 process(es) outlived the step".to_string())]);
        sb.on_timeout(".ngnomes-repro/repro").on_stdout("gcov", "NO_GCDA");
        let (record, obs, text) = run(Arc::clone(&sb), 1).await;
        assert!(!sb.commands().iter().any(|c| c.contains("/token'")), "{:?}", sb.commands());
        assert!(!record.matched_expected && obs.stall.as_ref().is_some_and(|s| s.unsampled.as_deref().is_some_and(|w| w.contains("could not all be ended") && w.contains("outlived"))), "{text}");
        assert!(!text.contains("run under the harness's debugger"), "{text}");
        // A run that is not sampled ends nothing.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_stdout("gcov", "NO_GCDA");
        let (ev, _) = evidence();
        execute_run(sb.as_ref(), &target(), &settings(), &ev, 0, "", ".ngnomes-repro/repro", Some(2), None, None).await.unwrap();
        assert!(sb.ended().is_empty());
    }

    /// A timeout is a hang only where one is predicted, and only where the
    /// stacks taken at the limit place it at the candidate: a timeout with
    /// no stack is never accepted unplaced.
    #[test]
    fn running_out_of_time_is_a_hang_only_where_one_is_predicted_and_placed() {
        let bare = outcome::parse(&ngnomes_sandbox::CommandOutput { command: "./r".into(), exit_code: None, timed_out: true, refused: false, stdout: String::new(), stderr: String::new(), duration_ms: 10_000 }, &["/work"]);
        assert_eq!(bare.outcome, ReproOutcome::HangTimeout);
        let placed = outcome::Observed { stall: Some(running_in("inflate inflate.c:700", false)), ..bare.clone() };
        let reach = ngnomes_core::domain::ReachabilitySignals::default();
        let with = |family: CweFamily, expected: ExpectedSignal, obs: &Observed| {
            let mut t = (*target()).clone();
            t.candidate.family = family;
            t.candidate.expected_signal = expected;
            judge(&t, obs, &reach)
        };
        let (ok, why) = with(CweFamily::Resource, ExpectedSignal::Hang, &placed);
        assert!(ok && why.starts_with("MATCH: a hang placed by the stacks taken at the time limit"), "{why}");
        let (ok, why) = with(CweFamily::Resource, ExpectedSignal::Hang, &bare);
        assert!(!ok && why.contains("no stack could be taken there (the run was not stopped under the debugger at its limit)") && why.contains("never accepted unplaced"), "{why}");
        let looped = outcome::Observed { stall: Some(running_in("inflate inflate.c:700", true)), ..bare.clone() };
        assert!(with(CweFamily::Resource, ExpectedSignal::Hang, &looped).1.contains("the driver loops"));
        // A race hunted with a stress loop that is merely slow under the sanitizer.
        for expected in [ExpectedSignal::Tsan, ExpectedSignal::Asan] {
            let (ok, why) = with(CweFamily::Concurrency, expected, &placed);
            assert!(!ok && why.contains("does not predict a hang") && why.contains("Bound the reproducer's work"), "{why}");
        }
    }

    /// A run of a candidate that predicts a hang runs under the sampler:
    /// what it took at the limit places the hang, a driver's loop around a
    /// call that returns does not, and a program that ends first is read as
    /// any run. A run the debugger cannot start, one that waited on a build
    /// or bounded itself, and one in a container with no debugger say why.
    #[tokio::test]
    async fn a_hang_is_placed_by_the_stacks_the_sampler_took_at_the_limit() {
        let hang = Target { candidate: VulnerabilityCandidate { expected_signal: ExpectedSignal::Hang, family: CweFamily::Resource, ..candidate() }, ..(*target()).clone() };
        let sampler = "/hang.py --args";
        let run = |sb: Arc<ScriptedSandbox>, command: &'static str| {
            let hang = hang.clone();
            async move {
                let (ev, store) = evidence();
                let (record, obs, text) = execute_run(sb.as_ref(), &hang, &settings(), &ev, 0, "", command, Some(1), None, None).await.unwrap();
                let kinds: Vec<String> = store.artifacts(ev.scan).unwrap().into_iter().map(|a| a.kind).collect();
                (record, obs.unwrap(), text, kinds)
            }
        };
        // Stopped at the limit, running in the candidate under one call: a hang.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 124, "").on_duration(sampler, 10_500).on_stdout("gcov", "NO_GCDA");
        let rec = hang_record("inflate", "inflate.c", false);
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&rec)));
        let (record, obs, text, kinds) = run(Arc::clone(&sb), ".ngnomes-repro/repro").await;
        assert!(record.matched_expected && obs.outcome == ReproOutcome::HangTimeout, "{text}");
        assert!(text.contains("MATCH: a hang placed by the stacks taken at the time limit: thread 7 was running with inflate() on its stack"), "{text}");
        assert!(text.contains("--- the stacks at the time limit ---") && text.contains("thread 7: running, 100 tick(s) of processor time"), "{text}");
        assert_eq!(record.signature.as_ref().unwrap().frames, vec!["inflate inflate.c:700".to_string(), "main .ngnomes-repro/repro.c:3".to_string()], "the signature shows the stack at the limit");
        assert!(kinds.contains(&"hang-record".to_string()) && kinds.contains(&"sanitizer-report".to_string()), "{kinds:?}");
        // With a frame of the program's own code with no line information,
        // the driver's sources are read, and what was read is kept with the
        // record.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 124, "").on_duration(sampler, 10_500).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout("ngnomes-source", format!("{DRIVER_MARK}.ngnomes-repro/repro.c\nint main(void) {{ return 0; }}\n{DRIVER_END}"));
        let rec = hang_record("inflate", "inflate.c", false).replace(r#""pc": 93824992236000}]"#, r#""pc": 93824992236000}, {"function": "_start", "file": "", "line": 0, "exe": true}]"#);
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&rec)));
        let (ev, store) = evidence();
        let (record, _, text) = execute_run(sb.as_ref(), &hang, &settings(), &ev, 0, "", ".ngnomes-repro/repro", Some(1), None, None).await.unwrap();
        assert!(record.matched_expected, "{text}");
        let kept = store.artifacts(ev.scan).unwrap().into_iter().find(|a| a.kind == hang::DRIVER_CODE).expect("the driver's functions are kept");
        let bytes = store.artifact_bytes(ev.scan, &kept.id).unwrap().unwrap();
        assert_eq!(hang::DriverCode::read(&String::from_utf8_lossy(&bytes)), hang::DriverCode::named(&["main"]));
        // A program that ended in the moment past the limit (a callback
        // followed there), with a report it wrote then, or whose report was
        // still being written when the moment ended: read by its stacks at
        // the limit, never by that report. Without that moment the same
        // report is the run's.
        for (after, placed) in [(", \"after_from\": 10020, \"after_ms\": 1000, \"after_end\": {\"exit\": 1}", true), (", \"after_from\": 10020, \"after_ms\": 1000", true), ("", false)] {
            let sb = Arc::new(ScriptedSandbox::new());
            sb.on(sampler, 124, ASAN).on_duration(sampler, 10_500).on_stdout("gcov", "NO_GCDA");
            let rec = hang_record("inflate", "inflate.c", false).replace("\"errors\": []", &format!("\"errors\": []{after}"));
            sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&rec)));
            let (late, late_obs, late_text, _) = run(Arc::clone(&sb), ".ngnomes-repro/repro").await;
            assert_eq!(late.matched_expected && late_obs.outcome == ReproOutcome::HangTimeout, placed, "{after}: {late_text}");
        }
        let (command, opts) = sb.executed().into_iter().find(|(c, _)| c.contains(sampler)).unwrap();
        assert!(command.contains("--args sh /tmp/.ngnomes-hang-") && command.contains("/start.sh .ngnomes-repro/repro 3>&1") && opts.timeout == std::time::Duration::from_secs(100), "{command}");
        let at = |what: &str| sb.commands().iter().position(|c| c.contains(what));
        let ran = at(sampler).unwrap();
        assert!(at("/hang.py' <<'").is_some_and(|w| w < ran) && at("/start.sh' <<'").is_some_and(|w| w < ran), "both of the sampler's files are written first");
        let site = command.split(" -x ").nth(1).and_then(|r| r.split("/hang.py").next()).unwrap().to_string();
        assert!(site.starts_with(hang::SITE_PREFIX) && sb.commands().iter().any(|c| c.contains(&format!("cat > '{site}/hang.py'"))) && sb.commands().iter().any(|c| *c == format!("rm -rf -- '{site}'")), "written into the execution's own site, removed once read: {site}");
        // The token is written by a command the event log keeps no text of, and is in no other command.
        let write = sb.commands().into_iter().find(|c| c.contains(&format!("cat > '{site}/token'"))).unwrap();
        let token = write.lines().nth(1).unwrap().to_string();
        assert!(write.starts_with(ngnomes_sandbox::SECRET_PREFIX) && token.len() == 64, "{write}");
        assert_eq!(sb.commands().iter().filter(|c| c.contains(&token)).count(), 1, "the token is in its own write alone");
        // The run is shown under the reproducer's own command, said to be the debugger's.
        assert!(text.contains("$ .ngnomes-repro/repro   (run under the harness's debugger, which stops it at the time limit)"), "{text}");
        // The driver's call returned between the stops and was made again: its loop.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 124, "").on_duration(sampler, 10_500).on_stdout("gcov", "NO_GCDA");
        let rec = hang_record("inflate", "inflate.c", true);
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&rec)));
        let (record, _, text, _) = run(sb, ".ngnomes-repro/repro").await;
        assert!(!record.matched_expected && text.contains("the driver loops around a call that ends"), "{text}");
        // A record of two stops from a run that ended before the timer's
        // first stop (eight seconds into a ten-second limit) was stopped by
        // no timer: it is read as any run, and no hang.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 124, "").on_duration(sampler, 2_700).on_stdout("gcov", "NO_GCDA");
        let rec = hang_record("inflate", "inflate.c", false);
        sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&rec)));
        let (record, obs, text, _) = run(sb, ".ngnomes-repro/repro").await;
        assert!(!record.matched_expected && obs.outcome != ReproOutcome::HangTimeout && obs.stall.is_none(), "{text}");
        // The program ended before the limit: its own report is what the run showed.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on(sampler, 1, ASAN).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout_fn(hang::READ_RECORD, |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(r#"{"pid": 7, "samples": [], "end": {"exit": 1}, "errors": []}"#)));
        let (record, obs, _, _) = run(sb, ".ngnomes-repro/repro").await;
        assert!(obs.outcome == ReproOutcome::SanitizerError && obs.stall.is_none() && record.exit_code == Some(1));
        // No debugger in the container: the program ran as it is, and nothing places its timeout.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_timeout(sampler).on_stdout("gcov", "NO_GCDA");
        sb.on_stdout(hang::READ_RECORD, hang::read_output(None, Some("there is no debugger with Python scripting in this container"), "", None));
        let (record, _, text, _) = run(sb, ".ngnomes-repro/repro").await;
        assert!(!record.matched_expected && text.contains("no stack could be taken there (there is no debugger with Python scripting in this container)"), "{text}");
        assert!(text.contains("$ .ngnomes-repro/repro\n") && !text.contains("run under the harness's debugger"), "the program ran as it is: {text}");
        // A run the debugger cannot start is run as it is, and its timeout is placed by nothing.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_timeout("run.sh").on_stdout("gcov", "NO_GCDA");
        sb.with_file(".ngnomes-repro/run.sh", "#!/bin/sh\n./.ngnomes-repro/repro < .ngnomes-repro/in\n");
        let (record, _, text, _) = run(Arc::clone(&sb), "sh .ngnomes-repro/run.sh").await;
        assert!(!record.matched_expected && text.contains("the run starts `sh`, which starts another program or runs a script") && text.contains("never accepted unplaced"), "{text}");
        assert!(!sb.commands().iter().any(|c| c.contains(sampler)), "not sampled");
        // What the run waited on, by code: a build its script runs, its own `timeout`.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_timeout("build.sh").on_stdout("gcov", "NO_GCDA");
        sb.with_file(".ngnomes-repro/build.sh", "cmake --build .ngnomes-repro/b -j16 2>&1 | tail -3\n");
        let (_, _, text, _) = run(sb, "sh .ngnomes-repro/build.sh").await;
        assert!(text.contains("the run command runs a build (`cmake`)"), "{text}");
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_timeout("timeout 58").on_stdout("gcov", "NO_GCDA");
        let (_, _, text, _) = run(sb, "timeout 58 .ngnomes-repro/repro").await;
        assert!(text.contains("bounds the program with its own `timeout` (`timeout 58 .ngnomes-repro/repro`)"), "{text}");
        // Its own `timeout` ended it well before the limit: no time limit was reached at all.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("timeout 3", 124, "").on_stdout("gcov", "NO_GCDA");
        let (record, obs, text, _) = run(sb, "timeout 3 .ngnomes-repro/repro").await;
        assert!(obs.outcome == ReproOutcome::NotReproduced && !record.matched_expected && text.contains("note: exit status 124 after 1 ms, well under the run's 10 s limit, is what the reproducer's own `timeout` returns"), "{text}");
        // And the record says it did not end on its own: no replay reads it as silence.
        assert!(record.unfinished.as_deref().is_some_and(|w| w.contains("exit status 124")), "{record:?}");
    }

    /// A run an execution of which no report ended and that did not end on
    /// its own (its own bound, a signal no report names, no exit status) is
    /// recorded so: what it would have shown is not known. One that exited
    /// silent on every execution is not, and neither is one that matched,
    /// whatever an earlier execution did.
    #[tokio::test]
    async fn a_run_that_did_not_end_on_its_own_is_recorded_unfinished() {
        let (ev, _) = evidence();
        let run = ".ngnomes-repro/repro";
        let mut temporal = (*target()).clone();
        temporal.candidate.family = CweFamily::Temporal;
        let uaf = "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x6\nREAD of size 1\n    #0 0x1 in inflate /work/inflate.c:1234:9\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:20\n\nSUMMARY: AddressSanitizer: heap-use-after-free\n";
        for (answers, unfinished, matched) in [
            (vec![(Some(137), ""), (Some(0), ""), (Some(0), "")], Some("SIGKILL"), false),
            (vec![(Some(0), ""), (Some(143), ""), (Some(0), "")], Some("SIGTERM"), false),
            (vec![(Some(0), ""), (Some(0), ""), (Some(124), "")], Some("exit status 124"), false),
            (vec![(Some(0), ""), (None, ""), (Some(0), "")], Some("no exit status"), false),
            (vec![(None, "")], Some("no exit status"), false),
            (vec![(Some(0), ""), (Some(0), ""), (Some(0), "")], None, false),
            (vec![(Some(141), ""), (Some(1), uaf)], None, true),
            (vec![(None, ""), (Some(1), uaf)], None, true),
        ] {
            let sb = ScriptedSandbox::new();
            sb.on_exits(run, answers.clone()).on_stdout("gcov", "NO_GCDA");
            let (record, _, text) = execute_run(&sb, &temporal, &settings(), &ev, 0, "", run, Some(3), None, None).await.unwrap();
            assert_eq!(record.matched_expected, matched, "{answers:?}: {text}");
            assert_eq!(record.unfinished.is_some(), unfinished.is_some(), "{answers:?}: {:?}", record.unfinished);
            if let Some(says) = unfinished {
                assert!(record.unfinished.as_deref().unwrap().contains(says) && text.contains("unfinished: "), "{text}");
            }
        }
    }

    /// Where the run's environment carries the sanitizers' options, as
    /// every reproducer's does, their runtimes write to a log of the
    /// harness's and a report counts only there: one the program or a
    /// command of the run prints is its own words. An assertion's message
    /// counts with the runtime's report of the abort after it, and a log
    /// the runtimes could not open leaves the run unfinished, not silent.
    #[tokio::test]
    async fn a_report_counts_only_where_a_runtime_wrote_it() {
        let (ev, store) = evidence();
        let run = ".ngnomes-repro/repro";
        let mut logged = settings();
        logged.env = Variant::AddressUndefined.run_env();
        let made = |runtime: Option<&'static str>, stderr: &'static str, code: i32| {
            let (ev, logged) = (ev.clone(), logged.clone());
            async move {
                let sb = ScriptedSandbox::new();
                sb.on(run, code, stderr).on_stdout("gcov", "NO_GCDA");
                if let Some(text) = runtime {
                    sb.on_runtime_log(run, text);
                }
                let out = execute_run(&sb, &target(), &logged, &ev, 0, "", run, None, None, None).await.unwrap();
                (out, sb)
            }
        };
        // The runtime's report, in its log.
        let ((record, _, text), sb) = made(None, ASAN, 1).await;
        assert!(record.matched_expected, "{text}");
        let (_, opts) = sb.executed().into_iter().find(|(c, _)| c == run).unwrap();
        assert!(["ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS"].iter().all(|k| opts.env[*k].starts_with("log_path=/tmp/.ngnomes-runtime-")), "{:?}", opts.env);
        // The same words the program printed, with nothing in the runtimes' log.
        let ((record, obs, text), _) = made(Some(""), ASAN, 1).await;
        assert!(!record.matched_expected && obs.is_some_and(|o| o.signature.is_none()), "{text}");
        assert!(text.contains("no sanitizer's runtime wrote it"), "{text}");
        // An assertion's message with no abort the runtime reported is the program's words too.
        let message = "repro: inflate.c:700: inflate: Assertion `n <= 64' failed.\n";
        let ((record, _, text), _) = made(Some(""), message, 1).await;
        assert!(record.signature.is_none() && record.outcome == ReproOutcome::NotReproduced, "{text}");
        let abort = "==1==ERROR: AddressSanitizer: ABRT on unknown address 0x0 (pc 0x1)\n    #0 0x1 in abort /lib/x.c:1\n    #1 0x2 in __assert_fail /lib/x.c:2\n    #2 0x3 in inflate /work/inflate.c:700:5\n    #3 0x4 in main /work/.ngnomes-repro/repro.c:3\n";
        let ((record, _, text), _) = made(Some(abort), message, 1).await;
        assert!(record.outcome == ReproOutcome::AssertionFailure && record.signature.as_ref().is_some_and(|s| s.frames.first().is_some_and(|f| f == "inflate inflate.c:700")), "{text}");
        // A log the runtimes could not open.
        let ((record, _, _), _) = made(Some(""), "==1==ERROR: Can't open file: /tmp/.ngnomes-runtime-x/r.1\n", 1).await;
        assert!(record.unfinished.as_deref().is_some_and(|w| w.contains("could not open the log")), "{:?}", record.unfinished);
        // The kept output holds both, marked apart, and the log is removed after the run.
        let ((record, _, _), sb) = made(None, ASAN, 1).await;
        let kept = record.artifacts.iter().filter_map(|id| store.artifact_bytes(ev.scan, id).ok().flatten()).map(|b| String::from_utf8_lossy(&b).into_owned()).find(|t| t.starts_with("$ "));
        let (program, log) = kept.as_deref().and_then(|t| t.split_once(outcome::LOG_MARK)).unwrap();
        assert!(program.contains("ERROR: AddressSanitizer") && log.contains("ERROR: AddressSanitizer"), "the double's runtime printed it too, and wrote it");
        assert!(sb.commands().iter().any(|c| c.starts_with("rm -rf -- '/tmp/.ngnomes-runtime-") && !c.contains("mkdir")), "the log is removed after the run");
    }

    /// The runtimes' log is read from its start, where the report that
    /// ended the run is: a log longer than a run keeps (the predicted
    /// report, then more than `RUN_CAPTURE` of other processes' reports
    /// of another function) is judged by its first report, never by the
    /// ones its end holds.
    #[tokio::test]
    async fn a_runtime_log_longer_than_a_run_keeps_is_read_from_its_start() {
        let (ev, _) = evidence();
        let run = ".ngnomes-repro/repro";
        let mut logged = settings();
        logged.env = Variant::AddressUndefined.run_env();
        let mut log = ASAN.to_string();
        while log.len() <= RUN_CAPTURE {
            log.push_str(SEGV);
        }
        let sb = ScriptedSandbox::new();
        sb.on(run, 1, "").on_stdout("gcov", "NO_GCDA").on_runtime_log(run, log);
        let (record, _, text) = execute_run(&sb, &target(), &logged, &ev, 0, "", run, None, None, None).await.unwrap();
        let sig = record.signature.as_ref().map(|s| (s.kind.as_str(), s.frames.first().map(String::as_str)));
        assert!(record.matched_expected && sig == Some(("heap-buffer-overflow", Some("inflate inflate.c:1234"))), "{sig:?}: {}", ngnomes_agent::truncate(&text, 3000));
    }

    /// A run that builds in its own command (or in a script it runs) and
    /// exits with a failure and no report may never have started its
    /// driver: with a fix that changed an interface the driver uses, its
    /// compile fails, and that is no silence. One that exits clean ran it.
    #[tokio::test]
    async fn a_run_whose_own_build_may_have_failed_is_recorded_unfinished() {
        let (ev, _) = evidence();
        let run = "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS && .ngnomes-repro/repro";
        let sb = ScriptedSandbox::new();
        sb.on(run, 1, ".ngnomes-repro/repro.c:9:5: error: too few arguments to function 'pkt_parse'\n").on_stdout("gcov", "NO_GCDA");
        let (record, _, text) = execute_run(&sb, &target(), &settings(), &ev, 0, "", run, None, None, None).await.unwrap();
        assert!(!record.matched_expected && record.unfinished.as_deref().is_some_and(|w| w.contains("the run builds (`cc`) and exited 1")), "{text}");
        // A script the run hands to a shell builds too.
        let sb = ScriptedSandbox::new();
        sb.on("sh .ngnomes-repro/run.sh", 2, "").on_stdout("gcov", "NO_GCDA").with_file(".ngnomes-repro/run.sh", "make -C .ngnomes-repro driver\n./.ngnomes-repro/driver\n");
        let (record, _, _) = execute_run(&sb, &target(), &settings(), &ev, 0, "", "sh .ngnomes-repro/run.sh", None, None, None).await.unwrap();
        assert!(record.unfinished.as_deref().is_some_and(|w| w.contains("(`make`)")), "{:?}", record.unfinished);
        // Exited clean: the build and the driver ran, and the silence is the driver's.
        let sb = ScriptedSandbox::new();
        sb.on(run, 0, "").on_stdout("gcov", "NO_GCDA");
        let (record, _, _) = execute_run(&sb, &target(), &settings(), &ev, 0, "", run, None, None, None).await.unwrap();
        assert_eq!(record.unfinished, None);
        // A run that only runs its program exits 1 of its own.
        let sb = ScriptedSandbox::new();
        sb.on(".ngnomes-repro/repro", 1, "").on_stdout("gcov", "NO_GCDA");
        let (record, _, _) = execute_run(&sb, &target(), &settings(), &ev, 0, "", ".ngnomes-repro/repro", None, None, None).await.unwrap();
        assert_eq!(record.unfinished, None);
    }

    /// A report that is not the predicted one ends its execution, not the
    /// run: a stateful defect that shows on a later execution is the run's,
    /// and the other report a signal of its own. A run in which no
    /// execution shows the predicted report is recorded as the first other
    /// one, once every execution was made; a run of one execution ends on
    /// its report, as ever.
    #[tokio::test]
    async fn a_report_that_is_not_the_predicted_one_ends_no_run() {
        let (ev, _) = evidence();
        let run = ".ngnomes-repro/repro";
        let mut temporal = (*target()).clone();
        temporal.candidate.family = CweFamily::Temporal;
        let uaf = "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x6\nREAD of size 1\n    #0 0x1 in inflate /work/inflate.c:1234:9\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:20\n\nSUMMARY: AddressSanitizer: heap-use-after-free\n";
        let leak = "==1==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 8 byte(s) in 1 object(s) allocated from:\n    #0 0x1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x2 in inflate /work/inflate.c:700:3\n    #2 0x3 in main /work/.ngnomes-repro/repro.c:5\n\nSUMMARY: AddressSanitizer: 8 byte(s) leaked in 1 allocation(s).\n";
        let made = |answers: Vec<(i32, &'static str)>, repeat: u32| {
            let (temporal, ev) = (temporal.clone(), ev.clone());
            async move {
                let sb = ScriptedSandbox::new();
                sb.on_sequence(run, answers).on_stdout("gcov", "NO_GCDA");
                execute_run(&sb, &temporal, &settings(), &ev, 0, "", run, Some(repeat), None, None).await.unwrap()
            }
        };
        // A leak at exit, then the use after free: the run's, and the leak a signal of its own.
        let (record, obs, text) = made(vec![(1, leak), (1, uaf)], 3).await;
        assert!(record.matched_expected && record.executions == 2 && record.signature.as_ref().is_some_and(|s| s.kind == "heap-use-after-free"), "{text}");
        assert_eq!(obs.and_then(|o| o.further).and_then(|f| f.observed.signature).map(|s| s.tool), Some("lsan".into()));
        assert!(text.contains("note: an earlier execution ended on lsan leak"), "{text}");
        // A leak at exit, and nothing after it: every execution made, recorded as the leak.
        let (record, _, text) = made(vec![(1, leak), (0, ""), (0, "")], 3).await;
        assert!(!record.matched_expected && record.executions == 3 && record.signature.as_ref().is_some_and(|s| s.tool == "lsan") && record.unfinished.is_none(), "{text}");
        // One execution allowed: it ends the run.
        let (record, _, _) = made(vec![(1, leak), (1, uaf)], 1).await;
        assert!(!record.matched_expected && record.executions == 1);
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
        // The peer's place, which holds its program, its specification and its log, is the harness's own.
        assert_eq!(peer_private("cat /tmp/.ngnomes-peer-0123/spec"), Some(".ngnomes-peer-"));
        assert_eq!(peer_private("fopen(getenv(\"NGNOMES_PEER_RECORD\"), \"rb\")"), None);
        // The debuggers' and the sanitizers' drawn directories and settings are the harness's too.
        for (text, named) in [
            ("ls /tmp/.ngnomes-hang-*/record.json", ".ngnomes-hang-"),
            ("strncmp(e->d_name, \".ngnomes-observe-\", 17)", ".ngnomes-observe-"),
            ("cat /tmp/.ngnomes-runtime-0123/r.1", ".ngnomes-runtime-"),
            ("getenv(\"NGNOMES_HANG_OUT\")", "NGNOMES_HANG_"),
            ("NGNOMES_OBS_OUT=x ./repro", "NGNOMES_OBS_"),
            ("cat /tmp/.ngnomes-peer-*/log", ".ngnomes-peer-"),
            // The kernel's socket tables, where the peer's second listener shows.
            ("FILE *f = fopen(\"/proc/net/tcp\", \"r\");", "/proc/net"),
            ("cat /proc/self/net/tcp6", "/proc/<process>/net"),
            ("snprintf(p, sizeof p, \"/proc/%d/net/udp\", pid);", "/proc/<process>/net"),
        ] {
            assert_eq!(harness_private(text), Some(named), "{text}");
        }
        assert_eq!(harness_private("fopen(getenv(\"NGNOMES_PEER_RECORD\"), \"rb\")"), None);
        // A project's own `net` sources are no socket table.
        for text in ["#include \"src/net/tcp.h\"", "cc -Isrc/net /opt/net/tcp.c", "cat /proc/cpuinfo /proc/self/status", "/proc/ net"] {
            assert_eq!(socket_tables(text), None, "{text}");
        }
        assert!(refused(&settings(), "cc repro.c -o repro", "./repro /tmp/.ngnomes-hang-abc/pid").is_some_and(|w| w.contains("the harness's own files or settings")));
        assert!(refused(&settings(), "", "sh -c 'grep listen /tmp/.ngnomes-peer-*/log'").unwrap().contains("the harness's own"));
    }

    /// A run with a peer: the peer is compiled for each execution in a
    /// place of its own, started around the run with the run's own exit
    /// status kept, and what it received is part of the answer. The reproducer's environment names the first
    /// listener only. A run that ran out of time while the peer still held
    /// replies, or had none for what the target last sent, waited on the
    /// peer; one whose exchange ended is placed by its stacks.
    #[tokio::test]
    async fn a_run_that_waits_on_the_peer_is_not_a_hang() {
        // A candidate that predicts a hang, and a run the sampler stopped at its limit.
        let hang = Arc::new(Target { candidate: VulnerabilityCandidate { expected_signal: ngnomes_core::domain::ExpectedSignal::Hang, family: CweFamily::Resource, ..candidate() }, ..(*target()).clone() });
        let left_waiting = "NGNOMES-PEER-RECORD\nready\nopen 0 0\nrecv 0 0 6c000b00\nsent 0 0 32\nrecv 0 0 62000500\n";
        let answered = "NGNOMES-PEER-RECORD\nready\nopen 0 0\nrecv 0 0 6c000b00\nsent 0 0 32\n";
        let held = |n: usize| json!({"replies": vec![json!({"hex": "01000b00"}); n]});
        // The candidate's thread waiting in its receive, on a peer that had
        // its message unanswered or still held replies: what code read of
        // the peer says what it waited on. A target that spins on a reply
        // never asks for the next: its stacks place the hang, whatever the
        // peer still held.
        let receiving = r#"{"pid": 7, "samples": [{"threads": [{"lwp": 7, "cpu": 100, "syscall": 45, "frames": [{"function": "recv", "file": "", "line": 0}, {"function": "inflate", "file": "/work/inflate.c", "line": 700}, {"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3}]}], "at": 8010}, {"threads": [{"lwp": 7, "cpu": 100, "syscall": 45, "frames": [{"function": "recv", "file": "", "line": 0}, {"function": "inflate", "file": "/work/inflate.c", "line": 700}, {"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3}]}], "at": 10020}], "sent": [8002, 10003], "armed": [{"lwp": 7, "function": "inflate", "file": "/work/inflate.c", "caller": {"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3}}], "returned": [], "end": {"stopped": true}, "errors": []}"#;
        let spinning = hang_record("inflate", "inflate.c", false);
        for (log, peer, record, says) in [
            (left_waiting, held(1), receiving.to_string(), "WAITING ON THE PEER"),
            (answered, held(3), receiving.to_string(), "still held 2 of its 3 scripted replies (1 sent)"),
            (answered, held(3), spinning.clone(), "MATCH: a hang placed by the stacks"),
            (answered, held(1), spinning.clone(), "MATCH: a hang placed by the stacks"),
        ] {
            let sb = Arc::new(ScriptedSandbox::new());
            sb.on_stdout("NGNOMES-PEER-RECORD", log);
            sb.on_stdout("gcov", "NO_GCDA");
            sb.on("/hang.py --args", 124, "").on_duration("/hang.py --args", 10_500);
            sb.on_stdout_fn(hang::READ_RECORD, move |cmd, before| hang::read_output_for(cmd, before, Some(7), None, "", Some(&record)));
            let (ev, _) = evidence();
            let run = RunReproducer { sandbox: sb.clone(), state: Arc::default(), target: Arc::clone(&hang), settings: settings(), evidence: ev };
            let r = run.call(json!({"build": "cc repro.c -o out", "run": ".ngnomes-repro/repro", "peer": peer})).await.unwrap();
            assert!(r.content.contains(says), "{says}: {}", r.content);
            if !says.starts_with("MATCH") {
                assert!(!r.content.contains("MATCH") && r.content.contains("waiting in recv()"), "{}", r.content);
            }
            if says == "WAITING ON THE PEER" {
                assert!(r.content.contains("Unanswered, starting with: 62000500"), "{}", r.content);
            }
            // The sampled run inside the peer's lifetime, which lasts as long as it may.
            assert!(sb.commands().iter().any(|c| c.contains(".peer/received 105 & ngnomes_peer=$!") && c.contains("( mkdir -p /tmp/.ngnomes-hang-")), "{:?}", sb.commands());
        }
        // A script written as a dump reaches the peer, and the record, as
        // the bytes it gives.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_stdout("NGNOMES-PEER-RECORD", answered);
        sb.on_stdout("gcov", "NO_GCDA");
        let (ev, _) = evidence();
        let state = SharedState::default();
        let run = RunReproducer { sandbox: sb.clone(), state: Arc::clone(&state), target: Arc::clone(&hang), settings: settings(), evidence: ev };
        run.call(json!({"build": "cc repro.c -o out", "run": ".ngnomes-repro/repro", "peer": {"replies": [{"hex": "01 00 0b 00\n1d 00*3"}]}})).await.unwrap();
        assert!(sb.commands().iter().any(|c| c.contains(peer::PLACE_PREFIX) && c.contains("/spec'") && c.contains("reply 0 01000b001d000000\n")), "{:?}", sb.commands());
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
        sb.on_stdout("NGNOMES-PEER-RECORD", "NGNOMES-PEER-RECORD\nready\nopen 0 0\nrecv 0 0 474554202f20485454502f312e310d0a0d0a\nsent 0 0 19\n");
        sb.on_stdout("gcov", "NO_GCDA");
        let state: SharedState = Arc::default();
        let (ev, store) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"build": "cc repro.c -o out", "run": ".ngnomes-repro/repro", "peer": {"replies": [{"send": "HTTP/1.1 200 OK\r\n\r\n", "close": true}]}})).await.unwrap();
        assert!(r.content.contains("--- what the loopback peer saw ---\nthe peer: 1 connection(s), 1 repl(y/ies) sent\n  connection 1 received 18 byte(s):\n    GET / HTTP/1.1"), "{}", r.content);
        let cmds = sb.commands();
        // Each of the run's executions compiles a peer of its own from the
        // fixed text, starts it around the run, reads its log and removes it.
        let place = |c: &String| c.split(peer::PLACE_PREFIX).nth(1).map(|r| r[..16].to_string());
        let sources: Vec<String> = cmds.iter().filter(|c| c.contains("/peer.c' <<'") && c.contains("nGnomes loopback peer")).filter_map(place).collect();
        assert_eq!(sources.len() as u32, state.lock().unwrap().runs[0].executions, "{cmds:?}");
        assert!(sources.windows(2).all(|w| w[0] != w[1]), "{sources:?}");
        for p in &sources {
            let dir = format!("{}{p}", peer::PLACE_PREFIX);
            let at = |want: &dyn Fn(&String) -> bool| cmds.iter().position(want).unwrap_or_else(|| panic!("{dir}: {cmds:?}"));
            let compiled = at(&|c| *c == format!("mkdir -p .ngnomes-repro/.peer && cc -O1 -o {dir}/peer {dir}/peer.c"));
            let started = at(&|c| c.contains(&format!(": > {dir}/log; {dir}/peer {dir}/spec {dir}/log .ngnomes-repro/.peer/received 15 & ngnomes_peer=$!")) && c.contains("( .ngnomes-repro/repro ); ngnomes_rc=$?"));
            let removed = at(&|c| *c == format!("rm -rf -- '{dir}'"));
            assert!(compiled < started && started < removed, "{dir}: {cmds:?}");
        }
        let spec = cmds.iter().find(|c| c.contains(peer::PLACE_PREFIX) && c.contains("/spec' <<'")).unwrap();
        assert!(spec.contains("\nlisten 127.0.0.1 ") && spec.contains("\nreply 1 485454502f312e3120323030204f4b0d0a0d0a\n") && spec.matches("listen ").count() == 1, "{spec}");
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

    /// A signal a run raised besides the predicted one is promoted with the
    /// allocation failure its own run injected, read from the files that
    /// run built and ran and its commands: not from another run's, and not
    /// from what the candidate's verdict says of its own defect.
    #[test]
    fn a_promoted_signal_takes_its_failing_environment_from_its_own_run() {
        let signal = |kind: &str| Observed { outcome: ReproOutcome::SanitizerError, signature: Some(CrashSignature { tool: "asan".into(), kind: kind.into(), frames: vec!["inflate inflate.c:9".into()], headline: String::new() }), ..Default::default() };
        let st = ReproState {
            runs: vec![RunRecord { build_command: "cc r.c".into(), run_command: "./r".into(), ..Default::default() }, RunRecord { build_command: "cc r.c".into(), run_command: "./r".into(), ..Default::default() }],
            observed: vec![Some(signal("heap-use-after-free")), Some(signal("SEGV"))],
            run_files: vec![vec![(".ngnomes-repro/r.c".into(), "#include <sys/resource.h>\nint main(void) { struct rlimit l = { 1 << 20, 1 << 20 }; setrlimit(RLIMIT_AS, &l); return 0; }\n".into())], vec![(".ngnomes-repro/r.c".into(), "int main(void) { return 0; }\n".into())]],
            ..Default::default()
        };
        let promoted: Vec<Option<String>> = st.unexpected_injected().into_iter().map(|(_, _, injected)| injected).collect();
        assert_eq!(promoted.len(), 2);
        assert!(promoted[0].is_some() && promoted[1].is_none(), "{promoted:?}");
        assert_eq!(st.unexpected().len(), 2);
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
        let plan = observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "inflate".into(), object: WatchedObject::Field { expr: "s->window".into() }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro small".into(), window: None, window_gone: None };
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
        json!({"armed": 1, "at_hits": 1, "arm": arm, "end": {"exit": 0}, "hits": hits}).to_string()
    }

    /// A state that holds after a run that went past a misaligned access:
    /// the run is recorded by the state, and the access it went past is a
    /// signal of its own, with its own report, as the report a run ends on
    /// is when it matched on such an access. It carries no observation:
    /// the state is the matched run's.
    #[tokio::test]
    async fn a_state_observed_after_a_misaligned_access_keeps_the_access_as_a_signal() {
        let plan = observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "inflate".into(), object: WatchedObject::Field { expr: "s->window".into() }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro small".into(), window: None, window_gone: None };
        let sb = ScriptedSandbox::new();
        sb.on("NGNOMES_OBS_TOKEN=/tmp/", observe::DONE, "");
        sb.on(".ngnomes-repro/repro big", 0, MISALIGNED);
        let (trigger, control) = (window_record(true), window_record(false));
        sb.on_stdout_fn("/trigger.json 2>/dev/null", move |cmd, before| observe::read_output_for(cmd, before, &trigger, "[Inferior 1 (process 9) exited normally]"));
        sb.on_stdout_fn("/control.json 2>/dev/null", move |cmd, before| observe::read_output_for(cmd, before, &control, "[Inferior 1 (process 9) exited normally]"));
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

    /// A peer that cannot be prepared for a later execution ends the run
    /// with what its executions showed, and the run showed nothing more:
    /// never a record that reads as silence.
    #[tokio::test]
    async fn a_peer_that_cannot_be_prepared_for_a_later_execution_leaves_the_run_unfinished() {
        let stateful = Target { candidate: VulnerabilityCandidate { family: CweFamily::Resource, ..candidate() }, ..(*target()).clone() };
        let script = PeerScript { named: PeerListener { replies: vec![PeerReply { send: "x".into(), ..Default::default() }], ..Default::default() }, ..Default::default() };
        let sb = ScriptedSandbox::new();
        sb.on_sequence("&& cc -O1 -o /tmp/.ngnomes-peer-", vec![(0, ""), (1, "cc: no space left on device")]);
        sb.on_stdout("gcov", "NO_GCDA");
        let (ev, _) = evidence();
        let (record, _, text) = execute_run(&sb, &stateful, &settings(), &ev, 0, "", ".ngnomes-repro/repro", Some(2), None, Some(&script)).await.unwrap();
        assert_eq!(record.executions, 1, "{text}");
        assert!(!record.matched_expected && record.unfinished.as_deref().is_some_and(|u| u.contains("could not be prepared for execution 2") && u.contains("no space left")), "{:?} {text}", record.unfinished);
        assert!(text.contains("PEER FAILED"), "{text}");
    }

    /// Each observed run, the trigger's and the control's, writes its token
    /// only once what the reproducer left running is ended; where that
    /// could not be done, no token is written and the state is not
    /// observed. A state the trigger's sealed record shows holds.
    #[tokio::test]
    async fn an_observed_runs_token_is_written_only_once_nothing_of_the_reproducers_runs() {
        let plan = observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "inflate".into(), object: WatchedObject::Field { expr: "s->window".into() }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro small".into(), window: None, window_gone: None };
        let scripted = || {
            let sb = ScriptedSandbox::new();
            sb.on("NGNOMES_OBS_TOKEN=/tmp/", observe::DONE, "");
            let (trigger, control) = (window_record(true), window_record(false));
            sb.on_stdout_fn("/trigger.json 2>/dev/null", move |cmd, before| observe::read_output_for(cmd, before, &trigger, ""));
            sb.on_stdout_fn("/control.json 2>/dev/null", move |cmd, before| observe::read_output_for(cmd, before, &control, ""));
            sb.on_stdout("gcov", "NO_GCDA");
            sb
        };
        let (ev, _) = evidence();
        let sb = scripted();
        let (record, _, text) = execute_run(&sb, &target(), &settings(), &ev, 0, "", ".ngnomes-repro/repro big", Some(1), Some(&plan), None).await.unwrap();
        assert!(record.matched_expected, "{text}");
        let cmds = sb.commands();
        let ended = sb.ended();
        let tokens: Vec<usize> = cmds.iter().enumerate().filter(|(_, c)| c.contains(observe::SITE_PREFIX) && c.contains("/token' <<'")).map(|(i, _)| i).collect();
        // The observed runs (the script's own text names its command line too).
        let observed: Vec<usize> = cmds.iter().enumerate().filter(|(_, c)| c.contains("NGNOMES_OBS_TOKEN=/tmp/")).map(|(i, _)| i).collect();
        assert!(ended.len() == 2 && tokens.len() == 2 && observed.len() == 2, "{ended:?} {tokens:?} {observed:?}");
        for k in 0..2 {
            assert!(ended[k] <= tokens[k] && tokens[k] < observed[k] && (k == 0 || ended[k] > observed[k - 1]), "{k}: {ended:?} {tokens:?} {observed:?}");
            // Written by a command the event log keeps no text of, and in no other command.
            let token = cmds[tokens[k]].lines().nth(1).unwrap();
            assert!(cmds[tokens[k]].starts_with(ngnomes_sandbox::SECRET_PREFIX) && token.len() == 64, "{}", cmds[tokens[k]]);
            assert_eq!(cmds.iter().filter(|c| c.contains(token)).count(), 1, "the token is in its own write alone");
        }
        // The step could not end everything: nothing is observed, and no token is written.
        let sb = scripted();
        sb.end_answers([Err("2 process(es) outlived the step".to_string())]);
        let (record, _, text) = execute_run(&sb, &target(), &settings(), &ev, 0, "", ".ngnomes-repro/repro big", Some(1), Some(&plan), None).await.unwrap();
        assert!(!record.matched_expected && text.contains("COULD NOT OBSERVE") && text.contains("could not all be ended"), "{text}");
        assert!(!sb.commands().iter().any(|c| c.contains(observe::SITE_PREFIX) && c.contains("/token' <<'")), "{:?}", sb.commands());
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
        // Pointer candidate, a use after free in a function its description
        // names: in place and of the family, and yet the candidate is on
        // none of the report's stacks, so the stacks do not place it.
        let mut p = (*target()).clone();
        p.candidate.family = CweFamily::Pointer;
        p.scope_functions.push("list_append".into());
        let uaf = ngnomes_core::domain::CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), frames: vec!["list_append list.c:2001".into(), "main .ngnomes-repro/repro.c:8".into()], headline: String::new() };
        let (ok, why) = judge(&p, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(uaf), report: String::new(), ..Default::default() }, &ReachabilitySignals::default());
        assert!(!ok && why.contains("inflate() is on none of its stacks"), "{why}");
    }

    /// An input a fuzzing campaign found is judged by its innermost frame
    /// in the project, the family's own kinds, and nothing that shows no
    /// place; a driver keeps the path rule.
    #[test]
    fn the_own_place_rule() {
        use ngnomes_core::domain::{CrashSignature, ReachabilitySignals};
        let rec = || {
            let mut c = candidate();
            (c.function_name, c.primary_location.file, c.family) = ("rec_body".into(), PathBuf::from("src/rec.c"), CweFamily::Spatial);
            c.description = "rec_parse hands the record to rec_body, whose memcpy overflows".into();
            let scope = vec!["rec_body".into(), "rec_parse".into(), "rec_read".into(), "rec_len".into()];
            Target { candidate: c, file: "src/rec.c".into(), function: "rec_body".into(), range: (6, 18), landmark_lines: vec![14], scope_functions: scope, place: Place::Own, record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() }
        };
        let none = ReachabilitySignals::default();
        let run = |t: &Target, tool: &str, kind: &str, frames: &[&str]| {
            let outcome = match tool { "timeout" => ReproOutcome::HangTimeout, _ => ReproOutcome::SanitizerError };
            let sig = CrashSignature { tool: tool.into(), kind: kind.into(), frames: frames.iter().map(|f| f.to_string()).collect(), headline: format!("ERROR: {kind} on unknown address 0x602000000010") };
            judge(t, &Observed { outcome, signature: Some(sig), report: String::new(), ..Default::default() }, &none)
        };
        let own = rec();
        let overflow = |frames: &[&str]| run(&own, "asan", "heap-buffer-overflow", frames);
        let ok = |v: (bool, String)| assert!(v.0, "{}", v.1);
        let no = |v: (bool, String), word: &str| assert!(!v.0 && v.1.contains(word), "{word}: {}", v.1);
        ok(overflow(&["rec_body src/rec.c:14", "rec_parse src/rec.c:21", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:5"]));
        ok(overflow(&["rec_parse src/rec.c:14", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:5"]));
        ok(overflow(&["rec_len src/rec.c:40", "rec_body src/rec.c:12", "rec_parse src/rec.c:21"]));
        no(overflow(&["rec_len src/rec.c:40", "rec_read src/rec.c:60"]), "not rec_body() or a function at most two calls below it");
        // At most two calls below it, by the run's own stack, wherever the
        // harness came into the project.
        let harness = "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:5";
        let deep = overflow(&["rec_read src/rec.c:60", "rec_copy src/rec.c:70", "rec_body src/rec.c:12", "rec_parse src/rec.c:21", harness]);
        assert!(deep.0 && deep.1.contains("in rec_read src/rec.c:60, below rec_body src/rec.c:12"), "{}", deep.1);
        ok(overflow(&["rec_read src/rec.c:60", "rec_copy src/rec.c:70", "rec_body src/rec.c:12", harness]));
        // Three calls down is another function's fault, whoever is on the stack above it.
        no(overflow(&["rec_read src/rec.c:60", "rec_next src/rec.c:30", "rec_copy src/rec.c:70", "rec_body src/rec.c:12", "rec_parse src/rec.c:21", harness]), "the fault is elsewhere");
        // A call the harness made from its own callback is the harness's.
        no(overflow(&["rec_read src/rec.c:60", "on_record .ngnomes-repro/fuzz-1c9e04aa.c:3", "rec_body src/rec.c:12", "rec_parse src/rec.c:21", harness]), "the fault is elsewhere");
        // A use after release faults wherever the stale pointer is next used.
        // For the temporal family the stack that released the block places it
        // too, read by the same rule: a release made too early is the defect.
        let temporal = Target { candidate: VulnerabilityCandidate { family: CweFamily::Temporal, ..own.candidate.clone() }, ..own.clone() };
        let freed = |t: &Target, kind: &str, frames: &[&str], released: &[&str]| {
            let sig = CrashSignature { tool: "asan".into(), kind: kind.into(), frames: frames.iter().map(|f| f.to_string()).collect(), headline: format!("ERROR: AddressSanitizer: {kind} on address 0x602000000010") };
            judge(t, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig), released: released.iter().map(|f| f.to_string()).collect(), ..Default::default() }, &none)
        };
        let reader = ["rec_read src/rec.c:60", "rec_next src/rec.c:30", harness];
        let early = freed(&temporal, "heap-use-after-free", &reader, &["rec_free src/rec.c:80", "rec_drop src/rec.c:85", "rec_body src/rec.c:16", "rec_parse src/rec.c:20", harness]);
        assert!(early.0 && early.1.contains("in rec_read src/rec.c:60, of a block released in rec_free src/rec.c:80, below rec_body src/rec.c:16"), "{}", early.1);
        let itself = freed(&temporal, "heap-use-after-free", &reader, &["rec_body src/rec.c:16", "rec_parse src/rec.c:20", harness]);
        assert!(itself.0 && itself.1.contains("of a block released in rec_body src/rec.c:16"), "{}", itself.1);
        no(freed(&temporal, "heap-use-after-free", &reader, &["rec_other src/rec.c:90", "rec_parse src/rec.c:20", harness]), "the block was not released by rec_body() or at most two calls below it");
        no(freed(&temporal, "heap-use-after-free", &reader, &["rec_free src/rec.c:80", "rec_drop src/rec.c:85", "rec_flush src/rec.c:88", "rec_body src/rec.c:16", harness]), "not released by rec_body()");
        no(freed(&temporal, "heap-use-after-free", &reader, &["LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:7"]), "not released by rec_body()");
        no(freed(&temporal, "heap-use-after-free", &reader, &[]), "not released by rec_body()");
        // A release stack cut before the harness's frames does not show who asked for the release.
        no(freed(&temporal, "heap-use-after-free", &reader, &["rec_free src/rec.c:80", "rec_body src/rec.c:16"]), "does not show the harness's call");
        // A harness that releases through the interface, then uses the
        // handle, made the use itself: the release function did what the
        // harness asked. Inside the same call, or where the facts give the
        // function no releasing role, the release stack places it.
        let closing = |facts: crate::observe::Facts| Target { function: "rec_close".into(), range: (78, 92), facts: Arc::new(facts), ..temporal.clone() };
        let dealloc = closing(crate::observe::Facts::default().with_deallocator("rec_close"));
        let close = ["rec_close src/rec.c:80", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:6"];
        let count = ["rec_count src/rec.c:60", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:7"];
        no(freed(&dealloc, "heap-use-after-free", &count, &close), "released when the harness called rec_close(), which releases what it is given, and used after that call returned");
        assert!(freed(&closing(Default::default()), "heap-use-after-free", &count, &close).0, "no releasing role by the facts");
        let within = ["rec_len src/rec.c:40", "rec_write src/rec.c:70", "rec_flush src/rec.c:75", "rec_close src/rec.c:88", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:6"];
        let own_call = freed(&dealloc, "heap-use-after-free", &within, &close);
        assert!(own_call.0 && own_call.1.contains("of a block released in rec_close src/rec.c:80"), "a use inside the release function's own call: {}", own_call.1);
        // The harness's call is read within the first OWN_FRAMES in-tree
        // frames of each stack, as the rule was made: past them, the
        // release stack does not show who asked for the release, and a use
        // stack does not show that the use ran inside the release's call.
        let helpers = |at: u32| (0..OWN_FRAMES as u32).map(move |i| format!("rec_step{i} src/rec.c:{}", at + i));
        let far_release: Vec<String> = std::iter::once("rec_body src/rec.c:16".to_string()).chain(helpers(100)).chain(["rec_parse src/rec.c:20".to_string(), harness.to_string()]).collect();
        let far_release: Vec<&str> = far_release.iter().map(String::as_str).collect();
        no(freed(&temporal, "heap-use-after-free", &reader, &far_release), "does not show the harness's call");
        assert!(freed(&temporal, "heap-use-after-free", &reader, &far_release[..2].iter().copied().chain([harness]).collect::<Vec<_>>()).0, "the same release with the harness's call within reach");
        let far_use: Vec<String> = std::iter::once("rec_len src/rec.c:40".to_string()).chain(helpers(200)).chain(["rec_close src/rec.c:88".to_string(), close[1].to_string()]).collect();
        let far_use: Vec<&str> = far_use.iter().map(String::as_str).collect();
        no(freed(&dealloc, "heap-use-after-free", &far_use, &close), "used after that call returned");
        // A stored record matched by its release stack is judged again by
        // its use: a change that moves the release out of rec_body and
        // leaves the stale read still fires; another use does not.
        let mut stored = ngnomes_core::domain::Reproducer::new(temporal.candidate.id);
        let uaf = ngnomes_core::domain::CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), frames: reader.iter().map(|f| f.to_string()).collect(), headline: String::new() };
        stored.runs = vec![RunRecord { build_command: "cc r.c".into(), matched_expected: true, campaign: Some(0), signature: Some(uaf), ..Default::default() }];
        let replayed = temporal.clone().for_record(&stored);
        assert_eq!(replayed.record_use.as_deref(), Some("rec_read"));
        let moved = ["rec_free src/rec.c:80", "rec_parse src/rec.c:22", harness];
        no(freed(&temporal, "heap-use-after-free", &reader, &moved), "not released by rec_body()");
        let still = freed(&replayed, "heap-use-after-free", &reader, &moved);
        assert!(still.0 && still.1.contains("the use the record matched"), "{}", still.1);
        no(freed(&replayed, "heap-use-after-free", &["rec_other src/rec.c:90", "rec_next src/rec.c:30", harness], &moved), "not released by rec_body()");
        // A record matched by its use's own stack, or a driver's, carries none.
        stored.runs[0].signature.as_mut().unwrap().frames = vec!["rec_len src/rec.c:40".into(), "rec_body src/rec.c:12".into(), harness.into()];
        assert_eq!(temporal.clone().for_record(&stored).record_use, None);
        stored.runs[0].campaign = None;
        assert_eq!(temporal.clone().for_record(&stored).record_use, None);
        // Only a use after free is placed so, and only for the temporal family.
        no(freed(&temporal, "double-free", &reader, &["rec_body src/rec.c:16", "rec_parse src/rec.c:20", harness]), "the fault is elsewhere");
        let pointer = Target { candidate: VulnerabilityCandidate { family: CweFamily::Pointer, expected_signal: ExpectedSignal::Asan, ..own.candidate.clone() }, ..own.clone() };
        let pointed = freed(&pointer, "heap-use-after-free", &reader, &["rec_body src/rec.c:16", "rec_parse src/rec.c:20", harness]);
        assert!(!pointed.0 && !pointed.1.contains("released"), "{}", pointed.1);
        // The harness's own use of a block the target released is the harness's.
        no(freed(&temporal, "heap-use-after-free", &["LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:9"], &["rec_body src/rec.c:16", harness]), "raised by the harness itself");
        // A function the text names, on the path, faulting on its own line.
        no(overflow(&["rec_parse src/rec.c:21", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:5"]), "the fault is elsewhere");
        no(overflow(&["LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:9", "rec_body src/rec.c:12"]), "raised by the harness itself");
        no(overflow(&[]), "no frame in the project");
        // UBSan's own place: by its line.
        let ub = |frames: &[&str]| run(&Target { candidate: VulnerabilityCandidate { family: CweFamily::Integer, expected_signal: ExpectedSignal::Ubsan, ..own.candidate.clone() }, ..own.clone() }, "ubsan", "signed-integer-overflow", frames);
        ok(ub(&["? src/rec.c:12"]));
        no(ub(&["? src/rec.c:52", "rec_other src/rec.c:52"]), "the fault is elsewhere");
        // A NULL dereference is no overflow and no use after free.
        let segv = |family: CweFamily| {
            let t = Target { candidate: VulnerabilityCandidate { family, expected_signal: ExpectedSignal::Crash, ..own.candidate.clone() }, ..own.clone() };
            let sig = CrashSignature { tool: "asan".into(), kind: "SEGV".into(), frames: vec!["rec_body src/rec.c:9".into()], headline: "==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000008 (pc 0x1 bp 0x2 sp 0x3 T0)".into() };
            judge(&t, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig), report: String::new(), ..Default::default() }, &none)
        };
        no(segv(CweFamily::Spatial), "zero page");
        no(segv(CweFamily::Temporal), "zero page");
        ok(segv(CweFamily::Pointer));
        no(segv(CweFamily::Resource), "zero page");
        // A recursion that exhausts the stack is no buffer overflow, though ASan calls it one.
        let recursion = &["rec_body src/rec.c:9", "rec_body src/rec.c:12", "rec_body src/rec.c:12"];
        no(run(&own, "asan", "stack-overflow", recursion), "stack exhausted by unbounded recursion");
        let unbounded = Target { candidate: VulnerabilityCandidate { family: CweFamily::Resource, expected_signal: ExpectedSignal::Crash, ..own.candidate.clone() }, ..own.clone() };
        ok(run(&unbounded, "asan", "stack-overflow", recursion));
        // Unbounded recursion shows as nothing else: not a NULL dereference, nor a SEGV elsewhere in memory.
        no(run(&unbounded, "asan", "null-pointer", &["rec_body src/rec.c:9"]), "shows as the stack exhausted");
        no(run(&unbounded, "asan", "SEGV", &["rec_body src/rec.c:9"]), "shows as the stack exhausted");
        ok(run(&own, "asan", "stack-buffer-overflow", &["rec_body src/rec.c:9"]));
        assert!(run(&Target { place: Place::Path, ..own.clone() }, "asan", "stack-overflow", recursion).0, "a driver's run is judged as before");
        // A leak and a hang show no place.
        let resource = Target { candidate: VulnerabilityCandidate { family: CweFamily::Resource, expected_signal: ExpectedSignal::Crash, ..own.candidate.clone() }, ..own.clone() };
        no(run(&resource, "lsan", "leak", &["rec_body src/rec.c:10"]), "leak");
        let hang = Target { candidate: VulnerabilityCandidate { family: CweFamily::Resource, expected_signal: ExpectedSignal::Hang, ..own.candidate.clone() }, ..own.clone() };
        no(run(&hang, "timeout", "hang", &[]), "ran out of time");
        // The report the verified claim predicts, outside the family's kinds:
        // where the candidate itself raises it, not in a function below it,
        // and never a NULL dereference for a family it is not.
        let predicting = |report: &str| {
            let mut c = own.candidate.clone();
            c.verification.get_or_insert_with(Default::default).predicted_report = report.into();
            Target { candidate: c, ..own.clone() }
        };
        let invalid = predicting("ubsan invalid-value");
        assert!(run(&invalid, "ubsan", "invalid-value", &["rec_body src/rec.c:14"]).1.contains("the report the verified claim predicts"));
        no(run(&invalid, "ubsan", "invalid-value", &["rec_len src/rec.c:40", "rec_body src/rec.c:12"]), "does not fit the spatial family");
        no(run(&own, "ubsan", "invalid-value", &["rec_body src/rec.c:14"]), "does not fit the spatial family");
        let segv_predicted = predicting("asan SEGV");
        let sig = CrashSignature { tool: "asan".into(), kind: "SEGV".into(), frames: vec!["rec_body src/rec.c:9".into()], headline: "==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000008 (pc 0x1 bp 0x2 sp 0x3 T0)".into() };
        no(judge(&segv_predicted, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig), report: String::new(), ..Default::default() }, &none), "zero page");
        // No family takes every kind.
        let input = Target { candidate: VulnerabilityCandidate { family: CweFamily::Input, ..own.candidate.clone() }, ..own.clone() };
        no(run(&input, "asan", "heap-buffer-overflow", &["rec_body src/rec.c:14"]), "does not fit the input family");
        no(run(&own, "asan", "heap-use-after-free", &["rec_body src/rec.c:14"]), "does not fit the spatial family");

        // A driver keeps the path rule: an ancestor on the path places it.
        let path = Target { place: Place::Path, ..own.clone() };
        ok(run(&path, "asan", "heap-buffer-overflow", &["rec_read src/rec.c:60", "rec_body src/rec.c:12"]));
        // A stored record says which rule its replay is judged by.
        let mut record = ngnomes_core::domain::Reproducer::new(own.candidate.id);
        record.runs = vec![RunRecord { build_command: "cc r.c".into(), matched_expected: true, ..Default::default() }];
        assert_eq!(own.clone().for_record(&record).place, Place::Path);
        record.runs[0].campaign = Some(0);
        assert_eq!(path.clone().for_record(&record).place, Place::Own);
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
        let sh = crate::agent::header(&c, &r, "-g", true, false);
        assert!(sh.contains("/usr/lib/*/libfoo.so*"));
        // A file an earlier version stored with a header is the file as it ran
        // without it, a header whose comment a command's `*/` ended early too.
        let body = "int main(void) { return 0; } /* done */\n";
        for stored in [format!("{h}{body}"), format!("{}{body}", h.replace("*\\/", "*/"))] {
            assert_eq!(crate::agent::without_header(&stored), body);
        }
        // A script's: its `#!` line, which the header pushed off the first, is its first again.
        let script = "#!/bin/bash\nset -e\n\n./r\n";
        assert_eq!(crate::agent::without_header(&format!("{sh}{script}")), script);
        assert_eq!(crate::agent::without_header(&crate::agent::headed(script, &sh)), script, "a header after its `#!` line");
        assert!(crate::agent::headed(script, &sh).starts_with("#!/bin/bash\n# nGnomes minimal reproducer"));
        for plain in ["int x;\n", "#!/bin/sh\n./r\n", "# a comment of the script's own\n./r\n"] {
            assert_eq!(crate::agent::without_header(plain), plain);
        }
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

    /// A run hands its program's output to no other command, in the run
    /// command or a script of the reproducer's it runs: the tool refuses
    /// it before anything runs, and says that the harness reads the
    /// output whole itself.
    #[tokio::test]
    async fn a_run_that_filters_its_programs_output_is_refused() {
        let sb = Arc::new(ScriptedSandbox::new());
        let state: SharedState = Arc::default();
        let (ev, _) = evidence();
        let run = RunReproducer { sandbox: sb.clone(), state: state.clone(), target: target(), settings: settings(), evidence: ev };
        let r = run.call(json!({"build": "cc .ngnomes-repro/repro.c -o .ngnomes-repro/repro", "run": ".ngnomes-repro/repro 2>&1 | head -30"})).await.unwrap();
        assert!(r.content.contains("refused: the output of `.ngnomes-repro/repro` goes into a pipe to `head -30`: the harness reads the program's output whole"), "{}", r.content);
        state.lock().unwrap().files.push((".ngnomes-repro/run.sh".to_string(), "#!/bin/sh\n.ngnomes-repro/repro | sed s/inflate_fast/inflate/\n".to_string()));
        let r = run.call(json!({"build": "", "run": "sh .ngnomes-repro/run.sh"})).await.unwrap();
        assert!(r.content.contains("goes into a pipe to `sed s/inflate_fast/inflate/`"), "{}", r.content);
        assert!(sb.commands().is_empty(), "nothing is built or run: {:?}", sb.commands());
        // Input fed through a pipe, and output sent nowhere, stay.
        assert_eq!(files_refused(&settings(), "", "printf 'x' | .ngnomes-repro/repro 2>/dev/null", &[]), None);
    }

    // ---- where a driver's report is placed --------------------------------

    /// A driver's target for the place rules: `rec_body` in `src/rec.c`,
    /// lines 6 to 18, on the path from `rec_parse`, in a tree of
    /// `src/rec.c` and `src/rec_util.c`.
    fn rec_target(family: CweFamily, expected: ExpectedSignal) -> Target {
        let mut c = candidate();
        (c.function_name, c.primary_location.file, c.family, c.expected_signal) = ("rec_body".into(), PathBuf::from("src/rec.c"), family, expected);
        let facts = crate::observe::Facts::default().with_files(&["src/rec.c", "src/rec_util.c"]);
        let scope = ["rec_body", "rec_parse", "rec_len", "rec_read", "rec_walk", "io_reply"].map(String::from).to_vec();
        Target { candidate: c, file: "src/rec.c".into(), function: "rec_body".into(), range: (6, 18), landmark_lines: vec![14], scope_functions: scope, place: Place::Path, record_use: None, variant: Variant::AddressUndefined, facts: Arc::new(facts), ties: Ties { landmarks: vec![14], ..Ties::default() } }
    }

    /// A run's output read as a run reads it, against `rec_target`'s tree.
    fn read(stderr: &str) -> Observed {
        let out = ngnomes_sandbox::CommandOutput { command: "./r".into(), exit_code: Some(1), timed_out: false, refused: false, stdout: String::new(), stderr: stderr.into(), duration_ms: 1 };
        outcome::parse(&out, &["/work", REPRO_DIR, "src/rec.c", "src/rec_util.c"])
    }

    /// An AddressSanitizer report of `kind` with one stack, `#1` up.
    fn asan(kind: &str, frames: &[&str]) -> String {
        let stack: Vec<String> = frames.iter().enumerate().map(|(i, f)| format!("    #{} 0x{i}1 in {f}", i + 1)).collect();
        format!("==7==ERROR: AddressSanitizer: {kind} on address 0x602000000010 at pc 0x55 bp 0x7f sp 0x7f\nWRITE of size 4 at 0x602000000010 thread T0\n    #0 0x1 in __asan_memcpy ../../../../src/libsanitizer/asan/asan_interceptors.cpp:22\n{}\n\nSUMMARY: AddressSanitizer: {kind}\n", stack.join("\n"))
    }

    /// A UBSan report at `place` with its stack.
    fn ubsan(message: &str, place: &str, frames: &[&str]) -> String {
        let stack: Vec<String> = frames.iter().enumerate().map(|(i, f)| format!("    #{i} 0x{i}1 in {f}")).collect();
        format!("{place}:9: runtime error: {message}\n{}\n\n", stack.join("\n"))
    }

    fn no_coverage() -> ngnomes_core::domain::ReachabilitySignals {
        Default::default()
    }

    /// Coverage from a dump that held the project's counters.
    fn counted(function_reached: bool, lines_reached: &[u32]) -> ngnomes_core::domain::ReachabilitySignals {
        ngnomes_core::domain::ReachabilitySignals { known: true, file_reached: true, function_reached, lines_expected: vec![14], lines_reached: lines_reached.to_vec(), project_counters: true, ..Default::default() }
    }

    const MAIN: &str = "main /work/.ngnomes-repro/repro.c:9";

    /// A SEGV on the zero page is a NULL dereference: under the path rule
    /// as under the own-place rule it reproduces no use after free. An
    /// access out of bounds through a NULL base is still an overflow's.
    #[test]
    fn a_segv_on_the_zero_page_is_no_use_after_free() {
        let report = "==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000008 (pc 0x55 bp 0x7f sp 0x7f T0)\n==7==The signal is caused by a READ memory access.\n==7==Hint: address points to the zero page.\n    #0 0x1 in rec_body /work/src/rec.c:12:5\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:9\n\nSUMMARY: AddressSanitizer: SEGV /work/src/rec.c:12:5 in rec_body\n";
        let obs = read(report);
        let judged = |family: CweFamily| judge(&rec_target(family, ExpectedSignal::Asan), &obs, &no_coverage());
        let (ok, why) = judged(CweFamily::Temporal);
        assert!(!ok && why.contains("on the zero page is a NULL dereference, not a use after free"), "{why}");
        for family in [CweFamily::Pointer, CweFamily::Resource, CweFamily::Spatial] {
            assert!(judged(family).0, "{family:?}: {}", judged(family).1);
        }
        // A wild address is not the zero page.
        let wild = read(&report.replace("0x000000000008", "0x602000040000").replace("==7==Hint: address points to the zero page.\n", ""));
        assert!(judge(&rec_target(CweFamily::Temporal, ExpectedSignal::Asan), &wild, &no_coverage()).0);
    }

    /// A report is placed by the path of the file its frame lies in: in a
    /// tree with two `utils.c`, a fault in the other one, at a line of the
    /// candidate's range or in a function of its name, is no frame of the
    /// candidate, by the path rule or the own-place rule, and does not show
    /// that the candidate ran. Moved through a fix's hunks, the candidate's
    /// range would no longer cover that line and the same report, which the
    /// fix never touched, would read as silenced.
    #[test]
    fn a_report_in_a_namesake_file_is_not_the_candidates() {
        let mut t = rec_target(CweFamily::Spatial, ExpectedSignal::Asan);
        (t.candidate.function_name, t.candidate.primary_location.file) = ("avcodec_align_dimensions2".into(), PathBuf::from("libavcodec/utils.c"));
        (t.file, t.function, t.range, t.scope_functions) = ("libavcodec/utils.c".into(), "avcodec_align_dimensions2".into(), (500, 600), vec!["avcodec_align_dimensions2".into()]);
        t.facts = Arc::new(crate::observe::Facts::default().with_files(&["libavcodec/utils.c", "libavformat/utils.c"]));
        let markers = tree_markers("/work", &t);
        let run = |frame: &str| {
            let out = ngnomes_sandbox::CommandOutput { command: "./r".into(), exit_code: Some(1), timed_out: false, refused: false, stdout: String::new(), stderr: asan("heap-buffer-overflow", &[frame, MAIN]), duration_ms: 1 };
            outcome::parse(&out, &markers)
        };
        let other = run("ff_read_frame_flush /work/libavformat/utils.c:550");
        let (ok, why) = judge(&t, &other, &no_coverage());
        assert!(!ok && why.contains("no project frame is in avcodec_align_dimensions2"), "{why}");
        let mut reach = no_coverage();
        ran_by_frames(&t, &other, &mut reach);
        assert!(!reach.function_reached && !reach.known, "a namesake's frame shows nothing of the candidate");
        let own = run("avcodec_align_dimensions2 /work/libavcodec/utils.c:550");
        assert!(judge(&t, &own, &no_coverage()).0, "{}", judge(&t, &own, &no_coverage()).1);
        // By the own-place rule too: a static of the candidate's name in another file.
        let mut decode = t.own();
        (decode.function, decode.file, decode.range) = ("decode_frame".into(), "libavcodec/utils.c".into(), (100, 200));
        let static_elsewhere = run("decode_frame /work/libavformat/utils.c:900");
        let (ok, why) = judge(&decode, &static_elsewhere, &no_coverage());
        assert!(!ok && why.contains("which is not decode_frame()"), "{why}");
    }

    /// A driver is written for one claim: its report is the claim's where
    /// the candidate's function is on the report's own stack, at any depth,
    /// by name in its file or at one of its lines. A frame elsewhere in its
    /// file or on its path no longer places it alone, nor does a function
    /// of its name in another file or the driver's own. The function a
    /// corrected verdict names counts as the candidate's.
    #[test]
    fn a_drivers_report_is_placed_by_the_candidate_on_its_own_stack() {
        let t = rec_target(CweFamily::Spatial, ExpectedSignal::Asan);
        let judged = |t: &Target, frames: &[&str]| judge(t, &read(&asan("heap-buffer-overflow", frames)), &no_coverage());
        let deep = ["rec_hex /work/src/rec_util.c:90", "rec_utf16 /work/src/rec_util.c:80", "rec_string /work/src/rec_util.c:70", "rec_fmt /work/src/rec.c:60", "rec_body /work/src/rec.c:12", MAIN];
        let (ok, why) = judged(&t, &deep);
        assert!(ok && why.contains("MATCH"), "four calls below the candidate: {why}");
        assert!(!judged(&t.own(), &deep).0, "a campaign's input is held to two calls below");
        for (frames, what) in [
            (&["rec_len /work/src/rec.c:40", MAIN][..], "another function of its file"),
            (&["rec_parse /work/src/rec.c:25", MAIN][..], "its caller on the path"),
            (&["rec_body /work/src/rec_util.c:12", MAIN][..], "a function of its name in another file"),
            (&["rec_len /work/src/rec.c:40", "rec_body /work/.ngnomes-repro/repro.c:3"][..], "the driver's function of its name"),
        ] {
            let (ok, why) = judged(&t, frames);
            assert!(!ok && why.contains("rec_body() is not on the report's own stack"), "{what}: {why}");
        }
        // A static the compiler folded into its caller keeps its lines.
        assert!(judged(&t, &["rec_parse /work/src/rec.c:14", MAIN]).0);
        // UBSan's own line, with no stack, inside the candidate's lines.
        let o = read("/work/src/rec.c:12:9: runtime error: index 9 out of bounds for type 'int [8]'\n");
        assert!(judge(&t, &o, &no_coverage()).0, "{:?}", o.signature);
        // The function the corrected verdict names, in another file and on no path.
        let mut corrected = t.clone();
        corrected.ties.corrected = Some(Site { function: "rec_scan".into(), file: "src/rec_util.c".into(), range: (30, 50) });
        let scanned = ["rec_scan /work/src/rec_util.c:40", MAIN];
        assert!(!judged(&t, &scanned).0);
        let (ok, why) = judged(&corrected, &scanned);
        assert!(ok, "{why}");
        let (ok, why) = judged(&corrected, &["rec_len /work/src/rec.c:40", MAIN]);
        assert!(!ok && why.contains("nor rec_scan(), which the corrected verdict names"), "{why}");
    }

    /// A function that returns a wrong value faults where its caller uses
    /// it (CWE-476, CWE-682): a fault in a direct caller of the candidate,
    /// on a line the verifier quoted that uses what the candidate returned,
    /// is the candidate's. Another line of the caller is not.
    #[test]
    fn the_value_the_candidate_returned_places_a_fault_in_its_caller() {
        let mut t = rec_target(CweFamily::Pointer, ExpectedSignal::Ubsan);
        t.ties.returned = vec![("src/rec.c".into(), 43)];
        let null = |line: u32| read(&ubsan("member access within null pointer of type 'struct rec'", &format!("/work/src/rec.c:{line}"), &[&format!("rec_open /work/src/rec.c:{line}"), MAIN]));
        let (ok, why) = judge(&t, &null(43), &no_coverage());
        assert!(ok && why.contains("placed by the value rec_body() returned"), "{why}");
        let (ok, why) = judge(&t, &null(44), &no_coverage());
        assert!(!ok && why.contains("not on the report's own stack"), "{why}");
        // The line is the caller's, in its own file.
        t.ties.returned = vec![("src/rec_util.c".into(), 43)];
        assert!(!judge(&t, &null(43), &no_coverage()).0);
    }

    /// A call through a null function pointer faults fetching the
    /// instruction at address zero, and the frame-pointer unwinder drops
    /// the frame that made the call: the innermost frame is its caller, at
    /// the line that called it. Such a report is the candidate's where that
    /// line calls the candidate. Not with any other program counter, nor at
    /// another line.
    #[test]
    fn a_call_through_a_null_function_pointer_is_placed_by_the_line_that_calls_the_candidate() {
        let mut t = rec_target(CweFamily::Pointer, ExpectedSignal::Asan);
        t.ties.calls = vec![("src/rec.c".into(), 30)];
        let segv = |pc: &str, line: u32| read(&format!("==7==ERROR: AddressSanitizer: SEGV on unknown address {pc} (pc {pc} bp 0x7ffd sp 0x7ffd T0)\n==7==The signal is caused by a READ memory access.\n==7==Hint: pc points to the zero page.\n    #0 {pc}  (<unknown module>)\n    #1 0x55 in rec_comment /work/src/rec.c:{line}:9\n    #2 0x56 in {MAIN}\n\nSUMMARY: AddressSanitizer: SEGV (<unknown module>)\n"));
        let (ok, why) = judge(&t, &segv("0x000000000000", 30), &no_coverage());
        assert!(ok && why.contains("placed by a call through a null function pointer"), "{why}");
        assert!(!judge(&t, &segv("0x000055550000", 30), &no_coverage()).0, "a wild jump elsewhere");
        assert!(!judge(&t, &segv("0x000000000000", 31), &no_coverage()).0, "a line that does not call the candidate");
    }

    /// An assertion a library outside the tree raises, with no frame of
    /// the project on its stack, is placed only by coverage, from a dump
    /// that held the project's counters, of the candidate's landmark lines
    /// in the same run. An assertion of the tree's own is placed by its
    /// stack.
    #[test]
    fn an_assertion_raised_outside_the_tree_is_placed_only_by_coverage_of_the_landmark() {
        let t = rec_target(CweFamily::Input, ExpectedSignal::Assertion);
        let asserted = |at: &str| {
            let out = ngnomes_sandbox::CommandOutput { command: "./r".into(), exit_code: Some(134), timed_out: false, refused: false, stdout: String::new(), stderr: format!("repro: {at}: io_reply: Assertion `!left' failed.\n"), duration_ms: 1 };
            outcome::parse(&out, &["/work", REPRO_DIR, "src/rec.c", "src/rec_util.c"])
        };
        let outside = asserted("../../lib/io.c:673");
        let (ok, why) = judge(&t, &outside, &counted(true, &[14]));
        assert!(ok && why.contains("placed by coverage") && why.contains("landmark lines 14 ran"), "{why}");
        assert!(!judge(&t, &outside, &no_coverage()).0, "no coverage");
        assert!(!judge(&t, &outside, &counted(true, &[])).0, "the landmark did not run");
        let plain = ngnomes_core::domain::ReachabilitySignals { project_counters: false, ..counted(true, &[14]) };
        assert!(!judge(&t, &outside, &plain).0, "a dump without the project's counters");
        // A frame of the project on its stack: the stack places it, and it is not the candidate.
        let mut through = outside.clone();
        through.signature.as_mut().unwrap().frames.push("rec_len src/rec.c:40".into());
        assert!(!judge(&t, &through, &counted(true, &[14])).0);
        // The tree's own assertion, in another of its functions.
        assert!(!judge(&t, &asserted("src/rec_util.c:73"), &counted(true, &[14])).0);
    }

    /// A NULL a candidate left in a member is dereferenced where the member
    /// is read: a UBSan null-pointer access counts where a function on its
    /// stack reads a member, by the facts, that the candidate or a function
    /// it calls writes, and only with coverage from a dump that held the
    /// project's counters showing the candidate ran.
    #[test]
    fn a_null_member_access_is_placed_by_a_member_the_candidate_writes_with_coverage_that_it_ran() {
        let mut t = rec_target(CweFamily::Pointer, ExpectedSignal::Ubsan);
        t.ties.readers = vec![Reader { function: "rec_use".into(), file: "src/rec_util.c".into(), member: "rec.child".into() }];
        let stack = ["rec_use /work/src/rec_util.c:70", "rec_walk /work/src/rec_util.c:80", MAIN];
        let null = read(&ubsan("member access within null pointer of type 'struct rec'", "/work/src/rec_util.c:70", &stack));
        let (ok, why) = judge(&t, &null, &counted(true, &[]));
        assert!(ok && why.contains("placed by a member left NULL") && why.contains("rec_use() on the stack reads rec.child"), "{why}");
        assert!(!judge(&t, &null, &no_coverage()).0, "a run without coverage");
        let plain = ngnomes_core::domain::ReachabilitySignals { project_counters: false, ..counted(true, &[]) };
        assert!(!judge(&t, &null, &plain).0, "a dump without the project's counters");
        let (ok, why) = judge(&t, &null, &counted(false, &[]));
        assert!(!ok && why.contains("never ran"), "coverage that says the candidate never ran: {why}");
        // The reader is not on the stack.
        let elsewhere = read(&ubsan("member access within null pointer of type 'struct rec'", "/work/src/rec_util.c:90", &["rec_dump /work/src/rec_util.c:90", "rec_walk /work/src/rec_util.c:80", MAIN]));
        assert!(!judge(&t, &elsewhere, &counted(true, &[])).0);
        // A promoted candidate's run was made for another: its coverage says nothing of this one.
        let mut promoted = t.clone();
        promoted.ties.promoted = true;
        assert!(!judge(&promoted, &null, &counted(true, &[])).0);
    }

    /// A frame shows the candidate ran only where it is the candidate's, in
    /// its own file: a function of its name in another file (a static each
    /// file defines) neither overrides valid coverage that says it never
    /// ran nor stands in for coverage that it did, which the ties held to
    /// such coverage read.
    #[test]
    fn a_frame_shows_the_candidate_ran_only_in_its_own_file() {
        let mut t = rec_target(CweFamily::Pointer, ExpectedSignal::Ubsan);
        t.ties.readers = vec![Reader { function: "rec_use".into(), file: "src/rec_util.c".into(), member: "rec.child".into() }];
        let null = |candidate_frame: &str| read(&ubsan("member access within null pointer of type 'struct rec'", "/work/src/rec_util.c:70", &["rec_use /work/src/rec_util.c:70", candidate_frame, MAIN]));
        let namesake = null("rec_body /work/src/rec_util.c:20");
        let mut reach = counted(false, &[]);
        ran_by_frames(&t, &namesake, &mut reach);
        assert!(!reach.function_reached, "a function of its name in another file");
        let (ok, why) = judge(&t, &namesake, &reach);
        assert!(!ok && why.contains("never ran"), "valid coverage that it never ran stands: {why}");
        // Its own frame, by name or by a line of its range, shows that it ran.
        for frame in ["rec_body /work/src/rec.c:12", "rec_inlined /work/src/rec.c:14"] {
            let mut reach = counted(false, &[]);
            ran_by_frames(&t, &null(frame), &mut reach);
            assert!(reach.function_reached && reach.file_reached, "{frame}");
        }
    }

    /// LeakSanitizer's report of every block a run leaked: whole stacks,
    /// `(direct, frames)` per record.
    fn leaked(records: &[(bool, &[&str])]) -> String {
        let mut s = String::from("==9==ERROR: LeakSanitizer: detected memory leaks\n\n");
        for (direct, frames) in records {
            s.push_str(&format!("{} leak of 16 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:69\n", if *direct { "Direct" } else { "Indirect" }));
            for (i, f) in frames.iter().enumerate() {
                s.push_str(&format!("    #{} 0x4{i} in {f}\n", i + 1));
            }
            s.push('\n');
        }
        s.push_str("SUMMARY: AddressSanitizer: 32 byte(s) leaked in 2 allocation(s).\n");
        s
    }

    /// A leak is the candidate's where a direct record, one nothing points
    /// at any more, was allocated under it, at any depth; where no record
    /// is direct (a cycle), where every record with a frame of the
    /// project's was. LeakSanitizer never names the code that dropped the
    /// last pointer, so a leak also counts where valid coverage shows the
    /// candidate ran and its landmark line that calls a release did not,
    /// with a direct record of the project's: a landmark that releases
    /// nothing says nothing of a release. Blocks only the driver allocated
    /// are its own, and a cut report settles nothing.
    #[test]
    fn a_leak_is_placed_by_the_records_that_say_whose_blocks_leaked() {
        let t = rec_target(CweFamily::Resource, ExpectedSignal::Asan);
        let deep: Vec<String> = (0..9).map(|i| format!("rec_fmt{i} /work/src/rec_util.c:{}", 10 + i)).chain(["rec_body /work/src/rec.c:12".to_string(), MAIN.to_string()]).collect();
        let deep: Vec<&str> = deep.iter().map(String::as_str).collect();
        let other = ["rec_new /work/src/rec_util.c:5", "rec_parse /work/src/rec.c:25", MAIN];
        let judged = |t: &Target, records: &[(bool, &[&str])], reach: &ngnomes_core::domain::ReachabilitySignals| judge(t, &read(&leaked(records)), reach);
        let (ok, why) = judged(&t, &[(true, &deep)], &no_coverage());
        assert!(ok, "ten frames down a direct record: {why}");
        // A direct record elsewhere: an indirect one under the candidate hangs on another's block.
        let (ok, why) = judged(&t, &[(true, &other), (false, &deep)], &no_coverage());
        assert!(!ok && why.contains("a direct leak record must hold it"), "{why}");
        // No direct record: every record of the project's must hold it.
        assert!(judged(&t, &[(false, &deep), (false, &deep)], &no_coverage()).0);
        let (ok, why) = judged(&t, &[(false, &deep), (false, &other)], &no_coverage());
        assert!(!ok && why.contains("every leak record"), "{why}");
        // The driver's own blocks are its own report, and records whose
        // frames lie in no file of the tree place nothing.
        assert!(!judged(&t, &[(true, &["rec_main_alloc /work/.ngnomes-repro/repro.c:4", MAIN])], &no_coverage()).0);
        let generated = read(&leaked(&[(true, &["rec_table /work/gen/rec_table.c:5", MAIN])]));
        let why = placed_by_stacks(&t, &generated, generated.signature.as_ref().unwrap(), &no_coverage()).unwrap_err();
        assert!(why.contains("no leak record was allocated in the project's code"), "{why}");
        // The function a corrected verdict names, on the direct record.
        let mut corrected = t.clone();
        corrected.ties.corrected = Some(Site { function: "rec_new".into(), file: "src/rec_util.c".into(), range: (1, 9) });
        assert!(judged(&corrected, &[(true, &other)], &no_coverage()).0);
        // A reference dropped before its release, shown by coverage that
        // the candidate ran and its landmark line that releases did not.
        let (ok, why) = judged(&t, &[(true, &other)], &counted(true, &[]));
        assert!(!ok && why.contains("a direct leak record must hold it"), "a landmark that releases nothing (an early exit, the faulty line) is no release: {why}");
        let mut releasing = t.clone();
        releasing.ties.releases = vec![14];
        let (ok, why) = judged(&releasing, &[(true, &other)], &counted(true, &[]));
        assert!(ok && why.contains("placed by a reference dropped before its release") && why.contains("its release at line 14 did not"), "{why}");
        assert!(!judged(&releasing, &[(true, &other)], &counted(true, &[14])).0, "the release ran");
        assert!(!judged(&releasing, &[(true, &other)], &no_coverage()).0, "no coverage");
        assert!(!judged(&releasing, &[(true, &other)], &counted(false, &[])).0, "the candidate never ran");
        assert!(!judged(&releasing, &[(false, &other)], &counted(true, &[])).0, "no direct record");
        let driver_only = ["rec_main_alloc /work/.ngnomes-repro/repro.c:4", MAIN];
        assert!(!judged(&releasing, &[(true, &driver_only), (false, &other)], &counted(true, &[])).0, "the one direct record is the driver's own");
        releasing.ties.releases = vec![15];
        assert!(!judged(&releasing, &[(true, &other)], &counted(true, &[])).0, "a release line the coverage did not read");
        // A report cut through its records.
        let mut cut = read(&leaked(&[(true, &deep)]));
        cut.leaks.cut = true;
        let (ok, why) = judge(&t, &cut, &no_coverage());
        assert!(!ok && why.contains("the report was cut"), "{why}");
    }

    /// A leak the verified claim predicts outside the resource family is
    /// placed as any leak is, once its first record's innermost frame is
    /// the candidate's: by a direct record's allocation stack, a block
    /// nothing points at any more. An indirect block under the candidate
    /// hangs on a direct one allocated elsewhere, and a cut report says
    /// nothing of whose blocks leaked.
    #[test]
    fn a_predicted_leak_is_placed_by_the_leak_rule() {
        // A temporal claim (a block kept past its owner's life) whose verdict names the leak it ends in.
        let mut t = rec_target(CweFamily::Temporal, ExpectedSignal::Unknown);
        t.candidate.verification = Some(Verification { verdict: Some(ngnomes_core::domain::Verdict::Confirmed), predicted_report: "lsan leak".into(), ..Default::default() });
        let own = ["rec_body /work/src/rec.c:12", MAIN];
        let other = ["rec_new /work/src/rec_util.c:5", "rec_parse /work/src/rec.c:25", MAIN];
        let (ok, why) = judge(&t, &read(&leaked(&[(true, &own)])), &no_coverage());
        assert!(ok && why.contains("the report the verified claim predicts, raised in rec_body"), "{why}");
        let (ok, why) = judge(&t, &read(&leaked(&[(false, &own), (true, &other)])), &no_coverage());
        assert!(!ok && why.contains("a direct leak record must hold it"), "its first record the candidate's, the direct one another's: {why}");
        let mut cut = read(&leaked(&[(true, &own)]));
        cut.leaks.cut = true;
        let (ok, why) = judge(&t, &cut, &no_coverage());
        assert!(!ok && why.contains("the report was cut"), "{why}");
    }

    /// An AddressSanitizer use-after-free report: the use's stack, then
    /// the release and allocation stacks.
    fn freed(kind: &str, used: &[&str], released: &[&str], allocated: &[&str]) -> String {
        let stack = |frames: &[&str]| frames.iter().enumerate().map(|(i, f)| format!("    #{} 0x{i}2 in {f}\n", i + 1)).collect::<String>();
        let first = if kind == "double-free" { "==7==ERROR: AddressSanitizer: attempting double-free on 0x502000000010 in thread T0:\n".to_string() } else { format!("==7==ERROR: AddressSanitizer: {kind} on address 0x502000000018 at pc 0x55 bp 0x7f sp 0x7f\nREAD of size 8 at 0x502000000018 thread T0\n") };
        format!("{first}    #0 0x1 in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52\n{}\n0x502000000018 is located 8 bytes inside of 16-byte region [0x502000000010,0x502000000020)\nfreed by thread T0 here:\n    #0 0x7f1 in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52\n{}\npreviously allocated by thread T0 here:\n    #0 0x7f2 in malloc ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:69\n{}\nSUMMARY: AddressSanitizer: {kind}\n", stack(used), stack(released), stack(allocated))
    }

    /// A use after free and a double free are the candidate's where it is
    /// on the use, the release or the allocation stack, read whole. A use
    /// after free whose stacks do not hold it counts where valid coverage
    /// shows the candidate ran and a function on the use stack reads a
    /// member the candidate or a function it calls writes: the candidate
    /// left the pointer stale. A double free never does so.
    #[test]
    fn a_use_after_free_is_placed_by_its_use_release_or_allocation_stack() {
        let t = rec_target(CweFamily::Temporal, ExpectedSignal::Asan);
        let use_ = ["rec_read /work/src/rec_util.c:60", MAIN];
        let elsewhere = ["rec_free /work/src/rec_util.c:80", MAIN];
        let alloc = ["rec_new /work/src/rec_util.c:5", MAIN];
        let under = ["rec_free /work/src/rec_util.c:80", "rec_body /work/src/rec.c:16", MAIN];
        let judged = |t: &Target, report: String, reach| judge(t, &read(&report), &reach);
        assert!(judged(&t, freed("heap-use-after-free", &use_, &under, &alloc), no_coverage()).0, "released under the candidate");
        let made = ["rec_new /work/src/rec_util.c:5", "rec_body /work/src/rec.c:10", MAIN];
        assert!(judged(&t, freed("heap-use-after-free", &use_, &elsewhere, &made), no_coverage()).0, "allocated under it");
        let (ok, why) = judged(&t, freed("heap-use-after-free", &use_, &elsewhere, &alloc), no_coverage());
        assert!(!ok && why.contains("rec_body() is on none of its stacks"), "{why}");
        let again = ["rec_free /work/src/rec_util.c:80", "rec_parse /work/src/rec.c:25", MAIN];
        assert!(judged(&t, freed("double-free", &again, &under, &alloc), no_coverage()).0, "a double free released first under it");
        assert!(!judged(&t, freed("double-free", &again, &elsewhere, &alloc), no_coverage()).0);
        // A pointer left stale: a reader of a member the candidate writes, on the use stack.
        let mut stale = t.clone();
        stale.ties.readers = vec![Reader { function: "rec_read".into(), file: "src/rec_util.c".into(), member: "rec.next".into() }];
        let (ok, why) = judged(&stale, freed("heap-use-after-free", &use_, &elsewhere, &alloc), counted(true, &[]));
        assert!(ok && why.contains("placed by a pointer left stale") && why.contains("rec_read() on the stack reads rec.next"), "{why}");
        assert!(!judged(&stale, freed("heap-use-after-free", &use_, &elsewhere, &alloc), no_coverage()).0, "without coverage that it ran");
        let read_twice = ["rec_read /work/src/rec_util.c:60", "rec_parse /work/src/rec.c:25", MAIN];
        assert!(!judged(&stale, freed("double-free", &read_twice, &elsewhere, &alloc), counted(true, &[])).0, "a double free");
        // ThreadSanitizer's use after free: the free is the previous write, the allocation the block's location.
        let tsan = |freer: &str| format!("WARNING: ThreadSanitizer: heap-use-after-free (pid=7)\n  Read of size 8 at 0x7b0c00000010 by thread T2:\n    #0 rec_read /work/src/rec_util.c:60 (r+0x1)\n    #1 worker /work/.ngnomes-repro/repro.c:12 (r+0x2)\n\n  Previous write of size 8 at 0x7b0c00000010 by thread T1:\n    #0 free ../../../../src/libsanitizer/tsan/tsan_interceptors_posix.cpp:800 (libtsan.so.2+0x1)\n    #1 {freer} (r+0x3)\n    #2 writer /work/.ngnomes-repro/repro.c:23 (r+0x4)\n\n  Location is heap block of size 16 at 0x7b0c00000000 allocated by thread T1:\n    #0 malloc ../../../../src/libsanitizer/tsan/tsan_interceptors_posix.cpp:660 (libtsan.so.2+0x2)\n    #1 rec_new /work/src/rec_util.c:5 (r+0x5)\n    #2 writer /work/.ngnomes-repro/repro.c:22 (r+0x6)\n\nSUMMARY: ThreadSanitizer: heap-use-after-free /work/src/rec_util.c:60 in rec_read\n");
        let mut threaded = rec_target(CweFamily::Concurrency, ExpectedSignal::Tsan);
        threaded.variant = Variant::Thread;
        let o = read(&tsan("rec_body /work/src/rec.c:16"));
        assert_eq!((o.released.first().map(String::as_str), o.allocated.first().map(String::as_str)), (Some("rec_body src/rec.c:16"), Some("rec_new src/rec_util.c:5")));
        assert!(judge(&threaded, &o, &no_coverage()).0);
        assert!(!judge(&threaded, &read(&tsan("rec_drop /work/src/rec_util.c:85")), &no_coverage()).0);
    }

    /// A ThreadSanitizer data race: two access stacks, then the block.
    fn race(first: &[&str], second: &[&str]) -> String {
        let stack = |frames: &[&str]| frames.iter().enumerate().map(|(i, f)| format!("    #{i} {f} (r+0x{i})\n")).collect::<String>();
        format!("WARNING: ThreadSanitizer: data race (pid=7)\n  Read of size 4 at 0x7b0400000010 by thread T2:\n{}\n  Previous write of size 4 at 0x7b0400000010 by thread T1:\n{}\n  Location is heap block of size 64 at 0x7b0400000000 allocated by main thread:\n    #0 malloc ../../../../src/libsanitizer/tsan/tsan_interceptors_posix.cpp:660 (libtsan.so.2+0x2)\n    #1 rec_new /work/src/rec_util.c:5 (r+0x5)\n\nSUMMARY: ThreadSanitizer: data race /work/src/rec.c:30 in rec_get\n", stack(first), stack(second))
    }

    /// A data race is the candidate's where it is on either access's stack
    /// of the report the signature came from, read whole; its accesses in
    /// its file or on its path still place it first. A race on a coverage
    /// counter before it is the instrumentation's, and the report read is
    /// the one after it.
    #[test]
    fn a_race_is_placed_by_the_candidate_on_either_access_stack_of_its_own_report() {
        let mut t = rec_target(CweFamily::Concurrency, ExpectedSignal::Tsan);
        t.variant = Variant::Thread;
        let worker = "worker /work/.ngnomes-repro/repro.c:12";
        let shared = race(&["rec_get /work/src/rec.c:30", "rec_lookup /work/src/rec.c:40", "rec_body /work/src/rec.c:12", worker], &["rec_set /work/src/rec.c:50", "rec_store /work/src/rec_util.c:20", "rec_body /work/src/rec.c:14", worker]);
        let (ok, why) = judge(&t, &read(&shared), &no_coverage());
        assert!(ok, "the candidate three frames up both stacks: {why}");
        let other = race(&["rec_get /work/src/rec.c:30", "rec_lookup /work/src/rec.c:40", "rec_other /work/src/rec.c:70", worker], &["rec_set /work/src/rec.c:50", worker]);
        let (ok, why) = judge(&t, &read(&other), &no_coverage());
        assert!(!ok && why.contains("neither access's stack passes through rec_body()"), "accesses in its file, the candidate on neither stack: {why}");
        // A race on a gcov counter, then the candidate's: the report is the second.
        let counter = other.replace("Location is heap block of size 64 at 0x7b0400000000 allocated by main thread:", "Location is global '__gcov0.rec_get' of size 8 at 0x55 (r+0x9)\n\n  Unused:");
        let o = read(&format!("{counter}==================\n{shared}"));
        assert!(!o.report.contains("__gcov") && o.report.contains("rec_store"), "{}", o.report);
        assert_eq!(outcome::race_accesses(&o.report)[1], vec!["rec_set src/rec.c:50".to_string(), "rec_store src/rec_util.c:20".to_string()]);
        assert!(judge(&t, &o, &no_coverage()).0);
    }

    /// A race's two accesses are read whole from the run's own output: the
    /// report kept for the record is capped, and a deep first stack pushes
    /// the second access, the candidate's, past the cap.
    #[test]
    fn a_race_is_placed_by_accesses_read_past_the_kept_report() {
        let mut t = rec_target(CweFamily::Concurrency, ExpectedSignal::Tsan);
        t.variant = Variant::Thread;
        (t.function, t.range, t.scope_functions) = ("rec_set".into(), (45, 55), vec!["rec_set".into()]);
        t.candidate.function_name = "rec_set".into();
        let worker = "worker /work/.ngnomes-repro/repro.c:12";
        let deep: Vec<String> = (0..120).map(|i| format!("parse_level{i} /work/src/parse.c:{}", 100 + i)).collect();
        let first: Vec<&str> = deep.iter().map(String::as_str).chain([worker]).collect();
        let o = read(&race(&first, &["rec_set /work/src/rec.c:50", worker]));
        assert!(!o.report.contains("rec_set"), "the second access is past the kept report: {} bytes", o.report.len());
        assert_eq!(outcome::accesses_of(&o).get(1).and_then(|s| s.first()).map(String::as_str), Some("rec_set src/rec.c:50"));
        let (ok, why) = judge(&t, &o, &no_coverage());
        assert!(ok, "{why}");
    }

    /// Coverage from a dump that held the project's counters, saying the
    /// candidate's function never ran, refuses the run whatever it raised.
    /// Not a dump of the driver's counters alone (a link to a build
    /// without coverage), nor where a frame of the candidate is on a stack
    /// of the report, nor a frame of its file while the dump says the file
    /// never ran, nor for a promoted candidate's run or a claim corrected
    /// to a function in another file, of which the candidate's coverage
    /// says nothing.
    #[test]
    fn valid_coverage_that_says_the_candidate_never_ran_refuses_the_run() {
        let hang = rec_target(CweFamily::Resource, ExpectedSignal::Hang);
        // A hang the stacks at the limit place, its coverage aside.
        let timeout = Observed { outcome: ReproOutcome::HangTimeout, signature: Some(CrashSignature { tool: "timeout".into(), kind: "hang".into(), ..Default::default() }), stall: Some(running_in("rec_body src/rec.c:15", false)), ..Default::default() };
        assert!(judge(&hang, &timeout, &counted(true, &[])).0);
        let (ok, why) = judge(&hang, &timeout, &counted(false, &[]));
        assert!(!ok && why.contains("shows that rec_body() never ran (its file ran and the function did not)"), "{why}");
        let plain = ngnomes_core::domain::ReachabilitySignals { known: true, project_counters: false, ..Default::default() };
        assert!(judge(&hang, &timeout, &plain).0, "the driver's counters alone say nothing of the project");
        let mut promoted = hang.clone();
        promoted.ties.promoted = true;
        assert!(judge(&promoted, &timeout, &counted(false, &[])).0);
        let mut moved = hang.clone();
        moved.ties.corrected = Some(Site { function: "rec_scan".into(), file: "src/rec_util.c".into(), range: (30, 50) });
        assert!(judge(&moved, &timeout, &counted(false, &[])).0, "corrected to another file");
        moved.ties.corrected = Some(Site { function: "rec_scan".into(), file: "src/rec.c".into(), range: (30, 50) });
        assert!(!judge(&moved, &timeout, &counted(false, &[])).0, "corrected within its file");
        // The candidate on the release stack: it ran, whatever the dump says.
        let t = rec_target(CweFamily::Temporal, ExpectedSignal::Asan);
        let under = freed("heap-use-after-free", &["rec_read /work/src/rec_util.c:60", MAIN], &["rec_free /work/src/rec_util.c:80", "rec_body /work/src/rec.c:16", MAIN], &["rec_new /work/src/rec_util.c:5", MAIN]);
        assert!(judge(&t, &read(&under), &counted(false, &[])).0);
        // A frame of its file while the dump says the file never ran: the file's counters are not the run's.
        let unread = ngnomes_core::domain::ReachabilitySignals { file_reached: false, ..counted(false, &[]) };
        let (ok, why) = judge(&t, &read(&freed("heap-use-after-free", &["rec_len /work/src/rec.c:40", MAIN], &["rec_free /work/src/rec_util.c:80", MAIN], &["rec_new /work/src/rec_util.c:5", MAIN])), &unread);
        assert!(!ok && !why.contains("never ran") && why.contains("on none of its stacks"), "{why}");
    }

    /// What ties a report to a candidate is read before any run: the
    /// function a corrected verdict's first quote names, the lines of its
    /// direct callers that call it and those of them the verifier quoted
    /// that use what it returned, and the readers of the members it and
    /// what it calls, to depth two, write.
    #[test]
    fn the_ties_are_read_from_the_verdict_the_call_graph_and_the_source() {
        use ngnomes_core::domain::{CallEdge, FunctionRecord, ObjectTouch};
        let dir = std::env::temp_dir().join(format!("ngnomes-ties-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let source = "struct rec *rec_find(struct tab *t, int k) {\n    if (!t->rows) return NULL;\n    t->last = k;\n    return t->rows[k];\n}\n\nint rec_open(struct tab *t, int k) {\n    int z = 0;\n    struct rec *n = rec_find(t, k);\n    z += k;\n    return n->len + z;\n}\nint rec_count(struct tab *t) {\n    return t->last + t->mark + t->deep + t->far;\n}\nvoid rec_mark(struct tab *t) { t->mark = 1; rec_deeper(t); }\nvoid rec_deeper(struct tab *t) { t->deep = 1; rec_farther(t); }\nvoid rec_farther(struct tab *t) { t->far = 1; }\n";
        std::fs::write(dir.join("src/rec.c"), source).unwrap();
        let touch = |kind: TouchKind, field: &str, line: u32| ObjectTouch { type_name: "tab".into(), field: Some(field.into()), kind, line, callee: None };
        let function = |name: &str, lines: (u32, u32), touches: Vec<ObjectTouch>| FunctionRecord { id: Uuid::new_v4(), file: PathBuf::from("src/rec.c"), name: name.into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: lines.0, line_end: lines.1, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: Some(true), excluded: false, touches, arm_differences: vec![] };
        let find = function("rec_find", (1, 5), vec![touch(TouchKind::Write, "last", 3), touch(TouchKind::Read, "rows", 2)]);
        let open = function("rec_open", (7, 12), vec![]);
        let count = function("rec_count", (13, 15), ["last", "mark", "deep", "far"].map(|f| touch(TouchKind::Read, f, 14)).to_vec());
        let mark = function("rec_mark", (16, 16), vec![touch(TouchKind::Write, "mark", 16)]);
        let deeper = function("rec_deeper", (17, 17), vec![touch(TouchKind::Write, "deep", 17)]);
        let farther = function("rec_farther", (18, 18), vec![touch(TouchKind::Write, "far", 18)]);
        let edge = |from: &FunctionRecord, to: &FunctionRecord| CallEdge { from: from.id, to: Some(to.id), callee: to.name.clone(), sites: 1, indirect: false };
        let edges = vec![edge(&open, &find), edge(&find, &mark), edge(&mark, &deeper), edge(&deeper, &farther)];
        let graph = Graph::of(vec![find.clone(), open, count, mark, deeper, farther], edges);
        let sources = SourceCache::new(dir.clone());
        let mut c = candidate();
        (c.function_name, c.function, c.primary_location.file) = ("rec_find".into(), Some(find.id), PathBuf::from("src/rec.c"));
        c.verification = Some(Verification { evidence: vec!["rec_open: `return n->len + z;` reads the record rec_find may return as NULL".into(), "rec_find: `if (!t->rows) return NULL;`".into()], ..Default::default() });
        let ties = Ties::of(&graph, &sources, &c);
        assert_eq!(ties.calls, vec![("src/rec.c".to_string(), 9)]);
        assert_eq!(ties.returned, vec![("src/rec.c".to_string(), 11)], "line 9 calls it, line 11 uses what it returned, and only 11 is quoted");
        let readers: Vec<(&str, &str)> = ties.readers.iter().map(|r| (r.function.as_str(), r.member.as_str())).collect();
        assert_eq!(readers, vec![("rec_count", "tab.last")], "the first member it reads that rec_find or a callee to depth two writes");
        assert!(ties.corrected.is_none() && !ties.promoted, "the verdict was not corrected");
        // Corrected: its first quote names the function the defect is in.
        c.verification.as_mut().unwrap().corrected = true;
        let corrected = Ties::of(&graph, &sources, &c).corrected.unwrap();
        assert_eq!((corrected.function.as_str(), corrected.file.as_str(), corrected.range), ("rec_open", "src/rec.c", (7, 12)));
        for first in ["rec_find(): `t->last = k;`", "nowhere: `x`", "the code: `t->last = k;`", "rec_open::helper: `x`"] {
            c.verification.as_mut().unwrap().evidence[0] = first.into();
            assert!(Ties::of(&graph, &sources, &c).corrected.is_none(), "{first}");
        }
        // Depth two of what it calls: rec_mark and rec_deeper, not
        // rec_farther. A reader of each member alone says which were taken.
        let only = |name: &str| FunctionRecord { touches: vec![], ..graph.functions.iter().find(|f| f.name == name).unwrap().clone() };
        let reader = |name: &str, field: &str| function(name, (30, 32), vec![touch(TouchKind::Read, field, 31)]);
        let quiet = Graph::of(vec![only("rec_find"), only("rec_open"), graph.functions[2].clone(), graph.functions[3].clone(), graph.functions[4].clone(), graph.functions[5].clone(), reader("rec_deep_reader", "deep"), reader("rec_far_reader", "far")], graph.call_edges.clone());
        let readers: Vec<(String, String)> = Ties::of(&quiet, &sources, &c).readers.into_iter().map(|r| (r.function, r.member)).collect();
        assert_eq!(readers, vec![("rec_count".to_string(), "tab.mark".to_string()), ("rec_deep_reader".to_string(), "tab.deep".to_string())], "rec_deeper's member is two calls down, rec_farther's three: {readers:?}");
        assert!(quoted_function("rec_open: x") == Some("rec_open") && quoted_function("  rec_open () : x") == Some("rec_open") && quoted_function("9lives: x").is_none());
        assert_eq!(assigned_from("    struct rec *n = rec_find(t, k);", "rec_find").as_deref(), Some("n"));
        assert_eq!(assigned_from("    if ((n = wrap(rec_find(t, k))) == NULL)", "rec_find").as_deref(), Some("n"));
        for line in ["    if (x == rec_find(t, k))", "    len += rec_find(t, k);", "    rec_find(t, k);", "    a = 1; rec_find(t, k);"] {
            assert_eq!(assigned_from(line, "rec_find"), None, "{line}");
        }
        assert!(call_at("x = rec_find (t);", "rec_find").is_some() && call_at("my_rec_find(t);", "rec_find").is_none() && call_at("rec_finder(t);", "rec_find").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The release a dropped reference skips is found by code: a landmark
    /// line of the candidate's that calls the C library's `free` or
    /// `realloc`, or a function the API roles give a releasing role (a
    /// deallocator, or one that frees what its argument owns). A landmark
    /// that calls another function, or names a release only in a comment,
    /// releases nothing.
    #[test]
    fn the_release_lines_are_the_landmarks_that_call_a_release() {
        use ngnomes_core::domain::{ApiRole, FunctionRecord, RoleKind, RoleSource};
        let dir = std::env::temp_dir().join(format!("ngnomes-releases-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let source = "void rec_reset(struct tab *t) {\n    t->rows = NULL;\n    if (t->rows) free(t->rows);\n    if (t->list) rec_release(t->list);\n    rec_clear(t);\n    rec_flush(t);\n    /* free(t->x) */ rec_note(t);\n}\n";
        std::fs::write(dir.join("src/rec.c"), source).unwrap();
        let reset = FunctionRecord { id: Uuid::new_v4(), file: PathBuf::from("src/rec.c"), name: "rec_reset".into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: 1, line_end: 8, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: Some(true), excluded: false, touches: vec![], arm_differences: vec![] };
        let mut graph = Graph::of(vec![reset.clone()], vec![]);
        let role = |name: &str, kind| ApiRole { name: name.into(), function: None, kind, param: None, may_return_null: false, source: RoleSource::Name, note: String::new() };
        for (name, kind) in [("rec_release", RoleKind::Deallocator), ("rec_clear", RoleKind::Clears), ("rec_flush", RoleKind::Allocator)] {
            graph.roles.insert(name.into(), vec![role(name, kind)]);
        }
        let mut c = candidate();
        (c.function_name, c.function, c.primary_location.file) = ("rec_reset".into(), Some(reset.id), PathBuf::from("src/rec.c"));
        c.landmarks = "t->rows = NULL, then free(t->rows), rec_release(t->list), rec_clear(t), rec_flush(t) and rec_note(t)".into();
        let ties = Ties::of(&graph, &SourceCache::new(dir.clone()), &c);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ties.landmarks, vec![3, 4, 5, 6, 7]);
        assert_eq!(ties.releases, vec![3, 4, 5], "free, a deallocator and a function that clears; an allocator and a release named in a comment release nothing");
    }

    /// What the candidate returned is used on a line that reads the
    /// variable its caller assigned from an earlier call of it. The call's
    /// own line reads none of what this call returns: its arguments run
    /// before the candidate does, so a fault in them (a NULL context
    /// handed to it) is no use of its value, whatever the verifier quoted.
    /// It does read what an earlier call returned where it names that
    /// variable besides assigning it. Comments and literals are no reads.
    #[test]
    fn a_call_line_ties_only_what_an_earlier_call_returned() {
        use ngnomes_core::domain::{CallEdge, FunctionRecord};
        let dir = std::env::temp_dir().join(format!("ngnomes-returned-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let source = "struct rec *rec_find(struct tab *t, int k) {\n    return t->rows[k];\n}\nint rec_walk(struct ctx *c, int k) {\n    struct rec *n = rec_find(c->tab, k);\n    n = rec_find(n->tab, k);\n    n = rec_find(c->tab, k + 1); /* n may be NULL */\n    return n->len;\n}\n";
        std::fs::write(dir.join("src/rec.c"), source).unwrap();
        let function = |name: &str, lines: (u32, u32)| FunctionRecord { id: Uuid::new_v4(), file: PathBuf::from("src/rec.c"), name: name.into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: lines.0, line_end: lines.1, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: Some(true), excluded: false, touches: vec![], arm_differences: vec![] };
        let (find, walk) = (function("rec_find", (1, 3)), function("rec_walk", (4, 9)));
        let graph = Graph::of(vec![find.clone(), walk.clone()], vec![CallEdge { from: walk.id, to: Some(find.id), callee: "rec_find".into(), sites: 3, indirect: false }]);
        let mut c = candidate();
        (c.function_name, c.function, c.primary_location.file) = ("rec_find".into(), Some(find.id), PathBuf::from("src/rec.c"));
        let quotes = ["struct rec *n = rec_find(c->tab, k);", "n = rec_find(n->tab, k);", "n = rec_find(c->tab, k + 1);", "return n->len;"];
        c.verification = Some(Verification { evidence: quotes.iter().map(|q| format!("rec_walk: `{q}`")).collect(), ..Default::default() });
        let ties = Ties::of(&graph, &SourceCache::new(dir.clone()), &c);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ties.calls.iter().map(|(_, l)| *l).collect::<Vec<_>>(), vec![5, 6, 7]);
        assert_eq!(ties.returned.iter().map(|(_, l)| *l).collect::<Vec<_>>(), vec![6, 8], "line 6 reads what line 5's call returned; line 7 only assigns it");
        let mut t = rec_target(CweFamily::Pointer, ExpectedSignal::Ubsan);
        (t.function, t.file, t.range, t.ties) = ("rec_find".into(), "src/rec.c".into(), (1, 3), ties);
        let null = |line: u32| read(&ubsan("member access within null pointer of type 'struct ctx'", &format!("/work/src/rec.c:{line}"), &[&format!("rec_walk /work/src/rec.c:{line}"), MAIN]));
        let (ok, why) = judge(&t, &null(7), &no_coverage());
        assert!(!ok && why.contains("rec_find() is not on the report's own stack"), "a fault in the call's own arguments: {why}");
        let (ok, why) = judge(&t, &null(8), &no_coverage());
        assert!(ok && why.contains("placed by the value rec_find() returned"), "{why}");
        assert_eq!(blanked("a = f(x); /* a */ s = \"a\\\"b\";\n// a\nb"), "a = f(x);         s = \"    \";\n    \nb");
        assert_eq!((assigned("    n = f(n->x);").as_deref(), assigned("    T *n = f();").as_deref(), assigned("  if (n == f())"), assigned("  len += f();"), assigned("  a[i] = f();")), (Some("n"), Some("n"), None, None, None));
    }
}
