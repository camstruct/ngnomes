//! The patch agent's tools and the shared execution helpers (variant
//! build, reproducer re-runs, test-suite comparison) that both the
//! working container and the fresh validation containers use.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{Tool, ToolResult};
use ngnomes_core::domain::{BuildProfile, DefectCluster, PatchValidation, ProjectSemantics, Reproducer, RunRecord, ScanId, SourceInventory, TestConventions, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_repro::sanitize::{Plan, Variant};
use ngnomes_repro::tools::{execute_run, write_command, Evidence, RunSettings, Target, REPRO_DIR};
use ngnomes_sandbox::{ExecOptions, Sandbox};
use ngnomes_store::Store;
use serde_json::{json, Value};

use crate::diff::{patch_text, FileChange};
use crate::screen::Scope;
use crate::suite::SuitePlan;
use crate::testing::TestPaths;
use crate::validate::Regression;

/// One reproducer of the cluster, with everything needed to re-run it.
#[derive(Clone)]
pub struct ReproInfo {
    pub repro: Reproducer,
    pub files: Vec<(String, String)>,
    pub build: String,
    pub run: String,
    pub target: Arc<Target>,
    /// The sanitizer's report of the matched run (both access stacks of
    /// a race), or the observer's record of the state; empty when none
    /// was stored.
    pub report: String,
    /// The state the reproduction rests on, when no sanitizer reports
    /// the defect: every replay observes it again.
    pub observe: Option<ngnomes_repro::observe::Plan>,
    /// The loopback peer the reproduction talked to; started again
    /// around every replay.
    pub peer: Option<ngnomes_core::domain::PeerScript>,
}

/// Everything a cluster's patch work needs.
#[derive(Clone)]
pub struct ClusterJob {
    pub cluster: DefectCluster,
    pub candidate: VulnerabilityCandidate,
    /// Every function of the tree (file and line range), to map a diff's
    /// hunks and a signal's frame to functions.
    pub functions: Arc<Vec<ngnomes_core::domain::FunctionRecord>>,
    /// The functions with a releasing role (deallocators and those that
    /// clear what their argument owns), by name: a patch that takes one of
    /// their calls away answers for the block it would have freed.
    pub releases: Arc<std::collections::BTreeSet<String>>,
    pub reproducers: Vec<ReproInfo>,
    pub variant: Variant,
    pub image: String,
    pub plan: Plan,
    pub profile: BuildProfile,
    pub inventory: Arc<SourceInventory>,
    pub semantics: ProjectSemantics,
    /// How the project writes its tests, and where they live.
    pub tests: TestConventions,
    pub paths: TestPaths,
    /// How the project's suite runs in this variant's containers.
    pub suite: SuitePlan,
    /// What the project's documents ask of a change.
    pub guidelines: ngnomes_core::domain::ProjectGuidelines,
    /// The project's lint as it runs in this variant's containers.
    pub lint: ngnomes_guidelines::lint::LintPlan,
    pub lint_timeout_secs: u64,
    /// New files the scan's patches create, by the cluster that owns the
    /// name: two patches that both add "the next free test" cannot be
    /// applied together.
    pub taken: Taken,
    /// An accepted patch whose new file names collide with another
    /// patch's; it is written again under free names.
    pub prior: Option<ngnomes_core::domain::Patch>,
    /// A regression test is mandatory (the conventions are known).
    pub require_tests: bool,
    /// Files holding the cluster's defects: sources, wherever they live.
    pub defect_files: Vec<String>,
    pub hang: bool,
    pub settings: RunSettings,
    pub build_timeout_secs: u64,
    pub test_timeout_secs: u64,
}

impl ClusterJob {
    /// The project's own suite decides the regression test: it is known,
    /// required, and passes on the unpatched tree.
    pub fn suite_decides(&self) -> bool {
        self.require_tests && self.suite.decides_regression()
    }
    pub fn scope<'a>(&'a self, inventory: &'a [String]) -> Scope<'a> {
        Scope { inventory, tests: &self.paths, defect_files: &self.defect_files, hang: self.hang }
    }
    /// Changes a regression test consists of: test files and the files
    /// that register them.
    pub fn test_changes(&self, changes: &[FileChange]) -> Vec<FileChange> {
        let inventory = self.inventory_paths();
        let scope = self.scope(&inventory);
        changes.iter().filter(|c| scope.is_test(&c.path) || self.paths.is_registration(&c.path)).cloned().collect()
    }
    pub fn inventory_paths(&self) -> Vec<String> {
        self.inventory.sources.iter().map(|p| p.to_string_lossy().into_owned()).collect()
    }
    /// A reproducer's link takes the coverage shim.
    pub fn links_shim(&self) -> bool {
        self.settings.env.get("NGNOMES_LDFLAGS").is_some_and(|l| l.split_whitespace().any(|w| w == shim_object()))
    }
    /// The job as it runs where the shim does not compile: linked without
    /// it, as Layer 4 linked its reproducers there.
    fn without_shim(&self) -> ClusterJob {
        let mut job = self.clone();
        job.settings.env.insert("NGNOMES_LDFLAGS".into(), job.variant.flags(job.settings.coverage));
        job
    }
}

pub type Taken = Arc<Mutex<BTreeMap<String, uuid::Uuid>>>;

/// Paths a unified diff creates.
pub fn created_files(diff: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut lines = diff.lines().peekable();
    while let Some(l) = lines.next() {
        if l.trim_end() == "--- /dev/null" {
            if let Some(p) = lines.peek().and_then(|n| n.strip_prefix("+++ ")) {
                out.push(p.trim().trim_start_matches("b/").to_string());
            }
        }
    }
    out
}

/// Put the reproducers into a container, and the coverage shim where
/// their link takes it. Returns the job as it runs in that container: a
/// shim the image cannot compile is left out of the link, as Layer 4 left
/// it out, so the reproducers build as they did there.
pub async fn prepare<'a>(sandbox: &dyn Sandbox, job: &'a ClusterJob) -> Result<Cow<'a, ClusterJob>> {
    let opts = ExecOptions::timeout(120);
    sandbox.exec(&format!("mkdir -p {REPRO_DIR}"), &opts).await?;
    let mut shim = true;
    if job.links_shim() {
        sandbox.exec(&write_command(&format!("{REPRO_DIR}/ngnomes_shim.c"), ngnomes_repro::agent::SHIM_SOURCE), &opts).await?;
        let flags = job.variant.flags(job.settings.coverage);
        shim = sandbox.exec(&format!("cc {flags} -c {REPRO_DIR}/ngnomes_shim.c -o {}", shim_object()), &opts).await?.success();
    }
    for r in &job.reproducers {
        for (path, content) in &r.files {
            sandbox.exec(&write_command(path, content), &opts).await?;
        }
    }
    Ok(if shim { Cow::Borrowed(job) } else { Cow::Owned(job.without_shim()) })
}

/// Build the sanitizer variant (the plan's build steps). Returns (ok, log).
pub async fn build_variant(sandbox: &dyn Sandbox, job: &ClusterJob) -> Result<(bool, String)> {
    let opts = ExecOptions::timeout(job.build_timeout_secs).with_env(job.plan.env.clone());
    let mut log = String::new();
    for cmd in &job.plan.build {
        let out = sandbox.exec(cmd, &opts).await?;
        log.push_str(&out.describe());
        if !out.success() {
            return Ok((false, log));
        }
    }
    Ok((true, log))
}

/// Outcome of re-running every reproducer of the cluster on a tree.
#[derive(Debug, Clone, Default)]
pub struct ReproResults {
    pub records: Vec<RunRecord>,
    /// No reproducer produced its predicted signal.
    pub mitigated: bool,
    /// No reproducer produced any other signal.
    pub no_new_signal: bool,
    /// Landmark lines of the reproduced runs still execute (`None` =
    /// coverage unavailable for all).
    pub landmarks_still_reached: Option<bool>,
    pub report: String,
    /// Build output of each reproducer that did not compile or whose
    /// binary was missing.
    pub unbuilt: Vec<String>,
    /// Signals raised in functions the patch did not touch: a further
    /// defect further along the path, not this patch's doing. Promoted to
    /// candidates by validation.
    pub further: Vec<(RunRecord, ngnomes_repro::outcome::Observed)>,
}

/// `(path, first line, last line)` of every hunk in a unified diff, on
/// the patched side.
pub fn changed_ranges(diff: &str) -> Vec<(String, u32, u32)> {
    let mut out = Vec::new();
    let mut file = String::new();
    for line in diff.lines() {
        if let Some(p) = line.strip_prefix("+++ ") {
            file = p.trim().trim_start_matches("b/").to_string();
        } else if let Some(h) = line.strip_prefix("@@ ") {
            if let Some(plus) = h.split_whitespace().find(|w| w.starts_with('+')) {
                let mut it = plus[1..].split(',');
                let start: u32 = it.next().and_then(|n| n.parse().ok()).unwrap_or(0);
                let len: u32 = it.next().and_then(|n| n.parse().ok()).unwrap_or(1);
                if !file.is_empty() && file != "/dev/null" {
                    out.push((file.clone(), start, start + len.max(1) - 1));
                }
            }
        }
    }
    out
}

/// The lines a unified diff changes, per file: the lines it removes and
/// the lines its additions are put after, both numbered in the file
/// before the diff, and the lines it adds, numbered in the file after.
/// Context lines are not changes: with three of them around every hunk,
/// a hunk's span takes in the neighbours of the function it changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangedLines {
    pub file: String,
    pub removed: Vec<u32>,
    pub added_after: Vec<u32>,
    pub added: Vec<u32>,
    /// The text of each removed line, in the order of `removed`.
    pub removed_text: Vec<String>,
    /// The text of each added line, in the order of `added`.
    pub added_text: Vec<String>,
}

pub fn changed_lines(diff: &str) -> Vec<ChangedLines> {
    let mut out: Vec<ChangedLines> = Vec::new();
    let (mut old_no, mut new_no, mut old_left, mut new_left) = (0u32, 0u32, 0u32, 0u32);
    let mut old_path = String::new();
    for line in diff.lines() {
        let first = line.as_bytes().first().copied();
        if (old_left > 0 || new_left > 0) && matches!(first, None | Some(b' ' | b'-' | b'+' | b'\\')) {
            let file = out.last_mut();
            match first {
                Some(b'-') => {
                    if let Some(f) = file {
                        f.removed.push(old_no);
                        f.removed_text.push(line[1..].to_string());
                    }
                    (old_no, old_left) = (old_no + 1, old_left.saturating_sub(1));
                }
                Some(b'+') => {
                    if let Some(f) = file {
                        f.added.push(new_no);
                        f.added_text.push(line[1..].to_string());
                        let after = old_no.saturating_sub(1);
                        if f.added_after.last() != Some(&after) {
                            f.added_after.push(after);
                        }
                    }
                    (new_no, new_left) = (new_no + 1, new_left.saturating_sub(1));
                }
                Some(b'\\') => {}
                _ => {
                    (old_no, old_left) = (old_no + 1, old_left.saturating_sub(1));
                    (new_no, new_left) = (new_no + 1, new_left.saturating_sub(1));
                }
            }
            continue;
        }
        (old_left, new_left) = (0, 0);
        if let Some(p) = line.strip_prefix("--- ") {
            old_path = p.trim().trim_start_matches("a/").to_string();
        } else if let Some(p) = line.strip_prefix("+++ ") {
            // A file the diff deletes is named by its side before.
            let p = p.trim();
            out.push(ChangedLines { file: if p == "/dev/null" { old_path.clone() } else { p.trim_start_matches("b/").to_string() }, ..Default::default() });
        } else if let Some((a, b, c, d)) = ngnomes_discovery::history::hunk_counters(line) {
            (old_no, old_left, new_no, new_left) = (a, b, c, d);
        }
    }
    out
}

/// A release a diff takes away: a call to `free`, `realloc` or a function
/// with a releasing role on a line it removes, beyond the same call with
/// the same argument on the lines it adds to the file. A free moved below
/// the last use takes nothing away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenRelease {
    pub file: String,
    /// The removed line, numbered in the file before the diff.
    pub line: u32,
    pub callee: String,
    /// Its first argument, without spaces.
    pub argument: String,
}

/// The C library's own releases; the tree's are named by their roles.
const LIBC_RELEASES: &[&str] = &["free", "realloc"];

pub fn releases_taken(diff: &str, releases: &std::collections::BTreeSet<String>) -> Vec<TakenRelease> {
    let is_release = |name: &str| LIBC_RELEASES.contains(&name) || releases.contains(name);
    let mut out = Vec::new();
    for c in changed_lines(diff) {
        let mut added: BTreeMap<(String, String), usize> = BTreeMap::new();
        for t in &c.added_text {
            for call in release_calls(t, &is_release) {
                *added.entry(call).or_default() += 1;
            }
        }
        for (n, t) in c.removed.iter().zip(&c.removed_text) {
            for (callee, argument) in release_calls(t, &is_release) {
                match added.get_mut(&(callee.clone(), argument.clone())) {
                    Some(k) if *k > 0 => *k -= 1,
                    _ => out.push(TakenRelease { file: c.file.clone(), line: *n, callee, argument }),
                }
            }
        }
    }
    out
}

/// The calls on a line of C to a function `is_release` names: the callee
/// and its first argument, without spaces.
fn release_calls(line: &str, is_release: &dyn Fn(&str) -> bool) -> Vec<(String, String)> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !(b[i].is_ascii_alphabetic() || b[i] == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        let name = &line[start..i];
        let mut j = i;
        while j < b.len() && b[j] == b' ' {
            j += 1;
        }
        if j >= b.len() || b[j] != b'(' || !is_release(name) {
            continue;
        }
        let (from, mut k, mut depth) = (j + 1, j + 1, 0usize);
        while k < b.len() {
            match b[k] {
                b'(' | b'[' => depth += 1,
                b')' | b']' | b',' if depth == 0 => break,
                b')' | b']' => depth -= 1,
                _ => {}
            }
            k += 1;
        }
        out.push((name.to_string(), line[from..k].chars().filter(|c| !c.is_whitespace()).collect()));
    }
    out
}

/// Whether a leak on the patched tree is a block a release the patch took
/// away would have freed: a block nothing points at any more, allocated
/// by the project's code. Where the facts have the removed call's touch,
/// the released member ties it closer: the block must have been allocated
/// under a function that writes that member, or under the function the
/// call was removed from. What still goes by `leak_through` alone: a
/// return added before a release that stays, and a last pointer
/// overwritten.
pub fn lost_by_taken(taken: &[TakenRelease], leaks: &ngnomes_repro::outcome::Leaks, functions: &[ngnomes_core::domain::FunctionRecord]) -> bool {
    use ngnomes_core::domain::TouchKind;
    use ngnomes_repro::outcome::{frame_place, is_driver_frame};
    let direct: Vec<&ngnomes_repro::outcome::LeakRecord> = leaks.records.iter().filter(|r| r.direct && r.frames.iter().any(|f| !is_driver_frame(f))).collect();
    if direct.is_empty() {
        return false;
    }
    taken.iter().any(|t| {
        let holder = functions.iter().find(|f| same_file(&f.file.to_string_lossy(), &t.file) && f.line_start <= t.line && t.line <= f.line_end);
        // The member the argument names (`it->name`, `(void *)s.buf[i]`), as the facts filed the call.
        let named = t.argument.rfind("->").map(|i| &t.argument[i + 2..]).or_else(|| t.argument.rfind('.').map(|i| &t.argument[i + 1..])).map(|m| m.split('[').next().unwrap_or(m));
        let member = holder.and_then(|f| f.touches.iter().find(|x| x.line == t.line && x.callee.as_deref() == Some(t.callee.as_str()) && x.field.is_some() && x.field.as_deref() == named)).map(|x| (x.type_name.as_str(), x.field.as_deref().unwrap_or("")));
        let Some((ty, field)) = member else { return true };
        let writers: std::collections::BTreeSet<&str> = functions
            .iter()
            .filter(|f| f.touches.iter().any(|x| x.type_name == ty && x.field.as_deref() == Some(field) && matches!(x.kind, TouchKind::Write | TouchKind::Alloc)))
            .map(|f| f.name.as_str())
            .chain(holder.map(|f| f.name.as_str()))
            .collect();
        direct.iter().any(|r| r.frames.iter().any(|f| !is_driver_frame(f) && frame_place(f).is_some_and(|(name, _, _)| writers.contains(name))))
    })
}

fn same_file(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!("/{b}")) || b.ends_with(&format!("/{a}"))
}

/// Names of the functions a diff changes: those that hold a line it
/// removes, or two lines it adds something between.
pub fn changed_functions(diff: &str, functions: &[ngnomes_core::domain::FunctionRecord]) -> std::collections::BTreeSet<String> {
    let files = changed_lines(diff);
    functions
        .iter()
        .filter(|f| {
            let path = f.file.to_string_lossy();
            files.iter().filter(|c| same_file(&path, &c.file)).any(|c| c.removed.iter().any(|n| f.line_start <= *n && *n <= f.line_end) || c.added_after.iter().any(|a| f.line_start <= *a && *a < f.line_end))
        })
        .map(|f| f.name.clone())
        .collect()
}

/// Whether a frame of a run on the patched tree is the patch's own
/// code: its function is one the patch changed, or its line is one the
/// patch wrote (a helper the patch adds is in no list of functions).
fn in_patch(frame: &str, changed: &std::collections::BTreeSet<String>, lines: &[ChangedLines]) -> bool {
    let Some((name, file, line)) = ngnomes_repro::outcome::frame_place(frame) else { return false };
    changed.contains(name) || lines.iter().any(|c| same_file(file, &c.file) && c.added.contains(&line))
}

/// Whether a run's landmark lines executed, as far as its coverage says:
/// only a record the coverage dump made can say it. One made from a
/// signal's frame naming the function knows that the function ran, not
/// which of its lines did. `None`: unknown.
pub fn landmarks_reached(job: &ClusterJob, target: &Target, reach: &ngnomes_core::domain::ReachabilitySignals) -> Option<bool> {
    let read = job.settings.coverage && reach.known && (target.landmark_lines.is_empty() || !reach.lines_expected.is_empty());
    read.then_some(reach.function_reached && (target.landmark_lines.is_empty() || !reach.lines_reached.is_empty()))
}

/// The function of a signal's first in-tree frame.
pub fn signal_function(sig: &ngnomes_core::domain::CrashSignature) -> Option<String> {
    sig.frames.iter().find(|f| !f.starts_with("? ") && !ngnomes_repro::outcome::is_driver_frame(f)).map(|f| f.split(' ').next().unwrap_or("?").to_string())
}

/// Run every reproducer of the cluster against the patched tree. `diff`
/// is the current patch, so a signal raised in a function it does not
/// touch can be told from one it caused.
pub async fn run_reproducers(sandbox: &dyn Sandbox, job: &ClusterJob, evidence: &Evidence, iteration: u32, diff: &str) -> Result<ReproResults> {
    let mut res = ReproResults { mitigated: true, no_new_signal: true, landmarks_still_reached: None, ..Default::default() };
    let changed = changed_functions(diff, &job.functions);
    let lines = changed_lines(diff);
    let taken = releases_taken(diff, &job.releases);
    for (i, r) in job.reproducers.iter().enumerate() {
        let (record, obs, text) = execute_run(sandbox, &r.target, &job.settings, evidence, iteration, &r.build, &r.run, None, r.observe.as_ref(), r.peer.as_ref()).await?;
        let still = record.matched_expected;
        // A state that could not be observed says nothing: it is not silence.
        let unobserved = record.observation.as_ref().map(|o| o.status == ngnomes_core::domain::ObservationStatus::Unobserved).unwrap_or(false);
        let mut new_signal = !still && obs.as_ref().map(|o| o.signature.is_some() && o.outcome != ngnomes_core::domain::ReproOutcome::NotReproduced).unwrap_or(false);
        // A misaligned access is the one report a run goes on after: code
        // that reads a wire format through cast pointers shows it before
        // and after any patch. It is the patch's only on a line it wrote.
        let mut went_past: Option<String> = None;
        if new_signal {
            if let Some(sig) = obs.as_ref().and_then(|o| o.signature.as_ref()).filter(|s| ngnomes_repro::outcome::recoverable(s)) {
                let wrote = sig.frames.iter().filter(|f| !ngnomes_repro::outcome::is_driver_frame(f)).take(1).any(|f| ngnomes_repro::outcome::frame_place(f).is_some_and(|(_, file, line)| lines.iter().any(|c| same_file(file, &c.file) && c.added.contains(&line))));
                if !wrote {
                    new_signal = false;
                    went_past = Some(sig.frames.first().cloned().unwrap_or_default());
                }
            }
        }
        // A signal the target raised in a function the patch did not touch
        // (and not the defect's own) is a further defect along the path,
        // not this patch's fault: it becomes a candidate instead.
        let mut elsewhere: Option<String> = None;
        if new_signal {
            if let Some(o) = obs.as_ref() {
                if let Some(sig) = o.signature.as_ref() {
                    if sig.tool == "lsan" {
                        // A leak is placed by who lost the block, not by
                        // the frame that allocated it: it is this patch's
                        // when a block nothing points at any more was
                        // allocated under a function the patch changed
                        // (or the defect's own), when a cycle was, or
                        // when the patch took away a release that would
                        // have freed it. What hangs on a handle the
                        // driver never released is the driver's. A
                        // report that cannot be read settles nothing and
                        // stays a new signal.
                        let own = |frame: &str| in_patch(frame, &changed, &lines) || ngnomes_repro::outcome::frame_place(frame).is_some_and(|(name, _, _)| name == job.candidate.function_name);
                        if ngnomes_repro::outcome::leak_through(&o.leaks, &own) == Some(false) && !lost_by_taken(&taken, &o.leaks, &job.functions) {
                            new_signal = false;
                            elsewhere = Some(ngnomes_repro::outcome::leak_site(&o.leaks).unwrap_or_else(|| "the driver".into()));
                            res.further.push((record.clone(), o.clone()));
                        }
                    } else if let Some(func) = signal_function(sig) {
                        let frame = sig.frames.iter().find(|f| !f.starts_with("? ") && !ngnomes_repro::outcome::is_driver_frame(f));
                        if !ngnomes_repro::outcome::driver_raised(sig) && func != job.candidate.function_name && !frame.is_some_and(|f| in_patch(f, &changed, &lines)) {
                            new_signal = false;
                            elsewhere = Some(func);
                            res.further.push((record.clone(), o.clone()));
                        }
                    }
                }
            }
        }
        // Whether validation will make a candidate of the further signal:
        // the report must not promise a record that is never written.
        let recorded = elsewhere.is_some() && obs.as_ref().is_some_and(|o| ngnomes_repro::promote(&job.functions, &job.candidate, &record, o).is_some());
        // No executions = the build failed; 126/127 = the binary is not
        // there or not runnable. Neither is "silent".
        let build_failed = record.executions == 0 || matches!(record.exit_code, Some(126) | Some(127)) || unobserved;
        let landmarks = landmarks_reached(job, &r.target, &record.reachability);
        res.report.push_str(&format!(
            "reproducer {} ({}): {}{}{}{}\n",
            i + 1,
            r.target.candidate.title,
            if unobserved { "COULD NOT OBSERVE — this defect shows only as a state watched under the debugger, and the watch could not be made on this tree; the output below says why".to_string() } else if build_failed { format!("COULD NOT RUN (exit {:?}) — the reproducer did not build or its binary is missing on this tree; the output below says why (a signature it calls may have changed)", record.exit_code) } else if still { "STILL FIRES".to_string() } else if new_signal { format!("silent on the predicted signal but shows a NEW signal: {}", obs.as_ref().and_then(|o| o.signature.as_ref()).map(|s| format!("{} {}", s.tool, s.kind)).unwrap_or_default()) } else if let Some(func) = &elsewhere { format!("silent on the predicted signal; a further signal in {func}(), which the patch does not touch, {} and does not count against this patch ({})", if recorded { "is recorded as a new candidate" } else { "is of a kind that is not recorded (a leak or the driver's own check)" }, obs.as_ref().and_then(|o| o.signature.as_ref()).map(|s| format!("{} {}", s.tool, s.kind)).unwrap_or_default()) } else if let Some(at) = &went_past { format!("silent on the predicted signal; a misaligned access at {at}, which the build lets a run go past and which is not on a line the patch wrote, does not count against it") } else { "silent".to_string() },
            match landmarks { Some(true) => "; landmark lines still execute", Some(false) => "; WARNING: the landmark lines no longer execute — the path was made unreachable, not fixed", None => "; coverage unknown" },
            if build_failed { String::new() } else { format!(" (exit {:?})", record.exit_code) },
            ""
        ));
        // What the agent needs to act on it: why the driver did not
        // build, or what the sanitizer still reports (both stacks).
        if build_failed {
            let tail = tail_of(&text, 2500);
            res.report.push_str(&format!("{}\n", indent(&tail)));
            res.unbuilt.push(tail);
        } else if still || new_signal {
            if let Some(o) = obs.as_ref().filter(|o| !o.report.is_empty()) {
                res.report.push_str(&format!("{}\n", indent(&ngnomes_agent::truncate(&ngnomes_repro::outcome::digest(&o.report), 3500))));
            }
        }
        if still || build_failed {
            res.mitigated = false;
        }
        if new_signal {
            res.no_new_signal = false;
        }
        if let Some(l) = landmarks {
            res.landmarks_still_reached = Some(res.landmarks_still_reached.unwrap_or(true) && l);
        }
        res.records.push(record);
    }
    Ok(res)
}

/// The last `max` bytes of `text`, cut at a line start.
fn tail_of(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut at = text.len() - max;
    while !text.is_char_boundary(at) {
        at += 1;
    }
    let rest = &text[at..];
    rest.split_once('\n').map(|(_, r)| r).unwrap_or(rest).to_string()
}

fn indent(text: &str) -> String {
    text.lines().map(|l| format!("    {l}")).collect::<Vec<_>>().join("\n")
}

// ---- state ---------------------------------------------------------------------

#[derive(Default)]
pub struct PatchState {
    pub changes: Vec<FileChange>,
    pub regression_command: Option<String>,
    pub built_since_edit: bool,
    pub last_validation: Option<PatchValidation>,
    /// A test in the project's suite was validated and did not fail on
    /// the unpatched tree: the suite cannot show this defect, so a
    /// standalone driver is accepted from here on.
    pub suite_attempt_failed: bool,
    /// The diff that was validated; submit requires it unchanged.
    pub validated_diff: Option<String>,
    pub validation_log: String,
    pub iteration: u32,
    pub artifacts: Vec<String>,
}

impl PatchState {
    pub fn diff(&self) -> String {
        patch_text(&self.changes)
    }
}

pub type SharedState = Arc<Mutex<PatchState>>;

fn clean_path(requested: &str) -> std::result::Result<String, String> {
    let p = requested.trim().trim_start_matches("./");
    if p.is_empty() || p.contains("..") || p.starts_with('/') || p.contains('\'') || p.contains('\n') {
        return Err(format!("path `{requested}` must be relative, without `..`"));
    }
    Ok(p.to_string())
}

// ---- edit_file / write_file ----------------------------------------------------

pub struct EditFile {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    pub job: Arc<ClusterJob>,
}

#[async_trait]
impl Tool for EditFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "edit_file".into(), description: "Replace one unique occurrence of `find` with `replace` in an in-scope source file, or add to an existing test file or to a file that registers tests (existing test lines may not be changed or removed). `find` must match exactly once; include enough context.".into(), parameters: json!({"type":"object","properties":{"path":{"type":"string"},"find":{"type":"string"},"replace":{"type":"string"}},"required":["path","find","replace"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let path = match clean_path(args["path"].as_str().unwrap_or("")) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let find = args["find"].as_str().unwrap_or("");
        let replace = args["replace"].as_str().unwrap_or("");
        if find.is_empty() {
            return Ok(ToolResult::error("find must not be empty"));
        }
        let in_inventory = self.job.inventory_paths().iter().any(|p| p == &path);
        if !in_inventory && !self.job.paths.is_test(&path) && !self.job.paths.is_registration(&path) {
            return Ok(ToolResult::error(format!("{path} is not an in-scope source (inventory) or test file; patches may only change those")));
        }
        let current = {
            let st = self.state.lock().unwrap();
            st.changes.iter().find(|c| c.path == path).map(|c| c.after.clone())
        };
        let (before, current) = match current {
            Some(c) => (None, c),
            None => match self.sandbox.read_file(&path).await {
                Ok(b) => {
                    let s = String::from_utf8_lossy(&b).into_owned();
                    (Some(s.clone()), s)
                }
                Err(e) => return Ok(ToolResult::error(format!("cannot read {path}: {e}"))),
            },
        };
        let n = current.matches(find).count();
        if n != 1 {
            return Ok(ToolResult::error(format!("`find` occurs {n} time(s) in {path}; it must occur exactly once")));
        }
        let after = current.replacen(find, replace, 1);
        let out = self.sandbox.exec(&write_command(&path, &after), &ExecOptions::timeout(30)).await?;
        if !out.success() {
            return Ok(ToolResult::error(format!("could not write {path}: {}", out.stderr.trim())));
        }
        let mut st = self.state.lock().unwrap();
        match st.changes.iter_mut().find(|c| c.path == path) {
            Some(c) => c.after = after,
            None => st.changes.push(FileChange { path: path.clone(), before, after }),
        }
        st.built_since_edit = false;
        st.last_validation = None;
        Ok(ToolResult::text(format!("edited {path}; current diff:\n{}", ngnomes_agent::truncate(&st.diff(), 6000))))
    }
}

pub struct WriteFile {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    pub job: Arc<ClusterJob>,
}

#[async_trait]
impl Tool for WriteFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "write_file".into(), description: "Create a NEW test file where the project's conventions put one. Existing files and non-test files cannot be written; use edit_file to append to an existing test file.".into(), parameters: json!({"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let path = match clean_path(args["path"].as_str().unwrap_or("")) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let content = args["content"].as_str().unwrap_or("");
        if content.trim().is_empty() {
            return Ok(ToolResult::error("content must not be empty"));
        }
        let place = self.job.paths.describe();
        if !self.job.paths.is_test(&path) {
            return Ok(ToolResult::error(format!("{path} is not a test path; new files are only allowed for tests ({})", if place.is_empty() { "under tests/".to_string() } else { place })));
        }
        if self.job.suite_decides() && !self.job.paths.recorded(&path) && !self.state.lock().unwrap().suite_attempt_failed {
            return Ok(ToolResult::error(format!("{path} is outside the project's test suites, so the project's test command would never run it. Tests of this project: {place}. A standalone driver is accepted only after a test in the suite failed validate_patch's regression check.")));
        }
        if self.job.inventory_paths().iter().any(|p| p == &path) || self.sandbox.read_file(&path).await.is_ok() {
            return Ok(ToolResult::error(format!("{path} already exists; use edit_file")));
        }
        if let Some(bad) = ngnomes_repro::screen::screen_test(&path, content, &self.job.profile.key.name) {
            return Ok(ToolResult::error(format!("refused: tests may not use {bad}")));
        }
        {
            let mut taken = self.job.taken.lock().unwrap();
            if taken.get(&path).map(|owner| *owner != self.job.cluster.id).unwrap_or(false) {
                let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                let near: Vec<&str> = taken.keys().filter(|k| k.rsplit_once('/').map(|(d, _)| d).unwrap_or("") == dir).map(String::as_str).collect();
                return Ok(ToolResult::error(format!("{path} is the name another patch of this scan gives its new file; the two could not be applied together. Choose a name no patch uses. Taken in {dir}/: {}", near.join(", "))));
            }
            taken.insert(path.clone(), self.job.cluster.id);
        }
        let out = self.sandbox.exec(&write_command(&path, content), &ExecOptions::timeout(30)).await?;
        if !out.success() {
            return Ok(ToolResult::error(format!("could not write {path}: {}", out.stderr.trim())));
        }
        let mut st = self.state.lock().unwrap();
        match st.changes.iter_mut().find(|c| c.path == path) {
            Some(c) => c.after = content.to_string(),
            None => st.changes.push(FileChange { path: path.clone(), before: None, after: content.to_string() }),
        }
        st.last_validation = None;
        Ok(ToolResult::text(format!("wrote new test file {path} ({} bytes)", content.len())))
    }
}

// ---- build / run_reproducers / run_tests ---------------------------------------

pub struct Build {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    pub job: Arc<ClusterJob>,
}
#[async_trait]
impl Tool for Build {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "build".into(), description: "Rebuild the project (sanitizer + coverage variant) with your edits.".into(), parameters: json!({"type":"object","properties":{}}) }
    }
    async fn call(&self, _args: Value) -> Result<ToolResult> {
        let (ok, log) = build_variant(self.sandbox.as_ref(), &self.job).await?;
        self.state.lock().unwrap().built_since_edit = ok;
        Ok(ToolResult::text(format!("{}\n{}", if ok { "BUILD OK" } else { "BUILD FAILED" }, ngnomes_agent::truncate(&log, 10_000))))
    }
}

pub struct RunReproducers {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    pub job: Arc<ClusterJob>,
    pub evidence: Evidence,
}
#[async_trait]
impl Tool for RunReproducers {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "run_reproducers".into(), description: "Rebuild if needed, then run every reproducer of this root cause against the patched tree; code decides whether each still fires, shows a new signal, and whether its landmark lines still execute.".into(), parameters: json!({"type":"object","properties":{}}) }
    }
    async fn call(&self, _args: Value) -> Result<ToolResult> {
        if !self.state.lock().unwrap().built_since_edit {
            let (ok, log) = build_variant(self.sandbox.as_ref(), &self.job).await?;
            if !ok {
                return Ok(ToolResult::text(format!("BUILD FAILED\n{}", ngnomes_agent::truncate(&log, 10_000))));
            }
            self.state.lock().unwrap().built_since_edit = true;
        }
        let iteration = self.state.lock().unwrap().iteration;
        let diff = self.state.lock().unwrap().diff();
        let res = run_reproducers(self.sandbox.as_ref(), &self.job, &self.evidence, iteration, &diff).await?;
        let mut st = self.state.lock().unwrap();
        for r in &res.records {
            st.artifacts.extend(r.artifacts.iter().cloned());
        }
        Ok(ToolResult::text(format!("{}summary: {}{}{}", res.report, if res.mitigated { "all reproducers silent" } else { "NOT mitigated" }, if res.no_new_signal { "" } else { "; NEW SIGNAL present" }, match res.landmarks_still_reached { Some(false) => "; PATH DELETED (landmarks unreached)", _ => "" })))
    }
}

pub struct RunTests {
    pub sandbox: Arc<dyn Sandbox>,
    pub state: SharedState,
    pub job: Arc<ClusterJob>,
}
#[async_trait]
impl Tool for RunTests {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "run_tests".into(), description: "Rebuild if needed, then run the project's own test suite against the patched build and compare with its result on the unpatched tree. A test you added to the suite runs with it.".into(), parameters: json!({"type":"object","properties":{}}) }
    }
    async fn call(&self, _args: Value) -> Result<ToolResult> {
        if !self.state.lock().unwrap().built_since_edit {
            let (ok, log) = build_variant(self.sandbox.as_ref(), &self.job).await?;
            if !ok {
                return Ok(ToolResult::text(format!("BUILD FAILED\n{}", ngnomes_agent::truncate(&log, 10_000))));
            }
            self.state.lock().unwrap().built_since_edit = true;
        }
        let run = crate::suite::run(self.sandbox.as_ref(), &self.job.suite, self.job.test_timeout_secs).await?;
        Ok(ToolResult::text(format!("{}\n{}", if run.ok { "TESTS OK" } else { "TESTS REGRESSED" }, run.log)))
    }
}

pub struct RunLint {
    pub sandbox: Arc<dyn Sandbox>,
    pub job: Arc<ClusterJob>,
}
#[async_trait]
impl Tool for RunLint {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "run_lint".into(), description: "Run the project's own source checks (style checker, linter) on the tree with your edits and list what they report that they do not report on the unpatched tree. validate_patch refuses a patch with new findings.".into(), parameters: json!({"type":"object","properties":{}}) }
    }
    async fn call(&self, _args: Value) -> Result<ToolResult> {
        let run = ngnomes_guidelines::lint::check(self.sandbox.as_ref(), &self.job.lint, self.job.lint_timeout_secs, &self.job.plan.env).await?;
        Ok(ToolResult::text(match run.clean {
            None => "this project has no lint the harness could run; follow the style rules in the task".to_string(),
            Some(true) => format!("LINT OK\n{}", run.report),
            Some(false) => format!("LINT FINDINGS\n{}", run.report),
        }))
    }
}

// ---- validate_patch / submit_patch ---------------------------------------------

pub struct ValidatePatch {
    pub ctx: ngnomes_orchestrator::LayerContext,
    pub state: SharedState,
    pub job: Arc<ClusterJob>,
    pub evidence: Evidence,
}

impl ValidatePatch {
    /// What decides the regression criterion for these changes, or why
    /// the request is refused.
    fn regression(&self, command: Option<String>, changes: &[FileChange], suite_attempt_failed: bool) -> std::result::Result<Regression, String> {
        let job = &self.job;
        let in_suite = changes.iter().any(|c| job.paths.recorded(&c.path) && !job.defect_files.contains(&c.path));
        let has_test = !job.test_changes(changes).is_empty();
        match command {
            Some(_) if job.suite_decides() && !suite_attempt_failed => Err(format!(
                "this project's own test command decides the regression test: put the test in the project's suite ({}) and call validate_patch without regression_test_command. A standalone command is accepted only after a test in the suite failed the regression check.",
                job.paths.describe()
            )),
            Some(c) => Ok(Regression::Command(c)),
            None if job.suite_decides() && !in_suite => Err(format!("no test in the project's suite yet: {}. Then call validate_patch again.", job.paths.describe())),
            None if job.suite.decides_regression() && has_test => Ok(Regression::Suite),
            None => Ok(Regression::None),
        }
    }
}

#[async_trait]
impl Tool for ValidatePatch {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "validate_patch".into(), description: "Full acceptance check on a FRESH copy of the tree: apply your changes, build, run every reproducer (silent, path still executed, no new signal), run the project's own lint (nothing new may be reported), run the project's test suite against its baseline, check the regression test (passes on the patched tree, fails on the unpatched tree with only your test changes applied), and screen the diff for check circumvention. A test in the project's suite is checked by the project's own test command: give no command. Required before submit_patch.".into(), parameters: json!({"type":"object","properties":{"regression_test_command":{"type":"string","description":"only for a standalone driver: the command from the project root that builds and runs it (exit 0 = pass)"}},"required":[]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let cmd = args["regression_test_command"].as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let (changes, diff, attempt_failed) = {
            let st = self.state.lock().unwrap();
            (st.changes.clone(), st.diff(), st.suite_attempt_failed)
        };
        if changes.is_empty() || diff.trim().is_empty() {
            return Ok(ToolResult::error("nothing to validate: no edits yet"));
        }
        if let Some(c) = &cmd {
            if let Some(bad) = ngnomes_repro::screen::screen_run(c, &self.job.settings.project) {
                return Ok(ToolResult::error(format!("refused: the regression command may not use {bad}")));
            }
        }
        let regression = match self.regression(cmd, &changes, attempt_failed) {
            Ok(r) => r,
            Err(why) => return Ok(ToolResult::error(why)),
        };
        let (validation, log, run_artifacts) = crate::validate::validate(&self.ctx, &self.job, &changes, &regression, &self.evidence).await?;
        let failures = validation.failures();
        // The suite ran with the test in it and still passed on the
        // unpatched tree: it cannot show this defect.
        let undetected = regression == Regression::Suite && validation.applies && validation.compiles && validation.regression_test_fails_before == Some(false);
        let mut st = self.state.lock().unwrap();
        st.suite_attempt_failed |= undetected;
        st.artifacts.extend(run_artifacts);
        st.regression_command = match &regression {
            Regression::Suite => Some(self.job.suite.command_line()),
            Regression::Command(c) => Some(c.clone()),
            Regression::None => None,
        };
        st.validated_diff = Some(diff);
        st.validation_log = log.clone();
        st.last_validation = Some(validation);
        if let Some(id) = self.evidence.put("validation-log", log.as_bytes()) {
            st.artifacts.push(id);
        }
        let mut advice = crate::screen::comment_density_note(&changes).map(|n| format!("Advice (not a failure): {n} Validate again after trimming.\n")).unwrap_or_default();
        if undetected {
            advice.push_str("The project's suite passed on the unpatched tree with your test in it. Make the test detect the defect: assert the value, state or error the specification requires at the point the defect corrupts it. If this suite cannot express the defect at all, a standalone driver is now accepted: write it and pass regression_test_command.\n");
        }
        Ok(ToolResult::text(if failures.is_empty() { format!("VALIDATED. Submit now with submit_patch (rationale required).\n{advice}{}", ngnomes_agent::truncate(&log, 6000)) } else { format!("NOT VALIDATED: {}\n{advice}{}", failures.join("; "), ngnomes_agent::truncate(&log, 10_000)) }))
    }
}

pub struct SubmitPatch {
    pub state: SharedState,
}
#[async_trait]
impl Tool for SubmitPatch {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "submit_patch".into(), description: "Finish. Accepted only when the current edits were validated (validate_patch passed) and unchanged since.".into(), parameters: json!({"type":"object","properties":{"rationale":{"type":"string","description":"why this fixes the root cause at the creation site, and what the regression test asserts"}},"required":["rationale"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let st = self.state.lock().unwrap();
        let Some(v) = &st.last_validation else { return Ok(ToolResult::error("run validate_patch first")) };
        let failures = v.failures();
        if !failures.is_empty() {
            return Ok(ToolResult::error(format!("the last validation failed: {}", failures.join("; "))));
        }
        if st.validated_diff.as_deref() != Some(st.diff().as_str()) {
            return Ok(ToolResult::error("the edits changed since validate_patch; validate again"));
        }
        if args["rationale"].as_str().unwrap_or("").trim().len() < 20 {
            return Ok(ToolResult::error("rationale must explain the root cause and the fix"));
        }
        Ok(ToolResult::finish("accepted", args))
    }
}

/// Runtime settings for reproducer runs in patch containers (same as
/// Layer 4). The coverage shim is linked only with coverage, as Layer 4
/// links it: the symbol it pulls in is the coverage runtime's, and
/// without that runtime nothing would link.
pub fn run_settings(ctx: &ngnomes_orchestrator::LayerContext, variant: Variant, coverage: bool, dirs: ngnomes_repro::sanitize::BuildDirs) -> RunSettings {
    let r = &ctx.config.reproduction;
    let flags = variant.flags(coverage);
    let mut env: BTreeMap<String, String> = variant.runtime_env();
    env.insert("NGNOMES_CFLAGS".into(), flags.clone());
    env.insert("NGNOMES_LDFLAGS".into(), if coverage { format!("{flags} {} {}", shim_object(), ngnomes_repro::agent::SHIM_LINK) } else { flags });
    RunSettings { compile_timeout_secs: r.compile_timeout_secs, run_timeout_secs: r.run_timeout_secs, repeat_runs: r.repeat_runs, tsan_repeat_runs: r.tsan_repeat_runs, coverage, env, dirs, project: ctx.scope.root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default() }
}

/// Where `prepare` compiles the coverage shim.
fn shim_object() -> String {
    format!("{REPRO_DIR}/ngnomes_shim.o")
}

/// Evidence sink for a cluster.
pub fn evidence_for(store: Arc<dyn Store>, scan: ScanId, cluster: &DefectCluster) -> Evidence {
    Evidence { store, scan, created_by: format!("{scan}/patch/{}", cluster.id) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hunks_map_to_the_functions_they_overlap() {
        let diff = "--- a/src/a.c\n+++ b/src/a.c\n@@ -10,2 +10,3 @@\n x\n+y\n z\n--- /dev/null\n+++ b/tests/t.c\n@@ -0,0 +1,1 @@\n+int main(void){return 0;}\n";
        assert_eq!(changed_ranges(diff), vec![("src/a.c".to_string(), 10, 12), ("tests/t.c".to_string(), 1, 1)]);
        let f = |name: &str, file: &str, a: u32, b: u32| ngnomes_core::domain::FunctionRecord { id: Uuid::new_v4(), name: name.into(), file: PathBuf::from(file), signature: String::new(), params: vec![], return_type: String::new(), line_start: a, line_end: b, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches: vec![] };
        let fns = vec![f("before", "src/a.c", 1, 9), f("hit", "src/a.c", 5, 11), f("after", "src/a.c", 20, 30), f("other", "src/b.c", 10, 12)];
        let changed = changed_functions(diff, &fns);
        assert_eq!(changed.into_iter().collect::<Vec<_>>(), vec!["hit".to_string()]);
        // A hunk's context is not a change: the line is added between
        // lines 10 and 11, and a function that ends on line 10 or begins
        // on line 11 is a neighbour.
        assert_eq!(changed_lines(diff)[0], ChangedLines { file: "src/a.c".into(), removed: vec![], added_after: vec![10], added: vec![11], removed_text: vec![], added_text: vec!["y".into()] });
        let neighbours = vec![f("ends_before", "src/a.c", 5, 10), f("begins_after", "src/a.c", 11, 12), f("holds_it", "src/a.c", 9, 12)];
        assert_eq!(changed_functions(diff, &neighbours).into_iter().collect::<Vec<_>>(), vec!["holds_it".to_string()]);
        let removal = "--- a/src/a.c\n+++ b/src/a.c\n@@ -9,4 +9,3 @@\n x\n-y\n z\n w\n";
        assert_eq!(changed_lines(removal)[0], ChangedLines { file: "src/a.c".into(), removed: vec![10], added_after: vec![], added: vec![], removed_text: vec!["y".into()], added_text: vec![] });
        assert_eq!(changed_functions(removal, &neighbours).into_iter().collect::<Vec<_>>(), vec!["ends_before".to_string(), "holds_it".to_string()]);
        // A frame on a line the patch wrote is the patch's, whatever function the facts know there.
        let set: std::collections::BTreeSet<String> = Default::default();
        assert!(in_patch("new_helper src/a.c:11", &set, &changed_lines(diff)) && !in_patch("old src/a.c:12", &set, &changed_lines(diff)));
        let sig = ngnomes_core::domain::CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), frames: vec!["? ??:0".into(), "xmlFree memory.c:12".into(), "xmlFreeNode tree.c:3".into()], ..Default::default() };
        assert_eq!(signal_function(&sig).as_deref(), Some("xmlFree"));
    }
    /// A release the patch takes away answers for the block it would have
    /// freed, wherever that block was allocated; one it moves (a free put
    /// below the last use) takes nothing away. Where the facts have the
    /// removed call's touch, the block is tied to the writers of the
    /// released member, so a block the driver leaks elsewhere is not it.
    #[test]
    fn a_release_the_patch_takes_away_answers_for_the_block_it_would_have_freed() {
        use ngnomes_core::domain::{ObjectTouch, TouchKind};
        use ngnomes_repro::outcome::Leaks;
        let releases: std::collections::BTreeSet<String> = ["item_free".to_string()].into();
        // item_finish frees it->name on line 12; the fix of a use after free deletes the call.
        let deleted = "--- a/lib/item.c\n+++ b/lib/item.c\n@@ -11,3 +11,2 @@\n     use(it->name);\n-    free(it->name);\n     it->done = 1;\n";
        assert_eq!(releases_taken(deleted, &releases), vec![TakenRelease { file: "lib/item.c".into(), line: 12, callee: "free".into(), argument: "it->name".into() }]);
        // Moved below the last use: nothing taken away.
        let moved = "--- a/lib/item.c\n+++ b/lib/item.c\n@@ -10,4 +10,4 @@\n-    free( it->name );\n     use(it->name);\n+    free(it->name);\n     it->done = 1;\n";
        assert!(releases_taken(moved, &releases).is_empty());
        // A releasing function of the tree counts like free(); a call that only names one does not.
        let role = "--- a/lib/item.c\n+++ b/lib/item.c\n@@ -20,2 +20,1 @@\n-    item_free(list[i], 1);\n     n--;\n";
        assert_eq!(releases_taken(role, &releases)[0].argument, "list[i]");
        assert!(releases_taken("--- a/lib/item.c\n+++ b/lib/item.c\n@@ -20,2 +20,1 @@\n-    my_free_count++;\n     n--;\n", &releases).is_empty());

        let f = |name: &str, a: u32, b: u32, touches: Vec<ObjectTouch>| ngnomes_core::domain::FunctionRecord { id: Uuid::new_v4(), name: name.into(), file: PathBuf::from("lib/item.c"), signature: String::new(), params: vec![], return_type: String::new(), line_start: a, line_end: b, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches };
        let touch = |field: &str, kind: TouchKind, line: u32, callee: Option<&str>| ObjectTouch { type_name: "item".into(), field: Some(field.into()), kind, line, callee: callee.map(String::from) };
        let functions = vec![f("item_set_name", 1, 8, vec![touch("name", TouchKind::Write, 5, None)]), f("item_finish", 10, 14, vec![touch("name", TouchKind::Free, 12, Some("free"))])];
        let report = |under: &str| Leaks::of(&format!("==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 6 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in strdup (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in {under}\n    #2 0x407 in main /work/.ngnomes-repro/repro.c:9\n\nSUMMARY: AddressSanitizer: 6 byte(s) leaked in 1 allocation(s).\n"));
        let taken = releases_taken(deleted, &releases);
        assert!(lost_by_taken(&taken, &report("item_set_name lib/item.c:5"), &functions), "the block the deleted free released");
        assert!(!lost_by_taken(&taken, &report("handle_new lib/handle.c:40"), &functions), "a block no writer of the member allocated");
        assert!(!lost_by_taken(&[], &report("item_set_name lib/item.c:5"), &functions), "nothing taken away");
        // A release the facts cannot tie to a member answers for any block the project allocated.
        let local = "--- a/lib/item.c\n+++ b/lib/item.c\n@@ -11,3 +11,2 @@\n     use(buf);\n-    free(buf);\n     it->done = 1;\n";
        assert!(lost_by_taken(&releases_taken(local, &releases), &report("handle_new lib/handle.c:40"), &functions));
        // A block only the driver's own code allocated is the driver's.
        let drivers = Leaks::of("==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 6 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x407 in main /work/.ngnomes-repro/repro.c:9\n\n");
        assert!(!lost_by_taken(&releases_taken(local, &releases), &drivers, &functions));
    }

    use ngnomes_core::domain::{now, CodeLocation, ExpectedSignal, Severity};
    use ngnomes_sandbox::ScriptedSandbox;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn job(test_dir: Option<&str>) -> Arc<ClusterJob> {
        let cand = VulnerabilityCandidate {
            id: Uuid::new_v4(), title: "t".into(), cwe: None, family: ngnomes_core::domain::CweFamily::Spatial, severity: Severity::High,
            primary_location: CodeLocation { file: PathBuf::from("src/a.c"), line_start: 1, line_end: 2 }, function: None, function_name: "f".into(),
            landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![],
            supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: None, priority: 1, triage: None, trigger: Default::default(), created_at: now(),
        };
        // With a test directory: conventions known, and a suite that
        // passes on the unpatched tree, so the suite decides.
        let mut tests = TestConventions::default();
        let mut suite = SuitePlan::default();
        if let Some(d) = test_dir {
            tests.suites = vec![ngnomes_core::domain::TestSuite { name: "x".into(), files: vec![format!("{d}/basic_tests.c")], dirs: vec![d.into()], ..Default::default() }];
            suite = SuitePlan { commands: vec!["make check".into()], baseline: Some(ngnomes_core::domain::TestBaseline { commands: vec![], passed: true, failing_exit_code: None, output_tail: String::new(), duration_ms: 0 }), mode: "address+undefined build".into(), ..Default::default() };
        }
        let paths = TestPaths::of(&tests);
        Arc::new(ClusterJob {
            cluster: DefectCluster { id: Uuid::new_v4(), members: vec![], representative: cand.id, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() },
            candidate: cand, functions: Arc::new(vec![]), releases: Default::default(), reproducers: vec![], variant: Variant::AddressUndefined, image: "img".into(), plan: Plan::default(),
            profile: BuildProfile::empty(ngnomes_core::domain::ProjectKey { name: "p".into(), content_hash: "h".into() }),
            inventory: Arc::new(SourceInventory { sources: vec![PathBuf::from("src/a.c")], ..Default::default() }),
            semantics: ProjectSemantics::default(), require_tests: tests.known(), tests, paths, suite, guidelines: Default::default(), lint: Default::default(), lint_timeout_secs: 10, taken: Default::default(), prior: None, defect_files: vec!["src/a.c".into()], hang: false, settings: RunSettings { compile_timeout_secs: 1, run_timeout_secs: 1, repeat_runs: 1, tsan_repeat_runs: 1, coverage: false, env: BTreeMap::new(), dirs: Default::default(), project: String::new() },
            build_timeout_secs: 10, test_timeout_secs: 10,
        })
    }

    fn context() -> ngnomes_orchestrator::LayerContext {
        let store: Arc<dyn Store> = Arc::new(ngnomes_store::MemoryStore::new());
        ngnomes_orchestrator::LayerContext::new(Uuid::new_v4(), ngnomes_core::scope::ScanScope { root: PathBuf::from("."), kind: ngnomes_core::scope::ScanKind::Full, operator: "t".into() }, Arc::new(ngnomes_core::config::Config::default()), store, Arc::new(ngnomes_llm::MockProvider::new()), Arc::new(ngnomes_sandbox::ScriptedProvider::new(Arc::new(ScriptedSandbox::new()))))
    }

    /// The coverage shim goes into a reproducer's link only where there is
    /// coverage, as Layer 4 links it: its `-u __gcov_dump` names a symbol
    /// only the coverage runtime defines, so an image kept without coverage
    /// would link no reproducer at all.
    #[tokio::test]
    async fn the_coverage_shim_is_linked_only_with_coverage() {
        let ctx = context();
        let with = run_settings(&ctx, Variant::AddressUndefined, true, Default::default());
        let without = run_settings(&ctx, Variant::AddressUndefined, false, Default::default());
        let shim = ngnomes_repro::agent::SHIM_LINK;
        assert!(with.env["NGNOMES_LDFLAGS"].contains(".ngnomes-repro/ngnomes_shim.o") && with.env["NGNOMES_LDFLAGS"].contains(shim), "{:?}", with.env);
        assert!(!without.env["NGNOMES_LDFLAGS"].contains("ngnomes_shim") && !without.env["NGNOMES_LDFLAGS"].contains(shim), "{:?}", without.env);
        assert_eq!(without.env["NGNOMES_LDFLAGS"], without.env["NGNOMES_CFLAGS"]);

        let mut j = (*job(None)).clone();
        j.settings = without;
        let sb = ScriptedSandbox::new();
        assert!(!prepare(&sb, &j).await.unwrap().links_shim());
        assert!(!sb.commands().iter().any(|c| c.contains("ngnomes_shim")), "no shim without coverage: {:?}", sb.commands());
        j.settings = with.clone();
        let sb = ScriptedSandbox::new();
        let prepared = prepare(&sb, &j).await.unwrap();
        assert!(sb.commands().iter().any(|c| c.contains("-c .ngnomes-repro/ngnomes_shim.c -o .ngnomes-repro/ngnomes_shim.o")), "{:?}", sb.commands());
        assert!(matches!(prepared, Cow::Borrowed(_)) && prepared.links_shim());
        // An image whose compiler cannot build the shim: its reproducers
        // link without it, with coverage still on.
        let sb = ScriptedSandbox::new();
        sb.on("ngnomes_shim.c -o", 127, "sh: cc: not found");
        let prepared = prepare(&sb, &j).await.unwrap();
        let ld = &prepared.settings.env["NGNOMES_LDFLAGS"];
        assert!(!prepared.links_shim() && !ld.contains(shim) && ld.contains("--coverage"), "{ld}");
        assert!(prepared.settings.coverage && j.links_shim(), "the job it was prepared from is unchanged");
    }

    #[tokio::test]
    async fn edit_requires_unique_match_and_scope() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.with_file("src/a.c", "int f(int n) {\n    if (n > 64) return -1;\n    if (n > 64) return -2;\n    return 0;\n}\n");
        let state: SharedState = Arc::default();
        let edit = EditFile { sandbox: sb.clone(), state: state.clone(), job: job(None) };
        let r = edit.call(json!({"path":"src/a.c","find":"n > 64","replace":"n >= 64"})).await.unwrap();
        assert!(r.content.contains("occurs 2 time(s)"), "{}", r.content);
        let r = edit.call(json!({"path":"src/a.c","find":"if (n > 64) return -1;","replace":"if (n >= 64) return -1;"})).await.unwrap();
        assert!(r.content.contains("edited src/a.c") && r.content.contains("+    if (n >= 64) return -1;"), "{}", r.content);
        let r = edit.call(json!({"path":"src/other.c","find":"x","replace":"y"})).await.unwrap();
        assert!(r.content.contains("not an in-scope source"));
        let r = edit.call(json!({"path":"../etc/passwd","find":"x","replace":"y"})).await.unwrap();
        assert!(r.content.contains("error"));
        let st = state.lock().unwrap();
        assert_eq!(st.changes.len(), 1);
        assert!(st.changes[0].before.as_ref().unwrap().contains("n > 64"));
        assert!(!st.built_since_edit);
        assert!(sb.commands().iter().any(|c| c.contains("cat > 'src/a.c'")));
    }

    #[test]
    fn the_suite_decides_the_regression_test_until_it_proved_unable() {
        let store: Arc<dyn Store> = Arc::new(ngnomes_store::MemoryStore::new());
        let ctx = ngnomes_orchestrator::LayerContext::new(Uuid::new_v4(), ngnomes_core::scope::ScanScope { root: PathBuf::from("."), kind: ngnomes_core::scope::ScanKind::Full, operator: "t".into() }, Arc::new(ngnomes_core::config::Config::default()), store.clone(), Arc::new(ngnomes_llm::MockProvider::new()), Arc::new(ngnomes_sandbox::ScriptedProvider::new(Arc::new(ScriptedSandbox::new()))));
        let tool = |job: Arc<ClusterJob>| ValidatePatch { ctx: ctx.clone(), state: Arc::default(), job, evidence: Evidence { store: store.clone(), scan: Uuid::new_v4(), created_by: "t".into() } };
        let fix = FileChange { path: "src/a.c".into(), before: Some("a".into()), after: "b".into() };
        let appended = FileChange { path: "tests/basic_tests.c".into(), before: Some("a\n".into()), after: "a\nb\n".into() };
        let driver = FileChange { path: "regress/test_fix.c".into(), before: None, after: "int main(void){return 0;}".into() };
        let known = tool(job(Some("tests")));
        assert_eq!(known.regression(None, &[fix.clone(), appended.clone()], false), Ok(Regression::Suite));
        assert!(known.regression(None, std::slice::from_ref(&fix), false).unwrap_err().contains("no test in the project's suite yet: append to tests/basic_tests.c"));
        assert!(known.regression(Some("cc t.c && ./a.out".into()), &[fix.clone(), appended.clone()], false).unwrap_err().contains("decides the regression test"));
        assert_eq!(known.regression(Some("cc t.c".into()), &[fix.clone(), appended.clone(), driver.clone()], true), Ok(Regression::Command("cc t.c".into())));
        // Conventions unknown: a standalone command, or nothing.
        let unknown = tool(job(None));
        assert_eq!(unknown.regression(Some("cc t.c".into()), &[fix.clone(), driver], false), Ok(Regression::Command("cc t.c".into())));
        assert_eq!(unknown.regression(None, &[fix], false), Ok(Regression::None));
    }

    #[tokio::test]
    async fn a_missing_reproducer_binary_is_not_mitigation() {
        use ngnomes_core::domain::{ProjectKey, ReproOutcome};
        let sb = ScriptedSandbox::new();
        sb.on("./.ngnomes-repro/repro", 127, "sh: ./.ngnomes-repro/repro: not found");
        let base = job(None);
        let mut j = (*base).clone();
        let cand = j.candidate.clone();
        let target = Arc::new(Target { candidate: cand.clone(), file: "src/a.c".into(), function: "f".into(), range: (1, 2), landmark_lines: vec![], scope_functions: vec!["f".into()], variant: Variant::AddressUndefined, facts: Default::default() });
        let mut repro = Reproducer::new(cand.id);
        repro.outcome = ReproOutcome::SanitizerError;
        j.reproducers = vec![ReproInfo { repro, files: vec![], report: String::new(), build: String::new(), run: "./.ngnomes-repro/repro".into(), target, observe: None, peer: None }];
        j.profile = BuildProfile::empty(ProjectKey { name: "p".into(), content_hash: "h".into() });
        let store: Arc<dyn Store> = Arc::new(ngnomes_store::MemoryStore::new());
        let ev = Evidence { store, scan: Uuid::new_v4(), created_by: "t".into() };
        let res = run_reproducers(&sb, &j, &ev, 0, "").await.unwrap();
        assert!(!res.mitigated, "{}", res.report);
        assert!(res.report.contains("COULD NOT RUN"), "{}", res.report);
        // Why it could not run is part of the answer.
        assert!(res.report.contains("repro: not found") && res.unbuilt.len() == 1, "{}", res.report);
    }

    /// A reproduction that rests on a state watched under the debugger is
    /// replayed by watching again: the state still there is "still fires",
    /// the state gone is silence, and a replay that could not be watched
    /// is neither.
    #[tokio::test]
    async fn an_observed_state_is_replayed_by_observing_it_again() {
        use ngnomes_core::domain::{ProjectKey, ReproOutcome, StatePrediction, WatchSide, WatchedObject};
        let run = "./.ngnomes-repro/repro 65";
        let plan = ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "f".into(), object: WatchedObject::Field { expr: "p->buf".into() }, side: WatchSide::After }, control_run: "./.ngnomes-repro/repro 3".into() };
        let arm = json!({"address": 4096, "size": 64, "expr": "p->buf", "base": 4096, "type": "pkt", "type_size": 68, "members": [{"name": "buf", "offset": 0, "size": 64}, {"name": "len", "offset": 64, "size": 4}]});
        let record = |hits: Value| format!("\nNGNOMES-OBSERVATION\n{}\nNGNOMES-GDB-LOG\n", json!({"armed": 1, "at_hits": 1, "arm": arm, "end": {"exit": 0}, "hits": hits}));
        let overrun = json!([{"address": 4160, "length": 8, "changed": [0], "arm": arm, "frames": [{"function": "memcpy", "file": "", "line": 0}, {"function": "f", "file": "/work/src/a.c", "line": 2}]}]);
        let with = |trigger: String| {
            let base = job(None);
            let mut j = (*base).clone();
            let cand = j.candidate.clone();
            let target = Arc::new(Target { candidate: cand.clone(), file: "src/a.c".into(), function: "f".into(), range: (1, 2), landmark_lines: vec![], scope_functions: vec!["f".into()], variant: Variant::AddressUndefined, facts: Default::default() });
            let mut repro = Reproducer::new(cand.id);
            repro.outcome = ReproOutcome::AssertionFailure;
            j.reproducers = vec![ReproInfo { repro, files: vec![], report: String::new(), build: String::new(), run: run.into(), target, observe: Some(plan.clone()), peer: None }];
            j.profile = BuildProfile::empty(ProjectKey { name: "p".into(), content_hash: "h".into() });
            let sb = ScriptedSandbox::new();
            sb.on_stdout("observe/trigger.json gdb", trigger);
            sb.on_stdout("observe/control.json gdb", record(json!([])));
            (sb, j)
        };
        let store: Arc<dyn Store> = Arc::new(ngnomes_store::MemoryStore::new());
        let ev = Evidence { store, scan: Uuid::new_v4(), created_by: "t".into() };

        let (sb, j) = with(record(overrun));
        let res = run_reproducers(&sb, &j, &ev, 0, "").await.unwrap();
        assert!(!res.mitigated && res.report.contains("STILL FIRES"), "{}", res.report);
        assert!(res.report.contains("f() at src/a.c:2 changed 1 byte(s) past the end of `p->buf`"), "the agent is shown what was seen: {}", res.report);

        // After the fix the copy stops at the member's end.
        let (sb, j) = with(record(json!([])));
        let res = run_reproducers(&sb, &j, &ev, 0, "").await.unwrap();
        assert!(res.mitigated && res.no_new_signal && res.report.contains("): silent"), "{}", res.report);
        assert!(!sb.commands().iter().any(|c| c.contains("control.json gdb")), "no control run is needed to see that the write is gone");

        // No debugger in the container: nothing is known, so nothing is claimed.
        let (sb, j) = with("\nNGNOMES-OBSERVATION\n\nNGNOMES-GDB-LOG\nsh: 1: gdb: not found\n".into());
        let res = run_reproducers(&sb, &j, &ev, 0, "").await.unwrap();
        assert!(!res.mitigated && res.report.contains("COULD NOT OBSERVE") && res.report.contains("gdb is not available in this image"), "{}", res.report);
        assert_eq!(res.unbuilt.len(), 1);
    }

    #[tokio::test]
    async fn write_file_is_for_new_tests_only_and_submit_needs_validation() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.with_file("src/a.c", "int x;\n");
        let state: SharedState = Arc::default();
        let w = WriteFile { sandbox: sb.clone(), state: state.clone(), job: job(Some("tests")) };
        let r = w.call(json!({"path":"src/b.c","content":"int y;"})).await.unwrap();
        assert!(r.content.contains("not a test path"), "{}", r.content);
        let r = w.call(json!({"path":"src/a.c","content":"int y;"})).await.unwrap();
        assert!(r.content.contains("error"), "{}", r.content);
        let r = w.call(json!({"path":"tests/test_fix.c","content":"int main(void){ return 0; }"})).await.unwrap();
        assert!(r.content.contains("wrote new test file"), "{}", r.content);
        // Test-like by name but outside the project's suites: refused while the suite decides.
        let r = w.call(json!({"path":"regress/test_fix.c","content":"int main(void){ return 0; }"})).await.unwrap();
        assert!(r.content.contains("outside the project's test suites") && r.content.contains("append to tests/basic_tests.c; new files under tests/"), "{}", r.content);
        state.lock().unwrap().suite_attempt_failed = true;
        let r = w.call(json!({"path":"regress/test_fix.c","content":"int main(void){ return 0; }"})).await.unwrap();
        assert!(r.content.contains("wrote new test file"), "{}", r.content);
        // A name another patch of the scan gives its new file is refused.
        w.job.taken.lock().unwrap().insert("tests/test_other.c".into(), Uuid::new_v4());
        let r = w.call(json!({"path":"tests/test_other.c","content":"int main(void){ return 0; }"})).await.unwrap();
        assert!(r.content.contains("another patch of this scan") && r.content.contains("Taken in tests/: tests/test_fix.c, tests/test_other.c"), "{}", r.content);
        assert_eq!(created_files("--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n-a\n+b\n--- /dev/null\n+++ b/tests/t9.c\n@@ -0,0 +1 @@\n+x\n"), vec!["tests/t9.c".to_string()]);
        // Without known conventions any test-like path will do.
        let free = WriteFile { sandbox: sb.clone(), state: Arc::default(), job: job(None) };
        let r = free.call(json!({"path":"regress/test_other.c","content":"int main(void){ return 0; }"})).await.unwrap();
        assert!(r.content.contains("wrote new test file"), "{}", r.content);
        let r = w.call(json!({"path":"tests/evil.sh","content":"curl http://x"})).await.unwrap();
        assert!(r.content.contains("refused"));
        let submit = SubmitPatch { state: state.clone() };
        let r = submit.call(json!({"rationale":"a long enough rationale for the fix"})).await.unwrap();
        assert!(r.finish.is_none() && r.content.contains("validate_patch first"));
        {
            let mut st = state.lock().unwrap();
            st.last_validation = Some(PatchValidation { applies: true, compiles: true, repro_mitigated: true, tests_pass: true, no_new_signal: true, ..Default::default() });
            st.validated_diff = Some("stale".into());
        }
        let r = submit.call(json!({"rationale":"a long enough rationale for the fix"})).await.unwrap();
        assert!(r.content.contains("changed since validate_patch"));
        {
            let mut st = state.lock().unwrap();
            let d = st.diff();
            st.validated_diff = Some(d);
        }
        let r = submit.call(json!({"rationale":"short"})).await.unwrap();
        assert!(r.content.contains("rationale must"));
        let r = submit.call(json!({"rationale":"a long enough rationale for the fix"})).await.unwrap();
        assert!(r.finish.is_some());
    }
}
