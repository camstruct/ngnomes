//! The patch agent's tools and the shared execution helpers (variant
//! build, reproducer re-runs, test-suite comparison) that both the
//! working container and the fresh validation containers use.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{Tool, ToolResult};
use ngnomes_core::domain::{BuildProfile, DefectCluster, PatchValidation, ProjectSemantics, Reproducer, RoleKind, RunRecord, ScanId, SourceInventory, TestConventions, VulnerabilityCandidate};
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
    /// clear what their argument owns), by name and role: a patch that
    /// takes one of their calls away answers for the block it would have
    /// freed.
    pub releases: Arc<Releases>,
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
    /// The plain build's directory the cluster's containers drop: where it
    /// has one of its own (`BuildDirs::plain_apart`) and the project's
    /// suite does not run on it (`SuitePlan::plain_dropped`, the rule the
    /// variant's suite and lint were measured by). A reproducer or a test
    /// linked against that uninstrumented library, however it found it (a
    /// command that names it, a `find`, a script), runs code no patch
    /// rebuilt into the sanitized build reaches: a correct patch would
    /// never silence it, and an unchanged one could pass for one.
    pub fn plain_dropped(&self) -> Option<&str> {
        self.suite.plain_dropped(&self.settings.dirs, &self.inventory.sources)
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
    put_files(sandbox, &job.reproducers).await?;
    Ok(if shim { Cow::Borrowed(job) } else { Cow::Owned(job.without_shim()) })
}

/// Write these reproducers' files into the container.
async fn put_files(sandbox: &dyn Sandbox, reproducers: &[ReproInfo]) -> Result<()> {
    let opts = ExecOptions::timeout(120);
    for r in reproducers {
        for (path, content) in &r.files {
            sandbox.exec(&write_command(path, content), &opts).await?;
        }
    }
    Ok(())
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
    /// candidates by validation. A replay of a campaign's input adds none:
    /// such a signal does not count against the patch, and is no finding.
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
    read_hunks(diff, |e| match e {
        Hunks::File(file) => out.push(ChangedLines { file, ..Default::default() }),
        Hunks::Hunk => {}
        Hunks::Line(kind, old, new, text) => {
            let Some(f) = out.last_mut() else { return };
            match kind {
                Body::Removed => {
                    f.removed.push(old);
                    f.removed_text.push(text.to_string());
                }
                Body::Added => {
                    f.added.push(new);
                    f.added_text.push(text.to_string());
                    let after = old.saturating_sub(1);
                    if f.added_after.last() != Some(&after) {
                        f.added_after.push(after);
                    }
                }
                Body::Context => {}
            }
        }
    });
    out
}

/// What a line of a hunk is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Body {
    Context,
    Removed,
    Added,
}

/// What `read_hunks` meets in a unified diff, in order.
pub(crate) enum Hunks<'a> {
    /// A file: its path after the diff, or before it for a file the diff
    /// deletes.
    File(String),
    Hunk,
    /// A line of a hunk, with its number in the file before the diff and
    /// after it: for an added line the first is the number of the line
    /// it is put before, for a removed one the second is the number the
    /// line after it has.
    Line(Body, u32, u32, &'a str),
}

/// A unified diff read by its hunks' counters: a hunk's lines are its
/// lines until both counts are used up, so a removed line that itself
/// begins with `-- ` or an added one that begins with `++ ` is a line of
/// the hunk and never a file's header. A side of zero lines starts after
/// the line its header names.
pub(crate) fn read_hunks<'a>(diff: &'a str, mut on: impl FnMut(Hunks<'a>)) {
    let (mut old_no, mut new_no, mut old_left, mut new_left) = (0u32, 0u32, 0u32, 0u32);
    let mut old_path = String::new();
    for line in diff.lines() {
        let first = line.as_bytes().first().copied();
        if (old_left > 0 || new_left > 0) && matches!(first, None | Some(b' ' | b'-' | b'+' | b'\\')) {
            let text = line.get(1..).unwrap_or("");
            match first {
                Some(b'-') => {
                    on(Hunks::Line(Body::Removed, old_no, new_no, text));
                    (old_no, old_left) = (old_no + 1, old_left.saturating_sub(1));
                }
                Some(b'+') => {
                    on(Hunks::Line(Body::Added, old_no, new_no, text));
                    (new_no, new_left) = (new_no + 1, new_left.saturating_sub(1));
                }
                Some(b'\\') => {}
                _ => {
                    on(Hunks::Line(Body::Context, old_no, new_no, text));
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
            on(Hunks::File(if p == "/dev/null" { old_path.clone() } else { p.trim_start_matches("b/").to_string() }));
        } else if let Some((a, b, c, d)) = ngnomes_discovery::history::hunk_counters(line) {
            (old_no, old_left, new_no, new_left) = (if b == 0 { a + 1 } else { a }, b, if d == 0 { c + 1 } else { c }, d);
            on(Hunks::Hunk);
        }
    }
}

/// Where a line of `file` as a diff leaves it stood before the diff: the
/// inverse of `upstream::moved`, read from the same hunks. A line the diff
/// added stood nowhere. Both paths are relative to the tree.
pub(crate) fn line_before(diff: &str, file: &str, line: u32) -> Option<u32> {
    // The file's hunk lines in order: kind, number before and after.
    let mut seen: Vec<(Body, u32, u32)> = Vec::new();
    let mut ours = false;
    read_hunks(diff, |e| match e {
        Hunks::File(path) => ours = path == file,
        Hunks::Line(kind, old, new, _) if ours => seen.push((kind, old, new)),
        _ => {}
    });
    // The numbers of the next line before and after the diff, once the
    // hunk lines above `line` are read.
    let (mut old_next, mut new_next) = (0u32, 0u32);
    for &(kind, old, new) in &seen {
        match kind {
            Body::Context if new == line => return Some(old),
            Body::Added if new == line => return None,
            // Below `line`; a removed line stood before the line its second number names.
            _ if new > line => break,
            Body::Context => (old_next, new_next) = (old + 1, new + 1),
            Body::Removed => (old_next, new_next) = (old + 1, new),
            Body::Added => (old_next, new_next) = (old, new + 1),
        }
    }
    Some((i64::from(line) + i64::from(old_next) - i64::from(new_next)).max(1) as u32)
}

/// Each hunk of each file as it reads before the diff and after: every
/// line with its number and whether the diff changed it.
struct Sides<'a> {
    file: String,
    old: Vec<Vec<(u32, bool, &'a str)>>,
    new: Vec<Vec<(u32, bool, &'a str)>>,
}

fn hunk_sides(diff: &str) -> Vec<Sides<'_>> {
    let mut out: Vec<Sides> = Vec::new();
    read_hunks(diff, |e| match e {
        Hunks::File(file) => out.push(Sides { file, old: Vec::new(), new: Vec::new() }),
        Hunks::Hunk => {
            if let Some(f) = out.last_mut() {
                f.old.push(Vec::new());
                f.new.push(Vec::new());
            }
        }
        Hunks::Line(kind, old, new, text) => {
            let Some(f) = out.last_mut() else { return };
            if kind != Body::Added {
                if let Some(side) = f.old.last_mut() {
                    side.push((old, kind == Body::Removed, text));
                }
            }
            if kind != Body::Removed {
                if let Some(side) = f.new.last_mut() {
                    side.push((new, kind == Body::Added, text));
                }
            }
        }
    });
    out
}

/// A release a diff takes away: a call to `free`, `realloc` or a function
/// with a releasing role that starts on a line it removes, beyond the
/// releases of the same pointer it adds to the file. A free moved below
/// the last use takes nothing away, and neither does a release rewritten
/// as another that frees the same pointer; a release replaced by a call
/// that does less still does (a bare `free` for a function that frees the
/// members too, a function that clears what the pointer owns for a free
/// of the pointer). Calls are read as the compiler reads them:
/// whole across their lines, with comments and literals left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenRelease {
    pub file: String,
    /// The line the call starts on, numbered in the file before the diff.
    pub line: u32,
    pub callee: String,
    /// Its first argument: the pointer, as `pointer_named` writes it.
    pub argument: String,
}

/// The C library's own releases, by what they do (`reallocarray` is
/// `realloc` with its size in two arguments); the tree's are named by
/// their roles.
fn libc_release(name: &str) -> Option<&'static str> {
    match name {
        "free" => Some("free"),
        "realloc" | "reallocarray" => Some("realloc"),
        _ => None,
    }
}

/// The functions with a releasing role, by name, and which role: a
/// deallocator frees the pointer it is given, a function that clears
/// frees what the pointer owns and leaves the pointer itself valid.
pub type Releases = BTreeMap<String, RoleKind>;

/// The releasing roles among a scan's API roles. A name that clears in
/// any of its roles (a definition per build configuration) is one that
/// clears: it is not known to free its pointer.
pub fn releases_of(roles: impl IntoIterator<Item = ngnomes_core::domain::ApiRole>) -> Releases {
    let mut out = Releases::new();
    for r in roles.into_iter().filter(|r| matches!(r.kind, RoleKind::Deallocator | RoleKind::Clears)) {
        let kind = out.entry(r.name).or_insert(r.kind);
        if r.kind == RoleKind::Clears {
            *kind = RoleKind::Clears;
        }
    }
    out
}

pub fn releases_taken(diff: &str, releases: &Releases, functions: &[ngnomes_core::domain::FunctionRecord]) -> Vec<TakenRelease> {
    let is_release = |name: &str| libc_release(name).is_some() || releases.contains_key(name);
    let same = |by: &str, callee: &str| by == callee || libc_release(by).is_some() && libc_release(by) == libc_release(callee);
    // Whether a call to `by` releases at least what one to `callee` did. A
    // free or realloc released the pointer it was given, and so does any
    // of the C library's releases or a deallocator, never a function that
    // clears: that leaves its argument valid, whatever the facts show it
    // calls. A function of the tree's releases what the facts show it
    // calls.
    let frees_pointer = |by: &str| libc_release(by).is_some() || releases.get(by) == Some(&RoleKind::Deallocator);
    let covers = |by: &str, callee: &str| same(by, callee) || if libc_release(callee).is_some() { frees_pointer(by) } else { functions.iter().any(|f| f.name == by && f.calls.iter().any(|c| c == callee)) };
    let mut out = Vec::new();
    for file in hunk_sides(diff) {
        let mut added: Vec<Option<(String, String)>> = file.new.iter().flat_map(|side| changed_calls(side, &is_release)).map(|(_, callee, argument)| Some((callee, argument))).collect();
        for (line, callee, argument) in file.old.iter().flat_map(|side| changed_calls(side, &is_release)) {
            let pick = |fits: &dyn Fn(&str) -> bool| added.iter().position(|a| a.as_ref().is_some_and(|(by, arg)| *arg == argument && fits(by)));
            match pick(&|by| same(by, &callee)).or_else(|| pick(&|by| covers(by, &callee))) {
                Some(k) => added[k] = None,
                None => out.push(TakenRelease { file: file.file.clone(), line, callee, argument }),
            }
        }
    }
    out
}

/// The release calls that start on a changed line of one side of a hunk:
/// the line, the callee and the pointer it is given. The side is read
/// whole, context included, so a call runs on across its lines and a
/// comment opened on a line of context covers the lines after it.
fn changed_calls(side: &[(u32, bool, &str)], is_release: &dyn Fn(&str) -> bool) -> Vec<(u32, String, String)> {
    let mut text = String::new();
    let mut starts = Vec::with_capacity(side.len());
    for (_, _, t) in side {
        starts.push(text.len());
        text.push_str(t);
        text.push('\n');
    }
    release_calls(&code_only(&text), is_release)
        .into_iter()
        .filter_map(|(at, callee, argument)| {
            let (line, changed, _) = side[starts.partition_point(|s| *s <= at).saturating_sub(1)];
            changed.then_some((line, callee, argument))
        })
        .collect()
}

/// C text with its comments and its string and character literals
/// blanked out, byte for byte and line breaks kept: what a call is read
/// from. A literal ends with its line.
fn code_only(text: &str) -> String {
    #[derive(PartialEq)]
    enum In {
        Code,
        Block,
        Line,
        Literal(u8),
    }
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let mut state = In::Code;
    let mut i = 0;
    while i < b.len() {
        let (c, next) = (b[i], b.get(i + 1).copied());
        // Two characters read as one: a comment's opening and closing, an escape.
        let pair = match state {
            In::Code if c == b'/' && next == Some(b'*') => Some(In::Block),
            In::Code if c == b'/' && next == Some(b'/') => Some(In::Line),
            In::Block if c == b'*' && next == Some(b'/') => Some(In::Code),
            In::Literal(q) if c == b'\\' && next.is_some_and(|n| n != b'\n') => Some(In::Literal(q)),
            _ => None,
        };
        if let Some(after) = pair {
            out[i] = b' ';
            out[i + 1] = b' ';
            (state, i) = (after, i + 2);
            continue;
        }
        let mut blank = state != In::Code;
        match state {
            In::Code if c == b'"' || c == b'\'' => (state, blank) = (In::Literal(c), true),
            In::Literal(q) if c == q => state = In::Code,
            _ => {}
        }
        if c == b'\n' {
            if matches!(state, In::Line | In::Literal(_)) {
                state = In::Code;
            }
        } else if blank {
            out[i] = b' ';
        }
        i += 1;
    }
    // Only ASCII bytes change state, so a character is blanked whole or kept whole.
    String::from_utf8(out).unwrap_or_default()
}

/// The calls in a text of C to a function `is_release` names: where the
/// callee's name starts, the callee, and its first argument as
/// `pointer_named` writes it.
fn release_calls(code: &str, is_release: &dyn Fn(&str) -> bool) -> Vec<(usize, String, String)> {
    let b = code.as_bytes();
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
        let name = &code[start..i];
        let mut j = i;
        while j < b.len() && b[j].is_ascii_whitespace() {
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
        out.push((start, name.to_string(), pointer_named(&code[from..k])));
    }
    out
}

/// A pointer as a release names it, written one way: without blanks,
/// casts or the parentheses around it (`(void *) (it->name)` is
/// `it->name`).
fn pointer_named(argument: &str) -> String {
    let mut s: String = argument.chars().filter(|c| !c.is_whitespace()).collect();
    while let Some(close) = s.strip_prefix('(').and_then(|_| closing(&s, 0)) {
        let rest = &s[close + 1..];
        // A cast: a type in parentheses, then what it applies to.
        let inner = &s[1..close];
        let is_type = !inner.is_empty() && !inner.starts_with(|c: char| c.is_ascii_digit() || c == '*') && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '*');
        s = if rest.is_empty() {
            // Parentheses around the whole of it.
            inner.to_string()
        } else if is_type && rest.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '_' | '(' | '*' | '&')) {
            rest.to_string()
        } else {
            break;
        };
    }
    s
}

/// The index of the bracket that closes the one at `open` in `s`.
fn closing(s: &str, open: usize) -> Option<usize> {
    let (o, c) = match s.as_bytes().get(open)? {
        b'(' => (b'(', b')'),
        b'[' => (b'[', b']'),
        _ => return None,
    };
    let mut depth = 0usize;
    for (i, b) in s.bytes().enumerate().skip(open) {
        if b == o {
            depth += 1;
        } else if b == c {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// The member a released pointer is (`it->name`, `c->host.rawalloc`,
/// `l->items[i].name`, `s.buf[i]`): what follows its last `->` or `.`,
/// once the indexes at its end are taken off. `None` for a variable.
fn member_named(pointer: &str) -> Option<&str> {
    let mut s = pointer;
    while s.ends_with(']') {
        let open = (0..s.len()).rev().find(|&i| s.as_bytes()[i] == b'[' && closing(s, i) == Some(s.len() - 1))?;
        s = &s[..open];
    }
    let at = s.rfind("->").map(|i| i + 2).max(s.rfind('.').map(|i| i + 1))?;
    let member = &s[at..];
    (!member.is_empty() && member.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some(member)
}

/// Whether a leak on the patched tree is a block a release the patch took
/// away would have freed: a block nothing points at any more, allocated
/// by the project's code. Where the facts have the removed call's touch,
/// the released member ties it closer: the block must have been allocated
/// under a function that writes that member, under the function the call
/// was removed from, or on a line whose function touches the member
/// otherwise (its address handed to a helper that sets it). The leak's
/// frames are numbered on the tree with `diff` in, the facts on the tree
/// as scanned: a frame's line is read back through the diff before it is
/// compared with a touch, and a line the diff wrote touches nothing the
/// facts know. What still goes by `leak_through` alone: a return added
/// before a release that stays, and a last pointer overwritten.
pub fn lost_by_taken(taken: &[TakenRelease], leaks: &ngnomes_repro::outcome::Leaks, functions: &[ngnomes_core::domain::FunctionRecord], diff: &str) -> bool {
    use ngnomes_core::domain::TouchKind;
    use ngnomes_repro::outcome::{frame_place, is_driver_frame};
    let direct: Vec<&ngnomes_repro::outcome::LeakRecord> = leaks.records.iter().filter(|r| r.direct && r.frames.iter().any(|f| !is_driver_frame(f))).collect();
    if direct.is_empty() {
        return false;
    }
    taken.iter().any(|t| {
        let holder = functions.iter().find(|f| same_file(&f.file.to_string_lossy(), &t.file) && f.line_start <= t.line && t.line <= f.line_end);
        // The member the pointer names, as the facts filed the call.
        let named = member_named(&t.argument);
        let member = holder.and_then(|f| f.touches.iter().find(|x| x.line == t.line && x.callee.as_deref() == Some(t.callee.as_str()) && x.field.is_some() && x.field.as_deref() == named)).map(|x| (x.type_name.as_str(), x.field.as_deref().unwrap_or("")));
        let Some((ty, field)) = member else { return true };
        let writers: std::collections::BTreeSet<&str> = functions
            .iter()
            .filter(|f| f.touches.iter().any(|x| x.type_name == ty && x.field.as_deref() == Some(field) && matches!(x.kind, TouchKind::Write | TouchKind::Alloc)))
            .map(|f| f.name.as_str())
            .chain(holder.map(|f| f.name.as_str()))
            .collect();
        let touched_there = |name: &str, file: &str, line: u32| {
            functions.iter().any(|f| {
                let path = f.file.to_string_lossy();
                f.name == name && same_file(&path, file) && line_before(diff, &path, line).is_some_and(|line| f.touches.iter().any(|x| x.line == line && x.type_name == ty && x.field.as_deref() == Some(field)))
            })
        };
        direct.iter().any(|r| r.frames.iter().any(|f| !is_driver_frame(f) && frame_place(f).is_some_and(|(name, file, line)| writers.contains(name) || touched_there(name, file, line))))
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

/// A misaligned access a run showed on a line the patch wrote: the report
/// that ended the run or one the run went past before it, each placed by
/// its own location, the first frame that is not the driver's.
fn misaligned_written<'a>(obs: &'a ngnomes_repro::outcome::Observed, lines: &[ChangedLines]) -> Option<&'a ngnomes_core::domain::CrashSignature> {
    use ngnomes_repro::outcome::{frame_place, is_driver_frame, recoverable};
    obs.signature.iter().chain(&obs.recovered).filter(|s| recoverable(s)).find(|s| s.frames.iter().find(|f| !is_driver_frame(f)).and_then(|f| frame_place(f)).is_some_and(|(_, file, line)| lines.iter().any(|c| same_file(file, &c.file) && c.added.contains(&line))))
}

/// Whether a run's landmark lines executed, as far as its coverage says:
/// only a record the coverage dump made can say it. One made from a
/// signal's frame naming the function knows that the function ran, not
/// which of its lines did. `None`: unknown.
pub fn landmarks_reached(job: &ClusterJob, target: &Target, reach: &ngnomes_core::domain::ReachabilitySignals) -> Option<bool> {
    let read = job.settings.coverage && reach.known && (target.landmark_lines.is_empty() || target.landmark_lines.iter().any(|l| reach.lines_expected.contains(l)));
    read.then_some(reach.function_reached && (target.landmark_lines.is_empty() || target.landmark_lines.iter().any(|l| reach.lines_reached.contains(l))))
}

/// The function of a signal's first in-tree frame.
pub fn signal_function(sig: &ngnomes_core::domain::CrashSignature) -> Option<String> {
    sig.frames.iter().find(|f| !f.starts_with("? ") && !ngnomes_repro::outcome::is_driver_frame(f)).map(|f| f.split(' ').next().unwrap_or("?").to_string())
}

/// Run every reproducer of the cluster against the tree in `sandbox`,
/// each as a replay of its record is made, the way the upstream check
/// makes one: from an emptied reproducer directory (the coverage shim
/// aside) holding its own files alone, built and run by its own commands.
/// A record whose build makes nothing then runs nothing, never the binary
/// a sibling's build left there. The directory is left as `prepare` left
/// it, every reproducer's files and nothing a replay built, for whatever
/// runs next (a regression command finds there what it finds on the
/// unpatched tree). `diff` is the current patch, so a signal raised in a
/// function it does not touch can be told from one it caused, and each
/// replay is judged on the lines the patch left its ties at
/// (`upstream::moved_ties`): a line that places a report by its number, a
/// caller's use of what the candidate returned, shifts with every line the
/// patch writes above it, and judged at its old number the same fault
/// would read as a further signal elsewhere.
pub async fn run_reproducers(sandbox: &dyn Sandbox, job: &ClusterJob, evidence: &Evidence, iteration: u32, diff: &str) -> Result<ReproResults> {
    run_each(sandbox, job, evidence, iteration, diff, true).await
}

/// Run the cluster's reproducers in the reproducer directory as the
/// caller left it: nothing is emptied or written. The upstream check
/// empties it and writes one record's files itself, and its later
/// replays of that record run the binary the first one built. Its targets
/// are already read on the tree with the fix in (`upstream::moved_target`).
pub async fn run_in_place(sandbox: &dyn Sandbox, job: &ClusterJob, evidence: &Evidence, iteration: u32, diff: &str) -> Result<ReproResults> {
    run_each(sandbox, job, evidence, iteration, diff, false).await
}

/// What a record that cannot be replayed from its own files and commands
/// is told apart by, in place of a run (`Reproducer::not_self_contained`).
pub const NOT_SELF_CONTAINED: &str = "its record's files and commands do not rebuild the reproducer on their own (the reproduction layer's confirmation, run from them alone in an emptied directory, did not build or run its driver), so it is not run";

/// `alone`: each record's files alone in an emptied directory, and its
/// target's lines those of the tree as scanned, moved through `diff` here.
async fn run_each(sandbox: &dyn Sandbox, job: &ClusterJob, evidence: &Evidence, iteration: u32, diff: &str, alone: bool) -> Result<ReproResults> {
    let mut res = ReproResults { mitigated: true, no_new_signal: true, landmarks_still_reached: None, ..Default::default() };
    let changed = changed_functions(diff, &job.functions);
    let lines = changed_lines(diff);
    let taken = releases_taken(diff, &job.releases, &job.functions);
    let opts = ExecOptions::timeout(120);
    for (i, r) in job.reproducers.iter().enumerate() {
        // A replay of such a record cannot be made: it says nothing
        // either way, and reads as a reproducer that could not run.
        if r.repro.not_self_contained {
            res.report.push_str(&format!("reproducer {} ({}): COULD NOT RUN — {NOT_SELF_CONTAINED}\n", i + 1, r.target.candidate.title));
            res.unbuilt.push(NOT_SELF_CONTAINED.to_string());
            res.mitigated = false;
            res.records.push(RunRecord { iteration, build_command: r.build.clone(), run_command: r.run.clone(), ..Default::default() });
            continue;
        }
        if alone {
            sandbox.exec(&ngnomes_repro::tools::clear_command(), &opts).await?;
            put_files(sandbox, std::slice::from_ref(r)).await?;
        }
        // As many executions as the reproduction needed to show the signal, at least.
        let repeat = crate::replay_executions(&r.repro).max(ngnomes_repro::tools::default_executions(&r.target, &job.settings));
        let moving = alone && !diff.trim().is_empty();
        let patched = if moving { Arc::new(crate::upstream::moved_ties(&r.target, diff)) } else { Arc::clone(&r.target) };
        // An observed state's window, read on the patched tree's lines.
        let observe = r.observe.as_ref().map(|p| if moving { p.moved(|file, line| crate::upstream::moved_lines(diff, file, line)) } else { p.clone() });
        let (record, obs, text) = execute_run(sandbox, &patched, &job.settings, evidence, iteration, &r.build, &r.run, Some(repeat), observe.as_ref(), r.peer.as_ref()).await?;
        let still = record.matched_expected;
        // A state that could not be observed says nothing: it is not silence.
        let unobserved = record.observation.as_ref().map(|o| o.status == ngnomes_core::domain::ObservationStatus::Unobserved).unwrap_or(false);
        let mut new_signal = !still && obs.as_ref().map(|o| o.signature.is_some() && o.outcome != ngnomes_core::domain::ReproOutcome::NotReproduced).unwrap_or(false);
        // A misaligned access is the one report a run goes on after: code
        // that reads a wire format through cast pointers shows it before
        // and after any patch. It is the patch's only on a line it wrote,
        // and then whatever else the run showed and whichever report
        // ended it.
        let wrote = if still { None } else { obs.as_ref().and_then(|o| misaligned_written(o, &lines)) };
        new_signal |= wrote.is_some();
        let mut went_past: Option<String> = None;
        if new_signal && wrote.is_none() {
            if let Some(sig) = obs.as_ref().and_then(|o| o.signature.as_ref()).filter(|s| ngnomes_repro::outcome::recoverable(s)) {
                new_signal = false;
                went_past = Some(sig.frames.first().cloned().unwrap_or_default());
            }
        }
        // A signal the target raised in a function the patch did not touch
        // (and not the defect's own) is a further defect along the path,
        // not this patch's fault: it becomes a candidate instead. Not for
        // a replay of an input a fuzzing campaign found: the search aimed
        // at no defect, and what else its input runs into is no finding.
        let campaign = r.repro.found_by_campaign();
        let mut elsewhere: Option<String> = None;
        if new_signal && wrote.is_none() {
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
                        if ngnomes_repro::outcome::leak_through(&o.leaks, &own) == Some(false) && !lost_by_taken(&taken, &o.leaks, &job.functions, diff) {
                            new_signal = false;
                            elsewhere = Some(ngnomes_repro::outcome::leak_site(&o.leaks).unwrap_or_else(|| "the driver".into()));
                            if !campaign {
                                res.further.push((record.clone(), o.clone()));
                            }
                        }
                    } else if let Some(func) = signal_function(sig).filter(|_| sig.tool != "timeout") {
                        // A run that still runs out of time under the patch
                        // is no further defect of another function, wherever
                        // its stack is at the limit: it hangs yet.
                        let frame = sig.frames.iter().find(|f| !f.starts_with("? ") && !ngnomes_repro::outcome::is_driver_frame(f));
                        if !ngnomes_repro::outcome::driver_raised(sig) && func != job.candidate.function_name && !frame.is_some_and(|f| in_patch(f, &changed, &lines)) {
                            new_signal = false;
                            elsewhere = Some(func);
                            if !campaign {
                                res.further.push((record.clone(), o.clone()));
                            }
                        }
                    }
                }
            }
        }
        // Whether validation will make a candidate of the further signal:
        // the report must not promise a record that is never written.
        let recorded = elsewhere.is_some() && !campaign && obs.as_ref().is_some_and(|o| ngnomes_repro::promote(&job.functions, &job.candidate, &record, o).is_some());
        let kept = if recorded {
            "is recorded as a new candidate"
        } else if campaign {
            "is not recorded: the input was found by a fuzzing campaign, which reproduces and does not discover,"
        } else {
            "is of a kind that is not recorded (a leak or the driver's own check)"
        };
        // No executions = the build failed; 126/127 = the binary is not
        // there or not runnable. Neither is "silent".
        let build_failed = record.executions == 0 || matches!(record.exit_code, Some(126) | Some(127)) || unobserved;
        // A run that did not end on its own shows nothing either way.
        let unfinished = if still || build_failed { None } else { record.unfinished.clone() };
        let landmarks = landmarks_reached(job, &r.target, &record.reachability);
        res.report.push_str(&format!(
            "reproducer {} ({}): {}{}{}{}\n",
            i + 1,
            r.target.candidate.title,
            if unobserved { "COULD NOT OBSERVE — this defect shows only as a state watched under the debugger, and the watch could not be made on this tree; the output below says why".to_string() } else if let Some(why) = &unfinished { format!("DID NOT FINISH — {why}: what the reproducer would have shown is not known, and it is not silent") } else if build_failed { format!("COULD NOT RUN (exit {:?}) — the reproducer did not build or its binary is missing on this tree; the output below says why (a signature it calls may have changed)", record.exit_code) } else if still { "STILL FIRES".to_string() } else if let Some(sig) = wrote { format!("silent on the predicted signal but shows a NEW signal: a misaligned access on a line the patch wrote ({}): {}", sig.frames.iter().find(|f| !ngnomes_repro::outcome::is_driver_frame(f)).and_then(|f| f.split_once(' ')).map(|(_, at)| at).unwrap_or("?"), sig.headline) } else if new_signal { format!("silent on the predicted signal but shows a NEW signal: {}", obs.as_ref().and_then(|o| o.signature.as_ref()).map(|s| format!("{} {}", s.tool, s.kind)).unwrap_or_default()) } else if let Some(func) = &elsewhere { format!("silent on the predicted signal; a further signal in {func}(), which the patch does not touch, {kept} and does not count against this patch ({})", obs.as_ref().and_then(|o| o.signature.as_ref()).map(|s| format!("{} {}", s.tool, s.kind)).unwrap_or_default()) } else if let Some(at) = &went_past { format!("silent on the predicted signal; a misaligned access at {at}, which the build lets a run go past and which is not on a line the patch wrote, does not count against it") } else { "silent".to_string() },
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
        if still || build_failed || unfinished.is_some() {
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
    if alone {
        sandbox.exec(&ngnomes_repro::tools::clear_command(), &opts).await?;
        put_files(sandbox, &job.reproducers).await?;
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
    let mut env: BTreeMap<String, String> = variant.run_env();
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
        let f = |name: &str, file: &str, a: u32, b: u32| ngnomes_core::domain::FunctionRecord { id: Uuid::new_v4(), name: name.into(), file: PathBuf::from(file), signature: String::new(), params: vec![], return_type: String::new(), line_start: a, line_end: b, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] };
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
        let releases: Releases = [("item_free".to_string(), RoleKind::Deallocator)].into();
        // item_finish frees it->name on line 12; the fix of a use after free deletes the call.
        let deleted = "--- a/lib/item.c\n+++ b/lib/item.c\n@@ -11,3 +11,2 @@\n     use(it->name);\n-    free(it->name);\n     it->done = 1;\n";
        assert_eq!(releases_taken(deleted, &releases, &[]), vec![TakenRelease { file: "lib/item.c".into(), line: 12, callee: "free".into(), argument: "it->name".into() }]);
        // Moved below the last use: nothing taken away.
        let moved = "--- a/lib/item.c\n+++ b/lib/item.c\n@@ -10,4 +10,4 @@\n-    free( it->name );\n     use(it->name);\n+    free(it->name);\n     it->done = 1;\n";
        assert!(releases_taken(moved, &releases, &[]).is_empty());
        // A releasing function of the tree counts like free(); a call that only names one does not.
        let role = "--- a/lib/item.c\n+++ b/lib/item.c\n@@ -20,2 +20,1 @@\n-    item_free(list[i], 1);\n     n--;\n";
        assert_eq!(releases_taken(role, &releases, &[])[0].argument, "list[i]");
        assert!(releases_taken("--- a/lib/item.c\n+++ b/lib/item.c\n@@ -20,2 +20,1 @@\n-    my_free_count++;\n     n--;\n", &releases, &[]).is_empty());

        let f = |name: &str, a: u32, b: u32, touches: Vec<ObjectTouch>| ngnomes_core::domain::FunctionRecord { id: Uuid::new_v4(), name: name.into(), file: PathBuf::from("lib/item.c"), signature: String::new(), params: vec![], return_type: String::new(), line_start: a, line_end: b, body_hash: String::new(), is_static: false, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches, arm_differences: vec![] };
        let touch = |field: &str, kind: TouchKind, line: u32, callee: Option<&str>| ObjectTouch { type_name: "item".into(), field: Some(field.into()), kind, line, callee: callee.map(String::from) };
        let functions = vec![f("item_set_name", 1, 8, vec![touch("name", TouchKind::Write, 5, None)]), f("item_finish", 10, 14, vec![touch("name", TouchKind::Free, 12, Some("free"))])];
        let report = |under: &str| Leaks::of(&format!("==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 6 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in strdup (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in {under}\n    #2 0x407 in main /work/.ngnomes-repro/repro.c:9\n\nSUMMARY: AddressSanitizer: 6 byte(s) leaked in 1 allocation(s).\n"));
        let taken = releases_taken(deleted, &releases, &[]);
        assert!(lost_by_taken(&taken, &report("item_set_name lib/item.c:5"), &functions, deleted), "the block the deleted free released");
        assert!(!lost_by_taken(&taken, &report("handle_new lib/handle.c:40"), &functions, deleted), "a block no writer of the member allocated");
        assert!(!lost_by_taken(&[], &report("item_set_name lib/item.c:5"), &functions, ""), "nothing taken away");
        // A release the facts cannot tie to a member answers for any block the project allocated.
        let local = "--- a/lib/item.c\n+++ b/lib/item.c\n@@ -11,3 +11,2 @@\n     use(buf);\n-    free(buf);\n     it->done = 1;\n";
        assert!(lost_by_taken(&releases_taken(local, &releases, &[]), &report("handle_new lib/handle.c:40"), &functions, local));
        // A block only the driver's own code allocated is the driver's.
        let drivers = Leaks::of("==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 6 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x407 in main /work/.ngnomes-repro/repro.c:9\n\n");
        assert!(!lost_by_taken(&releases_taken(local, &releases, &[]), &drivers, &functions, local));
    }

    /// The facts of a small tree, from the analysis itself.
    fn facts_of(files: &[(&str, &str)]) -> Vec<ngnomes_core::domain::FunctionRecord> {
        let root = std::env::temp_dir().join(format!("ngnomes-patch-facts-{}", Uuid::new_v4()));
        for (path, body) in files {
            let full = root.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, body).unwrap();
        }
        let scope = ngnomes_core::scope::ScanScope { root: root.clone(), kind: ngnomes_core::scope::ScanKind::Full, operator: "t".into() };
        let inventory = ngnomes_orchestrator::inventory::resolve(&scope).unwrap();
        let functions = ngnomes_analysis::extract(&root, &inventory, &ngnomes_analysis::FactsOptions::default()).unwrap().functions;
        std::fs::remove_dir_all(&root).ok();
        functions
    }

    fn leak(records: &[(bool, &[&str])]) -> ngnomes_repro::outcome::Leaks {
        let mut text = String::from("==9==ERROR: LeakSanitizer: detected memory leaks\n\n");
        for (direct, frames) in records {
            text.push_str(&format!("{} leak of 8 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n", if *direct { "Direct" } else { "Indirect" }));
            for (n, f) in frames.iter().enumerate() {
                text.push_str(&format!("    #{} 0x40{n} in {f}\n", n + 1));
            }
            text.push_str("    #9 0x4ff in main /work/.ngnomes-repro/repro.c:9\n\n");
        }
        text.push_str("SUMMARY: AddressSanitizer: 8 byte(s) leaked in 1 allocation(s).\n");
        ngnomes_repro::outcome::Leaks::of(&text)
    }

    /// One hunk of `src/item.c` at line 10: one line of context, these
    /// removed and added lines, one line of context.
    fn rewrite(removed: &[&str], added: &[&str]) -> String {
        let mut d = format!("--- a/src/item.c\n+++ b/src/item.c\n@@ -10,{} +10,{} @@\n ctx;\n", removed.len() + 2, added.len() + 2);
        for r in removed {
            d.push_str(&format!("-{r}\n"));
        }
        for a in added {
            d.push_str(&format!("+{a}\n"));
        }
        d.push_str(" end;\n");
        d
    }

    /// A release rewritten as another release of the same pointer takes
    /// nothing away, and neither does text that only names one: a
    /// comment, a string, a call read whole across its lines. A release
    /// function replaced by a call that does less still does.
    #[test]
    fn a_release_rewritten_as_another_of_the_same_pointer_takes_nothing_away() {
        let releases: Releases = [("xfree", RoleKind::Deallocator), ("FREE_AND_NULL", RoleKind::Deallocator), ("item_free", RoleKind::Deallocator), ("item_free_all", RoleKind::Deallocator), ("item_reset", RoleKind::Clears)].into_iter().map(|(n, k)| (n.to_string(), k)).collect();
        let functions = facts_of(&[("src/item.c", "#include <stdlib.h>\nstruct item { char *name; };\nvoid item_free(struct item *it) { free(it->name); free(it); }\nvoid item_free_all(struct item *it) { item_free(it); }\nvoid item_reset(struct item *it) { free(it->name); it->name = NULL; }\n")]);
        let taken = |removed: &[&str], added: &[&str]| releases_taken(&rewrite(removed, added), &releases, &functions).into_iter().map(|t| format!("{}({}) line {}", t.callee, t.argument, t.line)).collect::<Vec<_>>();
        let none: Vec<String> = vec![];
        for (what, removed, added) in [
            ("another release", &["    free(it->name);"][..], &["    xfree(it->name);"][..]),
            ("a macro with a releasing role", &["    free(it->name);"], &["    FREE_AND_NULL(it->name);"]),
            ("a cast", &["    free(it->name);"], &["    free((void *) it->name);"]),
            ("parentheses", &["    free((it->name));"], &["    free(it->name);"]),
            ("reallocarray", &["    buf = realloc(buf, n * 8);"], &["    buf = reallocarray(buf, n, 8);"]),
            ("a reworded comment", &["    /* free(buf) is done by the caller */"], &["    /* the caller releases buf */"]),
            ("a string", &["    log(\"free(%p)\", buf);"], &["    log(\"releasing %p\", buf);"]),
            ("a call joined from two lines", &["    free(", "        it->name);"], &["    free(it->name);"]),
            ("a release function that calls the one it replaces", &["    item_free(it);"], &["    item_free_all(it);"]),
            ("a move", &["    free(it->name);"], &["    use(it);", "    free(it->name);"]),
        ] {
            assert_eq!(taken(removed, added), none, "{what}");
        }
        // A comment line whose comment opens on a line of context.
        let inside = "--- a/src/item.c\n+++ b/src/item.c\n@@ -10,3 +10,3 @@\n /*\n- * free(buf) is done by the caller\n+ * the caller releases buf\n  */\n";
        assert!(releases_taken(inside, &releases, &functions).is_empty());
        // Taken away: deleted, replaced by a call that is no release, or
        // by a release that does less than the function it replaces.
        assert_eq!(taken(&["    free(it->name);"], &[]), vec!["free(it->name) line 11"]);
        assert_eq!(taken(&["    free(it->name);"], &["    my_reset(it->name);"]), vec!["free(it->name) line 11"]);
        assert_eq!(taken(&["    item_free(it);"], &["    free(it);"]), vec!["item_free(it) line 11"], "the name it freed is no longer freed");
        // A function that clears releases what its argument owns and leaves
        // the argument itself valid, though the facts show it calling free.
        assert_eq!(taken(&["    free(it);"], &["    item_reset(it);"]), vec!["free(it) line 11"], "the item is no longer freed");
        // The roles as a scan records them: an allocator is no release, and
        // a name that clears in one of its roles is not known to free its pointer.
        use ngnomes_core::domain::{ApiRole, RoleSource};
        let role = |name: &str, kind| ApiRole { name: name.into(), function: None, kind, param: None, may_return_null: false, source: RoleSource::Name, note: String::new() };
        let recorded = releases_of([role("item_new", RoleKind::Allocator), role("item_free", RoleKind::Deallocator), role("item_reset", RoleKind::Deallocator), role("item_reset", RoleKind::Clears)]);
        assert_eq!(recorded, [("item_free".to_string(), RoleKind::Deallocator), ("item_reset".to_string(), RoleKind::Clears)].into());
        assert_eq!(taken(&["    free(", "        it->name);"], &[]), vec!["free(it->name) line 11"]);
    }

    #[test]
    fn calls_are_read_from_code_with_one_name_per_pointer() {
        // Comments and literals are blanked byte for byte; lines and code stay.
        let text = "a(); /* free(x) */ b(\"free(%p)\", '(', \"q\\\"(\");\n/*/ free(y)\n*/ free(z); // free(w)\nc('\\'');";
        let code = code_only(text);
        assert_eq!((code.len(), code.lines().count()), (text.len(), text.lines().count()));
        assert_eq!(code.split_whitespace().collect::<Vec<_>>(), vec!["a();", "b(", ",", ",", ");", "free(z);", "c(", ");"]);
        let calls: Vec<String> = release_calls(&code, &|n| n == "free").into_iter().map(|(_, c, a)| format!("{c}({a})")).collect();
        assert_eq!(calls, vec!["free(z)"]);
        for (written, named) in [("it->name", "it->name"), (" (void *) it -> name ", "it->name"), ("((it->name))", "it->name"), ("(char*)(s.buf[i])", "s.buf[i]"), ("(p)->name", "(p)->name"), ("(*pp)->x", "(*pp)->x"), ("(a + b)", "a+b")] {
            assert_eq!(pointer_named(written), named, "{written}");
        }
        for (pointer, member) in [("it->name", Some("name")), ("c->host.rawalloc", Some("rawalloc")), ("l->items[i].name", Some("name")), ("s.buf[i]", Some("buf")), ("a->m[b[1]][j]", Some("m")), ("(*pp)->x", Some("x")), ("a[p->i]", None), ("list[i]", None), ("buf", None)] {
            assert_eq!(member_named(pointer), member, "{pointer}");
        }
    }

    /// The member a release names is what follows its last `->` or `.`,
    /// and an index at its end is not part of it.
    #[test]
    fn a_released_member_is_named_through_dots_and_indexes() {
        let functions = facts_of(&[
            ("src/conn.h", "struct hostname { char *rawalloc; };\nstruct conn { struct hostname host; };\nstruct item { char *name; };\nstruct list { struct item *items; };\n"),
            ("src/conn.c", "#include <stdlib.h>\n#include <string.h>\n#include \"conn.h\"\nvoid host_set(struct hostname *h, const char *s) {\n    h->rawalloc = strdup(s);\n}\nstruct conn *conn_new(void) {\n    struct conn *c = calloc(1, sizeof *c);\n    return c;\n}\nvoid conn_close(struct conn *c) {\n    free(c->host.rawalloc);\n}\nvoid list_clear(struct list *l, int i) {\n    free(l->items[i].name);\n}\n"),
        ]);
        let releases = Default::default();
        // The driver leaked the connection it opened, which conn_new allocated.
        let drivers = leak(&[(true, &["conn_new /work/src/conn.c:8"])]);
        let deleted = |line: u32, text: &str| format!("--- a/src/conn.c\n+++ b/src/conn.c\n@@ -{line},1 +{line},0 @@\n-{text}\n");
        let diff = deleted(12, "    free(c->host.rawalloc);");
        let host = releases_taken(&diff, &releases, &functions);
        assert_eq!(host[0].argument, "c->host.rawalloc");
        assert!(!lost_by_taken(&host, &drivers, &functions, &diff), "tied to the writers of hostname.rawalloc");
        assert!(lost_by_taken(&host, &leak(&[(true, &["host_set /work/src/conn.c:5"])]), &functions, &diff), "the block host_set allocated");
        let diff = deleted(15, "    free(l->items[i].name);");
        let item = releases_taken(&diff, &releases, &functions);
        assert!(!lost_by_taken(&item, &drivers, &functions, &diff), "tied to the writers of item.name");
    }

    /// A member set through a helper given its address has no writer in
    /// the facts but the helper's caller touches it there: a free taken
    /// away answers for the block allocated on that line.
    #[test]
    fn a_member_set_through_a_helper_ties_the_release_to_its_caller() {
        let functions = facts_of(&[
            ("src/item.h", "typedef struct item { char *name; } item_t;\n"),
            ("src/item.c", "#include <stdlib.h>\n#include <string.h>\n#include \"item.h\"\nstatic void set_str(char **dst, const char *s) {\n    free(*dst);\n    *dst = strdup(s);\n}\nitem_t *item_new(void) {\n    item_t *it = calloc(1, sizeof *it);\n    return it;\n}\nvoid item_set_name(item_t *it, const char *s) {\n    set_str(&it->name, s);\n}\nvoid item_finish(item_t *it) {\n    free(it->name);\n}\n"),
        ]);
        // The "fix" of a use after free deletes the free in item_finish.
        let diff = "--- a/src/item.c\n+++ b/src/item.c\n@@ -15,3 +15,2 @@\n void item_finish(item_t *it) {\n-    free(it->name);\n }\n";
        let taken = releases_taken(diff, &Default::default(), &functions);
        assert_eq!(taken.len(), 1);
        assert!(lost_by_taken(&taken, &leak(&[(true, &["set_str /work/src/item.c:6", "item_set_name /work/src/item.c:13"])]), &functions, diff), "the name block it no longer frees");
        assert!(!lost_by_taken(&taken, &leak(&[(true, &["item_new /work/src/item.c:9"])]), &functions, diff), "the item the driver kept");
    }

    /// A leak's frames are numbered on the patched tree, the facts on the
    /// tree as scanned: a line is read back through the diff before it is
    /// compared with a touch. Here the deleted free stands above the setter,
    /// whose call moves up a line.
    #[test]
    fn a_leak_is_tied_on_the_lines_of_the_tree_as_scanned() {
        const ITEM_C: &str = "#include <stdlib.h>\n#include <string.h>\n#include \"item.h\"\nstatic void set_str(char **dst, const char *s) {\n    free(*dst);\n    *dst = strdup(s);\n}\nitem_t *item_new(void) {\n    item_t *it = calloc(1, sizeof *it);\n    return it;\n}\nvoid item_finish(item_t *it) {\n    free(it->name);\n}\nvoid item_set_name(item_t *it, const char *s) {\n    set_str(&it->name, s);\n}\n";
        let functions = facts_of(&[("src/item.h", "typedef struct item { char *name; } item_t;\n"), ("src/item.c", ITEM_C)]);
        let diff = patch_text(&[FileChange { path: "src/item.c".into(), before: Some(ITEM_C.into()), after: ITEM_C.replace("void item_finish(item_t *it) {\n    free(it->name);\n", "void item_finish(item_t *it) {\n") }]);
        let taken = releases_taken(&diff, &Default::default(), &functions);
        assert_eq!(taken.iter().map(|t| t.line).collect::<Vec<_>>(), vec![13]);
        // item_set_name hands the member's address over on line 16, which the patched tree numbers 15.
        assert!(lost_by_taken(&taken, &leak(&[(true, &["set_str /work/src/item.c:6", "item_set_name /work/src/item.c:15"])]), &functions, &diff), "the name block the deleted free released");
        assert!(!lost_by_taken(&taken, &leak(&[(true, &["item_set_name /work/src/item.c:16"])]), &functions, &diff), "line 16 of the patched tree is the function's closing brace");
        assert!(!lost_by_taken(&taken, &leak(&[(true, &["item_new /work/src/item.c:8"])]), &functions, &diff), "the item the driver kept");
    }

    /// A double free "fixed" by deleting the second free. The deleted line
    /// runs for every object its function is given, and for the others it
    /// freed a block nothing else frees; the reproduction's report says
    /// where a block was freed a second time, not that the line ran only
    /// then. So the deletion answers for what it would have freed, like any
    /// release taken away. Clearing the pointer after the first free takes
    /// nothing away, and the item the driver kept is the driver's.
    #[tokio::test]
    async fn deleting_the_second_free_of_a_double_free_answers_for_what_it_freed() {
        use ngnomes_core::domain::{CweFamily, ProjectKey, ReproOutcome};
        // item_close frees the name; item_destroy frees it again, then the item.
        const ITEM_C: &str = "#include <stdlib.h>\n#include <string.h>\n#include \"item.h\"\nitem_t *item_new(void) {\n    item_t *it = calloc(1, sizeof *it);\n    return it;\n}\nvoid item_set_name(item_t *it, const char *s) {\n    it->name = strdup(s);\n}\nvoid item_close(item_t *it) {\n    free(it->name);\n}\nvoid item_destroy(item_t *it) {\n    free(it->name);\n    free(it);\n}\n";
        // The driver destroys item A, then closes and destroys item B: B's name is freed twice, on line 15.
        const DOUBLE_FREE: &str = "ERROR: AddressSanitizer: attempting double-free on 0x602000000030 in thread T0:\n    #0 0x7f0d7c15eda1  (/usr/lib/libasan.so.8+0x15eda1) (BuildId: 92e5)\n    #1 0x559fdac79315 in item_destroy /work/src/item.c:15\n    #2 0x559fdac79364 in main /work/.ngnomes-repro/repro.c:12\n\n0x602000000030 is located 0 bytes inside of 2-byte region [0x602000000030,0x602000000032)\nfreed by thread T0 here:\n    #0 0x7f0d7c15eda1  (/usr/lib/libasan.so.8+0x15eda1) (BuildId: 92e5)\n    #1 0x559fdac792c3 in item_close /work/src/item.c:12\n    #2 0x559fdac79364 in main /work/.ngnomes-repro/repro.c:11\n\npreviously allocated by thread T0 here:\n    #0 0x7f0d7c1581ba in strdup (/usr/lib/libasan.so.8+0x1581ba) (BuildId: 92e5)\n    #1 0x559fdac79248 in item_set_name /work/src/item.c:9\n    #2 0x559fdac7935c in main /work/.ngnomes-repro/repro.c:10\n\nSUMMARY: AddressSanitizer: double-free /work/src/item.c:15 in item_destroy\n";
        // Line 15 deleted: the name of item A, which it used to free, leaks.
        const A_NAME: &str = "==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 2 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in strdup (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in item_set_name /work/src/item.c:9\n    #2 0x407 in main /work/.ngnomes-repro/repro.c:6\n\nSUMMARY: AddressSanitizer: 2 byte(s) leaked in 1 allocation(s).\n";
        // The pointer cleared instead: what leaks is the item the driver kept and never destroyed.
        const KEPT: &str = "==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 8 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in calloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in item_new /work/src/item.c:5\n    #2 0x407 in main /work/.ngnomes-repro/repro.c:13\n\nIndirect leak of 2 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in strdup (/usr/lib/libasan.so.8+0xfd)\n    #1 0x402 in item_set_name /work/src/item.c:9\n    #2 0x408 in main /work/.ngnomes-repro/repro.c:14\n\nSUMMARY: AddressSanitizer: 10 byte(s) leaked in 2 allocation(s).\n";
        let functions = facts_of(&[("src/item.h", "typedef struct item { char *name; } item_t;\n"), ("src/item.c", ITEM_C)]);
        let with = |report: &str| {
            let mut j = (*job(None)).clone();
            j.candidate.family = CweFamily::Temporal;
            j.candidate.function_name = "item_destroy".into();
            j.functions = Arc::new(functions.clone());
            let cand = j.candidate.clone();
            let target = Arc::new(Target { candidate: cand.clone(), file: "src/item.c".into(), function: "item_destroy".into(), range: (14, 17), landmark_lines: vec![], scope_functions: vec!["item_destroy".into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() });
            let mut repro = Reproducer::new(cand.id);
            repro.outcome = ReproOutcome::SanitizerError;
            j.reproducers = vec![ReproInfo { repro, files: vec![], report: report.into(), build: String::new(), run: "./.ngnomes-repro/repro".into(), target, observe: None, peer: None }];
            j.profile = BuildProfile::empty(ProjectKey { name: "p".into(), content_hash: "h".into() });
            j
        };
        let store: Arc<dyn Store> = Arc::new(ngnomes_store::MemoryStore::new());
        let ev = Evidence { store, scan: Uuid::new_v4(), created_by: "t".into() };
        let deleted = patch_text(&[FileChange { path: "src/item.c".into(), before: Some(ITEM_C.into()), after: ITEM_C.replace("void item_destroy(item_t *it) {\n    free(it->name);\n", "void item_destroy(item_t *it) {\n") }]);
        let sb = ScriptedSandbox::new();
        sb.on("./.ngnomes-repro/repro", 23, A_NAME);
        let res = run_reproducers(&sb, &with(DOUBLE_FREE), &ev, 0, &deleted).await.unwrap();
        assert!(res.mitigated && !res.no_new_signal && res.report.contains("NEW signal: lsan leak"), "the name of A, which the deleted line freed: {}", res.report);
        let cleared = patch_text(&[FileChange { path: "src/item.c".into(), before: Some(ITEM_C.into()), after: ITEM_C.replace("void item_close(item_t *it) {\n    free(it->name);\n", "void item_close(item_t *it) {\n    free(it->name);\n    it->name = NULL;\n") }]);
        let sb = ScriptedSandbox::new();
        sb.on("./.ngnomes-repro/repro", 23, KEPT);
        let res = run_reproducers(&sb, &with(DOUBLE_FREE), &ev, 0, &cleared).await.unwrap();
        assert!(res.mitigated && res.no_new_signal && res.report.contains("a further signal in item_new()"), "{}", res.report);
    }

    use ngnomes_core::domain::{now, CodeLocation, ExpectedSignal, Severity};
    use ngnomes_sandbox::ScriptedSandbox;
    use std::path::PathBuf;
    use uuid::Uuid;

    /// A patched run that still runs out of time hangs yet, wherever the
    /// stacks at the limit put it: a new signal, never a further defect of
    /// a function the patch does not touch.
    #[tokio::test]
    async fn a_run_that_still_hangs_under_the_patch_is_a_new_signal_wherever_it_is() {
        let mut j = (*job(None)).clone();
        let cand = VulnerabilityCandidate { expected_signal: ExpectedSignal::Hang, family: ngnomes_core::domain::CweFamily::Resource, ..j.candidate.clone() };
        let target = Arc::new(Target { candidate: cand.clone(), file: "src/a.c".into(), function: "f".into(), range: (1, 2), landmark_lines: vec![], scope_functions: vec!["f".into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() });
        let mut repro = Reproducer::new(cand.id);
        repro.outcome = ngnomes_core::domain::ReproOutcome::HangTimeout;
        j.reproducers = vec![ReproInfo { repro, files: vec![], report: String::new(), build: String::new(), run: "./.ngnomes-repro/repro".into(), target, observe: None, peer: None }];
        let thread = |cpu: u32| format!(r#"{{"lwp": 7, "cpu": {cpu}, "syscall": -1, "frames": [{{"function": "g", "file": "/work/src/b.c", "line": 9, "sp": 140737488347000, "pc": 93824992235000}}, {{"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3, "sp": 140737488347136, "pc": 93824992236000}}]}}"#);
        // Stopped at the timer's times for the tests' limit of 1 s (the first stop at once, the second at the limit),
        // the driver's frame where it was at both.
        let record = format!(r#"{{"pid": 7, "samples": [{{"threads": [{}], "at": 10}}, {{"threads": [{}], "at": 1020}}], "sent": [2, 1003], "armed": [{{"lwp": 7, "function": "g", "file": "/work/src/b.c", "caller": {{"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 3, "sp": 140737488347136, "pc": 93824992236000}}}}], "returned": [], "end": {{"stopped": true}}, "errors": []}}"#, thread(1), thread(90));
        let sb = ScriptedSandbox::new();
        sb.on("/hang.py --args", 124, "");
        sb.on_stdout_fn(ngnomes_repro::hang::READ_RECORD, move |cmd, before| ngnomes_repro::hang::read_output_for(cmd, before, Some(7), None, "", Some(&record)));
        let store: Arc<dyn Store> = Arc::new(ngnomes_store::MemoryStore::new());
        let ev = Evidence { store, scan: Uuid::new_v4(), created_by: "t".into() };
        let res = run_reproducers(&sb, &j, &ev, 0, "").await.unwrap();
        assert!(res.mitigated && !res.no_new_signal && res.report.contains("NEW signal: timeout hang"), "{}", res.report);
        // The stacks were read and put the hang in g(), which the patch did not touch: it is still a new signal.
        assert!(res.report.contains("g src/b.c:9") && res.further.is_empty(), "{}", res.report);
    }

    /// A replay on the patched tree is judged on the lines the patch left
    /// its ties at: a fault in the candidate's caller, on the line that uses
    /// what it returned, still fires where the patch moved that line, and
    /// is no further signal of a function the patch did not touch.
    #[tokio::test]
    async fn a_tie_is_judged_where_the_patch_moved_its_line() {
        use ngnomes_repro::tools::Ties;
        let mut j = (*job(None)).clone();
        let cand = VulnerabilityCandidate { expected_signal: ExpectedSignal::Ubsan, family: ngnomes_core::domain::CweFamily::Pointer, ..j.candidate.clone() };
        // f (lines 1-6) returns a record its caller g uses at line 10.
        let ties = Ties { returned: vec![("src/a.c".into(), 10)], ..Default::default() };
        let target = Arc::new(Target { candidate: cand.clone(), file: "src/a.c".into(), function: "f".into(), range: (1, 6), landmark_lines: vec![], scope_functions: vec!["f".into(), "g".into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties });
        let mut repro = Reproducer::new(cand.id);
        repro.outcome = ngnomes_core::domain::ReproOutcome::SanitizerError;
        j.reproducers = vec![ReproInfo { repro, files: vec![], report: String::new(), build: String::new(), run: "./.ngnomes-repro/repro".into(), target, observe: None, peer: None }];
        // The patch writes two lines into f, above the caller: g's use is at line 12 now.
        let diff = "--- a/src/a.c\n+++ b/src/a.c\n@@ -3,2 +3,4 @@\n     a;\n+    if (!x) return NULL;\n+    b;\n     c;\n";
        let sb = ScriptedSandbox::new();
        sb.on("./.ngnomes-repro/repro", 1, "/work/src/a.c:12:9: runtime error: member access within null pointer of type 'struct rec'\n    #0 0x1 in g /work/src/a.c:12\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:3\n\n");
        let ev = Evidence { store: Arc::new(ngnomes_store::MemoryStore::new()), scan: Uuid::new_v4(), created_by: "t".into() };
        let res = run_reproducers(&sb, &j, &ev, 0, diff).await.unwrap();
        assert!(!res.mitigated && res.report.contains("STILL FIRES") && res.further.is_empty(), "{}", res.report);
    }

    /// An assertion raised outside the tree is tied by coverage of the
    /// candidate's landmark line: on the patched tree, where the patch moved
    /// that line, read from the same dump as the scanned tree's landmark
    /// lines that the path criterion keeps.
    #[tokio::test]
    async fn an_assertion_outside_the_tree_is_tied_where_the_patch_moved_the_landmark() {
        use ngnomes_repro::tools::Ties;
        let mut j = (*job(None)).clone();
        j.settings.coverage = true;
        let cand = VulnerabilityCandidate { expected_signal: ExpectedSignal::Assertion, family: ngnomes_core::domain::CweFamily::Input, ..j.candidate.clone() };
        let facts = Arc::new(ngnomes_repro::observe::Facts::default().with_files(&["src/a.c"]));
        let target = Arc::new(Target { candidate: cand.clone(), file: "src/a.c".into(), function: "f".into(), range: (1, 8), landmark_lines: vec![5], scope_functions: vec!["f".into(), "io_reply".into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts, ties: Ties { landmarks: vec![5], ..Default::default() } });
        let mut repro = Reproducer::new(cand.id);
        repro.outcome = ngnomes_core::domain::ReproOutcome::AssertionFailure;
        j.reproducers = vec![ReproInfo { repro, files: vec![], report: String::new(), build: String::new(), run: "./.ngnomes-repro/repro".into(), target, observe: None, peer: None }];
        // The patch writes two lines above the landmark: it is line 7 on the patched tree.
        let diff = "--- a/src/a.c\n+++ b/src/a.c\n@@ -3,2 +3,4 @@\n     a;\n+    b;\n+    c;\n     d;\n";
        let sb = ScriptedSandbox::new();
        sb.on("./.ngnomes-repro/repro", 134, "repro: ../../lib/io.c:673: io_reply: Assertion `!left' failed.\n");
        sb.on_stdout("gcov --json-format", "DUMPED");
        sb.with_file(ngnomes_repro::coverage::DUMP_PATH, r#"{"files":[{"file":"src/a.c","functions":[{"name":"f","execution_count":1}],"lines":[{"line_number":5,"count":0},{"line_number":7,"count":1}]}]}"#);
        let ev = Evidence { store: Arc::new(ngnomes_store::MemoryStore::new()), scan: Uuid::new_v4(), created_by: "t".into() };
        let res = run_reproducers(&sb, &j, &ev, 0, diff).await.unwrap();
        assert!(!res.mitigated && res.report.contains("STILL FIRES"), "{}", res.report);
        let reach = &res.records[0].reachability;
        assert_eq!((reach.lines_expected.clone(), reach.lines_reached.clone()), (vec![5, 7], vec![7]), "the scanned tree's landmark and the patched tree's, from one dump");
    }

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
        // The shim's handlers never take a signal the sanitizer reports.
        for settings in [&with, &without] {
            assert!(ngnomes_repro::sanitize::EXCLUSIVE_SIGNALS.iter().all(|o| settings.env["ASAN_OPTIONS"].split(':').any(|x| x == *o)), "{:?}", settings.env);
        }
        let threaded = run_settings(&ctx, Variant::Thread, true, Default::default());
        assert!(threaded.env["TSAN_OPTIONS"].contains("handle_segv=2"), "{:?}", threaded.env);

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
        let target = Arc::new(Target { candidate: cand.clone(), file: "src/a.c".into(), function: "f".into(), range: (1, 2), landmark_lines: vec![], scope_functions: vec!["f".into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() });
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
        // A run that did not end on its own is no mitigation either: killed, or ended by its own bound.
        for code in [137, 124] {
            let sb = ScriptedSandbox::new();
            sb.on("./.ngnomes-repro/repro", code, "");
            let res = run_reproducers(&sb, &j, &ev, 0, "").await.unwrap();
            assert!(!res.mitigated && res.no_new_signal && res.report.contains("DID NOT FINISH"), "{}", res.report);
        }
    }

    /// A reproduction that rests on a state watched under the debugger is
    /// replayed by watching again: the state still there is "still fires",
    /// the state gone is silence, and a replay that could not be watched
    /// is neither.
    #[tokio::test]
    async fn an_observed_state_is_replayed_by_observing_it_again() {
        use ngnomes_core::domain::{ProjectKey, ReproOutcome, StatePrediction, WatchSide, WatchedObject};
        let run = "./.ngnomes-repro/repro 65";
        let plan = ngnomes_repro::observe::Plan { prediction: StatePrediction::WriteOutsideObject { at: "f".into(), object: WatchedObject::Field { expr: "p->buf".into() }, side: WatchSide::After }, control_run: "./.ngnomes-repro/repro 3".into(), window: None, window_gone: None };
        let arm = json!({"address": 4096, "size": 64, "expr": "p->buf", "base": 4096, "type": "pkt", "type_size": 68, "members": [{"name": "buf", "offset": 0, "size": 64}, {"name": "len", "offset": 64, "size": 4}]});
        let record = |hits: Value| json!({"armed": 1, "at_hits": 1, "arm": arm, "end": {"exit": 0}, "hits": hits}).to_string();
        let overrun = json!([{"address": 4160, "length": 8, "changed": [0], "arm": arm, "frames": [{"function": "memcpy", "file": "", "line": 0}, {"function": "f", "file": "/work/src/a.c", "line": 2}]}]);
        // `None`: an image without the debugger.
        let with = |trigger: Option<String>| {
            let base = job(None);
            let mut j = (*base).clone();
            let cand = j.candidate.clone();
            let target = Arc::new(Target { candidate: cand.clone(), file: "src/a.c".into(), function: "f".into(), range: (1, 2), landmark_lines: vec![], scope_functions: vec!["f".into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() });
            let mut repro = Reproducer::new(cand.id);
            repro.outcome = ReproOutcome::AssertionFailure;
            j.reproducers = vec![ReproInfo { repro, files: vec![], report: String::new(), build: String::new(), run: run.into(), target, observe: Some(plan.clone()), peer: None }];
            j.profile = BuildProfile::empty(ProjectKey { name: "p".into(), content_hash: "h".into() });
            let sb = ScriptedSandbox::new();
            match trigger {
                Some(trigger) => {
                    sb.on("NGNOMES_OBS_TOKEN=/tmp/", ngnomes_repro::observe::DONE, "");
                    let control = record(json!([]));
                    sb.on_stdout_fn("/trigger.json 2>/dev/null", move |cmd, before| ngnomes_repro::observe::read_output_for(cmd, before, &trigger, ""));
                    sb.on_stdout_fn("/control.json 2>/dev/null", move |cmd, before| ngnomes_repro::observe::read_output_for(cmd, before, &control, ""));
                }
                None => {
                    sb.on("NGNOMES_OBS_TOKEN=/tmp/", 127, "");
                    sb.on_stdout("/trigger.json 2>/dev/null", ngnomes_repro::observe::read_output("", "sh: 1: gdb: not found"));
                }
            }
            (sb, j)
        };
        let store: Arc<dyn Store> = Arc::new(ngnomes_store::MemoryStore::new());
        let ev = Evidence { store, scan: Uuid::new_v4(), created_by: "t".into() };

        let (sb, j) = with(Some(record(overrun)));
        let res = run_reproducers(&sb, &j, &ev, 0, "").await.unwrap();
        assert!(!res.mitigated && res.report.contains("STILL FIRES"), "{}", res.report);
        assert!(res.report.contains("f() at src/a.c:2 changed 1 byte(s) past the end of `p->buf`"), "the agent is shown what was seen: {}", res.report);

        // After the fix the copy stops at the member's end.
        let (sb, j) = with(Some(record(json!([]))));
        let res = run_reproducers(&sb, &j, &ev, 0, "").await.unwrap();
        assert!(res.mitigated && res.no_new_signal && res.report.contains("): silent"), "{}", res.report);
        assert!(!sb.commands().iter().any(|c| c.contains("/control.json")), "no control run is needed to see that the write is gone");

        // No debugger in the container: nothing is known, so nothing is claimed.
        let (sb, j) = with(None);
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
