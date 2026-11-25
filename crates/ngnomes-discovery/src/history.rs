//! Variant analysis from the project's own history.
//!
//! A project repeats its mistakes: the check one commit added to one call
//! site is missing at the next, and a fix can stop short of the function's
//! other path. The fixing commits are in the checkout, so each recent one
//! is read (git runs in a network-less container, never on the host),
//! generalised by the model into a pattern, and looked for in the
//! functions that use what the fix touched.
//!
//! Code decides everything that can be decided: which commits are read,
//! which identifiers a pattern may hang on (they must exist in the facts),
//! and which functions are hunted for it. The model writes what the flaw
//! was, and later judges one function against it; what it reports is a
//! suspicious point like any other and goes through the verifier.
//!
//! A pattern is tested on the commit it was made from before it is
//! used. The statement of the flaw is put to the functions the commit
//! changed, as they were before it and as they are after: a statement
//! that does not recognise the code the fix was written for finds
//! nothing elsewhere, and one that still describes the fixed code
//! reports every correct use. Such a statement is restated once with
//! that result, and a pattern that still cannot tell its own fix from
//! the code before it is dropped.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::config::Tier;
use ngnomes_core::domain::{CweFamily, FixPattern};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use ngnomes_sandbox::{ExecOptions, Sandbox, SandboxSpec};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::graph::Graph;
use crate::prompts::{HISTORY_PATTERN_SYSTEM, PATTERN_TEST_SYSTEM};

/// The checkout is mounted with another owner inside a container.
const GIT: &str = "git -c safe.directory='*'";
const SOURCES: &str = "'*.c' '*.h' '*.cc' '*.cpp' '*.cxx' '*.hpp'";
/// Commit messages by the kind of defect they name, as `git log --grep`
/// patterns. Commits are read in turn from each kind, newest first, so
/// no kind can crowd out the others: left to recency alone, whatever a
/// project fixes most often (leaks on error paths, in one measured
/// history) takes every slot. The last kind is the unlabelled fix, since
/// projects rarely say when a fix has a security bearing.
pub const KINDS: &[(&str, &str)] = &[
    ("security", "CVE-|secur|vulnerab|bypass"),
    ("memory", "overflow|out.of.bounds|OOB|underflow|use.after.free|double.free|uninitiali|null.(deref|pointer)"),
    ("concurrency", "data.race|race.condition|deadlock|thread.safe"),
    ("found by tooling", "sanitizer|asan|ubsan|tsan|msan|fuzz|crash"),
    ("leak", "leak"),
    ("fix", "fix|avoid|prevent|reject|missing|wrong|must"),
];
/// Commits listed per kind before the size filter.
pub const LISTED: usize = 200;
/// How far back the history is read, in commits. A kind that is rarely
/// named would otherwise reach decades back, to fixes of code that no
/// longer exists.
pub const WINDOW: u64 = 5_000;
/// A commit changing more lines than this is a refactor, not a pattern.
pub const MAX_CHANGED_LINES: usize = 120;
const MAX_DIFF_CHARS: usize = 9_000;
/// A pattern is tested on at most this many functions of its commit,
/// each shown up to `TEST_FUNCTION_CHARS`.
const TEST_FUNCTIONS: usize = 3;
const TEST_FUNCTION_CHARS: usize = 6_000;
/// A file of a commit is read whole to find its functions, up to this size.
const TEST_FILE_BYTES: usize = 600_000;
/// One commit's message and diff are read up to this size.
const SHOW_BYTES: usize = 60_000;
/// A listing of `LISTED` commits, each a hash and a subject line.
const LIST_BYTES: usize = 256 * 1024;
/// Cache entries written by a reading that kept only the end of each
/// command's output (the last 16 KiB of a listing, a diff or a file)
/// are not trusted: the commit is read and tested again.
const CACHE_VERSION: u32 = 3;
/// Files of one commit read on both sides to find the functions it changed.
const RESOLVE_FILES: usize = 12;
/// An identifier used by more hunted functions than this is a generic
/// helper: every caller would become a site.
const MAX_ANCHOR_USERS: usize = 40;
/// Patterns one function is hunted for.
const MAX_PATTERNS_PER_FUNCTION: usize = 3;
const DIFF_MARK: &str = "---ngnomes-diff---";

#[derive(Debug, Default)]
pub struct History {
    pub patterns: Vec<FixPattern>,
    /// Function id → indices into `patterns` it is hunted for.
    pub sites: HashMap<Uuid, Vec<usize>>,
    /// What happened, for the layer summary.
    pub note: String,
    pub calls: u32,
    /// The tree is a checkout and the image has no git: the one reason
    /// for an empty history that installing a tool can cure.
    pub needs_git: bool,
}

impl History {
    fn off(note: impl Into<String>) -> Self {
        Self { note: note.into(), ..Default::default() }
    }

    /// The patterns `function` is hunted for, rendered for the prompt.
    pub fn brief(&self, function: Uuid) -> Option<String> {
        let idx = self.sites.get(&function)?;
        let mut out = String::from("=== defects this project fixed before ===\n");
        for &i in idx {
            let p = &self.patterns[i];
            out.push_str(&format!(
                "\n--- pattern {} ({}{})\nsubject: {}\nwhat was wrong: {}\nwhat the fix did: {}\nfixed in: {}\n```diff\n{}\n```\n",
                short(&p.commit),
                p.family.map(|f| f.as_str()).unwrap_or("unclassified"),
                if p.cwe.is_empty() { String::new() } else { format!(", {}", p.cwe) },
                p.subject,
                p.flaw,
                p.fix,
                if p.fixed_functions.is_empty() { "(functions not in the facts)".to_string() } else { p.fixed_functions.join(", ") },
                p.diff
            ));
        }
        Some(out)
    }
}

pub fn short(commit: &str) -> &str {
    &commit[..commit.len().min(10)]
}

/// One commit as `git show` printed it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fix {
    pub commit: String,
    pub subject: String,
    pub message: String,
    pub diff: String,
    pub files: Vec<PathBuf>,
    /// The functions the commit changed: those whose lines hold a changed
    /// line of the diff, once the two sides were read (`resolve`); until
    /// then, and for a file that cannot be read, the names in the hunk
    /// headers.
    pub functions: Vec<String>,
    pub changed_lines: usize,
    /// The changed lines of each file, by the counters of its hunks.
    pub changes: Vec<Changed>,
}

/// The lines a commit changed in one file: removed lines numbered in the
/// file before the commit, added lines in the file after it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Changed {
    pub file: PathBuf,
    pub removed: Vec<u32>,
    pub added: Vec<u32>,
    /// What the hunk headers of the file name. Git prints there the last
    /// line above the hunk that looks like a definition, context included:
    /// that is the function a change is in only when the change lies more
    /// lines into it than the diff has context.
    pub headers: Vec<String>,
}

/// `@@ -a[,b] +c[,d] @@`: where a hunk starts on each side and how many
/// lines of each it holds.
pub fn hunk_counters(header: &str) -> Option<(u32, u32, u32, u32)> {
    let (ranges, _) = header.strip_prefix("@@ ")?.split_once(" @@")?;
    let (old, new) = ranges.split_once(' ')?;
    let side = |s: &str, sign: char| -> Option<(u32, u32)> {
        let s = s.strip_prefix(sign)?;
        match s.split_once(',') {
            Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
            None => Some((s.parse().ok()?, 1)),
        }
    };
    let ((a, b), (c, d)) = (side(old, '-')?, side(new, '+')?);
    Some((a, b, c, d))
}

/// The function a hunk header places the change in:
/// `@@ -1,2 +3,4 @@ static int parse(struct p *x,` → `parse`.
pub fn hunk_function(header: &str) -> Option<String> {
    let rest = header.strip_prefix("@@")?.split_once("@@")?.1;
    let head = rest.split('(').next().filter(|_| rest.contains('('))?;
    let name: String = head.trim_end().chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<String>().chars().rev().collect();
    (!name.is_empty() && !name.chars().next().unwrap().is_ascii_digit()).then_some(name)
}

/// Parse `git show --format=%B<mark>` output for one commit. A line is a
/// line of a hunk while the counts of its header are not used up, so a
/// removed line that itself begins with `-- ` is a removed line.
pub fn parse_show(commit: &str, subject: &str, out: &str) -> Fix {
    let (message, diff) = out.split_once(DIFF_MARK).unwrap_or(("", out));
    let mut fix = Fix { commit: commit.into(), subject: subject.into(), message: message.trim().chars().take(1_500).collect(), ..Default::default() };
    let (mut old_left, mut new_left, mut old_no, mut new_no) = (0u32, 0u32, 0u32, 0u32);
    // Whether the hunks being read are those of the last file in `changes`: not for a deleted file.
    let mut filed = false;
    for line in diff.lines() {
        let first = line.as_bytes().first().copied();
        if (old_left > 0 || new_left > 0) && matches!(first, None | Some(b' ' | b'-' | b'+' | b'\\')) {
            let change = fix.changes.last_mut().filter(|_| filed);
            match first {
                Some(b'-') => {
                    if let Some(c) = change {
                        c.removed.push(old_no);
                    }
                    (old_no, old_left) = (old_no + 1, old_left.saturating_sub(1));
                    fix.changed_lines += 1;
                }
                Some(b'+') => {
                    if let Some(c) = change {
                        c.added.push(new_no);
                    }
                    (new_no, new_left) = (new_no + 1, new_left.saturating_sub(1));
                    fix.changed_lines += 1;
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
        if line.starts_with("diff --git ") {
            filed = false;
        } else if let Some(path) = line.strip_prefix("+++ b/") {
            let path = PathBuf::from(path.trim());
            fix.files.push(path.clone());
            fix.changes.push(Changed { file: path, ..Default::default() });
            filed = true;
        } else if line.starts_with("@@") {
            if let Some((a, b, c, d)) = hunk_counters(line) {
                (old_no, old_left, new_no, new_left) = (a, b, c, d);
            }
            if let Some(f) = hunk_function(line) {
                if let Some(c) = fix.changes.last_mut().filter(|_| filed) {
                    if !c.headers.contains(&f) {
                        c.headers.push(f.clone());
                    }
                }
                if !fix.functions.contains(&f) {
                    fix.functions.push(f);
                }
            }
        } else if (line.starts_with('+') && !line.starts_with("+++")) || (line.starts_with('-') && !line.starts_with("---")) {
            // A hunk whose header could not be read: counted, not numbered.
            fix.changed_lines += 1;
        }
    }
    fix.diff = ngnomes_context::sources::cap(diff.trim(), MAX_DIFF_CHARS);
    fix
}

/// One list from several, taking the first unseen commit of each in
/// turn. A commit that several kinds name is read once, for the first.
pub fn interleave(kinds: Vec<Vec<(String, String)>>) -> Vec<(String, String)> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::new();
    let mut queues: Vec<std::collections::VecDeque<(String, String)>> = kinds.into_iter().map(Into::into).collect();
    while queues.iter().any(|q| !q.is_empty()) {
        for q in queues.iter_mut() {
            while let Some(c) = q.pop_front() {
                if seen.insert(c.0.clone()) {
                    out.push(c);
                    break;
                }
            }
        }
    }
    out
}

/// Whether a commit is small enough to be one fix and touches the scan.
pub fn usable(fix: &Fix, in_scope: &BTreeSet<PathBuf>) -> bool {
    fix.changed_lines > 0 && fix.changed_lines <= MAX_CHANGED_LINES && fix.files.iter().any(|f| in_scope.contains(f))
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PatternJson {
    pub defect: bool,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub family: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub cwe: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub flaw: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub fix: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    pub anchors: Vec<String>,
}

/// Every identifier the facts know: what a pattern may hang on.
pub fn known_identifiers(graph: &Graph) -> BTreeSet<String> {
    let mut known: BTreeSet<String> = BTreeSet::new();
    for f in &graph.functions {
        known.insert(f.name.clone());
        known.extend(f.calls.iter().cloned());
        known.extend(f.touches.iter().filter_map(|t| t.field.clone()));
    }
    known.extend(graph.macros.keys().cloned());
    known
}

/// The model's reading of a commit, kept only as far as the facts carry
/// it: anchors must be known identifiers, fixed functions real ones. A
/// commit that is no defect fix, or that leaves nothing to look for, is
/// no pattern.
pub fn pattern(fix: &Fix, answer: &PatternJson, known: &BTreeSet<String>, graph: &Graph, model: &str) -> Option<FixPattern> {
    if !answer.defect || answer.flaw.trim().is_empty() {
        return None;
    }
    let mut anchors: Vec<String> = Vec::new();
    for a in &answer.anchors {
        let a = a.trim().trim_end_matches("()").trim_start_matches("->").trim_start_matches('.').to_string();
        if known.contains(&a) && !anchors.contains(&a) {
            anchors.push(a);
        }
    }
    let fixed_functions: Vec<String> = fix.functions.iter().filter(|f| graph.find(f).is_some()).cloned().collect();
    if anchors.is_empty() && fixed_functions.is_empty() {
        return None;
    }
    let cwe = answer.cwe.trim().to_ascii_uppercase();
    Some(FixPattern {
        commit: fix.commit.clone(),
        subject: fix.subject.clone(),
        family: CweFamily::parse(&answer.family).or_else(|| CweFamily::for_cwe(&cwe)),
        cwe: if cwe.starts_with("CWE-") { cwe } else { String::new() },
        flaw: ngnomes_context::sources::cap(answer.flaw.trim(), 1_200),
        fix: ngnomes_context::sources::cap(answer.fix.trim(), 800),
        anchors,
        fixed_functions,
        diff: fix.diff.clone(),
        model: model.to_string(),
    })
}

/// Which hunted functions each pattern is looked for in: the functions
/// the commit fixed (was the fix complete?), then the users of its
/// anchors, nearest to the fix first. An anchor half the tree uses says
/// nothing and is ignored.
pub fn plan(patterns: &[FixPattern], graph: &Graph, hunted: &[Uuid], max_sites: usize) -> HashMap<Uuid, Vec<usize>> {
    let hunted: Vec<&ngnomes_core::domain::FunctionRecord> = hunted.iter().filter_map(|id| graph.get(*id)).collect();
    let uses = |f: &ngnomes_core::domain::FunctionRecord, a: &str| f.name == a || f.calls.iter().any(|c| c == a) || f.touches.iter().any(|t| t.field.as_deref() == Some(a));
    let mut sites: HashMap<Uuid, Vec<usize>> = HashMap::new();
    for (i, p) in patterns.iter().enumerate() {
        let fixed_files: BTreeSet<&PathBuf> = p.fixed_functions.iter().filter_map(|n| graph.find(n)).map(|f| &f.file).collect();
        let specific: Vec<&String> = p.anchors.iter().filter(|a| hunted.iter().filter(|f| uses(f, a)).count() <= MAX_ANCHOR_USERS).collect();
        let mut chosen: Vec<(u8, u32, &ngnomes_core::domain::FunctionRecord)> = hunted
            .iter()
            .filter_map(|f| {
                let rank = if p.fixed_functions.contains(&f.name) {
                    0
                } else if specific.iter().any(|a| uses(f, a)) {
                    if fixed_files.contains(&f.file) { 1 } else { 2 }
                } else {
                    return None;
                };
                Some((rank, f.call_depth.unwrap_or(u32::MAX), *f))
            })
            .collect();
        chosen.sort_by(|a, b| (a.0, a.1, &a.2.name).cmp(&(b.0, b.1, &b.2.name)));
        for (_, _, f) in chosen.into_iter().take(max_sites) {
            let slot = sites.entry(f.id).or_default();
            if slot.len() < MAX_PATTERNS_PER_FUNCTION {
                slot.push(i);
            }
        }
    }
    sites
}

fn cache_path(ctx: &LayerContext, commit: &str) -> PathBuf {
    ctx.config.data_dir_for(&ctx.scope.root).join("cache").join("history").join(format!("{commit}.json"))
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Cached {
    fix: Fix,
    answer: PatternJson,
    model: String,
    /// How the pattern fared on its own commit; none when it was never
    /// put to the test.
    tested: Option<Tested>,
    /// See `CACHE_VERSION`.
    version: u32,
}

/// A commit read by an earlier scan: the model's answer, the model, and
/// how the pattern fared on its own commit, if it was put to the test.
type Read = (PatternJson, String, Option<Tested>);

/// How a pattern fared against the commit it was made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tested {
    /// It recognised the code before the fix and not the code after it.
    Passed,
    /// It did not tell the two apart, restated or not.
    Failed,
    /// The functions the fix changed could not be read on both sides
    /// (a new function, a removed one, a file that does not parse), or
    /// their change is too large to show whole.
    Untestable,
}

/// A function a commit changed: its lines, on one side or on both, hold
/// a changed line of the diff.
#[derive(Debug, Clone)]
pub struct Touched {
    pub file: PathBuf,
    pub name: String,
    /// The file is one of the scan.
    pub scanned: bool,
    /// Changed lines it holds, both sides together.
    pub lines: usize,
    /// Its text before the commit and after it, where it exists.
    pub was: Option<String>,
    pub is: Option<String>,
    /// Its first and last line in the file before the commit and after it.
    pub was_at: Option<(u32, u32)>,
    pub is_at: Option<(u32, u32)>,
}

impl Touched {
    /// On both sides, with different text: what a pattern can be tested on.
    fn differs(&self) -> bool {
        matches!((&self.was, &self.is), (Some(a), Some(b)) if a != b)
    }
}

/// The runs of lines that differ between `a` and `b`, in order, each as
/// `[a_from, a_to, b_from, b_to]`; the lines between two runs are the
/// same on both sides. `None` when the two are more than `max` line
/// edits apart. A shortest edit script (Myers), found over what the
/// common first and last lines leave: time and memory grow with the
/// number of edits, not with the square of the function's length.
fn changed_runs(a: &[&str], b: &[&str], max: usize) -> Option<Vec<[usize; 4]>> {
    let head = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let tail = a[head..].iter().rev().zip(b[head..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (ma, mb) = (&a[head..a.len() - tail], &b[head..b.len() - tail]);
    let (n, m) = (ma.len() as isize, mb.len() as isize);
    let at = |k: isize| (k + max as isize + 1) as usize;
    // v[k]: how far along `a` the furthest path on diagonal k has come.
    let mut v = vec![0isize; 2 * max + 3];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut edits = None;
    'search: for d in 0..=max as isize {
        trace.push(v.clone());
        for k in (-d..=d).step_by(2) {
            let mut x = if k == -d || (k != d && v[at(k - 1)] < v[at(k + 1)]) { v[at(k + 1)] } else { v[at(k - 1)] + 1 };
            let mut y = x - k;
            while x < n && y < m && ma[x as usize] == mb[y as usize] {
                x += 1;
                y += 1;
            }
            v[at(k)] = x;
            if x >= n && y >= m {
                edits = Some(d);
                break 'search;
            }
        }
    }
    // Walk the script back, marking the lines it removes and adds.
    let (mut gone, mut come) = (vec![false; ma.len()], vec![false; mb.len()]);
    let (mut x, mut y) = (n, m);
    for d in (0..=edits?).rev() {
        let v = &trace[d as usize];
        let k = x - y;
        let before = if k == -d || (k != d && v[at(k - 1)] < v[at(k + 1)]) { k + 1 } else { k - 1 };
        let (px, py) = (v[at(before)], v[at(before)] - before);
        if d > 0 {
            if before == k + 1 {
                come[py as usize] = true;
            } else {
                gone[px as usize] = true;
            }
        }
        (x, y) = (px, py);
    }
    let mut runs: Vec<[usize; 4]> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < ma.len() || j < mb.len() {
        let (i0, j0) = (i, j);
        while i < ma.len() && gone[i] {
            i += 1;
        }
        while j < mb.len() && come[j] {
            j += 1;
        }
        if (i, j) == (i0, j0) {
            // The same line on both sides.
            i += 1;
            j += 1;
        } else {
            runs.push([head + i0, head + i, head + j0, head + j]);
        }
    }
    Some(runs)
}

/// The lines of `was` and `is` around what differs between them, each
/// within `budget` characters: the first lines of the function (its
/// signature) and every run of changed lines with the lines around it,
/// as many as fit, the same number for every run and for both sides.
/// `None` when the changed lines themselves do not fit, or when the two
/// texts are further apart than a commit that is read may be: a
/// function shown without part of its change would be judged on code
/// that does not hold the fix.
fn changed_region(was: &str, is: &str, budget: usize) -> Option<(String, String)> {
    if was.chars().count() <= budget && is.chars().count() <= budget {
        return Some((was.to_string(), is.to_string()));
    }
    let (a, b): (Vec<&str>, Vec<&str>) = (was.lines().collect(), is.lines().collect());
    // No run: the two differ in how their last line ends and in nothing a line holds.
    let runs = changed_runs(&a, &b, MAX_CHANGED_LINES).filter(|runs| !runs.is_empty())?;
    const SIGNATURE_LINES: usize = 3;
    let side = |lines: &[&str], s: usize, context: usize| {
        let (mut out, mut at): (Vec<String>, usize) = (Vec::new(), 0);
        let mut show = |from: usize, to: usize, out: &mut Vec<String>| {
            let from = from.max(at);
            if from > at {
                out.push(format!("  /* … {} line(s) … */", from - at));
            }
            if to > from {
                out.extend(lines[from..to].iter().map(|l| l.to_string()));
            }
            at = at.max(to).max(from);
        };
        show(0, SIGNATURE_LINES.min(lines.len()), &mut out);
        for r in &runs {
            show(r[s].saturating_sub(context), (r[s + 1] + context).min(lines.len()), &mut out);
        }
        show(lines.len(), lines.len(), &mut out);
        out.join("\n")
    };
    [12usize, 6, 3, 1, 0].into_iter().find_map(|context| {
        let (x, y) = (side(&a, 0, context), side(&b, 2, context));
        (x.chars().count() <= budget && y.chars().count() <= budget).then_some((x, y))
    })
}

/// The functions of one side of a file, in the order they stand: name,
/// which of that name it is (a function defined once per branch of a
/// conditional has the name twice), first and last line.
fn functions_of(path: &std::path::Path, text: &str) -> Vec<(String, usize, u32, u32)> {
    let facts = ngnomes_analysis::extract::extract_texts(&[(path.to_path_buf(), text.as_bytes().to_vec())]);
    let mut all: Vec<(String, u32, u32)> = facts.functions.iter().map(|f| (f.name.clone(), f.line_start, f.line_end)).collect();
    all.sort_by_key(|f| (f.1, f.2));
    let mut seen: HashMap<String, usize> = HashMap::new();
    all.into_iter()
        .map(|(name, from, to)| {
            let nth = seen.entry(name.clone()).or_default();
            *nth += 1;
            (name, *nth - 1, from, to)
        })
        .collect()
}

/// The functions of one changed file that hold a changed line: a line
/// the diff removed, numbered in the text before the commit, or one it
/// added, numbered in the text after it. Each side is parsed once and a
/// line belongs to the innermost function whose lines hold it. The most
/// changed function comes first. No sandbox and no model: the history
/// pass and the bench's case generator decide it the same way.
pub fn touched_in(change: &Changed, old: &str, new: &str, scanned: bool) -> Vec<Touched> {
    let (old_lines, new_lines): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let (before, after) = (functions_of(&change.file, old), functions_of(&change.file, new));
    // The innermost function holding each changed line, by name and which of that name.
    let holder = |functions: &[(String, usize, u32, u32)], line: u32| functions.iter().filter(|f| f.2 <= line && line <= f.3).min_by_key(|f| f.3 - f.2).map(|f| (f.0.clone(), f.1));
    let mut held: Vec<((String, usize), usize, u32)> = Vec::new();
    let mut count = |key: Option<(String, usize)>, at: u32| {
        let Some(key) = key else { return };
        match held.iter_mut().find(|h| h.0 == key) {
            Some(h) => h.1 += 1,
            None => held.push((key, 1, at)),
        }
    };
    for line in &change.removed {
        count(holder(&before, *line), *line);
    }
    for line in &change.added {
        count(holder(&after, *line), *line);
    }
    held.sort_by(|a, b| b.1.cmp(&a.1).then(a.2.cmp(&b.2)));
    let text = |functions: &[(String, usize, u32, u32)], lines: &[&str], key: &(String, usize)| {
        let f = functions.iter().find(|f| f.0 == key.0 && f.1 == key.1)?;
        let (from, to) = ((f.2 as usize).saturating_sub(1), (f.3 as usize).min(lines.len()));
        (from < to).then(|| lines[from..to].join("\n"))
    };
    let at = |functions: &[(String, usize, u32, u32)], key: &(String, usize)| functions.iter().find(|f| f.0 == key.0 && f.1 == key.1).map(|f| (f.2, f.3));
    held.into_iter()
        .map(|(key, lines, _)| Touched {
            file: change.file.clone(),
            scanned,
            lines,
            was: text(&before, &old_lines, &key),
            is: text(&after, &new_lines, &key),
            was_at: at(&before, &key),
            is_at: at(&after, &key),
            name: key.0,
        })
        .collect()
}

/// Whether the changed lines of a file can be placed in the two texts
/// read of it: not when neither side was read, and not when a changed
/// line lies past what was read of a long file.
pub fn placeable(change: &Changed, old: &str, new: &str) -> bool {
    let past = |numbers: &[u32], text: &str| numbers.iter().max().is_some_and(|n| *n as usize > text.lines().count());
    let unread = old.trim().is_empty() && new.trim().is_empty();
    !unread && !past(&change.removed, old) && !past(&change.added, new)
}

/// The functions a commit changed, decided from its two sides: each file
/// is read before the commit and after it with git through the sandbox,
/// whole, each side parsed once, and a function is one the commit changed
/// when its lines hold a line the diff removed (on the side before) or
/// added (on the side after). The names in the hunk headers say something
/// else: the definition above the hunk. They stand only for a file that
/// cannot be read this way, and are returned apart. The scanned files
/// come first, each with its most changed function first. `None` when a
/// command did not finish: that says nothing about the commit.
async fn resolve(sandbox: &Arc<dyn Sandbox>, fix: &Fix, in_scope: &BTreeSet<PathBuf>) -> Result<Option<(Vec<Touched>, Vec<String>)>> {
    let plain = |p: &PathBuf| p.to_str().map(|s| !s.is_empty() && !s.contains("..") && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '+' | '-'))).unwrap_or(false);
    let mut files: Vec<&Changed> = fix.changes.iter().collect();
    files.sort_by_key(|c| !in_scope.contains(&c.file));
    let (mut touched, mut by_header): (Vec<Touched>, Vec<String>) = (Vec::new(), Vec::new());
    for (i, change) in files.into_iter().enumerate() {
        if i >= RESOLVE_FILES || !plain(&change.file) {
            by_header.extend(change.headers.iter().cloned());
            continue;
        }
        let name = change.file.display();
        let opts = ExecOptions::timeout(60).capturing(TEST_FILE_BYTES);
        let old = sandbox.exec(&format!("{GIT} show {}^:{name} 2>/dev/null | head -c {TEST_FILE_BYTES}", fix.commit), &opts).await?;
        let new = sandbox.exec(&format!("{GIT} show {}:{name} 2>/dev/null | head -c {TEST_FILE_BYTES}", fix.commit), &opts).await?;
        if old.timed_out || new.timed_out {
            return Ok(None);
        }
        if !placeable(change, &old.stdout, &new.stdout) {
            by_header.extend(change.headers.iter().cloned());
            continue;
        }
        touched.extend(touched_in(change, &old.stdout, &new.stdout, in_scope.contains(&change.file)));
    }
    Ok(Some((touched, by_header)))
}

/// The names for `Fix::functions`: the functions that differ on the two
/// sides, then those on one side only (added or removed by the commit),
/// then what the hunk headers name in the files that were not read.
fn changed_functions(touched: &[Touched], by_header: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let differing = touched.iter().filter(|t| t.differs()).map(|t| &t.name);
    let one_sided = touched.iter().filter(|t| t.was.is_none() != t.is.is_none()).map(|t| &t.name);
    for name in differing.chain(one_sided).chain(by_header) {
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    names
}

/// The functions a pattern is tested on, as they were before its commit
/// and as they are after it: up to `TEST_FUNCTIONS` of those that differ
/// on the two sides, from the scanned files. A fix often arrives with a
/// test, and the test's function is not what its pattern describes: a
/// file outside the scan is used only when the scanned ones showed
/// nothing, and then only for a function the facts know by name (a file
/// that was moved since the commit).
fn sides(touched: &[Touched], known: &BTreeSet<String>) -> Option<(String, String)> {
    let (mut before, mut after, mut shown) = (String::new(), String::new(), 0usize);
    for outside in [false, true] {
        for t in touched.iter().filter(|t| t.scanned != outside && t.differs() && (t.scanned || known.contains(&t.name))) {
            if shown == TEST_FUNCTIONS {
                break;
            }
            let (Some(was), Some(is)) = (&t.was, &t.is) else { continue };
            // A function whose change cannot be shown is not shown.
            let Some((was, is)) = changed_region(was, is, TEST_FUNCTION_CHARS) else { continue };
            before.push_str(&format!("=== {} ({}) ===\n{was}\n\n", t.name, t.file.display()));
            after.push_str(&format!("=== {} ({}) ===\n{is}\n\n", t.name, t.file.display()));
            shown += 1;
        }
        if shown > 0 {
            break;
        }
    }
    (shown > 0).then_some((before, after))
}

/// Whether the statement of a flaw is true of the code shown; `None`
/// when the model's answer, asked for twice, is not the answer asked
/// for. Read as "no", such an answer would fail a sound pattern on the
/// code before its fix and pass an unsound one on the code after it.
async fn carries(ctx: &LayerContext, answer: &PatternJson, code: &str) -> Result<(Option<bool>, u32)> {
    let user = format!("what was wrong: {}\nwhat a fix does about it: {}\nclass: {} {}\n\n{code}", answer.flaw.trim(), answer.fix.trim(), answer.family.trim(), answer.cwe.trim());
    for attempt in 1..=2u32 {
        let req = ChatRequest::new(vec![ChatMessage::system(PATTERN_TEST_SYSTEM), ChatMessage::user(user.clone())]).expect_json();
        let resp = ctx.complete_tier(Tier::Main, req).await?;
        if let Some(said) = resp.json::<serde_json::Value>().ok().and_then(|v| v.get("carries").and_then(serde_json::Value::as_bool)) {
            return Ok((Some(said), attempt));
        }
    }
    Ok((None, 2))
}

/// Put a pattern to its own commit. Returns the pattern (restated, if
/// the first statement failed and the second passed), how it fared, and
/// the model calls made. No result (`None`) when a side could not be
/// read or the model's answer could not: the pattern is kept untested,
/// and the next scan of the tree tries again.
async fn test(ctx: &LayerContext, touched: Option<&[Touched]>, answer: PatternJson, described: &str, known: &BTreeSet<String>) -> Result<(PatternJson, Option<Tested>, u32)> {
    let Some(touched) = touched else { return Ok((answer, None, 0)) };
    let Some((before, after)) = sides(touched, known) else { return Ok((answer, Some(Tested::Untestable), 0)) };
    let ((was, n1), (is, n2)) = (carries(ctx, &answer, &before).await?, carries(ctx, &answer, &after).await?);
    let mut calls = n1 + n2;
    let (Some(was), Some(is)) = (was, is) else { return Ok((answer, None, calls)) };
    if was && !is {
        return Ok((answer, Some(Tested::Passed), calls));
    }
    // Restated once, with what the test showed.
    let result = match (was, is) {
        (false, false) => "it did not recognise the functions as they were before this commit",
        (true, true) => "it was still true of the functions after this commit",
        _ => "it described the functions after this commit and not as they were before it",
    };
    let user = format!(
        "{described}\n\nA first statement of this flaw was tested on the functions the commit changed, and {result}.\nfirst statement — what was wrong: {}\nfirst statement — what the fix does: {}\nState the flaw and the fix again, so that the statement is true of the code before this commit and false of the code after it, and still applies to other code of the project.",
        answer.flaw.trim(),
        answer.fix.trim()
    );
    let req = ChatRequest::new(vec![ChatMessage::system(HISTORY_PATTERN_SYSTEM), ChatMessage::user(user)]).expect_json();
    let restated: PatternJson = ctx.complete_tier(Tier::Main, req).await?.json().unwrap_or_default();
    calls += 1;
    if !restated.defect || restated.flaw.trim().is_empty() {
        return Ok((answer, Some(Tested::Failed), calls));
    }
    let ((was, n1), (is, n2)) = (carries(ctx, &restated, &before).await?, carries(ctx, &restated, &after).await?);
    calls += n1 + n2;
    Ok(match (was, is) {
        (Some(true), Some(false)) => (restated, Some(Tested::Passed), calls),
        (Some(_), Some(_)) => (answer, Some(Tested::Failed), calls),
        _ => (answer, None, calls),
    })
}

async fn list(sandbox: &Arc<dyn Sandbox>, grep: &str, range: &str) -> Result<Vec<(String, String)>> {
    // Read whole: the newest commits are the first lines of the listing.
    let cmd = format!("{GIT} log --no-merges -n {LISTED} -i -E --grep='{grep}' --format='%H%x09%s' {range} -- {SOURCES} 2>/dev/null | head -c {LIST_BYTES}");
    let out = sandbox.exec(&cmd, &ExecOptions::timeout(120).capturing(LIST_BYTES)).await?;
    Ok(out
        .stdout
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .filter(|(sha, _)| sha.len() >= 7 && sha.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|(sha, subject)| (sha.to_string(), subject.trim().to_string()))
        .collect())
}

/// Read the history through `sandbox` and turn up to `max_fixes` commits
/// into patterns. Commits already read by an earlier scan come from the
/// cache: a commit never changes.
pub async fn mine(ctx: &LayerContext, sandbox: &Arc<dyn Sandbox>, graph: &Graph, in_scope: &BTreeSet<PathBuf>, max_fixes: usize) -> Result<History> {
    let probe = sandbox.exec(&format!("{GIT} rev-parse --is-shallow-repository 2>/dev/null; {GIT} rev-list --count HEAD 2>/dev/null"), &ExecOptions::timeout(60)).await?;
    let mut lines = probe.stdout.lines();
    let shallow = lines.next().map(|l| l.trim() == "true").unwrap_or(true);
    let commits: u64 = lines.next().and_then(|l| l.trim().parse().ok()).unwrap_or(0);
    if probe.stdout.trim().is_empty() {
        // Say which it is: an image built before git was installed into
        // build images needs a rebuild, a tarball has nothing to read.
        let state = sandbox.exec("test -e .git && echo checkout; command -v git >/dev/null 2>&1 && echo git", &ExecOptions::timeout(30)).await?;
        let (checkout, git) = (state.stdout.contains("checkout"), state.stdout.lines().any(|l| l.trim() == "git"));
        let why = match (checkout, git) {
            (true, false) => "fix history: the tree is a checkout but git is not installed in the build image",
            (true, true) => "fix history: git could not read the checkout",
            _ => "fix history: the tree is not a git checkout",
        };
        return Ok(History { needs_git: checkout && !git, ..History::off(why) });
    }
    if shallow || commits < 20 {
        return Ok(History::off(format!("fix history: git history too short to learn from ({}, {commits} commit(s))", if shallow { "shallow clone" } else { "full clone" })));
    }

    // One list per kind of defect a message can name, newest first, read
    // in turn.
    // The window is bounded by the date of the commit that many back:
    // `HEAD~N` follows first parents only and does not exist in a
    // history made of merges.
    let range = if commits > WINDOW {
        let edge = sandbox.exec(&format!("{GIT} log -n 1 --skip={WINDOW} --format=%cI HEAD 2>/dev/null"), &ExecOptions::timeout(60)).await?;
        let date = edge.stdout.trim();
        if date.is_empty() || !date.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '+')) { "HEAD".to_string() } else { format!("--since={date} HEAD") }
    } else {
        "HEAD".to_string()
    };
    let mut by_kind = Vec::new();
    for (_, grep) in KINDS {
        by_kind.push(list(sandbox, grep, &range).await?);
    }
    let named = by_kind.iter().take(KINDS.len() - 1).flatten().map(|(sha, _)| sha).collect::<BTreeSet<_>>().len();
    let listed = interleave(by_kind);

    let known = known_identifiers(graph);
    let mut fixes: Vec<(Fix, Option<Read>)> = Vec::new();
    let mut read = 0usize;
    for (sha, subject) in &listed {
        if fixes.len() >= max_fixes || read >= max_fixes * 4 {
            break;
        }
        if let Some(c) = std::fs::read(cache_path(ctx, sha)).ok().and_then(|b| serde_json::from_slice::<Cached>(&b).ok()).filter(|c| c.version == CACHE_VERSION) {
            if usable(&c.fix, in_scope) {
                fixes.push((c.fix, Some((c.answer, c.model, c.tested))));
            }
            continue;
        }
        read += 1;
        let show = sandbox.exec(&format!("{GIT} show --format='%B%n{DIFF_MARK}' -U6 {sha} -- {SOURCES} 2>/dev/null | head -c {SHOW_BYTES}"), &ExecOptions::timeout(60).capturing(SHOW_BYTES)).await?;
        let fix = parse_show(sha, subject, &show.stdout);
        if usable(&fix, in_scope) {
            fixes.push((fix, None));
        }
    }

    let mut out = History::default();
    let model = ctx.model_for(Tier::Main);
    let pool = ctx.pool("fix history");
    let (ctx2, sandbox2, scope2) = (ctx.clone(), Arc::clone(sandbox), Arc::new(in_scope.clone()));
    let names2: Arc<BTreeSet<String>> = Arc::new(graph.functions.iter().map(|f| f.name.clone()).collect());
    let testing = ctx.config.discovery.history_test;
    let results = pool
        .run_all(fixes, move |(fix, cached)| {
            let (ctx, model, sandbox, in_scope, names) = (ctx2.clone(), model.clone(), Arc::clone(&sandbox2), Arc::clone(&scope2), Arc::clone(&names2));
            async move {
                // The functions the commit changed, from its two sides: once per commit, kept with it.
                let mut fix = fix;
                let mut touched: Option<Vec<Touched>> = None;
                let mut resolved = cached.is_some();
                if cached.is_none() {
                    if let Some((read, by_header)) = resolve(&sandbox, &fix, &in_scope).await? {
                        fix.functions = changed_functions(&read, &by_header);
                        touched = Some(read);
                        resolved = true;
                    }
                }
                let described = format!("Commit {}\n{}\n\nFunctions changed: {}\n\n```diff\n{}\n```", short(&fix.commit), if fix.message.is_empty() { fix.subject.clone() } else { fix.message.clone() }, fix.functions.join(", "), fix.diff);
                let cached_entry = cached.is_some();
                let (answer, model, mut calls, tested) = match cached {
                    Some((answer, model, tested)) => (answer, model, 0u32, tested),
                    None => {
                        let req = ChatRequest::new(vec![ChatMessage::system(HISTORY_PATTERN_SYSTEM), ChatMessage::user(described.clone())]).expect_json();
                        let resp = ctx.complete_tier(Tier::Main, req).await?;
                        (resp.json().unwrap_or_default(), model, 1, None)
                    }
                };
                // A pattern is put to its own commit once; the result is kept with it.
                let (answer, tested) = if tested.is_none() && testing && answer.defect && !answer.flaw.trim().is_empty() {
                    if touched.is_none() && cached_entry {
                        touched = resolve(&sandbox, &fix, &in_scope).await?.map(|(read, _)| read);
                    }
                    let (answer, tested, more) = test(&ctx, touched.as_deref(), answer, &described, &names).await?;
                    calls += more;
                    (answer, tested)
                } else {
                    (answer, tested)
                };
                // A commit whose sides could not be read is not kept: its functions are still the hunk headers'.
                let path = cache_path(&ctx, &fix.commit);
                if let Some(dir) = path.parent().filter(|_| resolved) {
                    let _ = std::fs::create_dir_all(dir);
                }
                if let Some(bytes) = serde_json::to_vec(&Cached { fix: fix.clone(), answer: answer.clone(), model: model.clone(), tested, version: CACHE_VERSION }).ok().filter(|_| resolved) {
                    let _ = std::fs::write(path, bytes);
                }
                Ok((fix, answer, model, calls, tested))
            }
        })
        .await;
    let mut considered = 0usize;
    let (mut passed, mut failed, mut untested, mut untestable) = (0usize, 0usize, 0usize, 0usize);
    let mut model_off = None;
    for r in results {
        match r {
            Ok((fix, answer, model, calls, tested)) => {
                considered += 1;
                out.calls += calls;
                untested += (testing && tested.is_none() && answer.defect && !answer.flaw.trim().is_empty()) as usize;
                untestable += (testing && tested == Some(Tested::Untestable)) as usize;
                if testing && tested == Some(Tested::Failed) {
                    failed += 1;
                    continue;
                }
                if let Some(p) = pattern(&fix, &answer, &known, graph, &model) {
                    passed += (tested == Some(Tested::Passed)) as usize;
                    out.patterns.push(p);
                }
            }
            Err(e) => match crate::model_gate(&e) {
                Some(reason) => model_off = Some(reason),
                None if matches!(e, ngnomes_core::error::Error::Cancelled) => {}
                None => return Err(e),
            },
        }
    }
    out.note = format!("fix history: {} commit(s) listed ({named} naming a defect class), {considered} read, {} pattern(s)", listed.len(), out.patterns.len());
    if passed + failed > 0 {
        out.note.push_str(&format!(" ({passed} told their own fix from the code before it, {failed} could not and were dropped)"));
    }
    if untested > 0 {
        out.note.push_str(&format!(" ({untested} could not be put to the test this time and were kept)"));
    }
    if untestable > 0 {
        out.note.push_str(&format!(" ({untestable} changed no function that is on both sides of the commit and were not tested)"));
    }
    if let Some(reason) = model_off {
        out.note.push_str(&format!(" (model stopped: {reason})"));
    }
    Ok(out)
}

/// One container from the build snapshot, no network, for `mine`.
async fn read(ctx: &LayerContext, graph: &Graph, in_scope: &BTreeSet<PathBuf>, image: Option<String>) -> Result<History> {
    let sandbox = match ctx.sandboxes.create(&SandboxSpec::new(ctx.scope.root.clone(), image, false, "fix-history")).await {
        Ok(s) => s,
        Err(e) => return Ok(History::off(format!("fix history: sandbox unavailable: {e}"))),
    };
    let mined = mine(ctx, &sandbox, graph, in_scope, ctx.config.discovery.history_max_fixes).await;
    let _ = sandbox.destroy().await;
    mined
}

/// Patterns for this scan and the functions each is hunted in. Stored
/// patterns (a resumed scan) are reused as they are.
pub async fn prepare(ctx: &LayerContext, graph: &Graph, in_scope: &BTreeSet<PathBuf>, hunted: &[Uuid]) -> Result<History> {
    let cfg = &ctx.config.discovery;
    if !cfg.history || cfg.history_max_fixes == 0 {
        return Ok(History::off("fix history: off"));
    }
    let stored = ctx.store.fix_patterns(ctx.scan)?;
    let mut history = if !stored.is_empty() {
        History { note: format!("fix history: {} stored pattern(s)", stored.len()), patterns: stored, ..Default::default() }
    } else {
        // This project's image, by its key: another project's would read another history.
        let inventory = ctx.store.inventory(ctx.scan)?.unwrap_or_default();
        let profile = ngnomes_build::scan_profile(ctx.store.as_ref(), &ctx.scope.root, &inventory, &ctx.config.sandbox, |p| p.image.is_some())?;
        let image = profile.as_ref().and_then(|p| p.image.clone());
        if image.is_none() && ctx.sandboxes.backend() != ngnomes_core::config::SandboxBackend::Host {
            return Ok(History::off("fix history: no build image to read git history in"));
        }
        let mut mined = read(ctx, graph, in_scope, image.clone()).await?;
        // An image made before git went into build images: install it
        // once, by code, and read again.
        if let (true, Some(profile)) = (mined.needs_git, profile.as_ref()) {
            if ngnomes_build::layer::backfill_tool(ctx, profile, "git", "the fix history").await? {
                mined = read(ctx, graph, in_scope, image).await?;
            } else {
                mined.note.push_str(" and could not be installed (rebuild the profile to get it)");
            }
        }
        if !mined.patterns.is_empty() {
            ctx.store.put_fix_patterns(ctx.scan, mined.patterns.clone())?;
        }
        mined
    };
    history.sites = plan(&history.patterns, graph, hunted, cfg.history_max_sites);
    if !history.patterns.is_empty() {
        history.note.push_str(&format!(", {} function(s) to hunt for variants", history.sites.len()));
    }
    Ok(history)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOW: &str = "cookie: improve TAB handling\n\nCloses #1\n\n---ngnomes-diff---\ndiff --git a/lib/cookie.c b/lib/cookie.c\nindex 8c72f65966..bf3374d04d 100644\n--- a/lib/cookie.c\n+++ b/lib/cookie.c\n@@ -611,7 +611,7 @@ parse_cookie_header(struct Curl_easy *data,\n     struct Curl_str name;\n \n-    if(!curlx_str_cspn(&ptr, &name, \";\\t\\r\\n=\")) {\n+    if(!curlx_str_cspn(&ptr, &name, \";\\r\\n=\")) {\n       struct Curl_str val;\n@@ -700,3 +700,4 @@ out:\n   return result;\n+  /* x */\n";

    /// What git prints in a hunk header is the definition above the hunk:
    /// for a change in the first lines of a function, the one before it.
    /// The functions a change touched are decided from the two sides.
    #[test]
    fn a_change_is_placed_by_its_lines_not_by_the_hunk_header() {
        let old = "int first(int a)\n{\n  return a + 1;\n}\n\nint second(char *p, int n)\n{\n  int i = 0;\n  p[n] = 0;\n  return i;\n}\n";
        let new = "int first(int a)\n{\n  return a + 1;\n}\n\nstatic int helper(void)\n{\n  return 2;\n}\n\nint second(char *p, int n)\n{\n  int i = 0;\n  if(n < 0)\n    return -1;\n  p[n] = 0;\n  return i + helper();\n}\n";
        // As `git show -U0` numbers it: a helper added after line 5, a
        // check added after line 8, line 10 rewritten.
        let diff = "diff --git a/x.c b/x.c\n--- a/x.c\n+++ b/x.c\n@@ -5,0 +6,5 @@ int first(int a)\n+static int helper(void)\n+{\n+  return 2;\n+}\n+\n@@ -8,0 +14,2 @@ int first(int a)\n+  if(n < 0)\n+    return -1;\n@@ -10 +17 @@ int second(char *p, int n)\n-  return i;\n+  return i + helper();\n";
        let fix = parse_show("c0ffee", "fix", diff);
        assert_eq!(fix.functions, vec!["first".to_string(), "second".to_string()], "the headers name the function above two of the three hunks");
        let change = &fix.changes[0];
        assert_eq!((change.removed.clone(), change.added.clone()), (vec![10], vec![6, 7, 8, 9, 10, 14, 15, 17]));
        assert!(placeable(change, old, new));
        let touched = touched_in(change, old, new, true);
        let names: Vec<(&str, bool, bool)> = touched.iter().map(|t| (t.name.as_str(), t.was.is_some(), t.is.is_some())).collect();
        assert!(names.contains(&("second", true, true)), "{names:?}");
        assert!(names.contains(&("helper", false, true)), "a function the commit adds is on one side only: {names:?}");
        assert!(!names.iter().any(|n| n.0 == "first"), "no line of `first` changed: {names:?}");
        let second = touched.iter().find(|t| t.name == "second").unwrap();
        assert_eq!((second.lines, second.was_at, second.is_at), (4, Some((6, 11)), Some((11, 18))));
        // A side that was cut short cannot place the lines.
        assert!(!placeable(change, old, "int first(int a)\n{\n"));
    }

    #[test]
    fn a_hunk_header_names_its_function() {
        assert_eq!(hunk_function("@@ -611,7 +611,7 @@ parse_cookie_header(struct Curl_easy *data,").as_deref(), Some("parse_cookie_header"));
        assert_eq!(hunk_function("@@ -4795,7 +4798,8 @@ CURLcode Curl_ossl_check_peer_cert(struct Curl_cfilter *cf,").as_deref(), Some("Curl_ossl_check_peer_cert"));
        assert_eq!(hunk_function("@@ -1,2 +1,2 @@ static const char * const *names (void)").as_deref(), Some("names"));
        assert_eq!(hunk_function("@@ -4592,21 +4592,24 @@ out:"), None);
        assert_eq!(hunk_function("@@ -1 +1 @@"), None);
        assert_eq!(hunk_function("not a header"), None);
    }

    #[test]
    fn kinds_of_fix_take_turns() {
        let c = |s: &str| (s.to_string(), format!("subject {s}"));
        let leaks: Vec<_> = ["l1", "l2", "l3", "l4"].into_iter().map(c).collect();
        let memory = vec![c("m1"), c("l2"), c("m2")];
        let plain = vec![c("l1"), c("p1")];
        let order: Vec<String> = interleave(vec![memory, leaks, plain]).into_iter().map(|(sha, _)| sha).collect();
        assert_eq!(order, vec!["m1", "l1", "p1", "l2", "l3", "m2", "l4"], "one of each kind per round; a commit two kinds name is read once");
        assert!(interleave(vec![vec![], vec![]]).is_empty());
        // Every kind is a valid, distinct pattern and the unlabelled fix comes last.
        assert_eq!(KINDS.last().unwrap().0, "fix");
        assert_eq!(KINDS.iter().map(|k| k.0).collect::<BTreeSet<_>>().len(), KINDS.len());
    }

    #[test]
    fn a_commit_is_parsed_and_sized() {
        let fix = parse_show("4f6aa41a0145e930e766775dbe860883d350aa0a", "cookie: improve TAB handling", SHOW);
        assert_eq!(fix.files, vec![PathBuf::from("lib/cookie.c")]);
        assert_eq!(fix.functions, vec!["parse_cookie_header"]);
        assert_eq!(fix.changed_lines, 3);
        assert!(fix.message.starts_with("cookie: improve TAB handling") && !fix.message.contains("diff --git"));
        assert!(fix.diff.starts_with("diff --git"));
        let scope: BTreeSet<PathBuf> = BTreeSet::from([PathBuf::from("lib/cookie.c")]);
        assert!(usable(&fix, &scope));
        assert!(!usable(&fix, &BTreeSet::from([PathBuf::from("lib/url.c")])), "touches nothing in scope");
        assert!(!usable(&Fix { changed_lines: MAX_CHANGED_LINES + 1, ..fix.clone() }, &scope), "a refactor");
        assert!(!usable(&Fix { changed_lines: 0, ..fix }, &scope));
        assert_eq!(short("4f6aa41a0145e930e766775dbe860883d350aa0a"), "4f6aa41a01");
    }
}
