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
use crate::prompts::HISTORY_PATTERN_SYSTEM;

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
    /// Function names from the hunk headers.
    pub functions: Vec<String>,
    pub changed_lines: usize,
}

/// The function a hunk header places the change in:
/// `@@ -1,2 +3,4 @@ static int parse(struct p *x,` → `parse`.
pub fn hunk_function(header: &str) -> Option<String> {
    let rest = header.strip_prefix("@@")?.split_once("@@")?.1;
    let head = rest.split('(').next().filter(|_| rest.contains('('))?;
    let name: String = head.trim_end().chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<String>().chars().rev().collect();
    (!name.is_empty() && !name.chars().next().unwrap().is_ascii_digit()).then_some(name)
}

/// Parse `git show --format=%B<mark>` output for one commit.
pub fn parse_show(commit: &str, subject: &str, out: &str) -> Fix {
    let (message, diff) = out.split_once(DIFF_MARK).unwrap_or(("", out));
    let mut fix = Fix { commit: commit.into(), subject: subject.into(), message: message.trim().chars().take(1_500).collect(), ..Default::default() };
    for line in diff.lines() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            fix.files.push(PathBuf::from(path.trim()));
        } else if line.starts_with("@@") {
            if let Some(f) = hunk_function(line) {
                if !fix.functions.contains(&f) {
                    fix.functions.push(f);
                }
            }
        } else if (line.starts_with('+') && !line.starts_with("+++")) || (line.starts_with('-') && !line.starts_with("---")) {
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
}

async fn list(sandbox: &Arc<dyn Sandbox>, grep: &str, range: &str) -> Result<Vec<(String, String)>> {
    let cmd = format!("{GIT} log --no-merges -n {LISTED} -i -E --grep='{grep}' --format='%H%x09%s' {range} -- {SOURCES} 2>/dev/null");
    let out = sandbox.exec(&cmd, &ExecOptions::timeout(120)).await?;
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
    let mut fixes: Vec<(Fix, Option<(PatternJson, String)>)> = Vec::new();
    let mut read = 0usize;
    for (sha, subject) in &listed {
        if fixes.len() >= max_fixes || read >= max_fixes * 4 {
            break;
        }
        if let Some(c) = std::fs::read(cache_path(ctx, sha)).ok().and_then(|b| serde_json::from_slice::<Cached>(&b).ok()) {
            if usable(&c.fix, in_scope) {
                fixes.push((c.fix, Some((c.answer, c.model))));
            }
            continue;
        }
        read += 1;
        let show = sandbox.exec(&format!("{GIT} show --format='%B%n{DIFF_MARK}' -U6 {sha} -- {SOURCES} 2>/dev/null | head -c 60000"), &ExecOptions::timeout(60)).await?;
        let fix = parse_show(sha, subject, &show.stdout);
        if usable(&fix, in_scope) {
            fixes.push((fix, None));
        }
    }

    let mut out = History::default();
    let model = ctx.model_for(Tier::Main);
    let pool = ctx.pool("fix history");
    let ctx2 = ctx.clone();
    let results = pool
        .run_all(fixes, move |(fix, cached)| {
            let (ctx, model) = (ctx2.clone(), model.clone());
            async move {
                if let Some((answer, model)) = cached {
                    return Ok((fix, answer, model, false));
                }
                let user = format!("Commit {}\n{}\n\nFunctions changed: {}\n\n```diff\n{}\n```", short(&fix.commit), if fix.message.is_empty() { fix.subject.clone() } else { fix.message.clone() }, fix.functions.join(", "), fix.diff);
                let req = ChatRequest::new(vec![ChatMessage::system(HISTORY_PATTERN_SYSTEM), ChatMessage::user(user)]).expect_json();
                let resp = ctx.complete_tier(Tier::Main, req).await?;
                let answer: PatternJson = resp.json().unwrap_or_default();
                let path = cache_path(&ctx, &fix.commit);
                if let Some(dir) = path.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                if let Ok(bytes) = serde_json::to_vec(&Cached { fix: fix.clone(), answer: answer.clone(), model: model.clone() }) {
                    let _ = std::fs::write(path, bytes);
                }
                Ok((fix, answer, model, true))
            }
        })
        .await;
    let mut considered = 0usize;
    let mut model_off = None;
    for r in results {
        match r {
            Ok((fix, answer, model, called)) => {
                considered += 1;
                out.calls += called as u32;
                if let Some(p) = pattern(&fix, &answer, &known, graph, &model) {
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
        let profile = ctx.store.build_profiles()?.into_iter().filter(|p| p.validated && p.image.is_some()).max_by_key(|p| p.created_at);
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
