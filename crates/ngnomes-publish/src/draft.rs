//! The texts a branch needs: the commit message, and drafts of the pull
//! request and the issue. The commit message is the one piece a model
//! writes, because its form is the project's (subject style, wrapping,
//! trailers) and comes from the project's contribution rules; it is
//! checked by code and falls back to a code-written one. The drafts are
//! assembled by code from the advisory, which was screened when it was
//! written. Drafts are files for the operator to read, edit and send:
//! nGnomes opens nothing on the upstream project.

use std::collections::BTreeSet;

use ngnomes_core::config::Tier;
use ngnomes_core::domain::{DisclosureReport, GuidelineRule, Patch, ProjectGuidelines, RegressionKind, ReproOutcome, Reproducer};
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;

pub const SUBJECT_MAX: usize = 72;
const WRAP: usize = 72;

/// A commit body longer than this is an essay, not a commit message.
pub const BODY_MAX: usize = 700;
/// An issue summary longer than this is the advisory, not a summary.
pub const SUMMARY_MAX: usize = 600;

pub const COMMIT_SYSTEM: &str = "You write the git commit message for ONE bug fix that is about to be proposed to an open-source project, the way that project's maintainers write theirs. You are given the project's own rules for contributions, the defect, and the diff. \
Be brief: a maintainer reads the diff next to it. The body says, in at most 100 words and at most three short paragraphs, what was wrong (the condition and its effect, in one or two sentences), what the change does (one or two sentences), and that a test was added if one was. Do not walk through the code path, do not restate the diff line by line, do not describe how the defect was reproduced or found, no tool output, no lists, no headings. \
Follow the project's rules for the subject line and the body exactly (prefix, tense, capitalisation, trailers it asks for or forbids). Use only facts from the record, name only functions that appear in it, state no severity and claim no impact beyond what was observed. The subject is one line of at most 72 characters. Answer with ONE JSON object: {\"subject\": \"...\", \"body\": \"...\"}.";

pub const SUMMARY_SYSTEM: &str = "You write the opening of a bug report for the maintainers of an open-source project, from the record of ONE defect. In at most 80 words of plain prose (no lists, no headings): what is wrong and where (file and function), under what condition it happens, and what was observed. Do not walk through the code, do not describe how it was found, state no severity and claim no impact beyond what was observed. Use only facts from the record and name only functions that appear in it. Also give a title of at most twelve words. Answer with ONE JSON object: {\"title\": \"...\", \"summary\": \"...\"}.";

/// The note every draft carries: several projects require the
/// disclosure, and a maintainer is owed it everywhere.
pub const DISCLOSURE: &str = "Found with nGnomes, an AI-assisted analysis pipeline.";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CommitJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    subject: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    body: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SummaryJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    title: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    summary: String,
}

/// Wrap prose at `width` columns; lines that are indented, quoted or
/// trailers are left alone.
pub fn wrap(text: &str, width: usize) -> String {
    let mut out: Vec<String> = Vec::new();
    for para in text.trim().split("\n\n") {
        let verbatim = para.lines().any(|l| l.starts_with(' ') || l.starts_with('\t') || l.starts_with('>')) || para.lines().all(|l| l.split_once(": ").map(|(k, _)| !k.contains(' ') && k.contains('-')).unwrap_or(false));
        if verbatim {
            out.push(para.trim_end().to_string());
            continue;
        }
        let mut lines: Vec<String> = Vec::new();
        let mut line = String::new();
        for word in para.split_whitespace() {
            if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() {
            lines.push(line);
        }
        out.push(lines.join("\n"));
    }
    out.join("\n\n")
}

/// A commit message written by code: `<area>: <what>` and the patch's
/// rationale.
pub fn commit_fallback(report: &DisclosureReport, patch: &Patch) -> (String, String) {
    let area = std::path::Path::new(&report.file).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "fix".into());
    let mut what = report.title.trim().trim_end_matches('.').to_string();
    if let Some(first) = what.chars().next() {
        // "Use-after-free in f" → "use-after-free in f"; an identifier keeps its case.
        if what.chars().nth(1).map(|c| c.is_lowercase()).unwrap_or(false) {
            what = format!("{}{}", first.to_lowercase(), &what[first.len_utf8()..]);
        }
    }
    let mut subject = format!("{area}: fix {what}");
    if subject.chars().count() > SUBJECT_MAX {
        subject = subject.chars().take(SUBJECT_MAX - 1).collect::<String>().trim_end().to_string() + "…";
    }
    let body = ngnomes_context::sources::clip(if patch.rationale.trim().is_empty() { &report.description } else { &patch.rationale }, 400);
    (subject, wrap(&body, WRAP))
}

fn check(subject: &str, body: &str, known: &BTreeSet<String>, allowed: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if subject.trim().is_empty() || subject.contains('\n') {
        problems.push("the subject must be exactly one line".to_string());
    }
    if subject.chars().count() > SUBJECT_MAX {
        problems.push(format!("the subject is {} characters; at most {SUBJECT_MAX}", subject.chars().count()));
    }
    if body.trim().is_empty() {
        problems.push("the body is empty".to_string());
    }
    if body.chars().count() > BODY_MAX {
        problems.push(format!("the body is {} characters; at most {BODY_MAX}: say what was wrong and what the change does, nothing else", body.chars().count()));
    }
    let screened = ngnomes_report::screen::screen(&format!("{subject}\n{body}"), known, allowed, &[]);
    problems.extend(screened.problems);
    problems
}

/// The commit message for one advisory's patch: model-written to the
/// project's rules and checked, or written by code. Returns whether the
/// model's was used.
pub async fn commit_message(ctx: Option<&LayerContext>, report: &DisclosureReport, patch: &Patch, guidelines: &ProjectGuidelines, known: &BTreeSet<String>) -> (String, String, bool) {
    let fallback = commit_fallback(report, patch);
    let Some(ctx) = ctx else { return (fallback.0, fallback.1, false) };
    let rules = ngnomes_guidelines::rules_text(guidelines, &["contribution"]);
    let record = format!(
        "Project rules for contributions:\n{}\nDefect: {}\nFile: {}  Function: {}\n{}\n\nWhy the patch fixes it: {}\n\nDiff:\n{}",
        if rules.is_empty() { "(none recorded)\n".to_string() } else { rules },
        report.title,
        report.file,
        report.function,
        report.description,
        patch.rationale,
        ngnomes_context::sources::cap(&patch.diff, 12_000)
    );
    let allowed = format!("{} {} {}", report.title, report.description, patch.rationale);
    let mut known = known.clone();
    known.extend(ngnomes_report::screen::mentioned_functions(&record));
    let mut feedback = String::new();
    for _ in 0..2 {
        let req = ChatRequest::new(vec![ChatMessage::system(COMMIT_SYSTEM), ChatMessage::user(format!("{record}{feedback}"))]).expect_json();
        let Ok(resp) = ctx.complete_tier(Tier::Cheap, req).await else { break };
        let j: CommitJson = resp.json().unwrap_or_default();
        let (subject, body) = (j.subject.trim().to_string(), wrap(&j.body, WRAP));
        let problems = check(&subject, &body, &known, &allowed);
        if problems.is_empty() {
            return (subject, body, true);
        }
        feedback = format!("\n\nYour previous message was refused: {}. Fix these and answer again.", problems.join("; "));
    }
    (fallback.0, fallback.1, false)
}

/// A short summary and title for an issue: the model's when it passes
/// the checks, the advisory's own title and opening otherwise.
pub async fn summary(ctx: Option<&LayerContext>, report: &DisclosureReport, known: &BTreeSet<String>) -> (String, String) {
    let fallback = (report.title.trim().to_string(), ngnomes_context::sources::clip(&report.description, 450));
    let Some(ctx) = ctx else { return fallback };
    let record = format!("Defect: {}\nFile: {}  Function: {}\n{}", report.title, report.file, report.function, report.description);
    let allowed = format!("{} {}", report.title, report.description);
    let mut known = known.clone();
    known.extend(ngnomes_report::screen::mentioned_functions(&record));
    let mut feedback = String::new();
    for _ in 0..2 {
        let req = ChatRequest::new(vec![ChatMessage::system(SUMMARY_SYSTEM), ChatMessage::user(format!("{record}{feedback}"))]).expect_json();
        let Ok(resp) = ctx.complete_tier(Tier::Cheap, req).await else { break };
        let j: SummaryJson = resp.json().unwrap_or_default();
        let (title, text) = (j.title.trim().to_string(), j.summary.split_whitespace().collect::<Vec<_>>().join(" "));
        let mut problems = ngnomes_report::screen::screen(&format!("{title}\n{text}"), &known, &allowed, &[]).problems;
        if title.is_empty() || text.is_empty() {
            problems.push("title and summary must not be empty".into());
        }
        if text.chars().count() > SUMMARY_MAX {
            problems.push(format!("the summary is {} characters; at most {SUMMARY_MAX}", text.chars().count()));
        }
        if problems.is_empty() {
            return (title, text);
        }
        feedback = format!("\n\nYour previous answer was refused: {}. Fix these and answer again.", problems.join("; "));
    }
    fallback
}

/// What the reproduction showed, in one line.
pub fn observed(r: Option<&Reproducer>) -> Option<String> {
    let r = r?;
    let Some(sig) = &r.signature else {
        return (r.outcome == ReproOutcome::HangTimeout).then(|| "the reproducer does not finish (hang)".to_string());
    };
    let frame = sig.frames.iter().find(|f| !f.starts_with("? ")).map(|f| format!(" in `{}`", f.split(' ').next().unwrap_or(f))).unwrap_or_default();
    Some(match sig.tool.as_str() {
        "asan" => format!("AddressSanitizer {}{frame}", sig.kind),
        "ubsan" => format!("UndefinedBehaviorSanitizer {}{frame}", sig.kind),
        "tsan" => format!("ThreadSanitizer {}{frame}", sig.kind.replace('-', " ")),
        "lsan" => format!("LeakSanitizer: memory allocated{frame} is never freed"),
        "msan" => format!("MemorySanitizer {}{frame}", sig.kind),
        "timeout" => "the reproducer does not finish (hang)".to_string(),
        "assertion" => "a check of the documented behaviour fails in a small test program".to_string(),
        _ => format!("{} {}{frame}", sig.tool, sig.kind),
    })
}

/// Paragraphs on one line each: a forge renders a line break inside a
/// description as one, so the 72-column wrapping of a commit message
/// would show. Trailers and indented lines stay as they are.
pub fn unwrap(text: &str) -> String {
    text.trim()
        .split("\n\n")
        .map(|para| if para.lines().any(|l| l.starts_with(' ') || l.starts_with('\t') || l.starts_with('>')) || para.lines().all(|l| l.split_once(": ").map(|(k, _)| !k.contains(' ') && k.contains('-')).unwrap_or(false)) { para.to_string() } else { para.split_whitespace().collect::<Vec<_>>().join(" ") })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// What the validation established, in a sentence.
pub fn tested(patch: &Patch) -> String {
    let v = &patch.validation;
    // The test is the file the patch creates; where it appended to an
    // existing file, the one the record names.
    let created = ngnomes_patch::tools::created_files(&patch.diff);
    let test = if created.is_empty() { patch.regression_test.iter().map(|t| format!("`{t}`")).collect::<Vec<_>>() } else { created.iter().map(|t| format!("`{t}`")).collect() }.join(", ");
    let mut s = match (test.is_empty() || patch.regression_test.is_none(), v.regression_test_kind) {
        (true, _) => String::new(),
        (false, Some(RegressionKind::Standalone)) => format!("The added test ({test}, a standalone program) fails without this change and passes with it. "),
        (false, _) => format!("The added test ({test}) fails without this change and passes with it. "),
    };
    s.push_str(match v.lint_clean {
        Some(true) => "The existing test suite passes and the project's own lint reports nothing new.",
        _ => "The existing test suite passes.",
    });
    s
}

/// The pull-request draft: the title on the first line, then a body a
/// maintainer can take in at a glance — the commit's own account, what
/// was observed, what was tested.
pub fn pull_request(subject: &str, body: &str, patch: &Patch, reproducer: Option<&Reproducer>) -> String {
    let mut s = format!("{subject}\n\n{}\n\n", unwrap(body));
    if let Some(o) = observed(reproducer) {
        s.push_str(&format!("Before the fix: {o}.\n\n"));
    }
    s.push_str(&format!("{}\n\n{DISCLOSURE}\n", tested(patch)));
    s
}

/// The issue draft: the title on the first line, then where, what was
/// observed, and how to see it.
pub fn issue(title: &str, summary: &str, report: &DisclosureReport, reproducer: Option<&Reproducer>, branch: Option<&str>) -> String {
    let mut s = format!("{}\n\n{}\n\n", title.trim(), unwrap(summary));
    s.push_str(&format!("Where: `{}`, `{}`{}\n\n", report.file, report.function, report.commit.as_ref().map(|c| format!(" (commit {})", &c[..12.min(c.len())])).unwrap_or_default()));
    if let Some(o) = observed(reproducer) {
        s.push_str(&format!("Observed: {o}{}.\n\n", reproducer.filter(|r| !r.sanitizer.is_empty()).map(|r| format!(", in a build with `-fsanitize={}`", r.sanitizer.replace('+', ","))).unwrap_or_default()));
    }
    if reproducer.map(|r| !r.files.is_empty()).unwrap_or(false) {
        s.push_str("A standalone reproducer with its build and run commands is attached.\n\n");
    }
    if let Some(b) = branch {
        s.push_str(&format!("A fix with a regression test is on the branch `{b}`.\n\n"));
    }
    s.push_str(&format!("{DISCLOSURE}\n"));
    s
}

/// Notes for the operator, beside the drafts: what to check before
/// sending, by the project's own rules.
pub fn notes(report: &DisclosureReport, rules: &[&GuidelineRule], lines: &[String]) -> String {
    let mut s = format!("# {} — before you send this\n\n", report.identifier);
    for l in lines {
        s.push_str(&format!("- {l}\n"));
    }
    if !rules.is_empty() {
        s.push_str("\nThe project's own rules for contributions and reports:\n\n");
        for r in rules {
            s.push_str(&format!("- [{}] {} ({})\n", r.topic, r.rule, r.source));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prose_is_wrapped_and_trailers_are_not() {
        let text = "The header anchor kept pointing at a node that headers_reset had already freed, so the next call read freed memory.\n\nReported-by: A Very Long Name With Many Words In It To Exceed The Width Easily\nCloses-issue: #1";
        let w = wrap(text, 40);
        assert!(w.lines().take(3).all(|l| l.chars().count() <= 40), "{w}");
        assert!(w.ends_with("Reported-by: A Very Long Name With Many Words In It To Exceed The Width Easily\nCloses-issue: #1"), "{w}");
    }

    #[test]
    fn the_fallback_message_and_the_sections() {
        let mut report = DisclosureReport::new(uuid::Uuid::new_v4(), true);
        report.title = "Use-after-free in curl_easy_nextheader via stale header anchor after headers_reset.".into();
        report.file = "lib/headers.c".into();
        report.description = "A stale anchor is read. More.".into();
        let patch = Patch { rationale: "Clear the anchor when the list is reset.".into(), ..Patch::new(uuid::Uuid::new_v4()) };
        let (subject, body) = commit_fallback(&report, &patch);
        assert_eq!(subject, "headers: fix use-after-free in curl_easy_nextheader via stale header an…");
        assert!(subject.chars().count() <= SUBJECT_MAX);
        assert_eq!(body, "Clear the anchor when the list is reset.");
        let (_, body) = commit_fallback(&report, &Patch::new(uuid::Uuid::new_v4()));
        assert_eq!(body, "A stale anchor is read. More.");
        // An identifier at the start keeps its case.
        report.title = "NULL dereference in f".into();
        report.file = "src/a.c".into();
        let (subject, _) = commit_fallback(&report, &patch);
        assert_eq!(subject, "a: fix NULL dereference in f");
        assert!(check("fix: launch a shell", "body", &BTreeSet::new(), "").iter().any(|p| p.contains("capability")), "capability claims are refused");
        assert!(check(&"x".repeat(80), "body", &BTreeSet::new(), "")[0].contains("80 characters"));
        assert!(check("a: b", &"word ".repeat(200), &BTreeSet::new(), "")[0].contains("at most 700"), "an essay is not a commit message");
    }

    #[test]
    fn drafts_say_what_a_maintainer_needs_and_no_more() {
        use ngnomes_core::domain::{CrashSignature, PatchValidation};
        let mut report = DisclosureReport::new(uuid::Uuid::new_v4(), true);
        report.file = "lib/headers.c".into();
        report.function = "curl_easy_nextheader".into();
        report.commit = Some("890ab61207da1234567890".into());
        let mut r = Reproducer::new(uuid::Uuid::new_v4());
        r.sanitizer = "address+undefined".into();
        r.signature = Some(CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), frames: vec!["? ??:0".into(), "Curl_node_next lib/llist.c:249".into()], ..Default::default() });
        r.files = vec![".ngnomes-repro/repro.c".into()];
        let mut patch = Patch::new(uuid::Uuid::new_v4());
        patch.regression_test = Some("tests/data/Makefile.am".into());
        patch.diff = "--- a/tests/data/Makefile.am\n+++ b/tests/data/Makefile.am\n@@ -1 +1 @@\n-a\n+a test1949\n--- /dev/null\n+++ b/tests/data/test1949\n@@ -0,0 +1 @@\n+x\n".into();
        patch.validation = PatchValidation { lint_clean: Some(true), ..Default::default() };
        let pr = pull_request("headers: clear anchors on reset", "The anchors were left\ndangling.\n\nClear them.", &patch, Some(&r));
        assert_eq!(pr, "headers: clear anchors on reset\n\nThe anchors were left dangling.\n\nClear them.\n\nBefore the fix: AddressSanitizer heap-use-after-free in `Curl_node_next`.\n\nThe added test (`tests/data/test1949`) fails without this change and passes with it. The existing test suite passes and the project's own lint reports nothing new.\n\nFound with nGnomes, an AI-assisted analysis pipeline.\n");
        let issue = issue("Stale anchor read", "A stale anchor is read.", &report, Some(&r), None);
        assert_eq!(issue, "Stale anchor read\n\nA stale anchor is read.\n\nWhere: `lib/headers.c`, `curl_easy_nextheader` (commit 890ab61207da)\n\nObserved: AddressSanitizer heap-use-after-free in `Curl_node_next`, in a build with `-fsanitize=address,undefined`.\n\nA standalone reproducer with its build and run commands is attached.\n\nFound with nGnomes, an AI-assisted analysis pipeline.\n");
        r.signature = None;
        r.outcome = ReproOutcome::HangTimeout;
        assert_eq!(observed(Some(&r)).as_deref(), Some("the reproducer does not finish (hang)"));
        assert_eq!(observed(None), None);
    }
}
