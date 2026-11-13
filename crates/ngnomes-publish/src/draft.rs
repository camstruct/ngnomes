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
use ngnomes_core::domain::{DisclosureReport, GuidelineRule, Patch, ProjectGuidelines, RegressionKind};
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;

pub const SUBJECT_MAX: usize = 72;
const WRAP: usize = 72;

pub const COMMIT_SYSTEM: &str = "You write the git commit message for ONE bug fix that is about to be proposed to an open-source project, the way that project's maintainers write theirs. You are given the project's own rules for contributions, the defect, and the diff. Follow the project's rules for the subject line and the body exactly (prefix, tense, capitalisation, trailers it asks for or forbids); where they are silent, write a short imperative subject and a body that says what was wrong and what the change does, in plain technical prose. Use only facts from the record, name only functions that appear in it, state no severity and claim no impact beyond what was observed, and do not mention how the defect was found. The subject is one line of at most 72 characters. Answer with ONE JSON object: {\"subject\": \"...\", \"body\": \"...\"}.";

/// The note every draft carries: several projects require the
/// disclosure, and a maintainer is owed it everywhere.
pub const DISCLOSURE: &str = "This was found, reproduced and patched with nGnomes, an AI-assisted analysis pipeline. The reproduction and the validation described here were carried out by its harness; the text and the patch should be read with that in mind.";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CommitJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    subject: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    body: String,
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

fn first_sentence(text: &str) -> String {
    let t = text.trim();
    let end = t.find(". ").map(|i| i + 1).unwrap_or(t.len());
    t[..end].trim().to_string()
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
    let body = if patch.rationale.trim().is_empty() { first_sentence(&report.description) } else { patch.rationale.trim().to_string() };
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

/// What the validation established, as the list a reviewer wants.
pub fn verification(patch: &Patch) -> String {
    let v = &patch.validation;
    let mut s = String::from("- applies to a clean tree and builds\n- every reproducer of the defect is silent on the patched tree, and the code path it exercised still runs\n- the project's test suite shows no regression\n");
    if let Some(test) = &patch.regression_test {
        s.push_str(&match v.regression_test_kind {
            Some(RegressionKind::ProjectSuite) | None => format!("- the added test (`{test}`) fails without the fix and passes with it, run by the project's own test command\n"),
            Some(RegressionKind::Standalone) => format!("- the added test (`{test}`, a standalone driver) fails without the fix and passes with it\n"),
        });
    }
    match v.lint_clean {
        Some(true) => s.push_str("- the project's own lint reports nothing new\n"),
        Some(false) => s.push_str("- NOTE: the project's own lint reports new findings\n"),
        None => s.push_str("- the project's lint was not run on this patch\n"),
    }
    s
}

/// A section of the advisory (`## Name` to the next `## `).
pub fn section(markdown: &str, name: &str) -> String {
    let Some(start) = markdown.find(&format!("## {name}\n")) else { return String::new() };
    let body = &markdown[start + name.len() + 4..];
    body[..body.find("\n## ").unwrap_or(body.len())].trim().to_string()
}

/// The pull-request draft: the title on the first line, then the body.
pub fn pull_request(subject: &str, report: &DisclosureReport, patch: &Patch) -> String {
    let mut s = format!("{subject}\n\n{}\n\n", report.description.trim());
    s.push_str(&format!("### The change\n\n{}\n\nFiles: {}\n\n", if patch.rationale.trim().is_empty() { "See the diff." } else { patch.rationale.trim() }, patch.files_changed.iter().map(|f| format!("`{f}`")).collect::<Vec<_>>().join(", ")));
    s.push_str(&format!("### Verification\n\n{}\n", verification(patch)));
    s.push_str(&format!("### Disclosure\n\n{DISCLOSURE}\n"));
    s
}

/// The issue draft: the title on the first line, then the body.
pub fn issue(report: &DisclosureReport, proof: &str, branch: Option<&str>) -> String {
    let mut s = format!("{}\n\n{}\n\n", report.title.trim(), report.description.trim());
    s.push_str(&format!("### Where\n\n`{}`, `{}`{}\n\n", report.file, report.function, report.commit.as_ref().map(|c| format!(", at commit {c}")).unwrap_or_default()));
    if !proof.trim().is_empty() {
        s.push_str(&format!("### How to reproduce\n\n{}\n\n", proof.trim()));
    }
    if let Some(b) = branch {
        s.push_str(&format!("### Proposed fix\n\nA patch with a regression test is on the branch `{b}`.\n\n"));
    }
    s.push_str(&format!("### Disclosure\n\n{DISCLOSURE}\n"));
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
        assert_eq!(body, "A stale anchor is read.");
        // An identifier at the start keeps its case.
        report.title = "NULL dereference in f".into();
        report.file = "src/a.c".into();
        let (subject, _) = commit_fallback(&report, &patch);
        assert_eq!(subject, "a: fix NULL dereference in f");
        let md = "# X\n\n## Proof of Concept\n\nbuild\nrun\n\n## Remediation\n\nfixed\n";
        assert_eq!(section(md, "Proof of Concept"), "build\nrun");
        assert_eq!(section(md, "Remediation"), "fixed");
        assert_eq!(section(md, "Nope"), "");
        assert!(check("fix: launch a shell", "body", &BTreeSet::new(), "").iter().any(|p| p.contains("capability")), "capability claims are refused");
        assert!(check(&"x".repeat(80), "body", &BTreeSet::new(), "")[0].contains("80 characters"));
    }
}
