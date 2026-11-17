//! What the project itself says counts as a vulnerability.
//!
//! Where the line runs between a bug and a vulnerability is the
//! project's to draw, and many draw it in writing: a security policy
//! that says which reports it treats as security problems and which it
//! does not (a crash in a debug build, a leak of a few bytes, a
//! misbehaving server the user chose to talk to). A verifier that has
//! not read it argues about severity from first principles, and the
//! maintainers answer with their policy.
//!
//! Code finds the documents by what they are called and picks the
//! paragraphs that say most about where the line runs (a sentence that
//! excludes something, a paragraph under a heading that announces
//! exclusions); the verifier is shown them with every point and may
//! quote one against the point. The quote is checked
//! against the document like every other. Nothing here knows any
//! project's policy: a tree without such a document has none.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ngnomes_core::domain::ContractQuote;

/// Words in a file's name that mark it as the project's security policy.
const POLICY_NAMES: &[&str] = &["security", "vuln", "disclosure", "threat"];
/// How a policy says that something is not a vulnerability.
const EXCLUSIONS: &[&str] = &["not considered", "not consider", "not a vulnerab", "not vulnerab", "not a security", "not security", "no security", "not treated", "out of scope", "not eligible", "not qualify", "not regarded", "not accepted"];
/// What such a sentence is usually about: the kinds of defect and of
/// trigger a policy sorts.
const SUBJECTS: &[&str] = &["crash", "leak", "debug", "denial of service", "loop", "hang", "misuse", "legacy", "experimental", "trusted", "untrusted", "attacker", "threat model", "local", "privilege", "null", "overflow", "severity", "malicious", "sanitiz", "configuration"];
/// A paragraph must score this much to be shown.
const MIN_SCORE: usize = 2;
/// How much policy text one verification carries, and how much of it
/// one paragraph may be.
const MAX_CHARS: usize = 7_000;
const MAX_PARAGRAPH: usize = 1_500;
const MAX_DOCUMENTS: usize = 4;

/// One paragraph of a policy document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paragraph {
    pub file: String,
    pub text: String,
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// The documents taken for the project's security policy.
    pub files: Vec<String>,
    /// Their paragraphs that classify, in document order.
    pub paragraphs: Vec<Paragraph>,
}

fn is_policy_name(path: &Path) -> bool {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    POLICY_NAMES.iter().any(|w| stem.contains(w))
}

fn count(text: &str, words: &[&str]) -> usize {
    words.iter().filter(|w| text.contains(*w)).count()
}

/// Does a heading open a section about what is not a vulnerability?
fn excludes(heading: &str) -> bool {
    let h = heading.to_ascii_lowercase();
    count(&h, EXCLUSIONS) > 0 || (h.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w == "not" || w == "non") && (h.contains("security") || h.contains("vulnerab")))
}

/// How much a paragraph says about where the line runs: a sentence
/// that excludes something counts most, and a paragraph under a
/// heading that announces exclusions is one whatever its own words.
fn score(paragraph: &str, under_exclusions: bool) -> usize {
    let lower = paragraph.to_ascii_lowercase();
    if !(under_exclusions || lower.contains("vulnerab") || lower.contains("security")) {
        return 0;
    }
    3 * count(&lower, EXCLUSIONS) + count(&lower, SUBJECTS) + if under_exclusions { 5 } else { 0 }
}

/// The level of a heading block (`#` count, or 1 and 2 for a line
/// underlined with `=` or `-`), if the block is one.
fn heading_level(block: &str) -> Option<usize> {
    let mut lines = block.lines();
    let first = lines.next()?.trim();
    match (lines.next().map(str::trim), lines.next()) {
        (None, _) if first.starts_with('#') => Some(first.chars().take_while(|c| *c == '#').count()),
        (Some(under), None) if !under.is_empty() && under.chars().all(|c| c == '=') => Some(1),
        (Some(under), None) if !under.is_empty() && under.chars().all(|c| c == '-') => Some(2),
        _ => None,
    }
}

/// Paragraphs of `text` with their score: blocks separated by blank
/// lines, each kept with the heading it stands under.
fn paragraphs(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    // The headings above the current block, outermost first.
    let mut above: Vec<(usize, String)> = Vec::new();
    for block in text.split("\n\n").map(str::trim).filter(|b| !b.is_empty()) {
        if let Some(level) = heading_level(block) {
            above.retain(|(l, _)| *l < level);
            above.push((level, block.to_string()));
            continue;
        }
        let under_exclusions = above.iter().any(|(_, h)| excludes(h));
        let shown = match above.last() {
            Some((_, heading)) => format!("{heading}\n\n{block}"),
            None => block.to_string(),
        };
        out.push((score(&shown, under_exclusions), shown));
    }
    out
}

/// The security policy of the tree at `root`, if it has one: the
/// paragraphs of its policy documents that say most about where the
/// line runs, within what one verification can carry.
pub fn load(root: &Path) -> Policy {
    let mut files: Vec<PathBuf> = crate::rules::documents(root, &BTreeSet::new()).into_iter().filter(|p| is_policy_name(p)).collect();
    // `SECURITY` with no extension, at the top of the tree.
    if let Ok(entries) = std::fs::read_dir(root) {
        for e in entries.filter_map(|e| e.ok()) {
            let path = PathBuf::from(e.file_name());
            if path.extension().is_none() && is_policy_name(&path) && e.file_type().map(|t| t.is_file()).unwrap_or(false) && !files.contains(&path) {
                files.push(path);
            }
        }
    }
    // The shortest paths first: the policy at the top of the tree before
    // a page about it deep in the documentation.
    files.sort_by_key(|p| (p.components().count(), p.clone()));
    files.truncate(MAX_DOCUMENTS);
    // Every paragraph that classifies, across the documents; the ones
    // that say most are kept, and shown in the order they were written.
    let mut scored: Vec<(usize, usize, usize, String)> = Vec::new();
    for (d, rel) in files.iter().enumerate() {
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else { continue };
        for (i, (score, text)) in paragraphs(&text).into_iter().enumerate() {
            if score >= MIN_SCORE && text.chars().count() <= MAX_PARAGRAPH {
                scored.push((score, d, i, text));
            }
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    let mut used = 0usize;
    let mut kept: Vec<(usize, usize, String)> = Vec::new();
    for (_, d, i, text) in scored {
        let n = text.chars().count();
        if used + n <= MAX_CHARS {
            used += n;
            kept.push((d, i, text));
        }
    }
    kept.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut policy = Policy::default();
    for (d, _, text) in kept {
        let file = files[d].to_string_lossy().into_owned();
        if !policy.files.contains(&file) {
            policy.files.push(file.clone());
        }
        policy.paragraphs.push(Paragraph { file, text });
    }
    policy
}

impl Policy {
    pub fn is_empty(&self) -> bool {
        self.paragraphs.is_empty()
    }

    /// The policy as the verifier is shown it.
    pub fn brief(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        let mut s = String::from("\n=== the project's own security policy (verbatim; what it treats as a vulnerability and what it does not) ===\n");
        let mut last = "";
        for p in &self.paragraphs {
            if p.file != last {
                s.push_str(&format!("--- {}\n", p.file));
                last = &p.file;
            }
            s.push_str(p.text.trim());
            s.push_str("\n\n");
        }
        s
    }

    /// What is wrong with a verdict's policy quotes: each must be a
    /// passage of one of the policy documents.
    pub fn problems(&self, root: &Path, quotes: &[ContractQuote]) -> Vec<String> {
        let mut out = Vec::new();
        for (i, q) in quotes.iter().enumerate() {
            let file = q.file.trim().trim_start_matches("./");
            if !self.files.iter().any(|f| f == file) {
                out.push(format!(
                    "policy {}: `{}` is not the project's security policy{}; leave policy[] out unless one of those documents says this kind of defect is not treated as a vulnerability",
                    i + 1,
                    q.file,
                    if self.files.is_empty() { " (this tree has none)".to_string() } else { format!(" (its policy is in {})", self.files.join(", ")) }
                ));
            }
        }
        if out.is_empty() {
            out.extend(crate::verify::quote_problems(root, "policy", quotes));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_is_found_by_its_name_and_quoted_by_its_paragraphs() {
        let root = std::env::temp_dir().join(format!("ngnomes-policy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(
            root.join("SECURITY.md"),
            "# Security policy\n\nReport security problems by mail.\n\n## Not vulnerabilities\n\nA crash that needs a debug build is a bug, not a vulnerability. Small memory leaks are not considered security problems.\n\n## Thanks\n\nWe thank everyone who has helped.\n",
        )
        .unwrap();
        std::fs::write(root.join("docs/install.md"), "# Installing\n\nSecurity updates are not a vulnerability of the installer, which leaks nothing and never crashes.\n").unwrap();
        let p = load(&root);
        assert_eq!(p.files, vec!["SECURITY.md".to_string()], "a document is the policy by its name, not by its words");
        assert_eq!(p.paragraphs.len(), 1, "{:?}", p.paragraphs);
        assert!(p.paragraphs[0].text.starts_with("## Not vulnerabilities\n\nA crash that needs a debug build"), "{:?}", p.paragraphs[0]);
        assert!(p.brief().contains("--- SECURITY.md\n## Not vulnerabilities"));

        // A long policy: what says where the line runs is kept before how reports are handled,
        // and a paragraph under a heading that announces exclusions is one whatever its words.
        let process: String = (0..40).map(|i| format!("## Step {i}\n\nThe security team handles a reported vulnerability in step {i} of the process, privately, and informs the reporter of the severity.\n\n")).collect();
        std::fs::write(root.join("docs/VULN-POLICY.md"), format!("# Policy\n\n{process}## Not security issues\n\n### Busy loops\n\nA transfer that spins is annoying and nothing more.\n\n### Small leaks\n\nA few bytes lost per run are a bug.\n\n## Credits\n\nThanks to all.\n")).unwrap();
        let long = load(&root);
        assert_eq!(long.files, vec!["SECURITY.md".to_string(), "docs/VULN-POLICY.md".to_string()]);
        let texts: Vec<&str> = long.paragraphs.iter().map(|p| p.text.as_str()).collect();
        assert!(texts.contains(&"### Busy loops\n\nA transfer that spins is annoying and nothing more.") && texts.contains(&"### Small leaks\n\nA few bytes lost per run are a bug."), "{texts:?}");
        assert!(!texts.iter().any(|t| t.contains("Thanks to all")));
        assert!(long.paragraphs.iter().map(|p| p.text.chars().count()).sum::<usize>() <= MAX_CHARS);
        assert!(long.problems(&root, &[ContractQuote { file: "docs/VULN-POLICY.md".into(), quote: "A transfer that spins is annoying and nothing more.".into() }]).is_empty());
        std::fs::remove_file(root.join("docs/VULN-POLICY.md")).unwrap();

        let quote = |file: &str, quote: &str| vec![ContractQuote { file: file.into(), quote: quote.into() }];
        assert!(p.problems(&root, &quote("SECURITY.md", "Small memory leaks are not considered security problems.")).is_empty());
        assert!(p.problems(&root, &quote("SECURITY.md", "Leaks of any size are never security problems."))[0].contains("does not occur in `SECURITY.md`"));
        assert!(p.problems(&root, &quote("docs/install.md", "Security updates are not a vulnerability of the installer"))[0].contains("is not the project's security policy (its policy is in SECURITY.md)"));

        // A tree without one has none, and nothing can be quoted as it.
        std::fs::remove_file(root.join("SECURITY.md")).unwrap();
        let none = load(&root);
        assert!(none.is_empty() && none.brief().is_empty());
        assert!(none.problems(&root, &quote("docs/install.md", "Security updates are not a vulnerability of the installer"))[0].contains("this tree has none"));
        std::fs::remove_dir_all(&root).ok();
    }
}
