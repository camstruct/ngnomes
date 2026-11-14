//! The rule ledger: hunting from what the code is supposed to do.
//!
//! Every other hunter starts from a function and asks what could go wrong
//! in it. That finds code that looks wrong. It does not find code that
//! looks right and does something its project, or the specification the
//! project implements, says it must not: there is nothing in the function
//! to measure it against. The ledger supplies the measure.
//!
//! 1. **Documents** are chosen by code: the tree's documentation, ranked
//!    by how much normative language it holds about the identifiers of
//!    the scanned code, and (with `guidelines.fetch_external`) the
//!    specifications the tree's own files link to, fetched through the
//!    allow-listed fetcher.
//! 2. **Rules** are extracted by the model from the most relevant
//!    passages, each with the verbatim passage that states it; a rule
//!    whose quote is not in its passage is dropped.
//! 3. **Sites** are chosen by code: the hunted functions whose text is
//!    about what a rule is about.
//! 4. Each such function is **checked** against its rules by the model
//!    (in `generate`), and what it reports is a suspicious point like any
//!    other, carrying the rule, for the verifier.
//!
//! Nothing here knows a project or a protocol: which documents matter,
//! which passages and which functions is worked out from the tree that is
//! scanned.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ngnomes_agent::fetch::{parse, Fetcher};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{FunctionRecord, ProjectRule};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::graph::Graph;
use crate::prompts::RULES_EXTRACT_SYSTEM;

/// Characters of a document sent to the model at once.
const CHUNK_CHARS: usize = 10_000;
/// Passages taken from one document of the tree, and from one
/// specification (which is longer and denser).
const CHUNKS_PER_DOCUMENT: usize = 2;
const CHUNKS_PER_SPECIFICATION: usize = 8;
const MAX_SPECIFICATIONS: usize = 4;
const MAX_DOCUMENT_BYTES: u64 = 400_000;
const MAX_FILES_WALKED: usize = 20_000;
const RULES_PER_CHUNK: usize = 8;
const MIN_QUOTE_CHARS: usize = 20;
/// Functions one rule is checked in, and rules one function is checked against.
const SITES_PER_RULE: usize = 3;
const RULES_PER_FUNCTION: usize = 6;

/// Words that mark a sentence as a requirement, in documentation and in
/// specifications alike.
const NORMATIVE: &[&str] = &["must", "shall", "should", "never", "always", "only", "required", "requires", "not allowed", "refuse", "reject", "ignore", "fail", "error", "guarantee", "ensure"];
const DOCUMENT_EXTENSIONS: &[&str] = &["md", "markdown", "txt", "rst", "adoc", "asciidoc", "html", "htm", "texi", "pod", "dox", "1", "3", "5", "7", "8"];
const SKIPPED_DIRS: &[&str] = &[".git", ".ngnomes", "node_modules", "build", "target", "third_party", "vendor"];

#[derive(Debug, Default)]
pub struct Ledger {
    pub rules: Vec<ProjectRule>,
    /// Function id → indices into `rules` it is checked against.
    pub sites: HashMap<Uuid, Vec<usize>>,
    pub note: String,
    pub calls: u32,
}

impl Ledger {
    fn off(note: impl Into<String>) -> Self {
        Self { note: note.into(), ..Default::default() }
    }

    /// The rules `function` is checked against, rendered for the prompt.
    pub fn brief(&self, function: Uuid) -> Option<String> {
        let idx = self.sites.get(&function)?;
        let mut out = String::from("=== rules this code is held to (each quoted from the project's documents or from a specification they link to) ===\n");
        for &i in idx {
            let r = &self.rules[i];
            out.push_str(&format!("\n--- rule {} ({}{})\nrequires: {}\npassage: \"{}\"\n", r.id, r.source, if r.external { ", outside the tree" } else { "" }, r.rule, squeeze(&r.quote)));
        }
        Some(out)
    }

    pub fn rule(&self, id: &str) -> Option<&ProjectRule> {
        let id = id.trim();
        self.rules.iter().find(|r| !id.is_empty() && r.id == id)
    }
}

fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Lower-case words of an identifier or a phrase: `parse_cookieHeader` →
/// `parse`, `cookie`, `header`.
pub fn words(text: &str) -> Vec<String> {
    let mut spaced = String::new();
    let mut prev_lower = false;
    for c in text.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            spaced.push(' ');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        spaced.push(c.to_ascii_lowercase());
    }
    spaced
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 3)
        // A plural is the same word.
        .map(|w| if w.len() > 4 && w.ends_with('s') && !w.ends_with("ss") { w[..w.len() - 1].to_string() } else { w.to_string() })
        .collect()
}

/// Words too common in code and prose to say what something is about.
fn common(word: &str) -> bool {
    matches!(
        word,
        "the" | "and" | "for" | "with" | "that" | "this" | "from" | "into" | "not" | "are" | "was" | "has" | "have" | "will" | "can" | "may" | "any" | "all" | "its" | "get" | "set" | "new" | "init" | "free" | "data" | "len" | "size" | "buf" | "str" | "ptr" | "int" | "char" | "void" | "static" | "struct" | "const" | "return" | "null" | "true" | "false" | "value" | "name" | "type" | "list" | "node" | "item" | "next" | "prev" | "func" | "function" | "file" | "line" | "error" | "result" | "check" | "test" | "tmp" | "ctx" | "arg" | "args" | "out" | "end" | "add" | "use" | "used" | "does" | "when" | "then" | "must" | "shall" | "should" | "only" | "never" | "always"
    )
}

/// What the scanned code is about: the words its functions are named
/// with, weighted by nothing but their presence. This is the project's
/// own vocabulary, read from the project.
pub fn code_terms<'a>(functions: impl IntoIterator<Item = &'a FunctionRecord>) -> BTreeSet<String> {
    functions.into_iter().flat_map(|f| words(&f.name)).filter(|w| !common(w)).collect()
}

fn normative(text_lower: &str) -> usize {
    NORMATIVE.iter().map(|w| text_lower.matches(w).count()).sum()
}

/// How much a passage says, in the language of requirements, about what
/// the code is about.
pub fn relevance(text: &str, terms: &BTreeSet<String>) -> usize {
    let lower = text.to_ascii_lowercase();
    let about: BTreeSet<String> = words(&lower).into_iter().filter(|w| terms.contains(w)).collect();
    about.len() * normative(&lower)
}

/// A document cut into passages at blank lines.
pub fn chunks(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for para in text.split("\n\n") {
        if !cur.is_empty() && cur.len() + para.len() > CHUNK_CHARS {
            out.push(std::mem::take(&mut cur));
        }
        if para.len() > CHUNK_CHARS {
            // One paragraph larger than a passage: cut it on lines.
            for line in para.lines() {
                if !cur.is_empty() && cur.len() + line.len() > CHUNK_CHARS {
                    out.push(std::mem::take(&mut cur));
                }
                cur.push_str(line);
                cur.push('\n');
            }
        } else {
            cur.push_str(para);
            cur.push_str("\n\n");
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// The `n` passages of a document that matter most to the scanned code,
/// in document order.
pub fn best_chunks(text: &str, terms: &BTreeSet<String>, n: usize) -> Vec<String> {
    let all = chunks(text);
    let mut ranked: Vec<(usize, usize)> = all.iter().enumerate().map(|(i, c)| (relevance(c, terms), i)).filter(|(score, _)| *score > 0).collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut keep: Vec<usize> = ranked.into_iter().take(n).map(|(_, i)| i).collect();
    keep.sort();
    keep.into_iter().map(|i| all[i].clone()).collect()
}

/// Documentation files of the tree, relative paths.
pub fn documents(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let mut walked = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            walked += 1;
            if walked > MAX_FILES_WALKED {
                return out;
            }
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() {
                if !name.starts_with('.') && !SKIPPED_DIRS.contains(&name.as_str()) {
                    stack.push(path);
                }
            } else if kind.is_file() {
                let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
                let small = e.metadata().map(|m| m.len() <= MAX_DOCUMENT_BYTES).unwrap_or(false);
                if small && DOCUMENT_EXTENSIONS.contains(&ext.as_str()) {
                    if let Ok(rel) = path.strip_prefix(root) {
                        out.push(rel.to_path_buf());
                    }
                }
            }
        }
    }
    out
}

/// URLs in `text` that point at a published specification: a document
/// numbered in a standards series, recognised by its address (`rfc` and
/// a number in the path), whatever the specification is about.
pub fn specification_urls(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, _) in text.match_indices("https://") {
        let url: String = text[at..].chars().take_while(|c| !c.is_whitespace() && !matches!(c, ')' | ']' | '>' | '"' | '\'' | '<' | ',' | ';')).collect();
        let url = url.trim_end_matches(['.', ':']).to_string();
        let lower = url.to_ascii_lowercase();
        let numbered = lower.match_indices("rfc").any(|(i, _)| lower[i + 3..].trim_start_matches(['-', '_', '/']).chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false));
        if numbered && !out.contains(&url) {
            out.push(url);
        }
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub rule: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub quote: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    pub subjects: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct RulesJson {
    rules: Vec<RuleJson>,
}

/// The model's rules for one passage, kept only where the passage bears
/// them out: the quote must be in the passage.
pub fn accept(source: &str, external: bool, passage: &str, answer: &[RuleJson]) -> Vec<ProjectRule> {
    let hay = squeeze(passage);
    answer
        .iter()
        .take(RULES_PER_CHUNK)
        .filter_map(|r| {
            let quote = squeeze(&r.quote);
            if quote.chars().count() < MIN_QUOTE_CHARS || r.rule.trim().is_empty() || !hay.contains(&quote) {
                return None;
            }
            let subjects: Vec<String> = r.subjects.iter().flat_map(|s| words(s)).filter(|w| !common(w)).collect::<BTreeSet<_>>().into_iter().collect();
            let id = ngnomes_context::sources::sha256_hex(format!("{source}\n{quote}").as_bytes())[..10].to_string();
            Some(ProjectRule { id, source: source.to_string(), external, quote, rule: ngnomes_context::sources::cap(r.rule.trim(), 400), subjects })
        })
        .collect()
}

/// Which hunted functions each rule is checked in: the functions named
/// for what the rule is about, or, where none is, those whose text
/// mentions the most of it. A rule about nothing the code mentions is
/// placed nowhere.
pub fn plan(rules: &[ProjectRule], graph: &Graph, sources: &SourceCache, hunted: &[Uuid], max_checks: usize) -> HashMap<Uuid, Vec<usize>> {
    let functions: Vec<(&FunctionRecord, BTreeSet<String>, BTreeSet<String>)> = hunted
        .iter()
        .filter_map(|id| graph.get(*id))
        .map(|f| {
            let name: BTreeSet<String> = words(&f.name).into_iter().collect();
            let body: BTreeSet<String> = words(&sources.function(f)).into_iter().collect();
            (f, name, body)
        })
        .collect();
    let mut by_function: HashMap<Uuid, Vec<(usize, usize)>> = HashMap::new();
    for (i, r) in rules.iter().enumerate() {
        if r.subjects.is_empty() {
            continue;
        }
        // A function named for what the rule is about is where the rule
        // lives; its callers mention the same words only by calling it.
        // Bodies decide only when no function is so named, and one word
        // in passing is not what a function is about.
        let named = functions.iter().any(|(_, name, _)| r.subjects.iter().any(|s| name.contains(s)));
        let mut scored: Vec<(usize, u32, &FunctionRecord)> = functions
            .iter()
            .filter_map(|(f, name, body)| {
                let in_name = r.subjects.iter().filter(|s| name.contains(*s)).count();
                let in_body = r.subjects.iter().filter(|s| body.contains(*s)).count();
                let site = if named { in_name > 0 } else { in_body >= 2 };
                site.then_some((in_name * 2 + in_body, f.call_depth.unwrap_or(u32::MAX), *f))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.name.cmp(&b.2.name)));
        for (score, _, f) in scored.into_iter().take(SITES_PER_RULE) {
            by_function.entry(f.id).or_default().push((score, i));
        }
    }
    // The functions with the strongest claim first, within the budget.
    let mut order: Vec<(usize, Uuid)> = by_function.iter().map(|(id, rs)| (rs.iter().map(|(s, _)| *s).max().unwrap_or(0), *id)).collect();
    order.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    order
        .into_iter()
        .take(max_checks)
        .map(|(_, id)| {
            let mut rs = by_function.remove(&id).unwrap_or_default();
            rs.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            (id, rs.into_iter().take(RULES_PER_FUNCTION).map(|(_, i)| i).collect())
        })
        .collect()
}

fn cache_path(ctx: &LayerContext, key: &str) -> PathBuf {
    ctx.config.data_dir_for(&ctx.scope.root).join("cache").join("rules").join(format!("{key}.json"))
}

/// One passage to read: where it is from and its text.
struct Passage {
    source: String,
    external: bool,
    text: String,
}

/// Collect the rules: documents of the tree, then the specifications
/// they link to when fetching is allowed.
pub async fn collect(ctx: &LayerContext, graph: &Graph, hunted: &[Uuid], fetcher: &Arc<dyn Fetcher>) -> Result<Ledger> {
    let cfg = &ctx.config.discovery;
    let root = ctx.scope.root.clone();
    let terms = code_terms(hunted.iter().filter_map(|id| graph.get(*id)));
    if terms.is_empty() {
        return Ok(Ledger::off("rules: nothing hunted to hold to a rule"));
    }

    // Documents of the tree, the ones that say most about this code first.
    let mut docs: Vec<(usize, PathBuf, String)> = documents(&root)
        .into_iter()
        .filter_map(|rel| {
            let text = std::fs::read_to_string(root.join(&rel)).ok()?;
            let score = relevance(&text, &terms);
            (score > 0).then_some((score, rel, text))
        })
        .collect();
    docs.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let listed = docs.len();
    docs.truncate(cfg.rules_max_documents);

    let mut passages: Vec<Passage> = Vec::new();
    for (_, rel, text) in &docs {
        for chunk in best_chunks(text, &terms, CHUNKS_PER_DOCUMENT) {
            passages.push(Passage { source: rel.to_string_lossy().into_owned(), external: false, text: chunk });
        }
    }

    // Specifications: the ones the chosen documents and the scanned
    // sources link to, and the operator's; fetched by code, never by a
    // container, and only when the operator allowed pages outside the tree.
    let mut fetched = 0usize;
    let mut refused = 0usize;
    if ctx.config.guidelines.fetch_external {
        let mut urls: Vec<String> = cfg.rule_urls.clone();
        let mut mentioned: HashMap<String, usize> = HashMap::new();
        let in_scope: BTreeSet<&PathBuf> = hunted.iter().filter_map(|id| graph.get(*id)).map(|f| &f.file).collect();
        let texts = docs.iter().map(|(_, _, t)| t.clone()).chain(in_scope.iter().filter_map(|f| std::fs::read_to_string(root.join(f)).ok()));
        for text in texts {
            for u in specification_urls(&text) {
                *mentioned.entry(u).or_insert(0) += 1;
            }
        }
        let mut by_mentions: Vec<(usize, String)> = mentioned.into_iter().map(|(u, n)| (n, u)).collect();
        by_mentions.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        urls.extend(by_mentions.into_iter().map(|(_, u)| u));
        urls.dedup();
        for raw in urls.into_iter().take(MAX_SPECIFICATIONS) {
            let page = match parse(&raw) {
                Ok(url) => fetcher.fetch(&url).await,
                Err(e) => Err(e),
            };
            match page {
                Ok(page) => {
                    fetched += 1;
                    let _ = ctx.store.put_artifact(ctx.scan, "specification", "discovery/rules", page.text.as_bytes());
                    for chunk in best_chunks(&page.text, &terms, CHUNKS_PER_SPECIFICATION) {
                        passages.push(Passage { source: raw.clone(), external: true, text: chunk });
                    }
                }
                Err(_) => refused += 1,
            }
        }
    }

    // The passages that say most first, within the budget.
    let mut ranked: Vec<(usize, Passage)> = passages.into_iter().map(|p| (relevance(&p.text, &terms), p)).collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0));
    ranked.truncate(cfg.rules_max_chunks);

    let pool = ctx.pool("rules");
    let ctx2 = ctx.clone();
    let results = pool
        .run_all(ranked, move |(_, p)| {
            let ctx = ctx2.clone();
            async move {
                let key = ngnomes_context::sources::sha256_hex(format!("{}\n{}", p.source, p.text).as_bytes());
                let path = cache_path(&ctx, &key);
                if let Some(answer) = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Vec<RuleJson>>(&b).ok()) {
                    return Ok((accept(&p.source, p.external, &p.text, &answer), false));
                }
                let user = format!("Passage of `{}`:\n\n{}", p.source, p.text);
                let req = ChatRequest::new(vec![ChatMessage::system(RULES_EXTRACT_SYSTEM), ChatMessage::user(user)]).expect_json();
                let resp = ctx.complete_tier(Tier::Main, req).await?;
                let answer: RulesJson = resp.json().unwrap_or_default();
                if let Some(dir) = path.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                if let Ok(bytes) = serde_json::to_vec(&answer.rules) {
                    let _ = std::fs::write(path, bytes);
                }
                Ok((accept(&p.source, p.external, &p.text, &answer.rules), true))
            }
        })
        .await;
    let mut out = Ledger::default();
    let mut seen = BTreeSet::new();
    let mut model_off = None;
    for r in results {
        match r {
            Ok((rules, called)) => {
                out.calls += called as u32;
                for rule in rules {
                    if seen.insert(rule.id.clone()) {
                        out.rules.push(rule);
                    }
                }
            }
            Err(e) => match crate::model_gate(&e) {
                Some(reason) => model_off = Some(reason),
                None if matches!(e, ngnomes_core::error::Error::Cancelled) => {}
                None => return Err(e),
            },
        }
    }
    out.note = format!(
        "rules: {} of {listed} document(s) read{}, {} rule(s)",
        docs.len(),
        if ctx.config.guidelines.fetch_external { format!(", {fetched} specification(s) fetched{}", if refused > 0 { format!(" ({refused} could not be)") } else { String::new() }) } else { String::new() },
        out.rules.len()
    );
    if let Some(reason) = model_off {
        out.note.push_str(&format!(" (model stopped: {reason})"));
    }
    Ok(out)
}

/// The ledger for this scan and the functions each rule is checked in.
/// Stored rules (a resumed scan) are reused as they are.
pub async fn prepare(ctx: &LayerContext, graph: &Graph, sources: &SourceCache, hunted: &[Uuid], fetcher: &Arc<dyn Fetcher>) -> Result<Ledger> {
    let cfg = &ctx.config.discovery;
    if !cfg.rules || !cfg.logic || cfg.rules_max_chunks == 0 {
        return Ok(Ledger::off("rules: off"));
    }
    let stored = ctx.store.project_rules(ctx.scan)?;
    let mut ledger = if !stored.is_empty() {
        Ledger { note: format!("rules: {} stored rule(s)", stored.len()), rules: stored, ..Default::default() }
    } else {
        let collected = collect(ctx, graph, hunted, fetcher).await?;
        if !collected.rules.is_empty() {
            ctx.store.put_project_rules(ctx.scan, collected.rules.clone())?;
        }
        collected
    };
    ledger.sites = plan(&ledger.rules, graph, sources, hunted, cfg.rules_max_checks);
    if !ledger.rules.is_empty() {
        let placed: BTreeSet<usize> = ledger.sites.values().flatten().copied().collect();
        ledger.note.push_str(&format!(", {} placed in {} function(s), {} about nothing the hunted code mentions", placed.len(), ledger.sites.len(), ledger.rules.len() - placed.len()));
    }
    Ok(ledger)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_and_prose_share_words() {
        assert_eq!(words("parse_cookieHeader"), vec!["parse", "cookie", "header"]);
        assert_eq!(words("TLS session-resumption MUST fail; tickets, a class"), vec!["tls", "session", "resumption", "must", "fail", "ticket", "class"]);
        assert!(common("data") && !common("resumption"));
    }

    #[test]
    fn passages_are_ranked_by_what_they_require_of_this_code() {
        let terms: BTreeSet<String> = ["session", "resume", "ticket"].into_iter().map(String::from).collect();
        let history = "The library was first released long ago. It has many users.";
        let about = "A session ticket is stored after the handshake. Tickets have a lifetime.";
        let rule = "A session MUST NOT be resumed with a ticket that has expired; the client must reject it.";
        assert_eq!(relevance(history, &terms), 0);
        assert_eq!(relevance(about, &terms), 0, "about the code, but requires nothing");
        assert!(relevance(rule, &terms) > 0);
        let doc = format!("{history}\n\n{}\n\n{rule}\n\n{about}", "x".repeat(CHUNK_CHARS));
        let best = best_chunks(&doc, &terms, 1);
        assert_eq!(best.len(), 1);
        assert!(best[0].contains("MUST NOT be resumed"));
        assert!(chunks(&doc).iter().all(|c| c.len() <= CHUNK_CHARS + 200));
    }

    #[test]
    fn a_specification_is_known_by_its_address() {
        let text = "See [the spec](https://datatracker.ietf.org/doc/html/rfc9999) and https://www.rfc-editor.org/rfc/rfc1234.txt. Also https://example.org/blog/rfcs-are-fun and https://example.org/traffic/ and http://www.rfc-editor.org/rfc/rfc1.txt";
        assert_eq!(specification_urls(text), vec!["https://datatracker.ietf.org/doc/html/rfc9999", "https://www.rfc-editor.org/rfc/rfc1234.txt"]);
    }

    #[test]
    fn a_rule_stands_only_with_its_passage() {
        let passage = "Tickets have a lifetime.\nA session MUST NOT be resumed with a ticket\n   that has expired.";
        let answer = vec![
            RuleJson { rule: "An expired ticket is never used to resume.".into(), quote: "A session MUST NOT be resumed with a ticket that has expired.".into(), subjects: vec!["session ticket".into(), "resume".into(), "the".into()] },
            RuleJson { rule: "Invented.".into(), quote: "Tickets MUST be encrypted with a fresh key every hour.".into(), subjects: vec!["ticket".into()] },
            RuleJson { rule: "Too short to be a rule.".into(), quote: "a lifetime".into(), subjects: vec![] },
        ];
        let rules = accept("docs/sessions.md", false, passage, &answer);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].subjects, vec!["resume", "session", "ticket"]);
        assert_eq!(rules[0].quote, "A session MUST NOT be resumed with a ticket that has expired.");
        assert_eq!(rules[0].id.len(), 10);
        assert_eq!(accept("docs/sessions.md", false, passage, &answer)[0].id, rules[0].id, "the id is the rule's, not the run's");
    }
}
