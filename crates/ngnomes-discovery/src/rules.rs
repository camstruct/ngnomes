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
/// Rules one function is checked against, in one call.
const RULES_PER_FUNCTION: usize = 18;
/// Characters of a rule's passage shown in a check.
const MAX_PASSAGE_SHOWN: usize = 700;
/// Whole passages shown with a function's rules, and the words a
/// passage must share with the function to be one of them.
const PASSAGES_PER_FUNCTION: usize = 2;
const MIN_SHARED_WITH_PASSAGE: usize = 3;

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
    /// The passages the rules were read from, verbatim.
    pub passages: Vec<Passage>,
    /// Function id → indices into `passages` shown with its rules.
    pub passage_sites: HashMap<Uuid, Vec<usize>>,
    /// Rules a check quoted straight from a passage; they join the
    /// scan's ledger when generation ends.
    pub quoted: std::sync::Mutex<Vec<ProjectRule>>,
    pub note: String,
    pub calls: u32,
}

impl Ledger {
    fn off(note: impl Into<String>) -> Self {
        Self { note: note.into(), ..Default::default() }
    }

    /// The rules `function` is checked against and the passages nearest
    /// to it, rendered for the prompt.
    pub fn brief(&self, function: Uuid) -> Option<String> {
        self.brief_with(function, &[])
    }

    /// The rules `function` is held to where it is shown with the rules
    /// `first` (indices into `rules`) ahead of its own: those of a caller
    /// that, by its name, this function enforces. No more than a function
    /// is checked against.
    pub fn held_to(&self, function: Uuid, first: &[usize]) -> Vec<usize> {
        let own = self.sites.get(&function).map(Vec::as_slice).unwrap_or_default();
        let mut rules: Vec<usize> = Vec::new();
        for &i in first.iter().chain(own) {
            if i < self.rules.len() && !rules.contains(&i) {
                rules.push(i);
            }
        }
        rules.truncate(RULES_PER_FUNCTION);
        rules
    }

    /// `brief` with the rules `first` ahead of the function's own
    /// (`held_to`), and the passages they were read from ahead of its own
    /// passages, no more of them than a function is shown of its own.
    pub fn brief_with(&self, function: Uuid, first: &[usize]) -> Option<String> {
        let rules = self.held_to(function, first);
        let mut passages: Vec<usize> = Vec::new();
        for i in first.iter().filter_map(|&r| self.home(r)).chain(self.passage_sites.get(&function).into_iter().flatten().copied()) {
            if !passages.contains(&i) {
                passages.push(i);
            }
        }
        passages.truncate(PASSAGES_PER_FUNCTION);
        if rules.is_empty() && passages.is_empty() {
            return None;
        }
        let mut out = String::new();
        if !rules.is_empty() {
            out.push_str("=== rules this code is held to (each quoted from the project's documents or from a specification they link to) ===\n");
            for &i in &rules {
                let r = &self.rules[i];
                out.push_str(&format!("\n--- rule {} ({}{})\nrequires: {}\npassage: \"{}\"\n", r.id, r.source, if r.external { ", outside the tree" } else { "" }, r.rule, ngnomes_context::sources::cap(&squeeze(&r.quote), MAX_PASSAGE_SHOWN)));
            }
        }
        // A rule is one sentence distilled from a passage; what the
        // distillation left out is still in the passage.
        for &i in &passages {
            let p = &self.passages[i];
            out.push_str(&format!("\n=== passage of {}{}, verbatim ===\n{}\n", p.source, if p.external { " (outside the tree)" } else { "" }, p.text.trim()));
        }
        Some(out)
    }

    /// The passage rule `i` was read from: the one of its source that
    /// holds its quote, as `passages_of_rules` finds it.
    fn home(&self, i: usize) -> Option<usize> {
        let r = self.rules.get(i)?;
        let quote = squeeze(&r.quote);
        self.passages.iter().position(|p| p.source == r.source && squeeze(&p.text).contains(&quote))
    }

    /// A point that quotes one of `function`'s passages: the quote, if
    /// it is in the passage, becomes a rule of the ledger.
    pub fn quote(&self, function: Uuid, quote: &str, requires: &str) -> Option<ProjectRule> {
        let quote = squeeze(quote);
        if quote.chars().count() < MIN_QUOTE_CHARS {
            return None;
        }
        let p = self.passage_sites.get(&function)?.iter().map(|&i| &self.passages[i]).find(|p| squeeze(&p.text).contains(&quote))?;
        let id = ngnomes_context::sources::sha256_hex(format!("{}\n{quote}", p.source).as_bytes())[..10].to_string();
        let rule = ProjectRule { id, source: p.source.clone(), external: p.external, quote, rule: ngnomes_context::sources::cap(requires.trim(), 400), subjects: vec![] };
        let mut quoted = self.quoted.lock().unwrap();
        if !quoted.iter().any(|r| r.id == rule.id) {
            quoted.push(rule.clone());
        }
        Some(rule)
    }

    /// The same for an investigation, which is not shown a fixed set of
    /// passages but searches the ledger: a quote found in any passage
    /// read from `source` becomes a rule. Without this, a sentence of a
    /// specification that no extracted rule happens to cover could only
    /// be named, never quoted, and a decision held to it never confirmed.
    pub fn quote_from(&self, source: &str, quote: &str, requires: &str) -> Option<ProjectRule> {
        let quote = squeeze(quote);
        if quote.chars().count() < MIN_QUOTE_CHARS {
            return None;
        }
        let source = source.trim().trim_end_matches('/');
        let p = self.passages.iter().find(|p| p.source.trim_end_matches('/') == source && squeeze(&p.text).contains(&quote))?;
        let id = ngnomes_context::sources::sha256_hex(format!("{}\n{quote}", p.source).as_bytes())[..10].to_string();
        let rule = ProjectRule { id, source: p.source.clone(), external: p.external, quote, rule: ngnomes_context::sources::cap(requires.trim(), 400), subjects: vec![] };
        let mut quoted = self.quoted.lock().unwrap();
        if !quoted.iter().any(|r| r.id == rule.id) {
            quoted.push(rule.clone());
        }
        Some(rule)
    }

    /// Put the rules quoted so far into the scan's stored ledger, where
    /// the verifier reads them. Called as soon as what quoted them is
    /// stored, not when a phase ends: a phase that is cancelled or killed
    /// would otherwise keep its findings and lose the rules they stand on.
    pub fn join_quoted(&self, ctx: &LayerContext) -> Result<()> {
        let quoted = std::mem::take(&mut *self.quoted.lock().unwrap());
        if quoted.is_empty() {
            return Ok(());
        }
        let mut all = ctx.store.project_rules(ctx.scan)?;
        for r in quoted {
            if !all.iter().any(|x| x.id == r.id) {
                all.push(r);
            }
        }
        ctx.store.put_project_rules(ctx.scan, all)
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

/// What each of the code's words is worth for telling documents apart:
/// a word most documents use says nothing about which of them is about
/// this code, a word few use says a lot (inverse document frequency,
/// over the tree's own documents).
pub type Weights = std::collections::BTreeMap<String, usize>;

pub fn weigh<'a>(terms: &BTreeSet<String>, documents: impl IntoIterator<Item = &'a str>) -> Weights {
    let mut df: HashMap<&String, usize> = HashMap::new();
    let mut n = 0usize;
    for text in documents {
        n += 1;
        let present: BTreeSet<String> = words(text).into_iter().collect();
        for t in terms.iter().filter(|t| present.contains(*t)) {
            *df.entry(t).or_insert(0) += 1;
        }
    }
    terms.iter().map(|t| (t.clone(), 10 + (100.0 * ((n as f64 + 1.0) / (*df.get(t).unwrap_or(&0) as f64 + 1.0)).ln()) as usize)).collect()
}

/// How much a passage says, in the language of requirements, about what
/// the code is about: the weight of the code's words it uses, times how
/// densely it states requirements.
pub fn relevance(text: &str, weights: &Weights) -> usize {
    let lower = text.to_ascii_lowercase();
    let about: BTreeSet<String> = words(&lower).into_iter().filter(|w| weights.contains_key(w)).collect();
    let weight: usize = about.iter().map(|w| weights[w]).sum();
    weight * (normative(&lower) * 10_000 / lower.len().max(500))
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

/// Share of the ledger's rules that may use a word by which a rule names
/// a function.
pub const NAMING_IN_RULES: f64 = 0.05;
/// Share of the tree's function names that may carry such a word (at
/// least one name always may): a library prefix, or a verb such as
/// parse or cleanup, is in many names and names none of them. The value
/// was chosen by reading one tuned-on project's word list, and as a share
/// it lets more words through the larger a tree is; it must be replaced,
/// by a test that does not grow with the tree and follows from the class,
/// before `discovery.callee_targets` is switched on.
pub const NAMING_IN_NAMES: f64 = 0.005;
/// Words a named function's body must share with the rule, as `plan`
/// asks of a function whose name shares nothing with a rule.
pub const NAMING_BODY_WORDS: usize = 3;

/// The tests by which a rule names a function (`CalleeNaming`): how few
/// rules may use the word, how few of the tree's names may carry it, and
/// how many words the function's body must share with the rule.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Floors {
    pub in_rules: f64,
    pub in_names: f64,
    pub body_words: usize,
}

impl Floors {
    /// The tests an investigation's callee must pass to be asked about
    /// (`hunt::at_callees`). Other values are for measuring these.
    pub const STRICT: Floors = Floors { in_rules: NAMING_IN_RULES, in_names: NAMING_IN_NAMES, body_words: NAMING_BODY_WORDS };
}

/// Which function a rule is enforced in, as far as the names say it.
///
/// `plan` checks a rule in every function that shares enough words with
/// it, and for a decision that is the function and much of what it
/// calls. A function named after what a rule is about says more: by its
/// name it is where the rule is enforced. That reading is only as good
/// as the word. One that many of the ledger's rules use (the protocol's
/// own name) or that many of the tree's functions carry (a library
/// prefix, a common verb) names nothing in particular, and one that two
/// of the functions in question carry does not say which of them. So a
/// rule names a function by a word that few rules use and few names
/// carry, that no other function in question carries, and only where
/// the function's text (its signature too, as `plan` counts it) shares
/// words with the rule: a name that matches by accident heads a body
/// about something else.
#[derive(Debug)]
pub struct CalleeNaming {
    of_rule: Vec<BTreeSet<String>>,
    in_rules: HashMap<String, usize>,
    in_names: HashMap<String, usize>,
    names: usize,
    floors: Floors,
}

/// A function an investigation can read: the one it starts from, or
/// one that function calls.
#[derive(Debug, Clone, Copy)]
pub struct Readable<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub body: &'a str,
}

/// A rule (an index into the ledger's rules) and a function it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enforced {
    pub rule: usize,
    pub function: Uuid,
    pub words: Vec<String>,
}

/// The words of a rule that can say what it is about.
fn words_of_rule(r: &ProjectRule) -> BTreeSet<String> {
    words(&format!("{} {} {}", r.rule, r.quote, r.subjects.join(" "))).into_iter().filter(|w| !common(w)).collect()
}

fn words_of_name(name: &str) -> BTreeSet<String> {
    words(name).into_iter().filter(|w| !common(w)).collect()
}

impl CalleeNaming {
    /// The ledger's rules, and the name of every function of the tree.
    pub fn new<'a>(rules: &[ProjectRule], names: impl IntoIterator<Item = &'a str>) -> Self {
        Self::with_floors(rules, names, Floors::STRICT)
    }

    /// The same under other tests than the strict ones.
    pub fn with_floors<'a>(rules: &[ProjectRule], names: impl IntoIterator<Item = &'a str>, floors: Floors) -> Self {
        let of_rule: Vec<BTreeSet<String>> = rules.iter().map(words_of_rule).collect();
        let mut in_rules: HashMap<String, usize> = HashMap::new();
        for w in of_rule.iter().flatten() {
            *in_rules.entry(w.clone()).or_insert(0) += 1;
        }
        let (mut in_names, mut count): (HashMap<String, usize>, usize) = (HashMap::new(), 0);
        for name in names {
            count += 1;
            for w in words_of_name(name) {
                *in_names.entry(w).or_insert(0) += 1;
            }
        }
        Self { of_rule, in_rules, in_names, names: count, floors }
    }

    /// The words by which rule `rule` names a function called `name`,
    /// before the other functions in question are looked at.
    pub fn words(&self, rule: usize, name: &str) -> Vec<String> {
        let Some(of_rule) = self.of_rule.get(rule) else { return Vec::new() };
        let few_rules = self.of_rule.len() as f64 * self.floors.in_rules;
        let few_names = (self.names as f64 * self.floors.in_names).max(1.0);
        let count = |m: &HashMap<String, usize>, w: &String| m.get(w).copied().unwrap_or(0) as f64;
        words_of_name(name).into_iter().filter(|w| of_rule.contains(w) && count(&self.in_rules, w) <= few_rules && count(&self.in_names, w) <= few_names).collect()
    }

    /// How many of the ledger's rules use `word`, and how many of the
    /// tree's function names carry it.
    pub fn rarity(&self, word: &str) -> (usize, usize) {
        (self.in_rules.get(word).copied().unwrap_or(0), self.in_names.get(word).copied().unwrap_or(0))
    }

    /// The words the rule and a body share, as the body test counts them.
    pub fn shared_with_body(&self, rule: usize, body: &str) -> usize {
        let body: BTreeSet<String> = words(body).into_iter().filter(|w| !common(w)).collect();
        self.of_rule.get(rule).map(|ws| ws.intersection(&body).count()).unwrap_or(0)
    }

    /// Of `readable`, the functions each of `rules` names: by a word of
    /// `words` that no other name of `readable` carries, with a body that
    /// shares at least `floors.body_words` words with the rule.
    pub fn enforced_in(&self, rules: &[usize], readable: &[Readable]) -> Vec<Enforced> {
        let mut carried: HashMap<String, usize> = HashMap::new();
        for f in readable {
            for w in words_of_name(f.name) {
                *carried.entry(w).or_insert(0) += 1;
            }
        }
        let mut out = Vec::new();
        for &rule in rules {
            for f in readable {
                let words_named: Vec<String> = self.words(rule, f.name).into_iter().filter(|w| carried.get(w) == Some(&1)).collect();
                if words_named.is_empty() {
                    continue;
                }
                if self.shared_with_body(rule, f.body) >= self.floors.body_words {
                    out.push(Enforced { rule, function: f.id, words: words_named });
                }
            }
        }
        out
    }
}

/// The `n` passages of a document that matter most to the scanned code,
/// in document order.
pub fn best_chunks(text: &str, terms: &Weights, n: usize) -> Vec<String> {
    let all = chunks(text);
    let mut ranked: Vec<(usize, usize)> = all.iter().enumerate().map(|(i, c)| (relevance(c, terms), i)).filter(|(score, _)| *score > 0).collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut keep: Vec<usize> = ranked.into_iter().take(n).map(|(_, i)| i).collect();
    keep.sort();
    keep.into_iter().map(|i| all[i].clone()).collect()
}

/// Documentation files of the tree, relative paths. A build file is not
/// documentation, whatever its extension.
pub fn documents(root: &Path, build_files: &BTreeSet<PathBuf>) -> Vec<PathBuf> {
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
                    if let Ok(rel) = path.strip_prefix(root).map(Path::to_path_buf) {
                        if !build_files.contains(&rel) {
                            out.push(rel);
                        }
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

/// Which hunted functions each rule is checked in. A rule and a
/// function are matched on the words they share: the rule's sentence,
/// passage and subjects against the function's name and text, each word
/// weighted by how few rules use it (a word in every rule matches every
/// function and tells nothing), a word in the function's name counting
/// double. A function sharing fewer than three words with a rule, and
/// none in its name, is not about it. Each function keeps the rules it
/// shares most with; the functions with the strongest match are checked
/// first, within the budget.
pub fn plan(rules: &[ProjectRule], graph: &Graph, sources: &SourceCache, hunted: &[Uuid], max_checks: usize) -> HashMap<Uuid, Vec<usize>> {
    let of_rule: Vec<BTreeSet<String>> = rules.iter().map(|r| words(&format!("{} {} {}", r.rule, r.quote, r.subjects.join(" "))).into_iter().filter(|w| !common(w)).collect()).collect();
    let mut df: HashMap<&String, usize> = HashMap::new();
    for ws in &of_rule {
        for w in ws {
            *df.entry(w).or_insert(0) += 1;
        }
    }
    let weight = |w: &String| 10 + (100.0 * ((rules.len() as f64 + 1.0) / (*df.get(w).unwrap_or(&0) as f64 + 1.0)).ln()) as usize;
    let mut placed: Vec<(usize, Uuid, Vec<usize>)> = Vec::new();
    for f in hunted.iter().filter_map(|id| graph.get(*id)) {
        let name: BTreeSet<String> = words(&f.name).into_iter().filter(|w| !common(w)).collect();
        let body: BTreeSet<String> = words(&sources.function(f)).into_iter().filter(|w| !common(w)).collect();
        let mut scored: Vec<(usize, usize)> = of_rule
            .iter()
            .enumerate()
            .filter_map(|(i, ws)| {
                let in_name: Vec<&String> = ws.iter().filter(|w| name.contains(*w)).collect();
                let shared = ws.iter().filter(|w| name.contains(*w) || body.contains(*w)).count();
                if in_name.is_empty() && shared < 3 {
                    return None;
                }
                let score: usize = ws.iter().filter(|w| name.contains(*w) || body.contains(*w)).map(weight).sum::<usize>() + in_name.iter().map(|w| weight(w)).sum::<usize>();
                Some((score, i))
            })
            .collect();
        if scored.is_empty() {
            continue;
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        scored.truncate(RULES_PER_FUNCTION);
        placed.push((scored[0].0, f.id, scored.into_iter().map(|(_, i)| i).collect()));
    }
    placed.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    placed.into_iter().take(max_checks).map(|(_, id, rs)| (id, rs)).collect()
}

fn cache_path(ctx: &LayerContext, key: &str) -> PathBuf {
    ctx.config.data_dir_for(&ctx.scope.root).join("cache").join("rules").join(format!("{key}.json"))
}

/// One passage of a document: where it is from and its text.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Passage {
    pub source: String,
    pub external: bool,
    pub text: String,
}

/// Artifact kind under which a scan keeps the passages its rules were
/// read from, so a resumed scan shows the same ones.
const PASSAGE_ARTIFACT: &str = "rule-passage";

/// The passages nearest to each function, by the words they share with
/// its name and text (weighted by how few passages use each word). A
/// specification says "whitespace" where the code tests two characters:
/// a rule distilled from the passage may share no word with the code
/// that implements it, while the passage around it does.
pub fn plan_passages(passages: &[Passage], graph: &Graph, sources: &SourceCache, functions: &[Uuid]) -> HashMap<Uuid, Vec<(usize, usize)>> {
    let of_passage: Vec<BTreeSet<String>> = passages.iter().map(|p| words(&p.text).into_iter().filter(|w| !common(w)).collect()).collect();
    let mut df: HashMap<&String, usize> = HashMap::new();
    for ws in &of_passage {
        for w in ws {
            *df.entry(w).or_insert(0) += 1;
        }
    }
    let weight = |w: &String| 10 + (100.0 * ((passages.len() as f64 + 1.0) / (*df.get(w).unwrap_or(&0) as f64 + 1.0)).ln()) as usize;
    let mut out = HashMap::new();
    for f in functions.iter().filter_map(|id| graph.get(*id)) {
        let name: BTreeSet<String> = words(&f.name).into_iter().filter(|w| !common(w)).collect();
        let body: BTreeSet<String> = words(&sources.function(f)).into_iter().filter(|w| !common(w)).collect();
        let mut scored: Vec<(usize, usize)> = of_passage
            .iter()
            .enumerate()
            .filter_map(|(i, ws)| {
                let shared: Vec<&String> = ws.iter().filter(|w| name.contains(*w) || body.contains(*w)).collect();
                (shared.len() >= MIN_SHARED_WITH_PASSAGE).then(|| (shared.iter().map(|w| weight(w)).sum::<usize>() + ws.iter().filter(|w| name.contains(*w)).map(weight).sum::<usize>(), i))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        scored.truncate(PASSAGES_PER_FUNCTION);
        if !scored.is_empty() {
            out.insert(f.id, scored);
        }
    }
    out
}

/// The passages each function's own rules were read from, the one that
/// gave it most rules first. A rule is one sentence distilled from a
/// passage, and its quote was found there by code, so where a rule came
/// from is a fact. The words a function shares with a passage are a
/// guess: a document's table of contents shares more words with a
/// parser than the page that states its algorithm.
pub fn passages_of_rules(rules: &[ProjectRule], passages: &[Passage], sites: &HashMap<Uuid, Vec<usize>>) -> HashMap<Uuid, Vec<usize>> {
    let texts: Vec<String> = passages.iter().map(|p| squeeze(&p.text)).collect();
    let home: Vec<Option<usize>> = rules
        .iter()
        .map(|r| {
            let quote = squeeze(&r.quote);
            (0..passages.len()).find(|&i| passages[i].source == r.source && texts[i].contains(&quote))
        })
        .collect();
    let mut out = HashMap::new();
    for (function, placed) in sites {
        // Passage → (rules it gave this function, place of the first of them).
        let mut given: Vec<(usize, usize, usize)> = Vec::new();
        for (at, &r) in placed.iter().enumerate() {
            let Some(i) = home.get(r).copied().flatten() else { continue };
            match given.iter_mut().find(|g| g.0 == i) {
                Some(g) => g.1 += 1,
                None => given.push((i, 1, at)),
            }
        }
        given.sort_by(|a, b| b.1.cmp(&a.1).then(a.2.cmp(&b.2)));
        if !given.is_empty() {
            out.insert(*function, given.into_iter().map(|g| g.0).collect());
        }
    }
    out
}

/// When a rule names a function: what of the function's name the rule
/// must use, and how rare that must be.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Naming {
    /// Two words that stand side by side in the name must stand side by
    /// side in the rule's sentence or passage (`is_public_suffix` and "a
    /// public suffix"); otherwise one word of the name in the rule's
    /// words is enough.
    pub phrase: bool,
    /// The most rules, as a share of the ledger, that may use the word or
    /// the pair: one every rule uses names nothing.
    pub rule_share: f64,
    /// The most hunted functions whose names may carry the word or the
    /// pair; `None` for no limit. A pair a whole family of names carries
    /// (a prefix) says which family, not which function.
    pub names: Option<usize>,
    /// Rules kept per function.
    pub max: usize,
}

impl Naming {
    /// A word of the name that few rules use.
    pub const WORD: Naming = Naming { phrase: false, rule_share: 0.05, names: None, max: 4 };
    /// Two words of the name, side by side in the rule, that few rules
    /// use and few names carry.
    pub const PHRASE: Naming = Naming { phrase: true, rule_share: 0.05, names: Some(2), max: 4 };
}

/// Consecutive pairs of the words of `text` that say something.
fn pairs(text: &str) -> BTreeSet<(String, String)> {
    let w: Vec<String> = words(text).into_iter().filter(|w| !common(w)).collect();
    w.windows(2).map(|p| (p[0].clone(), p[1].clone())).collect()
}

/// The rules each hunted function is named by: the ones that use what
/// the function's own name says, in words (or pairs of words) few rules
/// use and, if `naming.names` is set, few other names carry. By its name
/// the function is where such a rule is enforced. At most `naming.max`
/// per function, the ones whose shared words are rarest first, then the
/// ones `plan` would score highest, then in ledger order.
pub fn named(rules: &[ProjectRule], graph: &Graph, sources: &SourceCache, hunted: &[Uuid], naming: &Naming) -> HashMap<Uuid, Vec<usize>> {
    let of_rule: Vec<BTreeSet<String>> = rules.iter().map(|r| words(&format!("{} {} {}", r.rule, r.quote, r.subjects.join(" "))).into_iter().filter(|w| !common(w)).collect()).collect();
    let pairs_of_rule: Vec<BTreeSet<(String, String)>> = rules.iter().map(|r| pairs(&format!("{} {}", r.rule, r.quote))).collect();
    let mut df: HashMap<&String, usize> = HashMap::new();
    for ws in &of_rule {
        for w in ws {
            *df.entry(w).or_insert(0) += 1;
        }
    }
    let mut pair_df: HashMap<&(String, String), usize> = HashMap::new();
    for ps in &pairs_of_rule {
        for p in ps {
            *pair_df.entry(p).or_insert(0) += 1;
        }
    }
    let weight = |w: &String| 10 + (100.0 * ((rules.len() as f64 + 1.0) / (*df.get(w).unwrap_or(&0) as f64 + 1.0)).ln()) as usize;
    // A word only one rule uses is rare in a ledger of any size.
    let floor = ((naming.rule_share * rules.len() as f64) as usize).max(1);
    let functions: Vec<&FunctionRecord> = hunted.iter().filter_map(|id| graph.get(*id)).collect();
    let name_words: Vec<BTreeSet<String>> = functions.iter().map(|f| words(&f.name).into_iter().filter(|w| !common(w)).collect()).collect();
    let name_pairs: Vec<BTreeSet<(String, String)>> = functions.iter().map(|f| pairs(&f.name)).collect();
    let mut carried: HashMap<&String, usize> = HashMap::new();
    for ws in &name_words {
        for w in ws {
            *carried.entry(w).or_insert(0) += 1;
        }
    }
    let mut pairs_carried: HashMap<&(String, String), usize> = HashMap::new();
    for ps in &name_pairs {
        for p in ps {
            *pairs_carried.entry(p).or_insert(0) += 1;
        }
    }
    let few_names = |n: usize| naming.names.map(|most| n <= most).unwrap_or(true);
    let mut out = HashMap::new();
    for (k, f) in functions.iter().enumerate() {
        let name = &name_words[k];
        let mut body: Option<BTreeSet<String>> = None;
        let mut hits: Vec<(usize, usize, usize)> = Vec::new();
        for (i, ws) in of_rule.iter().enumerate() {
            // The words of the name this rule names it by.
            let by: Vec<&String> = if naming.phrase {
                name_pairs[k].iter().filter(|p| pairs_of_rule[i].contains(*p) && pair_df[p] <= floor && few_names(pairs_carried[p])).flat_map(|(a, b)| [a, b]).collect()
            } else {
                ws.iter().filter(|w| name.contains(*w) && df[w] <= floor && few_names(carried[w])).collect()
            };
            if by.is_empty() {
                continue;
            }
            let body = body.get_or_insert_with(|| words(&sources.function(f)).into_iter().filter(|w| !common(w)).collect());
            // `plan`'s score for the pair, to order rules that name the function equally.
            let shared: usize = ws.iter().filter(|w| name.contains(*w) || body.contains(*w)).map(weight).sum::<usize>() + ws.iter().filter(|w| name.contains(*w)).map(weight).sum::<usize>();
            let by: BTreeSet<&String> = by.into_iter().collect();
            hits.push((by.into_iter().map(weight).sum(), shared, i));
        }
        if hits.is_empty() {
            continue;
        }
        hits.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
        hits.truncate(naming.max);
        out.insert(f.id, hits.into_iter().map(|(_, _, i)| i).collect());
    }
    out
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
    let build_files: BTreeSet<PathBuf> = ctx.store.inventory(ctx.scan)?.map(|i| i.build_files.into_iter().collect()).unwrap_or_default();
    let texts: Vec<(PathBuf, String)> = documents(&root, &build_files).into_iter().filter_map(|rel| std::fs::read_to_string(root.join(&rel)).ok().map(|t| (rel, t))).collect();
    let terms = weigh(&terms, texts.iter().map(|(_, t)| t.as_str()));
    let mut docs: Vec<(usize, PathBuf, String)> = texts
        .into_iter()
        .filter_map(|(rel, text)| {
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
    let kept: Vec<Passage> = ranked.iter().map(|(_, p)| p.clone()).collect();
    for p in &kept {
        let _ = ctx.store.put_artifact(ctx.scan, PASSAGE_ARTIFACT, "discovery/rules", &serde_json::to_vec(p)?);
    }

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
    let mut out = Ledger { passages: kept, ..Default::default() };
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
        let mut passages = Vec::new();
        for a in ctx.store.artifacts(ctx.scan)?.iter().filter(|a| a.kind == PASSAGE_ARTIFACT) {
            if let Some(p) = ctx.store.artifact_bytes(ctx.scan, &a.id)?.and_then(|b| serde_json::from_slice::<Passage>(&b).ok()) {
                if !passages.contains(&p) {
                    passages.push(p);
                }
            }
        }
        Ledger { note: format!("rules: {} stored rule(s)", stored.len()), rules: stored, passages, ..Default::default() }
    } else {
        let collected = collect(ctx, graph, hunted, fetcher).await?;
        if !collected.rules.is_empty() {
            ctx.store.put_project_rules(ctx.scan, collected.rules.clone())?;
        }
        collected
    };
    ledger.sites = plan(&ledger.rules, graph, sources, hunted, cfg.rules_max_checks);
    // Passages go to the functions that have rules, then, within what is
    // left of the budget, to the functions a passage is nearest to though
    // no distilled rule reached them.
    let near = plan_passages(&ledger.passages, graph, sources, hunted);
    let mut passage_only: Vec<(usize, Uuid)> = near.iter().filter(|(id, _)| !ledger.sites.contains_key(*id)).map(|(id, ps)| (ps[0].0, *id)).collect();
    passage_only.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let room = cfg.rules_max_checks.saturating_sub(ledger.sites.len());
    let allowed: BTreeSet<Uuid> = ledger.sites.keys().copied().chain(passage_only.into_iter().take(room).map(|(_, id)| id)).collect();
    // A function is shown the passages its rules came from before the
    // ones that only share words with it.
    let from_rules = passages_of_rules(&ledger.rules, &ledger.passages, &ledger.sites);
    let mut near: HashMap<Uuid, Vec<usize>> = near.into_iter().filter(|(id, _)| allowed.contains(id)).map(|(id, ps)| (id, ps.into_iter().map(|(_, i)| i).collect())).collect();
    for (id, own) in from_rules {
        let mut shown = own;
        for i in near.remove(&id).unwrap_or_default() {
            if !shown.contains(&i) {
                shown.push(i);
            }
        }
        shown.truncate(PASSAGES_PER_FUNCTION);
        near.insert(id, shown);
    }
    ledger.passage_sites = near;
    if !ledger.rules.is_empty() {
        let placed: BTreeSet<usize> = ledger.sites.values().flatten().copied().collect();
        ledger.note.push_str(&format!(", {} placed in {} function(s), {} about nothing the hunted code mentions", placed.len(), ledger.sites.len(), ledger.rules.len() - placed.len()));
        let checked: BTreeSet<&Uuid> = ledger.sites.keys().chain(ledger.passage_sites.keys()).collect();
        if checked.len() > ledger.sites.len() {
            ledger.note.push_str(&format!(", {} more function(s) checked against a passage", checked.len() - ledger.sites.len()));
        }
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
        let history = "The library was first released long ago. It has many users.";
        let about = "A session ticket is stored after the handshake. Tickets have a lifetime.";
        let rule = "A session MUST NOT be resumed with a ticket that has expired; the client must reject it.";
        let everywhere = "The library must be initialised. The library must be built with a compiler.";
        let code: BTreeSet<String> = ["session", "resume", "ticket", "library"].into_iter().map(String::from).collect();
        let terms = weigh(&code, [history, about, rule, everywhere, "the library", "a library", "this library"]);
        assert!(terms["library"] < terms["ticket"], "a word every document uses tells them apart least: {terms:?}");
        assert!(relevance(rule, &terms) > relevance(everywhere, &terms), "requirements about what this code is specifically about come first");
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
    #[test]
    fn a_function_is_shown_the_passages_its_rules_came_from() {
        let passage = |source: &str, text: &str| Passage { source: source.into(), external: false, text: text.into() };
        let rule = |source: &str, quote: &str| ProjectRule { id: quote[..6].to_string(), source: source.into(), external: false, quote: quote.into(), rule: String::new(), subjects: vec![] };
        let passages = vec![
            passage("spec.txt", "1. Introduction\n5.5.1 The Expires Attribute\n5.5.5 The Secure Attribute"),
            passage("spec.txt", "Consume the characters up to the first separator.\nRemove any leading or trailing\n   whitespace from the attribute name. Ignore an attribute with no name."),
            passage("faq.md", "A cookie is a name and a value."),
        ];
        let rules = vec![rule("spec.txt", "Remove any leading or trailing whitespace from the attribute name."), rule("faq.md", "A cookie is a name and a value."), rule("spec.txt", "Ignore an attribute with no name."), rule("gone.md", "a quote whose passage is not kept")];
        let f = Uuid::new_v4();
        let sites: HashMap<Uuid, Vec<usize>> = [(f, vec![1, 0, 2, 3])].into();
        // The page that stated two of its rules, across a line break, comes
        // before the one that stated its best-placed rule; the table of
        // contents, which stated none, is not among them.
        assert_eq!(passages_of_rules(&rules, &passages, &sites).get(&f), Some(&vec![1, 2]));
        assert!(passages_of_rules(&rules, &passages, &HashMap::new()).is_empty());
    }

    /// A rule names the function called after what it is about, and only
    /// by a word few rules use, few names carry and no other function in
    /// question carries, where the body is about the rule too.
    #[test]
    fn a_rule_names_the_function_it_is_enforced_in_by_a_rare_word() {
        let rule = |text: &str| ProjectRule { id: text.chars().take(10).collect(), source: "spec.txt".into(), external: false, quote: String::new(), rule: text.into(), subjects: vec![] };
        // Twenty rules: "certificate" and "chain" are in most of them, "issuer" and "revocation" in one each.
        let mut rules = vec![
            rule("A certificate in the chain is accepted as an issuer only when its constraints say it may issue; absent constraints reject it."),
            rule("A certificate in the chain must not be accepted when its revocation status is unknown and revocation checking was requested."),
        ];
        rules.extend((0..18).map(|i| rule(&format!("The chain must be parsed in order and certificate {i} decoded before it is used."))));
        // The tree's names: `x509` prefixes many of them, `decode` some, `issuer` and `revocation` one each.
        let mut names: Vec<String> = vec!["x509_check_issuer".into(), "x509_revocation_state".into(), "x509_decode_chain".into(), "x509_issuer_copy".into()];
        names.extend((0..300).map(|i| format!("x509_helper_{i}")));
        names.extend((0..300).map(|i| format!("decode_field_{i}")));
        let naming = CalleeNaming::new(&rules, names.iter().map(String::as_str));
        assert_eq!(naming.words(0, "x509_check_issuer"), vec!["issuer".to_string()], "the prefix is in hundreds of names, and the words most rules use name nothing");
        assert!(naming.words(2, "x509_decode_chain").is_empty(), "chain and certificate are in every rule");
        assert!(naming.words(1, "x509_check_issuer").is_empty(), "the other rule is not about issuers");

        let (issuer, revocation, copy, decode) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let body_issuer = "if (!constraints || !constraints->ca) return reject(issuer);";
        let body_revocation = "if (status == UNKNOWN && requested) return accept(revocation);";
        let readable = |with_copy: bool| {
            let mut r = vec![Readable { id: decode, name: "x509_decode_chain", body: "decode(chain);" }, Readable { id: issuer, name: "x509_check_issuer", body: body_issuer }, Readable { id: revocation, name: "x509_revocation_state", body: body_revocation }];
            if with_copy {
                r.push(Readable { id: copy, name: "x509_issuer_copy", body: "memcpy(dst, issuer, len);" });
            }
            r
        };
        assert_eq!(naming.enforced_in(&[0, 1, 2], &readable(false)), vec![Enforced { rule: 0, function: issuer, words: vec!["issuer".into()] }, Enforced { rule: 1, function: revocation, words: vec!["revocation".into()] }]);
        // Two of the functions in question carry the word: it does not say which one enforces the rule.
        assert_eq!(naming.enforced_in(&[0], &readable(true)), vec![]);
        // A name that matches by accident, with a body about something else.
        let off = [Readable { id: issuer, name: "x509_check_issuer", body: "return lookup(name);" }];
        assert!(naming.enforced_in(&[0], &off).is_empty());
    }

    fn function(name: &str) -> FunctionRecord {
        FunctionRecord { id: Uuid::new_v4(), file: "lib/store.c".into(), name: name.into(), signature: String::new(), params: vec![], return_type: String::new(), line_start: 1, line_end: 2, body_hash: String::new(), is_static: true, calls: vec![], entry: None, reachable: true, call_depth: None, compiled: None, excluded: false, touches: vec![], arm_differences: vec![] }
    }

    fn rule(id: &str, rule: &str, quote: &str, subjects: &[&str]) -> ProjectRule {
        ProjectRule { id: id.into(), source: "spec.txt".into(), external: true, quote: quote.into(), rule: rule.into(), subjects: subjects.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn a_rule_names_the_function_its_name_says() {
        let rules = vec![
            rule("label", "A record whose label is a reserved label must be refused.", "If the label is a reserved label: abort these steps and ignore the record.", &["reserved label"]),
            rule("header", "Each header must be read before its record.", "The header MUST be read before the record.", &["header", "record"]),
            rule("parse", "Every record must be parsed exactly once.", "Each record MUST be parsed exactly once.", &["record"]),
            rule("ticket", "A ticket must not be used after its lifetime.", "A ticket MUST NOT be used after its lifetime.", &["ticket", "lifetime"]),
        ];
        let fs = vec![function("is_reserved_label"), function("read_header"), function("store_record")];
        let ids: Vec<Uuid> = fs.iter().map(|f| f.id).collect();
        let graph = Graph::of(fs, vec![]);
        let sources = SourceCache::new(PathBuf::from("/nonexistent"));
        let by_phrase = named(&rules, &graph, &sources, &ids, &Naming::PHRASE);
        // "reserved label" stands side by side in the name and in one rule.
        assert_eq!(by_phrase.get(&ids[0]), Some(&vec![0]));
        // `read_header` shares two words with a rule, in the other order: no phrase.
        assert!(!by_phrase.contains_key(&ids[1]));
        // One word is enough without the phrase, if few rules use it.
        let by_word = named(&rules, &graph, &sources, &ids, &Naming::WORD);
        assert_eq!(by_word.get(&ids[1]), Some(&vec![1]));
        // "record" is in three rules of four: it names nothing.
        assert!(!by_word.contains_key(&ids[2]));
    }

    #[test]
    fn a_phrase_a_family_of_names_carries_names_none_of_them() {
        let rules = vec![rule("label", "A reserved label must be refused.", "A reserved label MUST be refused.", &["reserved label"]), rule("ticket", "A ticket must not be used past the ticket lifetime.", "A ticket MUST NOT be used past the ticket lifetime.", &["ticket"])];
        let fs = vec![function("is_reserved_label"), function("reserved_label_count"), function("free_reserved_label"), function("ticket_lifetime_check")];
        let ids: Vec<Uuid> = fs.iter().map(|f| f.id).collect();
        let graph = Graph::of(fs, vec![]);
        let sources = SourceCache::new(PathBuf::from("/nonexistent"));
        let named_by = named(&rules, &graph, &sources, &ids, &Naming::PHRASE);
        assert!(ids[..3].iter().all(|id| !named_by.contains_key(id)), "three names carry the pair: {named_by:?}");
        assert_eq!(named_by.get(&ids[3]), Some(&vec![1]));
        let any_names = Naming { names: None, ..Naming::PHRASE };
        assert_eq!(named(&rules, &graph, &sources, &ids, &any_names).len(), 4);
    }

    #[test]
    fn the_rule_that_shares_the_rarest_words_comes_first() {
        let rules = vec![
            rule("once", "A ticket must be used once.", "A ticket MUST be used once.", &["ticket"]),
            rule("lifetime", "A ticket must not be used after its lifetime.", "A ticket MUST NOT be used after its lifetime ends.", &["ticket", "lifetime"]),
            rule("bound", "A ticket must be bound to one session.", "A ticket MUST be bound to the session.", &["ticket", "session"]),
        ];
        let f = function("ticket_lifetime_check");
        let id = f.id;
        let graph = Graph::of(vec![f], vec![]);
        let sources = SourceCache::new(PathBuf::from("/nonexistent"));
        let word = Naming { rule_share: 1.0, max: 2, ..Naming::WORD };
        assert_eq!(named(&rules, &graph, &sources, &[id], &word).get(&id), Some(&vec![1, 0]));
    }
}
