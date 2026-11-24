//! The adversarial verifier: a strong-tier agent with read-only tools.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::fs_tools::{confine, GrepTree, ListDir, ReadFile};
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{ContractQuote, CweFamily, FunctionRecord, ReportKind, Verdict, Verification, VulnerabilityCandidate, NO_REPORT};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::graph::Graph;
use crate::points::severity;
use crate::prompts::VERIFIER_SYSTEM;

// ---- facts tools (shared with Layer 4) ------------------------------------

/// The arguments of a facts tool that takes a function: its name, and
/// the file of the definition meant where the name has several.
fn named_args() -> Value {
    json!({"type":"object","properties":{"name":{"type":"string"},"file":{"type":"string","description":"the file of the definition you mean, where the tree defines the name more than once (the file a point names); without it, the definition that stands for the name"}},"required":["name"]})
}

/// The definition a facts tool's arguments name.
fn named_in<'a>(graph: &'a Graph, args: &'a Value) -> (&'a str, Option<&'a FunctionRecord>) {
    let name = args["name"].as_str().unwrap_or("");
    (name, graph.find_in(name, args["file"].as_str()))
}

pub struct Callers(pub Arc<Graph>);
#[async_trait]
impl Tool for Callers {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "callers".into(), description: "Functions that call the named function (from the static call graph), with files.".into(), parameters: named_args() }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let (name, f) = named_in(&self.0, &args);
        let Some(f) = f else { return Ok(ToolResult::error(self.0.not_found(name))) };
        let list: Vec<String> = self.0.callers.get(&f.id).into_iter().flatten().filter_map(|id| self.0.get(*id)).map(|c| format!("{} ({}:{}){}", c.name, c.file.display(), c.line_start, c.entry.map(|e| format!(" ENTRY:{e:?}")).unwrap_or_default())).collect();
        Ok(ToolResult::text(if list.is_empty() { "no callers in scope".into() } else { list.join("\n") }))
    }
}

pub struct Callees(pub Arc<Graph>);
#[async_trait]
impl Tool for Callees {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "callees".into(), description: "Functions the named function calls (resolved ones with files; unresolved are library/macro).".into(), parameters: named_args() }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let (name, f) = named_in(&self.0, &args);
        let Some(f) = f else { return Ok(ToolResult::error(self.0.not_found(name))) };
        let mut out: Vec<String> = Vec::new();
        for e in self.0.call_edges.iter().filter(|e| e.from == f.id) {
            match e.to.and_then(|id| self.0.get(id)) {
                Some(c) => out.push(format!("{} ({}:{}){}", c.name, c.file.display(), c.line_start, role_note(&self.0, &c.name))),
                None => out.push(format!("{} (unresolved){}", e.callee, role_note(&self.0, &e.callee))),
            }
        }
        out.sort();
        out.dedup();
        Ok(ToolResult::text(if out.is_empty() { "no calls".into() } else { out.join("\n") }))
    }
}

/// What a callee does with memory, when its role is known.
fn role_note(graph: &Graph, name: &str) -> String {
    match graph.roles.get(name) {
        Some(roles) => format!(" — {}", roles.iter().map(|r| r.describe()).collect::<Vec<_>>().join("; ")),
        None => String::new(),
    }
}

/// Producers and consumers of one struct field, from the static touches.
pub struct FieldFlow(pub Arc<Graph>);
#[async_trait]
impl Tool for FieldFlow {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "field_flow".into(), description: "Which functions write a struct field and which read it (static facts). Use it to find where a length, cursor, flag or pointer the suspicious code trusts is produced: the defect is often in the writer. Without `field`, lists the type's fields that anything touches.".into(), parameters: json!({"type":"object","properties":{"type_name":{"type":"string"},"field":{"type":"string"}},"required":["type_name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        // Whichever of a struct's names the caller read in the code.
        let t = self.0.canonical_type(args["type_name"].as_str().unwrap_or("").trim_start_matches("struct ").trim());
        let field = args["field"].as_str().unwrap_or("").trim();
        let flows = &self.0.flows;
        if field.is_empty() {
            let fields = flows.fields(t);
            return Ok(if fields.is_empty() { ToolResult::error(format!("no recorded field access on `{t}` (only direct `p->field` accesses through a typed variable are recorded)")) } else { ToolResult::text(format!("fields of {t} with recorded accesses: {}", fields.join(", "))) });
        }
        let (w, r) = (flows.writers(t, field), flows.readers(t, field));
        if w.is_empty() && r.is_empty() {
            return Ok(ToolResult::error(format!("no recorded access to `{t}.{field}`; fields with accesses: {}", flows.fields(t).join(", "))));
        }
        let list = |v: Vec<String>| if v.is_empty() { "(none recorded)".to_string() } else { v.into_iter().take(40).collect::<Vec<_>>().join(", ") };
        Ok(ToolResult::text(format!("{t}.{field}\nwritten by: {}\nread by: {}\n(direct accesses through a typed variable; writes through an alias or a nested member are not recorded)", list(w), list(r))))
    }
}

pub struct PathToEntry(pub Arc<Graph>);
#[async_trait]
impl Tool for PathToEntry {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "path_to_entry".into(), description: "Shortest call path from an entry point (public API, main, harness) to the named function, from the static call graph.".into(), parameters: named_args() }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let (name, f) = named_in(&self.0, &args);
        let Some(f) = f else { return Ok(ToolResult::error(self.0.not_found(name))) };
        let path = self.0.path_to_entry(f.id);
        Ok(ToolResult::text(if path.is_empty() { "not reachable from any known entry point (static graph; may still be reachable through function pointers or external callers)".into() } else { path.join(" → ") }))
    }
}

/// Field-flow lines shown with a function's source, each way.
const SOURCE_FLOW_LINES: usize = 8;

pub struct FunctionSource(pub Arc<Graph>, pub Arc<SourceCache>);
#[async_trait]
impl Tool for FunctionSource {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "function_source".into(), description: "Source code of the named function. Where a file defines it once per build configuration, every such definition is shown; where several files define the name, `file` says which.".into(), parameters: named_args() }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let all = self.0.named_in(name, args["file"].as_str());
        let Some(f) = all.first() else { return Ok(ToolResult::error(self.0.not_found(name))) };
        let mut out = format!("// {}:{}-{}\n{}", f.file.display(), f.line_start, f.line_end, self.1.function(f));
        // A second definition in the same file is the same function under
        // another build configuration, and which one is built is not
        // known here: a reader shown one of them would take a stub for
        // the function. One in another file is another function of that
        // name, and is only pointed at.
        for other in all.iter().skip(1).take(4) {
            if other.file == f.file {
                out.push_str(&format!("\n\n// the same file defines it again, for another build configuration: {}:{}-{}\n{}", other.file.display(), other.line_start, other.line_end, self.1.function(other)));
            } else {
                out.push_str(&format!("\n\n// another function of this name: {}:{}-{} (function_source with file \"{}\" shows it)", other.file.display(), other.line_start, other.line_end, other.file.display()));
            }
        }
        // What the source alone does not say, and an agent seldom asks
        // for: what the names it tests against are worth, who produced
        // the state it reads, and who counts on the state it leaves.
        let defined = self.0.definitions_used(&f.file, &self.1.function(f), crate::generate::MAX_DEFINITION_LINES);
        if !defined.is_empty() {
            out.push_str(&format!("\n\n// {}:\n//   {}", crate::generate::DEFINITIONS_HEADING, defined.join("\n//   ")));
        }
        let read: Vec<String> = self.0.flows.consumed_by(f, SOURCE_FLOW_LINES).iter().map(|fl| format!("{}.{} ← {}", fl.type_name, fl.field, fl.writers.join(", "))).collect();
        if !read.is_empty() {
            out.push_str(&format!("\n\n// fields read here and written elsewhere:\n//   {}", read.join("\n//   ")));
        }
        let written: Vec<String> = self.0.flows.produced_by(f, SOURCE_FLOW_LINES).iter().map(|m| format!("{}.{} → {}{}", m.type_name, m.field, m.readers.iter().take(5).cloned().collect::<Vec<_>>().join(", "), if m.sole_writer { " (written nowhere else)" } else { "" })).collect();
        if !written.is_empty() {
            out.push_str(&format!("\n\n// fields written here and read elsewhere:\n//   {}", written.join("\n//   ")));
        }
        Ok(ToolResult::text(out))
    }
}

pub struct Annotation(pub Arc<Graph>);
#[async_trait]
impl Tool for Annotation {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "annotation".into(), description: "Layer 2's annotation of the named function (inputs and trust, size relations, null assumptions, ownership, error paths, assumptions about callees).".into(), parameters: named_args() }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let (name, f) = named_in(&self.0, &args);
        let Some(f) = f else { return Ok(ToolResult::error(self.0.not_found(name))) };
        match self.0.units.get(&f.id) {
            Some(u) => Ok(ToolResult::text(serde_json::to_string_pretty(u)?)),
            None => Ok(ToolResult::text("no annotation for this function (not in the annotated set)")),
        }
    }
}

pub struct ObjectLifespan(pub Arc<Graph>);
#[async_trait]
impl Tool for ObjectLifespan {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "object_lifespan".into(), description: "Every function that touches the named struct type (allocates, mutates fields, frees, locks), plus the lifespan narrative if one was written.".into(), parameters: json!({"type":"object","properties":{"type_name":{"type":"string"}},"required":["type_name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let t = self.0.canonical_type(args["type_name"].as_str().unwrap_or("").trim_start_matches("struct ").trim());
        match self.0.objects.iter().find(|o| o.type_name == t) {
            Some(o) => Ok(ToolResult::text(serde_json::to_string_pretty(o)?)),
            None => Ok(ToolResult::error(format!("no shared object named `{t}`; known: {}", self.0.objects.iter().map(|o| o.type_name.as_str()).take(30).collect::<Vec<_>>().join(", ")))),
        }
    }
}

/// A yes or no a model may have written as a word, or left null.
fn flex_bool<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<bool>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Bool(b) => Some(b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" => Some(true),
            "false" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

/// A list a model may have left null.
fn or_empty<'de, D: serde::Deserializer<'de>, T: serde::de::DeserializeOwned>(d: D) -> std::result::Result<Vec<T>, D::Error> {
    match Value::deserialize(d)? {
        Value::Null => Ok(Vec::new()),
        v => serde_json::from_value(v).map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct VerdictJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    verdict: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    evidence: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    reachability_path: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    corrected_description: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    trigger_scaffold: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    trigger_conditions: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    severity: String,
    confidence: f32,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    reasoning: String,
    #[serde(deserialize_with = "flex_bool")]
    attacker_reachable: Option<bool>,
    #[serde(deserialize_with = "flex_bool")]
    api_misuse_only: Option<bool>,
    #[serde(deserialize_with = "or_empty")]
    contract: Vec<ContractQuote>,
    #[serde(deserialize_with = "or_empty")]
    rule: Vec<ContractQuote>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    external_rule: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    observable: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    predicted_report: String,
    #[serde(deserialize_with = "flex_bool")]
    fault_only: Option<bool>,
    #[serde(deserialize_with = "or_empty")]
    policy: Vec<ContractQuote>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    configuration: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    remaining_cases: Vec<String>,
}

/// A contract quote shorter than this says nothing about a rule.
pub(crate) const MIN_QUOTE_CHARS: usize = 12;

pub(crate) fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The quotes that do not hold: each must be a passage of a file of the
/// tree, compared with whitespace collapsed. `what` names the list
/// (`contract`, `rule`) in the messages.
pub(crate) fn quote_problems(root: &Path, what: &str, contract: &[ContractQuote]) -> Vec<String> {
    let mut problems = Vec::new();
    for (i, q) in contract.iter().enumerate() {
        let label = format!("{what} {}", i + 1);
        let quote = squeeze(&q.quote);
        if quote.chars().count() < MIN_QUOTE_CHARS {
            problems.push(format!("{label}: quote the passage of `{}` that states the rule", q.file));
            continue;
        }
        match confine(root, &q.file).and_then(|(full, _)| std::fs::read_to_string(&full).map_err(|e| format!("`{}`: {e}", q.file))) {
            Ok(text) if squeeze(&text).contains(&quote) => {}
            Ok(_) => problems.push(format!("{label}: the quote does not occur in `{}`; copy one contiguous passage verbatim, markup included", q.file)),
            Err(e) => problems.push(format!("{label}: {e}")),
        }
    }
    problems
}

/// What is wrong with the rule quotes of a verdict or a finding. A rule
/// from the scan's ledger was checked against its document when it was
/// collected, a fetched specification included; any other rule must be
/// a passage of a file of the tree.
pub(crate) fn rule_problems(root: &Path, ledger: &[ngnomes_core::domain::ProjectRule], rule: &[ContractQuote]) -> Vec<String> {
    let from_ledger = |q: &ContractQuote| {
        let quote = squeeze(&q.quote);
        quote.chars().count() >= MIN_QUOTE_CHARS && ledger.iter().any(|r| r.source.trim_end_matches('/') == q.file.trim().trim_end_matches('/') && squeeze(&r.quote).contains(&quote))
    };
    let unlisted: Vec<ContractQuote> = rule.iter().filter(|q| !from_ledger(q)).cloned().collect();
    quote_problems(root, "rule", &unlisted)
}

/// Whether `quote` is a passage of the named function's source, with
/// whitespace collapsed.
pub(crate) fn in_function(graph: &Graph, sources: &SourceCache, function: &str, quote: &str) -> bool {
    let quote = squeeze(quote);
    quote.chars().count() >= MIN_QUOTE_CHARS && graph.by_name.get(function.trim()).into_iter().flatten().any(|&i| squeeze(&sources.function(&graph.functions[i])).contains(&quote))
}

/// The definition of the named function that holds every one of
/// `quotes`, whitespace collapsed: the record that what quotes them is
/// about. A name may have several definitions (one per build
/// configuration, a static helper in more than one file), and the lines
/// quoted say which one is meant; among those that hold them all, the
/// one that stands for the name (`Graph::named`). With no quote, the
/// name's stand-in.
pub(crate) fn holder<'a>(graph: &'a Graph, sources: &SourceCache, function: &str, quotes: &[&str]) -> Option<&'a FunctionRecord> {
    let quotes: Vec<String> = quotes.iter().map(|q| squeeze(q)).collect();
    graph.named(function.trim()).into_iter().find(|f| {
        let source = squeeze(&sources.function(f));
        quotes.iter().all(|q| source.contains(q.as_str()))
    })
}

/// The read-only tools every discovery agent has: the checkout, and
/// the static facts about it.
pub fn read_only_tools(root: &Path, graph: &Arc<Graph>, sources: &Arc<SourceCache>) -> Vec<Arc<dyn Tool>> {
    vec![
        Arc::new(ListDir { root: root.to_path_buf() }),
        Arc::new(ReadFile { root: root.to_path_buf() }),
        // The whole tree: a targeted scan's inventory leaves out the
        // documentation, where the API's contract is written.
        Arc::new(GrepTree { root: root.to_path_buf() }),
        Arc::new(Callers(Arc::clone(graph))),
        Arc::new(Callees(Arc::clone(graph))),
        Arc::new(PathToEntry(Arc::clone(graph))),
        Arc::new(FunctionSource(Arc::clone(graph), Arc::clone(sources))),
        Arc::new(Annotation(Arc::clone(graph))),
        Arc::new(ObjectLifespan(Arc::clone(graph))),
        Arc::new(FieldFlow(Arc::clone(graph))),
    ]
}

/// One per verifier run: it reminds once, so it carries state.
struct SubmitVerdict {
    root: PathBuf,
    /// The point's family: a logic point is confirmed against a rule.
    family: CweFamily,
    /// The contract reminder was given; the next submission stands.
    reminded: AtomicBool,
    /// The facts a rejection is held to, and the rules already checked
    /// by code when they were collected.
    facts: Option<VerdictFacts>,
}

/// What `submit_verdict` checks a verdict against beyond the tree.
#[derive(Clone)]
pub struct VerdictFacts {
    pub graph: Arc<Graph>,
    pub sources: Arc<SourceCache>,
    /// The function the point is in.
    pub function: Option<uuid::Uuid>,
    /// The scan's rule ledger.
    pub rules: Arc<Vec<ngnomes_core::domain::ProjectRule>>,
    /// The project's own security policy, when the tree has one.
    pub policy: Arc<crate::policy::Policy>,
}

impl SubmitVerdict {
    fn new(root: PathBuf, family: CweFamily) -> Self {
        Self { root, family, reminded: AtomicBool::new(false), facts: None }
    }
    fn with_facts(mut self, facts: VerdictFacts) -> Self {
        self.facts = Some(facts);
        self
    }
}

/// A field a rejection may lean on without the suspicious function ever
/// touching it, with the functions that write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutsideField {
    pub type_name: String,
    pub field: String,
    pub writers: Vec<String>,
}

/// Fields at most this many of which a rejection is asked to account for.
const MAX_OUTSIDE_FIELDS: usize = 2;
/// Shorter words are too common as prose to be taken for a field name.
const MIN_FIELD_NAME: usize = 5;

/// The struct fields a rejection's text names that the suspicious
/// function does not touch itself. An argument about such a field ("it
/// is always set from X", "it is derived from what is compared") is an
/// argument about other functions: every one that writes the field. A
/// field with many writers is ambient state and is left alone.
pub fn outside_fields(graph: &Graph, function: Option<uuid::Uuid>, text: &str) -> Vec<OutsideField> {
    let own: std::collections::HashSet<&str> = function.and_then(|id| graph.get(id)).map(|f| f.touches.iter().filter_map(|t| t.field.as_deref()).collect()).unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| w.len() >= MIN_FIELD_NAME) {
        if own.contains(word) || !seen.insert(word) || !names_a_field(text, word) {
            continue;
        }
        for (type_name, ids) in graph.flows.written_fields_named(word) {
            let mut writers: Vec<String> = ids.iter().filter(|id| Some(**id) != function).filter_map(|id| graph.get(*id)).map(|f| f.name.clone()).collect();
            writers.sort();
            writers.dedup();
            if writers.is_empty() || writers.len() > ngnomes_analysis::flows::MAX_WRITERS {
                continue;
            }
            out.push(OutsideField { type_name, field: word.to_string(), writers });
            if out.len() == MAX_OUTSIDE_FIELDS {
                return out;
            }
        }
    }
    out
}

/// Whether `word`, as the text uses it, is an identifier and not prose.
/// Structs have fields called `state`, `config` and `destination`, and
/// so does English: on the first live runs nearly every rejection was
/// asked about a field it had only happened to spell. A word counts when
/// it is shaped like an identifier (an underscore, a digit, a capital
/// inside it) or is written as a member (`p->state`, `cfg.state`).
fn names_a_field(text: &str, word: &str) -> bool {
    let shaped = word.contains('_') || word.chars().any(|c| c.is_ascii_digit()) || word.chars().skip(1).any(|c| c.is_ascii_uppercase());
    shaped || text.contains(&format!("->{word}")) || text.match_indices(&format!(".{word}")).any(|(i, _)| text[..i].chars().next_back().map(|c| c.is_ascii_alphanumeric() || c == '_' || c == ')' || c == ']').unwrap_or(false))
}

/// What a rejection that leans on outside fields still owes: for each
/// writer of each such field, a quote of the write from that function's
/// own source. Returns the message for the verifier, or nothing.
fn unaccounted_writers(facts: &VerdictFacts, text: &str, checked: &[WriterQuote]) -> Option<String> {
    let mut owed = Vec::new();
    for of in outside_fields(&facts.graph, facts.function, text) {
        let missing: Vec<&String> = of
            .writers
            .iter()
            .filter(|w| {
                !checked.iter().any(|c| {
                    let quote = squeeze(&c.quote);
                    c.function.trim() == w.as_str()
                        && quote.contains(&of.field)
                        && facts.graph.find(w).map(|f| squeeze(&facts.sources.function(f)).contains(&quote)).unwrap_or(false)
                })
            })
            .collect();
        if !missing.is_empty() {
            owed.push(format!("`{}.{}` is written by {}; not yet accounted for: {}", of.type_name, of.field, of.writers.join(", "), missing.iter().map(|m| m.as_str()).collect::<Vec<_>>().join(", ")));
        }
    }
    (!owed.is_empty()).then(|| {
        format!(
            "this rejection names a field the suspicious function does not touch, so it rests on what other functions do with it: {}. Read each of those functions (function_source) and, in writers_checked[], give for each one its name and the line where it writes the field, copied verbatim. If any of them can leave the field in a state your argument excludes, the point is not refuted: submit `plausible` or `confirmed` instead.",
            owed.join("; ")
        )
    })
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct WriterQuote {
    function: String,
    quote: String,
}

/// A logic point can be confirmed only against a rule quoted from the
/// tree; the verdict it may keep otherwise.
fn logic_verdict(family: CweFamily, verdict: Verdict, rule: &[ContractQuote]) -> Verdict {
    if family == CweFamily::Logic && verdict == Verdict::Confirmed && rule.is_empty() {
        Verdict::Plausible
    } else {
        verdict
    }
}

/// The report a verdict may predict for a point of this family, by its
/// name on the list. A decision that does not hold corrupts nothing: only
/// the assertion of its rule reports it, when anything does.
fn report_fits(family: CweFamily, name: &str) -> bool {
    family != CweFamily::Logic || name == "assertion" || name == NO_REPORT
}

/// The reports the description of `predicted_report` shows as examples
/// of how a name reads: one of each sanitizer the builds run, so that no
/// one kind is offered as the answer.
const PREDICTED_EXAMPLES: &[&str] = &["asan heap-buffer-overflow", "ubsan signed-integer-overflow", "lsan leak", "tsan data-race"];

/// How `predicted_report` is described to the verifier: what a name is,
/// with each example in its tool's own words.
fn predicted_report_description() -> String {
    let examples: Vec<String> = PREDICTED_EXAMPLES.iter().filter_map(|n| ReportKind::named(n)).map(|k| format!("`{}` for \"{}\"", k.name(), k.says)).collect();
    format!("unless you reject: the report a run shows when the defect happens, as the reproduction stage reads it: the sanitizer and the kind it names ({}), `assertion` for a failed assert(), `none` when nothing reports it", examples.join(", "))
}

#[async_trait]
impl Tool for SubmitVerdict {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_verdict".into(),
            description: "Finish with your verdict. `rejected` says the code prevents what the point describes: it requires evidence quotes of that code and remaining_cases[] (empty when it is prevented everywhere); a defect that happens in some case is not rejected because it seems harmless. `confirmed` requires the reachability path and the quoted missing/wrong guard. Every contract[] and rule[] quote must occur in its file. A `logic` point is confirmed only with rule[]. A defect the application triggers (attacker_reachable false) is asked once for the documentation's word on the call sequence.".into(),
            parameters: json!({"type":"object","properties":{
                "verdict":{"type":"string","enum":["confirmed","plausible","rejected"]},
                "evidence":{"type":"array","items":{"type":"string"},"description":"verbatim code quotes with function names"},
                "reachability_path":{"type":"array","items":{"type":"string"},"description":"function names from an entry point to the location"},
                "corrected_description":{"type":"string","description":"set only if you corrected the description"},
                "trigger_scaffold":{"type":"string"},
                "trigger_conditions":{"type":"array","items":{"type":"string"}},
                "severity":{"type":"string","enum":["info","low","medium","high","critical"]},
                "confidence":{"type":"number"},
                "attacker_reachable":{"type":"boolean","description":"untrusted data can reach the defect through normal use"},
                "api_misuse_only":{"type":"boolean","description":"only reachable by calling the API outside its documented contract"},
                "fault_only":{"type":"boolean","description":"reached only when an allocation or a system call fails"},
                "configuration":{"type":"string","description":"the build option or runtime setting the trigger needs when it is not the default (`built with X`, `option Y set`); leave out for the default configuration"},
                "policy":{"type":"array","description":"when the project's own security policy, shown with the point, says a defect of this kind is not treated as a vulnerability: the sentence, verbatim, with the policy's file",
                    "items":{"type":"object","properties":{"file":{"type":"string"},"quote":{"type":"string","description":"one contiguous passage, copied verbatim"}},"required":["file","quote"]}},
                "contract":{"type":"array","description":"what the project's documentation says about the calls and call order the trigger needs: verbatim passages, each with its file",
                    "items":{"type":"object","properties":{"file":{"type":"string","description":"path of the document, relative to the project root"},"quote":{"type":"string","description":"one contiguous passage, copied verbatim"}},"required":["file","quote"]}},
                "rule":{"type":"array","description":"for a logic point: where the project states the rule that does not hold (documentation, a header or source comment, a test, or the code enforcing it on a sibling path): verbatim passages, each with its file",
                    "items":{"type":"object","properties":{"file":{"type":"string","description":"path relative to the project root"},"quote":{"type":"string","description":"one contiguous passage, copied verbatim"}},"required":["file","quote"]}},
                "remaining_cases":{"type":"array","items":{"type":"string"},"description":"required with `rejected`: every case (an input, a setting, a path, a caller) in which the code you quote does NOT prevent what the point describes, including any you judge harmless, unlikely or intended. An empty list says the quoted code prevents it everywhere"},
                "writers_checked":{"type":"array","description":"for a rejection whose argument involves a struct field the suspicious function does not touch: every function that writes that field, each with the line where it does, copied verbatim",
                    "items":{"type":"object","properties":{"function":{"type":"string"},"quote":{"type":"string","description":"the line of that function that writes the field, verbatim"}},"required":["function","quote"]}},
                "external_rule":{"type":"string","description":"for a logic point whose rule is stated only outside the tree: the specification (an RFC, the C standard, POSIX, a W3C recommendation, …) and its section, named and numbered as the specification itself does"},
                "observable":{"type":"string","enum":["write-outside-object","access-after-release","input-as-format","credential-at-unnamed-peer"],"description":"set when the defect, if real, shows as one of the states the reproduction stage decides by code without a sanitizer: a write past a struct member or a pool block; a use of a block after the project's own pool took it back; input used as the format of a printf-family call; a credential sent to a host the application never named (the target took the address from a peer's reply). Leave it out otherwise"},
                "predicted_report":{"type":"string","enum": ReportKind::names(),"description": predicted_report_description()},
                "reasoning":{"type":"string"}},
                "required":["verdict","reasoning","confidence","attacker_reachable","api_misuse_only"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        // One reading of the arguments, the one `apply` records: a list
        // that is checked as empty here and stored as something else, or
        // a verdict accepted here that cannot be read there, would let
        // through exactly what these checks exist to refuse.
        let parsed: VerdictJson = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("the verdict cannot be read as submitted ({e}); give each field the shape its description asks for and submit again"))),
        };
        let v = parsed.verdict.trim();
        if !matches!(v, "confirmed" | "plausible" | "rejected") {
            return Ok(ToolResult::error("verdict must be one of confirmed, plausible, rejected"));
        }
        // The report a claim predicts is one the reproduction stage reads
        // a run as, by the name its parser gives it, or none at all.
        let predicted = parsed.predicted_report.trim();
        if v != "rejected" && !predicted.is_empty() {
            match ReportKind::canonical(predicted) {
                None => return Ok(ToolResult::error(format!("`{predicted}` is not a report the reproduction stage reads a run as. predicted_report is one of: {}", ReportKind::names().join(", ")))),
                Some(name) if !report_fits(self.family, &name) => return Ok(ToolResult::error(format!("a logic defect corrupts nothing, so no sanitizer reports it: `{name}` would be another defect. predicted_report is `assertion`, the assertion of the rule, or `none` when it shows as a state"))),
                Some(_) => {}
            }
        }
        let evidence = parsed.evidence.iter().filter(|e| !e.trim().is_empty()).count();
        if v == "rejected" && evidence == 0 {
            return Ok(ToolResult::error("a rejection must quote the code that prevents the defect (evidence[]); otherwise use plausible"));
        }
        if v == "confirmed" && evidence == 0 {
            return Ok(ToolResult::error("a confirmation must quote the missing or wrong guard (evidence[])"));
        }
        let (contract, rule, policy) = (&parsed.contract, &parsed.rule, &parsed.policy);
        let mut problems = quote_problems(&self.root, "contract", contract);
        problems.extend(rule_problems(&self.root, self.facts.as_ref().map(|f| f.rules.as_slice()).unwrap_or_default(), rule));
        // What is quoted as the project's policy must be a passage of
        // its policy, not of whatever document comes to hand.
        if !policy.is_empty() {
            let known = self.facts.as_ref().map(|f| Arc::clone(&f.policy)).unwrap_or_default();
            problems.extend(known.problems(&self.root, policy));
        }
        if !problems.is_empty() {
            return Ok(ToolResult::error(problems.join("\n")));
        }
        // A rejection is a statement about the code: what the point
        // describes cannot happen. It is the one verdict that ends a
        // point, so it may not rest on the verifier's view of the
        // consequences. Whether a defect that does happen matters is
        // what the severity, the trigger and the policy quotes are for,
        // and the project's own documentation is the one thing that can
        // say a behaviour is intended.
        if v == "rejected" {
            if args.get("remaining_cases").map(Value::is_null).unwrap_or(true) {
                return Ok(ToolResult::error("a rejection says the code prevents what the point describes. Add remaining_cases[]: every case (an input, a setting, a path, a caller) in which the code you quote does not prevent it, including any you judge harmless, unlikely or intended. Give an empty list when it is prevented everywhere."));
            }
            // Whatever shape a case was written in, it is a case.
            let cases: Vec<&str> = parsed.remaining_cases.iter().map(|c| c.trim()).filter(|c| !c.is_empty()).collect();
            if !cases.is_empty() && contract.is_empty() {
                return Ok(ToolResult::error(format!(
                    "you name {} in which the code does not prevent what the point describes: {}. `rejected` is for a defect the code prevents. That the remaining case is harmless, unlikely or by design is a judgement about consequences, and it does not end a point. Submit `confirmed` (or `plausible` if you could not establish the path), with corrected_description set to the case that remains, and put your judgement where the pipeline uses it: severity, attacker_reachable, api_misuse_only, fault_only, configuration, and policy[] when the project's security policy says such a defect is not a vulnerability. Only the project's own documentation can make the remaining case intended behaviour: if it says so, quote it in contract[] and reject.",
                    if cases.len() == 1 { "a case".to_string() } else { format!("{} cases", cases.len()) },
                    ngnomes_context::sources::cap(&cases.join("; "), 600)
                )));
            }
        }
        // Where a rejection argues from a field this function never
        // touches, it is held to every function that writes the field.
        if v == "rejected" {
            if let Some(facts) = &self.facts {
                let text = format!("{} {}", parsed.reasoning, parsed.evidence.join(" "));
                let checked: Vec<WriterQuote> = args.get("writers_checked").cloned().and_then(|c| serde_json::from_value(c).ok()).unwrap_or_default();
                if let Some(owed) = unaccounted_writers(facts, &text, &checked) {
                    return Ok(ToolResult::error(owed));
                }
            }
        }
        // A state reproduction decides by code must be one this family's
        // defects show as.
        let observable = parsed.observable.trim();
        if !observable.is_empty() && !self.family.observable_states().contains(&observable) {
            return Ok(ToolResult::error(format!("`{observable}` is not a state a {} defect shows as{}; leave `observable` out", self.family.as_str(), if self.family.observable_states().is_empty() { String::new() } else { format!(" (for this family: {})", self.family.observable_states().join(", ")) })));
        }
        // No sanitizer speaks for a logic defect: the rule does, or a
        // state the class defines, which reproduction must then observe.
        // Without a rule the point is recorded plausible either way.
        if self.family == CweFamily::Logic && v == "confirmed" && rule.is_empty() && observable.is_empty() {
            return Ok(ToolResult::error("a logic point is confirmed against a rule the project states. Quote in rule[], with its file, the passage that says what should happen: the option's or function's documentation, a header or source comment, a test, or the code that enforces the same rule on a sibling path (grep covers the whole tree). If the rule is stated only in an outside specification, name it in external_rule and submit `plausible`; if the project never promised the behaviour, submit `rejected` with the quotes that show it. One kind of logic defect needs no rule: the target sends a credential to a host the application never named, having taken the address from a peer's reply. For that, set observable to `credential-at-unnamed-peer`: the point is recorded plausible and the reproduction stage decides it by code."));
        }
        // A trigger the application chooses is a defect only if the
        // documentation allows the application to choose it.
        let application_triggered = v != "rejected" && parsed.attacker_reachable != Some(true);
        if application_triggered && contract.is_empty() && !self.reminded.swap(true, Ordering::SeqCst) {
            return Ok(ToolResult::error("the trigger is chosen by the calling application (its call order, arguments, callbacks or build options), not by input data. Search the project's documentation for the functions and the call sequence involved (grep covers the whole tree: public headers, doc/, README, man pages, examples) and quote in contract[] what it says. Set api_misuse_only when the documentation forbids what the trigger does. If the documentation is silent after a real search, submit again unchanged."));
        }
        Ok(ToolResult::finish("recorded", args))
    }
}

pub struct VerifyOutcome {
    /// Verdicts recorded by this run.
    pub verified: usize,
    /// Verdicts already in the store from an interrupted run of this scan.
    pub resumed: usize,
    /// Points whose verifier failed on the model; they stay unverified.
    pub model_errors: usize,
    pub model_off: Option<String>,
    /// Points not verified because the time budget ran low.
    pub skipped_for_time: usize,
    /// Why verification ended.
    pub stopped: String,
    pub rounds: usize,
    /// The pass ended at a ceiling lowered by seats held back for what
    /// is raised after it: the ones that stay unused go back to the queue.
    pub seats_held: bool,
}

impl VerifyOutcome {
    /// Add what a later pass of the same layer run did. `for_queue` says
    /// that the later pass spoke for the ranked queue, so its reason for
    /// stopping is the one to report.
    pub fn absorb(&mut self, more: VerifyOutcome, for_queue: bool) {
        self.verified += more.verified;
        self.model_errors += more.model_errors;
        self.skipped_for_time += more.skipped_for_time;
        self.rounds += more.rounds;
        // A pass that ended on the model ended the verification, whichever pass it was.
        if (for_queue || more.model_off.is_some()) && !more.stopped.is_empty() {
            self.stopped = more.stopped;
        }
        if more.model_off.is_some() {
            self.model_off = more.model_off;
        }
    }
}

/// Verdicts are written to the store every this many completions, so an
/// interrupted run keeps most of its strong-tier work.
const CHECKPOINT_EVERY: usize = 5;

/// Verification stops starting new points past this fraction of the budget.
pub const VERIFICATION_DEADLINE: f64 = 0.92;


/// What a reader of a point is told when its function's name alone does
/// not say which definition it is about: the file to give the facts
/// tools, which otherwise answer with the definition that stands for the
/// name. Empty when the tree defines the name once.
pub(crate) fn which_definition(graph: &Graph, p: &VulnerabilityCandidate) -> String {
    if graph.named(&p.function_name).len() < 2 {
        return String::new();
    }
    let file = p.primary_location.file.display();
    format!(" The tree defines `{}` more than once: give file \"{file}\" to function_source, path_to_entry, callers, callees and annotation to read the definition this point is about.", p.function_name)
}

/// What the facts show of the dispatches of a point's function, for its
/// verifier: the lines the per-function passes and the triage were shown.
/// Empty when the function has no arm difference.
fn arms_note(graph: &Graph, sources: &SourceCache, p: &VulnerabilityCandidate) -> String {
    let block = graph.function_of(p).map(|f| crate::generate::arms_block(sources, f)).unwrap_or_default();
    if block.is_empty() {
        block
    } else {
        format!("\n\nIn `{}`, {block}", p.function_name)
    }
}

fn point_prompt(graph: &Graph, p: &VulnerabilityCandidate) -> String {
    let path = p.function.map(|id| graph.path_to_entry(id)).unwrap_or_default();
    format!(
        "Suspicious point to verify:\ntitle: {}\nfunction: {} ({})\nfamily: {} {}\nlandmarks: {}\ndescription: {}\nexpected signal: {:?}\ngenerator score: {:.2}\nsources: {}\nstatic path from entry: {}\nproposed trigger scaffold: {}\nproposed trigger conditions: {}\n{}\nVerify it. Start with function_source and path_to_entry.{}",
        p.title,
        p.function_name,
        p.primary_location.file.display(),
        p.family.as_str(),
        p.cwe.as_ref().map(|c| c.0.clone()).unwrap_or_default(),
        p.landmarks,
        p.description,
        p.expected_signal,
        p.score,
        p.sources.join(", "),
        if path.is_empty() { "(none in static graph)".to_string() } else { path.join(" → ") },
        p.trigger_scaffold,
        p.trigger_conditions.join("; "),
        if p.family == CweFamily::Logic {
            "\nThis is a logic point: it stands or falls with a rule. Find where the project states the behaviour (grep the documentation and comments for the option, attribute or function involved), quote it in rule[], and show the path that does not enforce it. If the point is that the target sends a credential to a host the application never named (it follows an address a peer's reply gave it), no rule is needed: say so with `observable`, and the reproduction stage will decide it by what a second peer receives.\n"
        } else if p.sources.iter().any(|s| s.starts_with("history")) {
            "\nThis point was raised as a variant of a defect the project fixed elsewhere; check whether this function really repeats the mistake or already has the check the fix added.\n"
        } else if p.sources.iter().any(|s| s.starts_with("variant:")) {
            "\nThis point was raised as a variant of a defect this scan confirmed elsewhere (or in this function, about something else). Check whether this code really repeats the mistake: a function that handles the same thing correctly is not a variant.\n"
        } else if p.sources.iter().any(|s| s.starts_with("aside:")) {
            "\nAn investigation met this case and set it aside as harmless, intended or unlikely. The line it rests on was found in the function it names. The investigator's view of the consequence is not evidence: establish whether the case happens, and if it does, let severity, the trigger and the project's documents say how much it matters.\n"
        } else if p.sources.iter().any(|s| s.starts_with("hunt:")) {
            "\nThis point was raised by an investigation that read across several functions; its description carries the lines it rests on. Each line was found in the function it names, so the quotes are real: what you are checking is the inference from them.\n"
        } else {
            ""
        },
        which_definition(graph, p)
    )
}

/// Points per function taken in the first pass of the selection; the
/// remaining slots go to the rest in priority order.
const PER_FUNCTION_FIRST: usize = 3;

/// May this point still be verified? The threshold is met by the
/// generator's score or by the triage pass's estimate, whichever is
/// higher: triage can bring a point the generator undersold into reach
/// and decides the order, but it takes no point out of reach. Its
/// estimates run lower than generator scores, and a refuted point is
/// ranked last, not ruled out.
pub fn eligible(p: &VulnerabilityCandidate, min_score: f32) -> bool {
    // A finding of an investigation was argued, refuted by its own
    // author and held to quotes before it became a point: it is
    // verified whatever anyone scored it.
    p.verification.is_none() && (p.score.max(p.rank_score()) >= min_score || p.sources.iter().any(|s| s.starts_with("hunt:")))
}

/// Which points get a verifier run, as indices into `points`, in order.
/// Candidates at or above the score threshold are ranked by the
/// structural priority Layer 3 assigned before verification (score ×
/// subsystem risk × proximity to an entry point), score breaking ties,
/// so a cap that cuts inside a score band keeps the entry-near points of
/// risky subsystems rather than whichever file came first. No function
/// takes more than a few slots until every function has had its turn.
/// Points that already carry a verdict are not selected; the caller
/// lowers the cap by their number.
///
/// Each grounded lens has seats of its own. A point raised against a
/// quoted rule, or as a variant of one of the project's own fixes,
/// rests on something outside the model that raised it, and the score
/// its lens gave it was not set on the same scale as a specialist's: in
/// one ranking, a few hundred such points would wait behind thousands
/// that merely scored themselves higher. A fifth of the cap goes to the
/// best points of each such lens first.
pub fn selection(points: &[VulnerabilityCandidate], min_score: f32, cap: usize) -> Vec<usize> {
    selection_weighted(points, min_score, cap, &|_| 1.0, &HashSet::new(), 1)
}

/// `selection` with each point's priority multiplied by `weight`, which
/// is how the yield of a point's stratum so far moves seats towards the
/// strata that pay; `tried` are points a verifier run already failed on.
///
/// Findings of investigations are seated first, all of them: each was
/// argued across functions and held to quotes, and there are few. Then
/// the reserved seats of the other grounded lenses. Of the seats that
/// are then left, no CWE family takes more than one in `family_share`
/// while points of another family wait (1 = no such bound): a weight
/// tilts the ranking, and a family that confirms often (leaks, on most
/// trees) would otherwise take every round and leave the rest of the
/// tree unlooked at. The share is of what is left, not of the round:
/// with three lenses waiting, half a round is more than the queue gets.
/// Reserved seats do not count against a family: counted, the two best
/// logic points of a small round used up the family's share and the
/// third, a finding that named a known defect, went unverified behind
/// worse points of other families.
pub fn selection_weighted(points: &[VulnerabilityCandidate], min_score: f32, cap: usize, weight: &dyn Fn(&VulnerabilityCandidate) -> f64, tried: &HashSet<usize>, family_share: usize) -> Vec<usize> {
    let key = |i: usize| f64::from(points[i].priority) * weight(&points[i]);
    let mut ranked: Vec<usize> = (0..points.len()).filter(|&i| eligible(&points[i], min_score) && !tried.contains(&i)).collect();
    ranked.sort_by(|&a, &b| {
        key(b).partial_cmp(&key(a)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| points[b].rank_score().partial_cmp(&points[a].rank_score()).unwrap_or(std::cmp::Ordering::Equal))
    });
    let from = |i: usize, lens: &str| points[i].sources.iter().any(|s| s.starts_with(lens));
    // Every finding of an investigation, in rank order.
    let mut order: Vec<usize> = ranked.iter().copied().filter(|&i| from(i, INVESTIGATED)).collect();
    let mut per_function: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut first = Vec::new();
    let mut rest = Vec::new();
    for i in ranked.into_iter().filter(|&i| !from(i, INVESTIGATED)) {
        let n = per_function.entry(points[i].function_name.as_str()).or_insert(0);
        if *n < PER_FUNCTION_FIRST {
            *n += 1;
            first.push(i);
        } else {
            rest.push(i);
        }
    }
    first.extend(rest);
    let seats = cap / GROUNDED_SHARE;
    for lens in RESERVED_LENSES {
        let of_lens: Vec<usize> = first.iter().copied().filter(|&i| from(i, lens) && !order.contains(&i)).take(seats).collect();
        order.extend(of_lens);
    }
    let reserved: std::collections::HashSet<usize> = order.iter().copied().collect();
    // The family share, over what is not reserved: points past a
    // family's seats step back behind the other families' points, in
    // their order.
    let family_seats = cap.saturating_sub(order.len()).div_ceil(family_share.max(1)).max(1);
    let mut per_family: BTreeMap<CweFamily, usize> = BTreeMap::new();
    let mut waiting = Vec::new();
    for i in first.into_iter().filter(|i| !reserved.contains(i)) {
        let n = per_family.entry(points[i].family).or_insert(0);
        if *n < family_seats {
            *n += 1;
            order.push(i);
        } else {
            waiting.push(i);
        }
    }
    order.extend(waiting);
    order.truncate(cap);
    order
}

/// One family may take one in this many of a round's unreserved seats
/// while others wait: a half.
const FAMILY_SHARE: usize = 2;

/// Source prefixes of the lenses whose points rest on evidence outside
/// the model that raised them: a quoted rule, a fixing commit, lines an
/// investigation quoted and code found, a defect this scan confirmed.
const GROUNDED_LENSES: &[&str] = &["rule:", "history:", "hunt:", "variant:", "aside:"];
/// The grounded lenses that have a share of each round kept for them.
/// `aside:` is a case an investigation met and set aside as harmless:
/// its score says nothing, since the agent that raised it argued against
/// it.
const RESERVED_LENSES: &[&str] = &["rule:", "history:", "variant:", "aside:"];
/// The lens whose points are all seated: findings of investigations.
const INVESTIGATED: &str = "hunt:";
/// One seat in this many is kept for each grounded lens.
const GROUNDED_SHARE: usize = 5;

/// Who raised a point, as far as its yield goes: a lens that rests on
/// evidence outside the model, the generalist and a specialist both,
/// or one of them alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Lens {
    Grounded,
    Both,
    Generalist,
    Specialist,
}

pub fn lens(p: &VulnerabilityCandidate) -> Lens {
    let has = |prefix: &str| p.sources.iter().any(|s| s.starts_with(prefix));
    if GROUNDED_LENSES.iter().any(|l| has(l)) {
        Lens::Grounded
    } else {
        match (has("generalist") || has("ensemble"), has("specialist")) {
            (true, true) => Lens::Both,
            (true, false) => Lens::Generalist,
            _ => Lens::Specialist,
        }
    }
}

/// What a verdict is worth as a find: a confirmation one, a plausible
/// verdict half, a rejection nothing. A run that ended without a
/// verdict says nothing about the point and is not counted.
pub fn credit(v: &Verification) -> Option<f32> {
    match v.verdict? {
        Verdict::Confirmed => Some(1.0),
        Verdict::Rejected => Some(0.0),
        Verdict::Plausible if v.evidence.is_empty() && v.reasoning.starts_with("verifier ") => None,
        Verdict::Plausible => Some(0.5),
    }
}

/// What a verdict is worth to the scan: its credit as a find times the
/// point's stake (who decides the trigger, what the class does).
/// Counting finds alone sends every seat to the family that confirms
/// most often, which on a mature library is leaks and lost error codes
/// reached through the application's own mistakes; a seat is better
/// spent where a find, when there is one, matters.
pub fn value(p: &VulnerabilityCandidate) -> Option<f32> {
    let v = p.verification.as_ref()?;
    Some(credit(v)? * crate::priority::stake(p) as f32)
}

/// How often verification has found a point real so far, by stratum
/// (CWE family and lens). The share of real defects among a family's
/// points is a property of the tree being scanned: on one, half the
/// resource points hold and a tenth of the pointer ones; on another the
/// reverse. It cannot be known beforehand, so it is learned while
/// verifying, and the seats still to be given lean towards it. What a
/// find is worth is not counted here: that is the point's stake, which
/// its priority already carries, so a stratum is not rewarded twice for
/// holding the classes that matter nor once for confirming leaks.
#[derive(Debug, Default, Clone)]
pub struct Yields {
    /// Per stratum: finds, verdicts.
    strata: BTreeMap<(CweFamily, Lens), (f32, u32)>,
    real: f32,
    n: u32,
}

/// Before anything is known a stratum is taken to pay like the scan as
/// a whole, and the scan like this.
const PRIOR_YIELD: f64 = 0.3;
/// How many verdicts' worth of weight that assumption carries.
const PRIOR_WEIGHT: f64 = 4.0;
/// A stratum with few verdicts gets the benefit of the doubt, so one
/// early rejection does not starve it.
const EXPLORE: f64 = 0.15;
/// How far a stratum's record may move a point in the ranking, either
/// way. The record is a few dozen verdicts at best, and the ranking it
/// tilts already carries what is known of the point itself.
const MIN_WEIGHT: f64 = 0.67;
const MAX_WEIGHT: f64 = 1.5;

impl Yields {
    /// From the verdicts the points already carry (a resumed run).
    pub fn of(points: &[VulnerabilityCandidate]) -> Yields {
        let mut y = Yields::default();
        for p in points {
            y.record(p);
        }
        y
    }

    pub fn record(&mut self, p: &VulnerabilityCandidate) {
        let Some(found) = p.verification.as_ref().and_then(credit) else { return };
        let s = self.strata.entry((p.family, lens(p))).or_insert((0.0, 0));
        s.0 += found;
        s.1 += 1;
        self.real += found;
        self.n += 1;
    }

    /// The scan's finds per verdict so far, drawn towards the prior while verdicts are few.
    pub fn overall(&self) -> f64 {
        (f64::from(self.real) + PRIOR_YIELD * PRIOR_WEIGHT) / (f64::from(self.n) + PRIOR_WEIGHT)
    }

    /// The yield expected of a point's stratum: what it has shown, drawn
    /// towards the scan's overall yield while its verdicts are few, plus
    /// an allowance that shrinks as they come in.
    pub fn expected(&self, p: &VulnerabilityCandidate) -> f64 {
        let (real, n) = self.strata.get(&(p.family, lens(p))).copied().unwrap_or((0.0, 0));
        (f64::from(real) + self.overall() * PRIOR_WEIGHT) / (f64::from(n) + PRIOR_WEIGHT) + EXPLORE / (f64::from(n) + 1.0).sqrt()
    }

    /// The factor a point's priority is multiplied by: its stratum's
    /// expected yield against the scan's, within bounds.
    pub fn weight(&self, p: &VulnerabilityCandidate) -> f64 {
        (self.expected(p) / (self.overall() + EXPLORE)).clamp(MIN_WEIGHT, MAX_WEIGHT)
    }

    /// One line for the layer's notes: every stratum with its finds.
    pub fn describe(&self) -> String {
        let mut rows: Vec<_> = self.strata.iter().collect();
        rows.sort_by(|a, b| (b.1 .0 / b.1 .1.max(1) as f32).partial_cmp(&(a.1 .0 / a.1 .1.max(1) as f32)).unwrap_or(std::cmp::Ordering::Equal));
        rows.iter().map(|((family, lens), (found, n))| format!("{}/{:?} {:.1} of {}", family.as_str(), lens, found, n).to_lowercase()).collect::<Vec<_>>().join(", ")
    }
}

/// Has the ranking run into points that do not pay: with the window
/// full, is its mean under `min`? The window holds the recent verdicts
/// either as finds (`credit`) or as worth (`value`).
pub fn yield_low(window: &VecDeque<f32>, size: usize, min: f32) -> Option<f32> {
    if min <= 0.0 || size == 0 || window.len() < size {
        return None;
    }
    let y = window.iter().sum::<f32>() / window.len() as f32;
    (y < min).then_some(y)
}

/// What one pass of verification may seat.
#[derive(Debug, Clone, Copy)]
pub enum Seats<'a> {
    /// The ranked queue. `held_back` of the ceiling's seats are left for
    /// what the passes after verification raise (variants of what was
    /// confirmed, the questions asked again): raised after a queue that
    /// took every seat, those points would never meet a verifier.
    Queue { held_back: usize },
    /// These points and no others: the ones raised since the queue was
    /// verified. The floors on yield do not apply, since they describe
    /// the tail of the queue and these are few and grounded; the
    /// ceiling, the token budget and the layer's time do.
    Only(&'a HashSet<Uuid>),
}

/// What a pass of verification hands to the next one of the same layer
/// run, so that the next continues it: the tokens spent (the budget is
/// the scan's, not the pass's), the recent verdicts of the queue, and
/// the points a verifier run was already spent on.
#[derive(Debug, Default)]
pub struct Carry {
    pub spent: u64,
    window: VecDeque<f32>,
    worth: VecDeque<f32>,
    tried: HashSet<Uuid>,
    passes: u32,
    /// Verifier runs that ended with a verdict, and runs that failed on
    /// the model, over the passes so far: whether the model has stopped
    /// is judged on the verification as a whole.
    verified: usize,
    failed: usize,
}

/// How many of the ceiling's seats the queue leaves for what is raised
/// after it, when something will be: the share a grounded lens has of a
/// round. None when nothing follows verification or one seat is all
/// there is.
pub fn held_back(cfg: &ngnomes_core::config::DiscoveryConfig, verdicts: usize) -> usize {
    let left = cfg.max_points_verified.saturating_sub(verdicts);
    if cfg.variants == 0 || left <= 1 {
        0
    } else {
        (left / GROUNDED_SHARE).max(1)
    }
}

/// Verify in rounds. Each round takes the best points still unverified,
/// ranked by priority times the yield their stratum has shown so far,
/// and the rounds go on until something says stop: the ceiling on
/// verifications, the token budget, the layer's time, the model, an
/// empty queue, or a window of recent verdicts in which too few found a
/// defect. On a large tree a fixed number of verifications cuts inside
/// score bands where a third of the points are real; the yield says
/// when the queue has stopped paying, and the count cannot.
pub async fn run(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, points: &mut [VulnerabilityCandidate], seats: Seats<'_>, carry: &mut Carry) -> Result<VerifyOutcome> {
    let cfg = &ctx.config.discovery;
    let resumed = points.iter().filter(|p| p.verification.is_some()).count();
    let (held, only) = match seats {
        Seats::Queue { held_back } => (held_back, None),
        Seats::Only(ids) => (0, Some(ids)),
    };
    let ceiling = cfg.max_points_verified.saturating_sub(resumed).saturating_sub(held);
    if resumed > 0 && carry.passes == 0 {
        ctx.note(format!("resuming: {} verdict(s) already stored, {} point(s) still eligible", resumed, points.iter().filter(|p| eligible(p, cfg.min_score_to_verify)).count()));
    }
    carry.passes += 1;

    let root = ctx.scope.root.clone();
    let tools = read_only_tools(&root, graph, sources);
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_orchestrator::LedgeredLlm::new(ctx.clone(), Tier::Strong, 0));
    let tools = Arc::new(tools);
    let max_steps = cfg.verifier_max_steps;

    let mut out = VerifyOutcome { verified: 0, resumed, model_errors: 0, model_off: None, skipped_for_time: 0, stopped: String::new(), rounds: 0, seats_held: false };
    let policy = Arc::new(crate::policy::load(&root));
    if !policy.is_empty() {
        ctx.note(format!("the project's security policy is read from {}: {} paragraph(s) go with every point", policy.files.join(", "), policy.paragraphs.len()));
    }
    let base = VerdictFacts { graph: Arc::clone(graph), sources: Arc::clone(sources), function: None, rules: Arc::new(ctx.store.project_rules(ctx.scan)?), policy: Arc::clone(&policy) };
    let policy_brief = policy.brief();
    let model = ctx.config.llm.model_for(Tier::Strong);
    // Verdicts land in a shared copy that is checkpointed to the store
    // and copied back after every round.
    let shared: Arc<Mutex<Checkpoint>> = Arc::new(Mutex::new(Checkpoint { points: points.to_vec(), verified: 0, model_errors: 0, model_off: None, error: None, skipped: 0 }));
    let mut yields = Yields::of(points);
    let round_size = (ctx.config.pipeline.max_parallel_agents * 3).clamp(6, 30);
    let spent_before = ctx.tokens_used().total();
    let carried = carry.spent;
    loop {
        let done = out.verified;
        if done >= ceiling {
            if cfg.max_points_verified > 0 {
                // A ceiling that cuts into a queue that still pays is
                // the operator's to raise: say what it cut.
                let paying = if carry.window.len() >= 10 { format!(", with {:.0}% of the last {} verdicts finding a defect", carry.window.iter().sum::<f32>() / carry.window.len() as f32 * 100.0, carry.window.len()) } else { String::new() };
                out.stopped = format!("the ceiling of {} verification(s) was reached{paying}", cfg.max_points_verified);
                out.seats_held = held > 0;
            }
            break;
        }
        let spent = carried + ctx.tokens_used().total().saturating_sub(spent_before);
        if cfg.verify_token_budget > 0 && spent >= cfg.verify_token_budget {
            out.stopped = format!("the verification budget of {}k tokens was spent", cfg.verify_token_budget / 1000);
            break;
        }
        if ctx.past(VERIFICATION_DEADLINE) {
            out.stopped = "the layer's time ran low".into();
            break;
        }
        if only.is_none() {
            if let Some(y) = yield_low(&carry.window, cfg.verify_yield_window, cfg.verify_min_yield) {
                out.stopped = format!("the last {} verdicts found a defect in {:.0}% of the points, under the floor of {:.0}%", carry.window.len(), y * 100.0, cfg.verify_min_yield * 100.0);
                break;
            }
            if let Some(y) = yield_low(&carry.worth, cfg.verify_yield_window, cfg.verify_min_worth) {
                out.stopped = format!("the last {} verdicts were worth {:.3} each on average, under the floor of {:.3}: what is still being found is not of a kind that matters", carry.worth.len(), y, cfg.verify_min_worth);
                break;
            }
        }
        let seats = round_size.min(ceiling - done);
        // Not to be seated: what a run was already spent on, and, in a
        // pass over named points, every other point.
        let passed_over: HashSet<usize> = points.iter().enumerate().filter(|(_, p)| carry.tried.contains(&p.id) || only.map(|ids| !ids.contains(&p.id)).unwrap_or(false)).map(|(i, _)| i).collect();
        let order = selection_weighted(points, cfg.min_score_to_verify, seats, &|p| yields.weight(p), &passed_over, FAMILY_SHARE);
        if order.is_empty() {
            out.stopped = if only.is_some() { "every point raised after the queue was verified".into() } else { "every eligible point was verified".into() };
            break;
        }
        out.rounds += 1;
        carry.tried.extend(order.iter().map(|&i| points[i].id));
        let arms = |p: &VulnerabilityCandidate| if cfg.arm_differences { arms_note(graph, sources, p) } else { String::new() };
        let jobs: Vec<(usize, String, String, CweFamily, VerdictFacts)> = order
            .iter()
            .map(|&i| (i, format!("{}{}{policy_brief}", point_prompt(graph, &points[i]), arms(&points[i])), format!("verify: {} / {}", points[i].function_name, points[i].family.as_str()), points[i].family, VerdictFacts { function: points[i].function, ..base.clone() }))
            .collect();
        let (llm2, tools2, shared2, ctx2, model2, root2) = (Arc::clone(&llm), Arc::clone(&tools), Arc::clone(&shared), ctx.clone(), model.clone(), root.clone());
        let pool = ctx.pool("verification");
        let _ = pool
            .run_all(jobs, move |(i, prompt, label, family, facts)| {
                let (llm, tools, shared, ctx, model, root) = (Arc::clone(&llm2), Arc::clone(&tools2), Arc::clone(&shared2), ctx2.clone(), model2.clone(), root2.clone());
                async move {
                    if ctx.past(VERIFICATION_DEADLINE) {
                        shared.lock().unwrap().skipped += 1;
                        return Ok(());
                    }
                    // A run that ends without a verdict leaves the point
                    // unassessed on its way to reproduction: it gets one more.
                    let mut r = attempt(&llm, &tools, &root, family, &facts, max_steps, &label, &ctx, &prompt).await;
                    if matches!(&r, Ok(run) if !matches!(run.outcome, AgentOutcome::Finished(_))) && !ctx.past(VERIFICATION_DEADLINE) {
                        r = attempt(&llm, &tools, &root, family, &facts, max_steps, &label, &ctx, &prompt).await;
                    }
                    let mut cp = shared.lock().unwrap();
                    match r {
                        Ok(run) => {
                            apply(&mut cp.points[i], run, model);
                            cp.verified += 1;
                            if cp.verified % CHECKPOINT_EVERY == 0 {
                                if let Err(e) = ctx.store.replace_candidates(ctx.scan, cp.points.clone()) {
                                    ctx.note(format!("verification checkpoint not written: {e}"));
                                }
                            }
                        }
                        Err(e) => match crate::model_gate(&e) {
                            Some(m) => {
                                cp.model_errors += 1;
                                if cp.model_off.is_none() {
                                    cp.model_off = Some(m);
                                }
                            }
                            None => {
                                if cp.error.is_none() {
                                    cp.error = Some(e);
                                }
                            }
                        },
                    }
                    Ok::<(), ngnomes_core::error::Error>(())
                }
            })
            .await;
        // What the round found moves the seats of the next.
        let mut cp = shared.lock().unwrap();
        for &i in &order {
            if points[i].verification.is_none() {
                // The floors watch the queue: what a pass over named points finds is kept out of them.
                if let (None, Some(c), Some(w)) = (only, cp.points[i].verification.as_ref().and_then(credit), value(&cp.points[i])) {
                    carry.window.push_back(c);
                    carry.worth.push_back(w);
                    while carry.window.len() > cfg.verify_yield_window.max(1) {
                        carry.window.pop_front();
                        carry.worth.pop_front();
                    }
                }
                yields.record(&cp.points[i]);
            }
        }
        points.clone_from_slice(&cp.points);
        out.verified = cp.verified;
        out.model_errors = cp.model_errors;
        out.skipped_for_time = cp.skipped;
        if let Some(e) = cp.error.take() {
            return Err(e);
        }
        if crate::generate::model_stopped(carry.verified + cp.verified, carry.failed + cp.model_errors) {
            out.model_off = cp.model_off.clone();
            out.stopped = "the model stopped answering".into();
            break;
        }
    }
    carry.spent = carried + ctx.tokens_used().total().saturating_sub(spent_before);
    carry.verified += out.verified;
    carry.failed += out.model_errors;
    if out.verified > 0 {
        // Every verdict is in the store before anything else runs: the
        // checkpoints inside a round leave the last few in memory.
        ctx.store.replace_candidates(ctx.scan, points.to_vec())?;
        ctx.note(format!("verification: {} round(s); stopped because {}; finds by family and lens: {}", out.rounds, out.stopped, yields.describe()));
    }
    Ok(out)
}

/// One verifier run, with its own finishing tool.
#[allow(clippy::too_many_arguments)]
async fn attempt(llm: &Arc<dyn ngnomes_llm::LlmProvider>, tools: &[Arc<dyn Tool>], root: &Path, family: CweFamily, facts: &VerdictFacts, max_steps: u32, label: &str, ctx: &LayerContext, prompt: &str) -> Result<ngnomes_agent::AgentRun> {
    let mut tools = tools.to_vec();
    tools.push(Arc::new(SubmitVerdict::new(root.to_path_buf(), family).with_facts(facts.clone())));
    let agent = AgentLoop::new(Arc::clone(llm), tools, AgentConfig { max_steps, ..AgentConfig::default() }.nudged(2).labelled(label.to_string()).observed(ctx.agent_observer()).steered(ctx.agent_steering()));
    agent.run(VERIFIER_SYSTEM, prompt).await
}

struct Checkpoint {
    points: Vec<VulnerabilityCandidate>,
    verified: usize,
    model_errors: usize,
    model_off: Option<String>,
    error: Option<ngnomes_core::error::Error>,
    skipped: usize,
}

/// Record the verifier's outcome on the point.
fn apply(p: &mut VulnerabilityCandidate, run: ngnomes_agent::AgentRun, model: String) {
    p.verification = Some(match run.outcome {
        AgentOutcome::Finished(v) => {
            let j: VerdictJson = serde_json::from_value(v).unwrap_or_default();
            let verdict = match j.verdict.as_str() {
                "confirmed" => Verdict::Confirmed,
                "rejected" => Verdict::Rejected,
                _ => Verdict::Plausible,
            };
            if !j.corrected_description.trim().is_empty() {
                p.description = j.corrected_description.clone();
            }
            if !j.trigger_scaffold.trim().is_empty() {
                p.trigger_scaffold = j.trigger_scaffold.clone();
            }
            if !j.trigger_conditions.is_empty() {
                p.trigger_conditions = j.trigger_conditions.clone();
            }
            if !j.severity.trim().is_empty() {
                p.severity = severity(&j.severity);
            }
            let verdict = logic_verdict(p.family, verdict, &j.rule);
            Verification {
                verdict: Some(verdict),
                evidence: j.evidence,
                reachability_path: j.reachability_path,
                corrected: !j.corrected_description.trim().is_empty(),
                reasoning: j.reasoning,
                confidence: j.confidence.clamp(0.0, 1.0),
                attacker_reachable: j.attacker_reachable.unwrap_or(false),
                api_misuse_only: j.api_misuse_only.unwrap_or(false),
                contract: j.contract,
                rule: j.rule,
                external_rule: ngnomes_context::sources::cap(j.external_rule.trim(), 300),
                observable: if p.family.observable_states().contains(&j.observable.trim()) && verdict != Verdict::Rejected { j.observable.trim().to_string() } else { String::new() },
                predicted_report: if verdict == Verdict::Rejected { String::new() } else { ReportKind::canonical(&j.predicted_report).filter(|name| report_fits(p.family, name)).unwrap_or_default() },
                fault_only: j.fault_only.unwrap_or(false),
                policy: if verdict == Verdict::Rejected { Vec::new() } else { j.policy },
                configuration: ngnomes_context::sources::cap(j.configuration.trim(), 300),
                remaining_cases: if verdict == Verdict::Rejected { j.remaining_cases.iter().map(|c| ngnomes_context::sources::cap(c.trim(), 300)).filter(|c| !c.is_empty()).take(6).collect() } else { Vec::new() },
                challenge: None,
                model,
                agent_steps: run.steps,
            }
        }
        AgentOutcome::Answered(text) => Verification { verdict: Some(Verdict::Plausible), reasoning: format!("verifier stopped without a verdict: {}", text.chars().take(500).collect::<String>()), confidence: 0.3, model, agent_steps: run.steps, ..Default::default() },
        AgentOutcome::StepsExhausted => Verification { verdict: Some(Verdict::Plausible), reasoning: "verifier exhausted its step budget without a verdict".into(), confidence: 0.3, model, agent_steps: run.steps, ..Default::default() },
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(function: &str, score: f32, priority: u32) -> VulnerabilityCandidate {
        use ngnomes_core::domain::{CodeLocation, CweFamily, ExpectedSignal, Severity};
        VulnerabilityCandidate {
            id: uuid::Uuid::new_v4(),
            title: format!("bug in {function}"),
            cwe: None,
            family: CweFamily::Spatial,
            severity: Severity::Medium,
            primary_location: CodeLocation { file: std::path::PathBuf::from("a.c"), line_start: 1, line_end: 2 },
            function: None,
            function_name: function.into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Asan,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority,
            triage: None, trigger: Default::default(),
            created_at: 0,
        }
    }

    /// A name can have a definition in each of several files. The lines
    /// quoted from it say which one is meant, the tools read the one a
    /// point names by its file, and a reader of the point is told to ask
    /// for that file.
    #[test]
    fn the_lines_quoted_say_which_definition_is_meant() {
        let root = std::env::temp_dir().join(format!("ngnomes-twins-{}", uuid::Uuid::new_v4()));
        let files = [
            ("src/cfg.c", "int cfg_same(const struct cfg *a, const struct cfg *b)\n{\n    return a->port == b->port\n        && a->verify == b->verify;\n}\nint only_here(void) { return 0; }\n"),
            ("src/compat.c", "static int cfg_same(const struct cfg *a, const struct cfg *b)\n{\n    int same = 1;\n    if (a->port != b->port)\n        same = 0;\n    if (a->depth != b->depth)\n        same = 0;\n    return same;\n}\n"),
        ];
        for (p, body) in files {
            std::fs::create_dir_all(root.join(p).parent().unwrap()).unwrap();
            std::fs::write(root.join(p), body).unwrap();
        }
        let facts = ngnomes_analysis::extract::extract_texts(&files.map(|(p, body)| (PathBuf::from(p), body.as_bytes().to_vec())));
        let graph = Graph::of(facts.functions, vec![]);
        let sources = SourceCache::new(root.clone());
        let file = |f: Option<&FunctionRecord>| f.map(|f| f.file.to_string_lossy().into_owned());
        assert_eq!(file(graph.find("cfg_same")), Some("src/compat.c".into()), "the longer stands for the name");
        assert_eq!(file(holder(&graph, &sources, "cfg_same", &["return a->port == b->port"])), Some("src/cfg.c".into()));
        assert_eq!(file(holder(&graph, &sources, " cfg_same ", &["if (a->depth   != b->depth)"])), Some("src/compat.c".into()));
        assert_eq!(file(holder(&graph, &sources, "cfg_same", &["return a->port == b->port", "if (a->depth != b->depth)"])), None, "no one definition holds both");
        assert_eq!(file(holder(&graph, &sources, "cfg_same", &[])), Some("src/compat.c".into()), "with no quote, the name's stand-in");
        for given in ["src/cfg.c", "./src/cfg.c", "cfg.c"] {
            assert_eq!(file(graph.find_in("cfg_same", Some(given))), Some("src/cfg.c".into()), "{given}");
        }
        assert_eq!(file(graph.find_in("cfg_same", Some("fg.c"))), Some("src/compat.c".into()), "a file is matched by whole components");
        assert_eq!(file(graph.find_in("cfg_same", None)), Some("src/compat.c".into()));

        let mut p = point("cfg_same", 0.5, 1);
        p.primary_location.file = PathBuf::from("src/cfg.c");
        assert!(which_definition(&graph, &p).contains("give file \"src/cfg.c\" to function_source"), "{}", which_definition(&graph, &p));
        assert!(point_prompt(&graph, &p).ends_with(&which_definition(&graph, &p)));
        assert_eq!(which_definition(&graph, &point("only_here", 0.5, 1)), "", "a name defined once needs no file");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn selection_ranks_by_priority_then_score_and_spreads_across_functions() {
        let points = vec![
            point("a", 0.5, 40), // 0
            point("a", 0.5, 39), // 1
            point("a", 0.5, 38), // 2
            point("a", 0.5, 37), // 3  fourth of `a`: deferred behind other functions
            point("b", 0.3, 36), // 4
            point("c", 0.4, 10), // 5  low priority but still ahead of a's fourth? no: rest keeps priority order
            point("d", 0.1, 90), // 6  below the threshold
            point("b", 0.3, 36), // 7  tie with 4: equal score, stable order
        ];
        let order = selection(&points, 0.15, 10);
        assert_eq!(order, vec![0, 1, 2, 4, 7, 5, 3]);
        assert_eq!(selection(&points, 0.15, 4), vec![0, 1, 2, 4]);
        assert!(selection(&points, 0.15, 0).is_empty());
    }

    fn tree() -> PathBuf {
        let root = std::env::temp_dir().join(format!("ngnomes-contract-{}", uuid::Uuid::new_v4()));
        for (p, body) in [("lib/api.h", "/* Creates a child parser. */\nP child(P parent);\n"), ("doc/reference.html", "<p>Please free children\n   <em>prior to</em> freeing their parent. Parent parsers\n   must outlive subparsers.</p>\n")] {
            let full = root.join(p);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, body).unwrap();
        }
        root
    }

    fn verdict(reachable: bool, misuse: bool, contract: Value) -> Value {
        json!({"verdict": "confirmed", "evidence": ["free(p)"], "reasoning": "r", "confidence": 0.9, "attacker_reachable": reachable, "api_misuse_only": misuse, "contract": contract})
    }

    /// The line between a bug and a vulnerability is the project's:
    /// a verdict may quote the project's security policy against a
    /// point, and only that document, verbatim.
    #[tokio::test]
    async fn a_verdict_may_quote_the_projects_own_security_policy() {
        let root = tree();
        std::fs::write(root.join("SECURITY.md"), "# Security\n\n## What is not a vulnerability\n\nA crash that needs a debug build is treated as a bug, not as a security vulnerability.\n").unwrap();
        let policy = Arc::new(crate::policy::load(&root));
        assert_eq!(policy.files, vec!["SECURITY.md".to_string()]);
        let facts = VerdictFacts { graph: Arc::new(Graph::empty()), sources: Arc::new(SourceCache::new(root.clone())), function: None, rules: Arc::new(vec![]), policy };
        let with = |file: &str, quote: &str| {
            let mut v = verdict(true, false, json!([]));
            v["policy"] = json!([{"file": file, "quote": quote}]);
            v["fault_only"] = json!(true);
            v["configuration"] = json!("built with debugging on");
            v
        };
        let tool = || SubmitVerdict::new(root.clone(), CweFamily::Pointer).with_facts(facts.clone());
        let ok = tool().call(with("SECURITY.md", "A crash that needs a debug build is treated as a bug, not as a security vulnerability.")).await.unwrap();
        assert!(ok.finish.is_some(), "{}", ok.content);
        let invented = tool().call(with("SECURITY.md", "Crashes are never security vulnerabilities in this project.")).await.unwrap();
        assert!(invented.finish.is_none() && invented.content.contains("policy 1: the quote does not occur in `SECURITY.md`"), "{}", invented.content);
        let elsewhere = tool().call(with("doc/reference.html", "Parent parsers must outlive subparsers.")).await.unwrap();
        assert!(elsewhere.finish.is_none() && elsewhere.content.contains("is not the project's security policy (its policy is in SECURITY.md)"), "{}", elsewhere.content);

        // What the record keeps: the policy passage, the fault, the configuration; and what follows from them.
        let mut p = point("f", 0.5, 1);
        apply(&mut p, ngnomes_agent::AgentRun { outcome: AgentOutcome::Finished(ok.finish.unwrap()), transcript: vec![], steps: 3, tool_calls: 2, usage: Default::default() }, "m".into());
        let v = p.verification.as_ref().unwrap();
        assert!(p.out_of_policy() && v.fault_only && v.configuration == "built with debugging on" && v.policy[0].file == "SECURITY.md");
        assert_eq!(p.decided_by(), ngnomes_core::domain::Trigger::Fault, "a failed allocation is not input, whatever else is said");
        let mut plain = point("f", 0.5, 1);
        apply(&mut plain, ngnomes_agent::AgentRun { outcome: AgentOutcome::Finished(verdict(true, false, json!([]))), transcript: vec![], steps: 3, tool_calls: 2, usage: Default::default() }, "m".into());
        assert!(crate::priority::stake(&p) < crate::priority::stake(&plain) / 2.0, "out of policy and fault-only: behind the ones that are neither");
        std::fs::remove_dir_all(&root).ok();
    }

    /// A verdict that does not reject names the report its claim
    /// predicts from the list the reproduction stage reads runs as, and
    /// the record keeps it as the list spells it. A name off the list is
    /// refused, a rejection predicts nothing, and a logic point predicts
    /// the assertion of its rule or no report.
    #[tokio::test]
    async fn a_verdict_names_the_report_its_claim_predicts_from_the_list() {
        let root = tree();
        let tool = || SubmitVerdict::new(root.clone(), CweFamily::Spatial);
        let with = |verdict: &str, report: &str| {
            let mut v = json!({"verdict": verdict, "evidence": ["p += sizeof(*g)"], "reasoning": "r", "confidence": 0.8, "attacker_reachable": true, "api_misuse_only": false, "predicted_report": report});
            if verdict == "rejected" {
                v["remaining_cases"] = json!([]);
            }
            v
        };
        let off = tool().call(with("confirmed", "alignment fault")).await.unwrap();
        assert!(off.finish.is_none() && off.content.contains("`alignment fault` is not a report") && off.content.contains("ubsan misaligned") && off.content.contains("none"), "{}", off.content);
        let recorded = |args: Value| {
            let mut p = point("f", 0.5, 1);
            apply(&mut p, ngnomes_agent::AgentRun { outcome: AgentOutcome::Finished(args), transcript: vec![], steps: 3, tool_calls: 2, usage: Default::default() }, "m".into());
            p.verification.unwrap().predicted_report
        };
        for (verdict, report, kept) in [("confirmed", " UBSan  misaligned", "ubsan misaligned"), ("plausible", "none", "none"), ("confirmed", "", "")] {
            let r = tool().call(with(verdict, report)).await.unwrap();
            let args = r.finish.unwrap_or_else(|| panic!("{verdict} {report}: {}", r.content));
            assert_eq!(recorded(args), kept, "{verdict} {report}");
        }
        let rejected = tool().call(with("rejected", "alignment fault")).await.unwrap();
        assert_eq!(recorded(rejected.finish.expect("a rejection is not held to a prediction")), "");
        // A decision that does not hold corrupts nothing: a logic point
        // predicts the assertion of its rule, or no report.
        let logic = || SubmitVerdict::new(root.clone(), CweFamily::Logic);
        let mut memory = with("plausible", "asan heap-buffer-overflow");
        memory["external_rule"] = json!("RFC 6265 section 5.2.5");
        let r = logic().call(memory.clone()).await.unwrap();
        assert!(r.finish.is_none() && r.content.contains("a logic defect corrupts nothing") && r.content.contains("`asan heap-buffer-overflow` would be another defect"), "{}", r.content);
        memory["predicted_report"] = json!("assertion");
        assert!(logic().call(memory.clone()).await.unwrap().finish.is_some());
        let mut p = point("f", 0.5, 1);
        p.family = CweFamily::Logic;
        memory["predicted_report"] = json!("asan heap-buffer-overflow");
        apply(&mut p, ngnomes_agent::AgentRun { outcome: AgentOutcome::Finished(memory), transcript: vec![], steps: 3, tool_calls: 2, usage: Default::default() }, "m".into());
        assert_eq!(p.verification.unwrap().predicted_report, "", "nor is one recorded");
        std::fs::remove_dir_all(&root).ok();
    }

    /// The verifier is shown how a report's name reads by one example of
    /// each sanitizer the builds run, each on the list and in its tool's
    /// words, so that no one kind is offered as the answer.
    #[test]
    fn the_predicted_report_is_described_by_one_example_of_each_tool() {
        let root = tree();
        let spec = SubmitVerdict::new(root.clone(), CweFamily::Spatial).spec();
        std::fs::remove_dir_all(&root).ok();
        let described = spec.parameters["properties"]["predicted_report"]["description"].as_str().unwrap().to_string();
        let tools: HashSet<&str> = ngnomes_core::domain::REPORT_KINDS.iter().map(|k| k.tool).filter(|t| *t != "assertion").collect();
        let shown: Vec<&ReportKind> = PREDICTED_EXAMPLES.iter().map(|n| ReportKind::named(n).unwrap_or_else(|| panic!("{n} is no report on the list"))).collect();
        assert_eq!(shown.iter().map(|k| k.tool).collect::<HashSet<_>>(), tools, "one example of each tool");
        assert_eq!(shown.len(), tools.len(), "and no more");
        for k in shown {
            assert!(described.contains(&format!("`{}` for \"{}\"", k.name(), k.says)), "{described}");
        }
        assert!(described.contains("`assertion`") && described.contains("`none`"), "{described}");
    }

    /// A rule stated outside the tree is named as its own specification
    /// numbers it: the verifier is shown several kinds of specification,
    /// and no one specification or section of one as the form.
    #[test]
    fn an_outside_rule_is_described_by_no_one_specification() {
        let root = tree();
        let spec = SubmitVerdict::new(root.clone(), CweFamily::Logic).spec();
        std::fs::remove_dir_all(&root).ok();
        let external = spec.parameters["properties"]["external_rule"]["description"].as_str().unwrap().to_string();
        let kinds = ["RFC", "C standard", "POSIX", "W3C"].iter().filter(|k| external.contains(**k)).count();
        let numbered = external.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_digit()));
        assert!(kinds > 1 && !numbered && !external.contains("<number>"), "{external}");
    }

    #[tokio::test]
    async fn an_application_chosen_trigger_is_asked_once_for_the_documentation() {
        let root = tree();
        // Input decides the trigger: nothing is asked.
        assert!(SubmitVerdict::new(root.clone(), CweFamily::Temporal).call(verdict(true, false, json!([]))).await.unwrap().finish.is_some());
        // The application decides it and no documentation is quoted: one reminder, then the submission stands.
        let tool = SubmitVerdict::new(root.clone(), CweFamily::Temporal);
        let first = tool.call(verdict(false, false, json!([]))).await.unwrap();
        assert!(first.finish.is_none() && first.content.contains("contract[]"), "{}", first.content);
        assert!(tool.call(verdict(false, false, json!([]))).await.unwrap().finish.is_some());
        // A rejection is never asked.
        let mut rejected = verdict(false, false, json!([]));
        rejected["verdict"] = json!("rejected");
        rejected["remaining_cases"] = json!([]);
        assert!(SubmitVerdict::new(root.clone(), CweFamily::Temporal).call(rejected).await.unwrap().finish.is_some());
        let _ = std::fs::remove_dir_all(root);
    }

    /// A rejection says the code prevents the defect. One that names a
    /// case the code does not cover, and calls it harmless, is refused:
    /// consequences are for the severity, the trigger and the policy
    /// quotes to carry, and only the project's documentation makes a
    /// behaviour intended.
    #[tokio::test]
    async fn a_rejection_is_about_the_code_not_about_consequences() {
        let root = tree();
        let rejected = |cases: Option<Value>, contract: Value| {
            let mut v = verdict(false, false, contract);
            v["verdict"] = json!("rejected");
            v["evidence"] = json!(["if (!conn->tls) return 0;"]);
            if let Some(c) = cases {
                v["remaining_cases"] = c;
            }
            v
        };
        // The cases must be stated, even when there are none.
        let tool = SubmitVerdict::new(root.clone(), CweFamily::Logic);
        let unstated = tool.call(rejected(None, json!([]))).await.unwrap();
        assert!(unstated.finish.is_none() && unstated.content.contains("Add remaining_cases[]"), "{}", unstated.content);
        assert!(tool.call(rejected(Some(json!([])), json!([]))).await.unwrap().finish.is_some());
        assert!(tool.call(rejected(Some(json!(["", "  "])), json!([]))).await.unwrap().finish.is_some(), "blank entries name no case");
        // A case left open and judged harmless: not a rejection.
        let open = tool.call(rejected(Some(json!(["a transfer that asked for no TLS reuses the upgraded connection; it has no requirement that could be weakened"])), json!([]))).await.unwrap();
        assert!(open.finish.is_none() && open.content.contains("you name a case in which the code does not prevent what the point describes") && open.content.contains("Submit `confirmed`"), "{}", open.content);
        // The project's own documentation can make it intended, and the quote must be in its file.
        let documented = json!([{"file": "doc/reference.html", "quote": "Parent parsers must outlive subparsers."}]);
        let done = tool.call(rejected(Some(json!(["a child freed after its parent"])), documented)).await.unwrap();
        assert!(done.finish.is_some(), "{}", done.content);
        let misquoted = json!([{"file": "doc/reference.html", "quote": "children may be freed at any time"}]);
        assert!(tool.call(rejected(Some(json!(["a child freed after its parent"])), misquoted)).await.unwrap().finish.is_none());
        // The cases are kept with the verdict; a confirmation carries none.
        let mut p = point("f", 0.5, 1);
        let args = rejected(Some(json!(["a child freed after its parent"])), json!([{"file": "doc/reference.html", "quote": "Parent parsers must outlive subparsers."}]));
        apply(&mut p, ngnomes_agent::AgentRun { outcome: AgentOutcome::Finished(args), transcript: vec![], steps: 3, tool_calls: 2, usage: Default::default() }, "m".into());
        assert_eq!(p.verification.as_ref().unwrap().remaining_cases, vec!["a child freed after its parent"]);

        // What is checked is what is recorded. A case written as an object is a case all the same.
        let as_object = tool.call(rejected(Some(json!([{"case": "a transfer that asked for no TLS reuses the upgraded connection", "judgement": "harmless"}])), json!([]))).await.unwrap();
        assert!(as_object.finish.is_none() && as_object.content.contains("you name a case"), "{}", as_object.content);
        // A null list and a yes-or-no written as a word are read as meant, here and in the record.
        let mut loose = rejected(Some(json!([])), json!([]));
        (loose["policy"], loose["fault_only"], loose["contract"]) = (Value::Null, json!("false"), Value::Null);
        let accepted = tool.call(loose.clone()).await.unwrap();
        assert!(accepted.finish.is_some(), "{}", accepted.content);
        let mut p = point("f", 0.5, 1);
        apply(&mut p, ngnomes_agent::AgentRun { outcome: AgentOutcome::Finished(accepted.finish.unwrap()), transcript: vec![], steps: 3, tool_calls: 2, usage: Default::default() }, "m".into());
        let recorded = p.verification.as_ref().unwrap();
        assert_eq!((recorded.verdict, recorded.evidence.len(), recorded.unassessed()), (Some(Verdict::Rejected), 1, false));
        // What cannot be read is refused with the reason, not accepted and recorded as something else.
        let mut bent = rejected(Some(json!([])), json!([]));
        bent["contract"] = json!("none");
        let refused = tool.call(bent).await.unwrap();
        assert!(refused.finish.is_none() && refused.content.contains("cannot be read as submitted"), "{}", refused.content);
        let mut unnamed = rejected(Some(json!([])), json!([]));
        unnamed["verdict"] = json!("probably fine");
        assert!(tool.call(unnamed).await.unwrap().finish.is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn a_contract_quote_must_occur_in_its_file() {
        let root = tree();
        let tool = SubmitVerdict::new(root.clone(), CweFamily::Temporal);
        let bad = json!([
            {"file": "doc/reference.html", "quote": "Children may be freed in any order."},
            {"file": "doc/missing.html", "quote": "Parent parsers must outlive subparsers."},
            {"file": "../outside.txt", "quote": "Parent parsers must outlive subparsers."},
            {"file": "lib/api.h", "quote": "child"}
        ]);
        let refused = tool.call(verdict(false, true, bad)).await.unwrap();
        assert!(refused.finish.is_none());
        for needle in ["contract 1: the quote does not occur in `doc/reference.html`", "contract 2:", "contract 3:", "contract 4: quote the passage"] {
            assert!(refused.content.contains(needle), "{needle}: {}", refused.content);
        }
        // Line breaks of the document do not matter; the passage does.
        let good = json!([{"file": "doc/reference.html", "quote": "Parent parsers must outlive subparsers."}]);
        let accepted = tool.call(verdict(false, true, good)).await.unwrap().finish.expect("accepted");
        let mut p = point("free_parser", 0.5, 10);
        apply(&mut p, ngnomes_agent::AgentRun { outcome: AgentOutcome::Finished(accepted), transcript: vec![], steps: 3, tool_calls: 3, usage: Default::default() }, "m".into());
        assert!(p.documented_misuse());
        assert_eq!(p.verification.unwrap().contract[0].file, "doc/reference.html");
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn a_logic_point_is_confirmed_only_against_a_quoted_rule() {
        let root = tree();
        let logic = |rule: Value, v: &str| {
            let mut j = verdict(true, false, json!([]));
            j["verdict"] = json!(v);
            j["rule"] = rule;
            j
        };
        let tool = SubmitVerdict::new(root.clone(), CweFamily::Logic);
        // No rule: refused every time, not once.
        for _ in 0..2 {
            let refused = tool.call(logic(json!([]), "confirmed")).await.unwrap();
            assert!(refused.finish.is_none() && refused.content.contains("rule[]"), "{}", refused.content);
        }
        // No rule, but a state the reproduction stage decides by code:
        // accepted, and recorded plausible until it is observed.
        let mut by_state = logic(json!([]), "confirmed");
        by_state["observable"] = json!("credential-at-unnamed-peer");
        let accepted = tool.call(by_state.clone()).await.unwrap();
        assert!(accepted.finish.is_some(), "{}", accepted.content);
        assert_eq!(logic_verdict(CweFamily::Logic, Verdict::Confirmed, &[]), Verdict::Plausible);
        // Not a state this family's defects show as.
        by_state["observable"] = json!("write-outside-object");
        let refused = tool.call(by_state).await.unwrap();
        assert!(refused.finish.is_none() && refused.content.contains("is not a state a logic defect shows as"), "{}", refused.content);
        // A rule that is not in its file is no rule.
        let refused = tool.call(logic(json!([{"file": "doc/reference.html", "quote": "Children may be freed in any order."}]), "confirmed")).await.unwrap();
        assert!(refused.finish.is_none() && refused.content.contains("rule 1: the quote does not occur"), "{}", refused.content);
        // Quoted from the tree: confirmed, and the rule travels with the verdict.
        let good = json!([{"file": "doc/reference.html", "quote": "Parent parsers must outlive subparsers."}]);
        let accepted = tool.call(logic(good, "confirmed")).await.unwrap().finish.expect("accepted");
        let mut p = point("free_parser", 0.5, 10);
        p.family = CweFamily::Logic;
        apply(&mut p, ngnomes_agent::AgentRun { outcome: AgentOutcome::Finished(accepted), transcript: vec![], steps: 3, tool_calls: 3, usage: Default::default() }, "m".into());
        assert_eq!(p.verdict(), Some(Verdict::Confirmed));
        assert_eq!(p.verification.as_ref().unwrap().rule[0].file, "doc/reference.html");
        // Only an outside specification: plausible stands, with the specification named.
        let mut outside = logic(json!([]), "plausible");
        outside["external_rule"] = json!("RFC 6265 section 5.2.5");
        let accepted = tool.call(outside).await.unwrap().finish.expect("plausible needs no rule");
        let mut q = point("parse_cookie", 0.5, 10);
        q.family = CweFamily::Logic;
        apply(&mut q, ngnomes_agent::AgentRun { outcome: AgentOutcome::Finished(accepted), transcript: vec![], steps: 3, tool_calls: 3, usage: Default::default() }, "m".into());
        assert_eq!((q.verdict(), q.verification.as_ref().unwrap().external_rule.as_str()), (Some(Verdict::Plausible), "RFC 6265 section 5.2.5"));
        // Whatever reached `apply`, code keeps an unquoted logic point from being confirmed.
        assert_eq!(logic_verdict(CweFamily::Logic, Verdict::Confirmed, &[]), Verdict::Plausible);
        assert_eq!(logic_verdict(CweFamily::Spatial, Verdict::Confirmed, &[]), Verdict::Confirmed);
        // Other families are not asked for a rule.
        assert!(SubmitVerdict::new(root.clone(), CweFamily::Spatial).call(logic(json!([]), "confirmed")).await.unwrap().finish.is_some());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn grounded_lenses_have_seats_of_their_own() {
        let mut points: Vec<VulnerabilityCandidate> = (0..20).map(|i| point(&format!("f{i}"), 0.9, 100 - i as u32)).collect();
        let mut ruled = point("r", 0.3, 5);
        ruled.sources = vec!["rule:abc".into()];
        let mut variant = point("h", 0.3, 4);
        variant.sources = vec!["specialist:spatial".into(), "history:def".into()];
        let mut ruled2 = point("r2", 0.3, 3);
        ruled2.sources = vec!["rule:xyz".into()];
        points.extend([ruled, variant, ruled2]);
        // Ten seats: two for each grounded lens, taken by its best points, the rest by rank.
        let order = selection(&points, 0.15, 10);
        assert_eq!(order, vec![20, 22, 21, 0, 1, 2, 3, 4, 5, 6]);
        // Too few seats to share: plain rank.
        assert_eq!(selection(&points, 0.15, 4), vec![0, 1, 2, 3]);
        // Nothing grounded: nothing changes.
        assert_eq!(selection(&points[..20], 0.15, 5), vec![0, 1, 2, 3, 4]);
    }

    /// A round of six in a function that takes decisions: the best
    /// points are all of one family. Every finding of an investigation
    /// is seated, the reserved seats do not use up the family's share,
    /// and the share then lets the family's next best in before a worse
    /// point of another family.
    #[test]
    fn findings_of_investigations_are_always_seated() {
        let mk = |name: &str, family: CweFamily, priority: u32, source: &str, score: f32| {
            let mut p = point(name, score, priority);
            p.family = family;
            p.sources = vec![source.to_string()];
            p
        };
        let points = vec![
            mk("case", CweFamily::Logic, 95, "hunt:decision", 0.45),    // 0
            mk("prefix", CweFamily::Logic, 60, "rule:11c0", 0.5),       // 1
            mk("maxage", CweFamily::Logic, 52, "rule:e7d1", 0.5),       // 2
            mk("suffix", CweFamily::Logic, 43, "hunt:decision", 0.35),  // 3
            mk("path", CweFamily::Logic, 35, "rule:d507", 0.5),         // 4
            mk("freed", CweFamily::Temporal, 33, "specialist:temporal", 0.4), // 5
            mk("null", CweFamily::Pointer, 12, "generalist", 0.3),      // 6
            mk("crlf", CweFamily::Input, 9, "specialist:input", 0.3),   // 7
            mk("faint", CweFamily::Logic, 2, "hunt:surface", 0.05),     // 8  under every threshold
        ];
        let name = |order: Vec<usize>| order.into_iter().map(|i| points[i].function_name.as_str()).collect::<Vec<_>>();
        // The three findings first, then the rule lens's seat, then by rank.
        assert_eq!(name(selection_weighted(&points, 0.3, 6, &|_| 1.0, &HashSet::new(), 1)), vec!["case", "suffix", "faint", "prefix", "maxage", "path"]);
        // A family may take half of the two seats that are left: one more logic point, then the other families.
        assert_eq!(name(selection_weighted(&points, 0.3, 6, &|_| 1.0, &HashSet::new(), 2)), vec!["case", "suffix", "faint", "prefix", "maxage", "freed"]);
        // Fewer seats than findings: the findings, by rank.
        assert_eq!(name(selection_weighted(&points, 0.3, 2, &|_| 1.0, &HashSet::new(), 2)), vec!["case", "suffix"]);
    }

    /// The family share is of the seats that are left once the grounded
    /// lenses have theirs: with every lens waiting, half a round would
    /// be more than the queue gets, and one family would take all of it.
    #[test]
    fn the_family_share_is_of_the_seats_that_are_left() {
        let mk = |name: String, family: CweFamily, priority: u32, source: &str| {
            let mut p = point(&name, 0.5, priority);
            (p.family, p.function_name, p.sources) = (family, name, vec![source.to_string()]);
            p
        };
        let mut points = Vec::new();
        for lens in ["rule:a", "history:b", "variant:c", "aside:decision"] {
            points.extend((0..10).map(|i| mk(format!("{}{i}", &lens[..lens.find(':').unwrap()]), CweFamily::Logic, 5, lens)));
        }
        points.extend((0..20).map(|i| mk(format!("resource{i}"), CweFamily::Resource, 200 - i, "generalist")));
        points.extend((0..20).map(|i| mk(format!("spatial{i}"), CweFamily::Spatial, 150 - i, "generalist")));
        let seated = |cap: usize| {
            let mut n: BTreeMap<String, usize> = BTreeMap::new();
            for i in selection_weighted(&points, 0.3, cap, &|_| 1.0, &HashSet::new(), FAMILY_SHARE) {
                *n.entry(points[i].function_name.trim_end_matches(|c: char| c.is_ascii_digit()).to_string()).or_insert(0) += 1;
            }
            n.into_iter().collect::<Vec<_>>()
        };
        let row = |pairs: &[(&str, usize)]| pairs.iter().map(|(k, n)| (k.to_string(), *n)).collect::<Vec<_>>();
        // Thirty seats: six for each lens, and the six left are shared.
        assert_eq!(seated(30), row(&[("aside", 6), ("history", 6), ("resource", 3), ("rule", 6), ("spatial", 3), ("variant", 6)]));
        // The default round of twelve.
        assert_eq!(seated(12), row(&[("aside", 2), ("history", 2), ("resource", 2), ("rule", 2), ("spatial", 2), ("variant", 2)]));
    }

    #[test]
    fn seats_follow_the_strata_that_pay() {
        use ngnomes_core::domain::Triage;
        let mk = |name: &str, family: CweFamily, priority: u32, sources: &[&str]| {
            let mut p = point(name, 0.5, priority);
            p.family = family;
            p.function_name = name.into();
            p.sources = sources.iter().map(|s| s.to_string()).collect();
            p
        };
        let verdict = |p: &mut VulnerabilityCandidate, v: Verdict| p.verification = Some(Verification { verdict: Some(v), evidence: vec!["q".into()], ..Default::default() });
        // Eight verdicts so far: resource points held, pointer points did not.
        let mut points: Vec<VulnerabilityCandidate> = Vec::new();
        for i in 0..4 {
            let mut r = mk(&format!("r{i}"), CweFamily::Resource, 50, &["generalist", "specialist:resource"]);
            verdict(&mut r, Verdict::Confirmed);
            let mut p = mk(&format!("p{i}"), CweFamily::Pointer, 50, &["generalist", "specialist:pointer"]);
            verdict(&mut p, Verdict::Rejected);
            points.extend([r, p]);
        }
        // Waiting: a pointer point ranked a little above a resource point.
        points.push(mk("pointer_next", CweFamily::Pointer, 60, &["generalist", "specialist:pointer"]));
        points.push(mk("resource_next", CweFamily::Resource, 50, &["generalist", "specialist:resource"]));
        points.push(mk("spatial_next", CweFamily::Spatial, 50, &["specialist:spatial"]));
        let y = Yields::of(&points);
        assert!(y.expected(&points[9]) > 0.7 && y.expected(&points[8]) < 0.3, "{} {}", y.expected(&points[9]), y.expected(&points[8]));
        // The record tilts the ranking within bounds, however lopsided it is.
        assert!(y.weight(&points[9]) > 1.2 && y.weight(&points[9]) <= 1.5, "{}", y.weight(&points[9]));
        assert_eq!(y.weight(&points[8]), 0.67, "eight verdicts cannot push a family further down than this");
        // A stratum nothing is known of is taken to pay like the scan.
        assert!((y.weight(&points[10]) - 1.0).abs() < 1e-9);
        let name = |order: Vec<usize>| order.into_iter().map(|i| points[i].function_name.clone()).collect::<Vec<_>>();
        assert_eq!(name(selection(&points, 0.3, 3)), vec!["pointer_next", "resource_next", "spatial_next"], "by priority alone");
        assert_eq!(name(selection_weighted(&points, 0.3, 3, &|p| y.weight(p), &HashSet::new(), 1)), vec!["resource_next", "spatial_next", "pointer_next"], "by priority and what each stratum has shown");
        // A point a run already failed on is not offered again.
        assert_eq!(name(selection_weighted(&points, 0.3, 3, &|p| y.weight(p), &HashSet::from([9]), 1)), vec!["spatial_next", "pointer_next"]);
        // The family that pays best does not take the whole round: with
        // one seat a family, the others' best points come before its second.
        let mut crowd = points.clone();
        for i in 0..4 {
            crowd.push(mk(&format!("resource_more{i}"), CweFamily::Resource, 90, &["generalist", "specialist:resource"]));
        }
        let crowd_name = |order: Vec<usize>| order.into_iter().map(|i| crowd[i].function_name.clone()).collect::<Vec<_>>();
        assert_eq!(crowd_name(selection_weighted(&crowd, 0.3, 4, &|p| y.weight(p), &HashSet::new(), 1))[..3], ["resource_more0", "resource_more1", "resource_more2"], "unbounded, resource fills it");
        assert_eq!(crowd_name(selection_weighted(&crowd, 0.3, 4, &|p| y.weight(p), &HashSet::new(), 4)), vec!["resource_more0", "spatial_next", "pointer_next", "resource_more1"]);
        // A find is worth its stake: a leak the application has to cause
        // a tenth of a write outside a buffer that input alone reaches,
        // one that only misuse reaches half of that again.
        let mut leak = mk("leak", CweFamily::Resource, 1, &["generalist"]);
        verdict(&mut leak, Verdict::Confirmed);
        assert_eq!(value(&leak), Some(0.1));
        leak.verification.as_mut().unwrap().api_misuse_only = true;
        assert_eq!(value(&leak), Some(0.05));
        let mut overflow = mk("overflow", CweFamily::Spatial, 1, &["generalist"]);
        verdict(&mut overflow, Verdict::Confirmed);
        overflow.verification.as_mut().unwrap().attacker_reachable = true;
        assert_eq!(value(&overflow), Some(1.0));
        verdict(&mut overflow, Verdict::Rejected);
        assert_eq!(value(&overflow), Some(0.0));
        assert!(y.describe().starts_with("resource/both 4.0 of 4, pointer/both 0.0 of 4"), "{}", y.describe());
        assert_eq!((lens(&points[10]), lens(&mk("x", CweFamily::Logic, 1, &["rule:ab12"])), lens(&mk("x", CweFamily::Logic, 1, &["generalist"]))), (Lens::Specialist, Lens::Grounded, Lens::Generalist));

        // A verdict's worth, and a run that reached none.
        let v = |verdict, reasoning: &str, evidence: Vec<String>| Verification { verdict: Some(verdict), reasoning: reasoning.into(), evidence, ..Default::default() };
        assert_eq!(credit(&v(Verdict::Confirmed, "", vec![])), Some(1.0));
        assert_eq!(credit(&v(Verdict::Plausible, "the rule is only in an RFC", vec!["q".into()])), Some(0.5));
        assert_eq!(credit(&v(Verdict::Plausible, "verifier exhausted its step budget without a verdict", vec![])), None);
        assert_eq!(credit(&v(Verdict::Rejected, "", vec![])), Some(0.0));

        // The triage pass moves a point in or out of reach.
        let mut low = mk("low", CweFamily::Spatial, 10, &["generalist"]);
        low.score = 0.2;
        assert!(!eligible(&low, 0.3));
        low.triage = Some(Triage { stands: true, likelihood: 0.6, ..Default::default() });
        assert!(eligible(&low, 0.3), "undersold by its generator, lifted by triage");
        let mut refuted = mk("refuted", CweFamily::Spatial, 10, &["generalist"]);
        refuted.triage = Some(Triage { stands: false, likelihood: 0.0, quote: "if (n > cap) return;".into(), ..Default::default() });
        assert!(eligible(&refuted, 0.3), "a refuted point is ranked last, not ruled out");
        // An investigation's finding is verified whatever it scored.
        let mut found = mk("found", CweFamily::Logic, 10, &["hunt:decision"]);
        found.score = 0.05;
        assert!(eligible(&found, 0.3));
        // A low estimate reorders; it does not take a point out of reach.
        let mut cooled = mk("cooled", CweFamily::Spatial, 10, &["generalist"]);
        cooled.triage = Some(Triage { stands: true, likelihood: 0.1, ..Default::default() });
        assert!(eligible(&cooled, 0.3) && cooled.rank_score() == 0.1);
    }

    #[test]
    fn verification_stops_when_the_recent_verdicts_stop_paying() {
        let w = |v: &[f32]| v.iter().copied().collect::<VecDeque<f32>>();
        assert_eq!(yield_low(&w(&[1.0, 0.0, 0.0]), 4, 0.5), None, "the window is not full yet");
        assert_eq!(yield_low(&w(&[1.0, 0.0, 0.0, 0.0]), 4, 0.5), Some(0.25));
        assert_eq!(yield_low(&w(&[1.0, 0.5, 0.5, 0.0]), 4, 0.5), None, "half of them paid");
        assert_eq!(yield_low(&w(&[0.0, 0.0, 0.0, 0.0]), 4, 0.0), None, "no floor set");
    }

    #[test]
    fn selection_falls_back_to_score_when_priorities_are_unset() {
        let points = vec![point("a", 0.2, 0), point("b", 0.9, 0), point("c", 0.5, 0)];
        assert_eq!(selection(&points, 0.0, 10), vec![1, 2, 0]);
    }
}
