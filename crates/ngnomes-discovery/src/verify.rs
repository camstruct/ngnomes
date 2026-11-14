//! The adversarial verifier: a strong-tier agent with read-only tools.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::fs_tools::{confine, GrepTree, ListDir, ReadFile};
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{ContractQuote, CweFamily, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::graph::Graph;
use crate::points::severity;
use crate::prompts::VERIFIER_SYSTEM;

// ---- facts tools (shared with Layer 4) ------------------------------------

pub struct Callers(pub Arc<Graph>);
#[async_trait]
impl Tool for Callers {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "callers".into(), description: "Functions that call the named function (from the static call graph), with files.".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
        let list: Vec<String> = self.0.callers.get(&f.id).into_iter().flatten().filter_map(|id| self.0.get(*id)).map(|c| format!("{} ({}:{}){}", c.name, c.file.display(), c.line_start, c.entry.map(|e| format!(" ENTRY:{e:?}")).unwrap_or_default())).collect();
        Ok(ToolResult::text(if list.is_empty() { "no callers in scope".into() } else { list.join("\n") }))
    }
}

pub struct Callees(pub Arc<Graph>);
#[async_trait]
impl Tool for Callees {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "callees".into(), description: "Functions the named function calls (resolved ones with files; unresolved are library/macro).".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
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
        let t = args["type_name"].as_str().unwrap_or("").trim_start_matches("struct ").trim();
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
        ToolSpec { name: "path_to_entry".into(), description: "Shortest call path from an entry point (public API, main, harness) to the named function, from the static call graph.".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
        let path = self.0.path_to_entry(f.id);
        Ok(ToolResult::text(if path.is_empty() { "not reachable from any known entry point (static graph; may still be reachable through function pointers or external callers)".into() } else { path.join(" → ") }))
    }
}

pub struct FunctionSource(pub Arc<Graph>, pub Arc<SourceCache>);
#[async_trait]
impl Tool for FunctionSource {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "function_source".into(), description: "Source code of the named function.".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
        Ok(ToolResult::text(format!("// {}:{}-{}\n{}", f.file.display(), f.line_start, f.line_end, self.1.function(f))))
    }
}

pub struct Annotation(pub Arc<Graph>);
#[async_trait]
impl Tool for Annotation {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "annotation".into(), description: "Layer 2's annotation of the named function (inputs and trust, size relations, null assumptions, ownership, error paths, assumptions about callees).".into(), parameters: json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let name = args["name"].as_str().unwrap_or("");
        let Some(f) = self.0.find(name) else { return Ok(ToolResult::error(self.0.not_found(name))) };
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
        let t = args["type_name"].as_str().unwrap_or("").trim_start_matches("struct ").trim();
        match self.0.objects.iter().find(|o| o.type_name == t) {
            Some(o) => Ok(ToolResult::text(serde_json::to_string_pretty(o)?)),
            None => Ok(ToolResult::error(format!("no shared object named `{t}`; known: {}", self.0.objects.iter().map(|o| o.type_name.as_str()).take(30).collect::<Vec<_>>().join(", ")))),
        }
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
    attacker_reachable: Option<bool>,
    api_misuse_only: Option<bool>,
    contract: Vec<ContractQuote>,
    rule: Vec<ContractQuote>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    external_rule: String,
}

/// A contract quote shorter than this says nothing about a rule.
const MIN_QUOTE_CHARS: usize = 12;

fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The quotes that do not hold: each must be a passage of a file of the
/// tree, compared with whitespace collapsed. `what` names the list
/// (`contract`, `rule`) in the messages.
fn quote_problems(root: &Path, what: &str, contract: &[ContractQuote]) -> Vec<String> {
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
#[async_trait]
impl Tool for SubmitVerdict {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_verdict".into(),
            description: "Finish with your verdict. `rejected` requires evidence quotes of the code that prevents the defect; `confirmed` requires the reachability path and the quoted missing/wrong guard. Every contract[] and rule[] quote must occur in its file. A `logic` point is confirmed only with rule[]. A defect the application triggers (attacker_reachable false) is asked once for the documentation's word on the call sequence.".into(),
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
                "contract":{"type":"array","description":"what the project's documentation says about the calls and call order the trigger needs: verbatim passages, each with its file",
                    "items":{"type":"object","properties":{"file":{"type":"string","description":"path of the document, relative to the project root"},"quote":{"type":"string","description":"one contiguous passage, copied verbatim"}},"required":["file","quote"]}},
                "rule":{"type":"array","description":"for a logic point: where the project states the rule that does not hold (documentation, a header or source comment, a test, or the code enforcing it on a sibling path): verbatim passages, each with its file",
                    "items":{"type":"object","properties":{"file":{"type":"string","description":"path relative to the project root"},"quote":{"type":"string","description":"one contiguous passage, copied verbatim"}},"required":["file","quote"]}},
                "writers_checked":{"type":"array","description":"for a rejection whose argument involves a struct field the suspicious function does not touch: every function that writes that field, each with the line where it does, copied verbatim",
                    "items":{"type":"object","properties":{"function":{"type":"string"},"quote":{"type":"string","description":"the line of that function that writes the field, verbatim"}},"required":["function","quote"]}},
                "external_rule":{"type":"string","description":"for a logic point whose rule is stated only outside the tree: the specification and section (e.g. RFC 6265 section 5.2.5)"},
                "reasoning":{"type":"string"}},
                "required":["verdict","reasoning","confidence","attacker_reachable","api_misuse_only"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let v = args["verdict"].as_str().unwrap_or("");
        let evidence = args["evidence"].as_array().map(|a| a.len()).unwrap_or(0);
        if v == "rejected" && evidence == 0 {
            return Ok(ToolResult::error("a rejection must quote the code that prevents the defect (evidence[]); otherwise use plausible"));
        }
        if v == "confirmed" && evidence == 0 {
            return Ok(ToolResult::error("a confirmation must quote the missing or wrong guard (evidence[])"));
        }
        let contract: Vec<ContractQuote> = args.get("contract").cloned().and_then(|c| serde_json::from_value(c).ok()).unwrap_or_default();
        let rule: Vec<ContractQuote> = args.get("rule").cloned().and_then(|c| serde_json::from_value(c).ok()).unwrap_or_default();
        let mut problems = quote_problems(&self.root, "contract", &contract);
        // A rule from the scan's ledger was checked against its document
        // when it was collected, a fetched specification included; any
        // other rule must be a passage of a file of the tree.
        let ledger = self.facts.as_ref().map(|f| Arc::clone(&f.rules));
        let from_ledger = |q: &ContractQuote| {
            let quote = squeeze(&q.quote);
            quote.chars().count() >= MIN_QUOTE_CHARS && ledger.as_ref().map(|l| l.iter().any(|r| r.source.trim_end_matches('/') == q.file.trim().trim_end_matches('/') && squeeze(&r.quote).contains(&quote))).unwrap_or(false)
        };
        let unlisted: Vec<ContractQuote> = rule.iter().filter(|q| !from_ledger(q)).cloned().collect();
        problems.extend(quote_problems(&self.root, "rule", &unlisted));
        if !problems.is_empty() {
            return Ok(ToolResult::error(problems.join("\n")));
        }
        // A rejection is the one verdict that ends a point. Where it
        // argues from a field this function never touches, it is held to
        // every function that writes the field.
        if v == "rejected" {
            if let Some(facts) = &self.facts {
                let text = format!("{} {}", args["reasoning"].as_str().unwrap_or(""), args["evidence"].as_array().map(|a| a.iter().filter_map(|e| e.as_str()).collect::<Vec<_>>().join(" ")).unwrap_or_default());
                let checked: Vec<WriterQuote> = args.get("writers_checked").cloned().and_then(|c| serde_json::from_value(c).ok()).unwrap_or_default();
                if let Some(owed) = unaccounted_writers(facts, &text, &checked) {
                    return Ok(ToolResult::error(owed));
                }
            }
        }
        // No sanitizer speaks for a logic defect: the rule does.
        if self.family == CweFamily::Logic && v == "confirmed" && rule.is_empty() {
            return Ok(ToolResult::error("a logic point is confirmed against a rule the project states. Quote in rule[], with its file, the passage that says what should happen: the option's or function's documentation, a header or source comment, a test, or the code that enforces the same rule on a sibling path (grep covers the whole tree). If the rule is stated only in an outside specification, name it in external_rule and submit `plausible`; if the project never promised the behaviour, submit `rejected` with the quotes that show it."));
        }
        // A trigger the application chooses is a defect only if the
        // documentation allows the application to choose it.
        let application_triggered = v != "rejected" && args["attacker_reachable"].as_bool() != Some(true);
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
}

/// Verdicts are written to the store every this many completions, so an
/// interrupted run keeps most of its strong-tier work.
const CHECKPOINT_EVERY: usize = 5;

/// Verification stops starting new points past this fraction of the budget.
pub const VERIFICATION_DEADLINE: f64 = 0.92;


fn point_prompt(graph: &Graph, p: &VulnerabilityCandidate) -> String {
    let path = p.function.map(|id| graph.path_to_entry(id)).unwrap_or_default();
    format!(
        "Suspicious point to verify:\ntitle: {}\nfunction: {} ({})\nfamily: {} {}\nlandmarks: {}\ndescription: {}\nexpected signal: {:?}\ngenerator score: {:.2}\nsources: {}\nstatic path from entry: {}\nproposed trigger scaffold: {}\nproposed trigger conditions: {}\n{}\nVerify it. Start with function_source and path_to_entry.",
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
            "\nThis is a logic point: it stands or falls with a rule. Find where the project states the behaviour (grep the documentation and comments for the option, attribute or function involved), quote it in rule[], and show the path that does not enforce it.\n"
        } else if p.sources.iter().any(|s| s.starts_with("history")) {
            "\nThis point was raised as a variant of a defect the project fixed elsewhere; check whether this function really repeats the mistake or already has the check the fix added.\n"
        } else {
            ""
        }
    )
}

/// Points per function taken in the first pass of the selection; the
/// remaining slots go to the rest in priority order.
const PER_FUNCTION_FIRST: usize = 3;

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
    let mut ranked: Vec<usize> = (0..points.len()).filter(|&i| points[i].score >= min_score && points[i].verification.is_none()).collect();
    ranked.sort_by(|&a, &b| {
        points[b].priority.cmp(&points[a].priority).then_with(|| points[b].score.partial_cmp(&points[a].score).unwrap_or(std::cmp::Ordering::Equal))
    });
    let mut per_function: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut first = Vec::new();
    let mut rest = Vec::new();
    for i in ranked {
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
    let mut order: Vec<usize> = Vec::new();
    for lens in GROUNDED_LENSES {
        let of_lens: Vec<usize> = first.iter().copied().filter(|&i| points[i].sources.iter().any(|s| s.starts_with(lens)) && !order.contains(&i)).take(seats).collect();
        order.extend(of_lens);
    }
    let seated: std::collections::HashSet<usize> = order.iter().copied().collect();
    order.extend(first.into_iter().filter(|i| !seated.contains(i)));
    order.truncate(cap);
    order
}

/// Source prefixes of the lenses whose points rest on evidence outside
/// the model: a quoted rule, a fixing commit.
const GROUNDED_LENSES: &[&str] = &["rule:", "history:"];
/// One seat in this many is kept for each grounded lens.
const GROUNDED_SHARE: usize = 5;

pub async fn run(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, points: &mut [VulnerabilityCandidate]) -> Result<VerifyOutcome> {
    let cfg = &ctx.config.discovery;
    let resumed = points.iter().filter(|p| p.verification.is_some()).count();
    let order = selection(points, cfg.min_score_to_verify, cfg.max_points_verified.saturating_sub(resumed));
    if resumed > 0 {
        ctx.note(format!("resuming: {} verdict(s) already stored, {} point(s) to verify", resumed, order.len()));
    }

    let root = ctx.scope.root.clone();
    let tools: Vec<Arc<dyn Tool>> = vec![
        Arc::new(ListDir { root: root.clone() }),
        Arc::new(ReadFile { root: root.clone() }),
        // The whole tree: a targeted scan's inventory leaves out the
        // documentation, where the API's contract is written.
        Arc::new(GrepTree { root: root.clone() }),
        Arc::new(Callers(Arc::clone(graph))),
        Arc::new(Callees(Arc::clone(graph))),
        Arc::new(PathToEntry(Arc::clone(graph))),
        Arc::new(FunctionSource(Arc::clone(graph), Arc::clone(sources))),
        Arc::new(Annotation(Arc::clone(graph))),
        Arc::new(ObjectLifespan(Arc::clone(graph))),
        Arc::new(FieldFlow(Arc::clone(graph))),
    ];
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_orchestrator::LedgeredLlm::new(ctx.clone(), Tier::Strong, 0));
    let tools = Arc::new(tools);
    let max_steps = cfg.verifier_max_steps;

    let mut out = VerifyOutcome { verified: 0, resumed, model_errors: 0, model_off: None, skipped_for_time: 0 };
    let skipped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let skipped2 = Arc::clone(&skipped);
    let ctx_for_deadline = ctx.clone();
    // Verify in parallel; verdicts land in a shared copy that is
    // checkpointed to the store and copied back at the end.
    let pool = ctx.pool("verification");
    let base = VerdictFacts { graph: Arc::clone(graph), sources: Arc::clone(sources), function: None, rules: Arc::new(ctx.store.project_rules(ctx.scan)?) };
    let jobs: Vec<(usize, String, String, CweFamily, VerdictFacts)> = order
        .iter()
        .map(|&i| (i, point_prompt(graph, &points[i]), format!("verify: {} / {}", points[i].function_name, points[i].family.as_str()), points[i].family, VerdictFacts { function: points[i].function, ..base.clone() }))
        .collect();
    let (llm2, tools2) = (Arc::clone(&llm), Arc::clone(&tools));
    let shared: Arc<Mutex<Checkpoint>> = Arc::new(Mutex::new(Checkpoint { points: points.to_vec(), verified: 0, model_errors: 0, model_off: None, error: None }));
    let shared2 = Arc::clone(&shared);
    let model = ctx.config.llm.model_for(Tier::Strong);
    let _ = pool
        .run_all(jobs, move |(i, prompt, label, family, facts)| {
            let (llm, tools, shared, skipped, ctx, model, root) = (Arc::clone(&llm2), Arc::clone(&tools2), Arc::clone(&shared2), Arc::clone(&skipped2), ctx_for_deadline.clone(), model.clone(), root.clone());
            async move {
                if ctx.past(VERIFICATION_DEADLINE) {
                    skipped.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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

    out.skipped_for_time = skipped.load(std::sync::atomic::Ordering::SeqCst);
    let cp = std::mem::replace(&mut *shared.lock().unwrap(), Checkpoint { points: vec![], verified: 0, model_errors: 0, model_off: None, error: None });
    points.clone_from_slice(&cp.points);
    out.verified = cp.verified;
    out.model_errors = cp.model_errors;
    out.model_off = if crate::generate::model_stopped(cp.verified, cp.model_errors) { cp.model_off } else { None };
    if let Some(e) = cp.error {
        return Err(e);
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
            created_at: 0,
        }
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
        assert!(SubmitVerdict::new(root.clone(), CweFamily::Temporal).call(rejected).await.unwrap().finish.is_some());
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

    #[test]
    fn selection_falls_back_to_score_when_priorities_are_unset() {
        let points = vec![point("a", 0.2, 0), point("b", 0.9, 0), point("c", 0.5, 0)];
        assert_eq!(selection(&points, 0.0, 10), vec![1, 2, 0]);
    }
}
