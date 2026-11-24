//! Investigations: the questions no single function answers.
//!
//! The per-function hunters see one function with its callees inlined,
//! once. Three kinds of defect do not show that way. A security
//! decision is right or wrong against everything it should depend on,
//! most of which is set somewhere else. Data from outside does its
//! damage several calls after it entered, or on the next call. An
//! object is released in one function and still referred to from
//! another that never calls it. Each needs someone to read across the
//! tree with a question in mind.
//!
//! So a small number of strong-tier agents each take one question, with
//! the verifier's read-only tools and the rule ledger to look things up
//! in. Code chooses what is asked about, from the facts:
//!
//! - **decision**: a function that takes or feeds a security decision
//!   (`signals::decides`) or that the ledger holds to a rule, and, with
//!   `discovery.callee_targets` (off by default), right after it each
//!   callee its rules name (`at_callees`);
//! - **completeness**: a function that takes two objects of one struct
//!   type and deals with some of its fields and not others. For a
//!   comparison that is CWE-1023 by shape: what it leaves out is listed
//!   by code, and whether leaving it out matters is the question;
//! - **surface**: a function where data from outside enters;
//! - **lifecycle**: a shared object with a release site and several
//!   functions that touch it.
//!
//! A finding stands on lines the agent quotes, and each quote is found
//! by code in the function it names; a finding about a decision also
//! quotes its rule. Findings are points like any other: triaged,
//! verified by an agent that did not raise them, reproduced.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_analysis::parse::base_type;
use ngnomes_context::sources::{cap, SourceCache};
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{ContractQuote, CweFamily, EntryKind, FunctionRecord, ProjectRule, TouchKind, Trust, TypeRecord, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::generate::Lenses;
use crate::graph::Graph;
use crate::points::{candidate, PointJson};
use crate::prompts::{hunt_question, HUNT_SYSTEM};
use crate::rules::{CalleeNaming, Ledger, Readable};
use crate::signals;
use crate::verify::{holder, in_function, read_only_tools, rule_problems, squeeze, MIN_QUOTE_CHARS};

/// What an investigation asks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Decision,
    Completeness,
    Surface,
    Lifecycle,
    Holding,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Decision, Kind::Completeness, Kind::Surface, Kind::Lifecycle, Kind::Holding];
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Decision => "decision",
            Kind::Completeness => "completeness",
            Kind::Surface => "surface",
            Kind::Lifecycle => "lifecycle",
            Kind::Holding => "holding",
        }
    }
}

/// One thing to investigate, chosen by code.
#[derive(Debug, Clone)]
pub struct Target {
    pub kind: Kind,
    /// Stable across runs of a scan: a finished target is not asked again.
    pub key: String,
    /// The function the question starts from; none for an object.
    pub function: Option<Uuid>,
    pub label: String,
    /// What the facts show that makes this worth a question.
    pub lead: String,
    /// Higher first, within a kind.
    pub rank: u64,
    /// Rules of the ledger (indices) the task shows ahead of the
    /// function's own: those of the caller whose rules name it.
    pub rules: Vec<usize>,
    /// Which list the target's place in the plan came from.
    pub seat: Seat,
}

/// Where a target's place in the plan came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seat {
    /// Where the hunters point (`Leads`).
    Lead,
    /// What the shape of the facts suggests.
    Shape,
    /// A callee that the rules of a decision placed before it name: the
    /// function of that id is that decision's.
    Named(Uuid),
}

/// `s` on one line, at most `max` characters: for a title, which goes
/// into summaries, tables and lists where a line break or a note about
/// truncation would be read as content.
fn headline(s: &str, max: usize) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= max {
        return s;
    }
    format!("{}…", s.chars().take(max.saturating_sub(1)).collect::<String>())
}

/// Findings one investigation may submit.
const MAX_FINDINGS: usize = 6;
/// Submissions refused for a bad quote before the sound findings of
/// the next one are taken and the rest dropped.
const REFUSALS: u32 = 2;
/// Investigations start no new target past this fraction of the layer's
/// budget: they come after the per-function passes, and verification
/// still needs its share.
pub const HUNT_DEADLINE: f64 = 0.8;
/// How much of the starting function's source the task carries; the
/// agent reads the rest with its tools.
const SOURCE_CHARS: usize = 14_000;
/// Fields a function must deal with, through two parameters of one
/// type, to count as comparing or copying objects of that type. One
/// field is a sort key, not a comparison of two objects.
const MIN_PAIRWISE_FIELDS: usize = 2;
/// Artifact kind marking a finished investigation; `created_by` is
/// `discovery/hunt/<key>`.
const DONE: &str = "hunt-done";
/// Members one holding question lists.
const MAX_HELD: usize = 8;
/// Cases one investigation may set aside for a second reader.
const MAX_SET_ASIDE: usize = 3;
/// Points an investigation that is asked again is told about.
const MAX_KNOWN: usize = 12;
/// The C library's calls that hand a program bytes from outside it.
const LIBC_READERS: &[&str] = &["recv", "recvfrom", "recvmsg", "read", "pread", "readv", "fread", "fgets", "fgetc", "getc", "getline", "getdelim", "scanf", "fscanf", "getenv", "gets"];

fn takes_outside_data(graph: &Graph, id: Uuid) -> bool {
    graph.units.get(&id).map(|u| u.inputs.iter().any(|i| i.trust == Trust::Untrusted)).unwrap_or(false)
}

/// A function that takes two objects of one struct type and deals with
/// some of the type's fields: a comparison when it only reads them, a
/// copy when it writes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pairwise {
    /// The type as the parameters are declared.
    pub type_name: String,
    pub copies: bool,
    /// Fields it reads (a comparison) or writes (a copy).
    pub dealt_with: Vec<String>,
    /// Fields of the type it does neither with.
    pub left_out: Vec<String>,
    /// It also hands an object of the type whole to another function,
    /// which may deal with more of it: what reads one object and passes
    /// the other on is as likely a copy by call as a comparison.
    pub hands_on: bool,
}

/// A struct the compared type is held in by value, through `member`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    pub type_name: String,
    pub member: String,
    /// Callers of the comparing function that reach the type through
    /// this member.
    pub callers: Vec<String>,
}

/// Another member of a holder: kept beside the compared object, not in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sibling {
    pub holder: String,
    pub field: String,
    pub writers: Vec<String>,
    /// Functions other than its writers that read it and also read fields
    /// of the compared type: what acts on the two together.
    pub read_with_key: Vec<String>,
    /// A writer of it also writes fields of the compared type: it is set
    /// where the object it stands beside is.
    pub set_with_key: bool,
}

/// What sits beside a compared object in the structs that hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beside {
    pub holders: Vec<Holder>,
    pub siblings: Vec<Sibling>,
    /// Siblings that passed the filter and did not fit.
    pub left: usize,
}

/// Holders of one type beyond which it is a small value type (a blob, an
/// address, a time) and the members beside it are whole owning objects.
const MAX_HOLDERS: usize = 4;
/// Siblings listed for one comparison.
pub const MAX_SIBLINGS: usize = 12;

/// The members kept beside a comparison's type in the structs that hold
/// it by value, where a caller of the comparison reaches the type
/// through that member: what the decision to treat two such objects as
/// the same may also depend on, and does not compare. A member is listed
/// when few functions write it (a setting, not ambient state) and a
/// function that is none of its writers reads it together with fields of
/// the compared type: what uses the compared object also consults this,
/// so the two decide something together. Those read together most often
/// come first. Nothing is concluded: a reader judges whether a member
/// changes what is trusted, verified, sent or allowed.
pub fn beside(graph: &Graph, f: &FunctionRecord, p: &Pairwise, max: usize) -> Option<Beside> {
    let key = graph.canonical_type(&p.type_name).to_string();
    // By value: a member whose declared type is the compared type itself, not a pointer to it.
    let mut held: Vec<(&TypeRecord, &str)> = graph
        .types
        .iter()
        .flat_map(|t| t.fields.iter().filter(|m| !m.type_text.contains('*') && !m.type_text.contains('(') && graph.canonical_type(&base_type(&m.type_text)) == key).map(move |m| (t, m.name.as_str())))
        .filter(|(t, _)| graph.canonical_type(&t.name) != key)
        .collect();
    held.sort_by(|a, b| (a.0.name.as_str(), a.1).cmp(&(b.0.name.as_str(), b.1)));
    held.dedup_by(|a, b| a.0.name == b.0.name && a.1 == b.1);
    if held.is_empty() || held.len() > MAX_HOLDERS {
        return None;
    }
    let callers: Vec<&FunctionRecord> = graph.callers.get(&f.id).into_iter().flatten().filter(|c| **c != f.id).filter_map(|c| graph.get(*c)).collect();
    let mut holders: Vec<Holder> = Vec::new();
    for (t, member) in held {
        let holder = graph.canonical_type(&t.name).to_string();
        let mut through: Vec<String> = callers.iter().filter(|c| c.touches.iter().any(|x| x.field.as_deref() == Some(member) && graph.canonical_type(&x.type_name) == holder)).map(|c| c.name.clone()).collect();
        through.sort();
        through.dedup();
        if !through.is_empty() {
            holders.push(Holder { type_name: holder, member: member.to_string(), callers: through });
        }
    }
    if holders.is_empty() {
        return None;
    }
    // Functions that deal with the compared type itself, by how.
    let deals_with_key = |name: &str, kind: TouchKind| graph.by_name.get(name).into_iter().flatten().any(|&i| graph.functions[i].touches.iter().any(|x| x.kind == kind && x.field.is_some() && graph.canonical_type(&x.type_name) == key));
    // The members through which a holder holds the type are the type, not beside it.
    let holding: BTreeSet<(String, String)> = holders.iter().map(|h| (h.type_name.clone(), h.member.clone())).collect();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut siblings: Vec<Sibling> = Vec::new();
    for h in &holders {
        let Some(record) = graph.types.iter().find(|t| graph.canonical_type(&t.name) == h.type_name && !t.fields.is_empty()) else { continue };
        for field in &record.fields {
            let at = (h.type_name.clone(), field.name.clone());
            if holding.contains(&at) || !seen.insert(at) {
                continue;
            }
            let writers = graph.flows.writers(&h.type_name, &field.name);
            if writers.is_empty() || writers.len() > ngnomes_analysis::flows::MAX_WRITERS {
                continue;
            }
            let read_with_key: Vec<String> = graph.flows.readers(&h.type_name, &field.name).into_iter().filter(|r| !writers.contains(r) && deals_with_key(r, TouchKind::Read)).collect();
            if read_with_key.is_empty() {
                continue;
            }
            let set_with_key = writers.iter().any(|w| deals_with_key(w, TouchKind::Write));
            siblings.push(Sibling { holder: h.type_name.clone(), field: field.name.clone(), writers, read_with_key, set_with_key });
        }
    }
    siblings.sort_by_key(|s| (std::cmp::Reverse(s.read_with_key.len()), !s.set_with_key, s.writers.len(), s.holder.clone(), s.field.clone()));
    let left = siblings.len().saturating_sub(max);
    siblings.truncate(max);
    Some(Beside { holders, siblings, left })
}

impl Beside {
    /// The lines an investigation is shown; `copies` when the function
    /// copies the objects instead of comparing them.
    pub fn describe(&self, type_name: &str, copies: bool) -> String {
        let (done, object) = if copies { ("copied", "the copied object") } else { ("compared", "the compared object") };
        let mut out = String::new();
        for h in &self.holders {
            out.push_str(&format!("`{type_name}` is held by value as `{}.{}`, reached that way by {}.\n", h.type_name, h.member, h.callers.join(", ")));
        }
        if self.siblings.is_empty() {
            return out;
        }
        out.push_str(&format!("Beside it in those structs, members few functions set that are read together with {object}, none of them {done}:\n"));
        for s in &self.siblings {
            out.push_str(&format!(
                "  {}.{}: written by {}; read with {object} by {}{}\n",
                s.holder,
                s.field,
                s.writers.join(", "),
                s.read_with_key.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
                if s.set_with_key { format!(" (its writer also sets {object})") } else { String::new() }
            ));
        }
        if self.left > 0 {
            out.push_str(&format!("  ({} more such member(s) left out)\n", self.left));
        }
        out
    }
}

/// The struct a function touches through parameters declared as
/// `written`: the type of that name, or, when the parameters are
/// declared through a typedef, the shared object whose record lists
/// this function with those fields.
fn struct_of<'a>(graph: &'a Graph, f: &FunctionRecord, written: &str, touched: &BTreeSet<&str>) -> Option<&'a TypeRecord> {
    let has = |t: &TypeRecord, x: &str| t.fields.iter().any(|p| p.name == x);
    let fits = |t: &&TypeRecord| !t.fields.is_empty() && touched.iter().all(|x| has(t, x));
    // A type of that very name need not list every field the function
    // touches: a member inside a conditional block or an anonymous
    // union is one the record may lack. Most of them must be there.
    let named = |t: &&TypeRecord| !t.fields.is_empty() && touched.iter().filter(|x| has(t, x)).count() * 2 >= touched.len();
    graph.types.iter().filter(|t| t.name == written).find(named).or_else(|| {
        graph
            .objects
            .iter()
            .filter(|o| o.touched_by.iter().any(|t| t.function == f.id && touched.iter().all(|x| t.fields.iter().any(|y| y == x))))
            .filter_map(|o| graph.types.iter().find(|t| Some(t.id) == o.type_id || t.name == o.type_name))
            .find(fits)
    })
}

/// Whether `f` compares or copies two objects of one struct type, and
/// which of the type's fields it leaves out. `None` when it does
/// neither, or copies every field.
pub fn pairwise(graph: &Graph, f: &FunctionRecord) -> Option<Pairwise> {
    let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
    for p in &f.params {
        // The parameter as written, without its name: `const struct cfg *a` is a `cfg`.
        let written = p.type_text.trim_end();
        // By the struct, not by the name the parameter is declared with:
        // `const cfg_t *a, const struct cfg *b` are two of one type.
        let t = base_type(written.strip_suffix(p.name.as_str()).unwrap_or(written));
        if !t.is_empty() {
            *by_type.entry(graph.canonical_type(&t).to_string()).or_insert(0) += 1;
        }
    }
    for (t, _) in by_type.into_iter().filter(|(_, n)| *n >= 2) {
        let of = |kind: TouchKind| -> BTreeSet<&str> { f.touches.iter().filter(|x| x.type_name == t && x.kind == kind).filter_map(|x| x.field.as_deref()).collect() };
        let (reads, writes) = (of(TouchKind::Read), of(TouchKind::Write));
        // A comparison reads both objects, writes neither and answers
        // with a value; a copy writes the fields it reads.
        // (A result named after the type itself is a pointer to it behind a typedef.)
        let result = base_type(&f.return_type);
        let answers = !f.return_type.contains('*') && result != "void" && !result.starts_with(t.as_str());
        let (copies, dealt_with) = if writes.is_empty() && reads.len() >= MIN_PAIRWISE_FIELDS && answers {
            (false, reads)
        } else if writes.intersection(&reads).count() >= MIN_PAIRWISE_FIELDS {
            (true, writes)
        } else {
            continue;
        };
        let Some(record) = struct_of(graph, f, &t, &dealt_with) else { continue };
        let left_out: Vec<String> = record.fields.iter().map(|x| x.name.clone()).filter(|n| !dealt_with.contains(n.as_str())).collect();
        // A copy of every field is complete. A comparison of every field
        // is still a decision that two objects are the same, and what
        // it should depend on may not be a field of the type at all.
        if left_out.is_empty() && copies {
            continue;
        }
        // The object itself, not one of its members: `same(a->host, b->host)` compares a field through a helper.
        let hands_on = f.touches.iter().any(|x| x.type_name == t && x.kind == TouchKind::PassedToCall && x.field.is_none());
        return Some(Pairwise { type_name: t, copies, dealt_with: dealt_with.into_iter().map(str::to_string).collect(), left_out, hands_on });
    }
    None
}

/// How many functions within three calls below `id` take outside data:
/// how much code the bytes entering there reach.
fn reach(graph: &Graph, id: Uuid) -> u64 {
    let mut seen: HashSet<Uuid> = HashSet::from([id]);
    let mut frontier = vec![id];
    let mut n = 0;
    for _ in 0..3 {
        let mut next = Vec::new();
        for f in frontier {
            for &c in graph.callees.get(&f).into_iter().flatten() {
                if seen.insert(c) {
                    if takes_outside_data(graph, c) {
                        n += 1;
                    }
                    next.push(c);
                }
            }
        }
        frontier = next;
    }
    n
}

/// What the per-function passes left in each function, as far as it
/// bears on where to investigate.
///
/// The passes read every function once and cheaply; an investigation
/// reads one question deeply, and there are few of them. A point's
/// worth is its estimate times its stake as forecast, and the worths of
/// a function's points add up to what is expected to be found there:
/// several passes that each saw something in one function say more
/// than the best single guess does. Replayed on a scan of eight files
/// that held fourteen known defects, the first 24 functions by that sum
/// held the functions of nine; by their best point, of five; and the
/// first 24 targets picked from names, shapes and rules alone, of six.
#[derive(Debug, Default, Clone)]
pub struct Leads {
    by_function: HashMap<Uuid, Lead>,
}

#[derive(Debug, Default, Clone)]
struct Lead {
    /// Decisions that may not hold.
    decision: f64,
    /// Lifetimes that may be wrong.
    lifetime: f64,
    /// Everything else: memory, arithmetic, input, resources.
    data: f64,
    /// The points themselves, best first.
    points: Vec<LeadPoint>,
}

#[derive(Debug, Clone)]
struct LeadPoint {
    worth: f64,
    /// The line for the task.
    line: String,
    /// What a verifier made of the point, when one has read it and
    /// upheld it. Such a point still says where to look, so it counts
    /// in the sum; it is no guess, and the task must not call it one.
    upheld: Option<String>,
}

/// What an investigation that starts in a function is told of the
/// points raised there.
#[derive(Debug, Default)]
struct Raised<'a> {
    /// The points no verifier has read, best first, at most `MAX_LEAD_LINES`.
    guesses: Vec<&'a str>,
    /// How many such points there are.
    of: usize,
    /// The points a verifier upheld, best first, each with its verdict.
    upheld: Vec<(&'a str, &'a str)>,
}

impl Lead {
    fn total(&self) -> f64 {
        self.decision + self.lifetime + self.data
    }
}

/// Points of a function shown to the investigation that starts there.
const MAX_LEAD_LINES: usize = 8;
/// Targets taken from where the hunters point for each one taken from
/// what the facts' shape suggests. Replayed on the same scan, two to
/// one put the functions of ten of the fourteen known defects among the
/// first 24 targets, where either list alone put nine and six.
const LEADS_PER_SHAPE: usize = 2;

impl Leads {
    /// From the scan's points, by what was known of each before any
    /// investigation: the estimate and the trigger of the passes that
    /// read its function alone. What an investigation, a variant hunt
    /// or a reproduction raised is no lead (the plan would otherwise
    /// follow its own findings), and neither is a point that triage or
    /// a verifier has ruled out.
    pub fn of(points: &[VulnerabilityCandidate]) -> Self {
        use ngnomes_core::domain::{Trigger, Verdict};
        let elsewhere = |s: &String| s.starts_with("variant:") || s == "reproduction";
        let mut by_function: HashMap<Uuid, Lead> = HashMap::new();
        for p in points {
            let Some(function) = p.function else { continue };
            // A finding that took a hunter's point's place carries the finding's text and score.
            if crate::points::investigated(p) || p.sources.iter().all(elsewhere) || p.refuted() || p.verdict() == Some(Verdict::Rejected) {
                continue;
            }
            // The trigger as the hunters and triage saw it: a verdict's
            // word on it belongs to the queue, not to the plan.
            let known = |t: Trigger| (t != Trigger::Unknown).then_some(t);
            let trigger = p.triage.as_ref().and_then(|t| known(t.trigger)).unwrap_or(p.trigger);
            let worth = f64::from(p.rank_score().clamp(0.0, 1.0)) * crate::priority::forecast_factor(trigger) * crate::priority::impact_factor(p.impact()).sqrt();
            if worth <= 0.0 {
                continue;
            }
            let lead = by_function.entry(function).or_default();
            match p.family {
                CweFamily::Logic => lead.decision += worth,
                CweFamily::Temporal => lead.lifetime += worth,
                _ => lead.data += worth,
            }
            // A verifier run that ended without a verdict left a
            // placeholder that reads `plausible`: nobody has verified
            // that point, and it stays a guess.
            let upheld = p.verification.as_ref().filter(|v| !v.unassessed()).and_then(|v| match v.verdict {
                Some(Verdict::Confirmed) => Some("confirmed by a verifier".to_string()),
                Some(Verdict::Plausible) => Some(format!("left plausible by a verifier: {}", headline(&v.reasoning, 240))),
                _ => None,
            });
            lead.points.push(LeadPoint { worth, line: format!("[{}, estimate {:.2}, trigger: {}] {}", p.family.as_str(), p.rank_score(), trigger.as_str(), headline(&p.title, 200)), upheld });
        }
        for lead in by_function.values_mut() {
            lead.points.sort_by(|a, b| b.worth.partial_cmp(&a.worth).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.line.cmp(&b.line)));
        }
        Self { by_function }
    }

    fn get(&self, function: Uuid) -> Option<&Lead> {
        self.by_function.get(&function)
    }

    /// The points raised in `function`, best first, for the task of an
    /// investigation that starts there: the ones nobody has verified,
    /// and apart from them the ones a verifier upheld.
    fn lines(&self, function: Uuid) -> Raised<'_> {
        let all = self.get(function).map(|l| l.points.as_slice()).unwrap_or_default();
        let guesses: Vec<&str> = all.iter().filter(|p| p.upheld.is_none()).map(|p| p.line.as_str()).collect();
        Raised { of: guesses.len(), guesses: guesses.into_iter().take(MAX_LEAD_LINES).collect(), upheld: all.iter().filter_map(|p| p.upheld.as_deref().map(|fate| (p.line.as_str(), fate))).take(MAX_LEAD_LINES).collect() }
    }
}

/// What to investigate, at most `max`. With fewer targets than
/// investigations, the best ones are asked a second time: two runs on
/// one question do not find the same things.
pub fn plan(graph: &Graph, sources: Option<&SourceCache>, ledger: &Ledger, leads: &Leads, in_scope: &BTreeSet<PathBuf>, logic: bool, max: usize) -> Vec<Target> {
    let mut out = targets(graph, sources, ledger, leads, in_scope, logic);
    out.truncate(max);
    let again: Vec<Target> = out.iter().take(max.saturating_sub(out.len())).map(|t| Target { key: format!("{}#2", t.key), label: format!("{} (second run)", t.label), ..t.clone() }).collect();
    out.extend(again);
    out
}

/// Every investigation there is to make, in the order a plan takes
/// them. Two lists take turns, `LEADS_PER_SHAPE` targets of the first
/// to one of the second:
///
/// - where the hunters point: the hunted functions by what is expected
///   to be found in them (`Leads`), each asked the question that fits
///   the kind of defect most of that expectation lies in;
/// - what the shape of the facts suggests, whatever the hunters said:
///   the kinds in turn, the best target of each first. These are the
///   questions a hunter that reads one function cannot raise.
///
/// A question is put to a function once: a target on both lists keeps
/// its earlier place.
///
/// A decision the ledger holds to rules is often enforced in a function
/// it calls, which by its name is about what one of those rules is about
/// (`at_callees`). Such a callee is asked about right after its caller,
/// with those rules first, and the facts' shape gives up its next seat
/// for it. The callees its own rules name come after it in the same way.
/// That needs the callees' bodies; without `sources` no callee is named,
/// and the layer gives them only with `discovery.callee_targets`.
pub fn targets(graph: &Graph, sources: Option<&SourceCache>, ledger: &Ledger, leads: &Leads, in_scope: &BTreeSet<PathBuf>, logic: bool) -> Vec<Target> {
    let mut by_kind: BTreeMap<Kind, Vec<Target>> = BTreeMap::new();
    let hunted = |f: &&FunctionRecord| is_hunted(graph, in_scope, f);
    let near = |f: &FunctionRecord| match f.call_depth {
        Some(0) => 2,
        Some(1..=2) => 1,
        _ => 0,
    };
    let decision = |f: &FunctionRecord, why: &str, rank: u64| Target { kind: Kind::Decision, key: format!("decision:{}", f.id), function: Some(f.id), label: format!("decision: {}", f.name), lead: format!("`{}` ({}): {why}.", f.name, f.file.display()), rank, rules: Vec::new(), seat: Seat::Shape };
    let surface = |f: &FunctionRecord, enters: bool, rank: u64| {
        let inputs: Vec<String> = graph.units.get(&f.id).into_iter().flat_map(|u| u.inputs.iter()).filter(|i| i.trust == Trust::Untrusted).map(|i| format!("{} ({})", i.name, cap(&i.note, 160))).collect();
        let reach = reach(graph, f.id);
        Target {
            kind: Kind::Surface,
            key: format!("surface:{}", f.id),
            function: Some(f.id),
            label: format!("surface: {}", f.name),
            lead: format!(
                "Data from outside {} `{}` ({}): {}. {} function(s) within three calls below it take that data on.",
                if enters { "enters at" } else { "is handled in" },
                f.name,
                f.file.display(),
                inputs.join("; "),
                reach
            ),
            rank: rank + reach * 10,
            rules: Vec::new(),
            seat: Seat::Shape,
        }
    };
    // A member handed to something that may keep it, while another
    // function releases it: the lifetime question seen from the side
    // of whoever holds the pointer, which no release site shows.
    let holding = |f: &FunctionRecord, rank: u64| {
        let held = graph.held_by(f, usize::MAX);
        let kept: Vec<&crate::graph::Held> = held.iter().filter(|h| h.handed_to.iter().any(|c| signals::keeps(c))).take(MAX_HELD).collect();
        if kept.is_empty() {
            return None;
        }
        let lines: Vec<String> = kept.iter().map(|h| format!("  {}.{} is handed to {}; it is released in {}", h.type_name, h.field, h.handed_to.join(", "), h.released_in.iter().take(6).cloned().collect::<Vec<_>>().join(", "))).collect();
        Some(Target {
            kind: Kind::Holding,
            key: format!("holding:{}", f.id),
            function: Some(f.id),
            label: format!("holding: {}", f.name),
            lead: format!("`{}` ({}) hands {} member(s) to code that may keep them, does not release them itself, and another function does:\n{}", f.name, f.file.display(), kept.len(), lines.join("\n")),
            // The more such members, and the fewer places release each, the better the question.
            rank: rank + kept.len() as u64 * 4 + kept.iter().filter(|h| h.released_in.len() <= 2).count() as u64 * 2,
            rules: Vec::new(),
            seat: Seat::Shape,
        })
    };
    for f in graph.functions.iter().filter(hunted) {
        let unit = graph.units.get(&f.id);
        let outside = takes_outside_data(graph, f.id);
        let near = near(f);
        if logic {
            let rules = ledger.sites.get(&f.id).map(Vec::len).unwrap_or(0) as u64;
            let passages = ledger.passage_sites.get(&f.id).map(Vec::len).unwrap_or(0) as u64;
            let decides = signals::decides(f, unit);
            if decides || rules > 0 || passages > 0 {
                let why = match (decides, rules + passages > 0) {
                    (true, true) => "its name or purpose says it takes or feeds a security decision, and the project's documents state rules about what it handles",
                    (true, false) => "its name or purpose says it takes or feeds a security decision",
                    _ => "the project's documents state rules about what it handles",
                };
                by_kind.entry(Kind::Decision).or_default().push(decision(f, why, rules * 3 + passages * 2 + if decides { 4 } else { 0 } + if outside { 2 } else { 0 } + near));
            }
            if let Some(p) = pairwise(graph, f) {
                let (verb, does) = if p.copies { ("copies", "writes") } else { ("compares", "reads") };
                by_kind.entry(Kind::Completeness).or_default().push(Target {
                    kind: Kind::Completeness,
                    key: format!("completeness:{}", f.id),
                    function: Some(f.id),
                    label: format!("completeness: {}", f.name),
                    lead: format!(
                        "`{}` ({}) takes two `{}` and {does} {} of the type's {} fields: it {verb} them.\nFields it {does}: {}\nFields it never touches: {}{}{}",
                        f.name,
                        f.file.display(),
                        p.type_name,
                        p.dealt_with.len(),
                        p.dealt_with.len() + p.left_out.len(),
                        p.dealt_with.join(", "),
                        if p.left_out.is_empty() { "none that the facts list".to_string() } else { p.left_out.join(", ") },
                        if p.hands_on { "\nIt also passes an object of the type whole to another function, which may deal with more of it." } else { "" },
                        // What the decision may also depend on and is not a field of the type at all.
                        beside(graph, f, &p, MAX_SIBLINGS).map(|b| format!("\n{}", b.describe(&p.type_name, p.copies).trim_end())).unwrap_or_default()
                    ),
                    // A comparison of many fields is a comparison of
                    // configurations; a copy ranks behind it, and so does
                    // what hands an object on whole.
                    rank: p.dealt_with.len() as u64 * if p.copies || p.hands_on { 1 } else { 3 } + p.left_out.len().min(8) as u64,
                    rules: Vec::new(),
                    seat: Seat::Shape,
                });
            }
        }
        if let Some(t) = holding(f, if outside { 2 } else { 0 } + near) {
            by_kind.entry(Kind::Holding).or_default().push(t);
        }
        if outside {
            let enters = f.entry.is_some() || f.calls.iter().any(|c| LIBC_READERS.contains(&c.as_str())) || !graph.callers.get(&f.id).into_iter().flatten().any(|c| takes_outside_data(graph, *c));
            if enters {
                by_kind.entry(Kind::Surface).or_default().push(surface(f, true, u64::from(f.line_end.saturating_sub(f.line_start)) / 20 + near));
            }
        }
    }
    for o in graph.objects.iter().filter(|o| !o.free_sites.is_empty() && o.touched_by.len() >= 3) {
        // The scanned code must have a hand in the object's life: a
        // function that only reads a handle it was passed says nothing
        // about when the handle dies.
        let ours: Vec<&ngnomes_core::domain::ObjectToucher> = o.touched_by.iter().filter(|t| in_scope.contains(&t.file) && graph.units.contains_key(&t.function)).collect();
        let manages = |t: &&&ngnomes_core::domain::ObjectToucher| t.kinds.iter().any(|k| matches!(k, TouchKind::Alloc | TouchKind::Free));
        let writes = |t: &&&ngnomes_core::domain::ObjectToucher| t.kinds.contains(&TouchKind::Write);
        let (managed, written) = (ours.iter().filter(manages).count() as u64, ours.iter().filter(writes).count() as u64);
        if managed + written == 0 {
            continue;
        }
        let mut lead = format!("`struct {}` is touched by {} function(s). Allocated in: {}. Released in: {}.", o.type_name, o.touched_by.len(), o.alloc_sites.join(", "), o.free_sites.join(", "));
        if let Some(n) = &o.narrative {
            lead.push_str(&format!("\nOwnership: {}\nInvariants: {}\nMutated outside the main call chains by: {}", n.ownership, n.invariants.join("; "), n.off_path_mutators.join("; ")));
        }
        lead.push_str(&format!("\nFunctions that touch it: {}", o.touched_by.iter().take(40).map(|t| t.name.as_str()).collect::<Vec<_>>().join(", ")));
        by_kind.entry(Kind::Lifecycle).or_default().push(Target {
            kind: Kind::Lifecycle,
            key: format!("lifecycle:{}", o.type_name),
            function: None,
            label: format!("lifecycle: {}", o.type_name),
            lead,
            // An object whose life is in a few hands can be followed. A
            // context that every function is passed cannot, however many
            // of them release something while holding it: what counts
            // is the share of the object's users that create or release
            // it, then how many of them the scan covers.
            rank: (managed * 100 / (o.touched_by.len() as u64).max(1)) * 10 + managed.min(9) * 3 + written.min(9) + (ours.iter().filter(|t| takes_outside_data(graph, t.function)).count() as u64).min(9),
            rules: Vec::new(),
            seat: Seat::Shape,
        });
    }
    for list in by_kind.values_mut() {
        list.sort_by(|a, b| b.rank.cmp(&a.rank).then_with(|| a.key.cmp(&b.key)));
    }
    // What the shape suggests: the kinds take turns, best target of each first.
    let mut shape: Vec<Target> = Vec::new();
    let longest = by_kind.values().map(Vec::len).max().unwrap_or(0);
    for i in 0..longest {
        for kind in Kind::ALL {
            if let Some(t) = by_kind.get(&kind).and_then(|l| l.get(i)) {
                shape.push(t.clone());
            }
        }
    }
    // Where the hunters point: one question per function, the one that
    // fits the kind of defect most of what is expected there lies in.
    let known: HashMap<&str, &Target> = shape.iter().map(|t| (t.key.as_str(), t)).collect();
    let mut pointed: Vec<(f64, Target)> = Vec::new();
    for f in graph.functions.iter().filter(hunted) {
        let Some(lead) = leads.get(f.id).filter(|l| l.total() > 0.0) else { continue };
        let mut kinds = [(lead.decision, Kind::Decision), (lead.lifetime, Kind::Holding), (lead.data, Kind::Surface)];
        kinds.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.1.cmp(&b.1)));
        let rank = (lead.total() * 1000.0) as u64;
        let target = kinds.into_iter().filter(|(worth, _)| *worth > 0.0).find_map(|(_, kind)| match kind {
            Kind::Decision if logic => Some(decision(f, "hunters that read it alone raised decisions here that may not hold", rank)),
            Kind::Holding => holding(f, rank),
            Kind::Surface if takes_outside_data(graph, f.id) => Some(surface(f, false, rank)),
            _ => None,
        });
        if let Some(t) = target {
            // The question as the facts put it, where they do.
            let t = known.get(t.key.as_str()).map(|k| Target { rank, ..(*k).clone() }).unwrap_or(Target { rank, ..t });
            pointed.push((lead.total(), t));
        }
    }
    pointed.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.1.key.cmp(&b.1.key)));
    let naming = sources.filter(|_| logic && !ledger.rules.is_empty()).map(|s| (s, CalleeNaming::new(&ledger.rules, graph.functions.iter().map(|f| f.name.as_str()))));
    let mut out: Vec<Target> = Vec::new();
    let mut taken: HashSet<String> = HashSet::new();
    // Seats of the facts' shape that named callees took and the shape's
    // list has still to give up.
    let mut owed = 0usize;
    // A target goes in with the callees its rules name right after it,
    // and theirs after them. Each takes the next seat of the facts'
    // shape, so the hunters keep two seats in three; and, like any target
    // placed before a list reaches it, a named callee one of the lists
    // holds too is skipped there.
    let place = |t: Target, out: &mut Vec<Target>, taken: &mut HashSet<String>, owed: &mut usize| {
        taken.insert(t.key.clone());
        let mut at = out.len();
        out.push(t);
        let Some((sources, naming)) = &naming else { return };
        while at < out.len() {
            for c in at_callees(graph, sources, ledger, naming, in_scope, &out[at]) {
                if taken.insert(c.key.clone()) {
                    *owed += 1;
                    out.push(c);
                }
            }
            at += 1;
        }
    };
    let (mut pointed, mut shape) = (pointed.into_iter().map(|(_, t)| t), shape.into_iter());
    loop {
        let before = out.len();
        for _ in 0..LEADS_PER_SHAPE {
            if let Some(t) = pointed.by_ref().find(|t| !taken.contains(&t.key)) {
                place(Target { seat: Seat::Lead, ..t }, &mut out, &mut taken, &mut owed);
            }
        }
        // A seat given up is a step too: the loop ends when neither list
        // has a target to place or a seat to give up.
        let gave_up = owed > 0;
        if gave_up {
            owed -= 1;
        } else if let Some(t) = shape.by_ref().find(|t| !taken.contains(&t.key)) {
            place(Target { seat: Seat::Shape, ..t }, &mut out, &mut taken, &mut owed);
        }
        if out.len() == before && !gave_up {
            break;
        }
    }
    out
}

/// Whether the per-function passes hunt `f`: in scope, in the build, with
/// a unit, and no test program.
fn is_hunted(graph: &Graph, in_scope: &BTreeSet<PathBuf>, f: &FunctionRecord) -> bool {
    in_scope.contains(&f.file) && !f.excluded && graph.units.contains_key(&f.id) && f.entry != Some(EntryKind::TestProgram)
}

/// A function that rules of one of its callers name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedCallee {
    pub function: Uuid,
    /// The rules that name it (indices into the ledger's), in the order
    /// of the caller's.
    pub rules: Vec<usize>,
    /// The words of its name they name it by.
    pub words: BTreeSet<String>,
}

/// What an investigation that starts in `f` can read, for naming: `f`,
/// then every function of the tree it calls, whether or not the scan hunts
/// it, one definition per name (the one the scan hunts, if it hunts one:
/// a name with a definition per build configuration is one function
/// here), each with its text.
pub fn readable_from<'g>(graph: &'g Graph, sources: &SourceCache, in_scope: &BTreeSet<PathBuf>, f: &'g FunctionRecord) -> Vec<(&'g FunctionRecord, String)> {
    let called: Vec<Uuid> = graph.callees.get(&f.id).into_iter().flatten().copied().collect();
    let mut names: Vec<&str> = Vec::new();
    for c in called.iter().filter_map(|id| graph.get(*id)) {
        if c.name != f.name && !names.contains(&c.name.as_str()) {
            names.push(&c.name);
        }
    }
    let chosen = names.into_iter().filter_map(|name| {
        let defs: Vec<&FunctionRecord> = graph.named(name).into_iter().filter(|d| called.contains(&d.id)).collect();
        defs.iter().find(|d| is_hunted(graph, in_scope, d)).or(defs.first()).copied()
    });
    std::iter::once(f).chain(chosen).map(|d| (d, sources.function(d))).collect()
}

/// The functions of `readable` (`readable_from`, the first the one that
/// calls the others) that `rules` name (`rules::CalleeNaming::enforced_in`):
/// by a word of the callee's name that few of the ledger's rules use, few
/// of the tree's names carry and no other of them carries, where the
/// callee's text shares words with the rule. The function they are read
/// from is never one of them. In the order of the first rule that names
/// each.
pub fn named_among(naming: &CalleeNaming, readable: &[(&FunctionRecord, String)], rules: &[usize]) -> Vec<NamedCallee> {
    let Some(from) = readable.first().map(|(f, _)| f.id) else { return Vec::new() };
    let list: Vec<Readable> = readable.iter().map(|(d, body)| Readable { id: d.id, name: &d.name, body }).collect();
    let mut out: Vec<NamedCallee> = Vec::new();
    for e in naming.enforced_in(rules, &list).into_iter().filter(|e| e.function != from) {
        match out.iter_mut().find(|c| c.function == e.function) {
            Some(c) => {
                if !c.rules.contains(&e.rule) {
                    c.rules.push(e.rule);
                }
                c.words.extend(e.words);
            }
            None => out.push(NamedCallee { function: e.function, rules: vec![e.rule], words: e.words.into_iter().collect() }),
        }
    }
    out
}

/// The callees of `f` that `rules` name: `named_among` what `f` can read.
pub fn named_callees(graph: &Graph, sources: &SourceCache, naming: &CalleeNaming, in_scope: &BTreeSet<PathBuf>, f: &FunctionRecord, rules: &[usize]) -> Vec<NamedCallee> {
    named_among(naming, &readable_from(graph, sources, in_scope, f), rules)
}

/// The decision targets at the callees that the rules a decision's task
/// shows name (`named_callees`): the rules `t`'s function is held to,
/// after those that named it if it was itself named so (`Ledger::held_to`).
/// By its name such a callee is where the rule is enforced. Read under
/// its caller's question it is one call of many; asked about itself, it
/// is the decision, with the rules that named it shown first. Only
/// callees the scan hunts become targets. The key is the callee's own
/// decision target's, so a function is asked once, wherever its place.
pub fn at_callees(graph: &Graph, sources: &SourceCache, ledger: &Ledger, naming: &CalleeNaming, in_scope: &BTreeSet<PathBuf>, t: &Target) -> Vec<Target> {
    if t.kind != Kind::Decision {
        return Vec::new();
    }
    let Some(f) = t.function.and_then(|id| graph.get(id)) else { return Vec::new() };
    let held = ledger.held_to(f.id, &t.rules);
    if held.is_empty() {
        return Vec::new();
    }
    named_callees(graph, sources, naming, in_scope, f, &held)
        .into_iter()
        .filter_map(|NamedCallee { function, rules, words }| {
            let c = graph.get(function).filter(|c| is_hunted(graph, in_scope, c))?;
            let ids: Vec<&str> = rules.iter().filter_map(|&i| ledger.rules.get(i)).map(|r| r.id.as_str()).collect();
            let words: Vec<String> = words.iter().map(|w| format!("\"{w}\"")).collect();
            Some(Target {
                kind: Kind::Decision,
                key: format!("decision:{}", c.id),
                function: Some(c.id),
                label: format!("decision: {}", c.name),
                lead: format!(
                    "`{}` ({}): `{}` calls it and is held to rule(s) {}, and by its name this function is where they are enforced: the name carries {}, which few of the project's rules use, few of the tree's function names carry and no other function `{}` calls carries. Those rules are listed first below.",
                    c.name,
                    c.file.display(),
                    f.name,
                    ids.join(", "),
                    words.join(", "),
                    f.name
                ),
                rank: t.rank,
                rules,
                seat: Seat::Named(f.id),
            })
        })
        .collect()
}

/// The scan's ledger, searched by the words of a query.
struct Rules(Arc<Lenses>);

#[async_trait]
impl Tool for Rules {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "rules".into(),
            description: "What the project's documents, and the specifications they link to, require: the rules and passages of the scan's ledger that share the most words with `query` (a function, an option, a protocol term). Each rule comes with the passage it was read from and where that is; quote the passage in rule[] with that source as its file.".into(),
            parameters: json!({"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let ledger = &self.0.ledger;
        if ledger.rules.is_empty() && ledger.passages.is_empty() {
            return Ok(ToolResult::text("the scan has no rule ledger (no document with requirement language about this code, or the ledger is switched off); search the documentation with grep"));
        }
        let query: BTreeSet<String> = crate::rules::words(args["query"].as_str().unwrap_or("")).into_iter().collect();
        let shared = |text: &str| crate::rules::words(text).into_iter().collect::<BTreeSet<_>>().intersection(&query).count();
        let mut rules: Vec<(usize, &ProjectRule)> = ledger.rules.iter().map(|r| (shared(&format!("{} {} {}", r.rule, r.quote, r.subjects.join(" "))), r)).filter(|(n, _)| *n > 0).collect();
        rules.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        let mut passages: Vec<(usize, &crate::rules::Passage)> = ledger.passages.iter().map(|p| (shared(&p.text), p)).filter(|(n, _)| *n > 0).collect();
        passages.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.source.cmp(&b.1.source)));
        if rules.is_empty() && passages.is_empty() {
            return Ok(ToolResult::text("nothing in the ledger shares a word with that query; try the terms the documentation would use, or grep the documentation"));
        }
        let mut out = String::new();
        for (_, r) in rules.iter().take(6) {
            out.push_str(&format!("--- rule {} ({}{})\nrequires: {}\npassage: \"{}\"\n", r.id, r.source, if r.external { ", outside the tree" } else { "" }, r.rule, cap(&squeeze(&r.quote), 700)));
        }
        for (_, p) in passages.iter().take(2) {
            out.push_str(&format!("=== passage of {}{}, verbatim ===\n{}\n", p.source, if p.external { " (outside the tree)" } else { "" }, cap(p.text.trim(), 1_800)));
        }
        Ok(ToolResult::text(out))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct EvidenceJson {
    function: String,
    quote: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct FindingJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    function: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    title: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    family: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    cwe: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    landmarks: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    description: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    trigger: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    expected_signal: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    severity: String,
    score: f32,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    trigger_scaffold: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    trigger_conditions: Vec<String>,
    evidence: Vec<EvidenceJson>,
    rule: Vec<ContractQuote>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    external_rule: String,
}

/// The lines a finding quotes from the function it is in: they say which
/// of the name's definitions it is about.
fn own_quotes(f: &FindingJson) -> Vec<&str> {
    f.evidence.iter().filter(|e| e.function.trim() == f.function.trim()).map(|e| e.quote.as_str()).collect()
}

/// The definition a finding is filed under: the one that holds every
/// line it quotes from its function.
fn filed_under<'a>(graph: &'a Graph, sources: &SourceCache, f: &FindingJson) -> Option<&'a FunctionRecord> {
    holder(graph, sources, &f.function, &own_quotes(f))
}

/// What a finding still owes before it is a point.
fn problems(root: &std::path::Path, graph: &Graph, sources: &SourceCache, ledger: &[ProjectRule], passages: &Ledger, f: &FindingJson) -> Vec<String> {
    let mut out = Vec::new();
    let name = f.function.trim();
    let all = graph.named(name);
    if all.is_empty() {
        out.push(graph.not_found(name));
        return out;
    }
    // The definition that holds the lines quoted from the function is
    // the one the finding is about: refused when the build leaves it
    // out, whether or not another definition of the name is built.
    match filed_under(graph, sources, f) {
        Some(rec) if rec.excluded => out.push(if all.len() > 1 { format!("the definition of `{name}` your evidence is in ({}:{}-{}) is not compiled in the build this scan works on", rec.file.display(), rec.line_start, rec.line_end) } else { format!("`{name}` is not compiled in the build this scan works on") }),
        Some(_) => {}
        // A line in no definition is said below; lines each in some
        // definition but in no one of them all are said here.
        None if own_quotes(f).iter().all(|q| in_function(graph, sources, name, q)) => {
            let held: Vec<String> = own_quotes(f)
                .iter()
                .enumerate()
                .map(|(i, q)| {
                    let quote = squeeze(q);
                    let places: Vec<String> = all.iter().filter(|d| squeeze(&sources.function(d)).contains(&quote)).map(|d| format!("{}:{}-{}", d.file.display(), d.line_start, d.line_end)).collect();
                    format!("quote {} is in {}", i + 1, places.join(" and "))
                })
                .collect();
            out.push(format!("the tree defines `{name}` more than once and no one definition holds every line quoted from it ({}): a finding is about one function, so quote the lines of the definition the defect is in, and report a defect of another definition as a finding of its own", held.join("; ")));
        }
        None => {}
    }
    if f.title.trim().is_empty() || f.description.trim().is_empty() {
        out.push("give a title and a description".into());
    }
    if f.evidence.is_empty() {
        out.push("quote in evidence[] the lines the finding rests on, each with the function it is in".into());
    }
    for e in &f.evidence {
        if !in_function(graph, sources, &e.function, &e.quote) {
            out.push(format!("evidence: `{}` is not a passage of `{}` (copy contiguous lines of that function verbatim, at least {MIN_QUOTE_CHARS} characters)", cap(&squeeze(&e.quote), 80), e.function.trim()));
        }
    }
    if CweFamily::parse(&f.family).or_else(|| CweFamily::for_cwe(&f.cwe)) == Some(CweFamily::Logic) {
        // A sentence of a passage the ledger was read from is a rule of
        // the ledger from here on, whether or not a rule was extracted from it.
        let quoted: Vec<ProjectRule> = f.rule.iter().filter_map(|q| passages.quote_from(&q.file, &q.quote, &f.title)).collect();
        let known: Vec<ProjectRule> = if quoted.is_empty() { Vec::new() } else { ledger.iter().cloned().chain(quoted).collect() };
        out.extend(rule_problems(root, if known.is_empty() { ledger } else { &known }, &f.rule));
        if f.rule.is_empty() && f.external_rule.trim().is_empty() {
            out.push("a finding about a decision states the rule that does not hold: quote it in rule[] with its file (the documentation of the option or function, a comment, a test, the code that enforces it on a sibling path, a rule of the ledger), or name the outside specification and section in external_rule".into());
        }
    }
    out
}

/// One per investigation: it counts its refusals.
struct SubmitFindings {
    root: PathBuf,
    graph: Arc<Graph>,
    sources: Arc<SourceCache>,
    ledger: Arc<Vec<ProjectRule>>,
    /// The passages the ledger was read from: a rule may be quoted from one.
    lenses: Arc<Lenses>,
    refused: AtomicU32,
}

#[async_trait]
impl Tool for SubmitFindings {
    fn spec(&self) -> ToolSpec {
        let quote = json!({"type":"object","properties":{"file":{"type":"string","description":"path relative to the project root, or the source the `rules` tool gives for a rule or a passage"},"quote":{"type":"string","description":"one contiguous passage, copied verbatim"}},"required":["file","quote"]});
        ToolSpec {
            name: "submit_findings".into(),
            description: format!("Finish the investigation. At most {MAX_FINDINGS} findings; none, with `examined`, when the code holds. Every evidence quote must be a passage of the function it names; a finding of family `logic` needs rule[] (or external_rule). A case you judge harmless goes in set_aside[], not into silence."),
            parameters: json!({"type":"object","properties":{
                "findings":{"type":"array","items":{"type":"object","properties":{
                    "function":{"type":"string","description":"the function the defect is in (where a fix would go)"},
                    "title":{"type":"string"},
                    "family":{"type":"string","enum":["spatial","temporal","pointer","integer","concurrency","input","resource","arithmetic","logic"]},
                    "cwe":{"type":"string","description":"CWE-nnn"},
                    "landmarks":{"type":"string","description":"where in that function, as control-flow landmarks, never line numbers"},
                    "description":{"type":"string","description":"the invariant, how it is violated, and why the checks that exist do not cover it"},
                    "trigger":{"type":"string","enum":["input","caller","fault"],"description":"who decides that this is reached: data from outside alone, the calling application, or a failure of the environment"},
                    "evidence":{"type":"array","description":"the lines the finding rests on","items":{"type":"object","properties":{"function":{"type":"string"},"quote":{"type":"string","description":"contiguous lines of that function, verbatim"}},"required":["function","quote"]}},
                    "rule":{"type":"array","description":"for a decision that does not hold: where the project states what should happen","items":quote},
                    "external_rule":{"type":"string","description":"when the rule is stated only outside the tree: the specification and section"},
                    "expected_signal":{"type":"string","enum":["asan","ubsan","tsan","msan","assertion","crash","hang"]},
                    "severity":{"type":"string","enum":["info","low","medium","high","critical"]},
                    "score":{"type":"number","description":"0 to 1: how sure you are after trying to refute it"},
                    "trigger_scaffold":{"type":"string","description":"the calls and state, from an entry point, that reach it"},
                    "trigger_conditions":{"type":"array","items":{"type":"string"}}},
                    "required":["function","title","family","description","trigger","evidence","score"]}},
                "set_aside":{"type":"array","description":"cases you met in which a check is skipped, a setting is not consulted or a step runs twice, and that you do not report as findings because you judge them harmless, intended or unlikely. At most three; each is read by a second agent","items":{"type":"object","properties":{
                    "function":{"type":"string","description":"the function the case is in"},
                    "quote":{"type":"string","description":"the line(s) of that function under which the check is skipped or the setting is not consulted, verbatim"},
                    "case":{"type":"string","description":"the input, setting or path, and what is then accepted or done"},
                    "why":{"type":"string","description":"why you set it aside"},
                    "family":{"type":"string","enum":["spatial","temporal","pointer","integer","concurrency","input","resource","arithmetic","logic"]},
                    "permitted_by":{"type":"object","description":"the passage of the tree that says the behaviour is intended, when there is one","properties":{"file":{"type":"string"},"quote":{"type":"string"}},"required":["file","quote"]}},
                    "required":["function","quote","case","why"]}},
                "examined":{"type":"string","description":"what you checked and found sound, in a few sentences"}},
                "required":["findings","examined"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let findings: Vec<Value> = args.get("findings").and_then(|f| f.as_array()).cloned().unwrap_or_default();
        if findings.len() > MAX_FINDINGS {
            return Ok(ToolResult::error(format!("at most {MAX_FINDINGS} findings: keep the ones you are surest of")));
        }
        let mut sound = Vec::new();
        let mut owed = Vec::new();
        for (i, v) in findings.iter().enumerate() {
            let f: FindingJson = serde_json::from_value(v.clone()).unwrap_or_default();
            let p = problems(&self.root, &self.graph, &self.sources, &self.ledger, &self.lenses.ledger, &f);
            if p.is_empty() {
                sound.push(v.clone());
            } else {
                owed.push(format!("finding {} ({}): {}", i + 1, cap(f.title.trim(), 60), p.join("; ")));
            }
        }
        // A quote can be mended; after two refusals what is sound is
        // taken and the rest is dropped, so a run does not end with
        // nothing over one stubborn finding.
        if !owed.is_empty() && self.refused.fetch_add(1, Ordering::SeqCst) < REFUSALS {
            return Ok(ToolResult::error(format!("{}\nMend these and submit again, or leave out a finding you cannot support.", owed.join("\n"))));
        }
        // A case set aside stands on a line of the function it names,
        // like a finding, and in a definition the build has. One whose
        // line is not there is dropped without a refusal: it was not what
        // the run was for.
        let aside: Vec<Value> = args
            .get("set_aside")
            .and_then(|a| a.as_array())
            .into_iter()
            .flatten()
            .filter(|v| {
                let a: AsideJson = serde_json::from_value((*v).clone()).unwrap_or_default();
                !a.case.trim().is_empty() && in_function(&self.graph, &self.sources, &a.function, &a.quote) && holder(&self.graph, &self.sources, &a.function, &[a.quote.as_str()]).is_some_and(|f| !f.excluded)
            })
            .take(MAX_SET_ASIDE)
            .cloned()
            .collect();
        Ok(ToolResult::finish("recorded", json!({"findings": sound, "set_aside": aside, "dropped": owed.len(), "examined": args.get("examined").cloned().unwrap_or(Value::Null)})))
    }
}

/// A case an investigation met and set aside.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct AsideJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    function: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    quote: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    case: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    why: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    family: String,
    permitted_by: Option<ContractQuote>,
}

/// The cases a finished investigation set aside, as points. An agent
/// that names a case the code does not cover and calls it harmless has
/// found something and judged its consequence; the judgement is not
/// evidence, so the case is read by the verifier like any other point.
/// A case the project's own documents permit, by a passage code finds
/// in its file, is no point. These are marked `aside:<kind>` and scored
/// at the floor a logic point needs to be looked at.
fn set_aside_points(value: &Value, target: &Target, graph: &Graph, sources: &SourceCache, root: &std::path::Path) -> Vec<VulnerabilityCandidate> {
    let cases: Vec<AsideJson> = value.get("set_aside").cloned().and_then(|a| serde_json::from_value(a).ok()).unwrap_or_default();
    let mut out = Vec::new();
    for a in cases {
        // Under the definition its line is in.
        let Some(rec) = holder(graph, sources, &a.function, &[a.quote.as_str()]) else { continue };
        if a.permitted_by.as_ref().map(|q| crate::verify::quote_problems(root, "permitted_by", std::slice::from_ref(q)).is_empty()).unwrap_or(false) {
            continue;
        }
        let family = match CweFamily::parse(&a.family) {
            Some(f) => f,
            None => match target.kind {
                Kind::Decision | Kind::Completeness => CweFamily::Logic,
                Kind::Surface => CweFamily::Input,
                Kind::Lifecycle | Kind::Holding => CweFamily::Temporal,
            },
        };
        let point = PointJson {
            title: headline(&a.case, 160),
            family: family.as_str().to_string(),
            landmarks: cap(&squeeze(&a.quote), 300),
            description: format!(
                "{}
Evidence ({}): {}
The investigation that met this case set it aside: {}
That is a judgement of the consequence, not evidence that the code prevents the case.",
                a.case.trim(),
                a.function.trim(),
                cap(&squeeze(&a.quote), 300),
                cap(a.why.trim(), 400)
            ),
            score: crate::generate::LOGIC_POINT_SCORE,
            ..Default::default()
        };
        out.extend(candidate(point, rec, &format!("aside:{}", target.kind.as_str()), None, graph.subsystem_of(rec).map(|(n, _)| n.to_string())));
    }
    out
}

/// The findings of a finished investigation as points, each under the
/// definition the lines it quotes from its function are in.
fn points_of(value: &Value, target: &Target, graph: &Graph, sources: &SourceCache) -> Vec<VulnerabilityCandidate> {
    let findings: Vec<FindingJson> = value.get("findings").cloned().and_then(|f| serde_json::from_value(f).ok()).unwrap_or_default();
    let mut out = Vec::new();
    for f in findings {
        let Some(rec) = filed_under(graph, sources, &f) else { continue };
        let mut description = f.description.trim().to_string();
        for e in &f.evidence {
            description.push_str(&format!("\nEvidence ({}): {}", e.function.trim(), cap(&squeeze(&e.quote), 300)));
        }
        for q in &f.rule {
            description.push_str(&format!("\nRule ({}): \"{}\"", q.file.trim(), cap(&squeeze(&q.quote), 400)));
        }
        if !f.external_rule.trim().is_empty() {
            description.push_str(&format!("\nRule named, outside the tree and unchecked: {}", cap(f.external_rule.trim(), 300)));
        }
        let point = PointJson {
            title: f.title,
            family: f.family,
            cwe: f.cwe,
            landmarks: f.landmarks,
            description,
            expected_signal: f.expected_signal,
            severity: f.severity,
            score: f.score,
            trigger_scaffold: f.trigger_scaffold,
            trigger_conditions: f.trigger_conditions,
            trigger: f.trigger,
            ..Default::default()
        };
        out.extend(candidate(point, rec, &format!("hunt:{}", target.kind.as_str()), None, graph.subsystem_of(rec).map(|(n, _)| n.to_string())));
    }
    out
}

/// What the agent is told to start from.
fn task(ctx: &LayerContext, graph: &Graph, sources: &SourceCache, lenses: &Lenses, leads: &Leads, t: &Target, known: &str) -> String {
    let mut p = format!("{}\n\nWHAT THE FACTS SHOW\n{}\n", hunt_question(t.kind.as_str()), t.lead);
    if !known.is_empty() {
        p.push_str(&format!("\n{known}\n"));
    }
    let Raised { guesses: raised, of, upheld } = t.function.map(|id| leads.lines(id)).unwrap_or_default();
    if !raised.is_empty() {
        p.push_str(&format!("\nWHAT THE HUNTERS RAISED HERE\n{of} point(s) were raised in the starting function by hunters that each read it alone, once{}. They are guesses: none of them could read a caller, a callee, the writer of a field or the documentation, and none has been verified. Do what they could not. Settle the ones your question bears on with the code they did not see, report those that hold as findings of your own with the lines they rest on, and look for what they missed: where several were raised, one cause that none states exactly is often behind them.\n", if of > raised.len() { format!(" (the {} most worth a look are listed)", raised.len()) } else { String::new() }));
        for line in raised {
            p.push_str(&format!("- {line}\n"));
        }
    }
    if !upheld.is_empty() {
        // Verdicts exist whenever investigations run over a store that
        // was verified before: a resumed scan, and every question asked again.
        // A question asked again is told above that nothing on record is to be
        // reported again; a first asking may still settle what a verifier left open.
        let ask = if t.key.ends_with("#after") {
            "Like what is listed above, none of them is to be reported again, as a finding or in set_aside[]."
        } else {
            "One that is confirmed is not to be reported again, as a finding or in set_aside[]. One that was left plausible is still open: report it only if you can show, with the lines, what its verifier could not settle."
        };
        p.push_str(&format!("\nWHAT A VERIFIER HAS ALREADY UPHELD HERE\n{} point(s) raised in the starting function have since been read by a verifier, which upheld them. They are on record with their verdicts and say where to look, not what to report. {ask} Look for what none of them covers.\n", upheld.len()));
        for (line, fate) in upheld {
            p.push_str(&format!("- {line}\n  [{fate}]\n"));
        }
    }
    let Some(f) = t.function.and_then(|id| graph.get(id)) else {
        p.push_str("\nStart with object_lifespan for the type, then read the functions that release it.");
        return p;
    };
    if let Some(u) = graph.units.get(&f.id) {
        p.push_str(&format!("\nAnnotation of `{}`: {}\n", f.name, u.purpose));
        for i in &u.inputs {
            p.push_str(&format!("  input {} [{:?}]: {}\n", i.name, i.trust, cap(&i.note, 200)));
        }
    }
    let path = graph.path_to_entry(f.id);
    if !path.is_empty() {
        p.push_str(&format!("Path from an entry point: {}\n", path.join(" → ")));
    }
    let callers: Vec<&str> = graph.callers.get(&f.id).into_iter().flatten().filter_map(|id| graph.get(*id)).map(|c| c.name.as_str()).take(20).collect();
    if !callers.is_empty() {
        p.push_str(&format!("Called by: {}\n", callers.join(", ")));
    }
    if ctx.config.discovery.field_flows {
        let flows = graph.flows.consumed_by(f, 12);
        if !flows.is_empty() {
            p.push_str("Fields read here and written elsewhere:\n");
            for fl in &flows {
                p.push_str(&format!("  {}.{} ← {}\n", fl.type_name, fl.field, fl.writers.join(", ")));
            }
        }
        for g in graph.set_below(f, 4) {
            p.push_str(&format!("Its callers ({}) test {}.{} before calling it, and only {} writes that field: does every path through `{}` reach the write?\n", g.tested_by.iter().take(4).cloned().collect::<Vec<_>>().join(", "), g.type_name, g.field, g.written_in.join(", "), f.name));
        }
        let made = graph.flows.produced_by(f, 12);
        if !made.is_empty() {
            p.push_str("Fields written here and read elsewhere (each reader counts on the value on every path that leaves this function):\n");
            for m in &made {
                p.push_str(&format!("  {}.{} → {}{}\n", m.type_name, m.field, m.readers.iter().take(6).cloned().collect::<Vec<_>>().join(", "), if m.sole_writer { " (written nowhere else)" } else { "" }));
            }
        }
    }
    if ctx.config.discovery.arm_differences {
        let arms = crate::generate::arms_block(sources, f);
        if !arms.is_empty() {
            p.push_str(&format!("In `{}`, {arms}", f.name));
        }
    }
    if matches!(t.kind, Kind::Decision | Kind::Completeness) {
        if let Some(brief) = lenses.ledger.brief_with(f.id, &t.rules) {
            p.push_str(&format!("\n{brief}\n"));
        }
    }
    p.push_str(&format!("\n=== {} ({}:{}-{}) ===\n{}\n", f.name, f.file.display(), f.line_start, f.line_end, cap(&sources.function(f), SOURCE_CHARS)));
    p
}

#[derive(Debug, Default)]
pub struct Hunted {
    /// Investigations planned for this scan.
    pub planned: usize,
    /// Run now, by kind.
    pub run: BTreeMap<&'static str, usize>,
    /// Of those, the decisions asked at a callee its caller's rules name.
    pub named: usize,
    /// Finished by an earlier run of this scan.
    pub resumed: usize,
    /// Points raised now; they are in the store.
    pub fresh: Vec<Uuid>,
    /// Findings dropped for a quote that code could not find.
    pub dropped: usize,
    /// Cases an investigation set aside, kept as points for the verifier.
    pub set_aside: usize,
    /// Runs that ended without submitting anything.
    pub unfinished: usize,
    pub model_errors: usize,
    pub model_off: Option<String>,
    pub skipped_for_time: usize,
    /// Not started because the investigations before them had stopped
    /// finding anything (`discovery.hunt_dry_limit`).
    pub left_dry: usize,
}

impl Hunted {
    /// Add what a further round of investigations did.
    fn absorb(&mut self, more: Hunted) {
        for (kind, n) in more.run {
            *self.run.entry(kind).or_insert(0) += n;
        }
        self.named += more.named;
        self.fresh.extend(more.fresh);
        self.dropped += more.dropped;
        self.set_aside += more.set_aside;
        self.unfinished += more.unfinished;
        self.model_errors += more.model_errors;
        self.skipped_for_time += more.skipped_for_time;
        self.left_dry += more.left_dry;
        if self.model_off.is_none() {
            self.model_off = more.model_off;
        }
    }

    pub fn summary(&self) -> String {
        let n: usize = self.run.values().sum();
        let named = if self.named > 0 { format!("; {} of the decisions at a callee its caller's rules name", self.named) } else { String::new() };
        let mut s = format!("investigations: {n} run ({}{named}), {} finding(s)", self.run.iter().map(|(k, n)| format!("{n} {k}")).collect::<Vec<_>>().join(", "), self.fresh.len().saturating_sub(self.set_aside));
        for (n, what) in [(self.set_aside, "case(s) set aside and kept for the verifier"), (self.resumed, "finished by an earlier run"), (self.dropped, "finding(s) dropped for a quote not in its function"), (self.unfinished, "ended without submitting"), (self.skipped_for_time, "skipped for time"), (self.left_dry, "not started, the ones before them having found nothing"), (self.model_errors, "failed on the model")] {
            if n > 0 {
                s.push_str(&format!(", {n} {what}"));
            }
        }
        s
    }
}

/// Keys of the investigations an earlier run of this scan finished.
fn done(ctx: &LayerContext) -> Result<BTreeSet<String>> {
    Ok(ctx.store.artifacts(ctx.scan)?.iter().filter(|a| a.kind == DONE).filter_map(|a| a.created_by.strip_prefix("discovery/hunt/").map(str::to_string)).collect())
}

/// The bodies `targets` reads to name the callees a decision's rules name
/// (`at_callees`): only with `discovery.callee_targets`, which is off until
/// a bench run shows those seats pay. Without them no callee is named, and
/// the plan is the one the hunters and the facts' shape make alone.
fn naming_from<'a>(cfg: &ngnomes_core::config::DiscoveryConfig, sources: &'a SourceCache) -> Option<&'a SourceCache> {
    cfg.callee_targets.then_some(sources)
}

/// Run the scan's investigations. Their points go to the store as each
/// one finishes, with a mark, so a resumed scan asks nothing twice.
pub async fn run(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, lenses: &Arc<Lenses>, in_scope: &BTreeSet<PathBuf>, points: &[VulnerabilityCandidate]) -> Result<Hunted> {
    let cfg = &ctx.config.discovery;
    let mut out = Hunted::default();
    if cfg.hunts == 0 {
        return Ok(out);
    }
    let leads = Arc::new(Leads::of(points));
    let targets = plan(graph, naming_from(cfg, sources), &lenses.ledger, &leads, in_scope, cfg.logic, cfg.hunts);
    out.planned = targets.len();
    let finished = done(ctx)?;
    let mut pending: Vec<Target> = targets.into_iter().filter(|t| !finished.contains(&t.key)).collect();
    out.resumed = out.planned - pending.len();
    // The allowance is for the scan, not for the run. A resumed scan
    // plans from the points it has by then, so its plan may name
    // targets the first run's did not: it starts only as many as the
    // earlier runs left of `discovery.hunts`.
    pending.truncate(cfg.hunts.saturating_sub(finished.iter().filter(|k| !k.ends_with("#after")).count()));
    // With investigations to spare, the best questions are put a second
    // time. The second run comes after the first and is told what the
    // first tested: two runs on one prompt at once settle on the same
    // invariant and find the same things.
    let (first, second): (Vec<Target>, Vec<Target>) = pending.into_iter().partition(|t| !t.key.contains('#'));
    if !first.is_empty() {
        out.absorb(run_targets(ctx, graph, sources, lenses, &leads, first.into_iter().map(|t| (t, String::new())).collect(), HUNT_DEADLINE).await?);
    }
    if !second.is_empty() && out.model_off.is_none() && out.left_dry > 0 {
        // The first askings ended on a run of empty ones: a second asking of the best would be one more.
        out.left_dry += second.len();
    } else if !second.is_empty() && out.model_off.is_none() {
        let records = records(ctx)?;
        let todo = second.into_iter().map(|t| (tested(records.get(t.key.split('#').next().unwrap_or(&t.key))), t)).map(|(known, t)| (t, known)).collect();
        out.absorb(run_targets(ctx, graph, sources, lenses, &leads, todo, HUNT_DEADLINE).await?);
    }
    Ok(out)
}

/// What every finished investigation of this scan submitted, by its key.
fn records(ctx: &LayerContext) -> Result<BTreeMap<String, Value>> {
    let mut out = BTreeMap::new();
    for a in ctx.store.artifacts(ctx.scan)?.iter().filter(|a| a.kind == DONE) {
        let Some(key) = a.created_by.strip_prefix("discovery/hunt/") else { continue };
        if let Some(record) = ctx.store.artifact_bytes(ctx.scan, &a.id)?.and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
            out.insert(key.to_string(), record);
        }
    }
    Ok(out)
}

/// What a second run of a question is told about the first: what it
/// examined and what it reported, and that another invariant is wanted.
/// Nothing, when the first run left no record of what it tested.
fn tested(first: Option<&Value>) -> String {
    let Some(first) = first else { return String::new() };
    let examined = first.get("examined").and_then(Value::as_str).unwrap_or("").trim();
    let titles = |list: &str, field: &str| -> Vec<String> { first.get(list).and_then(Value::as_array).into_iter().flatten().filter_map(|f| f.get(field).and_then(Value::as_str)).map(|t| cap(t.trim(), 160)).collect() };
    let (found, aside) = (titles("findings", "title"), titles("set_aside", "case"));
    if examined.is_empty() && found.is_empty() && aside.is_empty() {
        return String::new();
    }
    let mut s = String::from("WHAT A FIRST RUN ALREADY TESTED\nThis same question was put here once already.\n");
    if !examined.is_empty() {
        s.push_str(&format!("That run examined: {}\n", cap(examined, 1_500)));
    }
    s.push_str(&format!("It reported: {}\n", if found.is_empty() { "no finding".to_string() } else { found.join("; ") }));
    if !aside.is_empty() {
        s.push_str(&format!("It set aside: {}\n", aside.join("; ")));
    }
    s.push_str("Do not repeat that work. State a different invariant: something else that must always hold here, for a different party that relies on it (the caller that acts on the answer, the object that is kept for later, the other end, the next call), and test that.");
    s
}

/// A question that found one thing wrong has seldom found everything,
/// and two runs on one question do not find the same things. After
/// verification, each investigation with a finding the verifier upheld
/// is asked once more, told what is known and asked for what the first
/// answer did not cover. Depth goes where a question has paid, not
/// where a score guessed it might. At most `discovery.variants` of
/// them; what they report is triaged and verified like any other point.
pub async fn again(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, lenses: &Arc<Lenses>, in_scope: &BTreeSet<PathBuf>, points: &[VulnerabilityCandidate]) -> Result<Hunted> {
    let cfg = &ctx.config.discovery;
    if cfg.hunts == 0 || cfg.variants == 0 || ctx.past(crate::variants::VARIANT_DEADLINE) {
        return Ok(Hunted::default());
    }
    // What each finished investigation reported: the function and the
    // title of each finding and each case it set aside.
    let mut reported: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (key, record) in records(ctx)? {
        let own = [("findings", "title"), ("set_aside", "case")].into_iter().flat_map(|(list, field)| {
            record.get(list).and_then(Value::as_array).into_iter().flatten().filter_map(move |f| Some((f.get("function").and_then(Value::as_str)?.trim().to_string(), f.get(field).and_then(Value::as_str)?.to_string())))
        });
        reported.entry(key).or_default().extend(own);
    }
    // Every target there is, not this run's plan: the plan follows the
    // points, and the questions that paid were picked from an earlier state of them.
    let leads = Arc::new(Leads::of(points));
    let targets = targets(graph, naming_from(cfg, sources), &lenses.ledger, &leads, in_scope, cfg.logic);
    let todo = paid(&targets, &reported, points, cfg.variants);
    if todo.is_empty() {
        return Ok(Hunted::default());
    }
    let planned = todo.len();
    let mut got = run_targets(ctx, graph, sources, lenses, &leads, todo, crate::variants::VARIANT_DEADLINE).await?;
    got.planned = planned;
    Ok(got)
}

/// The key under which a target is asked again.
fn after(key: &str) -> String {
    format!("{}#after", key.split('#').next().unwrap_or(key))
}

/// Whether a point is one an investigation reported: in the function it
/// named, under the title it gave, as the point carries it (a title is
/// clipped to a length, and a case set aside becomes a one-line headline).
fn reported_as(p: &VulnerabilityCandidate, own: &[(String, String)]) -> bool {
    let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ").trim_end_matches('…').trim_end().to_string();
    let title = norm(&p.title);
    !title.is_empty()
        && own.iter().any(|(function, reported)| {
            let reported = norm(reported);
            function == &p.function_name && !reported.is_empty() && (reported.starts_with(&title) || title.starts_with(&reported))
        })
}

/// The investigations to ask again, best first, each with what it is
/// told is already known. `reported` maps the key of a finished
/// investigation to the function and title of each finding it reported
/// and each case it set aside. One is asked again when a point it raised
/// itself was upheld by the verifier, would matter if real
/// (`variants::MIN_STAKE`), and is neither a misuse of the interface nor
/// outside the project's policy; and only once. Another investigation's
/// finding in the same function is that one's.
pub fn paid(targets: &[Target], reported: &BTreeMap<String, Vec<(String, String)>>, points: &[VulnerabilityCandidate], max: usize) -> Vec<(Target, String)> {
    use ngnomes_core::domain::Verdict;
    let mut out: Vec<(u32, Target, String)> = Vec::new();
    for t in targets.iter().filter(|t| !t.key.contains('#')) {
        if reported.contains_key(&after(&t.key)) {
            continue;
        }
        // Both runs of a question count as one.
        let own: Vec<(String, String)> = reported.iter().filter(|(k, _)| k.split('#').next() == Some(t.key.as_str())).flat_map(|(_, items)| items.iter().cloned()).collect();
        let places: BTreeSet<&str> = own.iter().map(|(f, _)| f.as_str()).collect();
        if places.is_empty() {
            continue;
        }
        // What the investigation reported, and what it set aside: a case
        // it called harmless and the verifier upheld was a find all the same.
        let (lens, aside) = (format!("hunt:{}", t.kind.as_str()), format!("aside:{}", t.kind.as_str()));
        let here: Vec<&VulnerabilityCandidate> = points.iter().filter(|p| places.contains(p.function_name.as_str())).collect();
        let upheld = |p: &&&VulnerabilityCandidate| {
            // A verifier run that ended without a verdict left a placeholder: it upheld nothing.
            (p.sources.contains(&lens) || p.sources.contains(&aside))
                && reported_as(p, &own)
                && matches!(p.verdict(), Some(Verdict::Confirmed | Verdict::Plausible))
                && p.verification.as_ref().map(|v| !v.unassessed()).unwrap_or(false)
                && !p.misuse_only()
                && !p.out_of_policy()
                && crate::priority::stake(p) >= crate::variants::MIN_STAKE
        };
        let Some(best) = here.iter().filter(upheld).map(|p| p.priority).max() else { continue };
        let mut known = String::from("WHAT IS ALREADY KNOWN\nThis question was asked here before. On record in the function(s) it reported in:\n");
        let mut listed: Vec<&&VulnerabilityCandidate> = here.iter().filter(|p| p.sources.contains(&lens) || p.sources.contains(&aside) || p.verdict().is_some()).collect();
        listed.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
        for p in listed.iter().take(MAX_KNOWN) {
            let fate = match p.verdict() {
                Some(Verdict::Confirmed) => "upheld by the verifier".to_string(),
                Some(Verdict::Plausible) => "left plausible by the verifier".to_string(),
                Some(Verdict::Rejected) => format!("rejected by the verifier: {}", cap(p.verification.as_ref().map(|v| v.reasoning.trim()).unwrap_or(""), 240)),
                None => "not verified".to_string(),
            };
            known.push_str(&format!("- {} (in {}) [{fate}]\n  {}\n", p.title, p.function_name, cap(p.description.lines().next().unwrap_or("").trim(), 300)));
        }
        known.push_str(
            "None of these is to be reported again. A question that found one thing wrong has seldom found everything: put it again to what the first answer did not cover (the other fields and settings, the other forms of the value, the other paths and callers, the sibling functions that share the job) and report only what is not on this list. `findings: []` with what you examined is the right answer when the list is complete.",
        );
        out.push((best, Target { key: after(&t.key), label: format!("{} (asked again)", t.label), ..t.clone() }, known));
    }
    out.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.key.cmp(&b.1.key)));
    out.truncate(max);
    out.into_iter().map(|(_, t, known)| (t, known)).collect()
}

/// Run investigations, each with what it is told is already known
/// (nothing, the first time). Their points go to the store as each one
/// finishes, with a mark.
async fn run_targets(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, lenses: &Arc<Lenses>, leads: &Arc<Leads>, todo: Vec<(Target, String)>, deadline: f64) -> Result<Hunted> {
    let cfg = &ctx.config.discovery;
    let root = ctx.scope.root.clone();
    let mut tools = read_only_tools(&root, graph, sources);
    tools.push(Arc::new(Rules(Arc::clone(lenses))));
    let tools = Arc::new(tools);
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_orchestrator::LedgeredLlm::new(ctx.clone(), Tier::Strong, 0));
    let ledger = Arc::new(ctx.store.project_rules(ctx.scan)?);
    let shared = Arc::new(Mutex::new((Hunted::default(), 0usize, None::<ngnomes_core::error::Error>)));
    // How many investigations in a row have come back with nothing. The
    // targets are taken best first, so a long run of empty ones says the
    // rest will be empty too.
    let dry = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dry_limit = cfg.hunt_dry_limit;
    let max_steps = cfg.hunt_max_steps;
    let pool = ctx.pool("investigation");
    let (ctx2, graph2, sources2, lenses2, leads2, shared2) = (ctx.clone(), Arc::clone(graph), Arc::clone(sources), Arc::clone(lenses), Arc::clone(leads), Arc::clone(&shared));
    let _ = pool
        .run_all(todo, move |(t, known)| {
            let (ctx, graph, sources, lenses, leads, shared, tools, llm, ledger, root, dry) = (ctx2.clone(), Arc::clone(&graph2), Arc::clone(&sources2), Arc::clone(&lenses2), Arc::clone(&leads2), Arc::clone(&shared2), Arc::clone(&tools), Arc::clone(&llm), Arc::clone(&ledger), root.clone(), Arc::clone(&dry));
            async move {
                if ctx.past(deadline) {
                    shared.lock().unwrap().0.skipped_for_time += 1;
                    return Ok(());
                }
                if dry_limit > 0 && dry.load(Ordering::SeqCst) >= dry_limit {
                    shared.lock().unwrap().0.left_dry += 1;
                    return Ok(());
                }
                let mut tools = tools.to_vec();
                tools.push(Arc::new(SubmitFindings { root, graph: Arc::clone(&graph), sources: Arc::clone(&sources), ledger, lenses: Arc::clone(&lenses), refused: AtomicU32::new(0) }));
                let agent = AgentLoop::new(llm, tools, AgentConfig { max_steps, ..AgentConfig::default() }.nudged(2).labelled(format!("investigate {}", t.label)).observed(ctx.agent_observer()).steered(ctx.agent_steering()));
                let run = agent.run(HUNT_SYSTEM, &task(&ctx, &graph, &sources, &lenses, &leads, &t, &known)).await;
                let mut s = shared.lock().unwrap();
                match run {
                    Ok(run) => {
                        s.1 += 1;
                        *s.0.run.entry(t.kind.as_str()).or_insert(0) += 1;
                        s.0.named += usize::from(matches!(t.seat, Seat::Named(_)));
                        let (points, record) = match &run.outcome {
                            AgentOutcome::Finished(v) => {
                                s.0.dropped += v.get("dropped").and_then(Value::as_u64).unwrap_or(0) as usize;
                                let mut points = points_of(v, &t, &graph, &sources);
                                let aside = set_aside_points(v, &t, &graph, &sources, &ctx.scope.root);
                                s.0.set_aside += aside.len();
                                points.extend(aside);
                                // The mark is stored by its content: without the key
                                // in it, two investigations that submit the same thing
                                // (or nothing) would leave one mark between them.
                                let mut record = v.clone();
                                if let Some(o) = record.as_object_mut() {
                                    o.insert("key".into(), json!(t.key));
                                }
                                (points, record)
                            }
                            _ => {
                                s.0.unfinished += 1;
                                (Vec::new(), json!({"key": t.key, "unfinished": true}))
                            }
                        };
                        // The points, the rules they quoted from a passage, and the mark,
                        // together: a phase that ends early keeps all three or none.
                        let stored = points
                            .iter()
                            .try_for_each(|p| ctx.store.put_candidate(ctx.scan, p.clone()))
                            .and_then(|_| lenses.ledger.join_quoted(&ctx))
                            .and_then(|_| ctx.store.put_artifact(ctx.scan, DONE, &format!("discovery/hunt/{}", t.key), record.to_string().as_bytes()).map(|_| ()));
                        match stored {
                            Ok(()) => s.0.fresh.extend(points.iter().map(|p| p.id)),
                            Err(e) => {
                                if s.2.is_none() {
                                    s.2 = Some(e);
                                }
                            }
                        }
                        if points.is_empty() {
                            dry.fetch_add(1, Ordering::SeqCst);
                        } else {
                            dry.store(0, Ordering::SeqCst);
                        }
                        ctx.note(format!("investigated {}: {} finding(s) in {} step(s)", t.label, points.len(), run.steps));
                    }
                    Err(e) => match crate::model_gate(&e) {
                        Some(m) => {
                            s.0.model_errors += 1;
                            if s.0.model_off.is_none() {
                                s.0.model_off = Some(m);
                            }
                        }
                        None => {
                            if s.2.is_none() {
                                s.2 = Some(e);
                            }
                        }
                    },
                }
                Ok::<(), ngnomes_core::error::Error>(())
            }
        })
        .await;
    let mut s = shared.lock().unwrap();
    if let Some(e) = s.2.take() {
        return Err(e);
    }
    let succeeded = s.1;
    let mut got = std::mem::take(&mut s.0);
    if !crate::generate::model_stopped(succeeded, got.model_errors) {
        got.model_off = None;
    }
    Ok(got)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{ObjectTouch, Param, TypeKind};

    fn func(name: &str, params: &[(&str, &str)], touches: &[(&str, &str, TouchKind)]) -> FunctionRecord {
        FunctionRecord {
            id: Uuid::new_v4(),
            file: PathBuf::from("a.c"),
            name: name.into(),
            signature: String::new(),
            params: params.iter().map(|(n, t)| Param { name: n.to_string(), type_text: t.to_string() }).collect(),
            return_type: "int".into(),
            line_start: 1,
            line_end: 9,
            body_hash: String::new(),
            is_static: false,
            calls: vec![],
            entry: None,
            reachable: true,
            call_depth: Some(1),
            compiled: None,
            excluded: false,
            touches: touches.iter().map(|(t, f, k)| ObjectTouch { type_name: t.to_string(), field: Some(f.to_string()), kind: *k, line: 2, callee: None }).collect(),
            arm_differences: vec![],
        }
    }

    fn graph_with(functions: Vec<FunctionRecord>, fields: &[&str]) -> Graph {
        let mut g = Graph::of(functions, vec![]);
        g.types.push(TypeRecord { id: Uuid::new_v4(), file: PathBuf::from("a.h"), name: "cfg".into(), kind: TypeKind::Struct, fields: fields.iter().map(|f| Param { name: f.to_string(), type_text: "int".into() }).collect(), line_start: 1, line_end: 5, aliases: vec!["cfg_t".into(), "cfgPtr".into()] });
        g
    }

    /// A point an investigation of `kind` raised in `function`, with a verdict or none.
    fn raised(function: &str, title: &str, kind: &str, verdict: Option<ngnomes_core::domain::Verdict>, priority: u32) -> VulnerabilityCandidate {
        use ngnomes_core::domain::{now, CodeLocation, Cwe, ExpectedSignal, Severity, Verification};
        VulnerabilityCandidate {
            id: Uuid::new_v4(),
            title: title.into(),
            cwe: Some(Cwe("CWE-1023".into())),
            family: CweFamily::Logic,
            severity: Severity::Low,
            primary_location: CodeLocation { file: "a.c".into(), line_start: 1, line_end: 2 },
            function: None,
            function_name: function.into(),
            landmarks: String::new(),
            description: "what is wrong, in a line\nEvidence (f): x".into(),
            expected_signal: ExpectedSignal::Assertion,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 0.5,
            sources: vec![format!("hunt:{kind}")],
            subsystem: None,
            verification: verdict.map(|v| Verification { verdict: Some(v), evidence: vec!["q".into()], attacker_reachable: true, reasoning: "the caller compares it first".into(), ..Default::default() }),
            triage: None,
            trigger: Default::default(),
            priority,
            created_at: now(),
        }
    }

    #[test]
    fn a_question_that_paid_is_asked_again_once_with_what_is_known() {
        use ngnomes_core::domain::Verdict::{Confirmed, Plausible, Rejected};
        let target = |kind: Kind, name: &str| Target { kind, key: format!("{}:{name}", kind.as_str()), function: None, label: format!("{}: {name}", kind.as_str()), lead: String::new(), rank: 1, rules: Vec::new(), seat: Seat::Shape };
        let targets = vec![target(Kind::Decision, "reuse"), target(Kind::Completeness, "same"), target(Kind::Surface, "parse"), target(Kind::Decision, "quiet")];
        let mut second = target(Kind::Completeness, "same");
        second.key.push_str("#2");
        let item = |f: &str, t: &str| (f.to_string(), t.to_string());
        let mut reported: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        reported.insert("decision:reuse".into(), vec![item("conn_reuse", "reuse ignores the proxy setting")]);
        reported.insert("completeness:same".into(), vec![]);
        reported.insert("completeness:same#2".into(), vec![item("cfg_same", "ca_set is not compared, which a long title says at length and the point keeps only the first part of")]);
        reported.insert("surface:parse".into(), vec![item("pkt_parse", "the length is trusted")]);
        // Reported in the same function as an upheld finding of its kind, but that finding is another investigation's.
        reported.insert("decision:quiet".into(), vec![item("conn_reuse", "reuse ignores the port")]);
        let points = vec![
            raised("conn_reuse", "reuse ignores the proxy setting", "decision", Some(Confirmed), 90),
            raised("conn_reuse", "reuse ignores the port", "decision", Some(Rejected), 0),
            // Its title as the point carries it, clipped.
            raised("cfg_same", "ca_set is not compared, which a long title says…", "completeness", Some(Plausible), 120),
            raised("pkt_parse", "the length is trusted", "surface", Some(Rejected), 0),
            // Upheld, but raised in that function by another pass: the question itself did not pay.
            raised("pkt_parse", "an off-by-one", "generalist", Some(Confirmed), 200),
        ];
        let mut all = targets.clone();
        all.push(second);
        let again = paid(&all, &reported, &points, 8);
        // The second run's finding counts for its question; best first; a rejected finding and a silent question earn nothing.
        assert_eq!(again.iter().map(|(t, _)| t.key.as_str()).collect::<Vec<_>>(), vec!["completeness:same#after", "decision:reuse#after"]);
        assert_eq!(again[1].0.label, "decision: reuse (asked again)");
        let known = &again[1].1;
        assert!(known.contains("- reuse ignores the proxy setting (in conn_reuse) [upheld by the verifier]") && known.contains("- reuse ignores the port (in conn_reuse) [rejected by the verifier: the caller compares it first]"), "{known}");
        assert!(known.contains("None of these is to be reported again") && !known.contains("ca_set"), "{known}");
        assert_eq!(paid(&all, &reported, &points, 1).len(), 1);
        // Asked again once.
        reported.insert("completeness:same#after".into(), vec![]);
        assert!(!again.iter().any(|(t, _)| t.key.starts_with("decision:quiet")), "the upheld finding in conn_reuse is decision:reuse's, not decision:quiet's");
        assert_eq!(paid(&all, &reported, &points, 8).iter().map(|(t, _)| t.key.as_str()).collect::<Vec<_>>(), vec!["decision:reuse#after"]);
        // A misuse of the interface is not worth a second question.
        let mut misuse = points.clone();
        misuse[0].verification.as_mut().unwrap().api_misuse_only = true;
        misuse[0].verification.as_mut().unwrap().attacker_reachable = false;
        assert!(paid(&all, &reported, &misuse, 8).is_empty());
    }

    #[test]
    fn a_comparison_is_known_by_its_shape_and_what_it_leaves_out_is_listed() {
        use TouchKind::{Read, Write};
        let two = [("a", "const struct cfg *a"), ("b", "const struct cfg *b")];
        let compare = func("cfg_same", &two, &[("cfg", "host", Read), ("cfg", "port", Read), ("cfg", "verify", Read)]);
        let key_only = func("cfg_order", &two, &[("cfg", "port", Read)]);
        let complete = func("cfg_equal", &two, &[("cfg", "host", Read), ("cfg", "port", Read), ("cfg", "verify", Read), ("cfg", "ca_file", Read)]);
        // A field the record does not list (declared inside a conditional block) does not hide the type.
        let conditional = func("cfg_same_tls", &two, &[("cfg", "host", Read), ("cfg", "port", Read), ("cfg", "tls_only", Read)]);
        let copy = func("cfg_dup", &[("dst", "struct cfg *dst"), ("src", "const struct cfg *src")], &[("cfg", "host", Write), ("cfg", "port", Write), ("cfg", "host", Read), ("cfg", "port", Read)]);
        let one = func("cfg_check", &[("c", "struct cfg *c"), ("n", "int n"), ("m", "int m")], &[("cfg", "host", Read), ("cfg", "port", Read)]);
        let g = graph_with(vec![compare.clone(), key_only.clone(), complete.clone(), copy.clone(), one.clone()], &["host", "port", "verify", "ca_file"]);

        let p = pairwise(&g, &compare).unwrap();
        assert_eq!((p.type_name.as_str(), p.copies, p.dealt_with.clone(), p.left_out.clone()), ("cfg", false, vec!["host".to_string(), "port".into(), "verify".into()], vec!["ca_file".to_string()]));
        assert!(!p.hands_on);
        // A field compared through a helper is a field read, not the object handed on whole.
        let mut helped = compare.clone();
        helped.touches.push(ObjectTouch { type_name: "cfg".into(), field: Some("host".into()), kind: TouchKind::PassedToCall, line: 3, callee: Some("same_string".into()) });
        assert!(!pairwise(&g, &helped).unwrap().hands_on);
        helped.touches.push(ObjectTouch { type_name: "cfg".into(), field: None, kind: TouchKind::PassedToCall, line: 4, callee: Some("cfg_rest_same".into()) });
        assert!(pairwise(&g, &helped).unwrap().hands_on);
        // Declared through the struct's typedefs, the two parameters are still two of one type.
        let aliased = func("cfg_same_t", &[("a", "const cfg_t *a"), ("b", "cfgPtr b")], &[("cfg", "host", Read), ("cfg", "port", Read)]);
        assert_eq!(pairwise(&g, &aliased).map(|p| (p.type_name, p.left_out)), Some(("cfg".to_string(), vec!["verify".to_string(), "ca_file".into()])));
        assert_eq!(pairwise(&g, &key_only), None, "one field read is a sort key, not a comparison of two objects");
        assert_eq!(pairwise(&g, &conditional).map(|p| p.left_out), Some(vec!["verify".to_string(), "ca_file".into()]));
        assert_eq!(pairwise(&g, &complete).map(|p| p.left_out), Some(vec![]), "every field compared: still a decision that two objects are the same");
        assert_eq!(pairwise(&g, &one), None, "one object of the type is not a pair");
        // Two nodes handed to a function that links them is not a comparison: it answers with a pointer, or with nothing.
        let mut link = compare.clone();
        link.return_type = "struct cfg *".into();
        assert_eq!(pairwise(&g, &link), None);
        link.return_type = "void".into();
        assert_eq!(pairwise(&g, &link), None);
        link.return_type = "cfgPtr".into();
        assert_eq!(pairwise(&g, &link), None);
        // Fields set from somewhere else are not a copy of the other object.
        let init = func("cfg_init", &[("dst", "struct cfg *dst"), ("src", "const struct cfg *src")], &[("cfg", "host", Write), ("cfg", "port", Write), ("cfg", "verify", Read)]);
        assert_eq!(pairwise(&g, &init), None);
        let c = pairwise(&g, &copy).unwrap();
        assert!(c.copies && c.left_out == vec!["verify".to_string(), "ca_file".into()], "{c:?}");
        let whole = func("cfg_clone", &[("dst", "struct cfg *dst"), ("src", "const struct cfg *src")], &[("cfg", "host", Write), ("cfg", "port", Write), ("cfg", "verify", Write), ("cfg", "ca_file", Write), ("cfg", "host", Read), ("cfg", "port", Read)]);
        assert_eq!(pairwise(&g, &whole), None, "a copy of every field is complete");
    }

    /// A comparison's type held by value in a larger struct: the members
    /// beside it there, which few functions set and others act on, are
    /// listed with their writers and readers. A pointer to the type is no
    /// holder, a small value type held everywhere is left alone, and a
    /// holder no caller reaches the type through says nothing.
    #[test]
    fn what_sits_beside_a_compared_object_is_listed() {
        use ngnomes_analysis::flows::FieldFlows;
        use ngnomes_core::domain::CallEdge;
        use TouchKind::{Read, Write};
        let two = [("a", "const struct cfg *a"), ("b", "const struct cfg *b")];
        let same = func("cfg_same", &two, &[("cfg", "host", Read), ("cfg", "port", Read), ("cfg", "verify", Read)]);
        let reuse = func("conn_reuse", &[("c", "struct conn *c")], &[("conn", "cfg", Read), ("conn", "id", Read)]);
        let setup = func("conn_setup", &[("c", "struct conn *c")], &[("conn", "native_store", Write), ("cfg", "host", Write)]);
        // Reads the member together with the compared object: the two decide something together.
        let verify = func("tls_verify", &[("c", "struct conn *c")], &[("conn", "native_store", Read), ("conn", "timeout", Read), ("cfg", "verify", Read)]);
        // Reads a member and nothing of the compared object.
        let logger = func("conn_log", &[("c", "struct conn *c")], &[("conn", "label", Read)]);
        let namer = func("conn_name", &[("c", "struct conn *c")], &[("conn", "label", Write)]);
        let timer = func("conn_timer", &[("c", "struct conn *c")], &[("conn", "timeout", Write)]);
        let lone = func("conn_mark", &[("c", "struct conn *c")], &[("conn", "unread", Write)]);
        let mut ambient: Vec<FunctionRecord> = (0..8).map(|i| func(&format!("touch{i}"), &[("c", "struct conn *c")], &[("conn", "id", Write)])).collect();
        let mut all = vec![same.clone(), reuse.clone(), setup, verify, timer, lone, logger, namer];
        all.append(&mut ambient);
        let mut g = Graph::of(all, vec![CallEdge { from: reuse.id, to: Some(same.id), callee: "cfg_same".into(), sites: 1, indirect: false }]);
        let fields = |names: &[(&str, &str)]| names.iter().map(|(n, t)| Param { name: n.to_string(), type_text: t.to_string() }).collect::<Vec<_>>();
        g.types.push(TypeRecord { id: Uuid::new_v4(), file: PathBuf::from("a.h"), name: "cfg".into(), kind: TypeKind::Struct, fields: fields(&[("host", "char *"), ("port", "int"), ("verify", "int"), ("ca_file", "char *")]), line_start: 1, line_end: 6, aliases: vec![] });
        g.types.push(TypeRecord { id: Uuid::new_v4(), file: PathBuf::from("a.h"), name: "conn".into(), kind: TypeKind::Struct, fields: fields(&[("cfg", "struct cfg"), ("native_store", "BIT(native_store)"), ("timeout", "int"), ("unread", "int"), ("id", "int"), ("label", "char *")]), line_start: 7, line_end: 13, aliases: vec![] });
        // A pointer to the type is no holder.
        g.types.push(TypeRecord { id: Uuid::new_v4(), file: PathBuf::from("a.h"), name: "opts".into(), kind: TypeKind::Struct, fields: fields(&[("cfg", "struct cfg *"), ("flag", "int")]), line_start: 14, line_end: 16, aliases: vec![] });
        g.flows = FieldFlows::build(&g.functions);

        let p = pairwise(&g, &same).unwrap();
        let b = beside(&g, &same, &p, MAX_SIBLINGS).expect("held by value in conn, reached that way by conn_reuse");
        assert_eq!(b.holders, vec![Holder { type_name: "conn".into(), member: "cfg".into(), callers: vec!["conn_reuse".into()] }]);
        assert_eq!(b.siblings.iter().map(|s| (s.field.as_str(), s.set_with_key)).collect::<Vec<_>>(), vec![("native_store", true), ("timeout", false)], "left out: a member nobody reads, one everybody writes, and one read only apart from the compared object; the one set where the compared object is comes first");
        assert_eq!((b.siblings[0].writers.clone(), b.siblings[0].read_with_key.clone()), (vec!["conn_setup".to_string()], vec!["tls_verify".to_string()]));
        let text = b.describe(&p.type_name, false);
        assert!(text.contains("`cfg` is held by value as `conn.cfg`, reached that way by conn_reuse.") && text.contains("  conn.native_store: written by conn_setup; read with the compared object by tls_verify (its writer also sets the compared object)"), "{text}");
        assert!(b.describe(&p.type_name, true).contains("none of them copied"));
        // Capped, with a count of what was left out.
        let one = beside(&g, &same, &p, 1).unwrap();
        assert_eq!((one.siblings.len(), one.left), (1, 1));
        assert!(one.describe("cfg", false).contains("(1 more such member(s) left out)"));

        // No caller reaches it through the member: nothing to say.
        let mut alone = Graph::of(g.functions.clone(), vec![]);
        alone.types = g.types.clone();
        alone.flows = FieldFlows::build(&alone.functions);
        assert_eq!(beside(&alone, &same, &p, MAX_SIBLINGS), None);
        // A value type held in many structs is a small value type: left alone.
        let mut many = Graph::of(g.functions.clone(), g.call_edges.clone());
        many.types = g.types.clone();
        for i in 0..MAX_HOLDERS {
            many.types.push(TypeRecord { id: Uuid::new_v4(), file: PathBuf::from("b.h"), name: format!("other{i}"), kind: TypeKind::Struct, fields: fields(&[("cfg", "struct cfg"), ("x", "int")]), line_start: 1, line_end: 3, aliases: vec![] });
        }
        many.flows = FieldFlows::build(&many.functions);
        assert_eq!(beside(&many, &same, &p, MAX_SIBLINGS), None);
    }

    /// What is asked about is chosen from the facts: where outside data
    /// enters, and the objects the scanned code has a hand in.
    #[test]
    fn targets_are_chosen_from_the_facts() {
        use ngnomes_core::domain::{FunctionUnit, InputNote, ObjectToucher, SharedObject};
        let unit = |f: &FunctionRecord, trust: Trust| FunctionUnit { id: Uuid::new_v4(), function: f.id, name: f.name.clone(), file: f.file.clone(), body_hash: String::new(), purpose: "reads a record".into(), inputs: vec![InputNote { name: "buf".into(), trust, note: "bytes of the file".into() }], size_relations: vec![], null_assumptions: vec![], ownership: vec![], side_effects: vec![], error_paths: vec![], assumes_of_callees: vec![], risk_notes: vec![], context_functions: vec![], model: String::new(), created_at: 0 };
        let mut entry = func("rec_read", &[("buf", "const char *buf")], &[]);
        entry.entry = Some(EntryKind::PublicApi);
        let inner = func("rec_field", &[("buf", "const char *buf")], &[]);
        let helper = func("rec_count", &[("r", "struct rec *r")], &[]);
        let edge = ngnomes_core::domain::CallEdge { from: entry.id, to: Some(inner.id), callee: "rec_field".into(), sites: 1, indirect: false };
        let mut g = Graph::of(vec![entry.clone(), inner.clone(), helper.clone()], vec![edge]);
        g.units.insert(entry.id, unit(&entry, Trust::Untrusted));
        g.units.insert(inner.id, unit(&inner, Trust::Untrusted));
        g.units.insert(helper.id, unit(&helper, Trust::Internal));
        let toucher = |f: &FunctionRecord, kinds: Vec<TouchKind>| ObjectToucher { function: f.id, name: f.name.clone(), file: f.file.clone(), kinds, fields: vec![], reachable: true };
        let object = |name: &str, touched_by: Vec<ObjectToucher>| SharedObject { id: Uuid::new_v4(), type_name: name.into(), type_id: None, touched_by, alloc_sites: vec!["rec_new".into()], free_sites: vec!["rec_free".into()], lock_functions: vec![], priority: 5, narrative: None };
        // `rec` is freed and written by the scanned code; `handle` is only read by it.
        g.objects = vec![
            object("handle", vec![toucher(&entry, vec![TouchKind::Read]), toucher(&inner, vec![TouchKind::Read]), toucher(&helper, vec![TouchKind::Read])]),
            object("rec", vec![toucher(&entry, vec![TouchKind::Free]), toucher(&inner, vec![TouchKind::Write]), toucher(&helper, vec![TouchKind::Read])]),
        ];
        let in_scope: BTreeSet<PathBuf> = [PathBuf::from("a.c")].into();
        let targets = plan(&g, None, &Ledger::default(), &Leads::default(), &in_scope, true, 8);
        let labels: Vec<&str> = targets.iter().map(|t| t.label.as_str()).filter(|l| !l.ends_with("(second run)")).collect();
        // Data enters at the entry point; the function below it only takes it on.
        assert_eq!(labels, vec!["surface: rec_read", "lifecycle: rec"], "{targets:?}");
        assert!(targets[0].lead.contains("buf (bytes of the file)") && targets[0].lead.contains("1 function(s) within three calls below it"), "{}", targets[0].lead);
        // Outside the scan's scope nothing is asked.
        assert!(plan(&g, None, &Ledger::default(), &Leads::default(), &BTreeSet::new(), true, 8).is_empty());
    }

    /// Investigations go where the per-function passes point, and what
    /// the shape of the facts suggests keeps every third place.
    #[test]
    fn the_plan_follows_what_the_hunters_raised() {
        use ngnomes_core::domain::{CallEdge, FunctionUnit, InputNote, ObjectToucher, SharedObject, Triage, Trigger, Verdict, Verification};
        let unit = |f: &FunctionRecord, trust: Trust| FunctionUnit { id: Uuid::new_v4(), function: f.id, name: f.name.clone(), file: f.file.clone(), body_hash: String::new(), purpose: "reads a record".into(), inputs: vec![InputNote { name: "buf".into(), trust, note: "bytes of the file".into() }], size_relations: vec![], null_assumptions: vec![], ownership: vec![], side_effects: vec![], error_paths: vec![], assumes_of_callees: vec![], risk_notes: vec![], context_functions: vec![], model: String::new(), created_at: 0 };
        let mut entry = func("rec_read", &[("buf", "const char *buf")], &[]);
        entry.entry = Some(EntryKind::PublicApi);
        let field = func("rec_field", &[("buf", "const char *buf")], &[]);
        let count = func("rec_count", &[("r", "struct rec *r")], &[]);
        let name = func("rec_name", &[("r", "struct rec *r")], &[]);
        let quiet = func("rec_free", &[("r", "struct rec *r")], &[]);
        let edge = CallEdge { from: entry.id, to: Some(field.id), callee: "rec_field".into(), sites: 1, indirect: false };
        let mut g = Graph::of(vec![entry.clone(), field.clone(), count.clone(), name.clone(), quiet.clone()], vec![edge]);
        for (f, trust) in [(&entry, Trust::Untrusted), (&field, Trust::Untrusted), (&count, Trust::Internal), (&name, Trust::Internal), (&quiet, Trust::Internal)] {
            g.units.insert(f.id, unit(f, trust));
        }
        let toucher = |f: &FunctionRecord, kinds: Vec<TouchKind>| ObjectToucher { function: f.id, name: f.name.clone(), file: f.file.clone(), kinds, fields: vec![], reachable: true };
        g.objects = vec![SharedObject { id: Uuid::new_v4(), type_name: "rec".into(), type_id: None, touched_by: vec![toucher(&quiet, vec![TouchKind::Free]), toucher(&field, vec![TouchKind::Write]), toucher(&count, vec![TouchKind::Read])], alloc_sites: vec!["rec_new".into()], free_sites: vec!["rec_free".into()], lock_functions: vec![], priority: 5, narrative: None }];
        let point = |f: &FunctionRecord, family: CweFamily, score: f32, source: &str| {
            let mut p = raised(&f.name, &format!("{} suspected in {}", family.as_str(), f.name), "x", None, 0);
            (p.function, p.family, p.cwe, p.score, p.sources, p.trigger) = (Some(f.id), family, None, score, vec![source.to_string()], Trigger::Input);
            p
        };
        let mut refuted = point(&quiet, CweFamily::Logic, 0.9, "generalist");
        refuted.triage = Some(Triage { stands: false, likelihood: 0.9, quote: "if (!r) return;".into(), reason: String::new(), trigger: Trigger::Input });
        let mut rejected = point(&quiet, CweFamily::Logic, 0.9, "generalist");
        rejected.verification = Some(Verification { verdict: Some(Verdict::Rejected), ..Default::default() });
        let points = vec![
            // Two modest points in one function outweigh one better point in another.
            point(&count, CweFamily::Logic, 0.3, "generalist"),
            point(&count, CweFamily::Logic, 0.3, "specialist:logic"),
            point(&field, CweFamily::Spatial, 0.5, "generalist"),
            point(&name, CweFamily::Logic, 0.1, "generalist"),
            // What an investigation raised, what triage refuted and what a verifier rejected point nowhere.
            point(&quiet, CweFamily::Logic, 0.9, "hunt:decision"),
            refuted,
            rejected,
        ];
        let leads = Leads::of(&points);
        let in_scope: BTreeSet<PathBuf> = [PathBuf::from("a.c")].into();
        let labels = |t: &[Target]| t.iter().map(|t| t.label.clone()).collect::<Vec<_>>();

        // By the facts alone: where data enters, and the object the scanned code releases.
        assert_eq!(labels(&targets(&g, None, &Ledger::default(), &Leads::default(), &in_scope, true)), vec!["surface: rec_read", "lifecycle: rec"]);
        // With what the hunters raised: two of theirs, one of the facts', in turn.
        let all = targets(&g, None, &Ledger::default(), &leads, &in_scope, true);
        assert_eq!(labels(&all), vec!["decision: rec_count", "surface: rec_field", "surface: rec_read", "decision: rec_name", "lifecycle: rec"], "{all:?}");
        assert!(all[0].lead.contains("hunters that read it alone raised decisions here that may not hold"), "{}", all[0].lead);
        assert!(all[1].lead.contains("Data from outside is handled in `rec_field`") && all[2].lead.contains("Data from outside enters at `rec_read`"), "{} / {}", all[1].lead, all[2].lead);
        // The investigation that starts in a function is shown what was raised there, best first.
        let shown = leads.lines(count.id);
        assert_eq!((shown.of, shown.guesses[0], shown.upheld.len()), (2, "[logic, estimate 0.30, trigger: input] logic suspected in rec_count", 0));
        assert_eq!(leads.lines(quiet.id).of, 0);
        // A point a verifier upheld still says where to look, and is not shown as a guess; a
        // run that ended without a verdict left a placeholder, and that point is still one.
        let mut confirmed = point(&name, CweFamily::Logic, 0.6, "generalist");
        confirmed.title = "confirmed earlier".into();
        confirmed.verification = Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["q".into()], reasoning: "traced from the entry point".into(), ..Default::default() });
        let mut open = point(&name, CweFamily::Logic, 0.5, "specialist:logic");
        open.title = "left open earlier".into();
        open.verification = Some(Verification { verdict: Some(Verdict::Plausible), evidence: vec!["q".into()], reasoning: "the caller's check\ncould not be read".into(), ..Default::default() });
        let mut unassessed = point(&name, CweFamily::Logic, 0.4, "specialist:logic");
        unassessed.title = "never assessed".into();
        unassessed.verification = Some(Verification { verdict: Some(Verdict::Plausible), reasoning: "verifier exhausted its step budget without a verdict".into(), ..Default::default() });
        let mut later = points.clone();
        later.extend([confirmed, open, unassessed]);
        let resumed = Leads::of(&later);
        let shown = resumed.lines(name.id);
        assert_eq!((shown.of, shown.guesses.clone()), (2, vec!["[logic, estimate 0.40, trigger: input] never assessed", "[logic, estimate 0.10, trigger: input] logic suspected in rec_name"]));
        assert_eq!(shown.upheld, vec![("[logic, estimate 0.60, trigger: input] confirmed earlier", "confirmed by a verifier"), ("[logic, estimate 0.50, trigger: input] left open earlier", "left plausible by a verifier: the caller's check could not be read")]);
        // The order of the plan is the one the upheld points give: they still count in the sum.
        assert_eq!(labels(&targets(&g, None, &Ledger::default(), &resumed, &in_scope, true))[0], "decision: rec_name");
        // With the logic class off a suspected decision is no question, and a function that takes no outside data has no other.
        assert_eq!(labels(&targets(&g, None, &Ledger::default(), &leads, &in_scope, false)), vec!["surface: rec_field", "surface: rec_read", "lifecycle: rec"]);
        // A target on both lists is asked once.
        let mut both = points.clone();
        both.push(point(&entry, CweFamily::Integer, 0.9, "generalist"));
        let all = targets(&g, None, &Ledger::default(), &Leads::of(&both), &in_scope, true);
        assert_eq!(labels(&all), vec!["surface: rec_read", "decision: rec_count", "lifecycle: rec", "surface: rec_field", "decision: rec_name"], "{all:?}");
        assert!(all[0].lead.contains("enters at"), "the question as the facts put it: {}", all[0].lead);
        assert_eq!(plan(&g, None, &Ledger::default(), &leads, &in_scope, true, 2).len(), 2);
    }

    #[test]
    fn a_member_handed_to_a_keeper_while_another_function_releases_it_is_a_question() {
        use ngnomes_core::domain::{ApiRole, FunctionUnit, RoleKind, RoleSource};
        let with = |name: &str, touches: &[(&str, TouchKind, &str)]| {
            let mut f = func(name, &[("data", "struct easy *data")], &[]);
            f.touches = touches.iter().map(|(field, kind, callee)| ObjectTouch { type_name: "state".into(), field: Some(field.to_string()), kind: *kind, line: 3, callee: Some(callee.to_string()) }).collect();
            f
        };
        use TouchKind::{Free, PassedToCall};
        // `setup` hands the context to a constructor and the url to a reader; `close` releases both;
        // `reset` hands the context on and releases it itself; `pool_drop` releases through a project function.
        let setup = with("conn_setup", &[("libctx", PassedToCall, "tls_ctx_new_ex"), ("url", PassedToCall, "strlen"), ("jar", PassedToCall, "jar_attach")]);
        let close = with("easy_close", &[("libctx", Free, "lib_ctx_free"), ("url", Free, "free")]);
        let reset = with("easy_reset", &[("libctx", PassedToCall, "tls_ctx_new"), ("libctx", Free, "lib_ctx_free")]);
        let drop = with("pool_drop", &[("jar", PassedToCall, "jar_unref")]);
        let mut g = Graph::of(vec![setup.clone(), close, reset.clone(), drop], vec![]);
        // By its name `jar_unref` releases nothing; by its role in this project it does.
        assert!(g.held_by(&setup, 8).iter().all(|h| h.field != "jar"));
        g.set_roles(vec![ApiRole { name: "jar_unref".into(), function: None, kind: RoleKind::Deallocator, param: None, may_return_null: false, source: RoleSource::Model, note: String::new() }]);
        let held = g.held_by(&setup, 8);
        assert_eq!(held.iter().map(|h| (h.field.as_str(), h.handed_to.join(","), h.released_in.join(","))).collect::<Vec<_>>(), vec![("jar", "jar_attach".to_string(), "pool_drop".to_string()), ("url", "strlen".to_string(), "easy_close".to_string()), ("libctx", "tls_ctx_new_ex".to_string(), "easy_close,easy_reset".to_string())], "fewest releasers first");
        // A function that releases the member itself holds nothing past its own release.
        assert!(g.held_by(&reset, 8).is_empty());
        // What a name says about keeping: constructors and setters keep, readers do not.
        assert!(signals::keeps("tls_ctx_new_ex") && signals::keeps("jar_attach") && signals::keeps("SSL_set_app_data") && signals::keeps("registerCallback"));
        assert!(!signals::keeps("strlen") && !signals::keeps("address_of") && !signals::keeps("renewal"));

        let unit = |f: &FunctionRecord| FunctionUnit { id: Uuid::new_v4(), function: f.id, name: f.name.clone(), file: f.file.clone(), body_hash: String::new(), purpose: "sets a connection up".into(), inputs: vec![], size_relations: vec![], null_assumptions: vec![], ownership: vec![], side_effects: vec![], error_paths: vec![], assumes_of_callees: vec![], risk_notes: vec![], context_functions: vec![], model: String::new(), created_at: 0 };
        g.units.insert(setup.id, unit(&setup));
        g.units.insert(reset.id, unit(&reset));
        let in_scope: BTreeSet<PathBuf> = [PathBuf::from("a.c")].into();
        let targets: Vec<Target> = plan(&g, None, &Ledger::default(), &Leads::default(), &in_scope, true, 8).into_iter().filter(|t| !t.key.contains('#')).collect();
        assert_eq!(targets.iter().map(|t| t.label.as_str()).collect::<Vec<_>>(), vec!["holding: conn_setup"], "{targets:?}");
        // Only what is handed to something that may keep it is asked about: the url goes to a reader.
        let lead = &targets[0].lead;
        assert!(lead.contains("hands 2 member(s) to code that may keep them") && lead.contains("state.libctx is handed to tls_ctx_new_ex; it is released in easy_close, easy_reset") && lead.contains("state.jar is handed to jar_attach; it is released in pool_drop") && !lead.contains("strlen"), "{lead}");
        assert_eq!(targets[0].kind.as_str(), "holding");
    }

    #[test]
    fn a_flag_the_callers_test_and_only_a_callee_sets_is_pointed_out() {
        use ngnomes_core::domain::CallEdge;
        use TouchKind::{Read, Write};
        // connect tests ctx.ready before calling setup; setup calls populate, which alone sets it.
        let connect = func("connect", &[("c", "struct ctx *c")], &[("ctx", "ready", Read), ("ctx", "fd", Read)]);
        let retry = func("retry", &[("c", "struct ctx *c")], &[("ctx", "ready", Read)]);
        let setup = func("setup", &[("c", "struct ctx *c")], &[("ctx", "fd", Read)]);
        let populate = func("populate", &[("c", "struct ctx *c")], &[("ctx", "ready", Write)]);
        let open = func("open_fd", &[("c", "struct ctx *c")], &[("ctx", "fd", Write)]);
        let edge = |from: &FunctionRecord, to: &FunctionRecord| CallEdge { from: from.id, to: Some(to.id), callee: to.name.clone(), sites: 1, indirect: false };
        let edges = vec![edge(&connect, &setup), edge(&retry, &setup), edge(&setup, &populate), edge(&connect, &open)];
        let g = Graph::of(vec![connect.clone(), retry, setup.clone(), populate.clone(), open], edges);
        let below = g.set_below(&setup, 4);
        assert_eq!(below.iter().map(|s| (s.field.as_str(), s.tested_by.join(","), s.written_in.join(","))).collect::<Vec<_>>(), vec![("ready", "connect,retry".to_string(), "populate".to_string())], "`fd` is written elsewhere, by something setup does not reach");
        // The function that sets the flag itself, and one nobody calls, have nothing to point out.
        assert!(g.set_below(&populate, 4).is_empty() && g.set_below(&connect, 4).is_empty());
    }

    #[test]
    fn a_finding_stands_on_lines_found_in_the_function_it_names() {
        let root = std::env::temp_dir().join(format!("ngnomes-hunt-{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join("doc")).unwrap();
        std::fs::write(root.join("a.c"), "int cfg_same(const struct cfg *a, const struct cfg *b)\n{\n    return a->port == b->port\n        && a->verify == b->verify;\n}\n").unwrap();
        std::fs::write(root.join("doc/options.md"), "CA_FILE: the peer is verified against the certificates in this file and no others.\n").unwrap();
        let mut f = func("cfg_same", &[("a", "const struct cfg *a"), ("b", "const struct cfg *b")], &[]);
        f.line_end = 5;
        let g = graph_with(vec![f], &["port", "verify", "ca_file"]);
        let sources = SourceCache::new(root.clone());
        let finding = |function: &str, quote: &str, family: &str, rule: Vec<ContractQuote>| FindingJson {
            function: function.into(),
            title: "ca_file is not compared".into(),
            family: family.into(),
            description: "two configurations that differ only in ca_file match".into(),
            evidence: vec![EvidenceJson { function: "cfg_same".into(), quote: quote.into() }],
            rule,
            ..Default::default()
        };
        let nothing_read = Ledger::default();
        let check = |f: &FindingJson| problems(&root, &g, &sources, &[], &nothing_read, f);
        let rule = vec![ContractQuote { file: "doc/options.md".into(), quote: "the peer is verified against the certificates in this file and no others".into() }];
        // The lines are there, across a line break, and the rule is in its file.
        assert!(check(&finding("cfg_same", "return a->port == b->port && a->verify == b->verify;", "logic", rule.clone())).is_empty());
        // A line that is not in the function, a function that does not exist, a decision without its rule.
        assert!(check(&finding("cfg_same", "if (a->ca_file != b->ca_file) return 0;", "logic", rule.clone()))[0].contains("is not a passage of `cfg_same`"));
        assert!(check(&finding("cfg_other", "return a->port == b->port", "logic", rule.clone()))[0].contains("no function named `cfg_other`"));
        let unruled = check(&finding("cfg_same", "return a->port == b->port", "logic", vec![]));
        assert!(unruled.len() == 1 && unruled[0].contains("states the rule that does not hold"), "{unruled:?}");
        let misquoted = check(&finding("cfg_same", "return a->port == b->port", "logic", vec![ContractQuote { file: "doc/options.md".into(), quote: "the peer is never verified at all".into() }]));
        assert!(misquoted.iter().any(|p| p.contains("does not occur in `doc/options.md`")), "{misquoted:?}");
        // A memory finding needs its lines and no rule.
        assert!(check(&finding("cfg_same", "return a->port == b->port", "spatial", vec![])).is_empty());
        // A sentence of a specification the ledger read, which no extracted rule covers, can be quoted
        // as the rule: it is found in the passage and joins the ledger for the verifier.
        let read = Ledger { passages: vec![crate::rules::Passage { source: "https://spec.example/rfc/section-5".into(), external: true, text: "5.2 Matching\nA client MUST NOT treat two configurations as the same\nunless every trust setting is equal.\n".into() }], ..Default::default() };
        let from_spec = |quote: &str, source: &str| finding("cfg_same", "return a->port == b->port", "logic", vec![ContractQuote { file: source.into(), quote: quote.into() }]);
        let quoted = problems(&root, &g, &sources, &[], &read, &from_spec("A client MUST NOT treat two configurations as the same unless every trust setting is equal.", "https://spec.example/rfc/section-5/"));
        assert!(quoted.is_empty(), "{quoted:?}");
        let joined = read.quoted.lock().unwrap().clone();
        assert_eq!(joined.len(), 1);
        assert!(joined[0].external && joined[0].source == "https://spec.example/rfc/section-5" && joined[0].rule == "ca_file is not compared", "{joined:?}");
        // What the passage does not say is not a rule, and neither is a passage of another source.
        assert!(!problems(&root, &g, &sources, &[], &read, &from_spec("A client MAY treat any two configurations as the same.", "https://spec.example/rfc/section-5")).is_empty());
        assert!(!problems(&root, &g, &sources, &[], &read, &from_spec("A client MUST NOT treat two configurations as the same", "https://other.example/")).is_empty());
        assert_eq!(read.quoted.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&root).ok();
    }

    /// A decision held to rules is followed by the callee one of them
    /// names, asked once and with that rule first, and that callee by the
    /// one its own rules name. A callee whose name carries a rule's word
    /// while its body is about something else is named by nothing.
    #[test]
    fn a_callee_the_rules_of_a_decision_name_is_asked_about_right_after_it() {
        use ngnomes_core::domain::{CallEdge, FunctionUnit, InputNote};
        let root = std::env::temp_dir().join(format!("ngnomes-named-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let source = "int cookie_add(struct cookie *co, const char *domain, const char *host)
{
    if(is_public_suffix(co, domain, host))
        return 1;
    co->expires = expiry_clock();
    return 0;
}

static int is_public_suffix(const struct cookie *co, const char *domain, const char *host)
{
    char lower[256];
    trailing_dot_strip(lower, host);
    /* a domain that is a public suffix is not acceptable for this host */
    return !psl_acceptable(domain, lower);
}

static void trailing_dot_strip(char *out, const char *host)
{
    size_t n = strlen(host);
    /* the trailing dot is removed before the names are compared */
    while(n && host[n - 1] == '.')
        n--;
    memcpy(out, host, n);
    out[n] = 0;
}

static long expiry_clock(void)
{
    return (long)time(NULL);
}

int cookie_header_read(const char *line)
{
    return parse_line(line);
}
";
        std::fs::write(root.join("a.c"), source).unwrap();
        let mut functions = ngnomes_analysis::extract::extract_texts(&[(PathBuf::from("a.c"), source.as_bytes().to_vec())]).functions;
        let id = |functions: &[FunctionRecord], name: &str| functions.iter().find(|f| f.name == name).map(|f| f.id).unwrap();
        let (add, suffix, strip, expiry, header) = (id(&functions, "cookie_add"), id(&functions, "is_public_suffix"), id(&functions, "trailing_dot_strip"), id(&functions, "expiry_clock"), id(&functions, "cookie_header_read"));
        functions.iter_mut().find(|f| f.id == header).unwrap().entry = Some(EntryKind::PublicApi);
        let edges: Vec<CallEdge> = functions.iter().flat_map(|f| f.calls.iter().filter_map(|c| Some(CallEdge { from: f.id, to: Some(functions.iter().find(|g| &g.name == c)?.id), callee: c.clone(), sites: 1, indirect: false }))).collect();
        let mut g = Graph::of(functions, edges);
        for f in g.functions.clone() {
            let trust = if f.id == header { Trust::Untrusted } else { Trust::Internal };
            g.units.insert(f.id, FunctionUnit { id: Uuid::new_v4(), function: f.id, name: f.name.clone(), file: f.file.clone(), body_hash: String::new(), purpose: "handles a cookie".into(), inputs: vec![InputNote { name: "line".into(), trust, note: "a header line".into() }], size_relations: vec![], null_assumptions: vec![], ownership: vec![], side_effects: vec![], error_paths: vec![], assumes_of_callees: vec![], risk_notes: vec![], context_functions: vec![], model: String::new(), created_at: 0 });
        }

        // Twenty rules: "cookie" is in nearly all of them, "public", "suffix", "expiry", "trailing" and "dot" in one each.
        let rule = |id: &str, rule: &str, quote: &str| ProjectRule { id: id.into(), source: "docs/COOKIES.md".into(), external: false, quote: quote.into(), rule: rule.into(), subjects: vec![] };
        let mut rules = vec![
            rule("r0", "A cookie whose domain is a public suffix is ignored unless the domain is identical to the request host.", "If the domain-attribute is a public suffix and identical to the request-host, let the domain-attribute be the empty string; otherwise ignore the cookie entirely."),
            rule("r1", "A cookie whose expiry date has passed is removed from the jar.", "When the expiry date of a cookie is in the past, the cookie is removed from the cookie jar."),
            rule("r2", "A trailing dot is removed from a host name before two names are compared.", "The trailing dot of a fully qualified host name is removed before the names are compared."),
        ];
        rules.extend((3..20).map(|i| rule(&format!("r{i}"), &format!("Header {i} of a cookie response is parsed in order."), "A cookie response header is parsed in the order it was sent.")));
        let ledger = Ledger { rules, sites: HashMap::from([(add, vec![0, 1, 3, 4]), (suffix, vec![2, 5])]), ..Default::default() };
        let sources = SourceCache::new(root.clone());
        let in_scope: BTreeSet<PathBuf> = [PathBuf::from("a.c")].into();
        let labels = |t: &[Target]| t.iter().map(|t| t.label.clone()).collect::<Vec<_>>();

        // Without the bodies, the callee keeps its own place, after what the shape suggests next.
        let before = targets(&g, None, &ledger, &Leads::default(), &in_scope, true);
        assert_eq!(labels(&before), vec!["decision: cookie_add", "surface: cookie_header_read", "decision: is_public_suffix"]);
        // With them, it comes right after its caller, once, and the callee its own rule names after it.
        let all = targets(&g, Some(&sources), &ledger, &Leads::default(), &in_scope, true);
        assert_eq!(labels(&all), vec!["decision: cookie_add", "decision: is_public_suffix", "decision: trailing_dot_strip", "surface: cookie_header_read"], "{all:?}");
        assert_eq!((all[1].seat, all[1].rules.clone(), all[2].seat, all[2].rules.clone()), (Seat::Named(add), vec![0], Seat::Named(suffix), vec![2]));
        assert!(all[1].lead.contains("`cookie_add` calls it and is held to rule(s) r0") && all[1].lead.contains("\"public\", \"suffix\""), "{}", all[1].lead);
        // Its task shows the rule that named it first, then its own.
        let brief = ledger.brief_with(suffix, &all[1].rules).unwrap();
        let order: Vec<&str> = brief.lines().filter_map(|l| l.strip_prefix("--- rule ")?.split(' ').next()).collect();
        assert_eq!(order, vec!["r0", "r2", "r5"]);
        assert_eq!(labels(&plan(&g, Some(&sources), &ledger, &Leads::default(), &in_scope, true, 2)), vec!["decision: cookie_add", "decision: is_public_suffix"]);
        // The hunters point at `is_public_suffix` too: it still comes right after its caller, once,
        // and the two named callees take the shape's next two seats while the hunters keep theirs.
        let point = |id: Uuid, score: f32| {
            let f = g.get(id).unwrap();
            let mut p = raised(&f.name, &format!("a decision in {} may not hold", f.name), "x", None, 0);
            (p.function, p.score, p.sources, p.trigger) = (Some(id), score, vec!["generalist".into()], ngnomes_core::domain::Trigger::Input);
            p
        };
        let leads = Leads::of(&[point(add, 0.6), point(header, 0.4), point(suffix, 0.2), point(expiry, 0.1)]);
        assert_eq!(labels(&targets(&g, None, &ledger, &leads, &in_scope, true)), vec!["decision: cookie_add", "decision: cookie_header_read", "surface: cookie_header_read", "decision: is_public_suffix", "decision: expiry_clock"]);
        let pointed = targets(&g, Some(&sources), &ledger, &leads, &in_scope, true);
        assert_eq!(labels(&pointed), vec!["decision: cookie_add", "decision: is_public_suffix", "decision: trailing_dot_strip", "decision: cookie_header_read", "decision: expiry_clock", "surface: cookie_header_read"], "{pointed:?}");
        assert_eq!(pointed.iter().map(|t| t.seat).collect::<Vec<_>>(), vec![Seat::Lead, Seat::Named(add), Seat::Named(suffix), Seat::Lead, Seat::Lead, Seat::Shape]);

        // `expiry_clock` carries the word of rule r1 that no other name carries, and its body shares nothing else with it.
        let naming = CalleeNaming::new(&ledger.rules, g.functions.iter().map(|f| f.name.as_str()));
        let caller = g.get(add).unwrap();
        assert_eq!(naming.words(1, "expiry_clock"), vec!["expiry".to_string()]);
        assert!(named_callees(&g, &sources, &naming, &in_scope, caller, &[1]).is_empty());
        assert_eq!(named_callees(&g, &sources, &naming, &in_scope, caller, &[0, 1]).into_iter().map(|c| c.function).collect::<Vec<_>>(), vec![suffix]);
        assert!(all.iter().all(|t| t.function != Some(expiry)));
        // A callee the scan does not hunt is no target.
        g.units.remove(&strip);
        assert_eq!(labels(&targets(&g, Some(&sources), &ledger, &Leads::default(), &in_scope, true)), vec!["decision: cookie_add", "decision: is_public_suffix", "surface: cookie_header_read"]);
        std::fs::remove_dir_all(&root).ok();
    }
}
