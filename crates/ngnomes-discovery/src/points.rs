//! Parsing model output into candidates, and dedup.

use std::collections::{BTreeSet, HashMap};

use ngnomes_core::domain::{now, CodeLocation, Cwe, CweFamily, ExpectedSignal, FunctionRecord, Severity, VulnerabilityCandidate};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PointJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub title: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub family: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub cwe: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub landmarks: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub description: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub expected_signal: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub severity: String,
    pub score: f32,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub trigger_scaffold: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    pub trigger_conditions: Vec<String>,
    /// Who decides the trigger: `input`, `caller` or `fault`.
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub trigger: String,
    /// History hunter only: the short hash of the fix this point repeats.
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub pattern: String,
    /// Rule check only: the id of the rule this point departs from.
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub rule: String,
    /// Rule check only: the sentence of a shown passage the point departs
    /// from, verbatim, when no listed rule states it.
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    pub passage_quote: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PointsJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    pub families: Vec<String>,
    pub points: Vec<PointJson>,
}

pub fn severity(s: &str) -> Severity {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

/// Upper bounds on model-written fields. A model that loops can emit a
/// field of hundreds of kilobytes (one libxml2 specialist produced 188 KB
/// of trigger conditions); past these sizes the text carries nothing a
/// verifier can use and it must still fit a process argument.
const MAX_TITLE: usize = 200;
const MAX_TEXT: usize = 4_000;
const MAX_CONDITIONS: usize = 12;
const MAX_CONDITION: usize = 400;

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// Build a candidate from a parsed point. `family_hint` is the specialist's
/// family (wins over the model's text).
pub fn candidate(p: PointJson, f: &FunctionRecord, source: &str, family_hint: Option<CweFamily>, subsystem: Option<String>) -> Option<VulnerabilityCandidate> {
    if p.title.trim().is_empty() && p.description.trim().is_empty() {
        return None;
    }
    let p = PointJson {
        title: clip(&p.title, MAX_TITLE),
        description: clip(&p.description, MAX_TEXT),
        landmarks: clip(&p.landmarks, MAX_TEXT),
        trigger_scaffold: clip(&p.trigger_scaffold, MAX_TEXT),
        trigger_conditions: p.trigger_conditions.iter().take(MAX_CONDITIONS).map(|c| clip(c, MAX_CONDITION)).collect(),
        ..p
    };
    let family = family_hint
        .or_else(|| CweFamily::parse(&p.family))
        .or_else(|| CweFamily::for_cwe(&p.cwe))
        .unwrap_or(CweFamily::Spatial);
    let cwe = p.cwe.trim();
    Some(VulnerabilityCandidate {
        id: Uuid::new_v4(),
        title: if p.title.trim().is_empty() { p.description.chars().take(80).collect() } else { p.title.trim().to_string() },
        cwe: if cwe.to_ascii_uppercase().starts_with("CWE-") { Some(Cwe(cwe.to_ascii_uppercase())) } else { None },
        family,
        severity: severity(&p.severity),
        primary_location: CodeLocation { file: f.file.clone(), line_start: f.line_start, line_end: f.line_end },
        function: Some(f.id),
        function_name: f.name.clone(),
        landmarks: p.landmarks,
        description: p.description,
        // A logic defect has one signal: the rule, asserted.
        expected_signal: if family == CweFamily::Logic { ExpectedSignal::Assertion } else { ExpectedSignal::parse(&p.expected_signal) },
        trigger_scaffold: p.trigger_scaffold,
        trigger_conditions: p.trigger_conditions,
        supporting_units: vec![],
        score: p.score.clamp(0.0, 1.0),
        sources: vec![source.to_string()],
        subsystem,
        verification: None,
        priority: 0,
        triage: None,
        trigger: ngnomes_core::domain::Trigger::parse(&p.trigger),
        created_at: now(),
    })
}

/// Content words, crudely stemmed (first six characters) so "negating" and
/// "negation" or "windowBits" and "windowbits" compare equal.
fn tokens(s: &str) -> BTreeSet<String> {
    s.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| w.len() > 2 && !matches!(*w, "the" | "and" | "for" | "with" | "that" | "this" | "into" | "from" | "after" | "before" | "when" | "then" | "else" | "branch" | "where" | "which" | "while" | "only" | "callee" | "caller" | "function"))
        .map(|w| w.chars().take(6).collect::<String>())
        .collect()
}

fn overlap(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f32;
    inter / a.len().min(b.len()) as f32
}

/// Merge duplicates. Two points are the same defect when they sit in the
/// same function and their title+landmarks overlap — within a family (lower
/// threshold, or same CWE) or across families (higher threshold: the same
/// shift-by-32 reported as integer, pointer and spatial). The higher score
/// survives and keeps its family; sources and conditions union. A triage
/// goes with the text it was written about: a point whose text a
/// newcomer replaces is triaged again on the new claim. So does the
/// signal the claim expects, unless that claim names none: then the
/// other's stays, whichever text survives, where the two claims are of
/// one family.
/// `callers` lets a point reported at a direct caller merge into the same
/// defect reported at the callee ("negation in the callee inflateReset2").
/// A point that carries a verdict is never merged away and never
/// rewritten, so a later run of the layer over stored points keeps every
/// verdict: two verified points stay two, and a verified point absorbs an
/// unverified duplicate.
///
/// Neither is a point an investigation raised (`investigated`). Its text
/// carries the lines it rests on, found by code in the functions it
/// names, and likeness of words says little about it: a question that
/// reports two fields one comparison leaves out has reported two
/// defects whose titles differ in a word. Two such points are one only
/// when they say the same thing in the same words; one that restates
/// what a hunter guessed takes the guess's place whole; and neither it
/// nor a variant of a confirmed defect is folded into a point a
/// verifier has settled, since it may be what that verdict missed. A
/// variant is not such a guess either: it and a finding stay two.
pub fn dedup(points: Vec<VulnerabilityCandidate>) -> Vec<VulnerabilityCandidate> {
    dedup_with(points, &HashMap::new())
}

pub fn dedup_with(points: Vec<VulnerabilityCandidate>, callers: &HashMap<Uuid, Vec<Uuid>>) -> Vec<VulnerabilityCandidate> {
    fold(Vec::new(), points, callers, false)
}

/// The rule as it was before a kept point was compared by its own words
/// alone: every point it absorbed added its words to what the next one
/// was compared with. Kept for replays (`dedup_replay`), which show on
/// a stored scan what the two rules make of the same raw points; nothing
/// in a scan calls it.
pub fn dedup_grown(points: Vec<VulnerabilityCandidate>, callers: &HashMap<Uuid, Vec<Uuid>>) -> Vec<VulnerabilityCandidate> {
    fold(Vec::new(), points, callers, true)
}

/// Fold `new` points into `kept` ones that were deduplicated before:
/// a new point that restates a kept one merges into it, and the kept
/// points are not compared with each other again. A second pass over
/// its own output merges further, because the survivors' text has
/// changed and their overlaps with it.
pub fn absorb(kept: Vec<VulnerabilityCandidate>, new: Vec<VulnerabilityCandidate>, callers: &HashMap<Uuid, Vec<Uuid>>) -> Vec<VulnerabilityCandidate> {
    fold(kept, new, callers, false)
}

/// A point an investigation raised: a finding, or a case it set aside.
pub fn investigated(p: &VulnerabilityCandidate) -> bool {
    p.sources.iter().any(|s| s.starts_with("hunt:") || s.starts_with("aside:"))
}

/// May `p`, which reads like `q`, be folded into it?
fn folds(p: &VulnerabilityCandidate, q: &VulnerabilityCandidate) -> bool {
    // Two verdicts are two pieces of evidence: neither is merged away.
    if p.verification.is_some() && q.verification.is_some() {
        return false;
    }
    // A decision that does not hold and a memory or resource fault are
    // settled by different evidence: the one by a rule quoted and
    // asserted, the other by a sanitizer's report. The same statement
    // can be both (a return value that is mishandled, and a check that
    // therefore never runs), and one verdict cannot answer for the two.
    if (p.family == CweFamily::Logic) != (q.family == CweFamily::Logic) {
        return false;
    }
    // A variant of a confirmed defect is another field, setting or path of
    // the same shape, in words much like its seed's and like what a second
    // asking of the seed's investigation reports. It is one only with a
    // guess nobody has verified: never with a point a verifier has settled
    // and never with what an investigation found, whichever came first.
    let variant = |x: &VulnerabilityCandidate| x.verification.is_none() && !investigated(x) && x.sources.iter().any(|s| s.starts_with("variant:"));
    let apart = |x: &VulnerabilityCandidate| x.verification.is_some() || investigated(x);
    if (variant(p) && apart(q)) || (variant(q) && apart(p)) {
        return false;
    }
    match (investigated(p), investigated(q)) {
        (true, true) => p.function == q.function && p.title == q.title && p.description == q.description,
        // What an investigation found is not folded into a settled point, nor a settled point into it.
        (true, false) => q.verification.is_none(),
        (false, true) => p.verification.is_none(),
        (false, false) => true,
    }
}

/// The fold behind `dedup` and `absorb`. A kept point is compared by the
/// words of its own text, the text it has now. With `grown` it is
/// compared by those of every point it has absorbed as well, which is
/// how the rule once ran: likeness then chains (a point like the second
/// is folded into the first, one like the third into the first again),
/// and one survivor ends up standing for dozens of claims about
/// different lines that nobody reads any more. The claims that go that
/// way are the ones their own pass scored lowest and raised last: the
/// decisions.
fn fold(kept: Vec<VulnerabilityCandidate>, points: Vec<VulnerabilityCandidate>, callers: &HashMap<Uuid, Vec<Uuid>>, grown: bool) -> Vec<VulnerabilityCandidate> {
    let mut keys: Vec<BTreeSet<String>> = kept.iter().map(|p| tokens(&format!("{} {}", p.title, p.landmarks))).collect();
    // What a kept point is compared by once it has taken a newcomer in:
    // the newcomer's words when the newcomer's text became its own.
    let merged = |mine: &mut BTreeSet<String>, theirs: BTreeSet<String>, text_taken: bool| {
        if grown {
            mine.extend(theirs);
        } else if text_taken {
            *mine = theirs;
        }
    };
    let mut out: Vec<VulnerabilityCandidate> = kept;
    let is_caller = |a: Option<Uuid>, b: Option<Uuid>| match (a, b) {
        (Some(a), Some(b)) => callers.get(&b).map(|cs| cs.contains(&a)).unwrap_or(false) || callers.get(&a).map(|cs| cs.contains(&b)).unwrap_or(false),
        _ => false,
    };
    for p in points {
        let key = tokens(&format!("{} {}", p.title, p.landmarks));
        let dup = out.iter().enumerate().find(|(i, q)| {
            let ov = overlap(&keys[*i], &key);
            let same_fn = q.function == p.function;
            let same_family = q.family == p.family;
            folds(&p, q)
                && ((same_fn && same_family && (ov >= 0.5 || q.cwe.is_some() && q.cwe == p.cwe && ov >= 0.25))
                    || (same_fn && !same_family && ov >= 0.6)
                    || (!same_fn && is_caller(q.function, p.function) && ov >= 0.6))
        });
        match dup {
            Some((i, _)) => {
                let q = &mut out[i];
                if p.verification.is_some() || (investigated(&p) && !investigated(q)) {
                    // The verified point is the record its verdict was
                    // written about, and a finding the record of the
                    // lines it quotes: either survives whole and takes
                    // over the other's sources and conditions.
                    let mut kept = p.clone();
                    for s in std::mem::take(&mut q.sources) {
                        if !kept.sources.contains(&s) {
                            kept.sources.push(s);
                        }
                    }
                    for c in std::mem::take(&mut q.trigger_conditions) {
                        if !kept.trigger_conditions.contains(&c) {
                            kept.trigger_conditions.push(c);
                        }
                    }
                    kept.expected_signal = sharper((kept.family, kept.expected_signal), (q.family, q.expected_signal));
                    *q = kept;
                    merged(&mut keys[i], key, true);
                    continue;
                }
                // A verified survivor keeps its text and place, whatever
                // the newcomer scored, and so does a finding.
                let settled = q.verification.is_some() || investigated(q);
                // Input alone reaching a defect is the stronger claim:
                // whichever pass made it, the merged point carries it.
                if !settled && trigger_rank(p.trigger) > trigger_rank(q.trigger) {
                    q.trigger = p.trigger;
                }
                let text_taken = !settled && p.score > q.score;
                // The claim that stood here, before a newcomer's text and
                // family may take its place.
                let mine = (q.family, q.expected_signal);
                if text_taken {
                    q.score = p.score;
                    q.title = p.title.clone();
                    q.description = p.description.clone();
                    q.landmarks = p.landmarks.clone();
                    q.trigger_scaffold = p.trigger_scaffold.clone();
                    q.severity = q.severity.max(p.severity);
                    q.family = p.family;
                    q.cwe = p.cwe.clone().or_else(|| q.cwe.clone());
                    // A triage was written about the claim it read: its
                    // refutation, estimate and trigger go with that text.
                    // The newcomer's claim is triaged on its own words
                    // (a fresh point has no triage yet).
                    q.triage = p.triage.clone();
                    // Prefer the callee's location: that is where the root cause lives.
                    if q.function != p.function && is_caller(q.function, p.function) && callers.get(&p.function.unwrap_or_default()).map(|cs| cs.contains(&q.function.unwrap_or_default())).unwrap_or(false) {
                        q.function = p.function;
                        q.function_name = p.function_name.clone();
                        q.primary_location = p.primary_location.clone();
                    }
                }
                // What the claim expects to see when it is reproduced is
                // part of the claim, and goes with its text; but a claim
                // that names no signal takes the other's, if that is a
                // claim of the same family.
                let theirs = (p.family, p.expected_signal);
                q.expected_signal = if text_taken { sharper(theirs, mine) } else { sharper(mine, theirs) };
                for s in p.sources {
                    if !q.sources.contains(&s) {
                        q.sources.push(s);
                    }
                }
                for c in p.trigger_conditions {
                    if !q.trigger_conditions.contains(&c) {
                        q.trigger_conditions.push(c);
                    }
                }
                merged(&mut keys[i], key, text_taken);
            }
            None => {
                out.push(p);
                keys.push(key);
            }
        }
    }
    out
}

/// The signal a merged point expects, from each claim's family and
/// signal: the surviving claim's, unless that names none and the other,
/// a claim of the same family, names one. Layer 4 matches a run against
/// it, and `Unknown` matches any triage signal, so within a family a merge
/// never loosens it. It takes no signal from another family, though, and
/// there a survivor that names none stays `Unknown`: Layer 4 builds the
/// target for the family the point keeps, and a race's `tsan` is a report
/// the address-sanitizer build of a temporal point never gives.
fn sharper(survivor: (CweFamily, ExpectedSignal), other: (CweFamily, ExpectedSignal)) -> ExpectedSignal {
    match (survivor, other) {
        ((mine, ExpectedSignal::Unknown), (theirs, signal)) if mine == theirs => signal,
        ((_, signal), _) => signal,
    }
}

/// Which word on the trigger a merged point keeps: the one that claims
/// most, since the verifier settles it either way.
fn trigger_rank(t: ngnomes_core::domain::Trigger) -> u8 {
    match t {
        ngnomes_core::domain::Trigger::Input => 3,
        ngnomes_core::domain::Trigger::Caller => 2,
        ngnomes_core::domain::Trigger::Fault => 1,
        ngnomes_core::domain::Trigger::Unknown => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_model_fields_are_clipped() {
        let f = func("f");
        let p = PointJson {
            title: "t".repeat(1000),
            description: "d".repeat(10_000),
            trigger_conditions: (0..50).map(|_| "c".repeat(1000)).collect(),
            ..Default::default()
        };
        let c = candidate(p, &f, "generalist", None, None).unwrap();
        assert_eq!(c.title.chars().count(), MAX_TITLE + 1);
        assert_eq!(c.description.chars().count(), MAX_TEXT + 1);
        assert_eq!(c.trigger_conditions.len(), MAX_CONDITIONS);
        assert_eq!(c.trigger_conditions[0].chars().count(), MAX_CONDITION + 1);
        assert!(serde_json::to_string(&c).unwrap().len() < 20_000);
    }
    use std::path::PathBuf;

    fn func(name: &str) -> FunctionRecord {
        FunctionRecord {
            id: Uuid::new_v4(),
            file: PathBuf::from("a.c"),
            name: name.into(),
            signature: String::new(),
            params: vec![],
            return_type: String::new(),
            line_start: 1,
            line_end: 9,
            body_hash: String::new(),
            is_static: false,
            calls: vec![],
            entry: None,
            reachable: true,
            call_depth: None,
            compiled: None,
            excluded: false,
            touches: vec![],
            arm_differences: vec![],
        }
    }

    fn point(title: &str, landmarks: &str, family: &str, cwe: &str, score: f32) -> PointJson {
        PointJson { title: title.into(), landmarks: landmarks.into(), family: family.into(), cwe: cwe.into(), score, severity: "high".into(), expected_signal: "asan".into(), ..Default::default() }
    }

    #[test]
    fn builds_candidates_and_merges_duplicates() {
        let f = func("parse");
        let a = candidate(point("memcpy overflow into p->buf", "after check_len, the memcpy into p->buf with n", "spatial", "CWE-787", 0.6), &f, "generalist", None, None).unwrap();
        let b = candidate(point("heap overflow in memcpy to buf", "the memcpy into p->buf after the length check", "", "CWE-787", 0.8), &f, "specialist:spatial", Some(CweFamily::Spatial), None).unwrap();
        let c = candidate(point("NULL deref of p", "p dereferenced before the NULL check", "pointer", "CWE-476", 0.4), &f, "generalist", None, None).unwrap();
        assert_eq!(a.family, CweFamily::Spatial);
        assert_eq!(c.family, CweFamily::Pointer);
        assert_eq!(a.expected_signal, ExpectedSignal::Asan);
        let merged = dedup(vec![a, b, c]);
        assert_eq!(merged.len(), 2, "{:?}", merged.iter().map(|m| &m.title).collect::<Vec<_>>());
        let spatial = merged.iter().find(|m| m.family == CweFamily::Spatial).unwrap();
        assert_eq!(spatial.score, 0.8);
        assert_eq!(spatial.sources, vec!["generalist", "specialist:spatial"]);
        assert!(candidate(PointJson::default(), &f, "x", None, None).is_none());
    }

    /// A name stands for the definition that is built, and among those
    /// the longest: a file's stub for the build without a feature is not
    /// the function, and neither is a definition the build leaves out.
    #[test]
    fn a_name_stands_for_its_built_and_longest_definition() {
        let at = |name: &str, file: &str, from: u32, to: u32, excluded: bool| FunctionRecord { id: Uuid::new_v4(), file: file.into(), line_start: from, line_end: to, excluded, ..func(name) };
        let graph = crate::graph::Graph::of(vec![at("auth", "a.c", 100, 104, false), at("auth", "a.c", 10, 90, false), at("auth", "b.c", 1, 200, true), at("other", "a.c", 1, 5, false)], vec![]);
        assert_eq!(graph.find("auth").map(|f| (f.file.to_string_lossy().into_owned(), f.line_start)), Some(("a.c".to_string(), 10)));
        assert_eq!(graph.named("auth").iter().map(|f| f.line_start).collect::<Vec<_>>(), vec![10, 100, 1]);
        assert!(graph.find("absent").is_none() && graph.named("absent").is_empty());
    }

    /// Likeness must not chain. A kept point compared by the words of
    /// everything it absorbed takes in a claim about other lines that
    /// merely resembles one of those; compared by its own text it keeps
    /// what restates it and nothing else.
    #[test]
    fn a_kept_point_is_compared_by_its_own_words() {
        let f = func("receive");
        let mk = |title: &str, landmarks: &str, score: f32| candidate(point(title, landmarks, "spatial", "", score), &f, "generalist", None, None).unwrap();
        // The first claim, a restatement of it that also speaks of the
        // option packet, and a different claim about the option packet.
        let first = mk("payload written before block number is accepted", "the client write of the payload ahead of the block number test", 0.6);
        let restated = mk("payload written before block number test, option packet length unchecked", "the client write of the payload, then the option packet parse", 0.5);
        let other = mk("option packet length passed unchecked into option parse", "the option packet parse taking a length nobody bounds", 0.4);
        let raw = vec![first.clone(), restated.clone(), other.clone()];
        let once = dedup_grown(raw.clone(), &HashMap::new());
        assert_eq!(once.len(), 1, "as the rule once ran, the third claim goes the way of the second: {:?}", once.iter().map(|m| &m.title).collect::<Vec<_>>());
        let now = dedup(raw);
        assert_eq!(now.iter().map(|m| m.title.as_str()).collect::<Vec<_>>(), vec![first.title.as_str(), other.title.as_str()]);
        assert_eq!(now[0].sources.len(), 1);
        // A newcomer that scores higher gives the survivor its text, and
        // with it the words the next one is compared by.
        let stronger = mk("option packet length passed unchecked into option parse, blocksize reset", "the option packet parse taking a length nobody bounds", 0.9);
        let reset = mk("blocksize reset by a late option packet shrinks the buffer bound", "the blocksize reset after the option packet parse", 0.3);
        let now = dedup(vec![other.clone(), stronger.clone(), reset.clone()]);
        assert_eq!(now.len(), 1, "{:?}", now.iter().map(|m| &m.title).collect::<Vec<_>>());
        assert_eq!(now[0].title, stronger.title);
        // Stored points are compared the same way when new ones are folded in.
        let later = absorb(vec![first.clone()], vec![other.clone()], &HashMap::new());
        assert_eq!(later.len(), 2);
    }

    /// The same statement can be a decision that does not hold and a
    /// memory or resource fault. They are settled by different evidence
    /// (a rule quoted and asserted, a sanitizer's report), so they stay
    /// two points however alike their words are; two memory families
    /// about one statement are still one.
    #[test]
    fn a_decision_and_a_memory_fault_at_one_place_are_two_points() {
        let f = func("receive");
        let mk = |family: &str, hint: Option<CweFamily>, score: f32| candidate(point("payload delivered before the block number is accepted", "the client write of the payload ahead of the block number test", family, "", score), &f, "generalist", hint, None).unwrap();
        let (resource, logic, spatial) = (mk("resource", None, 0.4), mk("logic", Some(CweFamily::Logic), 0.2), mk("spatial", None, 0.3));
        let kept = dedup(vec![resource.clone(), logic.clone(), spatial]);
        assert_eq!(kept.iter().map(|p| p.family).collect::<Vec<_>>(), vec![CweFamily::Resource, CweFamily::Logic], "the two memory readings fold, the decision does not");
        assert_eq!(kept[1].expected_signal, ExpectedSignal::Assertion);
        // In either order, and for a stored point as for a new one.
        assert_eq!(dedup(vec![logic.clone(), resource.clone()]).len(), 2);
        assert_eq!(absorb(vec![resource], vec![logic.clone(), logic], &HashMap::new()).len(), 2, "a second decision point in the same words folds into the first");
    }

    #[test]
    fn merges_the_same_defect_across_families_and_into_the_callee() {
        let callee = func("inflateReset2");
        let caller = func("inflateInit2_");
        let mut callers = HashMap::new();
        callers.insert(callee.id, vec![caller.id]);
        let a = candidate(point("Negation of INT_MIN windowBits is signed overflow", "in the windowBits < 0 branch, windowBits = -windowBits before the range check", "integer", "CWE-190", 0.5), &callee, "generalist", None, None).unwrap();
        let b = candidate(point("Negation of INT_MIN in windowBits", "in the windowBits < 0 branch, windowBits = -windowBits with no lower-bound check", "pointer", "CWE-190", 0.45), &callee, "specialist:pointer", Some(CweFamily::Pointer), None).unwrap();
        let c = candidate(point("Signed overflow when negating windowBits == INT_MIN in the callee inflateReset2", "inflateInit2_ forwards windowBits to inflateReset2 where windowBits = -windowBits runs in the windowBits < 0 branch", "integer", "CWE-190", 0.4), &caller, "generalist", None, None).unwrap();
        let merged = dedup_with(vec![c, a, b], &callers);
        assert_eq!(merged.len(), 1, "{:?}", merged.iter().map(|m| (&m.function_name, &m.title)).collect::<Vec<_>>());
        assert_eq!(merged[0].function_name, "inflateReset2", "root cause location wins");
        assert_eq!(merged[0].family, CweFamily::Integer);
        assert_eq!(merged[0].score, 0.5);
        assert_eq!(merged[0].sources.len(), 2, "generalist + specialist:pointer, deduped");
    }

    /// What an investigation found is kept whole: its text carries the
    /// lines it rests on, and words alike do not make two findings one.
    #[test]
    fn a_finding_is_never_merged_away_or_rewritten() {
        use ngnomes_core::domain::{Verdict, Verification};
        let f = func("cfg_same");
        let mk = |title: &str, description: &str, score: f32, source: &str, verdict: Option<Verdict>| {
            let mut c = candidate(point(title, "the return statement that compares the two", "logic", "CWE-1023", score), &f, source, None, None).unwrap();
            c.description = description.into();
            c.verification = verdict.map(|v| Verification { verdict: Some(v), ..Default::default() });
            c
        };
        let ca = mk("two configurations that differ in ca_set are the same", "ca_set is never read\nEvidence (cfg_same): return a->port == b->port;", 0.7, "hunt:completeness", None);
        let depth = mk("two configurations that differ in depth are the same", "depth is never read\nEvidence (cfg_same): return a->port == b->port;", 0.6, "hunt:completeness", None);
        let mut upheld = ca.clone();
        upheld.verification = Some(Verification { verdict: Some(Verdict::Confirmed), ..Default::default() });
        let ids = |v: &[VulnerabilityCandidate]| v.iter().map(|c| c.id).collect::<Vec<_>>();

        // One question reports two fields, a word apart: two defects, in one submission or in a second asking.
        assert_eq!(ids(&dedup(vec![ca.clone(), depth.clone()])), vec![ca.id, depth.id]);
        assert_eq!(ids(&absorb(vec![upheld.clone()], vec![depth.clone()], &HashMap::new())), vec![upheld.id, depth.id]);
        // The same finding in the same words is one.
        let mut repeat = depth.clone();
        repeat.id = Uuid::new_v4();
        assert_eq!(ids(&dedup(vec![depth.clone(), repeat])), vec![depth.id]);

        // A hunter's restatement that scored itself higher adds its mark and rewrites nothing.
        let guess = mk("configurations that differ in depth are treated as the same", "a guess from the function alone", 0.9, "generalist", None);
        let merged = absorb(vec![depth.clone()], vec![guess.clone()], &HashMap::new());
        assert_eq!(merged.len(), 1);
        assert_eq!((merged[0].id, merged[0].score, merged[0].description.as_str(), merged[0].title.as_str()), (depth.id, 0.6, depth.description.as_str(), depth.title.as_str()));
        assert_eq!(merged[0].sources, vec!["hunt:completeness", "generalist"]);
        // The other order, which is the layer's: the finding takes the guess's place whole.
        let merged = absorb(vec![guess.clone()], vec![depth.clone()], &HashMap::new());
        assert_eq!(merged.len(), 1);
        assert_eq!((merged[0].id, merged[0].description.as_str()), (depth.id, depth.description.as_str()));
        assert_eq!(merged[0].sources, vec!["hunt:completeness", "generalist"]);

        // A point a verifier has settled is not where a finding ends, whichever came first.
        let mut settled = guess.clone();
        settled.verification = Some(Verification { verdict: Some(Verdict::Rejected), ..Default::default() });
        assert_eq!(absorb(vec![settled.clone()], vec![depth.clone()], &HashMap::new()).len(), 2);
        assert_eq!(dedup(vec![depth.clone(), settled.clone()]).len(), 2);
        // Nor a variant of a confirmed defect: another field of the same comparison reads like its seed.
        let sibling = mk("configurations that differ in verify_depth are treated as the same", "the same shape as the seed", 0.5, "variant:abc", None);
        let mut seed = guess.clone();
        seed.verification = Some(Verification { verdict: Some(Verdict::Confirmed), ..Default::default() });
        assert_eq!(absorb(vec![seed], vec![sibling.clone()], &HashMap::new()).len(), 2);
        // Beside a guess nobody has verified, a variant is the same suspicion once more.
        assert_eq!(absorb(vec![guess], vec![sibling], &HashMap::new()).len(), 1);
    }

    /// A variant is kept apart from every point a verifier has settled,
    /// whoever raised it and whichever came first.
    #[test]
    fn a_variant_is_never_folded_into_a_settled_point() {
        use ngnomes_core::domain::{Verdict, Verification};
        let f = func("cfg_same");
        let mk = |title: &str, source: &str, verdict: Option<Verdict>| {
            let mut c = candidate(point(title, "the return statement that compares the two", "logic", "CWE-1023", 0.6), &f, source, None, None).unwrap();
            c.verification = verdict.map(|v| Verification { verdict: Some(v), ..Default::default() });
            c
        };
        let sibling = mk("two configurations that differ in depth are the same", "variant:abc", None);
        for source in ["generalist", "rule:r1", "history:h1", "hunt:completeness", "aside:completeness"] {
            for verdict in [Verdict::Confirmed, Verdict::Plausible, Verdict::Rejected] {
                let seed = mk("two configurations that differ in ca_set are the same", source, Some(verdict));
                // The layer's order: the settled point is kept, the variant arrives.
                let out = absorb(vec![seed.clone()], vec![sibling.clone()], &HashMap::new());
                assert_eq!(out.iter().map(|c| c.id).collect::<Vec<_>>(), vec![seed.id, sibling.id], "{source} {verdict:?}");
                assert_eq!(out[0].sources, seed.sources, "a settled point takes no mark from a variant");
                // A resumed run's order: stored points are compared again, in the order of the store.
                assert_eq!(dedup(vec![sibling.clone(), seed.clone()]).len(), 2, "{source} {verdict:?}, variant first");
            }
        }
        // A guess nobody has verified: the same suspicion once more, in either order.
        let guess = mk("configurations that differ in depth are treated as the same", "generalist", None);
        assert_eq!(absorb(vec![guess.clone()], vec![sibling.clone()], &HashMap::new()).len(), 1);
        assert_eq!(absorb(vec![sibling], vec![guess], &HashMap::new()).len(), 1);
    }

    /// Nor into a finding no verifier has read yet, and no such finding
    /// takes its place: the second asking of the seed's investigation
    /// reports in the same pass, in words much like the seed's too.
    #[test]
    fn a_variant_and_a_fresh_finding_are_two() {
        let f = func("cfg_same");
        let mk = |title: &str, source: &str| candidate(point(title, "the return statement that compares the two", "logic", "CWE-1023", 0.6), &f, source, None, None).unwrap();
        let sibling = mk("two configurations that differ in depth are the same", "variant:abc");
        for source in ["hunt:completeness", "aside:completeness"] {
            let fresh = mk("two configurations that differ in pin are the same", source);
            let out = absorb(vec![sibling.clone()], vec![fresh.clone()], &HashMap::new());
            assert_eq!(out.iter().map(|c| c.id).collect::<Vec<_>>(), vec![sibling.id, fresh.id], "{source}: the finding arrives after the variant, as in the layer");
            assert_eq!(absorb(vec![fresh], vec![sibling.clone()], &HashMap::new()).len(), 2, "{source}: the variant arrives after the finding");
        }
    }

    /// A triage was written about the claim it read. A point that takes a
    /// newcomer's text leaves the old claim's refutation behind and is
    /// triaged again on its new words; one that keeps its text keeps its
    /// triage.
    #[test]
    fn a_triage_goes_with_the_text_it_was_written_about() {
        use ngnomes_core::domain::{Trigger, Triage};
        let f = func("hdr_copy");
        let mut guess = candidate(point("len + 1 overflows the header allocation when len is SIZE_MAX", "the allocation of len + 1 for the header copy", "integer", "CWE-190", 0.4), &f, "generalist", None, None).unwrap();
        guess.triage = Some(Triage { stands: false, likelihood: 0.0, quote: "if(len > MAX_HDR) return ERR_TOO_LARGE;".into(), reason: "bounded above".into(), trigger: Trigger::Caller });
        guess.priority = 1;
        let mut variant = candidate(point("hdr_len + len overflows the allocation for the header copy", "the allocation of hdr_len + len for the header copy", "integer", "CWE-190", 0.8), &f, "variant:abc123", None, None).unwrap();
        guess.expected_signal = ngnomes_core::domain::ExpectedSignal::Ubsan;
        variant.expected_signal = ngnomes_core::domain::ExpectedSignal::Asan;

        let merged = absorb(vec![guess.clone()], vec![variant.clone()], &HashMap::new());
        assert_eq!(merged.len(), 1, "{:?}", merged.iter().map(|m| &m.title).collect::<Vec<_>>());
        assert_eq!(merged[0].expected_signal, ngnomes_core::domain::ExpectedSignal::Asan, "the signal the new claim expects goes with it");
        assert_eq!((merged[0].id, merged[0].title.as_str(), merged[0].sources.clone()), (guess.id, variant.title.as_str(), vec!["generalist".to_string(), "variant:abc123".to_string()]));
        assert!(merged[0].triage.is_none(), "the refutation of the old claim does not rank the new one: {:?}", merged[0].triage);
        assert!(crate::triage::wants(&merged[0], 0.0), "the triage pass reads the new claim");

        // A newcomer that scored lower leaves the text, and the triage with it.
        let weaker = candidate(point("hdr_len + len overflows the allocation for the header copy", "the allocation of hdr_len + len for the header copy", "integer", "CWE-190", 0.2), &f, "variant:abc123", None, None).unwrap();
        let merged = absorb(vec![guess.clone()], vec![weaker], &HashMap::new());
        assert_eq!(merged.len(), 1);
        assert_eq!((merged[0].title.as_str(), merged[0].triage.as_ref().map(|t| t.quote.as_str())), (guess.title.as_str(), Some("if(len > MAX_HDR) return ERR_TOO_LARGE;")));
    }

    /// Within a family a merge never loosens what a reproduction is
    /// matched against. A claim that names no signal (`Unknown`, which any
    /// triage signal matches) takes the other point's, whichever text
    /// survives: a
    /// newcomer's that took the place of the text, a finding's that took
    /// the place of a guess, a settled point's that kept its own.
    #[test]
    fn within_a_family_a_merge_never_loosens_the_expected_signal() {
        use ngnomes_core::domain::{Verdict, Verification};
        let f = func("hdr_copy");
        let mk = |score: f32, signal: &str, source: &str| candidate(PointJson { expected_signal: signal.into(), ..point("memcpy into the header buffer overflows when len exceeds HDR_MAX", "the memcpy into hdr->buf", "spatial", "CWE-787", score) }, &f, source, None, None).unwrap();
        let named = mk(0.4, "asan", "generalist");
        let unnamed = mk(0.8, "heap-buffer-overflow", "specialist:spatial");
        assert_eq!(unnamed.expected_signal, ExpectedSignal::Unknown);
        let merged = absorb(vec![named.clone()], vec![unnamed.clone()], &HashMap::new());
        assert_eq!(merged.len(), 1);
        assert_eq!((merged[0].score, merged[0].expected_signal), (0.8, ExpectedSignal::Asan), "the text of the stronger claim, the signal of the one that names it");
        let merged = absorb(vec![unnamed.clone()], vec![mk(0.2, "asan", "generalist")], &HashMap::new());
        assert_eq!((merged.len(), merged[0].score, merged[0].expected_signal), (1, 0.8, ExpectedSignal::Asan), "a weaker claim that names one gives it");
        let aside = mk(0.5, "", "aside:completeness");
        let merged = absorb(vec![named.clone()], vec![aside.clone()], &HashMap::new());
        assert_eq!((merged.len(), merged[0].id, merged[0].expected_signal), (1, aside.id, ExpectedSignal::Asan), "a finding that takes a guess's place");
        let mut settled = mk(0.3, "", "generalist");
        settled.verification = Some(Verification { verdict: Some(Verdict::Confirmed), ..Default::default() });
        let merged = absorb(vec![settled.clone()], vec![named.clone()], &HashMap::new());
        assert_eq!((merged.len(), merged[0].id, merged[0].expected_signal), (1, settled.id, ExpectedSignal::Asan), "a settled point that keeps its text");
        let merged = absorb(vec![named.clone()], vec![mk(0.9, "ubsan", "specialist:spatial")], &HashMap::new());
        assert_eq!(merged[0].expected_signal, ExpectedSignal::Ubsan, "a claim that names its own keeps it");
    }

    /// A claim takes a signal only from a claim of its own family. Layer 4
    /// builds the target for the family a merged point keeps, and the
    /// thread-sanitizer report a race expects is one the address-sanitizer
    /// build of a temporal point never gives: a temporal point that took
    /// `tsan` could never be matched, where one that names no signal is
    /// matched by any. Whichever way the two claims meet, the temporal
    /// survivor keeps its own.
    #[test]
    fn a_merge_takes_a_signal_only_from_a_claim_of_its_own_family() {
        let f = func("worker_release");
        let mk = |family: &str, cwe: &str, score: f32, signal: &str, source: &str| {
            let p = point("use after free of job->buf when worker_release races the reader thread", "job->buf freed in worker_release while the reader thread still uses job->buf", family, cwe, score);
            candidate(PointJson { expected_signal: signal.into(), ..p }, &f, source, None, None).unwrap()
        };
        let race = mk("concurrency", "CWE-362", 0.4, "tsan", "specialist:concurrency");
        assert_eq!((race.family, race.expected_signal), (CweFamily::Concurrency, ExpectedSignal::Tsan));
        let temporal = |score: f32, signal: &str, source: &str| mk("temporal", "CWE-416", score, signal, source);

        // A restatement that scored higher takes the race's text, and its family with it.
        let merged = absorb(vec![race.clone()], vec![temporal(0.8, "heap-use-after-free", "specialist:temporal")], &HashMap::new());
        assert_eq!((merged.len(), merged[0].family, merged[0].expected_signal), (1, CweFamily::Temporal, ExpectedSignal::Unknown), "a newcomer that took the text");
        // A case an investigation set aside takes the race's place whole.
        let aside = temporal(0.5, "", "aside:holding");
        let merged = absorb(vec![race.clone()], vec![aside.clone()], &HashMap::new());
        assert_eq!((merged.len(), merged[0].id, merged[0].family, merged[0].expected_signal), (1, aside.id, CweFamily::Temporal, ExpectedSignal::Unknown), "a finding that took a guess's place");
        // A temporal claim keeps its text over a weaker race.
        let kept = temporal(0.8, "heap-use-after-free", "specialist:temporal");
        let merged = absorb(vec![kept.clone()], vec![race.clone()], &HashMap::new());
        assert_eq!((merged.len(), merged[0].id, merged[0].family, merged[0].expected_signal), (1, kept.id, CweFamily::Temporal, ExpectedSignal::Unknown), "a survivor that kept its text");

        // Within one family a claim that names none still takes the other's.
        let merged = absorb(vec![race.clone()], vec![mk("concurrency", "CWE-362", 0.8, "data race", "generalist")], &HashMap::new());
        assert_eq!((merged.len(), merged[0].score, merged[0].expected_signal), (1, 0.8, ExpectedSignal::Tsan), "a race that names none takes a race's");
    }

    #[test]
    fn a_verdict_is_never_merged_away() {
        use ngnomes_core::domain::{Verdict, Verification};
        let f = func("parse");
        let mk = |title: &str, score: f32, source: &str, verdict: Option<Verdict>| {
            let mut c = candidate(point(title, "the memcpy into p->buf after the length check", "spatial", "CWE-787", score), &f, source, None, None).unwrap();
            c.verification = verdict.map(|v| Verification { verdict: Some(v), reasoning: format!("about: {title}"), ..Default::default() });
            c
        };
        let confirmed = mk("memcpy overflow into p->buf", 0.4, "generalist", Some(Verdict::Confirmed));
        let rejected = mk("heap overflow in memcpy to p->buf", 0.9, "specialist:spatial", Some(Verdict::Rejected));
        let fresh = mk("overflow of p->buf in the memcpy", 0.95, "history:abc", None);

        // Stored verdicts first, a new duplicate after: both verdicts stay,
        // the newcomer is absorbed and rewrites nothing.
        let merged = dedup(vec![confirmed.clone(), rejected.clone(), fresh.clone()]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].title, confirmed.title);
        assert_eq!(merged[0].score, 0.4);
        assert_eq!(merged[0].verdict(), Some(Verdict::Confirmed));
        assert_eq!(merged[0].sources, vec!["generalist", "history:abc"]);
        assert_eq!(merged[1].verdict(), Some(Verdict::Rejected));
        // The other order: the verified point takes the place of the
        // unverified one it duplicates.
        let merged = dedup(vec![fresh, confirmed.clone()]);
        assert_eq!(merged.len(), 1);
        assert_eq!((merged[0].id, merged[0].verdict()), (confirmed.id, Some(Verdict::Confirmed)));
        assert_eq!(merged[0].sources, vec!["generalist", "history:abc"]);
        // Running it again changes nothing.
        let once = dedup(vec![confirmed.clone(), rejected.clone()]);
        let twice = dedup(once.clone());
        assert_eq!(once.iter().map(|c| c.id).collect::<Vec<_>>(), twice.iter().map(|c| c.id).collect::<Vec<_>>());
    }
}
