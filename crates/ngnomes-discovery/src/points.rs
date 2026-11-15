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
/// survives and keeps its family; sources and conditions union.
/// `callers` lets a point reported at a direct caller merge into the same
/// defect reported at the callee ("negation in the callee inflateReset2").
/// A point that carries a verdict is never merged away and never
/// rewritten, so a later run of the layer over stored points keeps every
/// verdict: two verified points stay two, and a verified point absorbs an
/// unverified duplicate.
pub fn dedup(points: Vec<VulnerabilityCandidate>) -> Vec<VulnerabilityCandidate> {
    dedup_with(points, &HashMap::new())
}

pub fn dedup_with(points: Vec<VulnerabilityCandidate>, callers: &HashMap<Uuid, Vec<Uuid>>) -> Vec<VulnerabilityCandidate> {
    let mut out: Vec<VulnerabilityCandidate> = Vec::new();
    let mut keys: Vec<BTreeSet<String>> = Vec::new();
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
            // Two verdicts are two pieces of evidence: neither is merged away.
            !(q.verification.is_some() && p.verification.is_some())
                && ((same_fn && same_family && (ov >= 0.5 || q.cwe.is_some() && q.cwe == p.cwe && ov >= 0.25))
                    || (same_fn && !same_family && ov >= 0.6)
                    || (!same_fn && is_caller(q.function, p.function) && ov >= 0.6))
        });
        match dup {
            Some((i, _)) => {
                let q = &mut out[i];
                if p.verification.is_some() {
                    // The verified point is the record its verdict was
                    // written about: it survives whole and takes over the
                    // other's sources and conditions.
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
                    *q = kept;
                    keys[i].extend(key);
                    continue;
                }
                // A verified survivor keeps its text and place, whatever
                // the newcomer scored.
                if q.verification.is_none() && p.score > q.score {
                    q.score = p.score;
                    q.title = p.title.clone();
                    q.description = p.description.clone();
                    q.landmarks = p.landmarks.clone();
                    q.trigger_scaffold = p.trigger_scaffold.clone();
                    q.severity = q.severity.max(p.severity);
                    q.family = p.family;
                    q.cwe = p.cwe.clone().or_else(|| q.cwe.clone());
                    // Prefer the callee's location: that is where the root cause lives.
                    if q.function != p.function && is_caller(q.function, p.function) && callers.get(&p.function.unwrap_or_default()).map(|cs| cs.contains(&q.function.unwrap_or_default())).unwrap_or(false) {
                        q.function = p.function;
                        q.function_name = p.function_name.clone();
                        q.primary_location = p.primary_location.clone();
                    }
                }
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
                keys[i].extend(key);
            }
            None => {
                out.push(p);
                keys.push(key);
            }
        }
    }
    out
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
