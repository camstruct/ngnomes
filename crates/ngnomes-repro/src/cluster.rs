//! Root-cause clustering at Layer 4 intake.
//!
//! The model proposes groups of candidates that look like one defect seen
//! from several call sites; code confirms every merge against the static
//! graph (a shared function on their paths/callee closures, the same
//! function, or a shared mutated object) and splits what it cannot
//! confirm. One reproduction per cluster; members inherit the result.

use std::collections::{BTreeSet, HashMap, HashSet};

use ngnomes_core::domain::{now, DefectCluster, TouchKind, Verdict, VulnerabilityCandidate};
use ngnomes_discovery::graph::Graph;
use serde::Deserialize;
use uuid::Uuid;

/// Candidates in reproduction order: confirmed by priority, then
/// plausible points the verifier marked as decidable by an observed
/// state (always: reproduction settles them by code), then the other
/// plausible ones (if enabled) by priority. Rejected and unverified are out, as
/// are candidates promoted by an earlier reproduction run (they carry
/// their reproducer already), candidates listed in `done`, and candidates
/// only a misuse of the interface reaches: a driver that misuses the
/// interface shows a crash no conforming application has. With a rule
/// quoted from the documentation that is documented behaviour and never
/// reproduced; without one it is reproduced only when `include_misuse`
/// asks for it.
pub fn intake(candidates: &[VulnerabilityCandidate], include_plausible: bool) -> Vec<VulnerabilityCandidate> {
    intake_excluding(candidates, include_plausible, false, &[])
}

pub fn intake_excluding(candidates: &[VulnerabilityCandidate], include_plausible: bool, include_misuse: bool, done: &[Uuid]) -> Vec<VulnerabilityCandidate> {
    let fresh = |c: &&VulnerabilityCandidate| !c.sources.iter().any(|s| s == "reproduction") && !done.contains(&c.id) && !c.documented_misuse() && (include_misuse || !c.misuse_only());
    let candidates: Vec<&VulnerabilityCandidate> = candidates.iter().filter(fresh).collect();
    let mut confirmed: Vec<_> = candidates.iter().filter(|c| c.verdict() == Some(Verdict::Confirmed)).map(|c| (*c).clone()).collect();
    confirmed.sort_by(|a, b| b.priority.cmp(&a.priority));
    let observable = |c: &VulnerabilityCandidate| c.verification.as_ref().map(|v| !v.observable.is_empty()).unwrap_or(false);
    let mut plausible: Vec<_> = candidates.iter().filter(|c| c.verdict() == Some(Verdict::Plausible) && (include_plausible || observable(c))).map(|c| (*c).clone()).collect();
    plausible.sort_by(|a, b| observable(b).cmp(&observable(a)).then(b.priority.cmp(&a.priority)));
    confirmed.into_iter().chain(plausible).collect()
}

/// What the model answers.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Proposal {
    pub clusters: Vec<ProposedCluster>,
}
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ProposedCluster {
    pub members: Vec<String>,
    pub rationale: String,
}

/// Per-candidate facts the confirmation needs.
#[derive(Debug, Clone, Default)]
pub struct Closure {
    /// The candidate's function plus callees (depth ≤ 2) plus the verifier's
    /// reachability path.
    pub functions: BTreeSet<String>,
    /// Struct types the candidate's function writes, frees or allocates.
    pub objects: BTreeSet<String>,
}

pub fn closure(graph: &Graph, c: &VulnerabilityCandidate) -> Closure {
    let mut functions: BTreeSet<String> = BTreeSet::new();
    let mut objects = BTreeSet::new();
    functions.insert(c.function_name.clone());
    if let Some(v) = &c.verification {
        functions.extend(v.reachability_path.iter().cloned());
    }
    if let Some(f) = graph.function_of(c) {
        add_callees(graph, f.id, &mut functions);
        for t in &f.touches {
            if matches!(t.kind, TouchKind::Write | TouchKind::Free | TouchKind::Alloc) {
                objects.insert(t.type_name.clone());
            }
        }
    }
    Closure { functions, objects }
}

/// The functions `from` calls, to depth two, by name, each added to
/// `seen`; a name already there is neither added again nor walked from.
fn add_callees(graph: &Graph, from: Uuid, seen: &mut BTreeSet<String>) {
    let mut frontier = vec![from];
    for _ in 0..2 {
        let mut next = vec![];
        for id in frontier {
            for &callee in graph.callees.get(&id).into_iter().flatten() {
                if let Some(g) = graph.get(callee) {
                    if seen.insert(g.name.clone()) {
                        next.push(callee);
                    }
                }
            }
        }
        frontier = next;
    }
}

/// The functions the candidate's function calls, to depth two, by the
/// facts; the function itself is not among them.
pub fn callees(graph: &Graph, c: &VulnerabilityCandidate) -> BTreeSet<String> {
    let mut seen = BTreeSet::from([c.function_name.clone()]);
    if let Some(f) = graph.function_of(c) {
        add_callees(graph, f.id, &mut seen);
    }
    seen.remove(&c.function_name);
    seen
}

/// Why two candidates may share a root cause, per the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    SameFunction,
    SharedCallee(String),
    SharedObject(String),
}

/// The graph's confirmation of a pair, if any. Entry points and the
/// candidates' own functions count; `main`-style wrappers do not.
pub fn link(a: &VulnerabilityCandidate, ca: &Closure, b: &VulnerabilityCandidate, cb: &Closure) -> Option<Link> {
    if a.function_name == b.function_name && !a.function_name.is_empty() {
        return Some(Link::SameFunction);
    }
    // A shared function that is not merely a common entry wrapper; prefer
    // one candidate's own function (the other passes through it), then any
    // function on both verifier paths, then anything shared.
    let shared: Vec<&String> = ca.functions.intersection(&cb.functions).filter(|f| f.as_str() != "main" && !f.starts_with("LLVMFuzzer")).collect();
    if !shared.is_empty() {
        // Deepest on the verifier paths wins (the callee the others pass
        // through), then one candidate's own function, then name order.
        let depth = |f: &String| -> i64 {
            [a, b]
                .iter()
                .filter_map(|c| c.verification.as_ref())
                .filter_map(|v| v.reachability_path.iter().position(|p| p == f))
                .max()
                .map(|d| d as i64)
                .unwrap_or(-1)
        };
        let own = |f: &String| i64::from(*f == a.function_name || *f == b.function_name);
        let pick = shared.iter().max_by_key(|f| (depth(f), own(f), std::cmp::Reverse(f.to_string()))).unwrap();
        return Some(Link::SharedCallee((*pick).clone()));
    }
    if a.family == b.family {
        if let Some(o) = ca.objects.intersection(&cb.objects).next() {
            return Some(Link::SharedObject(o.clone()));
        }
    }
    None
}

/// Confirm a proposal: every member must link to at least one other member
/// of its cluster; unlinked members become singletons; unknown ids are
/// ignored; candidates the proposal left out become singletons too.
pub fn confirm(ordered: &[VulnerabilityCandidate], closures: &HashMap<Uuid, Closure>, proposal: &Proposal) -> Vec<DefectCluster> {
    let by_id: HashMap<Uuid, &VulnerabilityCandidate> = ordered.iter().map(|c| (c.id, c)).collect();
    let mut placed: HashSet<Uuid> = HashSet::new();
    let mut out: Vec<DefectCluster> = Vec::new();
    for pc in &proposal.clusters {
        let ids: Vec<Uuid> = pc.members.iter().filter_map(|m| m.parse().ok()).filter(|id| by_id.contains_key(id) && !placed.contains(id)).collect();
        if ids.is_empty() {
            continue;
        }
        // Union-find over confirmed links within the proposed set.
        let mut parent: HashMap<Uuid, Uuid> = ids.iter().map(|&i| (i, i)).collect();
        fn find(p: &mut HashMap<Uuid, Uuid>, x: Uuid) -> Uuid {
            let mut r = x;
            while p[&r] != r {
                r = p[&r];
            }
            let mut cur = x;
            while p[&cur] != r {
                let next = p[&cur];
                p.insert(cur, r);
                cur = next;
            }
            r
        }
        let mut links: HashMap<(Uuid, Uuid), Link> = HashMap::new();
        for i in 0..ids.len() {
            for j in i + 1..ids.len() {
                let (a, b) = (by_id[&ids[i]], by_id[&ids[j]]);
                let (ca, cb) = (closures.get(&a.id).cloned().unwrap_or_default(), closures.get(&b.id).cloned().unwrap_or_default());
                if let Some(l) = link(a, &ca, b, &cb) {
                    links.insert((a.id, b.id), l);
                    let (ra, rb) = (find(&mut parent, a.id), find(&mut parent, b.id));
                    if ra != rb {
                        parent.insert(ra, rb);
                    }
                }
            }
        }
        let mut groups: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for &id in &ids {
            let r = find(&mut parent, id);
            groups.entry(r).or_default().push(id);
        }
        let mut groups: Vec<Vec<Uuid>> = groups.into_values().collect();
        groups.sort_by_key(|g| ordered.iter().position(|c| c.id == g[0]).unwrap_or(usize::MAX));
        for mut members in groups {
            members.sort_by_key(|id| ordered.iter().position(|c| c.id == *id).unwrap_or(usize::MAX));
            let (callee, object) = members
                .iter()
                .flat_map(|a| members.iter().map(move |b| (a, b)))
                .filter_map(|(a, b)| links.get(&(*a, *b)))
                .fold((None, None), |(c, o), l| match l {
                    Link::SharedCallee(f) => (c.or(Some(f.clone())), o),
                    Link::SharedObject(t) => (c, o.or(Some(t.clone()))),
                    Link::SameFunction => (c, o),
                });
            let representative = representative(&members, closures, &by_id);
            let rationale = if members.len() > 1 { pc.rationale.clone() } else { String::new() };
            placed.extend(members.iter().copied());
            out.push(DefectCluster { id: Uuid::new_v4(), members, representative, rationale, shared_callee: callee, shared_object: object, created_at: now() });
        }
    }
    for c in ordered {
        if !placed.contains(&c.id) {
            placed.insert(c.id);
            out.push(DefectCluster { id: Uuid::new_v4(), members: vec![c.id], representative: c.id, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() });
        }
    }
    // Reproduction order follows the best member of each cluster.
    out.sort_by_key(|cl| cl.members.iter().filter_map(|m| ordered.iter().position(|c| c.id == *m)).min().unwrap_or(usize::MAX));
    out
}

/// The member nearest the creation site: its function appears in the most
/// other members' closures (it is what the others pass through); ties go
/// to intake order (priority).
fn representative(members: &[Uuid], closures: &HashMap<Uuid, Closure>, by_id: &HashMap<Uuid, &VulnerabilityCandidate>) -> Uuid {
    let mut best = members[0];
    let mut best_score = -1i32;
    for &m in members {
        let name = &by_id[&m].function_name;
        let score = members.iter().filter(|&&o| o != m).filter(|o| closures.get(o).map(|c| c.functions.contains(name)).unwrap_or(false)).count() as i32;
        if score > best_score {
            best_score = score;
            best = m;
        }
    }
    best
}

/// No model: same function + same family merge, nothing else.
pub fn fallback_proposal(ordered: &[VulnerabilityCandidate]) -> Proposal {
    let mut groups: Vec<((String, String), Vec<String>)> = Vec::new();
    for c in ordered {
        let key = (c.function_name.clone(), c.family.as_str().to_string());
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(c.id.to_string()),
            None => groups.push((key, vec![c.id.to_string()])),
        }
    }
    Proposal { clusters: groups.into_iter().map(|(_, members)| ProposedCluster { members, rationale: "same function and family".into() }).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{CodeLocation, CweFamily, ExpectedSignal, Severity, Verification};
    use std::path::PathBuf;

    fn cand(name: &str, family: CweFamily, path: &[&str], priority: u32) -> VulnerabilityCandidate {
        VulnerabilityCandidate {
            id: Uuid::new_v4(),
            title: format!("bug in {name}"),
            cwe: None,
            family,
            severity: Severity::High,
            primary_location: CodeLocation { file: PathBuf::from("a.c"), line_start: 1, line_end: 2 },
            function: None,
            function_name: name.into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Asan,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 0.9,
            sources: vec![],
            subsystem: None,
            verification: Some(Verification { verdict: Some(Verdict::Confirmed), reachability_path: path.iter().map(|s| s.to_string()).collect(), ..Default::default() }),
            priority,
            triage: None, trigger: Default::default(),
            created_at: now(),
        }
    }

    fn closures(cs: &[VulnerabilityCandidate]) -> HashMap<Uuid, Closure> {
        cs.iter()
            .map(|c| {
                let mut functions: BTreeSet<String> = c.verification.as_ref().map(|v| v.reachability_path.iter().cloned().collect()).unwrap_or_default();
                functions.insert(c.function_name.clone());
                (c.id, Closure { functions, objects: BTreeSet::new() })
            })
            .collect()
    }

    #[test]
    fn intake_orders_confirmed_then_plausible() {
        let mut a = cand("a", CweFamily::Spatial, &[], 10);
        let b = cand("b", CweFamily::Spatial, &[], 90);
        let mut r = cand("r", CweFamily::Spatial, &[], 100);
        r.verification.as_mut().unwrap().verdict = Some(Verdict::Rejected);
        a.verification.as_mut().unwrap().verdict = Some(Verdict::Plausible);
        let out = intake(&[a.clone(), b.clone(), r], true);
        assert_eq!(out.iter().map(|c| c.function_name.as_str()).collect::<Vec<_>>(), vec!["b", "a"]);
        assert_eq!(intake(&[a.clone(), b.clone()], false).len(), 1);
        // A plausible point that reproduction can decide by an observed
        // state is taken even where plausible points are not, and first
        // among them: code settles it.
        let mut o = cand("o", CweFamily::Logic, &[], 5);
        o.verification.as_mut().unwrap().verdict = Some(Verdict::Plausible);
        o.verification.as_mut().unwrap().observable = "credential-at-unnamed-peer".into();
        assert_eq!(intake(&[a.clone(), b.clone(), o.clone()], false).iter().map(|c| c.function_name.as_str()).collect::<Vec<_>>(), vec!["b", "o"]);
        assert_eq!(intake(&[a.clone(), b.clone(), o], true).iter().map(|c| c.function_name.as_str()).collect::<Vec<_>>(), vec!["b", "o", "a"]);
        let mut promoted = cand("p", CweFamily::Spatial, &[], 200);
        promoted.sources = vec!["reproduction".into()];
        assert_eq!(intake_excluding(&[a.clone(), b.clone(), promoted], true, false, &[b.id]).len(), 1, "promoted and already-reproduced candidates are not re-entered");
        let mut misuse = cand("m", CweFamily::Temporal, &[], 300);
        misuse.verification.as_mut().unwrap().api_misuse_only = true;
        assert_eq!(intake(&[b.clone(), misuse.clone()], true).iter().map(|c| c.function_name.as_str()).collect::<Vec<_>>(), vec!["b"], "what only a misuse of the interface reaches is not reproduced");
        assert_eq!(intake_excluding(&[b.clone(), misuse.clone()], true, true, &[]).len(), 2, "unless the operator asks for it");
        misuse.verification.as_mut().unwrap().contract = vec![ngnomes_core::domain::ContractQuote { file: "doc/reference.html".into(), quote: "Parent parsers must outlive subparsers.".into() }];
        assert_eq!(intake(&[b.clone(), misuse], true).iter().map(|c| c.function_name.as_str()).collect::<Vec<_>>(), vec!["b"], "documented behaviour is not reproduced");
    }

    #[test]
    fn graph_confirms_merges_and_splits_the_rest() {
        // Three call sites of inflate-style defect all passing through `inflate`, one unrelated.
        let a = cand("inflateGetHeader", CweFamily::Spatial, &["uncompress", "inflate", "inflateGetHeader"], 90);
        let b = cand("inflateSync", CweFamily::Spatial, &["gzread", "inflate", "inflateSync"], 80);
        let c = cand("inflate", CweFamily::Spatial, &["uncompress", "inflate"], 85);
        let d = cand("deflateParams", CweFamily::Spatial, &["deflate", "deflateParams"], 70);
        let ordered = intake(&[a.clone(), b.clone(), c.clone(), d.clone()], true);
        let cl = closures(&ordered);
        let proposal = Proposal { clusters: vec![ProposedCluster { members: vec![a.id.to_string(), b.id.to_string(), c.id.to_string(), d.id.to_string(), "not-a-uuid".into()], rationale: "all one bug".into() }] };
        let out = confirm(&ordered, &cl, &proposal);
        assert_eq!(out.len(), 2, "{out:?}");
        let big = out.iter().find(|x| x.members.len() == 3).expect("merged cluster");
        assert_eq!(big.representative, c.id, "inflate is what the others pass through");
        assert_eq!(big.shared_callee.as_deref(), Some("inflate"));
        assert_eq!(big.rationale, "all one bug");
        let single = out.iter().find(|x| x.members.len() == 1).unwrap();
        assert_eq!(single.members, vec![d.id]);
        assert!(single.rationale.is_empty());
        // Order follows the best member (a, priority 90) first.
        assert_eq!(out[0].members[0], a.id);
    }

    #[test]
    fn left_out_candidates_become_singletons_and_fallback_groups_by_function() {
        let a = cand("f", CweFamily::Temporal, &[], 50);
        let b = cand("f", CweFamily::Temporal, &[], 40);
        let c = cand("g", CweFamily::Temporal, &[], 30);
        let ordered = intake(&[a.clone(), b.clone(), c.clone()], true);
        let out = confirm(&ordered, &closures(&ordered), &Proposal::default());
        assert_eq!(out.len(), 3);
        let fb = fallback_proposal(&ordered);
        assert_eq!(fb.clusters.len(), 2);
        let out = confirm(&ordered, &closures(&ordered), &fb);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].members, vec![a.id, b.id]);
        assert_eq!(out[0].shared_callee, None);
    }
}
