//! Root-cause clustering at Layer 4 intake.
//!
//! The model proposes groups of candidates that look like one defect seen
//! from several call sites; code confirms every merge against the static
//! graph (a shared function on their paths/callee closures, the same
//! function, or a shared mutated object) and splits what it cannot
//! confirm. One reproduction per cluster; members inherit the result.
//! On a resume, what an earlier run clustered is made as it was stored
//! (`plan`), and only the rest is clustered.

use std::collections::{BTreeSet, HashMap, HashSet};

use ngnomes_core::config::ReproductionConfig;
use ngnomes_core::domain::{now, DefectCluster, Reproducer, TouchKind, Verdict, VulnerabilityCandidate};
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

/// Whether a stored record is to be made again: the model cut the attempt
/// short, or the provider's safeguards refused it and the operator asks
/// for it (`retry_refused`). Neither concluded anything about the
/// candidate; a refused attempt made again without new access would most
/// likely be refused again, so it stands unless asked.
pub fn made_again(record: &Reproducer, retry_refused: bool) -> bool {
    record.was_interrupted() || (retry_refused && record.was_refused())
}

/// What a run of the layer takes on, given what earlier runs stored.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Candidates a stored record stands for: their own, or that of a
    /// stored cluster they are members of.
    pub done: HashSet<Uuid>,
    /// The intake, in reproduction order.
    pub ordered: Vec<VulnerabilityCandidate>,
    /// How many the intake held before `only_functions` narrowed it.
    pub upheld: usize,
    /// Stored clusters to make as they were stored, with their
    /// representative and members: one whose record is to be made again,
    /// or one no run reached. No two have one representative.
    pub stored: Vec<DefectCluster>,
    /// Stored clusters not concluded, none of whose members is in the
    /// intake and that go with no cluster made: left as they are, one for
    /// each reproduction they would be.
    pub left: Vec<DefectCluster>,
    /// What the clusters in `stored` take: their members, and those of a
    /// stored cluster that goes with them (`plan`).
    pub taken: HashSet<Uuid>,
    /// The intake's candidates that no stored cluster holds: these alone
    /// are clustered.
    pub fresh: Vec<VulnerabilityCandidate>,
}

/// A cluster's members, its representative among them.
fn members(cl: &DefectCluster) -> impl Iterator<Item = Uuid> + '_ {
    cl.members.iter().copied().chain(std::iter::once(cl.representative))
}

/// What a run takes on, given the scan's candidates and what earlier runs
/// stored. A candidate whose record stands is done, and so is every
/// member of a stored cluster whose representative is done, as long as
/// that adds any: the cluster's record stands for them. The intake is
/// what is left (`intake_excluding`), narrowed to `only_functions`.
///
/// A stored cluster whose representative is not done concluded nothing:
/// its record is to be made again (`made_again`), or no run reached it.
/// It is made as it was stored, with its representative and members,
/// when any of its members is in the intake, whether or not its
/// representative is: the run that stored it took it in that way, and the
/// new record takes the old one's place. Clustered afresh, another member
/// could stand for it, and the old record would stay. A stored cluster
/// none of whose members is in the intake is left as it is.
///
/// Stored clusters overlap where an earlier version clustered afresh on
/// each resume, so they are taken in order: first those whose record is
/// to be made again, then the rest, each the one stored last first. A
/// representative is reproduced in one of them at most: a cluster whose
/// representative is reproduced in one taken before it goes with that
/// one, its members taken with it, and the candidate's new record takes
/// the place of each of its records that concluded nothing. A cluster no
/// record names also goes with one that holds its representative as a
/// member, as a standing record of that one would settle it, and is not
/// made when it would add nothing of the intake. One whose record is to
/// be made again is made whenever a member of it is in the intake, so
/// that the record is replaced. Only the intake's candidates that no
/// stored cluster holds are clustered.
pub fn plan(candidates: &[VulnerabilityCandidate], records: &[Reproducer], clusters: &[DefectCluster], cfg: &ReproductionConfig) -> Plan {
    let again = |r: &Reproducer| made_again(r, cfg.retry_refused);
    let mut done: HashSet<Uuid> = records.iter().filter(|r| !again(r)).map(|r| r.candidate).collect();
    loop {
        let before = done.len();
        for cl in clusters {
            if done.contains(&cl.representative) {
                done.extend(cl.members.iter().copied());
            }
        }
        if done.len() == before {
            break;
        }
    }
    let excluded: Vec<Uuid> = done.iter().copied().collect();
    let mut ordered = intake_excluding(candidates, cfg.include_plausible, cfg.include_misuse, &excluded);
    let upheld = ordered.len();
    ordered.retain(|c| cfg.only_functions.is_empty() || cfg.only_functions.contains(&c.function_name));
    let wanted: HashSet<Uuid> = ordered.iter().map(|c| c.id).collect();
    let known: HashSet<Uuid> = candidates.iter().map(|c| c.id).collect();
    // The clusters whose representative's record is to be made again.
    let redo: HashSet<(Uuid, Uuid)> = records.iter().filter(|r| again(r)).filter_map(|r| r.cluster.map(|cl| (r.candidate, cl))).collect();
    let to_redo = |cl: &DefectCluster| redo.contains(&(cl.representative, cl.id));
    // Not concluded, in the order they are taken: those to make again
    // first, then the rest, each the one stored last first.
    let mut open: Vec<&DefectCluster> = clusters.iter().rev().filter(|cl| known.contains(&cl.representative) && !done.contains(&cl.representative)).collect();
    open.sort_by_key(|cl| !to_redo(cl));
    // Whether a cluster not made goes with others: its representative is
    // reproduced in one of them, or, when no record names the cluster,
    // held in one as a member.
    let goes_with = |cl: &DefectCluster, reps: &HashSet<Uuid>, held: &HashSet<Uuid>| reps.contains(&cl.representative) || (!to_redo(cl) && held.contains(&cl.representative));
    // The representatives reproduced, and what the clusters made take.
    let mut reps: HashSet<Uuid> = HashSet::new();
    let mut taken: HashSet<Uuid> = HashSet::new();
    let mut stored = Vec::new();
    let mut rest: Vec<&DefectCluster> = Vec::new();
    for cl in open {
        let made = !reps.contains(&cl.representative)
            && if to_redo(cl) {
                members(cl).any(|m| wanted.contains(&m))
            } else {
                !taken.contains(&cl.representative) && members(cl).any(|m| wanted.contains(&m) && !taken.contains(&m))
            };
        if made {
            reps.insert(cl.representative);
            taken.extend(members(cl));
            stored.push(cl.clone());
        } else if goes_with(cl, &reps, &taken) {
            taken.extend(members(cl));
        } else {
            rest.push(cl);
        }
    }
    // One set aside may go with a cluster made after it, and its members
    // with it, until nothing changes.
    loop {
        let before = rest.len();
        rest.retain(|cl| {
            let with = goes_with(cl, &reps, &taken);
            if with {
                taken.extend(members(cl));
            }
            !with
        });
        if rest.len() == before {
            break;
        }
    }
    // Left: none of its members in the intake, counted once for each
    // reproduction it would be, by the same rule: one that would go with
    // a cluster counted before it is not counted again. One no record
    // names whose members in the intake other clusters take would add
    // nothing, and is not counted.
    let (mut counted_reps, mut counted) = (HashSet::new(), HashSet::new());
    let mut left = Vec::new();
    for cl in rest {
        if members(cl).any(|m| wanted.contains(&m)) {
            continue;
        }
        if !goes_with(cl, &counted_reps, &counted) {
            counted_reps.insert(cl.representative);
            left.push(cl.clone());
        }
        counted.extend(members(cl));
    }
    let fresh = ordered.iter().filter(|c| !taken.contains(&c.id)).cloned().collect();
    Plan { done, ordered, upheld, stored, left, taken, fresh }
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
        let mut frontier = vec![f.id];
        for _ in 0..2 {
            let mut next = vec![];
            for id in frontier {
                for &callee in graph.callees.get(&id).into_iter().flatten() {
                    if let Some(g) = graph.get(callee) {
                        if functions.insert(g.name.clone()) {
                            next.push(callee);
                        }
                    }
                }
            }
            frontier = next;
        }
        for t in &f.touches {
            if matches!(t.kind, TouchKind::Write | TouchKind::Free | TouchKind::Alloc) {
                objects.insert(t.type_name.clone());
            }
        }
    }
    Closure { functions, objects }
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

    fn stored(members: &[&VulnerabilityCandidate], representative: &VulnerabilityCandidate) -> DefectCluster {
        DefectCluster { id: Uuid::new_v4(), members: members.iter().map(|c| c.id).collect(), representative: representative.id, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() }
    }

    fn ids<'a>(of: impl IntoIterator<Item = &'a VulnerabilityCandidate>) -> Vec<Uuid> {
        of.into_iter().map(|c| c.id).collect()
    }

    /// On a resume, a stored cluster that concluded nothing is made as it
    /// was stored when any of its members is in the intake, whether or not
    /// its representative is: here the operator narrowed the intake to
    /// another member's function. One none of whose members is in the
    /// intake is left as it is. A candidate is made in one stored cluster
    /// at most, the one stored last of those an earlier version stored
    /// twice, and only what no stored cluster holds is clustered.
    #[test]
    fn a_resume_makes_what_was_stored_as_stored_and_clusters_only_the_rest() {
        let [a, b, c, d, e] = ["fa", "fb", "fc", "fd", "fe"].map(|f| cand(f, CweFamily::Spatial, &[], 50));
        // {a, b}: the provider refused a, its representative.
        let ab = stored(&[&a, &b], &a);
        let mut refused = Reproducer::new(a.id);
        refused.cluster = Some(ab.id);
        refused.refused = true;
        // {c}: never reached, and stored again by a resume that clustered it afresh.
        let (c_first, c_again) = (stored(&[&c], &c), stored(&[&c], &c));
        // {d}: never reached, and outside the intake, twice.
        let (d_first, d_again) = (stored(&[&d], &d), stored(&[&d], &d));
        let clusters = [ab.clone(), c_first, c_again.clone(), d_first, d_again.clone()];
        let candidates = [a.clone(), b.clone(), c.clone(), d.clone(), e.clone()];
        let mut cfg = ReproductionConfig { retry_refused: true, only_functions: vec!["fb".into(), "fc".into(), "fe".into()], ..Default::default() };
        let p = plan(&candidates, std::slice::from_ref(&refused), &clusters, &cfg);
        assert_eq!(ids(&p.ordered), vec![b.id, c.id, e.id]);
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![ab.id, c_again.id], "the refused cluster first, as stored, with its representative");
        assert_eq!(p.left.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![d_again.id], "a cluster stored twice is left once");
        assert_eq!(ids(&p.fresh), vec![e.id]);
        // Not asked to make it again, the refused record stands for its cluster.
        cfg.retry_refused = false;
        let p = plan(&candidates, std::slice::from_ref(&refused), &clusters, &cfg);
        assert!(p.done.contains(&a.id) && p.done.contains(&b.id));
        assert_eq!(ids(&p.ordered), vec![c.id, e.id]);
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![c_again.id]);
        // A cluster whose representative is no candidate of the scan cannot be made as stored: its members are clustered.
        let ghost = cand("fz", CweFamily::Spatial, &[], 50);
        let p = plan(std::slice::from_ref(&e), &[], &[stored(&[&ghost, &e], &ghost)], &ReproductionConfig::default());
        assert!(p.stored.is_empty() && p.left.is_empty());
        assert_eq!(ids(&p.fresh), vec![e.id]);
    }

    fn reps(p: &Plan) -> Vec<Uuid> {
        p.stored.iter().map(|cl| cl.representative).collect()
    }

    /// A representative is reproduced in one stored cluster at most. An
    /// earlier version clustered a representative again with another
    /// candidate on a resume, so two stored clusters name it: the one
    /// taken first is made, and the other goes with it, its members
    /// taken with it and none clustered afresh, as a standing record of
    /// the one made would settle them. The same holds for a cluster whose
    /// representative a cluster made holds as a member.
    #[test]
    fn a_representative_is_reproduced_in_one_stored_cluster_at_most() {
        let [a, b, c] = ["fa", "fb", "fc"].map(|f| cand(f, CweFamily::Spatial, &[], 50));
        let candidates = [a.clone(), b.clone(), c.clone()];
        let (x, y) = (stored(&[&a, &b], &a), stored(&[&a, &c], &a));
        // X's record was cut short; Y, stored after it, no run reached.
        let mut cut = Reproducer::new(a.id);
        cut.cluster = Some(x.id);
        cut.interrupted = true;
        let p = plan(&candidates, std::slice::from_ref(&cut), &[x.clone(), y.clone()], &ReproductionConfig::default());
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![x.id], "the record's own cluster, in its place");
        assert!(p.fresh.is_empty() && p.left.is_empty() && [a.id, b.id, c.id].iter().all(|id| p.taken.contains(id)), "{p:?}");
        // Neither reached: the one stored last is made.
        let p = plan(&candidates, &[], &[x.clone(), y.clone()], &ReproductionConfig::default());
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![y.id]);
        assert!(p.fresh.is_empty() && p.left.is_empty(), "{p:?}");
        // {b} alone, stored last: its representative is a member of X,
        // which is made for a and settles b with it.
        let lone = stored(&[&b], &b);
        let p = plan(&candidates, std::slice::from_ref(&cut), &[x.clone(), lone], &ReproductionConfig::default());
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![x.id]);
        assert_eq!(ids(&p.fresh), vec![c.id], "c is in no stored cluster");
        // Different representatives that share a member are each made once.
        let z = stored(&[&b, &c], &c);
        let p = plan(&candidates, &[], &[x, z], &ReproductionConfig::default());
        assert_eq!(reps(&p), vec![c.id, a.id]);
    }

    /// A cluster whose record is to be made again is made in that
    /// record's place whenever a member of it is in the intake, unless its
    /// representative is reproduced in another cluster, whose record then
    /// takes the place of its own. Here two refused clusters over one
    /// pair, each with its own representative, are both made, so neither
    /// refusal is kept beside a record that stands for its candidate. One
    /// none of whose members is in the intake is left as it is, and
    /// counted, though a cluster made holds its representative.
    #[test]
    fn a_cluster_to_make_again_is_made_in_its_records_place_when_a_member_is_in_the_intake() {
        let [a, b, d, e] = ["fa", "fb", "fd", "fe"].map(|f| cand(f, CweFamily::Spatial, &[], 50));
        let refused = |c: &VulnerabilityCandidate, cl: &DefectCluster| {
            let mut r = Reproducer::new(c.id);
            r.cluster = Some(cl.id);
            r.refused = true;
            r
        };
        let retry = ReproductionConfig { retry_refused: true, ..Default::default() };
        let (x, y) = (stored(&[&a, &b], &a), stored(&[&a, &b], &b));
        let records = [refused(&a, &x), refused(&b, &y)];
        let p = plan(&[a.clone(), b.clone()], &records, &[x.clone(), y.clone()], &retry);
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![y.id, x.id]);
        assert!(p.fresh.is_empty() && p.left.is_empty());
        // R = {d}, refused, d outside the intake; M = {a, d}, no run
        // reached it, a in the intake. M is made; R is left as it is, and
        // counted once though stored twice.
        let (r, r2, m) = (stored(&[&d], &d), stored(&[&d], &d), stored(&[&a, &d], &a));
        let only = ReproductionConfig { only_functions: vec!["fa".into()], ..retry.clone() };
        let candidates = [a.clone(), d.clone(), e.clone()];
        let both = [refused(&d, &r), refused(&d, &r2)];
        let p = plan(&candidates, &both, &[r.clone(), r2.clone(), m.clone()], &only);
        assert_eq!(ids(&p.ordered), vec![a.id]);
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![m.id]);
        assert_eq!(p.left.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![r2.id]);
        // N = {d, e}, no run reached it, e in the intake: N is made with
        // d, its representative, and both of R's records go with it,
        // since d's new record takes their place.
        let n = stored(&[&d, &e], &d);
        let only = ReproductionConfig { only_functions: vec!["fe".into()], ..retry.clone() };
        let p = plan(&candidates, &both, &[r.clone(), r2.clone(), n.clone()], &only);
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![n.id]);
        assert!(p.left.is_empty() && p.fresh.is_empty(), "{p:?}");
    }

    /// Stored clusters overlap where an earlier version clustered afresh
    /// on a resume. A representative that is a member of a cluster whose
    /// record stands is done, and the members of its own cluster with it,
    /// in whatever order the clusters were stored.
    #[test]
    fn a_record_stands_for_the_members_of_every_cluster_it_settles() {
        let [e, f, g] = ["fe", "ff", "fg"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let (ef, eg) = (stored(&[&e, &f], &e), stored(&[&e, &g], &g));
        let mut tried = Reproducer::new(g.id);
        tried.cluster = Some(eg.id);
        let p = plan(&[e.clone(), f.clone(), g.clone()], &[tried], &[ef, eg], &ReproductionConfig::default());
        assert!([e.id, f.id, g.id].iter().all(|id| p.done.contains(id)), "{:?}", p.done);
        assert!(p.ordered.is_empty() && p.stored.is_empty() && p.left.is_empty() && p.fresh.is_empty());
    }
}
