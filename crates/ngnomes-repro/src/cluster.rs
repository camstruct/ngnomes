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
    /// Candidates a stored record stands for: its own, and the members of
    /// the cluster it was made for.
    pub done: HashSet<Uuid>,
    /// The candidates with a record of their own that stands.
    pub standing: HashSet<Uuid>,
    /// What the intake takes in before `only_functions` narrows it: the
    /// candidates a stored cluster can be made under.
    pub eligible: HashSet<Uuid>,
    /// The intake, in reproduction order.
    pub ordered: Vec<VulnerabilityCandidate>,
    /// How many the intake held before `only_functions` narrowed it.
    pub upheld: usize,
    /// Stored clusters to make as they were stored, with their
    /// representative and members: one whose record is to be made again,
    /// or one no run reached. No two have one representative.
    pub stored: Vec<DefectCluster>,
    /// Stored clusters that concluded nothing, neither made nor going with
    /// one made: left as they are, one for each reproduction they would
    /// be. Their representatives are outside `only_functions`.
    pub left: Vec<DefectCluster>,
    /// The members of the clusters in `stored`.
    pub taken: HashSet<Uuid>,
    /// The intake's candidates that no cluster in `stored` holds: these
    /// alone are clustered.
    pub fresh: Vec<VulnerabilityCandidate>,
    /// Whether a refused record is made again (`retry_refused`).
    pub retry_refused: bool,
}

/// A cluster's members, its representative among them.
fn members(cl: &DefectCluster) -> impl Iterator<Item = Uuid> + '_ {
    cl.members.iter().copied().chain(std::iter::once(cl.representative))
}

/// Where a cluster comes in reproduction order: the place of its best
/// member in the intake (`at`, by id), `usize::MAX` when none is in it.
pub fn place(cl: &DefectCluster, at: &HashMap<Uuid, usize>) -> usize {
    members(cl).filter_map(|m| at.get(&m).copied()).min().unwrap_or(usize::MAX)
}

/// What a run makes of a stored record (`Plan::fate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fate {
    /// The record stands: it concluded something, it is a refusal the run
    /// is not asked to make again, or another record of its candidate
    /// stands.
    Stands,
    /// Made again in its own cluster, as stored.
    Again,
    /// Made again in another stored cluster with the same representative.
    Elsewhere,
    /// Clustered afresh, its own cluster not being stored: made again
    /// when it represents the cluster it is put in, else by a later resume.
    Fresh,
    /// Left as it is: its candidate is outside `only_functions`, and
    /// `Plan::left` counts its cluster where that one is stored.
    Left,
    /// Left as it is this run: a cluster made holds its candidate as a
    /// member, and its own cluster is not stored. That one's record does
    /// not stand for it, so the next resume clusters it afresh.
    Held,
    /// Not made again: the intake no longer takes its candidate in (it is
    /// rejected, a misuse the run leaves out, or no candidate any more).
    Dropped,
}

impl Fate {
    /// The run makes the record again: a new record of its candidate takes
    /// its place, within `max_clusters` (`Plan::reached`).
    pub fn made(self) -> bool {
        matches!(self, Fate::Again | Fate::Elsewhere | Fate::Fresh)
    }
}

impl Plan {
    /// What this run makes of a stored record: one that concluded nothing
    /// is made again, left as it is, or dropped with its candidate.
    pub fn fate(&self, record: &Reproducer) -> Fate {
        if !made_again(record, self.retry_refused) || self.standing.contains(&record.candidate) {
            Fate::Stands
        } else if self.stored.iter().any(|cl| Some(cl.id) == record.cluster && cl.representative == record.candidate) {
            Fate::Again
        } else if self.stored.iter().any(|cl| cl.representative == record.candidate) {
            Fate::Elsewhere
        } else if self.fresh.iter().any(|c| c.id == record.candidate) {
            Fate::Fresh
        } else if !self.eligible.contains(&record.candidate) {
            Fate::Dropped
        } else if self.left.iter().any(|cl| Some(cl.id) == record.cluster || cl.representative == record.candidate) || !self.taken.contains(&record.candidate) {
            Fate::Left
        } else {
            Fate::Held
        }
    }

    /// Whether the layer reaches a cluster in `stored` within
    /// `max_clusters`. It reproduces the clusters in the order of their
    /// best member in the intake (`place`), those made afresh among them,
    /// and takes the first `max_clusters`. How the fresh candidates are
    /// grouped is the model's, so the cluster's place is known within
    /// bounds: `Some(true)` it is reached however they are grouped,
    /// `Some(false)` it is not, `None` it depends on the grouping.
    pub fn reached(&self, cluster: Uuid, max_clusters: usize) -> Option<bool> {
        let at = self.at();
        let k = self.stored.iter().position(|cl| cl.id == cluster)?;
        let p = place(&self.stored[k], &at);
        // The sort is stable: of two stored clusters at one place, the one the plan lists first.
        let stored_before = self.stored.iter().enumerate().filter(|(j, cl)| (place(cl, &at), *j) < (p, k)).count();
        // Each fresh candidate before it opens a cluster before it, or joins one.
        let fresh_before = self.fresh.iter().filter(|c| at[&c.id] < p).count();
        within(stored_before + fresh_before.min(1), stored_before + fresh_before, max_clusters)
    }

    /// As `reached`, for the cluster a fresh candidate is clustered into:
    /// one of its own at its place, or one that an earlier fresh candidate
    /// leads.
    pub fn reached_fresh(&self, candidate: Uuid, max_clusters: usize) -> Option<bool> {
        let at = self.at();
        let p = self.fresh.iter().find(|c| c.id == candidate).map(|c| at[&c.id])?;
        let first = self.fresh.iter().map(|c| at[&c.id]).min()?;
        let stored_before = |q: usize| self.stored.iter().filter(|cl| place(cl, &at) < q).count();
        let fresh_before = self.fresh.iter().filter(|c| at[&c.id] < p).count();
        within(stored_before(first), stored_before(p) + fresh_before, max_clusters)
    }

    fn at(&self) -> HashMap<Uuid, usize> {
        self.ordered.iter().enumerate().map(|(i, c)| (c.id, i)).collect()
    }
}

/// A place known within `lower..=upper` against the first `max_clusters`.
fn within(lower: usize, upper: usize, max_clusters: usize) -> Option<bool> {
    let max = max_clusters.max(1);
    if upper < max {
        Some(true)
    } else if lower >= max {
        Some(false)
    } else {
        None
    }
}

/// What a run takes on, given the scan's candidates and what earlier runs
/// stored. A record that stands is done with its candidate and, made for
/// a cluster under that candidate, with the cluster's members: those its
/// cluster lists, the ones the report layer counts with it. A member
/// whose own record is to be made again (`made_again`) is not done: that
/// record would stay. The intake is what is left (`intake_excluding`),
/// narrowed to `only_functions`.
///
/// A stored cluster whose representative is not done concluded nothing:
/// its record is to be made again, or no run reached it. It is made as it
/// was stored, with its id, representative and members, when the intake
/// takes its representative in, wherever `only_functions` puts it, and a
/// member of it is in the intake: the run that stored it took it in that
/// way, and the new record takes the old one's place. Clustered afresh,
/// another member could stand for it, and the old record would stay. One
/// whose representative the intake leaves out for what it is (rejected,
/// a misuse the run leaves out, no candidate any more) is not made, and
/// its members in the intake are clustered.
///
/// Stored clusters overlap where an earlier version clustered afresh on
/// each resume, so they are taken in order: first those whose record is
/// to be made again, then the rest, each the one stored last first. A
/// representative is reproduced in one of them at most: a cluster whose
/// representative is reproduced in one taken before it goes with that
/// one, and the candidate's new record takes the place of each of its
/// records that concluded nothing. A cluster no record names also goes
/// with one that holds its representative as a member, whose record will
/// stand for the representative, and is not made when the clusters made
/// before it take every member of it in the intake. One whose record is
/// to be made again is made whenever a member of it is in the intake, so
/// that the record is replaced. A cluster made takes its own members; the
/// intake's other candidates, those a cluster that goes with one made
/// holds among them, are clustered afresh. A stored cluster that
/// concluded nothing and is neither made nor goes with one made is left
/// as it is, and counted once for each reproduction it would be: its
/// representative is outside `only_functions`.
pub fn plan(candidates: &[VulnerabilityCandidate], records: &[Reproducer], clusters: &[DefectCluster], cfg: &ReproductionConfig) -> Plan {
    let again = |r: &Reproducer| made_again(r, cfg.retry_refused);
    let by_id: HashMap<Uuid, &DefectCluster> = clusters.iter().map(|cl| (cl.id, cl)).collect();
    let standing: HashSet<Uuid> = records.iter().filter(|r| !again(r)).map(|r| r.candidate).collect();
    // Candidates whose own record is to be made again: a record of another stands for none of them.
    let redone: HashSet<Uuid> = records.iter().filter(|r| again(r) && !standing.contains(&r.candidate)).map(|r| r.candidate).collect();
    let mut done = standing.clone();
    for r in records.iter().filter(|r| !again(r)) {
        // A record of a promoted candidate names the cluster it was seen in, and stands for no member of it.
        if let Some(cl) = r.cluster.and_then(|id| by_id.get(&id)).filter(|cl| cl.representative == r.candidate) {
            done.extend(members(cl).filter(|m| !redone.contains(m)));
        }
    }
    let excluded: Vec<Uuid> = done.iter().copied().collect();
    let mut ordered = intake_excluding(candidates, cfg.include_plausible, cfg.include_misuse, &excluded);
    let eligible: HashSet<Uuid> = ordered.iter().map(|c| c.id).collect();
    let upheld = ordered.len();
    ordered.retain(|c| cfg.only_functions.is_empty() || cfg.only_functions.contains(&c.function_name));
    let wanted: HashSet<Uuid> = ordered.iter().map(|c| c.id).collect();
    // The clusters whose representative's record is to be made again.
    let redo: HashSet<(Uuid, Uuid)> = records.iter().filter(|r| again(r)).filter_map(|r| r.cluster.map(|cl| (r.candidate, cl))).collect();
    let to_redo = |cl: &DefectCluster| redo.contains(&(cl.representative, cl.id));
    // Those that can be made, in the order they are taken: those to make
    // again first, then the rest, each the one stored last first.
    let mut open: Vec<&DefectCluster> = clusters.iter().rev().filter(|cl| eligible.contains(&cl.representative)).collect();
    open.sort_by_key(|cl| !to_redo(cl));
    // The representatives reproduced, and the members of the clusters made.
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
        } else {
            rest.push(cl);
        }
    }
    // Whether a cluster not made goes with others: its representative is
    // reproduced in one of them, or, when no record names the cluster,
    // held in one as a member.
    let goes_with = |cl: &DefectCluster, reps: &HashSet<Uuid>, held: &HashSet<Uuid>| reps.contains(&cl.representative) || (!to_redo(cl) && held.contains(&cl.representative));
    // Left: counted once for each reproduction it would be, by the same
    // rule: one that would go with a cluster counted before it is not
    // counted again.
    let (mut counted_reps, mut counted) = (HashSet::new(), HashSet::new());
    let mut left = Vec::new();
    for cl in rest.into_iter().filter(|cl| !goes_with(cl, &reps, &taken)) {
        if !goes_with(cl, &counted_reps, &counted) {
            counted_reps.insert(cl.representative);
            counted.extend(members(cl));
            left.push(cl.clone());
        }
    }
    let fresh = ordered.iter().filter(|c| !taken.contains(&c.id)).cloned().collect();
    Plan { done, standing, eligible, ordered, upheld, stored, left, taken, fresh, retry_refused: cfg.retry_refused }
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
    /// taken first is made, and the other goes with it. The candidates of
    /// the intake it holds that the one made does not are clustered
    /// afresh: no record made names them. A cluster whose representative
    /// a cluster made holds as a member goes with that one in the same
    /// way.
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
        assert_eq!(p.fate(&cut), Fate::Again);
        assert!(p.left.is_empty() && p.taken == HashSet::from([a.id, b.id]), "{p:?}");
        assert_eq!(ids(&p.fresh), vec![c.id], "Y goes with X, and its other member is clustered afresh");
        // Neither reached: the one stored last is made.
        let p = plan(&candidates, &[], &[x.clone(), y.clone()], &ReproductionConfig::default());
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![y.id]);
        assert!(p.left.is_empty(), "{p:?}");
        assert_eq!(ids(&p.fresh), vec![b.id]);
        // {b} alone, stored last: its representative is a member of X,
        // which is made for a and holds b.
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

    fn record(c: &VulnerabilityCandidate, cl: &DefectCluster, how: &str) -> Reproducer {
        let mut r = Reproducer::new(c.id);
        r.cluster = Some(cl.id);
        match how {
            "refused" => r.refused = true,
            "cut" => r.interrupted = true,
            "matched" => {
                r.expected_matched = true;
                r.outcome = ngnomes_core::domain::ReproOutcome::SanitizerError;
            }
            _ => {}
        }
        r
    }

    /// A promoted candidate carries how the reproducer that raised it
    /// reached the defect (`promote`), and the intake still never takes it
    /// in, whatever it carries and whatever the run asks for: it has its
    /// record, which stands, and stands for no member of the cluster it
    /// was seen in.
    #[test]
    fn a_promoted_candidate_is_never_taken_in_whatever_it_carries() {
        let [r, m] = ["fr", "fm"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let mut promoted = cand("fp", CweFamily::Temporal, &[], 90);
        promoted.sources = vec!["reproduction".into()];
        let v = promoted.verification.as_mut().unwrap();
        (v.api_misuse_only, v.fault_only, v.configuration) = (true, true, "built with REC_SHARED=1".into());
        let cl = stored(&[&r, &m], &r);
        let seen = record(&promoted, &cl, "matched");
        let every = ReproductionConfig { include_misuse: true, include_plausible: true, ..Default::default() };
        let p = plan(&[r.clone(), m.clone(), promoted.clone()], std::slice::from_ref(&seen), std::slice::from_ref(&cl), &every);
        assert_eq!(ids(&p.ordered), vec![r.id, m.id], "{p:?}");
        assert_eq!(p.fate(&seen), Fate::Stands);
        assert_eq!(p.done, HashSet::from([promoted.id]), "it settles no member of the cluster it was seen in");
        assert_eq!(p.stored.iter().map(|x| x.id).collect::<Vec<_>>(), vec![cl.id], "the cluster is made under its representative");
    }

    /// A record that stands stands for the members of the cluster it was
    /// made for, and for no other cluster's: here e, a member of g's
    /// cluster, also represents a cluster with f that no run reached. f
    /// is not done, and since e's cluster cannot be made under e any
    /// more, f is clustered afresh.
    #[test]
    fn a_record_stands_for_the_members_of_its_own_cluster() {
        let [e, f, g] = ["fe", "ff", "fg"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let (ef, eg) = (stored(&[&e, &f], &e), stored(&[&e, &g], &g));
        let tried = record(&g, &eg, "not reproduced");
        let p = plan(&[e.clone(), f.clone(), g.clone()], &[tried], &[ef, eg], &ReproductionConfig::default());
        assert_eq!(p.done, HashSet::from([e.id, g.id]));
        assert!(p.stored.is_empty() && p.left.is_empty(), "{p:?}");
        assert_eq!(ids(&p.fresh), vec![f.id]);
    }

    /// A candidate whose own record is to be made again is done by no
    /// record of another: here a refused (and, apart, a cut short)
    /// representative is also a member of a cluster whose record stands.
    /// Settled through that one, its own cluster would never be made
    /// again or counted, while the summary and the index say a resume
    /// makes it again.
    #[test]
    fn a_record_to_make_again_is_made_though_another_cluster_holds_its_candidate() {
        let [a, b] = ["fa", "fb"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let (r, m) = (stored(&[&a], &a), stored(&[&b, &a], &b));
        let candidates = [a.clone(), b.clone()];
        let retry = ReproductionConfig { retry_refused: true, ..Default::default() };
        for (how, cfg) in [("refused", retry.clone()), ("cut", ReproductionConfig::default())] {
            let records = [record(&a, &r, how), record(&b, &m, "not reproduced")];
            let p = plan(&candidates, &records, &[r.clone(), m.clone()], &cfg);
            assert!(!p.done.contains(&a.id) && p.done.contains(&b.id), "{how}: {:?}", p.done);
            assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![r.id], "{how}");
            assert_eq!(p.fate(&records[0]), Fate::Again, "{how}");
        }
        // Not asked to make it again, the refusal stands.
        let records = [record(&a, &r, "refused"), record(&b, &m, "not reproduced")];
        let p = plan(&candidates, &records, &[r.clone(), m.clone()], &ReproductionConfig::default());
        assert!(p.done.contains(&a.id) && p.ordered.is_empty() && p.fate(&records[0]) == Fate::Stands);
        // Over resumes: narrowed to b's function, M is made for b and R is
        // left, counted; once M's record stands, a resume narrowed to a's
        // function, or to none, makes R again.
        let records = [record(&a, &r, "refused")];
        let only = |f: &str| ReproductionConfig { only_functions: vec![f.into()], ..retry.clone() };
        let p = plan(&candidates, &records, &[r.clone(), m.clone()], &only("fb"));
        assert_eq!((p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), p.left.iter().map(|cl| cl.id).collect::<Vec<_>>()), (vec![m.id], vec![r.id]));
        assert_eq!(p.fate(&records[0]), Fate::Left);
        let records = [record(&a, &r, "refused"), record(&b, &m, "matched")];
        for cfg in [only("fa"), retry.clone()] {
            let p = plan(&candidates, &records, &[r.clone(), m.clone()], &cfg);
            assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![r.id], "{cfg:?}");
        }
        // The shape a stored scan holds: x cut short in its own cluster;
        // y's record names a cluster without x, and an earlier version
        // also stored y with x, a cluster no record names.
        let [x, y] = ["fx", "fy"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let (own, yours, both) = (stored(&[&x], &x), stored(&[&y], &y), stored(&[&y, &x], &y));
        let records = [record(&x, &own, "cut"), record(&y, &yours, "not reproduced")];
        let p = plan(&[x.clone(), y.clone()], &records, &[own.clone(), yours, both], &ReproductionConfig::default());
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![own.id]);
    }

    /// A cluster that goes with one made takes nothing: the candidates of
    /// the intake it holds beyond the one made are clustered afresh, or no
    /// record would name them, and the report layer counts a member only
    /// with a cluster a reproduced record is filed under. On the next
    /// resume such a candidate, its fresh cluster not reached, is still to
    /// be made.
    #[test]
    fn the_candidates_a_cluster_made_does_not_hold_are_clustered_afresh() {
        let [a, b, c, m, z, y] = ["fa", "fb", "fc", "fm", "fz", "fy"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let (x1, x2) = (stored(&[&a, &b], &a), stored(&[&a, &c], &a));
        let p = plan(&[a.clone(), b.clone(), c.clone()], &[], &[x1.clone(), x2.clone()], &ReproductionConfig::default());
        assert_eq!((p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), ids(&p.fresh)), (vec![x2.id], vec![b.id]));
        // X2's record stands; b's fresh cluster was not reached.
        let fresh_b = stored(&[&b], &b);
        let p = plan(&[a.clone(), b.clone(), c.clone()], &[record(&a, &x2, "matched")], &[x1, x2, fresh_b.clone()], &ReproductionConfig::default());
        assert!(!p.done.contains(&b.id), "X1 names b, but no record was made for X1");
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![fresh_b.id]);
        // Z's representative is a member of M, made: Z goes with M, and y with neither.
        let (zz, mm) = (stored(&[&z, &y], &z), stored(&[&m, &z], &m));
        let p = plan(&[m.clone(), z.clone(), y.clone()], &[], &[zz, mm.clone()], &ReproductionConfig::default());
        assert_eq!((p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), ids(&p.fresh)), (vec![mm.id], vec![y.id]));
    }

    /// A stored cluster is made under its representative only when the
    /// intake takes that one in, `only_functions` aside: a representative
    /// left out as a misuse, rejected since, or plausible where plausible
    /// points are not taken would be reproduced and reported. Its members
    /// in the intake are clustered afresh, and a record of it to make
    /// again is dropped with its candidate.
    #[test]
    fn a_stored_cluster_is_made_only_under_a_representative_the_intake_takes_in() {
        let [a, b] = ["fa", "fb"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let ab = stored(&[&a, &b], &a);
        let set = |f: &dyn Fn(&mut VulnerabilityCandidate)| {
            let mut a = a.clone();
            f(&mut a);
            [a, b.clone()]
        };
        let misuse = set(&|c| c.verification.as_mut().unwrap().api_misuse_only = true);
        let rejected = set(&|c| c.verification.as_mut().unwrap().verdict = Some(Verdict::Rejected));
        let plausible = set(&|c| c.verification.as_mut().unwrap().verdict = Some(Verdict::Plausible));
        let no_plausible = ReproductionConfig { include_plausible: false, ..Default::default() };
        for (what, candidates, cfg) in [("misuse", &misuse, ReproductionConfig::default()), ("rejected", &rejected, ReproductionConfig::default()), ("plausible", &plausible, no_plausible)] {
            let p = plan(candidates, &[], std::slice::from_ref(&ab), &cfg);
            assert!(p.stored.is_empty() && p.left.is_empty(), "{what}: {p:?}");
            assert_eq!(ids(&p.fresh), vec![b.id], "{what}");
            let cut = record(&a, &ab, "cut");
            let p = plan(candidates, std::slice::from_ref(&cut), std::slice::from_ref(&ab), &cfg);
            assert!(p.stored.is_empty() && ids(&p.fresh) == vec![b.id] && p.fate(&cut) == Fate::Dropped, "{what}: {p:?}");
        }
        // Taken in, it is made, wherever only_functions puts it.
        let p = plan(&misuse, &[], std::slice::from_ref(&ab), &ReproductionConfig { include_misuse: true, only_functions: vec!["fb".into()], ..Default::default() });
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![ab.id]);
        // No candidate any more: the same.
        let ghost = stored(&[&a, &b], &cand("fz", CweFamily::Spatial, &[], 50));
        let gone = Reproducer { cluster: Some(ghost.id), interrupted: true, ..Reproducer::new(ghost.representative) };
        let p = plan(&[a.clone(), b.clone()], std::slice::from_ref(&gone), std::slice::from_ref(&ghost), &ReproductionConfig::default());
        assert!(p.stored.is_empty() && ids(&p.fresh) == vec![a.id, b.id] && p.fate(&gone) == Fate::Dropped, "{p:?}");
    }

    /// A stored cluster that concluded nothing and is not made, because
    /// the clusters made before it take what it holds of the intake, is
    /// left as it is and counted: its representative is outside
    /// `only_functions`, and the next resume would count it all the same.
    #[test]
    fn a_cluster_whose_intake_members_go_elsewhere_is_counted_as_left() {
        let [a, b] = ["fa", "fb"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let (c0, c1) = (stored(&[&a, &b], &b), stored(&[&a], &a));
        let only = ReproductionConfig { only_functions: vec!["fa".into()], ..Default::default() };
        let p = plan(&[a.clone(), b.clone()], &[], &[c0.clone(), c1.clone()], &only);
        assert_eq!((p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), p.left.iter().map(|cl| cl.id).collect::<Vec<_>>()), (vec![c1.id], vec![c0.id]));
        let p = plan(&[a.clone(), b.clone()], &[record(&a, &c1, "not reproduced")], &[c0.clone(), c1], &only);
        assert_eq!(p.left.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![c0.id]);
    }

    /// Left clusters are counted once for each reproduction they would
    /// be: of three no run reached, {x}, {x, y} under x and {y}, a resume
    /// that took them all in would make {x} and {y}, the second going
    /// with the first. {y} is not counted with {x, y}, which is not made.
    #[test]
    fn a_left_cluster_is_counted_once_for_each_reproduction_it_would_be() {
        let [x, y, a] = ["fx", "fy", "fa"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let (just_y, both, just_x) = (stored(&[&y], &y), stored(&[&x, &y], &x), stored(&[&x], &x));
        let clusters = [just_y.clone(), both, just_x.clone()];
        let p = plan(&[x.clone(), y.clone(), a.clone()], &[], &clusters, &ReproductionConfig { only_functions: vec!["fa".into()], ..Default::default() });
        assert_eq!(p.left.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![just_x.id, just_y.id]);
        let p = plan(&[x, y, a], &[], &clusters, &ReproductionConfig::default());
        assert_eq!(p.stored.iter().map(|cl| cl.id).collect::<Vec<_>>(), vec![just_x.id, just_y.id], "what the count stands for");
    }

    /// The layer takes the first `max_clusters` clusters in the order of
    /// their best member in the intake, those made afresh among them, so
    /// whether a cluster is reached is known within the groupings the
    /// fresh candidates can have.
    #[test]
    fn whether_a_cluster_is_reached_is_known_within_the_fresh_groupings() {
        let [a, b, c, d] = ["fa", "fb", "fc", "fd"].map(|n| cand(n, CweFamily::Spatial, &[], 50));
        let (sa, sc) = (stored(&[&a], &a), stored(&[&c], &c));
        let p = plan(&[a.clone(), b.clone(), c.clone(), d.clone()], &[], &[sc.clone(), sa.clone()], &ReproductionConfig::default());
        assert_eq!((ids(&p.ordered), ids(&p.fresh)), (vec![a.id, b.id, c.id, d.id], vec![b.id, d.id]));
        assert_eq!((p.reached(sa.id, 1), p.reached(sc.id, 1), p.reached_fresh(b.id, 1)), (Some(true), Some(false), Some(false)));
        assert_eq!((p.reached(sc.id, 3), p.reached_fresh(b.id, 3)), (Some(true), Some(true)));
        assert_eq!(p.reached_fresh(d.id, 3), None, "fourth alone, third grouped with b");
        assert_eq!(p.reached_fresh(d.id, 4), Some(true));
    }
}
