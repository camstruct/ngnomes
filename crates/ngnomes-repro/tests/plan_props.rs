//! Properties of the resume plan (`cluster::plan`) over generated stores
//! and over histories of resumes, with a fixed seed and a bounded size.
//!
//! The layer is simulated without a container: the clusters a run makes
//! are put in reproduction order (`cluster::place`), cut at
//! `max_clusters`, and given records of drawn outcomes, each of which takes
//! the place of its candidate's records that concluded nothing, as the
//! store does (`takes_the_place_of`). The resumes of an earlier version,
//! which clustered afresh what a stored cluster held, make the overlapping
//! stores the plan has to take as they are.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use ngnomes_core::config::ReproductionConfig;
use ngnomes_core::domain::{now, CodeLocation, ContractQuote, CweFamily, DefectCluster, ExpectedSignal, ReproOutcome, Reproducer, Severity, Verdict, Verification, VulnerabilityCandidate};
use ngnomes_repro::cluster::{self, made_again, Fate, Plan};
use ngnomes_store::takes_the_place_of;
use uuid::Uuid;

/// xorshift64*, so that a failure repeats.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn chance(&mut self, p: f64) -> bool {
        ((self.next() >> 11) as f64) / ((1u64 << 53) as f64) < p
    }
}

fn cand(name: &str) -> VulnerabilityCandidate {
    VulnerabilityCandidate {
        id: Uuid::new_v4(),
        title: format!("bug in {name}"),
        cwe: None,
        family: CweFamily::Spatial,
        severity: Severity::High,
        primary_location: CodeLocation { file: PathBuf::from("a.c"), line_start: 1, line_end: 2 },
        function: None,
        function_name: format!("f{name}"),
        landmarks: String::new(),
        description: String::new(),
        expected_signal: ExpectedSignal::Asan,
        trigger_scaffold: String::new(),
        trigger_conditions: vec![],
        supporting_units: vec![],
        score: 0.9,
        sources: vec![],
        subsystem: None,
        verification: Some(Verification { verdict: Some(Verdict::Confirmed), ..Default::default() }),
        priority: 50,
        triage: None,
        trigger: Default::default(),
        created_at: now(),
    }
}

/// What a candidate became after the run that clustered it: what the
/// intake takes in depends on it.
fn vary(rng: &mut Rng, c: &mut VulnerabilityCandidate, arbitrary: bool) {
    let v = c.verification.as_mut().unwrap();
    match rng.below(100) {
        0..=13 => v.verdict = Some(Verdict::Plausible),
        14..=17 => {
            v.verdict = Some(Verdict::Plausible);
            v.observable = "write-outside-object".into();
        }
        18..=24 => v.verdict = Some(Verdict::Rejected),
        25..=31 => v.api_misuse_only = true,
        32..=34 => {
            v.api_misuse_only = true;
            v.contract = vec![ContractQuote { file: "doc/api.md".into(), quote: "The caller keeps the parent alive.".into() }];
        }
        35..=36 if arbitrary => c.sources = vec!["reproduction".into()],
        37..=38 if arbitrary => c.verification = None,
        _ => {}
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    NotRepro,
    Repro,
    Cut,
    Refused,
}

impl St {
    fn standing(self) -> bool {
        matches!(self, St::NotRepro | St::Repro)
    }
}

fn record(c: Uuid, cl: Option<Uuid>, st: St) -> Reproducer {
    let mut r = Reproducer::new(c);
    r.cluster = cl;
    r.iterations = 2;
    match st {
        St::NotRepro => {}
        St::Repro => {
            r.expected_matched = true;
            r.outcome = ReproOutcome::SanitizerError;
        }
        St::Cut => r.interrupted = true,
        St::Refused => r.refused = true,
    }
    r
}

fn state(r: &Reproducer) -> St {
    if r.reproduced() {
        St::Repro
    } else if r.was_interrupted() {
        St::Cut
    } else if r.was_refused() {
        St::Refused
    } else {
        St::NotRepro
    }
}

fn members(cl: &DefectCluster) -> impl Iterator<Item = Uuid> + '_ {
    cl.members.iter().copied().chain(std::iter::once(cl.representative))
}

#[derive(Clone)]
struct World {
    cands: Vec<VulnerabilityCandidate>,
    clusters: Vec<DefectCluster>,
    records: Vec<Reproducer>,
    cfg: ReproductionConfig,
    names: HashMap<Uuid, String>,
}

impl World {
    fn new(n: usize) -> World {
        let cands: Vec<VulnerabilityCandidate> = ["a", "b", "c", "d", "e", "f", "g"][..n].iter().map(|n| cand(n)).collect();
        let names = cands.iter().map(|c| (c.id, c.function_name[1..].to_string())).collect();
        World { cands, clusters: vec![], records: vec![], cfg: ReproductionConfig::default(), names }
    }
    fn ghost(&mut self) -> Uuid {
        let id = Uuid::new_v4();
        self.names.insert(id, "z(ghost)".into());
        id
    }
    fn cluster(&mut self, members: &[Uuid], rep: Uuid) -> DefectCluster {
        let cl = DefectCluster { id: Uuid::new_v4(), members: members.to_vec(), representative: rep, rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() };
        self.names.insert(cl.id, format!("C{}", self.clusters.len()));
        self.clusters.push(cl.clone());
        cl
    }
    /// A record made for `cl`, in the place of its candidate's records that concluded nothing.
    fn reproduce(&mut self, cl: &DefectCluster, st: St) {
        let r = record(cl.representative, Some(cl.id), st);
        self.records.retain(|old| !takes_the_place_of(&r, old));
        self.records.push(r);
    }
    fn plan(&self) -> Plan {
        cluster::plan(&self.cands, &self.records, &self.clusters, &self.cfg)
    }
    fn n(&self, id: &Uuid) -> String {
        self.names.get(id).cloned().unwrap_or_else(|| id.to_string()[..4].to_string())
    }
    fn describe(&self) -> String {
        let mut s = String::new();
        let what = |c: &VulnerabilityCandidate| {
            let mut w = String::new();
            if let Some(v) = &c.verification {
                if v.verdict != Some(Verdict::Confirmed) {
                    w.push_str(&format!(" {:?}", v.verdict));
                }
                if v.api_misuse_only {
                    w.push_str(if v.contract.is_empty() { " misuse" } else { " documented" });
                }
                if !v.observable.is_empty() {
                    w.push_str(" observable");
                }
            } else {
                w.push_str(" unverified");
            }
            if !c.sources.is_empty() {
                w.push_str(" promoted");
            }
            w
        };
        s.push_str(&format!("candidates: {}\n", self.cands.iter().map(|c| format!("{}{}", self.n(&c.id), what(c))).collect::<Vec<_>>().join(", ")));
        for cl in &self.clusters {
            s.push_str(&format!("  {} = {{{}}} rep {}\n", self.n(&cl.id), cl.members.iter().map(|m| self.n(m)).collect::<Vec<_>>().join(", "), self.n(&cl.representative)));
        }
        for r in &self.records {
            s.push_str(&format!("  record({}, {}, {:?})\n", self.n(&r.candidate), r.cluster.map(|c| self.n(&c)).unwrap_or("-".into()), state(r)));
        }
        s.push_str(&format!(
            "  retry_refused={} only_functions={:?} include_plausible={} include_misuse={} max_clusters={}\n",
            self.cfg.retry_refused, self.cfg.only_functions, self.cfg.include_plausible, self.cfg.include_misuse, self.cfg.max_clusters
        ));
        s
    }
    fn show(&self, p: &Plan) -> String {
        let cls = |v: &[DefectCluster]| v.iter().map(|c| self.n(&c.id)).collect::<Vec<_>>().join(",");
        let cs = |v: &[VulnerabilityCandidate]| v.iter().map(|c| self.n(&c.id)).collect::<Vec<_>>().join(",");
        let set = |v: &HashSet<Uuid>| {
            let mut v: Vec<String> = v.iter().map(|i| self.n(i)).collect();
            v.sort();
            v.join(",")
        };
        format!("  plan: ordered=[{}] stored=[{}] left=[{}] fresh=[{}] taken=[{}] done=[{}]\n", cs(&p.ordered), cls(&p.stored), cls(&p.left), cs(&p.fresh), set(&p.taken), set(&p.done))
    }
}

/// How the fresh candidates are clustered: one cluster each, or one for
/// all under the first; drawn groups with drawn representatives in the
/// histories.
#[derive(Clone, Copy, Debug)]
enum Grouping {
    Singletons,
    One,
}

fn group_fresh(w: &mut World, fresh: &[VulnerabilityCandidate], grouping: Grouping) -> Vec<DefectCluster> {
    match grouping {
        Grouping::Singletons => fresh.iter().map(|c| w.cluster(&[c.id], c.id)).collect(),
        Grouping::One if fresh.is_empty() => vec![],
        Grouping::One => vec![w.cluster(&fresh.iter().map(|c| c.id).collect::<Vec<_>>(), fresh[0].id)],
    }
}

fn group_drawn(rng: &mut Rng, w: &mut World, fresh: &[VulnerabilityCandidate]) -> Vec<DefectCluster> {
    let mut groups: Vec<Vec<Uuid>> = Vec::new();
    for c in fresh {
        if !groups.is_empty() && rng.chance(0.35) {
            let i = rng.below(groups.len());
            groups[i].push(c.id);
        } else {
            groups.push(vec![c.id]);
        }
    }
    groups.into_iter().map(|g| w.cluster(&g, g[rng.below(g.len())])).collect()
}

/// What the layer reproduces of a plan, in order, cut at `max_clusters`.
fn reproduced(p: &Plan, mut made: Vec<DefectCluster>, max_clusters: usize) -> Vec<DefectCluster> {
    made.extend(p.stored.iter().cloned());
    let at: HashMap<Uuid, usize> = p.ordered.iter().enumerate().map(|(i, c)| (c.id, i)).collect();
    made.sort_by_key(|cl| cluster::place(cl, &at));
    made.truncate(max_clusters.max(1));
    made
}

/// The layer run on a plan: every cluster it reaches gets a record of `st`.
fn run(w: &World, p: &Plan, grouping: Grouping, max_clusters: usize, st: St) -> (World, Vec<DefectCluster>) {
    let mut next = w.clone();
    let fresh = group_fresh(&mut next, &p.fresh, grouping);
    let made = reproduced(p, fresh, max_clusters);
    for cl in &made {
        next.reproduce(cl, st);
    }
    (next, made)
}

/// The candidates the report layer counts as reproduced: the members of
/// the clusters a reproduced record of their representative names.
fn reported(w: &World) -> HashSet<Uuid> {
    w.clusters.iter().filter(|cl| w.records.iter().any(|r| r.cluster == Some(cl.id) && r.candidate == cl.representative && r.reproduced())).flat_map(members).collect()
}

/// The checks of one plan, and of the run the layer would make of it;
/// each violation as (kind, detail).
fn check(w: &World) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    let mut bad = |kind: &str, detail: String| v.push((kind.to_string(), detail));
    let p = w.plan();
    let known: HashSet<Uuid> = w.cands.iter().map(|c| c.id).collect();
    let wanted: HashSet<Uuid> = p.ordered.iter().map(|c| c.id).collect();
    let fresh: HashSet<Uuid> = p.fresh.iter().map(|c| c.id).collect();
    let reps: Vec<Uuid> = p.stored.iter().map(|cl| cl.representative).collect();
    let rep_set: HashSet<Uuid> = reps.iter().copied().collect();
    // What the intake takes in for what a candidate is, its records and only_functions aside.
    let takes: HashSet<Uuid> = cluster::intake_excluding(&w.cands, w.cfg.include_plausible, w.cfg.include_misuse, &[]).iter().map(|c| c.id).collect();
    let own_standing: HashSet<Uuid> = w.records.iter().filter(|r| !made_again(r, w.cfg.retry_refused)).map(|r| r.candidate).collect();
    if rep_set.len() != reps.len() {
        bad("rep-twice-in-run", "two stored clusters made share a representative".into());
    }
    let in_made: HashSet<Uuid> = p.stored.iter().flat_map(members).collect();
    if in_made != p.taken {
        bad("taken-is-not-what-is-made", String::new());
    }
    for cl in &p.stored {
        match w.clusters.iter().find(|s| s.id == cl.id) {
            Some(s) if s.members == cl.members && s.representative == cl.representative => {}
            _ => bad("id-changed", w.n(&cl.id)),
        }
        if !takes.contains(&cl.representative) || p.done.contains(&cl.representative) {
            bad("made-under-a-representative-the-intake-leaves-out", w.n(&cl.id));
        }
        if !members(cl).any(|m| wanted.contains(&m)) {
            bad("made-without-an-intake-member", w.n(&cl.id));
        }
    }
    for c in &p.fresh {
        if in_made.contains(&c.id) || rep_set.contains(&c.id) {
            bad("fresh-and-made-as-stored", w.n(&c.id));
        }
        if !wanted.contains(&c.id) {
            bad("fresh-outside-the-intake", w.n(&c.id));
        }
    }
    for c in &p.ordered {
        if in_made.contains(&c.id) == fresh.contains(&c.id) {
            bad("intake-not-placed-once", w.n(&c.id));
        }
    }
    let left_reps: HashSet<Uuid> = p.left.iter().map(|cl| cl.representative).collect();
    if left_reps.len() != p.left.len() {
        bad("left-counted-twice", String::new());
    }
    for cl in &p.left {
        if rep_set.contains(&cl.representative) || p.stored.iter().any(|s| s.id == cl.id) {
            bad("left-and-made", w.n(&cl.id));
        }
        // Left: its representative taken in, and outside only_functions.
        if !takes.contains(&cl.representative) || wanted.contains(&cl.representative) || w.cfg.only_functions.is_empty() {
            bad("left-whose-representative-is-not-narrowed-out", w.n(&cl.id));
        }
    }
    // Every stored cluster that concluded nothing and can be made is made,
    // goes with one made, or is counted.
    let to_redo = |cl: &DefectCluster| w.records.iter().any(|r| made_again(r, w.cfg.retry_refused) && r.candidate == cl.representative && r.cluster == Some(cl.id));
    let left_held: HashSet<Uuid> = p.left.iter().flat_map(members).collect();
    for cl in w.clusters.iter().filter(|cl| known.contains(&cl.representative) && !p.done.contains(&cl.representative) && takes.contains(&cl.representative)) {
        let made = p.stored.iter().any(|s| s.id == cl.id);
        let with = rep_set.contains(&cl.representative) || (!to_redo(cl) && p.taken.contains(&cl.representative));
        let counted = left_reps.contains(&cl.representative) || (!to_redo(cl) && left_held.contains(&cl.representative));
        if !made && !with && !counted {
            bad("open-cluster-neither-made-nor-counted", format!("{} (rep {})", w.n(&cl.id), w.n(&cl.representative)));
        }
    }
    for cl in w.clusters.iter().filter(|cl| !takes.contains(&cl.representative)) {
        if p.stored.iter().chain(&p.left).any(|s| s.id == cl.id) {
            bad("stale-cluster-made-or-counted", w.n(&cl.id));
        }
    }
    // Every record: what the plan says of it holds.
    for r in &w.records {
        let fate = p.fate(r);
        let what = format!("{:?} record({}, {}) {fate:?}", state(r), w.n(&r.candidate), r.cluster.map(|c| w.n(&c)).unwrap_or("-".into()));
        let own = r.cluster.and_then(|id| w.clusters.iter().find(|cl| cl.id == id)).filter(|cl| cl.representative == r.candidate);
        if !made_again(r, w.cfg.retry_refused) {
            if fate != Fate::Stands || !p.done.contains(&r.candidate) {
                bad("standing-record-not-done", what);
            }
            continue;
        }
        let ok = match fate {
            Fate::Stands => own_standing.contains(&r.candidate),
            Fate::Again => own.is_some_and(|cl| p.stored.iter().any(|s| s.id == cl.id)),
            Fate::Elsewhere => rep_set.contains(&r.candidate),
            Fate::Fresh => fresh.contains(&r.candidate),
            Fate::Dropped => !takes.contains(&r.candidate) && !own_standing.contains(&r.candidate),
            Fate::Left => own.map(|cl| p.left.iter().any(|l| l.id == cl.id || l.representative == cl.representative)).unwrap_or(!wanted.contains(&r.candidate)),
            Fate::Held => own.is_none() && p.taken.contains(&r.candidate),
        };
        if !ok {
            bad("fate-does-not-hold", what.clone());
        }
        // A record to make again is never settled by another's: it is made,
        // counted, or dropped with its candidate.
        if p.done.contains(&r.candidate) && !own_standing.contains(&r.candidate) {
            bad("record-to-make-again-settled-by-another", what.clone());
        }
        // Its candidate or a member of its own cluster in the intake: made this run.
        if let Some(cl) = own {
            if takes.contains(&r.candidate) && members(cl).any(|m| wanted.contains(&m)) && !fate.made() && !own_standing.contains(&r.candidate) {
                bad("record-to-make-again-with-intake-member-not-made", what);
            }
        }
    }
    // A full run of every cluster made: each candidate of the intake is
    // done after it, and named by the cluster of a record of its own
    // representative; no representative is made again.
    for grouping in [Grouping::Singletons, Grouping::One] {
        for st in [St::Repro, St::NotRepro] {
            let (next, made) = run(w, &p, grouping, usize::MAX, st);
            let q = next.plan();
            for c in &p.ordered {
                if !q.done.contains(&c.id) && !next.records.iter().any(|r| r.candidate == c.id && made_again(r, w.cfg.retry_refused)) {
                    bad(&format!("intake-not-settled-after-a-full-run[{grouping:?}]"), w.n(&c.id));
                }
            }
            if st == St::Repro {
                let named = reported(&next);
                for c in &p.ordered {
                    if q.done.contains(&c.id) && !named.contains(&c.id) {
                        bad(&format!("settled-but-named-by-no-cluster[{grouping:?}]"), w.n(&c.id));
                    }
                }
            }
            let made_reps: HashSet<Uuid> = made.iter().map(|cl| cl.representative).collect();
            for cl in &q.stored {
                if made_reps.contains(&cl.representative) {
                    bad(&format!("representative-made-again-next-run[{grouping:?}]"), w.n(&cl.representative));
                }
            }
        }
    }
    // What the plan says of each record against what the run does with
    // the cut at max_clusters: a record made again within it is replaced,
    // one beyond it or not made again stays.
    for grouping in [Grouping::Singletons, Grouping::One] {
        let (next, _) = run(w, &p, grouping, w.cfg.max_clusters, St::NotRepro);
        for r in w.records.iter().filter(|r| made_again(r, w.cfg.retry_refused)) {
            let fate = p.fate(r);
            let reached = match fate {
                Fate::Again => r.cluster.and_then(|id| p.reached(id, w.cfg.max_clusters)),
                Fate::Elsewhere => p.stored.iter().find(|cl| cl.representative == r.candidate).and_then(|cl| p.reached(cl.id, w.cfg.max_clusters)),
                Fate::Fresh => p.reached_fresh(r.candidate, w.cfg.max_clusters),
                _ => Some(false),
            };
            // A fresh candidate grouped under another is made as a member only.
            let as_rep = !matches!((fate, grouping), (Fate::Fresh, Grouping::One)) || p.fresh.first().map(|c| c.id) == Some(r.candidate);
            let replaced = !next.records.iter().any(|n| n.id == r.id);
            let what = format!("{:?} record({}, {}) {fate:?} reached {reached:?}", state(r), w.n(&r.candidate), r.cluster.map(|c| w.n(&c)).unwrap_or("-".into()));
            match reached {
                Some(true) if as_rep && !replaced => bad(&format!("said-made-but-kept[{grouping:?}]"), what),
                Some(false) if replaced => bad(&format!("said-kept-but-replaced[{grouping:?}]"), what),
                _ => {}
            }
        }
    }
    v
}

/// A store as resumes leave it: clusters stored again under one
/// representative or another, records of every kind. An arbitrary one
/// also has candidates gone from the scan, records that name no cluster
/// of their candidate, and candidates of every standing.
fn random_world(rng: &mut Rng, arbitrary: bool) -> World {
    let n = 2 + rng.below(4);
    let mut w = World::new(n);
    let ids: Vec<Uuid> = w.cands.iter().map(|c| c.id).collect();
    let ghost = if arbitrary && rng.chance(0.15) { Some(w.ghost()) } else { None };
    let mut has_record: HashSet<Uuid> = HashSet::new();
    for _ in 0..1 + rng.below(5) {
        let prev = w.clusters.len();
        let cl = if prev > 0 && rng.chance(0.3) {
            // Another generation of an earlier cluster.
            let src = w.clusters[rng.below(prev)].clone();
            let rep = if rng.chance(0.3) { src.members[rng.below(src.members.len())] } else { src.representative };
            w.cluster(&src.members, rep)
        } else {
            let mut pool = ids.clone();
            pool.extend(ghost);
            let size = 1 + rng.below(3.min(pool.len()));
            let mut ms: Vec<Uuid> = Vec::new();
            while ms.len() < size {
                let m = pool[rng.below(pool.len())];
                if !ms.contains(&m) {
                    ms.push(m);
                }
            }
            let rep = ms[rng.below(ms.len())];
            w.cluster(&ms, rep)
        };
        if !arbitrary && has_record.contains(&cl.representative) {
            continue;
        }
        let st = match rng.below(10) {
            0..=3 => None,
            4 => Some(St::NotRepro),
            5 => Some(St::Repro),
            6 | 7 => Some(St::Cut),
            _ => Some(St::Refused),
        };
        if let Some(st) = st {
            has_record.insert(cl.representative);
            let named = if arbitrary && rng.chance(0.1) { None } else { Some(cl.id) };
            w.records.push(record(cl.representative, named, st));
        }
        // A promoted candidate's record names the cluster it was seen in.
        if arbitrary && rng.chance(0.08) {
            let other = ids[rng.below(ids.len())];
            w.records.push(record(other, Some(cl.id), St::Repro));
        }
    }
    // A record whose cluster is not stored.
    if arbitrary && rng.chance(0.3) {
        let c = ids[rng.below(ids.len())];
        let st = [St::NotRepro, St::Repro, St::Cut, St::Refused][rng.below(4)];
        w.records.push(record(c, rng.chance(0.5).then(Uuid::new_v4), st));
    }
    for c in w.cands.iter_mut() {
        vary(rng, c, arbitrary);
    }
    w.cfg = random_cfg(rng, &w);
    w
}

fn random_cfg(rng: &mut Rng, w: &World) -> ReproductionConfig {
    let mut cfg = ReproductionConfig { retry_refused: rng.chance(0.55), ..Default::default() };
    if rng.chance(0.5) {
        cfg.only_functions = w.cands.iter().filter(|_| rng.chance(0.5)).map(|c| c.function_name.clone()).collect();
    }
    cfg.include_plausible = !rng.chance(0.2);
    cfg.include_misuse = rng.chance(0.2);
    if rng.chance(0.4) {
        cfg.max_clusters = 1 + rng.below(3);
    }
    cfg
}

/// Violations by kind: how many, and the smallest store that shows each.
#[derive(Default)]
struct Seen(BTreeMap<String, (usize, String, usize)>);
impl Seen {
    fn note(&mut self, kind: String, detail: String, size: usize) {
        let e = self.0.entry(kind).or_insert((0, String::new(), usize::MAX));
        e.0 += 1;
        if size < e.2 {
            e.2 = size;
            e.1 = detail;
        }
    }
    fn assert_none(&self) {
        let shown: Vec<String> = self.0.iter().map(|(kind, (count, example, _))| format!("=== {kind}: {count}\n{example}")).collect();
        assert!(shown.is_empty(), "{}", shown.join("\n"));
    }
}

/// The plan's properties on generated stores, realistic and arbitrary.
/// The stores reach every fate a record can have and every answer of
/// `Plan::reached`, so a property that holds is not one nothing tried.
#[test]
fn the_plan_holds_its_properties_on_generated_stores() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut seen = Seen::default();
    let mut shapes: BTreeMap<String, usize> = BTreeMap::new();
    for t in 0..4000 {
        let arbitrary = t % 2 == 1;
        let w = random_world(&mut rng, arbitrary);
        for (kind, detail) in check(&w) {
            let size = w.clusters.len() * 10 + w.cands.len() + w.records.len();
            seen.note(format!("{kind}{}", if arbitrary { " (arbitrary)" } else { "" }), format!("{detail}\n{}{}", w.describe(), w.show(&w.plan())), size);
        }
        let p = w.plan();
        for r in w.records.iter().filter(|r| made_again(r, w.cfg.retry_refused)) {
            *shapes.entry(format!("{:?}", p.fate(r))).or_default() += 1;
        }
        for cl in &p.stored {
            *shapes.entry(format!("reached {:?}", p.reached(cl.id, w.cfg.max_clusters))).or_default() += 1;
        }
        for c in &p.fresh {
            *shapes.entry(format!("fresh reached {:?}", p.reached_fresh(c.id, w.cfg.max_clusters))).or_default() += 1;
        }
        *shapes.entry("left".into()).or_default() += p.left.len();
    }
    seen.assert_none();
    let want = ["Stands", "Again", "Elsewhere", "Fresh", "Left", "Held", "Dropped", "reached Some(true)", "reached Some(false)", "reached None", "fresh reached Some(true)", "fresh reached Some(false)", "fresh reached None", "left"];
    let missing: Vec<&&str> = want.iter().filter(|k| shapes.get(**k).copied().unwrap_or(0) == 0).collect();
    assert!(missing.is_empty(), "never generated: {missing:?} ({shapes:?})");
}

/// 5905f4b's resume, which clustered afresh what no record to make again
/// held: what it made again, and what it clustered.
fn earlier_resume(w: &World) -> (Vec<DefectCluster>, Vec<VulnerabilityCandidate>) {
    let cfg = &w.cfg;
    let again = |r: &Reproducer| r.was_interrupted() || (cfg.retry_refused && r.was_refused());
    let mut done: Vec<Uuid> = w.records.iter().filter(|r| !again(r)).map(|r| r.candidate).collect();
    for cl in &w.clusters {
        if done.contains(&cl.representative) {
            let extra: Vec<Uuid> = cl.members.iter().copied().filter(|m| !done.contains(m)).collect();
            done.extend(extra);
        }
    }
    let mut ordered = cluster::intake_excluding(&w.cands, cfg.include_plausible, cfg.include_misuse, &done);
    ordered.retain(|c| cfg.only_functions.is_empty() || cfg.only_functions.contains(&c.function_name));
    let redo: Vec<DefectCluster> = w.clusters.iter().filter(|cl| ordered.iter().any(|c| c.id == cl.representative) && w.records.iter().any(|r| again(r) && r.candidate == cl.representative && r.cluster == Some(cl.id))).cloned().collect();
    let redone: HashSet<Uuid> = redo.iter().flat_map(|cl| cl.members.iter().copied()).collect();
    let fresh = ordered.iter().filter(|c| !redone.contains(&c.id)).cloned().collect();
    (redo, fresh)
}

fn outcome(rng: &mut Rng) -> St {
    match rng.below(10) {
        0..=3 => St::NotRepro,
        4 | 5 => St::Repro,
        6 | 7 => St::Cut,
        _ => St::Refused,
    }
}

/// Resumes in a row on one store: a few of an earlier version, which
/// leave overlapping clusters, then the plan's, with drawn narrowing,
/// outcomes, cuts and clusters a run does not reach. Every plan holds its
/// properties; a candidate a run concluded is not made again; a full
/// resume at the end leaves nothing to make.
#[test]
fn the_plan_holds_its_properties_over_histories_of_resumes() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut seen = Seen::default();
    for _ in 0..1200 {
        let n = 3 + rng.below(4);
        let mut w = World::new(n);
        let vary_at = rng.below(4);
        let rounds = 2 + rng.below(5);
        // Records of the plan's own runs that stood, per candidate.
        let mut stood: HashMap<Uuid, usize> = HashMap::new();
        for round in 0..rounds {
            if round == vary_at {
                let mut cands = std::mem::take(&mut w.cands);
                for c in cands.iter_mut() {
                    vary(&mut rng, c, false);
                }
                w.cands = cands;
            }
            w.cfg = random_cfg(&mut rng, &w);
            let reach = if rng.chance(0.5) { 1.0 } else { 0.6 };
            if round < rounds / 2 && rng.chance(0.7) {
                let (redo, fresh) = earlier_resume(&w);
                let mut made = group_drawn(&mut rng, &mut w, &fresh);
                made.extend(redo);
                for cl in &made {
                    if rng.chance(reach) {
                        let st = outcome(&mut rng);
                        w.reproduce(cl, st);
                    }
                }
                continue;
            }
            let size = w.clusters.len() * 10 + w.cands.len() + w.records.len();
            for (kind, detail) in check(&w) {
                seen.note(kind, format!("{detail}\n{}{}", w.describe(), w.show(&w.plan())), size);
            }
            let before = w.clone();
            let p = w.plan();
            let fresh = group_drawn(&mut rng, &mut w, &p.fresh);
            let all = fresh.len() + p.stored.len();
            let made = reproduced(&p, fresh, w.cfg.max_clusters);
            // Every cluster made reached, and every record it got stands.
            let mut full = made.len() == all;
            let mut concluded: Vec<DefectCluster> = Vec::new();
            for cl in &made {
                if !rng.chance(reach) {
                    full = false;
                    continue;
                }
                let st = outcome(&mut rng);
                w.reproduce(cl, st);
                if st.standing() {
                    *stood.entry(cl.representative).or_default() += 1;
                    concluded.push(cl.clone());
                } else {
                    full = false;
                }
            }
            // What a run concluded is not made again, nor clustered afresh.
            let q = w.plan();
            for cl in &concluded {
                if q.stored.iter().any(|s| s.representative == cl.representative) || q.fresh.iter().any(|c| c.id == cl.representative) {
                    seen.note("concluded-representative-made-again".into(), format!("{}\n{}{}", w.n(&cl.representative), before.describe(), before.show(&p)), size);
                }
            }
            // After a full run, the intake is done, but for a candidate
            // whose own record it did not replace (made as a member only).
            if full {
                for c in &p.ordered {
                    if !q.done.contains(&c.id) && !w.records.iter().any(|r| r.candidate == c.id && made_again(r, w.cfg.retry_refused)) {
                        seen.note("intake-not-settled-after-a-full-round".into(), format!("{}\n{}{}", w.n(&c.id), before.describe(), before.show(&p)), size);
                    }
                }
            }
        }
        for (c, k) in &stood {
            if *k > 1 {
                seen.note("reproduced-twice".into(), format!("{}\n{}", w.n(c), w.describe()), 0);
            }
        }
        // Full resumes, everything reached and concluded: nothing is left to make.
        w.cfg = ReproductionConfig { retry_refused: true, max_clusters: usize::MAX, ..Default::default() };
        for _ in 0..3 {
            let p = w.plan();
            let fresh = group_drawn(&mut rng, &mut w, &p.fresh);
            for cl in reproduced(&p, fresh, usize::MAX) {
                w.reproduce(&cl, St::NotRepro);
            }
        }
        let q = w.plan();
        if !q.ordered.is_empty() || !q.stored.is_empty() || !q.left.is_empty() {
            seen.note("no-convergence".into(), format!("{}{}", w.describe(), w.show(&q)), w.clusters.len());
        }
    }
    seen.assert_none();
}
