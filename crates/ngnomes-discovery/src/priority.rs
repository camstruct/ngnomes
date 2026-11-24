//! What a point is worth looking at: the order of the verifier's queue
//! and of Layer 4's intake.
//!
//! A point is ranked by how likely it is to be real times what it would
//! be worth if it is: its stake, which is who decides the trigger and
//! what a defect of its class does. On the stored scans of three
//! libraries, between a tenth and three tenths of the points a verifier
//! found real could be triggered by input alone, and the classes that
//! confirm most readily (a leak on an error path, a return value nobody
//! checks, a NULL an application would have to pass) are the ones a
//! maintainer answers with "not a vulnerability".
//!
//! Before a verdict the stake is a forecast, and it is applied as one.
//! Measured on curl, the triage pass's word on the trigger agreed with
//! the verifier's in half the cases where it said `input` and was wrong
//! in a tenth where it said `caller`; and a class that matters more
//! confirms less often, which the likelihood does not know. Applied at
//! full strength the forecast put the queue's first third 27% short of
//! the real defects that likelihood alone reaches. Drawn in (the
//! trigger halfway to one nobody has spoken about, the class to its
//! square root) it reaches the defects that input triggers as early as
//! likelihood does and the ones of a serious class about twice as
//! early, for a fifth fewer of the rest. After a verdict the trigger is
//! the verifier's finding and the stake is applied whole.

use ngnomes_core::domain::{Impact, RiskLevel, Severity, Trigger, Verdict, VulnerabilityCandidate};

use crate::graph::Graph;

/// How much of a point's worth survives who decides its trigger, 0 to
/// 1, once the verifier has said who does.
pub fn trigger_factor(t: Trigger) -> f64 {
    match t {
        Trigger::Input => 1.0,
        Trigger::Unknown => 0.7,
        Trigger::Caller => 0.4,
        Trigger::Fault => 0.3,
    }
}

/// The same for a trigger that was only forecast (by the pass that
/// raised the point, or by triage): halfway between the factor of a
/// finding and that of a trigger nobody has spoken about. A forecast
/// of `input` was right half the time, so it counts for less than a
/// finding; `caller` and `fault` hid input a tenth of the time or
/// less, and still count for more than a finding, because a point is
/// not written off on a forecast.
pub fn forecast_factor(t: Trigger) -> f64 {
    (trigger_factor(t) + trigger_factor(Trigger::Unknown)) / 2.0
}

/// How much a defect of this class weighs, 0 to 1.
pub fn impact_factor(i: Impact) -> f64 {
    match i {
        Impact::Memory | Impact::Boundary => 1.0,
        Impact::Read => 0.8,
        Impact::Stop => 0.55,
        Impact::Hygiene => 0.25,
    }
}

/// What a point is worth if it is real, 0 to 1: a write outside a
/// buffer that a file's contents reach is 1, a leak that needs the
/// application to misuse the interface is a twentieth of that. This is
/// the stake by the best word there is on the trigger; `value` uses it
/// for points the verifier has judged.
pub fn stake(p: &VulnerabilityCandidate) -> f64 {
    let misuse = if p.misuse_only() { 0.5 } else { 1.0 };
    // The project's own policy says it is no vulnerability: still a
    // bug worth fixing, behind the ones that are.
    let policy = if p.out_of_policy() { 0.5 } else { 1.0 };
    trigger_factor(p.decided_by()) * impact_factor(p.impact()) * misuse * policy
}

/// The stake of a point no verifier has judged, as it enters the
/// queue's order: the forecast trigger and the class, both drawn in.
pub fn forecast(p: &VulnerabilityCandidate) -> f64 {
    forecast_factor(p.decided_by()) * impact_factor(p.impact()).sqrt()
}

/// Has a verifier said who decides the trigger?
fn judged(p: &VulnerabilityCandidate) -> bool {
    p.verification.as_ref().map(|v| v.trigger() != Trigger::Unknown).unwrap_or(false)
}

pub fn assign(points: &mut [VulnerabilityCandidate], graph: &Graph) {
    for p in points.iter_mut() {
        // The triage pass's estimate where there is one; a point it
        // refuted waits behind everything it did not.
        let base = (p.rank_score().clamp(0.0, 1.0) * 100.0).max(1.0) * if p.refuted() && p.verification.is_none() { 0.1 } else { 1.0 };
        // The verifier's own word on severity, damped: the stake
        // carries the class. A generator's severity is as uncalibrated
        // as its score and is left out.
        let sev = match (judged(p), p.severity) {
            (false, _) => 1.0,
            (true, Severity::Critical) => 1.3,
            (true, Severity::High) => 1.2,
            (true, Severity::Medium) => 1.0,
            (true, Severity::Low) => 0.85,
            (true, Severity::Info) => 0.6,
        };
        let verdict = match p.verdict() {
            Some(Verdict::Confirmed) => 1.5 + p.verification.as_ref().map(|v| v.confidence * 0.5).unwrap_or(0.0),
            Some(Verdict::Plausible) => 1.0,
            Some(Verdict::Rejected) => 0.0,
            None => 0.8,
        };
        let f = p.function.and_then(|id| graph.get(id));
        let risk = f.and_then(|f| graph.subsystem_of(f)).map(|(_, r)| match r {
            RiskLevel::High => 1.2,
            RiskLevel::Medium => 1.0,
            RiskLevel::Low => 0.9,
        }).unwrap_or(1.0);
        let proximity = match f.and_then(|f| f.call_depth) {
            Some(0) => 1.2,
            Some(1..=2) => 1.1,
            Some(_) => 1.0,
            None => 0.9,
        };
        let worth = if judged(p) { stake(p) } else { forecast(p) };
        p.priority = (f64::from(base * sev * verdict * risk * proximity) * 2.0 * worth).round() as u32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, Cwe, CweFamily, ExpectedSignal, Triage, Verification};

    fn point(cwe: &str, family: CweFamily, trigger: Trigger) -> VulnerabilityCandidate {
        VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "t".into(), cwe: Some(Cwe(cwe.into())), family, severity: Severity::Low, primary_location: CodeLocation { file: "a.c".into(), line_start: 1, line_end: 2 }, function: None, function_name: "f".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 0.4, sources: vec![], subsystem: None, verification: None, triage: None, trigger, priority: 0, created_at: now() }
    }

    #[test]
    fn the_stake_is_who_decides_the_trigger_times_what_the_class_does() {
        let overflow = point("CWE-787", CweFamily::Spatial, Trigger::Input);
        let leak = point("CWE-401", CweFamily::Resource, Trigger::Caller);
        let null = point("CWE-476", CweFamily::Pointer, Trigger::Fault);
        assert_eq!(stake(&overflow), 1.0);
        assert!((stake(&leak) - 0.1).abs() < 1e-9, "{}", stake(&leak));
        assert!(stake(&null) < 0.2);
        // The class is the CWE entry's, whatever family the point was filed under.
        assert_eq!(point("CWE-125", CweFamily::Spatial, Trigger::Input).impact(), Impact::Read);
        assert_eq!(point("CWE-416", CweFamily::Resource, Trigger::Input).impact(), Impact::Memory);
        assert_eq!(point("CWE-9999", CweFamily::Logic, Trigger::Input).impact(), Impact::Boundary);

        // Equal scores: the queue follows the stake, as a forecast. No
        // verifier has spoken, so the factors are drawn in: the leak the
        // caller has to cause waits behind the overflow input reaches,
        // at a third of its priority and not a tenth.
        let graph = Graph::empty();
        let mut points = vec![leak.clone(), null, overflow.clone(), point("CWE-787", CweFamily::Spatial, Trigger::Unknown)];
        assign(&mut points, &graph);
        let by_priority: Vec<u32> = points.iter().map(|p| p.priority).collect();
        assert!(by_priority[2] > by_priority[3] && by_priority[3] > by_priority[1] && by_priority[1] >= by_priority[0], "{by_priority:?}");
        assert!((forecast(&overflow) - 0.85).abs() < 1e-9 && (forecast(&leak) - 0.275).abs() < 1e-9, "{} {}", forecast(&overflow), forecast(&leak));
        assert_eq!(by_priority[2], 49, "0.4 likely, unverified, no known function: 40 x 0.8 x 0.9, twice the forecast of 0.85");
        // Once the verifier has said who decides the trigger, the stake is applied whole.
        let mut found = overflow.clone();
        found.verification = Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["x".into()], confidence: 1.0, attacker_reachable: true, ..Default::default() });
        let mut caused = overflow.clone();
        caused.verification = Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["x".into()], confidence: 1.0, ..Default::default() });
        let mut verified = vec![found, caused];
        assign(&mut verified, &graph);
        assert!(verified[0].priority as f64 > 2.4 * verified[1].priority as f64, "{} {}", verified[0].priority, verified[1].priority);

        // The triage pass's word replaces the generator's, the verifier's replaces both.
        let mut p = leak.clone();
        p.triage = Some(Triage { stands: true, likelihood: 0.4, trigger: Trigger::Input, ..Default::default() });
        assert_eq!(p.decided_by(), Trigger::Input);
        p.verification = Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["x".into()], fault_only: true, attacker_reachable: true, ..Default::default() });
        assert_eq!(p.decided_by(), Trigger::Fault, "an allocation that has to fail is no input");
        p.verification = Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["x".into()], api_misuse_only: true, ..Default::default() });
        assert_eq!(p.decided_by(), Trigger::Caller);
        assert!(p.misuse_only() && stake(&p) < stake(&leak));
        // A candidate a reproduction ran into was never asked who can cause it.
        let mut promoted = p.clone();
        promoted.sources = vec!["reproduction".into()];
        promoted.triage = None;
        assert!(promoted.promoted() && !p.promoted());
        assert_eq!(promoted.decided_by(), Trigger::Caller, "the generator's word, where there is nothing better");
        promoted.trigger = Trigger::Unknown;
        assert_eq!(promoted.decided_by(), Trigger::Unknown);
        // A rejection, or a verifier that never reached a verdict, says nothing about the trigger.
        p.verification = Some(Verification { verdict: Some(Verdict::Rejected), evidence: vec!["x".into()], ..Default::default() });
        assert_eq!(p.decided_by(), Trigger::Input);
        p.verification = Some(Verification { verdict: Some(Verdict::Plausible), reasoning: "verifier exhausted its step budget without a verdict".into(), ..Default::default() });
        assert_eq!(p.decided_by(), Trigger::Input);
    }
}
