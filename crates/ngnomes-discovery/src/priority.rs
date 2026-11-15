//! Scheduling priority for Layer 4.

use ngnomes_core::domain::{RiskLevel, Severity, Verdict, VulnerabilityCandidate};

use crate::graph::Graph;

pub fn assign(points: &mut [VulnerabilityCandidate], graph: &Graph) {
    for p in points.iter_mut() {
        // The triage pass's estimate where there is one; a point it
        // refuted waits behind everything it did not.
        let base = (p.rank_score().clamp(0.0, 1.0) * 100.0).max(1.0) * if p.refuted() && p.verification.is_none() { 0.1 } else { 1.0 };
        let sev = match p.severity {
            Severity::Critical => 1.5,
            Severity::High => 1.3,
            Severity::Medium => 1.0,
            Severity::Low => 0.7,
            Severity::Info => 0.5,
        };
        let verdict = match p.verdict() {
            Some(Verdict::Confirmed) => 1.5 + p.verification.as_ref().map(|v| v.confidence * 0.5).unwrap_or(0.0),
            Some(Verdict::Plausible) => 1.0,
            Some(Verdict::Rejected) => 0.0,
            None => 0.8,
        };
        // Impact: attacker-reachable defects ahead of API-misuse-only ones.
        let impact = match p.verification.as_ref() {
            Some(v) if v.api_misuse_only => 0.4,
            Some(v) if v.attacker_reachable => 1.3,
            _ => 1.0,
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
        p.priority = (base * sev * verdict * risk * proximity * impact).round() as u32;
    }
}
