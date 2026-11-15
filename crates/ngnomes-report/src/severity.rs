//! Severity and evidence level computed from the records, never written
//! by the model. No CVSS: nothing in the pipeline establishes
//! exploitability beyond the triage signal.

use ngnomes_core::domain::{CrashSignature, EvidenceLevel, Patch, ReproOutcome, Reproducer, Severity, VulnerabilityCandidate};

/// Base severity of an observed signal kind.
pub fn base(sig: Option<&CrashSignature>, outcome: &ReproOutcome) -> Severity {
    let Some(s) = sig else {
        return match outcome {
            ReproOutcome::HangTimeout => Severity::Medium,
            ReproOutcome::Crash => Severity::Medium,
            _ => Severity::Low,
        };
    };
    let k = s.kind.as_str();
    match s.tool.as_str() {
        "asan" => match k {
            "heap-buffer-overflow" | "stack-buffer-overflow" | "global-buffer-overflow" | "heap-use-after-free" | "double-free" | "bad-free" | "stack-use-after-return" | "stack-use-after-scope" | "memcpy-param-overlap" | "strcpy-param-overlap" | "dynamic-stack-buffer-overflow" => Severity::High,
            "SEGV" | "negative-size-param" | "calloc-overflow" | "allocation-size-too-big" | "unknown-crash" => Severity::Medium,
            _ => Severity::Medium,
        },
        "tsan" => Severity::Medium,
        "msan" => Severity::Medium,
        "ubsan" => match k {
            "signed-integer-overflow" | "shift" | "index-out-of-bounds" | "pointer-overflow" => Severity::Medium,
            "null-pointer" | "division-by-zero" | "misaligned" => Severity::Medium,
            _ => Severity::Low,
        },
        "lsan" => Severity::Low,
        // A write outside an object seen under the debugger: the same
        // defect as the overflows above, in memory the sanitizer does
        // not guard.
        "watchpoint" => match k {
            "write-outside-object" | "access-after-release" => Severity::High,
            _ => Severity::Low,
        },
        // Data used as a format, seen at the call: the defect is shown,
        // not what a conversion in that format would do.
        "breakpoint" => Severity::Medium,
        // A credential received by a host the application never named.
        "peer" => Severity::Medium,
        "assertion" => Severity::Low,
        "timeout" => Severity::Medium,
        "signal" => Severity::Medium,
        _ => Severity::Low,
    }
}

/// Adjust for reachability and confidence: attacker-reachable raises one
/// step (capped at High: Critical needs human judgement), API-misuse-only
/// lowers one step, a flaky reproduction lowers one step. A trigger that
/// breaks a rule quoted from the project's documentation is informational
/// whatever the signal: the library works as documented.
pub fn compute(c: &VulnerabilityCandidate, r: Option<&Reproducer>) -> Severity {
    if c.documented_misuse() {
        return Severity::Info;
    }
    let mut s = match r {
        Some(r) => base(r.signature.as_ref(), &r.outcome),
        None => Severity::Low,
    };
    let v = c.verification.as_ref();
    if v.map(|v| v.attacker_reachable).unwrap_or(false) {
        s = up(s);
    }
    if v.map(|v| v.api_misuse_only).unwrap_or(false) {
        s = down(s);
    }
    if r.map(|r| r.flaky).unwrap_or(false) {
        s = down(s);
    }
    // A defect that needs an injected allocation failure is on an
    // out-of-memory path: real, but not a trigger an input controls.
    if r.map(|r| r.allocation_failure_injected.is_some()).unwrap_or(false) {
        s = down(s);
    }
    if s == Severity::Critical {
        s = Severity::High;
    }
    s
}

fn up(s: Severity) -> Severity {
    match s {
        Severity::Info => Severity::Low,
        Severity::Low => Severity::Medium,
        Severity::Medium => Severity::High,
        Severity::High | Severity::Critical => Severity::High,
    }
}
fn down(s: Severity) -> Severity {
    match s {
        Severity::Critical => Severity::High,
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        Severity::Low | Severity::Info => Severity::Info,
    }
}

pub fn evidence_level(r: Option<&Reproducer>, p: Option<&Patch>) -> EvidenceLevel {
    match (r.map(|r| r.reproduced()).unwrap_or(false), p.map(|p| p.validation.is_accepted()).unwrap_or(false)) {
        (true, true) => EvidenceLevel::ReproducedPatchValidated,
        (true, false) => EvidenceLevel::Reproduced,
        _ => EvidenceLevel::StaticallyConfirmed,
    }
}

pub fn label(s: Severity) -> &'static str {
    match s {
        Severity::Info => "INFO",
        Severity::Low => "LOW",
        Severity::Medium => "MEDIUM",
        Severity::High => "HIGH",
        Severity::Critical => "CRITICAL",
    }
}

pub fn evidence_label(e: EvidenceLevel) -> &'static str {
    match e {
        EvidenceLevel::StaticallyConfirmed => "statically confirmed (not reproduced)",
        EvidenceLevel::Reproduced => "reproduced",
        EvidenceLevel::ReproducedPatchValidated => "reproduced; patch validated",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, CweFamily, ExpectedSignal, Verification};
    use std::path::PathBuf;
    use uuid::Uuid;

    fn cand(reachable: bool, misuse: bool) -> VulnerabilityCandidate {
        VulnerabilityCandidate { id: Uuid::new_v4(), title: String::new(), cwe: None, family: CweFamily::Spatial, severity: Severity::High, primary_location: CodeLocation { file: PathBuf::from("a.c"), line_start: 1, line_end: 1 }, function: None, function_name: "f".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(Verification { attacker_reachable: reachable, api_misuse_only: misuse, ..Default::default() }), priority: 1, triage: None, created_at: now() }
    }

    #[test]
    fn severity_follows_signal_reachability_and_flakiness() {
        let mut r = Reproducer::new(Uuid::new_v4());
        r.outcome = ReproOutcome::SanitizerError;
        r.expected_matched = true;
        r.signature = Some(CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), ..Default::default() });
        assert_eq!(compute(&cand(false, false), Some(&r)), Severity::High);
        assert_eq!(compute(&cand(true, false), Some(&r)), Severity::High, "capped at High");
        assert_eq!(compute(&cand(false, true), Some(&r)), Severity::Medium);
        let mut documented = cand(false, true);
        documented.verification.as_mut().unwrap().contract = vec![ngnomes_core::domain::ContractQuote { file: "doc/reference.html".into(), quote: "Parent parsers must outlive subparsers.".into() }];
        assert_eq!(compute(&documented, Some(&r)), Severity::Info, "documented behaviour is informational whatever the signal");
        r.allocation_failure_injected = Some("xmlMemSetup".into());
        assert_eq!(compute(&cand(false, false), Some(&r)), Severity::Medium, "an injected allocation failure steps down");
        r.allocation_failure_injected = None;
        r.flaky = true;
        assert_eq!(compute(&cand(false, true), Some(&r)), Severity::Low);
        r.flaky = false;
        r.signature = Some(CrashSignature { tool: "watchpoint".into(), kind: "write-outside-object".into(), ..Default::default() });
        r.outcome = ReproOutcome::AssertionFailure;
        assert_eq!(base(r.signature.as_ref(), &r.outcome), Severity::High, "an overrun inside an object is an overrun");
        for (tool, kind) in [("breakpoint", "input-as-format"), ("peer", "credential-at-unnamed-peer")] {
            r.signature = Some(CrashSignature { tool: tool.into(), kind: kind.into(), ..Default::default() });
            assert_eq!(base(r.signature.as_ref(), &r.outcome), Severity::Medium, "{kind}");
        }
        r.signature = Some(CrashSignature { tool: "assertion".into(), kind: "assertion".into(), ..Default::default() });
        r.outcome = ReproOutcome::AssertionFailure;
        assert_eq!(compute(&cand(true, false), Some(&r)), Severity::Medium);
        assert_eq!(compute(&cand(true, false), None), Severity::Medium);
        assert_eq!(evidence_level(Some(&r), None), EvidenceLevel::Reproduced);
        assert_eq!(evidence_level(None, None), EvidenceLevel::StaticallyConfirmed);
    }
}
