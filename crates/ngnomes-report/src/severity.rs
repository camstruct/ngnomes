//! Severity and evidence level computed from the records, never written
//! by the model. No CVSS: nothing in the pipeline establishes
//! exploitability beyond the triage signal.

use ngnomes_core::domain::{CrashSignature, EvidenceLevel, Patch, ReportClass, ReproOutcome, Reproducer, Severity, Trigger, VulnerabilityCandidate};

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

/// Why a reproduced defect is a bug and not a vulnerability, from the
/// records alone; empty when nothing says so. Each reason is something
/// code can see: what the verifier recorded about the trigger and the
/// project's policy, what the reproducer's source does, what signal was
/// observed. A maintainer asks these questions before any other, and a
/// report that calls a caller's mistake a vulnerability is not read
/// further.
pub fn bug_reasons(c: &VulnerabilityCandidate, r: Option<&Reproducer>) -> Vec<String> {
    let mut why = Vec::new();
    if c.out_of_policy() {
        why.push("the project's own security policy does not treat a defect of this kind as a vulnerability".to_string());
    }
    let injected = r.and_then(|r| r.allocation_failure_injected.as_deref());
    const MISUSE: &str = "it is reached only by using the interface in a way it was not meant to be used";
    const FAULT: &str = "the trigger needs an allocation or a system call to fail";
    match c.decided_by() {
        Trigger::Input => {}
        Trigger::Caller if c.misuse_only() => why.push(MISUSE.into()),
        Trigger::Caller => why.push("the calling application decides the trigger (its call order, arguments, options or callbacks), not input data".into()),
        Trigger::Fault => why.push(FAULT.into()),
        Trigger::Unknown => {
            why.push("whether input data alone can reach it was not established".into());
            // A signal a reproduction ran into: who decides its trigger was
            // never asked, and how its reproducer reached it is on its
            // verdict all the same (`ngnomes_repro::promote`).
            if c.misuse_only() {
                why.push(MISUSE.into());
            }
            if c.fault_only() {
                why.push(FAULT.into());
            }
        }
    }
    if let Some(marker) = injected {
        if c.decided_by() != Trigger::Fault && !c.fault_only() {
            why.push(format!("the reproducer injects an allocation failure (`{marker}`)"));
        }
    }
    if let Some(a) = r.and_then(|r| r.approach.as_ref()).filter(|a| !a.through_interface()) {
        let mut what = Vec::new();
        if !a.internal_calls.is_empty() {
            what.push(format!("calls {}, which {} not part of the project's interface", a.internal_calls.join(", "), if a.internal_calls.len() == 1 { "is" } else { "are" }));
        }
        if !a.internal_writes.is_empty() {
            what.push(format!("sets {} by hand, in a structure the project keeps to itself", a.internal_writes.join(", ")));
        }
        why.push(format!("the reproducer {}, so it does not show that an application using the interface gets there", what.join(" and ")));
    }
    if r.and_then(|r| r.signature.as_ref()).map(|g| g.tool == "lsan" || g.kind.contains("leak")).unwrap_or(false) {
        why.push("what was observed is a leak: a resource is lost, no memory is corrupted and no boundary is crossed".into());
    }
    why
}

pub fn classify(c: &VulnerabilityCandidate, r: Option<&Reproducer>) -> ReportClass {
    if bug_reasons(c, r).is_empty() {
        ReportClass::Vulnerability
    } else {
        ReportClass::Bug
    }
}

pub fn class_label(class: ReportClass) -> &'static str {
    match class {
        ReportClass::Vulnerability => "vulnerability",
        ReportClass::Bug => "bug",
    }
}

/// Adjust the signal's severity for who decides the trigger and for how
/// sure the reproduction is. Input that reaches the defect raises it
/// one step (capped at High: Critical needs human judgement). A misuse
/// of the interface lowers it one step, as does a flaky reproduction, a
/// trigger that needs the environment to fail, and a reproducer that
/// reaches past the interface. A bug is never rated above Medium: High
/// is kept for what input alone reaches. A trigger that breaks a rule
/// quoted from the project's documentation is informational whatever
/// the signal: the library works as documented.
pub fn compute(c: &VulnerabilityCandidate, r: Option<&Reproducer>) -> Severity {
    if c.documented_misuse() {
        return Severity::Info;
    }
    let mut s = match r {
        Some(r) => base(r.signature.as_ref(), &r.outcome),
        None => Severity::Low,
    };
    let trigger = c.decided_by();
    if trigger == Trigger::Input {
        s = up(s);
    }
    if c.misuse_only() {
        s = down(s);
    }
    if r.map(|r| r.flaky).unwrap_or(false) {
        s = down(s);
    }
    // A defect that needs an allocation or a system call to fail is on
    // a failure path: real, but not a trigger an input controls.
    if trigger == Trigger::Fault || c.fault_only() || r.map(|r| r.allocation_failure_injected.is_some()).unwrap_or(false) {
        s = down(s);
    }
    if r.and_then(|r| r.approach.as_ref()).map(|a| !a.through_interface()).unwrap_or(false) {
        s = down(s);
    }
    if s == Severity::Critical {
        s = Severity::High;
    }
    if classify(c, r) == ReportClass::Bug && s > Severity::Medium {
        s = Severity::Medium;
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
        VulnerabilityCandidate { id: Uuid::new_v4(), title: String::new(), cwe: None, family: CweFamily::Spatial, severity: Severity::High, primary_location: CodeLocation { file: PathBuf::from("a.c"), line_start: 1, line_end: 1 }, function: None, function_name: "f".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(Verification { verdict: Some(ngnomes_core::domain::Verdict::Confirmed), evidence: vec!["q".into()], attacker_reachable: reachable, api_misuse_only: misuse, ..Default::default() }), priority: 1, triage: None, trigger: Default::default(), created_at: now() }
    }

    #[test]
    fn severity_follows_signal_reachability_and_flakiness() {
        let mut r = Reproducer::new(Uuid::new_v4());
        r.outcome = ReproOutcome::SanitizerError;
        r.expected_matched = true;
        r.signature = Some(CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), ..Default::default() });
        assert_eq!(compute(&cand(true, false), Some(&r)), Severity::High, "input reaches it: raised, capped at High");
        assert_eq!(compute(&cand(false, false), Some(&r)), Severity::Medium, "the application decides the trigger: a bug, and a bug is not rated High");
        assert_eq!(compute(&cand(false, true), Some(&r)), Severity::Medium);
        let mut documented = cand(false, true);
        documented.verification.as_mut().unwrap().contract = vec![ngnomes_core::domain::ContractQuote { file: "doc/reference.html".into(), quote: "Parent parsers must outlive subparsers.".into() }];
        assert_eq!(compute(&documented, Some(&r)), Severity::Info, "documented behaviour is informational whatever the signal");
        r.allocation_failure_injected = Some("xmlMemSetup".into());
        assert_eq!(compute(&cand(true, false), Some(&r)), Severity::Medium, "an injected allocation failure steps down, and makes it a bug");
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

    /// Vulnerability or bug is read off the records: who the verifier
    /// found decides the trigger, what the project's policy says, what
    /// the reproducer's source does, what was observed.
    #[test]
    fn a_report_is_a_vulnerability_only_when_nothing_in_the_records_says_bug() {
        use ngnomes_core::domain::{ContractQuote, ReproApproach};
        let mut r = Reproducer::new(Uuid::new_v4());
        r.outcome = ReproOutcome::SanitizerError;
        r.expected_matched = true;
        r.signature = Some(CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), ..Default::default() });
        r.approach = Some(ReproApproach::default());
        assert_eq!(classify(&cand(true, false), Some(&r)), ReportClass::Vulnerability);
        assert!(bug_reasons(&cand(true, false), Some(&r)).is_empty());

        let reasons = |c: &VulnerabilityCandidate, r: &Reproducer| bug_reasons(c, Some(r)).join(" | ");
        assert!(reasons(&cand(false, false), &r).contains("the calling application decides the trigger"));
        assert!(reasons(&cand(false, true), &r).contains("using the interface in a way it was not meant to be used"));
        let mut fault = cand(true, false);
        fault.verification.as_mut().unwrap().fault_only = true;
        assert!(reasons(&fault, &r).contains("needs an allocation or a system call to fail"));
        let mut policy = cand(true, false);
        policy.verification.as_mut().unwrap().policy = vec![ContractQuote { file: "SECURITY.md".into(), quote: "Crashes in debug builds are bugs.".into() }];
        assert!(reasons(&policy, &r).contains("the project's own security policy"));
        let mut unassessed = cand(true, false);
        unassessed.verification = None;
        assert!(reasons(&unassessed, &r).contains("was not established"));

        // The reproducer's own source: a function outside the interface, a private structure set by hand.
        r.approach = Some(ReproApproach { internal_calls: vec!["node_unlink".into()], internal_writes: vec!["node.next".into()], interface_writes: vec!["doc.root".into()] });
        let said = reasons(&cand(true, false), &r);
        assert!(said.contains("the reproducer calls node_unlink, which is not part of the project's interface and sets node.next by hand"), "{said}");
        assert_eq!(compute(&cand(true, false), Some(&r)), Severity::Medium, "raised for input, lowered for the reproducer, capped as a bug");
        // Setting a field of the interface's own structure is stated, not judged.
        r.approach = Some(ReproApproach { interface_writes: vec!["doc.root".into()], ..Default::default() });
        assert_eq!(classify(&cand(true, false), Some(&r)), ReportClass::Vulnerability);
        // A leak is a leak, whoever triggers it.
        r.signature = Some(CrashSignature { tool: "lsan".into(), kind: "detected memory leaks".into(), ..Default::default() });
        assert!(reasons(&cand(true, false), &r).contains("what was observed is a leak"));
        assert_eq!(compute(&cand(true, false), Some(&r)), Severity::Medium);
    }

    /// A signal a reproduction ran into carries the misuse its reproducer's
    /// candidate's verdict names, and who decides its trigger stays
    /// unknown: the report layer reads the misuse from its verdict as from
    /// a verifier's, and its failing environment from its own record.
    #[test]
    fn a_promoted_candidate_is_classed_by_how_its_reproducer_reached_it() {
        let mut r = Reproducer::new(Uuid::new_v4());
        r.outcome = ReproOutcome::SanitizerError;
        r.expected_matched = true;
        r.signature = Some(CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), ..Default::default() });
        let mut promoted = cand(false, false);
        promoted.sources = vec!["reproduction".into()];
        promoted.verification.as_mut().unwrap().model = "execution".into();
        assert_eq!(promoted.decided_by(), Trigger::Unknown);
        assert_eq!(bug_reasons(&promoted, Some(&r)), vec!["whether input data alone can reach it was not established".to_string()]);
        assert_eq!(compute(&promoted, Some(&r)), Severity::Medium, "a bug, capped");
        promoted.verification.as_mut().unwrap().api_misuse_only = true;
        assert_eq!(promoted.decided_by(), Trigger::Unknown, "its trigger stays unknown");
        let said = bug_reasons(&promoted, Some(&r)).join(" | ");
        assert!(said.contains("was not established") && said.contains("in a way it was not meant to be used"), "{said}");
        assert_eq!(compute(&promoted, Some(&r)), Severity::Medium, "one step down from High for the misuse");
        r.allocation_failure_injected = Some("xmlMemSetup".into());
        let said = bug_reasons(&promoted, Some(&r)).join(" | ");
        assert!(said.contains("the reproducer injects an allocation failure (`xmlMemSetup`)"), "its own run's failing environment: {said}");
        assert_eq!(compute(&promoted, Some(&r)), Severity::Low, "and one for its run's injected failure");
    }
}
