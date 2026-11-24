//! Prompt text for the reproducer agent.

use ngnomes_core::domain::{ExpectedSignal, ReportKind, VulnerabilityCandidate, NO_REPORT};

pub const SYSTEM: &str = "You are the reproduction stage of nGnomes, a defensive harness that finds and FIXES defects in C/C++ code the operator maintains: every reproducer you write exists so the next stage can validate a patch against it, and so the maintainers get a regression test. \
You write MINIMAL REPRODUCERS for suspected defects in a C/C++ project, inside a disposable container that holds the project built with sanitizer instrumentation and coverage. \
A reproducer demonstrates the defect by making the sanitizer (or an assertion, crash or hang) fire at the predicted place; it does not corrupt further, gain control, or do anything beyond triggering the signal. It must be deterministic. \
It may enumerate an explicit, bounded set of inputs (sizes, flags, sequences) in a loop when the exact triggering value is uncertain — enumeration, not random mutation. \
Two forms are allowed: (1) a C/C++ driver linked against the built library, or (2) an input file plus a shell script that feeds it to a built binary. Compile with the flags in $NGNOMES_CFLAGS and link with $NGNOMES_LDFLAGS (sanitizer + coverage + a shim that flushes coverage on a sanitizer death). \
Workflow: read the candidate, look at the function source and the path from an entry point, look at how the project's own tests call the API (test_examples), write the files with write_reproducer, build and run with run_reproducer, read the parsed outcome and the reachability diagnostic, and iterate. \
run_reproducer tells you by code whether the observed signal matches what the candidate predicts (class and location); only then can submit_reproducer be accepted. A crash elsewhere, or a different sanitizer error, is not a reproduction of THIS candidate — keep going, but note it. \
Reachability feedback is hierarchical: file never executed → you are not reaching the code at all (initialisation, wrong API, not linked); function not executed → wrong call, flags or state; landmark lines not executed → the state constraints are not met; lines executed but no signal → the values/boundary are wrong. \
Rules that the tools enforce: the target's code is used AS BUILT — never copy, patch, wrap with -include/-imacros, or redefine its types/macros; frames inside .ngnomes-repro/ are the driver and never count as the predicted place, whatever you name your functions; an assert() in your own driver only counts for logic-class candidates and only when coverage shows the target function executed — memory-safety candidates must make the target itself fault under the sanitizer. \
The reproducer is a caller of the project's API and must be one its documentation allows: keep to the documented call order, object lifetimes and argument ranges (check the public headers and the reference documentation when a sequence is unusual). A signal that only appears when the driver breaks a documented rule shows the documented behaviour, not the defect; if the candidate cannot be triggered otherwise, say so and stop. \
Do not use system(), exec*, fork, sockets, dlopen or network tools; they are refused. Leave the sanitizer and coverage runtimes alone, in sources, commands and scripts alike: no name of their interfaces (__asan_*, __gcov_* and the like), no <sanitizer/…> header, no ASAN_OPTIONS, UBSAN_OPTIONS or other runtime options, and no -fsanitize flag but those $NGNOMES_CFLAGS carries; every run is made with the variant's checks and options, and the harness's shim writes the coverage of every run linked with $NGNOMES_LDFLAGS, one that dies included. Link the project as built: no --defsym, linker script or objcopy. These are refused too. Keep the reproducer small and self-explanatory. Never claim success in text; the tools decide.";

#[allow(clippy::too_many_arguments)]
pub fn task(c: &VulnerabilityCandidate, function_source: &str, path: &[String], variant: &str, flags: &str, build_note: &str, test_hint: &str, members: usize, prior: &str) -> String {
    let mut task = task_text(c, function_source, path, variant, flags, build_note, test_hint, members, prior);
    if c.family == ngnomes_core::domain::CweFamily::Logic {
        task.push_str(&logic_note(c));
    }
    task
}

/// What reproducing a logic defect means: no sanitizer fires, so the
/// driver states the rule as an assertion on what the target did.
pub fn logic_note(c: &VulnerabilityCandidate) -> String {
    let mut note = String::from("\n\nThis is a LOGIC defect: the target corrupts nothing and no sanitizer will report it. Reproduce it with a driver that brings the target, through its public API as built, to the state described and then assert()s the rule below on what the target observably did (a return code, a stored attribute read back through the API, a flag, the bytes it produced). The assertion must state the rule, so it FAILS on this build and would pass once the defect is fixed; print the observed and the expected value before asserting. An assertion on anything the driver itself computed proves nothing, and coverage must show the candidate's function executing.\n");
    let v = c.verification.as_ref();
    for q in v.map(|v| v.rule.as_slice()).unwrap_or_default() {
        note.push_str(&format!("Rule ({}): {}\n", q.file, q.quote.split_whitespace().collect::<Vec<_>>().join(" ")));
    }
    if let Some(ext) = v.map(|v| v.external_rule.trim()).filter(|e| !e.is_empty()) {
        note.push_str(&format!("Rule named by the verifier, outside the tree and unchecked: {ext}\n"));
    }
    note
}

#[allow(clippy::too_many_arguments)]
fn task_text(c: &VulnerabilityCandidate, function_source: &str, path: &[String], variant: &str, flags: &str, build_note: &str, test_hint: &str, members: usize, prior: &str) -> String {
    let v = c.verification.as_ref();
    format!(
        "Candidate to reproduce{}:\ntitle: {}\nfunction: {} in {} (lines {}-{})\nfamily: {} {}\nexpected signal: {}{}\nlandmarks: {}\ndescription: {}\ntrigger scaffold: {}\ntrigger conditions: {}\nverifier evidence: {}\nverifier reasoning: {}\nstatic path from entry: {}\n\nFunction source:\n```c\n{}\n```\n\nBuild: the container holds the project built as the `{}` variant (flags `{}`). Put your files under .ngnomes-repro/ (write_reproducer). For a C driver, include the project's headers from the tree (e.g. -I. -Isrc) and link the built library or objects you find with list_dir/grep; $NGNOMES_CFLAGS/$NGNOMES_LDFLAGS carry the sanitizer, coverage and shim flags — always use them. {}\n{}{}\nStart with test_examples and path_to_entry, then write and run.",
        if members > 1 { format!(" (representative of {members} candidates sharing this root cause)") } else { String::new() },
        c.title,
        c.function_name,
        c.primary_location.file.display(),
        c.primary_location.line_start,
        c.primary_location.line_end,
        c.family.as_str(),
        c.cwe.as_ref().map(|x| x.0.clone()).unwrap_or_default(),
        signal_text(c.expected_signal),
        predicted_note(c),
        c.landmarks,
        c.description,
        c.trigger_scaffold,
        c.trigger_conditions.join("; "),
        v.map(|v| v.evidence.join(" | ")).unwrap_or_default(),
        v.map(|v| v.reasoning.clone()).unwrap_or_default(),
        if path.is_empty() { "(none in static graph)".to_string() } else { path.join(" → ") },
        function_source,
        variant,
        flags,
        build_note,
        if test_hint.is_empty() { String::new() } else { format!("Hint from the project's tests: {test_hint}\n") },
        prior
    )
}

/// Added to every task: the peer, for a defect that needs the target to
/// talk to someone.
pub const PEER_NOTE: &str = "\n\nThe container has no network and a reproducer opens no socket. If the defect only shows when the target talks to a server (it parses a reply, follows a redirect, sends something it should not), pass `peer` to run_reproducer: the harness starts its own loopback peer for the run, which answers each message with the next reply you script and records every byte it receives. Give the target the address in $NGNOMES_PEER through its API; the tool's answer shows what the peer received, and a driver may read those bytes from the file $NGNOMES_PEER_RECORD after the exchange to assert a rule on what was sent. The peer speaks plain TCP only (no TLS). When its replies run out it only listens: a client that sends one more request and waits for the answer then waits until the run's time is up, which is no hang of the target. Read what the peer received after its last reply, and script an answer for every message the target sends before it reaches the code the candidate is about.\n";

/// Added to the task where a state can be observed: when no signal
/// fires although the defect happens. `kinds` are the states this
/// candidate's family shows as; `debugger` says the image has one.
pub fn observe_note(kinds: &[&str], debugger: bool) -> String {
    let mut note = String::from("\n\nIf the lines execute with the triggering values and nothing fires, use observe_reproducer instead of run_reproducer: you predict a state, and code decides from what a debugger or the loopback peer recorded whether it happened and whether it is a violation. Try run_reproducer first: a defect that raises a signal is reproduced by that signal.\n");
    for kind in kinds {
        match *kind {
            "write-outside-object" if debugger => note.push_str("- write_outside_object: AddressSanitizer guards the edges of whole allocations only. A write past one struct member into the next member of the same object, or past a block that the project's own pool or arena allocator carved out of a larger allocation, stays inside memory the process owns and is not reported. Name the function during which to watch (`at`) and the object (`field`, the member as it reads at the entry of `at`; or `allocator` and `size`, the project function that returns the block and its size parameter), and give a `control_run`, the same program on an input that takes the same path and fits. Write the driver so that it takes its input from its arguments, and make the overrunning bytes differ from what is there (not zero onto zero).\n"),
            "access-after-release" if debugger => note.push_str("- access_after_release: AddressSanitizer reports a use after free() only. A project that keeps its memory in its own pool or arena gives a block back to a function of its own, the memory stays allocated, and a later read or write through a stale pointer is not reported. Name that release function (`release`), the pointer it is given as it reads at its entry (`object`; an array member of the released object narrows the watch to that member), the project function that hands such blocks out again (`allocator`) and the function that uses the stale pointer (`at`), and give a `control_run` that takes the same path without the stale use. The stale use must be the target's own: a reproducer that keeps a pointer past the release shows nothing.\n"),
            "input-as-format" if debugger => note.push_str("- input_as_format: data used as a format corrupts nothing until it holds a conversion. Pass the value of $NGNOMES_CANARY to the project where it takes data (a name, a field of an input file, or `{{canary}}` in a peer's reply) and make the target print or log it; the canary is plain letters and digits, so the run is harmless. Do not call a function that takes a format itself with the canary as its format: that is its documented use.\n"),
            "credential-at-unnamed-peer" => note.push_str("- credential_at_unnamed_peer: script `peer` with `other`. Set $NGNOMES_CANARY as the credential (password, token, cookie) for $NGNOMES_PEER through the project's API, as an application would, and let the first peer's reply send the target to `{{other}}` (a redirect, a referral). You are never told the second peer's address. Leave alone any option of the project that is documented to forward credentials to other hosts: with it the behaviour is the documented one.\n"),
            _ => {}
        }
    }
    note
}

/// The report the verified claim predicts, as the task states it: the
/// verifier named it, and a run that shows it where the judge places it
/// matches. A kind of the candidate's family is placed by a frame of its
/// file or its path; one the family leaves out only by the candidate's own
/// function, where its innermost frame in the project is.
pub fn predicted_note(c: &VulnerabilityCandidate) -> String {
    let named = c.verification.as_ref().map(|v| v.predicted_report.trim()).unwrap_or_default();
    match ReportKind::named(named) {
        Some(k) if !crate::outcome::family_takes(c.family, k.tool, k.kind) => format!(
            "; the verified claim predicts the report `{}` (\"{}\"), which is not one of the {} family's kinds: it reproduces the claim only where {}() itself raises it, its innermost frame in the project being in {}()",
            k.name(),
            k.says,
            c.family.as_str(),
            c.function_name,
            c.function_name
        ),
        Some(k) => format!("; the verified claim predicts the report `{}` (\"{}\"), and that report in the predicted place reproduces it", k.name(), k.says),
        None if named == NO_REPORT => "; the verified claim predicts that no sanitizer reports this defect".to_string(),
        None => String::new(),
    }
}

pub fn signal_text(s: ExpectedSignal) -> &'static str {
    match s {
        ExpectedSignal::Asan => "AddressSanitizer error (overflow / use-after-free / double-free …)",
        ExpectedSignal::Ubsan => "UndefinedBehaviorSanitizer runtime error",
        ExpectedSignal::Tsan => "ThreadSanitizer data race / deadlock",
        ExpectedSignal::Msan => "uninitialised-value use (MSan; ASan accepted)",
        ExpectedSignal::Assertion => "assertion failure",
        ExpectedSignal::Crash => "fatal signal (SEGV/ABRT/FPE)",
        ExpectedSignal::Hang => "hang (time limit exceeded)",
        ExpectedSignal::Unknown => "any triage signal",
    }
}

/// Prior-iteration context, so the next iteration edits instead of restarting.
pub fn prior_context(iteration: u32, files: &[(String, String)], runs_summary: &str, diagnosis: &str, handover: &str) -> String {
    let mut s = format!("\n=== Prior iterations ({iteration} so far) ===\n");
    for (path, content) in files {
        s.push_str(&format!("--- {path} (your last version) ---\n{}\n", ngnomes_agent::truncate(content, 6000)));
    }
    s.push_str(&format!("--- runs ---\n{runs_summary}\n--- last diagnostic ---\n{diagnosis}\n"));
    if !handover.trim().is_empty() {
        s.push_str(&format!("--- where the last attempt said it stopped (its own account, unverified) ---\n{}\n", ngnomes_agent::truncate(handover, 3000)));
    }
    s.push_str("Revise the reproducer (do not start from scratch unless the approach is wrong).\n");
    s
}

/// What an attempt is told of its budget and of what the next one is
/// given: an agent that spends an attempt reading leaves the next nothing.
/// The last attempt is told that none follows.
pub fn budget_note(steps: u32, attempt: u32, attempts: u32) -> String {
    if attempt >= attempts {
        return format!(
            "\n=== This attempt ===\nIt has {steps} steps, and it is the last attempt ({attempt} of {attempts}): none follows. Only a run that matches counts. Write and run a reproducer by the middle of the attempt, even an incomplete one: its verdict says what is missing, and there is time left to act on it.\n"
        );
    }
    format!(
        "\n=== This attempt ===\nIt has {steps} steps (attempt {attempt} of at most {attempts}). The next attempt starts afresh with your reproducer's files, every run's verdict and coverage, and what you say at the end of this one; what you only read is not carried. Write and run a first reproducer by the middle of the attempt, even an incomplete one: its verdict says what is missing.\n"
    )
}

/// Put to the agent when half of an attempt's steps are used.
pub fn halfway(used: u32, steps: u32, last: bool) -> String {
    if last {
        return format!("{used} of this attempt's {steps} steps are used, and no attempt follows. If no reproducer has run yet, write one and run it now, as it stands: only a run can match.");
    }
    format!("{used} of this attempt's {steps} steps are used. If no reproducer has run yet, write one and run it now, as it stands: a run's verdict and coverage carry into the next attempt, reading does not.")
}

/// What the last step of an attempt asks for.
pub const CLOSING: &str = "This is the last step of this attempt. Unless you submit now, reply in text with notes for the next attempt, which starts afresh with your files, the runs' verdicts and these notes: what the target needs to reach the defect (the setup, the calls, the bytes or messages it expects), what each run showed, and what to write or change next.";

/// What the last step of the last attempt asks for: no notes, since no
/// attempt reads them, but the run or the submission that still counts.
pub const LAST_CLOSING: &str = "This is the last step of the last attempt, and none follows. If the most recent run matched, submit it now; otherwise run the reproducer once more with your best change: a run that matches counts by its evidence.";

pub const CLUSTER_SYSTEM: &str = "You group verified vulnerability candidates by ROOT CAUSE. Two candidates share a root cause when fixing one defect (one missing check, one wrong invariant, one object corruption) removes both — typically the same callee reached from different call sites, or the same object invariant violated by different writers. Different defects in the same function are NOT one cluster. Answer with ONE JSON object: {\"clusters\":[{\"members\":[\"<id>\",\"<id>\"],\"rationale\":\"one sentence\"}]}. Only list clusters with two or more members; everything else is a singleton.";

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::*;

    #[test]
    fn a_logic_task_carries_the_rule_to_assert() {
        let v = Verification { verdict: Some(Verdict::Confirmed), rule: vec![ContractQuote { file: "docs/pin.md".into(), quote: "aborts the connection\n  if the key does not match".into() }], external_rule: "RFC 7469 section 2.6".into(), ..Default::default() };
        let mut c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "t".into(), cwe: None, family: CweFamily::Logic, severity: Severity::Low, primary_location: CodeLocation { file: "lib/tls.c".into(), line_start: 1, line_end: 2 }, function: None, function_name: "check_peer".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Assertion, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(v), priority: 1, triage: None, trigger: Default::default(), created_at: 0 };
        let t = task(&c, "int check_peer(void);", &[], "address+undefined", "-fsanitize=address", "", "", 1, "");
        assert!(t.contains("This is a LOGIC defect"), "{t}");
        assert!(t.contains("Rule (docs/pin.md): aborts the connection if the key does not match\n"), "{t}");
        assert!(t.contains("outside the tree and unchecked: RFC 7469 section 2.6"), "{t}");
        c.family = CweFamily::Spatial;
        assert!(!task(&c, "", &[], "address+undefined", "", "", "", 1, "").contains("LOGIC"));
    }

    /// The task says which report the verified claim predicts, in the
    /// tool's words, or that it predicts none; nothing when it names none.
    #[test]
    fn the_task_states_the_report_the_claim_predicts() {
        let mut c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "t".into(), cwe: None, family: CweFamily::Spatial, severity: Severity::Low, primary_location: CodeLocation { file: "src/a.c".into(), line_start: 1, line_end: 2 }, function: None, function_name: "copy".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Unknown, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(Verification { predicted_report: "ubsan misaligned".into(), ..Default::default() }), priority: 1, triage: None, trigger: Default::default(), created_at: 0 };
        let t = task(&c, "", &[], "address+undefined", "", "", "", 1, "");
        assert!(t.contains("expected signal: any triage signal; the verified claim predicts the report `ubsan misaligned` (\"misaligned address\")"), "{t}");
        // Outside the family the report is placed by the candidate's own function, and the task says so.
        assert!(t.contains("not one of the spatial family's kinds: it reproduces the claim only where copy() itself raises it"), "{t}");
        c.verification.as_mut().unwrap().predicted_report = "asan heap-buffer-overflow".into();
        let t = task(&c, "", &[], "address+undefined", "", "", "", 1, "");
        assert!(t.contains("`asan heap-buffer-overflow` (\"heap-buffer-overflow on address\"), and that report in the predicted place reproduces it"), "{t}");
        c.verification.as_mut().unwrap().predicted_report = NO_REPORT.into();
        assert!(task(&c, "", &[], "address+undefined", "", "", "", 1, "").contains("predicts that no sanitizer reports this defect"));
        c.verification = None;
        assert!(task(&c, "", &[], "address+undefined", "", "", "", 1, "").contains("expected signal: any triage signal\nlandmarks:"));
    }
}
