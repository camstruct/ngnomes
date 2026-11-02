//! Prompt text for Layer 5.

use ngnomes_core::domain::{ProjectSemantics, RootCause, VulnerabilityCandidate};

pub const SEMANTICS_SYSTEM: &str = "You study ONE C/C++ project to learn how its maintainers would want a bug fix written. Report only what you can see in the tree: formatting and naming conventions (indentation, braces, prefixes, comment style), how errors are handled and reported (return codes, goto cleanup, allocation hooks, logging macros), the test framework and EXACTLY how a new test is added and run (directory, file naming, registration macro or runner, build wiring, how to run one test from the project root), documented API contracts that bear on fixes (ownership, NULL tolerance, length/size semantics), and how the project fixed bugs before (git history when available, CHANGELOG/NEWS otherwise). Use list_dir, read_file, grep and git_history, then finish with submit_semantics. Do not invent; leave a field empty if the tree does not show it.";

pub const RCA_SYSTEM: &str = "You perform ROOT-CAUSE ANALYSIS for one reproduced defect in a C/C++ project, before any patch is written. Distinguish the CREATION site (where the invalid state — wrong size, stale pointer, unchecked value, broken invariant — is first formed) from the MANIFESTATION site (where the sanitizer or assertion fires). Developer fixes go at the creation site; bolting a check onto the manifestation site suppresses the symptom and leaves related paths broken. Use the reproducer, the sanitizer report (allocation/free histories), coverage, the verifier's evidence, object lifespans, callers/callees and the source. State the invariant that is violated and the fix strategy at the creation site; if you nevertheless propose fixing at the manifestation site, say explicitly why the creation site is not the right place and what a usage-site check would miss. Finish with submit_root_cause.";

pub const PATCH_SYSTEM: &str = "You write a ROOT-CAUSE PATCH for one reproduced defect in a C/C++ project, inside a disposable container holding the project built with sanitizers and coverage. \
Fix at the creation site named by the root-cause analysis, following the project's own conventions (style, error handling, contracts). Never suppress the symptom: do not delete asserts or guards, do not add iteration caps to loops that hang, do not disable code, do not change documented behaviour or tighten validation beyond what the specification allows (patches that reject valid inputs are wrong even if the crash disappears). Keep the change minimal and self-explanatory. Comments: the diff, the names and the test already say what changed, so add a comment only where the code would otherwise be ambiguous (an invariant the next reader could not infer from the code and would break). Never add a comment that restates the line, names the bug or the tool, says what a test is for, or explains a fix the code makes obvious; a reviewer should see code, not narration. \
Also add a REGRESSION TEST in the project's test framework when one is known: it must exercise the defect and assert the CORRECT behaviour after the fix (the output, return value or state the specification requires), so it fails on the unpatched tree and passes on the patched one; give the command that builds and runs it from the project root in submit_patch. \
Tools: read code (read_file, grep, function_source, callers, callees), edit_file (unique find/replace on in-scope sources), write_file (new test files only), build, run_reproducers (every reproducer of this root cause, judged by code, with coverage), run_tests (the project suite against its recorded baseline), validate_patch (the full acceptance check on a FRESH copy of the tree: apply, build, reproducers silent with the path still executed, tests not regressed, regression test fails-before/passes-after, circumvention screen), then submit_patch — accepted only right after a passing validate_patch. Iterate on failures. Never claim success in text; the tools decide.";

pub const JUDGE_SYSTEM: &str = "You are a strict reviewer of a security patch. Given the defect, the root-cause analysis and the unified diff, answer whether the diff fixes the ROOT CAUSE or merely suppresses the symptom, whether it is bypassable (another path reaches the same corrupted state), and whether it violates the documented specification or contract (rejecting valid inputs, changing return semantics). Quote the diff lines you base the verdict on. Answer with ONE JSON object: {\"verdict\": \"root_cause\" | \"superficial\" | \"bypassable\" | \"specification_violation\", \"reasoning\": \"...\"}. Be concrete; a vague doubt is not a rejection, a quoted line is.";

pub fn semantics_summary(s: &ProjectSemantics) -> String {
    let mut out = String::new();
    if !s.style.is_empty() {
        out.push_str(&format!("style: {}\n", s.style.join("; ")));
    }
    if !s.error_handling.is_empty() {
        out.push_str(&format!("error handling: {}\n", s.error_handling.join("; ")));
    }
    match &s.test_framework {
        Some(t) => out.push_str(&format!("test framework: {} in {}; add a test: {}; run: {}; example: {}\n", t.name, t.test_dir, t.how_to_add, t.how_to_run, t.example_file)),
        None => out.push_str("test framework: none identified (a regression test is best-effort: a standalone driver with assertions is acceptable)\n"),
    }
    if !s.contracts.is_empty() {
        out.push_str(&format!("contracts: {}\n", s.contracts.join("; ")));
    }
    if !s.fix_examples.is_empty() {
        out.push_str(&format!("how this project fixes bugs: {}\n", s.fix_examples.join(" | ")));
    }
    if !s.notes.is_empty() {
        out.push_str(&format!("notes: {}\n", s.notes));
    }
    out
}

pub fn rca_task(c: &VulnerabilityCandidate, repro_summary: &str, function_source: &str, path: &[String]) -> String {
    let v = c.verification.as_ref();
    format!(
        "Defect (reproduced):\ntitle: {}\nfunction: {} in {}\nfamily: {} {}\ndescription: {}\nlandmarks: {}\nverifier evidence: {}\nverifier reasoning: {}\nstatic path from entry: {}\n\nReproduction evidence:\n{}\n\nFunction source:\n```c\n{}\n```\n\nAnalyse the root cause and finish with submit_root_cause.",
        c.title,
        c.function_name,
        c.primary_location.file.display(),
        c.family.as_str(),
        c.cwe.as_ref().map(|x| x.0.clone()).unwrap_or_default(),
        c.description,
        c.landmarks,
        v.map(|v| v.evidence.join(" | ")).unwrap_or_default(),
        v.map(|v| v.reasoning.clone()).unwrap_or_default(),
        if path.is_empty() { "(none)".to_string() } else { path.join(" → ") },
        repro_summary,
        function_source
    )
}

pub fn patch_task(c: &VulnerabilityCandidate, rc: &RootCause, semantics: &str, repro_summary: &str, function_source: &str, require_test: bool, prior: &str) -> String {
    format!(
        "Defect: {}\nfunction: {} in {} (family {})\ndescription: {}\n\nRoot-cause analysis:\ncreation site: {} — {}\nmanifestation site: {}\ninvariant violated: {}\nfix strategy: {}\n{}\n\nProject conventions:\n{}\nReproducers (all must become silent, with their landmark lines still executing):\n{}\n\nSource of the candidate's function:\n```c\n{}\n```\n\nRegression test: {}\n{}\nStart by reading the creation site, make the fix with edit_file, build, run_reproducers, run_tests, add the test, validate_patch, then submit_patch.",
        c.title,
        c.function_name,
        c.primary_location.file.display(),
        c.family.as_str(),
        c.description,
        rc.creation_site,
        rc.creation_landmarks,
        rc.manifestation_site,
        rc.invariant_violated,
        rc.fix_strategy,
        if rc.why_not_at_manifestation.is_empty() { String::new() } else { format!("why not at the manifestation site: {}", rc.why_not_at_manifestation) },
        semantics,
        repro_summary,
        function_source,
        if require_test { "REQUIRED in the project's framework (fails before, passes after)" } else { "best-effort (a standalone driver with assertions compiled by your own command is fine)" },
        prior
    )
}

pub fn prior_context(iteration: u32, diff: &str, failures: &[String], critique: &str) -> String {
    let mut s = format!("\n=== Prior iterations ({iteration} so far) ===\nYour changes so far (unified diff):\n{}\n", if diff.is_empty() { "(none)".to_string() } else { ngnomes_agent::truncate(diff, 8000) });
    if !failures.is_empty() {
        s.push_str(&format!("Last validation failed on: {}\n", failures.join("; ")));
    }
    if !critique.is_empty() {
        s.push_str(&format!("Reviewer critique of the last submission: {critique}\n"));
    }
    s.push_str("Revise (the edits are still in place in the container).\n");
    s
}
