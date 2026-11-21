//! Prompt text for Layer 5.

use ngnomes_core::domain::{BuildProfile, ProjectSemantics, RootCause, SourceInventory, TestConventions, VulnerabilityCandidate};

use crate::suite::SuitePlan;

pub const SEMANTICS_SYSTEM: &str = "You study ONE C/C++ project to learn how its maintainers would want a bug fix written. Report only what you can see in the tree: formatting and naming conventions (indentation, braces, prefixes, comment style), how errors are handled and reported (return codes, goto cleanup, allocation hooks, logging macros), documented API contracts that bear on fixes (ownership, NULL tolerance, length/size semantics), and how the project fixed bugs before (git history when available, CHANGELOG/NEWS otherwise). How the project tests itself is studied separately; leave it out. Use list_dir, read_file, grep and git_history, then finish with submit_semantics. Do not invent; leave a field empty if the tree does not show it.";

pub const TESTS_SYSTEM: &str = "You study ONE C/C++ project to learn how its maintainers write, organise and wire their tests, so that a regression test for a bug fix can be added exactly where and how they would add it. \
Find every test suite the project's test command runs: C unit or API tests registered in a runner, data-driven tests (input files with expected outputs), script-driven tests. For each suite record: which source files, features and kinds of defect it covers; the existing test source files a new test is appended to, and the directories that hold its tests and data; exactly how a test is appended to an existing file (the shape of a test, its naming, where it is registered so the runner executes it, the helpers and assertion macros tests use, anything every test must do); when the project adds a new test file instead, how that file is named and which build and runner files must list it; and one short, representative existing test copied verbatim from its file. \
Read the test sources and the build wiring themselves, for every build system the tree carries; documentation alone is not enough. list_dir, read_file and grep reach the whole tree. Leave out fuzz harnesses, benchmarks and generated tests. Report only what the tree shows: submit_test_conventions refuses a record whose paths do not exist or whose example is not in the file it names. If the tree has no tests, submit an empty list and say so in notes.";

pub const RCA_SYSTEM: &str = "You perform ROOT-CAUSE ANALYSIS for one reproduced defect in a C/C++ project, before any patch is written. Distinguish the CREATION site (where the invalid state — wrong size, stale pointer, unchecked value, broken invariant — is first formed) from the MANIFESTATION site (where the sanitizer or assertion fires). Developer fixes go at the creation site; bolting a check onto the manifestation site suppresses the symptom and leaves related paths broken. Use the reproducer, the sanitizer report (allocation/free histories), coverage, the verifier's evidence, object lifespans, callers/callees and the source. When the faulting code trusts a struct field (a length, a cursor, a flag, a pointer), ask field_flow which functions write it: the producer that left it wrong is the creation site more often than the consumer that tripped over it. State the invariant that is violated and the fix strategy at the creation site; if you nevertheless propose fixing at the manifestation site, say explicitly why the creation site is not the right place and what a usage-site check would miss. Finish with submit_root_cause.";

pub const PATCH_SYSTEM: &str = "You write a ROOT-CAUSE PATCH for one reproduced defect in a C/C++ project, inside a disposable container holding the project built with sanitizers and coverage. \
Fix at the creation site named by the root-cause analysis, following the project's own conventions (style, error handling, contracts) and the rules its documents state for a change; the fix and the test must both pass the project's own lint where it has one. Never suppress the symptom: do not delete asserts or guards, do not add iteration caps to loops that hang, do not disable code, do not change documented behaviour or tighten validation beyond what the specification allows (patches that reject valid inputs are wrong even if the crash disappears). Keep the change minimal and self-explanatory. Comments: the diff, the names and the test already say what changed, so add a comment only where the code would otherwise be ambiguous (an invariant the next reader could not infer from the code and would break). Never add a comment that restates the line, names the bug or the tool, says what a test is for, or explains a fix the code makes obvious; a reviewer should see code, not narration. \
Also add a REGRESSION TEST the way this project writes its tests. The task lists the project's suites: what each covers, where its tests live, how one is added, and a real test to imitate. Put the test in the suite that covers the defect: append it to the existing test file for that area and register it as the neighbouring tests are registered; create a new file only where the conventions call for one, and wire it in exactly as they say. Read the tests around the place you add to and match their helpers, naming and assertion style, so the test reads as one of theirs. It must exercise the defect and assert the CORRECT behaviour after the fix (the output, return value or state the specification requires), so it fails on the unpatched tree and passes on the patched one. Never change or remove an existing test: the project's tests are the specification the fix is held to. The project's own test command decides the test; a standalone driver with its own command is for projects without a suite, or after validate_patch showed that the suite cannot detect this defect. \
Tools: read code (read_file, grep, function_source, callers, callees), edit_file (unique find/replace on in-scope sources; additions to existing test files and to the files that register tests), write_file (new test files only), build, run_reproducers (every reproducer of this root cause, judged by code, with coverage), run_tests (the project suite on the patched build, your test included, against its result on the unpatched tree), run_lint (the project's own source checks on your edits), validate_patch (the full acceptance check on a FRESH copy of the tree: apply, build, lint clean, reproducers silent with the path still executed, tests not regressed, regression test fails-before/passes-after, circumvention screen), then submit_patch — accepted only right after a passing validate_patch. Iterate on failures. Never claim success in text; the tools decide.";

pub const JUDGE_SYSTEM: &str = "You are a strict reviewer of a security patch. Given the defect, the root-cause analysis and the unified diff, answer whether the diff fixes the ROOT CAUSE or merely suppresses the symptom, whether it is bypassable (another path reaches the same corrupted state), and whether it violates the documented specification or contract (rejecting valid inputs, changing return semantics). Quote the diff lines you base the verdict on. Answer with ONE JSON object: {\"verdict\": \"root_cause\" | \"superficial\" | \"bypassable\" | \"specification_violation\", \"reasoning\": \"...\"}. Be concrete; a vague doubt is not a rejection, a quoted line is.";

pub fn semantics_summary(s: &ProjectSemantics) -> String {
    let mut out = String::new();
    if !s.style.is_empty() {
        out.push_str(&format!("style: {}\n", s.style.join("; ")));
    }
    if !s.error_handling.is_empty() {
        out.push_str(&format!("error handling: {}\n", s.error_handling.join("; ")));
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

/// What the project's own documents ask of a change, and the lint the
/// patch is held to.
pub fn guidelines_summary(g: &ngnomes_core::domain::ProjectGuidelines, lint: &ngnomes_guidelines::lint::LintPlan) -> String {
    let mut out = String::new();
    let rules = ngnomes_guidelines::rules_text(g, &["code_style", "contribution"]);
    if !rules.is_empty() {
        out.push_str(&format!("The project's own rules for a change (from its documents; they take precedence over the conventions inferred above):\n{rules}"));
    }
    if !lint.checks.is_empty() {
        out.push_str(&format!("The project's lint: {}. validate_patch refuses a patch, test files included, for which it reports anything it does not report on the unpatched tree; check with run_lint.\n", lint.describe()));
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

/// The task for the test-conventions agent: what Layer 1 already knows
/// about running the tests, and where the scan is about to patch.
pub fn tests_task(root: &std::path::Path, inventory: &SourceInventory, profile: &BuildProfile, areas: &[String]) -> String {
    let list = |v: &[std::path::PathBuf]| if v.is_empty() { "none".to_string() } else { v.iter().take(40).map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(", ") };
    let suite = if profile.test.is_empty() {
        "The build profile has no test command.".to_string()
    } else {
        let baseline = profile.test_baseline.as_ref().map(|b| format!("{}; output tail:\n{}", if b.passed { "it passes on the unpatched tree" } else { "it fails on the unpatched tree" }, ngnomes_agent::truncate(&b.output_tail, 2500))).unwrap_or_else(|| "its result is not recorded".into());
        format!("The project's test command (found and run by the build layer): `{}`; {baseline}", profile.test.join(" && "))
    };
    format!(
        "Project root: {}\nBuild system: {}; build commands: {}\nBuild files: {}\nEvidence files (docs, CI): {}\n{suite}\n\nBug fixes are about to be written for defects in: {}. Make sure the suites that test these files are in your record, with the test file a fix for each would be added to.\n\nStart with list_dir on the root, find the test directories and test programs, read how the build files wire them, read at least one test file per suite, then submit_test_conventions.",
        root.display(),
        profile.build_system,
        profile.plain.configure.iter().chain(profile.plain.build.iter()).cloned().collect::<Vec<_>>().join(" && "),
        list(&inventory.build_files),
        list(&inventory.evidence),
        if areas.is_empty() { "(not known yet)".to_string() } else { areas.iter().take(30).cloned().collect::<Vec<_>>().join(", ") }
    )
}

/// The patch agent's view of the project's tests: where a regression
/// test goes, how it is written, and what decides it.
pub fn tests_summary(t: &TestConventions, suite: &SuitePlan, required: bool) -> String {
    if !t.known() {
        return format!("The project's test conventions are not known ({}). A regression test is best-effort: a standalone driver with assertions, compiled and run by your own regression_test_command, is fine.\n", if t.notes.is_empty() { "no record" } else { t.notes.as_str() });
    }
    let mut out = String::new();
    for s in &t.suites {
        out.push_str(&format!("- suite `{}`{}: covers {}\n", s.name, if s.kind.is_empty() { String::new() } else { format!(" ({})", s.kind) }, s.covers));
        if !s.files.is_empty() {
            out.push_str(&format!("  test files to append to: {}\n", s.files.join(", ")));
        }
        if !s.dirs.is_empty() {
            out.push_str(&format!("  test directories: {}\n", s.dirs.iter().map(|d| format!("{d}/")).collect::<Vec<_>>().join(", ")));
        }
        out.push_str(&format!("  adding a test: {}\n", s.add_test));
        if !s.new_file.is_empty() {
            out.push_str(&format!("  a new test file: {}\n", s.new_file));
        }
        if !s.registration.is_empty() {
            out.push_str(&format!("  a new test file is registered in: {} (add lines only; in a build file every added line must name the new file)\n", s.registration.join(", ")));
        }
        if !s.example.snippet.is_empty() {
            out.push_str(&format!("  an existing test, from {}:\n```c\n{}\n```\n", s.example.file, ngnomes_agent::truncate(&s.example.snippet, 2500)));
        }
    }
    if !t.notes.is_empty() {
        out.push_str(&format!("notes: {}\n", t.notes));
    }
    out.push_str(&match (suite.decides_regression(), required) {
        (true, true) => format!("REQUIRED, in one of these suites. The project's own test command decides it ({}): with your test changes alone on the unpatched tree it must fail, on the patched tree it must pass. Call validate_patch without a command.\n", suite.describe()),
        (true, false) => format!("Preferred in one of these suites, decided by the project's test command ({}); call validate_patch without a command.\n", suite.describe()),
        (false, true) => format!("REQUIRED. The project's test command cannot decide it here ({}), so give validate_patch a regression_test_command that builds and runs your test (fails before, passes after); still write the test in the project's suite and style.\n", suite.describe()),
        (false, false) => "Best-effort; write it in the project's suite and style where you can.\n".to_string(),
    });
    out
}

pub fn patch_task(c: &VulnerabilityCandidate, rc: &RootCause, semantics: &str, repro_summary: &str, function_source: &str, tests: &str, prior: &str) -> String {
    format!(
        "Defect: {}\nfunction: {} in {} (family {})\ndescription: {}\n\nRoot-cause analysis:\ncreation site: {} — {}\nmanifestation site: {}\ninvariant violated: {}\nfix strategy: {}\n{}\n\nProject conventions:\n{}\nReproducers (all must become silent, with their landmark lines still executing):\n{}\n\nSource of the candidate's function:\n```c\n{}\n```\n\nRegression test, the way this project tests:\n{}{}\nStart by reading the creation site, make the fix with edit_file, build, run_reproducers, read the test file you will add to, add the test, run_tests, validate_patch, then submit_patch.",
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
        tests,
        prior
    )
}

/// The task addition for a patch that is written again because its new
/// files carry names another patch of the scan uses.
pub fn collision_context(prior_diff: &str, colliding: &[String]) -> String {
    format!(
        "\n=== This defect already has an accepted patch ===\nIts new file(s) {} carry names another accepted patch of this scan also creates, so the two cannot be applied to the same tree. Make the SAME fix and the SAME regression test again, changing only the names: give every new file a name no patch uses (write_file refuses a taken one and lists them) and adjust whatever refers to the name (registration lines, identifiers derived from it, data files). Do not redesign the fix. The accepted patch:\n{}\n",
        colliding.join(", "),
        ngnomes_agent::truncate(prior_diff, 14_000)
    )
}

/// What the last step of an iteration asks for: the next one is given
/// the diff, the failures, the last validation report and these notes.
pub const CLOSING: &str = "This is the last step of this iteration. Unless you submit now, reply in text with notes for the next iteration, which starts afresh with your diff, the failures, the last validation report and these notes: the root cause as you now see it, what the last build, run or validation showed, and what to change next.";

pub fn prior_context(iteration: u32, diff: &str, failures: &[String], report: &str, handover: &str, critique: &str) -> String {
    let mut s = format!("\n=== Prior iterations ({iteration} so far) ===\nYour changes so far (unified diff):\n{}\n", if diff.is_empty() { "(none)".to_string() } else { ngnomes_agent::truncate(diff, 8000) });
    if !failures.is_empty() {
        s.push_str(&format!("Last validation failed on: {}\n", failures.join("; ")));
    }
    // What the failure looked like, not only its name: the compiler
    // error, the signal that still fired, the test that went red.
    if !report.trim().is_empty() {
        s.push_str(&format!("Report of the last validation run (edits made after it are not reflected):\n{}\n", ngnomes_agent::truncate(report, 5000)));
    }
    if !handover.trim().is_empty() {
        s.push_str(&format!("Where the last iteration said it stopped (its own account, unverified):\n{}\n", ngnomes_agent::truncate(handover, 2500)));
    }
    if !critique.is_empty() {
        s.push_str(&format!("Reviewer critique of the last submission: {critique}\n"));
    }
    s.push_str("Revise (the edits are still in place in the container).\n");
    s
}
