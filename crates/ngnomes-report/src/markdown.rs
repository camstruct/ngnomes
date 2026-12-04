//! Report assembly by code: the advisory layout in Markdown, the scan
//! index, and the per-report directory contents.

use ngnomes_core::domain::{DisclosureReport, Patch, ReportClass, Reproducer, Trigger, Verdict, VulnerabilityCandidate};

pub struct Facts<'a> {
    pub report: &'a DisclosureReport,
    pub candidate: &'a VulnerabilityCandidate,
    pub reproducer: Option<&'a Reproducer>,
    pub patch: Option<&'a Patch>,
    /// Name credited as the discoverer (`report.credit`, else the operator).
    pub operator: &'a str,
    pub disclosure_days: u32,
    /// The sanitized project build the reproducer ran against (configure
    /// and build commands, flags spelled out), for the proof of concept.
    pub sanitized_build: Vec<String>,
    pub cluster_members: usize,
    /// Operator guidance that applied to this finding (scan-wide or its cluster).
    pub guidance: Vec<(String, String)>,
    /// What the project's own documents ask of a vulnerability report.
    pub project_rules: &'a [ngnomes_core::domain::GuidelineRule],
    /// The input a fuzzing campaign found, as the report ships it: its raw
    /// file under `reproducer/` and its size in bytes.
    pub fuzz_input: Option<(String, usize)>,
}

fn date(ts: i64) -> String {
    // UTC date without a datetime dependency.
    let days = ts.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

// Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Who decides the trigger, in a report's words.
pub fn trigger_words(t: Trigger) -> &'static str {
    match t {
        Trigger::Input => "input data alone",
        Trigger::Caller => "the calling application",
        Trigger::Fault => "a failure of the environment (an allocation or a system call that fails)",
        Trigger::Unknown => "not established",
    }
}

pub fn report_markdown(f: &Facts) -> String {
    let r = f.report;
    let c = f.candidate;
    let class = r.class.unwrap_or_else(|| crate::severity::classify(c, f.reproducer));
    let reasons = if r.class.is_some() { r.class_reasons.clone() } else { crate::severity::bug_reasons(c, f.reproducer) };
    let mut s = String::new();
    s.push_str(&format!("# {} — {}\n\n", r.identifier, r.title));
    // A bug is not embargoed: it goes to the project like any other fix.
    let status = match (class, r.coordinated_disclosure) {
        (ReportClass::Vulnerability, true) => "DRAFT — coordinated disclosure; embargoed until the maintainers respond; do not post publicly",
        (ReportClass::Bug, _) => "DRAFT — a bug report: goes to the project the way its ordinary fixes do",
        _ => "DRAFT",
    };
    s.push_str(&format!("**Discovered by** {} with nGnomes · **Class** {} · **Status** {} · **CWE** {}\n\n", f.operator, crate::severity::class_label(class), status, if r.cwes.is_empty() { "unclassified".to_string() } else { r.cwes.join(", ") }));
    s.push_str("## Description\n\n");
    s.push_str(r.description.trim());
    s.push_str("\n\n");
    // A logic defect is a defect against a rule: the rule is shown as
    // the project wrote it, by code, not paraphrased by a model.
    if let Some(v) = c.verification.as_ref().filter(|v| !v.rule.is_empty()) {
        s.push_str("The rule this behaviour breaks, as the project states it:\n\n");
        for q in &v.rule {
            s.push_str(&format!("> {}\n>\n> — `{}`\n\n", q.quote.split_whitespace().collect::<Vec<_>>().join(" "), q.file));
        }
    }
    s.push_str("## Severity\n\n");
    s.push_str(&format!("**{}** (triage severity computed from the observed signal, who decides the trigger and how the reproducer reaches it; CVSS: not assessed). Evidence level: {}.", crate::severity::label(r.severity), crate::severity::evidence_label(r.evidence_level)));
    if c.verification.is_some() {
        s.push_str(&format!(" Trigger decided by: {}. Verifier's own rating: {:?}.", trigger_words(c.decided_by()), c.severity));
    }
    if let Some(m) = f.reproducer.and_then(|rep| rep.allocation_failure_injected.as_deref()) {
        s.push_str(&format!(" The trigger requires an allocation failure: the reproducer injects one (`{m}`), so the defect lies on an out-of-memory path and the severity is one step lower than the signal alone would give."));
    }
    s.push_str("\n\n");
    match class {
        ReportClass::Vulnerability => s.push_str("Classed as a vulnerability: the verifier found that input data alone reaches the defect, the reproducer drives the project through its interface only, and nothing in the project's security policy was found to exclude it.\n\n"),
        ReportClass::Bug => {
            s.push_str("Classed as a bug, not as a vulnerability:\n\n");
            for why in &reasons {
                s.push_str(&format!("- {why}\n"));
            }
            s.push('\n');
        }
    }
    // The line between a bug and a vulnerability is the project's: its
    // own words, by code, not a paraphrase.
    if let Some(v) = c.verification.as_ref().filter(|v| !v.policy.is_empty()) {
        s.push_str("What the project's security policy says:\n\n");
        for q in &v.policy {
            s.push_str(&format!("> {}\n>\n> — `{}`\n\n", q.quote.split_whitespace().collect::<Vec<_>>().join(" "), q.file));
        }
    }
    if let Some(cfg) = c.verification.as_ref().map(|v| v.configuration.trim()).filter(|t| !t.is_empty()) {
        s.push_str(&format!("Affected configuration: {cfg}.\n\n"));
    }
    if let Some(a) = f.reproducer.and_then(|rep| rep.approach.as_ref()).filter(|a| !a.interface_writes.is_empty()) {
        s.push_str(&format!("The reproducer sets {} directly, in structures the interface itself defines. Whether an application may do that is for the interface's documentation to say; it was not judged here.\n\n", a.interface_writes.iter().map(|w| format!("`{w}`")).collect::<Vec<_>>().join(", ")));
    }
    s.push_str("## Timeline\n\n");
    s.push_str(&format!("- {} — discovered (static analysis, verified)\n", date(c.created_at)));
    if let Some(rep) = f.reproducer {
        s.push_str(&format!("- {} — reproduced ({}){}\n", date(rep.created_at), rep.signature.as_ref().map(|g| format!("{} {}", g.tool, g.kind)).unwrap_or_else(|| format!("{:?}", rep.outcome)), if rep.found_by_campaign() { ", input found by a fuzzing campaign" } else { "" }));
    }
    if let Some(p) = f.patch {
        s.push_str(&format!("- {} — patch {}\n", date(p.created_at), if p.validation.is_accepted() { "validated" } else { "attempted, not accepted" }));
    }
    s.push_str(&format!("- {} — report drafted\n- planned public disclosure: {} days after notifying the maintainers, earlier by agreement\n\n", date(r.created_at), f.disclosure_days));
    s.push_str("## Affected Products\n\n");
    s.push_str("| Project | Commit / tree | File | Function |\n|---|---|---|---|\n");
    s.push_str(&format!("| {} | {} | `{}` | `{}` |\n\n", r.project, r.commit.clone().unwrap_or_else(|| format!("tree {}", &r.tree_hash[..12.min(r.tree_hash.len())])), r.file, r.function));
    if f.cluster_members > 1 {
        s.push_str(&format!("The same root cause was confirmed at {} call sites; this report covers the representative.\n\n", f.cluster_members));
    }
    s.push_str("## Proof of Concept\n\n");
    match f.reproducer {
        Some(rep) => {
            let flags = ngnomes_repro::portable::flags_for(&rep.sanitizer);
            let repeats = if rep.not_self_contained {
                "These files and commands do not rebuild the reproducer on their own: when the reproduction was confirmed, run from them alone in an emptied directory, its build or its run failed, so the signal was not repeated from them, and the run that showed it executed something they did not make. Build and run it from them in the sanitized build before relying on it."
            } else if rep.flaky {
                "The signal did not repeat on every run (flaky)."
            } else if rep.unconfirmed {
                "The confirmation run showed nothing either way (it did not finish, or what it was to show could not be taken): the signal was not seen again, nor shown not to repeat. Run it again before relying on it."
            } else {
                "The signal repeats on a confirmation run."
            };
            s.push_str(&format!("Reproducer files are in `reproducer/`. {repeats} Commands are relative to the project root.\n\n"));
            if !f.sanitized_build.is_empty() {
                s.push_str(&format!("Project built with sanitizers ({}):\n\n```\n{}\n```\n\n", rep.sanitizer, f.sanitized_build.join("\n")));
            }
            s.push_str(&format!("Reproducer (compiler flags `{}`):\n\n```\n{}\n```\n\n", flags, ngnomes_repro::portable::record_commands(rep, &flags)));
            if let Some(g) = &rep.signature {
                s.push_str(&format!("Observed: `{}`", g.headline.trim()));
                if !g.frames.is_empty() {
                    s.push_str(&format!(" — frames: {}", g.frames.iter().take(4).map(|x| format!("`{x}`")).collect::<Vec<_>>().join(" ← ")));
                }
                match g.tool.as_str() {
                    ngnomes_repro::observe::TOOL if g.kind == "access-after-release" => s.push_str(". No sanitizer reports this use: the block was given back to the project's own allocator, not to `free()`, so the memory is still allocated. It was observed with a hardware watchpoint under gdb, set on the block when the release function returned and lifted when the allocator handed the block out again; the control run releases a block the same way and nothing touches it. The record is in `evidence/observation.txt`.\n\n"),
                    ngnomes_repro::observe::TOOL => s.push_str(". No sanitizer reports this write: it stays inside memory the process owns, where AddressSanitizer keeps no guard. It was observed with a hardware write watchpoint under gdb, on the bytes next to the object, and the control run (the same program on an input that fits) reaches the same watch without it. The record is in `evidence/observation.txt`.\n\n"),
                    ngnomes_repro::observe::BREAKPOINT => s.push_str(". Nothing is corrupted until such a format holds a conversion, so no sanitizer reports it. It was observed under gdb with breakpoints on the C library's formatted-output functions: the format handed to one of them carries a canary that the reproducer supplied as data. The record is in `evidence/observation.txt`.\n\n"),
                    ngnomes_repro::observe::PEER => s.push_str(". No memory is corrupted, so no sanitizer reports it. It was observed by a loopback peer run next to the reproducer: the reproducer is given the address of one listener and sets a canary as the credential for it; a second listener on another loopback host, whose address the reproducer is not given and which the first listener named to the target (in its greeting or a reply it sent), receives that credential. That the target took the address from what the first listener sent, and not from the reproducer, is for a reader to check in the reproducer's source in `reproducer/`. The record is in `evidence/observation.txt`.\n\n"),
                    ngnomes_repro::outcome::TIMEOUT_TOOL => {
                        let held = if ngnomes_repro::hang::locking(f.candidate) { "on a thread blocked acquiring a lock at the limit, which gained less than half the processor time of that gap or was spinning on a spin lock" } else { "on a thread that ran on the processor for at least half of it, or, where the stacks say so, one blocked acquiring a lock the verifier quoted" };
                        s.push_str(&format!(". No sanitizer reports a hang. The harness ran the reproducer under gdb, stopped it twice (a gap before its time limit, and at it) and took the stack of each of its threads each time (the first 1024), with the processor time each thread gained between the stops: the hang is a call into the project that did not return in that gap, {held}. The stacks, and what each thread was doing, are in `evidence/hang-stacks.txt`.\n\n"));
                    }
                    _ => s.push_str(". Sanitizer report in `evidence/`.\n\n"),
                }
            }
            if let Some(c) = rep.matched_campaign() {
                s.push_str(&campaign_paragraph(c, f.fuzz_input.as_ref()));
            }
            if let Some(by_hand) = ngnomes_repro::observe::by_hand(rep, "reproducer") {
                let mut needs = Vec::new();
                if by_hand.files.iter().any(|(n, _)| *n == "peer.c") {
                    needs.push("`reproducer/peer.c` is the loopback peer: it answers with the bytes in `reproducer/peer-spec.txt`, records what it receives in `peer.log` (hex) and `received-N.bin`, and interprets nothing");
                }
                if by_hand.files.iter().any(|(n, _)| *n == "observer.py") {
                    needs.push("`reproducer/observer.py` runs in gdb (with Python scripting), only sets the watchpoint or breakpoints named in `reproducer/observe-spec.json` and writes what it saw to `trigger.json`");
                }
                s.push_str(&format!("To repeat it by hand: {}.\n\n```\n{}\n```\n\n", needs.join("; "), by_hand.commands));
            }
            if rep.reachability.known {
                s.push_str(&format!("Coverage of the reproduced run: file executed, `{}` executed, landmark lines {:?} of {:?}.\n\n", r.function, rep.reachability.lines_reached, rep.reachability.lines_expected));
            }
        }
        None => s.push_str("Not reproduced; see the static evidence in `report.json`.\n\n"),
    }
    s.push_str("## Remediation\n\n");
    match f.patch {
        Some(p) if p.validation.is_accepted() => {
            s.push_str(&format!("`fix.patch` ({}) was validated: applies to a clean tree, builds, every reproducer is silent while the reproduced path still executes, the project's test suite shows no regression{}{}, and the diff passed the check-circumvention screen and an independent review for root-cause fixing.\n\n", p.files_changed.iter().map(|x| format!("`{x}`")).collect::<Vec<_>>().join(", "), match (p.regression_test.is_some(), p.validation.regression_test_kind) {
                (true, Some(ngnomes_core::domain::RegressionKind::ProjectSuite)) => ", and the regression test added to the project's own suite fails before and passes after the fix",
                (true, Some(ngnomes_core::domain::RegressionKind::Standalone)) => ", and the added regression test, a standalone driver outside the project's suite, fails before and passes after the fix",
                (true, None) => ", and the added regression test fails before and passes after the fix",
                (false, _) => "",
            }, if p.validation.lint_clean == Some(true) { ", the project's own lint reports nothing new" } else { "" }));
            if !p.rationale.trim().is_empty() {
                s.push_str(&format!("{}\n\n", p.rationale.trim()));
            }
            if let Some(rc) = &p.root_cause {
                s.push_str(&format!("Root cause: {} (creation site `{}`; manifests in `{}`).\n\n", rc.invariant_violated.trim(), rc.creation_site, rc.manifestation_site));
            }
            if !p.validation.further_signals.is_empty() {
                s.push_str(&format!("With this defect fixed, the reproducer ran on and raised a further signal in code the patch does not touch; it is recorded as a separate candidate and is not part of this report: {}.\n\n", p.validation.further_signals.iter().map(|t| format!("\"{t}\"")).collect::<Vec<_>>().join("; ")));
            }
        }
        // Not shipped (`crate::shipped_patch`): a patch that failed
        // validation is no fix to hand a maintainer.
        Some(p) => s.push_str(&format!("A patch was attempted but did not pass validation ({}), so none is included.\n\n", p.why_not_accepted())),
        None => s.push_str("No patch was produced.\n\n"),
    }
    if !r.duplicates.is_empty() {
        s.push_str("## Possibly Already Known\n\n");
        for d in &r.duplicates {
            s.push_str(&format!("- {} `{}`: {}\n", d.source, d.reference, d.excerpt));
        }
        s.push('\n');
    }
    if !f.project_rules.is_empty() {
        s.push_str("## Reporting to the Project\n\n");
        s.push_str("The project's own documents ask the following of a vulnerability report; check this advisory against them before it is sent:\n\n");
        for rule in f.project_rules {
            s.push_str(&format!("- {} ({})\n", rule.rule, if rule.source.starts_with("https://") { format!("<{}>", rule.source) } else { format!("`{}`", rule.source) }));
        }
        s.push('\n');
    }
    if !f.guidance.is_empty() {
        s.push_str("## Operator Guidance\n\n");
        s.push_str("The operator supplied the following notes to the agents during the scan; they informed the analysis but did not decide any outcome above:\n\n");
        for (target, text) in &f.guidance {
            s.push_str(&format!("- ({target}) {text}\n"));
        }
        s.push('\n');
    }
    s.push_str("## Credits\n\n");
    s.push_str(&format!("{}, with the nGnomes pipeline.\n\n", f.operator));
    s.push_str("## References\n\n");
    s.push_str("- `report.json` — the structured record (candidate, reproducer, patch, validation)\n- `reproducer/` — reproducer sources, each headed by its build and run commands\n");
    if f.reproducer.is_some_and(|rep| rep.found_by_campaign()) {
        s.push_str("- `reproducer/` also holds the fuzz harness, `ngnomes_replay.c` and the input the campaign found, as the hex file the replay reads and as raw bytes\n");
    }
    let shipped = crate::shipped_patch(f.patch).is_some();
    if shipped {
        s.push_str("- `fix.patch`, `tests/` — the patch and the regression test\n");
    }
    s.push_str(if shipped { "- `evidence/` — sanitizer report, run log, validation log\n" } else { "- `evidence/` — sanitizer report, run log\n" });
    if !r.screen_notes.is_empty() {
        s.push_str(&format!("\n_Facts screen notes: {}_\n", r.screen_notes.join("; ")));
    }
    s
}

/// How the input of a reproducer that replays a fuzzing campaign's find
/// was found, in the proof of concept: the harness, the campaign, the
/// build it ran against, the input's size, and what the replay is.
fn campaign_paragraph(c: &ngnomes_core::domain::FuzzCampaign, input: Option<&(String, usize)>) -> String {
    let harness = c.harness.rsplit('/').next().unwrap_or(&c.harness);
    let copy_of = if c.project_harness.is_empty() { String::new() } else { format!(" (a copy of the project's own `{}`)", c.project_harness) };
    let found = c.found.as_ref().map(|f| f.size as usize).unwrap_or(0);
    let shrunk = match input {
        Some((_, n)) if *n != found && found > 0 => format!("the crashing input ({found} bytes) was minimized to {n} bytes"),
        _ => format!("the crashing input ({found} bytes) is replayed as found"),
    };
    let raw = input.map(|(name, _)| format!(" The raw input is `reproducer/{name}`.")).unwrap_or_default();
    format!(
        "The input was found by a coverage-guided fuzzing campaign: libFuzzer ran the harness `reproducer/{harness}`{copy_of} for {} s ({} executions) against the project built with clang, AddressSanitizer, UndefinedBehaviorSanitizer and SanitizerCoverage; {shrunk}. `reproducer/ngnomes_replay.c` reads the input file and calls the harness once; the run above is that replay against the sanitized build, with AddressSanitizer's options as the campaign ran: leaks not looked for, and a request over {} MB failing and returning NULL.{raw}\n\n",
        c.seconds_run,
        ngnomes_repro::fuzz::grouped(c.executions),
        ngnomes_repro::fuzz::ALLOCATION_CAP_MB
    )
}

/// A cluster whose reproduction the provider's safeguards refused, as the
/// index lists it: its representative, how many others the cluster holds,
/// the last reproducer files, each by its name and where the store keeps
/// it, and whether a resume narrowed as this scan is
/// (`reproduction.only_functions`) leaves it as it is.
pub struct Refused {
    pub candidate: VulnerabilityCandidate,
    pub others: usize,
    pub files: Vec<(String, String)>,
    pub narrowed_out: bool,
}

/// A candidate set aside as documented behaviour, as the index lists it:
/// with the signal of the reproduction that showed it, where one did. No
/// advisory is written for it either way.
pub struct Documented {
    pub candidate: VulnerabilityCandidate,
    pub reproduced: Option<String>,
}

/// `INDEX.md` for the scan: vulnerabilities, then bugs, then the
/// confirmed candidates that were not reproduced, then the clusters the
/// provider's safeguards refused to reproduce, then what was set aside on
/// purpose (documented behaviour, misuse of the interface).
pub fn index_markdown(reports: &[(DisclosureReport, VulnerabilityCandidate)], unverified: &[VulnerabilityCandidate], documented: &[Documented], misuse: &[VulnerabilityCandidate], refused: &[Refused], scan: &str) -> String {
    let class_of = |r: &DisclosureReport, c: &VulnerabilityCandidate| r.class.unwrap_or_else(|| crate::severity::classify(c, None));
    let of = |class: ReportClass| {
        let mut v: Vec<&(DisclosureReport, VulnerabilityCandidate)> = reports.iter().filter(|(r, c)| class_of(r, c) == class).collect();
        v.sort_by(|a, b| b.0.severity.cmp(&a.0.severity).then_with(|| a.0.identifier.cmp(&b.0.identifier)));
        v
    };
    let (vulnerabilities, bugs) = (of(ReportClass::Vulnerability), of(ReportClass::Bug));
    let cell = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ").replace('|', "/");
    let mut s = format!("# nGnomes findings — scan {scan}\n\n");
    s.push_str(&format!("{} report(s): {} vulnerabilit{}, {} bug(s); {} confirmed candidate(s) not reproduced (unverified, listed below)", reports.len(), vulnerabilities.len(), if vulnerabilities.len() == 1 { "y" } else { "ies" }, bugs.len(), unverified.len()));
    if !refused.is_empty() {
        s.push_str(&format!("; {} cluster(s) whose reproduction the provider's safeguards refused, nothing concluded (listed below)", refused.len()));
    }
    s.push_str(".\n\n");
    let table = |s: &mut String, rows: &[&(DisclosureReport, VulnerabilityCandidate)]| {
        s.push_str("| Identifier | Severity | Evidence | Title | Location | Directory |\n|---|---|---|---|---|---|\n");
        for (r, _c) in rows {
            s.push_str(&format!("| {} | {} | {} | {} | `{}` `{}` | `{}` |\n", r.identifier, crate::severity::label(r.severity), crate::severity::evidence_label(r.evidence_level), r.title, r.file, r.function, r.directory));
        }
        s.push('\n');
    };
    if !vulnerabilities.is_empty() {
        s.push_str("## Vulnerabilities\n\nInput data alone reaches each of these through the project's interface.\n\n");
        table(&mut s, &vulnerabilities);
    }
    if !bugs.is_empty() {
        s.push_str("## Bugs\n\nReal and reproduced, and not shown to be reachable by input alone through the interface; each report says why. They go to the project as ordinary fixes.\n\n");
        table(&mut s, &bugs);
    }
    if !unverified.is_empty() {
        s.push_str("## Unverified candidates (statically confirmed, not reproduced)\n\n");
        s.push_str("| Priority | Family | Trigger | Title | Location | Verifier evidence |\n|---|---|---|---|---|---|\n");
        for c in unverified {
            s.push_str(&format!("| {} | {} | {} | {} | `{}` `{}` | {} |\n", c.priority, c.family.as_str(), c.decided_by().as_str(), c.title.replace('|', "/"), c.primary_location.file.display(), c.function_name, c.verification.as_ref().map(|v| v.evidence.first().cloned().unwrap_or_default()).unwrap_or_default().replace('|', "/").chars().take(120).collect::<String>()));
        }
        s.push('\n');
    }
    if !refused.is_empty() {
        s.push_str("## Refused by the provider (nothing concluded)\n\n");
        s.push_str("The provider's safeguards refused the reproduction of each of these clusters, and the refusals ended it: the candidate is neither reproduced nor shown not to reproduce. Set `reproduction.retry_refused = true` and resume the scan with `--only reproduction` to make them again once the model will take them; each new record takes the refused one's place. The files are where the store keeps them, relative to the data directory.");
        let narrowed = refused.iter().filter(|r| r.narrowed_out).count();
        if narrowed > 0 {
            s.push_str(&format!(" This scan narrows reproduction to the functions in `reproduction.only_functions`, and {narrowed} of these have their representative outside them: a resume makes those again once that list names their functions, or is empty."));
        }
        s.push_str("\n\n");
        s.push_str("| Verdict | Title | Location | Candidates | Last reproducer files |\n|---|---|---|---|---|\n");
        for r in refused {
            let c = &r.candidate;
            let verdict = match c.verdict() {
                Some(Verdict::Confirmed) => "confirmed",
                Some(Verdict::Plausible) => "plausible",
                Some(Verdict::Rejected) => "rejected",
                None => "unverified",
            };
            let files = if r.files.is_empty() { "none written".to_string() } else { r.files.iter().map(|(name, path)| format!("`{}` `{}`", cell(name), cell(path))).collect::<Vec<_>>().join(", ") };
            s.push_str(&format!("| {verdict} | {} | `{}` `{}` | {} | {files} |\n", cell(&c.title), c.primary_location.file.display(), c.function_name, r.others + 1));
        }
        s.push('\n');
    }
    if !documented.is_empty() {
        s.push_str("## Documented behaviour (not reported)\n\n");
        s.push_str("The trigger of each needs the application to break a rule the project's documentation states, so the library works as documented. No advisory is written for one, whatever a reproduction showed: listed for the record only, with the signal where a reproduction showed it.\n\n");
        s.push_str("| Title | Location | Documentation | Reproduction |\n|---|---|---|---|\n");
        for d in documented {
            let c = &d.candidate;
            let rule = c.verification.as_ref().and_then(|v| v.contract.first()).map(|q| format!("`{}`: \"{}\"", q.file, cell(&q.quote).chars().take(200).collect::<String>())).unwrap_or_default();
            let shown = d.reproduced.as_deref().map(|g| format!("reproduced ({})", cell(g))).unwrap_or_else(|| "not reproduced".into());
            s.push_str(&format!("| {} | `{}` `{}` | {rule} | {shown} |\n", cell(&c.title), c.primary_location.file.display(), c.function_name));
        }
        s.push('\n');
    }
    if !misuse.is_empty() {
        s.push_str("## Misuse of the interface (not reproduced, not reported)\n\n");
        s.push_str("Each is reached only by an application that uses the interface in a way it was not meant to be used. No rule against it was found in the documentation, so it is not documented behaviour, but a reproducer would have to misuse the interface itself and would show a fault no conforming application has. Set `reproduction.include_misuse` to reproduce these as hardening candidates.\n\n");
        s.push_str("| Title | Location | Verifier's reasoning |\n|---|---|---|\n");
        for c in misuse {
            s.push_str(&format!("| {} | `{}` `{}` | {} |\n", cell(&c.title), c.primary_location.file.display(), c.function_name, c.verification.as_ref().map(|v| cell(&v.reasoning).chars().take(200).collect::<String>()).unwrap_or_default()));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_index_lists_documented_behaviour_with_its_rule() {
        use ngnomes_core::domain::*;
        let v = Verification { verdict: Some(Verdict::Confirmed), api_misuse_only: true, contract: vec![ContractQuote { file: "doc/reference.html".into(), quote: "Parent parsers\n   must outlive subparsers.".into() }], ..Default::default() };
        let c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "Child freed after its parent".into(), cwe: None, family: CweFamily::Temporal, severity: Severity::Low, primary_location: CodeLocation { file: "lib/p.c".into(), line_start: 1, line_end: 1 }, function: None, function_name: "parser_free".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(v), priority: 1, triage: None, trigger: Default::default(), created_at: 0 };
        let rows = [super::Documented { candidate: c.clone(), reproduced: None }, super::Documented { candidate: VulnerabilityCandidate { title: "Child read after its parent".into(), ..c.clone() }, reproduced: Some("asan heap-use-after-free".into()) }];
        let index = super::index_markdown(&[], &[], &rows, &[], &[], "s");
        assert!(index.contains("## Documented behaviour (not reported)") && index.contains("No advisory is written for one, whatever a reproduction showed"), "{index}");
        assert!(index.contains("| Child freed after its parent | `lib/p.c` `parser_free` | `doc/reference.html`: \"Parent parsers must outlive subparsers.\" | not reproduced |"), "{index}");
        assert!(index.contains("| Child read after its parent | `lib/p.c` `parser_free` | `doc/reference.html`: \"Parent parsers must outlive subparsers.\" | reproduced (asan heap-use-after-free) |"), "{index}");
        assert!(!index.contains("## Unverified candidates"), "{index}");
        // Misuse with no rule against it in the documentation is listed apart, with the verifier's reason.
        let mut m = c.clone();
        m.verification.as_mut().unwrap().contract.clear();
        m.verification.as_mut().unwrap().reasoning = "only reachable when the\n caller frees the parent first".into();
        let index = super::index_markdown(&[], &[], &[], &[m], &[], "s");
        assert!(index.contains("## Misuse of the interface (not reproduced, not reported)") && index.contains("| Child freed after its parent | `lib/p.c` `parser_free` | only reachable when the caller frees the parent first |"), "{index}");
    }

    /// A cluster whose reproduction the provider's safeguards refused is
    /// listed apart, with how to make it again and where its last
    /// reproducer files are: it is not a candidate that did not reproduce.
    #[test]
    fn the_index_lists_refused_clusters_apart_with_their_last_files() {
        use ngnomes_core::domain::*;
        let candidate = |title: &str, verdict: Verdict| VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: title.into(), cwe: None, family: CweFamily::Spatial, severity: Severity::High, primary_location: CodeLocation { file: "lib/ev.c".into(), line_start: 1, line_end: 1 }, function: None, function_name: "wire_to_event".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(Verification { verdict: Some(verdict), ..Default::default() }), priority: 1, triage: None, trigger: Default::default(), created_at: 0 };
        let rows = [
            super::Refused { candidate: candidate("Wire count | trusted", Verdict::Confirmed), others: 1, files: vec![("repro.c".into(), "scans/s/artifacts/ab12".into()), ("run.sh".into(), "scans/s/artifacts/cd34".into())], narrowed_out: false },
            super::Refused { candidate: candidate("Length read past the event", Verdict::Plausible), others: 0, files: vec![], narrowed_out: true },
        ];
        let index = super::index_markdown(&[], &[], &[], &[], &rows, "s");
        assert!(index.contains("; 0 confirmed candidate(s) not reproduced (unverified, listed below); 2 cluster(s) whose reproduction the provider's safeguards refused, nothing concluded (listed below).\n"), "{index}");
        assert!(index.contains("## Refused by the provider (nothing concluded)") && index.contains("Set `reproduction.retry_refused = true` and resume the scan with `--only reproduction`"), "{index}");
        assert!(index.contains("This scan narrows reproduction to the functions in `reproduction.only_functions`, and 1 of these have their representative outside them"), "{index}");
        assert!(index.contains("| confirmed | Wire count / trusted | `lib/ev.c` `wire_to_event` | 2 | `repro.c` `scans/s/artifacts/ab12`, `run.sh` `scans/s/artifacts/cd34` |"), "{index}");
        assert!(index.contains("| plausible | Length read past the event | `lib/ev.c` `wire_to_event` | 1 | none written |"), "{index}");
        assert!(!super::index_markdown(&[], &[], &[], &[], &[], "s").contains("Refused by the provider"));
    }

    /// The first thing a maintainer decides is on the first line: a
    /// vulnerability or a bug, and for a bug why, in the project's own
    /// words where its policy says so.
    #[test]
    fn a_report_says_whether_it_is_a_vulnerability_or_a_bug_and_why() {
        use ngnomes_core::domain::*;
        let v = Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["q".into()], attacker_reachable: true, configuration: "built with debugging on".into(), policy: vec![ContractQuote { file: "SECURITY.md".into(), quote: "A crash that needs a debug build\n is a bug, not a vulnerability.".into() }], ..Default::default() };
        let c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "Trace buffer overrun".into(), cwe: None, family: CweFamily::Spatial, severity: Severity::Medium, primary_location: CodeLocation { file: "lib/trace.c".into(), line_start: 1, line_end: 1 }, function: None, function_name: "trace_line".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(v), priority: 1, triage: None, trigger: Default::default(), created_at: 0 };
        let mut rep = Reproducer::new(c.id);
        rep.outcome = ReproOutcome::SanitizerError;
        rep.expected_matched = true;
        rep.signature = Some(CrashSignature { tool: "asan".into(), kind: "stack-buffer-overflow".into(), ..Default::default() });
        rep.approach = Some(ReproApproach { interface_writes: vec!["trace.level".into()], ..Default::default() });
        let mut report = DisclosureReport::new(c.id, true);
        report.severity = crate::severity::compute(&c, Some(&rep));
        report.class = Some(crate::severity::classify(&c, Some(&rep)));
        report.class_reasons = crate::severity::bug_reasons(&c, Some(&rep));
        let facts = |report: &DisclosureReport, c: &VulnerabilityCandidate| super::report_markdown(&super::Facts { report, candidate: c, reproducer: Some(&rep), patch: None, operator: "op", disclosure_days: 90, sanitized_build: vec![], cluster_members: 1, guidance: vec![], project_rules: &[], fuzz_input: None });
        let md = facts(&report, &c);
        assert!(md.contains("· **Class** bug · **Status** DRAFT — a bug report: goes to the project the way its ordinary fixes do ·"), "{md}");
        assert!(md.contains("**MEDIUM** (triage severity") && md.contains("Trigger decided by: input data alone."), "{md}");
        assert!(md.contains("Classed as a bug, not as a vulnerability:\n\n- the project's own security policy does not treat a defect of this kind as a vulnerability\n\nWhat the project's security policy says:\n\n> A crash that needs a debug build is a bug, not a vulnerability.\n>\n> — `SECURITY.md`\n\nAffected configuration: built with debugging on.\n\nThe reproducer sets `trace.level` directly, in structures the interface itself defines."), "{md}");

        // The same defect with no policy against it: a vulnerability, embargoed, rated for input.
        let mut plain = c.clone();
        plain.verification.as_mut().unwrap().policy.clear();
        let mut report2 = DisclosureReport::new(plain.id, true);
        report2.severity = crate::severity::compute(&plain, Some(&rep));
        report2.class = Some(crate::severity::classify(&plain, Some(&rep)));
        let md = facts(&report2, &plain);
        assert!(md.contains("· **Class** vulnerability · **Status** DRAFT — coordinated disclosure; embargoed") && md.contains("**HIGH**") && md.contains("Classed as a vulnerability: the verifier found that input data alone reaches the defect"), "{md}");

        // The index keeps them apart, vulnerabilities first.
        report.identifier = "N-1".into();
        report2.identifier = "N-2".into();
        let index = super::index_markdown(&[(report, c), (report2, plain)], &[], &[], &[], &[], "s");
        let (v, b) = (index.find("## Vulnerabilities").unwrap(), index.find("## Bugs").unwrap());
        assert!(index.contains("2 report(s): 1 vulnerability, 1 bug(s)") && v < b && index[v..b].contains("| N-2 | HIGH |") && index[b..].contains("| N-1 | MEDIUM |"), "{index}");
    }

    /// A record whose files and commands do not rebuild its reproducer is
    /// reported as what it is: the signal was never tried again, so it is
    /// not called flaky, and its severity is the one its signal earns.
    #[test]
    fn a_reproducer_its_record_does_not_rebuild_is_said_to_be_one_not_flaky() {
        use ngnomes_core::domain::*;
        let c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "Event length trusted".into(), cwe: None, family: CweFamily::Spatial, severity: Severity::High, primary_location: CodeLocation { file: "src/ev.c".into(), line_start: 1, line_end: 9 }, function: None, function_name: "wire_to_event".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(Verification { verdict: Some(Verdict::Confirmed), evidence: vec!["q".into()], attacker_reachable: true, ..Default::default() }), priority: 1, triage: None, trigger: Default::default(), created_at: 0 };
        let mut rep = Reproducer::new(c.id);
        rep.outcome = ReproOutcome::SanitizerError;
        rep.expected_matched = true;
        rep.signature = Some(CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), ..Default::default() });
        let confirmed = crate::severity::compute(&c, Some(&rep));
        let md = |rep: &Reproducer| super::report_markdown(&super::Facts { report: &DisclosureReport::new(c.id, true), candidate: &c, reproducer: Some(rep), patch: None, operator: "op", disclosure_days: 90, sanitized_build: vec![], cluster_members: 1, guidance: vec![], project_rules: &[], fuzz_input: None });
        assert!(md(&rep).contains("The signal repeats on a confirmation run."));
        rep.not_self_contained = true;
        let text = md(&rep);
        assert!(text.contains("These files and commands do not rebuild the reproducer on their own") && text.contains("the signal was not repeated from them"), "{text}");
        assert!(!text.contains("flaky") && !text.contains("repeats on a confirmation run"), "{text}");
        assert_eq!(crate::severity::compute(&c, Some(&rep)), confirmed, "not lowered as a flaky one is");
        rep.not_self_contained = false;
        rep.flaky = true;
        assert!(md(&rep).contains("(flaky)") && crate::severity::compute(&c, Some(&rep)) < confirmed);
        // A confirmation that showed nothing either way: neither said to
        // repeat nor called flaky, and its severity is the signal's.
        rep.flaky = false;
        rep.unconfirmed = true;
        let text = md(&rep);
        assert!(text.contains("The confirmation run showed nothing either way") && !text.contains("repeats on a confirmation run") && !text.contains("flaky"), "{text}");
        assert_eq!(crate::severity::compute(&c, Some(&rep)), confirmed);
    }

    #[test]
    fn a_logic_advisory_quotes_the_rule_it_rests_on() {
        use ngnomes_core::domain::*;
        let v = Verification { verdict: Some(Verdict::Confirmed), rule: vec![ContractQuote { file: "docs/opts/PINNEDPUBLICKEY.md".into(), quote: "libcurl aborts the connection\n   if the key does not match.".into() }], ..Default::default() };
        let c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "Pin not enforced without a certificate".into(), cwe: None, family: CweFamily::Logic, severity: Severity::Low, primary_location: CodeLocation { file: "lib/tls.c".into(), line_start: 1, line_end: 1 }, function: None, function_name: "check_peer".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Assertion, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(v), priority: 1, triage: None, trigger: Default::default(), created_at: 0 };
        let mut report = DisclosureReport::new(c.id, true);
        report.description = "The pin is skipped.".into();
        let md = super::report_markdown(&super::Facts { report: &report, candidate: &c, reproducer: None, patch: None, operator: "op", disclosure_days: 90, sanitized_build: vec![], cluster_members: 1, guidance: vec![], project_rules: &[], fuzz_input: None });
        assert!(md.contains("The pin is skipped.\n\nThe rule this behaviour breaks, as the project states it:\n\n> libcurl aborts the connection if the key does not match.\n>\n> — `docs/opts/PINNEDPUBLICKEY.md`\n\n## Severity"), "{md}");
    }

    /// A hang is no sanitizer's report: the advisory says how the stacks
    /// that placed it were taken, and where they are.
    #[test]
    fn a_hang_is_reported_with_how_its_stacks_were_taken() {
        use ngnomes_core::domain::*;
        let c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "Walk never ends on a cycle".into(), cwe: Some(Cwe("CWE-835".into())), family: CweFamily::Resource, severity: Severity::Medium, primary_location: CodeLocation { file: "src/walk.c".into(), line_start: 3, line_end: 12 }, function: None, function_name: "walk".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Hang, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: None, priority: 1, triage: None, trigger: Default::default(), created_at: 0 };
        let mut rep = Reproducer::new(c.id);
        rep.outcome = ReproOutcome::HangTimeout;
        rep.expected_matched = true;
        rep.sanitizer = "address+undefined".into();
        rep.signature = Some(CrashSignature { tool: ngnomes_repro::outcome::TIMEOUT_TOOL.into(), kind: "hang".into(), frames: vec!["walk src/walk.c:7".into()], headline: "execution exceeded its time limit".into() });
        rep.runs = vec![RunRecord { run_command: "./.ngnomes-repro/repro".into(), matched_expected: true, ..Default::default() }];
        let report = DisclosureReport::new(c.id, true);
        let md = super::report_markdown(&super::Facts { report: &report, candidate: &c, reproducer: Some(&rep), patch: None, operator: "op", disclosure_days: 90, sanitized_build: vec![], cluster_members: 1, guidance: vec![], project_rules: &[], fuzz_input: None });
        assert!(md.contains("No sanitizer reports a hang") && md.contains("under gdb") && md.contains("`evidence/hang-stacks.txt`"), "{md}");
        assert!(md.contains("ran on the processor for at least half of it") && !md.contains("Sanitizer report in `evidence/`"), "{md}");
        // A deadlock is placed by its blocked threads, which ran on nothing.
        let deadlock = VulnerabilityCandidate { cwe: Some(Cwe("CWE-833".into())), family: CweFamily::Concurrency, ..c.clone() };
        let md = super::report_markdown(&super::Facts { report: &report, candidate: &deadlock, reproducer: Some(&rep), patch: None, operator: "op", disclosure_days: 90, sanitized_build: vec![], cluster_members: 1, guidance: vec![], project_rules: &[], fuzz_input: None });
        assert!(md.contains("on a thread blocked acquiring a lock at the limit, which gained less than half the processor time of that gap") && !md.contains("all along") && !md.contains("ran on the processor"), "{md}");
    }

    #[test]
    fn an_observed_state_is_reported_with_the_way_to_watch_it_again() {
        use ngnomes_core::domain::*;
        let c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "Copy runs over buf into len".into(), cwe: None, family: CweFamily::Spatial, severity: Severity::High, primary_location: CodeLocation { file: "src/pkt.c".into(), line_start: 7, line_end: 12 }, function: None, function_name: "pkt_parse".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: None, priority: 1, triage: None, trigger: Default::default(), created_at: 0 };
        let observation = Observation { prediction: StatePrediction::WriteOutsideObject { at: "pkt_parse".into(), object: WatchedObject::Field { expr: "p->buf".into() }, side: WatchSide::After }, control_run: "./.ngnomes-repro/repro 3".into(), status: ObservationStatus::Held, detail: String::new(), window: None };
        let mut rep = Reproducer::new(c.id);
        rep.outcome = ReproOutcome::AssertionFailure;
        rep.expected_matched = true;
        rep.sanitizer = "address+undefined".into();
        rep.signature = Some(CrashSignature { tool: "watchpoint".into(), kind: "write-outside-object".into(), frames: vec!["pkt_parse src/pkt.c:9".into()], headline: "write outside an object: pkt_parse() at src/pkt.c:9 changed 1 byte(s) past the end of `p->buf` (64 bytes): member `len` of struct pkt".into() });
        rep.runs = vec![RunRecord { run_command: "./.ngnomes-repro/repro 65".into(), matched_expected: true, observation: Some(observation.clone()), ..Default::default() }];
        rep.observation = Some(observation);
        rep.build_and_run = "Build: cc repro.c\nRun:   ./.ngnomes-repro/repro 65\nControl: ./.ngnomes-repro/repro 3".into();
        let report = DisclosureReport::new(c.id, true);
        let md = super::report_markdown(&super::Facts { report: &report, candidate: &c, reproducer: Some(&rep), patch: None, operator: "op", disclosure_days: 90, sanitized_build: vec![], cluster_members: 1, guidance: vec![], project_rules: &[], fuzz_input: None });
        assert!(md.contains("reproduced (watchpoint write-outside-object)"), "{md}");
        assert!(md.contains("No sanitizer reports this write") && md.contains("`evidence/observation.txt`") && !md.contains("Sanitizer report in `evidence/`"), "{md}");
        assert!(md.contains("NGNOMES_OBS_SPEC=reproducer/observe-spec.json NGNOMES_OBS_OUT=trigger.json ASAN_OPTIONS=detect_leaks=0 gdb -q -nx -batch -x reproducer/observer.py --args ./.ngnomes-repro/repro 65\n"), "{md}");
        assert!(md.contains("NGNOMES_OBS_OUT=control.json ASAN_OPTIONS=detect_leaks=0 gdb -q -nx -batch -x reproducer/observer.py --args ./.ngnomes-repro/repro 3\n"), "{md}");
        assert!(!md.contains("peer.c"), "{md}");

        // A credential seen at the second listener of the loopback peer:
        // the advisory ships the peer and says how to start it.
        let script = PeerScript { named: PeerListener { replies: vec![PeerReply { send: "HTTP/1.1 302 Found\r\nLocation: http://{{other}}/next\r\n\r\n".into(), close: true, ..Default::default() }], ..Default::default() }, other: Some(PeerListener::default()), dial: None };
        rep.signature = Some(CrashSignature { tool: "peer".into(), kind: "credential-at-unnamed-peer".into(), frames: vec![], headline: "a credential set for one peer was sent to another the application never named: `Authorization: Bearer ngn…`".into() });
        rep.observation = Some(Observation { prediction: StatePrediction::CredentialAtUnnamedPeer, control_run: String::new(), status: ObservationStatus::Held, detail: String::new(), window: None });
        rep.runs[0].run_command = "./.ngnomes-repro/repro".into();
        rep.peer = Some(script);
        let md = super::report_markdown(&super::Facts { report: &report, candidate: &c, reproducer: Some(&rep), patch: None, operator: "op", disclosure_days: 90, sanitized_build: vec![], cluster_members: 1, guidance: vec![], project_rules: &[], fuzz_input: None });
        assert!(md.contains("observed by a loopback peer run next to the reproducer") && md.contains("`reproducer/peer.c` is the loopback peer"), "{md}");
        assert!(md.contains("export NGNOMES_PEER=127.0.0.1:18080 NGNOMES_PEER_HOST=127.0.0.1 NGNOMES_PEER_PORT=18080 ") && md.contains("cc -O1 -o peer reproducer/peer.c\n./peer reproducer/peer-spec.txt peer.log received 60 &\n./.ngnomes-repro/repro\n"), "{md}");
        assert!(!md.contains("observer.py"), "nothing is watched under the debugger: {md}");
    }

    #[test]
    fn dates_are_utc_civil() {
        assert_eq!(super::date(0), "1970-01-01");
        assert_eq!(super::date(1_761_955_200), "2025-11-01");
        assert_eq!(super::date(1_793_491_200), "2026-11-01");
    }
}
