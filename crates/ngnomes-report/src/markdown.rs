//! Report assembly by code: the advisory layout in Markdown, the scan
//! index, and the per-report directory contents.

use ngnomes_core::domain::{DisclosureReport, Patch, Reproducer, VulnerabilityCandidate};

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

pub fn report_markdown(f: &Facts) -> String {
    let r = f.report;
    let c = f.candidate;
    let mut s = String::new();
    s.push_str(&format!("# {} — {}\n\n", r.identifier, r.title));
    s.push_str(&format!("**Discovered by** {} with nGnomes · **Status** {} · **CWE** {}\n\n", f.operator, if r.coordinated_disclosure { "DRAFT — coordinated disclosure; embargoed until the maintainers respond; do not post publicly" } else { "DRAFT" }, if r.cwes.is_empty() { "unclassified".to_string() } else { r.cwes.join(", ") }));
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
    s.push_str(&format!("**{}** (triage severity computed from the observed signal, reachability and reproducibility; CVSS: not assessed). Evidence level: {}.{}{}\n\n", crate::severity::label(r.severity), crate::severity::evidence_label(r.evidence_level), c.verification.as_ref().map(|v| format!(" Verifier's opinion: {:?}; attacker-reachable: {}; API misuse only: {}.", c.severity, v.attacker_reachable, v.api_misuse_only)).unwrap_or_default(), f.reproducer.and_then(|rep| rep.allocation_failure_injected.as_deref()).map(|m| format!(" The trigger requires an allocation failure: the reproducer injects one (`{m}`), so the defect lies on an out-of-memory path and the severity is one step lower than the signal alone would give.")).unwrap_or_default()));
    s.push_str("## Timeline\n\n");
    s.push_str(&format!("- {} — discovered (static analysis, verified)\n", date(c.created_at)));
    if let Some(rep) = f.reproducer {
        s.push_str(&format!("- {} — reproduced ({})\n", date(rep.created_at), rep.signature.as_ref().map(|g| format!("{} {}", g.tool, g.kind)).unwrap_or_else(|| format!("{:?}", rep.outcome))));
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
            s.push_str(&format!("Reproducer files are in `reproducer/`. {} Commands are relative to the project root.\n\n", if rep.flaky { "The signal did not repeat on every run (flaky)." } else { "The signal repeats on a confirmation run." }));
            if !f.sanitized_build.is_empty() {
                s.push_str(&format!("Project built with sanitizers ({}):\n\n```\n{}\n```\n\n", rep.sanitizer, f.sanitized_build.join("\n")));
            }
            s.push_str(&format!("Reproducer (compiler flags `{}`):\n\n```\n{}\n```\n\n", flags, ngnomes_repro::portable::build_and_run(rep.build_and_run.trim(), &flags)));
            if let Some(g) = &rep.signature {
                s.push_str(&format!("Observed: `{}`", g.headline.trim()));
                if !g.frames.is_empty() {
                    s.push_str(&format!(" — frames: {}", g.frames.iter().take(4).map(|x| format!("`{x}`")).collect::<Vec<_>>().join(" ← ")));
                }
                s.push_str(". Sanitizer report in `evidence/`.\n\n");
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
        Some(p) => s.push_str(&format!("A patch was attempted but not accepted ({}); `fix.patch` is included for reference only.\n\n", p.why_not_accepted())),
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
    if f.patch.is_some() {
        s.push_str("- `fix.patch`, `tests/` — the patch and the regression test\n");
    }
    s.push_str("- `evidence/` — sanitizer report, run log, validation log\n");
    if !r.screen_notes.is_empty() {
        s.push_str(&format!("\n_Facts screen notes: {}_\n", r.screen_notes.join("; ")));
    }
    s
}

/// `INDEX.md` for the scan: reports first, then unverified candidates,
/// then the candidates set aside as documented behaviour.
pub fn index_markdown(reports: &[(DisclosureReport, VulnerabilityCandidate)], unverified: &[VulnerabilityCandidate], documented: &[VulnerabilityCandidate], scan: &str) -> String {
    let mut s = format!("# nGnomes findings — scan {scan}\n\n");
    s.push_str(&format!("{} report(s); {} confirmed candidate(s) not reproduced (unverified, listed below).\n\n", reports.len(), unverified.len()));
    if !reports.is_empty() {
        s.push_str("| Identifier | Severity | Evidence | Title | Location | Directory |\n|---|---|---|---|---|---|\n");
        for (r, _c) in reports {
            s.push_str(&format!("| {} | {} | {} | {} | `{}` `{}` | `{}` |\n", r.identifier, crate::severity::label(r.severity), crate::severity::evidence_label(r.evidence_level), r.title, r.file, r.function, r.directory));
        }
        s.push('\n');
    }
    if !unverified.is_empty() {
        s.push_str("## Unverified candidates (statically confirmed, not reproduced)\n\n");
        s.push_str("| Priority | Family | Title | Location | Verifier evidence |\n|---|---|---|---|---|\n");
        for c in unverified {
            s.push_str(&format!("| {} | {} | {} | `{}` `{}` | {} |\n", c.priority, c.family.as_str(), c.title.replace('|', "/"), c.primary_location.file.display(), c.function_name, c.verification.as_ref().map(|v| v.evidence.first().cloned().unwrap_or_default()).unwrap_or_default().replace('|', "/").chars().take(120).collect::<String>()));
        }
        s.push('\n');
    }
    if !documented.is_empty() {
        s.push_str("## Documented behaviour (not reproduced, not reported)\n\n");
        s.push_str("The trigger of each needs the application to break a rule the project's documentation states, so the library works as documented. Listed for the record only.\n\n");
        s.push_str("| Title | Location | Documentation |\n|---|---|---|\n");
        let cell = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ").replace('|', "/");
        for c in documented {
            let rule = c.verification.as_ref().and_then(|v| v.contract.first()).map(|q| format!("`{}`: \"{}\"", q.file, cell(&q.quote).chars().take(200).collect::<String>())).unwrap_or_default();
            s.push_str(&format!("| {} | `{}` `{}` | {} |\n", cell(&c.title), c.primary_location.file.display(), c.function_name, rule));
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
        let c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "Child freed after its parent".into(), cwe: None, family: CweFamily::Temporal, severity: Severity::Low, primary_location: CodeLocation { file: "lib/p.c".into(), line_start: 1, line_end: 1 }, function: None, function_name: "parser_free".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(v), priority: 1, created_at: 0 };
        let index = super::index_markdown(&[], &[], &[c], "s");
        assert!(index.contains("## Documented behaviour (not reproduced, not reported)"), "{index}");
        assert!(index.contains("| Child freed after its parent | `lib/p.c` `parser_free` | `doc/reference.html`: \"Parent parsers must outlive subparsers.\" |"), "{index}");
        assert!(!index.contains("## Unverified candidates"), "{index}");
    }

    #[test]
    fn a_logic_advisory_quotes_the_rule_it_rests_on() {
        use ngnomes_core::domain::*;
        let v = Verification { verdict: Some(Verdict::Confirmed), rule: vec![ContractQuote { file: "docs/opts/PINNEDPUBLICKEY.md".into(), quote: "libcurl aborts the connection\n   if the key does not match.".into() }], ..Default::default() };
        let c = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "Pin not enforced without a certificate".into(), cwe: None, family: CweFamily::Logic, severity: Severity::Low, primary_location: CodeLocation { file: "lib/tls.c".into(), line_start: 1, line_end: 1 }, function: None, function_name: "check_peer".into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Assertion, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: Some(v), priority: 1, created_at: 0 };
        let mut report = DisclosureReport::new(c.id, true);
        report.description = "The pin is skipped.".into();
        let md = super::report_markdown(&super::Facts { report: &report, candidate: &c, reproducer: None, patch: None, operator: "op", disclosure_days: 90, sanitized_build: vec![], cluster_members: 1, guidance: vec![], project_rules: &[] });
        assert!(md.contains("The pin is skipped.\n\nThe rule this behaviour breaks, as the project states it:\n\n> libcurl aborts the connection if the key does not match.\n>\n> — `docs/opts/PINNEDPUBLICKEY.md`\n\n## Severity"), "{md}");
    }

    #[test]
    fn dates_are_utc_civil() {
        assert_eq!(super::date(0), "1970-01-01");
        assert_eq!(super::date(1_761_955_200), "2025-11-01");
        assert_eq!(super::date(1_793_491_200), "2026-11-01");
    }
}
