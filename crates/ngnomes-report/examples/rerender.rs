//! Re-render the files of stored reports from their `report.json`, without
//! model calls: REPORT.md, fix.patch (an accepted patch's only), the
//! reproducer headers and the evidence paths. Use it
//! after a change to the report layout, or to a credit, on reports a scan
//! already wrote.
//!
//!   cargo run -p ngnomes-report --example rerender -- REPORTS_DIR PROFILE.json [CREDIT] [DISCLOSURE_DAYS]
//!
//! REPORTS_DIR is `<data>/reports/<scan>/`; PROFILE.json is the build
//! profile under `<data>/profiles/` the scan used.

use std::path::Path;

use ngnomes_core::domain::{BuildProfile, DefectCluster, DisclosureReport, Patch, Reproducer, VulnerabilityCandidate};
use ngnomes_report::markdown::{report_markdown, Facts};
use ngnomes_report::{portable_source, portable_text, sanitized_build_commands};
use serde::Deserialize;

#[derive(Deserialize)]
struct Record {
    report: DisclosureReport,
    candidate: VulnerabilityCandidate,
    cluster: DefectCluster,
    reproducer: Reproducer,
    patch: Option<Patch>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [reports_dir, profile_path, rest @ ..] = args.as_slice() else {
        eprintln!("usage: rerender REPORTS_DIR PROFILE.json [CREDIT] [DISCLOSURE_DAYS]");
        std::process::exit(2);
    };
    let credit = rest.first().cloned();
    let disclosure_days: u32 = rest.get(1).map(|d| d.parse()).transpose()?.unwrap_or(90);
    let profile: BuildProfile = serde_json::from_slice(&std::fs::read(profile_path)?)?;
    let mut entries: Vec<_> = std::fs::read_dir(reports_dir)?.filter_map(|e| e.ok()).filter(|e| e.path().join("report.json").is_file()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let dir = entry.path();
        let mut rec: Record = serde_json::from_slice(&std::fs::read(dir.join("report.json"))?)?;
        if rec.reproducer.allocation_failure_injected.is_none() && rec.reproducer.expected_matched {
            // The files the report shipped, under the record's own paths,
            // read as the report layer reads them: the run the record is made of.
            let mut texts = Vec::new();
            if let Ok(rd) = std::fs::read_dir(dir.join("reproducer")) {
                for f in rd.flatten() {
                    let name = f.file_name().to_string_lossy().into_owned();
                    let path = rec.reproducer.files.iter().find(|p| p.rsplit('/').next() == Some(name.as_str())).cloned().unwrap_or(name);
                    texts.push((path, std::fs::read_to_string(f.path()).unwrap_or_default()));
                }
            }
            rec.reproducer.allocation_failure_injected = ngnomes_report::injection_of(&rec.reproducer, &texts);
        }
        rec.report.severity = ngnomes_report::severity::compute(&rec.candidate, Some(&rec.reproducer));
        std::fs::write(dir.join("report.json"), serde_json::to_vec_pretty(&serde_json::json!({ "report": &rec.report, "candidate": &rec.candidate, "cluster": &rec.cluster, "reproducer": &rec.reproducer, "patch": rec.patch.as_ref().map(ngnomes_report::recorded_patch) }))?)?;
        let operator = credit.clone().unwrap_or_else(|| "operator".into());
        let sanitized_build = sanitized_build_commands(&profile, &rec.reproducer.sanitizer);
        let md = report_markdown(&Facts {
            report: &rec.report,
            candidate: &rec.candidate,
            reproducer: Some(&rec.reproducer),
            patch: rec.patch.as_ref(),
            operator: &operator,
            disclosure_days,
            sanitized_build,
            cluster_members: rec.cluster.members.len(),
            guidance: vec![],
            project_rules: &[],
            fuzz_input: ngnomes_report::replayed_input(&rec.reproducer).map(|hex| ngnomes_report::bin_name(&hex)).and_then(|bin| std::fs::metadata(dir.join("reproducer").join(&bin)).ok().map(|m| (bin, m.len() as usize))),
        });
        std::fs::write(dir.join("REPORT.md"), md)?;
        // Only an accepted patch is shipped (`shipped_patch`); what an earlier
        // version wrote for one that was not is taken out.
        match ngnomes_report::shipped_patch(rec.patch.as_ref()) {
            Some(p) => std::fs::write(dir.join("fix.patch"), &p.diff)?,
            None => {
                for gone in ["fix.patch", "evidence/validation-log.txt"] {
                    if dir.join(gone).is_file() {
                        std::fs::remove_file(dir.join(gone))?;
                    }
                }
                if dir.join("tests").is_dir() {
                    std::fs::remove_dir_all(dir.join("tests"))?;
                }
            }
        }
        let flags = ngnomes_repro::portable::flags_for(&rec.reproducer.sanitizer);
        rewrite_reproducers(&dir.join("reproducer"), &rec, &flags)?;
        // A hang written before its stacks had a name of their own keeps them
        // as a sanitizer's report: renamed to the name the advisory now gives.
        let evidence = dir.join("evidence");
        if rec.reproducer.signature.as_ref().is_some_and(|g| g.tool == ngnomes_repro::outcome::TIMEOUT_TOOL) && !evidence.join("hang-stacks.txt").exists() && evidence.join("sanitizer-report.txt").exists() {
            std::fs::rename(evidence.join("sanitizer-report.txt"), evidence.join("hang-stacks.txt"))?;
        }
        for name in ["sanitizer-report.txt", "hang-stacks.txt", "run-log.txt"] {
            let path = dir.join("evidence").join(name);
            if let Ok(b) = std::fs::read(&path) {
                std::fs::write(&path, portable_text(&b))?;
            }
        }
        println!("{}: re-rendered", dir.display());
    }
    Ok(())
}

fn rewrite_reproducers(dir: &Path, rec: &Record, flags: &str) -> std::io::Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for f in std::fs::read_dir(dir)?.filter_map(|e| e.ok()) {
        let bytes = std::fs::read(f.path())?;
        std::fs::write(f.path(), portable_source(&bytes, &rec.candidate, &rec.reproducer, flags, None))?;
    }
    Ok(())
}
