//! A sanitizer report longer than the sandbox's default capture is still
//! read from its first line, and one longer than the run's capture is
//! still a sanitizer error.
use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::domain::{now, CodeLocation, CweFamily, ExpectedSignal, ReproOutcome, Severity, VulnerabilityCandidate};
use ngnomes_repro::sanitize::{BuildDirs, Variant};
use ngnomes_repro::tools::{execute_run, Evidence, RunSettings, Target};
use ngnomes_sandbox::{ScriptedSandbox, CAPTURE_LIMIT};
use ngnomes_store::MemoryStore;
use uuid::Uuid;

fn target(family: CweFamily, expected: ExpectedSignal) -> Target {
    let candidate = VulnerabilityCandidate {
        id: Uuid::new_v4(), title: "t".into(), cwe: None, family, severity: Severity::Medium,
        primary_location: CodeLocation { file: PathBuf::from("src/parser.c"), line_start: 1, line_end: 200 }, function: None, function_name: "parse_element".into(),
        landmarks: String::new(), description: String::new(), expected_signal: expected, trigger_scaffold: String::new(), trigger_conditions: vec![],
        supporting_units: vec![], score: 0.9, sources: vec![], subsystem: None, verification: None, priority: 90, triage: None, trigger: Default::default(), created_at: now(),
    };
    Target { candidate, file: "src/parser.c".into(), function: "parse_element".into(), range: (1, 200), landmark_lines: vec![], scope_functions: vec!["parse_element".into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() }
}

fn settings() -> RunSettings {
    RunSettings { compile_timeout_secs: 60, run_timeout_secs: 60, repeat_runs: 1, tsan_repeat_runs: 1, coverage: false, env: Default::default(), dirs: BuildDirs::default(), project: "p".into() }
}

fn report(frames: usize) -> String {
    std::iter::once("==1==ERROR: AddressSanitizer: stack-overflow on address 0x7f (pc 0x1 bp 0x2 sp 0x3 T0)\n".to_string())
        .chain((0..frames).map(|i| format!("    #{i} 0x55d1f3a0b2c4 in parse_element /work/src/parser.c:{}:9\n", 100 + i % 7)))
        .chain(std::iter::once("\nSUMMARY: AddressSanitizer: stack-overflow /work/src/parser.c:101:9 in parse_element\n==1==ABORTING\n".to_string()))
        .collect()
}

#[tokio::test]
async fn a_report_longer_than_the_default_capture_is_read_from_its_first_line() {
    let long = report(400);
    assert!(long.len() > CAPTURE_LIMIT);
    let sb = ScriptedSandbox::new();
    sb.on("./.ngnomes-repro/repro", 1, long);
    let evidence = Evidence { store: Arc::new(MemoryStore::new()), scan: Uuid::new_v4(), created_by: "t".into() };
    for (family, expected) in [(CweFamily::Spatial, ExpectedSignal::Asan), (CweFamily::Resource, ExpectedSignal::Crash)] {
        let (record, obs, text) = execute_run(&sb, &target(family, expected), &settings(), &evidence, 1, "", "./.ngnomes-repro/repro", Some(1), None, None).await.unwrap();
        let obs = obs.unwrap();
        assert_eq!(obs.outcome, ReproOutcome::SanitizerError, "{text}");
        assert_eq!(obs.signature.as_ref().unwrap().kind, "stack-overflow");
        assert!(obs.signature.as_ref().unwrap().headline.contains("ERROR: AddressSanitizer"), "read from the report's first line");
        assert!(record.matched_expected, "{family:?}: {text}");
    }
}

#[tokio::test]
async fn a_report_longer_than_the_run_keeps_is_still_a_sanitizer_error() {
    let huge = report(20_000);
    assert!(huge.len() > ngnomes_repro::tools::RUN_CAPTURE);
    let sb = ScriptedSandbox::new();
    sb.on("./.ngnomes-repro/repro", 1, huge);
    let evidence = Evidence { store: Arc::new(MemoryStore::new()), scan: Uuid::new_v4(), created_by: "t".into() };
    let (record, obs, text) = execute_run(&sb, &target(CweFamily::Spatial, ExpectedSignal::Asan), &settings(), &evidence, 1, "", "./.ngnomes-repro/repro", Some(1), None, None).await.unwrap();
    let obs = obs.unwrap();
    assert_eq!(obs.outcome, ReproOutcome::SanitizerError, "{text}");
    let sig = obs.signature.unwrap();
    assert_eq!((sig.tool.as_str(), sig.kind.as_str()), ("asan", "stack-overflow"));
    assert_eq!(sig.frames, vec!["parse_element src/parser.c:101".to_string()], "the place the closing line names, nothing else in view");
    assert!(record.matched_expected, "{text}");
}
