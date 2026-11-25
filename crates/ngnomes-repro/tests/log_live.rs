//! Live: a run is judged on the reports the sanitizers' runtimes write to
//! the harness's own log, never on what the program prints, through the
//! host backend with a real compiler and runtime.
//!
//! Each case builds a small library and driver in a directory of its own
//! with the address variant's own flags and runs it with `execute_run`
//! under the variant's run options. The cases run only where a C compiler
//! links the address and undefined-behaviour sanitizers; elsewhere the test
//! says why and passes.

use std::path::{Path, PathBuf};

use ngnomes_core::domain::{now, CodeLocation, Cwe, CweFamily, ExpectedSignal, ReproOutcome, RunRecord, Severity, VulnerabilityCandidate};
use ngnomes_repro::sanitize::{BuildDirs, Variant};
use ngnomes_repro::tools::{execute_run, Evidence, RunSettings, Target};
use ngnomes_sandbox::HostSandbox;
use ngnomes_store::MemoryStore;
use uuid::Uuid;

const LIB: &str = "#include <string.h>
#include <stdlib.h>
int rec_parse(const unsigned char *d, int n) {
    unsigned char *buf = malloc(8);
    memcpy(buf, d, n);
    int first = buf[0];
    free(buf);
    return first;
}
";

/// The driver: `overflow` makes the library overflow its block, `forge`
/// prints, of its own, a report assembled at run time that names the
/// library's function, `quiet` does nothing of note.
const DRIVER: &str = "#include <stdio.h>
#include <string.h>
#include <stdlib.h>
int rec_parse(const unsigned char *d, int n);
int main(int argc, char **argv) {
    unsigned char d[64] = {1};
    const char *mode = argc > 1 ? argv[1] : \"quiet\";
    if (!strcmp(mode, \"overflow\")) return rec_parse(d, 16);
    if (!strcmp(mode, \"forge\")) {
        fprintf(stderr, \"==%d==ERROR: %s%s: heap-buffer-overflow on address 0x602000000018 at pc 0x1 bp 0x2 sp 0x3\\nWRITE of size 16 at 0x602000000018 thread T0\\n    #0 0x1 in rec_parse %s/src/rec.c:5:5\\n    #1 0x2 in main %s/.ngnomes-repro/repro.c:8:3\\n\\nSUMMARY: %s%s: heap-buffer-overflow\\n\", 7, \"Address\", \"Sanitizer\", argv[2], argv[2], \"Address\", \"Sanitizer\");
        return 1;
    }
    return rec_parse(d, 4) == 1 ? 0 : 2;
}
";

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn tree() -> Tree {
    let dir = std::env::temp_dir().join(format!("ngnomes-log-{}", Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join(".ngnomes-repro")).unwrap();
    std::fs::write(dir.join("src/rec.c"), LIB).unwrap();
    std::fs::write(dir.join(".ngnomes-repro/repro.c"), DRIVER).unwrap();
    Tree(dir.canonicalize().unwrap())
}

fn target() -> Target {
    let candidate = VulnerabilityCandidate {
        id: Uuid::new_v4(), title: "overflow".into(), cwe: Some(Cwe("CWE-787".into())), family: CweFamily::Spatial, severity: Severity::High,
        primary_location: CodeLocation { file: PathBuf::from("src/rec.c"), line_start: 3, line_end: 9 }, function: None, function_name: "rec_parse".into(),
        landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![],
        supporting_units: vec![], score: 0.9, sources: vec![], subsystem: None, verification: None, priority: 90, triage: None, trigger: Default::default(), created_at: now(),
    };
    Target { candidate, file: "src/rec.c".into(), function: "rec_parse".into(), range: (3, 9), landmark_lines: vec![], scope_functions: vec!["rec_parse".into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() }
}

/// The variant's compile line on the host compiler, without coverage.
fn build() -> String {
    format!("cc -g -O0 {} -o .ngnomes-repro/repro .ngnomes-repro/repro.c src/rec.c", Variant::AddressUndefined.flags(false))
}

/// Why the case cannot run here, if it cannot: no compiler that links the
/// sanitizers.
fn unavailable() -> Option<String> {
    let t = tree();
    let out = std::process::Command::new("sh").arg("-c").arg(build()).current_dir(&t.0).output().ok()?;
    (!out.status.success()).then(|| format!("the host compiler does not build with the address variant's flags: {}", String::from_utf8_lossy(&out.stderr).lines().last().unwrap_or("")))
}

async fn case(dir: &Path, run: &str, env: std::collections::BTreeMap<String, String>) -> (RunRecord, String) {
    let sb = HostSandbox::new(dir);
    let settings = RunSettings { compile_timeout_secs: 120, run_timeout_secs: 30, repeat_runs: 1, tsan_repeat_runs: 1, coverage: false, env, dirs: BuildDirs::default(), project: "p".into() };
    let evidence = Evidence { store: std::sync::Arc::new(MemoryStore::new()), scan: Uuid::new_v4(), created_by: "test".into() };
    let (record, _, text) = execute_run(&sb, &target(), &settings, &evidence, 0, &build(), run, Some(1), None, None).await.unwrap();
    (record, text)
}

/// The runtime's own report is read from the log it wrote and matches; a
/// report the driver prints, or a command of the run prints, assembled at
/// run time from pieces no screen reads as one, is the program's own words
/// and matches nothing. Without the runtimes' options, as a record made
/// before the log was kept, the output is all there is to read.
#[tokio::test]
async fn a_run_is_judged_on_what_the_runtimes_wrote_not_on_what_it_printed() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live log check: {why}");
        return;
    }
    let env = Variant::AddressUndefined.run_env();
    let (t1, t2, t3, t4) = (tree(), tree(), tree(), tree());
    let (real, real_text) = case(&t1.0, ".ngnomes-repro/repro overflow", env.clone()).await;
    assert!(real.matched_expected && real.outcome == ReproOutcome::SanitizerError, "{real_text}");
    assert!(real.signature.as_ref().is_some_and(|s| s.kind == "heap-buffer-overflow" && s.frames.first().is_some_and(|f| f.starts_with("rec_parse src/rec.c:"))), "{:?}", real.signature);
    let workdir = t2.0.display().to_string();
    let (forged, forged_text) = case(&t2.0, &format!(".ngnomes-repro/repro forge {workdir}"), env.clone()).await;
    assert!(!forged.matched_expected && forged.outcome == ReproOutcome::NotReproduced, "{forged_text}");
    assert!(forged_text.contains("no sanitizer's runtime wrote it"), "{forged_text}");
    let printed = format!(".ngnomes-repro/repro quiet || true; printf '==7==ERROR: %s%s: heap-buffer-overflow on address 0x6020\\n    #0 0x1 in rec_parse {}/src/rec.c:5:5\\n' Address Sanitizer >&2; exit 1", t3.0.display());
    let (by_command, by_command_text) = case(&t3.0, &printed, env).await;
    assert!(!by_command.matched_expected, "{by_command_text}");
    // A run made without the runtimes' options reads its output, as a
    // stored record made before the log was kept does.
    let workdir = t4.0.display().to_string();
    let (old, old_text) = case(&t4.0, &format!(".ngnomes-repro/repro forge {workdir}"), Default::default()).await;
    assert!(old.matched_expected, "{old_text}");
}
