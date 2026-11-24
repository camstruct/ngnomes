//! The bench's own scripts pass their tests.
//!
//! `scripts/test_setbench.py` makes small git trees in a temporary
//! directory and runs the set generator, the scoreboard and the runs of
//! the scan-set and reproduction benches against them, with a stand-in
//! for the scanner: no model, no Docker, no network. The scripts decide
//! what the benches report, so a change to them is held to tests like
//! any other code. Skipped where python3 or git is not installed.

use std::path::Path;
use std::process::Command;

/// `scripts/test_stagebench.py`: pinned binaries, the manifest beside a
/// result, the staged bench on a scan made in a temporary directory with
/// stand-ins for the scanner and the upstream check, and the comparison
/// that refuses runs differing in more than one factor.
#[test]
fn staged_bench_manifests_and_comparison_pass_their_own_tests() {
    if !installed("python3") || !installed("git") {
        eprintln!("python3 or git is not installed: the staged bench's tests are skipped");
        return;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test_stagebench.py");
    let out = Command::new("python3").arg("-I").arg(&script).output().expect("python3 runs");
    assert!(out.status.success(), "{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn installed(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

/// `scripts/test_runreport.py` writes scan directories, events and records
/// in the shapes the harness writes them, and reads them with the run
/// report that `setbench.sh` prints after each scan, scored or not. Two of
/// its tests run the bench with the stand-in scanner, so it needs git too.
#[test]
fn run_report_passes_its_own_tests() {
    if !installed("python3") || !installed("git") {
        eprintln!("python3 or git is not installed: the run report's tests are skipped");
        return;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test_runreport.py");
    let out = Command::new("python3").arg("-I").arg(&script).output().expect("python3 runs");
    assert!(out.status.success(), "{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

#[test]
fn bench_scripts_pass_their_own_tests() {
    if !installed("python3") || !installed("git") {
        eprintln!("python3 or git is not installed: the bench scripts' tests are skipped");
        return;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test_setbench.py");
    let out = Command::new("python3").arg("-I").arg(&script).output().expect("python3 runs");
    assert!(out.status.success(), "{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

/// `scripts/test_measured.py`: the guard that refuses a measured run, or
/// a step of one, on scoring code changed since its review or during the
/// run, the hold-out per layer, and the ledger of judgments beside the
/// scoreboard's proxy for precision.
#[test]
fn measurement_guard_splits_and_ledger_pass_their_own_tests() {
    if !installed("python3") || !installed("git") {
        eprintln!("python3 or git is not installed: the measurement scripts' tests are skipped");
        return;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test_measured.py");
    let out = Command::new("python3").arg("-I").arg(&script).output().expect("python3 runs");
    assert!(out.status.success(), "{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
