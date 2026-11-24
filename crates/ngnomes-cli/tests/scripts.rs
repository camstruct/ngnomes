//! The bench's own scripts pass their tests.
//!
//! `scripts/test_setbench.py` makes small git trees in a temporary
//! directory and runs the set generator, the scoreboard and the bench's
//! run against them, with a stand-in for the scanner: no model, no
//! Docker, no network. The scripts decide what the bench reports, so a
//! change to them is held to tests like any other code. Skipped where
//! python3 or git is not installed.

use std::path::Path;
use std::process::Command;

fn installed(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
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
