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
