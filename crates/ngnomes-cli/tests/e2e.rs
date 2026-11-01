//! End-to-end tests that drive the built `ngnomes` binary.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ngnomes"));
    // Keep the test hermetic: no user config, no key.
    c.env("XDG_CONFIG_HOME", std::env::temp_dir().join("ngnomes-e2e-no-config"));
    for v in ["OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY", "DEEPSEEK_API_KEY"] {
        c.env_remove(v);
    }
    // No daemon in CI: the host backend runs the real shell without isolation.
    c.args(["--sandbox", "host"]);
    c
}

fn fixture() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ngnomes-e2e-{}", uuid_like()));
    fs::create_dir_all(dir.join("src/net")).unwrap();
    fs::write(dir.join("Makefile"), "all:\n\t@echo built\n").unwrap();
    fs::write(dir.join("src/main.c"), "int main(void){return 0;}").unwrap();
    fs::write(dir.join("src/net/tcp.c"), "int tcp_send(int fd) { return fd; }").unwrap();
    dir
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    format!("{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos())
}

#[test]
fn refuses_without_authorization_and_runs_no_layer() {
    let dir = fixture();
    let out = bin().arg(&dir).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("refusing to scan"), "{err}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("inventory"), "no layer may run: {stdout}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn authorized_full_scan_runs_the_inventory_layer() {
    let dir = fixture();
    let out = bin().arg(&dir).args(["--authorized", "my own project", "--operator", "tester"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("authorized : yes — my own project"), "{stdout}");
    assert!(stdout.contains("✓ inventory: 2 source file(s), 1 build file(s), 0 evidence file(s)"), "{stdout}");
    assert!(stdout.contains("sandbox    : host"), "{stdout}");
    assert!(stdout.contains("✓ build: validated (make, full build, 1 attempt(s), 0 agent step(s), 0 object(s)"), "{stdout}");
    assert!(stdout.contains("✓ context: facts: 2 functions"), "{stdout}");
    assert!(stdout.contains("MODEL PASSES SKIPPED"), "{stdout}");
    assert!(stdout.contains("✓ discovery:"), "{stdout}");
    assert!(stdout.contains("✓ reproduction: nothing to reproduce"), "{stdout}");
    assert!(stdout.contains("✓ patch: nothing to patch"), "{stdout}");
    assert!(stdout.contains("✓ report: nothing to report"), "{stdout}");
    // The event stream is persisted beside the scan.
    let scans = fs::read_dir(dir.join(".ngnomes/scans")).unwrap().flatten().map(|e| e.path()).collect::<Vec<_>>();
    assert_eq!(scans.len(), 1, "{scans:?}");
    let events = fs::read_to_string(scans[0].join("events.jsonl")).unwrap();
    for needle in ["\"event\":\"scan_started\"", "\"event\":\"sandbox_exec\"", "\"event\":\"layer_finished\"", "\"event\":\"scan_finished\""] {
        assert!(events.contains(needle), "{needle} missing from the event stream:\n{events}");
    }
    // --verbose renders the same stream live.
    let dir2 = fixture();
    let out = bin().arg(&dir2).args(["--authorized", "my own project", "--verbose"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("scan started:") && stdout.contains("$ [") && stdout.contains("│ Succeeded:"), "{stdout}");
    let out = bin().arg(&dir2).args(["--authorized", "my own project", "--events"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.lines().any(|l| l.starts_with("{\"seq\":") && l.contains("\"event\":\"scan_started\"")), "{stdout}");
    fs::remove_dir_all(&dir2).ok();
    assert!(stdout.contains("Scan completed: 7 layer(s) ran, 0 model call(s), 0 tokens"), "{stdout}");
    // No key: the CLI warns but LLM-free layers still run.
    assert!(String::from_utf8_lossy(&out.stderr).contains("LLM-backed layers will be unavailable"));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn targeted_scan_limits_the_inventory() {
    let dir = fixture();
    let out = bin()
        .arg(&dir)
        .args(["--authorized", "basis", "--targeted", "src/net"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("scan       : targeted (1 path(s))"), "{stdout}");
    assert!(stdout.contains("✓ inventory: 1 source file(s), 0 build file(s), 0 evidence file(s)"), "{stdout}");
    // Nothing to detect and no model: the build layer fails loudly.
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown build system and no model available"), "{err}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_failing_build_fails_the_scan_with_context() {
    let dir = fixture();
    fs::write(dir.join("Makefile"), "all:\n\t@echo 'fatal: libfoo missing' >&2; exit 2\n").unwrap();
    let out = bin().arg(&dir).args(["--authorized", "basis"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("scan failed: build"), "{err}");
    assert!(err.contains("libfoo missing"), "failure output must be surfaced: {err}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn bad_targeted_path_fails_the_scan() {
    let dir = fixture();
    let out = bin().arg(&dir).args(["--authorized", "basis", "--targeted", "missing"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("scan failed: inventory"));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn print_config_reflects_project_config_and_flags() {
    let dir = fixture();
    fs::create_dir_all(dir.join(".ngnomes")).unwrap();
    fs::write(dir.join(".ngnomes/config.toml"), "[pipeline]\nmax_parallel_agents = 7\n").unwrap();
    let out = bin().arg(&dir).args(["--print-config", "--provider", "deepseek", "--model", "deepseek-reasoner"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("max_parallel_agents = 7"), "{stdout}");
    assert!(stdout.contains("provider = \"deepseek\""), "{stdout}");
    assert!(stdout.contains("model = \"deepseek-reasoner\""), "{stdout}");
    assert!(!stdout.contains("api_key ="), "keys must never appear in config: {stdout}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn docker_backend_without_a_daemon_fails_with_guidance() {
    let dir = fixture();
    let mut c = Command::new(env!("CARGO_BIN_EXE_ngnomes"));
    c.env("XDG_CONFIG_HOME", std::env::temp_dir().join("ngnomes-e2e-no-config"));
    c.env_remove("OPENROUTER_API_KEY");
    // Point the docker CLI at a socket that cannot exist so the test is
    // deterministic whether or not Docker is installed.
    c.env("DOCKER_HOST", "unix:///nonexistent/ngnomes.sock");
    let out = c.arg(&dir).args(["--authorized", "basis"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("sandbox    : docker (ubuntu:24.04)"), "{stdout}");
    assert_eq!(out.status.code(), Some(1), "{stdout}\n{err}");
    assert!(err.contains("scan failed: build"), "{err}");
    assert!(err.contains("--sandbox host") || err.contains("cannot run `docker`"), "{err}");
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn usage_errors_exit_2() {
    let out = bin().arg("--max-parallel").arg("lots").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = bin().arg("--help").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("--authorized"));
}
