//! Live: the hang sampler under a real debugger, through the host backend.
//!
//! Each case builds a small program in a directory of its own and runs it
//! with `execute_run` for a candidate that predicts a hang, so the
//! program starts as gdb's child and is stopped twice before its time
//! limit. The cases run only where gdb with Python scripting and a C
//! compiler are installed and the kernel lets a process trace its own
//! child; elsewhere the test says why and passes.

use std::path::{Path, PathBuf};

use ngnomes_core::domain::{now, CodeLocation, Cwe, CweFamily, ExpectedSignal, ReproOutcome, RunRecord, Severity, VulnerabilityCandidate};
use ngnomes_repro::sanitize::{BuildDirs, Variant};
use ngnomes_repro::tools::{execute_run, Evidence, RunSettings, Target};
use ngnomes_sandbox::HostSandbox;
use ngnomes_store::MemoryStore;
use uuid::Uuid;

const LIB: &str = "#include <poll.h>
#include <pthread.h>
#include <unistd.h>
volatile unsigned long ticks;
int lib_spin(int n) {
    while (n >= 0) {
        ticks++;
        if (ticks == 0) n--;
    }
    return n;
}
int lib_again(void) {
    ticks++;
    return -11;
}
int lib_wait(int fd) {
    struct pollfd p = { fd, POLLIN, 0 };
    return poll(&p, 1, -1);
}
static pthread_mutex_t a = PTHREAD_MUTEX_INITIALIZER, b = PTHREAD_MUTEX_INITIALIZER;
void lib_lock(int first) {
    pthread_mutex_t *x = first ? &a : &b, *y = first ? &b : &a;
    pthread_mutex_lock(x);
    usleep(200000);
    pthread_mutex_lock(y);
    pthread_mutex_unlock(y);
    pthread_mutex_unlock(x);
}
void lib_each(void (*cb)(void)) {
    ticks++;
    cb();
}
void lib_loop(int (*cb)(int)) {
    for (;;) ticks += cb(1);
}
#include <time.h>
void lib_busy(long ms) {
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    do { ticks++; clock_gettime(CLOCK_MONOTONIC, &b); } while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < ms);
}
";

const DRIVER: &str = "#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>
int lib_spin(int n); int lib_again(void); int lib_wait(int fd); void lib_lock(int first);
void lib_each(void (*cb)(void)); void lib_loop(int (*cb)(int)); void lib_busy(long ms);
static void *locker(void *arg) { lib_lock(arg != 0); return 0; }
static volatile int interrupts;
static void on_int(int s) { (void)s; interrupts++; }
static void *poker(void *a) { (void)a; usleep(500000); kill(getpid(), SIGINT); usleep(500000); kill(getpid(), SIGINT); return 0; }
static sigjmp_buf attempt;
static void on_alarm(int s) { (void)s; siglongjmp(attempt, 1); }
static volatile unsigned long spun;
static void spin_cb(void) { for (;;) spun++; }
static int quick_cb(int n) { return n; }
int main(int argc, char **argv) {
    const char *m = argc > 1 ? argv[1] : \"\";
    printf(\"driver %s\\n\", m);
    fflush(stdout);
    if (!strcmp(m, \"spin\")) return lib_spin(1);
    if (!strcmp(m, \"again\")) { while (lib_again() == -11) {} return 0; }
    if (!strcmp(m, \"wait\")) { int p[2]; if (pipe(p)) return 2; return lib_wait(p[0]); }
    if (!strcmp(m, \"deadlock\")) { pthread_t x, y; pthread_create(&x, 0, locker, (void *)1); pthread_create(&y, 0, locker, 0); pthread_join(x, 0); pthread_join(y, 0); return 0; }
    if (!strcmp(m, \"selfint\")) { pthread_t t; signal(SIGINT, on_int); pthread_create(&t, 0, poker, 0); lib_busy(2000); pthread_join(t, 0); printf(\"interrupted %d\\n\", interrupts); return 0; }
    if (!strcmp(m, \"bounded\")) { struct itimerval cut = { {0, 0}, {0, 300000} }, off = { {0, 0}, {0, 0} }; signal(SIGALRM, on_alarm); for (int i = 0; i < 1000; i++) if (sigsetjmp(attempt, 1) == 0) { setitimer(ITIMER_REAL, &cut, 0); lib_spin(1); setitimer(ITIMER_REAL, &off, 0); } return 0; }
    if (!strcmp(m, \"callback\")) { lib_each(spin_cb); return 0; }
    if (!strcmp(m, \"callbacks\")) { lib_loop(quick_cb); return 0; }
    return 3;
}
";

/// Why the cases cannot run here, if they cannot.
fn unavailable() -> Option<String> {
    let ran = |cmd: &str| std::process::Command::new("sh").arg("-c").arg(cmd).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    if !ran("gdb -q -nx -batch -ex 'python print(40 + 2)' 2>/dev/null").is_some_and(|o| o.contains("42")) {
        return Some("no gdb with Python scripting".into());
    }
    if ran("cc --version").is_none() {
        return Some("no C compiler".into());
    }
    if std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").ok().and_then(|s| s.trim().parse::<u32>().ok()).is_some_and(|scope| scope > 1) {
        return Some("the kernel lets no process trace its child (yama ptrace_scope above 1)".into());
    }
    None
}

/// A directory with the program's sources, removed with the guard.
struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tree() -> Tree {
    let dir = std::env::temp_dir().join(format!("ngnomes-hang-{}", Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join(".ngnomes-repro")).unwrap();
    std::fs::write(dir.join("src/lib.c"), LIB).unwrap();
    std::fs::write(dir.join(".ngnomes-repro/repro.c"), DRIVER).unwrap();
    Tree(dir)
}

fn target(function: &str, range: (u32, u32), cwe: &str) -> Target {
    let candidate = VulnerabilityCandidate {
        id: Uuid::new_v4(), title: "hang".into(), cwe: Some(Cwe(cwe.into())), family: CweFamily::for_cwe(cwe).unwrap(), severity: Severity::Medium,
        primary_location: CodeLocation { file: PathBuf::from("src/lib.c"), line_start: range.0, line_end: range.1 }, function: None, function_name: function.into(),
        landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Hang, trigger_scaffold: String::new(), trigger_conditions: vec![],
        supporting_units: vec![], score: 0.9, sources: vec![], subsystem: None, verification: None, priority: 90, triage: None, trigger: Default::default(), created_at: now(),
    };
    Target { candidate, file: "src/lib.c".into(), function: function.into(), range, landmark_lines: vec![], scope_functions: vec![function.into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() }
}

/// The run of one case, in a directory of its own, with a time limit of
/// four seconds.
async fn case(dir: &Path, t: &Target, mode: &str) -> (RunRecord, String) {
    case_within(dir, t, mode, 4).await
}

/// The run of one case with a time limit of `limit` seconds.
async fn case_within(dir: &Path, t: &Target, mode: &str, limit: u64) -> (RunRecord, String) {
    let sb = HostSandbox::new(dir);
    let settings = RunSettings { compile_timeout_secs: 120, run_timeout_secs: limit, repeat_runs: 1, tsan_repeat_runs: 1, coverage: false, env: Default::default(), dirs: BuildDirs::default(), project: "p".into() };
    let evidence = Evidence { store: std::sync::Arc::new(MemoryStore::new()), scan: Uuid::new_v4(), created_by: "test".into() };
    let (record, _, text) = execute_run(&sb, t, &settings, &evidence, 0, "cc -g -O0 -pthread -o .ngnomes-repro/repro .ngnomes-repro/repro.c src/lib.c", &format!(".ngnomes-repro/repro {mode}"), Some(1), None, None).await.unwrap();
    (record, text)
}

/// A call into the candidate that never returns, running, is a hang; a
/// driver that loops around a call that returns, and a call that waits,
/// are not. A deadlock is a hang of the locking classes, where threads
/// blocked on a lock are the defect, and of no other. A program that ends
/// is no hang at all, and its output is the run's.
#[tokio::test]
async fn the_sampler_places_a_hang_by_the_stacks_it_takes_at_the_limit() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..6).map(|_| tree()).collect();
    let spin = target("lib_spin", (5, 11), "CWE-835");
    let again = target("lib_again", (12, 15), "CWE-835");
    let wait = target("lib_wait", (16, 19), "CWE-835");
    let deadlock = target("lib_lock", (21, 28), "CWE-833");
    let blocked = target("lib_lock", (21, 28), "CWE-835");
    let ((spun, spun_text), (looped, looped_text), (waited, waited_text), (locked, locked_text), (other, other_text), (ended, ended_text)) = tokio::join!(
        case(&trees[0].0, &spin, "spin"),
        case(&trees[1].0, &again, "again"),
        case(&trees[2].0, &wait, "wait"),
        case(&trees[3].0, &deadlock, "deadlock"),
        case(&trees[4].0, &blocked, "deadlock"),
        case(&trees[5].0, &spin, "none"),
    );
    assert!(spun.matched_expected && spun.outcome == ReproOutcome::HangTimeout, "{spun_text}");
    assert!(spun_text.contains("thread") && spun_text.contains("was running with lib_spin() on its stack") && spun_text.contains("driver spin"), "the program's own output is the run's: {spun_text}");
    assert!(spun.signature.as_ref().is_some_and(|s| s.frames.first().is_some_and(|f| f.starts_with("lib_spin src/lib.c:"))), "{:?}", spun.signature);
    assert!(!looped.matched_expected && looped.outcome == ReproOutcome::HangTimeout, "{looped_text}");
    // Which refusal depends on where the stops land: inside a call that then
    // returned, inside one that began after the first stop, or between two.
    assert!(looped_text.contains("the driver loops") || looped_text.contains("is the loop, not the target") || looped_text.contains("no thread's stack has lib_again() on it"), "{looped_text}");
    assert!(!waited.matched_expected && waited_text.contains("waiting in poll()"), "{waited_text}");
    assert!(locked.matched_expected && locked_text.contains("blocked acquiring a lock in pthread_mutex_lock()"), "{locked_text}");
    assert!(!other.matched_expected && other_text.contains("that the verifier's quotes do not take"), "{other_text}");
    assert!(ended.outcome == ReproOutcome::NotReproduced && ended.exit_code == Some(3) && ended_text.contains("driver none"), "{ended_text}");
}

/// The sampler only watches. A SIGINT the program sends itself reaches it,
/// and is no stop of the harness's timer, which alone stops it: a program
/// that interrupts itself and then ends well inside its limit did not run
/// out of time.
#[tokio::test]
async fn a_signal_the_program_raises_itself_reaches_it_and_stops_nothing() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    let (ran, text) = case_within(&dir.0, &target("lib_busy", (37, 41), "CWE-835"), "selfint", 8).await;
    assert!(ran.outcome == ReproOutcome::NotReproduced && !ran.matched_expected && ran.exit_code == Some(0), "{text}");
    assert!(text.contains("interrupted 2"), "the program's own handler took both: {text}");
}

/// A hang is one call that does not return. A driver that bounds each
/// attempt with a timer and jumps out of it, then calls the candidate
/// again from the same line, left each call between the stops: the calls
/// ended, whatever the stacks say at each stop.
#[tokio::test]
async fn a_call_the_driver_jumps_out_of_and_makes_again_is_no_hang() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    let (bounded, text) = case(&dir.0, &target("lib_spin", (5, 11), "CWE-835"), "bounded").await;
    assert!(!bounded.matched_expected && bounded.outcome == ReproOutcome::HangTimeout, "{text}");
    assert!(text.contains("the driver loops") || text.contains("is the loop, not the target"), "{text}");
}

/// A hang is the candidate's code that never returns, never the driver's:
/// a driver callback that spins under the candidate, and never returns
/// between the stops, is the driver's loop. A library loop that keeps
/// calling a callback that returns each time is the library's.
#[tokio::test]
async fn a_hang_in_the_drivers_own_callback_is_the_drivers() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..2).map(|_| tree()).collect();
    let (each, looping) = (target("lib_each", (29, 32), "CWE-835"), target("lib_loop", (33, 35), "CWE-835"));
    let ((spun, spun_text), (looped, looped_text)) = tokio::join!(case(&trees[0].0, &each, "callback"), case(&trees[1].0, &looping, "callbacks"));
    assert!(!spun.matched_expected && spun.outcome == ReproOutcome::HangTimeout, "{spun_text}");
    assert!(spun_text.contains("the driver's own code"), "{spun_text}");
    assert!(looped.matched_expected, "{looped_text}");
}
