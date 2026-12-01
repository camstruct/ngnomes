//! A hang, placed by stacks taken at the time limit and decided by code.
//!
//! Running out of time shows only that a run was slow. A driver's own loop
//! around a call that returns, a client waiting on its loopback peer, a
//! build in the run command and the reproducer's own `timeout` all run out
//! of time with no defect of the target's. So a run of a candidate that
//! predicts a hang starts its program as the debugger's child (`SCRIPT`),
//! and code's timer, a thread of the debugger's script, stops it twice,
//! `gap` seconds before the run's time limit and at it, with a SIGSTOP the
//! program can neither block nor catch. A stop counts only where the kernel
//! names the debugger as its sender; every other signal of the program's
//! reaches it but a SIGTRAP, which the debugger keeps for its breakpoints
//! and does not hand on, and a SIGSTOP the timer did not send, which is not
//! passed on. The script stops following the program at either, and at a
//! job-control stop (SIGTSTP, SIGTTIN, SIGTTOU) the program neither
//! catches nor ignores, which without the debugger would have stopped it
//! (`Raw::traps`, `Raw::held`): under the debugger the run past it is not
//! the one the program makes without it, and the execution showed nothing
//! either way. When the timer sent each stop is recorded, and when the
//! debugger saw it: a record places nothing unless the first was sent and
//! seen soon after it was due and each was seen after it was sent
//! (`timed`), since a program can hold the timer back or put off when the
//! stacks are read. Each stop records every thread's stack to a depth of
//! `Raw::walk` frames (a deeper one is cut, and places nothing), each frame
//! with where it is (its stack pointer, and where it resumes), its
//! processor time and the system call it is in.
//! The calls the driver had made into the project at the first stop, and
//! the project into the driver's code, are followed to their end: a
//! return, or the frame that made the call making it again by the same
//! call instruction, which a jump out of it leaves. A call the compiler
//! inlined into its caller's code is followed by the call it makes in turn
//! (`Call::via`). A call at the limit is the one followed only where the
//! frame that made it is the same one, where it was then.
//!
//! `decide` holds the hang only where the stack at the limit has the
//! candidate on it (`outcome::on_stack`), in a thread that is running: one
//! that gained at least half the processor time of the window between the
//! stops. One that waits for input, a timer, another thread or a peer is
//! waiting, not hanging, and one that gained less and waits on nothing ran
//! there for part of the time at most, or was held from running (by the
//! program, or by the debugger at a watch). For a deadlock or improper
//! locking (CWE-833, CWE-667, CWE-764) it must be a thread blocked
//! acquiring a lock, since there the blocked threads are the defect;
//! elsewhere a lock counts only where the verifier quoted the line that
//! takes it. The candidate's call must also be one call of the driver's
//! that did not end between the stops, and the thread must not sit inside
//! a call of the driver's own code that did not end either. What code
//! reads of what the run waited on (`waiting_elsewhere`) is the reason a
//! run whose stack could not be taken is refused, never accepted unplaced,
//! and is added to a refusal the stacks made.

use ngnomes_core::domain::{ExpectedSignal, PeerScript, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_sandbox::{ExecOptions, Sandbox};
use serde::Deserialize;

use crate::outcome;
use crate::peer;
use crate::seal;
use crate::tools::{Place, Target};

/// The gdb script. Fixed text: the run reaches it as its arguments only.
pub const SCRIPT: &str = include_str!("hang.py");

/// The program the debugger starts, fixed text: it gives the run's program
/// the run's own output, which the debugger's output does not take, and
/// becomes it. The debugger is handed it and the run as plain words, which
/// every version passes to the program as they are. A command text in
/// quotes is not: a debugger that escapes its arguments for a shell and
/// then starts the program without one (gdb 15, with `startup-with-shell`
/// off) splits that text at its spaces.
pub const START: &str = "exec \"$@\" >&3 2>&4 3>&- 4>&-\n";

/// Where the sampled runs' directories are drawn. The screen refuses a
/// reproducer's source or command that names it (`tools::harness_private`).
pub const SITE_PREFIX: &str = "/tmp/.ngnomes-hang-";

/// Where one sampled execution keeps the sampler's files: a directory
/// drawn for it outside the reproducer's, written by code just before the
/// execution (`install`) and removed after it, so that a program cannot
/// leave the next execution a script of its own. The program is not told
/// where it is (the script takes its settings out of the program's
/// environment) but can find it: its debugger's command line names it.
/// What makes a record the debugger's is the site's token. It is written
/// beside the scripts only once nothing of the reproducer's runs in the
/// container (`Sandbox::end_processes`, taken just before `install`, and
/// refusing where the kernel would let a process trace the ones it
/// spares), by a command the scan's event log keeps no text of; read and
/// deleted by the script before the program exists, in a debugger the
/// kernel holds non-dumpable (whose memory and environment a process of
/// the same user cannot read without a capability containers do not give;
/// a debugger that cannot be made so deletes it unread) and whose Python
/// reads no per-user startup files (`PYTHONNOUSERSITE`, which the user's
/// home, the reproducer's to write, would hold); and never written again:
/// the script seals its record with it (`seal`), and a record is the
/// sampler's only under that seal (`own`). Where there is no debugger,
/// the token is deleted before the program runs. The system's own
/// startup files, for gdb and its Python, are files only a write as root
/// changes, the known limit of replacing the debugger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    dir: String,
    token: String,
}

impl Site {
    pub fn draw() -> Self {
        let fresh = || uuid::Uuid::new_v4().simple().to_string();
        Self::at(&format!("{SITE_PREFIX}{}", &fresh()[..16]), &format!("{}{}", fresh(), fresh()))
    }
    /// A site at a directory of the caller's, with a token of the caller's,
    /// for tests and for a reader repeating a run by hand: its path is
    /// handed to the debugger, so it is plain (letters, digits and `/._-`),
    /// as a drawn one is.
    pub fn at(dir: &str, token: &str) -> Self {
        let dir = dir.trim_end_matches('/');
        assert!(!dir.is_empty() && dir.chars().all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c)), "a sampler's site is a plain path: {dir:?}");
        Self { dir: dir.to_string(), token: token.to_string() }
    }
    pub fn dir(&self) -> &str {
        &self.dir
    }
    /// What only the debugger's own record carries.
    pub fn token(&self) -> &str {
        &self.token
    }
    /// The gdb script.
    pub fn script_path(&self) -> String {
        format!("{}/hang.py", self.dir)
    }
    /// The start script (`START`).
    pub fn start_path(&self) -> String {
        format!("{}/start.sh", self.dir)
    }
    /// The token's file, which the script deletes once it has read it.
    pub fn token_path(&self) -> String {
        format!("{}/token", self.dir)
    }
    /// Where the script writes its record.
    pub fn record_path(&self) -> String {
        format!("{}/record.json", self.dir)
    }
    /// Where the script writes the pid of the program the timer stops.
    pub fn pid_path(&self) -> String {
        format!("{}/pid", self.dir)
    }
    /// Where the sampler says why the program ran without the debugger.
    pub fn unsampled_path(&self) -> String {
        format!("{}/unsampled", self.dir)
    }
    /// The debugger's own output.
    pub fn log_path(&self) -> String {
        format!("{}/gdb.log", self.dir)
    }
}

/// Write the sampler's files, its script, the start script and the
/// site's token, by code, into the execution's site, before any program of
/// the execution runs; the token by a command the scan's event log keeps
/// no text of (`SECRET_PREFIX`). True when all were written.
pub async fn install(sandbox: &dyn Sandbox, site: &Site) -> Result<bool> {
    for (path, text, secret) in [(site.script_path(), SCRIPT, false), (site.start_path(), START, false), (site.token_path(), site.token(), true)] {
        let write = crate::tools::write_command(&path, text);
        let write = if secret { format!("{} {write}", ngnomes_sandbox::SECRET_PREFIX) } else { write };
        if !sandbox.exec(&write, &ExecOptions::timeout(30)).await?.success() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The command that removes an execution's site once it is read.
pub fn remove_command(site: &Site) -> String {
    format!("rm -rf -- {}", quoted(site.dir()))
}

/// What the site says of a debugger that handed the timer no pid.
pub const NOT_STARTED: &str = "the debugger could not start the program";

/// What a timeout's stall says where no stack was taken and nothing more
/// is known.
pub const NOT_STOPPED: &str = "the run was not stopped under the debugger at its limit";

/// What the site says where the container has no debugger to run the
/// program under: the program ran as it is, and nothing wrote a record
/// of the sampler's.
pub const NO_DEBUGGER: &str = "there is no debugger with Python scripting in this container";

/// What the site says where the container's debugger has Python but runs
/// no thread of it while a command of its own runs (gdb before 10 holds
/// Python's lock through `continue`), so the sampler's timer would never
/// fire: the program ran as it is, as with no debugger.
pub const NO_TIMER: &str = "the debugger in this container runs no Python thread while the program runs, which the timer of the sampler needs (gdb 10 and later do)";

/// The probe that the container's gdb can run the sampler: a thread of
/// its Python runs while a command of the debugger's runs, and prints 42.
const TIMER_PROBE: &str = "python import threading, time; s = []; threading.Thread(target=lambda: (time.sleep(0.1), s.append(time.monotonic())), daemon=True).start(); gdb.execute(\"shell sleep 0.4\"); print(40 + 2 if s and s[0] < time.monotonic() - 0.15 else 0)";

/// Bytes of a record read back; one past them is no record.
pub const RECORD_CAP: usize = 8 << 20;

const READ_PID: &str = "NGNOMES-HANG-PID";
const READ_UNSAMPLED: &str = "NGNOMES-HANG-UNSAMPLED";
const READ_LOG: &str = "NGNOMES-HANG-LOG";
/// The line before the record in what `read_command` prints.
pub const READ_RECORD: &str = "NGNOMES-HANG-RECORD";

/// The command that reads an execution's site back: the pid the timer was
/// given, why the program ran without the debugger, the end of the
/// debugger's output, and the record, in that order.
pub fn read_command(site: &Site) -> String {
    format!(
        "echo {READ_PID}; cat -- {} 2>/dev/null; echo; echo {READ_UNSAMPLED}; cat -- {} 2>/dev/null; echo; echo {READ_LOG}; tail -c 1500 -- {} 2>/dev/null; echo; echo {READ_RECORD}; head -c {} -- {} 2>/dev/null",
        quoted(&site.pid_path()),
        quoted(&site.unsampled_path()),
        quoted(&site.log_path()),
        RECORD_CAP + 1,
        quoted(&site.record_path())
    )
}

/// What `read_command` read of an execution's site.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Read {
    pub pid: Option<u64>,
    pub unsampled: Option<String>,
    pub log: String,
    pub record: Option<String>,
}

/// Read what `read_command` printed.
pub fn read(stdout: &str) -> Read {
    let section = |from: &str, to: Option<&str>| -> String {
        let Some((_, rest)) = stdout.split_once(&format!("{from}\n")) else { return String::new() };
        match to.and_then(|t| rest.split_once(&format!("\n{t}\n"))) {
            Some((body, _)) => body.to_string(),
            None => rest.to_string(),
        }
    };
    let pid = section(READ_PID, Some(READ_UNSAMPLED)).trim().parse().ok();
    let unsampled = Some(section(READ_UNSAMPLED, Some(READ_LOG)).trim().to_string()).filter(|u| !u.is_empty());
    let log = section(READ_LOG, Some(READ_RECORD)).trim().to_string();
    let record = Some(section(READ_RECORD, None)).filter(|r| !r.trim().is_empty() && r.len() <= RECORD_CAP);
    Read { pid, unsampled, log, record }
}

/// What `read_command` prints, for a test's scripted sandbox.
pub fn read_output(pid: Option<u64>, unsampled: Option<&str>, log: &str, record: Option<&str>) -> String {
    format!(
        "{READ_PID}\n{}\n{READ_UNSAMPLED}\n{}\n{READ_LOG}\n{log}\n{READ_RECORD}\n{}",
        pid.map(|p| p.to_string()).unwrap_or_default(),
        unsampled.unwrap_or(""),
        record.unwrap_or("")
    )
}

/// Seconds a sampled run is given for the debugger to start the program,
/// beyond the run's own limit.
pub const START_SECS: u64 = 60;

/// Seconds past the limit for the second stack, the kill and the record.
pub const AFTER_SECS: u64 = 30;

/// Seconds between the two stops: the first stack is taken this long
/// before the limit, the second at it. A call that spans both has run at
/// least that long without returning.
pub fn gap(limit: u64) -> u64 {
    (limit / 5).clamp(1, 10)
}

/// When the timer's first stop is due: `gap` seconds before the limit, in
/// milliseconds after the program's pid is given. The second is due at
/// the limit.
pub fn first_stop_ms(limit: u64) -> u64 {
    limit.saturating_sub(gap(limit)) * 1000
}

/// The time a sampled run is given in all: the debugger's start, the
/// run's own limit, and what follows the second stop.
pub fn exec_timeout(limit: u64) -> u64 {
    limit + START_SECS + AFTER_SECS
}

/// Whether a run of this target has its stacks taken at the limit: a
/// driver's run of a candidate that predicts a hang. A campaign's replay
/// never matches a hang, and a candidate that predicts none is refused on
/// a timeout before any stack matters.
pub fn wanted(target: &Target) -> bool {
    target.place == Place::Path && target.candidate.expected_signal == ExpectedSignal::Hang
}

/// Programs that run a script or a build rather than being the program
/// whose stack is wanted, besides the shells and the words that start the
/// command after them, which the run screen reads too
/// (`screen::starts_another`).
const LAUNCHERS: &[&str] = &["script", "make", "gmake", "cmake", "ninja", "meson", "python", "python3", "perl"];

/// Whether the debugger can start a run's program itself: the command is
/// the program and plain arguments (`observe::direct`), and the program is
/// not a shell, a launcher or a script.
pub fn startable(run: &str) -> std::result::Result<(), String> {
    let run = run.trim();
    if crate::observe::direct(run).is_err() {
        return Err(format!("`{run}` is not a program and plain arguments (it has shell syntax, quotes, a redirection or a pipe), and the debugger that takes the stacks starts the program itself"));
    }
    let program = run.split_whitespace().next().unwrap_or("");
    let base = program.rsplit('/').next().unwrap_or(program);
    let core = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if crate::screen::starts_another(base) || crate::screen::starts_another(core) || LAUNCHERS.contains(&base) || LAUNCHERS.contains(&core) || base.ends_with(".sh") || base.ends_with(".py") {
        return Err(format!("the run starts `{program}`, which starts another program or runs a script, and the debugger takes the stacks of the program the run starts"));
    }
    Ok(())
}

/// A word for a single-quoted shell string.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// The shell that runs `run` (startable) under the debugger, whose script
/// stops it `gap` seconds before the limit and at it (the times it is
/// given, `NGNOMES_HANG_TIMES`). The debugger starts the start script (`START`, written into the
/// execution's `site` by `install`) with the run's words, each a plain
/// word, and the script's settings name the site, which the script takes
/// out of the program's environment. Where the container has no debugger
/// that can run the sampler (none with Python, `NO_DEBUGGER`, or one whose
/// Python runs no thread while the program runs, `NO_TIMER`: `TIMER_PROBE`)
/// the program runs as it is, the reason is left in the site for the
/// harness, and the token is deleted before it runs.
/// Where it has one, the program runs only under it, and the run's status
/// is the debugger's: a program is never started again without the
/// debugger, which would run it with the debugger's record to read. A
/// debugger that handed the timer no pid (it could not start the program,
/// or the program emptied the pid file) leaves the reason in the site
/// (`NOT_STARTED`), and the execution showed nothing; a program the start
/// script never reached is said in the record (`Raw::started`). Once the
/// debugger is done, the token is deleted whatever became of it.
pub fn command(run: &str, workdir: &str, limit: u64, site: &Site) -> String {
    // Plain paths (`Site::at`), each a plain word to the debugger too.
    let d = site.dir();
    let (script, start, record, pid, unsampled, log, token) = (site.script_path(), site.start_path(), site.record_path(), site.pid_path(), site.unsampled_path(), site.log_path(), site.token_path());
    let (first_ms, limit_ms) = (first_stop_ms(limit), limit * 1000);
    let run = run.trim();
    let work = quoted(workdir);
    format!(
        "mkdir -p {d}; rm -f {pid} {record} {unsampled}
if PYTHONNOUSERSITE=1 gdb -q -nx -batch -ex '{TIMER_PROBE}' 2>/dev/null | grep -q 42; then
ASAN_OPTIONS=\"${{ASAN_OPTIONS:+$ASAN_OPTIONS:}}detect_leaks=0\" PYTHONNOUSERSITE=1 NGNOMES_HANG_OUT={record} NGNOMES_HANG_PID={pid} NGNOMES_HANG_TOKEN={token} NGNOMES_HANG_WORK={work} NGNOMES_HANG_TIMES={first_ms},{limit_ms} gdb -q -nx -batch -iex 'set debuginfod enabled off' -x {script} --args sh {start} {run} 3>&1 4>&2 >{log} 2>&1
ngnomes_status=$?
rm -f {token}
[ -s {pid} ] || {{ echo '{NOT_STARTED}:'; tail -c 600 {log}; }} > {unsampled} 2>/dev/null
exit $ngnomes_status
fi
rm -f {token}
if PYTHONNOUSERSITE=1 gdb -q -nx -batch -ex 'python print(40 + 2)' 2>/dev/null | grep -q 42; then echo '{NO_TIMER}'; else echo '{NO_DEBUGGER}'; fi > {unsampled}
exec {run}"
    )
}

// ---- the script's record ---------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Raw {
    pub pid: u64,
    /// The kernel's clock ticks per second, in which processor time is
    /// counted (`sysconf(_SC_CLK_TCK)`).
    pub hz: Option<u64>,
    /// How deep the script read each stack (its `MAX_FRAMES`): a stack
    /// deeper than that is marked cut. `None` in a record made before the
    /// script read stacks that deep, marked them cut, followed the call
    /// under one the compiler inlined, or marked inlined frames.
    pub walk: Option<u64>,
    pub samples: Vec<RawSample>,
    /// The calls into the program's code followed from the first stop.
    pub armed: Vec<RawCall>,
    /// Those of them that returned before the second.
    pub returned: Vec<RawCall>,
    /// Calls the first stop would have followed that the compiler inlined
    /// into their caller's own code: nothing made them and no return ends
    /// them, so they were not followed.
    pub inlined: Vec<RawCall>,
    pub end: Option<RawEnd>,
    /// Whether the start script reached the run's program: `Some(false)`
    /// when the debugger's program never became another (the start script
    /// could not run it), `None` in a record that does not say.
    pub started: Option<bool>,
    pub errors: Vec<String>,
    /// When the timer sent each of its stops: milliseconds after the
    /// program's pid was given, as the debugger's own clock read them.
    pub sent: Vec<u64>,
    /// A SIGTRAP the program raised itself, which the debugger keeps for its
    /// breakpoints and does not hand on, or another stop the script does
    /// not know: it stopped following the program there, since under the
    /// debugger the run past it is not the one the program makes without
    /// it.
    pub traps: u64,
    /// A stop the timer did not send that would have held the program
    /// without the debugger: a SIGSTOP (the program's own, or one a process
    /// it started sent), or a job-control stop (SIGTSTP, SIGTTIN, SIGTTOU)
    /// the program neither catches nor ignores. The script stopped
    /// following it there.
    pub held: u64,
    /// Which signal that was.
    pub held_by: Option<String>,
    /// The calls of the driver's own code a project frame made that were
    /// running at the second stop (callbacks), each followed for a moment
    /// past the limit to its return.
    pub after: Vec<RawAfter>,
    /// How long that moment was given, in milliseconds.
    pub after_ms: Option<u64>,
    /// When it began: milliseconds after the program's pid was given.
    pub after_from: Option<u64>,
    /// How the program ended in that moment, where it did: what it wrote
    /// then is no part of the run, which a plain run's limit ended.
    pub after_end: Option<RawEnd>,
}

/// A call of the driver's own code, running at the second stop.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawAfter {
    pub lwp: u64,
    pub function: String,
    pub file: String,
    pub caller: RawFrame,
    /// When it returned, as the debugger saw it: milliseconds after the
    /// program's pid was given; `None` where it did not.
    pub returned: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawSample {
    pub threads: Vec<RawThread>,
    /// When the debugger saw the stop: milliseconds after it was given the
    /// program's pid, which the timer's times count from too.
    pub at: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawThread {
    pub lwp: u64,
    pub frames: Vec<RawFrame>,
    pub cpu: Option<u64>,
    pub syscall: Option<i64>,
    /// Its outermost frames were not read: the stack is deeper than the
    /// script reads (`Raw::walk`), or than what it read at that stop in all,
    /// or the debugger could not unwind it further. Nothing on it was
    /// followed.
    pub cut: bool,
}

/// A frame as the script records it: where its code is, and where the
/// frame is.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawFrame {
    pub function: String,
    pub file: String,
    pub line: u32,
    /// Its stack pointer: for a frame that made a call, the one it had at
    /// the call, which it keeps for as long as the call runs.
    pub sp: Option<u64>,
    /// The address it runs at: for a frame that made a call, where it
    /// resumes once the call returns.
    pub pc: Option<u64>,
    /// Code of the program's own executable with no line information: a
    /// source compiled without debugging information.
    pub exe: bool,
}

impl RawFrame {
    /// Where the frame is: its stack pointer and the address it runs or
    /// resumes at, where the record says both.
    pub fn place(&self) -> Option<(u64, u64)> {
        self.sp.zip(self.pc)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawCall {
    pub lwp: u64,
    pub function: String,
    pub file: String,
    pub caller: RawFrame,
    /// Where the compiler inlined the call's function into its caller's
    /// code, or it went on to another by a jump: the function of the frame
    /// inside it that a call instruction went into, which was followed in
    /// its place. Empty otherwise.
    pub via: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawEnd {
    /// The timer stopped the program at the limit, and it was killed.
    pub stopped: bool,
    pub exit: Option<i64>,
    pub signal: Option<i64>,
}

impl Raw {
    /// The program was still running at the limit: the run ran out of time.
    pub fn stopped(&self) -> bool {
        self.end.as_ref().is_some_and(|e| e.stopped)
    }

    /// The program ended or was stopped at the limit, as the record says:
    /// an end with no exit status and no signal (the script's own kill of
    /// a program it gave up on, which gdb reports as an exit without a
    /// status) or no end at all is neither.
    pub fn ended(&self) -> bool {
        self.end.as_ref().is_some_and(|e| e.stopped || e.exit.is_some() || e.signal.is_some())
    }

    /// The status the script ends the debugger with for this record, which
    /// is the run's: 124 where the timer stopped the program, the
    /// program's own where it ended, 128 and the signal where one ended
    /// it, 125 where nothing says.
    pub fn status(&self) -> i32 {
        match &self.end {
            Some(e) if e.stopped => 124,
            Some(RawEnd { exit: Some(code), .. }) => (code & 0xFF) as i32,
            Some(RawEnd { signal: Some(signal), .. }) => 128 + *signal as i32,
            _ => 125,
        }
    }
}

/// The record, where it is the sampler's own and not one the run's
/// program or a process it left wrote: its seal is the one the site's
/// token gives its words, which only the script could make (`Site`), and
/// it agrees with the run: the command ended with the status the script
/// gives that record (`Raw::status`), and the record's program is the one
/// whose pid the timer was given. Where it is not, why.
pub fn own(read: &Read, out: &ngnomes_sandbox::CommandOutput, site: &Site) -> std::result::Result<Raw, String> {
    let text = read.record.as_deref().ok_or("the debugger left no record")?;
    let body = seal::open(site.token(), text).map_err(|why| format!("{why}: the debugger's script alone read the site's token, and seals its record with it (one the kernel could not hold non-dumpable seals none)"))?;
    let raw = parse(body).ok_or("the sealed record could not be read")?;
    if out.exit_code != Some(raw.status()) {
        return Err(format!("the run ended with status {:?}, and the debugger's own end gives this record {}", out.exit_code, raw.status()));
    }
    if raw.pid == 0 || read.pid != Some(raw.pid) {
        return Err(format!("the record's program ({}) is not the one the timer was given ({})", raw.pid, read.pid.map(|p| p.to_string()).unwrap_or_else(|| "none".into())));
    }
    Ok(raw)
}

/// How much earlier than its time a stop of the timer's may be recorded as
/// sent and still be its: the clock's own granularity. A timer never sends
/// early.
pub const STOP_SLACK_MS: u64 = 100;

/// How late the timer's first stop may be sent and still be on time: a
/// thread's wake-up, never more than a quarter of the gap. A later one was
/// held back (its debugger paused) while the program ran, and the program
/// may have begun the call the stops find only after the first was due.
pub fn first_late_ms(limit: u64) -> u64 {
    (gap(limit) * 1000 / 4).min(1000)
}

/// Whether a record's two stops are the timer's at its times. The timer
/// stops the program with a SIGSTOP, which the program can neither block
/// nor catch, sent by the debugger itself; the script takes only a stop
/// the kernel says the debugger sent, which a program can make a SIGSTOP
/// of its own say (below), and the times it was sent are the debugger's
/// own reading. The first must have been sent on time, no later than
/// `first_late_ms` after it was due (a later one was held back: the
/// program paused its debugger), and the second no earlier than the
/// limit; a second sent late only widens the window, which `busy_ticks`
/// asks more of. The stacks are read when the debugger sees a stop, which
/// the program can put off, not when the timer sent it: it can starve the
/// thread the kernel wakes to take a SIGSTOP sent to the process, pause
/// the debugger once the stop is taken while its other threads run on, or
/// send itself a SIGSTOP whose sender field names the debugger (the kernel
/// takes any sender a process gives a signal to itself) while the timer's
/// own is lost behind it. So each stop must have been seen no earlier than
/// it was sent, and the first no later than `first_late_ms` after it was
/// due, however late it was sent: the first stacks are read within that
/// of their time. Measured, a program whose debug information is large is
/// seen late the first time its symbols are read: under gdb 15.1, 0.23 s
/// after the send for 46 MB in one unit; under gdb 18.1, 0.25 s for 8 MB
/// (a quarter of a gap of one second, the gap of any limit under 10 s),
/// against a second at the default limit. Where the stops are not the
/// timer's, why.
pub fn timed(raw: &Raw, limit: u64) -> std::result::Result<(), String> {
    let (first, last) = (first_stop_ms(limit), limit * 1000);
    if raw.samples.len() < 2 {
        return Ok(());
    }
    let [a, b, ..] = raw.sent.as_slice() else { return Err("the record does not say when the timer sent its stops".into()) };
    if a + STOP_SLACK_MS < first || *a > first + first_late_ms(limit) {
        return Err(format!("the timer's first stop was sent {:.1} s after the program started, and was due at {} s: the timer was held back, and what the program did when it was due is not known", *a as f64 / 1000.0, first / 1000));
    }
    if b + STOP_SLACK_MS < last {
        return Err(format!("the timer's second stop was sent {:.1} s after the program started, before the limit of {} s", *b as f64 / 1000.0, limit));
    }
    let (Some(x), Some(y)) = (raw.samples[0].at, raw.samples[1].at) else { return Err("the record does not say when the debugger saw the timer's stops".into()) };
    if x + STOP_SLACK_MS < *a || y + STOP_SLACK_MS < *b {
        return Err(format!("a stop was seen before the timer sent it (seen {:.1} s and {:.1} s after the program started, sent at {:.1} s and {:.1} s): the program stopped itself, and its stacks are none of the timer's", x as f64 / 1000.0, y as f64 / 1000.0, *a as f64 / 1000.0, *b as f64 / 1000.0));
    }
    if x > first + first_late_ms(limit) {
        return Err(format!("the timer's first stop was due {} s after the program started but seen {:.1} s after it (sent {:.1} s after it): the program, or the debugger's first reading of a large program's symbols, kept it from being taken or seen when it was due, and its stacks are not at the timer's time", first / 1000, (x - first) as f64 / 1000.0, a.saturating_sub(first) as f64 / 1000.0));
    }
    Ok(())
}

/// What `read_command` prints for the site `command` reads, with the
/// record sealed under the token the commands before it wrote into that
/// site: for a test's scripted sandbox (`ScriptedSandbox::on_stdout_fn`),
/// which cannot know the token a run draws.
pub fn read_output_for(command: &str, before: &[String], pid: Option<u64>, unsampled: Option<&str>, log: &str, record: Option<&str>) -> String {
    let site = command.split(SITE_PREFIX).nth(1).and_then(|rest| rest.split('/').next()).map(|tail| format!("{SITE_PREFIX}{tail}"));
    let token = site.and_then(|site| {
        let written = format!("cat > '{site}/token' <<'");
        before.iter().rev().find(|c| c.contains(&written)).and_then(|c| c.lines().nth(1)).map(str::to_string)
    });
    let record = record.map(|text| match &token {
        Some(token) => seal::seal(token, text),
        None => text.to_string(),
    });
    read_output(pid, unsampled, log, record.as_deref())
}

/// The script's record, as it wrote it: its words, whether or not they
/// carry a seal, which this does not check (`own` does).
pub fn parse(text: &str) -> Option<Raw> {
    serde_json::from_str(seal::body(text)).ok()
}

// ---- the stacks ------------------------------------------------------------

/// What a run that ran out of time showed of where it was: the stacks
/// taken at the limit and the calls followed between them, or why there
/// are none; and a reason by code that the run was waiting on something
/// other than the target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stall {
    /// The stops, in order; the last at the limit.
    pub samples: Vec<Sample>,
    /// The calls into the project's code followed from the first stop.
    pub armed: Vec<Call>,
    /// Those that returned before the last stop.
    pub returned: Vec<Call>,
    /// Calls the compiler inlined into the driver's own code, which the
    /// first stop could not follow.
    pub inlined: Vec<Call>,
    /// What the debugger noted (a call it could not follow, a watch it
    /// could not set), shown with the stacks.
    pub notes: Vec<String>,
    /// Seconds between the timer's stops.
    pub gap_secs: u64,
    /// Milliseconds between the timer's two stops, where the record says:
    /// the longer of the window it sent them in and the one the debugger
    /// saw them in. A window longer than the gap is judged by its own
    /// length.
    pub window_ms: Option<u64>,
    /// Clock ticks per second of the processor time the stops record.
    pub hz: u64,
    /// Why no stack was taken, when none was.
    pub unsampled: Option<String>,
    /// What the run was waiting on, by code, when it was not the target:
    /// the peer, a build, its own `timeout`.
    pub waiting: Option<String>,
    /// The calls of the driver's own code a project frame made that were
    /// running at the limit (callbacks), and whether each returned in the
    /// moment past it (`after_ms`) that the script followed it for.
    pub after: Vec<After>,
    /// That moment, in milliseconds.
    pub after_ms: u64,
    /// How deep the debugger read each stack (`Raw::walk`).
    pub walk: u64,
}

/// A call of the driver's own code running at the limit, as a callback of
/// `caller`'s, and whether it returned within the moment past the limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct After {
    pub lwp: u64,
    pub function: String,
    pub caller: String,
    /// Where the project frame that made the call was (`RawFrame::place`).
    pub at: Option<(u64, u64)>,
    pub returned: bool,
}

/// One stop: every thread's stack.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sample {
    pub threads: Vec<Thread>,
}

/// A thread at one stop.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Thread {
    /// The kernel's id of the thread.
    pub lwp: u64,
    /// Its frames in the tree (the project's and the driver's), innermost
    /// first, as a report's frames are written (`function file:line`).
    pub frames: Vec<String>,
    /// The functions of the frames inside its innermost frame in the tree,
    /// innermost first: the C library and the sanitizer's runtime, the
    /// call the program made into them last.
    pub inner: Vec<String>,
    /// Processor time the kernel counts for the thread, in clock ticks.
    pub cpu: Option<u64>,
    /// The system call it is in, by number; `None` where it is in none or
    /// the kernel did not say.
    pub syscall: Option<i64>,
    /// Where each of `frames` is: its stack pointer and the address it runs
    /// or resumes at (`RawFrame::place`), `None` where the record does not
    /// say.
    pub places: Vec<Option<(u64, u64)>>,
    /// A frame of the driver's own code with no line information (a source
    /// of the driver's compiled without debugging information: a frame of
    /// the program's own executable with no line information whose
    /// function the driver's sources define, `DriverCode`), wherever it is
    /// on the stack: its function's name.
    pub blind: Option<String>,
    /// Its outermost frames were not read (`RawThread::cut`).
    pub cut: bool,
}

/// A call into the project's code: the function the call entered and the
/// driver's frame that made it (empty on a thread no driver frame is on).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Call {
    pub lwp: u64,
    pub function: String,
    pub caller: String,
    /// Where the frame that made the call was (`RawFrame::place`): a call
    /// at the limit is this one only where the frame that made it is there
    /// still.
    pub at: Option<(u64, u64)>,
    /// The function a call instruction went into where the call's own was
    /// inlined into its caller's code, or went on by a jump (`RawCall::via`).
    pub via: String,
}

impl Stall {
    /// A run that ran out of time with no stack taken.
    pub fn unsampled(why: impl Into<String>) -> Stall {
        Stall { unsampled: Some(why.into()), ..Default::default() }
    }

    /// The thread a hang's signature shows: at the limit, the first that is
    /// running in the project's code, else the first with a frame of it.
    pub fn principal(&self) -> Option<&Thread> {
        let last = self.samples.last()?;
        let project = |t: &Thread| t.frames.iter().any(|f| !outcome::is_driver_frame(f));
        let before = |t: &Thread| self.samples.first().and_then(|s| s.threads.iter().find(|b| b.lwp == t.lwp));
        let running = last.threads.iter().find(|t| project(t) && doing(before(t), t, self.busy_ticks()) == Doing::Running);
        running.or_else(|| last.threads.iter().find(|t| project(t))).or_else(|| last.threads.iter().find(|t| !t.frames.is_empty()))
    }

    /// The processor time, in clock ticks, that a thread running all along
    /// gains in half the time between the stops (the gap, or the stops' own
    /// window where that is longer): one that gained at least that much was
    /// running, whatever call a stop caught it in.
    pub fn busy_ticks(&self) -> u64 {
        let hz = if self.hz == 0 { CLOCK_TICKS } else { self.hz };
        (self.gap_secs * 1000).max(self.window_ms.unwrap_or(0)) * hz / 2000
    }
}

/// A frame as reports write them, where it is in the tree.
fn tree_frame(f: &RawFrame, markers: &[&str]) -> Option<String> {
    if f.file.is_empty() {
        return None;
    }
    let path = outcome::tree_path(&f.file, markers)?;
    Some(format!("{} {path}:{}", outcome::function_name(&f.function), f.line))
}

/// The functions the driver's own sources define. A frame of the program's
/// own executable with no line information is code compiled without
/// debugging information; it is the driver's (a source of the driver's
/// compiled without `$NGNOMES_CFLAGS`) only where one of the driver's
/// sources defines its function. What else the executable holds with no
/// line information, the C library's start, a sanitizer runtime linked
/// into it (its thread start, its wrappers of the callbacks it passes
/// on), a linker's stub, code of the project's own that its build
/// compiled so, the driver defines none of.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriverCode(std::collections::BTreeSet<String>);

impl DriverCode {
    /// The functions the given files (path and text) define: those the
    /// compilers take as C, C++ or Objective-C, read as the analysis reads
    /// the tree's.
    pub fn of<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let texts: Vec<(std::path::PathBuf, Vec<u8>)> = files.into_iter().filter(|(p, _)| crate::screen::is_c_file(p)).map(|(p, t)| (std::path::PathBuf::from(p), t.as_bytes().to_vec())).collect();
        if texts.is_empty() {
            return Self::default();
        }
        Self(ngnomes_analysis::extract::extract_texts(&texts).functions.iter().map(|f| own_name(&f.name)).collect())
    }

    /// Functions by name, as a test gives them.
    pub fn named(names: &[&str]) -> Self {
        Self(names.iter().map(|n| own_name(n)).collect())
    }

    /// Whether the driver's sources define the function a frame runs, as
    /// the debugger names it.
    pub fn defines(&self, function: &str) -> bool {
        self.0.contains(&own_name(function))
    }
}

/// A function's name as its definition writes it, from the name the
/// debugger gives its frame: without a parameter list
/// (`asan_thread_start(void*)`), a clone's or a stub's suffix
/// (`cb.constprop.0`, `getenv@plt`, `f(int) [clone .cold]`) and the scopes
/// it is declared in (`ns::cb`).
fn own_name(function: &str) -> String {
    let f = function.split(" [clone").next().unwrap_or(function);
    let f = outcome::function_name(f);
    let f = f.rsplit("::").next().unwrap_or(&f);
    f.split(['.', '@']).next().unwrap_or(f).trim().to_string()
}

/// The record's stacks, with paths as the tree names them; `driver` says
/// which functions the driver's own sources define.
pub fn stall(raw: &Raw, markers: &[&str], driver: &DriverCode, gap_secs: u64) -> Stall {
    let thread = |t: &RawThread| Thread {
        lwp: t.lwp,
        frames: t.frames.iter().filter_map(|f| tree_frame(f, markers)).collect(),
        inner: t.frames.iter().take_while(|f| tree_frame(f, markers).is_none()).map(|f| f.function.clone()).collect(),
        cpu: t.cpu,
        syscall: t.syscall,
        places: t.frames.iter().filter(|f| tree_frame(f, markers).is_some()).map(RawFrame::place).collect(),
        // Anywhere on the stack, inside its frames in the tree (a callback)
        // or outside them (its main, a thread's start), a frame of the
        // program's own code with no line information that the driver's
        // sources define.
        blind: t.frames.iter().find(|f| f.exe && driver.defines(&f.function)).map(|f| f.function.clone()),
        cut: t.cut,
    };
    let call = |c: &RawCall| {
        let caller = tree_frame(&c.caller, markers).unwrap_or_default();
        Call { lwp: c.lwp, function: outcome::function_name(&c.function), at: c.caller.place().filter(|_| !caller.is_empty()), caller, via: if c.via.is_empty() { String::new() } else { outcome::function_name(&c.via) } }
    };
    let samples: Vec<Sample> = raw.samples.iter().map(|s| Sample { threads: s.threads.iter().map(thread).collect() }).collect();
    let unsampled = (samples.len() < 2).then(|| match raw.errors.first() {
        Some(e) => format!("the debugger took {} of the two stacks ({e})", samples.len()),
        None => format!("the debugger took {} of the two stacks", samples.len()),
    });
    // The window the threads' processor time counts: the timer's own, or
    // the longer one between the stops as the debugger saw them, where the
    // second was taken or seen late (`timed` refuses a first seen late).
    let sent = match raw.sent.as_slice() {
        [a, b, ..] => Some(b.saturating_sub(*a)),
        _ => None,
    };
    let seen = match raw.samples.as_slice() {
        [x, y, ..] => x.at.zip(y.at).map(|(x, y)| y.saturating_sub(x)),
        _ => None,
    };
    let window_ms = sent.max(seen);
    // A callback running at the limit returned in the moment past it only
    // where the debugger saw it return within that moment of its start (a
    // return it saw later, the program having paused it, does not count).
    let after_ms = raw.after_ms.unwrap_or(0);
    let after = raw
        .after
        .iter()
        .map(|a| {
            let caller = tree_frame(&a.caller, markers).unwrap_or_default();
            let returned = match (a.returned, raw.after_from) {
                (Some(r), Some(from)) => r <= from + after_ms + STOP_SLACK_MS,
                _ => false,
            };
            After { lwp: a.lwp, function: outcome::function_name(&a.function), at: a.caller.place().filter(|_| !caller.is_empty()), caller, returned }
        })
        .collect();
    Stall {
        samples,
        armed: raw.armed.iter().map(call).collect(),
        returned: raw.returned.iter().map(call).collect(),
        inlined: raw.inlined.iter().map(call).collect(),
        notes: raw.errors.iter().take(4).cloned().collect(),
        gap_secs,
        window_ms,
        hz: raw.hz.filter(|h| *h > 0).unwrap_or(CLOCK_TICKS),
        unsampled,
        waiting: None,
        after,
        after_ms,
        walk: raw.walk.unwrap_or(0),
    }
}

/// The clock ticks per second Linux counts processor time in, where a
/// record does not say.
pub const CLOCK_TICKS: u64 = 100;

// ---- what a thread was doing -----------------------------------------------

/// Calls that acquire a lock: a mutex, a read-write lock, a spin lock, a
/// semaphore taken as one, a file lock.
const LOCKS: &[&str] = &[
    "pthread_mutex_lock", "pthread_mutex_timedlock", "pthread_mutex_clocklock", "pthread_rwlock_rdlock", "pthread_rwlock_wrlock", "pthread_rwlock_timedrdlock", "pthread_rwlock_timedwrlock", "pthread_rwlock_clockrdlock", "pthread_rwlock_clockwrlock", "pthread_spin_lock", "mtx_lock", "mtx_timedlock", "sem_wait", "sem_timedwait", "sem_clockwait", "flock", "lockf",
];

/// Calls that wait: for input, a connection, a timer, a signal, another
/// thread or a child.
const WAITS: &[&str] = &[
    "poll", "ppoll", "select", "pselect", "pselect6", "epoll_wait", "epoll_pwait", "epoll_pwait2", "read", "readv", "pread", "preadv", "recv", "recvfrom", "recvmsg", "recvmmsg", "accept", "accept4", "connect", "pthread_cond_wait", "pthread_cond_timedwait", "pthread_cond_clockwait", "cnd_wait", "cnd_timedwait", "pthread_join", "pthread_timedjoin_np", "pthread_barrier_wait", "sleep", "usleep", "nanosleep", "clock_nanosleep", "thrd_sleep", "pause", "sigsuspend", "sigwait", "sigwaitinfo", "sigtimedwait", "wait", "waitpid", "wait3", "wait4", "waitid", "msgrcv", "semop", "semtimedop", "getchar", "fgetc", "getc", "fgets", "fread", "getline", "getdelim", "scanf", "fscanf",
];

/// A C library function's name as its callers write it: without the
/// sanitizer's interceptor prefix (`__interceptor_poll`), the library's
/// internal aliases (`__GI___poll`, `__libc_read`) and its symbol versions
/// and 64-bit suffixes (`pread64`, `@@GLIBC_2.2.5`).
fn call_name(function: &str) -> String {
    let mut s = function.split('@').next().unwrap_or(function).trim();
    loop {
        let before = s;
        s = s.trim_start_matches('_');
        for prefix in ["interceptor_", "GI_", "libc_", "wrap_"] {
            if let Some(rest) = s.strip_prefix(prefix) {
                s = rest;
            }
        }
        if s == before {
            break;
        }
    }
    for suffix in ["_nocancel", "_time64", "64"] {
        if let Some(rest) = s.strip_suffix(suffix).filter(|r| !r.is_empty() && !r.ends_with('_')) {
            s = rest;
        }
    }
    s.to_string()
}

/// Spin locks: a thread blocked acquiring one burns processor time.
const SPINS: &[&str] = &["pthread_spin_lock"];

/// What a thread was doing at the limit.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Doing {
    /// Running the program's code: it gained at least half the processor
    /// time a thread running all along between the stops gains
    /// (`Stall::busy_ticks`), whatever call it was caught in.
    Running,
    /// Acquiring a lock, by the call named.
    Locking(String),
    /// Waiting, in the call named.
    Waiting(String),
    /// In no call that waits and in no system call, and it gained less
    /// processor time than that: `gained` of `busy` clock ticks, `None`
    /// where the kernel's readings are not both there.
    Short { gained: Option<u64>, busy: u64 },
}

impl Doing {
    fn says(&self) -> String {
        match self {
            Doing::Running => "running".into(),
            Doing::Locking(c) => format!("blocked acquiring a lock in {c}()"),
            Doing::Waiting(c) if c.starts_with("system call") => format!("waiting in {c}"),
            Doing::Waiting(c) => format!("waiting in {c}()"),
            Doing::Short { gained: Some(g), busy } => format!("in no call that waits, and ran for less than half the time between the stacks: it gained {g} of the {busy} clock ticks of processor time half that time holds"),
            Doing::Short { gained: None, .. } => "in no call that waits, with no reading of the processor time it gained between the stacks".into(),
        }
    }
}

/// What thread `last` was doing at the limit, `first` being the same
/// thread at the first stop. The kernel's word decides whether it ran: a
/// thread that gained at least `busy` clock ticks of processor time
/// between the stops was running, whatever call the last stop caught it in
/// (a loop that writes each round, or reads at the end of its input, spends
/// most of its time running), unless it was spinning on a spin lock. A
/// thread that gained less was not running all along, and is read by what
/// it was in: the call the program made into the C library last (the
/// outermost of the frames inside its innermost frame in the tree) when
/// that call locks or waits, else any call inside it that does, else the
/// system call the kernel says it is in; in none, it ran for part of the
/// time at most (a call that began after the first stop, or a thread the
/// program kept from running).
fn doing(first: Option<&Thread>, last: &Thread, busy: u64) -> Doing {
    let names: Vec<String> = last.inner.iter().map(|f| call_name(f)).collect();
    let locks = |n: &String| LOCKS.contains(&n.as_str());
    let waits = |n: &String| WAITS.contains(&n.as_str());
    let gained = match (first.and_then(|t| t.cpu), last.cpu) {
        (Some(a), Some(b)) => Some(b.saturating_sub(a)),
        _ => None,
    };
    if let Some(spin) = names.last().filter(|n| SPINS.contains(&n.as_str())) {
        return Doing::Locking(spin.clone());
    }
    if busy > 0 && gained.is_some_and(|g| g >= busy) {
        return Doing::Running;
    }
    if let Some(made) = names.last() {
        if locks(made) {
            return Doing::Locking(made.clone());
        }
        if waits(made) {
            return Doing::Waiting(made.clone());
        }
    }
    if let Some(n) = names.iter().find(|n| locks(n)) {
        return Doing::Locking(n.clone());
    }
    if let Some(n) = names.iter().find(|n| waits(n)) {
        return Doing::Waiting(n.clone());
    }
    if let Some(nr) = last.syscall.filter(|n| *n >= 0) {
        return Doing::Waiting(format!("system call {nr}"));
    }
    Doing::Short { gained, busy }
}

/// Whether a candidate's class is a deadlock or improper locking, where
/// threads blocked on a lock are the defect itself.
pub fn locking(c: &VulnerabilityCandidate) -> bool {
    c.cwe.as_ref().and_then(|w| w.0.trim().trim_start_matches("CWE-").trim_start_matches("cwe-").parse::<u32>().ok()).is_some_and(|n| matches!(n, 833 | 667 | 764))
}

/// The call of the driver's under which a frame of the candidate runs:
/// walking out from the candidate's frame at `at`, the last of the
/// project's frames before a frame of the driver's, that driver frame
/// (empty when the thread has none above) and where it is in `frames`.
fn entry(frames: &[String], at: usize) -> (String, String, Option<usize>) {
    let mut j = at;
    while j + 1 < frames.len() && !outcome::is_driver_frame(&frames[j + 1]) {
        j += 1;
    }
    (outcome::frame_function(&frames[j]).to_string(), frames.get(j + 1).cloned().unwrap_or_default(), (j + 1 < frames.len()).then_some(j + 1))
}

/// Whether the line a thread's innermost frame in the project is on, the
/// one that took the lock it is blocked on, is a line the verifier quoted.
fn quoted_lock(target: &Target, t: &Thread) -> bool {
    t.frames.iter().find(|f| !outcome::is_driver_frame(f)).and_then(|f| outcome::frame_place(f)).is_some_and(|(_, file, line)| target.ties.quoted.iter().any(|(q, l)| *l == line && outcome::same_file(q, file)))
}

/// Why a run that ran out of time is no hang of the candidate's because
/// no stack was taken.
fn no_stack(name: &str, why: &str) -> String {
    format!("the run exceeded its time limit, but no stack could be taken there ({why}), so where it was is not known: a timeout counts as a hang only where a stack taken at the limit has {name}() on it, and is never accepted unplaced. Run the driver as the program and plain arguments, so the debugger can start it and take the stacks")
}

/// Whether the stacks taken at the limit place a hang at the candidate,
/// and how; or why not. The stacks decide: a thread at the limit with the
/// candidate on its stack that is running (for the locking classes,
/// blocked acquiring a lock; elsewhere a lock counts where the verifier
/// quoted the line that takes it), under one call of the driver's that the
/// first stop followed and that did not return before the second (made by
/// the same frame, where it was then: a fresh call through the same line
/// from another frame is another call), on a stack read to its end with no
/// frame of the driver's own code that has no line information, and not
/// inside a call of the driver's own code (a callback) that did not return
/// either, nor one the first stop also caught it inside under the same
/// call. What code read of what the run waited on (`Stall::waiting`)
/// says why a timeout with no stack has no place, and is added to a
/// refusal the stacks made: where the stacks place the hang, a client
/// waiting on its peer is already refused as waiting in its receive.
pub fn decide(target: &Target, stall: Option<&Stall>) -> std::result::Result<String, String> {
    let name = target.function.as_str();
    let Some(stall) = stall else { return Err(no_stack(name, "the run was not made by the harness's sampler")) };
    let (first, last) = match (stall.samples.first(), stall.samples.last()) {
        (Some(first), Some(last)) if stall.samples.len() >= 2 => (first, last),
        _ => return Err(stall.waiting.clone().unwrap_or_else(|| no_stack(name, stall.unsampled.as_deref().unwrap_or("none was taken")))),
    };
    let besides = |why: String| match &stall.waiting {
        Some(waited) => format!("{why}. Code also read of the run: {waited}"),
        None => why,
    };
    let lock_class = locking(&target.candidate);
    let places = target.places();
    let candidate_at = |frames: &[String]| frames.iter().rposition(|f| places.iter().any(|p| outcome::on_stack(std::slice::from_ref(f), p)));
    // The most telling refusal of a thread with the candidate on its stack.
    let mut refusals: Vec<(u8, String)> = Vec::new();
    for t in &last.threads {
        let Some(at) = candidate_at(&t.frames) else { continue };
        let Some(before) = first.threads.iter().find(|b| b.lwp == t.lwp) else {
            refusals.push((1, format!("{name}() is on thread {}'s stack at the limit ({}), but the thread did not exist {} s before the limit, when the first stack was taken: a hang is a call that does not return, and this one had run for less than that", t.lwp, outcome::shown(&t.frames), stall.gap_secs)));
            continue;
        };
        let before = Some(before);
        let did = doing(before, t, stall.busy_ticks());
        let claimed = matches!(did, Doing::Locking(_)) && !lock_class && quoted_lock(target, t);
        let shown = outcome::shown(&t.frames);
        let (function, caller, caller_at) = entry(&t.frames, at);
        let same = |c: &Call| c.lwp == t.lwp && c.function == function && c.caller == caller;
        // Where the frame that made the call at the limit is: the call
        // followed from the first stop is this one only where its frame was
        // there then. A thread's outermost call has no such frame.
        let here = caller_at.and_then(|i| t.places.get(i).copied().flatten());
        let this = |c: &Call| same(c) && (caller.is_empty() || (c.at.is_some() && c.at == here));
        let from = if caller.is_empty() { "the thread's own start".to_string() } else { caller.clone() };
        let structural = || -> Option<(u8, String)> {
            // Which call of the driver's this is cannot be told on a stack
            // whose outermost frames were not read.
            if t.cut || before.is_some_and(|b| b.cut) {
                return Some((0, format!("{name}() is on thread {}'s stack at the limit ({shown}), but the thread's stack was deeper than the {} frames the debugger reads at a stop: which call of the driver's it runs under, and whether that call ended between the stacks, cannot be told. Keep the stack the driver's input makes shallower than that (a recursion that never ends overflows the stack, which the sanitizer reports, rather than hanging)", t.lwp, stall.walk)));
            }
            // Nor through the driver's own code with no line information.
            if let Some(blind) = t.blind.as_ref().or(before.and_then(|b| b.blind.as_ref())) {
                return Some((0, format!("{name}() is on thread {}'s stack at the limit ({shown}), but the driver's own code with no debugging information ({blind}()) is on that stack: which call of the driver's the candidate runs under, whether that call ended between the stacks, and whether the thread was in the driver's own code, cannot be told. Compile every source of the driver with $NGNOMES_CFLAGS, which carries the debugging information the debugger reads", t.lwp)));
            }
            if !stall.armed.iter().any(this) && stall.inlined.iter().any(same) {
                return Some((1, format!("{name}() is on thread {}'s stack at the limit ({shown}), but the compiler inlined {function}() into the driver's own code at {from}, and it makes no call of its own into the project's code there: no instruction made that call and no return ends it, so the debugger cannot follow it. Reach {function}() through a function the project's build compiled (a call the compiler makes); -fno-inline after $NGNOMES_CFLAGS keeps a plain `static inline` function out of line, but not one declared always_inline", t.lwp)));
            }
            if let Some(ended) = stall.returned.iter().find(|c| same(c)) {
                let via = if ended.via.is_empty() { String::new() } else { format!("; the debugger followed it by the call it made into {}(), {function}() being code the compiler inlined into its caller's, or that went on by a jump, and a loop of its own around that call is code inlined into the driver too", ended.via) };
                return Some((0, format!("{name}() is on thread {}'s stack at the limit ({shown}), but the call into {function}() made from {from} ended in the {} s between the two stacks (it returned, or was left by a jump out of it{via}) and was made again: the driver loops around a call that ends, and that loop is the driver's, not a hang of the target. A hang is one call that does not return: make a single call of the target's not return", t.lwp, stall.gap_secs)));
            }
            if !stall.armed.iter().any(this) && stall.armed.iter().any(same) {
                let other = if here.is_none() || stall.armed.iter().filter(|c| same(c)).any(|c| c.at.is_none()) { "the record does not say where the frame that made either was" } else { "the frame that made it is another, or elsewhere: a fresh call through the same line, as a driver makes that left the first by a jump and calls again from a deeper frame" };
                return Some((1, format!("{name}() is on thread {}'s stack at the limit ({shown}), but the call into {function}() made from {from} there is not the one the first stop followed ({other}), so it is not known to be one call that never returned", t.lwp)));
            }
            if !stall.armed.iter().any(this) {
                let began = before.is_some_and(|b| b.frames.iter().enumerate().any(|(k, f)| outcome::frame_function(f) == function && b.frames.get(k + 1).cloned().unwrap_or_default() == caller));
                // At the first stop the thread ran the driver's own code alone:
                // the driver calls the target again and again.
                let driving = before.filter(|b| !b.frames.is_empty() && b.frames.iter().all(|f| outcome::is_driver_frame(f))).map(|b| format!(" At the first stop the thread was in the driver's own code ({}), between its calls: a driver that calls the target again and again is the loop, not the target", b.frames[0])).unwrap_or_default();
                return Some((1, if began {
                    format!("{name}() is on thread {}'s stack at the limit ({shown}), but whether the call into {function}() made from {from} returned between the two stacks could not be told (the debugger could not follow it to its return), so it is not known to be one call that never returned", t.lwp)
                } else {
                    format!("{name}() is on thread {}'s stack at the limit ({shown}), but the call into {function}() made from {from} had not begun {} s before the limit, when the first stack was taken: a hang is a call that does not return, and this one had run for less than that.{driving}", t.lwp, stall.gap_secs)
                }));
            }
            if let Some(why) = in_drivers_code(stall, before, t, at) {
                return Some((0, format!("{name}() is on thread {}'s stack at the limit ({shown}), but {why}. A callback of the driver's that never returns is the driver's own loop, not the target's: let it return, and make the target's own code not return", t.lwp)));
            }
            None
        };
        let qualifies = match &did {
            Doing::Running => !lock_class,
            Doing::Locking(_) => lock_class || claimed,
            _ => false,
        };
        if !qualifies {
            let why = match (&did, lock_class) {
                (Doing::Running, true) => (2, format!("{name}() is on thread {}'s stack at the limit ({shown}), and the thread was running, not blocked acquiring a lock: a deadlock or improper locking shows as threads blocked on a lock, so this is not the defect the candidate names", t.lwp)),
                (Doing::Waiting(_) | Doing::Short { .. }, true) => (2, format!("{name}() is on thread {}'s stack at the limit ({shown}), but the thread was {}, not blocked acquiring a lock: a deadlock or improper locking shows as threads blocked on a lock", t.lwp, did.says())),
                (Doing::Locking(_), false) => (2, format!("{name}() is on thread {}'s stack at the limit ({shown}), but the thread was {} that the verifier's quotes do not take: for a defect that is not a deadlock or improper locking a thread blocked on a lock is waiting for another thread, not hanging", t.lwp, did.says())),
                (Doing::Short { .. }, false) => (3, format!("{name}() is on thread {}'s stack at the limit ({shown}), but the thread was {}: it did not run there all along, so the hang cannot be placed. A call that never returns keeps its thread running from one stack to the next", t.lwp, did.says())),
                _ => (2, format!("{name}() is on thread {}'s stack at the limit ({shown}), but the thread was {}: a thread that waits for input, a timer, another thread or a peer is waiting, not hanging. Make {name}() itself keep running (a loop whose exit is never reached), not wait", t.lwp, did.says())),
            };
            // For a thread that ran there part of the time at most, how its
            // call came about (it ended and was made again, it was not
            // followed, it is the driver's own callback) tells more.
            if matches!(did, Doing::Short { .. }) && !lock_class {
                if let Some(structure) = structural() {
                    refusals.push(structure);
                    continue;
                }
            }
            refusals.push(why);
            continue;
        }
        if let Some(structure) = structural() {
            refusals.push(structure);
            continue;
        }
        let how = match &did {
            Doing::Locking(call) if claimed => format!("blocked acquiring a lock in {call}() on a line the verifier quoted"),
            other => other.says(),
        };
        return Ok(format!("a hang placed by the stacks taken at the time limit: thread {} was {how} with {name}() on its stack ({shown}), under one call into {function}() made from {from} that did not return in the {} s between the two stacks", t.lwp, stall.gap_secs));
    }
    if let Some((_, why)) = refusals.into_iter().min_by_key(|(rank, _)| *rank) {
        return Err(besides(why));
    }
    let threads: Vec<String> = last
        .threads
        .iter()
        .filter(|t| !t.frames.is_empty())
        .take(4)
        .map(|t| format!("thread {} {} in {}{}", t.lwp, doing(first.threads.iter().find(|b| b.lwp == t.lwp), t, stall.busy_ticks()).says(), outcome::shown(&t.frames[..t.frames.len().min(3)]), if t.cut { format!(", its stack deeper than the {} frames the debugger reads, whose outermost frames were not read", stall.walk) } else { String::new() }))
        .collect();
    let threads = if threads.is_empty() { "no thread had a frame in the tree".to_string() } else { threads.join("; ") };
    // The driver's calls into the project returned between the stops: it
    // loops around them, and was caught between two of them.
    let mut returned: Vec<&str> = stall.returned.iter().map(|c| c.function.as_str()).collect();
    returned.dedup();
    if !returned.is_empty() {
        return Err(besides(format!("at the time limit no thread's stack has {name}() on it ({threads}), and the driver's calls into {}() returned between the two stacks: the driver loops around calls that return, and that loop is the driver's, not a hang of the target. A hang is one call that does not return: make a single call of the target's not return", returned.join("(), "))));
    }
    Err(besides(format!("at the time limit no thread's stack has {name}() on it ({threads}): the run's time ran out elsewhere, not in the candidate (side observation). Make the driver reach {name}() and the loop or the wait the candidate names in it")))
}

/// Where thread `t`, with the candidate's frame at `at`, sits at the limit
/// inside a call of the driver's own code that the project made (a
/// callback) that keeps the candidate's call from returning: one that did
/// not end between the stops, or whose end could not be told, or that did
/// not return in the moment past the limit the script followed it for; or
/// one that returned there, where the first stop too caught the thread
/// inside a callback of the driver's under the candidate's same call
/// (`callback_under`), so the processor time it gained between the stops is
/// the driver's. A callback the project calls again and again, returning
/// each time, with the first stop in the project's own code, is the
/// project's loop: the call running at the limit returns at once. One that
/// began after the first stop, or after an earlier call of it returned, and
/// loops is the driver's.
fn in_drivers_code(stall: &Stall, before: Option<&Thread>, t: &Thread, at: usize) -> Option<String> {
    for i in (0..at).rev() {
        let f = &t.frames[i];
        let Some(caller) = t.frames.get(i + 1).filter(|c| outcome::is_driver_frame(f) && !outcome::is_driver_frame(c)) else { continue };
        let function = outcome::frame_function(f);
        let same = |c: &Call| c.lwp == t.lwp && c.function == function && c.caller == *caller;
        if !stall.returned.iter().any(same) {
            if stall.armed.iter().any(same) {
                return Some(format!("the thread was inside the driver's own code: {function}(), which {caller} called, did not return in the {} s between the two stacks", stall.gap_secs));
            }
            if before.is_some_and(|b| b.frames.windows(2).any(|w| outcome::frame_function(&w[0]) == function && w[1] == *caller)) {
                return Some(format!("the thread was inside the driver's own code: {function}(), which {caller} called, was there at the first stop too, and whether it returned between the two stacks could not be told"));
            }
        }
        // The call running at the limit: the project's loop only where it
        // returned in the moment past the limit, made by the same frame.
        let place = t.places.get(i + 1).copied().flatten();
        match stall.after.iter().find(|a| a.lwp == t.lwp && a.function == function && a.caller == *caller && a.at.is_some() && a.at == place) {
            Some(a) if a.returned => {}
            Some(_) => return Some(format!("the thread was inside the driver's own code at the limit: {function}(), which {caller} called, did not return in the {:.1} s after the limit that the debugger followed it for", stall.after_ms as f64 / 1000.0)),
            None => return Some(format!("the thread was inside the driver's own code at the limit: {function}(), which {caller} called, and the debugger could not follow it past the limit to see whether it returns")),
        }
        // At the first stop too, inside a callback of the driver's under the
        // candidate's same call: the processor time the thread gained
        // between the stops is the driver's, and a bounded loop of the
        // project's that a slow callback keeps calling reads so as well.
        if let Some(first) = before.and_then(|b| callback_under(b, &t.frames, at)) {
            return Some(format!("at both stops the thread was inside the driver's own code under the candidate's call ({first} at the first, {function}(), which {caller} called, at the limit): the processor time it gained between them is the driver's, so the stacks do not show the target's code running. A callback the target calls must return at once"));
        }
    }
    None
}

/// The callback of the driver's that thread `b` (at the first stop) was
/// inside, under the same call of the driver's as the candidate's frame at
/// `at` in `frames` (at the limit): as reports write it.
fn callback_under(b: &Thread, frames: &[String], at: usize) -> Option<String> {
    let (function, caller, _) = entry(frames, at);
    let jb = b.frames.iter().enumerate().position(|(k, f)| outcome::frame_function(f) == function && b.frames.get(k + 1).cloned().unwrap_or_default() == caller)?;
    (0..jb).find(|&i| outcome::is_driver_frame(&b.frames[i]) && b.frames.get(i + 1).is_some_and(|c| !outcome::is_driver_frame(c))).map(|i| b.frames[i].clone())
}

/// The stacks, for the agent and the stored report.
pub fn render(stall: &Stall) -> String {
    let Some(last) = stall.samples.last() else {
        return format!("no stack was taken at the time limit: {}\n", stall.unsampled.as_deref().unwrap_or("none"));
    };
    let first = stall.samples.first();
    let mut s = format!("Stacks taken under the debugger at the time limit: {} stops, {} s apart, every thread's stack each time; the last at the limit.\n", stall.samples.len(), stall.gap_secs);
    for t in &last.threads {
        let before = first.and_then(|f| f.threads.iter().find(|b| b.lwp == t.lwp));
        let did = doing(before, t, stall.busy_ticks());
        // What a thread that ran less says of itself already.
        let gained = match (before.and_then(|b| b.cpu), t.cpu, &did) {
            (_, _, Doing::Short { .. }) => String::new(),
            (Some(a), Some(b), _) => format!(", {} tick(s) of processor time between the stops", b.saturating_sub(a)),
            _ => String::new(),
        };
        let frames = if t.frames.is_empty() { "(no frame in the tree)".to_string() } else { outcome::shown(&t.frames) };
        let cut = if t.cut { format!(" (its stack deeper than the {} frames read)", stall.walk) } else { String::new() };
        s.push_str(&format!("  thread {}: {}{gained}: {frames}{cut}\n", t.lwp, did.says()));
    }
    if !stall.returned.is_empty() {
        let calls: Vec<String> = stall.returned.iter().take(6).map(|c| format!("{}() from {}", c.function, if c.caller.is_empty() { "a thread's start" } else { &c.caller })).collect();
        s.push_str(&format!("Calls followed from the first stop that ended between the stops: {}\n", calls.join("; ")));
    }
    if !stall.notes.is_empty() {
        s.push_str(&format!("The debugger noted: {}\n", stall.notes.join("; ")));
    }
    s
}

// ---- what the run was waiting on, by code ----------------------------------

/// Why a run that ran out of time is no hang of the target's, by what code
/// reads of it before any stack: the loopback peer still held replies the
/// script gave it (the target was in an exchange with its peer), or had
/// none left for what the target last sent; the run command, or a script
/// it runs, runs a build or bounds the program with its own `timeout`.
pub fn waiting_elsewhere(run: &str, scripts: &[String], heard: Option<&peer::Record>, script: Option<&PeerScript>) -> Option<String> {
    if let (Some(heard), Some(script)) = (heard, script) {
        if let Some(why) = waiting_on_peer(heard, script) {
            return Some(why);
        }
    }
    let texts = std::iter::once(run.to_string()).chain(scripts.iter().cloned());
    for text in texts {
        if let Some(tool) = crate::screen::runs_build(&text) {
            return Some(format!("the run command runs a build (`{tool}`), and a run that runs out of time there shows the build's time, not the target's: build in the build command, and run only the program"));
        }
        if let Some(bound) = crate::screen::time_bound(&text) {
            return Some(format!("the run bounds the program with its own `timeout` (`{bound}`): the harness stops a run at its own limit and takes its stacks there, which is what places a hang, and the reproducer's own bound ends it first. Remove it"));
        }
    }
    None
}

/// The peer's side of a run that ran out of time: a listener the target
/// talked to with replies left (the peer answers only the messages it
/// receives, so the target was waiting on it), or with none left for what
/// the target last sent.
fn waiting_on_peer(heard: &peer::Record, script: &PeerScript) -> Option<String> {
    const WHO: [&str; 3] = ["the peer", "the second peer", "the target you dial"];
    if let Some((l, said)) = heard.left_waiting(script) {
        return Some(format!(
            "the run ran out of time WAITING ON THE PEER, not in the target: after {}'s last reply ({} sent) the target sent {} more byte(s) that no reply answered, and waited. A client that waits for an answer is not hanging. Give the peer a reply for each message the target sends (the bytes are below, in order) until it reaches the code the candidate is about. Unanswered, starting with: {}",
            WHO[l],
            heard.sent[l],
            said.len(),
            peer::hex(&said[..said.len().min(96)])
        ));
    }
    if heard.cut {
        return None;
    }
    (0..WHO.len()).find(|l| heard.opened(*l) > 0 && heard.sent[*l] < peer::replies(script, *l)).map(|l| {
        let scripted = peer::replies(script, l);
        format!(
            "the run ran out of time while {} still held {} of its {scripted} scripted replies ({} sent): the target was in an exchange with the peer, which answers only the messages it receives, so the time ran out waiting on the peer, not in the target. Read what the peer received after its last reply: the target is waiting for an answer to it that the script has not given, or gave in a form it does not take",
            WHO[l],
            scripted - heard.sent[l],
            heard.sent[l]
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::Facts;
    use crate::sanitize::Variant;
    use crate::tools::{Ties, REPRO_DIR};
    use ngnomes_core::domain::{now, CodeLocation, Cwe, CweFamily, PeerListener, PeerReply, Severity};
    use std::sync::Arc;

    fn target(cwe: &str) -> Target {
        let c = VulnerabilityCandidate {
            id: uuid::Uuid::nil(),
            title: "loop".into(),
            cwe: Some(Cwe(cwe.into())),
            family: CweFamily::for_cwe(cwe).unwrap_or(CweFamily::Resource),
            severity: Severity::Medium,
            primary_location: CodeLocation { file: "src/lib.c".into(), line_start: 5, line_end: 12 },
            function: None,
            function_name: "lib_spin".into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Hang,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 0.5,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority: 50,
            triage: None,
            trigger: Default::default(),
            created_at: now(),
        };
        Target { candidate: c, file: "src/lib.c".into(), function: "lib_spin".into(), range: (5, 12), landmark_lines: vec![], scope_functions: vec!["lib_spin".into()], place: Place::Path, record_use: None, variant: Variant::AddressUndefined, facts: Arc::new(Facts::default()), ties: Ties::default() }
    }

    /// Where a test's frame is: one frame string, one place, the same at
    /// both stops (a frame that stays where it was).
    fn place_of(frame: &str) -> (u64, u64) {
        let h = frame.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
        (0x7ff0_0000_0000 | (h & 0xffff_fff0), 0x5555_0000_0000 | (h >> 32))
    }

    fn thread(lwp: u64, frames: &[&str], inner: &[&str], cpu: u64, syscall: Option<i64>) -> Thread {
        Thread { lwp, frames: frames.iter().map(|f| f.to_string()).collect(), inner: inner.iter().map(|f| f.to_string()).collect(), cpu: Some(cpu), syscall, places: frames.iter().map(|f| Some(place_of(f))).collect(), blind: None, cut: false }
    }

    fn call(lwp: u64, function: &str, caller: &str) -> Call {
        Call { lwp, function: function.into(), caller: caller.into(), at: (!caller.is_empty()).then(|| place_of(caller)), via: String::new() }
    }

    const MAIN: &str = "main .ngnomes-repro/repro.c:11";

    /// Two stops of one thread, and what was followed between them.
    fn stall(first: Thread, last: Thread, armed: Vec<Call>, returned: Vec<Call>) -> Stall {
        Stall { samples: vec![Sample { threads: vec![first] }, Sample { threads: vec![last] }], armed, returned, gap_secs: 10, ..Default::default() }
    }

    /// The script's record is read with paths as the tree names them: the
    /// frames outside the tree are left out of the stack and kept, by name,
    /// as the calls inside its innermost frame in the tree. Each frame in
    /// the tree keeps where it is, and a followed call where the frame that
    /// made it was.
    #[test]
    fn the_record_is_read_with_the_trees_paths() {
        let raw = parse(r#"{"pid": 7, "samples": [{"threads": [{"lwp": 7, "cpu": 188, "syscall": -1, "frames": [{"function": "poll", "file": "", "line": 0}, {"function": "__interceptor_poll", "file": "/usr/src/libsanitizer/x.cpp", "line": 3}, {"function": "lib_wait", "file": "/work/build/../src/lib.c", "line": 21, "sp": 4000, "pc": 900}, {"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 13, "sp": 4096, "pc": 700}]}]}, {"threads": []}],
            "armed": [{"lwp": 7, "function": "lib_wait", "file": "/work/src/lib.c", "caller": {"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 13, "sp": 4096, "pc": 700}}], "returned": [], "end": {"stopped": true}, "errors": []}"#).unwrap();
        assert!(raw.stopped());
        let s = super::stall(&raw, &["/work", REPRO_DIR, "src/lib.c"], &DriverCode::default(), 10);
        let t = &s.samples[0].threads[0];
        assert_eq!(t.frames, vec!["lib_wait src/lib.c:21".to_string(), "main .ngnomes-repro/repro.c:13".to_string()]);
        assert_eq!(t.inner, vec!["poll".to_string(), "__interceptor_poll".to_string()]);
        assert_eq!((t.cpu, t.syscall), (Some(188), Some(-1)));
        assert_eq!(t.places, vec![Some((4000, 900)), Some((4096, 700))]);
        assert_eq!(s.armed, vec![Call { at: Some((4096, 700)), ..call(7, "lib_wait", "main .ngnomes-repro/repro.c:13") }]);
        assert!(s.unsampled.is_none());
        let one = parse(r#"{"samples": [{"threads": []}], "end": {"exit": 0}, "errors": ["the program ended"]}"#).unwrap();
        assert!(!one.stopped() && super::stall(&one, &["/work"], &DriverCode::default(), 10).unsampled.is_some_and(|u| u.contains("1 of the two")));
        assert!(parse("not json").is_none());
    }

    /// A C library call is named as its callers write it, whatever runtime
    /// stands in front of it.
    #[test]
    fn a_call_is_named_as_its_callers_write_it() {
        for (raw, plain) in [("__interceptor_poll", "poll"), ("___interceptor_pthread_mutex_lock", "pthread_mutex_lock"), ("__GI___poll", "poll"), ("__libc_read", "read"), ("pread64", "pread"), ("__clock_nanosleep_time64", "clock_nanosleep"), ("pthread_join@@GLIBC_2.34", "pthread_join"), ("lib_spin", "lib_spin")] {
            assert_eq!(call_name(raw), plain, "{raw}");
        }
    }

    /// The kernel's word decides whether a thread ran: one that gained at
    /// least half the processor time of the window between the stops was
    /// running, whatever call the last stop caught it in, unless it spins
    /// on a spin lock. A thread that gained less is read by the call the
    /// program made last, then by the system call it is in; in neither, it
    /// ran part of the time at most, and is no running thread.
    #[test]
    fn a_thread_is_running_waiting_or_blocked_on_a_lock() {
        const BUSY: u64 = 500;
        let spin = |cpu| thread(1, &["lib_spin src/lib.c:8", MAIN], &[], cpu, Some(-1));
        assert_eq!(doing(Some(&spin(188)), &spin(789), BUSY), Doing::Running);
        // A thread in no wait that gained less than half the window: a call
        // that began after the first stop, or a thread kept from running.
        assert_eq!(doing(Some(&spin(188)), &spin(289), BUSY), Doing::Short { gained: Some(101), busy: BUSY }, "101 of 500 ticks");
        assert_eq!(doing(Some(&spin(289)), &spin(289), BUSY), Doing::Short { gained: Some(0), busy: BUSY }, "no processor time gained");
        assert_eq!(doing(None, &spin(289), BUSY), Doing::Short { gained: None, busy: BUSY }, "nothing to compare with");
        let poll = thread(1, &["lib_wait src/lib.c:21", MAIN], &["poll", "__interceptor_poll"], 0, Some(7));
        assert_eq!(doing(None, &poll, BUSY), Doing::Waiting("poll".into()));
        let lock = thread(2, &["lib_lock_ab src/lib.c:27"], &["?", "pthread_mutex_lock", "__interceptor_pthread_mutex_lock"], 0, Some(202));
        assert_eq!(doing(None, &lock, BUSY), Doing::Locking("pthread_mutex_lock".into()));
        let sleep = thread(1, &[MAIN], &["clock_nanosleep", "nanosleep", "usleep"], 0, Some(230));
        assert_eq!(doing(None, &sleep, BUSY), Doing::Waiting("usleep".into()));
        let line = thread(1, &[MAIN], &["read", "_IO_file_underflow", "?"], 0, Some(0));
        assert_eq!(doing(None, &line, BUSY), Doing::Waiting("read".into()), "a wait inside the call the program made");
        let futex = thread(1, &["lib_x src/lib.c:9"], &["syscall"], 0, Some(202));
        assert_eq!(doing(None, &futex, BUSY), Doing::Waiting("system call 202".into()), "the kernel says it is in a system call");
        let runtime = thread(3, &["lib_spin src/lib.c:9"], &["__tsan_read8"], 789, Some(-1));
        assert_eq!(doing(Some(&thread(3, &[], &[], 188, None)), &runtime, BUSY), Doing::Running, "a runtime's hook is no wait");
        let hooked = thread(3, &["lib_spin src/lib.c:9"], &["__tsan_read8"], 289, Some(-1));
        assert!(matches!(doing(Some(&thread(3, &[], &[], 188, None)), &hooked, BUSY), Doing::Short { .. }), "nor is it a wait when the thread gained less");
        // A loop that writes each round, or reads at the end of its input,
        // runs most of the gap: caught in the call, it was running.
        let writing = |cpu, inner: &[&str], nr| thread(4, &["lib_spin src/lib.c:9", MAIN], inner, cpu, Some(nr));
        assert_eq!(doing(Some(&writing(10, &["write"], 1)), &writing(1000, &["write"], 1), BUSY), Doing::Running, "990 ticks in 10 s, caught in write(2)");
        assert_eq!(doing(Some(&writing(10, &["read"], 0)), &writing(1000, &["read"], 0), BUSY), Doing::Running, "a read that returns at once, at the end of its input");
        assert_eq!(doing(Some(&writing(10, &["read"], 0)), &writing(12, &["read"], 0), BUSY), Doing::Waiting("read".into()), "a read that waits gains little");
        let spinning = |cpu| thread(5, &["lib_lock src/lib.c:9", MAIN], &["pthread_spin_lock"], cpu, Some(-1));
        assert_eq!(doing(Some(&spinning(10)), &spinning(1000), BUSY), Doing::Locking("pthread_spin_lock".into()), "a spin lock burns its time blocked");
        let uncontended = |cpu| thread(6, &["lib_spin src/lib.c:9", MAIN], &["pthread_mutex_lock"], cpu, Some(-1));
        assert_eq!(doing(Some(&uncontended(10)), &uncontended(1000), BUSY), Doing::Running, "a loop that takes a free mutex each round runs");
        assert_eq!(Stall { gap_secs: 10, hz: 0, ..Default::default() }.busy_ticks(), 500);
        assert_eq!(Stall { gap_secs: 4, hz: 250, ..Default::default() }.busy_ticks(), 500);
        // A window the record shows longer than the gap is judged by its own
        // length; a shorter one (a first stop the debugger saw late) by the gap.
        assert_eq!(Stall { gap_secs: 10, window_ms: Some(90_000), ..Default::default() }.busy_ticks(), 4500);
        assert_eq!(Stall { gap_secs: 10, window_ms: Some(9_100), ..Default::default() }.busy_ticks(), 500);
    }

    /// A hang is placed where the stack at the limit has the candidate on
    /// it in a running thread, under one call of the driver's that was
    /// followed from the first stop and did not return.
    #[test]
    fn a_hang_is_one_call_that_does_not_return_with_the_candidate_running() {
        let t = target("CWE-835");
        let at = |line: u32, cpu: u64| thread(7, &[&format!("lib_spin src/lib.c:{line}"), MAIN], &[], cpu, Some(-1));
        let followed = vec![call(7, "lib_spin", MAIN)];
        let s = stall(at(7, 188), at(9, 1188), followed.clone(), vec![]);
        let how = decide(&t, Some(&s)).unwrap();
        assert!(how.contains("thread 7 was running with lib_spin() on its stack") && how.contains("one call into lib_spin() made from main .ngnomes-repro/repro.c:11"), "{how}");
        // The candidate deep below the driver's call.
        let deep = |cpu| thread(7, &["step src/lib.c:40", "lib_spin src/lib.c:9", "lib_run src/lib.c:60", MAIN], &[], cpu, Some(-1));
        assert!(decide(&t, Some(&stall(deep(188), deep(1188), vec![call(7, "lib_run", MAIN)], vec![]))).is_ok());
        // The driver's call returned between the stops and was made again: the driver loops.
        let why = decide(&t, Some(&stall(at(7, 188), at(9, 1188), followed.clone(), followed.clone()))).unwrap_err();
        assert!(why.contains("ended in the 10 s between the two stacks (it returned, or was left by a jump out of it) and was made again") && why.contains("the driver loops"), "{why}");
        // A thread that ran there part of the time at most is no running
        // thread: where its call ended and was made again (each followed
        // call stops it under the debugger at its return), that is said.
        let why = decide(&t, Some(&stall(at(7, 188), at(9, 190), followed.clone(), followed.clone()))).unwrap_err();
        assert!(why.contains("the driver loops") && !why.contains("did not run there all along"), "{why}");
        // Where its call is one followed call that did not end, it ran too little to place.
        let why = decide(&t, Some(&stall(at(7, 188), at(9, 289), followed.clone(), vec![]))).unwrap_err();
        assert!(why.contains("gained 101 of the 500 clock ticks") && why.contains("did not run there all along"), "{why}");
        // Caught between two of the driver's calls: the candidate on no stack, and the calls returned.
        let between = thread(7, &[MAIN], &[], 1188, Some(-1));
        let why = decide(&t, Some(&stall(at(7, 188), between, followed.clone(), followed.clone()))).unwrap_err();
        assert!(why.contains("no thread's stack has lib_spin() on it") && why.contains("the driver's calls into lib_spin() returned between the two stacks"), "{why}");
        // A call that began after the first stop has not been running for the gap.
        let fresh = stall(thread(7, &[MAIN], &[], 188, Some(-1)), at(9, 1188), vec![], vec![]);
        let why = decide(&t, Some(&fresh)).unwrap_err();
        assert!(why.contains("had not begun 10 s before the limit") && why.contains("At the first stop the thread was in the driver's own code (main .ngnomes-repro/repro.c:11)"), "{why}");
        // A thread that did not exist at the first stop.
        let born = Stall { samples: vec![Sample { threads: vec![thread(3, &[MAIN], &[], 1, Some(-1))] }, Sample { threads: vec![at(9, 1188)] }], armed: vec![], returned: vec![], gap_secs: 10, ..Default::default() };
        assert!(decide(&t, Some(&born)).unwrap_err().contains("the thread did not exist 10 s before the limit"));
        // A call the debugger could not follow to its return says nothing.
        let unfollowed = stall(at(7, 188), at(9, 1188), vec![], vec![]);
        assert!(decide(&t, Some(&unfollowed)).unwrap_err().contains("could not be told"));
        // The candidate's thread was waiting, not running.
        let waiting = |cpu| thread(7, &["lib_spin src/lib.c:9", MAIN], &["poll", "__interceptor_poll"], cpu, Some(7));
        let why = decide(&t, Some(&stall(waiting(0), waiting(0), followed.clone(), vec![]))).unwrap_err();
        assert!(why.contains("waiting in poll()") && why.contains("is waiting, not hanging"), "{why}");
        // The candidate on no thread's stack.
        let elsewhere = |cpu| thread(7, &["other src/lib.c:90", MAIN], &[], cpu, Some(-1));
        let why = decide(&t, Some(&stall(elsewhere(188), elsewhere(1188), vec![call(7, "other", MAIN)], vec![]))).unwrap_err();
        assert!(why.contains("no thread's stack has lib_spin() on it") && why.contains("thread 7 running in other src/lib.c:90"), "{why}");
        // No stack, or one: never accepted unplaced.
        assert!(decide(&t, None).unwrap_err().contains("never accepted unplaced"));
        let why = decide(&t, Some(&Stall::unsampled("there is no debugger with Python scripting in this container"))).unwrap_err();
        assert!(why.contains("no stack could be taken there (there is no debugger") && why.contains("never accepted unplaced"), "{why}");
        // The stacks decide where they were taken; what code read of the
        // run says why a timeout with no stack has no place, and is added
        // to a refusal the stacks made.
        let waited = Stall { waiting: Some("the run command runs a build".into()), ..s.clone() };
        assert!(decide(&t, Some(&waited)).is_ok());
        let unstacked = Stall { waiting: Some("the run command runs a build".into()), ..Stall::unsampled("no debugger") };
        assert_eq!(decide(&t, Some(&unstacked)).unwrap_err(), "the run command runs a build");
        let refused = Stall { waiting: Some("the peer still held replies".into()), ..stall(at(7, 188), at(9, 1188), followed.clone(), followed.clone()) };
        let why = decide(&t, Some(&refused)).unwrap_err();
        assert!(why.contains("the driver loops") && why.ends_with("Code also read of the run: the peer still held replies"), "{why}");
    }

    /// A call at the limit is the one the first stop followed only where
    /// the frame that made it is the same one, where it was then: a driver
    /// that left the first call by a jump and called again through the same
    /// line from a deeper frame made another call, which had not run for
    /// the gap. A record that does not say where the frames were places
    /// nothing.
    #[test]
    fn a_call_at_the_limit_is_the_one_followed_only_from_the_frame_that_made_it() {
        let t = target("CWE-835");
        let call_it = "call_it .ngnomes-repro/repro.c:27";
        let first = thread(7, &["lib_spin src/lib.c:7", call_it, "main .ngnomes-repro/repro.c:50"], &[], 29, Some(-1));
        let deeper = |places| Thread { places, ..thread(7, &["lib_spin src/lib.c:9", call_it, "call_it .ngnomes-repro/repro.c:24", "main .ngnomes-repro/repro.c:50"], &[], 1027, Some(-1)) };
        let followed = Call { at: Some((0x7ffd_0100, 0x5555_1000)), ..call(7, "lib_spin", call_it) };
        // The fresh call's frame is deeper: its stack pointer is another.
        let fresh = deeper(vec![None, Some((0x7ffd_00c0, 0x5555_1000)), Some((0x7ffd_0100, 0x5555_0f00)), None]);
        let why = decide(&t, Some(&stall(first.clone(), fresh, vec![followed.clone()], vec![]))).unwrap_err();
        assert!(why.contains("is not the one the first stop followed") && why.contains("a fresh call through the same line"), "{why}");
        // The same frame, where it was then: the call followed, running all along.
        let same = deeper(vec![None, Some((0x7ffd_0100, 0x5555_1000)), None, None]);
        assert!(decide(&t, Some(&stall(first.clone(), same.clone(), vec![followed.clone()], vec![]))).is_ok());
        // The same frame resuming elsewhere: another call instruction of it made this call.
        let elsewhere = deeper(vec![None, Some((0x7ffd_0100, 0x5555_1010)), None, None]);
        assert!(decide(&t, Some(&stall(first.clone(), elsewhere, vec![followed.clone()], vec![]))).unwrap_err().contains("is not the one the first stop followed"));
        // A record that does not say where the frames were places nothing.
        let why = decide(&t, Some(&stall(first.clone(), deeper(vec![None; 4]), vec![followed.clone()], vec![]))).unwrap_err();
        assert!(why.contains("the record does not say where the frame that made either was"), "{why}");
        let why = decide(&t, Some(&stall(first, same, vec![Call { at: None, ..followed }], vec![]))).unwrap_err();
        assert!(why.contains("does not say"), "{why}");
    }

    /// Where the driver's frames cannot be seen, its calls cannot be told
    /// apart: a stack with a frame of the driver's own code that has no line
    /// information (a source of the driver's compiled without debugging
    /// information, known by the function the driver's sources define),
    /// wherever it is on the stack, places nothing: its main, which the
    /// call reads as made from the thread's own start, and a callback the
    /// candidate called, which is no frame in the tree. What the driver
    /// does not define, the C library's start, a sanitizer runtime's thread
    /// start and wrappers as the debugger names them, a linker's stub, the
    /// kernel's page of code and a frame the debugger could not name, is no
    /// driver's. A stack deeper than the debugger reads places nothing
    /// either. And a call the compiler inlined into the driver, which no
    /// instruction made and no return ends, is refused with what to change;
    /// one that ended, followed by the call it made in turn, says so.
    #[test]
    fn a_call_the_debugger_cannot_follow_places_nothing() {
        let t = target("CWE-835");
        let markers = ["/work", REPRO_DIR, "src/lib.c"];
        // The frames at both stops: `inner` inside the candidate, `outer`
        // beside the driver's main; the call followed from main where main
        // has line information, else from the thread's own start.
        let raw = |inner: &str, main: &str, outer: &str| {
            let caller = if main.contains("repro.c") { main } else { "{}" };
            parse(&format!(r#"{{"pid": 7, "walk": 1024, "samples": [{{"threads": [{{"lwp": 7, "cpu": 10, "frames": [{inner}{{"function": "lib_spin", "file": "/work/src/lib.c", "line": 7}}, {main}, {outer}{{"function": "__libc_start_call_main", "file": "", "line": 0}}, {{"function": "_start", "file": "", "line": 0, "exe": true}}]}}], "at": 50010}}, {{"threads": [{{"lwp": 7, "cpu": 1010, "frames": [{inner}{{"function": "lib_spin", "file": "/work/src/lib.c", "line": 9}}, {main}, {outer}{{"function": "_start", "file": "", "line": 0, "exe": true}}]}}], "at": 60010}}], "sent": [50002, 60003], "armed": [{{"lwp": 7, "function": "lib_spin", "file": "/work/src/lib.c", "caller": {caller}}}], "returned": [], "end": {{"stopped": true}}, "errors": []}}"#)).unwrap()
        };
        let unlined = |name: &str| format!(r#"{{"function": "{name}", "file": "", "line": 0, "exe": true}}, "#);
        let driver = DriverCode::named(&["main", "wait_cb", "spinner"]);
        // The driver's main with no line information: the call reads as the thread's own start.
        let blind = super::stall(&raw("", r#"{"function": "main", "file": "", "line": 0, "exe": true}"#, ""), &markers, &driver, 10);
        assert_eq!(blind.samples[1].threads[0].blind.as_deref(), Some("main"));
        let why = decide(&t, Some(&blind)).unwrap_err();
        assert!(why.contains("no debugging information (main())") && why.contains("$NGNOMES_CFLAGS"), "{why}");
        // A callback of the driver's the candidate called, with main's line information.
        let main = r#"{"function": "main", "file": "/work/.ngnomes-repro/repro.c", "line": 11, "sp": 4096, "pc": 700}"#;
        for callback in ["wait_cb", "wait_cb.constprop.0", "ns::wait_cb(int)"] {
            let inside = super::stall(&raw(&unlined(callback), main, ""), &markers, &driver, 10);
            assert_eq!(inside.samples[1].threads[0].blind.as_deref(), Some(callback));
            assert!(decide(&t, Some(&inside)).unwrap_err().contains(&format!("no debugging information ({callback}())")), "{callback}");
        }
        // What the driver defines none of, as the debugger names it.
        for name in ["asan_thread_start(void*)", "wrapped_qsort_r_compar(void const*, void const*, void*)", "__interceptor_fread", "getenv@plt", "clock_gettime", "start_thread", "clone3", "?"] {
            for (inner, outer) in [(unlined(name), String::new()), (String::new(), unlined(name))] {
                let started = super::stall(&raw(&inner, main, &outer), &markers, &driver, 10);
                assert!(started.samples[1].threads[0].blind.is_none() && decide(&t, Some(&started)).is_ok(), "{name}");
            }
        }
        // With no sources of the driver's to say what it defines, the run is read as the frames show it.
        assert!(super::stall(&raw(&unlined("wait_cb"), main, ""), &markers, &DriverCode::default(), 10).samples[1].threads[0].blind.is_none());
        // A stack deeper than the debugger reads, at either stop.
        let mut deep = super::stall(&raw("", main, ""), &markers, &driver, 10);
        deep.samples[0].threads[0].cut = true;
        let why = decide(&t, Some(&deep)).unwrap_err();
        assert!(why.contains("deeper than the 1024 frames the debugger reads"), "{why}");
        assert!(render(&deep).contains("lib_spin") && !render(&deep).contains("deeper than"), "the stack at the limit was read to its end");
        deep.samples[1].threads[0].cut = true;
        assert!(render(&deep).contains("(its stack deeper than the 1024 frames read)"));
        // A call inlined into the driver: nothing followed it.
        let at = |line: u32, cpu: u64| thread(7, &[&format!("lib_spin src/lib.c:{line}"), MAIN], &[], cpu, Some(-1));
        let inlined = Stall { inlined: vec![call(7, "lib_spin", MAIN)], ..stall(at(7, 188), at(9, 1188), vec![], vec![]) };
        let why = decide(&t, Some(&inlined)).unwrap_err();
        assert!(why.contains("inlined lib_spin() into the driver's own code") && why.contains("-fno-inline") && why.contains("always_inline"), "{why}");
        // One followed by the call it made in turn, which ended.
        let via = Call { via: "lib_step".into(), ..call(7, "lib_spin", MAIN) };
        let ended = stall(at(7, 188), at(9, 1188), vec![via.clone()], vec![via]);
        let why = decide(&t, Some(&ended)).unwrap_err();
        assert!(why.contains("the debugger followed it by the call it made into lib_step()") && why.contains("the driver loops"), "{why}");
    }

    /// The debugger's own notes are shown with the stacks, the first four
    /// of what it noted: a call it could not follow, a watch it set in
    /// another's place.
    #[test]
    fn the_debuggers_notes_are_shown_with_the_stacks() {
        let errors: Vec<String> = (1..=5).map(|i| format!("note {i}")).collect();
        let raw = parse(&serde_json::json!({"pid": 7, "samples": [{"threads": []}, {"threads": []}], "end": {"stopped": true}, "errors": errors}).to_string()).unwrap();
        let s = super::stall(&raw, &["/work"], &DriverCode::default(), 10);
        assert_eq!(s.notes, vec!["note 1", "note 2", "note 3", "note 4"]);
        assert!(render(&s).contains("The debugger noted: note 1; note 2; note 3; note 4\n"), "{}", render(&s));
        let quiet = Stall { notes: vec![], ..s };
        assert!(!render(&quiet).contains("The debugger noted"));
    }

    /// A callback running at the limit returned in the moment past it only
    /// where the debugger saw it return within that moment of its start, a
    /// tenth of a second's slack aside; a later return (the program having
    /// paused the debugger) or none is no return.
    #[test]
    fn a_callback_returns_past_the_limit_only_within_the_moment_followed() {
        let record = |returned: &str| parse(&format!(r#"{{"pid": 7, "samples": [{{"threads": [], "at": 50010}}, {{"threads": [], "at": 60001}}], "sent": [50002, 60000], "end": {{"stopped": true}}, "after_ms": 1000, "after_from": 60000, "after": [{{"lwp": 7, "function": "cb", "file": "/work/.ngnomes-repro/repro.c", "caller": {{"function": "lib_loop", "file": "/work/src/lib.c", "line": 34, "sp": 4096, "pc": 700}}, "returned": {returned}}}]}}"#)).unwrap();
        let returned = |r: &str| super::stall(&record(r), &["/work", REPRO_DIR, "src/lib.c"], &DriverCode::default(), 10).after[0].returned;
        assert_eq!(["60900", "61100", "61101", "90000", "null"].map(returned), [true, true, false, false, false]);
        let after = super::stall(&record("61100"), &["/work", REPRO_DIR, "src/lib.c"], &DriverCode::default(), 10).after;
        assert_eq!(after, vec![After { lwp: 7, function: "cb".into(), caller: "lib_loop src/lib.c:34".into(), at: Some((4096, 700)), returned: true }]);
    }

    /// A target that spins in the candidate on a crafted reply never asks
    /// for the peer's next reply, so the peer still holds the rest of its
    /// script: the stacks, which show the candidate running, place the
    /// hang. A client that waits for an answer is refused as waiting in
    /// its receive.
    #[test]
    fn a_hang_the_stacks_place_stands_whatever_the_peer_still_held() {
        let t = target("CWE-835");
        let heard = peer::parse_log("ready\nopen 0 1\nrecv 0 1 6869\nsent 0 1\nrecv 0 1 6869\nsent 0 1\nrecv 0 1 6869\nsent 0 1\n");
        let waiting = waiting_elsewhere("./r", &[], Some(&heard), Some(&script(4)));
        assert!(waiting.as_deref().is_some_and(|w| w.contains("still held 1 of its 4 scripted replies")), "{waiting:?}");
        let spin = |line: u32, cpu: u64| thread(7, &[&format!("lib_spin src/lib.c:{line}"), MAIN], &[], cpu, Some(-1));
        let spinning = Stall { waiting: waiting.clone(), ..stall(spin(7, 188), spin(9, 1100), vec![call(7, "lib_spin", MAIN)], vec![]) };
        assert!(decide(&t, Some(&spinning)).is_ok_and(|how| how.contains("was running with lib_spin() on its stack")));
        let recv = |cpu| thread(7, &["lib_spin src/lib.c:9", MAIN], &["recv", "__interceptor_recv"], cpu, Some(45));
        let client = Stall { waiting, ..stall(recv(10), recv(10), vec![call(7, "lib_spin", MAIN)], vec![]) };
        let why = decide(&t, Some(&client)).unwrap_err();
        assert!(why.contains("waiting in recv()") && why.contains("still held 1 of its 4 scripted replies"), "{why}");
    }

    /// The driver's own code holds a hang only to the rule every other
    /// report is held to: what the driver raised is the driver's. A thread
    /// inside a callback of the driver's that the candidate called and that
    /// did not return between the stops is the driver's loop, or its own
    /// lock's wait. A callback the project calls again and again is the
    /// project's loop: the call running at the limit returned in the moment
    /// past it the script followed it for, and the first stop found the
    /// thread in the project's own code. One that began after the first
    /// stop, or after an earlier call of it returned, and did not return
    /// then, is the driver's loop; and so is one that returned there where
    /// the first stop too caught the thread inside a callback of the
    /// driver's under the same call: the processor time between the stops
    /// was the driver's.
    #[test]
    fn a_hang_inside_the_drivers_own_callback_is_the_drivers() {
        let cb = "spin_cb .ngnomes-repro/repro.c:5";
        let parse = "lib_spin src/lib.c:9";
        let inside = |cpu| thread(7, &[cb, parse, MAIN], &[], cpu, Some(-1));
        let armed = vec![call(7, "lib_spin", MAIN), call(7, "spin_cb", parse)];
        let why = decide(&target("CWE-835"), Some(&stall(inside(188), inside(1100), armed.clone(), vec![]))).unwrap_err();
        assert!(why.contains("inside the driver's own code: spin_cb(), which lib_spin src/lib.c:9 called, did not return"), "{why}");
        // The callback running at the limit, followed past it.
        let after = |returned| Stall { after: vec![After { lwp: 7, function: "spin_cb".into(), caller: parse.into(), at: Some(place_of(parse)), returned }], after_ms: 1000, ..Default::default() };
        let with = |s: Stall, a: Stall| Stall { after: a.after, after_ms: a.after_ms, ..s };
        let again = stall(inside(188), inside(1100), armed.clone(), vec![call(7, "spin_cb", parse)]);
        // Both stops caught the thread inside the callback, under the same
        // call: the processor time it gained was the driver's, as where a
        // slow callback keeps a bounded loop of the project's running.
        let why = decide(&target("CWE-835"), Some(&with(again.clone(), after(true)))).unwrap_err();
        assert!(why.contains("at both stops the thread was inside the driver's own code under the candidate's call (spin_cb .ngnomes-repro/repro.c:5 at the first"), "{why}");
        let why = decide(&target("CWE-835"), Some(&with(again.clone(), after(false)))).unwrap_err();
        assert!(why.contains("spin_cb(), which lib_spin src/lib.c:9 called, did not return in the 1.0 s after the limit"), "{why}");
        assert!(decide(&target("CWE-835"), Some(&again)).unwrap_err().contains("could not follow it past the limit"), "a record that did not follow it says nothing of it");
        let looping = |cpu| thread(7, &[parse, MAIN], &[], cpu, Some(-1));
        let began = stall(looping(188), inside(1100), vec![call(7, "lib_spin", MAIN)], vec![]);
        assert!(decide(&target("CWE-835"), Some(&with(began.clone(), after(true)))).is_ok(), "a callback that began after the first stop and returned at once");
        let why = decide(&target("CWE-835"), Some(&with(began.clone(), after(false)))).unwrap_err();
        assert!(why.contains("did not return in the 1.0 s after the limit"), "a callback that began after the first stop and loops: {why}");
        // Followed past the limit from another frame of the project's: another call.
        let elsewhere = Stall { after: vec![After { lwp: 7, function: "spin_cb".into(), caller: parse.into(), at: Some((1, 2)), returned: true }], after_ms: 1000, ..Default::default() };
        assert!(decide(&target("CWE-835"), Some(&with(began, elsewhere))).is_err());
        let unfollowed = decide(&target("CWE-835"), Some(&stall(inside(188), inside(1100), vec![call(7, "lib_spin", MAIN)], vec![]))).unwrap_err();
        assert!(unfollowed.contains("whether it returned between the two stacks could not be told"), "{unfollowed}");
        // The driver's own lock callback, blocked in its semaphore.
        let lock_cb = "lock_cb .ngnomes-repro/repro.c:7";
        let blocked = || thread(8, &[lock_cb, "lib_spin src/lib.c:24", MAIN], &["sem_wait"], 3, Some(202));
        let held = Stall { samples: vec![Sample { threads: vec![blocked()] }, Sample { threads: vec![blocked()] }], armed: vec![call(8, "lib_spin", MAIN), call(8, "lock_cb", "lib_spin src/lib.c:24")], returned: vec![], gap_secs: 10, ..Default::default() };
        let why = decide(&target("CWE-833"), Some(&held)).unwrap_err();
        assert!(why.contains("inside the driver's own code: lock_cb()"), "{why}");
    }

    /// A thread the project started has no driver frame above the
    /// candidate: its call is the thread's outermost frame in the project.
    #[test]
    fn a_thread_the_project_started_is_followed_from_its_own_start() {
        let t = target("CWE-835");
        let worker = |cpu| thread(9, &["lib_spin src/lib.c:9", "spinner src/lib.c:38"], &[], cpu, Some(-1));
        let main = thread(7, &[MAIN], &["?", "__interceptor_pthread_join"], 0, Some(202));
        let s = Stall { samples: vec![Sample { threads: vec![main.clone(), worker(188)] }, Sample { threads: vec![main, worker(1188)] }], armed: vec![call(9, "spinner", "")], returned: vec![], gap_secs: 10, ..Default::default() };
        let how = decide(&t, Some(&s)).unwrap();
        assert!(how.contains("thread 9 was running") && how.contains("made from the thread's own start"), "{how}");
        assert_eq!(s.principal().map(|p| p.lwp), Some(9), "the running thread is the one shown");
    }

    /// For a deadlock or improper locking the defect is a thread blocked on
    /// a lock; elsewhere such a thread waits for another, unless the lock is
    /// one the verifier's quotes take.
    #[test]
    fn a_lock_places_a_hang_of_the_locking_classes_and_of_a_lock_the_claim_quotes() {
        let locked = |lwp| thread(lwp, &["lib_spin src/lib.c:9", "t_ab .ngnomes-repro/repro.c:7"], &["?", "pthread_mutex_lock"], 0, Some(202));
        let s = Stall { samples: vec![Sample { threads: vec![locked(2)] }, Sample { threads: vec![locked(2)] }], armed: vec![call(2, "lib_spin", "t_ab .ngnomes-repro/repro.c:7")], returned: vec![], gap_secs: 10, ..Default::default() };
        for cwe in ["CWE-833", "CWE-667", "CWE-764"] {
            let how = decide(&target(cwe), Some(&s)).unwrap();
            assert!(how.contains("blocked acquiring a lock in pthread_mutex_lock()"), "{cwe}: {how}");
        }
        let why = decide(&target("CWE-835"), Some(&s)).unwrap_err();
        assert!(why.contains("that the verifier's quotes do not take") && why.contains("waiting for another thread"), "{why}");
        let mut quoted = target("CWE-835");
        quoted.ties.quoted = vec![("src/lib.c".into(), 9)];
        assert!(decide(&quoted, Some(&s)).unwrap().contains("on a line the verifier quoted"));
        // A thread running in the candidate is no deadlock.
        let running = |cpu| thread(2, &["lib_spin src/lib.c:9", "t_ab .ngnomes-repro/repro.c:7"], &[], cpu, Some(-1));
        let spin = Stall { samples: vec![Sample { threads: vec![running(1)] }, Sample { threads: vec![running(1001)] }], ..s.clone() };
        assert!(decide(&target("CWE-833"), Some(&spin)).unwrap_err().contains("was running, not blocked acquiring a lock"));
        assert!(locking(&target("CWE-667").candidate) && !locking(&target("CWE-835").candidate));
    }

    /// The debugger starts the program itself: a run is the program and
    /// plain arguments, and the program is no shell, launcher or script.
    #[test]
    fn only_a_program_the_debugger_can_start_is_sampled() {
        assert!(startable(".ngnomes-repro/repro").is_ok());
        assert!(startable("./xmllint --stream .ngnomes-repro/in.xml").is_ok());
        for (run, says) in [
            ("sh .ngnomes-repro/run.sh", "starts another program"),
            ("timeout 10 .ngnomes-repro/repro", "starts another program"),
            ("env A=1 .ngnomes-repro/repro", "starts another program"),
            (".ngnomes-repro/run.sh", "runs a script"),
            ("bash2 x", "starts another program"),
            ("taskset -c 0 .ngnomes-repro/repro", "starts another program"),
            ("/lib64/ld-linux-x86-64.so.2 .ngnomes-repro/repro", "starts another program"),
            ("valgrind .ngnomes-repro/repro", "starts another program"),
            (".ngnomes-repro/repro | head", "not a program and plain arguments"),
            ("ASAN_OPTIONS=x .ngnomes-repro/repro", "not a program and plain arguments"),
        ] {
            assert!(startable(run).is_err_and(|e| e.contains(says)), "{run}: {:?}", startable(run));
        }
    }

    /// The sampler starts the program under the debugger, stops it before
    /// the limit and at it, and runs it as it is where it cannot.
    #[test]
    fn the_sampler_runs_the_program_under_the_debugger_and_stops_it_twice() {
        let site = Site::at("/tmp/.ngnomes-hang-t", "t0ken");
        let c = command(".ngnomes-repro/repro in.bin", "/work", 60, &site);
        assert!(c.contains("gdb -q -nx -batch -iex 'set debuginfod enabled off' -x /tmp/.ngnomes-hang-t/hang.py --args sh /tmp/.ngnomes-hang-t/start.sh .ngnomes-repro/repro in.bin 3>&1 4>&2 >/tmp/.ngnomes-hang-t/gdb.log 2>&1\n"), "{c}");
        // The debugger is handed plain words only: one that escapes its
        // arguments for a shell it does not use splits a quoted text.
        let handed = c.split(" --args ").nth(1).and_then(|rest| rest.split(" 3>&1").next()).unwrap();
        assert!(crate::observe::direct(handed).is_ok() && !handed.contains(['\'', '"']), "{handed}");
        assert_eq!(START, "exec \"$@\" >&3 2>&4 3>&- 4>&-\n", "the start script gives the program the run's own output and becomes it");
        // The timer is the debugger's own: it is given its times, and no
        // process of the shell's stops the program.
        assert!(c.contains("NGNOMES_HANG_TIMES=50000,60000 gdb ") && !c.contains("kill -INT") && !c.contains("kill -STOP") && !c.contains(" &\n"), "{c}");
        assert!(c.contains("detect_leaks=0") && c.contains("NGNOMES_HANG_WORK='/work'") && c.contains("NGNOMES_HANG_OUT=/tmp/.ngnomes-hang-t/record.json NGNOMES_HANG_PID=/tmp/.ngnomes-hang-t/pid NGNOMES_HANG_TOKEN=/tmp/.ngnomes-hang-t/token"), "LeakSanitizer does not run under a tracer: {c}");
        assert!(!c.contains("t0ken"), "the token is written into the site by code, never handed to the debugger: {c}");
        // Where the debugger has the program, the program never runs again without it.
        assert!(c.contains(">/tmp/.ngnomes-hang-t/gdb.log 2>&1\nngnomes_status=$?\nrm -f /tmp/.ngnomes-hang-t/token\n[ -s /tmp/.ngnomes-hang-t/pid ] || { echo 'the debugger could not start the program:'; tail -c 600 /tmp/.ngnomes-hang-t/gdb.log; } > /tmp/.ngnomes-hang-t/unsampled 2>/dev/null\nexit $ngnomes_status\nfi\n"), "the token is gone once the debugger is done, whatever became of it: {c}");
        assert_eq!(c.matches("exec .ngnomes-repro/repro in.bin").count(), 1, "the one plain run is the no-debugger branch's: {c}");
        // The debugger must run a thread of its Python while it runs a command, as the timer does.
        assert!(c.contains(&format!("if PYTHONNOUSERSITE=1 gdb -q -nx -batch -ex '{TIMER_PROBE}' 2>/dev/null | grep -q 42; then\n")), "{c}");
        // Without one that can, the token is deleted before the program runs, and the site says why.
        assert!(c.ends_with(&format!("fi\nrm -f /tmp/.ngnomes-hang-t/token\nif PYTHONNOUSERSITE=1 gdb -q -nx -batch -ex 'python print(40 + 2)' 2>/dev/null | grep -q 42; then echo '{NO_TIMER}'; else echo '{NO_DEBUGGER}'; fi > /tmp/.ngnomes-hang-t/unsampled\nexec .ngnomes-repro/repro in.bin")), "{c}");
        // What the command puts in single quotes holds no single quote.
        for said in [TIMER_PROBE, NO_TIMER, NO_DEBUGGER, NOT_STARTED] {
            assert!(!said.contains('\''), "{said}");
        }
        assert!(command("x", "/a b/it's", 5, &site).contains("NGNOMES_HANG_WORK='/a b/it'\\''s'"));
        // Each execution's site is its own, outside the reproducer's directory.
        let (a, b) = (Site::draw(), Site::draw());
        assert!(a != b && a.dir().starts_with(SITE_PREFIX) && !a.dir().contains(REPRO_DIR), "{a:?} {b:?}");
        assert!(std::panic::catch_unwind(|| Site::at("/tmp/a b", "x")).is_err(), "a site the debugger would be handed in pieces");
        assert!(a.token() != b.token() && a.token().len() == 64, "each site's token is its own");
        assert_eq!((gap(60), gap(4), gap(600)), (10, 1, 10));
        assert_eq!(exec_timeout(60), 150);
    }

    /// What a site holds is read back as it was written, and a record is
    /// the sampler's own only under the seal the site's token gives its
    /// words, with the status its script gives that record, for the program
    /// the timer was given.
    #[test]
    fn a_record_is_the_samplers_only_under_its_seal_with_the_status_and_the_program_it_gives() {
        let site = Site::at("/tmp/.ngnomes-hang-t", "t0ken");
        let stopped = r#"{"pid": 7, "samples": [], "end": {"stopped": true}}"#;
        let sealed = seal::seal("t0ken", stopped);
        let back = read(&read_output(Some(7), None, "gdb said", Some(&sealed)));
        assert_eq!((back.pid, back.unsampled.as_deref(), back.log.as_str(), back.record.as_deref()), (Some(7), None, "gdb said", Some(sealed.as_str())));
        let out = |code: Option<i32>, timed_out: bool| ngnomes_sandbox::CommandOutput { command: String::new(), exit_code: code, timed_out, refused: false, stdout: String::new(), stderr: String::new(), duration_ms: 10_000 };
        assert!(own(&back, &out(Some(124), false), &site).is_ok_and(|raw| raw.pid == 7 && raw.stopped()));
        // A run the backend reads as at its limit (a long limit) keeps a record the script wrote.
        assert!(own(&back, &out(Some(124), true), &site).is_ok());
        // A record without a seal, sealed under another token, or another
        // record under this one's seal, is not the script's, whatever else agrees.
        let reseal = format!("{}\n{}", sealed.lines().next().unwrap(), stopped.replace("\"samples\": []", "\"samples\": [{\"threads\": []}]"));
        for forged in [stopped.to_string(), seal::seal("guess", stopped), reseal] {
            let read_back = read(&read_output(Some(7), None, "", Some(&forged)));
            assert!(own(&read_back, &out(Some(124), false), &site).is_err_and(|e| e.contains("seal")), "{forged}");
        }
        // The run's status and the record's program agree with the record, or the run is not the one it records.
        assert!(own(&back, &out(Some(137), false), &site).is_err_and(|e| e.contains("status Some(137)")));
        let other = read(&read_output(Some(8), None, "", Some(&sealed)));
        assert!(own(&other, &out(Some(124), false), &site).is_err_and(|e| e.contains("not the one the timer was given")));
        let none = read(&read_output(None, None, "", Some(&sealed)));
        assert!(own(&none, &out(Some(124), false), &site).is_err());
        assert!(own(&read(&read_output(Some(7), None, "", None)), &out(Some(124), false), &site).is_err_and(|e| e.contains("no record")));
        // The status each end gives, as the script's own `status()` does.
        for (text, status) in [(r#"{"pid": 7, "end": {"exit": 1}}"#, 1), (r#"{"pid": 7, "end": {"exit": 257}}"#, 1), (r#"{"pid": 7, "end": {"exit": null, "signal": 9}}"#, 137), (r#"{"pid": 7, "samples": [{"threads": []}]}"#, 125)] {
            assert_eq!(parse(text).unwrap().status(), status, "{text}");
        }
        assert_eq!(parse(r#"{"pid": 7, "started": false}"#).unwrap().started, Some(false));
        assert_eq!(parse(r#"{"pid": 7}"#).unwrap().started, None, "a record from before it was said");
        assert_eq!(parse(&sealed).unwrap().pid, 7, "a sealed record's words are read past its seal");
        // What the site said of a run without the debugger; a record past the cap is none.
        let r = read(&read_output(None, Some(NO_DEBUGGER), "", None));
        assert_eq!((r.pid, r.unsampled.as_deref(), r.record), (None, Some(NO_DEBUGGER), None));
        let long = "x".repeat(RECORD_CAP + 1);
        assert_eq!(read(&read_output(Some(7), None, "", Some(&long))).record, None);
        // A test's scripted read is sealed under the token the run wrote into its site.
        let wrote = vec![crate::tools::write_command("/tmp/.ngnomes-hang-ab12/token", "s3cret")];
        let printed = read_output_for(&read_command(&Site::at("/tmp/.ngnomes-hang-ab12", "s3cret")), &wrote, Some(7), None, "", Some(r#"{"pid": 7}"#));
        assert_eq!(seal::open("s3cret", read(&printed).record.as_deref().unwrap()), Ok(r#"{"pid": 7}"#));
    }

    /// The stops are the timer's, sent by the debugger itself; they place a
    /// hang only where the timer sent its first on time and its second at
    /// the limit, each was seen no earlier than it was sent, and the first
    /// no later than its lateness after it was due. A first sent late was
    /// held back (the program paused its debugger); a first seen late was
    /// put off (a thread kept from taking it, a debugger paused once it was
    /// taken, a SIGSTOP of the program's own naming the debugger): neither
    /// says what the program did when it was due. A second seen late only
    /// widens the window the processor time counts.
    #[test]
    fn a_record_is_placed_only_by_stops_the_timer_sent_at_its_times() {
        let seen_at = |a: u64, b: u64, x: u64, y: u64| Raw { samples: vec![RawSample { at: Some(x), ..Default::default() }, RawSample { at: Some(y), ..Default::default() }], sent: vec![a, b], ..Default::default() };
        let sent = |a: u64, b: u64| seen_at(a, b, a + 5, b + 5);
        // A limit of 60 s: the timer stops at 50 s and at 60 s.
        assert!(timed(&sent(50_002, 60_003), 60).is_ok());
        assert_eq!((first_stop_ms(60), first_late_ms(60), first_late_ms(4)), (50_000, 1_000, 250));
        assert!(timed(&sent(50_900, 60_010), 60).is_ok(), "within the first's lateness");
        // A first held back past it: the program ran while it was due.
        assert!(timed(&sent(51_200, 60_010), 60).is_err_and(|e| e.contains("51.2 s") && e.contains("held back")));
        assert!(timed(&sent(59_600, 60_010), 60).is_err());
        // A second sent late only widens the window.
        assert!(timed(&sent(50_002, 75_000), 60).is_ok());
        // Sent early is no timer's.
        assert!(timed(&sent(49_800, 60_000), 60).is_err());
        assert!(timed(&sent(50_002, 59_800), 60).is_err_and(|e| e.contains("before the limit")));
        // A record that does not say when the timer sent its stops, or when they were seen, places nothing.
        assert!(timed(&Raw { samples: vec![RawSample::default(), RawSample::default()], ..Default::default() }, 60).is_err_and(|e| e.contains("does not say")));
        assert!(timed(&Raw { samples: vec![RawSample::default(), RawSample::default()], sent: vec![50_002, 60_003], ..Default::default() }, 60).is_err_and(|e| e.contains("saw the timer's stops")));
        // Seen within the first's lateness of being sent: a debugger slow to
        // read a large program's symbols the first time (0.23 s measured).
        assert!(timed(&seen_at(50_002, 60_003, 50_240, 60_004), 60).is_ok());
        assert!(timed(&seen_at(50_002, 60_003, 50_990, 60_004), 60).is_ok());
        // Sent on time and seen late, as measured where the program starved
        // the thread the kernel woke to take the stop (seen at 59.7 s),
        // paused the debugger once the stop was taken (59.5 s), or lost the
        // timer's stop behind one it sent itself (59.5 s; 3.5 s of a 4 s limit).
        for (x, y, limit) in [(59_714, 60_002, 60), (59_500, 60_000, 60), (59_492, 60_000, 60)] {
            assert!(timed(&seen_at(50_000, 60_000, x, y), limit).is_err_and(|e| e.contains("due 50 s after the program started but seen")), "{x}");
        }
        assert!(timed(&seen_at(3_000, 4_000, 3_496, 4_000), 4).is_err_and(|e| e.contains("seen 0.5 s after it")));
        // The lateness is counted from when the first was due, not from when
        // it was sent: one held back to the edge of its lateness and then put
        // off as long again was read twice that late.
        assert!(timed(&seen_at(50_990, 60_000, 51_980, 60_001), 60).is_err_and(|e| e.contains("seen 2.0 s after it (sent 1.0 s after it)")));
        assert!(timed(&seen_at(50_900, 60_000, 50_950, 60_001), 60).is_ok());
        // As measured: held back 0.9 s, then the stop put off 0.9 s more.
        assert!(timed(&seen_at(50_913, 60_000, 51_847, 60_004), 60).is_err());
        assert!(timed(&seen_at(3_250, 4_000, 3_500, 4_001), 4).is_err());
        // A stop seen before the timer sent it is the program's own.
        assert!(timed(&seen_at(50_002, 60_003, 40_000, 60_004), 60).is_err_and(|e| e.contains("seen before the timer sent it")));
        assert!(timed(&seen_at(50_002, 60_003, 50_010, 58_000), 60).is_err_and(|e| e.contains("seen before the timer sent it")));
        // The second seen late widens the window the processor time counts.
        assert!(timed(&seen_at(50_002, 60_003, 50_010, 75_000), 60).is_ok());
        assert_eq!(super::stall(&seen_at(50_002, 60_003, 50_010, 75_010), &["/work"], &DriverCode::default(), 10).window_ms, Some(25_000));
        // Fewer than two stops place nothing anyway.
        assert!(timed(&Raw { samples: vec![RawSample::default()], ..Default::default() }, 60).is_ok());
        // A short limit: a gap of 1 s, the first due at 3 s, a quarter second late at most.
        assert!(timed(&sent(3_010, 4_002), 4).is_ok());
        assert!(timed(&sent(3_300, 4_002), 4).is_err());
        assert_eq!(parse(r#"{"pid": 7, "samples": [{"threads": [], "at": 50012}], "sent": [50001]}"#).unwrap().sent, vec![50_001]);
        // The window between the stops is never shorter than the timer's own.
        let raw = Raw { samples: vec![RawSample::default(), RawSample::default()], sent: vec![50_000, 70_000], ..Default::default() };
        assert_eq!(super::stall(&raw, &["/work"], &DriverCode::default(), 10).window_ms, Some(20_000));
        assert_eq!(super::stall(&seen_at(50_000, 60_000, 50_900, 60_005), &["/work"], &DriverCode::default(), 10).window_ms, Some(10_000));
        // What a record says of how the program ended.
        let ended = |end: &str| parse(&format!(r#"{{"pid": 7, "end": {end}}}"#)).unwrap().ended();
        assert!(ended(r#"{"stopped": true}"#) && ended(r#"{"exit": 0}"#) && ended(r#"{"exit": null, "signal": 9}"#));
        assert!(!ended(r#"{"exit": null}"#) && !ended("null"), "the script's own kill of a program it gave up on, which gdb reports as an exit with no status");
    }

    fn script(replies: usize) -> PeerScript {
        PeerScript { named: PeerListener { replies: (0..replies).map(|i| PeerReply { send: format!("r{i}"), ..Default::default() }).collect(), ..Default::default() }, ..Default::default() }
    }

    /// What the run waited on, by code: the peer while it still held
    /// replies, a build, the reproducer's own `timeout`.
    #[test]
    fn a_run_that_waited_on_its_peer_a_build_or_its_own_timeout_is_no_hang() {
        let heard = peer::parse_log("ready\nopen 0 1\nrecv 0 1 6869\nsent 0 1\nrecv 0 1 6869\nsent 0 1\nrecv 0 1 6869\nsent 0 1\n");
        let why = waiting_elsewhere("./r", &[], Some(&heard), Some(&script(6))).unwrap();
        assert!(why.contains("the peer still held 3 of its 6 scripted replies (3 sent)") && why.contains("waiting on the peer"), "{why}");
        assert!(waiting_elsewhere("./r", &[], Some(&heard), Some(&script(3))).is_none(), "every reply went out");
        let unanswered = peer::parse_log("ready\nopen 0 1\nrecv 0 1 6869\nsent 0 1\nrecv 0 1 6869\n");
        assert!(waiting_elsewhere("./r", &[], Some(&unanswered), Some(&script(1))).unwrap().contains("WAITING ON THE PEER"));
        let silent = peer::parse_log("ready\n");
        assert!(waiting_elsewhere("./r", &[], Some(&silent), Some(&script(2))).is_none(), "a peer never talked to waited on nothing");
        assert!(waiting_elsewhere("sh .ngnomes-repro/build.sh", &["cmake --build .ngnomes-repro/b -j16 2>&1 | tail -3".to_string()], None, None).unwrap().contains("runs a build (`cmake`)"));
        assert!(waiting_elsewhere("cc -o r r.c && ./r", &[], None, None).unwrap().contains("runs a build (`cc`)"));
        assert!(waiting_elsewhere("timeout 10 .ngnomes-repro/repro", &[], None, None).unwrap().contains("its own `timeout`"));
        assert!(waiting_elsewhere("sh run.sh", &["env A=1 timeout -k 5 30 ./r\n".to_string()], None, None).unwrap().contains("its own `timeout`"));
        assert!(waiting_elsewhere(".ngnomes-repro/repro --timeout 5", &[], None, None).is_none(), "an argument is no bound");
    }

    /// The stacks as the agent and the report see them.
    #[test]
    fn the_stacks_are_rendered_by_thread() {
        let s = stall(thread(7, &["lib_spin src/lib.c:7", MAIN], &[], 188, Some(-1)), thread(7, &["lib_spin src/lib.c:9", MAIN], &[], 1188, Some(-1)), vec![], vec![call(7, "lib_again", MAIN)]);
        let r = render(&s);
        assert!(r.contains("thread 7: running, 1000 tick(s) of processor time between the stops: lib_spin src/lib.c:9 ← main .ngnomes-repro/repro.c:11"), "{r}");
        assert!(r.contains("ended between the stops: lib_again() from main .ngnomes-repro/repro.c:11"), "{r}");
        // A thread that ran less says so, once.
        let short = stall(thread(7, &["lib_spin src/lib.c:7", MAIN], &[], 188, Some(-1)), thread(7, &["lib_spin src/lib.c:9", MAIN], &[], 289, Some(-1)), vec![], vec![]);
        let r = render(&short);
        assert!(r.contains("thread 7: in no call that waits, and ran for less than half the time between the stacks: it gained 101 of the 500 clock ticks of processor time half that time holds: lib_spin src/lib.c:9") && !r.contains("tick(s) of processor time between the stops"), "{r}");
        assert!(render(&Stall::unsampled("no debugger")).contains("no stack was taken at the time limit: no debugger"));
    }
}
