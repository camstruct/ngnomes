//! Outcome parsing: from captured output to a [`ReproOutcome`] and a
//! [`CrashSignature`], by code. The model never asserts "it reproduced".
//!
//! Grammar covered: AddressSanitizer / LeakSanitizer (`ERROR:
//! AddressSanitizer: <kind>`), UndefinedBehaviorSanitizer (`file:line:col:
//! runtime error: <msg>`), ThreadSanitizer (`WARNING: ThreadSanitizer:
//! <kind>`), MemorySanitizer, glibc/musl assertion messages, fatal signals
//! reported through the shell's `128 + n` exit status, and the sandbox's
//! timeout flag. A run that ran out of time is a hang with no place until
//! stacks taken at its limit are attached (`stalled`, `hang::Stall`).

use ngnomes_core::domain::{CrashSignature, CweFamily, ExpectedSignal, ReproOutcome};
use ngnomes_sandbox::CommandOutput;

/// What one execution showed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observed {
    pub outcome: ReproOutcome,
    pub signature: Option<CrashSignature>,
    /// The sanitizer/assertion report, trimmed, for the artifact store.
    pub report: String,
    /// The leak records of the whole stream, read before it was trimmed:
    /// LeakSanitizer prints the largest blocks first, so the records that
    /// say whose a leak is may lie past what `report` keeps.
    pub leaks: Leaks,
    /// Misaligned accesses the run went past before the report that ended
    /// it (`signature`): the one check the build lets a run recover from.
    /// One of them may be what a candidate is about.
    pub recovered: Vec<CrashSignature>,
    /// The report of each access in `recovered`, in the same order: from
    /// its first line to the next report's.
    pub recovered_reports: Vec<String>,
    /// The in-tree frames of the stack AddressSanitizer says released the
    /// block its report is about (`freed by thread T… here:`), innermost
    /// first, read whole from the report itself: a use after release
    /// faults in whichever function next uses the stale pointer, and that
    /// stack says where the block went back. Of ThreadSanitizer's use
    /// after free, the free it reports as the previous write.
    pub released: Vec<String>,
    /// The in-tree frames of the stack that allocated the block the report
    /// is about (`previously allocated by thread T… here:`; of
    /// ThreadSanitizer's use after free, `Location is heap block … allocated
    /// by …:`), read the same way: where the block came from.
    pub allocated: Vec<String>,
    /// The access stacks of a ThreadSanitizer report (`access_stacks`),
    /// read whole from the report's own lines of the output: `report` is
    /// capped, and a deep first stack pushes the second past the cap.
    pub accesses: Vec<Vec<String>>,
    /// The other signal of a matched run: the report that ended it, when
    /// what the candidate matched was a misaligned access the run went
    /// past before it, or the misaligned access it went past, when what
    /// matched was a state observed after it. A signal of its own, with
    /// the evidence that shows it.
    pub further: Option<Box<Further>>,
    /// Of a run that ran out of time: the stacks taken at its limit, or
    /// why none were, and what code read of what it was waiting on. A
    /// timeout's place is decided from them alone (`hang::decide`).
    pub stall: Option<crate::hang::Stall>,
}

/// A report a matched run showed that is not the one it matched on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Further {
    pub observed: Observed,
    /// The run's artifacts, with this report in the place of the matched one.
    pub artifacts: Vec<String>,
}

/// The one report a run goes on after: the build makes the alignment
/// check recoverable (see `sanitize::Variant::flags`).
pub fn recoverable(sig: &CrashSignature) -> bool {
    sig.tool == "ubsan" && sig.kind == "misaligned"
}

/// The `k`th misaligned access a run went past (`Observed::recovered`),
/// as what a run showed, with its own report.
pub fn went_past(obs: &Observed, k: usize) -> Observed {
    Observed { outcome: ReproOutcome::SanitizerError, signature: obs.recovered.get(k).cloned(), report: obs.recovered_reports.get(k).cloned().unwrap_or_default(), ..Default::default() }
}

/// Parse one execution. `tree_markers` identify in-tree frames: a source
/// file of the tree (`src/a.c`) matches a frame whose path is that file
/// or ends in it at a directory boundary (`../../src/a.c`), and the frame
/// is then named by the tree's own path; any other marker (the work dir,
/// the reproducer's directory) matches as a fragment of the path. Frames
/// from the sanitizer runtime, libc and the reproducer driver are dropped.
pub fn parse(out: &CommandOutput, tree_markers: &[&str]) -> Observed {
    parse_from(out, None, tree_markers)
}

/// Parse one execution of a run made with the runtimes' log: the files
/// the harness told the sanitizers' runtimes to write their reports to
/// (`log`, read whole after the execution), which the program does not
/// write. A report counts only where a runtime wrote it: one the program
/// printed, or a command of the run did, is the program's own words, and
/// nothing the judge reads. Two things a runtime does not write there are
/// read from the program's output: an UndefinedBehaviorSanitizer report
/// where the log holds none (gcc's runtime, linked beside the address
/// sanitizer's, writes them to the program's standard error whatever its
/// options say), and an assertion's message, which the C library prints;
/// that message counts only with the report the runtime made of the
/// abort that follows it, whose stack places it.
pub fn parse_logged(out: &CommandOutput, log: &str, tree_markers: &[&str]) -> Observed {
    parse_from(out, Some(log), tree_markers)
}

fn parse_from(out: &CommandOutput, log: Option<&str>, tree_markers: &[&str]) -> Observed {
    let mut observed = parse_signal(out, log, tree_markers);
    // Each stream on its own: LeakSanitizer prints at exit, at the end of
    // the stream it writes to, so a cut at the start of that stream has
    // most often left the report whole, and a cut in the other stream
    // removed none of its records. Known by its records too: a stream
    // the sandbox cut may have lost the headline. Of a run made with the
    // runtimes' log, the log is the one stream.
    let streams: Vec<&String> = match log {
        Some(_) => Vec::new(),
        None => vec![&out.stdout, &out.stderr],
    };
    let logged = log.map(str::to_string);
    for text in streams.into_iter().chain(logged.as_ref()) {
        if !(text.contains("LeakSanitizer") || text.contains("leak of ")) {
            continue;
        }
        let leaks = Leaks::of(text);
        if !leaks.records.is_empty() || text.contains(LEAK_HEADLINE) {
            observed.leaks.records.extend(leaks.records);
            observed.leaks.cut |= leaks.cut;
        }
    }
    observed
}

fn parse_signal(out: &CommandOutput, log: Option<&str>, tree_markers: &[&str]) -> Observed {
    let program = format!("{}\n{}", out.stdout, out.stderr);
    let assertion = program.lines().find(|l| is_assertion(l));
    // Where the reports are read (`text`): the program's output, or the
    // runtimes' log and, where it holds no UndefinedBehaviorSanitizer
    // report, that sanitizer's reports in the output.
    let (text, primary, recovered) = match log {
        None => {
            let (primary, recovered) = parse_sanitizer(&program, tree_markers, &|_| true);
            (program.clone(), primary, recovered)
        }
        Some(log) => {
            let (primary, mut recovered) = parse_sanitizer(log, tree_markers, &|_| true);
            if log.lines().any(|l| headline(l.trim()).is_some_and(|(tool, _)| tool == "ubsan")) {
                (log.to_string(), primary, recovered)
            } else {
                let (ubsan, also) = parse_sanitizer(&program, tree_markers, &|tool| tool == "ubsan");
                recovered.extend(also);
                match primary {
                    Some(p) => (log.to_string(), Some(p), recovered),
                    None => (program.clone(), ubsan, recovered),
                }
            }
        }
    };
    // Of a run made with the runtimes' log, an assertion's message is the
    // program's own words unless the runtime reported the abort after it.
    let aborted = primary.as_ref().is_some_and(|(sig, _)| sig.kind == "ABRT" || sig.kind == "SIGABRT");
    let assertion = assertion.filter(|_| log.is_none() || aborted);
    // Where the report the signature came from begins: every report of a
    // process can share its first line (ThreadSanitizer's carries only the
    // process id), so it is found by its place, never by its words.
    let at = primary.as_ref().and_then(|(_, at)| *at);
    let mut observed = parse_primary(out, &text, &program, assertion, primary, tree_markers);
    if let (Some(sig), Some(at)) = (observed.signature.as_ref(), at) {
        let (released, allocated) = histories(&text, at, sig, tree_markers);
        (observed.released, observed.allocated) = (released, allocated);
        if sig.tool == "tsan" {
            let lines: Vec<&str> = text.lines().skip(at).collect();
            observed.accesses = access_stacks(&lines[..report_end(&lines)].join("\n"));
        }
    }
    let (mut recovered, mut reports): (Vec<CrashSignature>, Vec<String>) = recovered.into_iter().unzip();
    // Nothing ended the run but the misaligned accesses it went past: the
    // first of them is what it showed.
    if observed.outcome == ReproOutcome::NotReproduced && !recovered.is_empty() {
        let sig = recovered.remove(0);
        observed = Observed { outcome: ReproOutcome::SanitizerError, report: reports.remove(0), signature: Some(sig), ..Default::default() };
    }
    observed.recovered = recovered;
    observed.recovered_reports = reports;
    observed
}

/// What ended the run: the first report that does not let a run go on, an
/// assertion, a timeout or a deadly signal. A sanitizer's report comes
/// with the line it begins on, when that line was kept.
fn parse_primary(out: &CommandOutput, text: &str, program: &str, assertion: Option<&str>, primary: Option<Placed>, tree_markers: &[&str]) -> Observed {
    if let Some((mut sig, at)) = primary {
        // An assertion that ASan reported as ABRT (handle_abort=1) is an
        // assertion failure with a stack trace, not a sanitizer error.
        if let (Some(line), true) = (assertion, sig.kind == "ABRT" || sig.kind == "SIGABRT") {
            let stack: Vec<String> = sig.frames.drain(..).filter(|f| !f.starts_with("abort ") && !f.starts_with("__assert")).collect();
            let message = assertion_frame(line);
            // The message's place is what its words say; the abort's own
            // stack says who raised it. One whose words name a file of the
            // tree and whose stack's innermost frame is the reproducer's
            // own was raised by the reproducer, whatever place it names.
            let named_in_tree = message.as_deref().and_then(frame_path).is_some_and(|p| tree_markers.is_empty() || placed(p, tree_markers).0.is_some());
            let mut frames = if named_in_tree && stack.first().is_some_and(|f| is_driver_frame(f)) { Vec::new() } else { message.into_iter().collect::<Vec<_>>() };
            for f in stack {
                if !frames.contains(&f) {
                    frames.push(f);
                }
            }
            let sig = CrashSignature { tool: "assertion".into(), kind: "assertion".into(), frames, headline: line.trim().to_string() };
            // The message where the program printed it, and the runtime's
            // report of the abort where that is elsewhere.
            let report = if text == program { excerpt(text, &sig.headline) } else { format!("{}\n{}", sig.headline, at.map(|a| excerpt_at(text, line_offset(text, a))).unwrap_or_default()) };
            return Observed { outcome: ReproOutcome::AssertionFailure, signature: Some(sig), report, ..Default::default() };
        }
        let report = match at {
            Some(line) => excerpt_at(text, line_offset(text, line)),
            None => excerpt(text, &sig.headline),
        };
        // A deadly signal the runtime reported is a crash with a stack, not a sanitizer's finding.
        let outcome = if sig.tool == "signal" { ReproOutcome::Crash } else { ReproOutcome::SanitizerError };
        return Observed { outcome, signature: Some(sig), report, ..Default::default() };
    }
    if let Some(line) = assertion {
        let sig = CrashSignature { tool: "assertion".into(), kind: "assertion".into(), frames: assertion_frame(line).into_iter().collect(), headline: line.trim().to_string() };
        let report = excerpt(program, &sig.headline);
        return Observed { outcome: ReproOutcome::AssertionFailure, signature: Some(sig), report, ..Default::default() };
    }
    if out.timed_out {
        // Where the run was when its time ran out is known only from a
        // stack taken there, which a sampled run attaches (`stalled`).
        return Observed {
            outcome: ReproOutcome::HangTimeout,
            signature: Some(CrashSignature { tool: TIMEOUT_TOOL.into(), kind: "hang".into(), frames: vec![], headline: TIMEOUT_HEADLINE.into() }),
            report: String::new(),
            stall: Some(crate::hang::Stall::unsampled(crate::hang::NOT_STOPPED)),
            ..Default::default()
        };
    }
    if let Some(sig) = signal_from_exit(out.exit_code, program) {
        let report = excerpt(program, &sig.headline);
        return Observed { outcome: ReproOutcome::Crash, signature: Some(sig), report, ..Default::default() };
    }
    Observed { outcome: ReproOutcome::NotReproduced, signature: None, report: String::new(), ..Default::default() }
}

/// The headline of a run that ran out of time.
pub const TIMEOUT_HEADLINE: &str = "execution exceeded its time limit";

/// The tool a timeout's signature names: no sanitizer's (a hang is placed
/// by the stacks the harness's debugger took, `hang`).
pub const TIMEOUT_TOOL: &str = "timeout";

/// The line the harness puts between a run's own standard error and what
/// the sanitizers' runtimes wrote to their log, in the output it keeps of
/// a run made with one (`with_log`, read back by `split_log`).
pub const LOG_MARK: &str = "--- the sanitizers' log: what their runtimes wrote, not the program ---";

/// The output the harness keeps of an execution made with the runtimes'
/// log: the program's own, and after its standard error the log, marked,
/// so a reader of the record sees the reports and a re-reading tells the
/// two apart.
pub fn with_log(out: CommandOutput, log: &str) -> CommandOutput {
    let stderr = format!("{}{}{LOG_MARK}\n{log}", out.stderr, if out.stderr.is_empty() || out.stderr.ends_with('\n') { "" } else { "\n" });
    CommandOutput { stderr, ..out }
}

/// An output `with_log` kept, as the program's own and the log: split at
/// the last mark, which the harness wrote after whatever the program did.
/// `None` for an output kept of a run made without one.
pub fn split_log(out: &CommandOutput) -> Option<(CommandOutput, String)> {
    let at = out.stderr.rfind(LOG_MARK)?;
    let log = out.stderr[at + LOG_MARK.len()..].trim_start_matches('\n').to_string();
    Some((CommandOutput { stderr: out.stderr[..at].to_string(), ..out.clone() }, log))
}

/// Of a run made with the runtimes' log: whether a runtime said it could
/// not open its log file (it then dies at its first report, which no log
/// holds).
pub fn log_unwritable(out: &CommandOutput) -> bool {
    out.stderr.contains("ERROR: Can't open file:") || out.stdout.contains("ERROR: Can't open file:")
}

/// Of a run made with the runtimes' log: the first line of the program's
/// own output that reads as a sanitizer's report other than the
/// UndefinedBehaviorSanitizer's (which gcc's runtime writes there): words
/// no runtime wrote, which the judge does not read.
pub fn report_printed(out: &CommandOutput) -> Option<String> {
    format!("{}\n{}", out.stdout, out.stderr).lines().find(|l| headline(l.trim()).is_some_and(|(tool, _)| tool != "ubsan")).map(|l| l.trim().chars().take(160).collect())
}

/// A run the harness's sampler stopped at its limit (`hang::command`):
/// the run's output read as a timeout's, with the stacks taken there. The
/// signature shows the in-tree frames of the thread the stacks put first
/// (`hang::Stall::principal`), and the report is the stacks themselves.
pub fn stalled(out: &CommandOutput, log: Option<&str>, tree_markers: &[&str], stall: crate::hang::Stall) -> Observed {
    let mut obs = parse_from(&CommandOutput { timed_out: true, ..out.clone() }, log, tree_markers);
    if obs.outcome != ReproOutcome::HangTimeout {
        return obs;
    }
    if let Some(sig) = obs.signature.as_mut() {
        sig.frames = stall.principal().map(|t| t.frames.clone()).unwrap_or_default();
    }
    obs.report = crate::hang::render(&stall);
    obs.stall = Some(stall);
    obs
}

/// Whether the parser reads a line as the first line of a report: a
/// sanitizer's headline anywhere in it, or an assertion's message. What
/// the screen holds a line a `#` leads to, which may be a heredoc's or an
/// input's data a run prints as much as a comment.
pub fn reads_as_report(line: &str) -> bool {
    headline(line.trim()).is_some() || is_assertion(line)
}

fn is_assertion(l: &str) -> bool {
    let l = l.trim();
    (l.contains("Assertion") && l.contains("failed")) || l.starts_with("assertion failed") || l.contains("Assertion failed:")
}

fn assertion_frame(line: &str) -> Option<String> {
    // glibc: `prog: src/foo.c:42: parse: Assertion `n > 0' failed.`
    // musl:  `Assertion failed: n > 0 (src/foo.c: parse: 42)`
    let l = line.trim();
    if let Some(rest) = l.strip_prefix("Assertion failed:") {
        let inner = rest.rsplit('(').next()?.trim_end_matches(')').trim_end_matches('.');
        let mut parts = inner.split(':').map(str::trim);
        let (file, func, ln) = (parts.next()?, parts.next()?, parts.next()?);
        return Some(format!("{} {file}:{ln}", function_name(func)));
    }
    let before = l.split("Assertion").next()?;
    let mut parts: Vec<&str> = before.split(':').map(str::trim).filter(|p| !p.is_empty()).collect();
    if parts.len() < 3 {
        return None;
    }
    let func = parts.pop()?;
    let ln = parts.pop()?;
    let file = parts.pop()?;
    ln.parse::<u32>().ok()?;
    // glibc names a C++ function as `int parse(const char*)`.
    Some(format!("{} {file}:{ln}", function_name(func)))
}

fn signal_from_exit(code: Option<i32>, text: &str) -> Option<CrashSignature> {
    let kind = match code {
        Some(139) => "SEGV",
        Some(134) => "SIGABRT",
        Some(136) => "SIGFPE",
        Some(132) => "SIGILL",
        Some(135) => "SIGBUS",
        Some(133) => "SIGTRAP",
        // No exit status at all: nothing says what ended the process, and
        // no crash is read into it, nor into words of its output. It did
        // not end on its own (`unfinished`).
        None => return None,
        _ => {
            let t = text.to_ascii_lowercase();
            if t.contains("segmentation fault") {
                "SEGV"
            } else if t.contains("bus error") {
                "SIGBUS"
            } else if t.contains("floating point exception") {
                "SIGFPE"
            } else if t.contains("aborted") && t.contains("core dumped") {
                "SIGABRT"
            } else {
                return None;
            }
        }
    };
    Some(CrashSignature { tool: "signal".into(), kind: kind.into(), frames: vec![], headline: format!("process died with {kind} (exit status {code:?})") })
}

/// Why an execution that no report ended did not end on its own, read
/// from its exit status: `timeout`'s 124, which a bound of the run's own
/// returns when it ends what it bounds before the harness's limit; death
/// by a signal no report names and no fault raises (128 + the signal: the
/// memory limit's SIGKILL, a SIGTERM, a SIGPIPE, an alarm the program set);
/// or no exit status at all. Such an execution showed nothing either way:
/// its silence is not the program's. `None` for an execution the harness's
/// own limit ended (a timeout, read as one), one a report or a fault ended,
/// and one that exited on its own.
pub fn unfinished(out: &CommandOutput, obs: &Observed) -> Option<String> {
    if out.timed_out {
        return None;
    }
    // A misaligned access the run went past did not end it.
    let reported = obs.outcome != ReproOutcome::NotReproduced && !obs.signature.as_ref().is_some_and(recoverable);
    if reported {
        return None;
    }
    match out.exit_code {
        None => Some("the process ended with no exit status, so what ended it is not known".into()),
        Some(124) => Some(format!("exit status 124 after {} ms, what `timeout` returns when its bound ends what it runs: the run's own bound ended it before the harness's limit", out.duration_ms)),
        Some(code @ 129..=192) => {
            let n = code - 128;
            let name = SIGNAL_NAMES.iter().find(|(k, _)| *k == n).map(|(_, s)| format!("SIG{s}")).unwrap_or_else(|| format!("signal {n}"));
            Some(format!("exit status {code}: {name} ended the process, and no report or fault did"))
        }
        Some(_) => None,
    }
}

/// The signals by number, as Linux numbers them, but those a fault raises
/// (`signal_from_exit` reads them as a crash).
const SIGNAL_NAMES: &[(i32, &str)] = &[
    (1, "HUP"), (2, "INT"), (3, "QUIT"), (9, "KILL"), (10, "USR1"), (12, "USR2"), (13, "PIPE"), (14, "ALRM"), (15, "TERM"), (16, "STKFLT"), (17, "CHLD"), (18, "CONT"), (19, "STOP"), (20, "TSTP"), (21, "TTIN"), (22, "TTOU"), (23, "URG"), (24, "XCPU"), (25, "XFSZ"), (26, "VTALRM"), (27, "PROF"), (28, "WINCH"), (29, "IO"), (30, "PWR"), (31, "SYS"),
];

/// The first line of LeakSanitizer's report.
const LEAK_HEADLINE: &str = "ERROR: LeakSanitizer:";

/// The tool and the kind of the report a line begins, if it begins one.
fn headline(l: &str) -> Option<(&'static str, String)> {
    Some(if let Some(rest) = after(l, "ERROR: AddressSanitizer:") {
        ("asan", asan_kind(rest))
    } else if after(l, LEAK_HEADLINE).is_some() {
        ("lsan", "leak".to_string())
    } else if let Some(rest) = after(l, "ERROR: ThreadSanitizer:") {
        // A deadly signal in a ThreadSanitizer build (`SEGV on unknown
        // address`): a fault like any other, one stack, no race.
        ("signal", asan_kind(rest))
    } else if let Some(rest) = after(l, "WARNING: ThreadSanitizer:") {
        ("tsan", tsan_kind(rest))
    } else if let Some(rest) = after(l, "WARNING: MemorySanitizer:") {
        ("msan", first_words(rest, 1))
    } else if let Some(rest) = after(l, "ERROR: UndefinedBehaviorSanitizer:") {
        ("ubsan", first_words(rest, 1))
    } else if let Some(rest) = after(l, "runtime error:") {
        ("ubsan", ubsan_kind(rest))
    } else if after(l, "ERROR: HWAddressSanitizer:").is_some() {
        ("asan", "hwasan".to_string())
    } else {
        return None;
    })
}

/// Where the report that begins at `lines[0]` ends: at the next report's
/// first line, or past its own closing `SUMMARY:` line.
fn report_end(lines: &[&str]) -> usize {
    for (k, l) in lines.iter().enumerate().skip(1) {
        let t = l.trim();
        if headline(t).is_some() {
            return k;
        }
        if t.starts_with("SUMMARY:") {
            return k + 1;
        }
    }
    lines.len()
}

/// The text of the report that begins at `lines[0]`: up to the next
/// report's first line, or through its own closing `SUMMARY:` line, capped.
fn report_text(lines: &[&str]) -> String {
    let end = report_end(lines);
    let mut s = lines[..end].join("\n").trim_end().to_string();
    if s.len() > 6000 {
        s.truncate(char_floor(&s, 6000));
        s.push_str("\n…");
    }
    s
}

/// A report's signature and the line it begins on, where that line was
/// kept: a report known only by its closing line has none.
type Placed = (CrashSignature, Option<usize>);

/// The first report that ends a run, with the line it begins on, and
/// before it the reports the run went past (`recoverable`), each with its
/// own text.
fn parse_sanitizer(text: &str, tree_markers: &[&str], accept: &dyn Fn(&str) -> bool) -> (Option<Placed>, Vec<(CrashSignature, String)>) {
    let lines: Vec<&str> = text.lines().collect();
    let mut headline_seen = false;
    let mut recovered: Vec<(CrashSignature, String)> = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let l = raw.trim();
        let Some((tool, kind)) = headline(l).filter(|(tool, _)| accept(tool)) else { continue };
        headline_seen = true;
        // A race on a gcov counter is the coverage instrumentation racing
        // with itself, not the project: look for the next report.
        if tool == "tsan" && on_coverage_counter(&lines[i..]) {
            continue;
        }
        // A race is two accesses: the frames of both stacks place it.
        let mut frames = frames_after(&lines[i..], tree_markers, if tool == "tsan" { 2 } else { 1 });
        if tool == "ubsan" {
            if let Some(loc) = ubsan_location(l) {
                frames.insert(0, loc);
            }
        }
        let sig = CrashSignature { tool: tool.into(), kind, frames, headline: l.to_string() };
        if recoverable(&sig) {
            recovered.push((sig, report_text(&lines[i..])));
            continue;
        }
        return (Some((sig, Some(i))), recovered);
    }
    // Only for a stream the sandbox cut: output a command filtered itself
    // (`| grep SUMMARY`) is what its author chose to show. Not where only
    // some of the sanitizers' reports are read.
    if headline_seen || !accept("asan") || !lines.iter().any(|l| cut_marker(l)) {
        return (None, recovered);
    }
    (summary_signature(&lines, tree_markers).map(|sig| (sig, None)), recovered)
}

/// The in-tree frames of the stacks a report says released and allocated
/// the block it is about, read whole, from the report that begins at line
/// `at` to its closing line or the next report. AddressSanitizer names
/// them `freed by thread T… here:` and `(previously) allocated by thread T…
/// here:`. ThreadSanitizer's use after free reports the free as the
/// previous write to the block and the allocation as the block's
/// location; the accesses of a data race are no release. Empty where the
/// report has no such section.
fn histories(text: &str, at: usize, sig: &CrashSignature, tree_markers: &[&str]) -> (Vec<String>, Vec<String>) {
    let tsan_free = sig.tool == "tsan" && sig.kind == "heap-use-after-free";
    if sig.tool != "asan" && !tsan_free {
        return (Vec::new(), Vec::new());
    }
    let lines: Vec<&str> = text.lines().collect();
    let (mut released, mut allocated) = (Vec::new(), Vec::new());
    for (k, raw) in lines.iter().enumerate().skip(at + 1) {
        let l = raw.trim();
        if l.starts_with("SUMMARY:") || headline(l).is_some() {
            break;
        }
        let (freed, from) = if tsan_free {
            (l.starts_with("Previous write of size") || l.starts_with("Previous atomic write of size"), l.starts_with("Location is heap block") && l.contains("allocated by"))
        } else {
            (l.starts_with("freed by thread T") && l.ends_with("here:"), (l.starts_with("previously allocated by thread T") || l.starts_with("allocated by thread T")) && l.ends_with("here:"))
        };
        if freed && released.is_empty() {
            released = frames_after(&lines[k..], tree_markers, 1);
        } else if from && allocated.is_empty() {
            allocated = frames_after(&lines[k..], tree_markers, 1);
        }
    }
    (released, allocated)
}

/// The line `ngnomes_sandbox::tail` puts where it dropped the start of a stream.
fn cut_marker(l: &str) -> bool {
    l.strip_prefix("…[").and_then(|r| r.strip_suffix(" bytes truncated]")).map(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())).unwrap_or(false)
}

/// A report whose first line was not kept (the stream was longer than
/// what the sandbox keeps): the closing line every sanitizer prints still
/// says what happened and, for all but a leak, where. Only the place that
/// line names is taken: the frames still in view at the end of a cut
/// report are the release and allocation histories or later leak records,
/// which say nothing of the fault's place.
fn summary_signature(lines: &[&str], tree_markers: &[&str]) -> Option<CrashSignature> {
    if lines.iter().any(|l| l.trim().starts_with("Location is global '__gcov")) {
        return None;
    }
    for raw in lines.iter().rev() {
        let l = raw.trim();
        let Some(rest) = l.strip_prefix("SUMMARY: ") else { continue };
        let Some((name, rest)) = rest.split_once(": ") else { continue };
        let rest = rest.trim();
        // `<what> <file>:<line>[:<col>] in <function>`, or `<what> (<module>+0x…) …`.
        let located = |w: &str| w.rsplit_once(':').map(|(_, n)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())).unwrap_or(false);
        let what: Vec<&str> = rest.split_whitespace().take_while(|w| !located(w) && !w.starts_with("(/") && !w.starts_with('/')).collect();
        let what = what.join(" ");
        let leak = rest.contains("leaked in") && rest.contains("allocation(s)");
        let (tool, kind) = match name {
            "AddressSanitizer" | "LeakSanitizer" if leak => ("lsan", "leak".to_string()),
            "AddressSanitizer" => ("asan", asan_kind(&what)),
            "HWAddressSanitizer" => ("asan", "hwasan".to_string()),
            "ThreadSanitizer" => ("tsan", tsan_kind(&what)),
            "MemorySanitizer" => ("msan", first_words(&what, 1)),
            "UndefinedBehaviorSanitizer" => ("ubsan", "runtime-error".to_string()),
            _ => continue,
        };
        let frames = match rest.rsplit_once(" in ") {
            Some((before, function)) => {
                let loc = before.split_whitespace().last().unwrap_or("");
                // A C++ function keeps its parameters, blanks and all.
                frame(&format!("#0 0x0 in {} {loc}", function.trim()), tree_markers).into_iter().collect()
            }
            None => Vec::new(),
        };
        return Some(CrashSignature { tool: tool.into(), kind, frames, headline: l.to_string() });
    }
    None
}

fn after<'a>(l: &'a str, marker: &str) -> Option<&'a str> {
    l.find(marker).map(|i| l[i + marker.len()..].trim())
}

fn first_words(s: &str, n: usize) -> String {
    s.split_whitespace().take(n).collect::<Vec<_>>().join(" ").trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_string()
}

fn asan_kind(rest: &str) -> String {
    let r = rest.trim();
    for k in [
        "heap-buffer-overflow",
        "heap-use-after-free",
        "stack-buffer-overflow",
        "stack-buffer-underflow",
        "stack-use-after-return",
        "stack-use-after-scope",
        "dynamic-stack-buffer-overflow",
        "global-buffer-overflow",
        "container-overflow",
        "use-after-poison",
        "double-free",
        "alloc-dealloc-mismatch",
        "new-delete-type-mismatch",
        "memcpy-param-overlap",
        "strcpy-param-overlap",
        "negative-size-param",
        "calloc-overflow",
        "allocation-size-too-big",
        "requested allocation size",
        "stack-overflow",
        "unknown-crash",
        "SEGV",
        "FPE",
        "ILL",
        "BUS",
        "ABRT",
    ] {
        if r.starts_with(k) {
            return k.replace(' ', "-");
        }
    }
    if r.starts_with("attempting free on address which was not malloc") {
        return "bad-free".into();
    }
    if r.starts_with("attempting double-free") {
        return "double-free".into();
    }
    first_words(r, 1)
}

fn tsan_kind(rest: &str) -> String {
    let head = rest.split('(').next().unwrap_or(rest).trim();
    first_words(head, 3).replace(' ', "-")
}

fn ubsan_kind(msg: &str) -> String {
    let m = msg.to_ascii_lowercase();
    if m.contains("signed integer overflow") {
        "signed-integer-overflow"
    } else if m.contains("unsigned integer overflow") {
        "unsigned-integer-overflow"
    } else if m.contains("shift exponent") || m.contains("left shift") {
        "shift"
    } else if m.contains("index") && m.contains("out of bounds") {
        "index-out-of-bounds"
    } else if m.contains("null pointer") || m.contains("member access within null") || m.contains("member call on null") {
        "null-pointer"
    } else if m.contains("division by zero") {
        "division-by-zero"
    } else if m.contains("misaligned") {
        "misaligned"
    } else if m.contains("insufficient space for an object") {
        // gcc's object-size check: an access past the end of the object.
        "object-size"
    } else if m.contains("negation") {
        "negation-overflow"
    } else if m.contains("implicit conversion") {
        "implicit-conversion"
    } else if m.contains("pointer index") || m.contains("pointer overflow") || m.contains("applying") {
        "pointer-overflow"
    } else if m.contains("load of value") || m.contains("not a valid value") {
        "invalid-value"
    } else if m.contains("variable length array") {
        "vla-bound"
    } else if m.contains("reached the end of") {
        "missing-return"
    } else {
        "runtime-error"
    }
    .to_string()
}

/// `path/file.c:12:5: runtime error: …` → `? path/file.c:12` (function unknown).
fn ubsan_location(l: &str) -> Option<String> {
    let loc = l.split("runtime error:").next()?.trim().trim_end_matches(':');
    let mut parts = loc.rsplitn(3, ':');
    let _col = parts.next()?;
    let line = parts.next()?;
    let file = parts.next()?;
    line.parse::<u32>().ok()?;
    Some(format!("? {}:{line}", strip_workdir(file)))
}

/// True when the ThreadSanitizer report starting at `lines[0]` names a
/// gcov counter (`__gcov0.fn`) as the racing location.
fn on_coverage_counter(lines: &[&str]) -> bool {
    lines.iter().skip(1).map(|l| l.trim()).take_while(|l| !l.starts_with("SUMMARY:") && !l.starts_with("WARNING: ThreadSanitizer:")).any(|l| l.starts_with("Location is global '__gcov"))
}

/// Frames shown to a model, of a stack read whole: the innermost eight
/// in the tree say where a report is, and a deep stack's outer frames
/// would fill the prompt. Code reads every frame.
pub const SHOWN_FRAMES: usize = 8;

/// A stack as a model is shown it: its innermost `SHOWN_FRAMES` frames,
/// innermost first, and how many more there are.
pub fn shown(frames: &[String]) -> String {
    let mut s = frames.iter().take(SHOWN_FRAMES).cloned().collect::<Vec<_>>().join(" ← ");
    if frames.len() > SHOWN_FRAMES {
        s.push_str(&format!(" ← … ({} more)", frames.len() - SHOWN_FRAMES));
    }
    s
}

/// Sanitizer stack frames (`#N 0x… in func file:line:col`), innermost first,
/// keeping only in-tree frames, read whole: the frame that places a report
/// can lie far from the fault (a leak allocated under a formatting engine,
/// a callback chain), and a cut stack would read as one that never passes
/// through it. Stops at the first blank line after the `stacks`th stack, so
/// the allocation and release histories of an ASan report are not mixed in.
fn frames_after(lines: &[&str], tree_markers: &[&str], stacks: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut started = false;
    let mut seen = 0;
    for raw in lines.iter().skip(1) {
        let l = raw.trim();
        if is_frame_line(l) {
            started = true;
            if let Some(f) = frame(l, tree_markers) {
                if !out.contains(&f) {
                    out.push(f);
                }
            }
        } else if started && l.is_empty() {
            started = false;
            seen += 1;
            if seen >= stacks {
                break;
            }
        } else if seen > 0 && !l.is_empty() && !l.starts_with("Previous ") {
            // Past the access stacks: where the threads were created or
            // the memory allocated says nothing about the fault's place.
            break;
        }
    }
    out
}

/// `#0 0x55e4 in inflate …` (ASan, UBSan, LSan) or `#0 inflate …` (TSan).
fn is_frame_line(l: &str) -> bool {
    l.strip_prefix('#').map(|r| r.starts_with(|c: char| c.is_ascii_digit()) && r.split_whitespace().count() >= 3).unwrap_or(false)
}

fn frame(l: &str, tree_markers: &[&str]) -> Option<String> {
    // `#0 0x55e4 in inflate /work/inflate.c:1234:9`, `… in inflate (/work/libz.so+0x1234)`,
    // ThreadSanitizer's `#0 inflate /work/inflate.c:1234 (libz.so+0x1234) (BuildId: …)`,
    // or a C++ function with its parameters, `… in parse(unsigned char const*, unsigned long) /work/p.cc:7:44`.
    let rest = match l.split_once(" in ") {
        Some((_, rest)) => rest.trim(),
        None => l.split_once(' ')?.1.trim(),
    };
    // An unsymbolised library frame names no location.
    let (func, loc) = split_location(rest)?;
    let func = function_name(func);
    let func = func.as_str();
    // The path without its `:line[:column]`.
    let path = {
        let mut p = loc;
        for _ in 0..2 {
            if let Some((head, tail)) = p.rsplit_once(':') {
                if tail.parse::<u32>().is_ok() {
                    p = head;
                }
            }
        }
        p
    };
    let (tree_file, in_tree) = placed(path, tree_markers);
    if !in_tree {
        return None;
    }
    // Named by the tree's path: `../../src/a.c:12` is `src/a.c:12`.
    let renamed;
    let loc = match tree_file {
        Some(file) if path != file => {
            renamed = format!("{file}{}", &loc[path.len()..]);
            renamed.as_str()
        }
        _ => loc,
    };
    if loc.contains("sanitizer_common") || loc.contains("asan_interceptors") || loc.contains("/libsanitizer/") {
        return None;
    }
    // Drop the column: `file.c:12:5` → `file.c:12`.
    let mut segs: Vec<&str> = loc.split(':').collect();
    if segs.len() >= 3 && segs[segs.len() - 1].parse::<u32>().is_ok() && segs[segs.len() - 2].parse::<u32>().is_ok() {
        segs.pop();
    }
    let loc = segs.join(":");
    Some(format!("{} {}", func, strip_workdir(&loc)))
}

/// A frame's text after `in` as its function and its location, once the
/// `(module+0x…)` and `(BuildId: …)` that may follow the location are
/// dropped. A C name is the first word, and the location the rest. A
/// demangled C++ name keeps its parameter list, blanks and all
/// (`parse(unsigned char const*, unsigned long)`): the location is then
/// the last word outside parentheses. `None` for a frame that names no
/// location: an unsymbolised one (`inflate (/work/libz.so+0x1234)`), or
/// one whose last word is no path (`<null>`, the `const` of a method).
fn split_location(rest: &str) -> Option<(&str, &str)> {
    let mut body = rest.trim_end();
    while body.ends_with(')') {
        let Some(open) = matching_open(body) else { break };
        if open == 0 || !body[..open].ends_with(char::is_whitespace) {
            break;
        }
        body = body[..open].trim_end();
    }
    let at = if body.contains('(') {
        let mut depth = 0i32;
        let (mut outside, mut last) = (None, None);
        for (i, c) in body.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                c if c.is_whitespace() => {
                    last = Some(i);
                    if depth == 0 {
                        outside = Some(i);
                    }
                }
                _ => {}
            }
        }
        // Parentheses that do not balance (a name cut short) leave the last blank.
        if depth == 0 { outside } else { last }?
    } else {
        body.find(char::is_whitespace)?
    };
    let (func, loc) = (body[..at].trim(), body[at..].trim());
    (!func.is_empty() && loc.contains([':', '/', '.']) && !loc.starts_with('(')).then_some((func, loc))
}

/// Where the `(` is that closes with the `)` ending `s`.
fn matching_open(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    for (i, c) in s.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// The function a frame names, as one word: a demangled C++ name without
/// its parameter list and the qualifiers after it (`const`, `&&`), the
/// return type a template's name carries, an anonymous namespace, and the
/// blanks left in template arguments. `rec_body(unsigned char const*,
/// unsigned long)` is `rec_body`, `int read<int>(unsigned char const*&)`
/// is `read<int>`; a C name is itself. Frames are two words, the function
/// and the place, wherever they are read.
pub(crate) fn function_name(func: &str) -> String {
    if !func.contains(|c: char| c.is_whitespace() || c == '(') {
        return func.to_string();
    }
    let without = func.replace("(anonymous namespace)::", "");
    let mut s = without.trim();
    loop {
        let before = s;
        for q in ["const", "volatile", "noexcept", "&&", "&"] {
            if let Some(rest) = s.strip_suffix(q).filter(|r| r.ends_with(|c: char| c.is_whitespace() || c == ')')) {
                s = rest.trim_end();
            }
        }
        if s == before {
            break;
        }
    }
    if s.ends_with(')') {
        if let Some(open) = matching_open(s).filter(|o| *o > 0) {
            s = s[..open].trim_end();
        }
    }
    let (mut depth, mut start) = (0i32, 0);
    for (i, c) in s.char_indices() {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            c if c.is_whitespace() && depth == 0 => start = i + c.len_utf8(),
            _ => {}
        }
    }
    s[start..].chars().filter(|c| !c.is_whitespace()).collect()
}

/// The tree's source file a path names, however the build spelled it, and
/// whether the path is the project's at all. A source file of the tree is
/// met as the path itself, or at the end of a longer one at a directory
/// boundary; a file at the top of the tree has a name too common for that,
/// and is only met behind `./` and `../` steps or the work dir. Any other
/// marker (the work dir, the reproducer's directory) places a path that
/// holds it. With no markers at all, every path is the project's.
fn placed<'m>(path: &str, tree_markers: &[&'m str]) -> (Option<&'m str>, bool) {
    let names_file = |m: &str| names_path(path, m);
    let source = |m: &str| ngnomes_core::scope::source_extension(std::path::Path::new(m)).is_some();
    let tree_file = tree_markers.iter().copied().filter(|m| !m.is_empty() && source(m)).find(|m| names_file(m));
    let in_tree = tree_markers.is_empty() || tree_file.is_some() || tree_markers.iter().any(|m| !m.is_empty() && !source(m) && path.contains(m));
    (tree_file, in_tree)
}

/// Whether a path, as a build or a tool spelled it, names the tree's file
/// `m` (a relative path): the path itself, or a longer one that ends in it
/// at a directory boundary; a file at the top of the tree only behind `./`
/// and `../` steps or the work dir, its name being too common for more.
fn names_path(path: &str, m: &str) -> bool {
    if path == m {
        return true;
    }
    let Some(before) = path.strip_suffix(m).and_then(|b| b.strip_suffix('/')) else { return false };
    m.contains('/') || before.split('/').all(|step| step.is_empty() || step == "." || step == "..") || before == "/work"
}

/// A path as a build or a tool spelled it (`../../src/a.c`, `/work/src/a.c`)
/// as the tree names it (`src/a.c`), matched the way report frames are;
/// `None` for a path outside the tree. Coverage listings name files the
/// way frames do.
pub fn tree_path(path: &str, tree_markers: &[&str]) -> Option<String> {
    match placed(path, tree_markers) {
        (Some(file), _) => Some(file.to_string()),
        (None, true) => Some(strip_workdir(path)),
        (None, false) => None,
    }
}

/// The one of the tree's source files (`files`, relative paths) a path
/// names, however a build or a tool spelled it, matched as frames are;
/// `None` for a path that names none of them, and for any path when no
/// file is listed.
pub fn tree_file<'m>(path: &str, files: &[&'m str]) -> Option<&'m str> {
    if files.is_empty() {
        return None;
    }
    placed(path, files).0
}

/// The path a frame (`function file:line`) lies in, without its line.
pub fn frame_path(frame: &str) -> Option<&str> {
    frame_line(frame).map(|(file, _)| file)
}

/// The in-tree frames of the first stack trace in `text`, innermost
/// first, as signatures hold them (`function file:line`): a stack a
/// report's headline does not introduce, such as libFuzzer's own after
/// a deadly signal or a timeout.
pub fn frames(text: &str, tree_markers: &[&str]) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(first) = lines.iter().position(|l| is_frame_line(l.trim())) else { return Vec::new() };
    let mut stack = vec![""];
    stack.extend(&lines[first..]);
    frames_after(&stack, tree_markers, 1)
}

/// A fault on the zero page: the address of a SEGV is below 4096, or
/// AddressSanitizer says it points there. That is a NULL dereference
/// (CWE-476), whatever member was read: not an overflow and not a use
/// after free.
pub fn zero_page(sig: &CrashSignature, report: &str) -> bool {
    if sig.kind != "SEGV" {
        return false;
    }
    if report.contains("address points to the zero page") {
        return true;
    }
    // `SEGV on unknown address 0x000000000010 (pc 0x… bp 0x… sp 0x… T0)`.
    let Some(rest) = sig.headline.split("on unknown address").nth(1) else { return false };
    let word = rest.split_whitespace().next().unwrap_or("");
    word.strip_prefix("0x").and_then(|h| u64::from_str_radix(h, 16).ok()).is_some_and(|a| a < 4096)
}

/// The candidate's place, as `at_candidate` reads it.
#[derive(Debug, Clone, Copy)]
pub struct Spot<'a> {
    pub function: &'a str,
    pub file: &'a str,
    /// The function's lines in its file.
    pub range: (u32, u32),
    /// The tree's source files, as relative paths: a frame in another of
    /// them is in another file, whatever its name (`in_file`).
    pub files: &'a [String],
}

/// How many calls below the candidate's frame a fault may lie and still
/// be placed at the candidate: in a function it called, or in one that
/// function called.
pub const BELOW_CALLS: usize = 2;

/// Where a report's innermost frame in the project is, against a
/// candidate's place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Innermost {
    /// No frame in the project.
    Nowhere,
    /// The reproducer's own code is innermost: the driver or the harness
    /// raised it.
    Driver(String),
    /// The candidate's function, by its name or by a line of its range.
    Candidate(String),
    /// A function at most `BELOW_CALLS` calls below the candidate on the
    /// same kept stack, with no harness frame between them (`at` is the
    /// candidate's frame).
    Below { frame: String, at: String },
    /// Any other function.
    Elsewhere(String),
}

impl Innermost {
    /// The report is at the candidate's place.
    pub fn at_candidate(&self) -> bool {
        matches!(self, Innermost::Candidate(_) | Innermost::Below { .. })
    }
    /// The innermost frame, whatever it is.
    pub fn frame(&self) -> Option<&str> {
        match self {
            Innermost::Nowhere => None,
            Innermost::Driver(f) | Innermost::Candidate(f) | Innermost::Elsewhere(f) => Some(f),
            Innermost::Below { frame, .. } => Some(frame),
        }
    }
}

/// The function a frame names, without the parameter list a C++ frame
/// carries.
pub fn frame_function(frame: &str) -> &str {
    let name = frame.split_whitespace().next().unwrap_or("");
    name.split('(').next().unwrap_or(name)
}

/// The file and the line a frame lies at: its last word.
fn frame_line(frame: &str) -> Option<(&str, u32)> {
    let loc = frame.split_whitespace().skip(1).last()?;
    let (file, line) = loc.rsplit_once(':')?;
    Some((file, line.parse().ok()?))
}

/// Whether two frames lie at one line of one file, however each spelled the path.
fn same_line(a: &str, b: &str) -> bool {
    match (frame_line(a), frame_line(b)) {
        (Some((fa, la)), Some((fb, lb))) => la == lb && same_file(fa, fb),
        _ => false,
    }
}

/// Whether two paths name one file: the same path, or one the end of the
/// other at a directory boundary.
pub fn same_file(a: &str, b: &str) -> bool {
    a == b || a.strip_suffix(b).is_some_and(|r| r.ends_with('/')) || b.strip_suffix(a).is_some_and(|r| r.ends_with('/'))
}

/// Whether a frame is the candidate's: it lies in the candidate's file
/// (`in_file`) and names the candidate's function, or lies at a line of
/// its range: a static function a symbolizer folds into its caller keeps
/// its own lines. A function of the same name in another file (a static
/// each file defines) is not the candidate.
fn is_spot(frame: &str, spot: &Spot) -> bool {
    in_file(frame, spot.file, spot.files) && (frame_function(frame) == spot.function || frame_line(frame).is_some_and(|(_, line)| (spot.range.0..=spot.range.1).contains(&line)))
}

/// Whether the candidate's function was running when the report was made:
/// a frame of its kept stack is the candidate's, by name or by a line of
/// its range.
pub fn ran_in(sig: &CrashSignature, spot: &Spot) -> bool {
    sig.frames.iter().any(|f| !is_driver_frame(f) && is_spot(f, spot))
}

/// Whether a stack passes through a function: one of its frames that is
/// not the driver's lies in the function's file (`in_file`) and names the
/// function or, for a static the compiler inlined into its caller, lies
/// at one of its lines. UBSan's own `? file:line` frame counts by its
/// line. At any depth.
pub fn on_stack(frames: &[String], spot: &Spot) -> bool {
    frames.iter().any(|f| !is_driver_frame(f) && is_spot(f, spot))
}

/// The innermost frame of a stack in the project: the first that is not
/// the driver's, with UBSan's own `? file:line` left out where the stack's
/// next frame lies at that line (it is that frame, named).
pub fn innermost_project(frames: &[String]) -> Option<&str> {
    let project: Vec<&String> = frames.iter().filter(|f| !is_driver_frame(f)).collect();
    match project.as_slice() {
        [first, second, ..] if frame_function(first) == "?" && same_line(first, second) => Some(second),
        [first, ..] => Some(first),
        [] => None,
    }
}

/// Where the innermost frame of a report in the project lies, against a
/// candidate: the candidate's own function (by name, or by a line of its
/// range in its file), a function at most `BELOW_CALLS` calls below the
/// candidate's nearest frame on the same kept stack, or elsewhere. The
/// depth is the run's own: a call through a pointer counts as any call
/// does, and a function the candidate reaches deeper does not, by whatever
/// name, since below a function on every path (an entry, a dispatcher, a
/// recursive descent) lies everything a search can run into. A harness
/// frame between the two means the harness's own code made the call. A
/// driver frame innermost means the reproducer raised the report. UBSan's
/// `? file:line` frame is the report's own place: the stack's frame at
/// that line names its function, and without one it is decided by its
/// line alone. An ancestor on the path does not count, nor a function the
/// candidate's text names on its own, nor the file alone.
pub fn at_candidate(sig: &CrashSignature, spot: &Spot) -> Innermost {
    let Some(first) = sig.frames.first() else { return Innermost::Nowhere };
    if is_driver_frame(first) {
        return Innermost::Driver(first.clone());
    }
    let mut project: Vec<usize> = (0..sig.frames.len()).filter(|&k| !is_driver_frame(&sig.frames[k])).collect();
    // UBSan's line names its file as the compiler was given it
    // (`../../src/a.c`), the stack's frames as the tree does.
    if project.len() > 1 && frame_function(&sig.frames[project[0]]) == "?" && same_line(&sig.frames[project[0]], &sig.frames[project[1]]) {
        project.remove(0);
    }
    let i = project[0];
    let inner = &sig.frames[i];
    if is_spot(inner, spot) {
        return Innermost::Candidate(inner.clone());
    }
    if frame_function(inner) == "?" {
        return Innermost::Elsewhere(inner.clone());
    }
    for k in i + 1..sig.frames.len().min(i + 1 + BELOW_CALLS) {
        let f = &sig.frames[k];
        if is_driver_frame(f) {
            break;
        }
        if is_spot(f, spot) {
            return Innermost::Below { frame: inner.clone(), at: f.clone() };
        }
    }
    Innermost::Elsewhere(inner.clone())
}

/// Where the stack that released a block lies against a candidate, read
/// as `at_candidate` reads a report's own stack: a use after release
/// faults wherever the stale pointer is next used, and the defect of a
/// release made too early is where the release was made.
pub fn released_at(obs: &Observed, spot: &Spot) -> Innermost {
    at_candidate(&CrashSignature { frames: obs.released.clone(), ..Default::default() }, spot)
}

/// The call of the harness's that a stack ran under: the nearest harness
/// frame above the stack's innermost frame in the project, and the
/// function of the frame right below it, the one the harness called.
/// None where the kept stack shows no harness frame above it.
pub fn harness_call(frames: &[String]) -> Option<(&str, &str)> {
    let first = frames.iter().position(|f| !is_driver_frame(f))?;
    let k = (first + 1..frames.len()).find(|&k| is_driver_frame(&frames[k]))?;
    Some((frames[k].as_str(), frame_function(&frames[k - 1])))
}

fn strip_workdir(loc: &str) -> String {
    for prefix in ["/work/", "/src/", "./"] {
        if let Some(rest) = loc.strip_prefix(prefix) {
            return rest.to_string();
        }
    }
    loc.to_string()
}

/// The report block around `headline`, capped.
fn excerpt(text: &str, headline: &str) -> String {
    excerpt_at(text, text.find(headline).unwrap_or(0))
}

/// Where line `index` of `text` begins, past its indentation, as a byte
/// offset; lines are counted as `str::lines` counts them.
fn line_offset(text: &str, index: usize) -> usize {
    let start: usize = text.split_inclusive('\n').take(index).map(str::len).sum();
    let line = text[start..].split('\n').next().unwrap_or("");
    start + (line.len() - line.trim_start().len())
}

/// The report block that begins at byte `start`, capped.
fn excerpt_at(text: &str, start: usize) -> String {
    let start = char_floor(text, start);
    let slice = &text[start..];
    let end = slice.find("\nSUMMARY:").map(|i| (i + 200).min(slice.len())).unwrap_or(slice.len().min(6000));
    let mut s = slice[..char_floor(slice, end)].to_string();
    if s.len() > 6000 {
        s.truncate(char_floor(&s, 6000));
        s.push_str("\n…");
    }
    s
}

/// The largest index at most `i` that begins a character of `s`.
fn char_floor(s: &str, i: usize) -> usize {
    let mut i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// A sanitizer report as a reader needs it: what happened, and the
/// stacks by function and source line. The addresses, the program
/// counters, the module offsets and build ids, the process id on every
/// line and the sanitizer runtime's own frames are different on every
/// run and say nothing about the defect; left in, they push the
/// allocation and release stacks out of what a prompt has room for.
/// The stored report is kept as the sanitizer printed it; this is for
/// showing it to a model.
pub fn digest(report: &str) -> String {
    let hex = |w: &str| w.strip_prefix("0x").map(|d| d.len() >= 4 && d.chars().all(|c| c.is_ascii_hexdigit())).unwrap_or(false);
    let mut out: Vec<String> = Vec::new();
    for raw in report.lines() {
        let mut l = raw.trim_end();
        // `==1234==ERROR: …`
        if let Some(rest) = l.strip_prefix("==") {
            if let Some((pid, rest)) = rest.split_once("==") {
                if !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()) {
                    l = rest;
                }
            }
        }
        let t = l.trim_start();
        if is_frame_line(t) {
            let indent = &l[..l.len() - t.len()];
            let (number, rest) = t.split_once(' ').unwrap_or((t, ""));
            let rest = rest.trim();
            let rest = match rest.split_once(" in ") {
                Some((addr, r)) if hex(addr.trim()) => r,
                _ => rest,
            };
            // `func loc (module+0x…) (BuildId: …)`, or `func (module+0x…)` when unsymbolised.
            let body = rest.split(" (").next().unwrap_or(rest).trim();
            if body.contains("sanitizer_common") || body.contains("asan_interceptors") || body.contains("/libsanitizer/") || body.is_empty() || body == "<null>" {
                continue;
            }
            let mut words = body.splitn(2, ' ');
            let (func, loc) = (words.next().unwrap_or(""), words.next().unwrap_or("").trim());
            out.push(if loc.is_empty() { format!("{indent}{number} {func}") } else { format!("{indent}{number} {func} {}", strip_workdir(loc)) });
            continue;
        }
        // `… on address 0x… at pc 0x… bp 0x… sp 0x…`, `0x… is located …`,
        // `… region [0x…,0x…)`: the relation stays, the numbers go.
        let l = l.split(" at pc 0x").next().unwrap_or(l);
        let mut words: Vec<&str> = Vec::new();
        for w in l.split(' ') {
            let bare = w.trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | ',' | ':'));
            if hex(bare) || (bare.contains(",0x") && bare.split(',').all(hex)) {
                continue;
            }
            words.push(w);
        }
        let l = words.join(" ").replace(" on address", "").replace(" of address", "");
        if l.trim().is_empty() && out.last().map(|p| p.trim().is_empty()).unwrap_or(true) {
            continue;
        }
        out.push(l);
    }
    out.join("\n")
}

// ---- expected-signal matching ---------------------------------------------

/// Does the observed signal belong to the class the candidate predicted?
/// Coarse on purpose: ASan for a crash prediction is fine (stronger
/// evidence), a leak for a predicted overflow is not.
/// Does the observed signal belong to the class the candidate predicts?
/// AddressSanitizer and UBSan run in the same build and a prediction of
/// one is routinely reported by the other (an out-of-bounds index is
/// UBSan's before it is ASan's), so they are one class; whether the kind
/// is this defect's is the family check's call. A leak report counts only
/// for a resource-family candidate: for any other it is a side effect. A
/// concurrency candidate is reproduced in the ThreadSanitizer build,
/// where a memory-error prediction (a use-after-free behind a race) can
/// only ever surface as ThreadSanitizer's report; where it was raised is
/// the place check's call.
pub fn signal_class_matches(expected: ExpectedSignal, family: CweFamily, obs: &Observed) -> bool {
    let tool = obs.signature.as_ref().map(|s| s.tool.as_str()).unwrap_or("");
    let leak_predicted = tool == "lsan" && family == CweFamily::Resource;
    let race_reported = tool == "tsan" && family == CweFamily::Concurrency;
    match expected {
        ExpectedSignal::Asan | ExpectedSignal::Ubsan => matches!(tool, "asan" | "ubsan") || leak_predicted || race_reported,
        ExpectedSignal::Tsan => matches!(tool, "tsan"),
        ExpectedSignal::Msan => matches!(tool, "msan" | "asan"),
        ExpectedSignal::Assertion => obs.outcome == ReproOutcome::AssertionFailure,
        ExpectedSignal::Crash => matches!(obs.outcome, ReproOutcome::Crash | ReproOutcome::SanitizerError) && (tool != "lsan" || leak_predicted),
        ExpectedSignal::Hang => obs.outcome == ReproOutcome::HangTimeout,
        ExpectedSignal::Unknown => obs.outcome != ReproOutcome::NotReproduced,
    }
}

/// Does the observed kind fit the candidate's CWE family? A use-after-free
/// while hunting an overflow is a real bug, but not *this* one.
pub fn family_matches(family: CweFamily, obs: &Observed) -> bool {
    let Some(sig) = &obs.signature else { return false };
    let k = sig.kind.as_str();
    match family {
        CweFamily::Spatial => {
            k.contains("overflow") && !k.contains("integer") && !k.contains("shift") && !k.contains("negation") && !k.contains("pointer-overflow")
                || k.contains("underflow")
                || matches!(k, "SEGV" | "SIGBUS" | "index-out-of-bounds" | "object-size" | "negative-size-param" | "memcpy-param-overlap" | "strcpy-param-overlap" | "unknown-crash" | "container-overflow" | "use-after-poison")
        }
        CweFamily::Temporal => matches!(k, "heap-use-after-free" | "double-free" | "bad-free" | "stack-use-after-return" | "stack-use-after-scope" | "alloc-dealloc-mismatch" | "new-delete-type-mismatch" | "use-of-uninitialized-value" | "SEGV"),
        CweFamily::Pointer => matches!(k, "SEGV" | "SIGBUS" | "null-pointer" | "misaligned" | "invalid-value" | "unknown-crash" | "heap-use-after-free" | "stack-use-after-return" | "stack-use-after-scope" | "double-free" | "bad-free"),
        CweFamily::Integer => matches!(k, "signed-integer-overflow" | "unsigned-integer-overflow" | "shift" | "implicit-conversion" | "negation-overflow" | "allocation-size-too-big" | "calloc-overflow" | "requested-allocation-size" | "pointer-overflow" | "index-out-of-bounds" | "heap-buffer-overflow" | "object-size"),
        CweFamily::Concurrency => sig.tool == "tsan" || k == "hang" || k.contains("race") || k.contains("deadlock") || k.contains("lock"),
        CweFamily::Input => true,
        CweFamily::Resource => matches!(k, "leak" | "hang" | "SEGV" | "null-pointer" | "stack-overflow"),
        CweFamily::Arithmetic => matches!(k, "division-by-zero" | "SIGFPE" | "FPE" | "allocation-size-too-big" | "calloc-overflow" | "heap-buffer-overflow" | "object-size" | "signed-integer-overflow" | "unsigned-integer-overflow"),        // A decision that does not hold corrupts nothing: only a failed
        // check of the rule shows it. A memory error on the way is
        // another defect.
        CweFamily::Logic => obs.outcome == ReproOutcome::AssertionFailure,
    }
}

/// Whether a report of this tool and kind is one of the family's kinds,
/// as `family_matches` takes a run's: such a report is placed by any frame
/// of the candidate's file or path, and one the family leaves out only by
/// the candidate's own function.
pub fn family_takes(family: CweFamily, tool: &str, kind: &str) -> bool {
    let outcome = if tool == "assertion" { ReproOutcome::AssertionFailure } else { ReproOutcome::SanitizerError };
    family_matches(family, &Observed { outcome, signature: Some(CrashSignature { tool: tool.into(), kind: kind.into(), ..Default::default() }), ..Default::default() })
}

/// Directory of the agent's own files inside the work dir. Frames there
/// belong to the driver, never to the target: they prove nothing about the
/// predicted place, however the driver's functions are named.
pub const DRIVER_DIR: &str = ".ngnomes-repro";

/// Is this frame (`function file:line`) inside the reproducer's own files?
/// The place is the frame's last word, whatever words the function took.
pub fn is_driver_frame(frame: &str) -> bool {
    frame.split_whitespace().skip(1).last().is_some_and(|loc| loc.contains(DRIVER_DIR))
}

/// The two accesses of a data-race report: for each access stack, its
/// innermost frames in the project (the access and its caller), driver
/// and sanitizer-runtime frames left out. Where the threads were created
/// and where the memory was allocated say nothing about the race's place.
pub fn race_accesses(report: &str) -> Vec<Vec<String>> {
    access_stacks(report).into_iter().map(|s| s.into_iter().take(2).collect()).collect()
}

/// The access stacks of a run's ThreadSanitizer report: those the parse
/// read whole from the report's own lines (`Observed::accesses`), else
/// those of the report it kept.
pub fn accesses_of(obs: &Observed) -> Vec<Vec<String>> {
    if obs.accesses.is_empty() {
        access_stacks(&obs.report)
    } else {
        obs.accesses.clone()
    }
}

/// The two access stacks of a ThreadSanitizer report (the access and the
/// previous one), read whole, driver and sanitizer-runtime frames left
/// out. Of a use after free, the use and the free.
pub fn access_stacks(report: &str) -> Vec<Vec<String>> {
    let mut stacks: Vec<Vec<String>> = Vec::new();
    let mut current: Option<Vec<String>> = None;
    for raw in report.lines() {
        let l = raw.trim();
        if is_frame_line(l) {
            if let Some(stack) = current.as_mut() {
                // No tree markers here: a frame with a source line
                // that is not the system's or the driver's is the project's.
                let located = |f: &String| f.split_whitespace().nth(1).map(|loc| loc.contains(':') && !loc.starts_with('<') && !loc.starts_with("/usr/")).unwrap_or(false);
                if let Some(f) = frame(l, &[]).filter(|f| !is_driver_frame(f) && located(f)) {
                    stack.push(f);
                }
            }
            continue;
        }
        if let Some(done) = current.take() {
            stacks.push(done);
            if stacks.len() == 2 {
                break;
            }
        }
        let access = ["Read of size", "Write of size", "Atomic read of size", "Atomic write of size", "Previous read of size", "Previous write of size", "Previous atomic read of size", "Previous atomic write of size"];
        if access.iter().any(|a| l.starts_with(a)) {
            current = Some(Vec::new());
        }
    }
    if let Some(done) = current {
        if stacks.len() < 2 {
            stacks.push(done);
        }
    }
    stacks
}

/// One record of a leak report: the stack a leaked block was allocated
/// from, innermost frame first, as `function file:line`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakRecord {
    /// LeakSanitizer's own distinction. A *direct* leak is a block
    /// nothing points at any more; an *indirect* one is still pointed at,
    /// but only by another leaked block, and is freed with its owner.
    pub direct: bool,
    pub frames: Vec<String>,
}

/// A stream's leak records, and whether the sandbox cut the report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Leaks {
    pub records: Vec<LeakRecord>,
    /// The stream was longer than a run keeps and the report's first
    /// lines went with its start: the records that were there may be the
    /// ones that matter.
    pub cut: bool,
}

impl Leaks {
    /// The records of one stream. A stream the sandbox cut is cut for the
    /// report only when the report's first line went with what was
    /// dropped: a report that begins after the cut is whole.
    pub fn of(text: &str) -> Leaks {
        let cut = text.lines().position(cut_marker).is_some_and(|at| !text.lines().skip(at + 1).any(|l| l.contains(LEAK_HEADLINE)));
        Leaks { records: leak_records(text), cut }
    }
}

/// The records of a LeakSanitizer report. Frames the report could not
/// give a source line for (the allocator in the runtime, a library
/// without symbols) are left out; the driver's are kept, since a driver
/// that installs its own allocator is the innermost frame of every
/// block the target allocates.
pub fn leak_records(report: &str) -> Vec<LeakRecord> {
    let mut records: Vec<LeakRecord> = Vec::new();
    let mut open = false;
    for raw in report.lines() {
        let l = raw.trim();
        if l.starts_with("Direct leak of") || l.starts_with("Indirect leak of") {
            records.push(LeakRecord { direct: l.starts_with("Direct"), frames: Vec::new() });
            open = true;
        } else if open && is_frame_line(l) {
            if let (Some(f), Some(r)) = (frame(l, &[]), records.last_mut()) {
                r.frames.push(f);
            }
        } else if l.is_empty() || l.starts_with("SUMMARY:") {
            open = false;
        }
    }
    records
}

/// Whether a leak seen on a changed tree is the change's to answer for,
/// `changed` saying of a frame (`function file:line`) whether it is that
/// code. Where a block was allocated is not who lost it: a driver that
/// never releases the handle it was given leaks every block the target
/// hung on that handle, and those are indirect; the handle itself was
/// allocated on the driver's own call. So a block nothing points at any
/// more (a direct leak) is the change's when it was allocated while the
/// changed code was running. When every leaked block is still pointed at
/// by another (a cycle: a parent and its child, a list), none is direct,
/// and the leak is the change's only when every block was allocated
/// under it; a driver's handle that holds such blocks shares no frame
/// with the change. `None` when no record can be read, or the stream was
/// cut: that settles nothing.
pub fn leak_through(leaks: &Leaks, changed: &dyn Fn(&str) -> bool) -> Option<bool> {
    let read: Vec<&LeakRecord> = leaks.records.iter().filter(|r| !r.frames.is_empty()).collect();
    if read.is_empty() || leaks.cut {
        return None;
    }
    let through = |r: &&LeakRecord| r.frames.iter().any(|f| !is_driver_frame(f) && changed(f));
    Some(if read.iter().any(|r| r.direct) { read.iter().filter(|r| r.direct).any(through) } else { read.iter().all(through) })
}

/// The function, file and line of a frame as signatures hold it
/// (`inflate lib/inflate.c:1234`).
pub fn frame_place(frame: &str) -> Option<(&str, &str, u32)> {
    let mut parts = frame.split_whitespace();
    let (name, loc) = (parts.next()?, parts.next()?);
    let mut fields = loc.split(':');
    let (file, line) = (fields.next()?, fields.next()?.parse().ok()?);
    Some((name, file, line))
}

/// Where a leak report's first block was allocated: the innermost frame
/// that is not the driver's, of the first direct leak if there is one.
pub fn leak_site(leaks: &Leaks) -> Option<String> {
    let records = &leaks.records;
    let first = records.iter().find(|r| r.direct).or(records.first())?;
    first.frames.iter().find(|f| !is_driver_frame(f)).map(|f| f.split_whitespace().next().unwrap_or("?").to_string())
}

fn names(frame: &str, functions: &[String]) -> bool {
    let name = frame.split_whitespace().next().unwrap_or("");
    functions.iter().any(|g| g == name)
}

/// Whether a frame lies in `file`, a file of the tree, by path: a file of
/// the same name in another directory is another file. A frame whose path
/// names one of the tree's files (`files`, and `file` itself), as frames
/// are named (`tree_path`), lies in the longest of them that it names;
/// one whose path names none of them (a build that names a file only by
/// its name, a `#line` directive) lies in `file` where either path ends
/// the other at a directory boundary (`same_file`).
pub fn in_file(frame: &str, file: &str, files: &[String]) -> bool {
    frame_path(frame).is_some_and(|path| is_file(path, file, files))
}

/// Whether a path, as a build or a tool spelled it, is `file` of the tree
/// (`in_file`): the longest of the tree's files (`files`, and `file`
/// itself) that it names, or, where it names none, the file it ends or
/// that ends it at a directory boundary. A coverage listing names files
/// the way frames do.
pub fn is_file<S: AsRef<str>>(path: &str, file: &str, files: &[S]) -> bool {
    match files.iter().map(AsRef::as_ref).chain(std::iter::once(file)).filter(|f| names_path(path, f)).max_by_key(|f| f.len()) {
        Some(named) => named == file,
        None => same_file(path, file),
    }
}

/// Is one of a race's accesses in the predicted place: a frame of
/// `accesses` that names one of `functions` or lies in `file`?
pub fn access_in(accesses: &[Vec<String>], functions: &[String], file: &str, files: &[String]) -> bool {
    accesses.iter().flatten().any(|f| names(f, functions) || in_file(f, file, files))
}

/// True when some *target* frame names one of `functions` (the candidate's
/// function, the functions on its path/callees, and the functions its
/// description names). Driver frames are ignored.
pub fn frame_in(sig: &CrashSignature, functions: &[String]) -> bool {
    sig.frames.iter().filter(|f| !is_driver_frame(f)).any(|f| names(f, functions))
}

/// True when some target frame is in `file` (`in_file`).
pub fn frame_in_file(sig: &CrashSignature, file: &str, files: &[String]) -> bool {
    sig.frames.iter().filter(|f| !is_driver_frame(f)).any(|f| in_file(f, file, files))
}

/// True when the innermost frame a report has in the scanned tree (the
/// first that is not the driver's) is in the function `function` of
/// `file`, whose lines are `range`: a frame of that file named so, or,
/// for a static the compiler inlined into its caller and a symbolizer
/// named by the caller, at one of the function's lines. A frame further
/// out, another function of the file, or one on the path is not the
/// function raising the report.
pub fn innermost_in(sig: &CrashSignature, function: &str, file: &str, range: (u32, u32), files: &[String]) -> bool {
    let Some(f) = sig.frames.iter().find(|f| !is_driver_frame(f)) else { return false };
    if !in_file(f, file, files) {
        return false;
    }
    let name = f.split_whitespace().next().unwrap_or("");
    name == function || frame_place(f).is_some_and(|(_, _, line)| range.0 <= line && line <= range.1)
}

/// The signal was raised by the reproducer itself (an `assert()` in the
/// driver): only its innermost frame is in the driver and no target frame
/// precedes it.
pub fn driver_raised(sig: &CrashSignature) -> bool {
    match sig.frames.first() {
        Some(f) => is_driver_frame(f),
        None => false,
    }
}

/// The CWE family a signature most plausibly belongs to (for promoting
/// unexpected signals into candidates).
pub fn family_for(sig: &CrashSignature) -> CweFamily {
    let k = sig.kind.as_str();
    if sig.tool == "tsan" {
        CweFamily::Concurrency
    } else if k == "leak" {
        CweFamily::Resource
    } else if matches!(k, "heap-use-after-free" | "double-free" | "bad-free" | "stack-use-after-return" | "stack-use-after-scope" | "use-of-uninitialized-value") {
        CweFamily::Temporal
    } else if matches!(k, "signed-integer-overflow" | "unsigned-integer-overflow" | "shift" | "implicit-conversion" | "negation-overflow" | "pointer-overflow") {
        CweFamily::Integer
    } else if matches!(k, "division-by-zero" | "SIGFPE" | "FPE") {
        CweFamily::Arithmetic
    } else if matches!(k, "null-pointer" | "misaligned") {
        CweFamily::Pointer
    } else {
        CweFamily::Spatial
    }
}

/// The expected signal a promoted candidate should carry.
pub fn signal_for(sig: &CrashSignature, outcome: &ReproOutcome) -> ExpectedSignal {
    match (sig.tool.as_str(), outcome) {
        ("asan" | "lsan", _) => ExpectedSignal::Asan,
        ("ubsan", _) => ExpectedSignal::Ubsan,
        ("tsan", _) => ExpectedSignal::Tsan,
        ("msan", _) => ExpectedSignal::Msan,
        (_, ReproOutcome::AssertionFailure) => ExpectedSignal::Assertion,
        (_, ReproOutcome::HangTimeout) => ExpectedSignal::Hang,
        _ => ExpectedSignal::Crash,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(code: Option<i32>, stderr: &str, timed_out: bool) -> CommandOutput {
        CommandOutput { command: "./repro".into(), exit_code: code, timed_out, refused: false, stdout: String::new(), stderr: stderr.into(), duration_ms: 5 }
    }

    const ASAN: &str = "=================================================================\n\
==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000015 at pc 0x55 bp 0x7f sp 0x7f\n\
WRITE of size 1 at 0x602000000015 thread T0\n\
    #0 0x55e4c in inflate /work/inflate.c:1234:9\n\
    #1 0x55e5a in main /work/.ngnomes-repro/repro.c:20:5\n\
    #2 0x7f1 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d90)\n\
\n\
0x602000000015 is located 0 bytes to the right of 5-byte region\n\
allocated by thread T0 here:\n\
    #0 0x1 in malloc /src/libsanitizer/asan/asan_malloc_linux.cpp:69\n\
    #1 0x2 in inflateInit2_ /work/inflate.c:200\n\
SUMMARY: AddressSanitizer: heap-buffer-overflow /work/inflate.c:1234:9 in inflate\n";

    /// Every report a verdict may predict is one a run is read as: the
    /// words of each, as its tool prints them, come back as its kind.
    #[test]
    fn every_report_a_claim_may_predict_is_one_a_run_is_read_as() {
        for k in ngnomes_core::domain::REPORT_KINDS {
            let text = match k.tool {
                "asan" => format!("==1==ERROR: AddressSanitizer: {} 0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n    #0 0x1 in f /work/a.c:3:5\n\nSUMMARY: AddressSanitizer: {} /work/a.c:3:5 in f\n", k.says, k.kind),
                "ubsan" => format!("/work/a.c:3:5: runtime error: {}\n    #0 0x1 in f /work/a.c:3:5\n\n", k.says),
                "tsan" => format!("WARNING: ThreadSanitizer: {} (pid=1)\n  Write of size 4 at 0x1 by thread T1:\n    #0 f /work/a.c:3 (a+0x1)\n\nSUMMARY: ThreadSanitizer: {} /work/a.c:3 in f\n", k.says, k.says),
                "lsan" => format!("==1==ERROR: LeakSanitizer: {}\n\nDirect leak of 8 byte(s) in 1 object(s) allocated from:\n    #0 0x1 in malloc\n    #1 0x2 in f /work/a.c:3:5\n\nSUMMARY: AddressSanitizer: 8 byte(s) leaked in 1 allocation(s).\n", k.says),
                "assertion" => format!("repro: /work/a.c:3: f: {}: `n > 0'.\n", k.says),
                other => panic!("{other}: a report no run is read as"),
            };
            let o = parse(&out(Some(1), &text, false), &["/work", "a.c"]);
            let sig = o.signature.unwrap_or_else(|| panic!("{}: nothing read from {text}", k.name()));
            assert!(k.is(&sig), "{} is read as {} {}", k.name(), sig.tool, sig.kind);
        }
    }

    /// A fault in a ThreadSanitizer build is reported by that runtime
    /// as a deadly signal: a crash with its stack, and no race.
    #[test]
    fn a_deadly_signal_under_threadsanitizer_is_a_crash_not_a_race() {
        let report = "ThreadSanitizer:DEADLYSIGNAL\n==7==ERROR: ThreadSanitizer: SEGV on unknown address 0x000000000008 (pc 0x55 bp 0x7f sp 0x7f T7)\n==7==The signal is caused by a READ memory access.\n    #0 0x55 in node_name /work/src/tree.c:41:12\n    #1 0x56 in main /work/.ngnomes-repro/repro.c:9:3\n\nSUMMARY: ThreadSanitizer: SEGV /work/src/tree.c:41:12 in node_name\n";
        let o = parse(&out(Some(66), report, false), &["/work/", "src/tree.c"]);
        let sig = o.signature.unwrap();
        assert_eq!((o.outcome, sig.tool.as_str(), sig.kind.as_str()), (ReproOutcome::Crash, "signal", "SEGV"));
        assert_eq!(sig.frames.first().map(String::as_str), Some("node_name src/tree.c:41"), "{:?}", sig.frames);
    }

    #[test]
    fn asan_report_is_parsed_with_in_tree_frames_only() {
        let o = parse(&out(Some(1), ASAN, false), &["/work/"]);
        assert_eq!(o.outcome, ReproOutcome::SanitizerError);
        let sig = o.signature.clone().unwrap();
        assert_eq!(sig.tool, "asan");
        assert_eq!(sig.kind, "heap-buffer-overflow");
        assert_eq!(sig.frames, vec!["inflate inflate.c:1234", "main .ngnomes-repro/repro.c:20"]);
        assert!(sig.headline.contains("heap-buffer-overflow"));
        assert!(o.report.contains("SUMMARY"));
        assert!(frame_in(&sig, &["inflate".to_string()]));
        assert!(!frame_in(&sig, &["inflateInit2_".to_string()]), "allocation history is not the fault frame");
        assert!(frame_in_file(&sig, "src/inflate.c", &[]));
        assert!(signal_class_matches(ExpectedSignal::Asan, CweFamily::Spatial, &o));
        assert!(signal_class_matches(ExpectedSignal::Crash, CweFamily::Spatial, &o));
        assert!(signal_class_matches(ExpectedSignal::Ubsan, CweFamily::Spatial, &o), "one build, one class");
        assert!(!signal_class_matches(ExpectedSignal::Tsan, CweFamily::Spatial, &o));
        // A use-after-free behind a race is hunted in the thread build,
        // where only ThreadSanitizer can report it.
        let race = Observed { outcome: ReproOutcome::SanitizerError, signature: Some(CrashSignature { tool: "tsan".into(), kind: "data-race".into(), ..Default::default() }), report: String::new(), ..Default::default() };
        assert!(signal_class_matches(ExpectedSignal::Asan, CweFamily::Concurrency, &race));
        assert!(!signal_class_matches(ExpectedSignal::Asan, CweFamily::Temporal, &race));
        assert!(family_matches(CweFamily::Spatial, &o));
        assert!(!family_matches(CweFamily::Temporal, &o));
        assert_eq!(sig.key(), "asan|heap-buffer-overflow|inflate inflate.c:1234|main .ngnomes-repro/repro.c:20");
    }

    #[test]
    fn ubsan_runtime_error_carries_its_location() {
        let text = "/work/src/foo.c:42:13: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n    #0 0x1 in add /work/src/foo.c:42:13\n";
        let o = parse(&out(Some(1), text, false), &["/work/"]);
        assert_eq!(o.outcome, ReproOutcome::SanitizerError);
        let sig = o.signature.clone().unwrap();
        assert_eq!(sig.tool, "ubsan");
        assert_eq!(sig.kind, "signed-integer-overflow");
        assert_eq!(sig.frames[0], "? src/foo.c:42");
        assert_eq!(sig.frames[1], "add src/foo.c:42");
        assert!(family_matches(CweFamily::Integer, &o));
        assert_eq!(family_for(&sig), CweFamily::Integer);
    }

    /// The build lets a run go on after a misaligned access and nothing
    /// else: the report that ended the run is the run's, and the
    /// misaligned accesses before it are kept beside it. A run that only
    /// went past misaligned accesses showed the first of them.
    #[test]
    fn a_misaligned_access_the_run_went_past_is_kept_beside_what_ended_it() {
        let misaligned = "/work/src/wire.c:30:9: runtime error: member access within misaligned address 0x602000000011 for type 'struct hdr', which requires 4 byte alignment\n    #0 0x1 in read_hdr /work/src/wire.c:30:9\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:5\n";
        let overflow = "==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nWRITE of size 4 at 0x6020 thread T0\n    #0 0x1 in copy_body /work/src/wire.c:52:5\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:6\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/wire.c:52:5 in copy_body\n";
        let o = parse(&out(Some(1), &format!("{misaligned}{misaligned}{overflow}"), false), &["/work/"]);
        assert_eq!(o.signature.as_ref().map(|s| s.kind.as_str()), Some("heap-buffer-overflow"));
        assert!(o.report.starts_with("==7==ERROR: AddressSanitizer"), "{}", o.report);
        assert_eq!(o.recovered.len(), 2);
        assert!(recoverable(&o.recovered[0]) && o.recovered[0].frames[0] == "? src/wire.c:30");
        // Each access the run went past keeps its own report, up to the next one's first line.
        assert_eq!(o.recovered_reports.len(), 2);
        assert_eq!(o.recovered_reports[1], misaligned.trim_end(), "{:?}", o.recovered_reports);
        assert!(!o.recovered_reports.iter().any(|r| r.contains("AddressSanitizer")));
        // With clang's closing line, the report ends there.
        let closed = format!("{misaligned}\nSUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /work/src/wire.c:30:9\nprogram output\n{overflow}");
        assert!(parse(&out(Some(1), &closed, false), &["/work/"]).recovered_reports[0].ends_with("undefined-behavior /work/src/wire.c:30:9"));
        assert!(family_matches(CweFamily::Spatial, &o));
        // Nothing else ended it: the misaligned access is what it showed.
        let only = parse(&out(Some(0), misaligned, false), &["/work/"]);
        assert_eq!((only.outcome.clone(), only.signature.as_ref().map(|s| s.kind.as_str()), only.recovered.len()), (ReproOutcome::SanitizerError, Some("misaligned"), 0));
        assert!(family_matches(CweFamily::Pointer, &only));
        // An assertion that ended the run after it is the run's.
        let asserted = parse(&out(Some(134), &format!("{misaligned}repro: src/wire.c:60: check: Assertion `n < 8' failed.\n"), false), &["/work/"]);
        assert_eq!((asserted.outcome.clone(), asserted.recovered.len()), (ReproOutcome::AssertionFailure, 1));
        // Any other check still ends the run where it fires.
        let overflowed = parse(&out(Some(1), "/work/src/a.c:3:5: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n", false), &["/work/"]);
        assert!(overflowed.recovered.is_empty() && !recoverable(overflowed.signature.as_ref().unwrap()));
        // gcc's object-size check reads an access past the end of an object.
        let past = parse(&out(Some(1), "/work/src/a.c:12:17: runtime error: store to address 0x7c04879e00c0 with insufficient space for an object of type 'char'\n", false), &["/work/"]);
        assert_eq!(past.signature.as_ref().map(|s| s.kind.as_str()), Some("object-size"));
        assert!(family_matches(CweFamily::Spatial, &past));
    }

    #[test]
    fn assertions_signals_timeouts_and_nothing() {
        let a = parse(&out(Some(134), "repro: src/x.c:7: parse: Assertion `n > 0' failed.\n", false), &[]);
        assert_eq!(a.outcome, ReproOutcome::AssertionFailure);
        assert_eq!(a.signature.unwrap().frames, vec!["parse src/x.c:7"]);
        let m = parse(&out(Some(134), "Assertion failed: n > 0 (src/x.c: parse: 7)\n", false), &[]);
        assert_eq!(m.signature.unwrap().frames, vec!["parse src/x.c:7"]);
        let s = parse(&out(Some(139), "", false), &[]);
        assert_eq!(s.outcome, ReproOutcome::Crash);
        assert_eq!(s.signature.as_ref().unwrap().kind, "SEGV");
        assert!(signal_class_matches(ExpectedSignal::Crash, CweFamily::Pointer, &s));
        assert!(!signal_class_matches(ExpectedSignal::Asan, CweFamily::Pointer, &s));
        let t = parse(&out(Some(124), "", true), &[]);
        assert_eq!(t.outcome, ReproOutcome::HangTimeout);
        assert!(signal_class_matches(ExpectedSignal::Hang, CweFamily::Resource, &t));
        let n = parse(&out(Some(0), "all good\n", false), &[]);
        assert_eq!(n.outcome, ReproOutcome::NotReproduced);
        assert!(n.signature.is_none());
        assert!(!signal_class_matches(ExpectedSignal::Unknown, CweFamily::Input, &n));
        let leak = parse(&out(Some(23), "==1==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 8 byte(s) in 1 object(s) allocated from:\n    #0 0x1 in malloc x\n    #1 0x2 in mk /work/a.c:3\n", false), &["/work/"]);
        assert_eq!(leak.signature.as_ref().unwrap().kind, "leak");
        assert!(!signal_class_matches(ExpectedSignal::Crash, CweFamily::Temporal, &leak), "a leak is not a crash");
        assert!(signal_class_matches(ExpectedSignal::Asan, CweFamily::Resource, &leak), "a predicted leak is reported by LeakSanitizer");
        assert!(family_matches(CweFamily::Resource, &leak));
    }

    /// An execution that no report ended did not end on its own when its
    /// own bound ended it (`timeout`'s 124 before the harness's limit), a
    /// signal no report names killed it, or it left no exit status: what it
    /// would have shown is not known. One the harness's limit ended is a
    /// timeout, one a fault or a report ended showed that, and one that
    /// exited showed its silence.
    #[test]
    fn an_execution_that_did_not_end_on_its_own_is_told_apart() {
        let why = |code: Option<i32>, stderr: &str, timed_out: bool| {
            let o = out(code, stderr, timed_out);
            unfinished(&o, &parse(&o, &["/work/"]))
        };
        for (code, says) in [(Some(124), "timeout"), (Some(137), "SIGKILL"), (Some(141), "SIGPIPE"), (Some(142), "SIGALRM"), (Some(143), "SIGTERM"), (Some(152), "SIGXCPU"), (None, "no exit status")] {
            let w = why(code, "", false);
            assert!(w.as_deref().is_some_and(|w| w.contains(says)), "{code:?}: {w:?}");
        }
        assert_eq!(why(None, "", true), None, "the harness's own limit is a timeout");
        assert_eq!(parse(&out(None, "", true), &[]).outcome, ReproOutcome::HangTimeout);
        // No exit status is no crash, whatever words its output holds:
        // nothing says what ended the process.
        for stderr in ["", "Segmentation fault (core dumped)\n"] {
            let o = parse(&out(None, stderr, false), &["/work/"]);
            assert!(o.outcome == ReproOutcome::NotReproduced && o.signature.is_none(), "{o:?}");
            assert!(why(None, stderr, false).is_some_and(|w| w.contains("no exit status")));
        }
        assert_eq!(why(None, ASAN, false), None, "a report ended it, status or none");
        for code in [0, 1, 2, 23, 66, 255] {
            assert_eq!(why(Some(code), "done\n", false), None, "exit {code} ended on its own");
        }
        for code in [134, 136, 139] {
            assert_eq!(why(Some(code), "", false), None, "exit {code} is a fault");
        }
        assert_eq!(why(Some(137), ASAN, false), None, "a report ended it");
        // A misaligned access the run went past did not end it.
        let past = "/work/src/a.c:4:9: runtime error: load of misaligned address 0x602000000011 for type 'int', which requires 4 byte alignment\n";
        assert!(why(Some(137), past, false).is_some_and(|w| w.contains("SIGKILL")));
    }

    #[test]
    fn driver_frames_never_count_and_abort_assertions_keep_their_trace() {
        let sig = CrashSignature { tool: "assertion".into(), kind: "assertion".into(), frames: vec!["apply_patch .ngnomes-repro/repro.c:15".into()], headline: String::new() };
        assert!(!frame_in(&sig, &["apply_patch".to_string()]), "a driver function named after a target function is still the driver");
        assert!(!frame_in_file(&sig, "repro.c", &[]));
        assert!(driver_raised(&sig));
        let text = "repro: .ngnomes-repro/repro.c:9: main: Assertion `it == NULL' failed.\n==1==ERROR: AddressSanitizer: ABRT on unknown address 0x0 (pc 0x1)\n    #0 0x1 in abort /lib/x.c:1\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:9\n    #2 0x3 in __libc_start_main (/lib/libc.so.6+0x2)\n";
        let o = parse(&out(Some(1), text, false), &["/work/", ".ngnomes-repro"]);
        assert_eq!(o.outcome, ReproOutcome::AssertionFailure);
        let s = o.signature.unwrap();
        assert_eq!(s.tool, "assertion");
        assert_eq!(s.frames, vec!["main .ngnomes-repro/repro.c:9"]);
        assert!(driver_raised(&s));
        let uaf = CrashSignature { tool: "asan".into(), kind: "heap-use-after-free".into(), frames: vec!["suffix_object cJSON.c:2001".into(), "main .ngnomes-repro/repro.c:8".into()], headline: String::new() };
        assert!(!driver_raised(&uaf));
        assert!(family_matches(CweFamily::Pointer, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(uaf), report: String::new(), ..Default::default() }), "dangling pointers are in the pointer family");
    }

    /// An assertion's message says what place its words give; the abort's
    /// own stack says who raised it. A message that names a file of the
    /// tree, raised where the reproducer's own code is the innermost frame,
    /// is the reproducer's, whatever function it names; the target's own
    /// assertion keeps its place, and one raised outside the tree keeps the
    /// message's.
    #[test]
    fn an_assertion_the_driver_raised_is_the_drivers_whatever_its_words_name() {
        let markers = ["/work", ".ngnomes-repro", "src/pkt.c"];
        let abort = |stack: &str| format!("assertfail: src/pkt.c:9: pkt_parse: Assertion `n <= 64' failed.\n==7==ERROR: AddressSanitizer: ABRT on unknown address 0x03e80000002a (pc 0x7f1 bp 0x7f sp 0x7f T0)\n    #0 0x7f1 in __pthread_kill_implementation (/usr/lib/libc.so.6+0x1)\n    #1 0x7f2 in raise (/usr/lib/libc.so.6+0x2)\n    #2 0x7f3 in abort (/usr/lib/libc.so.6+0x3)\n    #3 0x7f4 in __assert_fail (/usr/lib/libc.so.6+0x4)\n{stack}\nSUMMARY: AddressSanitizer: ABRT (/usr/lib/libc.so.6+0x1) in __pthread_kill_implementation\n");
        // A driver that called the C library's assertion routine itself, naming the target's place.
        let o = parse(&out(Some(1), &abort("    #4 0x55 in main /work/.ngnomes-repro/repro.c:5:3\n"), false), &markers);
        let s = o.signature.unwrap();
        assert_eq!((o.outcome, s.frames.clone()), (ReproOutcome::AssertionFailure, vec!["main .ngnomes-repro/repro.c:5".to_string()]));
        assert!(driver_raised(&s), "{s:?}");
        // The target's own assertion: its stack holds its place.
        let o = parse(&out(Some(1), &abort("    #4 0x55 in pkt_parse /work/src/pkt.c:9:5\n    #5 0x56 in main /work/.ngnomes-repro/repro.c:5:3\n"), false), &markers);
        let s = o.signature.unwrap();
        assert!(!driver_raised(&s) && s.frames.first().map(String::as_str) == Some("pkt_parse src/pkt.c:9"), "{s:?}");
        // One a library outside the tree raised keeps the message's place.
        let outside = abort("    #4 0x55 in main /work/.ngnomes-repro/repro.c:5:3\n").replace("src/pkt.c:9: pkt_parse", "/usr/include/lib/list.h:40: list_check");
        let s = parse(&out(Some(1), &outside, false), &markers).signature.unwrap();
        assert_eq!(s.frames.first().map(String::as_str), Some("list_check /usr/include/lib/list.h:40"), "{s:?}");
    }

    /// A use after free's report names the stack that released the block,
    /// apart from the use's own: kept with the run, the use's frames still
    /// alone in the signature. A report without the section, a report of
    /// another tool, and a later report's section give none.
    #[test]
    fn the_release_stack_of_a_use_after_free() {
        let markers = ["/work", ".ngnomes-repro", "src/rec.c"];
        let report = "=================================================================\n==71==ERROR: AddressSanitizer: heap-use-after-free on address 0x502000000018 at pc 0x55 bp 0x7f sp 0x7f\nREAD of size 4 at 0x502000000018 thread T0\n    #0 0x55 in rec_read /work/src/rec.c:60:12\n    #1 0x56 in rec_next /work/src/rec.c:30:5\n    #2 0x57 in main /work/.ngnomes-repro/ngnomes_replay.c:107:3\n\n0x502000000018 is located 8 bytes inside of 16-byte region [0x502000000010,0x502000000020)\nfreed by thread T0 here:\n    #0 0x7f1 in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52\n    #1 0x58 in rec_free /work/src/rec.c:80:3\n    #2 0x59 in rec_body /work/src/rec.c:16:7\n    #3 0x5a in LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1c9e04aa.c:6:3\n\npreviously allocated by thread T0 here:\n    #0 0x7f2 in malloc ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:69\n    #1 0x5b in rec_new /work/src/rec.c:70:9\n\nSUMMARY: AddressSanitizer: heap-use-after-free /work/src/rec.c:60:12 in rec_read\n";
        let o = parse(&out(Some(1), report, false), &markers);
        assert_eq!(o.signature.as_ref().unwrap().frames, vec!["rec_read src/rec.c:60", "rec_next src/rec.c:30", "main .ngnomes-repro/ngnomes_replay.c:107"]);
        assert_eq!(o.released, vec!["rec_free src/rec.c:80", "rec_body src/rec.c:16", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:6"]);
        let spot = Spot { function: "rec_body", file: "src/rec.c", range: (6, 18), files: &[] };
        assert_eq!(at_candidate(o.signature.as_ref().unwrap(), &spot), Innermost::Elsewhere("rec_read src/rec.c:60".into()));
        assert_eq!(released_at(&o, &spot), Innermost::Below { frame: "rec_free src/rec.c:80".into(), at: "rec_body src/rec.c:16".into() }, "released in what rec_body called");
        assert_eq!(released_at(&o, &Spot { function: "rec_parse", file: "src/rec.c", range: (20, 30), files: &[] }), Innermost::Elsewhere("rec_free src/rec.c:80".into()));
        // The harness's call each stack ran under: the release in rec_body, the use under code's main.
        assert_eq!(harness_call(&o.released), Some(("LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:6", "rec_body")));
        assert_eq!(harness_call(&o.signature.as_ref().unwrap().frames), Some(("main .ngnomes-repro/ngnomes_replay.c:107", "rec_next")));
        assert_eq!(harness_call(&o.released[..2]), None, "a stack cut before the harness");
        // A thread named in the section's line; the double free's first release.
        let named = report.replace("freed by thread T0 here:", "freed by thread T1 (worker) here:");
        assert_eq!(parse(&out(Some(1), &named, false), &markers).released.len(), 3);
        let double = report.replace("heap-use-after-free on address 0x502000000018 at pc 0x55 bp 0x7f sp 0x7f\nREAD of size 4 at 0x502000000018 thread T0", "attempting double-free on 0x502000000010 in thread T0:");
        let d = parse(&out(Some(1), &double, false), &markers);
        assert_eq!((d.signature.unwrap().kind.as_str(), d.released.len()), ("double-free", 3));
        // No section, another tool, or a section that belongs to a later report.
        assert!(parse(&out(Some(1), ASAN, false), &markers).released.is_empty());
        let ub = "src/rec.c:12:5: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n    #0 0x55 in rec_body /work/src/rec.c:12:5\n\nfreed by thread T0 here:\n    #1 0x58 in rec_free /work/src/rec.c:80:3\n";
        assert!(parse(&out(Some(1), ub, false), &markers).released.is_empty());
        let later = format!("{ASAN}\n{report}");
        assert!(parse(&out(Some(1), &later, false), &markers).released.is_empty(), "the first report's own section only");
    }

    #[test]
    fn tsan_and_uaf_kinds() {
        let t = parse(&out(Some(66), "WARNING: ThreadSanitizer: data race (pid=1)\n  Write of size 8 at 0x7b by thread T1:\n    #0 0x1 in writer /work/r.c:10:3\n", false), &["/work/"]);
        let sig = t.signature.unwrap();
        assert_eq!(sig.tool, "tsan");
        assert_eq!(sig.kind, "data-race");
        assert_eq!(sig.frames, vec!["writer r.c:10"]);
        assert_eq!(family_for(&sig), CweFamily::Concurrency);
        // The report as gcc's runtime prints it: no ` in `, a module and a
        // build id after the location, two access stacks, then the threads.
        let real = "WARNING: ThreadSanitizer: data race (pid=499)\n  Read of size 8 at 0x55 by thread T2:\n    #0 keylog_open lib/vtls/keylog.c:60 (libcurl-d.so.4+0x2870) (BuildId: 8c24)\n    #1 thrB .ngnomes-repro/repro.c:61 (repro+0x2af2) (BuildId: 8c24)\n\n  Previous write of size 8 at 0x55 by thread T1:\n    #0 keylog_close lib/vtls/keylog.c:90 (libcurl-d.so.4+0x2883) (BuildId: 8c24)\n    #1 thrA .ngnomes-repro/repro.c:45 (repro+0x2db7) (BuildId: 8c24)\n\n  Location is global 'keylog_file_fp' of size 8 at 0x55 (libcurl-d.so.4+0x84e0)\n\n  Thread T2 (tid=502, running) created by main thread at:\n    #0 pthread_create ../../../../src/libsanitizer/tsan/tsan_interceptors_posix.cpp:1022 (libtsan.so.2+0x5ac1a) (BuildId: 2a13)\n    #1 main .ngnomes-repro/repro.c:79 (repro+0x32fb) (BuildId: 8c24)\n\nSUMMARY: ThreadSanitizer: data race lib/vtls/keylog.c:60 in keylog_open\n";
        let sig = parse(&out(Some(66), real, false), &[]).signature.unwrap();
        assert_eq!(sig.frames, vec!["keylog_open lib/vtls/keylog.c:60", "thrB .ngnomes-repro/repro.c:61", "keylog_close lib/vtls/keylog.c:90", "thrA .ngnomes-repro/repro.c:45"]);
        // The two accesses place the race: the access and its caller in
        // each stack, without the driver's frames.
        assert_eq!(race_accesses(real), vec![vec!["keylog_open lib/vtls/keylog.c:60".to_string()], vec!["keylog_close lib/vtls/keylog.c:90".to_string()]]);
        let deep = "WARNING: ThreadSanitizer: data race (pid=820)\n  Read of size 4 at 0x72 by thread T2 (mutexes: write M0):\n    #0 url_match_connect_config /work/lib/url.c:608 (libcurl-d.so.4+0x15) (BuildId: f8)\n    #1 url_match_conn /work/lib/url.c:969 (libcurl-d.so.4+0x15)\n    #2 Curl_cpool_find /work/lib/conncache.c:821 (libcurl-d.so.4+0x7a) (BuildId: f8)\n    #3 worker .ngnomes-repro/repro.c:60 (repro+0x29) (BuildId: 1e)\n\n  Previous write of size 4 at 0x72 by thread T1:\n    #0 cf_dns_connect /work/lib/vdns/cf-dns.c:321 (libcurl-d.so.4+0x16) (BuildId: f8)\n    #1 Curl_conn_connect /work/lib/connect.c:321 (libcurl-d.so.4+0x7c) (BuildId: f8)\n    #2 worker .ngnomes-repro/repro.c:60 (repro+0x29) (BuildId: 1e)\n\n  Location is heap block of size 664 at 0x72 allocated by thread T1:\n    #0 calloc ../../../../src/libsanitizer/tsan/tsan_interceptors_posix.cpp:685 (libtsan.so.2+0x54) (BuildId: 2a)\n    #1 allocate_conn /work/lib/url.c:1084 (libcurl-d.so.4+0x15) (BuildId: f8)\n\nSUMMARY: ThreadSanitizer: data race /work/lib/url.c:608 in url_match_connect_config\n";
        let accesses = race_accesses(deep);
        assert_eq!(accesses, vec![vec!["url_match_connect_config lib/url.c:608".to_string(), "url_match_conn lib/url.c:969".to_string()], vec!["cf_dns_connect lib/vdns/cf-dns.c:321".to_string(), "Curl_conn_connect lib/connect.c:321".to_string()]]);
        // A caller further up in the candidate's file does not place it.
        assert!(!access_in(&accesses, &["cpool_remove_conn".to_string(), "Curl_cpool_find".to_string()], "lib/conncache.c", &[]));
        assert!(access_in(&accesses, &["cf_dns_connect".to_string()], "lib/conncache.c", &[]));
        assert!(access_in(&accesses, &[], "lib/url.c", &[]));
        // A race on a coverage counter is skipped; the report after it counts.
        let counter = real.replace("global 'keylog_file_fp'", "global '__gcov0.keylog_open'");
        assert!(parse(&out(Some(66), &counter, false), &[]).signature.is_none());
        let both = format!("{counter}=====\n{real}");
        assert_eq!(parse(&out(Some(66), &both, false), &[]).signature.unwrap().frames.len(), 4);
        let u = parse(&out(Some(1), "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x6\n    #0 0x1 in suffix_object /work/cJSON.c:100:5\n", false), &["/work/"]);
        assert!(family_matches(CweFamily::Temporal, &u));
        assert!(!family_matches(CweFamily::Spatial, &u));
        assert_eq!(signal_for(u.signature.as_ref().unwrap(), &u.outcome), ExpectedSignal::Asan);
    }
    #[test]
    fn a_report_is_digested_to_what_happened_and_where() {
        let report = "==4242==ERROR: AddressSanitizer: heap-use-after-free on address 0x503000000048 at pc 0x7f002920296f bp 0x7ffe58b77270 sp 0x7ffe58b76a18\nREAD of size 4 at 0x503000000048 thread T0\n    #0 0x7f002920296e in wcslen ../../../../src/libsanitizer/sanitizer_common/sanitizer_common_interceptors.inc:7253\n    #1 0x55d1f3a0b2c4 in xcslen /work/lib/xmlparse.c:7423:10\n    #2 0x55d1f3a0c111 in main /work/.ngnomes-repro/repro.c:20:3\n    #3 0x7f0028e29d8f in __libc_start_call_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f) (BuildId: a43bfc8428df6623cd498c9c0caeb91aec9be4f9)\n\n0x503000000048 is located 8 bytes inside of 24-byte region [0x503000000040,0x503000000058)\nfreed by thread T0 here:\n    #0 0x7f00292b4537 in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52\n    #1 0x55d1f3a0a001 in XML_SetEncoding /work/lib/xmlparse.c:1300:5\n\npreviously allocated by thread T0 here:\n    #0 0x7f00292b4887 in malloc ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:69\n    #1 0x55d1f3a09f00 in copyString /work/lib/xmlparse.c:7400:12\n\nSUMMARY: AddressSanitizer: heap-use-after-free /work/lib/xmlparse.c:7423:10 in xcslen";
        let d = digest(report);
        assert_eq!(
            d,
            "ERROR: AddressSanitizer: heap-use-after-free\nREAD of size 4 at thread T0\n    #1 xcslen lib/xmlparse.c:7423:10\n    #2 main .ngnomes-repro/repro.c:20:3\n    #3 __libc_start_call_main\n\nis located 8 bytes inside of 24-byte region\nfreed by thread T0 here:\n    #1 XML_SetEncoding lib/xmlparse.c:1300:5\n\npreviously allocated by thread T0 here:\n    #1 copyString lib/xmlparse.c:7400:12\n\nSUMMARY: AddressSanitizer: heap-use-after-free /work/lib/xmlparse.c:7423:10 in xcslen"
        );
        assert!(d.len() * 2 < report.len());
        // ThreadSanitizer's frames carry no address; UBSan's line stands as it is.
        let tsan = "WARNING: ThreadSanitizer: data race (pid=492)\n  Write of size 8 at 0x7b0400000800 by thread T2:\n    #0 set_it /work/lib/a.c:12 (liba.so+0x1234) (BuildId: abc)\n";
        assert_eq!(digest(tsan), "WARNING: ThreadSanitizer: data race (pid=492)\n  Write of size 8 at by thread T2:\n    #0 set_it lib/a.c:12");
        let ubsan = "/work/hash.c:296:14: runtime error: member access within misaligned address 0x55aa57410172 for type 'struct xmlHashEntry', which requires 8 byte alignment";
        assert_eq!(digest(ubsan), "/work/hash.c:296:14: runtime error: member access within misaligned address for type 'struct xmlHashEntry', which requires 8 byte alignment");
    }

    /// A build outside the tree names its sources relative to its own
    /// directory, and a top-level compile by their relative path: such a
    /// frame is the project's, named by the tree's path. A file the tree
    /// does not have stays out, and so does a common name met elsewhere.
    #[test]
    fn a_project_frame_is_known_by_the_trees_file_however_the_build_spelled_it() {
        let report = "==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nREAD of size 4 at 0x6020 thread T0\n    #0 0x7f in memcpy (/usr/lib/libasan.so.8+0x1)\n    #1 0x41 in copy_classes ../../../src/XExtInt.c:1760:9\n    #2 0x42 in __memmove_avx ../sysdeps/x86_64/multiarch/memmove.S:301\n    #3 0x43 in helper /usr/src/debug/other/pkt.c:7\n    #4 0x44 in parse ./pkt.c:12\n    #5 0x45 in wire src/XIQueryDevice.c:91\n    #6 0x46 in main .ngnomes-repro/repro.c:56\n";
        let markers = ["/work", ".ngnomes-repro", "src/XExtInt.c", "src/XIQueryDevice.c", "pkt.c"];
        let o = parse(&out(Some(1), report, false), &markers);
        let sig = o.signature.unwrap();
        assert_eq!(sig.frames, vec!["copy_classes src/XExtInt.c:1760", "parse pkt.c:12", "wire src/XIQueryDevice.c:91", "main .ngnomes-repro/repro.c:56"], "glibc's own sources and another package's pkt.c are not the tree's");
        assert!(!driver_raised(&sig), "the overflow is in the project, not in the driver");
        // Without the tree's files, as runs were judged before: only the driver's frame is left.
        let old = parse(&out(Some(1), report, false), &["/work", ".ngnomes-repro"]);
        assert!(driver_raised(old.signature.as_ref().unwrap()));
    }

    /// A path is named as the tree names it, the way frames are; a stack
    /// no headline introduces is read the same way; a SEGV is on the zero
    /// page by its address or AddressSanitizer's hint.
    #[test]
    fn paths_stacks_and_the_zero_page_are_read_as_frames_are() {
        let markers = ["/work", ".ngnomes-repro", "src/rec.c", "rec.c"];
        assert_eq!(tree_path("/work/src/rec.c", &markers).as_deref(), Some("src/rec.c"));
        assert_eq!(tree_path("../../src/rec.c", &markers).as_deref(), Some("src/rec.c"), "a build outside the tree");
        assert_eq!(tree_path("/work/test/other.c", &markers).as_deref(), Some("test/other.c"), "in the work dir");
        assert_eq!(tree_path("/usr/include/x86_64-linux-gnu/bits/string_fortified.h", &markers), None);
        assert_eq!(tree_path("/usr/src/debug/other/rec.c", &markers), None, "a top-level file's name met elsewhere");
        // libFuzzer's own stack after a deadly signal: the runtime's and libFuzzer's frames are not the tree's.
        let deadly = "==9== ERROR: libFuzzer: deadly signal\n    #0 0x55 in __sanitizer_print_stack_trace /usr/src/debug/llvm/compiler-rt/lib/asan/asan_stack.cpp:87:3\n    #1 0x56 in fuzzer::PrintStackTrace() /usr/src/debug/llvm/compiler-rt/lib/fuzzer/FuzzerUtil.cpp:210:5\n    #2 0x57 in rec_check /work/src/rec.c:30:5\n    #3 0x58 in rec_parse /work/src/rec.c:41:12\n    #4 0x59 in LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1c9e04aa.c:6:3\n\nNOTE: libFuzzer has rudimentary signal handlers.\n";
        assert_eq!(frames(deadly, &markers), vec!["rec_check src/rec.c:30", "rec_parse src/rec.c:41", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1c9e04aa.c:6"]);
        assert!(frames("no stack here\n", &markers).is_empty());
        let segv = |address: &str| CrashSignature { tool: "asan".into(), kind: "SEGV".into(), headline: format!("==7==ERROR: AddressSanitizer: SEGV on unknown address {address} (pc 0x55 bp 0x7f sp 0x7f T0)"), ..Default::default() };
        assert!(zero_page(&segv("0x000000000010"), ""), "a member read through NULL");
        assert!(!zero_page(&segv("0x602000040000"), ""), "a wild address");
        assert!(zero_page(&segv("0x602000040000"), "==7==Hint: address points to the zero page.\n"));
        assert!(!zero_page(&CrashSignature { kind: "heap-buffer-overflow".into(), headline: "on unknown address 0x0".into(), ..Default::default() }, ""));
        let parsed = parse(&out(Some(1), "==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000008 (pc 0x1 bp 0x2 sp 0x3 T0)\n==7==The signal is caused by a READ memory access.\n==7==Hint: address points to the zero page.\n    #0 0x1 in rec_name /work/src/rec.c:9:5\n", false), &markers);
        assert!(zero_page(parsed.signature.as_ref().unwrap(), &parsed.report));
    }

    /// The innermost frame in the project decides: the candidate's own
    /// function, by name or by a line of its range, or a function at most
    /// two calls below it on the same stack. UBSan's own place is named by
    /// the stack's frame at the same line.
    #[test]
    fn the_innermost_frame_is_placed_against_the_candidate() {
        let spot = Spot { function: "rec_body", file: "src/rec.c", range: (6, 18), files: &[] };
        let at = |frames: &[&str]| at_candidate(&CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), frames: frames.iter().map(|f| f.to_string()).collect(), headline: String::new() }, &spot);
        assert_eq!(at(&["rec_body src/rec.c:14", "rec_parse src/rec.c:21"]), Innermost::Candidate("rec_body src/rec.c:14".into()));
        assert!(at(&["rec_parse src/rec.c:14", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1.c:5"]).at_candidate(), "a static folded into its caller keeps its lines");
        assert!(at(&["rec_parse ../../src/rec.c:14"]).at_candidate(), "the file at a directory boundary");
        assert_eq!(at(&["rec_parse src/rec.c:21"]), Innermost::Elsewhere("rec_parse src/rec.c:21".into()), "the caller, on its own line");
        assert_eq!(at(&["rec_parse lib/rec.c:14"]), Innermost::Elsewhere("rec_parse lib/rec.c:14".into()), "another file's line 14");
        // In what it called, or in what that called, by whatever name: a call through a pointer is a call.
        assert_eq!(at(&["rec_len src/rec.c:40", "rec_body src/rec.c:12"]), Innermost::Below { frame: "rec_len src/rec.c:40".into(), at: "rec_body src/rec.c:12".into() });
        let harness = "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1.c:5";
        assert_eq!(at(&["rec_other src/rec.c:52", "rec_copy src/rec.c:70", "rec_body src/rec.c:12", "rec_parse src/rec.c:21", harness]), Innermost::Below { frame: "rec_other src/rec.c:52".into(), at: "rec_body src/rec.c:12".into() });
        assert!(at(&["rec_other src/rec.c:52", "rec_copy src/rec.c:70", "rec_body src/rec.c:12", harness]).at_candidate(), "where the harness called it itself, the same");
        assert!(at(&["? src/rec.c:52", "rec_other src/rec.c:52", "rec_copy src/rec.c:70", "rec_body src/rec.c:12", "rec_parse src/rec.c:21", harness]).at_candidate());
        assert!(!at(&["rec_len src/rec.c:40", "rec_other src/rec.c:52"]).at_candidate(), "a callee without the candidate on the stack");
        // Three calls down is no longer the candidate's, wherever the
        // harness came in: below a function on every path (a dispatcher, a
        // recursive descent) lies everything a search runs into.
        assert_eq!(at(&["rec_hex src/rec.c:90", "rec_utf16 src/rec.c:80", "rec_string src/rec.c:70", "rec_body src/rec.c:12", "rec_parse src/rec.c:21", harness]), Innermost::Elsewhere("rec_hex src/rec.c:90".into()));
        assert!(!at(&["rec_hex src/rec.c:90", "rec_utf16 src/rec.c:80", "rec_string src/rec.c:70", "rec_body src/rec.c:12", harness]).at_candidate());
        // A recursion is placed by the candidate's nearest frame.
        assert!(at(&["rec_other src/rec.c:52", "rec_body src/rec.c:12", "rec_parse src/rec.c:21", "rec_body src/rec.c:30", harness]).at_candidate());
        assert!(!at(&["rec_hex src/rec.c:90", "rec_utf16 src/rec.c:80", "rec_string src/rec.c:70", "rec_body src/rec.c:12", "rec_string src/rec.c:71", "rec_body src/rec.c:12", harness]).at_candidate());
        // A call the harness's own code made, from a callback the candidate called, is the harness's.
        assert!(!at(&["rec_other src/rec.c:52", "rec_cb .ngnomes-repro/fuzz-1.c:3", "rec_body src/rec.c:12", "rec_parse src/rec.c:21", harness]).at_candidate(), "called from the harness's callback");
        assert!(at(&["rec_other src/rec.c:52", "rec_body src/rec.c:12", "rec_cb .ngnomes-repro/fuzz-1.c:3", "rec_parse src/rec.c:21", harness]).at_candidate(), "the candidate called from the harness's callback");
        assert_eq!(at(&["LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1.c:9", "rec_body src/rec.c:12"]), Innermost::Driver("LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-1.c:9".into()));
        assert_eq!(at(&[]), Innermost::Nowhere);
        // A driver function named after the candidate is still the driver's, up the stack too.
        assert!(!at(&["rec_len src/rec.c:40", "rec_body .ngnomes-repro/fuzz-1.c:3"]).at_candidate());
        // UBSan's place: named by the stack's frame at its line, decided by its line without one.
        assert!(at(&["? src/rec.c:40", "rec_len src/rec.c:40", "rec_body src/rec.c:12"]).at_candidate());
        assert!(at(&["? src/rec.c:12"]).at_candidate());
        assert!(!at(&["? src/rec.c:40"]).at_candidate());
        // A build outside the tree gave the compiler `../../src/rec.c`, which UBSan's line keeps.
        assert_eq!(at(&["? ../../src/rec.c:40", "rec_len src/rec.c:40", "rec_body src/rec.c:12"]), Innermost::Below { frame: "rec_len src/rec.c:40".into(), at: "rec_body src/rec.c:12".into() });
        assert!(!at(&["? ../../src/rec.c:40", "rec_len src/rec.c:41", "rec_body src/rec.c:12"]).at_candidate(), "another line: the `?` frame is the report's own place");
    }

    /// A recursion through the candidate at one call site repeats a frame
    /// word for word, and the kept stack holds it once: the depth is still
    /// counted from the candidate's nearest frame, so a fault four calls
    /// down stays another function's.
    #[test]
    fn a_recursion_at_one_line_is_counted_from_its_nearest_frame() {
        let markers = ["/work", ".ngnomes-repro", "src/rec.c"];
        let report = |frames: &[&str]| {
            let lines: Vec<String> = frames.iter().enumerate().map(|(k, f)| format!("    #{k} 0x{k}1 in {f}")).collect();
            format!("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nREAD of size 1 at 0x6020 thread T0\n{}\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow\n", lines.join("\n"))
        };
        let spot = Spot { function: "rec_body", file: "src/rec.c", range: (6, 18), files: &[] };
        let deep = parse(&out(Some(1), &report(&["rec_deep3 /work/src/rec.c:93:5", "rec_deep2 /work/src/rec.c:85:5", "rec_deep1 /work/src/rec.c:77:5", "rec_helper /work/src/rec.c:31:5", "rec_body /work/src/rec.c:12:5", "rec_helper /work/src/rec.c:30:5", "rec_body /work/src/rec.c:12:5", "LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1.c:5:3"]), false), &markers).signature.unwrap();
        assert_eq!(deep.frames.iter().filter(|f| f.starts_with("rec_body ")).count(), 1, "{:?}", deep.frames);
        assert_eq!(at_candidate(&deep, &spot), Innermost::Elsewhere("rec_deep3 src/rec.c:93".into()));
        let near = parse(&out(Some(1), &report(&["rec_len /work/src/rec.c:40:5", "rec_body /work/src/rec.c:12:5", "rec_helper /work/src/rec.c:30:5", "rec_body /work/src/rec.c:12:5", "LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-1.c:5:3"]), false), &markers).signature.unwrap();
        assert!(at_candidate(&near, &spot).at_candidate(), "{:?}", near.frames);
    }

    /// A demangled C++ name keeps its parameter list, blanks and all: a
    /// frame is the function without it, and the place, its last word. A
    /// harness function named like the candidate is the harness's.
    #[test]
    fn a_cplusplus_frame_is_its_function_and_its_place() {
        let markers = ["/work", ".ngnomes-repro", "src/rec.cc"];
        let report = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nREAD of size 1 at 0x6020 thread T0\n    #0 0x55 in rec_body(unsigned char const*, unsigned long) /work/.ngnomes-repro/fuzz-1c9e04aa.cc:7:44\n    #1 0x56 in Rec::parse(unsigned char const*, unsigned long) const /work/src/rec.cc:14:5\n    #2 0x57 in int read<int>(unsigned char const*&) /work/src/rec.cc:30:3\n    #3 0x58 in (anonymous namespace)::helper(int) /work/src/rec.cc:40:1\n    #4 0x59 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) fuzzer.o:?\n    #5 0x5a in foo(int, char) (/work/librec.so+0x12)\n    #6 0x5b in fuzzer::GlobalEnv::secondsSinceProcessStartUp() const fuzzer.o:?\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/.ngnomes-repro/fuzz-1c9e04aa.cc:7:44 in rec_body(unsigned char const*, unsigned long)\n";
        let sig = parse(&out(Some(1), report, false), &markers).signature.unwrap();
        assert_eq!(sig.frames, vec!["rec_body .ngnomes-repro/fuzz-1c9e04aa.cc:7", "Rec::parse src/rec.cc:14", "read<int> src/rec.cc:30", "helper src/rec.cc:40"]);
        let spot = Spot { function: "rec_body", file: "src/rec.cc", range: (6, 18), files: &[] };
        assert_eq!(at_candidate(&sig, &spot), Innermost::Driver("rec_body .ngnomes-repro/fuzz-1c9e04aa.cc:7".into()), "the harness's own function");
        assert!(driver_raised(&sig));
        assert!(is_driver_frame("rec_body(unsigned char const*, unsigned long) .ngnomes-repro/fuzz.cc:7"), "the place is the last word");
        // A cut report's closing line, ThreadSanitizer's frame and glibc's assertion name C++ functions the same way.
        assert_eq!(summary_signature(&["SUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/rec.cc:14:5 in Rec::parse(unsigned char const*, unsigned long) const"], &markers).unwrap().frames, vec!["Rec::parse src/rec.cc:14"]);
        assert_eq!(frame("#0 Rec::touch(int) /work/src/rec.cc:3 (a.out+0x1) (BuildId: 8c)", &markers).as_deref(), Some("Rec::touch src/rec.cc:3"));
        assert_eq!(frame("#0 0x1 in Rec::operator()(int) const /work/src/rec.cc:5:2", &markers).as_deref(), Some("Rec::operator() src/rec.cc:5"));
        assert_eq!(frame("#0 pthread_mutex_lock <null> (libtsan.so.2+0x5)", &[]), None);
        let asserted = parse(&out(Some(134), "t: src/rec.cc:9: int parse(const char*): Assertion `n > 0' failed.\n", false), &[]);
        assert_eq!(asserted.signature.unwrap().frames, vec!["parse src/rec.cc:9"]);
        // A C frame reads as it always did, a path with a blank in it too.
        assert_eq!(frame("#1 0x55e5a in main /work/.ngnomes-repro/repro.c:20:5", &["/work/"]).as_deref(), Some("main .ngnomes-repro/repro.c:20"));
        assert_eq!(frame("#1 0x55e5a in parse /work/my src/a.c:20:5", &["/work/"]).as_deref(), Some("parse my src/a.c:20"));
        assert_eq!(function_name("std::vector<int, std::allocator<int> >::push_back(int&&)"), "std::vector<int,std::allocator<int>>::push_back");
    }

    /// A leak is the change's when a block nothing points at any more was
    /// allocated under a function it changed. A driver that installs its
    /// own allocator is the innermost frame of every block, and one that
    /// never releases its handle leaks all the target hung on it: those
    /// blocks are indirect, and the handle was allocated on the driver's
    /// own call.
    #[test]
    fn a_leak_is_placed_by_who_lost_the_block() {
        let through = |report: &str, names: &[&str]| leak_through(&Leaks::of(report), &|f: &str| frame_place(f).is_some_and(|(name, _, _)| names.contains(&name)));
        // The driver never released the handle: everything under the changed function hangs on it.
        let drivers = "==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 1024 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in calloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in my_calloc /work/.ngnomes-repro/repro.c:57\n    #2 0x402 in handle_new /work/lib/handle.c:40\n    #3 0x403 in main /work/.ngnomes-repro/repro.c:80\n\nIndirect leak of 7288 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in calloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in my_calloc /work/.ngnomes-repro/repro.c:57\n    #2 0x404 in table_add /work/lib/hash.c:344\n    #3 0x405 in entry_add /work/lib/ev.c:101\n    #4 0x406 in assess /work/lib/ev.c:539\n    #5 0x407 in main /work/.ngnomes-repro/repro.c:91\n\nSUMMARY: AddressSanitizer: 8312 byte(s) leaked in 2 allocation(s).\n";
        let records = leak_records(drivers);
        assert_eq!(records.iter().map(|r| (r.direct, r.frames.len())).collect::<Vec<_>>(), vec![(true, 3), (false, 5)], "the runtime's own frame is left out");
        assert_eq!(records[1].frames[1], "table_add lib/hash.c:344");
        assert_eq!(through(drivers, &["assess"]), Some(false), "an indirect leak under the changed function is its owner's");
        assert_eq!(leak_site(&Leaks::of(drivers)).as_deref(), Some("handle_new"), "placed past the driver's allocator");
        // The changed function returns early and drops what a helper allocated for it.
        let patched = "==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 64 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x404 in session_alloc /work/lib/session.c:12\n    #2 0x406 in assess /work/lib/ev.c:520\n    #3 0x407 in main /work/.ngnomes-repro/repro.c:91\n\nSUMMARY: AddressSanitizer: 64 byte(s) leaked in 1 allocation(s).\n";
        assert_eq!(through(patched, &["assess"]), Some(true), "the allocating frame is a helper; the block was lost by the changed function");
        assert_eq!(through(patched, &["other"]), Some(false));
        assert_eq!(frame_place("assess lib/ev.c:520"), Some(("assess", "lib/ev.c", 520)));
        assert_eq!(leak_site(&Leaks::of(patched)).as_deref(), Some("session_alloc"));
        // A driver function that shares a name with a changed one is not that function.
        let named = "==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 8 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in assess /work/.ngnomes-repro/repro.c:12\n    #2 0x407 in main /work/.ngnomes-repro/repro.c:91\n";
        assert_eq!(through(named, &["assess"]), Some(false));
        // Nor does a report whose start was cut: the records that are gone may be the ones that matter.
        assert_eq!(through(&format!("…[2000000 bytes truncated]\n{}", drivers.split_once("\n\n").unwrap().1), &["assess"]), None);
        // A report with no stack to read settles nothing.
        assert_eq!(through("SUMMARY: AddressSanitizer: 64 byte(s) leaked in 1 allocation(s).\n", &["assess"]), None);
        // A cycle the changed code left behind: no block is direct, every one was allocated under it.
        let head = "==9==ERROR: LeakSanitizer: detected memory leaks\n\n";
        let node = |line: u32, under: &str| format!("Indirect leak of 32 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in node_new /work/lib/tree.c:{line}\n    #2 0x402 in {under}\n    #3 0x407 in main /work/.ngnomes-repro/repro.c:9\n\n");
        let cycle = format!("{head}{}{}", node(4, "tree_build /work/lib/tree.c:19"), node(4, "tree_build /work/lib/tree.c:20"));
        assert_eq!(through(&cycle, &["tree_build"]), Some(true), "every block of the cycle was allocated under the change");
        // A handle the driver never closed holds a cycle of its own: one block was allocated on the driver's own call.
        let held = format!("{head}{}{}", node(4, "doc_new /work/lib/doc.c:7"), node(4, "doc_parse /work/lib/doc.c:30"));
        assert_eq!(through(&held, &["doc_parse"]), Some(false), "the driver's handle shares no frame with the change");
    }

    /// LeakSanitizer prints at exit, at the end of its stream: a cut at the
    /// start of that stream, past which the report begins, has left it
    /// whole, and a cut in the other stream removed none of its records.
    /// Such a report still says whose the leak is.
    #[test]
    fn a_leak_report_the_cut_left_whole_still_settles_whose_it_is() {
        let report = "==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 1024 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in calloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x402 in ctx_new /work/lib/ctx.c:40\n    #2 0x403 in main /work/.ngnomes-repro/repro.c:80\n\nIndirect leak of 72 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x404 in parse_body /work/lib/body.c:539\n    #2 0x407 in main /work/.ngnomes-repro/repro.c:91\n\nSUMMARY: AddressSanitizer: 1096 byte(s) leaked in 2 allocation(s).\n";
        let changed = |f: &str| f.starts_with("parse_body ");
        let run = |stdout: String, stderr: String| parse(&CommandOutput { command: "./r".into(), exit_code: Some(23), timed_out: false, refused: false, stdout, stderr, duration_ms: 1 }, &["/work"]);
        let cut = "…[2000000 bytes truncated]\n";
        let quiet = run(String::new(), report.to_string());
        assert_eq!(leak_through(&quiet.leaks, &changed), Some(false), "the driver's handle");
        // A chatty target: its stdout was cut, the report on stderr is whole.
        let chatty = run(format!("{cut}line 99999 of output\n"), report.to_string());
        assert_eq!((chatty.leaks.records.len(), chatty.leaks.cut), (2, false));
        assert_eq!(leak_through(&chatty.leaks, &changed), Some(false));
        // Warnings filled stderr before the report: the cut is before its first line.
        let warned = run(String::new(), format!("{cut}warning: bad input 5\nwarning: bad input 6\n{report}"));
        assert_eq!(leak_through(&warned.leaks, &changed), Some(false));
        // Cut through the report itself: settles nothing.
        let through = run(String::new(), format!("{cut}{}", report.split_once("\n\n").unwrap().1));
        assert!(through.leaks.cut && leak_through(&through.leaks, &changed).is_none());
        // A report the driver sent to stdout is read there.
        let redirected = run(format!("{cut}{report}"), String::new());
        assert_eq!(leak_through(&redirected.leaks, &changed), Some(false));
    }

    /// The leak records are read from the whole stream, not from the
    /// excerpt the report keeps: LeakSanitizer prints the largest blocks
    /// first, and a small block the change lost comes after the driver's.
    #[test]
    fn leaks_are_read_past_the_excerpt_and_a_cut_on_a_character_does_not_panic() {
        let mut big = String::from("==9==ERROR: LeakSanitizer: detected memory leaks\n\n");
        for i in 0..40 {
            big.push_str(&format!("Direct leak of {} byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in handle_new /work/lib/handle.c:{i}\n    #2 0x407 in main /work/.ngnomes-repro/repro.c:3\n\n", 4096 - i));
        }
        big.push_str("Direct leak of 6 byte(s) in 1 object(s) allocated from:\n    #0 0x7f1 in malloc (/usr/lib/libasan.so.8+0xfd)\n    #1 0x401 in node_new /work/lib/tree.c:4\n    #2 0x402 in tree_build /work/lib/tree.c:20\n    #3 0x407 in main /work/.ngnomes-repro/repro.c:9\n\n");
        big.push_str("SUMMARY: AddressSanitizer: 160000 byte(s) leaked in 41 allocation(s).\n");
        let out = CommandOutput { command: "./r".into(), exit_code: Some(23), timed_out: false, refused: false, stdout: String::new(), stderr: big.clone(), duration_ms: 1 };
        let o = parse(&out, &["/work", ".ngnomes-repro"]);
        assert!(!o.report.contains("tree_build") && o.report.len() < 7000, "the excerpt does not reach the last record");
        assert_eq!(o.leaks.records.len(), 41);
        assert_eq!(leak_through(&o.leaks, &|f: &str| f.starts_with("tree_build ")), Some(true));
        // A stream the sandbox cut through the report settles nothing.
        let cut = CommandOutput { stderr: format!("…[2000000 bytes truncated]\n{}", &big[big.len() / 2..]), ..out.clone() };
        assert!(parse(&cut, &["/work"]).leaks.cut);
        // Cuts fall on characters, wherever the bytes lie.
        for pad in 0..4 {
            let text = format!("{}a.c:3: f: Assertion `x' failed.\n{}", "x".repeat(pad), "é".repeat(4000));
            let o = parse(&CommandOutput { stderr: text, ..out.clone() }, &["/work"]);
            assert!(o.report.len() <= 6004, "{}", o.report.len());
        }
    }

    /// A frame lies in a file by its path: another file of the tree with
    /// the same name, at a line of the candidate's range or in a function
    /// of the candidate's name, is another file's. A path that names no
    /// file of the tree lies in the file it ends, or that ends it, at a
    /// directory boundary.
    #[test]
    fn a_frame_lies_in_its_own_file_not_in_a_namesake() {
        let files: Vec<String> = ["libavcodec/utils.c", "libavformat/utils.c", "libavcodec/a.c", "libavcodec/b.c", "utils.c"].iter().map(|f| f.to_string()).collect();
        let other = "ff_read_frame_flush libavformat/utils.c:550";
        assert!(!in_file(other, "libavcodec/utils.c", &files) && in_file(other, "libavformat/utils.c", &files));
        assert!(!in_file(other, "utils.c", &files), "the top-level file of that name is another file");
        assert!(in_file("avcodec_align_dimensions2 libavcodec/utils.c:520", "libavcodec/utils.c", &files));
        assert!(in_file("avcodec_align_dimensions2 ../../libavcodec/utils.c:520", "libavcodec/utils.c", &files), "a build outside the tree");
        assert!(in_file("f utils.c:10", "utils.c", &files));
        // A path that names no file of the tree: by the path's end.
        assert!(in_file("f build/libavcodec/utils.c:10", "libavcodec/utils.c", &[]));
        assert!(!in_file("f gen/utils.c:10", "libavcodec/utils.c", &[]), "a namesake in another directory");
        // Placed against a candidate: the namesake's frame is no frame of it, by line or by name.
        let spot = Spot { function: "avcodec_align_dimensions2", file: "libavcodec/utils.c", range: (500, 600), files: &files };
        assert!(!on_stack(&[other.to_string()], &spot), "a line of the range in another file's utils.c");
        assert!(on_stack(&["avcodec_align_dimensions2 libavcodec/utils.c:530".to_string()], &spot));
        let sig = |frame: &str| CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), frames: vec![frame.to_string(), "main .ngnomes-repro/repro.c:3".into()], headline: String::new() };
        assert!(!frame_in_file(&sig(other), "libavcodec/utils.c", &files));
        assert!(!innermost_in(&sig(other), "avcodec_align_dimensions2", "libavcodec/utils.c", (500, 600), &files));
        let decode = Spot { function: "decode_frame", file: "libavcodec/a.c", range: (100, 200), files: &files };
        assert_eq!(at_candidate(&sig("decode_frame libavcodec/b.c:900"), &decode), Innermost::Elsewhere("decode_frame libavcodec/b.c:900".into()), "a static of the same name in another file");
        assert_eq!(at_candidate(&sig("decode_frame libavcodec/a.c:150"), &decode), Innermost::Candidate("decode_frame libavcodec/a.c:150".into()));
        assert!(!ran_in(&sig("decode_frame libavcodec/b.c:900"), &decode));
        let race = vec![vec!["ff_read_frame_flush libavformat/utils.c:550".to_string()]];
        assert!(!access_in(&race, &[], "libavcodec/utils.c", &files));
    }

    /// A stack is read whole: the frame that places a report may lie far
    /// from the fault. A model is shown its innermost eight, and told how
    /// many more there are.
    #[test]
    fn a_stack_is_read_whole_and_a_model_is_shown_its_innermost_frames() {
        let markers = ["/work", ".ngnomes-repro", "src/rec.c"];
        let frames: Vec<String> = (0..12).map(|i| format!("    #{i} 0x{i}1 in rec_step{i} /work/src/rec.c:{}:5", 100 + i)).collect();
        let report = format!("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nREAD of size 1 at 0x6020 thread T0\n{}\n    #12 0x99 in main /work/.ngnomes-repro/repro.c:3\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow\n", frames.join("\n"));
        let sig = parse(&out(Some(1), &report, false), &markers).signature.unwrap();
        assert_eq!(sig.frames.len(), 13, "{:?}", sig.frames);
        assert_eq!(sig.frames[11], "rec_step11 src/rec.c:111");
        let shown = shown(&sig.frames);
        assert!(shown.starts_with("rec_step0 src/rec.c:100 ← rec_step1") && shown.contains("rec_step7 src/rec.c:107 ← … (5 more)") && !shown.contains("rec_step8"), "{shown}");
        assert_eq!(super::shown(&sig.frames[..3]), "rec_step0 src/rec.c:100 ← rec_step1 src/rec.c:101 ← rec_step2 src/rec.c:102");
        // The stack passes through a function at any depth, by its name in its file or at one of its lines.
        assert!(on_stack(&sig.frames, &Spot { function: "rec_step11", file: "src/rec.c", range: (1, 2), files: &[] }));
        assert!(on_stack(&sig.frames, &Spot { function: "rec_inlined", file: "src/rec.c", range: (110, 120), files: &[] }));
        assert!(!on_stack(&sig.frames, &Spot { function: "rec_step11", file: "src/other.c", range: (1, 2), files: &[] }));
        assert!(!on_stack(&sig.frames, &Spot { function: "main", file: "repro.c", range: (1, 9), files: &[] }), "the driver's frames are not the project's");
        assert_eq!(innermost_project(&["? src/rec.c:5".to_string(), "rec_a src/rec.c:5".to_string()]), Some("rec_a src/rec.c:5"));
        assert_eq!(innermost_project(&["main .ngnomes-repro/r.c:1".to_string(), "? src/rec.c:5".to_string()]), Some("? src/rec.c:5"));
    }

    /// Every report of a process can begin with the same line (a
    /// ThreadSanitizer report carries only the process id): the report a
    /// run is recorded with, and its accesses, are the one the signature
    /// came from, found by its place, never the first with its words.
    #[test]
    fn the_report_a_signature_came_from_is_found_by_its_place() {
        let report = |location: &str, line: u32| format!("==================\nWARNING: ThreadSanitizer: data race (pid=7)\n  Read of size 4 at 0x7b04 by thread T2:\n    #0 rec_get /work/src/rec.c:{line} (r+0x1)\n    #1 rec_lookup /work/src/rec.c:40 (r+0x2)\n\n  Previous write of size 4 at 0x7b04 by thread T1:\n    #0 rec_set /work/src/rec.c:50 (r+0x3)\n\n  Location is {location}\n\nSUMMARY: ThreadSanitizer: data race /work/src/rec.c:{line} in rec_get\n");
        let text = format!("{}{}", report("global '__gcov0.rec_get' of size 8 at 0x55 (r+0x9)", 29), report("heap block of size 64 at 0x7b00 allocated by main thread:", 31));
        let o = parse(&out(Some(66), &text, false), &["/work", ".ngnomes-repro", "src/rec.c"]);
        assert_eq!(o.signature.as_ref().unwrap().frames[0], "rec_get src/rec.c:31");
        assert!(o.report.starts_with("WARNING: ThreadSanitizer: data race (pid=7)") && o.report.contains("rec.c:31") && !o.report.contains("__gcov"), "{}", o.report);
        assert_eq!(race_accesses(&o.report)[0], vec!["rec_get src/rec.c:31".to_string(), "rec_lookup src/rec.c:40".to_string()]);
        assert_eq!(access_stacks(&o.report), vec![vec!["rec_get src/rec.c:31".to_string(), "rec_lookup src/rec.c:40".to_string()], vec!["rec_set src/rec.c:50".to_string()]]);
        assert_eq!(line_offset("a\n  bc\nd", 1), 4, "past its indentation");
    }

    /// The stacks that released and allocated a block are read whole from
    /// the report itself: AddressSanitizer's history sections, and of
    /// ThreadSanitizer's use after free the previous write (the free) and
    /// the block's location. A data race has no release.
    #[test]
    fn the_release_and_allocation_stacks_are_read_whole() {
        let markers = ["/work", ".ngnomes-repro", "src/rec.c"];
        let stack = |name: &str, n: usize| (0..n).map(|i| format!("    #{} 0x{i}1 in {name}{i} /work/src/rec.c:{}:3", i + 1, 200 + i)).collect::<Vec<_>>().join("\n");
        let report = format!("==7==ERROR: AddressSanitizer: heap-use-after-free on address 0x5020 at pc 0x55 bp 0x7f sp 0x7f\nREAD of size 8 at 0x5020 thread T0\n    #0 0x1 in rec_read /work/src/rec.c:60:12\n    #1 0x2 in main /work/.ngnomes-repro/repro.c:9\n\n0x5020 is located 8 bytes inside of 16-byte region [0x5020,0x5030)\nfreed by thread T0 here:\n    #0 0x7f1 in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52\n{}\n\npreviously allocated by thread T0 here:\n    #0 0x7f2 in malloc ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:69\n{}\n\nSUMMARY: AddressSanitizer: heap-use-after-free /work/src/rec.c:60:12 in rec_read\n", stack("rec_drop", 11), stack("rec_make", 10));
        let o = parse(&out(Some(1), &report, false), &markers);
        assert_eq!((o.released.len(), o.allocated.len()), (11, 10));
        assert_eq!((o.released[10].as_str(), o.allocated[0].as_str()), ("rec_drop10 src/rec.c:210", "rec_make0 src/rec.c:200"));
        // An overflow's block has its allocation and no release.
        let overflow = parse(&out(Some(1), ASAN, false), &["/work/"]);
        assert!(overflow.released.is_empty() && overflow.allocated == vec!["inflateInit2_ inflate.c:200".to_string()], "{:?}", overflow.allocated);
        let tsan = "WARNING: ThreadSanitizer: heap-use-after-free (pid=7)\n  Read of size 8 at 0x7b0c by thread T2:\n    #0 rec_read /work/src/rec.c:60 (r+0x1)\n    #1 rec_walk /work/src/rec.c:70 (r+0x2)\n    #2 worker /work/.ngnomes-repro/repro.c:12 (r+0x3)\n\n  Previous write of size 8 at 0x7b0c by thread T1:\n    #0 free ../../../../src/libsanitizer/tsan/tsan_interceptors_posix.cpp:800 (libtsan.so.2+0x1)\n    #1 rec_drop /work/src/rec.c:80 (r+0x4)\n\n  Location is heap block of size 16 at 0x7b0c allocated by thread T1:\n    #0 malloc ../../../../src/libsanitizer/tsan/tsan_interceptors_posix.cpp:660 (libtsan.so.2+0x2)\n    #1 rec_make /work/src/rec.c:5 (r+0x5)\n\nSUMMARY: ThreadSanitizer: heap-use-after-free /work/src/rec.c:60 in rec_read\n";
        let t = parse(&out(Some(66), tsan, false), &markers);
        assert_eq!((t.released.clone(), t.allocated.clone()), (vec!["rec_drop src/rec.c:80".to_string()], vec!["rec_make src/rec.c:5".to_string()]));
        assert_eq!(access_stacks(&t.report)[0], vec!["rec_read src/rec.c:60".to_string(), "rec_walk src/rec.c:70".to_string()]);
        let race = tsan.replace("heap-use-after-free", "data race");
        let r = parse(&out(Some(66), &race, false), &markers);
        assert!(r.released.is_empty() && r.allocated.is_empty());
    }
}
