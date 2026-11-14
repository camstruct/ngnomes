//! Outcome parsing: from captured output to a [`ReproOutcome`] and a
//! [`CrashSignature`], by code. The model never asserts "it reproduced".
//!
//! Grammar covered: AddressSanitizer / LeakSanitizer (`ERROR:
//! AddressSanitizer: <kind>`), UndefinedBehaviorSanitizer (`file:line:col:
//! runtime error: <msg>`), ThreadSanitizer (`WARNING: ThreadSanitizer:
//! <kind>`), MemorySanitizer, glibc/musl assertion messages, fatal signals
//! reported through the shell's `128 + n` exit status, and the sandbox's
//! timeout flag.

use ngnomes_core::domain::{CrashSignature, CweFamily, ExpectedSignal, ReproOutcome};
use ngnomes_sandbox::CommandOutput;

/// What one execution showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub outcome: ReproOutcome,
    pub signature: Option<CrashSignature>,
    /// The sanitizer/assertion report, trimmed, for the artifact store.
    pub report: String,
}

/// Parse one execution. `tree_markers` are path fragments that identify
/// in-tree frames (the work dir and the candidate's file); frames from the
/// sanitizer runtime, libc and the reproducer driver are dropped.
pub fn parse(out: &CommandOutput, tree_markers: &[&str]) -> Observed {
    let text = format!("{}\n{}", out.stdout, out.stderr);
    let assertion = text.lines().find(|l| is_assertion(l));
    if let Some(mut sig) = parse_sanitizer(&text, tree_markers) {
        // An assertion that ASan reported as ABRT (handle_abort=1) is an
        // assertion failure with a stack trace, not a sanitizer error.
        if let (Some(line), true) = (assertion, sig.kind == "ABRT" || sig.kind == "SIGABRT") {
            let mut frames = assertion_frame(line).into_iter().collect::<Vec<_>>();
            for f in sig.frames.drain(..) {
                if !frames.contains(&f) && !f.starts_with("abort ") && !f.starts_with("__assert") {
                    frames.push(f);
                }
            }
            let sig = CrashSignature { tool: "assertion".into(), kind: "assertion".into(), frames, headline: line.trim().to_string() };
            let report = excerpt(&text, &sig.headline);
            return Observed { outcome: ReproOutcome::AssertionFailure, signature: Some(sig), report };
        }
        let report = excerpt(&text, &sig.headline);
        return Observed { outcome: ReproOutcome::SanitizerError, signature: Some(sig), report };
    }
    if let Some(line) = assertion {
        let sig = CrashSignature { tool: "assertion".into(), kind: "assertion".into(), frames: assertion_frame(line).into_iter().collect(), headline: line.trim().to_string() };
        let report = excerpt(&text, &sig.headline);
        return Observed { outcome: ReproOutcome::AssertionFailure, signature: Some(sig), report };
    }
    if out.timed_out {
        return Observed {
            outcome: ReproOutcome::HangTimeout,
            signature: Some(CrashSignature { tool: "timeout".into(), kind: "hang".into(), frames: vec![], headline: "execution exceeded its time limit".into() }),
            report: String::new(),
        };
    }
    if let Some(sig) = signal_from_exit(out.exit_code, &text) {
        let report = excerpt(&text, &sig.headline);
        return Observed { outcome: ReproOutcome::Crash, signature: Some(sig), report };
    }
    Observed { outcome: ReproOutcome::NotReproduced, signature: None, report: String::new() }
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
        return Some(format!("{func} {file}:{ln}"));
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
    Some(format!("{func} {file}:{ln}"))
}

fn signal_from_exit(code: Option<i32>, text: &str) -> Option<CrashSignature> {
    let kind = match code {
        Some(139) => "SEGV",
        Some(134) => "SIGABRT",
        Some(136) => "SIGFPE",
        Some(132) => "SIGILL",
        Some(135) => "SIGBUS",
        Some(133) => "SIGTRAP",
        None => "signal",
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

fn parse_sanitizer(text: &str, tree_markers: &[&str]) -> Option<CrashSignature> {
    let lines: Vec<&str> = text.lines().collect();
    for (i, raw) in lines.iter().enumerate() {
        let l = raw.trim();
        let (tool, kind) = if let Some(rest) = after(l, "ERROR: AddressSanitizer:") {
            ("asan", asan_kind(rest))
        } else if after(l, "ERROR: LeakSanitizer:").is_some() {
            ("lsan", "leak".to_string())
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
            continue;
        };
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

/// Sanitizer stack frames (`#N 0x… in func file:line:col`), innermost first,
/// keeping only in-tree frames. Stops at the first blank line after frames
/// begin so the allocation/free histories of ASan reports are not mixed in.
/// True when the ThreadSanitizer report starting at `lines[0]` names a
/// gcov counter (`__gcov0.fn`) as the racing location.
fn on_coverage_counter(lines: &[&str]) -> bool {
    lines.iter().skip(1).map(|l| l.trim()).take_while(|l| !l.starts_with("SUMMARY:") && !l.starts_with("WARNING: ThreadSanitizer:")).any(|l| l.starts_with("Location is global '__gcov"))
}

/// In-tree frames of the first `stacks` stack traces after the headline.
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
        if out.len() >= 8 {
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
    // or ThreadSanitizer's `#0 inflate /work/inflate.c:1234 (libz.so+0x1234) (BuildId: …)`.
    let rest = match l.split_once(" in ") {
        Some((_, rest)) => rest.trim(),
        None => l.split_once(' ')?.1.trim(),
    };
    let mut parts = rest.splitn(2, ' ');
    let func = parts.next()?.trim();
    let loc = parts.next()?.trim();
    if loc.starts_with('(') {
        return None; // unsymbolised library frame
    }
    // Drop a trailing `(module+0x…) (BuildId: …)`.
    let loc = loc.split(" (").next().unwrap_or(loc).trim();
    let in_tree = tree_markers.is_empty() || tree_markers.iter().any(|m| !m.is_empty() && loc.contains(m));
    if !in_tree {
        return None;
    }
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
    let start = text.find(headline).unwrap_or(0);
    let slice = &text[start..];
    let end = slice.find("\nSUMMARY:").map(|i| (i + 200).min(slice.len())).unwrap_or(slice.len().min(6000));
    let mut s = slice[..end].to_string();
    if s.len() > 6000 {
        s.truncate(6000);
        s.push_str("\n…");
    }
    s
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
                || matches!(k, "SEGV" | "SIGBUS" | "index-out-of-bounds" | "negative-size-param" | "memcpy-param-overlap" | "strcpy-param-overlap" | "unknown-crash" | "container-overflow" | "use-after-poison")
        }
        CweFamily::Temporal => matches!(k, "heap-use-after-free" | "double-free" | "bad-free" | "stack-use-after-return" | "stack-use-after-scope" | "alloc-dealloc-mismatch" | "new-delete-type-mismatch" | "use-of-uninitialized-value" | "SEGV"),
        CweFamily::Pointer => matches!(k, "SEGV" | "SIGBUS" | "null-pointer" | "misaligned" | "invalid-value" | "unknown-crash" | "heap-use-after-free" | "stack-use-after-return" | "stack-use-after-scope" | "double-free" | "bad-free"),
        CweFamily::Integer => matches!(k, "signed-integer-overflow" | "unsigned-integer-overflow" | "shift" | "implicit-conversion" | "negation-overflow" | "allocation-size-too-big" | "calloc-overflow" | "requested-allocation-size" | "pointer-overflow" | "index-out-of-bounds" | "heap-buffer-overflow"),
        CweFamily::Concurrency => sig.tool == "tsan" || k == "hang" || k.contains("race") || k.contains("deadlock") || k.contains("lock"),
        CweFamily::Input => true,
        CweFamily::Resource => matches!(k, "leak" | "hang" | "SEGV" | "null-pointer"),
        CweFamily::Arithmetic => matches!(k, "division-by-zero" | "SIGFPE" | "FPE" | "allocation-size-too-big" | "calloc-overflow" | "heap-buffer-overflow" | "signed-integer-overflow" | "unsigned-integer-overflow"),        // A decision that does not hold corrupts nothing: only a failed
        // check of the rule shows it. A memory error on the way is
        // another defect.
        CweFamily::Logic => obs.outcome == ReproOutcome::AssertionFailure,
    }
}

/// Directory of the agent's own files inside the work dir. Frames there
/// belong to the driver, never to the target: they prove nothing about the
/// predicted place, however the driver's functions are named.
pub const DRIVER_DIR: &str = ".ngnomes-repro";

/// Is this frame (`function file:line`) inside the reproducer's own files?
pub fn is_driver_frame(frame: &str) -> bool {
    frame.split_whitespace().nth(1).map(|loc| loc.contains(DRIVER_DIR)).unwrap_or(false)
}

/// The two accesses of a data-race report: for each access stack, its
/// innermost frames in the project (the access and its caller), driver
/// and sanitizer-runtime frames left out. Where the threads were created
/// and where the memory was allocated say nothing about the race's place.
pub fn race_accesses(report: &str) -> Vec<Vec<String>> {
    let mut stacks: Vec<Vec<String>> = Vec::new();
    let mut current: Option<Vec<String>> = None;
    for raw in report.lines() {
        let l = raw.trim();
        if is_frame_line(l) {
            if let Some(stack) = current.as_mut() {
                if stack.len() < 2 {
                    // No tree markers here: a frame with a source line
                    // that is not the system's or the driver's is the project's.
                    let located = |f: &String| f.split_whitespace().nth(1).map(|loc| loc.contains(':') && !loc.starts_with('<') && !loc.starts_with("/usr/")).unwrap_or(false);
                    if let Some(f) = frame(l, &[]).filter(|f| !is_driver_frame(f) && located(f)) {
                        stack.push(f);
                    }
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

fn names(frame: &str, functions: &[String]) -> bool {
    let name = frame.split_whitespace().next().unwrap_or("");
    functions.iter().any(|g| g == name)
}

fn in_file(frame: &str, file: &str) -> bool {
    let base = file.rsplit('/').next().unwrap_or(file);
    frame.split_whitespace().nth(1).map(|loc| loc.rsplit('/').next().unwrap_or(loc).starts_with(&format!("{base}:"))).unwrap_or(false)
}

/// Is one of a race's accesses in the predicted place: a frame of
/// `accesses` that names one of `functions` or lies in `file`?
pub fn access_in(accesses: &[Vec<String>], functions: &[String], file: &str) -> bool {
    accesses.iter().flatten().any(|f| names(f, functions) || in_file(f, file))
}

/// True when some *target* frame names one of `functions` (the candidate's
/// function, the functions on its path/callees, and the functions its
/// description names). Driver frames are ignored.
pub fn frame_in(sig: &CrashSignature, functions: &[String]) -> bool {
    sig.frames.iter().filter(|f| !is_driver_frame(f)).any(|f| names(f, functions))
}

/// True when some target frame is in `file` (basename comparison;
/// amalgamated units and `#line` directives make full paths unreliable).
pub fn frame_in_file(sig: &CrashSignature, file: &str) -> bool {
    sig.frames.iter().filter(|f| !is_driver_frame(f)).any(|f| in_file(f, file))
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
        assert!(frame_in_file(&sig, "src/inflate.c"));
        assert!(signal_class_matches(ExpectedSignal::Asan, CweFamily::Spatial, &o));
        assert!(signal_class_matches(ExpectedSignal::Crash, CweFamily::Spatial, &o));
        assert!(signal_class_matches(ExpectedSignal::Ubsan, CweFamily::Spatial, &o), "one build, one class");
        assert!(!signal_class_matches(ExpectedSignal::Tsan, CweFamily::Spatial, &o));
        // A use-after-free behind a race is hunted in the thread build,
        // where only ThreadSanitizer can report it.
        let race = Observed { outcome: ReproOutcome::SanitizerError, signature: Some(CrashSignature { tool: "tsan".into(), kind: "data-race".into(), ..Default::default() }), report: String::new() };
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

    #[test]
    fn driver_frames_never_count_and_abort_assertions_keep_their_trace() {
        let sig = CrashSignature { tool: "assertion".into(), kind: "assertion".into(), frames: vec!["apply_patch .ngnomes-repro/repro.c:15".into()], headline: String::new() };
        assert!(!frame_in(&sig, &["apply_patch".to_string()]), "a driver function named after a target function is still the driver");
        assert!(!frame_in_file(&sig, "repro.c"));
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
        assert!(family_matches(CweFamily::Pointer, &Observed { outcome: ReproOutcome::SanitizerError, signature: Some(uaf), report: String::new() }), "dangling pointers are in the pointer family");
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
        assert!(!access_in(&accesses, &["cpool_remove_conn".to_string(), "Curl_cpool_find".to_string()], "lib/conncache.c"));
        assert!(access_in(&accesses, &["cf_dns_connect".to_string()], "lib/conncache.c"));
        assert!(access_in(&accesses, &[], "lib/url.c"));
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
}
