//! Bounded coverage-guided fuzzing as a means of reproduction. For an
//! upheld candidate whose defect is reached through bytes the target
//! parses, a libFuzzer campaign searches for the input; code replays what
//! it finds as an ordinary reproducer, against the standard sanitized
//! build, and decides.
//!
//! A campaign runs against the project built with clang for fuzzing
//! (`sanitize::Variant::Fuzz`): AddressSanitizer, SanitizerCoverage and
//! the UndefinedBehaviorSanitizer checks both compilers report. The
//! replay runs against the gcc build every other run uses, so a check
//! only clang reports would stop a campaign on a report no replay can
//! show. Which checks those are is measured per toolchain by a fixed
//! probe, one trigger per check, compiled with both compilers.
//!
//! clang, libFuzzer and the sanitizer runtimes are installed into the
//! build snapshot by fixed text (`toolchain_install`) and found by a
//! fixed probe (`TOOLCHAIN_PROBE`), both run by code.
//!
//! A campaign runs in its cluster's network-less fuzzing container, from
//! the work dir, bounded in time, memory, disk and input size, and stops
//! at its first crash. What is read back of it is in sections without the
//! input's bytes (`sections_command`, `parse_campaign`); its input leaves
//! the container only when the campaign's own report is at the
//! candidate's place, and is then replayed through the harness and code's
//! fixed main (`REPLAY_SOURCE`) against the standard build.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ngnomes_build::layer::Install;
use ngnomes_core::domain::{CampaignReach, CweFamily, ExpectedSignal, FuzzEnd, ReachStatus, Trigger, VulnerabilityCandidate};

use crate::outcome::{self, Observed};
use crate::tools::{Target, REPRO_DIR};

/// The fuzzing container's scratch file system, where the corpus, the
/// seeds, the dictionary, the artifacts and the logs live; never recorded.
pub const FUZZ_DIR: &str = "/fuzz";

/// Requests larger than this fail in campaigns and in their replays, as an
/// allocation the code must handle; libFuzzer's malloc limit would end a
/// campaign on every length field instead.
pub const ALLOCATION_CAP_MB: u64 = 256;

/// The scratch mounts of the fuzzing container: `/fuzz` and `/tmp`.
pub const FUZZ_SCRATCH: &str = "256m";
pub const TMP_SCRATCH: &str = "64m";

/// The largest file a campaign's processes may write, in 512-byte blocks
/// (`ulimit -f`), and the cap on its log.
pub const FILE_BLOCKS: u64 = 131_072;
pub const LOG_CAP: u64 = 64 << 20;

/// The most bytes of an input read out of the fuzzing container.
pub const INPUT_CAP: usize = 64 << 10;

/// Seed caps: patterns, files and bytes in all.
pub const SEED_PATTERNS: usize = 64;
pub const SEED_FILES: usize = 64;
pub const SEED_BYTES: usize = 4 << 20;

/// Dictionary caps: entries, and bytes in one.
pub const DICTIONARY_ENTRIES: usize = 256;
pub const DICTIONARY_BYTES: usize = 64;

/// Code's replay main (fixed text): reads one input from a hex file and
/// hands it to the harness once. Compiles as C and as C++.
pub const REPLAY_SOURCE: &str = include_str!("replay.c");

/// Code's campaign initializer (fixed text), compiled apart from the
/// harness: it calls a project harness's renamed initializer with an
/// argument list libFuzzer never parses.
pub const INIT_SOURCE: &str = include_str!("fuzz_init.c");

/// Keeps what follows a campaign's last status line, without the input.
pub const REPORT_AWK: &str = include_str!("fuzz_report.awk");

/// Keeps the coverage listing of the files of one base name.
pub const COV_AWK: &str = include_str!("fuzz_cov.awk");

/// Where code's fixed files live in the containers.
pub const REPLAY_PATH: &str = ".ngnomes-repro/ngnomes_replay.c";
pub const INIT_PATH: &str = ".ngnomes-repro/ngnomes_fuzz_init.c";
pub const INIT_OBJECT: &str = ".ngnomes-repro/ngnomes_fuzz_init.o";

/// The toolchain probe, run by code in a network-less container from the
/// build snapshot, without the tree: clang builds and runs a libFuzzer
/// harness with AddressSanitizer and UndefinedBehaviorSanitizer and
/// compiles an object for fuzzing, and clang++, cc and timeout are there.
/// It prints `NGNOMES-FUZZ-READY` only then, and the symbolizer a
/// campaign's reports are symbolized with either way.
pub const TOOLCHAIN_PROBE: &str = r#"d=$(mktemp -d) && printf '%s\n' '#include <stddef.h>' '#include <stdint.h>' \
 'int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { (void)d; (void)n; return 0; }' > "$d/p.c" \
 && clang -fsanitize=fuzzer,address,undefined "$d/p.c" -o "$d/p" >/dev/null 2>&1 && "$d/p" -runs=64 >/dev/null 2>&1 \
 && clang -fsanitize=fuzzer-no-link,address -c "$d/p.c" -o "$d/q.o" >/dev/null 2>&1 \
 && command -v clang++ >/dev/null 2>&1 && command -v cc >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1 \
 && echo NGNOMES-FUZZ-READY; s=$(command -v llvm-symbolizer || ls /usr/lib/llvm-*/bin/llvm-symbolizer 2>/dev/null | head -n1 || true); \
 [ -n "$s" ] || s=$(command -v addr2line || true); echo "NGNOMES-FUZZ-SYMBOLIZER=$s"; rm -rf "$d""#;

/// What the toolchain probe found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolchainProbe {
    /// clang, libFuzzer and the runtimes work.
    pub ready: bool,
    /// The symbolizer campaigns are given as `ASAN_SYMBOLIZER_PATH`; empty
    /// when there is none.
    pub symbolizer: String,
}

/// Read the toolchain probe's output. Nothing is ready unless the probe
/// said so.
pub fn parse_toolchain_probe(stdout: &str) -> ToolchainProbe {
    let lines = || stdout.lines().map(str::trim);
    ToolchainProbe {
        ready: lines().any(|l| l == "NGNOMES-FUZZ-READY"),
        symbolizer: lines().find_map(|l| l.strip_prefix("NGNOMES-FUZZ-SYMBOLIZER=")).unwrap_or("").to_string(),
    }
}

/// The line the toolchain install prints when the distribution had no
/// package by either name for clang's runtime. LLVM 16 and older keep the
/// runtimes in a package clang pulls in, so this is no failure by itself:
/// the probe that follows decides.
pub const RUNTIME_PACKAGE_MISSING: &str = "NGNOMES-RT-PACKAGE-MISSING";

/// The fixed install of clang (when the image has none) and its runtime
/// package, by the image's own package manager.
pub const TOOLCHAIN_INSTALL: &str = r#"if command -v apt-get >/dev/null 2>&1; then export DEBIAN_FRONTEND=noninteractive; apt-get update -qq \
  && { command -v clang >/dev/null 2>&1 || apt-get install -y -qq --no-install-recommends clang; } \
  && v=$(clang -dumpversion | cut -d. -f1) \
  && { apt-get install -y -qq --no-install-recommends "libclang-rt-$v-dev" || apt-get install -y -qq --no-install-recommends libclang-rt-dev || echo NGNOMES-RT-PACKAGE-MISSING; }
elif command -v dnf >/dev/null 2>&1; then dnf install -y clang compiler-rt
elif command -v apk >/dev/null 2>&1; then apk add --no-cache clang compiler-rt; fi"#;

/// The toolchain install, as the build layer runs it into an image.
pub fn toolchain_install() -> Install {
    Install { name: "clang with libFuzzer and the sanitizer runtimes".into(), script: TOOLCHAIN_INSTALL.into(), purpose: "fuzzing campaigns".into(), incomplete: Some(RUNTIME_PACKAGE_MISSING.into()) }
}

/// One fixed C program per check of clang's `undefined` group that applies
/// to C (pointer-overflow has two: a wraparound and a null base), as
/// (trigger, check, source). Each takes its value from `argc`, so nothing
/// is folded at compile time. Alignment is not probed and never carried:
/// the standard build goes past a misaligned access, and a campaign that
/// stopped on one would stop on every message of a wire format read
/// through cast pointers. The C++-only checks (vptr, enum, return) are not
/// probed either; campaigns are blind to them.
pub const UBSAN_TRIGGERS: &[(&str, &str, &str)] = &[
    ("signed-integer-overflow", "signed-integer-overflow", "#include <limits.h>\nint main(int argc, char **argv) { (void)argv; volatile int x = INT_MAX - 1 + argc; volatile int r = x + argc; return r == 0; }"),
    ("shift", "shift", "int main(int argc, char **argv) { (void)argv; volatile int s = 31 + argc; volatile int r = 1 << s; return r == 0; }"),
    ("integer-divide-by-zero", "integer-divide-by-zero", "int main(int argc, char **argv) { (void)argv; volatile int d = argc - 1; volatile int r = 10 / d; return r; }"),
    ("bounds", "bounds", "int main(int argc, char **argv) { (void)argv; int a[4] = {0}; volatile int i = argc + 3; a[i] = 1; return a[0]; }"),
    ("null", "null", "#include <stddef.h>\nint main(int argc, char **argv) { (void)argv; int x = 1; int *volatile p = argc > 5 ? &x : NULL; return *p; }"),
    ("vla-bound", "vla-bound", "int main(int argc, char **argv) { (void)argv; volatile int n = argc - 1; int vla[n]; vla[0] = 1; return vla[0]; }"),
    ("nonnull-attribute", "nonnull-attribute", "#include <stddef.h>\n__attribute__((noinline, nonnull)) static int f(int *p) { return *p; }\nint main(int argc, char **argv) { (void)argv; int x = 1; int *volatile p = argc > 5 ? &x : NULL; return f(p); }"),
    ("returns-nonnull-attribute", "returns-nonnull-attribute", "#include <stddef.h>\n__attribute__((noinline, returns_nonnull)) static int *g(int c, int *x) { return c > 5 ? x : NULL; }\nint main(int argc, char **argv) { (void)argv; int x = 1; int *volatile p = g(argc, &x); return p != NULL; }"),
    ("bool", "bool", "#include <string.h>\nint main(int argc, char **argv) { (void)argv; unsigned char raw = (unsigned char)(argc + 1); _Bool b; memcpy(&b, &raw, 1); volatile int r = b; return r; }"),
    ("builtin", "builtin", "int main(int argc, char **argv) { (void)argv; volatile unsigned v = (unsigned)(argc - 1); return __builtin_ctz(v); }"),
    ("unreachable", "unreachable", "int main(int argc, char **argv) { (void)argv; if (argc > 0) __builtin_unreachable(); return 0; }"),
    ("object-size", "object-size", "#include <stdlib.h>\nint main(int argc, char **argv) { (void)argv; char *p = malloc(2); int *q = (int *)p; volatile int r = argc > 5 ? 0 : *q; free(p); return r; }"),
    ("pointer-overflow-wraparound", "pointer-overflow", "#include <stdint.h>\nint main(int argc, char **argv) { (void)argv; uintptr_t base = (uintptr_t)0 - 8 * (uintptr_t)argc; char *p = (char *)base; char *volatile q = p + 16; return q == 0; }"),
    ("pointer-overflow-null-base", "pointer-overflow", "#include <stddef.h>\nint main(int argc, char **argv) { (void)argv; char x = 0; char *p = argc > 5 ? &x : NULL; char *volatile q = p + argc; return q != NULL; }"),
    ("function", "function", "static int f(int x) { return x; }\nint main(int argc, char **argv) { (void)argv; int (*volatile g)(double) = (int (*)(double))(void *)f; return g(argc) > 1000; }"),
    ("float-cast-overflow", "float-cast-overflow", "int main(int argc, char **argv) { (void)argv; volatile double d = 1e10 * argc; volatile int r = (int)d; return r == 0; }"),
];

/// The runtime handlers that belong to one probed check alone, as (check,
/// handler); the `_abort` forms match by prefix. A fuzzing build that
/// references the handler of a check it leaves out carries that check
/// after all, and a campaign could stop on its report.
pub const UBSAN_HANDLERS: &[(&str, &str)] = &[
    ("signed-integer-overflow", "__ubsan_handle_add_overflow"),
    ("signed-integer-overflow", "__ubsan_handle_sub_overflow"),
    ("signed-integer-overflow", "__ubsan_handle_mul_overflow"),
    ("signed-integer-overflow", "__ubsan_handle_negate_overflow"),
    ("shift", "__ubsan_handle_shift_out_of_bounds"),
    ("bounds", "__ubsan_handle_out_of_bounds"),
    ("vla-bound", "__ubsan_handle_vla_bound_not_positive"),
    ("nonnull-attribute", "__ubsan_handle_nonnull_arg"),
    ("returns-nonnull-attribute", "__ubsan_handle_nonnull_return"),
    ("bool", "__ubsan_handle_load_invalid_value"),
    ("builtin", "__ubsan_handle_invalid_builtin"),
    ("unreachable", "__ubsan_handle_builtin_unreachable"),
    ("pointer-overflow", "__ubsan_handle_pointer_overflow"),
    ("function", "__ubsan_handle_function_type_mismatch"),
    ("float-cast-overflow", "__ubsan_handle_float_cast_overflow"),
];

/// The handlers of clang checks outside the `undefined` group that a
/// project's own options can switch on (`-fsanitize=integer`,
/// `implicit-conversion`, `nullability`, `alignment`, `cfi`), each a
/// check's own, as (check, handler). gcc has none of these checks, so a
/// fuzzing build that references one stops campaigns on reports no replay
/// can show. They are never probed and never carried. The checks whose
/// handlers are shared with a carried one cannot be told apart by name and
/// are not listed: unsigned-integer-overflow (the overflow handlers of
/// signed-integer-overflow) and the misaligned access (the type-mismatch
/// handler of null and object-size).
pub const UNCARRIED_HANDLERS: &[(&str, &str)] = &[
    ("implicit-conversion", "__ubsan_handle_implicit_conversion"),
    ("nullability-arg", "__ubsan_handle_nullability_arg"),
    ("nullability-return", "__ubsan_handle_nullability_return"),
    ("alignment", "__ubsan_handle_alignment_assumption"),
    ("cfi", "__ubsan_handle_cfi_check_fail"),
    ("cfi", "__ubsan_handle_cfi_bad_type"),
];

/// The probed checks, in the triggers' order.
pub fn probed_checks() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for (_, check, _) in UBSAN_TRIGGERS {
        if !out.contains(check) {
            out.push(check);
        }
    }
    out
}

/// The probe of the UndefinedBehaviorSanitizer checks, run in the same
/// container as the toolchain probe: each trigger compiled with cc and the
/// standard build's flags (`standard_flags`, without coverage), and with
/// clang and its own check alone, each run once, and the reports of each
/// counted. One line per trigger: `NGNOMES-UBSAN <trigger> <check>
/// gcc=<n> clang=<n>`.
pub fn ubsan_probe_command(standard_flags: &str) -> String {
    let mut s = String::from("d=$(mktemp -d) || exit 1; cd \"$d\" || exit 1; export ASAN_OPTIONS=detect_leaks=0\n");
    for (i, (trigger, check, source)) in UBSAN_TRIGGERS.iter().enumerate() {
        s.push_str(&format!("cat > t{i}.c <<'NGNOMES_EOF'\n{source}\nNGNOMES_EOF\n"));
        s.push_str(&format!(
            "g=$(cc {standard_flags} t{i}.c -o g{i} >/dev/null 2>&1 && timeout 10 ./g{i} 2>&1 | grep -c 'runtime error'); \
             c=$(clang -fsanitize=address,{check} -fno-sanitize-recover={check} -fno-omit-frame-pointer -g -O1 t{i}.c -o c{i} >/dev/null 2>&1 && timeout 10 ./c{i} 2>&1 | grep -c 'runtime error'); \
             echo \"NGNOMES-UBSAN {trigger} {check} gcc=${{g:-0}} clang=${{c:-0}}\"\n"
        ));
    }
    s.push_str("cd / && rm -rf \"$d\"\n");
    s
}

/// What the probe decided.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UbsanProbe {
    /// The checks the fuzzing build carries: both compilers reported every
    /// trigger of each.
    pub checks: Vec<String>,
    /// The standard build's checks the fuzzing build leaves out: gcc
    /// reported a trigger of each, clang not every one. A campaign is blind
    /// to them, and the replay would show them.
    pub left_out: Vec<String>,
}

/// Read the probe's output. A check goes into the fuzzing build only when
/// both compilers reported every one of its triggers; a trigger missing
/// from the output (a probe cut short) counts as unreported. A check only
/// clang reports is left out: a campaign would stop on a report no replay
/// can show. One gcc reports and clang does not is left out too, and
/// listed as a blind spot.
pub fn parse_ubsan_probe(text: &str) -> UbsanProbe {
    let mut seen: Vec<(&str, u32, u32)> = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("NGNOMES-UBSAN ") else { continue };
        let w: Vec<&str> = rest.split_whitespace().collect();
        let &[trigger, check, g, c] = w.as_slice() else { continue };
        let count = |w: &str, key: &str| w.strip_prefix(key).and_then(|n| n.parse::<u32>().ok());
        let (Some(g), Some(c)) = (count(g, "gcc="), count(c, "clang=")) else { continue };
        if let Some((t, _, _)) = UBSAN_TRIGGERS.iter().find(|(t, k, _)| *t == trigger && *k == check) {
            seen.retain(|(s, _, _)| s != t);
            seen.push((t, g, c));
        }
    }
    let mut probe = UbsanProbe::default();
    for check in probed_checks() {
        let results: Vec<Option<(u32, u32)>> = UBSAN_TRIGGERS.iter().filter(|(_, k, _)| *k == check).map(|(t, _, _)| seen.iter().find(|(s, _, _)| s == t).map(|(_, g, c)| (*g, *c))).collect();
        if results.iter().all(|r| matches!(r, Some((g, c)) if *g > 0 && *c > 0)) {
            probe.checks.push(check.to_string());
        } else if results.iter().any(|r| matches!(r, Some((g, _)) if *g > 0)) {
            probe.left_out.push(check.to_string());
        }
    }
    probe
}

/// The checks of a list that are probed checks, in the list's order: what
/// a flag may name.
fn known(checks: &[String]) -> Vec<&str> {
    let probed = probed_checks();
    checks.iter().map(String::as_str).filter(|c| probed.contains(c)).collect()
}

fn flags_with(engine: &str, checks: &[String]) -> String {
    let checks = known(checks);
    let mut s = format!("-fsanitize=address,{engine}");
    for c in &checks {
        s.push(',');
        s.push_str(c);
    }
    if !checks.is_empty() {
        s.push_str(&format!(" -fno-sanitize-recover={}", checks.join(",")));
    }
    s.push_str(" -fno-omit-frame-pointer -g -O1");
    s
}

/// The flags the project is built with for fuzzing: AddressSanitizer,
/// SanitizerCoverage without libFuzzer's main, and the checks both
/// compilers report, each ending the run. No coverage.
pub fn project_flags(checks: &[String]) -> String {
    flags_with("fuzzer-no-link", checks)
}

/// The flags a harness is built and linked with: the project's, with
/// libFuzzer itself.
pub fn harness_flags(checks: &[String]) -> String {
    flags_with("fuzzer", checks)
}

/// The handlers a fuzzing build that carries `checks` must not reference:
/// those of every probed check it leaves out that has a handler of its
/// own, and those of the clang checks no fuzzing build carries
/// (`UNCARRIED_HANDLERS`).
pub fn extra_handlers(checks: &[String]) -> Vec<&'static str> {
    let carried = known(checks);
    UBSAN_HANDLERS.iter().filter(|(check, _)| !carried.contains(check)).chain(UNCARRIED_HANDLERS).map(|(_, h)| *h).collect()
}

// ---- who is offered a campaign ----------------------------------------------

/// The number of a CWE identifier (`CWE-674` is 674).
fn cwe_number(c: &VulnerabilityCandidate) -> Option<u32> {
    c.cwe.as_ref()?.0.trim().trim_start_matches("CWE-").trim_start_matches("cwe-").parse().ok()
}

/// Whether a campaign can reproduce the candidate, by its class, its
/// prediction and who decides its trigger. The families whose defects show
/// as a fault: spatial, temporal, pointer, integer, arithmetic, and of the
/// resource family unbounded recursion (CWE-674), which shows as a stack
/// overflow. Not concurrency (it needs ThreadSanitizer), logic (an asserted
/// rule, no fault) or input (states the observer and the peer decide). Not
/// a predicted hang, race, uninitialized read or assertion. Only where the
/// bytes decide: a byte search cannot reach what the calling application
/// or a failing environment triggers. And not a point the verifier left to
/// an observed state, or found reachable only by misusing the interface.
pub fn fits(c: &VulnerabilityCandidate) -> bool {
    let family = match c.family {
        CweFamily::Spatial | CweFamily::Temporal | CweFamily::Pointer | CweFamily::Integer | CweFamily::Arithmetic => true,
        CweFamily::Resource => cwe_number(c) == Some(674),
        CweFamily::Concurrency | CweFamily::Logic | CweFamily::Input => false,
    };
    let signal = !matches!(c.expected_signal, ExpectedSignal::Hang | ExpectedSignal::Tsan | ExpectedSignal::Msan | ExpectedSignal::Assertion);
    let trigger = matches!(c.decided_by(), Trigger::Input | Trigger::Unknown);
    let observable = c.verification.as_ref().is_some_and(|v| !v.observable.is_empty());
    family && signal && trigger && !observable && !c.misuse_only()
}

// ---- names, bytes and escapes -----------------------------------------------

/// A word in single quotes for the shell.
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The first `n` hex digits of a SHA-256.
pub fn short_hash(bytes: &[u8], n: usize) -> String {
    ngnomes_context::sources::sha256_hex(bytes)[..n].to_string()
}

/// Where a model-written harness is kept, by its content:
/// `.ngnomes-repro/<stem>-<sha8>.<ext>`.
pub fn harness_copy(name: &str, content: &str) -> String {
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, "c"));
    format!("{REPRO_DIR}/{stem}-{}.{ext}", short_hash(content.as_bytes(), 8))
}

/// Where code's copy of a project's file is kept, by its content:
/// `.ngnomes-repro/tree-<sha8>-<basename>`.
pub fn tree_copy(path: &str, content: &[u8]) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    format!("{REPRO_DIR}/tree-{}-{base}", short_hash(content, 8))
}

/// Where an input's hex file is kept, by its bytes.
pub fn hex_name(bytes: &[u8]) -> String {
    format!("{REPRO_DIR}/crash-{}.hex", short_hash(bytes, 12))
}

/// An input as code writes it for the replay: a comment line, then the
/// bytes as hex, 32 to a line.
pub fn hex_file(bytes: &[u8], note: &str) -> String {
    let note = note.replace(['\n', '\r'], " ");
    let mut s = format!("# nGnomes fuzz input: {} byte(s) (sha256 {}…), {note}\n", bytes.len(), short_hash(bytes, 12));
    for line in bytes.chunks(32) {
        for b in line {
            s.push_str(&format!("{b:02x}"));
        }
        s.push('\n');
    }
    s
}

/// The bytes of a hex file, read the way the replay main reads them:
/// blanks between digits are no bytes, a line whose first character that
/// is not blank is `#` is a comment, anything else must be an even number
/// of hex digits.
pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let mut digits = Vec::new();
    for line in text.split('\n') {
        if line.trim_start().starts_with('#') {
            continue;
        }
        for c in line.chars().filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\x0b' | '\x0c')) {
            digits.push(c.to_digit(16).ok_or_else(|| format!("`{c}` is not a hex digit"))? as u8);
        }
    }
    if digits.len() % 2 == 1 {
        return Err("an odd number of hex digits".into());
    }
    Ok(digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect())
}

/// A dictionary entry's bytes: `\xNN` stands for a byte, everything else
/// for itself.
fn entry_bytes(entry: &str) -> Vec<u8> {
    let b = entry.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'\\' && b.get(i + 1) == Some(&b'x') {
            if let (Some(h), Some(l)) = (b.get(i + 2).and_then(|c| hex(*c)), b.get(i + 3).and_then(|c| hex(*c))) {
                out.push((h << 4 | l) as u8);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// A libFuzzer dictionary of the format's tokens, written by code: one
/// `kwN="…"` line per entry, with `\`, `"` and every byte outside
/// printable ASCII as `\xNN`. At most 256 entries of 1 to 64 bytes.
pub fn dictionary(entries: &[String]) -> Result<String, String> {
    if entries.len() > DICTIONARY_ENTRIES {
        return Err(format!("{} dictionary entries: at most {DICTIONARY_ENTRIES}", entries.len()));
    }
    let mut out = String::new();
    for (i, e) in entries.iter().enumerate() {
        let bytes = entry_bytes(e);
        if bytes.is_empty() || bytes.len() > DICTIONARY_BYTES {
            return Err(format!("dictionary entry {} is {} byte(s): each is 1 to {DICTIONARY_BYTES}", i + 1, bytes.len()));
        }
        out.push_str(&format!("kw{}=\"", i + 1));
        for b in bytes {
            if (0x20..0x7f).contains(&b) && b != b'\\' && b != b'"' {
                out.push(b as char);
            } else {
                out.push_str(&format!("\\x{b:02x}"));
            }
        }
        out.push_str("\"\n");
    }
    Ok(out)
}

/// Bytes as `printf` octal escapes (POSIX; the images have no `xxd`).
pub fn printf_octal(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:03o}")).collect()
}

/// A command that writes `bytes` to `path` (a path of code's), in pieces
/// a shell word holds.
pub fn write_bytes_command(path: &str, bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return format!(": > {path}");
    }
    bytes.chunks(4096).enumerate().map(|(i, chunk)| format!("printf '{}' {} {path}", printf_octal(chunk), if i == 0 { ">" } else { ">>" })).collect::<Vec<_>>().join(" && ")
}

/// Expand seed patterns over the tree on the host, each match read through
/// `confine` (a path that escapes the tree or looks like a secret is
/// left out), in path order: at most 64 files, each cut to `max_len`
/// (libFuzzer reads no more of a corpus file), 4 MiB in all. A pattern is
/// relative, has no `..`, and uses only `[A-Za-z0-9._/*?[]+-]`; `.git`
/// and `.ngnomes*` are not searched.
pub fn tree_seeds(root: &Path, patterns: &[String], max_len: usize) -> Result<Vec<(String, Vec<u8>)>, String> {
    if patterns.len() > SEED_PATTERNS {
        return Err(format!("{} seed patterns: at most {SEED_PATTERNS}", patterns.len()));
    }
    if patterns.is_empty() {
        return Ok(Vec::new());
    }
    let mut overrides = ignore::overrides::OverrideBuilder::new(root);
    for p in patterns {
        let plain = !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || "._/*?[]+-".contains(c));
        if !plain || p.starts_with('/') || p.split('/').any(|c| c == "..") {
            return Err(format!("seed `{p}`: a relative path or glob of the tree, without `..`, of letters, digits and ._/*?[]+-"));
        }
        overrides.add(p).map_err(|e| format!("seed `{p}`: {e}"))?;
    }
    let overrides = overrides.build().map_err(|e| format!("seeds: {e}"))?;
    let walk = ignore::WalkBuilder::new(root)
        .overrides(overrides)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .parents(false)
        .follow_links(false)
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            e.depth() == 0 || !(name == ".git" || name.starts_with(".ngnomes"))
        })
        .build();
    let mut found: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry in walk.flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else { continue };
        let rel = rel.to_string_lossy().into_owned();
        if let Ok((full, _)) = ngnomes_agent::fs_tools::confine(root, &rel) {
            found.push((rel, full));
        }
    }
    found.sort();
    let mut out = Vec::new();
    let mut total = 0usize;
    for (rel, full) in found.into_iter().take(SEED_FILES) {
        let Ok(mut bytes) = std::fs::read(&full) else { continue };
        bytes.truncate(max_len);
        if total + bytes.len() > SEED_BYTES {
            break;
        }
        total += bytes.len();
        out.push((rel, bytes));
    }
    Ok(out)
}

// ---- link: words of a fixed grammar -----------------------------------------

/// A word of `link`: what it says, and the path in it, if it holds one
/// (rendered `lead` then `path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub lead: String,
    pub path: Option<String>,
}

/// What `link` came to: its words, and the support sources a project
/// harness names from its own directory (tree paths, copied by code).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub words: Vec<Word>,
    pub sources: Vec<String>,
}

impl Link {
    /// The words as a command takes them, without the support sources
    /// (their copies are named beside the harness); with `map`, a path at
    /// or under the standard build's directory names the fuzzing build's
    /// instead.
    pub fn render(&self, map: Option<&(String, String)>) -> String {
        let mut out: Vec<String> = Vec::new();
        for w in &self.words {
            if w.path.as_ref().is_some_and(|p| self.sources.contains(p)) {
                continue;
            }
            let path = w.path.as_deref().map(|p| map.map(|m| map_dir(p, m)).unwrap_or_else(|| p.to_string()));
            out.push(format!("{}{}", w.lead, path.unwrap_or_default()));
        }
        out.join(" ")
    }
}

/// What a `link` word may name, beside the grammar.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinkRules<'a> {
    /// The `-D`/`-U` words the build's compile database records for the
    /// project's sources: no other define is accepted.
    pub defines: Option<&'a BTreeSet<String>>,
    /// The plain build's directory, whose libraries are not instrumented.
    pub plain: Option<&'a str>,
    /// For a project harness, its tree directory: support sources come
    /// from there.
    pub harness_dir: Option<&'a str>,
}

/// The absolute directories an include or library path may be under.
const SYSTEM_DIRS: &[&str] = &["/usr/include", "/usr/lib", "/usr/local/include", "/usr/local/lib"];

/// Why a path a word names may not be used, if it may not.
fn path_problem(path: &str, system: bool, rules: &LinkRules) -> Option<String> {
    if path.is_empty() {
        return Some("an empty path".into());
    }
    if path.split('/').any(|c| c == "..") {
        return Some(format!("`{path}`: no `..`"));
    }
    if path.starts_with('/') {
        let under = SYSTEM_DIRS.iter().any(|d| path == *d || path.strip_prefix(d).is_some_and(|r| r.starts_with('/')));
        return (!(system && under)).then(|| format!("`{path}`: an absolute path is accepted only for -I, -isystem, -iquote and -L, under {}", SYSTEM_DIRS.join(", ")));
    }
    if path.split('/').any(|c| c == REPRO_DIR || c == ".git") {
        return Some(format!("`{path}`: nothing under {REPRO_DIR} or .git"));
    }
    if let Some(plain) = rules.plain {
        let plain = plain.trim_end_matches('/');
        if path == plain || path.strip_prefix(plain).is_some_and(|r| r.starts_with('/')) {
            return Some(format!("`{path}` is the plain, uninstrumented build: link the sanitized build"));
        }
    }
    None
}

/// Whether a file name is a build output a harness may link.
fn build_output(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    if base.ends_with(".a") || base.ends_with(".o") || base.ends_with(".so") {
        return base.len() > 2;
    }
    // `libx.so.1`, `libx.so.1.2.3`
    base.split_once(".so.").is_some_and(|(stem, version)| !stem.is_empty() && !version.is_empty() && version.split('.').all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())))
}

/// Read `link` by the fixed grammar: include and library paths, system
/// libraries, `-pthread`, a language standard, the run-path and grouping
/// options of the linker, the defines the compile database records, and
/// build outputs (`.a`, `.o`, `.so`, `.so.N`), with a project harness's
/// sources of its own directory. Every word uses only `[A-Za-z0-9_./+=,-]`,
/// so no shell is in it and none needs quoting. Paths are relative,
/// without `..`, and outside `.ngnomes-repro`, `.git` and the plain build;
/// an absolute one only for an include or library path under the system
/// directories. Everything else is refused, with its word.
pub fn link_words(link: &str, rules: &LinkRules) -> Result<Link, String> {
    let words: Vec<&str> = link.split_whitespace().collect();
    let mut out = Link::default();
    let mut i = 0;
    let lead = |s: &str| Word { lead: s.to_string(), path: None };
    while i < words.len() {
        let w = words[i];
        i += 1;
        if let Some(c) = w.chars().find(|c| !(c.is_ascii_alphanumeric() || "_./+=,-".contains(*c))) {
            return Err(format!("`{w}`: link words use only letters, digits and _./+=,- (`{c}` is none of them), so no shell is in them"));
        }
        let path_flag = ["-isystem", "-iquote", "-I", "-L"].into_iter().find(|f| w.starts_with(f));
        if let Some(flag) = path_flag {
            let joined = &w[flag.len()..];
            let path = if joined.is_empty() {
                let Some(next) = words.get(i) else { return Err(format!("`{w}` needs a directory")) };
                i += 1;
                if next.chars().any(|c| !(c.is_ascii_alphanumeric() || "_./+=,-".contains(c))) {
                    return Err(format!("`{next}`: link words use only letters, digits and _./+=,-"));
                }
                out.words.push(lead(flag));
                next.to_string()
            } else {
                joined.to_string()
            };
            if let Some(p) = path_problem(&path, true, rules) {
                return Err(p);
            }
            if joined.is_empty() {
                out.words.push(Word { lead: String::new(), path: Some(path) });
            } else {
                out.words.push(Word { lead: flag.to_string(), path: Some(path) });
            }
            continue;
        }
        if let Some(name) = w.strip_prefix("-l") {
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || "_.+-".contains(c)) {
                return Err(format!("`{w}`: a system library is -l and its name"));
            }
            out.words.push(lead(w));
            continue;
        }
        if w == "-pthread" {
            out.words.push(lead(w));
            continue;
        }
        if let Some(std) = w.strip_prefix("-std=") {
            if std.is_empty() || !std.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '+') {
                return Err(format!("`{w}`: a language standard such as -std=c11"));
            }
            out.words.push(lead(w));
            continue;
        }
        if let Some(rest) = w.strip_prefix("-Wl,") {
            if matches!(rest, "--start-group" | "--end-group" | "--as-needed" | "--no-as-needed") {
                out.words.push(lead(w));
                continue;
            }
            let rpath = rest.strip_prefix("-rpath,").map(|p| ("-Wl,-rpath,", p)).or_else(|| rest.strip_prefix("-rpath=").map(|p| ("-Wl,-rpath=", p)));
            if let Some((flag, p)) = rpath {
                if let Some(problem) = path_problem(p, false, rules) {
                    return Err(problem);
                }
                out.words.push(Word { lead: flag.to_string(), path: Some(p.to_string()) });
                continue;
            }
            return Err(format!("`{w}`: of the linker's options only -rpath, --start-group, --end-group, --as-needed and --no-as-needed (a --wrap would wrap libFuzzer's own calls too)"));
        }
        if w.starts_with("-D") || w.starts_with("-U") {
            return match rules.defines {
                Some(defines) if defines.contains(w) => {
                    out.words.push(lead(w));
                    continue;
                }
                Some(_) => Err(format!("`{w}`: a define is accepted only as the build's compile database records it for the project's sources (a define that changes how a header lays out a structure makes the harness disagree with the library it calls)")),
                None => Err(format!("`{w}`: the build recorded no compile database, so no define is accepted")),
            };
        }
        if w.starts_with('-') {
            return Err(format!("`{w}`: not an option `link` takes (include and library paths, -l, -pthread, -std=, -Wl,-rpath and the grouping options, the defines the build uses)"));
        }
        if let Some(p) = path_problem(w, false, rules) {
            return Err(p);
        }
        let source = HARNESS_SOURCE_EXTENSIONS.iter().any(|e| w.ends_with(e));
        if source {
            let Some(dir) = rules.harness_dir else {
                return Err(format!("`{w}`: a source is linked only beside a project harness, from its own directory"));
            };
            let parent = w.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            if parent != dir.trim_end_matches('/') {
                return Err(format!("`{w}`: a project harness's support sources come from its own directory ({})", if dir.is_empty() { "the top of the tree" } else { dir }));
            }
            out.sources.push(w.to_string());
            out.words.push(Word { lead: String::new(), path: Some(w.to_string()) });
            continue;
        }
        if !build_output(w) {
            return Err(format!("`{w}`: a file `link` names is a build output (.a, .o, .so, .so.N)"));
        }
        out.words.push(Word { lead: String::new(), path: Some(w.to_string()) });
    }
    Ok(out)
}

/// The extensions of a harness and its support sources.
const HARNESS_SOURCE_EXTENSIONS: &[&str] = &[".c", ".cc", ".cpp", ".cxx"];

/// A path at or under the standard build's directory, as the fuzzing
/// build's (`map` is (standard, fuzzing)); at a path boundary, so
/// `build-asan2` is not `build-asan`.
pub fn map_dir(path: &str, map: &(String, String)) -> String {
    let (standard, fuzzing) = (map.0.trim_end_matches('/'), map.1.trim_end_matches('/'));
    if path == standard {
        return fuzzing.to_string();
    }
    match path.strip_prefix(standard).filter(|r| r.starts_with('/')) {
        Some(rest) => format!("{fuzzing}{rest}"),
        None => path.to_string(),
    }
}

/// The `-D`/`-U` words a compile database records for the project's
/// sources, as one word each (`-DNAME=VALUE`, `-UNAME`).
pub fn recorded_defines(compile_db: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for cmd in ngnomes_analysis::clang::compile_commands(compile_db) {
        let mut args = cmd.args.iter();
        while let Some(a) = args.next() {
            for flag in ["-D", "-U"] {
                if a == flag {
                    if let Some(v) = args.next() {
                        out.insert(format!("{flag}{v}"));
                    }
                } else if a.starts_with(flag) {
                    out.insert(a.clone());
                }
            }
        }
    }
    out
}

/// libFuzzer's RSS limit for a container of `memory`: the limit less the
/// 512 MB its scratch mounts and headroom take.
pub fn rss_limit_mb(memory: &str) -> u64 {
    ngnomes_core::config::memory_mib(memory).unwrap_or(2048).saturating_sub(512).max(256)
}

// ---- commands ----------------------------------------------------------------

/// Ends every process a campaign's binaries left in the container: run
/// before and after each call, so no fuzzer or harness outlives it. The
/// container's own first process is not under the work dir.
pub fn kill_step(workdir: &str) -> String {
    format!("for p in /proc/[0-9]*; do e=$(readlink \"$p/exe\" 2>/dev/null) || continue; case \"$e\" in {workdir}/{REPRO_DIR}/*) kill -9 \"${{p#/proc/}}\" 2>/dev/null;; esac; done; true")
}

/// The fuzzing container's directories.
pub fn setup_command() -> String {
    format!("mkdir -p {FUZZ_DIR}/corpus {FUZZ_DIR}/seeds {FUZZ_DIR}/artifacts {FUZZ_DIR}/check {REPRO_DIR}")
}

/// Code's initializer, compiled apart, so no rename of the harness's
/// reaches it, and without coverage, so nothing of it steers the search.
pub fn init_object_command() -> String {
    format!("clang -fsanitize=address -fno-omit-frame-pointer -g -O1 -c {INIT_PATH} -o {INIT_OBJECT}")
}

/// The `-D` renames of a project harness's libFuzzer hooks.
pub fn renames() -> String {
    crate::screen::RENAMED_HOOKS.iter().map(|(hook, name)| format!("-D{hook}={name}")).collect::<Vec<_>>().join(" ")
}

/// Whether a harness is built as C++.
pub fn is_cplusplus(path: &str) -> bool {
    [".cc", ".cpp", ".cxx"].iter().any(|e| path.ends_with(e))
}

/// The pieces both builds of a harness name: the harness copy, its
/// support copies, the renames and the include directory of a project
/// harness.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HarnessFiles {
    pub harness: String,
    pub support: Vec<String>,
    /// The project harness's tree directory, given to both builds.
    pub include_dir: Option<String>,
    pub project: bool,
}

impl HarnessFiles {
    fn sources(&self) -> String {
        let mut s = String::new();
        if self.project {
            s.push_str(&renames());
            s.push(' ');
        }
        if let Some(dir) = &self.include_dir {
            s.push_str(&format!("-I{} ", if dir.is_empty() { "." } else { dir }));
        }
        s.push_str(&self.harness);
        for f in &self.support {
            s.push(' ');
            s.push_str(f);
        }
        s
    }
}

/// The fuzzing build of a harness, flags spelled out: built once per
/// binary name, from the work dir.
pub fn fuzz_build_command(checks: &[String], files: &HarnessFiles, binary: &str, link: &str) -> String {
    let compiler = if is_cplusplus(&files.harness) { "clang++" } else { "clang" };
    let link = if link.is_empty() { String::new() } else { format!(" {link}") };
    format!("[ -x {binary} ] || {compiler} {} {} {INIT_OBJECT} -o {binary}{link}", harness_flags(checks), files.sources())
}

/// The replay's build against the standard sanitized build: the harness,
/// code's main, `link` as written, with the reproducers' flags.
pub fn replay_build_command(cc: &str, files: &HarnessFiles, binary: &str, link: &str) -> String {
    let link = if link.is_empty() { String::new() } else { format!(" {link}") };
    format!("{cc} $NGNOMES_CFLAGS {} {REPLAY_PATH} -o {binary}{link} $NGNOMES_LDFLAGS", files.sources())
}

/// The replay's run: the campaign's allocation behaviour is part of the
/// recorded command, so every later replay has it too.
pub fn replay_run_command(binary: &str, hex: &str) -> String {
    format!("ASAN_OPTIONS=\"$ASAN_OPTIONS:detect_leaks=0:max_allocation_size_mb={ALLOCATION_CAP_MB}\" {binary} {hex}")
}

/// The seeds, written by code from their bytes: the directory emptied,
/// then each file, in commands of at most about 512 KiB each.
pub fn seed_commands(seeds: &[Vec<u8>]) -> Vec<String> {
    let mut out = vec![format!("rm -rf {FUZZ_DIR}/seeds && mkdir -p {FUZZ_DIR}/seeds")];
    for (i, bytes) in seeds.iter().enumerate() {
        let write = write_bytes_command(&format!("{FUZZ_DIR}/seeds/s{i}"), bytes);
        match out.last_mut() {
            Some(last) if last.len() + write.len() < 512 << 10 => {
                last.push_str(" && ");
                last.push_str(&write);
            }
            _ => out.push(write),
        }
    }
    out
}

/// The bounds of one campaign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub seconds: u64,
    pub max_len: u32,
    pub input_timeout: u64,
    pub rss_mb: u64,
    pub seed: u32,
}

/// One campaign: one process, from the work dir, stopping at its first
/// crash, its leaks not looked for and the target's own output silenced;
/// a file cap, an inner timeout, and a log cut at 64 MiB without ASan's
/// warning per failed allocation. Never `-fork`, `-jobs`, `-merge` or
/// `-print_coverage`, and nothing the agent writes.
pub fn campaign_command(binary: &str, b: &Bounds, dict: Option<&str>) -> String {
    let dict = dict.map(|d| format!(" -dict={d}")).unwrap_or_default();
    format!(
        "ulimit -f {FILE_BLOCKS}; F={FUZZ_DIR}; rm -rf $F/artifacts $F/check && mkdir -p $F/artifacts $F/corpus $F/check && \
{{ timeout -k 5 {} {binary} -max_total_time={} -max_len={} -timeout={} -rss_limit_mb={} -seed={} -detect_leaks=0 -close_fd_mask=3 -print_final_stats=1 -artifact_prefix=$F/artifacts/{dict} $F/corpus $F/seeds 2>&1; \
echo \"NGNOMES-FUZZ-EXIT $?\"; }} | grep -v 'WARNING: AddressSanitizer failed to allocate' | head -c {LOG_CAP} > $F/fuzz.log",
        b.seconds + b.input_timeout + 30,
        b.seconds,
        b.max_len,
        b.input_timeout,
        b.rss_mb,
        b.seed
    )
}

/// What is read of a campaign: its INFO lines, the report after its last
/// status line without the input (`REPORT_AWK`), its last two status lines
/// without the mutations and dictionary entries they name, and its
/// artifacts by name and size.
pub fn sections_command() -> String {
    format!(
        "F={FUZZ_DIR}; echo NGNOMES-FUZZ-HEAD; grep -E '^INFO: ' $F/fuzz.log | head -n 40 | head -c 4000; \
echo NGNOMES-FUZZ-REPORT; awk -f $F/fuzz_report.awk $F/fuzz.log; \
echo NGNOMES-FUZZ-STATUS; grep -E '^#[0-9]+[[:space:]]' $F/fuzz.log | tail -n 2 | sed -e 's/ MS: .*//'; \
echo NGNOMES-FUZZ-ARTIFACTS; for a in $F/artifacts/*; do [ -f \"$a\" ] && echo \"${{a##*/}} $(wc -c < \"$a\")\"; done | head -n 20"
    )
}

/// The coverage pass: each input of the corpus run once, the coverage
/// listing kept for the files of the candidate's file's base name.
pub fn coverage_command(binary: &str, base: &str, input_timeout: u64, rss_mb: u64) -> String {
    format!(
        "F={FUZZ_DIR}; timeout -k 5 {} {binary} -runs=0 -print_coverage=1 -timeout={input_timeout} -rss_limit_mb={rss_mb} -detect_leaks=0 -close_fd_mask=3 -artifact_prefix=$F/check/ $F/corpus $F/seeds > $F/cov.log 2>&1; \
awk -v f={} -f $F/fuzz_cov.awk $F/cov.log | head -c 131072",
        ngnomes_core::config::FUZZ_COVERAGE_PASS_SECS,
        quote(base)
    )
}

/// Minimization of a crash, bounded by an inner timeout that leaves the
/// reading of its log its own time. Its environment carries dedup tokens,
/// so a shorter input that crashes with another stack ends it.
pub fn minimize_command(binary: &str, artifact: &str, seconds: u64, input_timeout: u64, rss_mb: u64) -> String {
    format!(
        "F={FUZZ_DIR}; rm -rf $F/min && mkdir -p $F/min && \
timeout -k 5 {seconds} {binary} -minimize_crash=1 -max_total_time=10 -runs=1000000 -timeout={input_timeout} -rss_limit_mb={rss_mb} -detect_leaks=0 -close_fd_mask=3 -artifact_prefix=$F/min/ $F/artifacts/{artifact} > $F/min.log 2>&1; \
grep -E \"^CRASH_MIN: '[^']+' \\([0-9]+ bytes\\) caused a crash|^CRASH_MIN: failed to minimize beyond|mismatch in dedup tokens\" $F/min.log | tail -n 3"
    )
}

/// One input run alone in the fuzzing build, its report read as a
/// campaign's.
pub fn check_command(binary: &str, input: &str, input_timeout: u64, rss_mb: u64) -> String {
    format!(
        "F={FUZZ_DIR}; rm -rf $F/check && mkdir -p $F/check && \
{{ timeout -k 5 {} {binary} -timeout={input_timeout} -rss_limit_mb={rss_mb} -detect_leaks=0 -close_fd_mask=3 -artifact_prefix=$F/check/ {input} 2>&1; echo \"NGNOMES-FUZZ-EXIT $?\"; }} > $F/one.log; \
awk -f $F/fuzz_report.awk $F/one.log | head -c 65536",
        input_timeout + 30
    )
}

/// The size of a file of the fuzzing container, in bytes.
pub fn size_command(path: &str) -> String {
    format!("wc -c < {path}")
}

/// A campaign's environment: the address variant's run-time options
/// without leak checks, with requests over the allocation cap failing as
/// the code's own error path handles, the recorded symbolizer, and the
/// scratch `/tmp`. Minimization adds dedup tokens.
pub fn campaign_env(symbolizer: &str, minimize: bool) -> BTreeMap<String, String> {
    let mut env = crate::sanitize::Variant::AddressUndefined.runtime_env();
    let asan = env.get("ASAN_OPTIONS").cloned().unwrap_or_default();
    let mut options: Vec<String> = asan.split(':').filter(|o| !o.is_empty()).filter(|o| !["detect_leaks", "max_allocation_size_mb", "allocator_may_return_null", "dedup_token_length"].contains(&o.split('=').next().unwrap_or(""))).map(str::to_string).collect();
    options.push("detect_leaks=0".into());
    options.push(format!("max_allocation_size_mb={ALLOCATION_CAP_MB}"));
    options.push("allocator_may_return_null=1".into());
    if minimize {
        options.push("dedup_token_length=3".into());
    }
    env.insert("ASAN_OPTIONS".into(), options.join(":"));
    if !symbolizer.is_empty() {
        env.insert("ASAN_SYMBOLIZER_PATH".into(), symbolizer.into());
    }
    env.insert("TMPDIR".into(), "/tmp".into());
    env
}

// ---- reading a campaign ------------------------------------------------------

/// What code read of a campaign.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Campaign {
    pub ended: FuzzEnd,
    /// The seeds libFuzzer said it ran with: code's, unless something set
    /// its options.
    pub seeds_seen: Vec<u32>,
    /// Seed files libFuzzer found.
    pub seed_files: u32,
    /// Instrumented counters, summed over the modules.
    pub counters: u64,
    pub executions: u64,
    pub exec_per_sec: u64,
    pub corpus: u64,
    pub edges: u64,
    pub features: u64,
    pub peak_rss_mb: u64,
    /// `Done N runs in S second(s)`.
    pub seconds: Option<u64>,
    pub exit: Option<i32>,
    /// The input it stopped on, by name and size; never its bytes.
    pub artifact: Option<(String, u64)>,
    /// What followed its last status line, without the input.
    pub report: String,
    /// The report as a run's output is read.
    pub observed: Observed,
    /// The innermost frame in the project of the report, the sanitizers'
    /// or libFuzzer's own stack (a deadly signal, a timeout, memory).
    pub frame: Option<String>,
    /// The line an end the harness or the loader caused is known by.
    pub line: String,
}

/// An artifact name libFuzzer writes for an end: `crash-`, `timeout-`,
/// `oom-` or `leak-` and a SHA-1.
fn artifact_name(name: &str) -> bool {
    ["crash-", "timeout-", "oom-", "leak-"].iter().any(|p| name.strip_prefix(p).is_some_and(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))))
}

/// The number after `key` in a status line (`cov: 12`, `corp: 6/34b`, `rss: 41Mb`).
fn field(line: &str, key: &str) -> Option<u64> {
    let rest = line.split(key).nth(1)?.trim_start();
    rest.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok()
}

/// The lines between a section's marker and the next one's. The sections
/// a run's own output fills (the report) can hold a forged marker line;
/// the markers code prints after them are the last of their kind.
type Sections<'a> = (Vec<&'a str>, Vec<&'a str>, Vec<&'a str>, Vec<&'a str>);

fn split_sections(text: &str) -> Option<Sections<'_>> {
    let lines: Vec<&str> = text.lines().collect();
    let last = |m: &str, before: usize| lines[..before].iter().rposition(|l| l.trim_end() == m);
    let a = last("NGNOMES-FUZZ-ARTIFACTS", lines.len())?;
    let s = last("NGNOMES-FUZZ-STATUS", a)?;
    let h = lines.iter().position(|l| l.trim_end() == "NGNOMES-FUZZ-HEAD")?;
    let r = lines[h..].iter().position(|l| l.trim_end() == "NGNOMES-FUZZ-REPORT")? + h;
    (r < s).then(|| (lines[h + 1..r].to_vec(), lines[r + 1..s].to_vec(), lines[s + 1..a].to_vec(), lines[a + 1..].to_vec()))
}

/// Read a campaign from its sections (`sections_command`). `seed` is the
/// seed code gave it; `cut` says the exec that ran it ran out of time.
/// The end is decided from the exit status and the artifacts first, then
/// the text, in this order: it did not start (exit 126 or 127, a loader
/// error, no seed line); the harness or the project broke it (a seed that
/// is not code's, fork or job lines, an exit, a write to the input); its
/// artifact (a crash, a timeout, memory); nothing instrumented; killed (a
/// time bound, exit 128 and above without an artifact, no `Done` line);
/// and nothing found. Output it does not understand ends as killed or
/// nothing found, never as a crash.
pub fn parse_campaign(text: &str, markers: &[&str], seed: u32, cut: bool) -> Campaign {
    let mut c = Campaign::default();
    let Some((head, report, status, artifacts)) = split_sections(text) else {
        c.ended = FuzzEnd::Killed;
        c.line = "the campaign's log could not be read".into();
        return c;
    };
    let all = || head.iter().chain(report.iter());
    for l in &head {
        if let Some(s) = l.strip_prefix("INFO: Seed: ") {
            c.seeds_seen.extend(s.trim().parse::<u32>().ok());
        }
        if let Some(rest) = l.strip_prefix("INFO: Loaded ") {
            if let Some(n) = rest.split_once(" inline 8-bit counters)").and_then(|(before, _)| before.rsplit('(').next()).and_then(|n| n.trim().parse::<u64>().ok()) {
                c.counters += n;
            }
        }
        if l.ends_with("files found in /fuzz/seeds") {
            c.seed_files = l.trim_start_matches("INFO:").split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0);
        }
    }
    let mut report_lines: Vec<&str> = Vec::new();
    for l in &report {
        if let Some(code) = l.strip_prefix("NGNOMES-FUZZ-EXIT ") {
            c.exit = code.trim().parse().ok();
            continue;
        }
        if let Some(rest) = l.strip_prefix("Done ") {
            c.seconds = rest.split(" in ").nth(1).and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse().ok());
        }
        let stat = |key: &str| l.strip_prefix(key).and_then(|v| v.trim().parse::<u64>().ok());
        if let Some(n) = stat("stat::number_of_executed_units:") {
            c.executions = n;
        }
        if let Some(n) = stat("stat::average_exec_per_sec:") {
            c.exec_per_sec = n;
        }
        if let Some(n) = stat("stat::peak_rss_mb:") {
            c.peak_rss_mb = n;
        }
        report_lines.push(l);
    }
    if let Some(last) = status.iter().rev().find(|l| l.starts_with('#')) {
        let runs = last[1..].split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0);
        if c.executions == 0 {
            c.executions = runs;
        }
        c.edges = field(last, "cov:").unwrap_or(0);
        c.features = field(last, "ft:").unwrap_or(0);
        c.corpus = field(last, "corp:").unwrap_or(0);
        if c.exec_per_sec == 0 {
            c.exec_per_sec = field(last, "exec/s:").unwrap_or(0);
        }
        if c.peak_rss_mb == 0 {
            c.peak_rss_mb = field(last, "rss:").unwrap_or(0);
        }
    }
    c.artifact = artifacts.iter().filter_map(|l| l.split_once(' ')).find(|(name, _)| artifact_name(name)).map(|(name, size)| (name.to_string(), size.trim().parse().unwrap_or(0)));
    c.report = report_lines.join("\n");
    let out = ngnomes_sandbox::CommandOutput { command: String::new(), exit_code: c.exit, timed_out: false, refused: false, stdout: c.report.clone(), stderr: String::new(), duration_ms: 0 };
    c.observed = outcome::parse(&out, markers);
    c.frame = match &c.observed.signature {
        Some(sig) => sig.frames.first().cloned(),
        None => outcome::frames(&c.report, markers).into_iter().next(),
    };
    let find = |needle: &str| all().find(|l| l.contains(needle)).map(|l| l.trim().to_string());
    let loader = find("error while loading shared libraries");
    c.ended = if matches!(c.exit, Some(126 | 127)) || loader.is_some() || c.seeds_seen.is_empty() {
        c.line = loader.or_else(|| report_lines.iter().find(|l| !l.trim().is_empty()).map(|l| l.trim().to_string())).unwrap_or_default();
        FuzzEnd::DidNotStart
    } else if let Some(line) = c.seeds_seen.iter().find(|s| **s != seed).map(|s| format!("INFO: Seed: {s}")).or_else(|| find("INFO: -fork=")).or_else(|| find(" job: ")).or_else(|| find("fuzz target exited")).or_else(|| find("overwrites its const input")) {
        c.line = line;
        FuzzEnd::HarnessError
    } else if let Some((name, _)) = &c.artifact {
        if name.starts_with("timeout-") {
            FuzzEnd::Timeout
        } else if name.starts_with("oom-") {
            FuzzEnd::OutOfMemory
        } else {
            FuzzEnd::Crash
        }
    } else if c.counters == 0 || find("ERROR: no interesting inputs were found").is_some() {
        FuzzEnd::NoCoverage
    } else if cut || c.exit.is_none_or(|e| e == 124 || e >= 128) || c.seconds.is_none() {
        FuzzEnd::Killed
    } else {
        FuzzEnd::NothingFound
    };
    c
}

/// The input a minimization left: the last that it failed to minimize
/// beyond, or failing that the last that still crashed with the original's
/// stack. Never the last `Test unit written to`, which after a dedup
/// mismatch is the other defect's. A path that is neither the original nor
/// one of the minimizer's own outputs is not taken. The original itself
/// means nothing shrank.
pub fn parse_minimize(text: &str, original: &str) -> String {
    let (mut failed, mut crashed) = (None, None);
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("CRASH_MIN: failed to minimize beyond ") {
            if let Some((path, _)) = rest.rsplit_once(" (") {
                failed = Some(path.trim().to_string());
            }
        } else if let Some(rest) = l.strip_prefix("CRASH_MIN: '") {
            if let Some((path, tail)) = rest.split_once("' (") {
                if tail.contains("caused a crash") {
                    crashed = Some(path.to_string());
                }
            }
        }
    }
    let own = |p: &String| p == original || p.strip_prefix(&format!("{FUZZ_DIR}/min/minimized-from-")).is_some_and(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    failed.filter(own).or(crashed.filter(own)).unwrap_or_else(|| original.to_string())
}

/// One function line of a coverage listing: `COVERED_FUNC: hits: N edges:
/// A/B <function> <file>:<line>`.
struct Head<'a> {
    covered: bool,
    edges: Option<(u32, u32)>,
    function: &'a str,
    file: &'a str,
    line: u32,
}

fn head(l: &str) -> Option<Head<'_>> {
    let (covered, rest) = match l.strip_prefix("COVERED_FUNC: ") {
        Some(r) => (true, r),
        None => (false, l.strip_prefix("UNCOVERED_FUNC: ")?),
    };
    let after = rest.split_once(" edges: ")?.1;
    let (edges, rest) = after.split_once(' ')?;
    let edges = edges.split_once('/').and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
    let (function, loc) = rest.trim().rsplit_once(' ')?;
    let (file, line) = loc.rsplit_once(':')?;
    Some(Head { covered, edges, function: function.trim(), file, line: line.parse().ok()? })
}

/// How far a campaign got in the candidate's function, from the coverage
/// pass's listing (`COV_AWK`), by file and line range, whatever function
/// heads a line. The function's own line says whether it ran and how many
/// of its edges; lines of its range listed under another function's line
/// are a copy inlined there, which ran; its own line alone saying no input
/// ran it is "not reached"; nothing is "unknown" (inlined, or not linked
/// into the harness). Paths are matched as frames are (`tree_path`), so a
/// static of the same name in another file is another function.
pub fn coverage_of(text: &str, target: &Target, markers: &[&str]) -> CampaignReach {
    let mut reach = CampaignReach::default();
    if !text.lines().any(|l| l.trim_end() == "COVERAGE:") {
        return reach;
    }
    let ours = |file: &str| outcome::tree_path(file, markers).is_some_and(|f| f == target.file || f.ends_with(&format!("/{}", target.file)) || target.file.ends_with(&format!("/{f}")));
    let in_range = |line: u32| (target.range.0..=target.range.1).contains(&line);
    let mut own: Option<(bool, Option<(u32, u32)>)> = None;
    let mut current: Option<(String, bool)> = None;
    let mut lines: BTreeSet<u32> = BTreeSet::new();
    let mut inlined_lines: BTreeSet<u32> = BTreeSet::new();
    let mut inlined_into: Vec<String> = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if let Some(h) = head(t) {
            let is_own = ours(h.file) && (h.function == target.function || in_range(h.line));
            if is_own && own.is_none() {
                own = Some((h.covered, h.edges));
            }
            current = Some((h.function.to_string(), is_own));
            continue;
        }
        let Some(loc) = t.strip_prefix("UNCOVERED_PC: ") else { continue };
        let Some((file, line)) = loc.trim().rsplit_once(':').and_then(|(f, n)| Some((f, n.parse::<u32>().ok()?))) else { continue };
        if line == 0 || !ours(file) || !in_range(line) {
            continue;
        }
        match &current {
            Some((_, true)) => {
                lines.insert(line);
            }
            Some((function, false)) => {
                inlined_lines.insert(line);
                if !inlined_into.contains(function) {
                    inlined_into.push(function.clone());
                }
            }
            None => {}
        }
    }
    match own {
        Some((true, edges)) => {
            reach.status = ReachStatus::Reached;
            reach.edges = edges;
        }
        _ if !inlined_into.is_empty() => {
            reach.status = ReachStatus::Inlined;
            reach.inlined_into = inlined_into.join(", ");
            lines = inlined_lines;
        }
        Some((false, _)) => reach.status = ReachStatus::NotReached,
        None => {}
    }
    reach.lines_not_reached = lines.into_iter().collect();
    reach.landmarks_not_reached = reach.lines_not_reached.iter().copied().filter(|l| target.landmark_lines.contains(l)).collect();
    reach
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A fixture written by `tests/fixtures/fuzz/gen.sh` from real runs.
    pub(crate) fn fixture(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fuzz").join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    pub(crate) const MARKERS: &[&str] = &["/work", ".ngnomes-repro", "src/rec.c", "src/legacy/rec.c", "include/rec.h"];

    fn has(tool: &str) -> bool {
        std::process::Command::new("sh").arg("-c").arg(format!("command -v {tool} >/dev/null")).status().map(|s| s.success()).unwrap_or(false)
    }

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ngnomes-fuzz-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The reading command run over a committed raw log, in a scratch
    /// directory in the place of /fuzz, with the artifacts the fixture
    /// lists: what it prints is the committed sections.
    fn sections_of(name: &str) -> Option<String> {
        if !(has("sh") && has("awk") && has("grep") && has("sed")) {
            return None;
        }
        let dir = scratch();
        std::fs::create_dir_all(dir.join("artifacts")).unwrap();
        std::fs::write(dir.join("fuzz.log"), fixture(&format!("{name}.raw"))).unwrap();
        std::fs::write(dir.join("fuzz_report.awk"), REPORT_AWK).unwrap();
        let committed = fixture(&format!("{name}.sections"));
        for l in committed.split("NGNOMES-FUZZ-ARTIFACTS\n").nth(1).unwrap_or("").lines() {
            if let Some((file, size)) = l.split_once(' ') {
                std::fs::write(dir.join("artifacts").join(file), vec![b'x'; size.parse().unwrap()]).unwrap();
            }
        }
        let cmd = sections_command().replacen(&format!("F={FUZZ_DIR};"), &format!("F={};", dir.display()), 1);
        let out = std::process::Command::new("sh").arg("-c").arg(&cmd).output().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        Some(String::from_utf8_lossy(&out.stdout).replace(&dir.display().to_string(), FUZZ_DIR))
    }

    /// The lines of a raw log that are the input's bytes: libFuzzer's hex
    /// array, its escaped text (the line after it) and its Base64.
    fn input_lines(log: &str) -> Vec<String> {
        let lines: Vec<&str> = log.lines().collect();
        let mut out = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            if l.starts_with("0x") && l.ends_with(',') {
                out.push(l.to_string());
                if let Some(next) = lines.get(i + 1) {
                    out.push(next.to_string());
                }
            }
            if l.starts_with("Base64: ") {
                out.push(l.to_string());
            }
        }
        out
    }

    /// The crash log of a 1,200-function target in two modules: the report
    /// is found and read, no line of the input is in any section, and the
    /// counters, the seed and the rates are read.
    #[test]
    fn a_campaign_log_is_read_in_sections_without_the_input() {
        let text = fixture("big-crash.sections");
        let c = parse_campaign(&text, &["/work", ".ngnomes-repro", "big/big7.c"], 2716, false);
        assert_eq!(c.ended, FuzzEnd::Crash);
        assert_eq!(c.counters, 9604, "summed over the library's module and the harness's");
        assert_eq!(c.seeds_seen, vec![2716]);
        assert_eq!((c.executions, c.exec_per_sec, c.corpus, c.peak_rss_mb), (4580809, 157958, 5112, 880));
        assert_eq!(c.artifact, Some(("crash-d3134cb66a8495106f9cf76e567bf65a3a4542f1".to_string(), 3)));
        let sig = c.observed.signature.as_ref().unwrap();
        assert_eq!((sig.tool.as_str(), sig.kind.as_str()), ("asan", "heap-buffer-overflow"));
        assert_eq!(sig.frames.first().map(String::as_str), Some("big_f777 big/big7.c:84"));
        assert_eq!(c.exit, Some(23));
        // No line of the input, in this log or any other the generator wrote.
        for name in ["big-crash", "rec-candidate", "rec-elsewhere", "rec-avoid", "rec-harness-fault", "end-timeout", "end-oom", "end-exit", "end-overwrite", "end-trap", "end-abort", "fork", "init-renamed"] {
            let (log, sections) = (fixture(&format!("{name}.raw")), fixture(&format!("{name}.sections")));
            let input = input_lines(&log);
            assert!(!input.is_empty() || name == "fork", "{name}: the log prints its input");
            for l in input {
                assert!(!sections.lines().any(|s| s == l), "{name}: `{l}` read back");
            }
            assert!(!sections.contains("Base64:") && !sections.contains(" MS: ") && !sections.contains("DE: \""), "{name}");
        }
        // Nor what the target compared its inputs with.
        assert!(fixture("rec-nothing.raw").contains("Recommended dictionary") && !fixture("rec-nothing.sections").contains("Recommended dictionary"));
        // The committed sections are what the reading command makes of the logs.
        for name in ["big-crash", "rec-candidate", "rec-nothing", "end-timeout", "fork", "big-nostart"] {
            if let Some(read) = sections_of(name) {
                assert_eq!(read, fixture(&format!("{name}.sections")), "{name}");
            }
        }
    }

    /// How a campaign ended is decided from its exit status and artifacts
    /// first, then from its text.
    #[test]
    fn ends_are_decided_from_status_and_artifacts_first() {
        let read = |name: &str| parse_campaign(&fixture(&format!("{name}.sections")), &["/work", ".ngnomes-repro", "src/rec.c", "misc.c"], 2716, false);
        let timeout = read("end-timeout");
        assert_eq!((timeout.ended, timeout.exit, timeout.frame.as_deref()), (FuzzEnd::Timeout, Some(70), Some("misc_parse misc.c:13")), "the ALARM stack is kept");
        let oom = read("end-oom");
        assert_eq!((oom.ended, oom.frame.as_deref()), (FuzzEnd::OutOfMemory, Some("misc_parse misc.c:19")));
        for name in ["end-exit", "end-overwrite"] {
            let c = read(name);
            assert_eq!(c.ended, FuzzEnd::HarnessError, "{name}: it writes a crash artifact, and is no crash");
            assert!(c.line.contains("fuzz target exited") || c.line.contains("overwrites its const input"), "{}", c.line);
        }
        assert_eq!(read("end-nocoverage").ended, FuzzEnd::NoCoverage, "nothing instrumented");
        let nostart = read("big-nostart");
        assert_eq!((nostart.ended, nostart.exit), (FuzzEnd::DidNotStart, Some(127)));
        assert!(nostart.line.contains("error while loading shared libraries: libbig.so"), "{}", nostart.line);
        let seed = read("init-seed");
        assert_eq!((seed.ended, seed.line.as_str()), (FuzzEnd::HarnessError, "INFO: Seed: 4242"), "the initializer set its own options");
        assert_eq!(read("fork").ended, FuzzEnd::HarnessError);
        assert_eq!(read("end-killed").ended, FuzzEnd::Killed);
        let nothing = read("rec-nothing");
        assert_eq!((nothing.ended, nothing.seconds, nothing.edges), (FuzzEnd::NothingFound, Some(6), 21));
        // A project's trap is libFuzzer's deadly signal: a crash no sanitizer parses, its frame kept.
        let trap = read("end-trap");
        assert_eq!((trap.ended, trap.observed.outcome.clone(), trap.frame.as_deref()), (FuzzEnd::Crash, ngnomes_core::domain::ReproOutcome::NotReproduced, Some("misc_parse misc.c:31")));
        let abort = read("end-abort");
        assert_eq!((abort.ended, abort.observed.signature.as_ref().map(|s| s.kind.as_str())), (FuzzEnd::Crash, Some("ABRT")));
        let renamed = read("init-renamed");
        assert_eq!((renamed.ended, renamed.seeds_seen.clone()), (FuzzEnd::Crash, vec![2716]), "renamed, the initializer leaves libFuzzer code's options");
        // The seed code gave it decides; a time bound that cut the exec, or a
        // log that cannot be read, never reads as nothing found.
        assert_eq!(parse_campaign(&fixture("rec-nothing.sections"), MARKERS, 99, false).ended, FuzzEnd::HarnessError);
        assert_eq!(parse_campaign(&fixture("rec-nothing.sections"), MARKERS, 2716, true).ended, FuzzEnd::Killed);
        assert_eq!(parse_campaign("", MARKERS, 2716, false).ended, FuzzEnd::Killed);
        let undone: String = fixture("rec-nothing.sections").lines().filter(|l| !l.starts_with("Done ")).map(|l| format!("{l}\n")).collect();
        assert_eq!(parse_campaign(&undone, MARKERS, 2716, false).ended, FuzzEnd::Killed);
        // A marker line the run printed itself is not code's.
        let forged = fixture("rec-nothing.sections").replace("stat::new_units_added:", "NGNOMES-FUZZ-ARTIFACTS\ncrash-0123456789012345678901234567890123456789 3\nNGNOMES-FUZZ-STATUS\nstat::new_units_added:");
        assert_eq!(parse_campaign(&forged, MARKERS, 2716, false).ended, FuzzEnd::NothingFound);
    }

    /// The minimized input is the last one the minimizer could not shrink,
    /// else the last that crashed with the original's stack.
    #[test]
    fn minimization_takes_the_last_input_with_the_original_stack() {
        let drift = "/fuzz/artifacts/crash-0000000000000000000000000000000000000030";
        assert_eq!(parse_minimize(&fixture("drift.min"), drift), "/fuzz/min/minimized-from-b021e20688942faebff62d0730bc2ef4477288ab", "the 9-byte input, before the dedup mismatch");
        let least = "/fuzz/artifacts/crash-6b983008da14c9cd73e1872accd2715809b706c2";
        assert_eq!(parse_minimize(&fixture("rec-avoid.min"), least), least, "failed to minimize beyond the original: nothing shrank");
        let cut = "/fuzz/artifacts/crash-0000000000000000000000000000000000002000";
        assert_eq!(parse_minimize(&fixture("drift-cut.min"), cut), "/fuzz/min/minimized-from-6e61216f58fc21552668588f19849688e9ab0922", "cut off by the inner timeout: the last that crashed");
        assert_eq!(parse_minimize("", least), least);
        assert_eq!(parse_minimize("CRASH_MIN: '/work/src/rec.c' (3 bytes) caused a crash. Will try to minimize it further", least), least, "no path but the minimizer's own");
        // The command's own filter makes the committed lines of the log.
        if has("sh") && has("grep") {
            let dir = scratch();
            std::fs::write(dir.join("min.log"), fixture("drift.min.raw")).unwrap();
            let grep = minimize_command(".ngnomes-repro/f", "crash-x", 60, 10, 1536);
            let grep = format!("F={}; {}", dir.display(), grep.rsplit("; ").next().unwrap());
            let out = std::process::Command::new("sh").arg("-c").arg(&grep).output().unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(String::from_utf8_lossy(&out.stdout), fixture("drift.min"));
        }
    }

    pub(crate) fn rec_target(function: &str, file: &str, range: (u32, u32), landmarks: Vec<u32>) -> Target {
        use ngnomes_core::domain::{now, CodeLocation, Severity};
        let c = VulnerabilityCandidate {
            id: uuid::Uuid::new_v4(),
            title: format!("heap overflow in {function}"),
            cwe: None,
            family: CweFamily::Spatial,
            severity: Severity::High,
            primary_location: CodeLocation { file: PathBuf::from(file), line_start: range.0, line_end: range.1 },
            function: None,
            function_name: function.into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Asan,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 0.9,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority: 90,
            triage: None,
            trigger: Default::default(),
            created_at: now(),
        };
        Target { candidate: c, file: file.into(), function: function.into(), range, landmark_lines: landmarks, scope_functions: vec![function.into()], below: vec![], place: crate::tools::Place::Own, variant: crate::sanitize::Variant::AddressUndefined, facts: Default::default() }
    }

    /// Coverage is read by file and line range: the function's own line,
    /// or its lines under the function it was inlined into.
    #[test]
    fn coverage_is_read_by_lines_whatever_heads_them() {
        let avoid = fixture("rec-avoid.cov");
        let reach = |t: &Target, text: &str| coverage_of(text, t, MARKERS);
        let parse = reach(&rec_target("rec_parse", "src/rec.c", (46, 54), vec![]), &avoid);
        assert_eq!((parse.status, parse.edges, parse.lines_not_reached.clone()), (ReachStatus::Reached, Some((8, 25)), vec![47, 49]));
        // A static inlined into its caller has no line of its own; its unreached line is listed under the caller.
        let body = reach(&rec_target("rec_body", "src/rec.c", (6, 18), vec![10, 14]), &avoid);
        assert_eq!((body.status, body.inlined_into.as_str(), body.lines_not_reached.clone(), body.landmarks_not_reached.clone()), (ReachStatus::Inlined, "rec_parse", vec![10], vec![10]));
        // The static of the same name in the legacy format's file is another function.
        let legacy = reach(&rec_target("rec_body", "src/legacy/rec.c", (4, 9), vec![]), &avoid);
        assert_eq!((legacy.status, legacy.inlined_into.as_str(), legacy.lines_not_reached.clone()), (ReachStatus::Inlined, "rec_legacy_parse", vec![6, 7]));
        assert_eq!(reach(&rec_target("rec_unused", "src/rec.c", (56, 58), vec![]), &avoid).status, ReachStatus::NotReached);
        // An exported function inlined into its caller keeps an out-of-line copy no input called: the inlined copy ran.
        let other = reach(&rec_target("rec_other", "src/rec.c", (37, 44), vec![]), &fixture("rec-elsewhere.cov"));
        assert_eq!((other.status, other.inlined_into.as_str()), (ReachStatus::Inlined, "rec_parse"));
        // Nothing listed for it, or no listing at all: unknown, never "not reached".
        assert_eq!(reach(&rec_target("rec_body", "src/rec.c", (6, 18), vec![]), &fixture("rec-nothing.cov").replace("  UNCOVERED_PC: /work/src/rec.c:10\n", "")).status, ReachStatus::Unknown);
        assert_eq!(reach(&rec_target("rec_parse", "src/rec.c", (46, 54), vec![]), "").status, ReachStatus::Unknown);
        // The 1,200-function target's listing, filtered to the candidate's file's base name.
        let big = rec_target("big_f777", "big/big7.c", (81, 88), vec![84]);
        let f777 = coverage_of(&fixture("big-crash.cov"), &big, &["/work", ".ngnomes-repro", "big/big7.c"]);
        assert_eq!((f777.status, f777.edges, f777.lines_not_reached.clone(), f777.landmarks_not_reached.clone()), (ReachStatus::Reached, Some((3, 6)), vec![83, 84], vec![84]));
        if has("sh") && has("awk") {
            for (name, base) in [("big-crash", "big7.c"), ("rec-avoid", "rec.c"), ("rec-nothing", "rec.c")] {
                let dir = scratch();
                std::fs::write(dir.join("cov.log"), fixture(&format!("{name}.cov.raw"))).unwrap();
                std::fs::write(dir.join("fuzz_cov.awk"), COV_AWK).unwrap();
                let cmd = format!("F={}; awk -v f={} -f $F/fuzz_cov.awk $F/cov.log | head -c 131072", dir.display(), quote(base));
                let out = std::process::Command::new("sh").arg("-c").arg(&cmd).output().unwrap();
                let _ = std::fs::remove_dir_all(&dir);
                assert_eq!(String::from_utf8_lossy(&out.stdout), fixture(&format!("{name}.cov")), "{name}");
            }
            let full = fixture("big-crash.cov.raw");
            assert!(full.lines().count() > 10 * fixture("big-crash.cov").lines().count(), "the listing is filtered");
        }
        assert!(coverage_command(".ngnomes-repro/f", "o'k.c", 10, 1536).contains("-v f='o'\\''k.c'"));
    }

    #[test]
    fn hex_round_trips_and_skips_comments() {
        let bytes: Vec<u8> = (0..=255u8).chain([0, 0x7f]).collect();
        let text = hex_file(&bytes, "crash found by libFuzzer in campaign 2 (412 bytes) and minimized");
        assert!(text.starts_with("# nGnomes fuzz input: 258 byte(s) (sha256 ") && text.lines().nth(1).unwrap().len() == 64);
        assert_eq!(unhex(&text).unwrap(), bytes);
        assert_eq!(unhex("  # a comment\n0a 0B\t\r\n  ff\n").unwrap(), vec![0x0a, 0x0b, 0xff]);
        assert!(unhex("0a0").is_err() && unhex("zz").is_err() && unhex("0a # not a comment").is_err());
        assert_eq!(unhex("").unwrap(), Vec::<u8>::new());
        assert_eq!(hex_name(b"REC"), format!(".ngnomes-repro/crash-{}.hex", &ngnomes_context::sources::sha256_hex(b"REC")[..12]));
        assert!(!hex_file(b"x", "line\nbreak").lines().nth(1).unwrap().contains("break"), "the note stays on its line");
    }

    #[test]
    fn a_dictionary_is_escaped_by_code() {
        let entries: Vec<String> = ["REC", "say \"hi\"", "back\\slash", "\\x00\\x7f\\xFF", "é", "\\xZZ"].iter().map(|s| s.to_string()).collect();
        let d = dictionary(&entries).unwrap();
        assert_eq!(d, "kw1=\"REC\"\nkw2=\"say \\x22hi\\x22\"\nkw3=\"back\\x5cslash\"\nkw4=\"\\x00\\x7f\\xff\"\nkw5=\"\\xc3\\xa9\"\nkw6=\"\\x5cxZZ\"\n");
        assert!(dictionary(&[String::new()]).unwrap_err().contains("1 to 64"));
        assert!(dictionary(&["a".repeat(65)]).is_err());
        assert!(dictionary(&["\\x41".repeat(64)]).is_ok(), "64 bytes after unescaping");
        assert!(dictionary(&vec!["k".to_string(); 257]).unwrap_err().contains("at most 256"));
        assert!(dictionary(&vec!["k".to_string(); 256]).is_ok());
    }

    #[test]
    fn seeds_are_chosen_on_the_host_through_confine() {
        let root = scratch();
        for (p, body) in [("test/data/a.xml", "<a/>".to_string()), ("test/data/b.xml", "x".repeat(100)), ("test/data/c.txt", "c".into()), (".env", "TOKEN=1".into()), ("certs/key.pem", "KEY".into()), ("test/data/.env", "TOKEN=2".into()), (".git/config.xml", "<g/>".into()), (".ngnomes-repro/s.xml", "<n/>".into())] {
            std::fs::create_dir_all(root.join(p).parent().unwrap()).unwrap();
            std::fs::write(root.join(p), body).unwrap();
        }
        let names = |seeds: &[(String, Vec<u8>)]| seeds.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>();
        let xml = tree_seeds(&root, &["test/data/*.xml".to_string()], 4096).unwrap();
        assert_eq!(names(&xml), vec!["test/data/a.xml", "test/data/b.xml"]);
        let all = tree_seeds(&root, &["*".to_string(), "**/*.pem".to_string()], 8).unwrap();
        assert_eq!(names(&all), vec!["test/data/a.xml", "test/data/b.xml", "test/data/c.txt"], "secrets, .git and the reproducer's files are left out");
        assert_eq!(all[1].1.len(), 8, "cut to max_len");
        for bad in ["/etc/x", "../x", "test/../x", "a'b", "$(x)", "a b", ""] {
            assert!(tree_seeds(&root, &[bad.to_string()], 64).is_err(), "{bad}");
        }
        assert!(tree_seeds(&root, &vec!["*.xml".to_string(); 65], 64).is_err());
        // At most 64 files and 4 MiB in all.
        for i in 0..70 {
            std::fs::write(root.join(format!("test/data/m{i:02}.bin")), vec![1u8; 100 << 10]).unwrap();
        }
        let many = tree_seeds(&root, &["test/data/m*.bin".to_string()], 65536).unwrap();
        assert!(many.len() <= SEED_FILES && many.iter().map(|(_, b)| b.len()).sum::<usize>() <= SEED_BYTES, "{}", many.len());
        assert_eq!(many.len(), 64, "64 × 64 KiB is 4 MiB");
        let _ = std::fs::remove_dir_all(&root);
        // Seeds and the dictionary are written by code, byte for byte.
        let cmds = seed_commands(&[b"REC\x00'%\n".to_vec(), Vec::new()]);
        assert_eq!(cmds, vec!["rm -rf /fuzz/seeds && mkdir -p /fuzz/seeds && printf '\\122\\105\\103\\000\\047\\045\\012' > /fuzz/seeds/s0 && : > /fuzz/seeds/s1".to_string()]);
        if has("sh") && has("od") {
            let dir = scratch();
            let bytes: Vec<u8> = (0..=255u8).cycle().take(9000).collect();
            let cmd = write_bytes_command(&dir.join("s").display().to_string(), &bytes);
            assert!(std::process::Command::new("sh").arg("-c").arg(&cmd).status().unwrap().success());
            assert_eq!(std::fs::read(dir.join("s")).unwrap(), bytes, "printf writes every byte");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn link_is_words_of_a_fixed_grammar() {
        let defines: BTreeSet<String> = ["-DHAVE_CONFIG_H".to_string(), "-DXML_DTD=1".to_string()].into();
        let rules = LinkRules { defines: Some(&defines), plain: Some(".ngnomes/build"), harness_dir: None };
        let ok = link_words("-Iinclude -isystem /usr/include/libxml2 -Lbuild -lz -Wl,-rpath,.ngnomes/build-asan .ngnomes/build-asan/librec.a -pthread -std=c11 -DHAVE_CONFIG_H -I src -Wl,--start-group x.o libz.so.1.2.13 -Wl,--end-group", &rules).unwrap();
        assert_eq!(ok.render(None), "-Iinclude -isystem /usr/include/libxml2 -Lbuild -lz -Wl,-rpath,.ngnomes/build-asan .ngnomes/build-asan/librec.a -pthread -std=c11 -DHAVE_CONFIG_H -I src -Wl,--start-group x.o libz.so.1.2.13 -Wl,--end-group");
        for bad in [
            "-o x", "-fsanitize=fuzzer", "-fprofile-arcs", "--coverage", "-include x.h", "-x c", "$NGNOMES_LDFLAGS", "-Wl,--wrap=malloc", "$(find . -name '*.a')", "a;b", "*.o", "../x.a", "/etc/x.a", "-I/etc", "-I.ngnomes-repro",
            "-I", ".ngnomes-repro/x.o", ".git/x.o", "-L.ngnomes/build", ".ngnomes/build/lib/librec.a", "-DNDEBUG", "-ULIMIT", "src/rec.c", "rec.h", "-lfoo:bar", "-std=gnu99;", "-Wl,-rpath,/opt/x", "-I/usr/include/../../etc",
        ] {
            assert!(link_words(bad, &rules).is_err(), "{bad}");
        }
        assert!(link_words("-DHAVE_CONFIG_H", &LinkRules::default()).unwrap_err().contains("no compile database"));
        assert!(link_words("-L.ngnomes/build-asan .ngnomes/buildx/a.a", &rules).is_ok(), "a sibling of the plain build is not it");
        // A project harness's support sources come from its own directory, and are named by their copies.
        let project = LinkRules { harness_dir: Some("fuzz"), ..rules };
        let l = link_words("-Iinclude fuzz/common.c .ngnomes/build-asan/librec.a", &project).unwrap();
        assert_eq!(l.sources, vec!["fuzz/common.c".to_string()]);
        assert_eq!(l.render(None), "-Iinclude .ngnomes/build-asan/librec.a");
        assert!(link_words("src/rec.c", &project).unwrap_err().contains("its own directory"));
        // The fuzzing build's paths, where the builds live apart.
        let map = (".ngnomes/build-asan".to_string(), ".ngnomes/build-fuzz".to_string());
        let mapped = link_words("-I.ngnomes/build-asan/include -L.ngnomes/build-asan .ngnomes/build-asan/x .ngnomes/build-asan2/y.a -Wl,-rpath=.ngnomes/build-asan", &rules);
        assert!(mapped.is_err(), "x is no build output");
        let mapped = link_words("-I.ngnomes/build-asan/include -L.ngnomes/build-asan .ngnomes/build-asan/x.a .ngnomes/build-asan2/y.a -Wl,-rpath=.ngnomes/build-asan", &rules).unwrap();
        assert_eq!(mapped.render(Some(&map)), "-I.ngnomes/build-fuzz/include -L.ngnomes/build-fuzz .ngnomes/build-fuzz/x.a .ngnomes/build-asan2/y.a -Wl,-rpath=.ngnomes/build-fuzz");
        assert_eq!(map_dir(".ngnomes/build-asan", &map), ".ngnomes/build-fuzz");
        // The compile database's defines, as words.
        let db = br#"[{"directory": "/work/b", "file": "/work/src/a.c", "arguments": ["cc", "-DHAVE_CONFIG_H", "-D", "XML_DTD=1", "-UNDEBUG", "-c", "/work/src/a.c"]}, {"directory": "/work", "file": "x.c", "command": "cc -DLIMIT=4 -c x.c"}]"#;
        assert_eq!(recorded_defines(db).into_iter().collect::<Vec<_>>(), vec!["-DHAVE_CONFIG_H", "-DLIMIT=4", "-DXML_DTD=1", "-UNDEBUG"]);
    }

    /// Code's main and initializer are reproducer sources like any other,
    /// and the main reads hex as `unhex` does.
    #[test]
    fn the_fixed_texts_pass_the_screen() {
        assert_eq!(crate::screen::screen(REPLAY_PATH, REPLAY_SOURCE), None);
        assert_eq!(crate::screen::screen(INIT_PATH, INIT_SOURCE), None);
        assert!(INIT_SOURCE.contains("#undef LLVMFuzzerInitialize") && INIT_SOURCE.find("#undef").unwrap() < INIT_SOURCE.find("#include").unwrap());
        for (_, name) in crate::screen::RENAMED_HOOKS {
            assert!(!REPLAY_SOURCE.contains(&format!("LLVMFuzzer{}", name.trim_start_matches("ngnomes_"))) || name == &"ngnomes_harness_init");
        }
        if !(has("cc") && has("c++")) {
            return;
        }
        let dir = scratch();
        std::fs::write(dir.join("replay.c"), REPLAY_SOURCE).unwrap();
        std::fs::write(dir.join("h.c"), "#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { for (size_t i = 0; i < n; i++) printf(\"%02x\", d[i]); printf(\"|%zu\\n\", n); return 0; }\n").unwrap();
        let sh = |cmd: &str| std::process::Command::new("sh").arg("-c").arg(cmd).current_dir(&dir).output().unwrap();
        assert!(sh("cc -Wall -Werror -c replay.c -o r.o && cc -c h.c -o h.o && cc r.o h.o -o replay").status.success(), "compiles as C");
        assert!(sh("c++ -Wall -Werror -x c++ -c replay.c -o rpp.o").status.success(), "compiles as C++");
        for (text, out, code) in [("# input\n52 45\n  # indented comment\n43\n", "524543|3\n", 0), ("", "|0\n", 0), ("0a0", "", 2), ("0a zz", "", 2)] {
            std::fs::write(dir.join("in.hex"), text).unwrap();
            let o = sh("./replay in.hex");
            assert_eq!((String::from_utf8_lossy(&o.stdout).to_string(), o.status.code()), (out.to_string(), Some(code)), "{text:?}");
            if code == 0 {
                assert_eq!(unhex(text).unwrap().len(), out.split('|').nth(1).unwrap().trim().parse::<usize>().unwrap());
                assert!(String::from_utf8_lossy(&o.stderr).starts_with("replay: "));
            } else {
                assert!(unhex(text).is_err());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fits_by_class() {
        use ngnomes_core::domain::{Cwe, Verdict, Verification};
        let base = || rec_target("rec_body", "src/rec.c", (6, 18), vec![]).candidate;
        let with = |f: &dyn Fn(&mut VulnerabilityCandidate)| {
            let mut c = base();
            f(&mut c);
            fits(&c)
        };
        assert!(with(&|_| {}));
        for family in [CweFamily::Temporal, CweFamily::Pointer, CweFamily::Integer, CweFamily::Arithmetic] {
            assert!(with(&|c| c.family = family), "{family:?}");
        }
        for family in [CweFamily::Concurrency, CweFamily::Logic, CweFamily::Input] {
            assert!(!with(&|c| c.family = family), "{family:?}");
        }
        for signal in [ExpectedSignal::Hang, ExpectedSignal::Tsan, ExpectedSignal::Msan, ExpectedSignal::Assertion] {
            assert!(!with(&|c| c.expected_signal = signal), "{signal:?}");
        }
        assert!(with(&|c| c.expected_signal = ExpectedSignal::Unknown));
        // Of the resource family, unbounded recursion only.
        assert!(with(&|c| (c.family, c.cwe, c.expected_signal) = (CweFamily::Resource, Some(Cwe("CWE-674".into())), ExpectedSignal::Crash)));
        assert!(with(&|c| (c.family, c.cwe) = (CweFamily::Resource, Some(Cwe("CWE-674".into())))));
        assert!(!with(&|c| (c.family, c.cwe) = (CweFamily::Resource, Some(Cwe("CWE-401".into())))), "a leak");
        assert!(!with(&|c| (c.family, c.cwe, c.expected_signal) = (CweFamily::Resource, Some(Cwe("CWE-400".into())), ExpectedSignal::Crash)));
        assert!(!with(&|c| (c.family, c.cwe, c.expected_signal) = (CweFamily::Resource, Some(Cwe("CWE-674".into())), ExpectedSignal::Hang)));
        // Who decides the trigger.
        assert!(!with(&|c| c.trigger = Trigger::Caller));
        assert!(!with(&|c| c.trigger = Trigger::Fault));
        assert!(with(&|c| c.trigger = Trigger::Input));
        // The verifier's word: left to an observed state, or reached only by misuse.
        assert!(!with(&|c| c.verification = Some(Verification { verdict: Some(Verdict::Plausible), observable: "write-outside-object".into(), ..Default::default() })));
        assert!(!with(&|c| c.verification = Some(Verification { verdict: Some(Verdict::Confirmed), api_misuse_only: true, ..Default::default() })));
        assert!(with(&|c| c.verification = Some(Verification { verdict: Some(Verdict::Confirmed), attacker_reachable: true, ..Default::default() })));
    }

    /// The commands spell out every bound, run from the work dir, and
    /// name nothing the agent wrote.
    #[test]
    fn the_campaign_commands_are_fixed_text() {
        let b = Bounds { seconds: 120, max_len: 4096, input_timeout: 10, rss_mb: rss_limit_mb("2g"), seed: 2716 };
        let cmd = campaign_command(".ngnomes-repro/fuzzer-5b0e2c11", &b, Some("/fuzz/dict-0a1b2c3d"));
        assert!(cmd.starts_with("ulimit -f 131072; F=/fuzz; rm -rf $F/artifacts $F/check"), "{cmd}");
        assert!(cmd.contains("timeout -k 5 160 .ngnomes-repro/fuzzer-5b0e2c11 -max_total_time=120 -max_len=4096 -timeout=10 -rss_limit_mb=1536 -seed=2716 -detect_leaks=0 -close_fd_mask=3 -print_final_stats=1 -artifact_prefix=$F/artifacts/ -dict=/fuzz/dict-0a1b2c3d $F/corpus $F/seeds 2>&1"), "{cmd}");
        assert!(cmd.ends_with("| grep -v 'WARNING: AddressSanitizer failed to allocate' | head -c 67108864 > $F/fuzz.log"));
        for never in ["-fork", "-jobs", "-workers", "-merge", "-print_coverage", "-minimize"] {
            assert!(!cmd.contains(never), "{never}");
        }
        assert_eq!(rss_limit_mb("2g"), 1536);
        let env = campaign_env("/usr/bin/addr2line", false);
        let asan = &env["ASAN_OPTIONS"];
        assert!(asan.contains("detect_leaks=0") && !asan.contains("detect_leaks=1") && asan.contains("max_allocation_size_mb=256") && asan.contains("allocator_may_return_null=1") && !asan.contains("dedup"), "{asan}");
        assert_eq!((env["ASAN_SYMBOLIZER_PATH"].as_str(), env["TMPDIR"].as_str()), ("/usr/bin/addr2line", "/tmp"));
        assert!(campaign_env("", true)["ASAN_OPTIONS"].ends_with("dedup_token_length=3"));
        assert!(!campaign_env("", true).contains_key("ASAN_SYMBOLIZER_PATH"));
        let kill = kill_step("/work");
        assert!(kill.contains("case \"$e\" in /work/.ngnomes-repro/*) kill -9") && kill.ends_with("; true"));
        let files = HarnessFiles { harness: ".ngnomes-repro/fuzz-1c9e04aa.c".into(), ..Default::default() };
        let checks = vec!["shift".to_string()];
        assert_eq!(fuzz_build_command(&checks, &files, ".ngnomes-repro/fuzzer-5b0e2c11", "-Iinclude .ngnomes/build-fuzz/librec.a"), "[ -x .ngnomes-repro/fuzzer-5b0e2c11 ] || clang -fsanitize=address,fuzzer,shift -fno-sanitize-recover=shift -fno-omit-frame-pointer -g -O1 .ngnomes-repro/fuzz-1c9e04aa.c .ngnomes-repro/ngnomes_fuzz_init.o -o .ngnomes-repro/fuzzer-5b0e2c11 -Iinclude .ngnomes/build-fuzz/librec.a");
        let project = HarnessFiles { harness: ".ngnomes-repro/tree-c8ca496d-rec_fuzzer.cc".into(), support: vec![".ngnomes-repro/tree-0badc0de-common.c".into()], include_dir: Some("fuzz".into()), project: true };
        let build = fuzz_build_command(&checks, &project, ".ngnomes-repro/fuzzer-1", "");
        assert!(build.contains("|| clang++ ") && build.contains("-DLLVMFuzzerInitialize=ngnomes_harness_init -DLLVMFuzzerCustomMutator=ngnomes_unused_mutator -DLLVMFuzzerCustomCrossOver=ngnomes_unused_crossover -DLLVMFuzzerMutate=ngnomes_unused_mutate -Ifuzz .ngnomes-repro/tree-c8ca496d-rec_fuzzer.cc .ngnomes-repro/tree-0badc0de-common.c .ngnomes-repro/ngnomes_fuzz_init.o"), "{build}");
        assert_eq!(replay_build_command("cc", &files, ".ngnomes-repro/ngnomes_replay-1c9e04aa", "-Iinclude .ngnomes/build-asan/librec.a"), "cc $NGNOMES_CFLAGS .ngnomes-repro/fuzz-1c9e04aa.c .ngnomes-repro/ngnomes_replay.c -o .ngnomes-repro/ngnomes_replay-1c9e04aa -Iinclude .ngnomes/build-asan/librec.a $NGNOMES_LDFLAGS");
        assert_eq!(replay_run_command(".ngnomes-repro/ngnomes_replay-1c9e04aa", ".ngnomes-repro/crash-3f9a1c2b7d10.hex"), "ASAN_OPTIONS=\"$ASAN_OPTIONS:detect_leaks=0:max_allocation_size_mb=256\" .ngnomes-repro/ngnomes_replay-1c9e04aa .ngnomes-repro/crash-3f9a1c2b7d10.hex");
        assert_eq!(harness_copy("fuzz.c", "x"), format!(".ngnomes-repro/fuzz-{}.c", &ngnomes_context::sources::sha256_hex(b"x")[..8]));
        assert_eq!(tree_copy("fuzz/rec_fuzzer.c", b"x"), format!(".ngnomes-repro/tree-{}-rec_fuzzer.c", &ngnomes_context::sources::sha256_hex(b"x")[..8]));
        let min = minimize_command(".ngnomes-repro/fuzzer-1", "crash-46a5c6d08c0902ec6c71b3f2894d06b786da0ee6", 60, 10, 1536);
        assert!(min.contains("timeout -k 5 60 .ngnomes-repro/fuzzer-1 -minimize_crash=1 -max_total_time=10 -runs=1000000 -timeout=10 -rss_limit_mb=1536 -detect_leaks=0 -close_fd_mask=3 -artifact_prefix=$F/min/ $F/artifacts/crash-46a5c6d08c0902ec6c71b3f2894d06b786da0ee6 > $F/min.log 2>&1; grep -E"), "{min}");
        let check = check_command(".ngnomes-repro/fuzzer-1", "/fuzz/min/minimized-from-x", 10, 1536);
        assert!(check.contains("-artifact_prefix=$F/check/ /fuzz/min/minimized-from-x 2>&1") && check.contains("awk -f $F/fuzz_report.awk $F/one.log"), "{check}");
    }

    /// What gcc 16 and clang 23 reported for the triggers: every check by
    /// both, but pointer-overflow on a null base, `function` and
    /// float-cast-overflow, which only clang reports.
    fn measured() -> String {
        UBSAN_TRIGGERS
            .iter()
            .map(|(t, k, _)| {
                let gcc = u32::from(!matches!(*t, "pointer-overflow-null-base" | "function" | "float-cast-overflow"));
                format!("NGNOMES-UBSAN {t} {k} gcc={gcc} clang=1")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn the_ubsan_probe_decides_the_check_list() {
        let probe = parse_ubsan_probe(&format!("some compiler noise\n{}\n", measured()));
        let both = ["signed-integer-overflow", "shift", "integer-divide-by-zero", "bounds", "null", "vla-bound", "nonnull-attribute", "returns-nonnull-attribute", "bool", "builtin", "unreachable", "object-size"];
        assert_eq!(probe.checks, both.iter().map(|c| c.to_string()).collect::<Vec<_>>(), "both compilers report every trigger of each");
        assert_eq!(probe.left_out, vec!["pointer-overflow".to_string()], "gcc reports its wraparound, so the replay would show what a campaign cannot");
        let flags = project_flags(&probe.checks);
        assert!(flags.starts_with(&format!("-fsanitize=address,fuzzer-no-link,{} -fno-sanitize-recover={} ", both.join(","), both.join(","))), "{flags}");
        assert!(flags.ends_with("-fno-omit-frame-pointer -g -O1") && !flags.contains("coverage"), "{flags}");
        assert!(harness_flags(&probe.checks).starts_with("-fsanitize=address,fuzzer,signed-integer-overflow"));
        assert!(!flags.contains("alignment") && !flags.contains("pointer-overflow") && !flags.contains("function") && !flags.contains("float-cast"));
        let uncarried: Vec<&str> = UNCARRIED_HANDLERS.iter().map(|(_, h)| *h).collect();
        let mut expected = vec!["__ubsan_handle_pointer_overflow", "__ubsan_handle_function_type_mismatch", "__ubsan_handle_float_cast_overflow"];
        expected.extend(&uncarried);
        assert_eq!(extra_handlers(&probe.checks), expected, "the left-out checks' handlers, and those of the checks no fuzzing build carries");
        assert!(uncarried.contains(&"__ubsan_handle_implicit_conversion") && uncarried.contains(&"__ubsan_handle_nullability_arg"));
        for (_, h) in UNCARRIED_HANDLERS {
            assert!(!UBSAN_HANDLERS.iter().any(|(_, p)| h.contains(p) || p.contains(h)), "{h} is no probed check's: the evidence matches names as fragments");
        }

        // An empty list: no recovery flag, and every handler is extra.
        assert_eq!(project_flags(&[]), "-fsanitize=address,fuzzer-no-link -fno-omit-frame-pointer -g -O1");
        assert_eq!(extra_handlers(&[]).len(), UBSAN_HANDLERS.len() + UNCARRIED_HANDLERS.len());
        // A probe cut short, or a line not of the fixed triggers, decides nothing.
        let cut: String = measured().lines().take(3).collect::<Vec<_>>().join("\n");
        let p = parse_ubsan_probe(&format!("{cut}\nNGNOMES-UBSAN made-up shift gcc=1 clang=1\nNGNOMES-UBSAN shift bounds gcc=1 clang=1"));
        assert_eq!(p.checks, vec!["signed-integer-overflow", "shift", "integer-divide-by-zero"]);
        assert!(p.left_out.is_empty());
        // Only gcc: a blind spot. Only clang: left out, not a blind spot.
        let p = parse_ubsan_probe("NGNOMES-UBSAN shift shift gcc=1 clang=0\nNGNOMES-UBSAN bounds bounds gcc=0 clang=2");
        assert_eq!((p.checks.len(), p.left_out), (0, vec!["shift".to_string()]));
        // A stored list naming anything else names nothing in the flags.
        assert_eq!(project_flags(&["shift".into(), "alignment".into(), "x;rm".into()]), "-fsanitize=address,fuzzer-no-link,shift -fno-sanitize-recover=shift -fno-omit-frame-pointer -g -O1");
    }

    /// The probe's command writes every trigger and asks each compiler for
    /// its reports; the toolchain's texts are what code runs and reads.
    #[test]
    fn the_probes_are_fixed_text() {
        let std = crate::sanitize::Variant::AddressUndefined.flags(false);
        let cmd = ubsan_probe_command(&std);
        assert_eq!(cmd.matches("<<'NGNOMES_EOF'").count(), UBSAN_TRIGGERS.len());
        assert!(cmd.contains(&format!("cc {std} t0.c -o g0")) && !cmd.contains("--coverage"));
        assert!(cmd.contains("clang -fsanitize=address,float-cast-overflow -fno-sanitize-recover=float-cast-overflow -fno-omit-frame-pointer -g -O1 t15.c -o c15"), "{cmd}");
        assert!(cmd.contains("echo \"NGNOMES-UBSAN pointer-overflow-null-base pointer-overflow gcc=${g:-0} clang=${c:-0}\""));
        assert!(cmd.starts_with("d=$(mktemp -d) || exit 1; cd \"$d\" || exit 1;"), "nothing is written outside its own directory");
        assert_eq!(probed_checks().len(), 15);
        for (_, check, source) in UBSAN_TRIGGERS {
            assert!(source.contains("argc"), "{check}: its value comes from argc");
            assert!(!source.contains("NGNOMES_EOF"));
        }
        assert_eq!(parse_toolchain_probe("NGNOMES-FUZZ-READY\nNGNOMES-FUZZ-SYMBOLIZER=/usr/bin/addr2line\n"), ToolchainProbe { ready: true, symbolizer: "/usr/bin/addr2line".into() });
        assert_eq!(parse_toolchain_probe("NGNOMES-FUZZ-SYMBOLIZER=\n"), ToolchainProbe::default(), "not ready unless the probe says so");
        assert_eq!(parse_toolchain_probe(""), ToolchainProbe::default());
        let install = toolchain_install();
        assert_eq!(install.incomplete.as_deref(), Some(RUNTIME_PACKAGE_MISSING));
        assert!(TOOLCHAIN_INSTALL.contains(RUNTIME_PACKAGE_MISSING) && TOOLCHAIN_INSTALL.contains("\"libclang-rt-$v-dev\""));
        assert!(TOOLCHAIN_PROBE.contains("echo NGNOMES-FUZZ-READY") && TOOLCHAIN_PROBE.contains("NGNOMES-FUZZ-SYMBOLIZER="));
    }

    /// The probe, run in a shell with the compilers this machine has: what
    /// it prints is what the parser reads. Skipped where either compiler
    /// or the sanitizer runtimes are missing.
    #[test]
    fn the_ubsan_probe_runs_where_both_compilers_are() {
        let has = |c: &str| std::process::Command::new("sh").arg("-c").arg(format!("command -v {c} >/dev/null")).status().map(|s| s.success()).unwrap_or(false);
        if !(has("cc") && has("clang") && has("timeout")) {
            return;
        }
        let dir = std::env::temp_dir().join(format!("ngnomes-ubsan-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cmd = ubsan_probe_command(&crate::sanitize::Variant::AddressUndefined.flags(false));
        let out = std::process::Command::new("sh").arg("-c").arg(&cmd).env("TMPDIR", &dir).output().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(text.lines().filter(|l| l.starts_with("NGNOMES-UBSAN ")).count(), UBSAN_TRIGGERS.len(), "{text}");
        let probe = parse_ubsan_probe(&text);
        if probe.checks.is_empty() {
            return; // no sanitizer runtime for one of them
        }
        // Whatever the pair, a check only one compiler reports is never carried.
        for (check, _) in UBSAN_HANDLERS {
            if probe.checks.iter().any(|c| c == check) {
                assert!(!probe.left_out.iter().any(|c| c == check));
            }
        }
        assert!(probe.checks.iter().any(|c| c == "signed-integer-overflow"), "{text}");
    }
}
