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
//! fixed probe (`TOOLCHAIN_PROBE`), both run by code; `ensure` decides
//! once per layer run whether campaigns can run for the profile, and
//! records why not.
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

/// Reads a campaign's log without the input: what follows its last status
/// line, and with `-v sections=1` its INFO lines and last status lines too.
pub const REPORT_AWK: &str = include_str!("fuzz_report.awk");

/// Keeps the coverage listing of the files of one base name.
pub const COV_AWK: &str = include_str!("fuzz_cov.awk");

/// The name of code's replay main, its source and its binaries: what a
/// run that replays a campaign's input names.
pub const REPLAY_NAME: &str = "ngnomes_replay";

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
/// resource family its CWE-674 entry, unbounded recursion, which shows as
/// the stack exhausted: AddressSanitizer reports that itself, so the entry
/// decides, not whether the point says crash or asan. Not concurrency (it
/// needs ThreadSanitizer), logic (an asserted rule, no fault) or input
/// (states the observer and the peer decide). Not a predicted hang, race,
/// uninitialized read or assertion, for any family. Not a signal a
/// reproduction ran into and was promoted: who decides its trigger was
/// never asked. Only where the bytes decide: a byte search cannot reach
/// what the calling application or a failing environment triggers. Not a
/// point found reachable only by misusing the interface. And not one the
/// verifier left to an observed state that predicts no sanitizer's report
/// (`predicts_sanitizer`): `observable` says the defect can show without
/// one, and a campaign stops only on a report. Where the claim predicts
/// one too, a campaign that varies the input's lengths may push the write
/// past the object, where AddressSanitizer would stop it; no stored scan
/// holds a campaign, so how often it does is not measured.
///
/// This is the class test; `offered` adds what the facts say of the way in.
pub fn fits(c: &VulnerabilityCandidate) -> bool {
    let family = match c.family {
        CweFamily::Spatial | CweFamily::Temporal | CweFamily::Pointer | CweFamily::Integer | CweFamily::Arithmetic => true,
        CweFamily::Resource => cwe_number(c) == Some(674),
        CweFamily::Concurrency | CweFamily::Logic | CweFamily::Input => false,
    };
    let signal = !matches!(c.expected_signal, ExpectedSignal::Hang | ExpectedSignal::Tsan | ExpectedSignal::Msan | ExpectedSignal::Assertion);
    let trigger = matches!(c.decided_by(), Trigger::Input | Trigger::Unknown);
    let state_only = !predicts_sanitizer(c) && c.verification.as_ref().is_some_and(|v| !v.observable.is_empty());
    family && signal && !c.promoted() && trigger && !state_only && !c.misuse_only()
}

/// Whether the claim predicts a report of AddressSanitizer or
/// UndefinedBehaviorSanitizer, the reports a campaign stops on: the
/// verdict's prediction where it named one (`none` is no report, and a
/// report of another tool none a campaign stops on), and the point's
/// expected signal where it named none or a name off the list.
pub fn predicts_sanitizer(c: &VulnerabilityCandidate) -> bool {
    let named = c.verification.as_ref().map(|v| v.predicted_report.trim()).filter(|n| !n.is_empty());
    match named {
        Some(n) if n.eq_ignore_ascii_case(ngnomes_core::domain::NO_REPORT) => false,
        Some(n) if ngnomes_core::domain::ReportKind::named(n).is_some() => ngnomes_core::domain::ReportKind::named(n).is_some_and(|k| matches!(k.tool, "asan" | "ubsan")),
        _ => matches!(c.expected_signal, ExpectedSignal::Asan | ExpectedSignal::Ubsan | ExpectedSignal::Crash),
    }
}

/// Whether a campaign is offered for the candidate: its class fits, and
/// the facts do not show its function out of a harness's reach. A harness
/// calls the interface and makes what it passes; where every interface
/// function that reaches the function takes a pointer to a type only code
/// outside the tree makes, a handle of a library below that the calling
/// application opens, no harness gets there, whoever decides the bytes
/// (`interface::Reach::Blocked`). Where the facts are silent the class
/// decides alone.
pub fn offered(c: &VulnerabilityCandidate, interface: &crate::interface::Interface, graph: &ngnomes_discovery::graph::Graph) -> bool {
    fits(c) && !interface.reach(graph, c).blocked()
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

/// The absolute directories an include or library path may be under:
/// the system's headers and libraries, `lib64` where the distribution
/// keeps 64-bit libraries apart.
const SYSTEM_DIRS: &[&str] = &["/usr/include", "/usr/lib", "/usr/lib64", "/usr/local/include", "/usr/local/lib", "/usr/local/lib64"];

/// How `link` names the tree's own files, said where a word named one
/// another way.
const RELATIVE: &str = "name the tree's files by paths relative to the tree, without /work/ or $PWD";

/// The refusal of a word with a character outside the grammar.
fn outside_grammar(w: &str, c: char) -> String {
    let hint = if w.contains("$PWD") || w.contains("${PWD}") { format!("; {RELATIVE}") } else { String::new() };
    format!("`{w}`: link words use only letters, digits and _./+=,- (`{c}` is none of them), so no shell is in them{hint}")
}

/// A path without its `.` steps and repeated or trailing slashes, as the
/// file system reads it: `./.ngnomes//build/./x.a` is `.ngnomes/build/x.a`.
/// Every path `link` names is compared and written in this form.
pub fn normal(path: &str) -> String {
    let steps: Vec<&str> = path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    match (path.starts_with('/'), steps.is_empty()) {
        (true, _) => format!("/{}", steps.join("/")),
        (false, true) if !path.is_empty() => ".".into(),
        _ => steps.join("/"),
    }
}

/// Why a path a word names may not be used, if it may not. `path` is in
/// its normal form.
fn path_problem(path: &str, system: bool, rules: &LinkRules) -> Option<String> {
    if path.is_empty() {
        return Some("an empty path".into());
    }
    // The compilers and the linker read a leading `=` as the sysroot:
    // `-I=/opt/x` is `/opt/x` where it is `/`.
    if path.starts_with('=') {
        return Some(format!("`{path}`: a path that begins with `=` is read under the compiler's sysroot; {RELATIVE}"));
    }
    if path.split('/').any(|c| c == "..") {
        return Some(format!("`{path}`: no `..`"));
    }
    if path.starts_with('/') {
        let under = SYSTEM_DIRS.iter().any(|d| path == *d || path.strip_prefix(d).is_some_and(|r| r.starts_with('/')));
        return (!(system && under)).then(|| format!("`{path}`: an absolute path is accepted only for -I, -isystem, -iquote and -L, under {}; {RELATIVE}", SYSTEM_DIRS.join(", ")));
    }
    if path.split('/').any(|c| c == REPRO_DIR || c == ".git") {
        return Some(format!("`{path}`: nothing under {REPRO_DIR} or .git"));
    }
    if let Some(plain) = rules.plain {
        let plain = normal(plain);
        if path == plain || path.strip_prefix(plain.as_str()).is_some_and(|r| r.starts_with('/')) {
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
/// directories. Each is read and written in its normal form (`normal`), so
/// `./` and `//` spell no other directory. Everything else is refused,
/// with its word.
pub fn link_words(link: &str, rules: &LinkRules) -> Result<Link, String> {
    let words: Vec<&str> = link.split_whitespace().collect();
    let mut out = Link::default();
    let mut i = 0;
    let lead = |s: &str| Word { lead: s.to_string(), path: None };
    while i < words.len() {
        let w = words[i];
        i += 1;
        if let Some(c) = w.chars().find(|c| !(c.is_ascii_alphanumeric() || "_./+=,-".contains(*c))) {
            return Err(outside_grammar(w, c));
        }
        let path_flag = ["-isystem", "-iquote", "-I", "-L"].into_iter().find(|f| w.starts_with(f));
        if let Some(flag) = path_flag {
            let joined = &w[flag.len()..];
            let path = if joined.is_empty() {
                let Some(next) = words.get(i) else { return Err(format!("`{w}` needs a directory")) };
                i += 1;
                if let Some(c) = next.chars().find(|c| !(c.is_ascii_alphanumeric() || "_./+=,-".contains(*c))) {
                    return Err(outside_grammar(next, c));
                }
                out.words.push(lead(flag));
                normal(next)
            } else {
                normal(joined)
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
            if crate::screen::C90_MODES.contains(&w) {
                return Err(format!("`{w}`: strict C90 has no `//` comment, so the harness would compile other than the screen read it; give -std=gnu89 or a later standard"));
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
                let p = normal(p);
                if let Some(problem) = path_problem(&p, false, rules) {
                    return Err(problem);
                }
                out.words.push(Word { lead: flag.to_string(), path: Some(p) });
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
        let file = normal(w);
        if let Some(p) = path_problem(&file, false, rules) {
            return Err(p);
        }
        let source = HARNESS_SOURCE_EXTENSIONS.iter().any(|e| file.ends_with(e));
        if source {
            let Some(dir) = rules.harness_dir else {
                return Err(format!("`{w}`: a source is linked only beside a project harness, from its own directory"));
            };
            let parent = file.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            if parent != normal(dir) {
                return Err(format!("`{w}`: a project harness's support sources come from its own directory ({})", if dir.is_empty() { "the top of the tree" } else { dir }));
            }
            out.sources.push(file.clone());
            out.words.push(Word { lead: String::new(), path: Some(file) });
            continue;
        }
        if !build_output(&file) {
            return Err(format!("`{w}`: a file `link` names is a build output (.a, .o, .so, .so.N)"));
        }
        out.words.push(Word { lead: String::new(), path: Some(file) });
    }
    Ok(out)
}

/// The extensions of a harness and its support sources.
const HARNESS_SOURCE_EXTENSIONS: &[&str] = &[".c", ".cc", ".cpp", ".cxx"];

/// A path at or under the standard build's directory, as the fuzzing
/// build's (`map` is (standard, fuzzing)); at a path boundary, so
/// `build-asan2` is not `build-asan`.
pub fn map_dir(path: &str, map: &(String, String)) -> String {
    let (path, standard, fuzzing) = (normal(path), normal(&map.0), normal(&map.1));
    if path == standard {
        return fuzzing;
    }
    match path.strip_prefix(standard.as_str()).filter(|r| r.starts_with('/')) {
        Some(rest) => format!("{fuzzing}{rest}"),
        None => path,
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
    /// The renames and the include directory both builds give the sources,
    /// each word followed by a blank.
    fn flags(&self) -> String {
        let mut s = String::new();
        if self.project {
            s.push_str(&renames());
            s.push(' ');
        }
        if let Some(dir) = &self.include_dir {
            s.push_str(&format!("-I{} ", if dir.is_empty() { "." } else { dir }));
        }
        s
    }

    fn sources(&self) -> String {
        let mut s = self.flags();
        s.push_str(&self.harness);
        for f in &self.support {
            s.push(' ');
            s.push_str(f);
        }
        s
    }
}

/// The fixed check of a source the screen left to what its build compiles
/// (`screen::main_in_branch`): `copy` compiled alone, by `compile` (the
/// compiler and the flags of the build it is checked for) with the renames
/// and include directory both builds give it and the build's `link` words
/// (its include directories and defines; a compile alone leaves the
/// libraries unused), and the object's defined symbols read. It prints one
/// line: `NGNOMES-MAIN-DEFINED` where the object defines `main`,
/// `NGNOMES-MAIN-ABSENT` where it does not, `NGNOMES-MAIN-UNBUILT` where
/// it did not compile (the build then says why), and `NGNOMES-MAIN-UNREAD`
/// where no symbol lister read it.
pub fn main_check_command(compile: &str, files: &HarnessFiles, copy: &str, link: &str) -> String {
    let link = if link.is_empty() { String::new() } else { format!(" {link}") };
    format!(
        "o=/tmp/ngnomes-main-check-$$.o; rm -f \"$o\"; {compile} {}-c {copy} -o \"$o\"{link} >/dev/null 2>&1 || {{ rm -f \"$o\" \"${{o%.o}}.gcno\"; echo NGNOMES-MAIN-UNBUILT; exit 0; }}; \
s=$(nm -P --defined-only \"$o\" 2>/dev/null || llvm-nm -P --defined-only \"$o\" 2>/dev/null); r=$?; rm -f \"$o\" \"${{o%.o}}.gcno\"; [ \"$r\" -eq 0 ] || {{ echo NGNOMES-MAIN-UNREAD; exit 0; }}; \
printf '%s\\n' \"$s\" | awk '$1 == \"main\" {{ m = 1 }} END {{ print (m ? \"NGNOMES-MAIN-DEFINED\" : \"NGNOMES-MAIN-ABSENT\") }}'",
        files.flags()
    )
}

/// What the check of a source's object said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainCheck {
    Absent,
    Defined,
    /// The source did not compile: the build that follows says why.
    Unbuilt,
    /// Its object could not be read, or the check printed nothing.
    Unread,
}

/// Read the check's output by its last marker line.
pub fn parse_main_check(stdout: &str) -> MainCheck {
    match stdout.lines().rev().map(str::trim).find(|l| l.starts_with("NGNOMES-MAIN-")) {
        Some("NGNOMES-MAIN-ABSENT") => MainCheck::Absent,
        Some("NGNOMES-MAIN-DEFINED") => MainCheck::Defined,
        Some("NGNOMES-MAIN-UNBUILT") => MainCheck::Unbuilt,
        _ => MainCheck::Unread,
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

/// The replay's run: the replay binary given the input's hex file. The
/// campaign's allocation behaviour is no part of it: code gives it to
/// every run judged by the own-place rule (`replay_env`), so no command
/// sets a runtime option and every later replay has it too.
pub fn replay_run_command(binary: &str, hex: &str) -> String {
    format!("{binary} {hex}")
}

/// What a replay of a campaign's input runs with besides the variant's
/// own options, as the campaign ran: leaks not looked for, and requests
/// over the allocation cap failing and returning NULL, the code's own
/// error path to take.
pub fn replay_options() -> Vec<String> {
    vec!["detect_leaks=0".into(), "allocator_may_return_null=1".into(), format!("max_allocation_size_mb={ALLOCATION_CAP_MB}")]
}

/// `ASAN_OPTIONS` with `options` in place of any of the same names.
fn with_asan_options(asan: &str, options: &[String]) -> String {
    let names: Vec<&str> = options.iter().map(|o| o.split('=').next().unwrap_or("")).collect();
    let mut kept: Vec<String> = asan.split(':').filter(|o| !o.is_empty() && !names.contains(&o.split('=').next().unwrap_or(""))).map(str::to_string).collect();
    kept.extend(options.iter().cloned());
    kept.join(":")
}

/// The environment of a run judged by the own-place rule, a replay of a
/// campaign's input: the run's own, with `replay_options` in its
/// `ASAN_OPTIONS`. Layer 4, its confirmation, Layer 5 and the upstream
/// check all run it so, since each places such a record by that rule.
pub fn replay_env(env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = env.clone();
    let asan = env.get("ASAN_OPTIONS").cloned().unwrap_or_default();
    env.insert("ASAN_OPTIONS".into(), with_asan_options(&asan, &replay_options()));
    env
}

/// The replay's run as a maintainer repeats it outside the harness, whose
/// variant options a shell does not have: the replay options spelled out
/// before the command.
pub fn portable_replay_run(run: &str) -> String {
    format!("ASAN_OPTIONS={} {run}", replay_options().join(":"))
}

/// AddressSanitizer's own largest allocation on a 64-bit target: a larger
/// request fails with or without the cap.
pub const SANITIZER_MAX_ALLOCATION: u64 = 1 << 40;

/// The first allocation request a replay's cap refused, read from the
/// sanitizer's warning for it (`WARNING: AddressSanitizer failed to
/// allocate 0x… bytes`): one over the cap and within the sanitizer's own
/// limit, which the default allocator would have granted.
pub fn capped_allocation(text: &str) -> Option<u64> {
    const MARK: &str = "AddressSanitizer failed to allocate 0x";
    text.lines()
        .filter_map(|l| l.split_once(MARK).map(|(_, rest)| rest))
        .filter_map(|rest| u64::from_str_radix(rest.split(|c: char| !c.is_ascii_hexdigit()).next().unwrap_or(""), 16).ok())
        .find(|&n| n > ALLOCATION_CAP_MB << 20 && n <= SANITIZER_MAX_ALLOCATION)
}

/// How a record names a request the replay's cap refused, as the
/// allocation failure it injected.
pub fn cap_injection(bytes: u64) -> String {
    format!("max_allocation_size_mb={ALLOCATION_CAP_MB} refused a request of {} bytes", grouped(bytes))
}

/// The allocation failure a record whose matched run replays a campaign's
/// input injects, if it does: one its own files inject, read only from
/// the files the replay's commands name (`in_replay`), or a request the
/// replay's cap refused in a matched run. A driver the agent wrote before
/// the replay is no part of it.
pub fn replay_injection<'a>(rep: &ngnomes_core::domain::Reproducer, files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Option<String> {
    let replay = rep.matched_run()?;
    let (build, run) = (replay.build_command.as_str(), replay.run_command.as_str());
    let read: Vec<&str> = files.into_iter().filter(|(p, _)| in_replay(p, build, run)).map(|(_, c)| c).collect();
    crate::screen::allocation_failure_injection(read, build, run).or_else(|| rep.runs.iter().filter(|r| r.matched_expected && r.campaign.is_some()).find_map(|r| r.capped_allocation).map(cap_injection))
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

/// What is read of a campaign, by one reading of its log that drops the
/// input before anything else is read of a line (`REPORT_AWK`): its INFO
/// lines, the report after its last status line, and its last two status
/// lines without the mutations and dictionary entries they name; then its
/// artifacts by name and size. libFuzzer's escaped text of the input can
/// spell any line of the log, a status line or an INFO line among them.
pub fn sections_command() -> String {
    format!(
        "F={FUZZ_DIR}; awk -v sections=1 -f $F/fuzz_report.awk $F/fuzz.log; \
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
    let mut options = replay_options();
    if minimize {
        options.push("dedup_token_length=3".into());
    }
    env.insert("ASAN_OPTIONS".into(), with_asan_options(&asan, &options));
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
    /// The in-tree frames of libFuzzer's own stack, innermost first, where
    /// no sanitizer's report parsed: where the input was running when the
    /// campaign stopped.
    pub stack: Vec<String>,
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
    if c.observed.signature.is_none() {
        c.stack = outcome::frames(&c.report, markers);
    }
    c.frame = match &c.observed.signature {
        Some(sig) => sig.frames.first().cloned(),
        None => c.stack.first().cloned(),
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

// ---- the tool ----------------------------------------------------------------

/// What a profile offers its campaigns: the fuzzing image and what the
/// toolchain's probes and the build recorded.
#[derive(Debug, Clone, Default)]
pub struct Site {
    /// The fuzzing image, `ngnomes/<name>-fuzz:<hash>`.
    pub image: String,
    /// Given to campaigns as `ASAN_SYMBOLIZER_PATH`.
    pub symbolizer: String,
    /// The UBSan checks the fuzzing build carries.
    pub checks: Vec<String>,
    /// The standard build's checks a campaign is blind to.
    pub left_out: Vec<String>,
    /// The libraries the fuzzing build made.
    pub libraries: Vec<String>,
    /// (standard build's directory, fuzzing build's) where they differ.
    pub map: Option<(String, String)>,
    /// The `-D`/`-U` words the compile database records; `None` without one.
    pub defines: Option<BTreeSet<String>>,
    /// The standard build's C and C++ compilers, for the replay; empty
    /// means `cc` and `c++`.
    pub cc: String,
    pub cxx: String,
}

/// The site and the layer's campaign slots, which every cluster shares:
/// campaigns that hold a slot run at once, the others wait.
pub struct Shared {
    pub site: Site,
    pub slots: tokio::sync::Semaphore,
}

impl Shared {
    pub fn new(site: Site, parallel: usize) -> Self {
        Self { site, slots: tokio::sync::Semaphore::new(parallel.max(1)) }
    }
}

// ---- availability -------------------------------------------------------------

/// Whether campaigns can run for a profile, and where.
#[derive(Debug, Clone)]
pub enum Availability {
    Ready(Box<Site>),
    /// No campaign can run for this profile, and why.
    Unavailable(String),
}

/// What the layer offers a cluster of fuzzing.
#[derive(Clone, Default)]
pub enum Offer {
    /// Fuzzing is off, or nothing queued fits it: reproduction runs exactly
    /// as it does without it.
    #[default]
    Off,
    /// Campaigns can run, at the layer's site and slots.
    Ready(std::sync::Arc<Shared>),
    /// Fuzzing is on and no campaign can run for this project: why.
    Unavailable(String),
}

/// The container the toolchain is probed in: the build snapshot, with no
/// network and without the tree.
fn probe_spec(ctx: &ngnomes_orchestrator::LayerContext, image: &str) -> ngnomes_sandbox::SandboxSpec {
    ngnomes_sandbox::SandboxSpec::new(ctx.scope.root.clone(), Some(image.to_string()), false, "toolchain-probe").without_tree()
}

/// The toolchain probe and, where the toolchain works, the probe of the
/// UndefinedBehaviorSanitizer checks, in one container of `image`.
async fn probe(ctx: &ngnomes_orchestrator::LayerContext, image: &str) -> ngnomes_core::error::Result<(ToolchainProbe, Option<UbsanProbe>)> {
    use ngnomes_sandbox::ExecOptions;
    let sb = ctx.sandboxes.create(&probe_spec(ctx, image)).await?;
    let probed = async {
        let tc = parse_toolchain_probe(&sb.exec(TOOLCHAIN_PROBE, &ExecOptions::timeout(300).capturing(16 << 10)).await?.stdout);
        if !tc.ready {
            return Ok((tc, None));
        }
        let standard = crate::sanitize::Variant::AddressUndefined.flags(false);
        let out = sb.exec(&ubsan_probe_command(&standard), &ExecOptions::timeout(900).capturing(64 << 10)).await?;
        Ok::<_, ngnomes_core::error::Error>((tc, Some(parse_ubsan_probe(&out.stdout))))
    }
    .await;
    let _ = sb.destroy().await;
    probed
}

/// The first line of a text, for a summary.
fn first_line(text: &str) -> &str {
    text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("")
}

/// Why a fuzzing build did not validate, for a summary: the last line of
/// its output, where a build's error is.
fn build_failure(note: &str) -> String {
    let last = note.lines().map(str::trim).rev().find(|l| !l.is_empty() && !l.starts_with("---") && !l.starts_with("[exit code") && !l.starts_with("repair agent unavailable")).unwrap_or("");
    format!("the build's last line: `{}`", ngnomes_agent::truncate(last, 300))
}

/// A compiler as the standard build's environment names it, when it is a
/// plain word or two a command can carry (`gcc`, `ccache gcc`); otherwise
/// none, and the replay compiles with `cc` or `c++`.
fn plain_compiler(value: Option<&String>) -> String {
    let value = value.map(|v| v.trim()).unwrap_or("");
    let plain = !value.is_empty() && value.split_whitespace().count() <= 2 && value.chars().all(|c| c.is_ascii_alphanumeric() || "_./+- ".contains(c)) && !value.split_whitespace().any(|w| w.starts_with('-'));
    if plain { value.split_whitespace().collect::<Vec<_>>().join(" ") } else { String::new() }
}

/// The site of a profile whose fuzzing image is current: what the probes
/// and the build recorded, where the fuzzing build's directory stands to
/// the sanitized build's, the defines the compile database records, and
/// the standard build's compilers for the replay.
fn site_of(ctx: &ngnomes_orchestrator::LayerContext, profile: &ngnomes_core::domain::BuildProfile, image: String) -> std::result::Result<Site, String> {
    use crate::sanitize::{self, BuildDirs, Variant};
    let tc = profile.fuzz.clone().unwrap_or_default();
    let coverage = ctx.config.reproduction.coverage && sanitize::image_has_coverage(profile, Variant::AddressUndefined);
    let standard = sanitize::plan(profile, Variant::AddressUndefined, coverage);
    let fuzzing = sanitize::plan(profile, Variant::Fuzz, false);
    let map = sanitize::fuzz_layout(BuildDirs::of(profile, &standard).sanitized.as_deref(), BuildDirs::of(profile, &fuzzing).sanitized.as_deref())?;
    let defines = profile.compile_db_export.as_ref().and_then(|p| std::fs::read(p).ok()).map(|db| recorded_defines(&db));
    Ok(Site { image, symbolizer: tc.symbolizer, checks: tc.checks, left_out: tc.left_out, libraries: tc.libraries, map, defines, cc: plain_compiler(standard.env.get("CC")), cxx: plain_compiler(standard.env.get("CXX")) })
}

/// Whether campaigns can run for this profile, by code, in this order:
/// a failure recorded for it (the toolchain cannot be installed, or the
/// fuzzing build did not validate) stands; a current fuzzing image is
/// used as it is; otherwise the build snapshot is probed for clang with
/// libFuzzer and its runtimes, which are installed into it by fixed text
/// where the configuration allows (`ngnomes_build::layer::backfill_install`,
/// in a container with the network and without the tree), the
/// UndefinedBehaviorSanitizer checks both compilers report are probed in a
/// container without either, and the fuzzing build is made
/// (`sanitize::ensure_image`). What was found is recorded on the profile.
/// An install that could not be tried (another backend, no network, no
/// snapshots) is not recorded, and the next scan probes again.
pub async fn ensure(ctx: &ngnomes_orchestrator::LayerContext, profile: &mut ngnomes_core::domain::BuildProfile) -> ngnomes_core::error::Result<Availability> {
    use crate::sanitize::{self, Variant};
    use ngnomes_build::layer::{backfill_install, InstallOutcome};
    let recorded = profile.fuzz.clone().unwrap_or_default();
    if recorded.final_failure {
        return Ok(Availability::Unavailable(format!("clang with libFuzzer and its sanitizer runtimes cannot be installed into the build image ({})", first_line(&recorded.note))));
    }
    if let Some(failed) = &recorded.build_failed {
        return Ok(Availability::Unavailable(format!("the project did not build for fuzzing with clang, and is not tried again until a build file changes ({})", build_failure(failed))));
    }
    if recorded.ready {
        if let Some(image) = profile.sanitized_images.get(Variant::Fuzz.name()).cloned() {
            let wanted = sanitize::wanted_flags(profile, Variant::Fuzz, false);
            if sanitize::stale_flags(profile, Variant::Fuzz, &wanted).is_empty() && ctx.sandboxes.image_exists(&image).await? {
                return Ok(match site_of(ctx, profile, image) {
                    Ok(site) => Availability::Ready(Box::new(site)),
                    Err(why) => Availability::Unavailable(why),
                });
            }
        }
    }
    let Some(base) = profile.image.clone() else {
        return Ok(Availability::Unavailable("the build profile has no snapshot image to fuzz in".into()));
    };
    let (mut tc, mut checks) = probe(ctx, &base).await?;
    let mut toolchain = recorded;
    if !tc.ready {
        let outcome = backfill_install(ctx, profile, &base, &toolchain_install()).await?;
        if let InstallOutcome::NotTried(why) = &outcome {
            return Ok(Availability::Unavailable(format!("the build image has no clang with libFuzzer and its runtimes, and none can be installed: {why}")));
        }
        toolchain.install_attempts += 1;
        if outcome.installed() {
            (tc, checks) = probe(ctx, &base).await?;
        }
        toolchain.final_failure = outcome.is_final(tc.ready, toolchain.install_attempts);
        if !tc.ready {
            let why = match &outcome {
                InstallOutcome::Installed { incomplete: false } => "the install ran to its end and the probe still found no working clang with libFuzzer (a distribution or C library without the runtime)".to_string(),
                InstallOutcome::Installed { incomplete: true } => "the distribution had no package of clang's runtime by either name, and the probe found none".to_string(),
                InstallOutcome::Failed(why) => format!("the install did not run to its end: {}", first_line(why)),
                InstallOutcome::NotTried(why) => why.clone(),
            };
            toolchain.ready = false;
            toolchain.note = format!("attempt {}: {why}{}", toolchain.install_attempts, if toolchain.final_failure { "; not tried again for this profile" } else { "; tried again on a later scan" });
            let note = toolchain.note.clone();
            profile.fuzz = Some(toolchain);
            ctx.store.put_build_profile(profile.clone())?;
            return Ok(Availability::Unavailable(format!("clang with libFuzzer and its sanitizer runtimes are not in the build image ({note})")));
        }
    }
    let checks = checks.unwrap_or_default();
    toolchain.ready = true;
    toolchain.final_failure = false;
    toolchain.symbolizer = tc.symbolizer;
    toolchain.note = format!("{} UndefinedBehaviorSanitizer check(s) both compilers report; left out: {}", checks.checks.len(), if checks.left_out.is_empty() { "none".to_string() } else { checks.left_out.join(", ") });
    toolchain.checks = checks.checks;
    toolchain.left_out = checks.left_out;
    profile.fuzz = Some(toolchain);
    ctx.store.put_build_profile(profile.clone())?;
    let (image, _, note) = sanitize::ensure_image(ctx, profile, Variant::Fuzz).await?;
    let Some(image) = image else {
        return Ok(Availability::Unavailable(format!("the project did not build for fuzzing with clang ({})", build_failure(&note))));
    };
    Ok(match site_of(ctx, profile, image) {
        Ok(site) => Availability::Ready(Box::new(site)),
        Err(why) => Availability::Unavailable(why),
    })
}

/// Of the libraries the sanitized build made (`standard`, as the replay
/// links them), those the fuzzing build did not make where the campaign
/// looks for them, and those it did. A fuzzing build that listed no
/// libraries says nothing either way.
pub fn libraries_compared(site: &Site, standard: &[String]) -> (Vec<String>, Vec<String>) {
    if site.libraries.is_empty() {
        return (Vec::new(), standard.to_vec());
    }
    let made: Vec<String> = site.libraries.iter().map(|l| normal(l)).collect();
    standard.iter().cloned().partition(|s| {
        let at = site.map.as_ref().map(|m| map_dir(s, m)).unwrap_or_else(|| normal(s));
        !made.contains(&at)
    })
}

/// `3400112` as `3.4M`, `41000` as `41k`.
fn short_count(n: u64) -> String {
    match n {
        0..=9_999 => n.to_string(),
        10_000..=999_999 => format!("{}k", n / 1000),
        _ => format!("{:.1}M", n as f64 / 1e6),
    }
}

/// A campaign in one line, for the next attempt: its harness, its time
/// and executions, how it ended, and how far it got in the candidate's
/// function.
pub fn campaign_line(index: usize, c: &ngnomes_core::domain::FuzzCampaign, function: &str) -> String {
    let harness = base_name(&c.harness);
    let head = format!("{} (attempt {}): {harness}", index + 1, c.iteration + 1);
    if c.ended == FuzzEnd::BuildFailed {
        return format!("{head}: the harness did not build");
    }
    let found = c.found.as_ref();
    let ended = match c.ended {
        FuzzEnd::NothingFound => "nothing crashed".to_string(),
        FuzzEnd::Crash => match found {
            Some(f) if f.harness_fault => "the harness itself faulted".to_string(),
            Some(f) if f.at_candidate => match f.replay_matched {
                Some(true) => format!("ended at the candidate, and its input replayed as the candidate's ({})", f.input_file),
                Some(false) => "ended at the candidate, and its input did not show it in the sanitized build".to_string(),
                None => "ended at the candidate".to_string(),
            },
            Some(f) if f.same_as.is_some() => format!("ended on the same report as campaign {} (not replayed)", f.same_as.unwrap_or(0) + 1),
            _ => format!("ended on {} (not replayed)", shown(found.and_then(|f| f.signature.as_ref()), found.and_then(|f| f.signature.as_ref()).and_then(|s| s.frames.first()).map(String::as_str))),
        },
        FuzzEnd::Timeout => "an input ran longer than its time (not replayed)".to_string(),
        FuzzEnd::OutOfMemory => "it went over its memory limit (not replayed)".to_string(),
        FuzzEnd::NoCoverage => "the code it calls is not instrumented for fuzzing".to_string(),
        FuzzEnd::HarnessError => "the harness or the project ended the run, or the fuzzer did not run with code's options".to_string(),
        FuzzEnd::DidNotStart => "the fuzzer did not start".to_string(),
        FuzzEnd::Killed => "it was killed by its memory limit or its time bound".to_string(),
        FuzzEnd::BuildFailed => unreachable!("answered above"),
    };
    let reach = match c.reach.as_ref() {
        Some(r) => match r.status {
            ReachStatus::Reached => format!("; {function} reached{}", r.edges.map(|(a, b)| format!(", {a} of {b} edges")).unwrap_or_default()),
            ReachStatus::Inlined => format!("; {function} inlined into {}, reached", r.inlined_into),
            ReachStatus::NotReached => format!("; {function} never reached"),
            ReachStatus::Unknown => String::new(),
        },
        None => String::new(),
    };
    format!("{head}, {} s, {} executions, {ended}{reach}", c.seconds_run, short_count(c.executions))
}

// ---- campaigns that never got in ---------------------------------------------

/// Campaigns whose inputs never got into the candidate's function, after
/// which fuzzing is withdrawn from the cluster. The interface can reach a
/// function no harness gets into (through a connection the library opens
/// for itself, behind a handle a harness makes); the facts do not say so,
/// and the campaigns do.
pub const MISSES_WITHDRAW: usize = 2;

/// Whether a campaign ran inputs through instrumented code and none got
/// into the candidate's function: it ended without a fault at the
/// candidate (nothing crashed, a crash elsewhere, one input over its time
/// or the memory limit), libFuzzer instrumented counters, its coverage pass
/// found the function's own line unreached, and the report it ended on, if
/// any, was not made while the function ran, by the sanitizer's stack or,
/// where none reported (a hang, memory, an abort only libFuzzer reports),
/// by libFuzzer's own: the pass reads the corpus, which never holds the
/// input a campaign stops on. A reach that is unknown
/// or inlined says nothing of the kind, and neither does a campaign that
/// ran no input through the project (its build failed, it did not start,
/// nothing was instrumented, the harness broke a rule).
pub fn missed(c: &ngnomes_core::domain::FuzzCampaign, target: &Target) -> bool {
    let ran = c.found.as_ref().is_some_and(|f| {
        let stack = ngnomes_core::domain::CrashSignature { frames: f.stack.clone(), ..Default::default() };
        f.signature.as_ref().is_some_and(|s| outcome::ran_in(s, &target.spot())) || outcome::ran_in(&stack, &target.spot())
    });
    matches!(c.ended, FuzzEnd::NothingFound | FuzzEnd::Crash | FuzzEnd::Timeout | FuzzEnd::OutOfMemory) && c.counters > 0 && c.reach.as_ref().is_some_and(|r| r.status == ReachStatus::NotReached) && !ran
}

/// The campaigns, numbered from 1 as the agent is shown them, whose inputs
/// never got into the function (`missed`).
pub fn misses(campaigns: &[ngnomes_core::domain::FuzzCampaign], target: &Target) -> Vec<usize> {
    campaigns.iter().enumerate().filter(|(_, c)| missed(c, target)).map(|(i, _)| i + 1).collect()
}

/// Why fuzzing is withdrawn from the cluster, once `MISSES_WITHDRAW`
/// campaigns ran inputs that never got into the function; none before.
pub fn withdrawal(campaigns: &[ngnomes_core::domain::FuzzCampaign], target: &Target) -> Option<String> {
    let missed = misses(campaigns, target);
    if missed.len() < MISSES_WITHDRAW {
        return None;
    }
    let numbers: Vec<String> = missed.iter().map(usize::to_string).collect();
    let (last, rest) = numbers.split_last().expect("at least two");
    Some(format!("fuzz_reproducer is withdrawn from this cluster: campaigns {} and {last} ran inputs and none got into {}(); reproduce with run_reproducer, whose coverage says what a driver reaches", rest.join(", "), target.function))
}

/// What the answer to a campaign adds where its inputs never got into the
/// function: that a second such campaign withdraws the tool, or that this
/// one did.
pub fn miss_note(campaigns: &[ngnomes_core::domain::FuzzCampaign], target: &Target) -> String {
    if !campaigns.last().is_some_and(|c| missed(c, target)) {
        return String::new();
    }
    match withdrawal(campaigns, target) {
        Some(why) => format!("\n{why}."),
        None => format!("\nA second campaign whose inputs never get into {}() withdraws fuzz_reproducer from this cluster.", target.function),
    }
}

/// Whether a reproducer file is one a replay of a campaign's input is made
/// of: its build or run command names it as a word (the harness, its
/// support sources, code's main, the input), or it is a header.
pub fn in_replay(path: &str, build: &str, run: &str) -> bool {
    path.ends_with(".h") || build.split_whitespace().chain(run.split_whitespace()).any(|w| w == path)
}

/// Whether a reproducer file is a copy code made of a project's file for a
/// campaign: `.ngnomes-repro/tree-<sha8 of its content>-<name>`.
pub fn is_tree_copy(path: &str, content: &str) -> bool {
    path.strip_prefix(&format!("{REPRO_DIR}/tree-")).is_some_and(|rest| rest.split_once('-').is_some_and(|(hash, _)| hash == short_hash(content.as_bytes(), 8)))
}

/// A cluster's fuzzing container, made at its first campaign and kept for
/// the cluster, so the corpus carries over from one campaign to the next;
/// and the wall time the cluster's fuzzing has taken.
pub struct FuzzSite {
    sandboxes: std::sync::Arc<dyn ngnomes_sandbox::SandboxProvider>,
    spec: ngnomes_sandbox::SandboxSpec,
    container: tokio::sync::Mutex<Option<std::result::Result<std::sync::Arc<dyn ngnomes_sandbox::Sandbox>, String>>>,
    spent: std::sync::Mutex<std::time::Duration>,
}

impl FuzzSite {
    /// The fuzzing container of a cluster: from the fuzzing image, with no
    /// network, the fuzzing memory limit and the reproduction's CPU and
    /// process limits, and size-capped scratch mounts for `/fuzz` and
    /// `/tmp` (their pages count against the memory limit).
    pub fn new(sandboxes: std::sync::Arc<dyn ngnomes_sandbox::SandboxProvider>, root: std::path::PathBuf, image: &str, label: &str, limits: ngnomes_sandbox::ResourceLimits) -> Self {
        let spec = ngnomes_sandbox::SandboxSpec::new(root, Some(image.to_string()), false, format!("fuzz-{label}")).with_limits(limits).with_scratch(FUZZ_DIR, FUZZ_SCRATCH).with_scratch("/tmp", TMP_SCRATCH);
        Self { sandboxes, spec, container: tokio::sync::Mutex::new(None), spent: std::sync::Mutex::new(std::time::Duration::ZERO) }
    }

    pub fn spec(&self) -> &ngnomes_sandbox::SandboxSpec {
        &self.spec
    }

    /// The fuzzing time the cluster has spent.
    pub fn spent(&self) -> std::time::Duration {
        *self.spent.lock().unwrap()
    }

    pub fn add_spent(&self, d: std::time::Duration) {
        *self.spent.lock().unwrap() += d;
    }

    /// The container, made and set up at the first call: the scratch
    /// directories, code's awk programs, and code's initializer compiled to
    /// an object. A container that could not be made stays so for the
    /// cluster.
    pub async fn container(&self) -> std::result::Result<std::sync::Arc<dyn ngnomes_sandbox::Sandbox>, String> {
        let mut slot = self.container.lock().await;
        if let Some(made) = slot.as_ref() {
            return made.clone();
        }
        let made = self.make().await;
        *slot = Some(made.clone());
        made
    }

    async fn make(&self) -> std::result::Result<std::sync::Arc<dyn ngnomes_sandbox::Sandbox>, String> {
        let sb = self.sandboxes.create(&self.spec).await.map_err(|e| e.to_string())?;
        let steps = [
            setup_command(),
            crate::tools::write_command(&format!("{FUZZ_DIR}/fuzz_report.awk"), REPORT_AWK),
            crate::tools::write_command(&format!("{FUZZ_DIR}/fuzz_cov.awk"), COV_AWK),
            crate::tools::write_command(INIT_PATH, INIT_SOURCE),
            init_object_command(),
        ];
        for step in steps {
            // A container that could not be set up is not kept, whatever stopped it.
            let why = match sb.exec(&step, &ngnomes_sandbox::ExecOptions::timeout(120)).await {
                Ok(out) if out.success() => continue,
                Ok(out) => format!("setting up the fuzzing container failed: {}", ngnomes_agent::truncate(&out.describe(), 2000)),
                Err(e) => e.to_string(),
            };
            let _ = sb.destroy().await;
            return Err(why);
        }
        Ok(sb)
    }

    /// Tear the container down, if one was made.
    pub async fn destroy(&self) {
        if let Some(Ok(sb)) = self.container.lock().await.take() {
            let _ = sb.destroy().await;
        }
    }
}

/// `fuzz_reproducer`: one bounded libFuzzer campaign for the candidate,
/// and, when the campaign's own report is a fault of the candidate's kind
/// at its place, the input it found replayed through the harness against
/// the standard sanitized build as an ordinary run.
pub struct FuzzReproducer {
    /// The layer's context, tagged with the cluster: its clock, its
    /// operator controls and its settings.
    pub ctx: ngnomes_orchestrator::LayerContext,
    pub shared: std::sync::Arc<Shared>,
    pub site: std::sync::Arc<FuzzSite>,
    /// The cluster's reproduction container, where the replay runs.
    pub sandbox: std::sync::Arc<dyn ngnomes_sandbox::Sandbox>,
    pub state: crate::tools::SharedState,
    pub target: std::sync::Arc<Target>,
    pub settings: crate::tools::RunSettings,
    pub evidence: crate::tools::Evidence,
    pub graph: std::sync::Arc<ngnomes_discovery::graph::Graph>,
    pub root: std::path::PathBuf,
    pub inventory: std::sync::Arc<ngnomes_core::domain::SourceInventory>,
}

/// A harness and what goes with it, checked on the host before anything
/// runs.
struct Prepared {
    files: HarnessFiles,
    harness_text: String,
    /// Support sources of a project harness, as (copy, content).
    support: Vec<(String, String)>,
    /// The tree file a project harness was copied from.
    project_harness: String,
    link: Link,
    seeds: Vec<Vec<u8>>,
    /// The dictionary, as (path in the fuzzing container, text), and its entries.
    dict: Option<(String, String)>,
    dict_entries: u32,
    max_len: u32,
    /// Names the replay's binary: the harness, its support sources and `link`.
    hash: String,
    /// The copies of a project's sources that name `main` only in a branch
    /// of a conditional: each build's object of them is checked for one
    /// before anything is linked (`main_check_command`).
    check_main: Vec<String>,
}

/// What a campaign came to.
enum Ran {
    /// An answer, and nothing replayed.
    Answer(String),
    /// The gate passed: these inputs are replayed in turn, the first that
    /// matches is the match.
    Replay { head: String, campaign: u32, inputs: Vec<(Vec<u8>, String)> },
}

fn strings(v: &serde_json::Value) -> Vec<String> {
    match v {
        serde_json::Value::String(s) if !s.trim().is_empty() => vec![s.clone()],
        serde_json::Value::Array(a) => a.iter().filter_map(|x| x.as_str()).filter(|s| !s.is_empty()).map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

fn base_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// `1204332` as `1,204,332`.
pub fn grouped(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// What a signature shows, for an answer: `asan heap-buffer-overflow in rec_parse src/rec.c:14`.
fn shown(sig: Option<&ngnomes_core::domain::CrashSignature>, frame: Option<&str>) -> String {
    let what = sig.map(|s| format!("{} {}", s.tool, s.kind)).unwrap_or_else(|| "a deadly signal".into());
    match frame {
        Some(f) => format!("{what} in {f}"),
        None => format!("{what}, with no frame in the project"),
    }
}

/// A nonzero seed for libFuzzer's generator.
fn draw_seed() -> u32 {
    let n = uuid::Uuid::new_v4().as_u128() as u32;
    if n == 0 { 1 } else { n }
}

/// How far the campaign got in the candidate's function, in one sentence.
fn reach_text(r: &CampaignReach, target: &Target, counters: u64) -> String {
    let lines = |l: &[u32]| l.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    let marked = |r: &CampaignReach| match r.landmarks_not_reached.len() {
        0 => String::new(),
        1 => format!(" ({} is a landmark)", r.landmarks_not_reached[0]),
        _ => format!(" ({} are landmarks)", lines(&r.landmarks_not_reached)),
    };
    let f = &target.function;
    match r.status {
        ReachStatus::Reached => {
            let edges = r.edges.map(|(a, b)| format!(", {a} of {b} edges")).unwrap_or_default();
            let missed = if r.lines_not_reached.is_empty() { String::new() } else { format!("; lines with code not reached: {}{}", lines(&r.lines_not_reached), marked(r)) };
            format!("{f} ({}:{}): reached{edges}{missed}.", target.file, target.range.0)
        }
        ReachStatus::Inlined => format!("{f}: inlined into {}, reached; lines not reached: {}{}.", r.inlined_into, lines(&r.lines_not_reached), marked(r)),
        ReachStatus::NotReached => format!("{f}: never reached (no input got into it): check that the harness calls the code on its path (path_to_entry), that the seeds are of the format it parses, and that link names the library built for fuzzing ({} counters are instrumented).", grouped(counters)),
        ReachStatus::Unknown => format!("{f}: unknown: no coverage line names it (inlined, or not linked into the harness)."),
    }
}

impl FuzzReproducer {
    fn fz(&self) -> &ngnomes_core::config::FuzzConfig {
        &self.ctx.config.reproduction.fuzz
    }

    /// The campaign's length: what was asked (or the default), within the
    /// longest allowed, the cluster's allowance less what was spent and
    /// what a call keeps beside its campaign, and the layer's time to 95 %
    /// less a minute. Under ten seconds the call is refused.
    fn budget(&self, asked: u64) -> std::result::Result<u64, String> {
        let fz = self.fz();
        if self.ctx.skip_requested() {
            return Err("the operator asked to skip this cluster: no campaign is started".into());
        }
        if asked < ngnomes_core::config::FUZZ_MIN_CAMPAIGN_SECS {
            return Err(format!("a campaign of {asked} s is too short to start: ask for at least {} s", ngnomes_core::config::FUZZ_MIN_CAMPAIGN_SECS));
        }
        let spent = self.site.spent().as_secs();
        let cluster = fz.max_secs_per_cluster.saturating_sub(spent).saturating_sub(fz.call_overhead_secs());
        let layer = self.ctx.remaining(0.95).map(|d| d.as_secs().saturating_sub(60));
        let seconds = asked.min(fz.max_campaign_secs).min(ngnomes_core::config::FUZZ_CAMPAIGN_CEILING_SECS).min(cluster).min(layer.unwrap_or(u64::MAX));
        if seconds < ngnomes_core::config::FUZZ_MIN_CAMPAIGN_SECS {
            return Err(if layer.is_some_and(|l| l < cluster) {
                "the layer's time is nearly up, and a campaign would not finish inside it: reproduce with run_reproducer".into()
            } else {
                format!("the cluster's fuzzing time is used up ({spent} of {} s spent, and a call keeps {} s beside its campaign): reproduce with run_reproducer", fz.max_secs_per_cluster, fz.call_overhead_secs())
            });
        }
        Ok(seconds)
    }

    /// The harness, `link`, the seeds and the dictionary, by the rules of
    /// §5.2–5.4 of the design, on the host and before anything runs.
    fn prepare(&self, args: &serde_json::Value) -> std::result::Result<Prepared, String> {
        use crate::screen::{self, HarnessKind};
        let fz = self.fz();
        let given = args["harness"].as_str().filter(|s| !s.trim().is_empty());
        let file = args["harness_file"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let (text, copy, project, include_dir) = match (given, file) {
            (Some(_), Some(_)) | (None, None) => return Err("give exactly one of `harness` (the source of a harness you write) and `harness_file` (a fuzz harness the project ships)".into()),
            (Some(text), None) => {
                let name = args["name"].as_str().map(str::trim).filter(|n| !n.is_empty()).unwrap_or("fuzz.c");
                if name.starts_with('.') || !name.chars().all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c)) {
                    return Err(format!("`name` `{name}` is a file name such as fuzz.c"));
                }
                if let Some(why) = screen::screen_harness(name, text, HarnessKind::Model) {
                    return Err(format!("refused: {why}"));
                }
                if let Some(src) = crate::tools::copies_project_source(&self.root, &self.inventory, name, text) {
                    return Err(format!("refused: the harness is a copy of the project's {src}; a harness calls the project's code as built and never copies it"));
                }
                (text.to_string(), harness_copy(name, text), String::new(), None)
            }
            (None, Some(path)) => {
                let (full, rel) = ngnomes_agent::fs_tools::confine(&self.root, path).map_err(|e| format!("harness_file: {e}"))?;
                let rel = rel.to_string_lossy().into_owned();
                let text = std::fs::read(&full).ok().and_then(|b| String::from_utf8(b).ok()).ok_or_else(|| format!("harness_file `{rel}` cannot be read as text"))?;
                if let Some(why) = screen::screen_harness(&rel, &text, HarnessKind::Project) {
                    return Err(format!("refused: {rel}: {why}"));
                }
                let dir = rel.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
                let copy = tree_copy(&rel, text.as_bytes());
                (text, copy, rel, Some(dir))
            }
        };
        let plain = match (&self.settings.dirs.plain, &self.settings.dirs.sanitized) {
            (Some(p), Some(s)) if p != s => Some(p.as_str()),
            _ => None,
        };
        let rules = LinkRules { defines: self.shared.site.defines.as_ref(), plain, harness_dir: include_dir.as_deref() };
        let link = link_words(args["link"].as_str().unwrap_or(""), &rules).map_err(|e| format!("refused: link: {e}"))?;
        let mut support: Vec<(String, String)> = Vec::new();
        for src in &link.sources {
            let (full, rel) = ngnomes_agent::fs_tools::confine(&self.root, src).map_err(|e| format!("link: {e}"))?;
            let rel = rel.to_string_lossy().into_owned();
            let body = std::fs::read(&full).ok().and_then(|b| String::from_utf8(b).ok()).ok_or_else(|| format!("link: `{rel}` cannot be read as text"))?;
            if let Some(why) = screen::screen_support(&rel, &body) {
                return Err(format!("refused: {rel}: {why}"));
            }
            support.push((tree_copy(&rel, body.as_bytes()), body));
        }
        // A quoted include is looked for in the including file's directory
        // first, the reproducer's own: one of the agent's files of the same
        // name would take the project's header's place in the replay. An
        // include in angle brackets is held to the same.
        let mine: Vec<String> = self.state.lock().unwrap().files.iter().map(|(p, _)| base_name(p).to_string()).collect();
        for body in std::iter::once(&text).chain(support.iter().map(|(_, b)| b)) {
            if let Some(inc) = screen::included_files(body).into_iter().find(|i| mine.iter().any(|m| m == base_name(i))) {
                return Err(format!("refused: the harness includes `{inc}`, which is also the name of a file you wrote under {REPRO_DIR}/: the replay would compile yours in the project's header's place; rename yours"));
            }
        }
        let mut files: Vec<(&str, &str)> = vec![(copy.as_str(), text.as_str())];
        files.extend(support.iter().map(|(p, b)| (p.as_str(), b.as_str())));
        let root = self.root.clone();
        let past = crate::approach::harness_reach(&self.graph, &self.inventory.sources, &|p: &Path| std::fs::read_to_string(root.join(p)).ok(), files);
        if !past.is_empty() {
            return Err(format!("refused: the harness reaches the project past its interface: {}. A campaign drives the project through its public interface, as an application would; a reproduction through its internals is for run_reproducer", past.describe()));
        }
        let max_len = args["max_len"].as_u64().map(|n| n.clamp(1, ngnomes_core::config::FUZZ_MAX_LEN_CEILING as u64) as u32).unwrap_or(fz.max_len);
        let (mut seeds, mut total) = (Vec::new(), 0usize);
        let mut patterns = Vec::new();
        for s in strings(&args["seeds"]) {
            let p = s.trim().trim_start_matches("./").to_string();
            if !p.starts_with(&format!("{REPRO_DIR}/")) {
                patterns.push(p);
                continue;
            }
            let content = self.state.lock().unwrap().files.iter().find(|(f, _)| *f == p).map(|(_, c)| c.clone()).ok_or_else(|| format!("seed `{p}` is no file you wrote"))?;
            let mut bytes = if p.ends_with(".hex") { unhex(&content).map_err(|e| format!("seed `{p}`: {e}"))? } else { content.into_bytes() };
            bytes.truncate(max_len as usize);
            total += bytes.len();
            seeds.push(bytes);
        }
        for (_, mut bytes) in tree_seeds(&self.root, &patterns, max_len as usize)? {
            if seeds.len() >= SEED_FILES || total + bytes.len() > SEED_BYTES {
                break;
            }
            bytes.truncate(max_len as usize);
            total += bytes.len();
            seeds.push(bytes);
        }
        seeds.truncate(SEED_FILES);
        let entries = strings(&args["dictionary"]);
        let dict = if entries.is_empty() { None } else { Some(dictionary(&entries)?) };
        let dict = dict.map(|t| (format!("{FUZZ_DIR}/dict-{}", short_hash(t.as_bytes(), 8)), t));
        let mut whole = text.clone();
        for (_, b) in &support {
            whole.push('\0');
            whole.push_str(b);
        }
        whole.push('\0');
        whole.push_str(&link.render(None));
        let project_flag = !project.is_empty();
        let support_copies: Vec<String> = support.iter().map(|(p, _)| p.clone()).collect();
        // A model's harness names no main anywhere (the screen refused it).
        let check_main: Vec<String> = std::iter::once((&copy, &text)).chain(support.iter().map(|(p, b)| (p, b))).filter(|(_, body)| project_flag && screen::main_in_branch(body)).map(|(p, _)| p.clone()).collect();
        Ok(Prepared {
            files: HarnessFiles { harness: copy, support: support_copies, include_dir, project: project_flag },
            harness_text: text,
            support,
            project_harness: project,
            link,
            seeds,
            dict,
            dict_entries: entries.len() as u32,
            max_len,
            hash: short_hash(whole.as_bytes(), 8),
            check_main,
        })
    }

    /// One command in the fuzzing container; what fails to run is the
    /// call's error, not the agent's.
    async fn exec(&self, sb: &std::sync::Arc<dyn ngnomes_sandbox::Sandbox>, cmd: &str, opts: &ngnomes_sandbox::ExecOptions) -> std::result::Result<ngnomes_sandbox::CommandOutput, String> {
        sb.exec(cmd, opts).await.map_err(|e| format!("the fuzzing container: {e}"))
    }

    /// The coverage pass over the campaign's corpus: how far it got in the
    /// candidate's function. A pass that is cut off leaves it unknown.
    async fn coverage_pass(&self, sb: &std::sync::Arc<dyn ngnomes_sandbox::Sandbox>, binary: &str, took: &mut u64) -> CampaignReach {
        let fz = self.fz();
        let cmd = coverage_command(binary, base_name(&self.target.file), fz.input_timeout_secs, rss_limit_mb(&fz.memory));
        let opts = ngnomes_sandbox::ExecOptions::timeout(ngnomes_core::config::FUZZ_COVERAGE_PASS_SECS + 60).with_env(campaign_env(&self.shared.site.symbolizer, false)).capturing(256 << 10);
        match self.exec(sb, &cmd, &opts).await {
            Ok(out) => {
                *took += out.duration_ms;
                if out.timed_out {
                    return CampaignReach::default();
                }
                let markers = crate::tools::tree_markers(sb.workdir(), &self.target);
                coverage_of(&out.stdout, &self.target, &markers)
            }
            Err(_) => CampaignReach::default(),
        }
    }

    /// The campaign, in the fuzzing container: the harness built, one
    /// campaign run and read, and the gate. Only an input at the
    /// candidate's place is read out of the container. A campaign whose
    /// build was tried is recorded with the time it took, whatever stopped
    /// it after that.
    async fn campaign(&self, sb: &std::sync::Arc<dyn ngnomes_sandbox::Sandbox>, p: &Prepared, seconds: u64, asked: u64) -> std::result::Result<Ran, String> {
        use ngnomes_sandbox::ExecOptions;
        let fz = self.fz().clone();
        let site = &self.shared.site;
        let mut writes: Vec<(String, String)> = vec![(p.files.harness.clone(), p.harness_text.clone())];
        writes.extend(p.support.iter().cloned());
        writes.extend(p.dict.iter().cloned());
        for (path, text) in &writes {
            let out = self.exec(sb, &crate::tools::write_command(path, text), &ExecOptions::timeout(30)).await?;
            if !out.success() {
                return Err(format!("could not write {path} into the fuzzing container: {}", out.stderr.trim()));
            }
        }
        for cmd in seed_commands(&p.seeds) {
            let out = self.exec(sb, &cmd, &ExecOptions::timeout(120)).await?;
            if !out.success() {
                return Err(format!("could not write the seeds: {}", out.stderr.trim()));
            }
        }
        let link = p.link.render(site.map.as_ref());
        // A main a branch of a project's source keeps for another engine is
        // decided by the object the fuzzing build compiles, before it links.
        let compiler = if is_cplusplus(&p.files.harness) { "clang++" } else { "clang" };
        let (refused, took) = main_checked(sb.as_ref(), &format!("{compiler} {}", harness_flags(&site.checks)), &link, p, "the fuzzing build compiles it", &BTreeMap::from([("TMPDIR".to_string(), "/tmp".to_string())])).await.map_err(|e| format!("the fuzzing container: {e}"))?;
        self.site.add_spent(std::time::Duration::from_millis(took));
        if let Some(why) = refused {
            return Err(format!("refused: {why}; no campaign was built or run"));
        }
        let binary = format!("{REPRO_DIR}/fuzzer-{}", short_hash(format!("{}\0{}\0{link}", p.hash, harness_flags(&site.checks)).as_bytes(), 8));
        let build = fuzz_build_command(&site.checks, &p.files, &binary, &link);
        let (iteration, index) = {
            let mut st = self.state.lock().unwrap();
            if !st.harnesses.iter().any(|(h, c)| *h == p.files.harness && *c == p.harness_text) {
                st.harnesses.push((p.files.harness.clone(), p.harness_text.clone()));
            }
            (st.iteration, st.campaigns.len() as u32)
        };
        let mut rec = ngnomes_core::domain::FuzzCampaign {
            iteration,
            harness: p.files.harness.clone(),
            project_harness: p.project_harness.clone(),
            build_command: build.clone(),
            seconds_asked: asked,
            max_len: p.max_len,
            input_timeout_secs: fz.input_timeout_secs,
            rss_limit_mb: rss_limit_mb(&fz.memory),
            allocation_cap_mb: ALLOCATION_CAP_MB,
            seed_files: p.seeds.len() as u32,
            dictionary: p.dict_entries,
            // Until the build is known to have built, and then until the log is read.
            ended: FuzzEnd::BuildFailed,
            ..Default::default()
        };
        let mut took = 0u64;
        let ran = self.campaign_steps(sb, p, seconds, &binary, &build, index, &mut rec, &mut took).await;
        self.finish(rec, took);
        ran
    }

    /// The build, the campaign, its reading and the gate, with what each
    /// step showed written into the campaign's record as it goes.
    #[allow(clippy::too_many_arguments)]
    async fn campaign_steps(&self, sb: &std::sync::Arc<dyn ngnomes_sandbox::Sandbox>, p: &Prepared, seconds: u64, binary: &str, build: &str, index: u32, rec: &mut ngnomes_core::domain::FuzzCampaign, took: &mut u64) -> std::result::Result<Ran, String> {
        use ngnomes_core::domain::FuzzFinding;
        use ngnomes_sandbox::ExecOptions;
        let fz = self.fz().clone();
        let site = &self.shared.site;
        let (t, rss) = (fz.input_timeout_secs, rss_limit_mb(&fz.memory));
        let k = index + 1;
        let built = self.exec(sb, build, &ExecOptions::timeout(self.settings.compile_timeout_secs).with_env(BTreeMap::from([("TMPDIR".to_string(), "/tmp".to_string())]))).await?;
        *took += built.duration_ms;
        if let Some(id) = self.evidence.put("build-log", built.describe().as_bytes()) {
            rec.artifacts.push(id);
        }
        if !built.success() {
            return Ok(Ran::Answer(format!("fuzzing build: {build} — FAILED\n{}", ngnomes_agent::truncate(&built.describe(), 10_000))));
        }
        // The campaign. A log that cannot be read leaves it killed.
        rec.ended = FuzzEnd::Killed;
        let seed = if fz.seed != 0 { fz.seed } else { draw_seed() };
        rec.seed = seed;
        let bounds = Bounds { seconds, max_len: p.max_len, input_timeout: t, rss_mb: rss, seed };
        let run = self.exec(sb, &campaign_command(binary, &bounds, p.dict.as_ref().map(|(d, _)| d.as_str())), &ExecOptions::timeout(seconds + t + 120).with_env(campaign_env(&site.symbolizer, false))).await?;
        *took += run.duration_ms;
        rec.seconds_run = run.duration_ms / 1000;
        let read = self.exec(sb, &sections_command(), &ExecOptions::timeout(120).capturing(256 << 10)).await?;
        let markers = crate::tools::tree_markers(sb.workdir(), &self.target);
        let c = parse_campaign(&read.stdout, &markers, seed, run.timed_out);
        if let Some(id) = self.evidence.put("fuzz-log", read.stdout.as_bytes()) {
            rec.artifacts.push(id);
        }
        rec.ended = c.ended;
        rec.seconds_run = c.seconds.unwrap_or(rec.seconds_run);
        (rec.counters, rec.executions, rec.exec_per_sec, rec.corpus, rec.edges, rec.features, rec.peak_rss_mb) = (c.counters, c.executions, c.exec_per_sec, c.corpus, c.edges, c.features, c.peak_rss_mb);
        let ran = format!("campaign {k}: {} of {seconds} s, {} executions ({}/s), corpus {}, {} edges, peak {} MB; seed {seed}; {} seed file(s), {} dictionary entr{}", rec.seconds_run, grouped(c.executions), grouped(c.exec_per_sec), grouped(c.corpus), grouped(c.edges), c.peak_rss_mb, p.seeds.len(), p.dict_entries, if p.dict_entries == 1 { "y" } else { "ies" });
        let head = format!("fuzzing build: {build} — built; {} counters instrumented\n{ran}", grouped(c.counters));
        let own = self.target.own();
        let size = c.artifact.as_ref().map(|(_, s)| *s as u32).unwrap_or(0);
        let frame = c.frame.as_deref();
        let what = shown(c.observed.signature.as_ref(), frame);
        let same = |sig: &ngnomes_core::domain::CrashSignature| self.state.lock().unwrap().campaigns.iter().position(|e| e.found.as_ref().and_then(|f| f.signature.as_ref()).is_some_and(|s| s.key() == sig.key())).map(|i| i as u32);
        let answer = match c.ended {
            FuzzEnd::Crash => {
                let name = c.artifact.as_ref().map(|(n, _)| n.clone()).unwrap_or_default();
                let mut found = FuzzFinding { signature: c.observed.signature.clone(), stack: c.stack.clone(), size, ..Default::default() };
                let (passed, why) = judge_at(&own, &c.observed);
                if frame.is_some_and(outcome::is_driver_frame) {
                    found.harness_fault = true;
                    rec.found = Some(found);
                    format!("{head}; the harness itself faulted ({what}): fix the harness; nothing was replayed.")
                } else if passed {
                    // The gate: only now does the input leave the container.
                    found.at_candidate = true;
                    rec.found = Some(found.clone());
                    let original = format!("{FUZZ_DIR}/artifacts/{name}");
                    let mut kept: Option<String> = None;
                    let mut drift = String::new();
                    let room = self.site.spent().as_secs() + *took / 1000 + fz.minimize_secs <= fz.max_secs_per_cluster;
                    if fz.minimize_secs > 0 && size > 1 && room {
                        let min = self.exec(sb, &minimize_command(binary, &name, fz.minimize_secs, t, rss), &ExecOptions::timeout(fz.minimize_secs + 60).with_env(campaign_env(&site.symbolizer, true)).capturing(64 << 10)).await?;
                        *took += min.duration_ms;
                        let path = parse_minimize(&min.stdout, &original);
                        if path != original {
                            let one = self.exec(sb, &check_command(binary, &path, t, rss), &ExecOptions::timeout(t + 90).with_env(campaign_env(&site.symbolizer, false)).capturing(256 << 10)).await?;
                            *took += one.duration_ms;
                            let out = ngnomes_sandbox::CommandOutput { stdout: one.stdout.clone(), stderr: String::new(), ..one.clone() };
                            let obs = outcome::parse(&out, &markers);
                            if judge_at(&own, &obs).0 {
                                kept = Some(path);
                            } else {
                                drift = format!("; the minimized input ended on {} instead, so the input as found is replayed", shown(obs.signature.as_ref(), obs.signature.as_ref().and_then(|s| s.frames.first()).map(String::as_str)));
                            }
                        }
                    }
                    let read_input = |bytes: Vec<u8>, path: &str| if bytes.len() > INPUT_CAP { Err(format!("{path} is larger than {INPUT_CAP} bytes")) } else { Ok(bytes) };
                    let bytes = read_input(sb.read_file(&original).await.map_err(|e| format!("reading the input: {e}"))?, &original)?;
                    rec.artifacts.extend(self.evidence.put("fuzz-input", &bytes));
                    let minimized = match &kept {
                        Some(path) => {
                            let m = read_input(sb.read_file(path).await.map_err(|e| format!("reading the minimized input: {e}"))?, path)?;
                            rec.artifacts.extend(self.evidence.put("fuzz-minimized", &m));
                            Some(m)
                        }
                        None => None,
                    };
                    let mut inputs = Vec::new();
                    let shrunk = match &minimized {
                        Some(m) => format!(", minimized to {} at the same place", m.len()),
                        None if drift.is_empty() => ", which did not shrink".to_string(),
                        None => drift.clone(),
                    };
                    if let Some(m) = minimized {
                        found.minimized = Some(m.len() as u32);
                        inputs.push((m, format!("crash found by libFuzzer in campaign {k} ({} bytes) and minimized", bytes.len())));
                    }
                    inputs.push((bytes.clone(), format!("crash found by libFuzzer in campaign {k}, as found")));
                    found.input_file = hex_name(&inputs[0].0);
                    rec.found = Some(found);
                    let line = format!("found: {what} (fuzzing build), at the candidate; {} bytes{shrunk}\n", bytes.len());
                    return Ok(Ran::Replay { head: format!("{head}\n{line}"), campaign: index, inputs });
                } else {
                    found.same_as = c.observed.signature.as_ref().and_then(same);
                    rec.found = Some(found.clone());
                    let reach = self.coverage_pass(sb, binary, took).await;
                    let past = "A campaign stops at its first crash: the next one gets past this only with a harness or seeds that avoid that path";
                    let place = c.observed.signature.as_ref().map(|s| outcome::at_candidate(s, &own.spot()));
                    let line = match (found.same_as, place) {
                        (Some(n), _) => format!("ended on the same report as campaign {} ({what}): recorded, not replayed", n + 1),
                        (None, None) => format!("ended on {what}, which no sanitizer reported (a trap, or an abort in the project's code): recorded, not replayed. {past}"),
                        // At the candidate's place, but not its defect: the judge says why.
                        (None, Some(at)) if at.at_candidate() => format!("ended on {what}: {why}: recorded, not replayed. {past}"),
                        (None, Some(_)) => {
                            let uaf = self.target.candidate.family == CweFamily::Temporal && c.observed.signature.as_ref().is_some_and(|s| s.tool == "asan" && s.kind == "heap-use-after-free");
                            // Released at the candidate, but on the harness's own request: the judge's reason.
                            let asked = c.observed.signature.as_ref().filter(|_| uaf && outcome::released_at(&c.observed, &own.spot()).at_candidate()).and_then(|s| crate::tools::release_asked(&own, &c.observed, s));
                            let freed = match asked {
                                Some(why) => format!(", and {why}"),
                                None if uaf => format!(", and its block was not released by {}() or at most two calls below it", self.target.function),
                                None => String::new(),
                            };
                            format!("ended on {what}, which is not {}() or a function at most two calls below it on the stack{freed}: recorded, not replayed. {past}", self.target.function)
                        }
                    };
                    let text = format!("{head}; {line}. {}", reach_text(&reach, &self.target, c.counters));
                    rec.reach = Some(reach);
                    text
                }
            }
            FuzzEnd::Timeout | FuzzEnd::OutOfMemory => {
                let reach = self.coverage_pass(sb, binary, took).await;
                let at = frame.unwrap_or("a frame outside the project");
                let line = if c.ended == FuzzEnd::Timeout {
                    format!("a single input ran longer than {t} s, in {at}; the campaign stops there, and hangs are not reproduced by fuzzing: lower max_len or keep the harness off that path")
                } else {
                    format!("the process went over {rss} MB in {at}: lower max_len")
                };
                let text = format!("{head}; {line}. {}", reach_text(&reach, &self.target, c.counters));
                rec.found = Some(FuzzFinding { signature: c.observed.signature.clone(), stack: c.stack.clone(), size, ..Default::default() });
                rec.reach = Some(reach);
                text
            }
            FuzzEnd::NothingFound => {
                let reach = self.coverage_pass(sb, binary, took).await;
                let text = format!("{head}; nothing crashed. {}", reach_text(&reach, &self.target, c.counters));
                rec.reach = Some(reach);
                text
            }
            FuzzEnd::NoCoverage => format!("{head}; the project's code the harness calls is not instrumented: link the library built for fuzzing."),
            FuzzEnd::HarnessError => {
                let why = if c.line.contains("fuzz target exited") {
                    "the harness or the project's code exited"
                } else if c.line.contains("overwrites its const input") {
                    "the harness wrote to its input"
                } else {
                    "the fuzzer did not run with code's options"
                };
                format!("{head}; {why} (`{}`); nothing was replayed.", c.line)
            }
            FuzzEnd::DidNotStart => {
                // `link` names the standard build's directory; code maps it for the campaign.
                let dir = self.settings.dirs.sanitized.as_deref().unwrap_or("<the build's directory>");
                format!("fuzzing build: {build} — built\ncampaign {k}: the fuzzer did not start: `{}`; link a shared library with -Wl,-rpath,{dir} relative to the work dir, or link the static library.", c.line)
            }
            FuzzEnd::Killed | FuzzEnd::BuildFailed => format!("{head}; the campaign was killed (the container's memory limit or its time bound): lower max_len."),
        };
        Ok(Ran::Answer(answer))
    }

    /// Keep a campaign's record and its time.
    fn finish(&self, rec: ngnomes_core::domain::FuzzCampaign, took_ms: u64) {
        self.site.add_spent(std::time::Duration::from_millis(took_ms));
        let mut st = self.state.lock().unwrap();
        st.artifacts.extend(rec.artifacts.iter().cloned());
        st.campaigns.push(rec);
    }

    /// The replay of an input at the candidate, in the reproduction
    /// container: the harness copy, code's main and the input's hex file
    /// become reproducer files, and the replay is an ordinary run judged by
    /// the own-place rule, recorded with its campaign. When the minimized
    /// input does not match, the input as found is replayed the same way.
    async fn replay(&self, p: &Prepared, head: String, campaign: u32, inputs: Vec<(Vec<u8>, String)>) -> ngnomes_core::error::Result<String> {
        use ngnomes_sandbox::ExecOptions;
        let site = &self.shared.site;
        let own = self.target.own();
        let mut fixed: Vec<(String, String)> = vec![(p.files.harness.clone(), p.harness_text.clone())];
        fixed.extend(p.support.iter().cloned());
        if !self.state.lock().unwrap().files.iter().any(|(f, c)| f == REPLAY_PATH && c == REPLAY_SOURCE) {
            fixed.push((REPLAY_PATH.to_string(), REPLAY_SOURCE.to_string()));
        }
        let cc = match (is_cplusplus(&p.files.harness), site.cc.trim(), site.cxx.trim()) {
            (true, _, "") => "c++",
            (true, _, cxx) => cxx,
            (false, "", _) => "cc",
            (false, cc, _) => cc,
        };
        let binary = format!("{REPRO_DIR}/ngnomes_replay-{}", p.hash);
        let build = replay_build_command(cc, &p.files, &binary, &p.link.render(None));
        let mut text = head;
        let tries = inputs.len();
        for (k, (bytes, note)) in inputs.into_iter().enumerate() {
            let hex = hex_name(&bytes);
            let run = replay_run_command(&binary, &hex);
            let mut files = fixed.clone();
            files.push((hex.clone(), hex_file(&bytes, &note)));
            {
                // The input runs only as this replay, whoever runs it again.
                let mut st = self.state.lock().unwrap();
                if !st.inputs.iter().any(|i| i.path == hex && i.build == build && i.run == run) {
                    st.inputs.push(crate::tools::CampaignInput { path: hex.clone(), campaign, bytes: bytes.clone(), build: build.clone(), run: run.clone() });
                }
            }
            for (path, content) in &files {
                let out = self.sandbox.exec(&crate::tools::write_command(path, content), &ExecOptions::timeout(30)).await?;
                if !out.success() {
                    text.push_str(&format!("could not write {path} into the reproduction container: {}\n", out.stderr.trim()));
                    return Ok(text);
                }
                let mut st = self.state.lock().unwrap();
                match st.files.iter_mut().find(|(f, _)| f == path) {
                    Some((_, c)) => *c = content.clone(),
                    None => st.files.push((path.clone(), content.clone())),
                }
            }
            // Screened as run_reproducer screens a run.
            if let Some(why) = crate::tools::refused(&self.settings, &build, &run).or_else(|| crate::tools::files_refused(&self.settings, &build, &run, &crate::tools::current_files(&self.state))) {
                text.push_str(&format!("the replay's commands were refused: {why}\n"));
                return Ok(text);
            }
            // The replay's compiler may take another branch than clang did:
            // its object is checked the same way, before code's main is linked beside it.
            if k == 0 {
                let (refused, _) = main_checked(self.sandbox.as_ref(), &format!("{cc} $NGNOMES_CFLAGS"), &p.link.render(None), p, &format!("{cc} compiles it for the replay"), &self.settings.env).await?;
                if let Some(why) = refused {
                    self.replayed(campaign, None);
                    text.push_str(&format!("the replay was not built: {why}\n"));
                    return Ok(text);
                }
            }
            let iteration = self.state.lock().unwrap().iteration;
            let current = crate::tools::current_files(&self.state);
            let (mut record, obs, report) = crate::tools::execute_run(self.sandbox.as_ref(), &own, &self.settings, &self.evidence, iteration, &build, &run, None, None, None).await?;
            record.campaign = Some(campaign);
            let matched = record.matched_expected;
            crate::tools::record_run(&self.state, record, obs, current);
            text.push_str(&format!("--- replay against the sanitized build (judged as a run) ---\nbuild: {build}\nrun: {run}\n{report}"));
            if matched {
                self.replayed(campaign, Some(&hex));
                text.push_str("\nTo finish, call submit_reproducer with exactly this build and run.");
                return Ok(text);
            }
            if k + 1 < tries {
                text.push_str("\nThe minimized input did not show the fault in the sanitized build; the input as found is replayed.\n");
            }
        }
        self.replayed(campaign, None);
        let report = self.state.lock().unwrap().campaigns.get(campaign as usize).and_then(|c| c.found.as_ref()).and_then(|f| f.signature.as_ref()).map(|s| s.headline.clone()).unwrap_or_default();
        let left_out = if site.left_out.is_empty() { "none on this toolchain".to_string() } else { site.left_out.join(", ") };
        text.push_str(&format!(
            "\nFound at the candidate in the fuzzing build, but its replay against the sanitized build did not show it there. Either the harness or the target keeps state between inputs (a static, a cache, a pool), or the two compilers differ on this code, or the sanitized build first reported a check the fuzzing build leaves out ({left_out}). Fuzzing build's report: `{}`.",
            ngnomes_agent::truncate(&outcome::digest(&report), 1500)
        ));
        Ok(text)
    }

    /// Whether a campaign's input replayed as the candidate's, and the
    /// hex file of the one that did.
    fn replayed(&self, campaign: u32, matched: Option<&str>) {
        if let Some(f) = self.state.lock().unwrap().campaigns.get_mut(campaign as usize).and_then(|c| c.found.as_mut()) {
            f.replay_matched = Some(matched.is_some());
            if let Some(hex) = matched {
                f.input_file = hex.to_string();
            }
        }
    }
}

/// Each source of a project harness that names `main` only in a branch of
/// a conditional, checked as `compile` builds it (`main_check_command`):
/// why the build may not go on, if it may not, and the time it took. An
/// object that defines `main` is refused (libFuzzer brings the campaign's
/// main, and code the replay's), and so is one no symbol lister could read;
/// a source that did not compile is left to the build, which says why.
async fn main_checked(sb: &dyn ngnomes_sandbox::Sandbox, compile: &str, link: &str, p: &Prepared, how: &str, env: &BTreeMap<String, String>) -> ngnomes_core::error::Result<(Option<String>, u64)> {
    let mut took = 0;
    for copy in &p.check_main {
        let out = sb.exec(&main_check_command(compile, &p.files, copy, link), &ngnomes_sandbox::ExecOptions::timeout(120).with_env(env.clone())).await?;
        took += out.duration_ms;
        let why = match parse_main_check(&out.stdout) {
            MainCheck::Absent | MainCheck::Unbuilt => continue,
            MainCheck::Defined => format!("{copy} defines `main` as {how}: libFuzzer brings the campaign's main and code the replay's, so a harness's build defines none; a branch for another engine is kept only where the build does not take it"),
            MainCheck::Unread => format!("{copy} names `main` in a branch of a conditional, and its object as {how} could not be read for one (no nm or llvm-nm)"),
        };
        return Ok((Some(why), took));
    }
    Ok((None, took))
}

/// The gate: the report is a fault of the candidate's kind at its place,
/// by the own-place rule, against an unknown reachability; and why not.
fn judge_at(own: &Target, obs: &Observed) -> (bool, String) {
    crate::tools::judge(own, obs, &ngnomes_core::domain::ReachabilitySignals::default())
}

#[async_trait::async_trait]
impl ngnomes_agent::Tool for FuzzReproducer {
    fn spec(&self) -> ngnomes_llm::ToolSpec {
        ngnomes_llm::ToolSpec {
            name: "fuzz_reproducer".into(),
            description: "For a defect reached through bytes the target parses. Code builds your harness with clang against the project built for fuzzing and runs one bounded libFuzzer campaign in a network-less container, stopping at the first crash. A crash in the candidate's function or at most two calls below it, and for a temporal defect a use after free of a block the candidate or a function at most two calls below it released (not on the harness's own request, by its call of a function that releases what it is given), is shrunk, written as a hex file and replayed through the same harness against the sanitized build; that replay is judged like a run_reproducer run, and submit_reproducer takes its build and run. A crash elsewhere is named in one line and not replayed. When nothing crashes, the answer says how far the campaign got in the candidate's function. Give `harness` (one C or C++ file defining only `int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)` and handing the bytes to the project's public interface) or `harness_file` (a fuzz harness the project ships).".into(),
            parameters: serde_json::json!({"type": "object", "properties": {
                "harness": {"type": "string", "description": "the source of one C or C++ file defining int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)"},
                "harness_file": {"type": "string", "description": "instead of `harness`: a fuzz harness the project ships, as a path in the tree; code copies it"},
                "name": {"type": "string", "description": "file name for `harness`: .c, .cc, .cpp or .cxx; default fuzz.c"},
                "link": {"type": "string", "description": "words for the harness's compile and link, as in a run_reproducer build without the compiler, the flag variables, the harness and -o: include directories and the sanitized build's libraries or objects by paths relative to the tree, -l for system libraries"},
                "seeds": {"type": "array", "items": {"type": "string"}, "description": "valid inputs of the format: tree paths or globs (test/data/*.xml), or files you wrote under .ngnomes-repro/ (a .hex one is decoded)"},
                "dictionary": {"type": "array", "items": {"type": "string"}, "description": "tokens of the format (keywords, magic numbers); \\xNN stands for a byte"},
                "max_len": {"type": "integer", "description": "largest input in bytes; at most 65536"},
                "seconds": {"type": "integer", "description": "campaign length; the default and the most allowed are the configured ones"}},
                "required": []}),
        }
    }

    async fn call(&self, args: serde_json::Value) -> ngnomes_core::error::Result<ngnomes_agent::ToolResult> {
        use ngnomes_agent::ToolResult;
        // Withdrawn by what the cluster's campaigns showed: nothing runs.
        if let Some(why) = withdrawal(&self.state.lock().unwrap().campaigns, &self.target) {
            return Ok(ToolResult::error(why));
        }
        let prepared = match self.prepare(&args) {
            Ok(p) => p,
            Err(why) => return Ok(ToolResult::error(why)),
        };
        let asked = args["seconds"].as_u64().unwrap_or(self.fz().campaign_secs);
        if let Err(why) = self.budget(asked) {
            return Ok(ToolResult::error(why));
        }
        // A slot first; the wait is no fuzzing time, and the budget is
        // read again once it is granted.
        let Ok(permit) = self.shared.slots.acquire().await else { return Ok(ToolResult::error("no campaign slot")) };
        let seconds = match self.budget(asked) {
            Ok(s) => s,
            Err(why) => return Ok(ToolResult::error(why)),
        };
        let sb = match self.site.container().await {
            Ok(sb) => sb,
            Err(why) => return Ok(ToolResult::error(format!("the fuzzing container could not be made: {why}; reproduce with run_reproducer"))),
        };
        let kill = kill_step(sb.workdir());
        let _ = sb.exec(&kill, &ngnomes_sandbox::ExecOptions::timeout(30)).await;
        let before = self.state.lock().unwrap().campaigns.len();
        let ran = self.campaign(&sb, &prepared, seconds, asked).await;
        let _ = sb.exec(&kill, &ngnomes_sandbox::ExecOptions::timeout(30)).await;
        drop(permit);
        // A campaign this call recorded whose inputs never got into the function.
        let missed = {
            let st = self.state.lock().unwrap();
            if st.campaigns.len() > before { miss_note(&st.campaigns, &self.target) } else { String::new() }
        };
        match ran {
            Ok(Ran::Answer(text)) => Ok(ToolResult::text(format!("{text}{missed}"))),
            Ok(Ran::Replay { head, campaign, inputs }) => Ok(ToolResult::text(self.replay(&prepared, head, campaign, inputs).await?)),
            Err(why) => Ok(ToolResult::error(why)),
        }
    }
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
        read_log(&fixture(&format!("{name}.raw")), name)
    }

    /// The reading command run over a log, with the artifacts the
    /// committed sections of `artifacts_of` list.
    fn read_log(log: &str, artifacts_of: &str) -> Option<String> {
        if !(has("sh") && has("awk")) {
            return None;
        }
        let dir = scratch();
        std::fs::create_dir_all(dir.join("artifacts")).unwrap();
        std::fs::write(dir.join("fuzz.log"), log).unwrap();
        std::fs::write(dir.join("fuzz_report.awk"), REPORT_AWK).unwrap();
        let committed = fixture(&format!("{artifacts_of}.sections"));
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
        // libFuzzer's escaped text of the input spells its bytes as they are,
        // and can look like any line of the log: it is dropped before anything
        // else is read of a line, and the report before it stays whole.
        let raw = fixture("rec-candidate.raw");
        let dump = "REC-\\000\\377\\201\\377\\251\\251\\251\\251";
        assert!(raw.lines().any(|l| l == dump));
        for spelled in ["#5 the input bytes\\012", "#5\tNEW    cov: 99 ft: 99 corp: 9/9b", "INFO: Seed: 999 SECRET", "INFO: Loaded 1 modules   (9999 inline 8-bit counters)", "MS: 1 ChangeBit-", "Base64: UkVD", "NGNOMES-FUZZ-STATUS", "###### Recommended dictionary. ######"] {
            let log = raw.replace(dump, spelled);
            if let Some(read) = read_log(&log, "rec-candidate") {
                assert_eq!(read, fixture("rec-candidate.sections"), "{spelled}");
            }
        }
        // Spelling the end of the input region ends it early: code's own line after it is kept, no byte of the input.
        if let Some(read) = read_log(&raw.replace(dump, "Test unit written to x"), "rec-candidate") {
            assert_eq!(read.replace("artifact_prefix='/fuzz/artifacts/'; Test unit written to /fuzz/artifacts/crash-a0b38ea226dd9d63609d7a7af658890ed0e4d64f\n", ""), fixture("rec-candidate.sections"));
        }
        // A line the run printed is kept to 4 KiB, the report to 64 KiB.
        if has("sh") && has("awk") {
            let dir = scratch();
            let log = format!("#2\tINITED cov: 3\n{}\n{}", "A".repeat(10_000), "B\n".repeat(50_000));
            std::fs::write(dir.join("fuzz.log"), log).unwrap();
            std::fs::write(dir.join("r.awk"), REPORT_AWK).unwrap();
            let out = std::process::Command::new("sh").arg("-c").arg("awk -f r.awk fuzz.log").current_dir(&dir).output().unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            let text = String::from_utf8_lossy(&out.stdout);
            assert_eq!(text.lines().next().map(str::len), Some(4096));
            assert!(text.len() <= 65536 + 4097, "{}", text.len());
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
        Target { candidate: c, file: file.into(), function: function.into(), range, landmark_lines: landmarks, scope_functions: vec![function.into()], place: crate::tools::Place::Own, record_use: None, variant: crate::sanitize::Variant::AddressUndefined, facts: Default::default(), ties: Default::default() }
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
        // Strict C90 reads `//` as no comment, as the screen does not.
        for word in ["-std=c89", "-std=c90"] {
            assert!(link_words(word, &rules).unwrap_err().contains("no `//` comment"), "{word}");
        }
        assert!(link_words("-std=gnu89 -std=c99", &rules).is_ok());
        // A path the sysroot prefixes is absolute where the sysroot is `/`.
        for word in ["-I=/opt/rec/include", "-L=/opt/rec/lib", "-isystem =/opt/x", "-iquote=/opt/x", "-I=include", "=/opt/rec/lib/librec.a", "-Wl,-rpath,=/opt/x"] {
            assert!(link_words(word, &rules).unwrap_err().contains("sysroot"), "{word}");
        }
        assert!(link_words("-DHAVE_CONFIG_H", &LinkRules::default()).unwrap_err().contains("no compile database"));
        // The system's libraries where a distribution keeps 64-bit ones apart.
        assert_eq!(link_words("-L/usr/lib64 -L/usr/local/lib64/rec -I/usr/local/include -lz", &rules).unwrap().render(None), "-L/usr/lib64 -L/usr/local/lib64/rec -I/usr/local/include -lz");
        assert!(link_words("-L/usr/lib64x", &rules).is_err(), "at a path boundary");
        // The tree's own files by the work dir's path or the shell's: refused, with how to name them.
        for word in ["-I/work/include", "/work/.ngnomes/build-asan/librec.a", "-Wl,-rpath,/work/.ngnomes/build-asan"] {
            let why = link_words(word, &rules).unwrap_err();
            assert!(why.contains("absolute path") && why.contains("relative to the tree, without /work/ or $PWD"), "{word}: {why}");
        }
        for word in ["-Wl,-rpath,$PWD/.ngnomes/build-asan", "${PWD}/.ngnomes/build-asan/librec.a"] {
            assert!(link_words(word, &rules).unwrap_err().contains("relative to the tree, without /work/ or $PWD"), "{word}");
        }
        assert!(link_words("-I $PWD/include", &rules).unwrap_err().contains("without /work/ or $PWD"), "the word after a path flag");
        assert!(!link_words("$NGNOMES_LDFLAGS", &rules).unwrap_err().contains("$PWD"), "said only where the word names the work dir");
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
        // Paths are read in their normal form: `./`, `//` and `/./` spell no other directory.
        for plain in ["./.ngnomes/build/librec.a", ".ngnomes//build/librec.a", ".ngnomes/./build/librec.a", "-L./.ngnomes/build", "-L.ngnomes/build/", "-Wl,-rpath,./.ngnomes/build"] {
            assert!(link_words(plain, &rules).unwrap_err().contains("plain"), "{plain}");
        }
        let spelled = link_words("./.ngnomes/build-asan/librec.a -I./include -I . -Wl,-rpath,./.ngnomes//build-asan/", &rules).unwrap();
        assert_eq!(spelled.render(Some(&map)), ".ngnomes/build-fuzz/librec.a -Iinclude -I . -Wl,-rpath,.ngnomes/build-fuzz");
        assert_eq!(spelled.render(None), ".ngnomes/build-asan/librec.a -Iinclude -I . -Wl,-rpath,.ngnomes/build-asan");
        assert_eq!((normal("./a//b/./c/"), normal("./"), normal("/usr//include/"), normal("")), ("a/b/c".to_string(), ".".to_string(), "/usr/include".to_string(), String::new()));
        assert!(link_words("./src/../x.a", &rules).is_err(), "`..` stays");
        let project = LinkRules { harness_dir: Some("fuzz/"), ..rules };
        assert_eq!(link_words("./fuzz/common.c", &project).unwrap().sources, vec!["fuzz/common.c".to_string()]);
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

    /// What the next attempt reads of a campaign, one line each.
    #[test]
    fn a_campaign_reads_in_one_line() {
        use ngnomes_core::domain::{CrashSignature, FuzzCampaign, FuzzFinding};
        let base = FuzzCampaign { iteration: 0, harness: ".ngnomes-repro/fuzz-1c9e04aa.c".into(), seconds_run: 120, executions: 3_400_112, ..Default::default() };
        let nothing = FuzzCampaign { reach: Some(CampaignReach { status: ReachStatus::Reached, edges: Some((3, 16)), ..Default::default() }), ..base.clone() };
        assert_eq!(campaign_line(1, &nothing, "rec_parse"), "2 (attempt 1): fuzz-1c9e04aa.c, 120 s, 3.4M executions, nothing crashed; rec_parse reached, 3 of 16 edges");
        let sig = CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), frames: vec!["other_fn src/x.c:88".into()], ..Default::default() };
        let elsewhere = FuzzCampaign { iteration: 1, seconds_run: 41, executions: 41_000, ended: FuzzEnd::Crash, found: Some(FuzzFinding { signature: Some(sig), size: 9, ..Default::default() }), ..base.clone() };
        assert_eq!(campaign_line(2, &elsewhere, "rec_parse"), "3 (attempt 2): fuzz-1c9e04aa.c, 41 s, 41k executions, ended on asan heap-buffer-overflow in other_fn src/x.c:88 (not replayed)");
        let replayed = FuzzCampaign { ended: FuzzEnd::Crash, found: Some(FuzzFinding { at_candidate: true, replay_matched: Some(true), input_file: ".ngnomes-repro/crash-3f9a1c2b7d10.hex".into(), ..Default::default() }), ..base.clone() };
        assert!(campaign_line(0, &replayed, "f").ends_with("ended at the candidate, and its input replayed as the candidate's (.ngnomes-repro/crash-3f9a1c2b7d10.hex)"));
        let unbuilt = FuzzCampaign { ended: FuzzEnd::BuildFailed, ..base };
        assert_eq!(campaign_line(0, &unbuilt, "f"), "1 (attempt 1): fuzz-1c9e04aa.c: the harness did not build");
    }

    /// A fuzzing build that did not validate is named by its output's last
    /// line, where the build's error is, not by the command that began it.
    #[test]
    fn a_failed_fuzzing_build_is_named_by_its_last_line() {
        let note = "sanitizer variant `fuzz` did not validate (3 repair step(s)); last output:\n$ make\n[exit code 127, 43 ms]\n--- stderr (tail) ---\nsh: 1: make: not found\n";
        assert_eq!(build_failure(note), "the build's last line: `sh: 1: make: not found`");
        assert_eq!(build_failure("x\n\nrepair agent unavailable: no model\n"), "the build's last line: `x`");
    }

    /// The sanitized build's libraries against what the fuzzing build made,
    /// through the directory map; code's copies of project files; the
    /// compilers a replay can name.
    #[test]
    fn libraries_copies_and_compilers() {
        let site = Site { libraries: vec!["build-fuzz/librec.a".into()], map: Some(("build-asan".into(), "build-fuzz".into())), ..Default::default() };
        let (missing, common) = libraries_compared(&site, &["build-asan/librec.a".into(), "build-asan/librec.so".into()]);
        assert_eq!((missing, common), (vec!["build-asan/librec.so".to_string()], vec!["build-asan/librec.a".to_string()]));
        let unlisted = Site { libraries: vec![], ..site };
        assert!(libraries_compared(&unlisted, &["build-asan/librec.a".into()]).0.is_empty(), "a build that listed nothing says nothing");
        let body = "int rec_fuzz_parse_twice(void);\n";
        assert!(is_tree_copy(&tree_copy("fuzz/rec_fuzz_util.c", body.as_bytes()), body));
        assert!(!is_tree_copy(".ngnomes-repro/tree-00000000-rec_fuzz_util.c", body) && !is_tree_copy(".ngnomes-repro/repro.c", body));
        let named = |v: &str| plain_compiler(Some(&v.to_string()));
        assert_eq!((named("gcc"), named(" ccache  gcc "), named("/usr/bin/gcc-13")), ("gcc".to_string(), "ccache gcc".to_string(), "/usr/bin/gcc-13".to_string()));
        assert_eq!((named("$(evil)"), named("gcc -m32"), named("a b c"), plain_compiler(None)), (String::new(), String::new(), String::new(), String::new()));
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
        // Of the resource family, unbounded recursion by its entry, whatever
        // the point says the exhausted stack shows as; the signal rule still holds.
        for signal in [ExpectedSignal::Crash, ExpectedSignal::Asan, ExpectedSignal::Ubsan, ExpectedSignal::Unknown] {
            assert!(with(&|c| (c.family, c.cwe, c.expected_signal) = (CweFamily::Resource, Some(Cwe("CWE-674".into())), signal)), "{signal:?}");
        }
        for signal in [ExpectedSignal::Hang, ExpectedSignal::Tsan, ExpectedSignal::Msan, ExpectedSignal::Assertion] {
            assert!(!with(&|c| (c.family, c.cwe, c.expected_signal) = (CweFamily::Resource, Some(Cwe("CWE-674".into())), signal)), "{signal:?}");
        }
        assert!(!with(&|c| (c.family, c.cwe) = (CweFamily::Resource, Some(Cwe("CWE-401".into())))), "a leak");
        assert!(!with(&|c| (c.family, c.cwe, c.expected_signal) = (CweFamily::Resource, Some(Cwe("CWE-400".into())), ExpectedSignal::Crash)), "a crash is not the entry");
        assert!(!with(&|c| (c.family, c.cwe, c.expected_signal) = (CweFamily::Resource, None, ExpectedSignal::Crash)));
        // Who decides the trigger.
        assert!(!with(&|c| c.trigger = Trigger::Caller));
        assert!(!with(&|c| c.trigger = Trigger::Fault));
        assert!(with(&|c| c.trigger = Trigger::Input));
        // A signal a reproduction ran into: nobody asked who decides its
        // trigger, and its verdict is the run's.
        let promoted = |c: &mut VulnerabilityCandidate| {
            c.sources = vec!["reproduction".into()];
            c.verification = Some(Verification { verdict: Some(Verdict::Confirmed), attacker_reachable: true, ..Default::default() });
        };
        assert!(!with(&promoted));
        assert!(!with(&|c| {
            promoted(c);
            c.trigger = Trigger::Input;
        }), "not even with a generator's word");
        assert!(with(&|c| c.sources = vec!["reproduction".into(), "hunt:surface".into()]), "a point a pass raised too");
        // The verifier's word: reached only by misuse, or left to an observed
        // state, which keeps a point out only where it predicts no sanitizer's report.
        let state = |c: &mut VulnerabilityCandidate| c.verification = Some(Verification { verdict: Some(Verdict::Plausible), observable: "write-outside-object".into(), attacker_reachable: true, ..Default::default() });
        for signal in [ExpectedSignal::Asan, ExpectedSignal::Ubsan, ExpectedSignal::Crash] {
            assert!(with(&|c| {
                state(c);
                c.expected_signal = signal;
            }), "{signal:?}: a campaign can push the write past the object");
        }
        assert!(!with(&|c| {
            state(c);
            c.expected_signal = ExpectedSignal::Unknown;
        }), "a state with no report predicted");
        // The verdict's prediction, named before reproduction, decides where
        // it named one: `none` keeps a point out whatever the generator
        // expected, a sanitizer's report lets it in, another tool's does not.
        let predicting = |c: &mut VulnerabilityCandidate, report: &str, signal| {
            state(c);
            c.expected_signal = signal;
            c.verification.as_mut().unwrap().predicted_report = report.into();
        };
        assert!(!with(&|c| predicting(c, "none", ExpectedSignal::Asan)), "an intra-object write no sanitizer sees");
        assert!(with(&|c| predicting(c, "asan heap-buffer-overflow", ExpectedSignal::Unknown)));
        assert!(with(&|c| predicting(c, "ubsan index-out-of-bounds", ExpectedSignal::Unknown)));
        assert!(!with(&|c| predicting(c, "assertion", ExpectedSignal::Asan)));
        assert!(with(&|c| predicting(c, "a report off the list", ExpectedSignal::Asan)), "a name off the list leaves it to the expected signal");
        assert!(!with(&|c| predicting(c, "a report off the list", ExpectedSignal::Unknown)));
        assert!(!with(&|c| c.verification = Some(Verification { verdict: Some(Verdict::Confirmed), api_misuse_only: true, ..Default::default() })));
        assert!(with(&|c| c.verification = Some(Verification { verdict: Some(Verdict::Confirmed), attacker_reachable: true, ..Default::default() })));
    }

    /// The class with the way in. A point in code that parses the bytes a
    /// caller hands the interface is offered; one in code the interface
    /// reaches only through a function that takes a handle only code
    /// outside the tree makes (the connection the bytes come in on) is not,
    /// whoever decides those bytes. Where the facts are silent (a function
    /// they lack, facts made before typedef names were recorded) the class
    /// decides alone, and a class that does not fit is offered nothing.
    #[test]
    fn offered_by_class_and_by_the_way_in() {
        use crate::interface::{Interface, Reach};
        use ngnomes_discovery::graph::Graph;
        let header = "typedef struct rec rec_t;\nrec_t *rec_open(void);\nint rec_parse(rec_t *r, const unsigned char *buf, unsigned n);\nint rec_pull(Link *l, rec_t *r);\n";
        let source = "#include \"rec.h\"\nstruct rec { unsigned char body[16]; unsigned len; };\nstatic int rec_body(rec_t *r, const unsigned char *buf, unsigned n) { unsigned i; for (i = 0; i < n; i++) r->body[i] = buf[i]; return 0; }\nint rec_parse(rec_t *r, const unsigned char *buf, unsigned n) { return rec_body(r, buf, n); }\nstatic int rec_wire(rec_t *r, unsigned char *wire, unsigned n) { unsigned i; for (i = 0; i < n; i++) r->body[i] = wire[i]; return 0; }\nint rec_pull(Link *l, rec_t *r) { unsigned char w[64] = {0}; (void)l; return rec_wire(r, w, 64); }\n";
        let files = [(PathBuf::from("include/rec.h"), header.as_bytes().to_vec()), (PathBuf::from("src/rec.c"), source.as_bytes().to_vec())];
        let mut facts = ngnomes_analysis::extract::extract_texts(&files);
        let inventory = ngnomes_core::domain::SourceInventory { sources: files.iter().map(|(p, _)| p.clone()).collect(), ..Default::default() };
        ngnomes_analysis::finalize(&mut facts, &inventory, &ngnomes_analysis::FactsOptions::default());
        let mut graph = Graph::of(facts.functions.clone(), facts.call_edges.clone());
        graph.types = facts.types.clone();
        graph.typedefs = Some(facts.typedefs.clone());
        let interface = Interface::of(&graph);
        let buffer_fed = rec_target("rec_body", "src/rec.c", (3, 3), vec![]).candidate;
        let connection_fed = rec_target("rec_wire", "src/rec.c", (5, 5), vec![]).candidate;
        assert!(fits(&buffer_fed) && fits(&connection_fed), "both fit by class");
        assert_eq!(interface.reach(&graph, &buffer_fed), Reach::Callable);
        assert!(offered(&buffer_fed, &interface, &graph));
        assert_eq!(interface.reach(&graph, &connection_fed), Reach::Blocked { entries: vec!["rec_pull".into()], types: vec!["Link".into()] });
        assert!(!offered(&connection_fed, &interface, &graph));
        // A class that does not fit is offered nothing, whatever the way in.
        let mut hang = buffer_fed.clone();
        hang.expected_signal = ExpectedSignal::Hang;
        assert!(!offered(&hang, &interface, &graph));
        // Silent facts: a function they lack, and facts without typedef names.
        let mut unknown = connection_fed.clone();
        unknown.function_name = "rec_generated".into();
        assert!(offered(&unknown, &interface, &graph));
        graph.typedefs = None;
        let before = Interface::of(&graph);
        assert!(!before.applies && offered(&connection_fed, &before, &graph));
    }

    /// A miss is a campaign that ran inputs through instrumented code, none
    /// of them into the function by its own coverage line, and whose ending
    /// input, which no corpus holds, was not running there either.
    #[test]
    fn a_miss_is_read_from_the_campaigns_record() {
        use ngnomes_core::domain::{CrashSignature, FuzzCampaign, FuzzFinding};
        let target = rec_target("rec_body", "src/rec.c", (6, 18), vec![]);
        let reach = |status| Some(CampaignReach { status, ..Default::default() });
        let ran = |ended, status| FuzzCampaign { ended, counters: 51, reach: reach(status), ..Default::default() };
        let ended_in = |frames: &[&str]| Some(FuzzFinding { signature: Some(CrashSignature { tool: "asan".into(), kind: "heap-buffer-overflow".into(), frames: frames.iter().map(|f| f.to_string()).collect(), ..Default::default() }), ..Default::default() });
        for ended in [FuzzEnd::NothingFound, FuzzEnd::Crash, FuzzEnd::Timeout, FuzzEnd::OutOfMemory] {
            assert!(missed(&ran(ended, ReachStatus::NotReached), &target), "{ended:?}");
        }
        for status in [ReachStatus::Reached, ReachStatus::Inlined, ReachStatus::Unknown] {
            assert!(!missed(&ran(FuzzEnd::NothingFound, status), &target), "{status:?}");
        }
        for ended in [FuzzEnd::BuildFailed, FuzzEnd::DidNotStart, FuzzEnd::NoCoverage, FuzzEnd::HarnessError, FuzzEnd::Killed] {
            assert!(!missed(&ran(ended, ReachStatus::NotReached), &target), "{ended:?}");
        }
        assert!(!missed(&FuzzCampaign { counters: 0, ..ran(FuzzEnd::NothingFound, ReachStatus::NotReached) }, &target), "nothing instrumented");
        assert!(!missed(&FuzzCampaign { reach: None, ..ran(FuzzEnd::Crash, ReachStatus::NotReached) }, &target), "no coverage pass");
        // A crash elsewhere counts; one the function was running for does
        // not, by its name or, folded into its caller, by a line of its range.
        let crash = |frames: &[&str]| FuzzCampaign { found: ended_in(frames), ..ran(FuzzEnd::Crash, ReachStatus::NotReached) };
        assert!(missed(&crash(&["rec_other src/rec.c:40", "rec_parse src/rec.c:48"]), &target));
        assert!(!missed(&crash(&["memcpy ??:0", "rec_body src/rec.c:14", "rec_parse src/rec.c:53"]), &target));
        assert!(!missed(&crash(&["rec_parse src/rec.c:14"]), &target), "inlined into its caller");
        // An end no sanitizer reports (a hang, a trap libFuzzer catches) is
        // placed by libFuzzer's own stack, which the finding keeps as the
        // campaign's reading gives it; an abort the sanitizer reports, by its report.
        let markers = ["/work", ".ngnomes-repro", "misc.c"];
        let misc = rec_target("misc_parse", "misc.c", (5, 40), vec![]);
        let other = rec_target("misc_other", "misc.c", (50, 60), vec![]);
        for (name, ended) in [("end-timeout", FuzzEnd::Timeout), ("end-trap", FuzzEnd::Crash), ("end-abort", FuzzEnd::Crash)] {
            let c = parse_campaign(&fixture(&format!("{name}.sections")), &markers, 2716, false);
            assert_eq!(c.ended, ended, "{name}");
            assert_eq!(c.stack.is_empty(), c.observed.signature.is_some(), "{name}: {:?}", c.stack);
            let found = FuzzFinding { signature: c.observed.signature.clone(), stack: c.stack.clone(), ..Default::default() };
            let stopped = FuzzCampaign { found: Some(found), ..ran(ended, ReachStatus::NotReached) };
            assert!(!missed(&stopped, &misc), "{name}: the input it stopped on was running in misc_parse");
            assert!(missed(&stopped, &other), "{name}");
        }
        assert_eq!(parse_campaign(&fixture("end-timeout.sections"), &markers, 2716, false).stack, vec!["misc_parse misc.c:13", "LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-misc.c:7"]);
        // Two withdraw the tool, numbered as the agent is shown them.
        let campaigns = vec![ran(FuzzEnd::NothingFound, ReachStatus::NotReached), ran(FuzzEnd::NothingFound, ReachStatus::Reached), crash(&["rec_other src/rec.c:40"])];
        assert_eq!(misses(&campaigns, &target), vec![1, 3]);
        assert_eq!(miss_note(&campaigns[..1], &target), "\nA second campaign whose inputs never get into rec_body() withdraws fuzz_reproducer from this cluster.");
        assert_eq!(miss_note(&campaigns[..2], &target), "", "the last one got in");
        assert!(withdrawal(&campaigns[..2], &target).is_none());
        assert_eq!(withdrawal(&campaigns, &target).as_deref(), Some("fuzz_reproducer is withdrawn from this cluster: campaigns 1 and 3 ran inputs and none got into rec_body(); reproduce with run_reproducer, whose coverage says what a driver reaches"));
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
        assert_eq!(replay_run_command(".ngnomes-repro/ngnomes_replay-1c9e04aa", ".ngnomes-repro/crash-3f9a1c2b7d10.hex"), ".ngnomes-repro/ngnomes_replay-1c9e04aa .ngnomes-repro/crash-3f9a1c2b7d10.hex", "no command sets a runtime option");
        // The replay's allocation behaviour is code's, given to the run by
        // its rule: the variant's options, leaks off, the cap.
        let variant = crate::sanitize::Variant::AddressUndefined.runtime_env();
        let replay = replay_env(&variant);
        let asan = &replay["ASAN_OPTIONS"];
        assert!(asan.starts_with("abort_on_error=0:handle_abort=1:symbolize=1:detect_stack_use_after_return=1:print_stacktrace=1:") && asan.ends_with(":detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256") && !asan.contains("detect_leaks=1"), "{asan}");
        assert_eq!((replay["UBSAN_OPTIONS"].as_str(), replay_env(&replay)["ASAN_OPTIONS"].as_str()), (variant["UBSAN_OPTIONS"].as_str(), asan.as_str()), "the rest as it was; applied twice, the same");
        assert_eq!(portable_replay_run(".ngnomes-repro/r .ngnomes-repro/crash-3f9a1c2b7d10.hex"), "ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256 .ngnomes-repro/r .ngnomes-repro/crash-3f9a1c2b7d10.hex");
        assert_eq!(harness_copy("fuzz.c", "x"), format!(".ngnomes-repro/fuzz-{}.c", &ngnomes_context::sources::sha256_hex(b"x")[..8]));
        assert_eq!(tree_copy("fuzz/rec_fuzzer.c", b"x"), format!(".ngnomes-repro/tree-{}-rec_fuzzer.c", &ngnomes_context::sources::sha256_hex(b"x")[..8]));
        let min = minimize_command(".ngnomes-repro/fuzzer-1", "crash-46a5c6d08c0902ec6c71b3f2894d06b786da0ee6", 60, 10, 1536);
        assert!(min.contains("timeout -k 5 60 .ngnomes-repro/fuzzer-1 -minimize_crash=1 -max_total_time=10 -runs=1000000 -timeout=10 -rss_limit_mb=1536 -detect_leaks=0 -close_fd_mask=3 -artifact_prefix=$F/min/ $F/artifacts/crash-46a5c6d08c0902ec6c71b3f2894d06b786da0ee6 > $F/min.log 2>&1; grep -E"), "{min}");
        let check = check_command(".ngnomes-repro/fuzzer-1", "/fuzz/min/minimized-from-x", 10, 1536);
        assert!(check.contains("-artifact_prefix=$F/check/ /fuzz/min/minimized-from-x 2>&1") && check.contains("awk -f $F/fuzz_report.awk $F/one.log"), "{check}");
    }

    /// A request the replay's cap refused is read from the sanitizer's
    /// warning, and only one the default allocator would have granted. A
    /// record whose replay ran into one injects an allocation failure; a
    /// driver the agent wrote before the replay is no part of it.
    #[test]
    fn a_request_the_replays_cap_refused_is_allocation_failure_injection() {
        use ngnomes_core::domain::{Reproducer, RunRecord};
        let warn = |n: u64| format!("==7==WARNING: AddressSanitizer failed to allocate 0x{n:x} bytes\n");
        assert_eq!(capped_allocation(&format!("replay: 9 byte(s)\n{}", warn(0x3000_0001))), Some(0x3000_0001));
        assert_eq!(capped_allocation(&warn(256 << 20)), None, "within the cap");
        assert_eq!(capped_allocation(&warn(1 << 41)), None, "over the sanitizer's own limit: refused without the cap too");
        assert_eq!(capped_allocation(&format!("{}{}", warn(1 << 41), warn(0x4000_0000))), Some(0x4000_0000));
        assert_eq!(capped_allocation("==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020"), None);
        let mut rep = Reproducer::new(uuid::Uuid::new_v4());
        let replay = RunRecord { build_command: "cc $NGNOMES_CFLAGS .ngnomes-repro/fuzz-1c9e04aa.c .ngnomes-repro/ngnomes_replay.c -o .ngnomes-repro/ngnomes_replay-1 $NGNOMES_LDFLAGS".into(), run_command: ".ngnomes-repro/ngnomes_replay-1 .ngnomes-repro/crash-3f9a1c2b7d10.hex".into(), matched_expected: true, campaign: Some(0), ..Default::default() };
        rep.runs = vec![replay.clone(), RunRecord { build_command: String::new(), ..replay }];
        let files = [(".ngnomes-repro/repro.c", "#include <sys/resource.h>\nint main(void){ struct rlimit l = {1, 1}; return setrlimit(RLIMIT_AS, &l); }\n"), (".ngnomes-repro/fuzz-1c9e04aa.c", "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n")];
        assert_eq!(replay_injection(&rep, files), None, "the earlier driver is no part of the replay");
        rep.runs[1].capped_allocation = Some(0x3000_0001);
        assert_eq!(replay_injection(&rep, files).as_deref(), Some("max_allocation_size_mb=256 refused a request of 805,306,369 bytes"));
        rep.runs[1].capped_allocation = None;
        let wrapped = [(".ngnomes-repro/fuzz-1c9e04aa.c", "#include <errno.h>\nint LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return n ? 0 : ENOMEM; }\n")];
        assert_eq!(replay_injection(&rep, wrapped).as_deref(), Some("ENOMEM"), "the harness's own injection still counts");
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

/// The tool on two routed scripted sandboxes, the fuzzing container's
/// and the reproduction container's, answering with libFuzzer's real
/// output (`tests/fixtures/fuzz`).
#[cfg(test)]
mod tool_tests {
    use super::tests::{fixture, rec_target};
    use super::*;
    use crate::sanitize::BuildDirs;
    use crate::tools::{Evidence, ObserveReproducer, Place, RunReproducer, RunSettings, SubmitReproducer};
    use ngnomes_agent::Tool;
    use ngnomes_core::config::Config;
    use ngnomes_core::domain::SourceInventory;
    use ngnomes_core::scope::{ScanKind, ScanScope};
    use ngnomes_discovery::graph::Graph;
    use ngnomes_orchestrator::LayerContext;
    use ngnomes_sandbox::{ResourceLimits, ScriptedProvider, ScriptedSandbox};
    use ngnomes_store::{MemoryStore, Store};
    use serde_json::{json, Value};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    const CHECKS: &[&str] = &["signed-integer-overflow", "shift", "integer-divide-by-zero", "bounds", "null", "vla-bound", "nonnull-attribute", "returns-nonnull-attribute", "bool", "builtin", "unreachable", "object-size"];
    const FOUND: &str = "/fuzz/artifacts/crash-a0b38ea226dd9d63609d7a7af658890ed0e4d64f";
    const SMALL: &str = "/fuzz/min/minimized-from-a0b38ea226dd9d63609d7a7af658890ed0e4d64f";
    /// The replay's run, as code writes it: the replay binary given an
    /// input's hex file.
    const REPLAY_RUN: &str = " .ngnomes-repro/crash-";
    const LINK: &str = "-Iinclude .ngnomes/build-asan/librec.a";

    fn bytes(name: &str) -> Vec<u8> {
        std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fuzz").join(name)).unwrap()
    }

    /// A replay's output as gen.sh kept it: the run's stderr, and the exit status it noted.
    fn replay(name: &str) -> (i32, String) {
        let text = fixture(name);
        let (out, code) = text.trim_end().rsplit_once('\n').unwrap();
        (code.trim_start_matches("exit ").parse().unwrap(), format!("{out}\n"))
    }

    fn copy_dir(src: &Path, dst: &Path) {
        std::fs::create_dir_all(dst).unwrap();
        for e in std::fs::read_dir(src).unwrap().flatten() {
            let to = dst.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_dir(&e.path(), &to);
            } else {
                std::fs::copy(e.path(), &to).unwrap();
            }
        }
    }

    struct Rig {
        tool: FuzzReproducer,
        fuzz: Arc<ScriptedSandbox>,
        repro: Arc<ScriptedSandbox>,
        provider: Arc<ScriptedProvider>,
        store: Arc<MemoryStore>,
        root: PathBuf,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl Rig {
        async fn call(&self, args: Value) -> String {
            self.tool.call(args).await.unwrap().content
        }
        fn kinds(&self) -> Vec<String> {
            self.store.artifacts(self.tool.evidence.scan).unwrap().into_iter().map(|a| a.kind).collect()
        }
        fn artifact(&self, kind: &str) -> Option<Vec<u8>> {
            let scan = self.tool.evidence.scan;
            let a = self.store.artifacts(scan).unwrap().into_iter().find(|a| a.kind == kind)?;
            self.store.artifact_bytes(scan, &a.id).unwrap()
        }
        fn campaign_of(&self, name: &str) {
            self.fuzz.on_stdout("awk -v sections=1", fixture(&format!("{name}.sections")));
        }
    }

    /// The tool for `rec_body` (src/rec.c, lines 6 to 18, landmark 14) of
    /// a copy of the fixture project, its fuzzing container routed by label.
    fn rig(configure: impl FnOnce(&mut Config)) -> Rig {
        rig_for(configure, rec_target("rec_body", "src/rec.c", (6, 18), vec![14]))
    }

    fn rig_for(configure: impl FnOnce(&mut Config), mut target: Target) -> Rig {
        let root = std::env::temp_dir().join(format!("ngnomes-fuzz-tree-{}", uuid::Uuid::new_v4()));
        copy_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fuzz/rec"), &root);
        let sources: Vec<PathBuf> = ["include/rec.h", "src/rec.c", "src/legacy/rec.c", "fuzz/rec_fuzzer.c", "fuzz/rec_fuzz_util.c"].into_iter().map(PathBuf::from).collect();
        let inventory = SourceInventory { sources, ..Default::default() };
        let facts = ngnomes_analysis::extract(&root, &inventory, &ngnomes_analysis::FactsOptions::default()).unwrap();
        let mut graph = Graph::of(facts.functions.clone(), facts.call_edges.clone());
        graph.types = facts.types.clone();
        graph.objects = facts.objects.clone();
        let mut config = Config::default();
        config.reproduction.fuzz.seed = 2716;
        configure(&mut config);
        let store = Arc::new(MemoryStore::new());
        let (fuzz, repro) = (Arc::new(ScriptedSandbox::new()), Arc::new(ScriptedSandbox::new()));
        let provider = Arc::new(ScriptedProvider::new(Arc::clone(&repro)));
        provider.route("fuzz-", Arc::clone(&fuzz));
        let scan = uuid::Uuid::new_v4();
        let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "test".into() };
        let ctx = LayerContext::new(scan, scope, Arc::new(config), store.clone(), Arc::new(ngnomes_llm::MockProvider::new()), provider.clone()).tagged(None, Some(uuid::Uuid::new_v4()));
        let fz = ctx.config.reproduction.fuzz.clone();
        let site = Site { image: "ngnomes/rec-fuzz:1".into(), symbolizer: "/usr/bin/addr2line".into(), checks: CHECKS.iter().map(|c| c.to_string()).collect(), left_out: vec!["pointer-overflow".into()], ..Default::default() };
        let shared = Arc::new(Shared::new(site, fz.parallel));
        let limits = ResourceLimits { memory: fz.memory.clone(), cpus: ctx.config.reproduction.cpus, pids_limit: ctx.config.reproduction.pids_limit };
        let fsite = Arc::new(FuzzSite::new(provider.clone(), root.clone(), &shared.site.image, "rec_body", limits));
        target.place = Place::Path;
        let settings = RunSettings { compile_timeout_secs: 60, run_timeout_secs: 10, repeat_runs: 1, tsan_repeat_runs: 1, coverage: false, env: Default::default(), dirs: BuildDirs { sanitized: Some(".ngnomes/build-asan".into()), plain: Some(".ngnomes/build".into()) }, project: "rec".into() };
        let evidence = Evidence { store: store.clone(), scan, created_by: "test".into() };
        let tool = FuzzReproducer { ctx, shared, site: fsite, sandbox: repro.clone(), state: Arc::default(), target: Arc::new(target), settings, evidence, graph: Arc::new(graph), root: root.clone(), inventory: Arc::new(inventory) };
        Rig { tool, fuzz, repro, provider, store, root }
    }

    fn harness_call() -> Value {
        json!({"harness": fixture("harness.c"), "link": LINK, "seconds": 60})
    }

    /// The campaign's own report is rec_body's overflow, folded into its
    /// caller by the symbolizer: the input is shrunk, checked alone, read
    /// out, and replayed through the harness against the sanitized build,
    /// where it is an ordinary run that matches by the own-place rule.
    #[tokio::test]
    async fn a_crash_at_the_candidate_is_minimized_and_replayed_as_a_reproducer() {
        let r = rig(|_| {});
        r.campaign_of("rec-candidate");
        r.fuzz.on_stdout("-minimize_crash=1", fixture("rec-candidate.min"));
        r.fuzz.on_stdout("one.log", fixture("rec-candidate-min.check"));
        r.fuzz.with_file(FOUND, bytes("rec-candidate.input"));
        r.fuzz.with_file(SMALL, bytes("rec-candidate.min.input"));
        let (code, out) = replay("rec-candidate.replay");
        r.repro.on(REPLAY_RUN, code, out);
        let text = r.call(harness_call()).await;
        assert!(text.contains("found: asan heap-buffer-overflow in rec_parse src/rec.c:14 (fuzzing build), at the candidate; 12 bytes, minimized to 7 at the same place"), "{text}");
        assert!(text.contains("MATCH: asan heap-buffer-overflow at rec_body src/rec.c:14, the candidate's own place") && text.ends_with("To finish, call submit_reproducer with exactly this build and run."), "{text}");
        assert!(text.contains("45 counters instrumented") && text.contains("campaign 1: "), "{text}");

        // The fuzzing container's commands: the build, the campaign, the minimization, the check.
        let fuzz = r.fuzz.executed();
        let copy = ".ngnomes-repro/fuzz-9dc1a4fc.c";
        let (build, _) = fuzz.iter().find(|(c, _)| c.contains("|| clang ")).unwrap();
        let fuzzer = build.split_whitespace().nth(2).unwrap().to_string();
        assert!(fuzzer.starts_with(".ngnomes-repro/fuzzer-"), "{build}");
        assert_eq!(build, &fuzz_build_command(&CHECKS.iter().map(|c| c.to_string()).collect::<Vec<_>>(), &HarnessFiles { harness: copy.into(), ..Default::default() }, &fuzzer, LINK));
        assert!(!build.contains("-DLLVMFuzzer"), "a model harness has no hooks to rename");
        let (campaign, opts) = fuzz.iter().find(|(c, _)| c.contains("-print_final_stats=1")).unwrap();
        assert!(campaign.contains(&format!("{fuzzer} -max_total_time=60 -max_len=4096 -timeout=10 -rss_limit_mb=1536 -seed=2716 -detect_leaks=0 -close_fd_mask=3")), "{campaign}");
        for never in ["-fork", "-jobs", "-workers", "-print_coverage", "-merge"] {
            assert!(!campaign.contains(never), "{never}");
        }
        assert!(opts.cwd.is_none(), "from the work dir");
        let asan = &opts.env["ASAN_OPTIONS"];
        assert!(asan.contains("max_allocation_size_mb=256") && asan.contains("detect_leaks=0") && opts.env["ASAN_SYMBOLIZER_PATH"] == "/usr/bin/addr2line", "{asan}");
        assert_eq!(opts.timeout, Duration::from_secs(60 + 10 + 120));
        let (minimize, opts) = fuzz.iter().find(|(c, _)| c.contains("-minimize_crash=1")).unwrap();
        assert!(minimize.contains("timeout -k 5 60 ") && opts.env["ASAN_OPTIONS"].contains("dedup_token_length=3") && opts.timeout == Duration::from_secs(120), "{minimize}");
        assert!(fuzz.iter().any(|(c, _)| c.contains("one.log") && c.contains(SMALL)), "the minimized input is run alone first");
        assert_eq!(r.fuzz.reads(), vec![FOUND.to_string(), SMALL.to_string()], "both read only once the gate passed");

        // The replay: the harness copy, code's main and the minimized input's hex file, judged as a run.
        let small = bytes("rec-candidate.min.input");
        let hex = hex_name(&small);
        let repro = r.repro.commands();
        assert!(repro.iter().any(|c| c.contains(&format!("cat > '{copy}'"))) && repro.iter().any(|c| c.contains("cat > '.ngnomes-repro/ngnomes_replay.c'")), "{repro:?}");
        let written = repro.iter().find(|c| c.contains(&format!("cat > '{hex}'"))).unwrap();
        assert!(written.contains("5245432d00a9a9") && written.contains("# nGnomes fuzz input: 7 byte(s)"), "{written}");
        let (build, run) = {
        let st = r.tool.state.lock().unwrap();
        let last = st.runs.last().unwrap();
        assert_eq!(last.build_command, format!("cc $NGNOMES_CFLAGS {copy} .ngnomes-repro/ngnomes_replay.c -o .ngnomes-repro/ngnomes_replay-{} {LINK} $NGNOMES_LDFLAGS", last.build_command.split("ngnomes_replay-").nth(1).unwrap().split_whitespace().next().unwrap()));
        assert_eq!(last.run_command, replay_run_command(last.build_command.split(" -o ").nth(1).unwrap().split_whitespace().next().unwrap(), &hex));
        assert!(last.matched_expected && last.campaign == Some(0), "{last:?}");
        let files: Vec<&str> = st.files.iter().map(|(p, _)| p.as_str()).collect();
        assert!(files.contains(&copy) && files.contains(&REPLAY_PATH) && files.contains(&hex.as_str()), "{files:?}");
        assert_eq!(unhex(&st.files.iter().find(|(p, _)| *p == hex).unwrap().1).unwrap(), small);
        assert!(st.unexpected().is_empty());
        // The campaign and its evidence.
        let c = &st.campaigns[0];
        assert_eq!((c.ended, c.seed, c.counters, c.max_len, c.allocation_cap_mb), (FuzzEnd::Crash, 2716, 45, 4096, 256));
        let found = c.found.as_ref().unwrap();
        assert!(found.at_candidate && !found.harness_fault && found.size == 12 && found.minimized == Some(7) && found.replay_matched == Some(true) && found.input_file == hex, "{found:?}");
        (last.build_command.clone(), last.run_command.clone())
        };
        // The replay runs with the campaign's allocation behaviour, given by code, not by its command.
        let (_, ran) = r.repro.executed().into_iter().find(|(c, _)| *c == run).unwrap();
        // With its runtime's reports written to the harness's own log.
        let (log, options) = ran.env["ASAN_OPTIONS"].strip_prefix("log_path=").and_then(|o| o.split_once(':')).unwrap();
        assert!(options == "detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256" && log.starts_with("/tmp/.ngnomes-runtime-"), "{}", ran.env["ASAN_OPTIONS"]);
        assert_eq!(r.artifact("fuzz-input").unwrap(), bytes("rec-candidate.input"));
        assert_eq!(r.artifact("fuzz-minimized").unwrap(), small);
        let log = String::from_utf8(r.artifact("fuzz-log").unwrap()).unwrap();
        assert!(!log.contains("0x52,0x45,0x43") && log.contains("heap-buffer-overflow"), "the sections, without the input");
        // submit_reproducer takes the replay's build and run.
        let submit = SubmitReproducer { state: Arc::clone(&r.tool.state) };
        assert!(submit.call(json!({"build": build, "run": run, "summary": "s"})).await.unwrap().finish.is_some());
    }

    /// A campaign that ends on another function's defect: one line, the
    /// record without the bytes, and how far it got in the candidate.
    #[tokio::test]
    async fn a_crash_elsewhere_is_recorded_without_its_bytes() {
        let r = rig(|_| {});
        r.campaign_of("rec-elsewhere");
        r.fuzz.on_stdout("-print_coverage=1", fixture("rec-elsewhere.cov"));
        let text = r.call(harness_call()).await;
        assert!(text.contains("ended on ubsan signed-integer-overflow in ? src/rec.c:40, which is not rec_body() or a function at most two calls below it on the stack: recorded, not replayed"), "{text}");
        assert!(text.contains("rec_body: inlined into rec_parse, reached; lines not reached: "), "{text}");
        assert!(r.fuzz.reads().is_empty(), "no byte read out");
        assert!(r.fuzz.commands().iter().any(|c| c.contains("-print_coverage=1")), "the coverage pass ran");
        assert!(!r.fuzz.commands().iter().any(|c| c.contains("-minimize_crash")));
        assert!(r.repro.commands().is_empty(), "nothing written or run in the reproduction container");
        assert!(!r.kinds().contains(&"fuzz-input".to_string()));
        {
            let st = r.tool.state.lock().unwrap();
            assert!(st.runs.is_empty() && st.unexpected().is_empty() && st.files.is_empty());
            let found = st.campaigns[0].found.as_ref().unwrap();
            assert!(!found.at_candidate && found.size == 2 && found.input_file.is_empty() && found.signature.as_ref().is_some_and(|s| s.kind == "signed-integer-overflow"));
            assert_eq!(st.campaigns[0].reach.as_ref().map(|r| r.status), Some(ReachStatus::Inlined));
        }
        // The same report again is named as the earlier campaign's.
        let text = r.call(harness_call()).await;
        assert!(text.contains("campaign 2: ") && text.contains("; ended on the same report as campaign 1 (ubsan signed-integer-overflow in ? src/rec.c:40): recorded, not replayed"), "{text}");
    }

    /// The minimized input that ends elsewhere is not kept: the input as
    /// found is replayed.
    #[tokio::test]
    async fn a_minimized_input_that_drifts_is_not_kept() {
        let r = rig(|_| {});
        r.campaign_of("rec-candidate");
        r.fuzz.on_stdout("-minimize_crash=1", fixture("rec-candidate.min"));
        r.fuzz.on_stdout("one.log", fixture("rec-elsewhere-found.check"));
        r.fuzz.with_file(FOUND, bytes("rec-candidate.input"));
        let (code, out) = replay("rec-candidate-found.replay");
        r.repro.on(REPLAY_RUN, code, out);
        let text = r.call(harness_call()).await;
        assert!(text.contains("the minimized input ended on ubsan signed-integer-overflow in ? src/rec.c:40 instead, so the input as found is replayed") && text.contains("MATCH"), "{text}");
        assert_eq!(r.fuzz.reads(), vec![FOUND.to_string()], "the drifted input is never read");
        assert!(!r.kinds().contains(&"fuzz-minimized".to_string()));
        let st = r.tool.state.lock().unwrap();
        assert_eq!(st.runs.len(), 1);
        assert!(st.runs[0].run_command.ends_with(&hex_name(&bytes("rec-candidate.input"))));
        assert_eq!(st.campaigns[0].found.as_ref().unwrap().minimized, None);
    }

    /// A minimized input that does not show the fault in the sanitized
    /// build: the input as found is replayed, and is the match.
    #[tokio::test]
    async fn a_minimized_input_that_does_not_replay_falls_back_to_the_original() {
        let r = rig(|_| {});
        r.campaign_of("rec-candidate");
        r.fuzz.on_stdout("-minimize_crash=1", fixture("rec-candidate.min"));
        r.fuzz.on_stdout("one.log", fixture("rec-candidate-min.check"));
        r.fuzz.with_file(FOUND, bytes("rec-candidate.input"));
        r.fuzz.with_file(SMALL, bytes("rec-candidate.min.input"));
        let (small_hex, found_hex) = (hex_name(&bytes("rec-candidate.min.input")), hex_name(&bytes("rec-candidate.input")));
        let (code, quiet) = replay("rec-ok.replay");
        r.repro.on(format!(" {small_hex}"), code, quiet.replace("rec-ok.hex", small_hex.trim_start_matches(".ngnomes-repro/")));
        let (code, out) = replay("rec-candidate-found.replay");
        r.repro.on(format!(" {found_hex}"), code, out);
        let text = r.call(harness_call()).await;
        assert!(text.contains("The minimized input did not show the fault in the sanitized build; the input as found is replayed.") && text.ends_with("exactly this build and run."), "{text}");
        let st = r.tool.state.lock().unwrap();
        assert_eq!(st.runs.len(), 2);
        assert!(!st.runs[0].matched_expected && st.runs[1].matched_expected);
        assert!(st.runs.iter().all(|r| r.campaign == Some(0) && !r.build_command.is_empty()), "each replay rebuilds, so a fresh tree can");
        let found = st.campaigns[0].found.as_ref().unwrap();
        assert_eq!((found.replay_matched, found.input_file.as_str(), found.minimized), (Some(true), found_hex.as_str(), Some(7)), "the input that matched");
    }

    /// A fault the harness raised: one line, nothing read, nothing replayed.
    #[tokio::test]
    async fn a_harness_fault_is_one_line() {
        let r = rig(|_| {});
        r.campaign_of("rec-harness-fault");
        let text = r.call(harness_call()).await;
        assert!(text.contains("the harness itself faulted (asan stack-buffer-overflow in LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-fault.c:10): fix the harness; nothing was replayed."), "{text}");
        assert!(r.fuzz.reads().is_empty() && r.repro.commands().is_empty());
        assert!(!r.fuzz.commands().iter().any(|c| c.contains("-print_coverage=1") || c.contains("-minimize_crash")));
        assert!(r.tool.state.lock().unwrap().campaigns[0].found.as_ref().unwrap().harness_fault);
    }

    /// An input that shows nothing, or another signal, in the sanitized
    /// build is reported as such, and nothing it showed is promoted.
    #[tokio::test]
    async fn an_input_that_does_not_crash_alone_is_reported_and_not_promoted() {
        let r = rig(|_| {});
        r.campaign_of("rec-candidate");
        r.fuzz.on_stdout("-minimize_crash=1", fixture("rec-candidate.min"));
        r.fuzz.on_stdout("one.log", fixture("rec-candidate-min.check"));
        r.fuzz.with_file(FOUND, bytes("rec-candidate.input"));
        r.fuzz.with_file(SMALL, bytes("rec-candidate.min.input"));
        // The replays: one silent, one another function's overflow.
        let small_hex = hex_name(&bytes("rec-candidate.min.input"));
        let (code, quiet) = replay("rec-ok.replay");
        r.repro.on(format!(" {small_hex}"), code, quiet);
        r.repro.on(REPLAY_RUN, 1, "src/rec.c:40:11: runtime error: signed integer overflow: 2147483647 + 88 cannot be represented in type 'int'\n    #0 0x55 in rec_other src/rec.c:40\n    #1 0x56 in rec_parse src/rec.c:48\n    #2 0x57 in LLVMFuzzerTestOneInput .ngnomes-repro/fuzz-9dc1a4fc.c:6\n    #3 0x58 in main .ngnomes-repro/ngnomes_replay.c:107\n\n");
        let text = r.call(harness_call()).await;
        assert!(text.contains("Found at the candidate in the fuzzing build, but its replay against the sanitized build did not show it there") && text.contains("(pointer-overflow)") && text.contains("Fuzzing build's report: `ERROR: AddressSanitizer: heap-buffer-overflow"), "{text}");
        let st = r.tool.state.lock().unwrap();
        assert_eq!(st.runs.len(), 2);
        assert!(st.runs.iter().all(|r| !r.matched_expected && r.campaign == Some(0)));
        assert!(st.runs[1].signature.as_ref().is_some_and(|s| s.kind == "signed-integer-overflow"));
        assert!(st.unexpected().is_empty(), "a replay's other signal is not promoted");
        assert_eq!(st.campaigns[0].found.as_ref().unwrap().replay_matched, Some(false));
    }

    /// A campaign that crashed nowhere says how far it got, an inlined
    /// candidate by its caller's line.
    #[tokio::test]
    async fn nothing_found_reports_reach_including_inlined() {
        let r = rig_for(|_| {}, rec_target("rec_body", "src/rec.c", (6, 18), vec![10, 14]));
        r.campaign_of("rec-nothing");
        r.fuzz.on_stdout("-print_coverage=1", fixture("rec-nothing.cov"));
        let text = r.call(harness_call()).await;
        assert!(text.contains("; nothing crashed. rec_body: inlined into rec_parse, reached; lines not reached: 10 (10 is a landmark)."), "{text}");
        {
            let st = r.tool.state.lock().unwrap();
            assert_eq!((st.campaigns[0].ended, st.campaigns[0].seconds_run), (FuzzEnd::NothingFound, 6));
            assert_eq!(st.campaigns[0].reach.as_ref().map(|r| (r.status, r.inlined_into.clone())), Some((ReachStatus::Inlined, "rec_parse".to_string())));
        }
        // Not reached by its own line, or unknown without one.
        let r = rig_for(|_| {}, rec_target("rec_unused", "src/rec.c", (56, 58), vec![]));
        r.campaign_of("rec-nothing");
        r.fuzz.on_stdout("-print_coverage=1", fixture("rec-avoid.cov"));
        let text = r.call(harness_call()).await;
        assert!(text.contains("rec_unused: never reached (no input got into it): check that the harness calls the code on its path (path_to_entry), that the seeds are of the format it parses, and that link names the library built for fuzzing (51 counters are instrumented)."), "{text}");
    }

    /// Two campaigns that ran inputs none of which got into the function
    /// withdraw the tool: the first one's answer says a second would, the
    /// second's says it did, and a third call runs nothing. A reach that is
    /// shown, or unknown, and a campaign that ran no input through
    /// instrumented code, count for nothing.
    #[tokio::test]
    async fn two_campaigns_that_never_get_in_withdraw_the_tool() {
        let campaigns = |r: &Rig| r.fuzz.commands().iter().filter(|c| c.contains("-max_total_time=")).count();
        let r = rig_for(|_| {}, rec_target("rec_unused", "src/rec.c", (56, 58), vec![]));
        r.campaign_of("rec-nothing");
        r.fuzz.on_stdout("-print_coverage=1", fixture("rec-avoid.cov"));
        let first = r.call(harness_call()).await;
        assert!(first.contains("rec_unused: never reached") && first.ends_with("\nA second campaign whose inputs never get into rec_unused() withdraws fuzz_reproducer from this cluster."), "{first}");
        let second = r.call(harness_call()).await;
        assert!(second.ends_with("\nfuzz_reproducer is withdrawn from this cluster: campaigns 1 and 2 ran inputs and none got into rec_unused(); reproduce with run_reproducer, whose coverage says what a driver reaches."), "{second}");
        assert_eq!(campaigns(&r), 2);
        let third = r.call(harness_call()).await;
        assert!(third.starts_with("error: fuzz_reproducer is withdrawn from this cluster: campaigns 1 and 2"), "{third}");
        assert_eq!((campaigns(&r), r.tool.state.lock().unwrap().campaigns.len()), (2, 2), "nothing ran");
        // The next attempt is told.
        assert!(withdrawal(&r.tool.state.lock().unwrap().campaigns, &r.tool.target).is_some());

        // Reached (rec_parse's own line), unknown (no line names it) and no
        // instrumented code: three campaigns each, none withdrawn.
        let cases = [
            (("rec_parse", (46, 54)), "rec-nothing", "rec-nothing.cov", (FuzzEnd::NothingFound, Some(ReachStatus::Reached))),
            (("rec_gone", (60, 62)), "rec-nothing", "rec-nothing.cov", (FuzzEnd::NothingFound, Some(ReachStatus::Unknown))),
            (("rec_unused", (56, 58)), "end-nocoverage", "rec-avoid.cov", (FuzzEnd::NoCoverage, None)),
        ];
        for (target, sections, coverage, shown) in cases {
            let ((function, range), what) = (target, format!("{} / {sections}", target.0));
            let r = rig_for(|_| {}, rec_target(function, "src/rec.c", range, vec![]));
            r.campaign_of(sections);
            r.fuzz.on_stdout("-print_coverage=1", fixture(coverage));
            for _ in 0..3 {
                let text = r.call(harness_call()).await;
                assert!(!text.contains("withdraw"), "{what}: {text}");
            }
            assert_eq!(campaigns(&r), 3, "{what}");
            let st = r.tool.state.lock().unwrap();
            assert!(st.campaigns.iter().all(|c| (c.ended, c.reach.as_ref().map(|r| r.status)) == shown), "{what}: {:?}", st.campaigns.iter().map(|c| (c.ended, c.reach.as_ref().map(|r| r.status))).collect::<Vec<_>>());
            assert!(misses(&st.campaigns, &r.tool.target).is_empty(), "{what}");
        }
    }

    /// The campaign's length is what the settings, the cluster's allowance
    /// and the layer's time leave; a call waits for a slot.
    #[tokio::test]
    async fn bounds_and_budgets() {
        let r = rig(|c| (c.reproduction.fuzz.max_secs_per_cluster, c.reproduction.fuzz.campaign_secs) = (5000, 120));
        r.campaign_of("rec-nothing");
        r.call(json!({"harness": fixture("harness.c"), "link": LINK, "seconds": 5000})).await;
        assert!(r.fuzz.commands().iter().any(|c| c.contains("-max_total_time=600 ")), "the longest allowed");
        r.call(json!({"harness": fixture("harness.c"), "link": LINK})).await;
        assert!(r.fuzz.commands().iter().any(|c| c.contains("-max_total_time=120 ")), "the default");
        assert!(r.call(json!({"harness": fixture("harness.c"), "link": LINK, "seconds": 5})).await.contains("too short to start"));
        // The cluster's allowance spent.
        r.tool.site.add_spent(Duration::from_secs(5000));
        let text = r.call(harness_call()).await;
        assert!(text.contains("the cluster's fuzzing time is used up") && text.contains("run_reproducer"), "{text}");
        // The layer's time nearly up.
        let mut short = rig(|_| {});
        short.tool.ctx.deadline = Some(std::time::Instant::now() + Duration::from_secs(70));
        let text = short.call(harness_call()).await;
        assert!(text.contains("the layer's time is nearly up"), "{text}");
        assert!(short.provider.specs().is_empty(), "no container made");
        // The operator's skip.
        let skip = rig(|_| {});
        skip.tool.ctx.control.skip(skip.tool.ctx.emitter.cluster.unwrap());
        assert!(skip.call(harness_call()).await.contains("the operator asked to skip"));
        // A third campaign waits for a slot, and its wait is no fuzzing time.
        let slots = rig(|_| {});
        slots.campaign_of("rec-nothing");
        let held = slots.tool.shared.slots.acquire_many(2).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(300), slots.tool.call(harness_call())).await.is_err(), "it waits");
        assert!(slots.fuzz.commands().is_empty());
        drop(held);
        assert!(slots.call(harness_call()).await.contains("nothing crashed"));
        assert!(slots.tool.site.spent() < Duration::from_secs(1));
        let _ = &mut short;
    }

    /// Every refusal is decided on the host, before a container is made.
    #[tokio::test]
    async fn the_harness_and_link_are_screened_before_anything_runs() {
        let r = rig(|_| {});
        let harness = |body: &str| format!("#include <stddef.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include \"rec.h\"\n{body}\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{\n    rec_parse(data, size);\n    return 0;\n}}\n");
        for (args, why) in [
            (json!({"harness": harness("static void s(int x) { if (x) abort(); }"), "link": LINK}), "abort"),
            (json!({"harness": harness(""), "link": "-Iinclude -Wl,--wrap=malloc"}), "--wrap"),
            (json!({"harness": harness(""), "link": "-Iinclude $(find . -name '*.a')"}), "no shell"),
            (json!({"harness": harness(""), "link": "-L.ngnomes/build -lrec"}), "plain"),
            (json!({"harness": harness("int rec_other(const unsigned char *b, size_t n);\nstatic int s(const uint8_t *d, size_t n) { return rec_other(d, n); }"), "link": LINK}), "past its interface"),
            (json!({"harness": harness(""), "harness_file": "fuzz/rec_fuzzer.c", "link": LINK}), "exactly one"),
            (json!({"link": LINK}), "exactly one"),
            (json!({"harness": harness(""), "name": "fuzz.c++", "link": LINK}), ".cxx"),
            (json!({"harness": harness(""), "name": "../fuzz.c", "link": LINK}), "file name"),
            (json!({"harness_file": "../etc/passwd", "link": LINK}), ".."),
            (json!({"harness_file": "fuzz/rec_fuzzer.c", "link": "-Iinclude src/rec.c"}), "its own directory"),
            (json!({"harness": harness(""), "link": LINK, "seeds": ["/etc/passwd"]}), "relative"),
            (json!({"harness": harness(""), "link": LINK, "seeds": [".ngnomes-repro/none.bin"]}), "no file you wrote"),
            (json!({"harness": harness(""), "link": LINK, "dictionary": ["a".repeat(65)]}), "1 to 64"),
            (json!({"harness": harness("#line 3 \"src/rec.c\"\nstatic int s(const uint8_t *d) { return d[1]; }"), "link": LINK}), "line directive"),
            (json!({"harness": harness("extern char **environ;\nstatic char *s(void) { return environ[0]; }"), "link": LINK}), "argument list"),
            (json!({"harness": harness("static int rewrite(void) { return 1; }\nstatic int early = rewrite();"), "name": "fuzz.cc", "link": LINK}), "runs no code outside its functions"),
            (json!({"harness": format!("#define REC_WIDE 1\n{}", harness("")), "link": LINK}), "before an include"),
        ] {
            let text = r.call(args).await;
            assert!(text.starts_with("error: ") && text.contains(why), "{why}: {text}");
        }
        // A quoted include that names one of the agent's files.
        r.tool.state.lock().unwrap().files.push((".ngnomes-repro/rec.h".into(), "int rec_parse(const unsigned char *b, unsigned long n);".into()));
        let text = r.call(harness_call()).await;
        assert!(text.contains("`rec.h`, which is also the name of a file you wrote"), "{text}");
        assert!(r.provider.specs().is_empty() && r.fuzz.commands().is_empty() && r.repro.commands().is_empty(), "nothing ran");
    }

    /// Seeds from the tree and from the agent's files, and a dictionary,
    /// are written by code and given to the campaign.
    #[tokio::test]
    async fn seeds_and_a_dictionary_reach_the_campaign() {
        let r = rig(|_| {});
        r.campaign_of("rec-nothing");
        r.tool.state.lock().unwrap().files.push((".ngnomes-repro/first.hex".into(), "# a record\n52 45 43 ff 00\n".into()));
        r.call(json!({"harness": fixture("harness.c"), "link": LINK, "seeds": [".ngnomes-repro/first.hex", "test/data/*.rec"], "dictionary": ["REC", "\\xff\\x00"], "max_len": 6})).await;
        let cmds = r.fuzz.commands();
        let seeds = cmds.iter().find(|c| c.starts_with("rm -rf /fuzz/seeds")).unwrap();
        assert!(seeds.contains("printf '\\122\\105\\103\\377\\000' > /fuzz/seeds/s0") && seeds.contains("printf '\\122\\105\\103\\002\\004\\141' > /fuzz/seeds/s1"), "the hex seed decoded, the tree's cut to max_len: {seeds}");
        let dict = cmds.iter().find(|c| c.contains("cat > '/fuzz/dict-")).unwrap();
        assert!(dict.contains("kw1=\"REC\"\nkw2=\"\\xff\\x00\"\n"), "{dict}");
        let path = dict.split("cat > '").nth(1).unwrap().split('\'').next().unwrap();
        assert!(cmds.iter().any(|c| c.contains("-max_len=6 ") && c.contains(&format!("-dict={path} "))), "{cmds:?}");
        let st = r.tool.state.lock().unwrap();
        assert_eq!((st.campaigns[0].seed_files, st.campaigns[0].dictionary, st.campaigns[0].max_len), (2, 2, 6));
    }

    /// One fuzzing container per cluster, kept across campaigns, with the
    /// kill step around every call and the artifacts cleared.
    #[tokio::test]
    async fn one_fuzzing_container_per_cluster_cleared_between_campaigns() {
        let r = rig(|_| {});
        r.campaign_of("rec-nothing");
        r.call(harness_call()).await;
        r.call(harness_call()).await;
        let specs: Vec<_> = r.provider.specs().into_iter().filter(|s| s.label.starts_with("fuzz-")).collect();
        assert_eq!(specs.len(), 1, "made once");
        let spec = &specs[0];
        assert_eq!((spec.label.as_str(), spec.network, spec.image.as_deref()), ("fuzz-rec_body", false, Some("ngnomes/rec-fuzz:1")));
        assert_eq!(spec.limits.as_ref().map(|l| l.memory.as_str()), Some("2g"));
        assert_eq!(spec.scratch, vec![("/fuzz".to_string(), "256m".to_string()), ("/tmp".to_string(), "64m".to_string())]);
        let cmds = r.fuzz.commands();
        let kill = kill_step("/work");
        assert_eq!(cmds.iter().filter(|c| **c == kill).count(), 4, "before and after each call");
        assert_eq!((cmds.first(), cmds.iter().filter(|c| c.contains("ngnomes_fuzz_init.o")).count()), (Some(&setup_command()), 3), "set up once; the init object compiled once, linked twice");
        let campaigns: Vec<&String> = cmds.iter().filter(|c| c.contains("-print_final_stats=1")).collect();
        assert!(campaigns.len() == 2 && campaigns.iter().all(|c| c.contains("rm -rf $F/artifacts $F/check && mkdir -p $F/artifacts $F/corpus $F/check")));
        assert_eq!(cmds.iter().position(|c| *c == kill), Some(5), "after the setup, before the campaign's own commands");
        assert!(cmds.last() == Some(&kill));
        r.tool.site.destroy().await;
        assert!(r.fuzz.is_destroyed());
    }

    /// A harness the project ships is copied by code, its hooks renamed in
    /// both builds, its own directory given to both, and its support
    /// source copied too; the record does not follow the tree file.
    #[tokio::test]
    async fn a_project_harness_is_copied_and_its_hooks_renamed() {
        let r = rig(|_| {});
        r.campaign_of("init-renamed");
        r.fuzz.on_stdout("-minimize_crash=1", "");
        r.fuzz.with_file("/fuzz/artifacts/crash-fde581089cc5dbf09f68afa74d48faddbd8e2de8", b"REC\x0d\x00\x00\x41\x42".to_vec());
        let (code, out) = replay("rec-candidate.replay");
        r.repro.on(REPLAY_RUN, code, out.replace(".ngnomes-repro/fuzz-9dc1a4fc.c:6", ".ngnomes-repro/tree-c8ca496d-rec_fuzzer.c:22"));
        let original = std::fs::read_to_string(r.root.join("fuzz/rec_fuzzer.c")).unwrap();
        let text = r.call(json!({"harness_file": "fuzz/rec_fuzzer.c", "link": "-Iinclude fuzz/rec_fuzz_util.c .ngnomes/build-asan/librec.a"})).await;
        assert!(text.contains("MATCH"), "{text}");
        let copy = ".ngnomes-repro/tree-c8ca496d-rec_fuzzer.c";
        let util = tree_copy("fuzz/rec_fuzz_util.c", std::fs::read_to_string(r.root.join("fuzz/rec_fuzz_util.c")).unwrap().as_bytes());
        let renames = "-DLLVMFuzzerInitialize=ngnomes_harness_init -DLLVMFuzzerCustomMutator=ngnomes_unused_mutator -DLLVMFuzzerCustomCrossOver=ngnomes_unused_crossover -DLLVMFuzzerMutate=ngnomes_unused_mutate";
        let build = r.fuzz.commands().into_iter().find(|c| c.contains("|| clang ")).unwrap();
        assert!(build.contains(&format!("{renames} -Ifuzz {copy} {util} .ngnomes-repro/ngnomes_fuzz_init.o")) && build.ends_with("-Iinclude .ngnomes/build-asan/librec.a"), "{build}");
        assert!(r.fuzz.commands().iter().any(|c| c.contains(&format!("cat > '{copy}'")) && c.contains("LLVMFuzzerInitialize")), "code's copy, byte for byte");
        let st = r.tool.state.lock().unwrap();
        let replay = st.runs.last().unwrap();
        assert!(replay.build_command.contains(&format!("{renames} -Ifuzz {copy} {util} .ngnomes-repro/ngnomes_replay.c")), "{}", replay.build_command);
        assert_eq!(st.campaigns[0].project_harness, "fuzz/rec_fuzzer.c");
        assert!(st.files.iter().any(|(p, c)| *p == util && c.contains("rec_fuzz_parse_twice")));
        drop(st);
        // A later edit of the tree's file does not change what was recorded.
        std::fs::write(r.root.join("fuzz/rec_fuzzer.c"), "int changed;\n").unwrap();
        let st = r.tool.state.lock().unwrap();
        assert_eq!(st.files.iter().find(|(p, _)| p == copy).map(|(_, c)| c.trim_end()), Some(original.trim_end()));
    }

    /// A harness the project keeps for several engines names a main for
    /// another one in a branch of a conditional. Each build's object
    /// decides: the fuzzing build's before anything links, the replay's
    /// before code's main is linked beside it; one that defines `main`
    /// stops there, with the reason.
    #[tokio::test]
    async fn a_project_harness_with_main_in_a_branch_is_decided_by_each_builds_object() {
        let engines = "#include <stddef.h>\n#include <stdint.h>\n#include \"rec.h\"\n#ifndef REC_NO_FUZZ_LIBFUZZER\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n    rec_parse(data, size);\n    return 0;\n}\n#elif !defined(REC_NO_FUZZ_AFL)\nint main(void) {\n    unsigned char buf[16] = {0};\n    rec_parse(buf, sizeof buf);\n    return 0;\n}\n#endif\n";
        let call = json!({"harness_file": "fuzz/engines_fuzzer.c", "link": LINK});
        let copy = tree_copy("fuzz/engines_fuzzer.c", engines.as_bytes());
        // The fuzzing build's object defines main: nothing is linked or run.
        let r = rig(|_| {});
        std::fs::write(r.root.join("fuzz/engines_fuzzer.c"), engines).unwrap();
        r.fuzz.on_stdout("ngnomes-main-check", "NGNOMES-MAIN-DEFINED\n");
        let text = r.call(call.clone()).await;
        assert!(text.starts_with("error: refused: ") && text.contains(&format!("{copy} defines `main` as the fuzzing build compiles it")) && text.contains("no campaign was built or run"), "{text}");
        let check = r.fuzz.commands().into_iter().find(|c| c.contains("ngnomes-main-check")).unwrap();
        assert!(check.contains(&format!("clang {} -DLLVMFuzzerInitialize=ngnomes_harness_init", harness_flags(&r.tool.shared.site.checks))) && check.contains(&format!("-Ifuzz -c {copy} -o ")) && check.contains(LINK), "{check}");
        assert!(!r.fuzz.commands().iter().any(|c| c.contains("|| clang ") || c.contains("-max_total_time")), "nothing built or run");
        assert!(r.tool.state.lock().unwrap().campaigns.is_empty() && r.repro.commands().is_empty());
        // An object no symbol lister read is not taken for one without main.
        let r = rig(|_| {});
        std::fs::write(r.root.join("fuzz/engines_fuzzer.c"), engines).unwrap();
        let text = r.call(call.clone()).await;
        assert!(text.contains("could not be read for one (no nm or llvm-nm)"), "{text}");
        // The fuzzing build leaves the branch out; the replay's compiler takes it.
        let r = rig(|_| {});
        std::fs::write(r.root.join("fuzz/engines_fuzzer.c"), engines).unwrap();
        r.fuzz.on_stdout("ngnomes-main-check", "NGNOMES-MAIN-ABSENT\n");
        r.repro.on_stdout("ngnomes-main-check", "NGNOMES-MAIN-DEFINED\n");
        r.campaign_of("rec-candidate");
        r.fuzz.on_stdout("-minimize_crash=1", "");
        r.fuzz.with_file(FOUND, bytes("rec-candidate.input"));
        let text = r.call(call.clone()).await;
        assert!(text.contains(&format!("the replay was not built: {copy} defines `main` as cc compiles it for the replay")), "{text}");
        let check = r.repro.commands().into_iter().find(|c| c.contains("ngnomes-main-check")).unwrap();
        assert!(check.contains("cc $NGNOMES_CFLAGS -DLLVMFuzzerInitialize=ngnomes_harness_init") && check.contains(&format!("-Ifuzz -c {copy} -o ")) && check.contains(LINK), "{check}");
        assert!(!r.repro.commands().iter().any(|c| c.contains(REPLAY_RUN)), "no replay was built or run");
        assert_eq!(r.tool.state.lock().unwrap().campaigns[0].found.as_ref().unwrap().replay_matched, Some(false));
        // Neither object defines it: the campaign and its replay go on as for any harness.
        let r = rig(|_| {});
        std::fs::write(r.root.join("fuzz/engines_fuzzer.c"), engines).unwrap();
        r.fuzz.on_stdout("ngnomes-main-check", "NGNOMES-MAIN-ABSENT\n");
        r.repro.on_stdout("ngnomes-main-check", "NGNOMES-MAIN-ABSENT\n");
        r.campaign_of("rec-candidate");
        r.fuzz.on_stdout("-minimize_crash=1", "");
        r.fuzz.with_file(FOUND, bytes("rec-candidate.input"));
        let (code, out) = replay("rec-candidate.replay");
        r.repro.on(REPLAY_RUN, code, out.replace(".ngnomes-repro/fuzz-9dc1a4fc.c:6", &format!("{copy}:5")));
        let text = r.call(call).await;
        assert!(text.contains("MATCH"), "{text}");
        // A harness with no main anywhere is not checked at all.
        let r = rig(|_| {});
        r.campaign_of("rec-nothing");
        r.call(harness_call()).await;
        assert!(!r.fuzz.commands().iter().chain(r.repro.commands().iter()).any(|c| c.contains("ngnomes-main-check")));
    }

    /// The check is fixed text, and what it reads of an object is what
    /// the compilers put there: run where they are installed.
    #[test]
    fn the_main_check_reads_the_object() {
        let files = HarnessFiles { harness: ".ngnomes-repro/tree-1-engines.c".into(), support: vec![], include_dir: Some("fuzz".into()), project: true };
        let cmd = main_check_command("clang -fsanitize=address,fuzzer -g -O1", &files, ".ngnomes-repro/tree-1-engines.c", LINK);
        assert!(cmd.contains("clang -fsanitize=address,fuzzer -g -O1 -DLLVMFuzzerInitialize=ngnomes_harness_init") && cmd.contains(&format!("-Ifuzz -c .ngnomes-repro/tree-1-engines.c -o \"$o\" {LINK} >/dev/null")), "{cmd}");
        assert_eq!(crate::screen::screen_run(&cmd, "rec"), None, "the check passes the run screen");
        assert_eq!((parse_main_check("x\nNGNOMES-MAIN-ABSENT\n"), parse_main_check("NGNOMES-MAIN-DEFINED"), parse_main_check("NGNOMES-MAIN-UNBUILT\n"), parse_main_check("")), (MainCheck::Absent, MainCheck::Defined, MainCheck::Unbuilt, MainCheck::Unread));
        let Some(cc) = ["cc", "gcc", "clang"].into_iter().find(|c| std::process::Command::new(c).arg("--version").output().is_ok_and(|o| o.status.success())) else { return };
        let dir = std::env::temp_dir().join(format!("ngnomes-main-check-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join(".ngnomes-repro")).unwrap();
        // The header is found through `link`'s include directory, as the build finds it.
        let src = "#include <stddef.h>\n#include \"engines.h\"\nint LLVMFuzzerTestOneInput(const unsigned char *d, size_t n) { (void)d; (void)n; return ENGINES_ZERO; }\n#ifdef WITH_MAIN\nint main(void) { return 0; }\n#endif\n#ifdef WITH_WEAK\n__attribute__((weak)) int main(void) { return 0; }\n#endif\n";
        std::fs::write(dir.join(".ngnomes-repro/tree-1-engines.c"), src).unwrap();
        std::fs::create_dir_all(dir.join("include")).unwrap();
        std::fs::write(dir.join("include/engines.h"), "#define ENGINES_ZERO 0\n").unwrap();
        let plain = HarnessFiles { include_dir: None, project: false, ..files };
        let run = |flags: &str| {
            // The object goes where the test's own files are, not into the host's /tmp.
            let cmd = main_check_command(&format!("{cc} {flags}"), &plain, ".ngnomes-repro/tree-1-engines.c", "-Iinclude -lm").replace("/tmp/ngnomes-main-check", &dir.join("check").to_string_lossy());
            let out = std::process::Command::new("sh").arg("-c").arg(cmd).current_dir(&dir).output().unwrap();
            parse_main_check(&String::from_utf8_lossy(&out.stdout))
        };
        let listed = ["nm", "llvm-nm"].into_iter().any(|t| std::process::Command::new(t).arg("--version").output().is_ok_and(|o| o.status.success()));
        if listed {
            assert_eq!(run(""), MainCheck::Absent);
            assert_eq!(run("-DWITH_MAIN"), MainCheck::Defined);
            assert_eq!(run("-DWITH_WEAK"), MainCheck::Defined, "a weak main is one too");
        }
        assert_eq!(run("-DWITH_MAIN -Dint=@"), MainCheck::Unbuilt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The replay's commands are the agent's to run again, as code
    /// composed them: such a run is the campaign's, judged by the
    /// own-place rule, kept with the campaign, never promoted. Any other
    /// run of the input is refused (its bytes under another name, code's
    /// main with another input), and so is a write over the files code
    /// wrote for the replay; a driver of the agent's own keeps the path
    /// rule, and no state is observed in a campaign's input.
    #[tokio::test]
    async fn a_campaigns_input_run_again_is_the_campaigns() {
        let r = rig(|_| {});
        r.campaign_of("rec-candidate");
        r.fuzz.on_stdout("-minimize_crash=1", fixture("rec-candidate.min"));
        r.fuzz.on_stdout("one.log", fixture("rec-candidate-min.check"));
        r.fuzz.with_file(FOUND, bytes("rec-candidate.input"));
        r.fuzz.with_file(SMALL, bytes("rec-candidate.min.input"));
        // In the sanitized build both inputs fault three calls below the
        // candidate: the own-place rule refuses that, a driver's takes it.
        let caller = "=================================================================\n==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1 bp 0x2 sp 0x3\nWRITE of size 7 at 0x6020 thread T0\n    #0 0x1 in __asan_memcpy ??:?\n    #1 0x2 in rec_hex /work/src/rec.c:90\n    #2 0x3 in rec_utf16 /work/src/rec.c:80\n    #3 0x4 in rec_string /work/src/rec.c:70\n    #4 0x5 in rec_body /work/src/rec.c:12\n    #5 0x6 in LLVMFuzzerTestOneInput /work/.ngnomes-repro/fuzz-9dc1a4fc.c:6\n    #6 0x7 in main /work/.ngnomes-repro/ngnomes_replay.c:107\n\nSUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/rec.c:90 in rec_hex\n";
        r.repro.on(REPLAY_RUN, 1, caller);
        for run in ["mine .ngnomes-repro/mine.hex", "other in.bin"] {
            r.repro.on(run, 1, caller);
        }
        let text = r.call(harness_call()).await;
        assert!(text.contains("did not show it there"), "{text}");
        let target = Arc::new(Target { place: Place::Path, ..(*r.tool.target).clone() });
        // The path rule takes a fault under the candidate, at any depth.
        let obs = outcome::parse(&ngnomes_sandbox::CommandOutput { command: String::new(), exit_code: Some(1), timed_out: false, refused: false, stdout: String::new(), stderr: caller.into(), duration_ms: 1 }, &crate::tools::tree_markers("/work", &target));
        assert!(crate::tools::judge(&target, &obs, &Default::default()).0);
        let runner = RunReproducer { sandbox: r.repro.clone(), state: Arc::clone(&r.tool.state), target: Arc::clone(&target), settings: r.tool.settings.clone(), evidence: r.tool.evidence.clone() };
        let (build, run) = {
            let st = r.tool.state.lock().unwrap();
            (st.runs[0].build_command.clone(), st.runs[0].run_command.clone())
        };
        let again = runner.call(json!({"build": build, "run": run})).await.unwrap().content;
        assert!(again.starts_with("This run replays an input fuzzing campaign 1 found") && !again.contains("MATCH"), "{again}");
        // Its bytes under another name, run by a driver of the agent's: refused.
        let small = bytes("rec-candidate.min.input");
        let spaced: String = small.iter().map(|b| format!("{b:02x} ")).collect();
        r.tool.state.lock().unwrap().files.extend([(".ngnomes-repro/mine.c".to_string(), "int main(void) { return 0; }".to_string()), (".ngnomes-repro/mine.hex".to_string(), format!("# an input\n{spaced}\n"))]);
        let laundered = runner.call(json!({"build": "cc $NGNOMES_CFLAGS .ngnomes-repro/mine.c -o .ngnomes-repro/mine", "run": ".ngnomes-repro/mine .ngnomes-repro/mine.hex"})).await.unwrap().content;
        assert!(laundered.starts_with("error: refused: this run reads the input fuzzing campaign 1 found") && laundered.contains(&format!("build: {build}\nrun: {run}")), "{laundered}");
        // Code's main given an input of the agent's: refused too.
        let binary = run.split_whitespace().next().unwrap();
        let mains = runner.call(json!({"build": build, "run": format!("{binary} .ngnomes-repro/x.hex")})).await.unwrap().content;
        assert!(mains.starts_with("error: refused: this run reads the input fuzzing campaign 1 found"), "{mains}");
        // A run that names no such file is the agent's own.
        let own_driver = runner.call(json!({"build": "cc $NGNOMES_CFLAGS .ngnomes-repro/mine.c -o .ngnomes-repro/other", "run": ".ngnomes-repro/other in.bin"})).await.unwrap().content;
        assert!(own_driver.contains("MATCH") && !own_driver.contains("replays an input"), "a driver of the agent's keeps the path rule: {own_driver}");
        {
            let st = r.tool.state.lock().unwrap();
            let campaigns: Vec<Option<u32>> = st.runs.iter().map(|r| r.campaign).collect();
            assert_eq!(campaigns, vec![Some(0), Some(0), Some(0), None], "the refused runs ran nothing");
            assert!(st.runs[..3].iter().all(|r| !r.matched_expected));
            assert!(st.unexpected().is_empty(), "nothing a campaign's input showed is promoted");
            assert_eq!(st.campaign_named("", ".ngnomes-repro/ngnomes_replay-1 .ngnomes-repro/x.hex"), Some(0), "code's replay main with an input of the agent's");
        }
        // The files code wrote for the replay are not the agent's to change.
        let writer = crate::tools::WriteReproducer { sandbox: r.repro.clone(), state: Arc::clone(&r.tool.state), root: r.root.clone(), inventory: Arc::clone(&r.tool.inventory) };
        let hexes: Vec<String> = r.tool.state.lock().unwrap().inputs.iter().map(|i| i.path.clone()).collect();
        for path in [".ngnomes-repro/fuzz-9dc1a4fc.c".to_string(), REPLAY_PATH.to_string(), hexes[0].clone(), hexes[1].clone()] {
            let wrote = writer.call(json!({"path": path, "content": "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n"})).await.unwrap().content;
            assert!(wrote.starts_with(&format!("error: refused: {path} is code's own file for a fuzzing campaign's replay")), "{wrote}");
        }
        assert!(writer.call(json!({"path": "mine2.c", "content": "int main(void) { return 0; }\n"})).await.unwrap().content.starts_with("wrote "), "the agent's own files are its own");
        let observer = ObserveReproducer { sandbox: r.repro.clone(), state: Arc::clone(&r.tool.state), target, settings: r.tool.settings.clone(), evidence: r.tool.evidence.clone(), graph: Arc::clone(&r.tool.graph), debugger: true };
        let watched = observer.call(json!({"build": build, "run": run, "at": "rec_body", "field": "r->len"})).await.unwrap().content;
        assert!(watched.starts_with("error: ") && watched.contains("fuzzing campaign"), "{watched}");
    }

    /// A C++ harness's frames carry their parameters, blanks and all: its
    /// own function named like the candidate is still the harness's.
    #[tokio::test]
    async fn a_cplusplus_harness_function_named_like_the_candidate_is_the_harness() {
        let r = rig(|_| {});
        let sections = fixture("rec-candidate.sections").replace("    #1 0x557cc77a3d55 in rec_parse /work/src/rec.c:14", "    #1 0x557cc77a3d55 in rec_body(unsigned char const*, unsigned long) /work/.ngnomes-repro/fuzz-1c9e04aa.cc:7:44");
        r.fuzz.on_stdout("awk -v sections=1", sections);
        let text = r.call(json!({"harness": fixture("harness.c"), "name": "fuzz.cc", "link": LINK})).await;
        assert!(text.contains("the harness itself faulted (asan heap-buffer-overflow in rec_body .ngnomes-repro/fuzz-1c9e04aa.cc:7): fix the harness; nothing was replayed."), "{text}");
        assert!(r.fuzz.reads().is_empty() && r.repro.commands().is_empty());
    }

    /// A fault at the candidate's place that is not its defect is named
    /// with the judge's reason: here a NULL dereference, for an overflow.
    #[tokio::test]
    async fn a_fault_at_the_candidate_that_is_another_defect_is_named_by_why() {
        let r = rig(|_| {});
        let sections = fixture("rec-candidate.sections").replace("ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7bf2a3df0e11 at pc 0x557cc775b008 bp 0x7ffce9d48660 sp 0x7ffce9d47e20", "ERROR: AddressSanitizer: SEGV on unknown address 0x000000000008 (pc 0x557cc775b008 bp 0x7ffce9d48660 sp 0x7ffce9d47e20 T0)");
        assert!(sections.contains("SEGV on unknown address 0x000000000008"));
        r.fuzz.on_stdout("awk -v sections=1", sections);
        let text = r.call(harness_call()).await;
        assert!(text.contains("ended on asan SEGV in rec_parse src/rec.c:14: asan SEGV at the candidate's place (rec_parse src/rec.c:14), but a SEGV on the zero page is a NULL dereference, not a spatial defect"), "{text}");
        assert!(r.fuzz.reads().is_empty() && r.repro.commands().is_empty());
    }

    /// A campaign that ran is recorded with its time, whatever stops the
    /// call after it; a container that could not be set up is not kept.
    #[tokio::test]
    async fn what_a_campaign_took_is_kept_when_a_later_step_fails() {
        let r = rig(|_| {});
        r.campaign_of("rec-candidate");
        r.fuzz.on_stdout("-minimize_crash=1", "");
        let text = r.call(harness_call()).await;
        assert!(text.starts_with("error: ") && text.contains("reading the input"), "the input is not in the container: {text}");
        {
            let st = r.tool.state.lock().unwrap();
            assert_eq!(st.campaigns.len(), 1);
            assert!(st.campaigns[0].ended == FuzzEnd::Crash && st.campaigns[0].found.as_ref().is_some_and(|f| f.at_candidate && f.input_file.is_empty()), "{:?}", st.campaigns[0]);
        }
        assert!(r.tool.site.spent() > Duration::ZERO);
        let broken = rig(|_| {});
        broken.fuzz.on("-c .ngnomes-repro/ngnomes_fuzz_init.c", 1, "clang: error: no such file");
        let text = broken.call(harness_call()).await;
        assert!(text.contains("the fuzzing container could not be made") && broken.fuzz.is_destroyed(), "{text}");
        assert!(broken.call(harness_call()).await.contains("could not be made"));
        assert_eq!(broken.provider.specs().len(), 1, "not made again for the cluster");
    }

    /// A campaign whose libFuzzer ran with another seed than code's ran
    /// with options code did not give it: no replay.
    #[tokio::test]
    async fn the_options_libfuzzer_ran_with_are_checked() {
        let r = rig(|_| {});
        r.campaign_of("init-seed");
        let text = r.call(harness_call()).await;
        assert!(text.contains("the fuzzer did not run with code's options (`INFO: Seed: 4242`); nothing was replayed."), "{text}");
        assert!(r.fuzz.reads().is_empty() && r.repro.commands().is_empty());
        assert_eq!(r.tool.state.lock().unwrap().campaigns[0].ended, FuzzEnd::HarnessError);
    }

    /// A harness that does not build: the compiler's output, and the
    /// campaign recorded as such.
    #[tokio::test]
    async fn a_harness_that_does_not_build_is_answered_with_the_compiler_output() {
        let r = rig(|_| {});
        r.fuzz.on("|| clang ", 1, ".ngnomes-repro/fuzz-9dc1a4fc.c:6:5: error: call to undeclared function 'rec_parse'");
        let text = r.call(harness_call()).await;
        assert!(text.contains("— FAILED") && text.contains("call to undeclared function"), "{text}");
        assert!(!r.fuzz.commands().iter().any(|c| c.contains("-print_final_stats")));
        assert_eq!(r.tool.state.lock().unwrap().campaigns[0].ended, FuzzEnd::BuildFailed);
    }
}
