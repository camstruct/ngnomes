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

use ngnomes_build::layer::Install;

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

#[cfg(test)]
mod tests {
    use super::*;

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
