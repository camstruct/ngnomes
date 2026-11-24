//! Lazily validated sanitizer + coverage build variants (design review #13).
//!
//! From the Layer 1 snapshot image: run the profile's `sanitized` variant
//! (or derive one from the plain build), with `--coverage` added, then check
//! by *evidence* that objects carry sanitizer symbols and coverage notes
//! exist. On failure a short repair agent (same tools as Layer 1: `run`,
//! `validate_variant`, `submit_variant`) fixes the commands; `submit` is
//! only accepted after an identical validated proposal. The result is
//! committed as `ngnomes/<name>-<variant>:<hash>` and recorded on the
//! profile so later scans reuse it.
//!
//! The fuzzing build (`Variant::Fuzz`) is made the same way, for fuzzing
//! campaigns only: from the address variant's commands, with clang, the
//! fuzzing flags and no coverage, from unconfigured build directories,
//! and held to evidence of its own (`Variant::accepts`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{BuildProfile, BuildVariant, CweFamily};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_orchestrator::LayerContext;
use ngnomes_sandbox::{ExecOptions, Sandbox, SandboxSpec, EVIDENCE_PREFIX};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::ledger::LedgeredLlm;

/// Which sanitizer variant a cluster needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Variant {
    /// ASan + UBSan (+ LSan): spatial, temporal, pointer, integer, arithmetic, resource.
    AddressUndefined,
    /// TSan: concurrency. Cannot be linked together with ASan.
    Thread,
    /// The project built with clang for fuzzing campaigns: ASan,
    /// SanitizerCoverage and the UBSan checks both compilers report, no
    /// coverage. Made from the address variant's commands; no cluster runs
    /// in it, and `for_family` never returns it.
    Fuzz,
}

impl Variant {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "address+undefined" => Some(Variant::AddressUndefined),
            "thread" => Some(Variant::Thread),
            "fuzz" => Some(Variant::Fuzz),
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Variant::AddressUndefined => "address+undefined",
            Variant::Thread => "thread",
            Variant::Fuzz => "fuzz",
        }
    }
    pub fn for_family(family: CweFamily) -> Variant {
        match family {
            CweFamily::Concurrency => Variant::Thread,
            _ => Variant::AddressUndefined,
        }
    }
    /// Compiler and linker flags. The fuzzing build's are given here
    /// without UndefinedBehaviorSanitizer checks, which the toolchain's
    /// probe decides for a profile: `wanted_flags` has them.
    pub fn flags(&self, coverage: bool) -> String {
        let san = match self {
            // Every check but alignment ends the run. Code that reads a
            // wire format through cast pointers misaligns on every message,
            // and an aborting alignment check would stop each run before
            // the defect it is after; reported and gone past, it still
            // shows when it is the defect.
            Variant::AddressUndefined => "-fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=alignment",
            Variant::Thread => "-fsanitize=thread",
            Variant::Fuzz => return crate::fuzz::project_flags(&[]),
        };
        let mut s = format!("{san} -fno-omit-frame-pointer -g -O1");
        if coverage {
            s.push_str(" --coverage");
            // Plain gcov counters race under threads, and ThreadSanitizer
            // reports every one of them.
            if matches!(self, Variant::Thread) {
                s.push_str(" -fprofile-update=atomic");
            }
        }
        s
    }
    /// Symbols whose presence proves the instrumentation is in.
    pub fn symbol_pattern(&self) -> &'static str {
        match self {
            Variant::AddressUndefined | Variant::Fuzz => "__asan_init|__asan_report|__ubsan_handle|__asan_option",
            Variant::Thread => "__tsan_init|__tsan_read|__tsan_write|__tsan_func",
        }
    }
    /// Whether a build's evidence makes it this variant's build, and if
    /// not, why not. The standard variants need their sanitizer in the
    /// objects; whether coverage is wanted of them is decided beside this.
    /// The fuzzing build needs AddressSanitizer and SanitizerCoverage, and
    /// no gcov coverage (no notes, and no reference to its runtime, which
    /// fails every harness link without `--coverage`), no
    /// UndefinedBehaviorSanitizer check beyond those the probe gave it
    /// (a campaign would stop on reports no replay shows), and the
    /// sanitized build's layout (`layout_problem` says what is wrong
    /// with it).
    pub fn accepts(&self, ev: &VariantEvidence, layout_problem: Option<&str>) -> std::result::Result<(), String> {
        if *self != Variant::Fuzz {
            return if ev.sanitizer_symbols > 0 { Ok(()) } else { Err("either a step failed or nothing was compiled with the sanitizer flags".into()) };
        }
        if ev.sanitizer_symbols == 0 {
            return Err("nothing was compiled with AddressSanitizer: a step failed, or the flags did not reach the compiler".into());
        }
        if ev.guided == 0 {
            return Err("the objects carry no SanitizerCoverage (no __sanitizer_cov_* reference): -fsanitize=fuzzer-no-link did not reach the compiler, or the compiler was not clang".into());
        }
        if ev.gcno_files > 0 {
            return Err(format!("the build wrote {} gcov coverage note(s) (.gcno): --coverage or -ftest-coverage reached the compiler", ev.gcno_files));
        }
        if ev.gcov_refs > 0 {
            return Err(format!("the objects reference the gcov runtime ({} __gcov_ or llvm_gcda_ reference(s)): built with --coverage or -fprofile-arcs, they fail every harness link", ev.gcov_refs));
        }
        if ev.extra_checks > 0 {
            return Err(format!("the objects reference UndefinedBehaviorSanitizer checks beyond the flags given ({} reference(s)): a campaign would stop on reports no replay can show (meson's b_sanitize=undefined, or the project's own -fsanitize=undefined, -fsanitize=integer or -fsanitize=nullability, adds them)", ev.extra_checks));
        }
        match layout_problem {
            Some(p) => Err(p.to_string()),
            None => Ok(()),
        }
    }
    /// Run-time options for reproducer executions.
    pub fn runtime_env(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        match self {
            Variant::AddressUndefined | Variant::Fuzz => {
                env.insert("ASAN_OPTIONS".into(), "detect_leaks=1:abort_on_error=0:handle_abort=1:symbolize=1:allocator_may_return_null=1:detect_stack_use_after_return=1:print_stacktrace=1".into());
                // The build decides which checks end a run: halting on
                // every error would make the alignment check fatal again.
                env.insert("UBSAN_OPTIONS".into(), "print_stacktrace=1:halt_on_error=0:symbolize=1".into());
                env.insert("LSAN_OPTIONS".into(), "exitcode=23".into());
            }
            Variant::Thread => {
                env.insert("TSAN_OPTIONS".into(), "halt_on_error=1:symbolize=1:second_deadlock_stack=1".into());
            }
        }
        env
    }

    /// Run-time options for a reproducer's executions, in Layer 4 and in
    /// Layer 5: `runtime_env`, with each fatal signal the sanitizer reports
    /// handled by its runtime alone (`EXCLUSIVE_SIGNALS`). A handler the
    /// program installs otherwise takes the signal from the runtime, and no
    /// report is printed: the coverage shim's did so in every reproducer
    /// linked with coverage, where a SEGV, a stack exhausted by recursion or
    /// a SIGFPE printed nothing and an assertion no stack, and under
    /// ThreadSanitizer the shim's dump inside its handler stalled the run.
    /// The runtime's death callback, which the shim registers, still writes
    /// the coverage. A campaign and the project's own test suite keep
    /// `runtime_env`: neither links the shim, and a suite's own handlers are
    /// part of what it tests.
    pub fn run_env(&self) -> BTreeMap<String, String> {
        let mut env = self.runtime_env();
        let key = match self {
            Variant::AddressUndefined => "ASAN_OPTIONS",
            Variant::Thread => "TSAN_OPTIONS",
            Variant::Fuzz => return env,
        };
        if let Some(options) = env.get_mut(key) {
            let names: Vec<&str> = EXCLUSIVE_SIGNALS.iter().map(|o| o.split('=').next().unwrap_or(o)).collect();
            let mut kept: Vec<&str> = options.split(':').filter(|o| !o.is_empty() && !names.contains(&o.split('=').next().unwrap_or(o))).collect();
            kept.extend(EXCLUSIVE_SIGNALS);
            *options = kept.join(":");
        }
        env
    }
}

/// The fatal signals a sanitizer's runtime reports, each handled by it
/// alone (`2`: no handler the program installs replaces its own).
pub const EXCLUSIVE_SIGNALS: &[&str] = &["handle_segv=2", "handle_sigbus=2", "handle_sigfpe=2", "handle_sigill=2", "handle_abort=2"];

/// The commands a variant build runs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default)]
pub struct Plan {
    pub configure: Vec<String>,
    pub build: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// The flags a variant asks for today: its own, and for the fuzzing build
/// the UndefinedBehaviorSanitizer checks the toolchain's probe recorded
/// on the profile. Coverage is never part of the fuzzing build's.
pub fn wanted_flags(profile: &BuildProfile, variant: Variant, coverage: bool) -> String {
    match variant {
        Variant::Fuzz => crate::fuzz::project_flags(&fuzz_checks(profile)),
        _ => variant.flags(coverage),
    }
}

/// The checks the fuzzing build carries, as the probe recorded them.
fn fuzz_checks(profile: &BuildProfile) -> Vec<String> {
    profile.fuzz.as_ref().map(|t| t.checks.clone()).unwrap_or_default()
}

/// Derive the variant's commands from the profile: the declared sanitized
/// variant when it exists (ASan/UBSan only), otherwise the plain build with
/// the flags in `CFLAGS`/`CXXFLAGS`/`LDFLAGS`. Flags are also injected into
/// explicit `-DCMAKE_C_FLAGS=` arguments, in a build command as in a
/// configure command, which CMake would otherwise let shadow the
/// environment. The fuzzing build is derived from the address variant
/// (`fuzz_plan`).
pub fn plan(profile: &BuildProfile, variant: Variant, coverage: bool) -> Plan {
    if variant == Variant::Fuzz {
        return fuzz_plan(profile);
    }
    // A variant that was validated (and possibly repaired by the agent)
    // keeps its exact commands: the thread variant of a CMake tree builds
    // into its own directory, which the plain build would never touch.
    // Its `CFLAGS=…` and `-DCMAKE_C_FLAGS=…` arguments are brought up to
    // the flags wanted today, as a derived plan's are (merging adds only
    // what is missing): CMake ignores the environment's flags once such an
    // argument is given.
    if let Some(v) = profile.variants.get(variant.name()).filter(|v| !v.build.is_empty() || !v.configure.is_empty()) {
        let flags = variant.flags(coverage);
        let mut env = profile.plain.env.clone();
        env.extend(v.env.clone());
        let configure = v.configure.iter().map(|c| with_flags(c, &flags)).collect();
        let build = v.build.iter().map(|c| with_flags(c, &flags)).collect();
        return Plan { configure, build, env };
    }
    let base: &BuildVariant = match (variant, &profile.sanitized) {
        (Variant::AddressUndefined, Some(s)) if !s.build.is_empty() || !s.configure.is_empty() => s,
        _ => &profile.plain,
    };
    let flags = variant.flags(coverage);
    let mut env = profile.plain.env.clone();
    env.extend(base.env.clone());
    for key in ["CFLAGS", "CXXFLAGS", "LDFLAGS"] {
        let cur = env.get(key).cloned().unwrap_or_default();
        let merged = merge_flags(&cur, &flags);
        env.insert(key.into(), merged);
    }
    let configure = base.configure.iter().map(|c| with_flags(c, &flags)).collect();
    let build = base.build.iter().map(|c| with_flags(c, &flags)).collect();
    Plan { configure, build, env }
}

/// The fuzzing build's commands: its own validated ones when recorded,
/// otherwise those of the validated address variant, else the declared
/// sanitized build, else the plain one, so that the fuzzing build lays out
/// its libraries where the build every replay runs against has them.
/// Either way they are brought to the fuzzing flags of today
/// (`for_fuzzing`), and the environment names clang unless it already
/// names a clang.
fn fuzz_plan(profile: &BuildProfile) -> Plan {
    let flags = wanted_flags(profile, Variant::Fuzz, false);
    let declared = |v: &&BuildVariant| !v.build.is_empty() || !v.configure.is_empty();
    let base = profile
        .variants
        .get(Variant::Fuzz.name())
        .filter(declared)
        .or_else(|| profile.variants.get(Variant::AddressUndefined.name()).filter(declared))
        .or_else(|| profile.sanitized.as_ref().filter(declared))
        .unwrap_or(&profile.plain);
    let mut env = profile.plain.env.clone();
    env.extend(base.env.clone());
    for (key, value) in env.iter_mut() {
        if value.split_whitespace().any(sanitizer_or_coverage) {
            *value = retarget_value(value, &sanitizer_or_coverage, "");
        }
        if FLAG_VARIABLES.contains(&key.as_str()) {
            *value = merge_flags(value, &flags);
        }
    }
    for key in FLAG_VARIABLES {
        env.entry(key.to_string()).or_insert_with(|| flags.clone());
    }
    for (key, clang) in [("CC", "clang"), ("CXX", "clang++")] {
        if !env.get(key).is_some_and(|c| c.contains("clang")) {
            env.insert(key.into(), clang.into());
        }
    }
    let configure = base.configure.iter().map(|c| for_fuzzing(c, &flags)).collect();
    let build = base.build.iter().map(|c| for_fuzzing(c, &flags)).collect();
    Plan { configure, build, env }
}

/// The words of a flags value the fuzzing build takes out: sanitizer
/// selection and recovery, and either compiler's coverage. Its own come
/// back with the fuzzing flags.
fn sanitizer_or_coverage(word: &str) -> bool {
    word.starts_with("-fsanitize") || word.starts_with("-fno-sanitize") || word.starts_with("-fprofile-") || matches!(word, "--coverage" | "-ftest-coverage" | "-fcoverage-mapping" | "-lgcov")
}

/// A flags value without the words `drop` names, with `add` merged in. A
/// word `add` itself has stays where it is, so a value already brought
/// to `add` comes back unchanged.
fn retarget_value(value: &str, drop: &dyn Fn(&str) -> bool, add: &str) -> String {
    let added: Vec<&str> = add.split_whitespace().collect();
    let kept: Vec<&str> = value.split_whitespace().filter(|w| !drop(w) || added.contains(w)).collect();
    merge_flags(&kept.join(" "), add)
}

/// `cmd` brought from one build's flags to another's: every flags argument
/// it carries (`CFLAGS=…`, `CXXFLAGS=…`, `LDFLAGS=…`, `-DCMAKE_C_FLAGS=…`,
/// `-DCMAKE_CXX_FLAGS=…`, typed or not) loses the words `drop` names and
/// gains `add`, and CMake's per-configuration and linker flags lose them
/// too. The arguments are read as `inject_assignment_flags` and
/// `inject_cmake_flags` read them.
pub fn retarget_flags(cmd: &str, drop: &dyn Fn(&str) -> bool, add: &str) -> String {
    let cmd = rewrite_cmake(cmd, &CMAKE_FLAG_KEYS, |v| retarget_value(v, drop, add));
    let cmd = rewrite_cmake(&cmd, &CMAKE_OTHER_FLAG_KEYS, |v| if v.split_whitespace().any(drop) { retarget_value(v, drop, "") } else { v.to_string() });
    rewrite_assignments(&cmd, &FLAG_VARIABLES, |v| retarget_value(v, drop, add))
}

/// CMake's other flag variables: per configuration, and the linker's.
const CMAKE_OTHER_FLAG_KEYS: [&str; 11] = [
    "-DCMAKE_C_FLAGS_DEBUG=",
    "-DCMAKE_C_FLAGS_RELEASE=",
    "-DCMAKE_C_FLAGS_RELWITHDEBINFO=",
    "-DCMAKE_C_FLAGS_MINSIZEREL=",
    "-DCMAKE_CXX_FLAGS_DEBUG=",
    "-DCMAKE_CXX_FLAGS_RELEASE=",
    "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=",
    "-DCMAKE_CXX_FLAGS_MINSIZEREL=",
    "-DCMAKE_EXE_LINKER_FLAGS=",
    "-DCMAKE_SHARED_LINKER_FLAGS=",
    "-DCMAKE_MODULE_LINKER_FLAGS=",
];

/// The arguments that name CMake's compilers.
const CMAKE_C_COMPILER_KEYS: [&str; 3] = ["-DCMAKE_C_COMPILER=", "-DCMAKE_C_COMPILER:FILEPATH=", "-DCMAKE_C_COMPILER:STRING="];
const CMAKE_CXX_COMPILER_KEYS: [&str; 3] = ["-DCMAKE_CXX_COMPILER=", "-DCMAKE_CXX_COMPILER:FILEPATH=", "-DCMAKE_CXX_COMPILER:STRING="];

/// Switches that turn a build system's own coverage on.
const COVERAGE_SWITCHES: [&str; 3] = ["--enable-code-coverage", "--enable-coverage", "--enable-gcov"];

/// A command of the address variant (or the plain build) as the fuzzing
/// build runs it: its flags arguments retargeted to `flags`, meson's
/// sanitizer and coverage options off (`-Db_sanitize=none`,
/// `-Db_coverage=false`), the build systems' coverage switches dropped,
/// and the compilers it names clang and clang++.
fn for_fuzzing(cmd: &str, flags: &str) -> String {
    let mut c = retarget_flags(cmd, &sanitizer_or_coverage, flags);
    c = rewrite_cmake(&c, &["-Db_sanitize="], |_| "none".into());
    c = rewrite_cmake(&c, &["-Db_coverage="], |_| "false".into());
    for switch in COVERAGE_SWITCHES {
        c = remove_word(&c, switch);
    }
    c = rewrite_cmake(&c, &CMAKE_C_COMPILER_KEYS, |_| "clang".into());
    c = rewrite_cmake(&c, &CMAKE_CXX_COMPILER_KEYS, |_| "clang++".into());
    c = rewrite_assignments(&c, &["CC"], |_| "clang".into());
    rewrite_assignments(&c, &["CXX"], |_| "clang++".into())
}

/// `cmd` without each whole word `word` (and the blank before it).
fn remove_word(cmd: &str, word: &str) -> String {
    let mut out = String::with_capacity(cmd.len());
    let mut rest = cmd;
    while let Some(i) = rest.find(word) {
        let before = rest[..i].chars().next_back();
        let after = rest[i + word.len()..].chars().next();
        let whole = before.is_none_or(char::is_whitespace) && after.is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')'));
        if whole {
            out.push_str(rest[..i].trim_end_matches([' ', '\t']));
            rest = &rest[i + word.len()..];
        } else {
            out.push_str(&rest[..i + word.len()]);
            rest = &rest[i + word.len()..];
        }
    }
    out.push_str(rest);
    out
}

/// Where the fuzzing build's directory stands to the sanitized build's.
/// The same place, or both in the tree: a harness links what the replay
/// links, as written. Both out of the tree in different places: what the
/// replay links from the sanitized build's directory, the campaign links
/// from the fuzzing build's (`Some((sanitized, fuzzing))`). One in the
/// tree and one out of it: the same libraries do not exist at both
/// places, and the build does not validate.
pub fn fuzz_layout(sanitized: Option<&str>, fuzzing: Option<&str>) -> std::result::Result<Option<(String, String)>, String> {
    match (sanitized, fuzzing) {
        (None, None) => Ok(None),
        (Some(a), Some(b)) if a == b => Ok(None),
        (Some(a), Some(b)) => Ok(Some((a.to_string(), b.to_string()))),
        (Some(a), None) => Err(format!("the sanitized build is in {a} and the fuzzing build in the tree: a harness must find the libraries the replay links at the same places; build into a directory of its own, out of the tree, as the sanitized build does")),
        (None, Some(b)) => Err(format!("the sanitized build is in the tree and the fuzzing build in {b}: a harness must find the libraries the replay links at the same places; build in the tree, as the sanitized build does")),
    }
}

/// The build directory a plan's commands name, if out of the tree.
fn plan_dir(plan: &Plan) -> Option<String> {
    let mut cmds = plan.configure.clone();
    cmds.extend(plan.build.clone());
    build_dir(&cmds)
}

/// A command with `flags` written into the flag arguments it carries,
/// `-DCMAKE_C_FLAGS=…` and `CFLAGS=…` alike. A build command is read as a
/// configure command is: a CMake configure may sit in a variant's build
/// list, and `missing_flags` reads its arguments there. `cmake --build`
/// has no such argument and is left as it is.
fn with_flags(cmd: &str, flags: &str) -> String {
    inject_assignment_flags(&inject_cmake_flags(cmd, flags), flags)
}

/// The flag variables a command can set for the compiler and the linker.
const FLAG_VARIABLES: [&str; 3] = ["CFLAGS", "CXXFLAGS", "LDFLAGS"];

/// One `NAME=value` argument of a command for a variable.
struct Assignment {
    name: &'static str,
    /// Where the value is in the command, quotes excluded.
    start: usize,
    end: usize,
    quoted: bool,
    value: String,
}

/// The `NAME=value` arguments of a command for the flag variables that
/// can be merged into safely. Only a word of the command itself counts:
/// one that begins a top-level word (`EXTRA_CFLAGS=` and
/// `-DCMAKE_C_FLAGS=` are other variables, and an assignment inside a
/// quoted `sh -c '…'` belongs to another command). Only a value that is
/// single-quoted, double-quoted with no `\`, `$` or backtick, or unquoted
/// with no quote, escape, expansion or redirection, and that ends its
/// word, is taken: wrapped in new quotes, any other would read as other
/// shell. A command left unchanged by this is sent to repair when its
/// build lacks the flags.
fn flag_assignments(cmd: &str) -> Vec<Assignment> {
    assignments(cmd, &FLAG_VARIABLES)
}

/// `flag_assignments` for any of `names`, read by the same rules.
fn assignments(cmd: &str, names: &[&'static str]) -> Vec<Assignment> {
    let b = cmd.as_bytes();
    let ends_word = |j: usize| j >= b.len() || b[j].is_ascii_whitespace() || matches!(b[j], b';' | b'&' | b'|' | b')');
    let mut out = Vec::new();
    let (mut i, mut word_start) = (0usize, true);
    while i < b.len() {
        if word_start && !b[i].is_ascii_whitespace() {
            if let Some(name) = names.iter().copied().find(|n| cmd[i..].starts_with(&format!("{n}="))) {
                let v = i + name.len() + 1;
                let parsed = match b.get(v) {
                    Some(b'\'') => cmd[v + 1..].find('\'').map(|e| (v + 1, v + 1 + e, true)).filter(|(_, e, _)| ends_word(e + 1)),
                    Some(b'"') => cmd[v + 1..].find('"').map(|e| (v + 1, v + 1 + e, true)).filter(|(a, e, _)| ends_word(e + 1) && !cmd[*a..*e].contains(['\\', '$', '`'])),
                    _ => {
                        let e = (v..b.len()).find(|j| ends_word(*j)).unwrap_or(b.len());
                        (!cmd[v..e].contains(['\'', '"', '\\', '$', '`', '<', '>', '('])).then_some((v, e, false))
                    }
                };
                if let Some((start, end, quoted)) = parsed.filter(|(a, e, _)| !cmd[*a..*e].contains('$')) {
                    out.push(Assignment { name, start, end, quoted, value: cmd[start..end].to_string() });
                    i = end + usize::from(quoted);
                    word_start = false;
                    continue;
                }
            }
        }
        match b[i] {
            // A quoted string is one piece of a word, whatever it holds.
            b'\'' => i = cmd[i + 1..].find('\'').map(|e| i + 1 + e).unwrap_or(b.len()),
            b'"' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                i = j.min(b.len());
            }
            // An escaped byte is part of the word it is in, a blank or a
            // separator too. A line continuation is removed by the shell:
            // what follows it starts a word only where the backslash did.
            b'\\' => {
                if b.get(i + 1) != Some(&b'\n') {
                    word_start = false;
                }
                i += 2;
                continue;
            }
            _ => {}
        }
        word_start = i < b.len() && (b[i].is_ascii_whitespace() || matches!(b[i], b';' | b'&' | b'|' | b'('));
        i += 1;
    }
    out
}

/// Append `flags` inside the `CFLAGS=…`, `CXXFLAGS=…` and `LDFLAGS=…`
/// arguments of a command (`../configure CFLAGS='-g -O0'`, `make
/// CFLAGS=-O2`). Such an argument takes the place of the environment's
/// value, so flags carried only in the environment would never reach the
/// compiler: an autotools build configured that way had sanitizers and
/// no coverage. A value that takes the environment's own (`"$CFLAGS"`)
/// already has them and is left as it is.
pub fn inject_assignment_flags(cmd: &str, flags: &str) -> String {
    rewrite_assignments(cmd, &FLAG_VARIABLES, |v| merge_flags(v, flags))
}

/// Every `NAME=value` argument of `cmd` for one of `names` (read as
/// `flag_assignments` reads them), its value replaced by `f(value)`;
/// a bare value that gains a blank is quoted.
fn rewrite_assignments(cmd: &str, names: &[&'static str], f: impl Fn(&str) -> String) -> String {
    let mut out = cmd.to_string();
    // From the last to the first, so earlier positions stay valid.
    for a in assignments(cmd, names).into_iter().rev() {
        let value = f(&a.value);
        let replacement = if !a.quoted && value.contains(' ') { format!("'{value}'") } else { value };
        out.replace_range(a.start..a.end, &replacement);
    }
    out
}

/// The out-of-tree build directory named by configure/build commands
/// (`cmake -B dir`, `cmake --build dir`, `make/ninja -C dir`, `meson
/// setup dir`, or `cd dir && …` into a directory the commands make with
/// `mkdir`, as an autotools build out of the tree is written); `None` for
/// in-tree builds. A directory entered with `cd` that no command makes is
/// one of the tree's own (`cd src && make`), not a build's.
pub fn build_dir(commands: &[String]) -> Option<String> {
    let dir = |w: &str| {
        let d = w.trim_matches(|c| c == '\'' || c == '"').trim_end_matches('/');
        d.strip_prefix("./").unwrap_or(d).to_string()
    };
    for cmd in commands {
        let words: Vec<&str> = cmd.split_whitespace().collect();
        for (i, w) in words.iter().enumerate() {
            let next = || words.get(i + 1).map(|n| n.trim_matches(|c| c == '\'' || c == '"').to_string()).filter(|n| !n.starts_with('-'));
            match *w {
                "-B" | "-C" | "--build" | "--builddir" => {
                    if let Some(d) = next() {
                        return Some(d.trim_end_matches('/').to_string());
                    }
                }
                _ if w.starts_with("-B") && w.len() > 2 => return Some(w[2..].trim_end_matches('/').to_string()),
                _ if w.starts_with("-C") && w.len() > 2 => return Some(w[2..].trim_end_matches('/').to_string()),
                "setup" if words.first().map(|f| f.ends_with("meson")).unwrap_or(false) => {
                    if let Some(d) = next() {
                        return Some(d.trim_end_matches('/').to_string());
                    }
                }
                _ => {}
            }
        }
    }
    // The directories the commands make, and the first of them a command enters.
    let shell_words = |cmd: &str| cmd.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')')).filter(|w| !w.is_empty()).map(str::to_string).collect::<Vec<_>>();
    let mut made: Vec<String> = Vec::new();
    for cmd in commands {
        let words = shell_words(cmd);
        for (i, w) in words.iter().enumerate() {
            if w == "mkdir" {
                made.extend(words[i + 1..].iter().take_while(|n| !matches!(n.as_str(), "cd" | "mkdir")).filter(|n| !n.starts_with('-')).map(|n| dir(n)));
            }
        }
    }
    for cmd in commands {
        let words = shell_words(cmd);
        for (i, w) in words.iter().enumerate() {
            if let Some(d) = (w == "cd").then(|| words.get(i + 1)).flatten().map(|n| dir(n)) {
                if !d.is_empty() && made.contains(&d) {
                    return Some(d);
                }
            }
        }
    }
    None
}

/// Where the sanitized and the plain builds live, so a reproducer that
/// links the uninstrumented plain build can be refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildDirs {
    pub sanitized: Option<String>,
    pub plain: Option<String>,
}

impl BuildDirs {
    pub fn of(profile: &BuildProfile, plan: &Plan) -> Self {
        let mut cmds = plan.configure.clone();
        cmds.extend(plan.build.clone());
        let mut plain_cmds = profile.plain.configure.clone();
        plain_cmds.extend(profile.plain.build.clone());
        Self { sanitized: build_dir(&cmds), plain: build_dir(&plain_cmds) }
    }

    /// The plain build's directory where it is one of its own: apart from
    /// the sanitized build's (neither holds the other), a relative path
    /// inside the tree, and holding none of the tree's sources. A
    /// container that runs reproducers drops it: its library is not
    /// instrumented, and a change rebuilt into the sanitized build never
    /// reaches it, so a reproducer linked against it, however it found
    /// the library (a command that names it, a `find`, a script), fires
    /// on the unchanged code under any fix. With the directory gone such
    /// a reproducer does not build.
    pub fn plain_apart(&self, sources: &[std::path::PathBuf]) -> Option<&str> {
        let (plain, san) = (self.plain.as_deref()?, self.sanitized.as_deref()?);
        let inside = |a: &str, b: &str| a == b || a.starts_with(&format!("{b}/"));
        let ok = |d: &str| !d.is_empty() && d != "." && !d.starts_with('/') && !d.split('/').any(|p| p == ".." || p.is_empty()) && !d.contains(['\'', '\\', '$', '`', '*', '?', '\n']);
        if !ok(plain) || inside(plain, san) || inside(san, plain) {
            return None;
        }
        let holds = sources.iter().any(|s| inside(&s.to_string_lossy(), plain));
        (!holds).then_some(plain)
    }

    /// The plain build directory `text` refers to when it differs from the
    /// sanitized one (a path token, so `build` does not match `build-asan`).
    pub fn plain_used(&self, text: &str) -> Option<&str> {
        let (Some(plain), Some(san)) = (self.plain.as_deref(), self.sanitized.as_deref()) else { return None };
        if plain == san {
            return None;
        }
        let bytes = text.as_bytes();
        let mut from = 0;
        while let Some(pos) = text[from..].find(plain) {
            let end = from + pos + plain.len();
            let next = bytes.get(end).copied();
            let boundary = next.map(|c| !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')).unwrap_or(true);
            if boundary {
                return Some(plain);
            }
            from = end;
        }
        None
    }
}

/// Add each flag of `add` that `existing` lacks.
fn merge_flags(existing: &str, add: &str) -> String {
    let mut out = existing.trim().to_string();
    for f in add.split_whitespace() {
        if !out.split_whitespace().any(|e| e == f) {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(f);
        }
    }
    out
}

/// The CMake cache variables that hold the compiler's flags.
const CMAKE_FLAG_KEYS: [&str; 4] = ["-DCMAKE_C_FLAGS=", "-DCMAKE_CXX_FLAGS=", "-DCMAKE_C_FLAGS:STRING=", "-DCMAKE_CXX_FLAGS:STRING="];

/// The values of a command's `-DCMAKE_C_FLAGS=…` and `-DCMAKE_CXX_FLAGS=…`
/// arguments, quotes excluded, read the way `inject_cmake_flags` writes them.
/// Where a bare (unquoted) value ends: at a blank or a shell separator,
/// so a command that follows on the next line or after `;` is never read
/// into it.
fn bare_value_end(rest: &str) -> usize {
    rest.find(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')')).unwrap_or(rest.len())
}

fn cmake_flag_values(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    for key in CMAKE_FLAG_KEYS {
        let mut from = 0;
        while let Some(i) = cmd[from..].find(key) {
            let start = from + i + key.len();
            let rest = &cmd[start..];
            let value = match rest.chars().next() {
                Some(q @ ('"' | '\'')) => &rest[1..rest[1..].find(q).map(|e| e + 1).unwrap_or(rest.len())],
                _ => &rest[..bare_value_end(rest)],
            };
            out.push(value.to_string());
            from = start;
        }
    }
    out
}

/// Append `flags` inside `-DCMAKE_C_FLAGS=…` / `-DCMAKE_CXX_FLAGS=…`
/// arguments (quoted or bare).
pub fn inject_cmake_flags(cmd: &str, flags: &str) -> String {
    rewrite_cmake(cmd, &CMAKE_FLAG_KEYS, |v| merge_flags(v, flags))
}

/// Every `-D…=value` argument of `cmd` that begins with one of `keys`,
/// its value (quoted or bare) replaced by `f(value)`; a bare value that
/// gains a blank is quoted.
fn rewrite_cmake(cmd: &str, keys: &[&str], f: impl Fn(&str) -> String) -> String {
    let mut out = cmd.to_string();
    for key in keys {
        let mut from = 0;
        while let Some(i) = out[from..].find(key) {
            let start = from + i + key.len();
            let rest = &out[start..];
            let (value_end, quoted) = match rest.chars().next() {
                Some(q @ ('"' | '\'')) => (rest[1..].find(q).map(|e| start + 1 + e).unwrap_or(out.len()), true),
                _ => (start + bare_value_end(rest), false),
            };
            let value = if quoted { &out[start + 1..value_end] } else { &out[start..value_end] };
            let merged = f(value);
            let replacement = if quoted { merged } else if merged.contains(' ') { format!("\"{merged}\"") } else { merged };
            let (vs, ve) = if quoted { (start + 1, value_end) } else { (start, value_end) };
            out.replace_range(vs..ve, &replacement);
            from = vs + replacement.len();
        }
    }
    out
}

/// What the variant build produced, collected by code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VariantEvidence {
    pub objects: u32,
    pub sanitizer_symbols: u32,
    pub gcno_files: u32,
    pub gcov_available: bool,
    /// The fuzzing build's: references to SanitizerCoverage's
    /// initializers, which libFuzzer steers by.
    pub guided: u32,
    /// References to the gcov runtime (`__gcov_*`, `llvm_gcda_*`).
    pub gcov_refs: u32,
    /// References to the handler of an UndefinedBehaviorSanitizer check
    /// the fuzzing build leaves out.
    pub extra_checks: u32,
    /// Libraries the build made (at most `LIBRARIES_LISTED`), relative to
    /// the work dir.
    pub libraries: Vec<String>,
}

impl VariantEvidence {
    pub fn instrumented(&self) -> bool {
        self.sanitizer_symbols > 0
    }
    pub fn coverage(&self) -> bool {
        self.gcno_files > 0 && self.gcov_available
    }
}

const MARKER: &str = "/tmp/.ngnomes-variant-marker";

/// Coverage notes gcov is tried on, the largest first.
const NOTES_TRIED: usize = 20;

/// Libraries of a fuzzing build listed in its evidence.
pub const LIBRARIES_LISTED: usize = 24;

/// SanitizerCoverage's initializers: an object that references one is
/// instrumented for coverage-guided fuzzing.
const GUIDANCE_PATTERN: &str = "__sanitizer_cov_8bit_counters_init|__sanitizer_cov_pcs_init|__sanitizer_cov_trace_pc_guard_init";

/// What the build left, by code. A gcov counts only when it reads a
/// coverage note the build wrote: GCC's gcov reads clang's notes (or
/// another gcc's) as a list of no files, and `llvm-cov gcov` writes no
/// JSON, so with either every run would read as reaching nothing. A unit
/// whose code all sits under a false `#if` leaves a note of no functions,
/// which gcov reads as no files as well: the largest [`NOTES_TRIED`]
/// notes are tried, a note with functions being larger than one without,
/// and one that names a file is enough. With no note at all, a gcov that
/// is there counts.
///
/// The fuzzing build's evidence also counts the references to
/// SanitizerCoverage, to the gcov runtime and to the handlers of the
/// checks it leaves out (`forbidden`), and lists the libraries it made.
/// Every count of it is of what the project's objects and libraries
/// reference (`Symbols::Referenced`).
fn evidence_command(variant: Variant, forbidden: &[String]) -> String {
    if variant != Variant::Fuzz {
        return standard_evidence_command(variant);
    }
    let read = Symbols::Referenced;
    let extra = if forbidden.is_empty() { "echo UBEXTRA=0;".to_string() } else { symbol_count("UBEXTRA", &forbidden.join("|"), read) };
    format!(
        "{}; {} {} {extra} find . -path ./.git -prune -o -type f -newer {MARKER} \\( -name '*.a' -o -name '*.so' -o -name '*.so.*' \\) -print 2>/dev/null | head -{LIBRARIES_LISTED} | while read -r f; do echo \"LIB=${{f#./}}\"; done",
        evidence_lines(variant, read),
        symbol_count("SANCOV", GUIDANCE_PATTERN, read),
        symbol_count("GCOVREFS", "__gcov_|llvm_gcda_", read),
    )
}

/// Which of a build's symbols its evidence counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Symbols {
    /// Every symbol of the objects, shared libraries and executables the
    /// build made: the standard variants'. gcc links its sanitizer runtimes
    /// as shared libraries, so an executable it links holds the project's
    /// own references and no definition of the runtime's.
    Every,
    /// The undefined symbols of the objects and libraries the build made:
    /// what the project's code references. clang links its sanitizer
    /// runtime into every executable it links, and that runtime defines
    /// every handler and initializer looked for (a handler of every check,
    /// SanitizerCoverage's initializers, `__asan_init`), whether the
    /// project's code was compiled to reference them or not. An executable
    /// is no evidence of the fuzzing build, which a harness links through
    /// its objects and libraries.
    Referenced,
}

/// A shell step that prints `<key>=<count>`: the build's symbols, read as
/// `read` says, that match `pattern`.
fn symbol_count(key: &str, pattern: &str, read: Symbols) -> String {
    let (files, nm) = match read {
        Symbols::Every => ("\\( -name '*.o' -o -name '*.so' -o -name '*.so.*' -o -perm -u+x \\)", "nm -A"),
        Symbols::Referenced => ("\\( -name '*.o' -o -name '*.a' -o -name '*.so' -o -name '*.so.*' \\)", "nm -A -u"),
    };
    format!("n=$(find . -path ./.git -prune -o -type f -newer {MARKER} {files} -print 2>/dev/null | grep -v '\\.sh$' | head -300 | xargs -r {nm} 2>/dev/null | grep -c -E '{pattern}'); echo {key}=$n;")
}

/// The evidence of every variant build: objects, sanitizer references,
/// coverage notes and a gcov that reads them.
fn standard_evidence_command(variant: Variant) -> String {
    evidence_lines(variant, Symbols::Every)
}

fn evidence_lines(variant: Variant, read: Symbols) -> String {
    format!(
        "{EVIDENCE_PREFIX} o=$(find . -path ./.git -prune -o -type f -newer {MARKER} \\( -name '*.o' -o -name '*.a' -o -name '*.so' -o -name '*.so.*' -o -name '*.lo' \\) -print 2>/dev/null | head -5000 | wc -l); echo OBJECTS=$o; \
         {} \
         g=$(find . -path ./.git -prune -o -type f -newer {MARKER} -name '*.gcno' -print 2>/dev/null | head -5000 | wc -l); echo GCNO=$g; \
         notes=$(find . -path ./.git -prune -o -type f -newer {MARKER} -name '*.gcno' -exec wc -c {{}} + 2>/dev/null | grep '\\.gcno$' | sort -rn | head -{NOTES_TRIED}); \
         if ! command -v gcov >/dev/null 2>&1; then echo GCOV=no; \
         elif [ -z \"$notes\" ] || [ -n \"$(printf '%s\\n' \"$notes\" | while read -r size note; do if (cd \"$(dirname \"$note\")\" && gcov --json-format --stdout \"$(basename \"$note\")\" 2>/dev/null) | grep -q '\"file\":'; then echo yes; break; fi; done)\" ]; then echo GCOV=yes; \
         else echo GCOV=no; fi",
        symbol_count("SAN", variant.symbol_pattern(), read)
    )
}

pub fn parse_evidence(stdout: &str) -> VariantEvidence {
    let mut ev = VariantEvidence::default();
    for l in stdout.lines() {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("OBJECTS=") {
            ev.objects = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("SAN=") {
            ev.sanitizer_symbols = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("GCNO=") {
            ev.gcno_files = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("GCOV=") {
            ev.gcov_available = v.trim() == "yes";
        } else if let Some(v) = l.strip_prefix("SANCOV=") {
            ev.guided = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("GCOVREFS=") {
            ev.gcov_refs = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("UBEXTRA=") {
            // Unread, it counts against the build: the check is what keeps
            // a campaign from stopping on reports no replay shows.
            ev.extra_checks = v.trim().parse().unwrap_or(1);
        } else if let Some(v) = l.strip_prefix("LIB=").map(str::trim).filter(|v| !v.is_empty()) {
            if ev.libraries.len() < LIBRARIES_LISTED {
                ev.libraries.push(v.to_string());
            }
        }
    }
    ev
}

/// What the fuzzing build removes before it configures: a configured
/// CMake directory keeps its compiler (CMake loads the one recorded under
/// `CMakeFiles/` again), and so does a meson build directory.
const UNCONFIGURE: &str = "find . -path ./.git -prune -o -type f -name CMakeCache.txt -print 2>/dev/null | while read -r f; do rm -rf \"$f\" \"$(dirname \"$f\")/CMakeFiles\"; done; find . -path ./.git -prune -o -type d -name meson-private -print 2>/dev/null | while read -r m; do d=$(dirname \"$m\"); [ \"$d\" = . ] || rm -rf \"$d\"; done";

/// Run a plan in the sandbox and collect evidence. Sources are touched
/// first so an in-tree build from the snapshot recompiles everything with
/// the new flags instead of reusing the plain objects; the fuzzing build
/// also starts from unconfigured build directories, and its evidence
/// counts references to the handlers in `forbidden`.
pub async fn execute(sandbox: &dyn Sandbox, plan: &Plan, variant: Variant, timeout_secs: u64, forbidden: &[String]) -> Result<(bool, VariantEvidence, String)> {
    let opts = ExecOptions::timeout(timeout_secs).with_env(plan.env.clone());
    let unconfigure = if variant == Variant::Fuzz { format!("{UNCONFIGURE}; ") } else { String::new() };
    let prep = format!(
        "{EVIDENCE_PREFIX} {unconfigure}find . -path ./.git -prune -o -type f \\( -name '*.c' -o -name '*.cc' -o -name '*.cpp' -o -name '*.cxx' \\) -exec touch {{}} + 2>/dev/null; find . -name '*.gcno' -delete 2>/dev/null; find . -name '*.gcda' -delete 2>/dev/null; touch {MARKER}"
    );
    sandbox.exec(&prep, &ExecOptions::timeout(300)).await?;
    let mut log = String::new();
    for cmd in plan.configure.iter().chain(plan.build.iter()) {
        let out = sandbox.exec(cmd, &opts).await?;
        log.push_str(&out.describe());
        if !out.success() {
            return Ok((false, VariantEvidence::default(), log));
        }
    }
    let ev = sandbox.exec(&evidence_command(variant, forbidden), &ExecOptions::timeout(600).capturing(64 << 10)).await?;
    let evidence = parse_evidence(&ev.stdout);
    log.push_str(&format!("[evidence] objects={} sanitizer_symbols={} gcno={} gcov={}", evidence.objects, evidence.sanitizer_symbols, evidence.gcno_files, evidence.gcov_available));
    if variant == Variant::Fuzz {
        log.push_str(&format!(" coverage_guidance={} gcov_references={} extra_ubsan_checks={} libraries={}", evidence.guided, evidence.gcov_refs, evidence.extra_checks, evidence.libraries.len()));
    }
    log.push('\n');
    Ok((evidence.instrumented(), evidence, log))
}

// ---- repair agent -----------------------------------------------------------

#[derive(Default)]
struct State {
    validated: Option<Plan>,
    evidence: VariantEvidence,
    last_log: String,
    attempts: u32,
    /// The last proposal that built with the sanitizer but without the
    /// coverage notes: what is kept when nothing better validates.
    uncovered: Option<Plan>,
    /// Something ran in the container after the last proposal validated (a
    /// command, another proposal, which deletes every coverage note before
    /// it builds): the container no longer holds what validated.
    changed_since_validated: bool,
}

struct Run {
    sandbox: Arc<dyn Sandbox>,
    timeout: u64,
    state: Arc<Mutex<State>>,
}
#[async_trait]
impl Tool for Run {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "run".into(), description: "Run a shell command in the build container (project work dir): inspect the tree, check compiler/sanitizer availability (`cc -fsanitize=address -x c - </dev/null`), try a step.".into(), parameters: json!({"type":"object","properties":{"command":{"type":"string"},"timeout_secs":{"type":"integer"}},"required":["command"]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let cmd = args["command"].as_str().unwrap_or("").trim();
        if cmd.is_empty() {
            return Ok(ToolResult::error("command must not be empty"));
        }
        let secs = args["timeout_secs"].as_u64().unwrap_or(300).clamp(1, self.timeout);
        self.state.lock().unwrap().changed_since_validated = true;
        Ok(ToolResult::text(self.sandbox.exec(cmd, &ExecOptions::timeout(secs)).await?.describe()))
    }
}

struct Validate {
    sandbox: Arc<dyn Sandbox>,
    variant: Variant,
    timeout: u64,
    state: Arc<Mutex<State>>,
    /// Coverage is wanted: a proposal must leave coverage notes wherever
    /// its build has a gcov to read them with.
    coverage: bool,
    /// The fuzzing build's own rules, for that variant.
    fuzz: Option<FuzzRules>,
}

/// What a fuzzing build is held to beside its variant's evidence: the
/// sanitized build's directory, whose layout it keeps, and the handlers
/// of the checks it leaves out.
#[derive(Debug, Clone, Default)]
struct FuzzRules {
    sanitized_dir: Option<String>,
    forbidden: Vec<String>,
}

impl FuzzRules {
    fn of(profile: &BuildProfile, coverage: bool) -> Self {
        let standard = plan(profile, Variant::AddressUndefined, coverage);
        FuzzRules { sanitized_dir: BuildDirs::of(profile, &standard).sanitized, forbidden: crate::fuzz::extra_handlers(&fuzz_checks(profile)).into_iter().map(String::from).collect() }
    }
}

/// Whether a proposal's build is the variant's, and if not, why not.
fn verdict(variant: Variant, rules: Option<&FuzzRules>, proposal: &Plan, ev: &VariantEvidence) -> std::result::Result<(), String> {
    match rules {
        Some(r) => {
            let layout = fuzz_layout(r.sanitized_dir.as_deref(), plan_dir(proposal).as_deref()).err();
            Variant::Fuzz.accepts(ev, layout.as_deref())
        }
        None => variant.accepts(ev, None),
    }
}

/// A build with the sanitizer that lacks the coverage notes it could have:
/// coverage is wanted and the image has a gcov to read them with.
fn lacks_coverage(coverage: bool, ev: &VariantEvidence) -> bool {
    coverage && ev.gcov_available && ev.gcno_files == 0
}
fn plan_schema() -> Value {
    json!({"type":"object","properties":{
        "configure":{"type":"array","items":{"type":"string"}},
        "build":{"type":"array","items":{"type":"string"}},
        "env":{"type":"object","description":"CFLAGS/CXXFLAGS/LDFLAGS etc. for every step"}},
        "required":["build"]})
}
#[async_trait]
impl Tool for Validate {
    fn spec(&self) -> ToolSpec {
        let description = if self.fuzz.is_some() {
            "Execute a fuzzing build proposal (configure then build, with env) and check the evidence: objects must reference the AddressSanitizer runtime and SanitizerCoverage (__sanitizer_cov_* symbols), and carry no gcov coverage (no .gcno notes, no __gcov_ or llvm_gcda_ references) and no UndefinedBehaviorSanitizer check beyond the flags given; the build directory must stand where the sanitized build's does. A proposal must validate before it can be submitted."
        } else {
            "Execute a sanitizer build proposal (configure then build, with env) and check the evidence: objects must contain the sanitizer runtime symbols and, for coverage, .gcno notes must exist. A proposal must validate before it can be submitted."
        };
        ToolSpec { name: "validate_variant".into(), description: description.into(), parameters: plan_schema() }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let plan: Plan = match serde_json::from_value(args) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("proposal does not match the schema: {e}"))),
        };
        self.state.lock().unwrap().changed_since_validated = true;
        let forbidden = self.fuzz.as_ref().map(|r| r.forbidden.clone()).unwrap_or_default();
        let (instrumented, ev, log) = execute(self.sandbox.as_ref(), &plan, self.variant, self.timeout, &forbidden).await?;
        // Each proposal is judged by its own evidence.
        let judged = verdict(self.variant, self.fuzz.as_ref(), &plan, &ev);
        let ok = judged.is_ok() && !lacks_coverage(self.coverage, &ev);
        let mut st = self.state.lock().unwrap();
        st.attempts += 1;
        st.last_log = log.clone();
        // Kept without coverage only where coverage is wanted.
        if instrumented && !ok && self.coverage {
            st.uncovered = Some(plan.clone());
        }
        if ok {
            st.changed_since_validated = false;
            st.validated = Some(plan);
            st.evidence = ev.clone();
            if self.fuzz.is_some() {
                let made = ev.libraries.len();
                return Ok(ToolResult::text(format!("VALIDATED: {} object(s), {} sanitizer and {} coverage-guidance symbol reference(s), no gcov coverage, no UndefinedBehaviorSanitizer check beyond the flags, {made} librar{} made. Submit this exact proposal.\n{}", ev.objects, ev.sanitizer_symbols, ev.guided, if made == 1 { "y" } else { "ies" }, ngnomes_agent::truncate(&log, 6000))));
            }
            Ok(ToolResult::text(format!("VALIDATED: {} object(s), {} sanitizer symbol reference(s), {} coverage note(s), gcov {}. Submit this exact proposal.\n{}", ev.objects, ev.sanitizer_symbols, ev.gcno_files, if ev.gcov_available { "available" } else { "MISSING" }, ngnomes_agent::truncate(&log, 6000))))
        } else if let (Some(_), Err(why)) = (&self.fuzz, &judged) {
            Ok(ToolResult::text(format!("NOT VALIDATED ({} object(s), {} sanitizer and {} coverage-guidance symbol reference(s)): {why}.\n{}", ev.objects, ev.sanitizer_symbols, ev.guided, ngnomes_agent::truncate(&log, 12000))))
        } else {
            let why = if instrumented { "the objects carry the sanitizer but no coverage notes (.gcno): the coverage flag did not reach the compiler (an argument such as CFLAGS=… on a configure or make command takes the place of the environment's)" } else { "either a step failed or nothing was compiled with the sanitizer flags" };
            Ok(ToolResult::text(format!("NOT VALIDATED ({} object(s), {} sanitizer symbol reference(s), {} coverage note(s)): {why}.\n{}", ev.objects, ev.sanitizer_symbols, ev.gcno_files, ngnomes_agent::truncate(&log, 12000))))
        }
    }
}

struct Submit {
    state: Arc<Mutex<State>>,
}
#[async_trait]
impl Tool for Submit {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "submit_variant".into(), description: "Finish with the validated proposal (must be identical to the last VALIDATED one).".into(), parameters: plan_schema() }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let plan: Plan = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("proposal does not match the schema: {e}"))),
        };
        let st = self.state.lock().unwrap();
        match &st.validated {
            Some(v) if *v == plan => Ok(ToolResult::finish("accepted", args)),
            Some(_) => Ok(ToolResult::error("this proposal differs from the one that validated; validate it first")),
            None => Ok(ToolResult::error("no proposal has validated yet; call validate_variant")),
        }
    }
}

const REPAIR_SYSTEM: &str = "You repair a C/C++ build configuration so the project compiles with sanitizer instrumentation and gcov coverage inside a disposable container that already holds a working plain build. \
Goal: a configure+build proposal whose objects reference the sanitizer runtime (ASan/UBSan or TSan) and carry .gcno coverage notes. Typical fixes: pass the flags through the build system's own variables (CMAKE_C_FLAGS, CFLAGS/LDFLAGS for autotools and make, -Db_sanitize for meson), use a separate build directory, drop -Werror, disable shared libs if the sanitizer runtime cannot be linked into them, make sure the link step gets the same flags. \
Never install packages (no network). Validate with validate_variant, then submit the identical proposal with submit_variant. Do not claim success without validation.";

/// The repair system text of the fuzzing build. The standard text's goal
/// is gcov coverage, which would steer a repair to `--coverage` and break
/// every harness link. `flags` are the fuzzing build's; `standard` is the
/// address variant's plan, whose directory and library layout the
/// fuzzing build keeps.
pub fn fuzz_repair_system(flags: &str, standard: &Plan) -> String {
    format!(
        "You repair a C/C++ build configuration so the project compiles with clang for fuzzing, inside a disposable container that already holds a working plain build. \
Goal: a configure+build proposal whose objects reference the AddressSanitizer runtime and SanitizerCoverage (__sanitizer_cov_* symbols) and carry no gcov coverage: no .gcno notes, no --coverage, -fprofile-arcs or -ftest-coverage. \
The flags are `{flags}`, for clang only (CC=clang, CXX=clang++); gcc does not accept -fsanitize=fuzzer-no-link. \
A configured CMake or meson directory keeps its compiler: configure a fresh one, or remove CMakeCache.txt and CMakeFiles/ (meson: setup --wipe). \
clang leaves the sanitizer runtime out of shared libraries, so a link with -Wl,--no-undefined, -Wl,-z,defs or meson's default b_lundef fails on __asan_ symbols: drop that option (meson: -Db_lundef=false) or build static libraries. \
Add no UndefinedBehaviorSanitizer checks beyond the flags given (meson's b_sanitize=undefined adds them). \
Keep the build directory and library layout of the address+undefined variant, which validated with: configure {:?}, build {:?}, env {:?}. \
Never install packages (no network). Validate with validate_variant, then submit the identical proposal with submit_variant. Do not claim success without validation.",
        standard.configure, standard.build, standard.env
    )
}

/// Flags of `wanted` that the recorded variant was not built with, read
/// from its commands.
pub fn missing_flags(v: &BuildVariant, wanted: &str) -> Vec<String> {
    let built: Vec<&str> = v.env.values().map(String::as_str).chain(v.configure.iter().map(String::as_str)).chain(v.build.iter().map(String::as_str)).collect();
    if built.is_empty() {
        return Vec::new();
    }
    // A compiler-flags argument of a command takes the place of the
    // environment's value: a flag it does not carry did not reach the
    // compiler, whatever the environment held.
    let compile_values: Vec<String> = v.configure.iter().chain(v.build.iter()).flat_map(|c| flag_assignments(c).into_iter().filter(|a| a.name != "LDFLAGS").map(|a| a.value).chain(cmake_flag_values(c))).collect();
    wanted
        .split_whitespace()
        .filter(|w| !built.iter().any(|t| t.contains(w)) || compile_values.iter().any(|value| !value.split_whitespace().any(|f| f == *w)))
        .map(String::from)
        .collect()
}

/// Flags of `wanted` that the variant's image was not made for. The
/// profile records the flags each image was made for, and that record
/// decides: an image kept without coverage was accepted for those flags,
/// whatever its commands carry. A variant recorded before that was kept is
/// read from its commands.
pub fn stale_flags(profile: &BuildProfile, variant: Variant, wanted: &str) -> Vec<String> {
    match profile.image_flags.get(variant.name()) {
        Some(made_for) => wanted.split_whitespace().filter(|w| !made_for.split_whitespace().any(|f| f == *w)).map(String::from).collect(),
        None => profile.variants.get(variant.name()).map(|v| missing_flags(v, wanted)).unwrap_or_default(),
    }
}

/// Bring a recorded variant up to the flags it is missing: appended where
/// the flags travel in the environment (`plan` writes them into the
/// commands' own flag arguments), and the record dropped (so the commands
/// are derived afresh) where they travel in no environment variable.
pub fn refresh_flags(profile: &mut BuildProfile, name: &str, missing: &[String]) {
    profile.sanitized_images.remove(name);
    profile.image_coverage.remove(name);
    profile.image_flags.remove(name);
    let Some(v) = profile.variants.get_mut(name) else { return };
    let keys: Vec<String> = ["CFLAGS", "CXXFLAGS", "LDFLAGS"].iter().filter(|k| v.env.get(**k).map(|f| f.contains("-fsanitize")).unwrap_or(false)).map(|k| k.to_string()).collect();
    if keys.is_empty() {
        profile.variants.remove(name);
        return;
    }
    for k in keys {
        if let Some(f) = v.env.get_mut(&k) {
            f.push_str(&format!(" {}", missing.join(" ")));
        }
    }
}

/// Whether a variant's image carries coverage notes, as its build showed;
/// an image recorded before that was kept is taken to have them.
pub fn image_has_coverage(profile: &BuildProfile, variant: Variant) -> bool {
    profile.image_coverage.get(variant.name()).copied().unwrap_or(true)
}

/// Ensure the variant image exists for this profile: reuse, else build and
/// validate (repairing with a short agent if needed), snapshot, record on
/// the profile. `Ok(None)` means it could not be produced; the note says why.
///
/// The fuzzing build wants no coverage, is held to its own evidence
/// (`Variant::accepts`) and its repair to its own text, and a build of it
/// that does not validate is recorded on the profile's `fuzz` and not
/// tried again for the profile, unless the repair could not run (the
/// provider, or the scan's token budget, stopped it).
pub async fn ensure_image(ctx: &LayerContext, profile: &mut BuildProfile, variant: Variant) -> Result<(Option<String>, VariantEvidence, String)> {
    let cfg = &ctx.config.reproduction;
    let coverage = cfg.coverage && variant != Variant::Fuzz;
    if let (Variant::Fuzz, Some(failed)) = (variant, profile.fuzz.as_ref().and_then(|t| t.build_failed.clone())) {
        return Ok((None, VariantEvidence::default(), format!("the fuzzing build did not validate for this profile before, and is not tried again until a build file changes:\n{failed}")));
    }
    let wanted = wanted_flags(profile, variant, coverage);
    // An image made for other flags than this variant asks for today is
    // not this variant's image.
    let missing = stale_flags(profile, variant, &wanted);
    if !missing.is_empty() {
        ctx.note(format!("the {} image was built without {}; rebuilding it", variant.name(), missing.join(" ")));
        refresh_flags(profile, variant.name(), &missing);
    } else if let Some(img) = profile.sanitized_images.get(variant.name()) {
        if ctx.sandboxes.image_exists(img).await? {
            // What its build showed, where it was recorded; an image recorded
            // before that was kept is taken to have what was asked for.
            let covered = coverage && image_has_coverage(profile, variant);
            let note = if coverage && !covered { format!("reused {img}; WITHOUT COVERAGE: no run in this variant can say what it reached") } else { format!("reused {img}") };
            let libraries = if variant == Variant::Fuzz { profile.fuzz.as_ref().map(|t| t.libraries.clone()).unwrap_or_default() } else { Vec::new() };
            return Ok((Some(img.clone()), VariantEvidence { sanitizer_symbols: 1, gcno_files: u32::from(covered), gcov_available: covered, guided: u32::from(variant == Variant::Fuzz), libraries, ..Default::default() }, note));
        }
    }
    let Some(base) = profile.image.clone() else {
        return Ok((None, VariantEvidence::default(), "the build profile has no snapshot image (host backend or snapshot disabled); reproduction needs the Docker backend".into()));
    };
    let rules = (variant == Variant::Fuzz).then(|| FuzzRules::of(profile, cfg.coverage));
    let forbidden = rules.as_ref().map(|r| r.forbidden.clone()).unwrap_or_default();
    let judge = |p: &Plan, ev: &VariantEvidence| verdict(variant, rules.as_ref(), p, ev);
    let spec = SandboxSpec::new(ctx.scope.root.clone(), Some(base), false, format!("{}-{}", profile.key.name, variant.name().replace('+', "-")));
    let mut sandbox = ctx.sandboxes.create(&spec).await?;
    let first = plan(profile, variant, coverage);
    let (_, mut evidence, mut log) = execute(sandbox.as_ref(), &first, variant, cfg.sanitizer_build_timeout_secs, &forbidden).await?;
    let first_verdict = judge(&first, &evidence);
    // Coverage is what tells every run what it reached: a build without
    // its notes is repaired like a failed one, where the image has a gcov.
    let without_coverage = first_verdict.is_ok() && lacks_coverage(coverage, &evidence);
    let mut ok = first_verdict.is_ok() && !without_coverage;
    let mut final_plan = first.clone();
    let mut agent_steps = 0;
    // Whether a repair ran to an end of its own: its last step, its
    // submission, or the cluster's own token cap.
    let mut repair_concluded = true;
    // A build with the sanitizer and no coverage still serves, when nothing
    // better validates: runs say what they found, not what they reached.
    let mut uncovered = without_coverage.then(|| first.clone());
    let mut changed_after_validation = false;
    if !ok {
        let state: Arc<Mutex<State>> = Arc::default();
        let tools: Vec<Arc<dyn Tool>> = vec![
            Arc::new(Run { sandbox: Arc::clone(&sandbox), timeout: cfg.sanitizer_build_timeout_secs, state: Arc::clone(&state) }),
            Arc::new(Validate { sandbox: Arc::clone(&sandbox), variant, timeout: cfg.sanitizer_build_timeout_secs, state: Arc::clone(&state), coverage, fuzz: rules.clone() }),
            Arc::new(Submit { state: Arc::clone(&state) }),
        ];
        let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(LedgeredLlm::new(ctx.clone(), Tier::Main, cfg.max_tokens_per_cluster));
        let label = if variant == Variant::Fuzz { "repair fuzzing build".to_string() } else { format!("repair sanitizer build: {}", variant.name()) };
        let agent = AgentLoop::new(llm, tools, AgentConfig { max_steps: cfg.sanitizer_max_agent_steps, ..AgentConfig::default() }.nudged(2).labelled(label).observed(ctx.agent_observer()).steered(ctx.agent_steering()));
        let failed = match &first_verdict {
            Err(why) if variant == Variant::Fuzz => format!("The derived proposal did not validate: {why}."),
            _ if without_coverage => "The derived proposal built with the sanitizer, but its objects carry no coverage notes (.gcno): the coverage flag did not reach the compiler.".to_string(),
            _ => "The derived proposal failed:".to_string(),
        };
        let task = format!(
            "Project: {} (build system {}). Container holds the validated plain build (snapshot {}).\nVariant wanted: {} with flags `{}`.\n{}\nconfigure: {:?}\nbuild: {:?}\nenv: {:?}\n\nOutput (tail):\n{}\n\nProfile notes: {}\nFix the proposal and validate it.",
            profile.key.name,
            profile.build_system,
            profile.image.as_deref().unwrap_or("-"),
            variant.name(),
            wanted,
            failed,
            first.configure,
            first.build,
            first.env,
            ngnomes_agent::truncate(&log, 8000),
            profile.notes
        );
        let system = if variant == Variant::Fuzz { fuzz_repair_system(&wanted, &plan(profile, Variant::AddressUndefined, cfg.coverage)) } else { REPAIR_SYSTEM.to_string() };
        match agent.run(&system, &task).await {
            Ok(run) => {
                agent_steps = run.steps;
                if let AgentOutcome::Finished(v) = run.outcome {
                    let st = state.lock().unwrap();
                    if let Ok(p) = serde_json::from_value::<Plan>(v) {
                        final_plan = p;
                        evidence = st.evidence.clone();
                        log = st.last_log.clone();
                        ok = true;
                        changed_after_validation = st.changed_since_validated;
                    }
                }
            }
            Err(e) => {
                repair_concluded = ngnomes_orchestrator::llm::is_task_cap(&e);
                log.push_str(&format!("\nrepair agent unavailable: {e}"));
            }
        }
        if uncovered.is_none() {
            uncovered = state.lock().unwrap().uncovered.clone();
        }
    }
    // The submitted proposal validated, and then the repair went on in its
    // container (another proposal, which deletes every coverage note before
    // it builds, or a command): what the container holds is not what
    // validated. The proposal is built again in a fresh container from the
    // plain snapshot, and that one is kept; where it needs what the repair
    // did before it validated, it is built again in the repair's container.
    // Either build is judged by its own evidence, and neither is kept when
    // it does not validate.
    if ok && changed_after_validation {
        let fresh = ctx.sandboxes.create(&spec).await?;
        let (instrumented, ev, fresh_log) = execute(fresh.as_ref(), &final_plan, variant, cfg.sanitizer_build_timeout_secs, &forbidden).await?;
        if judge(&final_plan, &ev).is_ok() && !lacks_coverage(coverage, &ev) {
            let _ = sandbox.destroy().await;
            (sandbox, evidence, log) = (fresh, ev, fresh_log);
        } else {
            let _ = fresh.destroy().await;
            let (again, ev, again_log) = execute(sandbox.as_ref(), &final_plan, variant, cfg.sanitizer_build_timeout_secs, &forbidden).await?;
            if judge(&final_plan, &ev).is_ok() && !lacks_coverage(coverage, &ev) {
                (evidence, log) = (ev, again_log);
            } else {
                (ok, log) = (false, again_log);
                if coverage && uncovered.is_none() && (instrumented || again) {
                    uncovered = Some(final_plan.clone());
                }
            }
        }
    }
    // The repair may have left its container in any state, and nothing it
    // did there validated: the build without coverage is made again in a
    // fresh container from the plain snapshot, and that one is kept.
    let mut coverage_lost = false;
    if let (false, Some(fallback)) = (ok, uncovered) {
        let _ = sandbox.destroy().await;
        sandbox = ctx.sandboxes.create(&spec).await?;
        let (again, ev, again_log) = execute(sandbox.as_ref(), &fallback, variant, cfg.sanitizer_build_timeout_secs, &forbidden).await?;
        if again {
            (ok, evidence, log, final_plan, coverage_lost) = (true, ev, again_log, fallback, true);
        } else {
            log = again_log;
        }
    }
    if !ok {
        let _ = sandbox.destroy().await;
        let note = format!("sanitizer variant `{}` did not validate ({agent_steps} repair step(s)); last output:\n{}", variant.name(), ngnomes_agent::truncate(&log, 4000));
        if variant == Variant::Fuzz && repair_concluded {
            profile.fuzz.get_or_insert_with(Default::default).build_failed = Some(note.clone());
            ctx.store.put_build_profile(profile.clone())?;
        }
        return Ok((None, evidence, note));
    }
    let tag = image_tag(profile, variant);
    let image = match sandbox.snapshot(&tag).await {
        Ok(Some(img)) => img,
        Ok(None) => {
            let _ = sandbox.destroy().await;
            return Ok((None, evidence, "this sandbox backend cannot snapshot; reproduction needs Docker".into()));
        }
        Err(e) => {
            let _ = sandbox.destroy().await;
            return Err(e);
        }
    };
    let _ = sandbox.destroy().await;
    profile.sanitized_images.insert(variant.name().into(), image.clone());
    profile.image_coverage.insert(variant.name().into(), evidence.coverage());
    profile.image_flags.insert(variant.name().into(), wanted.clone());
    profile.variants.insert(variant.name().into(), BuildVariant { configure: final_plan.configure.clone(), build: final_plan.build.clone(), env: final_plan.env.clone() });
    if variant == Variant::AddressUndefined && profile.sanitized.as_ref().map(|s| s.build.is_empty() && s.configure.is_empty()).unwrap_or(true) {
        profile.sanitized = Some(BuildVariant { configure: final_plan.configure.clone(), build: final_plan.build.clone(), env: final_plan.env.clone() });
    }
    let repaired = if agent_steps > 0 { format!(", repaired in {agent_steps} step(s)") } else { String::new() };
    if variant == Variant::Fuzz {
        let toolchain = profile.fuzz.get_or_insert_with(Default::default);
        toolchain.libraries = evidence.libraries.clone();
        toolchain.build_failed = None;
        ctx.store.put_build_profile(profile.clone())?;
        let made = evidence.libraries.len();
        let note = format!("built {tag} ({} sanitizer and {} coverage-guidance symbol reference(s), {made} librar{}{repaired})", evidence.sanitizer_symbols, evidence.guided, if made == 1 { "y" } else { "ies" });
        return Ok((Some(image), evidence, note));
    }
    ctx.store.put_build_profile(profile.clone())?;
    let note = format!("built {} ({} sanitizer symbol reference(s), {} coverage note(s){repaired})", tag, evidence.sanitizer_symbols, evidence.gcno_files);
    // The note says what the final build's own evidence shows.
    let note = if !coverage || evidence.coverage() {
        note
    } else if !evidence.gcov_available {
        format!("{note}; WITHOUT COVERAGE: the image has no gcov that reads its coverage notes, and no run in this variant can say what it reached")
    } else {
        format!("{note}; WITHOUT COVERAGE: {} could not bring the coverage flag to the compiler, and no run in this variant can say what it reached", if coverage_lost { "the repair" } else { "the build" })
    };
    Ok((Some(image), evidence, note))
}

pub fn image_tag(profile: &BuildProfile, variant: Variant) -> String {
    let base = ngnomes_build::layer::image_tag(&profile.key);
    let (name, hash) = base.rsplit_once(':').unwrap_or((&base, "latest"));
    format!("{name}-{}:{hash}", variant.name().replace('+', "-"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::ProjectKey;

    fn profile() -> BuildProfile {
        let mut p = BuildProfile::empty(ProjectKey { name: "zlib".into(), content_hash: "abcdef0123456789abcdef".into() });
        p.plain.configure = vec!["./configure".into()];
        p.plain.build = vec!["make -j4".into()];
        p.plain.env.insert("CFLAGS".into(), "-O0".into());
        p
    }

    /// A reproducer runs with the sanitizer's runtime alone handling the
    /// fatal signals it reports: the coverage shim's own handlers (and a
    /// driver's) would otherwise take them and no report would be printed.
    /// The variant's other options stay, and a campaign and the project's
    /// suite keep the runtime's own options.
    #[test]
    fn a_reproducer_runs_with_the_runtime_handling_the_signals_it_reports() {
        for (variant, key) in [(Variant::AddressUndefined, "ASAN_OPTIONS"), (Variant::Thread, "TSAN_OPTIONS")] {
            let run = variant.run_env();
            let options: Vec<&str> = run[key].split(':').collect();
            for o in EXCLUSIVE_SIGNALS {
                assert!(options.contains(o), "{variant:?}: {o} in {options:?}");
            }
            assert!(!options.contains(&"handle_abort=1"), "{options:?}");
            let own = variant.runtime_env();
            assert!(own[key].split(':').filter(|o| !o.starts_with("handle_abort=")).all(|o| options.contains(&o)), "the variant's other options stay: {options:?}");
            assert!(EXCLUSIVE_SIGNALS.iter().all(|o| !own[key].contains(o)), "a campaign and the suite keep the runtime's own");
            assert_eq!(run.keys().collect::<Vec<_>>(), own.keys().collect::<Vec<_>>());
        }
        assert_eq!(Variant::Fuzz.run_env(), Variant::Fuzz.runtime_env());
    }

    /// `configure CFLAGS='…'` takes the place of the environment's
    /// CFLAGS: flags carried only in the environment would not reach the
    /// compiler. They are written into such arguments, and a recorded
    /// variant whose arguments lack a flag counts as built without it.
    #[test]
    fn flags_reach_the_compiler_through_a_flags_argument() {
        let f = "-fsanitize=address -g --coverage";
        assert_eq!(inject_assignment_flags("cd b && ../configure CFLAGS='-g -O0' LDFLAGS='-fsanitize=address'", f), "cd b && ../configure CFLAGS='-g -O0 -fsanitize=address --coverage' LDFLAGS='-fsanitize=address -g --coverage'");
        assert_eq!(inject_assignment_flags("make CFLAGS=-O2 -j8", f), "make CFLAGS='-O2 -fsanitize=address -g --coverage' -j8");
        assert_eq!(inject_assignment_flags("./configure CFLAGS=\"-O2\" CXXFLAGS=", f), "./configure CFLAGS=\"-O2 -fsanitize=address -g --coverage\" CXXFLAGS='-fsanitize=address -g --coverage'");
        // A value taken from the environment has the flags already; other variables are other variables.
        for kept in ["../configure CFLAGS=\"$CFLAGS\" LDFLAGS=\"${LDFLAGS}\"", "make EXTRA_CFLAGS=-O2", "cmake -DCMAKE_C_FLAGS=-O2 -B b", "./configure --prefix=/usr"] {
            assert_eq!(inject_assignment_flags(kept, f), kept);
        }
        assert_eq!(inject_assignment_flags(&inject_assignment_flags("make CFLAGS=-O2", f), f), inject_assignment_flags("make CFLAGS=-O2", f), "merging twice adds nothing");
        // A value new quotes would change, and an assignment inside another
        // command's quoted text, are left as they are: such a build goes to repair.
        for kept in [
            "./configure CFLAGS=-DVERSION=\\\"1.0\\\"",
            "./configure CFLAGS=-DVERSION='\"1.0\"'",
            "sh -c 'cd b && make CFLAGS=-O2 && echo BUILT'",
            "./configure CFLAGS=\"-DMSG=\\\"hi there\\\" -O2\"",
            "make CFLAGS=-O2\\ -g",
            "make CFLAGS=`pkg-config --cflags x`",
            "make CFLAGS='-O2'-g",
        ] {
            assert_eq!(inject_assignment_flags(kept, f), kept, "{kept}");
        }
        // After a quoted argument the next word is still read.
        assert_eq!(inject_assignment_flags("sh -c 'make' && make CFLAGS=-O2", f), "sh -c 'make' && make CFLAGS='-O2 -fsanitize=address -g --coverage'");
        assert_eq!(inject_assignment_flags("(cd b; make CFLAGS=\"-O2\")", f), "(cd b; make CFLAGS=\"-O2 -fsanitize=address -g --coverage\")");

        // A profile whose declared sanitized build passes its flags as arguments.
        let mut p = profile();
        p.sanitized = Some(BuildVariant {
            configure: vec!["cd .ngnomes/build-san && ../../configure CFLAGS='-g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer' LDFLAGS='-fsanitize=address,undefined'".into()],
            build: vec!["cd .ngnomes/build-san && make -j8".into()],
            env: BTreeMap::new(),
        });
        let pl = plan(&p, Variant::AddressUndefined, true);
        assert!(pl.configure[0].contains("CFLAGS='-g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined -fsanitize-recover=alignment -O1 --coverage'"), "{}", pl.configure[0]);
        assert!(pl.configure[0].contains("LDFLAGS='-fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=alignment -fno-omit-frame-pointer -g -O1 --coverage'"), "{}", pl.configure[0]);

        // The variant as such a scan recorded it, before this: the environment
        // had the coverage flag, the argument did not.
        let recorded = BuildVariant { configure: vec!["cd .ngnomes/build-san && ../../configure CFLAGS='-g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer' LDFLAGS='-fsanitize=address,undefined'".into()], build: vec!["cd .ngnomes/build-san && make -j8".into()], env: [("CFLAGS".to_string(), Variant::AddressUndefined.flags(true))].into() };
        let missing = missing_flags(&recorded, &Variant::AddressUndefined.flags(true));
        assert!(missing.contains(&"--coverage".to_string()) && missing.contains(&"-fno-sanitize-recover=undefined".to_string()), "{missing:?}");
        // Rebuilt from it, the arguments carry the flags, and nothing is missing any more.
        p.variants.insert("address+undefined".into(), recorded);
        let pl = plan(&p, Variant::AddressUndefined, true);
        let rebuilt = BuildVariant { configure: pl.configure.clone(), build: pl.build.clone(), env: pl.env.clone() };
        assert!(missing_flags(&rebuilt, &Variant::AddressUndefined.flags(true)).is_empty(), "{:?}", pl.configure);
        // A variant that takes its flags from the environment is complete when the environment has them.
        let through_env = BuildVariant { configure: vec!["../configure CFLAGS=\"$CFLAGS\"".into()], build: vec!["make".into()], env: [("CFLAGS".to_string(), Variant::Thread.flags(true))].into() };
        assert!(missing_flags(&through_env, &Variant::Thread.flags(true)).is_empty());
    }

    #[test]
    fn an_image_built_without_todays_flags_is_rebuilt() {
        let mut p = profile();
        let old = "-fsanitize=thread -fno-omit-frame-pointer -g -O1 --coverage";
        p.sanitized_images.insert("thread".into(), "img:1".into());
        p.variants.insert("thread".into(), BuildVariant { configure: vec!["cmake -S . -B b".into()], build: vec!["cmake --build b".into()], env: [("CFLAGS", old), ("LDFLAGS", old), ("CC", "gcc")].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() });
        let wanted = Variant::Thread.flags(true);
        let missing = missing_flags(&p.variants["thread"], &wanted);
        assert_eq!(missing, vec!["-fprofile-update=atomic".to_string()]);
        refresh_flags(&mut p, "thread", &missing);
        assert!(!p.sanitized_images.contains_key("thread"), "the old image is not reused");
        assert_eq!(p.variants["thread"].env["CFLAGS"], format!("{old} -fprofile-update=atomic"));
        assert_eq!(p.variants["thread"].env["CC"], "gcc");
        assert!(missing_flags(&p.variants["thread"], &wanted).is_empty(), "once rebuilt it is current");
        // Flags written into a command cannot be patched: the commands are derived again.
        p.variants.insert("thread".into(), BuildVariant { configure: vec![format!("cmake -DCMAKE_C_FLAGS='{old}' -S . -B b")], build: vec![], env: Default::default() });
        refresh_flags(&mut p, "thread", &missing);
        assert!(!p.variants.contains_key("thread"));
        assert!(missing_flags(&BuildVariant::default(), &wanted).is_empty(), "nothing recorded, nothing stale");
    }

    #[test]
    fn plan_derives_from_plain_when_no_sanitized_variant() {
        let pl = plan(&profile(), Variant::AddressUndefined, true);
        assert_eq!(pl.configure, vec!["./configure"]);
        assert_eq!(pl.env["CFLAGS"], "-O0 -fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=alignment -fno-omit-frame-pointer -g -O1 --coverage");
        assert!(pl.env["LDFLAGS"].contains("--coverage") && pl.env["LDFLAGS"].contains("-fsanitize=address"));
        let t = plan(&profile(), Variant::Thread, false);
        assert!(t.env["CFLAGS"].contains("-fsanitize=thread") && !t.env["CFLAGS"].contains("coverage"));
    }

    #[test]
    fn build_dirs_are_parsed_and_the_plain_one_is_detected_as_a_path_token() {
        let v = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(build_dir(&v(&["cmake -S . -B .ngnomes/build-asan -G Ninja", "cmake --build .ngnomes/build-asan -j8"])).as_deref(), Some(".ngnomes/build-asan"));
        assert_eq!(build_dir(&v(&["cmake --build build/"])).as_deref(), Some("build"));
        assert_eq!(build_dir(&v(&["make -C out -j4"])).as_deref(), Some("out"));
        assert_eq!(build_dir(&v(&["meson setup bdir -Dfoo=1", "ninja -C bdir"])).as_deref(), Some("bdir"));
        assert_eq!(build_dir(&v(&["./configure", "make -j8"])), None);
        let d = BuildDirs { sanitized: Some(".ngnomes/build-asan".into()), plain: Some(".ngnomes/build".into()) };
        assert_eq!(d.plain_used("cc -I.ngnomes/build-asan r.c -L.ngnomes/build-asan -lxml2"), None);
        assert_eq!(d.plain_used("cc r.c -L.ngnomes/build -lxml2"), Some(".ngnomes/build"));
        assert_eq!(d.plain_used("LD_LIBRARY_PATH=$PWD/.ngnomes/build/ ./r"), Some(".ngnomes/build"));
        assert_eq!(d.plain_used("B=/work/.ngnomes/build; cc -L$B"), Some(".ngnomes/build"));
        assert_eq!(BuildDirs { sanitized: Some("build".into()), plain: Some("build".into()) }.plain_used("-Lbuild"), None, "same directory: nothing to refuse");
        assert_eq!(BuildDirs::default().plain_used("-L.ngnomes/build"), None);
    }

    /// An autotools build out of the tree is written `mkdir -p DIR`, then
    /// `cd DIR && ../../configure`: DIR is the build's. A directory a
    /// command enters that no command makes is one of the tree's own. The
    /// plain build's directory is set apart, for a container that runs
    /// reproducers to drop, only where it is a directory of its own.
    #[test]
    fn a_build_in_a_directory_entered_with_cd_is_found_and_the_plain_one_set_apart() {
        let v = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // The profile of an autotools tree built out of it twice, as Layer 1 wrote one.
        let mut p = profile();
        p.plain = BuildVariant { configure: v(&["autoreconf -fi", "mkdir -p .ngnomes/build", "cd .ngnomes/build && ../../configure CFLAGS='-g -O0'"]), build: v(&["cd .ngnomes/build && make clean && bear -- make -j8"]), env: Default::default() };
        p.sanitized = Some(BuildVariant { configure: v(&["autoreconf -fi", "mkdir -p .ngnomes/build-san", "cd .ngnomes/build-san && ../../configure CFLAGS='-g -O0 -fsanitize=address,undefined'"]), build: v(&["cd .ngnomes/build-san && make -j8"]), env: Default::default() });
        assert_eq!(build_dir(&p.plain.build).as_deref(), None, "the build alone does not make its directory");
        assert_eq!(build_dir(&[p.plain.configure.clone(), p.plain.build.clone()].concat()).as_deref(), Some(".ngnomes/build"));
        assert_eq!(build_dir(&v(&["mkdir -p ./out && cd ./out/ && cmake .."])).as_deref(), Some("out"));
        assert_eq!(build_dir(&v(&["cd src && make"])), None, "a directory of the tree");
        let dirs = BuildDirs::of(&p, &plan(&p, Variant::AddressUndefined, true));
        assert_eq!(dirs, BuildDirs { sanitized: Some(".ngnomes/build-san".into()), plain: Some(".ngnomes/build".into()) });
        assert_eq!(dirs.plain_used("L=/work/.ngnomes/build/src/.libs/libXi.a; cc r.c $L"), Some(".ngnomes/build"));
        assert_eq!(dirs.plain_used("cc r.c .ngnomes/build-san/src/.libs/libXi.a"), None);
        let sources = vec![std::path::PathBuf::from("src/XExtInt.c"), std::path::PathBuf::from("include/X11/extensions/XInput.h")];
        assert_eq!(dirs.plain_apart(&sources), Some(".ngnomes/build"));
        // The thread variant derived from the plain build shares its directory: nothing is apart.
        assert_eq!(BuildDirs::of(&p, &plan(&p, Variant::Thread, true)).plain_apart(&sources), None);
        // Nothing of the tree, nor the sanitized build, nor a path outside the tree is ever set apart.
        let apart = |plain: &str, san: Option<&str>| BuildDirs { sanitized: san.map(String::from), plain: Some(plain.into()) }.plain_apart(&sources).map(String::from);
        assert_eq!(apart("src", Some(".ngnomes/build-san")), None, "it holds sources");
        assert_eq!(apart("include", Some(".ngnomes/build-san")), None, "it holds a header");
        assert_eq!(apart("build", Some("build/asan")), None, "it holds the sanitized build");
        assert_eq!(apart("build/plain", Some("build")), None, "the sanitized build holds it");
        assert_eq!(apart(".ngnomes/build", None), None, "the sanitized build is in the tree itself");
        assert_eq!(apart("../elsewhere", Some("b")), None);
        assert_eq!(apart("/abs", Some("b")), None);
        assert_eq!(apart("it's", Some("b")), None);
        assert_eq!(apart("srcx", Some("b")).as_deref(), Some("srcx"), "a name that begins like a source directory is another directory");
    }

    #[test]
    fn plan_prefers_the_validated_commands_of_the_variant() {
        let mut p = profile();
        p.variants.insert("thread".into(), BuildVariant { configure: vec!["cmake -S . -B .ngnomes/build-tsan -DCMAKE_C_FLAGS='-fsanitize=thread'".into()], build: vec!["cmake --build .ngnomes/build-tsan -j8".into()], env: BTreeMap::from([("X".to_string(), "1".to_string())]) });
        let t = plan(&p, Variant::Thread, true);
        assert_eq!(t.build, vec!["cmake --build .ngnomes/build-tsan -j8"]);
        // The stored commands are kept, their flags argument brought up to today's flags.
        assert_eq!(t.configure[0], "cmake -S . -B .ngnomes/build-tsan -DCMAKE_C_FLAGS='-fsanitize=thread -fno-omit-frame-pointer -g -O1 --coverage -fprofile-update=atomic'");
        assert_eq!(plan(&BuildProfile { variants: [("thread".to_string(), BuildVariant { configure: t.configure.clone(), build: t.build.clone(), env: t.env.clone() })].into(), ..p.clone() }, Variant::Thread, true).configure, t.configure, "a current command is left as it is");
        assert_eq!(t.env["X"], "1");
        let a = plan(&p, Variant::AddressUndefined, true);
        assert_eq!(a.configure, vec!["./configure"], "other variants still derive from the plain build");
    }

    /// A variant recorded with its flags in `-DCMAKE_C_FLAGS=…`: CMake
    /// ignores the environment's flags once that argument is given, so a
    /// flag the argument lacks did not reach the compiler, and the rebuild
    /// writes it into the argument. Rebuilt, the record is current.
    #[test]
    fn a_cmake_flags_argument_is_read_and_brought_up_to_date() {
        let wanted = Variant::AddressUndefined.flags(true);
        let old = "-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g -O1 --coverage";
        let mut p = profile();
        p.sanitized_images.insert("address+undefined".into(), "img:1".into());
        p.variants.insert("address+undefined".into(), BuildVariant { configure: vec![format!("cmake -S . -B asan -DCMAKE_C_FLAGS='{old}'")], build: vec!["cmake --build asan".into()], env: [("CFLAGS", old), ("CXXFLAGS", old), ("LDFLAGS", old)].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect() });
        let missing = missing_flags(&p.variants["address+undefined"], &wanted);
        assert_eq!(missing, vec!["-fsanitize-recover=alignment".to_string()]);
        // Only the argument lacks it: still missing.
        let mut env_current = p.variants["address+undefined"].clone();
        env_current.env.values_mut().for_each(|f| *f = wanted.clone());
        assert_eq!(missing_flags(&env_current, &wanted), vec!["-fsanitize-recover=alignment".to_string()], "the argument takes the environment's place");
        refresh_flags(&mut p, "address+undefined", &missing);
        assert!(!p.sanitized_images.contains_key("address+undefined"));
        let pl = plan(&p, Variant::AddressUndefined, true);
        assert!(pl.configure[0].contains(&format!("-DCMAKE_C_FLAGS='{old} -fsanitize-recover=alignment'")), "{}", pl.configure[0]);
        let rebuilt = BuildVariant { configure: pl.configure.clone(), build: pl.build.clone(), env: pl.env.clone() };
        assert!(missing_flags(&rebuilt, &wanted).is_empty(), "{rebuilt:?}");
        assert_eq!(cmake_flag_values("cmake -DCMAKE_C_FLAGS=-O2 -DCMAKE_CXX_FLAGS:STRING=\"-O1 -g\" -B b"), vec!["-O2".to_string(), "-O1 -g".to_string()]);
    }

    /// A CMake configure may sit in a variant's build list (the repair's
    /// plan needs only `build`). Its `-DCMAKE_C_FLAGS=…` argument is read
    /// there as in a configure command, and is brought up to today's flags
    /// the same way, on a recorded variant and a derived one: rebuilt, the
    /// command carries what the record will say it was built with.
    #[test]
    fn a_cmake_configure_in_the_build_list_is_brought_up_to_date() {
        let wanted = Variant::AddressUndefined.flags(true);
        let old = "-fsanitize=address,undefined -g --coverage";
        let mut p = profile();
        p.sanitized_images.insert("address+undefined".into(), "img:1".into());
        p.variants.insert("address+undefined".into(), BuildVariant { configure: vec![], build: vec![format!("cmake -S . -B asan -DCMAKE_C_FLAGS='{old}' && cmake --build asan")], env: [("CFLAGS".to_string(), old.to_string())].into() });
        let missing = missing_flags(&p.variants["address+undefined"], &wanted);
        assert!(missing.contains(&"-fsanitize-recover=alignment".to_string()), "{missing:?}");
        refresh_flags(&mut p, "address+undefined", &missing);
        assert!(p.variants.contains_key("address+undefined") && !p.sanitized_images.contains_key("address+undefined"), "kept, its environment carries the sanitizer, and rebuilt");
        let pl = plan(&p, Variant::AddressUndefined, true);
        assert_eq!(pl.build, vec![format!("cmake -S . -B asan -DCMAKE_C_FLAGS='{old} -fno-sanitize-recover=undefined -fsanitize-recover=alignment -fno-omit-frame-pointer -O1' && cmake --build asan")]);
        let rebuilt = BuildVariant { configure: pl.configure.clone(), build: pl.build.clone(), env: pl.env.clone() };
        assert!(missing_flags(&rebuilt, &wanted).is_empty(), "the record and the command agree: {rebuilt:?}");
        assert_eq!(plan(&BuildProfile { variants: [("address+undefined".to_string(), rebuilt)].into(), ..p.clone() }, Variant::AddressUndefined, true).build, pl.build, "a current command is left as it is");
        // Derived from the plain build, whose configure is in its build list.
        let mut d = profile();
        d.plain.configure.clear();
        d.plain.build = vec!["cmake -S . -B b -DCMAKE_C_FLAGS=-O2 && cmake --build b -j4".into()];
        let pl = plan(&d, Variant::AddressUndefined, true);
        assert_eq!(pl.build, vec![format!("cmake -S . -B b -DCMAKE_C_FLAGS=\"-O2 {wanted}\" && cmake --build b -j4")]);
        // A bare value ends at a blank or a separator: the next command is never read into it.
        for (cmd, rest) in [("cmake -S . -B b -DCMAKE_C_FLAGS=-O2\ncmake --build b", "\ncmake --build b"), ("cmake -S . -B b -DCMAKE_C_FLAGS=-O2; cmake --build b", "; cmake --build b"), ("cmake -S . -B b -DCMAKE_C_FLAGS=-O2&& cmake --build b", "&& cmake --build b")] {
            let injected = inject_cmake_flags(cmd, "-fsanitize=address -g");
            assert!(injected.ends_with(rest) && injected.contains("-DCMAKE_C_FLAGS=\"-O2 -fsanitize=address -g\""), "{injected:?}");
            assert_eq!(cmake_flag_values(cmd), vec!["-O2".to_string()], "{cmd:?}");
        }
    }

    /// The flags an image was made for decide whether it is current: an
    /// image kept from a repair's proposal without coverage was accepted
    /// for today's flags, whatever its commands carry, and is reused. A
    /// variant recorded before that was kept is read from its commands.
    #[test]
    fn an_image_is_current_for_the_flags_it_was_made_for() {
        let wanted = Variant::AddressUndefined.flags(true);
        let mut p = profile();
        // The kept proposal: its flags in arguments, five of them absent.
        p.variants.insert("address+undefined".into(), BuildVariant { configure: vec!["./configure CFLAGS='-fsanitize=address,undefined -g'".into()], build: vec!["make".into()], env: BTreeMap::new() });
        p.sanitized_images.insert("address+undefined".into(), "img:1".into());
        assert_eq!(stale_flags(&p, Variant::AddressUndefined, &wanted).len(), 5, "read from the commands, as before");
        p.image_flags.insert("address+undefined".into(), wanted.clone());
        assert!(stale_flags(&p, Variant::AddressUndefined, &wanted).is_empty(), "made for today's flags");
        assert!(stale_flags(&p, Variant::AddressUndefined, &Variant::AddressUndefined.flags(false)).is_empty(), "made for more than is asked");
        // Made for fewer flags than are wanted today: rebuilt, and the record goes with the image.
        p.image_flags.insert("address+undefined".into(), Variant::AddressUndefined.flags(false));
        assert_eq!(stale_flags(&p, Variant::AddressUndefined, &wanted), vec!["--coverage".to_string()]);
        refresh_flags(&mut p, "address+undefined", &["--coverage".to_string()]);
        assert!(!p.image_flags.contains_key("address+undefined") && !p.sanitized_images.contains_key("address+undefined"));
    }

    /// A backslash makes the byte after it part of its word, a blank or a
    /// separator too, so an assignment after an escaped blank is inside
    /// another word. A line continuation is removed by the shell instead.
    #[test]
    fn an_escaped_blank_is_part_of_its_word() {
        let f = "-fsanitize=address -g --coverage";
        for kept in ["echo a\\ CFLAGS=-O2", "make CFLAGS=-O2\\ CXXFLAGS=", "make X=1\\;CFLAGS=-O2", "make\\\nCFLAGS=-O2"] {
            assert_eq!(inject_assignment_flags(kept, f), kept, "{kept}");
        }
        assert_eq!(inject_assignment_flags("make \\\nCFLAGS=-O2", f), "make \\\nCFLAGS='-O2 -fsanitize=address -g --coverage'", "a continuation between two words");
        assert_eq!(inject_assignment_flags("make \\\n  CFLAGS=-O2", f), "make \\\n  CFLAGS='-O2 -fsanitize=address -g --coverage'");
        assert_eq!(inject_assignment_flags("cp a\\\\ b; make CFLAGS=-O2", f), "cp a\\\\ b; make CFLAGS='-O2 -fsanitize=address -g --coverage'", "an escaped backslash escapes nothing after it");
    }

    /// A gcov counts only when it reads a note the build wrote: GCC's gcov
    /// reads clang's notes as no files, and `llvm-cov gcov` writes no JSON.
    /// A unit whose code all sits under a false `#if` leaves a note of no
    /// functions, which gcov reads as no files too: the largest notes are
    /// tried, and one that names a file is enough. Run in the shell with
    /// stand-ins, the marker moved into a temporary directory.
    #[test]
    fn a_gcov_counts_only_when_it_reads_the_builds_notes() {
        use std::fs;
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::path::Path;
        let dir = std::env::temp_dir().join(format!("ngnomes-evidence-{}", uuid::Uuid::new_v4()));
        let (tree, tools) = (dir.join("tree"), dir.join("tools"));
        fs::create_dir_all(tree.join("obj")).unwrap();
        fs::create_dir_all(&tools).unwrap();
        let script = |path: &Path, body: &str| {
            fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        let host = |t: &str| ["/usr/bin", "/bin"].iter().map(|d| Path::new(d).join(t)).find(|p| p.exists());
        for t in ["wc", "head", "grep", "xargs", "nm", "dirname", "basename", "sort"] {
            let Some(p) = host(t) else { return };
            symlink(p, tools.join(t)).unwrap();
        }
        // `find` lists in name order here, so which note it reaches first is
        // the test's to say; in a tree it is the directory's order.
        let Some(find) = host("find") else { return };
        script(&tools.join("find"), &format!("{} \"$@\" | sort", find.display()));
        let stand_in = |name: &str, tool: &str, body: &str| -> std::path::PathBuf {
            let d = dir.join(name);
            fs::create_dir_all(&d).unwrap();
            script(&d.join(tool), body);
            d
        };
        let reads = stand_in("reads", "gcov", "echo '{\"data_file\": \"a.gcno\", \"files\": [{\"file\": \"src/a.c\", \"lines\": []}]}'");
        let reads_none = stand_in("none", "gcov", "echo '{\"data_file\": \"a.gcno\", \"files\": []}'");
        let llvm = stand_in("llvm", "llvm-cov", "exit 1");
        // GCC's gcov on its own notes: a file for a unit with functions, no
        // file for one compiled to nothing. Each note it is given is logged.
        let calls = dir.join("calls");
        let reads_code = stand_in("code", "gcov", &format!("echo \"$3\" >> {}; if grep -q function \"$3\"; then echo '{{\"files\": [{{\"file\": \"src/z.c\"}}]}}'; else echo '{{\"files\": []}}'; fi", calls.display()));
        let marker = dir.join("marker");
        let cmd = evidence_command(Variant::AddressUndefined, &[]).replace(MARKER, marker.to_str().unwrap());
        let gcov_with = |extra: Option<&Path>| -> bool {
            let path = match extra {
                Some(e) => format!("{}:{}", e.display(), tools.display()),
                None => tools.display().to_string(),
            };
            let out = std::process::Command::new("/bin/sh").arg("-c").arg(&cmd).current_dir(&tree).env("PATH", path).output().unwrap();
            parse_evidence(&String::from_utf8_lossy(&out.stdout)).gcov_available
        };
        fs::write(&marker, "").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        // No notes yet: a gcov is there to read them.
        assert!(gcov_with(Some(&reads)) && gcov_with(Some(&reads_none)));
        fs::write(tree.join("obj/a.gcno"), "").unwrap();
        assert!(gcov_with(Some(&reads)));
        assert!(!gcov_with(Some(&reads_none)), "a gcov that reads the build's notes as no files reads nothing");
        assert!(!gcov_with(Some(&llvm)) && !gcov_with(None));
        // Units compiled to nothing, reached before the one with code: the
        // largest note is read first, and it names a file.
        for i in 0..25 {
            fs::write(tree.join(format!("obj/a{i:02}.gcno")), "gcno").unwrap();
        }
        fs::write(tree.join("obj/z.gcno"), "gcno function z in src/z.c").unwrap();
        assert!(gcov_with(Some(&reads_code)), "a note of no functions says nothing of the gcov");
        // None names a file: no gcov, after a bounded number of tries.
        fs::remove_file(tree.join("obj/z.gcno")).unwrap();
        let _ = fs::remove_file(&calls);
        assert!(!gcov_with(Some(&reads_code)));
        assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), NOTES_TRIED, "the largest {NOTES_TRIED} notes are tried");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plan_uses_declared_sanitized_variant_and_injects_cmake_flags() {
        let mut p = profile();
        p.sanitized = Some(BuildVariant { configure: vec!["cmake -S . -B asan -DCMAKE_C_FLAGS=\"-fsanitize=address -g\" -DBUILD_SHARED_LIBS=OFF".into()], build: vec!["cmake --build asan".into()], env: BTreeMap::new() });
        let pl = plan(&p, Variant::AddressUndefined, true);
        assert_eq!(pl.build, vec!["cmake --build asan"]);
        assert_eq!(pl.configure[0], "cmake -S . -B asan -DCMAKE_C_FLAGS=\"-fsanitize=address -g -fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=alignment -fno-omit-frame-pointer -O1 --coverage\" -DBUILD_SHARED_LIBS=OFF");
        assert!(pl.env["CFLAGS"].contains("--coverage"));
        // TSan never uses the ASan variant.
        let t = plan(&p, Variant::Thread, true);
        assert_eq!(t.configure, vec!["./configure"]);
        assert_eq!(inject_cmake_flags("cmake -B b -DCMAKE_C_FLAGS=-O2 -DX=1", "--coverage"), "cmake -B b -DCMAKE_C_FLAGS=\"-O2 --coverage\" -DX=1");
        assert_eq!(inject_cmake_flags("cmake -B b", "--coverage"), "cmake -B b");
    }

    #[test]
    fn evidence_parses_and_decides() {
        let ev = parse_evidence("OBJECTS=12\nSAN=40\nGCNO=12\nGCOV=yes\n");
        assert!(ev.instrumented() && ev.coverage());
        assert_eq!(ev, VariantEvidence { objects: 12, sanitizer_symbols: 40, gcno_files: 12, gcov_available: true, ..Default::default() });
        let ev = parse_evidence("OBJECTS=12\nSAN=0\nGCNO=12\nGCOV=no\n");
        assert!(!ev.instrumented() && !ev.coverage());
        assert!(evidence_command(Variant::Thread, &[]).contains("__tsan_init"));
        assert_eq!(image_tag(&profile(), Variant::AddressUndefined), "ngnomes/zlib-address-undefined:abcdef012345");
    }

    /// A profile whose address variant validated with its flags in a CMake
    /// argument and a make assignment, coverage on, gcc named, meson's
    /// sanitizer and coverage options and autotools' coverage switch; the
    /// probe gave the fuzzing build two checks.
    fn address_profile() -> BuildProfile {
        let mut p = profile();
        let asan = Variant::AddressUndefined.flags(true);
        p.variants.insert(
            "address+undefined".into(),
            BuildVariant {
                configure: vec![
                    format!("cmake -S . -B .ngnomes/build-asan -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER:FILEPATH=/usr/bin/g++ -DCMAKE_C_FLAGS=\"-O0 {asan}\" -DCMAKE_EXE_LINKER_FLAGS=--coverage"),
                    "meson setup .ngnomes/mbuild -Db_sanitize=address,undefined -Db_coverage=true".into(),
                ],
                build: vec![format!("make -C .ngnomes/build-asan CC=gcc CFLAGS='-O0 {asan}' -j8"), "./configure --enable-code-coverage --prefix=/usr".into()],
                env: [("CFLAGS", asan.as_str()), ("LDFLAGS", asan.as_str()), ("CC", "gcc"), ("ASAN_OPTIONS", "detect_leaks=0")].into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            },
        );
        p.fuzz = Some(ngnomes_core::domain::FuzzToolchain { ready: true, checks: vec!["shift".into(), "bounds".into()], ..Default::default() });
        p
    }

    #[test]
    fn the_fuzzing_plan_is_derived_from_the_address_variant() {
        let p = address_profile();
        let fuzz = crate::fuzz::project_flags(&["shift".into(), "bounds".into()]);
        assert_eq!(wanted_flags(&p, Variant::Fuzz, true), fuzz, "coverage is never the fuzzing build's");
        assert_eq!(wanted_flags(&p, Variant::AddressUndefined, true), Variant::AddressUndefined.flags(true));
        let pl = plan(&p, Variant::Fuzz, true);
        let all = format!("{}\n{}", pl.configure.join("\n"), pl.build.join("\n"));
        for gone in ["--coverage", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fsanitize-recover=alignment", "gcc", "/usr/bin/g++", "--enable-code-coverage", "b_sanitize=address", "b_coverage=true"] {
            assert!(!all.contains(gone), "{gone}: {all}");
        }
        let kept = "-O0 -fno-omit-frame-pointer -g -O1 -fsanitize=address,fuzzer-no-link,shift,bounds -fno-sanitize-recover=shift,bounds";
        assert_eq!(pl.configure[0], format!("cmake -S . -B .ngnomes/build-asan -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER:FILEPATH=clang++ -DCMAKE_C_FLAGS=\"{kept}\" -DCMAKE_EXE_LINKER_FLAGS="));
        assert_eq!(pl.configure[1], "meson setup .ngnomes/mbuild -Db_sanitize=none -Db_coverage=false");
        assert_eq!(pl.build[0], format!("make -C .ngnomes/build-asan CC=clang CFLAGS='{kept}' -j8"));
        assert_eq!(pl.build[1], "./configure --prefix=/usr");
        assert_eq!(pl.env["CFLAGS"], format!("-fno-omit-frame-pointer -g -O1 -fsanitize=address,fuzzer-no-link,shift,bounds -fno-sanitize-recover=shift,bounds"));
        assert_eq!(pl.env["CXXFLAGS"], fuzz, "every flag variable carries the fuzzing flags");
        assert_eq!((pl.env["CC"].as_str(), pl.env["CXX"].as_str(), pl.env["ASAN_OPTIONS"].as_str()), ("clang", "clang++", "detect_leaks=0"));
        assert_eq!(image_tag(&p, Variant::Fuzz), "ngnomes/zlib-fuzz:abcdef012345");
        assert_eq!(BuildDirs::of(&p, &pl).sanitized.as_deref(), Some(".ngnomes/build-asan"), "the address variant's layout");

        // Its own validated commands are kept, brought to today's checks; a clang already named stays.
        let mut own = p.clone();
        own.variants.insert("fuzz".into(), BuildVariant { configure: vec!["cmake -S . -B .ngnomes/build-fuzz -DCMAKE_C_FLAGS='-fsanitize=address,fuzzer-no-link,shift -fno-sanitize-recover=shift'".into()], build: vec!["cmake --build .ngnomes/build-fuzz".into()], env: [("CC".to_string(), "clang-18".to_string())].into() });
        let r = plan(&own, Variant::Fuzz, false);
        assert_eq!(r.configure[0], format!("cmake -S . -B .ngnomes/build-fuzz -DCMAKE_C_FLAGS='{fuzz}'"));
        assert_eq!(r.build, vec!["cmake --build .ngnomes/build-fuzz".to_string()]);
        assert_eq!(r.env["CC"], "clang-18");
        assert_eq!(plan(&BuildProfile { variants: [("fuzz".to_string(), BuildVariant { configure: r.configure.clone(), build: r.build.clone(), env: r.env.clone() })].into(), ..own.clone() }, Variant::Fuzz, false).configure, r.configure, "a current command is left as it is");

        // Without an address variant: the declared sanitized build, else the plain one.
        let mut declared = profile();
        declared.fuzz = p.fuzz.clone();
        declared.sanitized = Some(BuildVariant { configure: vec!["cmake -B san -DCMAKE_C_FLAGS=-fsanitize=undefined".into()], build: vec!["cmake --build san".into()], env: BTreeMap::new() });
        assert_eq!(plan(&declared, Variant::Fuzz, true).configure, vec![format!("cmake -B san -DCMAKE_C_FLAGS=\"{fuzz}\"")], "the project's own -fsanitize=undefined goes too");
        declared.sanitized = None;
        let d = plan(&declared, Variant::Fuzz, true);
        assert_eq!((d.configure.clone(), d.build.clone()), (vec!["./configure".to_string()], vec!["make -j4".to_string()]));
        assert_eq!(d.env["CFLAGS"], format!("-O0 {fuzz}"));

        assert_eq!(Variant::from_name("fuzz"), Some(Variant::Fuzz));
        assert_eq!(Variant::Fuzz.flags(true), crate::fuzz::project_flags(&[]), "without the profile, no checks and no coverage");
        for family in [CweFamily::Spatial, CweFamily::Temporal, CweFamily::Concurrency, CweFamily::Logic, CweFamily::Input, CweFamily::Resource] {
            assert_ne!(Variant::for_family(family), Variant::Fuzz, "no cluster runs in the fuzzing build");
        }
        // Per-configuration and linker flags lose the words too; nothing is added to them.
        let r = retarget_flags("cmake -B b -DCMAKE_C_FLAGS_DEBUG='-g --coverage' -DCMAKE_SHARED_LINKER_FLAGS=-lgcov -DCMAKE_C_FLAGS_RELEASE=-O2", &sanitizer_or_coverage, "-X");
        assert_eq!(r, "cmake -B b -DCMAKE_C_FLAGS_DEBUG='-g' -DCMAKE_SHARED_LINKER_FLAGS= -DCMAKE_C_FLAGS_RELEASE=-O2");
        assert_eq!(remove_word("./configure --enable-gcov --prefix=/usr && make", "--enable-gcov"), "./configure --prefix=/usr && make");
        assert_eq!(remove_word("./configure --enable-gcovr", "--enable-gcov"), "./configure --enable-gcovr", "only the whole word");
    }

    #[test]
    fn fuzzing_evidence() {
        let clean = parse_evidence("OBJECTS=12\nSAN=40\nSANCOV=24\nGCNO=0\nGCOVREFS=0\nUBEXTRA=0\nGCOV=no\nLIB=.ngnomes/build-asan/librec.a\nLIB=.ngnomes/build-asan/librec.so.1\n");
        assert_eq!((clean.guided, clean.gcov_refs, clean.extra_checks), (24, 0, 0));
        assert_eq!(clean.libraries, vec![".ngnomes/build-asan/librec.a".to_string(), ".ngnomes/build-asan/librec.so.1".to_string()]);
        assert_eq!(Variant::Fuzz.accepts(&clean, None), Ok(()));
        let why = |ev: VariantEvidence| Variant::Fuzz.accepts(&ev, None).unwrap_err();
        assert!(why(VariantEvidence { sanitizer_symbols: 0, ..clean.clone() }).contains("AddressSanitizer"));
        assert!(why(VariantEvidence { guided: 0, ..clean.clone() }).contains("SanitizerCoverage"));
        assert!(why(VariantEvidence { gcno_files: 3, ..clean.clone() }).contains(".gcno"));
        assert!(why(VariantEvidence { gcov_refs: 5, ..clean.clone() }).contains("gcov runtime"));
        assert!(why(VariantEvidence { extra_checks: 2, ..clean.clone() }).contains("beyond the flags"));
        assert!(parse_evidence("SAN=1\nSANCOV=1\nUBEXTRA=?\n").extra_checks > 0, "an unread count counts against the build");
        // The layout: the same place or both in the tree as written, both out of it mapped, one of each refused.
        assert_eq!(fuzz_layout(Some(".ngnomes/build-asan"), Some(".ngnomes/build-asan")), Ok(None));
        assert_eq!(fuzz_layout(None, None), Ok(None));
        assert_eq!(fuzz_layout(Some(".ngnomes/build-asan"), Some(".ngnomes/build-fuzz")), Ok(Some((".ngnomes/build-asan".into(), ".ngnomes/build-fuzz".into()))));
        let in_tree = fuzz_layout(Some(".ngnomes/build-asan"), None).unwrap_err();
        assert!(Variant::Fuzz.accepts(&clean, Some(&in_tree)).unwrap_err().contains("in the tree"));
        assert!(fuzz_layout(None, Some(".ngnomes/build-fuzz")).is_err());
        let rules = FuzzRules { sanitized_dir: Some(".ngnomes/build-asan".into()), forbidden: vec![] };
        let in_tree_plan = Plan { build: vec!["make -j8".into()], ..Default::default() };
        assert!(verdict(Variant::Fuzz, Some(&rules), &in_tree_plan, &clean).is_err(), "a proposal is judged by its own layout");
        assert!(verdict(Variant::Fuzz, Some(&rules), &Plan { build: vec!["make -C .ngnomes/build-asan".into()], ..Default::default() }, &clean).is_ok());
        // The standard variants keep their test.
        assert_eq!(Variant::AddressUndefined.accepts(&VariantEvidence { guided: 0, gcov_refs: 9, extra_checks: 9, ..clean.clone() }, None), Ok(()));
        assert!(Variant::Thread.accepts(&VariantEvidence::default(), None).is_err());
        // What the evidence command asks.
        let cmd = evidence_command(Variant::Fuzz, &["__ubsan_handle_pointer_overflow".into(), "__ubsan_handle_function_type_mismatch".into()]);
        assert!(cmd.contains("echo SANCOV=$n") && cmd.contains("grep -c -E '__gcov_|llvm_gcda_'"), "{cmd}");
        assert!(cmd.contains("grep -c -E '__ubsan_handle_pointer_overflow|__ubsan_handle_function_type_mismatch'"), "{cmd}");
        assert!(evidence_command(Variant::Fuzz, &[]).contains("echo UBEXTRA=0;"));
        // What the project's code references, never the definitions of the
        // runtime clang links into every executable.
        assert_eq!(cmd.matches("xargs -r nm -A -u 2>/dev/null").count(), 4, "SAN, SANCOV, GCOVREFS and UBEXTRA: {cmd}");
        assert!(!cmd.contains("-perm -u+x") && !cmd.contains("xargs -r nm -A 2>"), "{cmd}");
        assert_eq!(evidence_command(Variant::AddressUndefined, &[]), standard_evidence_command(Variant::AddressUndefined), "the standard variants' evidence is as it was");
        let standard = standard_evidence_command(Variant::AddressUndefined);
        assert!(standard.contains("-o -perm -u+x \\) -print 2>/dev/null | grep -v '\\.sh$' | head -300 | xargs -r nm -A 2>/dev/null | grep -c -E '__asan_init|__asan_report|__ubsan_handle|__asan_option'); echo SAN=$n; g=$("), "{standard}");
        assert!(!standard.contains("nm -A -u"));
    }

    /// The fuzzing build's evidence command, run in the shell over a tree
    /// with a stand-in `nm`: what it prints is what the parser reads.
    #[test]
    fn the_fuzzing_evidence_command_runs_in_a_shell() {
        use std::fs;
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::path::Path;
        let dir = std::env::temp_dir().join(format!("ngnomes-fuzz-evidence-{}", uuid::Uuid::new_v4()));
        let (tree, tools) = (dir.join("tree"), dir.join("tools"));
        fs::create_dir_all(tree.join("lib")).unwrap();
        fs::create_dir_all(&tools).unwrap();
        let host = |t: &str| ["/usr/bin", "/bin"].iter().map(|d| Path::new(d).join(t)).find(|p| p.exists());
        for t in ["wc", "head", "grep", "xargs", "dirname", "basename", "sort", "find"] {
            let Some(p) = host(t) else { return };
            symlink(p, tools.join(t)).unwrap();
        }
        // Every object and library references ASan and SanitizerCoverage, one
        // object also a left-out check. The executable is linked with the
        // runtime, which defines all of them; `nm -u` shows no definition.
        let nm = tools.join("nm");
        fs::write(&nm, "#!/bin/sh\nu=0\nfor f in \"$@\"; do case \"$f\" in -A) continue;; -u) u=1; continue;; esac\n  case \"$f\" in *tool) [ $u = 1 ] || { echo \"$f: 0000000000001000 T __asan_init\"; echo \"$f: 0000000000001010 W __sanitizer_cov_8bit_counters_init\"; echo \"$f: 0000000000001020 T __ubsan_handle_pointer_overflow_abort\"; echo \"$f: 0000000000001030 T __gcov_dump\"; }; continue;; esac\n  echo \"$f: U __asan_init\"; echo \"$f: U __sanitizer_cov_8bit_counters_init\"; case \"$f\" in *b.o) echo \"$f: U __ubsan_handle_pointer_overflow_abort\";; esac\ndone\n").unwrap();
        fs::set_permissions(&nm, fs::Permissions::from_mode(0o755)).unwrap();
        let marker = dir.join("marker");
        fs::write(&marker, "").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let run = |forbidden: &[String]| {
            let cmd = evidence_command(Variant::Fuzz, forbidden).replace(MARKER, marker.to_str().unwrap());
            let out = std::process::Command::new("/bin/sh").arg("-c").arg(&cmd).current_dir(&tree).env("PATH", tools.display().to_string()).output().unwrap();
            parse_evidence(&String::from_utf8_lossy(&out.stdout))
        };
        let forbidden = ["__ubsan_handle_pointer_overflow".to_string()];
        fs::write(tree.join("lib/tool"), "x").unwrap();
        fs::set_permissions(tree.join("lib/tool"), fs::Permissions::from_mode(0o755)).unwrap();
        let only_tool = run(&forbidden);
        assert_eq!((only_tool.sanitizer_symbols, only_tool.guided, only_tool.gcov_refs, only_tool.extra_checks), (0, 0, 0, 0), "the runtime's own definitions are no evidence: {only_tool:?}");
        for f in ["lib/a.o", "lib/b.o", "lib/librec.a", "lib/librec.so.1"] {
            fs::write(tree.join(f), "x").unwrap();
        }
        let ev = run(&forbidden);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!((ev.sanitizer_symbols, ev.guided, ev.gcov_refs, ev.extra_checks, ev.gcno_files), (5, 4, 0, 1, 0), "{ev:?}");
        let mut libs = ev.libraries.clone();
        libs.sort();
        assert_eq!(libs, vec!["lib/librec.a".to_string(), "lib/librec.so.1".to_string()]);
        assert!(Variant::Fuzz.accepts(&ev, None).unwrap_err().contains("beyond the flags"));
    }

    /// The fuzzing build's evidence over objects, a library and an
    /// executable clang built with the fuzzing flags on this machine: the
    /// executable holds the whole sanitizer runtime, every handler
    /// included, and still a clean build validates; a build with a check
    /// left out, coverage or no SanitizerCoverage does not. Skipped where
    /// clang, its runtimes or binutils are missing.
    #[test]
    fn the_fuzzing_evidence_reads_what_clang_built() {
        use std::fs;
        use std::process::Command;
        let has = |c: &str| Command::new("sh").arg("-c").arg(format!("command -v {c} >/dev/null")).status().map(|s| s.success()).unwrap_or(false);
        if !(has("clang") && has("nm") && has("ar")) {
            return;
        }
        let dir = std::env::temp_dir().join(format!("ngnomes-fuzz-clang-{}", uuid::Uuid::new_v4()));
        let marker = dir.join("marker");
        let checks: Vec<String> = ["signed-integer-overflow", "shift", "bounds"].iter().map(|c| c.to_string()).collect();
        let forbidden: Vec<String> = crate::fuzz::extra_handlers(&checks).into_iter().map(String::from).collect();
        let lib = "#include <stdlib.h>\n#include <string.h>\nint rec_sum(const unsigned char *d, size_t n) { int s = 0; for (size_t i = 0; i < n; i++) s += d[i] << (i % 8); return s; }\nchar *rec_dup(const char *s) { size_t n = strlen(s); char *p = malloc(n + 1); memcpy(p, s, n + 1); return p; }\n";
        let tool = "#include <stdio.h>\nint rec_sum(const unsigned char *d, unsigned long n);\nint main(int argc, char **argv) { (void)argv; unsigned char b[4] = {1, 2, 3, (unsigned char)argc}; printf(\"%d\\n\", rec_sum(b, 4)); return 0; }\n";
        // One tree per build: the library, its archive and shared object, a tool linked with it.
        let build = |name: &str, flags: &str| -> Option<VariantEvidence> {
            let tree = dir.join(name);
            fs::create_dir_all(&tree).unwrap();
            fs::write(tree.join("lib.c"), lib).unwrap();
            fs::write(tree.join("tool.c"), tool).unwrap();
            let steps = format!("clang {flags} -c lib.c -o lib.o && ar rcs librec.a lib.o && clang {flags} -fPIC -shared lib.c -o librec.so && clang {flags} tool.c librec.a -o tool");
            if !Command::new("sh").arg("-c").arg(&steps).current_dir(&tree).output().map(|o| o.status.success()).unwrap_or(false) {
                return None;
            }
            let cmd = evidence_command(Variant::Fuzz, &forbidden).replace(MARKER, marker.to_str().unwrap());
            let out = Command::new("/bin/sh").arg("-c").arg(&cmd).current_dir(&tree).output().unwrap();
            Some(parse_evidence(&String::from_utf8_lossy(&out.stdout)))
        };
        fs::create_dir_all(&dir).unwrap();
        fs::write(&marker, "").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let Some(clean) = build("clean", &crate::fuzz::project_flags(&checks)) else {
            let _ = fs::remove_dir_all(&dir);
            return; // no sanitizer runtime for clang here
        };
        let with_extra = build("extra", &format!("{} -fsanitize=pointer-overflow,implicit-conversion", crate::fuzz::project_flags(&checks)));
        let unguided = build("unguided", "-fsanitize=address -fno-omit-frame-pointer -g -O1");
        let covered = build("covered", &format!("{} --coverage", crate::fuzz::project_flags(&checks)));
        let _ = fs::remove_dir_all(&dir);
        assert!(clean.sanitizer_symbols > 0 && clean.guided > 0, "{clean:?}");
        assert_eq!((clean.gcov_refs, clean.extra_checks), (0, 0), "the tool's own copy of the runtime defines every handler: {clean:?}");
        assert_eq!(Variant::Fuzz.accepts(&clean, None), Ok(()));
        let extra = with_extra.expect("the extra checks build");
        assert!(extra.extra_checks >= 2, "pointer-overflow and implicit-conversion: {extra:?}");
        assert_eq!(unguided.map(|e| e.guided), Some(0), "the runtime's SanitizerCoverage definitions are not the project's");
        if let Some(c) = covered {
            assert!(c.gcov_refs > 0, "{c:?}");
        }
    }

    #[tokio::test]
    async fn the_fuzzing_build_starts_without_configured_compilers() {
        let sb = ngnomes_sandbox::ScriptedSandbox::new();
        let pl = plan(&address_profile(), Variant::Fuzz, false);
        execute(&sb, &pl, Variant::Fuzz, 60, &[]).await.unwrap();
        let cmds = sb.commands();
        assert!(cmds[0].contains("CMakeCache.txt") && cmds[0].contains("CMakeFiles") && cmds[0].contains("meson-private"), "{}", cmds[0]);
        assert_eq!(cmds[1], pl.configure[0], "before the configure step");
        let standard = ngnomes_sandbox::ScriptedSandbox::new();
        execute(&standard, &plan(&profile(), Variant::AddressUndefined, true), Variant::AddressUndefined, 60, &[]).await.unwrap();
        assert!(!standard.commands()[0].contains("CMakeCache.txt"), "the standard variants keep their preparation");

        // In a shell: the configured directories go, everything else stays.
        use std::fs;
        let dir = std::env::temp_dir().join(format!("ngnomes-unconfigure-{}", uuid::Uuid::new_v4()));
        for d in ["build/CMakeFiles/3.28", "sub/b/CMakeFiles", "mb/meson-private", "src", ".git"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        for f in ["build/CMakeCache.txt", "build/CMakeFiles/3.28/CMakeCCompiler.cmake", "build/librec.a", "sub/b/CMakeCache.txt", "mb/meson-private/coredata.dat", "mb/build.ninja", "src/a.c", ".git/CMakeCache.txt"] {
            fs::write(dir.join(f), "x").unwrap();
        }
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(UNCONFIGURE).current_dir(&dir).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let exists = |p: &str| dir.join(p).exists();
        let gone = ["build/CMakeCache.txt", "build/CMakeFiles", "sub/b/CMakeCache.txt", "sub/b/CMakeFiles", "mb"].iter().filter(|p| exists(p)).count();
        let kept = ["build/librec.a", "src/a.c", ".git/CMakeCache.txt", "sub/b"].iter().filter(|p| exists(p)).count();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!((gone, kept), (0, 4));
    }

    #[test]
    fn the_fuzz_repair_agent_has_its_own_text() {
        let p = address_profile();
        let standard = plan(&p, Variant::AddressUndefined, true);
        let flags = wanted_flags(&p, Variant::Fuzz, true);
        let text = fuzz_repair_system(&flags, &standard);
        assert!(text.contains("carry no gcov coverage") && !text.contains("carry .gcno coverage notes"), "no gcov goal: {text}");
        assert!(text.contains("clang leaves the sanitizer runtime out of shared libraries") && text.contains("-Wl,--no-undefined") && text.contains("b_lundef"));
        assert!(text.contains(&format!("{:?}", standard.configure)) && text.contains(&format!("{:?}", standard.build)), "the layout commands are quoted");
        assert!(text.contains(&format!("`{flags}`")));
        assert!(REPAIR_SYSTEM.contains("carry .gcno coverage notes"), "the standard variants' text is unchanged");
    }

    use ngnomes_store::Store as _;

    fn context(llm: Arc<dyn ngnomes_llm::LlmProvider>, sandboxes: Arc<ngnomes_sandbox::ScriptedProvider>) -> (LayerContext, Arc<ngnomes_store::MemoryStore>) {
        let store = Arc::new(ngnomes_store::MemoryStore::new());
        let scope = ngnomes_core::scope::ScanScope { root: std::env::temp_dir(), kind: ngnomes_core::scope::ScanKind::Full, operator: "t".into() };
        (LayerContext::new(uuid::Uuid::new_v4(), scope, Arc::new(ngnomes_core::config::Config::default()), store.clone(), llm, sandboxes), store)
    }

    const CLEAN_FUZZ_EVIDENCE: &str = "OBJECTS=3\nSAN=9\nSANCOV=4\nGCNO=0\nGCOVREFS=0\nUBEXTRA=0\nGCOV=no\nLIB=.ngnomes/build-asan/librec.a\n";

    /// The fuzzing image is built from the plain snapshot, recorded like
    /// the other variants' (without coverage), reused while it is current,
    /// and built again when the probe's check list changes.
    #[tokio::test]
    async fn a_fuzzing_image_is_built_recorded_and_reused() {
        let sb = Arc::new(ngnomes_sandbox::ScriptedSandbox::new());
        sb.on_stdout("nm -A", CLEAN_FUZZ_EVIDENCE);
        let provider = Arc::new(ngnomes_sandbox::ScriptedProvider::new(sb.clone()));
        let llm = Arc::new(ngnomes_llm::MockProvider::new());
        let (c, store) = context(llm.clone(), provider.clone());
        let mut p = address_profile();
        p.image = Some("ngnomes/zlib:abcdef012345".into());
        let (img, ev, note) = ensure_image(&c, &mut p, Variant::Fuzz).await.unwrap();
        assert_eq!(img.as_deref(), Some("ngnomes/zlib-fuzz:abcdef012345"), "{note}");
        assert!(note.contains("coverage-guidance") && !note.contains("WITHOUT COVERAGE"), "{note}");
        assert_eq!((ev.guided, llm.call_count()), (4, 0), "validated as derived: no repair");
        let spec = &provider.specs()[0];
        assert_eq!((spec.label.as_str(), spec.network, spec.image.as_deref()), ("zlib-fuzz", false, Some("ngnomes/zlib:abcdef012345")));
        assert_eq!(p.sanitized_images["fuzz"], "ngnomes/zlib-fuzz:abcdef012345");
        assert_eq!(p.image_coverage.get("fuzz"), Some(&false));
        assert_eq!(p.image_flags["fuzz"], wanted_flags(&p, Variant::Fuzz, true));
        assert_eq!(p.variants["fuzz"].env["CC"], "clang");
        assert_eq!(p.fuzz.as_ref().map(|t| t.libraries.clone()), Some(vec![".ngnomes/build-asan/librec.a".to_string()]));
        assert_eq!(store.build_profiles().unwrap().pop().and_then(|s| s.sanitized_images.get("fuzz").cloned()).as_deref(), Some("ngnomes/zlib-fuzz:abcdef012345"));
        // The next scan reuses it.
        let (again, _, note) = ensure_image(&c, &mut p, Variant::Fuzz).await.unwrap();
        assert_eq!((again, provider.specs().len()), (img.clone(), 1), "{note}");
        assert!(note.starts_with("reused"));
        // A probe that gives other checks makes another fuzzing build.
        p.fuzz.as_mut().unwrap().checks.push("null".into());
        let (rebuilt, _, _) = ensure_image(&c, &mut p, Variant::Fuzz).await.unwrap();
        assert_eq!((rebuilt, provider.specs().len()), (img, 2));
        assert!(p.image_flags["fuzz"].contains("shift,bounds,null"));
    }

    /// A fuzzing build that does not validate goes to a repair with its own
    /// text; when the repair ran to its end, the failure is recorded and the
    /// build is not tried again for the profile. A repair the provider
    /// stopped concludes nothing, and the next scan tries again.
    #[tokio::test]
    async fn a_fuzzing_build_that_does_not_validate_is_recorded_once_its_repair_ran() {
        let sb = Arc::new(ngnomes_sandbox::ScriptedSandbox::new());
        sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nSANCOV=0\nGCNO=0\nGCOVREFS=0\nUBEXTRA=0\nGCOV=no\n");
        let provider = Arc::new(ngnomes_sandbox::ScriptedProvider::new(sb.clone()));
        let llm = Arc::new(ngnomes_llm::MockProvider::always("clang cannot build this tree"));
        let (c, store) = context(llm.clone(), provider.clone());
        let mut p = address_profile();
        p.image = Some("ngnomes/zlib:abcdef012345".into());
        let (img, _, note) = ensure_image(&c, &mut p, Variant::Fuzz).await.unwrap();
        assert!(img.is_none() && note.contains("did not validate"), "{note}");
        let req = &llm.requests()[0];
        assert!(req.messages[0].content.contains("compiles with clang for fuzzing"), "its own system text");
        assert!(req.messages[1].content.contains("The derived proposal did not validate: the objects carry no SanitizerCoverage"), "{}", req.messages[1].content);
        assert!(req.tools.iter().any(|t| t.name == "validate_variant" && t.description.contains("SanitizerCoverage")));
        assert!(p.fuzz.as_ref().and_then(|t| t.build_failed.as_ref()).is_some_and(|f| f.contains("did not validate")));
        assert!(store.build_profiles().unwrap().pop().and_then(|s| s.fuzz).and_then(|t| t.build_failed).is_some(), "stored");
        let containers = provider.specs().len();
        let (img, _, note) = ensure_image(&c, &mut p, Variant::Fuzz).await.unwrap();
        assert!(img.is_none() && note.contains("is not tried again"), "{note}");
        assert_eq!(provider.specs().len(), containers, "no container for a recorded failure");

        let stopped = Arc::new(ngnomes_llm::MockProvider::new());
        stopped.fail_with("overloaded");
        let (c2, _) = context(stopped, provider.clone());
        let mut q = address_profile();
        q.image = Some("ngnomes/zlib:abcdef012345".into());
        let (img, _, note) = ensure_image(&c2, &mut q, Variant::Fuzz).await.unwrap();
        assert!(img.is_none() && note.contains("repair agent unavailable"), "{note}");
        assert!(q.fuzz.as_ref().is_some_and(|t| t.build_failed.is_none()), "nothing concluded, nothing recorded");
    }

    #[tokio::test]
    async fn execute_touches_sources_runs_steps_and_collects_evidence() {
        let sb = ngnomes_sandbox::ScriptedSandbox::new();
        sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nGCNO=3\nGCOV=yes\n");
        let pl = plan(&profile(), Variant::AddressUndefined, true);
        let (ok, ev, log) = execute(&sb, &pl, Variant::AddressUndefined, 60, &[]).await.unwrap();
        assert!(ok, "{log}");
        assert_eq!(ev.sanitizer_symbols, 9);
        let cmds = sb.commands();
        assert!(cmds[0].contains("touch") && cmds[0].contains("*.gcno"));
        assert_eq!(cmds[1], "./configure");
        assert_eq!(cmds[2], "make -j4");
        let sb2 = ngnomes_sandbox::ScriptedSandbox::new();
        sb2.on("make", 2, "cc: error: unrecognized option --coverage");
        let (ok, _, log) = execute(&sb2, &pl, Variant::AddressUndefined, 60, &[]).await.unwrap();
        assert!(!ok && log.contains("unrecognized option"));
    }
}
