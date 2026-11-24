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
}

impl Variant {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "address+undefined" => Some(Variant::AddressUndefined),
            "thread" => Some(Variant::Thread),
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Variant::AddressUndefined => "address+undefined",
            Variant::Thread => "thread",
        }
    }
    pub fn for_family(family: CweFamily) -> Variant {
        match family {
            CweFamily::Concurrency => Variant::Thread,
            _ => Variant::AddressUndefined,
        }
    }
    /// Compiler and linker flags.
    pub fn flags(&self, coverage: bool) -> String {
        let san = match self {
            // Every check but alignment ends the run. Code that reads a
            // wire format through cast pointers misaligns on every message,
            // and an aborting alignment check would stop each run before
            // the defect it is after; reported and gone past, it still
            // shows when it is the defect.
            Variant::AddressUndefined => "-fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=alignment",
            Variant::Thread => "-fsanitize=thread",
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
            Variant::AddressUndefined => "__asan_init|__asan_report|__ubsan_handle|__asan_option",
            Variant::Thread => "__tsan_init|__tsan_read|__tsan_write|__tsan_func",
        }
    }
    /// Run-time options for reproducer executions.
    pub fn runtime_env(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        match self {
            Variant::AddressUndefined => {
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
}

/// The commands a variant build runs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default)]
pub struct Plan {
    pub configure: Vec<String>,
    pub build: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// Derive the variant's commands from the profile: the declared sanitized
/// variant when it exists (ASan/UBSan only), otherwise the plain build with
/// the flags in `CFLAGS`/`CXXFLAGS`/`LDFLAGS`. Flags are also injected into
/// explicit `-DCMAKE_C_FLAGS=` arguments, in a build command as in a
/// configure command, which CMake would otherwise let shadow the
/// environment.
pub fn plan(profile: &BuildProfile, variant: Variant, coverage: bool) -> Plan {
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

/// One `NAME=value` argument of a command for a flag variable.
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
    let b = cmd.as_bytes();
    let ends_word = |j: usize| j >= b.len() || b[j].is_ascii_whitespace() || matches!(b[j], b';' | b'&' | b'|' | b')');
    let mut out = Vec::new();
    let (mut i, mut word_start) = (0usize, true);
    while i < b.len() {
        if word_start && !b[i].is_ascii_whitespace() {
            if let Some(name) = FLAG_VARIABLES.iter().copied().find(|n| cmd[i..].starts_with(&format!("{n}="))) {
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
    let mut out = cmd.to_string();
    // From the last to the first, so earlier positions stay valid.
    for a in flag_assignments(cmd).into_iter().rev() {
        let merged = merge_flags(&a.value, flags);
        let replacement = if !a.quoted && merged.contains(' ') { format!("'{merged}'") } else { merged };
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
    let mut out = cmd.to_string();
    for key in CMAKE_FLAG_KEYS {
        let mut from = 0;
        while let Some(i) = out[from..].find(key) {
            let start = from + i + key.len();
            let rest = &out[start..];
            let (value_end, quoted) = match rest.chars().next() {
                Some(q @ ('"' | '\'')) => (rest[1..].find(q).map(|e| start + 1 + e).unwrap_or(out.len()), true),
                _ => (start + bare_value_end(rest), false),
            };
            let value = if quoted { &out[start + 1..value_end] } else { &out[start..value_end] };
            let merged = merge_flags(value, flags);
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

/// What the build left, by code. A gcov counts only when it reads a
/// coverage note the build wrote: GCC's gcov reads clang's notes (or
/// another gcc's) as a list of no files, and `llvm-cov gcov` writes no
/// JSON, so with either every run would read as reaching nothing. A unit
/// whose code all sits under a false `#if` leaves a note of no functions,
/// which gcov reads as no files as well: the largest [`NOTES_TRIED`]
/// notes are tried, a note with functions being larger than one without,
/// and one that names a file is enough. With no note at all, a gcov that
/// is there counts.
fn evidence_command(variant: Variant) -> String {
    format!(
        "{EVIDENCE_PREFIX} o=$(find . -path ./.git -prune -o -type f -newer {MARKER} \\( -name '*.o' -o -name '*.a' -o -name '*.so' -o -name '*.so.*' -o -name '*.lo' \\) -print 2>/dev/null | head -5000 | wc -l); echo OBJECTS=$o; \
         n=$(find . -path ./.git -prune -o -type f -newer {MARKER} \\( -name '*.o' -o -name '*.so' -o -name '*.so.*' -o -perm -u+x \\) -print 2>/dev/null | grep -v '\\.sh$' | head -300 | xargs -r nm -A 2>/dev/null | grep -c -E '{}'); echo SAN=$n; \
         g=$(find . -path ./.git -prune -o -type f -newer {MARKER} -name '*.gcno' -print 2>/dev/null | head -5000 | wc -l); echo GCNO=$g; \
         notes=$(find . -path ./.git -prune -o -type f -newer {MARKER} -name '*.gcno' -exec wc -c {{}} + 2>/dev/null | grep '\\.gcno$' | sort -rn | head -{NOTES_TRIED}); \
         if ! command -v gcov >/dev/null 2>&1; then echo GCOV=no; \
         elif [ -z \"$notes\" ] || [ -n \"$(printf '%s\\n' \"$notes\" | while read -r size note; do if (cd \"$(dirname \"$note\")\" && gcov --json-format --stdout \"$(basename \"$note\")\" 2>/dev/null) | grep -q '\"file\":'; then echo yes; break; fi; done)\" ]; then echo GCOV=yes; \
         else echo GCOV=no; fi",
        variant.symbol_pattern()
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
        }
    }
    ev
}

/// Run a plan in the sandbox and collect evidence. Sources are touched
/// first so an in-tree build from the snapshot recompiles everything with
/// the new flags instead of reusing the plain objects.
pub async fn execute(sandbox: &dyn Sandbox, plan: &Plan, variant: Variant, timeout_secs: u64) -> Result<(bool, VariantEvidence, String)> {
    let opts = ExecOptions::timeout(timeout_secs).with_env(plan.env.clone());
    let prep = format!(
        "{EVIDENCE_PREFIX} find . -path ./.git -prune -o -type f \\( -name '*.c' -o -name '*.cc' -o -name '*.cpp' -o -name '*.cxx' \\) -exec touch {{}} + 2>/dev/null; find . -name '*.gcno' -delete 2>/dev/null; find . -name '*.gcda' -delete 2>/dev/null; touch {MARKER}"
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
    let ev = sandbox.exec(&evidence_command(variant), &ExecOptions::timeout(600)).await?;
    let evidence = parse_evidence(&ev.stdout);
    log.push_str(&format!("[evidence] objects={} sanitizer_symbols={} gcno={} gcov={}\n", evidence.objects, evidence.sanitizer_symbols, evidence.gcno_files, evidence.gcov_available));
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
        ToolSpec { name: "validate_variant".into(), description: "Execute a sanitizer build proposal (configure then build, with env) and check the evidence: objects must contain the sanitizer runtime symbols and, for coverage, .gcno notes must exist. A proposal must validate before it can be submitted.".into(), parameters: plan_schema() }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let plan: Plan = match serde_json::from_value(args) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("proposal does not match the schema: {e}"))),
        };
        self.state.lock().unwrap().changed_since_validated = true;
        let (instrumented, ev, log) = execute(self.sandbox.as_ref(), &plan, self.variant, self.timeout).await?;
        // Each proposal is judged by its own evidence.
        let ok = instrumented && !lacks_coverage(self.coverage, &ev);
        let mut st = self.state.lock().unwrap();
        st.attempts += 1;
        st.last_log = log.clone();
        if instrumented && !ok {
            st.uncovered = Some(plan.clone());
        }
        if ok {
            st.changed_since_validated = false;
            st.validated = Some(plan);
            st.evidence = ev.clone();
            Ok(ToolResult::text(format!("VALIDATED: {} object(s), {} sanitizer symbol reference(s), {} coverage note(s), gcov {}. Submit this exact proposal.\n{}", ev.objects, ev.sanitizer_symbols, ev.gcno_files, if ev.gcov_available { "available" } else { "MISSING" }, ngnomes_agent::truncate(&log, 6000))))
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
pub async fn ensure_image(ctx: &LayerContext, profile: &mut BuildProfile, variant: Variant) -> Result<(Option<String>, VariantEvidence, String)> {
    let cfg = &ctx.config.reproduction;
    let wanted = variant.flags(cfg.coverage);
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
            let covered = cfg.coverage && image_has_coverage(profile, variant);
            let note = if cfg.coverage && !covered { format!("reused {img}; WITHOUT COVERAGE: no run in this variant can say what it reached") } else { format!("reused {img}") };
            return Ok((Some(img.clone()), VariantEvidence { sanitizer_symbols: 1, gcno_files: u32::from(covered), gcov_available: covered, objects: 0 }, note));
        }
    }
    let Some(base) = profile.image.clone() else {
        return Ok((None, VariantEvidence::default(), "the build profile has no snapshot image (host backend or snapshot disabled); reproduction needs the Docker backend".into()));
    };
    let spec = SandboxSpec::new(ctx.scope.root.clone(), Some(base), false, format!("{}-{}", profile.key.name, variant.name().replace('+', "-")));
    let mut sandbox = ctx.sandboxes.create(&spec).await?;
    let first = plan(profile, variant, cfg.coverage);
    let (instrumented, mut evidence, mut log) = execute(sandbox.as_ref(), &first, variant, cfg.sanitizer_build_timeout_secs).await?;
    // Coverage is what tells every run what it reached: a build without
    // its notes is repaired like a failed one, where the image has a gcov.
    let without_coverage = instrumented && lacks_coverage(cfg.coverage, &evidence);
    let mut ok = instrumented && !without_coverage;
    let mut final_plan = first.clone();
    let mut agent_steps = 0;
    // A build with the sanitizer and no coverage still serves, when nothing
    // better validates: runs say what they found, not what they reached.
    let mut uncovered = without_coverage.then(|| first.clone());
    let mut changed_after_validation = false;
    if !ok {
        let state: Arc<Mutex<State>> = Arc::default();
        let tools: Vec<Arc<dyn Tool>> = vec![
            Arc::new(Run { sandbox: Arc::clone(&sandbox), timeout: cfg.sanitizer_build_timeout_secs, state: Arc::clone(&state) }),
            Arc::new(Validate { sandbox: Arc::clone(&sandbox), variant, timeout: cfg.sanitizer_build_timeout_secs, state: Arc::clone(&state), coverage: cfg.coverage }),
            Arc::new(Submit { state: Arc::clone(&state) }),
        ];
        let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(LedgeredLlm::new(ctx.clone(), Tier::Main, cfg.max_tokens_per_cluster));
        let agent = AgentLoop::new(llm, tools, AgentConfig { max_steps: cfg.sanitizer_max_agent_steps, ..AgentConfig::default() }.nudged(2).labelled(format!("repair sanitizer build: {}", variant.name())).observed(ctx.agent_observer()).steered(ctx.agent_steering()));
        let task = format!(
            "Project: {} (build system {}). Container holds the validated plain build (snapshot {}).\nVariant wanted: {} with flags `{}`.\n{}\nconfigure: {:?}\nbuild: {:?}\nenv: {:?}\n\nOutput (tail):\n{}\n\nProfile notes: {}\nFix the proposal and validate it.",
            profile.key.name,
            profile.build_system,
            profile.image.as_deref().unwrap_or("-"),
            variant.name(),
            variant.flags(cfg.coverage),
            if without_coverage { "The derived proposal built with the sanitizer, but its objects carry no coverage notes (.gcno): the coverage flag did not reach the compiler." } else { "The derived proposal failed:" },
            first.configure,
            first.build,
            first.env,
            ngnomes_agent::truncate(&log, 8000),
            profile.notes
        );
        match agent.run(REPAIR_SYSTEM, &task).await {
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
            Err(e) => log.push_str(&format!("\nrepair agent unavailable: {e}")),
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
        let (instrumented, ev, fresh_log) = execute(fresh.as_ref(), &final_plan, variant, cfg.sanitizer_build_timeout_secs).await?;
        if instrumented && !lacks_coverage(cfg.coverage, &ev) {
            let _ = sandbox.destroy().await;
            (sandbox, evidence, log) = (fresh, ev, fresh_log);
        } else {
            let _ = fresh.destroy().await;
            let (again, ev, again_log) = execute(sandbox.as_ref(), &final_plan, variant, cfg.sanitizer_build_timeout_secs).await?;
            if again && !lacks_coverage(cfg.coverage, &ev) {
                (evidence, log) = (ev, again_log);
            } else {
                (ok, log) = (false, again_log);
                if uncovered.is_none() && (instrumented || again) {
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
        let (again, ev, again_log) = execute(sandbox.as_ref(), &fallback, variant, cfg.sanitizer_build_timeout_secs).await?;
        if again {
            (ok, evidence, log, final_plan, coverage_lost) = (true, ev, again_log, fallback, true);
        } else {
            log = again_log;
        }
    }
    if !ok {
        let _ = sandbox.destroy().await;
        return Ok((None, evidence, format!("sanitizer variant `{}` did not validate ({agent_steps} repair step(s)); last output:\n{}", variant.name(), ngnomes_agent::truncate(&log, 4000))));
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
    ctx.store.put_build_profile(profile.clone())?;
    let note = format!("built {} ({} sanitizer symbol reference(s), {} coverage note(s){})", tag, evidence.sanitizer_symbols, evidence.gcno_files, if agent_steps > 0 { format!(", repaired in {agent_steps} step(s)") } else { String::new() });
    // The note says what the final build's own evidence shows.
    let note = if !cfg.coverage || evidence.coverage() {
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
        let cmd = evidence_command(Variant::AddressUndefined).replace(MARKER, marker.to_str().unwrap());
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
        assert_eq!(ev, VariantEvidence { objects: 12, sanitizer_symbols: 40, gcno_files: 12, gcov_available: true });
        let ev = parse_evidence("OBJECTS=12\nSAN=0\nGCNO=12\nGCOV=no\n");
        assert!(!ev.instrumented() && !ev.coverage());
        assert!(evidence_command(Variant::Thread).contains("__tsan_init"));
        assert_eq!(image_tag(&profile(), Variant::AddressUndefined), "ngnomes/zlib-address-undefined:abcdef012345");
    }

    #[tokio::test]
    async fn execute_touches_sources_runs_steps_and_collects_evidence() {
        let sb = ngnomes_sandbox::ScriptedSandbox::new();
        sb.on_stdout("nm -A", "OBJECTS=3\nSAN=9\nGCNO=3\nGCOV=yes\n");
        let pl = plan(&profile(), Variant::AddressUndefined, true);
        let (ok, ev, log) = execute(&sb, &pl, Variant::AddressUndefined, 60).await.unwrap();
        assert!(ok, "{log}");
        assert_eq!(ev.sanitizer_symbols, 9);
        let cmds = sb.commands();
        assert!(cmds[0].contains("touch") && cmds[0].contains("*.gcno"));
        assert_eq!(cmds[1], "./configure");
        assert_eq!(cmds[2], "make -j4");
        let sb2 = ngnomes_sandbox::ScriptedSandbox::new();
        sb2.on("make", 2, "cc: error: unrecognized option --coverage");
        let (ok, _, log) = execute(&sb2, &pl, Variant::AddressUndefined, 60).await.unwrap();
        assert!(!ok && log.contains("unrecognized option"));
    }
}
