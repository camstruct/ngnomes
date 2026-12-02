//! State observation: reproduction of a defect that no sanitizer reports.
//!
//! The agent predicts a state (`StatePrediction`); it never writes a
//! debugger command and never says whether the state is wrong. Code
//! turns the prediction into a specification for a fixed gdb script
//! (`observer.py`), runs the reproducer under it in the reproduction
//! container, and decides from the record:
//!
//! * the state was reached on the triggering run;
//! * it is a violation by the language's own rules, checked against the
//!   static facts (a write next to a struct member counts only when the
//!   code that made it has no business with the member the bytes belong
//!   to: the function that stored them never assigns that member, and no
//!   call on the stack hands that member, or the whole object to a
//!   library call, over on its line; a write next to an allocator's
//!   block never counts when the allocator's own bookkeeping made it);
//! * the control run, the same program on a benign input, reached the
//!   same watch and shows no such write.
//!
//! A replay on a patched tree repeats the observation, so the state
//! must be gone after the fix. A run that could not be observed is
//! `Unobserved`, which is never read as silence.

use std::collections::{BTreeSet, HashMap, HashSet};

use ngnomes_core::domain::{BlockWindow, CrashSignature, CweFamily, Observation, ObservationStatus, RoleKind, StatePrediction, TouchKind, WatchSide, WatchedObject};
use ngnomes_core::error::Result;
use ngnomes_discovery::graph::Graph;
use ngnomes_sandbox::{ExecOptions, Sandbox};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::outcome;
use crate::sanitize::Variant;
use crate::tools::{write_command, RunSettings, Target};

/// The gdb script. Fixed text: the prediction reaches it as data.
pub const SCRIPT: &str = include_str!("observer.py");

/// `CrashSignature::tool` of a write seen at a watchpoint.
pub const TOOL: &str = "watchpoint";
/// `CrashSignature::tool` of a call seen at a breakpoint.
pub const BREAKPOINT: &str = "breakpoint";
/// `CrashSignature::tool` of bytes the loopback peer received.
pub const PEER: &str = "peer";

/// Is this signature an observed state, not a sanitizer's report?
pub fn observed_tool(tool: &str) -> bool {
    matches!(tool, TOOL | BREAKPOINT | PEER)
}

/// The C library's formatted-output functions and the position of the
/// format among their arguments, with the fortified variants a hardened
/// build calls instead.
pub const FORMAT_SINKS: &[(&str, u8)] = &[
    ("printf", 0), ("fprintf", 1), ("sprintf", 1), ("snprintf", 2), ("dprintf", 1), ("vprintf", 0), ("vfprintf", 1), ("vsprintf", 1), ("vsnprintf", 2), ("vdprintf", 1), ("syslog", 1), ("vsyslog", 1),
    ("__printf_chk", 1), ("__fprintf_chk", 2), ("__sprintf_chk", 3), ("__snprintf_chk", 4), ("__dprintf_chk", 2), ("__vprintf_chk", 1), ("__vfprintf_chk", 2), ("__vsprintf_chk", 3), ("__vsnprintf_chk", 4), ("__vdprintf_chk", 2), ("__syslog_chk", 2), ("__vsyslog_chk", 2),
];

const RECORD_MARK: &str = "NGNOMES-OBSERVATION";
const LOG_MARK: &str = "NGNOMES-GDB-LOG";

/// Allocation and release functions of the C library: a frame in one of
/// them is the allocator at work, and a function whose calls reach one
/// can hand out memory.
const LIBC_MEMORY: &[&str] = &["malloc", "calloc", "realloc", "reallocarray", "free", "aligned_alloc", "posix_memalign", "memalign", "valloc", "mmap", "munmap", "mremap", "brk", "sbrk"];
const LIBC_ALLOCATION: &[&str] = &["malloc", "calloc", "realloc", "reallocarray", "aligned_alloc", "posix_memalign", "memalign", "valloc", "mmap", "sbrk"];

/// Where the observed runs' directories are drawn. The screen refuses a
/// reproducer's source or command that names it (`tools::harness_private`).
pub const SITE_PREFIX: &str = "/tmp/.ngnomes-observe-";

/// The status the observer's script ends the debugger with once its
/// record is written: one no other end of the debugger gives (gdb's own
/// SIGTERM and SIGHUP quit 0, an error 1, a signal 128 and more, the
/// container's `timeout` 124 to 137, the shell 126 and 127).
pub const DONE: i32 = 3;

/// One observed run's directory, drawn outside the reproducer's, and its
/// token. The script, the specification and the token are written there
/// by code just before the run, once nothing of the reproducer's runs in
/// the container (`Sandbox::end_processes`), the token by a command the
/// scan's event log keeps no text of, and the directory is removed after
/// it, so a program cannot leave the next run a script of its own. The
/// debugger's Python reads no per-user startup files (`PYTHONNOUSERSITE`).
/// The program is not told where the directory is but can find it (its
/// debugger's command line names it). What makes a record the observer's
/// is the token: the script reads and deletes it before the program
/// exists, in a debugger the kernel holds non-dumpable (one that cannot be
/// made so deletes it unread), never writes it again, and seals its record
/// with it (`seal`).
struct Watch {
    dir: String,
    token: String,
}

fn draw() -> Watch {
    let fresh = || uuid::Uuid::new_v4().simple().to_string();
    Watch { dir: format!("{SITE_PREFIX}{}", &fresh()[..16]), token: format!("{}{}", fresh(), fresh()) }
}

/// What to observe on a run: the prediction and the benign run, and for
/// a replay of a run that showed a write past a block the allocator handed
/// out, where it came (`window`), which is where the replay's silence is
/// read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub prediction: StatePrediction,
    pub control_run: String,
    pub window: Option<BlockWindow>,
}

impl Plan {
    pub fn of(o: &Observation) -> Plan {
        Plan { prediction: o.prediction.clone(), control_run: o.control_run.clone(), window: o.window }
    }
}

/// The static facts a decision needs: who writes which member, what
/// each function hands to its callees, and which functions manage memory.
#[derive(Debug, Default)]
pub struct Facts {
    field_writers: HashMap<String, HashSet<String>>,
    /// Per function, every line that names a member.
    mentions: HashMap<String, HashSet<(u32, String)>>,
    /// Per function, every line that passes a value of a named type
    /// whole to a call.
    wholes: HashMap<String, HashSet<(u32, String)>>,
    /// Functions with a memory role, each with the functions it calls.
    memory: HashMap<String, HashSet<String>>,
    /// Functions whose role is to release the object they are given: the
    /// pointer dangles once they return.
    deallocators: HashSet<String>,
    /// Functions that take a format themselves: variadic, or given a
    /// `va_list`, or declared with a format attribute.
    forwarders: HashSet<String>,
    /// The tree's source files, as relative paths: a frame in one of
    /// them is the project's, however the build spelled its path.
    files: Vec<String>,
}

impl Facts {
    /// The tree's source files.
    pub fn files(&self) -> &[String] {
        &self.files
    }

    pub fn of(graph: &Graph) -> Facts {
        let mut out = Facts::default();
        let mut files: Vec<String> = graph.functions.iter().map(|f| f.file.to_string_lossy().into_owned()).collect();
        files.sort();
        files.dedup();
        out.files = files;
        for f in &graph.functions {
            for t in f.touches.iter().filter(|t| t.type_name != "<lock>") {
                match (&t.field, t.kind) {
                    (Some(field), kind) => {
                        if kind == TouchKind::Write {
                            out.field_writers.entry(field.clone()).or_default().insert(f.name.clone());
                        }
                        out.mentions.entry(f.name.clone()).or_default().insert((t.line, field.clone()));
                    }
                    (None, TouchKind::PassedToCall) => {
                        out.wholes.entry(f.name.clone()).or_default().insert((t.line, type_key(&t.type_name)));
                    }
                    _ => {}
                }
            }
        }
        out.forwarders = graph.functions.iter().filter(|f| takes_format(&f.signature)).map(|f| f.name.clone()).collect();
        out.memory = graph.roles.keys().map(|name| (name.clone(), graph.find(name).map(|f| f.calls.iter().cloned().collect()).unwrap_or_default())).collect();
        out.deallocators = graph.roles.iter().filter(|(_, roles)| roles.iter().any(|r| r.kind == RoleKind::Deallocator)).map(|(name, _)| name.clone()).collect();
        out
    }

    /// Does `function` release the object it is given, by its role?
    pub fn deallocates(&self, function: &str) -> bool {
        self.deallocators.contains(function)
    }

    /// For tests: the tree's source files.
    pub fn with_files(mut self, files: &[&str]) -> Self {
        self.files = files.iter().map(|f| f.to_string()).collect();
        self
    }

    /// For tests: `function` releases the object it is given.
    pub fn with_deallocator(mut self, function: &str) -> Self {
        self.deallocators.insert(function.to_string());
        self
    }

    /// For tests: `function` writes `field`.
    pub fn with_writer(mut self, function: &str, field: &str) -> Self {
        self.field_writers.entry(field.to_string()).or_default().insert(function.to_string());
        self
    }

    /// For tests: `function` names the member `field` on `line`.
    pub fn with_mention(mut self, function: &str, line: u32, field: &str) -> Self {
        self.mentions.entry(function.to_string()).or_default().insert((line, field.to_string()));
        self
    }

    /// For tests: `function` passes a `type_name` whole to a call on `line`.
    pub fn with_whole(mut self, function: &str, line: u32, type_name: &str) -> Self {
        self.wholes.entry(function.to_string()).or_default().insert((line, type_key(type_name)));
        self
    }

    /// For tests: `function` takes a format.
    pub fn with_forwarder(mut self, function: &str) -> Self {
        self.forwarders.insert(function.to_string());
        self
    }

    /// Does `function` take a format string by its declaration?
    pub fn forwards_format(&self, function: &str) -> bool {
        self.forwarders.contains(function)
    }

    /// For tests: `function` allocates or releases, and calls `calls`.
    pub fn with_memory(mut self, function: &str, calls: &[&str]) -> Self {
        self.memory.insert(function.to_string(), calls.iter().map(|c| c.to_string()).collect());
        self
    }

    /// Is `function` a recorded writer of a member named `field`? By the
    /// member's name in any struct: the facts type a touch from the
    /// source text, and a mistyped one must not turn a legitimate write
    /// into a finding.
    pub fn writes(&self, function: &str, field: &str) -> bool {
        self.field_writers.get(field).map(|w| w.contains(function)).unwrap_or(false)
    }

    /// Does `function` name the member `field` on `line`? A call there
    /// that is given the member (`set(&p->len)`, `memset(&p->flags, …)`)
    /// may write it.
    pub fn hands_over(&self, function: &str, line: u32, field: &str) -> bool {
        self.mentions.get(function).map(|m| m.contains(&(line, field.to_string()))).unwrap_or(false)
    }

    /// Does `function` pass the struct itself, under one of its names,
    /// to a call on `line` (`memset(p, 0, sizeof *p)`)?
    pub fn passes_whole(&self, function: &str, line: u32, type_names: &[&str]) -> bool {
        self.wholes.get(function).map(|w| type_names.iter().filter(|n| !n.is_empty()).any(|n| w.contains(&(line, type_key(n))))).unwrap_or(false)
    }

    /// Is a write under `function` the work of an allocator on its own
    /// structures, as far as `allocator`'s blocks go? The allocator
    /// itself and the C library's memory functions always; a function
    /// with a memory role unless it calls `allocator`, for then it is a
    /// client of it (a duplicating wrapper fills the block it asked for).
    pub fn bookkeeping(&self, function: &str, allocator: &str) -> bool {
        function == allocator || LIBC_MEMORY.contains(&libc_name(function)) || self.memory.get(function).map(|calls| !calls.contains(allocator)).unwrap_or(false)
    }
}

/// Does a declarator say the function takes a format: `...`, a
/// `va_list`, or a format attribute?
pub fn takes_format(signature: &str) -> bool {
    signature.contains("...") || signature.contains("va_list") || signature.contains("format(") || signature.contains("format (")
}

/// A type's name as either side may spell it: `const struct pkt *` → `pkt`.
fn type_key(name: &str) -> String {
    name.split(|c: char| c.is_whitespace() || c == '*').filter(|w| !w.is_empty() && !matches!(*w, "struct" | "union" | "const" | "volatile")).collect::<Vec<_>>().join(" ")
}

/// `__interceptor_malloc`, `__GI___libc_malloc` → `malloc`.
fn libc_name(function: &str) -> &str {
    let mut name = function;
    for prefix in ["__interceptor_", "__GI_", "__libc_", "__"] {
        name = name.strip_prefix(prefix).unwrap_or(name);
    }
    name.trim_start_matches('_')
}

pub fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_') && s.len() <= 128
}

/// A member expression split into the struct it is in and the member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldExpr {
    pub expr: String,
    pub parent: String,
    pub member: String,
}

/// Parse `ident ( "->" ident | "." ident | "[" digits "]" )*`, ending in a
/// member. Nothing else is accepted: the expression is evaluated by the
/// debugger, where a call or an assignment would change the program.
pub fn field_expr(text: &str) -> std::result::Result<FieldExpr, String> {
    let expr: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let bad = |why: &str| Err(format!("`{text}` is not a member expression ({why}); write it as it reads inside the function, e.g. `ctx->name` or `p->items[2].label`"));
    let bytes = expr.as_bytes();
    let ident_end = |from: usize| {
        let mut i = from;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        i
    };
    let mut i = ident_end(0);
    if i == 0 || !is_ident(&expr[..i]) {
        return bad("it must start with a variable name");
    }
    let mut last: Option<(usize, usize, usize)> = None;
    while i < bytes.len() {
        let op = if expr[i..].starts_with("->") { 2 } else if bytes[i] == b'.' { 1 } else { 0 };
        if op > 0 {
            let end = ident_end(i + op);
            if end == i + op || !is_ident(&expr[i + op..end]) {
                return bad("a member name is missing");
            }
            last = Some((i, i + op, end));
            i = end;
        } else if bytes[i] == b'[' {
            let close = match expr[i..].find(']') {
                Some(c) => i + c,
                None => return bad("unclosed index"),
            };
            if close == i + 1 || !expr[i + 1..close].bytes().all(|b| b.is_ascii_digit()) {
                return bad("an index must be a number");
            }
            i = close + 1;
        } else {
            return bad("only `->`, `.` and `[number]` are allowed");
        }
    }
    let Some((at, name, end)) = last else { return bad("it names no struct member") };
    if end != expr.len() {
        return bad("it must end in the member itself, not one of its elements");
    }
    Ok(FieldExpr { parent: expr[..at].to_string(), member: expr[name..end].to_string(), expr })
}

/// The specification handed to the script. Fails on anything that is not
/// plain names and a member expression.
pub fn spec(p: &StatePrediction, canary: &str) -> std::result::Result<Value, String> {
    let (at, object, side) = match p {
        StatePrediction::WriteOutsideObject { at, object, side } => (at, object, side),
        StatePrediction::AccessAfterRelease { at, release, object, allocator, size } => {
            if let Some(bad) = [at, release, allocator].into_iter().chain(size.iter()).find(|n| !is_ident(n)) {
                return Err(format!("`{bad}` is not a name"));
            }
            if size.len() > 2 {
                return Err("`size` names one parameter of the allocator, or the two whose product is the size".into());
            }
            let object = if is_ident(object.trim()) { object.trim().to_string() } else { field_expr(object)?.expr };
            return Ok(json!({"mode": "released", "at": at, "release": release, "object": object, "allocator": allocator, "size": size}));
        }
        StatePrediction::InputAsFormat => return Ok(json!({"mode": "format", "canary": canary, "sinks": FORMAT_SINKS.iter().map(|(name, index)| json!([name, index])).collect::<Vec<_>>()})),
        StatePrediction::CredentialAtUnnamedPeer => return Err("a credential at a peer is read from the peer's record, not under the debugger".into()),
    };
    if !is_ident(at) {
        return Err(format!("`{at}` is not a function name"));
    }
    let side = match side {
        WatchSide::After => "after",
        WatchSide::Before => "before",
    };
    match object {
        WatchedObject::Field { expr } => {
            let f = field_expr(expr)?;
            Ok(json!({"mode": "field", "at": at, "expr": f.expr, "parent": f.parent, "side": side}))
        }
        WatchedObject::Block { allocator, size } => {
            if !is_ident(allocator) {
                return Err(format!("`{allocator}` is not a function name"));
            }
            if size.is_empty() || size.len() > 2 || !size.iter().all(|s| is_ident(s)) {
                return Err("`size` names one parameter of the allocator, or the two whose product is the size".into());
            }
            Ok(json!({"mode": "block", "at": at, "allocator": allocator, "size": size, "side": side}))
        }
    }
}

/// Can `name` hand out memory: an allocator by its role, or a function
/// that returns a pointer and whose calls reach the C library's
/// allocation functions?
pub fn allocates(graph: &Graph, name: &str) -> bool {
    if graph.roles.get(name).map(|r| r.iter().any(|r| r.kind == RoleKind::Allocator)).unwrap_or(false) {
        return true;
    }
    let Some(f) = graph.find(name) else { return false };
    if !(f.return_type.contains('*') || f.signature.split('(').next().map(|s| s.contains('*')).unwrap_or(false)) {
        return false;
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut level: Vec<String> = f.calls.clone();
    for _ in 0..5 {
        let mut next = Vec::new();
        for callee in level {
            if LIBC_ALLOCATION.contains(&callee.as_str()) || graph.roles.get(&callee).map(|r| r.iter().any(|r| r.kind == RoleKind::Allocator)).unwrap_or(false) {
                return true;
            }
            if seen.insert(callee.clone()) {
                if let Some(g) = graph.find(&callee) {
                    next.extend(g.calls.iter().cloned());
                }
            }
        }
        if next.is_empty() {
            break;
        }
        level = next;
    }
    false
}

/// Do the calls of `name` reach one of `targets` within a few levels?
pub fn reaches(graph: &Graph, name: &str, targets: &[&str]) -> bool {
    let Some(f) = graph.find(name) else { return false };
    let mut seen: HashSet<String> = HashSet::new();
    let mut level: Vec<String> = f.calls.clone();
    for _ in 0..5 {
        let mut next = Vec::new();
        for callee in level {
            if targets.contains(&callee.as_str()) {
                return true;
            }
            if seen.insert(callee.clone()) {
                if let Some(g) = graph.find(&callee) {
                    next.extend(g.calls.iter().cloned());
                }
            }
        }
        if next.is_empty() {
            break;
        }
        level = next;
    }
    false
}

/// Is this prediction one the observer can decide for this candidate?
/// Checked before anything runs, so the agent is told what to change.
pub fn validate(p: &StatePrediction, target: &Target, graph: &Graph) -> std::result::Result<(), String> {
    if target.variant != Variant::AddressUndefined {
        return Err("states are observed in the address+undefined build only".into());
    }
    let family = target.candidate.family;
    if !kinds(family).contains(&p.kind()) {
        let fits = kinds(family);
        return Err(format!("`{}` is not a state a {} defect shows as{}", p.kind(), family.as_str(), if fits.is_empty() { String::new() } else { format!(" (for this family: {})", fits.join(", ")) }));
    }
    let placed = |at: &String| -> std::result::Result<(), String> {
        if graph.find(at).is_none() {
            return Err(format!("`{at}` is not a function of the project"));
        }
        if at != &target.function && !target.scope_functions.iter().any(|f| f == at) {
            return Err(format!("`{at}` is neither {}() nor on its path ({}): the state must be watched where this candidate's defect is", target.function, target.scope_functions.iter().take(8).cloned().collect::<Vec<_>>().join(", ")));
        }
        Ok(())
    };
    if let StatePrediction::AccessAfterRelease { at, release, allocator, .. } = p {
        spec(p, "")?;
        placed(at)?;
        let releases = graph.roles.get(release).map(|r| r.iter().any(|r| matches!(r.kind, RoleKind::Deallocator | RoleKind::Clears))).unwrap_or(false);
        if graph.find(release).is_none() || !releases {
            return Err(format!("`{release}` is not a function of the project that the facts give a releasing role: name the function after whose return the block is no longer the caller's"));
        }
        // A block that goes back to the C library is AddressSanitizer's to
        // watch, and a function that only sometimes frees (a reference
        // count) has not ended the object's life by returning.
        if reaches(graph, release, &["free", "munmap", "realloc"]) {
            return Err(format!("{release}() can hand its block to free(): AddressSanitizer reports a use after that, so reproduce it with run_reproducer. This state is for memory a pool or arena of the project keeps"));
        }
        if !allocates(graph, allocator) {
            return Err(format!("`{allocator}` is not known to hand out memory; name the project function that gives released blocks out again"));
        }
        return Ok(());
    }
    let StatePrediction::WriteOutsideObject { at, object, .. } = p else { return Ok(()) };
    spec(p, "")?;
    placed(at)?;
    if let WatchedObject::Block { allocator, size } = object {
        if !allocates(graph, allocator) {
            return Err(format!("`{allocator}` is not known to hand out memory: it has no allocator role in the facts, and it is not a function of the project that returns a pointer and reaches malloc/calloc/realloc/mmap. Name the function whose return value is the block"));
        }
        if let Some(f) = graph.find(allocator).filter(|f| !f.params.is_empty()) {
            if let Some(missing) = size.iter().find(|s| !f.params.iter().any(|p| &p.name == *s)) {
                return Err(format!("`{missing}` is not a parameter of {allocator}({})", f.params.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ")));
            }
        }
    }
    Ok(())
}

/// A run the debugger can start itself: a program and plain arguments.
pub fn direct(run: &str) -> std::result::Result<(), String> {
    let run = run.trim();
    let plain = |c: char| c.is_ascii_alphanumeric() || " _./=:,+@%-".contains(c);
    if run.is_empty() || !run.chars().all(plain) || run.split(' ').next().map(|p| p.contains('=') || p.starts_with('-')).unwrap_or(true) {
        return Err(format!("`{run}` cannot be observed: the debugger starts the program itself, so the command must be the program and plain arguments (no shell syntax, quotes, redirection or script). Have the driver read its input from a file named as an argument"));
    }
    Ok(())
}

// ---- the script's record ---------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Raw {
    pub armed: u64,
    pub arm: Option<Arm>,
    pub hits: Vec<Hit>,
    pub errors: Vec<String>,
    pub end: Option<End>,
    pub stops: u64,
    pub truncated: bool,
    /// The script stopped following the run before the program ended
    /// (a resume that failed, a stop it could not read, an error of its
    /// own): what came after was never watched.
    pub cut: bool,
    /// Whether the debugger started the program: `Some(false)` where it
    /// could not, `None` in a record from before it was said.
    pub started: Option<bool>,
    pub at_hits: u64,
    /// A SIGTRAP the program raised itself, which the debugger keeps for its
    /// breakpoints and does not hand on (or another stop the script does not
    /// know): the script stopped following the run there.
    pub traps: u64,
    /// A stop that would have held the program without the debugger (a
    /// SIGSTOP, or a job-control stop it neither catches nor ignores), under
    /// which it would run on: the script stopped following the run there.
    pub held: u64,
    /// The allocator's calls made while the watched function ran (on the
    /// allocating thread, or on another while a thread was inside it),
    /// whose return the script set out to follow (block mode): a run that
    /// armed nothing with any is no run that never called it.
    pub allocs: u64,
    /// The release function's calls with a block whose return the script
    /// set out to follow.
    pub releases: u64,
    /// Of `allocs`, the calls that returned no block (a null pointer).
    pub nulls: u64,
    /// The allocator's calls whose block the script could not know (the
    /// allocator inlined where its breakpoint caught it, its size unread):
    /// a block such a call handed out cannot be told from a watched one,
    /// from the call on (each hit says how many came before it).
    pub lost: u64,
    /// Entries of the watched function the script could not follow to their
    /// return (inlined where its breakpoint caught it): its thread's next
    /// allocation outside the function ended them.
    pub unleft: u64,
    /// Followed blocks a later block was handed out over, which ended them
    /// and their watch (block mode).
    pub reused: u64,
    /// Watches lifted because a block was handed out over the watched
    /// bytes, where a store may be that block's own (block mode).
    pub covered: u64,
    /// Followed blocks whose edge lay in another followed block's bytes
    /// when they were handed out, and was not watched (block mode).
    pub within: u64,
    /// Hits that can decide something: the run ends after `MAX_HITS` of
    /// them (a format-mode call that carries the canary is one).
    pub plain: u64,
    /// Hits that can decide nothing (no frame of the watched function on
    /// the stack, or a frame of the allocator's or of the release
    /// function's before it), which do not end the run.
    pub aside: u64,
    /// Each followed block's account, in the order they were handed out
    /// (block mode).
    pub blocks: Vec<Account>,
    /// Followed blocks past those `blocks` lists.
    pub blocks_unrecorded: u64,
}

/// A followed block's account (block mode).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Account {
    /// The ordinal of the allocation that handed it out, from 1.
    pub call: u64,
    pub size: u64,
    /// The followed blocks whose bytes its edge lay in when it was handed
    /// out: then it was not watched.
    pub within: Vec<u64>,
    /// The ordinal of the allocation whose block ended its watch; `None`
    /// where it was watched to the end of the run.
    pub until: Option<u64>,
    /// How that ended it: `covered` (handed out over the watched bytes),
    /// `reused` (handed out over the block itself, which is then over) or
    /// `slots` (the watch gave its register to a newer one).
    pub ended: Option<String>,
    /// Whether its watch was set.
    pub watched: bool,
}

impl Raw {
    /// The record says how the program's run came to an end: an exit
    /// status, or the fatal signal the script stopped on, where it stops
    /// following the run (it kills the program then, and the record is also
    /// `cut`, so such a run is not watched to its end either). An end with
    /// neither (the script's own kill, a death by a signal passed on) is no
    /// end of the run's, and what came before it is all that was watched.
    pub fn ended(&self) -> bool {
        self.end.as_ref().is_some_and(|e| e.exit.is_some() || e.signal.is_some())
    }

    /// The run was watched to its end: started, not stopped early by the
    /// script, ended as the record says, and run as it would have been
    /// without the debugger (no trap of its own that the debugger kept, no
    /// stop that would have held it).
    pub fn followed(&self) -> bool {
        self.started != Some(false) && !self.truncated && !self.cut && self.traps == 0 && self.held == 0 && self.ended()
    }

    /// Why the run was not watched to its end, where it was not.
    fn unfollowed(&self, run: &str) -> Option<String> {
        if self.started == Some(false) {
            return Some(format!("the debugger could not run the {run}"));
        }
        if self.truncated {
            return Some(format!("the {run} was stopped after too many debugger stops"));
        }
        if self.traps > 0 {
            let at = self.end.as_ref().and_then(|e| e.frames.iter().find(|f| !f.file.is_empty())).map(|f| format!(" in {} ({}:{})", f.function, f.file.rsplit('/').next().unwrap_or(&f.file), f.line)).unwrap_or_default();
            return Some(format!("the {run} raised SIGTRAP{at}, which the debugger keeps for its breakpoints and does not hand on: the script stops following a run there, since under the debugger the run past it is not the one the program makes without it (its handler, or the default action that ends it, never runs), and what came after was never watched"));
        }
        if self.held > 0 {
            let at = self.end.as_ref().and_then(|e| e.frames.iter().find(|f| !f.file.is_empty())).map(|f| format!(" in {} ({}:{})", f.function, f.file.rsplit('/').next().unwrap_or(&f.file), f.line)).unwrap_or_default();
            let sig = self.end.as_ref().and_then(|e| e.signal.clone()).unwrap_or_else(|| "a stop signal".into());
            return Some(format!("the {run} received {sig}{at}, which would have stopped it there without the debugger, and under it the program would run on: the script stops following a run there, and what came after was never watched"));
        }
        if let Some(End { signal: Some(sig), frames, .. }) = self.end.as_ref().filter(|_| self.cut) {
            let at = frames.iter().find(|f| !f.file.is_empty()).or(frames.first()).map(|f| if f.file.is_empty() { format!(" in {}", f.function) } else { format!(" in {} ({}:{})", f.function, f.file.rsplit('/').next().unwrap_or(&f.file), f.line) }).unwrap_or_default();
            return Some(format!("the {run} stopped on {sig}{at}, where the debugger stops following a run, and what came after was never watched"));
        }
        if self.cut {
            let errors = if self.errors.is_empty() { String::new() } else { format!(" ({})", self.errors.join("; ")) };
            return Some(format!("the debugger stopped following the {run} before it ended{errors}, and what came after was never watched"));
        }
        (!self.ended()).then(|| format!("the {run} {}, and what came after its last stop was never watched", ended(self)))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Arm {
    pub address: u64,
    pub size: u64,
    pub expr: Option<String>,
    pub base: Option<u64>,
    #[serde(rename = "type")]
    pub type_name: Option<String>,
    pub type_alias: Option<String>,
    pub type_size: Option<u64>,
    pub members: Vec<Member>,
    pub allocator: Option<String>,
    /// A followed block's ordinal (block mode).
    pub call: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Member {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Hit {
    pub address: u64,
    pub length: u64,
    pub changed: Vec<u64>,
    pub frames: Vec<Frame>,
    pub arm: Arm,
    /// Format mode: the function called and the format it was given.
    pub sink: Option<String>,
    pub format: Option<String>,
    /// The allocator calls the script could not follow before this hit;
    /// `None` in a record made before they were counted per hit, read as
    /// after them.
    pub lost: Option<u64>,
    /// How many allocations had been followed when it came (block mode).
    pub allocs: Option<u64>,
    /// A hit that can decide nothing (`Raw::aside`).
    pub aside: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Frame {
    pub function: String,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct End {
    pub exit: Option<i64>,
    pub signal: Option<String>,
    /// Where the program was stopped by a fatal signal, innermost first.
    pub frames: Vec<Frame>,
}

/// The shell that observes one run, its script, specification and token
/// in `d`. `tag` keeps the control's record apart from the trigger's. Its
/// exit status is the debugger's, and it prints nothing the harness reads:
/// the program can write into the shell's output. The record and the end
/// of the debugger's output are read back once the run is over
/// (`read_command`).
pub fn command(run: &str, tag: &str, d: &str) -> String {
    format!(
        "rm -f {d}/{tag}.json; PYTHONNOUSERSITE=1 NGNOMES_OBS_SPEC={d}/spec.json NGNOMES_OBS_OUT={d}/{tag}.json NGNOMES_OBS_TOKEN={d}/token gdb -q -nx -batch -x {d}/observer.py --args {run} > {d}/{tag}.log 2>&1",
        run = run.trim()
    )
}

/// The command that reads an observed run's record and the end of its
/// debugger's output back, once the run and its program are over.
pub fn read_command(tag: &str, d: &str) -> String {
    format!("echo {RECORD_MARK}; cat -- {d}/{tag}.json 2>/dev/null; echo; echo {LOG_MARK}; tail -c 1500 -- {d}/{tag}.log 2>/dev/null")
}

/// What `read_command` prints, for a test's scripted sandbox.
pub fn read_output(record: &str, log: &str) -> String {
    format!("{RECORD_MARK}\n{record}\n{LOG_MARK}\n{log}")
}

/// What `read_command` prints for the run `command` reads, with the
/// record sealed under the token the commands before it wrote into that
/// run's directory: for a test's scripted sandbox
/// (`ScriptedSandbox::on_stdout_fn`), which cannot know the token a run
/// draws. A record that is no JSON object is given as it is.
pub fn read_output_for(command: &str, before: &[String], record: &str, log: &str) -> String {
    let dir = command.split(SITE_PREFIX).nth(1).and_then(|rest| rest.split('/').next()).map(|tail| format!("{SITE_PREFIX}{tail}"));
    let token = dir.and_then(|d| {
        let written = format!("cat > '{d}/token' <<'");
        before.iter().rev().find(|c| c.contains(&written)).and_then(|c| c.lines().nth(1)).map(str::to_string)
    });
    let record = match (serde_json::from_str::<serde_json::Value>(record), token) {
        (Ok(serde_json::Value::Object(_)), Some(token)) => crate::seal::seal(&token, record),
        _ => record.to_string(),
    };
    read_output(&record, log)
}

/// Read what `read_command` printed of a run whose debugger ended with
/// `status`. The record is the observer's only where the debugger ended
/// with the status the script quits with once its record is written
/// (`DONE`), and under the seal the run's token gives its words, which
/// only the script could make: a debugger the program killed or ended
/// (gdb's own SIGTERM quits 0), or a record the program or a process it
/// left wrote, is no observation.
pub fn parse(stdout: &str, status: Option<i32>, token: &str) -> std::result::Result<Raw, String> {
    let (_, rest) = stdout.split_once(RECORD_MARK).ok_or("the debugger's record could not be read back")?;
    let (record, log) = rest.split_once(LOG_MARK).unwrap_or((rest, ""));
    let log = log.trim();
    if status != Some(DONE) {
        if log.contains("gdb: not found") || log.contains("gdb: command not found") || log.contains("No such file or directory") && log.contains("gdb") {
            return Err("gdb is not available in this image".into());
        }
        if log.contains("Python scripting is not supported") {
            return Err("this image's gdb has no Python support".into());
        }
        let status = status.map(|s| s.to_string()).unwrap_or_else(|| "none".into());
        return Err(format!("the debugger did not end on its own (status {status}), so what stands in its record's place is not the observer's: {}", ngnomes_agent::truncate(log, 600)));
    }
    if record.trim().is_empty() {
        return Err(format!("the debugger left no record: {}", ngnomes_agent::truncate(log, 600)));
    }
    let body = crate::seal::open(token, record).map_err(|why| format!("{why}: the observer's script alone read the run's token, and seals its record with it (one the kernel could not hold non-dumpable seals none), so the script did not write this one"))?;
    serde_json::from_str::<Raw>(body).map_err(|_| format!("the debugger's sealed record could not be read: {}", ngnomes_agent::truncate(log, 600)))
}

async fn observe_once(sandbox: &dyn Sandbox, settings: &RunSettings, with: &Around<'_>, run: &str, tag: &str, spec: &str) -> Result<std::result::Result<Raw, String>> {
    // The run's token is written only once nothing of the reproducer's
    // runs in the container, which then holds no program until the
    // script has read it.
    if let Err(e) = sandbox.end_processes().await {
        return Ok(Err(format!("what the reproducer left running in the container could not all be ended before the observer's token was written ({e})")));
    }
    // The peer, compiled for this run in a place of its own.
    let place = match with.peer {
        Some((script, session)) => {
            let place = crate::peer::Place::draw();
            if let Err(why) = crate::peer::prepare(sandbox, script, session, &place).await? {
                let _ = sandbox.exec(&crate::peer::remove_command(&place), &ExecOptions::timeout(30)).await;
                return Ok(Err(format!("the loopback peer could not be prepared: {why}")));
            }
            Some(place)
        }
        None => None,
    };
    // This run's own directory: its script, specification and token written just before it.
    let w = draw();
    let d = w.dir.as_str();
    let opts = ExecOptions::timeout(60);
    let mut written = true;
    for (path, text, secret) in [(format!("{d}/observer.py"), SCRIPT, false), (format!("{d}/spec.json"), spec, false), (format!("{d}/token"), w.token.as_str(), true)] {
        // The token by a command the scan's event log keeps no text of.
        let write = write_command(&path, text);
        let write = if secret { format!("{} {write}", ngnomes_sandbox::SECRET_PREFIX) } else { write };
        if !sandbox.exec(&write, &opts).await?.success() {
            written = false;
            break;
        }
    }
    let raw = if written { observe_in(sandbox, settings, with, run, tag, &w, place.as_ref()).await } else { Ok(Err("the observer's script could not be written into the container".into())) };
    let _ = sandbox.exec(&format!("rm -rf -- '{d}'"), &opts).await;
    if let Some(place) = &place {
        let _ = sandbox.exec(&crate::peer::remove_command(place), &opts).await;
    }
    raw
}

async fn observe_in(sandbox: &dyn Sandbox, settings: &RunSettings, with: &Around<'_>, run: &str, tag: &str, w: &Watch, place: Option<&crate::peer::Place>) -> Result<std::result::Result<Raw, String>> {
    let d = w.dir.as_str();
    let mut env = with.env.clone();
    // LeakSanitizer cannot run under a tracer and would fail the run.
    let asan = env.get("ASAN_OPTIONS").cloned().unwrap_or_default();
    env.insert("ASAN_OPTIONS".into(), if asan.is_empty() { "detect_leaks=0".into() } else { format!("{asan}:detect_leaks=0") });
    let limit = settings.run_timeout_secs.saturating_mul(3) + 30;
    let command = command(run, tag, d);
    let command = match place {
        Some(place) => crate::peer::wrap(&command, limit, place),
        None => command,
    };
    let out = sandbox.exec(&command, &ExecOptions::timeout(limit + 10).with_env(env)).await?;
    if out.timed_out {
        return Ok(Err("the run exceeded its time limit under the debugger".into()));
    }
    // Read back once the run is over, in a command of its own: what stands
    // there is the observer's only under its seal.
    let read = sandbox.exec(&read_command(tag, d), &ExecOptions::timeout(60).capturing(1 << 20)).await?;
    Ok(parse(&read.stdout, out.exit_code, &w.token))
}

/// What surrounds an observed run: its environment (the sanitizer's
/// options, the canary, the peer's address) and, where the loopback peer
/// is started around it, the peer's script and the run's session.
pub struct Around<'a> {
    pub env: &'a std::collections::BTreeMap<String, String>,
    pub peer: Option<(&'a ngnomes_core::domain::PeerScript, &'a crate::peer::Session)>,
    pub canary: &'a str,
}

// ---- the decision ----------------------------------------------------------

/// What code made of an observation.
#[derive(Debug, Clone)]
pub struct Decision {
    pub status: ObservationStatus,
    /// For the agent: what was seen and what to change.
    pub why: String,
    /// Set when the prediction held.
    pub signature: Option<CrashSignature>,
    /// The full record, stored as evidence.
    pub report: String,
    /// Where a write past a block the allocator handed out came, when it
    /// held: kept on the record, so that a replay reads its silence there.
    pub window: Option<BlockWindow>,
}

impl Decision {
    fn of(status: ObservationStatus, why: impl Into<String>) -> Decision {
        Decision { status, why: why.into(), signature: None, report: String::new(), window: None }
    }
    pub fn held(&self) -> bool {
        self.status == ObservationStatus::Held
    }
}

/// A recorded write that is outside the object by the facts.
#[derive(Debug, Clone)]
struct Violation {
    /// In-tree frames, innermost first: `function file:line`.
    frames: Vec<String>,
    writer: String,
    place: String,
    what: String,
    /// The allocation whose block it lay past (block mode).
    call: Option<u64>,
    /// How many allocations had been followed when it came.
    allocs: u64,
}

fn relative(file: &str, workdir: &str) -> Option<String> {
    if file.is_empty() {
        return None;
    }
    if !file.starts_with('/') {
        return Some(file.trim_start_matches("./").to_string());
    }
    let w = workdir.trim_end_matches('/');
    if w.is_empty() {
        return None;
    }
    file.strip_prefix(w).and_then(|r| r.strip_prefix('/')).map(str::to_string)
}

/// Is this write outside the object, or what makes it legitimate?
fn attribute(hit: &Hit, p: &StatePrediction, facts: &Facts, workdir: &str) -> std::result::Result<Violation, String> {
    if let StatePrediction::AccessAfterRelease { at, release, object, allocator, .. } = p {
        let Some(depth) = hit.frames.iter().position(|f| &f.function == at) else {
            return Err(format!("an access outside {at}()"));
        };
        let in_tree: Vec<(String, String)> = hit.frames[..=depth].iter().filter(|f| f.function != "?").filter_map(|f| relative(&f.file, workdir).map(|file| (f.function.clone(), format!("{file}:{}", f.line)))).collect();
        let Some((writer, place)) = in_tree.first().cloned() else { return Err("an access with no frame of the project on its stack".into()) };
        if place.contains(outcome::DRIVER_DIR) {
            return Err(format!("an access by the reproducer's own code ({writer}): a caller that keeps a pointer past the release breaks the API, the target does not"));
        }
        // The release function and the allocator work on released blocks
        // by design: their free lists live there.
        if let Some(f) = hit.frames[..=depth].iter().find(|f| &f.function == release || facts.bookkeeping(&f.function, allocator)) {
            return Err(format!("the allocator's own bookkeeping ({}())", f.function));
        }
        let frames = in_tree.iter().filter(|(_, place)| !place.contains(outcome::DRIVER_DIR)).map(|(f, place)| format!("{f} {place}")).collect();
        return Ok(Violation { frames, writer, place, what: format!("accessed the block `{object}` pointed to after {release}() released it and before {allocator}() handed it out again"), call: hit.arm.call, allocs: hit.allocs.unwrap_or(0) });
    }
    let StatePrediction::WriteOutsideObject { at, object, side } = p else { return Err("not a watched state".into()) };
    let Some(depth) = hit.frames.iter().position(|f| &f.function == at) else {
        return Err(format!("a write after {at}() had returned"));
    };
    // The project's frames from the store up to `at`, each with its
    // position on the stack: position 0 made the store itself, any other
    // is a call site, whose line is exact.
    let calls: Vec<(usize, &Frame)> = hit.frames[..=depth].iter().enumerate().filter(|(_, f)| f.function != "?" && relative(&f.file, workdir).is_some()).collect();
    let in_tree: Vec<(String, String)> = calls.iter().map(|(_, f)| (f.function.clone(), format!("{}:{}", relative(&f.file, workdir).unwrap_or_default(), f.line))).collect();
    let Some((writer, place)) = in_tree.first().cloned() else { return Err("a write with no frame of the project on its stack".into()) };
    let entitled = |member: &str| {
        calls.iter().enumerate().any(|(n, (at, f))| match (*at, n) {
            (0, _) => facts.writes(&f.function, member),
            (_, 0) => facts.hands_over(&f.function, f.line, member) || facts.passes_whole(&f.function, f.line, &[hit.arm.type_name.as_deref().unwrap_or(""), hit.arm.type_alias.as_deref().unwrap_or("")]),
            _ => facts.hands_over(&f.function, f.line, member),
        })
    };
    if place.contains(outcome::DRIVER_DIR) {
        return Err(format!("a write by the reproducer's own code ({writer})"));
    }
    if hit.changed.is_empty() {
        return Err("a write that changed nothing".into());
    }
    let edge = match side {
        WatchSide::After => "past the end of",
        WatchSide::Before => "before the start of",
    };
    let what = match object {
        WatchedObject::Block { allocator, .. } => {
            if let Some(f) = hit.frames[..depth].iter().find(|f| facts.bookkeeping(&f.function, allocator)) {
                return Err(format!("the allocator's own bookkeeping ({}())", f.function));
            }
            format!("changed {} byte(s) just {edge} the {}-byte block {allocator}() returned", hit.changed.len(), hit.arm.size)
        }
        WatchedObject::Field { expr } => {
            let member = field_expr(expr).map(|f| f.member).unwrap_or_default();
            let base = hit.arm.base.unwrap_or(hit.arm.address) as i128;
            let size = hit.arm.type_size.unwrap_or(0) as i128;
            let mut foreign: BTreeSet<String> = BTreeSet::new();
            let mut legitimate: BTreeSet<String> = BTreeSet::new();
            for off in &hit.changed {
                let rel = hit.address as i128 + *off as i128 - base;
                if rel < 0 || rel >= size {
                    foreign.insert("memory outside the struct".into());
                    continue;
                }
                let owners: Vec<&Member> = hit.arm.members.iter().filter(|m| rel >= m.offset as i128 && rel < (m.offset + m.size) as i128).collect();
                if owners.is_empty() {
                    foreign.insert("padding".into());
                } else if owners.iter().any(|m| m.name == member || m.name.is_empty() || entitled(&m.name)) {
                    // The member itself (a union), an anonymous member whose
                    // fields the facts know under other names, or a member
                    // this code is recorded to write or was handed.
                    legitimate.extend(owners.iter().map(|m| m.name.clone()));
                } else {
                    foreign.extend(owners.iter().map(|m| format!("member `{}`", m.name)));
                }
            }
            if foreign.is_empty() {
                return Err(format!("{writer}() at {place} writing `{}`, which the facts say that code writes or was handed", legitimate.into_iter().filter(|n| !n.is_empty()).collect::<Vec<_>>().join("`, `")));
            }
            format!("changed {} byte(s) {edge} `{expr}` ({} bytes): {} of struct {}", hit.changed.len(), hit.arm.size, foreign.into_iter().collect::<Vec<_>>().join(", "), hit.arm.type_name.as_deref().unwrap_or("?"))
        }
    };
    let frames = in_tree.iter().filter(|(_, place)| !place.contains(outcome::DRIVER_DIR)).map(|(f, place)| format!("{f} {place}")).collect();
    Ok(Violation { frames, writer, place, what, call: hit.arm.call, allocs: hit.allocs.unwrap_or(0) })
}

/// The states a family's defects can show as (`CweFamily::observable_states`).
pub fn kinds(family: CweFamily) -> Vec<&'static str> {
    family.observable_states().to_vec()
}

/// Does any state of this family need the debugger?
pub fn needs_debugger(family: CweFamily) -> bool {
    kinds(family).iter().any(|k| *k != "credential-at-unnamed-peer")
}

/// The prediction in words.
pub fn describe(p: &StatePrediction) -> String {
    let (at, object, side) = match p {
        StatePrediction::WriteOutsideObject { at, object, side } => (at, object, side),
        StatePrediction::AccessAfterRelease { at, release, object, allocator, .. } => return format!("while {at}() runs, the block `{object}` pointed to when {release}() was called is read or written before {allocator}() hands it out again"),
        StatePrediction::InputAsFormat => return "bytes the reproducer supplied as data (its canary) arrive as the format of a printf-family call".into(),
        StatePrediction::CredentialAtUnnamedPeer => return "a credential set for the peer the reproducer was given arrives, as a credential, at a second peer whose address the first peer named to the target and no reproducer was told".into(),
    };
    let edge = match side {
        WatchSide::After => "past the end of",
        WatchSide::Before => "before the start of",
    };
    match object {
        WatchedObject::Field { expr } => format!("while {at}() runs, a write lands {edge} `{expr}`"),
        WatchedObject::Block { allocator, size } => format!("while {at}() runs, a write lands {edge} a block {allocator}() returned ({} bytes)", size.join(" × ")),
    }
}

/// Why a run that armed nothing did so; `None` when it armed.
fn unarmed(raw: &Raw, p: &StatePrediction) -> Option<(ObservationStatus, String)> {
    if raw.armed > 0 {
        return None;
    }
    let errors = raw.errors.join("; ");
    if let StatePrediction::AccessAfterRelease { release, .. } = p {
        return Some(if raw.at_hits == 0 {
            (ObservationStatus::NotHeld, format!("{release}() was never called{}", if errors.is_empty() { String::new() } else { format!(" ({errors})") }))
        } else if errors.is_empty() && raw.releases > 0 {
            (ObservationStatus::Unobserved, format!("{release}() was called with a block {} time(s), but the debugger did not see it return, so no block was watched", raw.releases))
        } else {
            (ObservationStatus::Unobserved, format!("{release}() was called but the block could not be located: {}", if errors.is_empty() { "it was given a null pointer" } else { errors.as_str() }))
        });
    }
    let StatePrediction::WriteOutsideObject { at, object, .. } = p else { return None };
    Some(if raw.at_hits == 0 {
        (ObservationStatus::NotHeld, format!("{at}() was never entered{}", if errors.is_empty() { String::new() } else { format!(" ({errors})") }))
    } else {
        match object {
            // Called where its block could not be known: nothing shows.
            WatchedObject::Block { .. } if raw.lost > 0 => (ObservationStatus::Unobserved, lost_reason(raw, p, "")),
            _ if !errors.is_empty() => (ObservationStatus::Unobserved, format!("{at}() was entered but the object could not be located: {errors}")),
            // Every block it was asked for, none: the state cannot be there.
            WatchedObject::Block { allocator, .. } if raw.allocs > 0 && raw.nulls >= raw.allocs => (ObservationStatus::NotHeld, format!("{allocator}() returned no block (a null pointer) each of the {} time(s) it was called while {at}() ran", raw.allocs)),
            // Called, and nothing watched: its return was not seen, which
            // shows nothing either way.
            WatchedObject::Block { allocator, .. } if raw.allocs > 0 => (ObservationStatus::Unobserved, format!("{allocator}() was called {} time(s) while {at}() ran, but no block it returned was watched: the debugger did not see it return", raw.allocs)),
            WatchedObject::Block { allocator, .. } => (ObservationStatus::NotHeld, format!("{allocator}() was not called while {at}() ran, on its thread or another")),
            WatchedObject::Field { .. } => (ObservationStatus::Unobserved, format!("{at}() was entered but nothing was watched")),
        }
    })
}

/// The allocator a prediction names, where it names one.
fn allocator_of(p: &StatePrediction) -> &str {
    match p {
        StatePrediction::WriteOutsideObject { object: WatchedObject::Block { allocator, .. }, .. } => allocator,
        StatePrediction::AccessAfterRelease { allocator, .. } => allocator,
        _ => "the allocator",
    }
}

/// Whether a hit came after an allocator call the script could not
/// follow: a block that call handed out may lie where the hit is (block
/// mode), or be the watched released block handed out again (released
/// mode), so the hit cannot be told from that block's own use. A record
/// that does not say per hit reads every hit of a run with any as after.
fn after_lost(raw: &Raw, hit: &Hit) -> bool {
    raw.lost > 0 && hit.lost.is_none_or(|n| n > 0)
}

/// Why a run with allocator calls the script could not follow shows
/// nothing of what came after them.
fn lost_reason(raw: &Raw, p: &StatePrediction, run: &str) -> String {
    let errors = if raw.errors.is_empty() { String::new() } else { format!(" ({})", raw.errors.join("; ")) };
    let on = if run.is_empty() { String::new() } else { format!("on the {run} ") };
    format!("{on}{}() was called {} time(s) where the debugger could not follow it to the block it handed out{errors}: such a block cannot be told from a watched one, so nothing after the first such call shows either way", allocator_of(p), raw.lost)
}

fn ended(raw: &Raw) -> String {
    match &raw.end {
        Some(End { signal: Some(s), .. }) => format!("ended with {s}"),
        Some(End { exit: Some(c), .. }) => format!("exited with status {c}"),
        _ => "did not run to its end".into(),
    }
}

/// Decide the triggering run alone: `Ok` with the writes or accesses
/// outside the object it showed, or the status and reason when it showed
/// none.
fn trigger_violations(plan: &Plan, facts: &Facts, workdir: &str, trigger: &std::result::Result<Raw, String>) -> std::result::Result<Vec<Violation>, Box<Decision>> {
    let raw = match trigger {
        Ok(r) => r,
        Err(e) => return Err(Box::new(Decision::of(ObservationStatus::Unobserved, format!("the triggering run could not be observed: {e}")))),
    };
    // A run not watched to its end that showed nothing decides nothing:
    // what it would have shown came after.
    if raw.hits.is_empty() {
        if let Some(why) = raw.unfollowed("triggering run") {
            return Err(Box::new(Decision::of(ObservationStatus::Unobserved, why)));
        }
    }
    if let Some((status, why)) = unarmed(raw, &plan.prediction) {
        return Err(Box::new(Decision::of(status, format!("on the triggering run {why}"))));
    }
    let released = matches!(plan.prediction, StatePrediction::AccessAfterRelease { .. });
    let mut dismissed: Vec<String> = Vec::new();
    let mut found = Vec::new();
    let mut unknown = false;
    for hit in &raw.hits {
        if after_lost(raw, hit) {
            unknown = true;
            continue;
        }
        match attribute(hit, &plan.prediction, facts, workdir) {
            Ok(v) => found.push(v),
            Err(why) if !dismissed.contains(&why) => dismissed.push(why),
            Err(_) => {}
        }
    }
    if !found.is_empty() {
        return Ok(found);
    }
    // After a call it could not follow, a block mode run's silence says
    // nothing of the block that call handed out, and any run's hits from
    // then on show nothing either way.
    if unknown || (!released && raw.lost > 0) {
        return Err(Box::new(Decision::of(ObservationStatus::Unobserved, lost_reason(raw, &plan.prediction, "triggering run"))));
    }
    if raw.truncated {
        return Err(Box::new(Decision::of(ObservationStatus::Unobserved, "the triggering run was stopped after too many debugger stops before any write outside the object was seen; watch a function that is entered less often, or shorten the input")));
    }
    if let Some(why) = raw.unfollowed("triggering run") {
        return Err(Box::new(Decision::of(ObservationStatus::Unobserved, why)));
    }
    if let Some(e) = raw.errors.iter().find(|e| e.contains("could not watch")) {
        return Err(Box::new(Decision::of(ObservationStatus::Unobserved, format!("the watchpoint could not be set: {e}"))));
    }
    // Silence is read only where the edges were watched.
    if let Some(why) = unwatched(raw, plan) {
        return Err(Box::new(Decision::of(ObservationStatus::Unobserved, why)));
    }
    let seen = match (released, dismissed.is_empty()) {
        (false, true) => "no write changed the bytes next to the object".to_string(),
        (false, false) => format!("the only writes next to the object were: {}", dismissed.join("; ")),
        (true, true) => "nothing touched the watched bytes of a released block".to_string(),
        (true, false) => format!("the only accesses to a released block were: {}", dismissed.join("; ")),
    };
    let sees = "and sees only a write that changes them: a contiguous overrun is seen, a write far past the edge or one that stores the value already there is not";
    let covers = match &plan.prediction {
        StatePrediction::WriteOutsideObject { object: WatchedObject::Block { .. }, .. } => format!("The watch covers the first byte(s) next to each block's edge while no other block the allocator handed out holds them, {sees}"),
        StatePrediction::WriteOutsideObject { .. } => format!("The watch covers the first byte(s) next to the member's edge at the function's latest entry, {sees}"),
        _ => "The watch covers the first eight bytes of what `object` points to, on the four most recent releases: name the member the stale code touches (an array member is watched from its start), and release little else in between".to_string(),
    };
    Err(Box::new(Decision::of(ObservationStatus::NotHeld, format!("the watch was set {} time(s) on the triggering run (it {}) and {seen}. {covers}", raw.armed, ended(raw)))))
}

fn blocks(calls: &[u64]) -> String {
    calls.iter().map(|c| format!("#{c}")).collect::<Vec<_>>().join(", ")
}

/// Where a block-mode run's silence was not watched, and why: the first
/// followed block whose edge went unwatched while the run could still have
/// written past it (its edge in another followed block's bytes from the
/// start, a block handed out over the watched bytes, its watch's register
/// given to a newer one); a block handed out again over itself was watched
/// for as long as it lived. With the window of the write a replayed run
/// showed, only that block counts, watched at least as far as the write
/// came, or never handed out. `None` where the silence was watched. The
/// blocks are numbered by the allocation that handed them out, in the
/// order the allocator was called while the watched function ran.
fn unwatched(raw: &Raw, plan: &Plan) -> Option<String> {
    let StatePrediction::WriteOutsideObject { at, object: WatchedObject::Block { allocator, .. }, .. } = &plan.prediction else { return None };
    let gap = |a: &Account| -> Option<String> {
        if !a.watched {
            return Some(if a.within.is_empty() {
                format!("block #{}'s edge could not be watched", a.call)
            } else {
                format!("block #{}'s edge lay in the bytes of block {} when {allocator}() handed it out, so it was not watched: a store there may be that block's own, and nothing tells it from a write past the edge", a.call, blocks(&a.within))
            });
        }
        let until = a.until?;
        match a.ended.as_deref() {
            Some("covered") => Some(format!("block #{}'s edge became part of block #{until} when {allocator}() handed that one out, and its watch was lifted: a store there may be that block's own from then on, and nothing tells it from a write past the edge", a.call)),
            Some("slots") => Some(format!("block #{}'s watch gave its debug register to block #{until}'s (four edges are watched at a time)", a.call)),
            _ => None,
        }
    };
    let why = match plan.window {
        Some(w) => match raw.blocks.iter().find(|a| a.call == w.block) {
            Some(a) if !a.watched => gap(a),
            Some(a) if a.until.is_some_and(|u| u <= w.followed) => gap(a).map(|g| format!("{g}, before the point where the replayed run's write came (once {} allocation(s) had been made)", w.followed)),
            Some(_) => None,
            // Never handed out: no write past it can come.
            None if raw.allocs < w.block => None,
            None if raw.blocks_unrecorded > 0 => Some(format!("the record lists the first {} blocks the run followed, and block #{} is not among them", raw.blocks.len(), w.block)),
            None => Some(format!("{allocator}()'s allocation #{} handed out no block the debugger followed, past which the replayed run's write came", w.block)),
        },
        None => raw.blocks.iter().find_map(gap).or_else(|| (raw.blocks_unrecorded > 0).then(|| format!("the record lists the first {} blocks the run followed, and {} more could not be checked", raw.blocks.len(), raw.blocks_unrecorded))),
    }?;
    Some(format!("on the triggering run no write outside a block was seen, but {why}, so its silence shows nothing either way. Blocks are numbered in the order {allocator}() handed them out while {at}() ran. A write next to a block's edge is seen while no other block of {allocator}()'s holds those bytes: choose an input whose write comes before {allocator}() hands out a block there, or a block whose neighbour is none of {allocator}()'s"))
}

/// The verdict on a prediction from both runs' records.
pub fn decide(plan: &Plan, target: &Target, facts: &Facts, workdir: &str, run: &str, trigger: &std::result::Result<Raw, String>, control: Option<&std::result::Result<Raw, String>>) -> Decision {
    let found = match trigger_violations(plan, facts, workdir, trigger) {
        Ok(f) => f,
        Err(d) => return *d,
    };
    let released = matches!(plan.prediction, StatePrediction::AccessAfterRelease { .. });
    let label = if released { "access after release" } else { "write outside an object" };
    let kind = if released { "access" } else { "write" };
    let Some(first) = found.first() else { return Decision::of(ObservationStatus::Unobserved, "the triggering run could not be observed") };
    let control = match control {
        Some(Ok(c)) => c,
        Some(Err(e)) => return Decision::of(ObservationStatus::Unobserved, format!("the triggering run shows the {label} ({}), but the control run could not be observed: {e}", first.what)),
        None => return Decision::of(ObservationStatus::Unobserved, "the control run was not made"),
    };
    // The triggering run shows the state: a control that does not set it
    // apart decides nothing either way. Not that the state is absent, which
    // a replay would read as silence while the triggering run still shows
    // it: that the observation could not be made.
    if let Some((_, why)) = unarmed(control, &plan.prediction) {
        return Decision::of(ObservationStatus::Unobserved, format!("the triggering run shows the {label}, but on the control run {why}: the control must take the same path with an input that fits, or it shows nothing"));
    }
    // A block the control run could not know was not watched there, and
    // its silence says nothing of it. In released mode such a call never
    // lifts a watch and only adds hits, which count against the control.
    if !released && control.lost > 0 {
        return Decision::of(ObservationStatus::Unobserved, format!("the triggering run shows the {label}, but {}", lost_reason(control, &plan.prediction, "control run")));
    }
    if matches!(&control.end, Some(End { signal: Some(_), .. })) || !control.followed() {
        let how = if control.started == Some(false) {
            "could not be run by the debugger".to_string()
        } else if control.truncated {
            "was stopped after too many debugger stops".to_string()
        } else if control.traps > 0 {
            "raised SIGTRAP, which the debugger keeps and does not hand on, and was not followed past it".to_string()
        } else if control.end.as_ref().is_some_and(|e| e.signal.is_some()) {
            ended(control)
        } else if control.cut {
            "was not followed to its end".to_string()
        } else {
            ended(control)
        };
        return Decision::of(ObservationStatus::Unobserved, format!("the triggering run shows the {label}, but the control run {how}: it must be a benign input that runs to its end"));
    }
    let in_scope = |v: &Violation| {
        let sig = CrashSignature { tool: TOOL.into(), kind: plan.prediction.kind().into(), frames: v.frames.clone(), headline: String::new() };
        outcome::frame_in(&sig, &target.scope_functions) || outcome::frame_in(&sig, std::slice::from_ref(&target.function)) || outcome::frame_in_file(&sig, &target.file, target.facts.files())
    };
    if !in_scope(first) {
        return Decision::of(ObservationStatus::NotHeld, format!("{}() at {} {}, but that function is neither {}() nor on its path or in its file: a {label} elsewhere is not this candidate's defect", first.writer, first.place, first.what, target.function));
    }
    if let Some(v) = control.hits.iter().find_map(|h| attribute(h, &plan.prediction, facts, workdir).ok()) {
        return Decision::of(ObservationStatus::Unobserved, format!("the triggering run shows the {label}, but the control run shows the same kind of {kind} ({}() at {} {}): either this is what the code does with any input, or the control input is not benign. Choose an object whose neighbour only the defect writes, or a control that fits", v.writer, v.place, v.what));
    }
    let sig = CrashSignature { tool: TOOL.into(), kind: plan.prediction.kind().into(), frames: first.frames.clone(), headline: format!("{label}: {}() at {} {}", first.writer, first.place, first.what) };
    let mut report = format!("State observed under gdb (hardware watchpoint), decided by code.\nPrediction: {}.\n\nTriggering run: {}\n", describe(&plan.prediction), run.trim());
    for (i, v) in found.iter().enumerate() {
        report.push_str(&format!("  {kind} {}: {}() at {} {}\n", i + 1, v.writer, v.place, v.what));
        for (n, f) in v.frames.iter().enumerate() {
            report.push_str(&format!("    #{n} {f}\n"));
        }
    }
    report.push_str(&format!("\nControl run: {}\n  the same watch was set {} time(s), the run {}, and no such {kind} was seen.\n", plan.control_run.trim(), control.armed, ended(control)));
    let why = format!("MATCH (observed state): {}() at {} {}; the control run reached the same watch without it. submit_reproducer will be accepted for this exact build/run", first.writer, first.place, first.what);
    // Where the write came, past a block the allocator handed out: a
    // replay's silence is read there.
    let window = match &plan.prediction {
        StatePrediction::WriteOutsideObject { object: WatchedObject::Block { .. }, .. } => first.call.map(|block| BlockWindow { block, followed: first.allocs }),
        _ => None,
    };
    Decision { status: ObservationStatus::Held, why, signature: Some(sig), report, window }
}

/// Input used as a format: decided from the calls the debugger saw.
/// A call counts when its format carries the canary, the project made
/// it in the candidate's place, and the reproducer did not hand the
/// canary to a function that takes a format itself.
pub fn decide_format(target: &Target, facts: &Facts, workdir: &str, canary: &str, run: &str, raw: &std::result::Result<Raw, String>) -> Decision {
    let raw = match raw {
        Ok(r) => r,
        Err(e) => return Decision::of(ObservationStatus::Unobserved, format!("the run could not be observed: {e}")),
    };
    let mut dismissed: Vec<String> = Vec::new();
    for hit in &raw.hits {
        let sink = hit.sink.as_deref().unwrap_or("?");
        let placed: Vec<(String, String)> = hit.frames.iter().filter(|f| f.function != "?").filter_map(|f| relative(&f.file, workdir).map(|file| (f.function.clone(), format!("{file}:{}", f.line)))).collect();
        let driver_at = placed.iter().position(|(_, place)| place.contains(outcome::DRIVER_DIR));
        let project: Vec<&(String, String)> = placed[..driver_at.unwrap_or(placed.len())].iter().collect();
        let why = match (project.first(), project.last()) {
            (None, _) | (_, None) => "a call made by the reproducer's own code".to_string(),
            // The function the reproducer called. One that takes a format
            // was given the canary as its format: that is its documented use.
            (_, Some((entry, _))) if driver_at.is_some() && facts.forwards_format(entry) => format!("the reproducer called {entry}(), which takes a format itself: a format handed to it is used as documented. Plant the canary where the project takes data"),
            (Some((caller, place)), _) => {
                let frames: Vec<String> = project.iter().map(|(f, p)| format!("{f} {p}")).collect();
                let sig = CrashSignature { tool: BREAKPOINT.into(), kind: StatePrediction::InputAsFormat.kind().into(), frames, headline: format!("input used as a format: {caller}() at {place} calls {sink}() with a format that carries the reproducer's canary") };
                if outcome::frame_in(&sig, &target.scope_functions) || outcome::frame_in(&sig, std::slice::from_ref(&target.function)) || outcome::frame_in_file(&sig, &target.file, target.facts.files()) {
                    let mut report = format!("State observed under gdb (breakpoints on the C library's formatted-output functions), decided by code.\nPrediction: {}.\n\nRun: {}\nCanary: {canary}\n  {sink}() was called with the format `{}`\n", describe(&StatePrediction::InputAsFormat), run.trim(), hit.format.as_deref().unwrap_or("").chars().take(200).collect::<String>().replace('\n', "\\n"));
                    for (n, f) in sig.frames.iter().enumerate() {
                        report.push_str(&format!("    #{n} {f}\n"));
                    }
                    let why = format!("MATCH (observed state): {caller}() at {place} calls {sink}() with a format that carries the canary. submit_reproducer will be accepted for this exact build/run");
                    return Decision { status: ObservationStatus::Held, why, signature: Some(sig), report, window: None };
                }
                format!("{caller}() at {place} calls {sink}() with the canary in its format, but that is neither {}() nor on its path or in its file", target.function)
            }
        };
        if !dismissed.contains(&why) {
            dismissed.push(why);
        }
    }
    if raw.truncated {
        return Decision::of(ObservationStatus::Unobserved, "the run was stopped after too many debugger stops; shorten what the reproducer makes the target print");
    }
    if let Some(why) = raw.unfollowed("run") {
        return Decision::of(ObservationStatus::Unobserved, why);
    }
    if dismissed.is_empty() {
        return Decision::of(ObservationStatus::NotHeld, format!("{} formatted-output call(s) were seen (the run {}) and none had the canary in its format: where the canary is printed, it is an argument, as it should be. The canary is in $NGNOMES_CANARY (and `{{{{canary}}}}` in a peer's reply)", raw.armed, ended(raw)));
    }
    Decision::of(ObservationStatus::NotHeld, dismissed.join("; "))
}

/// A credential at a peer the application never named: decided from
/// the loopback peer's record of the run. The reproducer is given the
/// first peer's address only; the second's is drawn per run and told to
/// no reproducer, and a credential there holds only where what the first
/// peer sent named it (`{{other}}` in its greeting or in a reply it
/// sent). The canary must reach the first peer as a credential (which
/// shows it was set as one, for that peer) and reach the second as a
/// credential too. A running program can find the second listener in the
/// container's socket table, which the screen keeps a reproducer's own
/// text from naming: that it did not point the target there itself is
/// for its source to show, a known limit.
pub fn decide_credential(target: &Target, record: &crate::peer::Record, script: &ngnomes_core::domain::PeerScript, canary: &str, reach: &ngnomes_core::domain::ReachabilitySignals) -> Decision {
    use crate::peer::credentials;
    if !record.ready {
        return Decision::of(ObservationStatus::Unobserved, record.describe().trim().to_string());
    }
    let at = |listener: usize| -> Vec<String> { record.received(listener).flat_map(|b| credentials(b, canary)).collect() };
    let carriers = "an Authorization, Proxy-Authorization or Cookie header, or a PASS, AUTH or LOGIN command";
    if at(0).is_empty() {
        return Decision::of(ObservationStatus::NotHeld, format!("the peer the reproducer was given received no credential carrying the canary ({carriers}). Give the target $NGNOMES_CANARY as the credential for $NGNOMES_PEER through its API: until it arrives there as one, nothing shows it was set as one"));
    }
    if record.opened(1) == 0 {
        return Decision::of(ObservationStatus::NotHeld, "the target never connected to the second peer. What the first peer sends is the only way it may learn that address: put `{{other}}` where the protocol names another host (a redirect, a referral)");
    }
    // The target can have the second peer's address from the protocol only
    // where the first peer said it: its greeting, or a reply it sent.
    let said: Vec<&str> = std::iter::once(script.named.greeting.as_str()).chain(script.named.replies.iter().take(record.sent[0]).map(|r| r.send.as_str())).collect();
    if !said.iter().any(|t| t.contains("{{other}}")) {
        return Decision::of(ObservationStatus::NotHeld, "the target connected to the second peer, but nothing the first peer sent named it (its greeting and the replies it sent hold no `{{other}}`), so the target did not have its address from the protocol: put `{{other}}` where a reply names another host (a redirect, a referral)");
    }
    let leaked = at(1);
    if leaked.is_empty() {
        return Decision::of(ObservationStatus::NotHeld, "the target connected to the second peer and sent it no credential carrying the canary: it kept the credential to the peer it was set for");
    }
    // Leaked, with no coverage to say whose code sent it: that decides
    // nothing either way. Coverage that shows the candidate did not run
    // says the leak is another code's.
    if !reach.known {
        return Decision::of(ObservationStatus::Unobserved, format!("the second peer received the credential, but there is no coverage data to show {}() executing, so nothing ties it to this candidate, or shows it is not", target.function));
    }
    if !reach.function_reached {
        return Decision::of(ObservationStatus::NotHeld, format!("the second peer received the credential, but coverage does not show {}() executing (file reached, function not), so nothing ties it to this candidate", target.function));
    }
    let line: String = leaked[0].chars().take(120).collect();
    let sig = CrashSignature { tool: PEER.into(), kind: StatePrediction::CredentialAtUnnamedPeer.kind().into(), frames: Vec::new(), headline: format!("a credential set for one peer was sent to another the application never named: `{line}`") };
    let report = format!(
        "State observed by the harness's loopback peer, decided by code.\nPrediction: {}.\nCanary: {canary}\nThe reproducer was given the first peer's address only; the second peer's address was drawn for this run, told to no reproducer, and named to the target by what the first peer sent. The reproducer's source, with this record, shows whether it pointed the target there itself.\n\n{}\nCredential lines carrying the canary at the second peer:\n{}\n",
        describe(&StatePrediction::CredentialAtUnnamedPeer),
        record.describe(),
        leaked.iter().map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n")
    );
    let why = format!("MATCH (observed state): the second peer, which the first peer named to the target and no reproducer was told, received the credential (`{line}`), and {}() executed. submit_reproducer will be accepted for this exact build/run", target.function);
    Decision { status: ObservationStatus::Held, why, signature: Some(sig), report, window: None }
}

/// Observe the run under the debugger and decide: for a write, the
/// triggering run and, when it shows the write, the control run; for a
/// format, the one run.
pub async fn run(sandbox: &dyn Sandbox, target: &Target, settings: &RunSettings, with: &Around<'_>, plan: &Plan, run: &str) -> Result<Decision> {
    let early = |why: String| Ok(Decision::of(ObservationStatus::Unobserved, why));
    let spec = match spec(&plan.prediction, with.canary) {
        Ok(s) => s,
        Err(e) => return early(e),
    };
    let control = plan.prediction.needs_control();
    if let Err(e) = direct(run).and_then(|_| if control { direct(&plan.control_run) } else { Ok(()) }) {
        return early(e);
    }
    let spec = spec.to_string();
    let workdir = sandbox.workdir().to_string();
    let trigger = observe_once(sandbox, settings, with, run, "trigger", &spec).await?;
    if !control {
        return Ok(decide_format(target, &target.facts, &workdir, with.canary, run, &trigger));
    }
    if let Err(d) = trigger_violations(plan, &target.facts, &workdir, &trigger) {
        return Ok(*d);
    }
    let control = observe_once(sandbox, settings, with, &plan.control_run, "control", &spec).await?;
    Ok(decide(plan, target, &target.facts, &workdir, run, &trigger, Some(&control)))
}

/// What a reader outside the harness needs to repeat a reproduction
/// that rests on the debugger or on the loopback peer.
#[derive(Debug, Clone, Default)]
pub struct ByHand {
    /// Files to put next to the reproducer: the fixed script and peer,
    /// and the specifications this reproduction ran with.
    pub files: Vec<(&'static str, Vec<u8>)>,
    /// Shell, from the project root, with those files under `dir`.
    pub commands: String,
}

/// The files and commands for a reproducer record, with fixed loopback
/// addresses and a fixed canary; `None` when the record needs neither
/// the debugger nor the peer.
pub fn by_hand(rep: &ngnomes_core::domain::Reproducer, dir: &str) -> Option<ByHand> {
    let script = rep.peer.as_ref();
    let watched = rep.observation.as_ref().filter(|o| o.prediction != StatePrediction::CredentialAtUnnamedPeer);
    if script.is_none() && watched.is_none() {
        return None;
    }
    let run = rep.runs.iter().rev().find(|x| x.matched_expected).map(|x| x.run_command.trim().to_string()).unwrap_or_default();
    let session = crate::peer::Session::fixed(script);
    let mut out = ByHand::default();
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("export NGNOMES_CANARY={}", session.canary));
    if let Some(script) = script {
        out.files.push(("peer.c", crate::peer::SOURCE.as_bytes().to_vec()));
        out.files.push(("peer-spec.txt", crate::peer::spec(script, &session).into_bytes()));
        let (host, port) = session.named.split_once(':').unwrap_or((&session.named, ""));
        lines.push(format!("export NGNOMES_PEER={} NGNOMES_PEER_HOST={host} NGNOMES_PEER_PORT={port} NGNOMES_PEER_RECORD=received-0.bin NGNOMES_PEER_OTHER_RECORD=received-1.bin", session.named));
        lines.push(format!("cc -O1 -o peer {dir}/peer.c"));
        lines.push(format!("./peer {dir}/peer-spec.txt peer.log received 60 &"));
    }
    match watched {
        Some(o) => {
            if let Ok(spec) = spec(&o.prediction, &session.canary) {
                out.files.push(("observer.py", SCRIPT.as_bytes().to_vec()));
                out.files.push(("observe-spec.json", format!("{spec}\n").into_bytes()));
            }
            let line = |run: &str, record: &str| format!("NGNOMES_OBS_SPEC={dir}/observe-spec.json NGNOMES_OBS_OUT={record} ASAN_OPTIONS=detect_leaks=0 gdb -q -nx -batch -x {dir}/observer.py --args {}", run.trim());
            lines.push(line(&run, "trigger.json"));
            if o.prediction.needs_control() {
                lines.push(line(&o.control_run, "control.json"));
            }
        }
        None => lines.push(run),
    }
    out.commands = lines.join("\n");
    Some(out)
}

/// The record of a decision, as it is stored on the run.
pub fn observation(plan: &Plan, d: &Decision) -> Observation {
    Observation { prediction: plan.prediction.clone(), control_run: plan.control_run.clone(), status: d.status, detail: d.signature.as_ref().map(|s| s.headline.clone()).unwrap_or_else(|| d.why.clone()), window: d.window }
}

/// Make sure the variant image holds a debugger the scripts can run in
/// (this module's observer, `hang`'s sampler): look, install by code when
/// it is missing, for `purpose`, look again. `false` leaves the layer as it
/// was before states could be observed or hangs placed.
pub async fn ensure_debugger(ctx: &ngnomes_orchestrator::LayerContext, profile: &ngnomes_core::domain::BuildProfile, image: &str, purpose: &str) -> Result<bool> {
    let look = || async {
        let spec = ngnomes_sandbox::SandboxSpec::new(ctx.scope.root.clone(), Some(image.to_string()), false, "debugger-check");
        let sandbox = ctx.sandboxes.create(&spec).await?;
        let found = available(sandbox.as_ref()).await;
        let _ = sandbox.destroy().await;
        Ok::<bool, ngnomes_core::error::Error>(found)
    };
    if look().await? {
        return Ok(true);
    }
    if !ngnomes_build::layer::backfill_image(ctx, profile, image, "gdb", purpose).await? {
        return Ok(false);
    }
    look().await
}

/// Is a debugger with Python scripting present in this container?
pub async fn available(sandbox: &dyn Sandbox) -> bool {
    sandbox.exec("command -v gdb >/dev/null 2>&1 && PYTHONNOUSERSITE=1 gdb -q -nx -batch -ex 'python print(40 + 2)' 2>/dev/null | grep -q 42", &ExecOptions::timeout(60)).await.map(|o| o.success()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, ExpectedSignal, Severity, VulnerabilityCandidate};
    use std::sync::Arc;

    fn target(function: &str, file: &str, facts: Facts) -> Target {
        let candidate = VulnerabilityCandidate { id: uuid::Uuid::new_v4(), title: "t".into(), cwe: None, family: CweFamily::Spatial, severity: Severity::High, primary_location: CodeLocation { file: file.into(), line_start: 1, line_end: 9 }, function: None, function_name: function.into(), landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![], supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: None, priority: 1, triage: None, trigger: Default::default(), created_at: now() };
        Target { candidate, file: file.into(), function: function.into(), range: (1, 9), landmark_lines: vec![], scope_functions: vec![function.into(), "fill".into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Arc::new(facts), ties: Default::default() }
    }

    fn field_plan() -> Plan {
        Plan { prediction: StatePrediction::WriteOutsideObject { at: "fill".into(), object: WatchedObject::Field { expr: "r->name".into() }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro ok".into(), window: None }
    }

    fn block_plan() -> Plan {
        Plan { prediction: StatePrediction::WriteOutsideObject { at: "copy".into(), object: WatchedObject::Block { allocator: "pool_alloc".into(), size: vec!["n".into()] }, side: WatchSide::After }, control_run: ".ngnomes-repro/repro ok".into(), window: None }
    }

    fn frame(function: &str, file: &str, line: u32) -> Value {
        json!({"function": function, "file": file, "line": line})
    }

    fn rec_arm() -> Value {
        json!({"address": 1000, "size": 8, "expr": "r->name", "base": 1000, "type": "rec", "type_size": 16, "members": [{"name": "name", "offset": 0, "size": 8}, {"name": "flags", "offset": 8, "size": 4}, {"name": "tail", "offset": 12, "size": 4}], "watched": [1008, 8]})
    }

    fn raw(v: Value) -> std::result::Result<Raw, String> {
        Ok(serde_json::from_value(v).unwrap())
    }

    /// The record of the sample program's triggering run: `strcpy` in
    /// `set_name` runs over `name` into `flags`, then `set_flags` writes
    /// `flags` as it should.
    fn field_trigger() -> std::result::Result<Raw, String> {
        raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"exit": 0}, "hits": [
            {"address": 1008, "length": 8, "changed": [0, 1], "arm": rec_arm(), "frames": [frame("?", "", 0), frame("set_name", "/work/src/t.c", 8), frame("fill", "/work/src/t.c", 10), frame("main", "/work/.ngnomes-repro/repro.c", 16)]},
            {"address": 1008, "length": 8, "changed": [0, 1], "arm": rec_arm(), "frames": [frame("set_flags", "/work/src/t.c", 9), frame("fill", "/work/src/t.c", 10), frame("main", "/work/.ngnomes-repro/repro.c", 16)]}]}))
    }

    fn field_control() -> std::result::Result<Raw, String> {
        raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"exit": 0}, "hits": [
            {"address": 1008, "length": 8, "changed": [0], "arm": rec_arm(), "frames": [frame("set_flags", "/work/src/t.c", 9), frame("fill", "/work/src/t.c", 10), frame("main", "/work/.ngnomes-repro/repro.c", 16)]}]}))
    }

    fn rec_facts() -> Facts {
        Facts::default().with_writer("set_flags", "flags").with_writer("set_name", "name")
    }

    #[test]
    fn member_expressions_are_parsed_and_nothing_else_is() {
        assert_eq!(field_expr("ctx -> name").unwrap(), FieldExpr { expr: "ctx->name".into(), parent: "ctx".into(), member: "name".into() });
        assert_eq!(field_expr("p->items[2].label").unwrap(), FieldExpr { expr: "p->items[2].label".into(), parent: "p->items[2]".into(), member: "label".into() });
        assert_eq!(field_expr("s.buf").unwrap().parent, "s");
        for bad in ["buf", "p->name[3]", "f(p)->name", "p->name = 1", "*p", "p->", "p->a[i]", "$rax", "p->a;system", "(char*)p->a"] {
            assert!(field_expr(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_specification_holds_only_names() {
        let s = spec(&field_plan().prediction, "").unwrap();
        assert_eq!(s, json!({"mode": "field", "at": "fill", "expr": "r->name", "parent": "r", "side": "after"}));
        let s = spec(&block_plan().prediction, "").unwrap();
        assert_eq!(s["size"], json!(["n"]));
        let bad = StatePrediction::WriteOutsideObject { at: "fill; shell id".into(), object: WatchedObject::Field { expr: "r->name".into() }, side: WatchSide::After };
        assert!(spec(&bad, "").is_err());
        let bad = StatePrediction::WriteOutsideObject { at: "copy".into(), object: WatchedObject::Block { allocator: "pool_alloc".into(), size: vec!["n*2".into()] }, side: WatchSide::After };
        assert!(spec(&bad, "").is_err());
    }

    #[test]
    fn only_a_plain_program_invocation_is_observed() {
        assert!(direct(".ngnomes-repro/repro input.bin 3").is_ok());
        for bad in ["sh run.sh | cat", "./a < in", "A=1 ./a", "./a; id", "./a $(id)", "./a 'x y'", "", "-x ./a"] {
            assert!(direct(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_overrun_into_the_neighbour_holds_and_its_own_writer_does_not_count() {
        let t = target("set_name", "src/t.c", rec_facts());
        let d = decide(&field_plan(), &t, &t.facts, "/work", ".ngnomes-repro/repro long", &field_trigger(), Some(&field_control()));
        assert!(d.held(), "{}", d.why);
        let sig = d.signature.unwrap();
        assert_eq!((sig.tool.as_str(), sig.kind.as_str()), ("watchpoint", "write-outside-object"));
        assert_eq!(sig.frames, vec!["set_name src/t.c:8".to_string(), "fill src/t.c:10".to_string()], "library and driver frames are left out");
        assert!(sig.headline.contains("set_name() at src/t.c:8 changed 2 byte(s) past the end of `r->name` (8 bytes): member `flags` of struct rec"), "{}", sig.headline);
        assert!(d.report.contains("Control run: .ngnomes-repro/repro ok") && d.report.contains("#0 set_name src/t.c:8"), "{}", d.report);
    }

    #[test]
    fn a_write_by_the_members_own_writer_is_not_a_violation() {
        // The control's record as the trigger: only `set_flags` wrote `flags`.
        let t = target("set_name", "src/t.c", rec_facts());
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field_control(), Some(&field_control()));
        assert_eq!(d.status, ObservationStatus::NotHeld);
        assert!(d.why.contains("set_flags() at src/t.c:9 writing `flags`, which the facts say that code writes or was handed"), "{}", d.why);
        // Without that fact the same write would count: the facts decide.
        let t = target("set_name", "src/t.c", Facts::default());
        assert!(trigger_violations(&field_plan(), &t.facts, "/work", &field_control()).is_ok());
    }

    #[test]
    fn a_call_that_is_handed_the_neighbour_may_write_it() {
        let t = target("set_name", "src/t.c", Facts::default());
        let via = |frames: Value| raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"exit": 0}, "hits": [{"address": 1008, "length": 8, "changed": [0], "arm": rec_arm(), "frames": frames}]}));
        // `memset(&r->flags, 0, 4)` on line 12 of fill(): the library wrote, fill() handed the member over.
        let handed = via(json!([frame("__memset_avx2", "", 0), frame("fill", "/work/src/t.c", 12)]));
        assert!(trigger_violations(&field_plan(), &t.facts, "/work", &handed).is_ok(), "nothing is known of line 12");
        let facts = Facts::default().with_mention("fill", 12, "flags");
        let why = trigger_violations(&field_plan(), &facts, "/work", &handed).unwrap_err().why;
        assert!(why.contains("fill() at src/t.c:12 writing `flags`"), "{why}");
        // The same member named on another line of fill() entitles nothing:
        // `memcpy(r->name, …)` on line 12 and `r->flags = 0` on line 13.
        assert!(trigger_violations(&field_plan(), &Facts::default().with_mention("fill", 13, "flags"), "/work", &handed).is_ok());
        // `memset(r, 0, sizeof *r)`: the whole object goes to the library on that line.
        let whole = Facts::default().with_whole("fill", 12, "struct rec *");
        assert!(trigger_violations(&field_plan(), &whole, "/work", &handed).is_err());
        // Another value passed there (the source of a copy) entitles nothing.
        assert!(trigger_violations(&field_plan(), &Facts::default().with_whole("fill", 12, "char"), "/work", &handed).is_ok());
        // Passing the object on to a function of the project entitles
        // nothing: every overrun happens under such a call.
        let deeper = via(json!([frame("?", "", 0), frame("set_name", "/work/src/t.c", 8), frame("fill", "/work/src/t.c", 12)]));
        assert!(trigger_violations(&field_plan(), &whole, "/work", &deeper).is_ok());
        // `put(&r->flags, v)` on line 12, the store in put(): handed over by the call site.
        let out_param = via(json!([frame("put", "/work/src/t.c", 3), frame("fill", "/work/src/t.c", 12)]));
        assert!(trigger_violations(&field_plan(), &facts, "/work", &out_param).is_err());
        assert!(trigger_violations(&field_plan(), &Facts::default(), "/work", &out_param).is_ok());
    }

    #[test]
    fn the_control_must_reach_the_watch_and_stay_clean() {
        let t = target("set_name", "src/t.c", rec_facts());
        let unreached = raw(json!({"armed": 0, "at_hits": 0, "end": {"exit": 0}}));
        // The triggering run shows the write and the control does not set it apart:
        // nothing is decided, which a replay must not read as the write gone.
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field_trigger(), Some(&unreached));
        assert_eq!(d.status, ObservationStatus::Unobserved);
        assert!(d.why.contains("on the control run fill() was never entered"), "{}", d.why);
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field_trigger(), Some(&field_trigger()));
        assert_eq!(d.status, ObservationStatus::Unobserved);
        assert!(d.why.contains("the control run shows the same kind of write"), "{}", d.why);
        let crashed = raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"signal": "SIGSEGV", "frames": [frame("fill", "/work/src/t.c", 12)]}, "cut": true}));
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field_trigger(), Some(&crashed));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("the control run ended with SIGSEGV"), "{}", d.why);
        // A triggering run that shows nothing is the state not held, whatever the control did.
        let clean = raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"exit": 0}}));
        assert_eq!(decide(&field_plan(), &t, &t.facts, "/work", "r", &clean, Some(&unreached)).status, ObservationStatus::NotHeld);
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field_trigger(), Some(&Err("gdb is not available in this image".into())));
        assert_eq!(d.status, ObservationStatus::Unobserved);
        // A run the observer stopped following before it ended (it killed the
        // program, which gdb reports as an exit with no status) watched only
        // part of it: a clean trigger, or a control, so cut decides nothing.
        let cut = raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"exit": null}, "cut": true, "errors": ["Couldn't write debug register"]}));
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &cut, Some(&unreached));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("stopped following the triggering run") && d.why.contains("debug register"), "{}", d.why);
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field_trigger(), Some(&cut));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("the control run was not followed to its end"), "{}", d.why);
        // A trigger that showed the write before it was cut short holds what it showed.
        let mut shown = field_trigger().unwrap();
        shown.cut = true;
        assert_eq!(decide(&field_plan(), &t, &t.facts, "/work", "r", &Ok(shown), Some(&field_control())).status, ObservationStatus::Held);
        let format_cut = raw(json!({"armed": 2, "hits": [], "end": {"exit": null}, "cut": true}));
        assert_eq!(decide_format(&t, &t.facts, "/work", "c4n4ry", "r", &format_cut).status, ObservationStatus::Unobserved);
        // A run that died of a signal the script passes on, which gdb reports
        // as an end with neither a status nor the signal, was watched only to
        // its last stop: a clean trigger, a control or a format run decides nothing.
        let died = raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"exit": null}}));
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &died, Some(&field_control()));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("the triggering run did not run to its end, and what came after its last stop was never watched"), "{}", d.why);
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field_trigger(), Some(&died));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("the control run did not run to its end"), "{}", d.why);
        let format_died = raw(json!({"armed": 2, "hits": [], "end": {"exit": null}}));
        assert_eq!(decide_format(&t, &t.facts, "/work", "c4n4ry", "r", &format_died).status, ObservationStatus::Unobserved);
        // A clean trigger stopped on a fatal signal, as the script writes it: where it stopped is said.
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &crashed, Some(&field_control()));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("the triggering run stopped on SIGSEGV in fill (t.c:12), where the debugger stops following a run"), "{}", d.why);
        // A run that raised a trap of its own, where the script stopped
        // following it (as it writes it: the trap, where it was, cut): a
        // clean trigger, a control or a format run decides nothing.
        let trapped = raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"signal": "SIGTRAP", "frames": [frame("raise", "", 0), frame("fill", "/work/src/t.c", 12)]}, "cut": true, "traps": 1}));
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &trapped, Some(&field_control()));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("the triggering run raised SIGTRAP in fill (t.c:12)"), "{}", d.why);
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field_trigger(), Some(&trapped));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("the control run raised SIGTRAP"), "{}", d.why);
        let format_trapped = raw(json!({"armed": 2, "hits": [], "end": {"signal": "SIGTRAP", "frames": []}, "cut": true, "traps": 1}));
        assert_eq!(decide_format(&t, &t.facts, "/work", "c4n4ry", "r", &format_trapped).status, ObservationStatus::Unobserved);
    }

    /// A stand-in for gdb's Python module, enough of it for the script to
    /// observe a field: it starts the program at the watched function, sets
    /// the watch, then, as the scenario says, ends the program (exit 0),
    /// fails the first resume as a watchpoint the machine cannot hold, lets
    /// the program run on without a stop, stops it on its own SIGTRAP as
    /// gdb reports one (an event of no signal and no breakpoint), stops it
    /// on a SIGSTOP or a SIGTSTP of its own, or cannot start the program.
    /// The program's pid is one no process can have, whose dispositions
    /// cannot be read, but where the scenario takes a SIGTSTP as it says
    /// (`tstp-default`, `tstp-caught`, `tstp-ignored`): then it is the
    /// stand-in's own, its SIGTSTP set so. The live tests show that gdb
    /// does report these so.
    const GDB_STAND_IN: &str = r#"import os, signal, sys, types

scenario, script = sys.argv[1], sys.argv[2]


class Error(RuntimeError):
    pass


gdb = types.ModuleType("gdb")
gdb.error = Error
gdb.MemoryError = type("MemoryError", (Error,), {})
gdb.BP_BREAKPOINT, gdb.BP_WATCHPOINT, gdb.BP_HARDWARE_WATCHPOINT, gdb.BP_ACCESS_WATCHPOINT = 1, 6, 7, 9
gdb.WP_WRITE, gdb.WP_ACCESS = 2, 3
gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_ARRAY, gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION, gdb.TYPE_CODE_INT = 1, 2, 3, 4, 8
world = {"pid": 0, "breakpoints": [], "next": 1, "continues": 0}


class Registry:
    def __init__(self):
        self.handlers = []

    def connect(self, f):
        self.handlers.append(f)

    def disconnect(self, f):
        self.handlers.remove(f)

    def fire(self, event):
        for f in list(self.handlers):
            f(event)


class Breakpoint:
    def __init__(self, spec, kind=None, access=None, internal=False):
        self.spec, self.number, self.enabled = spec, world["next"], True
        self.type = gdb.BP_HARDWARE_WATCHPOINT if kind == gdb.BP_WATCHPOINT else gdb.BP_BREAKPOINT
        world["next"] += 1
        world["breakpoints"].append(self)

    def is_valid(self):
        return self in world["breakpoints"]

    def delete(self):
        world["breakpoints"].remove(self)


class FinishBreakpoint(Breakpoint):
    def __init__(self, frame, internal=False):
        super().__init__("finish")


class StopEvent:
    pass


class Stopped(StopEvent):
    def __init__(self, breakpoints):
        self.breakpoints = breakpoints


class Type:
    def __init__(self, code, sizeof, target=None, fields=(), tag=None):
        self.code, self.sizeof, self.tag, self.name, self.of, self.members = code, sizeof, tag, None, target, list(fields)

    def strip_typedefs(self):
        return self

    def unqualified(self):
        return self

    def target(self):
        return self.of

    def fields(self):
        return self.members


class Field:
    def __init__(self, name, bitpos, type):
        self.name, self.bitpos, self.type = name, bitpos, type


class Value:
    def __init__(self, n, type, address=None):
        self.n, self.type, self.address, self.is_optimized_out = n, type, address, False

    def __int__(self):
        return self.n


class Inferior:
    @property
    def pid(self):
        return world["pid"]

    def read_memory(self, start, n):
        return bytes(n)


INT, NAME = Type(gdb.TYPE_CODE_INT, 4), Type(gdb.TYPE_CODE_ARRAY, 8)
REC = Type(gdb.TYPE_CODE_STRUCT, 16, fields=[Field("name", 0, NAME), Field("flags", 64, INT), Field("tail", 96, INT)], tag="rec")
VALUES = {"r->name": Value(0, NAME, address=1000), "r": Value(1000, Type(gdb.TYPE_CODE_PTR, 8, target=REC))}


def parse_and_eval(expr):
    if expr not in VALUES:
        raise Error("No symbol in current context: " + expr)
    return VALUES[expr]


def exits(code):
    world["pid"] = 0
    event = types.SimpleNamespace()
    if code is not None:
        event.exit_code = code
    gdb.events.exited.fire(event)


def execute(command, to_string=False):
    if command.startswith(("set ", "unset ", "handle ")):
        return ""
    if command.startswith("quit"):
        raise SystemExit(int(command.split()[1]))
    if command == "kill":
        exits(None)
    elif command == "run":
        if scenario == "unstarted":
            raise Error("During startup program exited with code 127.")
        if scenario.startswith("tstp-"):
            how = {"tstp-default": signal.SIG_DFL, "tstp-ignored": signal.SIG_IGN, "tstp-caught": lambda *a: None}[scenario]
            signal.signal(signal.SIGTSTP, how)
            world["pid"] = os.getpid()
        else:
            # Past the kernel's highest pid: no process has it.
            world["pid"] = 4194305
        gdb.events.stop.fire(Stopped([b for b in world["breakpoints"] if b.spec == "fill"]))
    elif command == "continue":
        world["continues"] += 1
        if scenario == "resume fails" and world["continues"] == 1:
            raise Error("Could not insert hardware watchpoint 2.")
        if scenario == "trapped" and world["continues"] == 1:
            # The program's own SIGTRAP, as gdb reports it: a stop of no
            # signal and no breakpoint.
            gdb.events.stop.fire(StopEvent())
        elif scenario.startswith(("stopped", "tstp")) and world["continues"] == 1:
            # A stop of its own: a SIGSTOP, or a SIGTSTP, whose disposition
            # is read from the program's (none, where no process has its
            # pid, is taken to stop it).
            event = gdb.SignalEvent()
            event.stop_signal = "SIGSTOP" if scenario == "stopped" else "SIGTSTP"
            gdb.events.stop.fire(event)
        elif scenario != "given up":
            exits(0)
    else:
        raise Error("not in the stand-in: " + command)
    return ""


def no_stack():
    raise Error("No stack.")


gdb.events = types.SimpleNamespace(stop=Registry(), exited=Registry())
gdb.Breakpoint, gdb.FinishBreakpoint, gdb.StopEvent, gdb.BreakpointEvent, gdb.SignalEvent = Breakpoint, FinishBreakpoint, StopEvent, Stopped, type("SignalEvent", (StopEvent,), {})
gdb.parse_and_eval, gdb.execute, gdb.selected_inferior, gdb.newest_frame, gdb.lookup_type = parse_and_eval, execute, Inferior, no_stack, lambda name: INT
sys.modules["gdb"] = gdb
try:
    exec(compile(open(script).read(), script, "exec"), {"__name__": "__main__"})
except SystemExit as e:
    sys.exit(e.code)
sys.exit(99)
"#;

    /// The script itself, run by Python against the stand-in for gdb's
    /// module: a run it followed to its end decides, and its record says so
    /// when it did not. A resume that fails with the watch set gives the
    /// watch up and the program runs on unwatched; a program still running
    /// when the script stops following it is killed; a program the
    /// debugger cannot start never ran. Each record is read as the harness
    /// reads it, sealed under the run's token, which the script deleted.
    /// Skipped where python3 is not installed.
    #[test]
    fn the_script_says_when_it_did_not_follow_a_run_to_its_end() {
        if !std::process::Command::new("python3").arg("--version").output().is_ok_and(|o| o.status.success()) {
            eprintln!("python3 is not installed: the observer script's own test is skipped");
            return;
        }
        let dir = std::env::temp_dir().join(format!("ngnomes-observer-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("observer.py");
        std::fs::write(&script, SCRIPT).unwrap();
        std::fs::write(dir.join("spec.json"), spec(&field_plan().prediction, "c4n4ry").unwrap().to_string()).unwrap();
        let t = target("set_name", "src/t.c", rec_facts());
        let observed = |scenario: &str| {
            let token = format!("{:064x}", uuid::Uuid::new_v4().as_u128());
            std::fs::write(dir.join("token"), &token).unwrap();
            let out = dir.join("out.json");
            let _ = std::fs::remove_file(&out);
            let run = std::process::Command::new("python3").arg("-I").arg("-c").arg(GDB_STAND_IN).arg(scenario).arg(&script).env("NGNOMES_OBS_SPEC", dir.join("spec.json")).env("NGNOMES_OBS_OUT", &out).env("NGNOMES_OBS_TOKEN", dir.join("token")).output().unwrap();
            assert_eq!(run.status.code(), Some(DONE), "{scenario}: {}", String::from_utf8_lossy(&run.stderr));
            assert!(!dir.join("token").exists(), "{scenario}: the script deletes the token it read");
            let record = std::fs::read_to_string(&out).unwrap();
            parse(&read_output(&record, ""), Some(DONE), &token).unwrap_or_else(|e| panic!("{scenario}: {e}"))
        };
        // Followed to its end, the watch set and never written: the state is not held.
        let followed = observed("ended");
        assert!(followed.followed() && followed.armed == 1 && followed.started == Some(true), "{followed:?}");
        assert_eq!(decide(&field_plan(), &t, &t.facts, "/work", "r", &Ok(followed), Some(&field_control())).status, ObservationStatus::NotHeld);
        // The watch given up at a resume that failed: the program ran to its end unwatched.
        let unwatched = observed("resume fails");
        assert!(unwatched.cut && unwatched.ended() && unwatched.errors.iter().any(|e| e.contains("Could not insert hardware watchpoint")), "{unwatched:?}");
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &Ok(unwatched.clone()), Some(&field_control()));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("stopped following the triggering run"), "{}", d.why);
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field_trigger(), Some(&Ok(unwatched)));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("the control run was not followed to its end"), "{}", d.why);
        // The script stopped following a program that still ran, and killed it.
        let killed = observed("given up");
        assert!(killed.cut && !killed.ended(), "{killed:?}");
        assert_eq!(decide(&field_plan(), &t, &t.facts, "/work", "r", &Ok(killed), Some(&field_control())).status, ObservationStatus::Unobserved);
        // The program's own SIGTRAP, which gdb reports as a stop of no signal
        // and no breakpoint and does not hand on: the script stops following
        // the run there, and nothing is decided.
        let trapped = observed("trapped");
        assert!(trapped.traps == 1 && trapped.cut && !trapped.followed(), "{trapped:?}");
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &Ok(trapped), Some(&field_control()));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("raised SIGTRAP"), "{}", d.why);
        // A stop of its own that would have held it without the debugger,
        // under which it would run on: the script stops following the run
        // there, and nothing is decided.
        for (scenario, sig) in [("stopped", "SIGSTOP"), ("tstp", "SIGTSTP"), ("tstp-default", "SIGTSTP")] {
            let held = observed(scenario);
            assert!(held.held == 1 && held.cut && !held.followed() && held.end.as_ref().and_then(|e| e.signal.as_deref()) == Some(sig), "{scenario}: {held:?}");
            let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &Ok(held), Some(&field_control()));
            assert!(d.status == ObservationStatus::Unobserved && d.why.contains(&format!("received {sig}")) && d.why.contains("would have stopped it there without the debugger"), "{}", d.why);
        }
        // A SIGTSTP the program catches or ignores is passed on, as without
        // the debugger, and the run is watched to its end.
        for scenario in ["tstp-caught", "tstp-ignored"] {
            let passed = observed(scenario);
            assert!(passed.held == 0 && !passed.cut && passed.followed(), "{scenario}: {passed:?}");
        }
        // The debugger could not start the program: nothing ran, so nothing is decided.
        let unstarted = observed("unstarted");
        assert!(unstarted.started == Some(false) && unstarted.armed == 0, "{unstarted:?}");
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &Ok(unstarted), Some(&field_control()));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("could not run the triggering run"), "{}", d.why);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_write_elsewhere_or_by_the_driver_is_not_this_candidates() {
        let t = target("parse_header", "src/other.c", rec_facts());
        let mut t2 = t.clone();
        t2.scope_functions = vec!["parse_header".into()];
        let d = decide(&field_plan(), &t2, &t2.facts, "/work", "r", &field_trigger(), Some(&field_control()));
        assert_eq!(d.status, ObservationStatus::NotHeld);
        assert!(d.why.contains("neither parse_header() nor on its path"), "{}", d.why);
        let by_driver = raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"exit": 0}, "hits": [
            {"address": 1008, "length": 8, "changed": [0], "arm": rec_arm(), "frames": [frame("poke", "/work/.ngnomes-repro/repro.c", 5), frame("fill", "/work/src/t.c", 10)]}]}));
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &by_driver, None);
        assert!(d.why.contains("a write by the reproducer's own code (poke)"), "{}", d.why);
        let after = raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"exit": 0}, "hits": [
            {"address": 1008, "length": 8, "changed": [0], "arm": rec_arm(), "frames": [frame("later", "/work/src/t.c", 30), frame("main", "/work/.ngnomes-repro/repro.c", 5)]}]}));
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &after, None);
        assert!(d.why.contains("a write after fill() had returned"), "{}", d.why);
    }

    #[test]
    fn padding_and_memory_past_the_struct_are_outside_the_object() {
        let arm = json!({"address": 1012, "size": 2, "expr": "r->tag", "base": 1000, "type": "rec", "type_size": 16, "members": [{"name": "name", "offset": 0, "size": 12}, {"name": "tag", "offset": 12, "size": 2}]});
        let hit = raw(json!({"armed": 1, "at_hits": 1, "arm": arm, "end": {"exit": 0}, "hits": [
            {"address": 1014, "length": 2, "changed": [0, 1], "arm": arm, "frames": [frame("fill", "/work/src/t.c", 10)]},
            {"address": 1016, "length": 8, "changed": [0], "arm": arm, "frames": [frame("fill", "/work/src/t.c", 11)]}]}));
        let plan = Plan { prediction: StatePrediction::WriteOutsideObject { at: "fill".into(), object: WatchedObject::Field { expr: "r->tag".into() }, side: WatchSide::After }, control_run: "c".into(), window: None };
        let found = trigger_violations(&plan, &Facts::default(), "/work", &hit).unwrap();
        assert!(found[0].what.contains("padding of struct rec"), "{}", found[0].what);
        assert!(found[1].what.contains("memory outside the struct"), "{}", found[1].what);
    }

    fn block_arm() -> Value {
        json!({"address": 5000, "size": 8, "allocator": "pool_alloc", "watched": [5008, 8]})
    }

    #[test]
    fn an_overrun_of_a_pool_block_holds_and_the_allocators_bookkeeping_does_not_count() {
        let mut t = target("copy", "src/t.c", Facts::default().with_memory("pool_grow", &[]).with_memory("pool_dup", &["pool_alloc"]));
        t.scope_functions = vec!["copy".into()];
        let header = json!({"address": 5008, "length": 8, "changed": [0, 1, 2, 3, 4, 5, 6, 7], "arm": block_arm(), "frames": [frame("pool_alloc", "/work/src/t.c", 7), frame("copy", "/work/src/t.c", 11), frame("main", "/work/.ngnomes-repro/repro.c", 17)]});
        let grow = json!({"address": 5008, "length": 8, "changed": [0], "arm": block_arm(), "frames": [frame("__interceptor_malloc", "", 0), frame("pool_grow", "/work/src/t.c", 3), frame("copy", "/work/src/t.c", 11)]});
        let overrun = json!({"address": 5008, "length": 8, "changed": [0], "arm": block_arm(), "frames": [frame("copy", "/work/src/t.c", 11), frame("main", "/work/.ngnomes-repro/repro.c", 17)]});
        let control = raw(json!({"armed": 2, "at_hits": 1, "arm": block_arm(), "end": {"exit": 0}, "hits": [header.clone(), grow.clone()]}));
        let trigger = raw(json!({"armed": 2, "at_hits": 1, "arm": block_arm(), "end": {"exit": 0}, "hits": [overrun, header]}));
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &trigger, Some(&control));
        assert!(d.held(), "{}", d.why);
        assert!(d.signature.unwrap().headline.contains("copy() at src/t.c:11 changed 1 byte(s) just past the end of the 8-byte block pool_alloc() returned"));
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &control, Some(&control));
        assert_eq!(d.status, ObservationStatus::NotHeld);
        assert!(d.why.contains("the allocator's own bookkeeping (pool_alloc())") && d.why.contains("bookkeeping (__interceptor_malloc())"), "{}", d.why);
        // A wrapper that asks the allocator for a block and overruns it is
        // a client, whatever its own role.
        let dup = raw(json!({"armed": 1, "at_hits": 1, "arm": block_arm(), "end": {"exit": 0}, "hits": [
            {"address": 5008, "length": 8, "changed": [0], "arm": block_arm(), "frames": [frame("pool_dup", "/work/src/t.c", 20), frame("copy", "/work/src/t.c", 11)]}]}));
        assert!(trigger_violations(&block_plan(), &t.facts, "/work", &dup).is_ok());
    }

    #[test]
    fn what_could_not_be_observed_is_never_not_held() {
        let t = target("set_name", "src/t.c", rec_facts());
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &Err("gdb is not available in this image".into()), None);
        assert_eq!(d.status, ObservationStatus::Unobserved);
        let optimised = raw(json!({"armed": 0, "at_hits": 3, "errors": ["`r->name` has no address here (optimised out, or not an object)"], "end": {"exit": 0}}));
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &optimised, None);
        assert_eq!(d.status, ObservationStatus::Unobserved);
        assert!(d.why.contains("could not be located"), "{}", d.why);
        // Not reaching the function is an observation: the state is absent.
        let unreached = raw(json!({"armed": 0, "at_hits": 0, "end": {"exit": 1}}));
        assert_eq!(decide(&field_plan(), &t, &t.facts, "/work", "r", &unreached, None).status, ObservationStatus::NotHeld);
        let no_watch = raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "errors": ["could not watch 0x3f0: no hardware watchpoint is available here"], "end": {"exit": 0}}));
        assert_eq!(decide(&field_plan(), &t, &t.facts, "/work", "r", &no_watch, None).status, ObservationStatus::Unobserved);
        // The allocator called while the function ran, its return never
        // seen: nothing was watched, which shows nothing. Never called: the
        // state is absent.
        let unseen = raw(json!({"armed": 0, "at_hits": 2, "allocs": 2, "end": {"exit": 0}}));
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &unseen, None);
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("pool_alloc() was called 2 time(s) while copy() ran, but no block it returned was watched"), "{}", d.why);
        let uncalled = raw(json!({"armed": 0, "at_hits": 2, "allocs": 0, "end": {"exit": 0}}));
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &uncalled, None);
        assert!(d.status == ObservationStatus::NotHeld && d.why.contains("pool_alloc() was not called while copy() ran"), "{}", d.why);
        // The release function given a block, its return never seen.
        let release = StatePrediction::AccessAfterRelease { at: "list_cursor_len".into(), release: "node_release".into(), object: "n".into(), allocator: "node_new".into(), size: vec![] };
        let unreleased = raw(json!({"armed": 0, "at_hits": 1, "releases": 1, "end": {"exit": 0}}));
        let (status, why) = unarmed(&unreleased.unwrap(), &release).unwrap();
        assert!(status == ObservationStatus::Unobserved && why.contains("did not see it return"), "{why}");
        let null = raw(json!({"armed": 0, "at_hits": 1, "releases": 0, "end": {"exit": 0}}));
        assert!(unarmed(&null.unwrap(), &release).is_some_and(|(s, why)| s == ObservationStatus::Unobserved && why.contains("null pointer")));
    }

    #[test]
    fn allocator_calls_the_observer_could_not_follow_decide_only_what_came_before() {
        let mut t = target("copy", "src/t.c", Facts::default());
        t.scope_functions = vec!["copy".into()];
        let inlined = "pool_alloc() is inlined into its caller there: no call entered it and no return ends it";
        let overrun = |lost: Option<u64>| {
            let mut hit = json!({"address": 5008, "length": 8, "changed": [0], "arm": block_arm(), "allocs": 1, "frames": [frame("copy", "/work/src/t.c", 11), frame("main", "/work/.ngnomes-repro/repro.c", 17)]});
            if let Some(n) = lost {
                hit["lost"] = json!(n);
            }
            hit
        };
        let clean = json!({"armed": 1, "at_hits": 1, "allocs": 1, "arm": block_arm(), "end": {"exit": 0}, "hits": []});
        // Every block asked for, none: the state cannot be there.
        let nulls = raw(json!({"armed": 0, "at_hits": 1, "allocs": 2, "nulls": 2, "end": {"exit": 0}}));
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &nulls, None);
        assert!(d.status == ObservationStatus::NotHeld && d.why.contains("pool_alloc() returned no block (a null pointer) each of the 2 time(s) it was called while copy() ran"), "{}", d.why);
        // One returned none and one was not seen: nothing shown.
        let some = raw(json!({"armed": 0, "at_hits": 1, "allocs": 2, "nulls": 1, "end": {"exit": 0}}));
        assert_eq!(decide(&block_plan(), &t, &t.facts, "/work", "r", &some, None).status, ObservationStatus::Unobserved);
        // Nothing armed, and a call it could not follow: said so, not that
        // the allocator was never called.
        let none_known = raw(json!({"armed": 0, "at_hits": 1, "allocs": 1, "lost": 1, "errors": [inlined], "end": {"exit": 0}}));
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &none_known, None);
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("pool_alloc() was called 1 time(s) where the debugger could not follow it to the block it handed out") && d.why.contains("inlined"), "{}", d.why);
        // A write seen before the first such call stands.
        let before = raw(json!({"armed": 1, "at_hits": 1, "allocs": 2, "lost": 1, "errors": [inlined], "arm": block_arm(), "end": {"exit": 0}, "hits": [overrun(Some(0))]}));
        assert!(decide(&block_plan(), &t, &t.facts, "/work", "r", &before, Some(&raw(clean.clone()))).held());
        // One after it may be in the block that call handed out, and
        // silence after it says nothing of that block; a record that does
        // not say per hit reads every hit as after.
        for hit in [overrun(Some(1)), overrun(None)] {
            let after = raw(json!({"armed": 1, "at_hits": 1, "allocs": 2, "lost": 1, "errors": [inlined], "arm": block_arm(), "end": {"exit": 0}, "hits": [hit]}));
            let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &after, Some(&raw(clean.clone())));
            assert!(d.status == ObservationStatus::Unobserved && d.why.contains("nothing after the first such call shows either way"), "{}", d.why);
        }
        let quiet = raw(json!({"armed": 1, "at_hits": 1, "allocs": 2, "lost": 1, "errors": [inlined], "arm": block_arm(), "end": {"exit": 0}}));
        assert_eq!(decide(&block_plan(), &t, &t.facts, "/work", "r", &quiet, None).status, ObservationStatus::Unobserved);
        // A block-mode control with such a call sets nothing apart: its
        // silence says nothing of that call's block.
        let trigger = raw(json!({"armed": 1, "at_hits": 1, "allocs": 1, "arm": block_arm(), "end": {"exit": 0}, "hits": [overrun(Some(0))]}));
        let unknown = raw(json!({"armed": 1, "at_hits": 1, "allocs": 2, "lost": 1, "errors": [inlined], "arm": block_arm(), "end": {"exit": 0}}));
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &trigger, Some(&unknown));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("on the control run pool_alloc() was called 1 time(s)"), "{}", d.why);
        assert!(decide(&block_plan(), &t, &t.facts, "/work", "r", &trigger, Some(&raw(clean))).held());
        // Released mode: a use seen before the first such call stands, the
        // control's such calls only adding hits outside the watched
        // function; one seen only after it decides nothing, since the call
        // may have handed the watched block out again.
        let release = Plan { prediction: StatePrediction::AccessAfterRelease { at: "list_len".into(), release: "node_release".into(), object: "n".into(), allocator: "node_new".into(), size: vec![] }, control_run: ".ngnomes-repro/repro".into(), window: None };
        let released = json!({"address": 7000, "size": 0, "release": "node_release", "expr": "n", "watched": [7000, 8]});
        let used = |lost: u64, function: &str, line: u32| json!({"address": 7000, "length": 8, "changed": [], "arm": released, "lost": lost, "frames": [frame(function, "/work/src/pool.c", line), frame("main", "/work/.ngnomes-repro/repro.c", 12)]});
        let node_new = "node_new() is inlined into its caller there: no call entered it and no return ends it";
        let mut t = target("list_len", "src/pool.c", Facts::default());
        t.scope_functions = vec!["list_len".into()];
        let stale = raw(json!({"armed": 1, "at_hits": 1, "releases": 1, "lost": 1, "errors": [node_new], "arm": released, "end": {"exit": 0}, "hits": [used(0, "list_len", 39), used(1, "list_push", 27)]}));
        let control = raw(json!({"armed": 1, "at_hits": 1, "releases": 1, "lost": 1, "errors": [node_new], "arm": released, "end": {"exit": 0}, "hits": [used(1, "list_push", 27)]}));
        let d = decide(&release, &t, &t.facts, "/work", "r", &stale, Some(&control));
        assert!(d.held(), "{}", d.why);
        let reused = raw(json!({"armed": 1, "at_hits": 1, "releases": 1, "lost": 1, "errors": [node_new], "arm": released, "end": {"exit": 0}, "hits": [used(1, "list_len", 39)]}));
        let d = decide(&release, &t, &t.facts, "/work", "r", &reused, None);
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("node_new() was called 1 time(s) where the debugger could not follow it"), "{}", d.why);
    }

    /// In block mode a run's silence is read only where the edges were
    /// watched: a block handed out over a watched edge, an edge in another
    /// block's bytes from the start, or a watch's register given to a newer
    /// one leaves the run showing nothing either way, and a block handed
    /// out again over itself was watched for as long as it lived. A replay
    /// with the window of the write its record showed reads its silence
    /// there alone. A write that holds gives that window.
    #[test]
    fn a_blocks_silence_is_read_only_where_its_edge_was_watched() {
        let mut t = target("copy", "src/t.c", Facts::default());
        t.scope_functions = vec!["copy".into()];
        let account = |call: u64, until: Option<u64>, ended: Option<&str>, watched: bool, within: &[u64]| json!({"call": call, "size": 16, "within": within, "until": until, "ended": ended, "watched": watched});
        let silent = |blocks: Vec<Value>, allocs: u64| raw(json!({"armed": 2, "at_hits": 1, "allocs": allocs, "arm": block_arm(), "end": {"exit": 0}, "hits": [], "blocks": blocks}));
        let watched = account(1, None, None, true, &[]);
        // Watched to the end: silent.
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &silent(vec![watched.clone(), account(2, None, None, true, &[])], 2), None);
        assert!(d.status == ObservationStatus::NotHeld && d.why.contains("while no other block the allocator handed out holds them"), "{}", d.why);
        // Handed out again over itself: watched for as long as it lived.
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &silent(vec![account(1, Some(2), Some("reused"), true, &[]), account(2, None, None, true, &[])], 2), None);
        assert_eq!(d.status, ObservationStatus::NotHeld, "{}", d.why);
        // Not watched for as long: nothing either way.
        for (gap, why) in [
            (account(1, Some(2), Some("covered"), true, &[]), "block #1's edge became part of block #2 when pool_alloc() handed that one out, and its watch was lifted"),
            (account(1, Some(5), Some("slots"), true, &[]), "block #1's watch gave its debug register to block #5's"),
            (account(1, None, None, false, &[2]), "block #1's edge lay in the bytes of block #2 when pool_alloc() handed it out, so it was not watched"),
        ] {
            let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &silent(vec![gap, account(2, None, None, true, &[])], 5), None);
            assert!(d.status == ObservationStatus::Unobserved && d.why.contains(why) && d.why.contains("its silence shows nothing either way") && d.why.contains("Blocks are numbered in the order pool_alloc() handed them out while copy() ran"), "{why}: {}", d.why);
        }
        let unlisted = raw(json!({"armed": 2, "at_hits": 1, "allocs": 3000, "arm": block_arm(), "end": {"exit": 0}, "hits": [], "blocks": [watched], "blocks_unrecorded": 2999}));
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &unlisted, None);
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("2999 more could not be checked"), "{}", d.why);
        // A field's watch moves with each entry, as ever.
        let field = raw(json!({"armed": 1, "at_hits": 1, "arm": rec_arm(), "end": {"exit": 0}, "hits": []}));
        let d = decide(&field_plan(), &t, &t.facts, "/work", "r", &field, None);
        assert!(d.status == ObservationStatus::NotHeld && d.why.contains("next to the member's edge at the function's latest entry") && !d.why.contains("blocks"), "{}", d.why);
        // A replay of a write past block #2, once 2 allocations had been
        // made: only that block counts, watched at least that far, or never
        // handed out.
        let replay = Plan { window: Some(BlockWindow { block: 2, followed: 2 }), ..block_plan() };
        for (blocks, allocs, status, why) in [
            (vec![account(1, Some(2), Some("covered"), true, &[]), account(2, None, None, true, &[])], 2, ObservationStatus::NotHeld, ""),
            (vec![account(1, Some(2), Some("covered"), true, &[]), account(2, Some(3), Some("covered"), true, &[])], 3, ObservationStatus::NotHeld, ""),
            (vec![account(1, None, None, true, &[])], 1, ObservationStatus::NotHeld, ""),
            (vec![account(2, Some(2), Some("slots"), true, &[])], 2, ObservationStatus::Unobserved, "before the point where the replayed run's write came (once 2 allocation(s) had been made)"),
            (vec![account(2, None, None, false, &[1])], 2, ObservationStatus::Unobserved, "block #2's edge lay in the bytes of block #1"),
            (vec![account(1, None, None, true, &[])], 2, ObservationStatus::Unobserved, "pool_alloc()'s allocation #2 handed out no block the debugger followed"),
        ] {
            let d = decide(&replay, &t, &t.facts, "/work", "r", &silent(blocks, allocs), None);
            assert!(d.status == status && d.why.contains(why), "{why}: {}", d.why);
        }
        // What holds gives the window: past the allocation it lay past, once
        // so many had been made; a field's gives none.
        let arm = json!({"address": 5000, "size": 16, "allocator": "pool_alloc", "call": 2, "watched": [5016, 8]});
        let overrun = raw(json!({"armed": 2, "at_hits": 1, "allocs": 3, "arm": arm, "end": {"exit": 0}, "blocks": [watched, account(2, None, None, true, &[])], "hits": [
            {"address": 5016, "length": 8, "changed": [0], "arm": arm, "lost": 0, "allocs": 3, "frames": [frame("copy", "/work/src/t.c", 11), frame("main", "/work/.ngnomes-repro/repro.c", 17)]}]}));
        let clean = silent(vec![account(1, None, None, true, &[])], 1);
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &overrun, Some(&clean));
        assert!(d.held() && d.window == Some(BlockWindow { block: 2, followed: 3 }), "{:?} {}", d.window, d.why);
        let stored = observation(&block_plan(), &d);
        assert_eq!(Plan::of(&stored).window, Some(BlockWindow { block: 2, followed: 3 }));
        let ft = target("set_name", "src/t.c", rec_facts());
        let d = decide(&field_plan(), &ft, &ft.facts, "/work", "r", &field_trigger(), Some(&field_control()));
        assert!(d.held() && d.window.is_none(), "{}", d.why);
        // The control's write past a block of its own, whichever block, is
        // the same kind of write.
        let theirs = raw(json!({"armed": 1, "at_hits": 1, "allocs": 1, "arm": arm, "end": {"exit": 0}, "blocks": [watched], "hits": [
            {"address": 5016, "length": 8, "changed": [0], "arm": arm, "lost": 0, "allocs": 1, "frames": [frame("copy", "/work/src/t.c", 14)]}]}));
        let d = decide(&block_plan(), &t, &t.facts, "/work", "r", &overrun, Some(&theirs));
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("the control run shows the same kind of write"), "{}", d.why);
    }

    #[test]
    fn the_printed_record_is_parsed_and_a_missing_debugger_is_named() {
        // The record counts where the debugger ended as the script ends it, under the seal of the run's token.
        let record = r#"{"armed": 2, "at_hits": 1, "hits": []}"#;
        let out = read_output(&crate::seal::seal("t0ken", record), "[Inferior 1 (process 7) exited normally]");
        assert_eq!(parse(&out, Some(DONE), "t0ken").unwrap().armed, 2);
        // A debugger that did not end on its own (the program killed it, or its SIGTERM quit 0) leaves no record of the observer's.
        for status in [Some(0), Some(137), Some(124), None] {
            assert!(parse(&out, status, "t0ken").is_err_and(|e| e.contains("did not end on its own")), "{status:?}");
        }
        // A record the program wrote, unsealed, sealed under another token, or
        // other words under the run's seal, is no observation.
        let sealed = crate::seal::seal("t0ken", record);
        let reworded = format!("{}\n{}", sealed.lines().next().unwrap(), record.replace("\"armed\": 2", "\"armed\": 1"));
        for forged in [record.to_string(), crate::seal::seal("guess", record), reworded] {
            assert!(parse(&read_output(&forged, ""), Some(DONE), "t0ken").is_err_and(|e| e.contains("seal")), "{forged}");
        }
        assert!(parse(&read_output("", "the log"), Some(DONE), "t0ken").is_err_and(|e| e.contains("left no record")));
        assert_eq!(parse(&read_output("", "sh: 1: gdb: not found"), Some(127), "t0ken").unwrap_err(), "gdb is not available in this image");
        assert!(parse("", Some(DONE), "t0ken").is_err());
        // The run prints nothing the harness reads; its status is the debugger's.
        let c = command(".ngnomes-repro/repro a", "trigger", "/tmp/.ngnomes-observe-t");
        assert!(c.contains("PYTHONNOUSERSITE=1 NGNOMES_OBS_SPEC=") && c.contains("NGNOMES_OBS_TOKEN=/tmp/.ngnomes-observe-t/token gdb -q -nx -batch -x /tmp/.ngnomes-observe-t/observer.py --args .ngnomes-repro/repro a > /tmp/.ngnomes-observe-t/trigger.log 2>&1") && c.ends_with("2>&1") && !c.contains(RECORD_MARK), "the debugger's Python reads no per-user startup files: {c}");
        assert!(read_command("trigger", "/tmp/.ngnomes-observe-t").contains("cat -- /tmp/.ngnomes-observe-t/trigger.json"));
        let (a, b) = (draw(), draw());
        assert!(a.dir != b.dir && a.token != b.token && a.dir.starts_with(SITE_PREFIX) && !a.dir.contains(crate::tools::REPRO_DIR), "each observed run has a directory and a token of its own, outside the reproducer's");
        // A test's scripted read is given the token the run wrote into its directory.
        let wrote = vec![crate::tools::write_command("/tmp/.ngnomes-observe-ab12/token", "s3cret")];
        let printed = read_output_for(&read_command("trigger", "/tmp/.ngnomes-observe-ab12"), &wrote, r#"{"armed": 1}"#, "");
        assert_eq!(parse(&printed, Some(DONE), "s3cret").unwrap().armed, 1);
    }

    #[test]
    fn library_names_are_recognised_through_their_prefixes() {
        let f = Facts::default();
        for name in ["malloc", "__interceptor_free", "__GI___libc_malloc", "__libc_calloc", "realloc"] {
            assert!(f.bookkeeping(name, "pool_alloc"), "{name}");
        }
        assert!(!f.bookkeeping("memcpy", "pool_alloc") && !f.bookkeeping("copy", "pool_alloc"));
    }

    fn printed(frames: Value) -> std::result::Result<Raw, String> {
        raw(json!({"armed": 3, "end": {"exit": 0}, "hits": [{"sink": "__fprintf_chk", "format": "ngnCANARY", "frames": frames}]}))
    }

    #[test]
    fn data_used_as_a_format_holds_where_the_project_made_the_call() {
        let mut t = target("client_log", "src/net.c", Facts::default().with_forwarder("client_logf"));
        t.candidate.family = CweFamily::Input;
        t.scope_functions = vec!["client_log".into()];
        // The reproducer set a label and asked for it to be logged.
        let hit = printed(json!([frame("__fprintf_chk", "", 0), frame("client_log", "/work/src/net.c", 31), frame("main", "/work/.ngnomes-repro/repro.c", 6)]));
        let d = decide_format(&t, &t.facts, "/work", "ngnCANARY", "./r", &hit);
        assert!(d.held(), "{}", d.why);
        let sig = d.signature.unwrap();
        assert_eq!((sig.tool.as_str(), sig.kind.as_str()), ("breakpoint", "input-as-format"));
        assert_eq!(sig.frames, vec!["client_log src/net.c:31".to_string()]);
        assert!(sig.headline.contains("client_log() at src/net.c:31 calls __fprintf_chk() with a format that carries the reproducer's canary"), "{}", sig.headline);
        // The reproducer handed the canary to a function that takes a format.
        let documented = printed(json!([frame("vfprintf", "", 0), frame("client_logf", "/work/src/net.c", 40), frame("main", "/work/.ngnomes-repro/repro.c", 6)]));
        let d = decide_format(&t, &t.facts, "/work", "ngnCANARY", "./r", &documented);
        assert_eq!(d.status, ObservationStatus::NotHeld);
        assert!(d.why.contains("client_logf(), which takes a format itself"), "{}", d.why);
        // The same forwarder reached through the project's own call is the defect.
        let inner = printed(json!([frame("vfprintf", "", 0), frame("client_logf", "/work/src/net.c", 40), frame("client_log", "/work/src/net.c", 31), frame("main", "/work/.ngnomes-repro/repro.c", 6)]));
        assert!(decide_format(&t, &t.facts, "/work", "ngnCANARY", "./r", &inner).held());
        // The reproducer printing its own canary shows nothing.
        let own = printed(json!([frame("printf", "", 0), frame("main", "/work/.ngnomes-repro/repro.c", 6)]));
        assert!(decide_format(&t, &t.facts, "/work", "ngnCANARY", "./r", &own).why.contains("the reproducer's own code"));
        // Elsewhere in the project: not this candidate.
        let elsewhere = printed(json!([frame("printf", "", 0), frame("dump", "/work/src/other.c", 3), frame("main", "/work/.ngnomes-repro/repro.c", 6)]));
        assert!(decide_format(&t, &t.facts, "/work", "ngnCANARY", "./r", &elsewhere).why.contains("neither client_log() nor on its path"));
        // No format carried the canary.
        let clean = raw(json!({"armed": 5, "end": {"exit": 0}, "hits": []}));
        let d = decide_format(&t, &t.facts, "/work", "ngnCANARY", "./r", &clean);
        assert!(d.status == ObservationStatus::NotHeld && d.why.contains("5 formatted-output call(s) were seen"), "{}", d.why);
        assert_eq!(decide_format(&t, &t.facts, "/work", "c", "./r", &Err("gdb is not available in this image".into())).status, ObservationStatus::Unobserved);
        assert!(takes_format("void logf(const char *fmt, ...)") && takes_format("int vlog(const char *f, va_list ap)") && !takes_format("void log(const char *msg)"));
        let s = spec(&StatePrediction::InputAsFormat, "ngnCANARY").unwrap();
        assert_eq!((s["mode"].as_str(), s["canary"].as_str()), (Some("format"), Some("ngnCANARY")));
        assert!(s["sinks"].as_array().unwrap().contains(&json!(["__snprintf_chk", 4])));
    }

    #[test]
    fn a_credential_at_the_unnamed_peer_holds_only_as_a_credential_at_both() {
        use crate::peer::parse_log;
        let hex = |t: &str| t.bytes().map(|b| format!("{b:02x}")).collect::<String>();
        let canary = "ngn0123456789abcdef01234567";
        let mut t = target("client_fetch", "src/net.c", Facts::default());
        t.candidate.family = CweFamily::Logic;
        let reached = ngnomes_core::domain::ReachabilitySignals { known: true, file_reached: true, function_reached: true, ..Default::default() };
        let auth = format!("GET /start HTTP/1.1\r\nAuthorization: Bearer {canary}\r\n\r\n");
        use ngnomes_core::domain::{PeerListener, PeerReply, PeerScript};
        let reply = |send: &str| PeerReply { send: send.into(), ..Default::default() };
        let script = PeerScript { named: PeerListener { replies: vec![reply("HTTP/1.1 302 Found\r\nLocation: http://{{other}}/next\r\n\r\n")], ..Default::default() }, other: Some(PeerListener::default()), dial: None };
        let log = |second: &str| format!("ready\nopen 0 0\nrecv 0 0 {}\nsent 0 0 80\nopen 1 1\nrecv 1 1 {}\n", hex(&auth), hex(second));
        let leaked = parse_log(&log(&format!("GET /next HTTP/1.1\r\nAuthorization: Bearer {canary}\r\n\r\n")));
        let d = decide_credential(&t, &leaked, &script, canary, &reached);
        assert!(d.held(), "{}", d.why);
        let sig = d.signature.unwrap();
        assert_eq!((sig.tool.as_str(), sig.kind.as_str(), sig.frames.len()), ("peer", "credential-at-unnamed-peer", 0));
        assert!(sig.headline.contains("`Authorization: Bearer ngn0123456789abcdef01234567`"), "{}", sig.headline);
        assert!(d.report.contains("the second peer's address was drawn for this run"), "{}", d.report);
        // The fixed target: the second peer is contacted without the credential.
        let kept = parse_log(&log("GET /next HTTP/1.1\r\nHost: x\r\n\r\n"));
        let d = decide_credential(&t, &kept, &script, canary, &reached);
        assert!(d.status == ObservationStatus::NotHeld && d.why.contains("it kept the credential"), "{}", d.why);
        // The canary in a URL at the second peer is not a credential.
        let in_url = parse_log(&log(&format!("GET /next?q={canary} HTTP/1.1\r\n\r\n")));
        assert_eq!(decide_credential(&t, &in_url, &script, canary, &reached).status, ObservationStatus::NotHeld);
        // Never set as a credential for the named peer: nothing to leak.
        let unset = parse_log(&format!("ready\nopen 0 0\nrecv 0 0 {}\nopen 1 1\nrecv 1 1 {}\n", hex("GET /start HTTP/1.1\r\n\r\n"), hex(&auth)));
        assert!(decide_credential(&t, &unset, &script, canary, &reached).why.contains("received no credential carrying the canary"));
        // The target never went to the second peer.
        let stayed = parse_log(&format!("ready\nopen 0 0\nrecv 0 0 {}\n", hex(&auth)));
        assert!(decide_credential(&t, &stayed, &script, canary, &reached).why.contains("never connected to the second peer"));
        // Without coverage nothing ties it to the candidate or shows it is not: nothing is decided.
        let d = decide_credential(&t, &leaked, &script, canary, &Default::default());
        assert!(d.status == ObservationStatus::Unobserved && d.why.contains("no coverage data to show client_fetch() executing"), "{}", d.why);
        // Coverage that shows the candidate did not run: the leak is another code's.
        let elsewhere = ngnomes_core::domain::ReachabilitySignals { known: true, file_reached: true, ..Default::default() };
        let d = decide_credential(&t, &leaked, &script, canary, &elsewhere);
        assert!(d.status == ObservationStatus::NotHeld && d.why.contains("coverage does not show client_fetch() executing"), "{}", d.why);
        // A first peer that never named the second: the target could not
        // have had its address from the protocol, whoever sent it there.
        let silent = PeerScript { named: PeerListener { replies: vec![reply("HTTP/1.1 200 OK\r\n\r\n")], ..Default::default() }, ..script.clone() };
        let d = decide_credential(&t, &leaked, &silent, canary, &reached);
        assert!(d.status == ObservationStatus::NotHeld && d.why.contains("nothing the first peer sent named it"), "{}", d.why);
        // Nor one that named it only in a reply it never sent.
        let late = PeerScript { named: PeerListener { replies: vec![reply("HTTP/1.1 200 OK\r\n\r\n"), reply("Location: http://{{other}}/")], ..Default::default() }, ..script.clone() };
        assert_eq!(decide_credential(&t, &leaked, &late, canary, &reached).status, ObservationStatus::NotHeld);
        // A peer that never started says nothing.
        assert_eq!(decide_credential(&t, &parse_log("error Address already in use\n"), &script, canary, &reached).status, ObservationStatus::Unobserved);
    }

    #[test]
    fn each_family_shows_as_its_own_states() {
        assert_eq!(kinds(CweFamily::Spatial), vec!["write-outside-object"]);
        assert_eq!(kinds(CweFamily::Input), vec!["input-as-format", "credential-at-unnamed-peer"]);
        assert_eq!(kinds(CweFamily::Logic), vec!["credential-at-unnamed-peer"]);
        assert_eq!(kinds(CweFamily::Pointer), vec!["access-after-release"]);
        assert!(kinds(CweFamily::Resource).is_empty() && kinds(CweFamily::Concurrency).is_empty());
        assert!(needs_debugger(CweFamily::Input) && needs_debugger(CweFamily::Integer) && needs_debugger(CweFamily::Temporal) && !needs_debugger(CweFamily::Logic));
        for p in [StatePrediction::InputAsFormat, StatePrediction::CredentialAtUnnamedPeer, field_plan().prediction] {
            assert!(kinds(CweFamily::Spatial).contains(&p.kind()) || kinds(CweFamily::Input).contains(&p.kind()));
        }
    }

    fn release_plan() -> Plan {
        Plan { prediction: StatePrediction::AccessAfterRelease { at: "list_cursor_len".into(), release: "node_release".into(), object: "n".into(), allocator: "node_new".into(), size: vec![] }, control_run: "./r".into(), window: None }
    }

    #[test]
    fn a_use_after_the_projects_own_release_holds_and_its_allocator_does_not_count() {
        let mut t = target("list_cursor_len", "src/u.c", Facts::default());
        t.candidate.family = CweFamily::Temporal;
        t.scope_functions = vec!["list_cursor_len".into()];
        let arm = json!({"address": 9000, "size": 0, "release": "node_release", "expr": "n", "watched": [9000, 8]});
        let hit = |frames: Value| json!({"address": 9000, "length": 8, "changed": [], "arm": arm, "frames": frames});
        let stale = hit(json!([frame("list_cursor_len", "/work/src/u.c", 10), frame("main", "/work/.ngnomes-repro/repro.c", 14)]));
        let reuse = hit(json!([frame("node_new", "/work/src/u.c", 6), frame("main", "/work/.ngnomes-repro/repro.c", 15)]));
        let relink = hit(json!([frame("node_release", "/work/src/u.c", 7), frame("list_drop_head", "/work/src/u.c", 9), frame("list_cursor_len", "/work/src/u.c", 10)]));
        let trigger = raw(json!({"armed": 1, "at_hits": 1, "arm": arm, "end": {"exit": 0}, "hits": [stale, reuse.clone(), relink.clone()]}));
        let control = raw(json!({"armed": 1, "at_hits": 1, "arm": arm, "end": {"exit": 0}, "hits": [reuse, relink]}));
        let d = decide(&release_plan(), &t, &t.facts, "/work", "./r x", &trigger, Some(&control));
        assert!(d.held(), "{}", d.why);
        let sig = d.signature.unwrap();
        assert_eq!((sig.tool.as_str(), sig.kind.as_str()), ("watchpoint", "access-after-release"));
        assert!(sig.headline.contains("access after release: list_cursor_len() at src/u.c:10 accessed the block `n` pointed to after node_release() released it and before node_new() handed it out again"), "{}", sig.headline);
        // The control as the trigger: only the allocator and the release function touched it.
        let d = decide(&release_plan(), &t, &t.facts, "/work", "./r", &control, Some(&control));
        assert_eq!(d.status, ObservationStatus::NotHeld);
        assert!(d.why.contains("an access outside list_cursor_len()") && d.why.contains("the allocator's own bookkeeping (node_release())") && d.why.contains("name the member the stale code touches"), "{}", d.why);
        // A reproducer that keeps the pointer itself breaks the API; the target did nothing.
        let by_driver = raw(json!({"armed": 1, "at_hits": 1, "arm": arm, "end": {"exit": 0}, "hits": [hit(json!([frame("peek", "/work/.ngnomes-repro/repro.c", 4), frame("list_cursor_len", "/work/src/u.c", 10)]))]}));
        assert!(decide(&release_plan(), &t, &t.facts, "/work", "./r", &by_driver, None).why.contains("a caller that keeps a pointer past the release breaks the API"));
        // The release function never ran: the state is absent, not unknown.
        let unreleased = raw(json!({"armed": 0, "at_hits": 0, "end": {"exit": 0}}));
        let d = decide(&release_plan(), &t, &t.facts, "/work", "./r", &unreleased, None);
        assert!(d.status == ObservationStatus::NotHeld && d.why.contains("node_release() was never called"), "{}", d.why);
        let s = spec(&release_plan().prediction, "").unwrap();
        assert_eq!(s, json!({"mode": "released", "at": "list_cursor_len", "release": "node_release", "object": "n", "allocator": "node_new", "size": []}));
        let member = StatePrediction::AccessAfterRelease { at: "f".into(), release: "r".into(), object: "pool -> start".into(), allocator: "a".into(), size: vec![] };
        assert_eq!(spec(&member, "").unwrap()["object"], json!("pool->start"));
        let bad = StatePrediction::AccessAfterRelease { at: "f".into(), release: "r".into(), object: "*(char **)p".into(), allocator: "a".into(), size: vec![] };
        assert!(spec(&bad, "").is_err());
        assert_eq!(kinds(CweFamily::Temporal), vec!["access-after-release"]);
    }

    /// The facts name the functions whose role is to release what they
    /// are given; a function that releases what its argument owns, or
    /// hands out an object, is none of them.
    #[test]
    fn the_deallocators_are_read_from_the_roles() {
        use ngnomes_core::domain::{ApiRole, RoleSource};
        let role = |name: &str, kind| ApiRole { name: name.into(), function: None, kind, param: Some("r".into()), may_return_null: false, source: RoleSource::Model, note: String::new() };
        let mut g = Graph::of(vec![], vec![]);
        g.set_roles(vec![role("rec_close", RoleKind::Deallocator), role("rec_reset", RoleKind::Clears), role("rec_open", RoleKind::Allocator)]);
        let facts = Facts::of(&g);
        assert!(facts.deallocates("rec_close"));
        assert!(!facts.deallocates("rec_reset") && !facts.deallocates("rec_open") && !facts.deallocates("rec_count"));
    }
}
