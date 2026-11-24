//! What a harness that uses only the project's interface can call, by code
//! from the facts.
//!
//! A fuzzing campaign drives the project through its interface, as an
//! application would (`approach::harness_reach` refuses a harness that
//! reaches past it). Such a harness makes every argument it passes: bytes,
//! sizes, structs the public headers define, objects the interface hands
//! out, NULL for a struct the tree keeps to itself. What it cannot make is
//! a pointer to a type no code of the tree declares, produces or allocates:
//! a handle of a library below, which only the application that opens that
//! library makes, as a display connection is made by the windowing
//! library's open call. An interface function that takes one is not
//! callable from a harness; a function the interface reaches only through
//! such functions is out of a campaign's reach, however its bytes decide.
//!
//! The rule refuses only on evidence: where the facts do not know the
//! function, where no interface function reaches it, or where they were
//! made before the tree's typedef names were recorded, it says nothing and
//! the candidate is offered as its class alone decides.

use std::collections::{HashMap, HashSet, VecDeque};

use ngnomes_core::domain::{EntryKind, FunctionRecord, Param, TouchKind, VulnerabilityCandidate};
use ngnomes_discovery::graph::Graph;
use uuid::Uuid;

/// What the facts say of a candidate's function and the interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// The facts do not say: the rule does not apply to them, the function
    /// is not in them, or no interface function reaches it.
    Silent,
    /// An interface function a harness can call reaches it.
    Callable,
    /// Interface functions reach it, and every one of them takes a pointer
    /// to a type only code outside the tree makes: their names, and those
    /// types.
    Blocked { entries: Vec<String>, types: Vec<String> },
}

impl Reach {
    pub fn blocked(&self) -> bool {
        matches!(self, Reach::Blocked { .. })
    }

    /// Why a campaign is not offered, in one line; empty unless blocked.
    pub fn reason(&self) -> String {
        let Reach::Blocked { entries, types } = self else { return String::new() };
        const SHOWN: usize = 3;
        let mut named = entries.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", ");
        if entries.len() > SHOWN {
            named.push_str(&format!(" and {} more", entries.len() - SHOWN));
        }
        format!("every interface function that reaches it ({named}) takes {}, which only code outside the tree makes", pointers(types))
    }
}

/// `Link *` and `Conn *`, for a sentence.
pub fn pointers(types: &[String]) -> String {
    let shown: Vec<String> = types.iter().map(|t| format!("a `{t} *`")).collect();
    match shown.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} or {last}", init.join(", ")),
    }
}

/// The interface as a harness sees it.
#[derive(Debug, Clone, Default)]
pub struct Interface {
    /// The rule applies: the facts record the names the tree's typedefs
    /// declare. Without them every name a typedef gives would read as a
    /// type only code outside the tree makes.
    pub applies: bool,
    /// Interface functions with no parameter a harness cannot make.
    pub callable: HashSet<Uuid>,
    /// Every function the interface reaches over the resolved calls and
    /// the addresses taken, the interface itself included.
    pub from_interface: HashSet<Uuid>,
    /// Every function a callable interface function reaches, those
    /// included.
    pub from_callable: HashSet<Uuid>,
    /// The interface functions a harness cannot call, each with the types
    /// it needs that only code outside the tree makes.
    pub needs: HashMap<Uuid, Vec<String>>,
}

/// Words that qualify a type and name none.
const QUALIFIERS: &[&str] = &["const", "volatile", "restrict", "__restrict", "__restrict__", "register", "static", "inline", "__inline", "__inline__", "extern", "auto", "__const", "__extension__", "_Atomic", "__volatile__"];

/// The keywords that name a struct, union, enum or class by its tag.
const TAGS: &[&str] = &["struct", "union", "enum", "class"];

/// The words the language spells its own types with.
const BUILTIN: &[&str] = &["void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool", "bool", "__int128", "_Complex", "wchar_t", "char8_t", "char16_t", "char32_t"];

/// Types of the C library (C17 and C23, by header): a harness includes
/// the system's headers, and makes these as the project's callers do.
const C_LIBRARY: &[&str] = &[
    // <stddef.h>, <stdio.h>, <stdlib.h>, <stdarg.h>, <setjmp.h>, <signal.h>, <time.h>
    "size_t", "ptrdiff_t", "max_align_t", "nullptr_t", "FILE", "fpos_t", "div_t", "ldiv_t", "lldiv_t", "va_list", "jmp_buf", "sig_atomic_t", "time_t", "clock_t", "tm", "timespec",
    // <wchar.h>, <wctype.h>, <uchar.h>, <locale.h>, <math.h>, <fenv.h>, <inttypes.h>
    "wint_t", "mbstate_t", "wctype_t", "wctrans_t", "lconv", "float_t", "double_t", "fenv_t", "fexcept_t", "imaxdiv_t",
    // <stdint.h>
    "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int_least8_t", "int_least16_t", "int_least32_t", "int_least64_t", "uint_least8_t", "uint_least16_t", "uint_least32_t", "uint_least64_t",
    "int_fast8_t", "int_fast16_t", "int_fast32_t", "int_fast64_t", "uint_fast8_t", "uint_fast16_t", "uint_fast32_t", "uint_fast64_t",
    "intptr_t", "uintptr_t", "intmax_t", "uintmax_t",
    // <threads.h>
    "thrd_t", "mtx_t", "cnd_t", "tss_t", "once_flag", "thrd_start_t", "tss_dtor_t",
    // <stdatomic.h>
    "atomic_flag", "memory_order", "atomic_bool", "atomic_char", "atomic_schar", "atomic_uchar", "atomic_short", "atomic_ushort", "atomic_int", "atomic_uint", "atomic_long", "atomic_ulong", "atomic_llong", "atomic_ullong",
    "atomic_char8_t", "atomic_char16_t", "atomic_char32_t", "atomic_wchar_t",
    "atomic_int_least8_t", "atomic_uint_least8_t", "atomic_int_least16_t", "atomic_uint_least16_t", "atomic_int_least32_t", "atomic_uint_least32_t", "atomic_int_least64_t", "atomic_uint_least64_t",
    "atomic_int_fast8_t", "atomic_uint_fast8_t", "atomic_int_fast16_t", "atomic_uint_fast16_t", "atomic_int_fast32_t", "atomic_uint_fast32_t", "atomic_int_fast64_t", "atomic_uint_fast64_t",
    "atomic_intptr_t", "atomic_uintptr_t", "atomic_size_t", "atomic_ptrdiff_t", "atomic_intmax_t", "atomic_uintmax_t",
];

/// Types of POSIX (2024, by header), the C library's aside.
const POSIX: &[&str] = &[
    // <sys/types.h>
    "blkcnt_t", "blksize_t", "clockid_t", "dev_t", "fsblkcnt_t", "fsfilcnt_t", "gid_t", "id_t", "ino_t", "key_t", "mode_t", "nlink_t", "off_t", "pid_t", "reclen_t", "ssize_t", "suseconds_t", "timer_t", "uid_t",
    "pthread_t", "pthread_attr_t", "pthread_barrier_t", "pthread_barrierattr_t", "pthread_cond_t", "pthread_condattr_t", "pthread_key_t", "pthread_mutex_t", "pthread_mutexattr_t", "pthread_once_t", "pthread_rwlock_t", "pthread_rwlockattr_t", "pthread_spinlock_t",
    // sockets, addresses and polling
    "socklen_t", "sa_family_t", "in_addr_t", "in_port_t", "nfds_t", "fd_set", "sockaddr", "sockaddr_in", "sockaddr_in6", "sockaddr_storage", "sockaddr_un", "in_addr", "in6_addr", "ipv6_mreq", "addrinfo", "hostent", "netent", "servent", "protoent", "msghdr", "cmsghdr", "linger", "iovec", "pollfd", "if_nameindex",
    // signals and contexts
    "sigset_t", "siginfo_t", "stack_t", "sigaction", "sigval", "sigevent", "ucontext_t", "mcontext_t", "idtype_t",
    // files, users, terminals and time
    "DIR", "dirent", "stat", "statvfs", "FTW", "utimbuf", "timeval", "itimerval", "itimerspec", "tms", "rlimit", "rusage", "rlim_t", "utsname", "termios", "cc_t", "speed_t", "tcflag_t", "passwd", "group", "utmpx",
    // the rest of the library: conversions, patterns, catalogs, tables, semaphores, queues, inter-process objects, spawning, scheduling, loading
    "locale_t", "iconv_t", "regex_t", "regmatch_t", "regoff_t", "glob_t", "wordexp_t", "nl_catd", "nl_item", "ENTRY", "ACTION", "VISIT", "DBM", "datum", "sem_t", "mqd_t", "mq_attr", "aiocb",
    "ipc_perm", "msqid_ds", "msgqnum_t", "msglen_t", "sembuf", "semid_ds", "shmid_ds", "shmatt_t", "posix_spawnattr_t", "posix_spawn_file_actions_t", "posix_typed_mem_info", "sched_param", "Dl_info_t",
];

/// Types the BSD and GNU C libraries add to the standard headers, which
/// the distributions' images ship: the BSD `u_*` names, the large-file
/// twins, and glibc's own.
const EXTENSIONS: &[&str] = &[
    "u_char", "u_short", "u_int", "u_long", "u_int8_t", "u_int16_t", "u_int32_t", "u_int64_t", "quad_t", "u_quad_t", "caddr_t", "daddr_t", "loff_t", "register_t", "ushort", "uint", "ulong",
    "off64_t", "ino64_t", "blkcnt64_t", "fsblkcnt64_t", "fsfilcnt64_t", "fpos64_t", "rlim64_t", "stat64", "statvfs64", "dirent64",
    "timezone", "cpu_set_t", "sighandler_t", "error_t", "cookie_io_functions_t", "Dl_info",
];

/// Whether a type is the C library's, POSIX's or one of the extensions'.
fn library(name: &str) -> bool {
    C_LIBRARY.contains(&name) || POSIX.contains(&name) || EXTENSIONS.contains(&name)
}

/// An identifier C keeps for the implementation (C11 7.1.3): a type spelled
/// so is the compiler's or the C library's.
fn reserved(name: &str) -> bool {
    name.starts_with("__") || (name.starts_with('_') && name[1..].starts_with(|c: char| c.is_ascii_uppercase()))
}

/// A parameter's type as written, read for what a harness must make.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shape {
    /// Pointer levels, an array's brackets counted as one (it decays).
    pub depth: usize,
    /// The pointee is const: input the harness makes.
    pub const_pointee: bool,
    /// The last identifier before the first pointer level, qualifiers and
    /// tag keywords aside: the `T` of `T *`.
    pub base: Option<String>,
    /// Written with a `struct`, `union`, `enum` or `class` keyword.
    pub tagged: bool,
    /// A function pointer (or something written in its shape).
    pub function: bool,
}

/// The tokens of a declaration: identifiers, and the punctuation that
/// shapes a declarator.
fn tokens(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(&text[start..i]);
            continue;
        }
        if text[i..].starts_with("...") {
            out.push("...");
            i += 3;
            continue;
        }
        if b"*[](),{}".contains(&c) {
            out.push(&text[i..i + 1]);
        }
        i += 1;
    }
    out
}

/// What a parameter's type is: its pointer depth, whether the pointee is
/// const, its base type, whether a tag keyword names it and whether it is
/// a function pointer. The declared name is taken out first.
pub fn shape(p: &Param) -> Shape {
    let mut toks = tokens(&p.type_text);
    let name = p.name.trim();
    if !name.is_empty() && !BUILTIN.contains(&name) {
        if let Some(at) = toks.iter().rposition(|t| *t == name) {
            toks.remove(at);
        }
    }
    if let Some(open) = toks.iter().position(|t| *t == "(") {
        if toks[open..].contains(&"*") || toks.iter().filter(|t| **t == "(").count() >= 2 {
            return Shape { depth: 1, function: true, ..Default::default() };
        }
    }
    let depth = toks.iter().filter(|t| **t == "*" || **t == "[").count();
    let first = toks.iter().position(|t| *t == "*" || *t == "[").unwrap_or(toks.len());
    let head = &toks[..first];
    let word = |t: &&str| t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    Shape {
        depth,
        const_pointee: head.iter().any(|t| *t == "const" || *t == "__const"),
        base: head.iter().rev().find(|t| word(t) && !QUALIFIERS.contains(t) && !TAGS.contains(t)).map(|t| t.to_string()),
        tagged: toks.iter().any(|t| TAGS.contains(t)),
        function: false,
    }
}

/// The type a return or a parameter names, by its last word that is not a
/// qualifier or a tag keyword: `Link` of `const Link`.
fn named_type(text: &str) -> Option<String> {
    let toks = tokens(text);
    let first = toks.iter().position(|t| *t == "*" || *t == "[").unwrap_or(toks.len());
    toks[..first].iter().rev().find(|t| t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && !QUALIFIERS.contains(t) && !TAGS.contains(t)).map(|t| t.to_string())
}

/// Whether a function's signature returns a pointer: a `*` before its
/// name.
fn returns_pointer(f: &FunctionRecord) -> bool {
    let sig = f.signature.as_str();
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let words: Vec<usize> = sig.match_indices(f.name.as_str()).map(|(i, _)| i).filter(|&i| !sig[..i].chars().next_back().is_some_and(ident) && !sig[i + f.name.len()..].chars().next().is_some_and(ident)).collect();
    // The name its parameter list follows, else its first mention.
    let at = words.iter().copied().find(|&i| sig[i + f.name.len()..].trim_start().starts_with('(')).or_else(|| words.first().copied());
    at.is_some_and(|i| sig[..i].contains('*'))
}

/// Whether a `#define` line makes an object-like macro of `name`: no
/// parameter list follows the name at once.
fn object_like(define: &str, name: &str) -> bool {
    let rest = define.trim_start().trim_start_matches('#').trim_start().strip_prefix("define").map(str::trim_start).and_then(|r| r.strip_prefix(name));
    rest.is_some_and(|r| !r.starts_with(|c: char| c == '(' || c.is_ascii_alphanumeric() || c == '_'))
}

/// A function of the interface: declared in a public header, a fuzz
/// harness or named by the operator, and in this build as far as the facts
/// know.
pub fn in_interface(f: &FunctionRecord) -> bool {
    matches!(f.entry, Some(EntryKind::PublicApi | EntryKind::FuzzHarness | EntryKind::Hint)) && !f.excluded && f.compiled != Some(false)
}

/// Every function `from` reaches over `edges`, `from` included.
fn reached(from: impl IntoIterator<Item = Uuid>, edges: &HashMap<Uuid, Vec<Uuid>>) -> HashSet<Uuid> {
    let mut seen: HashSet<Uuid> = HashSet::new();
    let mut queue: VecDeque<Uuid> = VecDeque::new();
    for id in from {
        if seen.insert(id) {
            queue.push_back(id);
        }
    }
    while let Some(id) = queue.pop_front() {
        for &next in edges.get(&id).into_iter().flatten() {
            if seen.insert(next) {
                queue.push_back(next);
            }
        }
    }
    seen
}

impl Interface {
    /// The interface of a graph: which of its functions a harness can call
    /// and what they reach. A graph without the tree's typedef names gives
    /// an interface the rule does not apply to.
    pub fn of(graph: &Graph) -> Self {
        let Some(typedefs) = graph.typedefs.as_ref() else { return Self::default() };
        // The type names the tree declares: its records and their aliases,
        // its typedefs, the tags a typedef names without a body, and the
        // names its object-like macros define (`#define fd_type int`).
        let mut declared: HashSet<&str> = HashSet::new();
        for t in &graph.types {
            declared.insert(t.name.as_str());
            declared.extend(t.aliases.iter().map(String::as_str));
        }
        for t in typedefs {
            declared.insert(t.name.as_str());
            let words = tokens(&t.target);
            declared.extend(words.windows(2).filter(|w| TAGS.contains(&w[0])).map(|w| w[1]));
        }
        declared.extend(graph.macros.iter().filter(|(name, defs)| defs.iter().any(|d| object_like(&d.text, name))).map(|(name, _)| name.as_str()));
        let interface: Vec<&FunctionRecord> = graph.functions.iter().filter(|f| in_interface(f)).collect();
        // What the interface hands out: a `T *` it returns, a `T` it writes
        // through a `T **`.
        let mut produced: HashSet<String> = HashSet::new();
        for f in &interface {
            if returns_pointer(f) {
                produced.extend(named_type(&f.return_type));
            }
            for p in &f.params {
                let s = shape(p);
                if s.depth >= 2 && !s.function {
                    produced.extend(s.base);
                }
            }
        }
        // What the tree allocates for itself, by the analysis's allocator names.
        let allocated: HashSet<&str> = graph.functions.iter().flat_map(|f| f.touches.iter()).filter(|t| t.kind == TouchKind::Alloc).map(|t| t.type_name.as_str()).collect();
        let outside = |p: &Param| -> Option<String> {
            if matches!(p.type_text.trim(), "" | "void") {
                return None;
            }
            let s = shape(p);
            if s.depth != 1 || s.const_pointee || s.function || s.tagged {
                return None;
            }
            let base = s.base?;
            let made = BUILTIN.contains(&base.as_str()) || library(&base) || reserved(&base) || declared.contains(base.as_str()) || produced.contains(&base) || allocated.contains(base.as_str());
            (!made).then_some(base)
        };
        let mut callable: HashSet<Uuid> = HashSet::new();
        let mut needs: HashMap<Uuid, Vec<String>> = HashMap::new();
        for f in &interface {
            let mut types: Vec<String> = f.params.iter().filter_map(outside).collect();
            types.sort();
            types.dedup();
            if types.is_empty() {
                callable.insert(f.id);
            } else {
                needs.insert(f.id, types);
            }
        }
        let from_interface = reached(interface.iter().map(|f| f.id), &graph.callees);
        let from_callable = reached(callable.iter().copied(), &graph.callees);
        Self { applies: true, callable, from_interface, from_callable, needs }
    }

    /// What the facts say of a candidate's function: whether a callable
    /// interface function reaches it, only blocked ones, or nothing.
    pub fn reach(&self, graph: &Graph, c: &VulnerabilityCandidate) -> Reach {
        if !self.applies {
            return Reach::Silent;
        }
        let Some(f) = graph.function_of(c) else { return Reach::Silent };
        if !self.from_interface.contains(&f.id) {
            return Reach::Silent;
        }
        if self.from_callable.contains(&f.id) {
            return Reach::Callable;
        }
        // The interface functions that reach it, every one blocked.
        let above = reached([f.id], &graph.callers);
        let mut entries: Vec<String> = Vec::new();
        let mut types: Vec<String> = Vec::new();
        for id in above {
            if let Some(needed) = self.needs.get(&id) {
                entries.extend(graph.get(id).map(|g| g.name.clone()));
                types.extend(needed.iter().cloned());
            }
        }
        entries.sort();
        entries.dedup();
        types.sort();
        types.dedup();
        Reach::Blocked { entries, types }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{CallEdge, CodeLocation, CweFamily, ExpectedSignal, ObjectTouch, Severity, TypeKind, TypeRecord, TypedefRecord};
    use std::path::PathBuf;

    fn param(text: &str) -> Param {
        let name = text.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("").to_string();
        Param { name, type_text: text.into() }
    }

    fn function(file: &str, name: &str, signature: &str, params: &[&str], entry: Option<EntryKind>) -> FunctionRecord {
        let return_type = signature.split(name).next().unwrap_or("").replace('*', " ").replace("static", " ").split_whitespace().collect::<Vec<_>>().join(" ");
        FunctionRecord {
            id: ngnomes_analysis::function_id(std::path::Path::new(file), name, 1),
            file: PathBuf::from(file),
            name: name.into(),
            signature: signature.into(),
            params: params.iter().map(|p| param(p)).collect(),
            return_type,
            line_start: 1,
            line_end: 9,
            body_hash: String::new(),
            is_static: entry.is_none(),
            calls: vec![],
            entry,
            reachable: entry.is_some(),
            call_depth: None,
            compiled: None,
            excluded: false,
            touches: vec![],
            arm_differences: vec![],
        }
    }

    fn edge(from: &FunctionRecord, to: &FunctionRecord, indirect: bool) -> CallEdge {
        CallEdge { from: from.id, to: Some(to.id), callee: to.name.clone(), sites: 1, indirect }
    }

    fn typedef(name: &str, target: &str) -> TypedefRecord {
        TypedefRecord { name: name.into(), target: target.into(), file: PathBuf::from("include/rec.h"), line: 1 }
    }

    fn graph(functions: Vec<FunctionRecord>, edges: Vec<CallEdge>, typedefs: Option<Vec<TypedefRecord>>) -> Graph {
        let mut g = Graph::of(functions, edges);
        g.typedefs = typedefs;
        g
    }

    /// An upheld point of a family a campaign fits, in `f`.
    fn point(f: &FunctionRecord) -> VulnerabilityCandidate {
        VulnerabilityCandidate {
            id: Uuid::new_v4(),
            title: "an overflow".into(),
            cwe: None,
            family: CweFamily::Spatial,
            severity: Severity::High,
            primary_location: CodeLocation { file: f.file.clone(), line_start: f.line_start, line_end: f.line_end },
            function: Some(f.id),
            function_name: f.name.clone(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ExpectedSignal::Asan,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 1.0,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority: 1,
            triage: None,
            trigger: Default::default(),
            created_at: 0,
        }
    }

    /// A library over a connection another library opens: `Link` is
    /// declared nowhere in the tree, and no function of it makes one.
    fn connected(typedefs: Vec<TypedefRecord>) -> (Graph, FunctionRecord, FunctionRecord) {
        let query = function("src/link.c", "link_query", "int link_query(Link *l, const unsigned char *req, size_t n)", &["Link *l", "const unsigned char *req", "size_t n"], Some(EntryKind::PublicApi));
        let decode = function("src/link.c", "decode_reply", "static int decode_reply(unsigned char *buf, size_t n)", &["unsigned char *buf", "size_t n"], None);
        let g = graph(vec![query.clone(), decode.clone()], vec![edge(&query, &decode, false)], Some(typedefs));
        (g, query, decode)
    }

    #[test]
    fn a_handle_only_outside_code_makes_blocks_its_function_and_what_it_reaches() {
        let (g, query, decode) = connected(vec![typedef("byte_t", "unsigned char")]);
        let i = Interface::of(&g);
        assert!(i.applies && i.callable.is_empty());
        assert_eq!(i.needs[&query.id], vec!["Link".to_string()]);
        let blocked = Reach::Blocked { entries: vec!["link_query".into()], types: vec!["Link".into()] };
        assert_eq!(i.reach(&g, &point(&decode)), blocked);
        assert_eq!(i.reach(&g, &point(&query)), blocked);
        assert_eq!(blocked.reason(), "every interface function that reaches it (link_query) takes a `Link *`, which only code outside the tree makes");
        // The same tree, with the handle's typedef recorded: the tree
        // declares the type, and a harness passes what the interface gives.
        let (g, _, decode) = connected(vec![typedef("Link", "struct link")]);
        assert_eq!(Interface::of(&g).reach(&g, &point(&decode)), Reach::Callable);
    }

    #[test]
    fn a_handle_the_interface_returns_or_the_tree_allocates_is_made() {
        let (mut g, _, decode) = connected(vec![]);
        let open = function("src/link.c", "rec_open", "Link *rec_open(const char *path)", &["const char *path"], Some(EntryKind::PublicApi));
        g = graph(g.functions.iter().cloned().chain([open]).collect(), g.call_edges.clone(), Some(vec![]));
        assert_eq!(Interface::of(&g).reach(&g, &point(&decode)), Reach::Callable, "rec_open hands one out");
        // Through an out-parameter.
        let (g0, _, decode) = connected(vec![]);
        let make = function("src/link.c", "link_make", "int link_make(Link **out)", &["Link **out"], Some(EntryKind::PublicApi));
        let g = graph(g0.functions.iter().cloned().chain([make]).collect(), g0.call_edges.clone(), Some(vec![]));
        assert_eq!(Interface::of(&g).reach(&g, &point(&decode)), Reach::Callable, "link_make writes one into the caller's pointer");
        // Allocated by the tree itself.
        let (g0, _, decode) = connected(vec![]);
        let mut fns = g0.functions.clone();
        fns[1].touches.push(ObjectTouch { type_name: "Link".into(), field: None, kind: TouchKind::Alloc, line: 3, callee: None });
        let g = graph(fns, g0.call_edges.clone(), Some(vec![]));
        assert_eq!(Interface::of(&g).reach(&g, &point(&decode)), Reach::Callable);
        // Or a struct the tree defines, private or not: a harness passes what the interface gave it, or NULL.
        let (mut g, _, decode) = connected(vec![]);
        g.types.push(TypeRecord { id: Uuid::new_v4(), file: PathBuf::from("src/link_int.h"), name: "link".into(), kind: TypeKind::Struct, fields: vec![], line_start: 1, line_end: 3, aliases: vec!["Link".into()] });
        assert_eq!(Interface::of(&g).reach(&g, &point(&decode)), Reach::Callable);
    }

    #[test]
    fn parameters_a_harness_makes_never_block() {
        for text in ["Link **out", "int (*cb)(Link *l, void *arg)", "FILE *fp", "struct tm *when", "struct link *l", "const blob_t *b", "__u32 *word", "_Opaque *o", "void *ctx", "unsigned char *buf", "char *name", "va_list ap", "size_t *len", "Link l", "uint8_t *data", "Link *ls[]", "...",
            // Every type of the standard headers, POSIX's and the C libraries' extensions.
            "uint_least32_t *out", "int_fast16_t *n", "sig_atomic_t *flag", "wctrans_t *t", "imaxdiv_t *q", "double_t *x", "mtx_t *lock", "atomic_int *count", "clockid_t *clock", "timer_t *timer", "key_t *key", "pthread_barrierattr_t *a", "posix_spawnattr_t *a", "cc_t *c", "u_int32_t *w", "off64_t *at", "cpu_set_t *set"] {
            let f = function("src/a.c", "api", &format!("int api({text})"), &[text], Some(EntryKind::PublicApi));
            let g = graph(vec![f.clone()], vec![], Some(vec![]));
            let i = Interface::of(&g);
            assert!(i.callable.contains(&f.id), "{text}: {:?}", i.needs.get(&f.id));
        }
        assert_eq!(shape(&param("const Link * const l")), Shape { depth: 1, const_pointee: true, base: Some("Link".into()), tagged: false, function: false });
        assert_eq!(shape(&param("Link * LINK_RESTRICT l")).base.as_deref(), Some("Link"), "a macro after the star is not the type");
        assert_eq!(shape(&Param { name: String::new(), type_text: "Link *".into() }).base.as_deref(), Some("Link"), "an unnamed parameter");
    }

    /// The type a pointer names is read as written, not through the tree's
    /// typedefs: a macro qualifier before a declared name is the declared
    /// name's, and a typedef of a pointer to an outside type is a name the
    /// tree declares, so it fails open.
    #[test]
    fn types_are_read_as_written() {
        let f = function("src/z.c", "unpack", "int unpack(LIB_CONST byte_t *in, size_t n)", &["LIB_CONST byte_t *in", "size_t n"], Some(EntryKind::PublicApi));
        let g = graph(vec![f.clone()], vec![], Some(vec![typedef("byte_t", "unsigned char")]));
        assert!(Interface::of(&g).callable.contains(&f.id));
        let f = function("src/link.c", "link_poll", "int link_poll(LinkPtr l)", &["LinkPtr l"], Some(EntryKind::PublicApi));
        let g = graph(vec![f.clone()], vec![], Some(vec![typedef("LinkPtr", "Link *")]));
        assert!(Interface::of(&g).callable.contains(&f.id), "the pointer is in the typedef: not read through it");
        let f = function("src/link.c", "link_peek", "int link_peek(LinkRef *l)", &["LinkRef *l"], Some(EntryKind::PublicApi));
        let g = graph(vec![f.clone()], vec![], Some(vec![typedef("LinkPtr", "struct conn *")]));
        let i = Interface::of(&g);
        assert!(!i.callable.contains(&f.id) && i.needs[&f.id] == vec!["LinkRef".to_string()]);
        // A tag a typedef names without a body is a type the tree declares.
        let f = function("src/link.c", "conn_peek", "int conn_peek(conn *c)", &["conn *c"], Some(EntryKind::PublicApi));
        let g = graph(vec![f.clone()], vec![], Some(vec![typedef("LinkPtr", "struct conn *")]));
        assert!(Interface::of(&g).callable.contains(&f.id));
        // So is a name an object-like macro of the tree defines; a
        // function-like macro's name is no type.
        let f = function("src/link.c", "link_fd", "int link_fd(link_fd_t *fd, link_word *w)", &["link_fd_t *fd", "link_word *w"], Some(EntryKind::PublicApi));
        let mut g = graph(vec![f.clone()], vec![], Some(vec![]));
        let define = |text: &str| vec![ngnomes_discovery::graph::MacroDef { file: PathBuf::from("include/link.h"), line: 3, text: text.into(), default: false }];
        g.macros.insert("link_fd_t".into(), define("#  define link_fd_t   int"));
        g.macros.insert("link_word".into(), define("#define link_word(x) ((x) & 0xffff)"));
        assert_eq!(Interface::of(&g).needs[&f.id], vec!["link_word".to_string()]);
        assert!(object_like("#define T int", "T") && object_like("# define T\tint", "T") && object_like("#define T", "T"));
        assert!(!object_like("#define T(x) x", "T") && !object_like("#define TT int", "T"));
    }

    #[test]
    fn where_the_facts_are_silent_nothing_is_refused() {
        // Only a program's main reaches it.
        let main = function("src/tool.c", "main", "int main(int argc, char **argv)", &["int argc", "char **argv"], Some(EntryKind::Main));
        let helper = function("src/tool.c", "parse_args", "static int parse_args(char *arg)", &["char *arg"], None);
        let (g, query, decode) = connected(vec![]);
        let g = graph(g.functions.iter().cloned().chain([main.clone(), helper.clone()]).collect(), g.call_edges.iter().cloned().chain([edge(&main, &helper, false)]).collect(), Some(vec![]));
        let i = Interface::of(&g);
        assert_eq!(i.reach(&g, &point(&helper)), Reach::Silent);
        // A function the facts lack.
        let mut lost = point(&decode);
        (lost.function, lost.function_name, lost.primary_location.file) = (None, "made_by_macro".into(), PathBuf::from("src/gen.c"));
        assert_eq!(i.reach(&g, &lost), Reach::Silent);
        assert!(i.reach(&g, &point(&query)).blocked());
        // Facts made before typedef names were recorded: the rule does not apply.
        let (g, query, _) = connected(vec![]);
        let g = graph(g.functions.clone(), g.call_edges.clone(), None);
        let i = Interface::of(&g);
        assert!(!i.applies);
        assert_eq!(i.reach(&g, &point(&query)), Reach::Silent);
    }

    #[test]
    fn one_callable_way_in_is_enough_and_a_table_is_a_way() {
        // Reached by a blocked entry and a callable one.
        let (g, query, decode) = connected(vec![]);
        let parse = function("src/link.c", "link_parse_reply", "int link_parse_reply(const unsigned char *buf, size_t n)", &["const unsigned char *buf", "size_t n"], Some(EntryKind::PublicApi));
        let g = graph(g.functions.iter().cloned().chain([parse.clone()]).collect(), g.call_edges.iter().cloned().chain([edge(&parse, &decode, false)]).collect(), Some(vec![]));
        let i = Interface::of(&g);
        assert_eq!(i.reach(&g, &point(&decode)), Reach::Callable);
        assert!(i.reach(&g, &point(&query)).blocked(), "the blocked entry itself stays blocked");
        // A blocked entry that reaches a function only through a table of
        // handlers (an address taken, not a call) blocks it all the same.
        let (g, query, _) = connected(vec![]);
        let handler = function("src/link.c", "on_reply", "static int on_reply(unsigned char *buf, size_t n)", &["unsigned char *buf", "size_t n"], None);
        let g = graph(g.functions.iter().cloned().chain([handler.clone()]).collect(), g.call_edges.iter().cloned().chain([edge(&query, &handler, true)]).collect(), Some(vec![]));
        assert_eq!(Interface::of(&g).reach(&g, &point(&handler)), Reach::Blocked { entries: vec!["link_query".into()], types: vec!["Link".into()] });
    }

    #[test]
    fn only_built_interface_functions_are_the_interface() {
        let (g, query, decode) = connected(vec![]);
        let mut fns = g.functions.clone();
        fns[0].excluded = true;
        let g = graph(fns, g.call_edges.clone(), Some(vec![]));
        let i = Interface::of(&g);
        assert!(i.needs.is_empty() && i.from_interface.is_empty());
        assert_eq!((i.reach(&g, &point(&query)), i.reach(&g, &point(&decode))), (Reach::Silent, Reach::Silent));
        let (g, query, _) = connected(vec![]);
        let mut fns = g.functions.clone();
        fns[0].compiled = Some(false);
        let g = graph(fns, g.call_edges.clone(), Some(vec![]));
        assert_eq!(Interface::of(&g).reach(&g, &point(&query)), Reach::Silent);
    }

    #[test]
    fn several_blocked_entries_are_named_with_every_type_they_need() {
        let (g, query, decode) = connected(vec![]);
        let send = function("src/link.c", "link_send", "int link_send(Link *l, Session *s, const char *msg)", &["Link *l", "Session *s", "const char *msg"], Some(EntryKind::PublicApi));
        let g = graph(g.functions.iter().cloned().chain([send.clone()]).collect(), g.call_edges.iter().cloned().chain([edge(&send, &decode, false)]).collect(), Some(vec![]));
        let r = Interface::of(&g).reach(&g, &point(&decode));
        assert_eq!(r, Reach::Blocked { entries: vec!["link_query".into(), "link_send".into()], types: vec!["Link".into(), "Session".into()] });
        assert!(r.reason().contains("(link_query, link_send) takes a `Link *` or a `Session *`"), "{}", r.reason());
        let _ = query;
    }
}
