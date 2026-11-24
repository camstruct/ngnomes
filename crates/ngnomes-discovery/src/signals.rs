//! Static signals that flag CWE families for a function (the trigger for
//! running that family's specialist prompt).

use std::collections::BTreeSet;

use ngnomes_core::domain::{CweFamily, FunctionRecord, FunctionUnit, TouchKind, Trust};

const SPATIAL_CALLS: &[&str] = &["memcpy", "memmove", "strcpy", "strcat", "strncpy", "strncat", "sprintf", "vsprintf", "snprintf", "vsnprintf", "memset", "gets", "fgets", "read", "recv", "recvfrom", "fread", "scanf", "sscanf", "strlen", "bcopy"];
const TEMPORAL_CALLS: &[&str] = &["free", "realloc", "kfree", "xfree"];
const INTEGER_CALLS: &[&str] = &["strtol", "strtoul", "strtoll", "strtoull", "atoi", "atol", "strtod", "ntohs", "ntohl", "htons", "htonl"];
const INPUT_CALLS: &[&str] = &["printf", "fprintf", "syslog", "system", "popen", "execl", "execv", "execve", "execvp", "open", "fopen", "openat", "unlink", "rename", "chdir", "getenv", "strtok"];
const CONCURRENCY_CALLS: &[&str] = &["pthread_create", "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_rwlock_rdlock", "pthread_rwlock_wrlock", "sem_wait", "sem_post", "atomic_load", "atomic_store", "__sync_fetch_and_add", "signal", "sigaction"];

fn mentions_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

/// The vocabulary of a security decision, taken from the names of the
/// CWE entries the logic family covers (certificate validation,
/// authentication, authorization, protection mechanisms, session
/// exposure, signature verification) and from nothing else: no word is
/// here because some project names its functions with it. A project's
/// own vocabulary reaches the specialist through Layer 2's statement of
/// what a function is for, or through a logic point the generalist scored.
const DECISION_WORDS: &[&str] = &["pin", "pinned", "pinning", "acl", "login", "sign", "signed", "deny", "denied", "x509"];
/// The same, as prefixes (`verify`, `verification`; `auth`, `authz`).
const DECISION_PREFIXES: &[&str] = &["verif", "auth", "cert", "trust", "secur", "cred", "passw", "permi", "privil", "polic", "signature", "allow"];
/// What Layer 2 says a function is for, in the same vocabulary.
const DECISION_PURPOSES: &[&str] = &["authenticat", "authoriz", "certificate", "verification", "signature", "trust", "policy", "permission", "bypass", "credential", "session", "secure", "pinn", "access control", "privilege", "downgrade"];

fn name_words(name: &str) -> Vec<String> {
    let mut spaced = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            spaced.push('_');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        spaced.push(c.to_ascii_lowercase());
    }
    spaced.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_string).collect()
}

/// Words by which a C interface says it keeps what it is given: it
/// builds an object around the argument, stores it, or registers it for
/// later. They are the verbs of C interfaces in general, not of a
/// project. Whole words, so `add` does not answer for `address`.
const KEEPING_WORDS: &[&str] = &["new", "create", "init", "set", "add", "attach", "register", "store", "push", "insert", "append", "bind", "install", "enqueue", "queue", "cache", "save", "assign", "link", "open", "start", "setup", "setopt", "ctrl"];

/// Whether a function's name says it may keep a pointer it is handed.
pub fn keeps(name: &str) -> bool {
    name_words(name).iter().any(|w| KEEPING_WORDS.contains(&w.as_str()))
}

/// Whether the function takes, or feeds, a security decision: the gate of
/// the logic specialist. Memory-safety cues say nothing here; what does is
/// what the function is called and what Layer 2 says it is for.
pub fn decides(f: &FunctionRecord, unit: Option<&FunctionUnit>) -> bool {
    let named = name_words(&f.name).iter().any(|w| DECISION_WORDS.contains(&w.as_str()) || DECISION_PREFIXES.iter().any(|p| w.starts_with(p)));
    named || unit.map(|u| mentions_any(&u.purpose.to_ascii_lowercase(), DECISION_PURPOSES)).unwrap_or(false)
}

/// Families worth a specialist pass for this function. `releases` says
/// whether a callee releases memory in this project (its API roles).
pub fn families(f: &FunctionRecord, unit: Option<&FunctionUnit>, source: &str, releases: &dyn Fn(&str) -> bool) -> BTreeSet<CweFamily> {
    let mut out = BTreeSet::new();
    let calls: BTreeSet<&str> = f.calls.iter().map(String::as_str).collect();
    let has_call = |names: &[&str]| names.iter().any(|n| calls.contains(n) || calls.iter().any(|c| c.ends_with(&format!("_{n}"))));
    let unit_text = unit
        .map(|u| {
            format!(
                "{} {} {} {} {}",
                u.size_relations.join(" "),
                u.null_assumptions.join(" "),
                u.ownership.join(" "),
                u.risk_notes.join(" "),
                u.error_paths.join(" ")
            )
            .to_ascii_lowercase()
        })
        .unwrap_or_default();

    // Signals must be *specific*: nearly every C function indexes an array,
    // allocates, or dereferences a lookup result, and a signal that fires
    // everywhere just multiplies specialist calls (cJSON: 680 of 1059
    // calls). The generalist, which reads the whole context, adds families
    // these miss.
    // Spatial: raw memory ops, or a stated size relation / overflow concern.
    if has_call(SPATIAL_CALLS) || unit.map(|u| !u.size_relations.is_empty()).unwrap_or(false) || mentions_any(&unit_text, &["overflow", "out of bounds", "out-of-bounds", "off-by-one", "off by one"]) {
        out.insert(CweFamily::Spatial);
    }
    // Temporal: frees here (libc's names or the project's own release
    // functions), or a stated lifetime concern.
    if has_call(TEMPORAL_CALLS)
        || f.calls.iter().any(|c| releases(c))
        || f.touches.iter().any(|t| matches!(t.kind, TouchKind::Free))
        || mentions_any(&unit_text, &["dangling", "use-after", "use after", "double free", "uninitialis", "uninitializ", "freed"])
    {
        out.insert(CweFamily::Temporal);
    }
    // Pointer: only a stated NULL/type concern from Layer 2.
    if unit.map(|u| !u.null_assumptions.is_empty()).unwrap_or(false) || mentions_any(&unit_text, &["null deref", "null pointer", "may be null", "type confusion"]) {
        out.insert(CweFamily::Pointer);
    }
    // Integer: conversions feeding sizes, shifts, size arithmetic in allocations.
    let alloc_arith = f.calls.iter().any(|c| matches!(c.as_str(), "malloc" | "calloc" | "realloc") || c.ends_with("alloc")) && mentions_any(source, &["* ", "*sizeof", "+ 1", "<<"]);
    if has_call(INTEGER_CALLS) || mentions_any(source, &["<<", ">>"]) || alloc_arith || mentions_any(&unit_text, &["overflow", "wrap", "signed", "truncat", "conversion"]) {
        out.insert(CweFamily::Integer);
    }
    // Concurrency: locks, threads, shared-object touches noted as racy.
    if has_call(CONCURRENCY_CALLS) || f.touches.iter().any(|t| matches!(t.kind, TouchKind::Lock | TouchKind::Unlock)) || mentions_any(&unit_text, &["race", "lock", "thread", "concurren", "toctou", "atomic"]) {
        out.insert(CweFamily::Concurrency);
    }
    // Input / format / injection, and any function Layer 2 says takes
    // untrusted data: on libexpat the input specialist confirmed 5 of its
    // 6 verified points but ran on 36 of 357 functions, because a parser
    // validates bytes without ever calling printf or open.
    if has_call(INPUT_CALLS)
        || mentions_any(&unit_text, &["format string", "path traversal", "command injection", "injection"])
        || unit.map(|u| u.inputs.iter().any(|i| i.trust == Trust::Untrusted)).unwrap_or(false)
    {
        out.insert(CweFamily::Input);
    }
    // Concurrency only where the tree has concurrency: see `threaded` in
    // the discovery graph; the caller drops the family for single-threaded
    // trees unless the unit mentions re-entrancy.
    // Resource handling: only a stated leak / unchecked-result concern.
    if mentions_any(&unit_text, &["leak", "unchecked", "not checked", "not released", "not freed"]) {
        out.insert(CweFamily::Resource);
    }
    // Arithmetic: division, size computations.
    if mentions_any(source, &[" / ", " % ", "/=", "%="]) || mentions_any(&unit_text, &["divide", "division", "size calculation", "modulo"]) {
        out.insert(CweFamily::Arithmetic);
    }
    if decides(f, unit) {
        out.insert(CweFamily::Logic);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::ObjectTouch;
    use std::path::PathBuf;

    fn func(calls: &[&str], touches: Vec<ObjectTouch>) -> FunctionRecord {
        FunctionRecord {
            id: uuid::Uuid::new_v4(),
            file: PathBuf::from("a.c"),
            name: "f".into(),
            signature: String::new(),
            params: vec![],
            return_type: String::new(),
            line_start: 1,
            line_end: 2,
            body_hash: String::new(),
            is_static: false,
            calls: calls.iter().map(|s| s.to_string()).collect(),
            entry: None,
            reachable: true,
            call_depth: None,
            compiled: None,
            excluded: false,
            touches,
            arm_differences: vec![],
        }
    }

    #[test]
    fn families_follow_calls_touches_and_source() {
        let f = func(&["memcpy", "free", "strtol", "pthread_mutex_lock", "system"], vec![]);
        let fams = families(&f, None, "int x = a / b;", &|_| false);
        for want in [CweFamily::Spatial, CweFamily::Temporal, CweFamily::Integer, CweFamily::Concurrency, CweFamily::Input, CweFamily::Arithmetic] {
            assert!(fams.contains(&want), "{want:?} missing from {fams:?}");
        }
        assert!(!fams.contains(&CweFamily::Resource), "no leak signal: {fams:?}");
        assert!(!fams.contains(&CweFamily::Pointer), "no NULL signal: {fams:?}");
        let quiet = func(&["helper", "malloc", "foo_new"], vec![ObjectTouch { type_name: "foo".into(), field: None, kind: TouchKind::Alloc, line: 1, callee: None }]);
        let fams = families(&quiet, None, "if (p == NULL) return; q = malloc(n); return helper(p->x) + buf[i];", &|_| false);
        assert!(fams.is_empty(), "indexing, allocating and NULL-check text are not signals on their own: {fams:?}");
        let freed = func(&["free"], vec![ObjectTouch { type_name: "foo".into(), field: None, kind: TouchKind::Free, line: 1, callee: None }]);
        assert!(families(&freed, None, "free(p);", &|_| false).contains(&CweFamily::Temporal));
        // The project's own release function is known by its role, not its name.
        let own = func(&["cookie_drop"], vec![]);
        assert!(!families(&own, None, "cookie_drop(c);", &|_| false).contains(&CweFamily::Temporal));
        assert!(families(&own, None, "cookie_drop(c);", &|n| n == "cookie_drop").contains(&CweFamily::Temporal));
    }

    #[test]
    fn an_untrusted_input_in_the_annotation_flags_the_input_family() {
        use ngnomes_core::domain::{FunctionUnit, InputNote, Trust};
        let f = func(&["helper"], vec![]);
        let unit = |trust: Trust| FunctionUnit {
            id: uuid::Uuid::new_v4(),
            function: f.id,
            name: "f".into(),
            file: PathBuf::from("a.c"),
            body_hash: String::new(),
            purpose: String::new(),
            inputs: vec![InputNote { name: "ptr".into(), trust, note: "document bytes".into() }],
            size_relations: vec![],
            null_assumptions: vec![],
            ownership: vec![],
            side_effects: vec![],
            error_paths: vec![],
            assumes_of_callees: vec![],
            risk_notes: vec![],
            context_functions: vec![],
            model: String::new(),
            created_at: 0,
        };
        assert!(families(&f, Some(&unit(Trust::Untrusted)), "return ptr[0];", &|_| false).contains(&CweFamily::Input));
        assert!(!families(&f, Some(&unit(Trust::Internal)), "return ptr[0];", &|_| false).contains(&CweFamily::Input));
    }

    #[test]
    fn a_security_decision_is_known_by_its_name_or_its_purpose() {
        let named = |n: &str| {
            let mut f = func(&[], vec![]);
            f.name = n.into();
            decides(&f, None)
        };
        for n in ["check_peer_cert", "tls_check_pinned_key", "xmlCheckAuthority", "verifyHost", "acl_allows", "do_login", "x509_store_setup", "credentialsMatch", "sig_verify"] {
            assert!(named(n), "{n}");
        }
        // Ordinary names, and names that are a security decision only in
        // some project's own vocabulary: the gate knows no project.
        for n in ["pingpong_step", "inflate", "signal_handler", "dyn_addn", "parse_range", "tokenize", "parse_cookie_header", "match_config", "is_public_suffix", "hsts_parse", "conn_reuse", "redirect_follow"] {
            assert!(!named(n), "{n}");
        }
        let mut f = func(&[], vec![]);
        f.name = "conn_is_usable".into();
        let unit = |purpose: &str| ngnomes_core::domain::FunctionUnit {
            id: uuid::Uuid::new_v4(), function: f.id, name: f.name.clone(), file: PathBuf::from("a.c"), body_hash: String::new(), purpose: purpose.into(),
            inputs: vec![], size_relations: vec![], null_assumptions: vec![], ownership: vec![], side_effects: vec![], error_paths: vec![], assumes_of_callees: vec![], risk_notes: vec![], context_functions: vec![], model: String::new(), created_at: 0,
        };
        assert!(decides(&f, Some(&unit("Decides whether a cached session may be resumed for this peer."))));
        assert!(!decides(&f, Some(&unit("Appends bytes to a dynamic buffer."))));
        assert!(families(&f, Some(&unit("Checks the peer certificate.")), "", &|_| false).contains(&CweFamily::Logic));
    }
}
