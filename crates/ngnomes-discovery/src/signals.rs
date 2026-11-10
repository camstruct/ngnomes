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

/// Families worth a specialist pass for this function.
pub fn families(f: &FunctionRecord, unit: Option<&FunctionUnit>, source: &str) -> BTreeSet<CweFamily> {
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
    // Temporal: frees here, or a stated lifetime concern.
    if has_call(TEMPORAL_CALLS)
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
        }
    }

    #[test]
    fn families_follow_calls_touches_and_source() {
        let f = func(&["memcpy", "free", "strtol", "pthread_mutex_lock", "system"], vec![]);
        let fams = families(&f, None, "int x = a / b;");
        for want in [CweFamily::Spatial, CweFamily::Temporal, CweFamily::Integer, CweFamily::Concurrency, CweFamily::Input, CweFamily::Arithmetic] {
            assert!(fams.contains(&want), "{want:?} missing from {fams:?}");
        }
        assert!(!fams.contains(&CweFamily::Resource), "no leak signal: {fams:?}");
        assert!(!fams.contains(&CweFamily::Pointer), "no NULL signal: {fams:?}");
        let quiet = func(&["helper", "malloc", "foo_new"], vec![ObjectTouch { type_name: "foo".into(), field: None, kind: TouchKind::Alloc, line: 1 }]);
        let fams = families(&quiet, None, "if (p == NULL) return; q = malloc(n); return helper(p->x) + buf[i];");
        assert!(fams.is_empty(), "indexing, allocating and NULL-check text are not signals on their own: {fams:?}");
        let freed = func(&["free"], vec![ObjectTouch { type_name: "foo".into(), field: None, kind: TouchKind::Free, line: 1 }]);
        assert!(families(&freed, None, "free(p);").contains(&CweFamily::Temporal));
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
        assert!(families(&f, Some(&unit(Trust::Untrusted)), "return ptr[0];").contains(&CweFamily::Input));
        assert!(!families(&f, Some(&unit(Trust::Internal)), "return ptr[0];").contains(&CweFamily::Input));
    }
}
