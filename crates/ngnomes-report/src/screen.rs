//! Facts screen over the model's prose: names must exist, the signal must
//! match the evidence, and no capability claims the pipeline never
//! established (scope invariant).

use std::collections::BTreeSet;

/// Words that assert attacker capability. Allowed only when the candidate's
/// own description (Layer 3/5 text) already uses them.
pub const CAPABILITY_TERMS: &[&str] = &[
    "remote code execution", "code execution", "arbitrary code", "shell", "privilege escalation", "escalate privileges", "root access",
    "exploit chain", "weaponi", "take over", "takeover", "full control", "rce", "backdoor", "payload", "shellcode", "rop ",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScreenResult {
    pub ok: bool,
    pub problems: Vec<String>,
}

/// Phrase match on word boundaries: `rce` must not match "source" and
/// `shell` must not match "nutshell"; multi-word terms match as a sequence
/// of whole words. Terms ending in a partial word (`weaponi`) match any
/// word with that prefix.
fn contains_phrase(text: &str, term: &str) -> bool {
    let words: Vec<&str> = text.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let parts: Vec<&str> = term.split_whitespace().collect();
    if parts.is_empty() {
        return false;
    }
    let prefix = term.ends_with('i') && term == "weaponi";
    words.windows(parts.len()).any(|w| {
        w.iter().zip(parts.iter()).enumerate().all(|(i, (word, part))| if prefix && i == parts.len() - 1 { word.starts_with(part) } else { word == part })
    })
}

/// Identifier-like tokens that look like function calls (`name(`) or
/// snake_case / camelCase names that are not plain English. Tokens that
/// are file names (`name.c`, `name.h`) are not functions and are skipped.
pub fn mentioned_functions(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &text[start..i];
            let rest = &text[i..];
            let file_name = [".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".md", ".txt", ".json"].iter().any(|e| rest.starts_with(e));
            if file_name {
                continue;
            }
            let call = rest.starts_with('(');
            let snake = tok.contains('_') && tok.len() >= 6;
            let camel = tok.len() >= 8 && tok.chars().any(|c| c.is_ascii_uppercase()) && tok.chars().any(|c| c.is_ascii_lowercase()) && !tok.chars().next().unwrap().is_ascii_uppercase();
            if call || snake || camel {
                out.insert(tok.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

/// `known` = function names from the facts plus every identifier the
/// record itself mentions (test names, file stems, macros); `allowed_terms`
/// = the record text, so capability words already present in the
/// candidate's own description are allowed; `wrong_signal_words` = words
/// for signals that were *not* observed.
pub fn screen(text: &str, known: &BTreeSet<String>, allowed_terms: &str, wrong_signal_words: &[&str]) -> ScreenResult {
    let mut problems = Vec::new();
    let lower = text.to_ascii_lowercase();
    let allowed = allowed_terms.to_ascii_lowercase();
    let matched: Vec<&str> = CAPABILITY_TERMS.iter().copied().filter(|t| contains_phrase(&lower, t) && !contains_phrase(&allowed, t)).collect();
    for t in &matched {
        // "code execution" inside "remote code execution": report the longer one only.
        if matched.iter().any(|o| o != t && o.contains(t)) {
            continue;
        }
        problems.push(format!("capability claim `{}` is not supported by the evidence", t.trim()));
    }
    for f in mentioned_functions(text) {
        let known_fn = known.contains(&f) || known.iter().any(|k| k.eq_ignore_ascii_case(&f));
        let common = matches!(f.as_str(), "memcpy" | "malloc" | "free" | "strlen" | "strcpy" | "strncpy" | "memset" | "realloc" | "calloc" | "printf" | "sprintf" | "snprintf" | "fopen" | "fread" | "fwrite" | "assert" | "sizeof" | "size_t" | "NULL" | "main" | "memmove" | "strcmp" | "strncmp" | "abort" | "exit" | "strtol" | "strtoul" | "atoi" | "uint8_t" | "uint32_t" | "int64_t" | "uint64_t" | "ssize_t" | "ptrdiff_t");
        if !known_fn && !common {
            problems.push(format!("`{f}` is not a function in this project's facts"));
        }
    }
    // Severity is computed by code; prose that states a rating would be
    // contradicted by the Severity section.
    for marker in ["severity is ", "severity: ", "severity rating", "cvss"] {
        if lower.contains(marker) {
            problems.push("states a severity/CVSS rating (severity is computed by code; describe the impact instead)".into());
            break;
        }
    }
    for w in wrong_signal_words {
        if lower.contains(&w.to_ascii_lowercase()) {
            problems.push(format!("claims a `{w}` signal that was not observed"));
        }
    }
    ScreenResult { ok: problems.is_empty(), problems }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_flags_capability_claims_unknown_functions_and_wrong_signals() {
        let known: BTreeSet<String> = ["sort_list", "suffix_object", "cJSONUtils_SortObject"].iter().map(|s| s.to_string()).collect();
        let good = "After cJSONUtils_SortObject() reorders the children, sort_list() returns a head whose prev still points at the old tail. Deleting that node and appending makes suffix_object() write to freed memory (heap-use-after-free under AddressSanitizer).";
        let r = screen(good, &known, "", &["signed-integer-overflow"]);
        assert!(r.ok, "{:?}", r.problems);
        let with_file = "In cJSON_Utils.c, sort_list() returns a stale head; the test sort_object_should_keep_tail() covers it.";
        let mut known2 = known.clone();
        known2.extend(mentioned_functions("regression test: sort_object_should_keep_tail"));
        let r = screen(with_file, &known2, "", &[]);
        assert!(r.ok, "file names and record identifiers are fine: {:?}", r.problems);
        let bad = "This allows remote code execution; parse_thing() is reached and suffix_object() writes to freed memory, a signed-integer-overflow.";
        let r = screen(bad, &known, "", &["signed-integer-overflow"]);
        assert_eq!(r.problems.len(), 3, "{:?}", r.problems);
        let r = screen("The source buffer is enforced by the resource check in sort_list(); no payload-like data reaches it.", &known, "", &[]);
        assert_eq!(r.problems, vec!["capability claim `payload` is not supported by the evidence".to_string()], "`rce` inside source/enforced/resource must not match: {:?}", r.problems);
        let r = screen("sort_list() leaves a stale tail. Triage severity is low.", &known, "", &[]);
        assert_eq!(r.problems.len(), 1, "{:?}", r.problems);
        let r = screen("A heap overflow allowing code execution in sort_list().", &known, "the candidate says: code execution possible", &[]);
        assert!(r.ok, "allowed when the candidate's own text says it: {:?}", r.problems);
    }
}
