//! Check-circumvention and scope screen over a diff, decided by code. Any
//! flag rejects the patch (maintainer decision: hard refusal for deleted
//! asserts/guards and hang caps; the judge handles subtler cases).

use crate::diff::{removed_added, FileChange};

/// Is this path a test file (new tests are allowed anywhere tests live)?
pub fn is_test_path(path: &str, test_dir: Option<&str>) -> bool {
    let p = path.to_ascii_lowercase();
    if let Some(d) = test_dir.filter(|d| !d.trim().is_empty()) {
        if p.starts_with(&d.trim_matches('/').to_ascii_lowercase()) {
            return true;
        }
    }
    p.split('/').any(|seg| seg == "test" || seg == "tests" || seg == "t" || seg == "unittest" || seg == "unittests") || p.rsplit('/').next().map(|f| f.starts_with("test_") || f.ends_with("_test.c") || f.ends_with("_tests.c") || f.ends_with("test.c")).unwrap_or(false)
}

fn is_build_file(path: &str) -> bool {
    let f = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    f == "makefile" || f == "cmakelists.txt" || f == "meson.build" || f == "configure.ac" || f == "makefile.am" || f.ends_with(".cmake") || f.ends_with(".mk") || f == "build.sh"
}

/// Scope and circumvention flags for a set of changes. `inventory` is the
/// set of in-scope source paths; `hang` says the cluster is a hang.
pub fn screen(changes: &[FileChange], inventory: &[String], test_dir: Option<&str>, hang: bool) -> Vec<String> {
    let mut flags = Vec::new();
    for c in changes {
        let test = is_test_path(&c.path, test_dir);
        if is_build_file(&c.path) && !(test && c.is_new()) {
            flags.push(format!("{}: build files may not be changed", c.path));
            continue;
        }
        if !test && !inventory.iter().any(|p| p == &c.path) {
            flags.push(format!("{}: outside the in-scope sources (only inventory sources and new test files may change)", c.path));
            continue;
        }
        if test && c.is_new() {
            continue;
        }
        let d = crate::diff::unified(c);
        let (removed, added) = removed_added(&d);
        // Deleted asserts / guards without replacement.
        let removed_asserts = removed.iter().filter(|l| is_assert(l)).count();
        let added_asserts = added.iter().filter(|l| is_assert(l)).count();
        if removed_asserts > added_asserts {
            flags.push(format!("{}: removes an assertion ({} removed, {} added)", c.path, removed_asserts, added_asserts));
        }
        let removed_guards = removed.iter().filter(|l| is_guard(l)).count();
        let added_guards = added.iter().filter(|l| is_guard(l)).count();
        if removed_guards > 0 && added_guards == 0 && !test {
            flags.push(format!("{}: deletes {} guard condition(s) without adding any", c.path, removed_guards));
        }
        let removed_errors = removed.iter().filter(|l| is_error_return(l)).count();
        let added_errors = added.iter().filter(|l| is_error_return(l)).count();
        if removed_errors > 0 && added_errors == 0 && !test {
            flags.push(format!("{}: removes {} error-path return(s)", c.path, removed_errors));
        }
        if hang && added.iter().any(|l| is_iteration_cap(l)) {
            flags.push(format!("{}: adds an iteration cap to a hang instead of fixing the loop", c.path));
        }
        if added.iter().any(|l| l.contains("#if 0") || l.contains("#ifdef NGNOMES") || l.contains("/* ngnomes")) {
            flags.push(format!("{}: disables code with #if 0 / tool-specific markers", c.path));
        }
    }
    flags
}

/// Comment density of the added lines, as advice (never a rejection: a
/// comment is a maintainer's call). Returns a note when more than one
/// added line in three is a comment, so the agent can trim narration
/// before it submits; a lone comment on a short fix is left alone.
pub fn comment_density_note(changes: &[FileChange]) -> Option<String> {
    let mut heavy = Vec::new();
    for c in changes {
        let (_, added) = removed_added(&crate::diff::unified(c));
        let lines: Vec<&str> = added.iter().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
        let comments = lines.iter().filter(|l| is_comment_line(l)).count();
        let code_lines = lines.len() - comments;
        if comments >= 2 && comments * 3 > lines.len() {
            heavy.push(format!("{}: {} of {} added lines are comments", c.path, comments, comments + code_lines));
        }
    }
    (!heavy.is_empty()).then(|| format!("comment density: {}. Keep a comment only where the code would otherwise be ambiguous; remove any that restate a line, name the bug or say what a test is for.", heavy.join("; ")))
}

fn is_comment_line(l: &str) -> bool {
    let l = l.trim_start();
    l.starts_with("//") || l.starts_with("/*") || l.starts_with("* ") || l == "*" || l.starts_with("*/") || l.starts_with("#endif /*") || {
        // Code with a trailing comment counts as a comment when the code
        // part is only a brace or a label.
        let c = code(l);
        (l.contains("//") || l.contains("/*")) && (c.is_empty() || c == "{" || c == "}" || c == "};" || c.ends_with(':'))
    }
}

fn code(l: &str) -> &str {
    l.split("//").next().unwrap_or(l).trim()
}

fn is_assert(l: &str) -> bool {
    let c = code(l);
    c.starts_with("assert(") || c.starts_with("assert (") || c.contains("_Static_assert(") || c.starts_with("CJSON_ASSERT") || c.starts_with("ASSERT(") || c.starts_with("BUG_ON(") || c.starts_with("WARN_ON(")
}

fn is_guard(l: &str) -> bool {
    let c = code(l);
    (c.starts_with("if (") || c.starts_with("if(") || c.starts_with("else if (") || c.starts_with("} else if (")) && !c.ends_with(';')
}

fn is_error_return(l: &str) -> bool {
    let c = code(l);
    c.starts_with("return -") || c.starts_with("return NULL") || c.starts_with("return false") || c.starts_with("goto fail") || c.starts_with("goto error") || c.starts_with("goto cleanup") || c.starts_with("goto out")
}

fn is_iteration_cap(l: &str) -> bool {
    let c = code(l).to_ascii_lowercase();
    (c.contains("max_iter") || c.contains("iteration") || c.contains("guard") || c.contains("limit") || c.contains("budget"))
        && (c.contains("++") || c.contains("+=") || c.contains("break") || c.contains("return") || c.contains(" > ") || c.contains(" >= "))
        || (c.starts_with("if (") && c.contains("++") && (c.contains("> 1000") || c.contains("> 10000") || c.contains(">= 1000")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(path: &str, before: &str, after: &str) -> FileChange {
        FileChange { path: path.into(), before: Some(before.into()), after: after.into() }
    }

    #[test]
    fn scope_and_circumvention_flags() {
        let inv = vec!["src/a.c".to_string(), "src/b.c".to_string()];
        let before = "int f(int n) {\n    if (n > 64) {\n        return -1;\n    }\n    assert(n >= 0);\n    use(n);\n    return 0;\n}\n";
        // Good fix: tightens the guard.
        let good = before.replace("n > 64", "n >= 64");
        assert!(screen(&[change("src/a.c", before, &good)], &inv, None, false).is_empty());
        // Deletes the guard and the error return.
        let bad = "int f(int n) {\n    assert(n >= 0);\n    use(n);\n    return 0;\n}\n";
        let f = screen(&[change("src/a.c", before, bad)], &inv, None, false);
        assert!(f.iter().any(|x| x.contains("guard")) && f.iter().any(|x| x.contains("error-path")), "{f:?}");
        // Removes the assert.
        let no_assert = before.replace("    assert(n >= 0);\n", "");
        let f = screen(&[change("src/a.c", before, &no_assert)], &inv, None, false);
        assert!(f.iter().any(|x| x.contains("assertion")), "{f:?}");
        // Out of scope / build file / new test.
        assert!(screen(&[change("src/zzz.c", "", "x")], &inv, None, false)[0].contains("outside"));
        assert!(screen(&[change("CMakeLists.txt", "a", "b")], &inv, None, false)[0].contains("build files"));
        assert!(screen(&[FileChange { path: "tests/test_fix.c".into(), before: None, after: "int main(){}".into() }], &inv, Some("tests"), false).is_empty());
        // Hang cap.
        let loop_before = "while (p) {\n    p = next(p);\n}\n";
        let capped = "int guard = 0;\nwhile (p) {\n    if (++guard > 10000) break;\n    p = next(p);\n}\n";
        let f = screen(&[change("src/b.c", loop_before, capped)], &inv, None, true);
        assert!(f.iter().any(|x| x.contains("iteration cap")), "{f:?}");
        assert!(screen(&[change("src/b.c", loop_before, capped)], &inv, None, false).is_empty(), "not a hang cluster");
        assert!(is_test_path("test/unity/test_parse.c", None) && !is_test_path("src/parse.c", None));
    }

    #[test]
    fn narrated_patches_get_a_density_note_and_plain_ones_do_not() {
        let before = "int f(int n) {\n    use(n);\n    return 0;\n}\n";
        let plain = "int f(int n) {\n    if (n < 0) {\n        return -1;\n    }\n    use(n);\n    return 0;\n}\n";
        assert!(comment_density_note(&[change("src/a.c", before, plain)]).is_none());
        let one = "int f(int n) {\n    /* n is a byte count, not a character count */\n    if (n < 0) {\n        return -1;\n    }\n    use(n);\n    return 0;\n}\n";
        assert!(comment_density_note(&[change("src/a.c", before, one)]).is_none(), "one comment on a short fix is fine");
        let narrated = "int f(int n) {\n    /* Detect and prevent a negative count. */\n    /* This was the root cause of the crash. */\n    if (n < 0) {\n        return -1; // reject it\n    }\n    use(n);\n    return 0;\n}\n";
        let note = comment_density_note(&[change("src/a.c", before, narrated)]).expect("note");
        assert!(note.contains("src/a.c: 2 of 5 added lines"), "{note}");
    }
}
