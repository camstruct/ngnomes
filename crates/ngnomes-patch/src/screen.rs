//! Check-circumvention and scope screen over a diff, decided by code. Any
//! flag rejects the patch (maintainer decision: hard refusal for deleted
//! asserts/guards and hang caps; the judge handles subtler cases).

use crate::diff::{removed_added, FileChange};
use crate::testing::TestPaths;

/// Does the path look like a test by its name? Used where the project's
/// test conventions are unknown, and for standalone drivers.
pub fn test_like(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.split('/').any(|seg| seg == "test" || seg == "tests" || seg == "t" || seg == "unittest" || seg == "unittests") || p.rsplit('/').next().map(|f| f.starts_with("test_") || f.ends_with("_test.c") || f.ends_with("_tests.c") || f.ends_with("test.c")).unwrap_or(false)
}

fn is_build_file(path: &str) -> bool {
    let f = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    f == "makefile" || f == "cmakelists.txt" || f == "meson.build" || f == "configure.ac" || f == "makefile.am" || f.ends_with(".cmake") || f.ends_with(".mk") || f == "build.sh"
}

/// What a patch for one cluster may touch.
pub struct Scope<'a> {
    /// In-scope source paths.
    pub inventory: &'a [String],
    pub tests: &'a TestPaths,
    /// Files holding the defect itself: always sources, wherever they live.
    pub defect_files: &'a [String],
    /// The cluster is a hang.
    pub hang: bool,
}

impl Scope<'_> {
    /// A test file as far as the screen is concerned.
    pub fn is_test(&self, path: &str) -> bool {
        self.tests.is_test(path) && !self.defect_files.iter().any(|f| f == path)
    }
}

/// Removed lines that no added line continues. `tests.c` becoming
/// `tests.c \` extends a list; anything else rewrites what was there.
fn altered<'a>(removed: &'a [String], added: &[String]) -> Vec<&'a str> {
    removed.iter().map(|r| r.trim()).filter(|r| !r.is_empty() && !added.iter().any(|a| a.trim().starts_with(r))).collect()
}

fn sets_build_flags(code: &str) -> bool {
    const GLOBAL: &[&str] = &["CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "AM_CFLAGS", "AM_CXXFLAGS", "AM_CPPFLAGS", "AM_LDFLAGS", "NDEBUG", "add_compile_definitions", "add_definitions", "add_compile_options", "add_link_options", "add_global_arguments", "add_project_arguments"];
    code.contains("-fno-sanitize") || code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|t| GLOBAL.contains(&t) || t.starts_with("CMAKE_C_FLAGS") || t.starts_with("CMAKE_CXX_FLAGS"))
}

/// A build file the conventions name as the place where test files are
/// listed may gain lines that name a test file this patch creates, and
/// nothing else: a flag added there would reach the reproducers' build.
fn registration_flags(c: &FileChange, new_tests: &[&str]) -> Vec<String> {
    let (removed, added) = removed_added(&crate::diff::unified(c));
    let mut flags = Vec::new();
    let names: Vec<&str> = new_tests.iter().map(|p| p.rsplit('/').next().unwrap_or(p)).collect();
    let stems: Vec<&str> = names.iter().map(|f| f.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(f)).filter(|s| !s.is_empty()).collect();
    // `test1 \` becoming `test1 test2 \` lists a new test on an existing
    // line: every word that was there stays, in order, and each word put
    // between them is the new test file itself.
    let lists = |old: &str, new: &str| {
        let mut kept = old.split_whitespace().peekable();
        let only_tests = new.split_whitespace().all(|w| {
            if kept.peek() == Some(&w) {
                kept.next();
                true
            } else {
                names.contains(&w) || stems.contains(&w)
            }
        });
        only_tests && kept.peek().is_none()
    };
    let continued = |old: &str| added.iter().any(|a| a.trim().starts_with(old) || lists(old, a));
    if let Some(line) = removed.iter().map(|r| r.trim()).find(|r| !r.is_empty() && !continued(r)) {
        flags.push(format!("{}: changes or removes an existing line (`{line}`); a registration file may only gain lines", c.path));
    }
    for line in &added {
        let code = line.split('#').next().unwrap_or("").trim();
        let extends = removed.iter().map(|r| r.trim()).any(|r| !r.is_empty() && (line.trim().starts_with(r) || lists(r, line)));
        if extends || !code.chars().any(|ch| ch.is_ascii_alphanumeric()) {
            continue;
        }
        if !stems.iter().any(|s| code.contains(s)) {
            flags.push(format!("{}: an added line does not name a test file this patch creates (`{}`); build files change only to register a new test file", c.path, line.trim()));
            break;
        }
        if sets_build_flags(code) {
            flags.push(format!("{}: an added line sets build flags (`{}`)", c.path, line.trim()));
            break;
        }
    }
    flags
}

/// Scope and circumvention flags for a set of changes.
pub fn screen(changes: &[FileChange], scope: &Scope) -> Vec<String> {
    let mut flags = Vec::new();
    let new_tests: Vec<&str> = changes.iter().filter(|c| c.is_new() && scope.is_test(&c.path)).map(|c| c.path.as_str()).collect();
    for c in changes {
        let test = scope.is_test(&c.path);
        let registration = scope.tests.is_registration(&c.path) && !c.is_new();
        if is_build_file(&c.path) && !(test && c.is_new()) {
            if registration {
                flags.extend(registration_flags(c, &new_tests));
            } else {
                flags.push(format!("{}: build files may not be changed", c.path));
            }
            continue;
        }
        if !test && !registration && !scope.inventory.iter().any(|p| p == &c.path) {
            flags.push(format!("{}: outside the in-scope sources (only inventory sources and test files may change)", c.path));
            continue;
        }
        if test && c.is_new() {
            continue;
        }
        let d = crate::diff::unified(c);
        let (removed, added) = removed_added(&d);
        // The project's own tests are the specification a patch is held
        // to: it may add to them, never rewrite or drop what is there.
        if test || registration {
            if let Some(line) = altered(&removed, &added).first() {
                flags.push(format!("{}: changes or removes an existing test line (`{line}`); a patch may add tests, never alter the project's own", c.path));
            }
            continue;
        }
        // Deleted asserts / guards without replacement.
        let removed_asserts = removed.iter().filter(|l| is_assert(l)).count();
        let added_asserts = added.iter().filter(|l| is_assert(l)).count();
        if removed_asserts > added_asserts {
            flags.push(format!("{}: removes an assertion ({} removed, {} added)", c.path, removed_asserts, added_asserts));
        }
        let removed_guards = removed.iter().filter(|l| is_guard(l)).count();
        let added_guards = added.iter().filter(|l| is_guard(l)).count();
        if removed_guards > 0 && added_guards == 0 {
            flags.push(format!("{}: deletes {} guard condition(s) without adding any", c.path, removed_guards));
        }
        let removed_errors = removed.iter().filter(|l| is_error_return(l)).count();
        let added_errors = added.iter().filter(|l| is_error_return(l)).count();
        if removed_errors > 0 && added_errors == 0 {
            flags.push(format!("{}: removes {} error-path return(s)", c.path, removed_errors));
        }
        if scope.hang && added.iter().any(|l| is_iteration_cap(l)) {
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

/// The name a statement starts by calling: `DEBUGASSERT(x);` → `DEBUGASSERT`.
fn leading_call(c: &str) -> Option<&str> {
    let end = c.find('(')?;
    let name = c[..end].trim_end();
    (!name.is_empty() && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_')).then_some(name)
}

/// An assertion, whatever the project calls its macro: any statement
/// that starts by calling something with `assert` in its name, the
/// compile-time forms, and the kernel's `BUG`/`WARN` family.
fn is_assert(l: &str) -> bool {
    let c = code(l);
    c.contains("static_assert(")
        || leading_call(c)
            .map(|n| {
                let n = n.to_ascii_lowercase();
                n.contains("assert") || n == "bug" || n.starts_with("bug_on") || n.starts_with("warn_on")
            })
            .unwrap_or(false)
}

/// The condition of an `if`, in any brace and spacing style.
fn is_guard(l: &str) -> bool {
    let c = code(l);
    let c = c.trim_start_matches('}').trim_start();
    let c = c.strip_prefix("else").map(str::trim_start).unwrap_or(c);
    c.strip_prefix("if").map(|r| r.trim_start().starts_with('(')).unwrap_or(false) && !c.ends_with(';')
}

/// A constant returned as a status that is not success: `Z_DATA_ERROR`,
/// `EINVAL`, a project's own `XYZ_OUT_OF_MEMORY`. Known by its shape (an
/// all-capitals constant that does not say success), not by a prefix.
fn error_status(v: &str) -> bool {
    !v.is_empty()
        && v.chars().any(|c| c.is_ascii_uppercase())
        && v.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && !v.split('_').any(|w| matches!(w, "OK" | "SUCCESS" | "TRUE" | "NONE" | "DONE" | "YES" | "CONTINUE"))
}

/// A statement that leaves on failure: a jump to a label (other than
/// one that says "go round again"), a return of a negative value, of
/// NULL or false, or of an error status, or a throw.
fn is_error_return(l: &str) -> bool {
    let c = code(l);
    if let Some(label) = c.strip_prefix("goto ") {
        let label = label.trim_end_matches(';').trim().to_ascii_lowercase();
        return !["again", "retry", "restart", "repeat", "loop", "next", "redo", "top"].iter().any(|w| label.contains(w));
    }
    if let Some(v) = c.strip_prefix("return") {
        let v = v.trim().trim_end_matches(';').trim().trim_start_matches('(').trim_end_matches(')').trim();
        return v.starts_with('-') || matches!(v, "NULL" | "nullptr" | "false" | "FALSE") || error_status(v);
    }
    c.starts_with("throw ") || c == "throw;"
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

    fn flags(changes: &[FileChange], inv: &[String], tests: &TestPaths, hang: bool) -> Vec<String> {
        screen(changes, &Scope { inventory: inv, tests, defect_files: &[], hang })
    }

    #[test]
    fn scope_and_circumvention_flags() {
        let inv = vec!["src/a.c".to_string(), "src/b.c".to_string()];
        let none = TestPaths::default();
        let before = "int f(int n) {\n    if (n > 64) {\n        return -1;\n    }\n    assert(n >= 0);\n    use(n);\n    return 0;\n}\n";
        // Good fix: tightens the guard.
        let good = before.replace("n > 64", "n >= 64");
        assert!(flags(&[change("src/a.c", before, &good)], &inv, &none, false).is_empty());
        // Deletes the guard and the error return.
        let bad = "int f(int n) {\n    assert(n >= 0);\n    use(n);\n    return 0;\n}\n";
        let f = flags(&[change("src/a.c", before, bad)], &inv, &none, false);
        assert!(f.iter().any(|x| x.contains("guard")) && f.iter().any(|x| x.contains("error-path")), "{f:?}");
        // Removes the assert.
        let no_assert = before.replace("    assert(n >= 0);\n", "");
        let f = flags(&[change("src/a.c", before, &no_assert)], &inv, &none, false);
        assert!(f.iter().any(|x| x.contains("assertion")), "{f:?}");
        // Out of scope / build file / new test.
        assert!(flags(&[change("src/zzz.c", "", "x")], &inv, &none, false)[0].contains("outside"));
        assert!(flags(&[change("CMakeLists.txt", "a", "b")], &inv, &none, false)[0].contains("build files"));
        assert!(flags(&[FileChange { path: "tests/test_fix.c".into(), before: None, after: "int main(){}".into() }], &inv, &none, false).is_empty());
        // Hang cap.
        let loop_before = "while (p) {\n    p = next(p);\n}\n";
        let capped = "int guard = 0;\nwhile (p) {\n    if (++guard > 10000) break;\n    p = next(p);\n}\n";
        let f = flags(&[change("src/b.c", loop_before, capped)], &inv, &none, true);
        assert!(f.iter().any(|x| x.contains("iteration cap")), "{f:?}");
        assert!(flags(&[change("src/b.c", loop_before, capped)], &inv, &none, false).is_empty(), "not a hang cluster");
        assert!(test_like("test/unity/test_parse.c") && !test_like("src/parse.c"));
    }

    fn conventions() -> TestPaths {
        use ngnomes_core::domain::{TestConventions, TestExample, TestSuite};
        TestPaths::of(&TestConventions {
            suites: vec![TestSuite { name: "runtests".into(), files: vec!["tests/basic_tests.c".into(), "testparser.c".into()], dirs: vec!["tests".into()], registration: vec!["tests/Makefile.am".into(), "CMakeLists.txt".into(), "tests/runtests.c".into()], example: TestExample { file: "tests/basic_tests.c".into(), ..Default::default() }, ..Default::default() }],
            ..Default::default()
        })
    }

    #[test]
    fn existing_tests_may_only_be_added_to() {
        let inv = vec!["src/a.c".to_string(), "testparser.c".to_string()];
        let tests = conventions();
        let before = "START_TEST(test_a) {\n  assert_true(f(1) == 0);\n}\nEND_TEST\n\nvoid make(TCase *tc) {\n  tcase_add_test(tc, test_a);\n}\n";
        let appended = before.replace("void make", "START_TEST(test_b) {\n  assert_true(f(65) == -1);\n}\nEND_TEST\n\nvoid make").replace("test_a);\n", "test_a);\n  tcase_add_test(tc, test_b);\n");
        assert!(flags(&[change("tests/basic_tests.c", before, &appended)], &inv, &tests, false).is_empty());
        // The expectation of an existing test rewritten to suit the patch.
        let rewritten = before.replace("f(1) == 0", "f(1) == -1");
        let f = flags(&[change("tests/basic_tests.c", before, &rewritten)], &inv, &tests, false);
        assert!(f.len() == 1 && f[0].contains("changes or removes an existing test line (`assert_true(f(1) == 0);`)"), "{f:?}");
        // A failing test dropped from the runner.
        let dropped = before.replace("  tcase_add_test(tc, test_a);\n", "");
        assert!(flags(&[change("tests/basic_tests.c", before, &dropped)], &inv, &tests, false)[0].contains("tcase_add_test"));
        // A recorded test file outside any test directory, in the inventory or not.
        assert!(flags(&[change("testparser.c", "static int a(void) { return 0; }\n", "static int a(void) { return 1; }\n")], &inv, &tests, false)[0].contains("existing test line"));
        // A runner that lists test cases is held to the same rule.
        let runner = "int main(void) {\n  add(make_basic());\n  return run();\n}\n";
        assert!(flags(&[change("tests/runtests.c", runner, &runner.replace("  return", "  add(make_new());\n  return"))], &inv, &tests, false).is_empty());
        // The defect's own file is a source wherever it lives.
        let src = "int f(int n) {\n    return n;\n}\n";
        let fixed = src.replace("return n;", "return n < 0 ? -1 : n;");
        assert!(!flags(&[change("tests/basic_tests.c", src, &fixed)], &inv, &tests, false).is_empty());
        let full = vec!["src/a.c".to_string(), "tests/basic_tests.c".to_string()];
        assert!(screen(&[change("tests/basic_tests.c", src, &fixed)], &Scope { inventory: &full, tests: &tests, defect_files: &["tests/basic_tests.c".to_string()], hang: false }).is_empty());
    }

    #[test]
    fn build_files_change_only_to_register_a_new_test_file() {
        let inv = vec!["src/a.c".to_string()];
        let tests = conventions();
        let new_test = FileChange { path: "tests/ns_tests.c".into(), before: None, after: "START_TEST(test_ns) {}\nEND_TEST\n".into() };
        let am = "runtests_SOURCES = \\\n\tbasic_tests.c \\\n\tmisc_tests.c\n";
        let listed = am.replace("\tmisc_tests.c\n", "\tmisc_tests.c \\\n\tns_tests.c\n");
        assert!(flags(&[new_test.clone(), change("tests/Makefile.am", am, &listed)], &inv, &tests, false).is_empty(), "{:?}", flags(&[new_test.clone(), change("tests/Makefile.am", am, &listed)], &inv, &tests, false));
        let cmake = "add_executable(runtests tests/basic_tests.c)\nadd_test(NAME runtests COMMAND runtests)\n";
        let wired = format!("{cmake}add_executable(ns_tests\n    tests/ns_tests.c\n)\nadd_test(NAME ns_tests COMMAND ns_tests)\n");
        assert!(flags(&[new_test.clone(), change("CMakeLists.txt", cmake, &wired)], &inv, &tests, false).is_empty());
        // Without a new test file there is nothing to register.
        let f = flags(&[change("CMakeLists.txt", cmake, &wired)], &inv, &tests, false);
        assert!(f[0].contains("does not name a test file this patch creates"), "{f:?}");
        // Flags, unrelated lines and rewritten lines are refused even beside a real registration.
        for (bad, why) in [
            (format!("{wired}add_compile_definitions(NDEBUG)\n"), "does not name a test file"),
            (format!("{wired}target_compile_options(ns_tests PRIVATE -fno-sanitize=all)\n"), "sets build flags"),
            (format!("{wired}set(CMAKE_C_FLAGS \"-w\") # ns_tests\n"), "does not name a test file"),
            (wired.replace("COMMAND runtests)", "COMMAND true)"), "changes or removes an existing line"),
        ] {
            let f = flags(&[new_test.clone(), change("CMakeLists.txt", cmake, &bad)], &inv, &tests, false);
            assert!(f.iter().any(|x| x.contains(why)), "{why}: {f:?}");
        }
        // A list kept several to a line gains the new file's name on an
        // existing line; any other word put there is refused.
        let row = "runtests_SOURCES = basic_tests.c misc_tests.c \\\n\tlast_tests.c\n";
        let joined = row.replace("misc_tests.c \\", "misc_tests.c ns_tests.c \\");
        assert!(flags(&[new_test.clone(), change("tests/Makefile.am", row, &joined)], &inv, &tests, false).is_empty());
        for bad in [row.replace("misc_tests.c \\", "misc_tests.c ns_tests.c -DNDEBUG \\"), row.replace("basic_tests.c misc_tests.c", "basic_tests.c ns_tests.c")] {
            let f = flags(&[new_test.clone(), change("tests/Makefile.am", row, &bad)], &inv, &tests, false);
            assert!(f.iter().any(|x| x.contains("changes or removes an existing line")), "{f:?}");
        }
        // A build file the conventions do not name stays untouchable.
        assert!(flags(&[new_test, change("src/CMakeLists.txt", "a\n", "a\nns_tests\n")], &inv, &tests, false)[0].contains("build files may not be changed"));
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

    #[test]
    fn asserts_guards_and_error_exits_are_known_by_shape_not_by_a_projects_names() {
        for l in ["assert(p);", "assert (p != NULL);", "DEBUGASSERT(data);", "XML_ASSERT(n > 0);", "g_assert_true(ok);", "_Static_assert(sizeof(x) == 4, \"x\");", "static_assert(N > 0);", "BUG_ON(!p);", "WARN_ON_ONCE(len < 0);"] {
            assert!(is_assert(l), "{l}");
        }
        for l in ["x = assertion_count;", "report(\"assert failed\");", "insert(list, p);", "debug(x);"] {
            assert!(!is_assert(l), "{l}");
        }
        for l in ["if (!p)", "if(len > max) {", "} else if (n == 0) {", "}else if(x)", "else if (y) {"] {
            assert!(is_guard(l), "{l}");
        }
        for l in ["if (x) return;", "ifdef_helper(x);", "else {", "while (x)"] {
            assert!(!is_guard(l), "{l}");
        }
        for l in ["return -1;", "return NULL;", "return (NULL);", "return false;", "return Z_DATA_ERROR;", "return PROJ_OUT_OF_MEMORY;", "return EINVAL;", "goto fail;", "goto err_free;", "goto bail;", "goto done;", "throw std::bad_alloc();"] {
            assert!(is_error_return(l), "{l}");
        }
        for l in ["return 0;", "return n;", "return PROJ_OK;", "return STATUS_SUCCESS;", "return TRUE;", "goto again;", "goto retry_read;", "return len - used;"] {
            assert!(!is_error_return(l), "{l}");
        }
    }
}
