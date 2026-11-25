//! Hierarchical reachability from gcov (`--coverage` builds).
//!
//! After a run, `.gcda` files sit next to the objects. `gcov --json-format
//! --stdout` on the candidate file's `.gcda` yields executed lines; code
//! derives file / function / line reachability. Counters the image's gcov
//! cannot read (another compiler's, another gcc's) decide nothing: GCC's
//! gcov reads clang's notes as a list of no files, and `llvm-cov gcov` has
//! no JSON output. Landmark lines come from the candidate's control-flow
//! landmarks matched against the function body (models describe locations
//! by landmarks, never line numbers).

use ngnomes_core::domain::{ReachabilitySignals, ReproOutcome, RunRecord};
use serde::Deserialize;

/// Marker touched before a run; `.gcda` files newer than it belong to it.
pub const MARKER: &str = "/tmp/.ngnomes-run-marker";

/// Shell to reset coverage counters before a run.
pub fn reset_command() -> String {
    format!("find . -name '*.gcda' -type f -delete 2>/dev/null; touch {MARKER}; true")
}

/// Where the dump lands inside the container (read with `read_file`:
/// command output is tail-capped and gcov JSON for a big file exceeds it).
pub const DUMP_PATH: &str = "/tmp/ngnomes-coverage.jsonl";

/// Counter files converted beside the candidate's own.
const OTHERS: usize = 40;

/// Shell that writes the gcov JSON of the `.gcda` files written by the run
/// to [`DUMP_PATH`], one document per line; prints `NO_GCDA` or `DUMPED`.
/// A library leaves one `.gcda` per object, far more than is worth
/// converting and storing per run, so the ones for the candidate's file
/// come first (gcc names them after the *object*: `url.c.gcda`,
/// `url.gcda`, `libcurl_la-url.gcda`) and [`OTHERS`] more follow, which
/// is where a header's functions and an amalgamated unit show up. A last
/// line says whether the dump decides the file's absence: every counter
/// file was converted and the build itself has coverage notes, or the
/// build has a note of that name and this run wrote no counters for it.
/// The reproducer's own counters (it is built with coverage) say nothing
/// of the project's, and nothing is decided when gcov could not read
/// every counter file it was given: a document that names no file is a
/// compiler's counters this gcov does not read, and the candidate's file
/// may be among them.
pub fn dump_command(file: &str) -> String {
    let base = file.rsplit('/').next().unwrap_or(file);
    let stem: String = base.rsplit_once('.').map(|(s, _)| s).unwrap_or(base).chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+')).collect();
    let named = |ext: &str| if stem.is_empty() { "-false".to_string() } else { format!("\\( -name '{stem}.{ext}' -o -name '{stem}.*.{ext}' -o -name '*-{stem}.{ext}' \\)") };
    let (own, own_notes) = (named("gcda"), named("gcno"));
    format!(
        ": > {DUMP_PATH}; total=$(find . -name '*.gcda' -type f -newer {MARKER} 2>/dev/null | wc -l); \
         set -- $( {{ find . -name '*.gcda' -type f -newer {MARKER} {own} 2>/dev/null | head -8; find . -name '*.gcda' -type f -newer {MARKER} 2>/dev/null | head -{OTHERS}; }} | awk '!seen[$0]++'); \
         if [ $# -eq 0 ]; then echo NO_GCDA; exit 0; fi; unread=0; \
         for g in \"$@\"; do d=$(dirname \"$g\"); b=$(basename \"$g\"); \
           (cd \"$d\" && gcov --json-format --stdout \"$b\" 2>/dev/null | tr -d '\\n'; echo) >> {DUMP_PATH}; \
           tail -n 1 {DUMP_PATH} | grep -q '\"file\":' || unread=1; done; \
         if [ $unread -eq 0 ] && {{ {{ [ $# -ge \"$total\" ] && [ -n \"$(find . -path ./{repro} -prune -o -name '*.gcno' -type f -print 2>/dev/null | head -1)\" ]; }} || [ -n \"$(find . -path ./{repro} -prune -o -name '*.gcno' -type f {own_notes} -print 2>/dev/null | head -1)\" ]; }}; then echo '{{\"files\":[],\"decisive\":true}}' >> {DUMP_PATH}; fi; echo DUMPED",
        repro = crate::tools::REPRO_DIR
    )
}

#[derive(Debug, Deserialize)]
struct GcovJson {
    #[serde(default)]
    files: Vec<GcovFile>,
    /// The directory the unit was compiled in, which a relative source
    /// path of `files` is the compiler's in (`resolved`).
    #[serde(default)]
    current_working_directory: String,
    /// The dump's closing line: a file it does not cover did not run.
    #[serde(default)]
    decisive: bool,
}
#[derive(Debug, Deserialize)]
struct GcovFile {
    #[serde(default)]
    file: String,
    #[serde(default)]
    functions: Vec<GcovFunction>,
    #[serde(default)]
    lines: Vec<GcovLine>,
}
#[derive(Debug, Deserialize)]
struct GcovFunction {
    #[serde(default)]
    name: String,
    #[serde(default)]
    execution_count: u64,
}
#[derive(Debug, Deserialize)]
struct GcovLine {
    #[serde(default)]
    line_number: u32,
    #[serde(default)]
    count: u64,
}

/// Derive reachability for the candidate's file and function from the gcov
/// JSON. `function` is the function name, `(start, end)` its line range,
/// `landmark_lines` the lines whose execution proves the suspect state was
/// reached. `project` is the tree's source files, as relative paths: the
/// dump holds the project's counters when it names one of them outside
/// the reproducer's own directory (`ReachabilitySignals::project_counters`).
/// `workdir` is where the tree is in the container the units were compiled
/// and run in: a document's source path is read in the directory its unit
/// was compiled in, and taken relative to the tree (`resolved`). `None`
/// when the JSON is absent or unparseable (reachability unknown, not
/// "unreached").
pub fn reachability(json: &str, file: &str, function: &str, range: (u32, u32), landmark_lines: &[u32], project: &[&str], workdir: &str) -> Option<ReachabilitySignals> {
    let json = json.trim();
    if json.is_empty() || json.starts_with("NO_GCDA") {
        return None;
    }
    // One or more JSON documents (several objects' gcda, possibly
    // concatenated); pick the one that covers the candidate's file.
    let mut docs: Vec<GcovJson> = serde_json::Deserializer::from_str(json).into_iter::<GcovJson>().filter_map(|d| d.ok()).collect();
    if docs.is_empty() {
        return None;
    }
    // A unit compiled in its own directory names its source by the name
    // alone (`cd sub && cc -c utils.c`), and one built out of the tree by
    // a path from the build directory (`../src/a.c`): each is read where
    // it was compiled, so two files of one name are two files.
    for d in &mut docs {
        for f in &mut d.files {
            f.file = resolved(&f.file, &d.current_working_directory, workdir);
        }
    }
    // The same source can sit in several objects (a shared and a static
    // library, a test binary): the one that ran is the one that counts.
    // The reproducer's own sources are never the candidate's file, whatever
    // they are called, and a document that does not name the file says
    // nothing of its lines: one of another file of the tree with the same
    // name (another `utils.c`) among them, so the file is read by its path
    // (`outcome::is_file`).
    let repro = format!("{}/", crate::tools::REPRO_DIR);
    let own = |f: &GcovFile| f.file.starts_with(&repro) || f.file.starts_with(&format!("./{repro}")) || f.file.contains(&format!("/{repro}"));
    // A file of the tree the run's counters name, whatever its counts: the
    // run linked the project's instrumented code. A system header's inline
    // functions have counters in the driver's own notes, and are not it.
    let project_counters = docs.iter().flat_map(|d| d.files.iter()).any(|f| !own(f) && crate::outcome::tree_file(&f.file, project).is_some());
    let covering: Vec<&GcovFile> = docs.iter().flat_map(|d| d.files.iter()).filter(|f| !own(f) && crate::outcome::is_file(&f.file, file, project)).collect();
    let ran = |f: &&GcovFile| f.lines.iter().any(|l| l.count > 0);
    let Some(f) = covering.iter().copied().find(ran).or(covering.first().copied()) else {
        // Counters were written and none is this file's: the file did
        // not run when the dump can tell, unknown otherwise.
        return docs.iter().any(|d| d.decisive).then(|| ReachabilitySignals { known: true, lines_expected: landmark_lines.to_vec(), project_counters, ..Default::default() });
    };
    let executed: Vec<u32> = f.lines.iter().filter(|l| l.count > 0).map(|l| l.line_number).collect();
    let file_reached = !executed.is_empty();
    let mut functions_reached: Vec<String> = f.functions.iter().filter(|g| g.execution_count > 0).map(|g| g.name.clone()).collect();
    functions_reached.sort();
    functions_reached.dedup();
    let in_range = executed.iter().any(|&l| l >= range.0 && l <= range.1);
    let function_reached = functions_reached.iter().any(|n| n == function) || in_range;
    let lines_reached: Vec<u32> = landmark_lines.iter().copied().filter(|l| executed.contains(l)).collect();
    Some(ReachabilitySignals { known: true, file_reached, function_reached, functions_reached, lines_reached, lines_expected: landmark_lines.to_vec(), project_counters })
}

/// A document's source path as the tree names it: a relative path is the
/// compiler's, joined to the directory the unit was compiled in (`cwd`,
/// the document's `current_working_directory`), its `.` and `..` steps
/// read, and a path in `workdir` is taken relative to it. A relative path
/// with no directory to read it in (a gcov that records none) is left as
/// the build spelled it, and so is a path outside the work dir.
fn resolved(file: &str, cwd: &str, workdir: &str) -> String {
    let joined = if file.starts_with('/') || cwd.is_empty() { file.to_string() } else { format!("{}/{file}", cwd.trim_end_matches('/')) };
    let path = lexical(&joined);
    let root = workdir.trim_end_matches('/');
    match path.strip_prefix(root).and_then(|rest| rest.strip_prefix('/')) {
        Some(rest) if !root.is_empty() && !rest.is_empty() => rest.to_string(),
        _ => path,
    }
}

/// A path with its `.` steps and empty steps dropped and each `..` taking
/// the step before it, as far as there is one: `../` steps that lead out
/// of a relative path are kept, and `/..` is `/`.
fn lexical(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut steps: Vec<&str> = Vec::new();
    for step in path.split('/') {
        match step {
            "" | "." => {}
            ".." => match steps.last() {
                Some(&last) if last != ".." => {
                    steps.pop();
                }
                _ if absolute => {}
                _ => steps.push(".."),
            },
            step => steps.push(step),
        }
    }
    let body = steps.join("/");
    if absolute {
        format!("/{body}")
    } else {
        body
    }
}

/// Lines inside the function body (absolute line numbers) that the
/// landmark text points at: lines containing an identifier-call from the
/// landmarks (`memcpy(`, `inflate_fast(`), or a field/identifier the
/// landmarks name when no call matches. Empty when nothing matches, in
/// which case line-level reachability is not claimed.
pub fn landmark_lines(body: &str, body_start_line: u32, landmarks: &str) -> Vec<u32> {
    let calls: Vec<String> = tokens(landmarks).into_iter().filter(|t| landmarks.contains(&format!("{t}("))).collect();
    let idents: Vec<String> = tokens(landmarks).into_iter().filter(|t| t.len() >= 4 && !STOP.contains(&t.as_str())).collect();
    let mut out = Vec::new();
    for (i, line) in body.lines().enumerate() {
        let n = body_start_line + i as u32;
        let hit = calls.iter().any(|c| line.contains(&format!("{c}(")));
        if hit {
            out.push(n);
        }
    }
    if out.is_empty() && !idents.is_empty() {
        for (i, line) in body.lines().enumerate() {
            let n = body_start_line + i as u32;
            let hits = idents.iter().filter(|t| contains_ident(line, t)).count();
            if hits >= 2 || (hits == 1 && idents.len() == 1) {
                out.push(n);
            }
        }
    }
    out.truncate(12);
    out
}

const STOP: &[&str] = &["after", "before", "then", "else", "branch", "loop", "when", "where", "with", "that", "this", "into", "from", "call", "called", "returns", "return", "which", "while", "inside", "block", "case", "first", "second", "function", "statement", "line", "lines", "check", "without", "being", "value", "values", "size", "length", "bytes", "null", "true", "false", "sizeof"];

fn tokens(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if t.is_empty() || t.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if !out.iter().any(|o| o == t) {
            out.push(t.to_string());
        }
    }
    out
}

fn contains_ident(line: &str, ident: &str) -> bool {
    line.match_indices(ident).any(|(i, _)| {
        let before = line[..i].chars().next_back().map(|c| c.is_ascii_alphanumeric() || c == '_').unwrap_or(false);
        let after = line[i + ident.len()..].chars().next().map(|c| c.is_ascii_alphanumeric() || c == '_').unwrap_or(false);
        !before && !after
    })
}

/// What a run showed, as its diagnostic reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Showed {
    /// No signal fired.
    Nothing,
    /// A signal that is not the reproduction: another class, place or kind.
    Other,
    /// The run matched the prediction.
    Match,
}

impl Showed {
    pub fn of(run: &RunRecord) -> Showed {
        if run.matched_expected {
            Showed::Match
        } else if run.outcome == ReproOutcome::NotReproduced {
            Showed::Nothing
        } else {
            Showed::Other
        }
    }
}

/// Feedback text for the agent (SyzHarness-style diagnostic): how far the
/// run got, and what to change only where it fell short. A run that
/// matched is told what coverage saw and nothing it should change; one
/// that raised another signal is not told that none fired.
pub fn diagnose(r: &ReachabilitySignals, file: &str, function: &str, showed: Showed) -> String {
    let matched = showed == Showed::Match;
    if !r.known {
        return "reachability: unknown (no coverage data for this run — the process may have died before flushing counters, or the file is not compiled with --coverage)".into();
    }
    if !r.file_reached {
        if matched {
            return format!("reachability: coverage does not show {file} executing.");
        }
        return format!("reachability: {file} was NEVER executed. The reproducer does not reach the right code at all: check initialisation, which API/entry you call, and whether this file is linked into what you run.");
    }
    if !r.function_reached {
        let sample: Vec<&str> = r.functions_reached.iter().take(8).map(|s| s.as_str()).collect();
        let ran = if sample.is_empty() { "(none recorded)".to_string() } else { sample.join(", ") };
        if matched {
            return format!("reachability: {file} executed, and coverage does not show {function}() executing. Functions that did run: {ran}");
        }
        return format!("reachability: {file} executed but {function}() was NOT: wrong call, flags, mode or object state. Functions that did run: {ran}");
    }
    if r.lines_expected.is_empty() {
        return format!("reachability: {function}() executed (no landmark lines could be located to check further).");
    }
    if r.lines_reached.is_empty() {
        if matched {
            return format!("reachability: {function}() executed; none of the landmark lines ({}) did.", fmt_lines(&r.lines_expected));
        }
        return format!("reachability: {function}() executed but none of the landmark lines ({}) did: the state constraints that lead to the suspect operation are not met — adjust sizes, flags, sequence or contents.", fmt_lines(&r.lines_expected));
    }
    let ran = format!("reachability: {function}() executed and landmark lines {} ran (of {})", fmt_lines(&r.lines_reached), fmt_lines(&r.lines_expected));
    match showed {
        Showed::Match => format!("{ran}."),
        Showed::Other => format!("{ran}; the suspect operation executes, and the signal the run raised is not the predicted one (the prediction check says why)."),
        Showed::Nothing => format!("{ran}; the suspect operation executes but no signal fired — the triggering values/boundary are not yet right."),
    }
}

fn fmt_lines(v: &[u32]) -> String {
    v.iter().map(|l| l.to_string()).collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = r#"{"format_version":"2","gcc_version":"13.2.0","files":[{"file":"src/inflate.c","functions":[{"name":"inflate","start_line":600,"end_line":1300,"execution_count":1},{"name":"inflateReset","execution_count":0}],"lines":[{"line_number":601,"count":1},{"line_number":650,"count":3},{"line_number":700,"count":0}]}]}"#;

    /// The tree's source files, as the facts list them.
    const PROJECT: &[&str] = &["src/inflate.c", "src/other.c", "src/pkt.c"];

    /// The dump holds the project's counters when it names a file of the
    /// tree outside the reproducer's directory, by whatever path the build
    /// gave gcov. A run linked against a build without the variant's
    /// coverage writes counters for the driver and the shim alone: its
    /// word that the project's file never ran is the link's, not the
    /// run's. A system header's inline functions in the driver's own notes
    /// are not the project's either.
    #[test]
    fn the_dump_holds_the_projects_counters_only_where_it_names_a_file_of_the_tree() {
        let doc = |file: &str| format!(r#"{{"files":[{{"file":"{file}","functions":[],"lines":[{{"line_number":3,"count":1}}]}}]}}"#);
        let decisive = "{\"files\":[],\"decisive\":true}";
        // The driver, the shim and a system header: decisive, and the candidate's file is absent.
        let plain = format!("{}\n{}\n{}\n{decisive}\n", doc(".ngnomes-repro/repro.c"), doc("./.ngnomes-repro/ngnomes_shim.c"), doc("/usr/include/x86_64-linux-gnu/bits/stdio2.h"));
        let r = reachability(&plain, "src/inflate.c", "inflate", (600, 1300), &[650], PROJECT, "/work").unwrap();
        assert!(r.known && !r.file_reached && !r.project_counters, "{r:?}");
        // Another unit of the tree, named from a build directory outside it: the project's code was linked.
        let other = format!("{}\n{}\n{decisive}\n", doc(".ngnomes-repro/repro.c"), doc("../../../src/other.c"));
        let r = reachability(&other, "src/inflate.c", "inflate", (600, 1300), &[650], PROJECT, "/work").unwrap();
        assert!(r.known && !r.file_reached && r.project_counters, "{r:?}");
        // The candidate's own file, by an absolute path in the work dir.
        let own = JSON.replace("\"src/inflate.c\"", "\"/work/src/inflate.c\"");
        let r = reachability(&own, "src/inflate.c", "inflate", (600, 1300), &[650], PROJECT, "/work").unwrap();
        assert!(r.function_reached && r.project_counters, "{r:?}");
        // With no list of the tree's files nothing is the project's.
        assert!(!reachability(JSON, "src/inflate.c", "inflate", (600, 1300), &[650], &[], "/work").unwrap().project_counters);
    }

    #[test]
    fn reachability_levels_are_derived_from_counts() {
        let r = reachability(JSON, "src/inflate.c", "inflate", (600, 1300), &[650, 700], PROJECT, "/work").unwrap();
        assert!(r.known && r.file_reached && r.function_reached);
        assert_eq!(r.functions_reached, vec!["inflate"]);
        assert_eq!(r.lines_reached, vec![650]);
        assert_eq!(r.lines_expected, vec![650, 700]);
        let r = reachability(JSON, "src/inflate.c", "inflateReset", (1400, 1450), &[], PROJECT, "/work").unwrap();
        assert!(r.file_reached && !r.function_reached);
        assert!(reachability("NO_GCDA\n", "a.c", "f", (1, 2), &[], PROJECT, "/work").is_none());
        assert!(reachability("", "a.c", "f", (1, 2), &[], PROJECT, "/work").is_none());
        assert!(reachability("garbage", "a.c", "f", (1, 2), &[], PROJECT, "/work").is_none());
        // Several documents, one per object; the right file is picked.
        let other = r#"{"files":[{"file":"src/other.c","functions":[],"lines":[{"line_number":1,"count":1}]}]}"#;
        let r = reachability(&format!("{other}\n{JSON}\n"), "src/inflate.c", "inflate", (600, 1300), &[650], PROJECT, "/work").unwrap();
        assert_eq!(r.lines_reached, vec![650]);
        let r = reachability(&format!("{other}{JSON}"), "src/inflate.c", "inflate", (600, 1300), &[650], PROJECT, "/work").unwrap();
        assert_eq!(r.lines_reached, vec![650], "concatenated documents");
        assert!(reachability(&format!("{other}\n{other}\n"), "src/inflate.c", "inflate", (600, 1300), &[], PROJECT, "/work").is_none(), "ambiguous: no doc for the file");
        // The dump says it can tell: the file was not in this run.
        let r = reachability(&format!("{other}\n{other}\n{{\"files\":[],\"decisive\":true}}\n"), "src/inflate.c", "inflate", (600, 1300), &[650], PROJECT, "/work").unwrap();
        assert!(r.known && !r.file_reached && !r.function_reached && r.lines_expected == vec![650]);
        // Two objects hold the file; the one that ran is read.
        let idle = JSON.replace("\"execution_count\":1", "\"execution_count\":0").replace("\"count\":1", "\"count\":0").replace("\"count\":3", "\"count\":0");
        let r = reachability(&format!("{idle}\n{JSON}\n"), "src/inflate.c", "inflate", (600, 1300), &[650], PROJECT, "/work").unwrap();
        assert!(r.function_reached, "{r:?}");
        let cmd = dump_command("lib/urlapi.c");
        assert!(cmd.contains("-name 'urlapi.gcda' -o -name 'urlapi.*.gcda'") && cmd.contains("-name 'urlapi.*.gcno'"), "{cmd}");
    }

    /// The candidate's counters are its own file's, by path: another file
    /// of the tree with the same name (a run links both `utils.c`) says
    /// nothing of the candidate's lines, in whatever order the dump lists
    /// them. A document whose path names no file of the tree is the
    /// candidate's where the two paths end one another.
    #[test]
    fn the_candidates_counters_are_its_own_files_not_a_namesakes() {
        let doc = |file: &str, lines: &[(u32, u64)]| format!(r#"{{"files":[{{"file":"{file}","functions":[],"lines":[{}]}}]}}"#, lines.iter().map(|(l, c)| format!(r#"{{"line_number":{l},"count":{c}}}"#)).collect::<Vec<_>>().join(","));
        let project: &[&str] = &["libavcodec/utils.c", "libavformat/utils.c"];
        // The candidate's file never ran; the other utils.c ran lines 120 and 130 of its own.
        let codec = doc("libavcodec/utils.c", &[(120, 1), (130, 1)]);
        let format = doc("libavformat/utils.c", &[(120, 0), (130, 0)]);
        for dump in [format!("{codec}\n{format}\n"), format!("{format}\n{codec}\n")] {
            let r = reachability(&dump, "libavformat/utils.c", "ff_read_frame", (100, 140), &[130], project, "/work").unwrap();
            assert!(r.known && !r.file_reached && !r.function_reached && r.lines_reached.is_empty(), "{r:?}");
        }
        // The candidate's file ran line 130; the other, listed first, ran line 10 alone.
        let dump = format!("{}\n{}\n", doc("../../libavcodec/utils.c", &[(10, 1)]), doc("/work/libavformat/utils.c", &[(130, 1)]));
        let r = reachability(&dump, "libavformat/utils.c", "ff_read_frame", (100, 140), &[130], project, "/work").unwrap();
        assert!(r.function_reached && r.lines_reached == vec![130], "{r:?}");
        // Named by the file's name alone, with no directory to read it in
        // (a gcov that records none): the candidate's, the two paths
        // ending one another.
        let r = reachability(&doc("utils.c", &[(130, 1)]), "libavformat/utils.c", "ff_read_frame", (100, 140), &[130], project, "/work").unwrap();
        assert!(r.function_reached, "{r:?}");
    }

    /// A unit compiled in its own directory names its source by the name
    /// alone, and gcov records the directory it was compiled in: each
    /// document's path is read there, and taken relative to the work dir.
    /// Two `utils.c` compiled in two directories are two files, whichever
    /// of them never ran; a bare `xpath.c` compiled in a subdirectory is
    /// that subdirectory's, never the file of that name at the top of the
    /// tree; a driver compiled in the reproducer's directory is the
    /// reproducer's, whatever it is called; and a path from a build
    /// directory is read through its `..` steps.
    #[test]
    fn a_documents_path_is_read_in_the_directory_its_unit_was_compiled_in() {
        let doc = |cwd: &str, file: &str, lines: &[(u32, u64)]| {
            let lines: Vec<String> = lines.iter().map(|(l, c)| format!(r#"{{"line_number":{l},"count":{c}}}"#)).collect();
            format!(r#"{{"format_version":"2","current_working_directory":"{cwd}","data_file":"x.gcda","files":[{{"file":"{file}","functions":[],"lines":[{}]}}]}}"#, lines.join(","))
        };
        let decisive = "{\"files\":[],\"decisive\":true}";
        // Two `utils.c`, each compiled in its own directory: one ran lines 120 and 130, the other never ran.
        let project: &[&str] = &["libavcodec/utils.c", "libavformat/utils.c"];
        let codec = doc("/work/libavcodec", "utils.c", &[(120, 1), (130, 1)]);
        let format = doc("/work/libavformat", "utils.c", &[(120, 0), (130, 0)]);
        for dump in [format!("{codec}\n{format}\n"), format!("{format}\n{codec}\n")] {
            let r = reachability(&dump, "libavformat/utils.c", "read_frame", (100, 140), &[130], project, "/work").unwrap();
            assert!(r.known && !r.file_reached && !r.function_reached && r.lines_reached.is_empty() && r.project_counters, "{r:?}");
            let r = reachability(&dump, "libavcodec/utils.c", "codec_util", (100, 140), &[130], project, "/work").unwrap();
            assert!(r.function_reached && r.lines_reached == vec![130], "{r:?}");
        }
        // A bare `xpath.c` compiled in `fuzz/`, and the file of that name at the top of the tree.
        let project: &[&str] = &["xpath.c", "fuzz/xpath.c"];
        let fuzz = doc("/work/fuzz", "xpath.c", &[(10, 1)]);
        let r = reachability(&format!("{fuzz}\n{decisive}\n"), "xpath.c", "eval_path", (1, 40), &[10], project, "/work").unwrap();
        assert!(r.known && !r.file_reached && r.project_counters, "the subdirectory's counters are not the top-level file's: {r:?}");
        let r = reachability(&format!("{fuzz}\n{decisive}\n"), "fuzz/xpath.c", "fuzz_one", (1, 40), &[10], project, "/work").unwrap();
        assert!(r.function_reached && r.lines_reached == vec![10], "{r:?}");
        let top = doc("/work", "xpath.c", &[(10, 0), (20, 1)]);
        for dump in [format!("{fuzz}\n{top}\n"), format!("{top}\n{fuzz}\n")] {
            let r = reachability(&dump, "xpath.c", "eval_path", (1, 40), &[10], project, "/work").unwrap();
            assert!(r.file_reached && r.lines_reached.is_empty(), "the top-level file's own counters: {r:?}");
        }
        // A driver compiled in the reproducer's directory is the reproducer's.
        let driver = doc(&format!("/work/{}", crate::tools::REPRO_DIR), "pkt.c", &[(9, 1)]);
        let r = reachability(&format!("{driver}\n{decisive}\n"), "src/pkt.c", "pkt_parse", (1, 20), &[9], PROJECT, "/work").unwrap();
        assert!(r.known && !r.file_reached && !r.project_counters, "{r:?}");
        // A path from a build directory, and a work dir of another name, as the host backend has.
        let r = reachability(&doc("/work/build", "../src/./pkt.c", &[(9, 1)]), "src/pkt.c", "pkt_parse", (1, 20), &[9], PROJECT, "/work").unwrap();
        assert!(r.function_reached && r.lines_reached == vec![9] && r.project_counters, "{r:?}");
        let project: &[&str] = &["libavcodec/utils.c", "libavformat/utils.c"];
        let r = reachability(&format!("{}\n{}\n", doc("/home/u/tree/libavcodec", "utils.c", &[(130, 1)]), doc("/home/u/tree/libavformat/", "utils.c", &[(130, 0)])), "libavformat/utils.c", "read_frame", (100, 140), &[130], project, "/home/u/tree/").unwrap();
        assert!(!r.file_reached && r.project_counters, "{r:?}");
        assert_eq!((resolved("utils.c", "/work/a", "/work"), resolved("/work/a/../b/c.c", "/elsewhere", "/work"), resolved("x.c", "/opt/build", "/work"), resolved("../x.c", "", "/work")), ("a/utils.c".to_string(), "b/c.c".to_string(), "/opt/build/x.c".to_string(), "../x.c".to_string()));
    }

    #[test]
    fn landmarks_map_to_body_lines_by_calls_then_identifiers() {
        let body = "int f(char *p, size_t n) {\n    if (n > 4)\n        memcpy(p, src, n);\n    state->head->extra_len = len;\n    return 0;\n}";
        assert_eq!(landmark_lines(body, 10, "in the if branch after the size check, the memcpy() into p"), vec![12]);
        assert_eq!(landmark_lines(body, 10, "the write to state->head->extra_len after the length computation"), vec![13]);
        assert!(landmark_lines(body, 10, "something unrelated entirely").is_empty());
    }

    #[test]
    fn diagnostics_name_the_missing_level() {
        let silent = Showed::Nothing;
        let unknown = ReachabilitySignals::default();
        assert!(diagnose(&unknown, "a.c", "f", silent).contains("unknown"));
        let r = ReachabilitySignals { known: true, ..Default::default() };
        assert!(diagnose(&r, "a.c", "f", silent).contains("NEVER executed"));
        let r = ReachabilitySignals { known: true, file_reached: true, functions_reached: vec!["g".into()], ..Default::default() };
        assert!(diagnose(&r, "a.c", "f", silent).contains("f() was NOT"));
        let r = ReachabilitySignals { known: true, file_reached: true, function_reached: true, lines_expected: vec![5], ..Default::default() };
        assert!(diagnose(&r, "a.c", "f", silent).contains("none of the landmark lines"));
        let r = ReachabilitySignals { known: true, file_reached: true, function_reached: true, lines_expected: vec![5], lines_reached: vec![5], ..Default::default() };
        assert!(diagnose(&r, "a.c", "f", silent).contains("no signal fired"));
        // A run that matched is told what coverage saw, and nothing it should change.
        let matched = diagnose(&r, "a.c", "f", Showed::Match);
        assert_eq!(matched, "reachability: f() executed and landmark lines 5 ran (of 5).");
        for r in [
            ReachabilitySignals { known: true, ..Default::default() },
            ReachabilitySignals { known: true, file_reached: true, ..Default::default() },
            ReachabilitySignals { known: true, file_reached: true, function_reached: true, lines_expected: vec![5], ..Default::default() },
        ] {
            let said = diagnose(&r, "a.c", "f", Showed::Match);
            assert!(!said.contains("NEVER") && !said.contains("NOT") && !said.contains("adjust") && !said.contains("check initialisation"), "{said}");
        }
        // One that raised another signal is not told that none fired.
        let other = diagnose(&r, "a.c", "f", Showed::Other);
        assert!(!other.contains("no signal fired") && other.contains("is not the predicted one"), "{other}");
        let run = |matched: bool, outcome: ReproOutcome| RunRecord { matched_expected: matched, outcome, ..Default::default() };
        assert_eq!((Showed::of(&run(true, ReproOutcome::SanitizerError)), Showed::of(&run(false, ReproOutcome::SanitizerError)), Showed::of(&run(false, ReproOutcome::NotReproduced))), (Showed::Match, Showed::Other, Showed::Nothing));
        assert!(dump_command("src/inflate.c").contains("-newer") && dump_command("x").contains(DUMP_PATH) && reset_command().contains("touch"));
    }

    /// The dump's closing line decides a file's absence only for a build
    /// that has coverage notes of its own: the reproducer's counters (it is
    /// always built with coverage) are no evidence about the project's, and
    /// with no gcov that reads every counter file converted nothing is
    /// decided. Run in the shell, with the container's paths moved into a
    /// temporary directory and a PATH that holds only the tools the dump
    /// uses and, when asked, a stand-in for gcov.
    #[test]
    fn the_dump_decides_nothing_for_a_build_without_coverage_notes() {
        use std::fs;
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::path::Path;
        let dir = std::env::temp_dir().join(format!("ngnomes-dump-{}", uuid::Uuid::new_v4()));
        let (tree, tools, with_gcov, unreadable, llvm) = (dir.join("tree"), dir.join("tools"), dir.join("gcov"), dir.join("unreadable"), dir.join("llvm"));
        for d in [&tree.join(crate::tools::REPRO_DIR), &tree.join("src"), &tools, &with_gcov, &unreadable, &llvm] {
            fs::create_dir_all(d).unwrap();
        }
        for t in ["find", "awk", "wc", "head", "dirname", "basename", "tr", "tail", "grep"] {
            let Some(p) = ["/usr/bin", "/bin"].iter().map(|d| Path::new(d).join(t)).find(|p| p.exists()) else { return };
            symlink(p, tools.join(t)).unwrap();
        }
        let script = |path: &Path, body: &str| {
            fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        script(&with_gcov.join("gcov"), "echo '{\"files\":[{\"file\":\".ngnomes-repro/pkt.c\",\"functions\":[],\"lines\":[{\"line_number\":9,\"count\":1}]}]}'");
        // What GCC's gcov prints for counters of a compiler it does not read (clang's).
        script(&unreadable.join("gcov"), "echo \"{\\\"format_version\\\": \\\"2\\\", \\\"current_working_directory\\\": \\\"\\\", \\\"data_file\\\": \\\"$1\\\", \\\"files\\\": []}\"");
        // `llvm-cov gcov` has no JSON output.
        script(&llvm.join("llvm-cov"), "echo \"llvm-cov gcov: Unknown command line argument '--json-format'\" >&2; exit 1");
        let (marker, dump) = (dir.join("marker"), dir.join("dump.jsonl"));
        let cmd = dump_command("src/pkt.c").replace(MARKER, marker.to_str().unwrap()).replace(DUMP_PATH, dump.to_str().unwrap());
        let run_writing = |gcov: Option<&Path>, counters: &[&str]| -> String {
            fs::write(&marker, "").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            // The reproducer's counters, written by the run after the marker.
            fs::write(tree.join(crate::tools::REPRO_DIR).join("repro.gcno"), "").unwrap();
            fs::write(tree.join(crate::tools::REPRO_DIR).join("repro.gcda"), "").unwrap();
            for c in counters {
                fs::write(tree.join(c), "").unwrap();
            }
            let path = match gcov {
                Some(g) => format!("{}:{}", g.display(), tools.display()),
                None => tools.display().to_string(),
            };
            let out = std::process::Command::new("/bin/sh").arg("-c").arg(&cmd).current_dir(&tree).env("PATH", path).output().unwrap();
            assert!(String::from_utf8_lossy(&out.stdout).contains("DUMPED"), "{out:?}");
            fs::read_to_string(&dump).unwrap()
        };
        let run = |gcov: Option<&Path>| run_writing(gcov, &[]);
        // Only the reproducer has notes: nothing is decided.
        let d = run(Some(&with_gcov));
        assert!(!d.contains("decisive"), "{d}");
        assert!(reachability(&d, "src/pkt.c", "pkt_parse", (1, 20), &[9], PROJECT, "/work").is_none());
        // The file's own note, and no counters for it from this run: it did not run.
        fs::write(tree.join("src/pkt.gcno"), "").unwrap();
        let d = run(Some(&with_gcov));
        assert!(reachability(&d, "src/pkt.c", "pkt_parse", (1, 20), &[9], PROJECT, "/work").is_some_and(|r| r.known && !r.file_reached), "{d}");
        // ... unless no gcov could read what the run wrote.
        assert!(!run(None).contains("decisive"));
        // Counters a gcov reads as no files (another compiler's): the
        // candidate's file may be among them, and nothing is decided.
        let d = run_writing(Some(&unreadable), &["src/pkt.gcda"]);
        assert!(!d.contains("decisive") && d.contains("\"files\": []"), "{d}");
        assert!(reachability(&d, "src/pkt.c", "pkt_parse", (1, 20), &[9], PROJECT, "/work").is_none(), "unknown, never \"not executed\": {d}");
        // An image with only llvm-cov has nothing that writes the JSON.
        assert!(!run_writing(Some(&llvm), &["src/pkt.gcda"]).contains("decisive"));
        fs::remove_file(tree.join("src/pkt.gcda")).unwrap();
        // Another unit's note, every counter file converted: decided too.
        fs::remove_file(tree.join("src/pkt.gcno")).unwrap();
        fs::write(tree.join("src/other.gcno"), "").unwrap();
        assert!(run(Some(&with_gcov)).contains("decisive"));
        let _ = fs::remove_dir_all(&dir);
    }
}
