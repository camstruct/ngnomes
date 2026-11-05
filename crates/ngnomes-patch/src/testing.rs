//! Test conventions: once per tree, a main-tier agent studies how the
//! project writes, organises and wires its tests, so that a regression
//! test lands where a maintainer would put it. The record is evidence,
//! not opinion: every path it names exists and every example is quoted
//! from its file, or the submission is refused. Cached by tree hash and
//! by the content of the files it names (tests may sit outside a
//! targeted inventory).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::fs_tools::{confine, GrepTree, ListDir, ReadFile};
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{now, BuildProfile, SourceInventory, TestConventions, TestExample, TestSuite};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::ledger::LedgeredLlm;
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_SUITES: usize = 8;

/// Where the project's tests live, as the conventions record names them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestPaths {
    files: Vec<String>,
    dirs: Vec<String>,
    registration: Vec<String>,
}

impl TestPaths {
    pub fn of(conv: &TestConventions) -> Self {
        let mut p = Self::default();
        for s in &conv.suites {
            p.files.extend(s.files.iter().cloned());
            p.files.push(s.example.file.clone());
            p.dirs.extend(s.dirs.iter().cloned());
            p.registration.extend(s.registration.iter().cloned());
        }
        p.files.retain(|f| !f.is_empty());
        for v in [&mut p.files, &mut p.dirs, &mut p.registration] {
            v.sort();
            v.dedup();
        }
        p
    }

    /// A test source or data file of a recorded suite.
    pub fn recorded(&self, path: &str) -> bool {
        self.files.iter().any(|f| f == path) || self.dirs.iter().any(|d| path.strip_prefix(d.as_str()).map(|rest| rest.starts_with('/')).unwrap_or(false))
    }

    /// A test file: recorded, or test-like by its name (projects whose
    /// conventions are unknown, and standalone drivers).
    pub fn is_test(&self, path: &str) -> bool {
        self.recorded(path) || crate::screen::test_like(path)
    }

    /// A build or runner file a new test file is listed in.
    pub fn is_registration(&self, path: &str) -> bool {
        self.registration.iter().any(|f| f == path)
    }

    /// Where a test may go, for refusals.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.files.is_empty() {
            parts.push(format!("append to {}", self.files.join(", ")));
        }
        if !self.dirs.is_empty() {
            parts.push(format!("new files under {}", self.dirs.iter().map(|d| format!("{d}/")).collect::<Vec<_>>().join(", ")));
        }
        parts.join("; ")
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ConventionsJson {
    suites: Vec<SuiteJson>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    notes: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SuiteJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    name: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    kind: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    covers: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    files: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    dirs: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    add_test: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    new_file: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    registration: Vec<String>,
    example: ExampleJson,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ExampleJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    file: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    name: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    snippet: String,
}

fn clean(path: &str) -> String {
    path.trim().trim_start_matches("./").trim_end_matches('/').to_string()
}

fn squeeze(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Does `path` exist under the root as a file (or a directory)?
fn exists(root: &Path, path: &str, dir: bool) -> bool {
    !path.is_empty() && path != "." && confine(root, path).map(|(full, _)| if dir { full.is_dir() } else { full.is_file() }).unwrap_or(false)
}

/// A submission checked against the tree.
struct Checked {
    /// Suites the tree bears out in every respect.
    suites: Vec<TestSuite>,
    /// Everything the tree contradicts, so one resubmission can fix it all.
    problems: Vec<String>,
    notes: String,
}

fn check(root: &Path, j: ConventionsJson) -> Checked {
    let mut all = Vec::new();
    let mut suites = Vec::new();
    if j.suites.len() > MAX_SUITES {
        all.push(format!("{} suites: record at most {MAX_SUITES}, the ones a bug fix would add a test to", j.suites.len()));
    }
    for (i, s) in j.suites.into_iter().take(MAX_SUITES).enumerate() {
        let mut problems = Vec::new();
        let label = if s.name.trim().is_empty() { format!("suite {}", i + 1) } else { s.name.trim().to_string() };
        if s.name.trim().is_empty() {
            problems.push(format!("{label}: name is empty"));
        }
        let files: Vec<String> = s.files.iter().map(|p| clean(p)).filter(|p| !p.is_empty()).collect();
        let dirs: Vec<String> = s.dirs.iter().map(|p| clean(p)).filter(|p| !p.is_empty()).collect();
        let registration: Vec<String> = s.registration.iter().map(|p| clean(p)).filter(|p| !p.is_empty()).collect();
        for f in &files {
            if !exists(root, f, false) {
                problems.push(format!("{label}: `{f}` is not a file in the tree"));
            }
        }
        for f in &registration {
            if !exists(root, f, false) {
                problems.push(format!("{label}: registration entry `{f}` is not a file in the tree; give paths only and describe the wiring in new_file"));
            }
        }
        for d in &dirs {
            if d == "." {
                problems.push(format!("{label}: the project root cannot be a test directory; list the test files in `files` instead"));
            } else if !exists(root, d, true) {
                problems.push(format!("{label}: `{d}` is not a directory in the tree"));
            }
        }
        if files.is_empty() && dirs.is_empty() {
            problems.push(format!("{label}: name the test files (`files`) or the test directories (`dirs`)"));
        }
        if s.add_test.trim().len() < 20 {
            problems.push(format!("{label}: add_test must say exactly how a test is appended (shape, naming, registration)"));
        }
        let example_file = clean(&s.example.file);
        let snippet = squeeze(&s.example.snippet);
        let in_suite = files.iter().any(|f| f == &example_file) || dirs.iter().any(|d| example_file.strip_prefix(d.as_str()).map(|r| r.starts_with('/')).unwrap_or(false));
        if !exists(root, &example_file, false) {
            problems.push(format!("{label}: example.file `{example_file}` is not a file in the tree"));
        } else if !in_suite {
            problems.push(format!("{label}: example.file `{example_file}` is not one of the suite's files or under its dirs"));
        } else {
            // A quote of a few characters proves nothing unless it is the
            // whole test: a data-driven test can be a two-line file.
            let text = squeeze(&confine(root, &example_file).ok().and_then(|(full, _)| std::fs::read_to_string(full).ok()).unwrap_or_default());
            if snippet.is_empty() || (snippet.len() < 30 && text != snippet) {
                problems.push(format!("{label}: example.snippet must quote one whole existing test from {example_file}"));
            } else if !text.contains(&snippet) {
                problems.push(format!("{label}: example.snippet does not occur in {example_file}; copy an existing test verbatim from read_file output"));
            }
        }
        if !problems.is_empty() {
            all.append(&mut problems);
            continue;
        }
        suites.push(TestSuite {
            name: s.name.trim().to_string(),
            kind: s.kind.trim().to_string(),
            covers: s.covers.trim().to_string(),
            files,
            dirs,
            add_test: s.add_test.trim().to_string(),
            new_file: s.new_file.trim().to_string(),
            registration,
            example: TestExample { file: example_file, name: s.example.name.trim().to_string(), snippet: s.example.snippet.trim_matches('\n').to_string() },
        });
    }
    Checked { suites, problems: all, notes: j.notes }
}

struct Submit {
    root: std::path::PathBuf,
    /// The last record that was refused, so a run that ends on a refusal
    /// keeps the suites the tree bears out.
    refused: Arc<Mutex<Option<Value>>>,
}

#[async_trait]
impl Tool for Submit {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_test_conventions".into(),
            description: "Finish with the project's test suites. Refused unless every path exists in the tree and every example.snippet is quoted from its file. Submit an empty `suites` list (and say why in notes) only if the tree has no tests.".into(),
            parameters: json!({"type":"object","properties":{
                "suites":{"type":"array","items":{"type":"object","properties":{
                    "name":{"type":"string","description":"the suite's own name (runner program, ctest name, directory)"},
                    "kind":{"type":"string","description":"e.g. C unit tests registered in a runner; golden files; shell script"},
                    "covers":{"type":"string","description":"which source files, features and kinds of defect are tested here"},
                    "files":{"type":"array","items":{"type":"string"},"description":"existing test sources a new test is appended to, relative to the root"},
                    "dirs":{"type":"array","items":{"type":"string"},"description":"directories holding the suite's tests and test data (never the project root: list root-level test sources in files)"},
                    "add_test":{"type":"string","description":"exactly how a test is appended to an existing file: shape, naming, where it is registered, helpers and assertion macros, what every test must do"},
                    "new_file":{"type":"string","description":"when the project adds a new test file instead, how it is named and how it is wired in; empty if tests are only ever appended"},
                    "registration":{"type":"array","items":{"type":"string"},"description":"paths (only paths) of the build and runner files a NEW test file must be listed in; say how in new_file"},
                    "example":{"type":"object","properties":{
                        "file":{"type":"string"},
                        "name":{"type":"string"},
                        "snippet":{"type":"string","description":"one short existing test, copied verbatim from `file`, which must be one of the suite's files or under its dirs"}},
                        "required":["file","snippet"]}},
                    "required":["name","covers","add_test","example"]}},
                "notes":{"type":"string"}},
                "required":["suites"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let j: ConventionsJson = match serde_json::from_value(args.clone()) {
            Ok(j) => j,
            Err(e) => return Ok(ToolResult::error(format!("does not match the schema: {e}"))),
        };
        let checked = check(&self.root, j);
        if checked.problems.is_empty() {
            return Ok(ToolResult::finish("recorded", args));
        }
        *self.refused.lock().unwrap() = Some(args);
        Ok(ToolResult::error(format!("the tree contradicts this record; correct these and submit again:\n{}", checked.problems.join("\n"))))
    }
}

fn file_hash(root: &Path, path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(root.join(path)).ok()?;
    Some(Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect())
}

fn fingerprint(root: &Path, suites: &[TestSuite]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for s in suites {
        for f in s.files.iter().chain(s.registration.iter()).chain(std::iter::once(&s.example.file)) {
            if let Some(h) = file_hash(root, f) {
                out.insert(f.clone(), h);
            }
        }
    }
    out
}

/// A cached record still describes this tree: it was submitted, and the
/// files and directories it names are unchanged.
fn still_valid(root: &Path, t: &TestConventions) -> bool {
    t.known() && t.fingerprint.iter().all(|(f, h)| file_hash(root, f).as_ref() == Some(h)) && t.suites.iter().all(|s| s.dirs.iter().all(|d| root.join(d).is_dir()))
}

/// Mine (or reuse) the test conventions of this tree. `areas` are the
/// source files the scan is about to patch. Never fails the layer: without
/// a submission the record is empty and regression tests are best-effort.
pub async fn ensure(ctx: &LayerContext, inventory: &Arc<SourceInventory>, profile: &BuildProfile, areas: &[String]) -> Result<(TestConventions, bool)> {
    let root = ctx.scope.root.clone();
    let hash = crate::semantics::tree_hash(&root, inventory);
    if let Some(t) = ctx.store.cached_test_conventions(&hash)?.filter(|t| still_valid(&root, t)) {
        ctx.store.put_test_conventions(ctx.scan, t.clone())?;
        return Ok((t, true));
    }
    let refused: Arc<Mutex<Option<Value>>> = Arc::default();
    let tools: Vec<Arc<dyn Tool>> = vec![Arc::new(ListDir { root: root.clone() }), Arc::new(ReadFile { root: root.clone() }), Arc::new(GrepTree { root: root.clone() }), Arc::new(Submit { root: root.clone(), refused: Arc::clone(&refused) })];
    let cfg = &ctx.config.patch;
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(LedgeredLlm::new(ctx.clone(), Tier::Main, cfg.max_tokens_per_cluster));
    let agent = AgentLoop::new(llm, tools, AgentConfig { max_steps: cfg.tests_max_steps, ..AgentConfig::default() }.nudged(2).labelled("test conventions").observed(ctx.agent_observer()).steered(ctx.agent_steering()));
    let task = crate::prompts::tests_task(&root, inventory, profile, areas);
    let mut record = TestConventions { id: uuid::Uuid::new_v4(), tree_hash: hash, model: ctx.config.llm.model_for(Tier::Main), created_at: now(), ..Default::default() };
    let outcome = agent.run(crate::prompts::TESTS_SYSTEM, &task).await;
    let (finished, ended) = match outcome {
        Ok(run) => match run.outcome {
            AgentOutcome::Finished(v) => (Some(v), String::new()),
            _ => (None, "the test-conventions agent ended without submitting".to_string()),
        },
        Err(e) => (None, format!("test conventions unavailable: {e}")),
    };
    // A run that ended on a refused record still learned the suites the
    // tree bears out; the rest is dropped and named.
    let salvaged = finished.is_none();
    let submitted = match finished.or_else(|| refused.lock().unwrap().take()) {
        Some(v) => {
            let checked = check(&root, serde_json::from_value(v).unwrap_or_default());
            record.fingerprint = fingerprint(&root, &checked.suites);
            record.notes = checked.notes;
            if salvaged {
                record.notes = format!("{} Recorded from the agent's last submission, without what the tree contradicted: {}", record.notes, checked.problems.join("; ")).trim().to_string();
            }
            record.suites = checked.suites;
            !salvaged || record.known()
        }
        None => {
            record.notes = ended;
            false
        }
    };
    // Only a submitted record is worth reusing: a run that was cut short
    // must not decide every later scan of this tree.
    if submitted {
        ctx.store.cache_test_conventions(&record)?;
    }
    ctx.store.put_test_conventions(ctx.scan, record.clone())?;
    Ok((record, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("ngnomes-testing-{}", uuid::Uuid::new_v4()));
        for (p, body) in [
            ("lib/parse.c", "int parse(const char *s);\n"),
            ("tests/basic_tests.c", "START_TEST(test_empty) {\n  assert_true(parse(\"\") == 0);\n}\nEND_TEST\n\nvoid make_basic(TCase *tc) {\n  tcase_add_test(tc, test_empty);\n}\n"),
            ("tests/CMakeLists.txt", "add_executable(runtests basic_tests.c)\n"),
            ("tests/data/a.xml", "<a/>\n"),
        ] {
            let full = root.join(p);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, body).unwrap();
        }
        root
    }

    fn suite(example_file: &str, snippet: &str) -> Value {
        json!({"name": "runtests", "kind": "C unit tests", "covers": "the parser", "files": ["./tests/basic_tests.c"], "dirs": ["tests/data/"],
               "add_test": "START_TEST(test_<what>) … END_TEST, then tcase_add_test in make_basic", "new_file": "", "registration": ["tests/CMakeLists.txt"],
               "example": {"file": example_file, "name": "test_empty", "snippet": snippet}})
    }

    #[tokio::test]
    async fn a_record_the_tree_contradicts_is_refused() {
        let root = tree();
        let submit = Submit { root: root.clone(), refused: Arc::default() };
        // The quote is matched without regard to indentation.
        let good = suite("tests/basic_tests.c", "START_TEST(test_empty) {\n    assert_true(parse(\"\") == 0);\n}\nEND_TEST");
        let r = submit.call(json!({"suites": [good.clone()]})).await.unwrap();
        assert!(r.finish.is_some(), "{}", r.content);
        let suites = check(&root, serde_json::from_value(json!({"suites": [good.clone()]})).unwrap()).suites;
        assert_eq!((suites[0].files.clone(), suites[0].dirs.clone()), (vec!["tests/basic_tests.c".to_string()], vec!["tests/data".to_string()]));

        let invented = suite("tests/basic_tests.c", "START_TEST(test_made_up) {\n  assert_true(parse(NULL) == -1);\n}\nEND_TEST");
        let r = submit.call(json!({"suites": [invented]})).await.unwrap();
        assert!(r.finish.is_none() && r.content.contains("does not occur in tests/basic_tests.c"), "{}", r.content);

        let mut missing = suite("lib/parse.c", "int parse(const char *s); /* long enough */");
        missing["files"] = json!(["tests/nope_tests.c"]);
        missing["dirs"] = json!(["."]);
        missing["add_test"] = json!("append");
        let r = submit.call(json!({"suites": [missing]})).await.unwrap();
        for needle in ["`tests/nope_tests.c` is not a file", "project root cannot be a test directory", "add_test must say", "not one of the suite's files"] {
            assert!(r.content.contains(needle), "{needle}: {}", r.content);
        }
        // Prose where a path belongs is named as such.
        let mut prose = good.clone();
        prose["registration"] = json!(["tests/CMakeLists.txt: add_executable(runtests …)"]);
        let r = submit.call(json!({"suites": [prose.clone()]})).await.unwrap();
        assert!(r.content.contains("give paths only"), "{}", r.content);
        // A data-driven test can be a two-line file: quoted whole, it is a
        // test; a fragment that short is not.
        let mut data = good.clone();
        data["name"] = json!("golden files");
        data["example"] = json!({"file": "tests/data/a.xml", "name": "a", "snippet": "<a/>"});
        assert!(submit.call(json!({"suites": [data]})).await.unwrap().finish.is_some());
        let fragment = suite("tests/basic_tests.c", "END_TEST");
        assert!(submit.call(json!({"suites": [fragment]})).await.unwrap().content.contains("must quote one whole existing test"));
        // The refused record is kept, and its sound suites survive a check.
        let r = submit.call(json!({"suites": [good, prose]})).await.unwrap();
        assert!(r.finish.is_none());
        let kept = check(&root, serde_json::from_value(submit.refused.lock().unwrap().clone().unwrap()).unwrap());
        assert_eq!((kept.suites.len(), kept.problems.len()), (1, 1));
        let r = submit.call(json!({"suites": [], "notes": "no tests in the tree"})).await.unwrap();
        assert!(r.finish.is_some());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn paths_and_cache_validity_follow_the_record() {
        let root = tree();
        let suites = check(&root, serde_json::from_value(json!({"suites": [suite("tests/basic_tests.c", "START_TEST(test_empty) {\n  assert_true(parse(\"\") == 0);\n}\nEND_TEST")]})).unwrap()).suites;
        let record = TestConventions { fingerprint: fingerprint(&root, &suites), suites, ..Default::default() };
        let paths = TestPaths::of(&record);
        assert!(paths.recorded("tests/basic_tests.c") && paths.recorded("tests/data/new.xml"));
        assert!(!paths.recorded("tests/database.c") && !paths.recorded("tests/other.c") && !paths.recorded("lib/parse.c"));
        assert!(paths.is_test("tests/other.c"), "test-like by name");
        assert!(paths.is_registration("tests/CMakeLists.txt") && !paths.is_registration("CMakeLists.txt"));
        assert_eq!(paths.describe(), "append to tests/basic_tests.c; new files under tests/data/");

        assert!(still_valid(&root, &record));
        std::fs::write(root.join("tests/basic_tests.c"), "/* rewritten upstream */\n").unwrap();
        assert!(!still_valid(&root, &record), "a named file changed");
        assert!(!still_valid(&root, &TestConventions::default()), "an empty record is never reused");
        std::fs::remove_dir_all(&root).ok();
    }
}
