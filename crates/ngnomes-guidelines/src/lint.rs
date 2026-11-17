//! The project's own lint, whatever it is: a command the project runs
//! over its sources (a style checker, a linter, a format check). Nothing
//! here knows a tool by name. A command counts as the project's lint
//! only after code watched it flag a violation planted in a source file,
//! and a patch is held to it by comparison: what the command reports on
//! the patched tree beyond what it reports on the unpatched one.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{Tool, ToolResult};
use ngnomes_core::domain::LintCommand;
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_repro::tools::write_command;
use ngnomes_sandbox::{ExecOptions, Sandbox};
use serde_json::{json, Value};

const MAX_LINES: usize = 5000;
const MAX_REPORTED: usize = 40;

/// One run of a lint command.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LintOutcome {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    /// Non-empty output lines, stdout then stderr.
    pub lines: Vec<String>,
}

impl LintOutcome {
    pub fn clean(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
    fn tail(&self, n: usize) -> Vec<String> {
        self.lines.iter().rev().take(n).rev().cloned().collect()
    }
}

/// A line without what moves when code moves: digits (line numbers,
/// counts, timings) and runs of whitespace.
fn normal(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut digits = false;
    for c in line.split_whitespace().collect::<Vec<_>>().join(" ").chars() {
        if c.is_ascii_digit() {
            if !digits {
                out.push('#');
            }
            digits = true;
        } else {
            digits = false;
            out.push(c);
        }
    }
    out
}

/// Lines of `now` that `base` does not have, compared without numbers
/// and counted (a second instance of a known finding is new).
pub fn new_findings(base: &LintOutcome, now: &LintOutcome) -> Vec<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    for l in &base.lines {
        *seen.entry(normal(l)).or_default() += 1;
    }
    let mut out = Vec::new();
    for l in &now.lines {
        match seen.get_mut(&normal(l)) {
            Some(n) if *n > 0 => *n -= 1,
            _ => out.push(l.clone()),
        }
    }
    out
}

/// What `now` reports beyond `base`, when that is a failure: the command
/// fails where it passed, or fails with findings the baseline lacks.
/// `None` = not a regression.
pub fn regression(base: &LintOutcome, now: &LintOutcome) -> Option<Vec<String>> {
    if now.clean() {
        return None;
    }
    let new = new_findings(base, now);
    if !new.is_empty() {
        return Some(new.into_iter().take(MAX_REPORTED).collect());
    }
    if base.clean() {
        return Some(if now.timed_out { vec!["the lint command timed out".into()] } else { now.tail(MAX_REPORTED) });
    }
    None
}

pub async fn run(sandbox: &dyn Sandbox, command: &str, timeout_secs: u64, env: &BTreeMap<String, String>) -> Result<LintOutcome> {
    // The findings are compared line by line with the baseline's: both are read from their first line.
    let out = sandbox.exec(command, &ExecOptions::timeout(timeout_secs).with_env(env.clone()).capturing(1 << 20)).await?;
    let lines = out.stdout.lines().chain(out.stderr.lines()).map(str::trim_end).filter(|l| !l.trim().is_empty()).take(MAX_LINES).map(String::from).collect();
    Ok(LintOutcome { exit_code: out.exit_code, timed_out: out.timed_out, lines })
}

fn clean_path(requested: &str) -> std::result::Result<String, String> {
    let p = requested.trim().trim_start_matches("./");
    if p.is_empty() || p.contains("..") || p.starts_with('/') || p.contains('\'') || p.contains('\n') {
        return Err(format!("path `{requested}` must be relative to the project root, without `..`"));
    }
    Ok(p.to_string())
}

/// A command run on the tree as it is and with a violation planted.
#[derive(Debug, Clone, Default)]
pub struct Probe {
    pub baseline: LintOutcome,
    pub probed: LintOutcome,
    /// What the command reported for the planted violation; empty = it
    /// did not notice.
    pub detected: Vec<String>,
}

/// Run `command`, append `probe_text` to `probe_file`, run it again, and
/// put the file back.
pub async fn probe(sandbox: &dyn Sandbox, command: &str, probe_file: &str, probe_text: &str, timeout_secs: u64, env: &BTreeMap<String, String>) -> Result<std::result::Result<Probe, String>> {
    let path = match clean_path(probe_file) {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    let original = match sandbox.read_file(&path).await.map(String::from_utf8) {
        Ok(Ok(text)) => text,
        Ok(Err(_)) => return Ok(Err(format!("{path} is not text"))),
        Err(e) => return Ok(Err(format!("cannot read {path}: {e}"))),
    };
    let baseline = run(sandbox, command, timeout_secs, env).await?;
    let planted = format!("{}{}{}\n", original, if original.ends_with('\n') { "" } else { "\n" }, probe_text.trim_end_matches('\n'));
    let opts = ExecOptions::timeout(60);
    let written = sandbox.exec(&write_command(&path, &planted), &opts).await?;
    if !written.success() {
        return Ok(Err(format!("could not write {path}: {}", written.stderr.trim())));
    }
    let probed = run(sandbox, command, timeout_secs, env).await;
    let restored = sandbox.exec(&write_command(&path, &original), &opts).await?;
    let probed = probed?;
    if !restored.success() {
        return Ok(Err(format!("could not restore {path}: {}", restored.stderr.trim())));
    }
    let detected = regression(&baseline, &probed).unwrap_or_default();
    Ok(Ok(Probe { baseline, probed, detected }))
}

// ---- try_lint ----------------------------------------------------------------

/// The guidelines agent's way to establish a lint command: code runs it
/// and watches it catch a planted violation.
pub struct TryLint {
    pub sandbox: Arc<dyn Sandbox>,
    pub timeout_secs: u64,
    pub env: BTreeMap<String, String>,
    /// Commands that detected their probe, for `submit_guidelines`.
    pub validated: Arc<Mutex<Vec<LintCommand>>>,
}

#[async_trait]
impl Tool for TryLint {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "try_lint".into(),
            description: "Establish one of the project's own source checks (style checker, linter, format check in its check-only mode). Runs `command` from the project root in a container holding the built project (no network), then appends `probe_text` to `probe_file` and runs it again: the command is VALIDATED only if it reports the planted violation. The file is put back afterwards. Only validated commands can be submitted.".into(),
            parameters: json!({"type":"object","properties":{
                "name":{"type":"string","description":"what the project calls this check"},
                "command":{"type":"string","description":"shell command from the project root; exit 0 = clean; it must only report, never rewrite files"},
                "covers":{"type":"string","description":"which files and which rules it checks"},
                "probe_file":{"type":"string","description":"an existing source file the command checks, relative to the root"},
                "probe_text":{"type":"string","description":"a few lines of source that break a rule the command enforces (and nothing else), appended to probe_file"}},
                "required":["command","probe_file","probe_text"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let text = |k: &str| args[k].as_str().unwrap_or("").trim().to_string();
        let (command, probe_file, probe_text) = (text("command"), text("probe_file"), args["probe_text"].as_str().unwrap_or("").to_string());
        if command.is_empty() || probe_text.trim().is_empty() {
            return Ok(ToolResult::error("command and probe_text must not be empty"));
        }
        if let Some(bad) = ngnomes_repro::screen::screen("run.sh", &command) {
            return Ok(ToolResult::error(format!("refused: a lint command may not use {bad}")));
        }
        let p = match probe(self.sandbox.as_ref(), &command, &probe_file, &probe_text, self.timeout_secs, &self.env).await? {
            Ok(p) => p,
            Err(why) => return Ok(ToolResult::error(why)),
        };
        let show = |o: &LintOutcome| format!("exit {:?}{}, {} line(s) of output\n{}", o.exit_code, if o.timed_out { " (timed out)" } else { "" }, o.lines.len(), ngnomes_agent::truncate(&o.tail(25).join("\n"), 3000));
        if p.detected.is_empty() {
            return Ok(ToolResult::text(format!(
                "NOT VALIDATED: the command reported nothing new for the planted violation, so it either does not check {probe_file} or does not enforce the rule the probe breaks.\nOn the tree as it is: {}\nWith the probe: {}",
                show(&p.baseline),
                show(&p.probed)
            )));
        }
        let lint = LintCommand { name: if text("name").is_empty() { command.clone() } else { text("name") }, command: command.clone(), covers: text("covers"), probe_file: probe_file.trim_start_matches("./").to_string(), probe_text };
        let mut validated = self.validated.lock().unwrap();
        validated.retain(|l| l.command != command);
        validated.push(lint);
        Ok(ToolResult::text(format!(
            "VALIDATED: the command reported the planted violation ({probe_file} was put back).\nOn the tree as it is: {}\nFor the probe:\n{}",
            show(&p.baseline),
            ngnomes_agent::truncate(&p.detected.join("\n"), 2000)
        )))
    }
}

// ---- holding a tree to the lint ----------------------------------------------

/// The lint commands that work in one kind of container, each with what
/// it reports on the unpatched tree there.
#[derive(Debug, Clone, Default)]
pub struct LintPlan {
    pub checks: Vec<(LintCommand, LintOutcome)>,
    /// Commands left out, and why.
    pub notes: Vec<String>,
}

impl LintPlan {
    pub fn describe(&self) -> String {
        if self.checks.is_empty() {
            return "none".into();
        }
        self.checks.iter().map(|(l, base)| format!("`{}`{}", l.command, if base.clean() { "" } else { " (already reports findings on the unpatched tree; only new ones count)" })).collect::<Vec<_>>().join(", ")
    }
}

/// Measure every recorded command on a pristine container of the kind
/// patches are validated in. A command that does not catch its own probe
/// there cannot decide anything and is left out.
pub async fn plan(sandbox: &dyn Sandbox, lint: &[LintCommand], timeout_secs: u64, env: &BTreeMap<String, String>) -> Result<LintPlan> {
    let mut out = LintPlan::default();
    for l in lint {
        match probe(sandbox, &l.command, &l.probe_file, &l.probe_text, timeout_secs, env).await? {
            Ok(p) if !p.detected.is_empty() => out.checks.push((l.clone(), p.baseline)),
            Ok(_) => out.notes.push(format!("`{}` does not detect its probe in this build's containers; not used", l.command)),
            Err(why) => out.notes.push(format!("`{}` could not be probed ({why}); not used", l.command)),
        }
    }
    Ok(out)
}

/// The result of holding a tree to the plan.
#[derive(Debug, Clone, Default)]
pub struct LintRun {
    /// `None` = there is no lint to hold it to.
    pub clean: Option<bool>,
    pub report: String,
}

pub async fn check(sandbox: &dyn Sandbox, plan: &LintPlan, timeout_secs: u64, env: &BTreeMap<String, String>) -> Result<LintRun> {
    if plan.checks.is_empty() {
        return Ok(LintRun { clean: None, report: String::new() });
    }
    let mut clean = true;
    let mut report = String::new();
    for (l, base) in &plan.checks {
        let now = run(sandbox, &l.command, timeout_secs, env).await?;
        match regression(base, &now) {
            None => report.push_str(&format!("project lint `{}`: nothing new\n", l.command)),
            Some(found) => {
                clean = false;
                report.push_str(&format!("project lint `{}`: NEW FINDINGS (fix these; they are not in the unpatched tree):\n{}\n", l.command, ngnomes_agent::truncate(&found.join("\n"), 4000)));
            }
        }
    }
    Ok(LintRun { clean: Some(clean), report })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_sandbox::ScriptedSandbox;

    fn outcome(code: i32, lines: &[&str]) -> LintOutcome {
        LintOutcome { exit_code: Some(code), timed_out: false, lines: lines.iter().map(|l| l.to_string()).collect() }
    }

    #[test]
    fn only_what_the_baseline_lacks_is_a_regression() {
        let clean = outcome(0, &[]);
        let known = outcome(1, &["src/a.c:10:3: warning: long line", "1 warning"]);
        // The same finding on another line is the same finding.
        let moved = outcome(1, &["src/a.c:14:3: warning: long line", "1 warning"]);
        assert_eq!(regression(&known, &moved), None);
        // A second instance is new, and so is a different one.
        let twice = outcome(1, &["src/a.c:14:3: warning: long line", "src/a.c:30:3: warning: long line", "2 warning"]);
        assert_eq!(regression(&known, &twice), Some(vec!["src/a.c:30:3: warning: long line".to_string()]));
        let other = outcome(1, &["src/a.c:14:3: warning: long line", "src/a.c:20:1: warning: tab", "2 warning"]);
        assert_eq!(regression(&known, &other), Some(vec!["src/a.c:20:1: warning: tab".to_string()]));
        // Passing is never a regression; failing silently where it passed is.
        assert_eq!(regression(&known, &clean), None);
        assert_eq!(regression(&clean, &outcome(2, &[])), Some(vec![]));
        assert_eq!(regression(&clean, &LintOutcome { exit_code: None, timed_out: true, lines: vec![] }), Some(vec!["the lint command timed out".to_string()]));
    }

    #[tokio::test]
    async fn a_command_is_validated_only_when_it_catches_the_probe() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.with_file("src/a.c", "int a;\n");
        sb.on_sequence("make style", vec![(0, ""), (1, "src/a.c:2: error: tab in indent")]);
        let validated: Arc<Mutex<Vec<LintCommand>>> = Arc::default();
        let tool = TryLint { sandbox: sb.clone(), timeout_secs: 10, env: BTreeMap::new(), validated: validated.clone() };
        let args = json!({"name": "style", "command": "make style", "covers": "src/", "probe_file": "./src/a.c", "probe_text": "\tint b;"});
        let r = tool.call(args.clone()).await.unwrap();
        assert!(r.content.starts_with("VALIDATED") && r.content.contains("tab in indent"), "{}", r.content);
        assert_eq!(validated.lock().unwrap()[0].probe_file, "src/a.c");
        // Planted, then put back.
        let writes: Vec<String> = sb.commands().into_iter().filter(|c| c.contains("cat > 'src/a.c'")).collect();
        assert!(writes[0].contains("\tint b;") && !writes[1].contains("\tint b;"), "{writes:?}");

        // A command that passes either way decides nothing.
        let r = tool.call(json!({"command": "true", "probe_file": "src/a.c", "probe_text": "\tint b;"})).await.unwrap();
        assert!(r.content.starts_with("NOT VALIDATED"), "{}", r.content);
        assert_eq!(validated.lock().unwrap().len(), 1);
        for (args, needle) in [(json!({"command": "true", "probe_file": "../x.c", "probe_text": "x"}), "without `..`"), (json!({"command": "true", "probe_file": "src/none.c", "probe_text": "x"}), "cannot read")] {
            let r = tool.call(args).await.unwrap();
            assert!(r.content.contains(needle), "{}", r.content);
        }
    }

    #[tokio::test]
    async fn a_tree_is_held_to_the_commands_that_work_in_its_container() {
        let sb = ScriptedSandbox::new();
        sb.with_file("src/a.c", "int a;\n");
        // Baseline with a known finding, the probe caught, then a patched
        // tree with one more finding.
        sb.on_sequence("make style", vec![(1, "src/a.c:1: warning: old"), (1, "src/a.c:1: warning: old\nsrc/a.c:2: error: tab"), (1, "src/a.c:1: warning: old\nsrc/b.c:7: error: long line"), (1, "src/a.c:3: warning: old")]);
        let lint = vec![
            LintCommand { name: "style".into(), command: "make style".into(), probe_file: "src/a.c".into(), probe_text: "\tint b;".into(), ..Default::default() },
            LintCommand { name: "deaf".into(), command: "make deaf".into(), probe_file: "src/a.c".into(), probe_text: "\tint b;".into(), ..Default::default() },
        ];
        let plan = plan(&sb, &lint, 10, &BTreeMap::new()).await.unwrap();
        assert_eq!(plan.checks.len(), 1);
        assert!(plan.notes[0].contains("`make deaf` does not detect its probe"), "{:?}", plan.notes);
        assert!(plan.describe().contains("only new ones count"));
        let r = check(&sb, &plan, 10, &BTreeMap::new()).await.unwrap();
        assert_eq!(r.clean, Some(false));
        assert!(r.report.contains("NEW FINDINGS") && r.report.contains("src/b.c:7: error: long line") && !r.report.contains("warning: old"), "{}", r.report);
        let r = check(&sb, &plan, 10, &BTreeMap::new()).await.unwrap();
        assert_eq!(r.clean, Some(true), "{}", r.report);
        assert_eq!(check(&sb, &LintPlan::default(), 10, &BTreeMap::new()).await.unwrap().clean, None);
    }
}
