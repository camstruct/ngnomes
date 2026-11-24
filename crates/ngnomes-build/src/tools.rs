//! Tools the build agent can call.
//!
//! Read-only inspection (`list_dir`, `read_file`, `grep`) runs host-side
//! against the operator's checkout, confined to the project root and with
//! secret-looking files denied. Execution (`run`, `validate_build`) goes
//! through the sandbox. `submit_build` finishes the run and is only accepted
//! after the identical proposal has been validated. The layer snapshots the
//! container the agent leaves, so when another proposal's steps ran there
//! after that validation, `submit_build` runs the proposal's steps again
//! first and writes back the compile database validation read.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ngnomes_agent::{Tool, ToolResult};
use ngnomes_core::config::BuildConfig;
use ngnomes_core::domain::{BuildEvidence, SourceInventory, TestBaseline};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_sandbox::{CommandOutput, ExecOptions, Sandbox};
use serde_json::{json, Value};

use crate::evidence;
use crate::proposal::Proposal;
use std::collections::BTreeMap;

pub use ngnomes_agent::fs_tools::{confine, Grep, ListDir, ReadFile};

// ---- run ---------------------------------------------------------------------

pub struct Run {
    pub sandbox: Arc<dyn Sandbox>,
    pub timeout_secs: u64,
}

#[async_trait]
impl Tool for Run {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "run".into(),
            description: "Run a shell command inside the sandbox, in the project work directory. Use it to inspect the environment, check tool versions, try a configure step, or install dependencies (sandbox only).".into(),
            parameters: json!({"type":"object","properties":{
                "command":{"type":"string"},
                "timeout_secs":{"type":"integer","description":"default 300"}},
                "required":["command"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let command = args["command"].as_str().unwrap_or("").trim();
        if command.is_empty() {
            return Ok(ToolResult::error("command must not be empty"));
        }
        let secs = args["timeout_secs"].as_u64().unwrap_or(300).clamp(1, self.timeout_secs.max(1));
        let out = self.sandbox.exec(command, &ExecOptions::timeout(secs)).await?;
        Ok(ToolResult::text(out.describe()))
    }
}

// ---- validate_build / submit_build ----------------------------------------------

/// State shared between validation and submission.
#[derive(Debug, Default)]
pub struct ValidationState {
    pub attempts: u32,
    /// The last proposal that validated successfully.
    pub validated: Option<Proposal>,
    /// Evidence collected for `validated`.
    pub evidence: BuildEvidence,
    /// The compile database `validated` declares, as its build left it:
    /// the bytes `evidence` counted.
    pub compile_db: Option<Vec<u8>>,
    /// Output of the last validation run, for the layer's error report.
    pub last_outputs: Vec<CommandOutput>,
    pub last_error: Option<String>,
    /// What the test command of `validated` did on the unpatched tree, when
    /// validation ran it (full builds that declare one).
    pub tests: Option<TestRun>,
    /// An earlier attempt of this run compiled the tree: a later attempt that
    /// finds everything up to date is not a no-op build.
    pub compiled: bool,
    /// Another proposal's steps ran in the container after `validated`
    /// succeeded. The layer exports the compile database from this
    /// container and snapshots it, so submitting `validated` runs its steps
    /// again first. A `run` is the agent's own command and does not count:
    /// most only look, and the agent's commands were always trusted.
    pub stale: bool,
    /// The submitted proposal's steps were run again before it was accepted.
    pub rebuilt: bool,
}

/// One run of a profile's test command on the unpatched tree.
#[derive(Debug, Clone, PartialEq)]
pub enum TestRun {
    /// The runner had nothing to run, whatever it exited with: no baseline,
    /// rather than one a patched tree would trivially match.
    Empty(String),
    Ran(TestBaseline),
}

/// The test runner reported an empty suite.
fn found_no_tests(output: &str) -> bool {
    ["No tests were found", "no tests to run", "No tests found", "No tests defined", "no tests ran", "collected 0 items"].iter().any(|m| output.contains(m))
}

/// Run a test command sequence once, stopping at the first failure.
pub async fn run_tests(sandbox: &dyn Sandbox, commands: &[String], env: &BTreeMap<String, String>, timeout_secs: u64) -> Result<TestRun> {
    let opts = ExecOptions::timeout(timeout_secs).with_env(env.clone());
    let mut tail = String::new();
    let mut duration_ms = 0;
    let mut failing = None;
    let mut last = String::new();
    for cmd in commands {
        let out = sandbox.exec(cmd, &opts).await?;
        duration_ms += out.duration_ms;
        last = out.describe();
        tail.push_str(&last);
        if !out.success() {
            failing = Some(out.exit_code.unwrap_or(-1));
            break;
        }
    }
    // ctest exits 0 on an empty suite unless told otherwise, and 8 with
    // --no-tests=error: the runner's own words decide, not the exit code.
    if found_no_tests(&last) {
        return Ok(TestRun::Empty(ngnomes_agent::truncate(&last, 2_000)));
    }
    let tail = ngnomes_agent::truncate(&tail, 8_000);
    Ok(TestRun::Ran(TestBaseline { commands: commands.to_vec(), passed: failing.is_none(), failing_exit_code: failing, output_tail: tail, duration_ms }))
}

pub type SharedState = Arc<Mutex<ValidationState>>;

fn proposal_schema() -> Value {
    json!({"type":"object","properties":{
        "build_system":{"type":"string"},
        "setup":{"type":"array","items":{"type":"string"},"description":"dependency installation commands (sandbox only)"},
        "configure":{"type":"array","items":{"type":"string"}},
        "build":{"type":"array","items":{"type":"string"},"description":"full build commands"},
        "build_subset":{"type":"string","description":"template to build one target/directory, with {target}"},
        "validate_target":{"type":"string","description":"if set, validation builds only this target via build_subset"},
        "test":{"type":"array","items":{"type":"string"},"description":"how to run the project's own test suite"},
        "sanitized":{"type":"object","properties":{"configure":{"type":"array","items":{"type":"string"}},"build":{"type":"array","items":{"type":"string"}},"env":{"type":"object"}}},
        "env":{"type":"object","description":"environment variables for all steps"},
        "compile_commands":{"type":"string","description":"path of compile_commands.json after configure, relative to the project root"},
        "dependencies":{"type":"array","items":{"type":"string"}},
        "notes":{"type":"string"}},
        "required":["build_system","configure","build"]})
}

fn parse_proposal(args: &Value) -> std::result::Result<Proposal, String> {
    serde_json::from_value(args.clone()).map_err(|e| format!("proposal does not match the schema: {e}"))
}

/// Mark the tree for the evidence, then run `steps` in order up to the
/// first that fails. Whether every step succeeded, and their outputs.
async fn run_steps(sandbox: &dyn Sandbox, steps: &[String], env: &BTreeMap<String, String>, timeout_secs: u64) -> Result<(bool, Vec<CommandOutput>)> {
    let opts = ExecOptions::timeout(timeout_secs).with_env(env.clone());
    evidence::mark(sandbox).await?;
    let mut outputs = Vec::new();
    for step in steps {
        let out = sandbox.exec(step, &opts).await?;
        let ok = out.success();
        outputs.push(out);
        if !ok {
            return Ok((false, outputs));
        }
    }
    Ok((true, outputs))
}

/// What is wrong with the compile database a proposal declares, as the
/// build left it.
fn compile_db_problem(declared: Option<&str>, ev: &BuildEvidence) -> Option<String> {
    let cc = declared?;
    match ev.compile_commands_entries {
        None => Some(format!("compile_commands `{cc}` was declared but does not exist after the build")),
        Some(0) => Some(format!("compile_commands `{cc}` exists but has no entries")),
        Some(_) => None,
    }
}

fn outputs_report(outputs: &[CommandOutput]) -> String {
    outputs.iter().map(|o| o.describe()).collect::<Vec<_>>().join("\n")
}

pub struct ValidateBuild {
    pub sandbox: Arc<dyn Sandbox>,
    pub cfg: BuildConfig,
    pub state: SharedState,
    pub inventory: Arc<SourceInventory>,
}

#[async_trait]
impl Tool for ValidateBuild {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "validate_build".into(),
            description: "Execute a build proposal in the sandbox (setup, configure, then the full build or — when validate_target is set — the subset build), then check what it produced: object files, binaries, debug info, and the compile database if declared. After a full build the `test` commands run once on the unpatched tree. A build that compiles nothing, declares a compile_commands path that does not exist, or names a test command that runs no tests, does not validate; a suite that runs and fails does, with its output shown. A proposal must validate before it can be submitted.".into(),
            parameters: proposal_schema(),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let proposal = match parse_proposal(&args) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let steps = match proposal.validation_steps() {
            Ok(s) => s,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        if !proposal.setup.is_empty() && !self.sandbox.allows_system_changes() {
            return Ok(ToolResult::error(
                "this sandbox does not allow dependency installation (host backend): drop `setup`, \
                 list what is missing in `dependencies`, and build with what is installed",
            ));
        }
        {
            let mut st = self.state.lock().unwrap();
            if st.attempts >= self.cfg.max_attempts {
                return Ok(ToolResult::error(format!(
                    "validation budget exhausted ({} attempts); submit the last validated proposal if there is one, otherwise explain what is missing",
                    self.cfg.max_attempts
                )));
            }
            st.attempts += 1;
            // Another proposal's steps change what the validated one built:
            // until this attempt validates, the container no longer holds it.
            if st.validated.as_ref().is_some_and(|v| *v != proposal) {
                st.stale = true;
            }
        }

        let (ok, outputs) = run_steps(self.sandbox.as_ref(), &steps, &proposal.env, self.cfg.step_timeout_secs).await?;
        let mut report = outputs_report(&outputs);
        let (attempts, max) = (self.state.lock().unwrap().attempts, self.cfg.max_attempts);

        if !ok {
            let mut st = self.state.lock().unwrap();
            st.last_outputs = outputs;
            st.last_error = Some(report.clone());
            return Ok(ToolResult::text(format!(
                "FAILED ({attempts} of {max} attempts used). Fix the cause shown below and validate again.\n\n{report}"
            )));
        }

        // Steps exited 0: now check the build actually produced something.
        let (ev, db) = evidence::collect(self.sandbox.as_ref(), &self.inventory, proposal.compile_commands.as_deref()).await?;
        let mut problems: Vec<String> = compile_db_problem(proposal.compile_commands.as_deref(), &ev).into_iter().collect();
        let nothing_built = ev.objects_built == 0 && ev.binaries.is_empty();
        let fresh = self.sandbox.fresh() && !self.state.lock().unwrap().compiled;
        if !nothing_built {
            self.state.lock().unwrap().compiled = true;
        }
        if nothing_built && fresh {
            problems.push("the build produced no object files or executables in a fresh environment: nothing was compiled (wrong target, no-op rule, or the subset target matched nothing)".into());
        }
        report.push_str(&format!(
            "\n--- evidence ---\nobjects built: {}\nbinaries: {}\ndebug info in objects: {}\ncompile database: {}\n",
            ev.objects_built,
            if ev.binaries.is_empty() { "none".to_string() } else { ev.binaries.join(", ") },
            ev.debug_info.map(|b| if b { "yes" } else { "NO — add -g / a Debug build type" }).unwrap_or("unknown"),
            match (ev.compile_commands_entries, ev.compile_commands_coverage) {
                (Some(n), Some(c)) => format!("{n} entries, covers {:.0}% of in-scope sources", c * 100.0),
                _ => "not declared / not found".to_string(),
            }
        ));
        if nothing_built && !fresh {
            report.push_str("warning: no new object files or executables (already built or no-op build); accepted because this environment is not a fresh copy or an earlier attempt compiled the tree\n");
        }

        // The suite later layers judge patches against: run it now, while the
        // agent can still correct a command that runs nothing. Subset builds
        // leave the tests out, so only a full build is asked to show them.
        let mut tests = None;
        if problems.is_empty() && proposal.validate_target.is_none() && !proposal.test.is_empty() {
            let run = run_tests(self.sandbox.as_ref(), &proposal.test, &proposal.env, self.cfg.test_timeout_secs).await?;
            match &run {
                TestRun::Empty(tail) => {
                    problems.push("the `test` commands ran no tests: the runner reported an empty suite. Find how the maintainers run the suite (CI workflows, the tests directory, its README and build files) and whether tests need a configure option or a build target first; set `test` to [] only if the project has no suite".into());
                    report.push_str(&format!("\n--- test command ---\n{tail}\n"));
                }
                TestRun::Ran(b) if b.passed => report.push_str(&format!("\n--- test command ---\npassed in {} ms\n{}\n", b.duration_ms, ngnomes_agent::truncate(&b.output_tail, 1_500))),
                TestRun::Ran(b) => report.push_str(&format!(
                    "\n--- test command ---\nFAILED (exit {}) on the unpatched tree. If the command itself is wrong (missing runner, target or dependency), fix it and validate again; if the suite really is red here, submit as is.\n{}\n",
                    b.failing_exit_code.unwrap_or(-1),
                    ngnomes_agent::truncate(&b.output_tail, 3_000)
                )),
            }
            tests = Some(run);
        }

        let mut st = self.state.lock().unwrap();
        st.last_outputs = outputs;
        if problems.is_empty() {
            st.validated = Some(proposal);
            st.evidence = ev;
            st.compile_db = db;
            st.tests = tests;
            st.last_error = None;
            st.stale = false;
            Ok(ToolResult::text(format!(
                "VALIDATED ({attempts} of {max} attempts used). All {} step(s) succeeded and the build produced artifacts. You may now call submit_build with exactly this proposal.\n\n{report}",
                steps.len()
            )))
        } else {
            let msg = format!("steps exited 0 but validation FAILED:\n- {}", problems.join("\n- "));
            st.last_error = Some(format!("{msg}\n{report}"));
            Ok(ToolResult::text(format!(
                "FAILED ({attempts} of {max} attempts used). {msg}\n\n{report}"
            )))
        }
    }
}

pub struct SubmitBuild {
    pub sandbox: Arc<dyn Sandbox>,
    pub cfg: BuildConfig,
    pub state: SharedState,
}

impl SubmitBuild {
    /// Run the validated proposal's steps again, so the container holds
    /// what they build rather than what another proposal's steps left. Not
    /// an attempt: the proposal has validated. The evidence stays as
    /// validation collected it, and so does the compile database, which is
    /// written back: a build that records it while it runs (`bear --
    /// make`) lists only what it compiles again. `None` when they built
    /// it, what failed otherwise.
    async fn rebuild(&self, proposal: &Proposal) -> Result<Option<String>> {
        let steps = match proposal.validation_steps() {
            Ok(s) => s,
            Err(e) => return Ok(Some(e)),
        };
        let (ok, outputs) = run_steps(self.sandbox.as_ref(), &steps, &proposal.env, self.cfg.step_timeout_secs).await?;
        let problem = if ok {
            self.restore_compile_db(proposal).await?
        } else {
            let failed = outputs.last().map(|o| o.command.as_str()).unwrap_or_default();
            Some(format!("`{failed}` failed:\n{}", outputs_report(&outputs)))
        };
        let mut st = self.state.lock().unwrap();
        st.last_outputs = outputs;
        st.last_error = problem.as_ref().map(|p| format!("the submitted proposal's steps, run again before submitting: {p}"));
        if problem.is_none() {
            st.stale = false;
            st.rebuilt = true;
        }
        Ok(problem)
    }

    /// Write the compile database validation read back where the proposal
    /// declares it. `None` when it declares none or it was written.
    async fn restore_compile_db(&self, proposal: &Proposal) -> Result<Option<String>> {
        let db = self.state.lock().unwrap().compile_db.clone();
        let (Some(path), Some(bytes)) = (proposal.compile_commands.as_deref(), db) else { return Ok(None) };
        let out = evidence::restore(self.sandbox.as_ref(), path, &bytes).await?;
        if out.success() {
            return Ok(None);
        }
        // The command holds the whole database: what it said is enough.
        let status = if out.refused { "refused".to_string() } else { out.exit_code.map(|c| format!("exit code {c}")).unwrap_or_else(|| "no exit code".into()) };
        Ok(Some(format!("the compile database it validated with could not be written back to `{path}` ({status}): {}", out.stderr.trim())))
    }
}

#[async_trait]
impl Tool for SubmitBuild {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_build".into(),
            description: "Finish with the validated build proposal. Must be identical to a proposal that validate_build reported as VALIDATED. If validate_build ran another proposal's steps in the build container after this one validated, its steps run again first, counting no attempt, and it is accepted only if they succeed.".into(),
            parameters: proposal_schema(),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let proposal = match parse_proposal(&args) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(e)),
        };
        let stale = {
            let st = self.state.lock().unwrap();
            match &st.validated {
                Some(v) if *v == proposal => st.stale,
                Some(_) => {
                    return Ok(ToolResult::error(
                        "submitted proposal differs from the last VALIDATED one; validate this exact proposal first or submit the validated one",
                    ))
                }
                None => return Ok(ToolResult::error("nothing has been validated yet; call validate_build first")),
            }
        };
        if stale {
            if let Some(why) = self.rebuild(&proposal).await? {
                return Ok(ToolResult::error(format!(
                    "another proposal's steps ran in the build container after this one validated, so this one's steps ran again before submitting, and {why}\n\
                     Fix what failed and submit again: the steps run again, counting no attempt."
                )));
            }
            return Ok(ToolResult::finish("submitted (its steps ran again first: another proposal's steps had run in the container after it validated)", serde_json::to_value(&proposal)?));
        }
        // Whatever ran after the validation, the database the layer exports
        // is the one validation counted: the same proposal validated again
        // over an up-to-date tree records an empty one when its build
        // writes the database as it runs.
        if let Some(why) = self.restore_compile_db(&proposal).await? {
            return Ok(ToolResult::error(format!("this proposal validated, but {why}")));
        }
        Ok(ToolResult::finish("submitted", serde_json::to_value(&proposal)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome};
    use ngnomes_llm::{ChatResponse, MockProvider, ToolCall};
    use ngnomes_sandbox::{ScriptedSandbox, EVIDENCE_PREFIX};
    use std::fs;
    use std::path::{Path, PathBuf};

    /// validate_build, submit_build and run over one container and one state.
    fn tools(sb: &Arc<ScriptedSandbox>, cfg: BuildConfig, state: &SharedState) -> (ValidateBuild, SubmitBuild, Run) {
        let sandbox: Arc<dyn Sandbox> = sb.clone();
        (
            ValidateBuild { sandbox: sandbox.clone(), cfg: cfg.clone(), state: state.clone(), inventory: Arc::default() },
            SubmitBuild { sandbox: sandbox.clone(), cfg: cfg.clone(), state: state.clone() },
            Run { sandbox, timeout_secs: cfg.step_timeout_secs },
        )
    }

    /// One turn validates two proposals and the second fails, after
    /// configuring the same build directory with another option; the next
    /// turn submits the first. The layer exports the compile database from
    /// this container and snapshots it, so the submission runs the first
    /// proposal's steps again, counting no attempt, and the container's
    /// last commands are the ones the profile records.
    #[tokio::test]
    async fn a_proposal_submitted_after_another_ran_is_built_again_first() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("cmake --build b2 --target all", 2, "error: SOME_OPTION breaks the build");
        let state: SharedState = Arc::default();
        let (validate, submit, run) = tools(&sb, BuildConfig::default(), &state);
        let tools: Vec<Arc<dyn Tool>> = vec![Arc::new(validate), Arc::new(submit), Arc::new(run)];
        let p1 = json!({"build_system":"cmake","configure":["cmake -S . -B b2"],"build":["make -C b2"],"notes":"P1"});
        let p2 = json!({"build_system":"cmake","configure":["cmake -S . -B b2 -DSOME_OPTION=ON"],"build":["cmake --build b2 --target all"],"notes":"P2"});
        let call = |id: &str, name: &str, args: &Value| ToolCall { id: id.into(), name: name.into(), arguments: args.clone() };
        let llm = Arc::new(MockProvider::new());
        llm.push_response(ChatResponse::calls(vec![call("c1", "validate_build", &p1), call("c1-1", "validate_build", &p2)]));
        llm.push_response(ChatResponse::calls(vec![call("c2", "submit_build", &p1)]));
        let run = AgentLoop::new(llm, tools, AgentConfig { max_steps: 6, ..AgentConfig::default() }.nudged(2)).run("sys", "task").await.unwrap();
        assert!(matches!(&run.outcome, AgentOutcome::Finished(v) if v["notes"] == "P1"), "{:?}", run.outcome);
        assert_eq!(
            sb.build_commands(),
            vec!["cmake -S . -B b2", "make -C b2", "cmake -S . -B b2 -DSOME_OPTION=ON", "cmake --build b2 --target all", "cmake -S . -B b2", "make -C b2"],
            "P1's steps run again after P2's"
        );
        let st = state.lock().unwrap();
        assert_eq!(st.attempts, 2, "running validated steps again is no attempt");
        assert!(st.rebuilt && !st.stale);
    }

    /// `run` is the agent's own command, before the validation or after
    /// it, and so are the validated proposal's own steps when it is
    /// validated again, even if they fail that time: none of them makes
    /// the submission build anything again. Only another proposal's steps
    /// do.
    #[tokio::test]
    async fn the_agents_own_commands_build_nothing_again() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_sequence("apt-get update", vec![(0, ""), (100, "Temporary failure resolving 'archive.ubuntu.com'")]);
        sb.on("make broken", 2, "no rule");
        let state: SharedState = Arc::default();
        let (validate, submit, run) = tools(&sb, BuildConfig::default(), &state);
        let p = json!({"build_system":"make","setup":["apt-get update"],"configure":[],"build":["make all"]});
        run.call(json!({"command": "cc --version"})).await.unwrap();
        assert!(validate.call(p.clone()).await.unwrap().content.starts_with("VALIDATED"));
        run.call(json!({"command": "ls build"})).await.unwrap();
        assert!(validate.call(p.clone()).await.unwrap().content.starts_with("FAILED"));
        let fin = submit.call(p.clone()).await.unwrap();
        assert_eq!(fin.content, "submitted");
        assert_eq!(sb.build_commands(), vec!["cc --version", "apt-get update", "make all", "ls build", "apt-get update"]);
        assert!(!state.lock().unwrap().rebuilt);

        // Another proposal's steps do, even when they failed.
        let bad = json!({"build_system":"make","configure":[],"build":["make broken"]});
        assert!(validate.call(bad).await.unwrap().content.starts_with("FAILED"));
        assert!(state.lock().unwrap().stale);
        assert!(submit.call(p).await.unwrap().content.contains("ran again first"));
        assert_eq!(sb.build_commands()[5..], ["make broken", "apt-get update", "make all"]);
    }

    /// The database a rebuild writes back is the one the last successful
    /// validation read, and none is written for a proposal that declares
    /// none.
    #[tokio::test]
    async fn a_rebuild_writes_back_the_database_of_the_submitted_proposal_only() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("make broken", 2, "no rule");
        sb.with_file("b/compile_commands.json", br#"[{"directory":"/work","file":"a.c"}]"#.to_vec());
        let state: SharedState = Arc::default();
        let (validate, submit, _) = tools(&sb, BuildConfig::default(), &state);
        let with_db = json!({"build_system":"make","configure":[],"build":["make all"],"compile_commands":"b/compile_commands.json"});
        let without = json!({"build_system":"make","configure":[],"build":["make other"]});
        let bad = json!({"build_system":"make","configure":[],"build":["make broken"]});
        let writes = || sb.commands().into_iter().filter(|c| c.contains("> 'b/compile_commands.json'")).collect::<Vec<_>>();
        assert!(validate.call(with_db.clone()).await.unwrap().content.starts_with("VALIDATED"));
        assert!(validate.call(bad.clone()).await.unwrap().content.starts_with("FAILED"));
        assert!(submit.call(with_db).await.unwrap().finish.is_some());
        let written = writes();
        assert_eq!(written.len(), 1, "{written:?}");
        assert!(written[0].starts_with(EVIDENCE_PREFIX) && written[0].contains(&evidence::write_command("b/compile_commands.json", br#"[{"directory":"/work","file":"a.c"}]"#)), "{}", written[0]);
        assert!(validate.call(without.clone()).await.unwrap().content.starts_with("VALIDATED"));
        assert!(state.lock().unwrap().compile_db.is_none(), "the database of the proposal that validated last");
        assert!(validate.call(bad).await.unwrap().content.starts_with("FAILED"));
        assert!(submit.call(without).await.unwrap().finish.is_some());
        assert_eq!(writes().len(), 1, "no database written back for a proposal that declares none");
    }

    /// Steps run again over what a failed attempt left may fail where they
    /// passed before (a build directory cached with the other options).
    /// The submission is refused with the step that failed and what it
    /// said, not a guess at the cause; clearing the directory and
    /// submitting again runs them again, counting no attempt.
    #[tokio::test]
    async fn a_rebuild_that_fails_is_refused_until_the_tree_is_cleared() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_sequence("cmake -S . -B b", vec![(0, ""), (1, "CMake Error: SOME_OPTION=ON in the cache needs libfoo")]);
        sb.on("--target extra", 2, "no rule to make target extra");
        let state: SharedState = Arc::default();
        let (validate, submit, run) = tools(&sb, BuildConfig::default(), &state);
        let p1 = json!({"build_system":"cmake","configure":["cmake -S . -B b"],"build":["cmake --build b"]});
        let p2 = json!({"build_system":"cmake","configure":["cmake -DSOME_OPTION=ON -S . -B b"],"build":["cmake --build b --target extra"]});
        assert!(validate.call(p1.clone()).await.unwrap().content.starts_with("VALIDATED"));
        assert!(validate.call(p2).await.unwrap().content.starts_with("FAILED"));
        let refused = submit.call(p1.clone()).await.unwrap();
        assert!(refused.finish.is_none(), "{}", refused.content);
        assert!(refused.content.contains("`cmake -S . -B b` failed") && refused.content.contains("libfoo") && refused.content.contains("submit again"), "{}", refused.content);
        assert!(!refused.content.contains("earlier attempt"), "what failed is named, not what may have caused it: {}", refused.content);
        assert!(state.lock().unwrap().last_error.as_deref().unwrap_or("").contains("libfoo"), "the layer's report names it if the agent gives up");
        run.call(json!({"command": "rm -rf b"})).await.unwrap();
        let fin = submit.call(p1).await.unwrap();
        assert!(fin.finish.is_some(), "{}", fin.content);
        assert_eq!(state.lock().unwrap().attempts, 2);
    }

    /// A proposal that validated stays submittable once the attempts are
    /// spent, though a later attempt changed the container: the steps run
    /// again instead of the validation being cleared, which at the budget
    /// would leave nothing to submit.
    #[tokio::test]
    async fn at_the_attempt_budget_the_validated_proposal_is_still_submitted() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("make p0", 2, "no rule p0").on("make p2", 2, "p2 breaks");
        let state: SharedState = Arc::default();
        let cfg = BuildConfig::default();
        assert_eq!(cfg.max_attempts, 4);
        let (validate, submit, _) = tools(&sb, cfg, &state);
        let prop = |build: &str| json!({"build_system":"make","configure":[],"build":[build]});
        for (build, outcome) in [("make p0", "FAILED (1"), ("make p0b", "FAILED (2"), ("make p1", "VALIDATED (3"), ("make p2", "FAILED (4")] {
            let r = validate.call(prop(build)).await.unwrap();
            assert!(r.content.starts_with(outcome), "{build}: {}", r.content);
        }
        assert!(validate.call(prop("make p3")).await.unwrap().content.contains("budget exhausted"));
        let fin = submit.call(prop("make p1")).await.unwrap();
        assert!(fin.finish.is_some(), "{}", fin.content);
        assert_eq!(sb.build_commands().last().map(String::as_str), Some("make p1"));
    }

    /// A two-source tree whose build records its compile database while it
    /// runs, as `bear -- make` and `intercept-build make` do: it compiles
    /// what is out of date and lists only the compilations it saw. What it
    /// compiled is logged, one source per line.
    fn intercepting_tree() -> (PathBuf, Arc<SourceInventory>) {
        const BUILD: &str = r#"entries=
for s in a.c b.c; do
  o="${s%.c}.o"
  if [ ! -e "$o" ] || [ "$s" -nt "$o" ]; then
    cp "$s" "$o"
    echo "$s" >> compiled.log
    entries="$entries${entries:+,}{\"directory\":\"$PWD\",\"command\":\"cc -c $s\",\"file\":\"$s\"}"
  fi
done
printf '[%s]\n' "$entries" > compile_commands.json
"#;
        let root = std::env::temp_dir().join(format!("ngnomes-tools-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("build.sh"), BUILD).unwrap();
        fs::write(root.join("a.c"), "int a(void) { return 1; }\n").unwrap();
        fs::write(root.join("b.c"), "int b(void) { return 2; }\n").unwrap();
        let inv = SourceInventory { sources: vec![PathBuf::from("a.c"), PathBuf::from("b.c")], build_files: vec![PathBuf::from("build.sh")], ..Default::default() };
        (root, Arc::new(inv))
    }

    /// validate_build, submit_build and run over a real shell in `root`.
    fn host_tools(root: &Path, inventory: &Arc<SourceInventory>, state: &SharedState) -> (ValidateBuild, SubmitBuild, Run) {
        let sandbox: Arc<dyn Sandbox> = Arc::new(ngnomes_sandbox::HostSandbox::new(root));
        let cfg = BuildConfig::default();
        (
            ValidateBuild { sandbox: sandbox.clone(), cfg: cfg.clone(), state: state.clone(), inventory: inventory.clone() },
            SubmitBuild { sandbox: sandbox.clone(), cfg: cfg.clone(), state: state.clone() },
            Run { sandbox, timeout_secs: cfg.step_timeout_secs },
        )
    }

    fn intercepted_proposal() -> Value {
        json!({"build_system":"make","configure":[],"build":["sh build.sh"],"compile_commands":"compile_commands.json"})
    }

    /// Run again over an up-to-date tree, a build that records its compile
    /// database as it runs writes an empty one. A look after the
    /// validation is the agent's own command and builds nothing again: the
    /// submission is accepted with the database validation counted.
    #[tokio::test]
    async fn a_look_after_the_validation_leaves_an_intercepted_database_alone() {
        let (root, inv) = intercepting_tree();
        let state: SharedState = Arc::default();
        let (validate, submit, run) = host_tools(&root, &inv, &state);
        let v = validate.call(intercepted_proposal()).await.unwrap();
        assert!(v.content.starts_with("VALIDATED") && v.content.contains("2 entries, covers 100%"), "{}", v.content);
        let validated = fs::read(root.join("compile_commands.json")).unwrap();
        assert!(run.call(json!({"command": "ls"})).await.unwrap().content.contains("compile_commands.json"));
        let fin = submit.call(intercepted_proposal()).await.unwrap();
        assert!(fin.finish.is_some(), "{}", fin.content);
        assert_eq!(fs::read_to_string(root.join("compiled.log")).unwrap(), "a.c\nb.c\n", "nothing was built again");
        assert_eq!(fs::read(root.join("compile_commands.json")).unwrap(), validated);
        let st = state.lock().unwrap();
        assert!(!st.rebuilt);
        assert_eq!(st.evidence.compile_commands_entries, Some(2));
        fs::remove_dir_all(&root).ok();
    }

    /// Another proposal touched one source and failed. The submitted
    /// proposal's steps run again and compile that source alone, so the
    /// database they write lists it alone; the one validation counted is
    /// written back, and that is the one the layer exports.
    #[tokio::test]
    async fn a_rebuild_puts_back_the_compile_database_validation_counted() {
        let (root, inv) = intercepting_tree();
        let state: SharedState = Arc::default();
        let (validate, submit, _) = host_tools(&root, &inv, &state);
        assert!(validate.call(intercepted_proposal()).await.unwrap().content.starts_with("VALIDATED"));
        let validated = fs::read(root.join("compile_commands.json")).unwrap();
        // A time past any build, so the source is out of date whatever the
        // file system's timestamp resolution.
        let p2 = json!({"build_system":"make","configure":["touch -t 203001010000 a.c"],"build":["false"]});
        assert!(validate.call(p2).await.unwrap().content.starts_with("FAILED"));
        let fin = submit.call(intercepted_proposal()).await.unwrap();
        assert!(fin.finish.is_some(), "{}", fin.content);
        assert_eq!(fs::read_to_string(root.join("compiled.log")).unwrap(), "a.c\nb.c\na.c\n", "the rerun compiled the touched source alone");
        assert_eq!(String::from_utf8(fs::read(root.join("compile_commands.json")).unwrap()).unwrap(), String::from_utf8(validated).unwrap(), "the database validation counted, not the rerun's");
        assert!(fin.content.contains("ran again"), "{}", fin.content);
        let st = state.lock().unwrap();
        assert!(st.rebuilt && !st.stale);
        assert_eq!((st.evidence.compile_commands_entries, st.evidence.compile_commands_coverage), (Some(2), Some(1.0)));
        fs::remove_dir_all(&root).ok();
    }

    /// The validated proposal validated again over an up-to-date tree:
    /// its build compiles nothing and records an empty database, so that
    /// validation fails. Submitting the proposal that validated first
    /// writes back the database that validation counted.
    #[tokio::test]
    async fn a_submission_writes_back_the_database_validation_counted() {
        let (root, inv) = intercepting_tree();
        let state: SharedState = Arc::default();
        let (validate, submit, _) = host_tools(&root, &inv, &state);
        assert!(validate.call(intercepted_proposal()).await.unwrap().content.starts_with("VALIDATED"));
        let validated = fs::read(root.join("compile_commands.json")).unwrap();
        let again = validate.call(intercepted_proposal()).await.unwrap();
        assert!(again.content.starts_with("FAILED"), "{}", again.content);
        assert_eq!(fs::read_to_string(root.join("compile_commands.json")).unwrap(), "[]\n", "the second build recorded nothing");
        let fin = submit.call(intercepted_proposal()).await.unwrap();
        assert!(fin.finish.is_some(), "{}", fin.content);
        assert_eq!(fs::read(root.join("compile_commands.json")).unwrap(), validated);
        assert!(!state.lock().unwrap().rebuilt, "nothing was built again");
        fs::remove_dir_all(&root).ok();
    }

    fn fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!("ngnomes-tools-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("Makefile"), "all:\n\tcc -o x src/a.c\n").unwrap();
        fs::write(root.join("src/a.c"), "int main(void){return 0;}\n").unwrap();
        fs::write(root.join(".env"), "SECRET=1").unwrap();
        fs::write(root.join("README.md"), "Build with make.\n").unwrap();
        root
    }

    #[test]
    fn confine_blocks_escapes_and_secrets() {
        let root = fixture();
        assert!(confine(&root, "Makefile").is_ok());
        assert!(confine(&root, "./src/a.c").is_ok());
        assert_eq!(confine(&root, "").unwrap().1, PathBuf::from("."));
        assert!(confine(&root, "../etc/passwd").unwrap_err().contains(".."));
        assert!(confine(&root, "/etc/passwd").unwrap_err().contains("outside"));
        assert!(confine(&root, ".env").unwrap_err().contains("secret"));
        assert!(confine(&root, "nope.c").is_err());
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn read_list_and_grep_work_within_the_root() {
        let root = fixture();
        let inv = Arc::new(SourceInventory {
            sources: vec![PathBuf::from("src/a.c")],
            build_files: vec![PathBuf::from("Makefile")],
            evidence: vec![PathBuf::from("README.md")],
            total_bytes: 0,
            ..Default::default()
        });
        let ls = ListDir { root: root.clone() }.call(json!({"path": "."})).await.unwrap();
        assert!(ls.content.contains("src/") && ls.content.contains("Makefile"));

        let rf = ReadFile { root: root.clone() }.call(json!({"path": "Makefile", "max_bytes": 4})).await.unwrap();
        assert!(rf.content.starts_with("all:"));
        assert!(rf.content.contains("continue with offset=4"));
        let rf = ReadFile { root: root.clone() }.call(json!({"path": ".env"})).await.unwrap();
        assert!(rf.content.contains("secret"));

        let g = Grep { root: root.clone(), inventory: inv }.call(json!({"pattern": "MAKE"})).await.unwrap();
        assert!(g.content.contains("README.md:1: Build with make."), "{}", g.content);
        assert!(!g.content.contains("SECRET"));
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn validate_then_submit_requires_the_identical_proposal() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("make broken", 2, "no rule");
        let state: SharedState = Arc::default();
        let cfg = BuildConfig { max_attempts: 2, ..BuildConfig::default() };
        let (validate, submit, _) = tools(&sb, cfg, &state);

        let good = json!({"build_system":"make","configure":[],"build":["make all"]});
        let bad = json!({"build_system":"make","configure":[],"build":["make broken"]});

        assert!(submit.call(good.clone()).await.unwrap().content.contains("nothing has been validated"));
        let r = validate.call(bad.clone()).await.unwrap();
        assert!(r.content.starts_with("FAILED (1 of 2"), "{}", r.content);
        assert!(r.content.contains("no rule"));
        let r = validate.call(good.clone()).await.unwrap();
        assert!(r.content.starts_with("VALIDATED (2 of 2"), "{}", r.content);
        assert!(submit.call(bad).await.unwrap().content.contains("differs"));
        let fin = submit.call(good.clone()).await.unwrap();
        assert_eq!(fin.finish.unwrap()["build"][0], "make all");
        // Budget exhausted.
        let r = validate.call(good).await.unwrap();
        assert!(r.content.contains("budget exhausted"));
        assert_eq!(sb.build_commands(), vec!["make broken", "make all"]);
    }

    #[tokio::test]
    async fn validation_demands_artifacts_in_a_fresh_environment() {
        let mut sb = ScriptedSandbox::new();
        sb.fresh = true;
        let sb = Arc::new(sb);
        let state: SharedState = Arc::default();
        let validate = ValidateBuild { sandbox: sb.clone(), cfg: BuildConfig::default(), state: state.clone(), inventory: Arc::default() };
        let p = json!({"build_system":"make","configure":[],"build":["make"]});
        // Steps succeed but nothing was written.
        let r = validate.call(p.clone()).await.unwrap();
        assert!(r.content.contains("FAILED"), "{}", r.content);
        assert!(r.content.contains("nothing was compiled"));
        assert!(state.lock().unwrap().validated.is_none());
        // A direct-to-executable build (no .o files) still counts.
        sb.on_stdout("-perm -u+x", "./src/hello\n");
        let r = validate.call(p.clone()).await.unwrap();
        assert!(r.content.starts_with("VALIDATED"), "{}", r.content);
        assert!(r.content.contains("binaries: src/hello"));
        // Now objects appear too.
        sb.on_stdout("wc -l", "7\n").on_stdout("readelf", "no\n");
        let r = validate.call(p).await.unwrap();
        assert!(r.content.starts_with("VALIDATED"), "{}", r.content);
        assert!(r.content.contains("objects built: 7"));
        assert!(r.content.contains("NO — add -g"));
        assert_eq!(state.lock().unwrap().evidence.objects_built, 7);
    }

    #[tokio::test]
    async fn a_declared_compile_database_must_exist() {
        let sb = Arc::new(ScriptedSandbox::new());
        let state: SharedState = Arc::default();
        let inv = Arc::new(SourceInventory { sources: vec![PathBuf::from("src/a.c")], ..Default::default() });
        let validate = ValidateBuild { sandbox: sb.clone(), cfg: BuildConfig::default(), state: state.clone(), inventory: inv };
        let p = json!({"build_system":"cmake","configure":["cmake -S . -B b"],"build":["cmake --build b"],"compile_commands":"b/compile_commands.json"});
        let r = validate.call(p.clone()).await.unwrap();
        assert!(r.content.contains("declared but does not exist"), "{}", r.content);
        sb.with_file("b/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());
        let r = validate.call(p).await.unwrap();
        assert!(r.content.starts_with("VALIDATED"), "{}", r.content);
        assert!(r.content.contains("1 entries, covers 100%"), "{}", r.content);
    }

    #[tokio::test]
    async fn an_up_to_date_rebuild_after_a_compiled_attempt_is_not_a_no_op() {
        let mut sb = ScriptedSandbox::new();
        sb.fresh = true;
        let sb = Arc::new(sb);
        let state: SharedState = Arc::default();
        let validate = ValidateBuild { sandbox: sb.clone(), cfg: BuildConfig::default(), state: state.clone(), inventory: Arc::default() };
        let p = json!({"build_system":"make","configure":[],"build":["make"]});
        let r = validate.call(p.clone()).await.unwrap();
        assert!(r.content.contains("produced no object files"), "{}", r.content);
        state.lock().unwrap().compiled = true;
        let r = validate.call(p).await.unwrap();
        assert!(r.content.starts_with("VALIDATED") && r.content.contains("an earlier attempt compiled the tree"), "{}", r.content);
    }

    #[tokio::test]
    async fn setup_is_refused_where_system_changes_are_not_allowed() {
        let mut sb = ScriptedSandbox::new();
        sb.allow_system_changes = false;
        let validate = ValidateBuild { sandbox: Arc::new(sb), cfg: BuildConfig::default(), state: Arc::default(), inventory: Arc::default() };
        let r = validate
            .call(json!({"build_system":"make","setup":["apt-get install -y make"],"configure":[],"build":["make"]}))
            .await
            .unwrap();
        assert!(r.content.contains("does not allow dependency installation"));
        let r = validate.call(json!({"build_system":"make","configure":[],"build":[]})).await.unwrap();
        assert!(r.content.contains("no build steps"));
    }

    #[tokio::test]
    async fn run_tool_goes_through_the_sandbox() {
        let sb = Arc::new(ScriptedSandbox::new());
        let run = Run { sandbox: sb.clone(), timeout_secs: 60 };
        let r = run.call(json!({"command": "cc --version", "timeout_secs": 5})).await.unwrap();
        assert!(r.content.contains("$ cc --version"));
        assert!(run.call(json!({"command": ""})).await.unwrap().content.starts_with("error"));
        assert_eq!(sb.commands(), vec!["cc --version"]);
    }
}
