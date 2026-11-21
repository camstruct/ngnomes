//! The build agent: explore → propose → validate (by building) → submit.

use std::path::Path;
use std::sync::{Arc, Mutex};

use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool};
use ngnomes_core::config::BuildConfig;
use ngnomes_core::domain::{BuildProfile, ProjectKey, SourceInventory};
use ngnomes_core::error::{Error, Result};
use ngnomes_core::scope::ScanKind;
use ngnomes_llm::{ChatMessage, LlmProvider};
use ngnomes_sandbox::{ExecOptions, Sandbox};

use crate::detect::{detect, Detection};
use crate::evidence;
use crate::proposal::Proposal;
use crate::tools::{Grep, ListDir, ReadFile, Run, SharedState, SubmitBuild, ValidateBuild};

const SYSTEM_PROMPT: &str = "\
You are the build-environment agent of nGnomes, a vulnerability remediation harness for C/C++ projects. \
Your job: work out how to build the project from source so later stages can compile and test it, \
prove it by building inside the sandbox, and submit a structured build profile.

How to work:
1. Study the project first: list_dir, read_file and grep over build files, CI workflows, Dockerfiles, INSTALL/BUILDING/README docs and top-level scripts. CI configs and Dockerfiles usually show exactly how maintainers build.
2. Use `run` to inspect the sandbox (tool versions, what is installed), to try individual steps, and to install missing build dependencies when the sandbox allows it (e.g. `apt-get update && apt-get install -y build-essential cmake ...`). Always use non-interactive flags (-y, DEBIAN_FRONTEND=noninteractive).
3. Prefer an out-of-tree Debug build with debug info and low optimization, and export compile_commands.json when the build system can (CMake: -DCMAKE_EXPORT_COMPILE_COMMANDS=ON; Meson does it by default; otherwise `bear -- make` is acceptable if bear is installed).
4. Call validate_build with a complete proposal. If it fails, read the output, fix the actual cause, and validate again. Do not repeat identical steps.
5. Only after validate_build reports VALIDATED, call submit_build with exactly that proposal.

Large projects: when the project is big (thousands of files; kernels, browsers, large frameworks) do not validate a full build. Set build_subset to a template that builds one directory or target ({target}), choose validate_target as a small, representative target — preferably inside the operator's area of interest — and validate that. Record how to build everything in `build` anyway.

Also fill in: `test` (how maintainers run the test suite, taken from the CI workflows or the tests' own documentation rather than from memory; validation runs it after a full build and refuses a command that runs no tests; empty if the project has none), `sanitized` (a second configuration with AddressSanitizer+UBSan, or for the Linux kernel the KASAN/UBSAN config fragments), `compile_commands` (path after configure), `dependencies` (packages/tools needed), `notes` (quirks, what you skipped and why). Keep steps minimal and reproducible: no tests, no install, no cleaning unless required.";

/// What the agent produced, plus the record of how.
#[derive(Debug, Clone)]
pub struct BuildResult {
    pub profile: BuildProfile,
    pub attempts: u32,
    pub agent_steps: u32,
    pub tool_calls: u32,
    pub transcript: Vec<ChatMessage>,
    /// The test command's run during validation, when validation ran it.
    pub tests: Option<crate::tools::TestRun>,
}

pub struct BuildAgent {
    llm: Arc<dyn LlmProvider>,
    sandbox: Arc<dyn Sandbox>,
    cfg: BuildConfig,
    observer: Option<Arc<dyn ngnomes_agent::AgentObserver>>,
    steering: Option<Arc<dyn ngnomes_agent::Steering>>,
}

impl BuildAgent {
    pub fn new(llm: Arc<dyn LlmProvider>, sandbox: Arc<dyn Sandbox>, cfg: BuildConfig) -> Self {
        Self { llm, sandbox, cfg, observer: None, steering: None }
    }
    pub fn with_observer(mut self, observer: Option<Arc<dyn ngnomes_agent::AgentObserver>>) -> Self {
        self.observer = observer;
        self
    }
    pub fn with_steering(mut self, steering: Option<Arc<dyn ngnomes_agent::Steering>>) -> Self {
        self.steering = steering;
        self
    }

    /// Learn and validate a build. `base_image` is recorded in the profile;
    /// `previous` is a validated profile of an earlier version of the same
    /// project, offered to the agent as the first thing to try.
    #[allow(clippy::too_many_arguments)]
    pub async fn synthesize(
        &self,
        root: &Path,
        inventory: &SourceInventory,
        key: ProjectKey,
        scan_kind: &ScanKind,
        base_image: Option<String>,
        hints: Option<&str>,
        previous: Option<&BuildProfile>,
    ) -> Result<BuildResult> {
        let detection = detect(inventory, &self.cfg.build_dir);
        let state: SharedState = Arc::new(Mutex::new(Default::default()));
        let inv = Arc::new(inventory.clone());
        let tools: Vec<Arc<dyn Tool>> = vec![
            Arc::new(ListDir { root: root.to_path_buf() }),
            Arc::new(ReadFile { root: root.to_path_buf() }),
            Arc::new(Grep { root: root.to_path_buf(), inventory: inv.clone() }),
            Arc::new(Run { sandbox: self.sandbox.clone(), timeout_secs: self.cfg.step_timeout_secs }),
            Arc::new(ValidateBuild { sandbox: self.sandbox.clone(), cfg: self.cfg.clone(), state: state.clone(), inventory: inv }),
            Arc::new(SubmitBuild { sandbox: self.sandbox.clone(), cfg: self.cfg.clone(), state: state.clone() }),
        ];
        let agent = AgentLoop::new(
            self.llm.clone(),
            tools,
            AgentConfig { max_steps: self.cfg.max_agent_steps, ..AgentConfig::default() }.nudged(2).labelled("build: synthesize profile").observed(self.observer.clone()).steered(self.steering.clone()),
        );
        let task = task_prompt(root, inventory, &detection, scan_kind, &self.cfg, self.sandbox.as_ref(), base_image.as_deref(), hints, previous);

        let run = match agent.run(SYSTEM_PROMPT, &task).await {
            Ok(r) => r,
            Err(Error::Provider(msg)) => return self.fallback(inventory, key, &detection, base_image, previous, msg).await,
            Err(e) => return Err(e),
        };

        let attempts = state.lock().unwrap().attempts;
        match run.outcome {
            AgentOutcome::Finished(value) => {
                let proposal: Proposal = serde_json::from_value(value)?;
                let mut profile = proposal.clone().into_profile(key, base_image);
                profile.validated = true;
                profile.validation = proposal.validation_scope();
                profile.evidence = state.lock().unwrap().evidence.clone();
                profile.attempts = attempts;
                profile.agent_steps = run.steps;
                if state.lock().unwrap().rebuilt {
                    profile.notes.push_str("\nthe build steps ran again before this profile was submitted: another proposal's steps had run in the build container after it validated");
                    if profile.compile_commands.is_some() {
                        profile.notes.push_str(". The compile database is the one validation read, written back after them");
                    }
                }
                let tests = state.lock().unwrap().tests.clone();
                Ok(BuildResult { profile, attempts, agent_steps: run.steps, tool_calls: run.tool_calls, transcript: run.transcript, tests })
            }
            AgentOutcome::Answered(text) => {
                let st = state.lock().unwrap();
                Err(Error::Other(format!(
                    "build agent stopped without submitting a validated build after {} validation attempt(s).\nAgent said: {}\n{}",
                    st.attempts,
                    text.trim(),
                    st.last_error.as_deref().map(|e| format!("Last failure:\n{e}")).unwrap_or_default()
                )))
            }
            AgentOutcome::StepsExhausted => {
                let st = state.lock().unwrap();
                Err(Error::Other(format!(
                    "build agent exhausted its {} steps without submitting a validated build ({} validation attempt(s)).\n{}",
                    self.cfg.max_agent_steps,
                    st.attempts,
                    st.last_error.as_deref().map(|e| format!("Last failure:\n{e}")).unwrap_or_default()
                )))
            }
        }
    }

    /// No model: run the previous version's profile if there is one,
    /// otherwise the heuristic steps, once in the sandbox.
    async fn fallback(
        &self,
        inventory: &SourceInventory,
        key: ProjectKey,
        detection: &Detection,
        base_image: Option<String>,
        previous: Option<&BuildProfile>,
        provider_msg: String,
    ) -> Result<BuildResult> {
        let (label, proposal) = match previous {
            Some(prev) if prev.setup.is_empty() || self.sandbox.allows_system_changes() => {
                let mut p = Proposal::from_profile(prev);
                p.notes = format!("reused from a previous version without a model; {}", prev.notes).trim_end_matches("; ").to_string();
                ("previous version's profile", p)
            }
            _ if detection.steps.is_empty() => {
                return Err(Error::Other(format!(
                    "unknown build system and no model available to work it out ({provider_msg})"
                )));
            }
            _ => {
                let (configure, build) = detection.split_steps();
                (
                    "heuristic",
                    Proposal {
                        build_system: detection.system.as_str().into(),
                        configure,
                        build,
                        dependencies: detection.tools.clone(),
                        notes: "heuristic profile: produced without a model; no test, subset or sanitizer information".into(),
                        ..Proposal::default()
                    },
                )
            }
        };
        let steps = proposal.validation_steps().map_err(Error::Other)?;
        let opts = ExecOptions::timeout(self.cfg.step_timeout_secs).with_env(proposal.env.clone());
        evidence::mark(self.sandbox.as_ref()).await?;
        let mut outputs = Vec::new();
        for step in &steps {
            let out = self.sandbox.exec(step, &opts).await?;
            let ok = out.success();
            outputs.push(out);
            if !ok {
                let report = outputs.iter().map(|o| o.describe()).collect::<Vec<_>>().join("\n");
                return Err(Error::Other(format!(
                    "{label} build failed and no model is available to revise it ({provider_msg}); output:\n{report}"
                )));
            }
        }
        let (ev, _) = evidence::collect(self.sandbox.as_ref(), inventory, proposal.compile_commands.as_deref()).await?;
        if ev.objects_built == 0 && ev.binaries.is_empty() && self.sandbox.fresh() {
            return Err(Error::Other(format!(
                "{label} build exited 0 but produced no object files or executables in a fresh environment, and no model is available to revise it ({provider_msg})"
            )));
        }
        let scope = proposal.validation_scope();
        let mut profile = proposal.into_profile(key, base_image);
        profile.validated = true;
        profile.validation = scope;
        profile.evidence = ev;
        profile.attempts = 1;
        Ok(BuildResult { profile, attempts: 1, agent_steps: 0, tool_calls: 0, transcript: vec![], tests: None })
    }
}

#[allow(clippy::too_many_arguments)]
fn task_prompt(
    root: &Path,
    inventory: &SourceInventory,
    detection: &Detection,
    scan_kind: &ScanKind,
    cfg: &BuildConfig,
    sandbox: &dyn Sandbox,
    base_image: Option<&str>,
    hints: Option<&str>,
    previous: Option<&BuildProfile>,
) -> String {
    let mut p = String::new();
    p.push_str(&format!(
        "Project: {}\nIn scope: {} C/C++ source/header files ({} KiB), {} build files, {} evidence files (CI, docs, scripts).\n",
        root.file_name().and_then(|n| n.to_str()).unwrap_or("project"),
        inventory.sources.len(),
        inventory.total_bytes / 1024,
        inventory.build_files.len(),
        inventory.evidence.len()
    ));
    p.push_str(&format!(
        "Sandbox: {} backend, work directory {}, base image {}, dependency installation {}.\n",
        sandbox.backend(),
        sandbox.workdir(),
        base_image.unwrap_or("(host)"),
        if sandbox.allows_system_changes() { "ALLOWED (install what you need)" } else { "NOT allowed (report missing deps in `dependencies`)" }
    ));
    p.push_str(&format!("Use this out-of-tree build directory: {}\n", cfg.build_dir.display()));
    p.push_str(&format!("Budgets: {} validation attempts, {} seconds per step.\n", cfg.max_attempts, cfg.step_timeout_secs));

    let large = inventory.sources.len() > cfg.subset_threshold_files;
    if large {
        p.push_str(&format!(
            "\nThis is a LARGE project ({} files > {} threshold): validate a SUBSET build (build_subset + validate_target), not the full build.\n",
            inventory.sources.len(),
            cfg.subset_threshold_files
        ));
    }
    if let ScanKind::Targeted { paths, subsystem } = scan_kind {
        let ps: Vec<_> = paths.iter().map(|x| x.display().to_string()).collect();
        p.push_str(&format!(
            "\nOperator's area of interest (targeted scan): {}{}. {}\n",
            ps.join(", "),
            subsystem.as_ref().map(|s| format!(" (subsystem: {s})")).unwrap_or_default(),
            if large {
                "Prefer a validate_target inside it."
            } else {
                "The project is small, so validate the FULL build (no validate_target) with its tests enabled: later stages need the test suite built, not just this area."
            }
        ));
    }
    if let Some(prev) = previous {
        let prop = Proposal::from_profile(prev);
        p.push_str(&format!(
            "\nA previous version of this project validated with the profile below ({}). The build files have changed since, so it may need adjusting. Validate it FIRST and only adapt what fails:\n{}\n",
            match &prev.validation {
                ngnomes_core::domain::ValidationScope::Subset { target } => format!("subset build `{target}`"),
                _ => "full build".to_string(),
            },
            serde_json::to_string_pretty(&prop).unwrap_or_default()
        ));
    }
    if detection.steps.is_empty() {
        p.push_str("\nHeuristic detection: no recognized top-level build system; investigate.\n");
    } else {
        p.push_str(&format!(
            "\nHeuristic detection (a hint, not verified): {} — conventional steps would be:\n  {}\n",
            detection.system.as_str(),
            detection.steps.join("\n  ")
        ));
    }
    let list = |title: &str, items: &[std::path::PathBuf], cap: usize| -> String {
        if items.is_empty() {
            return String::new();
        }
        let shown: Vec<_> = items.iter().take(cap).map(|x| x.display().to_string()).collect();
        let more = if items.len() > cap { format!("\n  … {} more", items.len() - cap) } else { String::new() };
        format!("\n{title}:\n  {}{more}\n", shown.join("\n  "))
    };
    p.push_str(&list("Build files", &inventory.build_files, 40));
    p.push_str(&list("Evidence files (read these first)", &inventory.evidence, 40));
    if let Some(h) = hints.filter(|h| !h.trim().is_empty()) {
        p.push_str(&format!("\nOperator hints:\n{}\n", h.trim()));
    }
    p.push_str("\nStart by reading the evidence and build files, then validate and submit a build profile.");
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_llm::{MockProvider, UnavailableProvider};
    use ngnomes_sandbox::ScriptedSandbox;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    fn fixture(files: &[(&str, &str)]) -> (PathBuf, SourceInventory) {
        let root = std::env::temp_dir().join(format!("ngnomes-bagent-{}", uuid::Uuid::new_v4()));
        let mut inv = SourceInventory::default();
        for (p, body) in files {
            let full = root.join(p);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, body).unwrap();
            if p.ends_with(".c") {
                inv.sources.push(PathBuf::from(p));
            } else if p.ends_with(".yml") || p.starts_with("README") {
                inv.evidence.push(PathBuf::from(p));
            } else {
                inv.build_files.push(PathBuf::from(p));
            }
        }
        (root, inv)
    }
    fn key() -> ProjectKey {
        ProjectKey { name: "p".into(), content_hash: "h".into() }
    }
    fn cfg() -> BuildConfig {
        BuildConfig { max_attempts: 3, max_agent_steps: 12, ..BuildConfig::default() }
    }

    #[tokio::test]
    async fn explores_validates_and_submits() {
        let (root, inv) = fixture(&[
            ("CMakeLists.txt", "project(x C)\nadd_subdirectory(src)"),
            (".github/workflows/ci.yml", "run: cmake -S . -B build -DUSE_FOO=OFF && cmake --build build"),
            ("src/a.c", ""),
        ]);
        let good = json!({
            "build_system": "cmake",
            "setup": ["apt-get update && apt-get install -y build-essential cmake"],
            "configure": ["cmake -S . -B .ngnomes/build -DUSE_FOO=OFF -DCMAKE_EXPORT_COMPILE_COMMANDS=ON"],
            "build": ["cmake --build .ngnomes/build -j8"],
            "test": ["ctest --test-dir .ngnomes/build"],
            "compile_commands": ".ngnomes/build/compile_commands.json",
            "dependencies": ["cmake", "build-essential"],
            "notes": "USE_FOO must be off"
        });
        let bad = json!({"build_system":"cmake","configure":["cmake -S . -B .ngnomes/build"],"build":["cmake --build .ngnomes/build"]});
        let llm = Arc::new(MockProvider::new());
        llm.push_tool_call("read_file", json!({"path": ".github/workflows/ci.yml"}))
            .push_tool_call("run", json!({"command": "cmake --version"}))
            .push_tool_call("validate_build", bad.clone())
            .push_tool_call("submit_build", bad.clone()) // rejected: not validated
            .push_tool_call("validate_build", good.clone())
            .push_tool_call("submit_build", good.clone());
        // The good configure contains -DUSE_FOO=OFF; only the bare one fails.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("-DUSE_FOO=OFF", 0, "");
        sb.on("cmake -S . -B .ngnomes/build", 1, "CMake Error: Could NOT find Foo");
        // The good proposal declares a compile database, so it must exist after the build.
        sb.with_file(".ngnomes/build/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());

        let agent = BuildAgent::new(llm.clone(), sb.clone(), cfg());
        let res = agent.synthesize(&root, &inv, key(), &ScanKind::Full, Some("ubuntu:24.04".into()), Some("foo is optional"), None).await.unwrap();

        assert!(res.profile.validated);
        assert_eq!(res.profile.build_system, "cmake");
        assert_eq!(res.profile.validation, ngnomes_core::domain::ValidationScope::Full);
        assert_eq!(res.attempts, 2);
        assert_eq!(res.agent_steps, 6);
        assert_eq!(res.profile.setup.len(), 1);
        assert_eq!(res.profile.test, vec!["ctest --test-dir .ngnomes/build".to_string()]);
        assert_eq!(res.profile.compile_commands.as_ref().unwrap(), &PathBuf::from(".ngnomes/build/compile_commands.json"));
        assert_eq!(res.profile.base_image.as_deref(), Some("ubuntu:24.04"));
        assert_eq!(res.profile.evidence.compile_commands_entries, Some(1));
        assert_eq!(res.profile.evidence.compile_commands_coverage, Some(1.0));
        // Commands: cmake --version, bad configure (fails), then setup+good
        // configure+build and the suite of the validated build.
        let cmds = sb.build_commands();
        assert_eq!(cmds[0], "cmake --version");
        assert!(cmds[1].starts_with("cmake -S . -B .ngnomes/build"));
        assert!(cmds[2].starts_with("apt-get update"));
        assert_eq!(cmds.len(), 6, "{cmds:?}");
        assert_eq!(cmds[5], "ctest --test-dir .ngnomes/build");
        assert!(matches!(res.tests, Some(crate::tools::TestRun::Ran(ref b)) if b.passed));
        // The transcript shows the CI file content and the rejection.
        let text: String = res.transcript.iter().map(|m| m.content.clone()).collect::<Vec<_>>().join("\n");
        assert!(text.contains("-DUSE_FOO=OFF && cmake --build build"));
        assert!(text.contains("nothing has been validated yet"));
        assert!(text.contains("Could NOT find Foo"));
        // Task prompt carried hints and evidence list.
        let task = &llm.requests()[0].messages[1].content;
        assert!(task.contains("foo is optional"));
        assert!(task.contains(".github/workflows/ci.yml"));
        assert!(task.contains("Heuristic detection (a hint, not verified): cmake"));
        fs::remove_dir_all(&root).ok();
    }

    /// With a real shell: one turn validates P1 and then P2, which
    /// configures the tree with an option (another setting, a compile
    /// database that lists another file) and fails to build; the next turn
    /// submits P1. The layer reads the compile database out of this tree and
    /// snapshots it, so the tree must be P1's again, not what P2 left.
    #[tokio::test]
    async fn the_tree_left_after_submission_is_the_submitted_proposals() {
        const CONFIGURE: &str = r#"EXTRA=0
for a in "$@"; do [ "$a" = --enable-extra ] && EXTRA=1; done
echo "EXTRA=$EXTRA" > config.sh
if [ "$EXTRA" = 1 ]; then
  printf '[{"directory":"%s","command":"cc -DWITH_EXTRA -c foo.c","file":"foo.c"},{"directory":"%s","command":"cc -DWITH_EXTRA -c extra.c","file":"extra.c"}]\n' "$PWD" "$PWD" > compile_commands.json
else
  printf '[{"directory":"%s","command":"cc -c foo.c","file":"foo.c"}]\n' "$PWD" > compile_commands.json
fi
"#;
        const BUILD: &str = ". ./config.sh\ncp foo.c foo.o\nif [ \"$EXTRA\" = 1 ]; then echo 'extra.c: needs a library this tree lacks' >&2; exit 2; fi\n";
        let (root, inv) = fixture(&[("configure", CONFIGURE), ("build.sh", BUILD), ("foo.c", "int foo(int x) { return x + 1; }\n"), ("extra.c", "int extra(void) { return 1; }\n")]);
        let p1 = json!({"build_system":"autotools","configure":["sh configure"],"build":["sh build.sh"],"compile_commands":"compile_commands.json","notes":"P1"});
        let p2 = json!({"build_system":"autotools","configure":["sh configure --enable-extra"],"build":["sh build.sh"],"compile_commands":"compile_commands.json","notes":"P2"});
        let call = |id: &str, name: &str, args: &serde_json::Value| ngnomes_llm::ToolCall { id: id.into(), name: name.into(), arguments: args.clone() };
        let llm = Arc::new(MockProvider::new());
        llm.push_response(ngnomes_llm::ChatResponse::calls(vec![call("c1", "validate_build", &p1), call("c1-1", "validate_build", &p2)]));
        llm.push_response(ngnomes_llm::ChatResponse::calls(vec![call("c2", "submit_build", &p1)]));
        let sandbox = Arc::new(ngnomes_sandbox::HostSandbox::new(&root));
        let res = BuildAgent::new(llm.clone(), sandbox, cfg()).synthesize(&root, &inv, key(), &ScanKind::Full, None, None, None).await.unwrap();

        let results: Vec<String> = llm.requests()[1].messages.iter().filter(|m| m.role == ngnomes_llm::Role::Tool).map(|m| m.content.lines().nth(1).unwrap_or("").to_string()).collect();
        assert!(results[0].starts_with("VALIDATED") && results[1].starts_with("FAILED"), "{results:?}");
        assert_eq!(fs::read_to_string(root.join("config.sh")).unwrap(), "EXTRA=0\n", "the configuration is P1's");
        let db = fs::read_to_string(root.join("compile_commands.json")).unwrap();
        assert!(!db.contains("extra.c") && !db.contains("WITH_EXTRA"), "the compile database is P1's: {db}");
        assert_eq!(res.profile.plain.configure, vec!["sh configure".to_string()]);
        assert_eq!(res.profile.evidence.compile_commands_entries, Some(1));
        assert_eq!(res.attempts, 2);
        assert!(res.profile.notes.contains("the build steps ran again before this profile was submitted"), "{}", res.profile.notes);
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn large_or_targeted_projects_are_told_to_validate_a_subset() {
        let (root, mut inv) = fixture(&[("Makefile", "all:"), ("Kbuild", ""), ("Kconfig", ""), ("fs/ext4/a.c", "")]);
        inv.sources = (0..3000).map(|i| PathBuf::from(format!("fs/f{i}.c"))).collect();
        let proposal = json!({
            "build_system": "kbuild",
            "configure": ["make defconfig"],
            "build": ["make -j8"],
            "build_subset": "make -j8 {target}",
            "validate_target": "fs/ext4/",
            "sanitized": {"configure": ["scripts/config -e KASAN -e UBSAN && make olddefconfig"], "build": ["make -j8"]}
        });
        let llm = Arc::new(MockProvider::new());
        llm.push_tool_call("validate_build", proposal.clone()).push_tool_call("submit_build", proposal);
        let sb = Arc::new(ScriptedSandbox::new());
        let kind = ScanKind::Targeted { paths: vec![PathBuf::from("fs/ext4")], subsystem: Some("ext4".into()) };
        let res = BuildAgent::new(llm.clone(), sb.clone(), cfg()).synthesize(&root, &inv, key(), &kind, None, None, None).await.unwrap();
        assert_eq!(res.profile.validation, ngnomes_core::domain::ValidationScope::Subset { target: "fs/ext4/".into() });
        assert_eq!(sb.build_commands(), vec!["make defconfig", "make -j8 fs/ext4/"]);
        assert_eq!(res.profile.subset_command("mm/").unwrap(), "make -j8 mm/");
        assert!(res.profile.sanitized.unwrap().configure[0].contains("KASAN"));
        let task = &llm.requests()[0].messages[1].content;
        assert!(task.contains("LARGE project"));
        assert!(task.contains("area of interest (targeted scan): fs/ext4 (subsystem: ext4)"));
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn giving_up_reports_the_last_failure() {
        let (root, inv) = fixture(&[("Makefile", "all:"), ("a.c", "")]);
        let bad = json!({"build_system":"make","configure":[],"build":["make all"]});
        let llm = Arc::new(MockProvider::new());
        llm.push_tool_call("validate_build", bad.clone()).push_tool_call("validate_build", bad.clone()).push("I cannot build this: libfoo is missing.");
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("make", 2, "make: *** No rule to make target 'all'.  Stop.");
        let err = BuildAgent::new(llm, sb, cfg()).synthesize(&root, &inv, key(), &ScanKind::Full, None, None, None).await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("without submitting"), "{msg}");
        assert!(msg.contains("2 validation attempt(s)"), "{msg}");
        assert!(msg.contains("libfoo is missing"), "{msg}");
        assert!(msg.contains("No rule to make target"), "{msg}");
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn step_exhaustion_is_reported() {
        let (root, inv) = fixture(&[("Makefile", "all:"), ("a.c", "")]);
        let llm = Arc::new(MockProvider::new());
        llm.push_tool_call("list_dir", json!({"path": "."}));
        let sb = Arc::new(ScriptedSandbox::new());
        let c = BuildConfig { max_agent_steps: 3, ..cfg() };
        let err = BuildAgent::new(llm, sb, c).synthesize(&root, &inv, key(), &ScanKind::Full, None, None, None).await.unwrap_err();
        assert!(err.to_string().contains("exhausted its 3 steps"), "{err}");
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn no_model_falls_back_to_heuristics_in_the_sandbox() {
        let (root, inv) = fixture(&[("Makefile", "all:\n\ttrue"), ("a.c", "")]);
        let sb = Arc::new(ScriptedSandbox::new());
        let res = BuildAgent::new(Arc::new(UnavailableProvider::new("no key")), sb.clone(), cfg())
            .synthesize(&root, &inv, key(), &ScanKind::Full, None, None, None)
            .await
            .unwrap();
        assert!(res.profile.validated);
        assert_eq!(res.profile.build_system, "make");
        assert_eq!(res.agent_steps, 0);
        assert!(sb.build_commands()[0].starts_with("make -j"));
        assert!(res.profile.notes.contains("heuristic"));

        sb.on("make", 2, "fatal: libfoo missing");
        let err = BuildAgent::new(Arc::new(UnavailableProvider::new("no key")), sb.clone(), cfg())
            .synthesize(&root, &inv, key(), &ScanKind::Full, None, None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("libfoo missing"), "{err}");
        assert!(err.to_string().contains("no model is available"), "{err}");

        let (root2, inv2) = fixture(&[("a.c", "")]);
        let err = BuildAgent::new(Arc::new(UnavailableProvider::new("no key")), Arc::new(ScriptedSandbox::new()), cfg())
            .synthesize(&root2, &inv2, key(), &ScanKind::Full, None, None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unknown build system"), "{err}");
        fs::remove_dir_all(&root).ok();
        fs::remove_dir_all(&root2).ok();
    }

    #[tokio::test]
    async fn a_previous_profile_warm_starts_the_agent_and_the_fallback() {
        let (root, inv) = fixture(&[("CMakeLists.txt", "project(x C)"), ("a.c", "")]);
        let mut prev = BuildProfile::empty(key());
        prev.build_system = "cmake".into();
        prev.setup = vec!["apt-get install -y cmake".into()];
        prev.plain.configure = vec!["cmake -S . -B .ngnomes/build -DUSE_FOO=OFF".into()];
        prev.plain.build = vec!["cmake --build .ngnomes/build".into()];
        prev.test = vec!["ctest".into()];
        prev.validated = true;

        // With a model: the prompt carries the previous profile.
        let prop = serde_json::to_value(Proposal::from_profile(&prev)).unwrap();
        let llm = Arc::new(MockProvider::new());
        llm.push_tool_call("validate_build", prop.clone()).push_tool_call("submit_build", prop);
        let sb = Arc::new(ScriptedSandbox::new());
        let res = BuildAgent::new(llm.clone(), sb.clone(), cfg())
            .synthesize(&root, &inv, key(), &ScanKind::Full, None, None, Some(&prev))
            .await
            .unwrap();
        assert_eq!(res.profile.test, vec!["ctest".to_string()]);
        let task = &llm.requests()[0].messages[1].content;
        assert!(task.contains("previous version of this project validated"), "{task}");
        assert!(task.contains("-DUSE_FOO=OFF"));

        // Without a model: the previous profile is executed instead of heuristics.
        let sb = Arc::new(ScriptedSandbox::new());
        let res = BuildAgent::new(Arc::new(UnavailableProvider::new("no key")), sb.clone(), cfg())
            .synthesize(&root, &inv, key(), &ScanKind::Full, None, None, Some(&prev))
            .await
            .unwrap();
        assert_eq!(sb.build_commands()[0], "apt-get install -y cmake");
        assert!(sb.build_commands()[1].contains("-DUSE_FOO=OFF"));
        assert!(res.profile.notes.starts_with("reused from a previous version"));

        // Host sandbox cannot run `setup`: heuristics instead.
        let mut host_like = ScriptedSandbox::new();
        host_like.allow_system_changes = false;
        let host_like = Arc::new(host_like);
        let res = BuildAgent::new(Arc::new(UnavailableProvider::new("no key")), host_like.clone(), cfg())
            .synthesize(&root, &inv, key(), &ScanKind::Full, None, None, Some(&prev))
            .await
            .unwrap();
        assert!(host_like.build_commands()[0].starts_with("cmake -S . -B .ngnomes/build -DCMAKE_BUILD_TYPE=Debug"));
        assert!(res.profile.notes.contains("heuristic"));
        fs::remove_dir_all(&root).ok();
    }
}
