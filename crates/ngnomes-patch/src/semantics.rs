//! Project-semantics mining (README Layer 5): once per tree, cached by
//! tree hash. A main-tier agent reads style files, docs, tests and — when
//! the clone is not shallow — the fix history, then submits a structured
//! record. Git runs inside the sandbox, never on the host.

use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_agent::fs_tools::{Grep, ListDir, ReadFile};
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{now, ProjectSemantics, SourceInventory, TestFramework};
use ngnomes_core::error::Result;
use ngnomes_llm::ToolSpec;
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::ledger::LedgeredLlm;
use ngnomes_sandbox::{ExecOptions, Sandbox};
use serde::Deserialize;
use serde_json::{json, Value};

/// SHA-256 over the sorted (path, content hash) pairs of the inventory.
pub fn tree_hash(root: &std::path::Path, inventory: &SourceInventory) -> String {
    use sha2::{Digest, Sha256};
    let mut paths: Vec<_> = inventory.sources.iter().chain(inventory.build_files.iter()).collect();
    paths.sort();
    let mut h = Sha256::new();
    for p in paths {
        h.update(p.to_string_lossy().as_bytes());
        h.update(b"\0");
        if let Ok(bytes) = std::fs::read(root.join(p)) {
            h.update(Sha256::digest(&bytes));
        }
        h.update(b"\n");
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

struct GitHistory {
    sandbox: Arc<dyn Sandbox>,
}
#[async_trait]
impl Tool for GitHistory {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "git_history".into(), description: "Recent bug-fix commits of the project (subject + diffstat + a capped diff), when the clone has history. `pattern` filters subjects (default: fix|overflow|leak|crash|cve|use-after|null).".into(), parameters: json!({"type":"object","properties":{"pattern":{"type":"string"},"count":{"type":"integer"}},"required":[]}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        let pattern = args["pattern"].as_str().filter(|p| !p.trim().is_empty() && !p.contains('\'')).unwrap_or("fix|overflow|leak|crash|cve|use-after|null|bound");
        let count = args["count"].as_u64().unwrap_or(8).clamp(1, 20);
        let probe = self.sandbox.exec("git rev-parse --is-shallow-repository 2>/dev/null; git rev-list --count HEAD 2>/dev/null", &ExecOptions::timeout(30)).await?;
        let lines: Vec<&str> = probe.stdout.lines().collect();
        if !probe.success() || lines.is_empty() {
            return Ok(ToolResult::text("no git history in the tree (not a git checkout); use CHANGELOG/NEWS/docs instead"));
        }
        let shallow = lines.first().map(|l| l.trim() == "true").unwrap_or(true);
        let commits: u32 = lines.get(1).and_then(|l| l.trim().parse().ok()).unwrap_or(0);
        if shallow || commits < 3 {
            return Ok(ToolResult::text(format!("git history unavailable: {} ({} commit(s) reachable); use CHANGELOG/NEWS/docs instead", if shallow { "shallow clone" } else { "too few commits" }, commits)));
        }
        let cmd = format!("git log -n {count} -i -E --grep='{pattern}' --format='%h %s' 2>/dev/null");
        let log = self.sandbox.exec(&cmd, &ExecOptions::timeout(60)).await?;
        let mut out = String::new();
        for l in log.stdout.lines().take(count as usize) {
            let sha = l.split_whitespace().next().unwrap_or("");
            if sha.is_empty() {
                continue;
            }
            let show = self.sandbox.exec(&format!("git show --stat -p --format='%h %s%n%b' {sha} -- '*.c' '*.h' '*.cc' '*.cpp' 2>/dev/null | head -120"), &ExecOptions::timeout(60)).await?;
            out.push_str(&format!("=== {l}\n{}\n", ngnomes_agent::truncate(&show.stdout, 3000)));
        }
        Ok(ToolResult::text(if out.is_empty() { "no matching commits".into() } else { out }))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SemanticsJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    style: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    error_handling: Vec<String>,
    test_framework: Option<TestFrameworkJson>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    contracts: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    fix_examples: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    notes: String,
}
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TestFrameworkJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    name: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    test_dir: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    how_to_add: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    how_to_run: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    example_file: String,
}

struct Submit;
#[async_trait]
impl Tool for Submit {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_semantics".into(),
            description: "Finish with the project's conventions. Leave test_framework null if no framework exists in the tree.".into(),
            parameters: json!({"type":"object","properties":{
                "style":{"type":"array","items":{"type":"string"}},
                "error_handling":{"type":"array","items":{"type":"string"}},
                "test_framework":{"type":["object","null"],"properties":{"name":{"type":"string"},"test_dir":{"type":"string"},"how_to_add":{"type":"string"},"how_to_run":{"type":"string"},"example_file":{"type":"string"}}},
                "contracts":{"type":"array","items":{"type":"string"}},
                "fix_examples":{"type":"array","items":{"type":"string"}},
                "notes":{"type":"string"}},
                "required":["style","error_handling"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        if let Some(t) = args.get("test_framework").filter(|t| t.is_object()) {
            if t["how_to_run"].as_str().unwrap_or("").trim().is_empty() || t["test_dir"].as_str().unwrap_or("").trim().is_empty() {
                return Ok(ToolResult::error("test_framework needs test_dir and how_to_run (a command from the project root); if you cannot find them, set test_framework to null"));
            }
        }
        Ok(ToolResult::finish("recorded", args))
    }
}

/// Mine (or reuse) the semantics for this tree.
pub async fn ensure(ctx: &LayerContext, inventory: &Arc<SourceInventory>, sandbox: &Arc<dyn Sandbox>) -> Result<(ProjectSemantics, bool)> {
    let hash = tree_hash(&ctx.scope.root, inventory);
    if let Some(s) = ctx.store.cached_semantics(&hash)? {
        ctx.store.put_semantics(ctx.scan, s.clone())?;
        return Ok((s, true));
    }
    let root = ctx.scope.root.clone();
    let tools: Vec<Arc<dyn Tool>> = vec![
        Arc::new(ListDir { root: root.clone() }),
        Arc::new(ReadFile { root: root.clone() }),
        Arc::new(Grep { root: root.clone(), inventory: Arc::clone(inventory) }),
        Arc::new(GitHistory { sandbox: Arc::clone(sandbox) }),
        Arc::new(Submit),
    ];
    let cfg = &ctx.config.patch;
    let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(LedgeredLlm::new(ctx.clone(), Tier::Main, cfg.max_tokens_per_cluster));
    let agent = AgentLoop::new(llm, tools, AgentConfig { max_steps: cfg.semantics_max_steps, ..AgentConfig::default() }.labelled("project semantics").observed(ctx.agent_observer()).steered(ctx.agent_steering()));
    let evidence: Vec<String> = inventory.evidence.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    let task = format!(
        "Project root: {}\n{} source file(s); build files: {}; evidence files (docs, CI): {}\nStart with list_dir on the root and the test directory, read CONTRIBUTING/README/style files, look at one existing test, call git_history, then submit_semantics.",
        root.display(),
        inventory.sources.len(),
        inventory.build_files.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(", "),
        if evidence.is_empty() { "none".into() } else { evidence.join(", ") }
    );
    let model = ctx.config.llm.model_for(Tier::Main);
    let mut sem = ProjectSemantics { id: uuid::Uuid::new_v4(), tree_hash: hash, model, created_at: now(), ..Default::default() };
    match agent.run(crate::prompts::SEMANTICS_SYSTEM, &task).await {
        Ok(run) => {
            if let AgentOutcome::Finished(v) = run.outcome {
                let j: SemanticsJson = serde_json::from_value(v).unwrap_or_default();
                sem.style = j.style;
                sem.error_handling = j.error_handling;
                sem.contracts = j.contracts;
                sem.fix_examples = j.fix_examples;
                sem.notes = j.notes;
                sem.test_framework = j.test_framework.filter(|t| !t.how_to_run.trim().is_empty()).map(|t| TestFramework { name: t.name, test_dir: t.test_dir, how_to_add: t.how_to_add, how_to_run: t.how_to_run, example_file: t.example_file });
            } else {
                sem.notes = "semantics agent ended without submitting".into();
            }
        }
        Err(e) => sem.notes = format!("semantics unavailable: {e}"),
    }
    ctx.store.cache_semantics(&sem)?;
    ctx.store.put_semantics(ctx.scan, sem.clone())?;
    Ok((sem, false))
}
