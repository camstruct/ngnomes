//! Project-semantics mining (README Layer 5): once per tree, cached by
//! tree hash. A main-tier agent reads style files, docs and — when the
//! clone is not shallow — the fix history, then submits a structured
//! record. Git runs inside the sandbox, never on the host. How the
//! project tests itself is a separate study (`testing`).

use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_agent::fs_tools::{Grep, ListDir, ReadFile};
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool, ToolResult};
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{now, ProjectSemantics, SourceInventory};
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

/// The copied-in checkout is owned by another user than the container's;
/// git refuses it ("dubious ownership") unless told the directory is safe.
const GIT: &str = "git -c safe.directory='*'";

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
        let probe = self.sandbox.exec(&format!("{GIT} rev-parse --is-shallow-repository 2>/dev/null; {GIT} rev-list --count HEAD 2>/dev/null"), &ExecOptions::timeout(30)).await?;
        let lines: Vec<&str> = probe.stdout.lines().collect();
        if !probe.success() || lines.is_empty() {
            // Say which it is: a checkout whose image lacks git is a
            // harness gap, not a property of the project.
            let state = self.sandbox.exec("test -e .git && echo checkout; command -v git >/dev/null 2>&1 && echo git", &ExecOptions::timeout(30)).await?;
            let why = match (state.stdout.contains("checkout"), state.stdout.lines().any(|l| l.trim() == "git")) {
                (true, false) => "git history unavailable: the tree is a checkout but git is not installed in the build image",
                (true, true) => "git history unavailable: git could not read the checkout",
                _ => "no git history in the tree (not a git checkout)",
            };
            return Ok(ToolResult::text(format!("{why}; use CHANGELOG/NEWS/docs instead")));
        }
        let shallow = lines.first().map(|l| l.trim() == "true").unwrap_or(true);
        let commits: u32 = lines.get(1).and_then(|l| l.trim().parse().ok()).unwrap_or(0);
        if shallow || commits < 3 {
            return Ok(ToolResult::text(format!("git history unavailable: {} ({} commit(s) reachable); use CHANGELOG/NEWS/docs instead", if shallow { "shallow clone" } else { "too few commits" }, commits)));
        }
        let cmd = format!("{GIT} log -n {count} -i -E --grep='{pattern}' --format='%h %s' 2>/dev/null");
        let log = self.sandbox.exec(&cmd, &ExecOptions::timeout(60)).await?;
        let mut out = String::new();
        for l in log.stdout.lines().take(count as usize) {
            let sha = l.split_whitespace().next().unwrap_or("");
            if sha.is_empty() {
                continue;
            }
            let show = self.sandbox.exec(&format!("{GIT} show --stat -p --format='%h %s%n%b' {sha} -- '*.c' '*.h' '*.cc' '*.cpp' 2>/dev/null | head -120"), &ExecOptions::timeout(60)).await?;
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
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    contracts: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_list")]
    fix_examples: Vec<String>,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    notes: String,
}
struct Submit;
#[async_trait]
impl Tool for Submit {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "submit_semantics".into(),
            description: "Finish with the project's conventions.".into(),
            parameters: json!({"type":"object","properties":{
                "style":{"type":"array","items":{"type":"string"}},
                "error_handling":{"type":"array","items":{"type":"string"}},
                "contracts":{"type":"array","items":{"type":"string"}},
                "fix_examples":{"type":"array","items":{"type":"string"}},
                "notes":{"type":"string"}},
                "required":["style","error_handling"]}),
        }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        Ok(ToolResult::finish("recorded", args))
    }
}

/// Mine (or reuse) the semantics for this tree.
pub async fn ensure(ctx: &LayerContext, inventory: &Arc<SourceInventory>, sandbox: &Arc<dyn Sandbox>) -> Result<(ProjectSemantics, bool)> {
    let hash = tree_hash(&ctx.scope.root, inventory);
    // A record without conventions is a run that was cut short; mine again.
    if let Some(s) = ctx.store.cached_semantics(&hash)?.filter(|s| !s.style.is_empty() || !s.error_handling.is_empty()) {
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
    let agent = AgentLoop::new(llm, tools, AgentConfig { max_steps: cfg.semantics_max_steps, ..AgentConfig::default() }.nudged(2).labelled("project semantics").observed(ctx.agent_observer()).steered(ctx.agent_steering()));
    let evidence: Vec<String> = inventory.evidence.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    let task = format!(
        "Project root: {}\n{} source file(s); build files: {}; evidence files (docs, CI): {}\nStart with list_dir on the root, read CONTRIBUTING/README/style files and two or three source files, call git_history, then submit_semantics.",
        root.display(),
        inventory.sources.len(),
        inventory.build_files.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(", "),
        if evidence.is_empty() { "none".into() } else { evidence.join(", ") }
    );
    let model = ctx.model_for(Tier::Main);
    let mut sem = ProjectSemantics { id: uuid::Uuid::new_v4(), tree_hash: hash, model, created_at: now(), ..Default::default() };
    let mut submitted = false;
    match agent.run(crate::prompts::SEMANTICS_SYSTEM, &task).await {
        Ok(run) => {
            if let AgentOutcome::Finished(v) = run.outcome {
                submitted = true;
                let j: SemanticsJson = serde_json::from_value(v).unwrap_or_default();
                sem.style = j.style;
                sem.error_handling = j.error_handling;
                sem.contracts = j.contracts;
                sem.fix_examples = j.fix_examples;
                sem.notes = j.notes;
            } else {
                sem.notes = "semantics agent ended without submitting".into();
            }
        }
        Err(e) => sem.notes = format!("semantics unavailable: {e}"),
    }
    if submitted {
        ctx.store.cache_semantics(&sem)?;
    }
    ctx.store.put_semantics(ctx.scan, sem.clone())?;
    Ok((sem, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_sandbox::ScriptedSandbox;

    #[tokio::test]
    async fn a_checkout_without_git_in_the_image_is_reported_as_such() {
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("rev-parse", 127, "");
        sb.on_stdout("test -e .git", "checkout\n");
        let r = GitHistory { sandbox: sb.clone() }.call(json!({})).await.unwrap();
        let text = format!("{r:?}");
        assert!(text.contains("git is not installed in the build image"), "{text}");
        assert!(sb.commands()[0].contains("safe.directory"), "{:?}", sb.commands());
    }
}
