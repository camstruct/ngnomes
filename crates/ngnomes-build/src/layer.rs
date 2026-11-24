//! The orchestrated Layer 1.

use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_core::config::{PipelineConfig, SandboxBackend, SandboxConfig};
use ngnomes_core::domain::{BuildProfile, ProjectKey};
use ngnomes_core::error::{Error, Result};
use ngnomes_orchestrator::{Layer, LayerContext, LayerReport};
use ngnomes_sandbox::{ExecOptions, Sandbox, SandboxSpec};
use serde::Serialize;

use crate::agent::BuildAgent;
use crate::key::project_key;
use crate::tools::{run_tests, TestRun};

pub const NAME: &str = "build";
/// Shared-lab category where the validated profile is published for peers.
pub const LAB_CATEGORY: &str = "build-profile";

#[derive(Debug, Default, Clone, Copy)]
pub struct BuildLayer;

impl BuildLayer {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Serialize)]
struct LabEntry<'a> {
    reused: bool,
    profile: &'a BuildProfile,
}

/// What the profile's validity depends on besides the build files.
pub fn env_fingerprint(cfg: &SandboxConfig) -> String {
    match cfg.backend {
        SandboxBackend::Docker => format!("docker|{}|{:?}", cfg.image, cfg.mount).to_ascii_lowercase(),
        SandboxBackend::Host => "host".into(),
    }
}

/// The most recent validated profile of an earlier version of this project.
fn previous_profile(ctx: &LayerContext, key: &ProjectKey) -> Result<Option<BuildProfile>> {
    Ok(ctx
        .store
        .build_profiles()?
        .into_iter()
        .filter(|p| p.validated && p.key.name == key.name && p.key != *key)
        .max_by_key(|p| p.created_at))
}

/// Run the profile's test command once on the unpatched tree.
async fn test_baseline(sandbox: &dyn Sandbox, profile: &BuildProfile, timeout_secs: u64) -> Result<Option<TestRun>> {
    if profile.test.is_empty() {
        return Ok(None);
    }
    run_tests(sandbox, &profile.test, &profile.plain.env, timeout_secs).await.map(Some)
}

/// Something the harness itself needs, installed into an image by fixed
/// text: run by code, never by an agent, as a harness need and not a
/// project dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Install {
    /// What is installed, as the notes name it.
    pub name: String,
    /// The fixed shell text that installs it, the only command run for it.
    pub script: String,
    /// What the harness needs it for, as the notes say.
    pub purpose: String,
    /// A line the script prints when it ran to its end without installing
    /// all it was for (a package the distribution may not have): what is
    /// there then decides, not the script.
    pub incomplete: Option<String>,
}

impl Install {
    /// A package named like the tool, by the image's own package manager.
    pub fn tool(tool: &str, purpose: &str) -> Self {
        let script = format!(
            "(command -v apt-get >/dev/null 2>&1 && apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends {tool}) \
             || (command -v apk >/dev/null 2>&1 && apk add --no-cache {tool}) \
             || (command -v dnf >/dev/null 2>&1 && dnf install -y {tool})"
        );
        Self { name: tool.into(), script, purpose: purpose.into(), incomplete: None }
    }
}

/// Installs of one thing tried for a profile before its failure is final.
pub const MAX_INSTALL_ATTEMPTS: u32 = 3;

/// What became of an install into an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// Nothing was tried: the configuration rules out what it takes
    /// (another backend, no network, no snapshots). Nothing is recorded,
    /// and a later scan tries again.
    NotTried(String),
    /// The script ran to its end, and the image holds what it installed.
    Installed {
        /// The script said it could not install all it was for.
        incomplete: bool,
    },
    /// The script did not run to its end (a mirror, a proxy, a time
    /// limit), or the image could not be committed with what it did.
    Failed(String),
}

impl InstallOutcome {
    pub fn installed(&self) -> bool {
        matches!(self, InstallOutcome::Installed { .. })
    }
    /// An install was attempted, whatever came of it.
    pub fn tried(&self) -> bool {
        !matches!(self, InstallOutcome::NotTried(_))
    }
    /// Whether what the install was for is out of the profile's reach for
    /// good, given whether it `works` after this outcome (the caller's
    /// probe says) and the `attempts` tried so far, this one included. It
    /// is when an install ran to its end, said nothing was missing, and
    /// what it installed does not work (a C library or a distribution the
    /// package does not serve), or when the attempts allowed are spent. An
    /// install that did not run to its end, or said it could not install
    /// everything, is tried again on a later scan.
    pub fn is_final(&self, works: bool, attempts: u32) -> bool {
        match self {
            _ if works => false,
            InstallOutcome::NotTried(_) => false,
            InstallOutcome::Installed { incomplete: false } => true,
            _ => attempts >= MAX_INSTALL_ATTEMPTS,
        }
    }
}

/// Run an install's fixed script in a container that may change its
/// system, and note on the profile what came of it. Whether what was
/// installed works is for the caller to find out.
pub async fn ensure_install(sandbox: &dyn Sandbox, profile: &mut BuildProfile, install: &Install) -> InstallOutcome {
    let (name, purpose) = (&install.name, &install.purpose);
    match sandbox.exec(&install.script, &ExecOptions::timeout(600)).await {
        Ok(o) if o.success() => {
            let incomplete = install.incomplete.as_deref().is_some_and(|m| o.stdout.contains(m) || o.stderr.contains(m));
            let missing = if incomplete { " (it said not everything was found; what is there decides)" } else { "" };
            profile.notes.push_str(&format!("\n{name} installed into the image for {purpose}{missing}"));
            InstallOutcome::Installed { incomplete }
        }
        Ok(o) => {
            profile.notes.push_str(&format!("\n{name} could not be installed for {purpose} (exit {:?})", o.exit_code));
            InstallOutcome::Failed(format!("the install exited {:?}: {}", o.exit_code, ngnomes_agent::truncate(o.stderr.trim(), 400)))
        }
        Err(e) => {
            profile.notes.push_str(&format!("\n{name} could not be installed for {purpose}: {e}"));
            InstallOutcome::Failed(e.to_string())
        }
    }
}

/// Install a tool the harness itself needs into the build container, so
/// the snapshot can run it with the network off.
async fn ensure_tool(sandbox: &dyn Sandbox, profile: &mut BuildProfile, tool: &str, purpose: &str) -> bool {
    if sandbox.exec(&format!("command -v {tool} >/dev/null 2>&1"), &ExecOptions::timeout(600)).await.map(|o| o.success()).unwrap_or(false) {
        return true;
    }
    ensure_install(sandbox, profile, &Install::tool(tool, purpose)).await.installed()
}

/// Give the snapshot of an already validated profile a tool the harness
/// has come to need since the image was made (`git` for the history
/// passes). Returns whether the image has the tool now; see
/// [`backfill_install`].
pub async fn backfill_tool(ctx: &LayerContext, profile: &BuildProfile, tool: &str, purpose: &str) -> Result<bool> {
    let Some(image) = profile.image.clone() else { return Ok(false) };
    backfill_image(ctx, profile, &image, tool, purpose).await
}

/// `backfill_tool` for any image made from the profile's snapshot: a
/// sanitizer variant's image needs the debugger the state observer runs.
pub async fn backfill_image(ctx: &LayerContext, profile: &BuildProfile, image: &str, tool: &str, purpose: &str) -> Result<bool> {
    let mut updated = profile.clone();
    Ok(backfill_install(ctx, &mut updated, image, &Install::tool(tool, purpose)).await?.installed())
}

/// Install into an image something the harness has come to need since
/// the image was made. The build is not repeated: a container is started
/// from the image with the network on and without the tree, the install's
/// fixed script runs in it and nothing else (no agent, nothing of the
/// project), and the container is committed back under the image's own
/// name, so the image gains the installed packages and nothing more.
/// Nothing is attempted where the operator's configuration rules out
/// what it takes: another backend, no network, no snapshots. What came
/// of it is noted on the profile, which is stored.
pub async fn backfill_install(ctx: &LayerContext, profile: &mut BuildProfile, image: &str, install: &Install) -> Result<InstallOutcome> {
    let cfg = &ctx.config.sandbox;
    if ctx.sandboxes.backend() != SandboxBackend::Docker {
        return Ok(InstallOutcome::NotTried("only the Docker backend can install into an image".into()));
    }
    if !cfg.network || !cfg.snapshot {
        return Ok(InstallOutcome::NotTried(format!("an install into the image needs sandbox.network and sandbox.snapshot ({})", if cfg.network { "snapshots are off" } else { "the network is off" })));
    }
    let spec = SandboxSpec::new(ctx.scope.root.clone(), Some(image.to_string()), true, "tool-backfill").without_tree();
    let sandbox = ctx.sandboxes.create(&spec).await?;
    if !sandbox.allows_system_changes() {
        let _ = sandbox.destroy().await;
        return Ok(InstallOutcome::NotTried("the sandbox does not allow installing packages".into()));
    }
    let mut outcome = ensure_install(sandbox.as_ref(), profile, install).await;
    if outcome.installed() {
        match sandbox.snapshot(image).await {
            Ok(_) => ctx.note(format!("{} installed into the build image {image} for {}", install.name, install.purpose)),
            Err(e) => {
                profile.notes.push_str(&format!("\nthe image could not be committed with {}: {e}", install.name));
                outcome = InstallOutcome::Failed(format!("the image could not be committed: {e}"));
            }
        }
    }
    let _ = sandbox.destroy().await;
    ctx.store.put_build_profile(profile.clone())?;
    Ok(outcome)
}

/// Start a container from the profile's snapshot image, read its compile
/// database, and record the host-side export path.
async fn export_from_image(ctx: &LayerContext, root: &Path, key: &ProjectKey, profile: &mut BuildProfile) -> Result<()> {
    let (Some(image), Some(cc)) = (profile.image.clone(), profile.compile_commands.clone()) else { return Ok(()) };
    let spec = SandboxSpec::new(root.to_path_buf(), Some(image), false, key.name.clone());
    let sandbox = ctx.sandboxes.create(&spec).await?;
    let result = sandbox.read_file(&cc.to_string_lossy()).await;
    let _ = sandbox.destroy().await;
    let bytes = result?;
    let dir = ctx.config.data_dir_for(root).join("profiles");
    let path = dir.join(format!("{}.compile_commands.json", &key.content_hash[..24]));
    std::fs::create_dir_all(&dir)?;
    std::fs::write(&path, &bytes)?;
    profile.compile_db_export = Some(path);
    Ok(())
}

/// Snapshot image tag for a project key.
pub fn image_tag(profile_key: &ngnomes_core::domain::ProjectKey) -> String {
    let name: String = profile_key
        .name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' })
        .collect();
    format!("ngnomes/{}:{}", name.trim_matches('-'), &profile_key.content_hash[..12])
}

#[async_trait]
impl Layer for BuildLayer {
    fn name(&self) -> &str {
        NAME
    }

    fn budget_secs(&self, cfg: &PipelineConfig) -> u64 {
        cfg.budgets.build
    }

    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
        if !ctx.config.build.enabled {
            return Ok(LayerReport::new("skipped (build.enabled = false): no build, no compile database; reproduction and patching will not be possible for this scan"));
        }
        let inventory = ctx
            .store
            .inventory(ctx.scan)?
            .ok_or_else(|| Error::Other("no source inventory for this scan: the inventory layer must run first".into()))?;
        if inventory.sources.is_empty() {
            return Ok(LayerReport::new("no C/C++ sources in scope; nothing to build"));
        }

        let root = ctx.scope.root.clone();
        let fingerprint = env_fingerprint(&ctx.config.sandbox);
        let key = project_key(&root, &inventory, &fingerprint)?;
        let docker = ctx.sandboxes.backend() == SandboxBackend::Docker;

        // ---- cache
        if ctx.config.build.reuse_cached {
            if let Some(mut profile) = ctx.store.build_profile(&key)?.filter(|p| p.validated) {
                let image_ok = match (&profile.image, docker) {
                    (Some(img), true) => ctx.sandboxes.image_exists(img).await?,
                    (None, true) => false,
                    (_, false) => true,
                };
                if image_ok {
                    // Profiles stored before the export existed: fetch the
                    // compile database from the snapshot image once.
                    if profile.compile_db_export.is_none() && profile.compile_commands.is_some() && docker {
                        if let Err(e) = export_from_image(ctx, &root, &key, &mut profile).await {
                            profile.notes.push_str(&format!("\ncompile database export from image failed: {e}"));
                        }
                        ctx.store.put_build_profile(profile.clone())?;
                    }
                    ctx.publish(LAB_CATEGORY, &LabEntry { reused: true, profile: &profile })?;
                    return Ok(LayerReport::new(format!(
                        "reused cached build profile ({}, {}{}, key {})",
                        profile.build_system,
                        describe_scope(&profile),
                        profile.image.as_ref().map(|i| format!(", image {i}")).unwrap_or_default(),
                        &key.content_hash[..12]
                    )));
                }
            }
        }

        // ---- sandbox
        let base_image = docker.then(|| ctx.config.sandbox.image.clone());
        let spec = SandboxSpec::new(root.clone(), None, ctx.config.sandbox.network, key.name.clone());
        let sandbox = ctx.sandboxes.create(&spec).await?;

        // ---- agent (warm-started from an earlier version where possible)
        let previous = previous_profile(ctx, &key)?;
        let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(ngnomes_orchestrator::LedgeredLlm::new(ctx.clone(), ngnomes_core::config::Tier::Main, 0));
        let agent = BuildAgent::new(llm, Arc::clone(&sandbox), ctx.config.build.clone()).with_observer(ctx.agent_observer()).with_steering(ctx.agent_steering());
        let result = agent
            .synthesize(&root, &inventory, key.clone(), &ctx.scope.kind, base_image, ctx.operator_hints.as_deref(), previous.as_ref())
            .await;
        let mut result = match result {
            Ok(r) => r,
            Err(e) => {
                let _ = sandbox.destroy().await;
                return Err(e);
            }
        };
        result.profile.env_fingerprint = fingerprint;

        // ---- clang for Layer 2 (into the snapshot, while the network is on)
        let clang_ready = if ctx.config.context.clang && docker && sandbox.allows_system_changes() {
            ctx.note("installing clang into the build image for the facts pass");
            ensure_tool(sandbox.as_ref(), &mut result.profile, "clang", "the facts pass").await
        } else {
            false
        };

        // ---- git for Layer 5's history tool, when the tree is a checkout
        if root.join(".git").exists() && docker && sandbox.allows_system_changes() {
            ensure_tool(sandbox.as_ref(), &mut result.profile, "git", "the patch layer's history tool").await;
        }

        // ---- test baseline (informational: a red suite before any patch is
        // something Layer 5 must know, not a reason to fail the build)
        // Validation already ran the suite of a full build in this container.
        let tests = match result.tests.take() {
            Some(run) => Ok(Some(run)),
            None => test_baseline(sandbox.as_ref(), &result.profile, ctx.config.build.test_timeout_secs).await,
        };
        match tests {
            Ok(Some(TestRun::Ran(b))) => result.profile.test_baseline = Some(b),
            Ok(Some(TestRun::Empty(_))) => {
                result.profile.notes.push_str("\nthe test command found no tests to run (the validated build left the suite out); no baseline recorded");
            }
            Ok(None) => {}
            Err(e) => result.profile.notes.push_str(&format!("\ntest baseline could not run: {e}")),
        }

        // ---- export the compile database for Layer 2
        if let Some(cc) = result.profile.compile_commands.clone() {
            match sandbox.read_file(&cc.to_string_lossy()).await {
                Ok(bytes) => {
                    let dir = ctx.config.data_dir_for(&root).join("profiles");
                    let path = dir.join(format!("{}.compile_commands.json", &key.content_hash[..24]));
                    match std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(&path, &bytes)) {
                        Ok(()) => result.profile.compile_db_export = Some(path),
                        Err(e) => result.profile.notes.push_str(&format!("\ncompile database export failed: {e}")),
                    }
                }
                Err(e) => result.profile.notes.push_str(&format!("\ncompile database could not be read from the sandbox: {e}")),
            }
        }

        // ---- snapshot + persist
        if docker && ctx.config.sandbox.snapshot {
            match sandbox.snapshot(&image_tag(&key)).await {
                Ok(img) => result.profile.image = img,
                Err(e) => result.profile.notes.push_str(&format!("\nsnapshot failed: {e}")),
            }
        }
        sandbox.destroy().await?;
        ctx.store.put_build_profile(result.profile.clone())?;
        ctx.publish(LAB_CATEGORY, &LabEntry { reused: false, profile: &result.profile })?;

        let mut summary = format!(
            "validated ({}, {}, {} attempt(s), {} agent step(s), {} object(s), key {})",
            result.profile.build_system,
            describe_scope(&result.profile),
            result.attempts,
            result.agent_steps,
            result.profile.evidence.objects_built,
            &key.content_hash[..12]
        );
        if previous.is_some() {
            summary.push_str(", warm-started");
        }
        match &result.profile.test_baseline {
            Some(b) if b.passed => summary.push_str(", tests: pass"),
            Some(b) => summary.push_str(&format!(", tests: FAIL (exit {})", b.failing_exit_code.unwrap_or(-1))),
            None if !result.profile.test.is_empty() => summary.push_str(", tests: none found"),
            None => {}
        }
        if clang_ready {
            summary.push_str(", clang ready");
        }
        if let Some(img) = &result.profile.image {
            summary.push_str(&format!(", image {img}"));
        }
        if !result.profile.dependencies.is_empty() {
            summary.push_str(&format!("; deps: {}", result.profile.dependencies.join(", ")));
        }
        Ok(LayerReport::new(summary).with_tasks(result.tool_calls.max(1)))
    }
}

fn describe_scope(p: &BuildProfile) -> String {
    match &p.validation {
        ngnomes_core::domain::ValidationScope::Full => "full build".into(),
        ngnomes_core::domain::ValidationScope::Subset { target } => format!("subset build `{target}`"),
        ngnomes_core::domain::ValidationScope::None => "unvalidated".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::config::Config;
    use ngnomes_core::domain::{now, SourceInventory};
    use ngnomes_core::pipeline::PipelineContext;
    use ngnomes_core::scope::{ScanKind, ScanScope};
    use ngnomes_llm::{MockProvider, UnavailableProvider};
    use ngnomes_orchestrator::{InventoryLayer, Orchestrator};
    use ngnomes_sandbox::{HostProvider, ScriptedProvider, ScriptedSandbox};
    use ngnomes_store::{MemoryStore, Store};
    use serde_json::json;
    use std::fs;
    use std::path::{Path, PathBuf};
    
    use uuid::Uuid;

    fn fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!("ngnomes-buildlayer-{}", Uuid::new_v4()));
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("Makefile"), "all:\n\t@echo built\n").unwrap();
        fs::write(root.join("src/a.c"), "int a;").unwrap();
        root
    }

    fn scope(root: &Path) -> ScanScope {
        ScanScope {
            root: root.to_path_buf(),
            kind: ScanKind::Full,
            operator: "cam".into(),
        }
    }

    fn ctx(root: &Path, store: Arc<MemoryStore>, sandboxes: Arc<dyn ngnomes_sandbox::SandboxProvider>, llm: Arc<dyn ngnomes_llm::LlmProvider>) -> LayerContext {
        let mut cfg = Config::default();
        cfg.context.clang = false;
        LayerContext::new(Uuid::new_v4(), scope(root), Arc::new(cfg), store, llm, sandboxes)
    }

    #[tokio::test]
    async fn installs_clang_for_the_facts_pass_when_enabled() {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        sb.with_file(".ngnomes/build/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());
        sb.on("command -v clang", 1, "");
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));
        let c = LayerContext::new(Uuid::new_v4(), scope(&root), Arc::new(Config::default()), store.clone(), submitting_llm(), provider);
        with_inventory(&store, &c);
        let r = BuildLayer::new().run(&c).await.unwrap();
        assert!(r.summary.contains(", clang ready"), "{}", r.summary);
        let cmds = sb.commands();
        assert!(cmds.iter().any(|c| c.contains("apt-get install -y -qq --no-install-recommends clang")), "{cmds:?}");
        let profile = store.build_profiles().unwrap().pop().unwrap();
        assert!(profile.notes.contains("clang installed into the image"), "{}", profile.notes);
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn installs_git_when_the_tree_is_a_checkout() {
        let root = fixture();
        fs::create_dir_all(root.join(".git")).unwrap();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        sb.with_file(".ngnomes/build/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());
        sb.on("command -v git", 1, "");
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));
        let c = ctx(&root, store.clone(), provider, submitting_llm());
        with_inventory(&store, &c);
        BuildLayer::new().run(&c).await.unwrap();
        let cmds = sb.commands();
        assert!(cmds.iter().any(|c| c.contains("--no-install-recommends git")), "{cmds:?}");
        let profile = store.build_profiles().unwrap().pop().unwrap();
        assert!(profile.notes.contains("git installed into the image"), "{}", profile.notes);
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn a_tool_is_backfilled_into_an_existing_image_without_rebuilding() {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        sb.with_file(".ngnomes/build/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));
        let c = ctx(&root, store.clone(), provider.clone(), submitting_llm());
        with_inventory(&store, &c);
        BuildLayer::new().run(&c).await.unwrap();
        let profile = store.build_profiles().unwrap().pop().unwrap();
        let image = profile.image.clone().expect("snapshot");
        let before = sb.commands().len();

        // The image lacks the tool: one networked container without the
        // tree, the fixed install command alone, a commit under the same name.
        sb.on("command -v git", 1, "");
        assert!(backfill_tool(&c, &profile, "git", "the history passes").await.unwrap());
        let cmds: Vec<String> = sb.commands()[before..].to_vec();
        assert_eq!(cmds, vec![Install::tool("git", "the history passes").script], "only the install runs");
        assert!(cmds[0].contains("--no-install-recommends git"), "{cmds:?}");
        let spec = provider.specs().pop().unwrap();
        assert_eq!((spec.image.as_deref(), spec.network, spec.label.as_str(), spec.tree), (Some(image.as_str()), true, "tool-backfill", false));
        assert_eq!(sb.snapshots().last().map(String::as_str), Some(image.as_str()));
        let stored = store.build_profiles().unwrap().pop().unwrap();
        assert!(stored.notes.contains("git installed into the image for the history passes"), "{}", stored.notes);
        assert_eq!(stored.image.as_deref(), Some(image.as_str()), "the profile still names the same image");

        // An operator who turned the network off gets no networked container.
        let mut cfg = Config::default();
        cfg.sandbox.network = false;
        let offline = LayerContext { config: Arc::new(cfg), ..c.clone() };
        let specs = provider.specs().len();
        assert!(!backfill_tool(&offline, &profile, "git", "the history passes").await.unwrap());
        assert_eq!(provider.specs().len(), specs);
        // No image, nothing to do.
        assert!(!backfill_tool(&c, &BuildProfile { image: None, ..profile.clone() }, "git", "x").await.unwrap());
        fs::remove_dir_all(&root).ok();
    }

    /// A fixed install of something the harness needs, as a fuzzing
    /// toolchain is: its own text and a line it prints when the
    /// distribution lacked a package.
    fn runtime_install() -> Install {
        Install { name: "the fuzzing runtime".into(), script: "apt-get install -y -qq libfuzz-rt || echo RT-PACKAGE-MISSING".into(), purpose: "fuzzing campaigns".into(), incomplete: Some("RT-PACKAGE-MISSING".into()) }
    }

    /// The one container with network an install adds: it starts from the
    /// image without the tree, runs the install's text and nothing else,
    /// and is committed under the image's own tag.
    #[tokio::test]
    async fn an_install_runs_alone_with_network_and_without_the_tree() {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));
        let c = ctx(&root, store.clone(), provider.clone(), submitting_llm());
        let mut profile = BuildProfile::empty(ProjectKey { name: "rec".into(), content_hash: "0123456789abcdef0123".into() });
        let image = "ngnomes/rec:0123456789ab";
        profile.image = Some(image.into());
        let outcome = backfill_install(&c, &mut profile, image, &runtime_install()).await.unwrap();
        assert_eq!(outcome, InstallOutcome::Installed { incomplete: false });
        let specs = provider.specs();
        assert_eq!(specs.iter().filter(|s| s.network).count(), 1, "exactly one container has network");
        assert_eq!((specs[0].label.as_str(), specs[0].tree, specs[0].image.as_deref()), ("tool-backfill", false, Some(image)));
        assert_eq!(sb.commands(), vec![runtime_install().script], "its only command is the install text");
        assert_eq!(sb.snapshots(), vec![image.to_string()], "committed under the image's own tag");
        assert!(sb.is_destroyed());
        assert!(profile.notes.contains("the fuzzing runtime installed into the image for fuzzing campaigns"), "{}", profile.notes);
        assert_eq!(store.build_profiles().unwrap().pop().map(|p| p.notes), Some(profile.notes.clone()), "the profile is stored with its note");

        // What the configuration rules out is not tried, and nothing is recorded.
        for (backend, network, snapshot) in [(SandboxBackend::Host, true, true), (SandboxBackend::Docker, false, true), (SandboxBackend::Docker, true, false)] {
            let mut cfg = Config::default();
            (cfg.sandbox.backend, cfg.sandbox.network, cfg.sandbox.snapshot) = (backend, network, snapshot);
            let sandboxes: Arc<dyn ngnomes_sandbox::SandboxProvider> = if backend == SandboxBackend::Host { Arc::new(HostProvider) } else { provider.clone() };
            let ruled_out = LayerContext { config: Arc::new(cfg), sandboxes, ..c.clone() };
            let before = provider.specs().len();
            let outcome = backfill_install(&ruled_out, &mut profile.clone(), image, &runtime_install()).await.unwrap();
            assert!(!outcome.tried(), "{outcome:?}");
            assert!(!outcome.is_final(false, MAX_INSTALL_ATTEMPTS), "nothing tried is never final");
            assert_eq!(provider.specs().len(), before, "no container");
        }
        fs::remove_dir_all(&root).ok();
    }

    /// An install failure is final only when the install ran to its end,
    /// said nothing was missing, and what it installed still does not
    /// work, or when the attempts allowed are spent. A mirror or a proxy
    /// that failed is tried again on a later scan.
    #[tokio::test]
    async fn an_install_failure_is_final_only_when_it_ran_to_its_end() {
        let root = fixture();
        let image = "ngnomes/rec:0123456789ab";
        let attempt = |sb: Arc<ScriptedSandbox>| {
            let root = root.clone();
            async move {
                let provider = Arc::new(ScriptedProvider::new(sb.clone()));
                let c = ctx(&root, Arc::new(MemoryStore::new()), provider, submitting_llm());
                let mut profile = BuildProfile::empty(ProjectKey { name: "rec".into(), content_hash: "0123456789abcdef0123".into() });
                let outcome = backfill_install(&c, &mut profile, image, &runtime_install()).await.unwrap();
                (outcome, sb.snapshots())
            }
        };
        // Exit 1 (the mirror failed): not committed, not final.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("libfuzz-rt", 1, "E: Failed to fetch http://archive.example/x 503");
        let (failed, snapshots) = attempt(sb).await;
        assert!(matches!(failed, InstallOutcome::Failed(ref why) if why.contains("503")), "{failed:?}");
        assert!(snapshots.is_empty(), "nothing is committed");
        assert!(failed.tried() && !failed.is_final(false, 1) && !failed.is_final(false, 2));
        // Exit 0, but the distribution lacked the package: what is there decides, and its failure is not final.
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on_stdout("libfuzz-rt", "RT-PACKAGE-MISSING\n");
        let (missing, snapshots) = attempt(sb).await;
        assert_eq!(missing, InstallOutcome::Installed { incomplete: true });
        assert_eq!(snapshots, vec![image.to_string()]);
        assert!(!missing.is_final(false, 1));
        assert!(!missing.is_final(true, 1));
        // Exit 0 and nothing missing, yet the probe that follows fails: final.
        let sb = Arc::new(ScriptedSandbox::new());
        let (complete, _) = attempt(sb).await;
        assert_eq!(complete, InstallOutcome::Installed { incomplete: false });
        assert!(complete.is_final(false, 1));
        assert!(!complete.is_final(true, 1), "a probe that passes ends nothing");
        // The third attempt that fails is final, whatever failed.
        assert!(failed.is_final(false, MAX_INSTALL_ATTEMPTS) && missing.is_final(false, MAX_INSTALL_ATTEMPTS));
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn an_empty_suite_is_refused_until_the_test_command_is_corrected() {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        sb.with_file(".ngnomes/build/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());
        // ctest exits 0 on an empty suite: the output decides.
        sb.on("ctest", 0, "No tests were found!!!");
        let wrong = json!({"build_system":"make","configure":[],"build":["make -j4"],"test":["ctest"],"compile_commands":".ngnomes/build/compile_commands.json"});
        let right = json!({"build_system":"make","configure":[],"build":["make -j4"],"test":["make check"],"compile_commands":".ngnomes/build/compile_commands.json"});
        let llm = MockProvider::new();
        llm.push_tool_call("validate_build", wrong.clone()).push_tool_call("submit_build", wrong).push_tool_call("validate_build", right.clone()).push_tool_call("submit_build", right);
        let llm = Arc::new(llm);
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));
        let c = ctx(&root, store.clone(), provider, llm.clone());
        with_inventory(&store, &c);
        let r = BuildLayer::new().run(&c).await.unwrap();
        assert!(r.summary.contains(", tests: pass"), "{}", r.summary);
        let requests = llm.requests();
        let refused = requests.iter().flat_map(|r| r.messages.iter()).any(|m| m.content.contains("ran no tests"));
        assert!(refused, "the agent is told its test command ran nothing");
        let profile = store.build_profiles().unwrap().pop().unwrap();
        assert_eq!(profile.test, vec!["make check".to_string()]);
        assert!(profile.test_baseline.unwrap().passed);
        assert_eq!(sb.commands().iter().filter(|c| c.as_str() == "make check").count(), 1, "validation's run is the baseline");
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn an_empty_suite_records_no_baseline_whatever_the_exit_code() {
        for code in [0, 8] {
            let sb = ScriptedSandbox::new();
            sb.on("ctest", code, "No tests were found!!!");
            let test = vec!["make testdeps".to_string(), "ctest".to_string()];
            let run = run_tests(&sb, &test, &Default::default(), 60).await.unwrap();
            assert!(matches!(run, TestRun::Empty(_)), "exit {code}: {run:?}");
        }
    }

    fn with_inventory(store: &MemoryStore, c: &LayerContext) {
        store.put_inventory(c.scan, ngnomes_orchestrator::inventory::resolve(&c.scope).unwrap()).unwrap();
    }

    fn submitting_llm() -> Arc<MockProvider> {
        let p = json!({"build_system":"make","configure":[],"build":["make -j4"],"test":["make check"],"compile_commands":".ngnomes/build/compile_commands.json"});
        let llm = MockProvider::new();
        llm.push_tool_call("validate_build", p.clone()).push_tool_call("submit_build", p);
        Arc::new(llm)
    }

    #[tokio::test]
    async fn requires_the_inventory_layer_first() {
        let root = fixture();
        let sb = Arc::new(ScriptedSandbox::new());
        let c = ctx(&root, Arc::new(MemoryStore::new()), Arc::new(ScriptedProvider::new(sb)), submitting_llm());
        let err = BuildLayer::new().run(&c).await.unwrap_err();
        assert!(err.to_string().contains("inventory layer must run first"));
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn skips_when_nothing_is_in_scope() {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));
        let c = ctx(&root, store.clone(), provider.clone(), submitting_llm());
        store.put_inventory(c.scan, SourceInventory::default()).unwrap();
        let r = BuildLayer::new().run(&c).await.unwrap();
        assert!(r.summary.contains("nothing to build"));
        assert!(provider.specs().is_empty(), "no sandbox is created");
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn builds_snapshots_persists_and_reuses_while_the_image_exists() {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));

        sb.with_file(".ngnomes/build/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());
        let c1 = ctx(&root, store.clone(), provider.clone(), submitting_llm());
        with_inventory(&store, &c1);
        let r1 = BuildLayer::new().run(&c1).await.unwrap();
        assert!(r1.summary.starts_with("validated (make, full build, 1 attempt(s), 2 agent step(s), 0 object(s)"), "{}", r1.summary);
        assert!(r1.summary.contains(", tests: pass, image ngnomes/ngnomes-buildlayer-"), "{}", r1.summary);
        assert_eq!(sb.build_commands(), vec!["make -j4", "make check"], "build, then the test baseline");
        assert_eq!(sb.snapshots().len(), 1);
        assert!(sb.is_destroyed());
        let spec = &provider.specs()[0];
        assert_eq!(spec.project_root, root);
        assert!(spec.network, "build sandbox has network for dependency installation");
        assert_eq!(c1.lab_entries(LAB_CATEGORY)[0]["reused"], false);
        let fp = env_fingerprint(&c1.config.sandbox);
        assert_eq!(fp, "docker|ubuntu:24.04|copy");
        let stored = store.build_profile(&project_key(&root, &store.inventory(c1.scan).unwrap().unwrap(), &fp).unwrap()).unwrap().unwrap();
        assert_eq!(stored.image.as_deref(), Some(sb.snapshots()[0].as_str()));
        assert_eq!(stored.test, vec!["make check".to_string()]);
        assert_eq!(stored.base_image.as_deref(), Some("ubuntu:24.04"));
        assert_eq!(stored.env_fingerprint, fp);
        let export = stored.compile_db_export.as_ref().expect("compile db exported");
        assert!(export.starts_with(root.join(".ngnomes/profiles")), "{}", export.display());
        assert!(fs::read_to_string(export).unwrap().contains("src/a.c"));
        let baseline = stored.test_baseline.as_ref().unwrap();
        assert!(baseline.passed && baseline.commands == vec!["make check".to_string()]);

        // Second scan: image exists → reuse, no new sandbox.
        let c2 = ctx(&root, store.clone(), provider.clone(), submitting_llm());
        with_inventory(&store, &c2);
        let r2 = BuildLayer::new().run(&c2).await.unwrap();
        assert!(r2.summary.starts_with("reused cached build profile (make, full build, image ngnomes/"), "{}", r2.summary);
        assert_eq!(provider.specs().len(), 1);
        assert_eq!(c2.lab_entries(LAB_CATEGORY)[0]["reused"], true);

        // Build files changed → new key → builds again, warm-started from the old profile.
        fs::write(root.join("Makefile"), "all:\n\t@echo rebuilt\n").unwrap();
        let llm3 = submitting_llm();
        let c3 = ctx(&root, store.clone(), provider.clone(), llm3.clone());
        with_inventory(&store, &c3);
        let r3 = BuildLayer::new().run(&c3).await.unwrap();
        assert!(r3.summary.starts_with("validated"), "{}", r3.summary);
        assert!(r3.summary.contains("warm-started"), "{}", r3.summary);
        assert!(llm3.requests()[0].messages[1].content.contains("previous version of this project validated"));
        assert_eq!(provider.specs().len(), 2);
        assert_eq!(store.build_profiles().unwrap().len(), 2);

        // A failing test suite is recorded, not fatal.
        fs::write(root.join("Makefile"), "all:\n\t@echo v3\n").unwrap();
        sb.on("make check", 1, "1 test failed");
        let c4 = ctx(&root, store.clone(), provider.clone(), submitting_llm());
        with_inventory(&store, &c4);
        let r4 = BuildLayer::new().run(&c4).await.unwrap();
        assert!(r4.summary.contains("tests: FAIL (exit 1)"), "{}", r4.summary);
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn a_cached_profile_without_an_export_gets_one_from_its_image() {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        sb.with_file(".ngnomes/build/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));
        provider.with_image("ngnomes/old:000000000000");
        let c = ctx(&root, store.clone(), provider.clone(), submitting_llm());
        with_inventory(&store, &c);
        let key = project_key(&root, &store.inventory(c.scan).unwrap().unwrap(), &env_fingerprint(&c.config.sandbox)).unwrap();
        let mut p = BuildProfile::empty(key.clone());
        p.validated = true;
        p.image = Some("ngnomes/old:000000000000".into());
        p.compile_commands = Some(PathBuf::from(".ngnomes/build/compile_commands.json"));
        store.put_build_profile(p).unwrap();
        let r = BuildLayer::new().run(&c).await.unwrap();
        assert!(r.summary.starts_with("reused cached build profile"), "{}", r.summary);
        let stored = store.build_profile(&key).unwrap().unwrap();
        let export = stored.compile_db_export.expect("export recorded");
        assert!(fs::read_to_string(&export).unwrap().contains("src/a.c"));
        assert_eq!(provider.specs().len(), 1, "one short-lived container from the image");
        assert_eq!(provider.specs()[0].image.as_deref(), Some("ngnomes/old:000000000000"));
        assert!(!provider.specs()[0].network, "no network needed to read a file");
        assert!(sb.is_destroyed());
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn a_cached_profile_whose_image_is_gone_is_rebuilt() {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));
        let c = ctx(&root, store.clone(), provider.clone(), submitting_llm());
        with_inventory(&store, &c);
        let key = project_key(&root, &store.inventory(c.scan).unwrap().unwrap(), &env_fingerprint(&c.config.sandbox)).unwrap();
        let mut p = BuildProfile::empty(key);
        p.validated = true;
        p.image = Some("ngnomes/gone:000000000000".into());
        p.created_at = now();
        store.put_build_profile(p).unwrap();
        sb.with_file(".ngnomes/build/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());
        let r = BuildLayer::new().run(&c).await.unwrap();
        assert!(r.summary.starts_with("validated"), "{}", r.summary);
        assert_eq!(provider.specs().len(), 1);
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn failure_destroys_the_sandbox() {
        let root = fixture();
        let store = Arc::new(MemoryStore::new());
        let sb = Arc::new(ScriptedSandbox::new());
        sb.on("make", 2, "boom");
        let provider = Arc::new(ScriptedProvider::new(sb.clone()));
        let c = ctx(&root, store.clone(), provider, Arc::new(UnavailableProvider::new("no key")));
        with_inventory(&store, &c);
        let err = BuildLayer::new().run(&c).await.unwrap_err();
        assert!(err.to_string().contains("boom"));
        assert!(sb.is_destroyed());
        assert!(sb.snapshots().is_empty());
        fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn runs_end_to_end_on_the_host_backend_with_a_real_shell() {
        let root = fixture();
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let mut cfg = Config::default();
        cfg.sandbox.backend = SandboxBackend::Host;
        let orch = Orchestrator::new(cfg, store.clone(), Arc::new(UnavailableProvider::new("no key")), Arc::new(HostProvider))
            .with_layer(InventoryLayer)
            .with_layer(BuildLayer::new());
        let run = orch.run(PipelineContext::new(scope(&root))).await.unwrap();
        assert_eq!(run.status, ngnomes_core::domain::ScanStatus::Completed, "{:?}", run.stages);
        assert!(run.stages[1].summary.starts_with("validated (make, full build, 1 attempt(s), 0 agent step(s), 0 object(s)"), "{}", run.stages[1].summary);
        assert!(!run.stages[1].summary.contains("image"), "host backend cannot snapshot");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn image_tags_are_docker_safe() {
        let k = ProjectKey { name: "My Project!".into(), content_hash: "abcdef0123456789".into() };
        assert_eq!(image_tag(&k), "ngnomes/my-project:abcdef012345");
    }
}
