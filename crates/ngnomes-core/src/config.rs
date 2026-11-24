//! Configuration with safe, effective defaults.
//!
//! Every setting here is meant to be editable from the TUI later, but the
//! defaults must already be good enough that `ngnomes --authorized "..."`
//! works with nothing but an API key in the environment.
//!
//! Resolution order (later wins): built-in defaults → user config
//! (`$XDG_CONFIG_HOME/ngnomes/config.toml`) → project config
//! (`<root>/.ngnomes/config.toml`) → explicit `--config` file → CLI flags.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// Name of the per-project data directory created inside the target.
pub const PROJECT_DATA_DIR: &str = ".ngnomes";
/// Config file name inside either config location.
pub const CONFIG_FILE: &str = "config.toml";

/// Default OpenRouter model when the operator has not chosen one.
pub const DEFAULT_MODEL: &str = "anthropic/claude-sonnet-4.5";
/// Default OpenRouter endpoint.
pub const DEFAULT_BASE_URL: &str = "https://openrouter.ai/api/v1";
/// Environment variable consulted for the API key by default.
pub const DEFAULT_API_KEY_ENV: &str = "OPENROUTER_API_KEY";

/// Which API dialect a provider speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Wire {
    /// OpenAI `chat/completions` with `tools` (OpenRouter, OpenAI, Google's
    /// compatibility endpoint, Groq, DeepSeek, Ollama, vLLM, …).
    OpenAi,
    /// Anthropic Messages API with native tool use.
    Anthropic,
    /// The Claude Code CLI in headless mode (`claude -p`), on the operator's
    /// Claude subscription login. Tool calls go through structured output.
    ClaudeCode,
}

/// A model provider. Each has sensible defaults for endpoint, key variable
/// and model; `custom` is any OpenAI-compatible server the operator names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    /// Any frontier or open-weight model through one key.
    OpenRouter,
    /// Anthropic directly (console.anthropic.com API key).
    Anthropic,
    /// Claude Code installed locally, using its own login; no key.
    #[serde(rename = "claude-code")]
    ClaudeCode,
    /// OpenAI directly.
    OpenAi,
    /// Google AI Studio / Gemini through its OpenAI-compatible endpoint.
    Google,
    Groq,
    DeepSeek,
    /// A local Ollama server; no key needed.
    Ollama,
    /// Any OpenAI-compatible endpoint; `base_url` and `model` are required.
    Custom,
}

/// Which model a task should use: bulk/cheap work, the main analysis
/// model, or the strongest model for planning and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Cheap,
    Main,
    Strong,
}

/// Provider defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderDefaults {
    pub wire: Wire,
    pub base_url: &'static str,
    pub api_key_env: &'static str,
    pub model: &'static str,
    pub key_required: bool,
    /// Default models for [cheap, main, strong]; empty = `model`.
    pub tiers: [&'static str; 3],
}

impl Provider {
    pub const ALL: &'static [Provider] = &[
        Provider::OpenRouter,
        Provider::Anthropic,
        Provider::ClaudeCode,
        Provider::OpenAi,
        Provider::Google,
        Provider::Groq,
        Provider::DeepSeek,
        Provider::Ollama,
        Provider::Custom,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Provider::OpenRouter => "openrouter",
            Provider::Anthropic => "anthropic",
            Provider::ClaudeCode => "claude-code",
            Provider::OpenAi => "openai",
            Provider::Google => "google",
            Provider::Groq => "groq",
            Provider::DeepSeek => "deepseek",
            Provider::Ollama => "ollama",
            Provider::Custom => "custom",
        }
    }

    pub fn parse(s: &str) -> Option<Provider> {
        Provider::ALL.iter().copied().find(|p| p.as_str() == s.trim().to_ascii_lowercase())
    }

    pub fn defaults(&self) -> ProviderDefaults {
        use Wire::*;
        match self {
            Provider::OpenRouter => ProviderDefaults { wire: OpenAi, base_url: DEFAULT_BASE_URL, api_key_env: DEFAULT_API_KEY_ENV, model: DEFAULT_MODEL, key_required: true, tiers: ["anthropic/claude-haiku-4.5", DEFAULT_MODEL, DEFAULT_MODEL] },
            Provider::Anthropic => ProviderDefaults { wire: Anthropic, base_url: "https://api.anthropic.com", api_key_env: "ANTHROPIC_API_KEY", model: "claude-sonnet-5-5", key_required: true, tiers: ["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"] },
            // base_url doubles as the executable to run; override to point at a
            // specific `claude` binary.
            Provider::ClaudeCode => ProviderDefaults { wire: ClaudeCode, base_url: "claude", api_key_env: "NGNOMES_CLAUDE_CODE_UNUSED", model: "sonnet", key_required: false, tiers: ["haiku", "sonnet", "opus"] },
            Provider::OpenAi => ProviderDefaults { wire: OpenAi, base_url: "https://api.openai.com/v1", api_key_env: "OPENAI_API_KEY", model: "gpt-5", key_required: true, tiers: ["gpt-5-mini", "gpt-5", "gpt-5"] },
            Provider::Google => ProviderDefaults { wire: OpenAi, base_url: "https://generativelanguage.googleapis.com/v1beta/openai", api_key_env: "GEMINI_API_KEY", model: "gemini-2.5-pro", key_required: true, tiers: ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.5-pro"] },
            Provider::Groq => ProviderDefaults { wire: OpenAi, base_url: "https://api.groq.com/openai/v1", api_key_env: "GROQ_API_KEY", model: "llama-3.3-70b-versatile", key_required: true, tiers: ["", "", ""] },
            Provider::DeepSeek => ProviderDefaults { wire: OpenAi, base_url: "https://api.deepseek.com/v1", api_key_env: "DEEPSEEK_API_KEY", model: "deepseek-chat", key_required: true, tiers: ["", "", "deepseek-reasoner"] },
            Provider::Ollama => ProviderDefaults { wire: OpenAi, base_url: "http://localhost:11434/v1", api_key_env: "OLLAMA_API_KEY", model: "qwen2.5-coder:14b", key_required: false, tiers: ["", "", ""] },
            Provider::Custom => ProviderDefaults { wire: OpenAi, base_url: "", api_key_env: "LLM_API_KEY", model: "", key_required: false, tiers: ["", "", ""] },
        }
    }
}

/// Per-tier model overrides. `None` = provider default for that tier, or
/// `llm.model` when the provider has no tier defaults.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TierConfig {
    pub cheap: Option<String>,
    pub main: Option<String>,
    pub strong: Option<String>,
}

/// Model/provider settings. Keys are never stored in config files; only the
/// name of the environment variable (or a file path) that holds them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmConfig {
    pub provider: Provider,
    /// Model id in the provider's own naming. `None` = provider default.
    /// When set, it also becomes the default for every tier.
    pub model: Option<String>,
    pub tiers: TierConfig,
    /// Endpoint base URL. `None` = provider default.
    pub base_url: Option<String>,
    /// Environment variable holding the API key. `None` = provider default.
    pub api_key_env: Option<String>,
    /// A file containing the key (first line), consulted after the env var.
    pub api_key_file: Option<PathBuf>,
    /// Sampling temperature for analysis prompts.
    pub temperature: f32,
    /// Hard cap on output tokens per call.
    pub max_output_tokens: u32,
    /// Per-request timeout.
    pub request_timeout_secs: u64,
    /// Retries on transient failures (429 / 5xx / network).
    pub max_retries: u32,
    /// When the provider reports its usage allowance exhausted (a
    /// subscription's rolling window), every model call holds and one
    /// probe is sent this often until a call goes through.
    pub usage_limit_probe_secs: u64,
    /// Give up holding after this long and let the layer stop its model
    /// passes as for any provider failure. 0 = hold indefinitely.
    pub usage_limit_max_wait_secs: u64,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            provider: Provider::OpenRouter,
            model: None,
            tiers: TierConfig::default(),
            base_url: None,
            api_key_env: None,
            api_key_file: None,
            temperature: 0.2,
            max_output_tokens: 8192,
            request_timeout_secs: 120,
            max_retries: 3,
            usage_limit_probe_secs: 300,
            usage_limit_max_wait_secs: 6 * 3600,
        }
    }
}

impl LlmConfig {
    pub fn wire(&self) -> Wire {
        self.provider.defaults().wire
    }
    pub fn effective_model(&self) -> String {
        self.model.clone().filter(|m| !m.trim().is_empty()).unwrap_or_else(|| self.provider.defaults().model.to_string())
    }

    /// The model to use for a tier: explicit tier override → explicit
    /// `llm.model` → provider tier default → provider default model.
    pub fn model_for(&self, tier: Tier) -> String {
        let explicit = match tier {
            Tier::Cheap => &self.tiers.cheap,
            Tier::Main => &self.tiers.main,
            Tier::Strong => &self.tiers.strong,
        };
        if let Some(m) = explicit.as_ref().filter(|m| !m.trim().is_empty()) {
            return m.clone();
        }
        if let Some(m) = self.model.as_ref().filter(|m| !m.trim().is_empty()) {
            return m.clone();
        }
        let d = self.provider.defaults();
        let t = d.tiers[match tier {
            Tier::Cheap => 0,
            Tier::Main => 1,
            Tier::Strong => 2,
        }];
        if t.is_empty() { d.model.to_string() } else { t.to_string() }
    }
    pub fn effective_base_url(&self) -> String {
        self.base_url.clone().filter(|u| !u.trim().is_empty()).unwrap_or_else(|| self.provider.defaults().base_url.to_string())
    }
    pub fn effective_api_key_env(&self) -> String {
        self.api_key_env.clone().filter(|e| !e.trim().is_empty()).unwrap_or_else(|| self.provider.defaults().api_key_env.to_string())
    }
    pub fn key_required(&self) -> bool {
        self.provider.defaults().key_required
    }

    /// Resolve the API key: the environment variable first, then the key
    /// file's first line.
    pub fn api_key(&self) -> Option<String> {
        if let Some(k) = std::env::var(self.effective_api_key_env()).ok().filter(|k| !k.trim().is_empty()) {
            return Some(k.trim().to_string());
        }
        let path = self.api_key_file.as_ref()?;
        let text = std::fs::read_to_string(path).ok()?;
        text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).map(String::from)
    }

    /// Human-facing hint on where the key is expected.
    pub fn key_hint(&self) -> String {
        match &self.api_key_file {
            Some(f) => format!("set {} or put the key in {}", self.effective_api_key_env(), f.display()),
            None => format!("set the {} environment variable (or llm.api_key_file / --api-key-file)", self.effective_api_key_env()),
        }
    }
}

/// Where commands run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxBackend {
    /// A Docker container per scan phase; the default and the only backend
    /// in which dependency installation is allowed.
    Docker,
    /// Run directly on the operator's machine. Opt-in; no package
    /// installation, no isolation. For development and trusted trees only.
    Host,
}

/// How the project tree gets into the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MountMode {
    /// Bind-mount read-only and copy into the container's work dir. The
    /// operator's checkout is never modified.
    Copy,
    /// Bind-mount read-write. Fast for huge trees, but builds and patches
    /// touch the operator's checkout.
    Bind,
}

/// Isolation settings shared by every layer that executes anything.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxConfig {
    pub backend: SandboxBackend,
    /// Base image for new environments.
    pub image: String,
    /// Allow network inside the container (needed to install build deps;
    /// reproduction containers should run with this off).
    pub network: bool,
    /// Docker `--memory` value, e.g. "8g". Empty = unlimited.
    pub memory: String,
    /// Docker `--cpus` value. 0 = unlimited.
    pub cpus: f32,
    /// Docker `--pids-limit`.
    pub pids_limit: u32,
    pub mount: MountMode,
    /// Work directory inside the container holding the project copy.
    pub workdir: String,
    /// Snapshot the container into an image after a validated build so the
    /// environment is reused across scans.
    pub snapshot: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            backend: SandboxBackend::Docker,
            image: "ubuntu:24.04".into(),
            network: true,
            memory: "8g".into(),
            cpus: 0.0,
            pids_limit: 4096,
            mount: MountMode::Copy,
            workdir: "/work".into(),
            snapshot: true,
        }
    }
}

/// Layer 1 (build synthesis) settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BuildConfig {
    /// Run Layer 1 at all. Off for analysis-only runs (bench, quick looks);
    /// Layers 4–5 need a build and will refuse without one.
    pub enabled: bool,
    /// How many validation attempts (heuristic + agent-revised) before giving up.
    pub max_attempts: u32,
    /// Exploration steps (tool calls) the build agent may spend.
    pub max_agent_steps: u32,
    /// Timeout for a single build step.
    pub step_timeout_secs: u64,
    /// Timeout for the test-suite baseline run (whole suite). Real suites
    /// (curl: ~8 min) take longer than builds; Layer 5 pays this per patch.
    pub test_timeout_secs: u64,
    /// Out-of-tree build directory, relative to the project root.
    pub build_dir: PathBuf,
    /// Reuse a cached, validated profile for the same project key.
    pub reuse_cached: bool,
    /// Above this many in-scope source files the agent validates a subset
    /// build instead of the full build.
    pub subset_threshold_files: usize,
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_attempts: 4,
            max_agent_steps: 60,
            step_timeout_secs: 20 * 60,
            test_timeout_secs: 30 * 60,
            build_dir: PathBuf::from(".ngnomes/build"),
            reuse_cached: true,
            subset_threshold_files: 2000,
        }
    }
}

/// Time budgets per layer, in seconds. `0` means no budget.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LayerBudgets {
    pub build: u64,
    pub relationships: u64,
    pub discovery: u64,
    /// Per-candidate budget for minimal reproduction (Layer 4 terminates on
    /// reproduction or this limit).
    pub reproduction: u64,
    pub patching: u64,
    pub reporting: u64,
}

impl Default for LayerBudgets {
    fn default() -> Self {
        Self {
            build: 30 * 60,
            relationships: 60 * 60,
            discovery: 60 * 60,
            reproduction: 20 * 60,
            patching: 30 * 60,
            reporting: 10 * 60,
        }
    }
}

/// Execution settings for the orchestrator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PipelineConfig {
    /// Maximum agents running concurrently within one layer.
    pub max_parallel_agents: usize,
    pub budgets: LayerBudgets,
    /// Hard cap on model tokens (prompt + completion) per scan; a layer
    /// that would exceed it stops. `0` = unlimited.
    pub max_tokens_per_scan: u64,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            max_parallel_agents: 4,
            budgets: LayerBudgets::default(),
            max_tokens_per_scan: 20_000_000,
        }
    }
}

/// Which functions get model annotation in Layer 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Annotate {
    /// Entry-reachable functions and subsystem core functions (OpenAnt).
    Reachable,
    All,
    /// Static facts and file briefings only.
    None,
}

/// Layer 2 (relationship composition) settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContextConfig {
    pub annotate: Annotate,
    /// Upper bound on functions annotated per scan.
    pub max_functions_annotated: usize,
    /// Characters of a file included in its briefing prompt (Aisle caps
    /// file size for the same reason).
    pub max_file_chars: usize,
    /// Approximate character budget for a function unit's context.
    pub unit_context_chars: usize,
    /// Transitive callee depth inlined into a function unit.
    pub callee_depth: u32,
    pub max_subsystems: usize,
    /// Shared objects that get a model narrative, by priority.
    pub max_objects_narrated: usize,
    /// Files excluded from briefings, function units and hunting by path
    /// prefix (tests, examples, third-party…). The facts and the call
    /// graph still cover them, so reachability through them is kept.
    pub skip_prefixes: Vec<String>,
    /// Leave out of function units and hunting the definitions clang proved
    /// absent from the build (`FunctionRecord::excluded`): they cannot be
    /// reproduced or patched against it. Scan another build configuration
    /// to cover them.
    pub skip_excluded: bool,
    /// Run clang (inside the build container, with the compile database's
    /// flags) to add the definitions and calls tree-sitter misses.
    pub clang: bool,
    /// Wall-clock cap for the clang pass.
    pub clang_timeout_secs: u64,
    /// Work out which functions allocate and release memory in this
    /// project (and in the libraries it calls) instead of relying on a
    /// fixed list of names.
    pub roles: bool,
    /// Annotate, and so hunt, only the functions with these names (within
    /// the scan's scope). The facts still cover the whole tree. For
    /// looking at a few functions cheaply; empty = no restriction.
    pub only_functions: Vec<String>,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            annotate: Annotate::Reachable,
            max_functions_annotated: 3000,
            max_file_chars: 60_000,
            unit_context_chars: 40_000,
            callee_depth: 3,
            max_subsystems: 12,
            max_objects_narrated: 20,
            skip_prefixes: vec![],
            skip_excluded: true,
            clang: true,
            clang_timeout_secs: 600,
            roles: true,
            only_functions: Vec::new(),
        }
    }
}

impl ContextConfig {
    /// Whether a project-relative source path falls under `skip_prefixes`.
    pub fn skips(&self, path: &std::path::Path) -> bool {
        let s = path.to_string_lossy();
        let s = s.trim_start_matches("./");
        self.skip_prefixes.iter().any(|pre| s.starts_with(pre.trim_start_matches("./")))
    }
}

/// Layer 3 (candidate discovery) settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryConfig {
    /// Run the CWE-family specialist prompts where signals flag a family.
    pub specialists: bool,
    /// Run a flagged family's specialist on every function. Off, a
    /// memory-family specialist runs only where data from outside is in
    /// play: the annotation marks an input untrusted, or the generalist
    /// raised a point there that input alone triggers. The logic
    /// specialist keeps its own gate either way.
    pub specialists_everywhere: bool,
    /// Investigations per scan: strong-tier agents that each take one
    /// question no single function answers (a decision and everything it
    /// should depend on, an input followed from where it enters, an
    /// object through its whole life) and read across the tree for it.
    /// 0 = none.
    pub hunts: usize,
    /// Tool-calling steps one investigation may spend.
    pub hunt_max_steps: u32,
    /// Investigations end when this many in a row reported nothing: the
    /// places the points and the shapes lead to have stopped paying.
    /// With it, `hunts` can be set as a ceiling and left to this to
    /// stop. 0 = run the whole allowance.
    pub hunt_dry_limit: usize,
    /// Seat, right after a decision the ledger holds to rules, each hunted
    /// callee those rules name (`hunt::at_callees`), as a decision of its
    /// own with those rules first. Off by default until a bench run shows
    /// it helps on the dev sets and no held-out set gets worse; before it
    /// is switched on, its share of the tree's names
    /// (`rules::NAMING_IN_NAMES`), which was chosen on one project's word
    /// list, must be replaced by a test that follows from the class.
    pub callee_targets: bool,
    /// Rejections given a second, independent look: the ones that would
    /// matter most if the verifier was wrong. 0 = none.
    pub challenges: usize,
    /// Confirmed points whose variants are hunted after verification:
    /// each is generalised and looked for in its own function and in
    /// the functions that use what it hangs on. 0 = none.
    pub variants: usize,
    /// Independent generalist runs per function (2 = ensemble, unioned
    /// before dedup). Opt-in; benchmark before relying on it.
    pub ensemble: u32,
    /// Generator score below which a point is not sent to the verifier.
    pub min_score_to_verify: f32,
    /// Ceiling on strong-tier verifications per scan (0 = verify
    /// nothing). Set it high to let the token budget and the yield
    /// floor below decide where verification ends.
    pub max_points_verified: usize,
    /// Tokens verification may spend per scan (prompt plus completion);
    /// 0 = no budget of its own.
    pub verify_token_budget: u64,
    /// Verification stops when fewer than this share of its most recent
    /// verdicts (`verify_yield_window` of them) found a real defect: the
    /// ranking has run into points that do not pay. 0 = never stop on yield.
    pub verify_min_yield: f32,
    /// Verification also stops when those verdicts were worth less than
    /// this on average: defects are still being found, and none of a
    /// kind that matters. A verdict's worth is 0 for a rejection and,
    /// for a real defect, its stake: 1 for one that input alone
    /// triggers and that corrupts memory or breaks a boundary, a tenth
    /// for a leak the application has to cause. 0 = never stop on worth.
    pub verify_min_worth: f32,
    pub verify_yield_window: usize,
    /// Before verification, look at each function's points together in
    /// one main-tier call: refute what the code shown rules out (with a
    /// quote that code checks) and re-rank the rest.
    pub triage: bool,
    /// Generator score below which a point is not even triaged.
    pub triage_min_score: f32,
    /// Tool-calling steps the verifier may spend per point.
    pub verifier_max_steps: u32,
    /// Upper bound on functions hunted per scan (core pool first).
    pub max_functions: usize,
    /// Few-shot examples per family taken from the corpus/lab.
    pub corpus_examples: usize,
    /// Hunt logic defects (a security decision that does not hold) with
    /// their own specialist, confirmed only against a quoted rule.
    pub logic: bool,
    /// Turn the project's past security fixes into patterns and look for
    /// each where it was not fixed. Needs git history and the build image.
    pub history: bool,
    /// Fixing commits read for patterns, newest first.
    pub history_max_fixes: usize,
    /// Functions hunted per pattern.
    pub history_max_sites: usize,
    /// Test each pattern on the commit it was made from, and drop one
    /// that cannot tell the code before the fix from the code after it.
    pub history_test: bool,
    /// Show each function who writes the fields it reads.
    pub field_flows: bool,
    /// Show each function the definitions of the macros and constants it
    /// uses: a limit's value is not in the code that tests against it.
    pub definitions: bool,
    /// Show each function, and the triage, verifier and investigation of
    /// its points, the calls one arm of a dispatch makes under a test of a
    /// struct member that a sibling arm makes without one
    /// (`FunctionRecord::arm_differences`). The facts record them either
    /// way. Off by default until a bench run shows the lines help on the
    /// dev sets and no held-out set gets worse.
    pub arm_differences: bool,
    /// Collect what the project's documents (and, with
    /// `guidelines.fetch_external`, the specifications they link to)
    /// say the code does, and check the functions each rule governs.
    pub rules: bool,
    /// Documents read for rules, most relevant to the scanned code first.
    pub rules_max_documents: usize,
    /// Passages of those documents sent to the model.
    pub rules_max_chunks: usize,
    /// Functions checked against the rules that govern them.
    pub rules_max_checks: usize,
    /// Specifications to read beyond the ones the tree links to.
    pub rule_urls: Vec<String>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            specialists: true,
            specialists_everywhere: false,
            hunts: 12,
            hunt_max_steps: 30,
            hunt_dry_limit: 12,
            callee_targets: false,
            challenges: 10,
            variants: 6,
            ensemble: 1,
            min_score_to_verify: 0.3,
            max_points_verified: 60,
            verify_token_budget: 0,
            verify_min_yield: 0.08,
            verify_min_worth: 0.03,
            verify_yield_window: 40,
            triage: true,
            triage_min_score: 0.1,
            verifier_max_steps: 16,
            max_functions: 2000,
            corpus_examples: 3,
            logic: true,
            history: true,
            history_max_fixes: 40,
            history_max_sites: 12,
            history_test: true,
            field_flows: true,
            definitions: true,
            arm_differences: false,
            rules: true,
            rules_max_documents: 30,
            rules_max_chunks: 40,
            rules_max_checks: 120,
            rule_urls: Vec::new(),
        }
    }
}

/// Layer 4 (minimal reproduction) settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReproductionConfig {
    /// One model for every call this layer makes, whatever the tier;
    /// unset = the tier models of `[llm.tiers]`.
    pub model: Option<String>,
    /// Root-cause clusters reproduced per scan, in priority order.
    pub max_clusters: usize,
    /// Reproduce `plausible` candidates after every `confirmed` one.
    pub include_plausible: bool,
    /// Reproduce candidates the verifier found reachable only by
    /// misusing the interface. Off by default: a driver that breaks the
    /// interface shows a crash no application has, and maintainers
    /// answer such reports with "works as intended".
    pub include_misuse: bool,
    /// Reproduce only the candidates in these functions; empty = all of
    /// them. For a run that asks about particular code (a bench of known
    /// defects needs no reproducer for what else the scan upheld). A
    /// cluster an earlier run stored that concluded nothing is made as
    /// it was stored when any of its members is in these functions, under
    /// its representative even where that one is outside them, as long as
    /// the intake takes that one in for what it is.
    pub only_functions: Vec<String>,
    /// On a resumed scan, make again the clusters whose reproduction the
    /// provider's safeguards refused; the new record takes the refused
    /// one's place. Off by default: without new access to the model the
    /// attempt is most likely refused again, sometimes after a million
    /// tokens.
    pub retry_refused: bool,
    /// Agent episodes per cluster; each gets the matching step cap from
    /// `step_schedule` (SyzHarness: budgets grow across iterations).
    pub max_iterations: u32,
    pub step_schedule: Vec<u32>,
    /// Stop a cluster after this many iterations without file-level
    /// reachability (a missing prerequisite, not insufficient effort).
    pub give_up_after_unreached: u32,
    /// Timeout for one execution of a reproducer.
    pub run_timeout_secs: u64,
    /// Timeout for compiling a reproducer.
    pub compile_timeout_secs: u64,
    /// Executions per run for temporal/pointer families when the first
    /// shows nothing (stateful bugs; AIxCC SoK).
    pub repeat_runs: u32,
    /// Executions per run under ThreadSanitizer.
    pub tsan_repeat_runs: u32,
    /// Build with `--coverage` and collect gcov reachability after runs.
    pub coverage: bool,
    /// Watch for predicted states under a debugger where no sanitizer
    /// reports the defect (a write past a struct member or a pool
    /// block). Needs gdb in the variant image; it is installed by code.
    pub observe: bool,
    /// Timeout for the sanitizer variant build.
    pub sanitizer_build_timeout_secs: u64,
    /// Steps the variant-repair agent may spend when the sanitizer build fails.
    pub sanitizer_max_agent_steps: u32,
    /// Container limits for reproduction (OpenAnt: 512 MB / 1 CPU / 120 s).
    pub memory: String,
    pub cpus: f32,
    pub pids_limit: u32,
    /// Model tokens one cluster may consume before the layer moves on.
    pub max_tokens_per_cluster: u64,
    /// Bounded fuzzing campaigns for the candidates whose bytes decide.
    pub fuzz: FuzzConfig,
}

/// Bounded coverage-guided fuzzing as a means of reproduction. For an
/// upheld candidate whose defect is reached through bytes the target
/// parses, a libFuzzer campaign may search for the input, in a
/// network-less container of its own; code replays what it finds as an
/// ordinary reproducer and decides.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FuzzConfig {
    /// Offer `fuzz_reproducer` to the candidates it fits. Off, reproduction
    /// runs exactly as before: no toolchain install, no fuzzing image, no
    /// tool and no prompt text.
    pub enabled: bool,
    /// One campaign, when the agent does not ask for a length.
    pub campaign_secs: u64,
    /// The longest campaign the agent may ask for.
    pub max_campaign_secs: u64,
    /// A cluster's builds, campaigns, coverage passes and minimizations
    /// together.
    pub max_secs_per_cluster: u64,
    /// An input that runs longer ends the campaign as a hang (libFuzzer's
    /// `-timeout`).
    pub input_timeout_secs: u64,
    /// The largest input when the agent does not ask for one; at most
    /// 65,536.
    pub max_len: u32,
    /// Time for shrinking a crashing input; 0 keeps it as found.
    pub minimize_secs: u64,
    /// The fuzzing container's memory limit (Docker `--memory`). libFuzzer's
    /// RSS limit is this less 512 MB, which the size-capped tmpfs mounts
    /// and headroom take.
    pub memory: String,
    /// Campaigns running at once across the layer.
    pub parallel: usize,
    /// libFuzzer's random seed; 0 draws one per campaign, and the seed a
    /// campaign ran with is recorded either way.
    pub seed: u32,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            campaign_secs: 120,
            max_campaign_secs: 600,
            max_secs_per_cluster: 600,
            input_timeout_secs: 10,
            max_len: 4096,
            minimize_secs: 60,
            memory: "2g".into(),
            parallel: 2,
            seed: 0,
        }
    }
}

/// The longest campaign any configuration may allow, in seconds.
pub const FUZZ_CAMPAIGN_CEILING_SECS: u64 = 600;
/// The shortest campaign worth starting, in seconds: a call that would
/// get less is refused.
pub const FUZZ_MIN_CAMPAIGN_SECS: u64 = 10;
/// The time a campaign's coverage pass may take, in seconds.
pub const FUZZ_COVERAGE_PASS_SECS: u64 = 30;
/// What a campaign keeps beside `input_timeout_secs` for the input it
/// stopped on, in seconds.
pub const FUZZ_INPUT_MARGIN_SECS: u64 = 20;
/// The largest input any campaign may be given, in bytes.
pub const FUZZ_MAX_LEN_CEILING: u32 = 65_536;

/// A Docker memory value (`512m`, `2g`, `1073741824`) in MiB; `None` when
/// it does not parse.
pub fn memory_mib(value: &str) -> Option<u64> {
    let v = value.trim().to_ascii_lowercase();
    let v = v.strip_suffix('b').filter(|s| s.ends_with(['k', 'm', 'g'])).unwrap_or(&v);
    let (digits, unit) = match v.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&v[..i], c),
        _ => (v, 'b'),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    match unit {
        'b' => Some(n / (1024 * 1024)),
        'k' => Some(n / 1024),
        'm' => Some(n),
        'g' => n.checked_mul(1024),
        _ => None,
    }
}

impl Default for ReproductionConfig {
    fn default() -> Self {
        Self {
            model: None,
            max_clusters: 10,
            include_plausible: true,
            include_misuse: false,
            only_functions: Vec::new(),
            retry_refused: false,
            max_iterations: 5,
            step_schedule: vec![8, 12, 16, 20, 24],
            give_up_after_unreached: 2,
            run_timeout_secs: 60,
            compile_timeout_secs: 10 * 60,
            repeat_runs: 3,
            tsan_repeat_runs: 20,
            coverage: true,
            observe: true,
            sanitizer_build_timeout_secs: 20 * 60,
            sanitizer_max_agent_steps: 30,
            memory: "1g".into(),
            cpus: 1.0,
            pids_limit: 256,
            max_tokens_per_cluster: 1_500_000,
            fuzz: FuzzConfig::default(),
        }
    }
}

/// Layer 5 (root-cause patch + tests) settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PatchConfig {
    /// One model for every call this layer makes, whatever the tier;
    /// unset = the tier models of `[llm.tiers]`.
    pub model: Option<String>,
    /// Clusters patched per scan, in priority order.
    pub max_clusters: usize,
    /// Patch confirmed clusters that were never reproduced (static-only,
    /// labelled as such). Off by default.
    pub patch_unreproduced: bool,
    /// Agent episodes per cluster and their step caps.
    pub max_iterations: u32,
    pub step_schedule: Vec<u32>,
    /// Steps for the root-cause-analysis agent, the semantics agent and
    /// the test-conventions agent.
    pub rca_max_steps: u32,
    pub semantics_max_steps: u32,
    pub tests_max_steps: u32,
    /// Ask the strong tier to judge the final diff (can only reject).
    pub judge: bool,
    /// A PoC+ regression test is mandatory when the project's test
    /// conventions are known, and it must live in the project's suite
    /// when that suite passes on the unpatched tree.
    pub require_regression_test_with_framework: bool,
    /// When two accepted patches of a scan create the same new file (the
    /// same "next free" test name), write the later one again under
    /// names no other patch uses.
    pub resolve_collisions: bool,
    /// Timeout for one build of the patched tree.
    pub build_timeout_secs: u64,
    /// Container limits for patch work (builds need more than reproduction).
    pub memory: String,
    pub cpus: f32,
    pub pids_limit: u32,
    pub max_tokens_per_cluster: u64,
}

impl Default for PatchConfig {
    fn default() -> Self {
        Self {
            model: None,
            max_clusters: 10,
            patch_unreproduced: false,
            max_iterations: 4,
            step_schedule: vec![14, 18, 22, 26],
            rca_max_steps: 14,
            semantics_max_steps: 20,
            tests_max_steps: 40,
            judge: true,
            require_regression_test_with_framework: true,
            resolve_collisions: true,
            build_timeout_secs: 20 * 60,
            memory: "4g".into(),
            cpus: 2.0,
            pids_limit: 1024,
            max_tokens_per_cluster: 2_000_000,
        }
    }
}

/// Layer 6 (disclosure report) settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReportConfig {
    /// Reports written per scan (reproduced clusters, priority order).
    pub max_reports: usize,
    /// Word budget for the model-written description.
    pub max_description_words: usize,
    /// Query the project's GitHub issues and NVD for prior reports, by
    /// function name only. Network use; off by default.
    pub check_upstream: bool,
    /// Days until planned public disclosure, for the timeline (90, the
    /// usual CNA policy).
    pub disclosure_days: u32,
    /// Also write `findings.sarif` beside the reports.
    pub sarif: bool,
    /// Name credited as the discoverer in advisories; the operator name
    /// (`--operator`, else the login) when empty.
    pub credit: String,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self { max_reports: 20, max_description_words: 300, check_upstream: false, disclosure_days: 90, sarif: true, credit: String::new() }
    }
}

/// Project guidelines: what the project's own documents ask of changes
/// and of vulnerability reports, and the lint it runs over its sources.
/// Mined once per tree before patches and reports are written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuidelinesConfig {
    pub enabled: bool,
    /// Read guideline pages outside the tree (`https` only, and only
    /// pages the tree links to, pages those link to on the same host, and
    /// `urls`). Network use; off by default.
    pub fetch_external: bool,
    /// Pages the operator points the agent at, beyond what the tree links.
    pub urls: Vec<String>,
    /// Pages fetched per tree at most.
    pub max_pages: u32,
    pub max_steps: u32,
    /// Find the project's lint and hold patches to it.
    pub lint: bool,
    /// Timeout for one run of a lint command.
    pub lint_timeout_secs: u64,
    /// Rules kept per tree at most.
    pub max_rules: usize,
}

impl Default for GuidelinesConfig {
    fn default() -> Self {
        Self { enabled: true, fetch_external: false, urls: Vec::new(), max_pages: 12, max_steps: 40, lint: true, lint_timeout_secs: 600, max_rules: 60 }
    }
}

/// `ngnomes publish`: branches and drafts from a finished scan. Nothing
/// here runs during a scan; the operator invokes it, and pushing needs
/// `--push` and a confirmation on top.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PublishConfig {
    /// The operator's fork, as a git remote URL. Empty = fork the
    /// project's `origin` with the forge's own client (`gh`, `glab`).
    pub remote: String,
    /// `auto` (from the host name), `github` or `gitlab`.
    pub forge: String,
    /// `ssh` or `https`, for the URL of a fork made by the client.
    pub protocol: String,
    /// The upstream branch the changes are meant for. Empty = the branch
    /// the checkout is on.
    pub base: String,
    /// Branches are named `<prefix><identifier>-<function>`.
    pub branch_prefix: String,
    /// What is drafted for each advisory: `pr`, `issue` or `both`.
    pub draft: String,
    /// Advisories at or above this severity get no branch and are never
    /// pushed: a public fork would disclose them. `none` withholds
    /// nothing.
    pub withhold_severity: String,
    /// Commit author; empty = git's own configuration.
    pub author_name: String,
    pub author_email: String,
}

impl Default for PublishConfig {
    fn default() -> Self {
        Self { remote: String::new(), forge: "auto".into(), protocol: "ssh".into(), base: String::new(), branch_prefix: "ngnomes/".into(), draft: "pr".into(), withhold_severity: "high".into(), author_name: String::new(), author_email: String::new() }
    }
}

/// Event stream and evidence retention.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ObservabilityConfig {
    /// Store the full prompt and response of every model call as
    /// (compressed, redacted, content-addressed) artifacts.
    pub store_model_io: bool,
    /// Stop storing full model I/O once this many megabytes (compressed)
    /// have been written for a scan; events and previews continue.
    pub max_model_io_mb: u64,
    /// Store full tool results and command outputs longer than the
    /// in-event excerpt as artifacts.
    pub store_tool_output: bool,
    /// Characters kept inline in an event (previews, tails).
    pub excerpt_chars: usize,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self { store_model_io: true, max_model_io_mb: 512, store_tool_output: true, excerpt_chars: 400 }
    }
}

/// Top-level configuration.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub llm: LlmConfig,
    pub pipeline: PipelineConfig,
    pub sandbox: SandboxConfig,
    pub build: BuildConfig,
    pub context: ContextConfig,
    pub discovery: DiscoveryConfig,
    pub reproduction: ReproductionConfig,
    pub patch: PatchConfig,
    pub report: ReportConfig,
    pub guidelines: GuidelinesConfig,
    pub publish: PublishConfig,
    pub observability: ObservabilityConfig,
    /// Where target data and artifacts are written. `None` means
    /// `<root>/.ngnomes`.
    pub data_dir: Option<PathBuf>,
}

impl Config {
    /// The model a layer uses for a tier: the layer's own `model` when
    /// it sets one (`[reproduction]`, `[patch]`), the tier's otherwise.
    pub fn model_in(&self, layer: &str, tier: Tier) -> String {
        let own = match layer {
            "reproduction" => &self.reproduction.model,
            "patch" => &self.patch.model,
            _ => &None,
        };
        own.as_ref().filter(|m| !m.trim().is_empty()).cloned().unwrap_or_else(|| self.llm.model_for(tier))
    }

    /// Parse a TOML document. Unknown keys are ignored so older binaries can
    /// read newer config files.
    pub fn from_toml(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|e| Error::Config(e.to_string()))
    }

    /// Render as TOML (for `--print-config` and the TUI editor). Goes
    /// through a `toml::Value` so top-level scalars such as `data_dir` are
    /// emitted before the tables regardless of field order.
    pub fn to_toml(&self) -> Result<String> {
        let value = toml::Value::try_from(self).map_err(|e| Error::Config(e.to_string()))?;
        toml::to_string_pretty(&value).map_err(|e| Error::Config(e.to_string()))
    }

    /// Load a config file if it exists; `Ok(None)` when it does not.
    pub fn load_file(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_toml(&text).map(Some).map_err(|e| {
                Error::Config(format!("{}: {e}", path.display()))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Config(format!("{}: {e}", path.display()))),
        }
    }

    /// Resolve the configuration for a project root following the documented
    /// precedence. `explicit` is the `--config` path, if any; it must exist.
    /// Each file overlays only the keys it names, so a project file that
    /// sets `[pipeline]` keeps the user file's `[report]`.
    pub fn resolve(root: &Path, explicit: Option<&Path>) -> Result<Self> {
        let mut texts = Vec::new();
        if let Some(user) = user_config_path() {
            if let Some(t) = read_optional(&user)? {
                texts.push((user, t));
            }
        }
        let project = root.join(PROJECT_DATA_DIR).join(CONFIG_FILE);
        if let Some(t) = read_optional(&project)? {
            texts.push((project, t));
        }
        if let Some(p) = explicit {
            let t = read_optional(p)?.ok_or_else(|| Error::Config(format!("config file not found: {}", p.display())))?;
            texts.push((p.to_path_buf(), t));
        }
        let cfg = Self::from_layers(texts.iter().map(|(p, t)| (p.as_path(), t.as_str())))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Overlay TOML documents in order, later keys winning table by table,
    /// and deserialize the result with the defaults for whatever none sets.
    pub fn from_layers<'a>(layers: impl IntoIterator<Item = (&'a Path, &'a str)>) -> Result<Self> {
        let mut merged = toml::Value::Table(toml::map::Map::new());
        for (path, text) in layers {
            let value: toml::Value = toml::from_str(text).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
            merge_toml(&mut merged, value);
        }
        merged.try_into().map_err(|e: toml::de::Error| Error::Config(e.to_string()))
    }

    /// The effective data directory for a given project root.
    pub fn data_dir_for(&self, root: &Path) -> PathBuf {
        self.data_dir
            .clone()
            .unwrap_or_else(|| root.join(PROJECT_DATA_DIR))
    }

    pub fn validate(&self) -> Result<()> {
        if self.llm.effective_model().trim().is_empty() {
            return Err(Error::Config("llm.model must be set for this provider".into()));
        }
        if self.llm.effective_base_url().trim().is_empty() {
            return Err(Error::Config("llm.base_url must be set for this provider".into()));
        }
        if self.pipeline.max_parallel_agents == 0 {
            return Err(Error::Config(
                "pipeline.max_parallel_agents must be at least 1".into(),
            ));
        }
        if !(0.0..=2.0).contains(&self.llm.temperature) {
            return Err(Error::Config("llm.temperature must be within 0.0..=2.0".into()));
        }
        if self.build.max_attempts == 0 {
            return Err(Error::Config("build.max_attempts must be at least 1".into()));
        }
        if self.build.max_agent_steps == 0 {
            return Err(Error::Config("build.max_agent_steps must be at least 1".into()));
        }
        if self.sandbox.image.trim().is_empty() {
            return Err(Error::Config("sandbox.image must not be empty".into()));
        }
        if self.sandbox.workdir.trim().is_empty() || !self.sandbox.workdir.starts_with('/') {
            return Err(Error::Config("sandbox.workdir must be an absolute path".into()));
        }
        if self.discovery.ensemble == 0 || self.discovery.ensemble > 4 {
            return Err(Error::Config("discovery.ensemble must be 1..=4".into()));
        }
        self.reproduction.fuzz.validate()
    }
}

impl FuzzConfig {
    /// The time a call keeps from a cluster's allowance beside its
    /// campaign: the minimization, the coverage pass, and the input the
    /// campaign stopped on with its margin.
    pub fn call_overhead_secs(&self) -> u64 {
        self.minimize_secs + FUZZ_COVERAGE_PASS_SECS + self.input_timeout_secs + FUZZ_INPUT_MARGIN_SECS
    }

    /// The bounds hold together: a default campaign is long enough to
    /// start, fits the longest one asked for, and fits the cluster's
    /// allowance with what a call keeps beside it; the memory limit leaves
    /// libFuzzer an RSS limit above the tmpfs mounts.
    pub fn validate(&self) -> Result<()> {
        let bad = |what: &str| Err(Error::Config(format!("reproduction.fuzz: {what}")));
        if self.campaign_secs < FUZZ_MIN_CAMPAIGN_SECS {
            return bad(&format!("campaign_secs must be at least {FUZZ_MIN_CAMPAIGN_SECS}: a shorter campaign is not started"));
        }
        if self.campaign_secs > self.max_campaign_secs || self.max_campaign_secs > FUZZ_CAMPAIGN_CEILING_SECS {
            return bad(&format!("campaign_secs <= max_campaign_secs <= {FUZZ_CAMPAIGN_CEILING_SECS} must hold"));
        }
        if self.input_timeout_secs == 0 {
            return bad("input_timeout_secs must be at least 1 (0 would let one input run for the whole campaign)");
        }
        if self.campaign_secs + self.call_overhead_secs() > self.max_secs_per_cluster {
            return bad(&format!(
                "campaign_secs + minimize_secs + {FUZZ_COVERAGE_PASS_SECS} (the coverage pass) + input_timeout_secs + {FUZZ_INPUT_MARGIN_SECS} must not exceed max_secs_per_cluster ({} > {}): a default campaign would not fit a cluster's allowance",
                self.campaign_secs + self.call_overhead_secs(),
                self.max_secs_per_cluster
            ));
        }
        if !(1..=FUZZ_MAX_LEN_CEILING).contains(&self.max_len) {
            return bad(&format!("max_len must be 1..={FUZZ_MAX_LEN_CEILING}"));
        }
        match memory_mib(&self.memory) {
            Some(mib) if mib >= 1024 => {}
            Some(_) => return bad("memory must be at least 1g"),
            None => return bad(&format!("memory `{}` is not a Docker memory value such as 2g", self.memory)),
        }
        if self.parallel == 0 {
            return bad("parallel must be at least 1");
        }
        Ok(())
    }
}

fn read_optional(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Config(format!("{}: {e}", path.display()))),
    }
}

/// Deep-merge `over` into `base`: tables merge key by key, anything else
/// (scalars, arrays) is replaced by the later value.
fn merge_toml(base: &mut toml::Value, over: toml::Value) {
    match (base, over) {
        (toml::Value::Table(b), toml::Value::Table(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(existing) if existing.is_table() && v.is_table() => merge_toml(existing, v),
                    _ => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, o) => *b = o,
    }
}

/// `$XDG_CONFIG_HOME/ngnomes/config.toml`, falling back to
/// `~/.config/ngnomes/config.toml`.
pub fn user_config_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("ngnomes").join(CONFIG_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_prefixes_match_files_and_directories_by_project_relative_prefix() {
        let cfg = ContextConfig { skip_prefixes: vec!["test".into(), "./python/".into()], ..Default::default() };
        assert!(cfg.skips(std::path::Path::new("testapi.c")));
        assert!(cfg.skips(std::path::Path::new("test/runtest.c")));
        assert!(cfg.skips(std::path::Path::new("./python/libxml.c")));
        assert!(!cfg.skips(std::path::Path::new("parser.c")));
        assert!(!cfg.skips(std::path::Path::new("src/test.c")));
        assert!(!ContextConfig::default().skips(std::path::Path::new("testapi.c")));
    }

    #[test]
    fn later_layers_overlay_only_the_keys_they_name() {
        let user = r#"
            [llm.tiers]
            cheap = "sonnet"
            [context]
            annotate = "all"
            skip_prefixes = ["vendor/"]
            [report]
            credit = "Someone"
        "#;
        let project = r#"
            [pipeline]
            max_parallel_agents = 6
            [context]
            skip_prefixes = ["tests/"]
        "#;
        let explicit = "[report]\nmax_reports = 3\n";
        let cfg = Config::from_layers([
            (Path::new("user.toml"), user),
            (Path::new("project.toml"), project),
            (Path::new("explicit.toml"), explicit),
        ])
        .unwrap();
        assert_eq!(cfg.llm.tiers.cheap.as_deref(), Some("sonnet"));
        assert_eq!(cfg.context.annotate, Annotate::All, "untouched key of a table the project file also names");
        assert_eq!(cfg.context.skip_prefixes, vec!["tests/".to_string()], "arrays are replaced, not appended");
        assert_eq!(cfg.pipeline.max_parallel_agents, 6);
        assert_eq!(cfg.report.credit, "Someone", "a table no later file names survives");
        assert_eq!(cfg.report.max_reports, 3);
        assert!(Config::from_layers([(Path::new("bad.toml"), "[pipeline\n")]).is_err());
    }

    #[test]
    fn to_toml_works_with_a_data_dir_set() {
        let cfg = Config { data_dir: Some(std::path::PathBuf::from("/tmp/x")), ..Default::default() };
        let text = cfg.to_toml().expect("top-level scalar after tables must still serialize");
        assert!(text.starts_with("data_dir = \"/tmp/x\""), "{text}");
        assert_eq!(Config::from_toml(&text).unwrap(), cfg);
    }

    #[test]
    fn defaults_are_valid_and_round_trip_through_toml() {
        let cfg = Config::default();
        cfg.validate().unwrap();
        let text = cfg.to_toml().unwrap();
        let back = Config::from_toml(&text).unwrap();
        assert_eq!(back, cfg);
    }

    #[test]
    fn partial_file_overrides_only_named_keys() {
        let cfg = Config::from_toml(
            r#"
            [llm]
            model = "deepseek/deepseek-v4-pro"
            [pipeline]
            max_parallel_agents = 8
            "#,
        )
        .unwrap();
        assert_eq!(cfg.llm.effective_model(), "deepseek/deepseek-v4-pro");
        assert_eq!(cfg.llm.effective_base_url(), DEFAULT_BASE_URL);
        assert_eq!(cfg.pipeline.max_parallel_agents, 8);
        assert_eq!(cfg.pipeline.budgets, LayerBudgets::default());
    }

    #[test]
    fn unknown_keys_are_ignored() {
        let cfg = Config::from_toml("future_setting = true\n[llm]\nmodel = \"x/y\"\n").unwrap();
        assert_eq!(cfg.llm.effective_model(), "x/y");
    }

    #[test]
    fn invalid_values_are_rejected() {
        assert!(Config::from_toml("[pipeline]\nmax_parallel_agents = 0\n")
            .unwrap()
            .validate()
            .is_err());
        assert!(Config::from_toml("[llm]\nprovider = \"custom\"\n").unwrap().validate().is_err(), "custom needs base_url and model");
        assert!(Config::from_toml("[llm]\nprovider = \"custom\"\nbase_url = \"http://x/v1\"\nmodel = \"m\"\n").unwrap().validate().is_ok());
        assert!(Config::from_toml("[llm]\ntemperature = 3.0\n").unwrap().validate().is_err());
        assert!(Config::from_toml("[build]\nmax_attempts = 0\n").unwrap().validate().is_err());
        assert!(Config::from_toml("[sandbox]\nworkdir = \"work\"\n").unwrap().validate().is_err());
        let c = Config::from_toml("[sandbox]\nbackend = \"host\"\nmount = \"bind\"\n").unwrap();
        assert_eq!(c.sandbox.backend, SandboxBackend::Host);
        assert_eq!(c.sandbox.mount, MountMode::Bind);
    }

    /// Fuzzing is off unless asked for, a table of its own sets it, and
    /// bounds that do not hold together are refused.
    #[test]
    fn fuzzing_is_off_by_default_and_its_bounds_are_checked() {
        let d = Config::default().reproduction.fuzz;
        assert!(!d.enabled);
        assert_eq!((d.campaign_secs, d.max_campaign_secs, d.max_secs_per_cluster, d.input_timeout_secs, d.max_len, d.minimize_secs, d.memory.as_str(), d.parallel, d.seed), (120, 600, 600, 10, 4096, 60, "2g", 2, 0));
        let on = Config::from_toml("[reproduction.fuzz]\nenabled = true\ncampaign_secs = 30\n").unwrap();
        assert!(on.reproduction.fuzz.enabled && on.reproduction.fuzz.campaign_secs == 30);
        assert_eq!(on.reproduction.fuzz.max_len, 4096, "an unnamed key keeps its default");
        on.validate().unwrap();
        assert_eq!(Config::default().reproduction.fuzz.call_overhead_secs(), 60 + 30 + 10 + 20);
        let tight = Config::from_toml("[reproduction.fuzz]\ncampaign_secs = 480\n").unwrap();
        tight.validate().expect("480 + 120 fits 600 exactly");
        for bad in [
            "campaign_secs = 700",
            "max_campaign_secs = 900",
            "campaign_secs = 120\nmax_secs_per_cluster = 60",
            "campaign_secs = 5",
            "max_campaign_secs = 5\ncampaign_secs = 5",
            "minimize_secs = 600",
            "input_timeout_secs = 600",
            "campaign_secs = 400\nmax_secs_per_cluster = 500",
            "input_timeout_secs = 0",
            "max_len = 0",
            "max_len = 65537",
            "memory = \"512m\"",
            "memory = \"lots\"",
            "parallel = 0",
        ] {
            let c = Config::from_toml(&format!("[reproduction.fuzz]\n{bad}\n")).unwrap();
            assert!(c.validate().is_err(), "{bad}");
        }
        assert_eq!(memory_mib("2g"), Some(2048));
        assert_eq!(memory_mib("1536M"), Some(1536));
        assert_eq!(memory_mib("2gb"), Some(2048));
        assert_eq!(memory_mib("1073741824"), Some(1024));
        assert_eq!(memory_mib("1048576k"), Some(1024));
        assert_eq!(memory_mib(""), None);
        assert_eq!(memory_mib("g"), None);
        assert_eq!(memory_mib("2t"), None);
        assert_eq!(memory_mib("-1g"), None);
    }

    #[test]
    fn providers_have_defaults_and_parse_by_name() {
        let a = Config::from_toml("[llm]\nprovider = \"anthropic\"\n").unwrap().llm;
        assert_eq!(a.effective_model(), "claude-sonnet-5-5");
        assert_eq!(a.effective_api_key_env(), "ANTHROPIC_API_KEY");
        assert_eq!(a.wire(), Wire::Anthropic);
        assert!(a.key_required());
        let cc = Config::from_toml("[llm]\nprovider = \"claude-code\"\n").unwrap().llm;
        assert_eq!(cc.model_for(Tier::Cheap), "haiku");
        assert_eq!(cc.model_for(Tier::Strong), "opus");
        let layered = Config::from_toml("[llm]\nprovider = \"claude-code\"\n[patch]\nmodel = \"claude-fable-5-2\"\n").unwrap();
        assert_eq!(layered.model_in("patch", Tier::Cheap), "claude-fable-5-2");
        assert_eq!(layered.model_in("reproduction", Tier::Strong), "opus");
        assert_eq!(layered.model_in("discovery", Tier::Cheap), "haiku");
        let pinned = Config::from_toml("[llm]\nprovider = \"claude-code\"\nmodel = \"opus\"\n[llm.tiers]\ncheap = \"haiku\"\n").unwrap().llm;
        assert_eq!(pinned.model_for(Tier::Cheap), "haiku");
        assert_eq!(pinned.model_for(Tier::Main), "opus");
        let groq = Config::from_toml("[llm]\nprovider = \"groq\"\n").unwrap().llm;
        assert_eq!(groq.model_for(Tier::Strong), "llama-3.3-70b-versatile");
        assert_eq!(cc.wire(), Wire::ClaudeCode);
        assert!(!cc.key_required());
        assert_eq!(cc.effective_model(), "sonnet");
        assert_eq!(cc.effective_base_url(), "claude");
        let o = Config::from_toml("[llm]\nprovider = \"ollama\"\n").unwrap().llm;
        assert!(!o.key_required());
        assert_eq!(o.effective_base_url(), "http://localhost:11434/v1");
        assert_eq!(Provider::parse(" Groq "), Some(Provider::Groq));
        assert_eq!(Provider::parse("nope"), None);
        for p in Provider::ALL {
            assert_eq!(Provider::parse(p.as_str()), Some(*p));
        }
        assert!(Config::from_toml("[llm]\nprovider = \"bogus\"\n").is_err());
    }

    #[test]
    fn api_key_comes_from_env_then_file() {
        let tmp = std::env::temp_dir().join(format!("ngnomes-key-{}", uuid::Uuid::new_v4()));
        std::fs::write(&tmp, "# my key\n\n  sk-from-file  \n").unwrap();
        let cfg = LlmConfig {
            api_key_env: Some("NGNOMES_TEST_KEY_UNSET_123".into()),
            api_key_file: Some(tmp.clone()),
            ..LlmConfig::default()
        };
        assert_eq!(cfg.api_key().as_deref(), Some("sk-from-file"));
        assert!(cfg.key_hint().contains("NGNOMES_TEST_KEY_UNSET_123"));
        let none = LlmConfig { api_key_env: Some("NGNOMES_TEST_KEY_UNSET_123".into()), ..LlmConfig::default() };
        assert!(none.api_key().is_none());
        std::fs::remove_file(&tmp).ok();
    }

    #[test]
    fn data_dir_defaults_inside_the_target() {
        let cfg = Config::default();
        assert_eq!(
            cfg.data_dir_for(Path::new("/src/libfoo")),
            PathBuf::from("/src/libfoo/.ngnomes")
        );
    }

    #[test]
    fn missing_explicit_config_is_an_error_but_missing_defaults_are_not() {
        let tmp = std::env::temp_dir().join(format!("ngnomes-cfg-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        assert!(Config::resolve(&tmp, Some(&tmp.join("nope.toml"))).is_err());
        // Project-local config is picked up.
        std::fs::create_dir_all(tmp.join(PROJECT_DATA_DIR)).unwrap();
        std::fs::write(
            tmp.join(PROJECT_DATA_DIR).join(CONFIG_FILE),
            "[pipeline]\nmax_parallel_agents = 2\n",
        )
        .unwrap();
        let cfg = Config::resolve(&tmp, None).unwrap();
        assert_eq!(cfg.pipeline.max_parallel_agents, 2);
        std::fs::remove_dir_all(&tmp).ok();
    }
}
