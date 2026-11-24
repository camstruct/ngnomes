//! The orchestrated unit of work.
//!
//! `ngnomes-core`'s `Stage` is a pure typed computation. A [`Layer`] is the
//! orchestrated wrapper around one pipeline layer: it reads what earlier
//! layers persisted in the [`Store`], fans out agents through an
//! [`AgentPool`](crate::AgentPool), writes its own results back to the store,
//! and reports a short summary for the audit record. Communicating through the
//! store (rather than passing typed values hand to hand) is what lets a scan
//! resume, be inspected mid-flight, and be parallelized per layer.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use ngnomes_core::config::{Config, PipelineConfig, Tier};
use ngnomes_core::domain::{ScanId, TokenLedger};
use ngnomes_core::error::{Error, Result};
use ngnomes_core::events::{preview, Event, NullSink};
use ngnomes_core::pipeline::SharedLab;
use ngnomes_core::redact::redact;
use ngnomes_core::scope::ScanScope;
use ngnomes_llm::{ChatRequest, ChatResponse, LlmProvider, Role};
use ngnomes_sandbox::SandboxProvider;
use ngnomes_store::Store;
use uuid::Uuid;

use crate::events::{AgentEvents, Emitter};

/// Everything a layer needs for one scan.
#[derive(Clone)]
pub struct LayerContext {
    pub scan: ScanId,
    pub scope: ScanScope,
    pub operator_hints: Option<String>,
    pub config: Arc<Config>,
    pub store: Arc<dyn Store>,
    pub llm: Arc<dyn LlmProvider>,
    /// Creates isolated environments for anything that must execute.
    pub sandboxes: Arc<dyn SandboxProvider>,
    /// Category-keyed findings shared among agents of the current layer.
    pub lab: Arc<RwLock<SharedLab>>,
    /// Tokens this layer has used so far.
    pub ledger: Arc<Mutex<TokenLedger>>,
    /// Tokens the whole scan has used so far (all layers).
    pub scan_ledger: Arc<Mutex<TokenLedger>>,
    /// When the orchestrator will cut this layer off (`None` = unbounded).
    /// Layers with long parallel passes should stop starting new work when
    /// [`Self::fraction_elapsed`] gets high and persist what they have.
    pub deadline: Option<std::time::Instant>,
    pub started: std::time::Instant,
    /// The time the scan had spent holding for usage limits when this
    /// layer started ([`Control::held_time`]): what the layer's own clock
    /// leaves out is what it held since.
    pub held_at_start: std::time::Duration,
    /// The event stream, pre-tagged with scan and layer (and agent/cluster
    /// after [`Self::tagged`]).
    pub emitter: Emitter,
    /// Compressed bytes of model I/O stored so far this scan (for the cap).
    pub model_io_bytes: Arc<AtomicU64>,
    /// Operator controls: cancel the scan, skip a cluster.
    pub control: Arc<Control>,
}

/// Who a guidance note is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Scan,
    Layer(String),
    Cluster(Uuid),
    Agent(Uuid),
}

impl Target {
    /// `scan`, `layer:<name>`, `cluster:<uuid or prefix>`, `agent:<uuid or prefix>`.
    /// Prefixes are resolved by the caller against known ids; here a full
    /// uuid is required for cluster/agent.
    pub fn parse(s: &str) -> Option<Target> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("scan") || s.is_empty() {
            return Some(Target::Scan);
        }
        let (kind, rest) = s.split_once(':')?;
        match kind.trim().to_ascii_lowercase().as_str() {
            "layer" => Some(Target::Layer(rest.trim().to_string())),
            "cluster" => rest.trim().parse().ok().map(Target::Cluster),
            "agent" => rest.trim().parse().ok().map(Target::Agent),
            _ => None,
        }
    }
    pub fn label(&self) -> String {
        match self {
            Target::Scan => "scan".into(),
            Target::Layer(l) => format!("layer:{l}"),
            Target::Cluster(c) => format!("cluster:{c}"),
            Target::Agent(a) => format!("agent:{a}"),
        }
    }
    fn matches(&self, layer: &str, cluster: Option<Uuid>, agent: Option<Uuid>) -> bool {
        match self {
            Target::Scan => true,
            Target::Layer(l) => l == layer,
            Target::Cluster(c) => cluster == Some(*c),
            Target::Agent(a) => agent == Some(*a),
        }
    }
}

/// One operator note.
#[derive(Debug, Clone)]
pub struct Note {
    pub id: u64,
    pub target: Target,
    pub text: String,
    pub posted_ms: i64,
}

type Hook = Arc<dyn Fn(&Note) + Send + Sync>;
type PauseHook = Arc<dyn Fn(bool) + Send + Sync>;

/// Operator controls shared by the orchestrator, every layer context and
/// the UI: cancel (graceful: layers stop starting new work, persist what
/// they have, the audit record closes), skip a cluster, pause (agents hold
/// before their next model call), and guidance notes that are delivered
/// to agents at their next turn and appended to non-agent prompts.
/// Guidance informs; it never changes a code-decided outcome.
#[derive(Default)]
pub struct Control {
    cancel: std::sync::atomic::AtomicBool,
    paused: std::sync::atomic::AtomicBool,
    /// Per model: calls to it hold until this instant (a provider usage
    /// limit). Limits are per model family (a weekly cap on the strong
    /// model leaves the main one usable), so a hold never spans models.
    held_until: Mutex<std::collections::HashMap<String, std::time::Instant>>,
    /// Milliseconds spent holding, which layer budgets do not count.
    held_ms: AtomicU64,
    /// Per model: consecutive holds without a successful call in between,
    /// for the announcement cadence.
    hold_streak: Mutex<std::collections::HashMap<String, u64>>,
    skips: Mutex<std::collections::HashSet<Uuid>>,
    notes: Mutex<Vec<Note>>,
    delivered: Mutex<std::collections::HashSet<(u64, Uuid)>>,
    next_note: AtomicU64,
    on_post: Mutex<Option<Hook>>,
    on_pause: Mutex<Option<PauseHook>>,
}

impl Control {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.resume();
    }
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
    /// Ask the layer working on `cluster` to stop after its current step.
    pub fn skip(&self, cluster: Uuid) {
        self.skips.lock().unwrap().insert(cluster);
    }
    pub fn skip_requested(&self, cluster: Uuid) -> bool {
        self.skips.lock().unwrap().contains(&cluster)
    }
    pub fn pause(&self) {
        if !self.paused.swap(true, Ordering::SeqCst) {
            if let Some(h) = self.on_pause.lock().unwrap().clone() {
                h(true);
            }
        }
    }
    pub fn resume(&self) {
        if self.paused.swap(false, Ordering::SeqCst) {
            if let Some(h) = self.on_pause.lock().unwrap().clone() {
                h(false);
            }
        }
    }
    pub fn paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }
    /// Hold every call to `model` for `dur` (a provider usage limit).
    /// Returns the number of this hold in the model's current streak (1
    /// for a fresh one), or 0 when joining a hold already in progress, so
    /// one caller announces each hold and the announcements can thin out.
    pub fn hold(&self, model: &str, dur: std::time::Duration) -> u64 {
        let now = std::time::Instant::now();
        let mut held = self.held_until.lock().unwrap();
        if held.get(model).map(|h| *h > now).unwrap_or(false) {
            return 0;
        }
        held.insert(model.to_string(), now + dur);
        // Budgets stop while any model is held; overlapping holds of two
        // models count once, since the later one joins the earlier.
        if held.values().filter(|h| **h > now).count() == 1 {
            self.held_ms.fetch_add(dur.as_millis() as u64, Ordering::SeqCst);
        }
        let mut streaks = self.hold_streak.lock().unwrap();
        let n = streaks.entry(model.to_string()).or_insert(0);
        *n += 1;
        *n
    }
    /// A call to `model` went through: its next hold starts a new streak.
    /// Returns the length of the streak that ended.
    pub fn hold_lifted(&self, model: &str) -> u64 {
        self.hold_streak.lock().unwrap().remove(model).unwrap_or(0)
    }
    pub fn held(&self, model: &str) -> bool {
        self.held_until.lock().unwrap().get(model).map(|h| *h > std::time::Instant::now()).unwrap_or(false)
    }
    /// Time spent holding so far; layer budgets exclude it.
    pub fn held_time(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.held_ms.load(Ordering::SeqCst))
    }
    /// Block (asynchronously) while paused; returns at once when cancelled.
    pub async fn wait_if_paused(&self) {
        while self.paused() && !self.cancelled() {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
    /// Block while paused or while `model` is held; returns at once when
    /// cancelled.
    pub async fn wait_if_paused_or_held(&self, model: &str) {
        while (self.paused() || self.held(model)) && !self.cancelled() {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
    /// Hooks the orchestrator installs to turn posts/pauses into events.
    pub fn set_hooks(&self, on_post: Hook, on_pause: PauseHook) {
        *self.on_post.lock().unwrap() = Some(on_post);
        *self.on_pause.lock().unwrap() = Some(on_pause);
    }
    /// Post guidance. Returns the note.
    pub fn post(&self, target: Target, text: impl Into<String>) -> Note {
        let note = Note { id: self.next_note.fetch_add(1, Ordering::SeqCst), target, text: text.into(), posted_ms: ngnomes_core::events::now_ms() };
        self.notes.lock().unwrap().push(note.clone());
        if let Some(h) = self.on_post.lock().unwrap().clone() {
            h(&note);
        }
        note
    }
    /// Notes this agent has not seen yet (marks them delivered).
    pub fn pending_for_agent(&self, agent: Uuid, layer: &str, cluster: Option<Uuid>) -> Vec<Note> {
        let notes = self.notes.lock().unwrap();
        let mut delivered = self.delivered.lock().unwrap();
        notes.iter().filter(|n| n.target.matches(layer, cluster, Some(agent)) && delivered.insert((n.id, agent))).cloned().collect()
    }
    /// Every note that applies to a non-agent call in this layer/cluster.
    pub fn notes_for(&self, layer: &str, cluster: Option<Uuid>) -> Vec<Note> {
        self.notes.lock().unwrap().iter().filter(|n| n.target.matches(layer, cluster, None) && !matches!(n.target, Target::Agent(_))).cloned().collect()
    }
    pub fn notes(&self) -> Vec<Note> {
        self.notes.lock().unwrap().clone()
    }
}

impl LayerContext {
    /// A context for tests and library use: no events, no deadline.
    #[allow(clippy::too_many_arguments)]
    pub fn new(scan: ScanId, scope: ScanScope, config: Arc<Config>, store: Arc<dyn Store>, llm: Arc<dyn LlmProvider>, sandboxes: Arc<dyn SandboxProvider>) -> Self {
        Self {
            scan,
            scope,
            operator_hints: None,
            config,
            store,
            llm,
            sandboxes,
            lab: Arc::new(RwLock::new(SharedLab::new())),
            ledger: Arc::new(Mutex::new(TokenLedger::default())),
            scan_ledger: Arc::new(Mutex::new(TokenLedger::default())),
            deadline: None,
            started: std::time::Instant::now(),
            held_at_start: std::time::Duration::ZERO,
            emitter: Emitter { sink: Arc::new(NullSink), seq: Arc::new(AtomicU64::new(0)), scan, layer: String::new(), agent: None, cluster: None },
            model_io_bytes: Arc::new(AtomicU64::new(0)),
            control: Arc::new(Control::default()),
        }
    }

    /// The operator asked to skip this context's cluster (or the scan).
    pub fn skip_requested(&self) -> bool {
        self.control.cancelled() || self.emitter.cluster.map(|c| self.control.skip_requested(c)).unwrap_or(false)
    }

    /// The same context tagged with an agent and/or cluster, so events and
    /// model calls made through it carry those ids.
    pub fn tagged(&self, agent: Option<Uuid>, cluster: Option<Uuid>) -> LayerContext {
        let mut c = self.clone();
        c.emitter = self.emitter.tagged(agent, cluster);
        c
    }

    pub fn emit(&self, event: Event) {
        self.emitter.emit(event);
    }

    /// Progress of a fan-out ("briefings", 12 of 53).
    pub fn progress(&self, what: &str, done: u64, total: u64) {
        self.emit(Event::LayerProgress { what: what.into(), done, total });
    }

    pub fn note(&self, text: impl Into<String>) {
        self.emit(Event::Note { text: text.into() });
    }

    /// A record was written: "candidate" | "cluster" | "reproducer" | "patch" | "report".
    pub fn finding(&self, record: &str, id: Uuid, summary: impl Into<String>) {
        self.emit(Event::Finding { record: record.into(), id, summary: summary.into() });
    }

    /// A progress callback for [`crate::AgentPool::with_progress`].
    pub fn progress_fn(&self, what: &str) -> Arc<dyn Fn(usize, usize) + Send + Sync> {
        let e = self.emitter.clone();
        let what = what.to_string();
        Arc::new(move |done, total| e.emit(Event::LayerProgress { what: what.clone(), done: done as u64, total: total as u64 }))
    }

    /// Steering for an agent loop run under this context: waits while the
    /// scan is paused and hands over operator guidance addressed to the
    /// scan, this layer, this context's cluster, or the agent itself.
    pub fn agent_steering(&self) -> Option<Arc<dyn ngnomes_agent::Steering>> {
        Some(Arc::new(crate::events::AgentSteering { control: Arc::clone(&self.control), layer: self.emitter.layer.clone(), cluster: self.emitter.cluster }))
    }

    /// An observer for an agent loop run under this context (events tagged
    /// with the agent id the loop reports).
    pub fn agent_observer(&self) -> Option<Arc<dyn ngnomes_agent::AgentObserver>> {
        let store = self.config.observability.store_tool_output.then(|| (Arc::clone(&self.store), self.scan, self.config.observability.excerpt_chars));
        Some(Arc::new(AgentEvents { emitter: self.emitter.clone(), store }))
    }

    /// 0.0 at start, 1.0 at the deadline; 0.0 forever when unbounded.
    /// A cancelled scan reads as 1.0 so every deadline check stops work.
    pub fn fraction_elapsed(&self) -> f64 {
        if self.control.cancelled() {
            return 1.0;
        }
        match self.deadline {
            Some(d) => {
                let total = d.saturating_duration_since(self.started).as_secs_f64();
                let elapsed = self.working_time().as_secs_f64();
                if total <= 0.0 { 1.0 } else { (elapsed / total).min(1.0) }
            }
            None => 0.0,
        }
    }

    pub fn past(&self, fraction: f64) -> bool {
        self.fraction_elapsed() >= fraction
    }

    /// Time left until `fraction` of the layer's budget has passed, held
    /// time excluded as in [`Self::fraction_elapsed`]; `None` when the
    /// layer is unbounded. Zero once that point is past or the scan is
    /// cancelled. For work that must know how long it may take before it
    /// starts (a fuzzing campaign), where `past` only says whether to start.
    pub fn remaining(&self, fraction: f64) -> Option<std::time::Duration> {
        let deadline = self.deadline?;
        if self.control.cancelled() {
            return Some(std::time::Duration::ZERO);
        }
        let total = deadline.saturating_duration_since(self.started).as_secs_f64();
        let until = std::time::Duration::from_secs_f64((total * fraction.clamp(0.0, 1.0)).max(0.0));
        Some(until.saturating_sub(self.working_time()))
    }

    /// Time this layer has run, less the time it spent holding for a
    /// provider's usage limit. Holds of the layers before it are no time
    /// of this one's: the runner's deadline moves out by this layer's
    /// holds alone.
    fn working_time(&self) -> std::time::Duration {
        let held = self.control.held_time().saturating_sub(self.held_at_start);
        self.started.elapsed().saturating_sub(held)
    }

    /// Call the model through the ledger: enforces `max_tokens_per_scan`
    /// and records usage for the audit record. Layers should use this (or
    /// [`Self::complete_tier`]) rather than `llm.complete` directly.
    pub async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        let cap = self.config.pipeline.max_tokens_per_scan;
        if cap > 0 {
            let used = self.scan_ledger.lock().unwrap().fresh();
            if used >= cap {
                return Err(Error::Other(format!(
                    "token budget exhausted: {used} of {cap} fresh tokens used this scan (pipeline.max_tokens_per_scan; cache reads are not counted)"
                )));
            }
        }
        self.control.wait_if_paused_or_held(req.model.as_deref().unwrap_or("")).await;
        // Non-agent calls (no tools) get the scan/layer/cluster guidance
        // appended; agents receive theirs through `Steering`.
        let mut req = req;
        if req.tools.is_empty() {
            let notes = self.control.notes_for(&self.emitter.layer, self.emitter.cluster);
            if !notes.is_empty() {
                let text = notes.iter().map(|n| format!("- {}", n.text)).collect::<Vec<_>>().join("\n");
                req.messages.push(ngnomes_llm::ChatMessage::user(format!("{} (take into account; it does not replace the record you were given):\n{text}", ngnomes_agent::GUIDANCE_PREFIX)));
            }
        }
        let t0 = std::time::Instant::now();
        let tier_name = req.model.as_ref().and_then(|m| self.tier_of(m));
        let prompt_text = render_messages(&req);
        let resp = self.complete_holding_on_usage_limit(req).await?;
        let latency_ms = t0.elapsed().as_millis() as u64;
        let (p, c, cached) = (resp.usage.prompt_tokens as u64, resp.usage.completion_tokens as u64, resp.usage.cached_tokens as u64);
        self.ledger.lock().unwrap().add(p, c, cached);
        self.scan_ledger.lock().unwrap().add(p, c, cached);
        // Full prompt/response as compressed, redacted artifacts (under the cap).
        let (mut prompt_artifact, mut response_artifact) = (None, None);
        let obs = &self.config.observability;
        if obs.store_model_io && self.model_io_bytes.load(Ordering::SeqCst) < obs.max_model_io_mb.saturating_mul(1024 * 1024) {
            let by = format!("{}/{}/model", self.scan, self.emitter.layer);
            let response_text = if resp.tool_calls.is_empty() { resp.content.clone() } else { format!("{}\n{}", resp.content, serde_json::to_string_pretty(&resp.tool_calls).unwrap_or_default()) };
            for (kind, text, slot) in [("model-prompt", prompt_text, &mut prompt_artifact), ("model-response", response_text, &mut response_artifact)] {
                let gz = gzip(redact(&text).as_bytes());
                if let Ok(a) = self.store.put_artifact_enc(self.scan, kind, &by, &gz, Some("gzip")) {
                    self.model_io_bytes.fetch_add(gz.len() as u64, Ordering::SeqCst);
                    *slot = Some(a.id);
                }
            }
        }
        self.emit(Event::ModelCall { tier: tier_name, model: resp.model.clone(), prompt_tokens: resp.usage.prompt_tokens, completion_tokens: resp.usage.completion_tokens, cached_tokens: resp.usage.cached_tokens, latency_ms, prompt_artifact, response_artifact, preview: preview(&redact(&resp.content), 160) });
        Ok(resp)
    }

    /// Call the provider; when it reports its usage allowance exhausted,
    /// hold every model call of the scan and probe again every
    /// `llm.usage_limit_probe_secs` until a call goes through or
    /// `llm.usage_limit_max_wait_secs` has passed. Held time is excluded
    /// from the layer budgets.
    async fn complete_holding_on_usage_limit(&self, req: ChatRequest) -> Result<ChatResponse> {
        let probe = std::time::Duration::from_secs(self.config.llm.usage_limit_probe_secs.max(1));
        let max_wait = self.config.llm.usage_limit_max_wait_secs;
        let model = req.model.clone().unwrap_or_default();
        let first_hit: Option<std::time::Instant> = None;
        let mut first_hit = first_hit;
        loop {
            match self.llm.complete(req.clone()).await {
                Err(Error::UsageLimit(msg)) => {
                    let since = first_hit.get_or_insert_with(std::time::Instant::now).elapsed();
                    if self.control.cancelled() {
                        return Err(Error::UsageLimit(msg));
                    }
                    if max_wait > 0 && since.as_secs() >= max_wait {
                        return Err(Error::Provider(format!("usage limit still in force after {}s of holding: {msg}", since.as_secs())));
                    }
                    // Announce the first hold of a streak, then one in six
                    // (every half hour at the default interval).
                    match self.control.hold(&model, probe) {
                        1 => self.note(format!("usage limit reached for {model} ({msg}); holding its calls, probing every {}s; other models continue", probe.as_secs())),
                        n if n > 1 && n % 6 == 1 => self.note(format!("still holding {model} for the usage limit after {}s ({msg})", since.as_secs())),
                        _ => {}
                    }
                    self.control.wait_if_paused_or_held(&model).await;
                }
                Ok(resp) => {
                    if let Some(t) = first_hit {
                        if self.control.hold_lifted(&model) > 0 {
                            self.note(format!("usage limit lifted for {model} after {}s; its calls continue", t.elapsed().as_secs()));
                        }
                    }
                    return Ok(resp);
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn tier_of(&self, model: &str) -> Option<String> {
        for t in [Tier::Cheap, Tier::Main, Tier::Strong] {
            if self.model_for(t) == model {
                return Some(format!("{t:?}").to_ascii_lowercase());
            }
        }
        None
    }

    /// [`Self::complete`] with the model chosen for a tier.
    pub async fn complete_tier(&self, tier: Tier, mut req: ChatRequest) -> Result<ChatResponse> {
        req.model = Some(self.model_for(tier));
        self.complete(req).await
    }

    /// The model this layer's calls use for a tier (a layer may pin one
    /// model for all of them).
    pub fn model_for(&self, tier: Tier) -> String {
        self.config.model_in(&self.emitter.layer, tier)
    }

    /// A bounded pool for this layer: `pipeline.max_parallel_agents` wide,
    /// reporting progress under `label`, starting nothing new once the
    /// operator cancels.
    pub fn pool(&self, label: &str) -> crate::AgentPool {
        crate::AgentPool::new(self.config.pipeline.max_parallel_agents).with_progress(self.progress_fn(label)).cancellable(Arc::clone(&self.control))
    }

    pub fn tokens_used(&self) -> TokenLedger {
        *self.ledger.lock().unwrap()
    }

    /// Publish a finding to the shared lab (convenience over the lock).
    pub fn publish<T: serde::Serialize>(&self, category: &str, finding: &T) -> Result<()> {
        self.lab.write().expect("lab lock poisoned").publish(category, finding)
    }

    /// Snapshot of everything published under a category.
    pub fn lab_entries(&self, category: &str) -> Vec<serde_json::Value> {
        self.lab.read().expect("lab lock poisoned").get(category).to_vec()
    }
}

/// The conversation as the model received it, one block per message.
fn render_messages(req: &ChatRequest) -> String {
    let mut s = String::new();
    if let Some(m) = &req.model {
        s.push_str(&format!("model: {m}\n"));
    }
    if !req.tools.is_empty() {
        s.push_str(&format!("tools: {}\n", req.tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(", ")));
    }
    for m in &req.messages {
        let role = match m.role {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
        };
        s.push_str(&format!("\n=== {role} ===\n{}\n", m.content));
        if !m.tool_calls.is_empty() {
            s.push_str(&format!("[tool calls: {}]\n", serde_json::to_string(&m.tool_calls).unwrap_or_default()));
        }
    }
    s
}

/// gzip for stored model I/O (prompts compress about 4:1).
pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::with_capacity(bytes.len() / 3), flate2::Compression::fast());
    let _ = enc.write_all(bytes);
    enc.finish().unwrap_or_default()
}

/// Inverse of [`gzip`]; returns the input unchanged if it is not gzip.
pub fn gunzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Read;
    if bytes.len() < 2 || bytes[0] != 0x1f || bytes[1] != 0x8b {
        return bytes.to_vec();
    }
    let mut out = Vec::new();
    let mut dec = flate2::read::GzDecoder::new(bytes);
    if dec.read_to_end(&mut out).is_err() {
        return bytes.to_vec();
    }
    out
}

/// What a layer reports back for the audit record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayerReport {
    pub summary: String,
    /// Number of agent tasks fanned out (0 for non-agent layers).
    pub agent_tasks: u32,
}

impl LayerReport {
    pub fn new(summary: impl Into<String>) -> Self {
        Self { summary: summary.into(), agent_tasks: 0 }
    }
    pub fn with_tasks(mut self, n: u32) -> Self {
        self.agent_tasks = n;
        self
    }
}

/// One orchestrated pipeline layer.
#[async_trait]
pub trait Layer: Send + Sync {
    /// Stable name used in the audit record and diagnostics.
    fn name(&self) -> &str;

    /// Time budget in seconds, taken from config. `0` means unbounded.
    fn budget_secs(&self, _cfg: &PipelineConfig) -> u64 {
        0
    }

    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn context() -> LayerContext {
        let scope = ScanScope { root: std::env::temp_dir(), kind: ngnomes_core::scope::ScanKind::Full, operator: "t".into() };
        LayerContext::new(Uuid::new_v4(), scope, Arc::new(Config::default()), Arc::new(ngnomes_store::MemoryStore::new()), Arc::new(ngnomes_llm::MockProvider::new()), Arc::new(ngnomes_sandbox::HostProvider))
    }

    /// The time left to a point of the budget is counted on the clock the
    /// deadline checks use: held time is not elapsed time.
    #[test]
    fn the_time_left_to_a_fraction_of_the_budget_leaves_held_time_out() {
        let mut ctx = context();
        assert_eq!(ctx.remaining(0.95), None, "an unbounded layer");
        let Some(started) = Instant::now().checked_sub(Duration::from_secs(200)) else { return };
        ctx.started = started + Duration::from_secs(160);
        ctx.deadline = Some(ctx.started + Duration::from_secs(100));
        let left = ctx.remaining(0.95).unwrap();
        assert!(left > Duration::from_secs(54) && left <= Duration::from_secs(55), "{left:?}");
        ctx.control.hold("m", Duration::from_secs(30));
        let left = ctx.remaining(0.95).unwrap();
        assert!(left > Duration::from_secs(84) && left <= Duration::from_secs(85), "{left:?}");
        assert!(ctx.remaining(1.0).unwrap() > left);
        // Held before this layer started: none of it is this layer's.
        ctx.held_at_start = ctx.control.held_time();
        let left = ctx.remaining(0.95).unwrap();
        assert!(left > Duration::from_secs(54) && left <= Duration::from_secs(55), "an earlier layer's hold gives this one no time: {left:?}");
        assert!((ctx.fraction_elapsed() - 0.4).abs() < 0.01, "{}", ctx.fraction_elapsed());
        ctx.held_at_start = Duration::ZERO;
        ctx.started = started;
        ctx.deadline = Some(started + Duration::from_secs(100));
        assert_eq!(ctx.remaining(0.95), Some(Duration::ZERO), "past it");
        ctx.deadline = Some(Instant::now() + Duration::from_secs(1000));
        ctx.control.cancel();
        assert_eq!(ctx.remaining(0.95), Some(Duration::ZERO), "a cancelled scan has no time left");
    }
}
