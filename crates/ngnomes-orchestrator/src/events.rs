//! Event sinks and the instrumentation wrappers: the store-backed JSONL
//! sink (the retroactive record), the broadcast sink (the live feed), a
//! sandbox decorator that records every command, and the agent observer
//! that turns loop activity into events.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_agent::AgentObserver;
use ngnomes_core::config::SandboxBackend;
use ngnomes_core::domain::ScanId;
use ngnomes_core::error::Result;
use ngnomes_core::events::{now_ms, preview, Event, EventSink, ScanEvent};
use ngnomes_core::redact::redact;
use ngnomes_sandbox::{CommandOutput, ExecOptions, Sandbox, SandboxProvider, SandboxSpec};
use ngnomes_store::Store;
use serde_json::Value;
use uuid::Uuid;

/// Appends every event to the store (`scans/<id>/events.jsonl`).
pub struct StoreSink {
    pub store: Arc<dyn Store>,
}
impl EventSink for StoreSink {
    fn emit(&self, event: ScanEvent) {
        let _ = self.store.append_event(event.scan, &event);
    }
}

/// Broadcasts to live subscribers (CLI `--verbose`, the TUI). Lagging
/// subscribers miss events rather than slowing the pipeline.
pub struct BroadcastSink {
    pub tx: tokio::sync::broadcast::Sender<ScanEvent>,
}
impl BroadcastSink {
    pub fn new(capacity: usize) -> (Self, tokio::sync::broadcast::Receiver<ScanEvent>) {
        let (tx, rx) = tokio::sync::broadcast::channel(capacity.max(16));
        (Self { tx }, rx)
    }
}
impl EventSink for BroadcastSink {
    fn emit(&self, event: ScanEvent) {
        let _ = self.tx.send(event);
    }
}

/// Builds tagged events with a shared sequence counter.
#[derive(Clone)]
pub struct Emitter {
    pub sink: Arc<dyn EventSink>,
    pub seq: Arc<AtomicU64>,
    pub scan: ScanId,
    pub layer: String,
    pub agent: Option<Uuid>,
    pub cluster: Option<Uuid>,
}

impl Emitter {
    pub fn emit(&self, event: Event) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        self.sink.emit(ScanEvent { seq, ts_ms: now_ms(), scan: self.scan, layer: self.layer.clone(), agent: self.agent, cluster: self.cluster, event });
    }
    pub fn tagged(&self, agent: Option<Uuid>, cluster: Option<Uuid>) -> Emitter {
        Emitter { agent: agent.or(self.agent), cluster: cluster.or(self.cluster), ..self.clone() }
    }
}

// ---- sandbox tracing ----------------------------------------------------------

/// Records every `exec` as a `SandboxExec` event (redacted tail inline,
/// full output as an artifact when longer than the excerpt).
pub struct TracingSandbox {
    pub inner: Arc<dyn Sandbox>,
    pub emitter: Emitter,
    pub label: String,
    pub store: Option<(Arc<dyn Store>, ScanId, usize)>,
}

#[async_trait]
impl Sandbox for TracingSandbox {
    fn backend(&self) -> &str {
        self.inner.backend()
    }
    fn workdir(&self) -> &str {
        self.inner.workdir()
    }
    fn allows_system_changes(&self) -> bool {
        self.inner.allows_system_changes()
    }
    fn fresh(&self) -> bool {
        self.inner.fresh()
    }
    async fn exec(&self, command: &str, opts: &ExecOptions) -> Result<CommandOutput> {
        let out = self.inner.exec(command, opts).await?;
        if !command.starts_with(ngnomes_sandbox::EVIDENCE_PREFIX) {
            let full = redact(&format!("{}\n{}", out.stdout, out.stderr));
            let mut artifact = None;
            if let Some((store, scan, excerpt)) = &self.store {
                // Output a caller asked for whole is data it reads (a
                // listing, a file of the tree): the command is on record,
                // and its output is not kept a second time.
                if full.len() > *excerpt && opts.capture <= ngnomes_sandbox::CAPTURE_LIMIT {
                    artifact = store.put_artifact(*scan, "command-output", &format!("{}/sandbox/{}", scan, self.label), full.as_bytes()).ok().map(|a| a.id);
                }
            }
            let tail_n = self.store.as_ref().map(|s| s.2).unwrap_or(400);
            let tail: String = full.chars().rev().take(tail_n).collect::<Vec<_>>().into_iter().rev().collect();
            // A command that writes a secret is recorded as having run, without its text.
            let command = if command.starts_with(ngnomes_sandbox::SECRET_PREFIX) { format!("{} (a secret written; its text is not recorded)", ngnomes_sandbox::SECRET_PREFIX) } else { redact(command) };
            self.emitter.emit(Event::SandboxExec { container: self.label.clone(), command, exit_code: out.exit_code, timed_out: out.timed_out, duration_ms: out.duration_ms, output_tail: tail.trim().to_string(), artifact });
        }
        Ok(out)
    }
    async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.inner.read_file(path).await
    }
    async fn limit(&self, limits: &ngnomes_sandbox::ResourceLimits) -> Result<bool> {
        let r = self.inner.limit(limits).await;
        self.emitter.emit(Event::Note { text: match &r { Ok(true) => format!("limits of {}: memory {}, cpus {}, processes {}", self.label, limits.memory, limits.cpus, limits.pids_limit), Ok(false) => format!("limits of {}: backend holds none", self.label), Err(e) => format!("limits of {} failed: {e}", self.label) } });
        r
    }
    async fn end_processes(&self) -> Result<bool> {
        let r = self.inner.end_processes().await;
        if let Err(e) = &r {
            self.emitter.emit(Event::Note { text: format!("the processes {} left could not all be ended: {e}", self.label) });
        }
        r
    }
    async fn snapshot(&self, tag: &str) -> Result<Option<String>> {
        let r = self.inner.snapshot(tag).await;
        self.emitter.emit(Event::Note { text: match &r { Ok(Some(t)) => format!("snapshot {} → {t}", self.label), Ok(None) => format!("snapshot {}: backend cannot snapshot", self.label), Err(e) => format!("snapshot {} failed: {e}", self.label) } });
        r
    }
    async fn destroy(&self) -> Result<()> {
        let r = self.inner.destroy().await;
        self.emitter.emit(Event::Note { text: format!("container {} destroyed", self.label) });
        r
    }
}

/// Wraps every sandbox a provider creates.
pub struct TracingProvider {
    pub inner: Arc<dyn SandboxProvider>,
    pub emitter: Emitter,
    pub store: Option<(Arc<dyn Store>, ScanId, usize)>,
}

#[async_trait]
impl SandboxProvider for TracingProvider {
    fn backend(&self) -> SandboxBackend {
        self.inner.backend()
    }
    async fn create(&self, spec: &SandboxSpec) -> Result<Arc<dyn Sandbox>> {
        let inner = self.inner.create(spec).await?;
        self.emitter.emit(Event::Note { text: format!("container {} created from {}{}", spec.label, spec.image.clone().unwrap_or_else(|| "base image".into()), if spec.network { " (network on)" } else { " (network off)" }) });
        Ok(Arc::new(TracingSandbox { inner, emitter: self.emitter.clone(), label: spec.label.clone(), store: self.store.clone() }))
    }
    async fn image_exists(&self, image: &str) -> Result<bool> {
        self.inner.image_exists(image).await
    }
}

// ---- agent observer -----------------------------------------------------------

/// Turns agent-loop activity into events; one per agent run.
pub struct AgentEvents {
    pub emitter: Emitter,
    pub store: Option<(Arc<dyn Store>, ScanId, usize)>,
}

impl AgentObserver for AgentEvents {
    fn on_start(&self, id: Uuid, label: &str, max_steps: u32) {
        self.emitter.tagged(Some(id), None).emit(Event::AgentStarted { label: label.into(), max_steps });
    }
    fn on_step(&self, id: Uuid, step: u32, max_steps: u32, tool_calls: usize, text: &str) {
        self.emitter.tagged(Some(id), None).emit(Event::AgentStep { step, max_steps, tool_calls: tool_calls as u32, text_preview: preview(&redact(text), 200) });
    }
    fn on_tool(&self, id: Uuid, tool: &str, args: &Value, result: &str, duration_ms: u64) {
        let excerpt = self.store.as_ref().map(|s| s.2).unwrap_or(400);
        let result_r = redact(result);
        let mut artifact = None;
        if let Some((store, scan, _)) = &self.store {
            if result_r.len() > excerpt {
                artifact = store.put_artifact(*scan, "tool-result", &format!("{scan}/agent/{id}/{tool}"), result_r.as_bytes()).ok().map(|a| a.id);
            }
        }
        let args_s = redact(&serde_json::to_string(args).unwrap_or_default());
        self.emitter.tagged(Some(id), None).emit(Event::ToolCall { tool: tool.into(), args: preview(&args_s, excerpt), result: preview(&result_r, excerpt), duration_ms, result_artifact: artifact });
    }
    fn on_finish(&self, id: Uuid, outcome: &str, steps: u32, tool_calls: u32, tokens: u64) {
        self.emitter.tagged(Some(id), None).emit(Event::AgentFinished { outcome: outcome.into(), steps, tool_calls, tokens });
    }
}

// ---- steering ----------------------------------------------------------------

/// Waits while paused; delivers pending guidance to the agent.
pub struct AgentSteering {
    pub control: Arc<crate::layer::Control>,
    pub layer: String,
    pub cluster: Option<Uuid>,
}

#[async_trait]
impl ngnomes_agent::Steering for AgentSteering {
    async fn before_step(&self, id: Uuid) -> Vec<String> {
        self.control.wait_if_paused().await;
        self.control.pending_for_agent(id, &self.layer, self.cluster).into_iter().map(|n| n.text).collect()
    }
    async fn stop(&self) -> bool {
        self.control.cancelled()
    }
}
