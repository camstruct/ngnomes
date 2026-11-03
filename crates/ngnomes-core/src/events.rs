//! The scan's event stream: how the pipeline narrates itself.
//!
//! Every model call, agent step, tool call, sandbox command, artifact and
//! finding becomes one [`ScanEvent`], tagged with the scan, layer, agent
//! and cluster it belongs to. Events are appended to the store as they
//! happen (the retroactive record) and broadcast live (the feed the CLI's
//! `--verbose` and the TUI render). Full prompts, responses and command
//! outputs are stored as artifacts and referenced by id, so events stay
//! small and the exact text the model saw is always recoverable.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::domain::TokenLedger;

/// What happened. Strings over enums for outcomes so the stream stays
/// readable in `events.jsonl` and tolerant of new variants.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    ScanStarted { layers: Vec<String>, target: String, resumed: bool },
    ScanFinished { status: String, tokens: TokenLedger },
    LayerStarted { budget_secs: u64 },
    /// `done` of `total` units of `what` ("briefings", "function units",
    /// "generation", "verification", "clusters"); a layer may report several.
    LayerProgress { what: String, done: u64, total: u64 },
    LayerFinished { outcome: String, summary: String, tokens: TokenLedger },
    AgentStarted { label: String, max_steps: u32 },
    AgentStep { step: u32, max_steps: u32, tool_calls: u32, text_preview: String },
    ToolCall { tool: String, args: String, result: String, duration_ms: u64, result_artifact: Option<String> },
    AgentFinished { outcome: String, steps: u32, tool_calls: u32, tokens: u64 },
    ModelCall { tier: Option<String>, model: String, prompt_tokens: u32, completion_tokens: u32, #[serde(default)] cached_tokens: u32, latency_ms: u64, prompt_artifact: Option<String>, response_artifact: Option<String>, preview: String },
    SandboxExec { container: String, command: String, exit_code: Option<i32>, timed_out: bool, duration_ms: u64, output_tail: String, artifact: Option<String> },
    ArtifactWritten { artifact_kind: String, id: String, bytes: u64 },
    /// A record was created or updated: "candidate", "cluster", "reproducer", "patch", "report".
    Finding { record: String, id: Uuid, summary: String },
    Note { text: String },
    /// The operator posted guidance for `target` ("scan", "layer:<name>",
    /// "cluster:<id>", "agent:<id>"). Delivered to agents at their next
    /// model turn and appended to non-agent prompts; it informs, never
    /// decides.
    Guidance { target: String, text: String },
    /// The operator paused or resumed the scan (agents hold before their
    /// next model call while paused).
    Paused { paused: bool },
}

/// One line of the stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanEvent {
    /// Monotonic per process; order within the file is authoritative.
    pub seq: u64,
    /// Milliseconds since the Unix epoch.
    pub ts_ms: i64,
    pub scan: Uuid,
    #[serde(default)]
    pub layer: String,
    #[serde(default)]
    pub agent: Option<Uuid>,
    #[serde(default)]
    pub cluster: Option<Uuid>,
    #[serde(flatten)]
    pub event: Event,
}

/// Where events go. Implementations must be cheap and never block the
/// pipeline on a slow consumer.
pub trait EventSink: Send + Sync {
    fn emit(&self, event: ScanEvent);
}

/// Drops everything (tests, library use).
pub struct NullSink;
impl EventSink for NullSink {
    fn emit(&self, _event: ScanEvent) {}
}

/// Fans out to several sinks.
pub struct MultiSink(pub Vec<std::sync::Arc<dyn EventSink>>);
impl EventSink for MultiSink {
    fn emit(&self, event: ScanEvent) {
        for s in &self.0 {
            s.emit(event.clone());
        }
    }
}

/// Keeps events in memory (tests, the TUI's ring buffer).
#[derive(Default)]
pub struct VecSink(pub std::sync::Mutex<Vec<ScanEvent>>);
impl EventSink for VecSink {
    fn emit(&self, event: ScanEvent) {
        self.0.lock().unwrap().push(event);
    }
}
impl VecSink {
    pub fn events(&self) -> Vec<ScanEvent> {
        self.0.lock().unwrap().clone()
    }
}

pub fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Head of a text for previews, on a char boundary, single line.
pub fn preview(s: &str, max: usize) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= max {
        one
    } else {
        format!("{}…", one.chars().take(max).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_round_trip_through_json_lines() {
        let ev = ScanEvent { seq: 1, ts_ms: 1, scan: Uuid::new_v4(), layer: "discovery".into(), agent: Some(Uuid::new_v4()), cluster: None, event: Event::ToolCall { tool: "grep".into(), args: "{\"pattern\":\"x\"}".into(), result: "a.c:1: x".into(), duration_ms: 3, result_artifact: None } };
        let line = serde_json::to_string(&ev).unwrap();
        assert!(line.contains("\"event\":\"tool_call\"") && line.contains("\"layer\":\"discovery\""), "{line}");
        let back: ScanEvent = serde_json::from_str(&line).unwrap();
        assert_eq!(back, ev);
        let sink = VecSink::default();
        let multi = MultiSink(vec![std::sync::Arc::new(NullSink)]);
        multi.emit(ev.clone());
        sink.emit(ev);
        assert_eq!(sink.events().len(), 1);
        assert_eq!(preview("a  b\nc", 3), "a b…");
    }
}
