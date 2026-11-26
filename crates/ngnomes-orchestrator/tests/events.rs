//! The pipeline narrates itself: a probe layer that calls the model, runs an
//! agent with a tool, and executes a sandbox command leaves a complete,
//! redacted event stream and the full model I/O as artifacts.

use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use ngnomes_agent::{AgentConfig, AgentLoop, Tool, ToolResult};
use ngnomes_core::config::{Config, Tier};
use ngnomes_core::error::Result;
use ngnomes_core::events::{Event, ScanEvent, VecSink};
use ngnomes_core::pipeline::PipelineContext;
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_llm::{ChatMessage, ChatRequest, MockProvider, ToolSpec};
use ngnomes_orchestrator::layer::gunzip;
use ngnomes_orchestrator::{Layer, LayerContext, LayerReport, LedgeredLlm, Orchestrator, StoreSink};
use ngnomes_sandbox::{ExecOptions, SandboxSpec, ScriptedProvider, ScriptedSandbox};
use ngnomes_store::{FileStore, MemoryStore, Store};
use serde_json::{json, Value};

struct Echo;
#[async_trait]
impl Tool for Echo {
    fn spec(&self) -> ToolSpec {
        ToolSpec { name: "echo".into(), description: "echo".into(), parameters: json!({"type":"object"}) }
    }
    async fn call(&self, args: Value) -> Result<ToolResult> {
        Ok(ToolResult::finish(format!("echoed {}", args["text"].as_str().unwrap_or("")), args))
    }
}

struct Probe;
#[async_trait]
impl Layer for Probe {
    fn name(&self) -> &str {
        "probe"
    }
    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
        // A direct model call through the ledger (prompt carries a secret).
        ctx.complete_tier(Tier::Cheap, ChatRequest::new(vec![ChatMessage::user("key OPENROUTER_API_KEY=sk-or-v1-0123456789abcdef0123456789abcdef please")])).await?;
        // An agent run with a tool, inside a cluster-tagged context.
        let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(LedgeredLlm::new(ctx.tagged(None, Some(uuid::Uuid::nil())), Tier::Main, 0));
        let agent = AgentLoop::new(llm, vec![Arc::new(Echo)], AgentConfig { max_steps: 3, ..AgentConfig::default() }.labelled("probe agent").observed(ctx.agent_observer()));
        agent.run("sys", "task").await?;
        // A sandbox command.
        let sb = ctx.sandboxes.create(&SandboxSpec::new(ctx.scope.root.clone(), None, false, "probe-box")).await?;
        sb.exec("echo token=abcdefghijklmnop123456", &ExecOptions::timeout(5)).await?;
        // A command that writes a secret: recorded as run, never its text.
        sb.exec(&format!("{} cat > /tmp/site/token <<'EOF'\n0123abcd0123abcd0123abcd0123abcd\nEOF\n", ngnomes_sandbox::SECRET_PREFIX), &ExecOptions::timeout(5)).await?;
        sb.destroy().await?;
        ctx.progress("things", 1, 2);
        ctx.finding("candidate", uuid::Uuid::nil(), "a finding");
        Ok(LayerReport::new("probed"))
    }
}

fn scope() -> ScanScope {
    let root = std::env::temp_dir().join(format!("ngnomes-events-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.c"), "int a;").unwrap();
    ScanScope { root, kind: ScanKind::Full, operator: "cam".into() }
}

fn kind(e: &ScanEvent) -> &'static str {
    match &e.event {
        Event::ScanStarted { .. } => "scan_started",
        Event::LayerStarted { .. } => "layer_started",
        Event::ModelCall { .. } => "model_call",
        Event::AgentStarted { .. } => "agent_started",
        Event::AgentStep { .. } => "agent_step",
        Event::ToolCall { .. } => "tool_call",
        Event::AgentFinished { .. } => "agent_finished",
        Event::SandboxExec { .. } => "sandbox_exec",
        Event::LayerProgress { .. } => "progress",
        Event::Finding { .. } => "finding",
        Event::Note { .. } => "note",
        Event::LayerFinished { .. } => "layer_finished",
        Event::ScanFinished { .. } => "scan_finished",
        Event::ArtifactWritten { .. } => "artifact",
        Event::Guidance { .. } => "guidance",
        Event::Paused { .. } => "paused",
    }
}

#[tokio::test]
async fn every_model_call_tool_call_and_command_becomes_a_redacted_event() {
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(MockProvider::new());
    llm.push("fine").push_tool_call("echo", json!({"text": "hi", "password": "hunter2-secret"}));
    let sb = Arc::new(ScriptedSandbox::new());
    sb.on_stdout("echo token", "token=abcdefghijklmnop123456\n");
    let live = Arc::new(VecSink::default());
    let orch = Orchestrator::new(Config::default(), store.clone() as Arc<dyn Store>, llm, Arc::new(ScriptedProvider::new(sb))).with_layer(Probe).with_event_sink(live.clone());
    let scope = scope();
    let run = orch.run(PipelineContext::new(scope.clone())).await.unwrap();

    let events = store.events(run.id).unwrap();
    assert_eq!(events, live.events(), "the live feed and the stored stream are the same events");
    let kinds: Vec<&str> = events.iter().map(kind).collect();
    for k in ["scan_started", "layer_started", "model_call", "agent_started", "agent_step", "tool_call", "agent_finished", "sandbox_exec", "progress", "finding", "layer_finished", "scan_finished"] {
        assert!(kinds.contains(&k), "{k} missing: {kinds:?}");
    }
    assert!(events.windows(2).all(|w| w[0].seq < w[1].seq), "monotonic sequence");
    assert!(events.iter().all(|e| e.scan == run.id));
    assert!(events.iter().filter(|e| matches!(e.event, Event::ModelCall { .. })).all(|e| e.layer == "probe"));

    // Model I/O stored as gzip artifacts, redacted, referenced from the event.
    let calls: Vec<&ScanEvent> = events.iter().filter(|e| matches!(e.event, Event::ModelCall { .. })).collect();
    assert_eq!(calls.len(), 2, "one direct call, one agent step");
    let Event::ModelCall { tier, prompt_artifact, response_artifact, .. } = &calls[0].event else { unreachable!() };
    assert_eq!(tier.as_deref(), Some("cheap"));
    let prompt = store.artifact_bytes(run.id, prompt_artifact.as_ref().unwrap()).unwrap().unwrap();
    let text = String::from_utf8(gunzip(&prompt)).unwrap();
    assert!(text.contains("=== user ===") && text.contains("OPENROUTER_API_KEY=[REDACTED]") && !text.contains("sk-or-v1"), "{text}");
    assert!(store.artifact_bytes(run.id, response_artifact.as_ref().unwrap()).unwrap().is_some());
    let a = store.artifacts(run.id).unwrap();
    assert!(a.iter().any(|x| x.kind == "model-prompt" && x.encoding.as_deref() == Some("gzip")));
    // Agent events carry the agent id; tool args are redacted; the tagged context carries the cluster.
    let tool = events.iter().find(|e| matches!(e.event, Event::ToolCall { .. })).unwrap();
    assert!(tool.agent.is_some());
    let Event::ToolCall { tool: name, args, result, .. } = &tool.event else { unreachable!() };
    assert_eq!(name, "echo");
    assert!(args.contains("[REDACTED]") && !args.contains("hunter2"), "{args}");
    assert!(result.starts_with("echoed hi"));
    assert_eq!(calls[1].cluster, Some(uuid::Uuid::nil()));
    // Sandbox command recorded with container label and redacted tail.
    let Event::SandboxExec { container, command, exit_code, output_tail, .. } = &events.iter().find(|e| matches!(e.event, Event::SandboxExec { .. })).unwrap().event else { unreachable!() };
    assert_eq!(container, "probe-box");
    assert!(command.contains("token=[REDACTED]"), "{command}");
    assert_eq!(*exit_code, Some(0));
    assert!(output_tail.contains("[REDACTED]"), "{output_tail}");
    let commands: Vec<&String> = events.iter().filter_map(|e| match &e.event { Event::SandboxExec { command, .. } => Some(command), _ => None }).collect();
    assert!(commands.iter().any(|c| c.starts_with(ngnomes_sandbox::SECRET_PREFIX) && c.contains("not recorded")), "{commands:?}");
    assert!(!commands.iter().any(|c| c.contains("0123abcd")), "{commands:?}");
    std::fs::remove_dir_all(&scope.root).ok();
}

/// Emission cost: thousands of events through the store sink on disk.
#[test]
fn emitting_ten_thousand_events_to_disk_is_cheap() {
    let dir = std::env::temp_dir().join(format!("ngnomes-events-bench-{}", uuid::Uuid::new_v4()));
    let store: Arc<dyn Store> = Arc::new(FileStore::open(&dir).unwrap());
    let sink = StoreSink { store: store.clone() };
    let scan = uuid::Uuid::new_v4();
    let t0 = Instant::now();
    for i in 0..10_000u64 {
        ngnomes_core::events::EventSink::emit(&sink, ScanEvent { seq: i, ts_ms: 0, scan, layer: "discovery".into(), agent: None, cluster: None, event: Event::ToolCall { tool: "grep".into(), args: "{\"pattern\":\"memcpy\"}".into(), result: "src/a.c:12: memcpy(p, q, n);".into(), duration_ms: 3, result_artifact: None } });
    }
    let elapsed = t0.elapsed();
    let bytes = std::fs::metadata(dir.join("scans").join(scan.to_string()).join("events.jsonl")).unwrap().len();
    eprintln!("10,000 events: {} ms, {} KiB on disk ({} B/event)", elapsed.as_millis(), bytes / 1024, bytes / 10_000);
    assert!(elapsed.as_secs() < 10, "{elapsed:?}");
    assert_eq!(store.events(scan).unwrap().len(), 10_000);
    std::fs::remove_dir_all(&dir).ok();
}

/// Guidance reaches a plain model call and an agent; pause holds a call.
#[tokio::test]
async fn guidance_is_delivered_and_pause_holds_model_calls() {
    use ngnomes_orchestrator::layer::{Control, Target};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Guided { seen_plain: Arc<AtomicBool> }
    #[async_trait]
    impl Layer for Guided {
        fn name(&self) -> &str {
            "guided"
        }
        async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
            // Scan-wide and layer notes exist before the call.
            ctx.control.post(Target::Scan, "focus on the parser");
            ctx.control.post(Target::Layer("guided".into()), "ignore tests/");
            ctx.control.post(Target::Layer("other".into()), "not for us");
            let resp = ctx.complete_tier(Tier::Cheap, ChatRequest::new(vec![ChatMessage::user("hello")])).await?;
            let _ = resp;
            let llm: Arc<dyn ngnomes_llm::LlmProvider> = Arc::new(LedgeredLlm::new(ctx.clone(), Tier::Main, 0));
            let agent = AgentLoop::new(llm, vec![Arc::new(Echo)], AgentConfig { max_steps: 3, ..AgentConfig::default() }.labelled("guided agent").observed(ctx.agent_observer()).steered(ctx.agent_steering()));
            let run = agent.run("sys", "task").await?;
            let guided = run.transcript.iter().filter(|m| m.content.starts_with(ngnomes_agent::GUIDANCE_PREFIX)).count();
            assert_eq!(guided, 2, "scan + layer notes, not the other layer's: {:?}", run.transcript);
            self.seen_plain.store(true, Ordering::SeqCst);
            Ok(LayerReport::new("guided"))
        }
    }
    let store = Arc::new(MemoryStore::new());
    let llm = Arc::new(MockProvider::new());
    llm.push("ok").push_tool_call("echo", json!({"text": "x"}));
    let orch = Orchestrator::new(Config::default(), store.clone() as Arc<dyn Store>, llm.clone(), Arc::new(ScriptedProvider::new(Arc::new(ScriptedSandbox::new())))).with_layer(Guided { seen_plain: Arc::new(AtomicBool::new(false)) });
    let scope = scope();
    let run = orch.run(PipelineContext::new(scope.clone())).await.unwrap();
    // The plain call carried the scan + layer notes as a trailing user message.
    let reqs = llm.requests();
    let plain = &reqs[0];
    let last = plain.messages.last().unwrap();
    assert!(last.content.starts_with(ngnomes_agent::GUIDANCE_PREFIX) && last.content.contains("focus on the parser") && last.content.contains("ignore tests/") && !last.content.contains("not for us"), "{}", last.content);
    // Guidance events were recorded.
    let events = store.events(run.id).unwrap();
    assert_eq!(events.iter().filter(|e| matches!(e.event, Event::Guidance { .. })).count(), 3);

    // Pause: a model call does not start while paused.
    let control = Arc::new(Control::default());
    control.pause();
    let c2 = control.clone();
    let waited = tokio::spawn(async move {
        let t0 = std::time::Instant::now();
        c2.wait_if_paused().await;
        t0.elapsed()
    });
    tokio::time::sleep(std::time::Duration::from_millis(450)).await;
    control.resume();
    let elapsed = waited.await.unwrap();
    assert!(elapsed.as_millis() >= 400, "{elapsed:?}");
    std::fs::remove_dir_all(&scope.root).ok();
}
