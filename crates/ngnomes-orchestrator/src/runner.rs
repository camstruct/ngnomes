//! The orchestrator: gate → inventory → layers in order, with budgets and an
//! audit record persisted after every step.

use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use ngnomes_core::config::Config;
use ngnomes_core::domain::{now, ScanRun, ScanStatus, StageOutcome, StageRecord, TokenLedger};
use ngnomes_core::error::{Error, Result};
use ngnomes_core::pipeline::{PipelineContext, SharedLab};
use ngnomes_llm::LlmProvider;
use ngnomes_sandbox::SandboxProvider;
use ngnomes_store::Store;
use ngnomes_core::events::{Event as StreamEvent, EventSink, MultiSink};
use std::sync::atomic::AtomicU64;

use crate::events::{Emitter, StoreSink, TracingProvider};
use crate::layer::{Layer, LayerContext, LayerReport};

/// Progress events for a UI or log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Layers will run.
    Started { scan: String, layers: usize },
    LayerStarted { name: String, budget_secs: u64 },
    LayerFinished { name: String, outcome: StageOutcome, summary: String, tokens: TokenLedger },
    Finished { status: ScanStatus },
}

pub type Observer = Arc<dyn Fn(Event) + Send + Sync>;

pub struct Orchestrator {
    config: Arc<Config>,
    store: Arc<dyn Store>,
    llm: Arc<dyn LlmProvider>,
    sandboxes: Arc<dyn SandboxProvider>,
    layers: Vec<Box<dyn Layer>>,
    observer: Option<Observer>,
    /// Extra sinks beside the store (the live broadcast).
    sinks: Vec<Arc<dyn EventSink>>,
    control: Arc<crate::layer::Control>,
}

impl Orchestrator {
    pub fn new(
        config: Config,
        store: Arc<dyn Store>,
        llm: Arc<dyn LlmProvider>,
        sandboxes: Arc<dyn SandboxProvider>,
    ) -> Self {
        Self { config: Arc::new(config), store, llm, sandboxes, layers: Vec::new(), observer: None, sinks: Vec::new(), control: Arc::new(crate::layer::Control::default()) }
    }

    /// Append a layer; layers run in registration order.
    pub fn with_layer(mut self, layer: impl Layer + 'static) -> Self {
        self.layers.push(Box::new(layer));
        self
    }

    pub fn with_observer(mut self, f: impl Fn(Event) + Send + Sync + 'static) -> Self {
        self.observer = Some(Arc::new(f));
        self
    }

    /// Add a live sink for the event stream (the store sink is always on).
    pub fn with_event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sinks.push(sink);
        self
    }

    /// The operator controls (cancel, skip) shared with every layer.
    pub fn control(&self) -> Arc<crate::layer::Control> {
        Arc::clone(&self.control)
    }

    pub fn layer_names(&self) -> Vec<&str> {
        self.layers.iter().map(|l| l.name()).collect()
    }

    fn emit(&self, ev: Event) {
        if let Some(o) = &self.observer {
            o(ev);
        }
    }

    /// Execute a scan. Returns the audit record; a failed scan is
    /// reported through [`ScanRun::status`], not as `Err`. `Err` is reserved
    /// for the orchestrator itself being unable to persist the record.
    pub async fn run(&self, pipeline: PipelineContext) -> Result<ScanRun> {
        let run = ScanRun::new(pipeline.scope.clone());
        self.execute(run, pipeline, &[]).await
    }

    /// Continue an existing scan (design review #10): layers that already
    /// succeeded are skipped and the rest run in order, appending to the
    /// audit record. With `only` non-empty, exactly those layers run (even
    /// if they succeeded before) and everything else is skipped. The gate
    /// is re-checked; the stored scope is replaced by the given one.
    pub async fn resume(&self, scan: ngnomes_core::domain::ScanId, pipeline: PipelineContext, only: &[String]) -> Result<ScanRun> {
        let mut run = self
            .store
            .scan_run(scan)?
            .ok_or_else(|| Error::Other(format!("no scan {scan} in this data directory")))?;
        // A resumed layer reads the tree as it is now, beside the facts,
        // reproducers and patches the earlier layers made of the tree as the
        // inventory read it: the two must be one tree. Where the containers
        // copy the tree (a bind mount or the host backend builds in the
        // checkout, which then changes as the scan runs), it is compared
        // with the digests the inventory recorded, whatever the resume
        // runs: an inventory read again keeps the first read's digests
        // (`InventoryLayer`), so a tree that no longer holds them is
        // another tree, for a new scan.
        let copied = self.config.sandbox.backend == ngnomes_core::config::SandboxBackend::Docker && self.config.sandbox.mount == ngnomes_core::config::MountMode::Copy;
        if copied {
            if let Some(inv) = self.store.inventory(scan)? {
                let data = self.config.data_dir_for(&pipeline.scope.root);
                if let Err(why) = crate::inventory::held(&pipeline.scope, &inv, Some(&data)) {
                    return Err(Error::Other(format!("scan {scan} cannot be resumed on {}: {why}. Its layers so far read the tree its inventory recorded; a new scan reads the tree as it is now", pipeline.scope.root.display())));
                }
            }
        }
        run.scope = pipeline.scope.clone();
        run.finished_at = None;
        self.execute(run, pipeline, only).await
    }

    async fn execute(&self, mut run: ScanRun, pipeline: PipelineContext, only: &[String]) -> Result<ScanRun> {
        let succeeded: Vec<String> = run.stages.iter().filter(|s| s.outcome == StageOutcome::Succeeded).map(|s| s.stage.clone()).collect();
        let resuming = !run.stages.is_empty();
        let skip = |name: &str| -> bool {
            if !only.is_empty() {
                !only.iter().any(|o| o == name)
            } else {
                resuming && succeeded.iter().any(|s| s == name)
            }
        };
        let to_run = self.layers.iter().filter(|l| !skip(l.name())).count();

        run.status = ScanStatus::Running;
        self.store.put_scan_run(run.clone())?;
        self.emit(Event::Started { scan: run.id.to_string(), layers: to_run });

        // The stream: store sink always, plus live sinks.
        let mut sinks: Vec<Arc<dyn EventSink>> = vec![Arc::new(StoreSink { store: Arc::clone(&self.store) })];
        sinks.extend(self.sinks.iter().cloned());
        let sink: Arc<dyn EventSink> = Arc::new(MultiSink(sinks));
        let seq = Arc::new(AtomicU64::new(self.store.events(run.id).map(|e| e.len() as u64).unwrap_or(0)));
        let scan_emitter = Emitter { sink: Arc::clone(&sink), seq: Arc::clone(&seq), scan: run.id, layer: String::new(), agent: None, cluster: None };
        scan_emitter.emit(StreamEvent::ScanStarted { layers: self.layers.iter().filter(|l| !skip(l.name())).map(|l| l.name().to_string()).collect(), target: pipeline.scope.root.to_string_lossy().into_owned(), resumed: resuming });
        let model_io_bytes = Arc::new(AtomicU64::new(0));
        // Guidance and pause become events; a file beside the scan is a
        // second channel for scripted or remote runs.
        {
            let (e1, e2) = (scan_emitter.clone(), scan_emitter.clone());
            self.control.set_hooks(Arc::new(move |n| e1.emit(StreamEvent::Guidance { target: n.target.label(), text: n.text.clone() })), Arc::new(move |p| e2.emit(StreamEvent::Paused { paused: p })));
        }
        let guidance_file = self.config.data_dir_for(&pipeline.scope.root).join("scans").join(run.id.to_string()).join("guidance.txt");
        let watcher = tokio::spawn(watch_guidance_file(guidance_file, Arc::clone(&self.control)));

        let lab = Arc::new(RwLock::new(SharedLab::new()));
        let scan_ledger = Arc::new(Mutex::new(run.tokens));

        for layer in &self.layers {
            let name = layer.name().to_string();
            if skip(&name) {
                continue;
            }
            if self.control.cancelled() {
                run.status = ScanStatus::Cancelled;
                run.finished_at = Some(now());
                self.store.put_scan_run(run.clone())?;
                scan_emitter.emit(StreamEvent::ScanFinished { status: "Cancelled".into(), tokens: run.tokens });
                self.emit(Event::Finished { status: run.status.clone() });
                watcher.abort();
                return Ok(run);
            }
            let budget = layer.budget_secs(&self.config.pipeline);
            self.emit(Event::LayerStarted { name: name.clone(), budget_secs: budget });
            let emitter = Emitter { layer: name.clone(), ..scan_emitter.clone() };
            emitter.emit(StreamEvent::LayerStarted { budget_secs: budget });
            let obs = &self.config.observability;
            let trace_store = obs.store_tool_output.then(|| (Arc::clone(&self.store), run.id, obs.excerpt_chars));
            let sandboxes: Arc<dyn ngnomes_sandbox::SandboxProvider> = Arc::new(TracingProvider { inner: Arc::clone(&self.sandboxes), emitter: emitter.clone(), store: trace_store });
            let started_at = now();
            let ctx = LayerContext {
                scan: run.id,
                scope: pipeline.scope.clone(),
                operator_hints: pipeline.operator_hints.clone(),
                config: Arc::clone(&self.config),
                store: Arc::clone(&self.store),
                llm: Arc::clone(&self.llm),
                sandboxes,
                lab: Arc::clone(&lab),
                ledger: Arc::new(Mutex::new(TokenLedger::default())),
                scan_ledger: Arc::clone(&scan_ledger),
                deadline: (budget > 0).then(|| std::time::Instant::now() + Duration::from_secs(budget)),
                started: std::time::Instant::now(),
                held_at_start: self.control.held_time(),
                emitter: emitter.clone(),
                model_io_bytes: Arc::clone(&model_io_bytes),
                control: Arc::clone(&self.control),
            };

            let result = run_with_budget(layer.as_ref(), &ctx, budget).await;
            // A layer the operator cancelled did not finish, whatever it
            // returned: its pool gave the unstarted work back as failures.
            // Recorded as succeeded, a resume would skip what is left.
            let result = match result {
                Ok(_) if self.control.cancelled() => Err(Error::Cancelled),
                r => r,
            };
            let tokens = ctx.tokens_used();
            run.tokens = *scan_ledger.lock().unwrap();

            let (outcome, summary) = match &result {
                Ok(report) => (StageOutcome::Succeeded, report.summary.clone()),
                Err(Error::Timeout { budget_secs, .. }) => {
                    (StageOutcome::TimedOut { budget_secs: *budget_secs }, String::new())
                }
                Err(e) => (StageOutcome::Failed(e.to_string()), String::new()),
            };
            run.stages.push(StageRecord {
                stage: name.clone(),
                started_at,
                finished_at: now(),
                outcome: outcome.clone(),
                summary: summary.clone(),
                agent_tasks: result.as_ref().map(|r| r.agent_tasks).unwrap_or(0),
                tokens,
            });
            emitter.emit(StreamEvent::LayerFinished { outcome: format!("{outcome:?}"), summary: summary.clone(), tokens });
            self.emit(Event::LayerFinished { name: name.clone(), outcome: outcome.clone(), summary, tokens });

            if let Err(e) = result {
                run.status = if self.control.cancelled() { ScanStatus::Cancelled } else { ScanStatus::Failed { reason: format!("{name}: {e}") } };
                run.finished_at = Some(now());
                self.store.put_scan_run(run.clone())?;
                scan_emitter.emit(StreamEvent::ScanFinished { status: format!("{:?}", run.status), tokens: run.tokens });
                self.emit(Event::Finished { status: run.status.clone() });
                watcher.abort();
                return Ok(run);
            }
            self.store.put_scan_run(run.clone())?;
        }
        watcher.abort();

        run.status = if self.control.cancelled() { ScanStatus::Cancelled } else { ScanStatus::Completed };
        run.finished_at = Some(now());
        self.store.put_scan_run(run.clone())?;
        scan_emitter.emit(StreamEvent::ScanFinished { status: format!("{:?}", run.status), tokens: run.tokens });
        self.emit(Event::Finished { status: run.status.clone() });
        Ok(run)
    }
}

/// Tail `guidance.txt` beside the scan: one note per line, `target: text`
/// (`scan`, `layer:<name>`, `cluster:<uuid>`, `agent:<uuid>`; a bare line
/// is scan-wide). Lines already consumed are remembered by count.
async fn watch_guidance_file(path: std::path::PathBuf, control: Arc<crate::layer::Control>) {
    let mut consumed = 0usize;
    loop {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() <= consumed {
            continue;
        }
        for line in &lines[consumed..] {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (target, note) = match line.split_once(": ") {
                Some((t, n)) if crate::layer::Target::parse(t).is_some() => (crate::layer::Target::parse(t).unwrap(), n),
                _ => (crate::layer::Target::Scan, line),
            };
            control.post(target, note.trim());
        }
        consumed = lines.len();
    }
}

/// Run a layer under its time budget. Time the scan spent holding for a
/// provider usage limit does not count, so the deadline moves out by the
/// held time each time it is reached.
async fn run_with_budget(layer: &dyn Layer, ctx: &LayerContext, budget_secs: u64) -> Result<LayerReport> {
    if budget_secs == 0 {
        return layer.run(ctx).await;
    }
    let started = std::time::Instant::now();
    let budget = Duration::from_secs(budget_secs);
    let held_before = ctx.control.held_time();
    let run = layer.run(ctx);
    tokio::pin!(run);
    loop {
        let deadline = started + budget + ctx.control.held_time().saturating_sub(held_before);
        tokio::select! {
            r = &mut run => return r,
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                if std::time::Instant::now() >= started + budget + ctx.control.held_time().saturating_sub(held_before) {
                    return Err(Error::Timeout { stage: layer.name().to_string(), budget_secs });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::tests::{fixture_project, scope};
    use crate::InventoryLayer;
    use async_trait::async_trait;
    use ngnomes_core::config::PipelineConfig;
    use ngnomes_core::scope::ScanKind;
    use ngnomes_llm::MockProvider;
    use ngnomes_store::MemoryStore;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// A layer that counts its executions and can be told to fail or stall.
    struct Probe {
        name: &'static str,
        runs: Arc<AtomicUsize>,
        order: Arc<Mutex<Vec<&'static str>>>,
        fail: bool,
        stall_secs: u64,
        budget: u64,
    }

    impl Probe {
        fn new(name: &'static str, order: &Arc<Mutex<Vec<&'static str>>>) -> Self {
            Self {
                name,
                runs: Arc::new(AtomicUsize::new(0)),
                order: Arc::clone(order),
                fail: false,
                stall_secs: 0,
                budget: 0,
            }
        }
    }

    #[async_trait]
    impl Layer for Probe {
        fn name(&self) -> &str {
            self.name
        }
        fn budget_secs(&self, _: &PipelineConfig) -> u64 {
            self.budget
        }
        async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            self.order.lock().unwrap().push(self.name);
            ctx.publish("probe", &self.name).unwrap();
            if self.stall_secs > 0 {
                tokio::time::sleep(Duration::from_secs(self.stall_secs)).await;
            }
            if self.fail {
                return Err(Error::Other("probe failure".into()));
            }
            Ok(LayerReport::new(format!("{} ok", self.name)).with_tasks(2))
        }
    }

    fn orchestrator(store: &Arc<MemoryStore>) -> Orchestrator {
        let store: Arc<dyn Store> = Arc::clone(store) as Arc<dyn Store>;
        let sandboxes = Arc::new(ngnomes_sandbox::ScriptedProvider::new(Arc::new(ngnomes_sandbox::ScriptedSandbox::new())));
        Orchestrator::new(Config::default(), store, Arc::new(MockProvider::always("{}")), sandboxes)
    }

    #[tokio::test]
    async fn layers_run_in_order_and_the_audit_record_is_complete() {
        let store = Arc::new(MemoryStore::new());
        let order = Arc::new(Mutex::new(Vec::new()));
        let root = fixture_project();
        let orch = orchestrator(&store)
            .with_layer(InventoryLayer)
            .with_layer(Probe::new("a", &order))
            .with_layer(Probe::new("b", &order));
        assert_eq!(orch.layer_names(), vec!["inventory", "a", "b"]);

        let run = orch
            .run(PipelineContext::new(scope(&root, ScanKind::Full)).with_hints("look at net"))
            .await
            .unwrap();

        assert_eq!(run.status, ScanStatus::Completed);
        assert!(run.finished_at.is_some());
        assert_eq!(*order.lock().unwrap(), vec!["a", "b"]);
        let names: Vec<_> = run.stages.iter().map(|s| s.stage.as_str()).collect();
        assert_eq!(names, vec!["inventory", "a", "b"]);
        assert!(run.stages.iter().all(|s| s.outcome == StageOutcome::Succeeded));
        assert_eq!(run.stages[1].agent_tasks, 2);
        assert!(run.stages[0].summary.contains("4 source file(s)"));
        let inv = store.inventory(run.id).unwrap().unwrap();
        assert_eq!(inv.sources.len(), 4);
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn resume_skips_succeeded_layers_and_only_restricts() {
        let store = Arc::new(MemoryStore::new());
        let order = Arc::new(Mutex::new(Vec::new()));
        let root = fixture_project();
        let failing = Probe { fail: true, ..Probe::new("b", &order) };
        let orch = orchestrator(&store).with_layer(InventoryLayer).with_layer(Probe::new("a", &order)).with_layer(failing).with_layer(Probe::new("c", &order));
        let run = orch.run(PipelineContext::new(scope(&root, ScanKind::Full))).await.unwrap();
        assert!(matches!(run.status, ScanStatus::Failed { .. }));
        assert_eq!(*order.lock().unwrap(), vec!["a", "b"]);

        // Resume: inventory and a succeeded → skipped; b (now passing) and c run.
        let order2 = Arc::new(Mutex::new(Vec::new()));
        let orch2 = orchestrator(&store).with_layer(InventoryLayer).with_layer(Probe::new("a", &order2)).with_layer(Probe::new("b", &order2)).with_layer(Probe::new("c", &order2));
        let resumed = orch2.resume(run.id, PipelineContext::new(scope(&root, ScanKind::Full)), &[]).await.unwrap();
        assert_eq!(resumed.id, run.id);
        assert_eq!(resumed.status, ScanStatus::Completed);
        assert_eq!(*order2.lock().unwrap(), vec!["b", "c"]);
        let names: Vec<_> = resumed.stages.iter().map(|s| s.stage.as_str()).collect();
        assert_eq!(names, vec!["inventory", "a", "b", "b", "c"], "audit record keeps the failed attempt");
        assert_eq!(store.scan_run(run.id).unwrap().unwrap().stages.len(), 5);

        // --only: exactly the named layer, even though it already succeeded.
        let order3 = Arc::new(Mutex::new(Vec::new()));
        let orch3 = orchestrator(&store).with_layer(InventoryLayer).with_layer(Probe::new("a", &order3)).with_layer(Probe::new("c", &order3));
        let again = orch3.resume(run.id, PipelineContext::new(scope(&root, ScanKind::Full)), &["c".to_string()]).await.unwrap();
        assert_eq!(*order3.lock().unwrap(), vec!["c"]);
        assert_eq!(again.stages.len(), 6);
        assert!(orch3.resume(uuid::Uuid::new_v4(), PipelineContext::new(scope(&root, ScanKind::Full)), &[]).await.is_err());
        std::fs::remove_dir_all(&root).ok();
    }

    /// A resumed layer would read the tree as it is now beside what the
    /// earlier layers made of the tree as the inventory read it: a tree
    /// that no longer holds what the inventory read is not resumed on,
    /// whatever the resume runs. Reading the inventory again would not
    /// make it the scan's tree: the layers before it read the other one.
    #[tokio::test]
    async fn a_scan_is_resumed_only_on_the_tree_it_read() {
        let store = Arc::new(MemoryStore::new());
        let order = Arc::new(Mutex::new(Vec::new()));
        let root = fixture_project();
        let failing = Probe { fail: true, ..Probe::new("b", &order) };
        let orch = orchestrator(&store).with_layer(InventoryLayer).with_layer(Probe::new("a", &order)).with_layer(failing);
        let run = orch.run(PipelineContext::new(scope(&root, ScanKind::Full))).await.unwrap();
        let first = store.inventory(run.id).unwrap().unwrap();
        assert!(!first.files.is_empty());
        // A file that is no source, changed since: a resume is refused, and nothing runs.
        std::fs::write(root.join("docs/notes.md"), "# notes, edited\n").unwrap();
        let order2 = Arc::new(Mutex::new(Vec::new()));
        let orch2 = orchestrator(&store).with_layer(InventoryLayer).with_layer(Probe::new("a", &order2)).with_layer(Probe::new("b", &order2));
        for only in [vec![], vec!["inventory".to_string()], vec!["inventory".to_string(), "b".to_string()]] {
            let why = orch2.resume(run.id, PipelineContext::new(scope(&root, ScanKind::Full)), &only).await.unwrap_err().to_string();
            assert!(why.contains("docs/notes.md in") && why.contains("a new scan"), "{only:?}: {why}");
        }
        assert!(order2.lock().unwrap().is_empty());
        assert_eq!(store.scan_run(run.id).unwrap().unwrap().stages.len(), 3, "the record is as it was");
        // The tree as the scan read it: the rest is resumed on it.
        std::fs::write(root.join("docs/notes.md"), "# notes").unwrap();
        let resumed = orch2.resume(run.id, PipelineContext::new(scope(&root, ScanKind::Full)), &[]).await.unwrap();
        assert_eq!((resumed.status, order2.lock().unwrap().clone()), (ScanStatus::Completed, vec!["b"]));
        // Under a bind mount the containers build in the checkout, which changes as the scan runs: not compared.
        let mut bind = Config::default();
        bind.sandbox.mount = ngnomes_core::config::MountMode::Bind;
        std::fs::write(root.join("docs/notes.md"), "# notes, edited\n").unwrap();
        let orch3 = Orchestrator::new(bind, Arc::clone(&store) as Arc<dyn Store>, Arc::new(MockProvider::always("{}")), Arc::new(ngnomes_sandbox::ScriptedProvider::new(Arc::new(ngnomes_sandbox::ScriptedSandbox::new())))).with_layer(InventoryLayer);
        orch3.resume(run.id, PipelineContext::new(scope(&root, ScanKind::Full)), &["inventory".to_string()]).await.unwrap();
        // An inventory read again keeps the digests the first read recorded: the tree the earlier layers read.
        assert_eq!(store.inventory(run.id).unwrap().unwrap().files, first.files);
        std::fs::remove_dir_all(&root).ok();
    }

    /// A layer that spends tokens through the ledger.
    struct Spender;
    #[async_trait]
    impl Layer for Spender {
        fn name(&self) -> &str {
            "spender"
        }
        async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
            for _ in 0..3 {
                ctx.complete_tier(ngnomes_core::config::Tier::Cheap, ngnomes_llm::ChatRequest::new(vec![ngnomes_llm::ChatMessage::user("x")])).await?;
            }
            Ok(LayerReport::new("spent"))
        }
    }

    #[tokio::test]
    async fn token_usage_is_recorded_and_capped() {
        let store = Arc::new(MemoryStore::new());
        let llm = Arc::new(MockProvider::new());
        llm.push_response(ngnomes_llm::ChatResponse { model: "m".into(), content: "ok".into(), usage: ngnomes_llm::Usage { prompt_tokens: 100, completion_tokens: 10, cached_tokens: 0 }, tool_calls: vec![] });
        let sandboxes = Arc::new(ngnomes_sandbox::ScriptedProvider::new(Arc::new(ngnomes_sandbox::ScriptedSandbox::new())));
        let orch = Orchestrator::new(Config::default(), store.clone() as Arc<dyn Store>, llm.clone(), sandboxes.clone()).with_layer(Spender);
        let run = orch.run(PipelineContext::new(scope(&std::env::temp_dir(), ScanKind::Full))).await.unwrap();
        assert_eq!(run.status, ScanStatus::Completed);
        assert_eq!(run.stages[0].tokens.calls, 3);
        assert_eq!(run.stages[0].tokens.total(), 330);
        assert_eq!(run.tokens.total(), 330);
        assert_eq!(llm.requests()[0].model.as_deref(), Some("anthropic/claude-haiku-4.5"), "cheap tier model is applied");

        // A cap below the second call's usage stops the layer.
        let mut cfg = Config::default();
        cfg.pipeline.max_tokens_per_scan = 150;
        let orch = Orchestrator::new(cfg, store as Arc<dyn Store>, llm, sandboxes).with_layer(Spender);
        let run = orch.run(PipelineContext::new(scope(&std::env::temp_dir(), ScanKind::Full))).await.unwrap();
        assert!(matches!(run.status, ScanStatus::Failed { ref reason } if reason.contains("token budget exhausted")), "{:?}", run.status);
        assert_eq!(run.stages[0].tokens.calls, 2, "the call that crossed the cap is counted; the next is refused");
    }

    /// A provider whose first `limited` calls report an exhausted usage
    /// allowance, then answer.
    struct Limited {
        remaining: AtomicUsize,
        calls: AtomicUsize,
    }
    #[async_trait]
    impl ngnomes_llm::LlmProvider for Limited {
        fn name(&self) -> &str {
            "limited"
        }
        fn default_model(&self) -> &str {
            "m"
        }
        async fn complete(&self, _req: ngnomes_llm::ChatRequest) -> Result<ngnomes_llm::ChatResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.remaining.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok() {
                return Err(Error::UsageLimit("You have hit your 5-hour limit · resets 3pm".into()));
            }
            Ok(ngnomes_llm::ChatResponse { model: "m".into(), content: "ok".into(), usage: ngnomes_llm::Usage { prompt_tokens: 10, completion_tokens: 1, cached_tokens: 0 }, tool_calls: vec![] })
        }
    }

    #[tokio::test]
    async fn a_usage_limit_holds_model_calls_and_probes_until_it_lifts() {
        let store = Arc::new(MemoryStore::new());
        let llm = Arc::new(Limited { remaining: AtomicUsize::new(2), calls: AtomicUsize::new(0) });
        let sandboxes = Arc::new(ngnomes_sandbox::ScriptedProvider::new(Arc::new(ngnomes_sandbox::ScriptedSandbox::new())));
        let mut cfg = Config::default();
        cfg.llm.usage_limit_probe_secs = 1;
        cfg.pipeline.budgets.build = 1;
        let orch = Orchestrator::new(cfg, store.clone() as Arc<dyn Store>, llm.clone(), sandboxes.clone()).with_layer(Spender);
        let t0 = std::time::Instant::now();
        let run = orch.run(PipelineContext::new(scope(&std::env::temp_dir(), ScanKind::Full))).await.unwrap();
        assert_eq!(run.status, ScanStatus::Completed, "{:?}", run.status);
        assert_eq!(llm.calls.load(Ordering::SeqCst), 5, "two refused probes, then three answers");
        assert_eq!(run.stages[0].tokens.calls, 3, "refused probes are not model calls");
        assert!(t0.elapsed() >= Duration::from_secs(2), "held twice for the probe interval");
        let notes: Vec<String> = store.events(run.id).unwrap().into_iter().filter_map(|e| match e.event { ngnomes_core::events::Event::Note { text } => Some(text), _ => None }).collect();
        assert_eq!(notes.iter().filter(|n| n.starts_with("usage limit reached")).count(), 1, "one announcement per streak: {notes:?}");
        assert_eq!(notes.iter().filter(|n| n.starts_with("usage limit lifted")).count(), 1, "{notes:?}");

        // Holding past the maximum wait fails the call like any provider error.
        let llm = Arc::new(Limited { remaining: AtomicUsize::new(100), calls: AtomicUsize::new(0) });
        let mut cfg = Config::default();
        cfg.llm.usage_limit_probe_secs = 1;
        cfg.llm.usage_limit_max_wait_secs = 2;
        let orch = Orchestrator::new(cfg, store.clone() as Arc<dyn Store>, llm.clone(), sandboxes).with_layer(Spender);
        let run = orch.run(PipelineContext::new(scope(&std::env::temp_dir(), ScanKind::Full))).await.unwrap();
        assert!(matches!(run.status, ScanStatus::Failed { ref reason } if reason.contains("usage limit still in force")), "{:?}", run.status);
        assert!(llm.calls.load(Ordering::SeqCst) <= 4);
    }

    /// A layer that is held for a usage limit, then works past its budget.
    struct Holder;
    #[async_trait]
    impl Layer for Holder {
        fn name(&self) -> &str {
            "holder"
        }
        fn budget_secs(&self, _: &PipelineConfig) -> u64 {
            1
        }
        async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
            ctx.control.hold("m", Duration::from_secs(2));
            ctx.control.wait_if_paused_or_held("m").await;
            assert!(ctx.fraction_elapsed() < 0.5, "held time is not elapsed time");
            tokio::time::sleep(Duration::from_millis(500)).await;
            Ok(LayerReport::new("held then worked"))
        }
    }

    #[tokio::test]
    async fn a_hold_on_one_model_does_not_stop_another() {
        let control = Arc::new(crate::layer::Control::default());
        assert_eq!(control.hold("opus", Duration::from_secs(60)), 1);
        assert!(control.held("opus"));
        assert!(!control.held("sonnet"));
        assert_eq!(control.hold("opus", Duration::from_secs(60)), 0, "joining a hold in progress");
        assert_eq!(control.hold("sonnet", Duration::from_millis(1)), 1, "its own streak");
        assert_eq!(control.held_time(), Duration::from_secs(60), "overlapping holds count once");
        assert_eq!(control.hold_lifted("opus"), 1, "joins do not extend the streak");
        assert_eq!(control.hold_lifted("opus"), 0);
    }

    #[tokio::test]
    async fn held_time_does_not_count_against_a_layer_budget() {
        let store = Arc::new(MemoryStore::new());
        let orch = orchestrator(&store).with_layer(Holder);
        let run = orch.run(PipelineContext::new(scope(&std::env::temp_dir(), ScanKind::Full))).await.unwrap();
        assert_eq!(run.status, ScanStatus::Completed, "{:?}", run.status);
    }

    struct Interrupted;
    #[async_trait]
    impl Layer for Interrupted {
        fn name(&self) -> &str {
            "interrupted"
        }
        async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
            ctx.control.cancel();
            Ok(LayerReport::new("3 of 9 done, 6 failed"))
        }
    }

    #[tokio::test]
    async fn a_cancelled_layer_is_not_recorded_as_succeeded() {
        let store = Arc::new(MemoryStore::new());
        let order = Arc::new(Mutex::new(Vec::new()));
        let after = Probe::new("after", &order);
        let after_runs = Arc::clone(&after.runs);
        let orch = orchestrator(&store).with_layer(Interrupted).with_layer(after);
        let run = orch.run(PipelineContext::new(scope(&std::env::temp_dir(), ScanKind::Full))).await.unwrap();
        assert_eq!(run.status, ScanStatus::Cancelled);
        assert!(matches!(run.stages[0].outcome, StageOutcome::Failed(_)), "a resume must run it again: {:?}", run.stages[0].outcome);
        assert_eq!(after_runs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_failing_layer_stops_the_pipeline() {
        let store = Arc::new(MemoryStore::new());
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut bad = Probe::new("bad", &order);
        bad.fail = true;
        let after = Probe::new("after", &order);
        let after_runs = Arc::clone(&after.runs);
        let orch = orchestrator(&store).with_layer(bad).with_layer(after);

        let run = orch.run(PipelineContext::new(scope(&std::env::temp_dir(), ScanKind::Full))).await.unwrap();

        assert!(matches!(run.status, ScanStatus::Failed { ref reason } if reason.contains("bad")));
        assert_eq!(run.stages.len(), 1);
        assert!(matches!(run.stages[0].outcome, StageOutcome::Failed(_)));
        assert_eq!(after_runs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_layer_over_budget_times_out() {
        let store = Arc::new(MemoryStore::new());
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut slow = Probe::new("slow", &order);
        slow.stall_secs = 5;
        slow.budget = 1;
        let orch = orchestrator(&store).with_layer(slow);

        let run = orch.run(PipelineContext::new(scope(&std::env::temp_dir(), ScanKind::Full))).await.unwrap();

        assert_eq!(run.stages[0].outcome, StageOutcome::TimedOut { budget_secs: 1 });
        assert!(matches!(run.status, ScanStatus::Failed { .. }));
    }
}
