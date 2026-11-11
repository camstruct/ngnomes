//! The UI's model: the event stream folded into layers, agents, commands,
//! model calls and findings. Pure (no terminal), so it is unit-tested and
//! identical for live, watch and inspect modes.

use std::sync::Arc;
use std::collections::{BTreeMap, HashMap};

use ngnomes_core::domain::TokenLedger;
use ngnomes_core::events::{Event, ScanEvent};
use uuid::Uuid;

/// Keep at most this many events in memory; older ones stay in the store.
pub const RING: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    #[default]
    Pipeline,
    Agents,
    Commands,
    Models,
    Findings,
    Artifacts,
    Events,
    Config,
}

impl View {
    pub const ALL: [View; 8] = [View::Pipeline, View::Agents, View::Commands, View::Models, View::Findings, View::Artifacts, View::Events, View::Config];
    pub fn title(&self) -> &'static str {
        match self {
            View::Pipeline => "1 Pipeline",
            View::Agents => "2 Agents",
            View::Commands => "3 Commands",
            View::Models => "4 Model calls",
            View::Findings => "5 Findings",
            View::Artifacts => "6 Artifacts",
            View::Events => "7 Events",
            View::Config => "8 Config",
        }
    }
    pub fn index(&self) -> usize {
        View::ALL.iter().position(|v| v == self).unwrap_or(0)
    }
}

#[derive(Debug, Clone, Default)]
pub struct LayerState {
    pub name: String,
    /// "pending" | "running" | "Succeeded" | "Failed(..)" | "TimedOut"
    pub status: String,
    pub budget_secs: u64,
    pub started_ms: Option<i64>,
    pub finished_ms: Option<i64>,
    pub progress: BTreeMap<String, (u64, u64)>,
    pub calls: u32,
    pub tokens: u64,
    pub summary: String,
}

#[derive(Debug, Clone, Default)]
pub struct AgentState {
    pub id: Uuid,
    pub label: String,
    pub layer: String,
    pub cluster: Option<Uuid>,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    pub step: u32,
    pub max_steps: u32,
    pub tool_calls: u32,
    pub last_tool: String,
    pub status: String,
    pub tokens: u64,
    /// Indices into `App::events` of everything this agent did.
    pub events: Vec<usize>,
}

#[derive(Debug, Default)]
pub struct App {
    pub scan: Option<Uuid>,
    pub target: String,
    pub status: String,
    pub started_ms: Option<i64>,
    pub finished_ms: Option<i64>,
    /// Running time of the earlier runs of a resumed scan.
    pub earlier_ms: i64,
    /// Timestamp of the last folded event (ends a run that left no
    /// `ScanFinished`, e.g. a killed process).
    pub last_ms: Option<i64>,
    pub layers: Vec<LayerState>,
    pub events: Vec<ScanEvent>,
    /// Sequence number of the first event in `events` (ring buffer).
    pub first_seq: u64,
    pub agents: Vec<AgentState>,
    pub agent_index: HashMap<Uuid, usize>,
    pub commands: Vec<usize>,
    pub model_calls: Vec<usize>,
    pub findings: Vec<usize>,
    pub tokens: TokenLedger,
    pub token_cap: u64,
    pub view: View,
    pub selected: [usize; 8],
    pub config: Option<crate::config_view::ConfigEditor>,
    pub detail_scroll: u16,
    pub filter: String,
    pub filter_mode: bool,
    /// Loaded detail text (artifact content) for the current selection.
    pub detail: Option<String>,
    pub detail_for: Option<(View, usize)>,
    pub artifacts: Vec<ngnomes_core::domain::Artifact>,
    pub message: String,
    pub cancel_requested: bool,
    pub paused: bool,
    /// Typing a guidance note (`i`).
    pub note_mode: bool,
    pub note_text: String,
    /// Everything received (the derived state above covers `all[..cutoff]`
    /// in replay mode, all of it otherwise).
    pub all: Vec<ScanEvent>,
    /// Replay cutoff: number of events folded in; `None` = live/complete.
    pub replay: Option<usize>,
    /// [`App::ids`] of an append-only view, kept until it grows.
    row_cache: std::cell::RefCell<Option<(RowKey, Arc<Vec<usize>>)>>,
}

/// View, filter, events, artifacts, first sequence number.
type RowKey = (usize, String, usize, usize, u64);

impl App {
    pub fn new(token_cap: u64) -> Self {
        Self { token_cap, status: "waiting".into(), view: View::Pipeline, ..Default::default() }
    }

    fn layer_mut(&mut self, name: &str) -> &mut LayerState {
        if let Some(i) = self.layers.iter().position(|l| l.name == name) {
            return &mut self.layers[i];
        }
        self.layers.push(LayerState { name: name.into(), status: "pending".into(), ..Default::default() });
        self.layers.last_mut().unwrap()
    }

    /// Receive one event: kept in `all`; folded into the views unless a
    /// replay cutoff is active (then it waits until replay ends).
    pub fn apply(&mut self, ev: ScanEvent) {
        if self.all.len() >= RING {
            self.all.drain(..RING / 10);
        }
        self.all.push(ev.clone());
        if self.replay.is_none() {
            self.fold(ev);
        }
    }

    /// Clear the derived state (keeps `all`, view, selection, filter).
    fn clear_derived(&mut self) {
        let keep_cap = self.token_cap;
        let (view, selected, filter, artifacts, all, message) = (self.view, self.selected, std::mem::take(&mut self.filter), std::mem::take(&mut self.artifacts), std::mem::take(&mut self.all), std::mem::take(&mut self.message));
        *self = App::new(keep_cap);
        self.view = view;
        self.selected = selected;
        self.filter = filter;
        self.artifacts = artifacts;
        self.all = all;
        self.message = message;
    }

    /// Enter/move replay: the views show the scan as it was after the
    /// first `n` events. `n >= all.len()` leaves replay mode.
    pub fn replay_to(&mut self, n: usize) {
        let total = self.all.len();
        let n = n.min(total);
        let replay = if n >= total { None } else { Some(n) };
        self.clear_derived();
        self.replay = replay;
        let batch: Vec<ScanEvent> = self.all[..n].to_vec();
        for ev in batch {
            self.fold(ev);
        }
        self.replay = replay;
    }

    /// Leave replay: fold everything received.
    pub fn replay_off(&mut self) {
        let total = self.all.len();
        self.replay_to(total);
    }

    /// Index of the previous/next layer boundary (LayerStarted/Finished) from the cutoff.
    pub fn boundary(&self, forward: bool) -> usize {
        let cur = self.replay.unwrap_or(self.all.len());
        let is_boundary = |e: &ScanEvent| matches!(e.event, Event::LayerStarted { .. } | Event::LayerFinished { .. } | Event::ScanFinished { .. });
        if forward {
            self.all.iter().enumerate().skip(cur + 1).find(|(_, e)| is_boundary(e)).map(|(i, _)| i + 1).unwrap_or(self.all.len())
        } else {
            self.all.iter().enumerate().take(cur.saturating_sub(1)).rev().find(|(_, e)| is_boundary(e)).map(|(i, _)| i + 1).unwrap_or(0)
        }
    }

    /// Fold one event into the derived state.
    fn fold(&mut self, ev: ScanEvent) {
        if self.events.len() >= RING {
            let drop = RING / 10;
            self.events.drain(..drop);
            self.first_seq += drop as u64;
            for a in &mut self.agents {
                a.events.retain(|i| *i >= drop);
                for i in &mut a.events {
                    *i -= drop;
                }
            }
            for list in [&mut self.commands, &mut self.model_calls, &mut self.findings] {
                list.retain(|i| *i >= drop);
                for i in list.iter_mut() {
                    *i -= drop;
                }
            }
        }
        let idx = self.events.len();
        self.scan.get_or_insert(ev.scan);
        let layer = ev.layer.clone();
        match &ev.event {
            Event::ScanStarted { layers, target, resumed } => {
                self.target = target.clone();
                self.status = if *resumed { "running (resumed)".into() } else { "running".into() };
                // A resume starts a new run in the same stream: bank the
                // earlier run's time and reopen the clock.
                if let Some(s) = self.started_ms {
                    self.earlier_ms += (self.finished_ms.or(self.last_ms).unwrap_or(s) - s).max(0);
                }
                self.started_ms = Some(ev.ts_ms);
                self.finished_ms = None;
                for l in layers {
                    self.layer_mut(l);
                }
            }
            Event::ScanFinished { status, tokens } => {
                self.status = status.clone();
                self.finished_ms = Some(ev.ts_ms);
                if tokens.calls > 0 {
                    self.tokens = *tokens;
                }
            }
            Event::LayerStarted { budget_secs } => {
                let l = self.layer_mut(&layer);
                l.status = "running".into();
                l.budget_secs = *budget_secs;
                l.started_ms = Some(ev.ts_ms);
                l.finished_ms = None;
            }
            Event::LayerProgress { what, done, total } => {
                self.layer_mut(&layer).progress.insert(what.clone(), (*done, *total));
            }
            Event::LayerFinished { outcome, summary, tokens } => {
                let l = self.layer_mut(&layer);
                l.status = outcome.clone();
                l.finished_ms = Some(ev.ts_ms);
                l.summary = summary.clone();
                l.calls = tokens.calls;
                l.tokens = tokens.total();
            }
            Event::AgentStarted { label, max_steps } => {
                if let Some(id) = ev.agent {
                    let a = AgentState { id, label: label.clone(), layer: layer.clone(), cluster: ev.cluster, started_ms: ev.ts_ms, max_steps: *max_steps, status: "running".into(), events: vec![idx], ..Default::default() };
                    self.agent_index.insert(id, self.agents.len());
                    self.agents.push(a);
                }
            }
            Event::AgentStep { step, max_steps, .. } => {
                if let Some(a) = ev.agent.and_then(|id| self.agent_index.get(&id).copied()) {
                    let a = &mut self.agents[a];
                    a.step = *step;
                    a.max_steps = *max_steps;
                    a.events.push(idx);
                }
            }
            Event::ToolCall { tool, .. } => {
                if let Some(a) = ev.agent.and_then(|id| self.agent_index.get(&id).copied()) {
                    let a = &mut self.agents[a];
                    a.tool_calls += 1;
                    a.last_tool = tool.clone();
                    a.events.push(idx);
                }
            }
            Event::AgentFinished { outcome, tokens, .. } => {
                if let Some(a) = ev.agent.and_then(|id| self.agent_index.get(&id).copied()) {
                    let a = &mut self.agents[a];
                    a.status = outcome.clone();
                    a.finished_ms = Some(ev.ts_ms);
                    a.tokens = *tokens;
                    a.events.push(idx);
                }
            }
            Event::ModelCall { prompt_tokens, completion_tokens, cached_tokens, .. } => {
                self.tokens.add(*prompt_tokens as u64, *completion_tokens as u64, *cached_tokens as u64);
                let l = self.layer_mut(&layer);
                l.calls += 1;
                l.tokens += (*prompt_tokens + *completion_tokens) as u64;
                self.model_calls.push(idx);
                if let Some(a) = ev.agent.and_then(|id| self.agent_index.get(&id).copied()) {
                    self.agents[a].events.push(idx);
                }
            }
            Event::SandboxExec { .. } => self.commands.push(idx),
            Event::Finding { .. } => self.findings.push(idx),
            Event::Paused { paused } => self.paused = *paused,
            Event::Guidance { .. } => self.findings.push(idx),
            Event::ArtifactWritten { .. } | Event::Note { .. } => {}
        }
        self.last_ms = Some(ev.ts_ms);
        self.events.push(ev);
    }

    pub fn running_agents(&self) -> usize {
        self.agents.iter().filter(|a| a.status == "running").count()
    }

    /// What is happening right now, for the title: the running agents, or
    /// when none is (briefings, annotations and discovery's generation are
    /// pooled model calls, not agents) the running layer and its progress.
    pub fn activity(&self) -> String {
        let agents = self.running_agents();
        if agents > 0 {
            return format!("{agents} agent(s) running");
        }
        match self.layers.iter().find(|l| l.status == "running") {
            Some(l) => {
                let p = progress_text(l);
                if p.is_empty() { format!("{} running", l.name) } else { format!("{}: {p}", l.name) }
            }
            None => "0 agent(s) running".into(),
        }
    }

    pub fn elapsed_secs(&self, now_ms: i64) -> i64 {
        let current = match (self.started_ms, self.finished_ms) {
            (Some(s), Some(f)) => f - s,
            (Some(s), None) => now_ms - s,
            _ => 0,
        };
        (self.earlier_ms + current.max(0)) / 1000
    }

    pub fn is_finished(&self) -> bool {
        self.finished_ms.is_some()
    }

    /// The line of one row of the current view (`i` indexes events,
    /// agents, layers, artifacts or config lines, as the view dictates).
    pub fn line(&self, i: usize) -> String {
        match self.view {
            View::Pipeline => self.layers.get(i).map(|l| format!("{:<12} {:<10} {}", l.name, l.status, progress_text(l))).unwrap_or_default(),
            View::Agents => self.agents.get(i).map(|a| format!("{:<9} {:<8} {:>2}/{:<2} {:>3} calls {:<14} {:>7} tok  {}", a.status, a.layer, a.step, a.max_steps, a.tool_calls, a.last_tool, a.tokens, a.label)).unwrap_or_default(),
            View::Commands => match self.events.get(i).map(|e| &e.event) {
                Some(Event::SandboxExec { container, command, exit_code, timed_out, duration_ms, .. }) => format!("{:<8} {:<24} {:>6} ms  {}", if *timed_out { "TIMEOUT".to_string() } else { format!("exit {}", exit_code.map(|c| c.to_string()).unwrap_or("sig".into())) }, truncate(container, 24), duration_ms, first_line(command)),
                _ => String::new(),
            },
            View::Models => match self.events.get(i).map(|e| &e.event) {
                Some(Event::ModelCall { tier, model, prompt_tokens, completion_tokens, latency_ms, preview, .. }) => format!("{:<6} {:<10} {:>7}+{:<5} {:>6} ms  {}", tier.clone().unwrap_or_default(), truncate(model, 10), prompt_tokens, completion_tokens, latency_ms, preview),
                _ => String::new(),
            },
            View::Findings => match self.events.get(i).map(|e| (&e.layer, &e.event)) {
                Some((layer, Event::Finding { record, summary, .. })) => format!("{:<10} {:<10} {}", layer, record, summary),
                Some((_, Event::Guidance { target, text })) => format!("{:<10} {:<10} → {target}: {text}", "operator", "guidance"),
                _ => String::new(),
            },
            View::Artifacts => self.artifacts.get(i).map(|a| format!("{:<18} {:>9} B {:<5} {}", a.kind, a.bytes, a.encoding.clone().unwrap_or_default(), &a.id[..12.min(a.id.len())])).unwrap_or_default(),
            View::Events => self.events.get(i).map(|e| format!("{:>6} {:<12} {}", e.seq, e.layer, event_line(e))).unwrap_or_default(),
            View::Config => self.config.as_ref().and_then(|c| c.rows().into_iter().nth(i)).unwrap_or_default(),
        }
    }

    /// The rows of the current view in display order (newest first), as
    /// indexes for [`Self::line`], with the filter applied. Nothing is
    /// formatted unless a filter needs the text, and the answer for the
    /// append-only views is kept until something is appended: a frame
    /// costs what is on screen, not what the scan has produced.
    pub fn ids(&self) -> Arc<Vec<usize>> {
        let append_only = matches!(self.view, View::Commands | View::Models | View::Findings | View::Artifacts | View::Events);
        let key = (self.view.index(), self.filter.clone(), self.events.len(), self.artifacts.len(), self.first_seq);
        if append_only {
            if let Some((k, ids)) = &*self.row_cache.borrow() {
                if *k == key {
                    return Arc::clone(ids);
                }
            }
        }
        let all: Vec<usize> = match self.view {
            View::Pipeline => (0..self.layers.len()).collect(),
            View::Agents => (0..self.agents.len()).rev().collect(),
            View::Commands => self.commands.iter().rev().copied().collect(),
            View::Models => self.model_calls.iter().rev().copied().collect(),
            View::Findings => self.findings.iter().rev().copied().collect(),
            View::Artifacts => (0..self.artifacts.len()).rev().collect(),
            View::Events => (0..self.events.len()).rev().collect(),
            View::Config => (0..self.config.as_ref().map(|c| c.rows().len()).unwrap_or(0)).collect(),
        };
        let f = self.filter.to_ascii_lowercase();
        let ids = Arc::new(if f.is_empty() { all } else { all.into_iter().filter(|&i| self.line(i).to_ascii_lowercase().contains(&f)).collect() });
        if append_only {
            *self.row_cache.borrow_mut() = Some((key, Arc::clone(&ids)));
        }
        ids
    }

    /// The index behind the selected row, if the view has any row.
    pub fn selected_id(&self) -> Option<usize> {
        let ids = self.ids();
        ids.get(self.selected[self.view.index()].min(ids.len().saturating_sub(1))).copied()
    }

    /// Every row of the current view with its text (tests and exports;
    /// the screen formats only the rows it shows).
    pub fn rows(&self) -> Vec<(usize, String)> {
        self.ids().iter().map(|&i| (i, self.line(i))).collect()
    }

    /// Detail text for the selected row (without loading artifacts).
    pub fn detail_text(&self) -> String {
        let Some(i) = self.selected_id() else { return String::new() };
        match self.view {
            View::Pipeline => {
                let l = &self.layers[i];
                let mut s = format!("{}\nstatus: {}\nbudget: {}s\ncalls: {}, tokens: {}\n", l.name, l.status, l.budget_secs, l.calls, l.tokens);
                for (what, (d, t)) in &l.progress {
                    s.push_str(&format!("{what}: {d}/{t}\n"));
                }
                if !l.summary.is_empty() {
                    s.push_str(&format!("\n{}\n", l.summary));
                }
                s
            }
            View::Agents => {
                let a = &self.agents[i];
                let mut s = format!("{}  [{}]  layer {}  cluster {}\nstatus {}  steps {}/{}  tool calls {}  tokens {}\n\n", a.label, a.id, a.layer, a.cluster.map(|c| c.to_string()).unwrap_or_else(|| "-".into()), a.status, a.step, a.max_steps, a.tool_calls, a.tokens);
                for &ei in &a.events {
                    s.push_str(&transcript_line(&self.events[ei]));
                    s.push('\n');
                }
                s
            }
            View::Commands | View::Models | View::Findings | View::Events => {
                let e = &self.events[i];
                let mut s = event_detail(e);
                if let Event::Finding { id, .. } = &e.event {
                    // Related events: same cluster, or mentioning the id.
                    let related: Vec<String> = self.events.iter().filter(|o| (e.cluster.is_some() && o.cluster == e.cluster) && !matches!(o.event, Event::Finding { .. })).map(event_line).take(60).collect();
                    if !related.is_empty() {
                        s.push_str("\n--- same cluster ---\n");
                        s.push_str(&related.join("\n"));
                    }
                    s.push_str(&format!("\nid: {id}\n"));
                }
                s
            }
            View::Artifacts => {
                let a = &self.artifacts[i];
                format!("{}\nkind: {}\nbytes: {}\nencoding: {}\ncreated by: {}\npath: {}\n\n[Enter] loads the content", a.id, a.kind, a.bytes, a.encoding.clone().unwrap_or_else(|| "plain".into()), a.created_by, a.path.display())
            }
            View::Config => match &self.config {
                Some(c) => {
                    let l = &c.lines[i.min(c.lines.len().saturating_sub(1))];
                    let mut s = format!("{}\n{} = {}\n\n", l.section, l.key, l.value);
                    if c.editing {
                        s.push_str(&format!("new value: {}▏  (Enter apply, Esc cancel)\n", c.buffer));
                    } else {
                        s.push_str("[e] edit this value · [w] write the file\n");
                    }
                    s.push_str(&format!("\nfile: {}{}\n{}", c.path.display(), if c.dirty { "  (unsaved changes)" } else { "" }, c.message));
                    s.push_str("\n\nChanges apply to the next scan; API keys are never stored here (the config names the environment variable).\n\n--- document ---\n");
                    s.push_str(&c.toml());
                    s
                }
                None => "no configuration loaded".into(),
            },
        }
    }

    /// Artifact ids the selected row refers to (for Enter).
    pub fn selected_artifacts(&self) -> Vec<(String, String)> {
        let Some(i) = self.selected_id() else { return vec![] };
        match self.view {
            View::Models => match &self.events[i].event {
                Event::ModelCall { prompt_artifact, response_artifact, .. } => [("prompt", prompt_artifact), ("response", response_artifact)].into_iter().filter_map(|(n, a)| a.clone().map(|a| (n.to_string(), a))).collect(),
                _ => vec![],
            },
            View::Commands => match &self.events[i].event {
                Event::SandboxExec { artifact: Some(a), .. } => vec![("output".into(), a.clone())],
                _ => vec![],
            },
            View::Events => match &self.events[i].event {
                Event::ToolCall { result_artifact: Some(a), .. } => vec![("result".into(), a.clone())],
                Event::ModelCall { prompt_artifact, response_artifact, .. } => [("prompt", prompt_artifact), ("response", response_artifact)].into_iter().filter_map(|(n, a)| a.clone().map(|a| (n.to_string(), a))).collect(),
                Event::SandboxExec { artifact: Some(a), .. } => vec![("output".into(), a.clone())],
                _ => vec![],
            },
            View::Artifacts => vec![("content".into(), self.artifacts[i].id.clone())],
            _ => vec![],
        }
    }

    pub fn selected_cluster(&self) -> Option<Uuid> {
        let i = self.selected_id()?;
        match self.view {
            View::Agents => self.agents[i].cluster,
            View::Findings | View::Events | View::Commands | View::Models => self.events[i].cluster,
            _ => None,
        }
    }

    pub fn move_selection(&mut self, delta: i64) {
        let n = self.ids().len();
        let v = self.view.index();
        if n == 0 {
            self.selected[v] = 0;
            return;
        }
        let cur = self.selected[v].min(n - 1) as i64;
        self.selected[v] = (cur + delta).clamp(0, n as i64 - 1) as usize;
        if self.view == View::Config {
            if let Some(c) = &mut self.config {
                c.selected = self.selected[v];
            }
        }
        self.detail_scroll = 0;
        self.detail = None;
        self.detail_for = None;
    }

    pub fn set_view(&mut self, v: View) {
        self.view = v;
        self.detail_scroll = 0;
        self.detail = None;
        self.detail_for = None;
    }
}

fn progress_text(l: &LayerState) -> String {
    l.progress.iter().map(|(w, (d, t))| format!("{w} {d}/{t}")).collect::<Vec<_>>().join("  ")
}

pub fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n.saturating_sub(1)).collect::<String>())
    }
}

fn short(id: &str) -> &str {
    &id[..12.min(id.len())]
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").to_string()
}

/// One-line rendering of an event (shared with the CLI's idea of the stream).
pub fn event_line(e: &ScanEvent) -> String {
    let agent = e.agent.map(|a| format!("[{}] ", &a.to_string()[..8])).unwrap_or_default();
    match &e.event {
        Event::ScanStarted { layers, target, resumed } => format!("scan {} {} ({})", if *resumed { "resumed" } else { "started" }, target, layers.join(", ")),
        Event::ScanFinished { status, tokens } => format!("scan finished: {status}; {} calls, {} tokens", tokens.calls, tokens.total()),
        Event::LayerStarted { budget_secs } => format!("layer started (budget {budget_secs}s)"),
        Event::LayerProgress { what, done, total } => format!("{what}: {done}/{total}"),
        Event::LayerFinished { outcome, summary, .. } => format!("layer {outcome}: {}", truncate(summary, 120)),
        Event::AgentStarted { label, max_steps } => format!("{agent}agent ▶ {label} (≤{max_steps})"),
        Event::AgentStep { step, max_steps, tool_calls, text_preview } => format!("{agent}step {step}/{max_steps}: {tool_calls} call(s) {}", truncate(text_preview, 80)),
        Event::ToolCall { tool, args, result, duration_ms, .. } => format!("{agent}{tool}({}) → {} ({duration_ms} ms)", truncate(args, 60), truncate(&first_line(result), 60)),
        Event::AgentFinished { outcome, steps, tool_calls, tokens } => format!("{agent}agent ■ {outcome}: {steps} steps, {tool_calls} calls, {tokens} tok"),
        Event::ModelCall { tier, model, prompt_tokens, completion_tokens, latency_ms, preview, .. } => format!("{agent}model {} {}: {prompt_tokens}+{completion_tokens} tok, {latency_ms} ms {}", tier.clone().unwrap_or_default(), model, truncate(preview, 60)),
        Event::SandboxExec { container, command, exit_code, timed_out, duration_ms, .. } => format!("$ [{container}] {} → {} ({duration_ms} ms)", truncate(&first_line(command), 70), if *timed_out { "timeout".into() } else { format!("exit {}", exit_code.map(|c| c.to_string()).unwrap_or("sig".into())) }),
        Event::ArtifactWritten { artifact_kind, id, bytes } => format!("artifact {artifact_kind} {} ({bytes} B)", &id[..12.min(id.len())]),
        Event::Finding { record, summary, .. } => format!("★ {record}: {}", truncate(summary, 100)),
        Event::Note { text } => format!("· {}", truncate(text, 120)),
        Event::Guidance { target, text } => format!("✎ guidance → {target}: {}", truncate(text, 120)),
        Event::Paused { paused } => if *paused { "⏸ paused by the operator".into() } else { "▶ resumed".into() },
    }
}

fn transcript_line(e: &ScanEvent) -> String {
    match &e.event {
        Event::AgentStarted { label, max_steps } => format!("▶ {label} (≤{max_steps} steps)"),
        Event::AgentStep { step, max_steps, tool_calls, text_preview } => format!("\n— step {step}/{max_steps} ({tool_calls} tool call(s)){}", if text_preview.is_empty() { String::new() } else { format!("\n  model: {text_preview}") }),
        Event::ToolCall { tool, args, result, duration_ms, result_artifact } => format!("  {tool}({args})\n  → {} ({duration_ms} ms){}", result, result_artifact.as_ref().map(|a| format!(" [full result: artifact {}]", short(a))).unwrap_or_default()),
        Event::ModelCall { tier, prompt_tokens, completion_tokens, latency_ms, prompt_artifact, .. } => format!("  (model {}: {prompt_tokens}+{completion_tokens} tokens, {latency_ms} ms{})", tier.clone().unwrap_or_default(), prompt_artifact.as_ref().map(|a| format!("; prompt artifact {}", short(a))).unwrap_or_default()),
        Event::AgentFinished { outcome, steps, tool_calls, tokens } => format!("\n■ {outcome}: {steps} steps, {tool_calls} tool calls, {tokens} tokens"),
        other => format!("  {}", event_line(&ScanEvent { event: other.clone(), ..e.clone() })),
    }
}

fn event_detail(e: &ScanEvent) -> String {
    let mut s = format!("seq {}  layer {}  agent {}  cluster {}\n\n", e.seq, e.layer, e.agent.map(|a| a.to_string()).unwrap_or_else(|| "-".into()), e.cluster.map(|c| c.to_string()).unwrap_or_else(|| "-".into()));
    match &e.event {
        Event::SandboxExec { container, command, exit_code, timed_out, duration_ms, output_tail, artifact } => {
            s.push_str(&format!("container: {container}\nexit: {:?}  timed out: {timed_out}  {duration_ms} ms\n\n$ {command}\n\n{output_tail}\n", exit_code));
            if artifact.is_some() {
                s.push_str("\n[Enter] loads the full output");
            }
        }
        Event::ModelCall { tier, model, prompt_tokens, completion_tokens, latency_ms, prompt_artifact, response_artifact, preview, .. } => {
            s.push_str(&format!("tier: {}  model: {model}\ntokens: {prompt_tokens} prompt + {completion_tokens} completion  latency: {latency_ms} ms\n\n{preview}\n", tier.clone().unwrap_or_default()));
            if prompt_artifact.is_some() || response_artifact.is_some() {
                s.push_str("\n[Enter] loads the full prompt and response");
            }
        }
        Event::ToolCall { tool, args, result, duration_ms, result_artifact } => {
            s.push_str(&format!("{tool}\nargs: {args}\n{duration_ms} ms\n\n{result}\n"));
            if result_artifact.is_some() {
                s.push_str("\n[Enter] loads the full result");
            }
        }
        other => s.push_str(&serde_json::to_string_pretty(other).unwrap_or_default()),
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::TokenLedger;

    fn ev(seq: u64, layer: &str, agent: Option<Uuid>, cluster: Option<Uuid>, event: Event) -> ScanEvent {
        ScanEvent { seq, ts_ms: 1000 * seq as i64, scan: Uuid::nil(), layer: layer.into(), agent, cluster, event }
    }

    #[test]
    fn a_resumed_scan_sums_the_time_of_its_runs() {
        let start = |resumed| Event::ScanStarted { layers: vec!["discovery".into()], target: "t".into(), resumed };
        let mut app = App::new(0);
        app.apply(ev(10, "", None, None, start(false)));
        app.apply(ev(70, "", None, None, Event::ScanFinished { status: "Cancelled".into(), tokens: TokenLedger::default() }));
        assert_eq!(app.elapsed_secs(999_000), 60);
        // Resumed an hour later: the pause is not running time, and the
        // earlier finish must not be measured against the new start.
        app.apply(ev(3700, "", None, None, start(true)));
        assert!(!app.is_finished());
        assert_eq!(app.elapsed_secs(3_730_000), 90);
        // A run that died without a finish event ends at its last event.
        app.apply(ev(3720, "discovery", None, None, Event::LayerStarted { budget_secs: 1 }));
        app.apply(ev(9000, "", None, None, start(true)));
        assert_eq!(app.elapsed_secs(9_005_000), 85);
    }

    #[test]
    fn folds_a_stream_into_layers_agents_and_lists() {
        let mut app = App::new(1000);
        let a = Uuid::new_v4();
        let c = Uuid::new_v4();
        app.apply(ev(0, "", None, None, Event::ScanStarted { layers: vec!["context".into(), "discovery".into()], target: "/t".into(), resumed: false }));
        app.apply(ev(1, "discovery", None, None, Event::LayerStarted { budget_secs: 60 }));
        app.apply(ev(2, "discovery", None, None, Event::LayerProgress { what: "generation".into(), done: 3, total: 10 }));
        app.apply(ev(3, "discovery", Some(a), Some(c), Event::AgentStarted { label: "verify: f".into(), max_steps: 8 }));
        app.apply(ev(4, "discovery", Some(a), Some(c), Event::ModelCall { tier: Some("strong".into()), model: "opus".into(), cached_tokens: 0, prompt_tokens: 100, completion_tokens: 10, latency_ms: 5, prompt_artifact: Some("abc".into()), response_artifact: None, preview: "ok".into() }));
        app.apply(ev(5, "discovery", Some(a), Some(c), Event::AgentStep { step: 1, max_steps: 8, tool_calls: 1, text_preview: String::new() }));
        app.apply(ev(6, "discovery", Some(a), Some(c), Event::ToolCall { tool: "grep".into(), args: "{}".into(), result: "x".into(), duration_ms: 1, result_artifact: None }));
        app.apply(ev(7, "discovery", None, None, Event::SandboxExec { container: "b".into(), command: "make".into(), exit_code: Some(0), timed_out: false, duration_ms: 9, output_tail: String::new(), artifact: None }));
        app.apply(ev(8, "discovery", None, Some(c), Event::Finding { record: "candidate".into(), id: Uuid::new_v4(), summary: "bug".into() }));
        app.apply(ev(9, "discovery", Some(a), Some(c), Event::AgentFinished { outcome: "finished".into(), steps: 1, tool_calls: 1, tokens: 110 }));
        app.apply(ev(10, "discovery", None, None, Event::LayerFinished { outcome: "Succeeded".into(), summary: "done".into(), tokens: TokenLedger { calls: 1, prompt_tokens: 100, completion_tokens: 10, cached_tokens: 0 } }));
        assert_eq!(app.layers.len(), 2);
        let d = &app.layers[1];
        assert_eq!((d.name.as_str(), d.status.as_str(), d.calls, d.tokens), ("discovery", "Succeeded", 1, 110));
        assert_eq!(d.progress["generation"], (3, 10));
        assert_eq!(app.agents.len(), 1);
        let ag = &app.agents[0];
        assert_eq!((ag.label.as_str(), ag.status.as_str(), ag.step, ag.tool_calls, ag.tokens, ag.last_tool.as_str()), ("verify: f", "finished", 1, 1, 110, "grep"));
        assert_eq!(ag.events.len(), 5);
        assert_eq!(app.tokens.total(), 110);
        assert_eq!((app.commands.len(), app.model_calls.len(), app.findings.len()), (1, 1, 1));
        assert!(!app.is_finished());
        app.set_view(View::Agents);
        assert!(app.rows()[0].1.contains("verify: f"));
        assert!(app.detail_text().contains("grep({})"));
        assert_eq!(app.selected_cluster(), Some(c));
        app.set_view(View::Models);
        assert_eq!(app.selected_artifacts(), vec![("prompt".to_string(), "abc".to_string())]);
        app.set_view(View::Findings);
        assert!(app.detail_text().contains("same cluster"));
        app.filter = "nothing-matches".into();
        assert!(app.rows().is_empty());
        app.filter.clear();
        app.move_selection(5);
        assert_eq!(app.selected[View::Findings.index()], 0, "clamped");

        // Replay: scrub back to before the agent finished, then forward by boundary.
        assert_eq!(app.all.len(), 11);
        app.replay_to(5);
        assert_eq!(app.replay, Some(5));
        assert_eq!(app.agents[0].status, "running");
        assert_eq!(app.agents[0].tool_calls, 0);
        assert_eq!(app.layers[1].status, "running");
        assert_eq!(app.boundary(true), 11, "next boundary is the layer finish (index 10) → cutoff 11");
        assert_eq!(app.boundary(false), 2, "previous boundary is the layer start (index 1) → cutoff 2");
        // Events arriving during replay are kept but not shown until replay ends.
        app.apply(ev(11, "", None, None, Event::ScanFinished { status: "Completed".into(), tokens: TokenLedger::default() }));
        assert_eq!(app.events.len(), 5);
        app.replay_off();
        assert!(app.replay.is_none());
        assert_eq!(app.events.len(), 12);
        assert_eq!(app.agents[0].status, "finished");
        assert!(app.is_finished());
    }
}

#[cfg(test)]
mod activity_tests {
    use super::*;
    use ngnomes_core::events::{Event, ScanEvent};

    fn ev(seq: u64, layer: &str, event: Event) -> ScanEvent {
        ScanEvent { seq, ts_ms: 1000 * seq as i64, scan: Uuid::nil(), layer: layer.into(), agent: None, cluster: None, event }
    }

    #[test]
    fn title_activity_falls_back_to_the_running_layers_progress() {
        let mut app = App::new(1000);
        app.apply(ev(0, "", Event::ScanStarted { layers: vec!["context".into()], target: "/t".into(), resumed: false }));
        assert_eq!(app.activity(), "0 agent(s) running");
        app.apply(ev(1, "context", Event::LayerStarted { budget_secs: 60 }));
        assert_eq!(app.activity(), "context running");
        app.apply(ev(2, "context", Event::LayerProgress { what: "function units".into(), done: 12, total: 354 }));
        assert_eq!(app.activity(), "context: function units 12/354");
        let a = Uuid::new_v4();
        app.apply(ScanEvent { agent: Some(a), ..ev(3, "context", Event::AgentStarted { label: "x".into(), max_steps: 3 }) });
        assert_eq!(app.activity(), "1 agent(s) running");
    }
}
