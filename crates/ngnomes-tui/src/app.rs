//! The interactive loops: live (a scan running in-process), watch (tail a
//! scan another process is running) and inspect (a finished scan), all
//! over the same state and views.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{self, Event as TermEvent, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::ExecutableCommand;
use ngnomes_core::domain::ScanId;
use ngnomes_core::events::{now_ms, ScanEvent};
use ngnomes_orchestrator::layer::{gunzip, Control, Target};
use ngnomes_store::Store;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::sync::broadcast;

use crate::state::{App, View};
use crate::ui;

/// How often a watched scan's store is asked for new events.
const WATCH_POLL_MS: i64 = 250;

/// Where new events come from.
pub enum Source {
    /// Live broadcast from an in-process scan.
    Live(broadcast::Receiver<ScanEvent>),
    /// Poll the store for a scan another process is running.
    Watch { scan: ScanId },
    /// Everything is already in the store.
    Inspect,
}

pub struct Session {
    pub app: App,
    pub store: Arc<dyn Store>,
    pub scan: Option<ScanId>,
    pub control: Option<Arc<Control>>,
    pub source: Source,
    /// Store cursors: only what was appended since is read.
    events_cursor: u64,
    artifacts_cursor: u64,
    polled_ms: i64,
    artifacts_refreshed_ms: i64,
}

impl Session {
    pub fn new(app: App, store: Arc<dyn Store>, scan: Option<ScanId>, control: Option<Arc<Control>>, source: Source) -> Self {
        Self { app, store, scan, control, source, events_cursor: 0, artifacts_cursor: 0, polled_ms: 0, artifacts_refreshed_ms: 0 }
    }

    /// Preload a scan's stored stream (inspect/watch).
    pub fn load_stored(&mut self) {
        if let Some(scan) = self.scan {
            if let Ok((events, next)) = self.store.events_after(scan, self.events_cursor) {
                self.events_cursor = next;
                for ev in events {
                    self.app.apply(ev);
                }
            }
        }
    }

    /// Pull whatever arrived since the last tick.
    fn pump(&mut self) {
        match &mut self.source {
            Source::Live(rx) => loop {
                match rx.try_recv() {
                    Ok(ev) => {
                        if self.scan.is_none() {
                            self.scan = Some(ev.scan);
                        }
                        self.app.apply(ev);
                    }
                    Err(broadcast::error::TryRecvError::Lagged(n)) => self.app.message = format!("display lagged: {n} event(s) skipped (the store has them)"),
                    Err(_) => break,
                }
            },
            Source::Watch { .. } => {
                let now = now_ms();
                if now - self.polled_ms >= WATCH_POLL_MS {
                    self.polled_ms = now;
                    self.load_stored();
                }
            }
            Source::Inspect => {}
        }
        let now = now_ms();
        if now - self.artifacts_refreshed_ms > 2000 {
            if let Some(scan) = self.scan {
                if let Ok((new, next)) = self.store.artifacts_after(scan, self.artifacts_cursor) {
                    self.artifacts_cursor = next;
                    self.app.artifacts.extend(new);
                }
            }
            self.artifacts_refreshed_ms = now;
        }
    }

    fn load_detail(&mut self) {
        let refs = self.app.selected_artifacts();
        let Some(scan) = self.scan else { return };
        if refs.is_empty() {
            self.app.message = "nothing to load for this row".into();
            return;
        }
        let mut text = String::new();
        for (name, id) in refs {
            match self.store.artifact_bytes(scan, &id) {
                Ok(Some(b)) => {
                    let bytes = gunzip(&b);
                    text.push_str(&format!("===== {name} ({id}) =====\n{}\n\n", String::from_utf8_lossy(&bytes)));
                }
                Ok(None) => text.push_str(&format!("===== {name} ({id}) ===== (not found in the store)\n\n")),
                Err(e) => text.push_str(&format!("===== {name} ({id}) ===== error: {e}\n\n")),
            }
        }
        self.app.detail = Some(text);
        self.app.detail_scroll = 0;
    }

    /// The target a guidance note typed now would go to: the selected
    /// agent, else the selected row's cluster, else its layer, else the scan.
    pub fn note_target(&self) -> Target {
        if let Some(i) = self.app.selected_id() {
            match self.app.view {
                View::Agents => {
                    let a = &self.app.agents[i];
                    if a.status == "running" {
                        return Target::Agent(a.id);
                    }
                    if let Some(c) = a.cluster {
                        return Target::Cluster(c);
                    }
                    return Target::Layer(a.layer.clone());
                }
                View::Pipeline => return Target::Layer(self.app.layers[i].name.clone()),
                View::Commands | View::Models | View::Findings | View::Events => {
                    let e = &self.app.events[i];
                    if let Some(c) = e.cluster {
                        return Target::Cluster(c);
                    }
                    if !e.layer.is_empty() {
                        return Target::Layer(e.layer.clone());
                    }
                }
                View::Artifacts | View::Config => {}
            }
        }
        Target::Scan
    }

    fn post_note(&mut self) {
        let text = std::mem::take(&mut self.app.note_text);
        self.app.note_mode = false;
        if text.trim().is_empty() {
            return;
        }
        match &self.control {
            Some(c) => {
                let target = self.note_target();
                c.post(target.clone(), text.trim());
                self.app.message = format!("guidance posted to {}", target.label());
            }
            None => self.app.message = "not attached to a running scan (inspect/watch)".into(),
        }
    }

    /// Handle one key. Returns true to quit.
    pub fn key(&mut self, code: KeyCode, mods: KeyModifiers) -> bool {
        // Config editing has its own small mode.
        if self.app.view == View::Config {
            if let Some(c) = &mut self.app.config {
                if c.editing {
                    match code {
                        KeyCode::Esc => c.cancel_edit(),
                        KeyCode::Enter => {
                            if let Err(e) = c.commit_edit() {
                                c.message = format!("rejected: {e}");
                                c.editing = false;
                            }
                        }
                        KeyCode::Backspace => {
                            c.buffer.pop();
                        }
                        KeyCode::Char(ch) => c.buffer.push(ch),
                        _ => {}
                    }
                    return false;
                }
                match code {
                    KeyCode::Char('e') => {
                        c.selected = self.app.selected[View::Config.index()];
                        c.start_edit();
                        return false;
                    }
                    KeyCode::Char('w') => {
                        if let Err(e) = c.save() {
                            c.message = format!("write failed: {e}");
                        }
                        return false;
                    }
                    _ => {}
                }
            }
        }
        if self.app.note_mode {
            match code {
                KeyCode::Esc => {
                    self.app.note_text.clear();
                    self.app.note_mode = false;
                }
                KeyCode::Enter => self.post_note(),
                KeyCode::Backspace => {
                    self.app.note_text.pop();
                }
                KeyCode::Char(c) => self.app.note_text.push(c),
                _ => {}
            }
            return false;
        }
        if self.app.filter_mode {
            match code {
                KeyCode::Esc => {
                    self.app.filter.clear();
                    self.app.filter_mode = false;
                }
                KeyCode::Enter => self.app.filter_mode = false,
                KeyCode::Backspace => {
                    self.app.filter.pop();
                }
                KeyCode::Char(c) => self.app.filter.push(c),
                _ => {}
            }
            return false;
        }
        match code {
            KeyCode::Char('q') => {
                if self.app.is_finished() || self.control.is_none() {
                    return true;
                }
                if self.app.cancel_requested {
                    return true;
                }
                self.cancel();
                self.app.message = "cancelling: layers persist what they have; press q again to quit now".into();
            }
            KeyCode::Char('Q') => return true,
            KeyCode::Char('c') if mods.contains(KeyModifiers::CONTROL) => return true,
            KeyCode::Char('c') => self.cancel(),
            KeyCode::Char('s') => match (self.app.selected_cluster(), &self.control) {
                (Some(cl), Some(ctrl)) => {
                    ctrl.skip(cl);
                    self.app.message = format!("skip requested for cluster {}", &cl.to_string()[..8]);
                }
                (None, _) => self.app.message = "select a row that belongs to a cluster".into(),
                (_, None) => self.app.message = "not attached to a running scan".into(),
            },
            KeyCode::Tab => self.app.set_view(View::ALL[(self.app.view.index() + 1) % View::ALL.len()]),
            KeyCode::BackTab => self.app.set_view(View::ALL[(self.app.view.index() + View::ALL.len() - 1) % View::ALL.len()]),
            KeyCode::Char(d @ '1'..='8') => self.app.set_view(View::ALL[(d as u8 - b'1') as usize]),
            KeyCode::Char('j') | KeyCode::Down => self.app.move_selection(1),
            KeyCode::Char('k') | KeyCode::Up => self.app.move_selection(-1),
            KeyCode::Char('g') | KeyCode::Home => self.app.move_selection(-(i64::MAX / 2)),
            KeyCode::Char('G') | KeyCode::End => self.app.move_selection(i64::MAX / 2),
            KeyCode::PageDown => self.app.move_selection(20),
            KeyCode::PageUp => self.app.move_selection(-20),
            KeyCode::Char('J') => self.app.detail_scroll = self.app.detail_scroll.saturating_add(5),
            KeyCode::Char('K') => self.app.detail_scroll = self.app.detail_scroll.saturating_sub(5),
            KeyCode::Enter => self.load_detail(),
            KeyCode::Esc => {
                self.app.detail = None;
                self.app.detail_scroll = 0;
                self.app.message.clear();
            }
            KeyCode::Char('/') => self.app.filter_mode = true,
            // Replay / scrubbing.
            KeyCode::Char('r') => {
                if self.app.replay.is_some() {
                    self.app.replay_off();
                    self.app.message = "live".into();
                } else {
                    let n = self.app.all.len().saturating_sub(1);
                    self.app.replay_to(n);
                    self.app.message = "replay: [ ] step, { } ×100, < > layer boundaries, r back to live".into();
                }
            }
            KeyCode::Char('[') => self.scrub(-1),
            KeyCode::Char(']') => self.scrub(1),
            KeyCode::Char('{') => self.scrub(-100),
            KeyCode::Char('}') => self.scrub(100),
            KeyCode::Char('<') => {
                let n = self.app.boundary(false);
                self.app.replay_to(n);
            }
            KeyCode::Char('>') => {
                let n = self.app.boundary(true);
                self.app.replay_to(n);
            }
            KeyCode::Char('i') => {
                if self.control.is_some() {
                    self.app.note_mode = true;
                    self.app.message = format!("guidance → {}", self.note_target().label());
                } else {
                    self.app.message = "not attached to a running scan (inspect/watch)".into();
                }
            }
            KeyCode::Char('p') => match &self.control {
                Some(c) => {
                    if c.paused() {
                        c.resume();
                        self.app.message = "resumed".into();
                    } else {
                        c.pause();
                        self.app.message = "paused: agents hold before their next model call; post guidance with i, resume with p".into();
                    }
                }
                None => self.app.message = "not attached to a running scan (inspect/watch)".into(),
            },
            _ => {}
        }
        false
    }

    fn scrub(&mut self, delta: i64) {
        let cur = self.app.replay.unwrap_or(self.app.all.len()) as i64;
        let n = (cur + delta).clamp(0, self.app.all.len() as i64) as usize;
        self.app.replay_to(n);
    }

    fn cancel(&mut self) {
        match &self.control {
            Some(c) => {
                c.cancel();
                self.app.cancel_requested = true;
                self.app.message = "cancel requested: layers stop starting new work and persist".into();
            }
            None => self.app.message = "not attached to a running scan (inspect/watch)".into(),
        }
    }

    /// Run the terminal loop until the operator quits. `finished` says
    /// whether the in-process scan has ended (live mode).
    pub fn run(&mut self, finished: &dyn Fn() -> bool) -> io::Result<()> {
        enable_raw_mode()?;
        io::stdout().execute(EnterAlternateScreen)?;
        let original_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = disable_raw_mode();
            let _ = io::stdout().execute(LeaveAlternateScreen);
            original_hook(info);
        }));
        let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
        let result = (|| -> io::Result<()> {
            loop {
                self.pump();
                if finished() && !self.app.is_finished() {
                    self.app.status = if self.app.cancel_requested { "cancelled".into() } else { "finished".into() };
                    self.app.finished_ms = Some(now_ms());
                }
                let now = now_ms();
                terminal.draw(|f| ui::draw(f, &self.app, now))?;
                if event::poll(Duration::from_millis(60))? {
                    if let TermEvent::Key(k) = event::read()? {
                        if k.kind == KeyEventKind::Press && self.key(k.code, k.modifiers) {
                            return Ok(());
                        }
                    }
                }
            }
        })();
        let _ = disable_raw_mode();
        let _ = io::stdout().execute(LeaveAlternateScreen);
        let _ = std::panic::take_hook();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_store::MemoryStore;

    #[test]
    fn keys_switch_views_filter_and_cancel() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let control = Arc::new(Control::default());
        let mut s = Session::new(App::new(0), store, None, Some(control.clone()), Source::Inspect);
        assert!(!s.key(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(s.app.view, View::Agents);
        assert!(!s.key(KeyCode::Char('5'), KeyModifiers::NONE));
        assert_eq!(s.app.view, View::Findings);
        s.key(KeyCode::Char('/'), KeyModifiers::NONE);
        s.key(KeyCode::Char('x'), KeyModifiers::NONE);
        s.key(KeyCode::Enter, KeyModifiers::NONE);
        assert_eq!(s.app.filter, "x");
        assert!(!s.app.filter_mode);
        assert!(!s.key(KeyCode::Char('q'), KeyModifiers::NONE), "first q cancels a running scan");
        assert!(control.cancelled() && s.app.cancel_requested);
        assert!(s.key(KeyCode::Char('q'), KeyModifiers::NONE), "second q quits");
        assert!(s.key(KeyCode::Char('Q'), KeyModifiers::NONE));
    }

    #[test]
    fn replay_keys_scrub_the_stream() {
        use ngnomes_core::events::{Event, ScanEvent};
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let mut s = Session::new(App::new(0), store, None, None, Source::Inspect);
        let mk = |seq: u64, event: Event| ScanEvent { seq, ts_ms: seq as i64, scan: uuid::Uuid::nil(), layer: "build".into(), agent: None, cluster: None, event };
        s.app.apply(mk(0, Event::ScanStarted { layers: vec!["build".into()], target: "/t".into(), resumed: false }));
        s.app.apply(mk(1, Event::LayerStarted { budget_secs: 1 }));
        s.app.apply(mk(2, Event::Note { text: "a".into() }));
        s.app.apply(mk(3, Event::Note { text: "b".into() }));
        s.app.apply(mk(4, Event::LayerFinished { outcome: "Succeeded".into(), summary: "ok".into(), tokens: Default::default() }));
        assert!(s.app.replay.is_none());
        s.key(KeyCode::Char('r'), KeyModifiers::NONE);
        assert_eq!(s.app.replay, Some(4));
        assert_eq!(s.app.layers[0].status, "running");
        s.key(KeyCode::Char('['), KeyModifiers::NONE);
        assert_eq!(s.app.replay, Some(3));
        s.key(KeyCode::Char('<'), KeyModifiers::NONE);
        assert_eq!(s.app.replay, Some(2), "back to just after the layer start");
        s.key(KeyCode::Char('>'), KeyModifiers::NONE);
        assert!(s.app.replay.is_none(), "forward past the last boundary = live again");
        assert_eq!(s.app.layers[0].status, "Succeeded");
        s.key(KeyCode::Char('r'), KeyModifiers::NONE);
        s.key(KeyCode::Char('r'), KeyModifiers::NONE);
        assert!(s.app.replay.is_none());
    }

    #[test]
    fn guidance_and_pause_go_through_the_control() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let control = Arc::new(Control::default());
        let mut s = Session::new(App::new(0), store, None, Some(control.clone()), Source::Inspect);
        s.key(KeyCode::Char('p'), KeyModifiers::NONE);
        assert!(control.paused());
        s.key(KeyCode::Char('p'), KeyModifiers::NONE);
        assert!(!control.paused());
        s.key(KeyCode::Char('i'), KeyModifiers::NONE);
        assert!(s.app.note_mode);
        for c in "check parse_object".chars() {
            s.key(KeyCode::Char(c), KeyModifiers::NONE);
        }
        s.key(KeyCode::Enter, KeyModifiers::NONE);
        let notes = control.notes();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].text, "check parse_object");
        assert_eq!(notes[0].target, Target::Scan);
        assert!(s.app.message.contains("posted to scan"));
    }
}
