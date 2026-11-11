//! Rendering: header, tabs, a list on the left, the detail pane on the
//! right, keys at the bottom. Pure function of the state, so it is tested
//! with ratatui's `TestBackend`.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use ratatui::Frame;

use crate::state::{App, View};

pub fn draw(f: &mut Frame, app: &App, now_ms: i64) {
    let area = f.area();
    let chunks = Layout::default().direction(Direction::Vertical).constraints([Constraint::Length(3), Constraint::Length(1), Constraint::Min(5), Constraint::Length(1)]).split(area);
    header(f, chunks[0], app, now_ms);
    tabs(f, chunks[1], app);
    body(f, chunks[2], app);
    footer(f, chunks[3], app);
}

fn header(f: &mut Frame, area: Rect, app: &App, now_ms: i64) {
    let cols = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Percentage(60), Constraint::Percentage(40)]).split(area);
    let elapsed = app.elapsed_secs(now_ms);
    let title = format!(" nGnomes · {} · scan {} · {}{} · {}m{:02}s · {} ", if app.target.is_empty() { "(no scan)".to_string() } else { app.target.clone() }, app.scan.map(|s| s.to_string()[..8].to_string()).unwrap_or_else(|| "-".into()), app.status, if app.paused { " ⏸ PAUSED" } else { "" }, elapsed / 60, elapsed % 60, app.activity());
    let title = match app.replay { Some(n) => format!("{title}· REPLAY {n}/{} ", app.all.len()), None => title };
    let left = Paragraph::new(vec![Line::from(title), Line::from(if app.message.is_empty() { String::new() } else { format!(" {}", app.message) })]).block(Block::default().borders(Borders::ALL));
    f.render_widget(left, cols[0]);
    let used = app.tokens.fresh();
    let cap = app.token_cap;
    let ratio = if cap == 0 { 0.0 } else { (used as f64 / cap as f64).min(1.0) };
    let label = if cap == 0 { format!("{} calls · {} tokens (no cap)", app.tokens.calls, used) } else { format!("{} calls · {} / {} tokens ({:.0}%)", app.tokens.calls, used, cap, ratio * 100.0) };
    let gauge = Gauge::default().block(Block::default().borders(Borders::ALL).title(" model budget ")).gauge_style(Style::default().fg(if ratio > 0.9 { Color::Red } else { Color::Cyan })).ratio(ratio).label(label);
    f.render_widget(gauge, cols[1]);
}

fn tabs(f: &mut Frame, area: Rect, app: &App) {
    let titles: Vec<Line> = View::ALL.iter().map(|v| Line::from(v.title())).collect();
    let t = Tabs::new(titles).select(app.view.index()).highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)).divider(" │ ");
    f.render_widget(t, area);
}

fn body(f: &mut Frame, area: Rect, app: &App) {
    let cols = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Percentage(48), Constraint::Percentage(52)]).split(area);
    // Only the rows on screen are formatted: a window of the list's
    // height that keeps the selection in view.
    let ids = app.ids();
    let n = ids.len();
    let sel = app.selected[app.view.index()].min(n.saturating_sub(1));
    let height = (cols[0].height.saturating_sub(2) as usize).max(1);
    let start = sel.saturating_sub(height / 2).min(n.saturating_sub(height));
    let items: Vec<ListItem> = ids.iter().skip(start).take(height).map(|&i| ListItem::new(Line::from(Span::raw(app.line(i))))).collect();
    let mut state = ListState::default();
    if n > 0 {
        state.select(Some(sel - start));
    }
    let title = format!(" {} ({}){} ", app.view.title(), n, if app.filter.is_empty() { String::new() } else { format!(" filter: {}", app.filter) });
    let list = List::new(items).block(Block::default().borders(Borders::ALL).title(title)).highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD)).highlight_symbol("▶ ");
    f.render_stateful_widget(list, cols[0], &mut state);
    let block = Block::default().borders(Borders::ALL).title(if app.detail.is_some() { " detail (loaded) " } else { " detail " });
    if app.events.is_empty() && app.detail.is_none() {
        let mut lines = crate::logo::lines();
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(" waiting for the first event…", Style::default().fg(Color::Gray))));
        f.render_widget(Paragraph::new(lines).block(block), cols[1]);
        return;
    }
    let text = match &app.detail {
        Some(t) => t.clone(),
        None => app.detail_text(),
    };
    let detail = Paragraph::new(text).wrap(Wrap { trim: false }).scroll((app.detail_scroll, 0)).block(block);
    f.render_widget(detail, cols[1]);
}

fn footer(f: &mut Frame, area: Rect, app: &App) {
    let keys = if app.filter_mode {
        format!(" filter: {}▏  (Enter to apply, Esc to clear)", app.filter)
    } else if app.note_mode {
        format!(" guidance for the selected target: {}▏  (Enter to post, Esc to cancel)", app.note_text)
    } else {
        " 1-8/Tab views · j/k select · Enter load · J/K scroll · / filter · r replay [ ] { } < > · i guidance · p pause · s skip · c cancel · e/w config · q quit ".to_string()
    };
    f.render_widget(Paragraph::new(keys).style(Style::default().fg(Color::Gray)), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::events::{Event, ScanEvent};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn every_view_renders_without_panicking() {
        let mut app = App::new(1000);
        app.apply(ScanEvent { seq: 0, ts_ms: 0, scan: uuid::Uuid::nil(), layer: String::new(), agent: None, cluster: None, event: Event::ScanStarted { layers: vec!["build".into()], target: "/proj".into(), resumed: false } });
        app.apply(ScanEvent { seq: 1, ts_ms: 10, scan: uuid::Uuid::nil(), layer: "build".into(), agent: None, cluster: None, event: Event::SandboxExec { container: "box".into(), command: "make".into(), exit_code: Some(0), timed_out: false, duration_ms: 3, output_tail: "built".into(), artifact: None } });
        let backend = TestBackend::new(120, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        for v in View::ALL {
            app.set_view(v);
            terminal.draw(|f| draw(f, &app, 5000)).unwrap();
        }
        app.set_view(View::Commands);
        terminal.draw(|f| draw(f, &app, 5000)).unwrap();
        let text: String = terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        assert!(text.contains("nGnomes") && text.contains("/proj") && text.contains("make") && text.contains("Commands"));
    }

    #[test]
    fn a_long_list_draws_the_window_around_the_selection() {
        let mut app = App::new(0);
        for seq in 0..5000u64 {
            app.apply(ScanEvent { seq, ts_ms: 0, scan: uuid::Uuid::nil(), layer: "l".into(), agent: None, cluster: None, event: Event::Note { text: format!("note-{seq}-end") } });
        }
        app.set_view(View::Events);
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        let screen = |t: &Terminal<TestBackend>| -> String { t.backend().buffer().content().iter().map(|c| c.symbol()).collect() };
        terminal.draw(|f| draw(f, &app, 0)).unwrap();
        let text = screen(&terminal);
        assert!(text.contains("(5000)") && text.contains("note-4999-end") && !text.contains("note-2500-end"), "newest first");
        // Scrolled to the middle and to the end, the selected row is on screen.
        app.move_selection(2499);
        terminal.draw(|f| draw(f, &app, 0)).unwrap();
        assert!(screen(&terminal).contains("▶   2500 "), "{}", screen(&terminal));
        app.move_selection(100_000);
        terminal.draw(|f| draw(f, &app, 0)).unwrap();
        assert!(screen(&terminal).contains("note-0-end"));
        // The filter still sees every row, and a new event shows up.
        app.filter = "note-42-".into();
        assert_eq!(app.ids().len(), 1);
        app.filter.clear();
        app.apply(ScanEvent { seq: 5000, ts_ms: 0, scan: uuid::Uuid::nil(), layer: "l".into(), agent: None, cluster: None, event: Event::Note { text: "latest".into() } });
        assert_eq!(app.ids().len(), 5001);
        assert!(app.line(app.ids()[0]).contains("latest"));
    }
}
