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
    let title = format!(" nGnomes · {} · scan {} · {}{} · {}m{:02}s · {} agent(s) running ", if app.target.is_empty() { "(no scan)".to_string() } else { app.target.clone() }, app.scan.map(|s| s.to_string()[..8].to_string()).unwrap_or_else(|| "-".into()), app.status, if app.paused { " ⏸ PAUSED" } else { "" }, elapsed / 60, elapsed % 60, app.running_agents());
    let title = match app.replay { Some(n) => format!("{title}· REPLAY {n}/{} ", app.all.len()), None => title };
    let left = Paragraph::new(vec![Line::from(title), Line::from(if app.message.is_empty() { String::new() } else { format!(" {}", app.message) })]).block(Block::default().borders(Borders::ALL));
    f.render_widget(left, cols[0]);
    let used = app.tokens.total();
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
    let rows = app.rows();
    let items: Vec<ListItem> = rows.iter().map(|(_, s)| ListItem::new(Line::from(Span::raw(s.clone())))).collect();
    let n = rows.len();
    let mut state = ListState::default();
    if n > 0 {
        state.select(Some(app.selected[app.view.index()].min(n - 1)));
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
}
