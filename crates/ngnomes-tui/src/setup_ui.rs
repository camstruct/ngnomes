//! The setup screen loop: fields on the left, the browser / picker /
//! editor on the right. Returns a `SetupResult` or `None` (quit).

use std::io;
use std::path::Path;
use std::time::Duration;

use crossterm::event::{self, Event as TermEvent, KeyCode, KeyEventKind};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::setup::{Field, Setup, SetupResult};

pub fn draw(f: &mut Frame, s: &Setup) {
    let area = f.area();
    let rows = Layout::default().direction(Direction::Vertical).constraints([Constraint::Length(10), Constraint::Min(5), Constraint::Length(1)]).split(area);
    let mut head = crate::logo::lines();
    head.push(Line::from(format!(" scan setup · {}", s.root.display())));
    f.render_widget(Paragraph::new(head).block(Block::default().borders(Borders::ALL)), rows[0]);
    let cols = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Percentage(55), Constraint::Percentage(45)]).split(rows[1]);
    let items: Vec<ListItem> = s.values().iter().map(|(f, v)| ListItem::new(vec![Line::from(f.label()).style(Style::default().add_modifier(Modifier::BOLD)), Line::from(format!("    {v}"))])).collect();
    let mut st = ListState::default();
    st.select(Some(s.field));
    f.render_stateful_widget(List::new(items).block(Block::default().borders(Borders::ALL).title(" fields ")).highlight_style(Style::default().bg(Color::DarkGray)).highlight_symbol("▶ "), cols[0], &mut st);
    let right = if s.browsing {
        let items: Vec<ListItem> = s.browse_entries.iter().map(|p| ListItem::new(format!("{} {}", if s.targeted.contains(p) { "[x]" } else { "[ ]" }, p.display()))).collect();
        let mut bs = ListState::default();
        if !s.browse_entries.is_empty() {
            bs.select(Some(s.browse_cursor.min(s.browse_entries.len() - 1)));
        }
        f.render_stateful_widget(List::new(items).block(Block::default().borders(Borders::ALL).title(format!(" /{}  (Space mark · Enter descend · Backspace up · Esc done) ", s.browse_dir.display()))).highlight_style(Style::default().bg(Color::DarkGray)), cols[1], &mut bs);
        return footer(f, rows[2], s);
    } else if s.picking {
        let items: Vec<ListItem> = s.subsystems.iter().map(|x| ListItem::new(format!("{} — {} path(s), risk {}: {}", x.name, x.paths.len(), x.risk, x.paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(", ")))).collect();
        let mut ps = ListState::default();
        if !s.subsystems.is_empty() {
            ps.select(Some(s.pick_cursor.min(s.subsystems.len() - 1)));
        }
        f.render_stateful_widget(List::new(items).block(Block::default().borders(Borders::ALL).title(" subsystems (Enter pick · Esc none) ")).highlight_style(Style::default().bg(Color::DarkGray)), cols[1], &mut ps);
        return footer(f, rows[2], s);
    } else if let Some(field) = s.editing {
        format!("editing {}\n\n{}▏\n\n(Enter to apply; Esc to cancel{})", field.label(), s.buffer, if field == Field::Hints { "; use ' / ' to separate several hints" } else { "" })
    } else {
        "Fill in the fields, then select Start and press Enter.\n\nTargeted subtrees and a subsystem both narrow the scan to those paths; hints go to every agent as operator context; the authorization basis is recorded in the audit record.\n\nNothing runs until you press Start.".to_string()
    };
    f.render_widget(Paragraph::new(right).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(" details ")), cols[1]);
    footer(f, rows[2], s);
}

fn footer(f: &mut Frame, area: ratatui::layout::Rect, s: &Setup) {
    let keys = if s.message.is_empty() { " j/k fields · Enter edit/pick/browse · Esc back · q quit " } else { s.message.as_str() };
    f.render_widget(Paragraph::new(keys).style(Style::default().fg(Color::Gray)), area);
}

/// What a key did.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Continue,
    Start(SetupResult),
    Quit,
}

/// Handle one key.
pub fn key(s: &mut Setup, code: KeyCode) -> Action {
    if s.browsing {
        match code {
            KeyCode::Esc => s.browsing = false,
            KeyCode::Char('j') | KeyCode::Down => s.browse_cursor = (s.browse_cursor + 1).min(s.browse_entries.len().saturating_sub(1)),
            KeyCode::Char('k') | KeyCode::Up => s.browse_cursor = s.browse_cursor.saturating_sub(1),
            KeyCode::Char(' ') => s.browse_toggle_mark(),
            KeyCode::Enter => s.browse_descend(),
            KeyCode::Backspace => s.browse_up(),
            _ => {}
        }
        return Action::Continue;
    }
    if s.picking {
        match code {
            KeyCode::Esc => {
                s.subsystem = None;
                s.picking = false;
            }
            KeyCode::Char('j') | KeyCode::Down => s.pick_cursor = (s.pick_cursor + 1).min(s.subsystems.len().saturating_sub(1)),
            KeyCode::Char('k') | KeyCode::Up => s.pick_cursor = s.pick_cursor.saturating_sub(1),
            KeyCode::Enter => {
                s.subsystem = (!s.subsystems.is_empty()).then_some(s.pick_cursor);
                s.picking = false;
            }
            _ => {}
        }
        return Action::Continue;
    }
    if let Some(field) = s.editing {
        match code {
            KeyCode::Esc => {
                s.editing = None;
                s.buffer.clear();
            }
            KeyCode::Enter => {
                let v = std::mem::take(&mut s.buffer);
                match field {
                    Field::Hints => s.hints = v.split(" / ").map(|h| h.trim()).filter(|h| !h.is_empty()).collect::<Vec<_>>().join("\n"),
                    Field::Basis => s.basis = v,
                    Field::Model => s.model = v,
                    _ => {}
                }
                s.editing = None;
            }
            KeyCode::Backspace => {
                s.buffer.pop();
            }
            KeyCode::Char(c) => s.buffer.push(c),
            _ => {}
        }
        return Action::Continue;
    }
    match code {
        KeyCode::Char('q') => return Action::Quit,
        KeyCode::Char('j') | KeyCode::Down | KeyCode::Tab => s.field = (s.field + 1) % Field::ALL.len(),
        KeyCode::Char('k') | KeyCode::Up | KeyCode::BackTab => s.field = (s.field + Field::ALL.len() - 1) % Field::ALL.len(),
        KeyCode::Enter => match s.field() {
            Field::Targets => s.browse(Path::new("")),
            Field::Subsystem => {
                if s.subsystems.is_empty() {
                    s.message = "no subsystems known for this tree yet: run a scan first (Layer 2 finds them)".into();
                } else {
                    s.picking = true;
                }
            }
            Field::Hints => {
                s.editing = Some(Field::Hints);
                s.buffer = s.hints.replace('\n', " / ");
            }
            Field::Basis => {
                s.editing = Some(Field::Basis);
                s.buffer = s.basis.clone();
            }
            Field::Provider => s.cycle_provider(),
            Field::Model => {
                s.editing = Some(Field::Model);
                s.buffer = s.model.clone();
            }
            Field::Start => match s.result() {
                Some(r) => return Action::Start(r),
                None => s.message = "the authorization basis is required".into(),
            },
        },
        _ => {}
    }
    Action::Continue
}

/// Run the setup screen. `None` = the operator quit.
pub fn run(s: &mut Setup) -> io::Result<Option<SetupResult>> {
    enable_raw_mode()?;
    io::stdout().execute(EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let result = (|| -> io::Result<Option<SetupResult>> {
        loop {
            terminal.draw(|f| draw(f, s))?;
            if event::poll(Duration::from_millis(100))? {
                if let TermEvent::Key(k) = event::read()? {
                    if k.kind == KeyEventKind::Press {
                        match key(s, k.code) {
                            Action::Start(r) => return Ok(Some(r)),
                            Action::Continue => {}
                            Action::Quit => return Ok(None),
                        }
                    }
                }
            }
        }
    })();
    let _ = disable_raw_mode();
    let _ = io::stdout().execute(LeaveAlternateScreen);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::config::Provider;
    use ratatui::backend::TestBackend;

    #[test]
    fn keys_drive_the_form_and_start_requires_a_basis() {
        let root = std::env::temp_dir().join(format!("ngnomes-setupui-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("src")).unwrap();
        let mut s = Setup::new(root.clone(), Provider::ClaudeCode, None, None, vec![]);
        // Start without a basis is refused.
        s.field = Field::ALL.len() - 1;
        assert_eq!(key(&mut s, KeyCode::Enter), Action::Continue);
        assert!(s.message.contains("required"));
        // Basis via the editor.
        s.field = 3;
        key(&mut s, KeyCode::Enter);
        for c in "my project".chars() {
            key(&mut s, KeyCode::Char(c));
        }
        key(&mut s, KeyCode::Enter);
        assert_eq!(s.basis, "my project");
        // Browse and mark src.
        s.field = 0;
        key(&mut s, KeyCode::Enter);
        assert!(s.browsing);
        key(&mut s, KeyCode::Char(' '));
        key(&mut s, KeyCode::Esc);
        assert_eq!(s.targeted, vec![std::path::PathBuf::from("src")]);
        s.field = Field::ALL.len() - 1;
        let Action::Start(r) = key(&mut s, KeyCode::Enter) else { panic!("expected start") };
        assert_eq!(r.basis, "my project");
        assert_eq!(key(&mut s, KeyCode::Char('q')), Action::Quit);
        let mut terminal = Terminal::new(TestBackend::new(120, 30)).unwrap();
        terminal.draw(|f| draw(f, &s)).unwrap();
        let text: String = terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        assert!(text.contains("scan setup") && text.contains("Authorization basis") && text.contains("reproduce"));
        std::fs::remove_dir_all(&root).ok();
    }
}
