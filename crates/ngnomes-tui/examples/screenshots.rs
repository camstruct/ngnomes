//! Render the TUI views of a stored scan to SVG files (for the README):
//! `cargo run -p ngnomes-tui --example screenshots -- <data-dir> <scan-id> <out-dir>`
//! No terminal is involved: the views are drawn into ratatui's test
//! backend and the cells (text, colours, bold) are written as SVG.

use std::fmt::Write as _;
use std::sync::Arc;

use ngnomes_core::events::ScanEvent;
use ngnomes_store::{FileStore, Store};
use ngnomes_tui::{App, View};
use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};
use ratatui::Terminal;

const COLS: u16 = 150;
const ROWS: u16 = 42;

fn color(c: Color, default: &str) -> String {
    match c {
        Color::Reset => default.into(),
        Color::Black => "#1b1f23".into(),
        Color::Red => "#f85149".into(),
        Color::Green => "#3fb950".into(),
        Color::Yellow => "#d29922".into(),
        Color::Blue => "#58a6ff".into(),
        Color::Magenta => "#bc8cff".into(),
        Color::Cyan => "#39c5cf".into(),
        Color::Gray => "#8b949e".into(),
        Color::DarkGray => "#30363d".into(),
        Color::LightRed => "#ff7b72".into(),
        Color::LightGreen => "#56d364".into(),
        Color::LightYellow => "#e3b341".into(),
        Color::LightBlue => "#79c0ff".into(),
        Color::LightMagenta => "#d2a8ff".into(),
        Color::LightCyan => "#56d4dd".into(),
        Color::White => "#f0f6fc".into(),
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        _ => default.into(),
    }
}

fn svg(terminal: &Terminal<TestBackend>, title: &str) -> String {
    let buf = terminal.backend().buffer();
    let (cw, ch) = (8.4_f32, 17.0_f32);
    let (w, h) = (COLS as f32 * cw + 24.0, ROWS as f32 * ch + 24.0);
    let mut s = String::new();
    let _ = write!(s, r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w:.0}" height="{h:.0}" viewBox="0 0 {w:.0} {h:.0}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13"><title>{title}</title><rect width="100%" height="100%" rx="8" fill="#0d1117"/>"##);
    // Backgrounds first.
    for y in 0..ROWS {
        for x in 0..COLS {
            let cell = &buf[(x, y)];
            if cell.bg != Color::Reset {
                let _ = write!(s, r##"<rect x="{:.1}" y="{:.1}" width="{cw:.1}" height="{ch:.1}" fill="{}"/>"##, 12.0 + x as f32 * cw, 12.0 + y as f32 * ch, color(cell.bg, "#0d1117"));
            }
        }
    }
    // Text runs per line, grouped by style.
    for y in 0..ROWS {
        let mut x = 0u16;
        while x < COLS {
            let cell = &buf[(x, y)];
            let (fg, bold) = (cell.fg, cell.modifier.contains(Modifier::BOLD));
            let mut run = String::new();
            let start = x;
            while x < COLS {
                let c = &buf[(x, y)];
                if c.fg != fg || c.modifier.contains(Modifier::BOLD) != bold {
                    break;
                }
                run.push_str(c.symbol());
                x += 1;
            }
            if run.trim().is_empty() {
                continue;
            }
            let esc = run.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
            // Pin the run to its cell span so fallback fonts cannot shift the columns.
            let width = (x - start) as f32 * cw;
            let _ = write!(s, r##"<text x="{:.1}" y="{:.1}" textLength="{width:.1}" lengthAdjust="spacingAndGlyphs" fill="{}"{} xml:space="preserve">{esc}</text>"##, 12.0 + start as f32 * cw, 12.0 + y as f32 * ch + 13.0, color(fg, "#c9d1d9"), if bold { r##" font-weight="bold""## } else { "" });
        }
    }
    s.push_str("</svg>");
    s
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (data, scan, out) = (&args[1], args[2].parse::<uuid::Uuid>().expect("scan id"), &args[3]);
    let store: Arc<dyn Store> = Arc::new(FileStore::open(std::path::Path::new(data)).expect("data dir"));
    let events: Vec<ScanEvent> = store.events(scan).expect("events");
    let mut app = App::new(20_000_000);
    for ev in events {
        app.apply(ev);
    }
    // Shorten the operator's path in the header.
    app.target = app.target.rsplit('/').next().map(|s| format!("~/trials/{s}")).unwrap_or_default();
    app.artifacts = store.artifacts(scan).unwrap_or_default();
    if app.finished_ms.is_none() {
        app.finished_ms = app.events.last().map(|e| e.ts_ms);
    }
    std::fs::create_dir_all(out).unwrap();
    let now = app.finished_ms.unwrap_or(0);
    let selections: &[(View, usize)] = &[(View::Pipeline, 3), (View::Agents, 0), (View::Commands, 2), (View::Models, 0), (View::Findings, 0), (View::Events, 0)];
    for (view, sel) in selections {
        app.set_view(*view);
        app.selected[view.index()] = *sel;
        if *view == View::Models {
            // Show the loaded prompt/response the way Enter does.
            for (name, id) in app.selected_artifacts() {
                if let Ok(Some(b)) = store.artifact_bytes(scan, &id) {
                    let text = String::from_utf8_lossy(&ngnomes_orchestrator::layer::gunzip(&b)).into_owned();
                    let d = app.detail.get_or_insert_with(String::new);
                    let _ = write!(d, "===== {name} ({}) =====\n{}\n\n", &id[..12], text.chars().take(2200).collect::<String>());
                }
            }
        }
        let mut terminal = Terminal::new(TestBackend::new(COLS, ROWS)).unwrap();
        terminal.draw(|f| ngnomes_tui::ui::draw(f, &app, now)).unwrap();
        let name = format!("tui-{}.svg", view.title().split_whitespace().last().unwrap_or("view").to_ascii_lowercase());
        std::fs::write(format!("{out}/{name}"), svg(&terminal, view.title())).unwrap();
        println!("wrote {out}/{name}");
    }
    // The setup form, with the mark in its header.
    let root = store.scan_run(scan).ok().flatten().map(|r| r.scope.root).unwrap_or_default();
    let subsystems = store.subsystems(scan).unwrap_or_default().into_iter().map(|x| ngnomes_tui::setup::SubsystemChoice { name: x.name, paths: x.paths, risk: format!("{:?}", x.risk_level) }).collect();
    let mut setup = ngnomes_tui::setup::Setup::new(root, ngnomes_core::config::Provider::ClaudeCode, None, subsystems);
    setup.hints = "look at the JSON Pointer code".into();
    setup.subsystem = Some(0);
    let mut terminal = Terminal::new(TestBackend::new(COLS, ROWS)).unwrap();
    terminal.draw(|f| ngnomes_tui::setup_ui::draw(f, &setup)).unwrap();
    std::fs::write(format!("{out}/tui-setup.svg"), svg(&terminal, "scan setup")).unwrap();
    println!("wrote {out}/tui-setup.svg");
}
