//! The nGnomes mark as text, for the setup screen, the empty state and
//! the CLI banner. Same shape as `docs/images/logo.svg`: a gnome with a
//! lens over a bug.

use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

/// Monochrome, for `--help` and plain output.
pub const ASCII: &str = r#"       /\
      /  \          _ __   __ _ _ __   ___  _ __ ___   ___  ___
     /    \        | '_ \ / _` | '_ \ / _ \| '_ ` _ \ / _ \/ __|
    /______\       | | | | (_| | | | | (_) | | | | | |  __/\__ \
   [________]      |_| |_|\__, |_| |_|\___/|_| |_| |_|\___||___/
    ( o  o )              |___/      find · reproduce · fix
     \_~~_/ Q"#;

/// Coloured lines for ratatui: red hat and brim, pale face and beard, cyan name and lens.
pub fn lines() -> Vec<Line<'static>> {
    let hat = Style::default().fg(Color::Red);
    let brim = Style::default().fg(Color::LightRed);
    let face = Style::default().fg(Color::White);
    let name = Style::default().fg(Color::Cyan);
    let dim = Style::default().fg(Color::Gray);
    let lens = Style::default().fg(Color::Cyan);
    let rows: [(&str, Style, &str, Style); 7] = [
        ("       /\\         ", hat, "", name),
        ("      /  \\        ", hat, "  _ __   __ _ _ __   ___  _ __ ___   ___  ___", name),
        ("     /    \\       ", hat, " | '_ \\ / _` | '_ \\ / _ \\| '_ ` _ \\ / _ \\/ __|", name),
        ("    /______\\      ", hat, " | | | | (_| | | | | (_) | | | | | |  __/\\__ \\", name),
        ("   [________]     ", brim, " |_| |_|\\__, |_| |_|\\___/|_| |_| |_|\\___||___/", name),
        ("    ( o  o )      ", face, "        |___/      find · reproduce · fix", dim),
        ("     \\_~~_/ ", face, "", dim),
    ];
    rows.iter()
        .enumerate()
        .map(|(i, (left, ls, right, rs))| {
            let mut spans = vec![Span::styled(left.to_string(), *ls)];
            if i == 6 {
                spans.push(Span::styled("Q", lens));
            }
            if !right.is_empty() {
                spans.push(Span::styled(right.to_string(), *rs));
            }
            Line::from(spans)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn ascii_and_lines_agree_on_height() {
        assert_eq!(super::ASCII.lines().count(), 7);
        assert_eq!(super::lines().len(), 7);
        assert!(super::ASCII.contains("find · reproduce · fix"));
    }
}
