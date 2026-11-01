//! The nGnomes mark as text, for the setup screen, the empty state and
//! the CLI banner. The same 16×16 bitmap as `docs/images/logo.svg`,
//! drawn with half-block cells (one terminal row = two pixel rows).

use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

/// The bitmap. `R` hat, `B` brim, `F` face, `E` eye, `N` nose, `W` beard.
pub const GRID: [&str; 16] = [
    "........RR......",
    "......RRRR......",
    "......RRRR......",
    ".....RRRRRR.....",
    ".....RRRRRR.....",
    "....RRRRRRRR....",
    "....RRRRRRRR....",
    "..BBBBBBBBBBBB..",
    "....FEFFFFEF....",
    "...WWFFNNFFWW...",
    "..WWWWWWWWWWWW..",
    "..WWWWWWWWWWWW..",
    "...WWWWWWWWWW...",
    "....WWWWWWWW....",
    ".....WWWWWW.....",
    ".......WW.......",
];

const WORDMARK: [&str; 8] = [
    "",
    "  _ __   __ _ _ __   ___  _ __ ___   ___  ___",
    " | '_ \\ / _` | '_ \\ / _ \\| '_ ` _ \\ / _ \\/ __|",
    " | | | | (_| | | | | (_) | | | | | |  __/\\__ \\",
    " |_| |_|\\__, |_| |_|\\___/|_| |_| |_|\\___||___/",
    "        |___/      find · reproduce · fix",
    "",
    "",
];

/// Monochrome silhouette with the wordmark, for `--help` and plain output.
pub const ASCII: &str = "      ▄▄██
     ▄████▄          _ __   __ _ _ __   ___  _ __ ___   ___  ___
    ▄██████▄        | '_ \\ / _` | '_ \\ / _ \\| '_ ` _ \\ / _ \\/ __|
  ▄▄████████▄▄      | | | | (_| | | | | (_) | | | | | |  __/\\__ \\
   ▄█▄████▄█▄       |_| |_|\\__, |_| |_|\\___/|_| |_| |_|\\___||___/
  ████████████             |___/      find · reproduce · fix
   ▀████████▀
     ▀▀██▀▀";

fn pixel(c: u8) -> Option<Color> {
    match c {
        b'R' => Some(Color::Rgb(229, 72, 77)),
        b'B' => Some(Color::Rgb(184, 52, 58)),
        b'F' => Some(Color::Rgb(240, 183, 145)),
        b'N' => Some(Color::Rgb(217, 138, 102)),
        b'W' => Some(Color::Rgb(243, 244, 246)),
        b'E' => Some(Color::Black),
        _ => None,
    }
}

/// The silhouette rows (what `ASCII` holds on the left), computed from `GRID`.
pub fn silhouette() -> Vec<String> {
    (0..GRID.len() / 2)
        .map(|r| {
            let (top, bot) = (GRID[2 * r].as_bytes(), GRID[2 * r + 1].as_bytes());
            let s: String = (0..16)
                .map(|x| match (top[x] != b'.' && top[x] != b'E', bot[x] != b'.' && bot[x] != b'E') {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                })
                .collect();
            s.trim_end().to_string()
        })
        .collect()
}

/// Coloured lines for ratatui: the bitmap in half-block cells, the name in cyan.
pub fn lines() -> Vec<Line<'static>> {
    let name = Style::default().fg(Color::Cyan);
    let dim = Style::default().fg(Color::Gray);
    (0..GRID.len() / 2)
        .map(|r| {
            let (top, bot) = (GRID[2 * r].as_bytes(), GRID[2 * r + 1].as_bytes());
            let mut spans = Vec::with_capacity(18);
            for x in 0..16 {
                let (t, b) = (pixel(top[x]), pixel(bot[x]));
                let (ch, style) = match (t, b) {
                    (Some(t), Some(b)) => ("▀", Style::default().fg(t).bg(b)),
                    (Some(t), None) => ("▀", Style::default().fg(t)),
                    (None, Some(b)) => ("▄", Style::default().fg(b)),
                    (None, None) => (" ", Style::default()),
                };
                spans.push(Span::styled(ch, style));
            }
            let word = WORDMARK[r];
            if !word.is_empty() {
                spans.push(Span::raw("   "));
                spans.push(Span::styled(word, if r == 5 { dim } else { name }));
            }
            Line::from(spans)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn ascii_and_lines_agree_with_the_bitmap() {
        assert_eq!(super::ASCII.lines().count(), 8);
        assert_eq!(super::lines().len(), 8);
        assert!(super::ASCII.contains("find · reproduce · fix"));
        for (ascii, sil) in super::ASCII.lines().zip(super::silhouette()) {
            assert!(ascii.starts_with(&sil), "{ascii:?} should start with {sil:?}");
        }
        for row in super::GRID {
            assert_eq!(row.len(), 16);
        }
    }
}
