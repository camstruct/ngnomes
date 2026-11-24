//! Measurement aid: `cargo run --release -p ngnomes-discovery --example arms_display -- DIR [--files A,B,...] [--show NAME] [--before N]`
//! runs the facts pass over a tree (the inventory resolved as a full scan,
//! `extract_raw` then `finalize`) and renders each function's arm
//! differences as the prompts show them (`generate::arms_block`). Per tree
//! it prints the functions with any, their lines, how many the display
//! leaves out and the size of its blocks; with `--before N`, what a
//! display of the first N lines in the facts' order left out, unsaid. With
//! `--files` the counts are over those files only. `--show NAME` prints
//! the block of every function of that name. No model.

use std::collections::BTreeSet;
use std::path::PathBuf;

use ngnomes_context::sources::SourceCache;
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_discovery::generate::{arms_block, MAX_ARM_LINES};

fn main() {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(args.next().expect("usage: arms_display DIR [--files A,B,...] [--show NAME] [--before N]"));
    let (mut only, mut show, mut before): (Option<BTreeSet<PathBuf>>, Option<String>, Option<usize>) = (None, None, None);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--files" => only = Some(args.next().expect("--files A,B").split(',').filter(|s| !s.is_empty()).map(PathBuf::from).collect()),
            "--show" => show = Some(args.next().expect("--show NAME")),
            "--before" => before = Some(args.next().expect("--before N").parse().expect("a number of lines")),
            other => panic!("unknown argument {other}"),
        }
    }
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "arms_display".into() };
    let inventory = ngnomes_orchestrator::inventory::resolve(&scope).expect("inventory");
    let mut facts = ngnomes_analysis::extract_raw(&root, &inventory).expect("facts");
    ngnomes_analysis::finalize(&mut facts, &inventory, &ngnomes_analysis::FactsOptions::default());
    let sources = SourceCache::new(root.clone());
    let tree = root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();

    let (mut functions, mut lines, mut shown, mut chars, mut hidden_before, mut over_before) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut sizes: Vec<(usize, usize, String)> = Vec::new();
    for f in facts.functions.iter().filter(|f| only.as_ref().is_none_or(|o| o.contains(&f.file))) {
        let n = f.arm_differences.iter().filter(|d| !d.with.is_empty() && !d.without.is_empty()).count();
        if n == 0 {
            continue;
        }
        let block = arms_block(&sources, f);
        let rows = block.lines().skip(1).filter(|l| l.starts_with("  `")).count();
        functions += 1;
        lines += n;
        shown += rows;
        chars += block.chars().count();
        if let Some(cap) = before {
            hidden_before += n.saturating_sub(cap);
            over_before += usize::from(n > cap);
        }
        sizes.push((block.chars().count(), n, format!("{} {}:{}", f.name, f.file.display(), f.line_start)));
        if show.as_deref() == Some(f.name.as_str()) {
            println!("--- {} {}:{} ({n} line(s), {} characters)\n{block}", f.name, f.file.display(), f.line_start, block.chars().count());
        }
    }
    sizes.sort_by(|a, b| b.cmp(a));
    let largest: Vec<String> = sizes.iter().take(3).map(|(c, n, w)| format!("{w} ({n} lines, {c} characters)")).collect();
    println!(
        "{tree}: {functions} function(s) with arm differences, {lines} line(s); the display (at most {MAX_ARM_LINES} a function) shows {shown} and leaves out {} in {} function(s); {chars} characters of blocks in all; largest: {}",
        lines - shown,
        sizes.iter().filter(|(_, n, _)| *n > MAX_ARM_LINES).count(),
        largest.join(", ")
    );
    if let Some(cap) = before {
        println!("  a display of the first {cap} in the facts' order left out {hidden_before} ({:.0}%) in {over_before} function(s), and did not say so", if lines == 0 { 0.0 } else { 100.0 * hidden_before as f64 / lines as f64 });
    }
}
