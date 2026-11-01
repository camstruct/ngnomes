//! Debugging aid: `cargo run -p ngnomes-analysis --example parse_report -- FILE`
//! prints the functions tree-sitter found, where its ERROR nodes are, and
//! what the fallback scanner recovers.

use std::path::Path;

use ngnomes_analysis::parse::{lang_for, parse, walk};

fn main() {
    let arg = std::env::args().nth(1).expect("usage: parse_report FILE");
    let path = Path::new(&arg);
    let src = std::fs::read(path).expect("read");
    let lang = lang_for(path).expect("C/C++ file");
    let tree = parse(lang, &src).expect("parse");
    let mut errors = Vec::new();
    let mut funcs = Vec::new();
    walk(tree.root_node(), &mut |n| {
        if n.kind() == "ERROR" {
            errors.push((n.start_position().row + 1, n.end_position().row + 1));
            return true;
        }
        if n.kind() == "function_definition" {
            funcs.push((n.start_position().row + 1, n.end_position().row + 1));
        }
        true
    });
    println!("tree-sitter function_definitions: {}", funcs.len());
    for (s, e) in &funcs {
        println!("  lines {s}-{e}");
    }
    println!("ERROR nodes: {}", errors.len());
    for (s, e) in errors.iter().take(20) {
        println!("  lines {s}-{e}");
    }
    let defs = ngnomes_analysis::fallback::scan_definitions(&String::from_utf8_lossy(&src));
    println!("fallback scanner definitions: {}", defs.len());
    for d in &defs {
        println!("  {} lines {}-{} static={}", d.name, d.line_start, d.line_end, d.is_static);
    }
}
