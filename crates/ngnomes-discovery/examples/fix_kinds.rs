//! Prints how the fix-history pass lists fixing commits, as JSON, so the
//! self-bench generator (`scripts/selfbench.sh`) picks commits by the
//! same rules and cannot drift from them.

use ngnomes_discovery::history::{KINDS, LISTED, MAX_CHANGED_LINES, WINDOW};

fn main() {
    let kinds: Vec<serde_json::Value> = KINDS.iter().map(|(kind, grep)| serde_json::json!({"kind": kind, "grep": grep})).collect();
    println!("{}", serde_json::json!({"kinds": kinds, "listed": LISTED, "window": WINDOW, "max_changed_lines": MAX_CHANGED_LINES}));
}
