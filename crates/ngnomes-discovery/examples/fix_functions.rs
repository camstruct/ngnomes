//! Says which functions a change to one file changed, by the same rule
//! as the fix-history pass (`history::touched_in`): a function is changed
//! when its lines hold a line the diff removed or added. The bench's case
//! generator (`scripts/casegen.py`) asks here and cannot drift from it.
//!
//! No model and no command: the generator reads the two sides of the file
//! with git and sends them. One request per line on stdin, one answer per
//! line on stdout.
//!
//! request: `{"file": "lib/x.c", "old": "<text before>", "new": "<text after>",
//!            "removed": [<line of old>, …], "added": [<line of new>, …]}`
//! answer:  `{"placed": true, "functions": [{"name": "f", "lines": 3,
//!            "before": [10, 42], "after": [10, 45]}, …]}`
//!
//! `before` and `after` are the function's first and last line on each
//! side, absent on a side that does not have it. `placed` is false when
//! the changed lines cannot be put in the texts sent (a side that was cut
//! short): the caller then has only the hunk headers to go by.
//!
//! A request `{"cwe": "CWE-416"}` is answered with the family the
//! harness files that class under, `{"family": "temporal"}`, or
//! `{"family": null}` for a class it has no family for: a bench reports
//! by class with the pipeline's own table.

use ngnomes_discovery::history::{placeable, touched_in, Changed};
use serde::Deserialize;
use std::io::{BufRead, Write};

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    cwe: Option<String>,
    #[serde(default)]
    file: std::path::PathBuf,
    #[serde(default)]
    old: String,
    #[serde(default)]
    new: String,
    #[serde(default)]
    removed: Vec<u32>,
    #[serde(default)]
    added: Vec<u32>,
}

fn main() {
    let (stdin, stdout) = (std::io::stdin(), std::io::stdout());
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Request>(&line) {
            Ok(Request { cwe: Some(cwe), .. }) => serde_json::json!({"family": ngnomes_core::domain::CweFamily::for_cwe(&cwe).map(|f| f.as_str())}),
            Ok(r) => {
                let change = Changed { file: r.file, removed: r.removed, added: r.added, headers: Vec::new() };
                if placeable(&change, &r.old, &r.new) {
                    let functions: Vec<serde_json::Value> = touched_in(&change, &r.old, &r.new, true)
                        .into_iter()
                        .map(|t| serde_json::json!({"name": t.name, "lines": t.lines, "before": t.was_at, "after": t.is_at}))
                        .collect();
                    serde_json::json!({"placed": true, "functions": functions})
                } else {
                    serde_json::json!({"placed": false, "functions": []})
                }
            }
            Err(e) => serde_json::json!({"placed": false, "functions": [], "error": e.to_string()}),
        };
        // One answer per request, flushed: the caller waits for each.
        if writeln!(out, "{answer}").and_then(|_| out.flush()).is_err() {
            break;
        }
    }
}
