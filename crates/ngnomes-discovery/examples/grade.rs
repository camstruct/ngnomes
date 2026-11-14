//! Grades one bench scan against the fix its case was made from.
//!
//! A case generated from a project's history says which function a fix
//! changed, not what the defect was. "Some point survived in that
//! function" is true of almost any function, fixed or not, so it measures
//! nothing. This asks a model the question a reviewer would: given the
//! diff of the fix, which of the points the scan reported describe the
//! defect that diff removes? It is a measuring instrument for the bench
//! and is never part of a scan: what it says goes into the bench's
//! result, not back into the pipeline.
//!
//!   cargo run -p ngnomes-discovery --example grade -- CANDIDATES.jsonl FUNCTIONS DIFF_FILE [PROVIDER]
//!
//! FUNCTIONS is a comma-separated list. Prints one JSON object:
//! `{"graded": n, "is_defect_fix": bool, "matches": [titles], "why": "..."}`.

use ngnomes_core::config::{Config, Provider, Tier};
use ngnomes_core::domain::{Verdict, VulnerabilityCandidate};
use ngnomes_llm::{ChatMessage, ChatRequest};
use serde::Deserialize;

const SYSTEM: &str = "You grade the output of a bug-finding tool against ground truth. You are given the diff of ONE commit to a C/C++ project and a numbered list of points the tool reported in the function(s) that commit changed. \
First decide whether the commit fixes a defect in the code's behaviour (a refactoring, a rename, a documentation or test change, a feature or a pure hardening with no faulty behaviour before it is not a defect fix). \
Then, for a defect fix, list the points that describe THE defect this diff removes: the same flaw (the same missing or wrong check, the same wrong value, the same lifetime or locking mistake) at the same place. A point about a different flaw in the same function does not match, however plausible it is; nor does a point that only mentions the same variable. When unsure, do not match. \
Answer with ONE JSON object: {\"is_defect_fix\": true, \"matches\": [numbers of the matching points], \"why\": \"one or two sentences\"}.";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Grade {
    is_defect_fix: bool,
    matches: Vec<usize>,
    why: String,
}

/// The bench's own rule for a point that counts: it survived
/// verification, or was never verified and scored highly.
fn counts(c: &VulnerabilityCandidate) -> bool {
    match c.verdict() {
        Some(Verdict::Confirmed | Verdict::Plausible) => true,
        Some(Verdict::Rejected) => false,
        None => c.score >= 0.5,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [candidates, functions, diff, rest @ ..] = args.as_slice() else {
        eprintln!("usage: grade CANDIDATES.jsonl FUNCTIONS DIFF_FILE [PROVIDER]");
        std::process::exit(2);
    };
    let functions: Vec<&str> = functions.split(',').map(str::trim).filter(|f| !f.is_empty()).collect();
    let points: Vec<VulnerabilityCandidate> = std::fs::read_to_string(candidates)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<VulnerabilityCandidate>(l).ok())
        .filter(|c| functions.contains(&c.function_name.as_str()) && counts(c))
        .collect();
    if points.is_empty() {
        println!("{}", serde_json::json!({"graded": 0, "is_defect_fix": null, "matches": [], "why": "no surviving point in the function"}));
        return Ok(());
    }
    let diff: String = std::fs::read_to_string(diff)?.chars().take(20_000).collect();
    let mut user = format!("The commit:\n```diff\n{diff}\n```\n\nPoints the tool reported in {}:\n", functions.join(", "));
    for (i, c) in points.iter().enumerate() {
        let clip = |s: &str, n: usize| s.chars().take(n).collect::<String>();
        user.push_str(&format!("\n{}. [{}] {}\n   where: {}\n   what: {}\n", i + 1, c.family.as_str(), c.title, clip(&c.landmarks, 300), clip(&c.description, 700)));
    }
    let mut config = Config::resolve(&std::env::current_dir()?, None)?;
    if let Some(p) = rest.first() {
        config.llm.provider = Provider::parse(p).ok_or_else(|| format!("unknown provider {p}"))?;
    }
    let llm = ngnomes_llm::from_config(&config.llm)?;
    let mut req = ChatRequest::new(vec![ChatMessage::system(SYSTEM), ChatMessage::user(user)]).expect_json();
    req.model = Some(config.llm.model_for(Tier::Main));
    let grade: Grade = llm.complete(req).await?.json().unwrap_or_default();
    let matched: Vec<&str> = grade.matches.iter().filter_map(|i| i.checked_sub(1).and_then(|i| points.get(i))).map(|c| c.title.as_str()).collect();
    println!("{}", serde_json::json!({"graded": points.len(), "is_defect_fix": grade.is_defect_fix, "matches": matched, "why": grade.why}));
    Ok(())
}
