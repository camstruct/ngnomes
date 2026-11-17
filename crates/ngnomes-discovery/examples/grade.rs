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
//!   cargo run -p ngnomes-discovery --example grade -- CANDIDATES.jsonl FUNCTIONS DIFF_FILE [PROVIDER] [--all]
//!
//! FUNCTIONS is a comma-separated list. Prints one JSON object:
//! `{"graded": n, "is_defect_fix": bool, "matches": [titles], "why": "..."}`.
//!
//! With `--all` every point in those functions is graded, whatever
//! became of it, together with the findings of investigations (which
//! start in those functions and may place the defect in another): the
//! object then also carries `raised`, one entry per point that
//! describes the defect with what happened to it (`verdict`, `score`,
//! `sources`, and `counts`, whether the bench takes it for a
//! detection), and `stage`: `found`, `not verified`, `rejected` or
//! `never raised`. That says where a known defect is lost.
//!
//! No point is left out. A long list is graded in several calls, the
//! points of the named functions first: cut to one call's worth, a scan
//! of many files showed the grader the investigations' findings from all
//! of them and none of the points in the function it was asked about.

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

/// Points one grading call is shown.
const BATCH: usize = 60;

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
    let all = rest.iter().any(|a| a == "--all");
    let rest: Vec<&String> = rest.iter().filter(|a| *a != "--all").collect();
    let mut points: Vec<VulnerabilityCandidate> = std::fs::read_to_string(candidates)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<VulnerabilityCandidate>(l).ok())
        .filter(|c| if all { functions.contains(&c.function_name.as_str()) || c.sources.iter().any(|s| s.starts_with("hunt:") || s.starts_with("aside:")) } else { functions.contains(&c.function_name.as_str()) && counts(c) })
        .collect();
    // The points of the named functions first, then those that count, then by score.
    let own = |c: &VulnerabilityCandidate| functions.contains(&c.function_name.as_str());
    points.sort_by(|a, b| own(b).cmp(&own(a)).then(counts(b).cmp(&counts(a))).then(b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal)));
    if points.is_empty() {
        println!("{}", serde_json::json!({"graded": 0, "is_defect_fix": null, "matches": [], "raised": [], "stage": "never raised", "why": if all { "no point in the function" } else { "no surviving point in the function" }}));
        return Ok(());
    }
    let diff: String = std::fs::read_to_string(diff)?.chars().take(20_000).collect();
    let mut config = Config::resolve(&std::env::current_dir()?, None)?;
    if let Some(p) = rest.first() {
        config.llm.provider = Provider::parse(p.as_str()).ok_or_else(|| format!("unknown provider {p}"))?;
    }
    let llm = ngnomes_llm::from_config(&config.llm)?;
    // One call per batch; the numbers a call answers with are its own.
    let mut grade = Grade::default();
    let mut matches: Vec<usize> = Vec::new();
    for (batch, chunk) in points.chunks(BATCH).enumerate() {
        let mut user = format!("The commit:\n```diff\n{diff}\n```\n\nPoints the tool reported in {}:\n", functions.join(", "));
        for (i, c) in chunk.iter().enumerate() {
            let clip = |s: &str, n: usize| s.chars().take(n).collect::<String>();
            user.push_str(&format!("\n{}. [{}] {}\n   where: {}\n   what: {}\n", i + 1, c.family.as_str(), c.title, clip(&c.landmarks, 300), clip(&c.description, 700)));
        }
        let mut req = ChatRequest::new(vec![ChatMessage::system(SYSTEM), ChatMessage::user(user)]).expect_json();
        req.model = Some(config.llm.model_for(Tier::Main));
        // An answer that is not the object asked for is no grade: read as
        // one it would say "not a defect fix" and set the case aside.
        let mut answered: Option<Grade> = None;
        for _ in 0..3 {
            let answer = llm.complete(req.clone()).await?;
            answered = answer.json::<serde_json::Value>().ok().filter(|v| v.get("is_defect_fix").is_some()).and_then(|v| serde_json::from_value(v).ok());
            if answered.is_some() {
                break;
            }
        }
        let Some(answered) = answered else {
            eprintln!("the grader's answer was not the object asked for, three times");
            std::process::exit(1);
        };
        matches.extend(answered.matches.iter().filter(|i| (1..=chunk.len()).contains(*i)).map(|i| batch * BATCH + i));
        // What the commit is does not depend on the batch: the first answer stands, and so does the reason of a batch that matched.
        if batch == 0 {
            grade.is_defect_fix = answered.is_defect_fix;
        }
        if batch == 0 || !answered.matches.is_empty() {
            grade.why = answered.why;
        }
    }
    grade.matches = matches;
    let described: Vec<&VulnerabilityCandidate> = grade.matches.iter().filter_map(|i| i.checked_sub(1).and_then(|i| points.get(i))).collect();
    // A detection is a point that describes the defect and counts.
    let matched: Vec<&str> = described.iter().filter(|c| counts(c)).map(|c| c.title.as_str()).collect();
    let raised: Vec<serde_json::Value> = described.iter().map(|c| serde_json::json!({"title": c.title, "function": c.function_name, "verdict": c.verdict().map(|v| format!("{v:?}").to_lowercase()), "score": c.score, "sources": c.sources, "counts": counts(c)})).collect();
    let stage = if !matched.is_empty() {
        "found"
    } else if described.iter().any(|c| c.verdict().is_none()) {
        "not verified"
    } else if !described.is_empty() {
        "rejected"
    } else {
        "never raised"
    };
    println!("{}", serde_json::json!({"graded": points.len(), "is_defect_fix": grade.is_defect_fix, "matches": matched, "raised": raised, "stage": stage, "why": grade.why}));
    Ok(())
}
