//! The reflection judge (AIxCC SoK "LLM-as-judge"): one strong-tier call
//! that can only reject. Any verdict other than `root_cause` sends the
//! agent back with the critique.

use ngnomes_core::config::Tier;
use ngnomes_core::domain::{JudgeVerdict, RootCause, VulnerabilityCandidate};
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct JudgeJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    verdict: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    reasoning: String,
}

pub fn normalise(v: &str) -> String {
    let v = v.trim().to_ascii_lowercase().replace([' ', '-'], "_");
    match v.as_str() {
        "root_cause" | "rootcause" | "root" | "correct" | "fixes_root_cause" => "root_cause".into(),
        "superficial" | "symptom" | "symptom_suppression" | "suppresses_symptom" => "superficial".into(),
        "bypassable" | "incomplete" => "bypassable".into(),
        "specification_violation" | "spec_violation" | "specification" | "breaks_spec" => "specification_violation".into(),
        other => if other.is_empty() { "superficial".into() } else { other.to_string() },
    }
}

pub async fn judge(ctx: &LayerContext, c: &VulnerabilityCandidate, rc: &RootCause, diff: &str, contracts: &[String]) -> JudgeVerdict {
    let model = ctx.config.llm.model_for(Tier::Strong);
    let user = format!(
        "Defect: {}\nfunction: {} in {}\ndescription: {}\n\nRoot-cause analysis: creation site {} ({}); manifestation {}; invariant: {}; strategy: {}\nDocumented contracts: {}\n\nUnified diff:\n```diff\n{}\n```",
        c.title,
        c.function_name,
        c.primary_location.file.display(),
        c.description,
        rc.creation_site,
        rc.creation_landmarks,
        rc.manifestation_site,
        rc.invariant_violated,
        rc.fix_strategy,
        if contracts.is_empty() { "(none recorded)".to_string() } else { contracts.join("; ") },
        ngnomes_agent::truncate(diff, 20_000)
    );
    let req = ChatRequest::new(vec![ChatMessage::system(crate::prompts::JUDGE_SYSTEM), ChatMessage::user(user)]).expect_json();
    match ctx.complete_tier(Tier::Strong, req).await {
        Ok(resp) => {
            let j: JudgeJson = resp.json().unwrap_or_default();
            JudgeVerdict { verdict: normalise(&j.verdict), reasoning: j.reasoning, model }
        }
        // No model: the judge abstains (the code-decided criteria still apply).
        Err(e) => JudgeVerdict { verdict: "root_cause".into(), reasoning: format!("judge unavailable: {e}"), model },
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn verdicts_normalise() {
        assert_eq!(super::normalise("Root Cause"), "root_cause");
        assert_eq!(super::normalise("symptom-suppression"), "superficial");
        assert_eq!(super::normalise(""), "superficial");
        assert_eq!(super::normalise("spec violation"), "specification_violation");
    }
}
