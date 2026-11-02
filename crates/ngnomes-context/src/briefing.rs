//! Pass 2: per-file briefings (the Aisle-style decomposition), with the
//! file's static facts as context and discrepancy checking against them.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ngnomes_analysis::Facts;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{now, AnalysisUnit, CodeLocation, FunctionBrief, SourceInventory};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::{AgentPool, LayerContext};
use serde::Deserialize;
use uuid::Uuid;

use crate::prompts::BRIEFING_SYSTEM;
use crate::sources::{cap, sha256_hex, SourceCache};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BriefingJson {
    #[serde(deserialize_with = "crate::sources::flex_string")]
    summary: String,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    untrusted_inputs: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    fixed_size_buffers: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    nullable: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    calls: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    lifespan_notes: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    invariants: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    conventions: Vec<String>,
    functions: Vec<FunctionBrief>,
}

/// Static context for one file, rendered for the prompt and used for
/// discrepancy checks.
pub struct FileFacts {
    pub defined: Vec<String>,
    pub external_callees: BTreeSet<String>,
    pub external_callers: BTreeSet<String>,
    pub types: Vec<String>,
    pub rendered: String,
}

pub fn file_facts(facts: &Facts, file: &Path) -> FileFacts {
    let by_id: HashMap<Uuid, &ngnomes_core::domain::FunctionRecord> = facts.functions.iter().map(|f| (f.id, f)).collect();
    let here: Vec<_> = facts.functions.iter().filter(|f| f.file == file).collect();
    let here_ids: BTreeSet<Uuid> = here.iter().map(|f| f.id).collect();
    let here_names: BTreeSet<&str> = here.iter().map(|f| f.name.as_str()).collect();
    let mut external_callees = BTreeSet::new();
    let mut external_callers = BTreeSet::new();
    for e in &facts.call_edges {
        if here_ids.contains(&e.from) && !here_names.contains(e.callee.as_str()) {
            let suffix = match e.to.and_then(|id| by_id.get(&id)) {
                Some(t) => format!(" ({})", t.file.display()),
                None => " (external/library)".into(),
            };
            external_callees.insert(format!("{}{}", e.callee, suffix));
        }
        if let Some(to) = e.to {
            if here_ids.contains(&to) && !here_ids.contains(&e.from) {
                if let Some(f) = by_id.get(&e.from) {
                    external_callers.insert(format!("{} ({}) → {}", f.name, f.file.display(), e.callee));
                }
            }
        }
    }
    let defined: Vec<String> = here
        .iter()
        .map(|f| {
            format!(
                "{}{} [lines {}-{}]{}{}",
                if f.is_static { "static " } else { "" },
                f.signature,
                f.line_start,
                f.line_end,
                f.entry.map(|k| format!(" ENTRY:{k:?}")).unwrap_or_default(),
                if f.reachable { " reachable" } else { "" }
            )
        })
        .collect();
    let types: Vec<String> = facts
        .types
        .iter()
        .filter(|t| t.file == file)
        .map(|t| format!("{:?} {} {{ {} }}", t.kind, t.name, t.fields.iter().map(|p| format!("{} {}", p.type_text, p.name)).collect::<Vec<_>>().join("; ")))
        .collect();
    let mut rendered = String::new();
    if !defined.is_empty() {
        rendered.push_str(&format!("Functions defined here:\n  {}\n", defined.join("\n  ")));
    }
    if !types.is_empty() {
        rendered.push_str(&format!("Types defined here:\n  {}\n", types.join("\n  ")));
    }
    if !external_callers.is_empty() {
        rendered.push_str(&format!("Called from other files:\n  {}\n", external_callers.iter().take(60).cloned().collect::<Vec<_>>().join("\n  ")));
    }
    if !external_callees.is_empty() {
        rendered.push_str(&format!("Calls into other files / libraries:\n  {}\n", external_callees.iter().take(80).cloned().collect::<Vec<_>>().join("\n  ")));
    }
    FileFacts { defined, external_callees, external_callers, types, rendered }
}

/// Model claims about calls that the static facts do not contain. Only
/// entries that are plain identifiers are checked; prose is ignored rather
/// than counted as a contradiction.
pub fn discrepancies(model_calls: &[String], facts: &Facts, file: &Path) -> Vec<String> {
    let known: BTreeSet<&str> = facts.functions.iter().filter(|f| f.file == file).flat_map(|f| f.calls.iter().map(String::as_str)).collect();
    model_calls
        .iter()
        .map(|c| c.split('(').next().unwrap_or(c).trim().trim_end_matches("()").to_string())
        .filter(|c| is_identifier(c) && !known.contains(c.as_str()))
        .map(|c| format!("model lists call to `{c}` not found in static facts"))
        .collect()
}

fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

pub struct BriefingOutcome {
    pub units: usize,
    pub cached: usize,
    pub calls: u32,
    pub discrepancies: usize,
    pub model_off: Option<String>,
}

fn skipped(cfg: &ngnomes_core::config::ContextConfig, p: &Path) -> bool {
    let s = p.to_string_lossy();
    cfg.skip_prefixes.iter().any(|pre| s.starts_with(pre.trim_start_matches("./")))
}

pub async fn run(ctx: &LayerContext, inventory: &SourceInventory, facts: &Arc<Facts>, sources: &Arc<SourceCache>) -> Result<BriefingOutcome> {
    let files: Vec<PathBuf> = inventory.sources.iter().filter(|p| !skipped(&ctx.config.context, p)).cloned().collect();
    let pool = AgentPool::new(ctx.config.pipeline.max_parallel_agents).with_progress(ctx.progress_fn("briefings"));
    let ctx2 = ctx.clone();
    let facts2 = Arc::clone(facts);
    let sources2 = Arc::clone(sources);

    let results = pool
        .run_all(files, move |file| {
            let ctx = ctx2.clone();
            let facts = Arc::clone(&facts2);
            let sources = Arc::clone(&sources2);
            async move { brief_one(&ctx, &facts, &sources, &file).await }
        })
        .await;

    let mut out = BriefingOutcome { units: 0, cached: 0, calls: 0, discrepancies: 0, model_off: None };
    for r in results {
        match r {
            Ok(BriefResult::Cached(u)) => {
                out.units += 1;
                out.cached += 1;
                out.discrepancies += u.discrepancies.len();
                ctx.store.put_unit(ctx.scan, u)?;
            }
            Ok(BriefResult::Fresh(u)) => {
                out.units += 1;
                out.calls += 1;
                out.discrepancies += u.discrepancies.len();
                ctx.store.put_unit(ctx.scan, u)?;
            }
            Ok(BriefResult::ModelOff(reason)) => {
                if out.model_off.is_none() {
                    out.model_off = Some(reason);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

enum BriefResult {
    Cached(AnalysisUnit),
    Fresh(AnalysisUnit),
    ModelOff(String),
}

async fn brief_one(ctx: &LayerContext, facts: &Facts, sources: &SourceCache, file: &Path) -> Result<BriefResult> {
    let text = sources.file(file);
    let file_hash = sha256_hex(text.as_bytes());
    if let Some(mut cached) = ctx.store.cached_unit(&file_hash)? {
        cached.id = Uuid::new_v4();
        cached.location.file = file.to_path_buf();
        return Ok(BriefResult::Cached(cached));
    }
    let ff = file_facts(facts, file);
    let prompt = format!(
        "File: {}\n\n=== static facts ===\n{}\n=== source ({} lines) ===\n{}",
        file.display(),
        if ff.rendered.is_empty() { "(no functions or types parsed in this file)\n".to_string() } else { ff.rendered.clone() },
        text.lines().count(),
        cap(&text, ctx.config.context.max_file_chars)
    );
    let req = ChatRequest::new(vec![ChatMessage::system(BRIEFING_SYSTEM), ChatMessage::user(prompt)]).expect_json();
    let resp = match ctx.complete_tier(Tier::Cheap, req).await {
        Ok(r) => r,
        Err(e) => {
            return match crate::model_gate(&e) {
                Some(reason) => Ok(BriefResult::ModelOff(reason)),
                None => Err(e),
            }
        }
    };
    let parsed: BriefingJson = resp.json().unwrap_or_default();
    let discrepancies = discrepancies(&parsed.calls, facts, file);
    let lines = text.lines().count() as u32;
    let unit = AnalysisUnit {
        id: Uuid::new_v4(),
        location: CodeLocation { file: file.to_path_buf(), line_start: 1, line_end: lines.max(1) },
        file_hash,
        summary: if parsed.summary.trim().is_empty() { "(model returned no summary)".into() } else { parsed.summary },
        untrusted_inputs: parsed.untrusted_inputs,
        fixed_size_buffers: parsed.fixed_size_buffers,
        nullable: parsed.nullable,
        calls: parsed.calls,
        lifespan_notes: parsed.lifespan_notes,
        invariants: parsed.invariants,
        conventions: parsed.conventions,
        functions: parsed.functions,
        discrepancies,
        model: resp.model,
        created_at: now(),
    };
    // Cached as soon as it exists, so a cancelled run keeps what it paid for.
    ctx.store.cache_unit(&unit)?;
    Ok(BriefResult::Fresh(unit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_identifier_claims_count_as_discrepancies() {
        let mut facts = Facts::default();
        facts.functions.push(ngnomes_core::domain::FunctionRecord {
            id: Uuid::new_v4(),
            file: PathBuf::from("a.c"),
            name: "f".into(),
            signature: String::new(),
            params: vec![],
            return_type: String::new(),
            line_start: 1,
            line_end: 2,
            body_hash: String::new(),
            is_static: false,
            calls: vec!["memcpy".into()],
            entry: None,
            reachable: false,
            call_depth: None,
            compiled: None,
            touches: vec![],
        });
        let claims = vec![
            "memcpy".to_string(),
            "strtod()".to_string(),
            "libc, through the hook table: malloc, free".to_string(),
            "ns::helper".to_string(),
        ];
        let d = discrepancies(&claims, &facts, Path::new("a.c"));
        assert_eq!(d.len(), 2, "{d:?}");
        assert!(d[0].contains("strtod") && d[1].contains("ns::helper"));
    }
}
