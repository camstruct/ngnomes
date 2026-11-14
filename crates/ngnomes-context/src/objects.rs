//! Pass 5: shared-object lifespan narratives for the top objects.

use std::sync::Arc;

use ngnomes_analysis::Facts;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{ObjectNarrative, SharedObject};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;

use crate::prompts::OBJECT_SYSTEM;
use crate::sources::{cap, SourceCache};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NarrativeJson {
    #[serde(deserialize_with = "crate::sources::flex_string")]
    ownership: String,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    invariants: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    off_path_mutators: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    race_prone_fields: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_string")]
    notes: String,
}

pub fn prompt(facts: &Facts, sources: &SourceCache, o: &SharedObject) -> String {
    let mut p = format!("Object type: {}\n", o.type_name);
    if let Some(t) = facts.types.iter().find(|t| Some(t.id) == o.type_id) {
        p.push_str(&format!("Definition ({}:{}):\n{}\n", t.file.display(), t.line_start, cap(&sources.span(&t.file, t.line_start, t.line_end), 3_000)));
    }
    p.push_str(&format!("\nAllocated at: {}\nFreed at: {}\nLocking functions: {}\n",
        if o.alloc_sites.is_empty() { "(none found)".into() } else { o.alloc_sites.join(", ") },
        if o.free_sites.is_empty() { "(none found)".into() } else { o.free_sites.join(", ") },
        if o.lock_functions.is_empty() { "(none found)".into() } else { o.lock_functions.join(", ") }));
    p.push_str("\nFunctions touching it (kinds; fields):\n");
    for t in &o.touched_by {
        p.push_str(&format!("  {} ({}) {:?}; fields: {}{}\n", t.name, t.file.display(), t.kinds, t.fields.join(", "), if t.reachable { " [reachable]" } else { "" }));
    }
    p.push_str("\nSource of the touching functions (writers first, capped):\n");
    let mut touchers: Vec<_> = o.touched_by.iter().collect();
    touchers.sort_by_key(|t| !t.kinds.iter().any(|k| matches!(k, ngnomes_core::domain::TouchKind::Write | ngnomes_core::domain::TouchKind::Alloc | ngnomes_core::domain::TouchKind::Free)));
    let mut used = 0usize;
    for t in touchers.iter().take(12) {
        if let Some(f) = facts.functions.iter().find(|f| f.id == t.function) {
            let src = cap(&sources.function(f), 2_500);
            used += src.len();
            if used > 24_000 {
                p.push_str("\n(remaining functions omitted: budget)\n");
                break;
            }
            p.push_str(&format!("\n=== {} ({}:{}) ===\n{}\n", f.name, f.file.display(), f.line_start, src));
        }
    }
    p
}

pub struct ObjectsOutcome {
    pub stored: usize,
    pub narrated: usize,
    pub calls: u32,
    pub model_off: Option<String>,
}

/// Store every object; narrate, by priority, those an annotated function
/// touches (`annotated`). A narrative is read by the hunters of the
/// functions that touch its object, so one for an object no annotated
/// function touches would be paid for and never read: on a targeted scan
/// that was most of them.
pub async fn run(ctx: &LayerContext, facts: &Arc<Facts>, sources: &Arc<SourceCache>, model_on: bool, annotated: &std::collections::BTreeSet<uuid::Uuid>) -> Result<ObjectsOutcome> {
    let mut out = ObjectsOutcome { stored: 0, narrated: 0, calls: 0, model_off: None };
    let mut budget = ctx.config.context.max_objects_narrated;
    for o in &facts.objects {
        let mut obj = o.clone();
        let read = obj.touched_by.iter().any(|t| annotated.contains(&t.function));
        if model_on && out.model_off.is_none() && budget > 0 && obj.touched_by.len() >= 2 && read {
            let req = ChatRequest::new(vec![ChatMessage::system(OBJECT_SYSTEM), ChatMessage::user(prompt(facts, sources, &obj))]).expect_json();
            match ctx.complete_tier(Tier::Strong, req).await {
                Ok(resp) => {
                    let n: NarrativeJson = resp.json().unwrap_or_default();
                    obj.narrative = Some(ObjectNarrative {
                        ownership: n.ownership,
                        invariants: n.invariants,
                        off_path_mutators: n.off_path_mutators,
                        race_prone_fields: n.race_prone_fields,
                        notes: n.notes,
                        model: resp.model,
                    });
                    out.calls += 1;
                    out.narrated += 1;
                    budget -= 1;
                }
                Err(e) => match crate::model_gate(&e) {
                    Some(reason) => out.model_off = Some(reason),
                    None => return Err(e),
                },
            }
        }
        ctx.store.put_object(ctx.scan, obj)?;
        out.stored += 1;
    }
    Ok(out)
}
