//! Pass 4: per-function units (OpenAnt-style), one function per call.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

use ngnomes_analysis::Facts;
use ngnomes_core::config::{Annotate, Tier};
use ngnomes_core::domain::{now, CalleeAssumption, FunctionRecord, FunctionUnit, InputNote, Subsystem, Trust};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;
use uuid::Uuid;

use crate::prompts::UNIT_SYSTEM;
use crate::sources::{cap, SourceCache};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct InputJson {
    name: String,
    trust: String,
    note: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct UnitJson {
    #[serde(deserialize_with = "crate::sources::flex_string")]
    purpose: String,
    inputs: Vec<InputJson>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    size_relations: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    null_assumptions: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    ownership: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    side_effects: Vec<String>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    error_paths: Vec<String>,
    assumes_of_callees: Vec<CalleeAssumption>,
    #[serde(deserialize_with = "crate::sources::flex_list")]
    risk_notes: Vec<String>,
}

/// Which functions get a unit, in priority order. `in_scope` restricts to
/// the targeted files (all files for a full scan).
pub fn select<'a>(facts: &'a Facts, subsystems: &[Subsystem], cfg: &ngnomes_core::config::ContextConfig, in_scope: &BTreeSet<std::path::PathBuf>) -> Vec<&'a FunctionRecord> {
    let core: BTreeSet<&str> = subsystems.iter().flat_map(|s| s.core_functions.iter().chain(s.entry_functions.iter()).map(String::as_str)).collect();
    let named = |f: &&FunctionRecord| cfg.only_functions.is_empty() || cfg.only_functions.iter().any(|n| n == &f.name);
    let scoped = facts.functions.iter().filter(|f| in_scope.contains(&f.file) && !(cfg.skip_excluded && f.excluded)).filter(named);
    let mut chosen: Vec<&FunctionRecord> = match cfg.annotate {
        Annotate::None => return vec![],
        Annotate::All => scoped.collect(),
        // A function asked for by name is annotated whether or not the graph reaches it.
        Annotate::Reachable => scoped.filter(|f| f.reachable || core.contains(f.name.as_str()) || !cfg.only_functions.is_empty()).collect(),
    };
    // Entry points first, then shallow, then compiled, then core, then by name.
    chosen.sort_by_key(|f| {
        (
            f.entry.is_none(),
            f.call_depth.unwrap_or(u32::MAX),
            f.compiled == Some(false),
            !core.contains(f.name.as_str()),
            f.name.clone(),
        )
    });
    chosen.truncate(cfg.max_functions_annotated);
    chosen
}

/// Build the self-contained context for one function.
pub fn context_for(ctx: &LayerContext, facts: &Facts, sources: &SourceCache, f: &FunctionRecord, briefing: Option<&str>) -> (String, Vec<String>) {
    let budget = ctx.config.context.unit_context_chars;
    let by_id: HashMap<Uuid, &FunctionRecord> = facts.functions.iter().map(|x| (x.id, x)).collect();
    let mut p = String::new();
    p.push_str(&format!("Function: {}  ({}:{}-{})\n", f.name, f.file.display(), f.line_start, f.line_end));
    if let Some(e) = f.entry {
        p.push_str(&format!("Entry point: {e:?}\n"));
    }
    if let Some(d) = f.call_depth {
        p.push_str(&format!("Call depth from nearest entry point: {d}\n"));
    }
    if let Some(b) = briefing {
        p.push_str(&format!("\nFile briefing:\n{}\n", cap(b, 2_000)));
    }
    // Callers.
    let callers: Vec<String> = facts
        .call_edges
        .iter()
        .filter(|e| e.to == Some(f.id))
        .filter_map(|e| by_id.get(&e.from).map(|c| format!("{} ({})", c.name, c.file.display())))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(30)
        .collect();
    if !callers.is_empty() {
        p.push_str(&format!("\nCalled by: {}\n", callers.join(", ")));
    }
    // Types touched.
    let touched: BTreeSet<&str> = f.touches.iter().map(|t| ngnomes_analysis::objects::canonical(facts, &t.type_name)).collect();
    let mut types = String::new();
    for t in facts.types.iter().filter(|t| touched.contains(t.name.as_str())) {
        types.push_str(&format!("{:?} {} {{ {} }}\n", t.kind, t.name, t.fields.iter().map(|x| format!("{} {}", x.type_text, x.name)).collect::<Vec<_>>().join("; ")));
    }
    if !types.is_empty() {
        p.push_str(&format!("\nTypes it touches:\n{types}"));
    }
    // The function itself gets the whole budget if it needs it; callees
    // take what is left. A truncated target function is worse than no
    // callee context (the model then reasons about code it cannot see).
    p.push_str(&format!("\n=== {} ===\n{}\n", f.name, cap(&sources.function(f), budget)));
    // Callees, BFS to depth, until the budget runs out.
    let mut used = p.chars().count();
    let mut inlined = Vec::new();
    let mut seen: BTreeSet<Uuid> = BTreeSet::new();
    seen.insert(f.id);
    let mut queue: VecDeque<(Uuid, u32)> = VecDeque::new();
    queue.push_back((f.id, 0));
    let depth_limit = ctx.config.context.callee_depth;
    let mut callees_section = String::new();
    while let Some((id, d)) = queue.pop_front() {
        if d >= depth_limit {
            continue;
        }
        for e in facts.call_edges.iter().filter(|e| e.from == id) {
            let Some(to) = e.to else { continue };
            if !seen.insert(to) {
                continue;
            }
            let Some(c) = by_id.get(&to) else { continue };
            let src = sources.function(c);
            let chunk = format!("\n=== {} ({}:{}) [callee, depth {}] ===\n{}\n", c.name, c.file.display(), c.line_start, d + 1, src);
            let n = chunk.chars().count();
            if used + n > budget {
                callees_section.push_str(&format!("\n(callee {} omitted: context budget)\n", c.name));
                continue;
            }
            used += n;
            callees_section.push_str(&chunk);
            inlined.push(c.name.clone());
            queue.push_back((to, d + 1));
        }
    }
    if !callees_section.is_empty() {
        p.push_str("\nCallees (source):");
        p.push_str(&callees_section);
    }
    let unresolved: Vec<String> = facts.call_edges.iter().filter(|e| e.from == f.id && e.to.is_none()).map(|e| e.callee.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    if !unresolved.is_empty() {
        p.push_str(&format!("\nCalls with no definition in scope (library/macro): {}\n", unresolved.join(", ")));
    }
    (p, inlined)
}

pub struct UnitsOutcome {
    pub units: Vec<Uuid>,
    /// The functions that were selected for annotation.
    pub functions: Vec<Uuid>,
    pub selected: usize,
    pub cached: usize,
    pub calls: u32,
    pub model_off: Option<String>,
}

enum UnitResult {
    Cached(FunctionUnit),
    Fresh(FunctionUnit),
    ModelOff(String),
}

pub async fn run(ctx: &LayerContext, facts: &Arc<Facts>, subsystems: &[Subsystem], sources: &Arc<SourceCache>, in_scope: &BTreeSet<std::path::PathBuf>) -> Result<UnitsOutcome> {
    let selected: Vec<Uuid> = select(facts, subsystems, &ctx.config.context, in_scope).into_iter().map(|f| f.id).collect();
    let n = selected.len();
    let briefings: Arc<HashMap<std::path::PathBuf, String>> = Arc::new(ctx.store.units(ctx.scan)?.into_iter().map(|u| (u.location.file, u.summary)).collect());
    let pool = ctx.pool("function units");
    let (ctx2, facts2, sources2) = (ctx.clone(), Arc::clone(facts), Arc::clone(sources));

    let results = pool
        .run_all(selected.clone(), move |id| {
            let (ctx, facts, sources, briefings) = (ctx2.clone(), Arc::clone(&facts2), Arc::clone(&sources2), Arc::clone(&briefings));
            async move {
                let f = facts.functions.iter().find(|f| f.id == id).expect("selected id exists");
                unit_one(&ctx, &facts, &sources, f, briefings.get(&f.file).map(String::as_str)).await
            }
        })
        .await;

    let mut out = UnitsOutcome { units: vec![], functions: selected, selected: n, cached: 0, calls: 0, model_off: None };
    for r in results {
        match r? {
            UnitResult::Cached(u) => {
                out.cached += 1;
                out.units.push(u.id);
                ctx.store.put_function_unit(ctx.scan, u)?;
            }
            UnitResult::Fresh(u) => {
                out.calls += 1;
                out.units.push(u.id);
                ctx.store.put_function_unit(ctx.scan, u)?;
            }
            UnitResult::ModelOff(r) => {
                if out.model_off.is_none() {
                    out.model_off = Some(r);
                }
            }
        }
    }
    Ok(out)
}

async fn unit_one(ctx: &LayerContext, facts: &Facts, sources: &SourceCache, f: &FunctionRecord, briefing: Option<&str>) -> Result<UnitResult> {
    if let Some(mut cached) = ctx.store.cached_function_unit(&f.body_hash)? {
        cached.id = Uuid::new_v4();
        cached.function = f.id;
        cached.file = f.file.clone();
        return Ok(UnitResult::Cached(cached));
    }
    let (prompt, inlined) = context_for(ctx, facts, sources, f, briefing);
    let req = ChatRequest::new(vec![ChatMessage::system(UNIT_SYSTEM), ChatMessage::user(prompt)]).expect_json();
    let resp = match ctx.complete_tier(Tier::Main, req).await {
        Ok(r) => r,
        Err(e) => {
            return match crate::model_gate(&e) {
                Some(reason) => Ok(UnitResult::ModelOff(reason)),
                None => Err(e),
            }
        }
    };
    let parsed: UnitJson = resp.json().unwrap_or_default();
    let unit = FunctionUnit {
        id: Uuid::new_v4(),
        function: f.id,
        name: f.name.clone(),
        file: f.file.clone(),
        body_hash: f.body_hash.clone(),
        purpose: parsed.purpose,
        inputs: parsed
            .inputs
            .into_iter()
            .map(|i| InputNote {
                name: i.name,
                trust: match i.trust.to_ascii_lowercase().as_str() {
                    "untrusted" => Trust::Untrusted,
                    "validated" => Trust::Validated,
                    "internal" => Trust::Internal,
                    _ => Trust::Unknown,
                },
                note: i.note,
            })
            .collect(),
        size_relations: parsed.size_relations,
        null_assumptions: parsed.null_assumptions,
        ownership: parsed.ownership,
        side_effects: parsed.side_effects,
        error_paths: parsed.error_paths,
        assumes_of_callees: parsed.assumes_of_callees,
        risk_notes: parsed.risk_notes,
        context_functions: inlined,
        model: resp.model,
        created_at: now(),
    };
    // Cached as soon as it exists, so a cancelled run keeps what it paid for.
    ctx.store.cache_function_unit(&unit)?;
    Ok(UnitResult::Fresh(unit))
}
