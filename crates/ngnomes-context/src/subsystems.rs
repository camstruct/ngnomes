//! Pass 3: subsystems / directions.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ngnomes_analysis::Facts;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{RiskLevel, SourceInventory, Subsystem};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::Deserialize;
use uuid::Uuid;

use crate::prompts::SUBSYSTEMS_SYSTEM;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SubsystemJson {
    name: String,
    description: String,
    entry_functions: Vec<String>,
    core_functions: Vec<String>,
    paths: Vec<String>,
    risk_level: String,
    risk_reason: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SubsystemsJson {
    subsystems: Vec<SubsystemJson>,
}

pub fn prompt(ctx: &LayerContext, inventory: &SourceInventory, facts: &Facts) -> Result<String> {
    let mut p = String::new();
    p.push_str(&format!("Project: {}\nAt most {} subsystems.\n", ctx.scope.root.file_name().and_then(|n| n.to_str()).unwrap_or("project"), ctx.config.context.max_subsystems));
    if let Some(h) = ctx.operator_hints.as_deref().filter(|h| !h.trim().is_empty()) {
        p.push_str(&format!("Operator hints:\n{}\n", h.trim()));
    }
    // Directory layout: top two levels with source counts.
    let mut dirs: BTreeMap<String, usize> = BTreeMap::new();
    for s in &inventory.sources {
        let comps: Vec<_> = s.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect();
        let key = if comps.len() > 2 { format!("{}/{}", comps[0], comps[1]) } else if comps.len() == 2 { comps[0].clone() } else { ".".into() };
        *dirs.entry(key).or_insert(0) += 1;
    }
    p.push_str("\nDirectories (source files):\n");
    for (d, n) in dirs.iter().take(80) {
        p.push_str(&format!("  {d}: {n}\n"));
    }
    p.push_str("\nEntry points:\n");
    for f in facts.entry_points().take(150) {
        p.push_str(&format!("  {} [{:?}] {} ({})\n", f.name, f.entry.unwrap(), f.signature.chars().take(100).collect::<String>(), f.file.display()));
    }
    p.push_str("\nFile briefings (one line each):\n");
    let units = ctx.store.units(ctx.scan)?;
    for u in units.iter().take(300) {
        let line = u.summary.lines().next().unwrap_or("").chars().take(180).collect::<String>();
        p.push_str(&format!("  {}: {}\n", u.location.file.display(), line));
    }
    Ok(p)
}

pub async fn run(ctx: &LayerContext, inventory: &SourceInventory, facts: &Facts) -> Result<Vec<Subsystem>> {
    let req = ChatRequest::new(vec![ChatMessage::system(SUBSYSTEMS_SYSTEM), ChatMessage::user(prompt(ctx, inventory, facts)?)]).expect_json();
    let resp = ctx.complete_tier(Tier::Strong, req).await?;
    let parsed: SubsystemsJson = resp.json().unwrap_or_default();
    let mut out = Vec::new();
    for s in parsed.subsystems.into_iter().take(ctx.config.context.max_subsystems) {
        if s.name.trim().is_empty() {
            continue;
        }
        let sub = Subsystem {
            id: Uuid::new_v4(),
            name: s.name,
            description: s.description,
            entry_functions: s.entry_functions,
            core_functions: s.core_functions,
            paths: s.paths.into_iter().map(PathBuf::from).collect(),
            risk_level: match s.risk_level.to_ascii_lowercase().as_str() {
                "high" => RiskLevel::High,
                "low" => RiskLevel::Low,
                _ => RiskLevel::Medium,
            },
            risk_reason: s.risk_reason,
            model: resp.model.clone(),
        };
        ctx.store.put_subsystem(ctx.scan, sub.clone())?;
        out.push(sub);
    }
    Ok(out)
}
