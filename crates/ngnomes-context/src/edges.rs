//! Pass 6: relationship edges — structural from facts, semantic from units.

use std::collections::HashMap;

use ngnomes_analysis::Facts;
use ngnomes_core::domain::{EdgeSource, RelationshipEdge, TouchKind};
use ngnomes_core::error::Result;
use ngnomes_orchestrator::LayerContext;
use uuid::Uuid;

/// Consumers recorded per producer of a field.
const MAX_FIELD_READERS: usize = 20;

pub struct EdgesOutcome {
    pub static_edges: usize,
    pub semantic_edges: usize,
}

pub fn run(ctx: &LayerContext, facts: &Facts, unit_ids: &[Uuid]) -> Result<EdgesOutcome> {
    let mut out = EdgesOutcome { static_edges: 0, semantic_edges: 0 };
    // Calls.
    for e in &facts.call_edges {
        if let Some(to) = e.to {
            ctx.store.put_edge(ctx.scan, RelationshipEdge {
                id: Uuid::new_v4(),
                from: e.from,
                to,
                kind: "call".into(),
                rationale: format!("{} call site(s) to {}", e.sites, e.callee),
                source: EdgeSource::Static,
            })?;
            out.static_edges += 1;
        }
    }
    // Function → shared object.
    for o in &facts.objects {
        for t in &o.touched_by {
            let kind = if t.kinds.contains(&TouchKind::Alloc) {
                "allocates"
            } else if t.kinds.contains(&TouchKind::Free) {
                "frees"
            } else if t.kinds.contains(&TouchKind::Write) {
                "mutates"
            } else {
                "reads"
            };
            ctx.store.put_edge(ctx.scan, RelationshipEdge {
                id: Uuid::new_v4(),
                from: t.function,
                to: o.id,
                kind: kind.into(),
                rationale: format!("{} {} fields [{}] of {}", t.name, kind, t.fields.join(", "), o.type_name),
                source: EdgeSource::Static,
            })?;
            out.static_edges += 1;
        }
    }
    // Producer → consumer: who writes a field another function reads.
    for (writer, reader, type_name, field) in ngnomes_analysis::flows::FieldFlows::build(&facts.functions).pairs(MAX_FIELD_READERS) {
        ctx.store.put_edge(ctx.scan, RelationshipEdge {
            id: Uuid::new_v4(),
            from: writer,
            to: reader,
            kind: "field_flow".into(),
            rationale: format!("writes {type_name}.{field}, which the other reads"),
            source: EdgeSource::Static,
        })?;
        out.static_edges += 1;
    }
    // Semantic: what units assume of their callees.
    if !unit_ids.is_empty() {
        let by_name: HashMap<&str, Uuid> = facts.functions.iter().map(|f| (f.name.as_str(), f.id)).collect();
        for u in ctx.store.function_units(ctx.scan)? {
            if !unit_ids.contains(&u.id) {
                continue;
            }
            for a in &u.assumes_of_callees {
                let callee = a.callee.split('(').next().unwrap_or(&a.callee).trim();
                if let Some(&to) = by_name.get(callee) {
                    ctx.store.put_edge(ctx.scan, RelationshipEdge {
                        id: Uuid::new_v4(),
                        from: u.function,
                        to,
                        kind: "assumes".into(),
                        rationale: a.assumption.clone(),
                        source: EdgeSource::Model,
                    })?;
                    out.semantic_edges += 1;
                }
            }
        }
    }
    Ok(out)
}
