//! Shared objects: group every function's touches by struct type.

use std::collections::BTreeMap;

use ngnomes_core::domain::{ObjectToucher, SharedObject, TouchKind};
use uuid::Uuid;

use crate::Facts;

/// Resolve typedef aliases to the underlying type name.
pub fn canonical<'a>(facts: &'a Facts, name: &'a str) -> &'a str {
    let mut cur = name;
    for _ in 0..8 {
        match facts.typedef_aliases.get(cur) {
            Some(next) if next != cur => cur = next,
            _ => break,
        }
    }
    cur
}

pub fn build_objects(facts: &mut Facts) {
    let type_ids: BTreeMap<&str, Uuid> = facts.types.iter().map(|t| (t.name.as_str(), t.id)).collect();
    let mut by_type: BTreeMap<String, SharedObject> = BTreeMap::new();

    for f in &facts.functions {
        let mut per_type: BTreeMap<String, ObjectToucher> = BTreeMap::new();
        for t in &f.touches {
            if t.type_name == "<lock>" {
                continue;
            }
            let canon = canonical(facts, &t.type_name).to_string();
            // Only project-defined types are shared objects worth tracking.
            if !type_ids.contains_key(canon.as_str()) {
                continue;
            }
            let entry = per_type.entry(canon.clone()).or_insert_with(|| ObjectToucher {
                function: f.id,
                name: f.name.clone(),
                file: f.file.clone(),
                kinds: vec![],
                fields: vec![],
                reachable: f.reachable,
            });
            if !entry.kinds.contains(&t.kind) {
                entry.kinds.push(t.kind);
            }
            if let Some(field) = &t.field {
                if !entry.fields.contains(field) {
                    entry.fields.push(field.clone());
                }
            }
            let obj = by_type.entry(canon.clone()).or_insert_with(|| SharedObject {
                id: Uuid::new_v4(),
                type_name: canon.clone(),
                type_id: type_ids.get(canon.as_str()).copied(),
                touched_by: vec![],
                alloc_sites: vec![],
                free_sites: vec![],
                lock_functions: vec![],
                priority: 0,
                narrative: None,
            });
            let site = format!("{}:{}", f.name, t.line);
            match t.kind {
                TouchKind::Alloc => obj.alloc_sites.push(site),
                TouchKind::Free => obj.free_sites.push(site),
                _ => {}
            }
        }
        let locks = f.touches.iter().any(|t| matches!(t.kind, TouchKind::Lock | TouchKind::Unlock));
        for (ty, toucher) in per_type {
            let obj = by_type.get_mut(&ty).expect("inserted above");
            if locks && !obj.lock_functions.contains(&f.name) {
                obj.lock_functions.push(f.name.clone());
            }
            obj.touched_by.push(toucher);
        }
    }

    let mut objects: Vec<SharedObject> = by_type.into_values().collect();
    for o in &mut objects {
        let touchers = o.touched_by.len() as u32;
        let reachable = o.touched_by.iter().filter(|t| t.reachable).count() as u32;
        let writers = o.touched_by.iter().filter(|t| t.kinds.contains(&TouchKind::Write)).count() as u32;
        let files = {
            let mut fs: Vec<&std::path::PathBuf> = o.touched_by.iter().map(|t| &t.file).collect();
            fs.sort();
            fs.dedup();
            fs.len() as u32
        };
        o.priority = touchers * 2 + reachable * 3 + writers * 2 + files * 4
            + if !o.alloc_sites.is_empty() { 3 } else { 0 }
            + if !o.free_sites.is_empty() { 3 } else { 0 }
            + if !o.lock_functions.is_empty() { 5 } else { 0 };
    }
    objects.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.type_name.cmp(&b.type_name)));
    facts.objects = objects;
}
