//! Shared objects: group every function's touches by struct type.

use std::collections::BTreeMap;

use ngnomes_core::domain::{ObjectToucher, SharedObject, TouchKind, TypeKind};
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
    // What has members and a life of its own: an enumeration is a value, however many functions pass one on.
    let type_ids: BTreeMap<&str, Uuid> = facts.types.iter().filter(|t| !matches!(t.kind, TypeKind::Enum | TypeKind::Typedef)).map(|t| (t.name.as_str(), t.id)).collect();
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
            // A member handed to a release or made by an allocation
            // (`free(c->buf)`) is the life of what the member points to,
            // not of the object: the function is no manager of the
            // object for it, and the line is no site of the object's life.
            let of_member = t.field.is_some() && matches!(t.kind, TouchKind::Alloc | TouchKind::Free);
            if !of_member && !entry.kinds.contains(&t.kind) {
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
                TouchKind::Alloc if !of_member && !obj.alloc_sites.contains(&site) => obj.alloc_sites.push(site),
                TouchKind::Free if !of_member && !obj.free_sites.contains(&site) => obj.free_sites.push(site),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Releasing a member is not releasing the object: the function that
    /// does it is no site of the object's life and no manager of it.
    #[test]
    fn a_member_release_is_not_a_release_of_the_object() {
        let text = "typedef enum { OK, BAD } code_t;\nstruct conn { char *buf; int n; };\nvoid note(code_t c);\nvoid conn_reset(struct conn *c) { code_t r = OK; free(c->buf); c->buf = 0; note(r); }\nvoid conn_close(struct conn *c) { free(c->buf); free(c); }\nint conn_len(struct conn *c) { return c->n; }\n";
        let mut facts = crate::extract::extract_texts(&[(PathBuf::from("a.c"), text.as_bytes().to_vec())]);
        build_objects(&mut facts);
        let conn = facts.objects.iter().find(|o| o.type_name == "conn").expect("the object");
        assert_eq!(conn.free_sites, vec!["conn_close:5"], "{:?}", conn.free_sites);
        // An enumeration handed to a call is a value, not an object with a life.
        assert!(facts.types.iter().any(|t| t.name == "code_t") && facts.objects.iter().all(|o| o.type_name != "code_t"));
        let kinds = |name: &str| conn.touched_by.iter().find(|t| t.name == name).map(|t| t.kinds.contains(&TouchKind::Free));
        assert_eq!((kinds("conn_reset"), kinds("conn_close"), kinds("conn_len")), (Some(false), Some(true), Some(false)));
        // The member's own release is still on record, for whoever asks who releases it.
        let reset = facts.functions.iter().find(|f| f.name == "conn_reset").unwrap();
        assert!(reset.touches.iter().any(|t| t.field.as_deref() == Some("buf") && t.kind == TouchKind::Free && t.callee.as_deref() == Some("free")), "{:?}", reset.touches);
    }
}
