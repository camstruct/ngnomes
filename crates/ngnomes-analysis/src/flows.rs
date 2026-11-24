//! Field flows: which functions write a struct field and which read it.
//!
//! A length, a cursor or a state flag is computed in one function and
//! trusted in another; the defect is often in the producer while the
//! sanitizer fires in the consumer. The touches already record every
//! `p->field` read and write per function, so the producer → consumer
//! relation is a join over them, with no model involved.

use std::collections::{BTreeMap, BTreeSet};

use ngnomes_core::domain::{FunctionRecord, TouchKind};
use uuid::Uuid;

/// A field with more writers than this is ambient state (a status every
/// function sets), not a producer worth naming.
pub const MAX_WRITERS: usize = 6;

/// One field a function reads, with the other functions that write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub type_name: String,
    pub field: String,
    /// Writers other than the reader itself, names in order.
    pub writers: Vec<String>,
}

/// One field a function writes, with the other functions that read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Produced {
    pub type_name: String,
    pub field: String,
    /// No other function writes the field.
    pub sole_writer: bool,
    /// Readers other than the writer itself, names in order.
    pub readers: Vec<String>,
}

#[derive(Debug, Default)]
pub struct FieldFlows {
    writers: BTreeMap<(String, String), BTreeSet<Uuid>>,
    readers: BTreeMap<(String, String), BTreeSet<Uuid>>,
    names: BTreeMap<Uuid, String>,
}

fn key(type_name: &str, field: &str) -> (String, String) {
    (type_name.trim_start_matches("struct ").trim().to_string(), field.to_string())
}

/// Fields whose names say they bound or locate something: shown first.
fn sizing(field: &str) -> bool {
    let l = field.to_ascii_lowercase();
    ["len", "size", "count", "cap", "alloc", "used", "pos", "off", "idx", "index", "num", "end", "cur", "max", "avail", "left", "state"].iter().any(|w| l.contains(w))
}

impl FieldFlows {
    pub fn build(functions: &[FunctionRecord]) -> Self {
        let mut out = Self::default();
        for f in functions {
            out.names.insert(f.id, f.name.clone());
            for t in &f.touches {
                let Some(field) = &t.field else { continue };
                if t.type_name == "<lock>" {
                    continue;
                }
                let side = match t.kind {
                    TouchKind::Write => &mut out.writers,
                    TouchKind::Read => &mut out.readers,
                    _ => continue,
                };
                side.entry(key(&t.type_name, field)).or_default().insert(f.id);
            }
        }
        out
    }

    fn named(&self, ids: Option<&BTreeSet<Uuid>>, except: Option<Uuid>) -> Vec<String> {
        let mut v: Vec<String> = ids.into_iter().flatten().filter(|id| Some(**id) != except).filter_map(|id| self.names.get(id).cloned()).collect();
        v.sort();
        v.dedup();
        v
    }

    pub fn writers(&self, type_name: &str, field: &str) -> Vec<String> {
        self.named(self.writers.get(&key(type_name, field)), None)
    }

    /// Every struct that has a field of this name with recorded writers:
    /// `(type, ids of the functions that write it)`.
    pub fn written_fields_named(&self, field: &str) -> Vec<(String, Vec<Uuid>)> {
        self.writers.iter().filter(|((_, f), _)| f == field).map(|((t, _), ids)| (t.clone(), ids.iter().copied().collect())).collect()
    }

    /// The functions that write a field, by id.
    pub fn writer_ids(&self, type_name: &str, field: &str) -> Vec<Uuid> {
        self.writers.get(&key(type_name, field)).map(|ids| ids.iter().copied().collect()).unwrap_or_default()
    }

    pub fn readers(&self, type_name: &str, field: &str) -> Vec<String> {
        self.named(self.readers.get(&key(type_name, field)), None)
    }

    /// Fields of `type_name` that anything reads or writes.
    pub fn fields(&self, type_name: &str) -> Vec<String> {
        let t = key(type_name, "").0;
        let mut v: Vec<String> = self.writers.keys().chain(self.readers.keys()).filter(|(ty, _)| *ty == t).map(|(_, f)| f.clone()).collect();
        v.sort();
        v.dedup();
        v
    }

    /// The fields `f` reads that other functions write, sizing fields
    /// first, at most `max`. Fields everyone writes are left out.
    pub fn consumed_by(&self, f: &FunctionRecord, max: usize) -> Vec<Flow> {
        let mut seen = BTreeSet::new();
        let mut flows: Vec<Flow> = Vec::new();
        for t in f.touches.iter().filter(|t| t.kind == TouchKind::Read) {
            let Some(field) = &t.field else { continue };
            let k = key(&t.type_name, field);
            if !seen.insert(k.clone()) {
                continue;
            }
            let writers = self.named(self.writers.get(&k), Some(f.id));
            if writers.is_empty() || writers.len() > MAX_WRITERS {
                continue;
            }
            flows.push(Flow { type_name: k.0, field: k.1, writers });
        }
        flows.sort_by_key(|fl| (!sizing(&fl.field), fl.writers.len(), fl.type_name.clone(), fl.field.clone()));
        flows.truncate(max);
        flows
    }

    /// The fields `f` writes that other functions read, at most `max`:
    /// the ones nobody else writes first, then the ones most functions
    /// read. Each reader relies on the value on every path that leaves
    /// `f`, including the paths on which `f` does not write it.
    pub fn produced_by(&self, f: &FunctionRecord, max: usize) -> Vec<Produced> {
        let mut seen = BTreeSet::new();
        let mut out: Vec<Produced> = Vec::new();
        for t in f.touches.iter().filter(|t| t.kind == TouchKind::Write) {
            let Some(field) = &t.field else { continue };
            let k = key(&t.type_name, field);
            if !seen.insert(k.clone()) {
                continue;
            }
            let writers = self.writers.get(&k).map(BTreeSet::len).unwrap_or(0);
            let readers = self.named(self.readers.get(&k), Some(f.id));
            if readers.is_empty() || writers > MAX_WRITERS {
                continue;
            }
            out.push(Produced { type_name: k.0, field: k.1, sole_writer: writers <= 1, readers });
        }
        out.sort_by(|a, b| (!a.sole_writer, std::cmp::Reverse(a.readers.len()), &a.type_name, &a.field).cmp(&(!b.sole_writer, std::cmp::Reverse(b.readers.len()), &b.type_name, &b.field)));
        out.truncate(max);
        out
    }

    /// Producer → consumer pairs over every field with few writers, at
    /// most `max_readers` consumers per field.
    pub fn pairs(&self, max_readers: usize) -> Vec<(Uuid, Uuid, String, String)> {
        let mut out = Vec::new();
        for (k, ws) in &self.writers {
            if ws.len() > MAX_WRITERS {
                continue;
            }
            let Some(rs) = self.readers.get(k) else { continue };
            for w in ws {
                for r in rs.iter().filter(|r| *r != w).take(max_readers) {
                    out.push((*w, *r, k.0.clone(), k.1.clone()));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::ObjectTouch;
    use std::path::PathBuf;

    fn func(name: &str, touches: &[(&str, &str, TouchKind)]) -> FunctionRecord {
        FunctionRecord {
            id: Uuid::new_v4(),
            file: PathBuf::from("a.c"),
            name: name.into(),
            signature: String::new(),
            params: vec![],
            return_type: String::new(),
            line_start: 1,
            line_end: 2,
            body_hash: String::new(),
            is_static: false,
            calls: vec![],
            entry: None,
            reachable: true,
            call_depth: None,
            compiled: None,
            excluded: false,
            touches: touches.iter().map(|(t, f, k)| ObjectTouch { type_name: t.to_string(), field: Some(f.to_string()), kind: *k, line: 1, callee: None }).collect(),
            arm_differences: vec![],
        }
    }

    #[test]
    fn a_reader_is_shown_the_other_functions_that_write_its_fields() {
        use TouchKind::{Read, Write};
        let mut fns = vec![
            func("halt", &[("parser", "cur", Write), ("parser", "name", Write)]),
            func("grow", &[("struct parser", "cur", Write), ("parser", "len", Write)]),
            func("next", &[("parser", "name", Read), ("parser", "cur", Read), ("parser", "cur", Write), ("parser", "len", Read), ("parser", "status", Read), ("parser", "depth", Read)]),
        ];
        // `status` is written by everything: ambient, not a producer.
        for i in 0..=MAX_WRITERS {
            fns.push(func(&format!("set{i}"), &[("parser", "status", Write)]));
        }
        let flows = FieldFlows::build(&fns);
        assert_eq!(flows.writers("struct parser", "cur"), vec!["grow", "halt", "next"]);
        assert_eq!(flows.readers("parser", "len"), vec!["next"]);
        assert_eq!(flows.fields("parser"), vec!["cur", "depth", "len", "name", "status"]);
        let got = flows.consumed_by(&fns[2], 8);
        let shown: Vec<(&str, Vec<&str>)> = got.iter().map(|f| (f.field.as_str(), f.writers.iter().map(String::as_str).collect())).collect();
        assert_eq!(shown, vec![("len", vec!["grow"]), ("cur", vec!["grow", "halt"]), ("name", vec!["halt"])], "sizing fields first, the reader itself and unwritten or ambient fields left out");
        assert_eq!(flows.consumed_by(&fns[2], 1).len(), 1);
        // The other way round: what a function writes that others count on.
        // The field only it writes comes first; one nobody else reads, or
        // that everything writes, is left out.
        let made = flows.produced_by(&fns[0], 8);
        assert_eq!(made.iter().map(|p| (p.field.as_str(), p.sole_writer, p.readers.join(","))).collect::<Vec<_>>(), vec![("name", true, "next".to_string()), ("cur", false, "next".to_string())]);
        assert!(flows.produced_by(&fns[3], 8).is_empty(), "an ambient field has no producer");
        let pairs = flows.pairs(20);
        assert!(pairs.iter().any(|(w, r, t, f)| *w == fns[0].id && *r == fns[2].id && t == "parser" && f == "cur"));
        assert!(!pairs.iter().any(|(_, _, _, f)| f == "status"));
        assert!(!pairs.iter().any(|(w, r, _, _)| w == r));
    }
}
