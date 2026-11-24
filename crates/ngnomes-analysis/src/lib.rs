//! # ngnomes-analysis — static facts for Layer 2
//!
//! Parses every in-scope C/C++ file with tree-sitter and produces the facts
//! the model is **not** allowed to invent: function definitions, type
//! definitions, the call graph (name-resolved against the project's own
//! definitions), entry points, reachability from them, every place a
//! function touches a value of some struct type (the raw material for the
//! object-lifespan analysis), and the calls one arm of a dispatch makes
//! under a test of a member that a sibling arm makes without one.
//!
//! No model is involved anywhere in this crate. Accuracy is "syntactic":
//! macros are not expanded and overloads are resolved by name, which is why
//! the compile database from Layer 1 is used to mark which files are really
//! compiled and why a clang-backed resolver is the planned upgrade.

pub mod arms;
pub mod flows;
pub mod clang;
pub mod entry;
pub mod extract;
pub mod fallback;
pub mod graph;
pub mod objects;
pub mod parse;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use ngnomes_core::domain::{CallEdge, FunctionRecord, SharedObject, SourceInventory, TypeRecord};
use ngnomes_core::error::Result;

/// Everything the facts pass knows about a project.
#[derive(Debug, Default)]
pub struct Facts {
    pub functions: Vec<FunctionRecord>,
    pub types: Vec<TypeRecord>,
    pub call_edges: Vec<CallEdge>,
    pub objects: Vec<SharedObject>,
    /// `typedef struct foo foo_t` style aliases, alias → underlying name.
    pub typedef_aliases: std::collections::HashMap<String, String>,
    /// Every name the tree's typedefs declare, one per declarator, in the
    /// order the files are read: the type names the tree gives itself.
    pub typedefs: Vec<ngnomes_core::domain::TypedefRecord>,
    /// Files that failed to read or parse, with the reason.
    pub problems: Vec<(PathBuf, String)>,
    pub files_parsed: usize,
    /// Definitions recovered by the macro-tolerant scanner because the
    /// grammar missed them.
    pub recovered_functions: usize,
    /// Function prototypes seen per header (public-API detection).
    pub declarations: extract::Declarations,
    /// Identifiers each function references outside a call position (its
    /// own parameters, locals and macro-like names excluded): candidates
    /// for address-taken functions and function-pointer tables.
    pub refs: std::collections::HashMap<uuid::Uuid, Vec<String>>,
    /// File-scope initializers, `(file, variable)` → identifiers in the
    /// value: the dispatch tables address-taken functions live in.
    pub tables: std::collections::HashMap<(PathBuf, String), Vec<String>>,
    /// Member accesses more than one step deep (`a->b.c`), per function,
    /// as extraction saw them. Which struct `c` belongs to is known only
    /// once every file's types are: `finalize` turns each into a touch.
    pub chains: std::collections::HashMap<uuid::Uuid, Vec<extract::Chain>>,
    /// Other names a definition is known by: what clang calls a function
    /// stamped out under a name macro (`normal_scanLt` → the record for
    /// `PREFIX(scanLt)`).
    pub name_aliases: std::collections::HashMap<String, uuid::Uuid>,
    /// Per function, the dispatches extraction read in which two arms
    /// call one callee. Which struct a tested member belongs to, and which
    /// callees format a message or are macros that compute a value, are
    /// known only once every file is read: `finalize` turns each into the
    /// function's arm differences.
    pub arms: std::collections::HashMap<uuid::Uuid, arms::FunctionArms>,
    /// What the tree's files say of the names they call (`arms::Callees`).
    pub callees: arms::Callees,
}

impl Facts {
    pub fn unresolved_calls(&self) -> usize {
        self.call_edges.iter().filter(|e| e.to.is_none()).count()
    }
    pub fn entry_points(&self) -> impl Iterator<Item = &FunctionRecord> {
        self.functions.iter().filter(|f| f.entry.is_some())
    }
    pub fn reachable(&self) -> impl Iterator<Item = &FunctionRecord> {
        self.functions.iter().filter(|f| f.reachable)
    }
}

/// The id of a function definition, derived from where it is: the same
/// definition gets the same id every time the facts pass runs, so a
/// re-run of the pass on a scan keeps the ids candidates, units and
/// reproducers already refer to.
pub fn function_id(file: &Path, name: &str, line_start: u32) -> uuid::Uuid {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(file.to_string_lossy().as_bytes());
    h.update([0]);
    h.update(name.as_bytes());
    h.update([0]);
    h.update(line_start.to_le_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&h.finalize()[..16]);
    uuid::Builder::from_sha1_bytes(bytes).into_uuid()
}

/// Inputs to the facts pass beyond the inventory.
#[derive(Debug, Default, Clone)]
pub struct FactsOptions {
    /// Function names the operator declared as entry points.
    pub hint_entries: Vec<String>,
    /// Files present in the compile database (relative paths); `None` when
    /// no database is available.
    pub compiled_files: Option<HashSet<PathBuf>>,
}

/// Run the whole facts pass over the inventory's sources.
pub fn extract(root: &Path, inventory: &SourceInventory, opts: &FactsOptions) -> Result<Facts> {
    let mut facts = extract_raw(root, inventory)?;
    finalize(&mut facts, inventory, opts);
    Ok(facts)
}

/// Tree-sitter extraction only (unresolved); merge clang facts in between
/// this and [`finalize`].
pub fn extract_raw(root: &Path, inventory: &SourceInventory) -> Result<Facts> {
    extract::extract_all(root, &inventory.sources)
}

/// Arm differences, entry points, call resolution, reachability,
/// compiled marks, objects.
pub fn finalize(facts: &mut Facts, inventory: &SourceInventory, opts: &FactsOptions) {
    // First, so that what extraction read for them is dropped before the
    // call graph is built: they need the tree's types and macros only.
    arms::record(facts);
    entry::mark_entry_points(facts, &inventory.sources, &opts.hint_entries);
    graph::resolve_calls(facts);
    graph::mark_reachability(facts);
    if let Some(compiled) = &opts.compiled_files {
        for f in &mut facts.functions {
            if f.compiled != Some(true) && !f.excluded {
                f.compiled = Some(compiled.contains(&f.file));
            }
        }
    }
    extract::resolve_chains(facts);
    extract::name_types(facts);
    objects::build_objects(facts);
}
