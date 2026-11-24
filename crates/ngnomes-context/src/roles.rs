//! Pass 7: API roles. Which functions allocate and which release memory
//! in *this* project and in the libraries it calls. A fixed list knows
//! `malloc` and `free`; it does not know `curlx_free`, `xmlFree` or
//! `X509_free`, and a hunter that cannot tell a release from an ordinary
//! call misses the lifetime defects behind it.
//!
//! Two sources, neither of them invented:
//!
//! * a name with no definition in the facts (a library function or a
//!   macro) gets its role from its name alone;
//! * a function of the tree is *proposed* by the model, one small batch
//!   per call, and kept only if the facts agree: the parameter it is said
//!   to release exists and is a pointer, and its calls reach an allocator
//!   or a deallocator. A claim the facts contradict is counted and dropped.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_analysis::Facts;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{ApiRole, FunctionRecord, RoleKind, RoleSource};
use ngnomes_core::error::Result;
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::LayerContext;
use serde::{Deserialize, Serialize};

use crate::prompts::ROLES_SYSTEM;
use crate::sources::{cap, SourceCache};

/// Call depth searched for a base allocator or deallocator.
const REACH_DEPTH: usize = 3;
/// Functions per model call: few enough that none is skipped.
const BATCH: usize = 8;
/// Source lines of a function shown to the model.
const MAX_LINES: usize = 60;

fn words(name: &str) -> Vec<String> {
    let mut spaced = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            spaced.push('_');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        spaced.push(c.to_ascii_lowercase());
    }
    spaced.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_string).collect()
}

/// A name that releases memory: `free`, `curlx_free`, `xmlFree`,
/// `BIO_free_all`, `g_object_unref`. Locks have their own vocabulary.
pub fn releases_by_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    if ["mutex", "lock", "cond", "sem_", "thread"].iter().any(|w| l.contains(w)) {
        return false;
    }
    l.ends_with("free") || l.contains("_free") || l.contains("free_") || ["_destroy", "_release", "_unref", "_delete", "_dealloc"].iter().any(|s| l.ends_with(s))
}

/// A name that allocates: `malloc`, `xmlMalloc`, `OPENSSL_zalloc`,
/// `curlx_strdup`, `BIO_new`.
pub fn allocates_by_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    if l.contains("dealloc") || l.contains("thread") || releases_by_name(name) {
        return false;
    }
    l.contains("alloc") || ["strdup", "strndup", "memdup", "_dup", "_new", "_create"].iter().any(|s| l.ends_with(s))
}

/// Words in a function's own name that say it lets go of something.
const RELEASE_WORDS: &[&str] = &["free", "destroy", "cleanup", "clear", "close", "release", "delete", "done", "reset", "discard", "remove", "unref", "kill", "purge", "deinit", "fini", "term", "shutdown", "drop", "del", "dispose"];

fn named_as_release(name: &str) -> bool {
    words(name).iter().any(|w| RELEASE_WORDS.contains(&w.as_str()) || w.starts_with("free") || w.ends_with("free"))
}

fn pointer_params(f: &FunctionRecord) -> Vec<&str> {
    f.params.iter().filter(|p| p.type_text.contains('*')).map(|p| p.name.as_str()).filter(|n| !n.is_empty()).collect()
}

fn returns_pointer(f: &FunctionRecord) -> bool {
    f.return_type.contains('*') || f.signature.split(f.name.as_str()).next().map(|head| head.contains('*')).unwrap_or(false)
}

/// The static side: who is defined, and what each definition can reach.
pub struct Index<'a> {
    by_name: HashMap<&'a str, Vec<&'a FunctionRecord>>,
}

impl<'a> Index<'a> {
    pub fn new(facts: &'a Facts) -> Self {
        let mut by_name: HashMap<&str, Vec<&FunctionRecord>> = HashMap::new();
        for f in &facts.functions {
            by_name.entry(f.name.as_str()).or_default().push(f);
        }
        Self { by_name }
    }

    fn defined(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    /// Whether `f`'s calls reach, within a few levels, an undefined name
    /// that `base` accepts.
    fn reaches(&self, f: &FunctionRecord, base: fn(&str) -> bool) -> bool {
        let mut seen: BTreeSet<uuid::Uuid> = BTreeSet::from([f.id]);
        let mut level = vec![f];
        for _ in 0..REACH_DEPTH {
            let mut next = Vec::new();
            for g in level {
                for c in &g.calls {
                    if !self.defined(c) {
                        if base(c) {
                            return true;
                        }
                        continue;
                    }
                    for h in &self.by_name[c.as_str()] {
                        if seen.insert(h.id) {
                            next.push(*h);
                        }
                    }
                }
            }
            level = next;
        }
        false
    }

    pub fn may_release(&self, f: &FunctionRecord) -> bool {
        !pointer_params(f).is_empty() && self.reaches(f, releases_by_name)
    }

    pub fn may_allocate(&self, f: &FunctionRecord) -> bool {
        returns_pointer(f) && self.reaches(f, allocates_by_name)
    }
}

/// Roles of the names the tree calls and does not define, by name alone.
pub fn external_roles(facts: &Facts) -> Vec<ApiRole> {
    let index = Index::new(facts);
    let mut names: BTreeSet<&str> = BTreeSet::new();
    for f in &facts.functions {
        for c in &f.calls {
            if !index.defined(c) {
                names.insert(c.as_str());
            }
        }
    }
    names
        .into_iter()
        .filter_map(|n| {
            let kind = if releases_by_name(n) {
                RoleKind::Deallocator
            } else if allocates_by_name(n) {
                RoleKind::Allocator
            } else {
                return None;
            };
            Some(ApiRole { name: n.to_string(), function: None, kind, param: None, may_return_null: kind == RoleKind::Allocator, source: RoleSource::Name, note: String::new() })
        })
        .collect()
}

/// Functions of the tree worth asking the model about: named as a release
/// and able to reach one, or returning a pointer and able to reach an
/// allocation.
pub fn candidates<'a>(facts: &'a Facts, index: &Index<'a>, in_scope: &BTreeSet<PathBuf>) -> Vec<&'a FunctionRecord> {
    facts
        .functions
        .iter()
        .filter(|f| !f.excluded && in_scope.contains(&f.file))
        .filter(|f| (named_as_release(&f.name) && index.may_release(f)) || index.may_allocate(f))
        .collect()
}

/// What the model said about one function.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Claim {
    #[serde(deserialize_with = "crate::sources::flex_string")]
    pub name: String,
    #[serde(deserialize_with = "crate::sources::flex_string")]
    pub role: String,
    #[serde(deserialize_with = "crate::sources::flex_string")]
    pub param: String,
    pub may_return_null: bool,
    #[serde(deserialize_with = "crate::sources::flex_string")]
    pub note: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ClaimsJson {
    roles: Vec<Claim>,
}

/// A claim against the facts: the role it becomes, nothing when the model
/// says the function has none, or why the facts refuse it.
pub fn check(claim: &Claim, f: &FunctionRecord, index: &Index) -> std::result::Result<Option<ApiRole>, String> {
    let role = |kind, param: Option<String>| ApiRole { name: f.name.clone(), function: Some(f.id), kind, param, may_return_null: kind == RoleKind::Allocator && claim.may_return_null, source: RoleSource::Model, note: cap(claim.note.trim(), 200) };
    match claim.role.trim().to_ascii_lowercase().as_str() {
        "allocator" => {
            if !index.may_allocate(f) {
                return Err(format!("{}: said to allocate, but it returns no pointer or its calls reach no allocator", f.name));
            }
            Ok(Some(role(RoleKind::Allocator, None)))
        }
        kind @ ("deallocator" | "clears") => {
            if !index.may_release(f) {
                return Err(format!("{}: said to release memory, but its calls reach no deallocator", f.name));
            }
            let pointers = pointer_params(f);
            let wanted = claim.param.trim().trim_start_matches('*').trim();
            let param = match pointers.iter().find(|p| **p == wanted) {
                Some(p) => (*p).to_string(),
                None if wanted.is_empty() && pointers.len() == 1 => pointers[0].to_string(),
                None => return Err(format!("{}: said to release `{}`, which is not a pointer parameter of it", f.name, claim.param.trim())),
            };
            Ok(Some(role(if kind == "clears" { RoleKind::Clears } else { RoleKind::Deallocator }, Some(param))))
        }
        _ => Ok(None),
    }
}

#[derive(Debug, Default)]
pub struct RolesOutcome {
    pub roles: Vec<ApiRole>,
    pub by_name: usize,
    pub asked: usize,
    pub cached: usize,
    /// Claims the facts contradicted.
    pub refused: usize,
    pub calls: u32,
    pub model_off: Option<String>,
}

impl RolesOutcome {
    pub fn summary(&self) -> String {
        let count = |k: RoleKind| self.roles.iter().filter(|r| r.kind == k && r.source == RoleSource::Model).count();
        format!(
            "api roles: {} by name, {} of {} project function(s) ({} allocate, {} release, {} clear; {} cached, {} refused by the facts)",
            self.by_name,
            self.roles.len() - self.by_name,
            self.asked,
            count(RoleKind::Allocator),
            count(RoleKind::Deallocator),
            count(RoleKind::Clears),
            self.cached,
            self.refused
        )
    }
}

fn cache_path(ctx: &LayerContext, f: &FunctionRecord) -> PathBuf {
    ctx.config.data_dir_for(&ctx.scope.root).join("cache").join("roles").join(format!("{}.json", f.body_hash))
}

fn cached(ctx: &LayerContext, f: &FunctionRecord) -> Option<Claim> {
    if f.body_hash.is_empty() {
        return None;
    }
    serde_json::from_slice(&std::fs::read(cache_path(ctx, f)).ok()?).ok()
}

fn remember(ctx: &LayerContext, f: &FunctionRecord, claim: &Claim) {
    if f.body_hash.is_empty() {
        return;
    }
    let path = cache_path(ctx, f);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(bytes) = serde_json::to_vec(claim) {
        let _ = std::fs::write(path, bytes);
    }
}

fn batch_prompt(sources: &SourceCache, batch: &[&FunctionRecord]) -> String {
    let mut p = String::from("Functions to classify:\n");
    for f in batch {
        let body: Vec<String> = sources.function(f).lines().take(MAX_LINES).map(str::to_string).collect();
        p.push_str(&format!("\n### {} ({})\n{}\n", f.name, f.file.display(), body.join("\n")));
    }
    p.push_str(&format!("\nAnswer for exactly these names: {}", batch.iter().map(|f| f.name.as_str()).collect::<Vec<_>>().join(", ")));
    p
}

/// Compute the roles and store them. `with_model` off (or a provider that
/// fails) leaves the roles known by name.
pub async fn run(ctx: &LayerContext, facts: &Arc<Facts>, sources: &Arc<SourceCache>, in_scope: &BTreeSet<PathBuf>, with_model: bool) -> Result<RolesOutcome> {
    let mut out = RolesOutcome { roles: external_roles(facts), ..Default::default() };
    out.by_name = out.roles.len();
    let index = Index::new(facts);
    let wanted = candidates(facts, &index, in_scope);
    out.asked = wanted.len();

    let mut claims: BTreeMap<uuid::Uuid, Claim> = BTreeMap::new();
    let mut ask: Vec<&FunctionRecord> = Vec::new();
    for f in &wanted {
        match cached(ctx, f) {
            Some(c) => {
                out.cached += 1;
                claims.insert(f.id, c);
            }
            None => ask.push(f),
        }
    }

    if with_model && !ask.is_empty() {
        let batches: Vec<Vec<uuid::Uuid>> = ask.chunks(BATCH).map(|b| b.iter().map(|f| f.id).collect()).collect();
        let pool = ctx.pool("api roles");
        let (ctx2, facts2, sources2) = (ctx.clone(), Arc::clone(facts), Arc::clone(sources));
        let results = pool
            .run_all(batches, move |ids| {
                let (ctx, facts, sources) = (ctx2.clone(), Arc::clone(&facts2), Arc::clone(&sources2));
                async move {
                    let batch: Vec<&FunctionRecord> = facts.functions.iter().filter(|f| ids.contains(&f.id)).collect();
                    let req = ChatRequest::new(vec![ChatMessage::system(ROLES_SYSTEM), ChatMessage::user(batch_prompt(&sources, &batch))]).expect_json();
                    let resp = ctx.complete_tier(Tier::Cheap, req).await?;
                    let parsed: ClaimsJson = resp.json().unwrap_or_default();
                    let mut found = Vec::new();
                    for f in batch {
                        // A name the model left out has no role: asked once.
                        let claim = parsed.roles.iter().find(|c| c.name.trim() == f.name).cloned().unwrap_or_else(|| Claim { name: f.name.clone(), role: "none".into(), ..Default::default() });
                        remember(&ctx, f, &claim);
                        found.push((f.id, claim));
                    }
                    Ok(found)
                }
            })
            .await;
        for r in results {
            match r {
                Ok(found) => {
                    out.calls += 1;
                    claims.extend(found);
                }
                Err(e) => match crate::model_gate(&e) {
                    Some(reason) => out.model_off = Some(reason),
                    None if matches!(e, ngnomes_core::error::Error::Cancelled) => {}
                    None => return Err(e),
                },
            }
        }
    }

    for f in &wanted {
        let Some(claim) = claims.get(&f.id) else { continue };
        match check(claim, f, &index) {
            Ok(Some(role)) => out.roles.push(role),
            Ok(None) => {}
            Err(_) => out.refused += 1,
        }
    }
    out.roles.sort_by(|a, b| a.name.cmp(&b.name).then(a.kind.cmp(&b.kind)));
    out.roles.dedup_by(|a, b| a.name == b.name && a.kind == b.kind);
    ctx.store.put_api_roles(ctx.scan, out.roles.clone())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::Param;
    use uuid::Uuid;

    fn func(name: &str, signature: &str, params: &[(&str, &str)], calls: &[&str]) -> FunctionRecord {
        FunctionRecord {
            id: Uuid::new_v4(),
            file: PathBuf::from("lib/a.c"),
            name: name.into(),
            signature: signature.into(),
            params: params.iter().map(|(n, t)| Param { name: n.to_string(), type_text: t.to_string() }).collect(),
            return_type: signature.split_whitespace().next().unwrap_or("").into(),
            line_start: 1,
            line_end: 9,
            body_hash: name.into(),
            is_static: false,
            calls: calls.iter().map(|s| s.to_string()).collect(),
            entry: None,
            reachable: true,
            call_depth: None,
            compiled: None,
            excluded: false,
            touches: vec![],
            arm_differences: vec![],
        }
    }

    fn facts() -> Facts {
        Facts {
            functions: vec![
                func("freecookie", "static void freecookie(struct Cookie *co)", &[("co", "struct Cookie *co")], &["curlx_free"]),
                func("cookie_cleanup", "void cookie_cleanup(struct jar *ci)", &[("ci", "struct jar *ci")], &["freecookie"]),
                func("cookiedup", "static struct Cookie *cookiedup(const struct Cookie *src)", &[("src", "const struct Cookie *src")], &["curlx_calloc", "curlx_strdup", "freecookie"]),
                func("cookie_reset_count", "void cookie_reset_count(struct jar *ci)", &[("ci", "struct jar *ci")], &["memset"]),
                func("parse", "int parse(struct jar *ci, const char *s)", &[("ci", "struct jar *ci"), ("s", "const char *s")], &["cookiedup", "freecookie", "X509_free", "Curl_mutex_release", "pthread_create"]),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn names_say_what_a_library_function_does_with_memory() {
        for n in ["free", "curlx_free", "Curl_safefree", "xmlFree", "X509_free", "BIO_free_all", "ldap_memfree", "g_object_unref", "ares_destroy"] {
            assert!(releases_by_name(n), "{n}");
            assert!(!allocates_by_name(n), "{n}");
        }
        for n in ["malloc", "xmlMalloc", "OPENSSL_zalloc", "curlx_strdup", "BIO_new", "realloc", "Curl_memdup"] {
            assert!(allocates_by_name(n), "{n}");
        }
        for n in ["Curl_mutex_release", "pthread_mutex_destroy", "pthread_create", "memcpy", "Curl_cookie_add", "renew"] {
            assert!(!releases_by_name(n) && !allocates_by_name(n), "{n}");
        }
        let f = facts();
        let ext: Vec<(String, RoleKind)> = external_roles(&f).into_iter().map(|r| (r.name, r.kind)).collect();
        assert_eq!(ext, vec![("X509_free".to_string(), RoleKind::Deallocator), ("curlx_calloc".into(), RoleKind::Allocator), ("curlx_free".into(), RoleKind::Deallocator), ("curlx_strdup".into(), RoleKind::Allocator)]);
    }

    #[test]
    fn candidates_are_named_releases_and_pointer_returning_allocations() {
        let f = facts();
        let index = Index::new(&f);
        let scope: BTreeSet<PathBuf> = BTreeSet::from([PathBuf::from("lib/a.c")]);
        let names: Vec<&str> = candidates(&f, &index, &scope).iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["freecookie", "cookie_cleanup", "cookiedup"], "`parse` frees on the way but is not a release; `cookie_reset_count` reaches no deallocator");
        assert!(candidates(&f, &index, &BTreeSet::new()).is_empty(), "out of scope");
    }

    #[test]
    fn a_claim_stands_only_where_the_facts_agree() {
        let f = facts();
        let index = Index::new(&f);
        let get = |n: &str| f.functions.iter().find(|x| x.name == n).unwrap();
        let claim = |role: &str, param: &str| Claim { name: String::new(), role: role.into(), param: param.into(), may_return_null: true, note: "n".into() };

        let r = check(&claim("deallocator", "co"), get("freecookie"), &index).unwrap().unwrap();
        assert_eq!((r.kind, r.param.as_deref(), r.source), (RoleKind::Deallocator, Some("co"), RoleSource::Model));
        assert!(!r.may_return_null, "only an allocator can return NULL");
        assert_eq!(r.describe(), "freecookie: releases co; the pointer dangles afterwards");
        // The only pointer parameter is the one meant when none is named.
        assert_eq!(check(&claim("clears", ""), get("cookie_cleanup"), &index).unwrap().unwrap().param.as_deref(), Some("ci"));
        let a = check(&claim("allocator", ""), get("cookiedup"), &index).unwrap().unwrap();
        assert!(a.may_return_null && a.describe().contains("can return NULL"));
        assert_eq!(check(&claim("none", ""), get("parse"), &index).unwrap(), None);

        // Contradicted by the facts.
        assert!(check(&claim("deallocator", "len"), get("freecookie"), &index).unwrap_err().contains("not a pointer parameter"));
        assert!(check(&claim("deallocator", ""), get("parse"), &index).is_err(), "two pointer parameters and none named");
        assert!(check(&claim("deallocator", "ci"), get("cookie_reset_count"), &index).unwrap_err().contains("reach no deallocator"));
        assert!(check(&claim("allocator", ""), get("cookie_cleanup"), &index).is_err(), "returns no pointer");
    }
}
