//! The facts pass reads this project's compile database, by its project
//! key, whichever profile of a shared data directory was made last.

use std::path::Path;
use std::sync::Arc;

use ngnomes_core::config::Config;
use ngnomes_core::domain::{BuildProfile, ProjectKey};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_orchestrator::LayerContext;
use ngnomes_sandbox::{ScriptedProvider, ScriptedSandbox};
use ngnomes_store::{MemoryStore, Store};

fn profile(key: ProjectKey, created_at: i64, db: &Path, image: &str) -> BuildProfile {
    let mut p = BuildProfile::empty(key);
    (p.validated, p.created_at, p.compile_db_export, p.image) = (true, created_at, Some(db.to_path_buf()), Some(image.into()));
    p
}

/// The functions the facts found, with whether the build compiles each,
/// the images clang ran in, and the facts pass's note.
async fn facts_of(root: &Path, profiles: &[BuildProfile]) -> (Vec<(String, Option<bool>)>, Vec<String>, String) {
    let store = Arc::new(MemoryStore::new());
    for p in profiles {
        store.put_build_profile(p.clone()).unwrap();
    }
    let sb = Arc::new(ScriptedSandbox::new());
    let provider = Arc::new(ScriptedProvider::new(sb.clone()));
    let scope = ScanScope { root: root.to_path_buf(), kind: ScanKind::Full, operator: "t".into() };
    let inventory = ngnomes_orchestrator::inventory::resolve(&scope).unwrap();
    let ctx = LayerContext::new(uuid::Uuid::new_v4(), scope, Arc::new(Config::default()), store, Arc::new(ngnomes_llm::UnavailableProvider::new("none")), provider.clone());
    let (facts, clang) = ngnomes_context::facts::run(&ctx, &inventory).await.unwrap();
    let mut fs: Vec<(String, Option<bool>)> = facts.functions.iter().map(|f| (f.name.clone(), f.compiled)).collect();
    fs.sort();
    (fs, provider.specs().iter().filter_map(|s| s.image.clone()).collect(), clang.note)
}

#[tokio::test]
async fn the_facts_pass_reads_this_projects_compile_database() {
    let base = std::env::temp_dir().join(format!("ngnomes-facts-profile-{}", uuid::Uuid::new_v4()));
    let a = base.join("proja");
    std::fs::create_dir_all(a.join("src")).unwrap();
    std::fs::write(a.join("Makefile"), "all:\n").unwrap();
    std::fs::write(a.join("src/a.c"), "int a_fn(void) { return 1; }\n").unwrap();
    std::fs::write(a.join("src/util.c"), "int util_fn(int x) { return x + 1; }\n").unwrap();
    let db_a = base.join("a.json");
    std::fs::write(&db_a, r#"[{"directory":"/work","file":"src/a.c","command":"cc -DPROJ_A -c src/a.c"},{"directory":"/work","file":"src/util.c","command":"cc -DPROJ_A -c src/util.c"}]"#).unwrap();
    let db_b = base.join("b.json");
    std::fs::write(&db_b, r#"[{"directory":"/work","file":"src/util.c","command":"cc -DPROJ_B_ONLY -c src/util.c"},{"directory":"/work","file":"lib/b.c","command":"cc -c lib/b.c"}]"#).unwrap();
    let scope = ScanScope { root: a.clone(), kind: ScanKind::Full, operator: "t".into() };
    let inventory = ngnomes_orchestrator::inventory::resolve(&scope).unwrap();
    let key = ngnomes_build::project_key(&a, &inventory, &ngnomes_build::layer::env_fingerprint(&Config::default().sandbox)).unwrap();
    let own = profile(key.clone(), 1_000, &db_a, "ngnomes/proja:aaaaaaaaaaaa");
    // Another project of the same data directory, built later.
    let other = profile(ProjectKey { name: "projb".into(), content_hash: "b".repeat(64) }, 2_000, &db_b, "ngnomes/projb:bbbbbbbbbbbb");
    let compiled = vec![("a_fn".to_string(), Some(true)), ("util_fn".to_string(), Some(true))];
    let (alone, images, _) = facts_of(&a, std::slice::from_ref(&own)).await;
    assert_eq!((alone, images.iter().all(|i| i.contains("proja"))), (compiled.clone(), true));
    let (shared, images, note) = facts_of(&a, &[own.clone(), other.clone()]).await;
    assert_eq!(shared, compiled, "{note}");
    assert!(!images.iter().any(|i| i.contains("projb")), "{images:?}");
    assert!(note.contains(&format!("compile database of profile proja:{}", &key.content_hash[..12])), "{note}");
    // An earlier version of this project (a build file changed since): its own database, never the other project's.
    let earlier = profile(ProjectKey { name: key.name.clone(), content_hash: "e".repeat(64) }, 500, &db_a, "ngnomes/proja:eeeeeeeeeeee");
    let (_, images, note) = facts_of(&a, &[earlier, other]).await;
    assert!(images.iter().all(|i| i.contains("proja")) && note.contains("profile proja:eeeeeeeeeeee"), "{images:?} / {note}");
    std::fs::remove_dir_all(&base).ok();
}
