//! Mine the project guidelines of a scanned tree outside a scan: the
//! rules its documents state, the pages they link to (when
//! `guidelines.fetch_external` is on), and its lint, tried in a container
//! from the build image and measured in each sanitizer image. The record
//! lands in the tree's cache, so the next patch layer reuses it.
//!
//!   cargo run -p ngnomes-patch --example guidelines -- DIR SCAN_ID [PROVIDER]

use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::config::{Config, Provider};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_orchestrator::LayerContext;
use ngnomes_patch::prompts;
use ngnomes_repro::sanitize::Variant;
use ngnomes_sandbox::SandboxSpec;
use ngnomes_store::{FileStore, Store};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, scan, rest @ ..] = args.as_slice() else {
        eprintln!("usage: guidelines DIR SCAN_ID [PROVIDER]");
        std::process::exit(2);
    };
    let root = std::fs::canonicalize(PathBuf::from(dir))?;
    let scan = uuid::Uuid::parse_str(scan)?;
    let mut config = Config::resolve(&root, None)?;
    if let Some(p) = rest.first() {
        config.llm.provider = Provider::parse(p).ok_or_else(|| format!("unknown provider {p}"))?;
    }
    let store: Arc<dyn Store> = Arc::new(FileStore::open(&config.data_dir_for(&root))?);
    let inventory = Arc::new(store.inventory(scan)?.ok_or("the scan has no source inventory")?);
    let key = ngnomes_build::project_key(&root, &inventory, &ngnomes_build::layer::env_fingerprint(&config.sandbox))?;
    let profile = store.build_profile(&key)?.filter(|p| p.validated).ok_or("no validated build profile for this tree")?;
    let llm = ngnomes_llm::from_config(&config.llm)?;
    let sandboxes = ngnomes_sandbox::provider_for(&config.sandbox);
    let coverage = config.reproduction.coverage;
    let timeout = config.guidelines.lint_timeout_secs;
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: std::env::var("USER").unwrap_or_else(|_| "operator".into()) };
    let ctx = LayerContext::new(scan, scope, Arc::new(config), Arc::clone(&store), llm, sandboxes);

    let sandbox = ctx.sandboxes.create(&SandboxSpec::new(root.clone(), profile.image.clone(), false, "guidelines")).await?;
    // Where the scan's reproduced defects are, and where its tests live.
    let candidates = store.candidates(scan)?;
    let mut touched: Vec<String> = store.reproducers(scan)?.iter().filter(|r| r.reproduced()).filter_map(|r| candidates.iter().find(|c| c.id == r.candidate)).map(|c| c.primary_location.file.to_string_lossy().into_owned()).collect();
    if let Some(tests) = store.test_conventions(scan)? {
        touched.extend(ngnomes_patch::touched_by_tests(&tests));
    }
    touched.sort();
    touched.dedup();
    let mined = ngnomes_guidelines::ensure(&ctx, &inventory, Some((&sandbox, &profile.plain.env)), &touched).await;
    let _ = sandbox.destroy().await;
    let (record, cached) = mined?;
    println!("guidelines {} for tree {}:\n{}", if cached { "cached" } else { "mined" }, &record.tree_hash[..12.min(record.tree_hash.len())], serde_json::to_string_pretty(&record)?);
    println!("\ntokens: {:?}", ctx.tokens_used());

    let mut first = None;
    for variant in [Variant::AddressUndefined, Variant::Thread] {
        let Some(image) = profile.sanitized_images.get(variant.name()) else { continue };
        if record.lint.is_empty() {
            break;
        }
        let plan = ngnomes_repro::sanitize::plan(&profile, variant, coverage);
        let sb = ctx.sandboxes.create(&SandboxSpec::new(root.clone(), Some(image.clone()), false, "lint-baseline")).await?;
        let lint = ngnomes_guidelines::lint::plan(sb.as_ref(), &record.lint, timeout, &plan.env).await;
        let _ = sb.destroy().await;
        let lint = lint?;
        println!("\nlint in {} containers: {}", variant.name(), lint.describe());
        for n in &lint.notes {
            println!("  {n}");
        }
        first.get_or_insert(lint);
    }
    println!("\n--- as the patch agent reads it ---\n{}", prompts::guidelines_summary(&record, &first.unwrap_or_default()));
    println!("--- as the report writer reads it ---\n{}", ngnomes_guidelines::rules_text(&record, &["report"]));
    Ok(())
}
