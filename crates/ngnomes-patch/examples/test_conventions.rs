//! Study the test conventions of a scanned tree outside a scan, and show
//! how the project's suite would run in its sanitizer images. The record
//! lands in the tree's cache, so the next patch layer reuses it.
//!
//!   cargo run -p ngnomes-patch --example test_conventions -- DIR SCAN_ID [PROVIDER]
//!
//! DIR is the scanned tree, SCAN_ID one of its scans (for the inventory
//! and the build profile), PROVIDER overrides the configured provider.
//! `--suite-only` skips the model and only measures the suite;
//! `--no-suite` skips the measurement.

use std::path::PathBuf;
use std::sync::Arc;

use ngnomes_core::config::{Config, Provider};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_orchestrator::LayerContext;
use ngnomes_patch::{prompts, suite, testing};
use ngnomes_repro::sanitize::Variant;
use ngnomes_store::{FileStore, Store};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let suite_only = args.iter().any(|a| a == "--suite-only");
    let no_suite = args.iter().any(|a| a == "--no-suite");
    args.retain(|a| a != "--suite-only" && a != "--no-suite");
    let [dir, scan, rest @ ..] = args.as_slice() else {
        eprintln!("usage: test_conventions DIR SCAN_ID [PROVIDER] [--suite-only | --no-suite]");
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
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, operator: std::env::var("USER").unwrap_or_else(|_| "operator".into()) };
    let ctx = LayerContext::new(scan, scope, Arc::new(config), Arc::clone(&store), llm, sandboxes);

    let mut plans = Vec::new();
    for variant in [Variant::AddressUndefined, Variant::Thread].into_iter().filter(|_| !no_suite) {
        let Some(image) = profile.sanitized_images.get(variant.name()) else { continue };
        let plan = ngnomes_repro::sanitize::plan(&profile, variant, coverage);
        let chosen = suite::plan(&ctx, &profile, &plan, variant, image, &inventory.sources).await?;
        println!("suite in {} containers: {}", variant.name(), chosen.describe());
        plans.push(chosen);
    }
    if suite_only {
        return Ok(());
    }

    // Where the scan's reproduced defects are.
    let candidates = store.candidates(scan)?;
    let mut areas: Vec<String> = store.reproducers(scan)?.iter().filter(|r| r.reproduced()).filter_map(|r| candidates.iter().find(|c| c.id == r.candidate)).map(|c| c.primary_location.file.to_string_lossy().into_owned()).collect();
    areas.sort();
    areas.dedup();
    let (record, cached) = testing::ensure(&ctx, &inventory, &profile, &areas).await?;
    println!("\ntest conventions {} for tree {}:\n{}", if cached { "cached" } else { "mined" }, &record.tree_hash[..12.min(record.tree_hash.len())], serde_json::to_string_pretty(&record)?);
    let used = ctx.tokens_used();
    println!("\ntokens: {used:?}");
    println!("\n--- as the patch agent reads it ---\n{}", prompts::tests_summary(&record, &plans.first().cloned().unwrap_or_default(), record.known()));
    Ok(())
}
