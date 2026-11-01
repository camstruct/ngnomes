//! Print the project key nGnomes would compute for a tree, to debug cache
//! misses: `cargo run -p ngnomes-build --example key -- DIR [IMAGE]`.
use ngnomes_core::config::SandboxConfig;
use ngnomes_core::scope::{ScanKind, ScanScope, TargetAuthorization};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = std::path::PathBuf::from(args.get(1).map(String::as_str).unwrap_or("."));
    let root = std::fs::canonicalize(&root).unwrap_or(root);
    let mut cfg = SandboxConfig::default();
    if let Some(img) = args.get(2) {
        cfg.image = img.clone();
    }
    let scope = ScanScope { root: root.clone(), kind: ScanKind::Full, authorization: TargetAuthorization { operator: "x".into(), authorized: true, basis: "debug".into(), coordinated_disclosure: true } };
    let inv = ngnomes_orchestrator::inventory::resolve(&scope).expect("inventory");
    let fp = ngnomes_build::layer::env_fingerprint(&cfg);
    let key = ngnomes_build::project_key(&root, &inv, &fp).expect("key");
    println!("name: {}\nfingerprint: {}\nbuild files: {:?}\ncontent_hash: {}", key.name, fp, inv.build_files, key.content_hash);
}
