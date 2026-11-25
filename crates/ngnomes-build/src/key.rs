//! Project-key derivation: name + content hash of the build-relevant inputs.

use std::path::Path;

use ngnomes_core::domain::{ProjectKey, SourceInventory};
use ngnomes_core::error::Result;
use sha2::{Digest, Sha256};

/// Generated configuration files that shape a build but are not tracked
/// build files (ignored or hidden), hashed when present at the root.
const GENERATED_CONFIGS: &[&str] = &[".config", "config.status", "CMakeCache.txt", "config.h", "Makefile.config", "site.cfg"];

/// Derive the key for `root` from the inventory's build files and the
/// environment the build runs in.
///
/// The hash covers each build file's relative path and contents in sorted
/// order, any generated config at the root, and `env_fingerprint` (sandbox
/// backend, base image, mount mode). Source edits that leave the build
/// untouched keep the cached profile valid; a changed build setup or a
/// changed environment yields a new key. With no build files at all, the
/// hash covers the sorted source paths so different projects still differ.
pub fn project_key(root: &Path, inventory: &SourceInventory, env_fingerprint: &str) -> Result<ProjectKey> {
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("project")
        .to_string();

    let mut hasher = Sha256::new();
    hasher.update(b"env:");
    hasher.update(env_fingerprint.as_bytes());
    hasher.update(b"\n");
    for name in GENERATED_CONFIGS {
        if let Ok(bytes) = std::fs::read(root.join(name)) {
            hasher.update(b"generated:");
            hasher.update(name.as_bytes());
            hasher.update(b"\0");
            hasher.update(&bytes);
            hasher.update(b"\0");
        }
    }
    if inventory.build_files.is_empty() {
        hasher.update(b"sources-only\n");
        for p in &inventory.sources {
            hasher.update(p.to_string_lossy().as_bytes());
            hasher.update(b"\n");
        }
    } else {
        for rel in &inventory.build_files {
            hasher.update(rel.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            let bytes = std::fs::read(root.join(rel))?;
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
            hasher.update(b"\0");
        }
    }
    let content_hash = format!("{:x}", hasher.finalize());
    Ok(ProjectKey { name, content_hash })
}

/// The validated build profile a scan of `root` reads, among those for
/// which `wanted` holds: the one of its own project key (`project_key` of
/// its inventory in this environment), else the most recent of an earlier
/// version of the same project (the same key name). Never another
/// project's, whichever was made last in a data directory several share.
pub fn scan_profile(store: &dyn ngnomes_store::Store, root: &Path, inventory: &SourceInventory, sandbox: &ngnomes_core::config::SandboxConfig, wanted: impl Fn(&ngnomes_core::domain::BuildProfile) -> bool) -> Result<Option<ngnomes_core::domain::BuildProfile>> {
    let key = project_key(root, inventory, &crate::layer::env_fingerprint(sandbox))?;
    if let Some(own) = store.build_profile(&key)?.filter(|p| p.validated && wanted(p)) {
        return Ok(Some(own));
    }
    Ok(store.build_profiles()?.into_iter().filter(|p| p.validated && p.key.name == key.name && wanted(p)).max_by_key(|p| p.created_at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("ngnomes-key-{}", uuid_like()));
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn uuid_like() -> u128 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() ^ (std::process::id() as u128) << 64
    }

    #[test]
    fn key_changes_with_build_files_but_not_with_sources() {
        let root = tmp();
        fs::write(root.join("Makefile"), "all:\n\ttrue\n").unwrap();
        fs::write(root.join("a.c"), "int a;").unwrap();
        let inv = SourceInventory {
            sources: vec![PathBuf::from("a.c")],
            build_files: vec![PathBuf::from("Makefile")],
            evidence: vec![],
            total_bytes: 6,
            ..Default::default()
        };
        let k1 = project_key(&root, &inv, "docker|ubuntu:24.04|copy").unwrap();
        assert_eq!(k1.name, root.file_name().unwrap().to_str().unwrap());

        fs::write(root.join("a.c"), "int a = 1;").unwrap();
        assert_eq!(project_key(&root, &inv, "docker|ubuntu:24.04|copy").unwrap(), k1, "source edits keep the key");

        assert_ne!(project_key(&root, &inv, "docker|debian:12|copy").unwrap(), k1, "environment changes the key");

        fs::write(root.join(".config"), "CONFIG_FOO=y\n").unwrap();
        let k_cfg = project_key(&root, &inv, "docker|ubuntu:24.04|copy").unwrap();
        assert_ne!(k_cfg, k1, "a generated .config changes the key");
        fs::remove_file(root.join(".config")).unwrap();

        fs::write(root.join("Makefile"), "all:\n\tfalse\n").unwrap();
        assert_ne!(project_key(&root, &inv, "docker|ubuntu:24.04|copy").unwrap(), k1, "build edits change the key");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn sources_only_projects_still_get_distinct_keys() {
        let root = tmp();
        let a = SourceInventory { sources: vec![PathBuf::from("a.c")], ..Default::default() };
        let b = SourceInventory { sources: vec![PathBuf::from("b.c")], ..Default::default() };
        assert_ne!(project_key(&root, &a, "e").unwrap(), project_key(&root, &b, "e").unwrap());
        fs::remove_dir_all(&root).ok();
    }
}
