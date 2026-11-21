//! Evidence that a build actually built something.
//!
//! Collected by code from the sandbox after the steps exited 0. A marker
//! file is touched before the steps; afterwards everything newer than the
//! marker is what the build wrote. The compile database, if declared, is
//! read out of the sandbox and matched against the in-scope sources, and
//! can be written back as it was read ([`restore`]).

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;

use ngnomes_core::domain::{BuildEvidence, SourceInventory};
use ngnomes_core::error::Result;
use ngnomes_sandbox::{CommandOutput, ExecOptions, Sandbox, EVIDENCE_PREFIX};
use serde::Deserialize;

const MARKER: &str = "/tmp/.ngnomes-build-marker";

fn cmd(body: &str) -> String {
    format!("{EVIDENCE_PREFIX} {body}")
}

/// Touch the marker. Call right before the build steps.
pub async fn mark(sandbox: &dyn Sandbox) -> Result<()> {
    sandbox.exec(&cmd(&format!("touch {MARKER}")), &ExecOptions::timeout(30)).await?;
    Ok(())
}

/// Collect evidence after the steps succeeded, with the declared compile
/// database's bytes as the build left them, when it could be read.
pub async fn collect(
    sandbox: &dyn Sandbox,
    inventory: &SourceInventory,
    compile_commands: Option<&str>,
) -> Result<(BuildEvidence, Option<Vec<u8>>)> {
    let opts = ExecOptions::timeout(300);
    let mut ev = BuildEvidence::default();

    let objects = sandbox
        .exec(
            &cmd(&format!(
                "find . -path ./.git -prune -o -type f -newer {MARKER} \\( -name '*.o' -o -name '*.obj' -o -name '*.lo' -o -name '*.a' -o -name '*.so' -o -name '*.so.*' -o -name '*.ko' -o -name '*.dylib' \\) -print 2>/dev/null | head -100000 | wc -l"
            )),
            &opts,
        )
        .await?;
    ev.objects_built = objects.stdout.trim().parse().unwrap_or(0);

    let bins = sandbox
        .exec(
            &cmd(&format!(
                "find . -path ./.git -prune -o -type f -newer {MARKER} -perm -u+x ! -name '*.so' ! -name '*.so.*' ! -name '*.sh' ! -name '*.py' ! -name '*.pl' -print 2>/dev/null | head -20"
            )),
            &opts,
        )
        .await?;
    ev.binaries = bins.stdout.lines().map(|l| l.trim().trim_start_matches("./").to_string()).filter(|l| !l.is_empty()).collect();

    let dbg = sandbox
        .exec(
            &cmd(&format!(
                "f=$(find . -path ./.git -prune -o -type f -newer {MARKER} -name '*.o' -print 2>/dev/null | head -1); \
                 if [ -z \"$f\" ]; then echo unknown; elif ! command -v readelf >/dev/null 2>&1; then echo unknown; \
                 elif readelf -S \"$f\" 2>/dev/null | grep -q debug_info; then echo yes; else echo no; fi"
            )),
            &opts,
        )
        .await?;
    ev.debug_info = match dbg.stdout.trim() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    };

    let mut db = None;
    if let Some(path) = compile_commands {
        if let Ok(bytes) = sandbox.read_file(path).await {
            let (entries, coverage) = compile_db_coverage(&bytes, sandbox.workdir(), inventory);
            ev.compile_commands_entries = Some(entries);
            ev.compile_commands_coverage = Some(coverage);
            db = Some(bytes);
        }
    }
    Ok((ev, db))
}

/// Raw bytes per `printf` of [`write_command`]: four times as many in
/// escapes stay under the kernel's limit on one argument, should an
/// image's `printf` not be its shell's own.
const WRITE_CHUNK: usize = 16 * 1024;

/// Shell that writes `bytes` to `path` exactly. Every byte is an octal
/// escape of `printf`: no tool an image may lack, nothing for the shell to
/// expand, no newline added, and no word of the content in the command for
/// the host backend's guard to read (a compile database names files and
/// flags, `curl` among them).
pub fn write_command(path: &str, bytes: &[u8]) -> String {
    let quote = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let mut s = String::with_capacity(bytes.len() * 4 + 16 * (bytes.len() / WRITE_CHUNK + 1) + 2 * path.len() + 32);
    if let Some((dir, _)) = path.rsplit_once('/').filter(|(dir, _)| !dir.is_empty()) {
        let _ = write!(s, "mkdir -p {} && ", quote(dir));
    }
    s.push_str("{ :");
    for chunk in bytes.chunks(WRITE_CHUNK) {
        s.push_str(" && printf '");
        for b in chunk {
            let _ = write!(s, "\\{b:03o}");
        }
        s.push('\'');
    }
    let _ = write!(s, "; }} > {}", quote(path));
    s
}

/// Write a compile database back to `path` as it was read.
pub async fn restore(sandbox: &dyn Sandbox, path: &str, bytes: &[u8]) -> Result<CommandOutput> {
    sandbox.exec(&cmd(&write_command(path, bytes)), &ExecOptions::timeout(300)).await
}

#[derive(Deserialize)]
struct CompileEntry {
    directory: Option<String>,
    file: String,
}

/// (entry count, fraction of in-scope sources present in the database).
pub fn compile_db_coverage(bytes: &[u8], workdir: &str, inventory: &SourceInventory) -> (u32, f32) {
    let entries: Vec<CompileEntry> = serde_json::from_slice(bytes).unwrap_or_default();
    let wd = Path::new(workdir);
    let mut compiled: HashSet<String> = HashSet::new();
    for e in &entries {
        let p = Path::new(&e.file);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            Path::new(e.directory.as_deref().unwrap_or(workdir)).join(p)
        };
        let rel = abs.strip_prefix(wd).unwrap_or(&abs);
        compiled.insert(normalize(&rel.to_string_lossy()));
    }
    let sources: Vec<String> = inventory
        .sources
        .iter()
        .filter(|s| !is_header(s))
        .map(|s| normalize(&s.to_string_lossy()))
        .collect();
    if sources.is_empty() {
        return (entries.len() as u32, 0.0);
    }
    let hit = sources.iter().filter(|s| compiled.contains(*s)).count();
    (entries.len() as u32, hit as f32 / sources.len() as f32)
}

fn is_header(p: &Path) -> bool {
    // A header template is no more a compiled unit than the header it becomes.
    ngnomes_core::scope::is_header(p) || matches!(p.extension().and_then(|e| e.to_str()), Some("ipp" | "tcc"))
}

/// Collapse `./` and `a/../` segments without touching the filesystem.
fn normalize(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    out.join("/")
}

/// Shared handle type for the inventory in tools.
pub type SharedInventory = Arc<SourceInventory>;

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_sandbox::ScriptedSandbox;
    use std::path::PathBuf;

    fn inv(files: &[&str]) -> SourceInventory {
        SourceInventory { sources: files.iter().map(PathBuf::from).collect(), ..Default::default() }
    }

    #[test]
    fn coverage_matches_absolute_and_relative_entries_and_ignores_headers() {
        let db = br#"[
            {"directory": "/work/.ngnomes/build", "file": "/work/src/a.c", "command": "cc"},
            {"directory": "/work/.ngnomes/build", "file": "../../src/b.c", "command": "cc"},
            {"directory": "/work", "file": "./lib/c.c", "command": "cc"}
        ]"#;
        let inventory = inv(&["src/a.c", "src/b.c", "lib/c.c", "src/d.c", "src/a.h"]);
        let (n, cov) = compile_db_coverage(db, "/work", &inventory);
        assert_eq!(n, 3);
        assert!((cov - 0.75).abs() < 1e-6, "{cov}");
        assert_eq!(compile_db_coverage(b"garbage", "/work", &inventory), (0, 0.0));
        assert_eq!(compile_db_coverage(db, "/work", &inv(&["x.h"])), (3, 0.0));
    }

    #[tokio::test]
    async fn collects_counts_binaries_and_debug_flag_and_tags_its_commands() {
        let sb = ScriptedSandbox::new();
        sb.on_stdout("wc -l", "42\n")
            .on_stdout("-perm -u+x", "./out/app\n./tools/gen\n")
            .on_stdout("readelf", "yes\n")
            .with_file(".ngnomes/build/compile_commands.json", br#"[{"directory":"/work","file":"src/a.c"}]"#.to_vec());
        mark(&sb).await.unwrap();
        let (ev, db) = collect(&sb, &inv(&["src/a.c", "src/b.c"]), Some(".ngnomes/build/compile_commands.json")).await.unwrap();
        assert_eq!(ev.objects_built, 42);
        assert_eq!(ev.binaries, vec!["out/app", "tools/gen"]);
        assert_eq!(ev.debug_info, Some(true));
        assert_eq!(ev.compile_commands_entries, Some(1));
        assert!((ev.compile_commands_coverage.unwrap() - 0.5).abs() < 1e-6);
        assert_eq!(db.as_deref(), Some(&br#"[{"directory":"/work","file":"src/a.c"}]"#[..]), "the bytes the evidence counted");
        assert!(sb.commands().iter().all(|c| c.starts_with(EVIDENCE_PREFIX)));
        assert!(sb.build_commands().is_empty());

        let sb2 = ScriptedSandbox::new();
        let (ev, db) = collect(&sb2, &inv(&[]), Some("missing.json")).await.unwrap();
        assert_eq!(ev.objects_built, 0);
        assert_eq!(ev.debug_info, None);
        assert_eq!((ev.compile_commands_entries, db), (None, None), "unreadable db = not collected");
    }

    /// Written back through a real shell, a database comes out byte for
    /// byte: quotes, escapes, `%`, `$`, non-ASCII text, no final newline,
    /// more than one `printf`'s worth, and words the host backend's guard
    /// refuses in a command.
    #[tokio::test]
    async fn a_database_is_written_back_byte_for_byte() {
        let root = std::env::temp_dir().join(format!("ngnomes-evidence-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let sb = ngnomes_sandbox::HostSandbox::new(&root);
        let entry = r#"{"directory":"/w","command":"cc -DNAME='\"curl \"' -DFMT=\"%s\\n\" -DHOME=$HOME `id` -c café.c","file":"café.c"}"#;
        let big = format!("[{}]", vec![entry; 2 * WRITE_CHUNK / entry.len() + 1].join(",\n"));
        assert!(big.len() > 2 * WRITE_CHUNK && !big.ends_with('\n') && big.contains("curl "));
        for (path, bytes) in [("b/compile_commands.json", big.as_bytes()), ("o'dd dir/cc.json", b"[]\n".as_slice()), ("empty.json", b"".as_slice())] {
            let out = restore(&sb, path, bytes).await.unwrap();
            assert!(out.success(), "{path}: {}", out.stderr);
            assert_eq!(std::fs::read(root.join(path)).unwrap(), bytes, "{path}");
        }
        std::fs::remove_dir_all(&root).ok();
    }
}
