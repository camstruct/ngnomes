//! An accepted patch whose new files carry a name another patch of the
//! scan uses is renamed by code where the name is a number (the "next
//! free" test of a numbered suite): the number is replaced, as a whole
//! token, in the names of the files the patch creates and in the lines
//! it adds, and nothing else changes. The fix is therefore the fix that
//! was validated, and only what a rename can break is checked again on
//! a fresh container: the tree builds, the project's lint reports
//! nothing new, and the suite passes with the test under its new name.

use std::collections::BTreeSet;
use std::path::Path;

use ngnomes_core::domain::Patch;
use ngnomes_core::error::Result;
use ngnomes_orchestrator::LayerContext;
use ngnomes_sandbox::{ExecOptions, ResourceLimits, SandboxSpec};

use crate::diff::{patch_text, FileChange};
use crate::tools::{build_variant, created_files, ClusterJob};

const MIN_DIGITS: usize = 3;

/// The digit runs of a file name.
fn numbers(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut run = String::new();
    for c in name.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_digit() {
            run.push(c);
        } else if !run.is_empty() {
            out.push(std::mem::take(&mut run));
        }
    }
    out
}

fn base(path: &str) -> &str {
    path.rsplit_once('/').map(|(_, b)| b).unwrap_or(path)
}

/// Replace the number `old`, where it stands as a whole digit run, by `new`.
pub fn replace_number(text: &str, old: &str, new: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(pos) = text[i..].find(old) {
        let (start, end) = (i + pos, i + pos + old.len());
        let whole = !(start > 0 && bytes[start - 1].is_ascii_digit() || end < bytes.len() && bytes[end].is_ascii_digit());
        out.push_str(&text[i..start]);
        out.push_str(if whole { new } else { old });
        i = end;
    }
    out.push_str(&text[i..]);
    out
}

/// The number the colliding new files share, if a number is what names them.
pub fn shared_number(colliding: &[String]) -> Option<String> {
    let mut common: Option<BTreeSet<String>> = None;
    for path in colliding {
        let mine: BTreeSet<String> = numbers(base(path)).into_iter().collect();
        common = Some(match common {
            Some(c) => c.intersection(&mine).cloned().collect(),
            None => mine,
        });
    }
    // The longest shared run: `lib2313.c` and `test2313` share 2313. A
    // short number is too likely to mean something else in the lines the
    // patch adds, so those names are left to the agent.
    common?.into_iter().max_by_key(|n| n.len()).filter(|n| n.len() >= MIN_DIGITS)
}

/// The next number after `old` (same width) that `used` does not know.
pub fn free_number(old: &str, used: impl Fn(&str) -> bool) -> Option<String> {
    let mut n: u64 = old.parse().ok()?;
    for _ in 0..10_000 {
        n += 1;
        let candidate = format!("{n:0width$}", width = old.len());
        if candidate.len() == old.len() && !used(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// One file's part of a unified diff.
struct FileDiff {
    path: String,
    new: bool,
    lines: Vec<String>,
}

fn split(diff: &str) -> Vec<FileDiff> {
    let mut out: Vec<FileDiff> = Vec::new();
    let mut lines = diff.lines().peekable();
    while let Some(l) = lines.next() {
        if let Some(from) = l.strip_prefix("--- ") {
            if let Some(to) = lines.peek().and_then(|n| n.strip_prefix("+++ ")) {
                out.push(FileDiff { path: to.trim().trim_start_matches("b/").to_string(), new: from.trim() == "/dev/null", lines: Vec::new() });
                lines.next();
                continue;
            }
        }
        if let Some(f) = out.last_mut() {
            f.lines.push(l.to_string());
        }
    }
    out
}

/// Apply one file's hunks to its content; `None` when they do not fit.
fn apply(before: &str, hunks: &[String]) -> Option<String> {
    let old: Vec<&str> = before.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut at = 0usize;
    for l in hunks {
        if let Some(h) = l.strip_prefix("@@ -") {
            let range = h.split_whitespace().next()?;
            let mut it = range.split(',');
            let start: usize = it.next()?.parse().ok()?;
            let len: usize = it.next().map(|n| n.parse().ok()).unwrap_or(Some(1))?;
            // A hunk that removes nothing names the line it follows.
            let from = if len == 0 { start } else { start.checked_sub(1)? };
            if from < at || from > old.len() {
                return None;
            }
            out.extend(old[at..from].iter().map(|s| s.to_string()));
            at = from;
        } else if let Some(added) = l.strip_prefix('+') {
            out.push(added.to_string());
        } else if let Some(kept) = l.strip_prefix(' ').or(if l.is_empty() { Some("") } else { None }) {
            if old.get(at) != Some(&kept) {
                return None;
            }
            out.push(kept.to_string());
            at += 1;
        } else if let Some(removed) = l.strip_prefix('-') {
            if old.get(at) != Some(&removed) {
                return None;
            }
            at += 1;
        }
    }
    out.extend(old[at..].iter().map(|s| s.to_string()));
    Some(if out.is_empty() { String::new() } else { format!("{}\n", out.join("\n")) })
}

/// The changes a stored diff makes to the pristine tree at `root`.
pub fn changes_of(root: &Path, diff: &str) -> Option<Vec<FileChange>> {
    split(diff)
        .into_iter()
        .map(|f| {
            let before = if f.new { None } else { Some(std::fs::read_to_string(root.join(&f.path)).ok()?) };
            let after = apply(before.as_deref().unwrap_or(""), &f.lines)?;
            Some(FileChange { path: f.path, before, after })
        })
        .collect()
}

/// The diff with the number `old` replaced by `new` in the names of the
/// files it creates and in the lines it adds.
pub fn renumbered(diff: &str, old: &str, new: &str) -> String {
    let mut out = String::with_capacity(diff.len());
    let mut created = false;
    for l in diff.lines() {
        if l.starts_with("--- ") {
            created = l.trim_end() == "--- /dev/null";
            out.push_str(l);
        } else if l.starts_with("+++ ") {
            out.push_str(&if created { replace_number(l, old, new) } else { l.to_string() });
        } else if l.starts_with('+') {
            out.push_str(&replace_number(l, old, new));
        } else {
            out.push_str(l);
        }
        out.push('\n');
    }
    out
}

/// Is `number` the number of a file beside `path` in the tree?
fn in_tree(root: &Path, path: &str, number: &str) -> bool {
    let dir = root.join(path).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| root.to_path_buf());
    std::fs::read_dir(dir).map(|rd| rd.filter_map(|e| e.ok()).any(|e| numbers(&e.file_name().to_string_lossy()).iter().any(|n| n == number))).unwrap_or(false)
}

/// What became of an attempt to rename by code.
pub enum Renamed {
    /// The names are not numbers (or no free one was found): not this
    /// module's case.
    NotApplicable,
    /// Renamed and checked; the record to store.
    Done(Box<Patch>),
    /// Renamed, but the tree did not pass the checks; the reason.
    Failed(String),
}

/// Rename the colliding new files of `job.prior` by code and check the
/// renamed patch on a fresh container.
pub async fn by_number(ctx: &LayerContext, job: &ClusterJob) -> Result<Renamed> {
    let Some(prior) = job.prior.as_ref() else { return Ok(Renamed::NotApplicable) };
    let root = ctx.scope.root.clone();
    let created = created_files(&prior.diff);
    let (old, new) = {
        let taken = job.taken.lock().unwrap();
        let colliding: Vec<String> = created.iter().filter(|f| taken.get(*f).map(|o| *o != job.cluster.id).unwrap_or(false)).cloned().collect();
        let Some(old) = shared_number(&colliding) else { return Ok(Renamed::NotApplicable) };
        let used = |n: &str| taken.keys().any(|k| numbers(base(k)).iter().any(|x| x == n)) || created.iter().any(|f| in_tree(&root, f, n));
        let Some(new) = free_number(&old, used) else { return Ok(Renamed::NotApplicable) };
        (old, new)
    };
    let diff = renumbered(&prior.diff, &old, &new);
    let Some(changes) = changes_of(&root, &diff) else { return Ok(Renamed::NotApplicable) };
    // Reserve the names before the check, so a patch renamed in parallel
    // does not pick the same number.
    {
        let mut taken = job.taken.lock().unwrap();
        for f in created_files(&diff) {
            if taken.get(&f).map(|o| *o != job.cluster.id).unwrap_or(false) {
                return Ok(Renamed::NotApplicable);
            }
            taken.insert(f, job.cluster.id);
        }
    }

    let cfg = &ctx.config.patch;
    let spec = SandboxSpec::new(root, Some(job.image.clone()), false, "patch-rename").with_limits(ResourceLimits { memory: cfg.memory.clone(), cpus: cfg.cpus, pids_limit: cfg.pids_limit });
    let sb = ctx.sandboxes.create(&spec).await?;
    let checked: Result<std::result::Result<Option<bool>, String>> = async {
        for c in &changes {
            let out = sb.exec(&ngnomes_repro::tools::write_command(&c.path, &c.after), &ExecOptions::timeout(60)).await?;
            if !out.success() {
                return Ok(Err(format!("could not write {}: {}", c.path, out.stderr.trim())));
            }
        }
        let (built, log) = build_variant(sb.as_ref(), job).await?;
        if !built {
            return Ok(Err(format!("the renamed patch does not build: {}", ngnomes_agent::truncate(&log, 600))));
        }
        let lint = ngnomes_guidelines::lint::check(sb.as_ref(), &job.lint, job.lint_timeout_secs, &job.plan.env).await?;
        if lint.clean == Some(false) {
            return Ok(Err(format!("the project's lint reports new findings: {}", ngnomes_agent::truncate(&lint.report, 600))));
        }
        let suite = crate::suite::run(sb.as_ref(), &job.suite, job.test_timeout_secs).await?;
        if !suite.ok {
            return Ok(Err(format!("the suite fails with the renamed test: {}", ngnomes_agent::truncate(&suite.log, 600))));
        }
        Ok(Ok(lint.clean))
    }
    .await;
    let _ = sb.destroy().await;
    let lint_clean = match checked? {
        Ok(l) => l,
        Err(why) => return Ok(Renamed::Failed(why)),
    };
    let mut patch = prior.clone();
    patch.diff = patch_text(&changes);
    patch.files_changed = changes.iter().map(|c| c.path.clone()).collect();
    patch.regression_test = patch.regression_test.as_ref().map(|t| if created.contains(t) { replace_number(t, &old, &new) } else { t.clone() });
    patch.validation.lint_clean = lint_clean.or(patch.validation.lint_clean);
    patch.notes = format!("{} Its new files were renumbered by code ({old} → {new}) because another patch of the scan used the same names; the fix is unchanged, and the renamed tree was rebuilt, linted and run through the project's suite.", patch.notes).trim().to_string();
    Ok(Renamed::Done(Box::new(patch)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_replaced_only_as_a_whole_token() {
        assert_eq!(replace_number("lib2313.c t2313_ctx 12313 23130 port 2313, x2313y", "2313", "2314"), "lib2314.c t2314_ctx 12313 23130 port 2314, x2314y");
        assert_eq!(shared_number(&["tests/libtest/lib2313.c".into(), "tests/data/test2313".into()]).as_deref(), Some("2313"));
        assert_eq!(shared_number(&["test/test_next.c".into()]), None);
        assert_eq!(shared_number(&["t/a1.c".into(), "t/b2.c".into()]), None);
        assert_eq!(shared_number(&["t/test7.c".into()]), None, "a short number is not renamed by code");
        assert_eq!(free_number("0099", |n| n == "0100").as_deref(), Some("0101"));
        assert_eq!(free_number("7", |n| n == "8" || n == "9"), None, "the width is kept");
    }

    #[test]
    fn a_renumbered_diff_changes_names_and_added_lines_only() {
        let root = std::env::temp_dir().join(format!("ngnomes-rename-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(root.join("src.c"), "a\nport 7\nc\n").unwrap();
        std::fs::write(root.join("tests/list"), "test5 test6\n").unwrap();
        std::fs::write(root.join("tests/test6"), "run lib6\n").unwrap();
        let changes = vec![
            FileChange { path: "src.c".into(), before: Some("a\nport 7\nc\n".into()), after: "a\nport 7\nfixed\nc\n".into() },
            FileChange { path: "tests/list".into(), before: Some("test5 test6\n".into()), after: "test5 test6 test7\n".into() },
            FileChange { path: "tests/test7".into(), before: None, after: "run lib7\ncheck 17\n".into() },
        ];
        let diff = patch_text(&changes);
        // The stored diff reads back as the changes it was made from.
        let back = changes_of(&root, &diff).unwrap();
        assert_eq!(back.iter().map(|c| c.after.clone()).collect::<Vec<_>>(), changes.iter().map(|c| c.after.clone()).collect::<Vec<_>>());
        let renamed = renumbered(&diff, "7", "8");
        let after = changes_of(&root, &renamed).unwrap();
        assert_eq!(after.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(), vec!["src.c", "tests/list", "tests/test8"]);
        assert_eq!(after[0].after, "a\nport 7\nfixed\nc\n", "context and the fix are untouched");
        assert_eq!(after[1].after, "test5 test6 test8\n");
        assert_eq!(after[2].after, "run lib8\ncheck 17\n");
        assert!(in_tree(&root, "tests/test7", "6") && !in_tree(&root, "tests/test7", "8"));
        // A diff that does not fit the tree is not applied.
        std::fs::write(root.join("src.c"), "different\n").unwrap();
        assert!(changes_of(&root, &diff).is_none());
        std::fs::remove_dir_all(&root).ok();
    }
}
