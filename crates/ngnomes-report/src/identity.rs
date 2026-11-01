//! Tree identity and local duplicate hints, read from the checkout by
//! code (no execution): `.git/HEAD` for the commit, CHANGELOG/NEWS and
//! the reflog for prior fixes.

use std::path::Path;

use ngnomes_core::domain::DuplicateHint;

/// The checked-out commit, from `.git/HEAD` (and refs / packed-refs).
pub fn git_commit(root: &Path) -> Option<String> {
    let head = std::fs::read_to_string(root.join(".git/HEAD")).ok()?;
    let head = head.trim();
    if let Some(r) = head.strip_prefix("ref: ") {
        if let Ok(sha) = std::fs::read_to_string(root.join(".git").join(r)) {
            return Some(sha.trim().to_string());
        }
        if let Ok(packed) = std::fs::read_to_string(root.join(".git/packed-refs")) {
            for l in packed.lines() {
                let mut it = l.split_whitespace();
                if let (Some(sha), Some(name)) = (it.next(), it.next()) {
                    if name == r {
                        return Some(sha.to_string());
                    }
                }
            }
        }
        return None;
    }
    (head.len() >= 7 && head.chars().all(|c| c.is_ascii_hexdigit())).then(|| head.to_string())
}

/// Remote URL's `owner/repo` for the upstream check, from `.git/config`.
pub fn github_repo(root: &Path) -> Option<String> {
    let cfg = std::fs::read_to_string(root.join(".git/config")).ok()?;
    for l in cfg.lines() {
        let l = l.trim();
        if let Some(url) = l.strip_prefix("url = ") {
            if let Some(i) = url.find("github.com") {
                let rest = url[i + "github.com".len()..].trim_start_matches([':', '/']);
                let rest = rest.trim_end_matches('/').trim_end_matches(".git");
                if rest.split('/').count() == 2 {
                    return Some(rest.to_string());
                }
            }
        }
    }
    None
}

/// Search CHANGELOG/NEWS/ChangeLog/release notes and the git reflog for
/// the function name and the defect's keywords.
pub fn local_duplicates(root: &Path, function: &str, keywords: &[&str]) -> Vec<DuplicateHint> {
    let mut out = Vec::new();
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if name.starts_with("changelog") || name.starts_with("changes") || name.starts_with("news") || name.starts_with("history") || name.starts_with("release") {
                files.push(e.path());
            }
        }
    }
    files.push(root.join(".git/logs/HEAD"));
    let f_lower = function.to_ascii_lowercase();
    for path in files {
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().into_owned();
        let source = if rel.starts_with(".git/") { "git-log" } else { "changelog" };
        for (n, line) in text.lines().enumerate() {
            let l = line.to_ascii_lowercase();
            let hits_fn = !f_lower.is_empty() && l.contains(&f_lower);
            let hits_kw = keywords.iter().filter(|k| !k.is_empty() && l.contains(&k.to_ascii_lowercase())).count();
            if hits_fn || hits_kw >= 2 {
                out.push(DuplicateHint { source: source.into(), reference: format!("{rel}:{}", n + 1), excerpt: line.trim().chars().take(200).collect() });
            }
            if out.len() >= 12 {
                return out;
            }
        }
    }
    out
}

/// Keywords from a title/description: distinctive lower-case words.
pub fn keywords(text: &str) -> Vec<String> {
    const STOP: &[&str] = &["the", "and", "that", "with", "this", "from", "into", "when", "then", "than", "after", "before", "which", "while", "where", "there", "their", "will", "would", "should", "could", "about", "because", "never", "only", "also", "being", "been", "have", "has", "its", "are", "was", "were", "for", "not", "but", "any", "all", "can", "may", "one", "two", "over", "under", "such", "same", "each", "more", "most", "some", "them", "they", "these", "those", "does", "did", "done", "make", "made", "still", "very", "just", "much", "many", "here", "both", "into", "onto", "off", "out", "up", "down", "so", "no", "if", "in", "of", "on", "to", "by", "an", "or", "as", "at", "is", "it", "be", "we", "he", "she", "a", "i", "value", "values", "function", "returns", "return", "pointer", "object", "string", "array", "list", "index", "item", "size", "length", "bytes", "byte", "check", "checked", "unchecked", "missing", "wrong", "bug", "issue", "error", "memory"];
    let mut out: Vec<String> = Vec::new();
    for t in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        let t = t.trim_matches('-').to_ascii_lowercase();
        if t.len() >= 5 && !STOP.contains(&t.as_str()) && !t.chars().all(|c| c.is_ascii_digit()) && !out.contains(&t) {
            out.push(t);
        }
        if out.len() >= 8 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_changelog_and_keywords() {
        let root = std::env::temp_dir().join(format!("ngnomes-report-id-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".git/refs/heads")).unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(root.join(".git/refs/heads/main"), "0123456789abcdef0123456789abcdef01234567\n").unwrap();
        std::fs::write(root.join(".git/config"), "[remote \"origin\"]\n\turl = https://github.com/DaveGamble/cJSON.git\n").unwrap();
        std::fs::write(root.join("CHANGELOG.md"), "1.7.19\n- Fix: heap-use-after-free in merge_patch when patch is subtree\n- Fix indentation\n").unwrap();
        assert_eq!(git_commit(&root).as_deref(), Some("0123456789abcdef0123456789abcdef01234567"));
        assert_eq!(github_repo(&root).as_deref(), Some("DaveGamble/cJSON"));
        let d = local_duplicates(&root, "merge_patch", &["use-after-free", "subtree"]);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].source, "changelog");
        assert!(d[0].reference.starts_with("CHANGELOG.md:2"));
        assert!(local_duplicates(&root, "sort_list", &["tail", "invariant"]).is_empty());
        let k = keywords("Stale prev of new list head breaks cJSON's tail-pointer invariant after sort");
        assert!(k.contains(&"stale".to_string()) && k.contains(&"invariant".to_string()) && !k.contains(&"after".to_string()), "{k:?}");
        std::fs::remove_dir_all(&root).ok();
    }
}
