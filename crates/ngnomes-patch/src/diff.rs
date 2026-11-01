//! Unified diffs built by code from (path, before, after) triples — the
//! agent edits files, nGnomes produces the patch. Also the split between
//! source hunks and test hunks that the PoC+ check needs.

/// One changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChange {
    /// Relative path.
    pub path: String,
    /// `None` = the file did not exist before.
    pub before: Option<String>,
    pub after: String,
}

impl FileChange {
    pub fn is_new(&self) -> bool {
        self.before.is_none()
    }
}

/// Lines of a unified diff for one file (`a/<path>` → `b/<path>`), with 3
/// lines of context. Empty when nothing changed.
pub fn unified(change: &FileChange) -> String {
    let before = change.before.clone().unwrap_or_default();
    if before == change.after {
        return String::new();
    }
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = change.after.lines().collect();
    let ops = diff_lines(&a, &b);
    let mut out = String::new();
    out.push_str(&format!("--- {}\n+++ b/{}\n", if change.is_new() { "/dev/null".to_string() } else { format!("a/{}", change.path) }, change.path));
    // Group ops into hunks with 3 lines of context.
    const CTX: usize = 3;
    let mut i = 0;
    while i < ops.len() {
        if matches!(ops[i], Op::Eq(_, _)) {
            i += 1;
            continue;
        }
        let start = i.saturating_sub(CTX);
        let mut end = i;
        // Extend the hunk while changes are within 2*CTX of each other.
        let mut j = i;
        while j < ops.len() {
            if matches!(ops[j], Op::Eq(_, _)) {
                let mut k = j;
                while k < ops.len() && matches!(ops[k], Op::Eq(_, _)) {
                    k += 1;
                }
                if k >= ops.len() || k - j > 2 * CTX {
                    end = (j + CTX).min(ops.len());
                    break;
                }
                j = k;
            } else {
                j += 1;
                end = j;
            }
        }
        if j >= ops.len() {
            end = ops.len();
        }
        let hunk = &ops[start..end];
        let (mut a_start, mut b_start) = (None, None);
        let (mut a_len, mut b_len) = (0usize, 0usize);
        for op in hunk {
            match op {
                Op::Eq(ai, bi) => {
                    a_start.get_or_insert(*ai);
                    b_start.get_or_insert(*bi);
                    a_len += 1;
                    b_len += 1;
                }
                Op::Del(ai) => {
                    a_start.get_or_insert(*ai);
                    a_len += 1;
                }
                Op::Ins(bi) => {
                    b_start.get_or_insert(*bi);
                    b_len += 1;
                }
            }
        }
        let a_s = a_start.map(|x| x + 1).unwrap_or(if a.is_empty() { 0 } else { 1 });
        let b_s = b_start.map(|x| x + 1).unwrap_or(if b.is_empty() { 0 } else { 1 });
        out.push_str(&format!("@@ -{},{} +{},{} @@\n", if a_len == 0 { a_s.saturating_sub(1) } else { a_s }, a_len, if b_len == 0 { b_s.saturating_sub(1) } else { b_s }, b_len));
        for op in hunk {
            match op {
                Op::Eq(ai, _) => out.push_str(&format!(" {}\n", a[*ai])),
                Op::Del(ai) => out.push_str(&format!("-{}\n", a[*ai])),
                Op::Ins(bi) => out.push_str(&format!("+{}\n", b[*bi])),
            }
        }
        i = end;
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq(usize, usize),
    Del(usize),
    Ins(usize),
}

/// Line diff: common prefix/suffix stripped, LCS on the middle.
fn diff_lines(a: &[&str], b: &[&str]) -> Vec<Op> {
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf] {
        suf += 1;
    }
    let (am, bm) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    let mut ops: Vec<Op> = (0..pre).map(|i| Op::Eq(i, i)).collect();
    // LCS table on the middle.
    let (n, m) = (am.len(), bm.len());
    let mut table = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            table[i][j] = if am[i] == bm[j] { table[i + 1][j + 1] + 1 } else { table[i + 1][j].max(table[i][j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if am[i] == bm[j] {
            ops.push(Op::Eq(pre + i, pre + j));
            i += 1;
            j += 1;
        } else if table[i + 1][j] >= table[i][j + 1] {
            ops.push(Op::Del(pre + i));
            i += 1;
        } else {
            ops.push(Op::Ins(pre + j));
            j += 1;
        }
    }
    while i < n {
        ops.push(Op::Del(pre + i));
        i += 1;
    }
    while j < m {
        ops.push(Op::Ins(pre + j));
        j += 1;
    }
    for k in 0..suf {
        ops.push(Op::Eq(a.len() - suf + k, b.len() - suf + k));
    }
    ops
}

/// Whole patch: every file's diff concatenated, sources first then tests.
pub fn patch_text(changes: &[FileChange]) -> String {
    changes.iter().map(unified).filter(|d| !d.is_empty()).collect::<Vec<_>>().join("")
}

/// Removed and added lines of a diff (without the `-`/`+` marker), for
/// screening.
pub fn removed_added(diff: &str) -> (Vec<String>, Vec<String>) {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for l in diff.lines() {
        if l.starts_with("--- ") || l.starts_with("+++ ") {
            continue;
        }
        if let Some(r) = l.strip_prefix('-') {
            removed.push(r.to_string());
        } else if let Some(a) = l.strip_prefix('+') {
            added.push(a.to_string());
        }
    }
    (removed, added)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_diff_has_headers_hunks_and_context() {
        let before = (1..=12).map(|i| format!("line {i}")).collect::<Vec<_>>().join("\n") + "\n";
        let after = before.replace("line 6", "line six").replace("line 11\n", "line 11\nline 11b\n");
        let d = unified(&FileChange { path: "src/a.c".into(), before: Some(before.clone()), after: after.clone() });
        assert!(d.starts_with("--- a/src/a.c\n+++ b/src/a.c\n@@ -3,"), "{d}");
        assert!(d.contains("-line 6\n+line six\n"), "{d}");
        assert!(d.contains("+line 11b\n"), "{d}");
        assert!(d.contains(" line 5\n") && d.contains(" line 12\n"), "context: {d}");
        let (r, a) = removed_added(&d);
        assert_eq!(r, vec!["line 6"]);
        assert_eq!(a, vec!["line six", "line 11b"]);
        assert!(unified(&FileChange { path: "x".into(), before: Some(before.clone()), after: before }).is_empty());
    }

    #[test]
    fn new_files_and_distant_hunks() {
        let d = unified(&FileChange { path: "tests/t.c".into(), before: None, after: "int main(void){return 0;}\n".into() });
        assert!(d.starts_with("--- /dev/null\n+++ b/tests/t.c\n@@ -0,0 +1,1 @@\n+int main"), "{d}");
        let before = (1..=40).map(|i| format!("l{i}")).collect::<Vec<_>>().join("\n");
        let after = before.replace("l2\n", "l2x\n").replace("l38\n", "l38x\n");
        let d = unified(&FileChange { path: "f".into(), before: Some(before), after });
        assert_eq!(d.matches("@@ ").count(), 2, "two hunks: {d}");
        assert!(patch_text(&[]).is_empty());
    }
}
