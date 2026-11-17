//! Publishing end to end against real git in temporary directories: a
//! project checkout, the private clone, and a bare repository standing
//! in for the operator's fork. Skipped when git is not installed.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ngnomes_core::config::{Config, PublishConfig};
use ngnomes_core::domain::{DisclosureReport, Patch, PatchValidation, Severity};
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_llm::MockProvider;
use ngnomes_orchestrator::LayerContext;
use ngnomes_patch::diff::{patch_text, FileChange};
use ngnomes_publish::git::{git, HostRunner};
use ngnomes_publish::{prepare, push, resolve_fork, Decision, Draft, Options};
use ngnomes_store::{MemoryStore, Store};
use uuid::Uuid;

const A_C: &str = "int ok(unsigned n)\n{\n  return n <= 65;\n}\n";

fn have_git() -> bool {
    std::process::Command::new("git").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

fn checkout() -> (PathBuf, String) {
    let root = std::env::temp_dir().join(format!("ngnomes-publish-{}", Uuid::new_v4())).join("pkt");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/a.c"), A_C).unwrap();
    let g = |args: &[&str]| git(&HostRunner, &root, args, None).unwrap();
    g(&["init", "--quiet", "--initial-branch=trunk"]);
    g(&["add", "."]);
    g(&["-c", "user.name=T", "-c", "user.email=t@example.org", "commit", "--quiet", "--no-gpg-sign", "-m", "initial"]);
    g(&["remote", "add", "origin", "https://github.com/acme/pkt.git"]);
    let head = g(&["rev-parse", "HEAD"]).trim().to_string();
    (root, head)
}

fn accepted() -> PatchValidation {
    PatchValidation { applies: true, compiles: true, repro_mitigated: true, tests_pass: true, no_new_signal: true, lint_clean: Some(true), ..Default::default() }
}

fn finding(store: &MemoryStore, scan: Uuid, n: u32, severity: Severity, commit: &str, patch: Option<(&str, bool)>) -> Uuid {
    let cluster = Uuid::new_v4();
    let mut r = DisclosureReport::new(Uuid::new_v4(), true);
    r.identifier = format!("NGNOMES-abc12345-{n}");
    r.cluster = Some(cluster);
    r.title = "Off-by-one in ok admits 65 bytes".into();
    r.description = "ok() in src/a.c admits n == 65 for a 64-byte buffer.".into();
    r.severity = severity;
    r.file = "src/a.c".into();
    r.function = "ok".into();
    r.commit = Some(commit.into());
    store.put_report(scan, r).unwrap();
    if let Some((test, ok)) = patch {
        let mut p = Patch::new(Uuid::new_v4());
        p.cluster = Some(cluster);
        p.diff = patch_text(&[FileChange { path: "src/a.c".into(), before: Some(A_C.into()), after: A_C.replace("65", "64") }, FileChange { path: test.into(), before: None, after: "int main(void)\n{\n  return 0;\n}\n".into() }]);
        p.files_changed = vec!["src/a.c".into(), test.into()];
        p.regression_test = Some(test.into());
        p.rationale = "ok() is the single check every caller relies on; it now rejects 65.".into();
        p.validation = if ok { accepted() } else { PatchValidation::default() };
        store.put_patch(scan, p).unwrap();
    }
    cluster
}

fn cfg() -> PublishConfig {
    PublishConfig { author_name: "Cam Tester".into(), author_email: "cam@example.org".into(), ..Default::default() }
}

#[tokio::test]
async fn branches_and_drafts_are_prepared_privately_and_pushed_only_on_request() {
    if !have_git() {
        eprintln!("git is not installed; skipped");
        return;
    }
    let (root, head) = checkout();
    let data = root.parent().unwrap().join("data");
    let store = MemoryStore::new();
    let scan = Uuid::new_v4();
    finding(&store, scan, 1, Severity::Medium, &head, Some(("tests/t1.c", true)));
    finding(&store, scan, 2, Severity::High, &head, Some(("tests/t2.c", true)));
    finding(&store, scan, 3, Severity::Low, &head, None);
    finding(&store, scan, 4, Severity::Low, &head, Some(("tests/t1.c", true)));
    finding(&store, scan, 5, Severity::Low, &head, Some(("tests/t5.c", false)));
    let opts = Options { draft: Draft::PullRequest, only: vec![], no_model: true };
    let p = prepare(None, &store, scan, &root, &data, &cfg(), &HostRunner, &opts).await.unwrap();
    assert_eq!((p.base_commit.as_str(), p.base_branch.as_str()), (head.as_str(), "trunk"));
    assert_eq!(p.upstream.as_ref().unwrap().path, "acme/pkt");
    let decisions: Vec<&Decision> = p.items.iter().map(|i| &i.decision).collect();
    assert!(matches!(decisions[..], [Decision::Branch, Decision::Withheld, Decision::DraftOnly(_), Decision::Branch, Decision::DraftOnly(_)]), "{decisions:?}");
    assert_eq!(p.branches().len(), 2);

    // One commit on the scanned commit, with the fix and the test, by the configured author.
    let branch = "ngnomes/abc12345-1-ok";
    assert_eq!(p.items[0].branch, branch);
    let log = git(&HostRunner, &p.repo, &["log", "--format=%s|%an|%P", "-1", branch], None).unwrap();
    assert_eq!(log.trim(), format!("a: fix off-by-one in ok admits 65 bytes|Cam Tester|{head}"));
    assert!(git(&HostRunner, &p.repo, &["show", &format!("{branch}:src/a.c")], None).unwrap().contains("n <= 64"));
    assert!(git(&HostRunner, &p.repo, &["show", &format!("{branch}:tests/t1.c")], None).unwrap().contains("int main"));
    // Withheld and patchless advisories have no branch.
    let branches = git(&HostRunner, &p.repo, &["branch", "--format=%(refname:short)", "--list", "ngnomes/*"], None).unwrap();
    assert_eq!(branches.lines().collect::<Vec<_>>(), vec!["ngnomes/abc12345-1-ok", "ngnomes/abc12345-4-ok"]);

    // Drafts: a pull request where there is a branch, an issue where there is none.
    let read = |i: usize, f: &str| std::fs::read_to_string(p.items[i].dir.join(f)).unwrap_or_default();
    let pr = read(0, "PR.md");
    assert_eq!(pr, "a: fix off-by-one in ok admits 65 bytes\n\nok() is the single check every caller relies on; it now rejects 65.\n\nThe added test (`tests/t1.c`) fails without this change and passes with it. The existing test suite passes and the project's own lint reports nothing new.\n\nFound with nGnomes, an AI-assisted analysis pipeline.\n");
    assert_eq!(read(0, "ISSUE.md"), "", "only the pull request was asked for");
    assert!(read(0, "COMMIT_MSG").contains("ok() is the single check every caller relies on"));
    assert!(read(1, "NOTES.md").contains("WITHHELD: rated High") && read(1, "PR.md").is_empty() && read(1, "ISSUE.md").contains("Off-by-one"));
    assert!(read(2, "ISSUE.md").starts_with("Off-by-one in ok admits 65 bytes\n\nok() in src/a.c admits n == 65 for a 64-byte buffer.\n\nWhere: `src/a.c`, `ok` (commit ") && read(2, "NOTES.md").contains("No branch: it has no patch."));
    assert!(read(3, "NOTES.md").contains("creates `tests/t1.c`, as does NGNOMES-abc12345-1"));
    assert!(read(4, "NOTES.md").contains("its patch was not accepted"));
    let plan = std::fs::read_to_string(p.dir.join("PLAN.md")).unwrap();
    assert!(plan.contains("| NGNOMES-abc12345-2 | High | withheld |") && plan.contains("`ngnomes/abc12345-4-ok`"), "{plan}");

    // The checkout was only read.
    assert_eq!(git(&HostRunner, &root, &["status", "--porcelain"], None).unwrap(), "");
    assert_eq!(git(&HostRunner, &root, &["branch", "--format=%(refname:short)"], None).unwrap().trim(), "trunk");

    // A message edited after preparing is what the next run commits.
    std::fs::write(p.items[0].dir.join("COMMIT_MSG"), "a: reject a length of 65\n\nThe buffer holds 64 bytes.\n").unwrap();
    let again = prepare(None, &store, scan, &root, &data, &cfg(), &HostRunner, &opts).await.unwrap();
    assert_eq!(again.items[0].subject, "a: reject a length of 65");
    assert_eq!(git(&HostRunner, &again.repo, &["log", "--format=%s%n%b", "-1", branch], None).unwrap().trim(), "a: reject a length of 65\nThe buffer holds 64 bytes.");
    assert!(std::fs::read_to_string(again.items[0].dir.join("PR.md")).unwrap().starts_with("a: reject a length of 65\n"));
    let p = again;

    // An unchanged commit keeps its hash, so pushing again moves nothing.
    let head_of = |b: &str| git(&HostRunner, &p.repo, &["rev-parse", b], None).unwrap();
    let before = head_of(branch);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    prepare(None, &store, scan, &root, &data, &cfg(), &HostRunner, &opts).await.unwrap();
    assert_eq!(head_of(branch), before);

    // A branch moved onto a later commit of the project stays where the operator put it.
    let g = |args: &[&str]| git(&HostRunner, &p.repo, args, None).unwrap();
    let id = ["-c", "user.name=T", "-c", "user.email=t@example.org"];
    g(&["checkout", "--quiet", "--detach", &head]);
    std::fs::write(p.repo.join("NEWS"), "later\n").unwrap();
    g(&["add", "NEWS"]);
    g(&[id[0], id[1], id[2], id[3], "commit", "--quiet", "--no-gpg-sign", "-m", "later upstream"]);
    g(&[id[0], id[1], id[2], id[3], "cherry-pick", "--no-gpg-sign", branch]);
    let moved = head_of("HEAD").trim().to_string();
    g(&["branch", "--force", "ngnomes/abc12345-4-ok", &moved]);
    g(&["checkout", "--quiet", "--detach", &head]);
    prepare(None, &store, scan, &root, &data, &cfg(), &HostRunner, &opts).await.unwrap();
    assert_eq!(head_of("ngnomes/abc12345-4-ok").trim(), moved);
    assert_eq!(head_of(branch), before, "a branch still on the scanned commit follows the store");
    g(&["branch", "--force", "ngnomes/abc12345-4-ok", before.trim()]);
    prepare(None, &store, scan, &root, &data, &cfg(), &HostRunner, &opts).await.unwrap();

    // Preparing again is harmless, and a selection narrows it.
    let one = prepare(None, &store, scan, &root, &data, &cfg(), &HostRunner, &Options { draft: Draft::Both, only: vec!["4".into()], no_model: true }).await.unwrap();
    assert_eq!(one.items.len(), 1);
    assert!(one.items[0].dir.join("ISSUE.md").exists() && one.items[0].dir.join("PR.md").exists());

    // Pushing: to the configured remote, branches only.
    let fork = root.parent().unwrap().join("fork.git");
    git(&HostRunner, root.parent().unwrap(), &["init", "--quiet", "--bare", "fork.git"], None).unwrap();
    let mut with_remote = cfg();
    with_remote.remote = fork.to_string_lossy().into_owned();
    let (url, repo) = resolve_fork(&HostRunner, &p, &with_remote).unwrap();
    assert!(repo.is_none(), "a local path is not a forge");
    let results = push(&HostRunner, &p, &url, false);
    assert!(results.iter().all(|(_, r)| r.is_ok()), "{results:?}");
    let pushed = git(&HostRunner, &fork, &["for-each-ref", "--format=%(refname)"], None).unwrap();
    assert_eq!(pushed.lines().collect::<Vec<_>>(), vec!["refs/heads/ngnomes/abc12345-1-ok", "refs/heads/ngnomes/abc12345-4-ok"]);
    std::fs::remove_dir_all(root.parent().unwrap()).ok();
}

#[tokio::test]
async fn the_commit_message_is_the_models_only_when_it_passes_the_checks() {
    if !have_git() {
        return;
    }
    let (root, head) = checkout();
    let data = root.parent().unwrap().join("data");
    let store = Arc::new(MemoryStore::new());
    let scan = Uuid::new_v4();
    finding(&store, scan, 1, Severity::Low, &head, Some(("tests/t1.c", true)));
    store
        .put_guidelines(scan, ngnomes_core::domain::ProjectGuidelines { rules: vec![ngnomes_core::domain::GuidelineRule { topic: "contribution".into(), rule: "Subject is '[area]: description', lower case, no period.".into(), source: "docs/CONTRIBUTE.md".into(), quote: String::new() }], ..Default::default() })
        .unwrap();
    let llm = Arc::new(MockProvider::new());
    llm.push(serde_json::json!({"subject": "ok: reject 65 bytes, which let an attacker gain remote code execution on every host", "body": "x"}).to_string());
    llm.push(serde_json::json!({"subject": "ok: reject a length of 65", "body": "The buffer holds 64 bytes but ok() admitted 65, so the copy that follows wrote one byte past it. Compare against 64."}).to_string());
    let ctx = LayerContext::new(scan, ScanScope { root: root.clone(), kind: ScanKind::Full, operator: "t".into() }, Arc::new(Config::default()), store.clone(), llm.clone(), Arc::new(ngnomes_sandbox::ScriptedProvider::new(Arc::new(ngnomes_sandbox::ScriptedSandbox::new()))));
    let p = prepare(Some(&ctx), store.as_ref(), scan, &root, &data, &cfg(), &HostRunner, &Options { draft: Draft::PullRequest, only: vec![], no_model: false }).await.unwrap();
    assert_eq!(p.items[0].subject, "ok: reject a length of 65");
    let requests = llm.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].messages[1].content.contains("Subject is '[area]: description'"));
    assert!(requests[1].messages[1].content.contains("was refused") && requests[1].messages[1].content.contains("characters; at most 72"), "{}", requests[1].messages[1].content);
    let body = git(&HostRunner, &p.repo, &["log", "--format=%b", "-1", &p.items[0].branch], None).unwrap();
    assert!(body.lines().all(|l| l.chars().count() <= 72) && body.contains("Compare against 64."), "{body}");
    assert!(!std::fs::read_to_string(p.items[0].dir.join("NOTES.md")).unwrap().contains("written by code"));
    std::fs::remove_dir_all(Path::new(&root).parent().unwrap()).ok();
}
