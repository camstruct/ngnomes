//! # ngnomes-publish — from advisories to branches and drafts
//!
//! Run by the operator after a scan (`ngnomes publish SCAN_ID`), never by
//! the pipeline. It prepares, in a private clone under the data
//! directory, one branch per advisory at the scanned commit with the
//! validated patch and its tests committed, and writes drafts of the
//! pull request and the issue from the advisory and the project's own
//! rules. Pushing is a further, explicit step (`--push`, confirmed) to
//! the operator's fork. The checkout is read, never written; nothing is
//! opened on the upstream project; an advisory at or above
//! `publish.withhold_severity` gets no branch at all, because a public
//! fork would disclose it.

pub mod draft;
pub mod forge;
pub mod git;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ngnomes_core::config::PublishConfig;
use ngnomes_core::domain::{DisclosureReport, Patch, ProjectGuidelines, ScanId, Severity};
use ngnomes_orchestrator::LayerContext;
use ngnomes_store::Store;

use crate::forge::Repo;
use crate::git::{git, Runner};

/// What is drafted for each advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Draft {
    PullRequest,
    Issue,
    Both,
}

impl Draft {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pr" | "mr" | "pull-request" | "merge-request" => Some(Self::PullRequest),
            "issue" => Some(Self::Issue),
            "both" => Some(Self::Both),
            _ => None,
        }
    }
    fn pr(self) -> bool {
        self != Self::Issue
    }
    fn issue(self) -> bool {
        self != Self::PullRequest
    }
}

pub fn severity(s: &str) -> Option<Option<Severity>> {
    Some(Some(match s.trim().to_ascii_lowercase().as_str() {
        "none" | "" => return Some(None),
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => return None,
    }))
}

#[derive(Debug, Clone)]
pub struct Options {
    pub draft: Draft,
    /// Advisory identifiers (or their trailing numbers); empty = all.
    pub only: Vec<String>,
    /// Write the commit messages by code, without a model call.
    pub no_model: bool,
}

/// What happens to one advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// A branch with the patch committed.
    Branch,
    /// No branch: drafts only, with the reason.
    DraftOnly(String),
    /// Too severe for a public fork: an issue draft for the project's
    /// private channel, nothing else.
    Withheld,
}

#[derive(Debug, Clone)]
pub struct Item {
    pub report: DisclosureReport,
    pub patch: Option<Patch>,
    pub branch: String,
    pub decision: Decision,
    /// The commit on the branch.
    pub commit: Option<String>,
    pub subject: String,
    pub body: String,
    /// Things the operator should know (a shared file name, a commit
    /// message written by code).
    pub remarks: Vec<String>,
    pub dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Prepared {
    pub dir: PathBuf,
    pub repo: PathBuf,
    pub base_commit: String,
    pub base_branch: String,
    pub upstream: Option<Repo>,
    pub items: Vec<Item>,
}

impl Prepared {
    pub fn branches(&self) -> Vec<&Item> {
        self.items.iter().filter(|i| i.commit.is_some()).collect()
    }
}

fn slug(s: &str) -> String {
    let mut out: String = s.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    out.trim_matches('-').chars().take(40).collect::<String>().trim_matches('-').to_string()
}

pub fn branch_name(prefix: &str, report: &DisclosureReport) -> String {
    let id = report.identifier.to_ascii_lowercase();
    format!("{prefix}{}-{}", id.strip_prefix("ngnomes-").unwrap_or(&id), slug(&report.function))
}

fn selected(report: &DisclosureReport, only: &[String]) -> bool {
    only.is_empty() || only.iter().any(|o| report.identifier.eq_ignore_ascii_case(o) || report.identifier.rsplit('-').next() == Some(o.as_str()))
}

/// Decide, for every selected advisory, whether it gets a branch.
pub fn plan(reports: &[DisclosureReport], patches: &[Patch], cfg: &PublishConfig, only: &[String], dir: &Path) -> Result<Vec<Item>, String> {
    let withhold = severity(&cfg.withhold_severity).ok_or_else(|| format!("publish.withhold_severity: `{}` is not none, info, low, medium, high or critical", cfg.withhold_severity))?;
    let mut items: Vec<Item> = Vec::new();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for report in reports.iter().filter(|r| selected(r, only)) {
        let patch = patches.iter().filter(|p| p.cluster.is_some() && p.cluster == report.cluster).max_by_key(|p| (p.validation.is_accepted(), p.created_at)).cloned();
        let decision = match (&patch, withhold) {
            (_, Some(limit)) if report.severity >= limit => Decision::Withheld,
            (Some(p), _) if p.validation.is_accepted() && !p.diff.trim().is_empty() => Decision::Branch,
            (Some(p), _) => Decision::DraftOnly(format!("its patch was not accepted ({})", p.why_not_accepted())),
            (None, _) => Decision::DraftOnly("it has no patch".into()),
        };
        let mut remarks = Vec::new();
        if decision == Decision::Branch {
            for f in ngnomes_patch::tools::created_files(&patch.as_ref().unwrap().diff) {
                match names.get(&f) {
                    Some(other) => remarks.push(format!("creates `{f}`, as does {other}: the two branches cannot both be merged as they are (re-run the patch layer to have one renamed)")),
                    None => {
                        names.insert(f, report.identifier.clone());
                    }
                }
            }
        }
        items.push(Item { branch: branch_name(&cfg.branch_prefix, report), dir: dir.join(report.identifier.to_ascii_lowercase()), report: report.clone(), patch, decision, commit: None, subject: String::new(), body: String::new(), remarks });
    }
    Ok(items)
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Commit one advisory's patch on its branch in the private clone.
#[allow(clippy::too_many_arguments)]
fn commit(runner: &dyn Runner, repo: &Path, cfg: &PublishConfig, base: &str, branch: &str, diff: &str, subject: &str, body: &str) -> Result<String, String> {
    // What makes a commit the same commit to a reader: tree, parent, author, message.
    let content = |rev: &str| git(runner, repo, &["log", "-1", "--format=%T%n%P%n%an%n%ae%n%B", rev], None).ok();
    let earlier = git(runner, repo, &["rev-parse", "--verify", "--quiet", &format!("refs/heads/{branch}^{{commit}}")], None).ok().map(|s| s.trim().to_string());
    let earlier = earlier.and_then(|sha| content(&sha).map(|c| (sha, c)));
    // A branch the operator moved onto a later commit of the project (to
    // follow a change upstream) is theirs: the stored patch is against the
    // scanned commit and would undo the move.
    if let Some((sha, _)) = &earlier {
        let parent = format!("{sha}^");
        let on_base = git(runner, repo, &["rev-parse", "--verify", "--quiet", &parent], None).map(|p| p.trim() == base).unwrap_or(true);
        if !on_base && git(runner, repo, &["merge-base", "--is-ancestor", base, &parent], None).is_ok() {
            return Ok(sha.clone());
        }
    }
    git(runner, repo, &["checkout", "--quiet", "--force", "-B", branch, base], None)?;
    let applied = git(runner, repo, &["apply", "--index", "--whitespace=nowarn", "-"], Some(diff));
    if let Err(e) = applied {
        let _ = git(runner, repo, &["reset", "--quiet", "--hard", base], None);
        return Err(format!("the patch does not apply to {base}: {e}"));
    }
    let mut args: Vec<String> = Vec::new();
    if !cfg.author_name.trim().is_empty() {
        args.extend(["-c".into(), format!("user.name={}", cfg.author_name.trim())]);
    }
    if !cfg.author_email.trim().is_empty() {
        args.extend(["-c".into(), format!("user.email={}", cfg.author_email.trim())]);
    }
    args.extend(["commit", "--quiet", "--no-verify", "--no-gpg-sign", "-F", "-"].map(String::from));
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    git(runner, repo, &argv, Some(&format!("{subject}\n\n{body}\n"))).map_err(|e| format!("{e} (set your git identity, or publish.author_name and publish.author_email)"))?;
    // Preparing again must not move a branch whose commit says the same:
    // a new hash would be a forced push to a branch under review.
    if let Some((sha, before)) = earlier {
        if content("HEAD").as_deref() == Some(before.as_str()) {
            git(runner, repo, &["reset", "--quiet", "--hard", &sha], None)?;
        }
    }
    Ok(git(runner, repo, &["rev-parse", "HEAD"], None)?.trim().to_string())
}

/// Prepare branches and drafts. Nothing leaves the machine.
#[allow(clippy::too_many_arguments)]
pub async fn prepare(ctx: Option<&LayerContext>, store: &dyn Store, scan: ScanId, root: &Path, data_dir: &Path, cfg: &PublishConfig, runner: &dyn Runner, opts: &Options) -> Result<Prepared, String> {
    let err = |e: ngnomes_core::error::Error| e.to_string();
    let reports = store.reports(scan).map_err(err)?;
    if reports.is_empty() {
        return Err("this scan has no reports; run the report layer first".into());
    }
    let patches = store.patches(scan).map_err(err)?;
    let guidelines: ProjectGuidelines = store.guidelines(scan).map_err(err)?.unwrap_or_default();
    let known: BTreeSet<String> = store.functions(scan).map_err(err)?.into_iter().map(|f| f.name).collect();
    let reproducers = store.reproducers(scan).map_err(err)?;
    let dir = data_dir.join("publish").join(scan.to_string());
    let mut items = plan(&reports, &patches, cfg, &opts.only, &dir)?;
    if items.is_empty() {
        return Err("no advisory matches the selection".into());
    }

    // The private clone: the checkout's committed history, nothing else.
    if !root.join(".git").exists() {
        return Err(format!("{} is not a git checkout; branches need the project's history", root.display()));
    }
    let repo = dir.join("repo");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !repo.join(".git").exists() {
        git(runner, &dir, &["clone", "--quiet", "--no-hardlinks", "--no-checkout", &root.to_string_lossy(), "repo"], None)?;
    } else {
        git(runner, &repo, &["fetch", "--quiet", "origin"], None)?;
    }
    let (origin_url, checkout_branch) = forge::origin(root);
    let upstream = origin_url.as_deref().and_then(|u| forge::parse_remote(u, &cfg.forge));
    let base_branch = if cfg.base.trim().is_empty() { checkout_branch.unwrap_or_else(|| "main".into()) } else { cfg.base.trim().to_string() };
    // Patches were validated on the scanned commit; that is the base.
    let scanned = items.iter().find_map(|i| i.report.commit.clone());
    let base_commit = match scanned {
        Some(c) => git(runner, &repo, &["rev-parse", "--verify", "--quiet", &format!("{c}^{{commit}}")], None).map_err(|_| format!("the scanned commit {c} is not in the checkout's history any more"))?.trim().to_string(),
        None => git(runner, &repo, &["rev-parse", "HEAD"], None)?.trim().to_string(),
    };

    let reports_dir = data_dir.join("reports").join(scan.to_string());
    let report_rules: Vec<_> = guidelines.rules_for(&["report"]).collect();
    let contribution_rules: Vec<_> = guidelines.rules_for(&["contribution", "code_style"]).filter(|r| r.topic == "contribution").collect();
    for item in &mut items {
        let report = &item.report;
        let reproducer = reproducers.iter().find(|r| Some(r.id) == report.reproducer);
        let advisory = std::fs::read_dir(&reports_dir).ok().and_then(|rd| rd.filter_map(|e| e.ok()).find(|e| e.file_name().to_string_lossy().starts_with(&format!("{}-", report.identifier.to_ascii_lowercase())))).map(|e| e.path());
        // Drafts of an earlier run with other options are not left behind.
        for stale in ["PR.md", "ISSUE.md"] {
            let _ = std::fs::remove_file(item.dir.join(stale));
        }
        let model = if opts.no_model { None } else { ctx };
        let mut lines: Vec<String> = Vec::new();
        match &item.decision {
            Decision::Branch => {
                let patch = item.patch.as_ref().expect("a branch has a patch");
                // A message already written for this very diff is kept: the
                // operator may have edited it, and a push must send what
                // was reviewed.
                let stamp = ngnomes_context::sources::sha256_hex(patch.diff.as_bytes());
                let kept = std::fs::read_to_string(item.dir.join("COMMIT_MSG")).ok().filter(|_| std::fs::read_to_string(item.dir.join(".diff")).map(|s| s.trim() == stamp).unwrap_or(false)).and_then(|m| m.split_once("\n\n").map(|(s, b)| (s.trim().to_string(), b.trim_end().to_string()))).filter(|(s, _)| !s.is_empty() && !s.contains('\n'));
                let (subject, body, by_model) = match kept {
                    Some((s, b)) => (s, b, true),
                    None => draft::commit_message(model, report, patch, &guidelines, &known).await,
                };
                if !by_model && !opts.no_model {
                    item.remarks.push("the commit message was written by code; reword it to the project's style".into());
                }
                match commit(runner, &repo, cfg, &base_commit, &item.branch, &patch.diff, &subject, &body) {
                    Ok(sha) => {
                        item.commit = Some(sha);
                        write(&item.dir.join("COMMIT_MSG"), &format!("{subject}\n\n{body}\n"))?;
                        write(&item.dir.join(".diff"), &stamp)?;
                        if opts.draft.pr() {
                            write(&item.dir.join("PR.md"), &draft::pull_request(&subject, &body, patch, reproducer))?;
                        }
                        lines.push(format!("Branch `{}` holds one commit on {}.", item.branch, &base_commit[..12.min(base_commit.len())]));
                    }
                    Err(e) => {
                        item.decision = Decision::DraftOnly(e.clone());
                        item.remarks.push(e);
                    }
                }
                item.subject = subject;
                item.body = body;
            }
            Decision::DraftOnly(why) => lines.push(format!("No branch: {why}.")),
            Decision::Withheld => lines.push(format!("WITHHELD: rated {:?}, at or above publish.withhold_severity. No branch was made and nothing is pushed, because a fork of a public project is public. Send the issue text through the project's private security channel.", report.severity)),
        }
        // An issue draft where asked, and always where there is no pull request to carry the finding.
        if opts.draft.issue() || item.commit.is_none() {
            // With a commit, its message is the summary; otherwise one is written.
            let (title, summary) = match item.commit {
                Some(_) => (report.title.clone(), item.body.clone()),
                None => draft::summary(model, report, &known).await,
            };
            write(&item.dir.join("ISSUE.md"), &draft::issue(&title, &summary, report, reproducer, item.commit.as_ref().map(|_| item.branch.as_str())))?;
            if let Some(dir) = advisory.as_ref().map(|d| d.join("reproducer")).filter(|d| d.is_dir()) {
                lines.push(format!("The issue says a reproducer is attached: attach the files in {} when you file it.", dir.display()));
            }
        }
        lines.extend(item.remarks.iter().cloned());
        lines.push("The drafts are for you to read, correct and send; nGnomes opens nothing on the project.".into());
        let rules: Vec<_> = if item.commit.is_some() && !opts.draft.issue() { contribution_rules.clone() } else { contribution_rules.iter().chain(report_rules.iter()).cloned().collect() };
        write(&item.dir.join("NOTES.md"), &draft::notes(report, &rules, &lines))?;
    }
    // Leave the clone on no branch, so every branch can be updated or deleted.
    let _ = git(runner, &repo, &["checkout", "--quiet", "--force", "--detach", &base_commit], None);
    let prepared = Prepared { dir: dir.clone(), repo, base_commit, base_branch, upstream, items };
    write(&dir.join("PLAN.md"), &plan_text(&prepared, None))?;
    Ok(prepared)
}

/// The plan as the operator reads it; with `fork`, where each pull
/// request is opened.
pub fn plan_text(p: &Prepared, fork: Option<&Repo>) -> String {
    let mut s = format!("# Publishing plan\n\nBase: {} ({}){}\nClone: {}\n\n", &p.base_commit[..12.min(p.base_commit.len())], p.base_branch, p.upstream.as_ref().map(|u| format!(" of {}", u.web())).unwrap_or_default(), p.repo.display());
    s.push_str("| Advisory | Severity | Branch | Commit subject / reason | Drafts |\n|---|---|---|---|---|\n");
    for i in &p.items {
        let (branch, what) = match (&i.decision, &i.commit) {
            (Decision::Branch, Some(_)) => (format!("`{}`", i.branch), i.subject.clone()),
            (Decision::Withheld, _) => ("withheld".to_string(), "too severe for a public fork; private channel only".to_string()),
            (Decision::DraftOnly(why), _) => ("none".to_string(), why.clone()),
            (Decision::Branch, None) => ("none".to_string(), "no commit".to_string()),
        };
        s.push_str(&format!("| {} | {:?} | {branch} | {} | `{}/` |\n", i.report.identifier, i.report.severity, what.replace('|', "/"), i.dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    }
    let remarks: Vec<String> = p.items.iter().flat_map(|i| i.remarks.iter().map(move |r| format!("- {}: {r}", i.report.identifier))).collect();
    if !remarks.is_empty() {
        s.push_str(&format!("\n## Remarks\n\n{}\n", remarks.join("\n")));
    }
    if let (Some(fork), Some(up)) = (fork, &p.upstream) {
        s.push_str("\n## Opening the pull requests\n\n");
        for i in p.branches() {
            s.push_str(&format!("- {}: {}\n", i.report.identifier, forge::compare_url(up, fork, &i.branch, &p.base_branch)));
        }
        s.push_str(&format!("\nIssues: {}\n", forge::new_issue_url(up)));
    }
    s
}

/// The operator's fork: the configured remote, or a fork made with the
/// forge's client.
pub fn resolve_fork(runner: &dyn Runner, p: &Prepared, cfg: &PublishConfig) -> Result<(String, Option<Repo>), String> {
    if !cfg.remote.trim().is_empty() {
        let url = cfg.remote.trim().to_string();
        return Ok((url.clone(), forge::parse_remote(&url, &cfg.forge)));
    }
    let up = p.upstream.as_ref().ok_or("the checkout's `origin` is not a GitHub or GitLab URL nGnomes recognises; set publish.remote to your fork (and publish.forge for a self-hosted forge)")?;
    let fork = forge::fork(runner, &p.dir, up)?;
    Ok((fork.url(&cfg.protocol), Some(fork)))
}

/// Push every prepared branch to the fork. A branch that exists there
/// with other content is left alone unless `force`.
pub fn push(runner: &dyn Runner, p: &Prepared, url: &str, force: bool) -> Vec<(String, Result<(), String>)> {
    let _ = git(runner, &p.repo, &["remote", "remove", "fork"], None);
    if let Err(e) = git(runner, &p.repo, &["remote", "add", "fork", url], None) {
        return vec![("fork".into(), Err(e))];
    }
    p.branches()
        .into_iter()
        .map(|i| {
            let spec = format!("refs/heads/{0}:refs/heads/{0}", i.branch);
            let mut args = vec!["push", "--quiet"];
            if force {
                args.push("--force");
            }
            args.extend(["fork", &spec]);
            (i.branch.clone(), git(runner, &p.repo, &args, None).map(|_| ()))
        })
        .collect()
}
