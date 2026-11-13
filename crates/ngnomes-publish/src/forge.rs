//! Where the project lives and where the operator's fork goes: the
//! upstream is read from the checkout's `origin`, the fork is the
//! configured remote or one made with the forge's own command-line
//! client (`gh`, `glab`), which holds the operator's credentials so that
//! nGnomes never does.

use std::path::Path;

use crate::git::Runner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forge {
    GitHub,
    GitLab,
}

/// A repository on a forge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repo {
    pub forge: Forge,
    pub host: String,
    /// `owner/name`; GitLab groups may nest (`group/sub/name`).
    pub path: String,
}

impl Repo {
    pub fn owner(&self) -> &str {
        self.path.rsplit_once('/').map(|(o, _)| o).unwrap_or("")
    }
    pub fn name(&self) -> &str {
        self.path.rsplit_once('/').map(|(_, n)| n).unwrap_or(&self.path)
    }
    pub fn url(&self, protocol: &str) -> String {
        if protocol == "https" {
            format!("https://{}/{}.git", self.host, self.path)
        } else {
            format!("git@{}:{}.git", self.host, self.path)
        }
    }
    pub fn web(&self) -> String {
        format!("https://{}/{}", self.host, self.path)
    }
}

/// Parse a remote URL (`https://host/a/b.git`, `git@host:a/b.git`,
/// `ssh://git@host/a/b`). `forge` is `auto`, `github` or `gitlab`.
pub fn parse_remote(url: &str, forge: &str) -> Option<Repo> {
    let url = url.trim();
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).or_else(|| url.strip_prefix("ssh://")).or_else(|| url.strip_prefix("git://")).unwrap_or(url);
    let rest = rest.rsplit_once('@').map(|(_, r)| r).unwrap_or(rest);
    let (host, path) = rest.split_once([':', '/'])?;
    // `ssh://git@host:22/a/b`: drop a port.
    let path = match path.split_once('/') {
        Some((port, tail)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => tail,
        _ => path,
    };
    let path = path.trim_matches('/').trim_end_matches(".git").to_string();
    if host.is_empty() || !host.contains('.') || path.split('/').count() < 2 || path.split('/').any(str::is_empty) {
        return None;
    }
    let forge = match forge.trim().to_ascii_lowercase().as_str() {
        "github" => Forge::GitHub,
        "gitlab" => Forge::GitLab,
        _ if host.to_ascii_lowercase().contains("github") => Forge::GitHub,
        _ if host.to_ascii_lowercase().contains("gitlab") => Forge::GitLab,
        _ => return None,
    };
    Some(Repo { forge, host: host.to_string(), path })
}

/// The `origin` URL and the checked-out branch of a checkout, read from
/// its `.git` directory (nothing is run in the checkout).
pub fn origin(root: &Path) -> (Option<String>, Option<String>) {
    let mut url = None;
    let mut in_origin = false;
    for l in std::fs::read_to_string(root.join(".git/config")).unwrap_or_default().lines() {
        let l = l.trim();
        if l.starts_with('[') {
            in_origin = l.replace(' ', "") == "[remote\"origin\"]";
        } else if in_origin {
            if let Some(u) = l.strip_prefix("url").map(|r| r.trim_start().trim_start_matches('=').trim()) {
                url = Some(u.to_string());
            }
        }
    }
    let branch = std::fs::read_to_string(root.join(".git/HEAD")).ok().and_then(|h| h.trim().strip_prefix("ref: refs/heads/").map(String::from));
    (url, branch)
}

/// Where a pull (merge) request for `branch` of the fork is opened.
pub fn compare_url(upstream: &Repo, fork: &Repo, branch: &str, base: &str) -> String {
    match upstream.forge {
        Forge::GitHub => format!("{}/compare/{base}...{}:{branch}?expand=1", upstream.web(), fork.owner()),
        Forge::GitLab => format!("{}/-/merge_requests/new?merge_request%5Bsource_branch%5D={branch}&merge_request%5Btarget_branch%5D={base}", fork.web()),
    }
}

pub fn new_issue_url(upstream: &Repo) -> String {
    match upstream.forge {
        Forge::GitHub => format!("{}/issues/new", upstream.web()),
        Forge::GitLab => format!("{}/-/issues/new", upstream.web()),
    }
}

/// The client's command that forks `upstream` into the operator's account.
pub fn fork_command(upstream: &Repo) -> Vec<String> {
    let client = match upstream.forge {
        Forge::GitHub => "gh",
        Forge::GitLab => "glab",
    };
    let mut v: Vec<String> = [client, "repo", "fork", &upstream.path, "--clone=false"].iter().map(|s| s.to_string()).collect();
    if upstream.forge == Forge::GitHub {
        v.push("--remote=false".into());
    }
    v
}

fn login_command(forge: Forge) -> Vec<&'static str> {
    match forge {
        Forge::GitHub => vec!["gh", "api", "user"],
        Forge::GitLab => vec!["glab", "api", "user"],
    }
}

/// The operator's account on the upstream's forge, asked of its client.
pub fn login(runner: &dyn Runner, cwd: &Path, upstream: &Repo) -> Result<String, String> {
    let argv = login_command(upstream.forge);
    let mut env: Vec<(&str, &str)> = Vec::new();
    match upstream.forge {
        Forge::GitHub if upstream.host != "github.com" => env.push(("GH_HOST", &upstream.host)),
        Forge::GitLab if upstream.host != "gitlab.com" => env.push(("GITLAB_HOST", &upstream.host)),
        _ => {}
    }
    let out = runner.run(cwd, &argv, None, &env)?;
    if !out.ok() {
        return Err(format!("`{}` failed: {} (is the client installed and signed in?)", argv.join(" "), out.stderr.trim()));
    }
    let v: serde_json::Value = serde_json::from_str(&out.stdout).map_err(|e| format!("`{}`: {e}", argv.join(" ")))?;
    v["login"].as_str().or(v["username"].as_str()).map(String::from).ok_or_else(|| format!("`{}` did not name the account", argv.join(" ")))
}

/// Fork `upstream` into the operator's account (a fork that already
/// exists is reused by both clients) and name it.
pub fn fork(runner: &dyn Runner, cwd: &Path, upstream: &Repo) -> Result<Repo, String> {
    let who = login(runner, cwd, upstream)?;
    let cmd = fork_command(upstream);
    let argv: Vec<&str> = cmd.iter().map(String::as_str).collect();
    let out = runner.run(cwd, &argv, None, &[])?;
    if !out.ok() && !format!("{}{}", out.stdout, out.stderr).to_ascii_lowercase().contains("already exists") {
        return Err(format!("`{}` failed: {}", cmd.join(" "), out.stderr.trim()));
    }
    Ok(Repo { forge: upstream.forge, host: upstream.host.clone(), path: format!("{who}/{}", upstream.name()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remotes_parse_in_every_spelling() {
        let gh = Repo { forge: Forge::GitHub, host: "github.com".into(), path: "curl/curl".into() };
        for url in ["https://github.com/curl/curl.git", "https://github.com/curl/curl/", "git@github.com:curl/curl.git", "ssh://git@github.com/curl/curl", "ssh://git@github.com:22/curl/curl.git", "https://user:tok@github.com/curl/curl"] {
            assert_eq!(parse_remote(url, "auto").as_ref(), Some(&gh), "{url}");
        }
        let gl = parse_remote("git@gitlab.gnome.org:GNOME/sub/libxml2.git", "auto").unwrap();
        assert_eq!((gl.forge, gl.owner(), gl.name()), (Forge::GitLab, "GNOME/sub", "libxml2"));
        // A self-hosted forge is named in the config.
        assert_eq!(parse_remote("https://code.example.org/a/b.git", "auto"), None);
        assert_eq!(parse_remote("https://code.example.org/a/b.git", "gitlab").unwrap().forge, Forge::GitLab);
        for bad in ["/srv/git/curl", "github.com", "https://github.com/curl", ""] {
            assert_eq!(parse_remote(bad, "auto"), None, "{bad}");
        }
        assert_eq!((gh.url("ssh"), gh.url("https")), ("git@github.com:curl/curl.git".to_string(), "https://github.com/curl/curl.git".to_string()));
    }

    #[test]
    fn urls_and_commands_follow_the_forge() {
        let up = parse_remote("https://github.com/curl/curl.git", "auto").unwrap();
        let fork = Repo { path: "cam/curl".into(), ..up.clone() };
        assert_eq!(compare_url(&up, &fork, "ngnomes/x-1", "master"), "https://github.com/curl/curl/compare/master...cam:ngnomes/x-1?expand=1");
        assert_eq!(new_issue_url(&up), "https://github.com/curl/curl/issues/new");
        assert_eq!(fork_command(&up).join(" "), "gh repo fork curl/curl --clone=false --remote=false");
        let up = parse_remote("https://gitlab.gnome.org/GNOME/libxml2.git", "auto").unwrap();
        let fork = Repo { path: "cam/libxml2".into(), ..up.clone() };
        assert!(compare_url(&up, &fork, "ngnomes/x-1", "master").starts_with("https://gitlab.gnome.org/cam/libxml2/-/merge_requests/new?merge_request%5Bsource_branch%5D=ngnomes/x-1"));
        assert_eq!(fork_command(&up).join(" "), "glab repo fork GNOME/libxml2 --clone=false");
    }

    #[test]
    fn origin_is_read_from_the_checkout() {
        let root = std::env::temp_dir().join(format!("ngnomes-origin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://example.org/x/y.git\n[remote \"origin\"]\n\turl = https://github.com/curl/curl.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n").unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/master\n").unwrap();
        assert_eq!(origin(&root), (Some("https://github.com/curl/curl.git".to_string()), Some("master".to_string())));
        std::fs::remove_dir_all(&root).ok();
    }
}
