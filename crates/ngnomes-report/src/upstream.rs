//! Opt-in upstream duplicate check (`report.check_upstream`): GitHub issue
//! search and NVD keyword search by project and function name only. The
//! only network use after setup; off by default.

use ngnomes_core::domain::DuplicateHint;

pub async fn check(repo: Option<&str>, project: &str, function: &str) -> Vec<DuplicateHint> {
    let mut out = Vec::new();
    let client = match reqwest::Client::builder().user_agent("ngnomes/0.1 (duplicate check)").timeout(std::time::Duration::from_secs(20)).build() {
        Ok(c) => c,
        Err(_) => return out,
    };
    if let Some(repo) = repo {
        let url = format!("https://api.github.com/search/issues?q=repo:{repo}+{function}+in:title,body&per_page=5");
        if let Ok(resp) = client.get(&url).header("Accept", "application/vnd.github+json").send().await {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                for item in v["items"].as_array().into_iter().flatten().take(5) {
                    out.push(DuplicateHint { source: "github-issue".into(), reference: item["html_url"].as_str().unwrap_or("").to_string(), excerpt: item["title"].as_str().unwrap_or("").chars().take(200).collect() });
                }
            }
        }
    }
    let url = format!("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={}&resultsPerPage=5", urlencode(&format!("{project} {function}")));
    if let Ok(resp) = client.get(&url).send().await {
        if let Ok(v) = resp.json::<serde_json::Value>().await {
            for item in v["vulnerabilities"].as_array().into_iter().flatten().take(5) {
                let cve = &item["cve"];
                let desc = cve["descriptions"].as_array().and_then(|d| d.first()).and_then(|d| d["value"].as_str()).unwrap_or("");
                out.push(DuplicateHint { source: "nvd".into(), reference: cve["id"].as_str().unwrap_or("").to_string(), excerpt: desc.chars().take(200).collect() });
            }
        }
    }
    out
}

fn urlencode(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c.to_string() } else { format!("%{:02X}", c as u32) }).collect()
}
