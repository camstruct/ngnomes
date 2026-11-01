//! # ngnomes-report — Layer 6, disclosure report
//!
//! One report per reproduced root-cause cluster, in AISLE's advisory
//! layout. The model writes the title and the Description block from the
//! record; code screens the prose (`screen`), computes severity and the
//! evidence level (`severity`), finds local duplicate hints (`identity`),
//! optionally queries upstream (`upstream`), assembles the Markdown and the
//! index (`markdown`), writes the report directory with copies of every
//! artifact, and exports SARIF (`sarif`). Reports stay in the data
//! directory (gitignored); the scope's disclosure intent is on every page.

pub mod identity;
pub mod markdown;
pub mod prompts;
pub mod sarif;
pub mod screen;
pub mod severity;
pub mod upstream;

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use async_trait::async_trait;
use ngnomes_core::config::{PipelineConfig, Tier};
use ngnomes_core::domain::{DefectCluster, DisclosureReport, Patch, Reproducer, Verdict, VulnerabilityCandidate};
use ngnomes_core::error::{Error, Result};
use ngnomes_llm::{ChatMessage, ChatRequest};
use ngnomes_orchestrator::{Layer, LayerContext, LayerReport};
use serde::Deserialize;
use uuid::Uuid;

pub const NAME: &str = "report";

#[derive(Debug, Default, Clone, Copy)]
pub struct ReportLayer;

impl ReportLayer {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ProseJson {
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    title: String,
    #[serde(deserialize_with = "ngnomes_context::sources::flex_string")]
    description: String,
}

fn slug(s: &str) -> String {
    let mut out: String = s.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    out.trim_matches('-').chars().take(40).collect()
}

/// Code-written fallback description when the model is unavailable or its
/// prose fails the screen twice.
fn fallback_description(c: &VulnerabilityCandidate, r: Option<&Reproducer>, p: Option<&Patch>) -> String {
    let mut s = format!("{} in `{}` ({}). {}", c.title, c.function_name, c.primary_location.file.display(), c.description.trim());
    if let Some(v) = &c.verification {
        if !v.reasoning.trim().is_empty() {
            s.push_str(&format!(" Verifier: {}", ngnomes_context::sources::cap(v.reasoning.trim(), 600)));
        }
    }
    if let Some(r) = r {
        if let Some(g) = &r.signature {
            s.push_str(&format!(" Reproduced: {} {} ({}).", g.tool, g.kind, g.headline.trim()));
        }
    }
    if let Some(p) = p {
        if let Some(rc) = &p.root_cause {
            s.push_str(&format!(" Root cause: {}", ngnomes_context::sources::cap(rc.invariant_violated.trim(), 600)));
        }
        if p.validation.is_accepted() {
            s.push_str(&format!(" Fix: {}", ngnomes_context::sources::cap(p.rationale.trim(), 600)));
        }
    }
    ngnomes_context::sources::cap(&s, 2400)
}

fn record_text(c: &VulnerabilityCandidate, r: Option<&Reproducer>, p: Option<&Patch>, members: usize) -> String {
    let mut s = format!("title: {}\nfile: {}\nfunction: {}\nfamily: {} {}\ndescription: {}\nlandmarks: {}\n", c.title, c.primary_location.file.display(), c.function_name, c.family.as_str(), c.cwe.as_ref().map(|x| x.0.clone()).unwrap_or_default(), c.description, c.landmarks);
    if let Some(v) = &c.verification {
        s.push_str(&format!("verifier evidence: {}\nverifier reasoning: {}\npath from entry: {}\nattacker_reachable: {}\napi_misuse_only: {}\n", v.evidence.join(" | "), v.reasoning, v.reachability_path.join(" → "), v.attacker_reachable, v.api_misuse_only));
    }
    if members > 1 {
        s.push_str(&format!("confirmed at {members} call sites (one root cause)\n"));
    }
    if let Some(r) = r {
        s.push_str(&format!("reproduced: outcome {:?}{}\n{}\n", r.outcome, r.signature.as_ref().map(|g| format!("; signal {} {}; headline: {}; frames: {}", g.tool, g.kind, g.headline, g.frames.join(" ← "))).unwrap_or_default(), r.build_and_run));
    }
    if let Some(p) = p {
        if let Some(rc) = &p.root_cause {
            s.push_str(&format!("root cause: creation site {} ({}); manifestation {}; invariant: {}; fix strategy: {}\n", rc.creation_site, rc.creation_landmarks, rc.manifestation_site, rc.invariant_violated, rc.fix_strategy));
        }
        s.push_str(&format!("patch {}: files {}; rationale: {}\nregression test: {}\n", if p.validation.is_accepted() { "VALIDATED" } else { "not accepted" }, p.files_changed.join(", "), p.rationale, p.regression_test.clone().unwrap_or_else(|| "none".into())));
        s.push_str(&format!("diff:\n{}\n", ngnomes_agent::truncate(&p.diff, 6000)));
    }
    s
}

/// Words for signals that were not observed (so the prose may not claim them).
fn wrong_signal_words(r: Option<&Reproducer>) -> Vec<&'static str> {
    let kind = r.and_then(|r| r.signature.as_ref()).map(|g| g.kind.clone()).unwrap_or_default();
    let all = [("heap-use-after-free", "use-after-free"), ("heap-buffer-overflow", "buffer overflow"), ("double-free", "double free"), ("signed-integer-overflow", "signed integer overflow"), ("data-race", "data race"), ("leak", "memory leak")];
    all.iter().filter(|(k, _)| *k != kind.as_str() && !(kind.contains("overflow") && k.contains("overflow") && !k.contains("integer"))).map(|(_, w)| *w).collect()
}

fn write_dir(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let path = dir.join(name);
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(path, bytes)?;
    Ok(())
}

#[async_trait]
impl Layer for ReportLayer {
    fn name(&self) -> &str {
        NAME
    }

    fn budget_secs(&self, cfg: &PipelineConfig) -> u64 {
        cfg.budgets.reporting
    }

    async fn run(&self, ctx: &LayerContext) -> Result<LayerReport> {
        let cfg = ctx.config.report.clone();
        let candidates: HashMap<Uuid, VulnerabilityCandidate> = ctx.store.candidates(ctx.scan)?.into_iter().map(|c| (c.id, c)).collect();
        let clusters: Vec<DefectCluster> = ctx.store.clusters(ctx.scan)?;
        let reproducers: Vec<Reproducer> = ctx.store.reproducers(ctx.scan)?;
        let patches: Vec<Patch> = ctx.store.patches(ctx.scan)?;
        let existing: Vec<Uuid> = ctx.store.reports(ctx.scan)?.into_iter().filter_map(|r| r.cluster).collect();
        let functions: BTreeSet<String> = ctx.store.functions(ctx.scan)?.into_iter().map(|f| f.name).collect();
        let inventory = ctx.store.inventory(ctx.scan)?.unwrap_or_default();
        let root = ctx.scope.root.clone();
        let project = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "project".into());
        let data_dir = ctx.config.data_dir_for(&root);
        let reports_dir = data_dir.join("reports").join(ctx.scan.to_string());
        let scan8 = ctx.scan.to_string()[..8].to_string();

        // ---- intake: reproduced cluster representatives, in store order
        let mut todo: Vec<(DefectCluster, VulnerabilityCandidate, Reproducer, Option<Patch>)> = Vec::new();
        for cl in &clusters {
            if existing.contains(&cl.id) {
                continue;
            }
            let Some(c) = candidates.get(&cl.representative) else { continue };
            let Some(r) = reproducers.iter().find(|r| r.cluster == Some(cl.id) && r.candidate == c.id && r.reproduced()) else { continue };
            let p = patches.iter().filter(|p| p.cluster == Some(cl.id)).max_by_key(|p| (p.validation.is_accepted(), p.created_at)).cloned();
            todo.push((cl.clone(), c.clone(), r.clone(), p));
        }
        let reported_candidates: BTreeSet<Uuid> = clusters.iter().filter(|cl| reproducers.iter().any(|r| r.cluster == Some(cl.id) && r.reproduced())).flat_map(|cl| cl.members.iter().copied()).collect();
        let mut unverified: Vec<VulnerabilityCandidate> = candidates.values().filter(|c| c.verdict() == Some(Verdict::Confirmed) && !reported_candidates.contains(&c.id) && !c.sources.iter().any(|s| s == "reproduction")).cloned().collect();
        unverified.sort_by(|a, b| b.priority.cmp(&a.priority));
        if todo.is_empty() && unverified.is_empty() {
            return Ok(LayerReport::new(format!("nothing to report ({} candidate(s), none confirmed or reproduced)", candidates.len())));
        }
        std::fs::create_dir_all(&reports_dir)?;
        let commit = identity::git_commit(&root);
        let tree_hash = {
            use ngnomes_context::sources::sha256_hex;
            let mut paths: Vec<_> = inventory.sources.iter().collect();
            paths.sort();
            let mut acc = String::new();
            for p in paths {
                acc.push_str(&p.to_string_lossy());
                acc.push('\n');
                if let Ok(b) = std::fs::read(root.join(p)) {
                    acc.push_str(&sha256_hex(&b));
                }
                acc.push('\n');
            }
            sha256_hex(acc.as_bytes())
        };
        let repo = identity::github_repo(&root);
        let existing_n = ctx.store.reports(ctx.scan)?.len();

        let mut written: Vec<(DisclosureReport, VulnerabilityCandidate)> = Vec::new();
        let mut model_off: Option<String> = None;
        let mut screened = 0usize;
        for (n, (cl, c, r, p)) in todo.into_iter().take(cfg.max_reports.max(1)).enumerate() {
            let mut rep = DisclosureReport::new(c.id, ctx.scope.authorization.coordinated_disclosure);
            rep.identifier = format!("NGNOMES-{}-{}", scan8, existing_n + n + 1);
            rep.cluster = Some(cl.id);
            rep.cwes = c.cwe.iter().map(|x| x.0.clone()).collect();
            rep.severity = severity::compute(&c, Some(&r));
            rep.evidence_level = severity::evidence_level(Some(&r), p.as_ref());
            rep.project = project.clone();
            rep.commit = commit.clone();
            rep.tree_hash = tree_hash.clone();
            rep.file = c.primary_location.file.to_string_lossy().into_owned();
            rep.function = c.function_name.clone();
            rep.reproducer = Some(r.id);
            rep.patch = p.as_ref().map(|p| p.id);
            // Duplicates: local always, upstream opt-in.
            let kw = identity::keywords(&format!("{} {}", c.title, c.description));
            let kw_refs: Vec<&str> = kw.iter().map(String::as_str).collect();
            rep.duplicates = identity::local_duplicates(&root, &c.function_name, &kw_refs);
            if cfg.check_upstream {
                rep.duplicates.extend(upstream::check(repo.as_deref(), &project, &c.function_name).await);
            }
            // Prose: model, screened; fallback by code.
            let record = record_text(&c, Some(&r), p.as_ref(), cl.members.len());
            let wrong = wrong_signal_words(Some(&r));
            let allowed = format!("{} {} {}", c.description, c.title, p.as_ref().map(|p| p.rationale.clone()).unwrap_or_default());
            // Anything the record names is fair game for the prose.
            let mut known = functions.clone();
            known.extend(screen::mentioned_functions(&record));
            let mut prose: Option<(String, String)> = None;
            if model_off.is_none() {
                let mut feedback = String::new();
                for _attempt in 0..2 {
                    let req = ChatRequest::new(vec![ChatMessage::system(prompts::SYSTEM), ChatMessage::user(format!("Record:\n{record}\n\nWord budget for the description: {}.{}", cfg.max_description_words, feedback))]).expect_json();
                    match ctx.complete_tier(Tier::Main, req).await {
                        Ok(resp) => {
                            let j: ProseJson = resp.json().unwrap_or_default();
                            let sr = screen::screen(&format!("{}\n{}", j.title, j.description), &known, &allowed, &wrong);
                            if sr.ok && !j.description.trim().is_empty() {
                                prose = Some((j.title, j.description));
                                break;
                            }
                            rep.screen_notes.extend(sr.problems.iter().cloned());
                            feedback = format!("\n\nYour previous draft was refused by the facts screen: {}. Fix these and answer again.", sr.problems.join("; "));
                        }
                        Err(Error::Provider(m)) => {
                            model_off = Some(m);
                            break;
                        }
                        Err(e) if e.to_string().contains("token budget") => {
                            model_off = Some(e.to_string());
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            match prose {
                Some((t, d)) => {
                    rep.title = if t.trim().is_empty() { c.title.clone() } else { t.trim().to_string() };
                    rep.description = d.trim().to_string();
                }
                None => {
                    screened += usize::from(!rep.screen_notes.is_empty());
                    rep.title = c.title.clone();
                    rep.description = fallback_description(&c, Some(&r), p.as_ref());
                    rep.screen_notes.push("description generated by code (model prose unavailable or refused)".into());
                }
            }
            rep.introduction = rep.description.lines().next().unwrap_or("").to_string();
            rep.explanation = rep.description.clone();
            rep.impact = format!("{} — {}", severity::label(rep.severity), severity::evidence_label(rep.evidence_level));

            // ---- directory
            let dir_name = format!("{}-{}", rep.identifier.to_ascii_lowercase(), slug(&c.function_name));
            let dir = reports_dir.join(&dir_name);
            rep.directory = dir.strip_prefix(&data_dir).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| dir.to_string_lossy().into_owned());
            let artifacts_meta: HashMap<String, String> = ctx.store.artifacts(ctx.scan)?.into_iter().map(|a| (a.id, a.kind)).collect();
            let mut copied: Vec<String> = Vec::new();
            // reproducer sources (artifacts in `files` order)
            let srcs: Vec<&String> = r.artifacts.iter().filter(|id| artifacts_meta.get(*id).map(|k| k == "reproducer-source").unwrap_or(false)).collect();
            for (path, id) in r.files.iter().zip(srcs.iter()) {
                if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                    let name = path.rsplit('/').next().unwrap_or(path);
                    write_dir(&dir.join("reproducer"), name, &b)?;
                    copied.push((*id).clone());
                }
            }
            for id in &r.artifacts {
                match artifacts_meta.get(id).map(String::as_str) {
                    Some("sanitizer-report") => {
                        if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                            write_dir(&dir.join("evidence"), "sanitizer-report.txt", &b)?;
                            copied.push(id.clone());
                        }
                    }
                    Some("run-log") => {
                        if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                            write_dir(&dir.join("evidence"), "run-log.txt", &b)?;
                            copied.push(id.clone());
                        }
                    }
                    _ => {}
                }
            }
            if let Some(p) = &p {
                write_dir(&dir, "fix.patch", p.diff.as_bytes())?;
                for id in &p.artifacts {
                    if artifacts_meta.get(id).map(|k| k == "validation-log").unwrap_or(false) {
                        if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                            write_dir(&dir.join("evidence"), "validation-log.txt", &b)?;
                            copied.push(id.clone());
                        }
                    }
                }
                // Regression test(s): the test-file hunks of the diff, extracted by code.
                let is_test = |path: &str| {
                    let l = path.to_ascii_lowercase();
                    l.split('/').any(|seg| matches!(seg, "test" | "tests" | "t" | "unittest" | "unittests")) || l.rsplit('/').next().map(|f| f.starts_with("test_") || f.ends_with("_test.c") || f.ends_with("_tests.c") || f.ends_with("test.c")).unwrap_or(false)
                };
                let mut test_files: Vec<String> = p.files_changed.iter().filter(|f| is_test(f)).cloned().collect();
                if let Some(t) = &p.regression_test {
                    if !test_files.contains(t) {
                        test_files.push(t.clone());
                    }
                }
                for t in &test_files {
                    let name = t.rsplit('/').next().unwrap_or(t);
                    let hunk: String = p.diff.split("--- ").filter(|part| part.lines().nth(1).map(|l| l.ends_with(t.as_str())).unwrap_or(false)).map(|part| format!("--- {part}")).collect();
                    if !hunk.is_empty() {
                        write_dir(&dir.join("tests"), &format!("{name}.patch"), hunk.as_bytes())?;
                    }
                }
            }
            rep.artifacts = copied;
            let guidance: Vec<(String, String)> = ctx
                .store
                .events(ctx.scan)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|e| match e.event {
                    ngnomes_core::events::Event::Guidance { target, text } if target == "scan" || target == format!("cluster:{}", cl.id) || e.cluster == Some(cl.id) => Some((target, text)),
                    _ => None,
                })
                .collect();
            let md = markdown::report_markdown(&markdown::Facts { report: &rep, candidate: &c, reproducer: Some(&r), patch: p.as_ref(), operator: &ctx.scope.authorization.operator, disclosure_days: cfg.disclosure_days, cluster_members: cl.members.len(), guidance });
            write_dir(&dir, "REPORT.md", md.as_bytes())?;
            let record_json = serde_json::json!({ "report": &rep, "candidate": &c, "cluster": &cl, "reproducer": &r, "patch": &p });
            write_dir(&dir, "report.json", serde_json::to_string_pretty(&record_json)?.as_bytes())?;
            ctx.finding("report", rep.id, format!("{} {} [{}] {}", rep.identifier, severity::label(rep.severity), severity::evidence_label(rep.evidence_level), rep.title));
            ctx.store.put_report(ctx.scan, rep.clone())?;
            written.push((rep, c));
        }

        // ---- index + SARIF over every report of the scan
        let all_reports: Vec<DisclosureReport> = ctx.store.reports(ctx.scan)?;
        let pairs: Vec<(DisclosureReport, VulnerabilityCandidate)> = all_reports.iter().filter_map(|r| candidates.get(&r.candidate).map(|c| (r.clone(), c.clone()))).collect();
        write_dir(&reports_dir, "INDEX.md", markdown::index_markdown(&pairs, &unverified, &ctx.scan.to_string()).as_bytes())?;
        if cfg.sarif {
            write_dir(&reports_dir, "findings.sarif", serde_json::to_string_pretty(&sarif::document(&all_reports))?.as_bytes())?;
        }

        let mut summary = format!("{} report(s) written to {} ({} unverified candidate(s) listed in INDEX.md)", written.len(), reports_dir.strip_prefix(&root).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| reports_dir.to_string_lossy().into_owned()), unverified.len());
        if let Some((r, _)) = written.first() {
            summary.push_str(&format!("; first: {} {} [{}] {}", r.identifier, severity::label(r.severity), severity::evidence_label(r.evidence_level), r.title));
        }
        if screened > 0 {
            summary.push_str(&format!("; {screened} description(s) fell back to code after the facts screen"));
        }
        if let Some(m) = model_off {
            summary.push_str(&format!("; MODEL PROSE UNAVAILABLE: {}", m.lines().next().unwrap_or("")));
        }
        Ok(LayerReport::new(summary).with_tasks(written.len() as u32))
    }
}
