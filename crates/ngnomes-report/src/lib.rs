//! # ngnomes-report — Layer 6, disclosure report
//!
//! One report per reproduced root-cause cluster, in an advisory
//! layout. The model writes the title and the Description block from the
//! record; code screens the prose (`screen`), computes severity and the
//! evidence level (`severity`), finds local duplicate hints (`identity`),
//! optionally queries upstream (`upstream`), carries what the project's
//! own documents ask of a report (`ngnomes_guidelines`), assembles the Markdown and the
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
use ngnomes_core::config::{PipelineConfig, ReproductionConfig, Tier};
use ngnomes_core::domain::{DefectCluster, DisclosureReport, Patch, ReportClass, Reproducer, Verdict, VulnerabilityCandidate};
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
    use ngnomes_context::sources::clip;
    let sentence = |t: &str| {
        let t = t.trim();
        if t.ends_with(['.', '!', '?', '…']) { t.to_string() } else { format!("{t}.") }
    };
    let mut s = format!("{} in `{}` ({}). {}", c.title.trim().trim_end_matches('.'), c.function_name, c.primary_location.file.display(), sentence(&clip(&c.description, 900)));
    if let Some(g) = r.and_then(|r| r.signature.as_ref()) {
        s.push_str(&format!("\n\nReproduced: {} {} ({}).", g.tool, g.kind, g.headline.trim()));
    }
    if let Some(p) = p {
        if let Some(rc) = p.root_cause.as_ref().filter(|rc| !rc.invariant_violated.trim().is_empty()) {
            s.push_str(&format!("\n\nRoot cause: {}", sentence(&clip(&rc.invariant_violated, 500))));
        }
        if p.validation.is_accepted() && !p.rationale.trim().is_empty() {
            s.push_str(&format!("\n\nFix: {}", sentence(&clip(&p.rationale, 500))));
        }
    }
    s
}

fn record_text(c: &VulnerabilityCandidate, r: Option<&Reproducer>, p: Option<&Patch>, members: usize) -> String {
    let mut s = format!("title: {}\nfile: {}\nfunction: {}\nfamily: {} {}\ndescription: {}\nlandmarks: {}\n", c.title, c.primary_location.file.display(), c.function_name, c.family.as_str(), c.cwe.as_ref().map(|x| x.0.clone()).unwrap_or_default(), c.description, c.landmarks);
    if let Some(v) = &c.verification {
        s.push_str(&format!("verifier evidence: {}\nverifier reasoning: {}\npath from entry: {}\nattacker_reachable: {}\napi_misuse_only: {}\n", v.evidence.join(" | "), v.reasoning, v.reachability_path.join(" → "), v.attacker_reachable, v.api_misuse_only));
        if !v.configuration.trim().is_empty() {
            s.push_str(&format!("configuration the trigger needs: {}\n", v.configuration.trim()));
        }
    }
    s.push_str(&format!("trigger decided by: {}\n", markdown::trigger_words(c.decided_by())));
    let reasons = severity::bug_reasons(c, r);
    if reasons.is_empty() {
        s.push_str("class: vulnerability (input data reaches the defect through the project's interface)\n");
    } else {
        s.push_str(&format!("class: BUG, not a vulnerability, because {}. Write it as a bug report: do not call it a vulnerability or a security issue and do not speak of an attacker.\n", reasons.join("; ")));
    }
    if members > 1 {
        s.push_str(&format!("confirmed at {members} call sites (one root cause)\n"));
    }
    if let Some(r) = r {
        s.push_str(&format!("reproduced: outcome {:?}{}\n{}\n", r.outcome, r.signature.as_ref().map(|g| format!("; signal {} {}; headline: {}; frames: {}", g.tool, g.kind, g.headline, ngnomes_repro::outcome::shown(&g.frames))).unwrap_or_default(), r.build_and_run));
    }
    if let Some(p) = p {
        if let Some(rc) = &p.root_cause {
            s.push_str(&format!("root cause: creation site {} ({}); manifestation {}; invariant: {}; fix strategy: {}\n", rc.creation_site, rc.creation_landmarks, rc.manifestation_site, rc.invariant_violated, rc.fix_strategy));
        }
        s.push_str(&format!("patch {}: files {}; rationale: {}\nregression test: {}\n", if p.validation.is_accepted() { "VALIDATED" } else { "not accepted" }, p.files_changed.join(", "), p.rationale, match (&p.regression_test, p.validation.regression_test_kind) {
            (Some(t), Some(ngnomes_core::domain::RegressionKind::ProjectSuite)) => format!("{t} (in the project's own suite)"),
            (Some(t), Some(ngnomes_core::domain::RegressionKind::Standalone)) => format!("{t} (a standalone driver)"),
            (Some(t), None) => t.clone(),
            (None, _) => "none".into(),
        }));
        s.push_str(&format!("diff:\n{}\n", ngnomes_agent::truncate(&p.diff, 6000)));
    }
    s
}

/// Words for signals that were not observed (so the prose may not claim them).
fn wrong_signal_words(r: Option<&Reproducer>) -> Vec<&'static str> {
    let kind = r.and_then(|r| r.signature.as_ref()).map(|g| g.kind.clone()).unwrap_or_default();
    let all = [("heap-use-after-free", "use-after-free"), ("heap-buffer-overflow", "buffer overflow"), ("double-free", "double free"), ("signed-integer-overflow", "signed integer overflow"), ("data-race", "data race"), ("leak", "memory leak")];
    // A write outside an object seen under the debugger is an overflow
    // too, in memory the sanitizer does not guard.
    let overflow = kind.contains("overflow") || kind == "write-outside-object";
    if kind == "access-after-release" {
        // A use after the project's own release is a use after free in
        // ordinary words.
        return all.iter().filter(|(k, _)| *k != "heap-use-after-free").map(|(_, w)| *w).collect();
    }
    all.iter().filter(|(k, _)| *k != kind.as_str() && !(overflow && k.contains("overflow") && !k.contains("integer"))).map(|(_, w)| *w).collect()
}

/// The patch an advisory ships: only one the patch layer accepted. A patch
/// that failed validation may not even compile, and a maintainer who is
/// handed it reads it as a proposed fix, so it is named in the
/// Remediation section with why it was not accepted and nothing of it is
/// shipped: no `fix.patch`, no `tests/`, no validation log.
pub fn shipped_patch(p: Option<&Patch>) -> Option<&Patch> {
    p.filter(|p| p.validation.is_accepted())
}

/// The patch as `report.json` records it: whole when it is shipped, and
/// without its diff and rationale when it is not.
pub fn recorded_patch(p: &Patch) -> Patch {
    let mut p = p.clone();
    if !p.validation.is_accepted() {
        p.diff.clear();
        p.rationale.clear();
    }
    p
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
        let listed: Vec<VulnerabilityCandidate> = ctx.store.candidates(ctx.scan)?;
        let candidates: HashMap<Uuid, VulnerabilityCandidate> = listed.iter().map(|c| (c.id, c.clone())).collect();
        let clusters: Vec<DefectCluster> = ctx.store.clusters(ctx.scan)?;
        let reproducers: Vec<Reproducer> = ctx.store.reproducers(ctx.scan)?;
        let patches: Vec<Patch> = ctx.store.patches(ctx.scan)?;
        // Reports already written, by cluster. One is kept while it still
        // describes the cluster's reproducer and patch; when either was
        // replaced it is written again under the same identifier, and when
        // the cluster is no longer reproduced it is withdrawn.
        let mut stored: Vec<DisclosureReport> = ctx.store.reports(ctx.scan)?;
        let functions: BTreeSet<String> = ctx.store.functions(ctx.scan)?.into_iter().map(|f| f.name).collect();
        let inventory = ctx.store.inventory(ctx.scan)?.unwrap_or_default();
        // The facts, for reading how a stored reproducer reaches its defect.
        let graph = ngnomes_discovery::graph::Graph::load(ctx)?;
        let root = ctx.scope.root.clone();
        let project = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "project".into());
        let data_dir = ctx.config.data_dir_for(&root);
        let reports_dir = data_dir.join("reports").join(ctx.scan.to_string());
        let scan8 = ctx.scan.to_string()[..8].to_string();
        // The validated build profile, for the proof of concept's build commands.
        let profile = {
            let fingerprint = ngnomes_build::layer::env_fingerprint(&ctx.config.sandbox);
            ngnomes_build::project_key(&root, &inventory, &fingerprint).ok().and_then(|k| ctx.store.build_profile(&k).ok().flatten())
        };
        let credit = if cfg.credit.trim().is_empty() { ctx.scope.operator.clone() } else { cfg.credit.trim().to_string() };

        // ---- intake: reproduced cluster representatives, in store order.
        // Documented behaviour is never reported, whatever reproduced it:
        // its trigger breaks a rule the project's documentation states
        // (`Verification::documented_misuse`), so the library works as
        // documented, and the index lists it as that instead.
        let documented_record = |r: &Reproducer| candidates.get(&r.candidate).is_some_and(|c| c.documented_misuse());
        let mut todo: Vec<(DefectCluster, VulnerabilityCandidate, Reproducer, Option<Patch>)> = Vec::new();
        let mut reportable: BTreeSet<Uuid> = BTreeSet::new();
        let mut kept_ids: HashMap<Uuid, String> = HashMap::new();
        for cl in &clusters {
            let Some(c) = candidates.get(&cl.representative).filter(|c| !c.documented_misuse()) else { continue };
            let Some(r) = reproducers.iter().find(|r| r.cluster == Some(cl.id) && r.candidate == c.id && r.reproduced()) else { continue };
            let p = patches.iter().filter(|p| p.cluster == Some(cl.id)).max_by_key(|p| (p.validation.is_accepted(), p.created_at)).cloned();
            reportable.insert(cl.id);
            if let Some(prior) = stored.iter().find(|s| s.cluster == Some(cl.id)) {
                // The directory holds the shipped patch and nothing else: a
                // `fix.patch` an earlier version wrote for a patch that was
                // not accepted is taken out by writing the report again.
                let on_disk = std::fs::read_to_string(data_dir.join(&prior.directory).join("fix.patch")).ok();
                let same_patch = prior.patch == p.as_ref().map(|p| p.id)
                    && match shipped_patch(p.as_ref()) {
                        Some(p) => p.diff.is_empty() || on_disk.as_deref() == Some(p.diff.as_str()),
                        None => on_disk.is_none(),
                    };
                if prior.reproducer == Some(r.id) && same_patch {
                    continue;
                }
                kept_ids.insert(cl.id, prior.identifier.clone());
            }
            todo.push((cl.clone(), c.clone(), r.clone(), p));
        }
        // A cluster's members count as reproduced once a record that shows
        // a defect is filed under it: one whose candidate is documented
        // behaviour shows the library working as documented.
        let reported_candidates: BTreeSet<Uuid> = clusters.iter().filter(|cl| reproducers.iter().any(|r| r.cluster == Some(cl.id) && r.reproduced() && !documented_record(r))).flat_map(|cl| cl.members.iter().copied()).collect();
        // Clusters whose reproduction the provider's safeguards ended:
        // nothing was concluded about them, so they are listed apart, with
        // their members, and not as candidates that did not reproduce. The
        // index says how to make them again, so it lists those a resume
        // asked to would make again (`cluster::Plan::fate`): not one whose
        // candidate reproduction no longer takes in, nor one another record
        // of its candidate stands for.
        let retry = ngnomes_repro::cluster::plan(&listed, &reproducers, &clusters, &ReproductionConfig { retry_refused: true, ..ctx.config.reproduction.clone() });
        let refused: Vec<(&Reproducer, &VulnerabilityCandidate, Vec<Uuid>, bool)> = reproducers
            .iter()
            .filter(|r| r.was_refused() && !reported_candidates.contains(&r.candidate))
            .filter_map(|r| {
                let fate = retry.fate(r);
                if matches!(fate, ngnomes_repro::cluster::Fate::Dropped | ngnomes_repro::cluster::Fate::Stands) {
                    return None;
                }
                let c = candidates.get(&r.candidate)?;
                let members = clusters.iter().find(|cl| Some(cl.id) == r.cluster).map(|cl| cl.members.clone()).unwrap_or_else(|| vec![c.id]);
                Some((r, c, members, fate == ngnomes_repro::cluster::Fate::Left))
            })
            .collect();
        let in_refused: BTreeSet<Uuid> = refused.iter().flat_map(|(_, c, members, _)| members.iter().copied().chain([c.id])).collect();
        // What reproduction left out on purpose is listed apart from what it did not get to.
        let left_out = |c: &VulnerabilityCandidate| c.misuse_only() && !ctx.config.reproduction.include_misuse;
        let mut unverified: Vec<VulnerabilityCandidate> = candidates.values().filter(|c| c.verdict() == Some(Verdict::Confirmed) && !c.documented_misuse() && !left_out(c) && !reported_candidates.contains(&c.id) && !in_refused.contains(&c.id) && !c.sources.iter().any(|s| s == "reproduction")).cloned().collect();
        unverified.sort_by(|a, b| b.priority.cmp(&a.priority));
        // Real as far as the verifier went, and reached only by misusing
        // the interface: not reproduced, not reported. A signal a
        // reproduction ran into that carries the misuse of the reproducer
        // that raised it was observed, not left out.
        let mut misuse: Vec<VulnerabilityCandidate> = candidates.values().filter(|c| left_out(c) && !c.promoted() && !c.documented_misuse() && !reported_candidates.contains(&c.id)).cloned().collect();
        misuse.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.title.cmp(&b.title)));
        // Set aside by the verifier: the trigger breaks a documented rule.
        // One a reproduction showed all the same is listed with its signal:
        // its own record, or one filed under a cluster that holds it.
        let shown_by = |c: &VulnerabilityCandidate| {
            let own = reproducers.iter().find(|r| r.candidate == c.id && r.reproduced());
            let held = || reproducers.iter().find(|r| r.reproduced() && clusters.iter().any(|cl| Some(cl.id) == r.cluster && (cl.representative == c.id || cl.members.contains(&c.id))));
            own.or_else(held).map(|r| r.signature.as_ref().map(|g| format!("{} {}", g.tool, g.kind)).unwrap_or_else(|| format!("{:?}", r.outcome)))
        };
        let mut documented: Vec<markdown::Documented> = candidates.values().filter(|c| c.verdict() != Some(Verdict::Rejected) && c.documented_misuse() && !reported_candidates.contains(&c.id)).map(|c| markdown::Documented { candidate: c.clone(), reproduced: shown_by(c) }).collect();
        documented.sort_by(|a, b| b.candidate.priority.cmp(&a.candidate.priority).then_with(|| a.candidate.title.cmp(&b.candidate.title)));
        if todo.is_empty() && unverified.is_empty() && documented.is_empty() && misuse.is_empty() && refused.is_empty() {
            return Ok(LayerReport::new(format!("nothing to report ({} candidate(s), none confirmed or reproduced)", candidates.len())));
        }
        std::fs::create_dir_all(&reports_dir)?;
        // What the project's own documents ask of a vulnerability report:
        // the record the patch layer mined, or mined here from the tree
        // and the pages it links to (no container, so no lint).
        let guidelines = match ctx.store.guidelines(ctx.scan)? {
            Some(g) => g,
            None if todo.is_empty() => Default::default(),
            None => ngnomes_guidelines::ensure(ctx, &std::sync::Arc::new(inventory.clone()), None, &[]).await?.0,
        };
        let report_rules: Vec<ngnomes_core::domain::GuidelineRule> = guidelines.rules_for(&["report"]).cloned().collect();
        let report_guidance = if report_rules.is_empty() { String::new() } else { format!("\n\nWhat this project asks of a vulnerability report (from its own documents). Follow it for wording and for what the description covers, within the hard rules above:\n{}", ngnomes_guidelines::rules_text(&guidelines, &["report"])) };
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
        // Withdraw reports of clusters that are no longer reproduced, and
        // the ones about to be written again.
        let (mut withdrawn, mut withdrawn_documented) = (0usize, 0usize);
        let (keep, drop): (Vec<DisclosureReport>, Vec<DisclosureReport>) = std::mem::take(&mut stored).into_iter().partition(|s| s.cluster.map(|c| reportable.contains(&c) && !kept_ids.contains_key(&c)).unwrap_or(true));
        for old in &drop {
            let dir = data_dir.join(&old.directory);
            if !old.directory.is_empty() && dir.starts_with(&reports_dir) && dir != reports_dir {
                let _ = std::fs::remove_dir_all(&dir);
            }
            if !old.cluster.map(|c| reportable.contains(&c)).unwrap_or(false) {
                if candidates.get(&old.candidate).is_some_and(|c| c.documented_misuse()) {
                    withdrawn_documented += 1;
                    ctx.note(format!("{} withdrawn: its candidate is documented behaviour (the trigger breaks a rule the project's documentation states), which is never reported; INDEX.md lists it as that", old.identifier));
                } else {
                    withdrawn += 1;
                    ctx.note(format!("{} withdrawn: its cluster is no longer reproduced", old.identifier));
                }
            }
        }
        stored = keep;
        if !drop.is_empty() {
            ctx.store.replace_reports(ctx.scan, stored.clone())?;
        }
        // A new report takes the number after the highest ever used.
        let number = |r: &DisclosureReport| r.identifier.rsplit('-').next().and_then(|n| n.parse::<usize>().ok()).unwrap_or(0);
        let mut next_number = stored.iter().chain(drop.iter()).map(number).max().unwrap_or(0);

        let mut written: Vec<(DisclosureReport, VulnerabilityCandidate)> = Vec::new();
        let mut model_off: Option<String> = None;
        let mut screened = 0usize;
        for (cl, c, mut r, p) in todo.into_iter().take(cfg.max_reports.max(1)) {
            if ctx.control.cancelled() {
                break;
            }
            if (r.allocation_failure_injected.is_none() || r.approach.is_none()) && r.expected_matched {
                // Records written before these were read from the
                // reproducer: decide them from the stored sources and
                // commands.
                let meta: HashMap<String, String> = ctx.store.artifacts(ctx.scan)?.into_iter().map(|a| (a.id, a.kind)).collect();
                let mut texts: Vec<(String, String)> = Vec::new();
                for (path, id) in r.files.iter().zip(r.artifacts.iter().filter(|id| meta.get(*id).map(|k| k == "reproducer-source").unwrap_or(false))) {
                    if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                        texts.push((path.clone(), String::from_utf8_lossy(&b).into_owned()));
                    }
                }
                // A replay of a campaign's input is read as Layer 4 reads
                // it: from the files its commands name, and its own cap.
                if r.found_by_campaign() {
                    let replay = r.matched_run().map(|m| (m.build_command.clone(), m.run_command.clone())).unwrap_or_default();
                    texts.retain(|(p, _)| ngnomes_repro::fuzz::in_replay(p, &replay.0, &replay.1));
                }
                if r.allocation_failure_injected.is_none() {
                    r.allocation_failure_injected = injection_of(&r, &texts);
                }
                if r.approach.is_none() && !texts.is_empty() {
                    let root = ctx.scope.root.clone();
                    r.approach = Some(ngnomes_repro::approach::of(&graph, &inventory.sources, &|p| std::fs::read_to_string(root.join(p)).ok(), texts.iter().map(|(p, t)| (p.as_str(), t.as_str()))));
                }
            }
            let mut rep = DisclosureReport::new(c.id, true);
            rep.identifier = kept_ids.get(&cl.id).cloned().unwrap_or_else(|| {
                next_number += 1;
                format!("NGNOMES-{scan8}-{next_number}")
            });
            rep.cluster = Some(cl.id);
            rep.cwes = c.cwe.iter().map(|x| x.0.clone()).collect();
            rep.severity = severity::compute(&c, Some(&r));
            rep.class = Some(severity::classify(&c, Some(&r)));
            rep.class_reasons = severity::bug_reasons(&c, Some(&r));
            let is_bug = rep.class == Some(ReportClass::Bug);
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
                    let req = ChatRequest::new(vec![ChatMessage::system(prompts::SYSTEM), ChatMessage::user(format!("Record:\n{record}{report_guidance}\n\nWord budget for the description: {}.{}", cfg.max_description_words, feedback))]).expect_json();
                    match ctx.complete_tier(Tier::Main, req).await {
                        Ok(resp) => {
                            let j: ProseJson = resp.json().unwrap_or_default();
                            let mut sr = screen::screen(&format!("{}\n{}", j.title, j.description), &known, &allowed, &wrong);
                            if is_bug {
                                sr.problems.extend(screen::class_problems(&format!("{}\n{}", j.title, j.description)));
                                sr.ok = sr.problems.is_empty();
                            }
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
                    // What discovery wrote before anything ran: kept
                    // where it describes the code, dropped where it
                    // claims an outcome that was not observed.
                    let extra: &[&str] = if is_bug { screen::VULNERABILITY_WORDS } else { &[] };
                    let title = screen::without_unobserved(&c.title, &wrong, extra);
                    rep.title = if title.is_empty() { format!("{} in {}", r.signature.as_ref().map(|g| g.kind.replace('-', " ")).unwrap_or_else(|| "Defect".into()), c.function_name) } else { title };
                    rep.description = screen::without_unobserved(&fallback_description(&c, Some(&r), p.as_ref()), &wrong, extra);
                    rep.screen_notes.push("description generated by code (model prose unavailable or refused); sentences claiming a signal that was not observed were left out".into());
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
            let flags = ngnomes_repro::portable::flags_for(&r.sanitizer);
            // A replay of an input a fuzzing campaign found ships what it is
            // made of, the files its commands name, and the input's bytes as
            // a raw file beside the hex file the replay reads.
            let replay = r.matched_run().filter(|m| m.campaign.is_some()).map(|m| (m.build_command.clone(), m.run_command.clone()));
            let input = replayed_input(&r);
            let mut fuzz_input: Option<(String, usize)> = None;
            for (path, id) in r.files.iter().zip(srcs.iter()) {
                if replay.as_ref().is_some_and(|(build, run)| !ngnomes_repro::fuzz::in_replay(path, build, run)) {
                    continue;
                }
                if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                    let name = path.rsplit('/').next().unwrap_or(path);
                    write_dir(&dir.join("reproducer"), name, &portable_source(&b, &c, &r, &flags, Some(path)))?;
                    copied.push((*id).clone());
                    if input.as_deref() == Some(path.as_str()) {
                        if let Ok(raw) = ngnomes_repro::fuzz::unhex(&String::from_utf8_lossy(&b)) {
                            let bin = bin_name(path);
                            write_dir(&dir.join("reproducer"), &bin, &raw)?;
                            fuzz_input = Some((bin, raw.len()));
                        }
                    }
                }
            }
            // A hang's matched run keeps no sanitizer's report but the stacks
            // the harness's debugger took: its own artifact is written under a
            // name of its own. Another run that ran out of time kept stacks
            // too, of an attempt that placed nothing: no evidence, and no
            // sanitizer's report. Any other run's report is written as a
            // report.
            let stacks: std::collections::HashSet<&String> = if r.signature.as_ref().is_some_and(|g| g.tool == ngnomes_repro::outcome::TIMEOUT_TOOL) { r.runs.iter().filter(|run| run.matched_expected).flat_map(|run| run.artifacts.iter()).collect() } else { Default::default() };
            let refused: std::collections::HashSet<&String> = r.runs.iter().filter(|run| !run.matched_expected && run.outcome == ngnomes_core::domain::ReproOutcome::HangTimeout).flat_map(|run| run.artifacts.iter()).filter(|id| !stacks.contains(id)).collect();
            for id in &r.artifacts {
                match artifacts_meta.get(id).map(String::as_str) {
                    Some("sanitizer-report") if refused.contains(id) => {}
                    Some("sanitizer-report") => {
                        if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                            let name = if stacks.contains(id) { "hang-stacks.txt" } else { "sanitizer-report.txt" };
                            write_dir(&dir.join("evidence"), name, &portable_text(&b))?;
                            copied.push(id.clone());
                        }
                    }
                    Some("run-log") => {
                        if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                            write_dir(&dir.join("evidence"), "run-log.txt", &portable_text(&b))?;
                            copied.push(id.clone());
                        }
                    }
                    Some("peer-record") => {
                        if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                            write_dir(&dir.join("evidence"), "peer-record.txt", &portable_text(&b))?;
                            copied.push(id.clone());
                        }
                    }
                    Some("observation") => {
                        if let Some(b) = ctx.store.artifact_bytes(ctx.scan, id)? {
                            write_dir(&dir.join("evidence"), "observation.txt", &portable_text(&b))?;
                            copied.push(id.clone());
                        }
                    }
                    _ => {}
                }
            }
            // A reproduction that rests on the debugger or on the loopback
            // peer: the fixed script and peer, and the specifications it
            // ran with, so it can be repeated by hand.
            if let Some(by_hand) = ngnomes_repro::observe::by_hand(&r, "reproducer") {
                for (name, bytes) in &by_hand.files {
                    write_dir(&dir.join("reproducer"), name, bytes)?;
                }
            }
            if let Some(p) = shipped_patch(p.as_ref()) {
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
            let sanitized_build = profile.as_ref().map(|pr| sanitized_build_commands(pr, &r.sanitizer)).unwrap_or_default();
            let md = markdown::report_markdown(&markdown::Facts { report: &rep, candidate: &c, reproducer: Some(&r), patch: p.as_ref(), operator: &credit, disclosure_days: cfg.disclosure_days, sanitized_build, cluster_members: cl.members.len(), guidance, project_rules: &report_rules, fuzz_input });
            write_dir(&dir, "REPORT.md", md.as_bytes())?;
            let record_json = serde_json::json!({ "report": &rep, "candidate": &c, "cluster": &cl, "reproducer": &r, "patch": p.as_ref().map(recorded_patch) });
            write_dir(&dir, "report.json", serde_json::to_string_pretty(&record_json)?.as_bytes())?;
            ctx.finding("report", rep.id, format!("{} {} [{}] {}", rep.identifier, severity::label(rep.severity), severity::evidence_label(rep.evidence_level), rep.title));
            // Stored as soon as it is written, in identifier order.
            stored.push(rep.clone());
            stored.sort_by_key(number);
            ctx.store.replace_reports(ctx.scan, stored.clone())?;
            written.push((rep, c));
        }

        // ---- index + SARIF over every report of the scan
        let mut all_reports: Vec<DisclosureReport> = ctx.store.reports(ctx.scan)?;
        // A report written before reports were classed is classed now,
        // from the same records, so the index can say which is which.
        let mut classed = false;
        for rep in all_reports.iter_mut().filter(|r| r.class.is_none()) {
            if let Some(c) = candidates.get(&rep.candidate) {
                let r = reproducers.iter().find(|r| Some(r.id) == rep.reproducer);
                rep.class = Some(severity::classify(c, r));
                rep.class_reasons = severity::bug_reasons(c, r);
                classed = true;
            }
        }
        if classed {
            ctx.store.replace_reports(ctx.scan, all_reports.clone())?;
        }
        let pairs: Vec<(DisclosureReport, VulnerabilityCandidate)> = all_reports.iter().filter_map(|r| candidates.get(&r.candidate).map(|c| (r.clone(), c.clone()))).collect();
        // Where the store keeps the last reproducer files of each refused cluster.
        let stored_at: HashMap<String, (String, String)> = if refused.is_empty() { HashMap::new() } else { ctx.store.artifacts(ctx.scan)?.into_iter().map(|a| (a.id, (a.kind, a.path.to_string_lossy().into_owned()))).collect() };
        let mut refused_rows: Vec<markdown::Refused> = refused
            .iter()
            .map(|(r, c, members, narrowed_out)| {
                let sources = r.artifacts.iter().filter_map(|id| stored_at.get(id).filter(|(kind, _)| kind == "reproducer-source").map(|(_, path)| path.clone()));
                let files = r.files.iter().zip(sources).map(|(name, path)| (name.rsplit('/').next().unwrap_or(name).to_string(), path)).collect();
                markdown::Refused { candidate: (*c).clone(), others: members.iter().filter(|m| **m != c.id).count(), files, narrowed_out: *narrowed_out }
            })
            .collect();
        refused_rows.sort_by(|a, b| b.candidate.priority.cmp(&a.candidate.priority).then_with(|| a.candidate.title.cmp(&b.candidate.title)));
        write_dir(&reports_dir, "INDEX.md", markdown::index_markdown(&pairs, &unverified, &documented, &misuse, &refused_rows, &ctx.scan.to_string()).as_bytes())?;
        if cfg.sarif {
            write_dir(&reports_dir, "findings.sarif", serde_json::to_string_pretty(&sarif::document(&all_reports))?.as_bytes())?;
        }

        let bugs = written.iter().filter(|(r, _)| r.class == Some(ReportClass::Bug)).count();
        let mut summary = format!("{} report(s) written to {}: {} vulnerabilit{}, {} bug(s) ({} unverified candidate(s) listed in INDEX.md)", written.len(), reports_dir.strip_prefix(&root).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| reports_dir.to_string_lossy().into_owned()), written.len() - bugs, if written.len() - bugs == 1 { "y" } else { "ies" }, bugs, unverified.len());
        if let Some((r, _)) = written.first() {
            summary.push_str(&format!("; first: {} {} [{}] {}", r.identifier, severity::label(r.severity), severity::evidence_label(r.evidence_level), r.title));
        }
        if !refused_rows.is_empty() {
            summary.push_str(&format!("; {} cluster(s) the provider's safeguards refused, nothing concluded, listed apart in INDEX.md", refused_rows.len()));
        }
        if !documented.is_empty() {
            let shown = documented.iter().filter(|d| d.reproduced.is_some()).count();
            let reproduced = if shown > 0 { format!(" ({shown} of them reproduced, and not reported all the same)") } else { String::new() };
            summary.push_str(&format!("; {} candidate(s) set aside as documented behaviour{reproduced}", documented.len()));
        }
        if !misuse.is_empty() {
            summary.push_str(&format!("; {} candidate(s) set aside as reachable only by misusing the interface", misuse.len()));
        }
        if screened > 0 {
            summary.push_str(&format!("; {screened} description(s) fell back to code after the facts screen"));
        }
        if withdrawn > 0 {
            summary.push_str(&format!("; {withdrawn} report(s) withdrawn (no longer reproduced)"));
        }
        if withdrawn_documented > 0 {
            summary.push_str(&format!("; {withdrawn_documented} report(s) withdrawn as documented behaviour"));
        }
        if let Some(m) = model_off {
            summary.push_str(&format!("; MODEL PROSE UNAVAILABLE: {}", m.lines().next().unwrap_or("")));
        }
        Ok(LayerReport::new(summary).with_tasks(written.len() as u32))
    }
}

/// The hex file of the input a fuzzing campaign found that a record's
/// matched run replays, as its run command names it.
pub fn replayed_input(r: &Reproducer) -> Option<String> {
    let run = r.matched_run().filter(|m| m.campaign.is_some())?;
    run.run_command.split_whitespace().find(|w| w.ends_with(".hex") && r.files.iter().any(|f| f == w)).map(str::to_string)
}

/// The name a report ships a replayed input's raw bytes under: its hex
/// file's, `crash-<sha12>.bin`.
pub fn bin_name(hex: &str) -> String {
    let base = hex.rsplit('/').next().unwrap_or(hex);
    format!("{}.bin", base.strip_suffix(".hex").unwrap_or(base))
}

/// The sanitized build the reproducer ran against, as commands a reader can
/// run from the project root (coverage dropped; see `portable`).
pub fn sanitized_build_commands(profile: &ngnomes_core::domain::BuildProfile, sanitizer: &str) -> Vec<String> {
    use ngnomes_repro::sanitize::{plan, Variant};
    let variant = Variant::from_name(sanitizer).unwrap_or(Variant::AddressUndefined);
    let plan = plan(profile, variant, false);
    let mut out: Vec<String> = plan.env.iter().filter(|(_, v)| !v.trim().is_empty()).map(|(k, v)| format!("export {k}='{v}'")).collect();
    out.extend(plan.configure);
    out.extend(plan.build);
    out
}

/// A reproducer source for the report: the code-generated header the
/// reproduction stage wrote (harness variables, container paths) replaced
/// by one whose commands a maintainer can run.
pub fn portable_source(bytes: &[u8], c: &VulnerabilityCandidate, r: &Reproducer, flags: &str, path: Option<&str>) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(bytes) else { return bytes.to_vec() };
    // The file as it ran: a header an earlier version stored, or one the
    // report put on before, is taken off and put on again.
    let body = ngnomes_repro::agent::without_header(text);
    let shell = match (path.and_then(ngnomes_repro::agent::headed_as), body.len() != text.len()) {
        (Some(shell), _) => shell,
        (None, true) => text.starts_with("# nGnomes minimal reproducer") || text.starts_with("#!"),
        // A file of another kind, or one with no header that the report
        // did not put there (the peer, the observer): as it is.
        (None, false) => return bytes.to_vec(),
    };
    ngnomes_repro::agent::headed(&without_coverage_calls(&body), &ngnomes_repro::agent::header(c, r, flags, shell, true)).into_bytes()
}

/// Evidence text with the container's workdir prefix removed, so frames
/// name files relative to the project root.
pub fn portable_text(bytes: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(bytes) {
        Ok(t) => t.replace(&format!("{}/", ngnomes_repro::portable::CONTAINER_WORKDIR), "").into_bytes(),
        Err(_) => bytes.to_vec(),
    }
}

/// The source without the whole-line `__gcov_dump` declaration and calls
/// the agent adds to flush coverage before an abort: the portable build
/// has no coverage, so they would not link.
fn without_coverage_calls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let t = line.trim();
        let decl = t.trim_start_matches("extern ").starts_with("void __gcov_dump(void);");
        if decl || t == "__gcov_dump();" {
            continue;
        }
        out.push_str(line);
    }
    out
}

/// The source after its code-generated header: past the first `*/` line
/// for C, past the leading `#` lines for shell.
/// The allocation failure a stored record's reproduction injects, read
/// as Layer 4 reads it: a replay of a campaign's input from the files its
/// commands name and the requests its own cap refused (`texts` are the
/// record's files as (path, content)), any other record from the run it
/// is made of with the record's files, and from the build and run its
/// text records where no run carries commands.
pub fn injection_of(r: &ngnomes_core::domain::Reproducer, texts: &[(String, String)]) -> Option<String> {
    if r.found_by_campaign() {
        return ngnomes_repro::fuzz::replay_injection(r, texts.iter().map(|(p, t)| (p.as_str(), t.as_str())));
    }
    let sources: Vec<&str> = texts.iter().map(|(_, t)| t.as_str()).collect();
    ngnomes_repro::screen::matched_injection(&r.runs, |_| sources.clone()).or_else(|| {
        let (b, run) = build_and_run_of(&r.build_and_run);
        ngnomes_repro::screen::allocation_failure_injection(sources.iter().copied(), &b, &run)
    })
}

/// The build and run commands of a stored `build_and_run` text.
pub fn build_and_run_of(text: &str) -> (String, String) {
    let mut b = String::new();
    let mut r = String::new();
    for line in text.lines() {
        if let Some(x) = line.strip_prefix("Build: ") {
            b = x.trim().to_string();
        } else if let Some(x) = line.strip_prefix("Run:   ") {
            r = x.trim().to_string();
        }
    }
    (b, r)
}

#[cfg(test)]
mod injection_tests {
    use super::injection_of;
    use ngnomes_core::domain::{Reproducer, RunRecord};

    /// A stored record is read as Layer 4 reads it: the run it is made of,
    /// with the record's files, and the build and run its text records
    /// only where no run carries commands.
    #[test]
    fn a_stored_records_injection_is_read_from_the_run_it_is_made_of() {
        let mut r = Reproducer::new(uuid::Uuid::new_v4());
        r.expected_matched = true;
        let run = |build: &str| RunRecord { build_command: build.into(), run_command: "./r".into(), matched_expected: true, ..Default::default() };
        r.runs = vec![run("cc r.c -Wl,--wrap=malloc -o r"), run("")];
        r.build_and_run = "Build: (nothing to build)\nRun:   ./r\nExecutions: 1".into();
        let texts = vec![(".ngnomes-repro/r.c".to_string(), "int main(void){return 0;}".to_string())];
        assert_eq!(injection_of(&r, &texts).as_deref(), Some("--wrap=malloc"), "the empty build of a confirmation recorded before it built again hides nothing");
        r.runs = vec![run("cc r.c -Wl,--wrap=malloc -o r"), run("cc r.c -Wl,--wrap=malloc -o r")];
        assert_eq!(injection_of(&r, &texts).as_deref(), Some("--wrap=malloc"), "a confirmation that built again by the matched run's command");
        r.runs = vec![run("cc r.c -o r"), run("")];
        assert_eq!(injection_of(&r, &texts), None);
        // An earlier matched build that wrapped the allocator, built again without the wrap.
        r.runs = vec![run("cc r.c -Wl,--wrap=malloc -o r"), run("cc r.c -o r"), run("")];
        r.build_and_run = "Build: cc r.c -o r\nRun:   ./r\nExecutions: 1".into();
        assert_eq!(injection_of(&r, &texts), None, "not the run the record is made of");
        r.runs.clear();
        r.build_and_run = "Build: cc r.c -Wl,--wrap=realloc -o r\nRun:   ./r\nExecutions: 1".into();
        assert_eq!(injection_of(&r, &texts).as_deref(), Some("--wrap=malloc"), "a record without runs, by its text");
    }
}

#[cfg(test)]
mod portable_tests {
    use super::portable_source;
    use ngnomes_core::domain::{now, CodeLocation, CweFamily, ExpectedSignal, Reproducer, Severity, VulnerabilityCandidate};

    fn candidate() -> VulnerabilityCandidate {
        VulnerabilityCandidate {
            id: uuid::Uuid::new_v4(), title: "t".into(), cwe: None, family: CweFamily::Spatial, severity: Severity::High,
            primary_location: CodeLocation { file: "src/pkt.c".into(), line_start: 7, line_end: 14 }, function: None, function_name: "pkt_parse".into(),
            landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Asan, trigger_scaffold: String::new(), trigger_conditions: vec![],
            supporting_units: vec![], score: 1.0, sources: vec![], subsystem: None, verification: None, priority: 1, triage: None, trigger: Default::default(), created_at: now(),
        }
    }

    /// A reproducer's own source or script is headed for its reader with
    /// its commands, whether it was stored as it ran or, by an earlier
    /// version, with a header before its text: a header is never put on
    /// twice, a script's `#!` line stays its first, and a file of another
    /// kind is left as it is.
    #[test]
    fn a_reproducer_file_is_headed_once_for_its_reader() {
        let (c, mut r) = (candidate(), Reproducer::new(uuid::Uuid::nil()));
        r.build_and_run = "Build: cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro\nRun:   sh .ngnomes-repro/run.sh".into();
        let render = |text: &str, path: Option<&str>| String::from_utf8(portable_source(text.as_bytes(), &c, &r, "-g", path)).unwrap();
        let source = "#include <stdio.h>\nint main(void) { return 0; }\n";
        let headed = render(source, Some(".ngnomes-repro/repro.c"));
        assert!(headed.starts_with("/* nGnomes minimal reproducer — t") && headed.ends_with(source) && headed.contains("Build: cc -g"), "{headed}");
        assert_eq!(render(&headed, None), headed, "headed again, once");
        let stored = format!("{}{source}", ngnomes_repro::agent::header(&c, &r, "$NGNOMES_CFLAGS", false, false));
        assert_eq!(render(&stored, Some(".ngnomes-repro/repro.c")), headed, "an earlier version's stored header is taken off");
        let script = "#!/bin/bash\nset -e\n./bin < input\n";
        let headed = render(script, Some(".ngnomes-repro/run.sh"));
        assert!(headed.starts_with("#!/bin/bash\n# nGnomes minimal reproducer — t") && headed.ends_with("set -e\n./bin < input\n"), "{headed}");
        assert_eq!(render(&headed, None), headed);
        assert_eq!(render("41 42 43\n", Some(".ngnomes-repro/input.hex")), "41 42 43\n");
        assert_eq!(render("int peer;\n", None), "int peer;\n", "a file the report did not head");
    }

    #[test]
    fn coverage_flushes_and_container_paths_are_removed() {
        let src = "#include <assert.h>\nextern void __gcov_dump(void);\nint main(void) {\n  __gcov_dump();\n  if (x) { __gcov_dump(); abort(); }\n  return 0;\n}\n";
        assert_eq!(super::without_coverage_calls(src), "#include <assert.h>\nint main(void) {\n  if (x) { __gcov_dump(); abort(); }\n  return 0;\n}\n");
        assert_eq!(String::from_utf8(super::portable_text(b"#0 0x1 in f /work/src/a.c:3\n")).unwrap(), "#0 0x1 in f src/a.c:3\n");
    }
}
