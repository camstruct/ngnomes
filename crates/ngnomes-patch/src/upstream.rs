//! An upstream fix put against a scan's reproducers.
//!
//! A bench knows, for a defect somebody else found, the commit that
//! fixed it. Whether a scan reproduced *that* defect is decided here by
//! code, the way a patch is validated: the fix is written into a fresh,
//! network-less container of the sanitizer build, the tree is rebuilt,
//! and the scan's matched reproducers are run again. A reproducer that
//! no longer fires reproduces something the fix removes; one that still
//! fires reproduces something else, however close its report reads.
//! The same replay with no change in is the control: only a reproducer
//! that fires there can be silenced by anything.
//!
//! Nothing is asked of a model and nothing is written to the scan's
//! store: a check that grades a scan leaves it as it found it. The fix
//! arrives as file contents (`diff::FileChange`), made by whoever knows
//! the commit: the code here never reads a history.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use ngnomes_core::domain::{Reproducer, VulnerabilityCandidate};
use ngnomes_core::error::{Error, Result};
use ngnomes_orchestrator::LayerContext;
use ngnomes_repro::sanitize::Variant;
use ngnomes_repro::tools::Evidence;
use serde::Serialize;
use uuid::Uuid;

use crate::diff::FileChange;
use crate::tools::{build_variant, prepare, run_reproducers, ClusterJob, ReproInfo};

/// Every cluster of the scan with a matched reproducer whose sanitizer
/// image exists, as the replay the patch layer would be handed: its
/// reproducers with their files and commands, the variant's build plan
/// and run settings. What a patch needs beyond a replay (semantics, test
/// conventions, the suite, the lint) is left empty.
pub async fn replays(ctx: &LayerContext) -> Result<Vec<Arc<ClusterJob>>> {
    let candidates: HashMap<Uuid, VulnerabilityCandidate> = ctx.store.candidates(ctx.scan)?.into_iter().map(|c| (c.id, c)).collect();
    let reproducers = ctx.store.reproducers(ctx.scan)?;
    let inventory = Arc::new(ctx.store.inventory(ctx.scan)?.ok_or_else(|| Error::Other("no source inventory for this scan".into()))?);
    let key = ngnomes_build::project_key(&ctx.scope.root, &inventory, &ngnomes_build::layer::env_fingerprint(&ctx.config.sandbox))?;
    let profile = ctx.store.build_profile(&key)?.filter(|p| p.validated).ok_or_else(|| Error::Other("no validated build profile for this tree".into()))?;
    let graph = Arc::new(ngnomes_discovery::graph::Graph::load(ctx)?);
    // The scan's releasing functions and their roles: a patch that takes one of their calls away answers for the block.
    let releases = Arc::new(crate::tools::releases_of(ctx.store.api_roles(ctx.scan).unwrap_or_default()));
    let sources = Arc::new(ngnomes_context::sources::SourceCache::new(ctx.scope.root.clone()));
    let kinds: HashMap<String, String> = ctx.store.artifacts(ctx.scan).ok().unwrap_or_default().into_iter().map(|a| (a.id, a.kind)).collect();
    let coverage = ctx.config.reproduction.coverage;
    let mut jobs = Vec::new();
    for cl in ctx.store.clusters(ctx.scan)? {
        let mine: Vec<Reproducer> = reproducers.iter().filter(|r| r.cluster == Some(cl.id) && r.reproduced() && crate::commands(r).is_some()).cloned().collect();
        // The candidate a reproducer matched for says which build it ran in.
        let Some(rep) = mine.iter().find_map(|r| candidates.get(&r.candidate)).or_else(|| candidates.get(&cl.representative)).cloned() else { continue };
        if mine.is_empty() {
            continue;
        }
        let variant = Variant::for_family(rep.family);
        let Some(image) = profile.sanitized_images.get(variant.name()).cloned() else { continue };
        // An image kept without coverage notes cannot say what a run reached.
        let coverage = coverage && ngnomes_repro::sanitize::image_has_coverage(&profile, variant);
        let plan = ngnomes_repro::sanitize::plan(&profile, variant, coverage);
        let settings = crate::tools::run_settings(ctx, variant, coverage, ngnomes_repro::sanitize::BuildDirs::of(&profile, &plan));
        let mut infos = Vec::new();
        for r in mine {
            let Some((build, run)) = crate::commands(&r) else { continue };
            let cand = candidates.get(&r.candidate).cloned().unwrap_or_else(|| rep.clone());
            // "Still fires" and "silenced" mean what they mean in Layer 4
            // and the patch layer: a replay of a campaign's input is placed
            // by the own-place rule.
            let target = Arc::new(ngnomes_repro::agent::target_for(&graph, &sources, &cand, variant).for_record(&r));
            let observe = r.observation.as_ref().map(ngnomes_repro::observe::Plan::of);
            infos.push(ReproInfo { files: crate::reproducer_files(ctx, &kinds, &r), report: crate::sanitizer_report(ctx, &kinds, &r), peer: r.peer.clone(), repro: r, build, run, target, observe });
        }
        let defect_files = vec![rep.primary_location.file.to_string_lossy().into_owned()];
        jobs.push(Arc::new(ClusterJob {
            cluster: cl,
            candidate: rep,
            functions: Arc::new(graph.functions.clone()),
            releases: Arc::clone(&releases),
            reproducers: infos,
            variant,
            image,
            plan,
            profile: profile.clone(),
            inventory: Arc::clone(&inventory),
            semantics: Default::default(),
            tests: Default::default(),
            paths: Default::default(),
            suite: Default::default(),
            guidelines: Default::default(),
            lint: Default::default(),
            lint_timeout_secs: 0,
            taken: Default::default(),
            prior: None,
            require_tests: false,
            defect_files,
            hang: false,
            settings,
            build_timeout_secs: ctx.config.patch.build_timeout_secs,
            test_timeout_secs: ctx.config.build.test_timeout_secs,
        }));
    }
    Ok(jobs)
}

/// What a reproducer did when it was run again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Its predicted signal came, in the predicted place.
    Fires,
    /// It built and ran, and the predicted signal did not come.
    Silent,
    /// It did not build, its binary did not run, it ran out of time
    /// without predicting a hang, or the state it watches for could not be
    /// observed: that says nothing either way. A reproducer that never
    /// finished is no evidence that the fix removed its defect.
    CouldNotRun,
}

/// One reproducer on one tree.
#[derive(Debug, Clone, Serialize)]
pub struct Replayed {
    pub reproducer: Uuid,
    pub cluster: Uuid,
    pub state: State,
    /// The landmark lines of the defect executed, read on the tree the
    /// run was on: with a fix in, the lines are moved through its hunks,
    /// and a line it rewrote is the lines it wrote in its place. `None`:
    /// no coverage dump said (a signal's frame shows the function ran, not
    /// its lines), or the fix deleted every landmark line. A fix that
    /// returns before the defect's lines leaves them unreached, and so does
    /// any other change that closes the path the reproducer takes: silence
    /// with the lines unreached does not say which.
    pub landmarks_reached: Option<bool>,
}

/// The scan's reproducers on a tree with some changes in.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Checked {
    /// The changed files were written over the ones the scan saw.
    pub applies: bool,
    pub compiles: bool,
    pub runs: Vec<Replayed>,
    pub report: String,
}

/// What a fix did to the reproducers that fire without it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Verdict {
    /// Fire on the scanned tree, silent with the fix in, the defect's
    /// lines still run: they reproduce what the fix removes.
    pub silenced: Vec<Uuid>,
    /// Silent with the fix in, and nothing shows the defect's lines still
    /// run: they no longer do, or there was no coverage to say.
    pub silent_unreached: Vec<Uuid>,
    /// Fire with the fix in as well: they reproduce something else.
    pub still: Vec<Uuid>,
    /// Fire on the scanned tree and could not be run with the fix in.
    pub could_not_run: Vec<Uuid>,
}

/// Read a fix against the control. Only a reproducer that fires on the
/// scanned tree today can be silenced: one that has stopped firing for a
/// reason of its own (it was flaky, it leaned on timing) would otherwise
/// count for every fix it is put against. Each run is read for itself: a
/// sanitizer image whose build failed with the fix in leaves its own runs
/// unable to run, not the other images' runs.
pub fn verdict(control: &Checked, fixed: &Checked) -> Verdict {
    let mut v = Verdict::default();
    for live in control.runs.iter().filter(|r| r.state == State::Fires) {
        let Some(now) = fixed.runs.iter().find(|r| r.reproducer == live.reproducer) else { continue };
        match (now.state, now.landmarks_reached) {
            (State::CouldNotRun, _) => v.could_not_run.push(live.reproducer),
            (State::Fires, _) => v.still.push(live.reproducer),
            (State::Silent, Some(true)) => v.silenced.push(live.reproducer),
            (State::Silent, _) => v.silent_unreached.push(live.reproducer),
        }
    }
    v
}

/// Where a line of a file before a diff is after it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Moved {
    To(u32),
    /// The diff rewrote it: the lines it wrote in its place.
    Replaced(Vec<u32>),
    /// The diff deleted it outright; the line that follows it is `at`.
    Gone { at: u32 },
}

/// Follow a line of `file` through a unified diff. The diff is read by
/// its hunks' counters (`tools::read_hunks`), and only the hunks of the
/// file of that path: both paths are relative to the tree. The way back
/// is `tools::line_before`.
fn moved(diff: &str, file: &str, line: u32) -> Moved {
    use crate::tools::{read_hunks, Body, Hunks};
    // The file's hunk lines in order: hunk, kind, number before and after.
    let mut seen: Vec<(usize, Body, u32, u32)> = Vec::new();
    let (mut ours, mut hunk) = (false, 0usize);
    read_hunks(diff, |e| match e {
        Hunks::File(path) => ours = path == file,
        Hunks::Hunk => hunk += 1,
        Hunks::Line(kind, old, new, _) if ours => seen.push((hunk, kind, old, new)),
        Hunks::Line(..) => {}
    });
    // The numbers of the next line before and after the diff, once the
    // hunk lines above `line` are read.
    let (mut old_next, mut new_next) = (0u32, 0u32);
    for (k, &(h, kind, old, new)) in seen.iter().enumerate() {
        match kind {
            Body::Context if old == line => return Moved::To(new),
            Body::Removed if old == line => {
                // A rewrite is a run of removed lines and the lines added right after it.
                let end = seen[k..].iter().position(|s| s.0 != h || s.1 != Body::Removed).map_or(seen.len(), |p| k + p);
                let wrote: Vec<u32> = seen[end..].iter().take_while(|s| s.0 == h && s.1 == Body::Added).map(|s| s.3).collect();
                return if wrote.is_empty() { Moved::Gone { at: new } } else { Moved::Replaced(wrote) };
            }
            // Below `line`; an added line is put before the line its first number names.
            _ if old > line => break,
            Body::Context => (old_next, new_next) = (old + 1, new + 1),
            Body::Removed => (old_next, new_next) = (old + 1, new),
            Body::Added => (old_next, new_next) = (old, new + 1),
        }
    }
    Moved::To((i64::from(line) + i64::from(new_next) - i64::from(old_next)).max(1) as u32)
}

/// A replay whose targets are read on the tree with the fix in: each
/// function's range and landmark lines moved through the fix's hunks, and
/// whether the fix deleted every landmark line (nothing is then known of
/// them). The patch layer keeps the scanned tree's lines: there a check
/// inserted just before the faulty line would read as that line no
/// longer running, and refuse a common correct patch.
fn moved_job(job: &ClusterJob, diff: &str) -> (ClusterJob, Vec<bool>) {
    let mut moved_job = job.clone();
    let mut gone = Vec::new();
    for r in &mut moved_job.reproducers {
        let t = &r.target;
        let start = match moved(diff, &t.file, t.range.0) {
            Moved::To(n) | Moved::Gone { at: n } => n,
            Moved::Replaced(v) => v[0],
        };
        let end = match moved(diff, &t.file, t.range.1) {
            Moved::To(n) => n,
            Moved::Replaced(v) => *v.last().unwrap_or(&start),
            Moved::Gone { at } => at.saturating_sub(1),
        };
        let mut landmarks = Vec::new();
        for l in &t.landmark_lines {
            match moved(diff, &t.file, *l) {
                Moved::To(n) => landmarks.push(n),
                Moved::Replaced(v) => landmarks.extend(v),
                Moved::Gone { .. } => {}
            }
        }
        gone.push(!t.landmark_lines.is_empty() && landmarks.is_empty());
        let mut target = (**t).clone();
        target.range = (start, end.max(start));
        target.landmark_lines = landmarks;
        r.target = Arc::new(target);
    }
    (moved_job, gone)
}

/// Run every replay on the tree with `changes` in; with none, on the
/// tree as the scan saw it, which is the control every fix is read
/// against. One container per sanitizer image: the changes are written
/// and the tree rebuilt once, and the clusters' reproducers are run in
/// it in turn (each run clears the coverage counters and writes its own
/// files).
pub async fn check(ctx: &LayerContext, jobs: &[Arc<ClusterJob>], changes: &[FileChange]) -> Result<Checked> {
    // The runs' logs go to a store of their own, dropped with this call.
    let evidence = Evidence { store: Arc::new(ngnomes_store::MemoryStore::new()), scan: ctx.scan, created_by: "upstream-check".into() };
    let mut by_image: BTreeMap<String, Vec<&Arc<ClusterJob>>> = BTreeMap::new();
    for job in jobs {
        by_image.entry(job.image.clone()).or_default().push(job);
    }
    let diff = crate::diff::patch_text(changes);
    let mut out = Checked { applies: true, compiles: true, ..Default::default() };
    for group in by_image.values() {
        let sb = crate::validate::fresh(ctx, group[0], "upstream").await?;
        let result: Result<()> = async {
            let applies = crate::validate::apply(sb.as_ref(), changes, &mut out.report).await?;
            let (compiles, build_log) = build_variant(sb.as_ref(), group[0]).await?;
            if !compiles {
                out.report.push_str("build failed:\n");
                out.report.push_str(&ngnomes_agent::truncate(&build_log, 4000));
            }
            out.applies &= applies;
            out.compiles &= compiles;
            for job in group {
                if !(applies && compiles) {
                    out.runs.extend(job.reproducers.iter().map(|r| Replayed { reproducer: r.repro.id, cluster: job.cluster.id, state: State::CouldNotRun, landmarks_reached: None }));
                    continue;
                }
                let scanned = prepare(sb.as_ref(), job).await?;
                // The defect's lines as they stand with the fix in.
                let (job, gone) = if changes.is_empty() { ((*scanned).clone(), vec![false; scanned.reproducers.len()]) } else { moved_job(&scanned, &diff) };
                let rr = run_reproducers(sb.as_ref(), &job, &evidence, 99, &diff).await?;
                out.report.push_str(&rr.report);
                for ((r, record), gone) in job.reproducers.iter().zip(&rr.records).zip(gone) {
                    let unobserved = record.observation.as_ref().is_some_and(|o| o.status == ngnomes_core::domain::ObservationStatus::Unobserved);
                    let ran_out = record.outcome == ngnomes_core::domain::ReproOutcome::HangTimeout && !record.matched_expected;
                    let state = if record.executions == 0 || matches!(record.exit_code, Some(126) | Some(127)) || unobserved || ran_out {
                        State::CouldNotRun
                    } else if record.matched_expected {
                        State::Fires
                    } else {
                        State::Silent
                    };
                    let landmarks_reached = crate::tools::landmarks_reached(&job, &r.target, &record.reachability).filter(|_| !gone);
                    out.runs.push(Replayed { reproducer: r.repro.id, cluster: job.cluster.id, state, landmarks_reached });
                }
            }
            Ok(())
        }
        .await;
        let _ = sb.destroy().await;
        result?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line of the scanned tree is read on the fixed tree where the fix
    /// put it: moved by the hunks above it, the lines a rewrite wrote in
    /// its place, nowhere when the fix deleted it.
    #[test]
    fn a_line_is_followed_through_the_fix() {
        // Line 9 gets a check before it, line 12 is rewritten, line 14 is deleted, line 30 sits below.
        let diff = "--- a/src/pkt.c\n+++ b/src/pkt.c\n@@ -8,7 +8,8 @@ int pkt_parse(pkt_t *p)\n     if (!ok(n)) return -1;\n+    if (n > 64) return -1;\n     memcpy(p->buf, d, n);\n     p->len = n;\n     x = 1;\n-    y = n;\n+    y = n - 1;\n+    z = n;\n     w = 0;\n-    v = 0;\n@@ -20,0 +22,1 @@\n+    added();\n";
        assert_eq!(moved(diff, "src/pkt.c", 3), Moved::To(3), "above every hunk");
        assert_eq!(moved(diff, "src/pkt.c", 8), Moved::To(8));
        assert_eq!(moved(diff, "src/pkt.c", 9), Moved::To(10), "below the inserted check");
        assert_eq!(moved(diff, "src/pkt.c", 12), Moved::Replaced(vec![13, 14]));
        assert_eq!(moved(diff, "src/pkt.c", 13), Moved::To(15));
        assert_eq!(moved(diff, "src/pkt.c", 14), Moved::Gone { at: 16 });
        assert_eq!(moved(diff, "src/pkt.c", 20), Moved::To(21), "the line a pure addition follows");
        assert_eq!(moved(diff, "src/pkt.c", 30), Moved::To(32), "below both hunks");
        assert_eq!(moved(diff, "src/other.c", 30), Moved::To(30), "another file");
    }

    /// The patch layer reads a line of the patched tree back to the tree as
    /// scanned (`tools::line_before`) from the same hunks: every line that
    /// moved comes back to where it was, and a line the fix wrote, alone or
    /// in place of another, stood nowhere.
    #[test]
    fn a_line_read_back_through_the_fix_is_where_it_was() {
        use crate::tools::line_before;
        let diff = "--- a/src/pkt.c\n+++ b/src/pkt.c\n@@ -8,7 +8,8 @@ int pkt_parse(pkt_t *p)\n     if (!ok(n)) return -1;\n+    if (n > 64) return -1;\n     memcpy(p->buf, d, n);\n     p->len = n;\n     x = 1;\n-    y = n;\n+    y = n - 1;\n+    z = n;\n     w = 0;\n-    v = 0;\n@@ -20,0 +22,1 @@\n+    added();\n";
        let mut wrote = Vec::new();
        for line in 1..=40 {
            match moved(diff, "src/pkt.c", line) {
                Moved::To(n) => assert_eq!(line_before(diff, "src/pkt.c", n), Some(line), "line {line}, now {n}"),
                Moved::Replaced(v) => wrote.extend(v),
                Moved::Gone { .. } => {}
            }
        }
        wrote.extend([9, 22]);
        for n in wrote {
            assert_eq!(line_before(diff, "src/pkt.c", n), None, "line {n} of the fixed tree is the fix's");
        }
        assert_eq!(line_before(diff, "src/other.c", 30), Some(30), "another file");
    }

    /// A diff is read by its hunks' counters and its paths exactly: a
    /// file of the same name in another directory is another file, a
    /// hunk that ends in deletions does not run on into the next file's
    /// headers, and an added line that begins `++ ` is a line.
    #[test]
    fn a_line_is_followed_through_its_own_file_only() {
        use crate::diff::{patch_text, FileChange};
        let lines = |n: u32, tag: &str| (1..=n).map(|i| format!("{tag} line {i}\n")).collect::<String>();
        let change = |path: &str, before: String, after: String| FileChange { path: path.into(), before: Some(before), after };
        // Five lines put at the top of lib/xinclude.c; a check before line 20 of xinclude.c.
        let (top, lib) = (lines(40, "top"), lines(40, "lib"));
        let mut changes = vec![change("lib/xinclude.c", lib.clone(), format!("{}{lib}", lines(5, "new"))), change("xinclude.c", top.clone(), top.replacen("top line 20\n", "check;\ntop line 20\n", 1))];
        for _ in 0..2 {
            let diff = patch_text(&changes);
            assert_eq!((moved(&diff, "xinclude.c", 3), moved(&diff, "xinclude.c", 28)), (Moved::To(3), Moved::To(29)), "{diff}");
            changes.reverse();
        }
        // a.c loses its last two lines; b.c follows in the same diff.
        let b = lines(5, "b");
        let diff = patch_text(&[change("a.c", lines(12, "a"), lines(10, "a")), change("b.c", b.clone(), b.replacen("b line 3\n", "b line 3x\n", 1))]);
        assert_eq!((moved(&diff, "a.c", 11), moved(&diff, "a.c", 12)), (Moved::Gone { at: 11 }, Moved::Gone { at: 11 }), "{diff}");
        // An added line whose text begins `++ `, then another hunk below it.
        let c = lines(40, "c");
        let diff = patch_text(&[change("c.c", c.clone(), c.replacen("c line 10\n", "c line 10\n++ counter;\n", 1).replacen("c line 30\n", "c line 30\nextra;\n", 1))]);
        assert_eq!(moved(&diff, "c.c", 35), Moved::To(37), "{diff}");
    }

    /// Each run is read for itself: an image whose build failed leaves
    /// only its own runs unable to run. A silent run counts as silenced
    /// only when its landmark lines are shown to run.
    #[test]
    fn each_run_is_read_for_itself() {
        let (a, b, c, d) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let run = |reproducer: Uuid, state: State, landmarks_reached: Option<bool>| Replayed { reproducer, cluster: Uuid::nil(), state, landmarks_reached };
        let control = Checked { applies: true, compiles: true, runs: [a, b, c, d].iter().map(|id| run(*id, State::Fires, Some(true))).collect(), report: String::new() };
        let fixed = Checked { applies: true, compiles: false, runs: vec![run(a, State::Silent, Some(true)), run(b, State::CouldNotRun, None), run(c, State::Silent, None), run(d, State::Silent, Some(false))], report: String::new() };
        let v = verdict(&control, &fixed);
        assert_eq!((v.silenced, v.could_not_run, v.silent_unreached, v.still), (vec![a], vec![b], vec![c, d], vec![]));
    }
}
