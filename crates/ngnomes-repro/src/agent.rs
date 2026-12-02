//! One cluster's reproduction: a fresh network-less container from the
//! sanitized snapshot, then up to `max_iterations` agent episodes with a
//! growing step cap. Prior-iteration context (the last reproducer files,
//! every run's verdict, the last diagnostic) is carried into the next
//! episode so the agent revises instead of restarting. Early termination
//! when the file is never reached, and at the provider's second refusal,
//! which is recorded as such (`Reproducer::refused`). An iteration with a
//! matched run is the last, whatever became of a later call in it: a
//! refusal or another error ends the attempts with the match kept. The
//! result is decided from the runs. A candidate whose bytes decide may also
//! be offered `fuzz_reproducer`, in a fuzzing container of the cluster's
//! own (`fuzz`); a match that replays a campaign's input is confirmed by the
//! own-place rule it matched under.
//!
//! Two stops conclude nothing and leave no record, so a resume that runs
//! the layer again makes the cluster again as it was stored: the
//! operator's cancel, which stops the cluster at once wherever it is,
//! before the confirmation run too, and the layer's deadline, met at the
//! start of an iteration. The operator's skip of one cluster ends it at
//! the start of its next iteration, and its record stands, the deadline
//! met there too or not: that is the operator's decision.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ngnomes_agent::fs_tools::{Grep, ListDir, ReadFile};
use ngnomes_agent::{AgentConfig, AgentLoop, AgentOutcome, Tool};
use ngnomes_context::sources::SourceCache;
use ngnomes_core::config::Tier;
use ngnomes_core::domain::{DefectCluster, ReproOutcome, Reproducer, SourceInventory, VulnerabilityCandidate};
use ngnomes_core::error::{Error, Result};
use ngnomes_discovery::graph::Graph;
use ngnomes_discovery::verify::{Callees, Callers, FunctionSource, PathToEntry};
use ngnomes_orchestrator::LayerContext;
use ngnomes_sandbox::{ExecOptions, ResourceLimits, Sandbox, SandboxSpec};

use crate::ledger::{is_budget, LedgeredLlm};
use crate::outcome::Observed;
use crate::sanitize::Variant;
use crate::tools::{execute_run, Evidence, ObserveReproducer, ReproState, RunReproducer, RunSettings, SharedState, SubmitReproducer, Target, TestExamples, WriteReproducer, REPRO_DIR};
use crate::{coverage, prompts};

/// Source of the coverage shim linked into C reproducers: flushes gcov
/// counters when a sanitizer kills the process, so crashing runs still
/// yield line coverage.
pub const SHIM_SOURCE: &str = "/* nGnomes coverage shim: dump gcov counters on sanitizer death, abort() and fatal signals. */\n\
#include <signal.h>\n\
extern void __gcov_dump(void) __attribute__((weak));\n\
extern void __sanitizer_set_death_callback(void (*)(void)) __attribute__((weak));\n\
static void ngnomes_on_death(void) { if (__gcov_dump) __gcov_dump(); }\n\
static void ngnomes_on_signal(int sig) { ngnomes_on_death(); signal(sig, SIG_DFL); raise(sig); }\n\
__attribute__((constructor)) static void ngnomes_shim_init(void) {\n\
    if (__sanitizer_set_death_callback) __sanitizer_set_death_callback(ngnomes_on_death);\n\
    signal(SIGABRT, ngnomes_on_signal); signal(SIGSEGV, ngnomes_on_signal); signal(SIGFPE, ngnomes_on_signal); signal(SIGBUS, ngnomes_on_signal); signal(SIGILL, ngnomes_on_signal);\n\
}\n";

/// Linked with the shim. Its reference to `__gcov_dump` is weak, and a
/// weak reference alone pulls nothing out of the compiler's coverage
/// archive: without this the shim's handlers find no dump function and a
/// reproducer that dies on an assertion writes no coverage at all. With
/// it the dump covers the executable and every instrumented shared
/// library it loaded. A toolchain without the symbol links unchanged.
pub const SHIM_LINK: &str = "-Wl,-u,__gcov_dump";

pub struct ClusterResult {
    pub reproducer: Reproducer,
    /// Runs that showed a signal other than the predicted one.
    /// Each with the allocation failure its own run injected.
    pub unexpected: Vec<(ngnomes_core::domain::RunRecord, Observed, Option<String>)>,
    pub tokens: u64,
    pub note: String,
}

fn limits(ctx: &LayerContext) -> ResourceLimits {
    let c = &ctx.config.reproduction;
    ResourceLimits { memory: c.memory.clone(), cpus: c.cpus, pids_limit: c.pids_limit }
}

/// Build the target description from the graph.
pub fn target_for(graph: &Graph, sources: &SourceCache, c: &VulnerabilityCandidate, variant: Variant) -> Target {
    let f = graph.function_of(c).cloned();
    let (file, range, landmark_lines) = match &f {
        Some(f) => {
            let body = sources.function(f);
            (f.file.to_string_lossy().into_owned(), (f.line_start, f.line_end), coverage::landmark_lines(&body, f.line_start, &c.landmarks))
        }
        None => (c.primary_location.file.to_string_lossy().into_owned(), (c.primary_location.line_start, c.primary_location.line_end), vec![]),
    };
    let closure = crate::cluster::closure(graph, c);
    let mut scope_functions: Vec<String> = closure.functions.into_iter().collect();
    // Functions the candidate's own text names are predicted places too (the
    // description may say where the corruption *manifests*, e.g. a callee).
    let text = format!("{} {} {} {}", c.title, c.landmarks, c.description, c.trigger_scaffold);
    for tok in text.split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_')) {
        if tok.len() >= 4 && !scope_functions.iter().any(|f| f == tok) && graph.find(tok).is_some() {
            scope_functions.push(tok.to_string());
        }
    }
    let ties = crate::tools::Ties::of(graph, sources, c);
    Target { candidate: c.clone(), file, function: c.function_name.clone(), range, landmark_lines, scope_functions, place: crate::tools::Place::Path, record_use: None, variant, facts: Arc::new(crate::observe::Facts::of(graph)), ties }
}

fn runs_summary(state: &ReproState) -> String {
    state
        .runs
        .iter()
        .enumerate()
        .map(|(i, r)| {
            format!(
                "run {} (iteration {}{}): {:?}{}{} | build: {} | run: {}",
                i + 1,
                r.iteration + 1,
                r.campaign.map(|k| format!(", replays campaign {}'s input", k + 1)).unwrap_or_default(),
                r.outcome,
                r.signature.as_ref().map(|s| format!(" {} {} [{}]", s.tool, s.kind, s.frames.iter().take(2).cloned().collect::<Vec<_>>().join(" ← "))).unwrap_or_default(),
                if r.matched_expected { " MATCHED" } else { "" },
                ngnomes_agent::truncate(&r.build_command, 200),
                ngnomes_agent::truncate(&r.run_command, 120)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Code-generated header for a reproducer file, for its reader: the
/// report heads each of the reproducer's own sources and scripts with it
/// (`headed`). The record's files are stored as they ran, byte for byte.
/// `portable` renders the commands for a reader outside the container
/// (flags spelled out, coverage dropped, paths relative to the project
/// root; see `portable`).
pub fn header(c: &VulnerabilityCandidate, rep: &Reproducer, flags: &str, shell: bool, portable: bool) -> String {
    let (open, line, close) = if shell { ("#", "# ", "") } else { ("/*", " * ", " */") };
    let mut s = format!("{line}Defect: {} in {}() at {} (family {})\n", c.cwe.as_ref().map(|x| x.0.as_str()).unwrap_or("CWE-?"), c.function_name, c.primary_location.file.display(), c.family.as_str());
    if portable {
        s.push_str(&format!("{line}Sanitizer variant: {} (compiler flags: {})\n", rep.sanitizer, flags));
        s.push_str(&format!("{line}Commands run from the project root, with the sanitized build in place:\n"));
    } else {
        s.push_str(&format!("{line}Sanitizer variant: {} (NGNOMES_CFLAGS=\"{}\")\n", rep.sanitizer, flags));
    }
    let commands = if portable { crate::portable::record_commands(rep, flags) } else { rep.build_and_run.clone() };
    for l in commands.lines() {
        s.push_str(&format!("{line}{l}\n"));
    }
    if let Some(sig) = &rep.signature {
        s.push_str(&format!("{line}Observed: {}\n", sig.headline));
    }
    s.push_str(&format!("{line}{PURPOSE}\n"));
    let title = format!(" nGnomes minimal reproducer — {} (candidate {})\n", c.title, c.candidate_short());
    let inner = format!("{title}{s}");
    // Inside a C comment the text must not end it: a glob such as
    // `/usr/lib/*/libfoo.so` in a command would, and the file would no
    // longer compile. `*\/` reads the same to a shell.
    let inner = if shell { inner } else { inner.replace("*/", "*\\/") };
    format!("{open}{inner}{close}\n")
}

const PURPOSE: &str = "Purpose: demonstrate the defect for triage and patch verification only.";

/// Whether a reproducer file is one `header` is for, and how: a C or C++
/// source (`Some(false)`) or a shell script (`Some(true)`); `None` for any
/// other file (an input, a header file), which no header is put on.
pub fn headed_as(path: &str) -> Option<bool> {
    if [".c", ".cc", ".cpp", ".cxx"].iter().any(|e| path.ends_with(e)) {
        Some(false)
    } else if path.ends_with(".sh") {
        Some(true)
    } else {
        None
    }
}

/// A reproducer file with `header` put on it for its reader: before its
/// text, or a script's after its `#!` line, which must stay the first.
pub fn headed(content: &str, header: &str) -> String {
    match content.strip_prefix("#!").and_then(|_| content.split_once('\n')) {
        Some((shebang, rest)) => format!("{shebang}\n{header}{rest}"),
        None => format!("{header}{content}"),
    }
}

/// A reproducer file without the header code put on it, as it ran: an
/// earlier version stored each source and script with one before its text
/// (where it pushed a script's `#!` line off the first), and the report
/// puts one after a script's `#!` line. A replay runs the file as it ran,
/// whichever it is given; a file with no such header is returned as is.
pub fn without_header(text: &str) -> String {
    let (shebang, rest) = match text.strip_prefix("#!").and_then(|_| text.split_once('\n')) {
        Some((line, rest)) if rest.starts_with("# nGnomes minimal reproducer") => (Some(line), rest),
        _ => (None, text),
    };
    let body = if rest.starts_with("/* nGnomes minimal reproducer") {
        // To the close after the last line, wherever a recorded command's
        // own `*/` ended the comment before it.
        rest.split_once(&format!("\n * {PURPOSE}\n */\n")).map(|(_, body)| body)
    } else if rest.starts_with("# nGnomes minimal reproducer") {
        rest.split_once(&format!("\n# {PURPOSE}\n")).map(|(_, body)| body.strip_prefix('\n').unwrap_or(body))
    } else {
        None
    };
    match (shebang, body) {
        (Some(line), Some(body)) => format!("{line}\n{body}"),
        (None, Some(body)) => body.to_string(),
        _ => text.to_string(),
    }
}

trait Short {
    fn candidate_short(&self) -> String;
}
impl Short for VulnerabilityCandidate {
    fn candidate_short(&self) -> String {
        self.id.to_string()[..8].to_string()
    }
}

/// Reproduce one cluster. Never fails the layer for a model/budget error:
/// the note says what happened and the record carries what was observed.
/// `observe` says the image holds a debugger, so a state no sanitizer
/// reports can be watched for. `fuzz` is what the layer offers this
/// cluster of fuzzing, `Off` unless its representative is offered a
/// campaign (`fuzz::offered`): where it is ready, the cluster gets a
/// fuzzing container of its own, made at its first campaign and torn down
/// beside the reproduction container. `None`: the layer's deadline came
/// before the cluster concluded anything, and it has no record; a cancel
/// is `Error::Cancelled`.
#[allow(clippy::too_many_arguments)]
pub async fn reproduce(ctx: &LayerContext, graph: &Arc<Graph>, sources: &Arc<SourceCache>, inventory: &Arc<SourceInventory>, cluster: &DefectCluster, rep: &VulnerabilityCandidate, image: &str, variant: Variant, coverage_available: bool, dirs: &crate::sanitize::BuildDirs, observe: bool, fuzz: &crate::fuzz::Offer) -> Result<Option<ClusterResult>> {
    let started = std::time::Instant::now();
    let cfg = ctx.config.reproduction.clone();
    let coverage_on = cfg.coverage && coverage_available;
    let name: String = rep.function_name.chars().filter(|c| c.is_ascii_alphanumeric()).take(16).collect();
    let spec = SandboxSpec::new(ctx.scope.root.clone(), Some(image.to_string()), false, format!("repro-{name}")).with_limits(limits(ctx));
    let ctx = &ctx.tagged(None, Some(cluster.id));
    let sandbox = ctx.sandboxes.create(&spec).await?;
    // Campaigns only where the address build is the cluster's: the replay
    // runs there.
    let fuzzing = match fuzz {
        crate::fuzz::Offer::Ready(shared) if variant == Variant::AddressUndefined => {
            let limits = ResourceLimits { memory: cfg.fuzz.memory.clone(), cpus: cfg.cpus, pids_limit: cfg.pids_limit };
            Some((Arc::clone(shared), Arc::new(crate::fuzz::FuzzSite::new(ctx.sandboxes.clone(), ctx.scope.root.clone(), &shared.site.image, &name, limits))))
        }
        _ => None,
    };
    let unavailable = match fuzz {
        crate::fuzz::Offer::Unavailable(why) => Some(why.as_str()),
        _ => None,
    };
    let result = run_in(ctx, &sandbox, graph, sources, inventory, cluster, rep, variant, coverage_on, &cfg, dirs, observe, fuzzing.clone(), unavailable).await;
    if let Some((_, site)) = &fuzzing {
        site.destroy().await;
    }
    let _ = sandbox.destroy().await;
    // In whole seconds, rounded up: a recorded cluster took some time.
    result.map(|r| {
        r.map(|mut r| {
            r.reproducer.wall_secs = started.elapsed().as_millis().div_ceil(1000) as u64;
            r
        })
    })
}

/// A cluster's fuzzing: the layer's site and slots, and the cluster's own
/// fuzzing container.
type Fuzzing = (Arc<crate::fuzz::Shared>, Arc<crate::fuzz::FuzzSite>);

/// What the next attempt is told of the attempts' fuzzing.
fn fuzzed<'a>(st: &'a ReproState, target: &Target) -> prompts::Fuzzed<'a> {
    let function = target.function.as_str();
    let inputs: Vec<&str> = st.inputs.iter().map(|i| i.path.as_str()).collect();
    let fixed: Vec<&str> = st.files.iter().filter(|(p, c)| (p == crate::fuzz::REPLAY_PATH && c == crate::fuzz::REPLAY_SOURCE) || crate::fuzz::is_tree_copy(p, c)).filter(|(p, _)| !st.harnesses.iter().any(|(h, _)| h == p)).map(|(p, _)| p.as_str()).collect();
    prompts::Fuzzed { harnesses: &st.harnesses, inputs, fixed, campaigns: st.campaigns.iter().enumerate().map(|(i, c)| crate::fuzz::campaign_line(i, c, function)).collect(), withdrawn: crate::fuzz::withdrawal(&st.campaigns, target) }
}

/// The reproducer's files a replay of a campaign's input is made of
/// (`fuzz::in_replay`).
fn named_by<'a>(files: &'a [(String, String)], build: &str, run: &str) -> Vec<&'a (String, String)> {
    files.iter().filter(|(p, _)| crate::fuzz::in_replay(p, build, run)).collect()
}

#[allow(clippy::too_many_arguments)]
async fn run_in(ctx: &LayerContext, sandbox: &Arc<dyn Sandbox>, graph: &Arc<Graph>, sources: &Arc<SourceCache>, inventory: &Arc<SourceInventory>, cluster: &DefectCluster, rep: &VulnerabilityCandidate, variant: Variant, coverage_on: bool, cfg: &ngnomes_core::config::ReproductionConfig, dirs: &crate::sanitize::BuildDirs, observe: bool, fuzzing: Option<Fuzzing>, fuzz_unavailable: Option<&str>) -> Result<Option<ClusterResult>> {
    let flags = variant.flags(coverage_on);
    // Prepare the reproducer dir and the coverage shim.
    let prep = ExecOptions::timeout(120);
    sandbox.exec(&format!("mkdir -p {REPRO_DIR}"), &prep).await?;
    // The plain build, where it has a directory of its own, is not in the
    // container: a reproducer linked against its uninstrumented library,
    // however it found it, would fire on unchanged code under any patch
    // or fix rebuilt into the sanitized build.
    let dropped = dirs.plain_apart(&inventory.sources);
    if let Some(plain) = dropped {
        sandbox.exec(&crate::tools::drop_command(plain), &prep).await?;
    }
    let mut ldflags = flags.clone();
    if coverage_on {
        sandbox.exec(&crate::tools::write_command(&format!("{REPRO_DIR}/ngnomes_shim.c"), SHIM_SOURCE), &prep).await?;
        let shim = sandbox.exec(&format!("cc {flags} -c {REPRO_DIR}/ngnomes_shim.c -o {REPRO_DIR}/ngnomes_shim.o"), &prep).await?;
        if shim.success() {
            ldflags.push_str(&format!(" {REPRO_DIR}/ngnomes_shim.o {SHIM_LINK}"));
        }
    }
    // The runtime alone handles the signals it reports: the shim's own
    // handlers would take them, and no report would be printed.
    let mut env: BTreeMap<String, String> = variant.run_env();
    env.insert("NGNOMES_CFLAGS".into(), flags.clone());
    env.insert("NGNOMES_LDFLAGS".into(), ldflags);

    let target = Arc::new(target_for(graph, sources, rep, variant));
    let settings = RunSettings { compile_timeout_secs: cfg.compile_timeout_secs, run_timeout_secs: cfg.run_timeout_secs, repeat_runs: cfg.repeat_runs, tsan_repeat_runs: cfg.tsan_repeat_runs, coverage: coverage_on, env, dirs: dirs.clone(), project: ctx.scope.root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default() };
    let mut build_note = match (&dirs.sanitized, &dirs.plain) {
        (Some(san), Some(plain)) if san != plain && dropped.is_some() => format!("The sanitized build is in `{san}`: include and link from there. The plain, uninstrumented build (`{plain}`) is not in this container."),
        (Some(san), Some(plain)) if san != plain => format!("The sanitized build is in `{san}`: include and link from there. `{plain}` is the plain, uninstrumented build and is refused."),
        (Some(san), _) => format!("The sanitized build is in `{san}`: include and link from there."),
        _ => String::new(),
    };
    // The build exists in the container only, where the agent's file
    // tools do not look: say what was built, so no step is spent finding it.
    let mut standard_libraries: Vec<String> = Vec::new();
    if let Some(san) = dirs.sanitized.as_deref().filter(|d| !d.contains('\'')) {
        let listed = sandbox.exec(&format!("find '{san}' -maxdepth 5 \\( -type f -o -type l \\) \\( -name '*.a' -o -name '*.so' \\) 2>/dev/null | sort | head -n 24"), &prep).await?;
        standard_libraries = listed.stdout.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect();
        if !standard_libraries.is_empty() {
            build_note.push_str(&format!(" It is in the container, not in the tree your file tools read. Libraries built there: {}.", standard_libraries.join(", ")));
        }
    }
    let evidence = Evidence { store: Arc::clone(&ctx.store), scan: ctx.scan, created_by: format!("{}/reproduction/{}", ctx.scan, rep.id) };
    let state: SharedState = Arc::new(Mutex::new(ReproState::default()));
    let root = ctx.scope.root.clone();
    // Offered where it can decide anything: a state this family's
    // defects show as, in the address build, and a debugger in the image
    // unless the state is one the peer records.
    let kinds = crate::observe::kinds(rep.family);
    let cfg_observe = ctx.config.reproduction.observe;
    let observable = cfg_observe && variant == Variant::AddressUndefined && kinds.iter().any(|k| observe || *k == "credential-at-unnamed-peer");
    let mut tools: Vec<Arc<dyn Tool>> = vec![
        Arc::new(ListDir { root: root.clone() }),
        Arc::new(ReadFile { root: root.clone() }),
        Arc::new(Grep { root: root.clone(), inventory: Arc::clone(inventory) }),
        Arc::new(Callers(Arc::clone(graph))),
        Arc::new(Callees(Arc::clone(graph))),
        Arc::new(PathToEntry(Arc::clone(graph))),
        Arc::new(FunctionSource(Arc::clone(graph), Arc::clone(sources))),
        Arc::new(TestExamples { graph: Arc::clone(graph), sources: Arc::clone(sources), fuzz: fuzzing.is_some() }),
        Arc::new(WriteReproducer { sandbox: Arc::clone(sandbox), state: Arc::clone(&state), root: root.clone(), inventory: Arc::clone(inventory) }),
        Arc::new(RunReproducer { sandbox: Arc::clone(sandbox), state: Arc::clone(&state), target: Arc::clone(&target), settings: settings.clone(), evidence: evidence.clone() }),
        Arc::new(SubmitReproducer { state: Arc::clone(&state) }),
    ];
    if observable {
        tools.push(Arc::new(ObserveReproducer { sandbox: Arc::clone(sandbox), state: Arc::clone(&state), target: Arc::clone(&target), settings: settings.clone(), evidence: evidence.clone(), graph: Arc::clone(graph), debugger: observe }));
    }
    // Offered where a campaign can run and the candidate is offered one
    // (`fuzz::offered`); the note says where the fuzzing build's libraries are.
    let fuzz_note = match &fuzzing {
        Some((shared, site)) => {
            tools.push(Arc::new(crate::fuzz::FuzzReproducer {
                ctx: ctx.clone(),
                shared: Arc::clone(shared),
                site: Arc::clone(site),
                sandbox: Arc::clone(sandbox),
                state: Arc::clone(&state),
                target: Arc::clone(&target),
                settings: settings.clone(),
                evidence: evidence.clone(),
                graph: Arc::clone(graph),
                root: root.clone(),
                inventory: Arc::clone(inventory),
            }));
            let (missing, common) = crate::fuzz::libraries_compared(&shared.site, &standard_libraries);
            prompts::fuzz_note(&rep.function_name, &prompts::libraries_line(shared.site.map.as_ref(), &missing, &common, &shared.site.libraries))
        }
        None => fuzz_unavailable.map(prompts::fuzz_unavailable).unwrap_or_default(),
    };
    let system = prompts::system(fuzzing.is_some());
    let llm = Arc::new(LedgeredLlm::new(ctx.clone(), Tier::Main, cfg.max_tokens_per_cluster));
    let llm_dyn: Arc<dyn ngnomes_llm::LlmProvider> = llm.clone();
    // After a safeguard refusal the next iteration runs on the strong tier:
    // the refusals seen so far were one model's classifier, on prompts the
    // other tier accepted.
    let strong = Arc::new(LedgeredLlm::new(ctx.clone(), Tier::Strong, cfg.max_tokens_per_cluster));
    let llm_strong: Arc<dyn ngnomes_llm::LlmProvider> = strong.clone();

    let function_source = graph.function_of(rep).map(|f| ngnomes_context::sources::cap(&sources.function(f), 12_000)).unwrap_or_default();
    let path = rep.function.map(|id| graph.path_to_entry(id)).unwrap_or_default();
    let test_hint = crate::tools::test_hint(graph, &rep.function_name);

    let mut note = String::new();
    let mut iterations = 0u32;
    let mut unreached = 0u32;
    let mut flagged = 0u32;
    let mut submitted = false;
    let mut transcripts: Vec<String> = Vec::new();
    // What the last attempt said when it stopped: its own account of what it
    // had learned, carried as such (what it only read is not otherwise).
    let mut handover = String::new();
    for i in 0..cfg.max_iterations.max(1) {
        // The operator's cancel: nothing more runs, and no record is
        // written, so a resume makes the cluster again as it was stored.
        if ctx.control.cancelled() {
            return Err(Error::Cancelled);
        }
        // The operator's skip of this cluster ends it with what it came
        // to, and the record stands: the operator's decision about the
        // cluster, whether or not the deadline has come too.
        if ctx.skip_requested() {
            note.push_str("skipped by the operator; ");
            break;
        }
        // The layer's deadline cut the cluster short: nothing was
        // concluded about it, so it has no record, as one no run reached,
        // and a resume that runs the layer again makes it again.
        if ctx.past(0.95) {
            return Ok(None);
        }
        let steps = cfg.step_schedule.get(i as usize).or(cfg.step_schedule.last()).copied().unwrap_or(12).max(2);
        state.lock().unwrap().iteration = i;
        let prior = if i == 0 {
            String::new()
        } else {
            let st = state.lock().unwrap();
            let diag = st.last_run().map(|r| coverage::diagnose(&r.reachability, &target.file, &target.function, coverage::Showed::of(r))).unwrap_or_default();
            prompts::prior_context(i, &st.files, &runs_summary(&st), &diag, &handover, &fuzzed(&st, &target))
        };
        let mut task = prompts::task(rep, &function_source, &path, variant.name(), &flags, &build_note, &test_hint, cluster.members.len(), &prior);
        task.push_str(prompts::PEER_NOTE);
        if rep.expected_signal == ngnomes_core::domain::ExpectedSignal::Hang {
            task.push_str(&prompts::hang_note(rep, cfg.run_timeout_secs));
        }
        if observable {
            task.push_str(&prompts::observe_note(&kinds, observe));
        }
        task.push_str(&fuzz_note);
        task.push_str(&prompts::budget_note(steps, i + 1, cfg.max_iterations.max(1)));
        let provider = if flagged > 0 { Arc::clone(&llm_strong) } else { Arc::clone(&llm_dyn) };
        // Notes are for the next attempt; the last has none to write for.
        let last = i + 1 >= cfg.max_iterations.max(1);
        let mut agent_cfg = AgentConfig { max_steps: steps, ..AgentConfig::default() }
            .nudged(2)
            .labelled(format!("reproduce: {} (iteration {}{})", rep.function_name, i + 1, if flagged > 0 { ", strong tier" } else { "" }))
            .observed(ctx.agent_observer())
            .steered(ctx.agent_steering())
            .closing(if last { prompts::LAST_CLOSING } else { prompts::CLOSING });
        if steps >= 4 {
            let at = steps / 2 + 1;
            agent_cfg = agent_cfg.reminded(at, prompts::halfway(at - 1, steps, last));
        }
        let agent = AgentLoop::new(provider, tools.clone(), agent_cfg);
        iterations = i + 1;
        let outcome = agent.run(&system, &task).await;
        // A cancel during the iteration, its last step too, stops the
        // cluster whatever the step came to: a match is not confirmed.
        if ctx.control.cancelled() {
            return Err(Error::Cancelled);
        }
        // A run of this iteration that matched ends the loop, whatever
        // became of a later call in it: the record is decided from that run.
        let matched_now = state.lock().unwrap().last_matched.is_some();
        let run = match outcome {
            Ok(r) => r,
            Err(e) if is_budget(&e) => {
                note.push_str(&format!("stopped: {e}; "));
                break;
            }
            Err(Error::Provider(m)) if is_content_flag(&m) => {
                // The provider's safety layer refused this transcript, not the
                // task: the next iteration starts a fresh agent whose context is
                // the carried summary, which usually passes. The second refusal
                // ends the cluster.
                flagged += 1;
                note.push_str(&format!("{}; ", Reproducer::refusal_note(i + 1)));
                if matched_now || flagged >= Reproducer::REFUSALS_THAT_END {
                    break;
                }
                continue;
            }
            Err(Error::Provider(m)) => {
                note.push_str(&format!("model unavailable: {m}; "));
                break;
            }
            // A cancel stops at once, match or not (above): the
            // confirmation would run after it.
            Err(e) if matched_now && !matches!(e, Error::Cancelled) => {
                note.push_str(&format!("iteration {} ended after its match: {e}; ", i + 1));
                break;
            }
            Err(e) => return Err(e),
        };
        transcripts.push(serde_json::to_string(&run.transcript).unwrap_or_default());
        handover = match &run.outcome {
            AgentOutcome::Answered(text) => text.clone(),
            _ => String::new(),
        };
        let (matched, file_reached_any, known_any) = {
            let st = state.lock().unwrap();
            let runs_this: Vec<_> = st.runs.iter().filter(|r| r.iteration == i).collect();
            (st.last_matched.is_some(), runs_this.iter().any(|r| r.reachability.file_reached), runs_this.iter().any(|r| r.reachability.known))
        };
        if matches!(run.outcome, AgentOutcome::Finished(_)) {
            submitted = true;
        }
        if matched {
            break;
        }
        if known_any && !file_reached_any {
            unreached += 1;
            if unreached >= cfg.give_up_after_unreached.max(1) {
                note.push_str(&format!("non-viable: the candidate's file was never executed in {unreached} iteration(s); "));
                break;
            }
        }
    }

    // Decide from the runs.
    let mut reproducer = Reproducer::new(rep.id);
    reproducer.cluster = Some(cluster.id);
    reproducer.sanitizer = variant.name().into();
    reproducer.iterations = iterations;
    reproducer.non_viable = note.contains("non-viable");
    // The model stopped answering: nothing was concluded about the candidate.
    reproducer.interrupted = note.contains("model unavailable:");
    let (matched_idx, chosen_run) = {
        let st = state.lock().unwrap();
        let matched_idx = st.last_matched;
        let chosen = matched_idx.or_else(|| st.runs.iter().rposition(|r| r.outcome != ReproOutcome::NotReproduced)).or_else(|| if st.runs.is_empty() { None } else { Some(st.runs.len() - 1) });
        (matched_idx, chosen.map(|i| st.runs[i].clone()))
    };
    if let Some(r) = chosen_run {
        reproducer.outcome = if matched_idx.is_some() { r.outcome.clone() } else { ReproOutcome::NotReproduced };
        reproducer.expected_matched = matched_idx.is_some();
        reproducer.signature = r.signature.clone();
        reproducer.reachability = r.reachability.clone();
        reproducer.build_and_run = format!("Build: {}\nRun:   {}\nExecutions: {}", if r.build_command.is_empty() { "(nothing to build)".to_string() } else { r.build_command.clone() }, r.run_command, r.executions.max(1));
        if matched_idx.is_some() {
            if r.peer.is_some() {
                reproducer.build_and_run.push_str("\nPeer: the harness's loopback peer is up during the run (address in $NGNOMES_PEER)");
                reproducer.peer = r.peer.clone();
            }
            if let Some(o) = &r.observation {
                if o.prediction.needs_control() {
                    reproducer.build_and_run.push_str(&format!("\nControl: {}", o.control_run));
                }
                reproducer.build_and_run.push_str(&format!("\nObserved state: {}", crate::observe::describe(&o.prediction)));
                reproducer.observation = Some(o.clone());
            }
        }
        if matched_idx.is_some() && !submitted {
            note.push_str("matched by evidence although the agent did not submit; ");
        }
    }
    // The provider's safeguards ended the cluster, not its attempts: the
    // record says so instead of reading as one that did not reproduce.
    reproducer.refused = !reproducer.expected_matched && !reproducer.interrupted && Reproducer::ended_by_refusals(flagged, iterations);
    if reproducer.refused {
        note.push_str("nothing was concluded about the defect: the provider's safeguards refused the attempt (reproduction.retry_refused makes it again on a resumed scan); ");
    }

    // Confirmation re-run: the signal must repeat, as a replay will make
    // it. The reproducer directory is emptied (the coverage shim aside),
    // the files the matched run built and ran are written back, and its
    // build and run commands alone make and run the driver: a record whose
    // run executed a binary some earlier build of the session left there
    // shows here that its own commands do not reproduce it. A match that
    // replays a campaign's input is confirmed by the rule it matched
    // under, the own-place rule, from the files its run was made of
    // (code's replay main, the input's hex file and the harness or code's
    // copies, beside whatever else the agent had written, which the
    // replay's build does not name), and its confirmation is the
    // campaign's too.
    let mut matched_files: Option<Vec<(String, String)>> = None;
    if let Some(idx) = matched_idx {
        // A cancel stops the cluster before the confirmation: a match it
        // lands after is not confirmed, and no record is written.
        if ctx.control.cancelled() {
            return Err(Error::Cancelled);
        }
        let (build_cmd, run_cmd, plan, script, files, repeat, campaign) = {
            let st = state.lock().unwrap();
            let files = st.run_files.get(idx).cloned().unwrap_or_else(|| st.files.clone());
            let r = &st.runs[idx];
            (r.build_command.clone(), r.run_command.clone(), r.observation.as_ref().map(crate::observe::Plan::of), r.peer.clone(), files, r.repeat.map(|n| n.max(r.executions)), r.campaign)
        };
        sandbox.exec(&crate::tools::clear_command(), &ExecOptions::timeout(60)).await?;
        for (path, content) in &files {
            sandbox.exec(&crate::tools::write_command(path, content), &ExecOptions::timeout(30)).await?;
        }
        let confirming = if campaign.is_some() { Arc::new(target.own()) } else { Arc::clone(&target) };
        let (mut record, obs, _report) = execute_run(sandbox.as_ref(), &confirming, &settings, &evidence, iterations, &build_cmd, &run_cmd, repeat, plan.as_ref(), script.as_ref()).await?;
        record.campaign = campaign;
        let confirmed = confirmation(&record, obs.as_ref());
        let mut st = state.lock().unwrap();
        st.runs.push(record);
        st.observed.push(None);
        st.run_files.push(files.clone());
        matched_files = Some(files);
        match confirmed {
            Confirmation::Repeated => {}
            // A driver its own files and commands did not make was never run
            // again: that says nothing of the signal, only of the record.
            Confirmation::NotSelfContained => {
                reproducer.not_self_contained = true;
                note.push_str("the record does not rebuild its reproducer on its own: the matched run's files and commands alone, in an emptied directory, did not build or run its driver, so the signal was not tried again; ");
            }
            Confirmation::ShowedNothing(why) => {
                reproducer.unconfirmed = true;
                note.push_str(&format!("the confirmation run showed nothing either way ({}), so the signal was neither seen again nor shown not to repeat; ", ngnomes_agent::truncate(&why, 300)));
            }
            Confirmation::DidNotRepeat => {
                reproducer.flaky = true;
                note.push_str("signal did not repeat on the confirmation run (flaky); ");
            }
        }
    }

    let st = state.lock().unwrap();
    // A matched record keeps the files of its match, not what was written after it.
    let files = matched_files.unwrap_or_else(|| st.files.clone());
    reproducer.runs = st.runs.clone();
    reproducer.files = files.iter().map(|(p, _)| p.clone()).collect();
    reproducer.artifacts = st.artifacts.clone();
    reproducer.fuzz = st.campaigns.clone();
    if reproducer.expected_matched {
        // A replay of a campaign's input is made of the files its commands
        // name: the harness, code's main and the input. What else the
        // agent wrote is no part of it.
        // A request the replay's own allocation cap refused is injection
        // too: the code went on with a failed allocation.
        let mut read: Vec<&(String, String)> = files.iter().collect();
        if let Some(replay) = reproducer.matched_run().filter(|m| m.campaign.is_some()) {
            read = named_by(&files, &replay.build_command, &replay.run_command);
            reproducer.allocation_failure_injected = crate::fuzz::replay_injection(&reproducer, read.iter().map(|(p, c)| (p.as_str(), c.as_str())));
        } else {
            // The run the record is made of (`Reproducer::matched_index_of`),
            // with the files it built and ran: the confirmation, where it
            // matched, built again from the matched run's files by its
            // command, and reads as that run does.
            reproducer.allocation_failure_injected = crate::screen::matched_injection(&st.runs, |i| st.run_files.get(i).unwrap_or(&files).iter().map(|(_, c)| c.as_str()).collect());
        }
        if let Some(cap) = reproducer.allocation_failure_injected.as_deref().filter(|_| reproducer.found_by_campaign()) {
            note.push_str(&format!("the replay injects an allocation failure ({cap}); "));
        }
        // How the reproducer got there: through the interface, or by
        // calling and setting what the project keeps to itself.
        let root = ctx.scope.root.clone();
        let approach = crate::approach::of(graph, &inventory.sources, &|p| std::fs::read_to_string(root.join(p)).ok(), read.iter().map(|(p, c)| (p.as_str(), c.as_str())));
        let said = crate::approach::describe(&approach);
        if !said.is_empty() {
            note.push_str(&format!("{said} "));
        }
        reproducer.approach = Some(approach);
    }
    // The files as they ran, byte for byte: what the confirmation ran, and
    // what a replay runs. The report heads them for their reader.
    for (_, content) in &files {
        if let Some(id) = evidence.put("reproducer-source", content.as_bytes()) {
            reproducer.artifacts.push(id);
        }
    }
    for t in &transcripts {
        if let Some(id) = evidence.put("transcript", t.as_bytes()) {
            reproducer.artifacts.push(id);
        }
    }
    reproducer.notes = note.trim_end_matches("; ").to_string();
    // Fresh tokens of both of the cluster's providers.
    reproducer.tokens = llm.used() + strong.used();
    let unexpected = st.unexpected_injected();
    Ok(Some(ClusterResult { tokens: reproducer.tokens, reproducer, unexpected, note: String::new() }))
}

/// A provider error that is the model's safety layer refusing the
/// transcript rather than the service being unavailable.
fn is_content_flag(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("safeguard") || m.contains("flagged") || m.contains("usage policy") || m.contains("/aup")
}

/// What a confirmation run says of the record it confirms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirmation {
    /// It matched again.
    Repeated,
    /// Its files and commands alone, in an emptied directory, did not
    /// build or run the driver: the signal was not tried again.
    NotSelfContained,
    /// It did not finish, its state could not be observed, or it ran out
    /// of time with no stack taken: it showed nothing either way, and why.
    ShowedNothing(String),
    /// It ran and did not show the signal.
    DidNotRepeat,
}

/// The confirmation's verdict on its record (`record`) and what it
/// observed (`obs`): a timeout whose two stacks were taken and placed the
/// hang elsewhere did not repeat; one with fewer showed nothing.
pub fn confirmation(record: &ngnomes_core::domain::RunRecord, obs: Option<&Observed>) -> Confirmation {
    if record.matched_expected {
        return Confirmation::Repeated;
    }
    if record.executions == 0 || matches!(record.exit_code, Some(126) | Some(127)) {
        return Confirmation::NotSelfContained;
    }
    let unobserved = record.observation.as_ref().filter(|o| o.status == ngnomes_core::domain::ObservationStatus::Unobserved).map(|o| o.detail.clone());
    let unplaced = obs.filter(|o| o.outcome == ReproOutcome::HangTimeout).and_then(|o| o.stall.as_ref()).filter(|s| s.samples.len() < 2).map(|s| s.unsampled.clone().unwrap_or_else(|| "no stack was taken at the limit".into()));
    match record.unfinished.clone().or(unobserved).or(unplaced) {
        Some(why) => Confirmation::ShowedNothing(why),
        None => Confirmation::DidNotRepeat,
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{Observation, ObservationStatus, RunRecord, StatePrediction};

    /// A confirmation is the signal again, a record whose files and
    /// commands do not rebuild its driver, a run that showed nothing either
    /// way (unfinished, unobserved, or a timeout with no stack taken), or a
    /// signal that did not repeat (a run that finished silent, or a timeout
    /// whose stacks were taken and placed it elsewhere).
    #[test]
    fn a_confirmation_that_showed_nothing_is_no_failure_to_repeat() {
        let ran = RunRecord { executions: 1, exit_code: Some(0), ..Default::default() };
        assert_eq!(confirmation(&RunRecord { matched_expected: true, ..ran.clone() }, None), Confirmation::Repeated);
        assert_eq!(confirmation(&RunRecord { executions: 0, ..ran.clone() }, None), Confirmation::NotSelfContained);
        assert_eq!(confirmation(&RunRecord { exit_code: Some(127), ..ran.clone() }, None), Confirmation::NotSelfContained);
        assert_eq!(confirmation(&ran, None), Confirmation::DidNotRepeat);
        let unfinished = RunRecord { unfinished: Some("the debugger could not start the program".into()), ..ran.clone() };
        assert!(matches!(confirmation(&unfinished, None), Confirmation::ShowedNothing(w) if w.contains("could not start")));
        let unobserved = RunRecord { observation: Some(Observation { prediction: StatePrediction::InputAsFormat, control_run: String::new(), status: ObservationStatus::Unobserved, detail: "the debugger stopped following the run".into(), window: None }), ..ran.clone() };
        assert!(matches!(confirmation(&unobserved, None), Confirmation::ShowedNothing(w) if w.contains("stopped following")));
        // A timeout: with no stack taken it showed nothing; with stacks that
        // placed it elsewhere, the hang did not repeat.
        let timed_out = RunRecord { exit_code: Some(124), ..ran.clone() };
        let unplaced = Observed { outcome: ReproOutcome::HangTimeout, stall: Some(crate::hang::Stall::unsampled("the stacks the debugger took are not the timer's")), ..Default::default() };
        assert!(matches!(confirmation(&timed_out, Some(&unplaced)), Confirmation::ShowedNothing(w) if w.contains("not the timer's")));
        let placed = Observed { outcome: ReproOutcome::HangTimeout, stall: Some(crate::hang::Stall { samples: vec![Default::default(), Default::default()], gap_secs: 10, ..Default::default() }), ..Default::default() };
        assert_eq!(confirmation(&timed_out, Some(&placed)), Confirmation::DidNotRepeat);
        let one = Observed { outcome: ReproOutcome::HangTimeout, stall: Some(crate::hang::Stall { samples: vec![Default::default()], gap_secs: 10, unsampled: Some("the debugger took 1 of the two stacks".into()), ..Default::default() }), ..Default::default() };
        assert!(matches!(confirmation(&timed_out, Some(&one)), Confirmation::ShowedNothing(w) if w.contains("1 of the two")));
    }
}
