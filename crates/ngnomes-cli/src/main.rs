//! The `ngnomes` entry point.
//!
//! Resolves the target directory and configuration, builds a [`ScanScope`],
//! and hands it to the orchestrator; `--tui` runs the same scan under the
//! terminal UI, `inspect` and `watch` open a stored scan.
//!
//! Usage:
//!   ngnomes [DIR] [--operator NAME] [--targeted PATH]...
//!           [--config FILE] [--provider NAME] [--model ID] [--api-key-file PATH]
//!           [--max-parallel N] [--hint TEXT] [--sandbox docker|host]
//!           [--print-config] [--help]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use ngnomes_core::config::{Config, Provider, SandboxBackend};
use ngnomes_core::domain::{ScanStatus, StageOutcome};
use ngnomes_core::pipeline::PipelineContext;
use ngnomes_core::scope::{ScanKind, ScanScope};
use ngnomes_llm::{LlmProvider, UnavailableProvider};
use ngnomes_build::BuildLayer;
use ngnomes_context::ContextLayer;
use ngnomes_discovery::DiscoveryLayer;
use ngnomes_patch::PatchLayer;
use ngnomes_report::ReportLayer;
use ngnomes_tui::{App, ConfigEditor, Session, Setup, Source, SubsystemChoice};
use ngnomes_repro::ReproductionLayer;
use ngnomes_core::events::{Event as StreamEvent, ScanEvent};
use ngnomes_orchestrator::{BroadcastSink, Event, InventoryLayer, Orchestrator};
use ngnomes_sandbox::provider_for;
use ngnomes_store::{FileStore, MemoryStore, Store};

const BANNER: &str = "      ▄▄██
     ▄████▄          _ __   __ _ _ __   ___  _ __ ___   ___  ___
    ▄██████▄        | '_ \\ / _` | '_ \\ / _ \\| '_ ` _ \\ / _ \\/ __|
  ▄▄████████▄▄      | | | | (_| | | | | (_) | | | | | |  __/\\__ \\
   ▄█▄████▄█▄       |_| |_|\\__, |_| |_|\\___/|_| |_| |_|\\___||___/
  ████████████             |___/      find · reproduce · fix
   ▀████████▀
     ▀▀██▀▀         vulnerability discovery & remediation harness";

const USAGE: &str = "\
usage: ngnomes [DIR] [OPTIONS]
       ngnomes inspect SCAN_ID [DIR]     open the TUI on a finished scan
       ngnomes watch SCAN_ID [DIR]       follow a scan another process is running
       ngnomes publish SCAN_ID [DIR]     prepare a branch and drafts per advisory
                                         (nothing is pushed without --push)

  DIR                      project root to analyze (default: current directory)

scope:
  --operator NAME          operator name for the audit record and report credits
                           (default: $USER)
  --targeted PATH          restrict to a subtree; repeatable
  --hint TEXT              free-text context for the agents; repeatable

configuration:
  --config FILE            explicit config file (overrides user/project config)
  --provider NAME          openrouter (default), anthropic, claude-code (local Claude
                           Code login, no key), openai, google, groq, deepseek,
                           ollama, custom — each with its own key variable
  --model ID               model id in the provider's naming
  --api-key-file PATH      read the API key from a file instead of the environment
  --max-parallel N         max agents running concurrently within a layer
  --sandbox docker|host    where agents execute commands (default docker;
                           host = no isolation, no dependency installation)
  --no-build               skip Layer 1 (analysis only; no reproduction/patching)
  --resume SCAN_ID         continue a scan from this data dir: layers that
                           succeeded are skipped, the rest run
  --only LAYER             with --resume, run exactly these layers (repeatable):
                           inventory, build, context, discovery, reproduction,
                           patch, report
  --until LAYER            stop after this layer: the later ones are not run
                           (a bench that measures reproduction needs no patch)
  --setup                  open the setup form first (subtrees, subsystem, hints,
                           provider, model), then run the scan under the UI
  --tui                    run the scan inside the terminal UI (live views of
                           agents, commands, model calls, findings; i posts
                           guidance to an agent/cluster/layer, p pauses,
                           s skips a cluster, c cancels). Guidance can also be
                           appended to <data>/scans/<id>/guidance.txt as
                           \"target: text\" lines (scan | layer:NAME |
                           cluster:UUID | agent:UUID).
  --verbose                stream what the pipeline is doing: agents, tool calls,
                           commands, model calls, findings (live, human-readable)
  --events                 stream the raw event JSON lines (for piping)
  --print-config           print the effective configuration as TOML and exit

publish (after a scan; see [publish] in the configuration):
  --draft pr|issue|both    what is drafted for each advisory (default: publish.draft)
  --advisory ID            only this advisory (identifier or its number); repeatable
  --no-model               write the commit messages by code, without a model call
  --push                   after preparing, push the branches to your fork
                           (publish.remote, or a fork made with gh / glab);
                           asks for confirmation
  --yes                    with --push, do not ask
  --force                  with --push, overwrite branches that exist on the fork
  -h, --help               show this help";


/// The pipeline's layers, in order.
const LAYER_ORDER: [&str; 7] = ["inventory", "build", "context", "discovery", "reproduction", "patch", "report"];

#[derive(Debug, Default)]
struct Args {
    dir: Option<PathBuf>,
    operator: Option<String>,
    targeted: Vec<PathBuf>,
    hints: Vec<String>,
    config: Option<PathBuf>,
    provider: Option<Provider>,
    model: Option<String>,
    api_key_file: Option<PathBuf>,
    max_parallel: Option<usize>,
    sandbox: Option<SandboxBackend>,
    no_build: bool,
    resume: Option<uuid::Uuid>,
    only: Vec<String>,
    until: Option<String>,
    print_config: bool,
    verbose: bool,
    events: bool,
    tui: bool,
    setup: bool,
    /// `inspect` / `watch` / `publish` with the scan id.
    mode: Option<(String, uuid::Uuid)>,
    draft: Option<String>,
    advisories: Vec<String>,
    no_model: bool,
    push: bool,
    yes: bool,
    force: bool,
    help: bool,
}

fn parse_args<I: IntoIterator<Item = String>>(argv: I) -> Result<Args, String> {
    let mut args = Args::default();
    let mut it = argv.into_iter();
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| it.next().ok_or_else(|| format!("{flag} requires a value"));
        match arg.as_str() {
            "-h" | "--help" => args.help = true,
            "--print-config" => args.print_config = true,
            "--verbose" | "-v" => args.verbose = true,
            "--tui" => args.tui = true,
            "--setup" => {
                args.setup = true;
                args.tui = true;
            }
            "--draft" => args.draft = Some(value("--draft")?),
            "--advisory" => args.advisories.push(value("--advisory")?),
            "--no-model" => args.no_model = true,
            "--push" => args.push = true,
            "--yes" => args.yes = true,
            "--force" => args.force = true,
            "inspect" | "watch" | "publish" if args.mode.is_none() && args.dir.is_none() => {
                let v = value(&arg)?;
                let id = v.parse().map_err(|_| format!("{arg}: not a scan id: {v}"))?;
                args.mode = Some((arg.clone(), id));
            }
            "--events" => args.events = true,
            "--no-build" => args.no_build = true,
            "--only" => args.only.push(value("--only")?),
            "--until" => {
                let v = value("--until")?;
                if !LAYER_ORDER.contains(&v.as_str()) {
                    return Err(format!("--until takes a layer: {}", LAYER_ORDER.join(", ")));
                }
                args.until = Some(v);
            }
            "--resume" => {
                let v = value("--resume")?;
                args.resume = Some(v.parse().map_err(|_| format!("--resume: not a scan id: {v}"))?);
            }
            "--operator" => args.operator = Some(value("--operator")?),
            "--targeted" => args.targeted.push(PathBuf::from(value("--targeted")?)),
            "--hint" => args.hints.push(value("--hint")?),
            "--config" => args.config = Some(PathBuf::from(value("--config")?)),
            "--model" => args.model = Some(value("--model")?),
            "--api-key-file" => args.api_key_file = Some(PathBuf::from(value("--api-key-file")?)),
            "--provider" => {
                let v = value("--provider")?;
                args.provider = Some(Provider::parse(&v).ok_or_else(|| {
                    format!(
                        "--provider: unknown provider {v}; expected one of {}",
                        Provider::ALL.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ")
                    )
                })?);
            }
            "--max-parallel" => {
                let v = value("--max-parallel")?;
                args.max_parallel = Some(v.parse().map_err(|_| format!("--max-parallel: not a number: {v}"))?);
            }
            "--sandbox" => {
                args.sandbox = Some(match value("--sandbox")?.as_str() {
                    "docker" => SandboxBackend::Docker,
                    "host" => SandboxBackend::Host,
                    other => return Err(format!("--sandbox: expected docker or host, got {other}")),
                });
            }
            other if other.starts_with('-') => return Err(format!("unknown option: {other}")),
            other => {
                if args.dir.is_some() {
                    return Err(format!("unexpected argument: {other}"));
                }
                args.dir = Some(PathBuf::from(other));
            }
        }
    }
    Ok(args)
}

fn whoami() -> String {
    env::var("USER").or_else(|_| env::var("USERNAME")).unwrap_or_else(|_| "operator".into())
}

fn llm_provider_for(cfg: &Config) -> Arc<dyn LlmProvider> {
    match ngnomes_llm::from_config(&cfg.llm) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("warning: {e}; LLM-backed layers will be unavailable");
            Arc::new(UnavailableProvider::new(e.to_string()))
        }
    }
}

fn describe(ev: Event) {
    match ev {
        Event::Started { scan, layers } => println!("scan id    : {scan}\nlayers     : {layers}\n"),
        Event::LayerStarted { name, budget_secs } => {
            if budget_secs == 0 {
                println!("▶ {name}");
            } else {
                println!("▶ {name} (budget {budget_secs}s)");
            }
        }
        Event::LayerFinished { name, outcome, summary, tokens } => match outcome {
            StageOutcome::Succeeded if tokens.calls > 0 => {
                println!("✓ {name}: {summary} [{} model call(s), {} tokens, {} fresh]", tokens.calls, tokens.total(), tokens.fresh())
            }
            StageOutcome::Succeeded => println!("✓ {name}: {summary}"),
            // Full reason goes to stderr with the final status; keep the progress line short.
            StageOutcome::Failed(reason) => println!("✗ {name}: {}", reason.lines().next().unwrap_or("failed")),
            StageOutcome::TimedOut { budget_secs } => println!("✗ {name}: exceeded {budget_secs}s budget"),
        },
        Event::Finished { .. } => {}
    }
}

/// One human-readable line per event for `--verbose`.
fn render(ev: &ScanEvent) -> Option<String> {
    let t = format!("{:>8}", ev.layer);
    let agent = ev.agent.map(|a| format!(" [{}]", &a.to_string()[..8])).unwrap_or_default();
    let line = match &ev.event {
        StreamEvent::ScanStarted { layers, target, resumed } => format!("scan {}: {} ({} layer(s): {})", if *resumed { "resumed" } else { "started" }, target, layers.len(), layers.join(", ")),
        StreamEvent::ScanFinished { status, tokens } => format!("scan finished: {status}; {} model call(s), {} tokens", tokens.calls, tokens.total()),
        StreamEvent::LayerStarted { budget_secs } => format!("{t} │ started{}", if *budget_secs > 0 { format!(" (budget {budget_secs}s)") } else { String::new() }),
        StreamEvent::LayerProgress { what, done, total } => format!("{t} │ {what}: {done}/{total}"),
        StreamEvent::LayerFinished { outcome, summary, tokens } => format!("{t} │ {outcome}: {summary} [{} call(s), {} tokens]", tokens.calls, tokens.total()),
        StreamEvent::AgentStarted { label, max_steps } => format!("{t} │{agent} agent ▶ {label} (≤{max_steps} steps)"),
        StreamEvent::AgentStep { step, max_steps, tool_calls, text_preview } => format!("{t} │{agent}   step {step}/{max_steps}: {} tool call(s){}", tool_calls, if text_preview.is_empty() { String::new() } else { format!(" — {text_preview}") }),
        StreamEvent::ToolCall { tool, args, result, duration_ms, .. } => format!("{t} │{agent}     {tool}({args}) → {} ({duration_ms} ms)", result.lines().next().unwrap_or("")),
        StreamEvent::AgentFinished { outcome, steps, tool_calls, tokens } => format!("{t} │{agent} agent ■ {outcome}: {steps} step(s), {tool_calls} tool call(s), {tokens} tokens"),
        StreamEvent::ModelCall { tier, model, prompt_tokens, completion_tokens, latency_ms, preview, .. } => format!("{t} │{agent}   model {}{}: {prompt_tokens}+{completion_tokens} tokens, {latency_ms} ms{}", tier.clone().unwrap_or_default(), if tier.is_some() { format!(" ({model})") } else { model.clone() }, if preview.is_empty() { String::new() } else { format!(" — {preview}") }),
        StreamEvent::SandboxExec { container, command, exit_code, timed_out, duration_ms, output_tail, .. } => format!("{t} │ $ [{container}] {} → {} ({duration_ms} ms){}", command.lines().next().unwrap_or(""), if *timed_out { "timeout".to_string() } else { format!("exit {}", exit_code.map(|c| c.to_string()).unwrap_or("signal".into())) }, output_tail.lines().last().map(|l| format!(" ‖ {l}")).unwrap_or_default()),
        StreamEvent::ArtifactWritten { artifact_kind, id, bytes } => format!("{t} │ artifact {artifact_kind} {} ({bytes} B)", &id[..12.min(id.len())]),
        StreamEvent::Finding { record, summary, .. } => format!("{t} │ ★ {record}: {summary}"),
        StreamEvent::Note { text } => format!("{t} │ · {text}"),
        StreamEvent::Guidance { target, text } => format!("{t} │ ✎ operator guidance → {target}: {text}"),
        StreamEvent::Paused { paused } => format!("{t} │ {}", if *paused { "⏸ paused by the operator" } else { "▶ resumed" }),
    };
    Some(line)
}

/// `ngnomes publish`: branches and drafts in a private clone; a push
/// only with `--push` and the operator's yes.
fn publish(args: &Args, config: &Config, root: &std::path::Path, scan: uuid::Uuid) -> ExitCode {
    use ngnomes_publish::git::HostRunner;
    let fail = |e: String| {
        eprintln!("error: {e}");
        ExitCode::from(2)
    };
    let cfg = &config.publish;
    let Some(draft) = ngnomes_publish::Draft::parse(args.draft.as_deref().unwrap_or(&cfg.draft)) else {
        return fail("--draft / publish.draft must be pr, issue or both".into());
    };
    let data_dir = config.data_dir_for(root);
    let store: Arc<dyn Store> = match FileStore::open(&data_dir) {
        Ok(s) => Arc::new(s),
        Err(e) => return fail(format!("cannot open data directory {}: {e}", data_dir.display())),
    };
    if store.scan_run(scan).ok().flatten().is_none() {
        return fail(format!("no scan {scan} in {}", data_dir.display()));
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => return fail(format!("runtime: {e}")),
    };
    // The model writes commit messages only; without one they are written by code.
    let ctx = if args.no_model {
        None
    } else {
        match ngnomes_llm::from_config(&config.llm) {
            Ok(llm) => {
                let scope = ScanScope { root: root.to_path_buf(), kind: ScanKind::Full, operator: args.operator.clone().unwrap_or_else(whoami) };
                Some(ngnomes_orchestrator::LayerContext::new(scan, scope, Arc::new(config.clone()), Arc::clone(&store), llm, ngnomes_sandbox::provider_for(&config.sandbox)))
            }
            Err(e) => {
                eprintln!("note: no model ({e}); commit messages are written by code");
                None
            }
        }
    };
    let opts = ngnomes_publish::Options { draft, only: args.advisories.clone(), no_model: args.no_model };
    let prepared = match runtime.block_on(ngnomes_publish::prepare(ctx.as_ref(), store.as_ref(), scan, root, &data_dir, cfg, &HostRunner, &opts)) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    print!("{}", ngnomes_publish::plan_text(&prepared, None));
    let n = prepared.branches().len();
    println!("\n{n} branch(es) prepared in {}; drafts and PLAN.md in {}.", prepared.repo.display(), prepared.dir.display());
    if !args.push {
        println!("Nothing was pushed. Review the branches and drafts, then run again with --push.");
        return ExitCode::SUCCESS;
    }
    if n == 0 {
        println!("There is nothing to push.");
        return ExitCode::SUCCESS;
    }
    let target = if cfg.remote.trim().is_empty() {
        match &prepared.upstream {
            Some(up) => format!("your fork of {} (created with `{}` if it does not exist)", up.web(), ngnomes_publish::forge::fork_command(up).join(" ")),
            None => return fail("the checkout's `origin` is not a GitHub or GitLab URL nGnomes recognises; set publish.remote to your fork".into()),
        }
    } else {
        cfg.remote.trim().to_string()
    };
    println!("\nAbout to push {n} branch(es) to {target}.");
    println!("If that repository is public, each fix and its description become public the moment they are pushed.");
    if !args.yes {
        use std::io::{BufRead, IsTerminal, Write};
        if !std::io::stdin().is_terminal() {
            return fail("--push needs a confirmation; run it in a terminal, or add --yes".into());
        }
        print!("Push? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        let _ = std::io::stdin().lock().read_line(&mut answer);
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Nothing was pushed.");
            return ExitCode::SUCCESS;
        }
    }
    let (url, fork) = match ngnomes_publish::resolve_fork(&HostRunner, &prepared, cfg) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let mut failed = 0;
    for (branch, result) in ngnomes_publish::push(&HostRunner, &prepared, &url, args.force) {
        match result {
            Ok(()) => println!("pushed  {branch}"),
            Err(e) => {
                failed += 1;
                println!("FAILED  {branch}: {e}");
            }
        }
    }
    let plan = ngnomes_publish::plan_text(&prepared, fork.as_ref());
    let _ = std::fs::write(prepared.dir.join("PLAN.md"), &plan);
    if let Some(i) = plan.find("\n## Opening the pull requests") {
        print!("{}", &plan[i..]);
    }
    if failed > 0 {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args = match parse_args(env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if args.help {
        println!("{BANNER}\n\n{USAGE}");
        return ExitCode::SUCCESS;
    }

    let dir = args
        .dir
        .clone()
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let root = std::fs::canonicalize(&dir).unwrap_or(dir);

    let mut config = match Config::resolve(&root, args.config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if let Some(p) = args.provider {
        config.llm.provider = p;
    }
    if let Some(m) = &args.model {
        config.llm.model = Some(m.clone());
    }
    if let Some(f) = &args.api_key_file {
        config.llm.api_key_file = Some(f.clone());
    }
    if let Some(n) = args.max_parallel {
        config.pipeline.max_parallel_agents = n;
    }
    if let Some(b) = args.sandbox {
        config.sandbox.backend = b;
    }
    if args.no_build {
        config.build.enabled = false;
    }
    if let Err(e) = config.validate() {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }

    if args.print_config {
        match config.to_toml() {
            Ok(t) => {
                print!("{t}");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        }
    }

    if let Some((mode, scan)) = &args.mode {
        if mode == "publish" {
            return publish(&args, &config, &root, *scan);
        }
    }

    // inspect / watch: nothing is scanned.
    if let Some((mode, scan)) = &args.mode {
        let data_dir = config.data_dir_for(&root);
        let store: Arc<dyn Store> = match FileStore::open(&data_dir) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                eprintln!("error: cannot open data directory {}: {e}", data_dir.display());
                return ExitCode::from(2);
            }
        };
        if store.scan_run(*scan).ok().flatten().is_none() {
            eprintln!("error: no scan {scan} in {}", data_dir.display());
            return ExitCode::from(2);
        }
        let source = if mode == "watch" { Source::Watch { scan: *scan } } else { Source::Inspect };
        let mut app = App::new(config.pipeline.max_tokens_per_scan);
        app.config = Some(ConfigEditor::from_config(&config, &root));
        let mut session = Session::new(app, store, Some(*scan), None, source);
        session.load_stored();
        if mode == "inspect" && session.app.finished_ms.is_none() {
            session.app.finished_ms = Some(ngnomes_core::events::now_ms());
            if session.app.status == "waiting" {
                session.app.status = "no events recorded".into();
            }
        }
        return match session.run(&|| false) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        };
    }
    println!("{BANNER}\n");

    let kind = if args.targeted.is_empty() {
        ScanKind::Full
    } else {
        ScanKind::Targeted { paths: args.targeted.clone(), subsystem: None }
    };
    let scope = ScanScope { root: root.clone(), kind, operator: args.operator.clone().unwrap_or_else(whoami) };

    println!("target     : {}", root.display());
    println!("operator   : {}", scope.operator);
    match &scope.kind {
        ScanKind::Full => println!("scan       : full"),
        ScanKind::Targeted { paths, .. } => println!("scan       : targeted ({} path(s))", paths.len()),
    }
    println!("model      : {} via {}", config.llm.effective_model(), config.llm.provider.as_str());
    match config.sandbox.backend {
        SandboxBackend::Docker => println!("sandbox    : docker ({})", config.sandbox.image),
        SandboxBackend::Host => println!("sandbox    : host — no isolation, no dependency installation"),
    }
    println!("data dir   : {}", config.data_dir_for(&root).display());

    // --setup: the setup screen collects the scope, hints, provider and model.
    let mut scope = scope;
    let mut hints = args.hints.clone();
    if args.setup {
        let subsystems: Vec<SubsystemChoice> = FileStore::open(&config.data_dir_for(&root))
            .ok()
            .and_then(|s| {
                let runs = s.scan_runs().ok()?;
                let last = runs.iter().rev().find(|r| r.scope.root == root)?;
                let subs = s.subsystems(last.id).ok()?;
                Some(subs.into_iter().map(|x| SubsystemChoice { name: x.name, paths: x.paths, risk: format!("{:?}", x.risk_level) }).collect())
            })
            .unwrap_or_default();
        let mut setup = Setup::new(root.clone(), config.llm.provider, config.llm.model.clone(), subsystems);
        if !args.targeted.is_empty() {
            setup.targeted = args.targeted.clone();
        }
        setup.hints = hints.join("\n");
        match ngnomes_tui::setup_ui::run(&mut setup) {
            Ok(Some(r)) => {
                config.llm.provider = r.provider;
                if r.model.is_some() {
                    config.llm.model = r.model.clone();
                }
                if let Err(e) = config.validate() {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
                let kind = if r.targeted.is_empty() { ScanKind::Full } else { ScanKind::Targeted { paths: r.targeted.clone(), subsystem: r.subsystem.clone() } };
                scope = ScanScope { root: root.clone(), kind, operator: scope.operator.clone() };
                hints = r.hints.clone();
            }
            Ok(None) => return ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        }
    }

    println!();

    let data_dir = config.data_dir_for(&root);
    let store: Arc<dyn Store> = match FileStore::open(&data_dir) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("warning: cannot open data directory {}: {e}; results will not persist", data_dir.display());
            Arc::new(MemoryStore::new())
        }
    };
    let llm = llm_provider_for(&config);
    let sandboxes = provider_for(&config.sandbox);
    let (sink, mut rx) = BroadcastSink::new(4096);
    let rx_tui = sink.tx.subscribe();
    let live = (args.verbose || args.events) && !args.tui;
    let raw = args.events;
    let token_cap = config.pipeline.max_tokens_per_scan;
    let config_for_editor = config.clone();
    // `--until` ends the pipeline after the named layer.
    let last = args.until.as_deref().and_then(|u| LAYER_ORDER.iter().position(|l| *l == u)).unwrap_or(LAYER_ORDER.len() - 1);
    let mut orchestrator = Orchestrator::new(config, Arc::clone(&store), llm, sandboxes).with_event_sink(Arc::new(sink)).with_layer(InventoryLayer);
    if last >= 1 {
        orchestrator = orchestrator.with_layer(BuildLayer::new());
    }
    if last >= 2 {
        orchestrator = orchestrator.with_layer(ContextLayer::new());
    }
    if last >= 3 {
        orchestrator = orchestrator.with_layer(DiscoveryLayer::new());
    }
    if last >= 4 {
        orchestrator = orchestrator.with_layer(ReproductionLayer::new());
    }
    if last >= 5 {
        orchestrator = orchestrator.with_layer(PatchLayer::new());
    }
    if last >= 6 {
        orchestrator = orchestrator.with_layer(ReportLayer::new());
    }
    let orchestrator = orchestrator.with_observer(describe);

    let mut pipeline = PipelineContext::new(scope);
    if !hints.is_empty() {
        pipeline = pipeline.with_hints(hints.join("\n"));
    }

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: cannot start runtime: {e}");
            return ExitCode::from(2);
        }
    };
    if !args.only.is_empty() && args.resume.is_none() {
        eprintln!("error: --only requires --resume SCAN_ID");
        return ExitCode::from(2);
    }
    if live {
        runtime.spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if raw {
                            if let Ok(line) = serde_json::to_string(&ev) {
                                println!("{line}");
                            }
                        } else if let Some(line) = render(&ev) {
                            println!("  {line}");
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => eprintln!("  (event stream lagged: {n} event(s) dropped from the display; the store has them)"),
                    Err(_) => break,
                }
            }
        });
    }
    let run_result = if args.tui {
        // The scan runs on the runtime; the UI owns the terminal.
        let control = orchestrator.control();
        let resume = args.resume;
        let only = args.only.clone();
        let handle = runtime.spawn(async move {
            match resume {
                Some(id) => orchestrator.resume(id, pipeline, &only).await,
                None => orchestrator.run(pipeline).await,
            }
        });
        let mut app = App::new(token_cap);
        app.config = Some(ConfigEditor::from_config(&config_for_editor, &root));
        let mut session = Session::new(app, Arc::clone(&store), None, Some(control.clone()), Source::Live(rx_tui));
        let ui = session.run(&|| handle.is_finished());
        if let Err(e) = ui {
            eprintln!("warning: terminal UI ended with an error: {e}");
        }
        if !handle.is_finished() {
            if !control.cancelled() {
                control.cancel();
            }
            println!("waiting for the scan to stop (layers persist what they have)…");
        }
        runtime.block_on(handle).unwrap_or_else(|e| Err(ngnomes_core::error::Error::Other(format!("scan task failed: {e}"))))
    } else {
        // SIGINT/SIGTERM cancel the scan the way the UI's `c` does: layers
        // persist what they have and destroy their containers. A second
        // SIGINT exits at once.
        let control = orchestrator.control();
        runtime.block_on(async {
            let scan = async {
                match args.resume {
                    Some(id) => orchestrator.resume(id, pipeline, &args.only).await,
                    None => orchestrator.run(pipeline).await,
                }
            };
            tokio::pin!(scan);
            let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            loop {
                tokio::select! {
                    r = &mut scan => break r,
                    _ = tokio::signal::ctrl_c() => {
                        if control.cancelled() {
                            eprintln!("second interrupt: exiting now");
                            std::process::exit(130);
                        }
                        eprintln!("\ninterrupt: cancelling the scan (layers persist what they have, containers are removed)…");
                        control.cancel();
                    }
                    _ = async { match sigterm.as_mut() { Some(s) => s.recv().await, None => std::future::pending().await } } => {
                        if control.cancelled() {
                            std::process::exit(143);
                        }
                        eprintln!("\nterminated: cancelling the scan (layers persist what they have, containers are removed)…");
                        control.cancel();
                    }
                }
            }
        })
    };
    let run = match run_result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    match run.status {
        ScanStatus::Completed => {
            println!(
                "\nScan completed: {} layer(s) ran, {} model call(s), {} tokens ({} fresh, the rest served from the prompt cache).",
                run.stages.len(),
                run.tokens.calls,
                run.tokens.total(),
                run.tokens.fresh()
            );
            ExitCode::SUCCESS
        }
        ScanStatus::Failed { reason } => {
            eprintln!("\nscan failed: {reason}");
            ExitCode::FAILURE
        }
        ScanStatus::Cancelled => {
            println!("\nScan cancelled by the operator: {} layer(s) ran, {} model call(s), {} tokens; partial results are in the data directory.", run.stages.len(), run.tokens.calls, run.tokens.total());
            ExitCode::SUCCESS
        }
        ScanStatus::Pending | ScanStatus::Running => {
            eprintln!("\nscan ended in an unexpected state: {:?}", run.status);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Args, String> {
        parse_args(s.split_whitespace().map(String::from))
    }

    #[test]
    fn parses_every_flag() {
        let a = parse("/src/foo --operator cam --targeted src --targeted lib --hint h1 --model x/y --max-parallel 3 --config c.toml --sandbox host --provider anthropic --api-key-file /k --no-build --print-config --resume 4e35240f-d9f6-4810-bab1-fdaa330f3b26 --only reproduction --verbose --events")
            .unwrap();
        assert!(a.no_build && a.verbose && a.events);
        let m = parse("inspect 4e35240f-d9f6-4810-bab1-fdaa330f3b26 /src/foo --tui").unwrap();
        assert_eq!(m.mode.as_ref().map(|(m, _)| m.as_str()), Some("inspect"));
        assert_eq!(m.dir, Some(PathBuf::from("/src/foo")));
        assert!(m.tui);
        assert!(parse("watch nope").is_err());
        assert_eq!(a.resume.map(|u| u.to_string()).as_deref(), Some("4e35240f-d9f6-4810-bab1-fdaa330f3b26"));
        assert_eq!(a.only, vec!["reproduction"]);
        assert_eq!(a.until, None);
        assert_eq!(parse("/src/foo --until reproduction").unwrap().until.as_deref(), Some("reproduction"));
        assert!(parse("/src/foo --until verify").is_err());
        assert_eq!(a.sandbox, Some(SandboxBackend::Host));
        assert_eq!(a.provider, Some(Provider::Anthropic));
        assert_eq!(a.api_key_file, Some(PathBuf::from("/k")));
        assert_eq!(a.dir, Some(PathBuf::from("/src/foo")));
        assert_eq!(a.operator.as_deref(), Some("cam"));
        assert_eq!(a.targeted.len(), 2);
        assert_eq!(a.hints, vec!["h1"]);
        assert_eq!(a.model.as_deref(), Some("x/y"));
        assert_eq!(a.max_parallel, Some(3));
        assert_eq!(a.config, Some(PathBuf::from("c.toml")));
        assert!(a.print_config);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse("--bogus").is_err());
        assert!(parse("--operator").is_err());
        assert!(parse("--max-parallel many").is_err());
        assert!(parse("--sandbox vm").is_err());
        assert!(parse("--provider bogus").is_err());
        assert!(parse("--resume nope").is_err());
        assert!(parse("a b").is_err());
    }
}
