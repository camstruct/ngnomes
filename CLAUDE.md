# CLAUDE.md — nGnomes

Guidance for any model working in this repo. Read before editing.

## What this project is

A multi-agent, pipeline-based harness for **discovering and remediating**
vulnerabilities in C/C++ code. `README.md` is the short project page;
`docs/architecture.md` describes how every layer works (the
specification); `docs/design.md` records why, per layer, with the research
each choice rests on; `docs/evaluation.md` holds the measured results of
real runs; `docs/user-guide.md` covers daily use. Keep the docs written
for a human reader: no implementation diary, no "as implemented" asides,
no open-question lists; record a change by updating the description and,
if the reasoning changed, the rationale.

## Scope invariants — DO NOT violate

nGnomes is **reproduce-and-remediate, not exploitation**. These are enforced in
code; keep them that way:

1. **No capability/weaponization.** `domain::ReproOutcome` must stay limited to
   triage signals (crash, sanitizer error, assertion failure, hang, not
   reproduced). Do not add "shell", "privilege", or capability variants. Do not
   add features that maximize exploit capability or chain findings toward a
   target outcome. `domain::StatePrediction` likewise names only violated
   invariants (a write outside an object, data used as a format, a
   credential at a host the application never named), never what one
   could be used for, and the observer script only watches: it changes
   no memory or register of the target and calls none of its functions.
2. **Sandboxed execution.** Everything an agent runs goes through
   `Sandbox::exec`; reproduction and patch containers have no network.
   A reproducer opens no socket. The one network program in a
   reproduction container is the harness's own loopback peer
   (`ngnomes_repro::peer`): fixed text, started by code, fed the
   agent's replies as data only. Do not let a model write or alter it,
   and do not give a reproducer the second listener's address.
3. **Root-cause patches only.** No check-circumvention patches (see Layer 5):
   `ngnomes_patch::screen` refuses deleted asserts/guards/error paths, hang
   caps, altered existing tests and build-file changes beyond registering a
   new test file; keep it, and keep `validate` on fresh containers.

If a request would cross these lines, stop and raise it rather than implementing.

## Layout

- `crates/ngnomes-core` — domain model, `config` (defaults + TOML precedence),
  `Stage`/`Agent` traits, `SharedLab`, scope gate. **Runtime-free.**
- `crates/ngnomes-store` — `Store` trait; `FileStore` (default, JSON/JSONL under the
  data dir, content-addressed artifacts under `scans/<id>/artifacts/`) and
  `MemoryStore` (tests). Mongo optional later behind the same trait.
- `crates/ngnomes-llm` — `LlmProvider` trait; `OpenAiCompatProvider` (OpenRouter,
  OpenAI, Google, Groq, DeepSeek, Ollama, custom), `AnthropicProvider` (Messages
  API), `ClaudeCodeProvider` (`claude -p` headless: `--tools ""`, `--json-schema`
  tool calls, `--resume` sessions), `from_config` factory, `MockProvider`,
  `UnavailableProvider`. Transport only; no prompting policy here. Provider
  defaults live in `core::config::Provider`.
- `crates/ngnomes-orchestrator` — tokio runner. `Layer` trait (store-mediated),
  `LayerContext` (emits events: `emit`/`progress`/`note`/`finding`,
  `tagged(agent, cluster)`, `agent_observer()`; `complete_tier` stores the
  full prompt/response as redacted gzip artifacts and emits `ModelCall`),
  `AgentPool` (bounded fan-out, `with_progress`), `InventoryLayer` (targeted
  scans: sources from the subtrees, build files and evidence from the whole
  tree),
  `Orchestrator` (gate → layers in order → `ScanRun` audit record;
  `with_event_sink` for the live feed; `StoreSink` always on;
  `TracingProvider`/`TracingSandbox` record every command), `LedgeredLlm`
  (the one provider wrapper every agent uses). `core::events` holds the
  event model, `core::redact` the redaction every stored/displayed text
  goes through.
- `crates/ngnomes-sandbox` — `Sandbox` / `SandboxProvider`. `DockerSandbox`
  (copy-in, limits, in-container `timeout`, `docker commit` snapshots),
  `HostSandbox` (opt-in; `guard::system_change` refuses installs),
  `ScriptedSandbox`/`ScriptedProvider` for tests.
- `crates/ngnomes-agent` — `AgentLoop` + `Tool` trait; `fetch` (the
  allow-listed page fetcher: https, public hosts, by code on the host,
  used for guideline pages and linked specifications). Finishing tools end a
  run with a value; tool results are framed as untrusted data.
- `crates/ngnomes-build` — Layer 1. `key` (ProjectKey = name + build-file hash
  + generated configs + env fingerprint), `evidence` (artifact checks by code),
  `detect` (heuristics = prompt hint + model-free fallback), `proposal`
  (structured profile the model submits), `tools` (list_dir/read_file/grep
  confined to root; run/validate_build in the sandbox, validate_build runs
  the test command after a full build and refuses one that runs no tests;
  submit_build requires a prior identical VALIDATED), `agent::BuildAgent` (subset builds only above
  the size threshold; small targeted projects build in full so the tests
  exist), `layer::BuildLayer` (cache → sandbox → agent → clang installed by
  code when `context.clang`, git when the tree is a checkout → test baseline, taken from validation's run,
  none if the runner found no tests → snapshot → store).
- `crates/ngnomes-analysis` — Layer 2 facts, no model: `clang` (AST-dump
  parser, compile-database → syntax-only commands, merge into tree-sitter
  facts; `extract_raw` → merge → `mark_excluded` → `finalize`; a definition
  absent from a cleanly parsed unit is `excluded`, i.e. not in this build), `parse` (tree-sitter C/C++),
  `extract` (functions, types, calls, touches; sees through name macros
  such as `PREFIX(scanLt)` by shape; `static` aliases are read from the
  tree's `#define`s, never guessed; records references outside call
  position and file-scope pointer tables), `fallback` (macro-tolerant
  scanner for K&R definitions and prototypes wrapped as `NAME((args))`,
  known by shape — tree-sitter gives up on such files), `entry` (entry points), `graph` (resolution incl. clang name
  aliases, indirect edges for address-taken functions through tables,
  reachability), `objects` (SharedObject aggregation), `flows` (who writes
  and who reads each struct field, from the touches; fields with more than
  six writers are ambient). Debug a file with
  `cargo run -p ngnomes-analysis --example parse_report -- FILE`, a tree with
  `cargo run -p ngnomes-analysis --example facts_report -- DIR [FILE]`.
- `crates/ngnomes-context` — Layer 2 passes on `LayerContext`: `facts`,
  `briefing` (cheap tier, cached by file hash, discrepancies), `subsystems`
  (strong), `units` (main, reachable-first, cached by body hash), `objects`
  (strong narratives), `roles` (API roles: allocator / deallocator /
  clears; undefined names by name, tree functions proposed by the cheap
  tier and kept only where the facts agree, cached by body hash; run by
  Layer 3 too when a stored context has none; `context.only_functions`
  narrows annotation, and so hunting, to named functions; object
  narratives only for objects an annotated function touches), `edges` (incl.
  `field_flow` producer → consumer). `prompts.rs` holds all prompt text.
- `crates/ngnomes-discovery` — Layer 3: `graph` (store → indexed graph),
  `signals` (CWE families from static cues + Layer 2 trust; temporal from
  any callee with a release role; concurrency only in threaded trees, see
  `Graph::threaded`; `decides` gates the logic family on what a function
  is called or is for, in the vocabulary of the family's CWE entries
  only, never on memory cues or a project's own words), `prompts`, `generate`
  (schedule, generalist cheap tier, signal-gated specialists main tier,
  one variant hunt per function a fix pattern selects; prompts carry
  callee roles and field producers), `history` (fixing commits read with
  git through `Sandbox::exec` in a network-less container from the build
  snapshot; main tier generalises each into a `FixPattern`; anchors must
  be identifiers in the facts; commits are read in turn from each kind
  of defect a message names, within the last 5,000; an image without
  git gets it through `ngnomes_build::layer::backfill_tool`; `plan`
  picks the sites by code; cached by commit), `rules` (the rule ledger:
  documents chosen by code for requirement language about the scanned
  code's own words, plus linked specifications through
  `ngnomes_agent::fetch` when `guidelines.fetch_external`; main tier
  extracts rules, each with a quote that must be in its passage; `plan`
  and `plan_passages` match rules and whole passages to functions by
  rarity-weighted shared words; one rule check per governed function
  with its rules and nearest passages, a point standing on a rule id or
  on a sentence quoted from a shown passage; points marked
  `rule:<id>`), `points` (parse, dedup; a
  point with a verdict is never merged away or rewritten; a logic point
  always expects an assertion), `triage` (one main-tier call per
  function over all its points before any verifier: a refutation counts
  only with a line code finds in the source shown, a standing point
  gets an estimate; no verdict is issued, `rank_score` orders the queue
  and a refuted point is verified last, never dropped; measure it with
  `cargo run -p ngnomes-discovery --example triage_eval -- DIR SCAN_ID
  [PROVIDER] [N] [CONFIG]`), `verify` (strong-tier agent with fs + facts tools incl.
  `field_flow`; `submit_verdict`
  refuses unquoted rejections/confirmations and contract passages that
  are not in their file; a rejection that names a struct field the
  function never touches must quote every writer of it
  (`outside_fields`, `writers_checked[]`); `run` verifies in rounds until the ceiling,
  the token budget or the yield floor says stop (`yield_low`), ranking
  each round by priority times what the point's family-and-lens stratum
  has yielded so far (`Yields`); `selection` keeps a fifth of
  each round for each grounded lens (`rule:`, `history:`); a `logic` point is confirmed
  only with `rule[]` quoted from a tree file or taken from the scan's
  ledger, by the tool and again by `logic_verdict`; a point with no
  rule whose defect shows as a state Layer 4 decides by code
  (`CweFamily::observable_states`) is marked `Verification::observable`,
  stays `plausible`, and is reproduced right after the confirmed ones;
  grep covers the whole tree so the documentation
  is found; `api_misuse_only` with a quoted rule is documented behaviour:
  never reproduced or reported, listed in `INDEX.md`), `priority`, `corpus`.
- `crates/ngnomes-repro` — Layer 4: `cluster` (intake order, model-proposed /
  graph-confirmed root-cause clusters), `sanitize` (ASan+UBSan or TSan variant
  with `--coverage`, evidence = sanitizer symbols + `.gcno`, repair agent,
  snapshot recorded in `BuildProfile::sanitized_images`), `outcome` (sanitizer/
  assertion/signal/timeout grammar → `ReproOutcome` + `CrashSignature`,
  predicted-class/family/place checks; `race_accesses`: a data race is
  placed by its two accesses, not by a caller they share), `coverage` (gcov JSON → hierarchical
  `ReachabilitySignals`, landmark→line mapping, diagnostics), `screen`
  (reproducer source deny-list; `screen_run` for build and run commands:
  a denied tool is refused where it is the command word, never as a
  substring of a path, and the project's own name is not a denied tool;
  `screen_test` for a patch's new test
  files, where the project's own name is not a denied word), `tools` (`write_reproducer`, `run_reproducer`,
  `submit_reproducer` accepted only after a matched run, `test_examples`;
  a logic candidate matches only on an assertion, the driver's with
  coverage or the target's own, and its task carries the quoted rule;
  `observe_reproducer` for a defect that raises no signal; both run
  tools take a `peer` script),
  `peer` (the harness's loopback peer: `peer.c` is fixed text compiled
  in the container and started around a run; it sends the scripted
  replies as data, records what it receives and interprets nothing;
  `Session::draw` draws the canary and, per run, the second listener's
  address, which no reproducer is told; replies are text or hex; a
  `dial` part makes the peer the client of a target that listens; `credentials` finds a token in
  the carriers the protocols define),
  `observe` (state observation: the agent predicts a `StatePrediction`
  and never writes a debugger command; `observer.py` is the fixed gdb
  script, a hardware write watchpoint at an object's edge or
  breakpoints on the C library's formatted-output functions, or an
  access watchpoint on a block the project's own release function was
  given, lifted when its allocator returns the block again; `decide`
  holds a write only when it is outside the object by the facts, in
  the candidate's place, and absent from the control run, and an
  access after release only for a release function with a releasing
  role that never reaches `free()`;
  `decide_format` holds data used as a format unless the reproducer
  called a function that takes one; `decide_credential` holds a
  credential that reached both listeners as a credential, with
  coverage of the candidate's function; `kinds` says which states a
  family shows as; `Unobserved` is never silence; recorded as
  `AssertionFailure` with a `watchpoint`, `breakpoint` or `peer`
  signature; `ensure_debugger` installs gdb into the variant image by
  code; `by_hand` renders the files and commands for an advisory),
  `agent` (per-cluster container + iterations with growing step caps and
  carried context; `SHIM_LINK` forces the coverage dump into every
  reproducer link, without which a driver that dies on its assertion
  writes no coverage; `header` never lets a recorded command end its own
  comment, `repair_header` mends stored files), `lib` (layer; promotes unexpected signals to candidates).
  Debug a cache miss with `cargo run -p ngnomes-build --example key -- DIR`.
- `crates/ngnomes-guidelines` — once per tree, before patches and reports:
  `lib` (main-tier agent over the project's own documents; rules under
  `code_style`/`contribution`/`report`, each quoted from a tree file or a
  fetched page, `submit_guidelines` refuses the rest; cached by tree hash
  + named-file hashes; `tree_hash`), `fetch` (opt-in
  `guidelines.fetch_external`: https, public hosts, only URLs written in
  the tree, same-host links of pages read, or `guidelines.urls`; by code
  on the host, never from a container), `lint` (project-agnostic:
  `try_lint` records a command only after it flagged a planted probe;
  `plan` re-measures per variant image; `check`/`regression` compare a
  tree with the unpatched baseline). Keep it tool-agnostic: no linter is
  named in code. Debug on a scanned tree with `cargo run -p ngnomes-patch
  --example guidelines -- DIR SCAN_ID [PROVIDER]`.
- `crates/ngnomes-patch` — Layer 5: `semantics` (per-tree conventions, cached
  by tree hash; git only inside the sandbox), `testing` (per-tree test
  conventions: suites, files, how a test is added, a quoted template;
  `submit_test_conventions` refuses paths the tree lacks and unquoted
  examples; `TestPaths`; cached by tree hash + named-file hashes, never
  when empty; a refused last submission keeps its sound suites), `suite` (the project's test command retargeted to the
  variant build, baseline per variant on the pristine image, plain rebuild
  as the fallback), `rca` (strong-tier root cause, functions must exist in
  facts; given the sanitizer report of the reproduction), `tools` (`edit_file`/`write_file` confined to inventory sources +
  tests, `build`, `run_reproducers` (answers with the build output or the current
  sanitizer report), `run_tests`, `validate_patch`: the
  suite decides the regression test, a standalone command only after a
  suite attempt failed to detect the defect; `submit_patch` accepted only
  after a passing validation of the identical diff), `validate` (fresh
  containers: apply, build, the project's lint reports nothing new, reproducers
  silent + landmarks still reached + no new signal, suite vs baseline, PoC+ test fails-before/passes-after),
  `screen` (deleted asserts/guards/error paths, each known by shape: any
  call named `*assert*`, any `if`, any jump to a label or return of an
  error status; hang caps, scope, existing
  tests add-only, build files only to register a new test file), `diff`
  (unified diffs by code), `judge` (strong tier, reject-only), `agent` (replays the reproducers
  on the unpatched tree first; one that does not build ends the cluster
  with the reason),
  `lib` (new file names are reserved across a scan's patches; a stored
  accepted patch that shares one with an earlier patch is renumbered by
  code in `rename` with a reduced re-check, or written again by the agent
  when the name is not a number,
  `Store::replace_patch` only when accepted). Patches never touch the checkout. Debug the conventions and the
  suite of a scanned tree with `cargo run -p ngnomes-patch --example
  test_conventions -- DIR SCAN_ID [PROVIDER] [--suite-only]`.
- `crates/ngnomes-report` — Layer 6: `severity` (triage severity + evidence
  level by code), `screen` (prose: known functions, observed signal, no
  capability claims), `identity` (git commit from `.git/HEAD`, local
  CHANGELOG/reflog duplicate hints — reads only), `upstream` (opt-in
  GitHub/NVD query), `markdown` (advisory layout + index; proof of concept rendered portable
  via `ngnomes_repro::portable`), `sarif`, `lib`
  (directories under `<data>/reports/<scan>/`; a report whose reproducer
  or patch was replaced is rewritten under its identifier, one whose
  cluster is no longer reproduced is withdrawn). Keep the screen and the
  computed severity: the model never asserts impact.
- `crates/ngnomes-publish` — `ngnomes publish SCAN_ID`, operator-invoked,
  not a layer: `lib` (`plan`: branch / draft only / withheld at
  `publish.withhold_severity`; `prepare`: private clone under
  `<data>/publish/<scan>/repo`, one commit per advisory at the scanned
  commit; `push` only from the CLI's `--push` + confirmation), `draft`
  (commit message: cheap tier with the contribution rules, checked by
  code, code-written fallback; `PR.md`/`ISSUE.md`/`NOTES.md` by code),
  `forge` (origin parsing, `gh`/`glab` fork, compare URLs), `git`
  (`Runner`: argv built by code, no shell). The one place host commands
  run: keep it to fixed git/client invocations in the private clone,
  never the checkout, never model-supplied text, never opening anything
  upstream, and never pushing without the operator's explicit step.
- `crates/ngnomes-tui` — ratatui UI: `state` (the stream folded into layers,
  agents, commands, model calls, findings; replay cutoff; pure, tested),
  `ui` (render, tested with `TestBackend`), `app` (`Session` with
  `Source::Live/Watch/Inspect`, keys, cancel/skip/pause/guidance through
  `Control`), `config_view` (editor over the flattened TOML, validated,
  written to `.ngnomes/config.toml`), `setup` + `setup_ui` (the scan-setup
  form: subtree browser, subsystem picker, hints, provider, model).
  No pipeline logic here.
- `crates/ngnomes-cli` — `ngnomes` binary; `tests/e2e.rs` drives the built binary.
  `--resume <scan-id>` continues a scan (succeeded layers skipped); `--only`
  restricts to named layers; `--tui` runs under the UI; `inspect`/`watch
  <scan-id>` open the UI on a stored scan (nothing is scanned); `--setup`
  opens the setup form before a `--tui` scan.
- `scripts/reprobench.sh` — the same case files through build, context,
  discovery and reproduction (`--until reproduction`): was a point in
  the case's function verified, did a reproducer match, by which
  signal; the fixed tree is the control. Needs Docker and builds every
  tree twice. The only measurement of Layer 4's oracles.
- `scripts/selfbench.sh REPO` — writes bench cases from any checkout's
  own recent fixes (same commit-listing rules as the history pass, read
  from `cargo run -p ngnomes-discovery --example fix_kinds`; no model);
  run them with `bench.sh --file --functions`, and grade the result
  against the fixes with `cargo run -p ngnomes-discovery --example
  grade` (a model names the points that describe the flaw the diff
  removes; bench-only). Prefer it to hand-picked cases when judging a
  change, and never read "a point survived in the function" as a
  detection.
- `bench/cases.json` + `scripts/bench.sh` — specificity bench on known CVEs
  (vulnerable vs fixed commit, targeted, `--no-build`; a case may list
  alternative functions/families and a `match` pattern; `--baseline`
  switches off logic, history, roles and field flows).

## Conventions

- Keep `ngnomes-core` runtime-free (no tokio). Async lives in `ngnomes-orchestrator`.
- Every new type that flows between layers is a plain serde struct in `core::domain`.
- New pipeline layers implement `ngnomes_orchestrator::Layer`: read inputs from
  the `Store`, fan out via `AgentPool`, write outputs to the `Store`, return a
  `LayerReport`. Pick the time budget from `PipelineConfig::budgets`.
- Agents call the LLM only through `Arc<dyn LlmProvider>`; test them with
  `MockProvider` (scripted responses + request capture). No network in tests.
- API keys are never written to config files; config names the env var.
- Anything that executes commands goes through `Sandbox::exec`. Docker is the
  default; the host backend must stay opt-in and must keep refusing system
  changes. Tests use `ScriptedSandbox`; never shell out directly from a layer.
- New agents are built on `ngnomes_agent::AgentLoop` with `Tool`s; agents that
  must end through a finishing tool take `.nudged(2)` so a premature text
  reply is answered with a reminder instead of ending the run. File-reading
  tools must go through `tools::confine` (root-confined, secrets denied).
  Outcomes that matter (validated, reproduced, mitigated) are decided by code
  from execution evidence, never by the model asserting them (Layer 4:
  `outcome::parse` + `tools::judge`; `submit_reproducer` refuses otherwise;
  an observed state by `observe::decide` from the debugger's record and
  the facts, where the model only says where to look).
- Reproduction containers start from the sanitized snapshot with
  `network: false` and `ResourceLimits`; reproducer sources go through
  `screen::screen` before they are compiled. Keep both.
- A provider usage limit (`Error::UsageLimit`, classified by the
  claude-code provider) never fails a layer: `LayerContext::complete`
  holds every model call through `Control::hold` and probes until it
  lifts; held time is excluded from budgets. Keep that path, and keep
  the lean CLI flags that drop Claude Code's own context from each call.
- Layers checkpoint inside themselves (units by hash, discovery points per
  function and verdicts every five, clusters per record); `ctx.pool(..)`
  builds every pool so a cancel starts nothing new. Keep new layers on it.
- Model calls go through `LayerContext::complete_tier(tier, req)` (directly or
  via `LedgeredLlm` inside an `AgentLoop`) so the token ledger,
  `pipeline.max_tokens_per_scan` and the event stream apply; never call
  `llm.complete` from a layer directly. Pick the tier per task (cheap = bulk,
  strong = planning). Give every `AgentLoop` a `.labelled(..)` and
  `.observed(ctx.agent_observer())`, and run cluster work under
  `ctx.tagged(None, Some(cluster.id))` so events are attributable; check
  `ctx.skip_requested()` at iteration boundaries of cluster work; add
  `.steered(ctx.agent_steering())` so pause and operator guidance reach the
  agent. Guidance informs only: never let a note change a code-decided
  outcome (`Control` has no such API; keep it that way).
- **Nothing in code is fitted to a project.** Word lists, gates, prompt
  patterns and thresholds come from the defect classes (CWE entries, C
  and libc semantics), never from the names or habits of a project that
  is scanned or benchmarked; project vocabulary belongs in that
  project's facts, units, documents and history, where the model reads
  it. Project names appear in tests and docs as examples only. When a
  bench case is missed, fix the class, not the case.
- Layer 3 never runs the target. Its one command is read-only `git` for
  the fix history, through `Sandbox::exec` like everything else.
- A defect with no sanitizer-visible outcome is real only against a rule
  quoted from the tree and checked by code (`Verification::rule`), or
  as a state the defect class defines and Layer 4 observes by code
  (`StatePrediction`); keep the logic family on that footing rather
  than on the model's opinion of what the code should do. A point that
  is only `observable` is never `confirmed` before it is observed.
- Facts the model is not allowed to invent (call graph, entry points, touches)
  come from `ngnomes-analysis`; model output that contradicts them is recorded
  as a discrepancy, never merged. Header declarations travel on
  `Facts::declarations` (never a thread-local: extraction may run on another
  thread than entry marking).
- Function ids come from `ngnomes_analysis::function_id` (file, name,
  starting line), never `Uuid::new_v4`; the context layer starts with
  `Store::clear_context`, so a re-run replaces its output and later
  layers' references still resolve.
- Add unit tests alongside new modules; `cargo test` must stay green.
- License: BSD-3-Clause (maintainer's decision over the spec's GPLv3); keep
  `license` fields in sync.

## Build / test

```sh
cargo test        # must pass before and after changes (the live Docker test skips without a daemon)
<PROVIDER>_API_KEY=... NGNOMES_PROVIDER=... scripts/trials.sh   # real-world Layer 1 trials; not part of cargo test
cargo clippy --workspace --all-targets
cargo run -p ngnomes-cli -- .
cargo run -p ngnomes-cli -- . --print-config
```

## Current state

Built: core model, config (providers, tiers, token cap), file store, LLM
providers (OpenAI-compatible, Anthropic, Claude Code headless) with tool
calling, sandbox (Docker + host), shared agent loop, orchestrator with token
ledger, Layer 1 build synthesis (validated on cJSON/zlib/libpng/curl), Layer 2
static facts + model passes with content-hash caching, API roles and field
flows, Layer 3 discovery with adversarial verification, a logic family
confirmed against quoted rules, variant hunting from the fix history, and a
CVE bench, Layer 4 reproduction (clustering,
sanitizer+coverage variants, network-less containers, code-parsed outcomes,
reachability feedback, artifact store), Layer 5 patching (semantics, test conventions, RCA,
project guidelines and lint, code-decided seven-criteria acceptance with the regression test in the
project's own suite, judge), Layer 6 reports (advisory
layout, screened prose, computed severity, SARIF), scan resume, the event
stream with `--verbose`/`--events`, the TUI with
publishing (branches and drafts, explicit push),
live/watch/inspect, guidance/pause, replay, setup form and config editor
(phases 2–4), clang-backed facts. Not built, by decision: the Mongo backend
and CodeQL/Semgrep adapters. See "Status and limitations" in
`docs/architecture.md` and "Deferred and open" in `docs/design.md`.
