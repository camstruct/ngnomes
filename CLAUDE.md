# CLAUDE.md — nGnomes

Guidance for any model working in this repo. Read before editing.

## What this project is

A multi-agent, pipeline-based harness for **discovering and remediating**
vulnerabilities in C/C++ code. It builds a project in a sandbox, learns
its structure, hunts for defects, reproduces them under sanitizers,
patches the root cause and writes a report.

| Document | Holds |
|---|---|
| `README.md` | the short project page |
| `docs/architecture.md` | how every layer works (the specification) |
| `docs/design.md` | why, per layer, with the research each choice rests on |
| `docs/evaluation.md` | the measured results of real runs |
| `docs/user-guide.md` | daily use: flags, settings, output, benches |

Keep the docs written for a human reader: no implementation diary, no
"as implemented" asides, no open-question lists. Record a change by
updating the description and, if the reasoning changed, the rationale.

## Scope invariants — DO NOT violate

nGnomes is **reproduce-and-remediate, not exploitation**. These are
enforced in code; keep them that way.

1. **No capability or weaponization.**
   - `domain::ReproOutcome` stays limited to triage signals: crash,
     sanitizer error, assertion failure, hang, not reproduced. Do not
     add "shell", "privilege" or capability variants.
   - Do not add features that maximize exploit capability or chain
     findings toward a target outcome.
   - `domain::StatePrediction` names only violated invariants (a write
     outside an object, data used as a format, a credential at a host
     the application never named), never what one could be used for.
   - The observer script only watches: it changes no memory or register
     of the target and calls none of its functions.
   - `domain::Impact` is the worst technical impact a CWE entry lists
     for a class (memory, boundary, read, stop, hygiene).
     `domain::Trigger` is who decides that a defect is reached. Together
     they order the work and class a report as vulnerability or bug.
     Neither says what a particular defect could be used for, and no
     report states an impact that was not observed.
   - A fuzzing campaign only proposes inputs. One leaves the fuzzing
     container only when the campaign's own report is a fault of the
     candidate's family, or the report its verdict predicts, at the
     candidate's function or at most two calls below it on the run's
     own stack (`tools::judge` under `Place::Own`), and nothing a
     campaign proposes is promoted.
     A harness may not set libFuzzer's options, name a sanitizer hook,
     or end a run itself.
2. **Sandboxed execution.**
   - Everything an agent runs goes through `Sandbox::exec`.
   - Reproduction and patch containers have no network. A reproducer
     opens no socket.
   - The one network program in a reproduction container is the
     harness's own loopback peer (`ngnomes_repro::peer`): fixed text,
     started by code, fed the agent's replies as data only. Do not let a
     model write or alter it, and do not give a reproducer the second
     listener's address.
   - A campaign runs in its cluster's network-less fuzzing container:
     the fuzzing image, `reproduction.fuzz.memory`, the reproduction CPU
     and process limits, size-capped tmpfs for `/fuzz` and `/tmp`, and a
     kill step around every call. Only code's commands run there: the
     harness is screened, and `link` is words of a fixed grammar. The
     one container with network that fuzzing adds installs clang and its
     runtime by fixed text, without the tree, as the git and gdb
     backfills do.
3. **Root-cause patches only.**
   - No check-circumvention patches. `ngnomes_patch::screen` refuses
     deleted asserts, guards and error paths, hang caps, altered
     existing tests, and build-file changes beyond registering a new
     test file. Keep it.
   - Keep `validate` on fresh containers.

If a request would cross these lines, stop and raise it rather than
implementing.

## Rules

### Structure

- Keep `ngnomes-core` runtime-free (no tokio). Async lives in
  `ngnomes-orchestrator`.
- Every new type that flows between layers is a plain serde struct in
  `core::domain`.
- New pipeline layers implement `ngnomes_orchestrator::Layer`: read
  inputs from the `Store`, fan out via `AgentPool`, write outputs to the
  `Store`, return a `LayerReport`. Pick the time budget from
  `PipelineConfig::budgets`.
- Layers checkpoint inside themselves (units by hash, discovery points
  per function and verdicts every five, clusters per record).
  `ctx.pool(..)` builds every pool so a cancel starts nothing new. Keep
  new layers on it.
- Function ids come from `ngnomes_analysis::function_id` (file, name,
  starting line), never `Uuid::new_v4`. The context layer starts with
  `Store::clear_context`, so a re-run replaces its output and later
  layers' references still resolve.
- Syntax trees are walked with `ngnomes_analysis::parse::walk`, which
  keeps its own list of nodes: no recursion on the depth of the input,
  in the analysis or anywhere else that parses C.
- API keys are never written to config files; config names the env var.
- License: BSD-3-Clause (maintainer's decision over the spec's GPLv3);
  keep `license` fields in sync.

### Commands

- Anything that executes commands goes through `Sandbox::exec`. Docker
  is the default; the host backend must stay opt-in and must keep
  refusing system changes. Tests use `ScriptedSandbox`; never shell out
  directly from a layer.
- Reproduction containers start from the sanitized snapshot with
  `network: false` and `ResourceLimits`; reproducer sources go through
  `screen::screen` before they are compiled. Keep both. A run's program
  writes to the run's own output, read whole by the harness
  (`screen::output_taken`): never let a run hand it to another command. Fuzzing
  containers start from the fuzzing image with `network: false`, the
  fuzzing limits and their tmpfs; a harness goes through
  `screen::screen_harness` and `approach::harness_reach`, and `link`
  through `fuzz::link_words`, before anything runs.
- Layer 3 never runs the target. Its one command is read-only `git` for
  the fix history, through `Sandbox::exec` like everything else.
- `Sandbox::exec` keeps the last 16 KiB of each output stream: the end
  of a build log. Output that is read as data (a listing, a diff, a
  file, a record) is asked for whole with `ExecOptions::capturing` and
  bounded in the command (`head -c`), or written to a file and read with
  `Sandbox::read_file`. `ScriptedSandbox` truncates like the real ones,
  so a test with a long scripted output shows the difference.

### Model calls and agents

- Agents call the LLM only through `Arc<dyn LlmProvider>`; test them
  with `MockProvider` (scripted responses + request capture). No network
  in tests.
- Model calls go through `LayerContext::complete_tier(tier, req)`,
  directly or via `LedgeredLlm` inside an `AgentLoop`, so the token
  ledger, `pipeline.max_tokens_per_scan` and the event stream apply.
  Never call `llm.complete` from a layer directly. Pick the tier per
  task (cheap = bulk, strong = planning).
- New agents are built on `ngnomes_agent::AgentLoop` with `Tool`s. Give
  every `AgentLoop`:
  - `.labelled(..)` and `.observed(ctx.agent_observer())`, so events are
    attributable;
  - `.steered(ctx.agent_steering())`, so pause and operator guidance
    reach the agent;
  - `.nudged(2)` when it must end through a finishing tool, so a
    premature text reply is answered with a reminder instead of ending
    the run.
- Run cluster work under `ctx.tagged(None, Some(cluster.id))` and check
  `ctx.skip_requested()` at iteration boundaries.
- File-reading tools must go through `tools::confine` (root-confined,
  secrets denied).
- Guidance informs only: never let a note change a code-decided outcome
  (`Control` has no such API; keep it that way).
- A provider usage limit (`Error::UsageLimit`, classified by the
  claude-code provider) never fails a layer: `LayerContext::complete`
  holds every model call through `Control::hold` and probes until it
  lifts; held time is excluded from budgets. Keep that path, and keep
  the lean CLI flags that drop Claude Code's own context from each call.
  `is_usage_limit` knows a limit by what the messages share, not by one
  wording: a model's own allowance names no reset. A reproduction or
  patch the model cut short is `interrupted` (`was_interrupted`) and a
  resumed scan makes it again in the old record's place; never count it
  as an attempt. So is a patch whose edits the judge never saw because the
  scan's token budget stopped its agent: nothing is judged after a stop
  that binds the judge too. A cluster's own cap binds only its agent, and
  the judge still reviews what it left, or the cluster would be made again
  on every resume.
- A reproduction the provider's safeguards ended (the second refusal, or
  every iteration refused) is its own case: `refused` (`was_refused`; a
  record from before the flag is read from its notes, refused only when
  they name its last iteration and the refusals ended it, and a matched
  one never is). It concluded nothing, so never count it as not
  reproduced, and it is not `interrupted`: a resume keeps it, and makes it
  again only when `reproduction.retry_refused` asks. An iteration with a
  matched run is the last, whatever becomes of a later call in it, and
  the match is kept. Do not reword a prompt to get past the safeguards.
- The operator's cancel stops a reproduction cluster at once, wherever
  it is: in the last step of an iteration, and before the confirmation
  run, so a match it lands after is not confirmed. The layer's deadline,
  met at the start of an iteration, stops it too. Neither concluded
  anything, so neither writes a record, and a resume that runs the layer
  again makes the cluster again as stored. A resume skips a layer that
  succeeded: a plain `--resume` runs it again after a cancel or a
  timeout, and after a deadline stop in a layer that then finished only
  `--only reproduction` does, as the summary says. The operator's skip
  of one cluster ends it at the start of its next iteration with a
  record that stands, and is read before the deadline there.
- On a resume (`cluster::plan`, which `examples/refused` and the index
  read too, `Plan::fate` for each record), a record that stands settles
  its candidate and the members of the cluster it was made for, no other
  cluster's, and never a candidate whose own record is to be made again:
  settled through another cluster, a refusal or a cut-short record would
  stay for good. A stored cluster that concluded nothing (cut short,
  refused under `retry_refused`, or never reached by a run that stopped)
  is made as it was stored, with its representative and members, when
  the intake takes its representative in, wherever `only_functions`
  puts it, and any of its members is in the run's intake. Its new record
  takes the old one's place (`takes_the_place_of`) and the cluster keeps
  its id. One whose representative the intake leaves out for what it is
  (rejected, a misuse it does not take in) is not made: never reproduce
  what the intake leaves out, and never count its record as made again.
  Never cluster afresh what a stored cluster made holds: another member
  could stand for it, and the old record would stay. Stored clusters
  overlap where an earlier version clustered afresh on each resume: a
  representative is reproduced in one of them at most, and a cluster
  whose representative is reproduced in another goes with it, taking
  nothing: the intake's members that no cluster made lists are
  clustered afresh, or no record would name them. A cluster neither made
  nor going with one is left as it is and counted in the summary. A
  cluster made keeps its members, those the intake now leaves out among
  them, and the report layer counts them all as reproduced once a
  reproduced record is filed under it, a promoted one too, unless that
  record's candidate is documented behaviour.

### Code decides, the model proposes

- Outcomes that matter (validated, reproduced, mitigated) are decided by
  code from execution evidence, never by the model asserting them. In
  Layer 4 that is `outcome::parse` + `tools::judge`, and
  `submit_reproducer` refuses otherwise; an observed state is decided by
  `observe::decide` from the debugger's record and the facts, where the
  model only says where to look. A report outside the family's kinds
  counts only when the verdict named it before reproduction
  (`Verification::predicted_report`); never let the reproduction agent
  name it.
- A campaign's report decides only whether its input leaves the fuzzing
  container. The replay through the harness against the standard build
  is judged under the own-place rule, in Layer 4, its confirmation,
  Layer 5 and the upstream check (`Target::for_record`).
- Facts the model is not allowed to invent (call graph, entry points,
  touches) come from `ngnomes-analysis`; model output that contradicts
  them is recorded as a discrepancy, never merged. Header declarations
  travel on `Facts::declarations` (never a thread-local: extraction may
  run on another thread than entry marking).
- An agent that submits findings or overturns a verdict quotes the lines
  it rests on, and code finds each quote in the function it names
  (`verify::in_function`). A model's account of code it did not quote
  decides nothing.
- A defect with no sanitizer-visible outcome is real only against a rule
  quoted from the tree and checked by code (`Verification::rule`), or as
  a state the defect class defines and Layer 4 observes by code
  (`StatePrediction`). Keep the logic family on that footing rather than
  on the model's opinion of what the code should do. A point that is
  only `observable` is never `confirmed` before it is observed.
- A report is a vulnerability only when nothing recorded says otherwise
  (`report::severity::bug_reasons`): the verifier's finding on the
  trigger, the project's own policy by quote, the reproducer's approach
  read from its source, the observed signal. Do not let a model's word
  alone make one, and do not raise a bug above Medium.

### Ordering the work

- The work is ordered by what a point would be worth if it is real
  (`priority::stake`), not by how likely it is alone: the classes that
  confirm most readily are the ones maintainers answer with "not a
  vulnerability".
- Who decides the trigger is asked of every pass and settled by the
  verifier; keep new passes saying it.
- Investigations follow the points: two targets in three are the
  functions with the most expected in them (`hunt::Leads`, the sum of a
  function's points' estimate times forecast stake), the third is what
  the facts' shape suggests. With `discovery.callee_targets` a callee a
  decision's rules name (`hunt::at_callees`) takes one of those, right
  after the decision; it is off by default until a bench run shows the
  seats pay. A sum, not the best point: replayed, the best point
  ordered functions worse than their length did.
- Before changing an ordering, replay it on stored verdicts
  (`rank_eval`, `triage_eval --replay`, `hunt_plan` for where
  investigations start), with ties broken by something that knows
  nothing of the verdict: an ordering that looks right can measure
  worse.

### Nothing in code is fitted to a project

- Word lists, gates, prompt patterns and thresholds come from the defect
  classes (CWE entries, C and libc semantics), never from the names or
  habits of a project that is scanned or benchmarked.
- Project vocabulary belongs in that project's facts, units, documents
  and history, where the model reads it. Project names appear in tests
  and docs as examples only.
- When a bench case is missed, fix the class, not the case.
- `crates/ngnomes-cli/tests/agnostic.rs` fails when code or prompt text
  names a scanned or benchmarked project. Keep it, and add a project to
  its list when one is first scanned or benchmarked.

### Tests

- Add unit tests alongside new modules; `cargo test` must stay green.

## Where things are

### Foundations

| Crate | Holds |
|---|---|
| `ngnomes-core` | Domain model, `config` (defaults + TOML precedence), `Stage`/`Agent` traits, `SharedLab`, scope gate, `events` (the event model), `redact` (the redaction every stored or displayed text goes through). **Runtime-free.** |
| `ngnomes-store` | `Store` trait; `FileStore` (default: JSON/JSONL under the data dir, content-addressed artifacts under `scans/<id>/artifacts/`; a record that replaces another is read, changed and written under the one write lock, since cluster tasks write in parallel; a scan's artifact index is read once and kept, so a put reads only the lines appended since; the typedef names are written whole, an empty list too, so `typedefs` reads `None` only for facts made before they were recorded); `MemoryStore` (tests). Mongo optional later behind the same trait. |
| `ngnomes-llm` | `LlmProvider` trait; `OpenAiCompatProvider` (OpenRouter, OpenAI, Google, Groq, DeepSeek, Ollama, custom), `AnthropicProvider` (Messages API), `ClaudeCodeProvider` (`claude -p` headless: `--tools ""`, `--json-schema` tool calls, up to `MAX_CALLS_PER_TURN` per turn, the next turn naming any past it, which did not run; `--resume` sessions), `from_config` factory, `MockProvider`, `UnavailableProvider`. Transport only; no prompting policy here. Provider defaults live in `core::config::Provider`. |
| `ngnomes-sandbox` | `Sandbox` / `SandboxProvider`. `DockerSandbox` (copy-in, limits, in-container `timeout`, `docker commit` snapshots), `HostSandbox` (opt-in; `guard::system_change` refuses installs), `ScriptedSandbox`/`ScriptedProvider` for tests. A command ran out of its time only when its exit status says so and the wall clock agrees (`docker::ran_out`): a command's own `timeout` that exits 124 before the limit is that exit status in every backend and the test double, and a command a signal ended reports 128 + the signal, as a shell does (the host backend reads it from the status of a shell that died of it); at the limit the host backend ends what the command started, read from `/proc`, as the in-container `timeout` ends its process group. A Docker command that failed is the command's only while its container runs (`docker::container_gone`, asked of `docker inspect` after it): the client's own failure, a daemon it cannot reach or a container that is gone, is an error, never an exit status a replay would read as silence. `ExecOptions::capturing` for output read as data; every backend and the test double keep the same number of bytes. `SandboxSpec::without_tree` for a container that only installs or probes, `with_scratch` for a size-capped tmpfs (`--tmpfs …,noexec`). `ScriptedProvider::route` hands the containers of a label prefix their own sandbox; `ScriptedSandbox::executed` and `reads` record each command's options and each file read; `on_exits` scripts a command that left no exit status; a command run with a sanitizer's `log_path` has its runtimes write its scripted stderr there (or what `on_runtime_log` says), which a later command naming the directory reads back, its first N bytes where it pipes it to `head -c N`. |
| `ngnomes-agent` | `AgentLoop` + `Tool` trait. Finishing tools end a run with a value; tool results are framed as untrusted data; `reminded` puts a note before a given step and `closing` says what the last step asks for. `fetch` is the allow-listed page fetcher (https, public hosts, by code on the host), used for guideline pages and linked specifications. |
| `ngnomes-orchestrator` | The tokio runner. `Layer` trait (store-mediated). `Orchestrator`: gate → layers in order → `ScanRun` audit record; `with_event_sink` for the live feed; `StoreSink` always on; `TracingProvider`/`TracingSandbox` record every command. `LayerContext`: emits events (`emit`/`progress`/`note`/`finding`), `tagged(agent, cluster)`, `agent_observer()`; `complete_tier` stores the full prompt and response as redacted gzip artifacts and emits `ModelCall`. `AgentPool` (bounded fan-out, `with_progress`). `LedgeredLlm`, the one provider wrapper every agent uses. `InventoryLayer`: a targeted scan takes sources from the subtrees, build files and evidence from the whole tree; the SHA-256 of every source of the whole tree is kept, which the facts are read from (`SourceInventory::digests`, `inventory::with_digests`, `inventory::whole_tree`), and of every file a container's copy receives, ignored and hidden ones included, `.git`, the data directory and the project's `.ngnomes` aside (`SourceInventory::files`, `inventory::file_digests`). `inventory::held` says whether a tree still holds what they record (every file, else every source, none added or gone), for the upstream check and for a resume: where the containers copy the tree, a resume refuses a tree that no longer holds it, whatever it runs, and an inventory read again keeps the first read's digests and records none it did not. Each directory's `.gitignore` and `.ignore` apply as git reads them: the walk starts at the root of the checkout the project is part of (`checkout_root`: the nearest `.git`, a directory or a worktree's file, on the same file system) and goes down only to the project, with `parents(false)`, so no rule above that root applies; a project that is a checkout's root, in no checkout, or that the walk from that root does not get to (its checkout's rules leave it out, or a directory on the way cannot be listed) is walked alone. An error about the ignore files above where the walk starts, which the walker reads and never applies, decides nothing. |

### `ngnomes-build` — Layer 1

| Module | Holds |
|---|---|
| `key` | ProjectKey = name + build-file hash + generated configs + env fingerprint. `scan_profile`: the validated profile a scan reads, its own key's, else the latest of the same project name, never another project's |
| `evidence` | artifact checks by code |
| `detect` | heuristics: the prompt hint and the model-free fallback |
| `proposal` | the structured profile the model submits |
| `tools` | `list_dir`/`read_file`/`grep` confined to root; `run`/`validate_build` in the sandbox. `validate_build` runs the test command after a full build and refuses one that runs no tests. `submit_build` requires a prior identical VALIDATED. When another proposal's steps ran in the container after it, it runs its steps again first, counting no attempt; every submission writes back the compile database validation read (a build that records it as it runs, `bear -- make`, lists only what it compiles again): the layer exports that database and snapshots the container. The agent's own `run` does not count |
| `agent::BuildAgent` | subset builds only above the size threshold; small targeted projects build in full so the tests exist |
| `layer::BuildLayer` | cache → sandbox → agent → clang installed by code when `context.clang`, git when the tree is a checkout → test baseline (taken from validation's run; none if the runner found no tests) → snapshot → store |
| `layer::backfill_install` | an `Install` (fixed script, and the line it prints when it ran without installing everything) put into an existing image: a `tool-backfill` container with the network and without the tree runs the script and nothing else, and is committed under the image's own tag. `InstallOutcome::is_final` says when a failure stands for the profile (it ran to its end and what it was for still does not work, or `MAX_INSTALL_ATTEMPTS`); not tried at all with another backend, no network or no snapshots. `backfill_tool` and `backfill_image` (git, gdb) are wrappers |

Debug a cache miss with `cargo run -p ngnomes-build --example key -- DIR`.

### `ngnomes-analysis` — Layer 2 facts, no model

| Module | Holds |
|---|---|
| `parse` | tree-sitter C/C++; `walk` visits a tree of any depth without recursion |
| `extract` | functions, types, calls, touches. Sees through name macros such as `PREFIX(scanLt)` by shape. `static` aliases are read from the tree's `#define`s, never guessed. Records references outside call position and file-scope pointer tables; a name a declaration or a definition declares is no reference (`declared_function`, through whatever declarators a return type or parentheses put around it), a declarator inside a parameter list is (in a body, a call the grammar misread). A member reached through other members (`a->b.c`) is a touch on the struct that owns it (`Chain`, resolved in `finalize` by `resolve_chains`); a member handed to a call carries the callee (`ObjectTouch::callee`); members under conditional compilation are read from every branch. `name_types` then files every touch under the name the struct's record carries and lists the struct's typedefs on the record (`TypeRecord::aliases`): later layers resolve a declared type with `Graph::canonical_type`, never by comparing a touch with a declaration's text. A source that is not UTF-8 is decoded with its stray bytes replaced. Every name a `typedef` declares is a `TypedefRecord` (one per declarator, and a C++ `using` alias) with the type as written (`Facts::typedefs`), stored by the context layer |
| `fallback` | macro-tolerant scanner for K&R definitions and prototypes wrapped as `NAME((args))`, known by shape; tree-sitter gives up on such files. `extract::reparse` then reads each recovered function again on its own, from the first line of its declaration, and without its conditional-compilation lines if it must, so it has touches like any other. `recover_missing` scans a second time with the first branch of every conditional alone, for functions whose braces balance only branch by branch; such a function's calls are read from its code in every branch, comments and literals blanked, without the lines of a later branch that open a definition of its name (`fallback::opens_definition_of`): a signature written once per branch is no call, a call of its name in a later branch is. A recovered definition may carry a name the file already has when a conditional directive stands between the two: a definition per build configuration |
| `clang` | AST-dump parser, read and walked without recursion (`read_json`: a dump past serde_json's nesting limit, an `else if` ladder of sixty branches, is read whole, not dropped with its unit); compile database → syntax-only commands; merged into the tree-sitter facts (`extract_raw` → merge → `mark_excluded` → `finalize`). A definition absent from a cleanly parsed unit is `excluded`: not in this build |
| `entry` | entry points |
| `graph` | resolution including clang name aliases, indirect edges for address-taken functions through tables, reachability. A call, and an address taken directly or through a table, reaches every definition its callee has in the chosen file (one per branch of a conditional: `alternatives`). Tables of one name in several files are taken in path order, so the facts are the same each time. A table's members are resolved as calls are (`table_members`): the table's file, then, for a table a header defines, the file whose copy is used (`copy_in`), then a definition that is not static |
| `objects` | SharedObject aggregation. A member handed to a release (`free(c->buf)`) is no release site of the object |
| `flows` | who writes and who reads each struct field, from the touches (`consumed_by`, `produced_by`); a field with more than six writers is ambient |
| `arms` | arm differences: a call one arm of a dispatch (a `switch`, an `else if` chain) makes under a test of a struct member and a sibling arm makes without one. Extraction reads each definition's dispatches from the tree it parsed (`of_definition`, a recovered definition from its own reading) and what every file says of the names it calls (`Callees`); `record`, in `finalize`, files each on its function (`FunctionRecord::arm_differences`), the member under the name its struct's record carries. A guard clause is a test, and so is a test through a local copy of a member (`through`); what chooses an arm keeps it off the side without. Left out: callees that take a format and a variable argument list and calls in their arguments, function-like macros whose replacement calls nothing (`replacement` reads it as the preprocessor does, past the comments where the grammar's `value` stops, and a call through a parameter, `fn args`, is a call; a name a definition or a prototype outside a body has is a function, and a declarator error recovery reads in a body declares none), members the function writes, and a test of the value the call is handed, which decides nothing and still keeps its arm off the side without. `Options::values` (parameters and locals too) is for the example only |

Debug a file with `cargo run -p ngnomes-analysis --example parse_report -- FILE`,
a tree with `cargo run -p ngnomes-analysis --example facts_report -- DIR [FILE]`,
its arm differences with `cargo run --release -p ngnomes-analysis --example arms_report -- DIR [--files A,B] [--list]`.

### `ngnomes-context` — Layer 2 model passes

`prompts.rs` holds all prompt text.

| Module | Holds |
|---|---|
| `facts` | runs the analysis and stores it, with this project's compile database and image (`ngnomes_build::scan_profile`), named in the layer's summary |
| `briefing` | cheap tier, cached by file hash, discrepancies |
| `subsystems` | strong tier |
| `units` | main tier, reachable-first, cached by body hash. `context.only_functions` narrows annotation, and so hunting, to named functions |
| `objects` | strong-tier narratives, only for objects an annotated function touches |
| `roles` | API roles (allocator / deallocator / clears). Undefined names by name; tree functions proposed by the cheap tier and kept only where the facts agree; cached by body hash. Layer 3 runs it too when a stored context has none |
| `edges` | including `field_flow` producer → consumer |

### `ngnomes-discovery` — Layer 3

In the order the layer uses them. `prompts.rs` holds all prompt text.

| Module | Holds |
|---|---|
| `graph` | store → indexed graph; `Graph::threaded`; `Graph::typedefs` (`None` for facts made before typedef names were recorded, and for `Graph::of`). A name stands for its built, longest definition (`find`, `named`; built: neither `excluded` nor in a file the build does not compile, `compiled == Some(false)`); what a point is about is its own record (`function_of`; a point whose id the facts do not know, the definition in the file it is filed in), and a tool given a file reads that file's definition (`find_in`, `named_in`) |
| `signals` | CWE families from static cues + Layer 2 trust. Temporal from any callee with a release role; concurrency only in threaded trees. `decides` gates the logic family on what a function is called or is for, in the vocabulary of the family's CWE entries only, never on memory cues or a project's own words |
| `history` | Fixing commits read with git through `Sandbox::exec` in a network-less container from this project's build snapshot (`ngnomes_build::scan_profile`): in turn from each kind of defect a message names, within the last 5,000. Main tier generalises each into a `FixPattern`; anchors must be identifiers in the facts. Listings, diffs and files are read whole (`ExecOptions::capturing`). Each pattern is tested on its own commit (`discovery.history_test`): its statement must be true of the changed functions before the fix and false after, each shown around what the commit changed (`changed_region`), the scanned files' functions first; it is restated once, then dropped. A test that could not be read or answered leaves the pattern untested for the next scan. `plan` picks the sites by code. Cached by commit, under a version. An image without git gets it through `ngnomes_build::layer::backfill_tool` |
| `rules` | The rule ledger. Documents are chosen by code for requirement language about the scanned code's own words, plus linked specifications through `ngnomes_agent::fetch` when `guidelines.fetch_external`. Main tier extracts rules, each with a quote that must be in its passage. `plan` and `plan_passages` match rules and whole passages to functions by rarity-weighted shared words; `passages_of_rules` puts the passages a function's own rules were read from ahead of those. One rule check per governed function, with its rules and passages; a point stands on a rule id or on a sentence quoted from a shown passage. Points are marked `rule:<id>`. `CalleeNaming` says which of the functions an investigation can read a rule names: by a word of its name that at most 5% of the rules use and 0.5% of the tree's names carry, that no other of them carries, where its body shares three words with the rule (`Floors::STRICT`) |
| `generate` | schedule; generalist (cheap tier); signal-gated specialists (main tier), every family but logic only where outside data is in play; one variant hunt per function a fix pattern selects. Prompts carry callee roles, the definitions of the constants and computing macros the function uses (`Graph::definitions_used`, read from the whole tree: the function's own file's alone where it defines the name, else the headers', under a heading that says a header may not be included and the build picks among several; a definition made only where the name is undefined, `MacroDef::default`, is marked so, and a file whose own are all such defaults is shown the headers' after them) and what the facts show around the function: who writes the fields it reads, who reads the fields it writes, state its callers test that it sets only through a callee (`Graph::set_below`), members it hands on that another function releases, and its arm differences (`arms_block`, one line each, `discovery.arm_differences`, off by default until a bench run shows they help), which the triage, the verifier of a point there and an investigation that starts there are shown too: the tested line as the function has it (`quotable`), so a finding or a verdict may quote it as the code that enforces the rule on a sibling path |
| `points` | parse, dedup. A kept point is compared by the words of its own text, never by those of what it absorbed (`dedup_grown` keeps the old rule for `dedup_replay` only), and a logic point is never folded into a point of another family or the reverse. A point with a verdict is never merged away or rewritten, and neither is a finding of an investigation (`investigated`): two findings are one only in the same words, a finding takes the place of an unverified guess it restates, and neither a finding nor a variant is folded into a point with a verdict (`folds`). A triage goes with the text it was written about: a point that takes a newcomer's text takes its triage too (none, for a fresh point), and is triaged again. So does the signal the claim expects, except that a merge never loosens it: a surviving claim that names none (`Unknown`) takes the other's when the two are of one family, in every branch of the fold (`sharper`). Another family's may be a signal the survivor's sanitizer build never gives (`tsan` outside concurrency). A logic point always expects an assertion. `absorb` folds new points into stored ones without comparing the stored ones again |
| `triage` | One main-tier call per function over all its points, before any verifier. A refutation counts only with a line code finds in the source shown; a standing point gets an estimate; every point gets who decides its trigger. No verdict is issued: `rank_score` orders the queue and a refuted point is verified last, never dropped |
| `hunt` | Investigations: up to `discovery.hunts` strong-tier agents, each with one question no single function answers, run after the per-function passes and triage. `targets` picks them by code, from two lists in turn (`LEADS_PER_SHAPE` to one): the hunted functions by `Leads` (the sum of their points' estimate times forecast stake; an investigation's own findings, refuted and rejected points left out), each asked the question that fits where most of that sum lies; and the shape targets, kinds in turn. With `discovery.callee_targets` (off by default until a bench run shows it pays), a decision target held to rules brings in, right after it, each hunted callee those rules name (`at_callees`: `CalleeNaming::enforced_in` over the decision and all its direct callees, one definition per name): a decision target of its own, keyed as the callee's own so it is asked once, whose lead says which rules name it and by which words and whose task shows those rules first (`Ledger::held_to`). Each takes the shape's next seat, and the callees its own rules name follow it the same way. The task lists what the hunters raised in the starting function. `discovery.hunts` is the scan's allowance, whatever was run before a resume, and a ceiling: the investigations end after `hunt_dry_limit` empty ones in a row. The shape targets: `decision` (the logic gate or a rule of the ledger), `completeness` (`pairwise`: a function that takes two objects of one struct type and reads or copies some of its fields, with the fields it leaves out, and `beside`: the members kept beside the type where a larger struct holds it by value, read together with it), `surface` (where outside data enters, by how much code below takes it on), `lifecycle` (a shared object with a release site, ranked by the share of its users that create or release it), `holding` (a function that hands a struct member to code whose name says it may keep it, `signals::keeps`, while another function releases it: `Graph::held_by`). `submit_findings` finds every evidence quote in the function it names and, for a decision, the rule in its file, in the ledger, or in a passage the ledger was read from (`Ledger::quote_from`, which makes it a rule). A finding, and a case set aside, is filed under the definition that holds every line quoted from its function (`verify::holder`), never under the one the name stands for; it is refused when that definition is not built or no one definition holds them all. Points are marked `hunt:<kind>`; a finished target is marked `hunt-done`. A case an investigation sets aside as harmless (`set_aside[]`) is a point marked `aside:<kind>` unless a passage found in the tree permits it: an agent's view of a consequence closes nothing. A second run of a question comes after the first and is told what it tested; `again` asks an investigation once more, with what is on record, when the verifier upheld one of its findings |
| `policy` | The project's own security policy: documents found by name, the paragraphs that classify shown with every point. A verdict's `policy[]` quote must be in one of them |
| `verify` | Strong-tier agent with fs + facts tools including `field_flow`. `submit_verdict` refuses unquoted rejections and confirmations, and contract passages that are not in their file. `rejected` is a statement about the code, never about consequences: a rejection lists its `remaining_cases[]` and is refused when it names one, unless `contract[]` quotes documentation that makes the case intended. Keep it: do not let a model end a point because a defect that happens seems harmless. A rejection that names a struct field the function never touches must quote every writer of it (`outside_fields`, `writers_checked[]`). `run` verifies in rounds until the ceiling, the token budget or a yield floor says stop (`yield_low`), ranking each round by priority times what the point's family-and-lens stratum has yielded so far (`Yields`). `selection` seats every finding of an investigation first, keeps a fifth of each round for each other grounded lens (`rule:`, `history:`, `variant:`, `aside:`), and lets no family take more than half of what is left while others wait. One verification spans three calls of `run` that share a `Carry` (tokens, yield windows, points tried): the queue with `held_back` seats left free, the points raised after it (`Seats::Only`), then the queue again with what those left. `submit_verdict` reads its arguments once into the struct `apply` records. A `logic` point is confirmed only with `rule[]` quoted from a tree file or taken from the scan's ledger, checked by the tool and again by `logic_verdict`. A point with no rule whose defect shows as a state Layer 4 decides by code (`CweFamily::observable_states`) is marked `Verification::observable`, stays `plausible`, and is reproduced right after the confirmed ones. Grep covers the whole tree so the documentation is found. `function_source` answers with every definition a file has of the name, the definitions it uses and its field flows. The facts tools that take a function take a `file` too, and a point whose name has several definitions tells its reader which file to give (`which_definition`). `api_misuse_only` with a quoted rule is documented behaviour: never reproduced or reported, listed in `INDEX.md`. The verdict also records `fault_only` and the `configuration` a trigger needs. A verdict that does not reject names the report its claim predicts (`Verification::predicted_report`: a `ReportKind` name from `core::domain::REPORT_KINDS`, the kinds Layer 4's parser gives the reports the builds raise, or `none`); `submit_verdict` refuses a name off the list, and a logic point's anything but `assertion` or `none` (`report_fits`); the record keeps the list's spelling |
| `variants` | Confirmed points with enough at stake are generalised (main tier) and hunted in the functions that use the same things (sites by `history::plan`). Points are marked `variant:<id>` and go through triage and the seats the queue left for them; the pass does not run when nothing it raises could be verified. A variant is never itself a seed |
| `challenge` | A second look at the rejections with the most at stake: a second agent is given the argument and asked to break it. `submit_challenge` overturns only with lines found in the functions it names, and what is overturned is `plausible`, never `confirmed` |
| `priority` | `stake`: who decides the trigger times the impact of the class. A point is ranked by likelihood times stake: applied whole once the verifier has said who decides the trigger, and as a drawn-in `forecast` before, since the full-strength forecast measured worse than likelihood alone. A verdict's `value` is its credit times the stake |
| `corpus` | few-shot examples from earlier scans |

Model-free helpers (all `cargo run -p ngnomes-discovery --example …`):
`pairwise_report -- DIR [PREFIX]` (a tree's comparisons and copies),
`hunt_plan -- DIR SCAN_ID [N] [FUNCTIONS] [CONFIG] [--static] [--floors]` (a stored
scan's investigation plan, from its points or from the facts alone, with its stored rule ledger; what the callees a decision's rules name add and displace; `--floors` the naming tests loosened and tightened), `policy_report -- DIR` (what a tree's policy comes to),
`rank_eval -- DATA_DIR SCAN_ID` (a stored queue replayed), `dedup_replay -- DATA_DIR SCAN_ID [FUNCTION]`
(a stored scan's raw points, read back from its responses, folded by the rule as it runs and as it once ran), `fix_functions`
(which functions a change to a file changed, asked over stdin by the
bench's case generator). With a model:
`triage_eval -- DIR SCAN_ID [PROVIDER] [N] [CONFIG]`, `grade` (bench only).

### `ngnomes-repro` — Layer 4

| Module | Holds |
|---|---|
| `cluster` | intake order; model-proposed, graph-confirmed root-cause clusters. A candidate only a misuse of the interface reaches is left out unless `reproduction.include_misuse`. `plan` is what a run takes on: a record that stands settles its candidate and the members of the cluster it was made for, never a candidate whose own record is to be made again; a stored cluster that concluded nothing is made as stored when the intake takes its representative in (`only_functions` aside) and any member is in the intake, those to make again first, then the rest, the one stored last first. A representative is reproduced in one at most: a cluster whose representative one taken before it reproduces goes with that one, and so does one no record names whose representative a cluster made holds as a member, or that would add nothing of the intake; one that goes with another takes nothing, and only what no cluster made holds is clustered. What is neither made nor goes with one made is left, counted once per reproduction. `Plan::fate` says what the run makes of a record (again, elsewhere, afresh, left, held, dropped, stands) and `Plan::reached` whether a cluster made falls within `max_clusters`, within what the fresh grouping can change. `tests/plan_props.rs` holds the plan's properties over generated stores and histories of resumes, with a fixed seed |
| `sanitize` | ASan+UBSan or TSan variant with `--coverage`, and `Variant::Fuzz`, the clang build for campaigns: derived from the address variant's commands (`retarget_flags`, clang named, configured directories removed first), no coverage, the probed checks (`wanted_flags`), held to `Variant::accepts` (SanitizerCoverage, no gcov notes or references, no handler of a left-out check, the sanitized build's layout: `fuzz_layout`) and repaired with its own text (`fuzz_repair_system`); a fuzzing build that does not validate is recorded on `BuildProfile::fuzz` and not tried again. The flags go into the environment and into the `CFLAGS=…`/`-DCMAKE_C_FLAGS=…` arguments that take its place (`inject_assignment_flags`); evidence = sanitizer symbols + `.gcno`, with a gcov only where it reads one of the build's notes (the largest `NOTES_TRIED` notes are tried: a unit compiled wholly under a false `#if` leaves a note of no functions); a build without coverage notes is repaired and otherwise kept with a note. A repair's proposal is kept only as it validated: when anything ran in its container after that, it is built again (fresh, else in the repair's container). Snapshot recorded in `BuildProfile::sanitized_images`, whether it has coverage in `image_coverage` (`image_has_coverage`, read by the patch layer and the upstream check too), the flags it was made for in `image_flags`, which decide reuse (`stale_flags`; a record without them is read from its commands, `-DCMAKE_C_FLAGS=…` included). A recorded variant is rebuilt with today's flags written into its flag arguments, in build commands as in configure ones (`with_flags`). `build_dir` reads `-B`/`-C`/`--build`/`meson setup` and `cd DIR` into a directory the commands make; `BuildDirs::plain_apart` is the plain build's directory where it is one of its own (apart from the sanitized one, in the tree, holding no source), which a container that runs reproducers drops |
| `screen` | reproducer source deny-list, read by a C lexer as the compilers read a source (splices, comments, literals, digraphs, every mode's reading). Every extension the compilers take as C, C++ or Objective-C is screened as C; sanitizer and coverage runtime identifiers, report headlines in literals (read by the value the compiler makes, escapes decoded, `unescaped`) and scripts (a line a `#` leads held to the parser's own headlines, `outcome::reads_as_report`: a heredoc's or an input's data a run prints), line directives, `syscall`/`execveat`/`fexecve` and the C library's assertion routines (`__assert_fail` and its kin, which print the message the target's own assertion would; `assert()` is the driver's) are refused in every reproducer. `screen_run` for build and run commands: a denied tool is refused where it is the command word, never as a substring of a path, and the project's own name is not a denied tool; a flag that changes how a file is read (`-x`, an assembler source) or renames the files debugging information names is refused. `screen_harness` (and `screen_support` for a project harness's sources): the fuzz harness rules, stricter for a model-written one; a project source's `main` inside a conditional group is left to the object each build compiles (`main_in_branch`, checked by `fuzz::main_check_command` before the fuzzing build and the replay link). `screen_test` for a patch's new test files, where the project's own name is not a denied word. `output_taken`: the standard error of a program a run starts (a path of the tree's or the reproducer's, an output the build names with `-o`, one a variable holds), where a report goes, goes to the run's own output or `/dev/null`, never into a pipe, a command or process substitution, `tee`, or a file another command of the run reads; its standard output may feed another program of the run (`Sink::Feeds`, a pipeline that ends in one) or a file, never a pipeline that ends in a tool or a substitution; the words that start the command after them are read past (`PREFIXES`, the dynamic loader, `starts_another`, which the hang sampler's `startable` shares); the run and the reproducer's shell scripts it hands to a shell or starts are read as a shell reads them (`screen::shell`: quotes, `sh -c` and `eval` texts, compounds, loops read twice, functions, here-documents, redirections in order, `exec`), with a depth of its own, past which a run is refused |
| `tools` | `write_reproducer`, `run_reproducer`, `submit_reproducer` (accepted only after a matched run, with the files that run built and ran: `ReproState::run_files`), `test_examples`, `observe_reproducer` for a defect that raises no signal. `Target.place`: `Place::Path` for a driver, `Place::Own` for an input a campaign found (`judge_own`: the innermost frame in the project is the candidate's, by name or line, or at most `outcome::BELOW_CALLS` (two) calls below its nearest frame on the run's own stack, with no harness frame between them (`outcome::at_candidate`); a temporal use after free may be placed by the stack that released the block instead (`Observed::released`, `outcome::released_at`), not where the harness called a function the facts give a releasing role and used the block after it returned (`release_asked`, `observe::Facts::deallocates`, `outcome::harness_call`, each stack read within its first `OWN_FRAMES` (eight) in-tree frames, the depth the rule was made with), and a record matched so keeps the function its use faulted in (`Target::record_use`), where a later use still fires; the family's own kind, no wildcard; the zero page only for pointer, and resource only by a stack overflow; the report the verdict predicts wherever the family's kinds leave it, the candidate itself innermost); such a run is made with `fuzz::replay_env`, the campaign's allocation behaviour, never by its command, and a request the cap refused is the run's `capped_allocation`; `Target::for_record` places a stored record by its matched run. A campaign's input runs only as code's replay of it: `ReproState::campaign_named` knows such a run by the input's hex file, code's main or a file of its bytes, `not_a_replay` refuses any other, `code_wrote` refuses a write over the replay's files, and `unexpected` skips it. A logic candidate matches only on an assertion, the driver's with coverage or the target's own, and its task carries the quoted rule. Both run tools take a `peer` script. A run matched on a misaligned access it went past is recorded with that access's report, and the report it ended on becomes an unexpected signal of its own (`Observed::further`). An execution that only went past misaligned accesses neither ends a stateful family's repetition nor keeps the observer from looking; when the state it observes holds, the access is the run's `further` signal, without the observation. Nor does an execution that ended on a report the judge, without the coverage only the run's end dumps, finds is not the predicted one (`predicted_by`): the run goes on, a match on a later execution is the run's and the first other report its `further` signal, and a run none of whose executions matched is recorded as that first other report, with its own execution's coverage. A timeout ends the run. `judge` matches a run whose report is exactly the one the verdict predicts (`Verification::predicts`), the report that ended it or an access it went past (`judge_went_past`), in the predicted place even where the family's kinds leave it out, and placed by its own stacks as any report is (a predicted leak by the leak rule); every other rule stands, a verdict that names none is judged by the family alone, and the agent is told the prediction (`prompts::predicted_note`) and cannot change it. A driver's report the path rule places is then placed by its own stacks (`placed_by_stacks`, read whole), the candidate's function or the one a corrected verdict names (`Ties::corrected`, `Target::places`) on them at any depth (`outcome::on_stack`): a leak by a direct record's allocation stack, every project record's where none is direct; a race by either access stack of the signature's own report; a use after free or a double free by its use, release or allocation stack; any other report by its own stack. What ties a report to the candidate where it cannot be on the stack is read by code when the target is made (`Ties::of`): a fault in a direct caller on a quoted line that reads the variable an earlier call of it filled (`Ties::returned`; the call's own line runs its arguments first), a SEGV at pc 0 under a line that calls it (`Ties::calls`), an assertion outside the tree with its landmark lines run, and, with coverage that it ran, a null-pointer access, a use after free (never a double free) or a leak of a dropped reference tied by a member it or a callee to depth two writes (`Ties::readers`) or by its unrun release line (`Ties::releases`: a landmark line that calls `free`, `realloc` or a function with a releasing role). A driver's SEGV on the zero page is no use after free (the temporal family's), as under the own-place rule. Valid coverage (`Target::coverage_valid`: `ReachabilitySignals::project_counters`, not a promoted candidate's, not a claim corrected to another file) that says the candidate never ran refuses any driver's run (`never_ran`). `ran_by_frames` is the frames' part of a run's coverage, shared with `rejudge`: a frame of the candidate's own place (`outcome::on_stack`), never a function of its name in another file. Where the run's environment carries the sanitizers' options (every reproducer's, `Variant::run_env`), `execute_run` points each runtime's `log_path` at a directory drawn for the run and emptied before each execution, reads it after from its start (its first `RUN_CAPTURE` bytes, so a long log keeps its first report: `with_log_path`, `parse_logged`), keeps it in the run's log and removes it after the run; a report the program or a command prints is its own words, which the agent is told (`report_printed`), and a log the runtimes could not open leaves the run unfinished. A run whose commands or scripts set the runtimes' options themselves (a stored record's) is read from its output, as it was made. A timeout matches only a candidate that predicts a hang, and only by `hang::decide`; `execute_run` runs such a candidate's run under the sampler (`hang::wanted`, `hang::startable`, `sampled_outcome`), reads what the run waited on (`hang::waiting_elsewhere`, over the run command and the scripts it runs, `scripts_run`) and stores the script's record (`hang-record`). A run that did not match, an execution of which did not end on its own, or that builds in its command or a script it runs and exited with a failure and no report (`failed_in_build`: its driver may never have run), keeps why (`RunRecord::unfinished`): the patch layer and the upstream check read it as no silence. `Ties::quoted` holds the candidate's and its callees' (to depth two) lines the verifier quoted |
| `outcome` | sanitizer / assertion / signal / timeout grammar → `ReproOutcome` + `CrashSignature`; of a run made with the runtimes' log (`parse_logged`), reports are read from that log alone, an UndefinedBehaviorSanitizer report from the output only where the log holds none (gcc's runtime writes them to stderr whatever its options say), and an assertion's message only with the runtime's report of the abort after it; the kept output carries the log after `LOG_MARK` (`with_log`, `split_log`); the report that ended the run, with the misaligned accesses it went past in `Observed::recovered`, each with its own report (alignment is the one recoverable check, `recoverable`), the in-tree frames of the stacks a report says released and allocated its block (`Observed::released`, `Observed::allocated`; of ThreadSanitizer's use after free, the previous write and the block's location), a timeout's `Observed::stall` (unsampled until `stalled` attaches the stacks a sampler took: the signature shows the thread `hang::Stall::principal` puts first, the report the stacks), and the `Leaks` of each stream, cut only where the cut took the report's first line; predicted class, family and place checks. Every stack is read whole (`frames_after` keeps no cap; a model is shown `SHOWN_FRAMES`, eight, by `shown`), and a report is found by its place in the output, never by its first line's words, which every report of a process can share (`excerpt_at`, `histories`). `race_accesses`: a data race is placed by its two accesses, not by a caller they share; `access_stacks` reads them whole, and the parse reads them from the report's own lines of the output (`Observed::accesses`, `accesses_of`), past the cap on the report it keeps. A frame, and a coverage listing's path, lies in a file of the tree by its path (`in_file`, `is_file`: the longest file of the tree it names, else one it ends or that ends it at a directory boundary), never by the name alone: another file's namesake is another file, and `is_spot` takes a frame of the candidate's name only in its file. `at_candidate` places a report's innermost project frame against the candidate, counting at most `BELOW_CALLS` calls below its nearest frame on the stack, and `harness_call` reads the harness's call a release stack holds. An assertion is placed by the abort's own stack where it names a file of the tree: one the reproducer's own code raised is the reproducer's, whatever place its words name. `digest`: a report without addresses and runtime frames, for showing to a model. `unfinished`: an execution no report ended that did not end on its own (`timeout`'s 124 before the harness's limit, 128 + a signal no fault raises, no exit status, which `parse` reads as no crash whatever the output says), which shows nothing either way. A test reads every `REPORT_KINDS` entry back from its sanitizer's words: keep the list to kinds `parse` gives |
| `coverage` | gcov JSON → hierarchical `ReachabilitySignals`, landmark → line mapping, diagnostics, which say what to change only for a run that fell short (`Showed`: a matched run is told what executed, one with another signal is not told none fired). The reproducer's own sources never stand for the candidate's file, and neither does another file of the tree with its name (`outcome::is_file`): a document's path is read in the directory its unit was compiled in (`current_working_directory`, `resolved`) and taken relative to the work dir, so a unit a build compiles in its own directory by its name alone is that directory's file; a file absent from the dump is "not reached" only when the build has coverage notes outside the reproducer's directory and gcov read every counter file it was given (GCC's gcov reads clang's as no files; `llvm-cov gcov` writes no JSON). `ReachabilitySignals::project_counters`: the dump names a file of the tree outside the reproducer's directory, so its word that a project function never ran can be believed (a link to a build without coverage writes the driver's counters alone) |
| `approach` | how an accepted reproducer reaches the defect, parsed from its sources by code: project functions it calls that no entry point names, fields it writes of structures defined outside the public headers, and, stated but not judged, fields of the interface's own structures |
| `peer` | The harness's loopback peer. `peer.c` is fixed text compiled in the container and started around a run; it sends the scripted replies as data, records what it receives and interprets nothing. `Session::draw` draws the canary and, per run, the second listener's address, which no reproducer is told. Replies are text or hex, read by `hex_bytes` (whitespace between bytes, never inside one; `00*24` repeats a byte; a refusal names the listener, the reply, the group and where it stands) and kept as plain hex with long runs as repeats (`canonical`); a field of the wrong type is refused, and `prepare` checks the script again, its size with the placeholders filled in; a `dial` part makes the peer the client of a target that listens. `credentials` finds a token in the carriers the protocols define |
| `hang` | A hang placed by stacks taken at the time limit. `hang.py` is the fixed gdb script: the program runs as gdb's child, code's timer (`command`, a shell loop) interrupts it `gap` seconds before the limit and at it, and each stop records every thread's frames, `/proc` processor time and system call; a SIGINT the program sent itself (`$_siginfo`: not `SI_USER` from another process) is delivered to it and stops nothing, and a record of stops from a run shorter than the first stop is no timeout (`sampled_outcome`). The first stop follows each call a driver frame made into the project, each call a project frame made into the driver's code (a callback), and each thread's outermost project frame, to its end: a return (`FinishBreakpoint`), or the function entered again, at its first instruction, from the frame that made the call (`Again`), which a jump out of it leaves. It watches only. Without a debugger, or where it cannot start the program, the program runs as it is and the reason is kept (`unsampled_path`); a sampled run forces `detect_leaks=0`. `decide`: the stacks decide where they were taken: a thread at the limit with the candidate on its stack (`outcome::on_stack`) that is running (`doing`: processor time first, at least half the gap's ticks whatever call it was caught in, `Stall::busy_ticks`, a spin lock aside; then the call it was in and its system call), or for the locking classes (`locking`: CWE-833/667/764) blocked acquiring a lock (elsewhere only one the verifier quoted, `Ties::quoted`), under one followed call of the driver's that did not end (`armed`, `returned`), and not inside a call of the driver's own code that did not end either (`in_drivers_code`). What code read of the wait (`Stall::waiting`: the peer still holding replies or none for the last message, a build, the reproducer's own `timeout`) is the reason a timeout with no stack is refused, and is added to a refusal the stacks made. No stack, never a match. `render` for the agent and the report |
| `observe` | State observation. The agent predicts a `StatePrediction` and never writes a debugger command. `observer.py` is the fixed gdb script: a hardware write watchpoint at an object's edge, breakpoints on the C library's formatted-output functions, or an access watchpoint on a block the project's own release function was given, lifted when its allocator returns the block again. `decide` holds a write only when it is outside the object by the facts, in the candidate's place, and absent from the control run; and an access after release only for a release function with a releasing role that never reaches `free()`. `decide_format` holds data used as a format unless the reproducer called a function that takes one. `decide_credential` holds a credential that reached both listeners as a credential, with coverage of the candidate's function. A triggering run that shows the state with a control that does not set it apart (never at the watch, ended on a signal, cut short, the same state), and a credential that leaked with no coverage to say whose code sent it, are `Unobserved`, never `NotHeld`: nothing was decided. `kinds` says which states a family shows as. `Unobserved` is never silence. Recorded as `AssertionFailure` with a `watchpoint`, `breakpoint` or `peer` signature. `ensure_debugger` installs gdb into a variant image by code, for the observer or for `hang`'s sampler. `by_hand` renders the files and commands for an advisory. `Facts::deallocates` says which functions the roles give a releasing role, for the own-place rule's release stack |
| `fuzz` | Bounded fuzzing for reproduction, off by default (`reproduction.fuzz`). `fits` says which candidates (families that show as a fault, and of resource its CWE-674 entry; no hang, race, uninitialised-read or assertion prediction; no signal a reproduction ran into; the input or nobody decides the trigger; not misuse; left to an observed state only where it also predicts a sanitizer's report, `predicts_sanitizer`: the verdict's predicted report where it names one, `none` keeping the point out, else its expected signal); `offered` adds the way in: not where the facts show the function reached only through interface functions a harness cannot call (`interface::Reach::Blocked`). `ensure`: the toolchain probe (`TOOLCHAIN_PROBE`) and install (`toolchain_install`, by `backfill_install`), the UBSan probe (`UBSAN_TRIGGERS`, `parse_ubsan_probe`), the fuzzing build; recorded on `BuildProfile::fuzz`. `FuzzSite` is a cluster's fuzzing container, `Shared` the site and the layer's slots, `FuzzReproducer` the tool: host-side refusals (`screen_harness`, `harness_reach`, `link_words`: a fixed grammar with no strict C90 mode, `screen::C90_MODES`, and no path under the sysroot's `=`; `tree_seeds` through `confine`), the object check of a project source whose `main` sits in a conditional group (`main_check_command`, in the fuzzing container before the build and in the reproduction container before the replay), budgets (`budget`, `LayerContext::remaining`), the build, one campaign (`campaign_command`), its reading without the input (`REPORT_AWK`, `parse_campaign`), the gate (`judge` under `Place::Own`), minimization (`parse_minimize`) and its check, the coverage pass (`coverage_of`), and the replay through `REPLAY_SOURCE` from a hex file (`hex_file`, `unhex`) as an ordinary run. A campaign that ran inputs through instrumented code (nothing found, a crash elsewhere, a timeout or out of memory) and whose coverage pass found the function's own line unreached is a miss (`missed`; an unknown or inlined reach is not, nor a campaign whose ending report, or where no sanitizer reported libFuzzer's own stack (`FuzzFinding::stack`), has a frame in the function, `outcome::ran_in`: the pass reads the corpus, which never holds that input); `MISSES_WITHDRAW` (two) withdraw the tool from the cluster (`withdrawal`, read from `ReproState::campaigns`): the first one's answer says so (`miss_note`), later calls run nothing, and the next attempt is told (`prompts::Fuzzed::withdrawn`). Fixtures from real runs in `tests/fixtures/fuzz/`, written by `gen.sh`; live tests in `tests/fuzz_live.rs` (`NGNOMES_LIVE_FUZZ_IMAGE`, and `NGNOMES_LIVE_TOOLCHAIN=1` for the install) make their own images and remove them |
| `interface` | What a harness that uses only the interface can call, from the facts. `Interface::of`: the interface is the public API, fuzz harnesses and `entry:` hints in the build (`in_interface`: not `excluded`, `compiled` not `Some(false)`); a parameter blocks where it is a single-level `T *` (`shape`, tokenized as written, the declared name taken out, the base the last identifier before the first `*`), not const, not a function pointer, without a tag keyword, and `T` is no builtin type and none of the C library's, POSIX's or the BSD and glibc extensions' headers (`C_LIBRARY`, `POSIX`, `EXTENSIONS`), no reserved name, no name the tree declares (a struct record or alias, a typedef name, a tag a typedef names, an object-like macro of `Graph::macros`), none the interface hands out (a `T *` returned, a `T **`) and none the tree allocates (an `Alloc` touch); breadth-first over `Graph::callees` from the interface and from its callable functions. `reach` (by `Graph::function_of`): `Silent` where the facts do not know the function, no interface function reaches it or the graph has no typedef names (`applies`), `Callable`, or `Blocked` with the entries and the types they need |
| `agent` | per-cluster container, and the fuzzing site where a campaign is offered (torn down beside it); iterations with growing step caps and carried context: files, verdicts, the last diagnostic and the last attempt's own account (`handover`); each attempt is told its budget (`prompts::budget_note`), reminded at half of it and asked at the last step for notes (`prompts::CLOSING`); the last attempt is told none follows and asked for a run or the submission (`prompts::LAST_CLOSING`). The plain build's own directory is dropped from the container (`plain_apart`). The record keeps the matched run's files; the confirmation is made as a replay is: the reproducer directory emptied but for the shim (`tools::clear_command`), the matched run's files written back, its build and run alone, with the executions it was allowed (`RunRecord::repeat`); a match that replays a campaign's input is confirmed so too, from the files its run was made of (code's replay main, the input's hex file and the harness or code's copies, beside whatever else the agent had written, which the replay's build does not name), by the own-place rule and under `fuzz::replay_env`, and the confirmation, which built and so is the run the record is made of where it matched, keeps its campaign (`RunRecord::campaign`); one whose commands do not make and run its driver there is `not_self_contained` (written only when set), not flaky: the report says so without lowering the severity, and the patch layer and the upstream check read it as could not run, without running it. An injected allocation failure is read from the run the record is made of, with the files it built (`screen::matched_injection` over `Reproducer::matched_index_of`; the report layer and `rerender` read a stored record so too, `ngnomes_report::injection_of`): the confirmation, built from the same files by the same commands, reads as the run it repeats, and an earlier match the agent built again without the injection is not what the record ships. `SHIM_LINK` forces the coverage dump into every reproducer link with coverage, without which a driver that dies on its assertion writes no coverage; without coverage the shim is not linked, since the symbol exists only in the coverage runtime. Reproducers run with `sanitize::Variant::run_env` (Layer 5's `run_settings` too): the sanitizer alone handles the fatal signals it reports (`EXCLUSIVE_SIGNALS`), since the shim's handlers would take them and no report would be printed; a campaign and the suite keep `runtime_env`. The record's files are stored byte for byte as they ran, what the confirmation ran and a replay runs; the report heads each of its sources and scripts for its reader (`header`, which never lets a recorded command end its own comment, put on by `headed` after a script's `#!` line), and a header an earlier version stored before a file's text is taken off before a replay (`without_header`). The second refusal by the provider's safeguards ends the cluster, recorded `refused`; an iteration with a matched run ends the attempts with the match kept, whatever becomes of a later call in it. A cancel stops the cluster at once, the confirmation run too, and the layer's deadline at the start of an iteration: no record (`Error::Cancelled`, `None`), so a resume that runs the layer again makes it again. A skip of the cluster, read before the deadline, ends it with a record that stands |
| `lib` | the layer; with fuzzing on, each queued cluster's offer decided once (`fuzz::offered`, with the loaded graph's `Interface::of`) and a cluster not offered one given `Offer::Off`; the summary counts the clusters the interface blocked, with the types they need, and says when the facts predate typedef names; `fuzz::ensure` once when a queued cluster is offered a campaign, its slots shared by the clusters, the campaigns counted in the summary, and what its setup cost; promotes unexpected signals to candidates (`promote`: only from a frame of a compiled function of the facts in the file the frame names, its verdict `BY_EXECUTION`, carrying from the verdict of the candidate whose reproducer raised it the misuse of the interface, never its quoted rule, `fault_only` or `configuration`; its record's `allocation_failure_injected` read from its own run's files, `ReproState::unexpected_injected`; its trigger unknown), and nothing a campaign proposes. A debugger is put into each variant image a queued cluster's hang is to be placed in. On a resume it takes on what `cluster::plan` says, and its summary says what a resume asked to make refusals again would make of each (`Plan::fate`); `examples/refused` lists that per record, under the configuration the resume would read, against `max_clusters` too |

Judge a stored scan's runs again with today's parser and judge (no model, no
container; each run's stored coverage dump read again for its candidate, a
timeout placed by the stacks its sampler stored, an exit 124 well before the
limit read as the reproducer's own `timeout`) with `cargo run --release -p ngnomes-repro --example rejudge -- DATA_DIR SCAN_ID TREE [--all] [--stand-in | --stand-in-any]`;
`--stand-in` gives a verdict that names no report the first one its claim's
words name in a sanitizer's wording, for measurement only. Replay who
would be offered a campaign, per cluster and per upheld point, with
`cargo run --release -p ngnomes-repro --example fuzz_offers -- DATA_DIR SCAN_ID [--typedefs | --fresh] [--tree ROOT] [--points]`
(`--typedefs` puts the tree's typedef names beside a scan's stored facts,
`--fresh` makes the facts again; it opens the store as the pipeline does,
so run it on a copy).

### `ngnomes-guidelines` — once per tree, before patches and reports

| Module | Holds |
|---|---|
| `lib` | Main-tier agent over the project's own documents. Rules under `code_style`/`contribution`/`report`, each quoted from a tree file or a fetched page; `submit_guidelines` refuses the rest. Cached by tree hash + named-file hashes (`tree_hash`) |
| `fetch` | Opt-in `guidelines.fetch_external`: https, public hosts, only URLs written in the tree, same-host links of pages read, or `guidelines.urls`. By code on the host, never from a container |
| `lint` | Project-agnostic. `try_lint` records a command only after it flagged a planted probe; `plan` re-measures per variant image, in a container laid out as the variant's patch containers; `check`/`regression` compare a tree with the unpatched baseline |

Keep it tool-agnostic: no linter is named in code. Debug on a scanned
tree with `cargo run -p ngnomes-patch --example guidelines -- DIR SCAN_ID [PROVIDER]`.

### `ngnomes-patch` — Layer 5

| Module | Holds |
|---|---|
| `semantics` | per-tree conventions, cached by tree hash; git only inside the sandbox |
| `testing` | Per-tree test conventions: suites, files, how a test is added, a quoted template. `submit_test_conventions` refuses paths the tree lacks and unquoted examples. `TestPaths`. Cached by tree hash + named-file hashes, never when empty; a refused last submission keeps its sound suites |
| `suite` | the project's test command retargeted to the variant build; baseline per variant on the pristine image, each way measured in the layout it runs in (without the plain build's own directory, but for the plain rebuild: `SuitePlan::plain_dropped`); plain rebuild as the fallback (`SuitePlan::plain_build`) |
| `rca` | strong-tier root cause; functions must exist in the facts; given the sanitizer report of the reproduction |
| `tools` | `edit_file`/`write_file` confined to inventory sources + tests; `build`; `prepare` puts the reproducers into a container, and the coverage shim where `run_settings` links it (with coverage only, as Layer 4), leaving it out of the link where it does not compile; `run_reproducers` (each reproducer replayed alone, as the upstream check replays it: `clear_command`, its own files, its own build and run, and the directory left as `prepare` left it; judged on the lines the patch left its ties at, `upstream::moved_ties` (its range, a corrected verdict's, `Ties` calls, returned, quoted, landmarks and releases), the scanned landmark lines kept for `landmarks_reached` and read from the same dump (`Target::coverage_lines`); `run_in_place` is the check's, for replays of the binary its first one built; landmarks known only from a coverage dump, `landmarks_reached`; answers with the build output or the current sanitizer report; a new signal is the patch's in a function it changed by `changed_lines`, on a line it wrote or in the defect's own function; a misaligned access only on a line it wrote, read from every access the run showed (`misaligned_written`), and a leak is placed by who lost the block: `outcome::leak_through` over the whole run's `Leaks`, a direct leak allocated while the patched code ran or a cycle all allocated under it, and `lost_by_taken` for a release the diff takes away (`releases_taken`: calls read whole, without comments and literals, by the shared counter-based `read_hunks`; a release rewritten as another that frees the same pointer is not taken (a free only by the C library's or a `Deallocator`, never a `Clears` role: `ClusterJob::releases` carries each role), and the deleted second free of a double free is (the line also freed other objects; clearing the pointer passes); tied to the released member's writers and to the lines where a function touches it otherwise, by the facts, a frame's line read back to the scanned tree through the diff by `line_before`, the inverse of `upstream::moved`)); a replay of a campaign's input puts no further signal into `res.further` (no candidate is made of it, and it does not count against the patch); a run that still runs out of time is a new signal wherever its stacks put it, never a further one, and one that did not end on its own (`RunRecord::unfinished`) is no mitigation; `run_tests`; `validate_patch` (the suite decides the regression test, a standalone command only after a suite attempt failed to detect the defect); `submit_patch`, accepted only after a passing validation of the identical diff |
| `validate` | Fresh containers: apply, build, the project's lint reports nothing new, reproducers silent + landmarks still reached + no new signal, suite vs baseline, PoC+ test fails before and passes after. `fresh` makes every container of a cluster's patch work (working, validation, rename) and drops the plain build's own directory there unless the suite runs on it (`ClusterJob::plain_dropped`, by the one rule `SuitePlan::plain_dropped`); `laid_out` makes a container of that layout for the suite's and the lint's baselines too |
| `upstream` | Bench only, no model, and nothing written to the scan's store (the check's record names the binary that wrote it, `identity`: its hash and the pin that lists it); every replay placed by its record's rule (`Target::for_record`), as in `lib`: the scan's matched reproducers are run on the tree as scanned (the control), then a known upstream fix, given as file contents, is written into a fresh container of the sanitizer build, the tree rebuilt and they run again. One that fires in the control and is silent under the fix reproduces the defect that fix removes; one that no longer fires in the control counts for nothing (`verdict`). With a fix in, a target's lines are moved through its hunks (`moved_target`): its range and landmarks, and the lines its `Ties` place a report by. A replay is made as the reproduction was: the reproduction layer's limits, no plain build of its own directory, an emptied reproducer directory with the record's own files alone, at least the executions its match needed (`replay_executions`). A replay that ran out of time without placing a predicted hang, or that did not end on its own (`RunRecord::unfinished`), could not run. Each is replayed `REPLAYS` times: in the control it fires only if it fires every time (else `Intermittent`, and so is a flaky record, not run; a `not_self_contained` one is `CouldNotRun`, not run); with a fix in, a silent one is replayed while it stays silent. A stacked fix is read with its base in (`stacked_verdict`: only what still fires then counts, `earlier` is the base's). `check_all` writes the record after the control and each fix and records a fix whose check failed unchecked; `check_into`, the example's whole check, first removes the record an earlier check left (`clear_record`), so a check that stops before its control leaves none; `check_into` refuses a sandbox whose containers are the checkout itself (a bind mount, the host backend: `not_fresh`), where every fix would stay for the next; `same_tree` refuses a tree other than the scan's: its recorded root, every file a container receives by the inventory's digests (`files`), else, in part, every source of the whole tree (`digests`; a targeted scan's too: the facts read them all), none added or gone (`inventory::held`), or for an inventory from before them in part: the bodies and signatures of the facts' functions extracted again (`extract_raw` of the whole tree; a record found by its id, else by its place, `function_id`; a clang-only definition by its lines), the sizes, and the whole content of every file a stored record holds a digest of (the semantics', test conventions' or guidelines' `tree_hash`, a briefing's `file_hash`), refused where none holds one; it says which (`Compared`, `whole`), and the check's record says so (`tree`); a scan with neither digests nor facts is refused |
| `screen` | Deleted asserts, guards and error paths, each known by shape: any call named `*assert*`, any `if`, any jump to a label or return of an error status. Hang caps, scope, existing tests add-only, build files only to register a new test file |
| `diff` | unified diffs by code |
| `judge` | strong tier, reject-only |
| `agent` | replays the reproducers on the unpatched tree first, in a working container laid out as the validations' (`validate::fresh`, each replay alone); one that does not build, or a `not_self_contained` record (`tools::NOT_SELF_CONTAINED`, never run), ends the cluster with the reason; one that does not fire there is left out of the patch work (`baseline_firing`), and with none that fires the cluster ends so. After the iterations, edits never validated are validated once by code, and a passing validation the agent did not submit goes to the judge as a submission does; `PatchValidation::judge_required` keeps a patch the judge never reviewed from reading as accepted. After the model or the scan's token budget stopped the agent nothing goes to the judge (it would abstain, which reads as a pass): with the judge on, the patch is `interrupted` and made again on resume. The cluster's own cap (`llm::is_task_cap`) binds the agent alone, and the judge still reviews |
| `lib` | Per variant, the suite plan and the lint plan, each measured in the layout of the variant's patch containers (`SuitePlan::plain_dropped`): a lint that reads the plain build misses its probe where the directory is dropped and is left out with a note, rather than failing every patch. Each reproducer is placed by its record's rule (`Target::for_record`: the own-place rule for a replay of a campaign's input) and replayed with the commands `commands` takes from `Reproducer::matched_run`. New file names are reserved across a scan's patches. A stored accepted patch that shares one with an earlier patch is renumbered by code in `rename` with a reduced re-check, or written again by the agent when the name is not a number. `Store::replace_patch` only when accepted |

Patches never touch the checkout. Debug the conventions and the suite of
a scanned tree with `cargo run -p ngnomes-patch --example test_conventions -- DIR SCAN_ID [PROVIDER] [--suite-only]`.

### `ngnomes-report` — Layer 6

| Module | Holds |
|---|---|
| `severity` | class, triage severity and evidence level by code. `bug_reasons` lists what in the records makes a report a bug and not a vulnerability; for a promoted candidate, whose trigger is unknown, the misuse it carries is a reason too (`misuse_only`) and lowers the severity a step, and its record's own injected failure counts as any record's; a bug is never rated above Medium |
| `screen` | prose: known functions, observed signal, no capability claims; a bug report may not call itself a vulnerability. `without_unobserved` strips such sentences from the fallback text |
| `identity` | git commit from `.git/HEAD`; local CHANGELOG/reflog duplicate hints. Reads only |
| `upstream` | opt-in GitHub/NVD query |
| `markdown` | advisory layout + index (refused clusters apart from the unverified, with their last reproducer files); the proof of concept rendered portable via `ngnomes_repro::portable`, each of the reproducer's own sources and scripts headed with its commands (`portable_source`, once, after a script's `#!` line), and for a replay of a campaign's input a code-written paragraph on how it was found and its run with the allocator options code gave it (`portable::record_commands`); a flaky record says its signal did not repeat, a `not_self_contained` one that its files and commands do not rebuild the reproducer (never called flaky, and `severity` lowers only for flakiness) |
| `sarif` | SARIF output |
| `lib` | directories under `<data>/reports/<scan>/`. A report whose reproducer or patch was replaced is rewritten under its identifier; one whose cluster is no longer reproduced is withdrawn. A replay of a campaign's input ships the files its commands name and the input as raw bytes (`crash-<sha12>.bin`). `INDEX.md` lists a refusal with how to make it again only where a resume asked to would make it again or leave it (`cluster::Plan::fate`), and counts as reproduced every member of a cluster a reproduced record is filed under, one promoted from a signal found there included, unless that record's candidate is documented behaviour; an advisory is written only for a cluster whose representative's own record reproduced, so the members of a cluster only a promoted record reproduced are listed nowhere. Documented behaviour (`documented_misuse`) gets no advisory, whatever reproduced it: `INDEX.md` lists it with its rule and the signal that showed it, and an advisory written earlier is withdrawn with that reason. The misuse list leaves out promoted candidates, which were observed, not left out |

Keep the screen and the computed severity: the model never asserts
impact.

### `ngnomes-publish` — `ngnomes publish SCAN_ID`

Operator-invoked, not a layer.

| Module | Holds |
|---|---|
| `lib` | `plan`: branch / draft only / withheld at `publish.withhold_severity`. `prepare`: private clone under `<data>/publish/<scan>/repo`, one commit per advisory at the scanned commit. `push` only from the CLI's `--push` + confirmation |
| `draft` | commit message: cheap tier with the contribution rules, checked by code, code-written fallback. `PR.md`/`ISSUE.md`/`NOTES.md` by code |
| `forge` | origin parsing, `gh`/`glab` fork, compare URLs |
| `git` | `Runner`: argv built by code, no shell |

The one place host commands run. Keep it to fixed git and client
invocations in the private clone: never the checkout, never
model-supplied text, never opening anything upstream, and never pushing
without the operator's explicit step.

### `ngnomes-tui` and `ngnomes-cli`

| Crate | Holds |
|---|---|
| `ngnomes-tui` | ratatui UI. `state` (the stream folded into layers, agents, commands, model calls, findings; replay cutoff; pure, tested), `ui` (render, tested with `TestBackend`), `app` (`Session` with `Source::Live/Watch/Inspect`, keys, cancel/skip/pause/guidance through `Control`), `config_view` (editor over the flattened TOML, validated, written to `.ngnomes/config.toml`), `setup` + `setup_ui` (the scan-setup form: subtree browser, subsystem picker, hints, provider, model). No pipeline logic here |
| `ngnomes-cli` | the `ngnomes` binary; `tests/e2e.rs` drives the built binary; `tests/agnostic.rs` keeps project names out of code; `tests/scripts.rs` runs the bench scripts' own tests (`scripts/test_setbench.py`). `--resume <scan-id>` continues a scan (succeeded layers skipped); `--only` restricts to named layers; `--tui` runs under the UI; `inspect`/`watch <scan-id>` open the UI on a stored scan (nothing is scanned); `--setup` opens the setup form before a `--tui` scan |

### Benches

| Script | What it is |
|---|---|
| `bench/cases.json` + `scripts/bench.sh` | Specificity bench on known defects: vulnerable vs fixed commit, targeted, `--no-build`. A case may list alternative functions and families and a `match` pattern. `--baseline` switches off logic, history, roles, field flows, arm differences, investigations and second looks. `--functions` narrows a scan to the case's functions; `--grade` has a model compare the points with the fix's diff and say where the defect was lost; `--split` runs the cases of the projects a sets file (`--sets-file`) names dev data, or held out, for discovery (`casegen.py bench-cases`) |
| `scripts/selfbench.sh REPO` | Writes cases from any checkout's own recent fixes: the same commit-listing rules as the history pass, read from `cargo run -p ngnomes-discovery --example fix_kinds`; no model. Prefer it to hand-picked cases when judging a change |
| `scripts/cvebench.sh RECORDS.json` | Writes cases from published records that name a repository and fixing commits, one case per fixing commit (`one_per_fix`: `also`, `cves`), dated by its fix (`fixed_on`). A case is dev data by its project's split for the layer, never its own. `bench/known.json` holds 261 such cases from 269 records in nine projects |
| `scripts/casegen.py` | What the generators share: a case says where a fix was, by code (code alone: `code_lines` blanks comments, a block comment across its lines, literals and preprocessor words; a test a fix adds and runs from `main` is no place of it, `drives_only`; what a fix takes from its tree leaves out what it declares and what the C library defines). A case's functions are those whose lines hold a changed line on either side of the fix (`history::touched_in`, asked through the `fix_functions` example), never the names in the hunk headers. A case is a defect of a tree only when the tree holds what its fix was written for (`live_at`): a fix that names as the commit it fixes (`Fixes:`) one the tree does not hold, or whose added code takes a name from the code it was written on that the tree lacks and no earlier fix writes (`taken_words`; a name is the fix's own only where C declares one, `declared_names`, read by the grammar of a declaration over the whole file, never in an expression), is left out, with why (`not_in_tree`); a merge that changes nothing finds the fix in the tree already. A fix that applies only on top of an earlier one, or that uses a name an earlier fix wrote, is `stacked`, unless all it touches is what earlier fixes wrote: that defect is not in the tree. Fixes are taken in the order they were written (`in_written_order`: after what they descend from). A place is read in every scanned file the fix changes; lines put just above a function or below it are not its own. A stacked case lists the commits beneath it that change its files, or a file one of them changes (`on`, by `under`: earlier fixes of the project, cases of the set or not). A place carries the old side of its fix's hunks (`hunks`, carried back to the set's tree by `hunk_to_base` for a stacked fix). `control` stacks the set's fixes in an index of its own, a stacked one on its `on` commits, or on the tree as it is where it does not apply on them (each commit once, none whose merge conflicts), writes the tree to the checkout and records which fixes are in; `fixed` gives a stacked fix the same commits as its base |
| `scripts/setbench.sh` | **The headline measurement.** `--generate` writes scan sets by code (`bench/sets.json`; `bench/sets-capstone.json` from `bench/cases-capstone.json`, capstone's own history, held out for every layer): per project, the tree at which the most cases' fixes still apply and the files they name, a whole project `dev` (tuned on) or `held-out`. A run scans a set's files with nothing naming a function, optionally its control (the set's fixes applied), and prints the scoreboard. Beyond discovery it scores the scan when discovery ends and resumes it with reproduction limited to what the scoreboard can credit (`reproduction.only_functions`: the fixes' functions and those of the points upheld at a fix), then runs `upstream_check`, removing the scan's earlier check record first. A scan that did not complete is neither checked nor scored. `bench/sets-history.json` is made from `bench/cases-history.json` with `--unique-against bench/sets.json`: an id names one list of files in every sets file |
| `scripts/setscore.py` | The scoreboard of one scan of a set, by code: per known defect the last stage reached (never raised, not verified, rejected, elsewhere, at the fix, reproduced, silenced, patched), what else the scan upheld, tokens per defect reached. A placeholder verdict (no evidence, the verifier's own words) is no verdict. A quote names its function by a prefix, `NAME:` or the name and a qualifier before the colon, and a quote and a source line are compared as written, then through one normalisation of their escapes where that leaves the line unique in its function, a line found only whole by the quote's tokens (`stands_in`: never inside a token; a line that is the whole-token head or tail of another line of its function, half of a statement written over two, is read as quoted too). On a control, a case's lines are those of the control's hunks at one place with its fix's own, or that only blank lines part from it (`in_control`, `meets`). A reproducer counts only for the defect's own points (at the fix, or in a function it changes), never through a cluster, and the check is read reproducer by reproducer, of those it runs again (`replayable`: a run of its own matched the prediction, as `ngnomes_patch::commands` reads it; a record promoted from a signal never is): one it did not run, one that could not run or was intermittent on the tree as scanned, one it could not run with a fix in (or with a stacked fix's base in), and every one of a fix it did not run, says nothing of what still fires; a stacked fix's `earlier` list is read as written. A check none of whose reproducers fired on the tree as scanned is no check, and one cut short (`complete` false) says so. `patched` is a patch the patch layer accepted (`accepted`, `PatchValidation::is_accepted`) for the cluster of a silenced reproducer; a point whose reproducer a fix silenced is credited to that defect. `outcomes` says how a scan's clusters ended, for the scoreboard and the staged bench alike, the record keeping the patch layer's apart from reproduction's (`patch`, `reproduction`); a stored cluster with no record of its own each of whose candidates a later cluster, or one with its representative's record, holds was made again (`superseded`: a copy an earlier version's resume left beside the cluster it clustered again under a new id, or one that went with another cluster of its representative, now that a resume makes a cluster as stored) and is no cluster to do. The record carries how it was scored (`window`, the check record's hash, the binary that wrote that record as it names itself: `check_binary`) and, scored by a run with its gate record (`--gate`), the gate's verdict on the code, the check and the sets file (`review`, `reviewed`), which holds only where the check record was written by the check the gate held. `--grade` adds the model grader beside it; it decides no stage. A defect whose point at the fix sits in a cluster the provider refused (`was_refused`, as the harness reads it) keeps its stage, marked and counted; one in code the scan's build does not compile (`built`, read from the facts' `compiled` and `excluded`) is named apart. `scripts/test_setbench.py` tests the three scripts, and what `reprobench.sh` counts |
| `scripts/runreport.py SCAN_DIR` | How a scan's run went, by code, from its own records, on one screen (`--json` has every detail, `--quiet` only the anomalies): each layer's outcome, wall time and usage-limit holds; tokens by layer, model and tier, and tool calls per step; per cluster, summed over the window's runs, the tokens, attempts and steps, the cap's hits, the signals matched and why each unmatched cluster ended (a fuzzing campaign's call writes its harness and runs; a cluster whose campaigns ran while no run of its record did ended `fuzzed without a replay`); the clusters made again and how that went; patches by failing criterion; one line per anomaly, naming the agent or cluster (an attempt that only read, one command run three times with nothing written between, refusals rising, a variant without coverage, a model held or unavailable, a panic, a process that died, read from the whole stream whatever the window). Refused and interrupted are read as the `Reproducer` rules read them (a refusal by the scoreboard's `was_refused`), and a record is set aside only while the run that makes it again goes on: a retry cut short keeps it. `--since resume` (default: the last start), `all`, or a time. `setbench.sh` writes it beside each scan's record, scored or not, and prints it. `scripts/test_runreport.py` tests it |
| `scripts/pin.sh NAME [workdir]` | The release binaries a bench run uses (the CLI, `upstream_check`, `fix_functions`, `grade`), taken from the target directory `cargo metadata` names and copied to `<workdir>/bin/NAME/` with `pin.json`: the commit, whether the tree was dirty, the hash of `git diff HEAD` and of the files git neither tracks nor ignores (named; a nested repository is not counted), the time, each binary's hash. Refuses a name that exists and a tree that changed while it built |
| `scripts/manifest.py` | What produced a result, beside it (`X.manifest.json`; setbench and stagebench write it). `make` before the run: the binaries with the pin that lists them, the configuration as the binary prints it (`--print-config`, the user's own file included) with the files it was read from, models per layer and tier, the bench's `--option`s (layers, a staged run's targets), set, tree, base scan (its discovery's candidates and stage records), `measured.py digest` where that exists, Docker's and the claude CLI's versions. `observe` after the record is scored: the models the run's calls named (claude-code records the name asked for), the variant images' ids (the fuzzing image's too, where the layer names the one its campaigns ran in, with the toolchain the profile records), the patch layer's inputs, the digest again, the binaries that changed during the run and the configuration's files hashed again (`config_changed`: a later step and the check resolve the configuration again, so compare refuses a manifest whose user's or tree's file changed). `diff`. The data directory and a key file are locations, not weighed |
| `scripts/stagebench.sh` + `stagebench.py` | Layer 4 (5 with `--with-patch`) run N times (default 4) on a completed scan's discovery output. Each repeat is a clone in the base's data directory (id a uuid5 of the base, the label and the repeat): the records through the last discovery record, candidates without those a later layer promoted, the artifacts made by then hard-linked (the store never writes through an existing one), clusters, reproducers, patches and events empty, run.json with those stage records and their tokens as its ledger. Resumed with the paths the base's discovery was given (`targets_of`: the set's files where the inventory holds exactly them, none where it holds every source of the tree and no other, `tree_sources`, walked as the inventory walks a checkout, by its ignore files (`WALK_IGNORE_FILES`: each directory's `.gitignore` and `.ignore` from the checkout's root down and none above it, as git reads its per-directory files, not `.git/info/exclude` or the user's); the record's scope, which a resume given no paths rewrites, decides nothing; any other base is refused), each an argument. The seed (`credited`, as setbench limits reproduction, or `at-fix`) is read from the scoreboard of that output alone. No repeat starts while the base or a clone of it is run (`alone`). The cost is estimated from the base's own reproduction and needs `--yes` past a threshold or where the scan's cap would stop a repeat. A repeat is scored only when it tried every cluster to do (`outcomes`: none without a record, cut short or stopped by the scan's budget), then checked. A refusal is `setscore.was_refused`. Held to the measurement code's review as `setbench.sh` is (`measured.py`, `--unreviewed`). The base is only read |
| `scripts/compare.py` | Two arms of scored records with manifests (a manifest or run report given among them is left out by name). Refuses a missing or unobserved manifest, an arm with a run it made and did not compare (a manifest without its record, another repeat of a staged label not scored or not given, a scan that did not complete; `--partial` compares the rest and says so), a record given twice or of one scan, a record whose check record another binary than its manifest's check wrote (or one that names none), a manifest whose binaries or measurement code changed during its run, an incomplete staged run, any field that differs within an arm, and between the arms any outside the `--factor` paths, where what is read from a factor follows it (a pin its binary, the models the configuration, a new scanner's defaults when the configuration files are the same). The upstream check and the measurement digest are covered only by a factor that names them, never by `binaries`. A record is compared only when it is held to a review (`held`): by its run's gate, or else, against this checkout's review, by the code that scored it, the check its manifest names (by its pin) and the sets file it read, unless `--unreviewed`; records scored with different windows, and one whose gate held another check than its manifest names, are refused. In a staged run other upheld points are what discovery upheld at no fix. A verdict only where each arm has two records or more and an exact permutation test of the rank sums gives p at most `--level` (0.05; four records an arm are the fewest that can). The refusals it compares are the scoreboard's two counts (`refused_clusters`, and the defects held at the fix by one), none for a record scored before them. It holds its own checkout to the review first (it, `manifest.py` and `measured.py` are listed paths), prints that code's digest beside the verdicts and refuses unless it is as reviewed or `--unreviewed`. This is how a Layer 4 change is judged |
| `scripts/reprobench.sh` | The same case files through build, context, discovery and reproduction (`--until reproduction`): was a point in the case's function verified, did a reproducer match, by which signal; the fixed tree is the control. A record counts for a case through the members of the cluster it was made for. One the provider's safeguards ended, or the model cut short, is counted apart from those tried (setscore's `was_refused`, `was_interrupted`), and a case with only such records is listed as refused or cut short, nothing concluded. Needs Docker and builds every tree twice. The only measurement of Layer 4's oracles. `--fuzz on` turns campaigns on; each record says whether the match replays a campaign's input (`fuzzed`) and what reproducing the case cost (`repro_tokens`, `wall_secs`, `campaigns`, `fuzz_secs`), beside what the layer spent once (`layer_secs`, `layer_tokens`, `fuzz_setup_secs`, `fuzz_setup_tokens`) |
| `scripts/measured.py` + `bench/measured.json` | The guard on the measurement code. The file lists the paths whose code or data decides what a run shows (`casegen.py`, `setscore.py`, the bench scripts and `pin.sh`, `manifest.py`, `compare.py`, `fix_functions` and `history.rs`, the sets and case files, `measured.py` itself; not the run report or the ledger) and names the upstream check (`check.example`), whose code is its source closure (`closure`: the example, its crate and every crate of the workspace that one depends on, each crate's manifest and all under its `src/`, `observer.py` and `peer.c` among them, the workspace's manifest and lock file), so no file a replay goes through is left off a list; and `reviewed`: the digest of the listed paths' contents and of the check's code (`check_digest`) at the last review, its commit, day and note. `digest` (a listed path not in the tree counts as absent; the list's own entries but its comment and marker, the paths and the check it names, count too, so a list that drops or changes its check is not the one reviewed), `status` (exit 1 with what changed since the reviewed commit, the list included; a review holds only while its commit holds the contents it names; whether the checkout's check code is as reviewed is said and decides nothing), `mark --note` (after a review, of a commit: it refuses while a listed path, the list or a file of the check's code differs from HEAD). A script that starts a measured run calls `measured.py gate [--unreviewed] --record RUN.measured` before it builds or scans, with the check it runs (`--check`: held to the review by the check code at its pin's commit, built from a tree that differed from it in none of that code nor in a file under the check's crates or Cargo's configuration and toolchain files, which the commit may lack; an unpinned one is not as reviewed) or `--check-here` (a check built from the checkout, held by the checkout's code, and by its hash once built: `measured.py built RUN.measured --check BIN`) and the sets file it reads (`--also`), `measured.py since RUN.measured --before STEP` before each later step that reads the listed code (a step on code changed during the run is refused unless the run started `--unreviewed`), and `measured.py said RUN.measured` under its scoreboard, and hands `RUN.measured` to the scoreboard (`setscore.py --gate`), whose record carries the gate's verdict. A run that runs no check (discovery alone) is not held to the check's code. `setbench.sh` makes them for every run but `--generate` and `--score`, and `stagebench.sh` for every run (the gate once its plan is made, before the first repeat; `since` before each repeat, check and score). `--unreviewed` runs anyway and says so. A new file that decides a score goes into the list. `scripts/test_measured.py` tests it with the splits and the ledger |
| `scripts/ledger.py` + `bench/ledger.json` | Judgments of upheld points by readers (`operator`) and maintainers: project, file, function, family, title, signal, judge, outcome (real, not-a-defect, intended, duplicate, unknown), link or note, date. `add` (or `--from` a line of `setscore.py --review-queue`, which `setbench.sh` writes beside each record), `list`, `match SCAN_DIR PROJECT`. A match (same project, file, function and family) is listed beside the scoreboard's proxy for precision and decides nothing; a ledger that cannot be read is named there and stops nothing. The proxy: per point upheld at no known fix, its own reproducer matched (with the signal), it was found by execution while another point was reproduced (a promoted signal), its cluster's matched (a record made for a member or the representative: a promoted record reproduces none of them), or the attempt concluded without a match, never reached the file, was refused, cut short, stopped by the scan's token budget or the operator, or never made, or the intake left it out as a misuse (`misuse only`, or documented behaviour) |

Grade a generated bench against the fixes (`bench.sh --grade`, or
`cargo run -p ngnomes-discovery --example grade`; bench-only), and never
read "a point survived in the function" as a detection.

How a change is judged:

- A found defect is one a reproducer of the scan stops reproducing when
  the upstream fix is in the tree (`ngnomes_patch::upstream`, run by
  `cargo run -p ngnomes-patch --example upstream_check`): by execution,
  not by a model's reading and not by place. Where a scan stopped at
  discovery, the grader's reading and the place of the fix stand in,
  and are reported as that.
- Tune on the `dev` projects only, per layer: a project whose stored
  scan was read to change a layer is dev data for that layer from then on
  (`dev_by_layer` and each set's `splits` in the sets files; `setbench.sh
  --split held-out --layer reproduction`). A change is kept when a
  project's set held out for its layer does not get worse, and it is
  explained by a class of defect, never by a case.
- Read the cost beside the finds: other upheld points, how their
  reproduction ended (the scoreboard's proxy for precision, beside recall
  by execution) and tokens per defect reached. A change that finds more by
  reporting more shows there.
- Review the measurement code before a measured run: `measured.py
  status`, read what changed, `mark`. Do not mark to let a run start, and
  do not change it under a run: the run refuses the steps that would read
  the change.
- Replay stored scans first (`setbench.sh --score`, `rank_eval`,
  `hunt_plan`); a new scan is for a milestone.

## Build / test

```sh
cargo test        # must pass before and after changes (the live Docker test skips without a daemon)
cargo clippy --workspace --all-targets
cargo run -p ngnomes-cli -- .
cargo run -p ngnomes-cli -- . --print-config
<PROVIDER>_API_KEY=... NGNOMES_PROVIDER=... scripts/trials.sh   # real-world Layer 1 trials; not part of cargo test
```

## Current state

Built:

- **Foundations**: core model, config (providers, tiers, token cap),
  file store, LLM providers (OpenAI-compatible, Anthropic, Claude Code
  headless) with tool calling, sandbox (Docker + host), shared agent
  loop, orchestrator with token ledger, scan resume, the event stream
  with `--verbose`/`--events`.
- **Layer 1**: build synthesis, validated on cJSON, zlib, libpng, curl.
- **Layer 2**: static facts (tree-sitter and clang) and model passes
  with content-hash caching, API roles, field flows and arm differences.
- **Layer 3**: per-function hunting, triage, investigations across
  functions aimed by what the hunting raised, adversarial verification
  ordered by stake, variants of confirmed findings, a second look at
  rejections, a logic family confirmed against quoted rules, variant
  hunting from the fix history with patterns tested on their own commit,
  and the benches.
- **Layer 4**: clustering, sanitizer + coverage variants, network-less
  containers, code-parsed outcomes, reachability feedback, state
  observation and the loopback peer, artifact store, and bounded
  fuzzing campaigns for upheld byte-parser defects, replayed as
  reproducers (off by default).
- **Layer 5**: semantics, test conventions, RCA, project guidelines and
  lint, code-decided seven-criteria acceptance with the regression test
  in the project's own suite, judge.
- **Layer 6**: advisory layout, screened prose, class and severity
  computed by code, SARIF.
- **Around it**: publishing (branches and drafts, explicit push), the
  TUI (live/watch/inspect, guidance/pause, replay, setup form, config
  editor).

Not built, by decision: the Mongo backend and CodeQL/Semgrep adapters.
See "Status and limitations" in `docs/architecture.md` and "Deferred and
open" in `docs/design.md`.
