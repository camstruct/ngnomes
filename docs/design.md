# nGnomes — Design

> Where these notes say "the README" they mean the project specification,
> which now lives in [architecture.md](architecture.md); the top-level
> README is the short project page.

This document is the technical design of nGnomes **and** a self-contained,
scoped project brief: it states what the tool is, what it deliberately is not,
and how the pieces fit. It is safe to reuse as a kickoff description.

## What nGnomes is

A harness that coordinates LLM agents across a six-layer pipeline to find and
**fix** defects in C/C++ code the operator is authorized to test. The output
for each confirmed defect is a minimal reproducer, a validated root-cause
patch, and a human-readable disclosure report.

## Scope and non-goals

These constraints are load-bearing and are enforced in code, not just prose.

**In scope**
- Static/LLM analysis that builds rich context about a codebase.
- *Minimal reproduction* for triage and patch verification — evidence that a
  defect is real and, later, that a patch removes it.
- Root-cause patch generation validated against a reproducer and the existing
  test suite.
- Coordinated-disclosure-oriented reporting.

**Explicit non-goals**
- No weaponized exploit generation, no capability maximization ("get a shell",
  "escalate"), no chaining findings toward an attacker-chosen outcome.
- No scanning of targets the operator has not asserted authorization for.

**How the scope is enforced**
- `domain::ReproOutcome` has only triage variants (`Crash`, `SanitizerError`,
  `AssertionFailure`, `HangTimeout`, `NotReproduced`). There is no data shape in
  which the pipeline can record an attacker capability.
- `scope::TargetAuthorization::verify()` must pass before any stage runs; the
  CLI refuses otherwise.

## Crate layout

| Crate | Responsibility |
|-------|----------------|
| `ngnomes-core`  | Domain model, `Stage`/`Agent` traits, `SharedLab`, scope gate |
| `ngnomes-store` | `Store` trait; `FileStore` (default: JSON / JSON-lines under the data dir, persists across runs); `MemoryStore` for tests; Mongo optional later |
| `ngnomes-llm`   | `LlmProvider` trait; OpenRouter client (retries, JSON mode); scripted mock |
| `ngnomes-orchestrator` | tokio runner: gate → inventory → layers in order; per-layer time budgets; bounded `AgentPool`; `ScanRun` audit record |
| `ngnomes-sandbox` | `Sandbox`/`SandboxProvider`: Docker backend (copy-in, limits, snapshots), host opt-in, test doubles |
| `ngnomes-agent` | the shared tool-using agent loop: `Tool`, finishing tools, step budgets, transcripts, untrusted framing |
| `ngnomes-build` | Layer 1: `ProjectKey` derivation, heuristics as hints, build-agent tools (explore / run / validate / submit), `BuildLayer` with snapshot cache |
| `ngnomes-cli`   | `ngnomes` entry point; config resolution, scope, runs the orchestrator |
| *(planned)* `ngnomes-analysis` | tree-sitter / CodeQL / Semgrep adapters |
| *(planned)* `ngnomes-build` | Layer 1 build synthesis + minimal-build reduction |
| *(planned)* `ngnomes-tui` | terminal UI |

## The six layers

1. **Build-environment synthesis.** One agent learns the target's build,
   validates it by actually building, and caches a `BuildProfile` keyed by
   `ProjectKey` (name + content hash) for reuse. Goal: reduce to the *minimum
   viable build* needed to exercise a candidate.
2. **Relationship composition.** Agents decompose each file into self-contained
   `AnalysisUnit`s (what it does, where untrusted input enters, fixed-size
   buffers, nullable params, calls, **object-lifespan** notes for state/race
   bugs), then derive `RelationshipEdge`s across units. Backed by tree-sitter
   ASTs and static-analysis tools.
3. **Candidate discovery.** CWE-class-tuned agents hunt for defects, recovering
   the **trigger scaffold** (call/state sequence) and concrete trigger
   conditions. Suspicious-point + priority scheduling for triage.
4. **Minimal reproduction.** One agent per candidate iteratively builds a
   minimal reproducer. Non-reproduction is a *diagnostic* signal
   (file/function/line reachability) fed back for harness repair, with prior
   iterations retained for monotonic improvement. Terminates on reproduction or
   time budget.
5. **Root-cause patch + tests.** Patches fix at the creation site, not with
   usage-site band-aids or check circumvention, informed by mined project
   semantics and documentation. Accepted only when the patch applies, compiles,
   mitigates the reproducer, and leaves the existing test suite green.
6. **Disclosure report.** Introduction / explanation / impact, optimized for
   human comprehension, emitted alongside the reproducer, patch, and tests.

## Research grounding

Draws on public work in LLM-driven vulnerability research and automated program
repair (Aisle-style "system over model", FuzzingBrain's suspicious-point /
priority scheduling and divide-and-conquer call-graph partitioning, DARPA
AIxCC/Atlantis ensemble lessons). nGnomes intentionally omits fuzzing.

## Execution model

Core traits are runtime-free. `ngnomes-orchestrator` owns tokio.

```mermaid
flowchart LR
    CFG[Config<br/>defaults → user → project → --config → flags] --> O
    SCOPE[ScanScope + hints] --> O
    O{{Orchestrator}} -->|ensure_runnable fails| R[ScanRun: Refused<br/>zero layers ran]
    O -->|ok| INV[inventory layer]
    INV --> L1[Layer 1] --> L2[Layer 2] --> LN[…]
    INV & L1 & L2 & LN -. read / write .-> S[(Store)]
    O -. StageRecord after every layer .-> S
    L2 -. AgentPool fan-out,<br/>SharedLab per scan .-> L2
```

- **Layer contract.** A layer implements `Layer::run(&LayerContext)`. It reads
  what earlier layers persisted in the `Store`, fans out agents through an
  `AgentPool` capped at `pipeline.max_parallel_agents`, writes results back to
  the store, and returns a `LayerReport`. Layers never pass typed values hand
  to hand; the store is the bus. This makes a scan inspectable mid-flight and
  resumable.
- **Budgets.** Each layer declares which `LayerBudgets` entry applies. The
  orchestrator wraps the layer in a timeout; a timed-out layer is recorded as
  `StageOutcome::TimedOut` and stops the pipeline.
- **Failure isolation.** One agent task failing (or panicking) inside a pool
  never cancels its siblings; results come back index-aligned so the layer
  decides what a partial result means.
- **Audit.** `ScanRun` (scope, authorization basis, status, per-layer
  `StageRecord`s) is persisted after the gate and after every layer, so a
  crash mid-scan still leaves an accurate record.
- **LLM access.** Agents hold an `Arc<dyn LlmProvider>`. The OpenRouter
  provider retries 429/5xx/network errors with backoff; auth and malformed
  request errors are not retried. Tests use `MockProvider`, never the network.
- **Inventory.** The scope is resolved once into a `SourceInventory` (C/C++
  sources + build files). Hidden entries and anything matched by `.gitignore`
  are skipped; targeted paths must resolve inside the project root.

## Sandbox

Everything an agent executes goes through `Sandbox::exec`. The Docker backend
creates one container per phase from `sandbox.image` (default `ubuntu:24.04`)
with `--security-opt no-new-privileges`, `--init`, memory/CPU/pids limits, and
network on only where needed (the build phase, to install dependencies). In
`copy` mount mode the project is copied in with `docker cp`; the operator's
checkout is never bind-mounted read-write unless `mount = "bind"` is chosen.
Each command runs under coreutils `timeout` inside the container, with a
client-side timeout as a backstop. After a validated build the container is
committed to `ngnomes/<name>:<hash12>` and removed; a `Drop` guard removes
containers even on panic. All resources carry the label `ngnomes=1`.

The host backend (`--sandbox host`) runs `sh -c` in the real checkout with no
isolation and refuses commands that install packages or change the system.

## Agent loop

`ngnomes_agent::AgentLoop` drives a model with a set of `Tool`s: it sends the
tool specs, dispatches each requested call, frames every result as
`<tool_result trust="untrusted-data">`, and stops when a *finishing* tool
returns a value, when the model answers in plain text, or when the step budget
is exhausted (with a final-step nudge). The whole transcript is returned, so a
later iteration can `resume` from it (Layer 4's monotonic improvement) and the
audit record can show what the agent did. Tool outputs are head+tail truncated.

## Layer 1 in detail

```mermaid
flowchart TD
    INV[SourceInventory<br/>sources · build files · evidence] --> KEY[ProjectKey = dir name + SHA-256 of build files]
    KEY --> CACHE{validated profile cached<br/>and its snapshot image present?}
    CACHE -->|yes| REUSE[reuse: nothing runs]
    CACHE -->|no| SB[create sandbox<br/>copy project in · network on]
    SB --> AGENT[build agent loop]
    AGENT -->|list_dir · read_file · grep| HOST[(host checkout,<br/>read-only, confined)]
    AGENT -->|run · validate_build| SB
    AGENT -->|submit_build<br/>only if identical proposal VALIDATED| PROF[BuildProfile]
    PROF --> SNAP[docker commit → ngnomes/name:hash12]
    SNAP --> STORE[(Store + shared lab)]
    AGENT -.no model.-> HEUR[heuristic steps once in the sandbox]
```

- **Evidence first.** The inventory collects CI workflows (`.github/workflows`
  and friends are walked even though hidden), Dockerfiles, INSTALL/BUILDING/
  README docs, top-level scripts and OSS-Fuzz build scripts. The task prompt
  lists them and tells the agent to read them before anything else.
- **Heuristics are hints.** `detect` still recognizes the common build
  systems, but its steps appear in the prompt as "conventional, unverified".
  Without a model they are executed once in the sandbox as the fallback.
- **Validate before submit, with evidence.** `validate_build` touches a marker,
  runs setup → configure → build (or the subset build when `validate_target`
  is set), then collects `BuildEvidence` by code: object/archive files newer
  than the marker, executables, DWARF debug info in a sampled object, and the
  compile database's entry count and coverage of in-scope sources. In a fresh
  environment a build that produced no objects does **not** validate; a
  declared `compile_commands` path that does not exist does not validate.
  `submit_build` is accepted only for a proposal identical to the last one
  that validated. The model cannot assert success; the sandbox decides.
- **Test baseline.** After submission the layer runs the profile's `test`
  commands once on the unpatched tree and records `TestBaseline` (pass/fail,
  exit code, output tail). A red suite is recorded, not fatal: Layer 5 must
  compare against the baseline, not assume green.
- **Warm start.** On a cache miss, the most recent validated profile of the
  same project name (an earlier version) is handed to the agent as the first
  proposal to validate; without a model it is executed directly before the
  heuristics are tried.
- **Environment is part of the key.** The project key hashes the build files,
  any generated config at the root (`.config`, `CMakeCache.txt`,
  `config.status`, …) and an environment fingerprint (backend, base image,
  mount mode), so a changed image never reuses a stale profile.
- **Scale awareness.** Above `build.subset_threshold_files` the prompt
  requires a subset validation; a targeted scan names the operator's paths so
  the target lands inside them. `ValidationScope` records what was proven.
- **Budgets.** `build.max_agent_steps` bounds exploration,
  `build.max_attempts` bounds validation runs, `build.step_timeout_secs`
  bounds each command, and `pipeline.budgets.build` bounds the whole layer.
- **Minimum-viable-build reduction is a Layer 4 responsibility by design.**
  Reducing a build to the exact dependency subtree of one reproducer needs
  Layer 2's graph and a concrete candidate, neither of which exist at Layer 1.
  Layer 1's contribution is the subset-build template, the compile database,
  and the snapshot image; Layer 4 will add a primitive that compiles a chosen
  set of translation units and links a harness from the compile database.
- **Real-world trials (2026-10-31, `--provider claude-code`, model `sonnet`,
  bare `ubuntu:24.04`).** `scripts/trials.sh`, not part of `cargo test`:

  | project | files | result | attempts | agent steps | objects | compile-db coverage | tests | wall |
  |---|---|---|---|---|---|---|---|---|
  | cJSON | 53 | validated | 1 | 3 | 30 | 73% | pass (0.3 s) | 93 s |
  | zlib | 78 | validated | 1 | 3 | 39 | 38% | pass | 104 s |
  | libpng | 102 | validated | 1 | 3 | 43 | 32% | pass (169 s) | 254 s |
  | curl | 1063 | validated | 1 | 4 | 250 | 45% | 1753/1753 pass (461 s) | 595 s |

  All four: CMake Debug builds with `compile_commands.json`, debug info
  confirmed by `readelf`, dependencies discovered and installed by the agent
  (curl: nine packages, OpenSSL backend chosen), sanitizer variants proposed,
  environments snapshotted (≈ 700–950 MB each), no containers left behind.
  Lessons: (1) the test baseline needs its own budget (`test_timeout_secs`),
  since suites outlast builds and Layer 5 pays that cost per patch; (2)
  compile-database coverage below 100% is normal — the inventory counts
  `contrib/`, `examples/` and platform-specific sources the build never
  compiles — and is the right signal for Layer 2 to prioritise compiled
  units; (3) three to four agent steps suffice for well-documented CMake
  projects, so the exploration budget is rarely the constraint.
- **Still missing.** Lazy validation of the sanitizer variant, copying only
  inventoried files into the container, trials on autotools-only, Kbuild
  and very large trees (kernel subset), and trimming test-dependency
  installation out of snapshots.

## Configuration

`ngnomes_core::config::Config` carries `llm` (model, base URL, key env var,
temperature, output cap, timeout, retries), `pipeline` (parallelism, per-layer
budgets), `sandbox` (backend, image, network, limits, mount mode, snapshot),
`build` (attempts, agent steps, step timeout, build dir, subset threshold),
and `data_dir` (default `<root>/.ngnomes`). Resolution: built-in
defaults → `$XDG_CONFIG_HOME/ngnomes/config.toml` → `<root>/.ngnomes/config.toml`
→ `--config FILE` → CLI flags. Unknown keys are ignored so older binaries read
newer files. API keys are never stored; only the environment variable name is.

## Design review before Layer 2

A pass over the whole design with a security-researcher's and an engineer's
eye, before the expensive layers are built. Items are ordered by how much
they change what Layer 2+ must look like. "Status" says what the code does
today.

| # | Finding | Why it matters | Status / decision |
|---|---------|----------------|-------------------|
| 1 | **Outcomes must be derived from execution evidence, never asserted by the model.** `ReproOutcome`, `PatchValidation` and "validated" must be set by code that parsed sanitizer output, exit signals, test results — not by the model reporting success. | A model that is asked "did it reproduce?" will say yes. Every downstream decision (patch, report, disclosure) would rest on a claim. | Layer 1 enforces it (`validate_build` runs, `submit_build` only accepts the validated proposal). Rule written into CLAUDE.md; Layers 4–5 must follow it with output parsers (ASan/UBSan/KASAN report grammar, signal/exit code, test runner results). |
| 2 | **Evidence/artifact store.** Transcripts, command outputs, sanitizer reports, diffs and reproducer sources should be content-addressed files under the data dir, referenced by id from domain records. | Reports and disclosures need citations; operators need to audit what an agent did; re-runs need to diff against prior evidence. The audit record today stores summaries only. | **To build before Layer 3.** `Artifact { id = sha256, kind, path, created_by: scan/layer/agent }` in `core::domain`, `Store::put_artifact`, agent transcripts persisted automatically. |
| 3 | **Snapshot identity.** A scan should be pinned to a tree snapshot (git commit + dirty-tree hash, or the inventory content hash). Reproduction and patch validation start from the snapshot image, never from the live checkout; units and candidates are keyed by file content hash as well as scan id. | Enables incremental re-analysis across versions (the spec's re-target goal), makes results reproducible, and prevents a patch under test from leaking into the operator's tree. | Copy-mode sandbox already protects the checkout. **Add `TreeSnapshot` to `ScanRun` and content-hash keys to units/candidates when Layer 2 lands.** |
| 4 | **Cost ledger and model routing.** Token/dollar budgets per layer and per scan enforced by the orchestrator (usage already flows back from providers); per-layer model override (cheap model for bulk Layer 2 extraction, strong model for 3/4/5). | A kernel-scale Layer 2 without a cap can cost thousands of dollars in one run. | **Decision needed:** hard dollar cap per scan on by default (proposed $20, raise explicitly), `llm.layer_models` override. Build with Layer 2. |
| 5 | **Layer 2 grounding: facts from tools, reasoning from the model.** Build call graphs and symbol resolution from `compile_commands.json` + clang (libclang / `clang -ast-dump=json`) where the build profile provides it; tree-sitter for fast structure when it does not. The model annotates units (untrusted input, nullable, lifespan); it does not invent the graph. | Macros and conditional compilation make tree-sitter-only call graphs wrong on real C projects; wrong edges poison every later layer. | Layer 1 now records `compile_commands`. **Layer 2 design: clang-backed when available, tree-sitter fallback, LLM annotation on top.** Copy the compile DB out of the container (`Sandbox::read_file`). |
| 6 | **Object-lifespan needs a first-class entity.** The spec's distinctive idea (mutations off the direct call chain) needs `SharedObject { type, allocation sites, mutation sites with lock context, readers }` in the domain, not just free-text `lifespan_notes` on a unit. | Race/state bugs are the class the spec most wants; free text cannot be queried or joined across files. | **Add before Layer 2** so units can reference objects and Layer 3 can ask "who else mutates this?". |
| 7 | **Adversarial verification before reproduction** (OpenAnt). A cheap verifier agent tries to refute each candidate — wrong assumption, unreachable, already checked — and candidates are deduplicated by (file, function, CWE) before Layer 4 spends a container and a time budget on each. | False positives are the main reason maintainers stop trusting a tool; reproduction is the most expensive step. | **Add as a Layer 3.5 gate.** Cheap, high leverage. |
| 8 | **Two-phase network.** Install dependencies with network on, commit, then run every later command (build of patched tree, reproducers, tests, analysis) in containers started from the snapshot with `--network none`. | A reproducer or a prompt-injected command must not be able to exfiltrate source or reach the internet. Today the build container keeps network for its whole life. | **Accepted; implement in Layer 4 prep.** Needs `SandboxSpec.image` (exists) and a second sandbox for post-setup steps. |
| 9 | **Secrets and consent.** Source is sent to a third-party model. Record consent in the audit record, redact obvious secrets from prompts (API-key patterns, private keys), and copy into the container only what the inventory selected rather than `docker cp` of the whole tree (`.git`, ignored build dirs, `.env`). | Leaking credentials from the target into a model provider or container image is a real incident, and the snapshot image persists. | File tools already deny secret-looking paths. **Add: `llm.send_source` consent flag recorded in `ScanRun`, prompt redaction, tar-from-inventory copy-in.** |
| 10 | **Persistence and resume.** `MemoryStore` loses everything at exit; a long scan that dies at Layer 4 restarts from zero. | Resumability is what makes a 6-layer pipeline usable on big targets. The first real Docker run proved it: the snapshot image existed but the in-memory profile was gone, so the second run rebuilt. | **Done (provisional):** `FileStore` — JSON / JSON-lines under `<root>/.ngnomes` with a `.gitignore` — is the CLI default; MongoDB stays optional behind the same trait. Still to do: `--resume <scan-id>` skipping succeeded layers. |
| 11 | **Benchmark corpus.** Known-vulnerable small C projects with ground-truth fixes (OSS-Fuzz/ARVO-style reproducible bugs, AIxCC challenge projects) run end to end per model, reporting detection, reproduction and patch-acceptance rates. | Prompt and pipeline changes are otherwise judged by feel; the spec's "vulnerability-context corpus" can be seeded from the same set. | **Plan with Layer 3.** Keep it out of `cargo test` (slow, networked, paid); a separate `ngnomes bench` command. |
| 12 | **Observability.** Structured events (tracing) written as JSON-lines per scan under the data dir; the TUI tails that file; agent transcripts stored as artifacts. | The TUI needs a stream to render, and operators need to see what an agent is doing in a 30-minute build. | **With #2.** |
| 13 | **Sanitizer variant is unvalidated.** The profile carries `sanitized` from the agent but nothing has built it. | Layer 4 needs a sanitizer build to produce `SanitizerError` signals. | Validate lazily in Layer 4 against the snapshot image, feeding failures back to a short build-agent run. |
| 14 | Small: `.ngnomes/` lives inside the target and can be committed by accident. | Noise in the target repo; config could carry a data path. | Write `.ngnomes/.gitignore` containing `*` on first use. |

**Open decisions** (answers change what gets built next): #4 cost cap default and
per-layer models, #10 default persistent store, and whether #8's second
container per phase is acceptable overhead for small projects (proposed:
yes, it is seconds).

## Layer 2 design note (pre-implementation)

Written against README "Pipeline Layer 2" and the papers (Aisle nano-analyzer,
OpenAnt §2, FuzzingBrain V2 §3, the AIxCC SoK lessons). Deviations from the
README are marked **Δ** with the reason; open questions are at the end.

### What the research says that matters here

- **Aisle nano-analyzer:** a cheap model writing a *per-file security
  briefing* (what it does, where untrusted input enters, fixed-size buffers,
  nullable parameters) in one call, fully parallel, is enough to find real
  CVEs; its stated limitation is that file-level context misses multi-file
  bugs. Cheap models were sufficient for detection; rankings were jagged.
- **OpenAnt:** units are *per function* with callees inlined transitively
  (depth 3) so a unit is self-contained; **reachability from entry points is
  the primary cost control** (83–99% of functions dropped). Its most
  expensive stage was agentic exposure classification (hundreds of dollars
  on large repos); context-window overflow on big units is a real limit.
- **FuzzingBrain V2:** the call graph comes from *static analysis* (function
  metadata, caller/callee edges, reachability, BFS depth), never from the
  model; search is organised by **directions** (business features with entry
  and core functions, risk level) rather than bug classes; analysis is
  **one function at a time** with callers/callees available, because models
  skip functions when handed many at once; naive context compression caused
  redundant re-analysis and cost.
- **AIxCC SoK:** LLM + non-LLM cooperation beats pure-LLM pipelines; build
  and environment robustness decides whether analysis runs at all; design
  for single-machine, cost-constrained use; log intermediate outputs for
  post-hoc analysis.

### Proposed Layer 2 (four passes, store-mediated)

1. **Facts (no model).** tree-sitter C/C++ over every in-scope file →
   `FunctionRecord` (name, signature, file, span, body hash, static/exported,
   parameters with types), `TypeRecord` (structs/unions, fields), `CallEdge`
   (name-resolved against the function index; unresolved calls kept as
   such), globals. Entry points for C: non-static functions declared in
   public headers, `main`, fuzz harnesses (`LLVMFuzzerTestOneInput`), test
   programs, plus operator hints. BFS reachability and `call_depth` from
   entry points. The compile database from Layer 1 marks which files are
   actually compiled and supplies include paths. Everything keyed by
   content hash so a re-scan of a new version re-analyses only what changed.
   **Δ** README has agents decompose files; here the *graph* is static and
   the model only annotates — because OpenAnt and FuzzingBrain V2 both show
   model-invented call graphs poison later layers, and static facts are the
   evidence Layer 3 claims are checked against.
2. **File briefings (cheap tier, fully parallel).** One call per file:
   what it does, untrusted input entry, fixed-size buffers, nullable
   parameters, invariants and conventions (ownership, locking, error
   handling). This is the README's per-file `AnalysisUnit` and Aisle's base
   layer, unchanged.
3. **Function units (cheap/main tier, one function per call).** Context =
   function body + file briefing + resolved callees inlined to a token
   budget + the struct definitions it touches. Annotation: inputs and their
   trust, size/length pairs, null/ownership assumptions, side effects on
   shared objects, error paths. **Scheduled by priority**: reachable-from-
   entry-point and direction core pools first (FB2 matrix), compiled files
   before uncompiled, then general pool best-effort. **Δ** Not every
   function gets model annotation by default: OpenAnt's funnel and the
   curl trial (1,063 files) say the cost is prohibitive and most of it is
   wasted; unreachable functions keep static facts only unless the operator
   widens scope.
4. **Object lifespan (static sites + strong tier narrative).** For each
   struct type: every function that allocates, initialises, mutates a
   field, frees, or locks around it, found statically from field accesses on
   values of that type (light type inference from declarations). Stored as
   `SharedObject { type, fields, alloc sites, mutation sites (fn, field,
   kind), free sites, lock context, readers }`. A strong-tier model then
   writes the lifespan narrative per prioritised object: ownership,
   invariants, off-path mutators, race-prone field pairs. **Δ** README puts
   lifespan notes as free text on units; a first-class object record is
   needed so Layer 3 can ask "who else touches this?" (design review #6).
5. **Relationship edges (second pass).** Structural edges from facts
   (call, field mutation, alias through return/assignment, shared global);
   semantic edges from the model only on prioritised pairs ("caller assumes
   callee validated length"). **Δ** README has agents generate relationship
   units broadly; generating structural edges statically and reserving the
   model for semantic rationale on top-K pairs is cheaper and more accurate.
6. **Directions / subsystems (strong tier, once).** From entry points,
   headers, directory layout and briefings, at most N `Subsystem { name,
   entry_functions, core_functions, risk_level, risk_reason }` — the
   README's "business units" for targeted selection and FB2's directions for
   Layer 3 scheduling.

### Cross-cutting

- **Model tiers per task** (`llm.tiers`: cheap / main / strong) with the
  claude-code aliases haiku / sonnet / opus as defaults, and a **token
  ledger** per layer in the audit record (design review #4).
- **Static tools:** tree-sitter now; clang over the compile database later
  for precise resolution; CodeQL/Semgrep deferred (CodeQL licensing for
  non-OSS targets, both heavy). **Δ** README lists CodeQL/Semgrep "where they
  help"; nothing here needs them yet.
- **Context budget:** units are built to a token budget by priority
  (callees by call frequency and depth), stored, and never regenerated
  unless their hash changes — the fix for FB2's compression problem.
- **Project-semantics agent** (Layer 5, async alongside Layer 2) is a
  separate layer scheduled by the orchestrator; not part of this work.

### Decisions (answered 2026-10-31)

1. OpenAnt's funnel: model-annotate entry-reachable functions and subsystem
   cores by default; `context.annotate = "all" | "none"` to widen or narrow.
2. Entry points as proposed, with the explicit rule that **no fuzzer is ever
   run**; fuzz harness source is read for entry information only.
3. **Both, kept separate:** the per-file agent decomposition (Aisle) stays the
   primary context and receives its file's static facts as input; the static
   graph is stored separately as the evidence base, and model claims that
   contradict it are recorded as discrepancies, never merged.
4. Three tiers and a per-scan token cap (default 20M) — done.
5. tree-sitter now; clang over the compile database next; CodeQL/Semgrep
   deferred.

### First real run (cJSON, 2026-10-31, `--provider claude-code`)

| pass | calls | result |
|---|---|---|
| facts | 0 | 447 functions (98 entry, 158 reachable), 10 types, 1506 call edges (551 unresolved: libc/macros), 4 shared objects |
| briefings (haiku) | 53 | all files; discrepancy check was noisy (prose in `calls`) — fixed to identifiers only |
| subsystems (opus) | 1 | 7: parsing, printing, tree lifetime, compare/minify, JSON pointer/patch, fuzz harnesses, tests — each with entry/core functions and a risk reason |
| function units (sonnet) | 167 | every reachable function; concrete size relations, callee assumptions and risk notes (e.g. `return_parse_end` one past the buffer, `require_null_terminated` edge case) |
| object lifespans (opus) | 3 | `cJSON`: tail-pointer invariant across every list mutator, aliased `item->string` use-after-free path; `internal_hooks`: non-atomic three-field write in `cJSON_InitHooks` → torn allocator triple, cross-heap free across `InitHooks` calls |
| edges | 0 | 1184 static, 371 semantic (`assumes`) |

Totals: 224 calls, 1.58M prompt + 0.50M completion tokens, 16 minutes at
4-way parallelism. Function units dominate (~9.5k prompt tokens each with a
40k-char context budget). Projection for curl-sized trees (≈2,000 reachable
functions): ≈20M tokens, i.e. the default cap. Levers: `context.annotate`,
`max_functions_annotated`, `unit_context_chars`, `callee_depth`,
`skip_prefixes`, and running the units pass on the cheap tier.

## Layer 3 design note (pre-implementation)

Written against README "Pipeline Layer 3" and the papers. Deviations are
marked **Δ**; open questions at the end.

### What the research says that matters here

- **FuzzingBrain V2:** the *Suspicious Point* is the unit of work — a
  structured report per suspicious location (function, control-flow
  landmarks instead of line numbers, vuln type, score), produced by a
  high-recall generator that reports liberally, deduplicated by a cheap
  model, then verified by the strongest model with tools (reachability of
  the specific path, correctness of existing safety boundaries, accuracy of
  the description — corrected rather than rejected when the location is
  right). The verifier rejects only when certain; failed PoCs are cheap,
  missed bugs are expensive. Scheduling is function-centric with a core pool
  (direction entry/core functions) ahead of a general pool.
- **OpenAnt:** detection asks three questions (what does it do, where does
  input originate, what risk arises); adversarial verification with multiple
  attack approaches removed ~50% of flagged units before dynamic testing.
- **Aisle (nano-analyzer, jagged frontier):** few-shot prompts per bug class
  on C/C++ memory safety; skeptical multi-round triage with grep access and a
  weak-model arbiter; small models detect well but specificity varies —
  **test on patched code** too; add a triage layer before anything reaches a
  maintainer; use a crash oracle (ASan) to validate.
- **AIxCC SoK / Atlantis:** independent approaches ensemble well; LLM +
  non-LLM cooperation beats pure LLM.

### Proposed Layer 3

1. **Scheduling (FB2 matrix).** Core pool = functions that are subsystem
   entry/core functions, touch the highest-priority shared objects, or sit in
   high-risk subsystems; general pool = other annotated functions. Core first,
   unanalysed before analysed, parallel across functions, one function per
   call.
2. **Generalist suspicious-point generation (cheap tier, high recall).** Per
   function unit: the unit, its briefing, callee context and the CWE checklist
   from the README; output zero or more *suspicious points* with
   control-flow landmarks, CWE, expected triage signal (ASan/UBSan/TSan
   report, assertion, hang), initial score. Sanitizer-aware like FB2.
3. **Class specialists (main tier, few-shot per CWE family).** The README's
   category prompting, run **only for the families the function plausibly
   has**: static signals (fixed-size buffers, `memcpy`/`strcpy`/`sprintf`
   callees, alloc/free touches, lock touches, integer arithmetic feeding
   sizes) plus the generalist's family flags select which of the eight
   families run. **Δ** Not all eight families per function: on cJSON that
   would be 8 × 167 calls; family selection keeps the README's specialised
   prompts where they can pay off.
4. **Dedup (code first, cheap model second).** Same function + same CWE
   family + overlapping landmarks merge; the higher score survives, evidence
   unions. A cheap-tier pass merges fuzzy duplicates across functions
   (same root cause reported at caller and callee).
5. **Adversarial verification gate (strong tier, tool-using agent).** Per
   suspicious point above a score threshold: read-only tools over the
   checkout (`read_file`, `grep`, `list_dir`, `callers`, `callees`,
   `path_to_entry` from the facts), the object lifespan narrative when the
   point concerns a shared object, and the project's briefings. It must (a)
   trace a concrete path from an entry point, (b) check every existing guard
   on that path and say whether it is correct, (c) correct the description if
   the location is right but the story is wrong, and (d) emit the README's
   **trigger scaffold** (call/state sequence, flags, structural forms) and
   **concrete trigger conditions** (values, boundaries, timing). Verdicts:
   `confirmed` (path traced, guard shown missing/wrong, with quoted code),
   `plausible` (not refuted, something unverifiable statically), `rejected`
   (must quote the code that prevents it). Only `rejected` with quoted
   evidence drops a point (FB2's conservatism); `plausible` goes on with
   lower priority (OpenAnt's funnel is applied by priority, not by deletion).
6. **Priority for Layer 4.** score × severity × subsystem risk × entry
   proximity, with confirmed above plausible. `VulnerabilityCandidate` gains:
   landmarks, expected signal, verdict + evidence quotes, reachability path,
   dedupe key, specialist family.
7. **Corpus / shared lab.** Confirmed points are published to the lab under
   their CWE family and fed as few-shot examples to later generator calls in
   the same scan; a cross-scan corpus file per family under the data dir
   seeds future scans (the README's vulnerability-context corpus, minimal
   form).
8. **Ensemble (opt-in).** `discovery.ensemble = 2` runs the generalist a
   second time on a different model/prompt variant and unions before dedup
   (Atlantis). Off by default until measured.

**Δ Dynamic validation moves to Layer 4.** The README has the Layer 3 agent
"guess at the value space and validate (e.g. with a debugger)". Here Layer 3
is static: the trigger conditions it emits are hypotheses, and the first
Layer 4 iteration tests them in the sandbox against the built target. Reason:
only Layer 4 has the build, the sanitizer variant and the container; a second
place that runs code doubles the isolation surface, and Layer 4's monotonic
loop already regenerates the vulnerability context per iteration.

**Specificity.** Alongside Layer 3, `scripts/bench.sh` (planned) runs fixed
and vulnerable versions of known CVEs (cJSON, zlib, libpng history) and
reports detection, false positives on the fixed version, and verification
precision per model — Aisle's advice, and the only way to tune the verifier.

### Cost projection

cJSON (167 annotated functions): generalist ≈167 cheap calls on ~10k-token
contexts; specialists ≈1–2 main calls for perhaps half the functions;
verifier ≈10-step strong-tier agent per point above threshold (tens of
points) → roughly 2–4M tokens on top of Layer 2's 2.1M. The score threshold
and `max_points_verified` bound the strong-tier spend.

### Decisions (answered 2026-10-31)

1. Specialist prompts only where static signals or the generalist flag the
   family — implemented in `signals.rs` + `generate.rs`.
2. Dynamic validation moves to Layer 4 — Layer 3 is static.
3. Drop only on quoted contradicting evidence (`submit_verdict` refuses an
   unquoted rejection); `plausible` kept with lower priority.
4. Ensemble opt-in (`discovery.ensemble`), to be measured with the bench.
5. Specificity bench built: `bench/cases.json` + `scripts/bench.sh`.

### First bench run (zlib CVE-2022-37434, 2026-10-31) — a miss that found two bugs

The vulnerable tree produced 110 points and 9 confirmed, but none in
`inflate`: the function was never hunted because it was never *parsed*.
tree-sitter's error recovery swallowed `inflate.c` after line 445 (K&R
definitions with macro-typed parameters), leaving 10 of 23 functions; and
`zlib.h`'s `ZEXTERN int ZEXPORT inflate OF((...))` prototypes defeated the
prototype parser, so the only entry points were example `main`s. Fixes: a
macro-tolerant fallback scanner (`analysis::fallback`) that recovers
definitions and prototypes by brace matching and token shape, and tighter
family signals (56 specialist calls for 9 functions was far too many). The
lesson generalises: **facts coverage is a precondition for everything above
it; measure it per file** (functions parsed vs. definitions scanned) and
treat a gap as a bug, not as "the model missed it".

### First full-project Layer 3 run (cJSON) — killed by its own clock

The cJSON discovery pass over 163 annotated functions did not finish inside
the hour it was given, and because candidates were only written at the end,
the hour's output was lost. Two structural fixes: every `LayerContext` now
carries the layer's deadline, and long parallel passes stop *starting* work
past a fraction of it (discovery: generation until 60%, verification until
92%) and report what they skipped; and discovery persists the generated,
deduplicated, prioritised points before verification begins and overwrites
them with the verified ordering afterwards. A kill now keeps the points. The
same pattern applies to every later layer: budgets are for graceful partial
results, not for losing an hour of work.

### Second bench run (zlib CVE-2022-37434, 2026-11-01, corrected facts)

| tree | result | rank | tokens |
|---|---|---|---|
| vulnerable (`eff308a^`) | **detected, confirmed** — "EXTRA: head->extra memcpy offset/size wraps when extra_len exceeds extra_max (CVE-2022-37434 pattern)", evidence: no `len < extra_max` bound before the copy | 1 of 252 | 4.7M |
| "fixed" (`eff308a`) | confirmed point in `inflate`: `len = state->head->extra_len - state->length` computed **before** the `state->head != Z_NULL` check — the NULL-dereference regression the first fix introduced and upstream repaired in a follow-up commit | 2 of 256 | 5.2M |

So the miss became a hit once the facts covered `inflate`, and the "false
positive" on the fixed tree was a real regression in that commit, found
unprompted. The bench case now uses the follow-up commit as its fixed tree
and the regression is its own case. Two cost lessons from the same run: the
same defect was verified seven times under seven families (fixed by the
cross-family and caller→callee dedup that followed), and the spatial /
temporal / pointer specialists still fire on nearly every function.

### Second full-project Layer 3 run (cJSON, 2026-11-01)

Completed inside its hour with the graceful budget: 185 functions scheduled
(all core), 136 hunted, 49 skipped for time; 1,905 raw points → 772 after
dedup; 60 verified (the cap): 41 confirmed, 2 plausible, 17 rejected.
Cost: 1,059 calls, 11.5M tokens — **680 calls were specialists**, because
the spatial / temporal / pointer / resource signals fired on almost every
function. Signals were sharpened afterwards (raw memory ops or a stated
size relation; frees or a stated lifetime concern; only Layer 2's stated
NULL assumptions; only stated leak concerns) and the summary now reports
generation vs verification tokens.

Findings worth the name (confirmed, attacker-reachable, evidence quoted):

- `cJSON_Utils.c: decode_pointer_inplace` — the JSON Pointer unescape loop
  never copies plain characters after the first `~` escape and writes the
  `~1` replacement one byte ahead (`decoded_string[1] = '/'`), so any
  path token with an escape followed by text decodes wrongly; an invalid
  escape returns silently from a void function. Logic, not memory: rated
  low. Reached from `cJSONUtils_ApplyPatches`.
- `cJSON_Utils.c: sort_object` — `sort_list` never fixes the returned
  head's `prev`, which cJSON uses as the tail pointer; delete the node the
  stale `prev` points to, then append, and `suffix_object` touches freed
  memory (ASan heap-use-after-free expected).
- `cJSON_Utils.c: decode_array_index_from_pointer` — unbounded decimal
  accumulation into `size_t` wraps for 20-digit tokens.
- Several API-misuse-only use-after-frees in `cJSON_ReplaceItemInObject*`
  (key aliases the replaced node's own string), correctly down-ranked by
  the impact assessment.

Not yet checked against upstream: whether any of these are already
reported. That check belongs to Layer 6's disclosure step.

### Ensemble benchmark (zlib CVE-2022-37434, 2026-11-01, identical binary)

| | ensemble 1 | ensemble 2 |
|---|---|---|
| vulnerable: detected / verdict / rank | yes / confirmed / 1 | yes / confirmed / 1 |
| raw → deduped points (vulnerable) | 372 → 143 | 506 → 143 |
| verified: confirmed / plausible / rejected | 37: 19 / 3 / 15 | 50: 28 / 2 / 20 |
| tokens (vulnerable + fixed) | 9.8M | 12.2M (+24%) |
| tokens (vulnerable only) | 4.4M | 6.6M (+52%) |

The second generalist run added 36% more raw points, **the same number after
dedup**, and no change in detection or rank of the target. Of its 15 extra
confirmed (function, family) pairs, 12 were API-misuse-only restatements of
one theme (a stream created by `inflateBackInit_` passed to the ordinary
`inflate*` APIs reads uninitialised `state->strm`/`mode`), one was the
already-known `INT_MIN` negation seen from another caller, and one
("inflateSync byte alignment uses a left shift") contradicts the code and
looks like a wrong confirmation. Decision: keep `discovery.ensemble` opt-in
and off by default; revisit with more cases. Side lesson: the same root
cause confirmed at eleven call sites wants **root-cause clustering across
functions** before Layer 4 spends a reproduction on each and Layer 6
writes eleven reports — planned as part of the Layer 4 intake.
Two side findings from the same runs: an unverified, low-score generalist
point counted as a "false positive" on the fixed tree under the old metric
(now a hit must be confirmed/plausible or score ≥ 0.5), and `inflate` was
being truncated in its own unit context (the model complained about "the
truncated section"); the target function now gets the whole context budget.

## Layer 4 design note (pre-implementation)

Written against README "Pipeline Layer 4 — Minimal reproduction", the
Layer 3 decision "dynamic validation moves to Layer 4", design-review items
#1 (outcomes from evidence), #2 (artifact store), #8 (network off after
setup) and #13 (sanitizer variant unvalidated), and the papers below.

### What the research says that matters here

- **SyzHarness** (patch-based kernel bug reproduction) is the closest
  published loop: synthesize a harness, run it with a per-iteration budget,
  and on failure collect *hierarchical reachability* — file, function, line —
  as a diagnostic that tells the agent which prerequisite is missing (driver
  init if the file is never reached; command codes/flags if the function is
  not; state constraints if the lines are not). Budgets grow per iteration
  (1h, 2h, 4h, 6h, 8h); an iteration is cut short if file-level reachability
  is not hit in its first 30%; the agent keeps prior-iteration context so
  the harness improves monotonically. Most reproductions land in the first
  two iterations. A crash alone is not a reproduction: a **patch-differential
  oracle** demands the failure on the vulnerable tree, its absence on the
  patched tree, and a matching trace. Their LLM-only ablation (no fuzzer)
  often failed to find the concrete *values* that trigger the bug — the
  warning that applies to us, since nGnomes integrates no fuzzer.
- **OpenAnt** stage 6: a model writes an ephemeral environment and test
  script per finding; it runs in a container with a read-only filesystem,
  512 MB, one CPU, no privilege escalation and a 120 s timeout, and must
  emit a single JSON classification. Build or runtime errors go back to the
  model for up to three retries. 75.8% of verified findings reproduced; the
  misses are dominated by timing and multi-service conditions.
- **AIxCC SoK** on reproduction pipelines (KF 4): *stateful bugs* need
  repeated executions (one challenge crashed only on the second run; the
  organizer ran 100 times, single-run verifiers threw the PoV away); the
  *wrong sanitizer* loses a class (signed overflow needs UBSan, not ASan);
  *dedup granularity* matters (distinct overflows in one function differing
  only by line were merged by function-level grouping); `#line` directives
  in amalgamated units hide the real file from sanitizer reports; and for
  hangs, agents tend to add an iteration cap instead of fixing the loop
  (a Layer 5 concern, but the reproducer must make the hang visible as a
  hang, not as "slow").

### Proposed Layer 4

Nine parts, in pipeline order. Everything that executes goes through
`Sandbox::exec`; every outcome is decided by code from parsed output.

1. **Intake and root-cause clustering.** Candidates enter in priority
   order: `confirmed` first, `plausible` only after every confirmed one has
   had its turn and budget remains. Before any container starts, candidates
   are clustered by root cause: a cheap-tier pass over (function, family,
   description, verifier evidence, reachability path) plus the static graph
   (shared innermost callee, same `SharedObject`) proposes clusters; code
   accepts a merge only when the two candidates share a callee on their
   paths *or* a touched object — the model proposes, the graph confirms. One
   reproduction per cluster; the representative is the member closest to
   the creation site (deepest shared callee), the rest inherit the result
   with `same_root_cause_as`. Motivation: zlib's `inflateBackInit_` theme
   confirmed at eleven call sites, cJSON's `ReplaceItem*` family.
   `DefectCluster { id, members, representative, rationale }` in the domain.
2. **Sanitized build, lazily validated.** Start a container from the
   Layer 1 snapshot, build the `sanitized` variant the profile already
   carries, and validate by *evidence*: compiled objects or binaries must
   contain sanitizer symbols (`__asan_init` / `__ubsan_handle_*` /
   `__tsan_init`, checked with `nm`), not a model claim. On failure run the
   existing `BuildAgent` for a short repair episode with the failure log as
   hint, then `docker commit` as `ngnomes/<name>-san:<hash>` keyed by
   (profile key, sanitizer set). The sanitizer set follows the candidate
   family (SoK): ASan+UBSan is the default variant; TSan is a separate
   variant built only when a race-family cluster is queued (ASan and TSan
   do not link together); MSan is skipped (needs an instrumented libc).
3. **Coverage in the same build.** The sanitized variant also gets
   `--coverage` (gcov-compatible on gcc and clang). After every run,
   `gcov --json-format` on the candidate file's `.gcda` yields executed
   lines; code derives `ReachabilitySignals`: file reached = any line
   executed; function reached = the function's line range has executed
   lines; lines reached = the candidate's control-flow landmarks mapped to
   line numbers inside the function body. Collected on *every* run, not
   only failures — it is cheap, it gives the agent its diagnostic each
   iteration, and the line coverage of a *successful* run is what Layer 5
   uses to check that the patch hunk is on the reproduced path. Where gcov
   is unavailable, reachability degrades to "unknown" and the sanitizer
   stack trace still gives function-level reachability on success.
4. **Reproduction container.** Fresh container per cluster from the
   sanitized snapshot: `--network none`, read-only root filesystem with a
   size-capped writable `/work`, 1 CPU, 1 GB, pids limit, no-new-privileges.
   Each run executes under `timeout` (60 s default, 10 min for the
   reproducer's own compile step). Destroyed when the cluster finishes;
   nothing from it is kept except artifacts copied out by the layer.
5. **Reproducer agent.** Main tier, step-capped, with tools: the fs trio
   (confined to the tree), `function_source`, `path_to_entry`,
   `test_examples` (existing test and fuzz-harness sources that call the
   candidate's API — entry information only, per the no-fuzzer decision),
   `write_reproducer(files)`, `run_reproducer(build, run)` and the finishing
   tool `submit_reproducer`. `run_reproducer` compiles and runs inside the
   container and returns three things decided by code: the parsed outcome
   (ASan/UBSan/TSan/LSan report grammar; `Assertion ... failed`; signal
   from the exit status 128+n; `timeout` 124/137/143 → `HangTimeout`), a
   **crash signature** (sanitizer kind + the in-tree frames `file:line`,
   with `#line`-aware mapping for amalgamated units), and the reachability
   signals. `submit_reproducer` is accepted only if the *last* run produced
   an outcome whose class matches the candidate's `expected_signal` **and**
   whose signature has a frame in the candidate's function or a callee on
   its path — the "predicted signal, not just a crash" rule, enforced the
   way `submit_build` enforces a prior validated build. A run that produces
   a different signal is kept as an `UnexpectedSignal` side finding (real
   execution evidence of some bug) and reported back to the agent.
   Reproducer forms: a C driver linked against the built library (default),
   or a script that feeds an input file to a built binary (curl, pngtest).
   Source is screened before compile: `system`, `exec*`, `fork`, `socket`,
   `connect`, `dlopen` are refused — a minimal reproducer of a library
   defect never needs them, and the scope says demonstrate, not act.
6. **Iterations, monotonic.** Up to `max_iterations` (5) agent episodes
   per cluster inside `budgets.reproduction` (20 min). Without a fuzzer the
   per-iteration "budget" is agent steps, not fuzzing time, so SyzHarness's
   increasing schedule becomes an increasing step cap (8, 12, 16, 20, 24)
   and the prior transcript is carried over compacted, not restarted. Early
   termination: if two iterations end without even file-level reachability
   the cluster is marked non-viable and the budget goes to the next one.
7. **Repetition and flakiness.** `NotReproduced` for temporal and race
   families triggers up to `repeat_runs` (3; 20 under TSan) executions
   before the iteration is judged failed. A success must repeat once; a
   signal that does not repeat is recorded as `flaky` and the reproducer
   kept with lower confidence rather than discarded.
8. **Artifact store** (design-review #2, built here because this is the
   first layer whose evidence is files): `Artifact { id: sha256, kind,
   path, created_by }`, `Store::put_artifact / artifact`, content-addressed
   under `scans/<id>/artifacts/`. Reproducer source, build log, run log,
   sanitizer report and gcov JSON are stored and referenced by id from the
   `Reproducer` record; agent transcripts likewise.
9. **Output.** `Reproducer` gains `cluster`, `signature`,
   `expected_matched`, `runs: Vec<RunRecord>`, `artifacts`, `flaky`. The
   header comment on the reproducer source is generated by code from the
   build and run commands that actually validated, never typed by the
   model. The patch-differential oracle (same reproducer on the patched
   tree: signal gone, patch hunk lines on the reproduced path, tests pass)
   is Layer 5's acceptance test and reuses parts 3–5 unchanged.

### Deviations from README, with reasons

- *One agent per candidate* → one per **root-cause cluster** (zlib: eleven
  call-site confirmations of one theme; each would cost a container and a
  20-minute budget and yield eleven reports).
- *Coverage collected when the signal is not produced within budget* →
  collected on **every run** (cheap; the successful run's line coverage is
  what ties the reproducer to patch verification, as the README itself
  wants).
- *Time budget per candidate* kept, but iterations are bounded by agent
  steps with an increasing schedule, since there is no fuzzing time to
  scale.
- Added, from the papers: sanitizer chosen per family, repetition for
  stateful bugs, signature-level dedup, `#line`-aware frame mapping,
  reproducer source screening, unexpected-signal side findings.

### Cost projection

Per cluster: ~5 iterations × ~12 steps × ~12k tokens ≈ 0.5–0.8M tokens on
the main tier. cJSON produced 41 confirmed candidates; clustering should
bring that to 15–25, so a full Layer 4 pass is 8–20M tokens — comparable
to Layer 3 and over the 20M per-scan cap together with Layers 2–3. Proposed
defaults: `reproduction.max_clusters = 10` (priority order), a per-cluster
token cap, and the scan deadline already in `LayerContext`.

### Open questions (to answer before building)

1. Coverage via gcov `--coverage` added to the sanitized variant (works on
   gcc and clang, needs `gcov` in the image) — acceptable, or clang-only
   `-fsanitize-coverage` with a tiny injected runtime?
2. Reproducer forms: C driver *and* input-file-plus-script, agent's
   choice? Both are needed across cJSON (library) and curl (binary).
3. May a reproducer enumerate a small explicit parameter set (a loop over
   sixteen sizes)? It is deterministic and bounded, not mutation-based
   fuzzing, and it answers the SyzHarness warning about concrete values —
   but it is near the no-fuzzer line, so it needs a decision.
4. Clustering with "model proposes, graph confirms" and one reproduction
   per cluster — agreed?
5. Unexpected signals: keep as side evidence only, or promote to a new
   candidate with `source = reproduction` for Layer 5/6?
6. TSan variant built lazily only for race clusters, with 20 repetitions —
   agreed, or leave races out of Layer 4 for now?
7. Container limits 1 CPU / 1 GB / 60 s per run (OpenAnt uses 512 MB and
   120 s) — fine?
8. Build the artifact store now, as part of Layer 4, rather than before?

### Decisions (answered 2026-11-01)

1. gcov `--coverage` in the sanitized variant. 2. Both reproducer forms
(C driver, input file + script). 3. Reproducers may enumerate explicit,
bounded parameter sets as often as needed — "a small targeted subset of
fuzzing behavior", deterministic, no mutation engine. 4. Clustering: model
proposes, graph confirms; one reproduction per cluster. 5. Unexpected
signals are promoted to new candidates with `source = reproduction`.
6. Lazy TSan variant for race clusters with repeated runs. 7. Limits
1 CPU / 1 GB / 60 s per run, 10 min for the reproducer compile step.
8. Artifact store built as part of Layer 4.

### As built (2026-11-01)

`crates/ngnomes-repro`, 2.1k lines, 22 unit tests + 3 layer tests on a
fixture with a scripted sandbox and a routing mock. Differences from the
note above, all small: the reproduction container is not `--read-only`
(gcov writes `.gcda` next to the objects under `/work` and the container is
disposable anyway — network off, 1 CPU / 1 GB / 256 pids, destroyed after
the cluster); iterations restart the agent with a code-generated "prior
iterations" block (last files verbatim, every run's verdict, the last
diagnostic) rather than replaying raw transcripts, which keeps provider
tool-pairing rules intact and costs less; a tiny shim object
(`__sanitizer_set_death_callback(__gcov_dump)`) is linked into C drivers
so crashing runs still flush coverage. The sanitized variant's commands are
derived from the profile (declared `sanitized` variant or the plain build
with flags in `CFLAGS`/`CXXFLAGS`/`LDFLAGS`, also injected into explicit
`-DCMAKE_C_FLAGS=`), sources are touched so the snapshot's plain objects are
rebuilt, and the result is recorded in `BuildProfile::sanitized_images`.
`--resume <scan-id> --only reproduction` (design-review #10) exists so the
layer can be run on an existing scan's candidates.

### First live run (cJSON, 2026-11-01, `--resume … --only reproduction`, 3 clusters)

Mechanics worked first time: the ASan+UBSan+`--coverage` variant built from
the Layer 1 snapshot with the derived commands (907 sanitizer symbol
references, 28 coverage notes) and was committed as
`ngnomes/cjson-address-undefined:72cb6bf1009f`; 43 candidates became 28
root-cause clusters (9 merged — the five `decode_pointer_inplace` call
sites, the `ReplaceItemInObject` pair, `cJSON_Minify`/`minify_string`,
`cJSON_Parse`/`cJSON_ParseWithLengthOpts`); three clusters ran in parallel
containers; 55 model calls, 1.2M tokens (~400k per cluster, 3 iterations).
The *verdicts*, however, exposed three gaps in the acceptance rules:

- **Driver frames gamed the place check.** For the `decode_pointer_inplace`
  logic bug the agent wrote a free-hook named `apply_patch` containing an
  `assert()` ("named after the calling path so the assertion text
  identifies it") — the frame matched the candidate's path and the run was
  accepted. The defect is real (decoded token `a~/` instead of `a/b`), but
  the acceptance was for the wrong reason, and the same trick would pass a
  non-reproduction. Fix: frames under `.ngnomes-repro/` never count as the
  predicted place; a driver-raised assertion counts only for logic-class
  candidates (input/integer/arithmetic/resource, or an
  assertion/UBSan/unknown prediction) **and** only when coverage shows the
  candidate's function executed.
- **A genuine reproduction was rejected.** For `sort_object` the agent hit
  exactly what Layer 3 predicted — `heap-use-after-free` in
  `suffix_object` after delete-then-append — but the candidate's family was
  `pointer`, whose kind table lacked use-after-free, and `suffix_object`
  (named in the description as the manifestation site) was not in the
  function's closure. Fix: dangling-pointer kinds belong to the pointer
  family; functions the candidate's own text names join the predicted
  places.
- **The target was modified to make the signal fire.** For the `size_t`
  wrap in `decode_array_index_from_pointer` (unsigned, so no UBSan signal
  exists) the agent recompiled `cJSON_Utils.c` with `-include shim.h` to
  change the type and got a signed-overflow report. Fix: `-include`,
  `-imacros`, plugins and wrappers are refused in build commands, and a
  written file that is mostly a copy of a project source is refused. The
  honest route — a driver assertion on `cJSONUtils_GetPointer(root,
  "/18446744073709551616")` returning element 0 — is what the agent tried
  in iteration 1 and is now accepted under the driver-assertion rule once
  coverage proves the function ran.

Two mechanical findings: coverage was unknown on almost every run because
`abort()` and fatal signals skip gcov's exit flush (the shim now dumps on
`SIGABRT`/`SIGSEGV`/… and `handle_abort=1` gives assertion failures an
ASan stack trace), and gcc names `.gcda` after the *object* (`b.gcda` for
`-o b.o`), so coverage is now gathered from every `.gcda` newer than a
per-run marker instead of by source name. Promotion of unexpected signals
produced six junk candidates (driver assertions, leaks from a driver that
never frees); promotion now takes only sanitizer signals raised by the
target. The layer is also resume-safe: candidates with a reproducer record
are not re-entered.

### Second and third live runs (cJSON, same three clusters, 2026-11-01)

| | run 1 | run 2 (rules fixed) | run 3 (+ coverage from file) |
|---|---|---|---|
| `sort_object` → UAF in `suffix_object` | rejected (family/place) | **reproduced**, iteration 1, repeats | reproduced, iteration 1 |
| `decode_pointer_inplace` (logic) | "accepted" via a driver frame named `apply_patch` | not accepted: coverage never showed the function | **reproduced** by driver assertion with file+function+all three landmark lines executed, iteration 1 |
| `decode_array_index_from_pointer` (size_t wrap) | "accepted" after recompiling the target with `-include shim.h` | `-include` refused; driver assertion not accepted (coverage truncated) | **reproduced** by driver assertion, landmark line 296 executed, iteration 2 |
| tokens (3 clusters) | 1.22M | 1.58M | **0.43M** |
| unexpected signals promoted | 6 (all junk) | 0 | 0 |

Run 2 found the last mechanical bug: `CommandOutput` keeps a 16 KiB tail,
and gcov JSON for `cJSON.c` is larger, so the dump was truncated and
reachability fell back to unknown; the dump now goes to a file in the
container and is read out whole. With honest rules the agent converged
faster and cheaper: the accepted reproducers are nine-line drivers that
call the public API as built (`cJSONUtils_SortObject` + delete + append;
`cJSONUtils_ApplyPatchesCaseSensitive` with `/a~1b`;
`cJSONUtils_GetPointer(root, "/18446744073709551617")`), and the header
comment carries the validated build/run commands and the observed signal.
The lesson for Layer 5: patch-differential checks must use the same
code-decided judge, and a reproducer "fixed" by a patch means the signal is
gone *and* the landmark lines still execute.

## Layer 5 design note (pre-implementation)

Written against README "Pipeline Layer 5 — Root-cause patch + tests", the
Layer 4 results above, and the papers below.

### What the research says that matters here

- **PVBench** (Patch Validation in Automated Vulnerability Repair): on 209
  cases across 20 projects, **42% of patches that pass basic validation**
  (build + PoC no longer crashes + existing tests) **fail "PoC+" tests** —
  tests derived from the PoC that assert the *correct behaviour after the
  fix* (output checking, intermediate-result checking, self checking)
  instead of merely "no crash". Of those false positives, 54% are
  **specification violations** (right location, wrong fix: over-strict
  validation, changed return semantics), 41% **incorrect root cause**
  (symptom suppressed at the crash site), 5% poor practice (UB in the fix
  itself). Over 70% of patches that pass PoC+ match the developer's
  patch. Conclusion for us: "the reproducer no longer fires" is necessary,
  not sufficient; the acceptance test must also assert the intended
  behaviour.
- **AIxCC SoK** patch pipelines: every finalist does build → PoV re-test →
  project tests; the accurate ones add **multi-PoV validation** before
  submission (a fix validated on one PoV misses variants), **LLM
  reflection** on whether the patch is superficial or easily bypassed, a
  separate **root-cause-analysis step** before synthesis, build caching for
  fast iteration, and a **minimal patch set** (one patch covering every
  PoV of a root cause). Recurrent failures: hang "fixes" that insert an
  iteration cap instead of fixing the loop; fixes of the crashing path only;
  `#line`-hidden amalgamated units patched in the wrong file; missing
  domain knowledge (verified vs self-reported lengths). Foundation agents
  alone reach 38–46% semantic incorrectness; the best systems 16–21%.
- **README / FuzzingBrain v2**: mine per-project semantics (style, test
  conventions, business logic) the way FB2 derives "directions"; fix at the
  creation site; never a check-circumvention patch; respect documented
  intent.
- **Layer 4 lesson**: outcomes decided by code; the same judge that
  accepted the reproducer must decide "mitigated", and a reproducer whose
  landmark lines no longer execute after the patch was not fixed — its path
  was deleted.

### Proposed Layer 5 (`ngnomes-patch`)

1. **Intake.** One patch per root-cause cluster whose representative has a
   reproducer with `expected_matched` (flaky ones included, noted).
   Confirmed-but-unreproduced clusters are skipped by default
   (`patch.unreproduced = false`); when enabled they are patched from
   static evidence only and labelled `static_only` throughout.
2. **Project semantics**, once per scan, cached by tree hash
   (`ProjectSemantics` record + artifact): a main-tier agent with read-only
   tools surveys style files (`.clang-format`, `.editorconfig`,
   CONTRIBUTING/HACKING), error-handling conventions as practised (return
   codes, `goto cleanup`, allocation hooks), the **test framework and how a
   test is added** (file, registration macro, runner), documented API
   contracts (headers, docs), and — when git history is present and not
   shallow — recent fix commits (`git log -p` on messages mentioning
   fix/overflow/CVE) as examples of how this project fixes bugs. Runs at
   the start of Layer 5 rather than asynchronously beside Layer 2 (see
   deviations).
3. **Root-cause analysis** (strong tier, tool-using, separate from
   synthesis as the SoK recommends): inputs are the reproducer, the
   sanitizer report with its allocation/free histories, coverage of the
   reproduced run, Layer 3's verification, object lifespan narratives,
   callers/callees. Output `RootCause { creation_site (function +
   landmarks), manifestation_site, invariant_violated, fix_strategy,
   why_not_at_manifestation }`. Code checks the named functions exist in
   the facts and refuses strategies that read as symptom suppression
   (adding a check at the manifestation site when creation ≠
   manifestation requires an explicit justification field).
4. **Patch agent** (main tier; strong tier on the final retry) in a fresh
   network-less container from the sanitized image, pristine copy of the
   tree kept for diffing. Tools: fs/grep/function source/callers/callees,
   `edit_file` (search/replace confined to inventory sources; adding a
   test file where the semantics say tests live is allowed, editing build
   files is not), `build` (incremental rebuild of the sanitized variant,
   ccache when present), `run_reproducers` (every reproducer of the cluster
   — representative, promoted side findings, confirmation variants — with
   the Layer 4 judge and coverage), `run_tests` (profile `test` commands
   compared against the recorded **baseline**: no new failures), and the
   finishing `submit_patch`, accepted only when the *last* validation
   passed. Iterations with a growing step cap and carried context, as in
   Layer 4; the suite runs at validation time, not on every build.
5. **Validation, decided by code** (`PatchValidation` extended):
   *applies* — the unified diff is applied with `patch -p1` to a **fresh**
   container from the sanitized image (not the agent's working copy);
   *compiles* — the variant rebuilds; *mitigated* — every cluster
   reproducer runs with no predicted signal **and** the reproduced run's
   landmark lines still execute (coverage; a path made dead is not a fix)
   and no *new* signal appears; *tests* — the project suite has no
   failures beyond the baseline; *behaviour* — a **PoC+ regression test**
   written by the agent in the project's test framework (or, if no
   framework was identified, as an assertion-carrying driver stored as an
   artifact) **fails on the unpatched tree and passes on the patched
   tree**; *not a circumvention* — a code screen refuses diffs that delete
   an `assert`/guard without replacement, add an iteration cap to a loop
   in a hang cluster, or touch files outside the inventory, and a
   strong-tier **reflection judge** must quote the diff and the root cause
   and answer whether the fix is at the creation site, superficial, or
   bypassable; "symptom suppression" sends the agent back with the
   critique (bounded retries).
6. **Output.** `Patch { cluster, candidate, diff, rationale, root_cause,
   regression_test, validation, judge, artifacts }`; the diff, the pristine
   and patched reproducer logs, test outputs and transcripts go to the
   artifact store. Nothing is applied to the operator's checkout; Layer 6
   reports and the operator applies.
7. **Cost projection.** RCA ~60k, patch agent 3–5 iterations ~300–600k,
   judge ~40k, plus two suite runs: ~0.5–0.8M tokens per cluster;
   `patch.max_clusters = 10` default. With Layers 2–4 the 20M scan cap
   is tight on a cJSON-sized project; raise it or lower
   `reproduction.max_clusters` for full runs.

### Deviations from README, with reasons

- *Project-semantics agent async alongside Layer 2* → run at the start of
  Layer 5. The orchestrator is sequential and its output is only consumed
  here; running it earlier buys nothing today and complicates resume.
- *Four validation criteria* → **six**: PoC+ behaviour test and
  landmark-reachability-after-patch added (PVBench: 42% of four-criteria
  passes are wrong; Layer 4: a path can be deleted).
- Added from the SoK: separate RCA step, multi-reproducer validation,
  reflection judge, build caching, one patch per root-cause cluster,
  explicit hang-cap refusal.
- No post-patch fuzzing (no fuzzer); variants come from the reproducers'
  bounded enumeration instead.

### Open questions (to answer before building)

1. **PoC+ regression test required for acceptance**, or best-effort (patch
   accepted on the other five criteria, test recorded if produced)? I
   recommend required when the semantics agent identified a test framework
   and best-effort otherwise, with the status visible in the record.
2. **Unreproduced clusters**: skip (recommended) or opt-in static-only
   patches, clearly labelled?
3. **Semantics mining from git history**: use it when the clone is not
   shallow, fall back to docs/tests/style files otherwise (the trial trees
   are depth-1 clones) — agreed? And is running it at Layer 5 start
   acceptable instead of async beside Layer 2?
4. **Circumvention policy**: hard refusal for deleted asserts/guards and
   hang iteration caps, LLM judge for everything subtler — agreed, or judge
   only?
5. **Test-suite cost**: run the full suite only at validation time (curl:
   ~8 min per run) — agreed?
6. **Scope of edits**: C/C++ sources in the inventory plus new test files
   only; no build-file or header-install changes — agreed?
7. **Delivery**: patches stay in the data dir and the report; no `--apply`
   that touches the checkout — agreed?

### Decisions (answered 2026-11-01)

1. PoC+ regression test required when a test framework is identified,
best-effort otherwise. 2. Unreproduced clusters are skipped. 3. Git history
when not shallow, docs/tests/style otherwise; semantics run at Layer 5
start. 4. Hard refusal for deleted asserts/guards and hang caps, judge for
the rest. 5. Full suite at validation time only. 6. Edits to inventory
C/C++ sources plus new test files only. 7. No `--apply`.

### As built (2026-11-01)

`crates/ngnomes-patch`, ~1.9k lines, 6 unit tests + 3 layer tests (routing
mock, scripted sandbox with sequenced answers so the regression test can
pass on the patched container and fail on the unpatched one). Against the
note: `applies` is checked by comparing each edited file's pristine
content in the fresh container with the edit base (no `patch` binary is
assumed in the image) and then writing the patched content; the diff is
generated by code from the edit base and the result. The regression test's
"fails before" check uses a second fresh container holding only the test
files, so the test is compiled by its own command (build files may not
change, so framework wiring is the agent's responsibility through that
command). Reproducer files are re-materialised from the artifact store into
every patch container, together with the coverage shim. The judge abstains
(verdict `root_cause`) when no model is available, so the code-decided
criteria alone apply; it can never accept a patch the code rejected.

### First live run (cJSON, 2026-11-01, `--only patch`, the three reproduced clusters)

All three patches accepted in their first iteration; 48 model calls,
1.0M tokens (semantics ~0.1M, then ~0.3M per cluster). The semantics
agent found the Allman/4-space style, the `goto fail` convention, NULL
tolerance of the public API, the vendored Unity framework under `tests/`
with its `<subject>_should_<behaviour>` naming and CTest wiring, and — the
tree being a depth-1 clone — took fix examples from `CHANGELOG.md`. Root
causes were placed correctly: `decode_pointer_inplace` (creation =
manifestation), `sort_list` for the use-after-free that manifests in
`suffix_object`, the accumulation loop of `decode_array_index_from_pointer`
for the wrap that manifests in `get_item_from_pointer`. The diffs:

- `decode_pointer_inplace`: `decoded_string[1] = '/'` → `[0]`, plus the
  missing `else { decoded_string[0] = string[0]; }` — byte-for-byte
  upstream cJSON's fix; Unity test
  `json_pointer_should_decode_escapes_followed_by_plain_characters`
  asserting the patched object prints as `{"a/b":10,"m~n":20,"x/yz":30}`.
- `sort_list`: walk to the real tail and set `result->prev` before
  returning — the head/tail invariant restored where the list is
  reordered, not a guard in `suffix_object`; test asserts
  `root->child->prev` is the tail after sort, delete and append.
- `decode_array_index_from_pointer`: an exact pre-multiply bound
  `parsed_index > (SIZE_MAX - digit) / 10 → return 0`; test asserts the
  2^64+1 index resolves to NULL and the patch is rejected.

All six criteria held and the judge quoted the diff lines for each
`root_cause` verdict. One hole surfaced in the records: the reproducer
re-run in the validation container picked Layer 4's *confirmation* run
(empty build command), so the driver was never compiled there, exit 127
("not found") was parsed as "no signal", and `repro_mitigated` was true
vacuously — the suite and the fails-before/passes-after regression tests
were what actually proved the fixes. Fixed: the matched run with a build
command is preferred, exit 126/127 is "could not run" (never mitigation),
and validation run logs are kept as artifacts. Re-run below.

### Second live run (cJSON, 2026-11-01, reproducer check repaired)

3 of 3 accepted again, first iteration each, 44 calls / 1.05M tokens
(semantics cached). This time the validation logs show every reproducer
compiled and executed on the patched tree, silent, with its landmark lines
still executing (`landmarks_still_reached = Some(true)`), so all six
criteria were exercised for real. The `sort_list` fix changed shape between
runs (run 1 walked to the tail before `return`; run 2 keeps the
`head->prev == tail` invariant through the split) — both at the creation
site, both accepted by the code-decided criteria and the judge, which is
the point: the oracle, not the model, decides. The regression tests landed
in `tests/misc_utils_tests.c` in the project's Unity style.

## Layer 6 design note (pre-implementation)

Written against README "Pipeline Layer 6 — Disclosure report", the Layer 4
and 5 records now available, and what the research says about reporting.

### What the research says that matters here

- **Aisle** (system over model): what maintainers actually received was "a
  detailed root-cause analysis" plus "a working, limited
  AddressSanitizer-based reproducer", with patch details on request;
  channels differed by severity (public list vs. security team); and
  surviving automated triage "does not … mean a finding is correct" — the
  top candidates were reviewed by a person before anything was sent. The
  report, then, is for a *human reviewer first* and the maintainer second,
  and its value is the evidence it carries, not its prose.
- **AIxCC SoK**: report synthesis "correlate[s] all findings into
  per-vulnerability reports"; duplicate submissions cost the most triage
  effort and "wrong linkage wastes the most"; SARIF is the interchange
  format tooling expects; bundles pair PoV, patch and assessment.
- **OpenAnt**: label the evidence level explicitly (statically verified vs.
  dynamically reproduced) rather than presenting every finding alike.
- **Scope** (README, CLAUDE.md): outcomes are triage signals; the impact
  section must not drift into capability claims ("code execution", "root
  shell") that nothing in the pipeline established.

### Proposed Layer 6 (`ngnomes-report`)

1. **Intake.** One report per root-cause cluster whose representative was
   reproduced (Layer 4) — with its patch when Layer 5 accepted one, and
   with the rejected patch attempt noted when it did not. The scan-level
   **index** also lists confirmed-but-unreproduced candidates as
   *unverified* with their static evidence, and promoted side findings,
   so nothing confirmed is silently dropped.
2. **Assembled by code, prose by the model.** The report directory is
   written from the records: `REPORT.md`, `report.json` (the structured
   record), `fix.patch`, `reproducer/` (sources with their validated
   build/run header), `tests/` (the regression test), `evidence/`
   (sanitizer report, run log, coverage summary, validation log) — every
   file a copy of an artifact, cited by id. The model (main tier) writes
   only the README's three sections — Introduction, Explanation, Impact —
   from the record, in plain language and at most a few hundred words
   total, and a title.
3. **Facts screen on the prose.** Code checks the three sections: every
   function name mentioned exists in the facts; the signal named matches
   the reproducer's; and no capability vocabulary appears (code execution,
   shell, privilege, exploit chain, weaponise …) unless the same words are
   in the candidate's own description — a violation sends the model back
   once, then the section is replaced by the code-generated summary.
4. **Severity and evidence level by code.** Severity from the observed
   signal kind, `attacker_reachable`, `api_misuse_only` and the flaky flag
   (the verifier's severity is shown as its opinion); evidence level
   `reproduced` / `reproduced, patch validated` / `statically confirmed`.
   No CVSS: nothing in the pipeline establishes exploitability.
5. **Identity.** The tree's git commit (if any), the inventory hash, the
   candidate's file and function, the sanitizer variant and the exact
   build/run commands — enough for a maintainer to reproduce without
   nGnomes.
6. **Duplicate check.** Always: a local search of CHANGELOG/NEWS and, when
   history exists, `git log` (inside the sandbox) for the function name and
   the defect's keywords, listed as "possibly already fixed/reported" with
   the matching lines. Optionally (`report.check_upstream = true`, off by
   default): a network query of the project's GitHub issues and NVD by
   function name only — the one place the pipeline would contact the
   internet with anything derived from a finding.
7. **Disclosure intent.** Reports carry `coordinated_disclosure` from the
   scope as a header ("embargoed until maintainer response; do not post
   publicly") and stay in the data dir (gitignored). A scan-level
   `INDEX.md` and a `findings.sarif` (one result per report, Layer 3
   locations, evidence level in properties) are written beside them.
8. **Cost.** One main-tier call per report plus one retry: ~20–40k tokens
   each; negligible next to Layers 3–5.

### Deviations from README, with reasons

- Three prose sections kept exactly; everything else in the report is
  *appended evidence written by code*, because that is what maintainers
  asked Aisle for and what makes a report checkable.
- Severity and evidence level are computed, not written, consistent with
  "outcomes decided by code".
- An index and SARIF are added (SoK: tooling and triage), and unverified
  candidates are listed rather than reported in full.

### Open questions (to answer before building)

1. Full reports only for reproduced clusters, with confirmed-but-unreproduced
   candidates listed as *unverified* in the index — agreed, or full reports
   for those too (clearly labelled)?
2. Upstream duplicate check: local CHANGELOG/git search always; network
   query of GitHub issues/NVD off by default and opt-in — agreed?
3. Output layout `.ngnomes/reports/<cluster>/{REPORT.md, report.json,
   fix.patch, reproducer/, tests/, evidence/}` plus `INDEX.md` and
   `findings.sarif` per scan — agreed?
4. Severity computed by code from the evidence (no CVSS) — agreed?
5. Prose by the main tier with a code facts screen (names, signal, no
   capability claims) — agreed?

### Decisions (answered 2026-11-01)

1. Full reports only for reproduced clusters; confirmed-but-unreproduced
candidates listed as unverified in the index. 2. Local CHANGELOG/git
search always; upstream GitHub/NVD query opt-in (`report.check_upstream`),
off by default. 3. Layout `.ngnomes/reports/<cluster>/…` + `INDEX.md` +
`findings.sarif`. 4. Severity by code, no CVSS. 5. Prose by the main tier
with the code facts screen. **Sections follow AISLE's advisory format**
(maintainer's preference over the README's three sections): header
(identifier, discovered by, status, CWE tags), **Description** (one block:
root cause, how it is triggered, impact, remediation summary — AISLE folds
these into the description), **Severity** (triage severity; "CVSS: not
assessed"), **Timeline**, **Affected Products** (project, commit, file,
function), **Proof of Concept** (reproducer + observed signal), **Remediation**
(patch + regression test), **Credits**, **References** (files and artifact
ids). AISLE's CNA policy lists CVE id, affected products/versions,
description + CVSS, PoC/technical details where responsible, remediation
and patch references, credit; their published advisories are short
(~350–400 words), one Description paragraph block, metadata around it.

### As built (2026-11-01)

`crates/ngnomes-report`, ~0.9k lines, 4 unit tests + 3 layer tests. The
layout is AISLE's: header, Description (model), Severity, Timeline,
Affected Products, Proof of Concept, Remediation, Possibly Already Known,
Credits, References. Severity: base from the observed signal kind
(ASan memory errors High, UBSan/TSan/signals Medium, leaks/assertions
Low), +1 for attacker-reachable (capped at High — Critical needs a
person), −1 for API-misuse-only, −1 for flaky. Identity by reading
`.git/HEAD`/refs (no execution) and a SHA-256 over the inventory. Local
duplicates from CHANGELOG/NEWS/HISTORY/release files and `.git/logs/HEAD`
by function name or two keywords. The facts screen rejects unknown
function names (identifier-like tokens followed by `(`, snake_case or
camelCase), signal words for kinds not observed, and capability terms
unless the candidate's own text already uses them; one retry with the
problems quoted, then the code-written description. The regression test
is extracted from the patch diff as the test file's hunks. Reports are
never re-written for a cluster that has one (resume-safe); the index and
SARIF are regenerated over all reports of the scan.

### First live run (cJSON, 2026-11-01, `--only report`, three reports)

Three advisories written in one pass (6 model calls, 57k tokens): the
directories, `INDEX.md` (34 unverified candidates listed) and
`findings.sarif` came out as designed, severities HIGH (use-after-free,
attacker-reachable) and MEDIUM ×2 (logic defects), evidence level
"reproduced; patch validated" on all three, the cJSON commit in Affected
Products, frames and build/run commands in the Proof of Concept. Two
defects in the layer itself: the facts screen treated the file name
`cJSON_Utils.c` and the *newly written* regression test function as
unknown functions, so every model description was refused twice and the
code-written fallback (long, concatenated) was used; and the Layer 5
record only named a regression test when it was a *new* file, so the
Unity test added to `tests/misc_utils_tests.c` was not copied into
`tests/`. Fixed: identifiers named anywhere in the record are known to the
screen and file names are skipped; edited test files count; test hunks
are extracted for every changed test file. Second run below.

### Second live run (cJSON, 2026-11-01, screen relaxed)

3 advisories, 3 model calls, 28k tokens: every description passed the
facts screen at the first attempt, and `tests/misc_utils_tests.c.patch`
landed in each directory. The prose is what the layout wants — one block
naming the function and file, the broken invariant, the trigger sequence,
the exact sanitizer frames, an impact bounded by the evidence ("Nothing
beyond the sanitizer report was demonstrated"), and what the patch and
test do. One mismatch: the third description stated "Triage severity is
low" while the code computed MEDIUM (driver-assertion base Low, +1 for
attacker-reachable); the screen now refuses prose that states a severity
or CVSS rating and the prompt says so.

## TUI design note (pre-implementation)

Written against README "Terminal UI", design-review items #2 (artifact
store — done) and #12 (observability: structured events per scan, the TUI
tails them, transcripts as artifacts), and the maintainer's goal: **real-time
transparency into what the tool is doing, looking at and producing, and the
ability to look back at every step an agent took.**

### What exists today, and the gap

- The orchestrator emits five coarse events (scan started, layer
  started/finished, finished); the CLI prints one line per layer.
- Agent transcripts are stored as artifacts only when a cluster ends; model
  calls go through the ledger (counts only); sandbox commands are not
  recorded anywhere except inside tool results.
- Nothing is observable *while* a layer runs (a 60-minute Layer 3 is a
  black box), and the retroactive view is "open `.ngnomes/scans/<id>/` and
  read JSON".

The gap is not the screen; it is that the pipeline does not narrate
itself. The TUI is the consumer of an **event stream** that has to exist
first — and that stream is also what makes a plain `--verbose` run and a
later `ngnomes inspect` possible.

### Proposed architecture

1. **Event model** (`core::events`, plain serde enum, one line per event in
   `scans/<id>/events.jsonl`, written as they happen):
   `ScanStarted/Finished`, `LayerStarted/Progress/Finished` (progress =
   "units 120/388", "verified 12/60", "cluster 2/3 iteration 2"),
   `AgentStarted/Step/Finished` (layer, agent id, task label, step n/m),
   `ToolCall` (agent, tool, args summary, result excerpt, duration,
   artifact id of the full result), `ModelCall` (tier, model, prompt/
   completion tokens, latency, artifact ids of the full prompt and
   response), `SandboxExec` (container label, command, exit, duration,
   output tail, artifact id), `ArtifactWritten` (kind, id, by whom),
   `Finding` (candidate/reproducer/patch/report created or updated, with
   id and one-line summary), `Note` (free text from a layer, e.g.
   "clustering fallback: model unavailable"). Every event carries scan id,
   timestamp, layer, and the agent/cluster ids it belongs to, so the TUI
   can filter and the "why" chain can be followed.
2. **Sink**: `LayerContext.events: Arc<dyn EventSink>` with two
   implementations composed by the orchestrator — a JSONL writer (always,
   the retroactive record) and a `tokio::sync::broadcast` channel (the live
   feed). Instrumentation points: `complete_tier` (model calls),
   `AgentLoop` (an optional observer hook for steps and tool calls), a
   `TracingSandbox` decorator around every sandbox the provider hands out
   (commands), the store (artifacts/findings via a thin wrapper), and
   explicit `ctx.progress(..)` calls in the layers' loops.
3. **Full model I/O as artifacts**: prompts and responses are stored
   content-addressed (system prompts dedupe to one copy each; a cJSON scan
   is ~17M tokens ≈ 60–80 MB of text) and referenced from `ModelCall`
   events, so the TUI can show *exactly* what the model saw and said.
   Secret-looking strings are redacted before storage (the same patterns
   as the file tools).
4. **Plain CLI first**: `--verbose` renders the live stream as indented
   lines (tool calls under their agent, command tails, token counters);
   `--events` emits the raw JSONL to stdout for piping. This is the
   transparency goal met without a screen, and it is what the TUI will be
   tested against.
5. **TUI** (`ngnomes-tui`, ratatui + crossterm, in-process): runs the
   orchestrator on a tokio task and subscribes to the broadcast channel;
   also opens on a finished or externally running scan by tailing
   `events.jsonl` and reading the store (`ngnomes inspect <scan-id>`,
   `ngnomes watch <scan-id>`).

### Views (suggested feature set)

- **Pipeline** — the six layers as a vertical track with status, elapsed vs
  budget, progress bars from `LayerProgress`, tokens per layer and tier,
  the per-scan cap as a gauge, and an ETA from the layer's own rate.
- **Agents** — one row per live agent (layer, label such as
  "verify: inflate / spatial" or "reproduce: cluster 2", step n/m, current
  tool, tokens); select one to open its **transcript pane**, updating as it
  runs: prompt, the model's text, each tool call with its arguments and
  the result as the model saw it (untrusted-data framing visible), the
  finishing value. Prior iterations of the same cluster are tabs.
- **Sandbox** — every command executed, grouped by container (build,
  variant build, reproduction cluster N, patch cluster N, validation):
  command, exit code, duration, output tail; the full output opens in a
  pager. Filters: failures only, timeouts, by container.
- **Model calls** — a table of calls (time, layer, tier, model, tokens,
  latency, agent); select to read the full prompt and response side by
  side. Totals and rate per tier; the cheap/main/strong split as a bar.
- **Findings** — candidates by priority with family, verdict, score,
  reproduction and patch status; select to walk the **evidence chain**:
  the generalist/specialist call that produced the point → the verifier
  transcript and its quoted evidence → the cluster → each reproduction
  run (command, outcome, signature, coverage diagnostic, output) → the
  patch (diff, validation record, judge verdict, transcript) → the report
  directory. Every hop is a stored artifact, so this view works
  identically live and retroactively.
- **Artifacts** — browser by kind (reproducer sources, logs, reports,
  coverage, transcripts, diffs) with a content pager and "copy path".
- **Timeline / replay** — the event stream as a scrubbable timeline:
  jump to a layer boundary or a finding, step forward/backward through
  events, "what was running at 14:32?"; search across events and
  transcripts (function name, tool name, error text).
- **Scan setup** — target directory navigator with subtree selection
  (targeted scan, README), a **subsystem picker** populated from Layer 2's
  subsystems of the last scan of that tree, operator hints, authorization
  basis, provider/model/tier choice; `--resume`/`--only` as a menu.
- **Config** — every setting with its default, description and current
  value, edited in place and written to the project config (keys never;
  only the env-var name), plus TUI settings (theme, verbosity, which panes).
- **Controls** — cancel (graceful: layers persist partial results and the
  audit record closes), skip the current cluster, pause before the next
  layer, open the report directory; no outcome selection or PoC crafting
  (scope).

### Deviations / notes against README

- README asks for the TUI to be *the* entry point; keeping the plain CLI
  as a first-class mode (CI, scripted trials, `--events` for piping) and
  making the TUI a view over the same stream rather than a different code
  path. Reason: the bench and trials are scripts.
- Model selection "via OpenRouter": already broader (any provider, Claude
  Code); the TUI exposes the same provider list.

### Open questions (to answer before building)

1. **Phase 1 first** — instrument the pipeline (events + artifacts of
   full model I/O + `--verbose`/`--events` in the plain CLI) and prove the
   transparency on a live cJSON run *before* writing any screen? Then the
   TUI as phase 2, inspect/replay as phase 3, scan setup + config editor
   as phase 4.
2. **Full prompts and responses stored by default** (disk: tens of MB per
   large scan, deduped) or opt-in (`observability.store_model_io`)? I
   recommend on by default — it is the "exactly what the model saw" view.
3. **ratatui + crossterm**, in-process scan plus `inspect`/`watch` on the
   persisted stream — agreed?
4. **Controls**: cancel and skip-cluster now; pause-between-layers and live
   parallelism changes later — agreed?
5. **Redaction**: secret-looking strings redacted in stored prompts,
   command output and the screen (default on; can't be turned off for
   stored artifacts) — agreed?

### Decisions (answered 2026-11-01)

1. Phase 1 (instrumentation, `--verbose`/`--events`) first, then the TUI,
inspect/replay, scan setup + config editor. 2. Full model I/O stored by
default (gzip, redacted, content-addressed, capped by
`observability.max_model_io_mb`). 3. ratatui + crossterm in-process, plus
`inspect`/`watch` on the persisted stream. 4. Cancel and skip-cluster
first. 5. Redaction always on for stored artifacts.

### Phase 1 as built (2026-11-01)

`core::events` (14 event kinds, `ScanEvent` with scan/layer/agent/cluster
tags and a sequence number), `core::redact`, `ObservabilityConfig`;
`Store::append_event/events` and `put_artifact_enc` (gzip encoding);
`AgentObserver` in the agent loop (start, step, tool, finish);
orchestrator `Emitter`, `StoreSink` (always), `BroadcastSink` (live),
`TracingProvider`/`TracingSandbox` (every command, redacted tail, full
output as artifact), `AgentEvents`, `LedgeredLlm` moved here and used by
every agent including Layer 1's; `LayerContext::complete` stores the
rendered conversation and the response as gzip artifacts under the cap and
emits `ModelCall`; `AgentPool::with_progress` feeds `LayerProgress` from
every fan-out; layers emit `Finding` for verified candidates, clusters,
reproducers, patches and reports and run cluster work under tagged
contexts. CLI `--verbose` renders one line per event; `--events` prints
the JSON lines. Measured: 10,000 events appended to `events.jsonl` in
311 ms (31 µs each, 263 B per event); the live trial numbers are below.

### Measured on the live run (cJSON, `--only reproduction --verbose`, 2026-11-01)

Three clusters reproduced (3 of 3, as before), 26 model calls, 509k
tokens, 181 s wall clock. The stream: 169 events, 81 KB in
`events.jsonl` (model_call 26, sandbox_exec 61, tool_call 24, agent_step
25, finding 12, progress 3, notes 6). Full model I/O for all 26 calls:
123 KiB of gzip prompts + 6 KiB of responses — about 2 MB of raw prompt
text, compressed and deduplicated across the shared context, so roughly
0.25 bytes per prompt token on disk. The data directory grew from 13 MB
to 15 MB, and most of that growth is the coverage dumps the layer already
stored (2.8 MB), not the instrumentation. Nothing in the timing is
attributable to events: 169 emissions at ~31 µs each is 5 ms against
181 s. The `--verbose` stream shows, live, each cluster's agent starting,
every tool call with its arguments and first result line, each sandbox
command with exit status and output tail, each model call with tier,
tokens and latency, and the findings as they are stored.

### Phase 2 as built (2026-11-01)

`crates/ngnomes-tui` (~0.9k lines, 3 tests): `state::App` folds the
stream (ring of 50k events; layers, agents with their event indices,
commands, model calls, findings, token totals), `ui::draw` renders header
+ budget gauge, tabs, list and detail pane, `app::Session` runs the loop
over `Source::Live` (broadcast receiver), `Source::Watch` (re-read the
store's `events.jsonl`) or `Source::Inspect`. Operator controls are a
`Control` shared by the orchestrator and every `LayerContext`: cancel
makes `fraction_elapsed()` read 1.0 so every deadline check stops new
work, the runner closes the record as `ScanStatus::Cancelled`; skip is a
per-cluster set that the reproduction and patch loops check between
iterations. The CLI's `--tui` runs the orchestrator on the runtime and the
UI on the main thread; `inspect`/`watch` open the store before the
authorization gate. Smoke-tested in a pseudo-terminal (`script` with
`stty cols 160 rows 45`): the Completed cJSON scan opens on the Pipeline
view, the Agents view lists the reproduction agents, and `Enter` on a model
call shows the gunzipped prompt.

### Phases 3–4 as built (2026-11-01)

**Operator guidance and pause.** `Control` gained notes with a `Target`
(scan, layer, cluster, agent), `pause`/`resume`, and hooks that turn posts
and pauses into `Guidance`/`Paused` events. `AgentLoop` gained a
`Steering` hook consulted before every model turn: it waits while paused
and returns undelivered notes, injected as `[Operator guidance] …` user
messages (each note once per agent). `LayerContext::complete` waits while
paused and appends scan/layer/cluster notes to tool-less (non-agent)
requests. Delivery is at the next turn, never mid tool-call; the choice
was *concurrent by default, pause when wanted*. A watcher tails
`scans/<id>/guidance.txt` for scripted runs. Layer 6 lists the notes that
applied to a cluster. Live trial on cJSON (`--only reproduction`, notes
posted through the file 45 s in): both became events, 20 of 25 stored
prompts carried them, 5 transcripts show the injected message, all three
clusters reproduced as before.

**Replay.** The UI keeps every event in `all` and folds `all[..cutoff]`
into the views; scrubbing rebuilds the derived state (sub-millisecond for
the thousands of events a scan produces); events arriving during replay
are kept and folded when replay ends.

**Setup and config.** `setup` is a pure form model (directory browser with
hidden entries skipped, subsystem picker fed from the last scan's
`subsystems`, hints, basis, provider cycle, model) with a `setup_ui` loop;
the CLI opens it for `--tui` without `--authorized` and starts the scan
from its result. `config_view` flattens `Config::to_toml()` through the
TOML table (arrays inline, nested tables as `[a.b]`), edits one value at a
time, validates by parsing the whole document, writes
`.ngnomes/config.toml`; API keys are not part of the config and so cannot
be written.

## Clang-backed facts (design review #5, built 2026-11-01)

`ngnomes-analysis::clang`: the compile database's entries become
`clang -fsyntax-only -Xclang -ast-dump=json` invocations (compiler, `-o`,
`-c`, warnings, sanitizer/coverage flags stripped; includes, defines and
standards kept), run inside the build image so headers resolve the way
the real build sees them. The JSON is walked in document order because
clang only prints `loc.file` when it changes; definitions are
`FunctionDecl`s with a `CompoundStmt`, callees the first `DeclRefExpr`
under a `CallExpr`. Merge rules: a definition tree-sitter already has gets
the missing callees, `compiled = true` and `static` if clang says so; a
definition tree-sitter lacks is added with its body hashed from the
source lines. The pass is time-boxed (`context.clang_timeout_secs`, and
35% of the layer deadline) and reports "clang not present in the build
image" when the image has no clang — the build agent does not install it
unless the project needs it, so operators who want the pass pick an image
with clang or add it to the profile's setup. While wiring this in, the
entry-point pass was found to receive header declarations through a
thread-local; running extraction under `spawn_blocking` silently dropped
public-API entry points (4 → 2 on the fixture). Declarations now travel on
`Facts`.

**Measured on cJSON** (facts-only Layer 2 run with clang added to the
build image): 27 of 27 compiled files in 19 s; tree-sitter already had
every definition (+0 functions) but clang added **309 call edges** (1,514
→ 1,823) and raised entry-reachable functions from 179 to 190 — edges
hidden behind macros and function-like wrappers that the generalist and
the verifier now see. On zlib-style trees (K&R, `OF(())`) the definition
gain will matter too.

### Bench: zlib CVE-2016-9843 (2026-11-01) — a recorded miss

Fix commit resolved by message, both trees scanned (4.1M tokens), no
detection on either tree. The defect — `crc32_big` pre-decrements the
word pointer before the first access, forming an address before the
buffer — is undefined behaviour without a dereference: no sanitizer
reports it, and the generalist/pointer prompts were written around
sanitizer-visible outcomes. The pointer-family guidance now names
out-of-bounds pointer *formation* (pre-decrement idioms in unrolled
`DO1`-style macros) as a pattern; the case stays in the bench to measure
that change. Side note: both trees carry a confirmed `crc32_combine` /
`gf2_matrix_times` read past the 32-entry operator array when `crc1` has
bits above 31 — real, but reachable only through API misuse with wide
`uLong` values, and not the target.

## Second project end to end: zlib inflate subsystem (2026-11-01)

`ngnomes ~/.cache/ngnomes-trials/zlib --targeted inflate.c inftrees.c
inffast.c …` through all seven layers: 48 min, 512 model calls, 8.9M
tokens. Layer 1 warm-started from the earlier full profile and validated
a subset build (`zlib` target); Layer 2 annotated 26 functions; Layer 3
confirmed 8 of 21 verified points; Layer 4 reproduced 3 of 3 clusters
(the `inflateMark` sentinel collision by driver assertion with the
function and landmark lines covered; NULL `gz_header` and NULL `next_in`
dereferences under ASan); Layer 5 accepted 1 of 3 patches; Layer 6 wrote
three advisories. The two rejected patches were rejected for the right
reasons: the `inflateMark` fix changed the documented return value in
`zlib.h` and the judge called it a specification violation; the
`inflateSync` NULL check left the cluster's heap-overflow reproducer firing
(`repro_mitigated = false`). Most confirmed findings are API-misuse-only
(NULL header/next_in, Back-API streams passed to the ordinary API), which
the reports label as such.

Three defects in nGnomes itself: (1) the report screen matched `rce`
inside "source"/"enforced"/"resource" and refused two descriptions —
capability terms now match on word boundaries; (2) a UBSan null-pointer
report at the candidate's own function was promoted as a second finding
of the ASan SEGV it duplicated — same function + same family is no longer
promoted; (3) with a *subset* build the test baseline is `ctest` failing
on unbuilt targets (exit 8), so Layer 5's "no regression" comparison was
vacuous — recorded as an open item: targeted scans should build the full
tree in the patch container (or at least the test targets) before
validating.
