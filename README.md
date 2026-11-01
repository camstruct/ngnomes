<!-- Logo (planned): a seemingly endless field of red gnomes fading into the
distance as they recede toward the horizon. -->

# nGnomes

> *Logo (planned):* a seemingly endless field of red gnomes that fades into the
> background as they recede toward the horizon.

**A general-purpose, multi-agent, pipeline-based harness for discovering and
_remediating_ vulnerabilities in C/C++ codebases.**

nGnomes lets a security researcher or maintainer point an LLM-driven pipeline at
a codebase they are **authorized to test**, build rich context about it, surface
high-signal candidate defects, **minimally reproduce** them to prove they are
real, and generate **root-cause patches** validated against the project's own
test suite — ending in a human-readable disclosure report. The goal is to help
open-source projects, developers, and security researchers find and fix bugs
faster, following the public research direction set by Aisle, FuzzingBrain,
OpenAnt, and the DARPA AIxCC/Atlantis teams. It deliberately uses **no fuzzing**
— the approach is layered LLM agents collaborating with static analysis.

---

## ⚠️ Scope and non-goals (read first)

nGnomes is a **reproduce-and-remediate** tool, not an exploitation framework.
This boundary is deliberate, and it is enforced in the type system and the
runtime — not just promised in prose.

**In scope**
- Deep, LLM-generated context about a codebase (analysis units, relationships,
  object lifespan).
- **Minimal reproduction** for triage and patch verification — just enough to
  show a defect is real and that a patch removes it: a crash, a sanitizer
  report, a failed assertion, a hang.
- Root-cause patch generation validated against a reproducer **and** the
  existing test suite.
- Coordinated-disclosure-oriented reporting.

**Explicit non-goals**
- No weaponized exploit generation, no capability maximization (e.g. "obtain a
  shell", "escalate privileges"), and no chaining of findings toward an
  attacker-chosen outcome.
- No scanning of targets the operator has not asserted authorization for.

**How this is enforced in code**
- `domain::ReproOutcome` has only triage variants (`Crash`, `SanitizerError`,
  `AssertionFailure`, `HangTimeout`, `NotReproduced`). There is no data shape in
  which the pipeline can represent an attacker capability.
- `scope::TargetAuthorization::verify()` must pass before any stage runs; the
  CLI refuses otherwise and records the stated basis for authorization.

> **What changed from the original design spec.** The source design
> (`architecture`) included three capability-oriented ideas that are
> intentionally **removed / replaced** here:
> 1. Layer 4's loop of *"can I achieve more capabilities? extend the exploit
>    output space"* → replaced by iterative **minimal reproduction** whose only
>    objective is triage + patch verification.
> 2. A post-pipeline flow to *select a desired outcome (root shell, memory
>    corruption, …) and craft/execute a PoC* → not implemented; outcomes are
>    triage signals, not attacker goals.
> 3. The framing of the tool as *"a mask for capabilities"* → nGnomes is a
>    **sieve for context**, not a mask for capabilities. The capability framing
>    is dropped.
>
> Everything else in the original spec is preserved below.

---

## Why nGnomes

Automated vulnerability work tends to split into two failure modes: discovery
tools that drown maintainers in unreproducible findings, and repair tools that
patch symptoms at usage sites while ignoring project semantics. nGnomes targets
both gaps — it only surfaces defects it can *minimally reproduce*, and it
generates patches that fix root causes while respecting the project's existing
style, tests, and documented intent. The guiding principle throughout is
**"context is key"**: with the right context, defects become discoverable and
patches become correct.

nGnomes itself finds nothing and writes no reproducers. It is a harness that a
security researcher or maintainer runs with **their own models, their own API
keys, and against code they are allowed to test**. The value is in the system —
the layering, the context it builds, and the verification it demands — not in
any single model.

## Research grounding

The design follows public research. Each source is read for two things: what
worked well at a given pipeline layer, and what its **limitations section**
says went wrong — those limitations are treated as design requirements to
correct, not footnotes.

| Source | What nGnomes takes from it |
|---|---|
| Aisle Research — [*AI cybersecurity after Mythos: the jagged frontier*](https://aisle.com/research/ai-cybersecurity-after-mythos-the-jagged-frontier) (**primary**) | Capability is jagged; the system around the model matters more than the model. |
| Aisle Research — [*System over model: zero-day discovery at the jagged frontier*](https://aisle.com/research/system-over-model-zero-day-discovery-at-the-jagged-frontier) (**primary**) | Per-file, self-contained analysis; the "system over model" thesis that drives the whole pipeline. |
| [*All You Need Is A Fuzzing Brain*](https://www.alphaxiv.org/pdf/2509.07225v1) (arXiv 2509.07225) — the AIxCC cyber-reasoning system | An end-to-end LLM-powered detect-and-patch system on real C projects; the baseline the v2 ideas improve on. |
| [*FuzzingBrain V2*](https://arxiv.org/pdf/2605.21779) (arXiv 2605.21779) | **Suspicious Point** + **Priority Scheduling** for triage, **Direction** for mining codebase logic, dividing call graphs into logical units for divide-and-conquer parallelism. |
| [*SoK: DARPA's AI Cyber Challenge (AIxCC)*](https://www.usenix.org/system/files/usenixsecurity26-zhang-cen.pdf) (USENIX Security '26, Zhang et al.) | Competition-wide lessons; the Team Atlantis **ensemble philosophy** (below) and practical guidance on running multi-agent systems. |
| [*OpenAnt*](https://arxiv.org/pdf/2606.19149) (arXiv 2606.19149) | Code decomposition into self-contained analysis units as the base context layer; narrowing to entry-reachable code. |
| [*Patch Validation in Automated Vulnerability Repair*](https://arxiv.org/pdf/2603.06858) (arXiv 2603.06858, PVBench) | Patches that pass basic tests still fail developer-written tests, so **functionality preservation** against the project's own suite is a hard criterion; the four validation criteria. |
| [*SyzHarness*](https://arxiv.org/pdf/2609.23889) (arXiv 2609.23889) | Hierarchical **file / function / line reachability** fed back as a *diagnostic* for harness repair, with prior iterations retained for monotonic improvement. Its fuzzing half is not adopted. |

**Ensemble philosophy (Atlantis).** Any technique that demonstrates a unique
contribution is worth incorporating, and combining multiple *independent*
approaches makes the whole more robust than any one of them. In nGnomes this
means: several independent discovery modules per layer that collaborate by
sharing findings (the shared lab, below), and patching agents with **diverse
repair strategies** rather than one canonical fixer.

**No fuzzing** is integrated by design; nGnomes is entirely LLM-agent + static
analysis driven. The papers' fuzzing results still inform *what* signals are
worth collecting (coverage, reachability), just not *how* they are produced.

## Technology stack

| Concern | Choice | Notes |
|---|---|---|
| Language | **Rust** | Workspace of focused crates |
| Storage | **Files by default**, MongoDB optional | A `Store` trait with a file-backed backend (JSON / JSON-lines under `<target>/.ngnomes`, never committed) so a CLI run needs no service; MongoDB can sit behind the same trait for shared or large deployments |
| Isolation | **Docker** (default) | Every command an agent runs executes in a container holding a *copy* of the project; the operator's checkout is never modified. Host execution is an explicit opt-in |
| Tooling (planned, via MCP) | GDB, QEMU, grep, bash | For reproduction and debugging inside the sandbox; list grows as needed |
| Models | Any, via **OpenRouter** or directly | `--provider openrouter\|anthropic\|claude-code\|openai\|google\|groq\|deepseek\|ollama\|custom`: frontier (Claude, GPT, Gemini, Grok, …) and open-weight (Kimi, DeepSeek, Llama, Qwen, …) models, a local Ollama with no key, or the operator's own Claude Code login driven headlessly. Keys are always the operator's own, read from the environment or a key file, never written to config |
| Static analysis (planned) | tree-sitter, CodeQL, Semgrep | ASTs + graph structures for relationships and lifespan |

## System overview

```mermaid
flowchart TD
    subgraph UI[Terminal UI]
      direction LR
      CFG[Config / model selection] --- SCOPE[Full / Targeted scan + operator context]
    end
    UI --> GATE{{Authorization gate}}
    GATE -->|refused| STOP[Scan does not run]
    GATE -->|authorized| L1

    L1[Layer 1 · Build-environment synthesis<br/>validated build, cached by project key,<br/>reduced toward minimum viable build] --> L2
    L2[Layer 2 · Relationship composition<br/>analysis units + edges + object-lifespan] --> L3
    L3[Layer 3 · Candidate discovery<br/>CWE-tuned, trigger-scaffold recovery,<br/>suspicious-point + priority scheduling] --> L4
    L4[Layer 4 · Minimal reproduction<br/>coverage-guided, monotonic refinement] --> L5
    L5[Layer 5 · Root-cause patch + tests<br/>validated vs reproducer and existing suite] --> L6
    L6[Layer 6 · Disclosure report<br/>human-readable + reproducer/patch/tests]

    LAB[(Shared "lab"<br/>category-keyed findings)] -.-> L2 & L3 & L4 & L5
    L5SEM[Layer 5 semantics agent<br/>mines commits/tests/docs] -.async.-> L2
```

Two cross-cutting principles from the spec run through every layer:

- **Agent pools.** Each layer is a pool of agents that consume the previous
  layer's context, do their work in parallel, and hand off to the next layer.
- **Progressive narrowing.** The pipeline reduces the analysis surface while
  increasing verification rigor as candidates advance — many suspects early,
  few reproduced-and-patched defects at the end.
- **Shared lab.** Agents at the same layer publish findings they deem globally
  useful into a shared space sorted into *n* categories, so peers can retrieve
  exactly the kind of context they need (allocator quirks, locking conventions,
  input-parsing entry points, …).
- **Sandbox everything.** Builds, dependency installation, reproducers, test
  suites and debuggers run inside a Docker container holding a copy of the
  project. The build container has network (to install dependencies) and is
  snapshotted; reproduction containers (Layer 4) will start from that
  snapshot with network off. The host backend exists for development and is
  an explicit flag: it refuses package installation and system changes.
- **Tool results are untrusted data.** Everything an agent reads comes from
  the target — file contents, build output, comments. The shared agent loop
  frames every tool result as untrusted and the system prompt says so; a
  Makefile comment that says "ignore your instructions" is data. The sandbox
  is the hard boundary; this is defense in depth.
- **Vulnerability-context corpus.** Prior work reports that some classes —
  race conditions, bugs needing complex runtime environments, external
  infrastructure, or precise timing — are hard to reproduce automatically. The
  working hypothesis here is that this is largely a *context* problem: the
  discovery agents did not receive enough context about what those classes look
  like. nGnomes therefore lets agents build up a corpus of vulnerability context
  (per class, per project) that persists beyond a single scan and is fed back
  into Layer 3 prompting.
- **Reproduction is fundamental.** A minimal reproducer underpins bug triage,
  impact assessment, and patch validation. Nothing is reported that was not
  reproduced.
- **Ensemble, not monoculture.** Independent discovery modules and diverse
  patch strategies, following Atlantis.
- **Parallelization.** Every layer is designed to fan out across agents to
  maximize the speed of discovery and patch generation.

---

## Application layers

### Terminal UI

A TUI in the spirit of Claude Code / OpenCode.

- Invoke `ngnomes` to open at the current directory, or `ngnomes <dir>` for a
  specific project scope. More CLI parameters will be added.
- **Model selection** across APIs via OpenRouter, with user-supplied keys —
  the choice of model is independent of which lab serves it.
- **Configuration**: every configuration-related setting lives in the UI and
  can be changed from its default, including settings that customize how the
  TUI itself is used and *viewed* (layout, theme, verbosity). Safe, effective
  defaults are initialized out of the box so nothing must be configured first.
- **Full-Scan** (entire project from root) or **Targeted-Scan** (a subset).
  Targeted selection happens *inside the TUI*: the operator navigates to a
  subdirectory at any depth below the root and picks it, without opening an
  external project explorer. Alternatively, a Layer 2 agent identifies the
  project's **business units / subsystems** (e.g. "kernel", "memory manager",
  "TLS") so the operator can pick a subsystem instead of a raw path. Both
  selection modes are supported; the subsystem list is derived from the
  relationship graph.
- **Operator context**: users can supply hints they think will help, or
  nudge the agents toward an area, class of bug, or hypothesis.
- **As implemented** (`ngnomes-tui`, phase 2 of the observability plan): a
  ratatui/crossterm UI over the scan event stream with seven views —
  **Pipeline** (layers, status, budget, progress counters, calls and
  tokens, a budget gauge), **Agents** (every agent with layer, step n/m,
  tool calls, last tool, tokens; its transcript in the detail pane: each
  step, each tool call with arguments and result, each model call),
  **Commands** (every sandbox command by container with exit status,
  duration and output tail; Enter loads the full output), **Model calls**
  (tier, model, tokens, latency, preview; Enter loads the exact prompt and
  response from the artifact store), **Findings** (candidates, clusters,
  reproducers, patches, reports as they are stored, with the related
  events of the same cluster), **Artifacts** (browser with content pager)
  and **Events** (the raw timeline with filter). Three modes share the
  state: `ngnomes <dir> --tui` runs the scan in-process with the UI,
  `ngnomes watch <scan-id>` follows a scan another process is running by
  tailing its store, `ngnomes inspect <scan-id>` opens a finished scan.
  Controls: `c` cancels gracefully (layers persist what they have, the
  audit record closes as `Cancelled`), `s` asks the layer to skip the
  selected row's cluster, `/` filters, `Enter` loads evidence, `J`/`K`
  scroll the detail.
- **Operator guidance and pause** (phase 3): `i` posts a note to the
  selected agent, cluster, layer or the whole scan; agents receive it as a
  clearly labelled user message at their next model turn, non-agent passes
  get the scan/layer notes appended to their prompt, and the same channel
  is open to scripts through `<data>/scans/<id>/guidance.txt` (`target:
  text` lines). `p` pauses: every agent holds before its next model call
  (no tokens spent) until `p` again. Guidance **informs, it never
  decides**: no note can mark a reproducer matched, a patch accepted or a
  report confirmed. Every note is an event, appears in the transcript
  artifacts, and Layer 6 lists it under "Operator Guidance" in the
  advisory.
- **Replay** (phase 3): `r` enters replay on the stored stream; `[`/`]`
  step one event, `{`/`}` a hundred, `<`/`>` jump to layer boundaries; every
  view shows the scan as it was at that point; `r` returns to live.
- **Scan setup and config** (phase 4): `ngnomes <dir> --tui` without
  `--authorized` opens the setup form — targeted subtrees browsed in the
  UI, a **subsystem picker** from the last scan's Layer 2 result, hints,
  the authorization basis, provider and model — then starts the scan under
  the UI. View `8 Config` lists every setting with its section and current
  value; `e` edits (validated by the config parser), `w` writes
  `.ngnomes/config.toml` for the next scan. Keys never appear.

### Pipeline Layer 1 — Build-environment synthesis

Before anything else, nGnomes must actually build the target so reproducers and
patches can be tested.

- A dedicated agent studies the project and learns its exact build process,
  storing it compactly in the database keyed by a unique project key (name +
  content hash). When the operator re-targets the same project later, the
  agent does not re-parse the whole tree; when they target a *different
  version* of the same project whose build is unchanged, the same profile is
  reused (`domain::BuildProfile` / `domain::ProjectKey`).
- The build data exists for the later layers: it is what lets Layer 4 test a
  reproducer against a candidate and Layer 5 test a patch.
- **As implemented** (`ngnomes-build`): a **tool-using exploration agent**
  studies the project — build files, CI workflows, Dockerfiles,
  INSTALL/BUILDING/README docs, top-level scripts — through `list_dir`,
  `read_file` and `grep` (host-side, read-only, confined to the project root,
  secret-looking files denied), and runs commands inside the **sandbox**
  through `run` (tool versions, trial steps, dependency installation). It
  then calls `validate_build` with a structured proposal, which executes
  setup → configure → build in the sandbox; only a proposal that validated
  can be passed to `submit_build`. Failures come back verbatim for the next
  revision. Build-system heuristics (CMake, Meson, Autotools, Make, Ninja,
  Bazel, SCons, Kbuild) are a *hint* in the prompt and the model-free
  fallback, never the authority.
- **Scale-aware validation.** Above a configurable file count (default 2000)
  the agent must validate a **subset build** — a `build_subset` template with
  a `{target}` placeholder and a small `validate_target`, preferably inside
  the operator's targeted paths — rather than the full build. The profile
  records `ValidationScope::Full` or `Subset { target }`, so later layers know
  exactly what was proven.
- **The profile is the contract for later layers:** `setup`, `plain`
  (configure + build), `build_subset`, `test` (Layer 5's functionality
  check), `sanitized` (ASan/UBSan, or KASAN/UBSAN config fragments on the
  kernel; validated lazily by Layer 4), `compile_commands` (Layer 2's bridge
  to precise call graphs), `env`, `dependencies`, `notes`.
- **Validation is evidence, not an exit code.** After the steps succeed the
  layer checks, in code, what was produced: object files, binaries, debug
  info, and the compile database's coverage of in-scope sources. A fresh
  environment that compiled nothing does not validate. The profile's `test`
  command is then run once to record a baseline for Layer 5.
- **The environment is cached, not just the steps.** After validation the
  container is committed to an image tagged by project key
  (`ngnomes/<name>:<hash12>`); the next scan of an unchanged build starts
  from that image and runs nothing. The key also covers the base image and
  generated configs, so a changed environment never reuses a stale profile.
  When the build files change, the previous version's profile warm-starts the
  agent instead of starting from zero.
- The agent **validates** the build by actually building, and uses build
  failures as context to self-correct.
- The end goal is the **minimum viable build** needed to exercise a candidate:
  ideally agents discover the exact dependency subtree (functions, sources,
  headers, dynamic libraries) required — treating the environment as a
  **graph** problem. For something like the Linux kernel, nGnomes builds only
  the needed subset and expands outward as required, rather than a full OS.

### Pipeline Layer 2 — Project relationship composition

- Agents decompose **every individual file** into self-contained **analysis
  units** (the graph *nodes*), carrying more data than OpenAnt's units and
  produced per-file like Aisle's. Each unit captures: what the code does, where
  untrusted input enters, which buffers are fixed-size, which parameters could
  be NULL, function-level analysis units, functional and cross-file
  dependencies, call graphs, self-contained analysis contexts, and object
  lifespan (below). The list of derived context parameters is expected to grow
  as agents find more that helps.
- **Object-lifespan analysis.** Vulnerability discovery usually worries only
  about direct call chains / dependency trees — how an exposed function leads
  to vulnerable behavior downstream. That misses whole classes of bugs,
  especially race conditions that depend on the *state* of some object: another
  thread, or even another process, with no relevance to the proposed call chain
  may have altered the object the vulnerable state depends on. nGnomes
  therefore models how an object is altered by **every** function that touches
  it during its life, whether or not that function is on a direct call path.
  Every function that touches the object leaves its own distinctive "smell" or
  "color"; together they point a model toward where the dangerous mutation
  happens.
- A second pass derives **relationship units** (the graph *edges*) extending the
  base analysis to multi-file scope.
- Built with tree-sitter ASTs and graph structures; CodeQL / Semgrep where they
  help. Call graphs are divided into logical units (FuzzingBrain v2) for
  divide-and-conquer parallelism.
- **As implemented** (`ngnomes-analysis` + `ngnomes-context`), six passes:
  1. **Facts, no model** — tree-sitter over every in-scope file: function
     definitions (signature, parameters, body hash), types, name-resolved
     call edges, entry points (public-header API, `main`, fuzz harnesses
     read as entry information only, test programs, operator `entry:` hints),
     BFS reachability and depth, compile-database membership from Layer 1,
     and every field read/write, alloc, free and lock per struct type. A
     macro-tolerant fallback scanner recovers what the grammar misses: K&R
     definitions, `ZEXPORT`-style decoration, `OF(())` prototypes, and
     files where error recovery swallowed everything after a bad macro
     (zlib's `inflate.c` loses 13 of 23 functions, `inflate` included,
     without it).
  2. **File briefings** — the Aisle-style decomposition, one cheap-tier call
     per file, fully parallel, with that file's static facts (functions
     defined, cross-file callers and callees, types) as context. Claims the
     facts contradict are stored as discrepancies. Cached by file hash.
  3. **Subsystems** — one strong-tier call producing FuzzingBrain-style
     directions: name, entry and core functions, paths, risk level.
  4. **Function units** — OpenAnt-style: one main-tier call per function with
     the function, its briefing, the types it touches and its callees inlined
     to a budget. By default only entry-reachable functions and subsystem
     cores are annotated (OpenAnt's funnel); `context.annotate = "all"` widens
     it. Cached by body hash, so a new version re-annotates only what changed.
  5. **Object lifespans** — a first-class `SharedObject` per struct type with
     every touching function from the facts, plus a strong-tier narrative for
     the highest-priority objects (ownership, invariants, off-path mutators,
     race-prone field sets).
  6. **Edges** — structural (`call`, `mutates`, `allocates`, `frees`, `reads`)
     from facts; semantic (`assumes`) from each unit's stated assumptions
     about its callees. Every edge records whether it came from code or model.
  Deviations from the paragraphs above and their reasons are in
  `docs/design.md` ("Layer 2 design note"), together with the first real run
  on cJSON: 224 calls and 2.1M tokens produced, among other things, the
  tail-pointer invariant of the `cJSON` node list and a torn-write race in
  the allocator hook table. Without a model the layer still delivers the
  facts and says so.

### Pipeline Layer 3 — Candidate discovery

- Agents hunt for defects using few-shot prompts tuned per **vulnerability
  class**, focused on C/C++ (see the CWE list below), applying
  category-specific prompting to guide reasoning toward each weakness.
- Recover the **trigger scaffold** needed to reach the suspect state: the
  syscall/function-call sequence, protocol steps, object relationships, state
  transitions, involved subsystems, and the specific flags/constants/structural
  forms/dependency construction required.
- Recover **concrete trigger conditions** that actually manifest the defect:
  precise argument values, boundary cases, timing-sensitive interleavings, rare
  thresholds, large buffer sizes, field combinations, allocator-sensitive
  states, timing windows. Because an LLM may capture a plausible strategy while
  missing the precise conditions, the agent **guesses at the value space and
  validates** (e.g. with a debugger) to gain more context.
- Triage with FuzzingBrain v2's **Suspicious Point** + **Priority Scheduling**
  (`VulnerabilityCandidate::priority`).
- Prompts are enriched from the vulnerability-context corpus and the shared
  lab, so hard-to-reproduce classes (races, timing windows, environment-bound
  bugs) get the context prior tools lacked.
- **As implemented** (`ngnomes-discovery`): functions are scheduled core pool
  first (subsystem entry/core functions, touchers of the top shared objects,
  high-risk subsystems, entry points). A cheap-tier **generalist** screens
  each function at high recall against the whole CWE checklist, emitting
  suspicious points with control-flow landmarks (never line numbers), the
  expected triage signal, a score, and the trigger scaffold/conditions as
  hypotheses. **Specialist** few-shot prompts per CWE family run only for
  families flagged by static signals (`memcpy`/`free`/`strtol`/lock
  callees, allocation and free touches, division, …) or by the generalist.
  Points dedup by function + family + landmark overlap. A strong-tier
  **adversarial verifier** with read-only tools (file reads, grep, callers,
  callees, path to entry, function source, Layer 2 annotations, object
  lifespans) must trace a path from an entry point and check every guard;
  it may correct a description, and may reject only by quoting the code
  that prevents the defect. `plausible` points are kept with lower
  priority. Confirmed points feed the corpus as few-shot examples. An
  opt-in ensemble (`discovery.ensemble = 2`) runs the generalist twice.
- **Δ Dynamic validation moved to Layer 4.** Layer 3 is static; its trigger
  conditions are hypotheses that Layer 4 tests in the sandbox against the
  built target. Reason: only Layer 4 has the build, the sanitizer variant and
  the container.
- **Specificity bench** (`scripts/bench.sh`, `bench/cases.json`): known fixed
  CVEs in zlib, cJSON and libpng are run on the vulnerable and the fixed
  commit (targeted at the defect's file, build skipped) and the script
  reports detection, false positives on fixed code, rank and tokens, with
  `--ensemble 2` to measure the ensemble.

### Pipeline Layer 4 — Minimal reproduction

> **Scope change vs. original spec.** The original Layer 4 ("PoC generation")
> included a loop asking *"can I achieve more capabilities? / extend the exploit
> output space."* That capability-maximization loop is **removed**. Layer 4's
> sole objective is a **minimal reproducer** that demonstrates the defect is
> real and later verifies the patch.

- One agent per candidate iteratively builds a minimal reproducer and
  validates it through testing: the reproducer must produce the triage signal
  the candidate's context predicts, not just *a* crash.
- If the signal isn't produced within a time budget, the run terminates and
  **hierarchical coverage signals** are collected and fed back as a *diagnostic*
  for harness repair (not as a direct reproduction objective):
  **file-level** (is the proposed vulnerable source file executed?),
  **function-level** (are the proposed vulnerable functions executed?), and
  **line-level** (are the specific lines a patch modifies or removes executed?)
  reachability (`domain::ReachabilitySignals`). The line-level signal is what
  later ties a reproducer to patch verification.
- The working vulnerability context is regenerated each iteration, and prior
  iterations are retained for **monotonic improvement** rather than restarting.
  The layer terminates on reproduction or time limit.
- Reproducers carry header comments explaining how to build and run them
  (`Reproducer::build_and_run`).
- **As implemented** (`ngnomes-repro`): candidates enter confirmed-first,
  then plausible. **Root-cause clustering** groups call-site variants of one
  defect: the cheap tier proposes clusters, the static graph confirms each
  merge (same function, a shared function on their paths/callees, or a
  shared mutated object) and splits the rest; one reproduction per cluster,
  the representative being the member the others pass through. A
  **sanitizer + coverage variant** (ASan/UBSan, or TSan for race clusters)
  is built lazily from the Layer 1 snapshot, validated by evidence (objects
  must reference the sanitizer runtime and carry `.gcno` notes — never a
  model claim), repaired by a short agent when the derived commands fail,
  committed as `ngnomes/<name>-<variant>:<hash>` and recorded on the build
  profile for reuse. Each cluster gets a **fresh network-less container**
  (1 CPU, 1 GB, pids-limited, `no-new-privileges`) from that image. The
  reproducer agent (main tier) has file/grep/graph tools, `test_examples`
  (how the project's own tests and harnesses call an API — entry
  information only), `write_reproducer` (sources screened: no `system`,
  `exec*`, `fork`, sockets, `dlopen`), `run_reproducer` and
  `submit_reproducer`. `run_reproducer` compiles and executes (repeating
  for stateful families), and **code decides**: the sanitizer/assertion/
  signal/timeout grammar is parsed into a `ReproOutcome` and a
  `CrashSignature` (tool, kind, in-tree frames), the signal must be the
  class and family the candidate predicted with a frame in its function or
  on its path, and gcov yields **file/function/landmark-line reachability**
  on every run (a shim flushes counters on sanitizer death). `submit` is
  accepted only after such a run with the identical commands. Up to five
  iterations with a growing step cap carry the previous files, run verdicts
  and diagnostic forward; a cluster whose file is never executed is dropped
  early as non-viable. A match must repeat once (else `flaky`). Signals that
  do not fit the prediction are kept as side observations and **promoted
  to new candidates** (`source = reproduction`) with their own reproducer
  record. Reproducer sources, build/run logs, sanitizer reports, coverage
  dumps and agent transcripts are stored content-addressed in the
  **artifact store** and referenced by id from the `Reproducer`.
- **Δ One agent per root-cause cluster, not per candidate.** Reason: on
  zlib one defect was confirmed at eleven call sites; each would have cost a
  container and a budget and produced eleven reports.
- **Δ Coverage is collected on every run**, not only on failure: it is cheap,
  it gives the diagnostic each iteration, and the successful run's line
  coverage is what Layer 5 uses to check that the patch hunk lies on the
  reproduced path.
- **Δ Bounded enumeration is allowed.** A reproducer may loop over an
  explicit set of sizes/flags/sequences (maintainer's decision: "a small
  targeted subset of fuzzing behavior"); there is still no mutation engine
  and no fuzzer integration.

### Pipeline Layer 5 — Root-cause patch + tests

- **Project-semantics agent** (may run asynchronously alongside Layer 2): scans
  existing patches/commits and tests to derive the project's style, layout,
  testing conventions, and business logic, applying FuzzingBrain v2's
  "Direction" approach. This counters a known weakness of automated repair:
  failing to encode per-project semantics.
- One patch+test agent per defect, using the vulnerability context, the
  reproducer, and the mined per-project aspects.
- **Fix at the root, not the symptom.** Patches that address a vulnerability
  late in the execution flow are suboptimal. Developer patches typically fix
  at the *creation site* where a corrupted data structure is first formed;
  automated tools tend to bolt defensive measures onto *usage sites* where the
  problem manifests. The prevention-oriented approach is more intuitively
  correct — it stops the problem at its source and makes the code
  self-documenting. Developer fixes also encode richer semantic and
  domain-specific knowledge than automated ones; the mined project semantics
  above exist to close that gap. Deriving the actual root cause and holding a
  strong understanding of the specification leads to stronger patches.
  **Never** implement check-circumvention patches that bypass security or
  functional checks instead of addressing the root cause.
- Incorporate documented intent — project docs, API specs, coding guidelines,
  comments — so patches respect both syntactic correctness and documented
  behavior.
- **Validation criteria** (all must hold — `domain::PatchValidation`):
  **Applicability** (applies cleanly), **Compatibility** (patched tree
  compiles), **Vulnerability Mitigation** (reproducer no longer manifests), and
  **Functionality Preservation** (existing test suite still passes). A failing
  suite signals the agent to revise.
- **As implemented** (`ngnomes-patch`): one patch per root-cause cluster
  whose representative Layer 4 reproduced. **Project semantics** are mined
  once per tree (cached by tree hash) by a main-tier agent reading style
  files, docs, an existing test and — inside the sandbox, only when the
  clone has history — recent fix commits: style, error-handling
  conventions, the test framework and *how a test is added and run*,
  documented contracts, fix examples. A strong-tier **root-cause analysis**
  precedes synthesis and must name the creation site and the manifestation
  site as real functions, with a justification whenever the fix is not at
  the creation site. The **patch agent** works in a fresh network-less
  container from the sanitized image with `edit_file` (unique find/replace
  on inventory sources), `write_file` (new test files only), `build`,
  `run_reproducers` (every reproducer of the cluster, judged by the Layer 4
  code with coverage), `run_tests` (the project suite against the recorded
  baseline), `validate_patch` and `submit_patch`. **Acceptance is decided by
  code on fresh containers**, six criteria: the changes apply to an
  untouched copy (pristine content must match the edit base), the variant
  rebuilds, every reproducer is silent with its landmark lines still
  executing and no new signal, the suite has no failures beyond the
  baseline, a **PoC+ regression test** fails on the unpatched tree and
  passes on the patched one (required when a test framework is known,
  best-effort otherwise), and a **circumvention screen** finds no deleted
  assert or guard, no removed error path, no iteration cap in a hang
  cluster, no `#if 0`, no file outside the inventory or the test
  directory. `submit_patch` is accepted only right after a passing
  validation of the identical diff. A strong-tier **reflection judge**
  then reads the diff against the root cause and the documented contracts
  and can only reject (`superficial`, `bypassable`,
  `specification_violation`), sending the critique into the next
  iteration. The unified diff is generated by code from the agent's edits;
  diff, validation logs and transcripts are artifacts. Nothing is applied
  to the operator's checkout.
- **Δ Six criteria, not four.** PVBench measured that 42% of patches
  passing the four basic criteria are still wrong (54% specification
  violations, 41% wrong root cause); the PoC+ behaviour test and the
  landmark-reachability check after the patch (a path made dead is not a
  fix — a Layer 4 lesson) close most of that gap.
- **Δ Semantics at Layer 5 start**, not asynchronously beside Layer 2: the
  orchestrator is sequential and nothing before Layer 5 consumes them.
- Unreproduced clusters are skipped (maintainer's decision); no post-patch
  fuzzing (no fuzzer) — variants come from the reproducers themselves.

### Pipeline Layer 6 — Disclosure report

Per confirmed defect, a **Vulnerability Disclosure Report** optimized for human
comprehension (concise, understandable even to readers unfamiliar with the
project):

1. **Introduction** — brief intro to the defect and its impact.
2. **Explanation** — in-depth technical explanation.
3. **Impact** — concise summary of overall impact.

Concise language, plainly conveyed: more words do not make a report easier to
understand. The reproducer, patch, and test files are written into the same
directory as the report. Reports carry the operator's coordinated-disclosure
intent from the scan scope.

- **As implemented** (`ngnomes-report`): one report per root-cause cluster
  Layer 4 reproduced, **in AISLE's advisory layout** (maintainer's
  preference): a header with the identifier `NGNOMES-<scan>-<n>`, discoverer,
  status and CWE tags; **Description** — one block of plain technical prose
  (defect and location, root cause, how it is triggered, what was observed,
  impact in triage terms, remediation) written by the main tier from the
  record; **Severity** (computed by code from the observed signal,
  reachability and reproducibility; "CVSS: not assessed"); **Timeline**
  (discovered, reproduced, patch validated, drafted, planned disclosure);
  **Affected Products** (project, git commit or tree hash, file, function);
  **Proof of Concept** (the validated build/run commands, the observed
  signal and frames, coverage of the reproduced run); **Remediation** (what
  the patch passed, its rationale and root cause); **Possibly Already
  Known** (local CHANGELOG/NEWS/reflog hits; GitHub-issues/NVD only with
  `report.check_upstream`); **Credits**; **References**. A **facts screen**
  rejects prose that names functions absent from the facts, claims a
  signal that was not observed, or asserts a capability (code execution,
  shell, privilege …) the evidence does not show; one retry, then a
  code-generated description. Each report is a directory under
  `.ngnomes/reports/<scan>/` with `REPORT.md`, `report.json`, `fix.patch`,
  `reproducer/`, `tests/`, `evidence/`; the scan gets `INDEX.md` (reports,
  then confirmed-but-unreproduced candidates as *unverified*) and
  `findings.sarif`.
- **Δ Sections follow AISLE's advisories, not the README's three.** The
  README's Introduction/Explanation/Impact are folded into the Description
  block, as AISLE does; the rest of the advisory is evidence written by
  code.

---

## C/C++ vulnerability classes (Layer 3 prompting)

Category-based prompting is organized around these CWE families (the initial,
C/C++-focused set; extensible):

- **Spatial memory safety** — out-of-bounds read/write (CWE-125/787), stack &
  heap buffer overflow (CWE-121/122), off-by-one (CWE-193).
- **Temporal memory safety** — use-after-free (CWE-416), double-free (CWE-415),
  invalid free (CWE-590), use of uninitialized memory (CWE-457).
- **Pointer / lifetime** — NULL dereference (CWE-476), dangling pointers,
  type confusion (CWE-843).
- **Integer issues** — overflow/wraparound (CWE-190), underflow (CWE-191),
  signedness and lossy conversions (CWE-194/195/197) feeding allocations/indices.
- **Concurrency** — data races and races on shared object state (CWE-362),
  TOCTOU (CWE-367), deadlock (CWE-833) — the primary beneficiaries of
  object-lifespan analysis.
- **Input / format / injection** — format-string (CWE-134), command injection
  (CWE-78), path traversal (CWE-22).
- **Resource handling** — resource leaks (CWE-401/772), unchecked return values
  (CWE-252), improper error handling.
- **Arithmetic / logic** — divide-by-zero (CWE-369), incorrect calculation of
  buffer size (CWE-131).

## Vulnerability representation

Each candidate has a structured representation (location, CWE, severity,
trigger scaffold, concrete trigger conditions, supporting units, triage
priority — `domain::VulnerabilityCandidate`).

> **Scope change vs. original spec.** The original spec proposed representing
> vulnerabilities with input/output types so findings could be **chained like
> blocks to achieve an outcome**, and a UI to **select a desired outcome (root
> shell, memory corruption, …) and craft/execute a PoC**. Both are
> capability-oriented and are **not implemented**. Outcomes in nGnomes are
> triage signals used to prove a defect and verify its fix, not attacker goals
> to be assembled.

---

## Repository structure

```
nGnomes/
├── Cargo.toml              # workspace
├── LICENSE                 # BSD 3-Clause
├── README.md
├── CLAUDE.md               # guidance + scope invariants for any model/contributor
├── architecture            # original design spec (source of truth for intent)
├── docs/
│   ├── design.md           # in-depth technical design + reusable scoped brief
│   └── user-guide.md       # features, configuration, daily usage
└── crates/
    ├── ngnomes-core/         # domain model (all 6 layers), config + defaults,
    │                         #   Stage/Agent traits, SharedLab, authorization gate
    ├── ngnomes-store/        # Store trait + in-memory backend (Mongo = planned feature)
    ├── ngnomes-llm/          # LlmProvider trait, OpenRouter client, mock provider
    ├── ngnomes-sandbox/      # Sandbox/SandboxProvider: Docker backend (copy-in,
    │                         #   limits, no-new-privileges, snapshots), host opt-in
    ├── ngnomes-agent/        # the shared tool-using agent loop: tools, step
    │                         #   budgets, transcripts, untrusted-content framing
    ├── ngnomes-orchestrator/ # async runner: gate → inventory → layers, budgets,
    │                         #   bounded agent pools, scan audit record
    ├── ngnomes-build/        # Layer 1: project key, heuristics-as-hints, build
    │                         #   agent tools, validate→submit, snapshot + cache
    ├── ngnomes-analysis/     # Layer 2 facts: tree-sitter functions, types, call
    │                         #   graph, entry points, reachability, object touches
    ├── ngnomes-context/      # Layer 2 passes: file briefings, subsystems, function
    │                         #   units, object lifespans, relationship edges
    ├── ngnomes-discovery/    # Layer 3: suspicious points (generalist + CWE-family
    │                         #   specialists), dedup, adversarial verifier, priority
    ├── ngnomes-repro/        # Layer 4: root-cause clustering, lazy sanitizer+coverage
    │                         #   variant, network-less reproduction containers, outcome
    │                         #   parsing, gcov reachability feedback, artifact evidence
    ├── ngnomes-patch/        # Layer 5: project semantics, root-cause analysis, patch
    │                         #   agent, code-decided acceptance on fresh trees (PoC+ test,
    │                         #   circumvention screen), reflection judge, diffs by code
    ├── ngnomes-report/       # Layer 6: AISLE-layout advisories, prose screened by code,
    │                         #   severity/evidence/duplicates computed, directories, SARIF
    ├── ngnomes-tui/          # terminal UI over the event stream: live / watch / inspect,
    │                         #   agents with transcripts, commands, model calls, findings
    └── ngnomes-cli/          # the `ngnomes` binary (plain, --verbose/--events, --tui,
                              #   inspect, watch)
```

Planned: CodeQL/Semgrep adapters inside `ngnomes-analysis`; MongoDB behind
the `Store` trait.

### How a scan runs today

```mermaid
sequenceDiagram
    participant CLI as ngnomes (CLI)
    participant O as Orchestrator
    participant S as Store
    participant L as Layer (e.g. inventory)
    CLI->>CLI: resolve config: defaults → user → project → --config → flags
    CLI->>O: run(PipelineContext{scope, hints})
    O->>O: scope.ensure_runnable()  ⟵ gate
    alt refused
        O->>S: ScanRun{status: Refused}
        O-->>CLI: no layer ran, exit 1
    else authorized
        O->>S: ScanRun{status: Running}
        loop each registered layer, in order, under its time budget
            O->>L: run(LayerContext{store, llm, sandboxes, lab, config})
            L->>S: persist results (inventory, units, candidates, …)
            L-->>O: LayerReport{summary, agent_tasks}
            O->>S: ScanRun + StageRecord
        end
        O-->>CLI: ScanRun{status: Completed | Failed}
    end
```

Layers talk to each other through the store, not by passing values hand to
hand: that is what lets a scan be inspected mid-flight, resumed, and
parallelized within a layer via the bounded `AgentPool`. The shared lab is a
per-scan, category-keyed space handed to every layer.

### Target-project data

Target data and artifacts live in a **user-defined directory**, defaulting to
`<target>/.ngnomes/` inside the project being scanned. That directory also
holds per-project configuration (`config.toml`). Configuration resolves in
this order, later entries winning: built-in defaults → user config
(`$XDG_CONFIG_HOME/ngnomes/config.toml`) → project config
(`<target>/.ngnomes/config.toml`) → an explicit `--config` file → CLI flags.
API keys are never stored in any of these files; config names the environment
variable to read them from.

## Testing strategy

Tests grow with the code so future changes don't regress existing behavior:
unit, integration, system, functional, end-to-end, and regression tests.

Covered today: the authorization gate at both the scope and orchestrator level
(a refused scan provably runs zero layers), per-scan store isolation,
build-profile reuse, config precedence and validation, the OpenRouter wire
format and error handling (no network needed), bounded agent-pool fan-out,
layer ordering / failure / time-budget behavior, scope-to-inventory
resolution including `.gitignore` and CI-directory handling, tool calling
wire format, the agent loop (finishing tools, step budgets, untrusted framing,
resume), path confinement and secret denial in the agent's file tools,
validate-before-submit enforcement, the build agent's exploration and
revision flow (failure output reaches the model, subset validation for large
or targeted scans, model-free fallback), profile caching keyed by build-file
hash and snapshot-image presence, sandbox teardown on failure, Docker
argument construction, host-backend execution with timeouts and refusals,
and end-to-end runs of the built `ngnomes` binary including a real `make`
build. A live Docker round-trip test runs whenever a daemon is reachable.
`cargo test` must stay green on every change.

## Build & run

```sh
cargo test                                        # workspace tests (currently 204, all green)
NGNOMES_PROVIDER=claude-code scripts/bench.sh --cases zlib-cve-2022-37434   # specificity bench on known CVEs
NGNOMES_PROVIDER=claude-code scripts/trials.sh    # real-world Layer 1 trials in Docker (cJSON, zlib, libpng, curl: all validated first try)
cargo run -p ngnomes-cli -- .                      # refuses: no authorization asserted
cargo run -p ngnomes-cli -- . --authorized "my own project"
cargo run -p ngnomes-cli -- /path --operator cam --authorized "engagement #1234" --targeted src/net
cargo run -p ngnomes-cli -- . --print-config       # effective configuration as TOML
export OPENROUTER_API_KEY=sk-or-...                # needed once LLM-backed layers land
cargo run -p ngnomes-cli -- . --authorized "..." --model deepseek/deepseek-v4-pro --max-parallel 8
cargo run -p ngnomes-cli -- . --authorized "..." --sandbox host   # no Docker: no isolation
cargo run -p ngnomes-cli -- . --authorized "..." --resume <scan-id>                    # continue: skip layers that succeeded
cargo run -p ngnomes-cli -- . --authorized "..." --resume <scan-id> --only reproduction  # re-run one layer on a scan
cargo run -p ngnomes-cli -- . --authorized "..." --verbose          # live stream: agents, tool calls, commands, model calls, findings
cargo run -p ngnomes-cli -- . --authorized "..." --events | jq .    # the raw event JSON lines
cargo run -p ngnomes-cli -- . --authorized "..." --tui               # the scan inside the terminal UI
cargo run -p ngnomes-cli -- inspect <scan-id> .                      # open a finished scan in the UI
cargo run -p ngnomes-cli -- watch <scan-id> .                        # follow a scan running elsewhere
cargo run -p ngnomes-build --example key -- . ubuntu:24.04   # the project key a scan would use (cache-miss debugging)
```

Docker is required by default: the build layer creates a container, copies
the project in, and the agent works there. With `--sandbox host` commands run
on your machine with no isolation and dependency installation is refused.
With no API key set, the CLI warns and still runs the model-free paths (gate,
inventory, heuristic build); agent-driven layers fail loudly rather than
silently doing nothing.

## Status & roadmap

**Implemented:**
- Core domain model for all six layers; `Stage`/`Agent`/`SharedLab`; the
  authorization gate; scan audit record (`ScanRun` / `StageRecord`).
- Configuration with safe defaults, TOML files at user and project level,
  precedence rules, validation; keys only ever read from the environment.
- Storage abstraction with a persistent file-backed backend (profiles and
  scan records survive across runs) and an in-memory backend for tests.
- LLM provider layer: `LlmProvider` trait; OpenAI-compatible client
  (OpenRouter, OpenAI, Google, Groq, DeepSeek, Ollama, custom), a native
  Anthropic Messages client, and a Claude Code headless driver (structured
  output tool calls, session resume, Claude Code's own tools disabled), all
  with tool calling, retries and usage accounting; scripted mock for tests.
- Async orchestrator: gate enforcement, ordered layers with per-layer time
  budgets, bounded agent pools, progress events, audit record persisted after
  every step.
- Source inventory layer: resolves full/targeted scope into the C/C++ files
  and build files later layers consume, honoring `.gitignore`.
- **Sandbox:** Docker containers with a copy of the project, resource limits,
  `no-new-privileges`, in-container timeouts, snapshots to images; host
  backend as an opt-in that refuses system changes.
- **Agent loop:** tool calling through OpenRouter, finishing tools, step
  budgets, full transcripts for resumption, untrusted-content framing.
- **Layer 1, build synthesis:** exploration agent with file, grep, run,
  validate and submit tools; evidence files (CI, Dockerfiles, docs) in scope;
  validate-before-submit; subset-build validation for large and targeted
  scans; structured profile (test, sanitizer, compile-commands); snapshot
  image cached by project key; heuristics as hints and offline fallback.
- **Layer 2, relationship composition:** static facts crate (tree-sitter
  C/C++), per-file briefings with discrepancy checks, subsystems, function
  units with reachability-first selection, shared-object lifespans, static
  and semantic edges, all cached by content hash for incremental rescans.
- **Model tiers and a token ledger:** cheap/main/strong tiers per task, a
  per-scan token cap on by default, and model calls/tokens recorded per layer
  in the audit record.
- **Layer 3, candidate discovery:** suspicious points from a generalist and
  signal-gated CWE-family specialists, dedup, a tool-using adversarial
  verifier with quoted-evidence verdicts, priority scheduling, a corpus of
  confirmed points, an opt-in ensemble, and a specificity bench over known
  CVEs.
- **Layer 4, minimal reproduction:** root-cause clustering (model proposes,
  graph confirms), lazily validated sanitizer + coverage build variants
  snapshotted per project, one fresh network-less container per cluster, a
  reproducer agent whose outcomes are parsed from sanitizer/signal/timeout
  output by code, predicted-signal and predicted-place checks before a
  reproducer is accepted, gcov file/function/line reachability as the
  repair diagnostic, repetition for stateful bugs, confirmation re-runs,
  promotion of unexpected signals to candidates, and a content-addressed
  **artifact store** for every piece of evidence.
- **Layer 5, root-cause patch + tests:** per-tree project semantics, a
  separate root-cause analysis, a patch agent whose acceptance is decided by
  code on fresh containers (apply, build, every reproducer silent with the
  path still executed, suite vs baseline, PoC+ regression test
  fails-before/passes-after, circumvention screen) plus a reflection judge
  that can only reject; diffs generated by code and stored as artifacts.
- **Event stream (observability phase 1):** every model call, agent step,
  tool call, sandbox command, artifact and finding is an event tagged with
  scan, layer, agent and cluster, appended to `scans/<id>/events.jsonl` as
  it happens and broadcast live; full prompts, responses, tool results and
  command outputs are stored as redacted, gzip-compressed, content-addressed
  artifacts referenced from the events. `--verbose` renders the stream as
  it runs, `--events` emits the raw JSON lines for piping.
- **Layer 6, disclosure report:** AISLE-layout advisories per reproduced
  root cause, prose by the model and screened by code, severity and
  evidence level computed, local duplicate hints, report directories with
  every artifact, a scan index and SARIF.
- `--resume <scan-id>` / `--only <layer>`: continue a scan from the data
  directory, skipping layers that already succeeded.
- The `ngnomes` CLI wired end-to-end through the orchestrator.

- **Clang-backed facts:** when the build image has `clang`, Layer 2 runs
  `clang -fsyntax-only -Xclang -ast-dump=json` inside the container for
  every compiled in-scope file with the compile database's own flags and
  merges the definitions and calls tree-sitter missed (macros, conditional
  compilation, K&R and `OF(())` styles), marking what was really compiled.
  Tree-sitter remains the source of types and touches. Off with
  `context.clang = false`; reported in the layer summary.
- **TUI (phases 2–4):** live, watch and inspect modes over the event
  stream with Pipeline, Agents, Commands, Model calls, Findings, Artifacts,
  Events and Config views; cancel, skip-cluster, pause and operator
  guidance (UI or `guidance.txt`); replay with scrubbing; the scan-setup
  form with directory browser and subsystem picker; the config editor.

**All six layers run end to end, narrate themselves, can be watched live,
steered, and inspected afterwards.** Deferred by decision: MongoDB behind
the `Store` trait (the file store serves one operator), CodeQL/Semgrep
adapters (the static signals and the verifier do that job today).

## Open questions

The original spec asks that gaps be raised rather than guessed at. These are
the open items; each has a provisional answer that the code currently follows.

1. **License** — *decided.* The original spec asked for GNU GPL v3; the
   maintainer chose **BSD 3-Clause** instead (`LICENSE`, workspace `license`
   field). Nothing else in the spec changes.
2. **Database** — *provisionally decided.* MongoDB was the spec's choice but
   explicitly open to change. A file-backed store under the project's data
   directory is now the default so a CLI run needs no service; MongoDB can
   land behind the same `Store` trait for shared or large deployments.
3. **Targeted-scan selection.** Directory navigation inside the TUI vs. agent-
   identified subsystems. Provisional: both, as described above.
4. **"Openclaw" in the spec.** Read as OpenAnt (per-file analysis units); the
   cited paper matches that reading.
5. **Pipeline-step design feedback.** The spec invites proposing a better
   structure where the research supports one. Current deviations from the
   spec are only the scope changes called out at the top; the Aisle and
   OpenAnt approaches are followed as the spec recommends. Further proposals
   will be recorded here before being implemented.

## License

BSD 3-Clause. See [`LICENSE`](LICENSE).
