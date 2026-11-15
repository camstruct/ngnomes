# nGnomes architecture

How nGnomes works: the scope it enforces, the principles every layer
follows, the execution model, and each of the six pipeline layers in turn.

This is one of four documents:

| Document | Question it answers |
|---|---|
| [README](../README.md) | What is it, how do I install and run it? |
| **Architecture** (this page) | How does it work? |
| [Design rationale](design.md) | Why is it built this way, and what does the research say? |
| [Evaluation](evaluation.md) | What happened when it ran on real projects? |
| [User guide](user-guide.md) | Every flag, setting, key and output file. |

## Scope and non-goals

nGnomes is a **reproduce-and-remediate** tool, not an exploitation
framework. The boundary is enforced in the type system and the runtime,
not only promised in prose.

**In scope**

- Deep, model-written context about a codebase: per-file briefings,
  per-function units, subsystems, object lifespans, relationship edges.
- **Minimal reproduction** for triage and patch verification: just enough
  to show a defect is real and that a patch removes it. A reproduction is
  a crash, a sanitizer report, a failed assertion or a hang.
- Root-cause patches validated against the reproducer **and** the
  project's own test suite.
- Coordinated-disclosure advisories with the evidence attached.

**Explicit non-goals**

- No exploit development, no capability maximisation ("obtain a shell",
  "escalate privileges"), no chaining of findings toward an outcome.
- No permission checks. nGnomes runs on the tree in front of it; running
  it on code you are not permitted to test is on you.

**How the boundary is enforced**

- `ReproOutcome` has only triage variants: crash, sanitizer error,
  assertion failure, hang, not reproduced. There is no data shape in which
  the pipeline can represent an attacker capability.
- Reproducer sources are screened before they are compiled: process
  spawning, sockets and dynamic loading are refused. Reproduction
  containers have no network. Where a target must talk to someone, the
  other end is the harness's own loopback peer inside the container: a
  fixed program that sends bytes the agent supplied as data and records
  what it receives.
- A predicted state names a violated invariant (a write outside an
  object, data used as a format, a credential at a host the application
  never named), never what could be done with it. The debugger script
  only watches: it changes no memory or register of the target and
  calls none of its functions.
- Patches that delete an assert or guard, remove an error path, or cap a
  loop in a hang cluster are refused by code before any model reviews them.
- Report prose that claims a capability the evidence does not show
  (code execution, shell, privilege) is refused by a facts screen.
- Operator guidance can inform an agent; there is no API through which a
  note can mark something reproduced, validated or confirmed.

## Why nGnomes

Automated vulnerability work splits into two failure modes: discovery
tools that drown maintainers in unreproducible findings, and repair tools
that patch symptoms at usage sites while ignoring project semantics.
nGnomes targets both. It only reports defects it has **minimally
reproduced**, and it generates patches that fix the **root cause** while
respecting the project's style, tests and documented intent.

nGnomes itself finds nothing and writes no reproducers. It is a harness a
security researcher or maintainer runs with **their own models, their own
keys, against code they are allowed to test**. The value is in the system:
the layering, the context it builds, and the verification it demands.

## Principles

Every layer follows the same rules. They are listed once here and
referenced below.

1. **Code decides outcomes.** Whether a build validated, a defect
   reproduced, a patch mitigated it, or a report is sound is decided by
   code reading execution evidence: sanitizer output, exit status,
   coverage, test results. A model can propose, never assert.
2. **Facts from tools, reasoning from the model.** The call graph, entry
   points and object touches come from static analysis. Model output that
   contradicts them is stored as a discrepancy, never merged.
3. **The store is the bus.** Layers read what earlier layers persisted and
   write their own results. Nothing is passed hand to hand, so a scan can
   be inspected mid-flight, resumed, or re-run one layer at a time.
4. **Sandbox everything.** Every command an agent runs executes inside a
   container holding a copy of the project. The operator's checkout is
   never modified.
5. **Tool results are untrusted data.** File contents, build output and
   comments come from the target. The agent loop frames every tool result
   as untrusted and the system prompts say so.
6. **Progressive narrowing.** Many suspects early, few reproduced and
   patched defects at the end. Rigour increases as candidates advance.
7. **Everything is an event.** Every model call, agent step, tool call,
   sandbox command, artifact and finding is recorded as it happens, with
   the full prompt, response and output stored as artifacts.
8. **No fuzzing.** nGnomes is driven by agents and static analysis. It
   borrows what fuzzing research says is worth measuring (coverage,
   reachability) but runs no fuzzer.

## System overview

```mermaid
flowchart TD
    OP([Operator]) --> CLI["ngnomes CLI / terminal UI"]
    CLI --> INV[Inventory<br/>sources, build files, evidence files]
    INV --> L1[1 · Build<br/>validated profile + snapshot image]
    L1 --> L2[2 · Context<br/>facts, briefings, subsystems, units, objects]
    L2 --> L3[3 · Discovery<br/>suspicious points, verified with quoted evidence]
    L3 --> L4[4 · Reproduction<br/>one reproducer per root cause]
    L4 --> L5[5 · Patch<br/>root-cause diff + regression test]
    L5 --> L6[6 · Report<br/>advisory directory, index, SARIF]

    STORE[("Store<br/>.ngnomes/")]
    INV & L1 & L2 & L3 & L4 & L5 & L6 -. read / write .-> STORE
    EVENTS[["Event stream"]]
    L1 & L2 & L3 & L4 & L5 & L6 -. emit .-> EVENTS
    EVENTS --> TUI["TUI · --verbose · events.jsonl"]
```

Each layer narrows the problem and raises the bar:

| Layer | Consumes | Produces | What code decides |
|---|---|---|---|
| 1 Build | the tree | a validated build profile and a snapshot image | the build ran and produced objects |
| 2 Context | the snapshot, the tree | facts, briefings, subsystems, function units, object lifespans, edges | the facts; model claims are checked against them |
| 3 Discovery | units and facts | prioritised candidates with verdicts | a rejection or confirmation must quote code |
| 4 Reproduction | candidates, the snapshot | a reproducer per root-cause cluster, with signal, coverage and artifacts | the predicted signal fired in the predicted place, twice |
| 5 Patch | reproducers, facts | a root-cause diff and a regression test | seven acceptance criteria on fresh containers |
| 6 Report | everything above | an advisory directory per finding, an index, SARIF | severity, evidence level, duplicate hints, prose screen |

## Execution model

### Orchestrator and layers

```mermaid
sequenceDiagram
    participant CLI as ngnomes
    participant O as Orchestrator
    participant S as Store
    participant L as Layer
    CLI->>CLI: resolve config (defaults → user → project → --config → flags)
    CLI->>O: run(scope, hints)
    O->>S: ScanRun{Running}
    loop each layer in order, under its time budget
        O->>L: run(LayerContext)
        L->>S: read inputs, write outputs, append events
        L-->>O: LayerReport
        O->>S: StageRecord (outcome, summary, tokens)
    end
    O-->>CLI: ScanRun{Completed | Failed | Cancelled}
```

- **Layer contract.** A layer implements `Layer::run(&LayerContext)`. It
  reads from the store, fans out work through a bounded `AgentPool`
  (`pipeline.max_parallel_agents`), writes results back, and returns a
  summary. One agent task failing never cancels its siblings; results
  come back index-aligned so the layer decides what a partial result means.
- **Budgets.** Each layer has a time budget. Long parallel passes stop
  *starting* new work past a fraction of it and report what they skipped,
  and they persist intermediate results before expensive phases, so a
  killed scan keeps what it had.
- **Model tiers and the token ledger.** Every model call names a tier,
  cheap, main or strong, mapped to a model per provider. Calls go through
  one ledger that records calls, tokens and cache reads per layer in the
  audit record. `pipeline.max_tokens_per_scan` and the per-cluster caps
  count fresh tokens only: prompt tokens the provider served from its
  cache are reported but not charged against them, since an agent's
  context is re-read on every step.
- **Audit record.** `ScanRun` (scope, operator, status, a `StageRecord`
  per layer) is written at the start and after every layer, so a crash
  mid-scan leaves an accurate record.
- **Usage limits.** A provider that reports its allowance exhausted (a
  subscription's rolling window, a 429) does not fail the layer: every
  call to that model holds, one probe goes out per interval, and work
  continues from the same step once a call succeeds. Holds are per
  model, since the limits are: a weekly cap on the strong model leaves
  the cheap and main tiers working. Held time is
  excluded from the layer budgets. Only after a configured maximum wait
  is it treated as a provider failure.
- **Resume.** `--resume <scan-id>` continues a scan from its data
  directory: layers that succeeded are skipped. `--only <layer>` re-runs
  specific layers on the stored inputs. A context layer that runs again
  replaces the facts and context it stored before, with the same
  function ids, so later layers' records still resolve. Layers checkpoint inside
  themselves as well: briefings and units are cached by content hash,
  discovery stores each function's points as it finishes and its
  verdicts every few verifications and hunts or verifies only what is
  missing, and reproduction and patching skip clusters that already
  have a record.

### Events and artifacts

```mermaid
flowchart LR
    subgraph sources [Instrumentation]
        MC[model calls]
        AL[agent loop<br/>steps, tool calls]
        SB[sandbox<br/>every command]
        ST[store<br/>findings]
    end
    sources --> E[Emitter<br/>scan · layer · agent · cluster tags]
    E --> J[(events.jsonl)]
    E --> B[broadcast channel]
    B --> TUI[terminal UI]
    B --> V[--verbose / --events]
    MC & AL & SB -. full text, redacted, gzip .-> A[(artifact store)]
    J -. artifact ids .-> A
```

Every event carries the scan, layer, agent and cluster it belongs to and a
sequence number. Full prompts and responses, long tool results and command
outputs are stored as content-addressed, gzip-compressed artifacts with
secret-looking strings redacted, and referenced from the events by id.
That one stream serves the live UI, the plain `--verbose` output, and
`ngnomes inspect` afterwards.

### Sandbox

```mermaid
flowchart LR
    BASE[ubuntu:24.04] --> BC[build container<br/>network on, copy of the tree]
    BC -- validated --> IMG[(snapshot image<br/>ngnomes/name:hash)]
    IMG --> SC[sanitizer + coverage build<br/>network off]
    SC -- evidence checked --> SIMG[(sanitized image)]
    SIMG --> R1[reproduction container<br/>cluster 1 · network off · 1 CPU · 1 GB]
    SIMG --> R2[reproduction container<br/>cluster n]
    SIMG --> P[patch container<br/>network off]
    SIMG --> V[validation containers<br/>fresh per criterion]
```

Everything an agent executes goes through `Sandbox::exec`. The Docker
backend runs every command under an in-container `timeout`, with memory,
CPU and pid limits, `no-new-privileges`, and network only in the build
container where dependencies are installed. After a validated build the
container is committed to an image tagged by project key and removed. A
guard removes containers even on panic, and every resource carries the
label `ngnomes=1`. A command longer than 64 KiB, such as a heredoc that
writes a whole source file, is fed to the shell on stdin, since Linux
caps a single argument at 128 KiB; the host backend does the same. One
cluster's failure in the reproduction or patch pool is recorded as a note
and does not fail the layer.

The host backend (`--sandbox host`) is an explicit opt-in for development
on trusted trees. It runs commands in the real checkout with no isolation
and refuses package installation and other system changes.

### Agent loop

One agent loop serves every layer. It sends a model a set of tools,
dispatches each requested call, frames each result as
`<tool_result trust="untrusted-data">`, and stops when a *finishing* tool
returns a value, when the model answers in plain text, or when the step
budget is exhausted. Finishing tools are where code enforces outcomes:
`submit_build`, `submit_reproducer` and `submit_patch` each refuse unless
an identical proposal was validated by execution just before. File tools
are confined to the project root and deny secret-looking paths. Every
agent is labelled and observed, so its steps appear in the event stream,
and it is steered, so operator guidance and pause reach it at its next
model turn.

## The pipeline

### Inventory

The scan scope is resolved once into the C/C++ sources and build files
later layers consume. Hidden entries and anything in `.gitignore` are
skipped, except CI workflows, Dockerfiles and build documentation, which
are collected as *evidence files* for the build agent. A targeted scan
takes its sources from the selected subtrees and its build files and
evidence from the whole tree, so the build profile and its cache key are
the same whichever part of a project is scanned. Targeted paths must
resolve inside the project root.

### Layer 1 · Build-environment synthesis

Before anything else, nGnomes must build the target so reproducers and
patches can be tested.

```mermaid
flowchart TD
    INV[inventory] --> KEY[project key<br/>name + hash of build files + generated configs + environment]
    KEY --> C{validated profile cached<br/>and its image present?}
    C -- yes --> REUSE[reuse: nothing runs]
    C -- no --> SB[build container<br/>copy of the tree, network on]
    SB --> AG[build agent]
    AG -- list_dir · read_file · grep --> HOST[(checkout, read-only)]
    AG -- run · validate_build --> SB
    AG -- "submit_build<br/>(only an identical validated proposal)" --> PROF[build profile]
    PROF --> SNAP[docker commit → snapshot image]
    SNAP --> STORE[(store)]
    AG -. no model .-> HEUR[heuristic steps, once]
```

- **The agent learns the build from evidence.** It reads build files, CI
  workflows, Dockerfiles and INSTALL/README docs first, runs trial
  commands in the sandbox, installs dependencies there, and submits a
  structured profile: setup, configure and build commands, a subset-build
  template, the test command, a sanitizer variant, the compile database
  path, environment and notes. Build-system heuristics (CMake, Meson,
  Autotools, Make, Ninja, Bazel, SCons, Kbuild) appear in the prompt as
  unverified hints and serve as the model-free fallback.
- **Validation is evidence, not an exit code.** `validate_build` runs the
  steps and then checks what was produced: object files newer than a
  marker, executables, debug info in a sampled object, and the compile
  database's coverage of in-scope sources. A fresh environment that
  compiled nothing does not validate, unless an earlier attempt of the
  same run already compiled the tree.
- **Large scans validate a subset build.** Above
  `build.subset_threshold_files` the agent must prove a `build_subset`
  template on a small target, inside the operator's paths when the scan
  is targeted. A small project is built in full even when the scan is
  targeted, so its test suite exists for Layer 5. The profile records
  what was proven.
- **clang goes into the image.** When the clang facts pass is enabled,
  the layer installs `clang` into the validated container before the
  snapshot, so Layer 2 can run it with the network off.
- **git goes into the image when the tree is a checkout.** Layer 5's
  project-semantics pass reads the project's earlier bug fixes with git
  inside the sandbox, so the layer installs `git` the same way; without
  it the history tool says the image lacks git, not that the tree has no
  history.
  A profile validated before this was so is not rebuilt for it: the
  history passes of Layers 3 and 5 start one container from its
  snapshot with the network on, run the same fixed install command and
  commit the container under the image's own name. No agent runs there
  and nothing of the project is executed. It is skipped when the
  configuration turns the network or snapshots off.
- **The test command is run before it is accepted.** After a full build
  validates, `validate_build` runs the proposed test command once on the
  unpatched tree. A runner that reports an empty suite, whatever it
  exits with, fails the validation, so the agent looks up how the
  maintainers run the tests; a suite that runs and fails validates, with
  its output shown in case the command is at fault.
- **The test baseline is recorded.** That run is the baseline; profiles
  that did not go through it (subset builds, the model-free fallback)
  run the command once after submission. A red suite is recorded, not
  fatal; Layer 5 compares against the baseline rather than assuming
  green. A runner that finds no tests records no baseline at all.
- **The environment is cached, not only the steps.** The validated
  container becomes an image tagged by project key. The key covers the
  build files, generated configs and the environment fingerprint, so a
  changed base image never reuses a stale profile. When build files
  change, the previous version's profile warm-starts the agent.

### Layer 2 · Project relationship composition

Layer 2 builds the context every later layer reasons over. Facts come
from static analysis; the model annotates on top and is checked against
them.

```mermaid
flowchart LR
    SRC[sources] --> TS[tree-sitter + fallback scanner]
    CDB[compile database] --> CL[clang AST dump<br/>in the build image]
    TS & CL --> F[Facts<br/>functions · types · call edges · entry points<br/>reachability · object touches]
    F --> BR[file briefings<br/>cheap tier, per file]
    F --> SUB[subsystems<br/>strong tier, once]
    F & BR --> FU[function units<br/>main tier, reachable first]
    F --> OBJ[shared objects<br/>+ strong-tier lifespan narratives]
    F --> RO[API roles<br/>cheap tier proposes, facts decide]
    F & FU --> ED[edges<br/>structural from facts, semantic from units]
```

1. **Facts, no model.** tree-sitter parses every in-scope file into
   function definitions, types, name-resolved call edges, entry points
   (public-header API, `main`, fuzz harnesses read for entry information
   only, test programs, operator `entry:` hints), reachability and depth
   from entry points, compile-database membership, and every field read,
   write, allocation, free and lock per struct type. A macro-tolerant
   fallback scanner recovers what the grammar gives up on: K&R
   definitions, decorated prototypes, files where error recovery swallowed
   everything after a bad macro. What a project hides behind words of
   its own is read from the project, not guessed: a word is `static`
   when the tree has a `#define` that says so, and a macro that wraps a
   parameter list for pre-ANSI compilers is known by its shape (a
   macro-style word before a doubled parenthesis), whatever it is called. When the build image has `clang`, each
   compiled file is also parsed with `clang -fsyntax-only -ast-dump=json`
   using the compile database's own flags, and the definitions and calls
   hidden behind macros and conditional compilation are merged in. A
   function stamped out under a name macro (`PREFIX(scanLt)`, included
   once per encoding) is one record, matched to each of clang's expanded
   names by its starting line. A definition that clang did not find in
   a unit it parsed cleanly is marked *excluded*: the text is there but
   the build's configuration removes it (the other arm of an `#ifdef`, a
   TLS backend that was not selected, another platform's code). Only a
   complete clang pass makes that call, and only for files compiled as
   units, never for headers or sources included into others. A function
   id is derived from the file, name and starting line, so the facts
   pass yields the same ids each time it runs on a tree. Functions whose
   address is taken, directly
   or through a file-scope table of pointers, get *indirect* call edges
   from whoever references them or the table, so dispatch through
   function pointers keeps them reachable.
2. **File briefings** (cheap tier, fully parallel). One call per file:
   what it does, where untrusted input enters, fixed-size buffers,
   nullable parameters, conventions. The file's own facts are the input;
   claims the facts contradict are stored as discrepancies. Cached by file
   hash.
3. **Subsystems** (strong tier, once). Directions in the FuzzingBrain
   sense: name, entry and core functions, paths, risk level and reason.
   They drive Layer 3's scheduling and the TUI's subsystem picker.
4. **Function units** (main tier, one function per call). The function,
   its briefing, the types it touches and its callees inlined to a budget.
   By default only entry-reachable functions and subsystem cores are
   annotated; `context.annotate = "all"` widens it. Files under
   `context.skip_prefixes` (tests, examples, bindings) are neither
   briefed, annotated nor hunted in any scan, though the facts and the
   graph still cover them so reachability through them is kept. Excluded
   definitions are left out as well (`context.skip_excluded`, on by
   default): nothing found in them could be reproduced or patched
   against this build. Cached by body hash, so a new version
   re-annotates only what changed.
5. **Object lifespans.** A first-class record per struct type with every
   touching function from the facts, plus a strong-tier narrative for the
   most-touched objects that an annotated function touches (a narrative
   is read by the hunters of the functions that touch its object, so on
   a targeted scan the rest would be written and never read): ownership, invariants, off-path mutators,
   race-prone field sets. This is what lets Layer 3 ask "who else mutates
   this?" for state and race bugs.
6. **API roles.** Which functions allocate and which release memory in
   this project and in the libraries it calls: `curlx_free`, `xmlFree`
   and `X509_free` are a project's `free`, and no fixed list of names
   knows them. A name the facts hold no definition for (a library
   function or a macro) gets its role from the name alone. A function of
   the tree is a candidate when it is named as a release and its calls
   reach one, or returns a pointer and its calls reach an allocation;
   the cheap tier classifies candidates a few per call as *allocator*
   (returns an owned object, may return NULL), *deallocator* (releases
   the object a parameter points to) or *clears* (releases what a
   parameter owns; the parameter stays valid). A claim is kept only
   where the facts agree: the parameter exists and is a pointer, the
   return type is a pointer, the calls reach an allocator or
   deallocator. Refused claims are counted. Cached by body hash;
   `context.roles = false` turns the pass off. A scan whose context
   layer ran before roles existed gets them at the start of Layer 3.
7. **Edges.** Structural edges (call, mutates, allocates, frees, reads)
   from facts; semantic edges (assumes) from each unit's stated
   assumptions about its callees. A *field flow* edge runs from each
   function that writes a struct field to the functions that read it,
   the producer and the consumers of a length, a cursor or a flag; a
   field more than six functions write is ambient state and gets none.
   Only direct accesses through a typed variable (`p->len`) are in the
   facts, so a write through an alias or a nested member is not seen.
   Every edge records whether it came from code or model.

Without a model the layer still delivers the facts and says so.

### Layer 3 · Candidate discovery

```mermaid
flowchart TD
    S[schedule<br/>core pool first: subsystem entry and core functions,<br/>touchers of top objects, high-risk subsystems] --> G[generalist<br/>cheap tier, high recall, whole CWE checklist]
    S --> SIG[static signals<br/>memcpy · release roles · strtol · locks · division ·<br/>functions that take a security decision]
    G & SIG --> SP[specialists<br/>main tier, one prompt per flagged CWE family,<br/>written as causes of the class]
    H[fix history<br/>git log in a network-less container<br/>→ patterns, anchors checked against the facts] --> VH[variant hunt<br/>main tier, functions that use what a fix touched]
    S --> VH
    G & SP & VH --> D[dedup<br/>function + family + overlapping landmarks,<br/>caller → callee]
    D --> T[triage<br/>one main-tier call per function, all its points:<br/>refute with a quoted line, or estimate]
    T --> V[adversarial verifier<br/>strong tier, read-only tools<br/>rounds, until the verdicts stop paying]
    V --> C[confirmed]
    V --> P[plausible]
    V --> R[rejected<br/>must quote the guard]
    C & P --> PR[priority<br/>score × severity × verdict × subsystem risk × entry proximity]
    C --> CORP[(corpus: few-shot examples)]
```

- The **generalist** screens each function at high recall and emits
  *suspicious points*: control-flow landmarks (never line numbers), the
  CWE family, the triage signal expected (ASan, UBSan, TSan, assertion,
  hang), a score, and the trigger scaffold and conditions as hypotheses.
- Every hunter is told three things about the function beyond its code:
  the **memory roles** of the functions it calls (Layer 2's API roles,
  so a call to the project's own release function reads as a release),
  for the fields it reads, **which other functions write them**
  (the field flows; sizing fields first, at most eight), and **what its
  callers assume it guarantees**: each caller was annotated alone and
  wrote down what it relies on, and whether the function really does
  that can only be judged from the function's side.
- **Specialists** run only for families flagged by static signals or the
  generalist, so the nine family prompts are not paid for every function.
  Each prompt states how defects of its family come about and where
  they hide, as causes, and says that the list is not a checklist; none
  describes a particular past bug. Points confirmed earlier in the same
  project are shown as calibration of detail and score, labelled as
  such, and never cross from one project to another, even in a data
  directory several projects share.
  The temporal family is flagged by a call to any function with a
  release role, not only by libc's names.
  The input family is also flagged wherever Layer 2 marked a parameter
  untrusted, since a parser validates bytes without calling the functions
  the static cues look for. The concurrency family runs only in trees that
  use threads or locks, or for functions whose annotation mentions
  re-entrancy; elsewhere its points keep half their score.
- The **logic** family covers security decisions that do not hold while
  no memory is corrupted: a check one path skips, a reuse or cache key
  that leaves out what the decision depends on, an attribute parsed two
  ways, a stated rule not enforced. Its gate is not a memory cue but
  what the function is: its name or what Layer 2 says it is for, read
  against the vocabulary of the CWE entries the family covers (verify,
  authenticate, authorize, certificate, credential, signature, trust,
  policy, permission, privilege, session, pin). No word is in that list
  because a project names its functions with it; a project's own
  vocabulary reaches the specialist through Layer 2's statement of
  purpose or through the generalist. The
  generalist ticking the family does not select the specialist, since
  it ticks it for any functional oddity; a logic point the generalist
  itself scored 0.3 or higher does. A logic
  point always expects an assertion, and its description names the rule.
  `discovery.logic = false` removes the class from every prompt.
- **Fix history** turns the project's own past fixes into things to look
  for. Git runs in a container started from the build snapshot with no
  network, never on the host. Commits are listed by the kind of defect
  their message names (security, memory, concurrency, found by a
  sanitizer or fuzzer, leak, and the unlabelled fix), within the last
  5,000 commits, and read in turn from each kind, newest first, up to
  `discovery.history_max_fixes`, so the kind a project fixes most often
  cannot take every slot. A commit that changes more than 120 lines or
  touches nothing in scope is skipped. An image built before git went
  into build images gets it installed once, by code (below). The main tier reads each
  commit and either says it is no defect fix or generalises it: what was
  wrong, what the fix did, and the identifiers (functions, macros,
  fields) whose other uses could repeat the mistake. Code keeps only
  identifiers the facts know and drops a pattern left with nothing to
  hang on. For each pattern the functions the commit fixed are hunted
  first (was the fix complete?), then the functions that call or touch
  an anchor, nearest the fix first, up to `discovery.history_max_sites`;
  an anchor more than forty hunted functions use is a generic helper and
  selects nothing. Each selected function gets one **variant hunt**
  with the patterns and their diffs; what it reports is a suspicious
  point like any other, marked `history:<commit>`. A commit is read
  once (cached by hash). Without a build image, in a shallow clone or
  with `discovery.history = false` the pass says so and is skipped.
- The **verifier** has file reads, grep over the whole tree (a targeted
  scan's inventory leaves out the documentation), callers, callees, path
  to entry, function source, Layer 2 units, object lifespans and the
  writers and readers of a struct field; the callee list carries each
  callee's memory role. It must
  trace a path from an entry point and check every guard. It may correct
  a description. It may reject only by quoting the code that prevents the
  defect; an unquoted rejection is refused by the tool. A rejection
  whose text names a struct field the suspicious function never touches
  ("that flag is always derived from the options, which are compared")
  is an argument about other code: the tool finds the functions that
  write the field in the facts and refuses the rejection until each
  one's write is quoted from that function's own source. Fields with
  many writers are ambient state and are not asked about. Plausible points
  are kept with lower priority. A run that ends without a verdict is
  repeated once.
- The verifier separates **who decides the trigger**. Input data alone
  makes a point attacker-reachable. A trigger the calling application
  decides (its call order, the lifetime of what it owns, what its
  callbacks do, a build option) sends the verifier to the project's
  documentation: it quotes what the documentation says about the call
  sequence, each passage with its file, and `submit_verdict` refuses a
  passage that is not in that file. A submission for an
  application-decided trigger with no passage is answered once with a
  reminder to search. A point whose trigger breaks a quoted rule
  (`api_misuse_only` with a passage) is **documented behaviour**: it is
  not reproduced, not patched and not reported, and `INDEX.md` lists it
  with the rule.
- **Triage** comes before any verifier run. A verification costs about
  as much as hunting a whole function, so on a large tree a few hundred
  of them are all that thousands of points get; and the score that
  ranks the points was given by each generator alone, on its own scale.
  One main-tier call per function shows the function as the hunters
  saw it, the source of up to four of its callers and every point
  raised against it. For each point the model either quotes the line
  that rules it out or lets it stand with an estimate of how likely a
  verifier is to find it real. Code accepts a refutation only when the
  quoted line is in the source that was shown; one that quotes anything
  else changes nothing. Triage issues no verdict: a standing point is
  ranked by its estimate from then on (`rank_score`), a refuted one
  goes to the back of the queue, and the generator's score stays on the
  record. A point meets the verification threshold by the higher of
  the two scores, so triage can bring a point its generator undersold
  into reach and takes none out. Results are stored on the points, so
  a resumed run does not repeat them. `discovery.triage = false`
  switches the pass off.
- **Which points the verifier sees** is decided in rounds. Each round
  takes the best points still unverified: ranked by the structural
  priority (rank score, subsystem risk, proximity to an entry point)
  multiplied by a weight for what the point's stratum has been worth
  so far, a few per function first so one noisy function cannot fill a
  round, then the rest. A stratum is a CWE family and a lens (a grounded lens, the
  generalist and a specialist together, or either alone). The share of
  real defects in a family is a property of the tree being scanned, so
  it is learned from the verdicts as they come in: a confirmation
  counts one, a plausible verdict half, a rejection nothing, a run that
  reached no verdict is left out, and each find is weighed by the
  severity the verifier gave it and lowered when only API misuse
  reaches it. A stratum with few verdicts is taken to be worth what
  the scan as a whole is, plus an allowance that shrinks as its
  verdicts arrive, so one early rejection does not starve it. The
  weight is bounded (0.67 to 1.5): it tilts the ranking and cannot
  take it over. And no CWE family takes more than a third of a round
  while points of another family wait, so the family that confirms
  most often cannot keep the rest of the tree from being looked at. A
  fifth of each round is kept for the best points of each grounded
  lens (points raised against a quoted rule, and variants of the
  project's own fixes): they rest on something outside the model, and
  the scores their lenses give are not on the specialists' scale.
  Rounds go on until something says stop: the ceiling
  `discovery.max_points_verified`, the token budget
  `discovery.verify_token_budget`, the layer's time, an empty queue, or
  the yield floor: when fewer than `discovery.verify_min_yield` of the
  last `discovery.verify_yield_window` verdicts found a defect, the
  queue has run into points that do not pay. The layer's summary says
  which, and a note lists the finds of every stratum.
- The **rule ledger** hunts from the other end. Every other hunter
  starts from a function and asks what could go wrong in it; that does
  not find code that looks right and does what its project, or the
  specification the project implements, says it must not. Code chooses
  the documents: the tree's documentation (build files excluded),
  ranked by how densely each states requirements (must, never, only,
  reject …) about the words the hunted functions are named with, a
  word counting for less the more of the tree's documents use it, and, when
  `guidelines.fetch_external` allows pages outside the tree, the
  specifications those documents and the hunted sources link to (an
  address with a numbered `rfc` in it, or `discovery.rule_urls`),
  fetched by the same allow-listed fetcher as guideline pages and kept
  as artifacts. The main tier reads the most relevant passages and
  lists what each requires, every rule with the verbatim passage that
  states it and the terms it is about; a rule whose quote is not in
  its passage is dropped. Code then places each rule by the words it
  shares with a function (the rule's sentence and passage against the
  function's name and text, a word counting for less the more rules
  use it, a word of the name counting double): each function keeps the
  eighteen rules it shares most with, and the functions with the
  strongest match are checked first, up to
  `discovery.rules_max_checks`. A rule about nothing the code mentions
  is counted and placed nowhere. Each such function gets one **rule
  check**: its rules, and the two whole passages nearest to it by the
  same measure, since a rule is one sentence distilled from a passage
  and a specification often says in other words what the code does
  (the passage around a rule can be near a function the rule shares no
  word with). The model compares the passages, literally, with what
  the code accepts, and reports a point only with the lines that depart
  from them: against a listed rule, or against a sentence it copies
  from a passage, which code finds there and adds to the ledger. The
  point is marked `rule:<id>`, carries the passage in its description,
  is a logic point, and goes to the verifier like any other. Nothing in the pass
  knows a project or a protocol; `discovery.rules = false` turns it off.
- A **logic point is confirmed against a rule**, since no sanitizer will
  speak for it. The verifier quotes where the project states what should
  happen (the option's documentation, a header or source comment, a
  test, or the code that enforces the same rule on a sibling path), each
  passage with its file, and `submit_verdict` checks the passage against
  the file as it does for contract quotes. Without one the point cannot
  be `confirmed`, by the tool and again by code when the verdict is
  recorded: a rule found only in an outside specification is named and
  the point stays `plausible`, unless the passage is in the scan's rule
  ledger, where code checked it against the fetched document; a
  hardening the project never promised is rejected. The rule travels with the candidate into reproduction and
  into the advisory, which prints it under the description as the
  project wrote it. One kind of logic point needs no rule: a
  credential sent to a host the application never named is a state
  that reproduction decides by code. The verifier marks such a point
  `observable` with the state's name (checked against the states the
  family's defects show as); it is still recorded `plausible`, and
  reproduction takes it right after the confirmed points whether or
  not plausible points are enabled. The mark is offered for every
  state Layer 4 can observe.
- Layer 3 is **static**: it never runs the target. Its trigger
  conditions are hypotheses that Layer 4 tests in the sandbox. The one
  command it issues is `git`, read-only, for the fix history.
- **Dedup and resume.** A point that carries a verdict is never merged
  away or rewritten: two verified points stay two, and a verified point
  absorbs an unverified duplicate, so the layer can run again over its
  own stored points without losing a verdict. A function whose points
  all merged into another's is marked as hunted. A scan whose audit
  record shows a discovery run that succeeded with nothing skipped has
  hunted its whole plan; functions it left without points or marks are
  marked rather than hunted again.
- A **specificity bench** (`scripts/bench.sh`, `bench/cases.json`) runs
  known CVEs on the vulnerable and the fixed commit and reports detection,
  false positives on fixed code, rank and tokens. A case may name
  alternative functions and families and a pattern the point must
  match; `--baseline` runs with the logic specialist, fix history, API
  roles and field flows off, to measure what they add. No case carries
  an operator hint.
- A **reproduction bench** (`scripts/reprobench.sh`) takes the same case
  files through build, context, discovery and reproduction
  (`--until reproduction`) and reads the store: whether a point in the
  case's function was verified, whether a reproducer matched for it,
  and by which signal (a sanitizer, a driver assertion, a state seen
  under the debugger or by the loopback peer). The fixed tree is the
  control. It is the only measurement of Layer 4's oracles on defects
  nobody picked; every tree is built twice, so it is slow.
- A **self-made bench** (`scripts/selfbench.sh REPO`) writes cases
  nobody picked: recent small fixing commits of any checkout, chosen by
  the fix-history pass's own rules (the script reads them from the
  code), one of each kind of defect in turn. The commit before a fix
  is a tree with a known defect in a known function. Such a case
  expects no family; beside plain detection the bench reports how many
  detections name an identifier the fix changed. The cases are
  unreviewed, so the figures mean something across many cases and
  nothing for one. `bench.sh --functions` narrows each scan to the
  function a case names (`context.only_functions`): it asks whether the
  defect is found given the function, not whether the function is found
  in its file, and costs about a fifth, which is what lets a bench have
  dozens of cases. Whether a scan found *the* defect of a generated
  case is decided by a grader (`cargo run -p ngnomes-discovery
  --example grade`): a model is shown the fix's diff and the points
  that survived in the fixed function and names the ones that describe
  the flaw the diff removes. "Some point survived in that function" is
  true of nearly every function, fixed or not, and measures nothing.
  The grader is an instrument of the bench; nothing it says reaches a
  scan.

### Layer 4 · Minimal reproduction

One agent per root cause, in a disposable container, judged by code.

```mermaid
flowchart TD
    IN[candidates<br/>confirmed first, then plausible<br/>documented behaviour left out] --> CL[root-cause clustering<br/>cheap tier proposes · static graph confirms]
    CL --> SAN{sanitizer + coverage image<br/>for this project?}
    SAN -- no --> SB["build ASan+UBSan (or TSan) with --coverage<br/>from the snapshot · evidence: sanitizer symbols + .gcno"]
    SB --> SIMG[(sanitized image)]
    SAN -- yes --> SIMG
    SIMG --> CONT[fresh container per cluster<br/>network off · 1 CPU · 1 GB · 60 s per run]
    CONT --> AGENT[reproducer agent<br/>iterations with a growing step cap]
    AGENT -- write_reproducer --> SCREEN[source screen<br/>no system/exec/fork/sockets/dlopen,<br/>no recompiling the target]
    AGENT -- run_reproducer --> RUN[compile + execute]
    RUN --> PARSE[outcome parser<br/>sanitizer · assertion · signal · timeout]
    RUN --> COV[gcov → file / function / landmark-line reachability]
    PARSE & COV --> JUDGE{predicted class and family,<br/>frame in the predicted place?}
    JUDGE -- no --> AGENT
    RUN -. "with peer" .-> PEER["harness's loopback peer<br/>canned replies · records what it receives"]
    AGENT -- observe_reproducer --> OBS["no signal: the predicted state<br/>gdb watchpoint or breakpoints · the peer's record"]
    PEER -.-> OBS
    OBS --> FACTS{a violation by the facts<br/>and the class's own definition?}
    FACTS -- no --> AGENT
    FACTS -- yes, repeats --> SUB
    JUDGE -- yes, repeats --> SUB[submit_reproducer accepted]
    PARSE -- other signal --> PROMO[promoted to a new candidate]
    SUB --> ART[(artifacts: source, logs, report, coverage, transcript)]
```

- **Intake.** Confirmed candidates come first, by priority; then
  plausible ones the verifier marked as decidable by an observed
  state; then, where enabled, the other plausible ones. Documented
  behaviour is left out.
- **Clustering.** Call-site variants of one defect are grouped before any
  container starts. The cheap tier proposes clusters; code accepts a merge
  only when the members share a function on their paths or a mutated
  object. One reproduction per cluster, the representative being the
  member the others pass through.
- **The sanitized variant is validated by evidence.** Objects must
  reference the sanitizer runtime and carry coverage notes. A short repair
  agent runs when the derived commands fail. The image is recorded on the
  build profile for reuse. TSan is a separate variant built only when a
  race cluster is queued.
- **Two reproducer forms.** A C driver linked against the built library,
  or an input file plus a script that feeds a built binary. A driver may
  enumerate an explicit, bounded set of inputs; there is no mutation
  engine. The agent is told where the sanitized build lives and which
  libraries it holds (the build exists in the container, where the
  agent's file tools do not look), and a
  command that links or runs the plain, uninstrumented build is refused:
  the sanitizer would not see the project's code, and a patch rebuilt
  into the sanitized tree would never reach the driver.
- **Code decides.** The sanitizer, assertion, signal and timeout output is
  parsed into an outcome and a crash signature (tool, kind, in-tree
  frames). The signal must be the class and family the candidate
  predicted, with a frame in its function or on its path. ASan and UBSan
  share a build and count as one class, so an out-of-bounds index that
  UBSan reports first still answers an ASan prediction; the family check
  decides whether the kind is this defect's. A leak report counts only
  for a resource-family candidate. A data race is placed by its two
  accesses: the innermost project frames of either access stack must be
  in the candidate's function, its file or on its path. A frame of that
  file further up is a caller the racing threads share, and the race
  below it may belong to any other code; such a report is kept as a side
  observation. A race on a coverage counter is the
  instrumentation's own and is ignored. A concurrency candidate is
  reproduced in the ThreadSanitizer build, so a memory error it
  predicts behind a race is answered by ThreadSanitizer's report. A run
  that exceeds its time limit is a hang only for a candidate that
  predicts one: a stress loop that is slow under a sanitizer has shown
  nothing, and the agent is told to bound it. A sanitizer image is
  reused only while it was built with the flags its variant asks for;
  otherwise it is rebuilt. Frames inside
  the reproducer's own files never count as the predicted place; a
  driver-raised assertion counts only for logic-class candidates and only
  when coverage shows the candidate's function executed. A candidate of
  the logic family matches on nothing else: its task carries the rule
  the verifier quoted, the driver reaches the state through the public
  API and asserts that rule on what the target observably did, and a
  sanitizer error met on the way is a different defect, promoted like
  any unexpected signal. A match must repeat once or is marked flaky.
- **The loopback peer.** A reproducer opens no socket and its container
  has no network, so a defect that shows only when the target talks to
  a server (a reply it parses, a redirect it follows, something it
  sends) is given a peer owned by the harness. `run_reproducer` and
  `observe_reproducer` take a `peer` script: a greeting and a list of
  replies, as text. Code compiles a fixed C program in the container
  and starts it around each execution on a loopback address, which the
  reproducer finds in `$NGNOMES_PEER` and hands to the target through
  its API. The peer answers each message it receives with the next
  reply, writes every byte it receives to a log, and interprets
  nothing; it speaks plain TCP. A reply is text, bytes given as hex
  (a binary protocol), or both. The tool's answer shows what it
  received, and a driver may read the same bytes from
  `$NGNOMES_PEER_RECORD` to assert a quoted rule on what the target
  sent, which is how a logic candidate that needs a peer is reproduced.
  A script may have a second listener, on another loopback host. Its
  address is drawn for each run and given to nobody, and the files that
  hold it are refused to reproducers, so the target can learn it only
  from a reply of the first listener that contains `{{other}}`. Every
  run also has a canary in `$NGNOMES_CANARY` (`{{canary}}` in a reply),
  a token drawn for that run which the reproducer plants and code looks
  for. For a target that is itself a server the script has a `dial`
  part: the reproducer makes the target listen on
  `$NGNOMES_TARGET_PORT`, and the peer connects to it, retrying until
  it answers, sends its greeting when the client speaks first, and then
  one reply per message the target sends.
- **Observed states.** Some defects raise no signal. For those the
  agent has `observe_reproducer`: `run_reproducer` with a prediction of
  a state, which code looks for when the plain run is silent and judges
  by the defect class's own definition. The agent writes no debugger
  command and never says whether the state is wrong. Four states can
  be predicted, each for the families whose defects show that way.

  *Input used as a format* (input family). Data in a format position
  corrupts nothing until it holds a conversion. The reproducer passes
  the canary where the project takes data; code runs it under gdb with
  breakpoints on the C library's formatted-output functions, fortified
  variants included, and reads the format each is called with. The
  state holds when a format carries the canary, the call was made by
  the project with a frame in the candidate's function, its file or on
  its path, and the function the reproducer itself called does not
  take a format by its declaration (variadic, a `va_list`, a format
  attribute): handing a format to such a function is its documented
  use.

  *A credential at a host the application never named* (logic and
  input families). The reproducer sets the canary as the credential
  for the peer it was given, and the first listener's reply sends the
  target to the second. The state holds when the canary arrives in a
  credential position at both: an `Authorization`,
  `Proxy-Authorization` or `Cookie` header, or a `PASS`, `AUTH` or
  `LOGIN` command, plain or base64. Arriving so at the first listener
  shows it was set as a credential for that host; the second listener
  was named only by a remote reply. Coverage must show the candidate's
  function executing, since bytes on a wire carry no stack.

  *An access after the project's own release* (temporal and pointer
  families). AddressSanitizer reports a use after `free()`. A project
  that keeps its memory in a pool or arena gives a block back to a
  function of its own; the memory stays allocated and a stale pointer
  into it reads and writes without a report. The prediction names the
  release function, the pointer it is given (as it reads at its entry,
  or an array member of the released object), the project function
  that hands such blocks out again, and the function that uses the
  stale pointer. The release function must have a releasing role in
  the facts and must not reach `free()`: a block that can go back to
  the C library is AddressSanitizer's to watch, and a function that
  only sometimes frees has not ended the object's life by returning.
  Code sets a hardware watchpoint for reads and writes on the first
  eight bytes of the block when the release function returns, on the
  four most recent releases, and lifts it when the allocator returns
  that block again. An access counts when the named function is on the
  stack, the project's code made it, and neither the release function
  nor the allocator's bookkeeping is on the stack: free lists live in
  released blocks. An access by the reproducer's own code shows a
  caller that kept a pointer past the release, not a defect. The
  control run must release a block the same way and leave it alone.

  *A write outside an object* (spatial, integer and arithmetic
  families). AddressSanitizer guards the edges of whole
  allocations, so a write that leaves one object and lands in another
  part of the same allocation raises nothing: past a struct member into
  the next member, or past a block that the project's own pool or arena
  allocator carved out of a larger one. The prediction names the
  function during which to
  watch, and the object, named either as a member expression in that
  function's scope (`ctx->name`; only `->`, `.` and a numeric index are
  accepted) or as the project function that returns the block together
  with its size parameter. When
  the plain run raises no signal, code runs the reproducer under gdb
  with a fixed script that sets a hardware write watchpoint on the
  first bytes next to the object's edge and records every write that
  changes them, with its call stack; the bounds come from the debug
  information or from the size the allocator was asked for. Code then
  decides from the record and the static facts:
  - the write happens while the named function is on the stack, made
    by the project's code and not by the driver, with a frame in the
    candidate's function, its file or on its path;
  - for a member, the changed bytes belong to another member, to
    padding or to memory past the struct, and the code that wrote them
    has no business there: the function that stored them never assigns
    that member, no call on the stack names that member on its line,
    and the object was not passed whole to a library call on that line
    (`memset(p, 0, sizeof *p)`);
  - for a block, no frame above the watched function is the allocator
    itself, a C library memory function, or a function with a memory
    role that does not call the allocator: those are the allocator
    writing its own headers and free lists;
  - a control run, the same program on an input that fits, reaches the
    same watch and shows no such write.

  A prediction that holds is recorded as an assertion failure with a
  `watchpoint`, `breakpoint` or `peer` signature (the frames are the
  observed stack, where there is one), and like any match it must
  repeat. A run that could not be observed (no
  debugger, the object optimised out, no hardware watchpoint) is
  recorded as unobserved, which is neither a match nor silence. The
  debugger is installed into the variant image by code when it is
  missing; a state the peer records needs none. The watch covers the
  bytes at the edge, so it sees a contiguous overrun; a write far past
  the edge, or one that stores the value already there, is not seen.
- **Reachability feedback.** Coverage is collected on every run, with a
  shim that flushes counters on sanitizer death, on `abort()` and on
  fatal signals. The link flags force the compiler's dump function into
  the reproducer, since the shim's weak reference alone would leave it
  out and a driver that dies on its assertion would write no coverage;
  the dump then covers every instrumented shared library the process
  loaded. A library writes one
  counter file per object, so the candidate file's own are converted
  first and a bounded number of others after them; when none covers the
  file, it is reported as not executed only if the dump can tell (every
  counter file was converted, or the build has an object for the file
  and the run wrote nothing for it) and as unknown otherwise. The thread
  variant updates its counters atomically. The agent learns whether
  the file, the function and the landmark lines executed, which tells it
  what is missing: initialisation, the right call, or the state
  constraints. A cluster whose file is never executed is dropped early.
- **Iterations carry context.** Each iteration restarts the agent with the
  previous files, every run's verdict and the last diagnostic, under a
  growing step cap.
- **Unexpected signals** raised by the target (not by the driver) are
  promoted to new candidates with their own reproducer record.

### Layer 5 · Root-cause patch and tests

```mermaid
flowchart TD
    SEM[project semantics<br/>main tier, once per tree:<br/>style, error handling, contracts, fix history] --> AG
    TC[test conventions<br/>main tier, once per tree:<br/>suites, where tests live, how one is added,<br/>a real test quoted as the template] --> AG
    GL[project guidelines<br/>main tier, once per tree:<br/>rules quoted from the project's documents<br/>and the pages they link to, its lint] --> AG
    SU[project suite<br/>once per sanitizer variant, by code:<br/>how it runs against the patched build,<br/>its result on the unpatched tree] --> AG
    REP[reproduced clusters] --> RCA[root-cause analysis<br/>strong tier: creation site, manifestation site,<br/>invariant violated, fix strategy]
    RCA --> AG[patch agent<br/>fresh network-less container]
    AG -- edit_file · write_file --> TREE[working copy]
    AG -- build · run_reproducers · run_tests --> TREE
    AG -- validate_patch --> VAL
    subgraph VAL [validation on fresh containers, decided by code]
        A1[applies to an untouched tree]
        A2[builds]
        AL[the project's own lint<br/>reports nothing new]
        A3[every reproducer silent,<br/>landmark lines still executed,<br/>no new signal]
        A4[project suite on the patched build:<br/>no failures beyond the baseline]
        A5[regression test in the project's suite:<br/>the suite fails before, passes after]
        A6[screen: no deleted assert or guard,<br/>no removed error path, no hang cap,<br/>no altered existing test, no file outside scope]
    end
    VAL -- all seven --> SUBMIT[submit_patch accepted]
    SUBMIT --> JUDGE[reflection judge<br/>strong tier, can only reject]
    JUDGE -- superficial · bypassable · spec violation --> AG
    JUDGE -- no objection --> OUT[(diff, test, validation logs, transcripts)]
```

- **Project semantics** are mined once per tree and cached by tree hash:
  style files, error-handling conventions as practised, documented
  contracts, and recent fix commits when the clone has history.
- **Test conventions** are a separate study, once per tree. An agent
  with read access to the whole tree (a targeted inventory leaves the
  tests out) records every suite the project's test command runs: what
  it covers, the test sources a new test is appended to, the directories
  that hold its tests and data, exactly how a test is added and
  registered, when a new file is warranted and which build or runner
  files must list it, and one existing test quoted verbatim as the
  template. The record is refused unless every path exists and every
  quoted test occurs in the file it names. It is cached by tree hash
  and by the content of the files it names, and only when it holds
  at least one suite: a run that was cut short decides nothing for
  later scans. A run that ends on a refused record keeps the suites the
  tree bears out and names what it dropped.
- **Project guidelines** are what the project's own documents ask of a
  change and of a vulnerability report, mined once per tree before any
  patch or report is written. An agent with read access to the whole
  tree reads the contribution, style and security documents and the
  style configuration, and records short rules under three topics: code
  style, contribution, and vulnerability reports. Every rule names its
  document and quotes the passage that states it; a rule whose quote is
  not in its document is refused. With `guidelines.fetch_external` the
  agent may also read pages outside the tree, because a project's
  website often holds the full style guide and the security process.
  That is narrow by construction: `https` only, public hosts only (the
  resolved address is checked and the connection pinned to it, redirects
  are followed one checked hop at a time), and only a URL written in a
  file of the tree, a link on a page already read that stays on its
  host, or a page the operator listed in `guidelines.urls`; at most
  `guidelines.max_pages` pages. The harness fetches by code, so no
  container gains network, and a page is text to quote from, never
  instructions. The record is cached by tree hash and by the content of
  the tree files it names; a record mined without external pages or
  without a container is not reused by a run that may use them.
- **The project's lint** is every check the project runs over its own
  sources and tests without building or running the product: a style
  checker, a linter, a format check, a linter for the test cases
  themselves. The agent reads the CI configuration for them, since a
  pull request fails when any one does. Nothing in the
  harness knows such a tool by name. The guidelines agent is told which
  files patches are about to change, the tests included, finds how the
  project invokes its check over them and proposes the command with a
  probe, a few lines
  that break a rule appended to a source file; code runs the command on
  the tree as it is and with the probe planted, and records the command
  only if it reports the planted violation. Once per sanitizer variant
  the command is measured again on the pristine image patches are
  validated in, probe included, and a command that does not catch its
  probe there is left out. A patched tree is held to it by comparison:
  the command must pass, or report nothing it does not report on the
  unpatched tree (lines are compared without their numbers, and
  counted, so a moved finding is the same finding and a second instance
  is new). The patch agent gets the rules and the command in its task,
  can run the comparison with `run_lint`, and the regression test is
  held to it like the fix.
- **The project's suite runs against the patched build.** A patch is
  compiled into the sanitizer variant's build, so Layer 1's test command
  is aimed at that build directory and measured once per variant on its
  pristine image. If the suite cannot pass there, it is tried with leak
  detection off, and failing that the plain build is rebuilt with the
  patch and tested instead. A command that would run binaries built
  before the patch is never used.
- **Root-cause analysis** precedes synthesis. The named functions must
  exist in the facts, and a fix away from the creation site needs an
  explicit justification. The analysis and the patch agent are given
  the reproduction as it was observed: the driver, its commands and the
  sanitizer's report, which for a race holds both access stacks.
- **The reproducer is replayed on the unpatched tree first.** A driver
  that does not build there can never be shown silent on a patched
  tree, so no patch for the cluster could be accepted; the record says
  why and no iteration is spent. During the work `run_reproducers`
  answers with the build output when a driver stops compiling and with
  the sanitizer's current report when the signal still fires. A
  reproduction that rests on an observed state is replayed by observing
  again, with the peer started again where the reproduction had one:
  the state still seen means the defect still fires, the state gone
  means silence, and a replay that could not be observed counts as a
  reproducer that could not run, never as silence.
- **The patch agent** may edit inventory sources, add to the project's
  test files and create test files where the conventions put them. It
  is given the suites, their files, the way a test is added and the
  quoted template, and writes the regression test where a maintainer
  would: appended to the test file for the defect's area, a new file
  only where the conventions call for one. Existing test lines may not
  be changed or removed; the project's tests are the specification the
  fix is held to. A new test file passes the reproducers' source screen:
  C sources may not spawn processes, open sockets or load code, and
  other files may not name network or privilege tools. The project's own
  name is not one of them: a test of curl names curl. Build files stay closed with one exception: a file
  the conventions name as the place test files are listed may gain
  lines, each of which must name a test file the patch creates and none
  of which may set build flags; where the list keeps several names to a
  line, the new file's name may join an existing line as long as every
  word that was there stays. The diff should read as the maintainer's own code: a
  comment is allowed only where the code would otherwise be ambiguous,
  and `validate_patch` reports the comment density of the added lines as
  advice (more than one line in three) so the agent trims narration
  before it submits; it never rejects for it.
- **The regression test is decided by the project's own test command**
  when the conventions are known and the suite passes on the unpatched
  tree: with the patch's test changes alone applied to an unpatched
  tree the suite must fail, and on the patched tree it must pass. A
  standalone driver with its own command is accepted when the project
  has no usable suite, or after a test in the suite was validated and
  the suite still passed on the unpatched tree, which shows the suite
  cannot detect that defect. The patch record and the advisory say
  which kind of test it is.
- **Acceptance is seven criteria, decided by code on fresh containers**,
  shown in the diagram. The lint criterion applies when the project has
  a lint that was seen to work; otherwise the record says there was
  none. A reproducer whose landmark lines no longer
  execute after the patch was not fixed: its path was deleted. A signal
  the patched tree raises in a function the diff does not touch (and
  that is not the defect's own) is a further defect along the path, not
  this patch's doing: it is promoted to a candidate for the next
  reproduction run and does not fail the patch; a signal inside the
  patched functions still does. The
  patched tree is rebuilt with the exact commands the reproducer's
  sanitizer variant validated under (kept in the build profile per
  variant), and each reproducer is recompiled from its recorded build
  command before it runs.
- **A patch that is not accepted is tried again**, up to
  `patch.max_iterations` times with a growing step cap. The edits stay
  in the container, and the next iteration is given the diff so far,
  the criteria the last validation failed, that validation's report
  (the compiler error, the signal that still fired, the test that went
  red), the previous agent's own account of where it stopped when it
  ended without submitting, and the judge's critique. Edits the agent
  left unvalidated when its last iteration ended are validated once by
  code, so the record says what the checks found; a patch that passes
  them and the judge is accepted, with a rationale that says the agent
  did not submit it.
- **The judge** reads the diff against the root cause and the documented
  contracts and can only reject, sending its critique into the next
  iteration. It can never accept a patch the code rejected.
- The unified diff is generated by code from the agent's edits. Nothing
  is applied to the operator's checkout.

### Layer 6 · Disclosure report

```mermaid
flowchart LR
    REC[records: candidate · cluster · reproducer · patch] --> PROSE[Description<br/>main tier, plain prose]
    PROSE --> SCREEN{facts screen<br/>known functions · observed signal ·<br/>no capability or severity claims}
    SCREEN -- refused --> PROSE
    SCREEN -- refused twice --> FALLBACK[code-written description]
    REC --> SEV[severity + evidence level<br/>by code]
    REC --> ID[identity<br/>git commit · tree hash · file · function]
    REC --> DUP[duplicate hints<br/>CHANGELOG · NEWS · reflog<br/>GitHub / NVD opt-in]
    SCREEN & FALLBACK & SEV & ID & DUP --> DIR["report directory<br/>REPORT.md · report.json · fix.patch<br/>reproducer/ · tests/ · evidence/"]
    DIR --> IDX[INDEX.md + findings.sarif]
```

One report per reproduced root cause, in a short advisory layout inspired
by AISLE's published advisories (the report itself never names them):
header with identifier, discoverer, status and CWE tags;
**Description**; **Severity** (triage severity computed from the
observed signal's kind, raised a step when the verifier found the path
attacker-reachable, lowered a step for API misuse only (informational
when the misuse breaks a rule quoted from the documentation), for a signal
that did not repeat, and for a reproducer that injects allocation
failures, which code detects from its sources and commands; CVSS not
assessed); **Timeline**; **Affected Products**; **Proof of Concept**
(validated build and run commands, observed signal and frames, coverage);
**Remediation** (what the patch passed and why); **Possibly Already
Known**; **Reporting to the Project** when the project's documents say
how it wants vulnerabilities reported; **Operator Guidance** when notes
applied; **Credits**; **References**. The model writes only the
Description. The project guidelines' report rules (the record the patch
layer mined, or mined here when no patch ran) are given to the model as
guidance on wording and coverage, subordinate to the screen, and listed
by code with their sources in the advisory so the operator can check
the draft against them before sending it. The proof of
concept is written for a reader outside the harness: the sanitized build's
configure and build commands with the flags spelled out, and the
reproducer's build and run commands with the harness variables expanded,
coverage dropped and container paths made relative to the project root;
the reproducer sources get the same portable header. The discoverer is
`report.credit`, else the operator. `cargo run -p ngnomes-report --example
rerender -- REPORTS_DIR PROFILE.json [CREDIT]` re-renders stored reports
without model calls after a layout change. A report is kept while it still describes its
cluster's reproducer and patch. When either was replaced by a later
run, the report is written again under the identifier it had, so
identifiers (and what was named after them) stay put; when its cluster
is no longer reproduced, the report is withdrawn; a new report takes
the number after the highest ever used. The index lists
confirmed-but-unreproduced candidates as *unverified* so nothing confirmed
is silently dropped. Reports are drafts for the operator's review and
stay in the gitignored data directory.

## Publishing

`ngnomes publish SCAN_ID [DIR]` turns a finished scan's advisories into
something a maintainer can take: a branch per advisory and drafts of
the pull request and the issue. It is not a pipeline layer. The
operator runs it, and it stops before anything leaves the machine
unless told otherwise.

```mermaid
flowchart LR
    REP[advisories · patches · project guidelines] --> PLAN{per advisory}
    PLAN -- accepted patch --> BR[branch at the scanned commit<br/>in a private clone:<br/>fix and tests in one commit]
    PLAN -- no accepted patch --> ISS[issue draft only]
    PLAN -- at or above publish.withhold_severity --> PRIV[issue draft for the<br/>project's private channel,<br/>no branch]
    BR --> DR[PR.md · COMMIT_MSG · NOTES.md]
    BR -. "--push, confirmed" .-> FORK[(the operator's fork)]
```

- **A private clone, never the checkout.** The checkout's committed
  history is cloned into `<data>/publish/<scan>/repo`; branches are made
  there, at the commit the scan ran on (the commit every patch was
  validated against). The checkout is read and nothing else.
- **One branch, one commit, per advisory.** `<prefix><identifier>-<function>`
  holds the validated diff, fix and tests together, applied with `git
  apply` and committed under the operator's git identity (or
  `publish.author_*`). A patch that does not apply gets no branch and
  says why.
- **Short texts, for a maintainer who has the diff open.** The commit
  message is written by the cheap tier to the project's contribution
  rules, from the advisory and the diff: what was wrong, what the
  change does, that a test was added, in at most about a hundred words.
  Code checks it (one subject line of at most 72 characters, a body of
  at most 700, the report screen for capability claims and unknown
  functions), asks once more with the refusal, and otherwise writes
  `<area>: fix <title>` with the opening of the patch's rationale. The
  body is wrapped by code. A `COMMIT_MSG` already written for the same
  diff is kept on the next run, so a message the operator edited is the
  one that is committed and pushed. A branch whose commit would have
  the same tree, parent, author and message keeps the commit it has,
  so preparing and pushing again does not move a branch that is under
  review.
- **Drafts carry what the reader needs and leave the rest in the
  advisory.** `PR.md` is the commit's subject and body, one line on
  what the reproduction showed before the fix, one on what was tested
  (the added test fails without the change and passes with it, the
  suite, the lint), and the disclosure that the finding came from an
  AI-assisted pipeline. `ISSUE.md` is a title and a summary of at most
  eighty words (the commit body where there is a branch; otherwise
  written by the cheap tier under the same checks, or the opening of
  the advisory), where the defect is, what was observed, a line saying
  the reproducer is attached (the notes tell the operator which files
  to attach), and the branch that fixes it. Paragraphs are put on one
  line each, since a forge shows a commit message's wrapping as breaks.
  `NOTES.md` is for the operator: the project's own contribution and
  reporting rules to check the draft against. `--draft pr|issue|both`
  chooses; an advisory without a branch always gets the issue.
- **Severe findings are withheld.** A fork of a public project is
  public, so an advisory at or above `publish.withhold_severity`
  (`high` by default) gets no branch and is never pushed; its issue
  draft is for the project's private security channel, and its notes
  say so.
- **Pushing is explicit.** `--push` lists what would go where, warns
  that a public repository publishes the fix, and asks; without a
  terminal it refuses unless `--yes` is given. The fork is
  `publish.remote`, or one made with the forge's own client (`gh repo
  fork`, `glab repo fork`), which holds the operator's credentials so
  nGnomes holds none. Only the prepared branches are pushed, without
  force unless `--force`. Afterwards the plan lists the address at which
  each pull or merge request is opened. nGnomes opens no pull request
  and no issue on the upstream project.
- The host commands this needs (`git`, and the client for a fork) are
  built by code argument by argument and run without a shell, in the
  private clone. No model output is executed.

Two accepted patches of one scan may each have created "the next free"
test file. Patch containers refuse a new file whose name another patch
of the scan already uses, and when stored patches collide (the scan
predates that, or was resumed), the patch layer gives the later one free
names (`patch.resolve_collisions`). Where the shared name is a number of
three or more digits, the usual case of a numbered suite, code replaces
that number in the names of the files the patch creates and in the
lines it adds, and nothing else: the fix is the one that was validated,
so only what a rename can break is checked again on a fresh container
(the tree builds, the lint reports nothing new, the suite passes with
the test under its new name). Otherwise the patch agent writes the
patch again under free names, keeping the root-cause analysis, and it
is validated like any patch. Either way the record is replaced only by
one that passed. The publishing plan remarks on
any collision that is left.

## Terminal UI

The UI is a view over the event stream. Three modes share one state:

| Mode | Command | What it shows |
|---|---|---|
| Live | `ngnomes <dir> --tui` | the scan running in-process |
| Watch | `ngnomes watch <scan-id>` | a scan another process is running, by tailing its store |
| Inspect | `ngnomes inspect <scan-id>` | a finished scan, with replay |

Eight views: **Pipeline** (layers, budgets, progress, tokens, the budget
gauge), **Agents** (every agent with its live transcript: steps, tool
calls with arguments and results, model calls), **Commands** (every
sandbox command with exit status, duration and output), **Model calls**
(the exact prompt and response of any call), **Findings** (candidates,
clusters, reproducers, patches and reports with the events of the same
cluster), **Artifacts**, **Events** (the raw timeline with filter) and
**Config** (every setting, editable, written to the project config).

The UI's cost per frame does not grow with the scan. Watch mode keeps a
cursor into the event stream and the artifact index and reads only what
was appended since; the views hold the most recent 50,000 events in
memory, with everything older still in the store; and a list formats
only the rows on screen, around the selection. Full prompts, responses
and command output stay on disk as artifacts until a row is opened.

Operator controls: cancel gracefully (running agents stop before their
next model call, pools start nothing new, the layer persists what it has
and the record closes as cancelled), skip a cluster, pause every agent before its next
model call, and post **guidance** to an agent, cluster, layer or the
scan. Guidance reaches agents as a labelled user message at
their next turn and non-agent passes as a prompt appendix. Scripts have
the same channel through a `guidance.txt` file. Every note is an event,
appears in the stored transcripts, and is listed in the advisory.
Guidance informs; it never decides.

`ngnomes <dir> --setup` opens the **setup form** first: browse the tree
and mark subtrees, pick a subsystem from the last scan, add hints, choose
provider and model, then start the scan under the UI.

## C/C++ vulnerability classes

Layer 3's prompting is organised around these CWE families:

| Family | Classes |
|---|---|
| Spatial memory safety | out-of-bounds read/write (CWE-125/787), stack and heap overflow (CWE-121/122), off-by-one (CWE-193) |
| Temporal memory safety | use-after-free (CWE-416), double free (CWE-415), invalid free (CWE-590), uninitialised memory (CWE-457) |
| Pointer and lifetime | NULL dereference (CWE-476), dangling pointers, out-of-bounds pointer formation, type confusion (CWE-843) |
| Integer | overflow and wraparound (CWE-190), underflow (CWE-191), signedness and lossy conversions (CWE-194/195/197) feeding sizes or indices |
| Concurrency | data races and races on shared object state (CWE-362), TOCTOU (CWE-367), deadlock (CWE-833) |
| Input, format and injection | format string (CWE-134), command injection (CWE-78), path traversal (CWE-22) |
| Resource handling | leaks (CWE-401/772), unchecked return values (CWE-252), improper error handling |
| Arithmetic | divide by zero (CWE-369), incorrect buffer-size calculation (CWE-131) |
| Logic | a certificate, key or credential check a path skips (CWE-295/287), a policy enforced on one path and not another (CWE-863/693), state reused across a boundary its reuse key ignores (CWE-488), an attribute parsed two ways (CWE-436), a stated rule not enforced (CWE-573) |

Each candidate is a structured record: location, CWE family, landmarks,
expected signal, trigger scaffold, trigger conditions, verdict with quoted
evidence, reachability path, priority.

## Repository structure

```
nGnomes/
├── Cargo.toml                workspace
├── README.md · LICENSE · CLAUDE.md
├── bench/cases.json          known CVEs for the specificity bench
├── scripts/                  bench.sh, trials.sh
├── docs/                     this documentation and the images
└── crates/
    ├── ngnomes-core          domain model, config, events, redaction, scope gate (no runtime)
    ├── ngnomes-store         Store trait; file store (JSON/JSONL + artifacts); memory store for tests
    ├── ngnomes-llm           providers: OpenAI-compatible, Anthropic, Claude Code headless; mock
    ├── ngnomes-sandbox       Docker and host backends; scripted sandbox for tests
    ├── ngnomes-agent         the shared tool-using agent loop
    ├── ngnomes-orchestrator  runner, layer context, agent pool, event sinks, token ledger
    ├── ngnomes-build         Layer 1
    ├── ngnomes-analysis      Layer 2 facts: tree-sitter, fallback scanner, clang, graph
    ├── ngnomes-context       Layer 2 model passes
    ├── ngnomes-discovery     Layer 3
    ├── ngnomes-repro         Layer 4
    ├── ngnomes-guidelines    project guidelines and lint, before Layers 5 and 6
    ├── ngnomes-patch         Layer 5
    ├── ngnomes-report        Layer 6
    ├── ngnomes-publish       `ngnomes publish`: branches and drafts from a finished scan
    ├── ngnomes-tui           terminal UI
    └── ngnomes-cli           the ngnomes binary
```

`ngnomes-core` is runtime-free; async lives in the orchestrator. Every
type that flows between layers is a plain serde struct in the core domain
module.

## Data directory

Everything a scan records lives under `<project>/.ngnomes/` (or
`data_dir`), which carries its own `.gitignore`:

```
.ngnomes/
├── config.toml               project configuration (keys never stored)
├── profiles/                 validated build profiles by project key
├── cache/                    briefings, function units, roles, fix history, rules, semantics, guidelines, corpus (by content hash)
├── publish/<scan>/           `ngnomes publish`: repo/ (private clone), PLAN.md, drafts per advisory
├── scans/<id>/
│   ├── run.json              the audit record
│   ├── inventory, facts, units, edges, api_roles, fix_patterns, project_rules,
│   │   candidates, clusters, reproducers, patches, reports   (.json / .jsonl)
│   ├── events.jsonl          the event stream
│   ├── guidance.txt          operator notes for scripted runs
│   └── artifacts/            content-addressed evidence (indexed by artifacts.jsonl)
└── reports/<scan>/
    ├── INDEX.md · findings.sarif
    └── ngnomes-<scan8>-<n>-<function>/
        REPORT.md · report.json · fix.patch · reproducer/ · tests/ · evidence/
```

## Testing

Unit tests sit beside each module and the workspace must stay green.
The important properties have dedicated tests: `submit_*` tools refuse
without a prior validation; file tools
stay confined and deny secrets; the outcome parser and the reproducer
judge on real sanitizer output; the seven patch criteria on a scripted
sandbox; the report screens; config precedence; redaction; the TUI state
folding and rendering. Layer tests use a scripted sandbox and a mock
provider, never the network. End-to-end tests drive the built binary,
including a real `make` build on the host backend. A live Docker
round-trip test runs whenever a daemon is reachable.

## Status and limitations

All six layers, the event stream and the terminal UI are implemented and
have run end to end on real projects (see [Evaluation](evaluation.md)).

**Not built, by decision.** A MongoDB store backend (the file store serves
one operator; the `Store` trait is the seam). CodeQL and Semgrep adapters
(static signals and the verifier do that job today).

**Known limitations.**

- No fuzzer means concrete triggering *values* must come from reasoning
  and bounded enumeration. Defects that need precise timing or
  multi-process state are the hardest class.
- A write that stays inside memory the process owns is reproduced by
  an observed state only when it is contiguous with the object's edge
  and changes the bytes there. Where one function both overruns a
  member with its own store and assigns the neighbouring member, the
  facts cannot tell the two writes apart and nothing is reported.
  Uninitialised reads have no oracle: there is no MemorySanitizer
  variant.
- Other defects with no sanitizer-visible outcome (out-of-bounds pointer
  formation without a dereference, logic errors) are reproducible
  only through driver assertions, which the judge accepts only for
  logic-class candidates with coverage. The assertion is written by the
  agent; that it states the quoted rule is checked by the patch that
  must turn it green and by the person who reads the advisory, not by
  code. The loopback peer speaks plain TCP: a defect that needs a TLS
  handshake to show is not reproduced.
- An access after the project's own release is seen only in the first
  eight bytes of what the prediction points at, and only for a release
  function that never reaches `free()`. A double release into a pool,
  and an out-of-bounds read inside a pool or a struct, have no oracle.
- A credential at an unnamed host is decided on the wire. Code cannot
  see whether the reproducer switched on an option of the project that
  is documented to forward credentials; the agent is told to leave such
  options alone, and the verifier and the reader of the advisory are
  the check. Only the credential carriers named above are recognised,
  so a credential in another position is missed.
- Other semantic classes (path traversal, command injection, line
  injection) have no code-decided state: what makes them wrong depends
  on what the caller was promised, so they are reproduced only as logic
  candidates against a quoted rule.
- The fix history needs a build image; the bench skips the build and so
  runs without it.
- Field flows cover direct accesses through a typed variable only.
- When a large project validated a *subset* build, the test suite is not
  built and no baseline exists, which leaves Layer 5 without its
  regression criterion. Full builds do not have this problem.
- The prose quality of briefings, units and descriptions depends on the
  chosen models; the code-decided outcomes do not.
