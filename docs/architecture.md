# nGnomes architecture

How nGnomes works: what it will and will not do, the rules every layer follows,
how a scan executes, and each pipeline layer in turn.

| Document | Question it answers |
|---|---|
| [README](../README.md) | What is it, how do I install and run it? |
| **Architecture** (this page) | How does it work? |
| [Design rationale](design.md) | Why is it built this way, and what does the research say? |
| [Evaluation](evaluation.md) | What happened when it ran on real projects? |
| [User guide](user-guide.md) | Every flag, setting, key and output file. |

**Contents:** [Scope and non-goals](#scope-and-non-goals) · [Principles](#principles) ·
[Glossary](#glossary) · [System overview](#system-overview) ·
[Execution model](#execution-model) · The pipeline: [Inventory](#inventory),
[1 Build](#layer-1--build), [2 Context](#layer-2--context),
[3 Discovery](#layer-3--discovery), [4 Reproduction](#layer-4--reproduction),
[5 Patch](#layer-5--patch), [6 Report](#layer-6--report) · [Publishing](#publishing) ·
[Terminal UI](#terminal-ui) · [Vulnerability classes](#cc-vulnerability-classes) ·
[Repository structure](#repository-structure) · [Data directory](#data-directory) ·
[Testing](#testing) · [Status and limitations](#status-and-limitations)

## Scope and non-goals

nGnomes is a **reproduce-and-remediate** tool, not an exploitation framework. It
shows that a defect is real with the least that proves it, fixes the root cause,
and stops there. The boundary is enforced in the type system and at run time, not
only promised in prose.

| In scope | Not in scope |
|---|---|
| Context about a codebase: briefings, function units, subsystems, object lifespans | Exploit development |
| **Minimal reproduction**: a crash, a sanitizer report, a failed assertion or a hang; just enough to show the defect and that a patch removes it | Capability maximisation ("obtain a shell", "escalate privileges") |
| Root-cause patches validated against the reproducer **and** the project's own test suite | Chaining findings toward an outcome |
| Coordinated-disclosure advisories with the evidence attached | Permission checks: running it on code you may not test is on you |

How the boundary is enforced:

| What cannot happen | Why not |
|---|---|
| A finding recorded as an attacker capability | `ReproOutcome` has only triage variants: crash, sanitizer error, assertion failure, hang, not reproduced |
| A reproducer that spawns a process, opens a socket or loads code | Reproducer sources are screened before they are compiled, and reproduction containers have no network |
| A reproducer that makes the report it is judged by | It may not name the sanitizer or coverage runtimes in any file or command (their interfaces, macros, annotations, headers), spell a report's first words in a literal or a script, set the runtimes' options, choose the sanitizer's checks, or make one name another at link time: every run is made with the variant's own checks and options. Nor may it name the harness's own files and settings (the peer's, the debuggers' drawn directories and their settings, the sanitizers' log). A debugger's record counts only under the seal of the run's token: a secret written beside the debugger's script once code has ended every process the reproducer left in the container (where the kernel lets no process trace one it did not start), by a command the scan's event log keeps no text of; read and deleted by the script before the program exists, in a debugger the kernel holds non-dumpable (whose memory and environment a program of the same user cannot read) and whose Python reads no per-user startup files; and never written again, since the record's first line is the HMAC of the rest under it. A record the program, or a process it leaves behind, writes in its place cannot carry that seal. The screen refuses the spellings it can see; a report put together at run time still passes, and the judge reads what the run printed ([Known limitations](#status-and-limitations)) |
| A target that talks to the outside | Where a target must talk to someone, the other end is the harness's own loopback peer inside the container: a fixed program that sends bytes the agent supplied as data and records what it receives |
| A fuzzer that hunts | A campaign runs only for an upheld candidate whose trigger is its input, in its cluster's network-less fuzzing container, bounded, stopping at its first crash. What it finds leaves the container only at the candidate's place, decides nothing until replayed and judged, and is never promoted |
| A prediction of what a defect could be used for | A predicted state names a violated invariant (a write outside an object, data used as a format, a credential at a host the application never named). The debugger script only watches: it changes no memory or register of the target and calls none of its functions |
| A ranking by usefulness to an attacker | Work is ordered by who decides the trigger and by the worst technical impact the CWE entry of the class lists. That is a statement about the class; a report states only what was observed |
| A patch that hides the symptom | A patch that deletes an assert or a guard, removes an error path, or caps a loop in a hang cluster is refused by code before any model reviews it |
| A report that claims more than the evidence | Prose that claims a capability the evidence does not show (code execution, shell, privilege) is refused by a facts screen |
| Guidance that decides an outcome | Operator guidance informs an agent. No API lets a note mark something reproduced, validated or confirmed |

## Principles

nGnomes is a harness. A researcher or maintainer runs it with their own models and
keys, against code they are allowed to test. It reports only defects it has
reproduced and patches only root causes. Every layer follows the same rules; the
reasons are in [Design rationale](design.md).

1. **Code decides outcomes.** Whether a build validated, a defect reproduced, a
   patch mitigated it, or a report is sound is decided by code reading execution
   evidence. A model proposes and never asserts.
2. **Facts come from tools.** The call graph, entry points and object touches come
   from static analysis. Model output that contradicts them is stored as a
   discrepancy, never merged.
3. **Claims rest on quotes that code checks.** A finding, a rejection, an
   overturned verdict and a rule each quote the lines they rest on, and code finds
   every quote where it is said to be.
4. **The store is the bus.** Layers read what earlier layers stored and write their
   own results, so a scan can be inspected mid-flight, resumed, or re-run one layer
   at a time.
5. **Everything runs in a sandbox.** Every command an agent runs executes in a
   container holding a copy of the project. The checkout is never modified.
6. **Tool results are untrusted data.** File contents, build output and comments
   come from the target, and the agent loop frames them so.
7. **Work is ordered by stake**: what a point would be worth if it is real, not
   only how likely it is.
8. **Nothing is fitted to a project.** Word lists, gates, prompts and thresholds
   come from the defect classes (CWE entries, C and libc semantics). A project's own
   vocabulary reaches the model through that project's facts, documents and history.
9. **Everything is an event.** Every model call, agent step, tool call, sandbox
   command, artifact and finding is recorded as it happens.
10. **Fuzzing reproduces; it does not discover.** Agents and static analysis
    find and verify defects. For a defect already upheld and reached through bytes
    the target parses, a bounded campaign may search for the bytes that trigger it.
    Its input leaves the fuzzing container only when its own report is a fault of
    the candidate's kind at the candidate's function or at most two calls below
    it, and code replays it as an ordinary reproducer and decides. A fault of that
    kind so close below the candidate may still be another defect there; it is
    taken as the candidate's. Nothing a campaign proposes becomes a candidate.

## Glossary

Each term is used with one meaning throughout.

| Term | Meaning |
|---|---|
| Facts | What static analysis found: functions, types, call edges, entry points, reachability, field touches |
| Unit | The model's annotation of one function: its purpose, its inputs and their trust, what it assumes |
| Point | A suspicious place a discovery pass raised: a function, landmarks in it, a CWE family, the signal expected |
| Lens | The pass that raised a point, recorded as its source: `generalist`, `specialist:<family>`, `rule:<id>`, `history:<commit>`, `hunt:<kind>`, `variant:<id>` |
| Candidate | A point as the later layers see it, with its verdict and priority (`candidates.jsonl`) |
| Verdict | The verifier's conclusion on a point: `confirmed`, `plausible` or `rejected`, each resting on quoted code |
| Trigger | Who decides that a defect is reached: `input`, `caller`, `fault` or `unknown` |
| Impact | The worst technical impact the CWE entry of a point's class lists: memory, boundary, read, stop, hygiene |
| Stake | What a point is worth if it is real: trigger times impact |
| Rule | A requirement quoted from the project's documents or from a specification they link to. A scan's rules are its *rule ledger* |
| Investigation | A strong-tier agent that takes one question no single function answers |
| Cluster | Candidates that share a root cause. One is reproduced for all |
| Reproducer | A C driver, or an input plus a script, that makes the defect show; or the replay of an input a fuzzing campaign found, through its harness and a fixed main |
| Campaign | One bounded libFuzzer run that searches for the bytes that trigger an upheld candidate. It proposes an input; the replay decides |
| Signal | What a reproduction shows: a sanitizer report, an assertion failure, a crash or a hang |
| Observed state | A violated invariant that raises no signal, seen under the debugger or by the loopback peer and judged by code |
| Report class | Vulnerability or bug, decided by code from the records |
| Evidence level | How far a finding got: statically confirmed, reproduced, or reproduced with a validated patch |

## System overview

```mermaid
flowchart TD
    OP([Operator]) --> CLI["ngnomes CLI / terminal UI"]
    CLI --> INV["Inventory<br/>sources, build files, evidence files"]
    INV --> L1["1 · Build<br/>validated profile + snapshot image"]
    L1 --> L2["2 · Context<br/>facts, briefings, subsystems, units, objects"]
    L2 --> L3["3 · Discovery<br/>points, verified with quoted evidence"]
    L3 --> L4["4 · Reproduction<br/>one reproducer per root cause"]
    L4 --> L5["5 · Patch<br/>root-cause diff + regression test"]
    L5 --> L6["6 · Report<br/>advisory directory, index, SARIF"]
    STORE[("Store<br/>.ngnomes/")]
    INV & L1 & L2 & L3 & L4 & L5 & L6 -. "read / write" .-> STORE
    L1 & L2 & L3 & L4 & L5 & L6 -. emit .-> EVENTS[["Event stream"]]
    EVENTS --> TUI["TUI · --verbose · events.jsonl"]
```

Each layer narrows the problem and raises the bar: many suspects early, few
reproduced and patched defects at the end.

| Layer | Reads | Writes | What code decides |
|---|---|---|---|
| 1 Build | the tree | a validated build profile and a snapshot image | the build ran and produced objects |
| 2 Context | the snapshot, the tree | facts, briefings, subsystems, units, object lifespans, edges | the facts; model claims are checked against them |
| 3 Discovery | units and facts | prioritised candidates with verdicts | every finding and verdict stands on quotes found in the code |
| 4 Reproduction | candidates, the snapshot | a reproducer per cluster, with signal, coverage and artifacts | the predicted signal fired in the predicted place, and repeated |
| 5 Patch | reproducers, facts | a root-cause diff and a regression test | seven acceptance criteria on fresh containers |
| 6 Report | everything above | an advisory directory per finding, an index, SARIF | vulnerability or bug, severity, evidence level, the prose screen |

## Execution model

### Orchestrator and layers

The CLI resolves the configuration (defaults, user file, project file, `--config`,
flags) and hands the scope to the orchestrator. The orchestrator runs the layers in
order, each under its time budget, and writes the audit record at the start and
after every layer, so a crash leaves an accurate record.

| Mechanism | How it works |
|---|---|
| Layer contract | A layer implements `Layer::run(&LayerContext)`: it reads from the store, fans out work through a bounded `AgentPool` (`pipeline.max_parallel_agents`), writes results back, and returns a summary. Tasks start in the order they are given, so a pass that ranks its work starts the best first whatever the number of workers. One failing task never cancels its siblings |
| Budgets | A long parallel pass stops *starting* new work past a fraction of its layer's time budget and reports what it skipped |
| Model tiers | Every model call names a tier, mapped to a model per provider: *cheap* for bulk work, *main* for agents and per-function passes, *strong* for planning and verification |
| Token ledger | One ledger records calls, tokens and cache reads per layer. `pipeline.max_tokens_per_scan` and the per-cluster caps count fresh tokens only: tokens served from the provider's cache are reported and not charged |
| Audit record | `ScanRun`: scope, operator, status, and a `StageRecord` (outcome, summary, tokens) per layer |
| Usage limits | A provider that reports its allowance exhausted does not fail the layer. Every call to that model holds, one probe goes out per interval, and work continues from the same step once a call succeeds. Holds are per model; held time is excluded from the budgets. A limit is known by what the provider's messages share (an allowance reached, the page that manages it), since a model's own allowance names no reset. Only after a configured maximum wait is it a provider failure, and an attempt it cuts short is recorded as *interrupted*: a reproduction or a patch whose agent the model stopped concluded nothing, and a resumed scan makes it again in the old record's place |
| Resume | `--resume <scan-id>` skips the layers that succeeded; `--only <layer>` re-runs named layers on the stored inputs. A context layer that runs again replaces what it stored, with the same function ids, so later records still resolve. Where the containers copy the tree, a resume is refused on a tree that no longer holds what the inventory recorded (every file a container receives, by its digest, none added or gone), whatever it runs: a resumed layer would read another tree beside what the earlier ones made. An inventory read again keeps the digests its first read recorded and records none it did not, so they always describe the tree the scan's layers read; a tree changed since is scanned anew |
| Checkpoints | Layers also resume inside themselves: briefings and units are cached by content hash, discovery stores each function's points as it finishes and its verdicts every five, reproduction and patching skip clusters that already have a record. A record stands for its candidate and the members of the cluster it was made for; one to make again is settled by no other. A stored cluster that concluded nothing is made as it was stored, with its id, representative and members, when the intake takes its representative in, whatever `reproduction.only_functions` says of that one, and any of its members is in the intake as `only_functions` narrows it: one left without a record because the operator's cancel or the layer's deadline stopped the run before or during it, one the model cut short, and one the provider's safeguards refused when `reproduction.retry_refused` asks. Its new record takes the old one's place. A representative is reproduced in one stored cluster at most. Only candidates no stored cluster made holds are clustered; a stored cluster neither made nor going with one made is left as it is, and the layer's summary counts it. All of this happens when the reproduction layer runs again: a plain resume runs it after a cancel or a timeout, while a layer that met its deadline and then finished has succeeded, and only `--only reproduction` runs it again |

### Events and artifacts

Model calls, agent steps, tool calls, sandbox commands and findings all emit
events. Each carries its scan, layer, agent and cluster and a sequence number, is
appended to `events.jsonl`, and is broadcast to the terminal UI and to `--verbose` /
`--events`. Full prompts and responses, long tool results and command outputs are
stored as content-addressed, gzip-compressed artifacts with secret-looking strings
redacted; events refer to them by id.

### Sandbox

```mermaid
flowchart LR
    BASE["base image"] --> BC["build container<br/>network on, copy of the tree"]
    BC -- validated --> IMG[("snapshot image<br/>ngnomes/name:hash")]
    TB["tool backfill<br/>network on, fixed install only, no tree"] -- "git, gdb, clang's runtime" --> IMG
    IMG --> SC["sanitizer + coverage build<br/>network off"]
    SC -- "evidence checked" --> SIMG[("sanitized image")]
    SIMG --> R["reproduction containers<br/>one per cluster · network off"]
    SIMG --> P["patch container<br/>network off"]
    SIMG --> V["validation containers<br/>fresh per check"]
    IMG --> FB["fuzzing build with clang<br/>network off"]
    FB -- "evidence checked" --> FIMG[("fuzzing image")]
    FIMG --> F["fuzzing containers<br/>one per cluster · network off · tmpfs"]
```

Everything an agent executes goes through `Sandbox::exec`.

| Backend | Behaviour |
|---|---|
| Docker (default) | Every command runs under an in-container `timeout`, with memory, CPU and pid limits and `no-new-privileges`. A command ran out of its time only when its exit status says so and the wall clock agrees: a command's own `timeout` that ends what it bounds exits as `timeout` does, before the limit, and is reported as that exit status, as the host backend and the test double report it. A command that failed is the command's only while its container still runs, asked of the daemon after it: the client exits 1 of its own when it cannot reach the daemon or find the container, and that is an error, never the command's exit. Only the build container has network, to install dependencies, and a container that installs a tool the harness itself needs into an image: it starts without the tree, runs one fixed install script and nothing else, and is committed under the image's own tag. A validated build container is committed to an image tagged by project key and removed. A container may carry size-capped scratch file systems (`tmpfs`, not executable), whose pages count against its memory limit. A running container can be held to other limits, as one created with them is (memory, with twice it in memory and swap, as the daemon gives a container created with a memory limit alone; CPUs; processes): a tree is built under the limits a build needs and its reproducers then run under theirs. What the container wrote is written back first, a memory size of 0, which is no limit and which no update restores, is refused, and an update the container does not outlast is an error at the update. Every process the container's commands left running can be ended, as is done before a debugger's token is written: all are stopped at once, so none forks past the step, then each is killed but the container's own and the step's own. The kernel resumes some stopped processes itself (a process group a kill orphans, a child its parent's death sends a signal), and a resumed one can fork before the step reaches it, so the step counts what is left by the kernel's count of the container's tasks and, while any is left, stops and kills again from a fresh list. It reads the process table so that no process's name misleads it, and its word counts only where it ran to its end and its whole output is the one line it writes. It holds only where Yama's `ptrace_scope` is 1: below it a process left behind could have taken over one the step spares, above it no debugger in a container can trace the program it starts; elsewhere it refuses, and nothing is sampled or observed. A guard removes containers even on panic, and every resource carries the label `ngnomes=1` |
| Host (`--sandbox host`) | An explicit opt-in for development on trusted trees. It runs commands in the real checkout with no isolation and refuses package installation and other system changes. It holds commands to no resource limits, and ends no process a command left running (the user's processes are the user's own). At a command's limit, everything the command started ends with it, as the in-container `timeout` ends the command's process group |

A command's output is kept by its end, 16 KiB of each stream: that is where a
build's error is. A caller that reads the output as data (a listing of commits, a
file, a debugger's record) asks for it whole, and bounds it in the command itself.

One cluster's failure in the reproduction or patch pool is recorded as a note and
does not fail the layer.

### Agent loop

One agent loop serves every layer. It sends the model a set of tools, dispatches
each requested call, and frames each result as
`<tool_result trust="untrusted-data">`. It stops when a *finishing* tool returns a
value, when the model answers in plain text, or when the step budget is exhausted.
An agent that must end through a finishing tool is reminded when it answers in text.

Finishing tools are where code enforces outcomes: `submit_build`,
`submit_reproducer` and `submit_patch` each refuse unless an identical proposal was
validated by execution just before. File tools are confined to the project root and
deny secret-looking paths. Every agent is labelled and observed, so its steps
appear in the event stream, and steered, so operator guidance and pause reach it at
its next model turn.

## The pipeline

### Inventory

The scan scope is resolved once into the C/C++ sources and build files the later
layers consume. Hidden entries and anything the ignore files leave out are skipped,
except CI workflows, Dockerfiles and build documentation, which are collected as
*evidence files* for the build agent.

The ignore files are each directory's `.gitignore` and `.ignore`, read the way git
reads its own: from the root of the checkout the project is part of, down. That root
is the nearest directory at or above the project that holds a `.git`, a directory
or the file a worktree or a submodule has, found without crossing into another file
system. A project in a subdirectory of a checkout keeps the checkout's rules above
it. Each rule applies from its own directory, a deeper one before a shallower one,
and a rule that leaves out a directory leaves out everything under it. No rule above
the checkout's root applies, so a home directory's `.gitignore` decides nothing for a
checkout kept under it. A project that is a checkout's root, or is in no checkout,
reads no rule above itself. So does a project its checkout's rules leave out, such
as a tree unpacked into a directory the checkout ignores, or a project under a home
directory kept as a checkout whose `.gitignore` says `*`: git would list none of it,
and the scan was asked for it. The same holds where the walk from the checkout's
root cannot get down to the project, because a directory on the way can be passed
through but not listed. `.git/info/exclude` and the user's excludes file are not
read.

A targeted scan takes its sources from the selected subtrees and its build files
and evidence from the whole tree, so the build profile and its cache key are the
same whichever part of a project is scanned.

The inventory keeps the SHA-256 of each source as it read it. A later reader of the
tree compares them to know it still holds what the scan read: the upstream check
refuses to run on a tree that does not.

### Layer 1 · Build

**Purpose.** Build the target in a container, prove the build by what it produced,
and keep the environment so reproducers and patches can be tested in it.

**Reads** the inventory and its evidence files. **Writes** a build profile (setup,
configure and build commands, a subset-build template, the test command, a
sanitizer variant, the compile database path), a snapshot image, a test baseline.

```mermaid
flowchart TD
    INV[inventory] --> KEY["project key<br/>name + build-file hash + generated configs + environment"]
    KEY --> C{"validated profile cached<br/>and its image present?"}
    C -- yes --> REUSE["reuse: nothing runs"]
    C -- no --> SB["build container<br/>copy of the tree, network on"]
    SB --> AG["build agent<br/>reads evidence, runs trial commands"]
    AG -- validate_build --> EV{"objects, executables, debug info,<br/>compile database, tests ran?"}
    EV -- no --> AG
    EV -- yes --> SUB["submit_build<br/>the identical proposal only"]
    SUB --> SNAP["clang and git installed by code<br/>docker commit → snapshot image"]
```

1. **Key and cache.** The project key covers the build files, the generated configs
   and the environment fingerprint, so a changed base image never reuses a stale
   profile. When only build files changed, the old profile warm-starts the agent.
2. **The agent learns the build from evidence.** It reads build files, CI
   workflows, Dockerfiles and INSTALL/README docs, runs trial commands, installs
   dependencies in the sandbox, and submits a structured profile. Build-system
   heuristics (CMake, Meson, Autotools, Make, Ninja, Bazel, SCons, Kbuild) are
   unverified hints in the prompt and the model-free fallback.
3. **Large scans validate a subset build.** Above `build.subset_threshold_files`
   the agent proves a `build_subset` template on a small target, inside the
   operator's paths when the scan is targeted. A small project is built in full even
   when the scan is targeted, so its tests exist for Layer 5.
4. **The test command is run before it is accepted**, once, on the unpatched tree.
   That run is the baseline. A red suite is recorded, not fatal: Layer 5 compares
   against the baseline. A profile that skipped the run (a subset build, the
   model-free fallback) runs the command once after submission.
5. **Tools go into the image.** Before the snapshot, code installs `clang` when the
   clang facts pass is enabled and `git` when the tree is a checkout, so later
   layers can run both with the network off. An older image gets git by one fixed
   install command in a container from the snapshot, unless the configuration turns
   the network or snapshots off; no agent runs there and nothing of the project is
   executed.

**Decided by code**

- `submit_build` accepts only a proposal identical to one `validate_build`
  validated. When another proposal's steps ran in the container after that
  validation, it runs the proposal's steps again first, counting no attempt, and
  accepts it only if they succeed. Every submission writes back the compile database
  validation read, rebuilt or not: the database is exported from that container and
  the snapshot taken of it, and the same proposal validated again over an up-to-date
  tree records an empty one when its build writes the database as it runs. The
  agent's own `run` commands do not count.
- Validation is evidence, not an exit code: object files newer than a marker,
  executables, debug info in a sampled object, and the compile database's coverage
  of in-scope sources. A fresh environment that compiled nothing does not validate,
  unless an earlier attempt of the same run already compiled the tree.
- A test runner that reports an empty suite fails the validation, whatever it exits
  with, and records no baseline. A suite that runs and fails validates.

**Settings that matter:** `build.subset_threshold_files`, `build.max_attempts`,
`build.reuse_cached`, `sandbox.image`. The full list is in the
[user guide](user-guide.md#configuration).

### Layer 2 · Context

**Purpose.** Build the context every later layer reasons over. Facts come from
static analysis; the model annotates on top and is checked against them.

**Reads** the sources, the compile database and the snapshot image: those of this
project's validated profile, by its project key (or of an earlier version of the
project where its own has none), never another project's in a data directory
several share; the facts pass names the profile it read. **Writes** what the table
lists.

| Pass | Tier | Produces | Cached by |
|---|---|---|---|
| Facts | no model | functions, types, call edges, entry points, reachability and depth, per struct type every field read, write, allocation, free, lock and hand-off to a call, and per function its arm differences | |
| File briefings | cheap, one call per file | what the file does, where untrusted input enters, fixed-size buffers, nullable parameters, conventions | file hash |
| Subsystems | strong, once | name, entry and core functions, paths, risk level; they drive Layer 3's schedule and the UI's subsystem picker | |
| Function units | main, one function per call | purpose, inputs and their trust, assumptions about callees. The call shows the function, its briefing, its types and its callees inlined to a budget | body hash |
| Object lifespans | strong | per struct type, every function that touches it; for the most-touched, a narrative of ownership, invariants, off-path mutators and race-prone fields | |
| API roles | cheap proposes, facts decide | which functions allocate (*allocator*), release (*deallocator*) or release what a parameter owns (*clears*) | body hash |
| Edges | from facts and units | call, mutates, allocates, frees, reads; `assumes` from the units; *field flow* from each writer of a struct field to its readers | |

**How the facts are made**

| Source or rule | What it does |
|---|---|
| tree-sitter | Parses every in-scope file. Entry points are the public-header API, `main`, fuzz harnesses (read for entry information; `fuzz_reproducer` may run one as `harness_file`), test programs and operator `entry:` hints. A header template (`x.h.in`) is a header, and a prototype written behind an export macro (`MACRO(type) name(args)`) is a prototype |
| Fallback scanner | Recovers what the grammar gives up on: K&R definitions, decorated prototypes, files derailed by a macro. It finds a name and a span. The function is then parsed again on its own, from the first line of its declaration (a return type often stands on the line above the name), and if that fails, without the conditional-compilation lines inside it (both branches, then the first), so that it has typed parameters and field touches like any other. A function whose alternatives each open a block (`#if A` / `if (x) {` / `#else` / `if (y) {` / `#endif`) has braces that balance only branch by branch: it is found by scanning the file once more with the first branch of every conditional alone. Its calls are read from its code in every branch, without comments and literals. Where its signature is written once per branch, the later signatures stay in its body as the file has it and are left out of that reading: they are no call of its own name, while a call of the name in a later branch is one |
| The project's own words | Read from the project, not guessed. A word is `static` when the tree has a `#define` that says so. A macro that wraps a parameter list for pre-ANSI compilers is known by its shape. Struct members declared inside conditional-compilation blocks are read from every branch |
| clang | When the build image has it, parses each compiled file under the compile database's own flags. Definitions and calls hidden behind macros and conditional compilation are merged in. A function stamped out under a name macro (`PREFIX(scanLt)`) is one record. A unit's dump is read and walked without recursion, whatever its depth: a parser's `else if` ladder nests past any fixed limit, which would have dropped every fact of its unit |
| Excluded definitions | A definition clang did not find in a unit it parsed cleanly is marked *excluded*: the text is there and the build's configuration removes it. Only a complete clang pass makes that call |
| A definition per build configuration | A file may define a function once per branch of a conditional: the implementation, and a stub for the build without it. Each is a function of the tree, also where the grammar reads only one of them, and a call to the name reaches each, and so does a pointer to it, so the implementation and what only it calls stay reachable. A name stands for the definition that is built and, among those, the longest; the tool that shows a function's source shows every definition its file has. What a point or a finding is about is the definition its own record names, never the one its name stands for (see the investigations' findings below); a point whose record the facts no longer have is about the definition of its name in the file it is filed in, and the function a root cause names as its creation site is looked up in that file first |
| Member chains | A member access more than one step deep (`a->b.c`) is a touch on the struct the last member belongs to. The chain is resolved once every file's types are known, and dropped where it runs through a type the tree does not define |
| Members handed on | A member passed to a call (`f(p->buf)`, `free(a->b.c)`) is recorded as handed to, or freed by, that callee. It is the member that is released, not the object: such a line is no release site of the struct, and its function is not one of those that manage it |
| One name per struct | Code declares objects of one struct under several names (`struct _doc`, `doc_t`, a pointer typedef `docPtr`). Every touch is filed under the name the struct's own record carries, and the record lists the others, so the writers of a field under one name meet its readers under another, and a later layer can resolve a type as a declaration writes it. A struct that has only a typedef's name (`typedef struct { … } name_t;`) has its record under that name |
| Type names | Every name a `typedef` declares is recorded, one per declarator (and a C++ `using` alias), with the type it stands for as written: a scalar, a struct by its tag, a function type or a pointer to one. They are the type names the tree gives itself, beside the struct records: Layer 4 tells a type the tree declares from one only code outside it makes by them. They are stored even where the tree declares none, so facts made before they were recorded are known as such |
| Any source | A file in another encoding is read with each stray byte replaced, and a tree nested thousands of levels deep (a generated table, an expression of thousands of terms) is walked without recursion: neither stops the pass |
| Indirect edges | A function whose address is taken, directly or through a file-scope table of pointers, gets indirect call edges, so dispatch through function pointers keeps it reachable. Like a call, the address reaches every definition the function's file has of the name. A table that several files define (one per backend) is, for a reference from another file, the one of the first file in path order, the same each time the facts are made. A table's members are resolved as calls are: a definition in the table's own file, then, for a table a header defines (a copy in every file that includes it), one in the file whose copy is used, then one that is not static. A name a declaration or a definition declares takes no address, however its declarator is written (`char *f(…)`, `int (f)(…)`): a prototype inside a body, or a later function that error recovery took into a body left open |
| Stable ids | A function id is derived from the file, the name and the starting line, so the pass yields the same ids each time it runs on a tree |
| Arm differences | A dispatch (a `switch`, or a chain of two conditions or more, `if` … `else if` …) whose arms make one call, one arm under a test of a struct member and a sibling arm without one: `tftp_connect_for_tx` called in `case TFTP_EVENT_OACK` after a test of `UrlState.upload` and in `case TFTP_EVENT_ACK` with none. Each is kept with its function: the callee, the member under the name its struct's record carries, each arm that tests it with the line of the call and of the test, and each arm that does not with the line of the call. A test is a condition the call is under (an `if`, a nested `switch`, a loop, `?:`, the left side of `&&` and `||`) or an earlier `if` of the same block that leaves it (a guard clause); a local that holds a copy of a member (`int up = s->req.up;`) is the member where it is tested, and the record names the local. What chooses an arm (the value switched on, the conditions of the chain up to the arm's own) keeps a member off the side without, and a member an arm tests on both sides of one condition decides nothing there; nor does a test of the value the call is handed (`if (m->len) put(m->buf, m->len);`), though the arm that makes it is not one without. Left out are the members the function writes itself (a counter, its own state), callees that take a format and a variable argument list (the C library's, a function of the tree that takes a character pointer before `...` or a `va_list`, a callee handed a format at most of its calls, a macro that calls one) and the calls in their arguments, and function-like macros whose replacement calls nothing (`#define ERRCODE(e) (-(e))`; the replacement is read as the preprocessor reads it, past the comments where the grammar's reading of it stops, and a call made through a parameter, `log args`, is a call) and whose name no definition or prototype of the tree declares (error recovery reads `else return ERRCODE(EINVAL);` after a directive as a declaration of `ERRCODE`; a declarator inside a body declares nothing). The dispatches are read from the trees extraction parses, a recovered definition's from its own reading, and filed once every file's types and macros are known |

**What is annotated.** By default only entry-reachable functions and subsystem
cores get a unit (`context.annotate = "all"` widens it), and a narrative is written
only for objects an annotated function touches. Files under `context.skip_prefixes`
and excluded definitions are neither briefed, annotated nor hunted; the graph still
covers them, so reachability through them is kept. `context.only_functions` narrows
annotation, and so hunting, to named functions.

**API roles.** A project's own `free` is in no fixed list of names. A name with no
definition in the facts (a library function or a macro) gets its role from the name
alone. A function of the tree is a candidate when it is named as a release and its
calls reach one, or returns a pointer and its calls reach an allocation. A scan
whose context predates roles gets them at the start of Layer 3.

**Decided by code**

- The facts. Without a model the layer still delivers them and says so.
- A briefing claim the facts contradict is stored as a discrepancy.
- A role claim is kept only where the facts agree: the parameter exists and is a
  pointer, the return type is a pointer, the calls reach an allocator or a
  deallocator.
- A field more than six functions write is ambient state and gets no field flow.
  Field flows cover accesses through a typed variable (`p->len`, `a->b.c`); a write
  through an alias is not seen.

**Settings that matter:** `context.annotate`, `context.skip_prefixes`,
`context.only_functions`, `context.clang`, `context.roles`.

### Layer 3 · Discovery

**Purpose.** Raise suspicious points and establish, with quoted code, which are
real, taking first the ones with the most at stake. The layer is static: it never
runs the target, and its trigger conditions are hypotheses that Layer 4 tests.

**Reads** facts, units, object lifespans and roles; the tree's documents; the git
history, read-only, in a network-less container. **Writes** `candidates.jsonl`
(every point with its verdict and priority), the fix patterns and the rule ledger.

```mermaid
flowchart TD
    S[schedule] --> PREP["what hunters are told<br/>API roles · fix patterns · rule ledger"]
    PREP --> GEN["per-function passes<br/>generalist · specialists · rule checks · variant hunts"]
    GEN --> DD[dedup]
    DD --> TR["triage<br/>refute with a quoted line, or estimate;<br/>say who decides the trigger"]
    TR --> INV["investigations<br/>strong tier, one question across functions,<br/>where the passes point and where the facts' shape does"]
    INV -- "findings: triaged,<br/>seated first" --> VER["verification in rounds<br/>likelihood × stake, until it stops paying"]
    VER -- confirmed --> VAR["variants of confirmed points<br/>investigations asked again"]
    VAR -- "new points: triage,<br/>the seats kept for them" --> VER
    VER -- "rejected, much at stake" --> SL["second look<br/>asked to break the argument"]
    SL -- overturned --> PL[plausible]
    VER --> PRI["priority<br/>candidates.jsonl"]
    PL --> PRI
```

Each step has a section below, except three:

- **Schedule.** The core pool goes first (subsystem entry and core functions,
  touchers of the top shared objects, high-risk subsystems, entry points), then the
  rest by call depth, up to `discovery.max_functions`.
- **Dedup.** Two points are one defect when they sit in the same function, or in a
  function and its direct caller, and their titles and landmarks overlap. A kept
  point is compared by the words of its own text, never by those of the points it
  has absorbed: likeness does not chain. A decision that does not hold and a memory
  or resource fault at the same place stay two points, since different evidence
  settles them. That is a
  rule for guesses. A finding of an investigation carries the lines it rests on, and
  likeness of words says little about it: one question that reports two fields a
  comparison leaves out has reported two defects whose titles differ in a word. Two
  findings are one only when they say the same thing in the same words, and a
  finding that restates a hunter's guess takes the guess's place whole.
- **Priority.** Points are ordered by likelihood × stake × verdict × subsystem risk
  × entry proximity: the order of `candidates.jsonl` and of Layer 4's intake.
  Confirmed points join the project's corpus as calibration examples for later
  scans of the same project, never of another.

#### Trigger, impact and stake

Every point carries **who decides its trigger**. The pass that raises a point says
who, triage says it again with the callers in view, and the verifier's finding
replaces both.

| Trigger | Who decides that the defect is reached | Factor after a verdict | Forecast before |
|---|---|---|---|
| `input` | Data from outside alone: the bytes of a file, what a peer sends, an argument an ordinary application passes through from its user, while the application uses the interface as documented | 1.0 | 0.85 |
| `unknown` | Nobody has said | 0.7 | 0.7 |
| `caller` | The calling application: a call order, an argument no data forces, an option, a callback, a lifetime it gets wrong | 0.4 | 0.55 |
| `fault` | The environment: an allocation or a system call has to fail | 0.3 | 0.5 |

The **impact** of a point is that of its class: the worst technical impact its CWE
entry lists.

| Impact | A defect of the class, at worst | Factor |
|---|---|---|
| memory | writes, frees or interprets memory out of turn | 1.0 |
| boundary | breaks a boundary the program draws: a check, a scope, an identity, or which command, path or peer the input may choose | 1.0 |
| read | reads memory out of turn | 0.8 |
| stop | stops or stalls the process | 0.55 |
| hygiene | loses a resource or an error | 0.25 |

The **stake** is the trigger factor times the impact factor, halved for a misuse of
the interface and halved for a defect the project's policy excludes. A point is
ranked by how likely it is to be real times its stake. Before a verdict the stake is
a forecast and is applied as one: the trigger factor is drawn halfway to that of
`unknown`, the impact factor to its square root. After a verdict it is applied
whole. It is a statement about the class, never about what a defect could be used
for, and no report repeats it.

#### Fix history

A project repeats its mistakes, so its own past fixes are things to look for.

| Step | What happens |
|---|---|
| Read | Git runs in a network-less container from the build snapshot, never on the host. Commits are read in turn from each kind of defect a message names (security, memory, concurrency, found by a sanitizer or fuzzer, leak, the unlabelled fix), newest first, within the last 5,000, up to `discovery.history_max_fixes`. Listings, diffs and files are read whole. A commit that changes more than 120 lines or touches nothing in scope is skipped. The functions a commit changed are those whose lines hold a changed line, once both sides of each file are parsed: a hunk header names the definition above the hunk, which is the previous function whenever a change begins at a function's first lines. A commit is read once and cached by hash; one whose files could not be read is not cached |
| Generalise | The main tier either says the commit is no defect fix or states the pattern: what was wrong, what the fix did, and the identifiers (functions, macros, fields) whose other uses could repeat the mistake |
| Test the pattern on its own commit | With `discovery.history_test`, the statement of the flaw is put to the functions the commit changed, as they were before it and as they are after. It must be true of the code before the fix and false of the code after. The functions of the scanned files are shown, not those of a test the fix came with, and a long function is shown around what the commit changed. A statement that fails is restated once with that result; one that fails again is dropped. A commit whose functions cannot be read on both sides is not tested and its pattern is kept; so is one whose test got no usable answer, and the next scan tries it again |
| Choose sites | The functions the commit fixed come first (was the fix complete?), then the functions that call or touch an anchor, nearest the fix first, up to `discovery.history_max_sites`. An anchor more than forty hunted functions use is a generic helper and selects nothing |

Without a build image, in a shallow clone, or with `discovery.history = false`, the
pass says so and is skipped.

#### Rule ledger

Every other lens starts from a function and asks what could go wrong in it. The
ledger starts from what the project, or the specification it implements, says the
code must do.

| Step | What happens |
|---|---|
| Code chooses the documents | The tree's documentation, ranked by how densely each document states requirements (must, never, only, reject …) about the words the hunted functions are named with. With `guidelines.fetch_external`, also the specifications those documents and the hunted sources link to (an address with a numbered `rfc` in it, or `discovery.rule_urls`), fetched by the allow-listed fetcher |
| The main tier extracts rules | From the most relevant passages, each rule with the verbatim passage that states it |
| Code places each rule | By the words it and its passage share with a function's name and text, rare words counting for more. A rule about nothing the code mentions is placed nowhere |
| Rule checks | The functions with the strongest match get one check each, up to `discovery.rules_max_checks`: their rules and two whole passages. The passages a function's own rules were read from come first, the one that gave it most rules ahead; a passage that only shares words with the function fills what is left. The model compares the passages literally with what the code accepts and reports a point only with the lines that depart from them |

A rule-check point is a logic point marked `rule:<id>` and carries the passage.
`discovery.rules = false` turns the ledger off.

#### Investigations

A security decision is right or wrong against everything it should depend on, most
of which is set somewhere else. Data from outside does its damage several calls
after it entered. An object is released in one function and still referred to from
another, or kept by code it was handed to. Up to `discovery.hunts` strong-tier
agents each take one such question,
with the verifier's read-only tools and a `rules` tool that searches the ledger, for
up to `discovery.hunt_max_steps` steps.

Investigations are few, and each reads far more than a hunter does, so where they
look decides what a scan can find. They run after the per-function passes and
triage, and code aims them from two lists that take turns, two targets of the first
for each one of the second:

| List | What is on it |
|---|---|
| Where the hunters point | The hunted functions, by what is expected to be found in them: the sum, over the points the per-function passes left there, of each point's estimate times its stake as forecast. Several passes that each saw something in one function say more than the best single guess. A refuted or rejected point counts for nothing, and neither does an investigation's own finding. Each function is asked the question that fits the kind of defect most of that sum lies in: `decision` for decisions that may not hold, `holding` for lifetimes where the function has the shape, `surface` for the rest where it takes outside data |
| What the facts' shape suggests | The targets of the table below, the five kinds in turn and the best of each first, whatever the hunters said. These are the questions a hunter that reads one function cannot raise |

A question is put to a function once: a target on both lists keeps its earlier
place. The task of an investigation that starts in a function lists what the
hunters raised there, as guesses to settle with the code they could not see and to
look past, and apart from them what a verifier has already upheld there, which is
not to be reported again. With `discovery.arm_differences` it also carries the
function's arm differences, as the hunters had them. The targets are taken best
first, and the investigations end when `discovery.hunt_dry_limit` of them in a row
report nothing: `discovery.hunts` is a ceiling, not a quota.

| Kind | Target by shape, chosen by code | The question |
|---|---|---|

| `decision` | A function that takes or feeds a security decision (the gate of the logic specialist), or one the ledger holds to a rule. Its rules and passages go with the question | Does the decision hold on every path, and for everything that should bear on it? Something it does not consult, a path that passes it by, a value read in two forms, an error that fails open, an earlier conclusion relied on after a setting changed |
| `completeness` | A function that takes two objects of one struct type and reads some of its fields (a comparison), or writes the fields it reads (a copy). Code lists the fields it deals with and the ones it never touches, and, where the type is held by value in a larger struct through which a caller reaches it, the members beside it there that few functions write and that are read together with the type's fields: what the decision may depend on and is no field of the type | May two objects that differ only in a field left out be treated as the same? Does the decision depend on something that is not a field of the type at all? |
| `surface` | A function where data from outside enters: an entry point, a caller of the C library's input functions, or the first function on its path whose unit marks an input untrusted. Ranked by how much code below takes the data on | Follow the bytes to every place they size, bound, index or select something, and test each check against the extremes |
| `lifecycle` | A shared object with a release site and several functions that touch it, where the scanned code allocates, releases or writes it. Ranked by the share of the object's users that create or release it: a context every function is passed cannot be followed | Can a pointer outlive the object, or can it be released twice or used half-built? |
| `holding` | A function that hands a struct member to code whose name says it may keep it (new, create, init, set, add, register, store …), does not release the member itself, while another function does. Ranked by how many such members there are and how few places release each | Can what is handed on outlive the release? Who keeps the bare pointer, and can the keeper live longer than the owner, or the member be replaced while something still refers to the old value? |

A decision held to rules is often enforced in a function it calls, one named after
what a rule is about: the check that a cookie's domain is no public suffix, under the
function that stores the cookie. Read under the caller's question it is one call of
many. So, with `discovery.callee_targets` (off by default until a bench run shows
these seats pay), code reads the decision's direct callees, one definition per name,
and finds those a rule names: by a word of its name that at most 5% of the ledger's
rules use and at most 0.5% of the tree's function names carry (one name always may),
that no other of those callees carries, where the callee's text shares at least
three words with the rule. A named callee the scan hunts is asked about right after
its caller, as a decision of its own: its lead says which of the caller's rules name
it and by which words, and its task shows those rules first, then its own. The
facts' shape gives up its next seat for it, so the hunters keep two seats in three,
and the callees its own rules name follow it the same way. It is the function's one
decision question: a callee whose own target came earlier keeps that place. Which
callee to ask about is decided by code from names and bodies; what the agent
concludes there stays its own. The share of the tree's names was chosen by reading
curl's word list, and as a share it lets more words through the larger the tree is:
it is to be replaced by a test that follows from the class before the seats are
switched on.

With fewer targets than investigations, the best ones are asked a second time. The
second run comes after the first and is told what the first examined and reported,
and asked for a different invariant: two runs on one prompt at once settle on the
same one.

A finding is a point marked `hunt:<kind>`, with its lines and its rule in the
description. It is deduplicated, triaged, and verified by an agent that did not
raise it, whatever anyone scored it.

An investigation may also meet a case in which a check is skipped or a step runs
twice and judge it harmless. That judgement closes nothing. The case goes in
`set_aside[]` with the line it rests on, and becomes a point marked `aside:<kind>`
for the verifier, unless a passage of the tree, found there by code, says the
behaviour is intended.

A finished investigation is not run again by a resumed scan, whether it submitted
findings or ended without, and a point one raised does not stand in for hunting its
function. `discovery.hunts` is an allowance for the scan, not for the run: a resumed
scan plans from the points it has by then and starts only as many investigations as
the earlier runs left.

#### Per-function passes

| Pass | Tier | Runs on | Marks its points |
|---|---|---|---|
| Generalist | cheap | every scheduled function, the whole CWE checklist, at high recall | `generalist` |
| Specialist | main | a function and a family that static signals or the generalist flagged | `specialist:<family>` |
| Rule check | main | functions the ledger governs | `rule:<id>` |
| Variant hunt | main | functions a fix pattern selects, with the patterns and their diffs | `history:<commit>` |

A point names control-flow landmarks (never line numbers), the CWE family, the
signal expected (ASan, UBSan, TSan, assertion, hang), a score, who decides the
trigger, and the trigger scaffold and conditions as hypotheses.

Every hunter is told, beyond the function's code, what the facts show around it:

| Shown | Why |
|---|---|
| The memory roles of the functions it calls | A wrapper around `free` is a release, whatever the project calls it |
| For the fields it reads, which other functions write them | The writer decides whether the value can be trusted |
| For the fields it writes, which other functions read them | Each reader counts on the value on every path that leaves the function |
| State its callers test before calling it, which it sets only through a function it calls | A path that does not reach the write leaves the flag as it was, and the callers run the step again |
| The members it hands on that another function releases | Whatever keeps the pointer must not outlive the release |
| What its callers assume it guarantees | Each caller was annotated alone; only this side can say whether the assumption holds |
| Its arm differences (`discovery.arm_differences`, off by default until a bench run shows they help), one line each, every one up to 40 a function, in the order the facts record them: the callee, the arm that tests the member with the tested line as the function has it (its text the first time the line is shown, and the local it tests the member through, where it tests a copy), and the arms that do not. A function past 40 keeps the calls the smallest share of their arms make without the test, and the block says how many it leaves out | A handler chosen by a value someone else sends may act without checking this side's own state (what it asked for, its mode, its role) where a sibling arm checks it. Code finds the shape and not which differences are meant, which most are; where the arms are meant to agree, the tested line is quotable as the code that enforces the rule on a sibling path, and the heading says so only of those. The triage, the verifier of a point in the function and an investigation that starts there are shown the same lines |
| The definitions of the constants it uses that hold a number, and of the macros it calls that compute something (`discovery.definitions`) | A length cannot be judged against a name: what a limit is worth is in a header. They are read from the whole tree, also in a scan pointed at a few files. A name the function's own file defines is shown with that file's definitions alone, which are what its code means; any other with the headers', and the hunter is told that a header's is shown whether or not the file includes it, and that which of a name's definitions applies depends on the build. A definition made only where the name is not yet defined (`#ifndef NAME`, `#if !defined(NAME)`, the `#else` of `#ifdef NAME`) is marked as such: a header included before it, or the system's, gives the value in force, so where a file's own definitions of a name are all such defaults the headers' are shown after them |

An agent that asks for a function's source is given the same definitions and
field flows with it, since agents seldom ask for them: in one scan's 62
investigations the source tool was called 310 times and the field-flow tool twice.

Where the specialists run:

| Family | Runs when |
|---|---|
| Every family but logic | Only where data from outside is in play: Layer 2 marked an input of the function untrusted, or the generalist has just raised a point there that input alone triggers (`discovery.specialists_everywhere = true` lifts the condition) |
| Temporal | Flagged also by a call to any function with a release role, not only libc's names |
| Input | Flagged also wherever Layer 2 marked a parameter untrusted |
| Concurrency | Only in trees that use threads or locks, or for functions whose unit mentions re-entrancy. Elsewhere its points keep half their score |
| Logic | The function takes or feeds a security decision: its name, or what Layer 2 says it is for, read against the vocabulary of the CWE entries the family covers (verify, authenticate, authorize, certificate, credential, signature, trust, policy, permission, privilege, session, pin); or the generalist scored a logic point there 0.3 or higher. `discovery.logic = false` removes the class from every prompt |

Each specialist prompt states how defects of its family come about, as causes; none
describes a particular past bug. `discovery.ensemble = 2` runs the generalist twice
and keeps the union.

#### Triage

One main-tier call per function shows the function as the hunters saw it, the
source of up to four of its callers, and every point raised against it. For each
point the model either quotes the line that rules it out, or lets it stand with an
estimate of how likely it is that what the point describes really happens. The
estimate is of whether the defect is there, not of how much it matters: that is
ranked separately, by the stake. A line that prevents the defect in only some of
the cases a point covers refutes nothing. The model also says who decides the
trigger.

Triage issues no verdict. A standing point is ranked by its estimate from then on,
a refuted one goes to the back of the queue, and the generator's score stays on the
record. A point meets the verification threshold by the higher of the two scores, so
triage can bring a point its generator undersold into reach and takes none out.

#### Verification

The verifier is a strong-tier agent with read-only tools: file reads, grep over the
whole tree (so the documentation is found), callers, callees with their memory
roles, path to entry, function source, units, object lifespans, and the writers and
readers of a struct field. The tools that take a function also take a file: without
one they answer for the definition the name stands for, and a point whose name has
several definitions tells the verifier which file to give. With
`discovery.arm_differences` the point comes with its function's arm differences, as
its hunters and its triage saw them. It must trace a path from an entry point and
check every guard. It may correct a description. A run that ends without a verdict
is repeated once.

| Verdict | What it takes | What follows |
|---|---|---|
| `confirmed` | The reachability path and the quoted missing or wrong guard. A logic point also needs its rule | Reproduced first |
| `plausible` | Not refuted, but something could not be established statically | Kept with lower priority; reproduced after the confirmed points |
| `rejected` | Quotes of the code that prevents what the point describes, and `remaining_cases[]`: every case those quotes do not cover (empty when there is none) | Ends the point, unless a second look overturns it |

`rejected` is a statement about the code, never about consequences. A defect that
does happen in some case, and that the verifier judges harmless, unlikely or a
design choice, is confirmed or plausible; the judgement goes into the severity, the
trigger and the policy quotes, which rank the point and class its report. Only the
project's own documentation, quoted, makes a remaining case intended behaviour.

A verdict also settles:

| Question | How |
|---|---|
| Who decides the trigger | Input data alone makes a point attacker-reachable. A trigger the calling application decides sends the verifier to the project's documentation: it quotes what the documentation says about the call sequence, each passage with its file, and is reminded once when it submits none. The verdict also records `fault_only` and the `configuration` a trigger needs when it is not the default |
| Documented behaviour or misuse | A point whose trigger breaks a quoted rule is documented behaviour: not reproduced, patched or reported, and listed in `INDEX.md` with the rule. A misuse of the interface with no rule found against it is not reproduced either unless `reproduction.include_misuse` asks, and is listed apart |
| The project's own security policy | Code finds the policy documents by what they are called (a file whose name says security, vulnerability, disclosure or threat) and shows the paragraphs that classify with every point. When one says a defect of the point's kind is not treated as a vulnerability, the verifier quotes it in `policy[]`. The point is still real and still fixed; it ranks behind the others and is reported as a bug, with the passage |
| A logic point | No sanitizer speaks for it, so it is confirmed only against a rule: where the project states what should happen (the option's documentation, a header or source comment, a test, the code that enforces the same rule on a sibling path), quoted with its file, or a rule of the ledger. A rule found only in an outside specification is named and the point stays `plausible`, and so does a point for which the tree states no rule either way. Where the documentation says the behaviour is the intended one, the verifier quotes it and rejects |
| An observable state | A point with no rule whose defect shows as a state Layer 4 decides by code (for example a credential sent to a host the application never named) is marked `observable` with the state's name. It is recorded `plausible`, and reproduction takes it right after the confirmed points |
| The report it predicts | A verdict that does not reject names the report the defect raises when it happens, by the name Layer 4's parser gives a run's report: a sanitizer and its kind (`asan heap-use-after-free`, `ubsan shift`), `assertion`, or `none` for a defect nothing reports. The names are a list the code owns, of the reports the sanitized builds raise, and a name off it is refused; the verifier is shown how a name reads by one example of each sanitizer, so that no kind is offered as the answer. A logic point predicts `assertion` or `none`: a decision that does not hold corrupts nothing. Reproduction accepts that report where the claim's own function raises it, whatever the point's family (below); the reproduction agent is told it and cannot change it |

**Which points the verifier sees** is decided in rounds:

| Rule | How |
|---|---|
| Order | Each round takes the best points still unverified, by priority times a weight for how often the point's stratum (a CWE family and a lens) has held so far: a confirmation counts one, a plausible verdict half, a rejection nothing. A stratum with few verdicts is taken to hold as often as the scan as a whole. The weight is bounded (0.67 to 1.5). Three points per function go first, so one noisy function cannot fill a round |
| Seats | Every finding of an investigation is seated first. A fifth of each round is kept for each other grounded lens (`rule:`, `history:`, `variant:`, `aside:`): those points rest on something outside the model that raised them, or, for a case set aside, were argued against by the agent that raised them. Of the seats that are then left, no CWE family takes more than half while points of another family wait |
| Stop | The ceiling `discovery.max_points_verified`, the token budget `discovery.verify_token_budget`, the layer's time, an empty queue, or one of two floors over the last `discovery.verify_yield_window` verdicts: fewer than `verify_min_yield` of them found a defect, or their worth averaged under `verify_min_worth`. A verdict's worth is its credit as a find times the stake the verifier established |

#### Variants and second askings

A mistake is seldom made once, and a question that found one thing wrong has seldom
found everything. After verification, up to `discovery.variants` of each:

| Pass | What happens |
|---|---|
| Variants | A confirmed point with enough at stake is generalised in one main-tier call: what is wrong, in terms that apply to other code, and the identifiers it hangs on. Code keeps the identifiers the facts know and picks the sites as for a past fix: the function the defect is in, then the users of its anchors. Each site gets one variant hunt, and its points are marked `variant:<id>`. A variant is never itself a seed, nor is a misuse of the interface or a point the policy excludes |
| Second askings | An investigation with a finding the verifier upheld (confirmed or left plausible), with enough at stake, is asked once more. It is told what is on record in the functions it reported in, upheld or rejected, and asked for what the first answer did not cover |

The new points are folded into the stored ones and triaged. So that they meet a
verifier, the queue leaves a fifth of the ceiling's seats for them. They are then
verified in a pass of their own, bound by the ceiling, the token budget and the
layer's time but not by the floors on yield, which describe the tail of the queue;
and the seats they leave unused go back to the queue, which continues where it
stopped. When nothing they raise could be verified (the ceiling is reached, the
budget is spent, time is low), neither pass runs and nothing is marked as done, so
a resumed scan with room runs them.

#### Second look

A rejection ends a point, and requiring quotes does not make one right: every quote
can be real and the inference from them wrong. Up to `discovery.challenges` rejected
points are chosen by what they would be worth if the rejection were wrong, points of
a grounded lens first among equals.

Each goes, with the rejection's argument and quotes, to a second strong-tier agent
that did not write it. It is asked not to verify the point again but to break the
argument: another path past the guard, another writer of a field said to be always
valid, a bound that fails at an extreme, a passage that does not say what it was
quoted for. It may uphold the rejection, saying what it examined, or overturn it. A
rejection is looked at once, and its argument stays on the record.

#### Decided by code

| What | The rule |
|---|---|
| Fix patterns | A pattern keeps only identifiers the facts know and is dropped when none is left. Code picks where it is hunted |
| Rules | A rule whose quote is not in its passage is dropped. A sentence a rule check copies from a passage must be found there before it joins the ledger |
| Findings | `submit_findings` finds every evidence quote in the function it names, or refuses the finding. A finding is filed under the definition of its function that holds every line it quotes from it, whatever definition the name stands for; it is refused when that definition is one the build leaves out, and when no one definition holds them all, with which definition holds which line. A finding about a decision must quote its rule (a passage of a tree file or of the ledger) or name the outside specification. A sentence quoted from a passage the ledger was read from, a fetched specification included, is found there by code and joins the ledger as a rule, so the verifier can hold the point to it. At most six findings; after two refusals the sound ones are taken and the rest dropped |
| Triage | A refutation counts only when the quoted line is in the source that was shown |
| Verdicts | `submit_verdict` refuses a rejection or a confirmation without quotes, a contract, rule or policy passage that is not in the file it names, and a predicted report that is not on the list. A policy quote must come from a policy document |
| Rejections | A rejection must list its remaining cases. One that names a case the quoted code does not cover is refused unless a passage of the project's documentation, found in its file, makes the case intended |
| Cases set aside | A case an investigation sets aside stands on a line found in a built definition of the function it names, and is filed under that definition. It is dropped as a point only when a passage found in the tree permits it |
| Rejections that lean on other code | A rejection whose text names a struct field the function never touches is refused until the write of every function that writes the field is quoted from that function's own source. Fields with many writers are ambient state and are not asked about |
| Logic verdicts | A logic point without a rule cannot be `confirmed`: the tool refuses it, and code checks again when the verdict is recorded. An `observable` mark must name a state the point's family shows as |
| Overturns | `submit_challenge` overturns a rejection only with lines found in the functions it names. An overturned point becomes `plausible`, never `confirmed` |
| Merging | A point that carries a verdict is never merged away or rewritten: two verified points stay two, and a verified point absorbs an unverified duplicate. The same holds for a finding of an investigation, and neither a finding nor a variant of a confirmed defect is folded into a point a verifier has settled: it may be what that verdict missed. The layer can run again over its own stored points without losing a verdict or a finding: a resumed run folds only the points no earlier run ranked, triaged or verified, and what was folded once is not compared with itself again. A triage goes with the text it was written about: a point that takes a newcomer's text, because the newcomer scored higher, is triaged again on the new claim. The signal the claim expects goes with the text too, and within a family a merge never loosens it: where the surviving claim names no signal, which reproduction would match against any, the merged point keeps the other's, if the other claim is of the same family; across families the survivor keeps its own, which may be none. Reproduction builds the target for the family the point keeps, and another family's signal may be one that build never gives: a race's thread-sanitizer report is not in the address-sanitizer build a temporal point gets |
| Verdict arguments | `submit_verdict` reads its arguments once, and what it checked is what is recorded: a verdict that cannot be read is refused with the reason, never accepted and stored as something else |

**Settings that matter:** `discovery.hunts`, `hunt_dry_limit` and `hunt_max_steps` (investigations);
`max_points_verified`, `verify_min_yield`, `verify_min_worth` and
`verify_token_budget` (when verification stops); `variants`; `challenges`; the
switches `logic`, `rules`, `history`, `history_test` and `triage`; and
`guidelines.fetch_external` with `discovery.rule_urls` (specifications outside the
tree).

### Layer 4 · Reproduction

**Purpose.** Show that a candidate is real: one agent per root cause, in a
disposable container, judged by code. A reproduction is the predicted signal in the
predicted place, or a predicted state, and it must repeat.

**Reads** candidates, the snapshot image and the facts. **Writes** clusters,
reproducers (sources, commands, outcome, crash signature, coverage, approach,
fuzzing campaigns), the sanitized image and, with fuzzing on, the fuzzing image,
and candidates promoted from unexpected signals.

```mermaid
flowchart TD
    IN["intake<br/>confirmed, then observable, then plausible"] --> CL["clustering by root cause"]
    CL --> SIMG[("sanitized image<br/>ASan+UBSan or TSan, with coverage")]
    SIMG --> AGENT["reproducer agent<br/>fresh container per cluster, network off"]
    AGENT -- write_reproducer --> SCREEN["source screen"]
    AGENT -- run_reproducer --> RUN["compile + execute"]
    RUN --> PARSE["outcome parser<br/>sanitizer · assertion · signal · timeout"]
    RUN --> COV["coverage<br/>file, function, landmark lines reached"]
    PARSE & COV --> JUDGE{"predicted class, and family<br/>or predicted report,<br/>frame in the predicted place?"}
    JUDGE -- "no: feedback" --> AGENT
    AGENT -- observe_reproducer --> OBS["predicted state<br/>gdb watch or the peer's record"]
    OBS --> FACTS{"a violation by the facts<br/>and the class's definition?"}
    FACTS -- no --> AGENT
    JUDGE -- "yes, repeats" --> SUB["submit_reproducer accepted"]
    FACTS -- "yes, repeats" --> SUB
    AGENT -- fuzz_reproducer --> CAMP["one bounded libFuzzer campaign<br/>fuzzing container, network off"]
    CAMP --> GATE{"its own report: the candidate's<br/>kind at the candidate's function?"}
    GATE -- "no: one line, no bytes" --> AGENT
    GATE -- "yes: minimized, read out" --> REPLAY["replay through the harness<br/>against the sanitized build"]
    REPLAY --> PARSE
    PARSE -- "another signal, not in a replay" --> PROMO["promoted to a new candidate"]
    SUB --> APP["approach read from the reproducer's source"]
```

1. **Intake.** Confirmed candidates come first, by priority, so by stake; then
   plausible ones the verifier marked `observable`; then, where
   `reproduction.include_plausible` allows, the other plausible ones. Documented
   behaviour is left out, and so is a candidate that only a misuse of the interface
   reaches, unless `reproduction.include_misuse` takes those in.
2. **Clustering.** Call-site variants of one defect are grouped before any
   container starts. The cheap tier proposes clusters; the representative is the
   member the others pass through. On a resume, a record that stands settles its
   candidate and the members of the cluster it was made for, the ones the report
   layer counts with it, and no other cluster's. A member whose own record is to
   be made again is settled by none. A stored cluster that concluded nothing,
   because no run reached it, the model or the layer's deadline cut it short, or
   the provider refused it and the operator asks for it again, is made as it was
   stored when this run's intake takes its representative in, whatever
   `reproduction.only_functions` says of that one, and any of its members is in
   the intake: the run that stored it took it in that way. One whose
   representative the intake leaves out for what it is (rejected, a misuse the run
   leaves out, plausible where plausible points are not taken, no candidate any
   more) is not made, and its members in the intake are clustered afresh; a record
   of it that concluded nothing is not made again, and the summary counts such
   records. Stored clusters overlap where an earlier version clustered afresh on a
   resume, so they are taken in order: those whose record is to be made again
   first, then the rest, the one stored last first. A representative is reproduced
   in one of them at most. A cluster whose representative is reproduced in one taken
   before it goes with that one, and the representative's new record takes the
   place of each record it had that concluded nothing. A cluster no record names
   goes with one that holds its representative as a member, whose record will stand
   for the representative, and is not made when the clusters made before it take
   every member of it in the intake. One whose record is to be made again is made
   whenever a member of it is in the intake, so that its record is replaced. A
   cluster that goes with one made takes nothing: the members of the intake it
   holds that no cluster made lists are clustered afresh, or no record would name
   them. A stored cluster neither made nor going with one is left as it is, and the
   summary counts it, once for each reproduction it would be: its representative
   is outside `reproduction.only_functions`. A cluster made as stored keeps its
   members, those the intake now leaves out among them, and once a reproduced
   record is filed under it, its representative's or one promoted from a signal
   found while it was reproduced, the report layer counts every one of them as
   reproduced: none is listed as unverified, refused, left out as a misuse or
   documented behaviour. A record whose candidate is documented behaviour counts
   none of them: it shows the library working as documented.
3. **The sanitized variant.** ASan+UBSan with `--coverage` is built from the
   snapshot with the network off. Every check ends the run where it fires but
   alignment, which is reported and gone past. The flags go into the environment and into the
   arguments that would take its place (`configure CFLAGS='…'`, `make CFLAGS=…`,
   `-DCMAKE_C_FLAGS=…`). A short repair agent runs when the derived commands fail or
   build without coverage notes, and each proposal it validates is held to the same
   rule. A proposal that validated is kept as it validated: when the repair ran
   anything in its container after that (another proposal, which first deletes
   every coverage note, or a command), the proposal is built again in a fresh
   container from the plain snapshot, or, where it needs what the repair did
   before, in the repair's own, and that build's evidence is recorded. When nothing
   it proposes leaves coverage notes, the last build that had the sanitizer is made
   again in a fresh container from the plain snapshot, never in the one the repair
   worked in, and kept; the layer says so. A gcov counts only when it reads one of
   the build's own notes. A unit whose code all sits under a false conditional
   leaves a note of no functions, which gcov reads as no files, so the twenty
   largest notes are tried and one that names a file is enough. The build profile
   records which images carry coverage notes, so a reused image is read the way it
   was built, and a run in one without them reports what it reached as unknown. It
   also records the flags each image was made for, and the image is reused while
   those include every flag its variant asks for today; a record from before that
   is read from its commands, an argument that lacks a flag counting as built
   without it. A recorded variant is rebuilt with today's flags written into its
   `CFLAGS=…` and `-DCMAKE_C_FLAGS=…` arguments, in whichever of its commands they
   stand: a CMake configure may sit in a variant's build list. TSan is a separate
   variant, built only when a race cluster is queued.
4. **The agent writes a reproducer**: a C driver linked against the built library,
   or an input file plus a script that feeds a built binary. A driver's own search
   stays a bounded enumeration of an explicit set of inputs; for bytes a target
   parses the agent may instead write a fuzz harness (below). Each iteration
   restarts the agent with the previous files, every run's verdict, the last
   diagnostic and the last attempt's own account of where it stopped, under a
   growing step cap. Each attempt is told its budget and that what it only read
   is not carried; at half of it the agent is reminded to run what it has, and
   the last step asks for notes for the next attempt. The last attempt is told
   that none follows, and its last step asks for a run or the submission.
5. **Every run is judged** and answered with reachability: whether the candidate's
   file, its function and its landmark lines executed. That tells the agent what is
   missing: initialisation, the right call, or the state constraints. A run that
   matched is told only what executed, and one that raised another signal is not
   told that none fired. A cluster
   whose file is never executed is dropped early. Only the project's counters
   speak for the file: the reproducer's own sources are never taken for it, and a
   file with no counters of this run counts as not executed only when the build
   has coverage notes of its own and gcov read every counter file it was given:
   GCC's gcov reads clang's counters as no files, and `llvm-cov gcov` writes no
   JSON. The judge believes coverage, when it says the candidate did or did not
   run, only where it is valid: the dump holds counters of a file of the tree
   outside the reproducer's own directory (a run linked against a build without
   the variant's coverage writes the driver's and the shim's alone, and then
   every project file reads as never run), it was taken for this candidate (a
   promoted candidate's run was made for another), and the claim was not
   corrected to a function in another file, of which the candidate's file says
   nothing. A frame of the report's own stack that is the candidate's, by its
   name in its file or at a line of its range, shows that it ran whatever the
   dump says; a function of its name in another file, as every file may define
   a static of one name, shows nothing of it. A file is a file of the tree by
   its path, in the dump as on a stack: the longest file of the tree a path
   names, else the file the path ends, or that ends it, at a directory
   boundary. A path in the dump is read in the directory its unit was
   compiled in, which gcov records beside it, and taken relative to the tree:
   a build that compiles each unit in its own directory names its source by
   the name alone. Another file with the same name (two `utils.c` in two
   directories) is another file, its counters say nothing of the candidate's
   lines, and a fault in it at a line of the candidate's range is not the
   candidate's: read by the name alone, such a fault matched, and with a fix
   that writes lines above the candidate's function in the candidate's file,
   the range moved past it and the same unchanged report read as silenced.
6. **Unexpected signals** raised by the target, not by the driver, are promoted to
   new candidates with their own reproducer record, and only from a frame of a
   function the project compiles: a definition of the facts, built, in the file
   the frame names. A word of a report's format read as the function, or a
   program of the tree the build never compiles, names no function a defect can
   be in. The signal came from the approach of the reproducer that raised it, so
   the new candidate carries the misuse of the interface that the verdict of the
   candidate being reproduced says reaches its defect, a reason it is a bug. Not
   the documentation that rule was quoted from: it governs that candidate's own
   call, and the signal need not come from it (a setup call before the misuse
   raises one too), so it makes the signal no documented behaviour. Not that
   defect's failing environment or configuration either: the signal's own
   record says what its run injected, read from the files that run built and
   ran. Who decides its trigger was never asked and stays unknown, what that
   verdict says of the defect itself (the policy, the predicted report, whether
   input reaches it) is not carried, and a rejected verdict carries nothing. The intake never takes a promoted
   candidate in, whatever it carries: its record stands. A run that replays an
   input a fuzzing campaign found promotes nothing: a search aims at no defect.
7. **The approach is read from the accepted reproducer.** Code parses its sources
   and records the project functions it calls that no entry point names, the fields
   it writes of structures defined outside the public headers, and, apart, the
   fields it writes of the interface's own structures (stated in the report, not
   judged). A call or a field counts as internal only on what the reproducer itself
   shows: a prototype it declares for the function, a non-public file of the tree
   it includes. A name that merely matches one in the tree is not evidence. The record lowers the computed severity and makes the report a bug
   report. It does not undo the reproduction, which still serves the patch.

When a provider's safety layer refuses a reproducer transcript, the next iteration
runs on the strong tier. The second refusal ends the cluster. Its record, like that
of a cluster whose every iteration was refused, is marked *refused*: nothing was
concluded about the candidate, so it is not counted as not reproduced. A refusal
that comes after a run of the same iteration matched ends the attempts as any
match does, and so does any other error of a later call: the record is decided
from that run. Two stops conclude nothing and leave no record, so a resume that
runs the layer again makes the cluster again, as it was stored: the operator's
cancel, which stops the cluster at once wherever it is, in the last step of an
iteration and before the confirmation run too, so that a match it lands after is
not confirmed; and the layer's deadline, met at the start of an iteration, which
the summary counts apart from the clusters it never started. A cancel leaves the
layer unfinished, as running out of its whole budget does, and a plain resume
runs it again. A layer that met its deadline and then finished has succeeded, and
a resume skips a layer that succeeded: `--resume <scan-id> --only reproduction`
makes those clusters again, as the summary says. The operator's skip of one
cluster ends it at the start of its next iteration, and its record, not
reproduced, stands, whether or not the deadline has come there too: that is the
operator's decision. A resumed scan keeps a refused record, since made again
with the same access it would most likely be refused again;
`reproduction.retry_refused` makes it again, and the new record takes the old
one's place. The layer's summary counts the refused clusters and says how to make
them again, by what a resume asked to would make of each: again, left as it is
outside `reproduction.only_functions`, or not at all, its candidate no longer one
the intake takes in. The index lists apart those such a resume makes again or
leaves. A record written before the mark is known by its notes, which name each
refused iteration: it is refused when they name its last iteration and the
refusals ended it, the second of them or every iteration there was. One version of
the agent counted refusals again after an answered iteration, so two refusals alone
do not say the attempts ended there. A matched record is never refused.

**How a run is judged**

| Case | Rule |
|---|---|
| Any signal | The output is parsed into an outcome and a crash signature (tool, kind, in-tree frames). The signal must be of the class the candidate predicted, and of its family or the report its verdict predicts, with a frame in its function, its file or on its path, and a driver's report must then be placed at the candidate by the stacks it gives (the rows below). Frames in the reproducer's own files never count. The function the verifier corrected the claim to, which a corrected verdict's first evidence quote names, counts as the candidate's wherever the candidate's own function does |
| A report's own stack | A driver is written for one claim, so a report placed by a stack (an overflow, a SEGV, a UBSan check, an assertion of the target's) is the claim's only where the candidate's function is on that stack, faulting itself or in what it called, at any depth: by its name in its file, or at one of its lines for a static the compiler folded into its caller, UBSan's own `file:line` included. A frame elsewhere in its file or on its path no longer places it alone. Four shapes put the defect where the candidate cannot be on the stack, and each is tied to it by code: a fault in a direct caller, on a line the verifier quoted that uses what the candidate returned (it reads the variable the caller assigned from an earlier call; a call's own line runs its arguments before the candidate does, so a fault there uses nothing that call returned); a call through a null function pointer (a SEGV at address and program counter zero), whose calling frame the frame-pointer unwinder drops, made under a line that calls the candidate; an assertion raised outside the tree, with no frame of the project on its stack, in a run whose valid coverage shows the candidate's landmark lines ran; and a UBSan null-pointer access on a stack where a function reads a member, by the facts' touches, that the candidate or a function it calls to depth two writes, with valid coverage that the candidate ran. A run judged by the own-place rule is not loosened by any of these |
| A leak | Placed by the allocation stacks of its records, read whole from the whole stream: the candidate must be on that of a direct record (a block nothing points at any more), or, where no record with a frame of the project's is direct (a cycle), on that of every such record. A report whose records were cut, or where no record was allocated in the project's code, places nothing. LeakSanitizer names where a block was allocated, never the code that dropped the last pointer to it, so a leak also counts where valid coverage shows the candidate ran and its release line did not, with a direct record of the project's. The release line is found by code: a landmark line of the candidate's that calls the C library's `free` or `realloc`, or a function the API roles give a releasing role (a deallocator, or one that frees what its argument owns). A landmark that releases nothing, an early exit or the faulty statement, says nothing of a release |
| A use after free or a double free | Placed by the use, the release and the allocation stacks, each read whole from the report itself (of ThreadSanitizer's use after free, the free it reports as the previous write and the block's location): the candidate on any of them places it. A use after free also counts where valid coverage shows the candidate ran and a function on the use stack reads a member, by the facts, that the candidate or a function it calls to depth two writes: the candidate left the pointer stale and returned. A double free never does so |
| Coverage that says the candidate never ran | Valid coverage that shows the candidate's function did not run refuses a driver's run, whatever it raised. Not where a frame of the candidate is on a stack of the report, which shows it ran and the coverage wrong, nor where a frame of its file is on one while the coverage says the file never ran: then the file's counters are not the run's |
| The predicted report | A run whose report is exactly the one the verdict named, whether it ended the run or is a misaligned access the run went past, matches even where the family's kinds leave it out, where the claim's own function raised it: the report's innermost frame in the scanned tree is in the candidate's function, a frame of its file named so or, for a static the compiler inlined into its caller, at one of its lines. A frame elsewhere in its file or on its path, which places a report of the family's kinds, does not place this one: a report the family leaves out may be ambient, as code that reads a wire format through cast pointers misaligns on every message and a callback misaligns in whichever function reaches it. The verifier said which report the defect raises before any reproduction, and the reproduction agent's task names it and, for one the family leaves out, says that it counts only where the candidate's own function raises it. Every other rule stands: the signal class, the place, a hang only where one is predicted, the driver's own assertion only for a logic defect, a logic candidate matched on an assertion alone, observation. A predicted report that a rule places by stacks other than its own is placed by that rule too: a predicted leak by a direct record's allocation stack, or every record's where none is direct, and a report whose records were cut places nothing. A verdict that names no report, or `none`, leaves the family to decide alone |
| A long report | A run's output is read whole, up to 1 MiB a stream, so a report of hundreds of frames or allocations is parsed from its first line, and every stack of it is read whole: the frame that places a report may lie far from the fault (a leak allocated under a formatting engine, a callback chain). A model is shown the innermost eight frames of a stack. A report is found by its place in the output, never by its first line's words, which every report of a process can share. One cut even so is still a sanitizer error, known by the closing `SUMMARY:` line and placed by the frame that line names: a run that died under a sanitizer is never read as silent |
| ASan, UBSan, leaks | ASan and UBSan share a build and count as one class; the family check decides whether the kind is this defect's. A leak report counts only for a resource-family candidate, and so does an exhausted stack (unbounded recursion). A SEGV on the zero page is a pointer read as NULL, never a use after free, which AddressSanitizer reports as one: it counts for no temporal candidate, predicted or not, under either rule; an access out of bounds through a base that is NULL is still the spatial family's |
| A misaligned access | The one check the build lets a run go past: every other ends the run where it fires. The run is judged by the report that ended it, and the misaligned accesses before it are kept beside it, each with its own report: one of them matches a candidate whose family or predicted report takes in a misaligned access, and the run is then recorded with that access's report, while the report it ended on is a signal of its own and is promoted. A run that only went past misaligned accesses showed the first; for a stateful family such an execution does not end the repetition, and a run that only went past them is observed for a predicted state as a silent one is. When that state holds, the run is recorded by it, and the access it went past is a signal of its own and is promoted. On a patched tree one counts against the patch only on a line the patch wrote, placed by its own location, and every access the run showed is read: the report that ended it and each one it went past, whatever report ended the run |
| Data race | Placed by its two accesses, read from the report the signature came from, whole, in the run's own output (the report kept beside the record is capped, and a deep first stack would push the second access past it): the innermost project frames of either access stack must be in the candidate's function, its file or on its path, and the candidate must be on one of the two access stacks, at any depth. A frame of its file further up is a caller the racing threads share, and a race between functions of its file that the candidate does not run is another defect; such a report is a side observation. A race on a coverage counter is the instrumentation's and is skipped, and the report after it is the one read. A concurrency candidate runs in the ThreadSanitizer build, whose report also answers a memory error predicted behind a race |
| Timeout | A hang only for a candidate that predicts one, and only where the stacks taken at the time limit place it (below). Running out of time alone places nothing: a timeout with no stack is refused with the reason, never accepted unplaced. Code also reads what the run was waiting on: the loopback peer, while a listener the target talked to still held scripted replies (the peer answers only the messages it receives) or had none left for what a connection received after its last reply, read per connection from the whole log, a log longer than what is read settling nothing; a build, where the run command or a script it runs has a compiler, a linker or a build tool as a command word; and the reproducer's own `timeout`, which bounds the program before the harness's limit. That is the reason a timeout with no stack is refused, and it is added to a refusal the stacks made; where the stacks place the hang it changes nothing, since a client waiting on its peer is refused there as waiting in its receive, and a target spinning on a reply never asks for the next. An exit status 124 that came well before the limit is the reproducer's own `timeout` ending what it bounded, and no timeout at all |
| The stacks at the limit | A run of a candidate that predicts a hang starts its program as gdb's child, through a fixed start script that hands the program the run's own output: gdb is given that script and the run's words, each a plain word, since a gdb that escapes its arguments for a shell it then does not use (the one Ubuntu 24.04 ships) splits a quoted command text at its spaces and starts nothing. Just before each execution code ends every process the reproducer left running in the container (a daemon a build started, a child that outlived an earlier run), by the step the sandbox describes: every process stopped at once, then killed but the container's own, again from a fresh list while the kernel's count of the container's tasks says any is left, and its word taken only where its whole output is the one line it writes. The step holds only where Yama's `ptrace_scope` is 1, as on most distributions: below it a process left behind could have taken over one of the container's own, which the step spares; above it no debugger in a container traces its child. An execution whose leftovers cannot all be ended is not sampled. Then both scripts and the execution's token are written into a directory drawn for it outside the reproducer's, which the script takes out of the program's environment and which is removed once read; the token by a command the scan's event log records only as having run. The debugger's Python reads no per-user startup files, which the container's home, the reproducer's to write, would hold. Before the program exists the script makes the debugger non-dumpable, which closes its memory and environment to a program of the same user, and reads and deletes the token; a debugger the kernel does not hold non-dumpable deletes the token unread. The token is never written again: the script seals its record with it, the HMAC-SHA256 of the record on its first line. A record counts only under that seal and where it agrees with the run: the run's status is the one the script gives that record, and its program is the one whose pid the timer was given. A program that finds the directory (its debugger's command line names it) and writes a record there, a child of it that outlives the debugger and puts other words under the debugger's seal, and a process that kills the debugger or makes the container's `timeout` end the run, cannot seal what they write, and the record places nothing; an execution with no report of its own then showed nothing either way, and so did one whose debugger was to have the program and ended without its record, whatever its status (a SIGTERM makes gdb quit 0, a fault of its own ends it with that signal): that status is the debugger's, and only a report a sanitizer's runtime wrote stands. Where the image has a debugger the program runs only under it: it is never started again without the debugger, and a debugger that handed the timer no pid (it could not start the program, or the program emptied the pid file) leaves the execution unfinished. Where the image has none, the token is deleted before the program runs, and no record is taken. A program that is a script is followed through each `exec`; one that starts the driver as a child of its own never stops being the script, and a start script that never reached another program leaves the execution unfinished. The script's own timer stops it twice: a gap before the limit (a fifth of it, between one and ten seconds) and at the limit. The timer is a thread of the debugger and stops the program with a SIGSTOP, which no program can block or catch; a stop is the timer's only where the kernel names the debugger itself as its sender (which the program can make a SIGSTOP of its own say, below). Every other signal, a SIGINT among them, reaches the program without a stop but three: a SIGSTOP the timer did not send (the program's own, or one a process it started sent), which is not passed on; a job-control stop (SIGTSTP, SIGTTIN, SIGTTOU), which is passed on, and which without the debugger stops the program unless it catches or ignores the signal, as the kernel's record of its dispositions says; and a SIGTRAP, which gdb keeps for its breakpoints and does not hand on, reporting the program's own as a stop of no signal and no breakpoint. The script counts a stop that would have held the program and a trap, and stops following the program there: the run past it under the debugger is not the one the program makes without it, which the stop would have held, and whose handler, or the default action that ends it, the SIGTRAP would have run. The execution showed nothing either way, unless a sanitizer's runtime had reported first. Each of the timer's stops records the stack of every thread, the first 1024 by the debugger's number (the rest are counted, and a run whose stacks read do not place the hang says that the rest were not read), past main into the C library's start, to a depth of 1024 frames: one deeper, one past what the stop's budget of 8192 frames across its threads leaves it, and one the debugger could not unwind past its last frame (an error as its reason to stop, or a frame of no address) is cut, and said to be with why; nothing on it is followed, and it places nothing. Each frame is recorded with its file and line (the line table's; where the frame is none the compiler inlined, nor one named after inlined code (a frame that went on by a jump from inlined code, whose symbol names the file the code was inlined into), and the file of the function it runs, which its symbol names, is the program's and another than the entry's, that file, with no line: clang sinks a call several branches make into one with no line of its own, which gdb reads as the entry before it, a header of the C library's or of the project's whose inlined code came just before, and code compiled from another file's text, a generator's `#line` or a body a function includes, names that file), where it is (its stack pointer, and the address it runs or resumes at; a frame that went on to its callee by a jump has the place of the frame whose call instruction made the call) and, for code of the program's own with no line information, of its executable or of a shared object under the tree, a mark of that, the processor time the kernel counts for the thread, the system call it is in, and when the debugger saw the stop. A record places a hang only where its stops were at the timer's times: the first sent no later than a quarter of the gap (a second at most) after it was due, which a timer the program held back by pausing the debugger misses; the second sent no earlier than the limit; each seen after it was sent, and the first no later than that quarter of the gap after it was due, however late it was sent. The stacks are read when the debugger sees a stop, and a program can put that off: by starving the thread the kernel wakes to take a stop sent to the process, by pausing the debugger once the stop is taken while its other threads run on, or by sending itself a SIGSTOP that names the debugger as its sender (the kernel lets a process name any sender on a signal to itself) while the timer's own is lost behind it. A debugger sees its first stop late on a large program too, the first time it reads the symbols there: 0.23 s for 46 MB of debug information in one unit under gdb 15.1, 0.3 to 0.4 s for 4 MB in one unit under gdb 18.1, against a second at the default limit and a quarter second at a limit under 10 s; and on a program of many threads, each of which it stops before it sees the stop: 0.3 s for 1100 under gdb 18.1. A program the sampler ends itself before it ends or the timer stops it twice (its stops run out, or a resume or the debugger fails) leaves the execution unfinished, whatever stacks were taken, and so does a program the start script could not execute. The calls a driver frame had made into the project at the first stop, the calls a project frame had made into the driver's code (a callback), and each thread's outermost frame of the project (the project's own main, where the run's program is the project's), the first 256 of them (the rest are counted, and a refusal they leave says so), are followed to their end: a return, or the frame that made the call making it again by the same call instruction, which a jump out of it (`longjmp` after an alarm) leaves. A return is followed by a breakpoint of the script's own where the frame whose call instruction made the call resumes, for that frame's thread and stack pointer: gdb's own return breakpoint is deleted at a stop the program makes in another thread, and gdb 15 puts one past a jump where the return never comes. A breakpoint on that instruction, read past its prefixes (`addr32`, which a linker writes for a call it relaxed under `-fno-plt`, `notrack` and `bnd` among them), watches for it, known by the frame's thread and stack pointer: only that frame runs the instruction while the call runs, so a loop inside the call, however deep it recurses, never meets it. A frame that went on to its callee by a jump (a sibling call) made no call instruction, and its caller's is watched; the call's return goes past it, to where that caller resumes, and so does a followed callback's that went on by a jump itself (a hook whose last act is a call). Where no call instruction ends where the frame resumes (a frame a signal interrupted), the function's entry is watched instead, for the same frame calling it again, which stops a recursive call at each entry, and the record notes it. A call the compiler inlined into the driver's own code (a `static inline` function of a header, a static function of a source the driver includes) has no instruction that made it and no return: the call it makes in turn into the project's out-of-line code (an inline interface over a function of the project's), where there is one, is followed in its place; one that makes none is recorded as inlined and not followed. A watch is kept only until every call it follows has ended: a callback a loop calls again and again would otherwise stop the program at each call, and its thread, held under the debugger, would gain almost no processor time. It is taken out in its own stop, as gdb takes out its own return breakpoint there, while the thread that hit it is stopped, and so is a return once it is seen: the address a return stands at can be passed again before the call is made again (where every round of a loop that calls a hook now and then joins, or a comparator's return in the C library's sort), and each pass would stop the thread. One taken out from gdb's event loop while the program ran was now and then left in a shared object's code, and the next call there read as the program's own SIGTRAP. The hang is the candidate's only where, at the limit, a thread has the candidate on its stack, at any depth, and is running: it gained at least half the processor time of the window between the stops (the gap, or the time between the stops as seen where that is longer), whatever call the stop caught it in, unless it was spinning on a spin lock. A thread that gained less is waiting where it is in a call that waits (poll, select, epoll_wait, read, recv, accept, a sleep, a condition variable, a semaphore, a join, a child) or in a system call, and otherwise ran there for part of the time at most (a call that began after the first stop, a thread the program kept from running or the debugger held at a watch): neither places the hang. For a deadlock or improper locking (CWE-833, CWE-667, CWE-764) it must instead be blocked acquiring a lock, since there the blocked threads are the defect; elsewhere a thread blocked on a lock counts only where the verifier quoted the line that took it. The call of the driver's under which the candidate runs must be one call, followed from the first stop, that did not end before the second, and made by the same frame, where it was then (its stack pointer and the address it resumes at; for a helper that went on by a jump, the frame whose call instruction made the call): a driver that loops around a call that ends is the loop, wherever a stop catches it, and a fresh call through the same line from another frame (a driver that jumped out of the first and called again from a deeper one) or from another line of the same frame is another call. A call the compiler inlined into the driver is refused with how to make it one the debugger follows (reach the function through the project's build; `-fno-inline` keeps a plain `static inline` function out of line, but not one declared `always_inline`): one in which no call of its own into the project's out-of-line code was running at the first stop, and one followed by such a call that ended between the stops, since whether the inlined code went on around that call or returned to the driver cannot be told. So is a thread with a frame of the driver's own code that has no line information anywhere on its stack (its main or a thread's start, outside the frames in the tree, or a callback inside the candidate's frame, in the executable or in a shared object under the tree), known by the function the driver's sources define: a source of the driver's compiled without `$NGNOMES_CFLAGS`, whose calls cannot be told apart and whose callbacks cannot be seen. The driver's sources are read by one command: every file of its directory the compilers take as C, C++ or Objective-C, by its name (one the analysis does not read, an `.inc` a source includes or an Objective-C source, read as C or C++), the first 1024 and 32 MiB of their bytes in all, past which any frame of the program's own code with no line information may be the driver's, up to the thread's outermost main (past it is the C library's start); what a run read is kept with its record. What else has no line information in the program's own code (the C library's start, a sanitizer's runtime linked into it, code the project's own build compiled so) the driver defines none of, and a linker's stub (`malloc@plt`) is no one's code, whatever function it stands for. A thread whose stack was not read to its end is refused too, saying why: which call of the driver's it runs under is not known. The thread must not sit, at the limit, inside a call of the driver's own code that the project made and that did not end between the stops either: a callback of the driver's that spins, or that blocks on the driver's own lock, keeps the candidate's call from returning, and is the driver's. One the project calls again and again is the project's loop: the call running at the limit is followed for a second past it, and returns. One that does not return then, though it began after the first stop or after an earlier call of it returned, is the driver's, and so is a run whose first stop also caught the thread inside a callback of the driver's under the same call: the processor time it gained between the stops is the driver's, as where a slow callback keeps a bounded loop of the project's running past the limit. A program the script lets run on that second past the limit is read by its stacks at the limit alone, whether it ended then or not: what it wrote then (a report a fault raised, finished or still being written) is no part of the run, which a plain run's limit ends |
| Logic candidate | Matches on one thing only: an assertion of the quoted rule on what the target observably did, raised by the driver with coverage of the candidate's function, or by the target itself. A sanitizer error met on the way is a different defect and is promoted |
| An input a campaign found | Judged by the own-place rule wherever it runs: the campaign's gate, the minimized input's check, the replay and its confirmation, Layer 5 and the upstream check. The innermost frame in the project must be the candidate's, by name or by a line of its range (an inlined copy folded into its caller counts), or a function at most two calls below the candidate's nearest frame on the same kept stack, with no harness frame between them (a call the harness's own callback made is the harness's). The depth is the run's own: a call through a pointer counts as any other, and a function the candidate reaches further down does not, by whatever name, since below a function on every path (an entry, a dispatcher, a recursive descent) lies everything a search runs into. A use after free of the temporal family may instead be placed by the stack AddressSanitizer says released the block, read the same way: the stale pointer faults wherever it is next used, and a release made too early is the class's defect. Not where the harness asked for the release: that stack must show the harness's call it ran under, and where that call was to a function the facts give the role of releasing what it is given, a use after the call returned (its stack does not hold the same harness frame) is the harness's own, as a harness that closes a handle through the interface and then reads it makes it. Both stacks are searched for that call within their first eight frames in the tree, the depth the rule was made with, though every other rule reads a stack whole. A record matched so is judged again by its use as well: a later run whose use faults in the same function still fires, wherever its block was released then, since a patch that moves the release and leaves the stale use has not removed the defect. The kind must be the family's own, or the report the verified claim predicts with the candidate itself innermost, and no family takes every kind; a SEGV on the zero page counts only for the pointer family, a stack overflow only for the resource family and the resource family only by a stack overflow (the one class of it a campaign is offered, unbounded recursion), and a hang, a leak or a fault the harness raised never. Such a run is made with the campaign's allocation behaviour, given by code. The input runs only as code's replay of it: the agent may run that replay again as it is, and a run that reads the input any other way is refused, as far as code can tell it does: by the hex file's name, by code's main, or by a file of the reproducer's whose content is the input's bytes, raw or as hex. Bytes copied into a driver's own source are not recognised. The files code wrote for a replay are not the agent's to overwrite |

Coverage is collected on every run, also when the driver dies on its assertion or
the sanitizer aborts. A file is reported as not executed only if the dump can tell,
and as unknown otherwise. The shim that writes the counters when a sanitizer ends
the run is linked into every reproducer with coverage, and a reproducer's runs give
the sanitizer's runtime alone the fatal signals it reports (SIGSEGV, SIGBUS,
SIGFPE, SIGILL, SIGABRT): a handler the program installs, the shim's among them,
would take the signal and print no report, and the runtime's death callback still
writes the counters. A fuzzing campaign and the project's own test suite run with
the variant's options as they are.

**A hang's stacks** are taken by a fixed gdb script, run by code. The run must be
the program and plain arguments, since the debugger starts the program itself: a
run through a shell, a launcher or a script named as one (`.sh`, `.py`) is run as
it is, and its timeout is refused for want of a stack; a script of another name is
started under the debugger and followed through its `exec`. The program's own output goes where the run's goes,
its exit status is the run's, and every signal reaches it, a SIGINT it sends itself
among them, but a SIGSTOP, which the timer alone uses, and a SIGTRAP, which gdb keeps
for its breakpoints (the script stops following a program that raises one, that
a SIGSTOP the timer did not send stops, or that a job-control stop it does not
catch or ignore would have stopped, and the execution then showed nothing either
way). A sampled run is shown and
kept under the reproducer's own command, said to have run under the harness's
debugger only where the sampler's own record says the debugger had it. The script
only watches: it changes no memory or register of the program and calls none of
its functions. LeakSanitizer does not run under a tracer, so a sampled run looks
for no leak. Where the image has no debugger that can run the sampler (none with
Python, or one whose Python runs no thread while a command of the debugger's runs,
which the timer needs: gdb 10 and later do), the program runs as it is, the reason is
kept and no record is taken; where it has one, the run's status is the debugger's. Code installs the
debugger into each variant image a hang is to be placed in. A run stopped at the
limit is recorded as a timeout whose signature shows the stack of the thread the
stacks put first, and whose report is the stacks themselves, beside the script's
record. On a patched tree a run that still runs out of time is a new signal,
wherever its stack is.

**The loopback peer** serves defects that show only when the target talks to a
server: a reply it parses, a redirect it follows, something it sends. Both run
tools take a `peer` script: a greeting and a list of replies, as text or as bytes
in hex. Hex is written as a dump is: spaces and line breaks may stand between
bytes, never inside one, and `00*100` writes 100 bytes of 00, so that long runs of
padding need not be counted out digit by digit. The script is kept as the plain
hex of the bytes it gives (a run of eight or more equal bytes as a repeat), which
the record and every replay hold. A script the peer cannot send is refused, as is
a field of the wrong type, with the listener, the reply, the group and where it
stands (its line and column in a dump), and with a hint for an odd group: a space
inside a byte, a stray digit, or a group too long to search. Code compiles a fixed
C program afresh for each execution, in a directory drawn for it outside the
reproducer's, and starts it around the execution on a loopback address, which the
reproducer hands to the target through its API; a `dial` part makes the peer the
client of a target that listens. In a sampled execution or an observed run nothing
of the reproducer's runs between the compile and the start, so the peer beside a
debugger's token is the fixed text's.

- The peer answers each message with the next reply, logs every byte it receives,
  and interprets nothing. It speaks plain TCP. A driver may read what each listener
  received (`$NGNOMES_PEER_RECORD`) to assert a quoted rule on what the target sent.
- A script may have a second listener on another loopback host. Its address is
  drawn for each run and told to no reproducer; a target learns it from what the
  first listener sends, and code holds a credential there only where the first
  listener's greeting, or a reply it sent, named it. A running program can find it
  all the same (the container's
  socket table lists every listener, and the peer's specification is a file of its
  place), as it can write the peer's log: the screen refuses the plain names of
  those places, and the credential observation holds only against a reproducer
  that does not point the target there itself
  ([Known limitations](#status-and-limitations)).
- Every run has a canary: a token drawn for that run, which the reproducer plants
  and code looks for.

**Observed states** serve defects that raise no signal. With `observe_reproducer`
the agent predicts a state; code looks for it when the plain run is silent and
judges it by the defect class's own definition. The agent writes no debugger
command and never says whether the state is wrong.

| State | Families | How code looks | It holds when |
|---|---|---|---|
| Input used as a format | input | gdb breakpoints on the C library's formatted-output functions, fortified variants included | a format carries the canary; the project made the call, with a frame in the candidate's function, its file or on its path; and the function the reproducer called does not itself take a format (variadic, a `va_list`, a format attribute) |
| A credential at a host the application never named | logic, input | the peer's two listeners | the canary arrives in a credential position at both: an `Authorization`, `Proxy-Authorization` or `Cookie` header, or a `PASS`, `AUTH` or `LOGIN` command, plain or base64; and coverage shows the candidate's function executed |
| An access after the project's own release | temporal, pointer | a hardware watchpoint on the first eight bytes of a block when the release function returns, on the four most recent releases, lifted when the allocator returns that block again | the named function is on the stack; the project's code made the access; neither the release function nor the allocator's bookkeeping is on the stack; and a control run releases a block the same way and leaves it alone |
| A write outside an object | spatial, integer, arithmetic | a hardware write watchpoint on the first bytes next to a struct member's edge, with bounds from the debug information; for a block from the project's allocator, on the arena's cursor, the first bytes of the free space at it and the block's own padding, with the size the allocator was asked for | the project's code makes the write while the named function is on the stack, with a frame in the candidate's function, its file or on its path; the bytes are not the writer's to write (below); and a control run on an input that fits reaches the same watch and shows no such write. Bytes the arena's cursor says another object holds are never decided |

Whose bytes they are is decided from the facts. For a struct member, the changed
bytes must belong to another member or to padding inside the struct (bytes outside
it, which the next element of an array may hold, decide nothing); the
function that stored them never assigns that member, no call on the stack names it
on its line, and the object was not passed whole to a library call on that line.
For a block from the project's own allocator, no frame above the watched function
may be the allocator itself, a C library memory function, or a function with a
memory role that does not call the allocator, and the bytes must be ones no object
holds: the arena's free space, or the block's own padding.

Before each observed run, the trigger's and the control's, code ends every process
the reproducer left running in the container, as it does before a sampled
execution; a run whose leftovers cannot all be ended is not observed. The
observer's script, the prediction and the run's token are then written into a
directory drawn for that run outside the reproducer's, beside a peer compiled for
that run where the run has one. The script takes its settings out of the program's
environment, makes the debugger non-dumpable and reads and deletes the token before
the program exists (a debugger the kernel does not hold non-dumpable deletes it
unread), seals its record with it, and quits with a status no other end of the
debugger gives; its Python reads no per-user startup files. The run prints nothing
the harness reads: its status is the debugger's, and the record is read back once
the run is over. A run whose debugger ended otherwise (a SIGTERM to it quits 0), or
a record whose seal does not match, one a process the program left rewrote among
them, is no observation. Nor, beyond what it showed before, is a run the script did
not watch to its end: one the debugger could not start, one it stopped following
(a resume that failed and gave the watch up, a stop it could not read, too many
stops, a fatal signal, where it records the signal and where the program was) or
killed while it still ran, one that died of a signal the script passes on, which
the debugger reports as an end with neither a status nor the signal, and one that
raised a SIGTRAP of its own, which the debugger keeps for its breakpoints and does not
hand on, or that a stop would have held without the debugger (a SIGSTOP, or a
job-control stop it neither catches nor ignores, from which gdb, passing it on, resumes
the program): the script stops following the run there, as at a fatal signal. A
job-control stop the program takes is passed on to it. The record
says which; a hit the triggering run showed before that stands,
and a clean trigger, a control or a format observation not watched to its end
decides nothing.

A prediction that holds is recorded as an assertion failure with a `watchpoint`,
`breakpoint` or `peer` signature. A run that could not be observed (no debugger, the
object optimised out, no hardware watchpoint, an allocator or release function
called whose return the debugger did not see, an allocator called where the
debugger could not follow it to the block it handed out, an arena cursor that is
not the arena's or could not be followed, a block whose edge could not be decided
for as long as the watched function ran, a write whose stack the debugger did not
read as far as the watched function, bytes outside a struct that the next element
of an array may hold) is recorded as *unobserved*, which is neither a match nor silence. So is a
triggering run that shows the state while its control does not set it apart (the
control never reached the watch, ended on a signal, was cut short, or shows the
same state), and a credential
that leaked with no coverage to say whose code sent it: nothing was decided, and
with a fix in, a replay whose triggering run still shows the state reads as one
that could not run, never as the state gone. An allocator that handed out no
block, a null pointer, each time it was called sets no state, and the run is not
held.

A return (the watched function's, the allocator's, the release function's) is
followed by a breakpoint of the script's own where the frame that made the call
resumes, past the frames that went on to the function by a jump (sibling calls,
which a project built at `-O2` makes), for that frame's thread and stack pointer:
gdb deletes its own return breakpoints of the other threads at any stop the
program makes in one, and gdb 15 puts one past a jump where it never fires, or
fires at the next function's entry for another call. The watched function's is
taken out in its own stop once seen. In block mode an allocation is followed while
the watched function runs: where it is on the allocating thread's stack (read to a
few dozen frames, past which it is taken to be there), on another stack the thread
switched to while the function waits (a coroutine), or on another thread's (a
worker the function waits for). One made after the function left by a jump (a
project's error handling with `longjmp`, to the driver or to the function's own
caller that recovers record by record), or after a copy of it the compiler
inlined where its breakpoint caught it, whose return no breakpoint can follow, is
not, and that thread's next allocation outside the function ends its entries.

Which of an arena's bytes are handed out is read from the arena itself. The
agent names its cursor, the fill mark every hand-out of bytes moves, as the
watched function reads it at its entry: a pointer to the first free byte, or an
offset from the arena's start. The arena must exist then: a cursor that cannot be
read at the entry (reached through a pointer still null, a pool in the function's
own locals) is not followed, while one that points nowhere yet is followed from the
first hand-out that makes the arena. While the function runs the cursor is
watched, and so are the first bytes of the free space at it. Every move of the
cursor is accounted for: by the followed allocator call in progress on that
thread; by another hand-out (another way into the arena, a block grown in place,
an allocator call the debugger could not follow); moving back, by a reset, which
ends every block past it; or by another chunk. An offset cursor whose start moved
(read again at each move), a cursor at another address or with another start at
the function's next entry, and a pointer cursor gone back to a point it was not
seen at in its chunk, are another chunk, which may be the same bytes handed out
again: everything known of the last is over. A followed block must lie where its
call moved the cursor (a request for no bytes may leave it where it was): one
that does not says the cursor named is not the arena's (or the block came from a
free list), and the run decides nothing. Only bytes no object holds are decided:
the arena's free space, and a block's own padding (the bytes its call moved the
cursor over past it, and the bytes the next call skipped before its own block:
an arena's alignment of each block's start, a header), which is watched, two
blocks at a time. A hand-out no followed call made from where a block ended (a
block grown in place) ends that block's padding, as does a block that lies over
it. Once no thread is inside the function, nothing watches the cursor until one
is again, and a reset or a hand-out made then over a block's padding is not
known: every block's edge is decided as far as there, and a silent run in which
the function was entered again after shows nothing either way. A write into the free
space is decided at the cursor's next move. Covered by the followed call, it came
before those bytes were handed out, past the block before them. Covered by a
hand-out the same activation of the writing function made (a call the compiler
inlined, a fortified copy of the C library's among them, is that activation), the
code wrote where the arena ends and then handed those bytes out itself (a string
built in place), which is no defect. Covered by any other hand-out, it cannot be
told from that hand-out's own store, and decides nothing; nor does a write whose
deciding move never came (another chunk, or a run the script stopped following).
Never covered, it is past the block, once a followed block of the same chunk has
lain where its call moved the cursor: until then the cursor is only what the agent
named, and a write in a chunk with no such block decides nothing. Such writes are
kept once per writing activation and bytes, a bounded number between two moves of
the cursor, past which the run decides nothing.
The bytes another live object holds are never decided: an overrun into a live
neighbour (a record into the tag taken just before its items are copied) is not
held, a known limit. The record lists each followed block with its size, its
call's site, its edge, and until which allocation its edge could be decided and
why not further: the first 2048, and every block a write that decides names. A
run's silence is read only where every followed block's edge could be decided for
as long as the function ran, every allocator call was followed and every followed
call returned; otherwise it shows nothing either way. A write that holds past a
followed block keeps where it came: its block, the block's allocation site and
the line where the watched function stood at the write (a write past a hand-out
no followed call made keeps none, and its replays are read as any run). A replay
(the confirmation, the patch layer, the upstream check) moves those lines through
the fix's hunks, a rewritten line to every line written in its place, and breaks
at them once that block has been handed out, within the block's round: until one
ran with the block's edge watched, and again whenever that edge cannot be decided,
until the function takes its next block from the same site or its activation
leaves after such a run. A stop there with the edge undecidable, an edge lost
while a thread stands in one of the lines (a block taken inside the call the line
makes), the block made at none of its site's lines, a line that cannot be stopped
at, or one the fix deleted, and the replay's silence says nothing either way;
silent with the line run within the round only while the edge was watched, the
replay is silence. A hit that can decide nothing (no frame
of the watched function on its stack, or the allocator's or the release
function's own store before it: the header an arena writes before each block, a
free list) is counted apart, and does not end the run. A write whose stack the
debugger did not read as far as the watched function (a recursion deeper than it
reads, a frame it cannot read on, a walk from code without unwind information
that ends at no outermost frame) decides nothing either way, nor do bytes a write
changed outside a watched struct, which the next element of an array may hold. An
allocator or release function the compiler inlined where the breakpoint caught it
has no return to follow, and is noted. In block mode its move of the cursor is
another hand-out, and a silent run with one shows nothing either way (a replay
with a window reads its silence at the window's lines, where such a move over the
block is caught). In released
mode a block such a call handed out cannot be told from a watched one (a released
block handed out again, whose new owner's use is no use after the release), so a
hit after the first such call decides nothing, while one before it stands. A
stack is read past main to the C library's start, so a watched function the
compiler inlined into main is left once its code is over. Function names are read
as the facts give them: a C++ method's last component. Code installs the debugger
into the variant image when it is missing.

**Fuzzing** serves a defect reached through bytes the target parses, whose exact
input a reproducer would otherwise have to reason out. It is off unless
`reproduction.fuzz.enabled` is set. The agent writes a libFuzzer harness, or names
one the project ships; code builds it against the project compiled for fuzzing, runs
one bounded campaign, and replays an input it found as an ordinary run. The fuzzer
proposes inputs; code decides.

*Who is offered it.* Code decides (`fuzz::fits`): a candidate of the spatial,
temporal, pointer, integer or arithmetic family, or of the resource family's
unbounded recursion (CWE-674), which shows as the stack overflow AddressSanitizer
reports, whatever the point says it shows as; that predicts no hang, race,
uninitialised read or assertion; that a pass raised, not a signal a reproduction
ran into, whose trigger nobody was asked about; whose trigger the input decides, or
nobody established; and that the verifier did not find reachable only by misuse.
A candidate the verifier left to an observed state fits only where its claim
predicts a report of AddressSanitizer or UndefinedBehaviorSanitizer as well, since
a campaign stops only on a report: by the report the verdict predicts where it
named one (`none` keeps it out), else by the point's expected signal. A campaign
that varies an input's lengths may push such a write past the object, where
AddressSanitizer would stop it; how often it does is not measured. Concurrency, logic and
input-family defects are not fuzzed: their oracles are ThreadSanitizer, a quoted
rule and the observer.

A candidate whose class fits is offered a campaign only where a harness can get to
it (`fuzz::offered`, by `interface::Interface` from the facts). A harness uses only
the interface: the functions a public header declares, the project's fuzz harnesses
and the operator's `entry:` hints, those of them in the build. It makes what it
passes: bytes, sizes, structs the headers define, an object the interface hands out,
NULL for a struct the tree keeps to itself. It cannot make a pointer to a type no
code of the tree makes: a `T *`, neither const nor a function pointer nor written
with a `struct` keyword, whose `T` is not a builtin, a type the C library's or
POSIX's headers declare (every one of them, `<stdint.h>`'s least and fast widths,
`<threads.h>`, `<stdatomic.h>` and `<sys/types.h>` among them) or one the BSD and
GNU C libraries add to those headers (`u_int32_t`, `off64_t`, `cpu_set_t`),
not a name C reserves, not a name the tree declares (a struct record, an alias of
one, a typedef name, a tag a typedef names, an object-like macro), not one an
interface function hands out (a `T *` it returns, a `T **` it writes) and not one
the tree allocates itself. That is a handle of a library below, which the
application that opens it makes, as a display connection is made by the windowing
library's open call. An interface function that takes one is not callable from a
harness. The candidate is refused where the facts reach its function from the
interface, over every resolved call and address taken, and every interface function
that reaches it takes such a pointer; the layer's summary counts the clusters
refused so and names the types. Where the facts say nothing (the function is not in
them, no interface function reaches it, or they were made before typedef names were
recorded, which the summary says) the class decides alone. A tree where every
candidate that fits is refused sets nothing of fuzzing up.

What the facts cannot see is a library that opens its own connection behind a
handle a harness can make: the interface reaches the function, and no input of a
harness does. The campaigns show it. A campaign that ran inputs through instrumented
code (it found nothing, ended on a crash elsewhere, or on an input over its time or
its memory) and whose coverage pass found the function's own line unreached is a
miss, unless the input it ended on was running in the function, by the sanitizer's
report or, where none reported (a hang, the memory limit, a trap only libFuzzer
catches), by libFuzzer's own stack, which the campaign's record keeps: the pass
reads the corpus, which never holds that input. An unknown or inlined reach is no miss, nor is
a campaign that did not run the project. The first miss's answer says that a second
withdraws the tool; after the second, a call runs nothing and says why, and the next
attempt is told.

*The toolchain and the fuzzing image*, once per layer run:

- A fixed probe, in a container of the build snapshot without the tree or the
  network, checks that clang builds and runs a libFuzzer harness under
  AddressSanitizer, and finds a symbolizer (`llvm-symbolizer`, else `addr2line`).
- Where it fails, clang and its runtime package are installed by a fixed script in a
  container with the network and without the tree, committed under the snapshot's
  own tag, and the probe runs again. An install that ran to its end and still leaves
  no working toolchain is final for the profile, and so are three failed attempts.
  An install that could not be tried (another backend, no network, no snapshots) is
  not recorded, and the next scan probes again.
- A second fixed probe compiles one trigger per UndefinedBehaviorSanitizer check with
  gcc and the standard build's flags, and with clang and that check alone. The
  fuzzing build carries only the checks both compilers report: a check only clang
  reports would stop a campaign on a report no replay can show, and one only gcc
  reports is the campaign's blind spot and is recorded as such. Alignment is never
  carried. On Ubuntu 24.04's gcc 13.3 and clang 18.1.3, as on gcc 16 and clang 23,
  it carries twelve checks, leaves `pointer-overflow` out (clang alone reports one
  on a null base) and finds `function` and `float-cast-overflow` clang's alone.
- The fuzzing build is a third sanitizer variant, made from the address variant's
  validated commands: clang, AddressSanitizer, SanitizerCoverage without libFuzzer's
  main, the carried checks, no coverage, configured from scratch (a configured CMake
  or meson directory keeps its compiler). It keeps the sanitized build's directory
  layout, has a repair text of its own, and is held to its own evidence. A build that
  does not validate is recorded and not tried again until a build file changes.

Where campaigns cannot run, a candidate that fits is told so in one line, and
reproduction runs as it does without fuzzing.

*The harness* is one C or C++ file that defines `LLVMFuzzerTestOneInput` and nothing
else of libFuzzer's, screened on the host before anything runs:

- every harness: no `main`, no libFuzzer header (gcc compiles it for the replay), no
  quoted include of a source file or of the reproducer's files, no sanitizer or
  coverage runtime identifier, no report headline in a literal, and the source
  screen's rules;
- a model-written harness also names no denied function, ends no run, jumps nowhere,
  installs no signal handler, creates no file, contains no assembler, reaches neither
  libFuzzer's argument list nor what finds it, runs no code outside its functions,
  defines nothing before its includes but the C library's feature tests, and copies
  no project source. So a campaign ends only on a sanitizer report or one of
  libFuzzer's own ends;
- every harness reaches the project through its interface only: by the reading that
  gives a reproducer's approach, extended to field reads, it calls nothing it reached
  past the public headers for and touches no field of a structure defined outside
  them;
- a harness the project ships is copied by code byte for byte. Its libFuzzer hooks
  are renamed in both builds, so its initializer is called by code's own with an
  argument list libFuzzer never parses and cannot change the campaign's options. Its
  support sources come from its own directory and are copied the same way. One kept
  for several engines may name a `main` for another engine, inside a conditional
  group only: the object each build compiles of it decides. A fixed command
  compiles the source alone as the fuzzing build does, and as the replay's compiler
  does, and lists the object's symbols; one that defines `main` (or cannot be read)
  stops the campaign, or the replay, with that reason, before anything is linked.

`link` is split into words of a fixed grammar: include and library paths, system
libraries, `-pthread`, a language standard other than strict C90 (which has no `//`
comment, so a harness would compile other than the screen read it, the words a
run's command is refused for too), the linker's run path and grouping
options, the defines the compile database records for the project's sources, and
build outputs. Every word is of `[A-Za-z0-9_./+=,-]`, so no shell is in it. The tree's files are named by paths relative to it; an absolute path is taken only for an include or library directory of the system's (`/usr/include`, `/usr/lib`, `/usr/lib64` and their `/usr/local` twins), a path that begins with `=`, which the compilers and the linker read under the sysroot, is no relative path, and a refusal of one or of `$PWD` says so. A path at
or under the sanitized build's directory is mapped to the fuzzing build's for the
campaign. Seeds are tree paths or globs, expanded on the host through the file
confinement, or the agent's own files; the dictionary is escaped by code. Code writes
both as data.

*The campaign* runs in the cluster's fuzzing container: the fuzzing image, no
network, `reproduction.fuzz.memory`, the reproduction's CPU and process limits, and
`/fuzz` and `/tmp` as size-capped tmpfs. The container is made at the cluster's first
campaign and kept for it, so the corpus carries over, and a fixed kill step before
and after every call leaves no process of a harness or a fuzzer behind. Only code's
commands run there. A campaign is one process, run from the work dir with code's
seed, leaks not looked for and the target's own output silenced, and it stops at its
first crash. A layer-wide semaphore holds `reproduction.fuzz.parallel` slots.

| Bound | Default | Enforced by |
|---|---|---|
| One campaign | 120 s; at most 600 s asked | `-max_total_time`, an inner timeout, the exec's own |
| Per cluster | 600 s of builds, campaigns, coverage passes and minimizations | the tool's accounting of wall time |
| The layer | no campaign within a minute of 95 % of the deadline, held time left out; one under 10 s is refused | the layer's clock |
| At once | 2 campaigns across the layer | the slots |
| Input length | 4,096 bytes; at most 65,536 | `-max_len` |
| One input | 10 s | `-timeout` |
| One allocation | requests over 256 MB fail, as in the replay | ASan's `max_allocation_size_mb` |
| Memory | the container 2 GB, libFuzzer 1,536 MB | `--memory`, `-rss_limit_mb` |
| Disk | `/fuzz` 256 MB, `/tmp` 64 MB, one file and the log 64 MiB | tmpfs, `ulimit -f`, `head -c` |
| Seeds, dictionary | 64 files and 4 MiB; 256 entries of 64 bytes | the tool |
| Network | none | `--network none` |

*Reading a campaign* is one fixed awk program that drops the input before anything
else is read of a line. libFuzzer prints a crashing input as hex, as escaped text and
as Base64, and the escaped text can spell any line of the log. What is read back is
the INFO lines, the report after the last status line and the last status lines,
never the input's bytes. The end is decided from the exit status and the artifacts
first, the text second: the fuzzer did not start; the harness or the project broke
the run (a seed that is not code's, fork or job lines, an exit, a write to the
input); a crash, a timeout, memory; nothing instrumented; killed; nothing found.
Output it does not understand ends as killed or nothing found, never as a crash.

*The gate.* A crash's own report is judged by the own-place rule before any byte of
its input leaves the container, and passing it is the only way one does. A crash
elsewhere is answered in one line and kept on the campaign by its signature and the
input's size; a fault in the harness is named as the harness's; a timeout or memory
is never replayed. A campaign that did not end at the candidate is followed by a
coverage pass over its corpus, which says how far it got in the candidate's function,
read by file and line range whatever function heads a line: reached, with its edges;
inlined into its caller and reached; never reached, only on the function's own line;
or unknown.

*Minimization* shrinks an input that passed, under an inner timeout, with dedup
tokens, so a shorter input that crashes with another stack ends it. The result is
kept only if it passes the gate again run alone in the fuzzing build; otherwise the
input as found is replayed.

*The replay.* The input's bytes, at most 64 KiB, become a hex file written by code,
and code's fixed main reads it, copies it into a block of exactly its size and calls
the harness once. The harness, the main and the hex file become reproducer files.
The replay builds them with the standard build's compiler and the reproducers' flags
against the sanitized build. It is an ordinary run judged by the own-place rule, and
it runs with the campaign's allocation behaviour (leaks not looked for, a request
over 256 MB failing and returning NULL), which code gives every run judged by that
rule, in every layer, rather than writing it into the command: no command sets a
runtime option. A request the cap refused in the replay, one the default allocator
would have granted, is recorded on the run, and the record then injects an
allocation failure: the code went on with a failed allocation, so its report is a
bug. When the minimized input does not show the fault there, the input as found is
replayed the same way. `submit_reproducer` takes the replay as it takes any matched run, and the
confirmation repeats it under the same rule, as it repeats any match: from an emptied
reproducer directory holding the record's files (the replay's own, the harness or
code's copies, code's main and the input's hex file, beside whatever else the agent had
written, which the replay's build does not name), built and run by the replay's own
commands.

*Records.* Every campaign is kept on the reproducer record: its harness, build,
bounds and seed, what libFuzzer counted, how far it got, how it ended, and what it
found, without the bytes unless they were replayed. A run that replays a campaign's
input names it, and a request its allocation cap refused. The record also keeps the
cluster's fresh tokens, those of both its providers (an iteration after a refusal by
the provider's safeguards runs on the strong tier), and its wall time, for comparing
scans with and without fuzzing; the layer's summary sums the same tokens as `agent
tokens`. What the layer spends once,
the toolchain's probes and install and the fuzzing build with its repair, is in no
cluster's record, and the layer's summary states it.

**Decided by code**

| What | The rule |
|---|---|
| A match | The reproduction agent's word plays no part. `submit_reproducer` is accepted only after a matched run, with the files that run built and ran, and a match must repeat once or is marked flaky, unless the confirmation showed nothing either way (it did not finish, its state could not be observed, or its timeout's stacks were not taken): such a record is `unconfirmed`, neither flaky nor confirmed, its report says so without lowering the severity, and a replay is made of it as of any. The confirmation is made as a replay will make it: the reproducer directory emptied (the coverage shim aside), the matched run's files written back, its build and run commands alone run, with as many executions as the match was allowed. A record whose files and commands do not build or run its driver there (its run executed a binary an earlier build of the session left, or a file a command wrote) is marked `not_self_contained`, not flaky: its signal was never tried again. The report says so and does not lower the severity for it, and the patch layer and the upstream check, which cannot replay it, read it as a reproducer that could not run. The record keeps the executions each run was allowed (`repeat`), and its files byte for byte as they ran: the report heads each source and script with its commands for its reader, and a header an earlier version stored before a file's text (where it pushed a script's `#!` line off the first and moved every line a command edits by number) is taken off before a replay. The report a match stands on is one of the family's kinds or the one the verdict named before reproduction, never one the agent names |
| Clusters | A merge is accepted only when the members share a function on their paths or a mutated object |
| The sanitized variant | Validates only when its objects reference the sanitizer runtime and, where the image has a gcov that reads the build's notes, carry coverage notes. Failing the second only, after the repair, it is kept with a note: runs then say what they found, not what they reached |
| The screen | Reproducer sources may not spawn processes, open sockets, load code dynamically or copy the project's sources. They are read as the compilers read them (spliced lines, comments, literals, directives, digraphs, every extension a compiler takes as C, C++ or Objective-C), and a source two language modes read differently is refused. They give no line directive, and a flag that makes the compiler read a file under other rules (`-x`, an assembler source) or rename the files its debugging information names is refused. The plain, uninstrumented build is not in a reproduction's container where it has a directory of its own (`BuildDirs::plain_apart`: apart from the sanitized build's, inside the tree, holding none of its sources; a directory the commands make and `cd` into counts as a build's, as an autotools build out of the tree is written), so a reproducer cannot link it however it looks for a library, and a command that names it is refused: the sanitizer would not see the project's code, and a patch or a fix rebuilt into the sanitized build would never reach it |
| No report of its own making | A reproducer may not make the report it is judged by. A run is judged on the reports the sanitizers' runtimes write to a log of the harness's: each runtime's `log_path` is pointed at a directory drawn for the run and emptied before each execution, read after it from its start (its first 1 MiB, so a long log keeps its first report) and kept in the run's log, and a report the program or a command of the run prints is its own words, which the judge does not read and the agent is told of. An UndefinedBehaviorSanitizer report is read from the program's output where the log holds none (gcc's runtime, linked beside the address sanitizer's, writes them to its standard error whatever its options say), and an assertion's message, which the C library prints, counts only with the runtime's report of the abort after it. A log the runtimes could not open leaves the run unfinished. A stored run whose commands set the runtimes' options themselves is read from its output, as it was made. Nothing it writes or runs names the sanitizer or coverage runtimes' own interface: not a source, declared, defined, called or in a string literal, and not a word of a build or run command, a script, an input or a linker script (`-Wl,--defsym=poison=__asan_poison_memory_region` and `poison = __asan_poison_memory_region;` alias a name a source may use to one of theirs). Their names are those with the prefixes `__asan_`, `__ubsan_`, `__lsan_`, `__tsan_`, `__msan_`, `__hwasan_`, `__sanitizer_`, `__sancov_`, `__gcov_` and `__llvm_profile_`, their namespaces (`__lsan::ScopedDisabler`) and the C++ names mangled in them, `ASAN_POISON_MEMORY_REGION` and `ASAN_UNPOISON_MEMORY_REGION` (a project's header may define them too), and ThreadSanitizer's annotations, which its runtime exports with no prefix (`AnnotateIgnoreSyncBegin` makes locked code race). No source includes a `<sanitizer/…>` header, and no include path is their directory. No source, script or input carries a report's first words of its own: a string literal is read by the value the compiler makes of it, its escapes decoded (`"Address\123anitizer"` is the name it prints), and a line a `#` leads, which may be a heredoc's or an input's data that a run prints, by the report's first lines the parser reads, so a comment may still name a sanitizer. Nor does a source call the C library's own assertion routines (`__assert_fail`, `__assert_perror_fail`, `__assert`, `__assert2`, `__assert_rtn`), which print, for the file, line and function they are given, the message the target's own assertion would; `assert()` stays the driver's. An assertion is placed by the abort's own stack where its message names a file of the tree: raised where the reproducer's own code is the innermost frame, it is the reproducer's, whatever place its words name. The coverage runtime is the harness's too: its shim writes the coverage of every run linked with `$NGNOMES_LDFLAGS`, one that dies included. A link makes no name another: `--defsym`, a linker script (`-T`, `--script`), a file of the linker's options and `objcopy` are refused, and so is a reproducer file not named as a C or C++ file handed to a compiler or a linker (by its path, its file name or `-l`), which the linker would read as a script. The runtimes' options are the harness's: every run is made with the variant's own, so a build or run command, or a file a run may hand to a shell, that names `ASAN_OPTIONS`, `UBSAN_OPTIONS`, `LSAN_OPTIONS`, `TSAN_OPTIONS`, `MSAN_OPTIONS` or another sanitizer's options, a symbolizer path or where the coverage counters go, however quoted and on any line (a line a `#` leads is a heredoc's or an input's data as often as a comment), or that runs without the environment (`env -i`, `env --ignore-env`), is refused; the refusal shows the variant's options, and an allocation that is to fail is failed by allocation-failure injection, which the record keeps. The checks are the variant's too: a command or a script gives no `-fsanitize` but the variant's own, neither one more check (`implicit-conversion`, `unsigned-integer-overflow`, which flag what C defines) nor fewer (`-fno-sanitize=`, `-fsanitize=address` alone), changes none of how they report (recovery, traps, an ignore list) and hands the code generator no options (`-mllvm`, GCC's sanitizer `--param`s). A record made before these rules may have set options or chosen checks: stored runs turned leak detection off, suppressed reports, left a fault to the target's own handler, limited the allocator, compiled a project file with checks the variant does not enable (implicit conversion, unsigned wraparound) or compiled the project's files with fewer. Such a run was made under what the reproducer gave, so its match is evidence of what the target does under those options or checks and no more (`rejudge` marks its runs); where the options limited the sanitizer's allocator to a size other than 0 (`max_allocation_size_mb` and the like; 0 is no limit), an allocation the variant would have made was refused, and code reads the record as allocation-failure injection, its severity stepped down like that of an allocator the reproducer supplies |
| The output as the program wrote it | A run is judged on what its program printed, which the harness reads whole. A sanitizer and the C library's assertion write their report to standard error, and that descriptor of a program the run starts goes to the run's own output, or to `/dev/null`, which hides a report and never makes one: never into a pipe (`\|`, `\|&`), a command or process substitution (`$(…)`, `<(…)`, `> >(…)`), `tee`, or a file that another command of the run then reads. A command there could cut a report short or rewrite its frames. Its standard output is data: it may feed another program of the run, through a pipe that ends in one (whose exit status is then the run's) or a file (a generator's input for the target), but it goes into no pipe that ends in a tool, which makes the tool's exit status the run's, and into no substitution. A program is a file of the tree or the reproducer's that a command word names by its path (`./r`, `.ngnomes-repro/repro`, the project's build, under the work directory), an output the build names with `-o`, or one a variable holds; a bare name is a tool of the system. A word that starts the command after it is read past, with its options and the words it takes first: `env`, `exec`, `time`, `timeout`, `nice`, `nohup`, `stdbuf`, `setsid`, `xargs`, `taskset`, `chrt`, `ionice`, `numactl`, `prlimit`, `setarch`, `unbuffer`, `strace`, `ltrace`, `valgrind`, `gdb`, `lldb` and the dynamic loader. What a pipe feeds a program (`printf … \| ./r`) is its input and stays. The run command is read as a shell reads it, and so is each shell script of the reproducer's the run hands to a shell or starts: quotes, `sh -c` and `eval` texts, groups, subshells, loops (read twice, so that a file one round writes and the next reads counts), `if`, `case`, functions, here-documents, redirections in the order they apply (`2>&1 >/dev/null \|` hands the pipe the errors), the input redirection of a compound command or a function's body, which every command inside it reads, and an `exec`'s redirections for the commands after it. A text nested deeper than the reading goes is refused. The refusal says that the harness reads the output whole. A program another tool starts (`find -exec`), and a descriptor or a file a program opens or moves itself, are not followed |
| The fuzzing build | Validates only when its objects reference AddressSanitizer and SanitizerCoverage and carry no gcov coverage notes, no reference to the gcov runtime and no handler of an UndefinedBehaviorSanitizer check the probe left out, and when its build directory stands where the sanitized build's does |
| A campaign's checks | The UndefinedBehaviorSanitizer checks both compilers reported on the probe's triggers, measured per toolchain |
| What leaves a fuzzing container | An input whose campaign's own report passes the own-place rule, and nothing else. A minimized input only when it passes again on its own |
| Nothing a campaign proposes is promoted | A run that replays a campaign's input shows no unexpected signal, and a crash a campaign met elsewhere is kept on the campaign only |
| A replay's options and its allocation failure | A replay of a campaign's input is made with the variant's options and the campaign's allocation behaviour (leaks not looked for, a request over 256 MB failing), which code gives every run judged by the own-place rule and no command sets. A request the replay's cap refused, read from the sanitizer's warning, is recorded on the run when the default allocator would have granted it, and makes the record one that injects an allocation failure |
| What can be observed | A release function must have a releasing role in the facts and must never reach `free()`: a block that can go back to the C library is AddressSanitizer's to watch. A release prediction names the release function, the pointer it is given, the project function that hands such blocks out again, and the function that uses the stale pointer. A watched object is named as a member expression (`ctx->name`; only `->`, `.` and a numeric index) or as the project function that returns the block, with its size parameter |

**Settings that matter:** `reproduction.max_clusters`, `include_plausible`,
`include_misuse`, `max_iterations`, `observe`, `run_timeout_secs`, `retry_refused`,
`fuzz.enabled`, `fuzz.campaign_secs`.

### Layer 5 · Patch

**Purpose.** Fix the root cause the way a maintainer would, with a regression test
in the project's own suite, and prove the fix on fresh containers.

**Reads** reproduced clusters, the facts and the build profile. **Writes** patches
(the diff, the test, the validation record, the root cause, the rationale) and
three per-tree records: project semantics, test conventions and guidelines.

```mermaid
flowchart TD
    PRE["once per tree<br/>semantics · test conventions · guidelines and lint · suite baseline"] --> AG
    REP["reproduced cluster"] --> RCA["root-cause analysis<br/>strong tier"]
    RCA --> AG["patch agent<br/>fresh network-less container"]
    AG -- "edit · build · run_reproducers · run_tests · run_lint" --> TREE["working copy"]
    AG -- validate_patch --> VAL
    subgraph VAL ["validation on fresh containers, decided by code"]
        direction LR
        A1[applies] --> A2[builds] --> A3["lint: nothing new"] --> A4["reproducers silent,<br/>path still executed"] --> A5["suite: no new failure"] --> A6["test fails before,<br/>passes after"] --> A7[screen]
    end
    VAL -- "all seven" --> SUBMIT["submit_patch accepted"]
    VAL -- "any fails" --> AG
    SUBMIT --> JUDGE{"judge<br/>strong tier, can only reject"}
    JUDGE -- rejected --> AG
    JUDGE -- "no objection" --> OUT[("diff, test, validation logs")]
```

**What is learned once per tree**

| Record | How | Holds | Cached by |
|---|---|---|---|
| Project semantics | main-tier agent | Style files, error-handling conventions as practised, documented contracts, recent fix commits when the clone has history | tree hash |
| Test conventions | main-tier agent with read access to the whole tree | Every suite the test command runs: what it covers, the test sources a new test is appended to, how a test is added and registered, when a new file is warranted and which build or runner files must list it, and one existing test quoted verbatim as the template | tree hash and the files it names; never when empty |
| Project guidelines | main-tier agent | Short rules under code style, contribution and vulnerability reports, each naming its document and quoting the passage that states it. With `guidelines.fetch_external` it may also read pages outside the tree: `https`, public hosts, and only a URL written in the tree, a same-host link on a page already read, or `guidelines.urls`. The harness fetches by code, so no container gains network | tree hash and the files it names |
| The project's lint | proposed by the guidelines agent, proven by code | The command the project runs over its own sources and tests without building: a style checker, a linter, a format check. Nothing in the harness knows such a tool by name | |
| The suite against the patched build | code, once per sanitizer variant | How Layer 1's test command runs against the variant's build directory, and its result on the unpatched tree. If the suite cannot pass there, it is tried with leak detection off, and failing that the plain build is rebuilt with the patch and tested. A command that would run binaries built before the patch is never used. Each way is measured in a container laid out as those it would run in: on the variant's build without the plain build's own directory, on the plain build with it | |

**How a cluster is patched**

1. **Replay.** The reproducers are replayed on the unpatched tree first. A driver
   that does not build there could never be shown silent on a patched tree, so the
   cluster ends with that reason and no iteration is spent. One that builds and
   does not fire there shows nothing by its silence on a patched tree (any patch,
   one that changes nothing among them, would read as mitigating it): it is left
   out of the cluster's patch work with the reason, and where none fires the
   cluster ends so. The replay is made as
   every later one is, in the agent's working container and in each validation's:
   in a container without the plain build's own directory, unless the project's
   suite runs only on the plain build, and each reproducer from an emptied
   reproducer directory holding its own files alone, built and run by its own
   commands (the upstream check replays a record the same way). A reproducer that
   linked the uninstrumented library, however it found it, would fire on code no
   patch rebuilds, and one whose build makes nothing would run a sibling's binary:
   either would be judged one way before the patch and another after.
2. **Root-cause analysis** names the creation site, the manifestation site, the
   invariant violated and the fix strategy. It is given the reproduction as it was
   observed: the driver, its commands and the sanitizer's report, which for a race
   holds both access stacks.
3. **The report is shown as a digest.** The addresses, process ids, module offsets
   and the sanitizer runtime's own frames are removed, so the access, release and
   allocation stacks all fit in the prompt. The stored report stays as the
   sanitizer printed it.
4. **The patch agent** edits inventory sources, adds to the project's test files,
   and creates test files where the conventions put them. It writes the regression
   test where a maintainer would: appended to the test file for the defect's area,
   a new file only where the conventions call for one. While it works,
   `run_reproducers` answers with the build output when a driver stops compiling
   and with the sanitizer's current report when the signal still fires.
5. **Validation** runs the seven criteria on fresh containers.
6. **The judge** reads the diff against the root cause and the documented
   contracts. It can only reject (superficial, bypassable, a contract violated) and
   can never accept a patch the code rejected.
7. **Retry.** A patch that is not accepted is tried again, up to
   `patch.max_iterations` times with a growing step cap. The next iteration is
   given the diff so far, the criteria that failed, that validation's report, the
   previous agent's own account of where it stopped (its last step asks for it:
   the root cause as it now sees it, what the last check showed, what to change),
   and the judge's critique.
   Edits the agent left unvalidated are validated once by code, and accepted if
   they pass the checks and the judge. A validation that passed but was never
   submitted (the steps ran out right after it, or the agent answered in text)
   goes to the judge as a submission would. With the judge on, the record says so,
   and a patch the judge never reviewed is not accepted. After the model stopped
   answering or the scan's token budget stopped the agent, nothing is put to the
   judge: asked of a model that just failed, it abstains, and that reads as a pass.
   With the judge on, such edits are left unreviewed, the patch is recorded as cut
   short, and a resumed scan makes it again. The cluster's own token cap binds only
   its agent: the judge reviews what the agent left, as it would a submission.

A reproduction that rests on an observed state is replayed by observing again, with
the peer started again where there was one. A replay that could not be observed
counts as a reproducer that could not run, never as silence, and so does a record
whose files and commands do not rebuild its reproducer (`not_self_contained`): it is
not run, and before any edit the cluster ends with that reason. A reproducer that
replays an input a fuzzing campaign found is judged by the own-place rule, as in
Layer 4: the record says which rule it was matched under, and every layer places it
by that rule.

**The seven criteria**

| # | Criterion | Notes |
|---|---|---|
| 1 | The diff applies to an untouched tree | |
| 2 | The tree builds | With the exact commands the reproducer's sanitizer variant validated under; each reproducer is recompiled from its recorded build command and linked as Layer 4 linked it: the coverage shim goes in only where the image has coverage and the shim compiles, since what it pulls in exists only in the coverage runtime |
| 3 | The project's lint reports nothing new | By comparison with the unpatched tree: lines are compared without their numbers, and counted. Applies when a lint was seen to work; otherwise the record says there was none |
| 4 | Every reproducer is silent, its landmark lines still execute, and no new signal appears | A reproducer whose landmark lines no longer execute was not fixed: its path was deleted. Whether they execute is read from the coverage dump alone: a signal's frame in the function shows that the function ran, not which of its lines did, so without a dump it is unknown. A replay is judged on the lines the patch left the candidate's ties at: a line that places a report by its number (a caller's use of what the candidate returned, a call of it, a line the verifier quoted, its landmark and release lines, its range and the range of the function a corrected verdict names) moves through the patch's hunks as the upstream check moves it through a fix's, and the same fault on a line the patch shifted still fires; the path criterion keeps the scanned tree's landmark lines, and one dump answers both. A new signal is the patch's when it is raised in a function the patch changed (one that holds a line the patch removed, or two lines it added something between), on a line the patch wrote, or in the defect's own function; raised elsewhere, it is a further defect along the path and becomes a candidate, unless the reproducer replays an input a fuzzing campaign found, whose other signals are no finding. A run that still runs out of time is a new signal wherever its stacks put it: it hangs yet. A leak is placed by who lost the block, not by the frame that allocated it: it is the patch's when a block nothing points at any more (LeakSanitizer's *direct* leak) was allocated while the patched code ran; when no block is direct (a cycle, a list) and every block was; or when the patch takes away a call to `free`, `realloc` or a releasing function, and a direct block the project allocated leaked. Calls are read whole across their lines, without comments and literals. A release rewritten as another that frees the same pointer is not taken away: a `free` or `realloc` is put back by one of the C library's releases or a deallocator, never by a function that clears, which leaves its argument valid; a releasing function only by itself or by one the facts show calling it, since a bare `free` in its place frees less. The second free of a double free is taken away like any other: the line also ran for objects it freed once, and clearing the pointer after the first free is the fix that takes nothing away. Where the facts have the removed call's touch, the block is tied to the functions that write the released member and to the lines where a function touches it otherwise (its address handed to a helper that sets it); a frame's line is numbered on the patched tree and is read back through the diff to the tree the facts were taken from, and a line the patch wrote touches nothing. The records are read from the whole run, not from the excerpt a report keeps. Blocks that hang on a handle the driver never released are the driver's, and a leak report whose first lines the sandbox cut away settles nothing and counts; a cut before the report begins, or in the other stream, leaves it whole |
| 5 | The project's suite fails nothing beyond its baseline | |
| 6 | The regression test fails before the patch and passes after | Decided by the project's own test command where there is a usable suite |
| 7 | The screen passes | No deleted assert or guard, no removed error path, no hang cap, no altered existing test, no file outside scope |

**Decided by code**

| What | The rule |
|---|---|
| Acceptance | `submit_patch` is accepted only after a passing validation of the identical diff |
| The screen | Knows what it refuses by shape: a deleted call named `*assert*`, a deleted `if`, a deleted jump to a label or return of an error status; a loop cap in a hang cluster |
| What the agent may touch | Existing test lines may not be changed or removed: the project's tests are the specification the fix is held to. Build files stay closed, except that a file the conventions name as the place test files are listed may gain the name of a test file the patch creates, and no build flags. A new test file is held to the reproducers' rules on calls: it spawns no process, opens no socket and loads no code |
| The regression test | With the patch's test changes alone applied to an unpatched tree the suite must fail, and on the patched tree it must pass. A standalone driver is accepted only when the project has no usable suite, or after a test in the suite was validated and the suite still passed on the unpatched tree, which shows the suite cannot detect that defect. The record and the advisory say which kind of test it is |
| A signal elsewhere | A signal the patched tree raises in a function the diff does not touch is a further defect along the path: it is promoted to a candidate and does not fail the patch. A signal inside the patched functions does. In the replay of an input a fuzzing campaign found, a signal elsewhere does not fail the patch either and is not promoted: the search aimed at no defect, and the report line says so |
| The containers | Every container of a cluster's patch work (the working one, both of a validation's, a rename's check) is made from the variant's image with the patch layer's limits and no network, and drops the plain build's own directory (`BuildDirs::plain_apart`) unless the chosen suite runs on the plain build, which it then needs. The variant's suite and its lint are measured in the same layout: a lint that reads the plain build (its directory, the compile database Layer 1 writes there) misses its probe where the directory is dropped and is left out, with a note that names it, rather than measured where it works and then failing every patched tree. A reproducer is replayed alone, from an emptied reproducer directory; afterwards the directory holds every reproducer's files again and nothing a replay built, so a regression command finds there on the patched tree what it finds on the unpatched one |
| Records that are refused | A root-cause analysis that names a function the facts lack. A test-conventions record with a path that does not exist or a quoted test that is not in its file. A guideline whose quote is not in its document. A lint command that does not report a violation code planted as a probe, measured again on each variant's image in the layout of its patch containers |
| File names | A patch container refuses a new file whose name another patch of the scan already uses. When stored patches collide, the later one gets free names (`patch.resolve_collisions`): a numbered name is renumbered by code and only what a rename can break is checked again; otherwise the agent writes the patch again |
| The diff | Generated by code from the agent's edits. Nothing is applied to the operator's checkout |

**Settings that matter:** `patch.max_clusters`, `max_iterations`, `judge`,
`require_regression_test_with_framework`, `guidelines.fetch_external`,
`guidelines.lint`.

### Layer 6 · Report

**Purpose.** Write one advisory per reproduced root cause, for a maintainer: the
facts, the class and the severity by code, the description by the model, behind a
screen.

**Reads** the candidate, cluster, reproducer and patch records and the project
guidelines. **Writes** a report directory per finding (`REPORT.md`, `report.json`,
`fix.patch`, `reproducer/`, `tests/`, `evidence/`), `INDEX.md` and `findings.sarif`.
`fix.patch`, `tests/` and the validation log are written only for a patch the patch
layer accepted. One that was not is named in the Remediation section with why, and
`report.json` records it without its diff and rationale (`shipped_patch`,
`recorded_patch`); a report whose directory still holds such a `fix.patch` is
written again.

**Vulnerability or bug** is the first thing a maintainer decides about a report, so
code decides it from the records and the report says it on its first line. A report
is a vulnerability only when nothing recorded says otherwise.

```mermaid
flowchart TD
    R["reproduced root cause"] --> Q1{"verifier found that input alone<br/>decides the trigger?"}
    Q1 -- "no: the caller, a failure,<br/>or not established" --> BUG
    Q1 -- yes --> Q2{"reproducer stays inside the interface<br/>and injects no allocation failure?"}
    Q2 -- no --> BUG
    Q2 -- yes --> Q3{"observed signal is more than a leak?"}
    Q3 -- no --> BUG
    Q3 -- yes --> Q4{"project's security policy quoted<br/>against this kind of defect?"}
    Q4 -- yes --> BUG
    Q4 -- no --> VULN[vulnerability]
    BUG["bug<br/>every reason listed · never above Medium"]
```

1. **The layout** is a short advisory, modelled on AISLE's published advisories (a
   report never names them): a header with identifier, discoverer, class, status and
   CWE tags, then Description, Severity, Timeline, Affected Products, Proof of
   Concept, Remediation, Possibly Already Known, Reporting to the Project (when the
   project's documents say how), Operator Guidance (when notes applied), Credits
   and References. The discoverer is `report.credit`, else the operator.
2. **The model writes only the Description** (main tier). The guidelines' report
   rules are given to it as guidance on wording, subordinate to the screen, and code
   lists them with their sources in the advisory.
3. **The proof of concept is written for a reader outside the harness**: the
   sanitized build's configure and build commands with the flags spelled out, and
   the reproducer's build and run commands with the harness variables expanded,
   coverage dropped and container paths made relative to the project root. A
   reproducer that replays an input a fuzzing campaign found says so, written by
   code: the harness, the campaign's time and executions, the build it ran
   against, the input's size as found and as replayed, and what the replay main
   does. Its run is shown with the allocator options code gave it, which a shell
   outside the harness does not have. The advisory ships the files the replay's
   commands name, and the input as raw bytes beside the hex file the replay reads.
4. **Identity and duplicates.** The report records the git commit, the tree hash,
   the file and the function. Duplicate hints come from the tree's CHANGELOG, NEWS
   and reflog; a GitHub and NVD query is opt-in (`report.check_upstream`).
5. **The index** lists vulnerabilities first, then bugs, then confirmed candidates
   that were not reproduced (as *unverified*, so nothing confirmed is silently
   dropped), then the clusters whose reproduction the provider's safeguards
   refused, apart from the unverified ones since nothing was concluded about them:
   each with its candidate's verdict, the size of its cluster and where the store
   keeps its last reproducer files. The index says how to make them again, so it
   lists those a resume asked to would make again or leave as they are, by the
   reproduction layer's own plan, and says how many have their representative
   outside the scan's `reproduction.only_functions`; one whose candidate the intake
   no longer takes in is not listed there. A candidate counts as reproduced when
   it is a member of a cluster a reproduced record is filed under: the
   representative's own, or one promoted from a signal found while the cluster was
   reproduced, which names the cluster though its candidate is no member. Such a
   candidate is left out of the unverified and refused lists and of what was set
   aside, while an advisory is written only for a cluster whose representative's
   own record reproduced and whose representative is not documented behaviour:
   the members of a cluster only a promoted record reproduced are in neither. A
   record whose candidate is documented behaviour counts no member as
   reproduced: it shows the library working as documented. Then what was set
   aside on purpose:
   documented behaviour with its rule, and with the signal where a reproduction
   showed it, whichever record did (the candidate's own, its cluster's), since
   documented behaviour is never reported; and misuse of the interface with the verifier's reason, which leaves
   out a promoted candidate that carries a misuse: that one was observed, not left
   out by the intake.
6. **Reports persist across runs.** A report is kept while it still describes its
   cluster's reproducer and patch. When either was replaced, the report is written
   again under the identifier it had. When its cluster is no longer reproduced, the
   report is withdrawn, and so is one whose candidate is found to be documented
   behaviour, with that reason in its note and the summary.

Reports are drafts for the operator's review and stay in the gitignored data
directory. `cargo run -p ngnomes-report --example rerender -- REPORTS_DIR
PROFILE.json [CREDIT]` re-renders stored reports without model calls.

**Decided by code**

| What | The rule |
|---|---|
| Documented behaviour | Never reported, whatever reproduced it: a cluster whose representative's trigger breaks a rule the project's documentation states gets no advisory, one written before is withdrawn, and `INDEX.md` lists the candidate as documented behaviour with the rule and the signal |
| The class (`severity::bug_reasons`) | A report is a bug when the verifier found that the calling application decides the trigger, or that an allocation or a system call has to fail, or did not establish who does (for a candidate promoted from a signal, whose trigger nobody judged, the misuse it carries is a reason beside that); when the reproducer injects an allocation failure (read from the run the record is made of, the last matched run that built, with the files it built and ran: the confirmation builds again from those files by the same command, one recorded before it did reused the binary and built nothing, and an earlier matched run built again without the injection is not what the record ships); when the reproducer calls a function that is not part of the interface or sets a field of a structure the project keeps to itself; when what was observed is a leak; or when the verifier quoted the project's security policy. Each reason is listed, and a policy passage is printed as the project wrote it. A bug report is not embargoed |
| The severity | Computed from the observed signal's kind. Raised a step when input alone decides the trigger. Lowered a step each for a misuse of the interface (informational when the misuse breaks a quoted rule), a signal that did not repeat, a trigger that needs the environment to fail, and a reproducer that reaches past the interface. A bug is never rated above Medium. CVSS is not assessed |
| The evidence level | Statically confirmed, reproduced, or reproduced with a validated patch |
| The prose screen | The description may name only known functions and the observed signal, and may claim no capability or severity. A bug report may not call itself a vulnerability or speak of an attacker |
| The fallback | Prose refused twice is replaced by text written during discovery. Code removes from it every sentence that claims a signal that was not observed or a capability, and for a bug every sentence that calls it a security matter |

**Settings that matter:** `report.max_reports`, `report.credit`,
`report.check_upstream`, `report.sarif`.

## Publishing

`ngnomes publish SCAN_ID [DIR]` turns a finished scan's advisories into something a
maintainer can take: a branch per advisory, and drafts of the pull request and the
issue. It is not a pipeline layer. The operator runs it, and nothing leaves the
machine unless told to.

```mermaid
flowchart LR
    REP["advisories · patches · guidelines"] --> PLAN{"per advisory"}
    PLAN -- "accepted patch" --> BR["branch at the scanned commit<br/>in a private clone"]
    PLAN -- "no accepted patch" --> ISS["issue draft only"]
    PLAN -- "at or above publish.withhold_severity" --> PRIV["issue draft for the project's<br/>private channel, no branch"]
    BR --> DR["PR.md · COMMIT_MSG · NOTES.md"]
    BR -. "--push, confirmed" .-> FORK[("the operator's fork")]
```

| Rule | How |
|---|---|
| A private clone, never the checkout | The checkout's committed history is cloned into `<data>/publish/<scan>/repo`. Branches are made there, at the commit the scan ran on, which is the commit every patch was validated against |
| One branch, one commit, per advisory | `<prefix><identifier>-<function>` holds the validated diff, fix and tests together, committed under the operator's git identity (or `publish.author_*`). A patch that does not apply gets no branch and says why |
| The commit message | Written by the cheap tier to the project's contribution rules and checked by code: a subject of at most 72 characters, a body of at most 700, and the report screen. A refused message is asked for once more; after that code writes one. A `COMMIT_MSG` the operator edited is the one that is committed, and a branch whose commit would be identical keeps the commit it has. A branch the operator moved onto a later commit of the project, to follow a change upstream, is left where it is |
| Short drafts | `PR.md`: the commit's subject and body, one line on what the reproduction showed, one on what was tested, and the disclosure that the finding came from an AI-assisted pipeline. `ISSUE.md`: a title, a summary of at most eighty words, where the defect is, what was observed, and the branch that fixes it. `NOTES.md`, for the operator: the project's own rules to check the draft against, and which files to attach. `--draft pr\|issue\|both` chooses; an advisory without a branch always gets the issue |
| Severe findings are withheld | A fork of a public project is public, so an advisory at or above `publish.withhold_severity` gets no branch and is never pushed |
| Pushing is explicit | `--push` lists what would go where, warns that a public repository publishes the fix, and asks; without a terminal it refuses unless `--yes` is given. The fork is `publish.remote`, or one made with the forge's own client (`gh`, `glab`), which holds the operator's credentials. Only the prepared branches are pushed, without force unless `--force`. The plan then lists where each request can be opened; nGnomes opens no pull request and no issue upstream |
| No model output is executed | The host commands (`git`, and the forge client) are built by code argument by argument and run without a shell, in the private clone |

## Terminal UI

The UI is a view over the event stream. Three modes share one state:

| Mode | Command | What it shows |
|---|---|---|
| Live | `ngnomes <dir> --tui` | the scan running in-process |
| Watch | `ngnomes watch <scan-id>` | a scan another process is running, by tailing its store |
| Inspect | `ngnomes inspect <scan-id>` | a finished scan, with replay |

It has eight views: Pipeline, Agents, Commands, Model calls, Findings, Artifacts,
Events and Config. The [user guide](user-guide.md#terminal-ui) lists what each
shows, and the keys. `--setup` opens a form first: mark subtrees or pick a subsystem
from the last scan, add hints, choose the provider and the model.

- **Controls.** The operator can cancel gracefully (agents stop before their next
  model call, pools start nothing new, the layer stores what it has), skip a
  cluster, pause every agent, and post guidance to an agent, a cluster, a layer or
  the scan.
- **Guidance** reaches an agent as a labelled user message at its next turn, and
  other passes as a prompt appendix; scripts use `guidance.txt`. Every note is an
  event and is listed in the advisory. Guidance informs; it never decides.
- **Cost per frame does not grow with the scan.** Watch mode reads only what was
  appended since its cursor, the views hold the most recent 50,000 events, and a
  list formats only the rows on screen.

## C/C++ vulnerability classes

Layer 3's prompts, signals and specialists are organised around nine CWE families.
A point's impact comes from its own CWE entry; the last column is what the family
counts as when the entry is not one the impact table knows.

| Family | Classes | Impact by default |
|---|---|---|
| Spatial memory safety | out-of-bounds read and write (CWE-125/787), stack and heap overflow (CWE-121/122), off-by-one (CWE-193) | memory |
| Temporal memory safety | use-after-free (CWE-416), double free (CWE-415), invalid free (CWE-590), uninitialised memory (CWE-457) | memory |
| Integer | overflow and wraparound (CWE-190), underflow (CWE-191), signedness and lossy conversions (CWE-194/195/197) feeding sizes or indices | memory |
| Pointer and lifetime | NULL dereference (CWE-476), dangling pointers, out-of-bounds pointer formation, type confusion (CWE-843) | stop |
| Concurrency | data races and races on shared object state (CWE-362), TOCTOU (CWE-367), deadlock (CWE-833) | stop |
| Arithmetic | divide by zero (CWE-369), incorrect buffer-size calculation (CWE-131) | stop |
| Input, format and injection | format string (CWE-134), command injection (CWE-78), path traversal (CWE-22) | boundary |
| Logic | a certificate, key or credential check a path skips (CWE-295/287), a policy enforced on one path and not another (CWE-863/693), state reused across a boundary its reuse key ignores (CWE-488), an attribute parsed two ways (CWE-436), a stated rule not enforced (CWE-573) | boundary |
| Resource handling | leaks (CWE-401/772), unchecked return values (CWE-252), improper error handling | hygiene |

## Repository structure

| Where | What |
|---|---|
| `crates/ngnomes-core`, `-store`, `-llm`, `-sandbox`, `-agent`, `-orchestrator` | Foundations: the domain model, config, events and redaction (no runtime); the `Store` trait with a file store and a memory store; the model providers; the Docker and host sandboxes; the shared agent loop and the allow-listed page fetcher; the runner with its layer context, agent pool, event sinks and token ledger |
| `crates/ngnomes-build` | Layer 1 |
| `crates/ngnomes-analysis`, `-context` | Layer 2: the facts (tree-sitter, fallback scanner, clang, graph), then the model passes |
| `crates/ngnomes-discovery` | Layer 3 |
| `crates/ngnomes-repro` | Layer 4 |
| `crates/ngnomes-guidelines`, `-patch` | Project guidelines and lint; Layer 5 |
| `crates/ngnomes-report` | Layer 6 |
| `crates/ngnomes-publish`, `-tui`, `-cli` | `ngnomes publish`, the terminal UI, the `ngnomes` binary |
| `bench/`, `scripts/` | Bench cases and scan sets; `setbench.sh`, `setscore.py`, `bench.sh`, `selfbench.sh`, `cvebench.sh`, `casegen.py`, `reprobench.sh`, `trials.sh` |
| `docs/` | This documentation and the images |

`ngnomes-core` is runtime-free; async lives in the orchestrator. Every type that
flows between layers is a plain serde struct in the core domain module. `CLAUDE.md`
maps every module.

## Data directory

Everything a scan records lives under `<project>/.ngnomes/` (or `data_dir`), which
carries its own `.gitignore`:

```
.ngnomes/
├── config.toml               project configuration (keys are never stored)
├── profiles/                 validated build profiles by project key
├── cache/                    briefings, units, roles, fix history, rules, semantics,
│                             test conventions, guidelines, corpus (by content hash)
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

Artifacts are typed by kind: a build log, a run log, a sanitizer report, coverage, a
reproducer source, a transcript, and for a fuzzing campaign `fuzz-log` (what was
read of the campaign, which holds none of its input's bytes), `fuzz-input` and
`fuzz-minimized` (the bytes of an input that passed the gate, as found and as
shrunk).

Records are appended one line at a time. A record that takes another's place (a
retried reproduction, a patch made again) is written by reading the file,
changing it and moving a new file over it, all under the store's one write lock:
cluster tasks run in parallel, and what one writes in between is never lost. An
artifact is recorded in `artifacts.jsonl` once per kind: the store reads a scan's
index the first time it stores one of its artifacts and keeps what the index holds,
reading afterwards only the lines appended since.

## Testing

Unit tests sit beside each module and the workspace must stay green. Layer tests
use a scripted sandbox and a mock provider, never the network. End-to-end tests
drive the built binary, including a real `make` build on the host backend, and a
live Docker round trip runs whenever a daemon is reachable.

The properties that matter have dedicated tests:

- `submit_*` tools refuse without a prior validation; file tools stay confined and
  deny secrets.
- The outcome parser and the reproducer judge run on real sanitizer output; the
  seven patch criteria run on a scripted sandbox.
- The quote checks of findings, verdicts, overturns and rules; the report screens
  and the class rules; config precedence, redaction, and the UI's state folding.
- Fuzzing: the campaign's reading, ends, gate, minimization and coverage pass on
  real libFuzzer logs (`crates/ngnomes-repro/tests/fixtures/fuzz/`, written by its
  `gen.sh` from runs on a small fixture project), and the tool's flow on routed
  scripted containers. The live tests in `crates/ngnomes-repro/tests/fuzz_live.rs`
  run a real campaign on that project and judge its replay, then replay the record
  in a fresh container and on the fixed tree; make the fuzzing build through
  `fuzz::ensure` and read its evidence from real objects; run the
  UndefinedBehaviorSanitizer probe in the image; and show that a project harness's
  initializer changes nothing of a campaign. They run when `NGNOMES_LIVE_FUZZ_IMAGE` names an image
  with cc, gcov, clang and libFuzzer's runtime and a Docker daemon answers, and
  remove what they make. The toolchain's install into an image also needs
  `NGNOMES_LIVE_TOOLCHAIN=1` and the network.
- The hang sampler under a real debugger (`crates/ngnomes-repro/tests/hang_live.rs`).
  On the host, where gdb with Python, a compiler and tracing are there: a call that
  never returns placed by its stacks, a driver's loop, a wait, a deadlock, a signal
  the program raises itself, a callback of the driver's, a call under the project's
  inline interface and one a driver helper's sibling call went on to, a call made
  again through such a helper from another line and one that returns through it,
  two threads returning through one such helper, a callback whose hook ends in a
  jump, a jump made from the project's inlined wrapper, the project's loop in a
  shared object of its own around a callback (no trap left in its code),
  the project's inline loop around its out-of-line step and that loop built out of
  line, the project's own program, a callback of the driver's built without
  debugging information (in the executable, in a shared object, among three
  hundred other files of its directory), stacks two hundred and fifteen hundred
  frames deep, one the debugger cannot unwind, a spinning thread among the first
  1024 and past them and one whose call is past the 256 the first stop follows,
  a job-control stop the program does not take and one it
  catches, a callback that stops itself in the moment past the limit, and, where
  clang is installed, a timer-and-jump driver whose calls clang sank into one with
  no line, a driver loop and a genuine hang whose merged call follows the line of a
  project header's inline helper, and a thread under clang's own
  AddressSanitizer runtime; and a driver that forges
  the sampler's record: by killing its debugger, by emptying the pid file, by ending
  the debugger as a SIGTERM does, through a child that outlives the debugger and
  rewrites its sealed record, through a child that stops it before the timer's first
  stop, and by pausing its debugger so that the timer stops it late. Each leaves
  marks of what it could read of its debugger (its environment and memory closed,
  the token gone), and its forger seals as the script does when it has a token. A
  program that stops itself is followed no further at its first such stop and reads
  unfinished, and a debugger whose Python cannot be shown non-dumpable seals
  nothing. In a network-less container
  of the image `NGNOMES_LIVE_HANG_IMAGE` names (gdb and cc: a scan's variant image
  with the debugger, or `ubuntu:24.04` with `gdb gcc libc6-dev`), whose debugger is
  the one reproduction runs under and need not be the host's: the call that never
  returns, a program that ends first, the inline interface, the sibling call and a
  call made again or returning through it, two threads through one helper, the
  hook that jumps, the inlined wrapper's jump, the shared object's loop around a
  callback, the inline loop, the project's own
  program, the callback built without debugging information (in a shared object
  too), the deep stacks and one the debugger cannot unwind, the job-control stops,
  the forging driver in each of those ways and
  through the container's `timeout`, a daemon a build left waiting for the next
  token, a program that puts itself in the loopback peer's place, a per-user Python
  startup file the build planted, and a program in a container whose debugger is
  gone, with no site or peer place left behind. Each forgery was seen to succeed
  with the defence against it taken out. The step that ends what commands left is
  tested live under busybox and dash, each image's own shell: its stop line stops a
  process, Yama's setting is read as the step reads it, and a daemon, a hopper and a
  process whose name holds a parenthesis and a newline are ended. Under ubuntu, a
  process the kernel resumes during the step (its parent, killed first, sends it
  SIGCONT as it dies) is ended with the processes it starts then, which the step's
  first list does not hold; with one pass alone they outlive it.
- The observer's script against a stand-in for gdb's Python module
  (`observe::tests`): a run followed to its end decides, and a resume that fails
  with the watch set, a program still running when the script stops following it,
  and a program the debugger cannot start are each said in the record and decide
  nothing. The records of the three ways a program was measured to put off when the
  sampler's first stack is read are refused by `hang::timed`, each by its unit test.
  In a container of the image `NGNOMES_LIVE_IMAGE` names (`tests/layer.rs`), the
  observer under its debugger: an overrun inside an object, a use after the
  project's own release, a block the project's allocator hands out through a
  sibling call, its return followed past the jump, and the arena shapes: the
  next record's own stores, against a control whose next record stores the value
  already there, an overrun into the next block and an underflow into the one
  before, a second way into the arena and a block grown in place (each
  unobserved, not held), a word's overrun that another function's hand-out then
  covers (not decided), the seventh of seven byte-filled names (held, and on the
  tree with the copy bounded silent with the record's window and unobserved
  without), a tag sized to the input (silent with the window) and a name copied
  through a scratch block taken before the copy (unobserved), a record's padding
  overrun after four names taken one after another, an arena reset between
  records (a smaller block where a larger one was, and a name run past its block
  before its tag is taken), a hand-out between two entries of the watched
  function and an arena that switches chunks between them (each silent run
  unobserved, each overrun held), a string built in place and then handed out
  (an append, and the last record's overrun held), a cursor that is not the
  arena's (unobserved), a block the caller takes and the watched helper overruns
  (unobserved, and held watching the caller), a header before each block (and a
  run whose blocks' padding watches gave way, unobserved), the last of 4500
  records, bytes the arena may have handed out unseen (a pool made afresh over one
  buffer for each request, a padded block grown in place, an arena the caller
  resets between two calls, a chunk an offset cursor's start moves to, a lower
  chunk a pointer cursor goes back to: each unobserved, none held), a replay
  whose block a second way into the arena or a scratch block inside the line's
  call covers (unobserved; the bounded callee silent), a write held in the third
  round of seven and one past the 4500th block (each silent on the bounded tree
  with its window), an allocation whose size a fix puts on a line of its own
  (silent) and a copy's line rewritten with a block taken before the copy
  (unobserved), an arena its first allocation makes (a pointer cursor that
  points nowhere at the entry, held with two padded blocks and silent when
  bounded; an offset cursor whose start is taken then, held), an empty field
  before an overrun, a gap an aligning arena leaves before the next block and a
  value appended with the C library's fortified memcpy (each overrun held), a
  write before a block's start that the free space cannot hold and a store from
  code without unwind information (neither decided), a block placed at its call
  where the code after it is the next line's (silent with a check put between),
  a run whose stops ran out between a word built in place and its hand-out
  (unobserved) and three thousand writes past a block before the cursor moves
  (held), a block a worker thread takes, one a coroutine takes, a worker's
  allocation that returns after the watched function did, writes the project
  makes past the block after the watched function returned, an error jump out of
  the watched function, the function inlined at -O1 and returning normally
  before twenty-five thousand allocations, and inlined into main before twelve
  thousand, an allocator inlined in released mode (a use before its call held,
  one after it unobserved), the pool's own reuse of a released node after the
  use, bytes past a struct that the next element of an array holds and a write
  sixty frames below the watched function (each unobserved), fifteen hundred
  calls with the canary in the format, an allocator that hands out no block, and
  a C++ method.
- **Nothing in code names a project.** `crates/ngnomes-cli/tests/agnostic.rs` reads
  every source file, outside tests and comments, for the names and symbol prefixes
  of the projects nGnomes has been run on or measured against, and fails when one
  appears in code or prompt text.
- The bench's own scripts, on small git trees made by the test and a stand-in for
  the scanner (`scripts/test_setbench.py`, run by `crates/ngnomes-cli/tests/scripts.rs`
  where python3 and git are installed): a control holds every fix that applies, a
  stacked one on the earlier fixes it was written on and on what those were written
  on, whether or not they are cases of the set, and none of one that does not; a
  stacked fix of only what an earlier fix wrote is no case of the tree; on a control
  a case's lines are its own fix's, not a neighbouring fix's; a quote names a line
  its escapes would confuse with another only as written, and a line only whole, never
  as part of a longer one; the scoreboard credits a
  reproducer only to its own defect; a scan that did not complete is not scored; and
  the reproduction bench lists a case the provider's safeguards refused, or the
  model cut short, apart from those tried.
- What keeps a measurement honest (`scripts/test_measured.py`, run the same way): a
  run does not start on score-deciding code changed since its review unless told,
  and then says so, a step of a run does not read that code changed during the run,
  and a review is of a commit; each set is split per layer, a sets file written
  again keeps its dev projects, and a set whose splits disagree with the file's lists
  is refused; the scoreboard reads each stage with the split of its layer; the proxy
  for precision reads a refused, an interrupted and a non-viable reproduction as the
  harness's records define them, counts a cluster's record only for its members and
  a promoted signal apart; a ledger match decides nothing, and an unreadable ledger
  stops nothing.

Benches measure what tests cannot. None is part of `cargo test`; the
[user guide](user-guide.md#benchmarks-and-debugging) has the options.

| Bench | Measures |
|---|---|
| `scripts/bench.sh` | Discovery on known defects: is the defect found on the commit before its fix, and is the fixed commit left alone. `--functions` narrows each scan to the functions a case names. `--grade` has a model compare the scan's points with the fix's diff and say where the defect was lost: never raised, not verified, or rejected. `--split` runs the cases of the projects a sets file names dev data, or held out, for discovery |
| `scripts/setbench.sh` | Scan sets: per project, a tree in which several known defects stand together and the files that hold them, made by code. A scan is given the files and nothing else, and `setscore.py` reads from the store how far it got with each defect: raised, verified, at the place of the fix, reproduced, silenced by the upstream fix, patched; with what else the scan upheld and the tokens per defect reached. A defect whose point at the fix sits in a cluster the provider's safeguards refused to reproduce is marked so at the stage it reached, and counted. A reproducer counts only for the defect's own points, those at its fix or in a function the fix changes, so beyond discovery a scan is scored when discovery ends and resumed with reproduction limited to them. A scan that did not complete is not scored. A whole project is tuned on or held out. A set's control is the same tree with the set's fixes applied, each fixing commit once and none whose merge conflicts, in the order they were written, a fix written on earlier ones on the commits it was written on, which need not be cases of the set; a case whose fix does not apply there is left out of the control's scoreboard. A case is a defect of the tree only when the tree holds what its fix was written for: a fix that names as the commit it fixes one the tree does not hold, or that uses names the tree lacks and no earlier fix writes, is left out by name, and one that uses names an earlier fix wrote is stacked on it. One case stands for each fixing commit |
| `upstream_check` (an example of the patch crate) | Makes "found" a matter of execution. The scan's matched reproducers are first run again on the tree as scanned, in a fresh, network-less container of the sanitizer build: the tree is rebuilt there under the sandbox's own limits, as the image's sanitizer build was made, and the container is then held to the reproduction layer's limits for the runs. That is the control. Then each known fix is written into such a container, the tree is rebuilt and the reproducers that fired run once more. A build under a reproducer's limits can fail where the image's did not: a compile database recorded as the build runs (`bear -- make -j8`) needs more processes than a reproducer is given, and deadlocks at the limit. Each replay is made as the reproduction was: without the plain build where it has a directory of its own, from an emptied reproducer directory holding the record's own files alone, with as many executions as its match needed, and placed by the record's own rule: the own-place rule, with the campaign's allocation behaviour, for a replay of an input a campaign found. A reproducer is replayed three times: on the tree as scanned it fires only if it fires every time (otherwise it is intermittent, and so is a record the reproduction layer marked flaky; one whose record does not rebuild its reproducer could not run, and neither is run), and with a fix in a silent one is replayed until it fires or has been silent three times. One that fires in the control and stays silent under a fix, with the defect's landmark lines shown to run by the coverage dump, reproduced the defect that fix removes. The lines are read where the fix put them: moved by its hunks, and a line it rewrote is the lines it wrote in its place; so are the lines that tie a report to the candidate (its callers' calls of it and uses of what it returned, the lines the verifier quoted, its landmark lines and the releases among them, the function a corrected verdict names), and a line the fix deleted ties nothing. Silent with the lines unreached, unknown or deleted by the fix is told apart; a run that does not build could not run, and so could a run that runs out of time unless the stacks taken at its limit place it as the candidate's hang (a stored record's timeout, which had no stacks, among them), and a run that did not end on its own: an execution no report ended whose own `timeout` ended it before the harness's limit (exit status 124), that a signal no report names and no fault raises ended (the memory limit's SIGKILL, a SIGTERM, a SIGPIPE, an alarm the program set), or that left no exit status; and a run that builds, in its command or a script it runs, and exited with a failure and no report, whose build may have failed before its driver ran. The reproduction layer records why on the run (`unfinished`), and the patch layer reads such a run as no mitigation; and one that no longer fires in the control counts for nothing. A stacked fix is read with the earlier fixes beneath it in: only a reproducer that still fires then counts for it. Each run is read for itself, so an image whose build fails with the fix in leaves only its own runs unable to run. The check refuses a tree other than the one the scan read: another root than the one it recorded, a source its inventory lists that is missing, or a tree that does not hold what the scan read, by the digest the inventory recorded of every file of the tree a container receives (ignored and hidden ones included, `.git`, the data directory and the project's `.ngnomes` aside: a table a source includes and an ignored header are built as much as a source), whatever the scan targeted (the facts were read from the whole tree, and every container copies it), with no file added or gone; in an inventory written before those were kept, in part, by the digest of every source of the tree, with no source added or gone; or, in one written before any digest was kept, in part: by the body and the signature of every function the scan's facts recorded, read again from the tree (a record stored before a function's id was its place is found by its place), the listed sources' sizes, and the whole content of every file a stored record holds a digest of (the tree hash the semantics, the test conventions and the guidelines were cached by, which covers the sources and build files the inventory lists, and a briefed file's own). What lies between the functions of the other files, a header among them, nothing compares, and a scan none of whose records holds a whole file's digest is refused. It says which comparison it made, and the check's record says too, and whether it was whole; it refuses a scan with neither digests nor facts. It refuses a sandbox whose containers are the checkout itself (the tree bind-mounted, the host backend), where each fix would be written into the checkout and stay for every fix after it. It writes its record after the control and after each fix, and records a fix whose check failed in the sandbox as unchecked, with the error; the record an earlier check left is removed before anything is read, so a check that stops before its control (a tree it refuses, fixes it cannot read, a sandbox it cannot reach) leaves none a reader could take for its own. The record names the binary that wrote it (its hash, and the pin beside it that lists it), so a score of it is held to the check its run was given. No model, and nothing is written to the scan's store |
| `scripts/selfbench.sh` | Writes cases from a checkout's own recent fixes, by the fix-history pass's rules. No model |
| `scripts/cvebench.sh` | Writes cases from published records that name fixing commits, each dated by its fix. A case's functions are those whose lines hold a changed line on either side of the fix |
| `scripts/reprobench.sh` | The same cases through build and reproduction: was a reproducer matched, and by which signal. The fixed tree is the control. A record counts for a case through the members of the cluster it was made for. A case whose attempts the provider's safeguards ended, or the model cut short, is listed apart from those tried and not reproduced: nothing was concluded about it. With `--fuzz on` campaigns run, and each record says whether the match replays a campaign's input and what reproducing the case cost: fresh tokens, wall time and campaigns of its clusters, and beside them what the layer spent once, the whole layer's and fuzzing's setup |
| `scripts/measured.py` | Not a bench: the guard on the code that decides a score. `bench/measured.json` lists the paths whose code or data decides what a run shows, itself among them, and names the upstream check, whose code is every file it is built from (its crate and every crate of the workspace that one depends on, their manifests and all under their `src/`, the workspace's manifest and lock file), with the digest of both at their last review; a script that starts a measured run asks it first, with the upstream check it runs (held to the review by the commit its pin names, or, built from the checkout, by the checkout's code) and the sets file it reads, and a run starts only while all of them are as reviewed, or with `--unreviewed`, which the run's output then says. A run that runs no check is not held to the check's code. Each later step that reads them asks again, and one that would read them changed during the run is refused unless the run started `--unreviewed`. A run's scored record carries its gate's verdict on the code, the check and the sets file, and a comparison refuses one held to no review unless told: not by its gate, nor, against the checkout's review, by the code that scored it, the check its manifest names and the sets file it read. What the check's code compiles in (the observer's script, the loopback peer's source) and the sandbox that runs a replayed reproducer's commands are files of that closure, under the `src/` of crates the check is built from |
| `scripts/ledger.py` | Not a bench: the judgments of readers and maintainers on points scans upheld (`bench/ledger.json`). The scoreboard lists the ones a scan's points meet, by project, file, function and family, beside its proxy for precision; a match decides nothing |

A generated case says where a fix was, not what the defect was, so such a bench is
read through the grader and across many cases. Nothing the grader says reaches a
scan.

A project is tuned on or held out per layer: once its stored scan has been read to
change a layer, it is dev data for that layer (`splits` on each set), and the
scoreboard reads each stage with the split of the layer that decides it. Beside
recall by execution, the scoreboard gives a proxy for precision by execution: for
each point upheld at no known fix, whether a reproducer of its own matched, the point
was itself a signal found while another was reproduced (promoted, never verified),
only a record of its cluster made for another member matched, the attempt never
reached the file, was refused, cut short, or stopped by the scan's token budget or the
operator (none of which concludes anything), it concluded without a match, no
attempt was made, or the intake left it out as a misuse of the interface (one no
documentation describes, which it takes only with `reproduction.include_misuse`, or
documented behaviour, which it never takes).

Model-free helpers show what code sees in a tree or a stored scan: `hunt_plan` (the
investigations a scan would run, with its stored rule ledger, and what the callees a
decision's rules name add and displace), `pairwise_report` (a tree's comparisons,
copies and hand-offs), `policy_report` (what a tree's security policy comes to) and
`rank_eval` (a stored verification queue replayed under two orderings).

## Status and limitations

All six layers, the event stream and the terminal UI are implemented and have run
end to end on real projects (see [Evaluation](evaluation.md)).

**Not built, by decision.** A MongoDB store backend (the file store serves one
operator; the `Store` trait is the seam). CodeQL and Semgrep adapters (static
signals and the verifier do that job today).

**Known limitations**

| Area | Limitation |
|---|---|
| Triggers | Who decides a trigger is a model's judgement at every stage. Code checks what it can see (the reproducer's approach, an injected allocation failure, the policy passage, the observed signal), so "vulnerability" means that nothing recorded says otherwise, not that reachability by input was proved. A person decides before anything is sent |
| Investigations | They are few by design (`discovery.hunts`). On a large tree most decisions, surfaces, objects and hand-offs are not asked about, and the ones that are were ranked by simple counts. With `discovery.callee_targets`, a callee a decision's rules name is known by a share of the tree's function names, which on a large tree lets common verbs through |
| Shapes | The comparison shape covers two parameters of one struct type: a decision that compares a request with a stored object of another type is found only by its name or purpose, or through the rule ledger. A hand-off is known by the callee's name: a keeper whose name does not say it keeps what it is given is not asked about |
| Security policy | Found by its file's name. A policy kept in a file called something else, or on a web page, is not read |
| Fix history | Needs a build image. The benches skip the build and so run without it |
| Field flows | Cover accesses through a typed variable (`p->len`, `a->b.c`). A write through an alias or a cast is not seen |
| Arm differences | Seen only where some arm makes the test: a check missing from every arm, a dispatch through a table of function pointers, and a check of a parameter or a local (a length the caller passed) are not. A local has the type of its first declaration in the function, so where two blocks declare one name with different types a member can be filed under the other's struct. Most differences are meant; which are not is left to the hunters that read the line |
| Trigger values | Where no campaign fits or runs, concrete triggering values come from reasoning and bounded enumeration. Defects that need precise timing or multi-process state are the hardest class |
| Fuzzing | Off by default. A campaign stops at its first crash, and the next gets past another function's crash only with a harness or seeds that avoid it. It fits only the families whose defects show as a fault, and only where the input decides the trigger. The facts refuse it only a candidate behind a handle no code of the tree makes; they cannot see a library that opens its own connection behind a handle a harness makes, which two campaigns that never get in withdraw it from. The interface rule fails open where the facts have gaps: a definition a macro stamps out or a generated source the facts lack, a name two definitions share, a tree typedef of a pointer to an outside type (it reads types as written, not through typedefs). The other way, it fails closed where the tree declares a type only where the facts do not read it, in a header generated at build time or a template header the parser does not read whole: the type reads as one only code outside the tree makes, and the interface functions that take a pointer to it are refused (measured: 0.08% of OpenSSL's functions are put out of reach so). A helper library's handle (an allocation library's context) that the tree never allocates for itself counts as one only code outside the tree makes too, though a harness could make it; no such tree has been measured. It is blind to the UndefinedBehaviorSanitizer checks the probe left out, to the C++-only checks, to defects that need an allocation over 256 MB, and to leaks, hangs and states. A build that will not take clang gets no campaigns. The gate places a fault at its function: a fault more than two calls below the candidate (a use after release or a double free the candidate's defect leaves to a later caller, deep in it, among them) and a use after release a family other than the temporal one predicts, faulting in a reader the candidate does not call, are reproduced by a driver, not a campaign. The other way, a fault of the candidate's kind at most two calls below it is taken as the candidate's, though it may be another defect in what the candidate calls. A release the harness asked for is known by the facts' roles: where they give the function the harness called no deallocating role (a tree whose roles were not mined, a destructor they missed), a harness that closes a handle and then uses it reads as the candidate's use after free; where they give it one, a defect of that release (a block another object still holds, freed with its owner) is a driver's to reproduce. clang and gcc can differ beyond the probed checks (optimisation, stack frame sizes, uninitialised memory, state kept between inputs), so an input found at the candidate may not replay. A harness can still misuse the interface or steer inputs with a predicate over public fields; the advisory ships the harness and says a campaign found the input |
| Reports a reproducer prints | The screen refuses a report's words where a literal, a script or a stringified name spells them. A report a reproducer puts together at run time from pieces it cannot read as one (characters by their codes, words joined by a format) passes it, and the judge reads a report wherever the run printed it, whatever the exit status: code does not check that the report's innermost line ran. The reproducer's source ships with the advisory, and its reader is the check |
| Writes inside owned memory | Seen only when contiguous with the object's edge and changing the bytes there. Where one function both overruns a member and assigns the neighbouring member, the facts cannot tell the two writes apart and nothing is reported |
| Arena blocks | A write past a block from the project's allocator is decided only in bytes the arena's cursor says no object holds: the free space at the cursor, and the block's own padding. An overrun into a live neighbour (a record into the tag taken just before its items are copied) is not held, and a silent run in which a block's edge could not be decided while the watched function ran (the bytes past it handed out) shows nothing either way. What is known of a block's edge lasts while a thread is inside the watched function: a write past a block an earlier activation took, into its padding, is not seen, and a silent run in which the function ran again shows nothing either way. The arena is read by the cursor the agent names, shown to be the arena's only by a block the allocator hands out while the watched function runs: a write past a block handed out before it ran decides nothing without one; an arena that hands blocks out from a free list or from outside itself (a large block from the C library), or fills downward, decides nothing, nor does one whose cursor cannot be read at the function's entry (reached through a pointer still null, a pool in the function's own locals); a block that code other than the named allocator hands out again without moving the cursor (a free list of its own) while the activation that took it still runs, or that grows within its rounding without moving it, reads its new owner's store in its old padding as a write past it unless the control does too; code that writes into the free space before the arena hands those bytes out (scratch it never hands out, or bytes it writes first and then asks the allocator for) reads as a write past the block before it unless the control does too; and the free space's watch takes up to eight bytes at the cursor, which past the end of a full arena may be another object's. A replay's window names the written block by its ordinal and its allocation site, so a patch that changes how many blocks made at that site come before it is read at another of them, and one that moves the write past the block to after that site's next hand-out reads as silence; a write past a hand-out no followed call made keeps no window, and its replays read Unobserved wherever another block's edge was covered while the function ran. Each block costs the cursor's watch a stop, so a run reaches about five thousand blocks of a function entered once for each before the stops allowed run out. A write more than 48 frames below the watched function decides nothing |
| Releases into a pool | An access after the project's own release is seen only in the first eight bytes of what the prediction points at, and only for a release function that never reaches `free()`. A double release into a pool, an out-of-bounds read inside a pool or a struct, and uninitialised reads (there is no MemorySanitizer variant) have no oracle |
| Credentials | A credential at an unnamed host is decided on the wire. Code cannot see whether the reproducer switched on an option that is documented to forward credentials; the verifier and the reader of the advisory are the check. Only the credential carriers listed in Layer 4 are recognised |
| Semantic classes | Path traversal, command or line injection, out-of-bounds pointer formation without a dereference and logic errors are reproduced only as logic candidates, by a driver assertion against a quoted rule. That the assertion states the rule is checked by the patch that must turn it green and by the person who reads the advisory, not by code |
| The loopback peer | Speaks plain TCP. A defect that needs a TLS handshake to show is not reproduced |
| Hangs | A hang is placed only in a thread that ran on the processor for half the window between the two stacks. A reproduction container has one CPU, so a spin that two or more threads share, each gaining a part of the time, is refused: the target's threads, or a driver that waits for its worker in a loop of its own (the agent is told to wait in `pthread_join` or a sleep); a deadlock is placed by its blocked threads and is not affected. A program that raises SIGTRAP, or that a stop would have held (a SIGSTOP not the timer's, or a job-control stop it neither catches nor ignores), is sampled or observed only up to there: a sampled execution then shows nothing either way unless a sanitizer's runtime reported first, and an observed triggering run keeps only a hit it showed before. A genuine hang in project code the compiler inlined into the driver is refused, with how to make it placeable: where no call of its own into the project's out-of-line code was running at the first stop, and where its loop runs around such a call, which ends each time. A hang inside an out-of-line call such code made is placed. A hang is refused too where, at either stop, a frame of the driver's own code compiled without debugging information lies on its stack, or the debugger did not read the stack to its end (deeper than 1024 frames, past the 8192 one stop reads across its threads, or past code it cannot unwind); and so is a library loop whose driver callback both stops caught, which a genuine loop whose callback takes most of its time can be too. A frame of the program's own code with no line information is known as the driver's only by a function the driver's sources define, in the program's executable or a shared object under the tree: a stripped driver, or a callback a build step generates or builds outside the reproducer's sources, is not; and past the 1024 sources and 32 MiB the harness reads of them, any such frame may be the driver's, and the hang is refused. A thread past the first 1024 the debugger reads at a stop places nothing, nor does a call past the first 256 the first stop follows (the refusal says so), and a program of so many threads that the debugger sees the first stop later than its allowance (a quarter of the gap, a second at most: a quarter second below a limit of 10 s, which 1100 threads under gdb 18.1, seen 0.3 s late, miss) is refused at that limit. Below a limit of 10 s the first stop must be seen within a quarter second of its time, which a debugger's first reading of a large unit of debug information can take longer than (0.3 to 0.4 s for 4 MB in one unit under gdb 18.1): such a program's hang is refused there, and at the default limit (a second) is not. A debugger older than gdb 10 samples nothing |
| The debuggers' records | Held to a token no program of the reproducer can read: it is written only once code has ended every process the reproducer left in the container, the program starts only after the script has deleted it, and the record carries a seal made with it, never the token. Within the tolerance on when the first stop is seen (a quarter of the gap, a second at most), a program can still choose when its first stack is read: a hang it places so is a call that spans the rest of the gap and runs on the processor for half of it. The debugger follows the program's calls by breakpoints in the program's own code, and the stacks it takes at two moments: a program that works against it on purpose can still mislead it. It can take the breakpoints back out of its own code (comparing its text with its file, then writing the bytes back), and then no call is seen to end: a driver's loop around a short call reads as one call, and the observer keeps watching a block the allocator handed out again. Its own code can run inside the followed call between the stops and give way before the limit, or run on past the limit inside a callback and return within the second the script follows it there (a callback or a signal handler that spins and then returns, a callback timed to return just after the limit, a context switch that parks the call and resumes it), and the processor-time rule counts the thread's time, not the call's. And a program that sets its own thread's stack and registers (a context or a jump buffer it made) can make a fresh call look like the one followed. Each was measured to make a short call read as a hang, and each needs code written to defeat the debugger but one: a callback that is merely slow, caught inside the callback at only one of the two stops, makes a bounded library loop that runs past the limit read as a hang too. None of them depends on the defect, so a reproducer of that kind still fires once the upstream fix is in, and the upstream check, which credits only what the fix silences, does not count it. That rests on the kernel letting no process trace one it did not start (Yama's `ptrace_scope` at 1): where it does, or where it lets no debugger in a container trace its child (2 or 3), the step that ends what was left refuses, and nothing is sampled or observed. A reproducer's commands run as root in its container, though: one that replaces the debugger, its Python, their system-wide startup files (a `sitecustomize`, a `.pth` file or an auto-load script in the system's directories) or the tools that read a record back runs in their place, and no token survives that. The screen refuses the harness's names, not every way to write a system file. The host backend ends no process (the user's are its own): there a process a command left outlives it and could read the next token, so the records hold only against the run's own program |
| The loopback peer's files | The peer's log and its specification are plain files of its place, and the container's socket table lists both listeners: a running program can find the second listener's address and write lines the log reads as the peer's, and outside a sampled execution or an observed run a process left behind can replace the peer before it starts. The screen refuses the plain names of those places. Only the credential observation rests on them, which holds only against a reproducer that does not point the target at the second listener itself; the debuggers' records do not |
| Subset builds | When a large project validated a *subset* build, the test suite is not built and no baseline exists, which leaves Layer 5 without its regression criterion |
| Prose | The quality of briefings, units and descriptions depends on the chosen models. The code-decided outcomes do not |
