<div align="center">

<img src="docs/images/logo.svg" alt="nGnomes" width="160">

# nGnomes

**A multi-agent harness that finds, reproduces, and fixes vulnerabilities in C/C++ code — and shows you exactly how it did it.**

[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Scope: reproduce & remediate](https://img.shields.io/badge/scope-reproduce%20%26%20remediate-success.svg)](docs/architecture.md#scope-and-non-goals)

</div>

nGnomes points a pipeline of specialised agents at a C/C++ project you are
authorised to test and ends with a maintainer-ready advisory: a defect that
was **reproduced under a sanitizer**, a **root-cause patch validated on a
clean tree**, a **regression test**, and every piece of evidence it took to
get there. Nothing is accepted on a model's word — reproduction, patch
acceptance and severity are decided by code from execution evidence — and
the whole run streams live into a terminal UI you can watch, steer, pause
and replay.

> **Scope.** nGnomes demonstrates and fixes defects; it never weaponises
> them. There is no exploit development and no capability chaining. Run it
> only on code you are permitted to test. See
> [scope and non-goals](docs/architecture.md#scope-and-non-goals).

## See it

<p align="center">
  <img src="docs/images/tui-setup.svg" alt="Scan setup: subtrees, subsystem, hints, provider and model" width="100%">
</p>
<p align="center"><sub><code>ngnomes . --setup</code>: pick subtrees or a subsystem from the last scan, add hints, choose the model, start.</sub></p>

<p align="center">
  <img src="docs/images/tui-agents.svg" alt="Agents view: every agent's steps and tool calls, live" width="100%">
</p>
<p align="center"><sub>The Agents view during a reproduction: each agent's steps, tool calls with arguments and results, and the model calls behind them.</sub></p>

<p align="center">
  <img src="docs/images/tui-findings.svg" alt="Findings view: candidates, clusters, reproducers, patches and reports as they are stored" width="49%">
  <img src="docs/images/tui-calls.svg" alt="Model calls view: the exact prompt and response of a call" width="49%">
</p>
<p align="center"><sub>Findings with their evidence chain, and the exact prompt and response of any model call. More views: <a href="docs/images/tui-pipeline.svg">pipeline</a>, <a href="docs/images/tui-commands.svg">sandbox commands</a>, <a href="docs/images/tui-events.svg">event timeline</a>.</sub></p>

## What it does

- **Builds the target in a sandbox** — an agent learns the build from the tree, CI files and docs, proves it by building, and snapshots the container for reuse.
- **Understands the code** — tree-sitter and clang facts (call graph, entry points, reachability, shared objects) plus model-written briefings that are checked against those facts.
- **Hunts for defects** — a high-recall generalist, CWE-family specialists gated by static signals, and an adversarial verifier that must quote the code to confirm or reject.
- **Reproduces them** — one container per root cause, sanitizer + coverage builds, outcomes parsed from the sanitizer output, and file/function/line reachability fed back until the predicted signal fires in the predicted place.
- **Fixes the root cause** — a patch agent validated on fresh containers: applies, builds, every reproducer silent with the path still executed, no test regression, a regression test that fails before and passes after, no deleted checks, and an independent review for symptom suppression.
- **Writes the advisory** — advisory-layout reports with the reproducer, patch, test and evidence files; prose by the model, facts and severity by code; an index and SARIF for tooling.
- **Shows its work** — every model call, tool call, command and finding is an event; the TUI renders them live, lets you post guidance to a running agent, pause, skip a cluster, cancel, and replay a finished scan.

Run end to end on cJSON and zlib, with the build layer also exercised on libpng and curl. Numbers are in [docs/evaluation.md](docs/evaluation.md).

## Quick start

**Prerequisites**

- Rust 1.88 or newer (`rustup`)
- Docker, with your user able to run containers (`docker run --rm hello-world`)
- A model: a [Claude Code](https://claude.com/claude-code) login (no API key needed), or an API key for OpenRouter, Anthropic, OpenAI, Google, Groq, DeepSeek, a local Ollama, or any OpenAI-compatible endpoint

**Install**

```sh
git clone https://github.com/camstruct/ngnomes.git
cd ngnomes
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

**First scan**

```sh
cd /path/to/your/c-project
ngnomes . --provider claude-code --tui
```

`--tui` opens the live UI (the key bar is at the bottom of the screen);
without it the same scan prints one line per layer. `--setup` opens a
form first to pick subtrees or a subsystem, add hints and choose the model. Results land in
`.ngnomes/` next to the project: scan records, caches, evidence
artifacts, and `reports/<scan>/` with one advisory directory per finding
plus `INDEX.md` and `findings.sarif`.

With an API key instead of Claude Code:

```sh
export OPENROUTER_API_KEY=sk-or-...      # or ANTHROPIC_API_KEY, OPENAI_API_KEY, ...
ngnomes . --provider openrouter --model anthropic/claude-sonnet-4.5
```

Keys are read from the environment or `--api-key-file`; they are never
written to a config file.

## Basic usage

| Command | What it does |
|---|---|
| `ngnomes .` | Full scan, plain output |
| `ngnomes . --tui` | The same scan inside the terminal UI |
| `ngnomes . --setup` | Open the setup form first: pick subtrees or a subsystem, add hints, choose provider and model |
| `ngnomes . --targeted src/net` | Narrow discovery to a subtree (facts still cover the whole tree) |
| `ngnomes . --verbose` | Stream every agent step, command and model call as text |
| `ngnomes . --resume <scan-id>` | Continue a scan; layers that already succeeded are skipped |
| `ngnomes inspect <scan-id> .` | Open a finished scan in the UI: transcripts, commands, prompts, findings, replay |
| `ngnomes watch <scan-id> .` | Follow a scan running in another terminal |
| `ngnomes publish <scan-id> .` | Prepare a branch and pull-request / issue drafts per advisory; `--push` sends the branches to your fork after you confirm |
| `ngnomes . --print-config` | Show the effective configuration as TOML |

In the UI: `1`–`8` switch views, `Enter` loads the full evidence behind a
row, `i` posts guidance to the selected agent, cluster or layer, `p`
pauses, `s` skips a cluster, `c` cancels gracefully, `r` replays. Guidance
informs the agents; it can never mark something reproduced or accepted.

Scripted runs have the same channel: append `target: note` lines to
`.ngnomes/scans/<id>/guidance.txt`.

## How it works

```
inventory → build → context → discovery → reproduction → patch → report
```

| Layer | Output | Decided by code |
|---|---|---|
| 1 Build | a validated build profile and a snapshot image | the build ran and produced objects |
| 2 Context | facts, briefings, subsystems, function units, object lifespans | facts the model may not contradict |
| 3 Discovery | prioritised candidates with quoted-evidence verdicts | verdicts require quotes |
| 4 Reproduction | a reproducer per root cause, sanitizer report, coverage | predicted signal in the predicted place, repeated |
| 5 Patch | a root-cause diff and a regression test | seven acceptance criteria on a fresh tree |
| 6 Report | an advisory directory, index, SARIF | severity, evidence level, duplicates |

Every layer reads from and writes to a store under `.ngnomes/`, so a scan
can be resumed, inspected mid-flight, or re-run one layer at a time. How
each layer works, with diagrams, is in [docs/architecture.md](docs/architecture.md).

## Configuration

Everything has a working default. Settings come from
`~/.config/ngnomes/config.toml`, then `<project>/.ngnomes/config.toml`,
then `--config FILE` and flags. A minimal file:

```toml
[llm]
provider = "claude-code"        # or openrouter | anthropic | openai | google | groq | deepseek | ollama | custom
# model = "..."                 # provider default otherwise; cheap/main/strong tiers configurable

[pipeline]
max_parallel_agents = 4
max_tokens_per_scan = 20000000  # hard cap; the scan stops cleanly at the cap

[sandbox]
image = "ubuntu:24.04"          # build containers start here; reproduction runs network-off
```

The config editor in the UI (view `8`) lists every setting with its
default and writes the project file. Details: [docs/user-guide.md](docs/user-guide.md).

## Research grounding

The design follows what has been shown to work: Aisle's *system over
model* (per-file analysis, verification, and the evidence maintainers
actually want), FuzzingBrain's direction-based search, OpenAnt's
adversarial verification before dynamic testing, SyzHarness's hierarchical
reachability feedback for harness repair, PVBench's finding that 42% of
patches passing basic checks are still wrong, and the AIxCC post-mortem's
lessons on reproduction, deduplication and patch validation. Later
work added three things: defects that corrupt no memory are found
against a quoted rule and reproduced by asserting it (ProtocolGuard),
a project's past fixes are patterns to look for again (Bugstone), and
a hunter must be told which functions are the project's own `malloc`
and `free` (an empirical study of project-scale detection). What each
layer takes from which paper, and why, is in [docs/design.md](docs/design.md).

## Status

All six layers, the event stream and the TUI are implemented and have run
end to end on real projects. Not built, by decision: a MongoDB store
backend (the file store serves one operator) and CodeQL/Semgrep adapters
(the static signals and the verifier do that job today). Known
limitations are listed at the end of [docs/architecture.md](docs/architecture.md#status-and-limitations).

## Documentation

| Document | Question it answers |
|---|---|
| [Architecture](docs/architecture.md) | How does it work? Every layer, with diagrams |
| [Design rationale](docs/design.md) | Why is it built this way, and what does the research say? |
| [Evaluation](docs/evaluation.md) | What happened when it ran on real projects? |
| [User guide](docs/user-guide.md) | Every flag, setting, key and output file |

## Contributing

```sh
cargo test                                  # the live Docker test skips without a daemon
cargo clippy --workspace --all-targets
NGNOMES_PROVIDER=claude-code scripts/bench.sh --cases zlib-cve-2022-37434   # specificity bench on known CVEs
```

Read [CLAUDE.md](CLAUDE.md) first: it holds the scope invariants that must
not be crossed (triage signals only, sandboxed execution, root-cause
patches only) and the conventions each crate follows.

## License

[BSD 3-Clause](LICENSE).
