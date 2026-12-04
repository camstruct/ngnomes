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

```mermaid
flowchart LR
    B[build] --> C[context] --> D[discovery] --> R[reproduction] --> P[patch] --> T[report]
```

| Step | What happens | What decides |
|---|---|---|
| **Build** | An agent learns the build from the tree, CI files and docs, proves it by building in a container, and snapshots the container | the build ran and produced objects |
| **Context** | tree-sitter and clang facts (call graph, entry points, field touches, shared objects, the checks one arm of a dispatch makes and a sibling does not), then model-written briefings and annotations | the facts; a model claim that contradicts them is recorded, never merged |
| **Discovery** | A cheap generalist on every function, specialists where outside data is in play, and a few investigations that follow one question across functions. A verifier confirms or rejects each point with quoted code, most at stake first | every quote is found in the code by code; a rejection must be about the code, not about consequences |
| **Reproduction** | One network-less container per root cause, sanitizer and coverage builds, an agent that writes a driver or an input | the predicted signal fired in the predicted place, repeated |
| **Patch** | Root-cause analysis, an edit in a container, a regression test in the project's own suite | seven acceptance criteria on fresh containers, then an independent review |
| **Report** | An advisory per finding with reproducer, patch, test and evidence; an index; SARIF | vulnerability or bug, severity and evidence level are computed, never written by a model |

Every model call, tool call, command and finding is an event. The
terminal UI shows them live, lets you post guidance to a running agent,
pause, skip a cluster, cancel, and replay a finished scan.

**How well it works** is measured, not claimed, in
[docs/evaluation.md](docs/evaluation.md). In short: full scans of
libexpat, libxml2 and curl ended in reproduced findings with validated
patches. Against defects another audit had published in curl and
OpenSSL, it found 16 of 24 when given the function and about half when
given only the files, at thirteen to nineteen other reports per known
defect. Changes are judged on the projects held out for the layer they
change: 78 known defects in six projects are held out for every layer.
On the first scanned, an X11 client library, discovery put a point at
the place of all 16 known fixes; reproduction confirmed one by execution, and that
scan has since been read to change reproduction and discovery, so the
library is dev data for both.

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

Each layer reads from and writes to a store under `.ngnomes/`, so a scan
can be resumed, inspected while it runs, or re-run one layer at a time.
Three rules hold everywhere:

- **Code decides, the model proposes.** Built, reproduced, mitigated,
  vulnerability or bug: each is decided by code from execution evidence
  or from quotes found in the tree.
- **Everything runs in a sandbox.** Reproduction and patch containers
  have no network.
- **Nothing in the code knows a project.** Word lists and prompts come
  from the defect classes; a test fails if a project's name gets in.

How each layer works, with diagrams, is in
[docs/architecture.md](docs/architecture.md).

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
max_tokens_per_scan = 20000000  # hard cap; reproduction and patching stop cleanly at it, build, context and discovery fail there

[sandbox]
image = "ubuntu:24.04"          # build containers start here; reproduction runs network-off
```

The config editor in the UI (view `8`) lists every setting with its
default and writes the project file. Details: [docs/user-guide.md](docs/user-guide.md).

## Research grounding

The design follows what has been shown to work, and treats each
source's limitations section as a requirement:

- **System over model** (Aisle): per-file analysis, verification, and
  the evidence maintainers want to receive. Most of what such an audit
  finds in a mature project is a decision about trust or state, not
  memory corruption.
- **Adversarial verification before dynamic testing** (OpenAnt), and a
  model's dismissal must rest on something code can check (Evident).
- **Reachability feedback for harness repair** (SyzHarness), with a
  sanitizer as the oracle; a quoted rule where no sanitizer speaks
  (ProtocolGuard).
- **A project's past fixes are patterns to look for again** (Bugstone),
  each tested on its own commit (KNighter).
- **42% of patches that pass basic checks are still wrong** (PVBench),
  so a regression test in the project's own suite is an acceptance
  criterion.
- **A narrow context asked more than once finds what a wide one misses**
  (Heelan, Naptime); results are joined, never voted on.

What each layer takes from which source, and what was read and not
adopted, is in [docs/design.md](docs/design.md).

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
| [Evaluation](docs/evaluation.md) | What happened when it ran on real projects, and on defects others published? |
| [User guide](docs/user-guide.md) | Every flag, setting, key and output file |

## Contributing

```sh
cargo test                                  # the live Docker test skips without a daemon
cargo clippy --workspace --all-targets
NGNOMES_PROVIDER=claude-code scripts/bench.sh --cases zlib-cve-2022-37434   # one known CVE, vulnerable and fixed tree
```

Judge a change to discovery on a bench, not by feel: `scripts/selfbench.sh`
and `scripts/cvebench.sh` write cases nobody picked, and
`bench.sh --grade` says where each known defect was lost. See
[Benchmarks](docs/user-guide.md#benchmarks-and-debugging).

Read [CLAUDE.md](CLAUDE.md) first: it holds the scope invariants that must
not be crossed (triage signals only, sandboxed execution, root-cause
patches only) and the conventions each crate follows.

## License

[BSD 3-Clause](LICENSE).
