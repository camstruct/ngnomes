# nGnomes — User Guide

> Early foundation. This guide documents what exists today and marks planned
> features as *(planned)*.

## Installing

```sh
git clone https://github.com/camstruct/ngnomes.git
cd ngnomes
cargo build --release
# binary at target/release/ngnomes
```

## Running

```sh
ngnomes [DIR] [OPTIONS]
```

`DIR` is the project root to analyze; it defaults to the current directory.

### Authorization is required

nGnomes refuses to scan a target unless you assert that you are permitted to
test it. This is intentional — the tool cannot verify permission for you, so it
records your assertion and its basis.

```sh
ngnomes .                                   # refused (exit 1)
ngnomes . --authorized "my own project"     # proceeds (exit 0)
ngnomes /src/libfoo --authorized "engagement #1234" --operator cam
```

### Options

| Option | Meaning |
|--------|---------|
| `--authorized "<basis>"` | Assert authorization and record why you are permitted |
| `--operator <name>` | Operator name for the audit record / report (defaults to `$USER`) |
| `--targeted <path>` | Restrict the scan to a subtree; repeatable *(targeted scan)* |
| `--hint <text>` | Free-text context for the agents; repeatable |
| `--config <file>` | Use an explicit config file instead of the user/project ones |
| `--provider <name>` | `openrouter` (default), `anthropic`, `claude-code`, `openai`, `google`, `groq`, `deepseek`, `ollama`, `custom` |
| `--model <id>` | Model id in the provider's own naming, e.g. `claude-sonnet-5-5` for `anthropic`, `anthropic/claude-sonnet-4.5` for `openrouter` |
| `--api-key-file <path>` | Read the API key from a file (first non-empty, non-comment line) instead of the environment |
| `--max-parallel <n>` | Maximum agents running concurrently within a layer |
| `--sandbox docker\|host` | Where agents execute commands. `docker` (default) isolates everything in a container; `host` runs on your machine with no isolation and refuses dependency installation |
| `--no-build` | Skip Layer 1: analysis only (Layers 2–3), no reproduction or patching possible for the scan |
| `--resume <scan-id>` | Continue a scan from this data directory: layers that already succeeded are skipped, the rest run and append to the audit record |
| `--only <layer>` | With `--resume`: run exactly these layers (repeatable): `inventory`, `build`, `context`, `discovery`, `reproduction`, `patch`, `report` |
| `--verbose`, `-v` | Stream what the pipeline is doing as it runs: layer progress, every agent with its steps and tool calls, every command with its exit status, every model call with tokens and latency, findings |
| `--events` | Stream the raw event JSON lines instead (one object per line; pipe into `jq`) |
| `--tui` | Run the scan inside the terminal UI (see "Terminal UI" below) |
| `--print-config` | Print the effective configuration as TOML and exit |
| `-h`, `--help` | Show usage |

Exit codes: `0` scan completed, `1` refused or failed, `2` usage or
configuration error.

### What runs today

After the gate passes, the orchestrator runs:

1. **inventory** — resolves the scope into the C/C++ sources and build files
   later layers will analyze (skipping hidden entries and anything in
   `.gitignore`).
2. **build** (Layer 1) — a build agent studies the project (build files, CI
   workflows, Dockerfiles, INSTALL/README docs), creates a container with a
   copy of the project, installs what it needs there, and proves a build
   profile by actually building before it may submit it. Large projects
   (over `build.subset_threshold_files` files) and targeted scans are
   validated with a subset build. The container is snapshotted to an image
   and the profile is cached by project key; later scans of an unchanged
   build reuse both and run nothing. Validation checks what the build
   produced (object files, binaries, debug info, compile database), and the
   project's test command is run once to record a baseline. When build
   files change, the previous profile is tried first.

3. **context** (Layer 2) — parses every file with tree-sitter into functions,
   types, a call graph, entry points, reachability and per-type field
   touches (no model), then asks the model for a briefing per file, a list of
   subsystems, an annotation per entry-reachable function, and a lifespan
   narrative for the most-touched shared objects. Briefings and annotations
   are cached by content hash, so rescanning after edits only re-asks about
   what changed. Add `--hint "entry: my_api_fn"` to declare extra entry
   points. For a targeted scan the call graph still covers the whole tree;
   only the targeted files get briefings, annotations and hunting.
4. **discovery** (Layer 3) — hunts every annotated function in scope: a
   cheap-tier generalist screens for all CWE classes, specialists run per
   flagged family, points are deduplicated, and a strong-tier verifier with
   read-only tools traces each top point from an entry point and either
   confirms it with quoted evidence, keeps it as plausible, or rejects it by
   quoting the guard that prevents it. Results land in
   `.ngnomes/scans/<id>/candidates.jsonl`, ordered by priority.
5. **reproduction** (Layer 4) — groups confirmed (then plausible) candidates
   by root cause, builds a sanitizer + coverage variant of the project from
   the Layer 1 snapshot the first time it is needed (validated by evidence
   and cached as `ngnomes/<project>-address-undefined:<hash>`), then gives
   each cluster its own network-less container and a reproducer agent.
   The agent writes a small C driver or an input file plus script, builds
   and runs it; code parses the sanitizer/assertion/signal/timeout output,
   checks the signal is the one the candidate predicted and lands in its
   function, and feeds back file/function/line reachability from gcov.
   Results land in `reproducers.jsonl` and `clusters.jsonl`; reproducer
   sources, logs, sanitizer reports, coverage dumps and transcripts are
   stored under `scans/<id>/artifacts/` by content hash (`artifacts.jsonl`
   indexes them). Signals the agent hit that were *not* predicted become
   new candidates with `sources = ["reproduction"]`. Needs the Docker
   backend and a validated build profile; otherwise it reports why it
   skipped.
6. **patch** (Layer 5) — for every cluster Layer 4 reproduced: mines the
   project's conventions once (style, error handling, test framework,
   contracts, fix history), runs a root-cause analysis, then a patch agent
   edits the sources in its own container, rebuilds, re-runs the
   reproducers and the test suite, adds a regression test, and validates on
   fresh containers. A patch is accepted only when it applies to an
   untouched tree, builds, silences every reproducer while the reproduced
   path still executes, does not regress the suite, its regression test
   fails before and passes after, the diff screen finds no deleted
   assert/guard or hang cap, and the reviewer model finds no symptom
   suppression. Results land in `patches.jsonl` (diff, root cause,
   validation record, rationale) with the diff, validation logs and
   transcripts as artifacts. Nothing is applied to your checkout: review
   the diff and apply it yourself (`patch -p1 < diff`).
7. **report** (Layer 6) — one advisory per reproduced root cause, in
   AISLE's layout (Description, Severity, Timeline, Affected Products,
   Proof of Concept, Remediation, Possibly Already Known, Credits,
   References). The model writes only the Description; code checks it
   against the facts and refuses capability claims the evidence does not
   support. Everything else is computed from the records. Output lands in
   `.ngnomes/reports/<scan>/`: one directory per report (`REPORT.md`,
   `report.json`, `fix.patch`, `reproducer/`, `tests/`, `evidence/`), an
   `INDEX.md` that also lists confirmed-but-unreproduced candidates as
   unverified, and `findings.sarif`.

```
▶ inventory
✓ inventory: 128 source file(s), 3 build file(s), 5 evidence file(s), 2048 KiB
▶ build (budget 1800s)
✓ build: validated (cmake, full build, 2 attempt(s), 11 agent step(s), 184 object(s), key 3f9a1c0b7e2d), tests: pass, image ngnomes/libfoo:3f9a1c0b7e2d; deps: cmake, build-essential, libssl-dev
▶ context (budget 3600s)
✓ context: facts: 912 functions (41 entry, 388 reachable), 63 types, 4102 call edges (1377 unresolved), 57 objects; briefings: 128 (0 cached, 9 discrepancies); subsystems: 7; function units: 388 of 388 selected (0 cached); objects: 57 stored, 20 narrated; edges: 5210 static, 611 semantic

Scan completed: 3 layer(s) ran, 537 model call(s), 2100000 tokens. (Layers 3–6 not yet implemented.)
```

### Sandbox and isolation

By default nGnomes needs a working Docker daemon that your user can talk to:

```sh
sudo systemctl enable --now docker
sudo usermod -aG docker $USER      # re-login afterwards
docker run --rm hello-world
```

The build container starts from `sandbox.image` (default `ubuntu:24.04`),
gets a *copy* of the project at `/work`, has network access so the agent can
`apt-get install` build dependencies, and is limited by `sandbox.memory`,
`sandbox.cpus` and `sandbox.pids_limit`. Your checkout is not modified. After
a successful build the container is committed to `ngnomes/<project>:<hash>`
and removed. Everything nGnomes creates carries the label `ngnomes=1`:

```sh
docker ps -a --filter label=ngnomes       # stray containers (should be none)
docker image ls --filter label=ngnomes    # cached environments
```

`--sandbox host` (or `sandbox.backend = "host"`) runs commands directly in
your checkout with no isolation. Use it only for development on trees you
trust; package installation and other system changes are refused there and
missing dependencies are reported in the summary instead.

### Scan kinds

- **Full scan** — analyze everything from the project root (default).
- **Targeted scan** — pass one or more `--targeted <path>`. *(Planned:
  selecting a named subsystem the pipeline identifies, from the TUI.)*

## Terminal UI

```sh
ngnomes . --authorized "my own project" --tui     # run a scan under the UI
ngnomes inspect <scan-id> .                        # open a finished scan
ngnomes watch <scan-id> .                          # follow a scan running in another terminal
```

Eight views, switched with `1`–`8` or `Tab`:

1. **Pipeline** — each layer with status, budget, progress counters (briefings,
   function units, generation, verification, clusters), model calls and
   tokens; the header shows elapsed time, running agents and the token cap
   gauge.
2. **Agents** — every agent with its layer, step, tool calls, last tool and
   tokens. The detail pane is its transcript, updating live: each step,
   each tool call with arguments and the result the model saw, each model
   call with tokens and latency.
3. **Commands** — every sandbox command by container, with exit status,
   duration and output tail. `Enter` loads the full output.
4. **Model calls** — tier, model, tokens, latency and a preview. `Enter`
   loads the exact prompt (system, user, tool messages) and the response.
5. **Findings** — candidates, clusters, reproducers, patches and reports as
   they are stored, with the other events of the same cluster.
6. **Artifacts** — everything in the evidence store; `Enter` shows the content.
7. **Events** — the raw timeline; `/` filters on any text.

8. **Config** — every setting with its section and current value; `e` edits
   the selected value (rejected if the result is not a valid config), `w`
   writes `.ngnomes/config.toml`; changes apply to the next scan.

**Steering a running scan.** `i` opens a one-line input and posts it as
guidance to the selected row's target (a running agent, else its cluster,
else its layer, else the whole scan). Agents receive it as a message
labelled `[Operator guidance]` at their next model turn; model calls that
are not agents (file briefings, generalist passes) get the scan and layer
notes appended to their prompt. `p` pauses: agents hold before their next
model call, spending nothing, until you press `p` again — pause, read the
transcript, post a note, resume. Scripts and remote runs have the same
channel: append lines to `<data>/scans/<id>/guidance.txt` as
`scan: text`, `layer:discovery: text`, `cluster:<uuid>: text` or
`agent:<uuid>: text` (a bare line is scan-wide). Every note is recorded
as an event, appears in the stored transcripts, and is listed in the
advisory under "Operator Guidance". Guidance informs the agents; it cannot
mark anything reproduced, accepted or confirmed.

**Replay.** `r` freezes the views at the current end of the stream and lets
you scrub: `[` and `]` step one event, `{` and `}` a hundred, `<` and `>`
jump between layer boundaries; the header shows `REPLAY n/total`; `r`
returns to live. Works in all three modes.

**Scan setup.** `ngnomes <dir> --tui` without `--authorized` opens the
setup form first: browse the tree and mark subtrees for a targeted scan,
pick a subsystem from the last scan's Layer 2 result, add hints, give the
authorization basis, choose the provider and model, then Start.

Keys: `j`/`k` or arrows select, `g`/`G` jump, `J`/`K` scroll the detail,
`Enter` loads evidence, `Esc` clears, `/` filters, `s` asks the layer to
skip the selected row's cluster, `c` cancels the scan gracefully (layers
persist what they have and the audit record closes as cancelled), `q`
quits (on a running scan the first `q` cancels, the second quits), `Q`
quits immediately. `inspect` and `watch` need no `--authorized`: nothing
is executed.

## Configuration

Everything has a safe default; you only need an API key to use LLM-backed
layers. Settings come from TOML files, later sources winning:

1. built-in defaults
2. `$XDG_CONFIG_HOME/ngnomes/config.toml` (usually `~/.config/ngnomes/config.toml`)
3. `<project>/.ngnomes/config.toml`
4. `--config <file>`
5. command-line flags (`--model`, `--max-parallel`)

See the effective result with `ngnomes <dir> --print-config`. A complete file
with the defaults:

```toml
data_dir = "/custom/path"          # optional; default <project>/.ngnomes

[llm]
provider = "openrouter"         # anthropic | openai | google | groq | deepseek | ollama | custom
# model, base_url and api_key_env default per provider; set them to override:
# model = "claude-sonnet-5-5"
# base_url = "https://api.anthropic.com"
# api_key_env = "ANTHROPIC_API_KEY"   # the key itself is never stored here
# api_key_file = "/home/me/.config/ngnomes/anthropic.key"
temperature = 0.2
max_output_tokens = 8192
request_timeout_secs = 120
max_retries = 3

[pipeline]
max_parallel_agents = 4
max_tokens_per_scan = 20000000  # hard cap on prompt+completion tokens per scan; 0 = unlimited

[llm.tiers]                     # per-task models; defaults per provider (claude-code: haiku/sonnet/opus)
# cheap = "haiku"               # file briefings
# main = "sonnet"               # function units
# strong = "opus"               # subsystems, object lifespans

[discovery]
specialists = true              # CWE-family prompts where signals flag a family
ensemble = 1                    # 2 = run the generalist twice (opt-in; measure with scripts/bench.sh)
min_score_to_verify = 0.3
max_points_verified = 60        # strong-tier verifications per scan
verifier_max_steps = 16
max_functions = 2000
corpus_examples = 3

[reproduction]
max_clusters = 10               # root-cause clusters reproduced per scan, priority order
include_plausible = true        # after every confirmed candidate
max_iterations = 5              # agent episodes per cluster
step_schedule = [8, 12, 16, 20, 24]   # tool-calling steps per episode (grows, SyzHarness-style)
give_up_after_unreached = 2     # iterations without file-level reachability → non-viable
run_timeout_secs = 60           # one execution of a reproducer
compile_timeout_secs = 600
repeat_runs = 3                 # executions for temporal/resource families when nothing shows
tsan_repeat_runs = 20
coverage = true                 # --coverage in the sanitizer build; gcov reachability after runs
sanitizer_build_timeout_secs = 1200
sanitizer_max_agent_steps = 30  # repair agent when the derived sanitizer build fails
memory = "1g"                   # reproduction container limits
cpus = 1.0
pids_limit = 256
max_tokens_per_cluster = 1500000

[patch]
max_clusters = 10               # reproduced clusters patched per scan
patch_unreproduced = false      # confirmed-but-unreproduced clusters are skipped
max_iterations = 4
step_schedule = [14, 18, 22, 26]
rca_max_steps = 14              # root-cause analysis agent (strong tier)
semantics_max_steps = 20
judge = true                    # strong-tier reviewer; can only reject
require_regression_test_with_framework = true
build_timeout_secs = 1200
memory = "4g"                   # patch containers (builds)
cpus = 2.0
pids_limit = 1024
max_tokens_per_cluster = 2000000

[report]
max_reports = 20
max_description_words = 300
check_upstream = false          # query GitHub issues / NVD by function name (network); off by default
disclosure_days = 90            # planned public disclosure in the timeline (AISLE CNA policy default)
sarif = true

[context]
annotate = "reachable"          # reachable (entry-reachable + subsystem cores) | all | none
max_functions_annotated = 3000
max_file_chars = 60000          # per-file briefing prompt cap
unit_context_chars = 40000      # function unit context (callees inlined to this budget)
callee_depth = 3
max_subsystems = 12
max_objects_narrated = 20
skip_prefixes = []              # e.g. ["third_party/", "tests/"]
clang = true                    # run clang in the build image (if installed there) to complete the call graph
clang_timeout_secs = 600

[sandbox]
backend = "docker"              # or "host" (no isolation; opt-in)
image = "ubuntu:24.04"          # base image for new environments
network = true                  # build containers may install dependencies
memory = "8g"                   # docker --memory; "" = unlimited
cpus = 0.0                      # docker --cpus; 0 = unlimited
pids_limit = 4096
mount = "copy"                  # copy the project in; "bind" mounts it read-write
workdir = "/work"
snapshot = true                 # commit the validated environment to an image

[build]
max_attempts = 4                # validation runs the agent may spend
max_agent_steps = 60            # exploration steps (tool-calling turns)
step_timeout_secs = 1200        # per build step
test_timeout_secs = 1800        # whole test-suite baseline run
build_dir = ".ngnomes/build"    # out-of-tree build dir, relative to the project
reuse_cached = true             # reuse a validated profile + image for the same key
subset_threshold_files = 2000   # above this, validate a subset build

[pipeline.budgets]              # seconds; 0 = unbounded
build = 1800
relationships = 3600
discovery = 3600
reproduction = 1200             # per cluster; the layer gets 4× this as its own budget
patching = 1800
reporting = 600
```

### Providers and API keys

Any key that works with a frontier or open-weight model works here. Pick a
provider and nGnomes knows its endpoint, key variable and default model:

| Provider | Key variable | Default model | Notes |
|---|---|---|---|
| `openrouter` | `OPENROUTER_API_KEY` | `anthropic/claude-sonnet-4.5` | one key, every model |
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-5-5` | key from console.anthropic.com; native tool use |
| `claude-code` | none | `sonnet` | drives the locally installed Claude Code CLI headlessly on your own Claude login; see below |
| `openai` | `OPENAI_API_KEY` | `gpt-5` | |
| `google` | `GEMINI_API_KEY` | `gemini-2.5-pro` | AI Studio key; free tier available |
| `groq` | `GROQ_API_KEY` | `llama-3.3-70b-versatile` | free tier available |
| `deepseek` | `DEEPSEEK_API_KEY` | `deepseek-chat` | |
| `ollama` | none | `qwen2.5-coder:14b` | local server at `localhost:11434`; no key |
| `custom` | `LLM_API_KEY` | (set `model`) | any OpenAI-compatible server; set `base_url` |

```sh
export ANTHROPIC_API_KEY=sk-ant-...
ngnomes . --authorized "my project" --provider anthropic
# or keep the key in a file outside the repo:
ngnomes . --authorized "my project" --provider anthropic --api-key-file ~/.config/ngnomes/anthropic.key
```

Keys are read from the environment variable (or the key file) and are never
written to any config file. Without a key, `ngnomes` warns and still runs the
model-free paths; agent-driven layers fail with a clear message rather than
silently skipping work. *(Planned: entering a key from the TUI.)*

### Using Claude Code as the model (no API key)

If Claude Code is installed and logged in, `--provider claude-code` drives it
in headless mode (`claude -p`) on your subscription:

```sh
ngnomes . --authorized "my project" --provider claude-code            # model alias: sonnet
ngnomes . --authorized "my project" --provider claude-code --model opus
```

How it is kept safe and efficient:

- Claude Code's own tools are disabled (`--tools ""`), so it cannot run
  commands or edit files on your machine. Only nGnomes' tools run, inside the
  sandbox.
- Tool calls use Claude Code's structured output (`--json-schema`): every turn
  is a validated `{action: call|answer, …}` object, not parsed prose.
- Conversations continue with `--resume`, so each turn sends only the new
  tool result and the rest is served from the prompt cache.
- Set `NGNOMES_CLAUDE_BIN` (or `llm.base_url`) to point at a specific `claude`
  binary.

Usage counts against your Claude plan's limits. Whether your plan permits
driving Claude Code from another program is governed by Anthropic's terms for
that plan; nGnomes does not change that, it only runs the CLI you already use.

### Choosing a model

Set `llm.model` in config or pass `--model` for one run, using the provider's
own naming. Tool calling is required: the build agent and every later layer
drive the model through tools, so pick a model that supports it (all the
defaults above do).

## Data directory

Everything a scan records lives under `<project>/.ngnomes/` (or `data_dir`):
`profiles/` holds validated build profiles keyed by project hash, and
`scans/<id>/` holds each run's audit record, inventory, and later the
analysis units, candidates, reproducers, patches and reports. The directory
carries a `.gitignore` so it is never committed. Delete it to forget
everything; delete `profiles/` to force the build layer to re-learn.

## Output

Everything a scan produces lives under the data directory (default
`<project>/.ngnomes`, gitignored):

- `scans/<id>/` — the audit record (`run.json`), facts and units, candidates
  (`candidates.jsonl`, by priority), clusters, reproducers, patches,
  reports, and `artifacts/` (content-addressed evidence indexed by
  `artifacts.jsonl`).
- `reports/<id>/INDEX.md` — the findings overview; `findings.sarif` for
  tooling; one directory per advisory with the Markdown report, the
  structured record, the patch, the reproducer, the regression test and
  the evidence files.
- `profiles/` — validated build profiles (plain and sanitized snapshot
  images recorded by tag), `cache/` — cross-scan caches (file briefings,
  function units, project semantics, corpus).

Every scan also writes `scans/<id>/events.jsonl`: one JSON line per model
call, agent step, tool call, sandbox command, artifact and finding, each
tagged with the layer, agent and cluster it belongs to. The full prompt
and response of every model call, long tool results and command outputs
are stored as artifacts (`model-prompt`, `model-response`, `tool-result`,
`command-output`; gzip-compressed, secrets redacted) and referenced from
the events by id, so you can later see exactly what a model was shown and
what it answered (`gunzip -c scans/<id>/artifacts/<id>`). `--verbose`
renders the same stream live. Settings:

```toml
[observability]
store_model_io = true           # full prompts/responses as artifacts
max_model_io_mb = 512           # cap (compressed) per scan; events continue past it
store_tool_output = true        # long tool results / command outputs as artifacts
excerpt_chars = 400             # inline preview length in events
```

Reports are drafts for *your* review before anything is sent: the
coordinated-disclosure header is on every page, severity is a triage
rating (no CVSS), and the evidence level says whether the finding was
reproduced and whether the patch was validated.
