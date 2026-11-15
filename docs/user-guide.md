# nGnomes user guide

Every flag, setting, key and output file. For what the layers do and why,
see [Architecture](architecture.md) and [Design rationale](design.md).

## Installing

Prerequisites: Rust 1.88 or newer, Docker with your user able to run
containers, and a model (a Claude Code login or an API key).

```sh
git clone https://github.com/camstruct/ngnomes.git
cd ngnomes
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

## Running a scan

```sh
ngnomes [DIR] [OPTIONS]
```

`DIR` is the project root to analyze and defaults to the current
directory.

```sh
ngnomes .                                   # full scan of the current directory
ngnomes /src/libfoo --operator cam --tui    # a project elsewhere, under the UI
```

Run it only on code you are permitted to test; nGnomes does not check.

### Options

| Option | Meaning |
|---|---|
| `--operator <name>` | Operator name for the audit record and reports (default `$USER`) |
| `--targeted <path>` | Restrict discovery to a subtree; repeatable. Facts still cover the whole tree |
| `--hint <text>` | Free-text context for the agents; repeatable. `entry: fn_name` declares an extra entry point |
| `--config <file>` | Use an explicit config file on top of the user and project ones |
| `--provider <name>` | `openrouter` (default), `anthropic`, `claude-code`, `openai`, `google`, `groq`, `deepseek`, `ollama`, `custom` |
| `--model <id>` | Model id in the provider's own naming |
| `--api-key-file <path>` | Read the API key from a file (first non-empty, non-comment line) instead of the environment |
| `--max-parallel <n>` | Maximum agents running concurrently within a layer |
| `--sandbox docker\|host` | Where agents execute commands. `docker` (default) isolates everything; `host` runs on your machine with no isolation and refuses dependency installation |
| `--no-build` | Skip the build layer: analysis only, so nothing can be reproduced or patched |
| `--resume <scan-id>` | Continue a scan from this data directory. Layers that succeeded are skipped; an interrupted discovery hunts and verifies only what it had not stored (remove `candidates.jsonl` for a fresh one) |
| `--only <layer>` | With `--resume`: run exactly these layers (repeatable): `inventory`, `build`, `context`, `discovery`, `reproduction`, `patch`, `report` |
| `--until <layer>` | Stop after this layer; the later ones are not run |
| `--tui` | Run the scan inside the terminal UI |
| `--setup` | Open the setup form first (subtrees, subsystem, hints, provider, model), then run under the UI |
| `--verbose`, `-v` | Stream every agent step, tool call, command, model call and finding as text |
| `--events` | Stream the raw event JSON lines instead, one object per line |
| `--print-config` | Print the effective configuration as TOML and exit |
| `-h`, `--help` | Show usage |

Exit codes: `0` completed or cancelled, `1` failed, `2` usage
or configuration error. `Ctrl-C` or `SIGTERM` cancels the scan the way
the UI's `c` does: layers persist what they have and remove their
containers; a second signal exits at once.

### What a scan does

Seven layers run in order. Each reads from and
writes to the data directory, so a scan can be resumed or re-run one
layer at a time.

1. **inventory** resolves the scope into the C/C++ sources and build
   files, skipping hidden entries and anything in `.gitignore`, and
   collects CI workflows, Dockerfiles and build docs as evidence for the
   build agent.
2. **build** learns the project's build from that evidence, proves it by
   building in a container, snapshots the container to an image, and
   caches the profile by project key. Later scans of an unchanged build
   reuse both and run nothing. Large projects are validated with a
   subset build. The test suite runs once to record a baseline.
3. **context** parses every file into functions, types, a call graph,
   entry points, reachability and per-type field touches, then asks the
   model for a briefing per file, the list of subsystems, an annotation
   per entry-reachable function, and a lifespan narrative for the most
   touched shared objects. Briefings and annotations are cached by
   content hash. For a targeted scan the graph still covers the whole
   tree; only the targeted files are briefed, annotated and hunted.
4. **discovery** hunts every annotated function in scope: a cheap
   generalist screens for all CWE families, specialists run per flagged
   family, points are deduplicated, and a strong verifier with read-only
   tools confirms with quoted evidence, keeps as plausible, or rejects by
   quoting the guard. Results land in `candidates.jsonl`, by priority.
5. **reproduction** groups candidates by root cause, builds a sanitizer
   and coverage variant of the project the first time it is needed, then
   gives each cluster its own network-less container and an agent that
   writes a small C driver or an input plus script. Code parses the
   sanitizer, assertion, signal or timeout output, checks the signal is
   the one predicted in the predicted place, and feeds back which file,
   function and lines executed. Signals that were not predicted become
   new candidates. Needs the Docker backend and a validated build.
6. **patch** mines the project's conventions once, including how it
   writes and organises its tests, runs a root-cause analysis per
   reproduced cluster, then a patch agent edits the sources in its own
   container, rebuilds, re-runs the reproducers, adds a regression test
   to the project's own suite the way the project writes them, runs the
   suite, and validates on fresh containers against seven criteria. Nothing is applied to your checkout; apply the
   diff yourself after review.
7. **report** writes one advisory per reproduced root cause into
   `reports/<scan>/`, plus `INDEX.md` and `findings.sarif`.

Plain output prints one line per layer, abridged here:

```
▶ inventory
✓ inventory: 53 source file(s), 2 build file(s), 6 evidence file(s)
▶ build (budget 1800s)
✓ build: validated (cmake, full build, 1 attempt(s), 3 agent step(s), 30 object(s), key 72cb6bf1009f), tests: pass, image ngnomes/cjson:72cb6bf1009f
▶ context (budget 3600s)
✓ context: facts: 447 functions (98 entry, 190 reachable), 10 types, 1823 call edges, 4 objects; briefings: 53 (53 cached); subsystems: 7; function units: 167 (167 cached) … [224 model call(s), 2100000 tokens]
▶ discovery (budget 3600s)
✓ discovery: hunted 136 functions (136 core); … verified 60: 41 confirmed, 2 plausible, 17 rejected …
▶ reproduction (budget 4800s)
✓ reproduction: 3 cluster(s) reproduced of 3 attempted …
▶ patch (budget 1800s)
✓ patch: 3 accepted of 3 …
▶ report (budget 600s)
✓ report: 3 report(s) written to .ngnomes/reports/4e35240f-…

Scan completed: 7 layer(s) ran, 537 model call(s), 4800000 tokens.
```

### Scan kinds

- **Full scan**: everything from the project root (default).
- **Targeted scan**: one or more `--targeted <path>`, or a subsystem
  picked in the terminal UI's setup form from the last scan's Layer 2
  result.

### Sandbox and isolation

By default nGnomes needs a working Docker daemon that your user can talk
to:

```sh
sudo systemctl enable --now docker
sudo usermod -aG docker $USER      # re-login afterwards
docker run --rm hello-world
```

The build container starts from `sandbox.image`, gets a copy of the
project at `/work`, has network access so the agent can install build
dependencies, and is limited by `sandbox.memory`, `sandbox.cpus` and
`sandbox.pids_limit`. Reproduction, patch and validation containers start
from the snapshot with network off and their own limits. Your checkout is
never modified. Everything nGnomes creates carries the label `ngnomes=1`:

```sh
docker ps -a --filter label=ngnomes       # stray containers (should be none)
docker image ls --filter label=ngnomes    # cached environments
```

`--sandbox host` runs commands directly in your checkout with no
isolation. Use it only for development on trees you trust; package
installation and other system changes are refused there.

## Terminal UI

```sh
ngnomes . --tui                                    # run a scan under the UI
ngnomes . --setup                                  # open the setup form first
ngnomes inspect <scan-id> .                        # open a finished scan
ngnomes watch <scan-id> .                          # follow a scan running in another terminal
```

`inspect` and `watch` execute nothing: they only read the store.

### Views

Switch with `1` to `8` or `Tab`.

| View | Shows | `Enter` loads |
|---|---|---|
| 1 Pipeline | each layer with status, budget, progress, model calls and tokens; the header shows elapsed time, running agents and the token-cap gauge | |
| 2 Agents | every agent with layer, step, tool calls, last tool and tokens; the detail pane is its live transcript | |
| 3 Commands | every sandbox command by container with exit status, duration and output tail | the full output |
| 4 Model calls | tier, model, tokens, latency and a preview | the exact prompt and response |
| 5 Findings | candidates, clusters, reproducers, patches and reports as they are stored, with the events of the same cluster | the stored record |
| 6 Artifacts | everything in the evidence store | the content |
| 7 Events | the raw timeline; `/` filters on any text | |
| 8 Config | every setting with its section and value; `e` edits (validated), `w` writes `.ngnomes/config.toml` for the next scan | |

### Keys

| Key | Action |
|---|---|
| `j` `k`, arrows | select a row; `g` `G` jump to the ends |
| `J` `K` | scroll the detail pane |
| `Enter` | load the full evidence behind the row; `Esc` clears |
| `/` | filter the current view |
| `i` | post guidance to the selected row's target (agent, else cluster, else layer, else the scan) |
| `p` | pause: every agent holds before its next model call, spending nothing, until `p` again |
| `s` | ask the layer to skip the selected row's cluster |
| `c` | cancel gracefully: layers persist what they have and the audit record closes as cancelled |
| `r` | replay: `[` `]` step one event, `{` `}` a hundred, `<` `>` jump between layer boundaries; `r` returns to live |
| `q` | quit (on a running scan the first `q` cancels, the second quits); `Q` quits immediately |

### Guidance

Agents receive a note as a message labelled `[Operator guidance]` at their
next model turn; model calls that are not agents (file briefings,
generalist passes) get the scan and layer notes appended to their prompt.
Scripts and remote runs have the same channel: append lines to
`<data>/scans/<id>/guidance.txt` as `scan: text`,
`layer:discovery: text`, `cluster:<uuid>: text` or `agent:<uuid>: text`
(a bare line is scan-wide). Every note is recorded as an event, appears
in the stored transcripts, and is listed in the advisory under "Operator
Guidance". Guidance informs the agents; it cannot mark anything
reproduced, accepted or confirmed.

### Setup form

`ngnomes <dir> --setup` opens the setup form: browse the tree and mark
subtrees for a targeted scan, pick a subsystem from the last scan, add
hints, choose the provider and model, then start.

## Configuration

Everything has a safe default. Settings come from TOML files, later
sources winning key by key, so a file that names only `[pipeline]`
leaves every other section as the earlier files set it:

1. built-in defaults
2. `$XDG_CONFIG_HOME/ngnomes/config.toml` (usually `~/.config/ngnomes/config.toml`)
3. `<project>/.ngnomes/config.toml`
4. `--config <file>`
5. command-line flags

See the effective result with `ngnomes <dir> --print-config`. A complete
file with the defaults:

```toml
data_dir = "/custom/path"       # optional; default <project>/.ngnomes

[llm]
provider = "openrouter"         # anthropic | claude-code | openai | google | groq | deepseek | ollama | custom
# model, base_url and api_key_env default per provider; set them to override:
# model = "claude-sonnet-5-5"
# base_url = "https://api.anthropic.com"
# api_key_env = "ANTHROPIC_API_KEY"   # the key itself is never stored here
# api_key_file = "/home/me/.config/ngnomes/anthropic.key"
temperature = 0.2
max_output_tokens = 8192
request_timeout_secs = 120
max_retries = 3
usage_limit_probe_secs = 300    # when the provider's usage allowance is exhausted: hold every model call, probe this often
usage_limit_max_wait_secs = 21600  # stop holding after this long (0 = hold until it lifts)

[llm.tiers]                     # per-task models; defaults per provider (claude-code: haiku / sonnet / opus)
# cheap = "haiku"               # file briefings, generalist discovery, clustering
# main = "sonnet"               # function units, specialists, reproducer and patch agents, report prose
# strong = "opus"               # subsystems, object lifespans, verifier, root-cause analysis, judge

[pipeline]
max_parallel_agents = 4
max_tokens_per_scan = 20000000  # hard cap on fresh tokens per scan (prompt tokens served from the provider's cache are not counted); 0 = unlimited

[pipeline.budgets]              # seconds; 0 = unbounded
build = 1800
relationships = 3600
discovery = 3600
reproduction = 1200             # per cluster; the layer gets 4× this
patching = 1800
reporting = 600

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
max_agent_steps = 60            # exploration steps
step_timeout_secs = 1200        # per build step
test_timeout_secs = 1800        # whole test-suite baseline run
build_dir = ".ngnomes/build"    # out-of-tree build dir, relative to the project
reuse_cached = true             # reuse a validated profile + image for the same key
subset_threshold_files = 2000   # above this, validate a subset build

[context]
annotate = "reachable"          # reachable (entry-reachable + subsystem cores) | all | none
max_functions_annotated = 3000
max_file_chars = 60000          # per-file briefing prompt cap
unit_context_chars = 40000      # function unit context (callees inlined to this budget)
callee_depth = 3
max_subsystems = 12
max_objects_narrated = 20
skip_prefixes = []              # not briefed, annotated or hunted; e.g. ["third_party/", "tests/"]
skip_excluded = true            # leave out definitions the build's configuration removes (needs the clang pass)
clang = true                    # run clang in the build image (if installed there) to complete the call graph
clang_timeout_secs = 600
roles = true                    # work out the project's own allocators and release functions (cheap tier, checked against the facts)
only_functions = []             # annotate and hunt only functions with these names (within the scan's scope); for a cheap look at a few

[discovery]
specialists = true              # CWE-family prompts where signals flag a family
ensemble = 1                    # 2 = run the generalist twice (opt-in; measure with scripts/bench.sh)
min_score_to_verify = 0.3
max_points_verified = 60        # ceiling on strong-tier verifications per scan; set it high to let the two below decide
verify_token_budget = 0         # tokens verification may spend (0 = no budget of its own)
verify_min_yield = 0.08         # stop when fewer than this share of the last verify_yield_window verdicts found a defect
verify_yield_window = 40
triage = true                   # one main-tier call per function re-ranks its points before any verifier runs
triage_min_score = 0.1          # generator score below which a point is not triaged
verifier_max_steps = 16
max_functions = 2000
corpus_examples = 3
logic = true                    # hunt security decisions that do not hold; confirmed only against a quoted rule
history = true                  # learn patterns from the project's past fixes (git, in the build image) and hunt their variants
history_max_fixes = 40          # fixing commits read, newest first
history_max_sites = 12          # functions hunted per pattern
field_flows = true              # show each function who writes the fields it reads
rules = true                    # collect what the project's documents require and check the functions each rule governs
rules_max_documents = 30        # documents read, the ones that say most about the scanned code first
rules_max_chunks = 40           # passages sent to the model
rules_max_checks = 120          # functions checked against their rules
rule_urls = []                  # specifications to read beyond those the tree links to (needs guidelines.fetch_external)

[reproduction]
# model = "..."                 # one model for every call of this layer, whatever the tier
max_clusters = 10               # root-cause clusters reproduced per scan, priority order
include_plausible = true        # after every confirmed candidate
max_iterations = 5              # agent episodes per cluster
step_schedule = [8, 12, 16, 20, 24]   # tool-calling steps per episode
give_up_after_unreached = 2     # iterations without file-level reachability → non-viable
run_timeout_secs = 60           # one execution of a reproducer
compile_timeout_secs = 600
repeat_runs = 3                 # executions for temporal/resource families when nothing shows
tsan_repeat_runs = 20
coverage = true                 # --coverage in the sanitizer build; gcov reachability after runs
observe = true                  # look for predicted states where no sanitizer fires: a write inside a struct or a pool block,
                                # input used as a format (gdb), a credential sent to a host the application never named (loopback peer)
sanitizer_build_timeout_secs = 1200
sanitizer_max_agent_steps = 30  # repair agent when the derived sanitizer build fails
memory = "1g"                   # reproduction container limits
cpus = 1.0
pids_limit = 256
max_tokens_per_cluster = 1500000 # fresh tokens, as above

[patch]
# model = "..."                 # one model for every call of this layer, whatever the tier
max_clusters = 10               # reproduced clusters patched per scan
patch_unreproduced = false      # confirmed-but-unreproduced clusters are skipped
max_iterations = 4
step_schedule = [14, 18, 22, 26]
rca_max_steps = 14              # root-cause analysis agent (strong tier)
semantics_max_steps = 20
tests_max_steps = 40            # test-conventions agent (main tier, once per tree)
judge = true                    # strong-tier reviewer; can only reject
require_regression_test_with_framework = true # in the project's suite when its conventions are known
resolve_collisions = true       # rewrite a patch whose new file names another patch of the scan uses
build_timeout_secs = 1200
memory = "4g"                   # patch containers (builds)
cpus = 2.0
pids_limit = 1024
max_tokens_per_cluster = 2000000 # fresh tokens, as above

[report]
max_reports = 20
max_description_words = 300
check_upstream = false          # query GitHub issues / NVD by function name (network); off by default
disclosure_days = 90            # planned public disclosure date in the timeline
credit = ""                     # name credited as discoverer; the operator when empty
sarif = true

[guidelines]
enabled = true                  # mine what the project's documents ask of changes and reports
fetch_external = false          # also read pages the tree links to (https, network); off by default
urls = []                       # further pages the agent may read, e.g. the project's style guide
max_pages = 12
max_steps = 40
lint = true                     # find the project's own lint and hold patches to it
lint_timeout_secs = 600
max_rules = 60

[publish]                       # `ngnomes publish`; nothing here runs during a scan
remote = ""                     # your fork (git URL); empty = fork origin with gh / glab
forge = "auto"                  # auto (by host name), github, gitlab
protocol = "ssh"                # ssh or https, for a fork made by the client
base = ""                       # upstream branch the changes target; empty = the checkout's branch
branch_prefix = "ngnomes/"
draft = "pr"                    # pr, issue or both
withhold_severity = "high"      # no branch and no push at or above this; "none" withholds nothing
author_name = ""                # commit author; empty = your git identity
author_email = ""

[observability]
store_model_io = true           # full prompts and responses as artifacts
max_model_io_mb = 512           # cap (compressed) per scan; events continue past it
store_tool_output = true        # long tool results and command outputs as artifacts
excerpt_chars = 400             # inline preview length in events
```

### Providers and API keys

Pick a provider and nGnomes knows its endpoint, key variable and default
model:

| Provider | Key variable | Default model | Notes |
|---|---|---|---|
| `openrouter` | `OPENROUTER_API_KEY` | `anthropic/claude-sonnet-4.5` | one key, every model |
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-5-5` | native tool use |
| `claude-code` | none | `sonnet` | drives the installed Claude Code CLI on your own login; see below |
| `openai` | `OPENAI_API_KEY` | `gpt-5` | |
| `google` | `GEMINI_API_KEY` | `gemini-2.5-pro` | AI Studio key |
| `groq` | `GROQ_API_KEY` | `llama-3.3-70b-versatile` | |
| `deepseek` | `DEEPSEEK_API_KEY` | `deepseek-chat` | |
| `ollama` | none | `qwen2.5-coder:14b` | local server at `localhost:11434` |
| `custom` | `LLM_API_KEY` | set `model` | any OpenAI-compatible server; set `base_url` |

```sh
export ANTHROPIC_API_KEY=sk-ant-...
ngnomes . --provider anthropic
# or keep the key in a file outside the repo:
ngnomes . --provider anthropic --api-key-file ~/.config/ngnomes/anthropic.key
```

Keys are read from the environment variable or the key file and are never
written to any config file. Without a key, `ngnomes` warns and still runs
the model-free paths; agent-driven layers fail with a clear message
rather than silently skipping work.

Tool calling is required: every agent drives the model through tools, so
pick a model that supports it. All the defaults above do.

### Using Claude Code as the model

If Claude Code is installed and logged in, `--provider claude-code`
drives it headlessly on your subscription:

```sh
ngnomes . --provider claude-code              # model alias: sonnet
ngnomes . --provider claude-code --model opus
```

- Claude Code's own tools are disabled, so it cannot run commands or edit
  files on your machine. Only nGnomes' tools run, inside the sandbox.
- Tool calls use Claude Code's structured output: every turn is a
  validated object, not parsed prose.
- Conversations continue with session resume, so each turn sends only the
  new tool result and the rest is served from the prompt cache.
- Set `NGNOMES_CLAUDE_BIN` (or `llm.base_url`) to point at a specific
  `claude` binary.

Usage counts against your Claude plan's limits. When a window's
allowance runs out, the CLI refuses calls until it resets; nGnomes then
holds every call to that model (the limits are per model: a weekly cap
on the strong tier leaves the others working), probes once every
`llm.usage_limit_probe_secs`, and continues where it was once a call goes
through. The hold is announced as a note in the event stream and does
not count against the layer budgets; after `llm.usage_limit_max_wait_secs`
the layer stops its model passes as for any provider failure. Whether
your plan permits driving Claude Code from another program is governed by
Anthropic's terms for that plan; nGnomes only runs the CLI you already
use.

## Output

Everything a scan produces lives under the data directory, default
`<project>/.ngnomes`, which carries its own `.gitignore`. Delete it to
forget everything; delete `profiles/` to make the build layer re-learn.

| Path | Contents |
|---|---|
| `scans/<id>/run.json` | the audit record: scope, operator, status, per-layer outcomes and tokens |
| `scans/<id>/*.jsonl` | facts, units, edges, candidates (by priority), clusters, reproducers, patches, reports |
| `scans/<id>/events.jsonl` | one JSON line per model call, agent step, tool call, command, artifact and finding |
| `scans/<id>/artifacts/` | content-addressed evidence: prompts, responses, tool results, command outputs, reproducer sources, logs, coverage, diffs, transcripts (gzip where large; secrets redacted) |
| `reports/<scan>/INDEX.md` | the findings overview, including confirmed-but-unreproduced candidates as unverified and candidates set aside as documented behaviour, each with the rule it would break |
| `reports/<scan>/findings.sarif` | one result per report, for tooling |
| `reports/<scan>/ngnomes-<scan8>-<n>-<function>/` | `REPORT.md`, `report.json`, `fix.patch`, `reproducer/`, `tests/`, `evidence/` |
| `profiles/` | validated build profiles with their snapshot image tags |
| `scans/<id>/test_conventions.json` | how the project writes its tests, as the patch layer found it |
| `cache/` | cross-scan caches: briefings, function units, project semantics, test conventions, corpus |

To read a stored prompt or response directly:

```sh
gunzip -c .ngnomes/scans/<id>/artifacts/<artifact-id>
```

### Reading a report

Each `REPORT.md` follows a short advisory layout (inspired by AISLE's
published advisories, which are not involved in any way): Description,
Severity, Timeline, Affected Products, Proof of Concept, Remediation,
Possibly Already Known, Credits, References. Reports are drafts for your
review before anything is sent. The severity is a triage rating computed
from the observed signal, reachability and reproducibility, with no CVSS.
The evidence level says whether the finding was reproduced and whether
the patch was validated. The reproducer directory contains the exact
build and run commands that produced the signal, so a maintainer can
reproduce without nGnomes.

## Publishing branches and drafts

After a scan, `ngnomes publish` prepares what you would send upstream.
It never runs on its own, and it pushes nothing unless you ask.

```sh
ngnomes publish SCAN_ID .                 # branches + drafts, locally
ngnomes publish SCAN_ID . --draft both    # pull-request and issue drafts
ngnomes publish SCAN_ID . --advisory 7    # one advisory only
ngnomes publish SCAN_ID . --push          # then push to your fork (asks first)
```

The first form clones your checkout's history into
`.ngnomes/publish/<scan>/repo` and, for every advisory with an accepted
patch, makes a branch at the scanned commit with the fix and its tests
in one commit. Your checkout is not touched. Beside the clone you get
`PLAN.md` and one directory per advisory with `PR.md` and/or
`ISSUE.md`, `COMMIT_MSG` and `NOTES.md` (the project's own rules to
check the draft against). Read them: they are drafts, and several
projects require that a report is written in your own words and that
AI use is disclosed.

Advisories rated at or above `publish.withhold_severity` get no branch
and are never pushed, because a fork of a public project is public.
Send those through the project's private security channel.

`--push` pushes the prepared branches to `publish.remote`, or, when that
is empty, to a fork of the checkout's `origin` made with `gh` or `glab`
(install the one for your forge and sign in). It prints the address at
which each pull or merge request can be opened; opening it is yours to
do.

## Benchmarks and trials

```sh
NGNOMES_PROVIDER=claude-code scripts/bench.sh --cases zlib-cve-2022-37434   # one case
NGNOMES_PROVIDER=claude-code scripts/bench.sh                               # every case in bench/cases.json
NGNOMES_PROVIDER=claude-code scripts/bench.sh --baseline --cases curl-cve-2026-80255   # the same case without the logic specialist, history, roles and field flows
NGNOMES_PROVIDER=claude-code scripts/trials.sh                              # Layer 1 on cJSON, zlib, libpng, curl
```

```sh
scripts/selfbench.sh ~/src/someproject -n 12                                # cases from that project's own recent fixes
NGNOMES_PROVIDER=claude-code scripts/bench.sh --file bench/self-someproject.json --functions --max-verified 4
```

`scripts/reprobench.sh` takes the same case files and the same
`--cases`, `--file` and `--grade` options through reproduction: each
tree is built, hunted in the case's function and reproduced, and the
summary says on how many vulnerable trees the defect reproduced, by
which signal, and that nothing reproduced on the fixed trees. It needs
Docker and builds every tree twice, so run a few cases at a time.

The second pair makes a bench out of any checkout: `selfbench.sh`
picks recent small fixing commits the way the fix-history pass does
and writes one case per commit, with no model involved. The cases are
unreviewed; the result is worth reading across a dozen of them, not
one at a time. The plain figure counts any surviving point in a fixed
function, the "naming what the fix changed" figure only those that
mention an identifier the fix touched.

The bench runs each known CVE on its vulnerable and its fixed commit,
targeted at the defect's file with the build skipped, and reports
detection, false positives on the fixed tree, rank and tokens. A
detection is a surviving point in the case's function with its family
that also matches the case's `match` pattern, when it has one; the
`seen` column of the result says under which family and verdict the
same defect turned up otherwise. The bench skips the build, so the fix
history, which reads git in the build image, does not take part in it.
Neither script is part of `cargo test`: both are slow and use a model.

Debugging helpers:

```sh
cargo run -p ngnomes-build --example key -- DIR [IMAGE]          # the project key a scan would use
cargo run -p ngnomes-analysis --example parse_report -- FILE     # what the parser sees in one file
```
