# nGnomes user guide

How to install nGnomes, run a scan, read what it produced, and tune it.
How the layers work is in [Architecture](architecture.md); why they are
built that way is in [Design rationale](design.md).

- [Install](#install)
- [Run a scan](#run-a-scan)
- [Terminal UI](#terminal-ui)
- [Configuration](#configuration)
- [Providers and API keys](#providers-and-api-keys)
- [Output](#output)
- [Publishing branches and drafts](#publishing-branches-and-drafts)
- [Benchmarks and debugging](#benchmarks-and-debugging)

## Install

You need Rust 1.88 or newer, Docker with your user able to run
containers, and a model: a Claude Code login or an API key.

```sh
git clone https://github.com/camstruct/ngnomes.git
cd ngnomes
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

Docker, if it is not set up yet:

```sh
sudo systemctl enable --now docker
sudo usermod -aG docker $USER      # log in again afterwards
docker run --rm hello-world
```

## Run a scan

```sh
ngnomes .                                   # full scan of the current directory
ngnomes /src/libfoo --tui                   # another project, under the terminal UI
ngnomes . --targeted src/net --tui          # only one subtree
```

Run it only on code you are permitted to test; nGnomes does not check.

### Commands

| Command | What it does |
|---|---|
| `ngnomes [DIR] [OPTIONS]` | Scan the project at `DIR` (default: the current directory) |
| `ngnomes inspect SCAN_ID [DIR]` | Open a finished scan in the terminal UI. Reads the store; runs nothing |
| `ngnomes watch SCAN_ID [DIR]` | Follow a scan that another terminal is running |
| `ngnomes publish SCAN_ID [DIR]` | Prepare a branch and drafts per advisory. See [Publishing](#publishing-branches-and-drafts) |

### Options

| Option | Meaning |
|---|---|
| `--targeted <path>` | Hunt only this subtree; repeatable. The facts still cover the whole tree |
| `--hint <text>` | Free-text context for the agents; repeatable. `entry: fn_name` declares an extra entry point |
| `--operator <name>` | Name for the audit record and reports (default `$USER`) |
| `--provider <name>` | `openrouter` (default), `anthropic`, `claude-code`, `openai`, `google`, `groq`, `deepseek`, `ollama`, `custom` |
| `--model <id>` | Model id in the provider's own naming |
| `--api-key-file <path>` | Read the API key from a file (first non-empty, non-comment line) |
| `--config <file>` | A config file on top of the user and project ones |
| `--max-parallel <n>` | Agents running at once within a layer |
| `--sandbox docker\|host` | Where commands run. `host` has no isolation and refuses to install anything |
| `--no-build` | Skip the build layer: analysis only, nothing can be reproduced or patched |
| `--resume <scan-id>` | Continue a scan. Layers that succeeded are skipped; an interrupted discovery does only what it had not stored. With the tree copied into the containers, a tree that no longer holds what the scan's inventory read (a file edited, added or gone since) is refused, whatever the resume runs: scan it anew |
| `--only <layer>` | With `--resume`: run exactly these layers; repeatable |
| `--until <layer>` | Stop after this layer |
| `--tui` | Run inside the terminal UI |
| `--setup` | Open the setup form first, then run under the UI |
| `--verbose`, `-v` | Print every agent step, tool call, command, model call and finding |
| `--events` | Print the raw event stream, one JSON object per line |
| `--print-config` | Print the effective configuration as TOML and exit |

Layer names: `inventory`, `build`, `context`, `discovery`,
`reproduction`, `patch`, `report`.

Exit codes: `0` completed or cancelled, `1` failed, `2` usage or
configuration error. `Ctrl-C` or `SIGTERM` cancels the way the UI's `c`
does: layers store what they have and remove their containers. A second
signal exits at once.

### What a scan does

```mermaid
flowchart LR
    I[inventory] --> B[build] --> C[context] --> D[discovery] --> R[reproduction] --> P[patch] --> T[report]
```

Each layer reads from and writes to the data directory, so a scan can be
resumed, inspected while it runs, or re-run one layer at a time.

| Layer | What it does | What you get |
|---|---|---|
| inventory | Lists the C/C++ sources and build files in scope, and the CI files and build docs the build agent will read. Hidden directories other than the CI ones are not in scope, nor is what the `.gitignore` and `.ignore` files leave out, read as git reads them: from the root of your checkout down, none above it | the scope of the scan |
| build | Learns the build from the tree, proves it by building in a container, records a test baseline, snapshots the container | a build profile and an image, reused by later scans of an unchanged build |
| context | Parses the tree into functions, types, a call graph and entry points; then the model writes a briefing per file, an annotation per function and a lifespan per shared object | the facts every later layer checks the model against |
| discovery | Hunts every annotated function, triages the points, investigates a few questions that cross functions where the hunting points, and has a verifier confirm or reject each point with quoted code, most at stake first | `candidates.jsonl`, by priority |
| reproduction | Groups candidates by root cause, builds a sanitizer variant, and gives each cluster a network-less container and an agent that writes a driver or an input. Code decides from the output whether the predicted signal fired in the predicted place | a reproducer and its evidence per root cause |
| patch | Analyses the root cause, edits the sources in a container, adds a regression test to the project's own suite, and validates on fresh containers against seven criteria | a diff and a test. Nothing is applied to your checkout |
| report | Writes one advisory per reproduced root cause, an index and SARIF | `reports/<scan>/` |

Three things worth knowing before the first run:

- **A targeted scan** still parses the whole tree, so the call graph is
  complete; only the targeted files are briefed, annotated and hunted.
- **Vulnerability or bug** is decided by code and stated on the first
  line of each report. A report is a vulnerability only when input alone
  reaches the defect through the project's interface and nothing on
  record says otherwise. It is a bug, with the reasons listed, when the
  calling application has to cause it, an allocation has to fail, the
  reproducer reaches past the interface, only a resource is lost, or
  the project's own security policy says so.
- **Reproduction and patching need Docker and a validated build.** With
  `--no-build` or `--sandbox host` the scan stops being able to prove
  anything after discovery.

Plain output is one line per layer:

```
▶ discovery (budget 3600s)
✓ discovery: hunted 136 functions (136 core); … verified 60: 41 confirmed, 2 plausible, 17 rejected …
▶ reproduction (budget 4800s)
✓ reproduction: 3 cluster(s) reproduced of 3 attempted …

Scan completed: 7 layer(s) ran, 537 model call(s), 4800000 tokens.
```

### Sandbox

The build container starts from `sandbox.image`, gets a copy of the
project at `/work`, and has network access so the build agent can
install dependencies. Reproduction, patch and validation containers
start from the snapshot with the network off and their own memory, CPU
and process limits. Where the plain, uninstrumented build has a
directory of its own, they drop it: a reproducer linked against that
library would run code no patch rebuilds, so it is made and replayed
against the sanitized build only. The patch layer keeps it where the
project's suite runs only on the plain build. It measures the project's
lint in the same layout, so a lint that reads the plain build (a command
run in its directory, a linter given the compile database there) is
left out where the directory is dropped, and a note says so. Every
replay of a reproducer starts from an emptied reproducer directory
holding its own files. Your checkout is never modified.

Everything nGnomes creates carries the label `ngnomes=1`:

```sh
docker ps -a --filter label=ngnomes       # stray containers (there should be none)
docker image ls --filter label=ngnomes    # cached build environments
```

`--sandbox host` runs commands directly in your checkout. Use it only
for development on trees you trust.

## Terminal UI

```sh
ngnomes . --tui               # run a scan under the UI
ngnomes . --setup             # pick subtrees, a subsystem, hints, provider and model first
ngnomes inspect <scan-id> .   # open a finished scan
ngnomes watch <scan-id> .     # follow a running one
```

### Views

Switch with `1` to `8` or `Tab`.

| View | Shows | `Enter` loads |
|---|---|---|
| 1 Pipeline | each layer: status, budget, progress, model calls, tokens | |
| 2 Agents | every agent: layer, step, tool calls, tokens; its live transcript | |
| 3 Commands | every sandbox command: container, exit status, duration, output tail | the full output |
| 4 Model calls | tier, model, tokens, latency, a preview | the exact prompt and response |
| 5 Findings | candidates, clusters, reproducers, patches, reports as they are stored | the stored record |
| 6 Artifacts | everything in the evidence store | the content |
| 7 Events | the raw timeline | |
| 8 Config | every setting; `e` edits, `w` writes `.ngnomes/config.toml` | |

### Keys

| Key | Action |
|---|---|
| `j` `k`, arrows; `g` `G` | select a row; jump to the ends |
| `J` `K` | scroll the detail pane |
| `Enter`, `Esc` | load the evidence behind the row; clear it |
| `/` | filter the current view |
| `i` | post guidance to the selected agent, cluster or layer |
| `p` | pause: every agent holds before its next model call, spending nothing |
| `s` | skip the selected cluster |
| `c` | cancel gracefully |
| `r` | replay: `[` `]` step one event, `{` `}` a hundred, `<` `>` jump between layers; `r` returns to live |
| `q`, `Q` | quit (on a running scan the first `q` cancels); quit at once |

### Guidance

A note reaches an agent as a message labelled `[Operator guidance]` at
its next model turn. Scripts have the same channel: append lines to
`<data>/scans/<id>/guidance.txt`.

```
scan: the parser is the interesting part
layer:discovery: skip the test helpers
cluster:<uuid>: the length field is big-endian
agent:<uuid>: try the streaming interface
```

Every note is recorded as an event and listed in the advisory under
"Operator Guidance". Guidance informs the agents. It cannot mark
anything reproduced, accepted or confirmed.

## Configuration

Everything has a working default. Settings are read in this order, later
sources winning key by key:

1. built-in defaults
2. `~/.config/ngnomes/config.toml`
3. `<project>/.ngnomes/config.toml`
4. `--config <file>`
5. command-line flags

`ngnomes <dir> --print-config` shows the result. API keys are never
written to a config file; the config names the environment variable.

### Settings you are most likely to change

| Setting | Default | What it does |
|---|---|---|
| `llm.provider` | `openrouter` | which model service to use |
| `llm.tiers.cheap` / `main` / `strong` | per provider | the model for bulk work, for agents, and for planning and verification |
| `pipeline.max_parallel_agents` | `4` | agents at once within a layer |
| `pipeline.max_tokens_per_scan` | `20000000` | hard cap on fresh tokens: reproduction and patching stop cleanly at it and record what it stopped; the build, context and discovery layers fail there, and the scan with them (`0` = no cap) |
| `pipeline.budgets.*` | see below | seconds per layer (`0` = unbounded) |
| `context.skip_prefixes` | `[]` | paths that are not hunted, such as `["third_party/", "tests/"]` |
| `discovery.hunts` | `12` | investigations across functions, for the whole scan (a resumed scan runs what is left of them). Two in three start where the per-function passes raised most, the third where the facts' shape suggests. Each costs about what two or three verifications do; scale the number with what is scanned: 24 reached the functions of ten of fourteen known defects in eight files, and a full scan of a large tree can take a hundred |
| `discovery.hunt_dry_limit` | `12` | investigations end when this many in a row report nothing, so `hunts` can be set high and left to this to stop (0 = run the whole allowance) |
| `discovery.max_points_verified` | `60` | ceiling on verifier runs. Set it high to let the two yield floors decide when to stop: the summary says how many of the last verdicts still found a defect when a ceiling cut verification short. A fifth of it is kept for what is raised after the queue (variants, questions asked again) and goes back to the queue when unused |
| `discovery.challenges` | `10` | rejections given a second, independent look |
| `discovery.variants` | `6` | confirmed findings whose siblings are looked for, and investigations asked a second time |
| `reproduction.max_clusters` | `10` | root causes reproduced per scan, by priority |
| `reproduction.fuzz.enabled` | `false` | offer bounded libFuzzer campaigns to the candidates whose bytes decide and that a harness can reach through the project's interface (the summary counts those it cannot, and the types they need); the first scan of a project installs clang's runtime into the build image and makes a second sanitizer build. A scan whose facts were made before typedef names were recorded offers by class alone, and says so, until its context layer runs again |
| `patch.max_clusters` | `10` | reproduced root causes patched per scan |
| `guidelines.fetch_external` | `false` | also read the pages and specifications the tree links to (network) |
| `report.credit` | `""` | name credited as discoverer; the operator when empty |

### Every setting

<details>
<summary>The complete file, with the defaults</summary>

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
# main = "sonnet"               # function units, specialists, triage, reproducer and patch agents, report prose
# strong = "opus"               # subsystems, object lifespans, investigations, verifier, root-cause analysis, judge

[pipeline]
max_parallel_agents = 4
max_tokens_per_scan = 20000000  # fresh tokens per scan (prompt tokens served from the provider's cache are not counted); 0 = unlimited

[pipeline.budgets]              # seconds; 0 = unbounded
build = 1800
relationships = 3600            # the context layer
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
enabled = true                  # false = what --no-build does
max_attempts = 4                # validation runs the agent may spend
max_agent_steps = 60            # exploration steps
step_timeout_secs = 1200        # per build step
test_timeout_secs = 1800        # whole test-suite baseline run
build_dir = ".ngnomes/build"    # out-of-tree build dir, relative to the project
reuse_cached = true             # reuse a validated profile and image for the same key
subset_threshold_files = 2000   # above this, validate a subset build

[context]
annotate = "reachable"          # reachable (entry-reachable + subsystem cores) | all | none
max_functions_annotated = 3000
max_file_chars = 60000          # per-file briefing prompt cap
unit_context_chars = 40000      # function unit context (callees inlined to this budget)
callee_depth = 3
max_subsystems = 12
max_objects_narrated = 20
skip_prefixes = []              # not briefed, annotated or hunted
skip_excluded = true            # leave out definitions the build's configuration removes (needs the clang pass)
clang = true                    # run clang in the build image, if installed there, to complete the call graph
clang_timeout_secs = 600
roles = true                    # work out the project's own allocators and release functions
only_functions = []             # annotate and hunt only functions with these names; for a cheap look at a few

[discovery]
hunts = 12                      # investigations: strong-tier agents that each take one question across functions (0 = none)
hunt_max_steps = 30             # tool-calling steps per investigation
hunt_dry_limit = 12             # stop investigating after this many in a row found nothing (0 = never)
callee_targets = false          # ask next about each callee a decision's rules name, as a decision of its own (off until a bench run shows it pays, and its names test, fitted to one project's words, is replaced)
specialists = true              # CWE-family prompts where signals flag a family
specialists_everywhere = false  # false = every specialist but the logic one runs only where data from outside is in play
ensemble = 1                    # 2 = run the generalist twice and keep the union
logic = true                    # hunt security decisions that do not hold; confirmed only against a quoted rule
rules = true                    # collect what the project's documents require and check the functions each rule governs
rules_max_documents = 30
rules_max_chunks = 40           # passages sent to the model
rules_max_checks = 120          # functions checked against their rules
rule_urls = []                  # specifications to read beyond those the tree links to (needs guidelines.fetch_external)
history = true                  # learn patterns from the project's past fixes (git, in the build image) and hunt their variants
history_max_fixes = 40          # fixing commits read, newest first
history_max_sites = 12          # functions hunted per pattern
history_test = true             # test each pattern on its own commit; drop one that cannot tell the fixed code from the unfixed
field_flows = true              # show each function who writes the fields it reads
definitions = true              # and the definitions of the constants and macros it uses
arm_differences = false         # and the calls one arm of a dispatch makes under a test of a member that a sibling arm makes without one (off until a bench run shows it helps)
triage = true                   # one main-tier call per function re-ranks its points before any verifier runs
triage_min_score = 0.1          # generator score below which a point is not triaged
min_score_to_verify = 0.3
max_points_verified = 60        # ceiling on strong-tier verifications per scan
verify_token_budget = 0         # tokens verification may spend (0 = no budget of its own)
verify_min_yield = 0.08         # stop when fewer than this share of the last verify_yield_window verdicts found a defect
verify_min_worth = 0.03         # and when those verdicts were worth less than this on average (1 = a memory or boundary
                                # defect that input alone triggers; 0.1 = a leak the application has to cause; 0 = off)
verify_yield_window = 40
verifier_max_steps = 16
variants = 6                    # confirmed findings generalised and looked for elsewhere; investigations asked again (0 = none)
challenges = 10                 # rejections given a second look: the ones with the most at stake (0 = none)
max_functions = 2000
corpus_examples = 3

[reproduction]
# model = "..."                 # one model for every call of this layer, whatever the tier
max_clusters = 10               # root-cause clusters reproduced per scan, priority order
include_plausible = true        # after every confirmed candidate
include_misuse = false          # also reproduce what only a misuse of the interface reaches
only_functions = []             # reproduce only what was upheld in these functions (empty = everything), and a stored cluster that concluded nothing with a member here, under its own representative if the intake takes that one in
retry_refused = false           # on a resume, make again the clusters the provider's safeguards refused
max_iterations = 5              # agent episodes per cluster
step_schedule = [8, 12, 16, 20, 24]   # tool-calling steps per episode
give_up_after_unreached = 2     # iterations without file-level reachability before giving up
run_timeout_secs = 60           # one execution of a reproducer; a hang is placed by the stacks taken at this limit (gdb, installed by code); below 10 s the debugger must see its first stop within a quarter second, which its first reading of a large program's symbols can exceed
compile_timeout_secs = 600
repeat_runs = 3                 # executions for temporal and resource families until the predicted report shows
tsan_repeat_runs = 20
coverage = true                 # --coverage in the sanitizer build; gcov reachability after runs
observe = true                  # look for predicted states where no sanitizer fires (gdb observer, loopback peer)
sanitizer_build_timeout_secs = 1200
sanitizer_max_agent_steps = 30  # repair agent when the derived sanitizer build fails
memory = "1g"                   # reproduction container limits
cpus = 1.0
pids_limit = 256
max_tokens_per_cluster = 1500000

[reproduction.fuzz]
enabled = false                 # offer fuzz_reproducer to the candidates it fits; off: no campaign, tool, prompt text, toolchain install or fuzzing image
campaign_secs = 120             # one campaign, when the agent does not ask for a length
max_campaign_secs = 600         # the longest campaign the agent may ask for (at most 600)
max_secs_per_cluster = 600      # a cluster's builds, campaigns, coverage passes and minimizations together
input_timeout_secs = 10         # an input that runs longer ends the campaign as a hang
max_len = 4096                  # largest input when the agent does not ask (at most 65536)
minimize_secs = 60              # shrinking a crashing input (0 = keep it as found)
memory = "2g"                   # the fuzzing container's limit; libFuzzer's is this less 512 MB
parallel = 2                    # campaigns running at once across the layer
seed = 0                        # libFuzzer's random seed; 0 = drawn per campaign, recorded either way

[patch]
# model = "..."                 # one model for every call of this layer, whatever the tier
max_clusters = 10               # reproduced clusters patched per scan
patch_unreproduced = false      # confirmed-but-unreproduced clusters are skipped
max_iterations = 4
step_schedule = [14, 18, 22, 26]
rca_max_steps = 14              # root-cause analysis agent
semantics_max_steps = 20
tests_max_steps = 40            # test-conventions agent, once per tree
judge = true                    # strong-tier reviewer; can only reject
require_regression_test_with_framework = true # in the project's suite when its conventions are known
resolve_collisions = true       # rewrite a patch whose new file names another patch of the scan uses
build_timeout_secs = 1200
memory = "4g"                   # patch containers (builds)
cpus = 2.0
pids_limit = 1024
max_tokens_per_cluster = 2000000

[report]
max_reports = 20
max_description_words = 300
check_upstream = false          # query GitHub issues / NVD by function name (network)
disclosure_days = 90            # planned public disclosure date in the timeline
credit = ""                     # name credited as discoverer; the operator when empty
sarif = true

[guidelines]
enabled = true                  # mine what the project's documents ask of changes and reports
fetch_external = false          # also read pages the tree links to (https, network)
urls = []                       # further pages the agent may read, such as the project's style guide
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

</details>

## Providers and API keys

Pick a provider and nGnomes knows its endpoint, key variable and default
model. Every agent drives the model through tools, so the model must
support tool calling; all the defaults do.

| Provider | Key variable | Default model | Notes |
|---|---|---|---|
| `openrouter` | `OPENROUTER_API_KEY` | `anthropic/claude-sonnet-4.5` | one key, every model |
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-5-5` | native tool use |
| `claude-code` | none | `sonnet` | drives the installed Claude Code CLI on your own login |
| `openai` | `OPENAI_API_KEY` | `gpt-5` | |
| `google` | `GEMINI_API_KEY` | `gemini-2.5-pro` | AI Studio key |
| `groq` | `GROQ_API_KEY` | `llama-3.3-70b-versatile` | |
| `deepseek` | `DEEPSEEK_API_KEY` | `deepseek-chat` | |
| `ollama` | none | `qwen2.5-coder:14b` | local server at `localhost:11434` |
| `custom` | `LLM_API_KEY` | set `model` | any OpenAI-compatible server; set `base_url` |

```sh
export ANTHROPIC_API_KEY=sk-ant-...
ngnomes . --provider anthropic
ngnomes . --provider anthropic --api-key-file ~/.config/ngnomes/anthropic.key   # or from a file
```

Without a key, the model-free parts still run and the agent-driven
layers fail with a clear message.

### Using Claude Code as the model

If Claude Code is installed and logged in, `--provider claude-code`
drives it headlessly on your subscription:

```sh
ngnomes . --provider claude-code              # model alias: sonnet
ngnomes . --provider claude-code --model opus
```

- Claude Code's own tools are switched off. It cannot run commands or
  edit files on your machine; only nGnomes' tools run, in the sandbox.
- Every turn is a validated structured object, not parsed prose. A turn
  may call up to eight tools, run in order, as an API turn can. Calls
  past the eighth do not run, and the next turn tells the model which.
- Conversations resume by session, so each turn sends only the new tool
  results and the rest comes from the prompt cache.
- `NGNOMES_CLAUDE_BIN` (or `llm.base_url`) points at a specific `claude`
  binary.

Usage counts against your Claude plan. When a window's allowance runs
out, nGnomes holds every call to that model, probes once every
`llm.usage_limit_probe_secs`, and continues where it was when a call
goes through. The limits are per model, so a cap on the strong tier
leaves the others working. Held time does not count against layer
budgets. Whether your plan permits driving Claude Code from another
program is governed by Anthropic's terms for that plan.

### When the provider refuses a reproduction

A provider's safeguards may refuse some reproduction transcripts. The
refused attempt is followed by one on the strong tier, and a second
refusal ends the cluster. Its record says *refused*: nothing was
concluded about the candidate, so it is not counted as not reproduced.
The layer's summary says how many clusters were refused, and `INDEX.md`
lists them with their last reproducer files. A resumed scan leaves them
as they are, since with the same access they would most likely be
refused again, sometimes after a million tokens. Once the access has
changed, see what would be made again, then make it:

```sh
printf '[reproduction]\nretry_refused = true\n' > retry.toml
cargo run -p ngnomes-repro --example refused -- <data-dir> <scan-id> retry.toml
ngnomes . --resume <scan-id> --config retry.toml --only reproduction --only patch --only report
```

The example reads the configuration as the resume will, so it says what
that resume would make of each refused cluster. A cluster is made again
as it was stored, under its representative, when the intake takes that
candidate in and any of its members is in the run's intake, and its new
record takes the refused one's place. One none of whose members is in
the intake, because `reproduction.only_functions` names none of their
functions, say, is left as it is, and the layer's summary counts it.
One whose candidate the intake no longer takes in, rejected since or a
misuse the run leaves out, is not made again, and the summary counts
it; `INDEX.md` no longer lists it as refused. The layer reproduces the
first `reproduction.max_clusters` clusters, so a cluster made again may
fall beyond them this time, and the example says when. The same holds
for a cluster the model cut short, and for one a stopped run never
reached: a resume makes it as it was stored and clusters only what no
stored cluster it makes holds. Where an earlier version stored a cluster
again under the same representative, the representative is reproduced
once, in one of them, and its new record takes the place of each refused
one.

A cancel, `Ctrl-C` or the UI's `c`, stops each cluster at once, before
any confirmation run, and leaves it without a record, and so does the
layer's deadline, met at the start of an attempt. A resume makes those
clusters again when it runs the reproduction layer again. A plain
`--resume` does after a cancel, which leaves the layer unfinished, or
after the layer ran out of its time. A layer that met its deadline and
then finished has succeeded, and a resume skips a layer that succeeded:
make those clusters with `--resume <scan-id> --only reproduction`, as
the layer's summary says. Skipping one cluster (`s`) ends it at the
start of its next attempt with a record that stands, even where the
deadline has come too.

## Output

Everything a scan produces lives under the data directory, by default
`<project>/.ngnomes`, which carries its own `.gitignore`. Delete it to
forget everything; delete `profiles/` to make the build layer learn the
build again.

| Path | Contents |
|---|---|
| `scans/<id>/run.json` | the audit record: scope, operator, status, per-layer outcomes and tokens |
| `scans/<id>/*.jsonl` | facts, units, candidates (by priority), clusters, reproducers, patches, reports |
| `scans/<id>/events.jsonl` | one line per model call, agent step, tool call, command, artifact and finding |
| `scans/<id>/artifacts/` | content-addressed evidence: prompts, responses, command outputs, reproducer sources, coverage, diffs (gzip where large; secrets redacted) |
| `reports/<scan>/INDEX.md` | the overview: vulnerabilities, bugs, unverified candidates, clusters the provider's safeguards refused to reproduce, and what was set aside on purpose (documented behaviour, with the signal where a reproduction showed it, since it never gets an advisory; misuse of the interface) |
| `reports/<scan>/findings.sarif` | one result per report, for tooling |
| `reports/<scan>/ngnomes-<scan8>-<n>-<function>/` | `REPORT.md`, `report.json`, `reproducer/`, `evidence/`, and `fix.patch` and `tests/` when the patch was accepted |
| `scans/<id>/reproducers.jsonl` `fuzz[]` | with fuzzing on, every campaign a cluster ran: its harness, build, bounds and seed, executions and coverage, how far it got in the candidate's function, how it ended, and what it found (without the input's bytes unless it was replayed; where no sanitizer reported, the frames of libFuzzer's own stack). A run that replays a campaign's input names it in `campaign`, and `capped_allocation` holds a request its allocation cap refused, which makes the record one that injects an allocation failure; the record's `tokens` and `wall_secs` say what the cluster cost, and the layer's summary what fuzzing's setup cost |
| `profiles/` | validated build profiles with their snapshot image tags |
| `cache/` | caches shared by scans: briefings, function units, conventions, fix patterns, rules |

To read a stored prompt or response: `gunzip -c .ngnomes/scans/<id>/artifacts/<artifact-id>`.

### Reading a report

Each `REPORT.md` is a draft for your review before anything is sent. It
has a fixed layout: Description, Severity, Timeline, Affected Products,
Proof of Concept, Remediation, Possibly Already Known, Credits,
References.

- The **first line** says vulnerability or bug, with the reasons for a
  bug.
- The **severity** is a triage rating computed from the observed signal,
  reachability and reproducibility. It is not a CVSS score, and a bug is
  never rated above Medium.
- The **evidence level** says whether the finding was reproduced and
  whether the patch was validated.
- The **reproducer directory** holds the exact build and run commands
  that produced the signal, so a maintainer can reproduce it without
  nGnomes.
- A proof of concept that says its **files and commands do not rebuild
  the reproducer on their own** was matched once and could not be
  confirmed: run from the record alone, in an emptied directory, its
  build or its run failed, so the run that showed the signal executed
  something the recorded files did not make (a binary an earlier build of
  the session left behind, or a file a command wrote). The signal itself
  was not tried again, so the report does not call it flaky and its
  severity is not lowered for it; the patch layer and the upstream check
  cannot replay it and read it as could not run. Before you rely on it or
  send it, build and run it by hand from `reproducer/` against the
  sanitized build. If it fires, the report stands as written; if it does
  not build, the agent's steps are in the scan's transcripts (the
  artifacts of kind `transcript` its `artifacts.jsonl` lists), and the
  defect is not shown until a reproducer that rebuilds from its own files
  fires.
- A reproducer that replays an input a **fuzzing campaign** found says
  so in the proof of concept, in a paragraph written by code: the
  harness, how long the campaign ran, the input's size, and what the
  replay main does. Its run is shown with the allocator options it ran
  with inside the harness, which a shell outside it does not have
  (`ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256`).
  Its directory holds the harness, `ngnomes_replay.c`, the input as the
  hex file the replay reads (`crash-<sha12>.hex`) and as raw bytes
  (`crash-<sha12>.bin`).

## Publishing branches and drafts

`ngnomes publish` prepares what you would send upstream. It never runs
on its own and pushes nothing unless you ask.

```sh
ngnomes publish SCAN_ID .                 # branches and drafts, locally
ngnomes publish SCAN_ID . --draft both    # pull-request and issue drafts
ngnomes publish SCAN_ID . --advisory 7    # one advisory only
ngnomes publish SCAN_ID . --push          # then push to your fork (asks first)
```

What it does:

1. Clones your checkout's history into `.ngnomes/publish/<scan>/repo`.
   Your checkout is not touched.
2. For every advisory with an accepted patch, makes a branch at the
   scanned commit with the fix and its tests in one commit.
3. Writes `PLAN.md`, and per advisory `PR.md` and/or `ISSUE.md`,
   `COMMIT_MSG` and `NOTES.md` (the project's own rules to check the
   draft against).

Read the drafts before sending them. Several projects require that a
report is written in your own words and that AI use is disclosed.

Advisories rated at or above `publish.withhold_severity` get no branch
and are never pushed, because a fork of a public project is public. Send
those through the project's private security channel.

`--push` pushes the branches to `publish.remote` or, when that is empty,
to a fork of `origin` made with `gh` or `glab`. It prints the address at
which each request can be opened. Opening it is yours to do.

## Benchmarks and debugging

None of these is part of `cargo test`: they are slow and most call a
model.

| Script | What it measures | Needs |
|---|---|---|
| `scripts/setbench.sh` | **Several known defects in one scan, nothing naming a function**: how far the scan got with each, what else it reported, what it cost. The measurement a change is judged by | a model; Docker beyond discovery |
| `scripts/bench.sh` | One known defect, given its function: is it found on the commit before the fix, and is the fixed commit left alone. Cheap; a diagnostic | a model |
| `scripts/selfbench.sh REPO` | Writes bench cases from a checkout's own recent fixing commits | git |
| `scripts/cvebench.sh RECORDS.json` | Writes bench cases from published records (a CVE list with fixing commits), each dated by its fix | git |
| `scripts/reprobench.sh` | Single cases through build and reproduction: did a reproducer fire, by which signal, and what reproducing it cost, in its clusters and in the layer as a whole (fuzzing's setup is the layer's, once); a case the provider's safeguards refused, or the model cut short, is listed apart. `--fuzz on` against `--fuzz off`, the model pinned, on cases of byte parsers, is a dev check of what campaigns do and cost, the layer's cost read beside the clusters'; whether fuzzing stays is decided on capstone's set (cases from its own fix history, `selfbench.sh`), which is held out for every layer, with `stagebench.sh` on one base: a configuration with `reproduction.fuzz.enabled = true` against the same without, four repeats an arm, compared by `compare.py --factor config.reproduction.fuzz.enabled` | Docker, a model |
| `scripts/trials.sh` | The build layer on four real projects | Docker, a model |

```sh
scripts/selfbench.sh ~/src/someproject -n 12                                    # cases from a project's own fixes
scripts/cvebench.sh records.json -o bench/known.json                            # cases from published records
scripts/setbench.sh --generate --dev curl,openssl --dev discovery=libxi --dev reproduction=libxi --per-project 2   # scan sets, by code
NGNOMES_PROVIDER=claude-code scripts/setbench.sh --split held-out --grade --cutoff 2026-06-30
NGNOMES_PROVIDER=claude-code scripts/bench.sh --file bench/known.json --cases curl-cve-2026-80255 --functions --grade --versions vulnerable
```

`bench/known.json` (261 cases in nine projects, one per fixing commit,
from the 269 published records of defects another audit found) and
`bench/sets.json` (13 scan sets made from them, 121 defects) are in the
repository ([Evaluation](evaluation.md#replicating-published-findings)).
`bench/sets-history.json` is made from `bench/cases-history.json`, which
is in the repository too (`setbench.sh --generate --cases
bench/cases-history.json --dev libxi --per-project 2 --unique-against
bench/sets.json -o bench/sets-history.json`).

**Scan sets.** A set is a tree and some of its files in which several
known defects stand together: the tree before one case's fix at which
the most cases' fixes still apply, and the files those cases name,
within a size bound. Code makes the sets and records where each fix
lands (function, lines). A whole project is `dev` or `held-out` for each
layer (`splits`): `--dev p,q` names the projects that are dev data for
every layer, the ones the tool was tuned on; `--dev reproduction=p`
names one that is dev data for one layer, because its scans were read to
change that layer (discovery, reproduction or patch; patch follows
reproduction unless named). A sets file written again keeps the projects
it held as dev data, since what was read cannot be unread, and says
which it kept. A case is a defect of a set's tree when code finds the
tree holds what its fix was written for: the fix is not in the tree's
history, it applies to the tree (a merge that changes nothing finds it
there under another commit), it does not name, as the commit it fixes
(`Fixes:`), one the tree does not hold, and every name its added code
takes from the code it was written on is in the tree or written by an
earlier fix of the project (a name the fix declares itself, a word of a
comment and a name the C library defines are taken from nowhere; a
name is the fix's own only where C declares one: a declaration, a
parameter list, the first clause of a `for`, a struct's member, an
enum's constant, a label or a macro, so a product among a call's
arguments, in a condition or in a compound literal declares nothing). A fix that uses what an earlier fix wrote
(a variable it declared) is `stacked` on it, even where its text applies
alone; one whose names no earlier fix writes was written for code the
tree does not have, and is left out, named with why in the set
(`not_in_tree`). Fixes are taken in the order they were written: after
every fix they descend from, by commit time otherwise, so a series
committed in one second keeps its order. Records that name one fixing
commit are one case (`also`). A place is read in every scanned file the
fix changes, and lines put just above a function's first line or below
its last are not that function's. A set's id is its project and commit;
`--unique-against` names another sets file whose ids it must not reuse
for other files (a hash of its files is then added). A project made dev data by hand changes in both places,
the file's `dev_by_layer` and its sets' `splits`: a set whose splits
disagree with the lists is refused. [Evaluation](evaluation.md#held-out-per-layer)
says which projects are held out for which layer.

| Option of `setbench.sh` | Meaning |
|---|---|
| `--generate` | write the sets and run nothing; with `--cases`, `--dev [LAYER=]p,q` (repeatable), `--projects`, `--per-project`, `--max-files`, `--max-kib`, `--min-cases`, `--unique-against <sets.json>` (repeatable), `-o` |
| `--file <sets.json>`, `--sets id,id`, `--split dev\|held-out` | which sets to scan. `--split` takes the split of the layer `--layer discovery\|reproduction\|patch` names (discovery unless given): judge a change to reproduction with `--split held-out --layer reproduction` |
| `--unreviewed` | run although the code that decides the score changed since its review, or changes during the run (below); the run's output says so. Without it such a run is refused before anything is built, and a step that would read code changed during the run is refused |
| `--until discovery\|reproduction\|patch` | the last layer run. `discovery` (default) needs no Docker. Beyond it the scan runs to the end of discovery, is scored, and is resumed with reproduction limited to the functions the set's fixes change and those of the points upheld at a fix (`reproduction.only_functions`). The scoreboard credits a reproducer only to those points, so a reproducer for anything else cannot change it; `--reproduce-all` runs the scan in one step and reproduces everything it upheld |
| `--control` | also scan each set's control, the same tree with the set's fixes in (below) |
| `--grade` | a model compares the points with each fix's diff, beside the code's reading |
| `--cutoff YYYY-MM-DD` | report apart the defects fixed after this day, which a model trained before it cannot have read |
| `--score SCAN_DIR --sets ID` | score a scan that exists; nothing is scanned. A scan that did not complete is scored as it stands and labelled with how it ended |
| `--hunts N`, `--max-verified N`, `--challenges N` | the scan's budgets |

**The control.** A set's control is its tree with the set's fixes put
in, oldest first, each commit once. A fix that applies only on top of
earlier fixes of the project goes in on what it was written on: the
commits its case lists as `on`, which are those beneath it that change
one of its files and, in turn, those that change a file one of these
changes, since a commit a fix was written on may itself apply only on
what it was written on. They need not be cases of any set, so a control
can hold fixes the scoreboard does not count. `ffmpeg-b3f35ef8e5`'s
holds four, 50e9ef29be, f58a677654, eac2bedcf6 and 838c660bb3, fixes no
case of the set names. The set's fix of CVE-2026-125251 (053660fdb0, in
`vvc/refs.c`) was written on 838c660bb3, which changes eight files,
`refs.c` and `vp9.c` of the set among them, and `hwaccel_internal.h`,
which eac2bedcf6 changes, and `mjpegdec.c`, which f58a677654 and
50e9ef29be change; the series was committed in one second, and goes in
in the order it was written, beside the set's own a13e27336a and
bcce323201, which 053660fdb0 was written on too. That fix would also go in on the set's
earlier fixes alone, so there the rule changes only what else the
control holds: its `refs.c` and `vp9.c` carry 838c660bb3's changes
beside the set's, and the defect that commit fixes is gone from the
control as well. `upstream_check` puts the fix on the same commits and
credits it with nothing they silence alone. A fix that does not apply on
what it was written on goes in on the tree as it is; a case whose fix
does not go in at all is left out of the control's scoreboard and named.

The scoreboard gives, per known defect, the last stage the scan reached:

| Stage | Decided by |
|---|---|
| never raised, not verified, rejected | the points in the functions the fix changes, and their verdicts. A placeholder verdict (the verifier ran out of steps or answered in prose: no evidence) is no verdict, and a point found by execution there (a signal a reproducer ran into, which no hunter raised and no verifier upheld) decides none of these stages nor `elsewhere`, and is counted apart |
| elsewhere | a point there was upheld, but none quotes code within three lines of a line the fix changes (spaces aside, and the escapes of a string where that leaves the line unique in its function; a line is quoted only where it stands whole by the quote's tokens, never inside a token; a line that is the whole-token head or tail of another line of its function, such as one half of a statement written over two lines, is read as quoted too) |
| at the fix | an upheld point quotes such code: its evidence names the function (`NAME:`, or the name and a qualifier before the colon, `NAME (file.c:12):`) and holds one of its lines. A statement about place: two defects in the same lines are not told apart |
| reproduced | a reproducer matched for a point at the fix |
| **silenced** | a reproducer of one of the defect's own points (at the fix, or in a function the fix changes) that still fires on the tree as scanned stops firing when the upstream fix is put into the tree and the tree rebuilt in the sandbox. This is the stage that says "found": the reproduced defect is the one the fix removes. It does not need a point at the fix: one filed in the fixed function and upheld by a verifier can be silenced. A point found by execution cannot: its record keeps only the run it was found in, made for another point's prediction, and the check replays a reproducer only by a run of its own that matched |
| patched | a patch the patch layer accepted (every criterion of its validation, the judge's included) exists for the cluster of such a silenced reproducer. Without a check there is no `patched`: a patch for the cluster of a reproducer at the fix that no check ran with the fix is counted apart, as not checked |

The check replays a reproducer as the reproduction layer made it: in a
network-less container of the variant image, with the reproduction
layer's limits, from an emptied reproducer directory holding the
record's own files alone (so a record whose build makes nothing runs
nothing, never another cluster's binary), with as many executions as
its match needed, and without the plain build where that has a
directory of its own (a reproducer linked against the uninstrumented
library fires on unchanged code under any fix, and does not build
there). Each is replayed three times: on the tree as scanned it fires
only if it fires every time, and is intermittent otherwise; with a fix
in, a silent one is replayed until it fires or has been silent three
times. A record the reproduction layer found did not repeat (flaky) is
intermittent without a run, and one whose files and commands do not
rebuild its reproducer (`not_self_contained`) could not run, without a
run. A stacked fix is read with its base in: a
reproducer counts for it only when it still fires with the earlier
fixes in, one silent then is theirs (`earlier`), one that could not run
then says nothing, and a base that does not apply or build leaves the
case unchecked; the record holds what the base did. The check refuses
a tree other than the one the scan read: its recorded root, the sources
its inventory lists, and what the tree holds, by the digest the
inventory recorded of every file of the tree a container receives
(ignored and hidden ones included, `.git`, the data directory and the
project's `.ngnomes` aside),
whatever the scan targeted (the facts were read from all of them, and
each container copies the whole tree; an edit that keeps a file's size,
as a fix's often does, is seen, and so is a file added or gone); in a
scan whose inventory recorded the digests of its C and C++ sources
alone, in part, by those; or, in a scan
whose inventory was written before those were kept, in part: by the
bodies and signatures of the functions its facts recorded, the sizes of
the sources it lists, and the whole content of every file a record of
the scan holds a digest of (the sources and build files its inventory
lists, by the tree hash the patch layer's records were cached by, and
each briefed file). What lies between the functions of the other files,
a header's macros among them, is not compared. It says which on its
first line, and the record says it too (`tree`, with `whole` false for a
comparison in part); it refuses a scan with neither digests nor facts,
and one none of whose records holds a whole file's digest. It refuses a
sandbox whose containers are the checkout itself (`sandbox.mount =
"bind"`, the host backend): each fix would stay in the checkout for the
fixes after it. It writes its record after
the control and after each fix (`complete` once all are read), and
records a fix whose check failed in the sandbox as unchecked, with the
error, and goes on.

The check is read reproducer by reproducer, of those it runs again: a
matched reproducer one of whose runs matched the prediction, as the
check takes them. A record promoted from a signal is never one (its
run was made for another point), so it neither can be silenced nor
leaves anything unchecked. A reproducer the check did not run on the
tree as scanned, one that could not run or was intermittent there, one
it could not run with a fix in (it did not build, the build with the fix
failed, it ran out of time, it did not end on its own: its own `timeout`
or a signal no report names ended it, or it left no exit status; or the
base beneath a stacked fix kept it from running), and every
reproducer of a fix it did not run (`checked: false`, whatever the
control said of it) is unchecked; one that is silent with a stacked
fix's earlier fixes alone is theirs, and neither still fires nor is
silenced. A defect the check could not speak for (no reproducer of its
own silenced, and one left unchecked) has no `still_fires`, and the
recall line counts it apart; a defect with no reproducer of its own the
check runs has nothing a check could silence. A check that could run
none of the scan's reproducers on the tree as scanned is read as no
check, and so is one none of them fired for there (it then runs no fix
with them, whatever made them silent). The line under the scoreboard
says how many of the matched reproducers the check can run, and how
many it ran.

A defect in code the scan's build does not compile (its compile
database names no file of the functions the fix changes, or the
preprocessor leaves them out: a platform's file, an optional library's)
is marked "not in the scan's build" and named under the scoreboard: it
can be raised and never reproduced.

A defect whose point at the fix sits in a cluster the provider's
safeguards refused to reproduce keeps the stage it reached and is
marked "refused by the provider"; such defects are counted beside the
others, and so are the scan's refused clusters.

Below the cases it prints what else the scan upheld (points at no known
fix: a point whose reproducer a known fix silenced is credited to that
defect, wherever it was filed) and the tokens and other upheld points
per defect reached, so a change that finds more by reporting more shows
as that. `at the fix` is counted the same way in every line (by class,
by half, before and after the cutoff). A summary of records some of
which were checked against the fixes and some not counts silenced and
patched over the checked records' defects alone, names the others, and
reads each record's cost by its own measure: per defect silenced over
the checked records, per defect at its fix over the rest, each apart. A scan of the run that failed,
was cancelled or stopped before its last layer is neither checked nor
scored, and the summary of several records leaves out, by name, any
whose scan did not complete (its defects would read as missed and its
tokens as spent on them), and passes over, by name, a file that is no
scored record. A scan whose reproduction left clusters untried, cut
short or stopped before they concluded is said to be so under its
scoreboard, and its record says how its reproduction ended
(`reproduction`), which a comparison reads; one whose patch layer left
clusters untried or cut short is said to be so apart (`patch`: they
read as not patched, and its reproduction may have tried every
cluster). A stored cluster with no
record of its own each of whose candidates a cluster stored after it, or
one with its representative's record, holds was made again
(`made_again`), and is no cluster to do. An earlier version's resumed
reproduction clustered again, under new ids, the candidates of clusters
no attempt was made for, and left those clusters stored, untried (the
stored libXi scan holds 32); a resume now makes such a cluster as it was
stored, under its own id, and a stored cluster whose representative
another cluster made reproduces goes with that one. The scoreboard
counts both alike.

Beside recall by execution (how many known defects a reproducer of the
scan stopped reproducing under their fix) it prints a proxy for
precision by execution: for the points upheld at no known fix, how many
were reproduced by a reproducer of their own (and with which signals),
how many were themselves found by execution while another point was
reproduced (promoted signals, which no verifier upheld), how many only
through their cluster (a record made for another member or the
representative), refused by the provider, cut short by the model,
stopped before they concluded (by the scan's token budget or the
operator's skip), never reaching their file (non-viable), tried without
a match, never tried,
a misuse of the interface no documentation describes that the intake
left out (misuse only: it takes one only with
`reproduction.include_misuse`, so `--reproduce-all` would not try it
either), and documented behaviour (a misuse of the interface its
documentation describes, which reproduction never takes). A run limited to what the
scoreboard credits tries few of them; run with `--reproduce-all` when
the proxy is what you want to read. A check record that ran none of the
scan's matched reproducers, made before a resume replaced them, is read
as no check. The record `--json` writes carries the proxy per point
(`other_upheld`), the count of those found by execution, how it was
scored (`window`, and `checked_sha256`, the hash of the check record it
read), the digest of the measurement code that scored it (`measured`)
and whether its review held then (`reviewed`, and on what that rests,
`review`): a run's own score is handed the run's record of its gate
(`--gate RUN.measured`), whose verdict holds the upstream check and the
sets file to the review besides the code; scored without one, it is the
listed code's status alone. The by-half line reads each stage with the
split of the layer that decides it. For a reader to
judge those points, `setbench.sh` writes them beside each record as
`<run>-<set>.queue.jsonl`; for a stored scan:

```sh
python3 -I scripts/setscore.py bench/sets.json SET SCAN_DIR SRC_REPO --quiet --review-queue queue.jsonl
python3 -I scripts/ledger.py add --from queue.jsonl 4a1f --judge operator --outcome not-a-defect --note "the length is checked by every caller"
python3 -I scripts/ledger.py add --project P --file F --function NAME --family FAMILY --title TEXT --judge maintainer --outcome intended --link URL
python3 -I scripts/ledger.py match SCAN_DIR PROJECT      # the entries a scan's upheld points meet
```

The queue holds each point's place, claim, class, verdict, who decides
its trigger, the lines its verdict quotes and how its reproduction
ended. `bench/ledger.json` keeps the judgments: a reader's (`operator`)
or the project's (`maintainer`), each `real`, `not-a-defect`,
`intended`, `duplicate` or `unknown`, with a link or a note and the day.
Where it holds judgments of the set's project, the scoreboard lists
beside the proxy the points that stand where a judged point stood (same file,
function and class). A match says that place was judged before; it
never decides anything about the new point. A ledger that cannot be read
(a merge left its markers in it, say) is named beside the proxy and
stops nothing.

**The code that decides a score is reviewed before a run.**
`bench/measured.json` lists the paths whose code or data decides what a
run shows (the scripts, `pin.sh` among them, and the sets and case
files) and names the upstream check (`check`), whose code is every file
it is built from: its example, its crate and every crate of the
workspace that one depends on, each crate's manifest and everything
under its `src/`, and the workspace's manifest and lock file, so that no
file a replay goes through can be left off a list. The review records
the digest of both, and the first holds the list itself, its paths and
the check it names (all but its comment and the marker): a list that
names no check, or another one, is not the list reviewed. A run of `setbench.sh` starts only while the listed
paths are as reviewed, and otherwise stops before it builds or scans
anything, naming what changed since the reviewed commit; `--generate`
and `--score` are never stopped, and `--score` says under its scoreboard
whether the code that scored it is as reviewed. The review holds for a
run only when it holds for what else the run is given that decides a
score: the sets file it reads, which must be a listed path or hold the
contents of one at the reviewed commit, and, beyond discovery, the
upstream check: a pinned one, whose `pin.json` must name a commit whose
check code is the code the review read, with none of it changed in the
tree it was built from (an unpinned check given by path is not as
reviewed), or the check's code in this checkout, for the one
`setbench.sh` builds here, and that binary by its hash once it is built
(a check built again in the target directory during the run is a change
of it). A run that stops at discovery runs no check,
so the pipeline it measures may change without a review of its own; a
comparison that changes the pipeline beyond discovery gives both arms
the check pinned at the reviewed commit. The run then reads that code as it started on it: before each
set's scan and control, the limit on its reproduction, the upstream
check and the score it checks the code, the sets file and the check
binary again, and a step that would read them changed is refused (the
stored scan stays, to be scored with `--score` or resumed by hand once
the change is read). With `--unreviewed` those steps go ahead and say
so. With no list of measured paths to read, no run starts, unreviewed
or not. What the guard said is kept as `<run>.measured` beside the
run's records and printed at the start of the run and again under its
scoreboard, with whether the code at the end was the code the run
started on. The staged bench below is held to the same review:
`stagebench.sh` asks once its plan is made and before its first repeat,
with its check and its sets file, asks again before each repeat, each
upstream check and each score, keeps `<label>.measured`, and takes
`--unreviewed` too. Each record a run scores carries its gate's verdict,
and a comparison refuses a record held to no review unless told: not by
its run's gate, nor, against the checkout's review, by the code that
scored it, the check its manifest names (by its pin) and the sets file
it read. A record whose gate said why it was not held in a way no later
review answers (code changed during the run, which the steps before the
score read as it was; a sets file or a check record the gate did not
hold; a gate record that could not be read) is not held by the
checkout's review either. A record scored by hand (`--score`, or `setscore.py` itself)
has no gate's verdict, so its check is held by its manifest's pin; pass
the run's `<run>.measured` with `--gate` to score it as the run would.

```sh
python3 -I scripts/measured.py status                                   # as reviewed, or what changed since
python3 -I scripts/measured.py mark --note "read the scoreboard's diff"  # after reading every change, committed
```

`mark` records a review of a commit, so it refuses while a listed path,
the list, or a file of the check's code differs from HEAD, and `status`
holds a review only while
its commit holds the contents it names; run `mark` after reading the
changes, never to let a run start. `python3 -I scripts/test_measured.py`
tests the guard, the per-layer splits and the ledger (also run by
`cargo test`).

The scripts behind it have tests of their own, on small trees made in a
temporary directory with no model: `python3 -I scripts/test_setbench.py`
(also run by `cargo test`).

**Comparing two ways of running.** Two runs of one binary on one input
differ, since a model samples, and a run that changed the binary, the
model and the configuration at once credits none of them. A change is
credited when the runs compared differ in that change alone, each side
was run several times, and the difference is larger than what runs of
one way of running show among themselves. Four scripts make it so:

| Script | Does |
|---|---|
| `scripts/pin.sh NAME [workdir]` | builds the release binaries a bench run uses (the CLI, `upstream_check`, `fix_functions`, `grade`) and copies them to `<workdir>/bin/NAME/` with `pin.json`: the commit, whether the tree differed from it and, when it did, the hash of `git diff HEAD` with the tracked paths it changes and of the files git neither tracks nor ignores (a new module is compiled all the same; another checkout nested in the tree is not counted), the time, each binary's hash. The binaries are taken from the target directory Cargo reports. A name that exists is refused, and so is a tree that changed during the build |
| `scripts/manifest.py` | the manifest beside every result, `X.manifest.json` beside `X.json` (`setbench.sh` and `stagebench.sh` write it). Before the run: the binaries with their pins, the configuration as the binary prints it (your own `~/.config/ngnomes/config.toml` included) with the files it was read from, the models per layer and tier, what the bench was told beyond the configuration (the layers it runs, the paths a staged run is resumed with), the set, the tree (what it holds beyond its commit, files git ignores included: a configure run in the tree leaves them, and the sandbox copies the whole tree), the base scan, the measurement code's digest, the Docker and claude CLI versions. After the run, once its record is scored: the models the run called, the sanitizer images of the variants its reproduction took, by their ids after the run (the fuzzing image its campaigns ran in among them, with the UBSan checks, the checks left out and the symbolizer the profile records for its toolchain), what the patch layer read, the measurement code's digest again, whether a binary changed while it ran, and the files the configuration was read from, hashed again: a later step and the upstream check read the configuration again, so a change of your own file or the tree's during the run makes `compare.py` refuse the manifest (the file the bench gives is rewritten by design where it limits a later step, and is recorded). `manifest.py diff A B` names the fields in which two manifests differ |
| `scripts/stagebench.sh` | reproduction (with `--with-patch`, patching too) run N times, one after another, on one completed scan's discovery output (the base), each repeat a scan of its own |
| `scripts/compare.py` | two arms of scored records compared, one factor at a time |

`setbench.sh` takes pinned binaries from `NGNOMES_BIN`,
`NGNOMES_UPSTREAM_CHECK` and `NGNOMES_GRADER` (`pin.sh` prints the
line); one that is not pinned is built from the tree before the scan
starts, taken from the target directory Cargo reports, so that the
manifest names the binary that checks the scan hours later.

Pin a binary before and after a change, run each on the same base with
one upstream check for both, the arms' runs taken in turn, and compare
the scanners:

```sh
W=~/.cache/ngnomes-bench
scripts/pin.sh before $W                     # on the commit before the change
scripts/pin.sh after $W                      # on the change, its measured code reviewed (measured.py mark)
for i in 1 2 3 4; do                         # in turn: what drifts over the days falls on both arms
  for pin in before after; do
    scripts/stagebench.sh --base $W/data/scans/SCAN_ID --set SET_ID --bin $W/bin/$pin/ngnomes \
      --check $W/bin/after/upstream_check --config my-run.toml --repeats 1 --label $pin-$i $W
  done
done
scripts/compare.py --factor binaries.ngnomes $W/results/before-?-1.json -- $W/results/after-?-1.json
```

The upstream check decides `silenced`, and it links the same
reproduction code a Layer 4 change touches: checked by each pin's own
check, a change in what counts as a firing reproducer would be credited
to the scanner. So `compare.py` treats the check as measurement code,
which the factor `binaries` does not cover; it differs only where a
factor names it (`binaries.upstream_check`). The check both arms are
given is held to the review like the scripts: its pin must name a
commit whose measured code is what the review read, so where a change
touches that code, review it and give both arms the check of the
reviewed commit. Run in two blocks, one arm after the other, a
comparison credits the factor with whatever changed between them (the
provider, its models, the host): `compare.py` says when every run of one
arm was made before every run of the other.

**The staged bench.** Each repeat clones the base as its discovery left
it, into a scan of the same data directory: its candidates, facts and
context, and the artifacts discovery wrote, hard-linked; nothing a later
layer wrote, and no candidate a reproduction promoted. The clone's id is
made from the base's id, the label and the repeat, so a label run again
is refused unless `--replace`. The repeat's run is `ngnomes TREE --resume
CLONE --only reproduction`, the tree being the base's, which must be at
the set's commit with nothing changed; the base itself is only read. A
resume takes its scope from its command line, and reproduction reads the
definitions of the whole tree only in a targeted scan, so each repeat is
given the paths the base's discovery was given: the set's files when the
base's inventory holds exactly those, or none when it holds every source
of the tree and no other, as a scan of the whole tree takes them (read
from the checkout with git, by the ignore files the inventory's walk
reads: each directory's `.gitignore` and `.ignore` from the checkout's
root down and none above it, not `.git/info/exclude` or your own
excludes file). The
record's own scope decides nothing: a later resume without `--targeted`
rewrites it as a scan of the whole tree, so a scan of five files resumed
that way reads as one of the whole tree. Any other base, a scan of more
files than the set's among them, is refused. Reproduction is limited to the
functions the base's discovery scoreboard can credit, as `setbench.sh`
limits a scan (`--seed credited`, the default), or to those of the
points upheld at a known fix (`--seed at-fix`), written into the
configuration's own `[reproduction]` table.

The repeats share the data directory's build profile, sanitizer images
and the patch layer's caches with the base, with each other and with any
other scan of the same tree. A binary that builds the images with other
flags rebuilds them under the same names, so no repeat starts while the
base, another clone of it or another scan of its tree (a `setbench.sh`
run of its set, say) is being run (its record says Running and a process
resumes it, or its events were written within the hour); run the arms
one after the other. Before each repeat the tree is checked again as the
plan checked it (`setbench.sh` makes a set's tree again when it starts
the set), files git ignores included: a configure or a build run in the
tree on the host leaves them, and the sandbox copies them into every
container. The patch layer mines a tree's semantics, test conventions
and guidelines once and caches them by tree: every repeat after the
first reads what the first mined, and the manifest records what each
read. A change to how they are mined shows only once those cache
entries (`<data>/cache/`) are removed.

A repeat is a measurement only when it tried every cluster it was to do
to the end: one that left a cluster without a record (failed, skipped
for time or for want of a sanitizer image, cut short by the layer's
deadline or stopped by the operator's cancel), cut short by the model,
stopped by the scan's token budget, or stopped by the operator's skip
before it concluded is named and not scored, since its
untried clusters would read as tried and not reproduced. Clusters beyond
`reproduction.max_clusters` are not to do; a cluster stopped by its own
cap (`max_tokens_per_cluster`) was tried. With `--with-patch` the same
holds of the patch layer's clusters, a patch counting as accepted as the
patch layer accepts one (a validation its judge never saw is not). A
repeat that is a measurement is checked against the set's upstream fixes
and scored, and `<workdir>/results/<label>-<i>.json` holds the
scoreboard with what the staged layers spent and how their clusters
ended (to do, tried, reproduced, refused by the provider's safeguards);
its own `tokens` count the base's discovery as well, which
`staged.base_tokens` says. Beside it its manifest, its log and, where
`scripts/runreport.py` exists, its run report. The run ends with the
scoreboard of all the repeats, what the staged layers alone spent in
each, the list of records to hand to `compare.py`, and what the guard on
the measurement code said (above): a repeat, a check or a score that
would read that code changed since the run started is refused unless
the run started with `--unreviewed`. A run the gate refuses leaves an
earlier run of its label as it was: `--replace` removes nothing, and
the plan and its configuration take the earlier run's place, only once
the gate has let the run start.

**What it costs.** A repeat costs what the base's own reproduction cost a
cluster, times the clusters it will do, and the script prints that
estimate before the first repeat. On the stored libXi scan that is 51
clusters tried for 181 M tokens (63 M fresh) in 6.8 hours, about 3.6 M
tokens and 8 minutes a cluster; with `reproduction.max_clusters = 60`, a
repeat comes to about 213 M tokens (75 M fresh) and 8 hours, and the
four repeats of an arm to 850 M tokens and 32 hours. Past
`NGNOMES_STAGE_CONFIRM_TOKENS` (5 M tokens for the whole run, written in
digits) it starts only with `--yes`, and so it does when the base has no
reproduction records to estimate from. The clone's token ledger starts
at what the base's discovery spent, as a scan run straight through does,
so `pipeline.max_tokens_per_scan` binds a repeat as it binds such a scan:
when the estimate is more than the cap leaves (the default 20 M leaves a
libXi repeat about 10 M fresh tokens of the 75 M it needs) the script
warns and asks for `--yes`, and a repeat the cap stops is not scored; a
cap the base's discovery spent alone is refused. Raise the cap in the
configuration given. A smaller
`reproduction.max_clusters` makes a cheaper comparison of the clusters
first in line.

**Reading a comparison.** `compare.py` is measured code itself, with
`manifest.py` and `measured.py`: it first holds its own checkout to the
review, prints the digest of that code and whether the review holds it
(at the top and again under the verdicts), and refuses with exit status
2 when the listed paths are not as reviewed, unless `--unreviewed`,
which it then says. `setscore.py --summary` says under its sums which
code summed them (with `--gate`, as `setbench.sh` and `stagebench.sh`
pass it, whether that is the code the run started on), and refuses
nothing. Then `compare.py` refuses, with exit status 2 and
the reason named, a record or a manifest that cannot be read whole, a
record without a manifest observed after its run, a record given twice
or two records of one scan, a manifest of another scan than its record,
a manifest whose binaries changed while the run used them or whose
measurement code changed before its record was scored, a record scored
by other measurement code than its manifest observed (scored again
since) or before records named that code, a record held to no review
(above; unless `--unreviewed`, which the output then says), a record
whose run's gate held another upstream check than its manifest names,
a record whose check record was written by another binary than its
manifest names, or names none (the check record names the binary that
wrote it: run the check the manifest names and score the record again;
a record whose reproduction left no reproducer the check can run read
no check record, and is compared),
records scored with different windows around a changed line (`at the
fix` is one rule in a comparison), a staged repeat's record without
what its staged layers did, a record of
a run that left clusters untried or cut short or that ran reproduction
with no word of how it ended (a staged repeat's `staged`, a scan's
`reproduction`), a record of a scan whose patch layer left clusters
untried or cut short (its `patch`), a record of a run that reproduced whose reproducers
were not run with the fixes in (one such record would turn the whole
comparison from `silenced` to the place of the fix), any field in which
two manifests of one arm differ, and any field in which the arms differ
outside the factors named with `--factor`; a manifest or a run report
named among the records, as a glob of a run's results gives them, is
left out. An arm is read by every run it made: a manifest given with no
record beside it, the manifest of another repeat of a staged record's
label whose record was not written or not given, and a record of a scan
that did not complete are runs made and not compared, and an arm with
any is refused (a factor that keeps runs from finishing, a costlier
configuration that the scan's cap stops more often, would be judged on
its survivors), unless `--partial`, which compares the rest and names
them; each arm's runs made and compared are printed, and `stagebench.sh`
names its repeats made and not scored beside the records it hands on. A
factor is a manifest path and covers what is under it:
`binaries.ngnomes` (two scanners), `config.reproduction.model`,
`config.reproduction.only_functions` (two seeds), `options.layers` (with
and without the patch layer, and so what the patch layer read). The
measurement code is covered only by a factor that names it:
`binaries.upstream_check`, and `measurement` for the digest of the
scoring scripts. What is read from a factor follows it: a pin with its
binary, the models with the configuration, and the defaults a new
scanner prints where the configuration files are the same. Times,
labels, locations (the data directory and a key file among the
settings, which explain the configuration's text and nothing read from
a table of it) and the runs' own scan ids are never weighed; the Docker
and claude CLI versions are, unless `--allow-host`, and the output names
each version it let differ. A sanitizer image one run took and another
did not is no difference. With the claude-code provider a model call
records the name it asked for, not the model that answered, so name
models by their full id in a configuration that is compared: an alias
such as `opus` can come to stand for another model with nothing in the
records to show it.

Then, per metric (known defects at the fix, reproduced, silenced,
patched and refused by the provider, clusters reproduced and refused,
clusters reproduced per million fresh tokens, other upheld points,
found by execution, tokens and fresh tokens per defect reached, those of
the staged layers alone), each arm's values,
mean and range, and a verdict. Silenced and patched are counted over
the defects the check spoke for in every record, and the output names
those it left out; `patched` is a patch for the cluster of a silenced
reproducer. Other upheld points are those a verifier upheld at no known
fix; in a staged run, what discovery upheld at no fix by place, which
is the base's in every repeat: a point a silenced reproducer credits to
a known defect is counted once, by `silenced`. The points a
reproducer's signal raised (found by execution) are counted apart, with
no direction, since finding more of them says nothing against an arm.
Both counts of refusals are the scoreboard's
(`setscore.py`'s rule for a refused record): a record scored before it
counted them has none. The verdict rests on
an exact permutation test: of every way of dealing the records' values
into two arms of their sizes, the share whose rank sum for B lies as far
from its mean as the one observed, or farther, is the `p` printed beside
it, the chance of a difference this large when nothing differs. `B
better` or `B worse` is said only where each arm has two records or more
and `p` is at most the level (`--level`, default 0.05); otherwise `no
difference shown`, with the reason. How small `p` can be is fixed by the
arms' sizes, since the most a test can see is every value of one arm
above every value of the other, for values that do not tie:

| Records an arm | Smallest p | A difference at level 0.05 |
|---|---|---|
| 2 and 2 | 0.33 | never |
| 3 and 3 | 0.10 | never (at `--level 0.1`, one a run against itself passes one time in ten) |
| 3 and 5 | 0.036 | when the arms do not overlap |
| 4 and 4 | 0.029 | when the arms do not overlap |
| 5 and 5 | 0.008 | when they overlap by a record or two |

With arms of unequal sizes, ties can bring it lower (to 1/C(a+b, a)),
and the output says so; a verdict that shows no difference says when
the values it was given could not have shown one. So four repeats an
arm are the fewest of equal arms that can show a difference at the
default level, and `stagebench.sh` makes four unless told otherwise.
Each metric is tested on its own, so when nothing differs some one of
the eleven is more likely to show a difference than any one alone: read
the headline first, `silenced by its fix` where every record was
checked, else `known defects at the fix`. Last, per known defect, how
many records of each arm reached each stage (`silenced 4/4 | 0/4`),
silenced and patched of the records whose check spoke for it. It reads
`setbench.sh`'s records of discovery runs too; a defect is then reached
when an upheld point is at its fix. The tests: `python3 -I
scripts/test_stagebench.py` (also run by `cargo test`).

Options of `bench.sh`:

| Option | Meaning |
|---|---|
| `--file <cases.json>` | cases to run (default `bench/cases.json`) |
| `--cases id,id` | only these cases |
| `--split dev\|held-out`, `--sets-file <sets.json>` | only the cases of the projects that are dev data, or held out, for discovery, as the sets file (default `bench/sets.json`) names them in `dev_by_layer`: a whole project is tuned on or held out, never half of its cases |
| `--versions vulnerable,fixed` | run one side only |
| `--functions` | hunt only the functions each case names instead of their whole file |
| `--grade` | have a model compare each scan's points with the fix's diff and say whether the defect was found, and if not, where it was lost: never raised, raised and not verified, or rejected |
| `--max-verified N`, `--hunts N`, `--challenges N`, `--ensemble N` | the scan's budgets |
| `--baseline` | switch off logic, rules, fix history, roles, field flows, arm differences, investigations and second looks, to measure what they add |

How to read a bench:

- A generated case says where a defect was, not what it was. "A point
  survived in the function" is true of nearly any function, so use
  `--grade` and read the result across many cases, never one at a time.
- A function-scoped run answers "given the function, is the defect
  found". A full scan also has to choose the function: that is what a
  scan set measures.
- Tune on the `dev` projects and judge on the held-out ones, for the
  layer the change is to: a project whose scan you read to change a layer
  is dev data for that layer from then on. A change made to find one
  case is a change to keep only if it names the class of defect it
  serves and a held-out set does not get worse.
- Replay before running: `setbench.sh --score` scores a stored scan
  again in seconds, and the queue and the investigation plan can be
  replayed with the helpers below.
- The bench skips the build, so the fix history, which reads git in the
  build image, takes no part in it.

**The run report.** A scan that reaches reproduction costs tens of
millions of tokens and many hours, and what makes one broken or wasteful
shows in its records long before it ends. `scripts/runreport.py` reads a
scan's own records by code and puts how its run went on one screen.
`setbench.sh` writes the report beside each scan's record
(`<run>-<set>.report.json`) and prints it, read over the whole scan,
both of its steps; a scan that was not scored has one too. It can be run
at any time, during a scan as after it, in a second and with no model:

```sh
python3 -I scripts/runreport.py <data>/scans/<id>                              # what the scan's last start did
python3 -I scripts/runreport.py <data>/scans/<id> --since all --json r.json    # the whole scan; the JSON has every detail
python3 -I scripts/runreport.py <data>/scans/<id> --since $(( ($(date +%s) - 3600) * 1000 )) --quiet  # the last hour's anomalies
```

| Part | What it says |
|---|---|
| window, records | the events read: by default those of the scan's last start, which on a resumed scan is the resume; `--since all` reads every start, a number the events from that time (ms since the epoch). The records are kept to the window by the time they carry, and a kind of record that carries none is read whole. Where the events begin after the scan did, `--since all` says so and lists the layer runs run.json keeps from before them |
| how it ended | each layer's outcome and wall time, and the time its model calls were held on a provider's usage limit, which the layer's budget does not count; once more than half of the budget is used, how much |
| by layer | model calls, fresh tokens (prompt − cached + completion) and all tokens, per layer, model and tier (a call is filed under the first tier configured with its model); per layer its agents, their steps, tool calls per step (near 1.00, one tool call a turn) and the agents the provider's safeguards refused, by the model the refusal names |
| reproduction | clusters done, and of how many: of one run, the layer's own count of the clusters it queued, or before its first cluster ends the clusters known so far ("at least"); of several runs, each cluster they made or worked on once, by its representative candidate. Then reproduced, refused (the record's flag or, in an older record, its notes: a refusal of its last iteration that ended it, the second or one of every iteration there was, as the scoreboard reads them), interrupted and not reproduced; the clusters made again from an earlier run and how that went; per cluster the fresh tokens, attempts and steps over the window's runs (median, p90, max); the clusters the cluster cap stopped and at which attempt; the signals matched; why each unmatched cluster ended; the clusters that spent most without running a reproducer |
| patch | accepted, not accepted and interrupted patches, and how often each criterion failed |

A cluster is in progress while the run that works on it goes on, and a
record that run is to replace counts for nothing meanwhile. Once the run
has ended, a cluster it made again and wrote nothing for keeps the
record from before ("made again and cut short"), and one it attempted
with no record at all was left, unless a later cluster of its
representative took its place: an earlier version's resume clustered
such a candidate afresh, where a resume now makes the cluster itself
again, as it was stored. A cluster the store no longer holds is counted
apart.

Why an unmatched cluster ended is the first of these that holds: it was
interrupted, refused, capped, stopped by the scan's budget, or stopped by
the operator's skip or, in a record an earlier version wrote, by the
layer's deadline, which now leaves the cluster no record; the agent gave
it up as non-viable (the candidate's file never ran); else how far its
runs got, read from the record's runs and their coverage: it never wrote
a reproducer, wrote but never ran one, fuzzed without a replay (its
campaigns ran, and none of their inputs was replayed against the
sanitized build), never built, ran with another signal, reached the
function without a signal, ran without reaching the candidate's
function, or ran without coverage. A campaign's call writes its harness
and runs something: the fuzzing build, and a campaign unless that build
failed, which the record's campaigns say. A campaign's replay is one of
the record's runs.

Each anomaly is one line that names the agent or the cluster, the
gravest kind first:

| Anomaly | Means |
|---|---|
| quiet | run.json reads Running and nothing has been recorded for two hours, whatever the window: the process most likely stopped without recording how (a paused scan is not quiet) |
| layer failed | a layer failed or timed out, or its process stopped before it ended. The operator's cancel is not one |
| panic | an agent task panicked |
| refusals rising | more than half of the attempts that ended in the window's last hour, and at least three, were refused by the provider's safeguards |
| no coverage | a variant image was built without coverage, or none of a variant's runs (five at least) knew what it reached |
| model unavailable | attempts ended on an error of the model's provider: when, what it said most often, and the clusters left for a resume to make again |
| model held | a usage-limit hold of an hour or more |
| model slow | an agent waited an hour for one answer, beyond any hold or pause |
| no write | a reproduction or patch attempt of eight steps or more wrote nothing and ran nothing; a fuzzing campaign the tool took counts as both |
| same run | one agent ran one command three times with nothing written since its first run of it, whatever else it ran between. A reproducer's runs are compared whole, from its record, since an event keeps only the head of their arguments; a campaign is none of them, nor a write |

`python3 -I scripts/test_runreport.py` (also run by `cargo test`) tests
the report on scan directories written in a temporary directory.

Helpers that call no model, for looking at what the code sees:

| Command | Shows |
|---|---|
| `cargo run -p ngnomes-build --example key -- DIR [IMAGE]` | the project key a scan would use (why a build cache missed) |
| `cargo run -p ngnomes-analysis --example parse_report -- FILE` | what the parser sees in one file |
| `cargo run -p ngnomes-analysis --example facts_report -- DIR [FILE]` | the facts of a tree |
| `cargo run -p ngnomes-discovery --example pairwise_report -- DIR [PREFIX]` | the comparisons and copies an investigation would be handed, the hand-offs, and how many functions are shown definitions of the constants they use |
| `cargo run -p ngnomes-discovery --example hunt_plan -- DIR SCAN_ID [N] [FUNCTIONS] [CONFIG] [--static]` | the investigations a stored scan would run, from the points it holds (`--static`: from the facts' shape alone), and where named functions fall in the plan |
| `cargo run --release -p ngnomes-discovery --example arms_display -- DIR [--files A,B,...] [--show NAME] [--before N]` | each function's arm differences as the prompts show them: how many lines, how many the display leaves out, how large the blocks are (`--before N`: what the first N alone would have hidden; `--show NAME`: the block itself) |
| `cargo run --release -p ngnomes-repro --example rejudge -- DATA_DIR SCAN_ID TREE [--all] [--stand-in \| --stand-in-any] [--pool]` | a stored scan's reproduction runs judged again with the code as it is (each run's stored coverage dump read again for its candidate), the runs whose commands set the runtimes' options or chose the sanitizer's checks marked (`--stand-in`: what a predicted report would turn into matches; `--pool`: every report a prediction could) |
| `cargo run -p ngnomes-discovery --example policy_report -- DIR` | what the tree's security policy comes to |
| `cargo run -p ngnomes-discovery --example rank_eval -- DATA_DIR SCAN_ID` | a stored scan's verification queue replayed under two orderings |
| `cargo run --release -p ngnomes-discovery --example dedup_replay -- DATA_DIR SCAN_ID [FUNCTION]` | a stored scan's raw points, read back from the answers it kept, folded again: how many points dedup keeps, how many raw points its largest survivors stand for and from how many functions |
| `cargo run --release -p ngnomes-patch --example upstream_check -- DIR SCAN_ID FIXES.json OUT.json [CONFIG]` | which of a scan's reproducers each known fix silences: the reproducers are run on the tree as scanned (the control), then with each fix in the sanitizer build (what `setbench.sh` runs after reproduction; needs Docker). OUT.json is removed first: a check that stops before its control leaves no record |

Helpers that call a model:

| Command | Does |
|---|---|
| `cargo run -p ngnomes-discovery --example triage_eval -- DIR SCAN_ID [PROVIDER] [N] [CONFIG]` | measures the triage pass against verdicts a scan already has |
| `cargo run -p ngnomes-discovery --example grade -- CANDIDATES.jsonl FUNCTIONS DIFF [PROVIDER] [--all]` | grades one scan against a fix (what `bench.sh --grade` runs) |
| `cargo run -p ngnomes-patch --example guidelines -- DIR SCAN_ID [PROVIDER]` | mines a scanned tree's guidelines and lint |
| `cargo run -p ngnomes-patch --example test_conventions -- DIR SCAN_ID [PROVIDER] [--suite-only]` | mines a scanned tree's test conventions and runs its suite |
