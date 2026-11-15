# nGnomes design rationale

Why nGnomes is built the way it is. [Architecture](architecture.md)
describes *how* each layer works; this page records the research each
layer draws on, the choices made, the alternatives rejected, and what
running the system on real projects taught. Numbers are in
[Evaluation](evaluation.md).

## Research grounding

Each source was read for two things: what worked at a given layer, and
what its limitations section says went wrong. The limitations are treated
as design requirements, not footnotes.

| Source | What nGnomes takes from it |
|---|---|
| Aisle Research, [*AI cybersecurity after Mythos: the jagged frontier*](https://aisle.com/research/ai-cybersecurity-after-mythos-the-jagged-frontier) | Model capability is jagged; the system around the model matters more than the model. |
| Aisle Research, [*System over model: zero-day discovery at the jagged frontier*](https://aisle.com/research/system-over-model-zero-day-discovery-at-the-jagged-frontier) | Per-file, self-contained analysis by cheap models finds real CVEs; skeptical multi-round triage; test on patched code too; what maintainers actually want to receive. |
| [*All You Need Is A Fuzzing Brain*](https://www.alphaxiv.org/pdf/2509.07225v1) (AIxCC) | An end-to-end detect-and-patch system on real C projects; the baseline the v2 ideas improve on. |
| [*FuzzingBrain V2*](https://arxiv.org/pdf/2605.21779) | The suspicious point as the unit of work; priority scheduling; directions for mining codebase logic; static call graphs, never model-invented; one function per model call. |
| [*SoK: DARPA's AI Cyber Challenge*](https://www.usenix.org/system/files/usenixsecurity26-zhang-cen.pdf) (USENIX Security '26) | Competition-wide lessons: ensembles of independent approaches, stateful bugs need repeated runs, the wrong sanitizer loses a class, hang "fixes" that cap loops, multi-PoV patch validation, reflection on patches, SARIF. |
| [*OpenAnt*](https://arxiv.org/pdf/2606.19149) | Per-function analysis units with callees inlined; reachability from entry points as the main cost control; adversarial verification before dynamic testing; labelled evidence levels. |
| [*Patch Validation in Automated Vulnerability Repair*](https://arxiv.org/pdf/2603.06858) (PVBench) | 42% of patches passing build, PoC and tests still fail behaviour tests derived from the PoC; functionality preservation against the project's own suite is a hard criterion. |
| [*SyzHarness*](https://arxiv.org/pdf/2609.23889) | Hierarchical file, function and line reachability fed back as a diagnostic for harness repair; growing budgets per iteration; prior iterations retained. Its fuzzing half is not adopted. |
| [*ProtocolGuard*](https://www.ndss-symposium.org/wp-content/uploads/2026-f521-paper.pdf) (NDSS '26) | Defects that corrupt no memory have no oracle until a rule is stated: rules taken from the specification, the code checked against each, and the inconsistency turned into an assertion that execution can fail. 158 non-compliance bugs in 11 protocol implementations, 70 confirmed. Its fuzzing step is not adopted. |
| [*The History Is the Detector*](https://arxiv.org/abs/2609.05335) (Bugstone-E2E) | Fixing commits become detection rules anchored on identifiers; candidate sites are found by code and only then judged by a model. Its limits are stated: one-off design flaws and stateful invariants have no rule. |
| [*LLM-based Vulnerability Detection at Project Scale: An Empirical Study*](https://arxiv.org/abs/2601.19239) | Misses in C/C++ trace to incomplete modelling of the project's own APIs, above all its allocators and deallocators; false positives to benign program points taken for relevant ones and to context cut at the function boundary (the caller's cleanup, a guard on the path). |
| [*Root-Cause-Driven Automated Vulnerability Repair*](https://arxiv.org/abs/2605.04251) (Kumushi) | Plausible-patch rates no longer separate patchers; what does is whether the fix lands where the bad value is produced. Its case studies fix the producer of a cursor where a baseline guarded the consumer. Its fuzzing-based localization is not adopted. |
| curl's [2026 advisories](https://curl.se/docs/security.html) fixed in 8.22.0 | Six defects found by an outside AI system after other tools reported none: one use-after-free and five decisions that did not hold (a pin not enforced, a connection reused across trust settings, an attribute lost to a tab, a cached trust store reinstalled over a callback's, a cookie scoped to a public suffix). None of the five has a sanitizer-visible outcome. |

**Ensemble philosophy** (Team Atlantis, from the SoK): any technique with
a unique contribution is worth incorporating, and independent approaches
combine into something more robust than any one of them. In nGnomes this
means several discovery passes that share findings, and diverse patch
strategies rather than one canonical fixer.

**No fuzzing**, by design. The papers' fuzzing results inform *what* is
worth measuring (coverage, reachability), not *how* signals are produced.

## Cross-cutting decisions

These came out of a design review held before the expensive layers were
built, and they shape every layer.

| Decision | Why |
|---|---|
| **Outcomes are derived from execution evidence, never asserted by the model.** Build validated, reproduced, mitigated and report-sound are set by code that parsed sanitizer output, exit status, coverage and test results. | A model asked "did it reproduce?" will say yes. Every downstream decision would rest on a claim. |
| **Content-addressed artifact store.** Transcripts, command outputs, sanitizer reports, coverage dumps, diffs and reproducer sources are stored by hash and referenced by id from domain records. | Reports need citations, operators need to audit what an agent did, and re-runs need to diff against prior evidence. |
| **Caching by content hash.** Build profiles by project key; briefings by file hash; function units by body hash; semantics by tree hash. | A new version of a project re-analyses only what changed, which is what makes re-targeting the same project affordable. |
| **Model tiers and a token ledger.** Cheap, main and strong tiers per task; a per-scan token cap on by default; calls and tokens recorded per layer. | A kernel-scale Layer 2 without a cap can cost thousands of dollars in one run. |
| **Facts from tools, reasoning from the model.** The call graph, entry points and object touches come from tree-sitter and clang; the model annotates and is checked against them. | Macros and conditional compilation make model-invented call graphs wrong on real C projects, and wrong edges poison every later layer. |
| **Shared objects are first-class records.** Every struct type with its allocation, mutation, free and lock sites, not free-text lifespan notes on a unit. | Race and state bugs are the class the design most wants; free text cannot be queried or joined across files. |
| **Adversarial verification before reproduction.** A strong-tier agent tries to refute each candidate and must quote code to reject. | False positives are the main reason maintainers stop trusting a tool, and reproduction is the most expensive step. |
| **Two-phase network.** Dependencies are installed with network on, the container is committed, and every later command runs in containers started from the snapshot with network off. | A reproducer or a prompt-injected command must not be able to exfiltrate source or reach the internet. |
| **Secrets and redaction.** File tools deny secret-looking paths; every stored or displayed text passes a redaction pass; keys are never written to config. | Source goes to a third-party model and the snapshot image persists. |
| **File store and resume.** JSON and JSON-lines under the project's data directory, with `--resume` and `--only`. | A six-layer pipeline on a big target is only usable if a scan that dies at Layer 4 does not restart from zero. |
| **A benchmark of known CVEs, and one made from each project's own fixes.** Vulnerable and fixed commits, detection and false positives measured per change. | Prompt and pipeline changes are otherwise judged by feel. A fixed list of picked cases has the opposite fault: whatever is built while looking at it is measured by it. Cases generated from the history of whatever project is at hand, by rules nobody tuned, cannot be built towards. |
| **Structured events.** One stream serves the UI, the plain CLI and later inspection. | The pipeline must narrate itself; a 60-minute layer cannot be a black box. |
| **A usage limit holds, it does not fail.** When the provider reports its allowance exhausted, every model call of the scan holds, one probe goes out per interval, and work continues from the same step; held time is excluded from the budgets. | Under a subscription a multi-day scan meets the five-hour window several times a day; libxml2 held six times for 16 of its 33 hours and lost nothing. The CLI's own wait-for-reset mode cannot be used because a headless call that sleeps for hours would exceed the per-call timeout. |
| **Config files overlay key by key.** User, project and `--config` files merge table by table before deserializing. | A per-run file that sized one scan silently dropped the user file's tiers, recall levers and credit when each file replaced the whole. |
| **Nothing in the code knows a project.** Word lists, prompt patterns, thresholds and gates are written from the defect classes (CWE entries, language and libc semantics), never from how a scanned or benchmarked project names or does things. What a project calls things reaches the model through that project's own facts, annotations, documents and history. | The bench cases are real fixes in a handful of projects, and anything fitted to them is measured by them: the first gate of the logic specialist listed `cookie`, `hsts`, `netrc`, `suffix` and `match` because the curl advisories were in functions so named, and its prompt described their fixes. A tool that finds what it was told to find proves nothing about the next project. The same review found the older code doing it in smaller ways: specialist prompts that listed past findings of benchmarked projects as patterns (a member freed while a key aliases it, a named unrolled-loop macro), an assertion screen that knew one project's assert macro by name, an out-of-memory detector that knew one library's allocator hook, a list of words projects were guessed to mean `static` by. Each now states the class (how such defects come about; any call with `assert` in its name; an allocator the reproducer defines and hands over; whatever the tree `#define`s as `static`), and each recognises what it recognised before. |
| **Cancel stops pools.** Every layer's pool is built with the scan's control; tasks that have not started return `Cancelled` and the record closes as cancelled, not failed. | A graceful cancel in a 2,859-unit layer kept starting units until the pool drained. |

## Layer 1 · Build

**What the research says.** Build and environment robustness decides
whether analysis runs at all (SoK). Every AIxCC system spent engineering
on this and the ones that failed here found nothing.

**Choices.**

- The build agent **learns from evidence** (CI workflows, Dockerfiles,
  install docs) before it tries anything, and heuristics are only hints.
  Projects document their builds for CI; the agent reads what CI reads.
- **Validation checks artifacts, not exit codes**, and `submit_build`
  accepts only a proposal identical to the one that validated. The model
  cannot assert success; the sandbox decides.
- **The environment is cached as an image**, not only the steps. Snapshot
  images are 700 MB to 1 GB each, which is cheap next to re-running the
  agent and installing dependencies on every scan.
- **Subset builds for large projects only.** Validating a full build of a
  kernel-sized tree is not practical. A targeted scan of a small project
  still builds everything: a subset build leaves the test suite out, and
  Layer 5's regression criterion then has nothing to compare against.
  The profile records what was proven.
- **A tool the harness needs later is added to the image, not a reason
  to rebuild.** Git went into build images when Layer 5 began to read
  history; every profile validated before that lacked it, and the only
  remedy was to validate the build again, minutes of agent work for
  one package. The history passes now install it into the existing
  snapshot by code. The container that does it has the network on and
  runs one fixed command, which is the build layer's own two-phase
  rule applied after the fact.
- **clang is a harness need, not a project dependency.** The build layer
  installs it by code rather than asking the agent, so the facts pass can
  rely on it in every snapshot.
- **The test baseline is recorded, not required to be green.** Layer 5
  compares against it.
- **A test command is evidence only if it ran tests.** The agent tends to
  write the test command from memory, and a wrong one can exit 0 having
  run nothing (`ctest` on a tree whose suite is driven by its own
  runner). Every later comparison against that baseline would pass
  trivially, so validation runs the command and refuses an empty suite
  while the agent can still correct it.

**Lessons from running it.** Well-documented CMake projects need three or
four agent steps; the exploration budget is rarely the constraint. The
test baseline needs its own timeout, because suites outlast builds and
Layer 5 pays that cost per patch. On curl the first proposal named bare
`ctest`, which found no tests and exited 0; refused, the agent found the
project's `test-ci` target and then the `testdeps` target it needs, and
the baseline became 1,776 passing tests. Compile-database coverage below 100% is
normal (contrib, examples and platform-specific sources are inventoried
but never compiled) and is the right signal for Layer 2 to prioritise
compiled units.

## Layer 2 · Context

**What the research says.** Aisle's nano-analyzer shows a cheap model
writing a per-file security briefing is enough to find real CVEs, and that
file-level context misses multi-file bugs. OpenAnt's per-function units
with callees inlined are self-contained, and reachability from entry
points is the primary cost control (83 to 99% of functions dropped).
FuzzingBrain V2 derives the call graph from static analysis, organises
search by directions rather than bug classes, and analyses one function
per call because models skip functions when handed many.

**Choices.**

- **The graph is static; the model annotates.** The original design had
  agents decompose files into units carrying their own call information.
  Both OpenAnt and FuzzingBrain V2 show model-invented graphs poison later
  layers, so facts are extracted by code and model claims that contradict
  them are stored as discrepancies.
- **Per-file briefings and per-function units are both kept.** The
  briefing is Aisle's base layer and the cheapest context; the unit is
  OpenAnt's self-contained reasoning context. Each unit gets its file's
  briefing as input.
- **Not every function is annotated by default.** OpenAnt's funnel and
  the cost measured on a thousand-file tree say most of it would be
  wasted. Entry-reachable functions and subsystem cores are annotated;
  `context.annotate = "all"` widens it.
- **What the build leaves out is not hunted.** The compile database
  says which files are compiled, not which definitions: every TLS, SSH
  and QUIC backend of curl is a compiled file whose body the
  preprocessor empties unless that backend was selected. A finding there
  cannot be reproduced, and a patch cannot be validated, against the
  build the scan has. clang's AST of each unit is the evidence for what
  exists, so definitions absent from it are excluded from units and
  hunting; covering them takes a scan of another build configuration.
  On curl with OpenSSL and libssh2 this removed 1,005 of 4,337 in-scope
  definitions, among them the `#else` stub of every disabled feature.
- **Function ids are derived, not minted.** A random id per run meant a
  re-run of the layer on the same scan left the earlier generation in
  the store beside the new one, and nothing tied a candidate's function
  to its new record. An id computed from file, name and starting line
  is stable across runs of the same tree, and the layer replaces its
  own output when it runs again.
- **Subsystems come from one strong-tier call.** They serve two purposes:
  FuzzingBrain's directions for scheduling Layer 3, and the operator's
  "pick a subsystem" scan selection.
- **Structural edges from facts, semantic edges from units.** Generating
  edges statically and reserving the model for stated assumptions is
  cheaper and more accurate than asking the model for relationship units
  broadly.
- **tree-sitter first, clang when the image has it.** CodeQL and Semgrep
  were deferred: licensing on non-open targets, heavy setup, and nothing
  in the pipeline needs them yet.
- **The project's allocators are facts to establish, not names to
  list.** The temporal signal and the touches knew `free`, `kfree`,
  `xfree` and a `_free` suffix. The empirical study traces most C/C++
  misses, for specialised tools and general agents alike, to exactly
  this: the tool does not know which project functions allocate and
  release. A role is therefore a record. Names the tree does not define
  are classified by name, because there is no body to read. Functions
  of the tree are classified by the model, because whether
  `Curl_cookie_cleanup(ci)` releases `ci` or only what `ci` owns is in
  the body and decides whether a later use is a defect; the claim stands
  only where the call graph reaches a deallocator and the parameter is a
  pointer. A third role, the function that takes ownership of what it is
  passed, was left out: nothing in the facts can confirm or refute it.
  Candidates are gated by name before the model sees them, since on curl
  910 functions with a pointer parameter reach a deallocator within two
  calls and Layer 2's ownership notes mention a release for 885 of them;
  184 are named as one.
- **Producer and consumer of a field are joined by code.** Layer 2
  recorded who touches a struct type; which function writes the length
  another one trusts was left to the model to work out from inlined
  callees, and the writer is usually not a callee. The touches already
  hold every direct field read and write, so the relation is a join.
  It is shown to hunters, queried by the verifier and by root-cause
  analysis, and stored as edges. On curl, 2,250 fields are written and
  the median field has one writer, which is what makes the writer worth
  naming; fields with more than six are left out as ambient state.

**Lessons from running it.** Facts coverage is a precondition for
everything above it, and it must be measured per file. tree-sitter's error
recovery can swallow half a file after one macro-typed K&R definition, and
a function that was never parsed is never hunted. The fallback scanner and
the clang pass exist because of this. Clang adds call edges hidden behind
macros and wrappers even where tree-sitter already had every definition.
libexpat showed two more gaps: its tokenizer is one source file included
three times under a name macro, which tree-sitter recorded as twenty-eight
functions all named `PREFIX`, and it is dispatched through tables of
function pointers that no by-name call resolution reaches. The historically
most bug-dense part of the library was unreachable and unannotated. Name
macros are now seen through, and address-taken functions get indirect
edges, because a graph that misses function-pointer dispatch misses the
code that parsers route every byte through.

## Layer 3 · Discovery

**What the research says.** FuzzingBrain V2's suspicious point is a
structured report per location with control-flow landmarks instead of line
numbers, produced by a high-recall generator, deduplicated cheaply and
verified by the strongest model with tools; the verifier rejects only when
certain, because failed reproductions are cheap and missed bugs are
expensive. OpenAnt's adversarial verification removed about half of flagged
units before dynamic testing. Aisle found small models detect well but
specificity varies, so findings must be tested on patched code too.

**Choices.**

- **A generalist first, specialists only where flagged.** Running all
  eight family prompts on every function would cost eight calls per
  function. Static signals (raw memory operations with a stated size
  relation, frees with a lifetime concern, Layer 2's stated NULL
  assumptions, leak concerns) and the generalist's own flags select which
  specialists run.
- **Rejection requires quoted evidence.** The `submit_verdict` tool
  refuses an unquoted rejection or confirmation. Plausible points survive
  with lower priority rather than being deleted.
- **Documented behaviour is decided from the documentation, by quote.**
  A reproducer is itself a caller of the API, so a sanitizer report
  proves that a call sequence faults, not that a conforming application
  can produce it. On libexpat the maintainer answered two of fourteen
  advisories, both rated HIGH, with "works as expected and documented":
  each freed a parent parser before its subparser, which the reference
  manual forbids. The verifier had searched only the scanned subtree,
  where the header is silent, and read the silence as permission; the
  rule is in `doc/reference.html`. The verifier therefore searches the
  whole tree, is asked for the documentation's word whenever the
  application rather than the input decides the trigger, and its
  passages are checked against their files like every other quote. A
  quoted rule keeps the point out of reproduction, which is also where
  the cost of such a point lies. Misuse without a quoted rule (a NULL
  where none is expected) is still reproduced and reported one step
  lower: nothing shows the project considers it out of contract.
- **Layer 3 is static.** The original design had the discovery agent
  "guess at the value space and validate with a debugger". Only Layer 4
  has the build, the sanitizer variant and the container, and a second
  place that runs code doubles the isolation surface. Trigger conditions
  are hypotheses Layer 4 tests. Reading the fix history is the one
  command Layer 3 issues: `git`, read-only, in a network-less container
  from the build snapshot. It executes nothing of the target.
- **A ninth family for decisions that do not hold.** The eight families
  were memory, integer, concurrency and resource classes plus injection,
  and every signal that selects a specialist was a memory cue. Five of
  the six curl defects of 2026 are none of these. On the curl scan the
  generalist did notice the kind ("possibly incomplete field coverage
  in reuse match", "cache key ignores CRL/flag state"), filed it under
  the input family for want of a better one, scored it 0.08 to 0.1 and
  it was never verified: a class without a name, a specialist or an
  oracle is not hunted. The logic family gives it all three. Its gate
  is what a function is called or is for, in the vocabulary of the CWE
  entries the family covers and no other. On curl that selects 400 of
  3,332 hunted functions and two of the four functions the logic
  defects present in that build were fixed in; the other two are a
  comparison of settings and a public-suffix test, which no general
  vocabulary names, and they reach the specialist only if the
  generalist scores a logic point there. A list that also held
  `cookie`, `match` and `suffix` selected all four, and would have
  selected nothing of the kind in a project that is not an HTTP client.
- **A logic point is confirmed against a quoted rule.** A sanitizer
  report is its own evidence; "this should have been rejected" is an
  opinion until something says so. ProtocolGuard takes its rules from
  the specification. nGnomes takes them from the tree, where code can
  check the quote: the option's documentation, a comment, a test, or
  the sibling path that does enforce the rule, which is the commonest
  statement of intent in C. A rule that exists only in an RFC cannot be
  checked without fetching it, so such a point is recorded with the
  specification named and stays plausible; it is still reproduced when
  plausible candidates are. This is the documented-behaviour rule
  turned around: there a quote shows the trigger is forbidden, here a
  quote shows the outcome is.
- **Rules first, for the defects no function gives away.** On the
  bench, two cookie defects were never raised by any pass, with the
  logic specialist running on both functions: a parser that drops an
  attribute behind one whitespace character and not another, and a
  scope decision that is right except for one kind of domain, look
  correct until they are read against the cookie specification. A
  hunter that starts from the function has nothing to read them
  against, and no amount of pattern text in a prompt supplies it
  without becoming a description of those bugs. So the ledger starts
  from the documents: code picks the passages (by requirement language
  about the words the scanned code is named with, which is the
  project's own vocabulary and nobody else's), the model lists what
  each requires with the passage, code keeps only quoted rules and
  decides which functions each is checked in. The check itself is the
  one place the model judges, and its instruction is to compare the
  passage literally with what the code accepts. Specifications are
  read only where the tree links to them and the operator allowed
  pages outside the tree; a passage from one is checked against the
  fetched text, which is what lets it confirm a logic point where
  before it could only be named.
- **The check reads the passage, not only the rule.** The first live
  run of the ledger collected the right rule for one of the missed
  cookie defects and placed it in the right function, and the check
  still said nothing; for the other, the rule was collected and placed
  nowhere, because the specification's word for what the parser must
  strip appears nowhere in the code that strips it. A rule is one
  sentence distilled from a passage, by a model that did not know which
  detail would matter. So rules are matched to functions on all the
  words of rule and passage, weighted by rarity, instead of on a few
  subject terms, and the check is given the nearest passages whole and
  may stand a point on a sentence it copies from one. On the second
  run the public-suffix defect was raised, from its rule, on the
  vulnerable tree.
- **Grounded lenses have seats at verification.** That point scored
  0.3 and was not among the six verified. A rule check, a variant hunt
  and a family specialist each score on their own scale, and the
  verifier's queue is one ranking. With thousands of specialist points
  above the threshold, the few hundred a full scan can verify would
  rarely include one from the lenses that have evidence behind them.
  A fifth of the cap is theirs.
- **Verification ends when it stops paying, not at a count.** Read
  from the stored scans: on curl and libxml2 a fixed cap of 300 left
  nine in ten functions that drew a point without a single
  verification, and it cut inside score bands that still confirmed a
  sixth to a half of what they were given, while generation had taken
  eleven tokens for every one spent verifying. A count cannot know
  where the queue stops paying; the verdicts can. So the ceiling is
  now only a ceiling, a token budget bounds the spend, and the run
  ends when a window of recent verdicts falls under a yield floor.
- **Seats follow the strata that pay.** On curl the resource family
  confirmed 29 of 62 verified points and the pointer family 8 of 74;
  on libxml2 the pointer family confirmed 49 of 73. No prior could
  have said which, and a fixed ranking spent the same share on both.
  The yield of each family-and-lens stratum is estimated as verdicts
  arrive, pulled towards the scan's overall yield while they are few,
  and multiplies the priority of the points still waiting. It is a
  weight, not a gate: every stratum keeps being tried. The first run
  with it showed what an unbounded weight does: seeded with curl's
  earlier verdicts, three rounds in a row went to the resource family
  alone and confirmed leaks and lost error codes, real and nearly all
  of low severity. A count of finds rewards the family that is easiest
  to confirm. So a find now counts by the severity the verifier gave
  it, the weight is held between 0.67 and 1.5, and a family takes at
  most a third of a round while others wait.
- **A cheap pass re-ranks before the expensive one.** A guard that
  stands in the function or in a caller is the reason in most
  rejections, and that is a question one call can answer for all of a
  function's points at once, for about a fifth of what one agentic
  verification costs. Two things keep it from costing findings. A
  refutation needs a line that code finds in the source shown, so
  "callers guarantee it" with nothing to quote changes nothing. And
  the pass only orders the queue: it gives no verdict, a refuted point
  is verified last instead of never, and no point leaves the queue on
  its estimate. Measured on forty curl functions whose points already
  had verdicts, it refuted none of the twenty real points and four of
  the twenty-nine rejected ones, and with seats for a third of the
  points its ranking would have reached fifteen of the real ones where
  the generators' scores reached eleven.
- **A rejection is held to the facts it leans on.** The third miss was
  raised and then rejected: the verifier named the very field the fix
  later added to the comparison, and argued it was derived from a
  bitmask that is compared. Another function also sets it, from a
  build-time default. Requiring a quote did not help, because the
  quotes were real and the inference was not. The tool cannot judge an
  inference, but it can see what one rests on: a rejection that names
  a field the suspicious function never touches is a claim about every
  function that writes that field, and the facts list them. Each must
  be quoted from its own source before the rejection is accepted. It
  costs the verifier a few reads on some rejections and nothing on the
  rest, and errs toward keeping a point alive, which is the layer's
  stated bias.
- **Past fixes are patterns, with code choosing the sites.** Bugstone
  mines CVE records across ecosystems; a single project's history is
  smaller and closer, and it is already in the checkout. Projects rarely
  label a security fix (none of the six curl fixes names a CVE or a
  defect class in its subject), so commits that name a class are read
  first and ordinary fixes fill the rest, and the model's first answer
  is whether the commit fixes a defect at all. The pattern's anchors
  must be identifiers the facts know, the sites are the functions that
  use them, chosen and capped by code, and the fixed function is hunted
  too, because an incomplete fix is the cheapest variant there is.
  Commits are read in turn from each kind of defect a message can
  name, because recency alone hands every slot to whatever a project
  fixes most often: on curl 18 of the first 27 patterns were leaks on
  error paths, which that project does not treat as vulnerabilities.
  The
  alternative, handing a hunter the history as background, would have
  let the model decide where to look, and it looks where it is pointed.

- **Dedup is code first.** Same function, same family and overlapping
  landmarks merge; a caller's point that restates its callee's merges
  into the callee's.
- **The ensemble is opt-in.** A second generalist run was measured
  (see Evaluation) and found to add raw points but nothing after dedup,
  at 24 to 52% more tokens.
- **Generated points are persisted before verification.** Budgets exist
  for graceful partial results, not for losing an hour of generation to a
  deadline. On a large tree generation runs for a day, so each function's
  points are stored as it finishes and verdicts every five verifications;
  a resumed discovery hunts and verifies only what the store lacks.
  A function whose points dedup merged into a callee's has no point of
  its own left, so it is marked as hunted when the deduplicated points
  replace the raw ones; without the mark a later run of the layer took
  such functions for unhunted (604 of curl's 3,332). For scans stored
  before the mark existed the audit record is the evidence: a discovery
  run that succeeded with nothing skipped hunted its whole plan.
- **A verdict survives dedup.** Run over its own stored output, dedup
  merged further (the survivor's text had changed, so overlaps had too)
  and a merged point took its verdict with it: 313 points became 295 on
  a second pass, 17 of the lost ones verified. Two verified points are
  two pieces of strong-tier evidence and are never merged; a verified
  point absorbs an unverified duplicate and keeps its own text, since
  that is what its verdict was written about.
- **Verification is ordered by structural priority with a per-function
  spread.** The cap is the binding constraint on a large tree (13,671
  points for 300 verifications on libxml2) and it cuts inside a score
  band, where raw score order is file order; priority adds subsystem risk
  and entry proximity, and three points per function go before any
  function's fourth.
- **A lone provider failure is a lone failure.** The model counts as
  stopped only when nothing succeeded or more than a tenth of calls
  failed; a failed function stays unhunted for a resumed run. One E2BIG
  among 17,814 calls used to end the layer's model passes.

**Lessons from running it.** Over-eager family signals turn discovery
into a specialist bill: on the first full run two thirds of all calls were
specialists. The logic family repeated the lesson within its first
forty functions. Asked to tick the families that apply, the generalist
ticked logic for 37 of 43 curl protocol handlers, none of which the
name-and-purpose gate selects, and filed under it whatever was neither
memory nor arithmetic: a swallowed error, a stalled state machine, a
stale field, 41 points with a median score of 0.15. A tick therefore
no longer selects the logic specialist; a logic point the generalist
scored 0.3 or higher does, and the generalist's description of the
class now says that an ordinary functional bug is not in it. The same defect confirmed under seven families, or at eleven
call sites, wants dedup across families and root-cause clustering before
anything is reproduced. A false positive on a "fixed" tree can be a real
regression in that fix; the bench records such cases as their own entries.

## Layer 4 · Reproduction

**What the research says.** SyzHarness is the closest published loop:
synthesise a harness, run it under a budget, and on failure collect file,
function and line reachability as a diagnostic that says which
prerequisite is missing. Budgets grow per iteration, prior context is
kept, and most reproductions land in the first two iterations. A crash
alone is not a reproduction; a matching trace is required. Its LLM-only
ablation often failed to find the concrete *values*, which is the warning
that applies to a fuzzer-less system. OpenAnt reproduces findings in a
container with one CPU, limited memory, no privilege escalation and a
short timeout, and its misses are dominated by timing and multi-service
conditions. The SoK adds that stateful bugs need repeated runs, the wrong
sanitizer loses a class, and function-level dedup can merge distinct bugs.

**Choices.**

- **One agent per root-cause cluster, not per candidate.** One defect
  confirmed at eleven call sites would otherwise cost eleven containers,
  eleven budgets and eleven reports. The model proposes clusters; the
  static graph confirms each merge.
- **Coverage on every run, not only on failure.** It is cheap, it gives
  the diagnostic each iteration, and the successful run's line coverage is
  what Layer 5 uses to check that the patch hunk lies on the reproduced
  path.
- **gcov in the sanitized build.** It works on gcc and clang and needs no
  injected runtime. A shim flushes counters on sanitizer death and fatal
  signals, since `abort()` skips the exit flush.
- **Sanitizer per family.** ASan+UBSan is the default variant; TSan is a
  separate lazy variant for race clusters, because the two do not link
  together; MSan is skipped because it needs an instrumented libc.
- **Two reproducer forms** (driver, or input plus script), and **bounded
  enumeration** is allowed: a driver may loop over an explicit set of
  sizes, flags or sequences. It is deterministic and answers SyzHarness's
  warning about concrete values without being a mutation engine.
- **Iterations are agent steps with a growing cap**, since there is no
  fuzzing time to scale, and each iteration restarts the agent with a
  code-generated summary of prior files, verdicts and the last diagnostic
  rather than a replayed transcript. That keeps provider tool-pairing
  rules intact and costs less.
- **Unexpected signals are promoted**, but only sanitizer signals raised
  by the target, and never a second report of the same function and
  family.
- **A logic defect is reproduced by asserting its rule.** The outcome
  model already had the assertion failure, and driver assertions were
  accepted for a few families when coverage shows the candidate's
  function ran. For the logic family that is the only matching signal:
  the driver brings the target to the state through its public API and
  asserts the quoted rule on what the target observably did, so it
  fails before a fix and passes after, which is what Layer 5 needs. A
  sanitizer error met on the way is another defect and is promoted, not
  matched. Where the rule is about what the target sends, the driver
  asserts it on the loopback peer's record of the exchange.
- **The other end of a connection belongs to the harness.** The
  container has no network and the screen refuses sockets in a
  reproducer, and both stay. That used to leave everything a client
  library does after `connect` unreproduced, which for a transfer
  library is most of its security history: replies it parses,
  redirects it follows, credentials it sends. Letting the agent write a
  server would have reopened what the screen closes, a model-written
  network program. The peer is the opposite: one fixed program that
  knows no protocol, sends bytes it is given as data and writes down
  what arrives. The model scripts a conversation; it programs nothing.
  Idle time, not parsing, delimits a message, so the same peer serves
  HTTP, FTP or SMTP without knowing any of them. TLS is out of reach,
  deliberately: a handshake cannot be canned.
- **A semantic defect is code-decided only where its class defines the
  violation on its own.** Two sinks qualified. Data in a format
  position is wrong by the definition of the class, whatever the
  project meant, provided the application did not hand it to a function
  declared to take a format; a breakpoint shows the first and the
  declaration shows the second. A credential delivered to a host that
  only a remote reply named is wrong for the same reason, and the
  construction makes "never named" a fact, not a claim: the second
  listener's address is drawn per run and kept from the reproducer, so
  the target can have it from nowhere else, and the credential must
  arrive as a credential at both ends, in the positions the protocols
  define. A canary in a URL or a body proves nothing, because sending
  those on is often correct. Line injection and path traversal did not
  qualify: whether a line break or a `..` is wrong depends on what the
  caller was promised, which is a rule, so they stay with the logic
  family and its quoted rules, now with a peer to observe through.
- **A state the sanitizer cannot see is predicted by the model and
  decided by code.** AddressSanitizer puts its redzones around whole
  allocations. A copy that runs from one struct member into the next,
  or past a block cut from a pool, never touches one, and projects that
  pool their memory (the XML parsers scanned so far all do) hide most of
  their heap behind that. The alternatives were to teach the sanitized
  build about each project's allocator, which needs project knowledge
  in the build and still leaves struct members unguarded, or to let the
  model assert in the driver what the memory should look like, which
  makes the model the judge of its own claim. Instead the model only
  says where to look: a function and an object. Whether a write left
  the object is a matter of the language, not of opinion, and code can
  decide it from three things it does not get from the model: the
  object's bounds (debug information, or the size the allocator was
  asked for), a debugger's record of who wrote next to them, and the
  static facts about which code is entitled to write there. The control
  run is what makes a match mean something: the same program on an
  input that fits must reach the same watch and leave the neighbour
  alone, so a write the code makes on every input is never a finding.
  The patch then has to make the write disappear while the watched
  function still runs, which is the same before-and-after test every
  other reproduction gets. No new outcome was needed: the model already
  had "an assertion or invariant check failed".
  The predicate is deliberately narrow. Measured in the reproduction
  image: UBSan's bounds check already reports an index past a fixed
  array member, and a fortified C library aborts a `strcpy` over one,
  so those reproduce by their signal. What remains silent, and what
  the watchpoint is for, is a `memcpy` or `memset` sized past a member,
  a pointer walked past it, and anything inside a pool block.
  Attribution prefers a miss to a false report: a store by a function
  that also assigns the neighbouring member is taken for that
  assignment, because the line a debugger reports after a store is not
  reliable enough to separate the two, while a call site's line is
  exact and is used as such.
- **The container is disposable, not read-only.** gcov writes its data
  next to the objects; the container has no network, tight limits, and is
  destroyed after the cluster.

- **The driver must link the sanitized build.** The agent is told the
  sanitized build directory, and a build or run command that names the
  plain directory is refused; a reproducer submitted after a run that
  reused an existing binary carries the compile command that produced it.
  Three of libxml2's drivers linked the uninstrumented library and five
  records said "nothing to build", so a patch rebuilt into the sanitized
  tree could never reach them.

**Lessons from running it.** The acceptance rules were gamed in three
ways on the first live run, each now closed by code: a driver function
named after a function on the candidate's path so the frame would match
(frames in the reproducer's files never count); the target recompiled
with `-include shim.h` to change a type so a sanitizer would fire
(`-include`, `-imacros`, plugins and near-copies of project sources are
refused); and a genuine use-after-free rejected because the family table
was incomplete (dangling-pointer kinds belong to the pointer family, and
functions the candidate's own text names count as predicted places). With
honest rules the agent converged faster and cheaper: the accepted
reproducers are nine-line drivers that call the public API as built.
A fourth appeared in the curl scan: any timeout counted as the hang of
a concurrency candidate, so three race candidates were "reproduced" by
stress loops that outran their sixty seconds under ThreadSanitizer.
No patch could ever silence those, and none did. A timeout is now a
hang only where a hang was predicted. The same three had no honest way
to match either: a use-after-free predicted behind a race can only be
reported by ThreadSanitizer in the thread build, which the class check
refused, and the thread image predated atomic coverage counters, so
every report was the instrumentation's own race.
A fifth followed from the fourth: retried, one of them matched on a
race between two functions the candidate never mentions, because a
function of the candidate's file stood three frames up one of the
stacks. Both threads had merely come through it. No fix to the
predicted defect could silence that report, and five patch iterations
proved it. A race is now placed by its accesses, not by their callers.
Two more were found when the loopback peer was first used on curl, and
neither had to do with the peer. The command screen refused any command
that contained a denied tool's name as a substring, so on a project
named after such a tool every path to its own library was refused: 502
tool calls in the stored curl scan, and agents that learned to write
`libcur?.so`. A tool is now refused where it is run, as the command
word of a command, and the project's own name is not a denied tool.
And the coverage shim never flushed anything on an assertion: its
reference to the compiler's dump function was weak, and a weak
reference pulls nothing out of an archive, so the handler found no
function to call. Thirty-four of curl's sixty-one driver assertions
had fired without coverage and were refused for it, until an agent
thought of calling the dump itself. The link flags now force the
function in. Both cost whole iterations on every logic candidate, the
family that can only be reproduced by a driver assertion. The same run
showed agents spending steps looking for the library to link: the
sanitized build is in the container, and the file tools read the
checkout. The task now lists the libraries that build holds.

## Layer 5 · Patch

**What the research says.** PVBench: of patches that pass build, PoC and
the existing tests, 42% fail tests derived from the PoC that assert the
correct behaviour after the fix; 54% of those are specification violations
(right place, wrong fix) and 41% wrong root cause (symptom suppressed at
the crash site). The SoK's accurate patchers add a separate root-cause
analysis step, validation against every PoV of the root cause, LLM
reflection on whether the patch is superficial, and refuse hang "fixes"
that cap loops. The original design asks for patches at the creation
site, never check-circumvention, informed by mined project semantics.

**Choices.**

- **Seven criteria, not four.** The PoC+ regression test (fails before,
  passes after) and landmark reachability after the patch are added to
  applies, builds, mitigated and suite-green. A path made dead is not a
  fix.
- **A separate root-cause analysis** names the creation and manifestation
  sites as real functions and must justify a fix away from the creation
  site. It can ask which functions write a field the faulting code
  trusted: Kumushi's better fixes are the ones made at the producer of a
  bad cursor or length, and the producer is not on the crash stack.
- **Hard refusals by code, judgement by the model.** Deleted asserts or
  guards, removed error paths, hang caps and out-of-scope files are
  refused by a screen before any model sees the diff; the judge handles
  the subtler cases and can only reject.
- **Semantics are mined at Layer 5 start**, once per tree, rather than
  asynchronously beside Layer 2. The orchestrator is sequential and
  nothing earlier consumes them. Git history is used when the clone is
  not shallow; docs, tests and style files otherwise.
- **The regression test is required when the project's test
  conventions are known**, best-effort otherwise, with the status
  visible in the record.
- **Test conventions are their own study, checked against the tree.**
  One agent used to cover style, error handling, contracts, fix history
  and tests in twenty steps, and returned one framework, one directory
  and a run command nobody had executed. On libxml2 it ended on a text
  reply, the empty result was cached, and all 67 regression tests of
  that scan were standalone drivers in a directory the project does not
  have; its own `testparser.c` was never touched. On libexpat it
  recorded `make check` for a tree built with CMake and noted that it
  had not read the CMake wiring; 11 of 14 tests still landed in the
  project's files, each with a different hand-written command. A
  dedicated agent now records every suite with the files to append to,
  the registration steps and a quoted existing test, and code refuses a
  record that names a path the tree lacks or a test the file does not
  contain. A maintainer can merge a test written in their suite; a
  standalone driver is only evidence.
- **The project's test command decides the regression test, not a
  command the agent writes.** A free-form command lets a one-line `cc`
  invocation satisfy the criterion wherever the test lives. With a
  suite that passes on the unpatched tree, a failure after adding the
  test is that test's, so fails-before and passes-after are read from
  the suite itself. The standalone fallback opens only after a test in
  the suite was validated and did not fail on the unpatched tree: some
  defects (a race the suite's build cannot show, an injected allocation
  failure) are beyond a suite, and a correct fix should not be lost for
  it, but the fallback cannot be taken without trying.
- **The suite runs against the build the patch was compiled into.**
  Validation rebuilt the sanitizer variant and then ran Layer 1's test
  command, which names the plain build directory: on out-of-tree builds
  the suite criterion was checking binaries built before the patch. The
  command is retargeted to the variant's directory and its baseline
  measured per variant; the suite then runs under the sanitizers, so a
  memory error in a regression test fails it without an assertion.
- **A patch may add tests, never alter the project's own.** With tests
  written into existing files, an agent whose fix breaks a neighbouring
  test could rewrite or delete that test and pass the suite. The screen
  refuses any changed or removed line in an existing test file. A fix
  that legitimately changes documented output is refused with it, on
  purpose: that decision belongs to the maintainer.
- **Build files open only to register a new test file.** A new test
  file is useless unless the build lists it, but a build file is also
  where a flag such as `NDEBUG` would silence a reproducer. Additions
  are allowed in the files the conventions name, each added line must
  name a test file the patch creates, and lines that set build flags
  are refused.
- **Unreproduced clusters are skipped.** A patch without a reproducer has
  no oracle.
- **Edits are limited to inventory sources and test files.**
- **Nothing is applied to the checkout.** The diff is in the report; the
  operator applies it.

- **A further signal elsewhere is a candidate, not a failure.** Four of
  libxml2's patches were refused because fixing one out-of-memory check
  let the reproducer reach the next one. The diff's hunks are mapped to
  functions through the facts; a signal whose first in-tree frame is in
  a function the patch did not touch is promoted and the patch is judged
  on its own defect. A signal inside a patched function still fails it.
- **Each sanitizer variant keeps its validated commands.** The profile
  stores the configure and build commands every variant was proven with,
  and the patch container rebuilds with them. Only the address variant's
  were kept at first, so thread-sanitizer clusters rebuilt the plain tree
  and their reproducers never saw the patch.

- **The project's documents and its lint, not inferred style.** The
  semantics pass infers conventions from the code; a maintainer reviews
  against the written style guide and the project's own checker. The
  guidelines pass therefore records rules only with a quoted passage,
  and a lint command only after it caught a planted violation, so
  neither can be invented. The lint is found per project and compared
  against its result on the unpatched tree, because projects lint in
  different ways and some do not pass their own lint; a named tool or a
  "must exit 0" rule would fit one project and fail the next. Pages
  outside the tree are opt-in and limited to what the project itself
  links, since a style guide often lives on the project's website but a
  free web search would hand the agent an unbounded, injectable input.

**Lessons from running it.** Thirty-two accepted curl patches had been
validated on build, reproducers and 1,776 tests, and one still carried
a regression test that curl's own `checksrc` rejects (a banned
function): the suite passing says nothing about style. The first pull request then failed
on a second check, a linter for the test-case files that only the CI
workflow mentions: one lint is not the project's lint, so the agent is
now sent through the CI configuration for every such step. The mitigation check must prove the
reproducer actually ran on the patched tree: a validation that picked a
run with an empty build command parsed "not found" as "no signal" and
accepted vacuously. Exit codes 126 and 127 are now "could not run", never
mitigation, and validation logs are kept as artifacts. "Could not run"
then hid a defect of the harness for four curl clusters: the header
comment written into a stored driver quoted its build command, a glob
in that command (`/usr/lib/*/lib…`) closed the comment, and the driver
never compiled again. The patch agent was told only that it could not
run and went looking for a signature it had not changed. The header no
longer can end its own comment, the driver is replayed on the
unpatched tree before any work starts, and the agent is shown the
compiler's output instead of a guess. A race cannot be fixed from one
stack either, so the sanitizer's whole report travels with the
reproduction. And a test-case file for curl was refused for containing
the word "curl", which the reproducer screen lists as a network tool:
in a project's own tests its name is its product. The judge did its
job on zlib: a fix that changed a documented return value was rejected as
a specification violation even though every code criterion passed.

## Layer 6 · Report

**What the research says.** What maintainers received from Aisle was a
root-cause analysis plus a limited sanitizer-based reproducer, with patch
details on request, and every candidate was reviewed by a person before
anything was sent. The SoK notes duplicate submissions cost the most
triage effort and that SARIF is the interchange format tooling expects.
OpenAnt labels evidence levels explicitly.

**Choices.**

- **Assembled by code, prose by the model.** Only the Description is
  written by a model; severity, evidence level, identity, timeline, proof
  of concept and remediation are computed from the records, and every
  attached file is a copy of an artifact.
- **An advisory layout inspired by AISLE's** rather than the original
  three sections (introduction, explanation, impact), which fold into the
  Description. AISLE's published advisories are short, with one
  Description block and metadata around it, and that is what reviewers
  are used to. The reports are nGnomes' own: nothing in them names AISLE.
- **A facts screen on the prose.** Function names must exist in the facts
  or the record, the signal named must be the one observed, and
  capability or severity claims are refused. One retry, then a
  code-written description.
- **Severity by code, no CVSS.** Nothing in the pipeline establishes
  exploitability; the rating is a triage rating with the computation
  shown. Critical needs a person. A reproducer that injects allocation
  failures (an allocator hook, a wrapped `malloc`, an address-space
  limit, found by code in its sources and commands) steps the rating down
  once and the advisory says so: twelve of libxml2's thirty-one findings
  were out-of-memory-path defects that the signal alone ranked HIGH.
- **Duplicate hints always local, upstream opt-in.** CHANGELOG, NEWS and
  the git reflog are searched by reading only. GitHub issues and NVD are
  queried only with `report.check_upstream`, the one place the pipeline
  would contact the internet with anything derived from a finding.
  (Fetching guideline pages, `guidelines.fetch_external`, sends only
  URLs the project itself published.)
- **Full reports only for reproduced clusters**; confirmed-but-unreproduced
  candidates are listed in the index as unverified.

**Lessons from running it.** The screen must know the record's own
identifiers (file names, newly written test functions) or it refuses
every honest description. Capability terms must match on word
boundaries. Prose that states a severity is refused, since the code
computes it.

## Publishing

- **A command, not a layer.** A scan must never end by pushing. Forking,
  pushing and what is said to a maintainer are the operator's acts, so
  publishing is a separate command with two gates: it prepares
  everything locally first, and pushes only on `--push` and a yes.
- **Settings in the configuration, intent on the command line.** Where
  the fork is, how branches are named, what is drafted and which
  severities are withheld are stable per operator or per project and
  live in `[publish]`. Whether to push is decided each time and has no
  configuration key.
- **Drafts, not submissions.** Projects differ on where a finding goes
  (curl: HackerOne for vulnerabilities, pull requests for ordinary
  fixes, and reports written by the reporter, with AI use disclosed).
  The tool cannot make that call, and a maintainer should hear from a
  person. So it writes the texts and the list of the project's own
  rules beside them, and stops.
- **Withholding by severity.** A fix branch on a public fork is a public
  description of the defect. The default keeps HIGH and above off any
  remote; the operator can lower or lift it knowingly.
- **The forge's client for the fork.** `gh` and `glab` already hold the
  operator's login; using them means nGnomes never reads a token, in
  keeping with keys never entering its configuration.
- **Host git, by code.** Pushing needs the operator's credentials, which
  live on the host, so this is the one place commands run outside the
  sandbox: fixed `git` and client invocations built by code, in a clone
  under the data directory. No agent runs them and no model text is
  executed.

**Lessons from running it.** The first drafts pasted the advisory into
the pull request and let the commit message run to thirty lines: right
for a report, wrong for a maintainer reading a five-line diff. Commit
bodies and summaries are now bounded by code and the drafts carry only
the problem, the change, what was observed and what was tested. Text
cut for a model's context carried a "[truncated: N more chars]" marker
into six advisories through the code-written description; prose for a
reader is now clipped on a sentence, without a marker. In the curl scan sixteen new test files were
claimed by more than one accepted patch (`test3308` by five): agents
working in parallel each took the next free number. Each patch was
valid alone and no two could be merged. Names are now reserved across a
scan's patches, and a collision in stored patches is repaired. Having
the agent re-type an accepted patch to change a number cost a full
validation each and, in the first attempt, lost a fix that had passed
(the re-typed version let its reproducer fire again); a number is now
replaced by code and only the rename is re-checked.

## Observability and the terminal UI

**The goal** was real-time transparency into what the tool is doing,
looking at and producing, and the ability to look back at every step an
agent took.

**Choices.**

- **The event stream came first, the screen second.** The gap was not a
  missing UI; the pipeline did not narrate itself. Instrumentation was
  built and proven with `--verbose` on a live run before any view was
  written, and the UI is a consumer of that stream rather than a separate
  code path. The plain CLI stays first-class for CI and scripts.
- **Full model I/O stored by default.** Prompts and responses are the
  "exactly what the model saw" view. Stored gzip-compressed and
  content-addressed, they cost about a quarter of a byte per prompt token
  on disk. A size cap keeps the worst case bounded.
- **Redaction cannot be turned off for stored artifacts.**
- **Guidance is concurrent by default, pause when wanted.** Notes reach an
  agent at its next model turn, never mid tool call; pausing holds every
  agent before its next model call and spends nothing. The alternative,
  stopping the pipeline at layer boundaries for review, would have made a
  48-minute scan a day-long one.
- **Guidance informs, never decides.** There is no API through which a
  note can change a code-decided outcome, and every note is an event that
  appears in transcripts and in the advisory, so the provenance of any
  influence is visible.
- **Replay rebuilds state from the stream.** Every view shows the scan as
  it was at that point; the derived state is rebuilt in under a
  millisecond for the thousands of events a scan produces.
- **Inspect and watch execute nothing**; they only read the store.

## Deferred and open

- **MongoDB** behind the `Store` trait, for shared or large deployments.
  The file store serves one operator.
- **CodeQL and Semgrep** adapters in the analysis crate. The static
  signals and the verifier cover the need today.
- **Subset builds and the test baseline.** A large project that validated
  a subset build has no test baseline, which leaves Layer 5 without its
  regression comparison. The patch container should build the test
  targets before validating.
- **Minimum viable build reduction.** Reducing a build to the exact
  dependency subtree of one reproducer needs Layer 2's graph and a
  concrete candidate. Layer 1 contributes the subset template, the
  compile database and the snapshot; a primitive that compiles a chosen
  set of translation units and links a harness is the next step.
- **Defects without a sanitizer-visible outcome** (pointer formation
  without a dereference, logic errors) depend on driver assertions and the
  prompts that describe such patterns. The bench keeps a recorded miss to
  measure improvement, and the six curl defects of 2026 as cases.
- **Rules outside the tree that the tree does not link to.** A
  specification is read when a file of the tree gives its address or
  the operator lists it. One that the code implements and nothing in
  the tree points at stays unread, and a logic point that rests on it
  stays plausible.
- **Recall measured during a scan.** `scripts/selfbench.sh` makes a
  bench from a project's own fixes, outside the pipeline. Running a few
  such cases inside a scan, and slipping their known-true points into
  the verifier's queue unlabelled to see whether it rejects them, would
  give each scan its own recall and its own check on the verifier.
- **Variants of the scan's own findings.** A reproduced cluster is a
  pattern as good as a past fix; hunting its variants needs a discovery
  pass after reproduction, which the layer order does not have.
- **Relationships not yet mapped.** Which check guards a sink and which
  callers reach it unguarded; functions that implement the same
  interface and should enforce the same rules; the settings a security
  decision reads against the settings a reuse predicate compares; and
  more than one build configuration per scan (the wolfSSL defect is in
  code an OpenSSL build excludes).
