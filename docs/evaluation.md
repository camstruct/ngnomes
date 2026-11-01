# Evaluation

What happened when nGnomes ran on real projects. All runs used
`--provider claude-code` (a local Claude Code login; tiers haiku, sonnet
and opus) on one workstation with Docker, during late October and early
November 2026. Token counts are prompt plus completion.

## Layer 1 · Build synthesis on four projects

`scripts/trials.sh` clones each project and runs the build layer alone,
starting from a bare `ubuntu:24.04` image.

| Project | Files | Result | Attempts | Agent steps | Objects | Compile-db coverage | Tests | Wall |
|---|---|---|---|---|---|---|---|---|
| cJSON | 53 | validated | 1 | 3 | 30 | 73% | pass (0.3 s) | 93 s |
| zlib | 78 | validated | 1 | 3 | 39 | 38% | pass | 104 s |
| libpng | 102 | validated | 1 | 3 | 43 | 32% | pass (169 s) | 254 s |
| curl | 1063 | validated | 1 | 4 | 250 | 45% | 1753/1753 pass (461 s) | 595 s |

All four: CMake debug builds with a compile database, debug info confirmed
by `readelf`, dependencies discovered and installed by the agent (curl:
nine packages, OpenSSL backend chosen), sanitizer variants proposed,
environments snapshotted at 700 MB to 950 MB each, no containers left
behind.

## Layer 2 · Context on cJSON

| Pass | Model calls | Result |
|---|---|---|
| facts | 0 | 447 functions (98 entry, 158 reachable), 10 types, 1506 call edges, 4 shared objects |
| file briefings | 53 | one per file |
| subsystems | 1 | 7 subsystems with entry and core functions and a risk reason |
| function units | 167 | every reachable function |
| object lifespans | 3 | including the tail-pointer invariant of the node list and a torn three-field write in the allocator hook table |
| edges | 0 | 1184 structural, 371 semantic |

Totals: 224 calls, 2.1 M tokens, 16 minutes at four-way parallelism.
Function units dominate at roughly 9.5 k prompt tokens each. Projected
cost for a tree with about 2,000 reachable functions is around 20 M
tokens, which is the default per-scan cap; the levers are
`context.annotate`, `max_functions_annotated`, `unit_context_chars`,
`callee_depth` and `skip_prefixes`.

**Clang-backed facts** on the same project: 27 of 27 compiled files
parsed in 19 s. tree-sitter already had every definition; clang added
309 call edges (1,514 to 1,823) and raised the entry-reachable count from
179 to 190. Those edges were hidden behind macros and function-like
wrappers.

## Layer 3 · Discovery

### Specificity bench: zlib CVE-2022-37434

The bench runs the vulnerable and the fixed commit, targeted at the
defect's file, with the build skipped.

| Tree | Result | Rank | Tokens |
|---|---|---|---|
| vulnerable | detected and confirmed: the `extra` copy in `inflate` has no bound against `extra_max` before the `memcpy` | 1 of 252 | 4.7 M |
| first fix commit | a confirmed point in `inflate`: a length computed before the `head != Z_NULL` check, the NULL-dereference regression the first fix introduced and upstream repaired in a follow-up | 2 of 256 | 5.2 M |

The regression is a real defect, so the bench now uses the follow-up
commit as the fixed tree and records the regression as its own case.

### Ensemble measurement (same binary, same case)

| | ensemble 1 | ensemble 2 |
|---|---|---|
| vulnerable: detected / verdict / rank | yes / confirmed / 1 | yes / confirmed / 1 |
| raw → deduplicated points | 372 → 143 | 506 → 143 |
| verified: confirmed / plausible / rejected | 37: 19 / 3 / 15 | 50: 28 / 2 / 20 |
| tokens, vulnerable + fixed | 9.8 M | 12.2 M |

The second generalist run added 36% more raw points, the same number
after dedup, and no change in detection or rank. Its extra confirmed
pairs were restatements of one API-misuse theme at different call sites.
The ensemble stays opt-in.

### Full project: cJSON

185 functions scheduled, 136 hunted within the hour, 1,905 raw points,
772 after dedup, 60 verified (the cap): 41 confirmed, 2 plausible,
17 rejected. Findings include a JSON Pointer unescape that drops plain
characters after the first escape, a list sort that leaves a stale tail
pointer and leads to a use-after-free on delete-then-append, and an
unbounded decimal accumulation into `size_t`.

### A recorded miss: zlib CVE-2016-9843

Neither tree produced a detection (4.1 M tokens). The defect forms an
out-of-bounds pointer by pre-decrementing before the first access, which
no sanitizer reports, and the prompts were written around
sanitizer-visible outcomes. The pointer-family guidance now describes
pointer formation; the case stays in the bench to measure the change.

## Layer 4 · Reproduction on cJSON

Three root-cause clusters from the cJSON scan, run on the existing
candidates. 43 candidates clustered into 28 root causes; the three
reproduced in parallel containers.

| Cluster | Reproduction |
|---|---|
| stale tail pointer after sort → use-after-free in `suffix_object` | ASan heap-use-after-free at the predicted frame, iteration 1, repeats |
| JSON Pointer unescape logic error | driver assertion with the file, the function and all three landmark lines executed, iteration 1 |
| `size_t` wrap in array-index decoding | driver assertion on `GetPointer(root, "/18446744073709551616")` returning element 0, landmark line executed, iteration 2 |

Cost: 0.43 M tokens for the three clusters. The accepted reproducers are
nine-line drivers calling the public API as built, with the validated
build and run commands and the observed signal in their header comment.
Earlier runs under rules that could be gamed cost 1.2 M to 1.6 M tokens
and produced wrong acceptances; see the Layer 4 lessons in
[Design rationale](design.md).

## Layer 5 · Patches on cJSON

| Cluster | Patch | Regression test |
|---|---|---|
| JSON Pointer unescape | `decoded_string[1] = '/'` becomes `[0]`, plus the missing plain-character copy; byte-for-byte the upstream fix | Unity test asserting the patched object prints correctly |
| stale tail pointer | `sort_list` restores the head's `prev` as the tail where the list is reordered, not a guard at the use site | asserts `root->child->prev` is the tail after sort, delete and append |
| `size_t` wrap | an exact pre-multiply bound in the accumulation loop | asserts the 2^64+1 index resolves to NULL and the patch is rejected |

3 of 3 accepted in their first iteration; 1.05 M tokens with semantics
cached. Validation logs show every reproducer compiled and ran on the
patched tree, silent, with its landmark lines still executing. Project
semantics found the Allman style, the `goto fail` convention, the public
API's NULL tolerance, the vendored Unity framework and its naming, and fix
examples from the changelog.

## Layer 6 · Reports on cJSON

Three advisories, 3 model calls, 28 k tokens. Severities HIGH
(use-after-free, attacker-reachable) and MEDIUM twice (logic defects);
evidence level "reproduced; patch validated" on all three. Every
description passed the facts screen at the first attempt. The index lists
34 unverified candidates.

## Observability overhead

Appending 10,000 events to `events.jsonl` takes 311 ms, 31 µs and 263 B
per event. On a live reproduction run (26 model calls, 509 k tokens,
181 s): 169 events and 81 KB in the stream; full model I/O for all 26
calls is 123 KiB of gzip prompts and 6 KiB of responses, about 2 MB of
raw prompt text deduplicated across the shared context. The data
directory grew by 2 MB, mostly coverage dumps the layer stores anyway.
Event emission accounts for 5 ms of 181 s.

Operator guidance posted through `guidance.txt` 45 s into the same run
reached 20 of 25 stored prompts and 5 transcripts; all three clusters
reproduced as before.

## End to end: zlib inflate subsystem

A targeted scan of `inflate.c`, `inftrees.c`, `inffast.c` and their
headers through all seven layers.

| | |
|---|---|
| Wall clock | 48 min |
| Model calls, tokens | 512, 8.9 M |
| Layer 1 | warm-started from the earlier full profile; subset build validated |
| Layer 2 | 26 functions annotated |
| Layer 3 | 8 of 21 verified points confirmed |
| Layer 4 | 3 of 3 clusters reproduced: a sentinel collision in `inflateMark` by driver assertion with landmark lines covered; NULL `gz_header` and NULL `next_in` dereferences under ASan |
| Layer 5 | 1 of 3 patches accepted |
| Layer 6 | 3 advisories |

The two rejected patches were rejected for the right reasons: the
`inflateMark` fix changed the documented return value in `zlib.h` and the
judge called it a specification violation; the `inflateSync` NULL check
left the cluster's heap-overflow reproducer firing. Most confirmed
findings are reachable only through API misuse (NULL header, NULL input,
back-API streams passed to the ordinary API), which the reports label as
such. The run also exposed the subset-build test-baseline limitation
recorded in [Design rationale](design.md).
