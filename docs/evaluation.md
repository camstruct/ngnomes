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

### Logic defects: curl's 2026 advisories against the stored scan

Six curl advisories were fixed in 8.22.0: one use-after-free and five
decisions that did not hold. The full-tree curl scan ran on master after
8.23.0, where all six are fixed, so it measures the fixed side only. It
ran with the eight memory, integer, concurrency, resource and injection
families.

| Advisory | Function fixed | In the scanned build | Points in the function | Verified |
|---|---|---|---|---|
| CVE-2026-80229 provider use-after-free | `Curl_ossl_ctx_init` | yes | 8 | none |
| CVE-2026-80230 pin not enforced without a certificate | `Curl_ossl_check_peer_cert` | yes | 6 | none |
| CVE-2026-80231 reuse across native-CA settings | `match_ssl_primary_config` | yes | 5 | none |
| CVE-2026-80255 `Secure` lost to a tab | `parse_cookie_header` | yes | 11 | none |
| CVE-2026-82208 cached store over a callback's (wolfSSL) | `Curl_wssl_setup_x509_store` | no: the OpenSSL build excludes it | not hunted | |
| CVE-2026-82209 cookie scoped to a public suffix | `is_public_suffix`, `Curl_cookie_add` | yes | 28 | none |

No point in these functions was verified, so the fixed side shows no
false positive. What the points were about is the finding: 53 of the 58
are memory, integer, concurrency or resource concerns. Five are of the
advisories' kind ("possibly incomplete field coverage in reuse match"
in `match_ssl_primary_config`, "verification skipped when no peer
cert" in `Curl_ossl_check_peer_cert`, a public-suffix decision that
diverges from the stored domain in `is_public_suffix`). All five were
filed under the input family, for want of a closer one, at scores of
0.03 to 0.2, and none reached the verifier. The
six advisories are bench cases now.

### Logic defects: three of the advisories on the bench

Three cases (reuse across native-CA settings, `Secure` lost to a tab,
a cookie scoped to a public suffix), each on its vulnerable and its
fixed commit, 30 verifications per scan, few-shot examples off, with
the logic specialist, API roles and field flows on and, on the
vulnerable side, off. The gate and prompts were the class-vocabulary
ones; the eight older family prompts were still the earlier wording.
The two cookie cases share their trees. The fix history takes no part
in a bench run.

| Case | Features off | Features on | Fixed tree, features on |
|---|---|---|---|
| reuse across native-CA settings | missed | missed | no false positive |
| `Secure` lost to a tab | missed | missed | no false positive |
| cookie scoped to a public suffix | missed | missed | no false positive |

Detection 0 of 3 either way; false positives 0 of 3. Tokens: 22.8 M for
the four scans with the features on, 10.8 M for the two without; on the
same tree the features cost 2% more on the small file (4.71 M against
4.61 M) and 10% more on the cookie file (6.76 M against 6.15 M).

The three misses are two different failures.

- **Reuse across native-CA settings: lost at verification.** The
  generalist raised "connection reuse ignores fields" in
  `match_ssl_primary_config` at 0.15; the logic specialist did not run
  there (the gate does not select a function named for matching a
  configuration, and the point scored under 0.3). The verifier
  listed the compared fields, considered the native-CA flag by name,
  and rejected: the flag is derived from an options bitmask that is
  compared. It is also set by a build-time default, so equal bitmasks
  do not make it equal. A rejection must quote code; this one did, and
  the argument built on the quotes was wrong.
- **The two cookie defects: never generated.** The logic specialist ran
  on 10 of the file's 39 functions, both cookie functions among them,
  and raised logic points there about other things (a leading-dot
  domain rule, a prefix check, overlay protection). No point from any
  pass mentions the tab in the delimiter set or the public-suffix test
  against the stored domain. Both are departures from the cookie
  specification that the code does not look wrong for: a hunter that
  starts from the function has nothing to measure them against.

What the features did change on the cookie file: the same weakness in
`replace_existing` (a secure-cookie overlay check that compares a path
prefix without a path boundary) was filed under arithmetic at 0.25 and
left unverified without them, and with them was a logic point
confirmed against a comment in the file that states the intended
boundary. It is a static verdict, not reproduced, and not one of the
bench cases.

Three things were built from these misses and have not been measured
yet: the rule ledger (for the two that were never raised), the
writers a rejection must account for (for the one that was rejected),
and a bench generated from a project's own fixes, so that the next
measurement is not taken on the three cases the changes were designed
after. The hand-picked cases no longer carry operator hints; every
result above this line was taken with them. On libxml2 and libexpat
the generator lists 729 and 322 fixing commits and writes eight cases
each in seconds, spread over the kinds of defect (security, memory,
concurrency, leak, unlabelled fix); half of them get a pattern of
identifiers the fix changed.

### API roles, fix history and the logic specialist on curl

Run on a copy of the curl scan's records (3,332 hunted functions), with
the build image given git for the purpose: the image predates git being
installed into build images, and the pass reports that and stops
otherwise.

**API roles.** 179 names without a definition in the facts got a role
from the name (118 release, 61 allocate: `curlx_free`, `Curl_safefree`,
`X509_free`, `BIO_new` …). 324 functions of the tree were candidates;
the model gave 266 of them a role in 41 calls and 158 k tokens: 87
allocate, 78 release the object, 101 release what it owns. None was
refused by the facts. The distinction the model was asked for shows:
`curl_easy_cleanup(curl)` and `Curl_hsts_cleanup(hp)` release the
object, `Curl_dynhds_free(dynhds)` and `curl_easy_reset(curl)` only
what it owns. Functions flagged for the temporal family by a call rose
from 514 (libc names and the `_free` suffix) to 763.

**Fix history.** Of 40,391 commits, 366 were listed (181 name a defect
class), 40 passed the size and scope filter and were read (40 calls,
102 k tokens), 27 became patterns: 18 resource (memory leaks on error
paths dominate recent curl fixes that name a class), 4 logic, 3
integer, 2 pointer. Commits are now read in turn from each
kind of defect, which on this history makes the first 60 read ten of
each kind instead of mostly leaks; that ordering has not been run
through the model yet. They selected 102 functions for a variant hunt.
One commit that is no defect fix got through (a stack-size change for
one platform); its only anchor selects nothing.

**Logic specialist.** A resumed discovery re-hunted the functions whose
points an earlier dedup had merged away (see the Layer 3 lessons); it
was stopped after 43 functions, all protocol handlers. The generalist
ticked the logic family for 37 of them and the specialist ran on each,
though the name-and-purpose gate selects none of the 43: the tick no
longer selects the specialist. (That run's gate and specialist prompt
still carried words and patterns taken from the curl advisories; both
have since been rewritten from the class vocabulary alone, and the
numbers below are from before that.) Of the 120 logic points, the nine scored
0.4 or higher were kept and eight verified (575 k tokens):

| Verdict | Point | Rule quoted from the tree |
|---|---|---|
| confirmed | `smtp_do`: with a custom request, recipient data goes to the command line without the CR/LF check the VRFY branch applies | the comment and error text of `smtp_parse_address` in `lib/smtp.c` |
| confirmed | `mqtt_doing`: a well-formed zero-length PINGRESP in the CONNACK state skips CONNACK verification | a comment in `lib/mqtt.c` and the description of `tests/data/test2206` |
| confirmed | `mqtt_doing`: the CONNACK state never checks the packet type | the sibling path's type check in `lib/mqtt.c`; MQTT 3.1.1 named as the outside rule |
| plausible | `oldap_do`: the TLS I/O layer is installed again on every request of a reused connection | a comment; whether the library deduplicates is outside the tree |
| plausible | `tftp_multi_statemach`: a socket error event is stored and never dispatched | a `bail out` comment |
| rejected | `oldap_connecting`: STARTTLS failure with `CURLUSESSL_TRY` falls back to plaintext | the option's documentation says this level is insecure: documented behaviour |
| rejected | `oldap_connecting`: protocol-version fallback skips the TLS requirement | the guard quoted |
| rejected | `ssh_connect`: a known-hosts read failure weakens verification | verification fails closed on the empty collection |

No confirmation was attempted without a rule. The three confirmed
points are static verdicts on current curl master, not reproduced; they
live in the copy and are not part of the scan's advisories. The
verifier did not use the field-flow tool on these eight points.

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

## End to end: libexpat master, library subtree

A targeted scan of `expat/lib` (37 files, 1,153 functions in the whole
tree) at commit f1368246, under the recall-maximising settings described
in the user guide's configuration section: the generalist on the main
model with three passes per function, verifier cap 300, score threshold
0.15, every function annotated, 60 clusters allowed downstream.

| | |
|---|---|
| Model calls, tokens | 6,744, 116.2 M (plus 5.1 M of patch work discarded by the failure described below) |
| Layer 1 | full CMake build with tests, first attempt, clang installed, image 94b0d304d10f |
| Layer 2 | 1,043 reachable functions, 1,097 indirect call edges (the tokenizer is dispatched through function-pointer tables), 357 units, 4.7 M tokens |
| Layer 3 | 1,071 generalist and 1,659 specialist calls; 5,895 raw points, 1,366 after dedup; verified 300: 23 confirmed, 10 plausible, 267 rejected; 75.8 M tokens |
| Layer 4 | 33 candidates in 26 clusters; 13 reproduced (4 ASan heap-use-after-free, 9 driver assertions) plus one promoted ASan signal; 21.2 M tokens |
| Layer 5 | 14 clusters; 11 patches accepted with regression tests, 3 stopped at the per-cluster token cap; 20.4 M tokens |
| Layer 6 | 14 advisories: 4 HIGH, 4 MEDIUM, 3 LOW, 3 INFO; `INDEX.md` lists 10 unverified candidates; SARIF; 0.2 M tokens |

**What was found.** The ASan-confirmed clusters: a child parser freed
after its root parser reads the freed root's accounting; the event
pointers left into the caller's buffer after an error return on
`XML_Parse`'s direct path; a parser reset with live child parsers; and
the default handler re-read inside `reportDefault`'s conversion loop
without a NULL check, so a handler that clears itself from inside a
callback produces a NULL function-pointer call. The assertion-confirmed
ones are logic defects: the UTF-16 surrogate-split guard in
`little2_toUtf16` inspects the end of the input rather than the cut
point; a suspend after the XML declaration of an external entity leaves
the processor unswitched; the hash salt can be zeroed with its set flag
left true, or overwritten after the tables are populated; `isPublicId`
accepts non-ASCII bytes; the incomplete-UTF-8 trim miscounts a lead byte;
the urandom path treats a short read as failure; and `XML_ParseBuffer`
truncates `isFinal`. The accepted patches are root-cause fixes by the
judge's reading, each with a Check-framework regression test that fails
before and passes after.

**What the settings bought.** Fifteen of the 33 confirmed or plausible
points scored 0.2 and would not have been verified at the default
threshold of 0.3. Precision by score bucket was 7.5% at 0.2, 18% at 0.3
and 36% at 0.5, so the lower threshold costs about 190 rejected
verifications per 15 findings. The input family confirmed 5 of its 6
verified points but ran on 36 functions; the concurrency family ran on
139 and took 73 verifications in a single-threaded library, confirming
only API misuse. Both gates were changed afterwards (see the discovery
section of the architecture).

**What went wrong, and was fixed.** The tokenizer (`xmltok_impl.c`,
included three times under a name macro) was first recorded as 28
functions named `PREFIX`, all unreachable; the clang pass then
duplicated them under their expanded names. A targeted scan collected
build files only from its subtree, so the build agent chose a subset
build and the test suite was never built. The patch layer died at its
last step because a heredoc writing `xmlparse.c` exceeded the kernel's
argument limit, and one failed cluster failed the layer and discarded
eleven finished patches; briefings, units, reproducers and patches were
only persisted after their whole pool. Every one of these is now
handled, and the measurements above come from the fixed runs.

**What remains.** Under the claude-code provider, the models' own
safeguards refused the reproducer prompts of three clusters on both
tiers, including the two highest-priority findings (an unchecked NULL
from `lookup` in `getAttributeId` and the `doProlog` scaffold index);
`reportDefault` was refused on the main tier and reproduced on the
strong one. These clusters keep the verifier's evidence in the index.

**What the maintainer said.** Of the first four advisories reviewed
upstream, two were declined as documented behaviour (a subparser used
or freed after its parent parser, which the reference manual forbids:
"Parent parsers must outlive subparsers") and two were accepted as
valid defects without an attack vector, fixed independently on
master (the dangling event pointers of `XML_Parse`'s direct path and the
`reportDefault` handler call). The two declined advisories were rated
HIGH. Their verifier had found no free-ordering rule in `expat.h`, the
only documentation inside the scanned subtree, and one of the two points
had no verdict at all. Discovery now reads the documentation of the
whole tree and sets documented behaviour aside before reproduction (see
the discovery section of the architecture).

**Where the regression tests went.** Eleven of the fourteen patch
records added their test to one of expat's own `*_tests.c` files and ran
the project's `runtests` for it; three wrote a standalone file compiled
by their own `cc` command. Of the eleven accepted patches, eight have
their test in the project's files. The conventions agent of that run
had recorded `make check` for a tree built with CMake, so each patch
agent derived its own command.
The three unpatched clusters ran out of their 3 M per-cluster tokens
after four or five edit rounds on the 300 KB source file.

## End to end: libxml2 master, whole tree

A full scan of libxml2 at commit 2034036d (156 source files, 175 k
lines) under the recall-maximising settings, with the tests, examples,
fuzzers and bindings excluded from briefing, annotation and hunting by
`context.skip_prefixes` (the graph still covers them), one generalist
pass per function, six agents in parallel and the claude-code provider.

| | |
|---|---|
| Model calls, tokens | 24,980, 547.5 M |
| Wall clock | 33 hours, 16 of them holding for the provider's five-hour usage window (six holds, 51 % duty cycle) |
| Layer 1 | full CMake build with tests, first attempt in 3 steps, clang installed, image 4dc44bbbca73 |
| Layer 2 | 3,575 functions (3,337 reachable), 16 subsystems, 109 briefings, 2,859 units at about 30 k tokens each; 17.6 M tokens, 2.4 hours |
| Layer 3 | 2,859 generalist and 14,955 specialist calls; 49,043 raw points, 13,671 after dedup; verified 299: 159 confirmed, 11 plausible, 129 rejected; 437 M tokens, 26 hours including 13 held |
| Layer 4 | 170 candidates in 116 clusters, 60 attempted: 31 reproduced plus 19 unexpected signals promoted; 50 records with sanitizer or assertion evidence; 57.7 M tokens, 1.3 hours |
| Layer 5 | 31 clusters; 19 patches accepted with regression tests; 34.3 M tokens, 1.9 hours |
| Layer 6 | 31 advisories: 14 HIGH, 10 MEDIUM, 5 LOW, 2 INFO; 12 flagged as needing an injected allocation failure; `INDEX.md` lists 103 unverified candidates; SARIF |

**What was found.** The evidence behind the 50 reproduced records: 15
heap use-after-free, 9 heap buffer overflow, 7 NULL dereference, 5
segmentation fault, 3 signed overflow, 2 bad free, 2 misaligned access,
2 driver assertions, a stack underflow, a double free, a data race and a
hang. Input-triggered findings with validated patches include a
type-confused `xmlHashScan` call in `xmlConvertSGMLCatalog` that reads the
stack past an `xmlCatalog **`, `xmlStrsub` passing an unclamped length to
`xmlStrndup`, `xmlStrQEqual` over-reading on two empty strings, a
use-after-free in `xmlDOMWrapRemoveNode` when a namespace-map hit skips the
attributes, `xmlReplaceNode` leaving `doc->intSubset` dangling after a
DTD is replaced, and a dangling locator after `xmlSchemaValidateFile`
frees its parser context. Twelve findings reproduce only when the
reproducer injects an allocation failure through `xmlMemSetup`; they are
defects on out-of-memory paths (a NULL write in `xmlCatalogNormalizePublic`,
a dangling `*prefixOut` in `xmlSplitQName`, a freed `ctxt->myDoc` in
`xmlCtxtParseDtd`), reported one severity step lower and labelled as such.

**What the settings bought.** The verifier cap bound everything: 13,671
points competed for 300 verifications and the cut fell inside the 0.5
score band, so nothing scored below 0.4 was ever verified. Precision by
generator score was 40 % at 0.5, 54 % at 0.6, 73 % at 0.7 and 93 % at
0.8, so the cap, not the threshold, is the lever on a tree this size.
Specialists were 83 % of the generation calls; the spatial and pointer
specialists ran on nearly every function. The concurrency family ran on
900 functions because the tree uses threads and confirmed 20 points, 32
rejected.

**What went wrong, and was fixed.** A project config file replaced the
user config instead of overlaying it; `skip_prefixes` only excluded files
from briefings; a lone verifier prompt built from a 188 KB specialist
answer exceeded the kernel's argument limit and stopped the layer's model
passes; the thread variant's repaired build commands were not stored, so
patch containers for thread-sanitizer clusters rebuilt the plain tree;
five reproducers were submitted without the build command that had
produced their binary; three drivers linked the uninstrumented plain
build; every `claude -p` carried 5.8 k tokens of the CLI's own context;
and the usage limit would have failed a layer rather than paused it.
Every one of these is handled now; discovery also checkpoints its points
per function and its verdicts every five verifications, and verification
is ordered by structural priority with a per-function spread.

**The second pass.** Resuming the scan with the cap raised took the
clusters left out: 76 candidates (the 56 clusters' members plus the 19
promoted signals) formed 50 clusters, 36 reproduced, 8 more signals
promoted, at 45.6 M tokens of which 5.3 M were fresh. Patching ran on
those 36 and on the three clusters that had stopped at the token cap in
the first pass, now counting fresh tokens only: 30 of 39 accepted, one
of the three retries among them, for 23 M tokens of which 2.7 M fresh.
The combined set is 67 advisories (16 HIGH, 23 MEDIUM, 24 LOW, 4 INFO),
49 with a validated patch, 13 flagged as needing an injected allocation
failure, from 94 reproduced records; the index lists 57 unverified
candidates. The whole scan came to 28,355 calls and 617 M tokens, 558 M
of them fresh. Both passes together ran 36 of their 51 hours holding
for the five-hour window; the weekly cap on the strong model arrived
during the last four patches, and since the main tier kept answering,
the hold is now per model.

**What remains.** Of the eighteen patches not accepted across both
passes, nine still fired their reproducer, six mitigated the predicted
signal but raised a further one inside the patched function or the
defect's own, two made the reproduced path unreachable rather than
fixing it, and one was rejected by the judge. Under a subscription the
usage windows, not the token budgets, set the pace: about two hours of
six-way work per five-hour window.

**Where the regression tests went.** None of the 67 patch records put
its test into libxml2's own suites. The conventions agent ended on a
text reply after five tool calls, its empty record was cached and
reused by the second pass, and every patch agent was told the project
had no test framework: each wrote a standalone driver under a `tests/`
directory the project does not have, compiled by its own command;
`testparser.c` and the golden-file suites were never touched. The suite
criterion of these patches ran `ctest` on the plain build directory,
which validation does not rebuild, so the 49 accepted patches were
checked against their reproducers and their own drivers but not against
libxml2's test suite with the patch compiled in. Both causes are
removed in the patch layer (see the Layer 5 choices in
[Design rationale](design.md)); these patches have not been validated
again under the new rules.

## Layer 5 · Test conventions on libxml2 and libexpat

The test-conventions agent and the suite measurement, run on the stored
trees and images of the two scans above (`cargo run -p ngnomes-patch
--example test_conventions`). No patch has been produced under the new
rules yet; these are the inputs a patch agent would now receive.

| Tree | Model calls | Prompt tokens (of which cache reads) | Completion | Suites recorded |
|---|---|---|---|---|
| libxml2 | 35 | 1.23 M (1.18 M) | 15 k | 8: `runtest` (golden files under `test/` and `result/`), `runsuite`, `testparser`, `testcatalog`, `testchar`, `testrecurse`, and the `scripts` and `catalogs` script suites |
| libexpat | 12 | 134 k (123 k) | 3.8 k | 1: `runtests` (minicheck), six `*_tests.c` files, new files registered in `expat/CMakeLists.txt`, `expat/tests/Makefile.am` and `runtests.c` |

For libxml2 the record tells a patch agent to append a `static int
testXxx(void)` to `testparser.c` and register it with `err |=
testXxx();` in `main`, inside the feature guards the neighbouring tests
use, and quotes `testInvalidCharRecovery` as the template; for parser
output it names the input and expected-output directories of `runtest`.
For libexpat it gives the `START_TEST … END_TEST` shape, the
`tcase_add_test` registration in each file's `make_*_test_case`, the
`g_chunkSize` guard for tests that parse nothing, and the three files a
new `<area>_tests.c` must be listed in.

The first run on libxml2 ended without a record: after 23 steps of
reading it submitted three times and was refused each time, twice for
reasons that were the harness's. A list field meant for paths had no
description and received prose, and a rule that an example be at least
thirty characters refused a genuine two-line script test. Short
examples are now accepted when they are the whole file, the field says
what it wants, and a run that ends on a refused record keeps the suites
the tree bears out.

How the suite runs in each sanitizer image, measured without a model:

| Tree | Variant | How the suite runs | On the unpatched tree |
|---|---|---|---|
| libxml2 | address+undefined | `ctest --test-dir .ngnomes/build-asan -j8`, the variant's own build | passes |
| libxml2 | thread | plain build rebuilt with the patch, then `ctest --test-dir .ngnomes/build -j8` | passes |
| libexpat | address+undefined | `ctest --test-dir .ngnomes/build-asan`, the variant's own build | passes |
| libexpat | thread | `ctest --test-dir .ngnomes/build`, which the thread variant builds into | passes |

Both variants of libxml2 took 3.6 minutes to measure and both of
libexpat 7.9 minutes; expat's `runtests` repeats every test across
chunk sizes and is slow under the sanitizers.
