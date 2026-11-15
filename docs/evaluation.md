# Evaluation

What happened when nGnomes ran on real projects. All runs used
`--provider claude-code` (a local Claude Code login) on one workstation
with Docker, between late October and mid November 2026. Token counts
are prompt plus completion.

## Summary

- **End to end it works for defects a sanitizer can witness.** Full
  scans of libexpat, libxml2 and curl each ended in reproduced findings
  with validated root-cause patches. libexpat's maintainer accepted
  two of four advisories and declined two as documented behaviour; a
  curl fix was merged upstream.
- **On defects nobody picked, it finds about six in ten.** A bench made
  from libxml2's and libexpat's own recent fixes: 6 of 10 defects found
  on the vulnerable tree, none still reported on the fixed tree.
- **It is weak on logic defects.** Of three curl defects that corrupt
  no memory, none was detected on a whole-file scan and at most one of
  three on any later run.
- **Verification is the scarce resource.** On a large tree thousands of
  points compete for a few hundred verifier runs, and the cut falls
  among points that are mostly real.
- **Cost.** A full scan of a 175 k-line library took 617 M tokens and 51
  hours, most of them waiting for the provider's usage window.

## End-to-end scans

| | zlib (inflate subsystem) | libexpat (library subtree) | libxml2 (whole tree) | curl (lib and tool) |
|---|---|---|---|---|
| Scope | 3 files and headers | 37 files | 156 files, 175 k lines | 3,332 functions hunted |
| Model calls, tokens | 512, 8.9 M | 6,744, 116 M | 28,355, 617 M | 35,967, 617 M |
| Verified points | 21 | 300 | 299 | 300 |
| Confirmed / plausible | 8 / – | 23 / 10 | 159 / 11 | 57 / 16 |
| Root causes reproduced | 3 of 3 | 13 | 67 | 41 |
| Patches accepted | 1 of 3 | 11 of 14 | 49 of 67 | 34 of 41 |
| Advisories | 3 | 14 | 67 | 41 |

The libxml2 figures cover both of its passes; the curl figures are at
the scan's first completion, before individual clusters were retried.

### zlib

A targeted scan of the inflate sources through every layer, in 48
minutes. Reproduced: a sentinel collision in `inflateMark` (driver
assertion) and two NULL dereferences under ASan. Two patches were
rejected for the right reasons: one changed a documented return value
and the judge called it a specification violation; the other left the
cluster's reproducer firing. Most confirmed findings need API misuse to
reach, and the reports say so.

### libexpat

A scan of `expat/lib` at commit f1368246 under the recall-maximising
settings (three generalist passes, verifier cap 300, score threshold
0.15).

- **Found.** Four heap use-after-free clusters under ASan (a child
  parser freed after its root, event pointers left dangling after an
  error return, a reset with live child parsers, a handler that clears
  itself inside a callback) and nine logic defects by driver assertion
  (a surrogate-split guard that inspects the wrong end, a hash salt
  that can be zeroed with its flag left set, `isPublicId` accepting
  non-ASCII bytes, and others).
- **What the maintainer said.** Of the first four advisories reviewed,
  two were accepted as valid defects without an attack vector and fixed
  independently; two were declined as documented behaviour (the
  reference manual says parent parsers must outlive subparsers). Both
  declined advisories had been rated HIGH. Discovery now reads the
  whole tree's documentation and sets documented behaviour aside before
  reproduction.
- **Not reproduced.** The provider's own safeguards refused the
  reproducer prompts of three clusters, including the two
  highest-priority findings. They stay in the index with the
  verifier's evidence.
- **Regression tests.** Eight of the eleven accepted patches put their
  test into expat's own test files; three wrote a standalone driver.

### libxml2

A full scan at commit 2034036d, tests and bindings excluded from
hunting, in two passes (the second resumed with a higher cluster cap).

- **Found.** Ninety-four reproduced records. In the first pass: 15 heap
  use-after-free, 9 heap buffer overflow, 7 NULL dereference, plus
  overflows, bad frees, a data race and a hang. Input-triggered
  findings with validated patches include a type-confused `xmlHashScan`
  call that reads the stack, an unclamped length passed to
  `xmlStrndup`, and a dangling `doc->intSubset` after a DTD is
  replaced.
- **Out-of-memory paths.** Thirteen findings reproduce only when the
  reproducer injects an allocation failure. They are reported one
  severity step lower and labelled.
- **Patches not accepted (18).** Nine still fired their reproducer, six
  raised a further signal in the patched function, two made the path
  unreachable instead of fixing it, one was rejected by the judge.
- **A caveat on the 49 accepted patches.** None put its regression test
  into libxml2's own suites, and the suite criterion ran against a
  build that did not contain the patch. They were checked against
  their reproducers and their own drivers only. The patch layer has
  since been corrected; these patches have not been validated again.
- **Pace.** 36 of the 51 hours were spent holding for the provider's
  five-hour usage window. Under a subscription the windows, not the
  token budgets, set the pace.

### curl

A full scan of master after 8.23.0 with an OpenSSL build (1,005 of
4,337 in-scope definitions belong to other backends and were excluded).
Forty-one root causes were reproduced and 34 have accepted patches
with regression tests. Of the pull requests
the operator has opened from them so far, one was merged and one turned
out to be fixed on master already.

## Discovery benchmarks

A bench case is a known fix: the commit before it is the vulnerable
tree, the fix is the fixed tree. A scan is targeted at the defect's
file with the build skipped.

### A bench from two projects' own fixes

`scripts/selfbench.sh` writes cases from a project's recent fixing
commits, with no one choosing them. These are the first six it wrote
for libxml2 and for libexpat. Each scan was narrowed to the function
the fix changed, with four verifications. A grader (a model shown the
fix's diff and the scan's surviving points) decided whether a point
describes the flaw the diff removes.

| Project | Commits that fix a defect | Found on the vulnerable tree | Still reported on the fixed tree | Tokens (12 scans) |
|---|---|---|---|---|
| libxml2 | 6 of 6 | 4 | 0 | 12.8 M |
| libexpat | 4 of 6 | 2 | 0 | 22.8 M |

- **Found:** a wrong context pointer passed to a schema callback, a
  leaked SAX handler, UTF-8 lead bytes from `0xF8` accepted as
  four-byte sequences, a parser context passed where callbacks expect
  user data, hash-table entries created with the wrong size, a binding
  leaked on a failed overflow check.
- **Missed:** an unchecked `strcat` and a cache race (in both, a
  different defect of the same kind was reported in the same function),
  a handler reset to NULL by a callback, an integer truncation.
- **Set aside:** two libexpat commits are hardening, which the grader
  recognised as not changing faulty behaviour.

Two cautions. Counting "some point survived in the function" would
have read 10 of 12 on the vulnerable trees and 9 of 12 on the fixed
ones, so only the graded figure means anything. And this run asks
whether a defect is found given its function, not whether the function
is found in its file.

### Hand-picked CVE cases

| Case | Result |
|---|---|
| zlib CVE-2022-37434 (heap overflow in `inflate`) | detected and confirmed, ranked 1 of 252; 4.7 M tokens |
| the first upstream fix of that CVE | a confirmed NULL-dereference regression that fix introduced, later repaired upstream; now its own case |
| zlib CVE-2016-9843 (out-of-bounds pointer formation) | missed on both trees; no sanitizer reports this defect |

These were run with operator hints that named entry functions. The
cases no longer carry hints and have not been run again without them.

A second generalist pass (`ensemble = 2`) on the first case added 36%
more raw points, the same number after dedup, no change in detection or
rank, and 24% more tokens. It stays opt-in.

### Logic defects: three curl advisories

Six curl advisories were fixed in 8.22.0: one use-after-free and five
security decisions that did not hold. Three of the five are bench
cases here: a connection reused across trust-store settings, a
`Secure` attribute lost to a tab, and a cookie scoped to a public
suffix.

| Run | Reuse across settings | `Secure` lost to a tab | Public-suffix cookie | Fixed trees |
|---|---|---|---|---|
| whole file, new lenses off | missed | missed | missed | not run |
| whole file, new lenses on | raised, then rejected by the verifier | never raised | never raised | clean |
| one function, first rule ledger | nothing survived | **found** | not raised | clean |
| one function, revised rule ledger | not run | not raised | raised, not verified | clean |

- **The reuse defect was argued away.** The verifier named the very
  setting the fix later added to the comparison, and rejected the point
  because the setting is derived from a bitmask that is compared. It is
  also set by a build-time default.
- **The tab defect is within reach but not reliable.** The logic
  specialist described it in one run of three.
- **The public-suffix defect needs the specification.** Nothing in the
  function looks wrong. Once the rule ledger read the cookie
  specification the tree links to, the rule check raised the defect by
  name on the vulnerable tree. It scored 0.3 and was not among the six
  points verified.
- **Cost of the new lenses on a whole-file scan:** 2% more tokens on a
  small file, 10% more on a 39-function file.

The stored full-tree curl scan, which ran after all six fixes, has no
verified point in any of the fixed functions. Five unverified points
there are of the advisories' kind; all had been filed under the input
family at scores of 0.03 to 0.2.

### A defect in the verifier's rejection rule

Every self-bench and function-scoped figure above was taken with a
rule that misfired: a rejection that named a struct field the function
never touches had to account for that field's writers, and any word
that is also a field name counted as naming it. Of 855 such mentions in
forty scans, 826 were ordinary prose (`parser`, `buffer`, `input`).
The rule now requires an identifier-shaped word or a member access.

The graded detections are not affected. The scans did leave more
points `plausible` than they should have and cost more: two libxml2
cases run again found both defects, left nothing standing in either
fixed function, and took 1.5 M tokens where the same four scans had
taken 2.8 M.

## How score predicts a real finding

Share of verified points that were confirmed or plausible, by the score
the generator gave them:

| Generator score | libexpat | libxml2 |
|---|---|---|
| 0.2 | 7.5% | not verified |
| 0.3 | 18% | not verified |
| 0.5 | 36% | 40% |
| 0.6 | | 54% |
| 0.7 | | 73% |
| 0.8 | | 93% |

On libexpat, 15 of the 33 surviving points scored 0.2 and would not
have been verified at the default threshold of 0.3, at a price of about
190 rejected verifications. On libxml2 the cap bound everything: 13,671
points competed for 300 runs and nothing below 0.4 was verified. On a
tree that size the cap, not the threshold, is the lever.

### Where the points go

Read from the stored records of the three full scans (no new run):

| | libexpat | libxml2 | curl |
|---|---|---|---|
| Points after dedup | 1,367 | 13,698 | 13,432 |
| Verified | 300 | 299 | 300 |
| Confirmed or plausible | 33 | 170 | 73 |
| Functions with a point | 322 | 2,419 | 2,607 |
| Functions with a verified point | 154 (48%) | 254 (11%) | 252 (10%) |
| Discovery tokens: generation / verification | | 400 M / 37 M | 311 M / 28 M |

On the two large trees nine functions in ten that drew a point never
had one looked at, and generation took eleven tokens for every one
spent verifying. A verification cost about 95 k tokens on curl and
124 k on libxml2. Of the 254 libxml2 functions that did get a
verification, 148 held a real point.

The cut fell inside bands that still pay. On curl the 0.4 band
confirmed 16% and 125 of its 297 points went unverified; the 0.3 band
confirmed 9% on the 11 of 928 points it was given. Applying each
band's measured rate to its unverified points gives about 106 real
points left behind on curl, against 73 found. On libxml2 the 0.5 band
confirmed 47% with 94 points unverified, and the 628 points of the 0.4
band got one verification between them. These are estimates from
rates measured on the verified part of each band, and several points
may describe one defect.

Seats were not spent where they paid. On curl the resource family
confirmed 29 of 62 verified points and held 2,332; the pointer family
confirmed 8 of 74 and the spatial family 3 of 27. On libxml2 the
pointer family confirmed 49 of 73. The yield of a family is a property
of the tree, and nothing moved seats towards it during a scan.

The four defects the self-made bench missed, read from their scans:
one was raised and rejected (the verifier showed that neither caller
can reach it; upstream hardened it anyway), two were raised at scores
of 0.10 and 0.30 and never verified under that bench's cap of four,
and one was never raised. Three of four were lost after generation.

Specialists were 83% of libxml2's generation calls. In single-threaded
libexpat the concurrency family took 73 verifications and confirmed
only API misuse; it now runs only where a tree uses threads.

### Triage against verdicts the curl scan already had

Forty functions of the stored curl scan whose points had verdicts,
half of them holding a real point. The verdicts were hidden and the
triage pass run over every stored point of those functions: 294 points
in 42 calls and 875 k tokens, about 21 k a call. Forty-nine of the
points had a verdict to compare with.

| | Verifier found real (20) | Verifier rejected (29) |
|---|---|---|
| Refuted by triage, with a line of the code shown | 0 | 4 |
| Mean triage estimate | 0.37 | 0.18 |
| Mean generator score | 0.52 | 0.44 |

A real point was ranked above a rejected one in 84% of the pairs by
the triage ranking and in 78% by the generators' scores. With seats
for a third of the 49 points, the triage ranking reaches 15 of the 20
real ones and the generators' scores 11.

Three cautions. The sample is small and comes from points that had
already been chosen for verification, which are the ones the
generators scored highest; the 245 points without a verdict, 71 of
them refuted, say nothing either way. Triage estimates run lower than
generator scores, which is why a point meets the verification
threshold by the higher of the two. And the yield-driven rounds and
the weighting of seats by stratum have unit tests only: no scan has
run with them.

### The curl scan's points, triaged and verified until they stopped paying

Run on a copy of the stored curl scan's records: nothing was hunted
again, the 13,432 points it had raised were triaged and verification
went on in rounds from the 300 verdicts it already had. (A first
resume deduplicated the stored points a second time and folded them
into 12,514; a resume no longer does that.)

| | Original run | Added by this run |
|---|---|---|
| Verifications | 300 | 260 |
| Confirmed / plausible / rejected | 57 / 16 / 227 | 34 / 25 / 201 |
| Share found real | 24% | 23% |
| Functions with a verified point | 252 of 2,607 | 417 of 2,603 in all |
| Tokens | 28 M verification | 38 M triage, 44 M verification |

- **Triage** took 2,443 calls: 8,784 points triaged, 2,050 refuted with
  a quoted line, 243 rated above their generator's score.
- **Verification ended on the yield floor**, when 8% of the last 40
  verdicts had found a defect, with 5,376 eligible points still
  unverified (1,150 of them refuted by triage).
- **The triage estimate predicted the verdicts** where the generators'
  scores had not: points it rated 0.4 and above were found real in 20
  of 47 cases, those at 0.3 in 35 of 172, those at 0.2 in 4 of 36. By
  generator score the same verdicts read 17 of 54 at 0.4 and above, 22
  of 129 at 0.3 and 19 of 73 between 0.15 and 0.3.
- **What was found is mostly minor.** The 59 new real points are in 54
  functions; the verifier rated 35 low, 20 informational, one medium,
  and three reachable only by API misuse. By family: resource 33 of 90
  verified, integer 5 of 24, temporal 6 of 23, pointer 6 of 45,
  concurrency 5 of 40, input 2 of 20, spatial 2 of 16.
- **The first hour ran with an unbounded stratum weight** and gave all
  of its 40 verifications to the resource family (16 real). The rest
  ran with finds weighed by severity, the weight bounded and a family
  held to a third of a round; its first round took six pointer, six
  concurrency, five input and one spatial point.

Read together: doubling the verifications held the share of real
points where it was, so the old cap had been cutting in the middle of
what pays; and on this tree what lay beyond it was low-severity. The
family share that keeps the other families in view also pulls the
recent yield down, so the floor ended the run while resource points
were still confirming at better than one in three. None of the new
points has been reproduced.

## Layer measurements

### Build synthesis

`scripts/trials.sh` runs the build layer alone from a bare
`ubuntu:24.04` image.

| Project | Files | Attempts | Agent steps | Compile-db coverage | Tests | Wall |
|---|---|---|---|---|---|---|
| cJSON | 53 | 1 | 3 | 73% | pass | 93 s |
| zlib | 78 | 1 | 3 | 38% | pass | 104 s |
| libpng | 102 | 1 | 3 | 32% | pass | 254 s |
| curl | 1063 | 1 | 4 | 45% | 1753 of 1753 | 595 s |

All four validated at the first attempt as CMake debug builds with a
compile database; the agent found and installed the dependencies.
Snapshots are 700 MB to 950 MB each.

### Context

On cJSON (447 functions, 158 reachable): 224 model calls, 2.1 M tokens,
16 minutes at four-way parallelism. Function units dominate at about
9.5 k prompt tokens each, so a tree with 2,000 reachable functions
costs around 20 M tokens. On libxml2 the layer took 17.6 M tokens and
2.4 hours for 2,859 units.

The clang pass on cJSON parsed 27 of 27 compiled files in 19 seconds
and added 309 call edges that macros and wrappers had hidden. On
libexpat the graph holds 1,097 indirect edges, because the tokenizer
is dispatched through function-pointer tables.

### Reproduction, patching and reports on cJSON

Three root-cause clusters taken through Layers 4 to 6.

| Cluster | Reproduced by | Patch |
|---|---|---|
| stale tail pointer after a list sort | ASan heap-use-after-free at the predicted frame | the sort restores the tail where the list is reordered |
| JSON Pointer unescape error | driver assertion, all landmark lines executed | byte-for-byte the upstream fix |
| `size_t` wrap in array-index decoding | driver assertion on an index of 2^64 | an exact bound in the accumulation loop |

All three reproduced within two iterations (0.43 M tokens), all three
patches were accepted at the first attempt with a regression test in
the project's test framework (1.05 M tokens), and the three advisories
cost 28 k tokens.

### Test conventions

Mined on the stored libxml2 and libexpat trees. For libxml2 the agent
recorded eight suites and told a patch agent where a C test is appended
and registered, quoting an existing test as the template (35 calls,
1.23 M prompt tokens, nearly all cache reads). For libexpat it recorded
the one suite, its six test files and the three files a new test file
must be listed in (12 calls, 134 k). Both projects' suites pass on the
unpatched tree in each sanitizer build. No patch has yet been produced
under these records.

### Logic points on curl, through the loopback peer

The three logic points the verifier had confirmed on curl master with
rules quoted from the tree were static verdicts: each needs the target
to talk to a server. Run on a copy of the scan with the peer available:

| Point | Peer's script | Driver's assertion that failed |
|---|---|---|
| `mqtt_doing`: a zero-length PINGRESP in the CONNACK state skips CONNACK verification | bytes `d0 00`, then a PUBLISH packet, as hex | no PUBLISH payload may be delivered without a CONNACK |
| `mqtt_doing`: the CONNACK state never checks the packet type | the same kind of reply | the transfer must end with `CURLE_WEIRD_SERVER_REPLY` |
| `smtp_do`: with a custom request, recipient data reaches the command line without the CR/LF check | an SMTP greeting and `250` replies, as text | one recipient yields at most one command line at the peer |

All three reproduced and repeated on the confirmation run. They are
findings on that commit, reproduced and not yet patched or reported.

The first run took 71 model calls and 2.7 M tokens and three to four
iterations per cluster, and the transcripts showed why: commands that
named the project's own library were refused, assertions that fired
were turned down for want of coverage, and agents searched the
checkout for a build that exists only in the container (see the Layer
4 lessons in the design document). With those three corrected, on
clean copies, the two MQTT points reproduced in the first and second
iteration and the SMTP point in the first, in 5 model calls and 135 k
tokens.

### Observability overhead

Event emission accounted for 5 ms of a 181-second reproduction run.
Full model input and output for its 26 calls took 129 KiB compressed.

## Not yet measured

- A fresh scan under the yield floor, triage and the weighted seats
  from its first verdict, on a tree other than curl; and the same
  settings on a vulnerable-tree bench, to see what they do to detection.
- Reproduction of the points the longer verification added.
- The self-made bench with the new lenses off, to tell what they add.
- The reserved verification seats for rule and fix-history points.
- The fix-history pass on any scan (the bench skips the build it
  needs), beyond one dry run on curl that produced 27 patterns from 40
  commits.
- The hand-picked cases without hints and with the generalised
  specialist prompts.
- The libxml2 patches under the corrected suite rules.
