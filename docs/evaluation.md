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

Specialists were 83% of libxml2's generation calls. In single-threaded
libexpat the concurrency family took 73 verifications and confirmed
only API misuse; it now runs only where a tree uses threads.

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

### Observability overhead

Event emission accounted for 5 ms of a 181-second reproduction run.
Full model input and output for its 26 calls took 129 KiB compressed.

## Not yet measured

- The self-made bench with the new lenses off, to tell what they add.
- The reserved verification seats for rule and fix-history points.
- The fix-history pass on any scan (the bench skips the build it
  needs), beyond one dry run on curl that produced 27 patterns from 40
  commits.
- The hand-picked cases without hints and with the generalised
  specialist prompts.
- The libxml2 patches under the corrected suite rules.
