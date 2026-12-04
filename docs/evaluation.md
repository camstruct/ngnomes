# Evaluation

What happened when nGnomes ran on real projects. All runs used
`--provider claude-code` (a local Claude Code login) on one workstation
with Docker, between late October and early December 2026. Token counts
are prompt plus completion; most prompt tokens are served from the
provider's cache.

- [Summary](#summary)
- [Replicating published findings](#replicating-published-findings)
- [End-to-end scans](#end-to-end-scans)
- [Discovery benchmarks](#discovery-benchmarks)
- [Ordering the verification queue](#ordering-the-verification-queue)
- [Layer measurements](#layer-measurements)
- [Pre-registered: the held-out runs of December 2026](#pre-registered-the-held-out-runs-of-december-2026)
- [Not yet measured](#not-yet-measured)

## Summary

| Question | Answer | Where |
|---|---|---|
| Given the function, does it find a defect someone else published? | 16 of 24 on the development half (OpenSSL 7 of 7, curl 9 of 17) before the losses were studied | [Replication](#replicating-published-findings) |
| Where are known defects lost? | Five of the eight losses were dismissals: some pass had the behaviour in front of it and let it go as harmless, intended or unlikely | [What the lost cases had in common](#what-the-lost-cases-had-in-common) |
| Given only the files, does a scan find them? | Half: 7 of 14 in one scan of eight curl files by a model's reading, 9 of 13 by the place of the fix, the two agreeing on 6 | [Fourteen known defects in one scan](#fourteen-known-defects-in-one-scan) |
| And on a project it was never tuned on? | Discovery yes: every one of the 16 known defects of libXi's tree at the place of the fix, and by the grader. Reproduction no: one defect found by execution, its losses traced to three defects of the harness, since fixed. Resumed after those fixes, on what is dev data since: 9 of the 16 silenced by their fix, 7 patched | [The first held-out set](#the-first-held-out-set-libxi), [checked again](#the-libxi-scan-checked-again) |
| How is a change judged? | On scan sets of projects held out for the layer it changes (78 known defects in six projects held out for every layer), where "found" means a reproducer that the upstream fix silences, read beside how the reproduction of everything else it upheld ended | [Two measurements](#two-measurements) |
| Does it work end to end? | Yes, for defects a sanitizer can witness: full scans of libexpat, libxml2 and curl ended in reproduced findings with validated patches | [End-to-end scans](#end-to-end-scans) |
| Is what it confirms a vulnerability? | Mostly not: input alone triggers 10 to 29% of the points a verifier finds real | [Where the points go](#where-the-points-go) |
| What limits a large scan? | Verifier runs. Thousands of points compete for a few hundred, so the order of the queue decides what is found | [Ordering the verification queue](#ordering-the-verification-queue) |
| What does it cost? | A function-scoped scan 2.6 M tokens; a full scan of a 175 k-line library 617 M tokens and 51 hours, most of them waiting for the provider's usage window | below |

## Replicating published findings

The question: if another audit found a defect, does nGnomes find it too?
The cases are that audit's findings, not ours, so nobody here chose them.

### The records

379 published records of C/C++ defects credited to one AI-assisted audit
programme (AISLE's), across 57 projects, each tied to the commit that
fixed it. FFmpeg has 143, curl 34, SSSD 24, OpenSSL 23, Wireshark 18,
FreeBSD 13, krb5 11, GnuTLS 9, glibc 8, libXi 7; 47 other projects have
one to five each. 348 of the records name the finder in a primary source
(the project's advisory, the CVE record or the fixing commit).

`scripts/cvebench.sh` turned the records of nine projects (the ones with
the most, the operating-system tree left out) into the 261 bench cases
of `bench/known.json`, with no model involved, one per fixing commit:
eight more records name a fixing commit another record names, and are
listed with its case (`also`), since one fix is one defect found or
missed. Eight records make no case: their fix removes the file, or
changes no function of a product source. A case names the functions
that hold a line its fix changed and carries the day of the fix: 220 of
the 261 were fixed after June 2026, later than anything the models used
here were trained on. OpenSSL is the exception, with 20 of its 21 fixed
before.

### Two measurements

| | Given the function | Given the files |
|---|---|---|
| Script | `bench.sh --functions` | `setbench.sh` |
| The scan is told | the functions the fix changed | some files of a tree in which several known defects stand together |
| It answers | does the pipeline see the defect when it looks there | does a scan find the defect, having to choose where to look |
| Cost | 2.6 M tokens a case | 50 to 90 M tokens for a dozen cases |
| Used for | a quick diagnostic of one class | **judging a change** |

The rest of this section reports both. Four rules keep the second one
honest:

- **A project is tuned on or held out, whole, for each layer.** A
  project is dev data for a layer once its scans have been read to change
  that layer, and a change to a layer is kept when the sets of the
  projects held out for it do not get worse
  ([which, and why](#held-out-per-layer)).
- **"Found" is decided by execution.** A model that reads a point and a
  fix agrees with itself only most of the time, and the place of a fix
  cannot tell two defects in the same lines apart (both are measured
  [below](#the-same-scan-read-by-code)). So where a scan reaches
  reproduction, the upstream fix is put into the tree in the sandbox and
  the scan's reproducers are run again: a reproducer of one of the
  defect's own points (at its fix, or in a function the fix changes)
  that fires on the tree as scanned and falls silent under the fix
  reproduced the defect that fix removes. No patch of ours has to
  resemble the upstream one.
- **What else was reported is counted, and checked by execution where it
  can be.** Each scoreboard gives the upheld points at no known fix and
  the tokens per defect reached, and a set can be scanned again with
  every fix applied. Beside recall by execution it prints a proxy for
  precision by execution: how the reproduction of each of those points
  ended ([below](#precision-beside-recall)).
- **The code that decides a score is reviewed before a run is paid
  for** ([below](#the-code-that-decides-a-score)).

`setbench.sh --generate` made 13 scan sets from the cases, by code: per
project, the tree before one case's fix at which the most cases' fixes
still apply, and the files those cases name, up to twelve files and 320
KiB a set.

| Project | Half | Sets | Known defects in them | Files | Mostly |
|---|---|---|---|---|---|
| curl | dev | 2 | 12 + 6 | 8 + 5 | decisions about trust and state |
| OpenSSL | dev | 2 | 11 + 6 | 9 + 6 | bounds, absent fields |
| FFmpeg | held-out | 2 | 17 + 15 | 12 + 12 | resources, bounds |
| SSSD | held-out | 2 | 14 + 7 | 12 + 7 | bounds, absent fields |
| krb5 | held-out | 1 | 10 | 10 | resources |
| libXi | dev | 1 | 7 | 4 | bounds |
| GnuTLS | held-out | 1 | 6 | 7 | bounds, encodings |
| Wireshark | held-out | 1 | 6 | 6 | bounds |
| glibc | held-out | 1 | 4 | 4 | bounds, lifetimes |

121 defects in all, one per fixing commit, 79 of them in projects held
out for every layer, of which 71 were fixed after June 2026. Records that
name one fixing commit are one defect: counted apart, one point at the
fix of FFmpeg's, krb5's and SSSD's shared fixes would have counted as two
found, and FFmpeg's second set is now the tree at which the most distinct
fixes stand. The held-out sets are mostly memory
safety; the tuning was mostly on decisions until the first held-out set
scanned, [libXi's](#the-first-held-out-set-libxi), was read to change
reproduction and discovery: it is dev data now.

One finder's records should not define the target either. For three
projects that were held out when it was made, `bench/sets-history.json`
holds sets made from the records together with the project's own recent
fixing commits (`selfbench.sh`), from the case file
`bench/cases-history.json`: libXi 16 defects in five files (7 from the
records, 9 from its history), krb5 14 in twelve (6 and 8), GnuTLS 14 in
twelve (4 and 10). The libXi set was made with 18; the two left out fixed
a regression of a later commit, and are named in the set with why
(`not_in_tree`).

### Held out, per layer

Reading a held-out project's stored scan to decide what to build tunes
the tool on that project as surely as scanning a dev project would: the
next change to the layer read is made with its outcomes in view, and a
later scan of it measures that change on data it was fitted to. The
reading is usually of one layer's outcomes, so the hold-out is kept per
layer. Both sets files name, per layer, the projects that are dev data
(`dev_by_layer`), and each set carries its split per layer (`splits`;
patch follows reproduction unless named, and `split`, which older readers
take, is the discovery split). `setbench.sh --split held-out --layer
reproduction` runs the sets held out for reproduction, and the
scoreboard reads each stage with the split of the layer that decides it:
at the fix with discovery's, reproduced and silenced with
reproduction's, patched with the patch layer's.

| Project | Discovery | Reproduction, patch | Why |
|---|---|---|---|
| curl, OpenSSL | dev | dev | tuned on from the start |
| libXi | dev | dev | the scan of its set, made while it was held out, was read for a week to fix the reproduction layer, and its stored outcomes (which functions held known defects, what the investigations did there) were read for three discovery measurements that decided what to build |
| glibc | held-out | held-out | a glibc scan was read once, for two decision investigations, and none of the functions they examined holds a known defect of its set. The callee-targets change read its ledger, its investigation plan and its tree's function names and bodies, and the arm-differences change read its counts. Before the rule for who is offered a fuzzing campaign was chosen, its alternatives were checked on facts made from one of its CVE trees, at the function its fix changes |
| krb5 | held-out | held-out | the next reproduction milestone. Its set is mostly missing releases and unbounded allocations in RPC, XDR and administration code (CWE-772, CWE-770), which a fuzzing campaign, run with leak detection off, cannot match, so fuzzing is not decided on it. No scan of it has been read to change a layer, but the arm-differences change was made reading its tree's code |
| capstone | held-out | held-out | the project the fuzzing comparison is decided on, with cases from its own fix history (`selfbench.sh`, `bench/cases-capstone.json`): its set `capstone-0055d669ed` (`bench/sets-capstone.json`) is the tree of 26 June 2026 with 12 cases in 9 files, every one fixed after that tree, between July and November 2026. A disassembler: its interface hands it the bytes to decode (`cs_disasm` takes a buffer and its length, through a handle `cs_open` makes). No design, audit or measurement has read its code or outcomes |
| FFmpeg | held-out | held-out | kept held out past the next reproduction milestone. No scan of it has been read to change a layer, but the arm-differences change was made reading its tree's code, and before the rule for who is offered a fuzzing campaign was chosen, its alternatives were checked on facts made from two of its CVE trees, at the functions their fixes change |
| GnuTLS, Wireshark | held-out | held-out | no scan of theirs has been read to change a layer, but the arm-differences change was made reading their trees' code |
| SSSD | held-out | held-out | no scan of it has been read to change a layer; the arm-differences change read its counts |

Two discovery changes, both off by default, read held-out projects while
they were made, without their scans: arm differences, whose reading and
noise rules were measured on all the held-out trees and changed on what
was read in GnuTLS's, Wireshark's, FFmpeg's and krb5's code (a macro
replacement cut at a comment, a call through a parameter, a declarator
read in a body, an arm that tests the value it hands a call), and which
counted glibc's and SSSD's selections and set files; and callee targets,
which read glibc's ledger, plan and tree. Neither can be judged on a
project it read. For arm differences no held-out project is clean
(glibc and SSSD only by counts, if counts are accepted); for callee
targets every one is but glibc. One reproduction change read held-out
projects in the same way: who is offered a fuzzing campaign, whose
alternatives (reach from the interface functions that take bytes, over
every edge, without tables, or by direct calls only) were checked on
facts made from two FFmpeg CVE trees and a glibc one, at the functions
their fixes change, before the interface rule was chosen. It cannot be
judged on FFmpeg or glibc; capstone, on which fuzzing is decided,
and krb5 were not read. The projects stay held out for every other change.

A project leaves the held-out half of a layer once its scan is read to
change that layer, and does not come back: `setbench.sh --generate`
keeps the dev projects of the sets file it writes again, and says which
it kept. Making a project dev data by hand, since regenerating needs the
source repositories, means changing both its name in `dev_by_layer` and
its sets' `splits`: a set whose splits disagree with the file's lists is
refused, by the scoreboard and by `--split`, rather than read as held
out by one and as dev data by the other.

### Precision beside recall

Recall has a measure by execution, `silenced`; a count of the upheld
points at no known fix says nothing of whether they are real. The
classes that confirm most readily are the ones maintainers answer with
"not a vulnerability", so a change that raises recall by upholding more
of everything would read no worse on the count alone. Beside it the
scoreboard gives, for each such point, how its reproduction ended, by
code from the scan's records:

| Ending | Means |
|---|---|
| reproduced by its own reproducer | a reproducer made for the point matched, with the signal it gave |
| found by execution while reproducing another | the point is a signal of the target that a reproducer of another point raised, which the reproduction layer promotes to a candidate confirmed by that run: no verifier upheld it, so it is counted apart from the points one did |
| through its cluster | only its cluster's reproducer matched, made for another member or the representative: a claim of one root cause, not a reproduction of the point. A record promoted from a signal is filed under the cluster it was found in, but its candidate is no member, so it counts for none of them |
| refused | the provider's safeguards ended the attempt (`Reproducer::was_refused`): nothing was concluded |
| interrupted | the model stopped answering (`Reproducer::was_interrupted`): nothing was concluded |
| non-viable | the attempt never reached the candidate's file: nothing was concluded |
| not reproduced | an attempt concluded without a match |
| not tried | no attempt was made |
| documented behaviour | a misuse of the interface its documentation describes, which reproduction never takes: it says nothing of the reproduction's limit |

A record ends as the reproduction layer counts it: matched, else
non-viable, interrupted, refused, or not reproduced. How much the
promoted signals weigh shows on a copy of the libxml2 trial scan, whose
reproduction promoted 27 of them. Read as ordinary points with ordinary
records, those 27 stood among 94 points reproduced by their own
reproducer, and 11 of 41 points stood among those reproduced through
their cluster only by a promoted record. Read as above, of its 197 other
upheld points 67 were reproduced by their own reproducer, 27 were found
by execution, 30 through their cluster, 71 did not reproduce and 2
never reached their file. A point a verifier upheld whose reproducer a
known fix silenced is that defect's, wherever it was filed, and is no
other upheld point. A point found by execution cannot be credited so:
its record keeps only the run it was found in, made for another point's
prediction, and the upstream check replays a reproducer only by a run
of its own that matched. On the stored libXi scan all six such points
were filed in functions the set's fixes change; the check runs the
other 40 of its 46 matched reproducers, and the six leave no defect
unchecked.

Recall by execution is read from the check's record (`upstream_check`),
reproducer by reproducer. A record that ran none of the scan's matched
reproducers was made before them, as when a resumed reproduction
replaced them, and is read as no check: the record in use for the
stored libXi scan was made after its reproduction's last resume, and
runs 40 of its 46 matched reproducers, as above. One that could run
none of them on the tree as scanned says nothing either, and
nor does one none of them fired for there: it then runs no fix with
them. A reproducer the check never ran, or could not run with a fix in
(it did not build, the build with the fix failed), is unchecked for that
fix, and so is every reproducer of a fix the check did not run; a defect
whose own reproducers the check did not all answer for, none of them
silenced, is counted apart. The libXi record in use was made with the
eighteen fixes the set had then, and could not build three of them, each
for a name the scanned tree does not declare: two fix a regression the
tree does not hold and are no cases of the set now (`not_in_tree`), and
the third uses a name an earlier fix declares. The set now stacks it on
that fix; the fixes file the record was made from did not, so the record
applied it alone, it did not build, and it is unchecked. One silent with
a stacked fix's earlier fixes alone is theirs: it neither still fires
nor is silenced by the fix above them.

The libXi scan's reproduction was cancelled and resumed five times by a
version whose resume clustered again, under new ids, the candidates of
clusters no attempt was made for, and left the old clusters stored (a
resume now makes such a cluster as it was stored, under its own id). Its
99 stored clusters hold 32 such copies, every candidate of each tried in
a cluster made later: they are no clusters to do, and the scan tried all
67 it had to do.

It is a proxy: a point that reproduced may still be a defect nobody will
fix, and one that did not may be real. A run limited to what the
scoreboard credits (the default beyond discovery) leaves most of these
points untried, so the proxy is read on a run made with
`--reproduce-all`. `setscore.py --review-queue` writes the points with
the lines their verdicts quote, for a reader to judge, and
`bench/ledger.json` keeps the judgments of readers and maintainers
(`scripts/ledger.py`). Where it holds judgments of a set's project, the
scoreboard lists the points that stand where a judged point stood, in its
class, beside the proxy: a match is a place judged before, never a
judgment of the new point. A ledger that cannot be read is named there
and changes nothing else, and the functions a reproduction is limited to
never read it.

### The code that decides a score

In November the scoreboard and the check were corrected several times
after runs they had scored were paid for. Through the other members of
its cluster, one libXi reproducer had counted for five cases; a quote
whose line held an escape was never at the fix, which moved the curl set
from 8 to 9 of 13 and libXi's from 15 to 16 known defects at the fix; and the check counted
a run that ran out of time without predicting a hang as silenced. So
the code and data that decide what a run shows are listed in
`bench/measured.json` with the digest of their contents at their last
review: by path, the generator, the scoreboard, the bench scripts, the
files of sets and cases, and the guard itself; and the upstream check by
its example, whose code is every file it is built from (its crate and
every crate of the workspace that one depends on, their manifests and
all under their `src/`, the workspace's manifest and lock file), since
three reviews in a row had found a file that decides a replay left off a
list kept by hand. A measured run starts only while they are as
reviewed: `setbench.sh` asks before it
builds or scans anything, and `stagebench.sh` once its plan is made,
before its first repeat. `scripts/measured.py status` lists what
changed since the reviewed commit, and holds a review only while its
commit holds the contents it names, so a digest pasted into an old
review reviews nothing; `mark` records a review once those changes have
been read. The check a run is handed and the sets file it reads are held
to the same review: a pinned check whose commit holds other measured
code than the review read, an unpinned one, and a sets file that is no
listed path and holds none's contents are not as reviewed.

A run lasts hours or days on a checkout that work goes on in, and the
scoreboard, the generator and the check run from it as each scan ends.
So the gate keeps what the run started on, path by path, with the sets
file and the check's binary, beside the run's records
(`<run>.measured`), and every later step that reads that code asks
again (`measured.py since`): each set's scan and its control, the limit
set on its reproduction, the upstream check and the score, and in a
staged run each repeat, its check and its score. A step that would read
code changed during the run is refused, and the scan it belongs to
stays, to be scored or resumed by hand once the change is read. Each
record carries the digest of the code that scored it, the window and
the check record it was scored with, and whether the review held for it
then: for a record the run scored, the gate's verdict on the code, the
check and the sets file. A summary of records scored by different code
says so, and a comparison refuses a record held to no review (neither
by its run's gate nor, against the checkout's review, by its code, the
check its manifest names and the sets file it read), records scored
with different windows, and one scored again by other code than its
manifest observed.

`--unreviewed` runs anyway, on code changed before the run or during it,
and the run's output says so at its start, at each step that went
ahead, and again under its scoreboard, with whether the code at the end
was the code the run started on. Scoring a stored scan again is never
refused, and says under its scoreboard whether the code is as reviewed.

### One factor at a time: the protocol

A reproduction run of one set costs tens of millions of tokens and many
hours, and two runs of the same binary on the same input differ, since
the model samples. The runs reported below changed the binary, the model
and the configuration from one to the next, so no difference between
two of them can be credited to one change. A comparison of two ways of
running is made under three more rules:

- **Layer 4 is measured on frozen discovery output.** `stagebench.sh`
  copies a completed scan as its discovery left it and runs reproduction
  on each copy, resumed with the paths that discovery was given, so
  every run of every arm starts from the same candidates, limited to the
  same functions. A change to reproduction is then not also measured
  against what discovery happened to find. A run that left a cluster
  untried, cut short by the model, stopped by the scan's token budget or
  stopped by the layer's deadline is not a measurement and is not
  scored, and a comparison refuses any record of a run through
  reproduction that does not say it tried every cluster to the end.
- **Each arm is repeated, and a difference is tested against the
  spread.** For each metric, an exact permutation test of the two arms'
  rank sums gives the chance of a difference at least as large when
  nothing differs, and a difference counts only where that chance is at
  most 0.05. The smallest chance arms of a given size can show, for
  values that do not tie, is that of every value of one arm lying above
  every value of the other, 2/C(a+b, a): one in three at two runs an
  arm, one in ten at three, one in 35 at four (and at three against
  five). Four runs an arm are therefore the fewest of equal arms that can
  show a difference, and the staged bench makes four. Each metric is
  tested on its own; the headline is the count of defects whose fix
  silenced a reproducer, over the defects the check spoke for in every
  run. Beside it, the points upheld at no known fix are counted as
  discovery upheld them, the same in every repeat: a point that a
  silenced reproducer credits to a defect is counted once, as silenced,
  and not again as less reported. The test holds its level only when
  the runs of the two arms could have come in any order: run one after
  the other in two blocks, any
  drift between them (the provider, its models) is credited to the
  factor, so the arms' runs are taken in turn, and `compare.py` says when
  they were not.
- **One factor per comparison.** Every result carries a manifest of what
  produced it: the binaries by hash and the commit they were built from
  (`pin.sh`, which counts files git does not track as changes), the
  configuration as the binary read it, the user's own file included,
  the models it named and those the run's calls named (with the
  claude-code provider the name a call asked for, so a configuration
  that is compared names its models by their full id), the set, the
  tree, files git ignores included, the base scan, the digest of the
  measurement code before the run and again once the record is scored,
  the sanitizer images its reproduction took, and the Docker and claude
  CLI versions. `compare.py` refuses two arms that differ anywhere but
  the factor named, an arm whose own runs differ at all, and a run whose
  binaries or measurement code changed while it ran or that was scored
  by other code since. The upstream check is measurement code: both arms
  are checked with one binary, held to the review, unless the comparison
  names the check as its factor.

Each repeat that completes is checked against the upstream fixes, so
"found" keeps its meaning: a reproducer that the fix silences.

### Given the function: the protocol

Each case is scanned on the commit before its fix, narrowed to the
functions the fix touched (up to twelve, over up to three files), with
four investigations, six verifications and two second looks. Cheap and
main tier: Sonnet; strong tier: Opus. The build is skipped, so the fix
history takes no part. A hash of the case id puts each case in a
**development** half or a **held-out** half. For scan sets these halves
are superseded by the split per project ([above](#held-out-per-layer)):
a project's cases are tuned on or held out together, whatever their
hashes say. The two curl cases the recent discovery changes were
designed on, `curl-cve-2026-82209` (callee targets) and
`curl-cve-2026-92389` (arm differences), are in
`bench/known.json`'s held-out half, so that half's curl cases hold
nothing out from those changes.

The rounds below ran on the first version of the cases, whose functions
were read from the fixes' hunk headers. Git prints there the definition
above a hunk, so 28 of those 268 cases named a function the fix did not
change or missed one it did; the cases now take their functions from the
two sides of the fix.

A grader (a model shown the fix's diff and the published description)
says which of the scan's points describe the defect, and where a defect
that was not found was lost:

| Stage | Meaning |
|---|---|
| found | a point that describes the defect was confirmed or left plausible |
| rejected | such a point was raised and the verifier rejected it |
| not verified | such a point was raised and never reached a verifier |
| never raised | no point describes it |

This measures "given the functions, is the defect found". A full scan
also has to pick the functions.

### Development half: curl and OpenSSL

All 24 development cases of the two projects, 61 M tokens (2.6 M a
case, eight to ten minutes each).

| Project | Cases | Found | Never raised | Rejected | Not verified |
|---|---|---|---|---|---|
| OpenSSL | 7 | 7 | 0 | 0 | 0 |
| curl | 17 | 9 | 3 | 3 | 2 |

- **OpenSSL's seven** are a stack overflow in CMS parsing, a double
  free in OCSP checking, four dereferences of absent fields, and a
  digest computed over silently truncated input. All were confirmed.
- **curl's seventeen** are mostly decisions about trust and state. The
  nine found include a certificate check skipped under QUIC, a cached
  trust store reused across settings, a `.netrc` password used for the
  wrong login, a TLS setting that leaks into a process-wide library
  option, and three lifetime defects.
- **Pointed at the function, both kinds of pass see the defect.** In
  14 of the 16 finds an investigation and a per-function pass each
  raised it; two came from per-function passes alone, none from an
  investigation alone.

### What the lost cases had in common

Each lost case was read from its scan's records (the prompts shown, the
transcripts, the verdicts) and described as a class, never as a case.

| What was lost | Stage | Why | What was changed |
|---|---|---|---|
| A pointer to something a short-lived object owns, built into a pooled object that outlives it | never raised | The function had no facts: the grammar had given up on it, and the member sat one step down (`a->b.c`), declared under a conditional. No question looked at a lifetime from the side of whoever holds the pointer | Facts follow members through members and conditionals, and a function the grammar loses is read again on its own. A fifth investigation kind, `holding` |
| A tab ends an attribute name, the reading loop stops, the rest of the header is dropped and the record is kept | never raised | The ledger held the specification's sentence about tabs. Passages were matched to functions by shared words, so the hunters were shown the table of contents and not the algorithm | A function is shown the passages its own rules were read from. The questions ask how a parse can stop before its input does, and what is kept |
| A completion flag left unset on one path: a setup step runs again and undoes what a callback installed | never raised | An investigation saw it and called it "only redundant work" without reading the caller | A case an investigation sets aside becomes a point for the verifier. The decision question asks about a step that runs twice. Prompts list the fields a function writes that others read |
| A pooled connection carries a client certificate to a transfer that asked for no TLS | rejected | Two investigations, triage and the verifier each named the case and set it aside: "more protection than it asked for" | A rejection is a statement about the code, never about consequences (below). The decision question tests reuse from both sides |
| A line too long, written by a server's cookie, aborts the next load of the cookie file | rejected | The verifier agreed it happens, called the file trusted and the effect a quirk | The same rule. Data the program stored from outside is outside data when read back |
| A peer keeps a read loop running past the transfer's time limit | rejected | The point named a wrong mechanism, and nothing asked what ends a loop the sender keeps feeding | The surface question and the resource class ask it: a bound is something no input avoids |
| Host-key options skipped after a redirect to another scheme | not verified | Raised correctly, rated 0.12 by triage on a guess about callers it was not shown, behind six seats | Nothing kept: a rule against such guesses measured worse ([below](#triage-against-verdicts-the-curl-scan-already-had)) |
| Unbounded recursion over nested parts | not verified | Barely raised: one low-scored point about something else | The resource class names recursion and loops without a bound |

**The common thread is dismissal.** In five of the eight, some pass had
the behaviour in front of it and let it go: an investigation called it
redundant work, two investigations and a verifier called it more
protection than was asked for, a verifier called it a quirk, another
closed with the project's policy, and triage guessed that callers it
could not see made it safe. The verifier may no longer do that: `rejected` says the
code prevents what the point describes, a rejection lists the cases
its quoted guards do not cover, and one that names such a case is
refused unless the project's own documentation, by quote, makes the
case intended. What a defect is worth is carried by its severity,
trigger and policy quotes, which rank it and class its report.

### The lost cases, run again

Each of the eight was scanned once more, under the same protocol, with
the changes of the table above in place, and the flag case a second time
after one further change (32 M tokens in all).

| What was lost | Development round | Run again |
|---|---|---|
| A pointer kept by a pooled object that outlives its owner | never raised | **found**, confirmed: the `holding` investigation reported that the pooled connection's TLS context keeps a library context the easy handle frees |
| A tab ends an attribute name and the rest of the header is dropped | never raised | **found**, confirmed |
| A pooled connection carries a client certificate to a transfer that asked for no TLS | rejected | **found**, left plausible: no rule in the tree says either way |
| A line too long aborts the next load of the cookie file | rejected | **found**, confirmed |
| A peer keeps a read loop running past the time limit | rejected | **found**, confirmed: "no iteration or byte bound" |
| A completion flag left unset on one path | never raised | raised with the right mechanism once the prompt named the flag its callers test; rated 0.2 by triage and not reached in six verifications |
| Host-key options skipped after a redirect | not verified | not verified again |
| Unbounded recursion over nested parts | not verified | never raised |

Five of the eight are found. The three that are not were each lost
before a verifier saw them: what limits them is what gets raised and
what gets a seat, not what a verifier concludes.

### Fourteen known defects in one scan

The bench above names a defect's functions. A scan is not told where to
look, so one scan was given the eight source files that held fourteen of
the curl records at one commit (201 functions). It ran twice over the
same stored points: first as scans then ran, with 24 investigations
planned from the facts' shape and a ceiling of 80 verifications (55 M
tokens); then continued, with 24 more investigations aimed by the points
and the ceiling at 200 (30 M more).

| Stage | First run | Continued |
|---|---|---|
| found | 2 | **7** |
| raised, and still waiting when verification ended | 6 | 2 |
| never raised | 6 | 5 |

- **The first run was short of seats and looked in the wrong places.**
  It raised 847 points and verified 80, of which 35 were real:
  verification ended at its ceiling while 44% of its verdicts still
  found a defect. Its 24 investigations, planned before any function had
  been read, started in the functions of six of the fourteen. Nothing
  was rejected.
- **Every new find came from an investigation.** Of the five, three were
  reported by an investigation that began in a function the hunters had
  raised most in, one by the question that follows outside data through
  a read loop, and one was a case an investigation had set aside as
  harmless, which the verifier then upheld. Two of the five had never
  been raised by any per-function pass.
- **The queue was still paying when it was cut again.** Of the 120 new
  verdicts 96 found a defect (65 confirmed, 31 plausible), most of them
  rated low or informational; the last 40 still found one 62% of the
  time, with 348 eligible points waiting.
- **Two of the seven still missed were raised and never met a
  verifier**: a line limit that differs between the code that writes a
  file and the code that reads it, and the load that one refused line
  aborts. Five passes raised them; an older triage text rated them 0.12
  to 0.15 for a consequence that looked minor, and the queue was cut
  above them.
- **Five were never raised.** A second trust setting left out of the
  comparison that the investigation of the first was asked about twice;
  a public-suffix boundary; a check of direction in a state machine;
  reuse after a redirect. One has its defect in a file the scan was not
  given.

The grader is a model, and it was first given too little: its input was
cut to sixty points, and in a scan of many files those were the
investigations' findings from all of them, with none of the points of
the function asked about. Three cases read as raised after the first run
therefore read as never raised after the second. It now grades every
point, in batches, the function's own first; the figures above are from
that reading.

#### The same scan read by code

The set generator, given that tree and those files, finds thirteen of
the fourteen there: one fix applies only after other changes to its
file, so code cannot say its defect is in this tree. `setscore.py` then
reads the stored scan without a model. A defect is **at the fix** when
an upheld point quotes code within three lines of a line its fix
changes, spaces and the escapes of a string aside.

| Reading | Found, of 13 |
|---|---|
| The grader (a model, shown each fix's diff and every point) | 6 |
| At the fix (code, by place) | 9 |
| Both | 6 |

- **Place finds what the grader finds, and overcounts where defects are
  neighbours.** Every defect the grader found has an upheld point at its
  fix. Three of the nine rest on a point about another fault in the same
  lines: an option packet accepted at any time, beside the missing check
  of direction; a tab that ends a header's attributes, beside the
  public-suffix check; one missing field of a comparison, counted for
  the fix of each of the two fields it lacks.
- **Where a defect was lost can be read by code.** For the four that
  neither reading finds, code says three had points in their function
  that never met a verifier and one had an upheld point there about
  something else. The grader, once it was shown those points, says two
  of the three describe the defect and were never verified.

Neither reading is a measurement to tune on, which is why a scan set is
meant to run through reproduction. The scan upheld 131 points, 115 of
them at no known fix: by either reading it cost 9.5 to 14 M tokens and
thirteen to nineteen other reports for each known defect it reached.

**Where to look can be read from the points.** The same scan's points,
as they stood before any investigation or verdict, replayed without a
model (`hunt_plan`): how many of the fourteen have one of their
functions among the first N places investigations would start.

| Order of the targets | First 12 | First 24 | First 36 | First 48 |
|---|---|---|---|---|
| The facts' shape alone, kinds in turn (what the scan ran) | 5 | 6 | 7 | 7 |
| Functions by their best point | 4 | 5 | 9 | 9 |
| Functions by their length | 2 | 6 | 10 | 12 |
| Functions by the sum of their points' worth | 7 | 9 | 11 | 11 |
| Two by that sum, then one by shape, in turn (what a scan runs now) | 8 | 10 | 11 | 12 |

A point's worth is its triage estimate times its stake as forecast. The
sum over a function's points is what is expected to be found there, and
it orders functions far better than the best single point does: several
passes that each saw something say more than one confident guess. The
shape list reaches functions no sum points to, so the two are joined.

Fourteen defects in one tree of one project is a small sample, and the
replay counts where an investigation would start, not what it would
find.

### The first held-out set: libXi

The first scan of a project no change had been made with in view: the
X11 input-extension client library, five files at one commit, 16 known
defects (seven from the published records, nine from the project's
own fixes), the build, discovery, reproduction and patch layers all
run. 184 M tokens (64 M fresh); the discovery layer took 28 M of them.

| Stage | Defects, of 16 |
|---|---|
| A point upheld at the place of the fix (code) | **16** |
| Found, by the grader's reading of every point | 16 |
| A reproducer matched for a point at the fix | 4 |
| **Silenced by its upstream fix (found, by execution)** | **1** |
| Patched | 0 |

- **Discovery did what it does on the projects it was tuned on, or
  better**: a point at the place of every fix. The set was made with
  18 cases. Two of them, the only two the scan had no point at, fix a
  regression that a later commit, no case of any set, brought into one
  function; each names that commit (`Fixes:`), and the tree the scan
  read stores every class at the index the two fixes put back. Their
  defects were never in the tree, and the generator now leaves such
  cases out by name. The grader had read one of the two as found. The
  scan upheld 183 points, 40 of them at no known fix.
- **Here the per-function passes carried it**: a pass that reads one
  function raised a point at 15 of the 16, and one rests on an
  investigation alone. On the curl set every new find had come from an
  investigation. The defects differ in kind: a bound that a reply
  breaks is in one function, a decision that does not hold is spread
  over several.
- **Reproduction is where it was lost**: 130 candidates in 59 root-cause
  clusters, one reproduced. Three causes, none of them about libXi:
  - *A model's own allowance ran out* with a message the provider did
    not take for a limit, and 31 clusters each gave up within two
    minutes. The single patch the layer had to write went the same way.
  - *The sanitizer build had no coverage.* The build agent passed its
    flags as `configure CFLAGS='…'`, which overrides the environment that
    carried `--coverage`; no run knew what it reached.
  - *105 runs ended on the time limit waiting on the loopback peer*: the
    client sent one request more than the script answered and waited.
  Each is now fixed by code; a resumed scan makes the 31 interrupted
  attempts again.
- **The one reproducer is the right defect.** An integer overflow in
  sizing a device's classes, then a heap overflow copying them: the
  upstream fix of the class-parsing advisory silences it with the
  defect's lines still run. The four cases whose fixes touch those
  functions are "reproduced" by place; execution credits one.

Reproduction is the layer to work on next, and it can only be measured
by running it. This scan is what the reproduction layer was then fixed
by, and its outcomes were read for discovery measurements too, so libXi
is dev data for both layers now ([Held out, per layer](#held-out-per-layer)).

### The libXi scan, checked again

The stored libXi scan was resumed after the reproduction layer's fixes,
and its matched reproducers were checked against the upstream fixes with
the binaries pinned at each review of the measurement code, every check
scored by the reviewed scoreboard:

| Check | Binaries | At the fix | Reproduced | Silenced by the fix | Patched |
|---|---|---|---|---|---|
| 24 November | r17 | 16 | 13 | 8 | 6 |
| 25 November | r18 | 16 | 13 | 9 | 7 |
| 3 December | r19 | 16 | 13 | 9 | 7 |

The r18 check found two defects of the instrument, both since fixed: it
rebuilt the variant under the reproduction layer's limits, where the
project's threaded build deadlocked on its process limit, and the hang
sampler never started a program in a container, whose debugger split the
start command at its spaces. With both fixed, the r19 check ran 38 of
the 40 reproducers it can run on the tree as scanned, against 36, and no
count moved:

- The two ThreadSanitizer records the deadlock had kept from running now
  run: one fires on every replay, and one was silent on all three, a race
  that did not recur, which counts for nothing.
- The one record matched on a time limit now runs under the sampler, and
  its stacks place nothing: the driver waits in `poll()`, using no
  processor time, while the loopback peer still holds three of its six
  scripted replies, and the candidate is on no thread's stack. It was
  matched in the scan on the timeout alone, before hangs were placed by
  stacks. The check counts it for nothing; the precision proxy,
  which reads the scan's own records, still lists its point as reproduced
  by its own reproducer.
- The other record that could not run in either check names a build that
  builds nothing and runs a driver its files do not hold. It was accepted
  before such a record was marked as not self-contained.
- One reproducer of a class-parsing advisory, silent under that fix in
  both checks, now shows the defect's lines run there and counts as
  silenced; r18's replay did not show them. Another reproducer had
  silenced that defect in both checks.

Of the 40 matched records the check replays, 33 matched on a sanitizer's
report (18 AddressSanitizer, 12 UndefinedBehaviorSanitizer, 2
ThreadSanitizer, 1 LeakSanitizer), 6 on an assertion, 1 on the time limit
and none on the state observer: the rounds of review that hardened the
observer's and the sampler's records changed no libXi count.

### What the shapes select

The comparisons, copies and hand-offs that investigations start from,
counted on each project's tree without a model (`pairwise_report`):

| Tree | Functions | Comparisons | Copies | Hand-offs (`holding`) |
|---|---|---|---|---|
| curl `lib/` | 3,921 | 17 | 6 | 85 |
| OpenSSL | 23,442 | 76 | 37 | 695 |
| FFmpeg | 32,857 | 202 | 97 | 258 |
| krb5 | 8,742 | 19 | 11 | 202 |
| SSSD | 9,584 | 23 | 6 | 154 |
| GnuTLS | 7,473 | 2 | 1 | 112 |
| glibc | 19,594 | 39 | 18 | 18 |
| Wireshark | 150,437 | 49 | 19 | 2,628 |
| libXi | 141 | 0 | 0 | 0 |

The facts pass runs on every tree, on the 2 MiB stack a worker thread
has. It did not at first: a scan of FFmpeg stopped in this pass on a
table nested five thousand levels deep, until the tree walk kept its own
list of nodes. Wireshark's 150 thousand functions take six minutes.

**A function defined once per build configuration.** Files that define
a function twice, the implementation under one branch of a conditional
and a stub under the other, are common: curl has 120 such names, GnuTLS
155, krb5 106, SSSD 47. A call used to reach one definition, often the
stub, and where the grammar read only the stub the implementation was
not in the facts at all. With every definition counted and reached by
a call, and then by a pointer as well (an address taken directly or
through a table):

| Tree | Functions reachable from an entry point, before | Reached by a call | And by a pointer |
|---|---|---|---|
| curl (tuned on) | 4,281 | 4,446 | 4,452 |
| krb5 | 6,577 | 6,655 | 6,661 |
| GnuTLS | 4,833 | 4,880 | 4,888 |
| SSSD | 8,302 | 8,309 | 8,309 |
| libXi | 141 | 141 | 141 |

The pointers add 214 call edges in curl, 20 in krb5 and 36 in GnuTLS.
With tables of one name taken in path order, the facts of a tree are
the same on every run: two runs over krb5 had given 42,079 and 42,075
call edges, a reference to a table that two crypto backends define
going to either.

**What sits beside a compared object.** A comparison or copy whose type
is held by value in a larger struct, through which a caller reaches it,
is shown the members beside it there that are read together with the
type's fields. Counted without a model: curl `lib/` 5 of 20 such
functions, 34 lines; OpenSSL `ssl/` 2 of 14, 12; krb5 2 of 97, 6;
GnuTLS 2 of 90, 4; SSSD 2 of 29, 8. For the connection-reuse comparison
of the curl audit set, the setting whose omission was one of the known
defects stands first, and the one behind another is in the list.

**What a limit is worth.** A hunter is shown the definitions of the
constants a function uses that hold a number and of the macros it calls
that compute; where the function's own file defines a name, that file's
definitions alone, unless they are all defaults. Counted without a model
(`pairwise_report`):

| Tree | Functions | Shown at least one definition | Lines in all |
|---|---|---|---|
| curl `lib/` (tuned on) | 3,922 | 1,217 | 2,506 |
| krb5 `src/lib/` | 4,138 | 1,455 | 3,379 |
| GnuTLS `lib/` | 4,192 | 2,473 | 6,041 |
| libXi | 141 | 39 | 42 |

Before a file's own definition was preferred, the definitions of
headers that sort first were shown beside it or in its place: in krb5 a
cipher header's `BLOCK_SIZE` in 13 functions of files that define their
own; in curl one QUIC backend's stream limits in the other's functions.
Preferring the file's own took 2 lines off curl's count, 27 off krb5's
and 5 off GnuTLS's. A definition made only where the name is not yet
defined (`#ifndef NAME`) is a default, and says so; where a file's own
are all defaults, the headers' are shown after them. krb5's logger.c
defaults `MAXHOSTNAMELEN` to 256, while a header of the tree defaults
it to 64 and, on Linux, a system header the file includes says 64
first: shown the 256 alone, a hunter read the value the build skips.
That put 7 lines back in krb5's count, most of them another header's
`MIN` or `MAX` beside a file's own, and none in the others'.

**What one arm checks and its sibling does not.** A call that one arm of
a `switch` or an `else if` chain makes under a test of a struct member,
and a sibling arm makes without one, of a member the function only
reads. Counted by the facts pass itself (`arms_report`), each function
once however many such calls it holds:

| Tree | Functions in the set's files | With an arm difference | Functions in the tree | With an arm difference |
|---|---|---|---|---|
| curl, the stored scan's eight files (tuned on) | 201 | 5 | 5,665 | 49 |
| libXi a340bc0424, the five files of its scan (dev since it was read) | 56 | 1 | 137 | 1 |
| FFmpeg fd9a8f25a0 | 210 | 3 | 30,912 | 230 |
| FFmpeg b21727ae6f | 168 | 2 | 31,156 | 230 |
| glibc | 109 | 0 | 16,871 | 48 |
| GnuTLS | 114 | 3 | 7,078 | 39 |
| krb5 | 232 | 3 | 8,199 | 22 |
| libXi 3a0adabd16 | 55 | 1 | 138 | 1 |
| SSSD 79821dc9ab | 234 | 0 | 9,552 | 22 |
| SSSD 42db412156 | 183 | 0 | 9,551 | 22 |
| Wireshark | 114 | 1 | 137,264 | 266 |
| The sets held out when it was measured, libXi's among them (the trees: one per project) | 1,419 | 13 | 210,257 | 628 |

- In curl's TFTP client `tftp_send_first` is selected on `UrlState.upload`:
  `tftp_connect_for_tx` and `tftp_connect_for_rx` are called in the OACK
  arm after a test of it and in the ACK and DATA arms with none, the two
  calls the upstream fix guards. On the tree at that fix (63dd390f) the
  two are gone, and the fix's own new check in the DATA arm of
  `tftp_receive_packet` makes one, against the ERROR arm. In libXi the
  one selection is `XInputWireToEvent`'s `memcpy`: the DeviceStateNotify
  arm tests `classes_reported`, and the two state-notify arms that fix
  c4cbdcf7 guards do not. The member is filed under
  `XDeviceStateNotifyEvent`, the type `sev` is first declared with in
  the function, where that arm's own `sev` is the wire event: a local
  has the type of its first declaration, as it has for the touches.
- The measurement that proposed the reading counted pairs (a selection
  and a callee) with a prototype over a parse of its own: 21 in 14
  functions of the sets' files, 1,361 in 682 functions of the trees.
  Before its noise rules the facts pass finds the same 21 in the sets'
  files, and in the trees the same pairs on every tree but FFmpeg's,
  GnuTLS's, krb5's and Wireshark's, 1,353 in 679. In each FFmpeg tree
  one pair more, in a definition the grammar loses and only its second
  reading holds. In Wireshark three fewer and in GnuTLS one: an arm that
  tests the value it hands the call (`if (t2i->info_level == -1) … else
  proto_tree_add_uint(…, t2i->info_level)`, GnuTLS's DANE matcher
  comparing the two sizes before `memcmp`) had counted as one without
  the test. In GnuTLS three more and in krb5 two: a macro's replacement
  is read past the comments in it, where the grammar's reading of it
  stops, and a call made through a parameter (`gssrpcint_printf args`)
  is a call: GnuTLS's handshake macro `IMED_RET` and krb5's `L_PRINTF`
  then call a function that takes a format, and are left out as such.
- A function-like macro whose replacement calls nothing makes no call:
  against the facts without the rule, it takes away 17 differences in
  curl (`STRCONST`, `FALLTHROUGH`, `DEBUGF`, `VERBOSE`), 203 and 213 in
  the FFmpeg trees (`AVERROR` 160 and 166 of them), 8 in glibc, 14 in
  GnuTLS and in krb5, 2 in SSSD and 17 in Wireshark. A local that holds
  a copy of a member is the member where it is tested: it adds 7 in curl
  and takes one away, adds 40 in each FFmpeg tree and 35 in Wireshark,
  and up to 4 in the others. FFmpeg's `AVERROR` counted as a call until
  a declarator read inside a body stopped counting as a function of the
  tree: after a directive that splits an `else if` chain, error recovery
  reads `else return AVERROR(EINVAL);` as a declaration. With both rules
  FFmpeg goes from 281 and 283 functions to 230, Wireshark from 258 to
  266. In the sets' files the rules took away one FFmpeg function,
  `ff_get_buffer`, whose `AVERROR` returns were all it had.
- Each function's prompt showed at most four differences, the first in
  the order the facts record them (callee by name), and did not say how
  many it left out. Replayed on dev and trial trees, each whole
  (`arms_display`, no model; curl's is the tree the change was designed
  on, and its design measured none of the others), that hid the lines
  below; every one is shown now, a tested line's text once, up to 40 a
  function, which none of these reaches:

  | Tree | Functions with a difference | Lines | Hidden by four | Largest function now |
  |---|---|---|---|---|
  | cJSON 6d9f244 | 4 | 6 | 0 | `create_patches`, 3 lines, 1,457 characters |
  | zlib c21cbec | 3 | 6 | 0 | `inflate`, 2 lines, 1,096 characters |
  | libpng a70313d | 14 | 53 | 18 (34%) | `png_image_read_colormap`, 12 lines, 4,025 characters |
  | libexpat f1368246 | 4 | 43 | 32 (74%) | `doProlog`, 24 lines, 9,762 characters |
  | libexpat at 6890c80750's parent | 4 | 44 | 33 (75%) | `doProlog`, 25 lines, 9,778 characters |
  | libexpat at 4007706509's parent | 3 | 23 | 13 (57%) | `doProlog`, 12 lines, 4,712 characters |
  | libxml2 2034036d | 81 | 201 | 53 (26%) | `xmlRelaxNGValidateState`, 25 lines, 6,685 characters |
  | curl, the audit scan's tree (tuned on) | 49 | 91 | 7 (8%) | `http_add_hd`, 7 lines, 2,483 characters |
  | OpenSSL 6028c0654e | 77 | 233 | 66 (28%) | `run_script_worker`, 34 lines, 9,573 characters |

  In libexpat's history two fixes add the test a sibling arm made: at
  6890c80750's parent the handler call left unguarded in `doProlog`'s
  `XML_ROLE_DOCTYPE_CLOSE` arm was the 20th of its 25 lines, and at
  4007706509's parent the `epilogProcessor` call that ignored a stopped
  parser was the 2nd of `doContent`'s 9; both are shown now. The block
  for `tftp_send_first`, its heading and its two lines, is about 1,000
  characters, some 250 tokens, in every prompt that shows the function;
  the heading alone is some 650.
- On Wireshark, the largest held-out tree (137,264 functions in its `.c`
  files), the facts pass took 3% longer with the arm differences: 380 s
  against 370 s, and 558 s against 541 s, each pair run side by side on
  a machine other work shared, with 4% more processor time in both. Its
  peak memory went from about 660 to 820 MiB: what extraction keeps of
  the dispatches and the names the files call until every file is read.

**A full scan can ask few of the questions.** On the stored full scan
of curl the shapes alone make 808 investigation targets (400 decisions,
282 surfaces, 105 lifecycles, 21 comparisons) for a default of twelve
investigations, and most of the functions the curl fixes touched were no
target or a decision target several hundred places down. The
function-scoped figures above say what the pipeline finds when it
looks; [where it looks](#fourteen-known-defects-in-one-scan) is a
question of its own.

### Cautions

- The grader is a model. It was given the published description, and a
  reply it could not parse once read as "not a defect fix"; the grader
  now refuses such a reply, and the case was graded again.
- The model may have read about the older records: 21 of OpenSSL's 22
  cases were fixed before July 2026, so its seven of seven is the
  figure here that says least. Of curl's 33, 24 were fixed after.
- Losses that look like chance are not always chance: two parallel runs
  of one investigation settled on the same invariant in every case
  where both ran. A second run now comes after the first and is told
  what the first tested.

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
the scan's first completion. All four scans predate the logic family,
investigations and triage.

**zlib.** Every layer in 48 minutes. Reproduced: a sentinel collision in
`inflateMark` and two NULL dereferences. Two patches were rejected for
the right reasons: one changed a documented return value, the other
left the reproducer firing.

**libexpat** (commit f1368246, recall-maximising settings).

- Found: four heap use-after-free clusters under ASan and nine logic
  defects by driver assertion.
- The maintainer accepted two of the first four advisories as valid
  defects without an attack vector and declined two as documented
  behaviour. Both declined advisories had been rated HIGH. Discovery
  now reads the whole tree's documentation and sets documented
  behaviour aside before reproduction.
- The provider's safeguards refused the reproducer prompts of three
  clusters. They stay in the index with the verifier's evidence.
- Eight of eleven accepted patches put their test into expat's own
  test files.

**libxml2** (commit 2034036d, two passes).

- Found: 94 reproduced records, among them 15 heap use-after-free, 9
  heap buffer overflows and 7 NULL dereferences. Thirteen reproduce
  only with an injected allocation failure and are reported one
  severity step lower.
- Of 13 reports sent, one was declined as a call that was never
  supported, three were withdrawn as caller misuse, nine stayed open.
  The other 54 were read by hand first and 11 were kept: the verifier
  itself had marked 33 as reachable only by misuse, and ten needed
  structure fields set by hand or contrived buffers. Reproduction now
  leaves the first kind out, reads the reproducer's source for the
  second, and a report says whether it is a vulnerability or a bug.
- The 49 accepted patches were checked against their reproducers and
  their own drivers only: none put its test into libxml2's suites, and
  the suite ran against a build without the patch. The patch layer has
  since been corrected; these patches have not been validated again.
- 36 of the 51 hours were spent holding for the provider's five-hour
  usage window.

**curl** (master after 8.23.0, OpenSSL build). 41 root causes
reproduced, 34 with accepted patches and regression tests. Of the pull
requests the operator has opened so far, one was merged and one turned
out to be fixed on master already.

## Discovery benchmarks

A bench case is a known fix: the commit before it is the vulnerable
tree, the fix is the fixed tree.

### A bench from two projects' own fixes

`scripts/selfbench.sh` writes cases from a project's recent fixing
commits. The first six it wrote for libxml2 and for libexpat, each scan
narrowed to the function the fix changed, four verifications, graded.

| Project | Commits that fix a defect | Found on the vulnerable tree | Still reported on the fixed tree | Tokens (12 scans) |
|---|---|---|---|---|
| libxml2 | 6 of 6 | 4 | 0 | 12.8 M |
| libexpat | 4 of 6 | 2 | 0 | 22.8 M |

- Found: a wrong context pointer passed to a callback, a leaked
  handler, UTF-8 lead bytes from `0xF8` accepted as four-byte
  sequences, hash entries created with the wrong size, and two more.
- Missed: an unchecked `strcat` and a cache race (a different defect of
  the same kind was reported in each function), a handler reset by a
  callback, an integer truncation. Three of the four were lost after
  generation: one rejected, two never verified.
- Two libexpat commits are hardening; the grader set them aside.

Counting "some point survived in the function" would have read 10 of 12
on the vulnerable trees and 9 of 12 on the fixed ones. Only the graded
figure means anything.

### Hand-picked CVE cases

| Case | Result |
|---|---|
| zlib CVE-2022-37434 (heap overflow in `inflate`) | detected and confirmed, ranked 1 of 252; 4.7 M tokens |
| the first upstream fix of that CVE | a confirmed NULL-dereference regression that fix introduced; now its own case |
| zlib CVE-2016-9843 (out-of-bounds pointer formation) | missed on both trees; no sanitizer reports this defect |

These ran with operator hints that named entry functions. The cases no
longer carry hints and have not been run again. A second generalist
pass (`ensemble = 2`) on the first case added 36% more raw points, the
same number after dedup, and 24% more tokens. It stays opt-in.

### Logic defects: three curl advisories

Three decisions that did not hold, used as bench cases while the logic
family was built: a connection reused across trust-store settings, a
`Secure` attribute lost to a tab, a cookie scoped to a public suffix.

| Run | Reuse across settings | `Secure` lost to a tab | Public-suffix cookie | Fixed trees |
|---|---|---|---|---|
| whole file, new lenses off | missed | missed | missed | not run |
| whole file, new lenses on | raised, then rejected | never raised | never raised | clean |
| one function, rule ledger | nothing survived | found once in three runs | raised, not verified | clean |
| one function, four investigations | a sibling **found**; in a later run the defect itself **found** | not raised | **found** | clean for both finds |

- **Reuse.** One run of the decision question found that the flag for
  automatic client certificates sits outside the compared structure;
  another found the same of the native CA store, which is the
  advisory. Both are real, and upstream has fixed both. Two runs of one
  question do not find the same things.
- **Public suffix.** Nothing in the function looks wrong. The decision
  question raised it with the passage of the cookie specification from
  the ledger and the tree's own cookie document. It was verified only
  once reserved seats stopped counting against a family's share.
- **A verdict that did not hold still.** A finding that two cookie
  prefixes are matched case-sensitively was rejected once (and the
  second look upheld that) and left plausible twice. Where a rule is
  disputed, a verdict is not stable from run to run.

**A rule that misfired.** Early function-scoped figures were taken with
a rule that asked a rejection to account for every writer of a struct
field it named, where any word that is also a field name counted: 826
of 855 such mentions were ordinary prose. The rule now needs an
identifier-shaped word or a member access. Graded detections were not
affected; two cases run again cost 1.5 M tokens instead of 2.8 M.

## Ordering the verification queue

### Where the points go

Read from the stored records of the three full scans:

| | libexpat | libxml2 | curl |
|---|---|---|---|
| Points after dedup | 1,367 | 13,698 | 13,432 |
| Verified | 300 | 299 | 300 |
| Confirmed or plausible | 33 | 170 | 73 |
| Functions with a point | 322 | 2,419 | 2,607 |
| Functions with a verified point | 154 (48%) | 254 (11%) | 252 (10%) |
| Real points that input alone triggers | 29% | 10% | 16% |
| Discovery tokens: generation / verification | | 400 M / 37 M | 311 M / 28 M |

- On the two large trees nine functions in ten that drew a point never
  had one looked at, and generation took eleven tokens for every one
  spent verifying.
- The cut fell inside bands that still pay. On curl, applying each score
  band's measured rate to its unverified points gives about 106 real
  points left behind, against 73 found.
- Seats were not spent where they paid: on curl the resource family
  confirmed 29 of 62 verified points, the spatial family 3 of 27.
- By generator score the share found real rose from 7.5% at 0.2
  (libexpat) to 93% at 0.8 (libxml2). On a large tree the cap, not the
  threshold, is the lever.

### Triage against verdicts the curl scan already had

The verdicts of the stored curl scan were hidden and the triage pass run
over every stored point of 150 sampled functions (about 24 k tokens a
call). Each judged point stands for as many points of the scan as its
kind was sampled down by.

| | Verifier found real | Verifier rejected |
|---|---|---|
| Refuted by triage, with a line of the code shown | 1 of 94 | 16 of 123 |
| Mean triage estimate | 0.34 | 0.22 |
| Mean generator score | 0.43 | 0.38 |

A real point ranked above a rejected one in 71% of the pairs by the
triage ranking, in 61% by the generators' scores.

**Who decides the trigger.** For points the verifier found real:

| The triage pass said | Real points | Input-triggered, per the verifier |
|---|---|---|
| input | 23 | 51% |
| caller | 58 | 10% |
| fault | 42 | 2% |

**The queue replayed** (559 points: 127 real, 22 input-triggered, 7 of
those of a memory, boundary or read class). Each cell is real / input-
triggered / of those, a serious class / worth.

| Seats | Generator score | Triage estimate | Triage estimate × stake |
|---|---|---|---|
| 56 (10%) | 26 / 5 / 2 / 5.7 | 21 / 6 / 1 / 5.7 | 21 / 8 / 2 / 7.8 |
| 112 (20%) | 37 / 7 / 3 / 9.1 | 41 / 11 / 2 / 10.7 | 39 / 13 / 4 / 13.9 |
| 184 (33%) | 58 / 8 / 4 / 13.3 | 69 / 17 / 3 / 17.2 | 55 / 17 / 6 / 17.5 |
| 279 (50%) | 79 / 11 / 5 / 17.4 | 92 / 20 / 6 / 22.1 | 74 / 17 / 6 / 20.9 |

The stake is the one the queue applies before a verdict: the trigger
factor drawn halfway to that of an unknown trigger, the class factor to
its square root. **At full strength it measured worse** (50 / 15 / 6 /
16.9 at a third of the seats), which is why it is drawn in.

**The estimate is of whether a defect is there, not of how much it
matters.** With the triage prompt saying so, run again on 150 functions
of the scan's first 299 verdicts: a real point ranked above a rejected
one in 80% of the pairs (generators' scores 70%); at a third of the
seats the estimate reached 55 real points where the scores reached 33.
Points rated 0.5 and above were real 68% of the time, those below 0.15
4%.

**A rule that was tried and not kept.** Triage was asked whether each
estimate rested on code it was shown or on a guess about code it was
not, and a guess was not allowed to lower a point below its generator's
score. The 62 points the rule lifted were real 10% of the time, against
33% for the rest; among low estimates, guessed ones were real as often
as grounded ones (8% and 7%). The rule cost real finds at every seat
count and was removed.

Cautions: seven input-triggered points of a serious class is a small
number to tune against; the points had been chosen for verification by
the generators' scores; the stored verdicts were issued before a
rejection had to be about the code.

### The stored scans replayed with the class alone

The three full scans predate the trigger, so only the class half of the
stake can be replayed on them (`rank_eval`, no model). Cells as above.

| | Seats | By likelihood | By likelihood × stake |
|---|---|---|---|
| curl (558 points, 130 real) | 111 (20%) | 41 / 7 / 3 / 10.1 | 32 / 7 / 5 / 11.5 |
| | 184 (33%) | 66 / 11 / 5 / 15.9 | 45 / 9 / 6 / 13.8 |
| libxml2 (299 points, 170 real) | 59 (20%) | 51 / 5 / 1 / 10.3 | 39 / 5 / 4 / 12.9 |
| | 98 (33%) | 73 / 10 / 3 / 16.4 | 61 / 8 / 7 / 20.6 |
| libexpat (298 points, 31 real) | 59 (20%) | 9 / 4 / 2 / 3.7 | 10 / 6 / 4 / 5.7 |
| | 98 (33%) | 16 / 8 / 5 / 7.4 | 16 / 8 / 6 / 8.0 |

The stake brings the input-triggered defects of a serious class forward
and finds a fifth to a third fewer real points in all: the ones it
passes over are leaks, unchecked results and crashes the application
has to cause.

### Where the specialists pay

On the three scans, specialists that ran on functions with no untrusted
input were the only source of 4,724 of curl's 12,514 points, 3,408 of
libxml2's 13,698 and 283 of libexpat's 1,367. Of the 367 points a
verifier found real, ten came from there alone: none reachable by
input, five reachable only by misuse. Every specialist but the logic
one now runs only where outside data is in play. In single-threaded
libexpat the concurrency family took 73 verifications and confirmed
only misuse; it now runs only where a tree uses threads.

### Comparisons the facts can see

Functions that take two objects of one struct type, read at least two
of its fields, write none and answer with a value. On curl the list is
headed by the function that decides whether two TLS configurations are
the same, followed by the ones that compare two sets of credentials,
two origins and two destinations. Each is handed to an investigation
with the fields it leaves out; the counts per tree are in
[What the shapes select](#what-the-shapes-select).

### Verification until it stops paying

On a copy of the stored curl scan, the 13,432 points were triaged and
verification went on in rounds from the 300 verdicts it already had.

| | Original run | Added by this run |
|---|---|---|
| Verifications | 300 | 260 |
| Confirmed / plausible / rejected | 57 / 16 / 227 | 34 / 25 / 201 |
| Share found real | 24% | 23% |
| Functions with a verified point | 252 | 417 in all |
| Tokens | 28 M verification | 38 M triage, 44 M verification |

- Verification ended on the yield floor, with 5,376 eligible points
  still unverified.
- The triage estimate predicted the verdicts where the scores had not:
  points it rated 0.4 and above were real in 20 of 47 cases, those at
  0.2 in 4 of 36.
- What was found is mostly minor: of 59 new real points the verifier
  rated 35 low and 20 informational.

Doubling the verifications held the share of real points where it was,
so the old cap had been cutting in the middle of what pays; and on this
tree what lay beyond it was low-severity.

### What dedup folded

A scan stores its points after they are folded. What was raised before
that is still in the answers the scan kept, so `dedup_replay` reads them
back and folds them again, without a model: once comparing a kept point
by the words of everything it absorbed, as scans ran until now, and once
as they run now, by its own text and with a decision point never folded
into a memory or resource point.

| Scan | Raw points | Kept: all it absorbed | Kept: as scans run now | Largest survivors stand for (raw points; functions they came from) |
|---|---|---|---|---|
| curl, eight files (tuned on) | 2,708 in 201 functions | 840 | 1,209 | 73, 63, 32, 26 (from 11, 8, 4, 2) → 14, 14, 13, 12 (from 1, 1, 2, 1) |
| libXi, five files (held out then, dev data since) | 1,111 in 56 functions | 189 | 337 | 91, 89, 44, 38 (from 3, 5, 3, 4) → 19, 19, 17, 15 (from 2, 1, 2, 2) |

- **Likeness chained.** Each point a survivor absorbed added its words
  to what the next was compared with, so a point unlike the first was
  folded in for resembling the tenth. One survivor in curl's TFTP
  receive path, titled for data being written before a later check,
  stood for 63 raw points of eight functions: a block number read with
  no length check, an option packet accepted in any state, a peer
  address pinned from the first datagram, an error string logged
  unfiltered.
- **A known defect went that way.** A point saying that received data is
  delivered whatever state the transfer is in, which is one hunk of a
  published fix, was raised by the decision specialist and folded into
  that survivor. No stored point carried its text, and triage and the
  verifier never read it.
- **It is worse where defects cluster.** In libXi one survivor stood for
  91 raw points in a function for which two out-of-bounds reads were
  published and more were fixed since: whatever the scan raised there,
  one verdict was all it could get.
- **By its own text, a survivor stands for restatements.** The TFTP
  function keeps 17 points, the seven ways the address pinning was
  described among them as one.
- **A decision and a memory fault at one place are two points.** They
  are settled by different evidence, a rule quoted and asserted or a
  sanitizer's report, and one verdict cannot answer for both. That
  keeps 114 more points apart on curl and 23 on libXi.

The cost is a longer queue: 44% more points on curl and 78% more on
libXi, for the same verifier seats.

### The check that decides "found", checked

`upstream_check` was run on the stored full scan of curl before it was
used on anything else: 41 root-cause clusters with a matched reproducer,
no model, 25 minutes.

| Step | Result |
|---|---|
| The reproducers run again on the tree as scanned (the control) | 38 fire, 2 are silent (a hang that leans on timing, a data race), 1 could not be run |
| Three of the scan's own accepted patches, each put in as if it were an upstream fix | each silences the reproducer of its own cluster, with the defect's lines still run, and no other: 37 keep firing |

So the check tells one defect's fix from another's on real builds, and
the control matters: two reproducers in forty-one no longer fire when
nothing has changed, and without it they would count for every fix.

The same replay answered a question a review had left open. Two of those
patches had been accepted on runs whose output was cut at 16 KiB, with a
leak report in the part that was lost. Read whole, both runs are leaks
of what hangs on a handle the driver never released, placed past the
driver's own allocator in code the patch does not touch: both patches
stand. The first rule tried for it would have refused one of them, which
is how the rule for leaks came to ask who lost the block and not where
it was allocated.

## Layer measurements

**Build synthesis** (`scripts/trials.sh`, from a bare `ubuntu:24.04`):

| Project | Files | Attempts | Agent steps | Compile-db coverage | Tests | Wall |
|---|---|---|---|---|---|---|
| cJSON | 53 | 1 | 3 | 73% | pass | 93 s |
| zlib | 78 | 1 | 3 | 38% | pass | 104 s |
| libpng | 102 | 1 | 3 | 32% | pass | 254 s |
| curl | 1063 | 1 | 4 | 45% | 1753 of 1753 | 595 s |

**Context.** cJSON (447 functions): 224 calls, 2.1 M tokens, 16
minutes; a function unit costs about 9.5 k prompt tokens. libxml2: 17.6
M tokens and 2.4 hours for 2,859 units. The clang pass on cJSON added
309 call edges that macros had hidden.

**Facts.** In curl 15 functions were ones the grammar gives up on,
among them two that set up and check TLS; they had spans and callee
names and no field touches. Read again on their own they have facts.

**Reproduction, patching and reports on cJSON.** Three clusters
reproduced within two iterations (0.43 M tokens), three patches
accepted at the first attempt with a regression test in the project's
framework (1.05 M), one byte-for-byte the upstream fix; three
advisories for 28 k.

**Test conventions.** For libxml2 the agent recorded eight suites and
where a C test is appended and registered (35 calls); for libexpat one
suite and the three files a new test file must be listed in (12 calls).

**Logic points through the loopback peer.** Three logic points
confirmed on curl by quoted rules (two in MQTT state handling, one in
SMTP command construction) were reproduced by a driver assertion with
the peer sending scripted replies: 5 model calls and 135 k tokens once
three obstacles in the reproduction tools were removed.

**Who is offered a campaign, and where its fault counts.** The rules
were replayed by code, no model, on 18 stored scans: the libexpat,
libxml2, curl, cJSON and zlib trials, a curl bench scan, eleven OpenSSL
CVE scans and libXi's set.

- Of 740 upheld points, 116 fit. Offering a campaign to a point the
  verifier left to an observed state where it also predicts a
  sanitizer's report lets in 18 the observed state alone would keep
  out: five points of the OpenSSL scans, among them those at the fixes
  of CVE-2025-9230, CVE-2025-11187 and CVE-2025-15467, and thirteen of
  libXi's. Refusing the signals a reproduction ran into keeps out 39, 26
  of them libxml2's. Taking the resource family by its
  unbounded-recursion entry lets in no upheld point: none of the entry's
  upheld points predicts asan, and thirteen unverified ones do.
- Of the 199 matched driver reproductions, the own-place rule accepts
  128: 122 by the fault's own stack, at most two calls below the
  candidate on the run's stack, and six more by the stack that released
  the block, uses of a block the candidate released before a later user
  read it, each released inside a call the driver made to a function
  that ends nothing it is given. A seventh the release stack would place
  is one the driver asked for: released by its call of the parser's own
  free function and used by its next call, it is left to a driver (that
  scan's facts were made before roles were mined, so the replay takes
  the free function's role from its code). By the facts' callees to
  depth two, matched by name at any depth below the candidate, the rule
  would accept 125. Two calls on the stack take one fault those did not,
  in a function the candidate called through a pointer the facts do not
  resolve, and leave out four they took, whose fault lies three to seven
  calls down: a data race of a concurrency point, which is never offered
  a campaign, and three uses after free the candidate's defect left to a
  later call, the seventh above among them. Each accepted reproduction
  is the candidate's own defect. Of the points that fit by class, 59 are
  accepted either way: a use after free the candidate's defect leaves to
  its second call, seven calls below it, is left out, and one whose
  block the candidate released is taken in by the release stack.
- Asked where a harness can get to them (`fuzz_offers`, on facts made
  again from each tree), the 693 upheld points that are not signals a
  reproduction ran into split by tree. In libXi's (dev data: read to
  make the rule) 83 of the 89 interface functions take a pointer to a
  type the tree never declares, 82 of them a `Display *`, and 179 of its
  183 points are refused, all 71 that fit among them; the 4 left are in
  its release function, which the caller triggers. In the other 17 scans
  none of 510 is refused, and the 45 that fit stay offered, the points at
  the fixes of nine byte-triggered OpenSSL memory CVEs among them. Two of those 45 are
  offered because the facts say nothing of them: a converter libexpat
  stamps out by macro, which the facts lack, and a replacement of
  `getenv` built only on VMS, which no interface function reaches. Of
  every function, 95.7% of libXi's are out of reach, 0.08% of OpenSSL's
  (types declared in its template headers) and none of the other trees'.
  On each scan's own facts, with the tree's typedef names read beside
  them, the same points are refused.

**Observability.** Event emission took 5 ms of a 181-second run; full
model input and output for its 26 calls took 129 KiB compressed.

## Pre-registered: the held-out runs of December 2026

This section was first committed at 08:45 on 3 December (`3de5c73`),
before any of the runs it describes. What the runs measure, the
readings of each arm registered then and the rule that decides are as
committed then, but for one narrowing of the readers' input that the
eighth amendment names. The conditions of the runs that came after
krb5's, the rules for a run that stops, the readers' procedure, further
readings and two secondary analyses were set by amendments: two before
anything of krb5's run was seen, four while watching it, one after
reading its summary, and one after two independent reviews of the
section, each before any run's scoreboard was read and before any
staged run ([the amendments](#the-amendments)). krb5's run was made
under the conditions registered before it started. Each commit was
pushed to the public repository as it was made, and GitHub keeps its
own record of the pushes.

### The code

- Commit `5a4a7b1`, its binaries pinned as `r19` (`scripts/pin.sh`): the
  scanner, the upstream check and the helpers the bench calls. Every run
  below is given them (`NGNOMES_BIN`, `NGNOMES_UPSTREAM_CHECK` and
  `NGNOMES_GRADER` for `setbench.sh`, `--bin` and `--check` for
  `stagebench.sh`).
- The measurement code marked reviewed at `0c37b8f` (marker `b76147b`).
  It differs from `5a4a7b1` in tests, documents, the marker and one
  measure of `compare.py`, clusters reproduced per million fresh tokens,
  in which the fuzzing decision is stated. The upstream check's code is
  the same, so the gate holds the pinned check to the review, and every
  run starts through `measured.py gate` without `--unreviewed`.
- The models and settings are those the configuration names
  (`--print-config`): reproduction by `claude-fable-5-2`, at most 60
  clusters a run, refused clusters not made again (`retry_refused` off),
  a cap of 300 M fresh tokens a scan, raised from 150 M before these
  runs, except where [the limits](#limits) say otherwise. Each run's
  manifest records them, and the models its calls named. The user's
  configuration names the tiers by the provider's aliases (`sonnet`,
  `opus`), which on 3 December answered as `claude-sonnet-5-5` and
  `claude-opus-5-5`; the staged runs' two configurations name those
  ids, since an alias can come to stand for another model with nothing
  in the records to show it, and the provider (`claude-code`), as the
  configurations `setbench.sh` writes do.

### The runs

1. **krb5, the held-out reproduction milestone.** Set `krb5-964fca1305`
   (`bench/sets.json`: 10 known defects in 10 files), held out for every
   layer. One run of `scripts/setbench.sh --sets krb5-964fca1305 --until
   reproduction --cutoff 2026-06-30`: a discovery scan of the set's
   files, its scoreboard, reproduction limited to what the scoreboard can
   credit, the upstream check, and the scoreboard again. Fuzzing off.
2. **capstone, fuzzing off against fuzzing on.** Set
   `capstone-0055d669ed` (`bench/sets-capstone.json`: 12 known defects in
   9 files, every one fixed after the set's tree), held out for every
   layer. One run of `scripts/setbench.sh --file bench/sets-capstone.json
   --sets capstone-0055d669ed --until reproduction --cutoff 2026-06-30`,
   fuzzing off, as for krb5: the staged repeats need the build its first
   step makes, and its reproduction is capstone's own held-out
   reproduction measurement. Then `scripts/stagebench.sh` on that scan's
   discovery output with two configurations that differ only in
   `reproduction.fuzz.enabled`, four repeats each, the same pinned
   scanner and check, the default seed (`credited`), the arms' repeats
   taken in the order fuzzing off, on, on, off, off, on, on, off, each a
   `stagebench.sh --repeats 1` run labelled `capstone-fuzz-off-N` or
   `capstone-fuzz-on-N`, so that what drifts over the days falls on both
   arms alike. The arms are compared by `scripts/compare.py --factor
   config.reproduction.fuzz.enabled`, fuzzing off as arm A and on as
   arm B. The driver of the eight repeats, the checks it makes and the
   configurations of the two arms are in `bench/heldout-2026-12/`.

All 22 known defects were fixed after 30 June 2026, the cutoff the
scoreboards are read against (`--cutoff`).

### Limits

krb5's discovery stopped verifying at 15:07 on 3 December, with about
1,080 verdicts given and some 180 points still waiting. Verification's
own budget of 150 M tokens (`discovery.verify_token_budget`, cache
reads counted) stopped it, three minutes before the layer's time would
have: verification stops at 92% of the layer's six hours (15:10 that
day), so that the layer can end inside its time. libXi's verification
ran its whole queue, and capstone's set has 375 functions to krb5's
232. So capstone's discovery runs with neither limit:
`pipeline.budgets.discovery` and `discovery.verify_token_budget` are 0.
Under the registered limits capstone would have verified well under
half its queue. The runs are there to measure what reaches
reproduction, and what that costs is read from the tokens each run
spent, not set by a limit that cuts the run short. Discovery still ends
by its own rules: the queue running out, the yield floor, the ceiling
of 5,000 verdicts, each agent's steps.

Reproduction's time limit (24 hours: the layer's deadline is four
times `pipeline.budgets.reproduction`, which is six hours) is lifted
too, for capstone's base scan and the staged runs, for the same reason,
and because a staged repeat that runs out of time before trying every
cluster it is to try is not scored, and the fuzzing arm is the slower. A
campaign keeps its own limits, per campaign and per cluster, which read
the layer's time only where it has one.

Every registered run keeps the cap of 60 clusters a run
(`reproduction.max_clusters`) and tries the first 60 clusters it makes,
in their order, as a run under a budget does. krb5's met it: of the 103
clusters it made of the candidates its scoreboard can credit, it tried
60 and left 43, while its time did not bind (3 h 42 min of 24 h). The
seventh amendment lifted the cap for the staged runs and the eighth put
it back before any staged run: with every cluster tried, step 2 would
have taken about three times the tokens and the days, each day one more
in which a stop can lose a repeat, and it would have measured fuzzing
over the tail of a queue that a run under the shipped defaults (10
clusters) never reaches. What the cap leaves is read in the
[secondary analyses](#secondary-analyses). The two base scans differ in
the three limits lifted for capstone, discovery's time, verification's
budget and reproduction's time, and are alike in the rest, the 60
clusters, the 300 M scan cap and the six-hour hold among them.

The cap of 300 M fresh tokens a scan stays for the base scans. The
staged runs have none (`pipeline.max_tokens_per_scan` is 0), and they
hold through a provider's usage limit however long it lasts
(`llm.usage_limit_max_wait_secs` is 0; the default gives up after six
hours). A staged repeat that a budget or a failed hold stops is not
scored; with one repeat lost, three records against four cannot reach
the test's level (for values that do not tie, the least p is 2/35),
and the costlier arm is the one a budget would stop. A repeat's token
count starts at what the base scan spent through discovery, which now
has no limit of its own, so a scan cap would bind the repeats by how
much capstone's discovery spent. The guard that stays is the cap a
cluster (`reproduction.max_tokens_per_cluster`, 2.5 M fresh tokens a
tier), which with 60 clusters bounds a repeat. These settings are in
the two arms' files, which still differ only in
`reproduction.fuzz.enabled`.

With no time limit and no verification budget, the scan cap is the only
token limit on capstone's discovery, and discovery does not stop
cleanly at it: the layer fails, and the scan with it. On what krb5
spent that is unlikely; [when a run stops](#when-a-run-stops) says what
follows if it happens.

Capstone's three limits were written into the user's configuration at
19:23, after krb5's run and its scoring had ended and before capstone's
run started, by code that read them back through the pinned scanner: no
run's configuration changed while it ran.

Before these, the third amendment raised discovery's two limits only if
krb5's scoreboard left a known defect at "not verified", and the fourth
to 16 hours and 500 M tokens whatever it showed. The condition set a
parameter of one held-out run from another's known defects, on an event
that says little about capstone; it was withdrawn ten minutes after it
was made and never applied. A higher limit would still have cut short
what the runs should only count.

### When a run stops

The base scans:

- The operator stops the scanner (`kill -STOP`) ahead of a known usage
  limit and resumes it (`kill -CONT`) once the limit has lifted, so that
  no hold reaches the base runs' six hours, and records each pause with
  its times.
- A model that fails a call (an outage, or a hold past six hours) does
  not stop the scan: the call fails and the layer goes on without it,
  and code reads it from the summaries ("failed on the model", "MODEL
  PASSES STOPPED", clusters cut short by the model). A base scan whose
  discovery a failing model cut short is kept and reported as it ran: a
  later `--only discovery` would put discovery after reproduction, which
  the staged runs' plan refuses, and a base scan is not made again. Its
  copy (below) finishes the discovery. Clusters a failing model cut
  short in reproduction are made again by `--resume ID --only
  reproduction` with `setbench.sh`'s configuration, then the upstream
  check and the scoreboard, by hand.
- If the scan cap stops capstone's base scan in discovery, the scan
  fails; it is resumed from where it stopped once its run has ended,
  with the cap at 600 M, through the steps `setbench.sh` takes, by hand
  with the same binaries. If the cap stops its reproduction, the clusters
  it stopped are read as not found, and reported.
- Steps made by hand write their output to files that are hashed and not
  opened until every run is scored. Capstone's setbench and step-1b logs,
  record, check record, run report and scan records are hashed by code
  when its run ends, and the digests are committed before the first
  staged run (`bench/heldout-2026-12/capstone-digests.txt`). Step 2
  starts on its driver's own checks, not on those logs.

The staged repeats:

- A repeat stopped by a provider outage, a failed hold, a Docker or
  container failure, the death of its process, a stop of the host, or a
  change of the versions or the configuration while it ran measures
  nothing. Code classes the stop from its records, by the ways its
  clusters were left unfinished, never by what reproduced. Such a repeat
  is made again in its place in the order under a new label
  (`capstone-fuzz-off-2-again-1`), at most twice a slot, and the failed
  attempt's scan, record and log are kept and listed beside the
  comparison. A slot stopped a third time, or by anything else, ends
  step 2 as incomplete. Nothing else is made again, and no repeat is made
  again because of what it showed.
- A repeat that ran to a record that would not be compared (its upstream
  check or its manifest's observation failed) is completed by hand on its
  stored scan: the check its manifest names, the record scored again with
  `--checked` and annotated, its output kept unread. Where that cannot be
  done, the repeat is made again.
- After each fuzzing-on repeat, code reads its summary. A repeat in which
  fuzzing was unavailable stops step 2: one an outage caused is made
  again; a project that does not build for fuzzing ends step 2 as not
  made. A repeat whose own clusters offered fuzzing none is a repeat of
  arm B and is kept. Before the first repeat, `fuzz_offers --points` on
  the base scan's discovery output decides by code whether fuzzing is
  offered any point at all; if not, step 2 is not made.
- The reproduction model is never replaced: step 2 waits for it, and if
  it is withdrawn step 2 is reported incomplete.
- The claude CLI's and Docker's versions, the two arms' configurations as
  the scanner prints them, and the user's configuration file stay those
  of the first repeat, checked before and after each.
- No repeat starts once step 2's repeats have spent 1 B fresh tokens or
  after 31 December 2026; step 2 is then reported incomplete.
- The driver runs from the committed files in `bench/heldout-2026-12/`,
  and refuses a repeat while they differ from HEAD or the readers' code
  is not committed. It writes each repeat's output to a log of its own,
  read once every repeat is scored, and shows meanwhile only when each
  repeat starts and ends, its estimate (which carries the base scan's
  reproduction cost), whether fuzzing was set up, why one was not run,
  not scored or would not be compared, and how a stopped one stopped.

### Secondary analyses

Once every run above is scored and reported, two copies are carried on,
each in a data directory of its own, with `setbench.sh`'s configuration
but its data directory, no scan cap, no time limit, no verification
budget, an unbounded hold and a cap of 10,000 clusters (0 would be read
as one cluster), and the same binaries and measurement code:

- **krb5:** `--resume ID --only discovery`, with the set's files given
  as when it ran, so that verification finishes and the passes its
  budget kept from running are made; the functions reproduction is
  limited to read again from that discovery's scoreboard, as
  `setbench.sh` reads them; `--resume ID --only reproduction` with them,
  which makes the 43 clusters the cap left and what the new points add;
  the upstream check and the scoreboard, as `setbench.sh` runs them.
- **capstone:** `--resume ID --only reproduction` with the base scan's
  own functions, which makes the clusters its cap left (first, where a
  failing model cut its discovery short, `--resume ID --only discovery`
  and the functions read again); the upstream check and the scoreboard.

Each is reported beside its scan's registered result, as what the
limits cost in known defects reached and in tokens. A difference also
holds whatever drifted between the runs, the models among it. The
registered results are the runs above, and the copies change none of
them.

### What is read, once, after every run is scored

krb5's and capstone's results are reported apart, each with the limits
it ran under, and never pooled into one held-out figure.

- **krb5:** per known defect the last stage it reached; recall by
  execution (known defects whose reproducer its upstream fix silences,
  of those in the tree); defects reproduced; the other upheld points with
  the precision proxy; tokens per defect silenced. A known defect in
  code the scan's build does not compile stays among the set's known
  defects, as the scoreboard counts it, and is named apart; recall is
  given of all known defects and of those the build compiles. It is the
  first measurement on a held-out project since the reproduction changes
  made on libXi, and nothing is compared with it. Its verification
  stopped before its queue was done, and its reproduction tried 60 of
  its 103 clusters: the points it left without a verdict, the clusters
  it left untried, and the known defects among them, are read too, as
  not found.
- **capstone:** the base scan read as krb5's is. It is capstone's
  registered result, and no figure of the staged runs is set beside it.
  Per arm of the staged runs the clusters reproduced, the known defects
  silenced, the fresh tokens and the clusters reproduced per million
  fresh tokens, each with `compare.py`'s verdict at its level (p at most
  0.05, an exact permutation test over four records an arm). With them,
  read but deciding nothing: each repeat's values and the difference of
  the arms' means with its range; the clusters each repeat made and any
  fallback of its clustering; each arm's hours less usage-limit holds,
  its campaigns' own time and its clusters reproduced per hour; and, as a
  secondary readout, the arms over the clusters fuzzing is offered
  (`fuzz_offers` on each repeat's scan). The fuzzing setup is paid once,
  by the first fuzzing repeat that makes it: the deciding ratio uses
  each record's fresh tokens as recorded, the setup's included where
  they were paid (a first fuzzing repeat made again after an outage
  finds the setup made and pays none), and the setup's seconds and fresh
  tokens are given apart, with the ratio without them beside it.
- **Readers, blind:** every matched record of the runs, or where there
  are more than twenty for a project and an arm, twenty drawn with seed
  20261124, is shown to readers with the candidate's claim, its
  function's source, the run's report and the reproducer's sources,
  without the arm, the project's cases or the rule that accepted it.
  Each is judged the candidate's defect, another defect of the project,
  no defect of the project (the categories of the placement census in
  [the design](design.md#where-a-drivers-report-is-placed)), or cannot
  tell. The readers are `claude-opus-5-5` and `claude-sonnet-5-5`, not
  the model that wrote the reproducers, each reading each record once
  through the scan's provider. A record counts as the candidate's defect
  when both judge it so; a share is those records over the records
  drawn, and each reader's own share and each group's rate of "cannot
  tell" are given beside it. That rule falls hardest on the records
  hardest to judge, which replays of a campaign's input are, so it leans
  against arm B and keeps the default where it is. The records of each
  group (krb5; capstone's base scan; each arm, its counted repeats
  only) are its matched records less those of candidates promoted from
  an unexpected signal, ordered by run label and record id and, past
  twenty, drawn by Python's `random.Random(20261124).sample`. A promoted
  candidate's records are read apart and kept out of the shares, and so
  out of condition 3: its claim is written from that signal, and
  campaigns propose no such candidate. A record that replays a
  campaign's input shows that it does (its sources are code's replay
  main, the input and the harness), so the readers are not blind to the
  arm for it: arm B's share is given with such records and without
  them, and the decision reads it with them. The procedure is code
  (`bench/heldout-2026-12/readers.py`, its prompt with it), committed
  before the first staged run, tried on a development scan only, with
  its SHA-256 recorded beside it. The readers' verdicts are reported
  beside the scoreboards and change no score.

### What decides

Fuzzing becomes on by default only if all three hold: `compare.py`'s
verdict on clusters reproduced per million fresh tokens is that arm B,
fuzzing on, is better; arm B reproduces, on average, no fewer clusters
than arm A; and the readers judge at least as large a share of arm B's
matched records the candidate's defect as of arm A's. Otherwise it stays
off. Either way the numbers are reported as they came out.

A comparison that shows no difference, and a step 2 reported incomplete
or not made, are inconclusive: they keep fuzzing off and are no evidence
that it does not help. With four repeats an arm, the test reaches its
level only when every repeat of one arm lies above every repeat of the
other. The decision is taken with reproduction unbounded in time; under
the shipped defaults (a reproduction deadline of 80 minutes, 10
clusters, 20 M tokens a scan) a campaign's time competes with clusters,
which step 2 does not measure, and that is said beside the decision
with each arm's hours.

### What is not a result

A provider outage, a Docker failure, a usage-limit hold or a stop of
the host stops a run without measuring anything; it is handled as
[when a run stops](#when-a-run-stops) says, and the stop is reported. No
run is made again because of what it showed, and no code changes
between reading the results and reporting them.

### The amendments

Each amendment, when it was made, and what of the runs had been seen by
then. No run's per-defect scoreboard had been read at any of them.

| When | Commit | What it changed | Seen by then |
|---|---|---|---|
| 3 Dec 08:56 | `a19df9a` | The scan cap raised from 150 M to 300 M; the staged runs name model ids | Nothing: no run had started |
| 3 Dec 08:59 | `5bf05bc` | The arms' repeats in turn rather than in two blocks | Nothing: krb5's run was two minutes old |
| 3 Dec 15:22 | `ae1ec30` | Capstone's discovery limits raised if krb5's scoreboard left a known defect at "not verified"; withdrawn at 15:32, never applied | krb5's progress: stage records, progress counts, about 1,080 verdicts (634 confirmed, 255 plausible, 191 rejected), tokens, verification stopped by its budget |
| 3 Dec 15:32 | `9091983` | The same raise, to 16 h and 500 M, whatever krb5 showed | As above |
| 3 Dec 15:37 | `339beff` | Capstone's discovery without a time limit or a verification budget | As above |
| 3 Dec 15:42 | `cbc7366` | No reproduction time limit for capstone's runs; krb5's secondary analysis | As above |
| 3 Dec 20:00 | `9b95959` | No cap on clusters for the staged runs | Also krb5's reproduction: at 17:00, 15 of its first 24 clusters reproduced; at about 19:45 its summary (509 candidates, 103 clusters, 60 tried: 32 reproduced, 27 not, 1 never reached its file; 43 left by the cap) and its fresh tokens by layer (context 4.5 M, discovery 62 M, reproduction 37 M: 0.61 M and 3.7 minutes a cluster); capstone's progress through its build and the start of its context layer |
| 4 Dec 14:59 | this commit | After two independent reviews: the staged runs back to 60 clusters, with no scan cap and an unbounded hold; the rules for a run that stops, the base scans' among them, and the pause ahead of a usage limit; the readers' procedure, with promoted candidates' records taken out of condition 3's input; the order off, on, on, off, off, on, on, off; the secondary analyses written as commands, capstone's added; readings added that decide nothing; what the decision does not show | Also krb5's event stream (verification from 11:13 to 15:07); capstone's progress: in discovery at its pause at 21:04 and its resume at 14:13 on 4 December, and its fresh tokens at 14:50 (9 M in context, 49 M in discovery, its hunting at 410 of 487 functions); the two reviews, whose readers opened no record of a run |

Two commits corrected facts and changed no setting: `2260938` (the
lifted reproduction limit was 24 hours) and `d2e2537` (verification
stopped at 15:07, by its budget alone). krb5's scoreboard was printed at
19:22 into the log of a driver stopped earlier in the day. At 20:37 its
scored record, check record, logs and scan records were hashed
(`bench/heldout-2026-12/krb5-digests.txt`): since then the digests show
that none of them has changed; that none was read rests on the
operator's word throughout. The scripts and configurations that applied
the amendments are in `bench/heldout-2026-12/`.

Capstone's base scan was paused from 21:04 on 3 December to 14:13 on
4 December, its scanner stopped (`kill -STOP`) ahead of the provider's
usage limit. The scan went on where it was: no layer failed, and its
event stream holds no error, model failure or hold since; a call under
way when it stopped may have been made again, which the records cannot
show. It is a stop that measures nothing; its discovery's wall time
includes it.

## Not yet measured

- The held-out scan sets (krb5's is the next reproduction milestone,
  FFmpeg's stays held out).
- Fuzzing against no fuzzing, on capstone's set: four repeats an arm,
  the fewest `compare.py` can tell apart. krb5's set, the next
  reproduction milestone, is mostly leaks a campaign cannot match, and
  FFmpeg's and glibc's CVE trees were read to choose who is offered a
  campaign. Until then fuzzing is off by default
  (`reproduction.fuzz.enabled`). Off, fuzzing runs no campaign and adds
  no tool, prompt text, install or image, but the version that carries
  it reproduces otherwise than the one before it in ways no set has
  measured: the screen reads a driver's sources as the compilers read
  them in every mode and holds a run's commands to the rules of the
  compilers they run, line directives and flags that rename the files a
  report names among what it refuses; a run's reachability tells a run
  that matched, or raised another signal, nothing to change; an injected
  allocation failure is read from the run the record is made of, where a
  confirmation that reused its binary used to hide it; each record keeps
  its cluster's fresh tokens, of both tiers, and its wall time, and the
  layer's summary counts the strong tier's tokens too, which it left
  out; a layer's clock leaves out only the time held during it; the
  harness's installs into an image (gdb for the observer, git for the
  fix history) run in a container without the tree; and the facts
  record the tree's typedef names. The same version replays a
  reproducer as its reproduction made it, which no set has measured
  either: the plain build, where it has a directory of its own, is in no
  reproduction or check container, and in a patch container only where
  the project's suite runs on it (the reproduction agent's task says it
  is not there); the confirmation is made from an emptied reproducer
  directory with the matched run's files, by its own build and run, with
  the executions the match was allowed, which the record keeps, and a
  record whose files and commands do not rebuild its driver there is
  marked as such, neither flaky nor a step lower in severity; the patch
  layer replays each reproducer alone, from its own files, before its
  edits as after them, in containers laid out as the reproduction's,
  where its suite's baseline and the lint are measured too; and the
  upstream check replays each reproducer three times, reads an
  intermittent one apart and runs under the reproduction layer's limits.
  Both arms of the comparison run this version, so it sees none of
  these; a comparison with a scan of the version before does.
- The proxy for precision on a run whose reproduction covers what it
  upheld (`--reproduce-all`), and the ledger's first judgments.
- A scan set run through reproduction and patching: which known defects
  a reproducer of the scan stops reproducing under the upstream fix, and
  whether the patches written for them hold.
- A control: a set scanned again with every fix applied.
- The held-out half of the function-given bench on the current build.
- A full scan with investigations, the stake in the queue's order, the
  second look and the floors on yield and worth.
- The second look's overturn rate, and how often an overturned point
  then reproduces.
- The fix-history pass and the test of patterns on their own commits on
  any scan (the bench skips the build they need).
- The trigger forecast on a tree other than curl.
- What a model makes of an arm difference: whether the line makes a pass
  raise the point and a verifier keep it, on curl's and libXi's instances,
  on libexpat's two (at 4007706509's and 6890c80750's parents) and on
  selections of trees no design read, and how many false points it adds.
  Until then the line is off by default (`discovery.arm_differences`).
- The callees a decision's rules name, asked about on a scan set: whether
  the seats they take find more than the questions they push out, beyond
  the one controlled case, once a test that follows from the class has
  taken the place of the share of the tree's names chosen on curl's
  words. Until then they are off by default (`discovery.callee_targets`).
- The class a report is given by code against a maintainer's reading.
- The libxml2 patches under the corrected suite rules.
