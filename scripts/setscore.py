#!/usr/bin/env python3
"""How far one scan got with each known defect of a scan set, by code.

  setscore.py SETS.json SET_ID SCAN_DIR SRC_REPO [--window N] [--cutoff YYYY-MM-DD]
              [--grade GRADER PROVIDER] [--checked FILE] [--control-of TREE RECORD]
              [--json OUT] [--quiet] [--only-functions] [--review-queue OUT.jsonl] [--ledger FILE]
              [--gate RUN.measured]
  setscore.py --summary [--cutoff YYYY-MM-DD] OUT.json…
  setscore.py --status SCAN_DIR [LAYER]

A scan set (scripts/setbench.sh --generate) names a tree, files and the
known defects in them, each with the place its fix lands: the functions
that hold a changed line and the lines changed. The scan was told the
files and nothing else. This reads what it stored and says, per defect,
the last of these stages it reached:

  never raised     no point in a function the fix changes
  not verified     points there, at least one never given a verifier (a
                   placeholder verdict, no evidence and the verifier's
                   own words, Verification::unassessed, is none)
  rejected         every point there was given a verifier and none upheld
  elsewhere        a point there was upheld, but no upheld point quotes
                   code within N lines of a line the fix changes

                   A point found by execution, a signal a reproducer ran
                   into, promoted and confirmed by that run, was raised
                   by no hunter and upheld by no verifier: it decides
                   none of these four stages and is in none of a row's
                   counts of points raised, verified and upheld, which
                   counts it apart (`found_by_execution`)

  at the fix       an upheld point (confirmed or plausible, in any
                   function) quotes such code: its evidence names the
                   fixed function (`NAME:`, or the name and a qualifier
                   before the colon, `NAME (file.c:12):`; a point filed in
                   the function itself need not) and holds a line of it
                   that stands within N lines of a changed one
  reproduced       a reproducer matched for a point at the fix (its own
                   candidate, not another member of its cluster: a cluster
                   is a claim of one root cause, and the stage below is
                   what checks it)
  silenced         a reproducer of one of the defect's own points, a
                   point at the fix or a point in a function the fix
                   changes, no longer fires once the upstream fix is in
                   the tree (read from --checked, the record
                   `upstream_check` writes): what it reproduces is what
                   the fix removes. It counts whether the defect's lines
                   still run under the fix or are no longer reached. A
                   reproducer of any other point counts for nothing
                   here, so a reproduction limited to these points
                   (--only-functions) leaves out nothing that could be
                   credited. It does not need a point at the fix: one
                   filed in the fixed function, upheld by a verifier,
                   can be silenced (a point found by execution has no
                   reproducer the check runs)
  patched          a patch the patch layer accepted
                   (PatchValidation::is_accepted: every criterion, the
                   judge's included) exists for the cluster of one of
                   those silenced reproducers; `overlap` says whether it
                   changes a function the fix changes. Where the check
                   could not speak for the defect, a patch for the
                   cluster of a reproducer at the fix that it did not
                   answer for is counted apart (`patched_unchecked`), and
                   the defect stays where it was

The check is read reproducer by reproducer, of those it runs again: a
matched reproducer one of whose runs matched the prediction
(`replayable`, as `ngnomes_patch::upstream::replays` takes them). A
record promoted from an unexpected signal keeps only the run it was
found in, made for another point, so no check runs it again and no fix
can silence it; it leaves nothing unchecked. On the tree as scanned a
reproducer fires (on every replay the check makes of it), is silent (on
every one: it no longer fires, so nothing can silence it), could not
run, or is intermittent (it fired on some replays only, or the
reproduction layer found that it did not repeat); one that could not run
or is intermittent, and one the check did not run, is unchecked. With a
fix in, one that fires there is silenced, still fires, is silent with a
stacked fix's earlier fixes already (theirs, not this fix's), or could
not be run (it did not build, the build with the fix failed, or for a
stacked fix it could not be run with the earlier fixes in): unchecked.
A fix the check did not run (`checked: false`: it did not apply, its
earlier fixes did not apply or build, the check failed in the sandbox,
or a check cut short never reached it) leaves every reproducer of its
defect unchecked, whatever the control said of it. A defect the
check spoke for has `still_fires`, the reproducers at its fix that still
fire; one with a reproducer of its own left unchecked and none silenced
has none, and the recall line counts it apart. A defect with no
reproducer of its own the check runs has nothing a check could silence.

"At the fix" is a statement about place, not about meaning: two defects
in the same few lines are told apart only by `silenced`, or by a reader.
With --grade a model also compares the scan's points with each fix's
diff (the bench's grader); its answer is printed beside the code's and
decides nothing here.

A defect whose point at the fix sits in a cluster the provider's
safeguards refused to reproduce stays at the stage it reached, marked
"refused by the provider": nothing was concluded about it, and the
count of such defects is printed beside the others.

Beside the cases: what else the scan upheld (points at no known fix: a
point at a fix, or one whose reproducer a known fix silenced, is that
defect's; `upheld_at_no_fix_by_discovery` counts, by place alone, those
a verifier upheld at no fix, which a reproduction can change neither by
what it silences nor by what it finds), and what the scan cost, per
defect it reached. `at the fix`
is counted by whether a point stands at the fix, in every line of the
summary. A scan that did not complete is scored as it stands, and the
table says how it ended. For a scan that ran reproduction the record
says how its clusters ended (`reproduction`, by `outcomes`): one that
left clusters untried, cut short, or stopped before they concluded is
said to be so, since they read as tried and not reproduced; and, for a
scan that ran its patch layer, how that layer's clusters did (`patch`),
one it left untried or cut short reading as not patched. A stored
cluster with no record of its own each of whose candidates a later
cluster, or one with its representative's record, holds was made again
(`made_again`), and is no cluster to do: a copy an earlier version's
resume left beside the cluster it clustered again under a new id, or,
since a resume makes such a cluster as it was stored, one that went
with another cluster of its representative (`superseded`).

Recall is measured by execution (`silenced`); whether the other upheld
points are real is not, so beside it stands a proxy by execution: how
each such point's reproduction ended. A reproducer of its own matched
(with the signal it gave); the point was itself found by execution, a
signal of the target raised while another point was reproduced, which
the reproduction layer promotes to a candidate confirmed by its run and
no verifier ever upheld (its trigger reads unknown: nobody asked who
decides it); only its cluster's reproducer matched, made for
another member or the representative, which is a claim of one root
cause and no more (a promoted record is filed under the cluster it was
found in, but its candidate is no member, so it reproduces none of
them); the attempt concluded without a match; it never reached the
candidate's file (`non-viable`), the provider's safeguards ended it
(`refused`, as Reproducer::was_refused reads a record), the model cut
it short (`interrupted`, Reproducer::was_interrupted), or the scan's
token budget or the operator stopped it (`stopped`, as `outcomes` reads
the record), and none of these concluded anything; no attempt was made,
as for most of them when reproduction was limited to what the scoreboard
credits; it is a misuse of the interface no documentation describes that
no stored cluster holds (`misuse only`), which the intake leaves out
unless reproduction.include_misuse, so reproducing everything would not
have tried it either; or it is documented behaviour, a misuse of the
interface its documentation describes, which reproduction never takes. The --json record carries it
per point (`other_upheld`) and counts those found by execution
(`found_by_execution`), and --review-queue writes those points, with the
lines their verdicts quote, for a reader to judge. Judgments of readers
and maintainers are kept in bench/ledger.json (scripts/ledger.py;
--ledger names another file); where it holds judgments of the set's
project, the points that stand where a judged point stood, in its
class, are listed beside the proxy: as matches, never as decisions. A
ledger that cannot be read is named there and changes nothing else.

A check record (--checked) that ran none of the scan's reproducers it
can run was made before them, as when a resume replaced them: it is
read as no check, and so is one that could run none of them on the tree
as scanned, and one none of them fired for there (it then ran no fix
with them). A scan whose reproduction left no reproducer a check runs
has nothing to check. The --json record, written aside and moved into
place, carries how it was scored (`window`, and `checked_sha256`, the
hash of the check record read, with `check_binary`, the binary that
wrote that record as it names itself), the digest of the measurement code that
scored it (scripts/measured.py digest) and whether its review held then
(`reviewed`, and on what that rests, `review`). A run's own scoring
passes the run's record of its gate (--gate RUN.measured, as setbench.sh
and stagebench.sh do): its verdict holds the upstream check the run was
given and the sets file it reads to the review besides the code, and it
holds only while nothing the gate held has changed since and the check
record read was written by the check the gate held. Scored
without one, `reviewed` is the listed code's status alone. The
scoreboard and --summary say when its records were scored by different
code or by code no review held.

A row says whether the scan's build compiled the functions its fix
changes (`built`, from the scan's facts, which read the build's compile
database: false where it compiles none of them, null where the facts
had no database to say). A defect in code the build does not compile (a
platform's file, an optional library's) can be raised and never
reproduced; the table and the summary name such defects apart.

A set is dev or held-out per layer (`splits`: a project whose scans
were read to change a layer is dev data for that layer), so "by half"
reads each stage with the split of the layer that decides it: at the
fix with discovery's, reproduced and silenced with reproduction's,
patched with the patch layer's. A sets file written before `splits`
has its one `split` for every layer. Where the file names each layer's
dev projects (`dev_by_layer`), a set's `splits` must agree with them,
and one that does not is refused: a project added to a list by hand
would otherwise still be read as held out.

--control-of TREE RECORD scores the scan of a set's control: TREE is a
checkout of the set's commit with the set's fixes applied, and RECORD
the cases whose fix is in it (both written by `casegen.py control`). A
case whose fix could not be applied is left out and named. The places
are carried over to the control, the lines a case's own fix wrote there
taking the place of the lines it changed, and a defect that is still
"at the fix" there is a report the fix did not silence: a false alarm,
another defect in the same lines, or a fix that left something.

--only-functions prints, as JSON, the functions a reproduction must
cover for every credit above: those the set's fixes change and those of
the points upheld at a fix. setbench.sh writes them to
`reproduction.only_functions` once discovery is over.

--summary adds up the records several runs wrote with --json, leaving
out, by name, a scan that did not complete; a file given that is no
scored record (a run report or a review queue beside one, a file cut
short) is passed over, by name. Under the sums it says which code summed
them (`summed_by`: this checkout's measured code, by its digest, and
whether a review holds it, or with --gate whether it is the code the
run started on), beside the code that scored them. --status prints how a scan ended:
`Completed` only when it completed, and with LAYER only when it also ran
that layer and did not skip it (a layer that could not run records
itself as `skipped: …`). Nothing here knows any project.
"""
import functools, hashlib, json, os, re, subprocess, sys

STAGES = ["never raised", "not verified", "rejected", "elsewhere", "at the fix", "reproduced", "silenced", "patched"]
UPHELD = ("confirmed", "plausible")
HERE = os.path.dirname(os.path.abspath(__file__))
# The judgments the points of a scan are shown beside (scripts/ledger.py).
LEDGER = os.path.join(os.path.dirname(HERE), "bench", "ledger.json")
# The stages "by half" counts, counted as the summary's first line counts
# them, each with the layer whose split it is read with.
BY_LAYER = (("at the fix", "discovery", lambda r: bool(r["at_fix"])),
            ("reproduced", "reproduction", lambda r: bool(r["reproduced"] or r["silenced"])),
            ("silenced by its fix", "reproduction", lambda r: bool(r["silenced"])),
            ("patched", "patch", lambda r: bool(r["patched"])))
# How the reproduction of a point upheld at no known fix ended, what
# shows most first; the first three with the signal a matched run gave.
# Documented behaviour (a misuse its documentation describes) is never
# reproduced, and another misuse only where the operator asks for it
# (reproduction.include_misuse), so neither says anything of the
# reproduction limit.
REPRODUCTION = ("own reproducer", "found by execution", "through its cluster", "not reproduced", "non-viable", "refused", "interrupted", "stopped",
                "not tried", "misuse only", "documented behaviour")
SIGNALLED = REPRODUCTION[:3]
# What the reproduction and patch agents note (crates/ngnomes-repro/src/agent.rs,
# crates/ngnomes-patch/src/agent.rs, crates/ngnomes-orchestrator/src/llm.rs):
# the model stopped answering; the scan's token budget stopped the agent;
# the layer's deadline or the operator stopped the cluster before it
# concluded. A cluster's own cap ("cluster token cap reached") ends an
# attempt the configuration bounds, which is a try like any other.
UNAVAILABLE_NOTE = "model unavailable:"
SCAN_BUDGET_NOTE = "stopped: token budget exhausted"
STOPPED_NOTES = ("layer deadline reached", "skipped by the operator")
# The layers' own counts of the clusters they left without a record
# (crates/ngnomes-repro/src/lib.rs, crates/ngnomes-patch/src/lib.rs).
LEFT_COUNTS = re.compile(r"(\d+) (?:skipped for time|failed \(see notes\)|skipped \(no sanitizer (?:variant|image)\))")
BEYOND = re.compile(r"(\d+) cluster\(s\) beyond reproduction\.max_clusters")


def accepted(validation):
    """PatchValidation::is_accepted: every criterion holds. It applies,
    compiles, silences the reproducers with their landmark lines still
    reached (or no coverage to say) and no new signal, passes the suite,
    trips no screen, leaves the project's lint as it was, was judged a
    root-cause fix (or no judge was required), and has the regression
    test its conventions call for."""
    v = validation or {}
    fb, pa = v.get("regression_test_fails_before"), v.get("regression_test_passes_after")
    regression = (fb is True and pa is True) if v.get("regression_test_required") else (pa is not False and fb is not False)
    judge = v.get("judge")
    judged = judge.get("verdict") == "root_cause" if isinstance(judge, dict) else not v.get("judge_required")
    return bool(v.get("applies") and v.get("compiles") and v.get("repro_mitigated") and v.get("tests_pass") and v.get("landmarks_still_reached") is not False
                and v.get("no_new_signal") and not v.get("circumvention_flags") and v.get("lint_clean") is not False and judged and regression)


def unassessed(v):
    """Verification::unassessed: the verifier ran out of steps or answered
    in prose, and the record holds a placeholder verdict that says nothing
    about the point."""
    return not (v or {}).get("evidence") and str((v or {}).get("reasoning") or "").startswith("verifier ")


def verdict_of(p):
    """A point's verdict as the scoreboard reads it: none for a
    placeholder, which no verifier reached."""
    v = p.get("verification") or {}
    return None if unassessed(v) else v.get("verdict")


def names(line, function):
    """Whether an evidence line names `function` by its prefix, as a
    verifier writes the function a quote is of: the name and a colon
    (`fill:`), or the name and a qualifier up to the first colon
    (`fill (lib/a.c:12):`, `fill (a caller):`, `fill copy pass:`)."""
    return re.match(r"\s*%s\b[^:\n]{0,80}:" % re.escape(function), line) is not None


def splits_of(st, data=None):
    """A set's split per layer: its `splits`, or in a file written before
    them its one `split` for every layer. Patch follows reproduction
    unless it is named. `data` is the sets file the set is read from:
    where it names each layer's dev projects (`dev_by_layer`, patch
    following reproduction unless named, as casegen.py writes it), the
    set's splits must be the ones those lists give, or it is refused."""
    given = st.get("splits") or {}
    discovery = given.get("discovery") or st.get("split")
    reproduction = given.get("reproduction") or discovery
    splits = {"discovery": discovery, "reproduction": reproduction, "patch": given.get("patch") or reproduction}
    by = (data or {}).get("dev_by_layer")
    if isinstance(by, dict):
        lists = dict(by)
        lists.setdefault("patch", by.get("reproduction") or [])
        listed = {layer: "dev" if st.get("project") in (lists.get(layer) or []) else "held-out" for layer in splits}
        wrong = ["%s %s, where dev_by_layer makes it %s" % (layer, splits[layer], listed[layer]) for layer in splits if splits[layer] != listed[layer]]
        if wrong:
            sys.exit("set %s of project %s: its split disagrees with the file's dev_by_layer (%s). Edit the set's `splits` and `split`, "
                     "or the list, so the two say the same" % (st.get("id"), st.get("project"), "; ".join(wrong)))
    return splits


def half(row, layer):
    """The split a row is read with for a layer: its set's, or in a
    record written before `splits`, its one `split`."""
    return (row.get("splits") or {}).get(layer) or row.get("split") or "other"


def reproduced(r):
    """Reproducer::reproduced: the predicted signal in the predicted place."""
    return bool(r.get("expected_matched")) and r.get("outcome") != "NotReproduced"


def replayable(r):
    """Whether the upstream check runs a matched reproducer again, as
    `ngnomes_patch::upstream::replays` takes one: it reproduced, and one of
    its runs matched the prediction, whose build and run commands the check
    replays (`ngnomes_patch::commands`). A record promoted from an
    unexpected signal keeps the run it was found in, a run made for another
    candidate's prediction that did not match it: no check runs it again,
    so no fix can silence it, and that no check ran it says nothing of the
    check."""
    return reproduced(r) and any(isinstance(x, dict) and x.get("matched_expected") for x in r.get("runs") or [])


def was_interrupted(r):
    """Reproducer::was_interrupted: cut short by the model and not
    reproduced (the predicted signal in the predicted place). A record
    written before the flag says so in its notes."""
    return not reproduced(r) and (bool(r.get("interrupted")) or UNAVAILABLE_NOTE in (r.get("notes") or ""))


def budget_stopped(r):
    """Stopped by the scan's token budget before it concluded."""
    return not reproduced(r) and not was_interrupted(r) and SCAN_BUDGET_NOTE in str(r.get("notes") or "")


def stopped_early(r):
    """Stopped by the operator's skip before it concluded, or, in a record
    an earlier version wrote, by the layer's deadline, which now leaves the
    cluster no record: the agent breaks at an iteration's start, possibly
    before the first, and the record says so in its notes."""
    notes = str(r.get("notes") or "")
    return not reproduced(r) and not was_interrupted(r) and not budget_stopped(r) and any(n in notes for n in STOPPED_NOTES)


def patch_cut_short(patch):
    """Patch::was_interrupted, and a stop that concluded nothing: not
    accepted, and the model stopped answering, a stop left edits the
    judge never saw (`interrupted`), or the layer's deadline or the
    operator stopped the cluster."""
    notes = str(patch.get("notes") or "")
    return not accepted(patch.get("validation")) and (bool(patch.get("interrupted")) or UNAVAILABLE_NOTE in notes or any(n in notes for n in STOPPED_NOTES))


def signal(r):
    """What a reproducer's run showed: the tool and the kind of its
    signature (`asan heap-buffer-overflow`), or else its outcome."""
    s = r.get("signature") or {}
    tool, kind = s.get("tool") or "", s.get("kind") or ""
    if tool and kind and tool != kind:
        return "%s %s" % (tool, kind)
    return kind or tool or r.get("outcome") or None


def trigger_of(p):
    """Verification::trigger: who decides the trigger, as the verifier
    found it. A rejection and a placeholder verdict say nothing, and
    neither does the verdict of a point found by execution, which no
    verifier looked at (Candidate::decided_by passes it over too)."""
    v = p.get("verification") or {}
    if v.get("verdict") in (None, "rejected") or unassessed(v) or by_execution(p):
        return "unknown"
    if v.get("fault_only"):
        return "fault"
    return "input" if v.get("attacker_reachable") and not v.get("api_misuse_only") else "caller"


def by_execution(p):
    """Whether a point was found by execution and not upheld by a
    verifier: a signal of the target raised while another point was
    reproduced, which the reproduction layer promotes to a candidate of
    its own, confirmed by that run (`promote`: its source `reproduction`,
    its verdict by `execution`)."""
    return (p.get("verification") or {}).get("model") == "execution" or p.get("sources") == ["reproduction"]


def ending(r):
    """How one reproduction record ended, in the order the reproduction
    layer counts them: matched, as the scoreboard reads a match
    (`expected_matched`, and not `non_viable`); non-viable, the agent
    never reached the candidate's file; cut short by the model; refused
    by the provider's safeguards; stopped before it concluded, by the
    scan's token budget or by the operator's skip (or, in a record an
    earlier version wrote, the layer's deadline), as `outcomes` reads it
    (`budget_stopped`, `stopped_early`); or concluded without a match."""
    if r.get("expected_matched") and not r.get("non_viable"):
        return "matched"
    if r.get("non_viable"):
        return "non-viable"
    if was_interrupted(r):
        return "interrupted"
    if was_refused(r):
        return "refused"
    if budget_stopped(r) or stopped_early(r):
        return "stopped"
    return "not reproduced"


def reproduction_of(p, records, clusters_of, members_of, held=frozenset()):
    """How reproduction ended for one point, and the record that says so.
    First a matched reproducer of its own (for a point found by
    execution, the run it was found in); then a matched one of a cluster
    that holds it, made for another member or the representative, which
    is a claim of one root cause: a record filed under the cluster for a
    candidate that is none of its members (one promoted from a signal
    while the cluster was reproduced) reproduces none of them. Then what
    an attempt it took part in concluded, before what concluded nothing:
    no match, then never reaching the file, a refusal, an interruption, a
    stop (the scan's token budget, the operator).
    With no record, no attempt was made: no cluster holds the point, or
    none of its clusters has a record. A misuse of the interface its
    documentation describes (a contract quoted) is documented behaviour,
    which reproduction never takes (`Verification::documented_misuse`).
    Another misuse of the interface (`Candidate::misuse_only`) that no
    record and no stored cluster holds is one the intake left out, as it
    leaves every one out unless reproduction.include_misuse
    (`cluster::intake_excluding`): `misuse only`, which reproducing
    everything would not have tried either. One a stored cluster holds was
    taken in, and with no record is not tried. `held` is every candidate a
    stored cluster holds."""
    point = p["id"]
    v = p.get("verification") or {}
    if v.get("api_misuse_only") and v.get("contract"):
        return "documented behaviour", None
    mine = [r for r in records if r.get("candidate") == point]
    theirs = [r for r in records if r.get("candidate") != point and r.get("cluster") in clusters_of.get(point, ())
              and r.get("candidate") in members_of.get(r.get("cluster"), ())]
    for how, found in (("found by execution" if by_execution(p) else "own reproducer", mine), ("through its cluster", theirs)):
        hit = [r for r in found if ending(r) == "matched"]
        if hit:
            return how, hit[0]
    for how in ("not reproduced", "non-viable", "refused", "interrupted", "stopped"):
        hit = [r for r in mine + theirs if ending(r) == how]
        if hit:
            return how, hit[0]
    if v.get("api_misuse_only") and v.get("verdict") != "rejected" and point not in held:
        return "misuse only", None
    return "not tried", None


def ledger_of(path, project):
    """The ledger's judgments of a project, the rule by which a point
    meets one (scripts/ledger.py), and what made the ledger unreadable:
    none where there is no ledger. The ledger decides nothing, so one that
    cannot be read is said beside the proxy and stops nothing."""
    code = os.path.join(HERE, "ledger.py")
    if not path or not os.path.exists(path) or not os.path.exists(code):
        return [], None, None
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("ngnomes_bench_ledger", code)
        ledger = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ledger)
        return ledger.entries(path, project), ledger.matching, None
    except (Exception, SystemExit) as e:
        said = str(e)
        return [], None, said if path in said else "%s: %s" % (path, said)


def measured_digest():
    """The digest of the code that decides a score as this scoring reads
    it (scripts/measured.py digest, over bench/measured.json's paths), or
    None where the checkout has neither, or they cannot be read."""
    return measured_state()[0]


def measured_state(gate=None, sets_file=None, check_binary=None):
    """(digest, reviewed, review): the digest of the code that decides a
    score as this scoring reads it, whether the review held for what
    decided this score, and on what that rests. With the run's record of
    its gate (`measured.py gate --record`, `gate`): the gate's verdict,
    which holds the upstream check the run was given and the sets file it
    reads to the review as well as the listed code, and only while nothing
    the gate held has changed since and the sets file this scoring reads
    (`sets_file`) is one the gate held (`review.by` gate). Without one: the
    listed code's status alone (scripts/measured.py status; `review.by`
    status), which says nothing of the check that wrote the record read
    nor of the sets file, so a comparison holds those to the review
    itself. With a gate, the check record a score read (`check_binary`,
    what it says of the binary that wrote it; None where no check record
    decided anything) must be the one the gate held: a record another
    binary wrote, or one that names none, is not held (`review.
    check_record`, the hash it names). (None, None, …) where the checkout
    has no list or no guard, or they cannot be read."""
    root = os.path.dirname(HERE)
    code, listing = os.path.join(HERE, "measured.py"), os.path.join(root, "bench", "measured.json")
    review = {"by": "gate", "gate": os.path.abspath(gate)} if gate else {"by": "status"}
    if not (os.path.exists(code) and os.path.exists(listing)):
        return None, None, review
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("ngnomes_bench_measured", code)
        measured = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(measured)
        with open(listing) as fh:
            digest = measured.digest(root, json.load(fh))
        if not gate:
            ok, _ = measured.status(root, listing)
            return digest, bool(ok), review
    except (Exception, SystemExit):
        return None, None, review
    try:
        kept = measured.started(gate)
        changed = measured.drift(root, kept)
    except (Exception, SystemExit) as e:
        review["unreadable"] = str(e)[:300]
        return digest, False, review
    review.update({"unreviewed": bool(kept.get("unreviewed")), "changed": changed, "check": (kept.get("check") or {}).get("sha256")})
    if check_binary is not None:
        # The check that wrote the record read is the one the gate held, or the gate's verdict does not cover what it decided.
        review["check_record"] = check_binary.get("sha256")
        review["check_record_held"] = bool(review["check_record"]) and review["check_record"] == review["check"]
    if sets_file:
        # Held by the gate as a listed path, or as a file the run reads beside them.
        real = os.path.abspath(sets_file)
        rel = os.path.relpath(real, kept.get("root") or root)
        review["sets_held"] = real in (kept.get("also") or {}) or (not rel.startswith("..") and rel in (kept.get("files") or {}))
    return digest, kept.get("reviewed") is True and not changed and review.get("sets_held") is not False and review.get("check_record_held") is not False, review


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True).stdout.decode("utf-8", "replace")


def squeeze(s):
    return " ".join(s.split())


def plain(s):
    """Code as a quote of it is compared: the escapes a quote may carry
    when it was written as a string once more (a backslash, a line
    break, a tab, a quote mark) read as what they stand for, and spaces
    squeezed. A source line goes through it as well as the quote, so a
    line that holds such an escape itself, a format or a set of
    delimiters, is found in a quote that gives it as it is."""
    return squeeze(s.replace("\\\\", "\\").replace("\\n", " ").replace('\\"', '"').replace("\\t", " "))


# How a quote's text is read where a line of code stands in it: an escape
# the quote writes out (a backslash and the character after it), C's
# tokens (a number as the preprocessor reads one, an identifier, a
# punctuator by the longest match) and any other character alone.
QUOTE_TOKEN = re.compile(r"\\[^\s\\]|\.?\d(?:[eEpP][+-]|[\w.])*|\w+|\.\.\.|<<=|>>=|->|::|\+\+|--|<<|>>|[-+*/%&^|!<>=]=|&&|\|\||##|\S")


@functools.lru_cache(maxsize=4096)
def token_bounds(text):
    """Where the tokens of a quote's text (`QUOTE_TOKEN`) begin, and where they end."""
    found = list(QUOTE_TOKEN.finditer(text))
    return frozenset(m.start() for m in found), frozenset(m.end() for m in found)


def stands_in(line, text):
    """Whether a line of code stands whole in a quote's text: at an
    occurrence that begins where a token of the text begins and ends where
    one ends (`token_bounds`), so the characters around it are none the
    line could continue into. A line is then never found inside a token
    of the quote, whatever it begins or ends with: not `o->body.data` in
    `o->body.data_len = n;` (an identifier the line's last one runs
    into), `o->body.data =` in `o->body.data == n` nor `= read(p);` in
    `o->len += read(p);` (an operator its `=` is part of). What tokens
    cannot tell apart is a line that is the whole-token head or tail of
    a longer line of its function: half of a statement written over two
    lines (`= alloc_body(o);`) is found in a quote of
    `o->hdr = alloc_body(o);`, which is right where a function holds the
    same code split and whole, and is read as quoted. Where the quote
    runs two lines together with an escape it writes out
    (`…;\\nnext(x);`), the escape is a token of its own: the line after
    it stands whole, and none begins inside it."""
    if not line:
        return False
    starts, ends = token_bounds(text)
    at = text.find(line)
    while at >= 0:
        if at in starts and at + len(line) in ends:
            return True
        at = text.find(line, at + 1)
    return False


def quoted_lines(evidence, lines, lo, hi):
    """The lines of a function (numbered lo..hi in its file) that a piece
    of evidence quotes: those whose text, spaces aside, stands whole in it
    as written (`stands_in`: not as a part of a longer line), and failing
    that, escapes aside as well. A line that says little (a brace,
    `else`, `return x;`) or that the function holds twice names no place
    and is left out. So does a line that reads as another of the function
    once escapes are read (`"\\n"` and `"\\t"` both read as a space),
    unless the quote holds it as written."""
    written, read = squeeze(evidence), plain(evidence)
    span = range(lo, min(hi, len(lines)) + 1)
    as_written, as_read = {}, {}
    for n in span:
        as_written.setdefault(squeeze(lines[n - 1]), []).append(n)
        as_read.setdefault(plain(lines[n - 1]), []).append(n)
    out = []
    for n in span:
        line, reading = squeeze(lines[n - 1]), plain(lines[n - 1])
        if len(as_written[line]) != 1 or len(reading) < 12 or len(re.findall(r"[A-Za-z_]\w*", reading)) < 2:
            continue
        if stands_in(line, written) or (len(as_read[reading]) == 1 and stands_in(reading, read)):
            out.append(n)
    return out


def near(quoted, changed, window):
    return any(abs(q - c) <= window for q in quoted for c in changed)


def load(path):
    return [json.loads(l) for l in open(path)] if os.path.exists(path) else []


def file_sha256(path):
    """The sha256 of a file's bytes, or None where it cannot be read."""
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None


# What the reproduction agent notes, after "iteration N", for each
# iteration the provider's safeguards refused (`Reproducer::refusal_note`).
REFUSAL_NOTE = "refused by the provider's safeguards"
REFUSED_ITERATION = re.compile(r"iteration (\d+) " + re.escape(REFUSAL_NOTE))


def was_refused(record):
    """Whether the provider's safeguards ended a reproduction, as
    `Reproducer::was_refused` reads it: its flag, or for a record written
    before the flag, the notes of its refused iterations. They must name
    its last iteration, and the refusals must have ended it: the agent
    gives up at the second, and one is enough when it was every iteration
    there was. One version of the agent counted refusals again after an
    answered iteration, so two refusals alone do not say the attempts
    ended there. A matched record never is refused."""
    if record.get("expected_matched"):
        return False
    if record.get("refused"):
        return True
    refused = [int(n) for n in REFUSED_ITERATION.findall(record.get("notes") or "")]
    last = record.get("iterations") or 0
    return last in refused and (len(refused) >= 2 or len(refused) >= last)


HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def meets(x, y):
    """Whether the old sides of two hunks, (start, count), are at one
    place: two ranges of lines that overlap, two insertions after the
    same line, or an insertion inside or at the edge of a range."""
    (a, b), (c, d) = x, y
    if b and d:
        return a <= c + d - 1 and c <= a + b - 1
    if not b and not d:
        return a == c
    (s, n), p = (x, c) if b else (y, a)
    return s - 1 <= p <= s + n - 1


def widened(a, b, blank):
    """The old side of a hunk, (start, count), with the blank lines of the
    old text on either side of it taken in: git's -U0 diff may align a
    blank line with another one and so carry a change next to it into a
    neighbouring hunk. None where no blank line borders it."""
    first, last = (a, a + b - 1) if b else (a + 1, a)
    lo, hi = first, last
    while lo > 1 and blank(lo - 1):
        lo -= 1
    while blank(hi + 1):
        hi += 1
    if (lo, hi) == (first, last):
        return None
    return lo, hi - lo + 1


def in_control(pl, hunks, blank=None):
    """A place of the set's tree in its control: the function's lines
    once the fixes are in, and the lines the case's own fix wrote there
    (for lines it only removed, the two lines that now meet). `hunks` is
    the control's diff from the set's tree, every fix at once: of its
    hunks in the function, the case's are those at one place with a hunk
    of the case's own fix (the place's `hunks`, the old side of each in
    the set's tree). A place written before those were recorded has only
    the lines its fix changes, and a hunk is the case's when its own
    lines hold one of them (an insertion, the two lines it goes
    between). Another fix's hunk in the same function is not the case's;
    one that git merged with the case's own comes whole, and so does one
    that only blank lines of the set's tree stand between and the case's
    own change, where no hunk meets that change itself (`blank(n)`: line
    n of the set's tree is blank; git merges across them). An insertion
    after the function's last line is outside it."""
    lo, hi = pl["lines"]
    end = lambda a, b: a + b - 1 if b else a
    inside = lambda a, b: not (end(a, b) < lo or (a > hi if b else a >= hi))
    own = pl.get("hunks")
    found = [h for h in hunks if inside(h[0], h[1])]
    if own is not None:
        targets = [(h[0], h[1]) for h in own]
        hits = lambda x, t: meets(x, t)
    else:
        targets = list(pl["changed"])
        hits = lambda x, n: x[0] <= n <= (x[0] + x[1] - 1 if x[1] else x[0] + 1)
    mine = {i for i, h in enumerate(found) if any(hits((h[0], h[1]), t) for t in targets)}
    if blank is not None:
        for t in targets:
            if any(hits((h[0], h[1]), t) for h in found):
                continue
            wide = [i for i, h in enumerate(found) if i not in mine and widened(h[0], h[1], blank) and hits(widened(h[0], h[1], blank), t)]
            mine.update(wide)
    changed = []
    for i, (a, b, c, d) in enumerate(found):
        if i in mine:
            changed += list(range(c, c + d)) if d else [c, c + 1]
    return {"file": pl["file"], "function": pl["function"], "changed": changed,
            "lines": [lo + sum(d - b for a, b, c, d in hunks if end(a, b) < lo), hi + sum(d - b for a, b, c, d in hunks if (a <= hi if b else a < hi))]}


def in_words(status):
    """A scan's status in words: `Completed`, `Cancelled`, `Running`,
    `Failed: <reason>`, or `unrecorded` where there is no run.json."""
    if isinstance(status, dict):
        kind, why = next(iter(status.items()), ("Failed", None))
        reason = why.get("reason") if isinstance(why, dict) else why
        return "%s: %s" % (kind, reason) if reason else kind
    return status or "unrecorded"


def skipped(stage):
    """Whether a layer's record says it did not run: it succeeded with
    nothing done, `skipped: …` (no validated build, no Docker sandbox,
    the build layer disabled)."""
    return str(stage.get("summary") or "").startswith("skipped")


def ran_layer(run, layer):
    """Whether a scan's record holds a run of `layer` that succeeded and
    did not skip."""
    return any(s.get("stage") == layer and s.get("outcome") == "Succeeded" and not skipped(s) for s in run.get("stages") or [])


def ended(scan_dir, layer=None):
    """How a scan ended, in words. `Completed` only when it completed and,
    with `layer`, ran that layer to the end, not skipping it: a scan
    resumed in steps is complete after each of them."""
    path = os.path.join(scan_dir, "run.json")
    run = json.load(open(path)) if os.path.exists(path) else {}
    words = in_words(run.get("status"))
    if words == "Completed" and layer and not ran_layer(run, layer):
        skip = next((s for s in run.get("stages") or [] if s.get("stage") == layer and s.get("outcome") == "Succeeded"), None)
        return "Completed, but %s skipped: %s" % (layer, skip.get("summary")) if skip else "Completed without %s" % layer
    return words


def members(cluster):
    """The candidates a cluster holds: its members and its representative."""
    return {m for m in (cluster.get("members") or []) + [cluster.get("representative")] if m}


def superseded(clusters, own):
    """The stored clusters a later reproduction made again: no record was
    made for one, and every candidate it holds is held by a cluster stored
    after it (the store appends them, in the order they were made) or by
    another that has its representative's record. An earlier version's
    resumed reproduction clustered again the candidates of a cluster
    nobody tried (the run was cancelled before it, or ran out of time),
    under new ids, and left the old cluster stored, so a store it resumed
    holds such copies. A resume now makes such a cluster as it was
    stored, under its own id (`cluster::plan` in crates/ngnomes-repro), and
    a stored cluster whose representative another cluster made reproduces
    goes with that one, taking nothing: its candidates are that cluster's,
    or clustered afresh after it. Either is no cluster to do, and what
    became of its candidates is the other clusters' to say, tried, untried
    or beyond the cap."""
    holding = {}
    for i, c in enumerate(clusters):
        for m in members(c):
            holding.setdefault(m, []).append(i)
    later = lambda i, m: any(j > i or (j != i and clusters[j]["id"] in own) for j in holding.get(m, ()))
    return {c["id"] for i, c in enumerate(clusters) if c["id"] not in own and members(c) and all(later(i, m) for m in members(c))}


def outcomes(scan_dir, max_clusters=None, patch=None, patch_max=None):
    """How a scan's clusters ended, from its records. The clusters to do
    are those stored, less those a later reproduction made again (a
    resumed scan's: `superseded`), less those beyond
    `reproduction.max_clusters` (`max_clusters`, else the count the
    layer's last record gives). A cluster is tried when its
    representative's record concluded: not cut short by the model, not
    stopped by the scan's token budget, by the layer's deadline or by the
    operator; one to do with no record failed, was skipped (for time, or
    with no sanitizer image), or was cut short by the layer's deadline or
    stopped by the operator's cancel, which leave no record. Which
    clusters were beyond the cap is not read from the store's order, which
    is not the order the layer took them in: the clusters with no record,
    less those beyond it, were not tried. With `patch` (by default: when the scan ran its patch layer),
    the patch layer's clusters to do are those whose representative's
    reproducer reproduced, the first `patch_max` in the store's order
    (else every one, less those the layer's record counts as skipped or
    failed), each tried when its patch record was not cut short."""
    path = os.path.join(scan_dir, "run.json")
    try:
        run = json.load(open(path)) if os.path.exists(path) else {}
    except ValueError:
        run = {}
    stages = run.get("stages") or []
    stored = [c for c in lines_of_file(os.path.join(scan_dir, "clusters.jsonl")) if c.get("id")]
    representative = {c["id"]: c.get("representative") for c in stored}
    own = {}
    for r in lines_of_file(os.path.join(scan_dir, "reproducers.jsonl")):
        if r.get("cluster") in representative and r.get("candidate") == representative[r["cluster"]]:
            own[r["cluster"]] = r
    again = superseded(stored, own)
    clusters = [c for c in stored if c["id"] not in again]
    ids = [c["id"] for c in clusters]
    if max_clusters is not None:
        beyond = max(0, len(ids) - max(1, int(max_clusters)))
    else:
        last = [s for s in stages if s.get("stage") == "reproduction" and s.get("outcome") == "Succeeded" and not skipped(s)][-1:]
        m = BEYOND.search(str(last[0].get("summary") or "")) if last else None
        beyond = min(len(ids), int(m.group(1))) if m else 0
    out = {"clusters": len(stored), "made_again": len(again), "to_do": len(ids) - beyond, "beyond_max_clusters": beyond, "cut_short": [],
           "stopped_by_budget": [], "stopped": [], "reproduced": [], "refused": []}
    out["untried"] = max(0, sum(1 for cid in ids if cid not in own) - beyond)
    for cid in ids:
        r = own.get(cid)
        if r is None:
            continue
        if was_interrupted(r):
            out["cut_short"].append(cid)
        elif budget_stopped(r):
            out["stopped_by_budget"].append(cid)
        elif stopped_early(r):
            out["stopped"].append(cid)
        else:
            if r.get("expected_matched") and not r.get("non_viable"):
                out["reproduced"].append(cid)
            if was_refused(r):
                out["refused"].append(cid)
    out["tried"] = out["to_do"] - out["untried"] - len(out["cut_short"]) - len(out["stopped_by_budget"]) - len(out["stopped"])
    if patch is None:
        patch = ran_layer(run, "patch")
    if patch:
        patches = {pr.get("cluster"): pr for pr in lines_of_file(os.path.join(scan_dir, "patches.jsonl")) if pr.get("cluster")}
        ready = [cid for cid in ids if cid in own and reproduced(own[cid])]
        if patch_max is not None:
            todo = ready[:max(1, int(patch_max))]
            untried = sum(1 for cid in todo if cid not in patches)
        else:
            todo = ready
            last = [s for s in stages if s.get("stage") == "patch" and s.get("outcome") == "Succeeded" and not skipped(s)][-1:]
            untried = sum(int(n) for n in LEFT_COUNTS.findall(str(last[0].get("summary") or ""))) if last else 0
        out["patch_to_do"] = len(todo)
        out["patch_untried"] = untried
        out["patch_cut_short"] = [cid for cid in todo if cid in patches and patch_cut_short(patches[cid])]
    return out


def unfinished(o):
    """What a scan's reproduction and patching left undone, in words, or
    "" when nothing was."""
    return "; ".join(p for p in (unfinished_reproduction(o), unfinished_patch(o)) if p)


def unfinished_reproduction(o):
    """What a scan's reproduction left undone, in words, or "" when
    nothing was: the clusters it read as tried and not reproduced."""
    parts = []
    if o["untried"]:
        parts.append("%d not tried (failed, skipped for time or for want of a sanitizer image, cut short by the layer's deadline or stopped by the operator's cancel: the layer's summary and the log's notes say which)" % o["untried"])
    if o["cut_short"]:
        parts.append("%d cut short by the model (a resumed scan tries them again)" % len(o["cut_short"]))
    if o["stopped_by_budget"]:
        parts.append("%d stopped by the scan's token budget (pipeline.max_tokens_per_scan)" % len(o["stopped_by_budget"]))
    if o.get("stopped"):
        parts.append("%d stopped by the layer's deadline or the operator before they concluded" % len(o["stopped"]))
    return "of %d cluster(s) to do, %s" % (o["to_do"], ", ".join(parts)) if parts else ""


def unfinished_patch(o):
    """What a scan's patch layer left undone, in words, or "" when nothing
    was (or it did not run): the clusters it read as not patched."""
    patch = []
    if o.get("patch_untried"):
        patch.append("%d not tried" % o["patch_untried"])
    if o.get("patch_cut_short"):
        patch.append("%d cut short by the model, a token budget, the layer's deadline or the operator" % len(o["patch_cut_short"]))
    return "of %d cluster(s) to patch, %s" % (o["patch_to_do"], ", ".join(patch)) if patch else ""


def lines_of_file(path):
    """The complete records of one of a scan's line files: a last line
    still being written, or one that does not parse, is left out."""
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "rb") as fh:
        parts = fh.read().split(b"\n")
    for part in parts[:-1]:
        if part.strip():
            try:
                out.append(json.loads(part))
            except ValueError:
                continue
    return out


# The first name a function's record holds is its own: its parameters' come after it.
FIRST_NAME = re.compile(rb'"name"\s*:\s*"((?:[^"\\]|\\.)*)"')


def built_of(scan_dir, wanted):
    """Whether the scan's build compiled each of `wanted`, {(file, function)}:
    from its facts (functions.jsonl), which mark a definition whose file the
    build's compile database names (`compiled`) and one the preprocessor
    left out of a unit that is compiled (`excluded`). {(file, function):
    True (a definition of it is built), False (none is), or None (the facts
    had no compile database to say)}; a function the facts do not hold is
    absent."""
    names = {n for _, n in wanted}
    seen = {}
    path = os.path.join(scan_dir, "functions.jsonl")
    if not names or not os.path.exists(path):
        return {}
    with open(path, "rb") as fh:
        for line in fh:
            m = FIRST_NAME.search(line)
            if not m or m.group(1).decode("utf-8", "replace") not in names:
                continue
            try:
                f = json.loads(line)
            except ValueError:
                continue
            key = (f.get("file"), f.get("name"))
            if key not in wanted:
                continue
            state = None if f.get("compiled") is None else bool(f.get("compiled")) and not f.get("excluded")
            # A function is built where any of its definitions is, and not where none is.
            if state is True or seen.get(key) is True:
                seen[key] = True
            elif key not in seen or seen[key] is None:
                seen[key] = state
    return seen


def read_check(record):
    """What a check record (`upstream_check`) says of each of the scan's
    matched reproducers, per fix: `state` is each reproducer's state on
    the tree as scanned as the check ran it (`fires` on every replay,
    `silent` on every replay, `could_not_run`, `intermittent`: it fired on
    some replays only, or the reproduction layer found it did not repeat;
    absent where the check never ran it), and
    `answers[case][id]` what the case's fix did to one that fires there:
    `silenced` (silent with the fix in, its lines reached or not),
    `still` (it fires with the fix in as well), `earlier` (silent already
    with the earlier fixes beneath a stacked one, so it is theirs: listed
    as `earlier`, or in a record written before that list, read from the
    silent runs the fix is not credited with), `unrun` (it could not be
    run with the fix in: it did not build, ran out of time, or the build
    with the fix failed; or, for a stacked fix, it could not be run with
    the earlier fixes in).
    `run_with` holds the cases whose fix the check ran: one that says
    `checked: false` (the fix did not apply, or nothing fired to check)
    has none; `seen` the reproducers the record names at all. A record
    that does not list the control's runs (no committed check wrote one)
    names only what fired: those were run, and of every other reproducer
    nothing is known, not even that it was run, so it is unchecked."""
    ctl = record.get("control") or {}
    seen = {r.get("reproducer") for r in ctl.get("runs") or [] if r.get("reproducer")} | set(ctl.get("fires") or [])
    state = {r.get("reproducer"): r.get("state") for r in ctl.get("runs") or [] if r.get("reproducer")}
    for rid in ctl.get("fires") or []:
        state[rid] = "fires"
    rank = {"silenced": 0, "still": 1, "earlier": 2, "unrun": 3}
    answers, run_with = {}, set()
    for rec in record.get("fixes") or []:
        case = rec.get("case")
        mine = answers.setdefault(case, {})
        if rec.get("checked") is False:
            continue
        run_with.add(case)
        # What a stacked fix's earlier fixes silenced already: listed, or in
        # a record written before it was, silent runs the fix is not credited with.
        earlier = rec.get("earlier") if "earlier" in rec else [r.get("reproducer") for r in rec.get("runs") or [] if r.get("state") == "silent"]
        said = [("silenced", rec.get("silenced")), ("silenced", rec.get("silent_unreached")), ("still", rec.get("still")), ("unrun", rec.get("could_not_run")),
                ("earlier", earlier)]
        for kind, ids in said:
            for rid in ids or []:
                if rid and (rid not in mine or rank[kind] < rank[mine[rid]]):
                    mine[rid] = kind
    return state, answers, run_with, seen


def score(sets_file, set_id, scan_dir, repo, window=3, checked=None, control=None, control_record=None, ledger=LEDGER):
    data = json.load(open(sets_file))
    st = next(s for s in data["sets"] if s["id"] == set_id)
    left_out = []
    if control:
        # Only the cases whose fix is in the control: the defect of any
        # other is still in the tree, and no line there is its fix's.
        fixed = set(json.load(open(control_record)).get("fixed") or [])
        left_out = [c["id"] for c in st["cases"] if c["id"] not in fixed]
        st["cases"] = [c for c in st["cases"] if c["id"] in fixed]
        # The control's own text and line numbers; the set's tree is its HEAD.
        hunks, before = {}, {}
        for path in st["files"]:
            found = (HUNK.match(l) for l in git(control, "diff", "--no-renames", "-U0", "HEAD", "--", path).split("\n"))
            hunks[path] = [(int(m.group(1)), int(m.group(2)) if m.group(2) is not None else 1, int(m.group(3)), int(m.group(4)) if m.group(4) is not None else 1) for m in found if m]
            before[path] = git(control, "show", "HEAD:%s" % path).split("\n")

        def blank_in(path):
            old = before.get(path) or []
            return lambda n: 1 <= n <= len(old) and not old[n - 1].strip()

        for case in st["cases"]:
            case["places"] = [in_control(pl, hunks.get(pl["file"], []), blank_in(pl["file"])) for pl in case.get("places") or []]
    points = load(os.path.join(scan_dir, "candidates.jsonl"))
    by_id = {p["id"]: p for p in points}
    records = load(os.path.join(scan_dir, "reproducers.jsonl"))
    clusters = load(os.path.join(scan_dir, "clusters.jsonl"))
    matched = [r for r in records if r.get("expected_matched") and not r.get("non_viable")]
    # Those the upstream check runs again: never one promoted from a signal.
    replay = [r for r in matched if replayable(r)]
    # The points of the clusters the provider's safeguards refused to
    # reproduce: nothing was concluded about them.
    refused = [r for r in records if was_refused(r)]
    refused_clusters = {r.get("cluster") for r in refused if r.get("cluster")}
    in_refused = {r.get("candidate") for r in refused} | {m for cl in clusters if cl.get("id") in refused_clusters for m in cl.get("members") or []}
    # A patch counts when the patch layer accepted it (PatchValidation::is_accepted).
    patches = [p for p in load(os.path.join(scan_dir, "patches.jsonl")) if accepted(p.get("validation"))]
    run = json.load(open(os.path.join(scan_dir, "run.json"))) if os.path.exists(os.path.join(scan_dir, "run.json")) else {}
    record = json.load(open(checked)) if checked and os.path.exists(checked) else {}
    # The binary that wrote the check record, as it names itself (upstream_check's `binary`).
    binary = record.get("binary") if isinstance(record.get("binary"), dict) else {}
    state, answers, run_with, seen = read_check(record) if record else ({}, {}, set(), set())
    # A check that ran none of the scan's reproducers it can run was made
    # before them (a resume replaced them): it checked nothing of this
    # scan. One that could run none of those it was given on the tree as
    # scanned says nothing either, and nor does one none of them fired
    # for there: it ran no fix with them (upstream_check marks every fix
    # unchecked), whatever made them silent.
    listed = [r for r in replay if r["id"] in seen]
    ran = [r for r in listed if state.get(r["id"]) in ("fires", "silent")]
    stale = bool(record) and bool(replay) and not listed
    blind = bool(record) and bool(listed) and not ran
    dead = bool(record) and bool(ran) and not any(state.get(r["id"]) == "fires" for r in ran)
    check = "predates the reproducers" if stale else "could run none of them" if blind else "fired none of them" if dead else "run" if record else None
    if stale or blind or dead:
        record, state, answers, run_with = {}, {}, {}, set()
    # A scan whose reproduction left no reproducer a check can run has nothing a check could silence.
    if not replay and (check is not None or ran_layer(run, "reproduction")):
        check = "nothing to check"
    usable = check in ("run", "nothing to check")
    # A reproducer that no longer fires on the scanned tree itself counts for nothing.
    live = {rid for rid, s in state.items() if s == "fires"}

    def answer(rid, case):
        """What the check says the case's fix did to one reproducer:
        silenced, still, earlier, dead (it no longer fires on the tree as
        scanned, so nothing can silence it) or unrun. A fix the check did
        not run says nothing, whatever the control said."""
        s = state.get(rid)
        if s not in ("fires", "silent") or case not in run_with:
            return "unrun"
        if s == "silent":
            return "dead"
        return answers.get(case, {}).get(rid, "unrun")

    texts = {}

    def lines_of(path):
        if path not in texts:
            text = open(os.path.join(control, path), encoding="utf-8", errors="replace").read() if control else git(repo, "show", "%s:%s" % (st["commit"], path))
            if not text:
                # Without the text nothing can be placed, and every defect would read as missed.
                sys.exit("cannot read %s at %s in %s: is that a clone of the set's project?" % (path, st["commit"][:10], control or repo))
            texts[path] = text.split("\n")
        return texts[path]

    verdict = verdict_of
    upheld = [p for p in points if verdict(p) in UPHELD]
    attributed, placed, rows = set(), set(), []
    # Whether the scan's build compiled the functions the fixes change: a
    # defect in code no build of the scan compiles can be raised and never
    # reproduced, and is said apart.
    built = built_of(scan_dir, {(pl["file"], pl["function"]) for c in st["cases"] for pl in c.get("places") or []})
    for case in st["cases"]:
        places = case.get("places") or []
        names_of = {(pl["file"], pl["function"]) for pl in places}
        filed = [p for p in points if (p.get("primary_location", {}).get("file"), p.get("function_name")) in names_of]
        # A point found by execution there was raised by no hunter and upheld
        # by no verifier: it decides none of the stages below `at the fix`,
        # and is counted apart.
        there = [p for p in filed if not by_execution(p)]
        executed = [p for p in filed if by_execution(p)]
        at_fix = []
        for p in upheld:
            evidence = (p.get("verification") or {}).get("evidence") or []
            for pl in places:
                own = p.get("function_name") == pl["function"] and p.get("primary_location", {}).get("file") == pl["file"]
                said = [e for e in evidence if names(e, pl["function"]) or (own and not re.match(r"\s*[A-Za-z_]\w*:\s", e))]
                quoted = sorted({n for e in said for n in quoted_lines(e, lines_of(pl["file"]), pl["lines"][0], pl["lines"][1])})
                if pl["changed"] and near(quoted, pl["changed"], window):
                    at_fix.append(p)
                    break
        ids = {p["id"] for p in at_fix}
        repro = [r for r in matched if r.get("candidate") in ids]
        # The defect's own points: at the fix, or filed in a function the
        # fix changes. Only a reproducer of one of them is credited, as in
        # `reproduced` not through another member of its cluster, and only
        # one the check can run: what it leaves unchecked is its own doing.
        own = ids | {p["id"] for p in filed}
        mine_matched = [r for r in replay if r.get("candidate") in own]
        told = {r["id"]: answer(r["id"], case["id"]) for r in mine_matched} if usable else {}
        quiet = [r for r in mine_matched if told.get(r["id"]) == "silenced"]
        unrun = [r for r in mine_matched if told.get(r["id"]) == "unrun"]
        # The check speaks for the defect when it silenced a reproducer of
        # it, or said what the fix did to every one of them.
        spoke = usable and (bool(quiet) or not unrun)
        # `patched` is a patch for the cluster of a silenced reproducer.
        # Where the check could not speak for the defect, a patch for the
        # cluster of a reproducer at the fix that it did not answer for is
        # counted apart, as not checked.
        quiet_clusters = {r.get("cluster") for r in quiet if r.get("cluster")}
        mine = [p for p in patches if p.get("cluster") in quiet_clusters]
        open_clusters = set() if spoke else {r.get("cluster") for r in repro if r.get("cluster") and (not usable or told.get(r["id"]) == "unrun")}
        loose = [p for p in patches if p.get("cluster") in open_clusters]
        # A patch overlaps the fix when one of its hunks, numbered in the
        # scanned tree, lies in a function the fix changes.
        overlap = False
        for p in mine or loose:
            path = None
            for line in p.get("diff", "").split("\n"):
                if line.startswith("+++ "):
                    path = line[6:].strip() if line.startswith("+++ b/") else None
                h = HUNK.match(line)
                if h and path:
                    a, b = int(h.group(1)), int(h.group(2)) if h.group(2) is not None else 1
                    overlap = overlap or any(pl["file"] == path and pl["lines"][0] <= a + b and a <= pl["lines"][1] for pl in places)
        if mine:
            stage = "patched"
        elif quiet:
            stage = "silenced"
        elif repro:
            stage = "reproduced"
        elif at_fix:
            stage = "at the fix"
        elif any(verdict(p) in UPHELD for p in there):
            stage = "elsewhere"
        elif not there:
            stage = "never raised"
        elif any(verdict(p) is None for p in there):
            stage = "not verified"
        else:
            stage = "rejected"
        # The points credited to the defect: those at its fix, and the
        # upheld ones whose reproducer its fix silenced, wherever filed.
        attributed |= ids | {r.get("candidate") for r in quiet if verdict(by_id.get(r.get("candidate")) or {}) in UPHELD}
        placed |= ids
        best = sorted(at_fix, key=lambda p: (verdict(p) != "confirmed", -p.get("priority", 0)))
        # Held at the fix by a refusal: no point there reproduced, and one sits in a refused cluster.
        refusals = sum(1 for p in at_fix if p["id"] in in_refused) if stage == "at the fix" else 0
        # Built when the build compiles a function the fix changes; not built when it compiles none it knows of.
        states = [built.get((pl["file"], pl["function"])) for pl in places if (pl["file"], pl["function"]) in built]
        in_build = True if any(states) else False if states and all(s is False for s in states) else None
        rows.append({"set": set_id, "control": bool(control), "scan": os.path.basename(scan_dir.rstrip("/")), "case": case["id"], "project": st["project"],
                     "split": st["split"], "cwe": case.get("cwe"), "family": case.get("family"),
                     "fixed_on": case.get("fixed_on"), "placed": bool(places), "stage": stage, "refused": refusals, "raised": len(there),
                     "found_by_execution": len(executed), "built": in_build,
                     "verified": sum(1 for p in there if verdict(p) is not None), "upheld": sum(1 for p in there if verdict(p) in UPHELD),
                     "at_fix": [{"id": p["id"], "verdict": verdict(p), "title": p.get("title", ""), "sources": p.get("sources", []), "function": p.get("function_name")} for p in best],
                     "reproduced": len(repro), "silenced": len(quiet),
                     "still_fires": sum(1 for r in repro if told.get(r["id"]) == "still") if spoke else None,
                     "unchecked_reproducers": len(unrun) if usable else len(mine_matched),
                     "patched": len(mine), "patched_unchecked": len(loose), "patch_overlaps_fix": overlap if mine or loose else None})
    tok = run.get("tokens") or {}
    total = {"set": set_id, "control": bool(control), "reproducers": len(matched), "reproducers_replayable": len(replay), "refused_clusters": len(refused),
             "reproducers_run_by_check": sum(1 for r in replay if state.get(r["id"]) in ("fires", "silent")) if usable else None,
             "reproducers_firing_again": len([r for r in replay if r["id"] in live]) if usable else None,
             "scan": os.path.basename(scan_dir.rstrip("/")), "points": len(points), "verdicts": sum(1 for p in points if verdict(p)),
             "upheld": len(upheld), "confirmed": sum(1 for p in upheld if verdict(p) == "confirmed"), "upheld_at_a_known_fix": len(attributed),
             # What discovery upheld beside the known defects, by place alone: the points a
             # verifier upheld at no fix, whatever reproduction later silenced or found.
             "upheld_at_no_fix_by_discovery": sum(1 for p in upheld if p["id"] not in placed and not by_execution(p)),
             "tokens": tok.get("prompt_tokens", 0) + tok.get("completion_tokens", 0),
             "fresh_tokens": tok.get("prompt_tokens", 0) - tok.get("cached_tokens", 0) + tok.get("completion_tokens", 0), "status": run.get("status"),
             # How it was scored: the window around a changed line, and the check record read.
             "window": window, "checked_sha256": file_sha256(checked) if checked else None}
    if control:
        total["not_in_control"] = left_out
    # A summary reads each row's stage with the split of the layer that decides it.
    splits = splits_of(st, data)
    for r in rows:
        r["splits"] = splits
    # What the check said of this scan's reproducers: run, run before them
    # or able to run none of them (each read as no check), nothing to check
    # (the reproduction matched nothing), or never made. A check is written
    # after its control and after each fix: one cut short says so
    # (`complete` false), and the fixes it did not reach are unchecked.
    total["check"] = check
    total["check_complete"] = record.get("complete") if record else None
    # Which check decided `silenced`: the binary that wrote the record read, as it names itself.
    total["check_binary"] = {"path": binary.get("path"), "sha256": binary.get("sha256"), "pin": binary.get("pin")} if check == "run" else None
    # How the reproduction ended, for a scan that ran it, and apart from it
    # how its patch layer did, for one that ran that: a layer that left
    # clusters untried or cut short is no measurement of them, the first
    # reading as tried and not reproduced, the second as not patched.
    if ran_layer(run, "reproduction"):
        o = outcomes(scan_dir)
        left = unfinished_reproduction(o)
        total["reproduction"] = {"clusters": o["clusters"], "made_again": o["made_again"], "to_do": o["to_do"], "tried": o["tried"],
                                 "beyond_max_clusters": o["beyond_max_clusters"], "complete": not left, "incomplete": left or None}
        if "patch_to_do" in o:
            unpatched = unfinished_patch(o)
            total["patch"] = {"to_do": o["patch_to_do"], "untried": o["patch_untried"], "cut_short": len(o["patch_cut_short"]),
                              "complete": not unpatched, "incomplete": unpatched or None}
    # The points upheld at no known fix, and how the reproduction of each
    # ended: the proxy by execution for whether they are real. Beside it,
    # the judgments of the ledger they meet.
    clusters_of, members_of = {}, {}
    for k in clusters:
        if not k.get("id"):
            continue
        for m in k.get("members") or []:
            clusters_of.setdefault(m, set()).add(k["id"])
        members_of.setdefault(k["id"], set()).update((k.get("members") or []) + ([k["representative"]] if k.get("representative") else []))
    held = {m for k in clusters for m in members(k)}
    judged, matching, unreadable = ledger_of(ledger, st["project"])
    others = []
    for p in upheld:
        if p["id"] in attributed:
            continue
        how, r = reproduction_of(p, records, clusters_of, members_of, held)
        o = {"id": p["id"], "function": p.get("function_name"), "file": (p.get("primary_location") or {}).get("file"), "title": p.get("title", ""),
             "family": p.get("family"), "verdict": verdict(p), "trigger": trigger_of(p), "reproduction": how,
             "signal": signal(r) if how in SIGNALLED else None, "reproducer": r.get("id") if r else None}
        if judged:
            o["ledger"] = matching(judged, st["project"], o)
        others.append(((REPRODUCTION.index(how), verdict(p) != "confirmed", -p.get("priority", 0), p["id"]), o))
    total["other_upheld"] = [o for _, o in sorted(others, key=lambda t: t[0])]
    # Of those, the points found by execution: no verifier upheld them.
    total["found_by_execution"] = sum(1 for p in upheld if p["id"] not in attributed and by_execution(p))
    total["reproduction_records"] = len(records)
    total["ledger"] = {"project": st["project"], "entries": len(judged)}
    if unreadable:
        total["ledger"]["unreadable"] = unreadable
    return st, rows, total


def to_reproduce(st, rows):
    """The functions a reproduction must cover for every credit the
    scoreboard gives: those the fixes change, where the points that
    `silenced` may credit are filed, and those of the points upheld at a
    fix, which `reproduced` credits wherever they were filed."""
    names = {pl["function"] for c in st["cases"] for pl in c.get("places") or []}
    names |= {a.get("function") for r in rows for a in r["at_fix"]}
    return sorted(n for n in names if n)


def reached(row, stage):
    return STAGES.index(row["stage"]) >= STAGES.index(stage)


def grade(st, rows, scan_dir, repo, grader, provider, out_dir):
    """The model's reading, beside the code's: which points describe the
    defect each fix removes, and where the defect was lost."""
    os.makedirs(out_dir, exist_ok=True)
    for row, case in zip(rows, st["cases"]):
        diff = "".join(git(repo, "show", "--format=%s%n%n%b", "-U8", sha, "--", "*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp") for sha in case["fixes"])
        path = os.path.join(out_dir, case["id"] + ".diff")
        said = case.get("note")
        open(path, "w").write(("Published description of the defect this commit fixes: %s\n\n" % said if said else "") + diff)
        functions = ",".join(sorted({pl["function"] for pl in case.get("places") or []}))
        r = subprocess.run([grader, os.path.join(scan_dir, "candidates.jsonl"), functions, path, provider, "--all"], capture_output=True, text=True)
        try:
            g = json.loads(r.stdout.strip().splitlines()[-1])
            row.update({"graded_stage": g.get("stage"), "graded_found": bool(g.get("matches")), "graded_titles": g.get("matches"), "graded_why": g.get("why")})
        except Exception:
            row["grade_error"] = (r.stderr or r.stdout)[-300:]


def table(rows, total, cutoff=None, out=sys.stdout):
    w = out.write
    if total.get("status") != "Completed":
        w("the scan did not complete (%s): what follows is what it had stored, not a measurement\n\n" % in_words(total.get("status")))
    graded = any("graded_stage" in r for r in rows)
    w("%-26s %-9s %-10s %-13s %3s %3s  %s\n" % ("case", "class", "fixed", "stage", "pts", "up", ("graded        " if graded else "") + "upheld at the fix"))
    for r in rows:
        best = r["at_fix"][0] if r["at_fix"] else None
        note = ("%s  %s  [%s]" % (best["verdict"], best["title"][:70], ",".join(best["sources"])[:28])) if best else ""
        if r.get("patched_unchecked"):
            note = "a patch for a reproducer at the fix, which no check ran with its fix; " + note
        if r.get("refused"):
            note = "refused by the provider; " + note
        if r.get("found_by_execution") and not r["at_fix"]:
            note = "%d found by execution there; " % r["found_by_execution"] + note
        if r.get("built") is False:
            note = "not in the scan's build; " + note
        w("%-26s %-9s %-10s %-13s %3d %3d  %s%s\n" % (r["case"], (r.get("family") or r.get("cwe") or "-")[:9], r.get("fixed_on") or "-", r["stage"], r["raised"], r["upheld"],
                                                  ("%-13s " % (r.get("graded_stage") or "?")) if graded else "", note))
    summary(rows, [total], cutoff, out)


def checked_record(total):
    """Whether the check was put against a record's reproducers: what a
    defect's fix silenced is known there, and only there."""
    return total is not None and total.get("reproducers_firing_again") is not None


def records_of(rows, totals):
    """Each row with the record it was scored in: the one of its scan (and
    of a control or not), else, where there is one record, that one; None
    where neither says."""
    by = {(t.get("scan"), bool(t.get("control"))): t for t in totals}
    return [(r, by.get((r.get("scan"), bool(r.get("control")))) or (totals[0] if len(totals) == 1 else None)) for r in rows]


def summary(rows, totals, cutoff=None, out=sys.stdout, record_of=None):
    """The counts under a scoreboard. `at the fix` is counted by whether an
    upheld point stands at the fix, everywhere: a defect can be silenced
    through a point filed in the fixed function that is not at it. Of
    records some of which were checked and some not, silenced and patched
    are counted over the checked records' defects alone, and each record's
    cost per defect is read by its own measure: per defect silenced over
    the checked records, per defect at its fix over the others, each
    said apart. `record_of`, where given, is the index in `totals` of the
    record each row was scored in (`records_of` reads it otherwise)."""
    w = out.write
    pairs = [(r, totals[i]) for r, i in zip(rows, record_of)] if record_of is not None else records_of(rows, totals)
    held = [r for r in rows if r.get("control")]
    apart = [c for t in totals if t.get("control") for c in t.get("not_in_control") or []]
    everything = totals
    rows, totals = [r for r in rows if not r.get("control")], [t for t in totals if not t.get("control")]
    at = lambda r: bool(r["at_fix"])
    if held or apart:
        w("\non the control tree(s), with the fixes in: %d of %d defect(s) still at the fix (%s)\n" % (
            sum(1 for r in held if at(r)), len(held), ", ".join(r["case"] for r in held if at(r)) or "none"))
    if apart:
        w("left out of the control(s), their fix could not be applied there: %s\n" % ", ".join(apart))
    n = len(rows)
    if not n:
        # A control's scoreboard, or a summary of controls alone, says which code scored it too.
        scored_by(everything, w)
        return
    # Each count is of what was observed for it: a patch does not stand in
    # for a check that was not run, and `patched` is a patch for the cluster
    # of a silenced reproducer. A record that was not checked says nothing
    # of what a fix silenced: its defects are counted apart from those.
    pairs = [(r, t) for r, t in pairs if not r.get("control")]
    checked = any(checked_record(t) for t in totals)
    by_check = [r for r, t in pairs if checked_record(t)]
    no_check = [r for r, t in pairs if not checked_record(t)]
    bare = [t for t in totals if not checked_record(t)]
    apart = " (of the %d defect(s) checked; %d in %d record(s) had no check)" % (len(by_check), len(no_check), len(bare)) if checked and no_check else ""
    loose = sum(1 for r in rows if not r["patched"] and r.get("patched_unchecked"))
    counts = [("at the fix", sum(1 for r in rows if at(r))), ("reproduced", sum(1 for r in rows if r["reproduced"] or r["silenced"])),
              ("silenced by its fix", "%d%s" % (sum(1 for r in by_check if r["silenced"]), apart) if checked else "not checked"),
              ("patched", "%d%s" % (sum(1 for r in by_check if r["patched"]), apart) if checked else "not checked"),
              ("refused by the provider", sum(1 for r in rows if r.get("refused")))]
    w("\n%d known defect(s): " % n + ", ".join("%s %s" % kv for kv in counts) + "\n")
    if loose:
        w("with a patch for the cluster of a reproducer at the fix that no check ran with the fix: %d, not counted as patched\n" % loose)
    unbuilt = [r["case"] for r in rows if r.get("built") is False]
    if unbuilt:
        w("in code the scan's build does not compile (its compile database names no file of the functions the fix changes, or the preprocessor left "
          "them out): %d, which can be raised and never reproduced: %s\n" % (len(unbuilt), ", ".join(unbuilt)))
    if checked:
        seen = [t for t in totals if checked_record(t)]
        ran = [t.get("reproducers_run_by_check") for t in seen]
        made = sum(t.get("reproducers") or 0 for t in seen)
        # A record scored before it counted them names none it cannot replay.
        replay = sum(t.get("reproducers_replayable", t.get("reproducers") or 0) for t in seen)
        unseen = sum(t.get("reproducers") or 0 for t in bare)
        w("reproducers: %d matched in the %sscan(s)%s; on the tree as scanned the check ran %s of %s, and %d still fire there\n" % (
            made, "checked " if bare else "",
            " (%d found by execution, with no run of their own that matched a prediction: no check runs them again)" % (made - replay) if replay != made else "",
            sum(x for x in ran if x is not None) if any(x is not None for x in ran) else "?", "them" if replay == made else "the %d it can run" % replay,
            sum(t.get("reproducers_firing_again") or 0 for t in seen)))
        if bare:
            w("not checked: %d record(s) (%s), with %d known defect(s) and %d matched reproducer(s), which no check was put against\n" % (
                len(bare), ", ".join(str(t.get("scan") or "?") for t in bare), len(no_check), unseen))
    for t in totals:
        if (t.get("reproduction") or {}).get("complete") is False:
            w("the reproduction of scan %s left clusters unfinished (%s): they read as tried and not reproduced\n" % (t.get("scan"), t["reproduction"].get("incomplete")))
        if (t.get("patch") or {}).get("complete") is False:
            w("the patch layer of scan %s left clusters unpatched (%s): they read as not patched\n" % (t.get("scan"), t["patch"].get("incomplete")))
    refused = sum(t.get("refused_clusters") or 0 for t in totals)
    if refused:
        w("clusters the provider's safeguards refused, nothing concluded: %d (reproduction.retry_refused makes them again)\n" % refused)
    w("where the others stopped: " + ", ".join("%s %d" % (s, sum(1 for r in rows if r["stage"] == s)) for s in STAGES[:4]) + "\n")
    if any("graded_stage" in r for r in rows):
        g = [r for r in rows if "graded_stage" in r]
        w("the grader's reading: found %d of %d; agrees with `at the fix` on %d\n" % (sum(r["graded_found"] for r in g), len(g), sum(r["graded_found"] == at(r) for r in g)))
    groups = {}
    for r in rows:
        groups.setdefault(r.get("family") or "other", []).append(r)
    if len(groups) > 1:
        w("by class: " + ", ".join("%s %d/%d" % (k, sum(1 for r in v if at(r)), len(v)) for k, v in sorted(groups.items())) + "\n")
    # A project is dev or held out per layer: each stage is counted, as
    # above, in the halves of the layer that decides it.
    if len({half(r, layer) for r in rows for _, layer, _ in BY_LAYER}) > 1:
        parts = []
        for name, layer, hit in BY_LAYER:
            # What a fix silenced is known of the checked records' defects alone.
            told = name in ("silenced by its fix", "patched")
            groups = {}
            for r in (by_check if told else rows):
                groups.setdefault(half(r, layer), []).append(r)
            counted = ", ".join("%s %d/%d" % (k, sum(1 for r in v if hit(r)), len(v)) for k, v in sorted(groups.items()))
            parts.append("%s [%s] %s" % (name, layer, (counted + (" (checked records)" if told and no_check else "")) if checked or not told else "not checked"))
        w("by half, each stage by the split of the layer that decides it: " + "; ".join(parts) + "\n")
    if cutoff:
        late = [r for r in rows if (r.get("fixed_on") or "") > cutoff]
        w("fixed after %s (unseen by a model trained before it): %d/%d at the fix; before: %d/%d\n" % (
            cutoff, sum(1 for r in late if at(r)), len(late), sum(1 for r in rows if r not in late and at(r)), n - len(late)))
    upheld, known, tokens = sum(t["upheld"] for t in totals), sum(t["upheld_at_a_known_fix"] for t in totals), sum(t["tokens"] for t in totals)
    w("what else the scan(s) upheld: %d point(s) at no known fix, of %d upheld (%d confirmed)\n" % (upheld - known, upheld, sum(t["confirmed"] for t in totals)))
    precision(totals, rows, checked, w, no_check=(len(no_check), len(bare)), by_check=by_check)
    # A defect is reached when its fix silences a reproducer; without that
    # check, when an upheld point is at its fix. Each record's cost is read
    # by its own measure, and records read by different ones apart.
    measures = [("silenced", [t for t in totals if checked_record(t)], [r for r in by_check if r["silenced"]]),
                ("at its fix", bare, [r for r in no_check if at(r)])]
    measures = [(how, ts, found) for how, ts, found in measures if ts]
    said = []
    for how, ts, found in measures:
        spent, others = sum(t["tokens"] for t in ts), sum(t["upheld"] - t["upheld_at_a_known_fix"] for t in ts)
        over = " over the %d record(s) %s" % (len(ts), "checked" if how == "silenced" else "with no check") if len(measures) > 1 else ""
        said.append("per defect %s%s: %.1f M tokens, %.0f other upheld point(s)" % (how, over, spent / 1e6 / len(found), others / len(found)) if found else
                    "tokens%s: %.1f M, no defect %s" % (over, spent / 1e6, how) if over else "tokens: %.1f M" % (spent / 1e6))
    w("; ".join(said) + "\n")
    scored_by(everything, w)


# Why a check says nothing of a scan, by what the record holds.
UNCHECKED = {"predates the reproducers": "the check predates the scan's reproducers: it ran none of them",
             "could run none of them": "the check could run none of the scan's reproducers on the tree as scanned",
             "fired none of them": "none of the scan's reproducers fired on the tree as scanned when the check ran them, so it ran no fix with them"}


def precision(totals, rows, checked, w, no_check=(0, 0), by_check=None):
    """Recall by execution (how many known defects a reproducer of their
    own stopped reproducing under their fix, where the check was run) and
    beside it how the reproduction of the points upheld at no known fix
    ended: the proxy by execution for whether they are real. Then the
    judgments of the ledger those points meet, as matches. A record
    written before the proxy has none. `no_check` is how many defects, in
    how many records, no check was put against, `by_check` the rows of
    the records it was (all, where None)."""
    if checked:
        spoken = rows if by_check is None else by_check
        unrun = sum(1 for r in spoken if r.get("still_fires") is None and not r["silenced"])
        cut = sum(1 for t in totals if t.get("check_complete") is False)
        w("recall by execution: %d of %d known defect(s) silenced by their fix%s%s%s\n" % (
            sum(1 for r in spoken if r["silenced"]), len(rows),
            " (the check could not say for %d of them: it did not run with their fix, or not with every reproducer of theirs)" % unrun if unrun else "",
            "; %d of them in %d record(s) with no check" % no_check if no_check[0] else "",
            "; the check of %d scan(s) was cut short before it read every fix" % cut if cut else ""))
    else:
        why = next((UNCHECKED[t["check"]] for t in totals if t.get("check") in UNCHECKED), "the reproducers were not run with the fixes in")
        w("recall by execution: not checked (%s)\n" % why)
    kept = [t for t in totals if "other_upheld" in t]
    if not kept:
        w("precision by execution (a proxy): not recorded (the record(s) were written before it)\n")
        return
    others = [o for t in kept for o in t["other_upheld"]]
    unrecorded = " (not recorded for %d scan(s))" % (len(totals) - len(kept)) if len(kept) < len(totals) else ""
    if not any(t.get("reproduction_records") for t in kept):
        w("precision by execution (a proxy): other upheld: %d%s; not measured, the scan(s) recorded no reproduction\n" % (len(others), unrecorded))
        return
    how = {s: [o for o in others if o["reproduction"] == s] for s in REPRODUCTION}

    def signals(found):
        seen = {}
        for o in found:
            seen[o.get("signal") or "?"] = seen.get(o.get("signal") or "?", 0) + 1
        return " (%s)" % ", ".join("%s %d" % kv for kv in sorted(seen.items(), key=lambda kv: (-kv[1], kv[0]))) if seen else ""

    w("precision by execution (a proxy): other upheld: %d%s; reproduced by their own reproducer %d%s, found by execution while reproducing "
      "another %d%s, through their cluster %d, refused %d, interrupted %d, stopped before they concluded %d, non-viable %d, not reproduced %d, "
      "not tried %d%s\n" % (
          len(others), unrecorded, len(how["own reproducer"]), signals(how["own reproducer"]), len(how["found by execution"]),
          signals(how["found by execution"]), len(how["through its cluster"]), len(how["refused"]), len(how["interrupted"]), len(how["stopped"]),
          len(how["non-viable"]), len(how["not reproduced"]), len(how["not tried"]),
          "".join(said % len(how[s]) for s, said in (("misuse only", "; misuse only, which the intake leaves out unless reproduction.include_misuse, %d"),
                                                     ("documented behaviour", "; documented behaviour, never reproduced, %d")) if how[s])))
    for said in sorted({(t.get("ledger") or {}).get("unreadable") for t in kept} - {None}):
        w("ledger unreadable, no judgments shown beside the proxy: %s\n" % said)
    judged = {}
    for t in kept:
        mine = t.get("ledger") or {}
        if mine.get("entries"):
            judged[mine["project"]] = max(judged.get(mine["project"], 0), mine["entries"])
    if not judged:
        return
    met = [o for o in others if o.get("ledger")]
    outcomes = {}
    for o in met:
        for e in o["ledger"]:
            outcomes[e.get("outcome") or "?"] = outcomes.get(e.get("outcome") or "?", 0) + 1
    w("ledger: %d of the other upheld stand where a judged point stood, in its class%s; %d judgment(s) of %s: matches, not decisions\n" % (
        len(met), " (they meet: %s)" % ", ".join("%s %d" % kv for kv in sorted(outcomes.items())) if outcomes else "", sum(judged.values()),
        ", ".join(sorted(judged))))
    for o in met:
        for e in o["ledger"]:
            where = e.get("link") or e.get("note") or ""
            w("  %s %s %s:%s %s %r meets %s %s %s %r%s\n" % (o["id"][:8], o["verdict"], o["file"], o["function"], o["family"], o["title"][:60],
                                                          e.get("date", "?"), e.get("judge", "?"), e.get("outcome", "?"), (e.get("title") or "")[:60],
                                                          " (%s)" % where[:80] if where else ""))


def scored_by(totals, w):
    """Which measurement code scored the records (`measured`, the digest
    scripts/measured.py gives its paths) and whether its review held then
    (`reviewed`: for a record a run scored, its gate's verdict on the code,
    the upstream check and the sets file): said when the records carry it,
    and every version named when they differ, since scores read by
    different code are not one measurement."""
    if not any("measured" in t for t in totals):
        return
    versions = {}
    for t in totals:
        versions[t.get("measured")] = versions.get(t.get("measured"), 0) + 1
    unreviewed = sum(1 for t in totals if t.get("reviewed") is False)
    gated = any((t.get("review") or {}).get("by") == "gate" and t.get("reviewed") is False for t in totals)
    why = " (or its run's gate did not hold the upstream check, the check record read or the sets file to it)" if gated else ""
    said = "" if not unreviewed else (", which no review held when it scored them%s" % why if unreviewed == len(totals) else
                                      "; %d record(s) scored on code no review held%s" % (unreviewed, why))
    if len(versions) == 1 and None not in versions:
        w("scored by measurement code %s (scripts/measured.py digest)%s\n" % (next(iter(versions))[:12], said))
        return
    w("scored by different measurement code: %s; scores read by different code are not one measurement%s\n" % (", ".join(
        "%s %d record(s)" % (d[:12] if d else "not recorded", n) for d, n in sorted(versions.items(), key=lambda kv: (kv[0] is None, kv[0] or ""))), said))


def summed_by(gate=None, out=sys.stdout):
    """Which code summed the records, beside the code that scored them:
    this checkout's measured code, by its digest, and whether the review
    holds it now, or, with the run's record of its gate, whether it is the
    code the run started on and a review held that. A summary is said,
    never refused, as a score of a stored scan is."""
    digest, reviewed, review = measured_state(gate)
    if digest is None:
        out.write("summed by code with no list of measured paths to hold it to\n")
        return
    if not gate:
        said = "as reviewed" if reviewed else "which no review holds now (scripts/measured.py status says what changed)"
    elif review.get("unreadable"):
        said = "held to nothing: its run's record of its gate could not be read (%s)" % review["unreadable"][:120]
    elif review.get("changed"):
        said = "changed during its run (%s)" % ", ".join(review["changed"][:3])
    else:
        said = "as its run started on it, which %s" % ("a review held" if reviewed else "no review held")
    out.write("summed by measurement code %s (scripts/measured.py digest), %s\n" % (digest[:12], said))


def review_queue(st, total, scan_dir, out):
    """The points upheld at no known fix, for a reader to judge: one JSON
    line each, in the order of `other_upheld` (how reproduction ended,
    what shows most first; then confirmed before plausible, and by
    priority). Each says where the point is, what it claims, the lines
    its verdict quotes (and the rule a logic point rests on), who decides
    its trigger, and how its reproduction ended."""
    points = {p["id"]: p for p in load(os.path.join(scan_dir, "candidates.jsonl"))}
    with open(out, "w") as fh:
        for o in total.get("other_upheld") or []:
            p = points.get(o["id"]) or {}
            at, v = p.get("primary_location") or {}, p.get("verification") or {}
            line = {"set": st["id"], "project": st["project"], "control": total.get("control"), "scan": total.get("scan"), "id": o["id"],
                    "function": o["function"], "file": o["file"], "lines": [at["line_start"], at.get("line_end")] if at.get("line_start") else None,
                    "title": o["title"], "description": p.get("description", ""), "family": o["family"], "cwe": p.get("cwe"), "verdict": o["verdict"],
                    "trigger": o["trigger"], "evidence": v.get("evidence") or [], "reproduction": o["reproduction"], "signal": o["signal"],
                    "reproducer": o["reproducer"]}
            if v.get("rule"):
                line["rule"] = v["rule"]
            if "ledger" in o:
                line["ledger"] = o["ledger"]
            fh.write(json.dumps(line) + "\n")


if __name__ == "__main__":
    argv = sys.argv[1:]

    def opt(name, n=1):
        if name not in argv:
            return None
        i = argv.index(name)
        vals = argv[i + 1:i + 1 + n]
        del argv[i:i + 1 + n]
        return vals if n != 1 else vals[0]

    usage = ("usage: setscore.py SETS.json SET_ID SCAN_DIR SRC_REPO [--window N] [--cutoff YYYY-MM-DD] [--grade GRADER PROVIDER] [--checked FILE]"
             " [--control-of TREE RECORD] [--json OUT] [--quiet] [--only-functions] [--review-queue OUT.jsonl] [--ledger FILE] [--gate RUN.measured]"
             " | setscore.py --summary [--cutoff YYYY-MM-DD] OUT.json… | setscore.py --status SCAN_DIR [LAYER]")
    if argv[:1] == ["--status"]:
        if len(argv) not in (2, 3):
            sys.exit(usage)
        print(ended(argv[1], argv[2] if len(argv) == 3 else None))
        sys.exit(0)
    window, cutoff, grader, checked, out, quiet = opt("--window"), opt("--cutoff"), opt("--grade", 2), opt("--checked"), opt("--json"), opt("--quiet", 0) is not None
    control, only = opt("--control-of", 2), opt("--only-functions", 0) is not None
    queue, ledger, gate = opt("--review-queue"), opt("--ledger"), opt("--gate")
    if ledger is not None and not os.path.isfile(ledger):
        sys.exit("--ledger %s: no such file" % ledger)
    if gate is not None and not os.path.isfile(gate):
        sys.exit("--gate %s: no such file (the run's record of its gate, measured.py gate --record)" % gate)
    if window is not None and not window.isdigit():
        sys.exit("--window takes a number of lines, not %r" % window)
    if opt("--summary", 0) is not None:
        # A scan that failed or was cut short is no measurement: its
        # defects would read as never raised and its tokens as spent on them.
        # A run report (runreport.py) or a review queue lies beside the
        # scored records; only a scored record is a JSON object with a total.
        records = []
        for f in argv:
            try:
                with open(f, encoding="utf-8") as fh:
                    rec = json.load(fh)
            except (OSError, ValueError) as e:
                print("passed over: %s (not a scored record: %s)" % (f, str(e).splitlines()[0][:120]))
                continue
            if not isinstance(rec, dict) or not isinstance(rec.get("total"), dict) or not isinstance(rec.get("rows"), list):
                print("passed over: %s (not a scored record)" % f)
                continue
            records.append((f, rec))
        for f, rec in records:
            if rec["total"].get("status") != "Completed":
                print("left out: %s (scan %s of %s did not complete: %s)" % (f, rec["total"].get("scan"), rec["total"].get("set"), in_words(rec["total"].get("status"))))
        kept = [rec for _, rec in records if rec["total"].get("status") == "Completed"]
        # Each row with the record it was scored in.
        summary([r for rec in kept for r in rec["rows"]], [rec["total"] for rec in kept], cutoff,
                record_of=[i for i, rec in enumerate(kept) for _ in rec["rows"]])
        summed_by(gate)
        sys.exit(0)
    if len(argv) != 4 or (control is not None and len(control) != 2):
        sys.exit(usage)
    # The functions to reproduce decide what a scan does next: nothing read
    # beside a score (the ledger, the code's digest) may stop them.
    st, rows, total = score(argv[0], argv[1], argv[2], argv[3], int(window or 3), checked, *(control or (None, None)),
                            ledger=None if only else ledger or LEDGER)
    if not only:
        total["measured"], total["reviewed"], total["review"] = measured_state(gate, argv[0], total.get("check_binary"))
    if queue:
        review_queue(st, total, argv[2], queue)
    if grader:
        grade(st, rows, argv[2], argv[3], grader[0], grader[1], (out or os.path.join(argv[2], "setscore")) + ".grades")
    if out:
        # Written aside and moved into place: a reader sees the old record or the new one.
        with open(out + ".tmp", "w") as fh:
            json.dump({"total": total, "rows": rows}, fh, indent=1)
        os.replace(out + ".tmp", out)
    if only:
        print(json.dumps(to_reproduce(st, rows)))
    elif not quiet:
        table(rows, total, cutoff)
