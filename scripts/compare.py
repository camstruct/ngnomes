#!/usr/bin/env python3
"""Two arms of bench runs compared, one factor at a time.

  compare.py [--factor PATH]… [--allow-host] [--unreviewed] [--partial] [--level P] A.json… -- B.json…

Each argument is a scored record (setscore.py --json, as setbench.sh and
stagebench.sh write them) with its manifest beside it (A.manifest.json
beside A.json; scripts/manifest.py). An arm is the records of one way of
running: repeats of one binary and one configuration on one input.

Two runs of one binary on one input differ, since a model samples, and
a difference between two runs that changed several things at once
credits none of them. So the comparison refuses (exit 2, naming the
fields):

  - a record or a manifest that cannot be read whole, a record without a
    manifest, or with one not observed after its run;
  - a record given twice, two records of one scan, and a manifest that
    is of another scan than its record;
  - a manifest whose binaries changed during the run, whose user's or
    tree's configuration file did (a later step and the upstream check
    read the configuration again), or whose measurement code's digest
    differs after the run from before it, and
    a record scored by other measurement code than its manifest observed
    (scored again since), or scored before records named that code;
  - a record held to no review, unless --unreviewed, which the output
    then says. A record is held when its run scored it under a gate that
    let the run start on reviewed code, the upstream check it was given
    and the sets file it reads included (setscore.py --gate: `review.by`
    gate and `reviewed`); never when that gate's record says why not in a
    way no later review answers (code changed during the run, a sets file
    or a check record the gate did not hold, a gate record that could not
    be read); else when, against this checkout's review, the
    code that scored it is the reviewed code (or, scored without a gate,
    was as reviewed then), the upstream check its manifest names was built,
    by its pin, at a commit whose check code (the source closure of the
    check the list names) is the reviewed code, and the sets file it read
    holds a listed path's reviewed contents;
  - a record scored by a run whose gate held another upstream check than
    its manifest names, and one checked by another binary than its
    manifest names, or by a check record that names no binary (written
    before the check named itself): the binary that decided `silenced` is
    then not the one recorded. A record whose reproduction left nothing
    to check (no reproducer the check can run) read no check's findings:
    nothing was silenced and nothing could be, and it is compared;
  - records scored with different windows around a changed line
    (setscore.py --window): `at the fix` is one rule in a comparison;
  - a staged repeat's record without what its staged layers did (its
    manifest names a base, and the record has no `staged` block);
  - a record of a run that left clusters untried, cut short or stopped
    before they concluded (a staged run's `staged.complete`, a scan's
    `reproduction.complete`, both setscore.py's `outcomes`), or one that
    ran reproduction and says nothing of how it ended; and one of a scan
    whose patch layer left clusters untried or cut short (its
    `patch.complete`), which read as not patched;
  - a record of a run that reproduced whose reproducers were not run with
    the fixes in (no check, a check made before its reproducers, or one
    that could run none of them, where the reproduction left some the
    check can run): one such record would turn the whole comparison from
    `silenced` to the place of the fix;
  - any field in which two manifests of one arm differ;
  - any field in which a manifest of one arm differs from one of the
    other outside the named factors. A factor is a manifest path
    (binaries.ngnomes.sha256, config.reproduction.model,
    config.reproduction.only_functions, options.layers) and covers every
    field under it, but for the measurement code: the upstream check
    decides `silenced`, so `binaries` covers the scanner and not the
    check, which differs only where a factor names it
    (binaries.upstream_check), and so does the measurement digest
    (measurement).

Times, labels, a run's own scan id, locations (the data directory and a
key file among the settings) and the files the configuration was read
from always differ and are not weighed; the host's versions are, unless
--allow-host, and the output names each one it let differ. A field read
from others may differ where what it is read from differs and that
difference is allowed: a binary's pin with the binary's hash, the
configuration's text with the configuration (a location among the
settings explains the text and nothing read from a table), the models
per layer with the settings that name them, the models a run called with
the models it was given, the layers it ran with the bench's options,
what the patch layer read with its settings, the tree and the bench's
options (a run without the patch layer reads nothing), its build profile
with the sandbox settings and the tree, its images with those and
reproduction's coverage setting. The configuration the scanner prints
may differ with the scanner (a field it added, a default it changed)
where the files it was read from are the same. A tier or an image that
one run used and another did not is no difference; the same one under
two names is.

An argument named as what lies beside a record (X.manifest.json, a run
report's X.report.json), as a glob of a run's results gives them, is
left out, by name, and so is a record of a scan that did not complete.
An arm is read by every run it made: a manifest given with no record
beside it (a run made and not scored), the manifests of the other
repeats of a staged record's label (`LABEL-J.manifest.json` beside it,
whose records were not written or not given) and a record of a scan
that did not complete are runs made and not compared, and the
comparison refuses an arm with any (a factor that keeps runs from
finishing would be judged on its survivors), unless --partial, which
compares the rest and names them. Each arm's runs made and compared are
printed.
When every run of one arm was made before every run of the other, the
output says so: whatever drifted between the two blocks is read as the
factor's, so alternate the arms' runs.

The comparison is made by code that decides what it shows (this file,
manifest.py and measured.py are listed paths of bench/measured.json): it
holds its own checkout to the review first, prints the digest of that
code and whether the review holds it, and refuses (exit 2) when the
listed paths are not as reviewed, unless --unreviewed, which the output
then says.

Then, per metric (known defects at the fix, reproduced, silenced by the
fix, patched, and refused by the provider: held at the fix by a cluster
its safeguards refused; the clusters a staged run reproduced; the
clusters the safeguards refused; other upheld points, those a verifier
upheld at no known fix, in a staged run what discovery upheld at no fix
by place, the same in every repeat, so that a point a silenced
reproducer credits to a defect is not counted twice; found by
execution, the points a reproducer's signal raised, counted apart and
with no direction; the tokens and
fresh tokens per defect reached, those of the layers a staged run ran
where it says), each arm's values, mean and range, the p of a
two-sided exact permutation test of B's rank sum
(every way of dealing the records' values into two arms of their sizes,
ties sharing ranks), and a verdict: "B better" or "B worse" only when
each arm has two records or more and p is at most the level (--level,
default 0.05), else "no difference shown", with why. When nothing
differs, a metric shows a difference at most that often. How small p
can be is fixed by the arms' sizes and the values' ties: 2/C(a+b, a)
for values that do not tie (0.33 at two records an arm, 0.10 at three,
0.029 at four, 0.036 at three against five), and with arms of unequal
sizes ties can bring it down to 1/C(a+b, a); a verdict that shows no
difference says when the values it was given could not have shown one.
At the default level four records an arm are the fewest of equal arms
that can show a difference. Each metric is tested on its own, so some
one of several shows a difference by chance more often than one does:
the headline is `silenced by its fix` where every record was checked,
else `known defects at the fix`.

A defect is reached when its fix silenced a reproducer of it, where
every record was checked that way, else when an upheld point is at its
fix, and the output says which. Silenced and patched (a patch for the
cluster of a silenced reproducer, which no check means none) are
counted over the defects the check spoke for in every record (setscore's
`still_fires`, or a silenced reproducer): a defect whose fix did not
build, or whose reproducers the check did not run, in some record is
left out of both everywhere, and named. Both counts of refusals are the
scoreboard's, by its rule for a refused record (setscore.py's `refused`
per defect and `refused_clusters`), for a staged run and a scan alike; a
record scored before the scoreboard counted them has none. Per known
defect: how many records of each arm reached each stage, silenced and
patched of the records whose check spoke for it. Nothing here knows any
project.
"""
import itertools, json, math, os, random, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
# The checkout whose review of the measurement code a record is held to.
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import manifest  # noqa: E402

ABSENT = manifest.ABSENT
LEVEL = 0.05
# Deals counted one by one up to this many; beyond, as many random deals (a fixed seed).
EXACT_DEALS = 200_000
# The code that decides a score: a factor covers it only by naming it.
MEASUREMENT = ("binaries.upstream_check", "measurement", "observed.measurement")
# Fields read from others: (the field, what it is read from).
SOURCES = [
    ("config_text", ("config", "binaries.ngnomes.sha256")),
    ("config_sha256", ("config", "binaries.ngnomes.sha256")),
    ("models", ("config.llm", "config.reproduction.model", "config.patch.model")),
    ("observed.layers", ("options", "binaries.ngnomes.sha256")),
    # A build profile is keyed by the tree's build files and the sandbox; its images are built with reproduction's coverage.
    ("observed.profile", ("config.sandbox", "tree", "binaries.ngnomes.sha256")),
    ("observed.images", ("config.sandbox", "config.reproduction.coverage", "tree", "observed.profile", "binaries.ngnomes.sha256")),
    # What the patch layer mined of the tree: with the scanner, the settings it mines with, the tree, and the
    # layers the bench ran (a run without the patch layer mines nothing).
    ("observed.patch_inputs", ("config.patch", "config.guidelines", "config.llm", "tree", "binaries.ngnomes.sha256", "options")),
    ("observed.measurement", ("measurement",)),
]
# What a run happened to call: present in one manifest and absent in the other is no difference.
PARTIAL = ("observed.models", "observed.images")
# What lies beside a record under a name a glob of the record's own takes in.
BESIDE = ((".manifest.json", "a manifest"), (".report.json", "a run report"))


def under(path, prefix):
    return path == prefix or path.startswith(prefix + ".")


def covers(factor, path):
    """Whether a named factor lets a field differ: every field under it,
    but a field of the measurement code only where the factor names that
    code itself (`binaries` is the scanner, not the check that scores it)."""
    if not under(path, factor):
        return False
    root = next((m for m in MEASUREMENT if under(path, m)), None)
    return root is None or under(factor, root)


def same_files(a, b):
    """Whether two manifests' configurations were read from the same
    files: the same bytes for each role, or none in both."""
    fa, fb = a.get("config_files"), b.get("config_files")
    if not isinstance(fa, dict) or not isinstance(fb, dict):
        return False
    return all((fa.get(r) or {}).get("sha256") == (fb.get(r) or {}).get("sha256") for r in set(fa) | set(fb))


def sources_of(path, a, b):
    """What a field is read from: a difference there may explain one here."""
    m = re.match(r"binaries\.([^.]+)\.pin(\.|$)", path)
    if m:
        return ["binaries.%s.sha256" % m.group(1)]
    if under(path, "config"):
        return ["binaries.ngnomes.sha256"] if same_files(a, b) else []
    if under(path, "observed.models"):
        return ["models" + path[len("observed.models"):], "binaries.ngnomes.sha256"]
    return next((list(s) for p, s in SOURCES if under(path, p)), [])


# What a setting that is never weighed (a location) may explain: the
# configuration's text, which holds it. A field read from a table of the
# configuration (the models, what the patch layer mined) is not explained
# by where a key file lies.
TEXT_OF_CONFIG = ("config_text", "config_sha256")


def unexplained(a, b, factors=(), allow_host=False):
    """The fields in which two manifests differ that nothing named
    explains: [(path, value in a, value in b)]. A setting that is never
    weighed (a location) explains the configuration's text, as a named
    factor does, and nothing else."""
    every = manifest.differing(a, b)
    rows = [(k, x, y) for k, x, y in every if not manifest.ignored(k)]
    loose = {k for k, x, y in rows if any(under(k, p) for p in PARTIAL) and (x is ABSENT or y is ABSENT)}
    located = {k for k, _, _ in every if manifest.ignored(k) and under(k, "config")}
    explained = {k for k, _, _ in rows if any(covers(f, k) for f in factors) or (allow_host and under(k, "host"))}
    pending = {k for k, _, _ in rows} - explained - loose
    grew = True
    while grew:
        grew = False
        for k in sorted(pending):
            by = explained | (located if k in TEXT_OF_CONFIG else set())
            if any(under(q, s) for s in sources_of(k, a, b) for q in by):
                explained.add(k)
                pending.discard(k)
                grew = True
    return [(k, x, y) for k, x, y in rows if k in pending]


def manifest_of(record):
    return (record[:-5] if record.endswith(".json") else record) + ".manifest.json"


# --- what the records hold


def checked(total):
    return total.get("reproducers_firing_again") is not None


def row_checked(row):
    """Whether the check spoke for a defect in a record: it silenced a
    reproducer of the defect's own points, or said what the fix did to
    every one of them (`still_fires` is then a count; setscore.py)."""
    return bool(row.get("silenced")) or row.get("still_fires") is not None


def spent(total, fresh):
    staged = total.get("staged")
    if staged:
        return staged.get("fresh_tokens" if fresh else "tokens") or 0
    return total.get("fresh_tokens" if fresh else "tokens") or 0


def clusters_per_fresh(total):
    """A staged run's clusters reproduced per million fresh tokens of the
    layers it ran: what a way of reproducing yields for what it spends.
    None for a record that is no staged run, or that spent none."""
    reproduced = (total.get("staged") or {}).get("clusters_reproduced")
    millions = spent(total, True) / 1e6
    if reproduced is None or not millions:
        return None
    return reproduced / millions


def refused_clusters(total):
    """The clusters the provider's safeguards refused, as the scoreboard
    counts them (setscore's rule for a refused record), for a staged run
    and a scan alike. A record scored before the scoreboard counted them
    has none."""
    return total.get("refused_clusters")


def refused_defects(rows):
    """The known defects the scoreboard holds at the fix by a refusal: a
    point there sits in a cluster the provider's safeguards refused, so
    nothing was concluded about it. None for rows scored before the
    scoreboard marked them."""
    if any("refused" not in r for r in rows):
        return None
    return sum(1 for r in rows if r["refused"])


def found_by_execution(total):
    """Of the points upheld at no known fix, those found by execution: a
    signal of the target that a reproducer raised, promoted to a point no
    verifier upheld (setscore.py's `found_by_execution`; for a record
    scored before it, read from its proxy). None where neither is there."""
    if "found_by_execution" in total:
        return total["found_by_execution"]
    if "other_upheld" in total:
        return sum(1 for o in total["other_upheld"] if o.get("reproduction") == "found by execution")
    return None


def other_upheld(total):
    """The upheld points at no known fix that a verifier upheld: those
    found by execution are counted apart, since an arm that finds more of
    them by execution has not reported more. In a staged run discovery's
    points are its base's in every repeat, so the count is what discovery
    upheld at no fix by place (setscore.py's
    `upheld_at_no_fix_by_discovery`): a point a silenced reproducer
    credits to a known defect is counted by `silenced`, and is not counted
    a second time as less reported beside it."""
    if total.get("staged") and "upheld_at_no_fix_by_discovery" in total:
        return total["upheld_at_no_fix_by_discovery"]
    return total["upheld"] - total["upheld_at_a_known_fix"] - (found_by_execution(total) or 0)


def metrics(by_silence, common=None):
    """(name, value of a record, whether more is better; None: no
    direction). A defect is reached when its fix silenced a reproducer of
    it (`by_silence`, when every record was checked), else when an upheld
    point is at its fix. Silenced and patched are counted over `common`,
    the defects the check spoke for in every record (all, where None)."""
    counted = lambda r: common is None or r["case"] in common

    def reached(rows):
        return sum(1 for r in rows if (r["silenced"] and counted(r) if by_silence else r["at_fix"]))

    def per_defect(fresh):
        return lambda rows, t: spent(t, fresh) / 1e6 / reached(rows) if reached(rows) else math.inf

    return [
        ("known defects at the fix", lambda rows, t: sum(1 for r in rows if r["at_fix"]), True),
        ("reproduced", lambda rows, t: sum(1 for r in rows if r["reproduced"] or r["silenced"]), True),
        ("silenced by its fix", lambda rows, t: sum(1 for r in rows if r["silenced"] and counted(r)) if checked(t) else None, True),
        # A patch for the cluster of a silenced reproducer: no check, no patched.
        ("patched", lambda rows, t: sum(1 for r in rows if r["patched"] and counted(r)) if checked(t) else None, True),
        ("refused by the provider", lambda rows, t: refused_defects(rows), False),
        ("clusters reproduced", lambda rows, t: (t.get("staged") or {}).get("clusters_reproduced"), True),
        ("clusters reproduced per M fresh tokens", lambda rows, t: clusters_per_fresh(t), True),
        ("clusters refused", lambda rows, t: refused_clusters(t), False),
        ("other upheld points", lambda rows, t: other_upheld(t), False),
        ("found by execution", lambda rows, t: found_by_execution(t), None),
        ("M tokens per defect reached", per_defect(False), False),
        ("M fresh tokens per defect reached", per_defect(True), False),
    ]


# Per known defect: whether a record's row reached each stage, and of which
# records' rows it is asked (silenced and patched only where the check spoke).
STAGES = [
    ("raised", lambda r: r["stage"] != "never raised", lambda r: True),
    ("at the fix", lambda r: bool(r["at_fix"]), lambda r: True),
    ("reproduced", lambda r: bool(r["reproduced"] or r["silenced"]), lambda r: True),
    ("silenced", lambda r: bool(r["silenced"]), row_checked),
    ("patched", lambda r: bool(r["patched"]), row_checked),
]


# --- the test


def ranks(values):
    """Each value's rank among all, from 1; tied values share the mean of
    their places. Infinity ranks above every number."""
    order = sorted(range(len(values)), key=lambda i: values[i])
    out = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            out[order[k]] = (i + j) / 2.0 + 1
        i = j + 1
    return out


def permutation_p(a, b):
    """(p, exact, B above): the two-sided p of B's rank sum, the share of
    the ways of dealing all the values into two arms of these sizes whose
    rank sum for B lies at least as far from its mean as the one
    observed; whether every deal was counted (else EXACT_DEALS random
    ones were, with a fixed seed); and whether B's ranks lie above their
    mean."""
    p, exact, up, _ = dealt(a, b)
    return p, exact, up


def dealt(a, b):
    """permutation_p, and the smallest p any deal of these very values
    gives (the share of the deals that lie farthest from the mean), which
    ties can make smaller or larger than for values that do not tie; None
    where the deals were sampled."""
    values = list(a) + list(b)
    r = ranks(values)
    n, k = len(values), len(b)
    mean = k * (n + 1) / 2.0
    seen = sum(r[len(a):]) - mean
    deals = math.comb(n, k)
    if deals <= EXACT_DEALS:
        far = [abs(sum(r[i] for i in idx) - mean) for idx in itertools.combinations(range(n), k)]
        top = max(far)
        return (sum(1 for d in far if d >= abs(seen) - 1e-9) / deals, True, seen > 0,
                sum(1 for d in far if d >= top - 1e-9) / deals)
    rng = random.Random(0)
    hits = sum(1 for _ in range(EXACT_DEALS) if abs(sum(r[i] for i in rng.sample(range(n), k)) - mean) >= abs(seen) - 1e-9)
    return (hits + 1) / (EXACT_DEALS + 1), False, seen > 0, None


def least_p(na, nb):
    """How small p can be with arms of these sizes, for values that do
    not tie: the two deals that put every value of one arm above every
    value of the other."""
    return 2.0 / math.comb(na + nb, nb)


def floor_p(na, nb):
    """How small p can be with arms of these sizes at all: with arms of
    unequal sizes, ties can leave one of those two deals alone at the
    extreme (too few low values for the smaller arm to take them all), so
    it is 1/C(a+b, a); with equal arms the mirror of a deal is a deal."""
    return (2.0 if na == nb else 1.0) / math.comb(na + nb, nb)


def verdict(a, b, higher, level=LEVEL):
    """B against A on one metric. A difference is shown only where each
    arm has two values or more and the permutation test's p is at most
    `level`: two runs of one way of running differ, so one value says
    nothing of its spread, and ranges that do not meet are what values of
    one way of running show often when there are few. A metric with no
    direction (`higher` None) says only that the arms differ."""
    a, b = [x for x in a if x is not None], [x for x in b if x is not None]
    if not a or not b:
        return "not measured"
    few = [n for n, v in (("A", a), ("B", b)) if len(v) < 2]
    if few:
        return "no difference shown (%s: no spread)" % ("one record in each arm" if len(few) == 2 else "one record in " + few[0])
    p, exact, up, least = dealt(a, b)
    said = "p %s %.3f" % ("=" if exact else "≈", p)
    if p <= level:
        if higher is None:
            return "the arms differ, neither better (%s)" % said
        return "%s (%s)" % ("B better" if up == higher else "B worse", said)
    if least is not None and least > level:
        return "no difference shown (%s; these values in %d and %d records cannot show less than %.3f)" % (said, len(a), len(b), least)
    return "no difference shown (%s)" % said


def number(x):
    if x is None:
        return "-"
    if x == math.inf:
        return "none reached"
    return "%d" % x if float(x).is_integer() else "%.1f" % x


def stats(values):
    """Mean [min–max]; ∞ for a record that reached no defect, and
    `none reached` when none did."""
    v = [x for x in values if x is not None]
    if not v:
        return "-"
    if all(x == math.inf for x in v):
        return "none reached"
    short = lambda x: "∞" if x == math.inf else number(x)
    mean = math.inf if math.inf in v else sum(v) / len(v)
    return "%s [%s–%s]" % (short(mean), short(min(v)), short(max(v)))


def pairs(items):
    return [(items[i], items[j]) for i in range(len(items)) for j in range(i + 1, len(items))]


def review_now():
    """This checkout's review of the measurement code: its root, the list
    as the review read it (as the marker's commit holds it, with this
    checkout's marker: the paths and the check it names are those
    reviewed, whatever the checkout's list says now) and the digest and
    commit of its marker (bench/measured.json, when the marker's commit
    holds those contents: scripts/measured.py), or None where there is
    none."""
    try:
        import measured
        name = os.path.join("bench", "measured.json")
        with open(os.path.join(ROOT, name)) as fh:
            data = json.load(fh)
        mark = data.get("reviewed") or {}
        if mark.get("digest") and measured.digest_at(ROOT, mark.get("commit"), data, name) == mark["digest"]:
            then = measured.list_at(ROOT, mark["commit"], name) or data
            return {"root": ROOT, "data": dict(then, reviewed=mark), "digest": mark["digest"], "commit": mark["commit"]}
    except (Exception, SystemExit):
        pass
    return None


def held(total, man, now):
    """Whether a record's measurement is held to a review: (held, why not).
    It is when its run scored it under a gate that let the run start on
    reviewed code, the upstream check it was given and the sets file it
    reads included, with nothing the gate held changed by the time of the
    score (`review.by` gate, and `reviewed`). Otherwise it is held to this
    checkout's review (`now`), part by part: the code that scored it (its
    digest is the reviewed one, or, scored without a gate, the listed
    code's status held when it was scored), the upstream check its
    manifest names (its pin names a commit whose check code, the source
    closure of the check the list names, is what the review read, with none
    of it changed in the tree it was built from: measured.pin_held; an
    unpinned check is not held), and the sets file it read (its hash is
    that of a listed path at the review's commit). A record its run's gate
    scored as not held for a reason the checkout's review cannot answer is
    not held by it: listed code changed during the run (the steps before
    the score read the earlier code), a sets file the gate did not hold, a
    check record another check wrote, or a gate record that could not be
    read."""
    review = total.get("review") or {}
    gated = review.get("by") == "gate"
    if gated and total.get("reviewed") is True:
        return True, None
    if gated:
        against = []
        if review.get("changed"):
            against.append("the measurement code changed during its run (%s), and the steps before its score read the earlier code" % ", ".join(review["changed"][:3]))
        if review.get("sets_held") is False:
            against.append("it was scored with a sets file its run's gate did not hold")
        if review.get("check_record_held") is False:
            against.append("its check record was not written by the check its run's gate held")
        if review.get("unreadable"):
            against.append("its run's record of its gate could not be read when it was scored (%s)" % manifest.shown(review["unreadable"], 80))
        if against:
            return False, "its run's gate says so: " + "; ".join(against)
    if now is None:
        return False, "this checkout holds no review to hold it to (no marker in bench/measured.json that its commit holds)"
    import measured
    why = []
    if total.get("measured") != now["digest"] and (gated or total.get("reviewed") is not True):
        why.append("it was scored by measurement code no review holds (%s)" % manifest.shown(total.get("measured"), 16))
    check = (man.get("binaries") or {}).get("upstream_check")
    if isinstance(check, dict):
        ok, said = measured.pin_held(now["root"], now["data"], check.get("pin"), check.get("path") or "it names")
        if not ok:
            why.append(" ".join(l.strip() for l in said).replace("measurement code: ", "", 1))
    sets = man.get("set")
    if isinstance(sets, dict) and not measured.contents_held(now["root"], now["data"], (sets.get("file") or {}).get("sha256")):
        why.append("the sets file it read (%s) holds the contents of no listed path at the review's commit" % (sets.get("file") or {}).get("path"))
    return not why, "; ".join(why)


def ran_reproduction(man):
    """Whether the run behind a manifest ran reproduction: its scan record
    holds the layer."""
    return "reproduction" in ((man.get("observed") or {}).get("layers") or [])


def own_refusals(name, path, rec, man):
    """What refuses one record by itself: its manifest speaks of another
    scan; its binaries changed while it ran; its measurement code changed
    before it was scored, or it was scored by other code than the code its
    manifest observed (or scored before records named it); it is a staged
    repeat's record without what its staged layers did; its run left
    clusters untried or cut short, or ran reproduction with no word of how
    it ended, or its patch layer left clusters untried or cut short; or its
    reproduction ran and its reproducers were not run with the fixes in. A
    record whose reproduction left nothing to check is checked, by no
    binary."""
    out = []
    total = rec["total"]
    seen = man["observed"].get("scan")
    scan = total.get("scan")
    if scan and seen and scan != seen:
        out.append("%s: the manifest beside %s is of scan %s, the record of scan %s" % (name, path, seen, scan))
    changed = man["observed"].get("binaries_changed") or []
    if changed:
        out.append("%s: %s changed during the run of %s: what ran is not what the manifest names" % (name, ", ".join(changed), path))
    # A later step resolved the configuration again from its files: the user's or the tree's changed, and it read another one.
    moved = [r for r in man["observed"].get("config_changed") or [] if r in ("user", "tree")]
    if moved:
        out.append("%s: the %s configuration file changed during the run of %s: its later steps and its upstream check read another configuration "
                   "than its manifest names (%s)" % (name, " and the ".join("user's" if r == "user" else "tree's" for r in moved), path,
                                                     ", ".join(str((man.get("config_files") or {}).get(r, {}).get("path")) for r in moved)))
    if "measurement" in man["observed"] and man["observed"]["measurement"] != man.get("measurement"):
        out.append("%s: the measurement code changed between the start of %s and its scoring (%s | %s)" % (
            name, path, manifest.shown(man.get("measurement"), 24), manifest.shown(man["observed"]["measurement"], 24)))
    if "measured" not in total:
        out.append("%s: %s does not name the measurement code that scored it (scored before records did): score it again" % (name, path))
    elif "measurement" in man["observed"] and total["measured"] != man["observed"]["measurement"]:
        out.append("%s: %s was scored by measurement code %s, not the code its manifest observed (%s): scored again since. Observe the manifest "
                   "again (manifest.py observe) once it is scored by the code its run started on" % (
                       name, path, manifest.shown(total["measured"], 24), manifest.shown(man["observed"]["measurement"], 24)))
    # The check a run's gate held is the one its manifest names, or the record is of another check's findings.
    gate_check = (total.get("review") or {}).get("check")
    given = (man.get("binaries") or {}).get("upstream_check") or {}
    named = given.get("sha256")
    if gate_check and gate_check != named:
        out.append("%s: %s was scored by a run whose gate held another upstream check (%s) than its manifest names (%s): the check that decided its "
                   "`silenced` is not the one recorded" % (name, path, manifest.shown(gate_check, 16), manifest.shown(named, 16)))
    # And the binary that wrote the check record a checked record read is
    # that check. A record whose reproduction left no reproducer the check
    # can run read no check's findings, whatever record it was scored
    # with: nothing was silenced, and nothing could be.
    if checked(total) and total.get("check") != "nothing to check":
        wrote = (total.get("check_binary") or {}).get("sha256") if isinstance(total.get("check_binary"), dict) else None
        run = "run the check its manifest names (%s) on its scan and score it again with --checked" % (given.get("path") or "none named")
        if not named:
            out.append("%s: %s was checked against the fixes, and its manifest names no upstream check: what decided its `silenced` is not recorded" % (name, path))
        elif not wrote:
            out.append("%s: the check record %s was scored with names no binary (written before the check named itself, or not by upstream_check), so "
                       "what decided its `silenced` is not known: %s" % (name, path, run))
        elif wrote != named:
            out.append("%s: %s was checked by another binary (%s) than its manifest names (%s): %s" % (
                name, path, manifest.shown(wrote, 16), manifest.shown(named, 16), run))
    staged = total.get("staged")
    if man.get("base") and not staged:
        out.append("%s: %s is a staged repeat's record without what its staged layers did (stagebench.py annotate): its tokens would be read as the "
                   "whole clone's, the base's discovery included, and how its clusters ended is not known" % (name, path))
    if staged:
        if staged.get("complete") is not True:
            out.append("%s: %s is of a run that left clusters untried or cut short (%s)" % (name, path, staged.get("incomplete") or "see its staged counts"))
    elif ran_reproduction(man):
        ended = total.get("reproduction")
        if not isinstance(ended, dict):
            out.append("%s: %s ran reproduction and does not say how its clusters ended (scored before records did): score it again" % (name, path))
        elif ended.get("complete") is not True:
            out.append("%s: %s is of a run that left clusters untried or cut short (%s)" % (name, path, ended.get("incomplete") or "see its counts"))
        # Its patch layer, apart: a cluster it left untried or cut short reads as not patched.
        patched = total.get("patch")
        if isinstance(patched, dict) and patched.get("complete") is not True:
            out.append("%s: %s is of a run whose patch layer left clusters untried or cut short (%s): they read as not patched" % (
                name, path, patched.get("incomplete") or "see its counts"))
    if (staged or ran_reproduction(man)) and not checked(total):
        out.append("%s: the reproducers of %s were not run with the fixes in (check: %s): every record of a run that reproduced is checked, or "
                   "the comparison would read some by the fix and some by place. Run the check its manifest names (%s) on its scan, score it "
                   "again with --checked and, for a staged repeat, annotate it" % (name, path, total.get("check") or "none", given.get("path") or "none named"))
    return out


def refusals_of(arms, factors, allow_host):
    """Each field that refuses the comparison, once, with the first two
    records it was found between."""
    note = lambda k: " (a host version: --allow-host lets it differ)" if under(k, "host") else ""
    out, seen = [], set()
    for name, kept in zip("AB", arms):
        for (pa, _, ma), (pb, _, mb) in pairs(kept):
            for k, x, y in unexplained(ma, mb, (), allow_host):
                if (name, k) not in seen:
                    seen.add((name, k))
                    out.append("within %s, %s: %s | %s%s [%s, %s]" % (name, k, manifest.shown(x, 40), manifest.shown(y, 40), note(k), pa, pb))
    if out:
        return out
    for pa, _, ma in arms[0]:
        for pb, _, mb in arms[1]:
            for k, x, y in unexplained(ma, mb, factors, allow_host):
                if k not in seen:
                    seen.add(k)
                    out.append("between the arms, outside the factors, %s: A %s | B %s%s [%s, %s]" % (k, manifest.shown(x, 40), manifest.shown(y, 40), note(k), pa, pb))
    return out


def host_allowed(arms):
    """The host versions that differ among the records, each once with
    every value it took: what --allow-host let through."""
    values = {}
    for name, kept in zip("AB", arms):
        for _, _, man in kept:
            for k, v in manifest.flatten(man.get("host") or {}, "host").items():
                values.setdefault(k, []).append((name, v))
    return {k: v for k, v in values.items() if len({manifest.shown(x) for _, x in v}) > 1}


def readable(path, what):
    """A JSON object read from a file, or (None, why it cannot be read)."""
    try:
        value = manifest.load_json(path)
    except OSError as e:
        return None, "%s %s cannot be read (%s)" % (what, path, e.strerror or e)
    except ValueError as e:
        return None, "%s %s is not whole JSON (%s): it was cut short or written over" % (what, path, str(e).splitlines()[0][:80])
    if not isinstance(value, dict):
        return None, "%s %s is not a JSON object" % (what, path)
    return value, None


def defects_spoken_for(records):
    """The known defects the check spoke for in every record (setscore's
    `still_fires`, or a silenced reproducer), and those it did not in some,
    each with the number of records it did not."""
    cases, missing = [], {}
    for rec in records:
        for row in rec["rows"]:
            if row["case"] not in cases:
                cases.append(row["case"])
    for rec in records:
        mine = {row["case"]: row for row in rec["rows"]}
        for case in cases:
            if case not in mine or not row_checked(mine[case]):
                missing[case] = missing.get(case, 0) + 1
    return {c for c in cases if c not in missing}, missing


def record_beside(manifest_path):
    """The record a manifest lies beside: X.json beside X.manifest.json."""
    return manifest_path[: -len(".manifest.json")] + ".json"


def repeats_beside(path, man):
    """The manifests of every repeat of a staged run's label, the record's
    own among them: a staged repeat's manifest names its base and its label
    `LABEL-I`, and stagebench.sh writes each repeat's manifest,
    `LABEL-J.manifest.json`, beside its record, whether or not the repeat
    was scored. None for a record of no staged run."""
    m = re.fullmatch(r"(.+)-(\d+)", str(man.get("label") or ""))
    if not man.get("base") or not m:
        return []
    where = os.path.dirname(os.path.abspath(path))
    pattern = re.compile(re.escape(m.group(1)) + r"-\d+\.manifest\.json")
    try:
        return sorted(os.path.join(where, f) for f in os.listdir(where) if pattern.fullmatch(f))
    except OSError:
        return []


def compare(arm_a, arm_b, factors=(), allow_host=False, out=sys.stdout, level=LEVEL, unreviewed=False, partial=False):
    """Prints the comparison; returns its exit status."""
    w = out.write
    refusals, arms, given, scans = [], [], {}, {}
    now = review_now()
    loose = []
    # Per arm, every run made, by its manifest's real path: what became of it
    # ("compared", "not scored", "scored, not given", "did not complete").
    made = []
    records_given = {os.path.realpath(p) for p in list(arm_a) + list(arm_b) if not any(p.endswith(end) for end, _ in BESIDE)}
    for name, paths in (("A", arm_a), ("B", arm_b)):
        kept = []
        runs = {}
        made.append(runs)
        for path in paths:
            beside = next((what for end, what in BESIDE if path.endswith(end)), None)
            if beside:
                record = record_beside(path) if path.endswith(".manifest.json") else None
                if record is not None and not os.path.exists(record):
                    # A run made whose record was never written: it was not scored.
                    runs.setdefault(os.path.realpath(path), "not scored")
                    w("left out of %s: %s (a manifest with no record beside it: a run made and not scored)\n" % (name, path))
                elif record is not None and os.path.realpath(record) not in records_given:
                    runs.setdefault(os.path.realpath(path), "scored, not given")
                    w("left out of %s: %s (a manifest, whose record %s lies beside it and is not given)\n" % (name, path, record))
                else:
                    w("left out of %s: %s (%s, read beside its record)\n" % (name, path, beside))
                continue
            real = os.path.realpath(path)
            if real in given:
                refusals.append("%s: %s is given twice (also in %s): one run counted twice shows a spread it does not have" % (name, path, given[real]))
                continue
            given[real] = name
            rec, why = readable(path, "the record")
            if why:
                refusals.append("%s: %s" % (name, why))
                continue
            if not isinstance(rec.get("total"), dict) or not isinstance(rec.get("rows"), list):
                refusals.append("%s: %s is not a scored record (setscore.py --json)" % (name, path))
                continue
            status = rec["total"].get("status")
            if status != "Completed":
                # A run made that did not finish: no measurement, and one its arm made all the same.
                runs[os.path.realpath(manifest_of(path))] = "did not complete"
                w("left out of %s: %s (its scan did not complete: %s)\n" % (name, path, manifest.shown(status, 60)))
                continue
            mpath = manifest_of(path)
            if not os.path.exists(mpath):
                refusals.append("%s: no manifest beside %s (%s)" % (name, path, mpath))
                continue
            man, why = readable(mpath, "the manifest")
            if why:
                refusals.append("%s: %s" % (name, why))
                continue
            if not isinstance(man.get("observed"), dict):
                refusals.append("%s: %s was not observed after its run (manifest.py observe)" % (name, mpath))
                continue
            refusals += own_refusals(name, path, rec, man)
            ok, why = held(rec["total"], man, now)
            if not ok:
                loose.append(path)
                if not unreviewed:
                    refusals.append("%s: %s is held to no review: %s. Read and mark the code (measured.py), score the record with its run's record of "
                                    "its gate (setscore.py --gate), or --unreviewed compares it all the same and says so" % (name, path, why))
            scan = man["observed"].get("scan") or rec["total"].get("scan")
            if scan and scan in scans:
                refusals.append("%s: %s and %s are records of one scan, %s" % (name, scans[scan], path, scan))
            elif scan:
                scans[scan] = path
            kept.append((path, rec, man))
            runs[os.path.realpath(mpath)] = "compared"
            # The other repeats of its staged run's label: each a run its arm made.
            for other in repeats_beside(path, man):
                record = record_beside(other)
                if os.path.realpath(other) not in runs:
                    runs[os.path.realpath(other)] = "not scored" if not os.path.exists(record) else (
                        "compared" if os.path.realpath(record) in records_given else "scored, not given")
        if not kept:
            refusals.append("%s: no record to compare" % name)
        arms.append(kept)
    # An arm is measured by every run it made: a factor that keeps runs from
    # finishing would otherwise be judged on its survivors.
    for name, runs in zip("AB", made):
        apart = sorted((state, path) for path, state in runs.items() if state != "compared")
        if apart and not partial:
            refusals.append("%s: %d of the %d run(s) it made not compared (%s): an arm is read by every run it made, or a factor that keeps runs "
                            "from finishing is judged on those that did; give every scored record, or --partial compares the rest and says so" % (
                                name, len(apart), len(runs), "; ".join("%s %s" % (os.path.basename(p), s) for s, p in apart)))
    # One rule for `at the fix` in every record: the window around a changed line each was scored with.
    windows = {}
    for kept in arms:
        for path, rec, _ in kept:
            windows.setdefault(rec["total"].get("window"), []).append(path)
    if len(windows) > 1:
        refusals.append("the records were scored with different windows around a changed line (setscore.py --window): %s; a defect is at its fix "
                        "by one rule in every record of a comparison" % "; ".join(
                            "%s in %s" % ("not recorded" if w is None else w, ", ".join(ps[:2]) + (" and %d more" % (len(ps) - 2) if len(ps) > 2 else ""))
                            for w, ps in sorted(windows.items(), key=lambda kv: (kv[0] is None, kv[0] or 0))))
    if not refusals:
        refusals = refusals_of(arms, factors, allow_host)
    if refusals:
        w("refused:\n" + "".join("  %s\n" % r for r in refusals))
        return 2

    a, b = arms
    w("A: %d record(s): %s\n" % (len(a), " ".join(p for p, _, _ in a)))
    w("B: %d record(s): %s\n" % (len(b), " ".join(p for p, _, _ in b)))
    for name, runs in zip("AB", made):
        apart = sorted((state, path) for path, state in runs.items() if state != "compared")
        w("%s: %d run(s) made, %d compared%s\n" % (name, len(runs), len(runs) - len(apart), (
            ": not compared (--partial): %s" % "; ".join("%s %s" % (os.path.basename(p), s) for s, p in apart)) if apart else ""))
    differ = [(k, x, y) for k, x, y in manifest.differing(a[0][2], b[0][2]) if not manifest.ignored(k)]
    fields = set(manifest.flatten(a[0][2])) | set(manifest.flatten(b[0][2]))
    for f in factors:
        rows = [(k, x, y) for k, x, y in differ if covers(f, k)]
        if rows:
            w("factor %s: %s%s\n" % (f, "; ".join("%s A %s | B %s" % (k, manifest.shown(x, 24), manifest.shown(y, 24)) for k, x, y in rows[:4]),
                                     "; and %d more" % (len(rows) - 4) if len(rows) > 4 else ""))
        elif any(covers(f, k) for k in fields):
            w("factor %s: the arms do not differ in it\n" % f)
        elif any(under(k, f) for k in fields):
            w("factor %s: covers only measurement code here, which a factor covers only by naming it\n" % f)
        else:
            w("factor %s: names no field of the manifests\n" % f)
    if not factors:
        w("no factor named: the arms are runs of one way of running, and any difference between them is spread\n")
    for k, values in sorted(host_allowed(arms).items()):
        w("allowed to differ (--allow-host): %s: %s\n" % (k, "; ".join("%s %s" % (n, manifest.shown(v, 24)) for n, v in values)))
    if loose:
        w("measurement code: %d record(s) held to no review (the code that scored them, their upstream check or their sets file), compared all the same "
          "(--unreviewed): what they show rests on code nobody reviewed\n" % len(loose))
    # Runs made in two blocks, one arm after the other: what drifts with time is credited to the factor.
    made = [[m.get("made_at") for _, _, m in arm] for arm in (a, b)]
    if all(made[0]) and all(made[1]) and (max(made[0]) < min(made[1]) or max(made[1]) < min(made[0])):
        first = "A" if max(made[0]) < min(made[1]) else "B"
        w("note: every run of %s was made before every run of %s: whatever drifted between the two (the provider, its models, the host) is read "
          "as the factor's; alternate the arms' runs\n" % (first, "B" if first == "A" else "A"))
    by_silence = all(checked(r["total"]) for _, r, _ in a + b)
    unchecked = sum(1 for _, r, _ in a + b if not checked(r["total"]))
    w("a defect is reached when %s\n" % ("its fix silenced a reproducer of it: every record was checked" if by_silence else
                                         "an upheld point is at its fix: %d record(s) were not checked against the fixes" % unchecked))
    common = None
    if by_silence:
        common, missing = defects_spoken_for([r for _, r, _ in a + b])
        if missing:
            w("silenced and patched are counted over the %d defect(s) the check spoke for in every record; left out, where it could not say in some: %s\n" % (
                len(common), ", ".join("%s (%d record(s))" % kv for kv in sorted(missing.items()))))
    least, floor = least_p(len(a), len(b)), floor_p(len(a), len(b))
    if floor == least:
        w("a difference is shown where p ≤ %g; with %d and %d record(s) p is never below %.3f%s\n" % (
            level, len(a), len(b), least, ", so none can be shown" if least > level else ""))
    else:
        w("a difference is shown where p ≤ %g; with %d and %d record(s) p is never below %.3f (%.3f for values that do not tie)%s\n" % (
            level, len(a), len(b), floor, least, ", so none can be shown" if floor > level else ""))

    w("\n%-34s %-24s %-24s %s\n" % ("metric", "A mean [range]", "B mean [range]", "verdict"))
    values = []
    for name, of, higher in metrics(by_silence, common):
        va = [of(r["rows"], r["total"]) for _, r, _ in a]
        vb = [of(r["rows"], r["total"]) for _, r, _ in b]
        if all(v is None for v in va + vb):
            continue
        w("%-34s %-24s %-24s %s\n" % (name, stats(va), stats(vb), verdict(va, vb, higher, level)))
        values.append((name, va, vb))
    w("each metric is tested on its own: when nothing differs, one shows a difference at most %g of the time and some one of %d more often;"
      " the headline is `%s`\n" % (level, len(values), "silenced by its fix" if by_silence else "known defects at the fix"))
    if any(name == "found by execution" for name, _, _ in values):
        w("found by execution: points a reproducer's signal raised and no verifier upheld, counted apart from the other upheld points and with no "
          "direction\n")
    w("\nper record:\n")
    for name, va, vb in values:
        w("  %-32s A %s | B %s\n" % (name, " ".join(number(v) for v in va), " ".join(number(v) for v in vb)))
    if any(r["total"].get("staged") for _, r, _ in a + b):
        w("tokens are those of the layers each staged run ran, not its base's discovery\n")
    few = [n for n, arm in (("A", a), ("B", b)) if len(arm) < 2]
    if few:
        w("%s shows nothing about spread: two runs of one way of running differ, so a difference is shown only where each arm has two records "
          "or more\n" % ("one record in each arm" if len(few) == 2 else "one record in " + few[0]))

    w("\nper known defect, records that reached each stage (A | B; silenced and patched of the records whose check spoke for it):\n")
    cases = []
    for _, r, _ in a + b:
        for row in r["rows"]:
            if row["case"] not in cases:
                cases.append(row["case"])
    w("  %-28s %s\n" % ("case", "  ".join("%-11s" % s for s, _, _ in STAGES)))
    for case in cases:
        cells = []
        for _, test, asked in STAGES:
            counts = []
            for arm in (a, b):
                rows = [row for _, r, _ in arm for row in r["rows"] if row["case"] == case and asked(row)]
                counts.append("%d/%d" % (sum(1 for row in rows if test(row)), len(rows)))
            cells.append("%-11s" % " | ".join(counts))
        w("  %-28s %s\n" % (case[:28], "  ".join(cells)))
    return 0


def own_review(root=None):
    """Whether the code that compares is as reviewed: this checkout's
    measured paths (compare.py, manifest.py and measured.py among them,
    bench/measured.json), as `measured.py status` reads them, without the
    upstream check's code, which a comparison does not run. (as reviewed,
    what to say, the digest of that code, None where it cannot be read)."""
    root = root or ROOT
    listing = os.path.join(root, "bench", "measured.json")
    try:
        import measured
        ok, lines = measured.status(root, listing, with_check=False)
        with open(listing) as fh:
            digest = measured.digest(root, json.load(fh))
    except (Exception, SystemExit) as e:
        return False, ["measurement code: the review of the code that compares could not be read (%s)" % (str(e) or type(e).__name__)], None
    return ok, lines, digest


def main(argv, out=sys.stdout):
    usage = "usage: compare.py [--factor PATH]… [--allow-host] [--unreviewed] [--partial] [--level P] A.json… -- B.json…"
    factors, allow_host, unreviewed, level, i, partial = [], False, False, LEVEL, 0, False
    while i < len(argv) and argv[i].startswith("--") and argv[i] != "--":
        if argv[i] == "--factor" and i + 1 < len(argv):
            factors += [f for f in argv[i + 1].split(",") if f]
            i += 2
        elif argv[i] == "--allow-host":
            allow_host, i = True, i + 1
        elif argv[i] == "--unreviewed":
            unreviewed, i = True, i + 1
        elif argv[i] == "--partial":
            partial, i = True, i + 1
        elif argv[i] == "--level" and i + 1 < len(argv):
            try:
                level = float(argv[i + 1])
            except ValueError:
                sys.exit(usage)
            if not 0 < level < 1:
                sys.exit("compare: --level is a p between 0 and 1")
            i += 2
        else:
            sys.exit(usage)
    rest = argv[i:]
    if "--" not in rest:
        sys.exit(usage)
    cut = rest.index("--")
    arm_a, arm_b = rest[:cut], rest[cut + 1:]
    if not arm_a or not arm_b:
        sys.exit(usage)
    for path in arm_a + arm_b:
        if not os.path.exists(path):
            sys.stderr.write("compare: no record %s\n" % path)
            return 2
    # The code that compares is held to the review as the records are.
    ok, said, digest = own_review()
    w = out.write
    verdict = "as reviewed" if ok else "UNREVIEWED"
    w("compared by measurement code %s (scripts/measured.py digest of this checkout), %s\n" % ((digest or "unreadable")[:16], verdict))
    w("".join("  %s\n" % l for l in said))
    if not ok and not unreviewed:
        w("refused: the code that compares is not as reviewed: read what changed, record the review (scripts/measured.py mark), or --unreviewed "
          "compares all the same and says so\n")
        return 2
    if not ok:
        w("the code that compares: UNREVIEWED, and this comparison goes ahead (--unreviewed): what it shows rests on code nobody reviewed\n")
    status = compare(arm_a, arm_b, factors, allow_host, out=out, level=level, unreviewed=unreviewed, partial=partial)
    w("compared by measurement code %s, %s\n" % ((digest or "unreadable")[:16], verdict))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
