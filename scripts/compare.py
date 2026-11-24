#!/usr/bin/env python3
"""Two arms of bench runs compared, one factor at a time.

  compare.py [--factor PATH]… [--allow-host] [--level P] A.json… -- B.json…

Each argument is a scored record (setscore.py --json, as setbench.sh and
stagebench.sh write them) with its manifest beside it (A.manifest.json
beside A.json; scripts/manifest.py). An arm is the records of one way of
running: repeats of one binary and one configuration on one input.

Two runs of one binary on one input differ, since a model samples, and
a difference between two runs that changed several things at once
credits none of them. So the comparison refuses (exit 2, naming the
fields):

  - a record without a manifest, or with one not observed after its run;
  - a record given twice, two records of one scan, and a manifest that
    is of another scan than its record;
  - a manifest whose binaries changed during the run, or whose
    measurement code's digest differs after the run from before it;
  - a staged record whose run left clusters untried or cut short;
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
configuration's text with the configuration, the models per layer with
the settings that name them, the models a run called with the models it
was given, the layers it ran with the bench's options, its build profile
with the sandbox settings and the tree, its images with those and
reproduction's coverage setting. The configuration the scanner prints
may differ with the scanner (a field it added, a default it changed)
where the files it was read from are the same. A tier or an image that
one run used and another did not is no difference; the same one under
two names is.

A record of a scan that did not complete is left out, by name, and so
is an argument named as what lies beside a record (X.manifest.json, a
run report's X.report.json), as a glob of a run's results gives them.

Then, per metric (known defects at the fix, reproduced, silenced by the
fix, patched, and refused by the provider: held at the fix by a cluster
its safeguards refused; the clusters a staged run reproduced; the
clusters the safeguards refused; other upheld points; the tokens and
fresh tokens per defect reached, those of the layers a staged run ran
where it says), each arm's values, mean and range, the p of a
two-sided exact permutation test of B's rank sum
(every way of dealing the records' values into two arms of their sizes,
ties sharing ranks), and a verdict: "B better" or "B worse" only when
each arm has two records or more and p is at most the level (--level,
default 0.05), else "no difference shown", with why. When nothing
differs, a metric shows a difference at most that often; how small p
can be at all is fixed by the arms' sizes, 2/C(a+b, a) for values that
do not tie: 0.33 at two records an arm, 0.10 at three, 0.029 at four,
so at the default level four records an arm are the fewest that can
show one. Each metric is tested on its own, so some one of several
shows a difference by chance more often than one does: the headline is
`silenced by its fix` where every record was checked, else `known
defects at the fix`.

A defect is reached when its fix silenced a reproducer of it, where
every record was checked that way, else when an upheld point is at its
fix, and the output says which. Both counts of refusals are the
scoreboard's, by its rule for a refused record (setscore.py's `refused`
per defect and `refused_clusters`), for a staged run and a scan alike; a
record scored before the scoreboard counted them has none. Per known
defect: how many records of each arm reached each stage. Nothing here
knows any project.
"""
import itertools, math, os, random, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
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
    # What the patch layer mined of the tree: with the scanner, the settings it mines with and the tree.
    ("observed.patch_inputs", ("config.patch", "config.guidelines", "config.llm", "tree", "binaries.ngnomes.sha256")),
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


def unexplained(a, b, factors=(), allow_host=False):
    """The fields in which two manifests differ that nothing named
    explains: [(path, value in a, value in b)]. A setting that is never
    weighed (a location) explains the configuration's text, as a named
    factor does."""
    every = manifest.differing(a, b)
    rows = [(k, x, y) for k, x, y in every if not manifest.ignored(k)]
    loose = {k for k, x, y in rows if any(under(k, p) for p in PARTIAL) and (x is ABSENT or y is ABSENT)}
    explained = {k for k, _, _ in every if manifest.ignored(k) and under(k, "config")}
    explained |= {k for k, _, _ in rows if any(covers(f, k) for f in factors) or (allow_host and under(k, "host"))}
    pending = {k for k, _, _ in rows} - explained - loose
    grew = True
    while grew:
        grew = False
        for k in sorted(pending):
            if any(under(q, s) for s in sources_of(k, a, b) for q in explained):
                explained.add(k)
                pending.discard(k)
                grew = True
    return [(k, x, y) for k, x, y in rows if k in pending]


def manifest_of(record):
    return (record[:-5] if record.endswith(".json") else record) + ".manifest.json"


# --- what the records hold


def checked(total):
    return total.get("reproducers_firing_again") is not None


def spent(total, fresh):
    staged = total.get("staged")
    if staged:
        return staged.get("fresh_tokens" if fresh else "tokens") or 0
    return total.get("fresh_tokens" if fresh else "tokens") or 0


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


def metrics(by_silence):
    """(name, value of a record, whether more is better). A defect is
    reached when its fix silenced a reproducer of it (`by_silence`, when
    every record was checked), else when an upheld point is at its fix."""
    def reached(rows):
        return sum(1 for r in rows if (r["silenced"] if by_silence else r["at_fix"]))

    def per_defect(fresh):
        return lambda rows, t: spent(t, fresh) / 1e6 / reached(rows) if reached(rows) else math.inf

    return [
        ("known defects at the fix", lambda rows, t: sum(1 for r in rows if r["at_fix"]), True),
        ("reproduced", lambda rows, t: sum(1 for r in rows if r["reproduced"] or r["silenced"]), True),
        ("silenced by its fix", lambda rows, t: sum(1 for r in rows if r["silenced"]) if checked(t) else None, True),
        ("patched", lambda rows, t: sum(1 for r in rows if r["patched"]), True),
        ("refused by the provider", lambda rows, t: refused_defects(rows), False),
        ("clusters reproduced", lambda rows, t: (t.get("staged") or {}).get("clusters_reproduced"), True),
        ("clusters refused", lambda rows, t: refused_clusters(t), False),
        ("other upheld points", lambda rows, t: t["upheld"] - t["upheld_at_a_known_fix"], False),
        ("M tokens per defect reached", per_defect(False), False),
        ("M fresh tokens per defect reached", per_defect(True), False),
    ]


# Per known defect: whether a record's row reached each stage.
STAGES = [
    ("raised", lambda r: r["stage"] != "never raised"),
    ("at the fix", lambda r: bool(r["at_fix"])),
    ("reproduced", lambda r: bool(r["reproduced"] or r["silenced"])),
    ("silenced", lambda r: bool(r["silenced"])),
    ("patched", lambda r: bool(r["patched"])),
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
    values = list(a) + list(b)
    r = ranks(values)
    n, k = len(values), len(b)
    mean = k * (n + 1) / 2.0
    seen = sum(r[len(a):]) - mean

    def far(idx):
        return abs(sum(r[i] for i in idx) - mean) >= abs(seen) - 1e-9

    deals = math.comb(n, k)
    if deals <= EXACT_DEALS:
        return sum(1 for idx in itertools.combinations(range(n), k) if far(idx)) / deals, True, seen > 0
    rng = random.Random(0)
    hits = sum(1 for _ in range(EXACT_DEALS) if far(rng.sample(range(n), k)))
    return (hits + 1) / (EXACT_DEALS + 1), False, seen > 0


def least_p(na, nb):
    """How small p can be with arms of these sizes, for values that do
    not tie: the two deals that put every value of one arm above every
    value of the other."""
    return 2.0 / math.comb(na + nb, nb)


def verdict(a, b, higher, level=LEVEL):
    """B against A on one metric. A difference is shown only where each
    arm has two values or more and the permutation test's p is at most
    `level`: two runs of one way of running differ, so one value says
    nothing of its spread, and ranges that do not meet are what values of
    one way of running show often when there are few."""
    a, b = [x for x in a if x is not None], [x for x in b if x is not None]
    if not a or not b:
        return "not measured"
    few = [n for n, v in (("A", a), ("B", b)) if len(v) < 2]
    if few:
        return "no difference shown (%s: no spread)" % ("one record in each arm" if len(few) == 2 else "one record in " + few[0])
    p, exact, up = permutation_p(a, b)
    said = "p %s %.3f" % ("=" if exact else "≈", p)
    if p <= level:
        return "%s (%s)" % ("B better" if up == higher else "B worse", said)
    if least_p(len(a), len(b)) > level:
        return "no difference shown (%s; %d and %d records cannot show less than %.3f)" % (said, len(a), len(b), least_p(len(a), len(b)))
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


def own_refusals(name, path, rec, man):
    """What refuses one record by itself: its manifest speaks of another
    scan, its binaries changed while it ran, its measurement code changed
    before it was scored, or its staged run left clusters untried."""
    out = []
    seen = man["observed"].get("scan")
    scan = rec["total"].get("scan")
    if scan and seen and scan != seen:
        out.append("%s: the manifest beside %s is of scan %s, the record of scan %s" % (name, path, seen, scan))
    changed = man["observed"].get("binaries_changed") or []
    if changed:
        out.append("%s: %s changed during the run of %s: what ran is not what the manifest names" % (name, ", ".join(changed), path))
    if "measurement" in man["observed"] and man["observed"]["measurement"] != man.get("measurement"):
        out.append("%s: the measurement code changed between the start of %s and its scoring (%s | %s)" % (
            name, path, manifest.shown(man.get("measurement"), 24), manifest.shown(man["observed"]["measurement"], 24)))
    staged = rec["total"].get("staged") or {}
    if staged.get("complete") is False:
        out.append("%s: %s is of a run that left clusters untried or cut short (%s)" % (name, path, staged.get("incomplete") or "see its staged counts"))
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


def compare(arm_a, arm_b, factors=(), allow_host=False, out=sys.stdout, level=LEVEL):
    """Prints the comparison; returns its exit status."""
    w = out.write
    refusals, arms, given, scans = [], [], {}, {}
    for name, paths in (("A", arm_a), ("B", arm_b)):
        kept = []
        for path in paths:
            beside = next((what for end, what in BESIDE if path.endswith(end)), None)
            if beside:
                w("left out of %s: %s (%s, read beside its record)\n" % (name, path, beside))
                continue
            real = os.path.realpath(path)
            if real in given:
                refusals.append("%s: %s is given twice (also in %s): one run counted twice shows a spread it does not have" % (name, path, given[real]))
                continue
            given[real] = name
            rec = manifest.load_json(path)
            if "total" not in rec or "rows" not in rec:
                refusals.append("%s: %s is not a scored record (setscore.py --json)" % (name, path))
                continue
            status = rec["total"].get("status")
            if status != "Completed":
                w("left out of %s: %s (its scan did not complete: %s)\n" % (name, path, manifest.shown(status, 60)))
                continue
            mpath = manifest_of(path)
            if not os.path.exists(mpath):
                refusals.append("%s: no manifest beside %s (%s)" % (name, path, mpath))
                continue
            man = manifest.load_json(mpath)
            if not isinstance(man.get("observed"), dict):
                refusals.append("%s: %s was not observed after its run (manifest.py observe)" % (name, mpath))
                continue
            refusals += own_refusals(name, path, rec, man)
            scan = man["observed"].get("scan") or rec["total"].get("scan")
            if scan and scan in scans:
                refusals.append("%s: %s and %s are records of one scan, %s" % (name, scans[scan], path, scan))
            elif scan:
                scans[scan] = path
            kept.append((path, rec, man))
        if not kept:
            refusals.append("%s: no record to compare" % name)
        arms.append(kept)
    if not refusals:
        refusals = refusals_of(arms, factors, allow_host)
    if refusals:
        w("refused:\n" + "".join("  %s\n" % r for r in refusals))
        return 2

    a, b = arms
    w("A: %d record(s): %s\n" % (len(a), " ".join(p for p, _, _ in a)))
    w("B: %d record(s): %s\n" % (len(b), " ".join(p for p, _, _ in b)))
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
    by_silence = all(checked(r["total"]) for _, r, _ in a + b)
    unchecked = sum(1 for _, r, _ in a + b if not checked(r["total"]))
    w("a defect is reached when %s\n" % ("its fix silenced a reproducer of it: every record was checked" if by_silence else
                                         "an upheld point is at its fix: %d record(s) were not checked against the fixes" % unchecked))
    least = least_p(len(a), len(b))
    w("a difference is shown where p ≤ %g; with %d and %d record(s) p is never below %.3f%s\n" % (
        level, len(a), len(b), least, ", so none can be shown" if least > level else ""))

    w("\n%-34s %-24s %-24s %s\n" % ("metric", "A mean [range]", "B mean [range]", "verdict"))
    values = []
    for name, of, higher in metrics(by_silence):
        va = [of(r["rows"], r["total"]) for _, r, _ in a]
        vb = [of(r["rows"], r["total"]) for _, r, _ in b]
        if all(v is None for v in va + vb):
            continue
        w("%-34s %-24s %-24s %s\n" % (name, stats(va), stats(vb), verdict(va, vb, higher, level)))
        values.append((name, va, vb))
    w("each metric is tested on its own: when nothing differs, one shows a difference at most %g of the time and some one of %d more often;"
      " the headline is `%s`\n" % (level, len(values), "silenced by its fix" if by_silence else "known defects at the fix"))
    w("\nper record:\n")
    for name, va, vb in values:
        w("  %-32s A %s | B %s\n" % (name, " ".join(number(v) for v in va), " ".join(number(v) for v in vb)))
    if any(r["total"].get("staged") for _, r, _ in a + b):
        w("tokens are those of the layers each staged run ran, not its base's discovery\n")
    few = [n for n, arm in (("A", a), ("B", b)) if len(arm) < 2]
    if few:
        w("%s shows nothing about spread: two runs of one way of running differ, so a difference is shown only where each arm has two records "
          "or more\n" % ("one record in each arm" if len(few) == 2 else "one record in " + few[0]))

    w("\nper known defect, records that reached each stage (A | B):\n")
    cases = []
    for _, r, _ in a + b:
        for row in r["rows"]:
            if row["case"] not in cases:
                cases.append(row["case"])
    w("  %-28s %s\n" % ("case", "  ".join("%-11s" % s for s, _ in STAGES)))
    for case in cases:
        cells = []
        for _, test in STAGES:
            counts = []
            for arm in (a, b):
                rows = [row for _, r, _ in arm for row in r["rows"] if row["case"] == case]
                counts.append("%d/%d" % (sum(1 for row in rows if test(row)), len(rows)))
            cells.append("%-11s" % " | ".join(counts))
        w("  %-28s %s\n" % (case[:28], "  ".join(cells)))
    return 0


def main(argv):
    usage = "usage: compare.py [--factor PATH]… [--allow-host] [--level P] A.json… -- B.json…"
    factors, allow_host, level, i = [], False, LEVEL, 0
    while i < len(argv) and argv[i].startswith("--") and argv[i] != "--":
        if argv[i] == "--factor" and i + 1 < len(argv):
            factors += [f for f in argv[i + 1].split(",") if f]
            i += 2
        elif argv[i] == "--allow-host":
            allow_host, i = True, i + 1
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
    return compare(arm_a, arm_b, factors, allow_host, level=level)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
