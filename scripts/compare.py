#!/usr/bin/env python3
"""Two arms of bench runs compared, one factor at a time.

  compare.py [--factor PATH]… [--allow-host] A.json… -- B.json…

Each argument is a scored record (setscore.py --json, as setbench.sh and
stagebench.sh write them) with its manifest beside it (A.manifest.json
beside A.json; scripts/manifest.py). An arm is the records of one way of
running: repeats of one binary and one configuration on one input.

Two runs of one binary on one input differ, since a model samples, and
a difference between two runs that changed several things at once
credits none of them. So the comparison refuses (exit 2, naming the
fields):

  - a record without a manifest, or with one not observed after its run;
  - any field in which two manifests of one arm differ;
  - any field in which a manifest of one arm differs from one of the
    other outside the named factors. A factor is a manifest path
    (binaries.ngnomes.sha256, config.reproduction.model,
    config.reproduction.only_functions, options.layers) and covers every
    field under it, so `binaries` covers both binaries.

Times, labels, a run's own scan id, locations and the files the
configuration was read from always differ and are not weighed; the
host's versions are, unless --allow-host. A field read from others may
differ where what it is read from differs and that difference is
allowed: a binary's pin with the binary's hash, the configuration's
text with the configuration, the models per layer with the settings
that name them, the models a run called with the models it was given,
the layers it ran with the bench's options, its build profile with the
sandbox settings and the tree, its images with those and reproduction's
coverage setting. The configuration the scanner prints may differ with
the scanner (a field it added, a default it changed) where the files it
was read from are the same. A tier or an image that one run used and
another did not is no difference; the same one under two names is.

A record of a scan that did not complete is left out, by name.

Then, per metric (known defects at the fix, reproduced, silenced by the
fix, patched; the clusters a staged run reproduced and those the
provider's safeguards refused, where the records have them; other
upheld points; the tokens and fresh tokens per defect reached, those of
the layers a staged run ran where it says), each arm's values, mean and
range, and a verdict: "B better" or "B worse" only when each arm has two
records or more and the two ranges do not meet, else "no difference
shown", with why. One record per arm shows nothing about spread. A
defect is reached when its fix silenced a reproducer of it, where every
record was checked that way, else when an upheld point is at its fix,
and the output says which. Per known defect: how many records of each
arm reached each stage. Nothing here knows any project.
"""
import math, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import manifest  # noqa: E402

ABSENT = manifest.ABSENT
# Fields read from others: (the field, what it is read from).
SOURCES = [
    ("config_text", ("config", "binaries.ngnomes.sha256")),
    ("config_sha256", ("config", "binaries.ngnomes.sha256")),
    ("models", ("config.llm", "config.reproduction.model", "config.patch.model")),
    ("observed.layers", ("options", "binaries.ngnomes.sha256")),
    # A build profile is keyed by the tree's build files and the sandbox; its images are built with reproduction's coverage.
    ("observed.profile", ("config.sandbox", "tree", "binaries.ngnomes.sha256")),
    ("observed.images", ("config.sandbox", "config.reproduction.coverage", "tree", "observed.profile", "binaries.ngnomes.sha256")),
]
# What a run happened to call: present in one manifest and absent in the other is no difference.
PARTIAL = ("observed.models", "observed.images")


def under(path, prefix):
    return path == prefix or path.startswith(prefix + ".")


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
    explains: [(path, value in a, value in b)]."""
    rows = [(k, x, y) for k, x, y in manifest.differing(a, b) if not manifest.ignored(k)]
    loose = {k for k, x, y in rows if any(under(k, p) for p in PARTIAL) and (x is ABSENT or y is ABSENT)}
    explained = {k for k, _, _ in rows if any(under(k, f) for f in factors) or (allow_host and under(k, "host"))}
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


def metrics(by_silence):
    """(name, value of a record, whether more is better). A defect is
    reached when its fix silenced a reproducer of it (`by_silence`, when
    every record was checked), else when an upheld point is at its fix."""
    def reached(rows):
        return sum(1 for r in rows if (r["silenced"] if by_silence else r["at_fix"]))

    def per_defect(fresh):
        return lambda rows, t: spent(t, fresh) / 1e6 / reached(rows) if reached(rows) else math.inf

    refused = lambda t: (t.get("staged") or {}).get("clusters_refused", t.get("refused_clusters"))
    return [
        ("known defects at the fix", lambda rows, t: sum(1 for r in rows if r["at_fix"]), True),
        ("reproduced", lambda rows, t: sum(1 for r in rows if r["reproduced"] or r["silenced"]), True),
        ("silenced by its fix", lambda rows, t: sum(1 for r in rows if r["silenced"]) if checked(t) else None, True),
        ("patched", lambda rows, t: sum(1 for r in rows if r["patched"]), True),
        ("clusters reproduced", lambda rows, t: (t.get("staged") or {}).get("clusters_reproduced"), True),
        ("clusters refused", lambda rows, t: refused(t), False),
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


def verdict(a, b, higher):
    """B against A on one metric. A difference is shown only where each
    arm has two values or more and their ranges do not meet: two runs of
    one way of running differ, so one value says nothing of its spread."""
    a, b = [x for x in a if x is not None], [x for x in b if x is not None]
    if not a or not b:
        return "not measured"
    few = [n for n, v in (("A", a), ("B", b)) if len(v) < 2]
    if few:
        return "no difference shown (%s: no spread)" % ("one record in each arm" if len(few) == 2 else "one record in " + few[0])
    if max(a) < min(b) or max(b) < min(a):
        return "B better" if (min(b) > max(a)) == higher else "B worse"
    return "no difference shown (the ranges meet)"


def number(x):
    if x is None:
        return "-"
    if x == math.inf:
        return "none reached"
    return "%d" % x if float(x).is_integer() else "%.1f" % x


def stats(values):
    v = [x for x in values if x is not None]
    if not v:
        return "-"
    mean = math.inf if math.inf in v else sum(v) / len(v)
    return "%s [%s–%s]" % (number(mean), number(min(v)), number(max(v)))


def pairs(items):
    return [(items[i], items[j]) for i in range(len(items)) for j in range(i + 1, len(items))]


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


def compare(arm_a, arm_b, factors=(), allow_host=False, out=sys.stdout):
    """Prints the comparison; returns its exit status."""
    w = out.write
    refusals, arms = [], []
    for name, paths in (("A", arm_a), ("B", arm_b)):
        kept = []
        for path in paths:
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
            if "observed" not in man:
                refusals.append("%s: %s was not observed after its run (manifest.py observe)" % (name, mpath))
                continue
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
        rows = [(k, x, y) for k, x, y in differ if under(k, f)]
        if rows:
            w("factor %s: %s%s\n" % (f, "; ".join("%s A %s | B %s" % (k, manifest.shown(x, 24), manifest.shown(y, 24)) for k, x, y in rows[:4]),
                                     "; and %d more" % (len(rows) - 4) if len(rows) > 4 else ""))
        elif any(under(k, f) for k in fields):
            w("factor %s: the arms do not differ in it\n" % f)
        else:
            w("factor %s: names no field of the manifests\n" % f)
    if not factors:
        w("no factor named: the arms are runs of one way of running, and any difference between them is spread\n")
    by_silence = all(checked(r["total"]) for _, r, _ in a + b)
    unchecked = sum(1 for _, r, _ in a + b if not checked(r["total"]))
    w("a defect is reached when %s\n" % ("its fix silenced a reproducer of it: every record was checked" if by_silence else
                                         "an upheld point is at its fix: %d record(s) were not checked against the fixes" % unchecked))

    w("\n%-34s %-24s %-24s %s\n" % ("metric", "A mean [range]", "B mean [range]", "verdict"))
    values = []
    for name, of, higher in metrics(by_silence):
        va = [of(r["rows"], r["total"]) for _, r, _ in a]
        vb = [of(r["rows"], r["total"]) for _, r, _ in b]
        if all(v is None for v in va + vb):
            continue
        w("%-34s %-24s %-24s %s\n" % (name, stats(va), stats(vb), verdict(va, vb, higher)))
        values.append((name, va, vb))
    w("\nper record:\n")
    for name, va, vb in values:
        w("  %-32s A %s | B %s\n" % (name, " ".join(number(v) for v in va), " ".join(number(v) for v in vb)))
    if any(r["total"].get("staged") for _, r, _ in a + b):
        w("tokens are those of the layers each staged run ran, not its base's discovery\n")
    few = [n for n, arm in (("A", a), ("B", b)) if len(arm) < 2]
    if few:
        w("%s shows nothing about spread: two runs of one way of running differ, so a difference is shown only where each arm has two records "
          "or more and their ranges do not meet\n" % ("one record in each arm" if len(few) == 2 else "one record in " + few[0]))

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
    usage = "usage: compare.py [--factor PATH]… [--allow-host] A.json… -- B.json…"
    factors, allow_host, i = [], False, 0
    while i < len(argv) and argv[i].startswith("--") and argv[i] != "--":
        if argv[i] == "--factor" and i + 1 < len(argv):
            factors += [f for f in argv[i + 1].split(",") if f]
            i += 2
        elif argv[i] == "--allow-host":
            allow_host, i = True, i + 1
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
    return compare(arm_a, arm_b, factors, allow_host)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
