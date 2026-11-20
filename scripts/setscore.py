#!/usr/bin/env python3
"""How far one scan got with each known defect of a scan set, by code.

  setscore.py SETS.json SET_ID SCAN_DIR SRC_REPO [--window N] [--cutoff YYYY-MM-DD]
              [--grade GRADER PROVIDER] [--checked FILE] [--control-of TREE]
              [--json OUT] [--quiet]
  setscore.py --summary [--cutoff YYYY-MM-DD] OUT.json…

A scan set (scripts/setbench.sh --generate) names a tree, files and the
known defects in them, each with the place its fix lands: the functions
that hold a changed line and the lines changed. The scan was told the
files and nothing else. This reads what it stored and says, per defect,
the last of these stages it reached:

  never raised     no point in a function the fix changes
  not verified     points there, at least one never given a verifier
  rejected         every point there was given a verifier and none upheld
  elsewhere        a point there was upheld, but no upheld point quotes
                   code within N lines of a line the fix changes
  at the fix       an upheld point (confirmed or plausible, in any
                   function) quotes such code: its evidence holds a line
                   of the fixed function that stands within N lines of a
                   changed one
  reproduced       a reproducer matched for a point at the fix (its own
                   candidate, not another member of its cluster: a cluster
                   is a claim of one root cause, and the stage below is
                   what checks it)
  silenced         a reproducer of the scan no longer fires once the
                   upstream fix is in the tree (read from --checked, the
                   record `upstream_check` writes): what it reproduces is
                   what the fix removes. Any reproducer counts, wherever
                   its point was filed, when the defect's own lines still
                   run under the fix; one that goes silent because those
                   lines are no longer reached counts only for a point in
                   a function the fix changes
  patched          a validated patch exists for that cluster; `overlap`
                   says whether it changes a function the fix changes

"At the fix" is a statement about place, not about meaning: two defects
in the same few lines are told apart only by `silenced`, or by a reader.
With --grade a model also compares the scan's points with each fix's
diff (the bench's grader); its answer is printed beside the code's and
decides nothing here.

Beside the cases: what else the scan upheld (points at no known fix),
and what the scan cost, per defect it reached.

--control-of TREE scores the scan of a set's control: TREE is a checkout
of the set's commit with every fix of the set applied
(`casegen.py control`). The places are carried over to it, a fix's own
lines taking the place of the lines it changed, and a defect that is
still "at the fix" there is a report the fix did not silence: a false
alarm, another defect in the same lines, or a fix that left something.

--summary adds up the records several runs wrote with --json. Nothing
here knows any project.
"""
import json, os, re, subprocess, sys

STAGES = ["never raised", "not verified", "rejected", "elsewhere", "at the fix", "reproduced", "silenced", "patched"]
UPHELD = ("confirmed", "plausible")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True).stdout.decode("utf-8", "replace")


def squeeze(s):
    return " ".join(s.split())


def quoted_lines(evidence, lines, lo, hi):
    """The lines of a function (numbered lo..hi in its file) that a piece
    of evidence quotes: those whose text, spaces aside, stands in it. A
    line that says little (a brace, `else`, `return x;`) or that the
    function holds twice names no place and is left out."""
    text = squeeze(evidence.replace("\\n", " ").replace('\\"', '"').replace("\\t", " "))
    seen = {}
    for n in range(lo, min(hi, len(lines)) + 1):
        seen.setdefault(squeeze(lines[n - 1]), []).append(n)
    out = []
    for line, at in seen.items():
        if len(at) == 1 and len(line) >= 12 and len(re.findall(r"[A-Za-z_]\w*", line)) >= 2 and line in text:
            out.append(at[0])
    return sorted(out)


def near(quoted, changed, window):
    return any(abs(q - c) <= window for q in quoted for c in changed)


def load(path):
    return [json.loads(l) for l in open(path)] if os.path.exists(path) else []


HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def in_control(pl, hunks):
    """A place of the set's tree in its control: the function's lines
    once the fixes are in, and the lines the fixes wrote there (for lines
    they only removed, the two lines that now meet)."""
    lo, hi = pl["lines"]
    end = lambda a, b: a + b - 1 if b else a
    changed = []
    for a, b, c, d in hunks:
        if end(a, b) >= lo and a <= hi:
            changed += list(range(c, c + d)) if d else [c, c + 1]
    return {"file": pl["file"], "function": pl["function"], "changed": changed,
            "lines": [lo + sum(d - b for a, b, c, d in hunks if end(a, b) < lo), hi + sum(d - b for a, b, c, d in hunks if a <= hi)]}


def score(sets_file, set_id, scan_dir, repo, window=3, checked=None, control=None):
    st = next(s for s in json.load(open(sets_file))["sets"] if s["id"] == set_id)
    if control:
        # The control's own text and line numbers.
        hunks = {}
        for path in st["files"]:
            found = (HUNK.match(l) for l in git(control, "diff", "--no-renames", "-U0", "HEAD", "--", path).split("\n"))
            hunks[path] = [(int(m.group(1)), int(m.group(2)) if m.group(2) is not None else 1, int(m.group(3)), int(m.group(4)) if m.group(4) is not None else 1) for m in found if m]
        for case in st["cases"]:
            case["places"] = [in_control(pl, hunks.get(pl["file"], [])) for pl in case.get("places") or []]
    points = load(os.path.join(scan_dir, "candidates.jsonl"))
    by_id = {p["id"]: p for p in points}
    clusters = load(os.path.join(scan_dir, "clusters.jsonl"))
    cluster_of = {m: c["id"] for c in clusters for m in c.get("members", [])}
    matched = [r for r in load(os.path.join(scan_dir, "reproducers.jsonl")) if r.get("expected_matched") and not r.get("non_viable")]
    patches = [p for p in load(os.path.join(scan_dir, "patches.jsonl")) if all((p.get("validation") or {}).get(k) for k in ("applies", "compiles", "repro_mitigated", "tests_pass"))]
    silenced, unreached = {}, {}
    record = json.load(open(checked)) if checked and os.path.exists(checked) else {}
    # A reproducer that no longer fires on the scanned tree itself counts for nothing.
    live = set((record.get("control") or {}).get("fires") or [])
    for rec in record.get("fixes") or []:
        silenced.setdefault(rec["case"], []).extend(rec.get("silenced") or [])
        unreached.setdefault(rec["case"], []).extend(rec.get("silent_unreached") or [])
    texts = {}

    def lines_of(path):
        if path not in texts:
            text = open(os.path.join(control, path), encoding="utf-8", errors="replace").read() if control else git(repo, "show", "%s:%s" % (st["commit"], path))
            if not text:
                # Without the text nothing can be placed, and every defect would read as missed.
                sys.exit("cannot read %s at %s in %s: is that a clone of the set's project?" % (path, st["commit"][:10], control or repo))
            texts[path] = text.split("\n")
        return texts[path]

    def verdict(p):
        return (p.get("verification") or {}).get("verdict")

    upheld = [p for p in points if verdict(p) in UPHELD]
    attributed, rows = set(), []
    for case in st["cases"]:
        places = case.get("places") or []
        names = {(pl["file"], pl["function"]) for pl in places}
        there = [p for p in points if (p.get("primary_location", {}).get("file"), p.get("function_name")) in names]
        at_fix = []
        for p in upheld:
            evidence = (p.get("verification") or {}).get("evidence") or []
            for pl in places:
                own = p.get("function_name") == pl["function"] and p.get("primary_location", {}).get("file") == pl["file"]
                said = [e for e in evidence if e.lstrip().startswith(pl["function"] + ":") or (own and not re.match(r"\s*[A-Za-z_]\w*:\s", e))]
                quoted = sorted({n for e in said for n in quoted_lines(e, lines_of(pl["file"]), pl["lines"][0], pl["lines"][1])})
                if pl["changed"] and near(quoted, pl["changed"], window):
                    at_fix.append(p)
                    break
        ids = {p["id"] for p in at_fix}
        group = ids | {m for c in clusters if ids & set(c.get("members", [])) for m in c.get("members", [])}
        repro = [r for r in matched if r.get("candidate") in ids]
        near_fix = group | {p["id"] for p in there}
        quiet = [r for r in matched if r["id"] in silenced.get(case["id"], []) or (r["id"] in unreached.get(case["id"], []) and r.get("candidate") in near_fix)]
        repro_clusters = {r.get("cluster") for r in (quiet or repro) if r.get("cluster")}
        mine = [p for p in patches if p.get("cluster") in repro_clusters or p.get("candidate") in group]
        # A patch overlaps the fix when one of its hunks, numbered in the
        # scanned tree, lies in a function the fix changes.
        overlap = False
        for p in mine:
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
        attributed |= ids
        best = sorted(at_fix, key=lambda p: (verdict(p) != "confirmed", -p.get("priority", 0)))
        rows.append({"set": set_id, "control": bool(control), "case": case["id"], "project": st["project"], "split": st["split"], "cwe": case.get("cwe"), "family": case.get("family"),
                     "fixed_on": case.get("fixed_on"), "placed": bool(places), "stage": stage, "raised": len(there),
                     "verified": sum(1 for p in there if verdict(p) is not None), "upheld": sum(1 for p in there if verdict(p) in UPHELD),
                     "at_fix": [{"id": p["id"], "verdict": verdict(p), "title": p.get("title", ""), "sources": p.get("sources", [])} for p in best],
                     "reproduced": len(repro), "silenced": len(quiet), "still_fires": sum(1 for r in repro if r not in quiet) if checked else None,
                     "patched": len(mine), "patch_overlaps_fix": overlap if mine else None})
    run = json.load(open(os.path.join(scan_dir, "run.json"))) if os.path.exists(os.path.join(scan_dir, "run.json")) else {}
    tok = run.get("tokens") or {}
    total = {"set": set_id, "control": bool(control), "reproducers": len(matched), "reproducers_firing_again": len([r for r in matched if r["id"] in live]) if record else None, "scan": os.path.basename(scan_dir.rstrip("/")), "points": len(points), "verdicts": sum(1 for p in points if verdict(p)),
             "upheld": len(upheld), "confirmed": sum(1 for p in upheld if verdict(p) == "confirmed"), "upheld_at_a_known_fix": len(attributed),
             "tokens": tok.get("prompt_tokens", 0) + tok.get("completion_tokens", 0),
             "fresh_tokens": tok.get("prompt_tokens", 0) - tok.get("cached_tokens", 0) + tok.get("completion_tokens", 0), "status": run.get("status")}
    return st, rows, total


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
    graded = any("graded_stage" in r for r in rows)
    w("%-26s %-9s %-10s %-13s %3s %3s  %s\n" % ("case", "class", "fixed", "stage", "pts", "up", ("graded        " if graded else "") + "upheld at the fix"))
    for r in rows:
        best = r["at_fix"][0] if r["at_fix"] else None
        note = ("%s  %s  [%s]" % (best["verdict"], best["title"][:70], ",".join(best["sources"])[:28])) if best else ""
        w("%-26s %-9s %-10s %-13s %3d %3d  %s%s\n" % (r["case"], (r.get("family") or r.get("cwe") or "-")[:9], r.get("fixed_on") or "-", r["stage"], r["raised"], r["upheld"],
                                                  ("%-13s " % (r.get("graded_stage") or "?")) if graded else "", note))
    summary(rows, [total], cutoff, out)


def summary(rows, totals, cutoff=None, out=sys.stdout):
    w = out.write
    held = [r for r in rows if r.get("control")]
    rows, totals = [r for r in rows if not r.get("control")], [t for t in totals if not t.get("control")]
    if held:
        w("\non the control tree(s), every fix applied: %d of %d defect(s) still at the fix (%s)\n" % (
            sum(1 for r in held if reached(r, "at the fix")), len(held), ", ".join(r["case"] for r in held if reached(r, "at the fix")) or "none"))
    n = len(rows)
    if not n:
        return
    # Each count is of what was observed for it: a patch does not stand in for a check that was not run.
    checked = any(t.get("reproducers_firing_again") is not None for t in totals)
    counts = [("at the fix", sum(1 for r in rows if r["at_fix"])), ("reproduced", sum(1 for r in rows if r["reproduced"] or r["silenced"])),
              ("silenced by its fix", sum(1 for r in rows if r["silenced"])), ("patched", sum(1 for r in rows if r["patched"]))]
    w("\n%d known defect(s): " % n + ", ".join("%s %s" % (name, c if (checked or name != "silenced by its fix") else "not checked") for name, c in counts) + "\n")
    if checked:
        w("reproducers: %d matched in the scan(s), %d still fire on the tree as scanned\n" % (sum(t.get("reproducers") or 0 for t in totals), sum(t.get("reproducers_firing_again") or 0 for t in totals)))
    w("where the others stopped: " + ", ".join("%s %d" % (s, sum(1 for r in rows if r["stage"] == s)) for s in STAGES[:4]) + "\n")
    if any("graded_stage" in r for r in rows):
        g = [r for r in rows if "graded_stage" in r]
        w("the grader's reading: found %d of %d; agrees with `at the fix` on %d\n" % (sum(r["graded_found"] for r in g), len(g), sum(r["graded_found"] == reached(r, "at the fix") for r in g)))
    for key, name in (("family", "by class"), ("split", "by half")):
        groups = {}
        for r in rows:
            groups.setdefault(r.get(key) or "other", []).append(r)
        if len(groups) > 1:
            w("%s: " % name + ", ".join("%s %d/%d" % (k, sum(1 for r in v if reached(r, "at the fix")), len(v)) for k, v in sorted(groups.items())) + "\n")
    if cutoff:
        late = [r for r in rows if (r.get("fixed_on") or "") > cutoff]
        w("fixed after %s (unseen by a model trained before it): %d/%d at the fix; before: %d/%d\n" % (
            cutoff, sum(1 for r in late if reached(r, "at the fix")), len(late), sum(1 for r in rows if r not in late and reached(r, "at the fix")), n - len(late)))
    # A defect is reached when its fix silences a reproducer; without that check, when an upheld point is at its fix.
    found = sum(1 for r in rows if r["silenced"]) if checked else sum(1 for r in rows if reached(r, "at the fix"))
    upheld, known, tokens = sum(t["upheld"] for t in totals), sum(t["upheld_at_a_known_fix"] for t in totals), sum(t["tokens"] for t in totals)
    w("what else the scan(s) upheld: %d point(s) at no known fix, of %d upheld (%d confirmed)\n" % (upheld - known, upheld, sum(t["confirmed"] for t in totals)))
    if found:
        w("per defect %s: %.1f M tokens, %.0f other upheld point(s)\n" % ("silenced" if checked else "at its fix", tokens / 1e6 / found, (upheld - known) / found))
    else:
        w("tokens: %.1f M\n" % (tokens / 1e6))


if __name__ == "__main__":
    argv = sys.argv[1:]

    def opt(name, n=1):
        if name not in argv:
            return None
        i = argv.index(name)
        vals = argv[i + 1:i + 1 + n]
        del argv[i:i + 1 + n]
        return vals if n != 1 else vals[0]

    window, cutoff, grader, checked, out, quiet = opt("--window"), opt("--cutoff"), opt("--grade", 2), opt("--checked"), opt("--json"), opt("--quiet", 0) is not None
    control = opt("--control-of")
    if opt("--summary", 0) is not None:
        records = [json.load(open(f)) for f in argv]
        summary([r for rec in records for r in rec["rows"]], [rec["total"] for rec in records], cutoff)
        sys.exit(0)
    if len(argv) != 4:
        sys.exit("usage: setscore.py SETS.json SET_ID SCAN_DIR SRC_REPO [--window N] [--cutoff YYYY-MM-DD] [--grade GRADER PROVIDER] [--checked FILE] [--control-of TREE] [--json OUT] [--quiet]"
                 " | setscore.py --summary [--cutoff YYYY-MM-DD] OUT.json…")
    st, rows, total = score(argv[0], argv[1], argv[2], argv[3], int(window or 3), checked, control)
    if grader:
        grade(st, rows, argv[2], argv[3], grader[0], grader[1], (out or os.path.join(argv[2], "setscore")) + ".grades")
    if out:
        json.dump({"total": total, "rows": rows}, open(out, "w"), indent=1)
    if not quiet:
        table(rows, total, cutoff)
