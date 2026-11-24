#!/usr/bin/env python3
"""The parts of scripts/stagebench.sh that are better done in Python.

  stagebench.py plan --base SCAN_DIR --set ID --file SETS.json --bin BIN --config CFG --repeats N
                     --label TEXT --seed credited|at-fix [--with-patch] [--replace] [--yes] --work DIR --out PLAN.json
  stagebench.py clone PLAN.json I
  stagebench.py ran PLAN.json I
  stagebench.py annotate PLAN.json I
  stagebench.py field PLAN.json PATH…

`plan` checks what a staged run is given and writes what every repeat
needs: the tree (the base's scope root, which must be at the set's
commit with nothing changed), the functions reproduction is limited to,
the run's configuration, an id per repeat, and the cost, estimated from
the base's own reproduction and confirmed with --yes past a threshold
(NGNOMES_STAGE_CONFIRM_TOKENS, default 5 M tokens for the whole run).
Nothing is written before every check has passed: not the run's
configuration, and nothing in the data directory.

The functions come from the scoreboard of the base's discovery output
alone, as setbench.sh reads it when discovery ends: `credited`, every
function a credit can need (`setscore.py --only-functions`), or `at-fix`,
the functions of the points upheld at a known fix.

`clone` makes repeat I's scan: a copy of the base as it stood when its
discovery ended (below). `ran` says how repeat I's run ended:
`Completed` only when every layer it was to run succeeded and
reproduction did not skip. `annotate` adds to repeat I's scored record
what the layers run spent and how their clusters ended. `field` prints
values of a plan, one a line and a list as words, for the shell.

A clone holds the base's records through discovery and nothing a later
layer wrote. Copied: every file of the base but those below. The
candidates are those discovery left: a candidate a later layer promoted
from an unexpected signal (`sources` holds `reproduction`) is left out.
The artifact index keeps the records made by the time the last stage
through discovery ended, each with its path moved to the clone's
directory, and the files they name are hard links to the base's: the
file store writes an artifact only where none exists (put_artifact_enc),
always aside and then renamed into place, so a linked file is never
written through. The index itself is copied, since the store appends to
it. Left empty: clusters, reproducers, patches and events. Left out:
reports, the patch layer's semantics, test conventions and guidelines,
and guidance.txt, the operator's channel to the base's run. run.json
gets the new id, the stage records through discovery, status
`Completed` (a scan stopped after discovery) and as its token ledger
the sum of those stages' tokens, so the scan's cap binds the run as it
binds a scan run straight through. clone.json beside it names the base.
The clone is made beside the scans and moved in whole. The base is only
read.
"""
import json, os, re, shutil, string, sys, tempfile, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import manifest  # noqa: E402
import setscore  # noqa: E402

Refused = manifest.Refused
# What a layer after discovery writes: not part of a scan stopped after discovery.
EMPTIED = ("clusters.jsonl", "reproducers.jsonl", "patches.jsonl", "events.jsonl")
LEFT_OUT = ("reports.jsonl", "semantics.json", "test_conventions.json", "guidelines.json", "guidance.txt")
REWRITTEN = ("run.json", "candidates.jsonl", "artifacts.jsonl", "artifacts", "clone.json")
# The records the store writes through discovery: anything else copied is named.
KNOWN = ("inventory.json", "functions.jsonl", "types.jsonl", "call_edges.jsonl", "objects.jsonl", "subsystems.jsonl", "units.jsonl",
         "function_units.jsonl", "edges.jsonl", "api_roles.json", "project_rules.json", "fix_patterns.json")
CONFIRM_TOKENS = 5_000_000
# What the reproduction agent notes, after "iteration N", for each
# iteration the provider's safeguards refused (crates/ngnomes-repro/src/agent.rs).
REFUSAL_NOTE = "refused by the provider's safeguards"


def was_refused(record):
    """Whether the provider's safeguards ended a reproduction: the
    record's `refused` flag where the binary writes one, else the notes of
    its refused iterations, since the agent gives up at the second (one
    is enough when it was every iteration there was). A matched record
    never is."""
    if record.get("expected_matched"):
        return False
    if record.get("refused"):
        return True
    n = str(record.get("notes") or "").count(REFUSAL_NOTE)
    return n >= 2 or (n > 0 and n >= int(record.get("iterations") or 0))


# --- the run's configuration


HEADER = re.compile(r"^\s*\[\s*([^\[\]]*?)\s*\]\s*(?:#.*)?$")
KEY_PART = r"""(?:[A-Za-z0-9_-]+|"[^"]*"|'[^']*')"""
ASSIGN = re.compile(r"^\s*(%s(?:\s*\.\s*%s)*)\s*=" % (KEY_PART, KEY_PART))


def assignments(lines, lo=0, hi=None):
    """[(first line, last line, key)] of the assignments in lines[lo:hi],
    a key as written without quotes or spaces, and None for a header or
    any other line: a line inside a value that spans lines is never read
    as a header or a key of its own."""
    hi = len(lines) if hi is None else hi
    out, i = [], lo
    while i < hi:
        m = ASSIGN.match(lines[i])
        if m:
            end = value_end(lines, i, m.end())
            out.append((i, end, re.sub(r"""["'\s]""", "", m.group(1))))
            i = end + 1
        else:
            out.append((i, i, None))
            i += 1
    return out


def headers(lines):
    """[(line index, table name)] of the [table] and [[array]] headers."""
    out = []
    for i, _, key in assignments(lines):
        s = lines[i].strip()
        if key is not None or not s.startswith("["):
            continue
        m = HEADER.match(lines[i]) if not s.startswith("[[") else None
        out.append((i, re.sub(r"""["'\s]""", "", m.group(1)) if m else None))
    return out


def value_end(lines, i, col):
    """The index of the line on which a value that starts at lines[i][col]
    ends: brackets and braces counted outside strings and comments."""
    depth, quote = 0, None
    for j in range(i, len(lines)):
        line, k = lines[j], col if j == i else 0
        if quote in ('"', "'"):
            quote = None
        while k < len(line):
            if quote:
                if len(quote) == 3:
                    if line.startswith(quote, k):
                        quote, k = None, k + 3
                        continue
                elif line[k] == quote:
                    quote = None
                if quote and quote[0] == '"' and line[k] == "\\":
                    k += 1
                k += 1
                continue
            if line.startswith('"""', k) or line.startswith("'''", k):
                quote, k = line[k:k + 3], k + 3
                continue
            c = line[k]
            if c in "\"'":
                quote = c
            elif c == "#":
                break
            elif c in "[{":
                depth += 1
            elif c in "]}":
                depth -= 1
            k += 1
        if depth <= 0 and quote not in ('"""', "'''"):
            return j
    return len(lines) - 1


def without_key(lines, lo, hi, key):
    """lines[lo:hi] without the assignments of `key`, each with its whole value."""
    return [l for first, last, k in assignments(lines, lo, hi) if k != key for l in lines[first:last + 1]]


def set_key(text, table, key, value):
    """The TOML text with `key = value` set in `table` (None: the top
    level), replacing what the table held for the key. A table written as
    a [table] gets the key there, since a second [table] is refused by the
    loader; one made by dotted keys at the top level gets a dotted key; an
    inline table cannot take one and is refused; a missing table is
    appended."""
    lines = text.split("\n")
    heads = headers(lines)
    first = heads[0][0] if heads else len(lines)
    assignment = "%s = %s" % (key, json.dumps(value, ensure_ascii=False))
    if table is None:
        return "\n".join([assignment] + without_key(lines, 0, first, key) + lines[first:])
    at = [i for i, name in heads if name == table]
    if at:
        start = at[0] + 1
        end = next((i for i, _ in heads if i > at[0]), len(lines))
        return "\n".join(lines[:start] + [assignment] + without_key(lines, start, end, key) + lines[end:])
    top = [k for _, _, k in assignments(lines, 0, first) if k]
    if table in top:
        raise Refused("the configuration writes [%s] as an inline table, which takes no further key: write it as a [%s] table" % (table, table))
    if any(k.startswith(table + ".") for k in top):
        dotted = "%s.%s" % (table, key)
        return "\n".join(["%s = %s" % (dotted, json.dumps(value, ensure_ascii=False))] + without_key(lines, 0, first, dotted) + lines[first:])
    return text.rstrip("\n") + "\n[%s]\n%s\n" % (table, assignment)


def run_config(text, data, functions):
    """The configuration a staged run uses: the one given, with its data
    directory the base's and reproduction limited to `functions`."""
    text = set_key(text, None, "data_dir", data)
    text = set_key(text, "reproduction", "only_functions", functions)
    if not text.endswith("\n"):
        text += "\n"
    parsed = manifest.parse_config(text, "the configuration with the data directory and the functions set")
    if parsed is not None and (parsed.get("data_dir") != data or (parsed.get("reproduction") or {}).get("only_functions") != functions):
        raise Refused("the configuration could not be given the data directory and the functions")
    return text


# --- what a run on the base would cost


def intake(points, rcfg):
    """The candidates a reproduction takes, as its intake
    (`cluster::intake_excluding`) filters them: confirmed ones, and
    plausible ones unless `include_plausible` is off (an observable one
    always); never one a reproduction promoted, nor a misuse of the
    interface its documentation describes, nor another misuse unless
    `include_misuse`."""
    out = []
    for p in points:
        v = p.get("verification") or {}
        misuse = bool(v.get("api_misuse_only")) and v.get("verdict") != "rejected"
        if "reproduction" in (p.get("sources") or []) or (v.get("api_misuse_only") and v.get("contract")) or (misuse and not rcfg.get("include_misuse", False)):
            continue
        if v.get("verdict") == "confirmed" or (v.get("verdict") == "plausible" and (rcfg.get("include_plausible", True) or v.get("observable"))):
            out.append(p)
    return out


def estimate(base, candidates, functions, cfg, with_patch):
    """The cost of one repeat, from the base's own records: its tokens and
    hours per cluster it tried, times the clusters a run limited to
    `functions` would do: the base's clusters that hold a candidate the
    run's intake takes there (records that share a member are one
    cluster: a resume clusters again what it did not try), and each such
    candidate in none, up to `reproduction.max_clusters`. None when the
    base never reproduced."""
    run = manifest.load_json(os.path.join(base, "run.json"))
    stages = run.get("stages") or []
    repro = [s for s in stages if s.get("stage") == "reproduction"]
    patch = [s for s in stages if s.get("stage") == "patch"]
    tried = {r.get("cluster") for r in records(base, "reproducers.jsonl") if r.get("cluster")}
    if not repro or not tried:
        return None

    def tokens(ss, fresh=False):
        t = manifest.tokens_of(ss)
        return t["prompt_tokens"] + t["completion_tokens"] - (t["cached_tokens"] if fresh else 0)

    secs = lambda ss: sum(max(0, int(s.get("finished_at") or 0) - int(s.get("started_at") or 0)) for s in ss)
    rcfg = (cfg or {}).get("reproduction") or {}
    parent = {}

    def root(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for c in records(base, "clusters.jsonl"):
        members = [m for m in (c.get("members") or []) + [c.get("representative")] if m]
        for m in members:
            parent[root(m)] = root(members[0])
    taken = [p for p in intake([json.loads(l) for l in candidates], rcfg) if p.get("function_name") in functions]
    covered = len({root(p.get("id")) for p in taken if p.get("id") in parent})
    loose = sum(1 for p in taken if p.get("id") not in parent)
    todo = covered + loose
    if rcfg.get("max_clusters"):
        todo = min(todo, int(rcfg["max_clusters"]))
    out = {"tried": len(tried), "tokens": tokens(repro), "fresh_tokens": tokens(repro, True), "hours": secs(repro) / 3600.0,
           "covered": covered, "loose": loose, "clusters": todo}
    share = todo / len(tried)
    out["per_repeat_tokens"] = out["tokens"] * share
    out["per_repeat_fresh_tokens"] = out["fresh_tokens"] * share
    out["per_repeat_hours"] = out["hours"] * share
    if with_patch:
        out["patch"] = bool(patch)
        out["per_repeat_tokens"] += tokens(patch) * share
        out["per_repeat_fresh_tokens"] += tokens(patch, True) * share
        out["per_repeat_hours"] += secs(patch) / 3600.0 * share
    return out


def records(scan_dir, name):
    """The complete records of one of a scan's line files."""
    out = []
    for line in manifest.complete_lines(os.path.join(scan_dir, name)):
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def told(est, repeats, with_patch):
    if est is None:
        return "cost: no estimate, the base has no reproduction records to read it from"
    lines = ["cost, from the base's own reproduction: %d cluster(s) tried for %.1f M tokens (%.1f M fresh) in %.1f h, %.2f M tokens and %.0f min a cluster" % (
        est["tried"], est["tokens"] / 1e6, est["fresh_tokens"] / 1e6, est["hours"], est["tokens"] / 1e6 / est["tried"], est["hours"] * 60 / est["tried"])]
    lines.append("this run: about %d cluster(s) a repeat (%d of the base's clusters, %d upheld point(s) in none), %.1f M tokens (%.1f M fresh) and %.1f h a repeat;"
                 " %.1f M tokens and %.1f h for %d repeat(s)" % (
                     est["clusters"], est["covered"], est["loose"], est["per_repeat_tokens"] / 1e6, est["per_repeat_fresh_tokens"] / 1e6, est["per_repeat_hours"],
                     est["per_repeat_tokens"] * repeats / 1e6, est["per_repeat_hours"] * repeats, repeats))
    if with_patch:
        lines.append("  the patch layer at the base's rate per cluster tried%s" % ("" if est.get("patch") else ": the base has no patch records, so it is not in the figure"))
    return "\n".join(lines)


# --- the plan


def seeded(sets_file, set_id, candidates, src, seed):
    """The functions reproduction is limited to, from the scoreboard of
    the discovery output alone: scored in a directory of its own that
    holds only those candidates, as setbench.sh scores a scan when its
    discovery ends."""
    tmp = tempfile.mkdtemp(prefix="ngnomes-stage-seed-")
    try:
        with open(os.path.join(tmp, "candidates.jsonl"), "wb") as fh:
            fh.write(b"".join(candidates))
        scored, rows, _ = setscore.score(sets_file, set_id, tmp, src)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if seed == "credited":
        return setscore.to_reproduce(scored, rows)
    return sorted({a["function"] for r in rows for a in r["at_fix"] if a.get("function")})


def plan(base, set_id, sets_file, bin_path, cfg, repeats, label, seed, with_patch, replace, yes, work, out):
    if manifest.tomllib is None:
        raise Refused("the staged bench needs Python 3.11 or later (tomllib) to read configurations")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", label or ""):
        raise Refused("a label is letters, digits, '.', '_' and '-': it names the run's files")
    if repeats < 1:
        raise Refused("--repeats takes a number of at least 1")
    if seed not in ("credited", "at-fix"):
        raise Refused("--seed takes credited or at-fix")
    base = os.path.abspath(base)
    run, stages, candidates, _ = manifest.discovery_of(base)
    scans = os.path.dirname(base)
    if os.path.basename(scans) != "scans":
        raise Refused("%s is not a scan of a data directory (<data>/scans/<id>)" % base)
    data = os.path.dirname(scans)
    sets = manifest.load_json(sets_file)
    st = next((s for s in sets.get("sets") or [] if s.get("id") == set_id), None)
    if st is None:
        raise Refused("no set %s in %s" % (set_id, sets_file))
    scope = run.get("scope") or {}
    tree = str(scope.get("root") or "")
    if not os.path.isdir(tree):
        raise Refused("the base's tree %s is missing" % (tree or "(none recorded)"))
    ok, head = manifest.git(tree, "rev-parse", "HEAD")
    if not ok or head.decode().strip() != st.get("commit"):
        raise Refused("the base's tree %s is not at %s's commit %s" % (tree, set_id, str(st.get("commit"))[:10]))
    _, status = manifest.git(tree, "status", "--porcelain")
    if status.strip():
        raise Refused("the base's tree %s differs from %s's commit: %s" % (tree, set_id, status.decode("utf-8", "replace").strip().splitlines()[0]))
    kind = scope.get("kind")
    targeted = [str(p) for p in ((kind.get("Targeted") or {}).get("paths") or [])] if isinstance(kind, dict) else []
    src = os.path.join(os.path.abspath(work), "src", st["project"])
    if not os.path.isdir(os.path.join(src, ".git")):
        raise Refused("no clone of %s at %s" % (st["project"], src))

    # The repeats, and whether this label was run before.
    results = os.path.join(os.path.abspath(work), "results")
    base_id = uuid.UUID(str(run.get("id")))
    repeat = {}
    for i in range(1, repeats + 1):
        sid = str(uuid.uuid5(base_id, "%s/%d" % (label, i)))
        stem = os.path.join(results, "%s-%d" % (label, i))
        repeat[str(i)] = {"id": sid, "dir": os.path.join(scans, sid), "record": stem + ".json", "manifest": stem + ".manifest.json",
                          "log": stem + ".log", "report": stem + ".report.txt", "checked": os.path.join(results, sid + ".upstream.json")}
    there = [r["id"] for r in repeat.values() if os.path.exists(r["dir"])]
    written = [r["record"] for r in repeat.values() if os.path.exists(r["record"])]
    # Repeats of an earlier run of the label beyond those made now: replaced
    # with the rest, or a comparison of the label would read them as its own.
    stale, j = [], repeats + 1
    while True:
        stem = os.path.join(results, "%s-%d" % (label, j))
        if not any(os.path.exists(stem + ext) for ext in (".json", ".manifest.json")) and not os.path.isdir(os.path.join(scans, str(uuid.uuid5(base_id, "%s/%d" % (label, j))))):
            break
        stale.append(stem)
        j += 1
    if (there or written or stale) and not replace:
        raise Refused("label %s was run before (%s): --replace makes its repeats again" % (label, ", ".join(there + written + [s + ".json" for s in stale])))
    for sid in there:
        mark = os.path.join(scans, sid, "clone.json")
        if not os.path.exists(mark) or manifest.load_json(mark).get("base") != str(base_id):
            raise Refused("scan %s is not a clone of %s: it is left alone" % (sid, base_id))

    functions = seeded(sets_file, set_id, candidates, src, seed)
    if not functions:
        raise Refused("the base's scoreboard gives %s nothing to reproduce, and an empty list would lift the limit" % (
            "the credited functions" if seed == "credited" else "no point upheld at a known fix, so --seed at-fix"))

    # The run's configuration, written aside until every check has passed.
    os.makedirs(results, exist_ok=True)
    with open(cfg, encoding="utf-8") as fh:
        given = fh.read()
    runcfg = os.path.join(results, label + ".toml")
    aside = os.path.join(results, ".%s.toml.tmp" % label)
    with open(aside, "w", encoding="utf-8") as fh:
        fh.write(run_config(given, data, functions))
    try:
        # What the binary makes of it is what the run will use.
        effective = manifest.parse_config(manifest.printed_config(bin_path, tree, aside))
        if effective.get("data_dir") != data or (effective.get("reproduction") or {}).get("only_functions") != functions:
            raise Refused("%s does not read the data directory and the functions from the run's configuration" % bin_path)
        layers = ["reproduction"] + (["patch"] if with_patch else [])
        est = estimate(base, candidates, functions, effective, with_patch)
        print("staged: %s, %d repeat(s) of %s on scan %s (set %s), reproduction limited to %d function(s) (%s)" % (
            label, repeats, " and ".join(layers), base_id, set_id, len(functions), seed))
        print(told(est, repeats, with_patch), flush=True)
        limit = int(os.environ.get("NGNOMES_STAGE_CONFIRM_TOKENS") or CONFIRM_TOKENS)
        if (est is None or est["per_repeat_tokens"] * repeats > limit) and not yes:
            raise Refused("%s: pass --yes to run it (NGNOMES_STAGE_CONFIRM_TOKENS sets the threshold, now %d tokens)" % (
                "no estimate" if est is None else "past the threshold", limit))
    except BaseException:
        os.remove(aside)
        raise
    os.replace(aside, runcfg)
    for stem in stale:
        for ext in (".json", ".manifest.json", ".log", ".report.txt"):
            if os.path.exists(stem + ext):
                os.remove(stem + ext)
        print("removed: %s, a repeat of the label's earlier run beyond the %d made now" % (stem + ".json", repeats))
    record = {"label": label, "base": base, "base_id": str(base_id), "data": data, "set": set_id, "file": os.path.abspath(sets_file), "tree": tree,
              "src": src, "runcfg": runcfg, "functions": functions, "seed": seed, "layers": layers, "kept": len(stages), "replace": bool(replace),
              "targets": [w for p in targeted for w in ("--targeted", p)], "estimate": est, "repeats": repeat}
    manifest.write_json(out, record)


# --- a repeat's scan


def link_or_copy(src, dst):
    try:
        os.link(src, dst)
        return True
    except OSError:
        shutil.copyfile(src, dst)
        return False


def clone(base, data, new_id, label="", index=0, replace=False):
    """Make scan `new_id` in `data` from the base's discovery output (see
    the module's text). Returns what was copied that is not a record the
    store is known to write through discovery."""
    base = os.path.abspath(base)
    run, stages, candidates, cut = manifest.discovery_of(base)
    base_id = str(run.get("id"))
    scans = os.path.join(data, "scans")
    dest = os.path.join(scans, new_id)
    if new_id == base_id or os.path.abspath(dest) == base:
        raise Refused("a clone cannot take its base's place")
    if os.path.exists(dest):
        mark = os.path.join(dest, "clone.json")
        if not replace or not os.path.exists(mark) or manifest.load_json(mark).get("base") != base_id:
            raise Refused("scan %s exists%s" % (new_id, "" if replace else ": --replace makes it again"))
        shutil.rmtree(dest)
    # Made beside the scans and moved in whole: the store never lists half a clone.
    work = os.path.join(data, ".clone-%s" % new_id)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(os.path.join(work, "artifacts"))
    unknown = []
    for name in sorted(os.listdir(base)):
        src = os.path.join(base, name)
        if name in EMPTIED or name in LEFT_OUT or name in REWRITTEN or name.endswith(".tmp"):
            continue
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(work, name))
        else:
            shutil.copy2(src, os.path.join(work, name))
        if name not in KNOWN:
            unknown.append(name)
    with open(os.path.join(work, "candidates.jsonl"), "wb") as fh:
        fh.write(b"".join(candidates))
    old = b'"path":"scans/%s/artifacts/' % base_id.encode()
    new = b'"path":"scans/%s/artifacts/' % new_id.encode()
    kept, linked, copied = [], 0, 0
    for line in manifest.complete_lines(os.path.join(base, "artifacts.jsonl")):
        try:
            art = json.loads(line)
        except ValueError:
            continue
        if int(art.get("created_at") or 0) > cut:
            continue
        kept.append(line.replace(old, new, 1))
        ident = str(art.get("id") or "")
        src, dst = os.path.join(base, "artifacts", ident), os.path.join(work, "artifacts", ident)
        if ident and all(c in string.hexdigits for c in ident) and os.path.isfile(src) and not os.path.exists(dst):
            if link_or_copy(src, dst):
                linked += 1
            else:
                copied += 1
    with open(os.path.join(work, "artifacts.jsonl"), "wb") as fh:
        fh.write(b"".join(kept))
    for name in EMPTIED:
        open(os.path.join(work, name), "wb").close()
    tokens = manifest.tokens_of(stages)
    record = {"id": new_id, "scope": run.get("scope"), "status": "Completed", "tokens": tokens, "started_at": run.get("started_at"),
              "finished_at": cut, "stages": stages}
    manifest.write_json(os.path.join(work, "run.json"), record)
    manifest.write_json(os.path.join(work, "clone.json"), {"base": base_id, "label": label, "repeat": index, "made_at": manifest.now(),
                                                          "candidates": len(candidates), "artifacts": len(kept), "linked": linked, "copied": copied})
    os.rename(work, dest)
    return unknown


# --- after a repeat


def ran(p, i):
    rep = p["repeats"][str(i)]
    for layer in p["layers"]:
        how = setscore.ended(rep["dir"], layer)
        if how != "Completed":
            return how
    run = manifest.load_json(os.path.join(rep["dir"], "run.json"))
    for s in (run.get("stages") or [])[p["kept"]:]:
        if s.get("stage") == "reproduction" and str(s.get("summary") or "").startswith("skipped"):
            return "Completed, but reproduction skipped: %s" % s["summary"]
    return "Completed"


def annotate(p, i):
    rep = p["repeats"][str(i)]
    run = manifest.load_json(os.path.join(rep["dir"], "run.json"))
    stages = (run.get("stages") or [])[p["kept"]:]
    tok = manifest.tokens_of(stages)
    repros = records(rep["dir"], "reproducers.jsonl")
    clusters = {c.get("id") for c in records(rep["dir"], "clusters.jsonl") if c.get("id")}
    matched = {r.get("cluster") for r in repros if r.get("expected_matched") and not r.get("non_viable") and r.get("cluster")}
    refused = {r.get("cluster") for r in repros if was_refused(r) and r.get("cluster")} - matched
    rec = manifest.load_json(rep["record"])
    rec["total"]["staged"] = {"base": p["base_id"], "layers": [s.get("stage") for s in stages], "seed": p["seed"], "functions": len(p["functions"]),
                              "tokens": tok["prompt_tokens"] + tok["completion_tokens"], "fresh_tokens": tok["prompt_tokens"] - tok["cached_tokens"] + tok["completion_tokens"],
                              "hours": round(sum(max(0, int(s.get("finished_at") or 0) - int(s.get("started_at") or 0)) for s in stages) / 3600.0, 2),
                              "clusters": len(clusters), "clusters_reproduced": len(matched), "clusters_refused": len(refused)}
    manifest.write_json(rep["record"], rec)


def field(p, path):
    value = p
    for part in path.split("."):
        value = value[part] if isinstance(value, dict) else value[int(part)]
    return " ".join(str(v) for v in value) if isinstance(value, list) else ("" if value is None else str(value))


def main(argv):
    usage = __doc__.split("\n\n")[1]
    if not argv:
        sys.exit(usage)
    mode, rest = argv[0], argv[1:]
    try:
        if mode == "plan":
            flags = {"--with-patch": False, "--replace": False, "--yes": False}
            vals = {}
            i = 0
            while i < len(rest):
                if rest[i] in flags:
                    flags[rest[i]] = True
                    i += 1
                elif rest[i].startswith("--") and i + 1 < len(rest):
                    vals[rest[i]] = rest[i + 1]
                    i += 2
                else:
                    sys.exit(usage)
            need = ("--base", "--set", "--file", "--bin", "--config", "--repeats", "--label", "--seed", "--work", "--out")
            if any(k not in vals for k in need):
                sys.exit(usage)
            try:
                repeats = int(vals["--repeats"])
            except ValueError:
                raise Refused("--repeats takes a number")
            plan(vals["--base"], vals["--set"], vals["--file"], vals["--bin"], vals["--config"], repeats, vals["--label"], vals["--seed"],
                 flags["--with-patch"], flags["--replace"], flags["--yes"], vals["--work"], vals["--out"])
        elif mode in ("clone", "ran", "annotate") and len(rest) == 2:
            p, i = manifest.load_json(rest[0]), int(rest[1])
            if mode == "clone":
                rep = p["repeats"][str(i)]
                for name in clone(p["base"], p["data"], rep["id"], p["label"], i, p["replace"]):
                    print("copied from the base, not a record the store is known to write through discovery: %s" % name)
            elif mode == "ran":
                print(ran(p, i))
            else:
                annotate(p, i)
        elif mode == "field" and len(rest) >= 2:
            p = manifest.load_json(rest[0])
            for path in rest[1:]:
                print(field(p, path))
        else:
            sys.exit(usage)
    except Refused as e:
        sys.stderr.write("stagebench: %s\n" % e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
