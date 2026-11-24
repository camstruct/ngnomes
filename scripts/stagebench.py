#!/usr/bin/env python3
"""The parts of scripts/stagebench.sh that are better done in Python.

  stagebench.py plan --base SCAN_DIR --set ID --file SETS.json --bin BIN --config CFG --repeats N
                     --label TEXT --seed credited|at-fix [--with-patch] [--replace] [--yes] --work DIR --out PENDING.json
  stagebench.py commit PENDING.json PLAN.json
  stagebench.py discard PENDING.json
  stagebench.py clone PLAN.json I
  stagebench.py ran PLAN.json I
  stagebench.py annotate PLAN.json I
  stagebench.py summary PLAN.json
  stagebench.py field PLAN.json PATH…
  stagebench.py lines PLAN.json PATH
  stagebench.py records PLAN.json
  stagebench.py unscored PLAN.json

`plan` checks what a staged run is given and writes what every repeat
needs: the tree (the base's scope root, which must be at the set's
commit with nothing beyond it: no change, no file git does not track and
none it ignores, a data directory inside the tree aside), the paths the
scan is resumed as targeted at, the functions reproduction is limited
to, the run's configuration, an id per repeat, and the cost, estimated
from the base's own reproduction and confirmed with --yes past a
threshold (NGNOMES_STAGE_CONFIRM_TOKENS, default 5 M tokens for the
whole run) or where the scan's token cap would likely stop a repeat.
What it writes is pending: the plan as PENDING.json, the run's
configuration aside, and nothing in the data directory. `commit` makes
a pending plan the run's, once the gate on the measurement code has let
the run start: the configuration moved into place, the repeats of the
label's earlier run beyond those made now removed (--replace), the plan
written. `discard` removes a pending plan the gate refused, so a refused
run leaves an earlier run of the label as it was.

The functions come from the scoreboard of the base's discovery output
alone, as setbench.sh reads it when discovery ends: `credited`, every
function a credit can need (`setscore.py --only-functions`), or `at-fix`,
the functions of the points upheld at a known fix.

A resume takes its scope from its command line, and reproduction reads
the definitions of the whole tree only in a targeted scan, so each
repeat is resumed with the paths the base's discovery was given: the
set's files when the base's inventory holds exactly them (a scan of the
set, as setbench.sh makes one, whose record a later resume may have
rewritten as a scan of the whole tree), or none when its inventory
holds every source of the tree, as a scan of the whole tree takes them
(`tree_sources`). The record's own scope decides nothing: a resume
given no paths writes "the whole tree" over it. Any other base was made
of other files than the set's, and is refused.

The repeats share the data directory's build profile, sanitizer images
and the patch layer's caches (semantics, test conventions and
guidelines, by tree) with the base, with each other and with any other
scan of the same tree: `plan`, and `clone` before each repeat, refuse
while the base, another clone of it or another scan of its tree (the
same checkout, or one of the same name) is being run (its record says
Running and a process resumes it, its events were written within the
hour, or `ps` cannot say). Before each repeat `clone` checks the tree
again as `plan` did: setbench.sh makes a set's tree again when it starts
the set.

`clone` makes repeat I's scan: a copy of the base as it stood when its
discovery ended (below). `ran` says how repeat I's run ended:
`Completed` only when every layer it was to run succeeded and did not
skip, and every cluster it was to do was tried to the end, as
setscore.py's `outcomes` reads it: none left without a record (failed,
skipped for time or for want of a sanitizer image, cut short by the
layer's deadline or stopped by the operator's cancel), none cut short by
the model, none stopped by the scan's token budget, by the layer's
deadline or by the operator, and with the patch layer none of its
clusters untried or cut short (a patch is accepted as the patch layer
accepts one, PatchValidation::is_accepted). Clusters beyond
`reproduction.max_clusters` are not to do. `annotate` adds to repeat I's
scored record what the layers run spent (and what the base's discovery
had spent, which the record's own total includes) and how their
clusters ended. `summary` prints that for every scored repeat. `field`
prints values of a plan, one a line, then a line `.`, so an empty last
value is read as one; `lines` the items of a list and `records` the
scored records, one a line, each after a `+`, then a line `.`: a list
the shell reads is whole, or it is not read. `unscored` names the
repeats made and not scored (a manifest and no record), which compare.py
counts among the runs of the arm.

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
import json, os, re, shutil, string, sys, tempfile, time, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compare  # noqa: E402
import manifest  # noqa: E402
import setscore  # noqa: E402

Refused = manifest.Refused
# What a layer after discovery writes: not part of a scan stopped after discovery.
EMPTIED = ("clusters.jsonl", "reproducers.jsonl", "patches.jsonl", "events.jsonl")
LEFT_OUT = ("reports.jsonl", "semantics.json", "test_conventions.json", "guidelines.json", "guidance.txt")
REWRITTEN = ("run.json", "candidates.jsonl", "artifacts.jsonl", "artifacts", "clone.json")
# The records the store writes through discovery: anything else copied is named.
KNOWN = ("inventory.json", "functions.jsonl", "types.jsonl", "typedefs.jsonl", "call_edges.jsonl", "objects.jsonl", "subsystems.jsonl", "units.jsonl",
         "function_units.jsonl", "edges.jsonl", "api_roles.json", "project_rules.json", "fix_patterns.json")
CONFIRM_TOKENS = 5_000_000
# What the agents note when the scan's token budget, the model, the layer's
# deadline or the operator stopped them: the scoreboard's words.
SCAN_BUDGET_NOTE = setscore.SCAN_BUDGET_NOTE
UNAVAILABLE_NOTE = setscore.UNAVAILABLE_NOTE
# A scan whose record says Running and whose events are older than this, with no process resuming it, is taken as stopped.
STALE_SECS = 3600
# One rule for each of what a refusal is, what a cut-short attempt is,
# what an accepted patch is and how a scan's clusters ended: the
# scoreboard's (setscore.py), so a staged run and a scan are read alike.
was_refused = setscore.was_refused
reproduced = setscore.reproduced
cut_short = setscore.was_interrupted
budget_stopped = setscore.budget_stopped
stopped_early = setscore.stopped_early
patch_cut_short = setscore.patch_cut_short
outcomes = setscore.outcomes
unfinished = setscore.unfinished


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
    run's intake takes there (stored clusters that share a member are
    one: an earlier version's resume clustered again what it had not
    tried and kept the old clusters beside the copies), and each such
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


def capped(est, cap, spent):
    """What the scan's token cap leaves a repeat, said when it would
    likely stop one: the clone's ledger starts at the base's discovery,
    as a scan run straight through does, and a repeat the cap stopped is
    not scored. None when the cap leaves room, or there is none."""
    if not cap:
        return None
    left = cap - spent
    if left <= 0:
        return "pipeline.max_tokens_per_scan (%.1f M fresh tokens) is spent by the base's discovery alone (%.1f M)" % (cap / 1e6, spent / 1e6)
    if est is not None and est["per_repeat_fresh_tokens"] > left:
        return ("a repeat is estimated at %.1f M fresh tokens, and pipeline.max_tokens_per_scan (%.1f M) leaves %.1f M after the base's discovery (%.1f M):"
                " the cap will likely stop the run, and a repeat it stops is not scored; raise the cap in the configuration given or lower"
                " reproduction.max_clusters" % (est["per_repeat_fresh_tokens"] / 1e6, cap / 1e6, left / 1e6, spent / 1e6))
    return None


# --- who else is running on the base's data


def resumed_now(scan_id):
    """Whether a process is running a resume of the scan (`--resume ID`
    among its arguments), or None where `ps` cannot say. Wide output
    (-ww): a command line is not cut to a width."""
    out = manifest.answer(["ps", "-A", "-ww", "-o", "args="])
    if out is None:
        return None
    resume = re.compile(r"(?:^|\s)--resume(?:\s+|=)%s(?:\s|$)" % re.escape(scan_id))
    return any(resume.search(line) for line in out.splitlines())


def running(scan_dir):
    """Whether a scan is being run: its record says Running, and a process
    resumes it, `ps` cannot say, or its events were written within the
    hour (a scan started fresh names no id on its command line). A record
    left Running by a process that died is not; a scan stopped by a
    signal records Cancelled."""
    path = os.path.join(scan_dir, "run.json")
    try:
        run = manifest.load_json(path)
    except (OSError, ValueError):
        return False
    if run.get("status") != "Running":
        return False
    if resumed_now(str(run.get("id") or os.path.basename(scan_dir))) is not False:
        return True
    try:
        return time.time() - os.path.getmtime(os.path.join(scan_dir, "events.jsonl")) < STALE_SECS
    except OSError:
        return False


def tree_of(scan_dir):
    """The tree a stored scan is of: its record's scope root, or None."""
    try:
        return str((manifest.load_json(os.path.join(scan_dir, "run.json")).get("scope") or {}).get("root") or "") or None
    except (OSError, ValueError):
        return None


def same_tree(a, b):
    """Whether two scans' trees share a build profile and its images: the
    same checkout, or one of the same name (the profile is found by it)."""
    if not a or not b:
        return False
    return os.path.realpath(a) == os.path.realpath(b) or os.path.basename(a.rstrip("/")) == os.path.basename(b.rstrip("/"))


def alone(base, base_id, scans, but_label=None):
    """Refused while the base, a clone of it or any other scan of its tree
    in the data directory is being run: they share the data directory's
    build profile, sanitizer images and caches, and a run with another
    binary or other flags rebuilds the images under the same names. The
    clones of `but_label` are this run's own, run one after another by
    it, and are not looked at."""
    why = "the repeats share its build profile, sanitizer images and the patch layer's caches; start the staged run once it has ended"
    if running(base):
        raise Refused("scan %s, the base, is being run: %s" % (base_id, why))
    tree = tree_of(base)
    for sid in sorted(os.listdir(scans)):
        other = os.path.join(scans, sid)
        if sid == base_id or not os.path.isdir(other) or not running(other):
            continue
        mark = os.path.join(other, "clone.json")
        made = None
        if os.path.isfile(mark):
            try:
                made = manifest.load_json(mark)
            except (OSError, ValueError):
                made = None
        if made and made.get("base") == base_id:
            if but_label is None or made.get("label") != but_label:
                raise Refused("scan %s, a clone of the base (label %s), is being run: %s" % (sid, made.get("label"), why))
        elif same_tree(tree_of(other), tree):
            raise Refused("scan %s, another scan of the base's tree, is being run: %s" % (sid, why))


def tree_as_set(tree, commit, set_id, data):
    """Refused unless the tree is at the set's commit with nothing beyond
    it: no change, no file git does not track, and none it ignores (a
    configure or a build run in the tree, which the sandbox would copy
    into every container), the data directory aside."""
    ok, head = manifest.git(tree, "rev-parse", "HEAD")
    if not ok or head.decode().strip() != commit:
        raise Refused("the base's tree %s is not at %s's commit %s" % (tree, set_id, str(commit)[:10]))
    changes = manifest.tree_changes(tree, data)
    if changes:
        raise Refused("the base's tree %s differs from %s's commit: %s%s" % (tree, set_id, changes[0], " (and %d more)" % (len(changes) - 1) if len(changes) > 1 else ""))


# What the inventory layer reads as C or C++ (`ngnomes_core::scope`:
# SOURCE_EXTENSIONS, HEADER_EXTENSIONS, `source_extension`) and the hidden
# directories it walks all the same (`HIDDEN_ALLOWLIST`). A test reads
# both lists back from the Rust, so they cannot drift apart.
SOURCE_EXTENSIONS = ("c", "cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx", "h++", "inl", "ipp", "tcc")
HEADER_EXTENSIONS = ("h", "hh", "hpp", "hxx", "h++", "inl")
HIDDEN_WALKED = (".github", ".gitlab", ".circleci", ".buildkite", ".woodpecker")
# The ignore files the walk reads in each directory from the root of the
# checkout down, as git reads its per-directory files, and in none above
# that root (`parents(false)`, walked from the checkout's root): the
# `ignore` crate's `.ignore` (on unless the walk turns it off) and
# `.gitignore` (`git_ignore(true)`), without `.git/info/exclude`
# (`git_exclude(false)`) or the user's excludes file (`git_global(false)`).
WALK_IGNORE_FILES = (".gitignore", ".ignore")


def source_extension(path):
    """The extension a file is read by as C or C++, as the inventory reads
    it: its own, or a header template's (`name.h.in`, `name.hin`)."""
    name = path.rsplit("/", 1)[-1].lower()
    if "." not in name:
        return None
    stem, own = name.rsplit(".", 1)
    if own == "hin":
        return "h"
    if own == "in":
        inner = stem.rsplit(".", 1)[1] if "." in stem else None
        return inner if inner in HEADER_EXTENSIONS else None
    return own if own in SOURCE_EXTENSIONS else None


def tree_sources(tree):
    """The sources a scan of the whole tree takes from a checkout, as the
    inventory layer walks it: each file git tracks there that the
    checkout's own ignore files do not cover, under no hidden directory
    but the CI ones, read as C or C++. The walk reads the `.gitignore` and
    the `.ignore` of each directory from the checkout's root down
    (`WALK_IGNORE_FILES`), as git reads its per-directory files: for a
    tree that is a subdirectory of the checkout, those of the directories
    above it up to that root too, and none above the root. It reads
    neither `.git/info/exclude` nor the user's excludes file, so neither
    is read here. Two things the walk also follows are not: a `.ignore`
    rule that takes back a file a `.gitignore` covers, and a tree the walk
    does not get down to from the checkout's root (the checkout's rules
    leave it out, or a directory on the way cannot be listed), which it
    takes by the tree's own rules alone. A base on a checkout either bears
    on is refused, never taken for a scan of the whole tree.
    `tree_as_set` has shown the checkout holds its commit and nothing
    beyond it. None where git cannot list it."""
    ok, tracked = manifest.git(tree, "ls-files", "-z", "--cached")
    if not ok:
        return None
    left_out = set()
    for name in WALK_IGNORE_FILES:
        ok, ignored = manifest.git(tree, "ls-files", "-z", "--cached", "--ignored", "--exclude-per-directory=" + name)
        if not ok:
            return None
        left_out |= {n.decode("utf-8", "surrogateescape") for n in ignored.split(b"\0") if n}
    every = []
    for name in (n.decode("utf-8", "surrogateescape") for n in tracked.split(b"\0") if n):
        hidden = any(part.startswith(".") and part not in HIDDEN_WALKED for part in name.split("/"))
        if name not in left_out and not hidden and source_extension(name):
            every.append(name)
    return sorted(set(every))


def targets_of(base, run, st, tree):
    """The paths the base's discovery was given, which a resume must be
    given again (it takes its scope from its command line): the set's
    files when the base's inventory holds exactly those, or none for a
    base of the whole tree, whose inventory holds every source of the
    tree as a scan of the whole tree takes them (`tree_sources`), and
    nothing else. The
    record's scope decides nothing: a resume given no paths writes "the
    whole tree" over it, so a scan of five files resumed so reads as one
    of the whole tree. Said with where they were read from. Any other
    base was made of other files than the set's (a set of another sets
    file under the same id, a scan given other paths, a scan of more of
    the set's tree than the set): seeded and scored as this set it would
    measure another scan, and it is refused."""
    path = os.path.join(base, "inventory.json")
    sources = sorted(set((manifest.load_json(path) if os.path.exists(path) else {}).get("sources") or []))
    files = [str(f) for f in st.get("files") or []]
    if files and sorted(set(files)) == sources:
        return files, "the set's files, which the base's inventory holds"
    missing = sorted(set(files) - set(sources))
    every = tree_sources(tree)
    unread = sorted(set(every or []) - set(sources))
    foreign = sorted(set(sources) - set(every or []))
    if sources and not missing and every and not unread and not foreign:
        return [], "none: the base's inventory holds every source of the tree, as a scan of the whole tree takes them"
    kind = (run.get("scope") or {}).get("kind")
    named = [str(p) for p in ((kind.get("Targeted") or {}).get("paths") or [])] if isinstance(kind, dict) else []
    if missing:
        why = "its inventory lacks %s" % ", ".join(missing[:5])
    elif every is not None and foreign:
        why = "its inventory holds %s, which is no source of the tree at the set's commit: it was made of another tree" % ", ".join(foreign[:3])
    elif named:
        why = "it was given %s" % ", ".join(named[:5])
    elif every is None:
        why = "its inventory holds %d other source(s), and git could not list the tree's to tell whether it is a scan of the whole tree" % len(set(sources) - set(files))
    else:
        why = "its inventory holds %d other source(s) and not every source of the tree (%s%s), so it is no scan of the whole tree%s" % (
            len(set(sources) - set(files)), ", ".join(unread[:3]), " and %d more" % (len(unread) - 3) if len(unread) > 3 else "",
            ", whatever its record says: a resume given no paths writes the whole tree over a record" if kind == "Full" else "")
    raise Refused("the base was not made of set %s's files: %s. Make the base of the set's files (setbench.sh with the same sets file), or give "
                  "the sets file it was made of" % (st.get("id"), why))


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
    tree_as_set(tree, st.get("commit"), set_id, data)
    targets, whence = targets_of(base, run, st, tree)
    src = os.path.join(os.path.abspath(work), "src", st["project"])
    if not os.path.isdir(os.path.join(src, ".git")):
        raise Refused("no clone of %s at %s" % (st["project"], src))
    # Each value is read by the shell as one line.
    if any("\n" in str(v) for v in [tree, src, data, os.path.abspath(work)] + targets):
        raise Refused("a path of the run holds a line break")
    base_id = uuid.UUID(str(run.get("id")))
    alone(base, str(base_id), scans)

    # The repeats, and whether this label was run before.
    results = os.path.join(os.path.abspath(work), "results")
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
        print("resumed as a scan of %s (%s)" % (" ".join(targets) or "the whole tree", whence))
        print(told(est, repeats, with_patch), flush=True)
        if compare.least_p(repeats, repeats) > compare.LEVEL:
            print("note: against an arm of as many, %d repeat(s) cannot show a difference at compare.py's default level %g (the smallest p is %.3f); 4 can" % (
                repeats, compare.LEVEL, compare.least_p(repeats, repeats)))
        spent = manifest.tokens_of(stages)
        fresh = spent["prompt_tokens"] - spent["cached_tokens"] + spent["completion_tokens"]
        cap = int((effective.get("pipeline") or {}).get("max_tokens_per_scan") or 0)
        bound = capped(est, cap, fresh)
        if bound and cap - fresh <= 0:
            raise Refused(bound)
        if bound:
            print("warning: " + bound, flush=True)
        given_limit = os.environ.get("NGNOMES_STAGE_CONFIRM_TOKENS")
        try:
            limit = int(given_limit) if given_limit else CONFIRM_TOKENS
        except ValueError:
            raise Refused("NGNOMES_STAGE_CONFIRM_TOKENS is a number of tokens, written in digits (5000000), not %r" % given_limit)
        why = ["no estimate"] if est is None else ["past the threshold"] if est["per_repeat_tokens"] * repeats > limit else []
        why += ["the cap will likely stop a repeat"] if bound else []
        if why and not yes:
            raise Refused("%s: pass --yes to run it (NGNOMES_STAGE_CONFIRM_TOKENS sets the threshold, now %d tokens)" % (", and ".join(why), limit))
    except BaseException:
        os.remove(aside)
        raise
    rcfg, pcfg = effective.get("reproduction") or {}, effective.get("patch") or {}
    # A pending plan: the configuration stays aside and the earlier run's
    # repeats stay where they are until `commit`, which the shell calls
    # only once the gate on the measurement code has let the run start.
    record = {"label": label, "base": base, "base_id": str(base_id), "data": data, "set": set_id, "commit": st.get("commit"), "file": os.path.abspath(sets_file),
              "tree": tree, "src": src, "runcfg": runcfg, "functions": functions, "seed": seed, "layers": layers, "kept": len(stages), "replace": bool(replace),
              "targets": targets, "targets_option": json.dumps(targets), "base_tokens": spent, "max_clusters": rcfg.get("max_clusters"),
              "patch_max_clusters": pcfg.get("max_clusters"), "estimate": est, "repeats": repeat, "pending": {"runcfg": aside, "stale": stale}}
    try:
        manifest.write_json(out, record)
    except BaseException:
        os.remove(aside)
        raise


def commit(pending, out):
    """A pending plan made the run's: its configuration moved into place,
    the repeats of the label's earlier run beyond those made now removed,
    and the plan written as `out`."""
    p = manifest.load_json(pending)
    held = p.pop("pending", None)
    if not held:
        raise Refused("%s is not a pending plan (stagebench.py plan)" % pending)
    os.replace(held["runcfg"], p["runcfg"])
    for stem in held.get("stale") or []:
        for ext in (".json", ".manifest.json", ".log", ".report.txt"):
            if os.path.exists(stem + ext):
                os.remove(stem + ext)
        print("removed: %s, a repeat of the label's earlier run beyond the %d made now" % (stem + ".json", len(p["repeats"])))
    manifest.write_json(out, p)
    if os.path.abspath(pending) != os.path.abspath(out):
        os.remove(pending)


def discard(pending):
    """A pending plan the run will not take: its configuration and itself
    removed, and nothing of an earlier run of the label touched."""
    try:
        p = manifest.load_json(pending)
    except (OSError, ValueError):
        return
    aside = (p.get("pending") or {}).get("runcfg")
    for path in (aside, pending):
        if path and os.path.exists(path):
            os.remove(path)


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
    # Before each repeat: what was alone when the run was planned may not be now.
    alone(base, base_id, scans, but_label=label)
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


def matched(r):
    """A reproducer the scoreboard counts: its run matched the prediction (setscore's rule)."""
    return bool(r.get("expected_matched")) and not r.get("non_viable")


def accepted(patch):
    """The patch layer accepted the patch (PatchValidation::is_accepted, as setscore.py reads it)."""
    return setscore.accepted(patch.get("validation"))


def outcomes_of(p, i):
    """How repeat I's clusters ended (setscore.outcomes), with the run's own
    limits: the clone started with no cluster, so every record is the run's."""
    rep = p["repeats"][str(i)]
    return outcomes(rep["dir"], p.get("max_clusters"), "patch" in p["layers"], p.get("patch_max_clusters"))


def ran(p, i):
    """`Completed` only when the repeat is a measurement: every layer it
    was to run succeeded and did not skip (setscore.ended), and every
    cluster it was to do was tried to the end. A cluster cut short, stopped
    before it concluded or never tried would read as tried and not
    reproduced, and compare.py would credit the factor with clusters that
    never ran."""
    rep = p["repeats"][str(i)]
    for layer in p["layers"]:
        how = setscore.ended(rep["dir"], layer)
        if how != "Completed":
            return how
    left = unfinished(outcomes_of(p, i))
    return "Completed, but %s" % left if left else "Completed"


def spent_by(stages):
    tok = manifest.tokens_of(stages)
    return {"tokens": tok["prompt_tokens"] + tok["completion_tokens"], "fresh_tokens": tok["prompt_tokens"] - tok["cached_tokens"] + tok["completion_tokens"],
            "hours": round(sum(max(0, int(s.get("finished_at") or 0) - int(s.get("started_at") or 0)) for s in stages) / 3600.0, 2)}


def annotate(p, i):
    """Repeat I's record gets `total.staged`: what the staged layers spent
    (the record's own `total.tokens` holds the base's discovery as well,
    which `base_tokens` says), and how its clusters ended."""
    rep = p["repeats"][str(i)]
    run = manifest.load_json(os.path.join(rep["dir"], "run.json"))
    stages = (run.get("stages") or [])[p["kept"]:]
    o = outcomes_of(p, i)
    left = unfinished(o)
    rec = manifest.load_json(rep["record"])
    staged = {"base": p["base_id"], "layers": [s.get("stage") for s in stages], "seed": p["seed"], "functions": len(p["functions"]),
              "targets": p.get("targets") or []}
    staged.update(spent_by(stages))
    base = p.get("base_tokens") or {}
    staged["base_tokens"] = {"tokens": int(base.get("prompt_tokens") or 0) + int(base.get("completion_tokens") or 0),
                             "fresh_tokens": int(base.get("prompt_tokens") or 0) - int(base.get("cached_tokens") or 0) + int(base.get("completion_tokens") or 0)}
    staged.update({"clusters": o["clusters"], "clusters_to_do": o["to_do"], "clusters_tried": o["tried"], "beyond_max_clusters": o["beyond_max_clusters"],
                   "clusters_reproduced": len(o["reproduced"]), "clusters_refused": len(o["refused"]), "complete": not left, "incomplete": left or None})
    if "patch_to_do" in o:
        staged["clusters_to_patch"] = o["patch_to_do"]
    rec["total"]["staged"] = staged
    manifest.write_json(rep["record"], rec)


def scored(p):
    """The records of the repeats that were scored, in order."""
    return [rep["record"] for _, rep in sorted(p["repeats"].items(), key=lambda kv: int(kv[0])) if os.path.exists(rep["record"])]


def unscored(p):
    """The manifests of the repeats that were made and not scored, in
    order: a repeat whose run started (its manifest was made) and that has
    no record. compare.py reads them as runs of the arm."""
    return [rep["manifest"] for _, rep in sorted(p["repeats"].items(), key=lambda kv: int(kv[0]))
            if os.path.exists(rep["manifest"]) and not os.path.exists(rep["record"])]


def summary(p, out=sys.stdout):
    """What the staged layers spent and how their clusters ended, per
    scored repeat: the scoreboard's own tokens count the base's
    discovery once in every repeat."""
    w = out.write
    rows = []
    for path in scored(p):
        staged = (manifest.load_json(path).get("total") or {}).get("staged") or {}
        rows.append((os.path.basename(path), staged))
    if not rows:
        return
    base = rows[0][1].get("base_tokens") or {}
    w("the scoreboard's tokens count the base's discovery (%.1f M tokens, %.1f M fresh) once in each repeat; the staged layers alone:\n" % (
        (base.get("tokens") or 0) / 1e6, (base.get("fresh_tokens") or 0) / 1e6))
    for name, s in rows:
        w("  %-28s %7.1f M tokens (%.1f M fresh) in %.1f h; clusters: %s to do, %s tried, %s reproduced, %s refused%s\n" % (
            name, (s.get("tokens") or 0) / 1e6, (s.get("fresh_tokens") or 0) / 1e6, s.get("hours") or 0, s.get("clusters_to_do", "?"), s.get("clusters_tried", "?"),
            s.get("clusters_reproduced", "?"), s.get("clusters_refused", "?"), ", %d beyond reproduction.max_clusters" % s["beyond_max_clusters"] if s.get("beyond_max_clusters") else ""))
    n = len(rows)
    w("  %-28s %7.1f M tokens (%.1f M fresh) in %.1f h a repeat\n" % (
        "mean", sum((s.get("tokens") or 0) for _, s in rows) / 1e6 / n, sum((s.get("fresh_tokens") or 0) for _, s in rows) / 1e6 / n,
        sum((s.get("hours") or 0) for _, s in rows) / n))


def field(p, path):
    value = p
    for part in path.split("."):
        value = value[part] if isinstance(value, dict) else value[int(part)]
    text = " ".join(str(v) for v in value) if isinstance(value, list) else ("" if value is None else str(value))
    if "\n" in text:
        raise Refused("the plan's %s holds a line break" % path)
    return text


def lines(p, path):
    value = p
    for part in path.split("."):
        value = value[part] if isinstance(value, dict) else value[int(part)]
    items = [str(v) for v in (value if isinstance(value, list) else [value])]
    if any("\n" in v for v in items):
        raise Refused("the plan's %s holds a line break" % path)
    return items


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
        elif mode == "commit" and len(rest) == 2:
            commit(rest[0], rest[1])
        elif mode == "discard" and len(rest) == 1:
            discard(rest[0])
        elif mode in ("clone", "ran", "annotate") and len(rest) == 2:
            p, i = manifest.load_json(rest[0]), int(rest[1])
            if mode == "clone":
                rep = p["repeats"][str(i)]
                # Hours into a run the tree may have been made again (setbench.sh does, for a set it starts) or changed by hand.
                if p.get("commit"):
                    tree_as_set(p["tree"], p["commit"], p["set"], p["data"])
                for name in clone(p["base"], p["data"], rep["id"], p["label"], i, p["replace"]):
                    print("copied from the base, not a record the store is known to write through discovery: %s" % name)
            elif mode == "ran":
                print(ran(p, i))
            else:
                annotate(p, i)
        elif mode == "field" and len(rest) >= 2:
            p = manifest.load_json(rest[0])
            # Every value first, then the line that ends them: a value that cannot be read prints nothing.
            values = [field(p, path) for path in rest[1:]]
            print("\n".join(values + ["."]))
        elif mode == "lines" and len(rest) == 2:
            print("".join("+%s\n" % item for item in lines(manifest.load_json(rest[0]), rest[1])) + ".")
        elif mode == "records" and len(rest) == 1:
            paths = scored(manifest.load_json(rest[0]))
            if any("\n" in path for path in paths):
                raise Refused("a record's path holds a line break")
            print("".join("+%s\n" % path for path in paths) + ".")
        elif mode == "summary" and len(rest) == 1:
            summary(manifest.load_json(rest[0]))
        elif mode == "unscored" and len(rest) == 1:
            left = unscored(manifest.load_json(rest[0]))
            if left:
                print("made and not scored: %s (compare.py counts each among the runs of the arm, and refuses the arm unless --partial)" % " ".join(left))
        else:
            sys.exit(usage)
    except Refused as e:
        sys.stderr.write("stagebench: %s\n" % e)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
