#!/usr/bin/env python3
"""Bench cases written by code from fixing commits.

Two ways in, one way a case is made:

  casegen.py self REPO N OUT RULES_JSON
      recent small fixing commits of a checkout, one of each kind of
      defect a commit message can name in turn (scripts/selfbench.sh)

  casegen.py known RECORDS.json OUT SRC_DIR RULES_JSON
      commits that published records name as the fix of a known defect
      (scripts/cvebench.sh): each record gives a repository and one or
      more fixing commits

  casegen.py sets CASES.json OUT SRC_DIR OPTIONS_JSON
      scan sets from a case file (scripts/setbench.sh --generate): per
      project, a commit at which several of its cases' defects are in
      the tree together, and the files that hold them. A scan of such a
      set is told the files and nothing else. Each set is `dev` or
      `held-out` per layer (`splits`): OPTIONS_JSON's `dev` names the
      projects that are dev data for every layer, its `dev_by_layer`
      ({"discovery": […], "reproduction": […], "patch": […]}) those
      of one, patch following reproduction unless named; a file
      written again keeps the projects it held as dev data. A set's id
      is its project and commit; where a sets file OPTIONS_JSON's
      `unique_against` names holds a set of that id with other files, or
      the file being written holds one of that id already (a second set
      of one tree, per_project above one), a hash of this one's files is
      added, so an id names one list of files in every file and one set
      in each. Records that name the same fixing commits
      are one case (`one_per_fix`)

  casegen.py control SETS.json SET_ID SRC_DIR TREE_DIR OUT.json
      puts the fixes of a set into a checkout of its commit: the tree a
      scan should find none of the set's defects in. OUT.json says which
      fixes are in it

  casegen.py fixed SETS.json SET_ID SRC_DIR OUT.json
      each fix of a set as file contents, before and after, for the
      check that runs a scan's reproducers with the fix in

  casegen.py bench-cases CASES.json IDS SPLIT SETS.json
      the cases scripts/bench.sh runs: those IDS names (comma-separated;
      all when empty), and with SPLIT (dev or held-out) those whose
      project SETS.json gives that split for discovery

A case says where a defect was, not what it was: `file` is the product
source the fix changed most (a program's `main` the fix only adds to, a
test it adds and the call that runs it, counts only where the fix changes
no other code: `drives_only`), `function` the functions that hold a line
the fix changed and that exist before it, `strict` a pattern of the
identifiers of the code the fix changed (no word of a comment, of a
preprocessor directive or of a number: `code_lines`) that are rare in
that file. Nobody picks the
cases and nobody reviews them, so a result is read across many cases and
graded against each fix's diff, never case by case. Nothing here knows
any project.

Which function holds a changed line is decided the way the fix-history
pass decides it: both sides of the file are parsed and a line belongs to
the function whose lines hold it. The words after `--` on the command
line start the program that answers that question (the `fix_functions`
example of ngnomes-discovery). A hunk header is no substitute: git
prints there the definition above the hunk, which is the previous
function whenever a change begins at a function's first lines.
"""
import functools, json, os, re, subprocess, sys

SOURCES = ["*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp"]
KEYWORDS = set("""auto break case char const continue default do double else enum extern float for goto if inline int long
register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while bool true false
NULL nullptr size_t ssize_t uint8_t uint16_t uint32_t uint64_t int8_t int16_t int32_t int64_t""".split())
# Directories whose sources are not the product: by what they are, in any project.
# How many functions a case from a record may name, over up to three files.
MAX_SPREAD = 12
NOT_PRODUCT = {"test", "tests", "testing", "example", "examples", "doc", "docs", "fuzz", "fuzzing", "bench", "benchmark", "benchmarks", "contrib", "tools", "scripts"}


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True).stdout.decode("utf-8", "replace")


def hunk_function(header):
    rest = header.split("@@", 2)[2] if header.count("@@") >= 2 else ""
    if "(" not in rest:
        return None
    before = rest.split("(")[0]
    m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", before)
    if not m:
        return None
    # A word in capitals with nothing before it is a macro that stamps
    # the name out; with a type before it, it is a function whose name
    # is written in capitals.
    if re.search(r"[a-z]", m.group(1)) or re.search(r"[A-Za-z_]", before[: m.start()]):
        return m.group(1)
    return None


def product(path):
    parts = [p.lower() for p in path.split("/")]
    base = parts[-1]
    a_test = base.startswith(("test", "tst-", "tst_")) or "_test" in base or "test_" in base or "fuzz" in base
    return path.endswith((".c", ".cc", ".cpp", ".cxx")) and not a_test and not (set(parts[:-1]) & NOT_PRODUCT)


def drives_only(f):
    """Whether a fix's change to a file is a program's entry point being
    given more to run: every line it changes there is one it adds, and the
    one function those lines are in that exists before the fix is `main`.
    A test the fix adds beside its change, and the call that runs it, is
    that; the defect was in the code the fix changed, not in the driver."""
    return not f["removed"] and list(f["functions"]) == ["main"]


# The words of a preprocessor directive, and what an inclusion names: no identifier of the code.
DIRECTIVE = re.compile(r"^\s*#\s*\w*")
INCLUDED = re.compile(r"<[^>\n]*>")
LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')


def code_lines(text, directives=None):
    """A source's lines as code alone, numbered from 1 (index 0 is empty):
    comments blanked, a block comment across every line it spans, the
    contents of string and character literals blanked, and a preprocessor
    directive's own word, what an inclusion names and `defined` left out,
    so that what is read of a line is its identifiers and operators. With
    `directives` (a dict), the word of each directive line goes into it
    under the line's number."""
    out, in_comment = [""], False
    for line in (text or "").split("\n"):
        code, i = [], 0
        while i < len(line):
            if in_comment:
                end = line.find("*/", i)
                if end < 0:
                    i = len(line)
                    break
                in_comment, i = False, end + 2
                code.append(" ")
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                in_comment, i = True, i + 2
                continue
            m = LITERAL.match(line, i)
            if m:
                code.append(m.group(0)[0] * 2)
                i = m.end()
                continue
            code.append(line[i])
            i += 1
        s = "".join(code)
        if DIRECTIVE.match(s):
            if directives is not None:
                directives[len(out)] = DIRECTIVE.match(s).group(0).strip().lstrip("#").strip()
            s = INCLUDED.sub(" ", DIRECTIVE.sub(" ", s, count=1))
            s = re.sub(r"\bdefined\b", " ", s)
        out.append(s)
    return out


# An identifier, not the tail of a number (`0x570091d`, `10ULL`).
WORD = re.compile(r"(?<![\w])[A-Za-z_]\w*")


HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class Functions:
    """The program that says which functions hold the changed lines of a
    file: started once, asked once per changed file."""

    def __init__(self, command):
        self.command, self.child = command, None

    def of(self, path, old, new, removed, added):
        """(placed, [{"name", "lines", "before", "after"}, …]), most changed first."""
        if self.child is None:
            self.child = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
        self.child.stdin.write(json.dumps({"file": path, "old": old, "new": new, "removed": removed, "added": added}) + "\n")
        self.child.stdin.flush()
        line = self.child.stdout.readline()
        if not line:
            sys.exit("the program that places changed lines in functions ended: %s" % " ".join(self.command))
        answer = json.loads(line)
        return answer.get("placed", False), answer.get("functions", [])

    def family(self, cwe):
        """The family the harness files a CWE id under, or None."""
        if self.child is None:
            self.of("x.c", "", "", [], [])
        self.child.stdin.write(json.dumps({"cwe": cwe}) + "\n")
        self.child.stdin.flush()
        return json.loads(self.child.stdout.readline() or "{}").get("family")


def diff_lines(text):
    """Per file of a unified diff: the lines it removes, numbered in the
    file before, the lines it adds, numbered in the file after, their
    text, the line before each hunk that only adds (`inserted`), the hunk
    headers as (old start, old count, new start, new count) and what they
    name. A line is a line of a hunk while the counts of its header are
    not used up, so a removed line that begins with `-- ` is a removed
    line. A file the diff deletes is marked `deleted`."""
    files, cur, old = {}, None, ""
    old_no = new_no = old_left = new_left = 0
    fresh = lambda deleted: {"removed": [], "added": [], "inserted": [], "lines": [], "headers": [], "hunks": [], "deleted": deleted}
    for line in text.split("\n"):
        first = line[:1]
        if (old_left or new_left) and first in ("", " ", "-", "+", "\\"):
            if first == "-":
                if cur is not None:
                    cur["removed"].append(old_no)
                    cur["lines"].append(line[1:])
                old_no, old_left = old_no + 1, max(old_left - 1, 0)
            elif first == "+":
                if cur is not None:
                    cur["added"].append(new_no)
                    cur["lines"].append(line[1:])
                new_no, new_left = new_no + 1, max(new_left - 1, 0)
            elif first != "\\":
                old_no, old_left, new_no, new_left = old_no + 1, max(old_left - 1, 0), new_no + 1, max(new_left - 1, 0)
            continue
        old_left = new_left = 0
        if line.startswith("diff --git "):
            cur = None
        elif line.startswith("--- "):
            old = line[4:].strip()
        elif line.startswith("+++ b/"):
            cur = files.setdefault(line[6:].strip(), fresh(False))
        elif line.startswith("+++ "):
            # `+++ /dev/null`: the file is gone after the commit.
            cur = files.setdefault(old[2:], fresh(True)) if old.startswith("a/") else None
        elif line.startswith("@@"):
            m = HUNK.match(line)
            if m:
                old_no, new_no = int(m.group(1)), int(m.group(3))
                old_left = int(m.group(2)) if m.group(2) is not None else 1
                new_left = int(m.group(4)) if m.group(4) is not None else 1
                if cur is not None:
                    cur["hunks"].append((old_no, old_left, new_no, new_left))
                if old_left == 0 and cur is not None:
                    # A hunk that only adds: `-a,0` is the line it follows.
                    cur["inserted"].append(old_no)
            fn = hunk_function(line)
            if cur is not None and fn and fn not in cur["headers"]:
                cur["headers"].append(fn)
    return files


def placed_functions(functions, path, old, new, f):
    """The functions of a file that hold a line the diff changed and that
    exist on the side before it, most changed first, each with its lines
    on that side. A function the change adds is not where a defect was.
    Where the lines cannot be placed, the hunk headers' names stand."""
    placed, found = functions.of(path, old, new, f["removed"], f["added"])
    if not placed:
        return [{"name": name, "lines": 0, "before": None, "after": None} for name in f["headers"]]
    return [fn for fn in found if fn.get("before")]


def changed(repo, sha, functions):
    """Per changed source file of a commit: lines changed, the functions
    that hold them, the changed code. A file the commit deletes is
    marked `deleted` and names no function."""
    files = diff_lines(git(repo, "show", "--format=", "-U0", sha, "--", *SOURCES))
    for path, f in files.items():
        f["changed"] = len(f["removed"]) + len(f["added"])
        f["functions"] = []
        if f["deleted"]:
            f["lines"] = []
            continue
        # The changed lines as code, read in the whole file on each side: a
        # line inside a block comment is no code wherever the comment opened.
        old, new = git(repo, "show", "%s^:%s" % (sha, path)), git(repo, "show", "%s:%s" % (sha, path))
        before, after = code_lines(old), code_lines(new)
        f["lines"] = [before[n] for n in f["removed"] if n < len(before)] + [after[n] for n in f["added"] if n < len(after)]
        if product(path):
            f["functions"] = [fn["name"] for fn in placed_functions(functions, path, old, new, f)]
    return files


def rare_identifiers(repo, sha, path, lines, functions):
    """Identifiers the fix changed that are rare in the file it changed:
    of its code alone (`code_lines`: no comment, no preprocessor word, no
    tail of a number)."""
    before = git(repo, "show", "%s^:%s" % (sha, path)).splitlines()
    idents = []
    for ident in (w for w in WORD.findall("\n".join(lines)) if len(w) >= 4):
        if ident in KEYWORDS or ident in idents or ident in functions:
            continue
        word = re.compile(r"\b%s\b" % re.escape(ident))
        if sum(1 for l in before if word.search(l)) <= 3:
            idents.append(ident)
    return idents


def changed_by(repo, shas, functions):
    """`changed` over the commits of one fix, in the order they were
    written: per file, the lines changed in all of them, the functions
    that hold them (each once, in the order the commits met them) and the
    changed code, with the first commit that changed the file (`first`). A
    file one of them deletes is marked `deleted`."""
    out = {}
    for sha in shas:
        for path, f in changed(repo, sha, functions).items():
            m = out.setdefault(path, {"changed": 0, "functions": [], "lines": [], "removed": [], "deleted": False, "first": sha})
            m["changed"] += f["changed"]
            m["lines"] += f["lines"]
            m["removed"] += [(sha, n) for n in f["removed"]]
            m["functions"] += [fn for fn in f["functions"] if fn not in m["functions"]]
            m["deleted"] = m["deleted"] or f["deleted"]
    return out


def case_from(repo, sha, functions, max_changed=None, spread=False):
    """The case a fixing commit makes, or the reason it makes none; `sha`
    may be the commits of one fix, in the order they were written, which
    are read as one change (`changed_by`): a record that names several
    may hold the defect's change in any of them, and the first written
    need not be the one.

    A case from a project's recent history names the one file the fix
    changed most. A fix named by a record may mend the defect in one
    file and follow the change through others, and the file with the
    most changed lines need not be where the defect was: with `spread`
    the case names up to three product files and the functions the fix
    touched in each."""
    shas = [sha] if isinstance(sha, str) else list(sha)
    one = [s for s in shas if len(git(repo, "rev-list", "--parents", "-n", "1", s).split()) == 2]
    if not one:
        return None, "not a commit with one parent"
    sha = one[0]
    files = changed_by(repo, one, functions)
    gone = {path: f for path, f in files.items() if f["deleted"]}
    files = {path: f for path, f in files.items() if not f["deleted"]}
    total = sum(f["changed"] for f in files.values())
    if total == 0:
        return None, "removes %s" % ", ".join(sorted(gone)) if gone else "changes no source"
    if max_changed is not None and total > max_changed:
        return None, "changes %d lines" % total
    # A commit that changes only comments fixes no defect.
    if not any(l.strip() for f in files.values() for l in f["lines"]):
        return None, "changes comments only"
    candidates = sorted(((f["changed"], path) for path, f in files.items() if product(path) and f["functions"]), reverse=True)
    if not candidates:
        return None, "changes no function of a product source"
    # A file the fix only gives its program more to run (`drives_only`: a
    # test it adds, called from `main`) is no place of the defect beside one
    # whose code it changed, however many lines it adds there.
    code = [(n, path) for n, path in candidates if not drives_only(files[path])]
    candidates = code or candidates
    # A fix that takes the faulty code out of the tree leaves no function
    # to point at: what it changes elsewhere is the removal followed
    # through, not where the defect was.
    removed = [path for path, f in gone.items() if product(path) and f["changed"] > candidates[0][0]]
    if removed:
        return None, "removes %s" % ", ".join(sorted(removed))
    paths = [path for _, path in candidates[: 3 if spread else 1]]
    named, idents = [], []
    if spread:
        # Taken from each file in turn: one file with many touched
        # functions does not crowd out the rest. Which hunk mends the
        # defect and which follows the change through is not something
        # code can tell, so the bound is wide.
        per = [list(files[path]["functions"]) for path in paths]
        while any(per) and len(named) < MAX_SPREAD:
            for q in per:
                if q and len(named) < MAX_SPREAD:
                    fn = q.pop(0)
                    if fn not in named:
                        named.append(fn)
    else:
        for fn in files[paths[0]]["functions"]:
            if fn not in named:
                named.append(fn)
        named = named[:3]
    for path in paths:
        for ident in rare_identifiers(repo, files[path]["first"], path, files[path]["lines"], named):
            if ident not in idents:
                idents.append(ident)
    # The day of the fix: a result can be read apart for the defects a
    # model cannot have met in what it was trained on.
    case = {"fix": sha, "fixed_on": git(repo, "log", "-n", "1", "--format=%cs", sha).strip(), "file": ",".join(paths), "function": ",".join(named), "family": "any"}
    if idents:
        case["strict"] = r"\b(%s)\b" % "|".join(re.escape(i) for i in idents[:8])
    return case, ""


def write(out, comment, cases):
    with open(out, "w") as fh:
        json.dump({"_comment": comment, "cases": cases}, fh, indent=2)
        fh.write("\n")


def self_cases(repo, n, out, rules, functions):
    count = int(git(repo, "rev-list", "--count", "HEAD").strip() or 0)
    window = rules["window"]
    # Bounded by the date of the commit that many back: HEAD~N follows first
    # parents only and does not exist in a history made of merges.
    edge = git(repo, "log", "-n", "1", "--skip=%d" % window, "--format=%cI", "HEAD").strip() if count > window else ""
    span = ["--since=" + edge, "HEAD"] if edge else ["HEAD"]
    lists = []
    for k in rules["kinds"]:
        log = git(repo, "log", "--no-merges", "-n", str(rules["listed"]), "-i", "-E", "--grep=" + k["grep"], "--format=%H%x09%s", *span, "--", *SOURCES)
        lists.append([(l.split("\t")[0], k["kind"], l.split("\t", 1)[1]) for l in log.splitlines() if "\t" in l])
    # One of each kind in turn, a commit read once.
    seen, order = set(), []
    while any(lists):
        for q in lists:
            while q:
                c = q.pop(0)
                if c[0] not in seen:
                    seen.add(c[0])
                    order.append(c)
                    break
    project = os.path.basename(repo)
    cases = []
    for sha, kind, subject in order:
        if len(cases) >= n:
            break
        case, _ = case_from(repo, sha, functions, rules["max_changed_lines"])
        if case is None:
            continue
        cases.append({"id": "%s-self-%s" % (project, sha[:8]), "project": project, "repo": repo, **case, "kind": kind, "note": subject})
    write(out, ("Generated by scripts/selfbench.sh from the history of %s: recent small fixing commits, one of each kind of defect a "
                "message can name in turn. Unreviewed: read the result across the cases, not case by case. `family` is `any`; `strict` "
                "names identifiers the fix changed.") % project, cases)
    kinds = {}
    for c in cases:
        kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
    print("%d case(s) from %d listed commit(s) of %s -> %s" % (len(cases), len(order), project, out))
    print("by kind: " + ", ".join("%s %d" % kv for kv in sorted(kinds.items())))
    print("with a strict pattern: %d" % sum(1 for c in cases if "strict" in c))


def known_cases(records, out, src_dir, rules, functions):
    data = json.load(open(records))
    recs = data["cases"] if isinstance(data, dict) else data
    cases, skipped = [], []
    for r in recs:
        ident, project, url = r.get("cve") or r.get("id"), r["project"], r["repo"]
        commits = [c for c in r.get("fix_commits", []) if re.fullmatch(r"[0-9a-f]{7,40}", c or "")]
        if not ident or not commits:
            skipped.append((ident, "no fixing commit in the record"))
            continue
        repo = os.path.join(src_dir, project)
        if not os.path.isdir(os.path.join(repo, ".git")):
            os.makedirs(src_dir, exist_ok=True)
            if subprocess.run(["git", "clone", "-q", url, repo]).returncode != 0:
                skipped.append((ident, "clone of %s failed" % url))
                continue
        present = [c for c in commits if git(repo, "cat-file", "-t", c).strip() == "commit"]
        if not present:
            # A fix on a branch the clone has not seen: ask for it once.
            subprocess.run(["git", "-C", repo, "fetch", "-q", "origin"] + commits, capture_output=True)
            present = [c for c in commits if git(repo, "cat-file", "-t", c).strip() == "commit"]
        if not present:
            skipped.append((ident, "fixing commit not in %s" % url))
            continue
        # In the order they were written: the tree before the first fix
        # holds the defect, the tree at the last one does not. Commits made
        # in one second (a series applied at once) keep the order of their
        # history, whatever order the record names them in (`written_order`).
        full = list(dict.fromkeys(git(repo, "rev-parse", c).strip() for c in present))
        if len(full) > 1:
            at = written_order(repo, tuple(sorted(full)))
            full.sort(key=lambda c: at[c])
        # The commits read as one change: the defect's may be any of them.
        case, why = case_from(repo, full, functions, spread=True)
        if case is None:
            skipped.append((ident, why))
            continue
        name = "%s-%s" % (project.lower(), ident.lower())
        entry = {"id": name, "project": project, "repo": url, **case, "cve": ident, "note": (r.get("summary") or "").strip()[:400]}
        if len(full) > 1:
            entry["vulnerable"] = full[0] + "^"
            entry["fixed"] = full[-1]
            entry["fixes"] = full
        for k in ("cwe", "severity"):
            if r.get(k):
                entry[k] = r[k]
        cases.append(entry)
    cases = one_per_fix(cases)
    write(out, ("Generated by scripts/cvebench.sh from published records of fixed defects: each case is the commit a record names "
                "as the fix, one case per fixing commit (`also` names the other records that name it, `cves` every record's "
                "identifier). `function` names the functions that hold a line the fix changed, `family` is `any`, `strict` names "
                "identifiers the fix changed. Whether a case is dev data is its project's, per layer (a sets file's `dev_by_layer`, "
                "which bench.sh --split reads), never the case's own. Unreviewed: grade a run against the fixes (bench.sh --grade) and "
                "read it across the cases."), cases)
    by = {}
    for c in cases:
        by[c["project"]] = by.get(c["project"], 0) + 1
    print("%d case(s) from %d record(s) -> %s" % (len(cases), len(recs), out))
    for p, n in sorted(by.items()):
        print("  %s: %d case(s)" % (p, n))
    for ident, why in skipped:
        print("  no case for %s: %s" % (ident, why))


def project_split(project, data, layer="discovery"):
    """A project's split for a layer, as a sets file names its dev data:
    `dev_by_layer` (patch following reproduction unless named), or in a
    file written before it the one `dev` list for every layer. A project
    is dev data for a layer when a change to that layer was tuned on it,
    and held out otherwise: never a case of it alone."""
    data = data or {}
    by = data.get("dev_by_layer") if isinstance(data.get("dev_by_layer"), dict) else None
    if by is None:
        named = data.get("dev") or []
    elif layer in by:
        named = by[layer] or []
    else:
        named = (by.get("reproduction") or []) if layer == "patch" else []
    return "dev" if project in named else "held-out"


def bench_rows(cases, want, split, data):
    """The cases scripts/bench.sh runs, each as the '|'-joined fields it
    reads: the cases named in `want` (all when it names none), and with a
    split only those whose project has that split for discovery in the
    sets file `data`, the layer bench.sh measures. A case's own `split`,
    which a case file written before this carries, is not read: half of a
    held-out project's cases would be dev data by it."""
    rows = []
    for c in cases:
        if want and c["id"] not in want:
            continue
        if split and project_split(c["project"], data) != split:
            continue
        # '|' as the separator: tab is IFS whitespace in sh and collapses empty fields.
        rows.append("|".join([c["id"], c["project"], c["repo"], c.get("fix", ""), c.get("fix_grep", ""), c["file"], c["function"], c["family"], c.get("hint", ""),
                              c.get("vulnerable", ""), c.get("fixed", "")]))
    return rows


def shipped(path):
    """A source or header of the product: what a fix must change for the
    defect to be gone from a build."""
    parts = [p.lower() for p in path.split("/")]
    base = parts[-1]
    a_test = base.startswith(("test", "tst-", "tst_")) or "_test" in base or "test_" in base or "fuzz" in base
    return path.endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hpp")) and not a_test and not (set(parts[:-1]) & NOT_PRODUCT)


def git_ok(repo, *args, env=None, data=None):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True, env=env, input=data)
    return r.returncode == 0, r.stdout


class Tree:
    """A tree in an index file of its own: a fix is applied to it and the
    result read back, with no checkout."""

    def __init__(self, repo, rev, path):
        self.repo, self.path = repo, path
        self.env = dict(os.environ, GIT_INDEX_FILE=path)
        self.ok, _ = git_ok(repo, "read-tree", rev, env=self.env)

    def copy(self, path):
        import shutil
        shutil.copyfile(self.path, path)
        t = Tree.__new__(Tree)
        t.repo, t.path, t.env, t.ok = self.repo, path, dict(os.environ, GIT_INDEX_FILE=path), True
        return t

    def apply(self, patch):
        """Apply a fix to the tree: as written, or, where the lines around
        its change have moved on since, merged with what the tree has
        there (the fix's own before and after against the tree's file).
        A merge that conflicts is no application: the code the fix mends
        is not in this tree in the shape the fix expects. Nor is a merge
        that changes nothing: the fix is in the tree already, under
        another commit (a backport, a cherry-pick), which an ancestry test
        does not see."""
        if git_ok(self.repo, "apply", "--cached", "-", env=self.env, data=patch)[0]:
            return True
        import shutil
        shutil.copyfile(self.path, self.path + ".try")
        before = self.written()
        merged = git_ok(self.repo, "apply", "--cached", "--3way", "-", env=self.env, data=patch)[0]
        if merged and not git_ok(self.repo, "ls-files", "--unmerged", env=self.env)[1].strip() and self.written() != before:
            return True
        shutil.copyfile(self.path + ".try", self.path)
        return False

    def apply_all(self, patches):
        """Every commit of a fix, or none of them."""
        import shutil
        shutil.copyfile(self.path, self.path + ".all")
        if all(self.apply(p) for p in patches):
            return True
        shutil.copyfile(self.path + ".all", self.path)
        return False

    def written(self):
        """The tree as an object, to compare another tree with."""
        return git_ok(self.repo, "write-tree", env=self.env)[1].decode().strip()

    def text(self, path):
        return git_ok(self.repo, "show", ":" + path, env=self.env)[1].decode("utf-8", "replace")

    def diff(self, before, paths):
        return git_ok(self.repo, "diff", "--cached", "--no-renames", "-U0", before, "--", *paths, env=self.env)[1].decode("utf-8", "replace")


@functools.lru_cache(maxsize=None)
def fix_files(repo, sha):
    """The product's sources and headers one fixing commit changes."""
    return tuple(n for n in git(repo, "show", "--format=", "--name-only", "--no-renames", sha).split("\n") if n and shipped(n))


def fix_patch(repo, sha):
    """What one fixing commit changes in the product's sources and
    headers, or None. Tests and documentation are left out: they say
    nothing on whether the defect is in a tree."""
    names = fix_files(repo, sha)
    return git_ok(repo, "show", "--format=", "--no-renames", sha, "--", *names)[1] if names else None


def fix_patches(repo, case):
    """What each fixing commit of a case changes in the product's sources
    and headers, oldest first."""
    return [p for p in (fix_patch(repo, sha) for sha in case.get("fixes") or [case["fix"]]) if p]


IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


# Names the C standard library defines (its headers' macros and types, the
# functions a fix most often calls, the error numbers POSIX adds): a fix
# that uses one takes nothing from the code it was written on, whatever
# that code mentions.
LIBC = frozenset("""CHAR_BIT SCHAR_MIN SCHAR_MAX UCHAR_MAX CHAR_MIN CHAR_MAX MB_LEN_MAX SHRT_MIN SHRT_MAX USHRT_MAX INT_MIN INT_MAX UINT_MAX
LONG_MIN LONG_MAX ULONG_MAX LLONG_MIN LLONG_MAX ULLONG_MAX INT8_MIN INT16_MIN INT32_MIN INT64_MIN INT8_MAX INT16_MAX INT32_MAX INT64_MAX
UINT8_MAX UINT16_MAX UINT32_MAX UINT64_MAX INTPTR_MIN INTPTR_MAX UINTPTR_MAX INTMAX_MIN INTMAX_MAX UINTMAX_MAX PTRDIFF_MIN PTRDIFF_MAX
SIZE_MAX SIG_ATOMIC_MIN SIG_ATOMIC_MAX WCHAR_MIN WCHAR_MAX WINT_MIN WINT_MAX INT8_C INT16_C INT32_C INT64_C UINT8_C UINT16_C UINT32_C
UINT64_C INTMAX_C UINTMAX_C intptr_t uintptr_t intmax_t uintmax_t ptrdiff_t max_align_t wchar_t offsetof errno EDOM EILSEQ ERANGE
EINVAL ENOMEM EOVERFLOW EAGAIN EIO ENOENT EEXIST EPERM EACCES EBADF EFAULT EBUSY ENOSPC EINTR ENOTSUP ENOSYS EPROTO EMSGSIZE FILE EOF
BUFSIZ SEEK_SET SEEK_CUR SEEK_END stdin stdout stderr printf fprintf sprintf snprintf vsnprintf vfprintf fputs fputc fgets fgetc fopen
fclose fread fwrite fflush fseek ftell sscanf puts putchar getchar malloc calloc realloc free abort exit atoi atol strtol strtoul strtoll
strtoull qsort bsearch abs labs getenv EXIT_SUCCESS EXIT_FAILURE memcpy memmove memset memcmp memchr strlen strnlen strcpy strncpy
strcat strncat strcmp strncmp strchr strrchr strstr strdup strndup strerror strspn strcspn strtok assert static_assert isalpha isdigit
isspace isalnum isxdigit isupper islower isprint toupper tolower PRId8 PRId16 PRId32 PRId64 PRIu8 PRIu16 PRIu32 PRIu64 PRIx8 PRIx16
PRIx32 PRIx64 PRIdMAX PRIuMAX PRIdPTR PRIuPTR""".split())
# How the reader of declarations takes code, comments and literals blanked
# (`code_lines`): identifiers, numbers, the operators that hold an `=` or a
# second `:` (`==` is no initializer, `::` no label) and any other character
# alone.
CTOKEN = re.compile(r"[A-Za-z_]\w*|\.?\d(?:[eEpP][+-]|[\w.])*|->|<<=|>>=|[-+*/%&^|!<>=]=|&&|\|\||\+\+|--|<<|>>|::|\.\.\.|\S")
IDENTIFIER = re.compile(r"[A-Za-z_]\w*$")
# The words that begin a statement, never a declaration.
NOT_DECLARING = frozenset("return goto case default if else while for do switch break continue sizeof _Alignof alignof".split())
# What stands among a declaration's specifiers, or after a declarator, with arguments of its own.
ATTRIBUTES = frozenset("__attribute__ __attribute __declspec _Alignas alignas asm __asm __asm__".split())
# What may stand between a declarator's `*` and its name.
POINTER_QUALIFIERS = frozenset("const volatile restrict __restrict __restrict__ _Atomic".split())
# The words of a type that are never a declarator's name, and those that
# qualify a type and name none (`const size_t`, an unnamed parameter, holds
# a type and no name).
TYPE_WORDS = frozenset("void char short int long float double signed unsigned _Bool bool _Complex _Imaginary __int128".split())
QUALIFIER_WORDS = POINTER_QUALIFIERS | {"register"}
# What no expression holds outside its parentheses: the words that begin a
# statement or a declaration. One of them ends a statement that a macro
# stands for without its `;` (`BEGIN_TEST` before `do {…}` or `int n;`).
ENDS_EXPRESSION = (NOT_DECLARING - {"sizeof", "_Alignof", "alignof"}) | TYPE_WORDS | QUALIFIER_WORDS | frozenset(
    "static extern typedef inline auto struct union enum".split())
OPENS, CLOSES = {"(": ")", "[": "]", "{": "}"}, {")": "(", "]": "[", "}": "{"}
MACRO = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)(\()?")


class Declarations:
    """The names a stretch of C code declares, read where C declares them:
    a declaration at block or file scope (its declarators: `int n = …`,
    `char *s, **t;`, a function, a type a `typedef` names; the tag of a
    struct, union or enum it defines or declares alone, and an enum's
    constants), a member of a struct or union, a parameter of a function a
    declarator declares, the first clause of a `for`, and a label. Read by
    the grammar of a declaration over the code's tokens, brackets matched:
    a statement that is no declaration is an expression, and nothing in
    one is read, so a product among a call's arguments (`f(a * b)`), in a
    condition, in an initializer or in a compound literal's braces
    declares nothing. Code a parenthesis holds (a `;` stands in it: a
    statement expression, or a macro's argument written as code,
    `CASE(X, for (int i = 0; …) {…})`) is read as statements, an argument
    each. A name counts where it stands on a line of `keep` (`out`), and a
    block or a parameter list that holds none of them is not read. What a
    range holds inside (a block, a parameter list, an enum's body) is put
    on a list and read in its turn, so the reading never recurses on how
    deep the code nests."""

    def __init__(self, tokens, keep):
        self.t = [t for t, _ in tokens]
        # How many tokens on a line of `keep`, and how many `;`, stand before each index.
        self.kept, self.semis, n, s = [0], [0], 0, 0
        for t, line in tokens:
            n, s = n + (line in keep), s + (t == ";")
            self.kept.append(n)
            self.semis.append(s)
        self.out, self.match, self.opened, self.todo, stack = set(), {}, {}, [], []
        # Where on the stack each kind of opener stands, so a closer finds its own at once.
        places = {o: [] for o in OPENS}
        for i, t in enumerate(self.t):
            if t in OPENS:
                places[t].append(len(stack))
                stack.append(i)
            elif t in CLOSES and places[CLOSES[t]]:
                # A closer pairs with the nearest opener of its kind; the openers above that one stay unpaired.
                d = places[CLOSES[t]].pop()
                self.match[stack[d]], self.opened[i] = i, stack[d]
                for above in stack[d + 1:]:
                    places[self.t[above]].pop()
                del stack[d:]

    def read(self, i, end):
        """The statements between i and end, and every range they open."""
        self.todo.append((self.statements, i, end))
        while self.todo:
            what, i, end = self.todo.pop()
            what(i, end)
        return self.out

    def inside(self, what, i, j):
        """A range for later: between the opener at i and its closer at j, where a kept line is."""
        if j > i and self.kept[j + 1] > self.kept[i]:
            self.todo.append((what, i + 1, j))

    def close(self, i, end):
        """The closer of the opener at i within the range, or i where it has none there."""
        j = self.match.get(i)
        return j if j is not None and j < end else i

    def record(self, i):
        if self.kept[i + 1] > self.kept[i]:
            self.out.add(self.t[i])

    def statements(self, i, end):
        while i < end:
            i = self.statement(i, end)

    def members(self, i, end):
        """A struct's or a union's body: declarations alone, so no label
        (`unsigned : 4;` is a bit-field) and the words before a parenthesis
        a type (`int (CALLCONV *op)(void);`)."""
        while i < end:
            i = self.statement(i, end, members=True)

    def statement(self, i, end, members=False):
        """One statement from i (with `members`, of a struct's body): the index after it."""
        t, nxt = self.t[i], self.t[i + 1] if i + 1 < end else None
        if t == "{":
            j = self.close(i, end)
            self.inside(self.statements, i, j)
            return j + 1
        if t in (";", "}", ")", "]", "else", "do"):
            return i + 1
        if t in ("if", "while", "switch"):
            return self.close(i + 1, end) + 1 if nxt == "(" else i + 1
        if t == "for" and nxt == "(":
            j, k = self.close(i + 1, end), i + 2
            while k < j and self.t[k] != ";":
                k = self.close(k, j) + 1 if self.t[k] in OPENS else k + 1
            self.declaration(i + 2, k)
            return j + 1
        if t in ("case", "default"):
            k = i + 1
            while k < end and self.t[k] not in (":", ";", "{", "}"):
                k = self.close(k, end) + 1 if self.t[k] in OPENS else k + 1
            return k + 1 if k < end and self.t[k] == ":" else max(k, i + 1)
        if not members and IDENTIFIER.match(t) and nxt == ":" and t not in NOT_DECLARING:
            # A label.
            self.record(i)
            return i + 2
        if t == "extern" and nxt == '"':
            # A linkage specification (`extern "C" {`, `extern "C" int f(void);`): what it holds is read as it is.
            k = i + 1
            while k < end and self.t[k] == '"':
                k += 1
            return k
        k = self.declaration(i, end, declares=members)
        return k if k is not None and k > i else self.expression(i, end)

    def declaration(self, i, end, single=False, bodies=True, declares=False):
        """A declaration from i (with `single`, a parameter: one declarator,
        named or not, to the end of the range): its names recorded, and
        the index after it; None where what stands at i declares nothing.
        With `bodies` a function it declares may have its body after it.
        `declares`: only a declaration stands here (a struct's body), as in
        a parameter list."""
        k, tagged, tag, run, specified = i, False, None, [], i
        while k < end:
            t = self.t[k]
            if t in ("struct", "union", "enum"):
                tagged, tag, k = True, None, k + 1
                if k < end and IDENTIFIER.match(self.t[k]):
                    tag, k = k, k + 1
                if k < end and self.t[k] == "{":
                    # A definition declares its tag; a struct's or a union's members are declarations of their own, an enum's constants its own.
                    if tag is not None:
                        self.record(tag)
                    j = self.close(k, end)
                    self.inside(self.enumerators if t == "enum" else self.members, k, j)
                    k = j + 1
                # A name comes after the specifier: the words before it qualify the type.
                specified = k
            elif t in ATTRIBUTES and k + 1 < end and self.t[k + 1] == "(":
                k = self.close(k + 1, end) + 1
            elif IDENTIFIER.match(t) and t not in NOT_DECLARING:
                run.append(k)
                k += 1
            else:
                break
        nxt = self.t[k] if k < end else None
        # The words are a type for certain where only a declaration stands,
        # and where no expression begins with them: two words, a tag, a word of a type.
        typed = single or declares or tagged or len(run) > 1 or bool(run and self.t[run[-1]] in TYPE_WORDS)
        if nxt == "*" or (nxt == "(" and self.grouped(k, end, typed) is not None):
            # The words before are the type, and the declarator follows them.
            if not run and not tagged:
                return None
            start = k
        elif nxt in ("=", ";", ",", "[", "(", ":", None):
            # The last word is the declarator's name, and the words before it the type.
            if not run or run[-1] < specified:
                # `struct s;` declares its tag alone; `const struct s`, an unnamed parameter, names nothing.
                if not tagged or nxt not in (";", None):
                    return None
                if tag is not None and nxt == ";" and not run:
                    self.record(tag)
                return k + 1 if nxt == ";" else k
            if len(run) == 1 and not tagged:
                return None
            # Unless it is a word of the type, or the words before it only
            # qualify a type: an unnamed parameter (`unsigned int`, `const
            # size_t`) holds a type and names nothing.
            if self.t[run[-1]] in TYPE_WORDS or (single and not tagged and all(self.t[r] in QUALIFIER_WORDS for r in run[:-1])):
                return end if single else None
            start = run[-1]
            # Before a macro's arguments rather than parameters (`int width ATTR(4);`, `int count __P((int));`), the
            # name is the word before the macro's.
            if nxt == "(" and not self.parameter_list(k, end) and (len(run) > 2 or (tagged and len(run) > 1 and run[-2] >= specified)):
                start = run[-2]
        else:
            return None
        return self.declarators(start, end, single, bodies)

    def grouped(self, k, end, typed=True):
        """Where the declarator that the parenthesis at k holds begins, when
        it holds one of a pointer to a function or to an array
        (`(*handler)(int)`, `(*rows)[4]`): a `*`, a name, the suffixes of its
        own, and a suffix after the parenthesis. After words that are a
        type for certain (`typed`), macros may stand before the `*` (a
        calling convention: `void (CALLCONV *fn)(int)`); after one word
        alone they would be a call's arguments (`f(a * b)(c)`). None where
        it holds no such declarator."""
        j = self.close(k, end)
        if j == k:
            return None
        m = k + 1
        while typed and m < j and IDENTIFIER.match(self.t[m]) and self.t[m] not in NOT_DECLARING:
            m += 1
        if m >= j or self.t[m] != "*":
            return None
        star = m
        while m < j and (self.t[m] == "*" or self.t[m] in POINTER_QUALIFIERS):
            m += 1
        if m < j and IDENTIFIER.match(self.t[m]):
            m += 1
        while m < j and self.t[m] in ("[", "("):
            m = self.close(m, j) + 1
        return star if m == j and j + 1 < end and self.t[j + 1] in ("(", "[") else None

    def parameter_list(self, k, end):
        """Whether the parenthesis at k may hold a function's parameters: a
        parameter list holds declarations, so it neither begins with a
        parenthesis (`__P((int a))`) nor holds a number or a literal at its
        own depth (`ATTR(1)`, `FORMAT(printf, 1, 2)`), which a macro's
        arguments may."""
        j = self.close(k, end)
        if j == k or self.t[k + 1] == "(":
            return False
        m = k + 1
        while m < j:
            t = self.t[m]
            if t[0].isdigit() or t[0] in "\"'.":
                return t == "..."
            m = self.close(m, j) + 1 if t in OPENS else m + 1
        return True

    def declarators(self, k, end, single, bodies):
        """The declarators of a declaration from k, each name recorded: the
        index after the declaration, or None where the first is no
        declarator (what follows it is no `=`, `,`, `;`, a bit-field's `:`
        or a function's body)."""
        first = True
        while True:
            k, name, function = self.declarator(k, end)
            # A function's declarator may be followed by an old-style definition's parameters, read below.
            k = self.attributes(k, end, words=single or not function)
            t = self.t[k] if k < end else None
            body = function and first and bodies and not single and t is not None and (t == "{" or bool(IDENTIFIER.match(t)))
            if (t not in ("=", ":", ",", ";", None) and not body) or (name is None and not single):
                return None if first else k
            if name is not None:
                self.record(name)
            if single:
                return end
            if t in ("=", ":"):
                k = self.initializer(k + 1, end)
                t = self.t[k] if k < end else None
            if t == ",":
                k, first = k + 1, False
                continue
            if t == ";":
                return k + 1
            if body:
                # An old-style definition declares its parameters before its body.
                while k < end and self.t[k] != "{":
                    j = self.declaration(k, end, bodies=False)
                    if j is None or j <= k:
                        break
                    k = j
                if k < end and self.t[k] == "{":
                    j = self.close(k, end)
                    self.inside(self.statements, k, j)
                    return j + 1
            return k

    def attributes(self, k, end, words):
        """The index after the attributes that follow a declarator at k:
        `__attribute__((…))` and its like and, with `words`, attribute
        macros (`void *ctx UNUSED`, `char buf[8] ATTR(x)`) where the
        declaration goes on after them. After a name alone (`int n
        UNUSED`) such a macro reads as the name: C's grammar does not tell
        it from `unsigned long n` without the macro's definition."""
        while k + 1 < end and self.t[k] in ATTRIBUTES and self.t[k + 1] == "(":
            k = self.close(k + 1, end) + 1
        m = k
        while words and m < end and IDENTIFIER.match(self.t[m]) and self.t[m] not in NOT_DECLARING:
            m += 1
            if m < end and self.t[m] == "(":
                m = self.close(m, end) + 1
        return m if m > k and (m == end or self.t[m] in ("=", ":", ",", ";")) else k

    def declarator(self, k, end):
        """One declarator from k: (the index after it, the index of its name,
        or None for one that names nothing, whether it has a parameter
        list). A declarator in parentheses holds another one: each is
        entered in turn, and its suffixes are read on the way out."""
        name, function, around = None, False, []
        while True:
            while k < end and (self.t[k] == "*" or self.t[k] in POINTER_QUALIFIERS):
                k += 1
            star = self.grouped(k, end) if k < end and self.t[k] == "(" else None
            if star is None:
                break
            around.append((k, end))
            k, end = star, self.close(k, end)
        m = k
        while m < end and IDENTIFIER.match(self.t[m]) and self.t[m] not in NOT_DECLARING and self.t[m] not in ATTRIBUTES:
            m += 1
        if m > k + 1 and m < end and self.t[m] == "(" and self.parameter_list(m, end):
            # Macros stand before a function's name (`char * CALLCONV get_name(void)`): its name is the word
            # before its parameters. Before a macro's arguments (`*node_at __P((struct tree *))`) it is the first.
            k = m - 1
        if k < end and IDENTIFIER.match(self.t[k]) and self.t[k] not in NOT_DECLARING:
            name, k = k, k + 1
        while True:
            while k < end and self.t[k] in ("[", "("):
                j = self.close(k, end)
                if self.t[k] == "(":
                    function = True
                    self.inside(self.parameters, k, j)
                k = max(j, k) + 1
            if not around:
                return k, name, function
            opened, end = around.pop()
            k = self.close(opened, end) + 1

    def parameters(self, i, j):
        """The parameters between i and j: each a declaration of one
        declarator. A list a macro's parentheses hold (`NAME((int a))`) is
        read as one."""
        start = k = i
        while k <= j:
            if k == j or self.t[k] == ",":
                if k > start:
                    if self.t[start] == "(" and self.close(start, k) == k - 1:
                        self.inside(self.parameters, start, k - 1)
                    else:
                        self.declaration(start, k, single=True)
                start = k = k + 1
            elif self.t[k] in OPENS:
                k = self.close(k, j) + 1
            else:
                k += 1

    def enumerators(self, i, j):
        """The constants an enum's body declares: the name an item begins
        with, followed by its value's `=`, the next item's `,` or the end
        (a macro the body invokes for an item, `ITEM(NAME, 3),`, is none)."""
        k, item = i, True
        while k < j:
            if item and IDENTIFIER.match(self.t[k]) and (k + 1 == j or self.t[k + 1] in ("=", ",")):
                self.record(k)
            item = self.t[k] == ","
            k = self.close(k, j) + 1 if self.t[k] in OPENS else k + 1

    def arguments(self, i, j):
        """The arguments between i and j, split as the preprocessor splits
        a macro's, each read as statements."""
        start = k = i
        while k <= j:
            if k == j or self.t[k] == ",":
                self.todo.append((self.statements, start, k))
                start = k = k + 1
            else:
                k = self.close(k, j) + 1 if self.t[k] in OPENS else k + 1

    def group(self, k, end):
        """The index after the bracket at k. A parenthesis that holds a `;`
        holds code (a statement expression, `({ int t = f(x); t; })`, or a
        macro's argument written as code), read as its arguments; one that
        holds none holds expressions alone, a compound literal's braces
        among them (`f((struct span){ a * b })`)."""
        j = self.close(k, end)
        if self.t[k] == "(" and j > k and self.semis[j] > self.semis[k]:
            self.inside(self.arguments, k, j)
        return j + 1

    def initializer(self, k, end):
        """The index of the `,` or `;` that ends an initializer from k, or the range's end."""
        while k < end and self.t[k] not in (",", ";"):
            k = self.group(k, end) if self.t[k] in OPENS else k + 1
        return k

    def expression(self, i, end):
        """The index after an expression statement from i: past its `;`; at
        a word no expression holds (`ENDS_EXPRESSION`: what went before was
        a macro that stands for a statement); or at a `{` that opens a
        block after a macro's name and arguments (`list_for_each(pos,
        head) {`, `FOREVER {`: a macro that stands for a loop's head).
        Braces after anything else (a cast, an operator) are a compound
        literal's or an initializer's, part of the expression."""
        k = i
        while k < end:
            t = self.t[k]
            if t == ";":
                return k + 1
            if k > i and (t in ENDS_EXPRESSION or (t == "{" and self.after_head(k, i))):
                return k
            k = self.group(k, end) if t in OPENS else k + 1
        return max(k, i + 1)

    def after_head(self, k, i):
        """Whether the `{` at k follows, in the statement from i, a macro's
        name, or its name and its arguments."""
        p = k - 1
        if self.t[p] == ")":
            p = self.opened.get(p, i) - 1
        return p >= i and bool(IDENTIFIER.match(self.t[p])) and self.t[p] not in NOT_DECLARING


def readings(paths):
    """As few readings of a source as cover the lines whose conditional
    branches `paths` gives (each a tuple of (conditional, branch) pairs,
    every conditional a line stands in): each a choice of one branch per
    conditional, the first where it names none. A line goes into the first
    reading whose choices agree with its own, so lines in the later
    branches of many conditionals are read together, not once each."""
    out = []
    for want in sorted(set(paths)):
        for choice in out:
            if all(choice.get(c, b) == b for c, b in want):
                choice.update(want)
                break
        else:
            out.append(dict(want))
    return out


def declared_names(text, lines):
    """The names that the lines `lines` (numbered from 1) of a C source
    declare themselves: a variable, a parameter, a function, a type or a
    member a declaration there names (`Declarations`), and a macro a
    directive there defines, with its parameters and what its body
    declares. The source is read as code (`code_lines`), whole, so a
    line is read in the statement it is part of: a line that continues
    an expression declares nothing. A directive and the lines it
    continues on are no code of the file. A reading takes one branch of
    every conditional (`readings`): one that holds a line where it can,
    else the first, so two branches that each open a brace read as one."""
    directives = {}
    code = code_lines(text, directives)
    raw = (text or "").split("\n")
    keep = {n for n in lines if 0 < n < len(code)}
    ends = lambda n: n <= len(raw) and raw[n - 1].rstrip().endswith("\\")
    out, path, inside, cond, n = set(), {}, [], 0, 1
    while n < len(code):
        word = directives.get(n)
        if word is None:
            path[n] = tuple((c, b) for c, b in inside)
            n += 1
            continue
        span = [n]
        while ends(span[-1]) and span[-1] + 1 < len(code):
            span.append(span[-1] + 1)
        if word in ("if", "ifdef", "ifndef"):
            inside.append([cond, 0])
            cond += 1
        elif word in ("elif", "elifdef", "elifndef", "else") and inside:
            inside[-1][1] += 1
        elif word == "endif" and inside:
            inside.pop()
        elif word == "define" and keep & set(span):
            # A macro: its name and parameters where the directive stands, and what its body declares.
            m = MACRO.match(raw[n - 1])
            tokens = [(t, s) for s in span for t in CTOKEN.findall(code[s]) if t != "\\"]
            if m and tokens and tokens[0][0] == m.group(1):
                reader = Declarations(tokens, keep)
                body = reader.close(1, len(tokens)) + 1 if m.group(2) and len(tokens) > 1 and tokens[1][0] == "(" else 1
                if n in keep:
                    out.add(m.group(1))
                    out |= {t for t, _ in tokens[2:body - 1] if IDENTIFIER.match(t)} if body > 1 else set()
                out |= reader.read(body, len(tokens))
        n = span[-1] + 1
    order, tokens_of = sorted(path), {}
    for choice in readings(path[n] for n in keep if n in path):
        tokens = []
        for s in order:
            if all(choice.get(c, 0) == b for c, b in path[s]):
                if s not in tokens_of:
                    tokens_of[s] = CTOKEN.findall(code[s])
                tokens.extend((t, s) for t in tokens_of[s])
        out |= Declarations(tokens, keep).read(0, len(tokens))
    return out


@functools.lru_cache(maxsize=None)
def added_words(repo, sha):
    """The identifiers of the code one fixing commit adds to the product's
    sources and headers, read as code in the files it writes (`code_lines`:
    a line in a block comment is no code wherever the comment opened), and
    of them the names that code declares itself, each read in the file it
    is written in (`declared_names`): (words, declared)."""
    names = fix_files(repo, sha)
    if not names:
        return frozenset(), frozenset()
    words, declared = set(), set()
    for path, f in diff_lines(git(repo, "show", "--format=", "-U0", "--no-renames", sha, "--", *names)).items():
        if f["deleted"]:
            continue
        text = git(repo, "show", "%s:%s" % (sha, path))
        code = code_lines(text)
        added = "\n".join(code[n] for n in f["added"] if n < len(code))
        words |= set(WORD.findall(added)) - KEYWORDS
        declared |= declared_names(text, f["added"])
    return frozenset(words), frozenset(declared)


@functools.lru_cache(maxsize=None)
def words_at(repo, rev, words):
    """Which of `words` (a sorted tuple) the C sources of a commit's tree
    hold, each as a word."""
    if not words:
        return frozenset()
    args = ["grep", "-h", "-o", "-w", "-F", "-I"]
    for w in words:
        args += ["-e", w]
    found = git(repo, *args, rev, "--", *SOURCES)
    return frozenset(l.strip() for l in found.split("\n")) & set(words)


@functools.lru_cache(maxsize=None)
def file_words(repo, rev, paths):
    """The identifiers that the files `paths` (a sorted tuple) hold in a
    tree (a commit or a tree object), read at once; a file the tree lacks
    holds none."""
    if not paths:
        return frozenset()
    out = subprocess.run(["git", "-C", repo, "cat-file", "--batch"], input="".join("%s:%s\n" % (rev, p) for p in paths).encode(), capture_output=True).stdout
    words, i = set(), 0
    while i < len(out):
        nl = out.find(b"\n", i)
        if nl < 0:
            break
        header, i = out[i:nl].split(), nl + 1
        if len(header) == 3 and header[1] == b"blob":
            size = int(header[2])
            words |= set(IDENT.findall(out[i:i + size].decode("utf-8", "replace")))
            i += size + 1
    return frozenset(words)


def fixed_paths(repo, case):
    """The product files a case's fix changes, as a sorted tuple."""
    return tuple(sorted({p for sha in case.get("fixes") or [case["fix"]] for p in fix_files(repo, sha)}))


def held_words(repo, rev, words, paths):
    """Which of `words` a tree holds: those its files `paths` hold (the
    files the fixes change, read at once), and of the rest those a search
    of all its C sources finds."""
    near = file_words(repo, rev, paths)
    return (set(words) & near) | words_at(repo, rev, tuple(sorted(set(words) - near)))


def taken_words(repo, case, patches=None):
    """The names a case's fix takes from code written before it: the
    identifiers of the code its commits add (`added_words`, comments aside)
    that the tree it was written on (the parent of its first commit)
    holds. A name the fix brings in itself (a variable, a parameter, a
    function, a type, a member, an enum's constant, a label or a macro it
    declares, where C declares it: `declared_names`) is not one, and nor
    is a name the C standard library defines (`LIBC`), which no code of
    the tree need hold. A tree that holds none of one of them does not hold the code the
    fix was written for. The lines around the change are not read as the
    tree's: they are the tree the fix was written on, which may be later
    code."""
    fixes = case.get("fixes") or [case["fix"]]
    added, declared = set(), set()
    for sha in fixes:
        words, mine = added_words(repo, sha)
        added |= words
        declared |= mine
    return held_words(repo, fixes[0] + "^", added - declared - LIBC, fixed_paths(repo, case))


@functools.lru_cache(maxsize=None)
def fixes_named(repo, sha):
    """The commits a fixing commit names as the ones it fixes (its
    `Fixes:` trailers, the convention git's trailers carry), as this
    repository knows them."""
    said = git(repo, "log", "-n", "1", "--format=%(trailers:key=Fixes,valueonly,separator=%x00)", sha)
    out = []
    for value in said.split("\0"):
        m = re.match(r"\s*([0-9a-fA-F]{7,40})\b", value)
        if m:
            full = git(repo, "rev-parse", "--verify", "-q", m.group(1) + "^{commit}").strip()
            if full:
                out.append(full)
    return tuple(out)


def introduced_after(repo, commit, fixes):
    """The commit a fix says brought its defect in, when the tree of
    `commit` holds none of those it names: the defect came after the
    tree. None where the fix names none, or names one the tree holds, or
    one this repository does not know."""
    named = [n for sha in fixes for n in fixes_named(repo, sha)]
    if named and not any(git_ok(repo, "merge-base", "--is-ancestor", n, commit)[0] for n in named):
        return named[0]
    return None


@functools.lru_cache(maxsize=None)
def written_order(repo, shas):
    """Each commit's place in the order its history was written: after
    every commit it descends from, by committer time otherwise (`git
    rev-list --date-order`). Fixes committed in one second (a series
    applied at once, a rebase) keep the order they were written in."""
    seen = git(repo, "rev-list", "--date-order", "--reverse", *shas).split()
    at = {sha: i for i, sha in enumerate(seen)}
    return {sha: at.get(sha, len(seen)) for sha in shas}


def in_written_order(repo, cases):
    """The cases in the order their fixes were written (by the first
    commit of each, `written_order`), then by id."""
    first = {c["id"]: git(repo, "rev-parse", "--verify", "-q", (c.get("fixes") or [c["fix"]])[0] + "^{commit}").strip() for c in cases}
    at = written_order(repo, tuple(sorted({f for f in first.values() if f})))
    return sorted(cases, key=lambda c: (at.get(first[c["id"]], len(at)), c["id"]))


def one_per_fix(cases):
    """One case per fixing commit: records that name the same commits as
    their fix are one defect fixed once, and counted as two, one point at
    the fix or one silenced reproducer would be two defects found. The
    case kept is the first by id, in its place; it lists the ids of the
    others (`also`) and every record's identifier (`cves`)."""
    groups = {}
    for c in cases:
        groups.setdefault((c.get("project"), tuple(c.get("fixes") or [c["fix"]])), []).append(c)
    out = []
    for c in cases:
        group = sorted(groups[(c.get("project"), tuple(c.get("fixes") or [c["fix"]]))], key=lambda g: g["id"])
        if group[0] is not c:
            continue
        kept = dict(c)
        if len(group) > 1:
            kept["also"] = [g["id"] for g in group[1:]]
            named = [g["cve"] for g in group if g.get("cve")]
            if named:
                kept["cves"] = named
        out.append(kept)
    return out


def hunks_of(diff):
    """The hunk headers of a -U0 diff as (old start, old count, new start, new count)."""
    return [(int(m.group(1)), int(m.group(2)) if m.group(2) is not None else 1, int(m.group(3)), int(m.group(4)) if m.group(4) is not None else 1)
            for m in (HUNK.match(l) for l in diff.split("\n")) if m]


def touched(f):
    """The lines a diff of one file touches on the side before it: the
    lines it removes or rewrites, and the two lines each line it only
    adds is put between."""
    return set(f["removed"]) | {n for a in f["inserted"] for n in (a, a + 1)}


def mends_only_fixes(repo, commit, before, fixed, paths):
    """Whether a fix, applied to `before` (the tree of `commit` with earlier
    fixes in) to make the tree `fixed`, touches no line of the files
    `paths` there but lines the earlier fixes wrote. The code such a fix
    mends was written after the commit, and its defect is not in the
    commit's tree."""
    if not paths:
        return False
    lines = {path: touched(f) for path, f in diff_lines(fixed.diff(before, paths)).items()}
    if not any(lines.values()):
        return False
    for path, ns in lines.items():
        wrote = [(c, d) for _, _, c, d in hunks_of(git(repo, "diff", "--no-renames", "-U0", commit, before, "--", path)) if d]
        if not all(any(c <= n <= c + d - 1 for c, d in wrote) for n in ns):
            return False
    return True


def under(stack, files):
    """The commits of a stack (oldest first, each with the files it
    changes) that a fix of `files` may need beneath it: those that change
    one of the files, and in turn those that change a file one of them
    changes, since a commit the fix was written on may itself apply only
    on what it was written on, in a file the fix does not change. Oldest
    first. The rest of the stack changes other files and is no part of
    what the fix applies to. None of them need be a case of a set, so a
    control that puts the fix in on them holds fixes it does not count."""
    want, kept = set(files), []
    for sha, changed in reversed(stack):
        if want & set(changed):
            kept.append(sha)
            want |= set(changed)
    return kept[::-1]


def live_at(repo, commit, cases, patches, tmp, left=None):
    """The cases whose defect is in the tree of a commit, as far as code
    can tell: the fix is not in the commit's history, it applies to the
    tree, and the tree holds the code it was written for. A fix that
    applies only once an earlier one is in (two fixes in the same lines)
    is `stacked` on the tree the earlier ones leave, unless all it touches
    in the case's files is what those fixes wrote: then it mends them, not
    the commit's code. So is a fix whose text applies to the tree alone
    but that uses names the tree lacks and earlier fixes wrote (a variable
    one of them declared, outside the lines this one changes): it is made
    on top of them. A fix that names, as the commit it fixes (`Fixes:`),
    one the tree does not hold mends a defect that came after the tree,
    and one that uses names the tree lacks and no earlier fix writes was
    written for code the tree does not have: neither defect is known to be
    in the tree, and `left` (a dict, when given) says why of each.
    Returns [(case, before, on)], in the order the fixes were written,
    where `before` is the tree the fix was applied to (the commit, or a
    tree object) and `on` the commits beneath a stacked fix that it may
    need (`under`): earlier fixes of the project, whether or not they are
    cases of a set, and fixes that only mend those."""
    tree = Tree(repo, commit, os.path.join(tmp, "tree"))
    if not tree.ok:
        return []
    left = {} if left is None else left
    stack = tree.copy(os.path.join(tmp, "stack"))
    # The commits in the stack, oldest first, with the files each changes,
    # and the names each one's fix wrote into the code.
    stacked, wrote = [], {}
    out = []
    taken = {c["id"]: taken_words(repo, c, patches[c["id"]]) for c in cases if patches[c["id"]]}
    held = held_words(repo, commit, set().union(*taken.values()), tuple(sorted({p for c in cases for p in fixed_paths(repo, c)}))) if taken else frozenset()

    def put(c, mine):
        """The case's fix went onto the stack."""
        nonlocal stacked
        stacked += mine
        for sha in c.get("fixes") or [c["fix"]]:
            for w in added_words(repo, sha)[0]:
                wrote.setdefault(w, []).extend(sha for sha, _ in mine)

    for c in in_written_order(repo, cases):
        fixes = c.get("fixes") or [c["fix"]]
        # In the tree already, or not a change to the product's code: the defect is not known to be here.
        if not patches[c["id"]] or any(git_ok(repo, "merge-base", "--is-ancestor", f, commit)[0] for f in fixes):
            continue
        mine = [(sha, files) for sha, files in ((sha, fix_files(repo, sha)) for sha in fixes) if files]
        files = {p for _, fs in mine for p in fs}
        alone = tree.copy(os.path.join(tmp, "alone")).apply_all(patches[c["id"]])
        # Whether its text goes in at all, alone or on the earlier fixes: a fix that does not is no case here, and needs no reason.
        applies = lambda: alone or stack.copy(os.path.join(tmp, "try")).apply_all(patches[c["id"]])
        cause = introduced_after(repo, commit, fixes)
        if cause:
            if applies():
                left[c["id"]] = "its fix names %s as the commit it fixes, which the tree does not hold: the defect came after it" % cause[:10]
            continue
        lacking = sorted(w for w in taken.get(c["id"], ()) if w not in held)
        unwritten = [w for w in lacking if not wrote.get(w)]
        # The earlier fixes that wrote what it takes, and the files they change.
        givers = sorted({sha for w in lacking for sha in wrote.get(w, [])})
        files |= {p for sha in givers for p in fix_files(repo, sha)}
        if unwritten:
            if applies():
                left[c["id"]] = "its fix uses %s, which the tree lacks and no earlier fix writes: it was written for code the tree does not have" % ", ".join(unwritten)
            continue
        if not lacking and alone:
            out.append((c, commit, []))
            if stack.apply_all(patches[c["id"]]):
                put(c, mine)
            continue
        before = stack.written()
        # The fix stays in the stack either way: later fixes were written on top of it.
        if stack.apply_all(patches[c["id"]]):
            if not mends_only_fixes(repo, commit, before, stack, [p for p in c["file"].split(",") if p and product(p)]):
                out.append((c, before, under(stacked, files)))
            put(c, mine)
        elif lacking:
            left[c["id"]] = "its fix uses %s, which earlier fixes write, and does not apply on top of them" % ", ".join(lacking)
    return out


def to_base(n, hunks):
    """A line of a tree that earlier fixes were applied to, numbered in
    the tree before them. A line those fixes wrote is the place they
    wrote it at."""
    shift = 0
    for a, b, c, d in hunks:
        if n < (c if d else c + 1):
            break
        if d and n <= c + d - 1:
            return a if b else a + 1
        shift += d - b
    return n - shift


def hunk_to_base(a, b, hunks):
    """The old side (start, count) of a hunk of a tree that earlier fixes
    were applied to, carried back to the tree before them; `hunks` is
    that tree's diff from it. A line those fixes wrote stands for what
    they changed there: the lines they replaced, or the place they put
    lines they only added (a count of 0, as a hunk that only adds has)."""
    def span(n):
        # Line n of the tree as half-lines of the tree before it: 2m is
        # its line m, 2m + 1 the place after that line.
        shift = 0
        for a0, b0, c0, d0 in hunks:
            if n < (c0 if d0 else c0 + 1):
                break
            if d0 and n <= c0 + d0 - 1:
                return (2 * a0, 2 * (a0 + b0 - 1)) if b0 else (2 * a0 + 1, 2 * a0 + 1)
            shift += d0 - b0
        return (2 * (n - shift), 2 * (n - shift))
    if b:
        spans = [span(n) for n in range(a, a + b)]
        lo, hi = min(s for s, _ in spans), max(e for _, e in spans)
    else:
        # Lines put between a and a + 1: the place between those two, or
        # what an earlier fix changed where both of them are its own.
        above, below = span(a) if a else (0, 0), span(a + 1)
        if above == below:
            lo, hi = above
        else:
            lo = above[1] + 1 - above[1] % 2
            hi = max(lo, below[0] - 1 + below[0] % 2)
    if lo == hi and lo % 2:
        return lo // 2, 0
    first, last = (lo + 1) // 2, hi // 2
    return (first, last - first + 1) if first <= last else (lo // 2, 0)


def places(functions, repo, commit, before, patches, case, scanned, tmp):
    """Where a case's fix lands in the tree of `commit`: per function that
    holds a changed line and exists before the fix, in any of the files
    scanned (`scanned`; a case names only the file its fix changed most),
    its file, its lines, the lines the fix changes there and the fix's own
    hunks there as the old side of each (start, count). A removed or
    rewritten line is itself; added lines are the two lines they are put
    between, and are the function's only when both of those are: lines
    put just above its first line (a helper, a check of the build) or
    just below its last are outside it. For a stacked fix the lines and
    hunks are read in the tree it applies to and carried back to the
    commit's."""
    out = []
    paths = [p for p in scanned if p]
    fixed = Tree(repo, before, os.path.join(tmp, "place"))
    if not paths or not fixed.ok or not fixed.apply_all(patches):
        return out
    read = []
    for path, f in diff_lines(fixed.diff(before, paths)).items():
        if f["deleted"] or not product(path):
            continue
        old, new = git(repo, "show", "%s:%s" % (before, path)), fixed.text(path)
        placed = placed_functions(functions, path, old, new, f)
        f["functions"] = [fn["name"] for fn in placed if fn.get("before")]
        read.append((path, f, old, placed))
    # A file the fix only gives its program more to run is no place of the defect beside one whose code it changed.
    if any(not drives_only(f) for _, f, _, _ in read):
        read = [(path, f, old, placed) for path, f, old, placed in read if not drives_only(f)]
    for path, f, old, placed in read:
        base = git(repo, "show", "%s:%s" % (commit, path))
        hunks = hunks_of(git(repo, "diff", "--no-renames", "-U0", commit, before, "--", path)) if before != commit else []
        for fn in placed:
            if not fn.get("before"):
                continue
            lo, hi = fn["before"]
            mine = [n for n in f["removed"] if lo <= n <= hi] + [n for a in f["inserted"] if lo <= a < hi for n in (a, a + 1)]
            lines = sorted({to_base(n, hunks) for n in mine})
            if not lines:
                continue
            # The fix's hunks in the function: lines it removes there, or
            # lines it puts between two of its lines.
            own = [(a, b) for a, b, _, _ in f["hunks"] if (a <= hi and a + b - 1 >= lo if b else lo <= a < hi)]
            own = [list(hunk_to_base(a, b, hunks)) if hunks else [a, b] for a, b in own]
            if hunks:
                # The function's own lines in the commit's tree: asked for by a line of it.
                _, there = functions.of(path, base, base, [to_base(lo, hunks), to_base(hi, hunks)] + lines, [])
                at = next((t["before"] for t in there if t["name"] == fn["name"] and t.get("before")), None)
                if at is None:
                    continue
                lo, hi = at
            out.append({"file": path, "function": fn["name"], "lines": [lo, hi], "changed": [n for n in lines if lo <= n <= hi], "hunks": own})
    return out


def choose(live, sizes, max_files, max_kib):
    """The cases of one scan set: taken one at a time, the case that needs
    the fewest files not yet in the set first (then the earliest fix),
    while the set stays within its bounds. Cases that share files come
    out together, which is what makes a set worth one scan."""
    files, chosen, left = [], [], list(live)
    while left:
        def new_files(c):
            return [p for p in c["file"].split(",") if p not in files]
        left.sort(key=lambda c: (len(new_files(c)), c.get("fixed_on", ""), c["id"]))
        c = left.pop(0)
        more = new_files(c)
        kib = sum(sizes.get(p, 0) for p in files + more) / 1024.0
        if len(files) + len(more) > max_files or kib > max_kib:
            continue
        files += more
        chosen.append(c)
    return files, chosen


LAYERS = ("discovery", "reproduction", "patch")


def dev_lists(options, written=None):
    """The projects that are dev data, per layer. One `dev` names is dev
    data for every layer, one `dev_by_layer` names for its layer, and one
    given to reproduction for patch too, unless `dev_by_layer` names
    patch. `written` is the sets file being written again, and what it
    held stays: a project dev data for a layer there stays so, since what
    was read of a project cannot be unread (a file written before
    `dev_by_layer` has one `dev` list for every layer, and one that names
    no patch list has its reproduction list for patch). Returns (the
    lists, whether patch is named, what only `written` gave)."""
    by = options.get("dev_by_layer") or {}
    unknown = sorted(set(by) - set(LAYERS))
    if unknown:
        sys.exit("dev_by_layer names %s: the layers are %s" % (", ".join(unknown), ", ".join(LAYERS)))
    dev, written = set(options.get("dev") or []), written or {}
    old = dict(written.get("dev_by_layer") or {layer: written.get("dev") or [] for layer in LAYERS[:2]})
    named = "patch" in by or "patch" in old
    old.setdefault("patch", old.get("reproduction") or [])
    given = {layer: dev | set(by.get(layer) or []) for layer in LAYERS}
    if "patch" not in by:
        given["patch"] |= given["reproduction"]
    lists = {layer: given[layer] | set(old.get(layer) or []) for layer in LAYERS}
    kept = {layer: sorted(lists[layer] - given[layer]) for layer in (LAYERS if named else LAYERS[:2]) if lists[layer] - given[layer]}
    return lists, named, kept


def scan_sets(cases_file, out, src_dir, options, functions):
    import shutil, tempfile
    cases = one_per_fix(json.load(open(cases_file))["cases"])
    # A case of several commits names them all: every reader of a fix takes
    # `fixes` (else its one `fix`), and one that has lost them would be read
    # as its first commit alone, a partial fix in every set and check.
    partial = [c["id"] for c in cases if (c.get("vulnerable") or c.get("fixed")) and not c.get("fixes")]
    if partial:
        sys.exit("%s: %d case(s) name a vulnerable or a fixed tree and not their fixing commits (`fixes`): %s. Write the case file again "
                 "(casegen.py known, as scripts/cvebench.sh runs it)" % (cases_file, len(partial), ", ".join(partial[:5]) + (" …" if len(partial) > 5 else "")))
    try:
        with open(out) as fh:
            written = json.load(fh)
    except (OSError, ValueError):
        written = None
    lists, named, kept = dev_lists(options, written if isinstance(written, dict) else None)
    max_files, max_kib = int(options.get("max_files", 12)), float(options.get("max_kib", 320))
    min_cases, per_project = int(options.get("min_cases", 4)), int(options.get("per_project", 1))
    only = set(options.get("projects") or [])
    # The sets other files hold (`unique_against`): an id names one tree and one list of files in every sets file.
    elsewhere = {}
    for other in options.get("unique_against") or []:
        with open(other) as fh:
            for st in json.load(fh).get("sets") or []:
                elsewhere[st["id"]] = sorted(st.get("files") or [])
    projects = {}
    for c in cases:
        if not only or c["project"] in only:
            projects.setdefault(c["project"], []).append(c)
    sets, tmp = [], tempfile.mkdtemp(prefix="ngnomes-sets-")
    for project, mine in sorted(projects.items()):
        repo = os.path.join(src_dir, project)
        if not os.path.isdir(os.path.join(repo, ".git")):
            print("  %s: no clone under %s (scripts/cvebench.sh makes one)" % (project, src_dir))
            continue
        patches = {c["id"]: fix_patches(repo, c) for c in mine}
        # `at`: a tree and files somebody chose, to score a scan that was
        # made before the sets were: {"project": {"commit": sha, "files": […]}}.
        given = (options.get("at") or {}).get(project)
        # The trees a set may be scanned at: the one before each case's fix.
        commits = {}
        for rev in ([given["commit"]] if given else [c.get("vulnerable") or c["fix"] + "^" for c in mine]):
            sha = git(repo, "rev-parse", rev).strip()
            if sha:
                commits.setdefault(sha, int(git(repo, "log", "-n", "1", "--format=%ct", sha).strip() or 0))
        # Per tree, the cases whose fix applies but whose defect is not known to be in it, and why.
        not_in = {sha: {} for sha in commits}
        live = {sha: live_at(repo, sha, mine, patches, tmp, not_in[sha]) for sha in commits}

        def size(sha, path):
            return int(git(repo, "cat-file", "-s", "%s:%s" % (sha, path)).strip() or 0)

        remaining = {c["id"] for c in mine}
        for _ in range(1 if given else per_project):
            best = None
            for sha, here in live.items():
                left = [c for c, _, _ in here if c["id"] in remaining]
                if given:
                    # The cases with a file among those that were scanned.
                    files = list(given["files"])
                    chosen = [c for c in left if set(c["file"].split(",")) & set(files)]
                    sizes = {p: size(sha, p) for p in files}
                else:
                    sizes = {p: size(sha, p) for p in sorted({p for c in left for p in c["file"].split(",") if p})}
                    files, chosen = choose(left, sizes, max_files, max_kib)
                # The most cases; between equals the later tree. Nothing here knows how a scan fared.
                key = (len(chosen), commits[sha], sha)
                if best is None or key > best[0]:
                    best = (key, sha, files, chosen, sizes)
            if best is None or (best[0][0] < min_cases and not given):
                break
            _, sha, files, chosen, sizes = best
            before = {c["id"]: b for c, b, _ in live[sha]}
            beneath = {c["id"]: on for c, _, on in live[sha]}
            entries = []
            for c in chosen:
                entry = {"id": c["id"], "fixes": c.get("fixes") or [c["fix"]], "fixed_on": c.get("fixed_on", ""),
                         "places": places(functions, repo, sha, before[c["id"]], patches[c["id"]], c, files, tmp)}
                if before[c["id"]] != sha:
                    entry["stacked"] = True
                    entry["on"] = beneath[c["id"]]
                if c.get("cwe"):
                    entry["family"] = functions.family(c["cwe"])
                for k in ("cve", "cves", "also", "cwe", "severity", "note"):
                    if c.get(k):
                        entry[k] = c[k]
                entries.append(entry)
            splits = {layer: "dev" if project in lists[layer] else "held-out" for layer in LAYERS}
            # The cases of these files whose fix applies to the tree but whose defect is not known to be in it, by name.
            known = {c["id"]: c for c in mine}
            unknown = [{"case": cid, "why": why} for cid, why in sorted(not_in[sha].items()) if set(known[cid]["file"].split(",")) & set(files)]
            ident = "%s-%s" % (project.lower(), sha[:10])
            made = {s["id"] for s in sets}
            if (ident in elsewhere and elsewhere[ident] != sorted(files)) or ident in made:
                # Another set of this tree, in another file or in this one, has other files: this one is told apart by its own.
                import hashlib
                ident += "-" + hashlib.sha256("\n".join(sorted(files)).encode()).hexdigest()[:6]
            # And by its place among the sets of this tree, where even its files are theirs.
            ident = next(i for i in [ident] + ["%s-%d" % (ident, n) for n in range(2, len(sets) + 3)] if i not in made)
            sets.append({"id": ident, "project": project, "repo": mine[0]["repo"], "commit": sha,
                         "committed_on": git(repo, "log", "-n", "1", "--format=%cs", sha).strip(),
                         "split": splits["discovery"], "splits": splits, "files": files,
                         "kib": round(sum(sizes.get(p, 0) for p in files) / 1024.0), "cases": entries, **({"not_in_tree": unknown} if unknown else {})})
            remaining -= {c["id"] for c in chosen}
    shutil.rmtree(tmp, ignore_errors=True)
    comment = ("Generated by scripts/setbench.sh --generate from %s: per project, the tree before one case's fix at which the most "
               "cases' fixes still apply, and the files those cases name. A scan of a set is given the files and nothing else. "
               "`places` says where each fix lands in that tree (function, its lines, the lines the fix changes, the old side of "
               "the fix's hunks there), by code; a `stacked` fix applies only on top of earlier fixes of the project, the "
               "commits `on` lists (it may also use what they wrote). One case stands for each fixing commit (`also` names the "
               "records it stands for besides its own). `not_in_tree` names the cases of the set's files whose fix applies to the "
               "tree but whose defect is not known to be in it, and why. `splits` is by project and layer: a project is `dev` for a layer when the tool was tuned on it "
               "or its scans were read to change that layer (`dev_by_layer`; patch follows reproduction unless named), every other "
               "is `held-out`; `split` is the discovery split.") % os.path.basename(cases_file)
    by_layer = {layer: sorted(lists[layer]) for layer in (LAYERS if named else LAYERS[:2])}
    with open(out, "w") as fh:
        json.dump({"_comment": comment, "dev": by_layer["discovery"], "dev_by_layer": by_layer, "sets": sets}, fh, indent=1)
        fh.write("\n")
    print("%d scan set(s) from %d case(s) -> %s" % (len(sets), len(cases), out))
    print("  dev data, per layer: " + "; ".join("%s %s" % (layer, ", ".join(sorted(lists[layer])) or "none") for layer in LAYERS)
          + ("" if named else " (patch follows reproduction)"))
    for layer, names in kept.items():
        print("  kept from the file written again, dev for %s: %s" % (layer, ", ".join(names)))
    for st in sets:
        placed = sum(1 for c in st["cases"] if c["places"])
        other = ", ".join("%s %s" % (layer, st["splits"][layer]) for layer in LAYERS[1:] if st["splits"][layer] != st["split"])
        print("  %-28s %-8s %s  %2d case(s), %d with a function to point at, %2d file(s), %d KiB%s" % (
            st["id"], st["split"], st["committed_on"], len(st["cases"]), placed, len(st["files"]), st["kib"], " (%s)" % other if other else ""))
        for u in st.get("not_in_tree") or []:
            print("    not known to be in the tree: %s: %s" % (u["case"], u["why"]))


def fixed_files(sets_file, set_id, src_dir, out):
    """Each fix of a scan set as file contents, for the check that runs a
    scan's reproducers with the fix in (`upstream_check`): per case, the
    product files the fix changes, as they are in the set's tree and as
    they are with the fix applied. A fix that applies only on top of
    earlier ones (`stacked`, whether or not its text applies to the tree
    alone: it may use what they wrote) carries what those change as
    `base`: the set's earlier fixes, and the commits its case lists
    beneath it (`on`), each put in once. One that does not apply on top of
    those is tried on the set's earlier fixes alone, merged with what the
    tree has. The fixes are taken in the order they were written
    (`in_written_order`)."""
    import shutil, tempfile
    st = next(s for s in json.load(open(sets_file))["sets"] if s["id"] == set_id)
    repo, commit = os.path.join(src_dir, st["project"]), st["commit"]
    tmp = tempfile.mkdtemp(prefix="ngnomes-fixed-")
    tree = Tree(repo, commit, os.path.join(tmp, "tree"))
    stack = tree.copy(os.path.join(tmp, "stack"))
    applied = set()

    def changes(after):
        out = []
        for path in git_ok(repo, "diff", "--cached", "--no-renames", "--name-only", commit, env=after.env)[1].decode("utf-8", "replace").split("\n"):
            if path:
                had, before = git_ok(repo, "show", "%s:%s" % (commit, path))
                out.append({"path": path, "before": before.decode("utf-8", "replace") if had else None, "after": after.text(path)})
        return out

    records = []
    for c in in_written_order(repo, st["cases"]):
        patches = fix_patches(repo, {"fix": c["fixes"][0], "fixes": c["fixes"]})
        alone = tree.copy(os.path.join(tmp, "alone"))
        rec = {"case": c["id"], "changes": [], "base": []}
        # A stacked fix is put in on what it was written on, even where its text applies alone.
        if patches and not c.get("stacked") and alone.apply_all(patches):
            rec["changes"] = changes(alone)
            if stack.apply_all(patches):
                applied.update(c["fixes"])
        elif patches:
            # The commits beneath it first, those not in yet; none of them
            # stays if the fix does not apply on top of them, and the fix
            # is then tried on the stack as it is.
            kept = stack.copy(os.path.join(tmp, "kept"))
            beneath = [sha for sha in c.get("on") or [] if sha not in applied]
            for first in ([beneath, []] if beneath else [[]]):
                if stack.apply_all([p for p in (fix_patch(repo, sha) for sha in first) if p]):
                    base = changes(stack)
                    if stack.apply_all(patches):
                        rec["base"], rec["changes"] = base, changes(stack)
                        applied.update(first + c["fixes"])
                        break
                    shutil.copyfile(kept.path, stack.path)
        records.append(rec)
    shutil.rmtree(tmp, ignore_errors=True)
    json.dump(records, open(out, "w"))
    print("%d fix(es) of %s -> %s (%d not applicable to the set's tree)" % (len(records), set_id, out, sum(1 for r in records if not r["changes"])))


def control_tree(sets_file, set_id, src_dir, tree_dir, out):
    """The control of a scan set, in a checkout of the set's commit at
    `tree_dir` (a worktree of the clone under `src_dir`): the set's fixes
    applied in the order they were written (`in_written_order`: after
    every fix they descend from, by the first commit's time otherwise),
    each as written or merged with what the tree has there, and none of a
    fix whose merge conflicts. A stacked fix goes in on top of the
    commits its case lists beneath it (`on`), which need not be cases of
    the set, and where it does not apply so, on the tree as it is, as an
    unstacked fix does. They are applied in an index of their own and the
    tree they make is then written to the checkout's files, so a fix that
    does not apply leaves nothing behind. A commit goes in once, and a
    case whose commits are all in is fixed. Writes to `out` the cases
    whose fix is in and those whose fix is not: the scoreboard leaves the
    second out of the control."""
    import shutil, tempfile
    st = next(s for s in json.load(open(sets_file))["sets"] if s["id"] == set_id)
    repo = os.path.join(src_dir, st["project"])
    if git(tree_dir, "rev-parse", "HEAD").strip() != st["commit"]:
        sys.exit("%s is not a checkout of %s's commit %s" % (tree_dir, set_id, st["commit"][:10]))
    tmp = tempfile.mkdtemp(prefix="ngnomes-control-")
    stack = Tree(tree_dir, st["commit"], os.path.join(tmp, "control"))
    patch = {}
    for c in st["cases"]:
        for sha in (c.get("on") or []) + c["fixes"]:
            if sha not in patch:
                patch[sha] = fix_patch(repo, sha)
    applied, fixed, left = set(), [], []
    for c in in_written_order(repo, st["cases"]):
        beneath = [sha for sha in c.get("on") or [] if sha not in applied]
        own = [sha for sha in c["fixes"] if sha not in applied]
        # On the commits beneath it, as the fix was written; failing that,
        # on the tree as it is.
        put = None
        if stack.ok and any(patch[sha] for sha in c["fixes"]):
            put = next((todo for todo in ([beneath + own, own] if beneath else [own]) if stack.apply_all([patch[sha] for sha in todo if patch[sha]])), None)
        if put is not None:
            applied.update(put)
            fixed.append(c["id"])
        else:
            left.append(c["id"])
    tree = stack.written() if stack.ok else ""
    shutil.rmtree(tmp, ignore_errors=True)
    if not tree or not git_ok(tree_dir, "read-tree", "-u", "--reset", tree)[0]:
        sys.exit("the control of %s could not be written to %s" % (set_id, tree_dir))
    with open(out, "w") as fh:
        json.dump({"set": set_id, "fixed": fixed, "not_fixed": left}, fh, indent=1)
        fh.write("\n")
    print("%d of %d fixes in%s -> %s" % (len(fixed), len(st["cases"]), "; not applied: " + ", ".join(left) if left else "", out))


if __name__ == "__main__":
    argv = sys.argv[1:]
    helper = argv[argv.index("--") + 1:] if "--" in argv else []
    argv = argv[: argv.index("--")] if "--" in argv else argv
    mode = argv[0] if argv else ""
    if mode == "self" and len(argv) == 5 and helper:
        self_cases(argv[1], int(argv[2]), argv[3], json.loads(argv[4]), Functions(helper))
    elif mode == "known" and len(argv) == 5 and helper:
        known_cases(argv[1], argv[2], argv[3], json.loads(argv[4]), Functions(helper))
    elif mode == "sets" and len(argv) == 5 and helper:
        scan_sets(argv[1], argv[2], argv[3], json.loads(argv[4]), Functions(helper))
    elif mode == "control" and len(argv) == 6:
        control_tree(argv[1], argv[2], argv[3], argv[4], argv[5])
    elif mode == "fixed" and len(argv) == 5:
        fixed_files(argv[1], argv[2], argv[3], argv[4])
    elif mode == "bench-cases" and len(argv) == 5:
        with open(argv[4]) as fh:
            sets_data = json.load(fh)
        for row in bench_rows(json.load(open(argv[1]))["cases"], [c for c in argv[2].split(",") if c], argv[3], sets_data):
            print(row)
    else:
        sys.exit("usage: casegen.py self REPO N OUT RULES_JSON -- FIX_FUNCTIONS… | casegen.py known RECORDS.json OUT SRC_DIR RULES_JSON -- FIX_FUNCTIONS…"
                 " | casegen.py sets CASES.json OUT SRC_DIR OPTIONS_JSON -- FIX_FUNCTIONS… | casegen.py control SETS.json SET_ID SRC_DIR TREE_DIR OUT.json | casegen.py fixed SETS.json SET_ID SRC_DIR OUT.json"
                 " | casegen.py bench-cases CASES.json IDS SPLIT SETS.json")
