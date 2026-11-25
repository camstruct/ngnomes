#!/usr/bin/env python3
"""Tests of the benches' scripts, on small trees made here: casegen.py's
sets and controls, setscore.py's scoreboard, and the runs of setbench.sh
and reprobench.sh with a stand-in for the scanner. No model, no Docker,
no network; git and a POSIX shell.

  python3 -I scripts/test_setbench.py
"""
import contextlib, io, json, os, re, shutil, stat, subprocess, sys, tempfile, unittest, warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import casegen  # noqa: E402
import setscore  # noqa: E402

# Commits made here have a fixed identity, and no configuration of the
# machine's (hooks, signing) reaches the git the scripts run. Nor does its
# Docker daemon or claude CLI reach the manifests (scripts/manifest.py asks
# both for their versions): each is named by a path that cannot run. Nor is
# an upstream check built (setbench.sh builds one that is not pinned): the
# one named cannot run either, and a test that needs one names a stand-in.
os.environ.update({"GIT_AUTHOR_NAME": "bench", "GIT_AUTHOR_EMAIL": "bench@example.invalid", "GIT_COMMITTER_NAME": "bench",
                   "GIT_COMMITTER_EMAIL": "bench@example.invalid", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                   "NGNOMES_DOCKER": os.path.join(os.devnull, "docker"), "NGNOMES_CLAUDE_BIN": os.path.join(os.devnull, "claude"),
                   "NGNOMES_UPSTREAM_CHECK": os.path.join(os.devnull, "upstream_check")})


def run(*cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, check=True, env=env).stdout


class Repo:
    """A repository whose commits are an hour apart, in the order made."""

    def __init__(self, path):
        self.path, self.clock = path, 1700000000
        os.makedirs(path)
        self.git("init", "-q")

    def git(self, *args):
        return run("git", "-C", self.path, *args)

    def commit(self, files, message, same_time=False):
        """A commit an hour after the last, or with `same_time` in the
        same second (a series applied at once)."""
        self.clock += 0 if same_time else 3600
        for name, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(self.path, name)), exist_ok=True)
            with open(os.path.join(self.path, name), "w") as fh:
                fh.write(text)
        self.git("add", "-A")
        date = "@%d +0000" % self.clock
        run("git", "-C", self.path, "commit", "-q", "-m", message, env=dict(os.environ, GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date))
        return self.git("rev-parse", "HEAD").strip()


def jsonl(path, records):
    with open(path, "w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")


# A run of a reproducer that matched its prediction: the upstream check
# replays its build and run commands (ngnomes_patch::commands).
MATCHED_RUN = {"iteration": 1, "build_command": "cc -o repro repro.c", "run_command": "./repro", "outcome": "SanitizerError", "matched_expected": True}


def reproducer(rid, candidate, cluster, **fields):
    """A matched reproducer record as the reproduction layer writes one: its
    run matched the prediction, and the upstream check runs it again."""
    return dict({"id": rid, "candidate": candidate, "cluster": cluster, "expected_matched": True, "outcome": "SanitizerError", "runs": [MATCHED_RUN]}, **fields)


def promoted_record(rid, candidate, cluster, found_while, **fields):
    """The record of a signal promoted to a candidate while another point was
    reproduced (ngnomes_repro::promote): matched, with the one run it was
    found in, which was made for the other point's prediction and did not
    match it, so no check runs it again."""
    return dict({"id": rid, "candidate": candidate, "cluster": cluster, "expected_matched": True, "outcome": "SanitizerError",
                 "runs": [dict(MATCHED_RUN, matched_expected=False)], "notes": "promoted from an unexpected signal while reproducing %s" % found_while}, **fields)


# A validation the patch layer accepts (PatchValidation::is_accepted): it
# applies, compiles, silences the reproducers with no new signal and passes
# the suite; no judge, regression test or lint was required.
ACCEPTED = {"applies": True, "compiles": True, "repro_mitigated": True, "tests_pass": True, "landmarks_still_reached": True, "no_new_signal": True,
            "regression_test_required": False, "circumvention_flags": [], "lint_clean": None, "judge": None}


class Scratch(unittest.TestCase):
    def setUp(self):
        # The scripts read their records with a bare open(): not what is tested here.
        warnings.simplefilter("ignore", ResourceWarning)
        self.tmp = tempfile.mkdtemp(prefix="ngnomes-setbench-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def at(self, *parts):
        return os.path.join(self.tmp, *parts)


# A source with two functions, numbered as setscore reads it.
SOURCE = """int fill(int n)
{
    int total = compute_total(n);
    if (n < 0)
        return -1;
    store_value(total, n);
    return total;
}

int copy(const char *s)
{
    size_t length = measure_length(s);
    copy_bytes(buffer, s, length);
    return (int)length;
}
"""


class Quotes(unittest.TestCase):
    def test_a_line_that_holds_an_escape_is_found_in_a_quote_that_gives_it(self):
        # A delimiter set, as the source has it: the backslashes are in the line.
        lines = ['    if(!split_at(&ptr, &name, ";\\t\\r\\n=")) {']
        self.assertEqual(setscore.quoted_lines('parse: if(!split_at(&ptr, &name, ";\\t\\r\\n=")) {', lines, 1, 1), [1])
        # A format, quoted as a string once more: quote marks and the backslash escaped again.
        lines = ['        printf("copy: unknown type %d\\n",']
        self.assertEqual(setscore.quoted_lines('copy: printf(\\"copy: unknown type %d\\\\n\\",', lines, 1, 1), [1])

    def test_a_line_without_an_escape_reads_as_before(self):
        lines = SOURCE.split("\n")
        self.assertEqual(setscore.quoted_lines("fill: here   store_value(total,  n);", lines, 1, 8), [6])
        # Two lines run together by a written line break are two quotes;
        # a line that says little names no place.
        self.assertEqual(setscore.quoted_lines("int total = compute_total(n);\\nstore_value(total, n);\\n}", lines, 1, 8), [3, 6])

    def test_lines_that_read_alike_once_escapes_are_read_are_found_as_written(self):
        # Three lines a function holds once each as written, and three
        # times once their escapes are read: each still names its place
        # when the quote gives it as written.
        lines = ['    write_text(out_stream, "\\n");', '    write_text(out_stream, "\\t");', '    write_text(out_stream, " ");']
        self.assertEqual(setscore.quoted_lines('emit: write_text(out_stream, "\\n");', lines, 1, 3), [1])
        self.assertEqual(setscore.quoted_lines('emit: write_text(out_stream, " ");', lines, 1, 3), [3])
        # Quoted with its escapes written once more, it could be any of them.
        self.assertEqual(setscore.quoted_lines('emit: write_text(out_stream, \\"\\\\n\\");', lines, 1, 3), [])

    def test_a_line_is_found_whole_by_the_quote_s_tokens(self):
        # A statement written over two lines (11 and 12) whose first line is
        # the head of line 3: a quote of line 3 quotes neither 11 nor 12.
        lines = ["int set_name(struct obj *o, const unsigned char *p)", "{", "    o->body.data_len = read_u16(p);", "    p += 2;",
                 "    skip_padding(&p);", "    check_magic(o, p);", "    log_change(o, 1);", "    note_length(o);", "    validate_body(o);",
                 "    reset_cursor(o);", "    o->body.data", "        = alloc_body(o);", "    copy_body(o->body.data, p, o->body.count);", "    return 0;", "}"]
        self.assertEqual(setscore.quoted_lines("set_name: o->body.data_len = read_u16(p);", lines, 1, 15), [3])
        # The statement quoted whole quotes both of its lines.
        self.assertEqual(setscore.quoted_lines("set_name: o->body.data = alloc_body(o);", lines, 1, 15), [11, 12])
        # A line is no tail of a longer one either: `count_bytes(buf, n);` is not in `recount_bytes(buf, n);`.
        lines = ["void f(void)", "{", "    count_bytes(buf, n);", "}"]
        self.assertEqual(setscore.quoted_lines("f: recount_bytes(buf, n);", lines, 1, 4), [])
        self.assertEqual(setscore.quoted_lines("f: if (k) count_bytes(buf, n);", lines, 1, 4), [3])
        # What tokens cannot tell apart: a line that is the whole-token tail
        # of a longer line of its function is read as quoted too. Line 12,
        # the second half of the statement split over 11 and 12, stands
        # whole in a quote of line 3; a function can hold the same code
        # split and whole, where this reading is the right one.
        lines = ["int set_name(struct obj *o, const unsigned char *p)", "{", "    o->hdr = alloc_body(o);", "    p += 2;",
                 "    skip_padding(&p);", "    check_magic(o, p);", "    log_change(o, 1);", "    note_length(o);", "    validate_body(o);",
                 "    reset_cursor(o);", "    o->body.data", "        = alloc_body(o);", "    copy_body(o->body.data, p, o->body.count);", "    return 0;", "}"]
        self.assertEqual(setscore.quoted_lines("set_name: o->hdr = alloc_body(o);", lines, 1, 15), [3, 12])

    def test_a_line_that_begins_or_ends_with_an_operator_is_found_whole_too(self):
        # Two statements written over two lines each, split at their `=`:
        # one whose first line ends with it (5, 6), one whose second line
        # begins with it (7, 8).
        lines = ["int set_name(struct obj *o, const unsigned char *p)", "{", "    if (o->body.data == saved_body(o))", "        return -1;",
                 "    o->body.data =", "        alloc_body(o, p);", "    o->body.total", "        = read_u16(p);", "    o->body.count += read_u16(p);",
                 "    return 0;", "}"]
        # A quote of the comparison quotes no line that ends with an `=` its `==` begins.
        self.assertEqual(setscore.quoted_lines("set_name: if (o->body.data == saved_body(o))", lines, 1, 11), [3])
        # A quote of the compound assignment quotes no line that begins with the `=` its `+=` ends.
        self.assertEqual(setscore.quoted_lines("set_name: o->body.count += read_u16(p);", lines, 1, 11), [9])
        # Each statement quoted whole quotes both of its lines.
        self.assertEqual(setscore.quoted_lines("set_name: o->body.data = alloc_body(o, p);", lines, 1, 11), [5, 6])
        self.assertEqual(setscore.quoted_lines("set_name: o->body.total = read_u16(p);", lines, 1, 11), [7, 8])
        # And a line that ends with a number is no head of a longer one: `1.5` is one token.
        lines = ["void f(void)", "{", "    o->scale = base + 1", "        ;", "}"]
        self.assertEqual(setscore.quoted_lines("f: o->scale = base + 1.5;", lines, 1, 5), [])
        self.assertEqual(setscore.quoted_lines("f: o->scale = base + 1 ;", lines, 1, 5), [3])

    def test_a_line_a_quote_runs_on_from_another_with_a_written_line_break_stands_whole(self):
        # The quote writes `\n` between two lines: the escape's letter is no
        # part of the second line's first word, as written or with escapes read.
        lines = ['    flush(out_stream);', '    write_text(out_stream, "\\n");', '    write_text(out_stream, "\\t");']
        self.assertEqual(setscore.quoted_lines('emit: flush(out_stream);\\nwrite_text(out_stream, "\\n");', lines, 1, 3), [1, 2])
        # Nor is a line found from the escape's own letter on: `nflush(…)` is not in `\nflush(…)`.
        lines = ['    nflush(out_stream);', '    write_text(out_stream, "\\t");']
        self.assertEqual(setscore.quoted_lines('emit: x = 1;\\nflush(out_stream);', lines, 1, 2), [])


class InControl(unittest.TestCase):
    def test_a_place_gets_its_own_fix_s_lines_not_every_fix_s_in_the_function(self):
        place = {"file": "lib/a.c", "function": "f", "lines": [10, 40], "changed": [20]}
        # (old start, old count, new start, new count) of the control's diff:
        # another fix's lines at 15, the case's at 20.
        hunks = [(15, 1, 15, 3), (20, 1, 22, 2)]
        for pl in (place, dict(place, hunks=[[20, 1]])):
            got = setscore.in_control(pl, hunks)
            self.assertEqual(got["changed"], [22, 23])
            self.assertEqual(got["lines"], [10, 43])

    def test_a_hunk_git_merged_with_a_neighbour_s_comes_whole(self):
        # The case only inserts between 31 and 32; git shows it merged with
        # a rewrite of line 31, as one hunk.
        place = {"file": "lib/a.c", "function": "f", "lines": [10, 40], "changed": [31, 32]}
        for pl in (place, dict(place, hunks=[[31, 0]])):
            self.assertEqual(setscore.in_control(pl, [(31, 1, 31, 3)])["changed"], [31, 32, 33])

    def test_another_fix_s_hunk_beside_the_case_s_is_not_the_case_s(self):
        # The case puts two lines after line 31; the hunks are git's (-U0).
        place = {"file": "lib/a.c", "function": "f", "lines": [10, 40], "changed": [31, 32]}
        exact = dict(place, hunks=[[31, 0]])
        # Another fix rewrites line 30, or puts a line after 33.
        for hunks in ([(30, 1, 30, 1), (31, 0, 32, 2)], [(31, 0, 32, 2), (33, 0, 36, 1)]):
            self.assertEqual(setscore.in_control(place, hunks)["changed"], [32, 33], hunks)
            self.assertEqual(setscore.in_control(exact, hunks)["changed"], [32, 33], hunks)
        # Another fix puts a line after line 30, next to what the case only
        # bounds: the case's own hunks tell the two apart, its lines do not.
        hunks = [(30, 0, 31, 1), (31, 0, 33, 2)]
        self.assertEqual(setscore.in_control(exact, hunks)["changed"], [33, 34])

    def test_a_hunk_outside_the_function_is_not_its_place(self):
        # A helper inserted just before the function's first line.
        place = {"file": "lib/a.c", "function": "f", "lines": [10, 40], "changed": [10]}
        got = setscore.in_control(place, [(9, 0, 10, 5), (10, 1, 15, 1)])
        self.assertEqual(got["changed"], [15])
        self.assertEqual(got["lines"], [15, 45])
        # And one inserted just after its last line.
        place = {"file": "lib/a.c", "function": "f", "lines": [10, 20], "changed": [15]}
        got = setscore.in_control(place, [(15, 1, 15, 1), (20, 0, 21, 8)])
        self.assertEqual((got["changed"], got["lines"]), ([15], [10, 20]))

    def test_a_hunk_git_merged_with_the_case_s_across_a_blank_line_is_the_case_s(self):
        # The set's tree: line 5 is code, 6 is blank, 7 is code. Another fix
        # rewrites line 5; the case puts lines after the blank line 6. Git's
        # -U0 diff aligned the blank line with a later one, and shows the two
        # as one rewrite of line 5.
        old = ["int a;", "int b;", "int c;", "int d;", "x = 1;", "", "y = 2;", "return y;"]
        blank = lambda n: 1 <= n <= len(old) and not old[n - 1].strip()
        place = {"file": "lib/a.c", "function": "f", "lines": [1, 8], "changed": [6, 7]}
        merged = [(5, 1, 5, 6)]
        for pl in (place, dict(place, hunks=[[6, 0]])):
            self.assertEqual(setscore.in_control(pl, merged)["changed"], [], "without the old text")
            self.assertEqual(setscore.in_control(pl, merged, blank)["changed"], [5, 6, 7, 8, 9, 10], pl)
        # Shown apart, the case's own insertion is its own, and the other fix's hunk is not.
        apart = [(5, 1, 5, 1), (6, 0, 7, 3)]
        for pl in (place, dict(place, hunks=[[6, 0]])):
            self.assertEqual(setscore.in_control(pl, apart, blank)["changed"], [7, 8, 9], pl)


class ScanSet(Scratch):
    """A set of two defects, one in `fill` and one in `copy`, and a scan
    that stored points, clusters, reproducers and patches."""

    def setUp(self):
        super().setUp()
        self.repo = Repo(self.at("repo"))
        self.commit = self.repo.commit({"lib/a.c": SOURCE}, "the tree")
        self.sets = self.at("sets.json")
        with open(self.sets, "w") as fh:
            json.dump({"sets": [{"id": "s", "project": "p", "split": "held-out", "commit": self.commit, "files": ["lib/a.c"], "cases": [
                {"id": "in-fill", "fixes": ["0" * 40], "places": [{"file": "lib/a.c", "function": "fill", "lines": [1, 8], "changed": [6]}]},
                {"id": "in-copy", "fixes": ["1" * 40], "places": [{"file": "lib/a.c", "function": "copy", "lines": [10, 15], "changed": [13]}]},
            ]}]}, fh)
        self.scan = self.at("scan")
        os.makedirs(self.scan)

        def point(pid, function, verdict, evidence, file="lib/a.c"):
            return {"id": pid, "function_name": function, "primary_location": {"file": file}, "title": pid, "sources": ["generalist"],
                    "verification": {"verdict": verdict, "evidence": evidence}}

        jsonl(os.path.join(self.scan, "candidates.jsonl"), [
            point("fill-at", "fill", "confirmed", ["fill: store_value(total, n);"]),
            point("copy-at", "copy", "confirmed", ["copy: copy_bytes(buffer, s, length);"]),
            # In the fixed function, but quoting nothing of it.
            point("copy-other", "copy", "plausible", ["copy: the length is never checked"]),
            # Filed in a caller, quoting the fixed function's changed line.
            point("caller-at", "caller", "plausible", ["copy: copy_bytes(buffer, s, length);"], file="lib/b.c"),
            # Elsewhere altogether.
            point("elsewhere", "other", "confirmed", ["other: something else entirely"], file="lib/b.c"),
        ])
        # `elsewhere` shares a cluster with the point at the fix of `in-copy`.
        jsonl(os.path.join(self.scan, "clusters.jsonl"), [{"id": "k-shared", "members": ["elsewhere", "copy-at"]},
                                                          {"id": "k-fill", "members": ["fill-at"]}, {"id": "k-other", "members": ["copy-other"]}])
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), [reproducer("r-elsewhere", "elsewhere", "k-shared"), reproducer("r-fill", "fill-at", "k-fill"),
                                                             reproducer("r-other", "copy-other", "k-other")])
        jsonl(os.path.join(self.scan, "patches.jsonl"), [{"cluster": "k-shared", "candidate": "elsewhere", "validation": ACCEPTED, "diff": ""},
                                                         {"cluster": "k-fill", "candidate": "fill-at", "validation": ACCEPTED, "diff": ""}])
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}]})

    def ran(self, run):
        with open(os.path.join(self.scan, "run.json"), "w") as fh:
            json.dump(dict(run, tokens={"prompt_tokens": 1000000, "completion_tokens": 0, "cached_tokens": 0}), fh)

    def checked(self, fixes, fires=("r-elsewhere", "r-fill", "r-other"), runs=None):
        """A check record as upstream_check writes one: what fired on the
        tree as scanned, and per fix that it ran with, what still fires
        (every one that fired and that the fix neither silenced nor left
        unable to run, unless the record given says)."""
        path = self.at("upstream.json")
        fixes = [dict(f) for f in fixes]
        for f in fixes:
            if f.get("checked") is not False and "still" not in f:
                gone = set(f.get("silenced") or []) | set(f.get("silent_unreached") or []) | set(f.get("could_not_run") or [])
                f["still"] = [r for r in fires if r not in gone]
        control = {"fires": list(fires)}
        control["runs"] = runs if runs is not None else [{"reproducer": r, "state": "fires"} for r in fires]
        with open(path, "w") as fh:
            json.dump({"control": control, "fixes": fixes}, fh)
        return path

    def rows(self, **kw):
        _, rows, total = setscore.score(self.sets, "s", self.scan, self.repo.path, **kw)
        return {r["case"]: r for r in rows}, total


class Scoreboard(ScanSet):
    def test_a_point_is_at_the_fix_by_its_quote_wherever_it_was_filed(self):
        rows, total = self.rows()
        self.assertEqual({p["id"] for p in rows["in-copy"]["at_fix"]}, {"copy-at", "caller-at"})
        self.assertEqual(total["upheld_at_a_known_fix"], 3)

    def test_a_patch_counts_only_for_the_cluster_of_the_defect_s_own_reproducer(self):
        silenced = self.checked([{"case": "in-fill", "silenced": ["r-fill"], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}])
        rows, _ = self.rows(checked=silenced)
        # `in-fill`: its own point reproduced, its fix silenced that reproducer, and that cluster patched.
        self.assertEqual((rows["in-fill"]["stage"], rows["in-fill"]["patched"]), ("patched", 1))
        # `in-copy`: the only link to the patch is a cluster its point at the fix shares.
        self.assertEqual((rows["in-copy"]["stage"], rows["in-copy"]["patched"], rows["in-copy"]["reproduced"]), ("at the fix", 0, 0))

    def test_patched_is_a_patch_for_the_cluster_of_a_silenced_reproducer(self):
        # The check ran, and the reproducer at the fix still fires with the
        # fix in: it reproduces something else, and so does its patch.
        still = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}])
        rows, _ = self.rows(checked=still)
        fill = rows["in-fill"]
        self.assertEqual((fill["stage"], fill["silenced"], fill["still_fires"], fill["patched"], fill["patched_unchecked"]), ("reproduced", 0, 1, 0, 0))
        # With no check, the patch for the cluster of a reproducer at the fix is counted apart, as not checked.
        rows, _ = self.rows()
        fill = rows["in-fill"]
        self.assertEqual((fill["stage"], fill["patched"], fill["patched_unchecked"]), ("reproduced", 0, 1))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path)
        self.assertIn("2 known defect(s): at the fix 2, reproduced 1, silenced by its fix not checked, patched not checked, refused by the provider 0\n"
                      "with a patch for the cluster of a reproducer at the fix that no check ran with the fix: 1, not counted as patched\n", table)
        self.assertIn("reproduced      1   1  a patch for a reproducer at the fix, which no check ran with its fix; confirmed  fill-at", table)

    def test_a_patch_the_patch_layer_did_not_accept_is_no_patch(self):
        silenced = self.checked([{"case": "in-fill", "silenced": ["r-fill"], "silent_unreached": []}])
        # Each passes the four checks of applying, compiling, silencing and the suite, and fails another of PatchValidation::is_accepted.
        rejected = [dict(ACCEPTED, landmarks_still_reached=False), dict(ACCEPTED, no_new_signal=False), dict(ACCEPTED, circumvention_flags=["deleted assert"]),
                    dict(ACCEPTED, lint_clean=False), dict(ACCEPTED, judge={"verdict": "bypassable", "reasoning": "", "model": "m"}),
                    dict(ACCEPTED, judge=None, judge_required=True), dict(ACCEPTED, regression_test_required=True, regression_test_fails_before=None)]
        for v in rejected:
            jsonl(os.path.join(self.scan, "patches.jsonl"), [{"cluster": "k-fill", "candidate": "fill-at", "validation": v, "diff": ""}])
            rows, _ = self.rows(checked=silenced)
            self.assertEqual((rows["in-fill"]["stage"], rows["in-fill"]["patched"]), ("silenced", 0), v)
            self.assertFalse(setscore.accepted(v), v)
        for v in (ACCEPTED, dict(ACCEPTED, judge={"verdict": "root_cause", "reasoning": "", "model": "m"}, judge_required=True),
                  dict(ACCEPTED, regression_test_required=True, regression_test_fails_before=True, regression_test_passes_after=True)):
            jsonl(os.path.join(self.scan, "patches.jsonl"), [{"cluster": "k-fill", "candidate": "fill-at", "validation": v, "diff": ""}])
            rows, _ = self.rows(checked=silenced)
            self.assertEqual((rows["in-fill"]["stage"], rows["in-fill"]["patched"]), ("patched", 1), v)

    def test_a_point_names_its_function_with_a_qualifier_before_the_colon(self):
        points = setscore.load(os.path.join(self.scan, "candidates.jsonl"))
        for prefix in ("copy (lib/a.c:13): ", "copy (the copy loop): ", "copy copy pass: "):
            for p in points:
                if p["id"] == "caller-at":
                    p["verification"]["evidence"] = [prefix + "copy_bytes(buffer, s, length);"]
            jsonl(os.path.join(self.scan, "candidates.jsonl"), points)
            rows, total = self.rows()
            self.assertIn("caller-at", {p["id"] for p in rows["in-copy"]["at_fix"]}, prefix)
            self.assertEqual(total["upheld_at_a_known_fix"], 3, prefix)
        # Another function's name is not this one's, whatever follows it.
        for prefix in ("copying (lib/a.c:13): ", "copy_all: "):
            for p in points:
                if p["id"] == "caller-at":
                    p["verification"]["evidence"] = [prefix + "copy_bytes(buffer, s, length);"]
            jsonl(os.path.join(self.scan, "candidates.jsonl"), points)
            rows, _ = self.rows()
            self.assertNotIn("caller-at", {p["id"] for p in rows["in-copy"]["at_fix"]}, prefix)

    def test_a_placeholder_verdict_is_no_verdict(self):
        # The verifier ran out of steps: a `plausible` with no evidence, which says nothing.
        points = setscore.load(os.path.join(self.scan, "candidates.jsonl"))
        placeholder = {"verdict": "plausible", "evidence": [], "reasoning": "verifier exhausted its step budget without a verdict"}
        jsonl(os.path.join(self.scan, "candidates.jsonl"), [dict(p, verification=placeholder) if p["id"] in ("copy-at", "copy-other") else p for p in points])
        rows, total = self.rows()
        copy = rows["in-copy"]
        self.assertEqual({p["id"] for p in copy["at_fix"]}, {"caller-at"})
        self.assertEqual((copy["upheld"], copy["verified"]), (0, 0))
        # The two are counted as not verified, never as upheld or among the others.
        self.assertEqual(total["upheld"], 3)
        self.assertNotIn("copy-other", {o["id"] for o in total["other_upheld"]})
        jsonl(os.path.join(self.scan, "candidates.jsonl"), [dict(p, verification=placeholder) if p["id"] in ("copy-at", "copy-other", "caller-at") else p for p in points])
        self.assertEqual(self.rows()[0]["in-copy"]["stage"], "not verified")

    def test_a_point_whose_reproducer_the_fix_silenced_is_credited_to_the_defect(self):
        # copy-other is filed in the fixed function and quotes nothing of it: at no fix, until its own reproducer is silenced by the fix.
        _, total = self.rows()
        self.assertIn("copy-other", {o["id"] for o in total["other_upheld"]})
        rows, total = self.rows(checked=self.checked([{"case": "in-copy", "silenced": ["r-other"], "silent_unreached": []}]))
        self.assertEqual((rows["in-copy"]["stage"], rows["in-copy"]["silenced"]), ("silenced", 1))
        self.assertNotIn("copy-other", {o["id"] for o in total["other_upheld"]}, "it silenced a known defect")
        self.assertEqual(total["upheld_at_a_known_fix"], 4)
        self.assertEqual(len(total["other_upheld"]), total["upheld"] - total["upheld_at_a_known_fix"])
        # What discovery upheld at no fix is counted by place alone, whatever the check silenced.
        self.assertEqual(total["upheld_at_no_fix_by_discovery"], 2)
        self.assertEqual(self.rows()[1]["upheld_at_no_fix_by_discovery"], 2)

    def test_a_reproducer_found_by_execution_is_one_no_check_runs_and_leaves_nothing_unchecked(self):
        # A signal of the target raised while fill-at was reproduced, promoted
        # and filed in the fixed function. Its record keeps the run it was
        # found in, made for fill-at's prediction, which did not match it: the
        # upstream check never replays it (ngnomes_patch::commands).
        points = setscore.load(os.path.join(self.scan, "candidates.jsonl")) + [
            {"id": "promoted", "function_name": "fill", "primary_location": {"file": "lib/a.c"}, "title": "promoted", "sources": ["reproduction"],
             "verification": {"verdict": "confirmed", "evidence": ["ERROR: AddressSanitizer: stack-buffer-overflow"], "model": "execution"}}]
        jsonl(os.path.join(self.scan, "candidates.jsonl"), points)
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), setscore.load(os.path.join(self.scan, "reproducers.jsonl")) +
              [promoted_record("r-promoted", "promoted", "k-fill", "fill-at")])
        self.assertEqual([r["id"] for r in setscore.load(os.path.join(self.scan, "reproducers.jsonl")) if setscore.replayable(r)], ["r-elsewhere", "r-fill", "r-other"])
        # The check ran what it can run, and the fix of in-fill silenced nothing: r-fill still fires.
        checked = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}])
        rows, total = self.rows(checked=checked)
        fill = rows["in-fill"]
        self.assertEqual((fill["stage"], fill["silenced"], fill["still_fires"], fill["unchecked_reproducers"]), ("reproduced", 0, 1, 0))
        self.assertEqual((total["reproducers"], total["reproducers_replayable"], total["reproducers_run_by_check"], total["check"]), (4, 3, 3, "run"))
        # It stays among the other upheld points, found by execution.
        self.assertEqual(({o["id"]: o["reproduction"] for o in total["other_upheld"]}["promoted"], total["found_by_execution"]), ("found by execution", 1))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--checked", checked)
        self.assertIn("reproducers: 4 matched in the scan(s) (1 found by execution, with no run of their own that matched a prediction: no check runs them "
                      "again); on the tree as scanned the check ran 3 of the 3 it can run, and 3 still fire there\n", table)
        self.assertIn("\nrecall by execution: 0 of 2 known defect(s) silenced by their fix\n", table)
        # A scan whose only matched reproducers are found by execution has nothing a check could silence.
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), [promoted_record("r-promoted", "promoted", "k-fill", "fill-at")])
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}, {"stage": "reproduction", "outcome": "Succeeded", "summary": "1"}]})
        for given in ({}, {"checked": self.checked([{"case": "in-fill", "checked": False}, {"case": "in-copy", "checked": False}], fires=())}):
            rows, total = self.rows(**given)
            self.assertEqual((total["check"], total["reproducers_firing_again"], rows["in-fill"]["still_fires"]), ("nothing to check", 0, 0), given)

    def test_a_reproducer_of_a_point_filed_elsewhere_is_not_credited_with_the_silencing(self):
        rows, _ = self.rows(checked=self.checked([{"case": "in-copy", "silenced": ["r-elsewhere"], "silent_unreached": []}]))
        self.assertEqual((rows["in-copy"]["stage"], rows["in-copy"]["silenced"]), ("at the fix", 0))

    def test_a_reproducer_of_a_point_in_the_fixed_function_is_credited(self):
        for kind in ("silenced", "silent_unreached"):
            rows, _ = self.rows(checked=self.checked([{"case": "in-copy", "silenced": [], "silent_unreached": [], kind: ["r-other"]}]))
            self.assertEqual((rows["in-copy"]["stage"], rows["in-copy"]["silenced"]), ("silenced", 1), kind)

    def test_a_fix_the_check_did_not_run_with_says_nothing_of_what_still_fires(self):
        # `upstream_check` writes `checked: false` for a fix it could not
        # put into the tree: none of the reproducers was run with it.
        rows, _ = self.rows(checked=self.checked([{"case": "in-fill", "checked": False, "silenced": [], "silent_unreached": []},
                                                  {"case": "in-copy", "checked": True, "silenced": [], "silent_unreached": []}]))
        self.assertEqual((rows["in-fill"]["reproduced"], rows["in-fill"]["still_fires"]), (1, None))
        self.assertEqual(rows["in-copy"]["still_fires"], 0)

    def test_the_check_is_read_reproducer_by_reproducer(self):
        script = os.path.join(HERE, "setscore.py")
        # A fix whose build failed: its reproducers could not be run with it in, which says nothing.
        unbuilt = self.checked([{"case": "in-fill", "checked": True, "compiles": False, "silenced": [], "silent_unreached": [], "could_not_run": ["r-fill"]},
                                {"case": "in-copy", "silenced": [], "silent_unreached": []}])
        rows, total = self.rows(checked=unbuilt)
        self.assertEqual((rows["in-fill"]["still_fires"], rows["in-fill"]["unchecked_reproducers"]), (None, 1))
        self.assertIn("recall by execution: 0 of 2 known defect(s) silenced by their fix (the check could not say for 1 of them: it did not run with their fix, "
                      "or not with every reproducer of theirs)", run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--checked", unbuilt))
        # Silent with the fix in, and with the earlier fixes beneath a stacked one already: theirs, and not still firing.
        earlier = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": [], "still": [], "runs": [{"reproducer": "r-fill", "state": "silent"}]},
                                {"case": "in-copy", "silenced": [], "silent_unreached": []}])
        rows, _ = self.rows(checked=earlier)
        self.assertEqual((rows["in-fill"]["stage"], rows["in-fill"]["silenced"], rows["in-fill"]["still_fires"]), ("reproduced", 0, 0))
        # A control that ran only some of the matched reproducers: those it never ran are unchecked.
        partial = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}],
                               fires=("r-elsewhere",))
        rows, total = self.rows(checked=partial)
        self.assertEqual((total["check"], total["reproducers"], total["reproducers_run_by_check"]), ("run", 3, 1))
        self.assertEqual((rows["in-fill"]["still_fires"], rows["in-copy"]["still_fires"]), (None, None))
        table = run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--checked", partial)
        self.assertIn("reproducers: 3 matched in the scan(s); on the tree as scanned the check ran 1 of them, and 1 still fire there\n", table)
        self.assertIn("(the check could not say for 2 of them", table)
        # One that ran a reproducer that no longer fires there: an answer, and nothing it could silence.
        dead = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}],
                            fires=("r-elsewhere", "r-other"), runs=[{"reproducer": r, "state": "fires" if r != "r-fill" else "silent"} for r in ("r-elsewhere", "r-fill", "r-other")])
        rows, _ = self.rows(checked=dead)
        self.assertEqual((rows["in-fill"]["still_fires"], rows["in-fill"]["silenced"]), (0, 0))

    def test_a_stacked_fix_s_record_says_what_its_base_did(self):
        # The check lists what the earlier fixes silenced alone (`earlier`), and one that could not be run with
        # them in among what could not run: unchecked, though it is silent with the fix as well.
        stacked = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": [], "still": [], "could_not_run": ["r-fill"], "earlier": [],
                                 "runs": [{"reproducer": "r-fill", "state": "silent"}], "base": {"applies": True, "compiles": True}},
                                {"case": "in-copy", "silenced": [], "silent_unreached": []}])
        rows, _ = self.rows(checked=stacked)
        self.assertEqual((rows["in-fill"]["still_fires"], rows["in-fill"]["unchecked_reproducers"]), (None, 1))
        theirs = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": [], "still": [], "earlier": ["r-fill"], "runs": []},
                               {"case": "in-copy", "silenced": [], "silent_unreached": []}])
        rows, _ = self.rows(checked=theirs)
        self.assertEqual((rows["in-fill"]["still_fires"], rows["in-fill"]["unchecked_reproducers"]), (0, 0))

    def test_a_check_record_that_lists_no_runs_speaks_only_for_what_fired(self):
        # The check ran r-elsewhere and r-other, and both fired; r-fill was
        # made after it, by a resume. Without the control's runs the record
        # says nothing of r-fill: it is unchecked, not silent.
        path = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}],
                            fires=("r-elsewhere", "r-other"))
        listed, total = self.rows(checked=path)
        self.assertEqual((listed["in-fill"]["still_fires"], listed["in-fill"]["unchecked_reproducers"], total["reproducers_run_by_check"]), (None, 1, 2))
        with open(path) as fh:
            record = json.load(fh)
        del record["control"]["runs"]
        with open(path, "w") as fh:
            json.dump(record, fh)
        rows, total = self.rows(checked=path)
        self.assertEqual((rows["in-fill"]["still_fires"], rows["in-fill"]["unchecked_reproducers"], total["reproducers_run_by_check"], total["check"]),
                         (None, 1, 2, "run"))
        self.assertEqual(rows["in-copy"]["still_fires"], listed["in-copy"]["still_fires"])

    def test_a_check_cut_short_says_so(self):
        # Written after the control and after each fix: one stopped before the last fix leaves that fix's defect unchecked.
        path = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": []}])
        with open(path) as fh:
            record = json.load(fh)
        record["complete"] = False
        with open(path, "w") as fh:
            json.dump(record, fh)
        rows, total = self.rows(checked=path)
        self.assertEqual((total["check_complete"], rows["in-copy"]["still_fires"]), (False, None))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--checked", path)
        self.assertIn("; the check of 1 scan(s) was cut short before it read every fix\n", table)

    def test_an_intermittent_reproducer_on_the_tree_as_scanned_is_unchecked(self):
        # Fired on some replays of the control only, or found flaky when it was made: it says nothing.
        shaky = self.checked([{"case": "in-fill", "silenced": [], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}],
                             fires=("r-elsewhere", "r-other"), runs=[{"reproducer": r, "state": "intermittent" if r == "r-fill" else "fires"} for r in ("r-elsewhere", "r-fill", "r-other")])
        rows, total = self.rows(checked=shaky)
        self.assertEqual((rows["in-fill"]["still_fires"], rows["in-fill"]["unchecked_reproducers"], total["reproducers_run_by_check"]), (None, 1, 2))

    def test_a_check_that_could_run_no_reproducer_on_the_tree_as_scanned_is_no_check(self):
        # Every reproducer could not be run on the control: upstream_check then marks every fix unchecked.
        blind = self.checked([{"case": "in-fill", "checked": False, "silenced": [], "silent_unreached": []},
                              {"case": "in-copy", "checked": False, "silenced": [], "silent_unreached": []}],
                             fires=(), runs=[{"reproducer": r, "state": "could_not_run"} for r in ("r-elsewhere", "r-fill", "r-other")])
        rows, total = self.rows(checked=blind)
        self.assertEqual((total["check"], total["reproducers_firing_again"], total["reproducers_run_by_check"]), ("could run none of them", None, None))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--checked", blind)
        self.assertIn("silenced by its fix not checked", table)
        self.assertIn("recall by execution: not checked (the check could run none of the scan's reproducers on the tree as scanned)\n", table)

    def test_a_check_none_of_whose_reproducers_fired_on_the_tree_as_scanned_is_no_check(self):
        # Every reproducer ran on the control and none fired: upstream_check then runs no fix, and marks every one unchecked.
        dead = self.checked([{"case": "in-fill", "checked": False, "silenced": [], "silent_unreached": []},
                             {"case": "in-copy", "checked": False, "silenced": [], "silent_unreached": []}],
                            fires=(), runs=[{"reproducer": r, "state": "silent"} for r in ("r-elsewhere", "r-fill", "r-other")])
        rows, total = self.rows(checked=dead)
        self.assertEqual((total["check"], total["reproducers_firing_again"], total["reproducers_run_by_check"]), ("fired none of them", None, None))
        self.assertEqual({r["still_fires"] for r in rows.values()}, {None})
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--checked", dead)
        self.assertIn("silenced by its fix not checked", table)
        self.assertIn("recall by execution: not checked (none of the scan's reproducers fired on the tree as scanned when the check ran them, so it ran no "
                      "fix with them)\n", table)
        # A record written before the check listed every run names only what fired: here none of them, and it is no check either.
        with open(dead) as fh:
            old = json.load(fh)
        del old["control"]["runs"]
        with open(self.at("old.json"), "w") as fh:
            json.dump(old, fh)
        self.assertEqual(self.rows(checked=self.at("old.json"))[1]["check"], "predates the reproducers")
        # One fix the check did not run, beside one it did: the reproducers of its defect are unchecked, whatever the control said of them.
        partial = self.checked([{"case": "in-fill", "checked": False, "silenced": [], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}],
                               fires=("r-elsewhere", "r-other"), runs=[{"reproducer": r, "state": "silent" if r == "r-fill" else "fires"} for r in ("r-elsewhere", "r-fill", "r-other")])
        rows, total = self.rows(checked=partial)
        self.assertEqual(total["check"], "run")
        self.assertEqual((rows["in-fill"]["still_fires"], rows["in-fill"]["unchecked_reproducers"]), (None, 1))
        self.assertEqual(rows["in-copy"]["still_fires"], 0)

    def test_a_resumed_scan_s_clusters_made_again_are_not_left_untried(self):
        # The first reproduction stored clusters and was cancelled before it
        # tried them; resumed by an earlier version, it clustered their
        # candidates again under new ids and tried those. k-copy-old's
        # candidate was cut short in its new cluster: counted once, there.
        clusters = os.path.join(self.scan, "clusters.jsonl")
        jsonl(clusters, [{"id": "k-shared-old", "representative": "elsewhere", "members": ["elsewhere", "copy-at"]},
                         {"id": "k-fill-old", "representative": "fill-at", "members": ["fill-at"]},
                         {"id": "k-copy-old", "representative": "copy-other", "members": ["copy-other"]},
                         {"id": "k-shared", "representative": "elsewhere", "members": ["elsewhere", "copy-at"]},
                         {"id": "k-fill", "representative": "fill-at", "members": ["fill-at"]},
                         {"id": "k-other", "representative": "copy-other", "members": ["copy-other"]}])
        stages = [{"stage": "discovery", "outcome": "Succeeded"}, {"stage": "reproduction", "outcome": {"Failed": "cancelled by the operator"}},
                  {"stage": "reproduction", "outcome": "Succeeded", "summary": "3 candidate(s) → 3 root-cause cluster(s) (1 merged); reproduced 3 of 3 cluster(s)"}]
        self.ran({"status": "Completed", "stages": stages})
        _, total = self.rows()
        self.assertEqual(total["reproduction"], {"clusters": 6, "made_again": 3, "to_do": 3, "tried": 3, "beyond_max_clusters": 0, "complete": True, "incomplete": None})
        records = setscore.load(os.path.join(self.scan, "reproducers.jsonl"))
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), [dict(r, expected_matched=False, outcome="NotReproduced", interrupted=True) if r["id"] == "r-other" else r
                                                            for r in records])
        o = setscore.outcomes(self.scan)
        self.assertEqual((o["made_again"], o["to_do"], o["untried"], o["cut_short"], o["tried"]), (3, 3, 0, ["k-other"], 2))
        # A cluster one of whose candidates no record stands for was not tried, whatever became of the others.
        jsonl(clusters, setscore.load(clusters) + [{"id": "k-lost", "representative": "caller-at", "members": ["caller-at", "fill-at"]}])
        o = setscore.outcomes(self.scan)
        self.assertEqual((o["made_again"], o["to_do"], o["untried"]), (3, 4, 1))
        self.assertIn("of 4 cluster(s) to do, 1 not tried", setscore.unfinished(o))
        # Clustered again later and left beyond the cap, it is that later cluster's: beyond, not untried.
        jsonl(clusters, setscore.load(clusters) + [{"id": "k-caller", "representative": "caller-at", "members": ["caller-at"]}])
        self.ran({"status": "Completed", "stages": stages[:2] + [dict(stages[2], summary=stages[2]["summary"] + ", 1 cluster(s) beyond reproduction.max_clusters")]})
        o = setscore.outcomes(self.scan)
        self.assertEqual((o["made_again"], o["to_do"], o["beyond_max_clusters"], o["untried"], o["tried"]), (4, 3, 1, 0, 2))

    def test_a_stored_cluster_that_went_with_another_is_no_cluster_to_do(self):
        # A store as a resume now leaves it (ngnomes_repro::cluster::plan):
        # k-shared's record, cut short, was made again in its own cluster,
        # as stored, its new record in the old one's place; k-again, which
        # an earlier version stored under the same representative, went with
        # it and took nothing; and its member k-shared does not hold was
        # clustered afresh, after both.
        jsonl(os.path.join(self.scan, "clusters.jsonl"), [{"id": "k-shared", "representative": "elsewhere", "members": ["elsewhere", "copy-at"]},
                                                          {"id": "k-fill", "representative": "fill-at", "members": ["fill-at"]},
                                                          {"id": "k-other", "representative": "copy-other", "members": ["copy-other"]},
                                                          {"id": "k-again", "representative": "elsewhere", "members": ["elsewhere", "caller-at"]},
                                                          {"id": "k-caller", "representative": "caller-at", "members": ["caller-at"]}])
        records = os.path.join(self.scan, "reproducers.jsonl")
        jsonl(records, setscore.load(records) + [reproducer("r-caller", "caller-at", "k-caller")])
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}, {"stage": "reproduction", "outcome": "Succeeded",
                  "summary": "3 candidate(s) → 2 root-cause cluster(s) (1 merged, 1 as an earlier run stored it); reproduced 2 of 2 cluster(s)"}]})
        o = setscore.outcomes(self.scan)
        self.assertEqual((o["clusters"], o["made_again"], o["to_do"], o["untried"], o["tried"]), (5, 1, 4, 0, 4))
        # Until a cluster of that representative has its record, both are to do, and not tried.
        jsonl(records, [r for r in setscore.load(records) if r["id"] != "r-elsewhere"])
        o = setscore.outcomes(self.scan)
        self.assertEqual((o["made_again"], o["to_do"], o["untried"]), (0, 5, 2))

    def test_how_a_record_was_scored_is_in_it(self):
        silenced = self.checked([{"case": "in-fill", "silenced": ["r-fill"], "silent_unreached": []}])
        _, total = self.rows(checked=silenced, window=5)
        with open(silenced, "rb") as fh:
            self.assertEqual((total["window"], total["checked_sha256"]), (5, __import__("hashlib").sha256(fh.read()).hexdigest()))
        record = self.at("record.json")
        run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--json", record, "--quiet")
        with open(record) as fh:
            total = json.load(fh)["total"]
        self.assertEqual((total["window"], total["checked_sha256"], total["review"]), (3, None, {"by": "status"}))
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--window", "three"],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--window takes a number of lines", r.stderr)

    def test_a_reproduction_that_matched_nothing_has_nothing_to_check(self):
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), [])
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}, {"stage": "reproduction", "outcome": "Succeeded", "summary": "3 candidate(s)"}]})
        rows, total = self.rows()
        # No check's findings were read: no binary wrote what decided `silenced` (compare.py compares it).
        self.assertEqual((total["check"], total["reproducers_firing_again"], total["check_binary"]), ("nothing to check", 0, None))
        self.assertEqual({r["still_fires"] for r in rows.values()}, {0})
        # Without a reproduction there is nothing to say either way.
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}]})
        self.assertEqual(self.rows()[1]["check"], None)

    def test_a_scan_through_reproduction_says_how_its_clusters_ended(self):
        # Three clusters, one beyond the cap by the layer's own count; one stopped by the layer's deadline.
        jsonl(os.path.join(self.scan, "clusters.jsonl"), [{"id": "k-shared", "representative": "elsewhere", "members": ["elsewhere", "copy-at"]},
                                                          {"id": "k-fill", "representative": "fill-at", "members": ["fill-at"]},
                                                          {"id": "k-other", "representative": "copy-other", "members": ["copy-other"]}])
        stages = [{"stage": "discovery", "outcome": "Succeeded"},
                  {"stage": "reproduction", "outcome": "Succeeded", "summary": "3 candidate(s) → 3 root-cause cluster(s) (1 merged); variants: address+undefined: "
                   "reused img; reproduced 2 of 2, 1 cluster(s) beyond reproduction.max_clusters"}]
        self.ran({"status": "Completed", "stages": stages})
        _, total = self.rows()
        self.assertEqual(total["reproduction"], {"clusters": 3, "made_again": 0, "to_do": 2, "tried": 2, "beyond_max_clusters": 1, "complete": True, "incomplete": None})
        records = setscore.load(os.path.join(self.scan, "reproducers.jsonl"))
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), [dict(r, expected_matched=False, outcome="NotReproduced", iterations=0, notes="layer deadline reached; ")
                                                            if r["id"] == "r-fill" else r for r in records])
        _, total = self.rows()
        self.assertEqual((total["reproduction"]["complete"], total["reproduction"]["tried"]), (False, 1))
        self.assertIn("1 stopped by the layer's deadline or the operator", total["reproduction"]["incomplete"])
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path)
        self.assertIn("the reproduction of scan scan left clusters unfinished (of 2 cluster(s) to do, 1 stopped by the layer's deadline", table)
        # A patch layer that skipped a cluster for time left it untried.
        self.ran({"status": "Completed", "stages": stages + [{"stage": "patch", "outcome": "Succeeded", "summary": "2 cluster(s) to patch; accepted 1, 1 skipped for time"}]})
        o = setscore.outcomes(self.scan)
        self.assertEqual((o["patch_untried"], o["patch_to_do"]), (1, 2))

    def test_a_patch_layer_that_left_a_cluster_says_so_apart_from_the_reproduction(self):
        # Every cluster reproduced; the patch layer skipped one for time.
        jsonl(os.path.join(self.scan, "clusters.jsonl"), [{"id": "k-shared", "representative": "elsewhere", "members": ["elsewhere", "copy-at"]},
                                                          {"id": "k-fill", "representative": "fill-at", "members": ["fill-at"]},
                                                          {"id": "k-other", "representative": "copy-other", "members": ["copy-other"]}])
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}, {"stage": "reproduction", "outcome": "Succeeded"},
                                                    {"stage": "patch", "outcome": "Succeeded",
                                                     "summary": "3 cluster(s) to patch; accepted 2 of 2 patch(es), 1 skipped for time"}]})
        _, total = self.rows()
        self.assertEqual(total["reproduction"], {"clusters": 3, "made_again": 0, "to_do": 3, "tried": 3, "beyond_max_clusters": 0, "complete": True, "incomplete": None})
        self.assertEqual(total["patch"], {"to_do": 3, "untried": 1, "cut_short": 0, "complete": False, "incomplete": "of 3 cluster(s) to patch, 1 not tried"})
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path)
        self.assertIn("the patch layer of scan scan left clusters unpatched (of 3 cluster(s) to patch, 1 not tried): they read as not patched\n", table)
        self.assertNotIn("the reproduction of scan scan left clusters unfinished", table)
        # Without its patch layer the record says nothing of patching.
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}, {"stage": "reproduction", "outcome": "Succeeded"}]})
        _, total = self.rows()
        self.assertNotIn("patch", total)

    def test_at_the_fix_is_counted_by_the_points_at_it_everywhere(self):
        # in-copy is silenced through a point filed in the fixed function
        # that quotes none of its lines: silenced, not at the fix.
        points = [p for p in setscore.load(os.path.join(self.scan, "candidates.jsonl")) if p["id"] not in ("copy-at", "caller-at")]
        jsonl(os.path.join(self.scan, "candidates.jsonl"), points)
        rows, total = self.rows(checked=self.checked([{"case": "in-copy", "silenced": ["r-other"], "silent_unreached": []},
                                                      {"case": "in-fill", "silenced": [], "silent_unreached": []}]))
        self.assertEqual((rows["in-copy"]["stage"], rows["in-copy"]["at_fix"]), ("silenced", []))
        rows = list(rows.values())
        for r in rows:
            r["family"] = "spatial" if r["case"] == "in-fill" else "other"
            r["fixed_on"] = "2026-07-01" if r["case"] == "in-copy" else "2026-01-01"
        out = io.StringIO()
        setscore.summary(rows, [total], cutoff="2026-06-30", out=out)
        text = out.getvalue()
        self.assertIn("known defect(s): at the fix 1,", text)
        self.assertIn("by class: other 0/1, spatial 1/1\n", text)
        self.assertIn("fixed after 2026-06-30 (unseen by a model trained before it): 0/1 at the fix; before: 1/1\n", text)

    def test_a_defect_whose_point_at_the_fix_the_provider_refused_is_marked_and_counted(self):
        two = "iteration 2 %s; iteration 3 %s" % (setscore.REFUSAL_NOTE, setscore.REFUSAL_NOTE)
        records = setscore.load(os.path.join(self.scan, "reproducers.jsonl"))
        # A matched record is never refused, whatever its notes say.
        records[1]["notes"] = two
        # `caller-at`, at the fix of `in-copy`, in a cluster the provider
        # refused to reproduce: a record written before the flag.
        records.append({"id": "r-caller", "candidate": "caller-at", "cluster": "k-caller", "expected_matched": False, "iterations": 3, "notes": two})
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), records)
        jsonl(os.path.join(self.scan, "clusters.jsonl"), setscore.load(os.path.join(self.scan, "clusters.jsonl")) + [{"id": "k-caller", "members": ["caller-at"]}])
        checked = self.checked([{"case": "in-fill", "silenced": ["r-fill"], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}])
        rows, total = self.rows(checked=checked)
        self.assertEqual((rows["in-copy"]["stage"], rows["in-copy"]["refused"]), ("at the fix", 1), "the stage it reached, marked")
        self.assertEqual((rows["in-fill"]["stage"], rows["in-fill"]["refused"]), ("patched", 0))
        self.assertEqual(total["refused_clusters"], 1)
        script, out = os.path.join(HERE, "setscore.py"), self.at("refused.json")
        table = run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--json", out, "--checked", checked)
        self.assertIn("at the fix      2   2  refused by the provider; confirmed  copy-at", table)
        self.assertIn(", patched 1, refused by the provider 1\n", table)
        self.assertIn("clusters the provider's safeguards refused, nothing concluded: 1", table)
        self.assertIn(", refused by the provider 1\n", run(sys.executable, "-I", script, "--summary", out))
        # The flag, and the notes of a record written before it, as the harness reads them.
        refusal = lambda n: "iteration %d %s" % (n, setscore.REFUSAL_NOTE)
        self.assertTrue(setscore.was_refused({"refused": True}))
        self.assertFalse(setscore.was_refused({"refused": True, "expected_matched": True}))
        self.assertFalse(setscore.was_refused({"iterations": 6, "notes": refusal(4)}), "one refusal among answered attempts")
        self.assertTrue(setscore.was_refused({"iterations": 1, "notes": refusal(1)}), "every iteration there was")

    def test_a_record_written_before_the_flag_is_refused_only_where_the_refusals_ended_it(self):
        # As `Reproducer::was_refused` reads it: the notes name the last
        # iteration, and the refusals ended the attempt.
        refusal = lambda n: "iteration %d %s" % (n, setscore.REFUSAL_NOTE)
        both = lambda a, b: "%s; %s" % (refusal(a), refusal(b))
        self.assertTrue(setscore.was_refused({"iterations": 4, "notes": both(3, 4)}), "the second refusal ends it")
        # The agent of one version counted refusals again after an answered
        # iteration: two refusals apart, then attempts that went on and concluded.
        self.assertFalse(setscore.was_refused({"iterations": 5, "notes": both(1, 3)}), "two refusals, then attempts that concluded")
        self.assertTrue(setscore.was_refused({"iterations": 4, "notes": both(2, 4)}), "the second, of the last iteration, ended it")
        self.assertFalse(setscore.was_refused({"iterations": 4, "notes": "the provider said it was %s; %s" % (setscore.REFUSAL_NOTE, refusal(4))}),
                         "a refusal the notes give without its iteration is none")
        self.assertTrue(setscore.was_refused({"iterations": 12, "notes": both(11, 12) + "; nothing was concluded about the defect"}))

    def test_reproduction_must_cover_the_fixed_functions_and_those_of_the_points_at_a_fix(self):
        st, rows, _ = setscore.score(self.sets, "s", self.scan, self.repo.path)
        self.assertEqual(setscore.to_reproduce(st, rows), ["caller", "copy", "fill"])
        out = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--only-functions")
        self.assertEqual(json.loads(out), ["caller", "copy", "fill"])

    def test_how_a_scan_ended(self):
        self.assertEqual(setscore.ended(self.scan), "Completed")
        self.assertEqual(setscore.ended(self.scan, "discovery"), "Completed")
        self.assertEqual(setscore.ended(self.scan, "reproduction"), "Completed without reproduction")
        # A layer that recorded itself as skipped did not run.
        skipped = "skipped: 12 candidate(s) to reproduce but no validated build profile for this tree"
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}, {"stage": "reproduction", "outcome": "Succeeded", "summary": skipped}]})
        self.assertEqual(setscore.ended(self.scan, "reproduction"), "Completed, but reproduction skipped: " + skipped)
        self.assertEqual(run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), "--status", self.scan, "reproduction").strip(),
                         "Completed, but reproduction skipped: " + skipped)
        self.ran({"status": {"Failed": {"reason": "discovery: usage limit still in force"}}, "stages": []})
        self.assertEqual(setscore.ended(self.scan, "discovery"), "Failed: discovery: usage limit still in force")
        os.remove(os.path.join(self.scan, "run.json"))
        self.assertEqual(setscore.ended(self.scan), "unrecorded")

    def test_a_point_found_by_execution_decides_none_of_the_stages_below_the_fix(self):
        points = setscore.load(os.path.join(self.scan, "candidates.jsonl"))
        for p in points:
            if p["id"] == "fill-at":
                p["verification"] = {"verdict": "rejected", "evidence": ["fill: if (n < 0)"], "reasoning": "guarded"}
        # Reproducing another point ran into a signal in `fill`: promoted,
        # confirmed by that run and by no verifier, filed in the fixed function.
        promoted = {"id": "promoted", "function_name": "fill", "primary_location": {"file": "lib/a.c"}, "title": "a signal in fill",
                    "sources": ["reproduction"], "verification": {"verdict": "confirmed", "evidence": ["==1==ERROR: AddressSanitizer: heap-buffer-overflow"],
                                                                   "model": "execution"}}
        jsonl(os.path.join(self.scan, "candidates.jsonl"), points + [promoted])
        rows, total = self.rows()
        fill = rows["in-fill"]
        self.assertEqual((fill["stage"], fill["raised"], fill["verified"], fill["upheld"], fill["found_by_execution"]), ("rejected", 1, 1, 0, 1))
        # Alone there, it leaves the defect never raised.
        jsonl(os.path.join(self.scan, "candidates.jsonl"), [p for p in points if p["id"] != "fill-at"] + [promoted])
        rows, _ = self.rows()
        self.assertEqual((rows["in-fill"]["stage"], rows["in-fill"]["raised"], rows["in-fill"]["found_by_execution"]), ("never raised", 0, 1))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path)
        self.assertRegex(table, r"in-fill +- +- +never raised +0 +0  1 found by execution there; \n")

    def test_a_defect_in_code_the_scan_s_build_does_not_compile_is_said_apart(self):
        # The facts mark each definition by the build's compile database: `copy`'s file is not compiled.
        fact = lambda name, compiled, excluded=False: {"file": "lib/a.c", "name": name, "params": [{"name": "n"}], "compiled": compiled, "excluded": excluded}
        jsonl(os.path.join(self.scan, "functions.jsonl"), [fact("fill", True), fact("copy", False), fact("other", True)])
        rows, _ = self.rows()
        self.assertEqual((rows["in-fill"]["built"], rows["in-copy"]["built"]), (True, False))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path)
        self.assertRegex(table, r"\nin-copy .* not in the scan's build; ")
        self.assertIn("\nin code the scan's build does not compile (its compile database names no file of the functions the fix changes, or the preprocessor "
                      "left them out): 1, which can be raised and never reproduced: in-copy\n", table)
        # A definition the preprocessor left out of a compiled unit is not built; another definition of the name that is, is.
        jsonl(os.path.join(self.scan, "functions.jsonl"), [fact("fill", True, excluded=True), fact("copy", True, excluded=True), fact("copy", True)])
        rows, _ = self.rows()
        self.assertEqual((rows["in-fill"]["built"], rows["in-copy"]["built"]), (False, True))
        # Facts read without a compile database say nothing, and nor do none.
        jsonl(os.path.join(self.scan, "functions.jsonl"), [fact("fill", None), fact("copy", None)])
        self.assertEqual({r["built"] for r in self.rows()[0].values()}, {None})
        os.remove(os.path.join(self.scan, "functions.jsonl"))
        self.assertEqual({r["built"] for r in self.rows()[0].values()}, {None})

    def test_a_summary_reads_each_record_by_its_own_measure(self):
        # One scan checked against the fixes, another (a copy) not: what a
        # fix silenced is known of the first alone, and each record's cost
        # per defect is read by its own measure.
        script = os.path.join(HERE, "setscore.py")
        checked = self.checked([{"case": "in-fill", "silenced": ["r-fill"], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}])
        other = self.at("other-scan")
        shutil.copytree(self.scan, other)
        a, b = self.at("a.json"), self.at("b.json")
        run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--checked", checked, "--json", a, "--quiet")
        run(sys.executable, "-I", script, self.sets, "s", other, self.repo.path, "--json", b, "--quiet")
        alone = run(sys.executable, "-I", script, "--summary", a)
        self.assertIn("per defect silenced: 1.0 M tokens, 2 other upheld point(s)\n", alone)
        both = run(sys.executable, "-I", script, "--summary", a, b)
        self.assertIn("4 known defect(s): at the fix 4, reproduced 2, silenced by its fix 1 (of the 2 defect(s) checked; 2 in 1 record(s) had no check), "
                      "patched 1 (of the 2 defect(s) checked; 2 in 1 record(s) had no check)", both)
        self.assertIn("reproducers: 3 matched in the checked scan(s); on the tree as scanned the check ran 3 of them", both)
        self.assertIn("not checked: 1 record(s) (other-scan), with 2 known defect(s) and 3 matched reproducer(s), which no check was put against\n", both)
        self.assertIn("recall by execution: 1 of 4 known defect(s) silenced by their fix; 2 of them in 1 record(s) with no check\n", both)
        self.assertIn("per defect silenced over the 1 record(s) checked: 1.0 M tokens, 2 other upheld point(s); "
                      "per defect at its fix over the 1 record(s) with no check: 0.5 M tokens, 1 other upheld point(s)\n", both)

    def test_a_scan_that_did_not_complete_is_labelled_and_left_out_of_a_summary(self):
        script = os.path.join(HERE, "setscore.py")
        done = self.at("done.json")
        run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--json", done, "--quiet")
        self.ran({"status": "Cancelled", "stages": []})
        table = run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--json", self.at("cut.json"))
        self.assertTrue(table.startswith("the scan did not complete (Cancelled)"), table)
        both = run(sys.executable, "-I", script, "--summary", done, self.at("cut.json"))
        self.assertIn("left out: %s" % self.at("cut.json"), both)
        # The two defects of the completed scan, not four.
        self.assertIn("\n2 known defect(s): ", both)
        # What lies beside a record (a review queue, a run report, a file cut short) is passed over by name.
        jsonl(self.at("done.queue.jsonl"), [{"id": "a"}, {"id": "b"}])
        with open(self.at("done.report.json"), "w") as fh:
            json.dump({"scan": "x"}, fh)
        with open(self.at("cut-short.json"), "w") as fh:
            fh.write('{"total": {"status": "Comp')
        mixed = run(sys.executable, "-I", script, "--summary", done, self.at("done.queue.jsonl"), self.at("done.report.json"), self.at("cut-short.json"))
        for name in ("done.queue.jsonl", "done.report.json", "cut-short.json"):
            self.assertIn("passed over: %s (not a scored record" % self.at(name), mixed)
        self.assertIn("\n2 known defect(s): ", mixed)

    def test_on_the_control_a_case_whose_fix_is_not_in_is_left_out(self):
        control = self.at("control")
        self.repo.git("worktree", "add", "-q", "--detach", control, self.commit)
        with open(os.path.join(control, "lib/a.c"), "w") as fh:
            fh.write(SOURCE.replace("    copy_bytes(buffer, s, length);\n", "    if (length > sizeof buffer)\n        return -1;\n    copy_bytes(buffer, s, length);\n"))
        record = self.at("control.json")
        with open(record, "w") as fh:
            json.dump({"fixed": ["in-copy"], "not_fixed": ["in-fill"]}, fh)
        st, rows, total = setscore.score(self.sets, "s", self.scan, self.repo.path, control=control, control_record=record)
        self.assertEqual([r["case"] for r in rows], ["in-copy"])
        self.assertEqual(total["not_in_control"], ["in-fill"])
        # The fix's own lines there, numbered in the control.
        self.assertEqual(st["cases"][0]["places"][0]["changed"], [13, 14])
        # A control's scoreboard says which measurement code scored it, and
        # whether a review held that code, as a scan's does.
        script, scored = os.path.join(HERE, "setscore.py"), self.at("control-scored.json")
        table = run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--control-of", control, record, "--json", scored)
        with open(scored) as fh:
            digest = json.load(fh)["total"]["measured"]
        self.assertIn("on the control tree(s), with the fixes in: 1 of 1 defect(s) still at the fix (in-copy)\n", table)
        self.assertIn("scored by measurement code %s (scripts/measured.py digest)" % digest[:12], table)
        self.assertIn("scored by measurement code %s (scripts/measured.py digest)" % digest[:12], run(sys.executable, "-I", script, "--summary", scored))


# A function and three fixes of it, one after the other: a bound, then a
# fix of the bound alone, then a fix of the bound and of the code below it.
DECODE = """int decode(struct reader *r, unsigned size)
{
    if (!read_header(r, &size))
        return 0;
    return read_body(r, size);
}
"""


def stacked_history(repo):
    """The tree and DECODE's three fixes, each made on the one before."""
    base = repo.commit({"lib/x.c": DECODE}, "the tree")
    bound = DECODE.replace("        return 0;\n", "        return 0;\n    if (size > LIMIT && r->mode != FREEING)\n        return 0;\n", 1)
    f1 = repo.commit({"lib/x.c": bound}, "Enforce a size limit")
    parens = bound.replace("size > LIMIT && r->mode", "(size > LIMIT) && r->mode")
    f2 = repo.commit({"lib/x.c": parens}, "Fix a warning")
    both = parens.replace("(size > LIMIT)", "(size >= LIMIT)").replace("return read_body(r, size);", "return read_body(r, size) > 0;")
    f3 = repo.commit({"lib/x.c": both}, "Fix the limit and the result")
    return base, f1, f2, f3, both


class OneFunction:
    """A stand-in for the program that places changed lines in functions:
    every line of a file is one function's, `f`."""

    def of(self, path, old, new, removed, added):
        return True, [{"name": "f", "lines": len(removed) + len(added), "before": [1, old.count("\n")], "after": [1, new.count("\n")]}]


class StackedFixes(Scratch):
    def setUp(self):
        super().setUp()
        self.repo = Repo(self.at("src", "p"))
        self.base, self.f1, self.f2, self.f3, self.fixed = stacked_history(self.repo)
        self.cases = [{"id": "limit", "fix": self.f1, "file": "lib/x.c"}, {"id": "warning", "fix": self.f2, "file": "lib/x.c"}, {"id": "result", "fix": self.f3, "file": "lib/x.c"}]
        self.patches = {c["id"]: casegen.fix_patches(self.repo.path, c) for c in self.cases}
        self.live = casegen.live_at(self.repo.path, self.base, self.cases, self.patches, self.tmp)

    def test_a_stacked_fix_that_mends_only_what_an_earlier_fix_wrote_is_not_in_the_tree(self):
        self.assertEqual([c["id"] for c, _, _ in self.live], ["limit", "result"])
        self.assertEqual(self.live[0][1], self.base)
        self.assertNotEqual(self.live[1][1], self.base, "the last fix applies only on top of the first")
        # What it was written on: both earlier fixes, the one that is no case of the tree among them.
        self.assertEqual([on for _, _, on in self.live], [[], [self.f1, self.f2]])

    def test_a_place_holds_the_old_side_of_its_fix_s_hunks_in_the_set_s_tree(self):
        got = {c["id"]: casegen.places(OneFunction(), self.repo.path, self.base, before, self.patches[c["id"]], c, ["lib/x.c"], self.tmp) for c, before, _ in self.live}
        # Two lines put after line 4.
        self.assertEqual(got["limit"], [{"file": "lib/x.c", "function": "f", "lines": [1, 6], "changed": [4, 5], "hunks": [[4, 0]]}])
        # A rewrite of a line the first fix put there is the place it was
        # put at; the rewrite of a line of the tree is that line.
        self.assertEqual(got["result"], [{"file": "lib/x.c", "function": "f", "lines": [1, 6], "changed": [5], "hunks": [[4, 0], [5, 1]]}])

    def test_the_control_puts_a_stacked_fix_in_on_the_commits_beneath_it(self):
        # The set as scan_sets writes it: the fix of the warning is no case of it.
        sets = self.at("sets.json")
        with open(sets, "w") as fh:
            json.dump({"sets": [{"id": "s", "project": "p", "commit": self.base, "files": ["lib/x.c"], "cases": [
                {"id": "limit", "fixes": [self.f1]}, {"id": "result", "fixes": [self.f3], "stacked": True, "on": [self.f1, self.f2]}]}]}, fh)
        tree, out = self.at("control"), self.at("control.json")
        self.repo.git("worktree", "add", "-q", "--detach", tree, self.base)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            casegen.control_tree(sets, "s", self.at("src"), tree, out)
        self.assertTrue(said.getvalue().startswith("2 of 2 fixes in -> "), said.getvalue())
        with open(out) as fh:
            self.assertEqual(json.load(fh)["fixed"], ["limit", "result"])
        self.assertEqual(open(os.path.join(tree, "lib/x.c")).read(), self.fixed)
        # The check that runs the reproducers with each fix in has it too, with what is beneath it as its base.
        fixes = self.at("fixes.json")
        with contextlib.redirect_stdout(io.StringIO()):
            casegen.fixed_files(sets, "s", self.at("src"), fixes)
        with open(fixes) as fh:
            records = {r["case"]: r for r in json.load(fh)}
        self.assertEqual([(c["path"], c["after"]) for c in records["result"]["changes"]], [("lib/x.c", self.fixed)])
        self.assertEqual([c["before"] for c in records["result"]["base"]], [DECODE])
        self.assertNotEqual(records["result"]["base"][0]["after"], DECODE)


class Beneath(Scratch):
    def test_a_commit_of_other_files_is_not_beneath_a_stacked_fix(self):
        # P bounds the size in x.c and changes y.c; S fixes the bound P
        # wrote and the result below it; Q, earlier, changes only z.c.
        repo = Repo(self.at("src", "p"))
        y, z = "int other(int v)\n{\n    return v + 1;\n}\n", "int third(int w)\n{\n    return w * 2;\n}\n"
        base = repo.commit({"lib/x.c": DECODE, "lib/y.c": y, "lib/z.c": z}, "the tree")
        q = repo.commit({"lib/z.c": z.replace("w * 2", "w * 3")}, "Q")
        x1 = DECODE.replace("        return 0;\n", "        return 0;\n    if (size > LIMIT)\n        return 0;\n", 1)
        p = repo.commit({"lib/x.c": x1, "lib/y.c": y.replace("v + 1", "v + 2")}, "P")
        x2 = x1.replace("size > LIMIT", "size >= LIMIT").replace("return read_body(r, size);", "return read_body(r, size) > 0;")
        s = repo.commit({"lib/x.c": x2}, "S")
        cases = [{"id": "Q", "fix": q, "file": "lib/z.c"}, {"id": "P", "fix": p, "file": "lib/x.c,lib/y.c"}, {"id": "S", "fix": s, "file": "lib/x.c"}]
        patches = {c["id"]: casegen.fix_patches(repo.path, c) for c in cases}
        live = casegen.live_at(repo.path, base, cases, patches, self.tmp)
        self.assertEqual([(c["id"], on) for c, _, on in live], [("Q", []), ("P", []), ("S", [p])])
        # A set that took S alone (its file bound) still has a control with S's fix in.
        sets = self.at("sets.json")
        with open(sets, "w") as fh:
            json.dump({"sets": [{"id": "s", "project": "p", "commit": base, "files": ["lib/x.c"], "cases": [{"id": "S", "fixes": [s], "stacked": True, "on": [p]}]}]}, fh)
        tree, out = self.at("control"), self.at("control.json")
        repo.git("worktree", "add", "-q", "--detach", tree, base)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            casegen.control_tree(sets, "s", self.at("src"), tree, out)
        self.assertTrue(said.getvalue().startswith("1 of 1 fixes in -> "), said.getvalue())
        read = lambda name: open(os.path.join(tree, name)).read()
        self.assertEqual((read("lib/x.c"), read("lib/y.c"), read("lib/z.c")), (x2, y.replace("v + 1", "v + 2"), z))

    def test_what_a_commit_beneath_a_stacked_fix_was_written_on_is_beneath_it_too(self):
        # S fixes the bound P wrote in x.c. P was written on Q in y.c, a
        # file S does not change: P goes in only on Q, and S only on P.
        # (The shape of FFmpeg's fix of CVE-2026-125251, written on
        # 838c660bb3, which was written on 50e9ef29be in another file.)
        repo = Repo(self.at("src", "p"))
        y = "int other(int v)\n{\n    int w = v + 1;\n    return w;\n}\n"
        base = repo.commit({"lib/x.c": DECODE, "lib/y.c": y}, "the tree")
        y1 = y.replace("v + 1", "v + 2")
        q = repo.commit({"lib/y.c": y1}, "Q")
        x1 = DECODE.replace("        return 0;\n", "        return 0;\n    if (size > LIMIT)\n        return 0;\n", 1)
        y2 = y1.replace("v + 2", "v + 3")
        p = repo.commit({"lib/x.c": x1, "lib/y.c": y2}, "P")
        x2 = x1.replace("size > LIMIT", "size >= LIMIT").replace("return read_body(r, size);", "return read_body(r, size) > 0;")
        s = repo.commit({"lib/x.c": x2}, "S")
        cases = [{"id": "Q", "fix": q, "file": "lib/y.c"}, {"id": "P", "fix": p, "file": "lib/x.c,lib/y.c"}, {"id": "S", "fix": s, "file": "lib/x.c"}]
        patches = {c["id"]: casegen.fix_patches(repo.path, c) for c in cases}
        live = casegen.live_at(repo.path, base, cases, patches, self.tmp)
        self.assertEqual([(c["id"], on) for c, _, on in live], [("Q", []), ("P", [q]), ("S", [q, p])])
        # A set that took S alone. Its control holds Q and P, which no case
        # of the set names: on P alone S would not go in, and neither would P.
        sets = self.at("sets.json")
        with open(sets, "w") as fh:
            json.dump({"sets": [{"id": "s", "project": "p", "commit": base, "files": ["lib/x.c"], "cases": [
                {"id": "S", "fixes": [s], "stacked": True, "on": live[-1][2]}]}]}, fh)
        tree, out = self.at("control"), self.at("control.json")
        repo.git("worktree", "add", "-q", "--detach", tree, base)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            casegen.control_tree(sets, "s", self.at("src"), tree, out)
        self.assertTrue(said.getvalue().startswith("1 of 1 fixes in -> "), said.getvalue())
        read = lambda name: open(os.path.join(tree, name)).read()
        self.assertEqual((read("lib/x.c"), read("lib/y.c")), (x2, y2))
        # The check that runs the reproducers with the fix in puts it on the same commits.
        fixes = self.at("fixes.json")
        with contextlib.redirect_stdout(io.StringIO()):
            casegen.fixed_files(sets, "s", self.at("src"), fixes)
        with open(fixes) as fh:
            record = json.load(fh)[0]
        self.assertEqual([(c["path"], c["before"], c["after"]) for c in record["base"]], [("lib/x.c", DECODE, x1), ("lib/y.c", y, y2)])
        self.assertEqual([(c["path"], c["after"]) for c in record["changes"]], [("lib/x.c", x2), ("lib/y.c", y2)])

    def test_a_stacked_fix_that_does_not_apply_on_what_is_listed_beneath_it_goes_in_as_before(self):
        # S was written on L, a case of the set; the set lists X beneath it
        # as well, which S does not apply on top of. S goes in on L alone,
        # merged as an unstacked fix would be, and X stays out.
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/x.c": DECODE}, "the tree")
        bound = DECODE.replace("        return 0;\n", "        return 0;\n    if (size > LIMIT)\n        return 0;\n", 1)
        l = repo.commit({"lib/x.c": bound}, "L")
        fixed = bound.replace("size > LIMIT", "size >= LIMIT").replace("return read_body(r, size);", "return read_body(r, size) > 0;")
        s = repo.commit({"lib/x.c": fixed}, "S")
        repo.git("checkout", "-q", "-b", "side", base)
        x = repo.commit({"lib/x.c": DECODE.replace("return read_body(r, size);", "return read_body(r, size + 1);")}, "X")
        sets = self.at("sets.json")
        with open(sets, "w") as fh:
            json.dump({"sets": [{"id": "s", "project": "p", "commit": base, "files": ["lib/x.c"], "cases": [
                {"id": "L", "fixes": [l]}, {"id": "S", "fixes": [s], "stacked": True, "on": [x, l]}]}]}, fh)
        tree, out = self.at("control"), self.at("control.json")
        repo.git("worktree", "add", "-q", "--detach", tree, base)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            casegen.control_tree(sets, "s", self.at("src"), tree, out)
        self.assertTrue(said.getvalue().startswith("2 of 2 fixes in -> "), said.getvalue())
        self.assertEqual(open(os.path.join(tree, "lib/x.c")).read(), fixed)
        fixes = self.at("fixes.json")
        with contextlib.redirect_stdout(io.StringIO()):
            casegen.fixed_files(sets, "s", self.at("src"), fixes)
        with open(fixes) as fh:
            records = {r["case"]: r for r in json.load(fh)}
        self.assertEqual([(c["path"], c["after"]) for c in records["S"]["changes"]], [("lib/x.c", fixed)])
        self.assertEqual([c["after"] for c in records["S"]["base"]], [bound])


# A function that stores each class it copies at the index of the class
# read, as the tree of a set has it. A later commit, no case of any set,
# moves two of the stores to an index of its own (`out_idx`) and misses
# the third: a defect that commit brought in.
CLASSES = """int copy_classes(int *out, const int *in, int count)
{
    int i;
    for (i = 0; i < count; i++) {
        if (in[i] == 1)
            out[i] = 10;
        if (in[i] == 2)
            out[i] = 20;
        if (in[i] == 7)
            note_seven(in, i);
        if (in[i] == 8)
            note_eight(in, i);
        if (in[i] == 3)
            out[i] = 30;
    }
    return count;
}
"""
INDEXED = (CLASSES.replace("    int i;\n", "    int i, out_idx = 0;\n").replace("out[i] = 10;", "out[out_idx++] = 10;")
           .replace("out[i] = 20;", "out[out_idx++] = 20;").replace("    return count;", "    return out_idx;"))

# A function a fix gives a flag to free its list, and a later fix that
# sets that flag on a line far from the first fix's own.
LIST = """int list_devices(int n)
{
    int *list = make_list(n);
    if (!list)
        return 0;
    fill_list(list, n);
    report_list(list);
    check_list(list);
    show_list(list);
    return n;
}
"""


class Placer:
    """A stand-in for the program that places changed lines in functions:
    every function of a file, by its lines on each side (a definition
    begins on a line `int NAME(` and ends on the next line `}`)."""

    @staticmethod
    def spans(text):
        out, name, start = {}, None, 0
        for i, line in enumerate(text.split("\n"), 1):
            m = re.match(r"(?:static )?int (\w+)\(", line)
            if m:
                name, start = m.group(1), i
            elif line == "}" and name:
                out[name], name = [start, i], None
        return out

    def of(self, path, old, new, removed, added):
        before, after = self.spans(old), self.spans(new)
        return True, [{"name": n, "lines": 1, "before": before.get(n), "after": after.get(n)} for n in sorted(set(before) | set(after))]


class WhatAFixNeeds(Scratch):
    """Whether a case's defect is in a tree is decided by what its fix
    needs, not by its text applying alone."""

    def regression(self, trailer):
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/c.c": CLASSES}, "the tree")
        later = repo.commit({"lib/c.c": INDEXED}, "Track classes by an index of their own")
        message = "Store the third class at its index too" + ("\n\nFixes: %s (\"Track classes by an index of their own\")" % later[:7] if trailer else "")
        fix = repo.commit({"lib/c.c": INDEXED.replace("out[i] = 30;", "out[out_idx++] = 30;")}, message)
        cases = [{"id": "third", "fix": fix, "file": "lib/c.c"}]
        patches = {"third": casegen.fix_patches(repo.path, cases[0])}
        self.assertTrue(casegen.Tree(repo.path, base, self.at("t")).apply_all(patches["third"]), "its text applies to the tree")
        live = casegen.live_at(repo.path, base, cases, patches, self.tmp)
        self.assertEqual(live, [])
        left = {}
        casegen.live_at(repo.path, base, cases, patches, self.tmp, left)
        return live, left

    def test_a_fix_of_a_defect_a_later_commit_brought_in_is_no_defect_of_the_tree(self):
        live, left = self.regression(trailer=True)
        self.assertEqual(live, [])
        self.assertIn("as the commit it fixes, which the tree does not hold", left["third"])

    def test_a_fix_that_uses_a_name_the_tree_lacks_and_no_earlier_fix_writes_is_no_defect_of_the_tree(self):
        # The same fix without the trailer: the index it stores at is a name of code the tree does not have.
        live, left = self.regression(trailer=False)
        self.assertEqual(live, [])
        self.assertIn("uses out_idx, which the tree lacks and no earlier fix writes", left["third"])

    def test_a_fix_that_uses_what_an_earlier_fix_declared_is_stacked_on_it(self):
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/l.c": LIST}, "the tree")
        flagged = LIST.replace("    int *list = make_list(n);\n", "    int *list = make_list(n);\n    int free_list = 0;\n").replace(
            "    return n;\n", "    if (free_list)\n        release_list(list);\n    return n;\n")
        first = repo.commit({"lib/l.c": flagged}, "Free the list")
        second = repo.commit({"lib/l.c": flagged.replace("    fill_list(list, n);\n", "    fill_list(list, n);\n    free_list = 1;\n")}, "Free the list once filled")
        cases = [{"id": "flag", "fix": first, "file": "lib/l.c"}, {"id": "set-flag", "fix": second, "file": "lib/l.c"}]
        patches = {c["id"]: casegen.fix_patches(repo.path, c) for c in cases}
        self.assertTrue(casegen.Tree(repo.path, base, self.at("t")).apply_all(patches["set-flag"]), "its text applies to the tree alone")
        live = casegen.live_at(repo.path, base, cases, patches, self.tmp)
        self.assertEqual([(c["id"], b == base, on) for c, b, on in live], [("flag", True, []), ("set-flag", False, [first])])
        # The check gets it with the fix that declared what it sets as its base.
        sets, fixes = self.at("sets.json"), self.at("fixes.json")
        with open(sets, "w") as fh:
            json.dump({"sets": [{"id": "s", "project": "p", "commit": base, "files": ["lib/l.c"], "cases": [
                {"id": "flag", "fixes": [first]}, {"id": "set-flag", "fixes": [second], "stacked": True, "on": [first]}]}]}, fh)
        with contextlib.redirect_stdout(io.StringIO()):
            casegen.fixed_files(sets, "s", self.at("src"), fixes)
        with open(fixes) as fh:
            record = {r["case"]: r for r in json.load(fh)}["set-flag"]
        self.assertEqual([c["after"] for c in record["base"]], [flagged])
        self.assertIn("    int free_list = 0;\n", record["changes"][0]["after"])
        self.assertIn("    free_list = 1;\n", record["changes"][0]["after"])

    def test_two_fixes_made_in_one_second_go_in_in_the_order_they_were_written(self):
        # The second was written on the first, in the same second, and its id sorts first.
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/x.c": DECODE}, "the tree")
        bound = DECODE.replace("        return 0;\n", "        return 0;\n    if (size > LIMIT)\n        return 0;\n", 1)
        first = repo.commit({"lib/x.c": bound}, "Bound the size")
        both = bound.replace("size > LIMIT", "size >= LIMIT").replace("return read_body(r, size);", "return read_body(r, size) > 0;")
        second = repo.commit({"lib/x.c": both}, "Bound it at the limit and check the result", same_time=True)
        cases = [{"id": "z-bound", "fix": first, "file": "lib/x.c"}, {"id": "a-result", "fix": second, "file": "lib/x.c"}]
        patches = {c["id"]: casegen.fix_patches(repo.path, c) for c in cases}
        live = casegen.live_at(repo.path, base, cases, patches, self.tmp)
        self.assertEqual([(c["id"], on) for c, _, on in live], [("z-bound", []), ("a-result", [first])])
        sets, tree, out = self.at("sets.json"), self.at("control"), self.at("control.json")
        with open(sets, "w") as fh:
            json.dump({"sets": [{"id": "s", "project": "p", "commit": base, "files": ["lib/x.c"], "cases": [
                {"id": "a-result", "fixes": [second], "stacked": True, "on": [first]}, {"id": "z-bound", "fixes": [first]}]}]}, fh)
        repo.git("worktree", "add", "-q", "--detach", tree, base)
        with contextlib.redirect_stdout(io.StringIO()):
            casegen.control_tree(sets, "s", self.at("src"), tree, out)
        with open(out) as fh:
            self.assertEqual(json.load(fh)["fixed"], ["z-bound", "a-result"])
        self.assertEqual(open(os.path.join(tree, "lib/x.c")).read(), both)

    def test_a_fix_in_the_tree_under_another_commit_is_no_defect_of_it(self):
        # The fix on the main line, and the same change picked onto a release made before it.
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/x.c": DECODE}, "the tree")
        fixed = DECODE.replace("return read_body(r, size);", "return read_body(r, size) > 0;")
        fix = repo.commit({"lib/x.c": fixed}, "Check the result")
        repo.git("checkout", "-q", "-b", "release", base)
        repo.commit({"lib/x.c": DECODE.replace("int", "int", 1) + "\n"}, "Prepare the release")
        release = repo.commit({"lib/x.c": fixed + "\n"}, "Check the result (picked)")
        self.assertNotEqual(subprocess.run(["git", "-C", repo.path, "merge-base", "--is-ancestor", fix, release]).returncode, 0)
        cases = [{"id": "result", "fix": fix, "file": "lib/x.c"}]
        patches = {"result": casegen.fix_patches(repo.path, cases[0])}
        self.assertEqual(casegen.live_at(repo.path, release, cases, patches, self.tmp), [])


class WhatAFixTakes(Scratch):
    """What a fix takes from the code it was written on is code of that
    tree: not a name it declares itself, not a word of a comment, not a
    name the C library defines."""

    def test_a_name_the_fix_declares_or_the_c_library_defines_or_a_comment_holds_is_not_taken(self):
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/a.c": SOURCE}, "the tree")
        # Later code elsewhere uses the words the fix will use, which the tree does not hold.
        repo.commit({"lib/b.c": "int sum(int *v, int n)\n{\n    int running = 0;\n    while (n--)\n        running += v[n] < SIZE_MAX ? v[n] : 0;\n    return running;\n}\n"},
                    "Add a sum")
        # The fix declares `running` itself, bounds by SIZE_MAX, and says why in a comment whose lines start with no `*`.
        fixed = SOURCE.replace("    store_value(total, n);\n",
                               "    /* the value is stored\n       unchecked otherwise */\n    int running = total;\n    if ((size_t)running < SIZE_MAX)\n"
                               "        store_value(running, n);\n")
        fix = repo.commit({"lib/a.c": fixed}, "Bound the stored value")
        case = {"id": "bound", "fix": fix, "file": "lib/a.c"}
        words, declared = casegen.added_words(repo.path, fix)
        self.assertIn("running", declared)
        self.assertNotIn("unchecked", words, "a word of a block comment")
        self.assertEqual(casegen.taken_words(repo.path, case), {"total", "store_value", "n"})
        patches = {"bound": casegen.fix_patches(repo.path, case)}
        left = {}
        live = casegen.live_at(repo.path, base, [case], patches, self.tmp, left)
        self.assertEqual(([c["id"] for c, _, _ in live], left), (["bound"], {}), "its defect is in the tree, whatever later code holds")

    def test_a_name_is_declared_only_where_c_declares_one(self):
        source = "\n".join([
            "#define SCALE(v, by) ((v) * (by))",                          # 1: a macro and its parameters
            "struct span { size_t first; size_t count; unsigned : 2; };",  # 2: a tag and its members, and a bit-field that is no label
            "enum mode { MODE_PLAIN, MODE_PACKED = 2 };",                  # 3: an enum's constants
            "static unsigned table_size;",                                 # 4: file scope
            "static int",                                                  # 5
            "fill_rows(struct span *rows, size_t row_count,",              # 6: a function, its parameters over two lines
            "          void (*progress)(int step))",                       # 7: one a pointer to a function, with its own
            "{",                                                           # 8
            "    size_t i, row_width = 4, *cursor = NULL;",                # 9: a declaration at block scope
            "    clear_bytes(rows, 0, planes * row_bytes);",               # 10: a product among a call's arguments
            "    if (stride * row_height)",                                # 11: in a condition
            "        total = header +",                                    # 12
            "                pixels * line_bytes;",                        # 13: a product on a line that goes on an expression
            "    void *block = alloc_rows(rows,",                          # 14
            "                             depth * bytes_per,",             # 15: the same, in an initializer
            "                             sizeof(struct pixel_hdr));",     # 16: a tag the code takes from elsewhere
            "    for (int row = 0, *mark = NULL; row < row_count; row++)", # 17: the first clause of a `for`
            "        copy_row(rows, row * scale_by);",                     # 18
            "    EMIT(fill, int emitted = row_width;)",                    # 19: a macro's argument written as code
            "    goto done;",                                              # 20
            "done:",                                                       # 21: a label
            "    return 0;",                                               # 22
            "}"])
        names = lambda lines: casegen.declared_names(source, lines)
        self.assertEqual(names(range(1, 24)), {"SCALE", "v", "by", "span", "first", "count", "mode", "MODE_PLAIN", "MODE_PACKED", "table_size", "fill_rows",
                                               "rows", "row_count", "progress", "step", "i", "row_width", "cursor", "block", "row", "mark", "emitted", "done"})
        # Where C does not declare, a product declares nothing: among a call's arguments, in a condition, on a line an expression goes on over.
        self.assertEqual(names([10, 11, 13, 15, 16, 18]), set())
        # A line is read in the statement it is part of: the parameters on line 7, the variables of line 9 alone.
        self.assertEqual(names([7]), {"progress", "step"})
        self.assertEqual(names([9]), {"i", "row_width", "cursor"})
        # A branch of a conditional is read from the state the conditional began in: two branches that each open a brace read as one.
        branched = "void f(void)\n{\n#if A\n    if (x) {\n#else\n    if (y) {\n#endif\n        int inner = 1;\n    }\n    keep(a * b, n);\n    int after = 2;\n}\n"
        self.assertEqual(casegen.declared_names(branched, [8, 10, 11]), {"inner", "after"})
        self.assertEqual(casegen.declared_names(branched, [6]), set())
        # Nesting as deep as the code goes: no recursion on it.
        deep = "void f(void)\n" + "{\n" * 2000 + "    int deep_name;\n" + "}\n" * 2000
        self.assertEqual(casegen.declared_names(deep, [2002]), {"deep_name"})

    def test_what_c_writes_around_a_declaration_is_no_name_it_declares(self):
        names = lambda source: casegen.declared_names(source, range(1, source.count("\n") + 2))
        # An unnamed parameter holds a type and no name.
        self.assertEqual(names("int pack(const size_t, unsigned int, const struct span, span_t);\n"), {"pack"})
        # A compound literal's braces are part of the expression they stand in, among a call's arguments or not.
        self.assertEqual(names("void f(void)\n{\n    fill((struct span){ planes * row_bytes });\n    last = (struct span){ depth * bytes_per };\n}\n"), {"f"})
        # A macro that stands for a statement without its `;` ends where the next statement begins.
        self.assertEqual(names("void f(void)\n{\n    BEGIN_CHECKS\n    do {\n        int tried = 0;\n    } while (0);\n    TRACE(f)\n    int traced = 1;\n}\n"),
                         {"f", "tried", "traced"})
        # A linkage specification holds declarations.
        self.assertEqual(names('#ifdef __cplusplus\nextern "C" {\n#endif\nint open_span(int flags);\n#ifdef __cplusplus\n}\n#endif\n'), {"open_span", "flags"})
        # Macros before the name of a function or of its pointer (a calling convention), and after a name (a prototype's
        # parameters, an attribute's arguments, which no parameter list holds).
        self.assertEqual(names("extern void (CALLCONV *release_hook)(int code);\n"
                               "struct ops { int (CALLCONV *start)(void *ctx); };\n"
                               "static const char * CALLCONV span_name(int n);\n"
                               "static struct span *span_at __P((struct span *, int));\n"
                               "static int span_width ATTR(4) = 2;\n"),
                         {"release_hook", "code", "ops", "start", "ctx", "span_name", "n", "span_at", "span_width"})
        # After one word alone, a parenthesis is a call's arguments: calling what a call returns declares nothing.
        self.assertEqual(names("void f(void)\n{\n    handler_for(planes * kind)(code);\n}\n"), {"f"})

    def test_the_branches_of_many_conditionals_are_read_together(self):
        # Every conditional has a line in each of its branches: all are read, in two readings, not one per branch.
        source = "".join("#if HAVE_%d\nint first_%d;\n#else\nlong second_%d;\n#endif\n" % (n, n, n) for n in range(300))
        self.assertEqual(casegen.declared_names(source, range(1, source.count("\n") + 1)), {"%s_%d" % (w, n) for n in range(300) for w in ("first", "second")})
        paths = [((n, b),) for n in range(300) for b in (0, 1)] + [()]
        self.assertEqual(casegen.readings(paths), [{n: 0 for n in range(300)}, {n: 1 for n in range(300)}])
        # A line of a conditional nested in another's branch is read with that branch.
        self.assertEqual(casegen.readings([((0, 1), (1, 0)), ((0, 1), (1, 1)), ((0, 0),)]), [{0: 0}, {0: 1, 1: 0}, {0: 1, 1: 1}])

    def test_a_product_among_a_call_s_arguments_is_a_name_taken_from_the_tree(self):
        # The tree has the helper the fix calls and no `row_width`, which later code declares.
        repo = Repo(self.at("src", "p"))
        tree = SOURCE + "\nvoid wipe(int *v, int n)\n{\n    clear_bytes(v, 0, n);\n}\n"
        base = repo.commit({"lib/a.c": tree}, "the tree")
        repo.commit({"lib/b.c": "int row_width = 4;\n"}, "Add a row width")
        # A fix written on that later code: its call multiplies by `row_width`, which it does not declare.
        later = repo.commit({"lib/a.c": tree.replace("    store_value(total, n);\n", "    clear_bytes(&total, 0, n * row_width);\n    store_value(total, n);\n")},
                            "Clear the row first")
        # One on the tree that declares what it multiplies by.
        repo.git("checkout", "-q", "--detach", base)
        own = repo.commit({"lib/a.c": tree.replace("    store_value(total, n);\n", "    int row_width = 4;\n    clear_bytes(&total, 0, n * row_width);\n"
                                                                               "    store_value(total, n);\n")}, "Clear the row first, by its own width")
        cases = [{"id": "later", "fix": later, "file": "lib/a.c"}, {"id": "own", "fix": own, "file": "lib/a.c"}]
        self.assertIn("row_width", casegen.taken_words(repo.path, cases[0]))
        self.assertNotIn("row_width", casegen.taken_words(repo.path, cases[1]))
        patches = {c["id"]: casegen.fix_patches(repo.path, c) for c in cases}
        left = {}
        live = casegen.live_at(repo.path, base, cases, patches, self.tmp, left)
        self.assertEqual([c["id"] for c, _, _ in live], ["own"])
        self.assertEqual(left, {"later": "its fix uses row_width, which the tree lacks and no earlier fix writes: it was written for code the tree does not have"})

    def test_a_strict_pattern_is_of_code_alone(self):
        repo = Repo(self.at("src", "p"))
        repo.commit({"lib/a.c": SOURCE}, "the tree")
        fixed = ("#include <stdint.h>\n" + SOURCE).replace("    store_value(total, n);\n",
                                                         "    /* a value past the mask\n       would wrap around */\n    store_value(total & 0x570091d, n);\n")
        fix = repo.commit({"lib/a.c": fixed}, "Mask the stored value")
        placer = self.at("placer.py")
        with open(placer, "w") as fh:
            fh.write(PLACER)
        functions = casegen.Functions([sys.executable, "-I", placer])
        self.addCleanup(lambda: functions.child and functions.child.kill())
        case, why = casegen.case_from(repo.path, fix, functions)
        self.assertEqual(case["strict"], r"\b(store_value|total)\b", why)


class PartialCases(Scratch):
    def test_a_case_of_several_commits_that_names_only_one_is_refused(self):
        # A case written with a vulnerable and a fixed tree, and no `fixes`: read as its first commit alone.
        with open(self.at("cases.json"), "w") as fh:
            json.dump({"cases": [{"id": "p-two", "project": "p", "repo": "r", "fix": "a" * 40, "vulnerable": "a" * 40 + "^", "fixed": "b" * 40,
                                  "file": "lib/a.c", "function": "fill", "family": "any"}]}, fh)
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "casegen.py"), "sets", self.at("cases.json"), self.at("sets.json"), self.at("src"), "{}",
                            "--", sys.executable, "-c", "pass"], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("1 case(s) name a vulnerable or a fixed tree and not their fixing commits (`fixes`): p-two", r.stderr)
        self.assertFalse(os.path.exists(self.at("sets.json")))


class SetIds(Scratch):
    def test_two_sets_of_one_tree_in_one_file_have_two_ids(self):
        # Four fixes, each of its own file, made on one tree; a set holds two files.
        repo = Repo(self.at("src", "p"))
        names = ["f%d" % i for i in range(1, 5)]
        base = repo.commit({"lib/%s.c" % n: "int %s(int n)\n{\n    return table[n];\n}\n" % n for n in names}, "the tree")
        cases = []
        for i, n in enumerate(names, 1):
            repo.git("checkout", "-q", "--detach", base)
            fix = repo.commit({"lib/%s.c" % n: "int %s(int n)\n{\n    return n < LIMIT ? table[n] : 0;\n}\n" % n}, "Bound %s" % n)
            cases.append({"id": "p-%d" % i, "project": "p", "repo": repo.path, "fix": fix, "fixed_on": "2026-02-0%d" % i, "file": "lib/%s.c" % n,
                          "function": n, "family": "any"})
        with open(self.at("cases.json"), "w") as fh:
            json.dump({"cases": cases}, fh)
        placer = self.at("placer.py")
        with open(placer, "w") as fh:
            fh.write(PLACER)
        out = self.at("sets.json")
        with contextlib.redirect_stdout(io.StringIO()):
            casegen.scan_sets(self.at("cases.json"), out, self.at("src"), {"max_files": 2, "per_project": 2, "min_cases": 2},
                              casegen.Functions([sys.executable, "-I", placer]))
        made = json.load(open(out))["sets"]
        self.assertEqual([s["commit"] for s in made], [base, base])
        self.assertEqual(len({s["id"] for s in made}), 2, [s["id"] for s in made])
        self.assertEqual(made[0]["id"], "p-%s" % base[:10])
        self.assertTrue(made[1]["id"].startswith("p-%s-" % base[:10]), made[1]["id"])


class Places(Scratch):
    def test_lines_put_above_or_below_a_function_are_not_its_own(self):
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/y.c": THREE}, "the tree")
        helper = "static int helper(int v)\n{\n    return v & MASK;\n}\n\n"
        fixed = THREE.replace("int second(int b)\n", helper + "int second(int b)\n").replace("count_items(b);", "helper(count_items(b));")
        fix = repo.commit({"lib/y.c": fixed}, "Mask the count with a helper")
        case = {"id": "mask", "fix": fix, "file": "lib/y.c"}
        got = casegen.places(Placer(), repo.path, base, base, casegen.fix_patches(repo.path, case), case, ["lib/y.c"], self.tmp)
        # The helper put between `first` and `second` is neither's; the call `second` makes is its own.
        self.assertEqual(got, [{"file": "lib/y.c", "function": "second", "lines": [7, 11], "changed": [9], "hunks": [[9, 1]]}])

    def test_a_case_s_place_is_read_in_every_scanned_file_its_fix_changes(self):
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/a.c": THREE, "lib/b.c": LIST}, "the tree")
        fix = repo.commit({"lib/a.c": THREE.replace("count_items(b);", "count_items(b) & MASK;"),
                           "lib/b.c": LIST.replace("    report_list(list);\n", "    report_list(list, n);\n")}, "Mask the count, report its size")
        # A case from a project's history names the file its fix changed most.
        case = {"id": "mask", "fix": fix, "file": "lib/a.c"}
        got = casegen.places(Placer(), repo.path, base, base, casegen.fix_patches(repo.path, case), case, ["lib/a.c", "lib/b.c"], self.tmp)
        self.assertEqual([(p["file"], p["function"], p["changed"]) for p in got], [("lib/a.c", "second", [9]), ("lib/b.c", "list_devices", [7])])


# A test driver: the program's entry point runs the tests.
DRIVER = """int test_store(void)
{
    return store_value(1, 2) == 0;
}

int main(void)
{
    int failed = 0;
    failed += !test_store();
    return failed;
}
"""


class Drivers(Scratch):
    def test_a_test_the_fix_adds_and_runs_from_main_is_no_place_of_the_defect(self):
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/a.c": SOURCE, "lib/t_a.c": DRIVER}, "the tree")
        # The fix bounds `fill` in two lines and adds a longer test of it, called from `main`.
        test = "int test_fill_bound(void)\n{\n    int got = fill(-1);\n    if (got != -1)\n        return 0;\n    got = fill(1 << 30);\n    return got == -1;\n}\n\n"
        driver = DRIVER.replace("int main(void)\n", test + "int main(void)\n").replace(
            "    return failed;\n", "    failed += !test_fill_bound();\n    failed += !test_fill_bound();\n    return failed;\n")
        fix = repo.commit({"lib/a.c": SOURCE.replace("    if (n < 0)\n        return -1;\n", "    if (n < 0 || n > LIMIT)\n        return -2;\n"),
                           "lib/t_a.c": driver}, "Bound the fill, with a test")
        placer = self.at("placer.py")
        with open(placer, "w") as fh:
            fh.write(PLACER)
        functions = casegen.Functions([sys.executable, "-I", placer])
        self.addCleanup(lambda: functions.child and functions.child.kill())
        for spread in (False, True):
            case, why = casegen.case_from(repo.path, fix, functions, spread=spread)
            self.assertEqual((case["file"], case["function"]), ("lib/a.c", "fill"), (spread, why))
        # Read in a set of both files, the driver is no place of the defect either.
        got = casegen.places(functions, repo.path, base, base, casegen.fix_patches(repo.path, {"fix": fix}), {"id": "bound", "fix": fix}, ["lib/a.c", "lib/t_a.c"], self.tmp)
        self.assertEqual([(p["file"], p["function"]) for p in got], [("lib/a.c", "fill")])
        # A fix that changes nothing but the driver still names it: there is nowhere else.
        only = repo.commit({"lib/t_a.c": driver.replace("    return failed;\n", "    failed += !test_store();\n    return failed;\n")}, "Run the store test twice")
        case, _ = casegen.case_from(repo.path, only, functions)
        self.assertEqual((case["file"], case["function"]), ("lib/t_a.c", "main"))


class OnePerFix(unittest.TestCase):
    def test_records_that_name_one_fixing_commit_are_one_case(self):
        cases = [{"id": "p-cve-2", "project": "p", "fix": "a" * 40, "cve": "CVE-2"}, {"id": "p-cve-9", "project": "p", "fix": "b" * 40, "cve": "CVE-9"},
                 {"id": "p-cve-1", "project": "p", "fix": "a" * 40, "cve": "CVE-1"}, {"id": "q-cve-3", "project": "q", "fix": "a" * 40, "cve": "CVE-3"}]
        got = casegen.one_per_fix(cases)
        self.assertEqual([c["id"] for c in got], ["p-cve-9", "p-cve-1", "q-cve-3"])
        self.assertEqual((got[1]["also"], got[1]["cves"]), (["p-cve-2"], ["CVE-1", "CVE-2"]))
        self.assertNotIn("also", got[0])


# A stand-in for the program casegen.py starts to place changed lines in
# functions (`-- FIX_FUNCTIONS…`), speaking its protocol: per line asked, the
# functions that hold a changed line, by their lines on each side (a
# definition begins on a line `int NAME(` and ends on the next line `}`); a
# family for a CWE id.
PLACER = r'''import json, re, sys
def spans(text):
    out, name, start = {}, None, 0
    for i, line in enumerate(text.split("\n"), 1):
        m = re.match(r"(?:static )?int (\w+)\(", line)
        if m:
            name, start = m.group(1), i
        elif line == "}" and name:
            out[name], name = [start, i], None
    return out
for line in sys.stdin:
    q = json.loads(line)
    if "cwe" in q:
        print(json.dumps({"family": "spatial"}), flush=True)
        continue
    before, after = spans(q["old"]), spans(q["new"])
    held = lambda span, lines: sum(1 for n in lines if span and span[0] <= n <= span[1])
    found = [{"name": n, "lines": held(before.get(n), q["removed"]) + held(after.get(n), q["added"]), "before": before.get(n), "after": after.get(n)}
             for n in sorted(set(before) | set(after))]
    print(json.dumps({"placed": True, "functions": [f for f in found if f["lines"]]}), flush=True)
'''


class OnePerFixBothWaysIn(Scratch):
    """Both ways a case file is made read records that name one fixing
    commit as one case: `casegen.py known` from published records, and
    `casegen.py sets` from a case file that still holds both."""

    def setUp(self):
        super().setUp()
        self.repo = Repo(self.at("src", "p"))
        self.repo.commit({"lib/a.c": SOURCE}, "the tree")
        self.fix = self.repo.commit({"lib/a.c": SOURCE.replace("    if (n < 0)\n", "    if (n < 0 || n > LIMIT)\n")}, "Bound the fill")
        self.placer = self.at("placer.py")
        with open(self.placer, "w") as fh:
            fh.write(PLACER)

    def casegen(self, *args):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "casegen.py"), *args, "--", sys.executable, "-I", self.placer], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def test_records_that_name_one_fixing_commit_are_one_case_both_ways_in(self):
        records, cases = self.at("records.json"), self.at("cases.json")
        rec = lambda cve: {"cve": cve, "project": "p", "repo": self.repo.path, "fix_commits": [self.fix], "summary": "the fill is not bounded", "cwe": "CWE-787"}
        with open(records, "w") as fh:
            json.dump({"cases": [rec("CVE-2"), rec("CVE-1")]}, fh)
        said = self.casegen("known", records, cases, self.at("src"), "{}")
        got = json.load(open(cases))["cases"]
        self.assertEqual([(c["id"], c.get("also"), c.get("cves")) for c in got], [("p-cve-1", ["p-cve-2"], ["CVE-1", "CVE-2"])], said)
        self.assertEqual((got[0]["fix"], got[0]["function"]), (self.fix, "fill"))
        # A case file that still holds both records, as one written before the rule: the sets made of it hold one case.
        both = dict(got[0])
        both.pop("also"), both.pop("cves")
        with open(cases, "w") as fh:
            json.dump({"cases": [dict(both, id="p-cve-2", cve="CVE-2"), dict(both, id="p-cve-1", cve="CVE-1")]}, fh)
        sets = self.at("sets.json")
        said = self.casegen("sets", cases, sets, self.at("src"), json.dumps({"min_cases": 1}))
        made = json.load(open(sets))["sets"]
        self.assertEqual(len(made), 1, said)
        self.assertEqual([(c["id"], c.get("also"), c.get("cves")) for c in made[0]["cases"]], [("p-cve-1", ["p-cve-2"], ["CVE-1", "CVE-2"])], said)
        self.assertEqual([p["function"] for p in made[0]["cases"][0]["places"]], ["fill"])


class KnownOrder(Scratch):
    def test_a_record_s_commits_are_taken_in_the_order_they_were_written(self):
        self.repo = Repo(self.at("src", "p"))
        self.repo.commit({"lib/a.c": SOURCE}, "the tree")
        self.placer = self.at("placer.py")
        with open(self.placer, "w") as fh:
            fh.write(PLACER)
        self.casegen = lambda *args: OnePerFixBothWaysIn.casegen(self, *args)
        # Two commits of one fix made in the same second, the record naming the later first.
        first = self.repo.commit({"lib/a.c": SOURCE.replace("    store_value(total, n);\n", "    store_value(total, n < 0 ? 0 : n);\n")}, "Clamp the store")
        second = self.repo.commit({"lib/a.c": SOURCE.replace("    store_value(total, n);\n", "    store_value(total, n < 0 ? 0 : n);\n").replace(
            "    copy_bytes(buffer, s, length);\n", "    copy_bytes(buffer, s, length < LIMIT ? length : LIMIT);\n")}, "Clamp the copy", same_time=True)
        records, cases = self.at("records.json"), self.at("cases.json")
        with open(records, "w") as fh:
            json.dump({"cases": [{"cve": "CVE-3", "project": "p", "repo": self.repo.path, "fix_commits": [second, first], "summary": "two clamps"}]}, fh)
        said = self.casegen("known", records, cases, self.at("src"), "{}")
        got = json.load(open(cases))["cases"]
        self.assertEqual([(c["fixes"], c["vulnerable"], c["fixed"]) for c in got], [([first, second], first + "^", second)], said)
        self.assertEqual(got[0]["fix"], first, "the case is named by the first commit written")
        # And made of both: the defect's change may be in either.
        self.assertEqual((got[0]["file"], got[0]["function"]), ("lib/a.c", "fill,copy"))


class BenchSplit(unittest.TestCase):
    def test_bench_sh_reads_a_case_s_split_from_its_project(self):
        data = {"dev_by_layer": {"discovery": ["tuned"], "reproduction": ["tuned", "read"]}}
        case = lambda cid, project, split: {"id": cid, "project": project, "repo": "r", "fix": "f", "file": "a.c", "function": "f", "family": "any", "split": split}
        cases = [case("t1", "tuned", "held-out"), case("h1", "held", "dev"), case("r1", "read", "dev")]
        ids = lambda rows: [r.split("|")[0] for r in rows]
        self.assertEqual(ids(casegen.bench_rows(cases, [], "dev", data)), ["t1"])
        self.assertEqual(ids(casegen.bench_rows(cases, [], "held-out", data)), ["h1", "r1"], "read for reproduction, held out for discovery")
        self.assertEqual(ids(casegen.bench_rows(cases, ["h1"], "", data)), ["h1"])
        self.assertEqual(casegen.project_split("read", data, "patch"), "dev", "patch follows reproduction unless named")
        self.assertEqual(casegen.project_split("tuned", {"dev": ["tuned"]}, "reproduction"), "dev", "a file written before dev_by_layer")


class DataFiles(unittest.TestCase):
    """The case and sets files the benches read, checked by code."""
    BENCH = os.path.join(os.path.dirname(HERE), "bench")

    def sets_files(self):
        return {name: json.load(open(os.path.join(self.BENCH, name))) for name in sorted(os.listdir(self.BENCH)) if name.startswith("sets") and name.endswith(".json")}

    def test_a_set_holds_one_case_per_fixing_commit(self):
        for name, data in self.sets_files().items():
            for st in data["sets"]:
                fixes = [tuple(c["fixes"]) for c in st["cases"]]
                self.assertEqual(len(fixes), len(set(fixes)), "%s %s" % (name, st["id"]))

    def test_places_carry_their_hunks_and_stacked_cases_what_they_were_written_on(self):
        for name, data in self.sets_files().items():
            for st in data["sets"]:
                for c in st["cases"]:
                    self.assertTrue(all("hunks" in pl for pl in c["places"]), "%s %s %s" % (name, st["id"], c["id"]))
                    if c.get("stacked"):
                        self.assertIn("on", c, "%s %s %s" % (name, st["id"], c["id"]))

    def test_an_id_names_one_list_of_files_in_every_sets_file(self):
        seen = {}
        for name, data in self.sets_files().items():
            for st in data["sets"]:
                files = (st["project"], st["commit"], tuple(sorted(st["files"])))
                self.assertEqual(seen.setdefault(st["id"], (name, files))[1], files, "%s is another set in %s" % (st["id"], seen[st["id"]][0]))

    def test_a_case_s_split_is_its_project_s(self):
        # A case file carries no split of its own; bench.sh reads its project's from the sets file.
        for name in ("known.json", "cases-history.json"):
            path = os.path.join(self.BENCH, name)
            if os.path.exists(path):
                self.assertFalse([c["id"] for c in json.load(open(path))["cases"] if "split" in c], name)
        sets = json.load(open(os.path.join(self.BENCH, "sets.json")))
        for st in sets["sets"]:
            self.assertEqual(st["splits"]["discovery"], casegen.project_split(st["project"], sets), st["id"])

    def test_a_case_of_several_commits_names_them_all_and_its_sets_put_them_all_in(self):
        # Every reader of a fix takes `fixes`, else its one `fix`: a case of
        # several commits that named only its trees would be read as its first.
        cases = {}
        for name in ("known.json", "cases-history.json", "cases-capstone.json"):
            path = os.path.join(self.BENCH, name)
            for c in (json.load(open(path))["cases"] if os.path.exists(path) else []):
                if c.get("vulnerable") or c.get("fixed"):
                    self.assertTrue(c.get("fixes"), "%s %s" % (name, c["id"]))
                    self.assertEqual((c["vulnerable"], c["fixed"]), (c["fixes"][0] + "^", c["fixes"][-1]), "%s %s" % (name, c["id"]))
                cases.setdefault(c["id"], c.get("fixes") or [c["fix"]])
        for name, data in self.sets_files().items():
            for st in data["sets"]:
                for c in st["cases"]:
                    if c["id"] in cases:
                        self.assertEqual(c["fixes"], cases[c["id"]], "%s %s %s" % (name, st["id"], c["id"]))

    def test_a_case_file_holds_one_case_per_fixing_commit(self):
        for name in ("known.json", "cases-history.json"):
            path = os.path.join(self.BENCH, name)
            if os.path.exists(path):
                cases = json.load(open(path))["cases"]
                keys = [(c["project"], tuple(c.get("fixes") or [c["fix"]])) for c in cases]
                self.assertEqual(len(keys), len(set(keys)), name)


class HunksCarriedBack(unittest.TestCase):
    def test_a_hunk_of_a_stacked_fix_is_carried_back_to_the_set_s_tree(self):
        # Earlier fixes put two lines after line 4 (5 and 6 above them) and
        # rewrote line 9 as two (11 and 12).
        earlier = [(4, 0, 5, 2), (9, 1, 11, 2)]
        back = casegen.hunk_to_base
        self.assertEqual(back(5, 1, earlier), (4, 0), "a line an earlier fix put in is where it was put")
        self.assertEqual(back(5, 0, earlier), (4, 0), "so is a line put between two of them")
        self.assertEqual(back(6, 0, earlier), (4, 0), "and one put after the last of them")
        self.assertEqual(back(7, 1, earlier), (5, 1), "a line of the tree is that line")
        self.assertEqual(back(11, 2, earlier), (9, 1), "lines an earlier fix rewrote are the line it rewrote")
        self.assertEqual((back(3, 0, earlier), back(13, 0, earlier), back(0, 0, earlier)), ((3, 0), (10, 0), (0, 0)))
        self.assertEqual(back(6, 2, earlier), (5, 1), "from a line put in into the tree's next: that line, at whose edge it was put")


# Three functions; fixes of the first two on the main line, and one of the
# third made on a branch whose code the tree does not have.
THREE = """int first(int a)
{
    int value = scale_input(a);
    return value;
}

int second(int b)
{
    int count = count_items(b);
    return count;
}

int third(int c)
{
    int level = read_level(c);
    return level;
}
"""


class Control(Scratch):
    def test_every_fix_that_applies_is_in_once_and_one_that_does_not_leaves_nothing(self):
        repo = Repo(self.at("src", "p"))
        base = repo.commit({"lib/y.c": THREE}, "the tree")
        checked = THREE.replace("    int value = scale_input(a);\n", "    int value = scale_input(a);\n    if (value < 0)\n        return 0;\n")
        f1 = repo.commit({"lib/y.c": checked}, "Check the value")
        f2 = repo.commit({"lib/y.c": checked.replace("value < 0", "value <= 0")}, "Check the value at zero too")
        f3 = repo.commit({"lib/y.c": checked.replace("value < 0", "value <= 0").replace("count_items(b);", "count_items(b) & MASK;")}, "Mask the count")
        repo.git("checkout", "-q", "-b", "side", base)
        repo.commit({"lib/y.c": THREE.replace("read_level(c);", "read_level(c) + 1;")}, "Raise the level")
        f5 = repo.commit({"lib/y.c": THREE.replace("read_level(c);", "read_level(c) + 2;")}, "Raise it further")
        # Fixed the same day: by day and id, the fix of the fix came first.
        day = "2026-01-01"
        cases = [{"id": "b-check", "fixes": [f1], "fixed_on": day}, {"id": "a-check-zero", "fixes": [f2], "fixed_on": day},
                 {"id": "c-mask", "fixes": [f3], "fixed_on": day}, {"id": "d-mask-too", "fixes": [f3], "fixed_on": day},
                 {"id": "e-level", "fixes": [f5], "fixed_on": day}]
        sets = self.at("sets.json")
        with open(sets, "w") as fh:
            json.dump({"sets": [{"id": "s", "project": "p", "commit": base, "files": ["lib/y.c"], "cases": cases}]}, fh)
        tree, out = self.at("control"), self.at("control.json")
        repo.git("worktree", "add", "-q", "--detach", tree, base)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            casegen.control_tree(sets, "s", self.at("src"), tree, out)
        self.assertTrue(said.getvalue().startswith("4 of 5 fixes in; not applied: e-level"), said.getvalue())
        with open(out) as fh:
            record = json.load(fh)
        self.assertEqual(record["fixed"], ["b-check", "a-check-zero", "c-mask", "d-mask-too"])
        self.assertEqual(record["not_fixed"], ["e-level"])
        text = open(os.path.join(tree, "lib/y.c")).read()
        self.assertEqual(text, checked.replace("value < 0", "value <= 0").replace("count_items(b);", "count_items(b) & MASK;"))
        self.assertEqual(run("git", "-C", tree, "ls-files", "--unmerged"), "")
        self.assertEqual(run("git", "-C", tree, "rev-parse", "HEAD").strip(), base, "the checkout stays at the set's commit")


# setbench.sh's run, with a stand-in for the scanner: it records what it
# was given, writes the points it is handed, and ends as it is told. Its
# effective configuration is the file it is given.
SCANNER = r'''#!/usr/bin/env python3
import json, os, shutil, sys
a = sys.argv[1:]
cfg = open(a[a.index("--config") + 1]).read()
if "--print-config" in a:
    print(cfg, end="")
    sys.exit(0)
until = a[a.index("--until") + 1]
data = next(l.split("=", 1)[1].strip().strip('"') for l in cfg.splitlines() if l.startswith("data_dir"))
sid = a[a.index("--resume") + 1] if "--resume" in a else "00000000-0000-4000-8000-000000000001"
scan = os.path.join(data, "scans", sid)
os.makedirs(scan, exist_ok=True)
print("scan id    : %s" % sid)
run = json.load(open(os.path.join(scan, "run.json"))) if "--resume" in a else {"stages": [], "tokens": {"prompt_tokens": 5, "completion_tokens": 0, "cached_tokens": 0}}
order = ["inventory", "build", "context", "discovery", "reproduction", "patch", "report"]
done = [s["stage"] for s in run["stages"] if s["outcome"] == "Succeeded"]
run["stages"] += [{"stage": l, "outcome": "Succeeded"} for l in order[: order.index(until) + 1] if l not in done]
fail = os.environ.get("SCANNER_FAILS")
run["status"] = {"Failed": {"reason": fail}} if fail else "Completed"
json.dump(run, open(os.path.join(scan, "run.json"), "w"))
if "--resume" not in a:
    shutil.copy(os.environ["SCANNER_POINTS"], os.path.join(scan, "candidates.jsonl"))
with open(os.path.join(scan, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"argv": a, "config": cfg}) + "\n")
sys.exit(1 if fail else 0)
'''


class Run(ScanSet):
    def bench(self, **env):
        scanner = self.at("scanner")
        with open(scanner, "w") as fh:
            fh.write(SCANNER)
        os.chmod(scanner, os.stat(scanner).st_mode | stat.S_IXUSR)
        work = self.at("work")
        os.makedirs(os.path.join(work, "src"))
        os.symlink(self.repo.path, os.path.join(work, "src", "p"))
        with open(self.sets) as fh:
            sets = json.load(fh)
        sets["sets"][0]["repo"] = self.repo.path
        with open(self.sets, "w") as fh:
            json.dump(sets, fh)
        r = subprocess.run(["sh", os.path.join(HERE, "setbench.sh"), "--file", self.sets, "--sets", "s", "--until", "reproduction", "--unreviewed", work],
                           capture_output=True, text=True, env=dict(os.environ, NGNOMES_BIN=scanner, NGNOMES_PROVIDER="none",
                                                                    SCANNER_POINTS=os.path.join(self.scan, "candidates.jsonl"), **env))
        scan = os.path.join(work, "data", "scans", "00000000-0000-4000-8000-000000000001")
        calls = [json.loads(l) for l in open(os.path.join(scan, "calls.jsonl"))]
        records = [f for f in os.listdir(os.path.join(work, "results")) if f.endswith("-s.json")]
        return r, calls, records

    def test_beyond_discovery_reproduction_is_limited_once_discovery_is_scored(self):
        r, calls, records = self.bench()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(calls), 2)
        first, second = calls
        self.assertEqual(first["argv"][first["argv"].index("--until") + 1], "discovery")
        self.assertNotIn("[reproduction]", first["config"])
        self.assertIn("--resume", second["argv"])
        self.assertEqual(second["argv"][second["argv"].index("--until") + 1], "reproduction")
        self.assertEqual(second["argv"].count("--targeted"), 1, "the resumed scan keeps its files")
        self.assertIn('[reproduction]\nonly_functions = ["caller", "copy", "fill"]\n', second["config"])
        self.assertEqual(len(records), 1)
        self.assertIn("2 known defect(s)", r.stdout)

    def test_a_scan_that_failed_is_not_scored(self):
        r, calls, records = self.bench(SCANNER_FAILS="discovery: usage limit still in force")
        self.assertEqual(len(calls), 1, "nothing is resumed after a failed discovery")
        self.assertEqual(records, [])
        self.assertIn("s: not scored, the scan ended Failed: discovery: usage limit still in force", r.stderr)
        self.assertNotEqual(r.returncode, 0)


def refusals(*iterations):
    return "; ".join("iteration %d %s" % (i, setscore.REFUSAL_NOTE) for i in iterations)


class OtherUpheld(ScanSet):
    """The points upheld at no known fix, one for each way a reproduction
    ends: `copy-other` and `elsewhere` by their own reproducer, `promoted`
    found by execution while `refused`'s cluster was reproduced, `beside`
    through the cluster it shares with `elsewhere`, two refused (the
    record's flag; the notes of two refusals), one cut short by the
    model, one that never reached its file, two concluded without a match
    (one of them after a single refusal among answered iterations) and
    one never tried."""

    def setUp(self):
        super().setUp()
        with open(os.path.join(self.scan, "candidates.jsonl")) as fh:
            points = [json.loads(l) for l in fh]

        def point(pid, priority=0, **verification):
            return {"id": pid, "function_name": "other", "primary_location": {"file": "lib/b.c", "line_start": 3, "line_end": 9}, "title": pid,
                    "family": "spatial", "priority": priority, "verification": dict({"verdict": "confirmed", "evidence": ["other: %s();" % pid]}, **verification)}

        # A signal of the target raised while `refused`'s cluster was
        # reproduced, promoted to a candidate as the reproduction layer
        # promotes one: confirmed by that run, by no verifier.
        promoted = dict(point("promoted"), sources=["reproduction"], verification={"verdict": "confirmed", "evidence": ["ERROR: AddressSanitizer: heap-use-after-free"],
                                                                                     "model": "execution"})
        points += [point("beside"), point("refused"), point("flagged"), point("cut", fault_only=True), point("failed", 5, attacker_reachable=True),
                   point("one-refusal"), point("never", rule=[{"file": "doc/api.txt", "quote": "the count is never above the limit"}]),
                   point("thrown-out", verdict="rejected"), promoted, point("astray")]
        jsonl(os.path.join(self.scan, "candidates.jsonl"), points)
        jsonl(os.path.join(self.scan, "clusters.jsonl"), [{"id": "k-shared", "members": ["elsewhere", "copy-at", "beside"], "representative": "elsewhere"},
                                                          {"id": "k-fill", "members": ["fill-at"]}, {"id": "k-other", "members": ["copy-other"]}] +
              [{"id": "k-" + p, "members": [p], "representative": p} for p in ("refused", "flagged", "cut", "failed", "one-refusal", "thrown-out", "astray")])
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), [
            reproducer("r-elsewhere", "elsewhere", "k-shared", signature={"tool": "asan", "kind": "heap-buffer-overflow"}),
            reproducer("r-fill", "fill-at", "k-fill"),
            reproducer("r-other", "copy-other", "k-other", signature={"tool": "ubsan", "kind": "null-pointer"}),
            {"id": "r-refused", "candidate": "refused", "cluster": "k-refused", "outcome": "NotReproduced", "iterations": 4, "notes": refusals(3, 4)},
            {"id": "r-flagged", "candidate": "flagged", "cluster": "k-flagged", "outcome": "NotReproduced", "iterations": 6, "refused": True},
            {"id": "r-cut", "candidate": "cut", "cluster": "k-cut", "outcome": "NotReproduced", "iterations": 1, "interrupted": True},
            {"id": "r-failed", "candidate": "failed", "cluster": "k-failed", "outcome": "NotReproduced", "iterations": 6,
             "signature": {"tool": "timeout", "kind": "hang"}},
            {"id": "r-one", "candidate": "one-refusal", "cluster": "k-one-refusal", "outcome": "NotReproduced", "iterations": 6, "notes": refusals(4)},
            # Filed under the cluster it was found in, for a candidate that is none of its members.
            promoted_record("r-promoted", "promoted", "k-refused", "refused", signature={"tool": "asan", "kind": "heap-use-after-free"}),
            {"id": "r-astray", "candidate": "astray", "cluster": "k-astray", "outcome": "NotReproduced", "iterations": 2, "non_viable": True},
        ])

    def test_each_other_upheld_point_says_how_its_reproduction_ended(self):
        _, _, total = setscore.score(self.sets, "s", self.scan, self.repo.path)
        got = [(o["id"], o["reproduction"], o["signal"], o["reproducer"]) for o in total["other_upheld"]]
        # What showed most first; between equals, confirmed and then priority.
        self.assertEqual(got, [("elsewhere", "own reproducer", "asan heap-buffer-overflow", "r-elsewhere"),
                               ("copy-other", "own reproducer", "ubsan null-pointer", "r-other"),
                               ("promoted", "found by execution", "asan heap-use-after-free", "r-promoted"),
                               ("beside", "through its cluster", "asan heap-buffer-overflow", "r-elsewhere"),
                               ("failed", "not reproduced", None, "r-failed"), ("one-refusal", "not reproduced", None, "r-one"),
                               ("astray", "non-viable", None, "r-astray"),
                               ("flagged", "refused", None, "r-flagged"), ("refused", "refused", None, "r-refused"),
                               ("cut", "interrupted", None, "r-cut"), ("never", "not tried", None, None)])
        self.assertEqual(len(total["other_upheld"]), total["upheld"] - total["upheld_at_a_known_fix"])
        self.assertEqual({o["id"]: o["trigger"] for o in total["other_upheld"]}["failed"], "input")
        self.assertEqual({o["id"]: o["trigger"] for o in total["other_upheld"]}["cut"], "fault")
        # No verifier looked at a point found by execution: who decides its trigger was never asked.
        self.assertEqual({o["id"]: o["trigger"] for o in total["other_upheld"]}["promoted"], "unknown")

    def test_documented_behaviour_is_listed_apart(self):
        # A misuse of the interface its documentation describes: reproduction never takes it.
        points = setscore.load(os.path.join(self.scan, "candidates.jsonl")) + [
            {"id": "documented", "function_name": "other", "primary_location": {"file": "lib/b.c"}, "title": "documented", "family": "spatial",
             "verification": {"verdict": "confirmed", "evidence": ["other: documented();"], "api_misuse_only": True,
                              "contract": [{"file": "man/api.txt", "quote": "the caller must not pass a closed handle"}]}}]
        jsonl(os.path.join(self.scan, "candidates.jsonl"), points)
        _, _, total = setscore.score(self.sets, "s", self.scan, self.repo.path)
        self.assertEqual({o["id"]: o["reproduction"] for o in total["other_upheld"]}["documented"], "documented behaviour")
        self.assertEqual(total["other_upheld"][-1]["id"], "documented", "after what reproduction could have tried")
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path)
        self.assertIn("not reproduced 2, not tried 1; documented behaviour, never reproduced, 1\n", table)

    def test_a_misuse_the_intake_left_out_is_listed_apart_from_what_was_not_tried(self):
        # A misuse of the interface no documentation describes: the intake
        # takes it only with reproduction.include_misuse, so with no record
        # and no stored cluster it was left out by the intake, not by the
        # limit, and reproducing everything would not have tried it.
        misuse = lambda pid: {"id": pid, "function_name": "other", "primary_location": {"file": "lib/b.c"}, "title": pid, "family": "spatial",
                              "verification": {"verdict": "plausible", "evidence": ["other: %s();" % pid], "api_misuse_only": True}}
        jsonl(os.path.join(self.scan, "candidates.jsonl"), setscore.load(os.path.join(self.scan, "candidates.jsonl")) + [misuse("misused"), misuse("taken")])
        # One a stored cluster holds was taken in (include_misuse on), and with no record is not tried.
        jsonl(os.path.join(self.scan, "clusters.jsonl"), setscore.load(os.path.join(self.scan, "clusters.jsonl")) +
              [{"id": "k-taken", "members": ["taken"], "representative": "taken"}])
        _, _, total = setscore.score(self.sets, "s", self.scan, self.repo.path)
        got = {o["id"]: o["reproduction"] for o in total["other_upheld"]}
        self.assertEqual((got["misused"], got["taken"], got["never"]), ("misuse only", "not tried", "not tried"))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path)
        self.assertIn("not reproduced 2, not tried 2; misuse only, which the intake leaves out unless reproduction.include_misuse, 1\n", table)

    def test_a_refusal_and_an_interruption_are_read_as_the_records_define_them(self):
        refused = setscore.was_refused
        self.assertTrue(refused({"refused": True, "iterations": 6}))
        self.assertTrue(refused({"iterations": 4, "notes": refusals(3, 4)}), "the agent gives up at the second refusal")
        self.assertFalse(refused({"iterations": 6, "notes": refusals(4)}), "one refusal among answered iterations concluded")
        self.assertTrue(refused({"iterations": 1, "notes": refusals(1)}), "unless it was the only iteration")
        matched = {"expected_matched": True, "outcome": "SanitizerError", "iterations": 4, "refused": True,
                   "notes": refusals(2, 3) + "; matched by evidence although the agent did not submit"}
        self.assertFalse(refused(matched), "a matched record is never refused")
        cut = setscore.was_interrupted
        self.assertTrue(cut({"interrupted": True}))
        self.assertTrue(cut({"notes": "model unavailable: the provider stopped answering; "}))
        self.assertFalse(cut(dict(matched, interrupted=True)))

    def test_the_summary_puts_the_proxy_beside_recall(self):
        script = os.path.join(HERE, "setscore.py")
        checked = self.checked([{"case": "in-fill", "silenced": ["r-fill"], "silent_unreached": []}])
        record = self.at("record.json")
        table = run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--checked", checked, "--json", record)
        self.assertIn("\nrecall by execution: 1 of 2 known defect(s) silenced by their fix (the check could not say for 1 of them: it did not run with "
                      "their fix, or not with every reproducer of theirs)\n"
                      "precision by execution (a proxy): other upheld: 11; reproduced by their own reproducer 2 (asan heap-buffer-overflow 1, "
                      "ubsan null-pointer 1), found by execution while reproducing another 1 (asan heap-use-after-free 1), through their cluster 1, "
                      "refused 2, interrupted 1, stopped before they concluded 0, non-viable 1, not reproduced 2, not tried 1\n", table)
        self.assertIn("what else the scan(s) upheld: 11 point(s) at no known fix", table)
        # The record carries it per point, and a summary of records reads it back.
        with open(record) as fh:
            self.assertEqual(len(json.load(fh)["total"]["other_upheld"]), 11)
        both = run(sys.executable, "-I", script, "--summary", record)
        self.assertIn("precision by execution (a proxy): other upheld: 11; reproduced by their own reproducer 2", both)
        # Without the upstream check recall by execution is not known.
        unchecked = run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path)
        self.assertIn("recall by execution: not checked (the reproducers were not run with the fixes in)\n", unchecked)
        # A record written before the proxy says nothing of it, and is named as such beside one that does.
        with open(record) as fh:
            old = json.load(fh)
        del old["total"]["other_upheld"]
        with open(self.at("old.json"), "w") as fh:
            json.dump(old, fh)
        self.assertIn("\nprecision by execution (a proxy): not recorded (the record(s) were written before it)\n",
                      run(sys.executable, "-I", script, "--summary", self.at("old.json")))
        self.assertIn("precision by execution (a proxy): other upheld: 11 (not recorded for 1 scan(s));",
                      run(sys.executable, "-I", script, "--summary", record, self.at("old.json")))

    def test_the_review_queue_holds_the_other_upheld_points_for_a_reader(self):
        queue = self.at("queue.jsonl")
        run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--review-queue", queue, "--quiet")
        with open(queue) as fh:
            lines = [json.loads(l) for l in fh]
        self.assertEqual([l["id"] for l in lines][:4], ["elsewhere", "copy-other", "promoted", "beside"])
        self.assertNotIn("thrown-out", [l["id"] for l in lines], "a rejected point is not upheld")
        failed = next(l for l in lines if l["id"] == "failed")
        self.assertEqual({k: failed[k] for k in ("set", "project", "scan", "function", "file", "lines", "title", "description", "family", "cwe", "verdict",
                                                 "trigger", "evidence", "reproduction", "signal", "reproducer")},
                         {"set": "s", "project": "p", "scan": "scan", "function": "other", "file": "lib/b.c", "lines": [3, 9], "title": "failed",
                          "description": "", "family": "spatial", "cwe": None, "verdict": "confirmed", "trigger": "input", "evidence": ["other: failed();"],
                          "reproduction": "not reproduced", "signal": None, "reproducer": "r-failed"})
        self.assertNotIn("rule", failed)
        # A point that rests on a rule carries the rule, for the reader to hold the code to.
        self.assertEqual(next(l for l in lines if l["id"] == "never")["rule"], [{"file": "doc/api.txt", "quote": "the count is never above the limit"}])
        self.assertEqual(next(l for l in lines if l["id"] == "elsewhere")["signal"], "asan heap-buffer-overflow")

    def test_without_reproduction_the_proxy_is_not_measured(self):
        os.remove(os.path.join(self.scan, "reproducers.jsonl"))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path)
        self.assertIn("\nprecision by execution (a proxy): other upheld: 11; not measured, the scan(s) recorded no reproduction\n", table)
        _, _, total = setscore.score(self.sets, "s", self.scan, self.repo.path)
        self.assertEqual({o["reproduction"] for o in total["other_upheld"]}, {"not tried"})

    def test_a_cluster_s_record_counts_only_for_its_members(self):
        # The record promoted from `refused`'s cluster is filed under it,
        # but reproduces none of its members: `refused` stays refused.
        _, _, total = setscore.score(self.sets, "s", self.scan, self.repo.path)
        got = {o["id"]: (o["reproduction"], o["reproducer"]) for o in total["other_upheld"]}
        self.assertEqual(got["refused"], ("refused", "r-refused"))
        # Made for the cluster's representative, the same record counts for another member.
        clusters = setscore.load(os.path.join(self.scan, "clusters.jsonl"))
        for k in clusters:
            if k["id"] == "k-refused":
                k["members"].append("never")
        jsonl(os.path.join(self.scan, "clusters.jsonl"), clusters)
        records = setscore.load(os.path.join(self.scan, "reproducers.jsonl"))
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), [dict(r, expected_matched=True, outcome="SanitizerError", notes="") if r["id"] == "r-refused" else r
                                                            for r in records])
        _, _, total = setscore.score(self.sets, "s", self.scan, self.repo.path)
        got = {o["id"]: (o["reproduction"], o["reproducer"]) for o in total["other_upheld"]}
        self.assertEqual((got["refused"], got["never"]), (("own reproducer", "r-refused"), ("through its cluster", "r-refused")))
        self.assertEqual(got["promoted"], ("found by execution", "r-promoted"))

    def test_a_record_ends_as_the_reproduction_layer_counts_it(self):
        ending = setscore.ending
        self.assertEqual(ending({"expected_matched": True, "outcome": "SanitizerError"}), "matched")
        self.assertEqual(ending({"expected_matched": True, "non_viable": True}), "non-viable", "a match the scoreboard does not read as one")
        self.assertEqual(ending({"non_viable": True, "refused": True, "interrupted": True}), "non-viable")
        self.assertEqual(ending({"interrupted": True, "refused": True}), "interrupted")
        self.assertEqual(ending({"iterations": 2, "notes": refusals(1, 2)}), "refused")
        self.assertEqual(ending({"iterations": 6, "outcome": "NotReproduced"}), "not reproduced")
        # Stopped before it concluded, as `outcomes` reads it: by the scan's
        # token budget, by the operator's skip, or (an earlier version's
        # record) by the layer's deadline.
        for notes in (setscore.SCAN_BUDGET_NOTE + ": 5000001 of 5000000 fresh tokens used this scan; ", "skipped by the operator; ",
                      "layer deadline reached; "):
            self.assertEqual(ending({"iterations": 1, "outcome": "NotReproduced", "notes": notes}), "stopped", notes)

    def test_a_point_whose_attempt_was_stopped_before_it_concluded_is_not_read_as_tried(self):
        # `failed` stopped by the scan's token budget, `one-refusal` by the
        # operator's skip: neither concluded anything, as `outcomes` says.
        records = setscore.load(os.path.join(self.scan, "reproducers.jsonl"))
        notes = {"r-failed": "stopped: token budget exhausted: 5000001 of 5000000 fresh tokens used this scan (pipeline.max_tokens_per_scan); ",
                 "r-one": "skipped by the operator; "}
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), [dict(r, notes=notes[r["id"]], iterations=1) if r["id"] in notes else r for r in records])
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}, {"stage": "reproduction", "outcome": "Succeeded"}]})
        o = setscore.outcomes(self.scan)
        self.assertEqual((o["stopped_by_budget"], o["stopped"]), (["k-failed"], ["k-one-refusal"]))
        _, _, total = setscore.score(self.sets, "s", self.scan, self.repo.path)
        got = {x["id"]: x["reproduction"] for x in total["other_upheld"]}
        self.assertEqual((got["failed"], got["one-refusal"]), ("stopped", "stopped"))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path)
        self.assertIn("refused 2, interrupted 1, stopped before they concluded 2, non-viable 1, not reproduced 0, not tried 1\n", table)
        queue = self.at("queue.jsonl")
        run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--review-queue", queue, "--quiet")
        with open(queue) as fh:
            self.assertEqual({l["id"]: l["reproduction"] for l in map(json.loads, fh)}["failed"], "stopped")


class StaleCheck(ScanSet):
    """A check record that ran none of the scan's matched reproducers
    was made before them: it is read as no check."""

    def test_a_check_that_ran_none_of_the_scan_s_reproducers_is_no_check(self):
        path = self.at("upstream.json")
        with open(path, "w") as fh:
            json.dump({"control": {"fires": ["r-before"], "runs": [{"reproducer": "r-before", "state": "fires"}]},
                       "fixes": [{"case": "in-fill", "silenced": ["r-fill"], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}]}, fh)
        rows, total = self.rows(checked=path)
        self.assertEqual((rows["in-fill"]["silenced"], rows["in-fill"]["still_fires"], total["reproducers_firing_again"], total["check"]),
                         (0, None, None, "predates the reproducers"))
        table = run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--checked", path)
        self.assertIn("silenced by its fix not checked", table)
        self.assertIn("\nrecall by execution: not checked (the check predates the scan's reproducers: it ran none of them)\n", table)
        # A record written before the check listed every run names only what fired: read the same way.
        with open(path) as fh:
            old = json.load(fh)
        del old["control"]["runs"]
        with open(self.at("old.json"), "w") as fh:
            json.dump(old, fh)
        self.assertEqual(self.rows(checked=self.at("old.json"))[1]["check"], "predates the reproducers")
        # One that ran any of them is read, for the reproducers it ran.
        with open(path) as fh:
            record = json.load(fh)
        record["control"]["runs"] += [{"reproducer": "r-fill", "state": "fires"}, {"reproducer": "r-other", "state": "fires"}]
        record["control"]["fires"] += ["r-fill", "r-other"]
        record["fixes"][1]["still"] = ["r-other"]
        with open(path, "w") as fh:
            json.dump(record, fh)
        rows, total = self.rows(checked=path)
        self.assertEqual((rows["in-fill"]["stage"], total["check"], total["reproducers_firing_again"]), ("patched", "run", 2))
        self.assertIn("\nrecall by execution: 1 of 2 known defect(s) silenced by their fix\n",
                      run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--checked", path))


class LedgerUnreadable(ScanSet):
    """The ledger decides nothing: one that cannot be read is named beside
    the proxy, and the functions to reproduce never read it."""

    def test_a_ledger_that_cannot_be_read_is_named_and_stops_nothing(self):
        script = os.path.join(HERE, "setscore.py")
        broken = self.at("ledger.json")
        # Merge markers; an entry that is no object; and one whose class is a number, which would be compared as text.
        typed = '{"entries": [{"project": "p", "file": "lib/a.c", "function": "copy", "family": 7, "title": "t", "judge": "operator", "outcome": "real"}]}'
        for text in ('{\n<<<<<<< HEAD\n "entries": []\n=======\n "entries": [{}]\n>>>>>>> theirs\n}\n', '{"entries": ["not an entry"]}', typed):
            with open(broken, "w") as fh:
                fh.write(text)
            table = run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--ledger", broken, "--json", self.at("record.json"))
            self.assertIn("precision by execution (a proxy): other upheld: 2;", table)
            self.assertIn("\nledger unreadable, no judgments shown beside the proxy: the ledger %s " % broken, table)
            with open(self.at("record.json")) as fh:
                self.assertIn("unreadable", json.load(fh)["total"]["ledger"])
            self.assertEqual(json.loads(run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--ledger", broken, "--only-functions")),
                             ["caller", "copy", "fill"])


class SplitsAgree(ScanSet):
    """Where a sets file names each layer's dev projects, a set's splits
    must agree with them."""

    def write_sets(self, **fields):
        with open(self.sets) as fh:
            data = json.load(fh)
        data.update(fields)
        with open(self.sets, "w") as fh:
            json.dump(data, fh)

    def test_a_set_whose_splits_disagree_with_the_file_s_lists_is_refused(self):
        # The set says held-out for every layer; the file's lists agree.
        self.write_sets(dev_by_layer={"discovery": [], "reproduction": ["q"]})
        self.assertEqual(self.rows()[0]["in-fill"]["splits"]["reproduction"], "held-out")
        # A project added to a list by hand, and not to its sets' splits.
        self.write_sets(dev_by_layer={"discovery": [], "reproduction": ["p"]})
        with self.assertRaises(SystemExit) as refused:
            self.rows()
        self.assertIn("set s of project p: its split disagrees with the file's dev_by_layer (reproduction held-out, where dev_by_layer makes it dev; "
                      "patch held-out, where dev_by_layer makes it dev)", str(refused.exception))
        # Patch follows reproduction unless the file names it.
        self.write_sets(dev_by_layer={"discovery": [], "reproduction": ["p"], "patch": []})
        with open(self.sets) as fh:
            data = json.load(fh)
        data["sets"][0]["splits"] = {"discovery": "held-out", "reproduction": "dev", "patch": "held-out"}
        with open(self.sets, "w") as fh:
            json.dump(data, fh)
        self.assertEqual(self.rows()[0]["in-fill"]["splits"], {"discovery": "held-out", "reproduction": "dev", "patch": "held-out"})


# reprobench.sh's run, with a stand-in for the scanner: each scan it is
# asked for stores the records it is handed.
REPRO_SCANNER = r'''#!/usr/bin/env python3
import json, os, shutil, sys
a = sys.argv[1:]
cfg = open(a[a.index("--config") + 1]).read()
data = next(l.split("=", 1)[1].strip().strip('"') for l in cfg.splitlines() if l.startswith("data_dir"))
os.makedirs(os.path.join(data, "scans"), exist_ok=True)
scan = os.path.join(data, "scans", "00000000-0000-4000-8000-%012d" % (len(os.listdir(os.path.join(data, "scans"))) + 1))
os.makedirs(scan)
for name in ("candidates.jsonl", "clusters.jsonl", "reproducers.jsonl"):
    shutil.copy(os.path.join(os.environ["SCANNER_RECORDS"], name), os.path.join(scan, name))
json.dump({"status": "Completed", "stages": [], "tokens": {"prompt_tokens": 5, "completion_tokens": 0, "cached_tokens": 0}}, open(os.path.join(scan, "run.json"), "w"))
'''


class ReproBench(Scratch):
    def test_a_case_whose_attempts_concluded_nothing_is_counted_apart_from_those_tried(self):
        repo = Repo(self.at("repo"))
        repo.commit({"lib/a.c": SOURCE}, "the tree")
        fix = repo.commit({"lib/a.c": SOURCE.replace("    copy_bytes(buffer, s, length);\n", "    if (length > sizeof buffer)\n        return -1;\n    copy_bytes(buffer, s, length);\n")}, "Bound the copy")
        cases = self.at("cases.json")
        with open(cases, "w") as fh:
            json.dump({"cases": [{"id": "in-%s" % f, "project": "p", "repo": repo.path, "fix": fix, "file": "lib/a.c", "function": f} for f in ("copy", "fill", "scan")]}, fh)
        records = self.at("records")
        os.makedirs(records)

        def point(pid, function):
            return {"id": pid, "function_name": function, "primary_location": {"file": "lib/a.c"}, "title": pid, "verification": {"verdict": "confirmed", "evidence": []}}

        jsonl(os.path.join(records, "candidates.jsonl"), [point("copy-at", "copy"), point("fill-at", "fill"), point("fill-too", "fill"), point("move-at", "move"), point("scan-at", "scan")])
        jsonl(os.path.join(records, "clusters.jsonl"), [{"id": "k-copy", "representative": "copy-at", "members": ["copy-at"]},
                                                        {"id": "k-fill", "representative": "fill-at", "members": ["fill-at"]},
                                                        {"id": "k-move", "representative": "move-at", "members": ["move-at", "fill-too"]},
                                                        {"id": "k-scan", "representative": "scan-at", "members": ["scan-at"]}])
        # `copy-at`: the provider's safeguards ended it, a record written
        # before the flag. `fill-at`: refused too, but `fill-too`, in the
        # same function, was tried as a member of `move-at`'s cluster, and
        # it did not reproduce. `scan-at`: the model cut it short.
        jsonl(os.path.join(records, "reproducers.jsonl"), [
            {"id": "r-copy", "candidate": "copy-at", "cluster": "k-copy", "expected_matched": False, "outcome": "NotReproduced", "iterations": 3, "notes": refusals(2, 3)},
            {"id": "r-fill", "candidate": "fill-at", "cluster": "k-fill", "expected_matched": False, "outcome": "NotReproduced", "iterations": 3, "refused": True, "notes": refusals(2, 3)},
            {"id": "r-move", "candidate": "move-at", "cluster": "k-move", "expected_matched": False, "outcome": "NotReproduced", "iterations": 5, "notes": ""},
            {"id": "r-scan", "candidate": "scan-at", "cluster": "k-scan", "expected_matched": False, "outcome": "NotReproduced", "iterations": 2, "interrupted": True, "notes": "model unavailable: the session ended"}])
        scanner = self.at("scanner")
        with open(scanner, "w") as fh:
            fh.write(REPRO_SCANNER)
        os.chmod(scanner, os.stat(scanner).st_mode | stat.S_IXUSR)
        work = self.at("work")
        os.makedirs(os.path.join(work, "src"))
        os.symlink(repo.path, os.path.join(work, "src", "p"))
        r = subprocess.run(["sh", os.path.join(HERE, "reprobench.sh"), "--file", cases, "--versions", "vulnerable", "--keep-images", work],
                           capture_output=True, text=True, env=dict(os.environ, NGNOMES_BIN=scanner, NGNOMES_PROVIDER="none", SCANNER_RECORDS=records))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertRegex(out, r"in-copy +vulnerable +1 +no +- \(refused by the provider: nothing concluded\)\n")
        self.assertRegex(out, r"in-fill +vulnerable +2 +no +-\n")
        self.assertRegex(out, r"in-scan +vulnerable +1 +no +- \(cut short by the model: nothing concluded\)\n")
        self.assertIn("verified, tried and not reproduced: in-fill\n", out)
        self.assertIn("refused by the provider: nothing concluded: in-copy\n", out)
        self.assertIn("cut short by the model: nothing concluded: in-scan\n", out)
        results = [f for f in os.listdir(os.path.join(work, "results")) if f.endswith(".jsonl")]
        rows = {row["case"]: row for row in setscore.load(os.path.join(work, "results", results[0]))}
        self.assertEqual({c: (row["tried"], row["refused"], row["cut"]) for c, row in rows.items()}, {"in-copy": (0, 1, 0), "in-fill": (1, 1, 0), "in-scan": (0, 0, 1)})

    def test_a_record_cut_short_is_known_by_its_flag_or_its_notes(self):
        self.assertTrue(setscore.was_interrupted({"interrupted": True, "outcome": "NotReproduced"}))
        self.assertTrue(setscore.was_interrupted({"notes": "model unavailable: claude-code exited", "outcome": "NotReproduced"}))
        self.assertFalse(setscore.was_interrupted({"notes": "", "outcome": "NotReproduced", "iterations": 5}))
        # Reproduced before the model stopped answering: the match stands.
        self.assertFalse(setscore.was_interrupted({"interrupted": True, "expected_matched": True, "outcome": "SanitizerError"}))


if __name__ == "__main__":
    unittest.main()
