#!/usr/bin/env python3
"""Tests of the benches' scripts, on small trees made here: casegen.py's
sets and controls, setscore.py's scoreboard, and the runs of setbench.sh
and reprobench.sh with a stand-in for the scanner. No model, no Docker,
no network; git and a POSIX shell.

  python3 -I scripts/test_setbench.py
"""
import contextlib, io, json, os, shutil, stat, subprocess, sys, tempfile, unittest, warnings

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

    def commit(self, files, message):
        self.clock += 3600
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
        jsonl(os.path.join(self.scan, "reproducers.jsonl"), [
            {"id": "r-elsewhere", "candidate": "elsewhere", "cluster": "k-shared", "expected_matched": True},
            {"id": "r-fill", "candidate": "fill-at", "cluster": "k-fill", "expected_matched": True},
            {"id": "r-other", "candidate": "copy-other", "cluster": "k-other", "expected_matched": True},
        ])
        valid = {"applies": True, "compiles": True, "repro_mitigated": True, "tests_pass": True}
        jsonl(os.path.join(self.scan, "patches.jsonl"), [{"cluster": "k-shared", "candidate": "elsewhere", "validation": valid, "diff": ""},
                                                         {"cluster": "k-fill", "candidate": "fill-at", "validation": valid, "diff": ""}])
        self.ran({"status": "Completed", "stages": [{"stage": "discovery", "outcome": "Succeeded"}]})

    def ran(self, run):
        with open(os.path.join(self.scan, "run.json"), "w") as fh:
            json.dump(dict(run, tokens={"prompt_tokens": 1000000, "completion_tokens": 0, "cached_tokens": 0}), fh)

    def checked(self, fixes):
        path = self.at("upstream.json")
        with open(path, "w") as fh:
            json.dump({"control": {"fires": ["r-elsewhere", "r-fill", "r-other"]}, "fixes": fixes}, fh)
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
        rows, _ = self.rows()
        # `in-fill`: its own point reproduced, and that cluster patched.
        self.assertEqual((rows["in-fill"]["stage"], rows["in-fill"]["patched"]), ("patched", 1))
        # `in-copy`: the only link to the patch is a cluster its point at the fix shares.
        self.assertEqual((rows["in-copy"]["stage"], rows["in-copy"]["patched"], rows["in-copy"]["reproduced"]), ("at the fix", 0, 0))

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
        rows, total = self.rows()
        self.assertEqual((rows["in-copy"]["stage"], rows["in-copy"]["refused"]), ("at the fix", 1), "the stage it reached, marked")
        self.assertEqual((rows["in-fill"]["stage"], rows["in-fill"]["refused"]), ("patched", 0))
        self.assertEqual(total["refused_clusters"], 1)
        script, out = os.path.join(HERE, "setscore.py"), self.at("refused.json")
        table = run(sys.executable, "-I", script, self.sets, "s", self.scan, self.repo.path, "--json", out)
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
        self.ran({"status": {"Failed": {"reason": "discovery: usage limit still in force"}}, "stages": []})
        self.assertEqual(setscore.ended(self.scan, "discovery"), "Failed: discovery: usage limit still in force")
        os.remove(os.path.join(self.scan, "run.json"))
        self.assertEqual(setscore.ended(self.scan), "unrecorded")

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
            {"id": "r-elsewhere", "candidate": "elsewhere", "cluster": "k-shared", "expected_matched": True, "outcome": "SanitizerError",
             "signature": {"tool": "asan", "kind": "heap-buffer-overflow"}},
            {"id": "r-fill", "candidate": "fill-at", "cluster": "k-fill", "expected_matched": True, "outcome": "SanitizerError"},
            {"id": "r-other", "candidate": "copy-other", "cluster": "k-other", "expected_matched": True, "outcome": "SanitizerError",
             "signature": {"tool": "ubsan", "kind": "null-pointer"}},
            {"id": "r-refused", "candidate": "refused", "cluster": "k-refused", "outcome": "NotReproduced", "iterations": 4, "notes": refusals(3, 4)},
            {"id": "r-flagged", "candidate": "flagged", "cluster": "k-flagged", "outcome": "NotReproduced", "iterations": 6, "refused": True},
            {"id": "r-cut", "candidate": "cut", "cluster": "k-cut", "outcome": "NotReproduced", "iterations": 1, "interrupted": True},
            {"id": "r-failed", "candidate": "failed", "cluster": "k-failed", "outcome": "NotReproduced", "iterations": 6,
             "signature": {"tool": "timeout", "kind": "hang"}},
            {"id": "r-one", "candidate": "one-refusal", "cluster": "k-one-refusal", "outcome": "NotReproduced", "iterations": 6, "notes": refusals(4)},
            # Filed under the cluster it was found in, for a candidate that is none of its members.
            {"id": "r-promoted", "candidate": "promoted", "cluster": "k-refused", "expected_matched": True, "outcome": "SanitizerError",
             "signature": {"tool": "asan", "kind": "heap-use-after-free"}, "notes": "promoted from an unexpected signal while reproducing refused"},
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
        self.assertIn("\nrecall by execution: 1 of 2 known defect(s) silenced by their fix (the check did not run with the fix of 1 of them)\n"
                      "precision by execution (a proxy): other upheld: 11; reproduced by their own reproducer 2 (asan heap-buffer-overflow 1, "
                      "ubsan null-pointer 1), found by execution while reproducing another 1 (asan heap-use-after-free 1), through their cluster 1, "
                      "refused 2, interrupted 1, non-viable 1, not reproduced 2, not tried 1\n", table)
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
        # One that ran any of them is read, for the reproducers it ran.
        with open(path) as fh:
            record = json.load(fh)
        record["control"]["runs"].append({"reproducer": "r-fill", "state": "fires"})
        record["control"]["fires"].append("r-fill")
        with open(path, "w") as fh:
            json.dump(record, fh)
        rows, total = self.rows(checked=path)
        self.assertEqual((rows["in-fill"]["stage"], total["check"], total["reproducers_firing_again"]), ("patched", "run", 1))
        self.assertIn("\nrecall by execution: 1 of 2 known defect(s) silenced by their fix\n",
                      run(sys.executable, "-I", os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--checked", path))


class LedgerUnreadable(ScanSet):
    """The ledger decides nothing: one that cannot be read is named beside
    the proxy, and the functions to reproduce never read it."""

    def test_a_ledger_that_cannot_be_read_is_named_and_stops_nothing(self):
        script = os.path.join(HERE, "setscore.py")
        broken = self.at("ledger.json")
        for text in ('{\n<<<<<<< HEAD\n "entries": []\n=======\n "entries": [{}]\n>>>>>>> theirs\n}\n', '{"entries": ["not an entry"]}'):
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
