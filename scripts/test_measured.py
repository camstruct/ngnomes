#!/usr/bin/env python3
"""Tests of what keeps the bench's measurements honest, on small trees
made here: the guard on the code that decides a score (measured.py, and
setbench.sh's refusal to start a run on code changed since its review),
the hold-out per layer (casegen.py sets, setbench.sh --split with
--layer, setscore.py's summary) and the ledger of judgments (ledger.py,
and its matches beside the scoreboard's proxy for precision). No model,
no Docker, no network; git and a POSIX shell.

  python3 -I scripts/test_measured.py
"""
import contextlib, io, json, os, re, stat, subprocess, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import casegen  # noqa: E402
import compare  # noqa: E402
import measured  # noqa: E402
import setscore  # noqa: E402
# The scan-set fixtures; importing them also gives every git run here a fixed identity and no machine configuration.
import test_setbench as bench  # noqa: E402


def python(script, *args, **kw):
    return subprocess.run([sys.executable, "-I", script, *args], capture_output=True, text=True, **kw)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def read(path):
    with open(path) as fh:
        return fh.read()


def bench_root(path, paths, reviewed, extra=None):
    """A checkout of its own holding copies of the bench's scripts, the
    files `extra` names, and a list of measured paths, reviewed at its one
    commit or never: the guard of the real checkout is not what such a
    test is about."""
    repo = bench.Repo(path)
    files = {"scripts/" + n: read(os.path.join(HERE, n)) for n in ("setbench.sh", "setscore.py", "casegen.py", "measured.py", "ledger.py")}
    files.update(extra or {})
    files["bench/measured.json"] = json.dumps({"paths": paths})
    repo.commit(files, "the bench")
    if reviewed:
        r = python(os.path.join(path, "scripts", "measured.py"), "mark", "--note", "read by a test")
        assert r.returncode == 0, r.stderr
    return repo


class Guarded(bench.Scratch):
    """A checkout with two measured files, a third measured path not yet
    written, and a file that is not measured."""

    def setUp(self):
        super().setUp()
        self.root = self.at("root")
        self.repo = bench.Repo(self.root)
        self.listed = {"paths": ["scripts/score.py", "bench/sets.json", "scripts/later.py"]}
        self.repo.commit({"scripts/score.py": "print('score')\n", "bench/sets.json": "{}\n", "scripts/other.py": "x = 1\n",
                          "bench/measured.json": json.dumps(self.listed)}, "the tree")

    def guard(self, *args):
        return python(os.path.join(HERE, "measured.py"), *args, "--root", self.root)

    def marker(self):
        with open(os.path.join(self.root, "bench", "measured.json")) as fh:
            return json.load(fh).get("reviewed")

    def test_the_digest_is_of_each_listed_path_and_its_content_or_its_absence(self):
        digest = lambda listed=None: measured.digest(self.root, listed or self.listed)
        first = digest()
        self.assertEqual(digest({"paths": list(reversed(self.listed["paths"])) + ["bench/sets.json"]}), first, "order and repeats aside")
        self.assertEqual(self.guard("digest").stdout.strip(), first)
        write(os.path.join(self.root, "scripts/other.py"), "x = 2\n")
        self.assertEqual(digest(), first, "a path that is not listed")
        write(os.path.join(self.root, "scripts/score.py"), "print('scored')\n")
        self.assertNotEqual(digest(), first)
        write(os.path.join(self.root, "scripts/score.py"), "print('score')\n")
        self.assertEqual(digest(), first)
        # A listed path another branch adds: absent counts as absent, and an empty file is not absent.
        write(os.path.join(self.root, "scripts/later.py"), "")
        self.assertNotEqual(digest(), first)
        os.remove(os.path.join(self.root, "scripts/later.py"))
        self.assertEqual(digest(), first)
        self.assertNotEqual(digest({"paths": self.listed["paths"] + ["scripts/more.py"]}), first, "a path named is part of what is measured")

    def test_status_holds_after_a_review_and_lists_what_changed_since_its_commit(self):
        r = self.guard("status")
        self.assertEqual((r.returncode, r.stdout.strip()), (1, "measurement code: never reviewed (no `reviewed` marker in bench/measured.json)"))
        r = self.guard("mark", "--note", "read the scoring")
        self.assertEqual(r.returncode, 0, r.stderr)
        mark = self.marker()
        self.assertEqual(sorted(mark), ["commit", "date", "digest", "note"])
        self.assertEqual((mark["commit"], mark["digest"], mark["note"]), (self.repo.git("rev-parse", "HEAD").strip(), measured.digest(self.root, self.listed), "read the scoring"))
        r = self.guard("status")
        self.assertEqual(r.returncode, 0)
        self.assertTrue(r.stdout.startswith("measurement code: as reviewed (%s of %s: read the scoring)" % (mark["date"], mark["commit"][:10])), r.stdout)
        write(os.path.join(self.root, "scripts/score.py"), "print('scored')\n")
        write(os.path.join(self.root, "scripts/later.py"), "print('later')\n")
        write(os.path.join(self.root, "scripts/other.py"), "x = 3\n")
        for commit in (False, True):
            if commit:
                self.repo.git("add", "-A")
                self.repo.git("commit", "-q", "-m", "more")
            r = self.guard("status")
            self.assertEqual(r.returncode, 1)
            self.assertEqual(r.stdout.splitlines()[1:], ["  changed: scripts/later.py (new since)", "  changed: scripts/score.py"], commit)

    def test_a_path_listed_or_no_longer_listed_since_the_review_is_named(self):
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        path = os.path.join(self.root, "bench", "measured.json")
        with open(path) as fh:
            data = json.load(fh)
        # scripts/other.py is as it was at the review, and listed now; bench/sets.json is no longer listed.
        write(path, json.dumps(dict(data, paths=["scripts/score.py", "scripts/other.py", "scripts/later.py"])))
        r = self.guard("status")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout.splitlines()[1:], ["  listed since the review: scripts/other.py", "  no longer listed: bench/sets.json"])

    def test_a_listed_path_is_a_file_named_from_the_checkout(self):
        path = os.path.join(self.root, "bench", "measured.json")
        for bad in ("/etc/hostname", "../outside.py", "scripts/../bench/sets.json"):
            write(path, json.dumps({"paths": [bad]}))
            r = self.guard("digest")
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertIn("relative to the checkout", r.stderr, bad)
        write(path, json.dumps({"paths": ["scripts"]}))
        r = self.guard("digest")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is a directory", r.stderr)

    def test_a_review_is_of_a_commit(self):
        write(os.path.join(self.root, "scripts/score.py"), "print('not yet committed')\n")
        r = self.guard("mark", "--note", "read")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("commit first", r.stderr)
        self.assertIn("scripts/score.py", r.stderr)
        self.assertIsNone(self.marker())
        self.repo.git("checkout", "-q", "--", "scripts/score.py")
        self.assertNotEqual(self.guard("mark", "--note", "  ").returncode, 0, "a review says what was read")
        self.assertIn("run it after reading every change", self.guard("mark", "--help").stdout.replace("\n", " ").lower().replace("  ", " "))

    def test_the_gate_refuses_a_run_on_changed_code_unless_told_and_then_says_so(self):
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        record = self.at("run.measured")
        r = self.guard("gate", "--record", record)
        self.assertEqual(r.returncode, 0)
        self.assertIn("measurement code: as reviewed", r.stdout)
        write(os.path.join(self.root, "bench/sets.json"), "{\"sets\": []}\n")
        r = self.guard("gate", "--record", record)
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("  changed: bench/sets.json", r.stderr)
        self.assertIn("refusing to start a measured run", r.stderr)
        self.assertIn("--unreviewed", r.stderr)
        kept = json.loads(read(record))
        self.assertEqual(("\n".join(kept["said"]) + "\n", kept["reviewed"], kept["unreviewed"]), (r.stderr, False, False))
        r = self.guard("gate", "--unreviewed", "--record", record)
        self.assertEqual(r.returncode, 0)
        self.assertIn("measurement code: UNREVIEWED, and this run goes ahead (--unreviewed)", r.stdout)
        kept = json.loads(read(record))
        self.assertEqual(("\n".join(kept["said"]) + "\n", kept["unreviewed"]), (r.stdout, True))
        # What the run starts on, path by path: an absent path as absent.
        self.assertEqual(sorted(kept["files"]), sorted(self.listed["paths"]))
        self.assertIsNone(kept["files"]["scripts/later.py"])
        self.assertEqual(kept["digest"], measured.digest(self.root, self.listed))

    def test_a_pinned_check_is_held_to_the_list_its_commit_holds(self):
        # A list that names no check holds the check by its paths and the
        # list itself, as the pin's commit holds them, read where the list is.
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        path = os.path.join(self.root, "bench", "measured.json")
        reviewed = read(path)
        data = json.loads(reviewed)
        # A commit whose list no longer holds bench/sets.json, and a later one that puts it back as reviewed.
        write(path, json.dumps(dict(data, paths=["scripts/score.py", "scripts/later.py"])))
        self.repo.git("commit", "-q", "-am", "drop the sets from the list")
        dropped = self.repo.git("rev-parse", "HEAD").strip()
        write(path, reviewed)
        self.repo.git("commit", "-q", "-am", "list the sets again")
        self.assertEqual(self.guard("status").returncode, 0, "the checkout is as reviewed")
        check = self.at("pins", "upstream_check")
        write(check, "#!/bin/sh\nexit 0\n")
        with open(check, "rb") as fh:
            digest = __import__("hashlib").sha256(fh.read()).hexdigest()
        pin = {"name": "p", "commit": dropped, "dirty": False, "binaries": {"upstream_check": digest}}
        write(os.path.join(os.path.dirname(check), "pin.json"), json.dumps(pin))
        # Built where the list did not hold what the review read: not held, though every path it lists is as reviewed.
        r = self.guard("gate", "--check", check, "--record", self.at("run.measured"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("whose measured code is not the reviewed:\n  differs from the review: bench/measured.json, the list of measured paths: "
                      "its paths or its entries\n", r.stderr)
        # So for a comparison, which names no list: it is read where the checkout keeps it.
        held, said = measured.pin_held(self.root, json.loads(reviewed), pin, check)
        self.assertFalse(held, said)
        # A pin of the reviewed commit is held.
        reviewed_at = data["reviewed"]["commit"]
        self.assertTrue(measured.pin_held(self.root, json.loads(reviewed), dict(pin, commit=reviewed_at), check)[0])

    def test_a_marker_its_commit_does_not_hold_reviews_nothing(self):
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        old = self.marker()
        write(os.path.join(self.root, "scripts/score.py"), "print('scored differently')\n")
        self.repo.git("commit", "-q", "-am", "a change nobody read")
        # The digest pasted into the old review, as if it had been read.
        path = os.path.join(self.root, "bench", "measured.json")
        with open(path) as fh:
            data = json.load(fh)
        data["reviewed"]["digest"] = self.guard("digest").stdout.strip()
        write(path, json.dumps(data))
        r = self.guard("status")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("is not that of its commit %s's listed paths (pasted by hand" % old["commit"][:10], r.stdout)
        # A review's commit that is not in the repository cannot be checked against.
        data["reviewed"] = dict(old, commit="0" * 40, digest=data["reviewed"]["digest"])
        write(path, json.dumps(data))
        r = self.guard("status")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("cannot be read here (not in this repository, or no git)", r.stdout)

    def test_the_guard_is_among_the_paths_it_guards(self):
        root = os.path.dirname(HERE)
        with open(os.path.join(root, "bench", "measured.json")) as fh:
            data = json.load(fh)
        paths = data["paths"]
        self.assertIn("scripts/measured.py", paths)
        self.assertIn("scripts/pin.sh", paths, "what a pin says it was built from decides whether a check is the reviewed one")
        self.assertNotIn("scripts/ledger.py", paths, "the ledger decides nothing")
        # What decides whether a reproducer fires, is silent or could not run under a fix: the
        # check's code, every crate it is built from, whatever of it a replay goes through.
        self.assertEqual(data["check"], {"example": "crates/ngnomes-patch/examples/upstream_check.rs"})
        code = measured.check_files(root, data)
        for path in ("crates/ngnomes-patch/src/upstream.rs", "crates/ngnomes-patch/src/tools.rs", "crates/ngnomes-repro/src/tools.rs", "crates/ngnomes-repro/src/outcome.rs",
                     "crates/ngnomes-core/src/domain.rs", "crates/ngnomes-core/src/config.rs", "crates/ngnomes-repro/src/screen.rs", "crates/ngnomes-repro/src/coverage.rs",
                     "crates/ngnomes-repro/src/cluster.rs", "crates/ngnomes-discovery/src/graph.rs", "crates/ngnomes-context/src/sources.rs", "crates/ngnomes-build/src/key.rs",
                     "crates/ngnomes-build/src/layer.rs", "crates/ngnomes-store/src/file.rs", "crates/ngnomes-sandbox/src/docker.rs", "crates/ngnomes-sandbox/src/output.rs",
                     "crates/ngnomes-patch/examples/upstream_check.rs", "Cargo.lock"):
            self.assertIn(path, code)
        self.assertFalse([p for p in code if p.startswith(("crates/ngnomes-tui/", "crates/ngnomes-cli/", "crates/ngnomes-report/"))], "no crate the check is not built from")

    def test_what_a_source_of_the_check_compiles_in_is_part_of_its_code(self):
        # A file a source compiles in (the observer's gdb script, the peer's C source) is that source's code.
        root = os.path.dirname(HERE)
        with open(os.path.join(root, "bench", "measured.json")) as fh:
            code = measured.check_files(root, json.load(fh))
        compiled = 0
        for path in code:
            if not path.endswith(".rs"):
                continue
            for name in re.findall(r'include_(?:str|bytes)!\(\s*"([^"]+)"\s*\)', code[path].decode()):
                compiled += 1
                self.assertIn(os.path.normpath(os.path.join(os.path.dirname(path), name)), code, "%s compiles in %s" % (path, name))
        self.assertGreaterEqual(compiled, 2, "observer.py and peer.c, at least")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads a file whatever its mode")
    def test_a_listed_path_that_cannot_be_read_is_named(self):
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        path = os.path.join(self.root, "scripts/score.py")
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o644)
        for command in ("digest", "status", "gate"):
            r = self.guard(command)
            self.assertNotEqual(r.returncode, 0, command)
            self.assertIn("measured path scripts/score.py cannot be read", r.stderr, command)
            self.assertNotIn("Traceback", r.stderr, command)

    def test_a_review_is_of_the_list_as_committed_too(self):
        path = os.path.join(self.root, "bench", "measured.json")
        write(path, json.dumps({"paths": self.listed["paths"] + ["scripts/other.py"]}))
        r = self.guard("mark", "--note", "read")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("the paths bench/measured.json lists differ from HEAD's", r.stderr)
        self.assertIsNone(self.marker())

    def test_a_run_is_held_to_the_code_it_started_on(self):
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        record = self.at("run.measured")
        self.assertEqual(self.guard("gate", "--record", record).returncode, 0)
        r = self.guard("since", record, "--before", "scoring set s")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""), "nothing changed: nothing said")
        write(os.path.join(self.root, "scripts/score.py"), "print('scored differently')\n")
        write(os.path.join(self.root, "scripts/later.py"), "x = 1\n")
        write(os.path.join(self.root, "scripts/other.py"), "x = 9\n")
        r = self.guard("since", record, "--before", "scoring set s")
        self.assertEqual(r.returncode, 1)
        lines = r.stderr.splitlines()
        self.assertTrue(lines[0].startswith("measurement code: changed during the run, before scoring set s (the run started on it at "), lines)
        self.assertEqual(lines[1:3], ["  changed: scripts/later.py (new since)", "  changed: scripts/score.py"])
        self.assertTrue(lines[3].startswith("refusing scoring set s: a run is read by the code it started on"), lines)
        # A change made and taken back is no change.
        write(os.path.join(self.root, "scripts/score.py"), "print('score')\n")
        os.remove(os.path.join(self.root, "scripts/later.py"))
        self.assertEqual(self.guard("since", record, "--before", "the next step").returncode, 0)
        write(os.path.join(self.root, "bench/sets.json"), "{\"sets\": [1]}\n")
        # The account under the scoreboard: the gate, each check that found a change, and the end.
        r = self.guard("said", record)
        self.assertEqual(r.returncode, 0)
        said = r.stdout.splitlines()
        self.assertTrue(said[0].startswith("measurement code: as reviewed ("), said)
        self.assertEqual(said[1:5], lines)
        self.assertEqual(said[5:], ["measurement code: at the end of the run, changed since its start:", "  changed: bench/sets.json"])

    def test_with_no_list_to_hold_a_run_to_no_run_starts(self):
        record = self.at("run.measured")
        for text in ('{\n<<<<<<< HEAD\n "paths": []\n=======\n}\n', json.dumps({"paths": []})):
            write(os.path.join(self.root, "bench", "measured.json"), text)
            for extra in ((), ("--unreviewed",)):
                r = self.guard("gate", *extra, "--record", record)
                self.assertEqual(r.returncode, 1, (text, extra))
                self.assertIn("there is no list of measured paths to hold it to", r.stderr)
                self.assertNotIn("goes ahead", r.stdout + r.stderr)

    def test_a_run_started_unreviewed_goes_ahead_on_code_changed_during_it_and_says_so(self):
        record = self.at("run.measured")
        self.assertEqual(self.guard("gate", "--unreviewed", "--record", record).returncode, 0)
        write(os.path.join(self.root, "scripts/score.py"), "print('scored differently')\n")
        r = self.guard("since", record, "--before", "the upstream check of s")
        self.assertEqual(r.returncode, 0)
        self.assertIn("  changed: scripts/score.py\nthe upstream check of s goes ahead (--unreviewed): what it shows rests on code changed during the run",
                      r.stderr)
        self.assertIn("the upstream check of s goes ahead (--unreviewed)", self.guard("said", record).stdout)
        # A record that is not a gate's holds nothing to go by.
        write(record, "{}")
        r = self.guard("since", record, "--before", "a step")
        self.assertEqual(r.returncode, 1)
        self.assertIn("is not a record of a gate", r.stderr)


class CheckCode(bench.Scratch):
    """A workspace whose upstream check is an example of crate `a`, which
    depends on `b`, and as an example also on its dev-dependency `d`; `c`
    is a crate of the workspace the check is not built from."""

    def setUp(self):
        super().setUp()
        self.root = self.at("root")
        self.repo = bench.Repo(self.root)
        dep = lambda name: '%s = { path = "../%s" }\n' % (name, name)
        self.listed = {"paths": ["scripts/score.py"], "check": {"example": "crates/a/examples/check.rs"}}
        self.repo.commit({
            "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n[workspace.dependencies]\nd = { path = "crates/d" }\n', "Cargo.lock": "# lock\n",
            "crates/a/Cargo.toml": "[package]\nname = \"a\"\n[dependencies]\n" + dep("b") + "[dev-dependencies]\nd.workspace = true\n",
            "crates/a/src/lib.rs": "pub fn a() {}\n", "crates/a/examples/check.rs": "fn main() {}\n",
            "crates/b/Cargo.toml": "[package]\nname = \"b\"\n", "crates/b/src/lib.rs": "pub fn b() {}\n", "crates/b/src/script.py": "print('watch')\n",
            "crates/c/Cargo.toml": "[package]\nname = \"c\"\n", "crates/c/src/lib.rs": "pub fn c() {}\n",
            "crates/d/Cargo.toml": "[package]\nname = \"d\"\n", "crates/d/src/lib.rs": "pub fn d() {}\n",
            "scripts/score.py": "print('score')\n", "bench/measured.json": json.dumps(self.listed)}, "the tree")

    def guard(self, *args):
        return python(os.path.join(HERE, "measured.py"), *args, "--root", self.root)

    def change(self, path, text, commit=False):
        write(os.path.join(self.root, path), text)
        if commit:
            self.repo.git("add", "-A")
            self.repo.git("commit", "-q", "-m", "change %s" % path)
            return self.repo.git("rev-parse", "HEAD").strip()

    def pin(self, commit, **fields):
        path = self.at("pins-%s" % commit[:7], "upstream_check")
        write(path, "#!/bin/sh\nexit 0\n")
        with open(path, "rb") as fh:
            digest = __import__("hashlib").sha256(fh.read()).hexdigest()
        write(os.path.join(os.path.dirname(path), "pin.json"), json.dumps(dict({"name": "p", "commit": commit, "dirty": False, "binaries": {"upstream_check": digest}}, **fields)))
        return path

    def test_the_check_s_code_is_every_crate_it_is_built_from(self):
        got = sorted(measured.check_files(self.root, self.listed))
        self.assertEqual(got, ["Cargo.lock", "Cargo.toml", "crates/a/Cargo.toml", "crates/a/examples/check.rs", "crates/a/src/lib.rs", "crates/b/Cargo.toml",
                               "crates/b/src/lib.rs", "crates/b/src/script.py", "crates/d/Cargo.toml", "crates/d/src/lib.rs"])
        # A file under a crate's src/ that no source names yet is compiled in once one does: it counts as it is.
        self.change("crates/b/src/later.rs", "pub fn later() {}\n")
        self.assertIn("crates/b/src/later.rs", measured.check_files(self.root, self.listed))
        head = self.repo.git("rev-parse", "HEAD").strip()
        self.assertNotIn("crates/b/src/later.rs", measured.check_files(self.root, self.listed, head), "read at a commit, as the commit holds it")

    def test_a_run_holds_the_check_s_code_through_the_check_it_uses(self):
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        with open(os.path.join(self.root, "bench", "measured.json")) as fh:
            mark = json.load(fh)["reviewed"]
        self.assertEqual(mark["check_digest"], measured.check_digest(self.root, self.listed))
        reviewed = mark["commit"]
        # The pipeline changes in a crate the check is built from, as it does while it is measured.
        later = self.change("crates/b/src/lib.rs", "pub fn b() { changed() }\n", commit=True)
        r = self.guard("status")
        self.assertEqual(r.returncode, 0, "the scripts a run reads are as reviewed: %s" % r.stdout)
        self.assertIn("the upstream check's code in this checkout: changed since its review\n  changed: crates/b/src/lib.rs", r.stdout)
        # A run that runs no check is held to the scripts alone.
        self.assertEqual(self.guard("gate", "--record", self.at("discovery.measured")).returncode, 0)
        # One that builds its check from this checkout is held to the check's code here.
        r = self.guard("gate", "--check-here", "--record", self.at("here.measured"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("  changed: crates/b/src/lib.rs", r.stderr)
        # One given a check pinned at the reviewed commit is held, whatever the checkout's crates hold now; one pinned later is not.
        self.assertEqual(self.guard("gate", "--check", self.pin(reviewed), "--record", self.at("pinned.measured")).returncode, 0)
        r = self.guard("gate", "--check", self.pin(later), "--record", self.at("later.measured"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("whose measured code is not the reviewed:\n  differs from the review: crates/b/src/lib.rs", r.stderr)
        # A pin built from a tree that differed from its commit in the check's code is not held either.
        r = self.guard("gate", "--check", self.pin(reviewed, dirty=True, changed=["crates/d/src/lib.rs"]), "--record", self.at("dirty.measured"))
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("was built from a tree whose check code differed from its commit", r.stderr)
        self.assertIn("  changed: crates/d/src/lib.rs", r.stderr)
        # A file the pin's commit lacks is in no closure at it, yet a crate
        # builds what lies in it, and Cargo reads its configuration and the
        # toolchain file at the root: a pin built with one there is not held.
        for new in ("crates/b/build.rs", "crates/a/src/extra.rs", ".cargo/config.toml", "rust-toolchain.toml", "rust-toolchain"):
            r = self.guard("gate", "--check", self.pin(reviewed, dirty=True, untracked=[new]), "--record", self.at("new.measured"))
            self.assertEqual(r.returncode, 1, (new, r.stdout))
            self.assertIn("  changed: %s" % new, r.stderr)
        # One beside a crate the check is not built from, or outside the crates, changes nothing.
        for new in ("crates/c/build.rs", "notes.txt"):
            self.assertEqual(self.guard("gate", "--check", self.pin(reviewed, dirty=True, untracked=[new]), "--record", self.at("other.measured")).returncode, 0, new)
        # The crate the check is not built from changes nothing.
        self.change("crates/b/src/lib.rs", "pub fn b() {}\n")
        self.change("crates/c/src/lib.rs", "pub fn c() { other() }\n")
        self.assertEqual(self.guard("gate", "--check-here", "--record", self.at("c.measured")).returncode, 0)

    def test_the_check_the_list_names_is_part_of_what_is_reviewed(self):
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        path = os.path.join(self.root, "bench", "measured.json")
        reviewed_list = read(path)
        data = json.loads(reviewed_list)
        pinned = self.pin(data["reviewed"]["commit"])
        self.assertEqual(self.guard("gate", "--check", pinned, "--record", self.at("held.measured")).returncode, 0)
        # The list's own entries are in the digest, as its paths are: a list
        # that names no check, a blank one or another one is not the list reviewed.
        for check in (None, {}, {"example": ""}, {"example": "crates/c/examples/other.rs"}):
            edited = {k: v for k, v in data.items() if k != "check"}
            if check is not None:
                edited["check"] = check
            write(path, json.dumps(edited))
            self.assertNotEqual(measured.digest(self.root, edited), data["reviewed"]["digest"], check)
            r = self.guard("status")
            self.assertEqual(r.returncode, 1, (check, r.stdout))
            self.assertIn("  changed in the list since the review: `check` ({\"example\": \"crates/a/examples/check.rs\"}, now %s)" % (
                "absent" if check is None else json.dumps(check, sort_keys=True)), r.stdout)
            for gate in (("--check-here",), ("--check", pinned)):
                r = self.guard("gate", *gate, "--record", self.at("edited.measured"))
                self.assertEqual(r.returncode, 1, (check, gate, r.stdout, r.stderr))
            # Nor is a review marked on a list that differs from HEAD's in what it holds.
            r = self.guard("mark", "--note", "read again")
            self.assertNotEqual(r.returncode, 0, check)
            self.assertIn("differs from HEAD's in `check`", r.stderr)
        # The review recorded the check's code: a list that names no check holds none of it.
        self.assertFalse(measured.pin_held(self.root, {k: v for k, v in data.items() if k != "check"}, measured.pin_of(pinned), pinned)[0])
        write(path, reviewed_list)
        self.assertEqual(self.guard("status").returncode, 0)
        # A run is held to the list it started on: one that names no check by its next step is refused there.
        record = self.at("run.measured")
        self.assertEqual(self.guard("gate", "--check", pinned, "--record", record).returncode, 0)
        write(path, json.dumps({k: v for k, v in data.items() if k != "check"}))
        r = self.guard("since", record, "--before", "the upstream check of s")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("  changed: bench/measured.json, the list of measured paths: its paths or the check it names\n", r.stderr)
        # A comparison holds a record to the list its review read, whatever the checkout's list says now.
        saved = compare.ROOT
        compare.ROOT = self.root
        try:
            now = compare.review_now()
        finally:
            compare.ROOT = saved
        self.assertEqual((now["data"]["check"], now["data"]["reviewed"]), (data["check"], data["reviewed"]))

    def test_a_run_that_builds_its_check_here_is_held_to_the_check_s_code_it_started_on(self):
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        record = self.at("run.measured")
        self.assertEqual(self.guard("gate", "--check-here", "--record", record).returncode, 0)
        self.assertEqual(self.guard("since", record, "--before", "the upstream check of s").returncode, 0)
        self.change("crates/d/src/new.rs", "pub fn new() {}\n")
        r = self.guard("since", record, "--before", "the upstream check of s")
        self.assertEqual(r.returncode, 1)
        self.assertIn("  changed: crates/d/src/new.rs (new since)\nrefusing the upstream check of s", r.stderr)

    def test_a_check_built_here_is_held_by_its_hash_once_built(self):
        self.assertEqual(self.guard("mark", "--note", "read").returncode, 0)
        record = self.at("run.measured")
        self.assertEqual(self.guard("gate", "--check-here", "--record", record).returncode, 0)
        binary = self.at("target", "release", "examples", "upstream_check")
        write(binary, "#!/bin/sh\nexit 0\n")
        r = self.guard("built", record, "--check", binary)
        self.assertEqual(r.returncode, 0, r.stderr)
        kept = json.loads(read(record))
        self.assertEqual((kept["check"]["path"], kept["check"]["sha256"]), (binary, measured.sha(b"#!/bin/sh\nexit 0\n")))
        self.assertEqual(self.guard("since", record, "--before", "the upstream check of s").returncode, 0)
        # Built again in the target directory during the run, from code changed and put back: what checks is not what the run started with.
        write(binary, "#!/bin/sh\nexit 1\n")
        r = self.guard("since", record, "--before", "the upstream check of s")
        self.assertEqual(r.returncode, 1)
        self.assertIn("  changed: the upstream check %s\nrefusing the upstream check of s" % binary, r.stderr)
        self.assertIn("the upstream check built here from that code: %s" % binary, self.guard("said", record).stdout)
        # A run given its check builds none.
        given = self.at("given.measured")
        self.assertEqual(self.guard("gate", "--unreviewed", "--check", binary, "--record", given).returncode, 0)
        r = self.guard("built", given, "--check", binary)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("held an upstream check it was given", r.stderr)


class GuardedRun(bench.ScanSet):
    """setbench.sh in a checkout of its own whose measured code was
    reviewed: a run starts as reviewed; once the code changes it is
    refused, or goes ahead with --unreviewed and says so."""

    def setUp(self):
        super().setUp()
        self.root = self.at("root")
        self.scanner = self.at("scanner")
        write(self.scanner, bench.SCANNER)
        os.chmod(self.scanner, os.stat(self.scanner).st_mode | stat.S_IXUSR)
        self.work = self.at("work")
        os.makedirs(os.path.join(self.work, "src"))
        os.symlink(self.repo.path, os.path.join(self.work, "src", "p"))
        with open(self.sets) as fh:
            sets = json.load(fh)
        sets["sets"][0]["repo"] = self.repo.path
        # The sets file the run reads is a measured path of the checkout, as bench/sets.json is.
        self.repo_root = bench_root(self.root, ["bench/sets.json", "scripts/setscore.py", "scripts/setbench.sh"], reviewed=True,
                                    extra={"bench/sets.json": json.dumps(sets)})
        self.sets = os.path.join(self.root, "bench", "sets.json")

    def pinned_check(self):
        """A stand-in upstream check pinned at the checkout's reviewed commit (scripts/pin.sh)."""
        path = self.at("pins", "upstream_check")
        write(path, "#!/bin/sh\nexit 0\n")
        os.chmod(path, 0o755)
        with open(path, "rb") as fh:
            digest = __import__("hashlib").sha256(fh.read()).hexdigest()
        head = self.repo_root.git("rev-parse", "HEAD").strip()
        write(os.path.join(os.path.dirname(path), "pin.json"), json.dumps({"name": "p", "commit": head, "dirty": False, "binaries": {"upstream_check": digest}}))
        return path

    def setbench(self, *args, env=None, scanner=True):
        given = dict(env if env is not None and "PATH" in env else os.environ, NGNOMES_PROVIDER="none",
                     SCANNER_POINTS=os.path.join(self.scan, "candidates.jsonl"))
        if scanner:
            given["NGNOMES_BIN"] = self.scanner
        else:
            given.pop("NGNOMES_BIN", None)
        if env is not None:
            given.update(env)
        return subprocess.run(["sh", os.path.join(self.root, "scripts", "setbench.sh"), "--file", self.sets, "--sets", "s", *args, self.work],
                              capture_output=True, text=True, env=given)

    def scanned(self):
        return os.path.exists(os.path.join(self.work, "data", "scans", "00000000-0000-4000-8000-000000000001", "calls.jsonl"))

    def said(self):
        """What the guard said in the last run, kept beside its records."""
        results = os.path.join(self.work, "results")
        found = [os.path.join(results, f) for f in os.listdir(results) if f.endswith(".measured")]
        self.assertTrue(found)
        return "\n".join(json.loads(read(max(found, key=os.path.getmtime)))["said"])

    def test_a_run_starts_on_measurement_code_as_reviewed(self):
        r = self.setbench()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith("measurement code: as reviewed ("), r.stdout)
        end = r.stdout.rstrip().splitlines()[-2:]
        self.assertTrue(end[0].startswith("measurement code: as reviewed ("), r.stdout)
        self.assertEqual(end[1], "measurement code: at the end of the run, as at its start")
        self.assertIn("\n== s (held-out): 1 file(s) of p at ", r.stdout)
        self.assertTrue(self.scanned())
        # Beside the scored record, the points it upheld at no known fix, for a reader.
        results = os.path.join(self.work, "results")
        queues = [f for f in os.listdir(results) if f.endswith("-s.queue.jsonl")]
        self.assertEqual(len(queues), 1, os.listdir(results))
        self.assertIn('"id": "elsewhere"', read(os.path.join(results, queues[0])))
        self.assertIn("measurement code: as reviewed", self.said())
        # Under the sums, which code summed them: the code the run started on, which a review held.
        digest = measured.digest(self.root, {"paths": ["bench/sets.json", "scripts/setscore.py", "scripts/setbench.sh"]})
        self.assertIn("\nsummed by measurement code %s (scripts/measured.py digest), as its run started on it, which a review held\n" % digest[:12], r.stdout)
        # Summed by hand, by code changed since the review: said, never refused.
        record = next(os.path.join(results, f) for f in os.listdir(results) if f.endswith("-s.json"))
        with open(os.path.join(self.root, "scripts", "setscore.py"), "a") as fh:
            fh.write("# changed after the review\n")
        r = python(os.path.join(self.root, "scripts", "setscore.py"), "--summary", record)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("(scripts/measured.py digest), which no review holds now (scripts/measured.py status says what changed)\n", r.stdout)
        self.assertTrue(r.stdout.splitlines()[-1].startswith("summed by measurement code "), r.stdout)

    def test_a_run_on_changed_measurement_code_is_refused_unless_told_and_then_says_so(self):
        with open(os.path.join(self.root, "scripts", "setscore.py"), "a") as fh:
            fh.write("# changed after the review\n")
        r = self.setbench()
        self.assertEqual(r.returncode, 2)
        self.assertIn("  changed: scripts/setscore.py", r.stderr)
        self.assertIn("--unreviewed", r.stderr)
        self.assertFalse(self.scanned(), "nothing was scanned")
        r = self.setbench("--unreviewed")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("  changed: scripts/setscore.py\nmeasurement code: UNREVIEWED, and this run goes ahead (--unreviewed)", r.stdout)
        self.assertTrue(self.scanned())
        self.assertIn("UNREVIEWED", self.said())
        self.assertTrue(r.stdout.rstrip().endswith("measurement code: UNREVIEWED, and this run goes ahead (--unreviewed): what it shows rests on "
                                                   "code nobody reviewed\nmeasurement code: at the end of the run, as at its start"), r.stdout[-300:])
        self.assertIn("2 known defect(s)", r.stdout)

    def test_scoring_a_stored_scan_is_never_refused(self):
        with open(os.path.join(self.root, "scripts", "setscore.py"), "a") as fh:
            fh.write("# changed after the review\n")
        r = self.setbench("--score", self.scan)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("2 known defect(s)", r.stdout)
        self.assertNotIn("refusing", r.stdout + r.stderr)
        # Whether the code that scored it is as reviewed is said under the
        # scoreboard, and in the record, which a comparison reads.
        self.assertIn("\nmeasurement code: changed since its review (", r.stdout)
        self.assertIn("  changed: scripts/setscore.py", r.stdout)
        self.assertIn("which no review held when it scored them", r.stdout)
        results = os.path.join(self.work, "results")
        record = next(f for f in os.listdir(results) if f.endswith("-s.json"))
        with open(os.path.join(results, record)) as fh:
            self.assertIs(json.load(fh)["total"]["reviewed"], False)
        # Scored on the reviewed code, it says so.
        self.repo_root.git("checkout", "-q", "--", "scripts/setscore.py")
        r = self.setbench("--score", self.scan)
        self.assertIn("\nmeasurement code: as reviewed (", r.stdout)
        self.assertNotIn("which no review held", r.stdout)

    def editing(self):
        """A scanner that changes the bench's own scoring code while it scans."""
        path = self.at("editing-scanner")
        write(path, "#!/bin/sh\nprintf '# changed during the scan\\n' >> \"$SCANNER_EDITS\"\nexec \"$SCANNER_REAL\" \"$@\"\n")
        os.chmod(path, 0o755)
        return {"NGNOMES_BIN": path, "SCANNER_REAL": self.scanner, "SCANNER_EDITS": os.path.join(self.root, "scripts", "setscore.py")}

    def test_a_score_on_code_changed_during_the_run_is_refused(self):
        r = self.setbench(env=self.editing())
        self.assertTrue(self.scanned())
        self.assertIn("measurement code: changed during the run, before scoring s (the run started on it at ", r.stderr)
        self.assertIn("  changed: scripts/setscore.py\nrefusing scoring s: a run is read by the code it started on", r.stderr)
        self.assertIn("s: not scored; its scan is ", r.stderr)
        self.assertNotIn("known defect(s)", r.stdout, "nothing was scored")
        self.assertIn("refusing scoring s", self.said())
        self.assertNotEqual(r.returncode, 0, "no scan of this run was scored")

    def test_a_scan_kept_from_its_score_has_its_run_report_and_its_manifest_as_made(self):
        # The run report and the manifest beside it, as the tree has them;
        # neither is a path this checkout measures.
        for name in ("runreport.py", "manifest.py"):
            write(os.path.join(self.root, "scripts", name), read(os.path.join(HERE, name)))
        r = self.setbench(env=dict(self.editing(), NGNOMES_UPSTREAM_CHECK=""))
        self.assertIn("refusing scoring s", self.said())
        results = os.path.join(self.work, "results")
        names = os.listdir(results)
        self.assertEqual([f for f in names if f.endswith("-s.json")], [], "no record")
        self.assertEqual(len([f for f in names if f.endswith("-s.report.json")]), 1, "how the scan's run went, all the same: %s" % names)
        made = [f for f in names if f.endswith("-s.manifest.json")]
        self.assertEqual(len(made), 1, r.stderr)
        self.assertNotIn("observed", json.loads(read(os.path.join(results, made[0]))), "a scan with no record has nothing to compare")

    def test_a_run_started_unreviewed_scores_code_changed_during_it_and_says_so_under_the_scoreboard(self):
        r = self.setbench("--unreviewed", env=self.editing())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("scoring s goes ahead (--unreviewed): what it shows rests on code changed during the run", r.stderr)
        tail = r.stdout[r.stdout.index("== all sets of this run"):]
        self.assertIn("scoring s goes ahead (--unreviewed)", tail)
        self.assertTrue(tail.rstrip().endswith("measurement code: at the end of the run, changed since its start:\n  changed: scripts/setscore.py"), tail)
        # The record carries the digest of the code that scored it: the code as changed.
        results = os.path.join(self.work, "results")
        record = next(f for f in os.listdir(results) if f.endswith("-s.json"))
        with open(os.path.join(results, record)) as fh:
            self.assertEqual(json.load(fh)["total"]["measured"], measured.digest(self.root, {"paths": ["bench/sets.json", "scripts/setscore.py", "scripts/setbench.sh"]}))

    def test_the_sets_file_a_run_reads_is_held_to_the_review(self):
        outside = self.at("elsewhere", "sets.json")
        write(outside, read(self.sets))
        # A copy of a listed path as reviewed is as reviewed.
        r = self.setbench("--file", outside)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("measurement code: %s, which the run reads, holds a listed path's contents as reviewed" % outside, r.stdout)
        # Another one is not, unless the run is told.
        sets = json.loads(read(outside))
        sets["sets"][0]["cases"][0]["places"][0]["changed"] = [1]
        write(outside, json.dumps(sets))
        r = self.setbench("--file", outside)
        self.assertEqual(r.returncode, 2)
        self.assertIn("%s, which the run reads, is not what the review read" % outside, r.stderr)
        # Edited during the run: the score that would read it is refused.
        write(outside, read(self.sets))
        edits = self.at("editing-scanner")
        write(edits, "#!/bin/sh\nprintf ' ' >> '%s'\nexec '%s' \"$@\"\n" % (outside, self.scanner))
        os.chmod(edits, 0o755)
        r = self.setbench("--file", outside, env={"NGNOMES_BIN": edits})
        self.assertIn("  changed: %s\nrefusing scoring s" % outside, r.stderr)

    def test_a_pinned_check_is_held_to_the_review(self):
        # Beyond discovery, the check given decides `silenced`: one with no pin is not the reviewed code.
        unpinned = self.at("loose", "upstream_check")
        write(unpinned, "#!/bin/sh\nexit 0\n")
        os.chmod(unpinned, 0o755)
        r = self.setbench("--until", "reproduction", env={"NGNOMES_UPSTREAM_CHECK": unpinned})
        self.assertEqual(r.returncode, 2)
        self.assertIn("the upstream check %s has no pin that lists it" % unpinned, r.stderr)
        self.assertFalse(self.scanned())
        r = self.setbench("--until", "reproduction", env={"NGNOMES_UPSTREAM_CHECK": self.pinned_check()})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("from the reviewed code", r.stdout)
        self.assertEqual(self.recorded_review(), (True, {"by": "gate", "unreviewed": False, "check": self.hash_of(self.pinned_check())}))
        # Let start only unreviewed, the run's record says so, though the listed code is as reviewed.
        r = self.setbench("--until", "reproduction", "--unreviewed", env={"NGNOMES_UPSTREAM_CHECK": unpinned})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.recorded_review(), (False, {"by": "gate", "unreviewed": True, "check": self.hash_of(unpinned)}))
        self.assertIn("which no review held when it scored them (or its run's gate did not hold the upstream check, the check record read or the sets file to it)", r.stdout)

    def test_a_score_is_held_only_to_a_check_record_the_gate_s_check_wrote(self):
        pinned = self.pinned_check()
        r = self.setbench("--until", "reproduction", env={"NGNOMES_UPSTREAM_CHECK": pinned})
        self.assertEqual(r.returncode, 0, r.stderr)
        results = os.path.join(self.work, "results")
        gate = next(os.path.join(results, f) for f in os.listdir(results) if f.endswith(".measured"))
        record = self.checked([{"case": "in-fill", "silenced": ["r-fill"], "silent_unreached": []}, {"case": "in-copy", "silenced": [], "silent_unreached": []}])

        def score(binary):
            with open(record) as fh:
                data = json.load(fh)
            data.pop("binary", None)
            if binary is not None:
                data["binary"] = binary
            with open(record, "w") as fh:
                json.dump(data, fh)
            r = python(os.path.join(self.root, "scripts", "setscore.py"), self.sets, "s", self.scan, os.path.join(self.work, "src", "p"), "--checked", record,
                       "--gate", gate, "--json", self.at("by-hand.json"), "--quiet")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(self.at("by-hand.json")) as fh:
                total = json.load(fh)["total"]
            return total["reviewed"], total["review"].get("check_record_held"), (total["check_binary"] or {}).get("sha256")

        # Written by the check the gate held: held, and the record names it.
        self.assertEqual(score({"path": pinned, "sha256": self.hash_of(pinned), "pin": "unpinned"}), (True, True, self.hash_of(pinned)))
        # Written by another binary, or by one that named none: what decided `silenced` is not the check the gate held.
        self.assertEqual(score({"path": "/elsewhere/upstream_check", "sha256": "f" * 64, "pin": "unpinned"}), (False, False, "f" * 64))
        self.assertEqual(score(None), (False, False, None))

    def hash_of(self, path):
        with open(path, "rb") as fh:
            return __import__("hashlib").sha256(fh.read()).hexdigest()

    def recorded_review(self):
        """What the last run's record says of its review: (reviewed, review), the gate's record named apart."""
        results = os.path.join(self.work, "results")
        record = max((os.path.join(results, f) for f in os.listdir(results) if f.endswith("-s.json")), key=os.path.getmtime)
        with open(record) as fh:
            total = json.load(fh)["total"]
        review = dict(total["review"])
        self.assertTrue(review.pop("gate").endswith(".measured"))
        self.assertEqual((review.pop("changed"), review.pop("sets_held")), ([], True))
        return total["reviewed"], review

    def test_a_score_made_by_hand_with_the_run_s_gate_is_held_as_the_run_s_own(self):
        r = self.setbench()
        self.assertEqual(r.returncode, 0, r.stderr)
        results = os.path.join(self.work, "results")
        gate = next(os.path.join(results, f) for f in os.listdir(results) if f.endswith(".measured"))
        scan = os.path.join(self.work, "data", "scans", "00000000-0000-4000-8000-000000000001")
        score = lambda sets, *a: python(os.path.join(self.root, "scripts", "setscore.py"), sets, "s", scan, os.path.join(self.work, "src", "p"),
                                        "--json", self.at("by-hand.json"), "--quiet", *a)

        def review():
            with open(self.at("by-hand.json")) as fh:
                total = json.load(fh)["total"]
            return total["reviewed"], total["review"]["by"], total["review"].get("sets_held")

        self.assertEqual(score(self.sets, "--gate", gate).returncode, 0)
        self.assertEqual(review(), (True, "gate", True))
        # Another sets file than the one the gate held: the gate's verdict does not cover it.
        other = self.at("elsewhere", "sets.json")
        write(other, read(self.sets))
        self.assertEqual(score(other, "--gate", gate).returncode, 0)
        self.assertEqual(review(), (False, "gate", False))
        # Without the gate, the listed code's status alone.
        self.assertEqual(score(self.sets).returncode, 0)
        self.assertEqual(review(), (True, "status", None))
        # The code changed since the gate: its verdict no longer holds for this score.
        with open(os.path.join(self.root, "scripts", "setscore.py"), "a") as fh:
            fh.write("# changed after the run\n")
        self.assertEqual(score(self.sets, "--gate", gate).returncode, 0)
        with open(self.at("by-hand.json")) as fh:
            total = json.load(fh)["total"]
        self.assertEqual((total["reviewed"], total["review"]["changed"]), (False, ["scripts/setscore.py"]))

    def test_the_binaries_built_are_taken_from_the_target_directory_cargo_names(self):
        # A stale scanner in the checkout's target/, and a cargo that builds elsewhere.
        stale = os.path.join(self.root, "target", "release", "ngnomes")
        write(stale, "#!/bin/sh\necho 'scanner: STALE' >&2\nexit 1\n")
        os.chmod(stale, 0o755)
        built = self.at("cargo-target")
        tools = self.at("tools")
        write(os.path.join(tools, "cargo"), "#!/bin/sh\nif [ \"$1\" = metadata ]; then printf '{\"target_directory\": \"%s\"}\\n'; exit 0; fi\n"
              "mkdir -p '%s/release' && cp '%s' '%s/release/ngnomes'\n" % (built, built, self.scanner, built))
        os.chmod(os.path.join(tools, "cargo"), 0o755)
        # The manifest beside the record names the binary that ran; manifest.py is no path this checkout measures.
        write(os.path.join(self.root, "scripts", "manifest.py"), read(os.path.join(HERE, "manifest.py")))
        r = self.setbench(env=dict(os.environ, PATH=tools + os.pathsep + os.environ["PATH"], NGNOMES_UPSTREAM_CHECK=""), scanner=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.scanned(), "the scanner cargo built ran")
        results = os.path.join(self.work, "results")
        made = next((f for f in os.listdir(results) if f.endswith("-s.manifest.json")), None)
        self.assertIsNotNone(made, r.stderr + str(os.listdir(results)))
        self.assertEqual(json.loads(read(os.path.join(results, made)))["binaries"]["ngnomes"]["path"], os.path.join(built, "release", "ngnomes"))

    def test_a_check_built_here_is_named_by_its_hash_in_the_run_s_gate_record(self):
        # A cargo that builds the scanner's stand-in and a stand-in check in a target directory of its own.
        built, tools = self.at("cargo-target"), self.at("tools")
        write(os.path.join(tools, "cargo"), "#!/bin/sh\nif [ \"$1\" = metadata ]; then printf '{\"target_directory\": \"%s\"}\\n'; exit 0; fi\n"
              "case \"$*\" in *upstream_check*) mkdir -p '%s/release/examples' && printf '#!/bin/sh\\nexit 0\\n' > '%s/release/examples/upstream_check' "
              "&& chmod +x '%s/release/examples/upstream_check' ;; esac\n" % (built, built, built, built))
        os.chmod(os.path.join(tools, "cargo"), 0o755)
        r = self.setbench("--until", "reproduction", env=dict(os.environ, PATH=tools + os.pathsep + os.environ["PATH"], NGNOMES_UPSTREAM_CHECK=""))
        self.assertEqual(r.returncode, 0, r.stderr)
        check = os.path.join(built, "release", "examples", "upstream_check")
        results = os.path.join(self.work, "results")
        kept = json.loads(read(next(os.path.join(results, f) for f in os.listdir(results) if f.endswith(".measured"))))
        self.assertEqual((kept["check"]["path"], kept["check"]["sha256"]), (check, self.hash_of(check)))
        self.assertEqual(self.recorded_review(), (True, {"by": "gate", "unreviewed": False, "check": self.hash_of(check)}))

    def test_a_limit_on_reproduction_read_from_changed_code_is_refused(self):
        r = self.setbench("--until", "reproduction", env=dict(self.editing(), NGNOMES_UPSTREAM_CHECK=self.pinned_check()))
        self.assertIn("refusing limiting the reproduction of s", r.stderr)
        with open(os.path.join(self.work, "data", "scans", "00000000-0000-4000-8000-000000000001", "calls.jsonl")) as fh:
            self.assertEqual(len(fh.readlines()), 1, "the scan was not resumed past discovery")
        self.assertIn("s: not scored, the scan ended Completed without reproduction", r.stderr)

    def test_the_gate_comes_before_anything_is_built(self):
        with open(os.path.join(self.root, "scripts", "setscore.py"), "a") as fh:
            fh.write("# changed after the review\n")
        tools = self.at("tools")
        write(os.path.join(tools, "cargo"), "#!/bin/sh\necho \"$@\" >> '%s'\n" % self.at("cargo-calls"))
        os.chmod(os.path.join(tools, "cargo"), 0o755)
        env = dict(os.environ, PATH=tools + os.pathsep + os.environ["PATH"])
        env.pop("NGNOMES_GRADER", None)
        r = self.setbench("--grade", env=env, scanner=False)
        self.assertEqual(r.returncode, 2)
        self.assertIn("refusing to start a measured run", r.stderr)
        self.assertFalse(os.path.exists(self.at("cargo-calls")), "no grader and no scanner was built")

    def test_an_unknown_layer_is_refused_before_anything_runs(self):
        r = self.setbench("--layer", "build")
        self.assertEqual(r.returncode, 2)
        self.assertIn("--layer is discovery, reproduction or patch", r.stderr)


# The program that places changed lines in functions, as casegen.py starts
# it: here every line of a file is one function's, `f`.
STANDIN = r'''import json, sys
for line in sys.stdin:
    q = json.loads(line)
    if "cwe" in q:
        answer = {"family": None}
    else:
        span = lambda text: [1, text.count("\n")] if text else None
        answer = {"placed": True, "functions": [{"name": "f", "lines": len(q["removed"]) + len(q["added"]), "before": span(q["old"]), "after": span(q["new"])}]}
    print(json.dumps(answer), flush=True)
'''


class Splits(bench.Scratch):
    """Three projects, each with one fix of one function."""

    def setUp(self):
        super().setUp()
        self.src = self.at("src")
        cases = []
        for name in ("alpha", "beta", "gamma"):
            repo = bench.Repo(os.path.join(self.src, name))
            repo.commit({"lib/x.c": bench.DECODE}, "the tree")
            fix = repo.commit({"lib/x.c": bench.DECODE.replace("return read_body(r, size);", "return read_body(r, size) > 0;")}, "Check the result")
            cases.append({"id": name + "-1", "project": name, "repo": repo.path, "fix": fix, "file": "lib/x.c", "fixed_on": "2026-01-01"})
        self.cases = self.at("cases.json")
        write(self.cases, json.dumps({"cases": cases}))

    def sets(self, out, **options):
        with contextlib.redirect_stdout(io.StringIO()) as said:
            casegen.scan_sets(self.cases, out, self.src, dict(options, min_cases=1), bench.OneFunction())
        with open(out) as fh:
            return json.load(fh), said.getvalue()

    def test_each_set_is_split_per_layer_and_patch_follows_reproduction_unless_named(self):
        data, said = self.sets(self.at("sets.json"), dev=["alpha"], dev_by_layer={"reproduction": ["beta"]})
        splits = {s["project"]: (s["split"], s["splits"]) for s in data["sets"]}
        self.assertEqual(splits, {"alpha": ("dev", {"discovery": "dev", "reproduction": "dev", "patch": "dev"}),
                                  "beta": ("held-out", {"discovery": "held-out", "reproduction": "dev", "patch": "dev"}),
                                  "gamma": ("held-out", {"discovery": "held-out", "reproduction": "held-out", "patch": "held-out"})})
        self.assertEqual((data["dev"], data["dev_by_layer"]), (["alpha"], {"discovery": ["alpha"], "reproduction": ["alpha", "beta"]}))
        self.assertIn("beta-", said)
        self.assertIn("(reproduction dev, patch dev)", said)
        data, _ = self.sets(self.at("named.json"), dev=["alpha"], dev_by_layer={"reproduction": ["beta"], "patch": []})
        self.assertEqual({s["project"]: s["splits"]["patch"] for s in data["sets"]}, {"alpha": "dev", "beta": "held-out", "gamma": "held-out"})
        self.assertEqual(data["dev_by_layer"]["patch"], ["alpha"])
        with self.assertRaises(SystemExit):
            self.sets(self.at("wrong.json"), dev_by_layer={"triage": ["alpha"]})

    def test_a_sets_file_written_again_keeps_what_was_read_as_dev_data(self):
        out = self.at("sets.json")
        self.sets(out, dev=["alpha"], dev_by_layer={"reproduction": ["beta"]})
        data, said = self.sets(out, dev=["alpha"])
        self.assertEqual({s["project"]: s["splits"]["reproduction"] for s in data["sets"]}, {"alpha": "dev", "beta": "dev", "gamma": "held-out"})
        self.assertIn("kept from the file written again, dev for reproduction: beta", said)
        # A file from before the splits held one list for every layer.
        write(out, json.dumps({"dev": ["gamma"], "sets": []}))
        data, _ = self.sets(out)
        self.assertEqual({s["project"]: s["split"] for s in data["sets"]}, {"alpha": "held-out", "beta": "held-out", "gamma": "dev"})
        self.assertEqual(data["dev_by_layer"], {"discovery": ["gamma"], "reproduction": ["gamma"]})

    def test_naming_patch_later_keeps_what_patch_held_through_reproduction(self):
        out = self.at("sets.json")
        self.sets(out, dev_by_layer={"reproduction": ["beta"]})
        data, said = self.sets(out, dev_by_layer={"patch": ["alpha"]})
        self.assertEqual({s["project"]: s["splits"]["patch"] for s in data["sets"]}, {"alpha": "dev", "beta": "dev", "gamma": "held-out"})
        self.assertEqual(data["dev_by_layer"], {"discovery": [], "reproduction": ["beta"], "patch": ["alpha", "beta"]})
        self.assertIn("kept from the file written again, dev for reproduction: beta\n", said)
        self.assertIn("kept from the file written again, dev for patch: beta\n", said)
        self.assertIn("  dev data, per layer: discovery none; reproduction beta; patch alpha, beta\n", said)

    def test_setbench_generate_takes_the_dev_projects_of_a_layer(self):
        # Through setbench.sh, whose helper (cargo run … fix_functions) is a stand-in here; the
        # copy's measured code was never reviewed, and generating is not refused for it.
        root = self.at("root")
        bench_root(root, ["scripts/setscore.py"], reviewed=False)
        tools = self.at("tools")
        write(os.path.join(tools, "standin.py"), STANDIN)
        write(os.path.join(tools, "cargo"), "#!/bin/sh\nexec '%s' -I '%s'\n" % (sys.executable, os.path.join(tools, "standin.py")))
        os.chmod(os.path.join(tools, "cargo"), 0o755)
        work = self.at("work")
        os.makedirs(work)
        os.symlink(self.src, os.path.join(work, "src"))
        out = self.at("generated.json")
        r = subprocess.run(["sh", os.path.join(root, "scripts", "setbench.sh"), "--generate", "--cases", self.cases, "--dev", "alpha",
                            "--dev", "reproduction=beta,gamma", "--dev", "patch=alpha", "--min-cases", "1", "-o", out, work],
                           capture_output=True, text=True, env=dict(os.environ, PATH=tools + os.pathsep + os.environ["PATH"]))
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as fh:
            data = json.load(fh)
        self.assertEqual(data["dev_by_layer"], {"discovery": ["alpha"], "reproduction": ["alpha", "beta", "gamma"], "patch": ["alpha"]})
        self.assertEqual({s["project"]: s["splits"] for s in data["sets"]}["beta"], {"discovery": "held-out", "reproduction": "dev", "patch": "held-out"})


class SplitRun(bench.ScanSet):
    """setbench.sh --split selects sets by the split of the layer --layer names."""

    def test_split_selects_by_the_layer_named(self):
        with open(self.sets) as fh:
            st = json.load(fh)["sets"][0]
        given = {"read-for-reproduction": {"split": "held-out", "splits": {"discovery": "held-out", "reproduction": "dev", "patch": "dev"}},
                 "held-out": {"split": "held-out", "splits": {"discovery": "held-out", "reproduction": "held-out", "patch": "held-out"}},
                 "before-splits": {"split": "dev"}}
        sets = [dict({k: v for k, v in st.items() if k not in ("split", "splits")}, id=name, repo=self.repo.path, **fields) for name, fields in given.items()]
        write(self.sets, json.dumps({"sets": sets}))
        work = self.at("work")
        os.makedirs(os.path.join(work, "src"))
        os.symlink(self.repo.path, os.path.join(work, "src", "p"))

        said = {}

        def chosen(*args):
            # A scanner that never starts: only what was chosen is read.
            r = subprocess.run(["sh", os.path.join(HERE, "setbench.sh"), "--file", self.sets, "--unreviewed", *args, work], capture_output=True,
                               text=True, env=dict(os.environ, NGNOMES_BIN="false", NGNOMES_PROVIDER="none"))
            said["out"] = r.stdout
            results = os.path.join(work, "results")
            latest = max((f for f in os.listdir(results) if f.endswith(".sets")), key=lambda f: os.path.getmtime(os.path.join(results, f)))
            got = read(os.path.join(results, latest)).split()
            os.remove(os.path.join(results, latest))
            return got

        self.assertEqual(chosen("--split", "held-out"), ["read-for-reproduction", "held-out"])
        # A set is announced with its split per layer where the layers differ.
        self.assertIn("\n== read-for-reproduction (discovery held-out, reproduction dev, patch dev): 1 file(s) of p at ", said["out"])
        self.assertIn("\n== held-out (held-out): 1 file(s) of p at ", said["out"])
        self.assertEqual(chosen("--split", "held-out", "--layer", "reproduction"), ["held-out"])
        self.assertEqual(chosen("--split", "dev", "--layer", "patch"), ["read-for-reproduction", "before-splits"])
        self.assertIn("\n== before-splits (dev): ", said["out"])

    def test_a_project_named_in_a_list_and_not_in_its_sets_stops_the_run(self):
        # The natural edit once a scan has been read: the project added to
        # the file's list, its set left as it was.
        with open(self.sets) as fh:
            data = json.load(fh)
        data["sets"][0].update(repo=self.repo.path, splits={"discovery": "held-out", "reproduction": "held-out", "patch": "held-out"})
        data["dev_by_layer"] = {"discovery": [], "reproduction": ["p"]}
        write(self.sets, json.dumps(data))
        work = self.at("work")
        r = subprocess.run(["sh", os.path.join(HERE, "setbench.sh"), "--file", self.sets, "--unreviewed", "--split", "held-out", "--layer", "reproduction", work],
                           capture_output=True, text=True, env=dict(os.environ, NGNOMES_BIN="false", NGNOMES_PROVIDER="none"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("set s of project p: its split disagrees with the file's dev_by_layer (reproduction held-out, where dev_by_layer makes it dev", r.stderr)
        self.assertNotIn("\n== s ", r.stdout, "nothing was scanned")


def row(case, splits, at_fix=False, reproduced=0, silenced=0, patched=0):
    r = {"set": "s", "control": False, "case": case, "project": "p", "split": splits if isinstance(splits, str) else splits["discovery"], "family": None,
         "fixed_on": "2026-01-01", "stage": "at the fix" if at_fix else "never raised", "raised": 0, "verified": 0, "upheld": 0,
         "at_fix": [{"id": case}] if at_fix else [], "reproduced": reproduced, "silenced": silenced, "patched": patched}
    if not isinstance(splits, str):
        r["splits"] = splits
    return r


class HalfPerLayer(unittest.TestCase):
    TOTAL = {"set": "s", "control": False, "reproducers": 1, "reproducers_firing_again": 1, "scan": "x", "points": 0, "verdicts": 0, "upheld": 0,
             "confirmed": 0, "upheld_at_a_known_fix": 0, "tokens": 0, "fresh_tokens": 0, "status": "Completed"}

    def summary(self, rows, **total):
        out = io.StringIO()
        setscore.summary(rows, [dict(self.TOTAL, **total)], out=out)
        return out.getvalue()

    def test_each_stage_is_read_with_the_split_of_the_layer_that_decides_it(self):
        read_for_reproduction = {"discovery": "held-out", "reproduction": "dev", "patch": "dev"}
        rows = [row("a", read_for_reproduction, at_fix=True, reproduced=1, silenced=1),
                row("b", {"discovery": "held-out", "reproduction": "held-out", "patch": "held-out"}, at_fix=True),
                row("c", "held-out")]
        self.assertIn("\nby half, each stage by the split of the layer that decides it: at the fix [discovery] held-out 2/3; "
                      "reproduced [reproduction] dev 1/1, held-out 0/2; silenced by its fix [reproduction] dev 1/1, held-out 0/2; "
                      "patched [patch] dev 0/1, held-out 0/2\n", self.summary(rows))
        self.assertIn("silenced by its fix [reproduction] not checked;", self.summary(rows, reproducers_firing_again=None))
        # One half for every layer: nothing to split.
        self.assertNotIn("by half", self.summary([row("b", "held-out", at_fix=True), row("c", "held-out")]))

    def test_the_halves_add_up_to_the_counts_above_them(self):
        mixed = {"discovery": "held-out", "reproduction": "dev", "patch": "held-out"}
        rows = [row("a", mixed, at_fix=True, reproduced=1, silenced=1, patched=1), row("b", "held-out", at_fix=True, reproduced=2),
                row("c", "dev"), row("d", mixed, silenced=1), row("e", "dev", at_fix=True, patched=1)]
        text = self.summary(rows)
        counts = dict(re.findall(r"(at the fix|reproduced|silenced by its fix|patched) (\d+)", next(l for l in text.split("\n") if "known defect(s):" in l)))
        halves = next(l for l in text.split("\n") if l.startswith("by half"))
        for name, layer, _ in setscore.BY_LAYER:
            part = re.search(re.escape(name) + r" \[%s\] ([^;]*)" % layer, halves).group(1)
            self.assertEqual(sum(int(hit) for hit, _ in re.findall(r"(\d+)/(\d+)", part)), int(counts[name]), name)
            self.assertEqual(sum(int(of) for _, of in re.findall(r"(\d+)/(\d+)", part)), len(rows), name)



class RowSplits(bench.ScanSet):
    def test_a_row_carries_its_set_s_splits(self):
        _, rows, _ = setscore.score(self.sets, "s", self.scan, self.repo.path)
        self.assertEqual(rows[0]["splits"], {"discovery": "held-out", "reproduction": "held-out", "patch": "held-out"}, "a file from before the splits")
        with open(self.sets) as fh:
            sets = json.load(fh)
        sets["sets"][0]["splits"] = {"discovery": "held-out", "reproduction": "dev"}
        write(self.sets, json.dumps(sets))
        _, rows, _ = setscore.score(self.sets, "s", self.scan, self.repo.path)
        self.assertEqual(rows[0]["splits"], {"discovery": "held-out", "reproduction": "dev", "patch": "dev"}, "patch follows reproduction")
        self.assertEqual(rows[0]["split"], "held-out")


class Ledger(bench.Scratch):
    def setUp(self):
        super().setUp()
        self.file = self.at("ledger.json")

    def ledger(self, *args):
        return python(os.path.join(HERE, "ledger.py"), args[0], "--ledger", self.file, *args[1:])

    def entries(self):
        with open(self.file) as fh:
            return json.load(fh)["entries"]

    def test_a_judgment_is_added_listed_and_checked(self):
        place = ["--project", "p", "--file", "lib/a.c", "--function", "copy", "--family", "spatial", "--title", "length never checked"]
        r = self.ledger("add", *place, "--judge", "maintainer", "--outcome", "intended", "--link", "https://example.invalid/issue/1", "--date", "2026-11-20")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.entries(), [{"project": "p", "file": "lib/a.c", "function": "copy", "family": "spatial", "title": "length never checked",
                                           "judge": "maintainer", "outcome": "intended", "link": "https://example.invalid/issue/1", "date": "2026-11-20"}])
        with open(self.file) as fh:
            self.assertIn("_comment", json.load(fh))
        self.assertIn("2026-11-20 maintainer intended, p:lib/a.c copy", self.ledger("list").stdout)
        self.assertIn("0 entries of q", self.ledger("list", "--project", "q").stdout)
        refused = [
            (place + ["--judge", "reader", "--outcome", "real", "--note", "n"], "invalid choice"),
            (place + ["--judge", "operator", "--outcome", "fine", "--note", "n"], "invalid choice"),
            (place + ["--judge", "operator", "--outcome", "real"], "--link"),
            (place + ["--judge", "operator", "--outcome", "real", "--note", "n", "--date", "20 November"], "YYYY-MM-DD"),
            (place[:4] + place[6:] + ["--judge", "operator", "--outcome", "real", "--note", "n"], "--function"),
            (place + ["--judge", "maintainer", "--outcome", "intended", "--note", "again"], "already holds"),
        ]
        for args, why in refused:
            r = self.ledger("add", *args)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn(why, r.stderr, args)
        self.assertEqual(len(self.entries()), 1)

    def test_a_ledger_that_cannot_be_read_is_named_not_traced(self):
        for text in ('{\n<<<<<<< HEAD\n "entries": []\n=======\n "entries": [{}]\n>>>>>>> theirs\n}\n', '{"entries": [3]}', '[]'):
            write(self.file, text)
            for args in (("list",), ("add", "--project", "p", "--file", "f.c", "--function", "f", "--family", "spatial", "--title", "t",
                                     "--judge", "operator", "--outcome", "real", "--note", "n")):
                r = self.ledger(*args)
                self.assertNotEqual(r.returncode, 0, (text, args))
                self.assertIn("the ledger %s " % self.file, r.stderr, (text, args))
                self.assertNotIn("Traceback", r.stderr, (text, args))
            self.assertEqual(read(self.file), text, "an unreadable ledger is left as it was")

    def test_add_takes_a_point_from_a_review_queue(self):
        queue = self.at("queue.jsonl")
        bench.jsonl(queue, [{"id": "4a1f-one", "project": "p", "file": "lib/a.c", "function": "copy", "family": "spatial", "title": "overflow", "signal": "asan heap-buffer-overflow"},
                            {"id": "4a2e-two", "project": "p", "file": "lib/b.c", "function": "other", "family": "integer", "title": "wrap", "signal": None}])
        r = self.ledger("add", "--from", queue, "4a1f", "--judge", "operator", "--outcome", "real", "--note", "the reproducer's report reads as described")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.entries()[0], {"project": "p", "file": "lib/a.c", "function": "copy", "family": "spatial", "title": "overflow",
                                             "signal": "asan heap-buffer-overflow", "judge": "operator", "outcome": "real",
                                             "note": "the reproducer's report reads as described", "date": self.entries()[0]["date"]})
        r = self.ledger("add", "--from", queue, "4a2e", "--title", "wraps on a long input", "--judge", "operator", "--outcome", "unknown", "--note", "n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.entries()[1]["title"], "signal" in self.entries()[1]), ("wraps on a long input", False))
        r = self.ledger("add", "--from", queue, "4a", "--judge", "operator", "--outcome", "real", "--note", "n")
        self.assertIn("starts the ids of 2 points", r.stderr)

    def test_a_match_is_by_project_file_function_and_family_and_decides_nothing(self):
        write(self.file, json.dumps({"entries": [
            {"project": "P", "file": "./lib/a.c", "function": "copy", "family": "spatial", "title": "judged", "judge": "maintainer", "outcome": "not-a-defect",
             "link": "https://example.invalid/2", "date": "2026-11-01"},
            {"project": "q", "file": "lib/a.c", "function": "copy", "family": "spatial", "title": "another project's", "judge": "maintainer",
             "outcome": "real", "note": "n", "date": "2026-11-01"}]}))
        scan = self.at("scan")
        os.makedirs(scan)

        def point(pid, function="copy", family="spatial", verdict="confirmed"):
            return {"id": pid, "function_name": function, "family": family, "primary_location": {"file": "lib/a.c"}, "title": pid,
                    "verification": {"verdict": verdict, "evidence": []}}

        bench.jsonl(os.path.join(scan, "candidates.jsonl"), [point("p-meets"), point("p-class", family="integer"), point("p-rejected", verdict="rejected"),
                                                             point("p-elsewhere", function="fill")])
        r = self.ledger("match", scan, "p")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertTrue(lines[0].startswith("p-meets confirmed lib/a.c:copy spatial"), lines)
        self.assertTrue(lines[1].startswith("    meets: 2026-11-01 maintainer not-a-defect, P:./lib/a.c copy 'judged'"), lines)
        self.assertEqual(lines[2], "1 of 3 upheld point(s) stand where a judged point of p stood, in its class (1 entry): a match is a place and a class "
                                   "judged before, not a judgment of the point")
        got = json.loads(self.ledger("match", scan, "p", "--json").stdout)
        self.assertEqual([(m["point"]["id"], [e["title"] for e in m["entries"]]) for m in got], [("p-meets", ["judged"])])


class LedgerBesideTheProxy(bench.ScanSet):
    """The scoreboard lists the judgments the other upheld points meet,
    where the ledger holds some for the set's project."""

    def setUp(self):
        super().setUp()
        path = os.path.join(self.scan, "candidates.jsonl")
        with open(path) as fh:
            points = [dict(json.loads(l), family="spatial") for l in fh]
        bench.jsonl(path, points)
        self.file = self.at("ledger.json")

    def judged(self, project):
        write(self.file, json.dumps({"entries": [{"project": project, "file": "lib/a.c", "function": "copy", "family": "spatial", "title": "judged before",
                                                  "judge": "maintainer", "outcome": "not-a-defect", "link": "https://example.invalid/3", "date": "2026-11-02"}]}))
        return python(os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--ledger", self.file, "--json", self.at("record.json"))

    def test_the_matches_are_listed_beside_the_proxy(self):
        r = self.judged("p")
        self.assertEqual(r.returncode, 0, r.stderr)
        proxy = r.stdout.index("precision by execution (a proxy): other upheld: 2;")
        found = r.stdout.index("ledger: 1 of the other upheld stand where a judged point stood, in its class (they meet: not-a-defect 1); 1 judgment(s) "
                               "of p: matches, not decisions\n  copy-oth plausible lib/a.c:copy spatial 'copy-other' meets 2026-11-02 "
                               "maintainer not-a-defect 'judged before' (https://example.invalid/3)\n")
        self.assertLess(proxy, found)
        with open(self.at("record.json")) as fh:
            total = json.load(fh)["total"]
        self.assertEqual(total["ledger"], {"project": "p", "entries": 1})
        # A summary of two records of one project counts its judgments once.
        both = python(os.path.join(HERE, "setscore.py"), "--summary", self.at("record.json"), self.at("record.json")).stdout
        self.assertIn("ledger: 2 of the other upheld stand where a judged point stood, in its class (they meet: not-a-defect 2); 1 judgment(s) of p:", both)
        self.assertEqual({o["id"]: [e["title"] for e in o["ledger"]] for o in total["other_upheld"]}, {"copy-other": ["judged before"], "elsewhere": []})

    def test_nothing_is_said_of_a_ledger_without_the_project(self):
        r = self.judged("q")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("ledger:", r.stdout)
        self.assertIn("precision by execution (a proxy): other upheld: 2;", r.stdout)

    def test_a_ledger_named_must_exist(self):
        r = python(os.path.join(HERE, "setscore.py"), self.sets, "s", self.scan, self.repo.path, "--ledger", self.at("absent.json"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no such file", r.stderr)


if __name__ == "__main__":
    unittest.main()
