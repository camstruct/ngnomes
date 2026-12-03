#!/usr/bin/env python3
"""Tests of the staged bench and the tools that make a comparison fair,
on trees and scans made here: pin.sh, manifest.py, stagebench.sh and
stagebench.py with stand-ins for the scanner and the upstream check,
compare.py, and the manifest setbench.sh writes. No model, no Docker,
no network; git and a POSIX shell.

  python3 -I scripts/test_stagebench.py
"""
import hashlib, io, json, os, random, shutil, stat, subprocess, sys, time, unittest, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
# Its helpers, and the environment it sets: git without the machine's
# configuration, and no Docker daemon, claude CLI or upstream check within reach.
import test_setbench as ts  # noqa: E402
import compare  # noqa: E402
import manifest  # noqa: E402
import stagebench  # noqa: E402

STAGEBENCH = os.path.join(HERE, "stagebench.sh")
# The staged bench reads configurations with tomllib (Python 3.11 or later), and so do its stand-ins.
READS_CONFIGURATIONS = unittest.skipIf(manifest.tomllib is None, "Python 3.11 or later reads the configurations (tomllib)")


def executable(path, text):
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def snapshot(root):
    """Every file under a directory, by its path there, with the hash of its bytes."""
    out = {}
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            out[os.path.relpath(p, root)] = sha256(p)
    return out


def write_json(path, value):
    with open(path, "w") as fh:
        json.dump(value, fh)


def read_lines(path):
    with open(path) as fh:
        return [json.loads(l) for l in fh if l.strip()]


def targeted(argv):
    return [argv[n + 1] for n, x in enumerate(argv) if x == "--targeted"]


# The set's two fixes, one after the other: a bound in `fill`, then one in `copy`.
LIMITED = ts.SOURCE.replace("    store_value(total, n);\n", "    if (n > LIMIT)\n        return -1;\n    store_value(total, n);\n")
BOUNDED = LIMITED.replace("copy_bytes(buffer, s, length);", "copy_bytes(buffer, s, length < sizeof buffer ? length : sizeof buffer);")


def tokens(n):
    return {"calls": 1, "prompt_tokens": n, "completion_tokens": n // 10, "cached_tokens": n // 2}


def point(pid, function, verdict, evidence, file="lib/a.c", sources=("generalist",)):
    return {"id": pid, "function_name": function, "primary_location": {"file": file}, "title": pid, "sources": list(sources),
            "verification": {"verdict": verdict, "evidence": evidence}}


def cluster(cid, representative):
    return {"id": cid, "representative": representative, "members": [representative]}


def record(rid, candidate, cid, **fields):
    """A reproducer record as the layer writes one; not reproduced unless the fields say so."""
    return dict({"id": rid, "candidate": candidate, "cluster": cid, "expected_matched": False, "outcome": "NotReproduced", "iterations": 1, "notes": ""}, **fields)


def reproduced(rid, candidate, cid):
    """A record whose run matched its prediction: the upstream check runs it again."""
    return record(rid, candidate, cid, expected_matched=True, outcome="SanitizerError", runs=[ts.MATCHED_RUN])


ACCEPTED = ts.ACCEPTED
# How the reproduction layer names the sanitizer image it took.
VARIANTS = "variants: address+undefined: reused img-address:0123456789ab"

# A stand-in for the scanner. It prints the configuration it is given as
# its effective one; resumed, it records what it was given and writes the
# next of the outcomes the test lists into the scan: clusters,
# reproducers, patches, an artifact (as the store does: only where none
# exists, aside and then renamed), a model call, and a stage per layer it
# runs.
SCANNER = r'''#!/usr/bin/env python3
import hashlib, json, os, sys, tomllib
a = sys.argv[1:]
text = open(a[a.index("--config") + 1]).read()
if "--print-config" in a:
    print(text, end="")
    sys.exit(0)
cfg = tomllib.loads(text)
sid = a[a.index("--resume") + 1]
scan = os.path.join(cfg["data_dir"], "scans", sid)
with open(os.path.join(scan, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"argv": a, "config": text}) + "\n")
listed = os.environ["STAND_IN_OUTCOMES"]
count = listed + ".count"
n = len(open(count).read()) if os.path.exists(count) else 0
with open(count, "a") as fh:
    fh.write("x")
o = json.load(open(listed))[n]

def put(name, records):
    with open(os.path.join(scan, name), "a") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")

put("clusters.jsonl", o.get("clusters", []))
put("reproducers.jsonl", o.get("reproducers", []))
put("patches.jsonl", o.get("patches", []))
for body in o.get("artifacts", []):
    data = body.encode()
    ident = hashlib.sha256(data).hexdigest()
    path = os.path.join(scan, "artifacts", ident)
    if not os.path.exists(path):
        with open(path + ".tmp", "wb") as fh:
            fh.write(data)
        os.rename(path + ".tmp", path)
    put("artifacts.jsonl", [{"id": ident, "kind": "model-prompt", "path": "scans/%s/artifacts/%s" % (sid, ident), "created_by": sid, "bytes": len(data), "created_at": 1900000001}])
model = (cfg.get("reproduction") or {}).get("model") or "default"
used = {"calls": 1, "prompt_tokens": o.get("tokens", 0), "completion_tokens": 0, "cached_tokens": o.get("cached", 0)}
put("events.jsonl", [{"seq": 0, "scan": sid, "layer": "", "event": "scan_started"},
                     {"seq": 1, "scan": sid, "layer": "reproduction", "event": "layer_started"},
                     {"seq": 2, "scan": sid, "layer": "reproduction", "event": "model_call", "tier": "main", "model": model, "prompt_tokens": used["prompt_tokens"]}])
run = json.load(open(os.path.join(scan, "run.json")))
for layer in [a[i + 1] for i, x in enumerate(a) if x == "--only"]:
    run["stages"].append({"stage": layer, "started_at": 1900000000, "finished_at": 1900003600, "outcome": {"Failed": o["fail"]} if o.get("fail") else "Succeeded",
                          "summary": o.get("summary", "%d cluster(s); variants: address+undefined: reused img-address:0123456789ab" % len(o.get("clusters", []))),
                          "agent_tasks": 1, "tokens": used})
    for k in used:
        run["tokens"][k] += used[k]
run["status"] = {"Failed": {"reason": o["fail"]}} if o.get("fail") else "Completed"
json.dump(run, open(os.path.join(scan, "run.json"), "w"))
sys.exit(1 if o.get("fail") else 0)
'''

# A stand-in for upstream_check: every matched reproducer it can run again
# (a run of its own matched the prediction) fires on the tree as scanned,
# and a fix silences those of the candidates the test names for its case.
CHECK = r'''#!/usr/bin/env python3
import hashlib, json, os, sys, tomllib
tree, sid, fixes, out, cfg = sys.argv[1:6]
scan = os.path.join(tomllib.loads(open(cfg).read())["data_dir"], "scans", sid)
repros = [json.loads(l) for l in open(os.path.join(scan, "reproducers.jsonl")) if l.strip()]
fires = [r["id"] for r in repros if r.get("expected_matched") and any(x.get("matched_expected") for x in r.get("runs") or [])]
silences = json.loads(os.environ.get("STAND_IN_SILENCES") or "{}")
records = []
for fix in json.load(open(fixes)):
    gone = [r["id"] for r in repros if r["id"] in fires and r.get("candidate") in silences.get(fix["case"], [])]
    records.append({"case": fix["case"], "checked": bool(fires), "silenced": gone, "silent_unreached": [], "still": [f for f in fires if f not in gone], "could_not_run": []})
me = os.path.realpath(sys.argv[0])
binary = {"path": me, "sha256": hashlib.sha256(open(me, "rb").read()).hexdigest(), "pin": "unpinned"}
json.dump({"control": {"fires": fires, "runs": [{"reproducer": f, "state": "fires"} for f in fires]}, "fixes": records, "binary": binary}, open(out, "w"))
'''

# The configuration the runs are given: its own data directory, and a
# [reproduction] table whose list of functions spans lines.
CONFIG = """data_dir = "/elsewhere"
[llm]
provider = "none"
[reproduction]
model = "model-a"
only_functions = [
    "old",
]
max_iterations = 4
[patch]
model = "model-a"
"""


class Base(ts.Scratch):
    """A scan set of two defects, one in `fill` and one in `copy`, each
    with its fix, and a stored scan of it (the base): its records through
    discovery, and after them those a reproduction and a patch layer
    wrote, which a clone leaves out."""

    # Drawn for each run of the suite: a resume of the base is told by its
    # id on a command line (`stagebench.resumed_now` reads `ps`), and two
    # copies of the suite run at once (two worktrees) must not see each
    # other's stand-in resumes as their own.
    BASE = str(uuid.uuid4())
    T = 1800000000

    def setUp(self):
        super().setUp()
        self.work = self.at("work")
        self.repo = ts.Repo(os.path.join(self.work, "src", "p"))
        self.commit = self.repo.commit({"lib/a.c": ts.SOURCE}, "the tree")
        self.fixes = [self.repo.commit({"lib/a.c": LIMITED}, "Limit the fill"), self.repo.commit({"lib/a.c": BOUNDED}, "Bound the copy")]
        self.tree = self.at("tree")
        self.repo.git("worktree", "add", "-q", "--detach", self.tree, self.commit)
        self.sets = self.at("sets.json")
        write_json(self.sets, {"sets": [{"id": "s", "project": "p", "repo": self.repo.path, "split": "held-out", "commit": self.commit, "files": ["lib/a.c"], "cases": [
            {"id": "in-fill", "fixes": [self.fixes[0]], "places": [{"file": "lib/a.c", "function": "fill", "lines": [1, 8], "changed": [6]}]},
            {"id": "in-copy", "fixes": [self.fixes[1]], "places": [{"file": "lib/a.c", "function": "copy", "lines": [10, 15], "changed": [13]}]}]}]})
        self.data = self.at("data")
        self.base = os.path.join(self.data, "scans", self.BASE)
        os.makedirs(os.path.join(self.base, "artifacts"))
        self.points = [point("fill-at", "fill", "confirmed", ["fill: store_value(total, n);"]),
                       point("copy-other", "copy", "plausible", ["copy: the length is never checked"]),
                       point("elsewhere", "other", "confirmed", ["other: something else entirely"], file="lib/b.c")]
        # Promoted by a reproduction from a signal, filed in a function of its
        # own and quoting the fix's line: no part of discovery's output.
        promoted = point("promoted", "helper", "confirmed", ["fill: store_value(total, n);"], sources=("reproduction",))
        with open(self.file("candidates.jsonl"), "w") as fh:
            fh.write("".join(json.dumps(p) + "\n" for p in self.points + [promoted]))
            # A line still being written.
            fh.write('{"id": "half", "function_name": "fi')
        self.inventory(["lib/a.c"])
        for name, value in (("api_roles.json", []), ("observations.json", {"kept": True}), ("run.json.tmp", {}),
                            ("semantics.json", {"tree_hash": "t"}), ("guidelines.json", {"tree_hash": "t"}), ("test_conventions.json", {"tree_hash": "t"})):
            write_json(self.file(name), value)
        ts.jsonl(self.file("functions.jsonl"), [{"id": "f-fill", "name": "fill", "file": "lib/a.c", "line_start": 1, "line_end": 8}])
        ts.jsonl(self.file("typedefs.jsonl"), [{"name": "count_t", "target": "unsigned long", "file": "lib/a.h", "line": 3}])
        ts.jsonl(self.file("clusters.jsonl"), [{"id": "k-old", "representative": "fill-at", "members": ["fill-at"]}])
        ts.jsonl(self.file("reproducers.jsonl"), [{"id": "r-old", "candidate": "fill-at", "cluster": "k-old", "expected_matched": True}])
        ts.jsonl(self.file("patches.jsonl"), [{"cluster": "k-old", "candidate": "fill-at", "diff": ""}])
        ts.jsonl(self.file("reports.jsonl"), [{"cluster": "k-old"}])
        with open(self.file("guidance.txt"), "w") as fh:
            fh.write("scan: a note for the base's run\n")
        cut = self.T + 100
        self.early = [self.artifact("the discovery prompt", cut - 50), self.artifact("the verifier's answer", cut)]
        self.late = self.artifact("a reproducer's source", cut + 10)
        ts.jsonl(self.file("events.jsonl"), [{"seq": 0, "scan": self.BASE, "layer": "discovery", "event": "layer_started"},
                                             {"seq": 1, "scan": self.BASE, "layer": "discovery", "event": "model_call", "tier": "strong", "model": "base-model"},
                                             {"seq": 2, "scan": self.BASE, "layer": "discovery", "event": "layer_finished"},
                                             {"seq": 3, "scan": self.BASE, "layer": "reproduction", "event": "layer_started"}])
        self.stages = [{"stage": "inventory", "started_at": self.T, "finished_at": self.T, "outcome": "Succeeded", "summary": "1 source file(s)", "agent_tasks": 0, "tokens": tokens(0)},
                       {"stage": "build", "started_at": self.T, "finished_at": self.T + 10, "outcome": "Succeeded", "summary": "validated (make, key 0123456789ab), image img", "agent_tasks": 1, "tokens": tokens(100)},
                       {"stage": "context", "started_at": self.T + 10, "finished_at": self.T + 20, "outcome": "Succeeded", "summary": "facts", "agent_tasks": 2, "tokens": tokens(1000)},
                       {"stage": "discovery", "started_at": self.T + 20, "finished_at": cut, "outcome": "Succeeded", "summary": "points", "agent_tasks": 3, "tokens": tokens(5000)}]
        self.later = [{"stage": "reproduction", "started_at": cut, "finished_at": cut + 3600, "outcome": "Succeeded", "summary": "1 cluster(s); " + VARIANTS,
                       "agent_tasks": 1, "tokens": tokens(2000)},
                      {"stage": "patch", "started_at": cut + 3600, "finished_at": cut + 3700, "outcome": "Succeeded", "summary": "", "agent_tasks": 1, "tokens": tokens(0)}]
        self.ran_after(self.later)
        os.makedirs(os.path.join(self.data, "profiles"))
        write_json(os.path.join(self.data, "profiles", "0123456789ab" + "cd" * 26 + ".json"),
                   {"key": {"name": "tree", "content_hash": "0123456789ab" + "cd" * 26}, "validated": True,
                    "sanitized_images": {"address+undefined": "img-address:0123456789ab"}, "image_coverage": {"address+undefined": True}})
        self.cfg = self.at("stage.toml")
        with open(self.cfg, "w") as fh:
            fh.write(CONFIG)

    def file(self, name):
        return os.path.join(self.base, name)

    def grow(self, files):
        """The set's tree with these files committed in it: the set's
        commit is the new one."""
        for name, text in files.items():
            with open(os.path.join(self.tree, name), "w") as fh:
                fh.write(text)
        ts.run("git", "-C", self.tree, "add", "-A")
        ts.run("git", "-C", self.tree, "commit", "-q", "-m", "more sources")
        sets = json.load(open(self.sets))
        sets["sets"][0]["commit"] = ts.run("git", "-C", self.tree, "rev-parse", "HEAD").strip()
        write_json(self.sets, sets)

    def inventory(self, sources):
        write_json(self.file("inventory.json"), {"sources": sources, "build_files": [], "evidence": [], "total_bytes": 300})

    def artifact(self, body, created_at):
        data = body.encode()
        ident = hashlib.sha256(data).hexdigest()
        with open(os.path.join(self.base, "artifacts", ident), "wb") as fh:
            fh.write(data)
        with open(self.file("artifacts.jsonl"), "a") as fh:
            fh.write(json.dumps({"id": ident, "kind": "model-prompt", "path": "scans/%s/artifacts/%s" % (self.BASE, ident), "created_by": "discovery",
                                 "bytes": len(data), "encoding": None, "created_at": created_at}, separators=(",", ":")) + "\n")
        return ident

    def ran_after(self, later, status="Completed", kind=None):
        """The base's run.json, with these stage records after its
        discovery and the scope it records (a scan of the set's files
        unless given)."""
        stages = self.stages + later
        total = {k: sum(s["tokens"][k] for s in stages) for k in ("calls", "prompt_tokens", "completion_tokens", "cached_tokens")}
        scope = {"root": self.tree, "kind": kind or {"Targeted": {"paths": ["lib/a.c"], "subsystem": None}}, "operator": "bench"}
        write_json(self.file("run.json"), {"id": self.BASE, "scope": scope, "status": status, "stages": stages, "tokens": total,
                                           "started_at": self.T, "finished_at": self.T + 3700})

    def plan(self, *extra, label="t", seed="credited", repeats=1, env=None, commit=True):
        """stagebench.py plan, as stagebench.sh calls it, with the stand-in
        scanner; then, as the shell does once its gate lets the run start,
        commit (unless told not to): the plan returned is the run's."""
        bins = self.stand_ins()
        out, pending = self.at("plan-%s.json" % label), self.at(".plan-%s.json.pending" % label)
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "stagebench.py"), "plan", "--base", self.base, "--set", "s", "--file", self.sets,
                            "--bin", bins["scanner"], "--config", self.cfg, "--repeats", str(repeats), "--label", label, "--seed", seed,
                            "--work", self.work, "--out", pending, *extra], capture_output=True, text=True, env=dict(os.environ, **(env or {})))
        if r.returncode != 0:
            return r, None
        if not commit:
            return r, json.load(open(pending))
        done = subprocess.run([sys.executable, "-I", os.path.join(HERE, "stagebench.py"), "commit", pending, out], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return subprocess.CompletedProcess(r.args, 0, r.stdout + done.stdout, r.stderr + done.stderr), json.load(open(out))

    def stand_ins(self):
        d = self.at("bin")
        os.makedirs(d, exist_ok=True)
        return {"scanner": executable(os.path.join(d, "ngnomes"), SCANNER), "check": executable(os.path.join(d, "upstream_check"), CHECK)}

    def stage(self, outcomes, *extra, label="t", silences=None, config=None, script=STAGEBENCH, unreviewed=True, scanner=None, env=None):
        """stagebench.sh with the stand-ins, each repeat's run given the next
        outcome. The checkout's own measurement code is not what these
        tests are about, so a run goes ahead on it (--unreviewed) unless
        told otherwise."""
        bins = self.stand_ins()
        listed = self.at("outcomes-%s.json" % label)
        write_json(listed, outcomes)
        r = subprocess.run(["sh", script, "--base", self.base, "--set", "s", "--file", self.sets, "--bin", scanner or bins["scanner"], "--check", bins["check"],
                            "--config", config or self.cfg, "--label", label, "--repeats", str(len(outcomes)), *(["--unreviewed"] if unreviewed else []),
                            *extra, self.work],
                           capture_output=True, text=True, env=dict(os.environ, STAND_IN_OUTCOMES=listed, STAND_IN_SILENCES=json.dumps(silences or {}), **(env or {})))
        return r

    def staged_plan(self, label):
        return json.load(open(os.path.join(self.work, "results", "%s.plan.json" % label)))

    def calls(self, label, i="1"):
        return read_lines(os.path.join(self.staged_plan(label)["repeats"][i]["dir"], "calls.jsonl"))

    def results(self, name):
        return os.path.join(self.work, "results", name)


class Clone(Base):
    def clone(self, new="22222222-2222-4222-8222-222222222222", replace=False, label="t"):
        unknown = stagebench.clone(self.base, self.data, new, label, 1, replace)
        return os.path.join(self.data, "scans", new), unknown

    def test_a_clone_holds_the_base_as_its_discovery_left_it(self):
        before = snapshot(self.base)
        dest, unknown = self.clone()
        # Discovery's records, as they are; what a later layer wrote, empty or left out.
        for name in ("functions.jsonl", "typedefs.jsonl", "inventory.json", "api_roles.json", "observations.json"):
            self.assertEqual(sha256(os.path.join(dest, name)), before[name], name)
        self.assertEqual(unknown, ["observations.json"], "a file the store is not known to write through discovery is named")
        for name in ("clusters.jsonl", "reproducers.jsonl", "patches.jsonl", "events.jsonl"):
            self.assertEqual(os.path.getsize(os.path.join(dest, name)), 0, name)
        for name in ("reports.jsonl", "semantics.json", "guidelines.json", "test_conventions.json", "guidance.txt", "run.json.tmp"):
            self.assertFalse(os.path.exists(os.path.join(dest, name)), name)
        # The candidates discovery left: no promoted one, no half-written line.
        self.assertEqual(read_lines(os.path.join(dest, "candidates.jsonl")), self.points)
        run = json.load(open(os.path.join(dest, "run.json")))
        self.assertEqual(run["id"], os.path.basename(dest))
        self.assertEqual(run["stages"], self.stages)
        self.assertEqual(run["status"], "Completed", "as a scan stopped after discovery")
        self.assertEqual(run["tokens"], {k: sum(s["tokens"][k] for s in self.stages) for k in ("calls", "prompt_tokens", "completion_tokens", "cached_tokens")})
        self.assertEqual(run["scope"]["root"], self.tree)
        # The artifacts made by the end of discovery, filed under the clone, linked to the base's files.
        index = read_lines(os.path.join(dest, "artifacts.jsonl"))
        self.assertEqual([a["id"] for a in index], self.early)
        self.assertTrue(all(a["path"] == "scans/%s/artifacts/%s" % (run["id"], a["id"]) for a in index))
        self.assertEqual(sorted(os.listdir(os.path.join(dest, "artifacts"))), sorted(self.early))
        for ident in self.early:
            self.assertEqual(os.stat(os.path.join(dest, "artifacts", ident)).st_ino, os.stat(os.path.join(self.base, "artifacts", ident)).st_ino)
        self.assertEqual(json.load(open(os.path.join(dest, "clone.json")))["base"], self.BASE)
        self.assertEqual(snapshot(self.base), before, "the base is only read")
        self.assertFalse([n for n in os.listdir(self.data) if n.startswith(".clone-")], "nothing is left beside the scans")

    def test_a_scan_that_exists_is_replaced_only_when_it_is_a_clone_of_the_base(self):
        dest, _ = self.clone()
        with self.assertRaises(manifest.Refused):
            self.clone()
        self.clone(replace=True)
        os.remove(os.path.join(dest, "clone.json"))
        with self.assertRaisesRegex(manifest.Refused, "exists"):
            self.clone(replace=True)
        with self.assertRaisesRegex(manifest.Refused, "its base's place"):
            self.clone(self.BASE)

    def test_a_base_whose_discovery_output_is_not_final_is_refused(self):
        failed = dict(self.stages[3], outcome={"Failed": "usage limit"})
        self.stages[3] = failed
        self.ran_after([])
        with self.assertRaisesRegex(manifest.Refused, "no discovery that succeeded"):
            self.clone()
        self.stages[3] = dict(failed, outcome="Succeeded")
        # Discovery ran again after a reproduction: what each wrote is mixed.
        self.ran_after([{"stage": "reproduction", "started_at": 0, "finished_at": 0, "outcome": "Succeeded", "summary": "", "agent_tasks": 0, "tokens": tokens(0)},
                        dict(self.stages[3])])
        with self.assertRaisesRegex(manifest.Refused, "again after its reproduction layer"):
            self.clone()
        # The context layer ran again after discovery: the facts and units a clone copies are not those discovery read.
        self.ran_after(self.later + [dict(self.stages[2], started_at=self.T + 9000, finished_at=self.T + 9100)])
        with self.assertRaisesRegex(manifest.Refused, "ran its context layer again after its discovery"):
            self.clone()
        self.ran_after(self.later)
        # Running, with discovery started again more than a megabyte of events ago.
        self.ran_after([], status="Running")
        ts.jsonl(self.file("events.jsonl"), [{"seq": 0, "layer": "discovery", "event": "layer_started"}] +
                 [{"seq": n, "layer": "discovery", "event": "agent_step", "text_preview": "x" * 200} for n in range(1, 6000)])
        with self.assertRaisesRegex(manifest.Refused, "running its discovery layer"):
            self.clone()
        with open(self.file("events.jsonl"), "a") as fh:
            fh.write(json.dumps({"layer": "discovery", "event": "layer_finished"}) + "\n" + json.dumps({"layer": "reproduction", "event": "layer_started"}) + "\n")
        # Its discovery output is final now, but it is being run: the repeats would share its images.
        with self.assertRaisesRegex(manifest.Refused, "the base, is being run"):
            self.clone()
        # Left Running by a process that died an hour and more ago.
        old = time.time() - 2 * stagebench.STALE_SECS
        os.utime(self.file("events.jsonl"), (old, old))
        self.clone()


@READS_CONFIGURATIONS
class Alone(Base):
    def test_no_repeat_starts_while_the_base_is_being_run(self):
        self.ran_after(self.later, status="Running")
        old = time.time() - 2 * stagebench.STALE_SECS
        os.utime(self.file("events.jsonl"), (old, old))
        # A resume of the base, as its command line names it.
        resume = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "--resume", self.BASE])
        self.addCleanup(lambda: (resume.kill(), resume.wait()))
        r, _ = self.plan()
        self.assertEqual(r.returncode, 2)
        self.assertIn("the base, is being run: the repeats share its build profile, sanitizer images", r.stderr)
        resume.kill()
        resume.wait()
        # No process names it, but its events are fresh: a scan started fresh names no id.
        os.utime(self.file("events.jsonl"))
        self.assertEqual(self.plan()[0].returncode, 2)
        # Left Running by a process that died.
        os.utime(self.file("events.jsonl"), (old, old))
        r, _ = self.plan()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_each_copy_of_the_suite_draws_its_own_base_and_is_not_stopped_by_another_s_resume(self):
        # Another copy of the suite, as another worktree runs it, with its stand-in resume of its base running.
        code = "import sys; sys.path.insert(0, %r); import test_stagebench; print(test_stagebench.Base.BASE)" % HERE
        other = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True).stdout.strip()
        self.assertNotEqual(other, self.BASE)
        resume = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "--resume", other])
        self.addCleanup(lambda: (resume.kill(), resume.wait()))
        self.assertTrue(stagebench.resumed_now(other))
        self.assertFalse(stagebench.resumed_now(self.BASE))
        # Our base, left Running by a process that died: nothing runs it.
        self.ran_after(self.later, status="Running")
        old = time.time() - 2 * stagebench.STALE_SECS
        os.utime(self.file("events.jsonl"), (old, old))
        r, _ = self.plan()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_no_repeat_starts_while_another_clone_of_the_base_is_being_run(self):
        other = os.path.join(self.data, "scans", "33333333-3333-4333-8333-333333333333")
        stagebench.clone(self.base, self.data, os.path.basename(other), "other", 1)
        run = json.load(open(os.path.join(other, "run.json")))
        write_json(os.path.join(other, "run.json"), dict(run, status="Running"))
        r, _ = self.plan()
        self.assertEqual(r.returncode, 2)
        self.assertIn("a clone of the base (label other), is being run", r.stderr)
        with self.assertRaisesRegex(manifest.Refused, "label other"):
            stagebench.clone(self.base, self.data, "44444444-4444-4444-8444-444444444444", "t", 1)
        # A run's own clones, run one after another by it, are not in the way of its next repeat.
        old = time.time() - 2 * stagebench.STALE_SECS
        os.utime(os.path.join(other, "events.jsonl"), (old, old))
        mine = os.path.join(self.data, "scans", "55555555-5555-4555-8555-555555555555")
        stagebench.clone(self.base, self.data, os.path.basename(mine), "t", 1)
        write_json(os.path.join(mine, "run.json"), dict(json.load(open(os.path.join(mine, "run.json"))), status="Running"))
        stagebench.clone(self.base, self.data, "66666666-6666-4666-8666-666666666666", "t", 2)

    def test_no_repeat_starts_while_another_scan_of_the_tree_is_being_run(self):
        # Not a clone: a scan of the same tree, as a setbench run of the base's set makes one.
        other = os.path.join(self.data, "scans", "77777777-7777-4777-8777-777777777777")
        os.makedirs(other)
        write_json(os.path.join(other, "run.json"), {"id": os.path.basename(other), "status": "Running", "scope": {"root": self.tree}, "stages": []})
        ts.jsonl(os.path.join(other, "events.jsonl"), [{"seq": 0, "event": "scan_started"}])
        r, _ = self.plan()
        self.assertEqual(r.returncode, 2)
        self.assertIn("scan %s, another scan of the base's tree, is being run" % os.path.basename(other), r.stderr)
        with self.assertRaisesRegex(manifest.Refused, "another scan of the base's tree"):
            stagebench.clone(self.base, self.data, "44444444-4444-4444-8444-444444444444", "t", 1)
        # A scan of another tree is not in the way.
        write_json(os.path.join(other, "run.json"), {"id": os.path.basename(other), "status": "Running", "scope": {"root": self.at("another")}, "stages": []})
        self.assertEqual(self.plan()[0].returncode, 0)

    def test_a_repeat_is_not_made_on_a_tree_that_changed_since_the_plan(self):
        r, p = self.plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.tree, "lib", "a.c"), "a") as fh:
            fh.write("/* made again by hand */\n")
        clone = subprocess.run([sys.executable, "-I", os.path.join(HERE, "stagebench.py"), "clone", self.at("plan-t.json"), "1"], capture_output=True, text=True)
        self.assertEqual(clone.returncode, 2)
        self.assertIn("differs from s's commit", clone.stderr)
        self.assertFalse(os.path.isdir(p["repeats"]["1"]["dir"]))

    def test_a_resume_is_told_from_a_command_line_that_only_mentions_the_scan(self):
        self.assertFalse(stagebench.resumed_now(self.BASE))
        named = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "--base", "/data/scans/" + self.BASE])
        self.addCleanup(lambda: (named.kill(), named.wait()))
        self.assertFalse(stagebench.resumed_now(self.BASE), "a staged run's own command line names its base")
        resume = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "--resume=" + self.BASE])
        self.addCleanup(lambda: (resume.kill(), resume.wait()))
        self.assertTrue(stagebench.resumed_now(self.BASE))


@READS_CONFIGURATIONS
class RunConfig(unittest.TestCase):
    def test_the_functions_go_into_the_reproduction_table_the_configuration_has(self):
        text = stagebench.run_config(CONFIG, "/data", ["copy", "fill"])
        self.assertEqual(text.count("[reproduction]"), 1, "a second table is refused by the loader")
        self.assertEqual(text.count("data_dir"), 1)
        cfg = manifest.tomllib.loads(text)
        self.assertEqual(cfg["data_dir"], "/data")
        self.assertEqual(cfg["reproduction"], {"model": "model-a", "only_functions": ["copy", "fill"], "max_iterations": 4})
        self.assertEqual(cfg["patch"], {"model": "model-a"})

    def test_a_configuration_without_the_table_gets_one(self):
        cfg = manifest.tomllib.loads(stagebench.run_config('[llm]\nprovider = "none"\n', "/data", ["fill"]))
        self.assertEqual((cfg["data_dir"], cfg["reproduction"]["only_functions"], cfg["llm"]), ("/data", ["fill"], {"provider": "none"}))

    def test_a_table_of_dotted_keys_gets_a_dotted_key_and_an_inline_table_is_refused(self):
        cfg = manifest.tomllib.loads(stagebench.run_config('reproduction.model = "m"\nreproduction.only_functions = ["old"]\n[llm]\nprovider = "none"\n', "/data", ["fill"]))
        self.assertEqual(cfg["reproduction"], {"model": "m", "only_functions": ["fill"]})
        with self.assertRaisesRegex(manifest.Refused, "inline table"):
            stagebench.run_config('reproduction = { model = "m" }\n', "/data", ["fill"])

    def test_a_line_inside_a_value_is_not_read_as_a_header(self):
        text = '[discovery]\nnote = """\n[reproduction]\n"""\n[reproduction]\nmodel = "m"\n'
        cfg = manifest.tomllib.loads(stagebench.run_config(text, "/data", ["fill"]))
        self.assertEqual(cfg["discovery"]["note"], "[reproduction]\n")
        self.assertEqual(cfg["reproduction"], {"model": "m", "only_functions": ["fill"]})


@READS_CONFIGURATIONS
class Plan(Base):
    def test_the_seed_is_read_from_the_scoreboard_of_discovery_s_output_alone(self):
        r, p = self.plan(seed="credited")
        self.assertEqual(r.returncode, 0, r.stderr)
        # The functions the fixes change and those of the points upheld at a
        # fix; not the function of a point a reproduction promoted.
        self.assertEqual(p["functions"], ["copy", "fill"])
        cfg = manifest.tomllib.loads(open(p["runcfg"]).read())
        self.assertEqual((cfg["data_dir"], cfg["reproduction"]["only_functions"]), (self.data, ["copy", "fill"]))
        r, p = self.plan(seed="at-fix", label="u")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(p["functions"], ["fill"])
        self.assertEqual((p["targets"], p["targets_option"]), (["lib/a.c"], '["lib/a.c"]'), "the scan keeps its files")
        self.assertEqual(p["kept"], 4)

    def test_the_cost_is_told_and_past_the_threshold_asks_for_yes(self):
        r, _ = self.plan(env={"NGNOMES_STAGE_CONFIRM_TOKENS": "1000"}, repeats=2)
        self.assertEqual(r.returncode, 2)
        # One cluster tried for 2,200 tokens; two to do (one of the base's, one upheld point in none).
        self.assertIn("1 cluster(s) tried for 0.0 M tokens", r.stdout)
        self.assertIn("about 2 cluster(s) a repeat (1 of the base's clusters, 1 upheld point(s) in none)", r.stdout)
        self.assertIn("pass --yes", r.stderr)
        self.assertIn("note: against an arm of as many, 2 repeat(s) cannot show a difference at compare.py's default level 0.05", r.stdout)
        self.assertFalse(os.path.exists(self.results("t.toml")), "nothing is written before every check has passed")
        self.assertEqual(os.listdir(os.path.join(self.data, "scans")), [self.BASE])
        r, p = self.plan("--yes", env={"NGNOMES_STAGE_CONFIRM_TOKENS": "1000"}, repeats=4)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(p["estimate"]["per_repeat_tokens"], 4400)
        self.assertNotIn("cannot show a difference", r.stdout, "four repeats an arm can")
        # A base that never reproduced gives no estimate, and that asks for --yes too.
        self.ran_after([])
        r, _ = self.plan(label="v")
        self.assertEqual(r.returncode, 2)
        self.assertIn("no estimate", r.stdout + r.stderr)

    def test_the_scan_s_token_cap_is_weighed_against_what_a_repeat_will_spend(self):
        # The base's discovery spent 3,660 fresh tokens, and a repeat is
        # estimated at 2,400 (two clusters at the base's 1,200 a cluster).
        def capped(n):
            with open(self.cfg, "w") as fh:
                fh.write(CONFIG + "[pipeline]\nmax_tokens_per_scan = %d\n" % n)

        capped(5000)
        r, _ = self.plan(label="c1")
        self.assertEqual(r.returncode, 2, "below the cost threshold, but the cap would stop the run")
        self.assertIn("warning: a repeat is estimated at", r.stdout)
        self.assertIn("the cap will likely stop the run, and a repeat it stops is not scored", r.stdout)
        self.assertIn("the cap will likely stop a repeat: pass --yes", r.stderr)
        r, p = self.plan("--yes", label="c1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(p["base_tokens"]["prompt_tokens"], 6100)
        # Spent by discovery alone: no repeat can run.
        capped(3000)
        r, _ = self.plan("--yes", label="c2")
        self.assertEqual(r.returncode, 2)
        self.assertIn("is spent by the base's discovery alone", r.stderr)
        capped(100000)
        r, _ = self.plan(label="c3")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("warning", r.stdout)

    def test_the_repeats_are_resumed_with_the_paths_the_base_s_discovery_was_given(self):
        # A later resume without --targeted rewrote the record as a scan of the whole tree.
        self.ran_after(self.later, kind="Full")
        r, p = self.plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(p["targets"], ["lib/a.c"])
        self.assertIn("resumed as a scan of lib/a.c (the set's files, which the base's inventory holds)", r.stdout)
        # A scan of the whole tree indeed: its inventory holds every source of the tree, more than the set's files.
        self.grow({"lib/b.c": "int b;\n"})
        self.inventory(["lib/a.c", "lib/b.c"])
        r, p = self.plan(label="whole")
        self.assertEqual((p["targets"], p["targets_option"]), ([], "[]"))
        self.assertIn("resumed as a scan of the whole tree", r.stdout)

    def test_a_resumed_scan_of_more_files_than_the_set_s_is_no_scan_of_the_whole_tree(self):
        # The set's tree holds three sources; the base was made of two of them (another set's files), and a
        # resume given no paths has written "the whole tree" over its record.
        self.grow({"lib/b.c": "int b;\n", "lib/c.c": "int c;\n"})
        self.inventory(["lib/a.c", "lib/b.c"])
        self.ran_after(self.later, kind="Full")
        r, _ = self.plan(label="two")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("the base was not made of set s's files: its inventory holds 1 other source(s) and not every source of the tree (lib/c.c), so it is no scan "
                      "of the whole tree, whatever its record says", r.stderr)
        # A scan of other paths, as its record names them: no base of this set either.
        self.ran_after(self.later, kind={"Targeted": {"paths": ["lib/a.c", "lib/b.c"], "subsystem": None}})
        r, _ = self.plan(label="named")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("the base was not made of set s's files: it was given lib/a.c, lib/b.c", r.stderr)
        # An inventory of sources the tree does not have was made of another tree.
        self.inventory(["lib/a.c", "lib/b.c", "lib/c.c", "lib/d.c"])
        self.ran_after(self.later, kind="Full")
        r, _ = self.plan(label="other")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("its inventory holds lib/d.c, which is no source of the tree at the set's commit", r.stderr)
        # A base whose inventory holds every source of the tree and no other is one of the whole tree, whatever scope it was given.
        self.inventory(["lib/a.c", "lib/b.c", "lib/c.c"])
        self.ran_after(self.later, kind={"Targeted": {"paths": ["lib"], "subsystem": None}})
        r, p = self.plan(label="whole")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(p["targets"], [])
        self.assertIn("resumed as a scan of the whole tree (none: the base's inventory holds every source of the tree", r.stdout)

    def test_a_scan_of_the_whole_tree_takes_its_sources_as_the_inventory_layer_walks_them(self):
        repo = ts.Repo(self.at("walked"))
        repo.commit({"src/a.c": "", "src/a.h.in": "", "src/b.hin": "", "src/c.txt.in": "", "include/x.HPP": "", "Makefile": "", ".hidden/h.c": "",
                     ".github/ci.c": "", "vendor/v.c": "", "src/.secret.c": "", "src/e.c": "", "src/g.c": "", "src/r.c": "", "gen/s.c": "",
                     ".gitignore": "vendor/\n", "src/.ignore": "r.c\n", ".ignore": "gen/\n"}, "a tree")
        # Tracked, and covered by the ignore rules (a .gitignore, a .ignore): the inventory's walk leaves them out all the same.
        repo.git("add", "-f", "vendor/v.c", "src/r.c", "gen/s.c")
        repo.git("commit", "-q", "-m", "vendored and generated files")
        # Covered by the checkout's exclude file and by the user's excludes file, neither of which the walk reads.
        os.makedirs(os.path.join(repo.path, ".git", "info"), exist_ok=True)
        with open(os.path.join(repo.path, ".git", "info", "exclude"), "a") as fh:
            fh.write("e.c\n")
        excludes = self.at("excludes")
        with open(excludes, "w") as fh:
            fh.write("g.c\n")
        repo.git("config", "core.excludesFile", excludes)
        self.assertEqual(repo.git("ls-files", "--cached", "--ignored", "--exclude-standard").split(), ["src/e.c", "src/g.c", "vendor/v.c"], "git's own rules cover them")
        self.assertEqual(stagebench.tree_sources(repo.path), [".github/ci.c", "include/x.HPP", "src/a.c", "src/a.h.in", "src/b.hin", "src/e.c", "src/g.c"])
        self.assertIsNone(stagebench.tree_sources(self.at("no-such-checkout")))

    def test_the_rules_above_the_checkout_s_root_leave_out_nothing(self):
        # The walk reads no ignore file above the checkout's root, and git reads none there either: a `p.c` rule
        # or a home directory's `*` beside the checkout leaves out none of its sources (inventory.rs,
        # the_rules_above_a_checkout_s_root_leave_out_nothing).
        for name, rules in ((".gitignore", "p.c\n*\n"), (".ignore", "k.c\n")):
            with open(self.at(name), "w") as fh:
                fh.write(rules)
        repo = ts.Repo(self.at("proj"))
        repo.commit({"src/p.c": "", "src/k.c": ""}, "a tree")
        self.assertEqual(stagebench.tree_sources(repo.path), ["src/k.c", "src/p.c"])

    def test_a_tree_in_a_subdirectory_of_a_checkout_keeps_the_checkout_s_rules_above_it(self):
        # The tree of inventory.rs's a_subdirectory_of_a_checkout_keeps_the_checkout_s_rules_above_it, tracked, and
        # the sources the walk takes from it: git reads each directory's file from the checkout's root down,
        # anchored rules from their own directory, a deeper rule before a shallower one, none above the root.
        with open(self.at(".gitignore"), "w") as fh:
            fh.write("a.c\n")
        repo = ts.Repo(self.at("repo"))
        repo.commit({".gitignore": "q.c\nr.c\nbuild/\n/lib/proj/src/anchored.c\n", "lib/.ignore": "x.c\n", "lib/proj/src/.gitignore": "!r.c\n",
                     "lib/proj/src/a.c": "", "lib/proj/src/r.c": "", "lib/proj/src/x.c": "", "anchored.c": "",
                     "lib/proj/src/q.c": "", "lib/proj/src/anchored.c": "", "lib/proj/build/b.c": ""}, "a tree")
        # Covered by the checkout's .gitignore files, and tracked all the same.
        repo.git("add", "-f", "lib/proj/src/q.c", "lib/proj/src/anchored.c", "lib/proj/build/b.c")
        repo.git("commit", "-q", "-m", "covered, and tracked all the same")
        self.assertEqual(repo.git("ls-files", "lib/proj").split(), ["lib/proj/build/b.c", "lib/proj/src/.gitignore", "lib/proj/src/a.c", "lib/proj/src/anchored.c",
                                                                    "lib/proj/src/q.c", "lib/proj/src/r.c", "lib/proj/src/x.c"])
        self.assertEqual(stagebench.tree_sources(os.path.join(repo.path, "lib", "proj")), ["src/a.c", "src/r.c"])
        self.assertEqual(stagebench.tree_sources(repo.path), ["anchored.c", "lib/proj/src/a.c", "lib/proj/src/r.c"])

    def test_the_extensions_and_the_walked_directories_are_the_inventory_s(self):
        def listed(path, name):
            text = open(os.path.join(HERE, "..", path)).read()
            body = text.split("const %s: &[&str] = &[" % name, 1)[1].split("];", 1)[0]
            return tuple(w.strip().strip('"') for w in body.split(",") if w.strip())
        self.assertEqual(stagebench.SOURCE_EXTENSIONS, listed("crates/ngnomes-core/src/scope.rs", "SOURCE_EXTENSIONS"))
        self.assertEqual(stagebench.HEADER_EXTENSIONS, listed("crates/ngnomes-core/src/scope.rs", "HEADER_EXTENSIONS"))
        self.assertEqual(stagebench.HIDDEN_WALKED, listed("crates/ngnomes-orchestrator/src/inventory.rs", "HIDDEN_ALLOWLIST"))
        # The ignore files it reads: a .gitignore and a .ignore in each directory from the checkout's root down, as
        # git reads them, none above where it starts, neither the exclude file nor the user's.
        walk = open(os.path.join(HERE, "..", "crates/ngnomes-orchestrator/src/inventory.rs")).read()
        for setting in (".git_ignore(true)", ".git_global(false)", ".git_exclude(false)", ".parents(false)", "walk(&root, &top, &mut take)"):
            self.assertIn(setting, walk)
        self.assertNotIn(".ignore(false)", walk)
        self.assertNotIn(".parents(true)", walk)
        self.assertEqual(stagebench.WALK_IGNORE_FILES, (".gitignore", ".ignore"))

    def test_a_base_made_of_other_files_than_the_set_s_is_refused(self):
        # A set of another sets file under the same id: the base's scan read other files.
        self.inventory(["lib/b.c", "lib/c.c"])
        self.ran_after(self.later, kind={"Targeted": {"paths": ["lib/b.c", "lib/c.c"], "subsystem": None}})
        r, _ = self.plan(label="other")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("the base was not made of set s's files: its inventory lacks lib/a.c", r.stderr)
        # A scan of the whole tree that did not read every file of the set is no base of it either.
        self.ran_after(self.later, kind="Full")
        r, _ = self.plan(label="whole")
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("its inventory lacks lib/a.c", r.stderr)

    def test_a_label_run_before_is_made_again_only_with_replace(self):
        r, p = self.plan()
        stagebench.clone(self.base, self.data, p["repeats"]["1"]["id"], "t", 1)
        r, _ = self.plan()
        self.assertEqual(r.returncode, 2)
        self.assertIn("was run before", r.stderr)
        r, _ = self.plan("--replace")
        self.assertEqual(r.returncode, 0, r.stderr)
        # An earlier run of three repeats, replaced by one of two: its third
        # would otherwise be read as one of the label's.
        results = os.path.join(self.work, "results")
        for i in (1, 2, 3):
            for ext in (".json", ".manifest.json", ".log"):
                with open(os.path.join(results, "t-%d%s" % (i, ext)), "w") as fh:
                    fh.write("{}")
        r, _ = self.plan(repeats=2)
        self.assertEqual(r.returncode, 2)
        self.assertIn(os.path.join(results, "t-3.json"), r.stderr)
        # A plan is pending until the gate lets the run start: nothing of the earlier run is touched.
        before = snapshot(results)
        r, pending = self.plan("--replace", repeats=2, commit=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual({k: v for k, v in snapshot(results).items() if not k.startswith(".")}, before)
        self.assertTrue(os.path.exists(pending["pending"]["runcfg"]))
        ts.run(sys.executable, "-I", os.path.join(HERE, "stagebench.py"), "discard", self.at(".plan-t.json.pending"))
        self.assertEqual(snapshot(results), before, "a discarded plan leaves nothing")
        r, _ = self.plan("--replace", repeats=2)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("removed: %s" % os.path.join(results, "t-3.json"), r.stdout)
        self.assertEqual(sorted(f for f in os.listdir(results) if f.startswith("t-")), ["t-1.json", "t-1.log", "t-1.manifest.json", "t-2.json", "t-2.log", "t-2.manifest.json"])

    def test_the_base_s_tree_must_be_its_set_s_commit_as_it_is(self):
        with open(os.path.join(self.tree, "lib/a.c"), "a") as fh:
            fh.write("/* changed */\n")
        r, _ = self.plan()
        self.assertEqual(r.returncode, 2)
        self.assertIn("differs from s's commit", r.stderr)
        ts.run("git", "-C", self.tree, "checkout", "-q", "--", "lib/a.c")
        ts.run("git", "-C", self.tree, "checkout", "-q", "--detach", self.fixes[0])
        r, _ = self.plan()
        self.assertIn("is not at s's commit", r.stderr)
        shutil.rmtree(self.tree)
        r, _ = self.plan()
        self.assertIn("tree %s is missing" % self.tree, r.stderr)

    def test_files_git_ignores_in_the_tree_are_a_change_too(self):
        # A configure run on the host: the sandbox copies these into every container.
        with open(os.path.join(self.tree, ".gitignore"), "w") as fh:
            fh.write("config.h\n.libs/\n")
        ts.run("git", "-C", self.tree, "add", ".gitignore")
        ts.run("git", "-C", self.tree, "commit", "-q", "-m", "ignore", "--allow-empty")
        self.repo.git("checkout", "-q", "-B", "ignored", ts.run("git", "-C", self.tree, "rev-parse", "HEAD").strip())
        commit = ts.run("git", "-C", self.tree, "rev-parse", "HEAD").strip()
        sets = json.load(open(self.sets))
        sets["sets"][0]["commit"] = commit
        write_json(self.sets, sets)
        self.assertEqual(self.plan(label="clean")[0].returncode, 0)
        with open(os.path.join(self.tree, "config.h"), "w") as fh:
            fh.write("#define HAVE_X 1\n")
        self.assertEqual(ts.run("git", "-C", self.tree, "status", "--porcelain"), "", "git status alone does not show it")
        r, _ = self.plan(label="dirty")
        self.assertEqual(r.returncode, 2)
        self.assertIn("differs from s's commit: !! config.h", r.stderr)
        self.assertTrue(manifest.tree_record(self.tree)["dirty"])
        # A data directory inside the tree is the scan's store, no change to it.
        os.remove(os.path.join(self.tree, "config.h"))
        os.makedirs(os.path.join(self.tree, ".ngnomes", "data", "scans"))
        with open(os.path.join(self.tree, ".ngnomes", "data", "scans", "x"), "w") as fh:
            fh.write("{}")
        self.assertFalse(manifest.tree_record(self.tree, os.path.join(self.tree, ".ngnomes", "data"))["dirty"])
        self.assertTrue(manifest.tree_record(self.tree)["dirty"])

    def test_the_cost_threshold_is_a_number_or_a_refusal(self):
        r, _ = self.plan(env={"NGNOMES_STAGE_CONFIRM_TOKENS": "5e6"})
        self.assertEqual(r.returncode, 2)
        self.assertIn("NGNOMES_STAGE_CONFIRM_TOKENS is a number of tokens, written in digits", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual([f for f in os.listdir(self.results("")) if not f.startswith("t")], [], "nothing is left aside")


# What the stand-in scanner writes in each repeat: the point at the fix of
# `in-fill` reproduced in one repeat out of two (the provider refused it in
# the other), `copy-other` in both.
CLUSTERS = [cluster("k-fill", "fill-at"), cluster("k-copy", "copy-other")]
TWO_REPEATS = [
    {"clusters": CLUSTERS, "tokens": 3000, "cached": 1000,
     "reproducers": [reproduced("r-fill", "fill-at", "k-fill"), reproduced("r-copy", "copy-other", "k-copy")],
     "artifacts": ["the discovery prompt", "a new prompt"]},
    {"clusters": CLUSTERS, "tokens": 5000,
     "reproducers": [record("r-fill", "fill-at", "k-fill", iterations=4,
                            notes="iteration 3 refused by the provider's safeguards; iteration 4 refused by the provider's safeguards"),
                     reproduced("r-copy", "copy-other", "k-copy")]},
]


@READS_CONFIGURATIONS
class Staged(Base):
    def test_each_repeat_is_a_scan_of_its_own_on_the_same_discovery_output(self):
        before = snapshot(self.base)
        silences = {"in-fill": ["fill-at"], "in-copy": ["copy-other"]}
        r = self.stage(TWO_REPEATS, label="a", silences=silences)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(snapshot(self.base), before, "the base is never written")
        p = self.staged_plan("a")
        rows = {}
        for i in ("1", "2"):
            rep = p["repeats"][i]
            self.assertEqual(rep["id"], str(uuid.uuid5(uuid.UUID(self.BASE), "a/" + i)))
            calls = read_lines(os.path.join(rep["dir"], "calls.jsonl"))
            self.assertEqual(len(calls), 1)
            argv = calls[0]["argv"]
            self.assertEqual(argv[:3], [self.tree, "--resume", rep["id"]])
            self.assertEqual([argv[n + 1] for n, x in enumerate(argv) if x == "--only"], ["reproduction"])
            self.assertEqual((argv[argv.index("--operator") + 1], targeted(argv)), ("bench", ["lib/a.c"]))
            self.assertIn('[reproduction]\nonly_functions = ["copy", "fill"]\nmodel = "model-a"', calls[0]["config"])
            rec = json.load(open(rep["record"]))
            rows[i] = {row["case"]: row for row in rec["rows"]}
            staged = rec["total"]["staged"]
            self.assertEqual((staged["base"], staged["layers"], staged["seed"], staged["clusters"], staged["complete"]), (self.BASE, ["reproduction"], "credited", 2, True))
            man = json.load(open(rep["manifest"]))
            self.assertEqual((man["base"]["id"], man["set"]["id"], man["tree"]["commit"], man["options"]),
                             (self.BASE, "s", self.commit, {"layers": "reproduction", "targets": '["lib/a.c"]'}))
            self.assertEqual(man["observed"]["models"], {"reproduction": {"main": ["model-a"]}})
            self.assertEqual(man["observed"]["images"]["address+undefined"]["tag"], "img-address:0123456789ab")
            self.assertEqual(man["observed"]["binaries_changed"], [])
            self.assertTrue(os.path.exists(rep["checked"]), "every completed repeat is checked against the fixes")
        # The staged layers' own tokens, and how each repeat's clusters ended.
        one, two = (json.load(open(p["repeats"][i]["record"]))["total"] for i in ("1", "2"))
        self.assertEqual((one["staged"]["tokens"], one["staged"]["fresh_tokens"], two["staged"]["tokens"]), (3000, 2000, 5000))
        # The record's own total counts the base's discovery, which it says.
        self.assertEqual((one["tokens"], one["staged"]["base_tokens"]["tokens"]), (6710 + 3000, 6710))
        self.assertEqual((one["staged"]["clusters_reproduced"], one["staged"]["clusters_refused"]), (2, 0))
        self.assertEqual((two["staged"]["clusters_reproduced"], two["staged"]["clusters_refused"], two["staged"]["clusters_tried"]), (1, 1, 2))
        self.assertEqual((rows["1"]["in-fill"]["stage"], rows["2"]["in-fill"]["stage"]), ("silenced", "at the fix"))
        self.assertEqual(rows["1"]["in-copy"]["stage"], "silenced", "a point in the fixed function, silenced by its fix")
        self.assertIn("== a: all repeats", r.stdout)
        self.assertIn("\n4 known defect(s): ", r.stdout)
        self.assertIn("the scoreboard's tokens count the base's discovery (0.0 M tokens, 0.0 M fresh) once in each repeat; the staged layers alone:", r.stdout)
        self.assertRegex(r.stdout, r"a-1\.json +0\.0 M tokens \(0\.0 M fresh\) in 1\.0 h; clusters: 2 to do, 2 tried, 2 reproduced, 0 refused")
        records = [p["repeats"][i]["record"] for i in ("1", "2")]
        self.assertIn("records: %s %s\n" % tuple(records), r.stdout)
        # A repeat's clone keeps the base's linked files as they were; its own artifact is its own.
        self.assertEqual(len(os.listdir(os.path.join(p["repeats"]["1"]["dir"], "artifacts"))), 3)

        # A second arm, one setting changed: compared only with that setting named.
        other = self.at("other.toml")
        with open(other, "w") as fh:
            fh.write(CONFIG.replace('[reproduction]\nmodel = "model-a"', '[reproduction]\nmodel = "model-b"'))
        self.assertEqual(self.stage(TWO_REPEATS, label="b", config=other, silences=silences).returncode, 0)
        arm = lambda label: [self.results("%s-%d.json" % (label, i)) for i in (1, 2)]
        out = io.StringIO()
        self.assertEqual(compare.compare(arm("a"), arm("b"), out=out, unreviewed=True), 2)
        self.assertIn("between the arms, outside the factors, config.reproduction.model: A model-a | B model-b", out.getvalue())
        out = io.StringIO()
        self.assertEqual(compare.compare(arm("a"), arm("b"), ["config.reproduction.model"], out=out, unreviewed=True), 0, out.getvalue())
        self.assertIn("factor config.reproduction.model: config.reproduction.model A model-a | B model-b", out.getvalue())
        self.assertIn("every record was checked", out.getvalue())
        self.assertRegex(out.getvalue(), r"in-fill +2/2 \| 2/2 +2/2 \| 2/2 +1/2 \| 1/2 +1/2 \| 1/2 +0/2 \| 0/2")
        self.assertEqual(snapshot(self.base), before)

    def test_a_base_whose_record_names_the_whole_tree_is_resumed_as_its_discovery_was_scanned(self):
        # As a resume without --targeted leaves a scan of the set's files.
        self.ran_after(self.later, kind="Full")
        r = self.stage(TWO_REPEATS[:1], label="full")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(targeted(self.calls("full")[0]["argv"]), ["lib/a.c"])
        self.assertTrue(os.path.exists(self.results("full-1.json")))
        # A scan of the whole tree indeed: the run is given no path, and it still runs.
        self.grow({"lib/b.c": "int b;\n"})
        self.inventory(["lib/a.c", "lib/b.c"])
        r = self.stage(TWO_REPEATS[:1], label="whole")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(targeted(self.calls("whole")[0]["argv"]), [])
        self.assertEqual(json.load(open(self.results("whole-1.manifest.json")))["options"]["targets"], "[]")

    def test_each_path_is_one_argument(self):
        # A set one of whose files holds a space, and a base made of its files.
        data = json.load(open(self.sets))
        data["sets"][0]["files"] = ["lib/a.c", "docs/a file.c"]
        write_json(self.sets, data)
        self.inventory(["lib/a.c", "docs/a file.c"])
        self.ran_after(self.later, kind={"Targeted": {"paths": ["lib/a.c", "docs/a file.c"], "subsystem": None}})
        r = self.stage(TWO_REPEATS[:1], label="spaced")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(targeted(self.calls("spaced")[0]["argv"]), ["lib/a.c", "docs/a file.c"])

    def test_a_repeat_that_left_a_cluster_untried_or_cut_short_is_not_scored(self):
        fill = reproduced("r-fill", "fill-at", "k-fill")
        r = self.stage([
            # `k-copy` has no record: its agent failed, or it was skipped.
            {"clusters": CLUSTERS, "reproducers": [fill]},
            {"clusters": CLUSTERS, "reproducers": [fill, record("r-copy", "copy-other", "k-copy", notes="model unavailable: overloaded; ")]},
            {"clusters": CLUSTERS, "reproducers": [fill, record("r-copy", "copy-other", "k-copy", notes="stopped: token budget exhausted: 30 of 20 fresh tokens used this scan; ")]},
            # The cluster's own cap ends an attempt the configuration bounds: a try like any other.
            {"clusters": CLUSTERS, "reproducers": [fill, record("r-copy", "copy-other", "k-copy", notes="stopped: cluster token cap reached (10 of 5 fresh tokens); ")]},
        ])
        self.assertIn("t-1: not scored, the run ended Completed, but of 2 cluster(s) to do, 1 not tried (failed, skipped for time or for want of a sanitizer image, cut short by the layer's deadline or stopped by the operator's cancel", r.stderr)
        self.assertIn("t-2: not scored, the run ended Completed, but of 2 cluster(s) to do, 1 cut short by the model (a resumed scan tries them again)", r.stderr)
        self.assertIn("t-3: not scored, the run ended Completed, but of 2 cluster(s) to do, 1 stopped by the scan's token budget", r.stderr)
        self.assertNotIn("t-4: not scored", r.stderr)
        self.assertEqual(r.returncode, 0)
        self.assertEqual([os.path.exists(self.results("t-%d.json" % i)) for i in (1, 2, 3, 4)], [False, False, False, True])
        # Beside the records to hand on, the repeats made and not scored, which a comparison counts.
        self.assertIn("\nmade and not scored: %s (compare.py counts each among the runs of the arm, and refuses the arm unless --partial)\n" % " ".join(
            self.results("t-%d.manifest.json" % i) for i in (1, 2, 3)), r.stdout)
        out = io.StringIO()
        self.assertEqual(compare.compare([self.results("t-4.json")], [self.results("t-4.json")], out=out), 2)
        self.assertIn("A: 3 of the 4 run(s) it made not compared (t-1.manifest.json not scored; t-2.manifest.json not scored; t-3.manifest.json not scored)",
                      out.getvalue())
        staged = json.load(open(self.results("t-4.json")))["total"]["staged"]
        self.assertEqual((staged["clusters_to_do"], staged["clusters_tried"], staged["clusters_reproduced"], staged["complete"]), (2, 2, 1, True))
        # A cluster beyond reproduction.max_clusters is not to do.
        one = self.at("one.toml")
        with open(one, "w") as fh:
            fh.write(CONFIG.replace("max_iterations = 4", "max_iterations = 4\nmax_clusters = 1"))
        r = self.stage([{"clusters": CLUSTERS, "reproducers": [fill]}], label="one", config=one)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        staged = json.load(open(self.results("one-1.json")))["total"]["staged"]
        self.assertEqual((staged["clusters_to_do"], staged["beyond_max_clusters"], staged["complete"]), (1, 1, True))
        # The layer took the second cluster the store lists: the one beyond the cap is the first, which has no record.
        r = self.stage([{"clusters": CLUSTERS, "reproducers": [reproduced("r-copy", "copy-other", "k-copy")]}], label="two", config=one)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        staged = json.load(open(self.results("two-1.json")))["total"]["staged"]
        self.assertEqual((staged["clusters_to_do"], staged["clusters_tried"], staged["complete"]), (1, 1, True))

    def test_a_cluster_the_layer_s_deadline_or_the_operator_stopped_is_not_tried(self):
        fill = reproduced("r-fill", "fill-at", "k-fill")
        r = self.stage([
            # Stopped at an iteration's start, before the first: no attempt.
            {"clusters": CLUSTERS, "reproducers": [fill, record("r-copy", "copy-other", "k-copy", iterations=0, notes="layer deadline reached; ")]},
            {"clusters": CLUSTERS, "reproducers": [fill, record("r-copy", "copy-other", "k-copy", iterations=2, notes="skipped by the operator; ")]},
        ], label="dl")
        for i in (1, 2):
            self.assertIn("dl-%d: not scored, the run ended Completed, but of 2 cluster(s) to do, 1 stopped by the layer's deadline or the operator" % i, r.stderr)
        self.assertFalse(os.path.exists(self.results("dl-1.json")))
        # A patch the agent validated and a stop kept from the judge: not accepted, and cut short.
        unreviewed = {"cluster": "k-fill", "candidate": "fill-at", "validation": dict(ACCEPTED, judge=None, judge_required=True), "diff": "", "interrupted": True}
        self.assertFalse(stagebench.accepted(unreviewed))
        self.assertTrue(stagebench.patch_cut_short(unreviewed))
        self.assertTrue(stagebench.patch_cut_short({"validation": {}, "notes": "layer deadline reached"}))
        self.assertFalse(stagebench.patch_cut_short({"validation": ACCEPTED, "interrupted": True}), "an accepted patch was not cut short")

    def test_with_the_patch_layer_both_layers_run(self):
        patches = [{"cluster": "k-fill", "candidate": "fill-at", "validation": ACCEPTED, "diff": ""},
                   {"cluster": "k-copy", "candidate": "copy-other", "validation": {}, "diff": "", "notes": "no patch passed its validation"}]
        cut = [patches[0], {"cluster": "k-copy", "candidate": "copy-other", "validation": {}, "diff": "", "interrupted": True}]
        r = self.stage([dict(TWO_REPEATS[0], patches=patches), dict(TWO_REPEATS[0], patches=cut)], "--with-patch", label="p")
        self.assertIn("p-2: not scored, the run ended Completed, but of 2 cluster(s) to patch, 1 cut short by the model, a token budget, the layer's deadline or the operator", r.stderr)
        p = self.staged_plan("p")
        rep = p["repeats"]["1"]
        argv = read_lines(os.path.join(rep["dir"], "calls.jsonl"))[0]["argv"]
        self.assertEqual([argv[n + 1] for n, x in enumerate(argv) if x == "--only"], ["reproduction", "patch"])
        self.assertEqual(json.load(open(rep["manifest"]))["options"]["layers"], "reproduction,patch")
        staged = json.load(open(rep["record"]))["total"]["staged"]
        self.assertEqual((staged["layers"], staged["clusters_to_patch"], staged["complete"]), (["reproduction", "patch"], 2, True))

    def test_a_repeat_that_did_not_complete_is_not_scored(self):
        r = self.stage([{"fail": "reproduction: usage limit still in force"}, {"summary": "skipped: 2 candidate(s) to reproduce but Layer 1 was disabled"}])
        self.assertIn("t-1: not scored, the run ended Failed: reproduction: usage limit still in force", r.stderr)
        self.assertIn("t-2: not scored, the run ended Completed, but reproduction skipped", r.stderr)
        self.assertNotEqual(r.returncode, 0, "no repeat was scored")
        results = os.path.join(self.work, "results")
        self.assertFalse([f for f in os.listdir(results) if f.startswith("t-") and f.endswith(".json") and not f.endswith(".manifest.json")])
        self.assertIn("observed", json.load(open(os.path.join(results, "t-1.manifest.json"))), "what the run used is kept all the same")

    def test_the_plan_is_read_whole_or_not_at_all(self):
        r, p = self.plan()
        out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "stagebench.py"), "field", self.at("plan-t.json"), "tree", "targets_option"],
                             capture_output=True, text=True).stdout
        self.assertEqual(out, "%s\n%s\n.\n" % (self.tree, '["lib/a.c"]'))
        helper = lambda *a: subprocess.run([sys.executable, "-I", os.path.join(HERE, "stagebench.py"), *a], capture_output=True, text=True).stdout
        # A list is read item by item, and whole: each item marked, then the end.
        self.assertEqual(helper("lines", self.at("plan-t.json"), "targets"), "+lib/a.c\n.\n")
        self.assertEqual(helper("records", self.at("plan-t.json")), ".\n", "nothing scored yet")
        write_json(self.at("plan-t.json"), dict(p, targets=[], targets_option="[]"))
        self.assertEqual(helper("lines", self.at("plan-t.json"), "targets"), ".\n")
        out = helper("field", self.at("plan-t.json"), "tree", "targets")
        self.assertEqual(out, "%s\n\n.\n" % self.tree, "an empty last value is a line of its own")
        self.assertEqual(helper("lines", self.at("plan-t.json"), "nothing"), "", "a list that is not there prints no end")
        write_json(self.at("plan-t.json"), dict(p, tree="one\ntwo"))
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "stagebench.py"), "field", self.at("plan-t.json"), "src", "tree"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (2, ""), "a value that is not one line prints nothing")


@READS_CONFIGURATIONS
class GuardedStage(Base):
    """stagebench.sh in a checkout of its own whose measured code was
    reviewed (as test_measured.py makes one for setbench.sh): a run starts
    on it as reviewed; on code changed since the review it is refused before
    the first repeat, or goes ahead with --unreviewed and says so; a repeat,
    a check or a score on code changed during the run is refused."""

    SCRIPTS = ("stagebench.sh", "stagebench.py", "manifest.py", "compare.py", "setscore.py", "casegen.py", "measured.py", "ledger.py")

    def setUp(self):
        super().setUp()
        self.root = self.at("root")
        files = {"scripts/" + n: open(os.path.join(HERE, n)).read() for n in self.SCRIPTS}
        # The sets file the run reads is a measured path, as bench/sets.json is.
        files["bench/sets.json"] = open(self.sets).read()
        files["bench/measured.json"] = json.dumps({"paths": ["bench/sets.json", "scripts/setscore.py", "scripts/stagebench.py", "scripts/stagebench.sh"]})
        self.head = ts.Repo(self.root).commit(files, "the bench")
        self.sets = os.path.join(self.root, "bench", "sets.json")
        r = subprocess.run([sys.executable, "-I", self.script("measured.py"), "mark", "--note", "read by a test"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # The upstream check, pinned at the reviewed commit (scripts/pin.sh).
        self.pin(self.head)

    def pin(self, commit, **fields):
        check = self.stand_ins()["check"]
        write_json(os.path.join(os.path.dirname(check), "pin.json"), dict({"name": "reviewed", "commit": commit, "dirty": False, "time": "t",
                                                                          "binaries": {"upstream_check": sha256(check)}}, **fields))

    def script(self, name):
        return os.path.join(self.root, "scripts", name)

    def guarded(self, outcomes, *extra, **kw):
        return self.stage(outcomes, *extra, script=self.script("stagebench.sh"), **kw)

    def said(self, label="t"):
        """What the guard said in the run, kept beside its records."""
        return "\n".join(json.load(open(self.results(label + ".measured")))["said"])

    def editing(self):
        """The stand-in scanner, changing the checkout's scoring code each
        time it runs a repeat (not when it prints its configuration)."""
        return executable(self.at("editing-scanner"), "#!/bin/sh\ncase \" $* \" in *\" --print-config \"*) ;; *) printf '# changed during the run\\n' >> '%s' ;; esac\n"
                          "exec '%s' \"$@\"\n" % (self.script("setscore.py"), self.stand_ins()["scanner"]))

    def test_a_staged_run_starts_on_measurement_code_as_reviewed(self):
        r = self.guarded(TWO_REPEATS[:1], unreviewed=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = r.stdout
        # After the plan's estimate, before the first repeat.
        self.assertLess(out.index("staged: t, 1 repeat(s)"), out.index("measurement code: as reviewed ("))
        self.assertLess(out.index("measurement code: as reviewed ("), out.index("== t, repeat 1 of 1"))
        end = out.rstrip().splitlines()[-3:]
        self.assertTrue(end[0].startswith("measurement code: as reviewed ("), out)
        # The check that decides `silenced`, held to the review by its pin.
        self.assertEqual(end[1], "measurement code: the upstream check %s (pin reviewed) was built at %s from the reviewed code" % (
            self.stand_ins()["check"], self.head[:10]))
        self.assertEqual(end[2], "measurement code: at the end of the run, as at its start")
        self.assertTrue(os.path.exists(self.results("t-1.json")))
        self.assertIn("measurement code: as reviewed", self.said())

    def test_a_staged_run_on_changed_measurement_code_is_refused_before_any_repeat_unless_told(self):
        with open(self.script("setscore.py"), "a") as fh:
            fh.write("# changed after the review\n")
        r = self.guarded(TWO_REPEATS[:1], unreviewed=False)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("  changed: scripts/setscore.py", r.stderr)
        self.assertIn("refusing to start a measured run", r.stderr)
        self.assertFalse(os.path.isdir(os.path.join(self.data, "scans", str(uuid.uuid5(uuid.UUID(self.BASE), "t/1")))), "no repeat was made")
        self.assertEqual(sorted(os.listdir(self.results(""))), [], "and nothing of the run is left: no plan, no configuration, no record of the gate")
        r = self.guarded(TWO_REPEATS[:1])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("  changed: scripts/setscore.py\n", r.stdout)
        self.assertIn("\nmeasurement code: UNREVIEWED, and this run goes ahead (--unreviewed)", r.stdout)
        self.assertTrue(os.path.exists(self.results("t-1.json")))
        self.assertTrue(r.stdout.rstrip().endswith("measurement code: at the end of the run, as at its start"), r.stdout[-300:])
        self.assertIn("UNREVIEWED", self.said())

    def test_a_refused_run_leaves_the_earlier_run_of_its_label_as_it_was(self):
        r = self.guarded(TWO_REPEATS + TWO_REPEATS[:1], unreviewed=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(os.path.exists(self.results("t-3.json")))
        before = snapshot(self.results(""))
        with open(self.script("setscore.py"), "a") as fh:
            fh.write("# changed after the review\n")
        r = self.guarded(TWO_REPEATS, "--replace", unreviewed=False)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("refusing to start a measured run", r.stderr)
        self.assertNotIn("removed:", r.stdout)
        self.assertEqual(snapshot(self.results("")), before, "its plan, configuration, record of the gate and three repeats as they were")

    def test_a_check_not_built_from_the_reviewed_code_is_not_as_reviewed(self):
        repo = ts.Repo.__new__(ts.Repo)
        repo.path, repo.clock = self.root, 1800000000
        with open(self.script("setscore.py"), "a") as fh:
            fh.write("# a change\n")
        other = repo.commit({}, "a change to the scoring")
        ts.run("git", "-C", self.root, "checkout", "-q", self.head, "--", "scripts/setscore.py")
        repo.commit({}, "the change taken back")
        self.assertTrue(ts.run(sys.executable, "-I", self.script("measured.py"), "status").startswith("measurement code: as reviewed ("))
        for pin, said in (({"commit": other}, "whose measured code is not the reviewed:\n  differs from the review: scripts/setscore.py"),
                          ({"commit": "0" * 40}, "which this repository does not hold"),
                          ({"commit": self.head, "dirty": True, "diff_sha256": "d", "changed": ["scripts/setscore.py"]},
                           "was built from a tree whose measured paths differed from its commit"),
                          ({"commit": self.head, "dirty": True, "diff_sha256": "d"}, "in files its pin does not name"),
                          ({"commit": self.head, "binaries": {"upstream_check": "not its hash"}}, "has no pin that lists it")):
            self.pin(**pin)
            r = self.guarded(TWO_REPEATS[:1], unreviewed=False, label="c")
            self.assertEqual(r.returncode, 2, pin)
            self.assertIn(said, r.stderr, pin)
            self.assertIn("refusing to start a measured run", r.stderr, pin)
        # Dirty only in a path the review does not hold: as reviewed.
        self.pin(self.head, dirty=True, diff_sha256="d", changed=["crates/other.rs"])
        r = self.guarded(TWO_REPEATS[:1], unreviewed=False, label="c")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("was built at %s from the reviewed code" % self.head[:10], r.stdout)
        # A check replaced during the run is the run's no longer.
        swap = executable(self.at("swapping-scanner"), "#!/bin/sh\ncase \" $* \" in *\" --print-config \"*) ;; *) printf '# rebuilt\\n' >> '%s' ;; esac\n"
                          "exec '%s' \"$@\"\n" % (self.stand_ins()["check"], self.stand_ins()["scanner"]))
        r = self.guarded(TWO_REPEATS[:1], unreviewed=False, label="d", scanner=swap)
        self.assertIn("  changed: the upstream check %s" % self.stand_ins()["check"], r.stderr)
        self.assertIn("refusing the upstream check of d-1", r.stderr)

    def test_a_record_carries_its_run_s_gate_verdict_and_a_comparison_reads_it(self):
        other = self.at("other.toml")
        with open(other, "w") as fh:
            fh.write(CONFIG.replace('[reproduction]\nmodel = "model-a"', '[reproduction]\nmodel = "model-b"'))
        compare_py = lambda *a: subprocess.run([sys.executable, "-I", self.script("compare.py"), "--factor", "config.reproduction.model", *a],
                                               capture_output=True, text=True)
        # Held: the gate let both arms start on reviewed code, their check pinned at the reviewed commit.
        for label, cfg in (("a", None), ("b", other)):
            self.assertEqual(self.guarded(TWO_REPEATS[:1], unreviewed=False, label=label, config=cfg).returncode, 0)
        total = json.load(open(self.results("a-1.json")))["total"]
        self.assertEqual((total["reviewed"], total["review"]["by"], total["review"]["check"]), (True, "gate", sha256(self.stand_ins()["check"])))
        r = compare_py(self.results("a-1.json"), "--", self.results("b-1.json"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # The check's pin taken away: the runs start only unreviewed, and their records say so.
        os.remove(os.path.join(os.path.dirname(self.stand_ins()["check"]), "pin.json"))
        for label, cfg in (("c", None), ("d", other)):
            r = self.guarded(TWO_REPEATS[:1], label=label, config=cfg)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("has no pin that lists it", r.stdout)
            self.assertIn("UNREVIEWED", self.said(label))
        total = json.load(open(self.results("c-1.json")))["total"]
        self.assertEqual((total["reviewed"], total["review"]["by"], total["review"]["unreviewed"]), (False, "gate", True))
        # The listed code is as reviewed, but the check its manifest names is not held: refused, unless told.
        r = compare_py(self.results("c-1.json"), "--", self.results("d-1.json"))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("A: %s is held to no review: the upstream check %s has no pin that lists it" % (self.results("c-1.json"), self.stand_ins()["check"]), r.stdout)
        r = compare_py("--unreviewed", self.results("c-1.json"), "--", self.results("d-1.json"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("measurement code: 2 record(s) held to no review", r.stdout)

    def test_a_sets_file_the_review_did_not_read_is_not_as_reviewed(self):
        outside = self.at("elsewhere", "sets.json")
        os.makedirs(os.path.dirname(outside))
        shutil.copy(self.sets, outside)
        # A copy of a listed path as reviewed is as reviewed.
        r = self.stage(TWO_REPEATS[:1], "--file", outside, script=self.script("stagebench.sh"), unreviewed=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("measurement code: %s, which the run reads, holds a listed path's contents as reviewed" % outside, r.stdout)
        # Another one is not.
        with open(outside) as fh:
            sets = json.load(fh)
        sets["sets"][0]["cases"][0]["places"][0]["changed"] = [5]
        write_json(outside, sets)
        r = self.stage(TWO_REPEATS[:1], "--file", outside, "--replace", script=self.script("stagebench.sh"), unreviewed=False)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("is not what the review read", r.stderr)

    def test_a_check_a_score_and_a_repeat_on_code_changed_during_the_run_are_refused(self):
        r = self.guarded(TWO_REPEATS, unreviewed=False, scanner=self.editing())
        p = self.staged_plan("t")
        # The first repeat ran, and changed the code: neither checked nor scored.
        self.assertEqual(len(read_lines(os.path.join(p["repeats"]["1"]["dir"], "calls.jsonl"))), 1)
        self.assertIn("measurement code: changed during the run, before the upstream check of t-1 (the run started on it at ", r.stderr)
        self.assertIn("  changed: scripts/setscore.py\nrefusing the upstream check of t-1: a run is read by the code it started on", r.stderr)
        self.assertFalse(os.path.exists(p["repeats"]["1"]["checked"]), "not checked")
        self.assertIn("refusing scoring t-1", r.stderr)
        self.assertIn("t-1: not scored; its scan is %s" % p["repeats"]["1"]["dir"], r.stderr)
        # The second is not made at all.
        self.assertIn("refusing repeat 2 of t", r.stderr)
        self.assertIn("t-2: not run", r.stderr)
        self.assertFalse(os.path.isdir(p["repeats"]["2"]["dir"]))
        self.assertFalse([f for f in os.listdir(self.results("")) if f.startswith("t-") and f.endswith(".json") and not f.endswith(".manifest.json")], "nothing scored")
        self.assertEqual(r.returncode, 1, "no repeat of t was scored")
        said = self.said()
        self.assertIn("refusing scoring t-1", said)
        self.assertIn("refusing repeat 2 of t", said)

    def test_a_run_started_unreviewed_goes_ahead_on_code_changed_during_it_and_says_so_under_the_scoreboard(self):
        r = self.guarded(TWO_REPEATS[:1], scanner=self.editing())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("the upstream check of t-1 goes ahead (--unreviewed): what it shows rests on code changed during the run", r.stderr)
        self.assertIn("scoring t-1 goes ahead (--unreviewed)", r.stderr)
        self.assertTrue(os.path.exists(self.results("t-1.json")))
        tail = r.stdout[r.stdout.index("== t: all repeats"):]
        self.assertIn("scoring t-1 goes ahead (--unreviewed)", tail)
        self.assertTrue(tail.rstrip().endswith("measurement code: at the end of the run, changed since its start:\n  changed: scripts/setscore.py"), tail)


# --- compare.py on records made here


def scored(stages, upheld=5, at_known=2, tokens=10_000_000, checked=True, staged=None, status="Completed", refused=None, held=(), measured="d1",
           reviewed=True, unchecked=(), found=None, review="gate", window=3, by_discovery=None, check_binary="cccc", nothing=False):
    """A scored record whose defects reached the stages given, in order, as
    setscore.py writes one for a staged repeat: checked against the fixes
    (the check spoke for every defect but those `unchecked` names, by
    position), complete, scored by measurement code `measured` with the
    window `window`, and held to the review by its run's gate (`reviewed`
    its verdict; `review` "status" for a record scored without a gate,
    None for one scored before records said). `staged` False writes a
    record of no staged run. With `refused`, the scoreboard's counts of
    refusals: the refused clusters, and on each row the points at the fix
    in one (1 for the defects `held` names, by position); without it, a
    record scored before the scoreboard counted them. `found`: the points
    found by execution; `by_discovery`: what discovery upheld at no fix;
    `check_binary`: the hash of the binary that wrote the check record it
    read (MANIFEST's check), None for a record that names none. `nothing`:
    its reproduction left no reproducer the check can run (setscore's
    "nothing to check": every defect spoken for, none silenced, and no
    binary named)."""
    rows = []
    for n, stage in enumerate(stages):
        rows.append({"case": "case-%d" % n, "stage": stage, "at_fix": [{"id": "p%d" % n}] if stage in ("at the fix", "reproduced", "silenced", "patched") else [],
                     "reproduced": int(stage in ("reproduced", "silenced", "patched")), "silenced": int(stage in ("silenced", "patched")), "patched": int(stage == "patched"),
                     "still_fires": 0 if checked and n not in unchecked else None})
        if refused is not None:
            rows[-1]["refused"] = int(n in held)
    total = {"status": status, "upheld": upheld, "upheld_at_a_known_fix": at_known, "tokens": tokens, "fresh_tokens": tokens // 2,
             "reproducers_firing_again": 0 if checked else None, "check": ("nothing to check" if nothing else "run") if checked else None, "measured": measured,
             "reviewed": reviewed, "window": window,
             "check_binary": {"path": "/pins/one/upstream_check", "sha256": check_binary, "pin": "unpinned"} if checked and not nothing else None}
    if review:
        total["review"] = {"by": review}
    if by_discovery is not None:
        total["upheld_at_no_fix_by_discovery"] = by_discovery
    if staged is None:
        staged = {"tokens": tokens, "fresh_tokens": tokens // 2, "complete": True}
    if staged:
        total["staged"] = staged
    if refused is not None:
        total["refused_clusters"] = refused
    if found is not None:
        total["found_by_execution"] = found
    return {"total": total, "rows": rows}


MANIFEST = {
    "manifest": 1, "label": "x", "made_at": "2026-11-23T00:00:00Z",
    "binaries": {"ngnomes": {"path": "/pins/one/ngnomes", "sha256": "aaaa", "pin": {"name": "one", "commit": "c1", "dirty": False, "time": "t", "binaries": {"ngnomes": "aaaa"}}},
                 "upstream_check": {"path": "/pins/one/upstream_check", "sha256": "cccc", "pin": "unpinned"}},
    "config": {"data_dir": "/w/data", "llm": {"provider": "claude-code"}, "reproduction": {"model": "m1", "max_iterations": 6}},
    "config_text": "the text", "config_sha256": "t1",
    "config_files": {"user": {"path": "/u", "sha256": "u1"}, "tree": {"path": "/t", "sha256": None}, "given": {"path": "/g", "sha256": "g1"}},
    "models": {"reproduction": {"main": "m1"}}, "options": {"layers": "reproduction"},
    "set": {"id": "s", "commit": "c", "sha256": "e1", "file": {"path": "/sets.json", "sha256": "f1"}},
    "tree": {"path": "/tree", "commit": "c", "dirty": False}, "base": {"id": "b", "path": "/b", "candidates_sha256": "k1", "candidates": 3, "stages_sha256": "s1"},
    "measurement": "d1", "host": {"docker": "27.1", "claude": "2.0"},
    "observed": {"scan": "x", "path": "/x", "observed_at": "t", "layers": ["discovery", "reproduction"], "models": {"reproduction": {"main": ["m1"]}},
                 "profile": "p1", "images": {"address+undefined": {"tag": "img", "id": "sha256:1", "coverage": True}},
                 "patch_inputs": {}, "measurement": "d1", "binaries_changed": []},
}


def changed(template, **paths):
    """A copy of a manifest with the fields given set, a path's parts
    joined by `__` (None removes the field)."""
    out = json.loads(json.dumps(template))
    for path, value in paths.items():
        keys = path.split("__")
        node = out
        for k in keys[:-1]:
            node = node.setdefault(k, {})
        if value is None:
            node.pop(keys[-1], None)
        else:
            node[keys[-1]] = value
    return out


class Compare(ts.Scratch):
    def arm(self, name, records, manifests):
        """Records with their manifests, each of a scan of its own."""
        paths = []
        for n, (rec, man) in enumerate(zip(records, manifests)):
            path = self.at("%s-%d.json" % (name, n))
            rec = json.loads(json.dumps(rec))
            rec["total"]["scan"] = "%s-%d" % (name, n)
            write_json(path, rec)
            if man is not None:
                man = json.loads(json.dumps(man))
                if isinstance(man.get("observed"), dict):
                    man["observed"]["scan"] = rec["total"]["scan"]
                write_json(compare.manifest_of(path), man)
            paths.append(path)
        return paths

    def compared(self, a, b, factors=(), allow_host=False, level=compare.LEVEL):
        out = io.StringIO()
        status = compare.compare(a, b, factors, allow_host, out=out, level=level)
        return status, out.getvalue()

    def line(self, text, metric):
        return next(l for l in text.splitlines() if l.startswith(metric))

    def test_ranges_that_meet_show_no_difference(self):
        a = self.arm("a", [scored(["silenced", "at the fix"]), scored(["silenced", "silenced"])], [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced", "silenced"]), scored(["silenced", "silenced"])], [MANIFEST] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertTrue(self.line(text, "silenced by its fix").endswith("no difference shown (p = 1.000; these values in 2 and 2 records cannot show less than 1.000)"), text)
        self.assertIn("no factor named", text)
        self.assertIn("with 2 and 2 record(s) p is never below 0.333, so none can be shown", text)

    def test_a_difference_is_shown_only_where_the_permutation_test_puts_p_at_the_level_or_below(self):
        low, high = scored(["at the fix"] * 3), scored(["silenced"] * 3)
        some = scored(["silenced"] + ["at the fix"] * 2)
        # Four records an arm, every one of B's above every one of A's: p = 2/70.
        a = self.arm("a", [low, some, low, low], [MANIFEST] * 4)
        b = self.arm("b", [high, scored(["silenced"] * 2 + ["at the fix"]), high, scored(["silenced"] * 2 + ["patched"])], [MANIFEST] * 4)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "silenced by its fix"), r"0\.2 \[0–1\] +2\.8 \[2–3\] +B better \(p = 0\.029\)$")
        # Fewer tokens for each defect silenced: better too, though most of A's records reached none.
        self.assertTrue(self.line(text, "M tokens per defect reached").endswith("B better (p = 0.029)"), text)
        self.assertRegex(text, r"case-0 +4/4 \| 4/4 +4/4 \| 4/4 +1/4 \| 4/4 +1/4 \| 4/4 +0/4 \| 0/4")
        self.assertIn("the headline is `silenced by its fix`", text)
        # Three an arm, as far apart: p = 2/20, which the default level does not admit.
        a, b = self.arm("c", [low, some, low], [MANIFEST] * 3), self.arm("d", [high] * 3, [MANIFEST] * 3)
        _, text = self.compared(a, b)
        self.assertTrue(self.line(text, "silenced by its fix").endswith("no difference shown (p = 0.100; these values in 3 and 3 records cannot show less than 0.100)"), text)
        _, text = self.compared(a, b, level=0.1)
        self.assertTrue(self.line(text, "silenced by its fix").endswith("B better (p = 0.100)"), text)

    def test_by_chance_a_difference_is_shown_no_more_often_than_the_level(self):
        # Both arms drawn alike: a continuous measure and a count of 18 defects, each found one time in five.
        rng = random.Random(7)
        draws = {"continuous": lambda: rng.gauss(10, 3), "a count": lambda: sum(rng.random() < 0.2 for _ in range(18))}
        for na, nb in ((4, 4), (5, 5), (3, 5)):
            for kind, draw in draws.items():
                shown = sum(1 for _ in range(1500) if not compare.verdict([draw() for _ in range(na)], [draw() for _ in range(nb)], True).startswith("no difference"))
                self.assertLessEqual(shown / 1500, compare.LEVEL + 0.012, (na, nb, kind))
        for _ in range(300):
            self.assertTrue(compare.verdict([rng.random() for _ in range(3)], [rng.random() for _ in range(3)], True).startswith("no difference"))
        self.assertEqual(compare.permutation_p([1, 2, 3, 4], [5, 6, 7, 8]), (2 / 70, True, True))
        self.assertEqual(compare.permutation_p([3, 3], [3, 3])[0], 1.0, "nothing to tell apart")
        self.assertEqual(compare.ranks([2, float("inf"), 2, 1]), [2.5, 4.0, 2.5, 1.0])

    def test_one_record_an_arm_shows_nothing_about_spread(self):
        a = self.arm("a", [scored(["at the fix"] * 3)], [MANIFEST])
        b = self.arm("b", [scored(["silenced"] * 3)], [MANIFEST])
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertTrue(self.line(text, "silenced by its fix").endswith("no difference shown (one record in each arm: no spread)"), text)
        self.assertIn("one record in each arm shows nothing about spread", text)
        b = self.arm("c", [scored(["silenced"] * 3)] * 2, [MANIFEST] * 2)
        _, text = self.compared(a, b)
        self.assertTrue(self.line(text, "silenced by its fix").endswith("(one record in A: no spread)"), text)

    def test_a_record_given_twice_or_of_one_scan_is_refused(self):
        a = self.arm("a", [scored(["silenced"])], [MANIFEST])
        b = self.arm("b", [scored(["at the fix"])] * 2, [MANIFEST] * 2)
        status, text = self.compared(a + a, b)
        self.assertEqual(status, 2)
        self.assertIn("A: %s is given twice (also in A)" % a[0], text)
        # A copy of a record, with its manifest: the same scan under another name.
        copy = self.at("copy.json")
        shutil.copy(a[0], copy)
        shutil.copy(compare.manifest_of(a[0]), compare.manifest_of(copy))
        status, text = self.compared(a + [copy], b)
        self.assertEqual(status, 2)
        self.assertIn("are records of one scan, a-0", text)
        # A manifest beside a record of another scan.
        stray = self.at("stray.json")
        shutil.copy(b[0], stray)
        shutil.copy(compare.manifest_of(b[1]), compare.manifest_of(stray))
        status, text = self.compared(a, [stray, b[1]])
        self.assertEqual(status, 2)
        self.assertIn("the manifest beside %s is of scan b-1, the record of scan b-0" % stray, text)

    def test_what_lies_beside_a_record_is_left_out_by_name(self):
        # As `results/RUN-*.json` gives a setbench run's records: manifests and run reports among them.
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        report = self.at("a-0.report.json")
        write_json(report, {"scan": "a-0"})
        status, text = self.compared(a + [compare.manifest_of(a[0]), report], b)
        self.assertEqual(status, 0, text)
        self.assertIn("left out of A: %s (a manifest, read beside its record)" % compare.manifest_of(a[0]), text)
        self.assertIn("left out of A: %s (a run report, read beside its record)" % report, text)
        self.assertIn("A: 2 record(s)", text)

    def test_a_manifest_whose_run_changed_what_it_names_is_refused(self):
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST, changed(MANIFEST, observed__binaries_changed=["ngnomes"])])
        b = self.arm("b", [scored(["silenced"])] * 2, [MANIFEST, changed(MANIFEST, observed__measurement="d2")])
        status, text = self.compared(a, b)
        self.assertEqual(status, 2)
        self.assertIn("A: ngnomes changed during the run of %s" % a[1], text)
        self.assertIn("B: the measurement code changed between the start of %s and its scoring (d1 | d2)" % b[1], text)
        # A staged run that left clusters untried is no measurement.
        partial = scored(["silenced"], staged={"tokens": 1, "fresh_tokens": 1, "complete": False, "incomplete": "of 2 cluster(s) to do, 1 not tried"})
        c = self.arm("c", [partial, scored(["silenced"])], [MANIFEST] * 2)
        status, text = self.compared(c, self.arm("d", [scored(["silenced"])] * 2, [MANIFEST] * 2))
        self.assertEqual(status, 2)
        self.assertIn("is of a run that left clusters untried or cut short (of 2 cluster(s) to do, 1 not tried)", text)

    def test_a_factor_named_may_differ_and_a_field_outside_it_may_not(self):
        two = changed(MANIFEST, binaries__ngnomes__sha256="bbbb", binaries__ngnomes__pin=dict(MANIFEST["binaries"]["ngnomes"]["pin"], name="two", commit="c2", binaries={"ngnomes": "bbbb"}))
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [two] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 2)
        self.assertIn("between the arms, outside the factors, binaries.ngnomes.sha256: A aaaa | B bbbb", text)
        status, text = self.compared(a, b, ["binaries.ngnomes.sha256"])
        self.assertEqual(status, 0, text)
        # The pin's own fields follow the binary it speaks for.
        self.assertIn("factor binaries.ngnomes.sha256: binaries.ngnomes.sha256 A aaaa | B bbbb", text)
        # The binary and a setting of the file given at once: the setting is named.
        b = self.arm("c", [scored(["silenced"])] * 2, [changed(two, config__reproduction__max_iterations=8, config_files__given__sha256="g2")] * 2)
        status, text = self.compared(a, b, ["binaries.ngnomes.sha256"])
        self.assertEqual(status, 2)
        self.assertIn("config.reproduction.max_iterations: A 6 | B 8", text)
        self.assertNotIn("binaries.ngnomes", text)

    def test_the_upstream_check_is_measurement_code_that_the_scanner_s_factor_does_not_cover(self):
        # Each arm checked with its own pin's check: `binaries` covers the scanner only.
        two = changed(MANIFEST, binaries__ngnomes__sha256="bbbb", binaries__upstream_check__sha256="dddd", binaries__ngnomes__pin="unpinned")
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"], check_binary="dddd")] * 2, [two] * 2)
        status, text = self.compared(a, b, ["binaries"])
        self.assertEqual(status, 2)
        self.assertIn("between the arms, outside the factors, binaries.upstream_check.sha256: A cccc | B dddd", text)
        status, text = self.compared(a, b, ["binaries", "binaries.upstream_check"])
        self.assertEqual(status, 0, text)
        self.assertIn("factor binaries: binaries.ngnomes.pin A", text)
        # One check for both arms, as a comparison of two scanners is made.
        b = self.arm("c", [scored(["silenced"])] * 2, [changed(two, binaries__upstream_check__sha256="cccc")] * 2)
        status, text = self.compared(a, b, ["binaries.ngnomes"])
        self.assertEqual(status, 0, text)
        # The scoring code itself, by its digest: only when named.
        b = self.arm("d", [scored(["silenced"], measured="d2")] * 2, [changed(MANIFEST, measurement="d2", observed__measurement="d2")] * 2)
        self.assertEqual(self.compared(a, b)[0], 2)
        status, text = self.compared(a, b, ["measurement"])
        self.assertEqual(status, 0, text)
        _, text = self.compared(a, self.arm("e", [scored(["silenced"])] * 2, [MANIFEST] * 2), ["binaries.upstream_check"])
        self.assertIn("factor binaries.upstream_check: the arms do not differ in it", text)

    def test_a_record_is_held_to_the_check_binary_that_wrote_its_check_record(self):
        # The check record a record was scored with names the binary that
        # wrote it: that must be the check its manifest names.
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        self.assertEqual(self.compared(a, b)[0], 0)
        other = self.arm("c", [scored(["silenced"], check_binary="eeee"), scored(["silenced"])], [MANIFEST] * 2)
        status, text = self.compared(other, b)
        self.assertEqual(status, 2)
        self.assertIn("%s was checked by another binary (eeee) than its manifest names (cccc): run the check its manifest names "
                      "(/pins/one/upstream_check) on its scan and score it again with --checked" % other[0], text)
        # A check record that names no binary was written before the check named itself.
        unnamed = self.arm("d", [scored(["silenced"], check_binary=None), scored(["silenced"])], [MANIFEST] * 2)
        status, text = self.compared(unnamed, b)
        self.assertEqual(status, 2)
        self.assertIn("A: the check record %s was scored with names no binary" % unnamed[0], text)
        # A record checked with no check named in its manifest.
        bare = self.arm("e", [scored(["silenced"])] * 2, [changed(MANIFEST, binaries__upstream_check=None)] * 2)
        status, text = self.compared(bare, b)
        self.assertEqual(status, 2)
        self.assertIn("was checked against the fixes, and its manifest names no upstream check", text)

    def test_a_record_whose_reproduction_left_nothing_to_check_is_compared(self):
        # Its reproduction matched no reproducer the check can run: it read
        # no check's findings, and names no binary that wrote them.
        nothing = scored(["at the fix", "at the fix"], nothing=True)
        self.assertEqual((nothing["total"]["check"], nothing["total"]["check_binary"]), ("nothing to check", None))
        checked_arm = self.arm("b", [scored(["silenced", "at the fix"])] * 2, [MANIFEST] * 2)
        status, text = self.compared(self.arm("a", [nothing] * 2, [MANIFEST] * 2), checked_arm)
        self.assertEqual(status, 0, text)
        self.assertIn("its fix silenced a reproducer of it: every record was checked", text)
        self.assertRegex(self.line(text, "silenced by its fix"), r"0 \[0–0\] +1 \[1–1\]")
        # Nor does it need a check named in its manifest.
        bare = changed(MANIFEST, binaries__upstream_check=None)
        status, text = self.compared(self.arm("c", [nothing] * 2, [bare] * 2), self.arm("d", [nothing] * 2, [bare] * 2))
        self.assertEqual(status, 0, text)
        # A scan through reproduction, no staged run, likewise.
        scan = changed(MANIFEST, base=None)
        whole = dict(scored(["at the fix"], nothing=True, staged=False))
        whole["total"] = dict(whole["total"], reproduction={"complete": True})
        status, text = self.compared(self.arm("e", [whole] * 2, [scan] * 2), self.arm("f", [whole] * 2, [scan] * 2))
        self.assertEqual(status, 0, text)
        # One whose reproducers the check could run and did not is refused still.
        status, text = self.compared(self.arm("g", [nothing, scored(["at the fix"], checked=False)], [MANIFEST] * 2), checked_arm)
        self.assertEqual(status, 2)
        self.assertIn("were not run with the fixes in (check: none)", text)
        self.assertNotIn("names no binary", text)

    def test_the_scanner_s_own_defaults_follow_it_only_where_the_files_are_the_same(self):
        two = changed(MANIFEST, binaries__ngnomes__sha256="bbbb", config__reproduction__retry_refused=False, config_text="the new text", config_sha256="t2")
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [two] * 2)
        status, text = self.compared(a, b, ["binaries"])
        self.assertEqual(status, 0, text)
        edited = changed(two, config_files__user__sha256="u2")
        b = self.arm("c", [scored(["silenced"])] * 2, [edited] * 2)
        status, text = self.compared(a, b, ["binaries"])
        self.assertEqual(status, 2)
        self.assertIn("config.reproduction.retry_refused: A absent | B false", text)
        self.assertNotIn("config_files", text, "the files are not weighed themselves")

    def test_a_model_follows_the_setting_it_is_read_from(self):
        other = changed(MANIFEST, config__reproduction__model="m2", models__reproduction__main="m2", config_sha256="t2",
                        observed__models={"reproduction": {"main": ["m2"]}})
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [other] * 2)
        status, text = self.compared(a, b, ["config.reproduction.model"])
        self.assertEqual(status, 0, text)
        # The same name answered by another model: no setting says why.
        drift = changed(MANIFEST, observed__models={"reproduction": {"main": ["m1-newer"]}})
        b = self.arm("c", [scored(["silenced"])] * 2, [drift] * 2)
        status, text = self.compared(a, b, ["config.reproduction.model"])
        self.assertEqual(status, 2)
        self.assertIn("observed.models.reproduction.main", text)
        # A tier one run called and another did not is no difference.
        more = changed(MANIFEST, observed__models={"reproduction": {"main": ["m1"], "strong": ["m1"]}})
        b = self.arm("d", [scored(["silenced"])] * 2, [more] * 2)
        self.assertEqual(self.compared(a, b)[0], 0)

    def test_the_fuzzing_image_an_arm_without_fuzzing_lacks_is_no_difference_and_two_in_one_arm_are(self):
        fuzzed = {"tag": "ngnomes/tree-fuzz:0123456789ab", "id": "sha256:f1", "coverage": None,
                  "toolchain": {"checks": ["bool", "null"], "left_out": ["pointer-overflow"], "symbolizer": "/usr/bin/llvm-symbolizer"}}
        on = changed(MANIFEST, config__reproduction__fuzz={"enabled": True}, config_sha256="t2", observed__images__fuzz=fuzzed)
        off = changed(MANIFEST, config__reproduction__fuzz={"enabled": False})
        a = self.arm("a", [scored(["silenced"])] * 2, [off] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [on] * 2)
        status, text = self.compared(a, b, ["config.reproduction.fuzz.enabled"])
        self.assertEqual(status, 0, text)
        # Repeats whose campaigns ran in other images, or with another toolchain, are no one arm.
        for field, value in (("id", "sha256:f2"), ("toolchain", dict(fuzzed["toolchain"], left_out=[]))):
            b = self.arm("b-" + field, [scored(["silenced"])] * 2, [on, changed(on, **{"observed__images__fuzz__" + field: value})])
            status, text = self.compared(a, b, ["config.reproduction.fuzz.enabled"])
            self.assertEqual(status, 2, text)
            self.assertIn("within B, observed.images.fuzz.%s" % field, text)

    def test_manifests_of_one_arm_must_agree(self):
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST, changed(MANIFEST, config__reproduction__max_iterations=8)])
        b = self.arm("b", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        status, text = self.compared(a, b, ["config.reproduction.max_iterations"])
        self.assertEqual(status, 2)
        self.assertIn("within A, config.reproduction.max_iterations: 6 | 8", text)

    def test_a_record_without_an_observed_manifest_is_refused_and_one_that_did_not_complete_is_left_out(self):
        a = self.arm("a", [scored(["silenced"]), scored(["silenced"])], [MANIFEST, None])
        b = self.arm("b", [scored(["silenced"]), scored(["silenced"])], [MANIFEST, changed(MANIFEST, observed=None)])
        status, text = self.compared(a, b)
        self.assertEqual(status, 2)
        self.assertIn("A: no manifest beside %s" % a[1], text)
        self.assertIn("was not observed after its run", text)
        # A run that did not finish is a run its arm made: refused, unless --partial, which names it.
        a = self.arm("c", [scored(["silenced"]), scored(["silenced"], status={"Failed": {"reason": "cancelled"}})], [MANIFEST, None])
        b = self.arm("d", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 2, text)
        self.assertIn("left out of A: %s (its scan did not complete" % a[1], text)
        self.assertIn("A: 1 of the 2 run(s) it made not compared (c-1.manifest.json did not complete)", text)
        out = io.StringIO()
        self.assertEqual(compare.compare(a, b, out=out, partial=True), 0, out.getvalue())
        self.assertIn("A: 1 record(s)", out.getvalue())
        self.assertIn("A: 2 run(s) made, 1 compared: not compared (--partial): c-1.manifest.json did not complete\n", out.getvalue())
        self.assertIn("B: 2 run(s) made, 2 compared\n", out.getvalue())

    def test_an_arm_is_read_by_every_run_it_made(self):
        # A staged run of six repeats, of which two were made and not scored
        # (a cluster cut short, the scan's cap): their manifests lie beside
        # the records, and no record beside them.
        def repeats(label, scored_at, made=6):
            paths = []
            for i in range(1, made + 1):
                man = changed(MANIFEST, label="%s-%d" % (label, i), observed__scan="%s-%d" % (label, i))
                path = self.at("%s-%d.json" % (label, i))
                write_json(compare.manifest_of(path), man)
                if i in scored_at:
                    rec = scored(["silenced"])
                    rec["total"]["scan"] = "%s-%d" % (label, i)
                    write_json(path, rec)
                    paths.append(path)
            return paths

        off = repeats("off", {1, 2, 3, 4}, made=4)
        on = repeats("on", {1, 3, 4, 6})
        status, text = self.compared(off, on)
        self.assertEqual(status, 2, text)
        self.assertIn("B: 2 of the 6 run(s) it made not compared (on-2.manifest.json not scored; on-5.manifest.json not scored)", text)
        # Given by a glob of the results, the manifests among them: named as runs made and not scored.
        everything = sorted(on + [compare.manifest_of(p) for p in on] + [self.at("on-2.manifest.json"), self.at("on-5.manifest.json")])
        status, text = self.compared(off, everything)
        self.assertEqual(status, 2, text)
        self.assertIn("left out of B: %s (a manifest with no record beside it: a run made and not scored)" % self.at("on-2.manifest.json"), text)
        self.assertIn("left out of B: %s (a manifest, read beside its record)" % compare.manifest_of(on[0]), text)
        # A repeat scored and not given is one too.
        status, text = self.compared(off[:3], on)
        self.assertEqual(status, 2, text)
        self.assertIn("A: 1 of the 4 run(s) it made not compared (off-4.manifest.json scored, not given)", text)
        # --partial compares the rest, and says what it left.
        out = io.StringIO()
        self.assertEqual(compare.compare(off, on, out=out, partial=True), 0, out.getvalue())
        self.assertIn("B: 6 run(s) made, 4 compared: not compared (--partial): on-2.manifest.json not scored; on-5.manifest.json not scored\n",
                      out.getvalue())

    def test_host_versions_differ_only_when_allowed_and_are_named_when_they_do(self):
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [changed(MANIFEST, host__docker="28.0")] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 2)
        self.assertIn("host.docker: A 27.1 | B 28.0 (a host version: --allow-host lets it differ)", text)
        status, text = self.compared(a, b, allow_host=True)
        self.assertEqual(status, 0, text)
        self.assertIn("allowed to differ (--allow-host): host.docker: A 27.1; A 27.1; B 28.0; B 28.0", text)
        self.assertNotIn("host.claude", text, "a version that is the same is not named")

    def test_times_labels_locations_and_the_run_s_own_scan_are_not_weighed(self):
        other = changed(MANIFEST, label="y", made_at="2026-11-24T00:00:00Z", tree__path="/other", base__path="/elsewhere",
                        set__file={"path": "/s2.json", "sha256": "f2"}, observed__observed_at="u",
                        binaries__ngnomes__path="/copy/ngnomes", config__data_dir="/v/data", config_text="the text at /v", config_sha256="t2",
                        config__llm__api_key_file="/keys/k", config_files__given__sha256="g2")
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [other] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)

    def test_discovery_runs_compare_by_the_place_of_the_fix(self):
        disc = changed(MANIFEST, base=None, options={"until": "discovery", "reproduce_all": "no"}, observed__images={},
                       observed__layers=["inventory", "build", "context", "discovery"])
        a = self.arm("a", [scored(["at the fix", "rejected"], checked=False, staged=False), scored(["at the fix", "never raised"], checked=False, staged=False)] * 2,
                     [disc] * 4)
        b = self.arm("b", [scored(["at the fix", "at the fix"], checked=False, staged=False)] * 4, [disc] * 4)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertIn("a defect is reached when an upheld point is at its fix: 8 record(s) were not checked", text)
        self.assertTrue(self.line(text, "known defects at the fix").endswith("B better (p = 0.029)"), text)
        self.assertNotIn("silenced by its fix", text.split("per record")[0].split("each metric")[0], "not measured by any record")
        self.assertIn("the headline is `known defects at the fix`", text)
        self.assertNotIn("clusters reproduced", text)

    def test_a_scan_whose_patch_layer_left_a_cluster_is_refused_by_the_patch_layer_s_word(self):
        # Scans through the patch layer (no base): every cluster reproduced,
        # and in one record the patch layer skipped a cluster for time.
        scan = changed(MANIFEST, base=None, options={"until": "patch", "reproduce_all": "no"},
                       observed__layers=["inventory", "build", "context", "discovery", "reproduction", "patch"])
        done = {"to_do": 3, "tried": 3, "complete": True, "incomplete": None}

        def through_patch(patch):
            rec = scored(["patched"], staged=False)
            rec["total"]["reproduction"] = dict(done)
            rec["total"]["patch"] = patch
            return rec

        whole = through_patch({"to_do": 3, "untried": 0, "cut_short": 0, "complete": True, "incomplete": None})
        left = through_patch({"to_do": 3, "untried": 1, "cut_short": 0, "complete": False, "incomplete": "of 3 cluster(s) to patch, 1 not tried"})
        status, text = self.compared(self.arm("a", [whole] * 2, [scan] * 2), self.arm("b", [whole] * 2, [scan] * 2))
        self.assertEqual(status, 0, text)
        status, text = self.compared(self.arm("c", [whole, left], [scan] * 2), self.arm("d", [whole] * 2, [scan] * 2))
        self.assertEqual(status, 2, text)
        self.assertIn("is of a run whose patch layer left clusters untried or cut short (of 3 cluster(s) to patch, 1 not tried): they read as not patched", text)
        self.assertNotIn("is of a run that left clusters untried or cut short", text, "its reproduction tried every cluster")

    def test_staged_records_are_read_by_their_own_layers_tokens(self):
        staged = {"tokens": 2_000_000, "fresh_tokens": 1_000_000, "clusters_reproduced": 2, "clusters_refused": 1, "complete": True}
        a = self.arm("a", [scored(["silenced"], staged=staged, refused=1)] * 4, [MANIFEST] * 4)
        b = self.arm("b", [scored(["silenced"], staged=dict(staged, clusters_refused=0), refused=0)] * 4, [MANIFEST] * 4)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "M tokens per defect reached"), r"2 \[2–2\] +2 \[2–2\] +no difference shown \(p = 1\.000; ")
        self.assertRegex(self.line(text, "clusters refused"), r"1 \[1–1\] +0 \[0–0\] +B better \(p = 0\.029\)$")
        self.assertIn("tokens are those of the layers each staged run ran", text)
        # What a staged run yields for what it spends: 2 clusters for 1 M fresh tokens in both.
        self.assertRegex(self.line(text, "clusters reproduced per M fresh tokens"), r"2 \[2–2\] +2 \[2–2\] +no difference shown \(p = 1\.000; ")
        # The same clusters for half the fresh tokens in every record of B.
        cheaper = self.arm("c", [scored(["silenced"], staged=dict(staged, fresh_tokens=500_000), refused=1)] * 4, [MANIFEST] * 4)
        status, text = self.compared(a, cheaper)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "clusters reproduced per M fresh tokens"), r"2 \[2–2\] +4 \[4–4\] +B better \(p = 0\.029\)$")
        # More clusters at a higher cost per cluster yields less.
        dearer = self.arm("d", [scored(["silenced"], staged=dict(staged, clusters_reproduced=3, fresh_tokens=3_000_000), refused=1)] * 4, [MANIFEST] * 4)
        status, text = self.compared(a, dearer)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "clusters reproduced per M fresh tokens"), r"2 \[2–2\] +1 \[1–1\] +B worse \(p = 0\.029\)$")
        self.assertRegex(self.line(text, "clusters reproduced "), r"^clusters reproduced +2 \[2–2\] +3 \[3–3\] +B better \(p = 0\.029\)$")

    def test_the_refusals_compared_are_the_scoreboard_s_counts(self):
        # The scoreboard's count of refused clusters is the one read, whatever a
        # staged run counted itself: one rule for every record.
        staged = {"tokens": 2_000_000, "fresh_tokens": 1_000_000, "clusters_reproduced": 2, "clusters_refused": 1, "complete": True}
        a = self.arm("a", [scored(["silenced", "at the fix"], staged=staged, refused=3, held=[1])] * 4, [MANIFEST] * 4)
        b = self.arm("b", [scored(["silenced", "at the fix"], staged=dict(staged, clusters_refused=0), refused=0)] * 4, [MANIFEST] * 4)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "clusters refused"), r"^clusters refused +3 \[3–3\] +0 \[0–0\] +B better \(p = 0\.029\)$")
        # The defects the scoreboard holds at the fix by a refusal, from its rows.
        self.assertRegex(self.line(text, "refused by the provider"), r"^refused by the provider +1 \[1–1\] +0 \[0–0\] +B better \(p = 0\.029\)$")
        # A record scored before the scoreboard counted refusals has neither
        # count, though its staged run counted its own.
        old = self.arm("c", [scored(["silenced", "at the fix"], staged=staged)] * 4, [MANIFEST] * 4)
        status, text = self.compared(old, b)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "clusters refused"), r"^clusters refused +- +0 \[0–0\] +not measured$")
        self.assertRegex(self.line(text, "refused by the provider"), r"^refused by the provider +- +0 \[0–0\] +not measured$")
        # Neither is a metric where no record has it.
        status, text = self.compared(old, self.arm("d", [scored(["silenced", "at the fix"], staged=staged)] * 4, [MANIFEST] * 4))
        self.assertEqual(status, 0, text)
        self.assertNotIn("clusters refused", text)
        self.assertNotIn("refused by the provider", text)

    def test_arms_with_and_without_the_patch_layer_differ_by_their_layers(self):
        # Without the patch layer a clone holds no mined inputs; with it, what the patch layer wrote.
        mined = {"semantics": "s1", "test_conventions": "t1", "guidelines": "g1"}
        without = changed(MANIFEST, observed__patch_inputs={})
        with_patch = changed(MANIFEST, options={"layers": "reproduction,patch"}, observed__patch_inputs=mined,
                             observed__layers=["discovery", "reproduction", "patch"])
        a = self.arm("a", [scored(["silenced"])] * 2, [without] * 2)
        b = self.arm("b", [scored(["patched"])] * 2, [with_patch] * 2)
        status, text = self.compared(a, b, ["options.layers"])
        self.assertEqual(status, 0, text)
        self.assertIn("factor options.layers: options.layers A reproduction | B reproduction,patch", text)
        # What the patch layer read still differs only with what it is read from.
        b = self.arm("c", [scored(["patched"])] * 2, [changed(MANIFEST, observed__patch_inputs=mined)] * 2)
        status, text = self.compared(a, b, ["config.reproduction.model"])
        self.assertEqual(status, 2)
        self.assertIn("observed.patch_inputs", text)

    def test_a_location_explains_the_configuration_s_text_and_nothing_read_from_a_table(self):
        mine, other = (changed(MANIFEST, config__llm__api_key_file=k, config_text="the text " + k, config_sha256=k) for k in ("/keys/mine", "/keys/other"))
        a = self.arm("a", [scored(["silenced"])] * 2, [changed(mine, observed__patch_inputs={"semantics": "s1"})] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [changed(other, observed__patch_inputs={"semantics": "s2"})] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 2, text)
        self.assertIn("between the arms, outside the factors, observed.patch_inputs.semantics: A s1 | B s2", text)
        # The text alone, with the key's place in it, is no difference.
        a = self.arm("c", [scored(["silenced"])] * 2, [mine] * 2)
        b = self.arm("d", [scored(["silenced"])] * 2, [other] * 2)
        self.assertEqual(self.compared(a, b)[0], 0)

    def test_a_record_is_held_to_the_code_its_manifest_observed(self):
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        # Scored again in place by other code after its manifest was observed.
        b = self.arm("b", [scored(["silenced"]), scored(["silenced"], measured="d9")], [MANIFEST] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 2)
        self.assertIn("B: %s was scored by measurement code d9, not the code its manifest observed (d1)" % b[1], text)
        # A record scored before records named the code.
        old = scored(["silenced"])
        del old["total"]["measured"]
        b = self.arm("c", [scored(["silenced"]), old], [MANIFEST] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 2)
        self.assertIn("does not name the measurement code that scored it", text)

    def reviewed_checkout(self):
        """A checkout of its own whose measured paths, a script and a sets
        file, were reviewed at its one commit, and which compare.py holds
        records to: (its commit, the reviewed digest, the sets file's hash)."""
        root = self.at("reviewed")
        sets = json.dumps({"sets": []})
        head = ts.Repo(root).commit({"scripts/score.py": "print('score')\n", "bench/sets.json": sets,
                                     "bench/measured.json": json.dumps({"paths": ["bench/sets.json", "scripts/score.py"]})}, "the bench")
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "measured.py"), "mark", "--note", "read by a test", "--root", root], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        was = compare.ROOT
        compare.ROOT = root
        self.addCleanup(setattr, compare, "ROOT", was)
        with open(os.path.join(root, "bench", "measured.json")) as fh:
            return head, json.load(fh)["reviewed"]["digest"], hashlib.sha256(sets.encode()).hexdigest()

    def test_a_record_is_compared_only_when_held_to_a_review_unless_told(self):
        head, digest, sets = self.reviewed_checkout()
        # Every record here is scored by the code this checkout's review holds, unless a case says otherwise.
        plain = changed(MANIFEST, measurement=digest, observed__measurement=digest)
        pinned = changed(plain, binaries__upstream_check__pin={"name": "r", "commit": head, "dirty": False, "binaries": {"upstream_check": "cccc"}},
                         set__file__sha256=sets)
        good = self.arm("good", [scored(["silenced"], measured=digest)] * 2, [pinned] * 2)
        # Scored by its run under a gate that held the code, the check and the sets file: held, whatever this checkout's review holds now.
        self.assertEqual(self.compared(self.arm("gated", [scored(["silenced"], measured=digest)] * 2, [plain] * 2),
                                       self.arm("b", [scored(["silenced"], measured=digest)] * 2, [plain] * 2))[0], 0)
        # A run the gate let start only unreviewed (its check had no pin): refused, unless told.
        loose = self.arm("loose", [scored(["silenced"], reviewed=False, measured=digest)] * 2, [plain] * 2)
        unpinned = self.arm("unpinned", [scored(["silenced"], measured=digest)] * 2, [plain] * 2)
        status, text = self.compared(loose, unpinned)
        self.assertEqual(status, 2, text)
        self.assertIn("A: %s is held to no review: the upstream check /pins/one/upstream_check has no pin that lists it (scripts/pin.sh)" % loose[0], text)
        out = io.StringIO()
        self.assertEqual(compare.compare(loose, unpinned, out=out, unreviewed=True), 0, out.getvalue())
        self.assertIn("measurement code: 2 record(s) held to no review (the code that scored them, their upstream check or their sets file), compared all "
                      "the same (--unreviewed)", out.getvalue())
        # The same run, its code reviewed since and its check pinned at the reviewed commit, reading a sets file the review read: held now.
        self.assertEqual(self.compared(self.arm("since", [scored(["silenced"], reviewed=False, measured=digest)] * 2, [pinned] * 2), good)[0], 0)
        # Each part is held on its own: the sets file, the check's pin, the code.
        for name, record, man, said in (
                ("sets", scored(["silenced"], reviewed=False, measured=digest), changed(pinned, set__file__sha256="f1"),
                 "the sets file it read (/sets.json) holds the contents of no listed path at the review's commit"),
                ("pin", scored(["silenced"], reviewed=False, measured=digest), changed(pinned, binaries__upstream_check__pin__commit="0" * 40),
                 "the upstream check /pins/one/upstream_check (pin r) was built at 0000000000, which this repository does not hold"),
                ("code", scored(["silenced"], reviewed=False), changed(pinned, measurement="d1", observed__measurement="d1"),
                 "it was scored by measurement code no review holds (d1)"),
                # Scored by hand, without a gate: the listed code was as reviewed, but the check its manifest names is not held.
                ("hand", scored(["silenced"], review="status", measured=digest), plain, "the upstream check /pins/one/upstream_check has no pin that lists it"),
                ("old", scored(["silenced"], review=None, measured=digest), plain, "the upstream check /pins/one/upstream_check has no pin that lists it")):
            status, text = self.compared(self.arm(name, [record] * 2, [man] * 2), good)
            self.assertEqual(status, 2, name)
            self.assertIn("A: %s is held to no review: %s" % (self.at("%s-0.json" % name), said), text, name)
        # Scored by hand on code as reviewed then, with a check pinned at the review and a sets file it read: held.
        self.assertEqual(self.compared(self.arm("by-hand", [scored(["silenced"], review="status", measured=digest)] * 2, [pinned] * 2), good)[0], 0)
        # Not held by its run's gate for a reason no later review answers: the
        # checkout's review does not hold it either, though every part of it
        # is the reviewed code now.
        for name, review, said in (
                ("changed", {"unreviewed": True, "changed": ["scripts/setscore.py"]},
                 "the measurement code changed during its run (scripts/setscore.py), and the steps before its score read the earlier code"),
                ("sets", {"changed": [], "sets_held": False}, "it was scored with a sets file its run's gate did not hold"),
                ("record", {"changed": [], "check_record_held": False}, "its check record was not written by the check its run's gate held"),
                ("unread", {"unreadable": "no such file"}, "its run's record of its gate could not be read when it was scored (no such file)")):
            record = scored(["silenced"], reviewed=False, measured=digest)
            record["total"]["review"].update(review)
            status, text = self.compared(self.arm(name, [record] * 2, [pinned] * 2), good)
            self.assertEqual(status, 2, (name, text))
            self.assertIn("A: %s is held to no review: its run's gate says so: %s" % (self.at("%s-0.json" % name), said), text, name)
            out = io.StringIO()
            self.assertEqual(compare.compare(self.arm(name + "-told", [record] * 2, [pinned] * 2), good, out=out, unreviewed=True), 0, out.getvalue())
        # With no review here, only a gate's verdict holds a record.
        compare.ROOT = self.at("nowhere")
        status, text = self.compared(self.arm("none", [scored(["silenced"], review="status", measured=digest)] * 2, [pinned] * 2), good)
        self.assertEqual(status, 2)
        self.assertIn("this checkout holds no review to hold it to", text)

    def test_a_record_is_held_to_the_check_its_run_s_gate_held(self):
        other = scored(["silenced"])
        other["total"]["review"]["check"] = "ffff"
        a = self.arm("a", [scored(["silenced"]), other], [MANIFEST] * 2)
        status, text = self.compared(a, self.arm("b", [scored(["silenced"])] * 2, [MANIFEST] * 2))
        self.assertEqual(status, 2)
        self.assertIn("A: %s was scored by a run whose gate held another upstream check (ffff) than its manifest names (cccc)" % a[1], text)
        same = scored(["silenced"])
        same["total"]["review"]["check"] = "cccc"
        self.assertEqual(self.compared(self.arm("c", [same] * 2, [MANIFEST] * 2), self.arm("d", [scored(["silenced"])] * 2, [MANIFEST] * 2))[0], 0)

    def test_records_scored_with_different_windows_are_refused(self):
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        for name, window, said in (("wide", 10, "3 in %s, %s and 2 more; 10 in %s"), ("old", None, "3 in %s, %s and 2 more; not recorded in %s")):
            b = self.arm(name, [scored(["silenced"])] * 2 + [scored(["silenced"], window=window)], [MANIFEST] * 3)
            status, text = self.compared(a, b)
            self.assertEqual(status, 2, text)
            self.assertIn("the records were scored with different windows around a changed line (setscore.py --window): " + said % (a[0], a[1], b[2]), text)

    def test_in_a_staged_run_other_upheld_points_are_what_discovery_upheld(self):
        # Discovery's output is the base's in every repeat: B's check credits two more of its points to known defects, which `silenced` counts.
        a = self.arm("a", [scored(["silenced"], upheld=10, at_known=2, found=0, by_discovery=8)] * 4, [MANIFEST] * 4)
        b = self.arm("b", [scored(["silenced"], upheld=10, at_known=4, found=0, by_discovery=8)] * 4, [MANIFEST] * 4)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "other upheld points"), r"8 \[8–8\] +8 \[8–8\] +no difference shown")
        # Outside a staged run, discovery's points are the arm's own.
        scan = changed(MANIFEST, base=None)
        rec = lambda at_known: dict(scored(["silenced"], upheld=10, at_known=at_known, found=0, by_discovery=8, staged=False))
        mark = lambda r: dict(r, total=dict(r["total"], reproduction={"complete": True}))
        status, text = self.compared(self.arm("c", [mark(rec(2))] * 4, [scan] * 4), self.arm("d", [mark(rec(4))] * 4, [scan] * 4))
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "other upheld points"), r"8 \[8–8\] +6 \[6–6\] +B better \(p = 0\.029\)")

    def test_a_staged_record_is_measured_only_when_checked_and_complete(self):
        good = [scored(["silenced"])] * 2
        # Its upstream check did not run: the headline would turn to the place of the fix.
        unchecked = self.arm("a", [scored(["silenced"]), scored(["at the fix"], checked=False)], [MANIFEST] * 2)
        status, text = self.compared(unchecked, self.arm("b", good, [MANIFEST] * 2))
        self.assertEqual(status, 2)
        self.assertIn("A: the reproducers of %s were not run with the fixes in (check: none)" % unchecked[1], text)
        self.assertIn("Run the check its manifest names (/pins/one/upstream_check) on its scan", text)
        # Scored by hand without what its staged layers did.
        bare = scored(["silenced"], staged=False)
        status, text = self.compared(self.arm("c", [scored(["silenced"]), bare], [MANIFEST] * 2), self.arm("d", good, [MANIFEST] * 2))
        self.assertEqual(status, 2)
        self.assertIn("is a staged repeat's record without what its staged layers did", text)
        # A scan through reproduction, no staged run: complete by its own record, else refused.
        scan = changed(MANIFEST, base=None)
        complete = dict(scored(["silenced"], staged=False))
        complete["total"] = dict(complete["total"], reproduction={"complete": True})
        cut = dict(complete, total=dict(complete["total"], reproduction={"complete": False, "incomplete": "of 9 cluster(s) to do, 3 cut short by the model"}))
        silent = dict(complete, total={k: v for k, v in complete["total"].items() if k != "reproduction"})
        status, text = self.compared(self.arm("e", [complete] * 2, [scan] * 2), self.arm("f", [complete] * 2, [scan] * 2))
        self.assertEqual(status, 0, text)
        status, text = self.compared(self.arm("g", [complete, cut], [scan] * 2), self.arm("h", [complete, silent], [scan] * 2))
        self.assertEqual(status, 2)
        self.assertIn("is of a run that left clusters untried or cut short (of 9 cluster(s) to do, 3 cut short by the model)", text)
        self.assertIn("ran reproduction and does not say how its clusters ended", text)

    def test_silenced_is_counted_over_the_defects_the_check_spoke_for_in_every_record(self):
        # case-1's fix did not build in one record of B: unknown there, and left out of silenced everywhere.
        a = self.arm("a", [scored(["silenced", "at the fix"])] * 4, [MANIFEST] * 4)
        b = self.arm("b", [scored(["silenced", "silenced"])] * 3 + [scored(["silenced", "reproduced"], unchecked=[1])], [MANIFEST] * 4)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertIn("silenced and patched are counted over the 1 defect(s) the check spoke for in every record; left out, where it could not say in "
                      "some: case-1 (1 record(s))", text)
        self.assertRegex(self.line(text, "silenced by its fix"), r"1 \[1–1\] +1 \[1–1\] +no difference shown")
        # Per defect, silenced of the records whose check spoke for it.
        self.assertRegex(text, r"case-1 +4/4 \| 4/4 +4/4 \| 4/4 +0/4 \| 4/4 +0/4 \| 3/3 +0/4 \| 0/3")

    def test_points_found_by_execution_are_counted_apart_with_no_direction(self):
        a = self.arm("a", [scored(["silenced"], upheld=10, at_known=2, found=0)] * 4, [MANIFEST] * 4)
        b = self.arm("b", [scored(["silenced"], upheld=13, at_known=2, found=3)] * 4, [MANIFEST] * 4)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "other upheld points"), r"8 \[8–8\] +8 \[8–8\] +no difference shown")
        self.assertRegex(self.line(text, "found by execution"), r"0 \[0–0\] +3 \[3–3\] +the arms differ, neither better \(p = 0\.029\)$")

    def test_how_small_p_can_be_is_said_with_the_ties_in_view(self):
        # Three records against four: 2/C(7,3) without ties, but tied values can go lower.
        a = self.arm("a", [scored(["silenced"] * 3 + ["at the fix"] * 2)] * 3, [MANIFEST] * 3)
        b = self.arm("b", [scored(["silenced"] * 5)] * 4, [MANIFEST] * 4)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertIn("with 3 and 4 record(s) p is never below 0.029 (0.057 for values that do not tie)\n", text)
        self.assertNotIn("so none can be shown", text)
        self.assertRegex(self.line(text, "silenced by its fix"), r"B better \(p = 0\.029\)$")
        self.assertEqual(compare.verdict([0, 0], [1] * 6, True), "B better (p = 0.036)")
        self.assertTrue(compare.verdict([0, 0, 1], [1] * 3, True).endswith("cannot show less than 0.400)"))

    def test_arms_run_one_after_the_other_are_named_as_such(self):
        early = [changed(MANIFEST, made_at="2026-11-%02dT00:00:00Z" % d) for d in (1, 2)]
        late = [changed(MANIFEST, made_at="2026-11-%02dT00:00:00Z" % d) for d in (3, 4)]
        _, text = self.compared(self.arm("a", [scored(["silenced"])] * 2, early), self.arm("b", [scored(["silenced"])] * 2, late))
        self.assertIn("note: every run of A was made before every run of B", text)
        _, text = self.compared(self.arm("c", [scored(["silenced"])] * 2, [early[0], late[0]]), self.arm("d", [scored(["silenced"])] * 2, [early[1], late[1]]))
        self.assertNotIn("was made before every run", text)

    def test_a_record_or_manifest_cut_short_is_refused_by_name(self):
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        with open(compare.manifest_of(b[1])) as fh:
            text = fh.read()
        with open(compare.manifest_of(b[1]), "w") as fh:
            fh.write(text[:300])
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "compare.py"), "--unreviewed", *a, "--", *b], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("B: the manifest %s is not whole JSON" % compare.manifest_of(b[1]), r.stdout)
        self.assertNotIn("Traceback", r.stderr)

    def test_the_code_that_compares_is_held_to_the_review_of_its_checkout(self):
        # compare.py in a checkout of its own whose measured paths are it,
        # manifest.py and measured.py, reviewed at its one commit.
        root = self.at("comparing")
        files = {"scripts/" + n: open(os.path.join(HERE, n)).read() for n in ("compare.py", "manifest.py", "measured.py")}
        files["bench/measured.json"] = json.dumps({"paths": sorted(files)})
        ts.Repo(root).commit(files, "the comparing code")
        script = os.path.join(root, "scripts", "compare.py")
        r = subprocess.run([sys.executable, "-I", script.replace("compare.py", "measured.py"), "mark", "--note", "read by a test"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        digest = subprocess.run([sys.executable, "-I", script.replace("compare.py", "measured.py"), "digest"], capture_output=True, text=True).stdout.strip()
        a = self.arm("a", [scored(["at the fix"] * 3)] * 3, [MANIFEST] * 3)
        b = self.arm("b", [scored(["silenced"] * 3)] * 3, [MANIFEST] * 3)
        compared = lambda *flags: subprocess.run([sys.executable, "-I", script, *flags, *a, "--", *b], capture_output=True, text=True)
        r = compared()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(r.stdout.startswith("compared by measurement code %s (scripts/measured.py digest of this checkout), as reviewed\n" % digest[:16]), r.stdout)
        self.assertTrue(r.stdout.endswith("compared by measurement code %s, as reviewed\n" % digest[:16]), r.stdout[-200:])
        self.assertIn("no difference shown (p = 0.100", self.line(r.stdout, "silenced by its fix"))
        # The level edited after the review: no verdict, unless told, and then it says so.
        with open(script) as fh:
            text = fh.read()
        with open(script, "w") as fh:
            fh.write(text.replace("LEVEL = 0.05", "LEVEL = 0.2"))
        r = compared()
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("  changed: scripts/compare.py\n", r.stdout)
        self.assertIn("refused: the code that compares is not as reviewed", r.stdout)
        self.assertNotIn("B better", r.stdout)
        r = compared("--unreviewed")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("the code that compares: UNREVIEWED, and this comparison goes ahead (--unreviewed)", r.stdout)
        self.assertIn("B better (p = 0.100)", self.line(r.stdout, "silenced by its fix"))
        self.assertTrue(r.stdout.rstrip().endswith(", UNREVIEWED"), r.stdout[-200:])

    def test_the_command_line(self):
        a = self.arm("a", [scored(["silenced"])], [MANIFEST])
        b = self.arm("b", [scored(["silenced"])], [MANIFEST])
        script = os.path.join(HERE, "compare.py")
        # This checkout's review, whatever it holds, is not what the test is about: --unreviewed compares all the same.
        r = subprocess.run([sys.executable, "-I", script, "--unreviewed", "--factor", "binaries,options.layers", "--level", "0.1", *a, "--", *b],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("factor binaries: the arms do not differ in it", r.stdout)
        self.assertIn("factor options.layers: the arms do not differ in it", r.stdout)
        self.assertIn("a difference is shown where p ≤ 0.1", r.stdout)
        r = subprocess.run([sys.executable, "-I", script, *a, b[0]], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0, "two arms are needed")
        r = subprocess.run([sys.executable, "-I", script, "--level", "2", *a, "--", *b], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0, "a level is a p")


# --- manifest.py


@READS_CONFIGURATIONS
class Manifest(Base):
    def make(self, out, *extra, env=None):
        bins = self.stand_ins()
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "manifest.py"), "make", "--out", out, "--bin", extra[0] if extra else bins["scanner"],
                               "--check", bins["check"], "--config", self.cfg, "--tree", self.tree, "--set", self.sets, "s", "--base", self.base,
                               "--label", "m", "--option", "layers=reproduction", *extra[1:]], capture_output=True, text=True, env=dict(os.environ, **(env or {})))

    def observe(self, out, env=None):
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "manifest.py"), "observe", "--scan", self.base, out],
                              capture_output=True, text=True, env=dict(os.environ, **(env or {})))

    def test_make_records_what_the_run_is_made_of(self):
        user = self.at("xdg", "ngnomes")
        os.makedirs(user)
        with open(os.path.join(user, "config.toml"), "w") as fh:
            fh.write('[llm]\nprovider = "none"\n')
        out = self.at("m.manifest.json")
        r = self.make(out, env={"XDG_CONFIG_HOME": self.at("xdg")})
        self.assertEqual(r.returncode, 0, r.stderr)
        m = json.load(open(out))
        bins = self.stand_ins()
        self.assertEqual(m["binaries"]["ngnomes"], {"path": bins["scanner"], "sha256": sha256(bins["scanner"]), "pin": "unpinned"})
        self.assertEqual(m["config"]["reproduction"]["model"], "model-a")
        self.assertEqual(m["config_text"], CONFIG)
        self.assertEqual(m["config_files"], {"user": {"path": os.path.join(user, "config.toml"), "sha256": sha256(os.path.join(user, "config.toml"))},
                                             "tree": {"path": os.path.join(self.tree, ".ngnomes", "config.toml"), "sha256": None},
                                             "given": {"path": self.cfg, "sha256": sha256(self.cfg)}})
        # The layer's own model for every tier; the provider's default where nothing is named.
        self.assertEqual(m["models"]["reproduction"], {"cheap": "model-a", "main": "model-a", "strong": "model-a"})
        self.assertEqual(m["models"]["discovery"]["strong"], "none default")
        self.assertEqual(m["options"], {"layers": "reproduction"})
        self.assertEqual((m["set"]["id"], m["set"]["commit"], m["set"]["file"]["sha256"]), ("s", self.commit, sha256(self.sets)))
        self.assertEqual(m["tree"], {"path": self.tree, "commit": self.commit, "dirty": False})
        candidates = b"".join(json.dumps(p).encode() + b"\n" for p in self.points)
        self.assertEqual((m["base"]["id"], m["base"]["candidates"], m["base"]["candidates_sha256"]), (self.BASE, 3, hashlib.sha256(candidates).hexdigest()))
        self.assertEqual(m["host"], {"docker": None, "claude": None}, "no Docker daemon answers here, and the provider is not the claude CLI")
        if not os.path.exists(os.path.join(HERE, "measured.py")):
            self.assertIsNone(m["measurement"])
        # A dirty tree is hashed, untracked files with it.
        with open(os.path.join(self.tree, "new.c"), "w") as fh:
            fh.write("int x;\n")
        self.make(out)
        tree = json.load(open(out))["tree"]
        self.assertTrue(tree["dirty"])
        os.remove(os.path.join(self.tree, "new.c"))
        with open(os.path.join(self.tree, "new.c"), "w") as fh:
            fh.write("int y;\n")
        self.make(out)
        self.assertNotEqual(json.load(open(out))["tree"]["diff_sha256"], tree["diff_sha256"])

    def test_a_pin_speaks_for_the_binary_it_lists(self):
        pinned = self.at("pins", "one")
        os.makedirs(pinned)
        scanner = os.path.join(pinned, "ngnomes")
        shutil.copy(self.stand_ins()["scanner"], scanner)
        pin = {"name": "one", "commit": "c", "dirty": False, "time": "t", "binaries": {"ngnomes": sha256(scanner)}}
        write_json(os.path.join(pinned, "pin.json"), pin)
        out = self.at("m.manifest.json")
        self.assertEqual(self.make(out, scanner).returncode, 0)
        self.assertEqual(json.load(open(out))["binaries"]["ngnomes"]["pin"], pin)
        with open(scanner, "a") as fh:
            fh.write("# rebuilt in place\n")
        self.make(out, scanner)
        self.assertEqual(json.load(open(out))["binaries"]["ngnomes"]["pin"], "unpinned")

    def test_a_manifest_is_refused_when_its_scanner_cannot_say_its_configuration(self):
        broken = executable(self.at("broken"), "#!/bin/sh\necho 'error: no such provider' >&2\nexit 2\n")
        out = self.at("m.manifest.json")
        r = self.make(out, broken)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--print-config failed", r.stderr)
        self.assertFalse(os.path.exists(out))

    def test_observe_adds_what_the_run_used(self):
        out = self.at("m.manifest.json")
        self.make(out)
        docker = executable(self.at("docker"), '#!/bin/sh\n[ "$1 $2" = "image inspect" ] && echo "sha256:feed"\n')
        r = self.observe(out, env={"NGNOMES_DOCKER": docker})
        self.assertEqual(r.returncode, 0, r.stderr)
        made = json.load(open(out))
        seen = made["observed"]
        self.assertEqual(seen["scan"], self.BASE)
        self.assertEqual(seen["layers"], ["inventory", "build", "context", "discovery", "reproduction", "patch"])
        self.assertEqual(seen["models"], {"discovery": {"strong": ["base-model"]}})
        self.assertEqual(seen["profile"], "0123456789ab" + "cd" * 26)
        self.assertEqual(seen["images"], {"address+undefined": {"tag": "img-address:0123456789ab", "id": "sha256:feed", "coverage": True}})
        # What the patch layer read, as the scan holds it; the data directory caches it by tree.
        self.assertEqual(seen["patch_inputs"], {k: sha256(self.file(k + ".json")) for k in ("semantics", "test_conventions", "guidelines")})
        self.assertEqual((seen["measurement"], seen["binaries_changed"]), (made["measurement"], []))

    def test_observe_records_the_images_of_the_variants_the_run_took(self):
        # The profile maps two images; the run's reproduction took one.
        profile = os.path.join(self.data, "profiles", "0123456789ab" + "cd" * 26 + ".json")
        p = json.load(open(profile))
        p["sanitized_images"]["thread"] = "img-thread:0123456789ab"
        write_json(profile, p)
        out = self.at("m.manifest.json")
        self.make(out)
        docker = executable(self.at("docker"), '#!/bin/sh\n[ "$1 $2" = "image inspect" ] && echo "sha256:$5"\n')
        r = self.observe(out, env={"NGNOMES_DOCKER": docker})
        self.assertEqual(r.returncode, 0, r.stderr)
        seen = json.load(open(out))["observed"]
        self.assertEqual(sorted(seen["images"]), ["address+undefined"], "an image the run never took says nothing of it")
        # One whose image another run rebuilt under the same tag is no difference between two runs that did not take it.
        self.ran_after([dict(self.later[0], summary="1 cluster(s); variants: address+undefined: reused img-address:0123456789ab | thread: built img-thread:0123456789ab (12 sanitizer symbol reference(s), 3 coverage note(s))")])
        self.observe(out, env={"NGNOMES_DOCKER": docker})
        self.assertEqual(sorted(json.load(open(out))["observed"]["images"]), ["address+undefined", "thread"])
        # A variant's note may hold a `;` of its own (an image kept without coverage): the list runs to the clause after it.
        without = "WITHOUT COVERAGE: no run in this variant can say what it reached"
        for summary in ("1 cluster(s); variants: address+undefined: reused img-address:0123456789ab; %s | thread: reused img-thread:0123456789ab; "
                        "reproduced 1 of 2 cluster(s)" % without,
                        "1 cluster(s); variants: thread: reused img-thread:0123456789ab | address+undefined: reused img-address:0123456789ab; %s; "
                        "reproduced 1 of 2 cluster(s); first: thread: reused nothing" % without):
            self.assertEqual(manifest.used_variants({"stages": [{"stage": "reproduction", "summary": summary}]}), {"address+undefined", "thread"}, summary)
        self.assertEqual(manifest.used_variants({"stages": [{"stage": "reproduction", "summary": "1; variants: address+undefined: FAILED — no image | thread: "
                                                             "reused t; reproduced 0 of 1 cluster(s); first: x (address+undefined: reused y)"}]}), {"thread"})

    def test_observe_records_the_fuzzing_image_its_campaigns_ran_in(self):
        # The layer names the image after its variants; the profile maps it
        # as `fuzz` and records the toolchain the fuzzing build was made with.
        profile = os.path.join(self.data, "profiles", "0123456789ab" + "cd" * 26 + ".json")
        p = json.load(open(profile))
        p["sanitized_images"]["fuzz"] = "ngnomes/tree-fuzz:0123456789ab"
        p["fuzz"] = {"ready": True, "symbolizer": "/usr/bin/llvm-symbolizer", "checks": ["bool", "null"], "left_out": ["pointer-overflow"], "install_attempts": 0}
        write_json(profile, p)
        out = self.at("m.manifest.json")
        self.make(out)
        docker = executable(self.at("docker"), '#!/bin/sh\n[ "$1 $2" = "image inspect" ] && echo "sha256:$5"\n')
        setup = "; fuzzing's setup took 4 s and 0 fresh token(s); reproduced 1 of 1 cluster(s)"
        ready = "1 cluster(s); %s; fuzzing: image ngnomes/tree-fuzz:0123456789ab (2 UBSan check(s); left out: pointer-overflow)%s" % (VARIANTS, setup)
        self.ran_after([dict(self.later[0], summary=ready)] + self.later[1:])
        r = self.observe(out, env={"NGNOMES_DOCKER": docker})
        self.assertEqual(r.returncode, 0, r.stderr)
        seen = json.load(open(out))["observed"]
        self.assertEqual(seen["images"]["fuzz"], {"tag": "ngnomes/tree-fuzz:0123456789ab", "id": "sha256:ngnomes/tree-fuzz:0123456789ab", "coverage": None,
                                                  "toolchain": {"checks": ["bool", "null"], "left_out": ["pointer-overflow"], "symbolizer": "/usr/bin/llvm-symbolizer"}})
        # Off, or unavailable this run, the layer names no image, and the manifest none.
        for summary in ("1 cluster(s); %s; reproduced 1 of 1 cluster(s)" % VARIANTS,
                        "1 cluster(s); %s; fuzzing unavailable: the build profile has no snapshot image to fuzz in%s" % (VARIANTS, setup)):
            self.ran_after([dict(self.later[0], summary=summary)] + self.later[1:])
            self.assertEqual(self.observe(out, env={"NGNOMES_DOCKER": docker}).returncode, 0)
            self.assertEqual(sorted(json.load(open(out))["observed"]["images"]), ["address+undefined"], summary)

    def test_observe_names_a_binary_rebuilt_during_the_run_and_takes_the_digest_again(self):
        out = self.at("m.manifest.json")
        self.make(out)
        with open(os.path.join(self.at("bin"), "upstream_check"), "a") as fh:
            fh.write("# rebuilt while the scan ran\n")
        seen = manifest.observe(self.base, out)["observed"]
        self.assertEqual(seen["binaries_changed"], ["upstream_check"])
        # The digest after the scoring, as the code then was.
        was = manifest.measurement_digest
        manifest.measurement_digest = lambda: "after"
        try:
            seen = manifest.observe(self.base, out)["observed"]
        finally:
            manifest.measurement_digest = was
        self.assertEqual(seen["measurement"], "after")

    def test_observe_hashes_the_configuration_s_files_again(self):
        # The user's own file, edited while the run went on (as when a model's allowance ran out).
        user = self.at("xdg", "ngnomes", "config.toml")
        os.makedirs(os.path.dirname(user))
        with open(user, "w") as fh:
            fh.write('[reproduction]\nmax_iterations = 4\n')
        out = self.at("m.manifest.json")
        env = {"XDG_CONFIG_HOME": self.at("xdg")}
        self.assertEqual(self.make(out, env=env).returncode, 0)
        self.assertEqual(self.observe(out, env=env).returncode, 0)
        seen = json.load(open(out))["observed"]
        self.assertEqual((seen["config_changed"], seen["config_files"]["user"]["sha256"]), ([], sha256(user)))
        with open(user, "w") as fh:
            fh.write('[reproduction]\nmax_iterations = 9\n')
        self.assertEqual(self.observe(out, env=env).returncode, 0)
        made = json.load(open(out))
        self.assertEqual((made["observed"]["config_changed"], made["observed"]["config_files"]["user"]["sha256"]), (["user"], sha256(user)))
        self.assertEqual(made["config_files"]["user"]["sha256"] != sha256(user), True, "what make recorded stays")
        # A comparison refuses it; neither field is weighed between two manifests.
        rec = scored(["silenced"])
        rec["total"]["scan"] = made["observed"]["scan"]
        path = self.at("m.json")
        write_json(path, rec)
        refusals = compare.own_refusals("A", path, rec, made)
        self.assertIn("A: the user's configuration file changed during the run of %s: its later steps and its upstream check read another configuration than "
                      "its manifest names (%s)" % (path, user), refusals)
        self.assertEqual([k for k, _, _ in compare.unexplained(changed(MANIFEST, observed__config_changed=["given"],
                                                                       observed__config_files={"given": {"path": "/g", "sha256": "g2"}}), MANIFEST)], [])
        # The given file, rewritten by a bench's later step, is recorded and refuses nothing.
        self.assertEqual([r for r in compare.own_refusals("A", path, rec, changed(made, observed__config_changed=["given"])) if "configuration file" in r], [])

    def test_diff_names_the_fields_that_differ_and_why_one_is_not_weighed(self):
        a, b = self.at("a.json"), self.at("b.json")
        write_json(a, MANIFEST)
        write_json(b, changed(MANIFEST, made_at="later", config__reproduction__model="m2", config__data_dir="/v/data"))
        out = io.StringIO()
        self.assertEqual(manifest.diff(a, b, out), 1)
        self.assertEqual(out.getvalue().splitlines(), ["config.data_dir: /w/data | /v/data   (not weighed: a location)", "config.reproduction.model: m1 | m2",
                                                       "made_at: 2026-11-23T00:00:00Z | later   (not weighed: a time)"])
        out = io.StringIO()
        self.assertEqual(manifest.diff(a, a, out), 0)
        self.assertEqual(out.getvalue(), "no field differs\n")


@READS_CONFIGURATIONS
class SetbenchManifest(ts.ScanSet):
    def test_setbench_writes_a_manifest_beside_every_scored_record(self):
        check = executable(self.at("upstream_check"), CHECK)
        r, calls, records = ts.Run.bench(self, NGNOMES_UPSTREAM_CHECK=check)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(records), 1)
        results = os.path.join(self.at("work"), "results")
        m = json.load(open(compare.manifest_of(os.path.join(results, records[0]))))
        self.assertEqual(m["options"], {"until": "reproduction", "reproduce_all": "no"})
        self.assertEqual(m["config"]["data_dir"], os.path.join(self.at("work"), "data"))
        self.assertNotIn("reproduction", m["config"], "the configuration the scan started with")
        self.assertEqual((m["set"]["id"], m["tree"]["commit"]), ("s", self.commit))
        # The check that decides `silenced`, by hash, as the scanner is.
        self.assertEqual(m["binaries"]["upstream_check"]["sha256"], sha256(check))
        self.assertEqual(m["observed"]["layers"], ["inventory", "build", "context", "discovery", "reproduction"])
        self.assertIn("measurement", m["observed"], "observed once the record was scored")
        # The summary reads the scored records, not the manifests beside them, and names them.
        self.assertIn("2 known defect(s)", r.stdout)
        # The records it names, which compare.py reads with what lies beside them left out.
        self.assertIn("records: %s-*.json\n" % os.path.join(results, records[0][:-len("-s.json")]), r.stdout)


# --- pin.sh

# A stand-in for cargo: `metadata` names a target directory of its own
# (neither the tree's target/ nor CARGO_TARGET_DIR), and each build writes
# its binaries there, naming what was built, and may change a tracked file
# of the tree while it builds.
CARGO = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
target = os.environ["STAND_IN_TARGET"]
if a[0] == "metadata":
    print(json.dumps({"packages": [], "target_directory": target, "version": 1}))
    sys.exit(0)
out = os.path.join(target, "release")
os.makedirs(os.path.join(out, "examples"), exist_ok=True)
package = a[a.index("-p") + 1]
examples = [a[i + 1] for i, x in enumerate(a) if x == "--example"]
for name in examples or ["ngnomes"]:
    path = os.path.join(out, "examples", name) if examples else os.path.join(out, name)
    with open(path, "w") as fh:
        fh.write("%s of %s\n" % (name, package))
if os.environ.get("CARGO_CHANGES"):
    with open(os.environ["CARGO_CHANGES"], "a") as fh:
        fh.write("changed during the build\n")
'''


class Pin(ts.Scratch):
    def setUp(self):
        super().setUp()
        self.repo = ts.Repo(self.at("repo"))
        os.makedirs(os.path.join(self.repo.path, "scripts"))
        shutil.copy(os.path.join(HERE, "pin.sh"), os.path.join(self.repo.path, "scripts", "pin.sh"))
        self.head = self.repo.commit({"Cargo.toml": "[workspace]\n", "src/main.rs": "fn main() {}\n"}, "the tree")
        self.cargo = executable(self.at("cargo"), CARGO)
        self.work = self.at("work")

    def pin(self, name, **env):
        return subprocess.run(["sh", os.path.join(self.repo.path, "scripts", "pin.sh"), name, self.work], capture_output=True, text=True,
                              env=dict(os.environ, CARGO=self.cargo, STAND_IN_TARGET=self.at("cargo-target"), CARGO_TARGET_DIR=self.at("not-here"), **env))

    def pinned(self, name):
        return json.load(open(os.path.join(self.work, "bin", name, "pin.json")))

    def test_a_pin_says_what_its_binaries_were_built_from(self):
        r = self.pin("one")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = os.path.join(self.work, "bin", "one")
        pin = self.pinned("one")
        self.assertEqual((pin["name"], pin["commit"], pin["dirty"]), ("one", self.head, False))
        self.assertNotIn("diff_sha256", pin)
        self.assertRegex(pin["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(pin["binaries"], {b: sha256(os.path.join(d, b)) for b in ("fix_functions", "grade", "ngnomes", "upstream_check")})
        # Taken from where cargo says it builds.
        self.assertEqual(open(os.path.join(d, "upstream_check")).read(), "upstream_check of ngnomes-patch\n")
        self.assertIn("NGNOMES_BIN=%s/ngnomes" % d, r.stdout)
        # A name that exists is refused, and the pin is left as it was.
        self.assertEqual(self.pin("one").returncode, 2)
        self.assertEqual(self.pinned("one"), pin)
        self.assertEqual(self.pin("../elsewhere").returncode, 2)

    def test_a_tree_with_changes_is_pinned_with_the_hash_of_its_diff(self):
        with open(os.path.join(self.repo.path, "src/main.rs"), "a") as fh:
            fh.write("// a change\n")
        r = self.pin("two")
        self.assertEqual(r.returncode, 0, r.stderr)
        pin = self.pinned("two")
        diff = subprocess.run(["git", "-C", self.repo.path, "diff", "HEAD", "--binary", "--no-ext-diff", "--no-textconv"], capture_output=True, check=True).stdout
        self.assertEqual((pin["dirty"], pin["diff_sha256"]), (True, hashlib.sha256(diff).hexdigest()))
        self.assertNotIn("untracked", pin)

    def test_a_file_git_does_not_track_makes_the_tree_differ_and_a_nested_repository_does_not(self):
        # Another checkout under the tree, as worktrees are kept: not part of it.
        nested = os.path.join(self.repo.path, "worktrees", "other")
        os.makedirs(nested)
        ts.run("git", "-C", nested, "init", "-q")
        with open(os.path.join(nested, "lib.rs"), "w") as fh:
            fh.write("pub fn f() {}\n")
        self.assertEqual(self.pin("clean").returncode, 0)
        self.assertEqual((self.pinned("clean")["dirty"], "untracked" in self.pinned("clean")), (False, False))
        # A module the build compiles that git does not track.
        with open(os.path.join(self.repo.path, "src", "extra.rs"), "w") as fh:
            fh.write("pub fn g() {}\n")
        self.assertEqual(self.pin("one").returncode, 0)
        one = self.pinned("one")
        self.assertEqual((one["dirty"], one["untracked"], "diff_sha256" in one), (True, ["src/extra.rs"], False))
        with open(os.path.join(self.repo.path, "src", "extra.rs"), "w") as fh:
            fh.write("pub fn g() { other() }\n")
        r = self.pin("two")
        self.assertIn("with changes (1 untracked file(s))", r.stdout)
        self.assertEqual(self.pinned("two")["commit"], one["commit"])
        self.assertNotEqual(self.pinned("two")["untracked_sha256"], one["untracked_sha256"], "two contents, two pins")

    def test_a_tree_that_changed_while_it_built_is_not_pinned(self):
        r = self.pin("three", CARGO_CHANGES=os.path.join(self.repo.path, "src/main.rs"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("the tree changed while the binaries were built", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.work, "bin", "three")))
        self.assertFalse(os.path.exists(os.path.join(self.work, "bin", ".three.tmp")))


if __name__ == "__main__":
    unittest.main()
