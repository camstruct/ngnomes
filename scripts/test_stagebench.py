#!/usr/bin/env python3
"""Tests of the staged bench and the tools that make a comparison fair,
on trees and scans made here: pin.sh, manifest.py, stagebench.sh and
stagebench.py with stand-ins for the scanner and the upstream check,
compare.py, and the manifest setbench.sh writes. No model, no Docker,
no network; git and a POSIX shell.

  python3 -I scripts/test_stagebench.py
"""
import hashlib, io, json, os, shutil, stat, subprocess, sys, unittest, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
# Its helpers, and the environment it sets: git without the machine's
# configuration, and no Docker daemon or claude CLI within reach.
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


# The set's two fixes, one after the other: a bound in `fill`, then one in `copy`.
LIMITED = ts.SOURCE.replace("    store_value(total, n);\n", "    if (n > LIMIT)\n        return -1;\n    store_value(total, n);\n")
BOUNDED = LIMITED.replace("copy_bytes(buffer, s, length);", "copy_bytes(buffer, s, length < sizeof buffer ? length : sizeof buffer);")


def tokens(n):
    return {"calls": 1, "prompt_tokens": n, "completion_tokens": n // 10, "cached_tokens": n // 2}


def point(pid, function, verdict, evidence, file="lib/a.c", sources=("generalist",)):
    return {"id": pid, "function_name": function, "primary_location": {"file": file}, "title": pid, "sources": list(sources),
            "verification": {"verdict": verdict, "evidence": evidence}}


# A stand-in for the scanner. It prints the configuration it is given as
# its effective one; resumed, it records what it was given and writes the
# next of the outcomes the test lists into the scan: clusters,
# reproducers, an artifact (as the store does: only where none exists,
# aside and then renamed), a model call, and a stage per layer it runs.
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
                          "summary": o.get("summary", "%d cluster(s)" % len(o.get("clusters", []))), "agent_tasks": 1, "tokens": used})
    for k in used:
        run["tokens"][k] += used[k]
run["status"] = {"Failed": {"reason": o["fail"]}} if o.get("fail") else "Completed"
json.dump(run, open(os.path.join(scan, "run.json"), "w"))
sys.exit(1 if o.get("fail") else 0)
'''

# A stand-in for upstream_check: every matched reproducer fires on the tree
# as scanned, and a fix silences those of the candidates the test names for
# its case.
CHECK = r'''#!/usr/bin/env python3
import json, os, sys, tomllib
tree, sid, fixes, out, cfg = sys.argv[1:6]
scan = os.path.join(tomllib.loads(open(cfg).read())["data_dir"], "scans", sid)
repros = [json.loads(l) for l in open(os.path.join(scan, "reproducers.jsonl")) if l.strip()]
fires = [r["id"] for r in repros if r.get("expected_matched")]
silences = json.loads(os.environ.get("STAND_IN_SILENCES") or "{}")
records = []
for fix in json.load(open(fixes)):
    gone = [r["id"] for r in repros if r["id"] in fires and r.get("candidate") in silences.get(fix["case"], [])]
    records.append({"case": fix["case"], "checked": bool(fires), "silenced": gone, "silent_unreached": [], "still": [f for f in fires if f not in gone], "could_not_run": []})
json.dump({"control": {"fires": fires}, "fixes": records}, open(out, "w"))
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

    BASE = "11111111-1111-4111-8111-111111111111"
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
        for name, value in (("inventory.json", {"sources": ["lib/a.c"], "build_files": [], "evidence": [], "total_bytes": 300}), ("api_roles.json", []),
                            ("observations.json", {"kept": True}), ("run.json.tmp", {}),
                            ("semantics.json", {"tree_hash": "t"}), ("guidelines.json", {"tree_hash": "t"}), ("test_conventions.json", {"tree_hash": "t"})):
            write_json(self.file(name), value)
        ts.jsonl(self.file("functions.jsonl"), [{"id": "f-fill", "name": "fill", "file": "lib/a.c", "line_start": 1, "line_end": 8}])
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
        self.ran_after([{"stage": "reproduction", "started_at": cut, "finished_at": cut + 3600, "outcome": "Succeeded", "summary": "1 cluster(s)", "agent_tasks": 1, "tokens": tokens(2000)},
                        {"stage": "patch", "started_at": cut + 3600, "finished_at": cut + 3700, "outcome": "Succeeded", "summary": "", "agent_tasks": 1, "tokens": tokens(0)}])
        os.makedirs(os.path.join(self.data, "profiles"))
        write_json(os.path.join(self.data, "profiles", "0123456789ab" + "cd" * 26 + ".json"),
                   {"key": {"name": "tree", "content_hash": "0123456789ab" + "cd" * 26}, "validated": True,
                    "sanitized_images": {"address+undefined": "img-address:0123456789ab"}, "image_coverage": {"address+undefined": True}})
        self.cfg = self.at("stage.toml")
        with open(self.cfg, "w") as fh:
            fh.write(CONFIG)

    def file(self, name):
        return os.path.join(self.base, name)

    def artifact(self, body, created_at):
        data = body.encode()
        ident = hashlib.sha256(data).hexdigest()
        with open(os.path.join(self.base, "artifacts", ident), "wb") as fh:
            fh.write(data)
        with open(self.file("artifacts.jsonl"), "a") as fh:
            fh.write(json.dumps({"id": ident, "kind": "model-prompt", "path": "scans/%s/artifacts/%s" % (self.BASE, ident), "created_by": "discovery",
                                 "bytes": len(data), "encoding": None, "created_at": created_at}, separators=(",", ":")) + "\n")
        return ident

    def ran_after(self, later, status="Completed"):
        """The base's run.json, with these stage records after its discovery."""
        stages = self.stages + later
        total = {k: sum(s["tokens"][k] for s in stages) for k in ("calls", "prompt_tokens", "completion_tokens", "cached_tokens")}
        write_json(self.file("run.json"), {"id": self.BASE, "scope": {"root": self.tree, "kind": {"Targeted": {"paths": ["lib/a.c"], "subsystem": None}}, "operator": "bench"},
                                           "status": status, "stages": stages, "tokens": total, "started_at": self.T, "finished_at": self.T + 3700})

    def plan(self, *extra, label="t", seed="credited", repeats=1, env=None):
        """stagebench.py plan, as stagebench.sh calls it, with the stand-in scanner."""
        bins = self.stand_ins()
        out = self.at("plan-%s.json" % label)
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "stagebench.py"), "plan", "--base", self.base, "--set", "s", "--file", self.sets,
                            "--bin", bins["scanner"], "--config", self.cfg, "--repeats", str(repeats), "--label", label, "--seed", seed,
                            "--work", self.work, "--out", out, *extra], capture_output=True, text=True, env=dict(os.environ, **(env or {})))
        return r, (json.load(open(out)) if r.returncode == 0 else None)

    def stand_ins(self):
        d = self.at("bin")
        os.makedirs(d, exist_ok=True)
        return {"scanner": executable(os.path.join(d, "ngnomes"), SCANNER), "check": executable(os.path.join(d, "upstream_check"), CHECK)}

    def stage(self, outcomes, *extra, label="t", silences=None, config=None):
        """stagebench.sh with the stand-ins, each repeat's run given the next outcome."""
        bins = self.stand_ins()
        listed = self.at("outcomes-%s.json" % label)
        write_json(listed, outcomes)
        r = subprocess.run(["sh", STAGEBENCH, "--base", self.base, "--set", "s", "--file", self.sets, "--bin", bins["scanner"], "--check", bins["check"],
                            "--config", config or self.cfg, "--label", label, "--repeats", str(len(outcomes)), *extra, self.work],
                           capture_output=True, text=True, env=dict(os.environ, STAND_IN_OUTCOMES=listed, STAND_IN_SILENCES=json.dumps(silences or {})))
        return r


class Clone(Base):
    def clone(self, new="22222222-2222-4222-8222-222222222222", replace=False):
        unknown = stagebench.clone(self.base, self.data, new, "t", 1, replace)
        return os.path.join(self.data, "scans", new), unknown

    def test_a_clone_holds_the_base_as_its_discovery_left_it(self):
        before = snapshot(self.base)
        dest, unknown = self.clone()
        # Discovery's records, as they are; what a later layer wrote, empty or left out.
        for name in ("functions.jsonl", "inventory.json", "api_roles.json", "observations.json"):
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
        # Running, with discovery started again more than a megabyte of events ago.
        self.ran_after([], status="Running")
        ts.jsonl(self.file("events.jsonl"), [{"seq": 0, "layer": "discovery", "event": "layer_started"}] +
                 [{"seq": n, "layer": "discovery", "event": "agent_step", "text_preview": "x" * 200} for n in range(1, 6000)])
        with self.assertRaisesRegex(manifest.Refused, "running its discovery layer"):
            self.clone()
        with open(self.file("events.jsonl"), "a") as fh:
            fh.write(json.dumps({"layer": "discovery", "event": "layer_finished"}) + "\n" + json.dumps({"layer": "reproduction", "event": "layer_started"}) + "\n")
        self.clone()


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
        self.assertEqual(p["targets"], ["--targeted", "lib/a.c"], "the scan keeps its files")
        self.assertEqual(p["kept"], 4)

    def test_the_cost_is_told_and_past_the_threshold_asks_for_yes(self):
        r, _ = self.plan(env={"NGNOMES_STAGE_CONFIRM_TOKENS": "1000"}, repeats=2)
        self.assertEqual(r.returncode, 2)
        # One cluster tried for 2,200 tokens; two to do (one of the base's, one upheld point in none).
        self.assertIn("1 cluster(s) tried for 0.0 M tokens", r.stdout)
        self.assertIn("about 2 cluster(s) a repeat (1 of the base's clusters, 1 upheld point(s) in none)", r.stdout)
        self.assertIn("pass --yes", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.work, "results", "t.toml")), "nothing is written before every check has passed")
        self.assertEqual(os.listdir(os.path.join(self.data, "scans")), [self.BASE])
        r, p = self.plan("--yes", env={"NGNOMES_STAGE_CONFIRM_TOKENS": "1000"}, repeats=2)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(p["estimate"]["per_repeat_tokens"], 4400)
        # A base that never reproduced gives no estimate, and that asks for --yes too.
        self.ran_after([])
        r, _ = self.plan(label="v")
        self.assertEqual(r.returncode, 2)
        self.assertIn("no estimate", r.stdout + r.stderr)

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
        r, _ = self.plan("--replace", repeats=2)
        self.assertEqual(r.returncode, 0, r.stderr)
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


# What the stand-in scanner writes in each repeat: the point at the fix of
# `in-fill` reproduced in one repeat out of two, `copy-other` in both.
TWO_REPEATS = [
    {"clusters": [{"id": "k-fill", "members": ["fill-at"]}, {"id": "k-copy", "members": ["copy-other"]}], "tokens": 3000, "cached": 1000,
     "reproducers": [{"id": "r-fill", "candidate": "fill-at", "cluster": "k-fill", "expected_matched": True},
                     {"id": "r-copy", "candidate": "copy-other", "cluster": "k-copy", "expected_matched": True}],
     "artifacts": ["the discovery prompt", "a new prompt"]},
    {"clusters": [{"id": "k-fill", "members": ["fill-at"]}, {"id": "k-copy", "members": ["copy-other"]}], "tokens": 5000,
     "reproducers": [{"id": "r-fill", "candidate": "fill-at", "cluster": "k-fill", "iterations": 4,
                      "notes": "iteration 3 refused by the provider's safeguards; iteration 4 refused by the provider's safeguards"},
                     {"id": "r-copy", "candidate": "copy-other", "cluster": "k-copy", "expected_matched": True}]},
]


@READS_CONFIGURATIONS
class Staged(Base):
    def test_each_repeat_is_a_scan_of_its_own_on_the_same_discovery_output(self):
        before = snapshot(self.base)
        silences = {"in-fill": ["fill-at"], "in-copy": ["copy-other"]}
        r = self.stage(TWO_REPEATS, label="a", silences=silences)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(snapshot(self.base), before, "the base is never written")
        p = json.load(open(os.path.join(self.work, "results", "a.plan.json")))
        rows = {}
        for i in ("1", "2"):
            rep = p["repeats"][i]
            self.assertEqual(rep["id"], str(uuid.uuid5(uuid.UUID(self.BASE), "a/" + i)))
            calls = read_lines(os.path.join(rep["dir"], "calls.jsonl"))
            self.assertEqual(len(calls), 1)
            argv = calls[0]["argv"]
            self.assertEqual(argv[:3], [self.tree, "--resume", rep["id"]])
            self.assertEqual([argv[n + 1] for n, x in enumerate(argv) if x == "--only"], ["reproduction"])
            self.assertEqual((argv[argv.index("--operator") + 1], argv[argv.index("--targeted") + 1]), ("bench", "lib/a.c"))
            self.assertIn('[reproduction]\nonly_functions = ["copy", "fill"]\nmodel = "model-a"', calls[0]["config"])
            rec = json.load(open(rep["record"]))
            rows[i] = {row["case"]: row for row in rec["rows"]}
            staged = rec["total"]["staged"]
            self.assertEqual((staged["base"], staged["layers"], staged["seed"], staged["clusters"]), (self.BASE, ["reproduction"], "credited", 2))
            man = json.load(open(rep["manifest"]))
            self.assertEqual((man["base"]["id"], man["set"]["id"], man["tree"]["commit"], man["options"]), (self.BASE, "s", self.commit, {"layers": "reproduction"}))
            self.assertEqual(man["observed"]["models"], {"reproduction": {"main": ["model-a"]}})
            self.assertEqual(man["observed"]["images"]["address+undefined"]["tag"], "img-address:0123456789ab")
            self.assertTrue(os.path.exists(rep["checked"]), "every completed repeat is checked against the fixes")
        # The staged layers' own tokens, and how each repeat's clusters ended.
        one, two = (json.load(open(p["repeats"][i]["record"]))["total"] for i in ("1", "2"))
        self.assertEqual((one["staged"]["tokens"], one["staged"]["fresh_tokens"], two["staged"]["tokens"]), (3000, 2000, 5000))
        self.assertEqual((one["staged"]["clusters_reproduced"], one["staged"]["clusters_refused"]), (2, 0))
        self.assertEqual((two["staged"]["clusters_reproduced"], two["staged"]["clusters_refused"]), (1, 1))
        self.assertEqual((rows["1"]["in-fill"]["stage"], rows["2"]["in-fill"]["stage"]), ("silenced", "at the fix"))
        self.assertEqual(rows["1"]["in-copy"]["stage"], "silenced", "a point in the fixed function, silenced by its fix")
        self.assertIn("== a: all repeats", r.stdout)
        self.assertIn("\n4 known defect(s): ", r.stdout)
        # A repeat's clone keeps the base's linked files as they were; its own artifact is its own.
        self.assertEqual(len(os.listdir(os.path.join(p["repeats"]["1"]["dir"], "artifacts"))), 3)

        # A second arm, one setting changed: compared only with that setting named.
        other = self.at("other.toml")
        with open(other, "w") as fh:
            fh.write(CONFIG.replace('[reproduction]\nmodel = "model-a"', '[reproduction]\nmodel = "model-b"'))
        self.assertEqual(self.stage(TWO_REPEATS, label="b", config=other, silences=silences).returncode, 0)
        results = os.path.join(self.work, "results")
        arm = lambda label: [os.path.join(results, "%s-%d.json" % (label, i)) for i in (1, 2)]
        out = io.StringIO()
        self.assertEqual(compare.compare(arm("a"), arm("b"), out=out), 2)
        self.assertIn("between the arms, outside the factors, config.reproduction.model: A model-a | B model-b", out.getvalue())
        out = io.StringIO()
        self.assertEqual(compare.compare(arm("a"), arm("b"), ["config.reproduction.model"], out=out), 0, out.getvalue())
        self.assertIn("factor config.reproduction.model: config.reproduction.model A model-a | B model-b", out.getvalue())
        self.assertIn("every record was checked", out.getvalue())
        self.assertRegex(out.getvalue(), r"in-fill +2/2 \| 2/2 +2/2 \| 2/2 +1/2 \| 1/2 +1/2 \| 1/2 +0/2 \| 0/2")
        self.assertEqual(snapshot(self.base), before)

    def test_with_the_patch_layer_both_layers_run(self):
        r = self.stage(TWO_REPEATS[:1], "--with-patch", label="p")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        p = json.load(open(os.path.join(self.work, "results", "p.plan.json")))
        rep = p["repeats"]["1"]
        argv = read_lines(os.path.join(rep["dir"], "calls.jsonl"))[0]["argv"]
        self.assertEqual([argv[n + 1] for n, x in enumerate(argv) if x == "--only"], ["reproduction", "patch"])
        self.assertEqual(json.load(open(rep["manifest"]))["options"], {"layers": "reproduction,patch"})
        self.assertEqual(json.load(open(rep["record"]))["total"]["staged"]["layers"], ["reproduction", "patch"])

    def test_a_repeat_that_did_not_complete_is_not_scored(self):
        r = self.stage([{"fail": "reproduction: usage limit still in force"}, {"summary": "skipped: 2 candidate(s) to reproduce but Layer 1 was disabled"}])
        self.assertIn("t-1: not scored, the run ended Failed: reproduction: usage limit still in force", r.stderr)
        self.assertIn("t-2: not scored, the run ended Completed, but reproduction skipped", r.stderr)
        self.assertNotEqual(r.returncode, 0, "no repeat was scored")
        results = os.path.join(self.work, "results")
        self.assertFalse([f for f in os.listdir(results) if f.startswith("t-") and f.endswith(".json") and not f.endswith(".manifest.json")])
        self.assertIn("observed", json.load(open(os.path.join(results, "t-1.manifest.json"))), "what the run used is kept all the same")


# --- compare.py on records made here


def scored(stages, upheld=5, at_known=2, tokens=10_000_000, checked=True, staged=None, status="Completed"):
    """A scored record whose defects reached the stages given, in order."""
    rows = []
    for n, stage in enumerate(stages):
        rows.append({"case": "case-%d" % n, "stage": stage, "at_fix": [{"id": "p%d" % n}] if stage in ("at the fix", "reproduced", "silenced", "patched") else [],
                     "reproduced": int(stage in ("reproduced", "silenced", "patched")), "silenced": int(stage in ("silenced", "patched")), "patched": int(stage == "patched")})
    total = {"status": status, "upheld": upheld, "upheld_at_a_known_fix": at_known, "tokens": tokens, "fresh_tokens": tokens // 2,
             "reproducers_firing_again": 0 if checked else None}
    if staged is not None:
        total["staged"] = staged
    return {"total": total, "rows": rows}


MANIFEST = {
    "manifest": 1, "label": "x", "made_at": "2026-11-23T00:00:00Z",
    "binaries": {"ngnomes": {"path": "/pins/one/ngnomes", "sha256": "aaaa", "pin": {"name": "one", "commit": "c1", "dirty": False, "time": "t", "binaries": {"ngnomes": "aaaa"}}},
                 "upstream_check": {"path": "/pins/one/upstream_check", "sha256": "cccc", "pin": "unpinned"}},
    "config": {"llm": {"provider": "claude-code"}, "reproduction": {"model": "m1", "max_iterations": 6}},
    "config_text": "the text", "config_sha256": "t1",
    "config_files": {"user": {"path": "/u", "sha256": "u1"}, "tree": {"path": "/t", "sha256": None}, "given": {"path": "/g", "sha256": "g1"}},
    "models": {"reproduction": {"main": "m1"}}, "options": {"layers": "reproduction"},
    "set": {"id": "s", "commit": "c", "sha256": "e1", "file": {"path": "/sets.json", "sha256": "f1"}},
    "tree": {"path": "/tree", "commit": "c", "dirty": False}, "base": {"id": "b", "path": "/b", "candidates_sha256": "k1", "candidates": 3, "stages_sha256": "s1"},
    "measurement": "d1", "host": {"docker": "27.1", "claude": "2.0"},
    "observed": {"scan": "x", "path": "/x", "observed_at": "t", "layers": ["discovery", "reproduction"], "models": {"reproduction": {"main": ["m1"]}},
                 "profile": "p1", "images": {"address+undefined": {"tag": "img", "id": "sha256:1", "coverage": True}}},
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
        paths = []
        for n, (rec, man) in enumerate(zip(records, manifests)):
            path = self.at("%s-%d.json" % (name, n))
            write_json(path, rec)
            if man is not None:
                write_json(compare.manifest_of(path), man)
            paths.append(path)
        return paths

    def compared(self, a, b, factors=(), allow_host=False):
        out = io.StringIO()
        status = compare.compare(a, b, factors, allow_host, out=out)
        return status, out.getvalue()

    def line(self, text, metric):
        return next(l for l in text.splitlines() if l.startswith(metric))

    def test_ranges_that_meet_show_no_difference(self):
        a = self.arm("a", [scored(["silenced", "at the fix"]), scored(["silenced", "silenced"])], [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced", "silenced"]), scored(["silenced", "silenced"])], [MANIFEST] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertTrue(self.line(text, "silenced by its fix").endswith("no difference shown (the ranges meet)"), text)
        self.assertIn("no factor named", text)

    def test_ranges_apart_with_two_records_an_arm_show_which_arm_is_better(self):
        a = self.arm("a", [scored(["at the fix"] * 3), scored(["silenced"] + ["at the fix"] * 2), scored(["at the fix"] * 3)], [MANIFEST] * 3)
        b = self.arm("b", [scored(["silenced"] * 2 + ["at the fix"]), scored(["silenced"] * 3), scored(["silenced"] * 2 + ["patched"])], [MANIFEST] * 3)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "silenced by its fix"), r"0\.3 \[0–1\] +2\.7 \[2–3\] +B better$")
        # Fewer tokens for each defect silenced: better too, though A's records reached none.
        self.assertTrue(self.line(text, "M tokens per defect reached").endswith("B better"))
        self.assertIn("case-0", text)
        self.assertRegex(text, r"case-0 +3/3 \| 3/3 +3/3 \| 3/3 +1/3 \| 3/3 +1/3 \| 3/3 +0/3 \| 0/3")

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
        a = self.arm("c", [scored(["silenced"]), scored(["silenced"], status={"Failed": {"reason": "cancelled"}})], [MANIFEST, None])
        b = self.arm("d", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertIn("left out of A: %s (its scan did not complete" % a[1], text)
        self.assertIn("A: 1 record(s)", text)

    def test_host_versions_differ_only_when_allowed(self):
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [changed(MANIFEST, host__docker="28.0")] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 2)
        self.assertIn("host.docker: A 27.1 | B 28.0 (a host version: --allow-host lets it differ)", text)
        self.assertEqual(self.compared(a, b, allow_host=True)[0], 0)

    def test_times_labels_locations_and_the_run_s_own_scan_are_not_weighed(self):
        other = changed(MANIFEST, label="y", made_at="2026-11-24T00:00:00Z", tree__path="/other", base__path="/elsewhere",
                        set__file={"path": "/s2.json", "sha256": "f2"}, observed__scan="y", observed__observed_at="u",
                        binaries__ngnomes__path="/copy/ngnomes")
        a = self.arm("a", [scored(["silenced"])] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"])] * 2, [other] * 2)
        self.assertEqual(self.compared(a, b)[0], 0)

    def test_discovery_runs_compare_by_the_place_of_the_fix(self):
        disc = changed(MANIFEST, base=None, options={"until": "discovery", "reproduce_all": "no"}, observed__images={})
        a = self.arm("a", [scored(["at the fix", "rejected"], checked=False), scored(["at the fix", "never raised"], checked=False)], [disc] * 2)
        b = self.arm("b", [scored(["at the fix", "at the fix"], checked=False), scored(["at the fix", "at the fix"], checked=False)], [disc] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertIn("a defect is reached when an upheld point is at its fix: 4 record(s) were not checked", text)
        self.assertTrue(self.line(text, "known defects at the fix").endswith("B better"))
        self.assertNotIn("silenced by its fix", text.split("per record")[0], "not measured by any record")
        self.assertNotIn("clusters reproduced", text)

    def test_staged_records_are_read_by_their_own_layers_tokens(self):
        staged = {"tokens": 2_000_000, "fresh_tokens": 1_000_000, "clusters_reproduced": 2, "clusters_refused": 1}
        a = self.arm("a", [scored(["silenced"], staged=staged)] * 2, [MANIFEST] * 2)
        b = self.arm("b", [scored(["silenced"], staged=dict(staged, clusters_refused=0))] * 2, [MANIFEST] * 2)
        status, text = self.compared(a, b)
        self.assertEqual(status, 0, text)
        self.assertRegex(self.line(text, "M tokens per defect reached"), r"2 \[2–2\] +2 \[2–2\]")
        self.assertRegex(self.line(text, "clusters refused"), r"1 \[1–1\] +0 \[0–0\] +B better$")
        self.assertIn("tokens are those of the layers each staged run ran", text)

    def test_the_command_line(self):
        a = self.arm("a", [scored(["silenced"])], [MANIFEST])
        b = self.arm("b", [scored(["silenced"])], [MANIFEST])
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "compare.py"), "--factor", "binaries,options.layers", *a, "--", *b], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("factor binaries: the arms do not differ in it", r.stdout)
        self.assertIn("factor options.layers: the arms do not differ in it", r.stdout)
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "compare.py"), *a, b[0]], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0, "two arms are needed")


# --- manifest.py


@READS_CONFIGURATIONS
class Manifest(Base):
    def make(self, out, *extra, env=None):
        bins = self.stand_ins()
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "manifest.py"), "make", "--out", out, "--bin", extra[0] if extra else bins["scanner"],
                               "--check", bins["check"], "--config", self.cfg, "--tree", self.tree, "--set", self.sets, "s", "--base", self.base,
                               "--label", "m", "--option", "layers=reproduction", *extra[1:]], capture_output=True, text=True, env=dict(os.environ, **(env or {})))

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
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "manifest.py"), "observe", "--scan", self.base, out],
                           capture_output=True, text=True, env=dict(os.environ, NGNOMES_DOCKER=docker))
        self.assertEqual(r.returncode, 0, r.stderr)
        seen = json.load(open(out))["observed"]
        self.assertEqual(seen["scan"], self.BASE)
        self.assertEqual(seen["layers"], ["inventory", "build", "context", "discovery", "reproduction", "patch"])
        self.assertEqual(seen["models"], {"discovery": {"strong": ["base-model"]}})
        self.assertEqual(seen["profile"], "0123456789ab" + "cd" * 26)
        self.assertEqual(seen["images"], {"address+undefined": {"tag": "img-address:0123456789ab", "id": "sha256:feed", "coverage": True}})

    def test_diff_names_the_fields_that_differ_and_why_one_is_not_weighed(self):
        a, b = self.at("a.json"), self.at("b.json")
        write_json(a, MANIFEST)
        write_json(b, changed(MANIFEST, made_at="later", config__reproduction__model="m2"))
        out = io.StringIO()
        self.assertEqual(manifest.diff(a, b, out), 1)
        self.assertEqual(out.getvalue().splitlines(), ["config.reproduction.model: m1 | m2", "made_at: 2026-11-23T00:00:00Z | later   (not weighed: a time)"])
        out = io.StringIO()
        self.assertEqual(manifest.diff(a, a, out), 0)
        self.assertEqual(out.getvalue(), "no field differs\n")


@READS_CONFIGURATIONS
class SetbenchManifest(ts.ScanSet):
    def test_setbench_writes_a_manifest_beside_every_scored_record(self):
        r, calls, records = ts.Run.bench(self)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(records), 1)
        results = os.path.join(self.at("work"), "results")
        m = json.load(open(compare.manifest_of(os.path.join(results, records[0]))))
        self.assertEqual(m["options"], {"until": "reproduction", "reproduce_all": "no"})
        self.assertEqual(m["config"]["data_dir"], os.path.join(self.at("work"), "data"))
        self.assertNotIn("reproduction", m["config"], "the configuration the scan started with")
        self.assertEqual((m["set"]["id"], m["tree"]["commit"]), ("s", self.commit))
        self.assertEqual(m["observed"]["layers"], ["inventory", "build", "context", "discovery", "reproduction"])
        # The summary reads the scored records, not the manifests beside them.
        self.assertIn("2 known defect(s)", r.stdout)


# --- pin.sh

# A stand-in for cargo: each build writes its binaries, naming what was
# built, and may change a tracked file of the tree while it builds.
CARGO = r'''#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
out = os.path.join(os.environ["CARGO_TARGET_DIR"], "release")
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
                              env=dict(os.environ, CARGO=self.cargo, CARGO_TARGET_DIR=self.at("target"), **env))

    def test_a_pin_says_what_its_binaries_were_built_from(self):
        r = self.pin("one")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = os.path.join(self.work, "bin", "one")
        pin = json.load(open(os.path.join(d, "pin.json")))
        self.assertEqual((pin["name"], pin["commit"], pin["dirty"]), ("one", self.head, False))
        self.assertNotIn("diff_sha256", pin)
        self.assertRegex(pin["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(pin["binaries"], {b: sha256(os.path.join(d, b)) for b in ("fix_functions", "grade", "ngnomes", "upstream_check")})
        self.assertEqual(open(os.path.join(d, "upstream_check")).read(), "upstream_check of ngnomes-patch\n")
        self.assertIn("NGNOMES_BIN=%s/ngnomes" % d, r.stdout)
        # A name that exists is refused, and the pin is left as it was.
        self.assertEqual(self.pin("one").returncode, 2)
        self.assertEqual(json.load(open(os.path.join(d, "pin.json"))), pin)
        self.assertEqual(self.pin("../elsewhere").returncode, 2)

    def test_a_tree_with_changes_is_pinned_with_the_hash_of_its_diff(self):
        with open(os.path.join(self.repo.path, "src/main.rs"), "a") as fh:
            fh.write("// a change\n")
        r = self.pin("two")
        self.assertEqual(r.returncode, 0, r.stderr)
        pin = json.load(open(os.path.join(self.work, "bin", "two", "pin.json")))
        diff = subprocess.run(["git", "-C", self.repo.path, "diff", "HEAD", "--binary", "--no-ext-diff", "--no-textconv"], capture_output=True, check=True).stdout
        self.assertEqual((pin["dirty"], pin["diff_sha256"]), (True, hashlib.sha256(diff).hexdigest()))

    def test_a_tree_that_changed_while_it_built_is_not_pinned(self):
        r = self.pin("three", CARGO_CHANGES=os.path.join(self.repo.path, "src/main.rs"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("the tree changed while the binaries were built", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.work, "bin", "three")))
        self.assertFalse(os.path.exists(os.path.join(self.work, "bin", ".three.tmp")))


if __name__ == "__main__":
    unittest.main()
