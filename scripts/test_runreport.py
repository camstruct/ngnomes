#!/usr/bin/env python3
"""Tests of the run report (scripts/runreport.py), on scan directories
written here: events and records in the shapes the harness writes them,
the values made up. No model, no Docker, no network.

  python3 -I scripts/test_runreport.py
"""
import json, os, shutil, subprocess, sys, tempfile, time, unittest, uuid, warnings

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import runreport  # noqa: E402

# The report prints local times; the tests read them in one zone.
os.environ["TZ"] = "UTC"
time.tzset()

SCAN = "5ca1ab1e-0000-4000-8000-000000000001"
T0 = 1795000000000                  # 2026-11-18 11:06:40 UTC, in ms
MIN, HOUR = 60 * 1000, 3600 * 1000
CAP = "cluster token cap reached (2510668 of 2500000 fresh tokens; cache reads are not counted)"
REFUSAL = ("llm provider error: claude-code: giving up after 4 attempt(s): claude reported an error: API Error: Opus 9.9's safeguards flagged this message. "
           "Our intentionally broad safeguards allow us to deliver more capabilities faster, but can sometimes flag legitimate cybersecurity work.")
TIMEOUT = "llm provider error: claude-code: giving up after 4 attempt(s): llm provider error: claude -p exceeded 600s"
REFUSED = "iteration %d refused by the provider's safeguards"


def ident():
    return str(uuid.uuid4())


class Scan:
    """A scan directory: events as the orchestrator appends them, records as the store keeps them."""

    def __init__(self, path):
        self.path, self.events = path, []
        self.records = {"reproducers": [], "clusters": [], "candidates": [], "patches": []}
        self.run = {"id": SCAN, "scope": {"root": "/trees/t", "kind": "Full", "operator": "bench"}, "status": "Completed", "stages": [],
                    "tokens": {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "cached_tokens": 0}, "started_at": T0 // 1000, "finished_at": None}
        os.makedirs(path)

    def ev(self, kind, ts, layer="", agent=None, cluster=None, **fields):
        self.events.append(dict({"seq": len(self.events), "ts_ms": ts, "scan": SCAN, "layer": layer, "agent": agent, "cluster": cluster, "event": kind}, **fields))

    def start(self, ts, layers=("reproduction", "patch"), resumed=True):
        self.ev("scan_started", ts, layers=list(layers), target="/trees/t", resumed=resumed)

    def layer(self, name, ts, end=None, outcome="Succeeded", summary="", budget=86400):
        self.ev("layer_started", ts, name, budget_secs=budget)
        if end is not None:
            self.finish(name, end, outcome, summary)

    def finish(self, name, ts, outcome="Succeeded", summary=""):
        self.ev("layer_finished", ts, name, outcome=outcome, summary=summary, tokens={"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "cached_tokens": 0})

    def call(self, ts, layer, cluster=None, model="model-a", tier="main", prompt=1000, completion=100, cached=400):
        self.ev("model_call", ts, layer, None, cluster, tier=tier, model=model, prompt_tokens=prompt, completion_tokens=completion, cached_tokens=cached,
                latency_ms=900, prompt_artifact="ab" * 32, response_artifact="cd" * 32, preview="")

    def note(self, ts, text, layer="reproduction", cluster=None):
        self.ev("note", ts, layer, None, cluster, text=text)

    def progress(self, ts, done, total, layer="reproduction"):
        """The layer's own count, written by its pool after each cluster that ended."""
        self.ev("layer_progress", ts, layer, what="clusters", done=done, total=total)

    def attempt(self, ts, cluster, function, n, steps, outcome="answered", model="model-a", layer="reproduction", kind="reproduce", tokens=(1000, 100, 400), first_wait=1000):
        """One attempt of a cluster: `steps` lists each step's tool calls as
        (tool, arguments, result). Each step is answered by one model call
        of the cluster. Returns (agent, time of its end)."""
        agent, t = ident(), ts
        self.ev("agent_started", t, layer, agent, cluster, label="%s: %s (iteration %d)" % (kind, function, n), max_steps=max(8, len(steps)))
        for i, calls in enumerate(steps, 1):
            t += first_wait if i == 1 else 1000
            self.call(t, layer, cluster, model, "main", *tokens)
            self.ev("agent_step", t, layer, agent, cluster, step=i, max_steps=max(8, len(steps)), tool_calls=len(calls), text_preview="")
            for tool, args, result in calls:
                t += 10
                self.ev("tool_call", t, layer, agent, cluster, tool=tool, args=args if isinstance(args, str) else json.dumps(args, separators=(",", ":"), sort_keys=True),
                        result=result, duration_ms=5, result_artifact=None)
        t += 1000
        self.ev("agent_finished", t, layer, agent, cluster, outcome=outcome, steps=len(steps), tool_calls=sum(len(c) for c in steps), tokens=1100 * len(steps))
        return agent, t

    def refused_attempt(self, ts, cluster, function, n, error=REFUSAL, layer="reproduction", kind="reproduce"):
        """An attempt whose first model call the provider refused: no call is answered."""
        agent = ident()
        self.ev("agent_started", ts, layer, agent, cluster, label="%s: %s (iteration %d)" % (kind, function, n), max_steps=12)
        self.ev("agent_finished", ts + 20000, layer, agent, cluster, outcome="error: " + error, steps=1, tool_calls=0, tokens=0)
        return agent, ts + 20000

    def cluster(self, function, created, family="spatial"):
        cand, cid = ident(), ident()
        self.records["candidates"].append({"id": cand, "title": "a defect in " + function, "cwe": "CWE-787", "family": family, "severity": "High",
                                           "primary_location": {"file": "src/a.c", "line_start": 10, "line_end": 40}, "function": ident(), "function_name": function,
                                           "expected_signal": "asan", "created_at": created - 3600})
        self.records["clusters"].append({"id": cid, "members": [cand], "representative": cand, "rationale": "", "shared_callee": None, "shared_object": None, "created_at": created})
        return cid, cand

    def reproducer(self, cid, cand, created, runs=(), outcome="NotReproduced", matched=False, notes="", iterations=1, files=(".ngnomes-repro/repro.c",), signature=None, **extra):
        rec = {"id": ident(), "candidate": cand, "cluster": cid, "outcome": outcome, "build_and_run": "", "reachability": {"known": False}, "iterations": iterations,
               "sanitizer": "address+undefined", "signature": signature, "expected_matched": matched, "observation": None, "peer": None, "flaky": False, "non_viable": False,
               "allocation_failure_injected": None, "approach": None, "runs": list(runs), "files": list(files), "artifacts": [], "notes": notes, "created_at": created}
        rec.update(extra)
        self.records["reproducers"].append(rec)
        return rec

    def write(self):
        with open(os.path.join(self.path, "run.json"), "w") as fh:
            json.dump(self.run, fh)
        with open(os.path.join(self.path, "events.jsonl"), "w") as fh:
            for e in self.events:
                fh.write(json.dumps(e, separators=(",", ":")) + "\n")
        for name, recs in self.records.items():
            with open(os.path.join(self.path, name + ".jsonl"), "w") as fh:
                for r in recs:
                    fh.write(json.dumps(r, separators=(",", ":")) + "\n")
        return self.path


def run_record(iteration, build="cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro", run=".ngnomes-repro/repro", executions=1, outcome="NotReproduced",
               known=True, file=True, function=False, matched=False, signature=None, peer=None):
    return {"iteration": iteration, "build_command": build, "run_command": run, "executions": executions, "exit_code": 0 if executions else None, "outcome": outcome,
            "signature": signature, "matched_expected": matched, "reachability": {"known": known, "file_reached": file, "function_reached": function, "functions_reached": [],
                                                                                    "lines_reached": [], "lines_expected": []},
            "artifacts": [], "duration_ms": 60, "observation": None, "peer": peer}


SIG = {"tool": "asan", "kind": "heap-buffer-overflow", "frames": ["copy_items src/a.c:30"], "headline": "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x502"}
ASSERTED = {"tool": "assertion", "kind": "assertion", "frames": [], "headline": "repro: .ngnomes-repro/repro.c:15: main: Assertion `n == 2' failed."}
WRITE = ("write_reproducer", {"path": "repro.c", "content": "int main(void){return 0;}\n"}, "wrote 26 bytes to .ngnomes-repro/repro.c")
READ = ("read_file", {"path": "src/a.c"}, "int copy_items(struct list *l) { … }")
RAN = ("run_reproducer", {"build": "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro", "run": ".ngnomes-repro/repro"},
       "outcome: NotReproduced (exit status Some(0), 1 execution(s)) prediction check: no signal observed reachability: copy_items() executed (no landmark lines could be located to check further).")
FAILED_BUILD = ("run_reproducer", {"build": "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro", "run": ".ngnomes-repro/repro"},
                "BUILD FAILED $ cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro [exit code 1, 40 ms] repro.c:1: error: expected ';'")
NOT_HEX = ("run_reproducer", {"build": "", "run": ".ngnomes-repro/repro", "peer": {"replies": [{"hex": "0x01"}]}}, "error: `0x01` is not hex: two hex digits per byte, nothing else")
# The fuzzing tool's calls (crates/ngnomes-repro/src/fuzz.rs), their answers
# as an event keeps them: a long build command first, then how the campaign went.
HARNESS = {"harness": "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n){return 0;}", "link": "-Iinclude .ngnomes/build-asan/librec.a"}
FUZZ_BUILD = ("fuzzing build: [ -x .ngnomes-repro/fuzzer-0123abcd ] || clang -fsanitize=address,fuzzer,alignment,bool,bounds,null -fno-sanitize-recover=alignment,"
              "bool,bounds,null -fno-omit-frame-pointer -g -O1 .ngnomes-repro/fuzz-0123abcd.c /fuzz/ngnomes_init.o -o .ngnomes-repro/fuzzer-0123abcd -Iinclude "
              ".ngnomes/build-asan/librec.a")
FUZZED = ("fuzz_reproducer", HARNESS, FUZZ_BUILD + " — built; 412 counters instrumented campaign 1: 120 of 120 s, 81,234 executions (676/s), corpus 31; nothing crashed.")
FUZZ_REPLAYED = ("fuzz_reproducer", HARNESS, FUZZ_BUILD + " — built; 412 counters instrumented campaign 2: 41 of 120 s, 22,108 executions (539/s) found: "
                 "heap-buffer-overflow (fuzzing build), at the candidate; 65 bytes --- replay against the sanitized build (judged as a run) --- outcome: SanitizerError MATCH")
FUZZ_UNBUILT = ("fuzz_reproducer", HARNESS, FUZZ_BUILD + " — FAILED fuzz-0123abcd.c:1:10: fatal error: 'rec.h' file not found")
FUZZ_REFUSED = ("fuzz_reproducer", HARNESS, "error: the cluster's fuzzing time is spent (600 of 600 s); reproduce with run_reproducer")
REPLAY = {"build": "cc $NGNOMES_CFLAGS .ngnomes-repro/fuzz-0123abcd.c .ngnomes-repro/ngnomes_replay.c -o .ngnomes-repro/ngnomes_replay-0123abcd .ngnomes/build-asan/librec.a $NGNOMES_LDFLAGS",
          "run": ".ngnomes-repro/ngnomes_replay-0123abcd .ngnomes-repro/crash-836203944f4c.hex"}


class Scratch(unittest.TestCase):
    def setUp(self):
        warnings.simplefilter("ignore", ResourceWarning)
        self.tmp = tempfile.mkdtemp(prefix="ngnomes-runreport-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.scan = Scan(os.path.join(self.tmp, "scans", SCAN))

    def report(self, since="resume", now=None):
        return runreport.build(self.scan.write(), since, now_ms=now if now is not None else T0 + 10 * HOUR)

    def kinds(self, rep):
        return [a["kind"] for a in rep["anomalies"]]

    def found(self, rep, kind):
        return [a["text"] for a in rep["anomalies"] if a["kind"] == kind]

    def cli(self, *args):
        self.scan.write()
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "runreport.py"), self.scan.path, *args], capture_output=True, text=True, check=True).stdout


class Window(Scratch):
    def setUp(self):
        super().setUp()
        sc = self.scan
        sc.start(T0, ("discovery", "reproduction"), resumed=False)
        sc.layer("discovery", T0, T0 + HOUR)
        sc.call(T0 + MIN, "discovery", prompt=5000, completion=500, cached=1000)
        sc.layer("reproduction", T0 + HOUR, T0 + 2 * HOUR, outcome='Failed("cancelled by the operator")')
        old, cand = sc.cluster("copy_items", (T0 + HOUR) // 1000)
        sc.reproducer(old, cand, (T0 + HOUR + MIN) // 1000, notes="model unavailable: claude -p exceeded 600s", interrupted=True)
        sc.start(T0 + 5 * HOUR)
        sc.layer("reproduction", T0 + 5 * HOUR, T0 + 6 * HOUR)
        sc.call(T0 + 5 * HOUR + MIN, "reproduction", prompt=2000, completion=200, cached=500)
        new, cand2 = sc.cluster("parse_header", (T0 + 5 * HOUR) // 1000)
        sc.reproducer(new, cand2, (T0 + 5 * HOUR + MIN) // 1000)

    def test_the_default_window_is_what_the_last_start_did(self):
        rep = self.report()
        self.assertEqual(list(rep["tokens"]["layer"]), ["reproduction"])
        self.assertEqual(rep["records"]["reproducers"], {"kept": 1, "of": 2, "how": "by time"})
        self.assertEqual(rep["records"]["clusters"], {"kept": 1, "of": 2, "how": "by time"})
        self.assertEqual([s["layer"] for s in rep["stages"]], ["reproduction"])
        self.assertEqual(rep["window"]["start_ms"], T0 + 5 * HOUR)
        self.assertTrue(rep["window"]["resumed"])
        self.assertEqual(rep["reproduction"]["done"], 1)
        text = runreport.text(rep)
        self.assertIn("window: the last start of the scan (a resume: reproduction, patch), 11-18 16:06 to 17:06, 1h00m; 4 of 10 event(s)", text)
        self.assertIn("records: kept to the window by the time they carry: reproducers 1 of 2, clusters 1 of 2, patches 0 of 0", text)

    def test_all_is_everything_and_a_time_is_the_events_from_it(self):
        rep = self.report("all")
        self.assertEqual(list(rep["tokens"]["layer"]), ["discovery", "reproduction"])
        self.assertEqual(rep["records"]["reproducers"], {"kept": 2, "of": 2, "how": "all"})
        self.assertEqual([s["outcome"] for s in rep["stages"]], ["Succeeded", "Failed: cancelled by the operator", "Succeeded"])
        self.assertNotIn("layer failed", self.kinds(rep), "the operator's own cancel is no anomaly")
        rep = self.report(str(T0 + 30 * MIN))
        self.assertEqual(list(rep["tokens"]["layer"]), ["reproduction"])
        self.assertEqual(rep["records"]["reproducers"]["kept"], 2)
        # The discovery layer began before the window: its time is the window's part.
        self.assertEqual((rep["stages"][0]["layer"], rep["stages"][0]["wall_ms"], rep["stages"][0]["began_before_window"]), ("discovery", 30 * MIN, True))
        self.assertIn("discovery      Succeeded, 30m in the window", runreport.text(rep))

    def test_records_that_carry_no_time_are_kept_whole_and_the_report_says_so(self):
        self.scan.records["patches"] = [{"id": ident(), "candidate": ident(), "cluster": None, "diff": "", "validation": {}, "notes": ""}]
        rep = self.report()
        self.assertEqual(rep["records"]["patches"], {"kept": 1, "of": 1, "how": "untimed"})
        self.assertIn("all of them, as they carry no time: patches 1", runreport.text(rep))

    def test_a_record_the_store_wrote_again_counts_once(self):
        rec = self.scan.records["reproducers"][-1]
        self.scan.records["reproducers"].append(dict(rec, outcome="SanitizerError", expected_matched=True, signature=SIG))
        rep = self.report()
        self.assertEqual(rep["records"]["reproducers"], {"kept": 1, "of": 2, "how": "by time"})
        self.assertEqual(rep["reproduction"]["reproduced"], 1, "as it was written last")

    def test_a_line_being_written_is_passed_over(self):
        self.scan.write()
        with open(os.path.join(self.scan.path, "events.jsonl"), "a") as fh:
            fh.write('{"seq":99,"ts_ms":%d,"scan":"%s","layer":"reproduction","event":"model_ca' % (T0 + 6 * HOUR, SCAN))
        rep = runreport.build(self.scan.path, "resume", now_ms=T0 + 10 * HOUR)
        self.assertEqual(rep["tokens"]["layer"]["reproduction"]["calls"], 1)


class Ended(Scratch):
    def test_each_layer_s_outcome_and_wall_time(self):
        sc = self.scan
        sc.start(T0, ("build", "context", "discovery"), resumed=False)
        sc.layer("build", T0, T0 + 2 * MIN)
        sc.layer("context", T0 + 2 * MIN, T0 + 14 * MIN, outcome='Failed("cluster \\"a\\" failed: io error: disk full")')
        sc.layer("discovery", T0 + 14 * MIN, T0 + 74 * MIN, outcome="TimedOut { budget_secs: 3600 }", budget=3600)
        rep = self.report()
        self.assertEqual([(s["layer"], s["outcome"], s["wall_ms"]) for s in rep["stages"]],
                         [("build", "Succeeded", 2 * MIN), ("context", 'Failed: cluster "a" failed: io error: disk full', 12 * MIN), ("discovery", "Timed out (budget 3600s)", HOUR)])
        self.assertEqual(self.found(rep, "layer failed"), ['context ended Failed: cluster "a" failed: io error: disk full (11-18 11:20)',
                                                           "discovery ended Timed out (budget 3600s) (11-18 12:20)"])
        self.assertIn("discovery      Timed out (budget 3600s), 1h00m (100% of its 1h00m budget)", runreport.text(rep))

    def test_status_in_words(self):
        self.assertEqual(runreport.status_words({"Failed": {"reason": "discovery: usage limit still in force"}}), "Failed: discovery: usage limit still in force")
        self.assertEqual(runreport.status_words('Failed { reason: "patch: cancelled" }'), "Failed: patch: cancelled")
        self.assertEqual(runreport.status_words(None), "unrecorded")
        self.assertEqual(runreport.outcome_words({"Failed": "cancelled by the operator"}), "Failed: cancelled by the operator")
        self.assertEqual(runreport.outcome_words({"TimedOut": {"budget_secs": 60}}), "Timed out (budget 60s)")
        self.assertEqual(runreport.outcome_words('Failed("a \\u{1b} b\\n")'), "Failed: a \x1b b\n")

    def test_a_running_layer_and_the_time_held_on_usage_limits(self):
        sc = self.scan
        sc.run["status"] = "Running"
        sc.start(T0)
        sc.layer("reproduction", T0, budget=8 * 3600)
        # One model held for two hours, another for an hour inside it, and a
        # third still held at the window's end.
        sc.note(T0 + HOUR, "usage limit reached for model-a (You've hit your weekly limit · resets Nov 23, 1am (America/Toronto)); holding its calls, probing every 300s; other models continue")
        sc.note(T0 + HOUR + 30 * MIN, "still holding model-a for the usage limit after 1806s (You've hit your weekly limit · resets Nov 23, 1am (America/Toronto))")
        sc.note(T0 + 90 * MIN, "usage limit reached for model-b (rate limited); holding its calls, probing every 300s; other models continue")
        sc.note(T0 + 150 * MIN, "usage limit lifted for model-b after 3600s; its calls continue")
        sc.note(T0 + 3 * HOUR, "usage limit lifted for model-a after 7200s; its calls continue")
        sc.note(T0 + 5 * HOUR, "usage limit reached for model-c (rate limited); holding its calls, probing every 300s; other models continue")
        sc.call(T0 + 6 * HOUR, "reproduction")
        rep = self.report(now=T0 + 6 * HOUR + MIN)
        self.assertEqual([(h["model"], h["held_ms"], h["lifted"]) for h in rep["holds"]], [("model-a", 2 * HOUR, True), ("model-b", HOUR, True), ("model-c", HOUR, False)])
        self.assertEqual(rep["holds"][0]["why"], "You've hit your weekly limit · resets Nov 23, 1am (America/Toronto)")
        self.assertEqual(rep["held_ms"], 3 * HOUR, "holds at once count once")
        st = rep["stages"][0]
        self.assertEqual((st["outcome"], st["running"], st["wall_ms"], st["held_ms"], st["counted_ms"]), ("running", True, 6 * HOUR, 3 * HOUR, 3 * HOUR))
        text = runreport.text(rep)
        # The budget counts the time that was not held.
        self.assertIn("reproduction   running, 6h00m so far (3h00m of it held)", text)
        self.assertIn("held on usage limits 3h00m in all", text)
        held = self.found(rep, "model held")
        self.assertEqual(len(held), 3)
        self.assertEqual(held[2], "model-c held on its usage limit for 1h00m (11-18 16:06 to 17:06), not lifted when the window ends")

    def test_a_hold_whose_first_note_is_before_the_window(self):
        sc = self.scan
        sc.start(T0)
        sc.note(T0 + 10 * MIN, "usage limit lifted for model-a after 1200s; its calls continue")
        rep = self.report(str(T0 + 5 * MIN))
        self.assertEqual([(h["start_ms"], h["end_ms"]) for h in rep["holds"]], [(T0 + 5 * MIN, T0 + 10 * MIN)], "as far back as the window goes")
        rep = self.report("all")
        self.assertEqual([(h["start_ms"], h["end_ms"]) for h in rep["holds"]], [(T0, T0 + 10 * MIN)], "the note says when it began; the window begins later")

    def test_a_layer_at_work_that_began_before_the_window(self):
        sc = self.scan
        sc.run["status"] = "Running"
        sc.start(T0)
        sc.layer("reproduction", T0)
        sc.call(T0 + HOUR, "reproduction")
        sc.call(T0 + 3 * HOUR, "reproduction")
        rep = self.report(str(T0 + 2 * HOUR), now=T0 + 3 * HOUR)
        self.assertEqual([(s["layer"], s["outcome"], s["wall_ms"], s["began_before_window"]) for s in rep["stages"]], [("reproduction", "running", HOUR, True)])
        self.assertIn("  reproduction   running, 1h00m so far in the window\n", runreport.text(rep))
        sc.run["status"] = "Completed"
        sc.finish("reproduction", T0 + 4 * HOUR)
        rep = self.report(str(T0 + 2 * HOUR))
        self.assertEqual([(s["outcome"], s["wall_ms"]) for s in rep["stages"]], [("Succeeded", 2 * HOUR)])

    def test_what_a_process_left_open_ended_with_it(self):
        sc = self.scan
        sc.start(T0, ("reproduction",))
        sc.layer("reproduction", T0)
        sc.note(T0 + MIN, "usage limit reached for model-a (rate limited); holding its calls, probing every 300s; other models continue")
        sc.call(T0 + 2 * HOUR, "reproduction")
        # The process stopped without a word; the scan was started again.
        sc.start(T0 + 5 * HOUR, ("reproduction",))
        sc.layer("reproduction", T0 + 5 * HOUR)
        sc.run["status"] = "Running"
        sc.call(T0 + 6 * HOUR, "reproduction")
        rep = self.report("all", now=T0 + 6 * HOUR)
        self.assertEqual([(s["outcome"], s["wall_ms"]) for s in rep["stages"]], [("no end recorded", 2 * HOUR), ("running", HOUR)])
        self.assertEqual([(h["start_ms"], h["end_ms"], h["lifted"]) for h in rep["holds"]], [(T0 + MIN, T0 + 2 * HOUR, False)], "the hold ended with its process")
        self.assertEqual(self.found(rep, "layer failed"), ["reproduction started at 11-18 11:06 and has no end recorded: its process stopped first"])


class Tokens(Scratch):
    def test_fresh_and_total_by_layer_model_and_tier(self):
        sc = self.scan
        sc.start(T0, ("discovery", "reproduction"), resumed=False)
        sc.layer("discovery", T0, T0 + 10)
        sc.layer("reproduction", T0 + 10, T0 + 20)
        sc.call(T0 + 1, "discovery", model="model-s", tier="strong", prompt=10000, completion=1000, cached=6000)
        sc.call(T0 + 2, "discovery", model="model-c", tier="cheap", prompt=2000, completion=100, cached=0)
        sc.call(T0 + 3, "reproduction", model="model-s", tier="cheap", prompt=4000, completion=300, cached=1000)
        rep = self.report()
        t = rep["tokens"]
        self.assertEqual({k: (v["calls"], v["fresh"], v["total"]) for k, v in t["layer"].items()}, {"discovery": (2, 7100, 13100), "reproduction": (1, 3300, 4300)})
        self.assertEqual({k: (v["fresh"], v["total"]) for k, v in t["model"].items()}, {"model-s": (8300, 15300), "model-c": (2100, 2100)})
        self.assertEqual({k: v["fresh"] for k, v in t["tier"].items()}, {"strong": 5000, "cheap": 5400})
        self.assertEqual((t["all"]["calls"], t["all"]["fresh"], t["all"]["total"]), (3, 10400, 17400))
        text = runreport.text(rep)
        self.assertIn("  discovery                         2       7 k      13 k       -       -          -       -", text)
        self.assertIn("  all                               3      10 k      17 k", text)
        self.assertIn("  model model-s                     2       8 k      15 k", text)

    def test_agents_beside_their_layer(self):
        sc = self.scan
        sc.start(T0)
        cid, _ = sc.cluster("f", T0 // 1000)
        # Two tool calls in each of two steps, and one in the third: 5/3 a step.
        sc.attempt(T0, cid, "f", 1, [[READ, READ], [READ, WRITE], [RAN]])
        sc.refused_attempt(T0 + HOUR, cid, "f", 2)
        g = self.report()["agents"]["reproduction"]
        self.assertEqual((g["agents"], g["steps"], g["tool_calls"], g["refused"]), (2, 3, 5, 1))
        self.assertIn("  reproduction                      3       2 k       3 k       2       3       1.67       1", runreport.text(self.report()))


class Reproduction(Scratch):
    def setUp(self):
        super().setUp()
        self.scan.start(T0)
        self.scan.layer("reproduction", T0, T0 + 10 * HOUR)
        self.created = (T0 + HOUR) // 1000

    def done(self, function, **kw):
        cid, cand = self.scan.cluster(function, self.created)
        return cid, self.scan.reproducer(cid, cand, self.created + 60, **kw)

    def rows(self, since="resume"):
        rep = self.report(since)
        return rep, {r["function"]: r for r in rep["reproduction"]["rows"]}

    def test_reproduced_refused_interrupted_and_not_reproduced(self):
        self.done("matched", outcome="SanitizerError", matched=True, signature=SIG)
        self.done("matched-after-a-refusal", outcome="SanitizerError", matched=True, signature=SIG, notes="%s; %s" % (REFUSED % 2, REFUSED % 3), iterations=4)
        self.done("flagged", refused=True, iterations=4)
        self.done("flagged-false-but-noted", refused=False, notes="%s; %s" % (REFUSED % 1, REFUSED % 2), iterations=2)
        self.done("twice", notes="%s; %s" % (REFUSED % 3, REFUSED % 4), iterations=4)
        self.done("once-in-one", notes=REFUSED % 1, iterations=1)
        self.done("once-in-three", notes=REFUSED % 3, iterations=3)
        self.done("cut", interrupted=True)
        self.done("cut-by-its-notes", notes="model unavailable: claude -p exceeded 600s")
        self.done("cut-but-matched", outcome="AssertionFailure", matched=True, interrupted=True, signature=ASSERTED)
        # A matched record is never refused, whatever its notes say.
        self.done("matched-with-no-signal", outcome="NotReproduced", matched=True, notes="%s; %s" % (REFUSED % 1, REFUSED % 2), iterations=2)
        self.scan.progress(T0 + 9 * HOUR, 11, 11)
        rep, rows = self.rows()
        self.assertEqual({f: r["outcome"] for f, r in rows.items()}, {
            "matched": "reproduced", "matched-after-a-refusal": "reproduced", "flagged": "refused", "flagged-false-but-noted": "refused", "twice": "refused",
            "once-in-one": "refused", "once-in-three": "not reproduced", "cut": "interrupted", "cut-by-its-notes": "interrupted", "cut-but-matched": "reproduced",
            "matched-with-no-signal": "not reproduced"})
        rp = rep["reproduction"]
        self.assertEqual((rp["done"], rp["reproduced"], rp["refused"], rp["interrupted"], rp["not_reproduced"]), (11, 3, 4, 2, 2))
        self.assertEqual(rp["signals"], {"asan heap-buffer-overflow": 2, "assertion": 1})
        self.assertEqual((rp["clusters"], rp["counted_by"]), (11, "the layer"))
        text = runreport.text(rep)
        self.assertIn("reproduction: 11 of 11 cluster(s) done", text)
        self.assertIn("  reproduced 3, refused 4, interrupted 2, not reproduced 2", text)
        self.assertIn("  signals matched: asan heap-buffer-overflow 2, assertion 1", text)

    def test_a_record_that_does_not_rebuild_its_reproducer_is_counted_apart_from_flaky_ones(self):
        self.done("repeated", outcome="SanitizerError", matched=True, signature=SIG)
        self.done("shaky", outcome="SanitizerError", matched=True, signature=SIG, flaky=True)
        self.done("borrowed", outcome="SanitizerError", matched=True, signature=SIG, not_self_contained=True)
        self.scan.progress(T0 + 9 * HOUR, 3, 3)
        rep, rows = self.rows()
        self.assertEqual({f: (r["flaky"], r["not_self_contained"]) for f, r in rows.items()}, {"repeated": (False, False), "shaky": (True, False), "borrowed": (False, True)})
        rp = rep["reproduction"]
        self.assertEqual((rp["reproduced"], rp["flaky"], rp["not_self_contained"]), (3, 1, 1))
        self.assertIn("  reproduced 3 (1 flaky, 1 whose files and commands do not rebuild the reproducer), refused 0", runreport.text(rep))

    def test_a_record_from_before_the_flag_is_read_by_the_scoreboards_rule(self):
        # One version of the agent counted refusals again after an answered
        # iteration: two refusals apart, then attempts that went on and
        # concluded. Its last iteration was answered, so it is not refused.
        self.done("two-then-concluded", notes="%s; %s" % (REFUSED % 1, REFUSED % 3), iterations=5)
        self.done("the-second-ended-it", notes="%s; %s" % (REFUSED % 2, REFUSED % 4), iterations=4)
        self.scan.progress(T0 + 9 * HOUR, 2, 2)
        rep, rows = self.rows()
        self.assertEqual({f: r["outcome"] for f, r in rows.items()}, {"two-then-concluded": "not reproduced", "the-second-ended-it": "refused"})
        self.assertEqual((rep["reproduction"]["refused"], rep["reproduction"]["not_reproduced"]), (1, 1))

    def test_per_cluster_tokens_attempts_and_steps(self):
        sc = self.scan
        for i, (function, n) in enumerate((("one", 1), ("two", 2), ("three", 3))):
            cid, cand = sc.cluster(function, self.created)
            t = T0 + (i + 1) * HOUR
            for k in range(n):
                _, t = sc.attempt(t, cid, function, k + 1, [[READ], [WRITE], [RAN]], tokens=(1000 * (i + 1), 100, 500))
            sc.reproducer(cid, cand, t // 1000 + 1, runs=[run_record(k) for k in range(n)], iterations=n)
        sc.ev("layer_progress", T0 + 9 * HOUR, "reproduction", what="clusters", done=3, total=5)
        rep, rows = self.rows()
        # A call of cluster i is fresh 1000(i+1) - 500 + 100 and 1000(i+1) + 100 in all; a cluster made 3 calls an attempt.
        self.assertEqual({f: (r["fresh"], r["total"], r["attempts"], r["steps"]) for f, r in rows.items()},
                         {"one": (3 * 600, 3 * 1100, 1, 3), "two": (6 * 1600, 6 * 2100, 2, 6), "three": (9 * 2600, 9 * 3100, 3, 9)})
        pc = rep["reproduction"]["per_cluster"]
        self.assertEqual((pc["fresh_tokens"]["median"], pc["fresh_tokens"]["p90"], pc["fresh_tokens"]["max"]), (9600, 23400, 23400))
        self.assertEqual((pc["attempts"]["median"], pc["steps"]["max"]), (2, 9))
        self.assertEqual(rep["reproduction"]["clusters"], 5, "the layer's own count of clusters")
        self.assertIn("  per cluster done, median / p90 / max: fresh tokens 10 k / 23 k / 23 k; attempts 2 / 3 / 3; steps 6 / 9 / 9", runreport.text(rep))

    def test_a_cluster_s_figures_are_summed_over_the_window(self):
        sc = self.scan
        cid, cand = sc.cluster("again", self.created)
        sc.attempt(T0 + HOUR, cid, "again", 1, [[READ]] * 3)
        sc.reproducer(cid, cand, (T0 + 2 * HOUR) // 1000, notes="model unavailable: " + TIMEOUT, interrupted=True)
        sc.start(T0 + 3 * HOUR)
        sc.layer("reproduction", T0 + 3 * HOUR, T0 + 5 * HOUR)
        _, t = sc.attempt(T0 + 3 * HOUR, cid, "again", 1, [[WRITE], [RAN]])
        # Made again: the new record takes the old one's place.
        sc.records["reproducers"][-1].update(notes="", interrupted=False, created_at=t // 1000 + 1, runs=[run_record(0)])
        rep = self.report("all")
        row = next(r for r in rep["reproduction"]["rows"] if r["function"] == "again")
        # Three calls of the first run and two of the second, each 700 fresh.
        self.assertEqual((row["state"], row["attempts"], row["steps"], row["fresh"], row["again"]), ("done", 2, 5, 5 * 700, True))
        self.assertEqual(rep["tokens"]["layer"]["reproduction"]["fresh"], 5 * 700)
        self.assertIn("per cluster done (over all its runs), median / p90 / max: fresh tokens 4 k / 4 k / 4 k; attempts 2 / 2 / 2", runreport.text(rep))
        # The last start alone: its own attempt.
        row = next(r for r in self.report()["reproduction"]["rows"] if r["function"] == "again")
        self.assertEqual((row["state"], row["attempts"], row["fresh"]), ("done", 1, 2 * 700))

    def test_the_cluster_cap_and_the_attempt_it_bound_at(self):
        sc = self.scan
        cid, cand = sc.cluster("capped", self.created)
        _, t = sc.attempt(T0 + HOUR, cid, "capped", 1, [[READ], [WRITE], [RAN]])
        _, t = sc.attempt(t, cid, "capped", 2, [[READ]], outcome="error: " + CAP)
        sc.reproducer(cid, cand, t // 1000 + 1, runs=[run_record(0)], iterations=2, notes="stopped: " + CAP)
        rep, rows = self.rows()
        cap = rep["reproduction"]["cap"]
        self.assertEqual((cap["hits"], cap["of"], cap["at_attempt"]["median"]), (1, 2500000, 2))
        self.assertEqual(rows["capped"]["ended"], "cap")
        self.assertEqual(rep["agents"]["reproduction"]["capped"], 1)
        self.assertIn("the cluster cap of 2.5 M fresh tokens stopped 1 cluster(s), at attempt 2", runreport.text(rep))

    def test_why_each_unmatched_cluster_ended(self):
        sc = self.scan
        cases = [
            ("never-wrote", [[[READ], [READ]]], dict(runs=[], files=[])),
            ("wrote-not-ran", [[[READ], [WRITE], [NOT_HEX]]], dict(runs=[])),
            ("never-built", [[[WRITE], [FAILED_BUILD]]], dict(runs=[run_record(0, executions=0)])),
            ("unreached", [[[WRITE], [RAN]]], dict(runs=[run_record(0, known=True, file=False)])),
            ("reached", [[[WRITE], [RAN]]], dict(runs=[run_record(0, function=True)])),
            ("other-signal", [[[WRITE], [RAN]]], dict(runs=[run_record(0, outcome="HangTimeout", signature={"tool": "timeout", "kind": "hang", "frames": [], "headline": ""})])),
            ("no-coverage", [[[WRITE], [RAN]]], dict(runs=[run_record(0, known=False, file=False)])),
            ("stopped", [[[WRITE], [RAN]]], dict(runs=[run_record(0)], notes="layer deadline reached")),
            ("skipped", [[[WRITE], [RAN]]], dict(runs=[run_record(0)], notes="skipped by the operator")),
            ("budget", [[[WRITE], [RAN]]], dict(runs=[run_record(0)], notes="stopped: token budget exhausted: 10 of 5 fresh tokens used this scan (pipeline.max_tokens_per_scan; cache reads are not counted)")),
            ("capped", [[[WRITE], [RAN]], [[READ]]], dict(runs=[run_record(0)], notes="stopped: " + CAP)),
            # The agent's own stop, before what its runs gave (one hung).
            ("non-viable", [[[WRITE], [RAN]]], dict(runs=[run_record(0, known=True, file=False, outcome="HangTimeout")], non_viable=True,
                                                     notes="non-viable: the candidate's file was never executed in 3 iteration(s); ")),
        ]
        t = T0 + HOUR
        for function, attempts, kw in cases:
            cid, cand = sc.cluster(function, self.created)
            for n, steps in enumerate(attempts, 1):
                _, t = sc.attempt(t, cid, function, n, steps)
            sc.reproducer(cid, cand, t // 1000 + 1, iterations=len(attempts), **kw)
        cid, cand = sc.cluster("refused", self.created)
        _, t = sc.refused_attempt(t, cid, "refused", 1)
        _, t = sc.refused_attempt(t, cid, "refused", 2)
        sc.reproducer(cid, cand, t // 1000 + 1, iterations=2, runs=[], files=[], notes="%s; %s" % (REFUSED % 1, REFUSED % 2))
        cid, cand = sc.cluster("interrupted", self.created)
        _, t = sc.refused_attempt(t, cid, "interrupted", 1, error=TIMEOUT)
        sc.reproducer(cid, cand, t // 1000 + 1, runs=[], files=[], notes="model unavailable: " + TIMEOUT, interrupted=True)
        rep, rows = self.rows()
        self.assertEqual({f: r["ended"] for f, r in rows.items()}, {
            "never-wrote": "never wrote a reproducer", "wrote-not-ran": "wrote but never ran", "never-built": "never built",
            "unreached": "ran without reaching the candidate's function", "reached": "reached the function without a signal", "other-signal": "ran with another signal",
            "no-coverage": "ran without coverage", "stopped": "stopped", "skipped": "stopped", "budget": "scan budget", "capped": "cap", "refused": "refused",
            "interrupted": "interrupted", "non-viable": "non-viable"})
        ended = rep["reproduction"]["ended"]
        self.assertEqual(list(ended), [c for c in runreport.ENDED if c in ended], "in the order of the classes")
        self.assertEqual(rows["never-built"]["builds_failed"], 1)
        text = runreport.text(rep)
        self.assertIn("  why the 14 unmatched ended: interrupted 1, refused 1, cap 1, scan budget 1, stopped 2, non-viable 1, never wrote a reproducer 1,", text)
        self.assertIn("    wrote but never ran 1, never built 1, ran with another signal 1, reached the function without a signal 1,\n"
                      "    ran without reaching the candidate's function 1, ran without coverage 1\n", text)

    def test_a_campaign_writes_its_harness_and_runs_and_one_replayed_by_none_ended_so(self):
        sc = self.scan
        t = T0 + HOUR
        for function, steps, kw in (
                # Reproduced through a campaign's replay, which the record keeps with its campaign, and its confirmation.
                ("replayed", [[READ]] * 6 + [[FUZZED], [FUZZ_REPLAYED]],
                 dict(outcome="SanitizerError", matched=True, signature=SIG, files=[".ngnomes-repro/fuzz-0123abcd.c", ".ngnomes-repro/ngnomes_replay.c", ".ngnomes-repro/crash-836203944f4c.hex"],
                      runs=[dict(run_record(0, outcome="SanitizerError", matched=True, signature=SIG, function=True, **REPLAY), campaign=1),
                            dict(run_record(1, outcome="SanitizerError", matched=True, signature=SIG, function=True, **REPLAY), campaign=1)],
                      fuzz=[{"iteration": 0, "ended": "nothing_found"}, {"iteration": 0, "ended": "crash"}])),
                # Two campaigns that ran, neither replayed.
                ("fuzzed", [[READ]] * 6 + [[FUZZED], [FUZZED]], dict(runs=[], files=[], fuzz=[{"iteration": 0, "ended": "nothing_found"}, {"iteration": 0, "ended": "crash"}])),
                # A harness that did not build ran no campaign.
                ("unbuilt", [[READ]] * 7 + [[FUZZ_UNBUILT]], dict(runs=[], files=[], fuzz=[{"iteration": 0, "ended": "build_failed"}])),
                # A call the tool refused wrote and ran nothing.
                ("refused-call", [[READ]] * 7 + [[FUZZ_REFUSED]], dict(runs=[], files=[]))):
            cid, cand = sc.cluster(function, self.created)
            _, t = sc.attempt(t, cid, function, 1, steps)
            sc.reproducer(cid, cand, t // 1000 + 1, **kw)
        rep, rows = self.rows()
        self.assertEqual({f: (r["writes"], r["runs"], r["ran"]) for f, r in rows.items()},
                         {"replayed": (2, 2, True), "fuzzed": (2, 2, True), "unbuilt": (1, 1, True), "refused-call": (0, 0, False)})
        self.assertEqual({f: r["outcome"] if r["outcome"] == "reproduced" else r["ended"] for f, r in rows.items()},
                         {"replayed": "reproduced", "fuzzed": "fuzzed without a replay", "unbuilt": "never built", "refused-call": "never wrote a reproducer"})
        self.assertEqual([a["text"].split(" [")[0] for a in rep["anomalies"] if a["kind"] == "no write"], ["reproduce: refused-call (iteration 1)"])
        self.assertIn("fuzzed without a replay 1, never built 1", runreport.text(rep))

    def test_the_clusters_that_spent_most_without_running_and_the_refusals_by_model(self):
        sc = self.scan
        t = T0 + HOUR
        for function, tokens in (("reader", 9000), ("thinker", 20000), ("runner", 50000)):
            cid, cand = sc.cluster(function, self.created)
            steps = [[READ]] * 4 if function != "runner" else [[WRITE], [RAN]]
            _, t = sc.attempt(t, cid, function, 1, steps, tokens=(tokens, 0, 0))
            sc.reproducer(cid, cand, t // 1000 + 1, runs=[run_record(0)] if function == "runner" else [], files=[] if function != "runner" else ["r.c"])
        cid, cand = sc.cluster("refused", self.created)
        _, t = sc.attempt(t, cid, "refused", 1, [[READ]], model="model-b")
        sc.refused_attempt(t, cid, "refused", 2, error=REFUSAL)
        sc.refused_attempt(t + MIN, cid, "refused", 3, error="llm provider error: the provider flagged this request under its usage policy")
        sc.reproducer(cid, cand, (t + 2 * MIN) // 1000, iterations=3, runs=[], files=[], notes="%s; %s" % (REFUSED % 2, REFUSED % 3))
        # A patch attempt the provider refused counts with the others.
        sc.refused_attempt(t + 2 * MIN, ident(), "copy_items", 1, layer="patch", kind="patch")
        rep = self.report()
        spent = rep["reproduction"]["spent_without_running"]
        self.assertEqual([r["function"] for r in spent], ["thinker", "reader", "refused"])
        self.assertEqual(spent[0]["fresh"], 4 * 20000)
        refusals = rep["refusals"]
        self.assertEqual((refusals["refused"], refusals["attempts"]), (3, 7))
        self.assertEqual(refusals["by_model"], {"Opus 9.9": 2, "unnamed": 1}, "the name the provider gave, else the model that answered the attempt, else none")
        self.assertEqual(refusals["by_layer"], {"reproduction": 2, "patch": 1})
        self.assertEqual(rep["agents"]["reproduction"]["refused"], 2)
        text = runreport.text(rep)
        self.assertIn("  refused by the provider's safeguards: 3 of 7 agent(s); by the model the refusal names: Opus 9.9 2, unnamed 1", text)
        self.assertIn("  most spent without running a reproducer: thinker 80 k in 1 attempt(s), never wrote a reproducer; reader 36 k in 1 attempt(s), never wrote", text)

    def test_a_refusal_names_the_model_that_answered_the_attempt_when_the_provider_names_none(self):
        sc = self.scan
        cid, _ = sc.cluster("f", self.created)
        sc.attempt(T0 + HOUR, cid, "f", 1, [[READ]], model="model-b", outcome="error: llm provider error: request flagged by the content filter")
        self.assertEqual(self.report()["refusals"]["by_model"], {"model-b": 1})

    def test_a_promoted_record_is_not_its_cluster_s_own(self):
        cid, rec = self.done("origin", runs=[run_record(0, outcome="HangTimeout")])
        self.scan.reproducer(cid, ident(), self.created + 70, outcome="SanitizerError", matched=True, signature=SIG,
                             notes="promoted from an unexpected signal while reproducing " + rec["candidate"])
        rep, rows = self.rows()
        self.assertEqual((rows["origin"]["outcome"], rep["reproduction"]["reproduced"]), ("not reproduced", 0))
        self.assertEqual(rep["reproduction"]["promoted"], {"asan heap-buffer-overflow": 1})
        self.assertIn("unexpected signals promoted to candidates: asan heap-buffer-overflow 1", runreport.text(rep))

    def test_a_cluster_with_no_record_is_in_progress_left_remade_or_gone(self):
        sc = self.scan
        # The layer at work: its end is not recorded yet.
        sc.events = [e for e in sc.events if e["event"] != "layer_finished"]
        sc.run["status"] = "Running"
        cid, cand = sc.cluster("working", self.created)
        sc.attempt(T0 + HOUR, cid, "working", 1, [[READ]])
        sc.ev("agent_started", T0 + 2 * HOUR, "reproduction", ident(), cid, label="reproduce: working (iteration 2)", max_steps=12)
        rep, rows = self.rows()
        self.assertEqual(rows["working"]["state"], "in progress", "an attempt has not ended")
        sc.events.pop()
        rep, rows = self.rows()
        self.assertEqual(rows["working"]["state"], "in progress", "between two attempts of a running layer")
        # The layer ended (an operator's cancel) and its attempt with it, unrecorded.
        sc.ev("agent_started", T0 + 2 * HOUR, "reproduction", ident(), cid, label="reproduce: working (iteration 2)", max_steps=12)
        sc.finish("reproduction", T0 + 3 * HOUR, 'Failed("cancelled by the operator")')
        sc.run["status"] = "Cancelled"
        rep, rows = self.rows()
        self.assertEqual(rows["working"]["state"], "left", "the run ended")
        self.assertIn("reproduction: 0 of at least 1 cluster(s) done, 1 left without a record by a run that ended", runreport.text(rep))
        # A later run clustered its candidate afresh: that cluster takes its place.
        sc.records["clusters"].append(dict(sc.records["clusters"][-1], id=ident(), created_at=(T0 + 5 * HOUR) // 1000))
        rep, rows = self.rows("all")
        self.assertEqual((rows["working"]["state"], rep["reproduction"]["left"], rep["reproduction"]["remade"]), ("remade", 0, 1))
        sc.records["clusters"].pop()
        # The store no longer holds the cluster: an earlier run's, since replaced.
        sc.records["clusters"] = []
        rep, rows = self.rows()
        self.assertEqual((rows["working"]["state"], rep["reproduction"]["gone"], rep["reproduction"]["in_progress"]), ("gone", 1, 0))
        self.assertIn("; 1 of an earlier run no longer stored", runreport.text(rep))

    def test_two_runs_read_whole_count_each_cluster_once(self):
        sc = Scan(os.path.join(self.tmp, "two"))
        self.scan = sc
        sc.run["status"] = "Completed"
        # Run 1: three clusters; one reproduced, one cut short by the model,
        # the third still at work when the operator cancelled.
        sc.start(T0, ("reproduction",), resumed=False)
        sc.layer("reproduction", T0)
        made = T0 // 1000
        a, ca = sc.cluster("alpha", made)
        b, cb = sc.cluster("beta", made)
        c, cc = sc.cluster("gamma", made)
        _, t = sc.attempt(T0 + MIN, a, "alpha", 1, [[WRITE], [RAN]])
        sc.reproducer(a, ca, t // 1000 + 1, runs=[run_record(0)], outcome="SanitizerError", matched=True, signature=SIG)
        sc.progress(t + 1000, 1, 3)
        _, t = sc.attempt(t + MIN, b, "beta", 1, [[READ]] * 3)
        sc.progress(t + 1000, 2, 3)
        sc.ev("agent_started", t + MIN, "reproduction", ident(), c, label="reproduce: gamma (iteration 1)", max_steps=8)
        sc.finish("reproduction", T0 + 4 * HOUR, 'Failed("cancelled by the operator")')
        # Run 2: beta made again (its new record took the old one's place),
        # gamma's candidate clustered afresh, and a new cluster.
        sc.start(T0 + 5 * HOUR, ("reproduction",))
        sc.layer("reproduction", T0 + 5 * HOUR)
        c2 = ident()
        sc.records["clusters"].append(dict(sc.records["clusters"][-1], id=c2, created_at=(T0 + 5 * HOUR) // 1000))
        d, cd = sc.cluster("delta", (T0 + 5 * HOUR) // 1000)
        t = T0 + 5 * HOUR + MIN
        _, t = sc.attempt(t, b, "beta", 1, [[WRITE], [RAN]])
        sc.reproducer(b, cb, t // 1000 + 1, runs=[run_record(0)], outcome="SanitizerError", matched=True, signature=SIG)
        sc.progress(t + 1000, 1, 3)
        _, t = sc.attempt(t + MIN, c2, "gamma", 1, [[WRITE], [RAN]])
        sc.reproducer(c2, cc, t // 1000 + 1, runs=[run_record(0)])
        sc.progress(t + 1000, 2, 3)
        _, t = sc.attempt(t + MIN, d, "delta", 1, [[WRITE], [RAN]])
        sc.reproducer(d, cd, t // 1000 + 1, runs=[run_record(0)], outcome="SanitizerError", matched=True, signature=SIG)
        sc.progress(t + 1000, 3, 3)
        sc.finish("reproduction", t + MIN)
        rep = self.report("all")
        rp = rep["reproduction"]
        # Four candidates: alpha, beta, gamma (clustered twice) and delta.
        self.assertEqual((rp["clusters"], rp["counted_by"], rp["runs"], rp["done"], rp["left"], rp["remade"]), (4, "the runs", 2, 4, 0, 1))
        self.assertEqual((rp["reproduced"], rp["not_reproduced"]), (3, 1))
        rows = {r["cluster"]: r for r in rp["rows"]}
        self.assertEqual((rows[b]["attempts"], rows[b]["steps"], rows[b]["fresh"], rows[b]["again"]), (2, 5, 5 * 700, True), "beta over both runs")
        self.assertEqual(rows[c]["state"], "remade")
        text = runreport.text(rep)
        self.assertIn("reproduction: 4 of 4 cluster(s) done over 2 runs\n", text)
        self.assertIn("  made again: 1 (done 1: reproduced 1)\n", text)
        # The last run alone: the layer's own count of what it queued.
        rp = self.report()["reproduction"]
        self.assertEqual((rp["clusters"], rp["counted_by"], rp["runs"], rp["done"]), (3, "the layer", 1, 3))

    def test_a_retry_of_refused_clusters_that_was_cancelled_keeps_their_records(self):
        sc = self.scan
        sc.events, sc.run["status"] = [], "Cancelled"
        sc.start(T0, ("reproduction",), resumed=False)
        sc.layer("reproduction", T0)
        t, ids = T0, []
        for i in range(5):
            cid, cand = sc.cluster("f%d" % i, T0 // 1000)
            if i < 3:
                _, t = sc.attempt(t, cid, "f%d" % i, 1, [[WRITE], [RAN]])
                sc.reproducer(cid, cand, t // 1000 + 1, runs=[run_record(0)], outcome="SanitizerError", matched=True, signature=SIG)
            else:
                _, t = sc.refused_attempt(t, cid, "f%d" % i, 1)
                _, t = sc.refused_attempt(t, cid, "f%d" % i, 2)
                sc.reproducer(cid, cand, t // 1000 + 1, iterations=2, runs=[], files=[], refused=True, notes="%s; %s" % (REFUSED % 1, REFUSED % 2))
            sc.progress(t + 1000, i + 1, 5)
            ids.append(cid)
        sc.finish("reproduction", t + MIN)
        # retry_refused: the two refused clusters are made again; the operator cancels during their first attempts.
        t2 = T0 + 6 * HOUR
        sc.start(t2, ("reproduction",))
        sc.layer("reproduction", t2)
        for cid, n in ((ids[3], 3), (ids[4], 4)):
            sc.ev("agent_started", t2 + 1000, "reproduction", ident(), cid, label="reproduce: f%d (iteration 1)" % n, max_steps=8)
        sc.finish("reproduction", t2 + HOUR, 'Failed("cancelled by the operator")')
        rp = self.report("all")["reproduction"]
        self.assertEqual((rp["done"], rp["reproduced"], rp["refused"], rp["left"], rp["in_progress"]), (5, 3, 2, 0, 0), "the store's records stand")
        self.assertEqual(rp["again"], {"clusters": 2, "done": {}, "in_progress": 0, "cut_short": {"refused": 2}})
        self.assertEqual([r["state"] for r in rp["rows"] if r["cut_short"]], ["done", "done"])
        text = runreport.text(self.report("all"))
        self.assertIn("  reproduced 3, refused 2, interrupted 0, not reproduced 0\n", text)
        self.assertIn("  made again: 2 (cut short 2, the earlier record standing: refused 2)\n", text)
        # The last start: its two attempts wrote nothing, and the records from before it stand.
        rep = self.report()
        rp = rep["reproduction"]
        self.assertEqual((rp["done"], rp["cut_short"], rp["left"], rp["refused"]), (0, 2, 0, 0))
        self.assertIn("reproduction: 0 of at least 2 cluster(s) done, 2 made again and cut short\n", runreport.text(rep))
        # While the retry runs, the records it is to replace count for nothing.
        sc.events.pop()
        sc.run["status"] = "Running"
        rp = self.report("all", now=t2 + 2 * MIN)["reproduction"]
        self.assertEqual((rp["done"], rp["refused"], rp["in_progress"], rp["again"]["in_progress"]), (3, 0, 2, 2))

    def test_before_the_layer_counts_its_clusters_the_count_is_a_floor(self):
        sc = self.scan
        sc.events = [e for e in sc.events if e["event"] != "layer_finished"]
        sc.run["status"] = "Running"
        # Two clusters stored by an earlier run and made again, and three made by this one, none finished.
        old = [sc.cluster("old%d" % i, (T0 - 2 * HOUR) // 1000)[0] for i in range(2)]
        for i in range(3):
            sc.cluster("new%d" % i, T0 // 1000)
        for i, cid in enumerate(old):
            sc.ev("agent_started", T0 + MIN, "reproduction", ident(), cid, label="reproduce: old%d (iteration 1)" % i, max_steps=8)
        rep = self.report(now=T0 + 2 * MIN)
        rp = rep["reproduction"]
        self.assertEqual((rp["clusters"], rp["counted_by"], rp["in_progress"]), (5, "known so far", 2))
        self.assertIn("reproduction: 0 of at least 5 cluster(s) done, 2 in progress\n", runreport.text(rep))
        # Once a cluster ends, the layer's own count.
        sc.progress(T0 + 3 * MIN, 1, 12)
        self.assertEqual(self.report(now=T0 + 4 * MIN)["reproduction"]["clusters"], 12)

    def test_an_attempt_making_a_record_again_is_in_progress(self):
        sc = self.scan
        sc.events = [e for e in sc.events if e["event"] != "layer_finished"]
        cid, cand = sc.cluster("again", self.created)
        sc.reproducer(cid, cand, self.created, notes="model unavailable: " + TIMEOUT, interrupted=True)
        sc.run["status"] = "Running"
        sc.ev("agent_started", T0 + 3 * HOUR, "reproduction", ident(), cid, label="reproduce: again (iteration 1)", max_steps=8)
        rep, rows = self.rows()
        self.assertEqual((rows["again"]["state"], rows["again"]["stands"], rep["reproduction"]["interrupted"]), ("in progress", "interrupted", 0),
                         "the record it is to replace counts for nothing meanwhile")
        self.assertIn("  made again: 1 (in progress 1)", runreport.text(rep))


class Patching(Scratch):
    def test_the_rules_for_a_refusal_and_an_accepted_patch_are_the_scoreboard_s(self):
        # One rule each: the run report reads a record as the score does.
        import setscore
        was = setscore.was_refused, setscore.accepted
        try:
            setscore.was_refused = lambda r: "the scoreboard's refusal"
            setscore.accepted = lambda v: "the scoreboard's acceptance"
            self.assertEqual((runreport.refused({}), runreport.accepted({})), ("the scoreboard's refusal", "the scoreboard's acceptance"))
        finally:
            setscore.was_refused, setscore.accepted = was

    def test_accepted_not_accepted_interrupted_and_the_failing_criteria(self):
        sc = self.scan
        sc.start(T0)
        good = {"applies": True, "compiles": True, "repro_mitigated": True, "tests_pass": True, "landmarks_still_reached": True, "no_new_signal": True,
                "regression_test_required": True, "regression_test_kind": "ProjectSuite", "regression_test_fails_before": True, "regression_test_passes_after": True,
                "circumvention_flags": [], "lint_clean": None, "judge": {"verdict": "root_cause", "reasoning": "", "model": "model-s"}, "judge_required": True, "further_signals": []}
        created = T0 // 1000 + 60

        def patch(validation, notes="", **kw):
            sc.records["patches"].append(dict({"id": ident(), "candidate": ident(), "cluster": ident(), "diff": "", "rationale": "", "root_cause": None, "files_changed": [],
                                               "regression_test": None, "regression_test_command": None, "validation": validation, "iterations": 1, "artifacts": [],
                                               "notes": notes, "created_at": created}, **kw))
        patch(good)
        patch(dict(good, repro_mitigated=False, judge={"verdict": "superficial", "reasoning": "", "model": "m"}))
        patch(dict(good, regression_test_fails_before=None, regression_test_passes_after=None, circumvention_flags=["deletes the guard at a.c:10"]))
        patch(dict(good, judge=None), notes="")
        patch({}, notes="the last edits were never validated")
        patch({}, notes="model unavailable: claude -p exceeded 600s")
        patch(dict(good, tests_pass=False), interrupted=True)
        rep = self.report()
        p = rep["patch"]
        self.assertEqual((p["accepted"], p["not_accepted"], p["interrupted"]), (1, 4, 2))
        self.assertEqual(p["failing"], {"a reproducer still fires": 1, "judge: superficial": 1, "no regression test": 1, "screen": 1, "never reviewed by the judge": 1,
                                        "not validated": 1})
        self.assertEqual(runreport.failures(dict(good, landmarks_still_reached=False, lint_clean=False)),
                         ["the reproduced path no longer executes (deleted, not fixed)", "the project's lint reports new findings"])
        self.assertTrue(runreport.accepted(dict(good, judge=None, judge_required=False, regression_test_required=False, regression_test_fails_before=None, regression_test_passes_after=None)))
        self.assertFalse(runreport.accepted(dict(good, regression_test_fails_before=False)))
        text = runreport.text(rep)
        self.assertIn("patch: 1 accepted, 4 not accepted, 2 interrupted", text)
        self.assertIn("  failing: a reproducer still fires 1, judge: superficial 1, no regression test 1, screen 1, never reviewed by the judge 1, not validated 1", text)

    def test_no_patch_record_no_patch_section(self):
        self.scan.start(T0)
        self.assertNotIn("patch:", runreport.text(self.report()))


class Anomalies(Scratch):
    def setUp(self):
        super().setUp()
        self.scan.start(T0)
        self.scan.layer("reproduction", T0, T0 + 10 * HOUR)

    def test_an_attempt_that_only_read(self):
        sc = self.scan
        cid, _ = sc.cluster("reader", T0 // 1000)
        reader, t = sc.attempt(T0, cid, "reader", 1, [[READ]] * 8)
        # Eight steps that run the same files with new peer scripts write nothing and are at work.
        peers = [[("run_reproducer", {"build": "", "run": ".ngnomes-repro/repro", "peer": {"replies": [{"hex": "%02x" % i}]}}, RAN[2])] for i in range(8)]
        sc.attempt(t, cid, "reader", 2, peers)
        sc.attempt(t + HOUR, cid, "reader", 3, [[READ]] * 7)
        sc.attempt(t + 2 * HOUR, cid, "reader", 4, [[READ]] * 7 + [[FAILED_BUILD]])
        sc.attempt(t + 3 * HOUR, cid, "reader", 1, [[READ]] * 9, kind="root cause")
        patcher, _ = sc.attempt(t + 4 * HOUR, cid, "reader", 1, [[READ]] * 9, kind="patch", layer="patch")
        rep = self.report()
        found = [a for a in rep["anomalies"] if a["kind"] == "no write"]
        self.assertEqual([a["agent"] for a in found], [reader, patcher])
        self.assertEqual(found[0]["text"], "reproduce: reader (iteration 1) [cluster %s, agent %s]: 8 steps, nothing written or run" % (cid[:8], reader[:8]))
        self.assertEqual(found[0]["cluster"], cid)

    def test_the_same_run_three_times_in_a_row_with_nothing_written_between(self):
        sc = self.scan
        cid, cand = sc.cluster("runner", T0 // 1000)
        long = {"build": "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro", "run": ".ngnomes-repro/repro",
                "peer": {"replies": [{"hex": "00" * 200}]}}
        args = json.dumps(long, separators=(",", ":"), sort_keys=True)[:400] + "…"     # as the event keeps it
        call = ("run_reproducer", args, RAN[2])
        # Iteration 1: three runs whose peer scripts differ past what the event
        # kept, then a write and two more. Iteration 2: the same run three times.
        _, t = sc.attempt(T0, cid, "runner", 1, [[WRITE], [call], [call], [call], [WRITE], [call], [call]])
        a2, t = sc.attempt(t, cid, "runner", 2, [[call], [READ], [call], [NOT_HEX], [call]])
        peer = lambda n: {"named": {"greeting": "", "greeting_hex": "", "replies": [{"send": "", "hex": "00" * 200 + "%02x" % n, "close": False}]}, "other": None, "dial": None}
        runs = [run_record(0, peer=peer(n)) for n in (1, 2, 3, 3, 3)] + [run_record(1, peer=peer(4)) for _ in range(3)]
        sc.reproducer(cid, cand, t // 1000 + 1, runs=runs, iterations=2)
        rep = self.report()
        found = [a for a in rep["anomalies"] if a["kind"] == "same run"]
        self.assertEqual([a["agent"] for a in found], [a2], "iteration 1 ran each command at most twice with nothing written between")
        self.assertIn("run_reproducer 3 times, nothing written between: cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro ; .ngnomes-repro/repro", found[0]["text"])
        # With no record to read the runs from, cut arguments are no command.
        sc.records["reproducers"] = []
        self.assertNotIn("same run", self.kinds(self.report()))
        # Arguments the event kept whole are compared as they are.
        make = [[("run", {"command": "make -j8"}, "exit 2: make: *** [all] Error 2")]] * 3
        sc.attempt(t + HOUR, None, "build", 1, make, layer="build", kind="build")
        self.assertEqual(self.found(self.report(), "same run")[0][-len("run 3 times, nothing written between: {\"command\":\"make -j8\"}"):],
                         "run 3 times, nothing written between: {\"command\":\"make -j8\"}")

    def test_a_campaign_between_runs_of_one_driver_neither_runs_it_nor_writes_its_files(self):
        sc = self.scan
        cid, cand = sc.cluster("runner", T0 // 1000)
        long = {"build": "cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro", "run": ".ngnomes-repro/repro",
                "peer": {"replies": [{"hex": "00" * 200}]}}
        call = ("run_reproducer", json.dumps(long, separators=(",", ":"), sort_keys=True)[:400] + "…", RAN[2])
        # A campaign whose input was replayed, without a match, between the driver's first run and its next two.
        unmatched = ("fuzz_reproducer", HARNESS, FUZZ_BUILD + " — built; 412 counters instrumented campaign 1: 41 of 120 s, 22,108 executions (539/s) found: "
                     "heap-buffer-overflow (fuzzing build), at the candidate; 65 bytes --- replay against the sanitized build (judged as a run) --- outcome: NotReproduced")
        agent, t = sc.attempt(T0, cid, "runner", 1, [[WRITE], [call], [unmatched], [call], [call]])
        peer = {"named": {"greeting": "", "greeting_hex": "", "replies": [{"send": "", "hex": "00" * 200, "close": False}]}, "other": None, "dial": None}
        replay = dict(run_record(0, **REPLAY), campaign=0)
        sc.reproducer(cid, cand, t // 1000 + 1, runs=[run_record(0, peer=peer), replay, run_record(0, peer=peer), run_record(0, peer=peer)],
                      fuzz=[{"iteration": 0, "ended": "crash"}])
        found = [a for a in self.report()["anomalies"] if a["kind"] == "same run"]
        self.assertEqual([a["agent"] for a in found], [agent], "the record's runs line up with the run calls once the campaign's replay is set aside")
        self.assertIn("run_reproducer 3 times, nothing written between: cc $NGNOMES_CFLAGS .ngnomes-repro/repro.c -o .ngnomes-repro/repro ; .ngnomes-repro/repro", found[0]["text"])
        # Campaigns in a row are no command run again: the corpus carries over from one to the next.
        other, _ = sc.cluster("fuzzer", T0 // 1000)
        sc.attempt(t, other, "fuzzer", 1, [[FUZZED]] * 3)
        self.assertEqual([a["agent"] for a in self.report()["anomalies"] if a["kind"] == "same run"], [agent])

    def test_a_variant_image_without_coverage(self):
        sc = self.scan
        sc.events = sc.events[:-1]
        sc.finish("reproduction", T0 + 10 * HOUR, summary="12 candidate(s) → 5 root-cause cluster(s) (2 merged); variants: address+undefined: built img-a (1277 sanitizer symbol reference(s), "
                                                         "0 coverage note(s)); WITHOUT COVERAGE: the build could not bring the coverage flag to the compiler, and no run in this variant can "
                                                         "say what it reached | thread: reused img-t; reproduced 1 of 5 cluster(s)")
        found = self.found(self.report(), "no coverage")
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].startswith("reproduction: a variant image without coverage: address+undefined: built img-a"), found[0])
        self.assertNotIn("thread", found[0])
        # Runs that never knew what they reached say it too, while the layer runs.
        sc.events = sc.events[:-1]
        cid, cand = sc.cluster("blind", T0 // 1000)
        sc.reproducer(cid, cand, T0 // 1000 + 60, runs=[run_record(0, known=False, file=False)] * 5, sanitizer="thread")
        self.assertEqual(self.found(self.report(), "no coverage"), ["reproduction: none of the 5 runs of the thread variant had coverage: no run could say what it reached"])
        sc.records["reproducers"][-1]["runs"] = [run_record(0, known=False, file=False)] * 4
        self.assertNotIn("no coverage", self.kinds(self.report()), "four runs say too little")

    def test_a_model_that_did_not_answer(self):
        sc = self.scan
        cid, cand = sc.cluster("waiting", T0 // 1000)
        slow, t = sc.attempt(T0, cid, "waiting", 1, [[READ], [WRITE]], first_wait=2 * HOUR)
        # The same wait inside a usage-limit hold is the hold's.
        sc.note(t + 10, "usage limit reached for model-a (rate limited); holding its calls, probing every 300s; other models continue")
        _, t2 = sc.attempt(t, cid, "waiting", 2, [[READ]], first_wait=2 * HOUR)
        sc.note(t2 - 10, "usage limit lifted for model-a after 7200s; its calls continue")
        sc.refused_attempt(t2, cid, "waiting", 3, error=TIMEOUT)
        sc.reproducer(cid, cand, (t2 + MIN) // 1000, iterations=3, runs=[], notes="model unavailable: " + TIMEOUT)
        rep = self.report()
        slow_ones = [a for a in rep["anomalies"] if a["kind"] == "model slow"]
        self.assertEqual([a["agent"] for a in slow_ones], [slow])
        self.assertIn("waited 2h00m for its model", slow_ones[0]["text"])
        self.assertEqual(self.found(rep, "model unavailable"),
                         ["1 attempt(s) ended on an error of the model's provider, at 11-18 15:07 (reproduction 1), 1 cluster(s) left to a resume; it said: claude -p exceeded 600s"])
        self.assertEqual(len(self.found(rep, "model held")), 1)

    def test_attempts_the_provider_failed_say_when_and_what_it_said_most(self):
        sc = self.scan
        t = T0 + HOUR
        overloaded = "llm provider error: claude-code: giving up after 4 attempt(s): claude reported an error: API Error: 529 Overloaded"
        for i, error in enumerate((overloaded, TIMEOUT, overloaded)):
            cid, _ = sc.cluster("f%d" % i, T0 // 1000)
            _, t = sc.refused_attempt(t + 10 * MIN, cid, "f%d" % i, 1, error=error)
        self.assertEqual(self.found(self.report(), "model unavailable"),
                         ["3 attempt(s) ended on an error of the model's provider, 11-18 12:17 to 12:37 (reproduction 3); 2 said: API Error: 529 Overloaded"])

    def test_a_cluster_cut_short_with_no_attempt_in_the_window(self):
        sc = self.scan
        cid, cand = sc.cluster("cut", T0 // 1000)
        sc.reproducer(cid, cand, T0 // 1000 + 60, notes="model unavailable: " + TIMEOUT, interrupted=True)
        found = self.found(self.report(), "model unavailable")
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].startswith("1 cluster(s) cut short by the model, made again on a resume; the first, cut: model unavailable: llm provider error: "), found[0])

    def test_refusals_rising(self):
        sc = self.scan
        t = T0 + 9 * HOUR + 10 * MIN
        for i in range(4):
            cid, _ = sc.cluster("f%d" % i, T0 // 1000)
            if i == 0:
                _, t = sc.attempt(t, cid, "f0", 1, [[READ]])
            else:
                _, t = sc.refused_attempt(t, cid, "f%d" % i, 1)
        rep = self.report()
        self.assertEqual(self.found(rep, "refusals rising"), ["3 of the 4 attempts that ended in the last hour were refused by the provider's safeguards (Opus 9.9 3)"])
        # Half is not more than half.
        cid, _ = sc.cluster("g", T0 // 1000)
        sc.attempt(t, cid, "g", 1, [[READ]])
        sc.attempt(t + MIN, cid, "g", 2, [[READ]])
        self.assertNotIn("refusals rising", self.kinds(self.report()))

    def test_refusals_before_the_last_hour_are_not_rising(self):
        sc = self.scan
        t = T0 + 8 * HOUR
        for i in range(4):
            cid, _ = sc.cluster("f%d" % i, T0 // 1000)
            _, t = sc.refused_attempt(t, cid, "f%d" % i, 1)
        self.assertNotIn("refusals rising", self.kinds(self.report()), "the window ends two hours later")
        # Two attempts say too little.
        sc.events = [e for e in sc.events if e["event"] != "agent_finished" or e["ts_ms"] > T0 + 8 * HOUR + 60000]
        self.scan.finish("reproduction", T0 + 8 * HOUR + 2 * MIN)
        self.assertNotIn("refusals rising", self.kinds(self.report()))

    def test_a_panic_and_a_failed_layer(self):
        sc = self.scan
        sc.events = sc.events[:-1]
        sc.note(T0 + MIN, "a reproduction cluster failed: agent task panicked: task 7 panicked with message \"index out of bounds: the len is 0 but the index is 0\"")
        sc.finish("reproduction", T0 + 2 * MIN, outcome='Failed("agent task panicked: called `Option::unwrap()` on a `None` value")')
        rep = self.report()
        panics = self.found(rep, "panic")
        self.assertEqual(len(panics), 2)
        self.assertEqual(panics[0], 'reproduction, a note: a reproduction cluster failed: agent task panicked: task 7 panicked with message "index out of bounds: the len is 0 but the index is 0"')
        self.assertEqual(self.found(rep, "layer failed"), ["reproduction ended Failed: agent task panicked: called `Option::unwrap()` on a `None` value (11-18 11:08)"])

    def test_a_scan_that_reads_running_and_has_recorded_nothing_for_hours(self):
        sc = self.scan
        sc.events = sc.events[:-1]
        sc.call(T0 + HOUR, "reproduction")
        sc.run["status"] = "Running"
        self.assertNotIn("quiet", self.kinds(self.report(now=T0 + 2 * HOUR)))
        self.assertEqual(self.found(self.report(now=T0 + 4 * HOUR), "quiet"),
                         ["the scan reads Running but has recorded nothing for 3h00m, since 11-18 12:06: its process may have ended without recording how"])
        # A scan the operator paused is quiet by the operator's choice.
        sc.ev("paused", T0 + HOUR + MIN, paused=True)
        self.assertNotIn("quiet", self.kinds(self.report(now=T0 + 4 * HOUR)))
        sc.events.pop()
        sc.run["status"] = "Completed"
        self.assertNotIn("quiet", self.kinds(self.report(now=T0 + 4 * HOUR)))

    def test_quiet_is_read_from_the_whole_stream_whatever_the_window(self):
        sc = self.scan
        sc.events = sc.events[:-1]
        sc.call(T0 + HOUR, "reproduction")
        sc.run["status"] = "Running"
        now = T0 + 4 * HOUR
        # The last hour holds no event: the process stopped three hours ago.
        rep = self.report(str(now - HOUR), now=now)
        self.assertEqual(rep["window"]["events"], 0)
        self.assertEqual(self.found(rep, "quiet"), ["the scan reads Running but has recorded nothing for 3h00m, since 11-18 12:06: its process may have ended without recording how"])
        self.assertIn("window: no event from 11-18 14:06 on; the last of the scan's 3 event(s) was at 11-18 12:06\n", runreport.text(rep))
        self.assertTrue(runreport.text(rep, quiet=True).startswith("the scan reads Running"))
        # A pause before the window, never lifted, is the operator's.
        sc.ev("paused", T0 + HOUR + MIN, paused=True)
        self.assertNotIn("quiet", self.kinds(self.report(str(now - HOUR), now=now)))
        sc.ev("paused", T0 + HOUR + 2 * MIN, paused=False)
        self.assertIn("quiet", self.kinds(self.report(str(now - HOUR), now=now)))

    def test_one_command_run_three_times_among_others_with_nothing_written(self):
        sc = self.scan
        make = ("run", {"command": "make -j8"}, "exit 2: make: *** [all] Error 2")
        conf = ("run", {"command": "./configure"}, "exit 1: configure: error")
        agent, t = sc.attempt(T0, None, "build", 1, [[make], [conf], [make], [conf], [make], [conf]], layer="build", kind="build")
        self.assertEqual(self.found(self.report(), "same run"), ['build: build (iteration 1) [agent %s]: run 3 times, nothing written between: {"command":"make -j8"}' % agent[:8]])
        # A write starts the count again: what runs after it is a new try.
        wrote = ("write_file", {"path": "configure.ac"}, "wrote 120 bytes to configure.ac")
        sc.attempt(t, None, "patch", 1, [[make], [conf], [make], [wrote], [make], [conf]], layer="patch", kind="patch")
        self.assertEqual(len(self.found(self.report(), "same run")), 1)

    def test_a_layer_begun_before_the_window_is_named_with_its_start(self):
        sc = self.scan
        sc.events = []
        sc.start(T0, ("reproduction",))
        sc.layer("reproduction", T0)
        sc.call(T0 + 5 * HOUR, "reproduction")
        # The process stopped without a word; the scan was started again.
        sc.start(T0 + 6 * HOUR, ("reproduction",))
        sc.layer("reproduction", T0 + 6 * HOUR, T0 + 7 * HOUR)
        rep = self.report(str(T0 + 4 * HOUR), now=T0 + 8 * HOUR)
        self.assertEqual([(s["outcome"], s["start_ms"], s["began_ms"], s["wall_ms"]) for s in rep["stages"]],
                         [("no end recorded", T0 + 4 * HOUR, T0, HOUR), ("Succeeded", T0 + 6 * HOUR, T0 + 6 * HOUR, HOUR)])
        self.assertEqual(self.found(rep, "layer failed"), ["reproduction started at 11-18 11:06, before the window, and has no end recorded: its process stopped first"])
        # A stream that begins inside the layer does not say when it began.
        sc.events = sc.events[2:]
        rep = self.report(str(T0 + 4 * HOUR), now=T0 + 8 * HOUR)
        self.assertEqual(self.found(rep, "layer failed"), ["reproduction began before the window and has no end recorded: its process stopped first"])

    def test_the_gravest_kinds_first(self):
        sc = self.scan
        sc.events = sc.events[:-1]
        cid, _ = sc.cluster("reader", T0 // 1000)
        sc.attempt(T0, cid, "reader", 1, [[READ]] * 8)
        sc.finish("reproduction", T0 + HOUR, outcome='Failed("io error: disk full")')
        self.assertEqual(self.kinds(self.report()), ["layer failed", "no write"])


class Screen(Scratch):
    def big(self):
        """A run with much in it: several layers, models, clusters of every ending, and many anomalies of each kind."""
        sc = self.scan
        sc.start(T0, ("build", "context", "discovery", "reproduction", "patch"), resumed=False)
        for i, layer in enumerate(("build", "context", "discovery")):
            sc.layer(layer, T0 + i * HOUR, T0 + (i + 1) * HOUR)
            for m in range(7):
                sc.call(T0 + i * HOUR + m, layer, model="model-%d" % m, tier=("cheap", "main", "strong")[m % 3])
        sc.layer("reproduction", T0 + 3 * HOUR, T0 + 9 * HOUR, summary="variants: address+undefined: built img (0 coverage note(s)); WITHOUT COVERAGE: the image has no gcov that reads its coverage notes, and no run in this variant can say what it reached")
        t = T0 + 3 * HOUR
        for i in range(40):
            cid, cand = sc.cluster("function_%02d" % i, t // 1000)
            _, t = sc.attempt(t, cid, "function_%02d" % i, 1, [[READ]] * 8)
            _, t = sc.attempt(t, cid, "function_%02d" % i, 2, [[WRITE], [RAN], [RAN], [RAN]] if i % 2 else [[READ]] * 8, outcome="error: " + CAP if i % 5 == 0 else "answered")
            sc.reproducer(cid, cand, t // 1000 + 1, iterations=2, runs=[run_record(1)] * 3 if i % 2 else [], files=["r.c"] if i % 2 else [],
                          outcome="SanitizerError" if i % 7 == 0 else "NotReproduced", matched=i % 7 == 0, signature=SIG if i % 7 == 0 else None)
            sc.progress(t + 1000, i + 1, 40)
        for i in range(6):
            sc.note(T0 + 3 * HOUR + i * 2 * HOUR, "usage limit reached for model-%d (rate limited); holding its calls, probing every 300s; other models continue" % i)
            sc.note(T0 + 5 * HOUR + i * 2 * HOUR - 1, "usage limit lifted for model-%d after 7200s; its calls continue" % i)
        sc.layer("patch", T0 + 9 * HOUR, T0 + 10 * HOUR, outcome='Failed("io error: disk full")')
        sc.records["patches"] = [{"id": ident(), "candidate": ident(), "cluster": ident(), "diff": "", "validation": {"applies": True, "compiles": True}, "notes": "",
                                  "created_at": T0 // 1000 + 1}]
        return sc

    def test_the_text_fits_one_screen(self):
        self.big()
        text = self.cli()
        self.assertLessEqual(len(text.splitlines()), 60, text)
        for part in ("how it ended", "by layer", "reproduction: 40 of 40 cluster(s) done", "why the", "patch: 0 accepted, 1 not accepted", "anomalies (88)"):
            self.assertIn(part, text)
        # 40 first attempts and 20 second ones read for eight steps.
        self.assertIn("and 58 more of this kind (no write)", text)
        self.assertIn("  5 other models", text)
        rep = runreport.build(self.scan.path, now_ms=T0 + 10 * HOUR)
        lines, tail = runreport.anomaly_lines(rep)
        self.assertEqual((len(lines), tail), (11, []))
        # Every kind has a line, its first one, the gravest kind first.
        firsts = {}
        for a in rep["anomalies"]:
            firsts.setdefault(a["kind"], runreport.short(a["text"], 200))
        self.assertEqual(list(firsts), ["layer failed", "no coverage", "model held", "no write", "same run"])
        self.assertTrue(all(f in lines for f in firsts.values()))
        self.assertEqual(lines[0], "patch ended Failed: io error: disk full (11-18 21:06)")
        self.assertTrue(lines[1].startswith("reproduction: a variant image without coverage"))
        self.assertTrue(any("run_reproducer 3 times, nothing written between" in l for l in lines), lines)

    def test_a_crowded_screen_still_fits(self):
        sc = self.big()
        # Every other kind of anomaly too, and a layer run again and again.
        sc.run["status"] = "Running"
        sc.note(T0 + 10 * HOUR, "a reproduction cluster failed: agent task panicked: task 3 panicked with message \"boom\"")
        t = T0 + 10 * HOUR
        for i in range(12):
            sc.start(t, ("reproduction",))
            sc.layer("reproduction", t, t + 10 * MIN, outcome='Failed("io error: disk full")' if i % 2 else "Succeeded")
            t += 20 * MIN
        sc.start(t, ("reproduction",))
        sc.layer("reproduction", t)
        cid, _ = sc.cluster("late", t // 1000)
        _, t = sc.attempt(t, cid, "late", 1, [[READ], [WRITE]], first_wait=2 * HOUR)
        for n in range(2, 6):
            _, t = sc.refused_attempt(t, cid, "late", n)
        sc.refused_attempt(t, cid, "late", 6, error=TIMEOUT)
        sc.write()
        rep = runreport.build(sc.path, "all", now_ms=t + 3 * HOUR)
        self.assertEqual(set(self.kinds(rep)), set(runreport.KINDS))
        text = runreport.text(rep)
        self.assertLessEqual(len(text.splitlines()), 60, text)
        self.assertIn("  … 11 earlier run(s) of layers, ", text)
        shown = [l[4:] for l in text.splitlines() if l.startswith("  - ")]
        firsts = {}
        for a in rep["anomalies"]:
            firsts.setdefault(a["kind"], runreport.short(a["text"], 200))
        self.assertTrue(all(f in shown for f in firsts.values()), "every kind has its line")
        self.assertIn("more in the JSON (--json)", text)

    def test_quiet_prints_only_the_anomalies_and_json_everything(self):
        self.big()
        out = os.path.join(self.tmp, "report.json")
        quiet = self.cli("--quiet", "--json", out)
        self.assertNotIn("how it ended", quiet)
        self.assertEqual(quiet.splitlines()[0], "patch ended Failed: io error: disk full (11-18 21:06)")
        with open(out) as fh:
            rep = json.load(fh)
        self.assertEqual(len([a for a in rep["anomalies"] if a["kind"] == "no write"]), 60)
        self.assertEqual(len(rep["reproduction"]["rows"]), 40)
        self.assertIn("agents", rep["reproduction"]["rows"][0])
        self.assertEqual(sorted(rep), ["agents", "anomalies", "held_ms", "holds", "made_ms", "patch", "records", "refusals", "reproduction", "scan", "stages", "tokens", "window"])

    def test_a_scan_with_nothing_but_its_run_record(self):
        sc = self.scan
        sc.run["stages"] = [{"stage": "build", "started_at": T0 // 1000, "finished_at": T0 // 1000, "outcome": "Succeeded", "summary": "", "agent_tasks": 0,
                             "tokens": {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "cached_tokens": 0}},
                            {"stage": "discovery", "started_at": T0 // 1000, "finished_at": T0 // 1000 + 3600, "outcome": {"Failed": "usage limit still in force"}, "summary": "",
                             "agent_tasks": 0, "tokens": {"calls": 3, "prompt_tokens": 3000, "completion_tokens": 300, "cached_tokens": 1000}}]
        sc.run["status"] = {"Failed": {"reason": "discovery: usage limit still in force"}}
        sc.write()
        os.remove(os.path.join(sc.path, "events.jsonl"))
        rep = runreport.build(sc.path, now_ms=T0)
        self.assertEqual(list(rep["tokens"]["layer"]), ["discovery"], "a layer that made no call has no row")
        self.assertEqual(rep["tokens"]["layer"]["discovery"]["fresh"], 2300)
        self.assertEqual([(s["layer"], s["outcome"]) for s in rep["stages"]], [("build", "Succeeded"), ("discovery", "Failed: usage limit still in force")])
        text = runreport.text(rep)
        self.assertIn("scan %s: Failed: discovery: usage limit still in force" % SCAN, text)
        self.assertIn("window: no event recorded: the scan has no events.jsonl", text)
        self.assertIn("  discovery      Failed: usage limit still in force, 1h00m", text)

    def test_a_stream_that_begins_after_the_scan_says_what_only_run_json_holds(self):
        sc = self.scan

        def stage(name, a, b, calls, outcome="Succeeded"):
            return {"stage": name, "started_at": a // 1000, "finished_at": b // 1000, "outcome": outcome, "summary": "", "agent_tasks": 0,
                    "tokens": {"calls": calls, "prompt_tokens": 1000 * calls, "completion_tokens": 100 * calls, "cached_tokens": 400 * calls}}
        sc.run["stages"] = [stage("build", T0, T0 + MIN, 1), stage("discovery", T0 + MIN, T0 + HOUR, 10),
                            stage("reproduction", T0 + HOUR, T0 + 2 * HOUR, 20, {"Failed": "usage limit still in force"}), stage("reproduction", T0 + 10 * HOUR, T0 + 11 * HOUR, 2)]
        sc.run["tokens"] = {"calls": 33, "prompt_tokens": 33000, "completion_tokens": 3300, "cached_tokens": 13200}
        # The events kept begin at the scan's last start.
        sc.start(T0 + 10 * HOUR, ("reproduction",))
        sc.layer("reproduction", T0 + 10 * HOUR)
        sc.call(T0 + 10 * HOUR + MIN, "reproduction")
        sc.call(T0 + 10 * HOUR + 2 * MIN, "reproduction")
        sc.finish("reproduction", T0 + 11 * HOUR)
        rep = self.report("all", now=T0 + 12 * HOUR)
        self.assertEqual([(s["layer"], s["from"]) for s in rep["stages"]], [("build", "run.json"), ("discovery", "run.json"), ("reproduction", "run.json"), ("reproduction", "events")])
        self.assertEqual((rep["tokens"]["before_events"]["fresh"], rep["tokens"]["all"]["fresh"], rep["window"]["unseen_fresh"]), (31 * 700, 33 * 700, None))
        text = runreport.text(rep)
        self.assertIn("  the events do not hold the whole scan: run.json has 3 layer run(s) from 11-18 11:06 on that ended before the first event (22 k fresh tokens)\n", text)
        self.assertIn("  discovery      Succeeded, 59m\n", text)
        self.assertIn("  before the events (run.json)     31      22 k      34 k\n", text)
        self.assertIn("  all                              33      23 k      36 k\n", text)
        self.assertEqual(self.found(rep, "layer failed"), ["reproduction ended Failed: usage limit still in force (11-18 13:06)"])
        # More than the events and the earlier layer runs hold.
        sc.run["tokens"]["prompt_tokens"] += 10000
        self.assertIn("(22 k fresh tokens); run.json counts 10 k fresh tokens more than these hold\n", runreport.text(self.report("all", now=T0 + 12 * HOUR)))
        # The last start's window is the stream's own.
        self.assertEqual([s["from"] for s in self.report(now=T0 + 12 * HOUR)["stages"]], ["events"])

    def test_a_reader_that_stops_early_is_no_error(self):
        self.big()
        self.scan.write()
        p = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "runreport.py"), self.scan.path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdout.close()
        err = p.stderr.read().decode()
        p.stderr.close()
        self.assertEqual((p.wait(), err), (0, ""))

    def test_a_bad_invocation_says_how(self):
        for args in (["--since", "yesterday"], [], ["--json"], [self.tmp, "--frobnicate"]):
            r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "runreport.py"), *([self.tmp] if args and args[0] == "--since" else []), *args], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn("usage: runreport.py SCAN_DIR", r.stderr)
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "runreport.py"), os.path.join(self.tmp, "nowhere")], capture_output=True, text=True)
        self.assertIn("is not a scan directory", r.stderr)


class Bench(unittest.TestCase):
    """setbench.sh writes a report beside each scan it scores and prints its
    text, and the scoreboard of the run still reads only the scored records."""

    def test_a_report_is_written_beside_each_scored_scan(self):
        import test_setbench
        case = test_setbench.Run("test_beyond_discovery_reproduction_is_limited_once_discovery_is_scored")
        case.setUp()
        self.addCleanup(case.doCleanups)
        r, _, records = test_setbench.Run.bench(case)
        self.assertEqual(r.returncode, 0, r.stderr)
        results = os.path.join(case.at("work"), "results")
        reports = [f for f in os.listdir(results) if f.endswith("-s.report.json")]
        self.assertEqual(len(reports), 1, os.listdir(results))
        self.assertEqual(reports[0].replace(".report.json", ".json"), records[0])
        with open(os.path.join(results, reports[0])) as fh:
            rep = json.load(fh)
        self.assertEqual(rep["window"]["since"], "all", "the bench reads the whole scan, both of its steps")
        self.assertEqual([s["layer"] for s in rep["stages"]], ["inventory", "build", "context", "discovery", "reproduction"])
        self.assertIn("\nhow it ended\n", r.stdout)
        self.assertIn("\nanomalies: none\n", r.stdout)
        self.assertIn("2 known defect(s)", r.stdout.split("== all sets of this run")[1], "the run's scoreboard reads the scored records only")

    def test_a_scan_that_was_not_scored_has_a_report_too(self):
        import test_setbench
        case = test_setbench.Run("test_a_scan_that_failed_is_not_scored")
        case.setUp()
        self.addCleanup(case.doCleanups)
        r, _, records = test_setbench.Run.bench(case, SCANNER_FAILS="discovery: usage limit still in force")
        self.assertEqual(records, [])
        results = os.path.join(case.at("work"), "results")
        reports = [f for f in os.listdir(results) if f.endswith("-s.report.json")]
        self.assertEqual(len(reports), 1, os.listdir(results))
        with open(os.path.join(results, reports[0])) as fh:
            rep = json.load(fh)
        self.assertEqual(rep["scan"]["status"], "Failed: discovery: usage limit still in force")
        self.assertIn("\nhow it ended\n", r.stdout)
        # Its report beside the run's records does not make the run a scored one.
        self.assertIn("no scan of this run was scored", r.stderr)
        self.assertNotIn("== all sets of this run", r.stdout)
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
