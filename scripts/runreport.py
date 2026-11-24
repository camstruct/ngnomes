#!/usr/bin/env python3
"""How a scan's run went, by code, from what the scan stored.

  runreport.py SCAN_DIR [--since resume|all|EPOCH_MS] [--json OUT] [--quiet]

A reproduction run costs tens of millions of tokens and many hours, and
what makes one broken or wasteful shows in its records long before it
ends: attempts that read and never write, one tool call per model turn,
a provider that refuses, a variant image built without coverage, a token
cap that binds at the third attempt, a model held for hours. This reads
a scan's directory (run.json, events.jsonl and the record files) and
puts on one screen:

  how it ended   the scan's status; each layer's outcome and wall time,
                 and the time its model calls were held on a provider's
                 usage limit, which the layer's budget does not count
  tokens         per layer, per model and per tier, from the model calls:
                 fresh (prompt - cached + completion) and total (prompt +
                 completion); beside each layer its agents, their steps,
                 tool calls per step and refusals
  reproduction   clusters done, reproduced, refused, interrupted and not
                 reproduced; the clusters made again from an earlier run
                 and how that went; per cluster the tokens, attempts and
                 steps over the window's runs; the cluster cap's hits; the
                 signals matched; why each unmatched cluster ended; the
                 clusters that spent most without running a reproducer
  patch          accepted, not accepted, interrupted, and the criteria
                 that failed
  anomalies      one line each, naming the cluster or the agent

--since chooses the part of the scan read: `resume` (the default) is
what its last start did, the events from the last scan_started on;
`all` is everything; a number is the events from that time on, in
milliseconds since the epoch. A record is kept to the window by the time
it carries; a kind of record that carries none is kept whole, and the
report says which. Whether the scan has gone quiet is read from the
whole stream, whatever the window. Where the events begin after the scan
did, `all` adds the layer runs run.json keeps from before them. --json
OUT writes everything, details included; --quiet prints only the
anomalies.

Every count is decided by code from what the harness wrote, and the
texts read here are the harness's own, each named where it is written.
Nothing here knows any project.
"""
import json, math, os, re, sys, time
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# The scoreboard's rules for a refused reproduction and an accepted patch:
# one rule each, so the run report and the score read a record alike.
import setscore  # noqa: E402

# --- what the harness writes, read here as data ------------------------------

# crates/ngnomes-orchestrator/src/layer.rs (complete_holding_on_usage_limit):
# the note of a hold's first call, of one probe in six while it lasts, and
# of its end. The layer budgets do not count held time (runner.rs).
HELD = re.compile(r"usage limit reached for (?P<model>.+?) \((?P<why>.*)\); holding its calls")
STILL = re.compile(r"still holding (?P<model>.+?) for the usage limit after (?P<secs>\d+)s")
LIFTED = re.compile(r"usage limit lifted for (?P<model>.+?) after (?P<secs>\d+)s")
# crates/ngnomes-orchestrator/src/llm.rs (LedgeredLlm, is_task_cap) and
# layer.rs: a cluster's own cap, and the scan's budget.
TASK_CAP, SCAN_BUDGET = "token cap reached", "token budget exhausted"
CAP_OF = re.compile(r"token cap reached \((\d+) of (\d+)")
# crates/ngnomes-core/src/domain.rs (Reproducer::was_interrupted) and
# crates/ngnomes-repro/src/agent.rs: what the reproduction agent notes for
# a model that stopped answering, and for a cluster it stopped (the
# operator's skip, or in a record an earlier version wrote, the layer's
# deadline, which now leaves the cluster no record), as the scoreboard
# reads them. A refusal is read by the scoreboard's rule (`refused`).
UNAVAILABLE = setscore.UNAVAILABLE_NOTE
STOPPED = setscore.STOPPED_NOTES
# crates/ngnomes-repro/src/lib.rs: the record of a signal nobody predicted.
PROMOTED = "promoted from an unexpected signal"
# crates/ngnomes-repro/src/sanitize.rs: a variant image whose runs cannot say what they reached.
NO_COVERAGE = "WITHOUT COVERAGE"
# crates/ngnomes-orchestrator/src/pool.rs ("agent task panicked: …").
PANIC = "panicked"
# crates/ngnomes-core/src/error.rs (Error::Cancelled): the operator's own stop.
CANCELLED = "cancelled by the operator"
# crates/ngnomes-repro/src/agent.rs (is_content_flag): the words of a
# provider's error that make it a refusal of the transcript.
REFUSAL_WORDS = ("safeguard", "flagged", "usage policy", "/aup")
# crates/ngnomes-llm/src/claude_code.rs passes on the provider's words,
# which name the model whose safeguards refused.
NAMED = re.compile(r"API Error: (.+?)'s safeguards")

# The agents' tools that run something in the sandbox and those that write
# a file (ngnomes-build, ngnomes-repro, ngnomes-patch, ngnomes-guidelines).
RUNS = {"run", "validate_build", "validate_variant", "run_reproducer", "observe_reproducer", "build", "run_reproducers", "run_tests", "validate_patch", "try_lint", "run_lint"}
REPRO_RUNS = {"run_reproducer", "observe_reproducer"}
WRITES = {"write_reproducer", "write_file", "edit_file"}
# The reproduction agent's fuzzing tool (crates/ngnomes-repro/src/fuzz.rs):
# code writes the harness the agent gives, builds it for fuzzing and runs a
# campaign, and replays an input that crashed at the candidate as a run the
# record keeps with its campaign (RunRecord::campaign). An answer that is
# no error reports that build, so the call wrote its harness and ran
# something; whether a campaign ran after the build the event keeps too
# little of the answer to say, and the record's campaigns do
# (FuzzCampaign::ended).
FUZZ = {"fuzz_reproducer"}
# Agents that make something, by their label's first word: a reproduction
# attempt (crates/ngnomes-repro/src/agent.rs) and a patch attempt
# (crates/ngnomes-patch/src/agent.rs). Each is there to write and run.
MAKERS = {"reproduce", "patch"}

MANY_STEPS = 8            # the steps of a first reproduction attempt (reproduction.step_schedule)
SAME_RUN = 3              # one command run this many times by one agent, nothing written between
LONG = 3600 * 1000        # a model held or unanswered this long was unavailable
QUIET = 2 * 3600 * 1000   # a scan that reads Running and has recorded nothing this long
HOUR = 3600 * 1000
MIN_ENDED = 3             # attempts ended in the last hour before their refusals say anything
MIN_RUNS = 5              # runs of a variant before "none had coverage" says anything
SCREEN = 60               # the lines of the text, at most
SHOWN, PER_KIND = 12, 3   # anomaly lines on the screen, and of one kind; the JSON has all
RUNS_SHOWN = 8            # lines of layer runs on the screen, the latest ones
# Anomalies, the gravest kind first: on the screen each kind has a line
# before any has a second.
KINDS = ["quiet", "layer failed", "panic", "refusals rising", "no coverage", "model unavailable", "model held", "model slow", "no write", "same run"]


# --- reading -----------------------------------------------------------------

def read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def records(path, offset=0):
    """The records of a JSON-lines file from a byte offset. A line that does
    not parse, the last one while a scan is still writing it, is passed over."""
    try:
        fh = open(path, "rb")
    except OSError:
        return
    with fh:
        fh.seek(offset)
        for raw in fh:
            try:
                v = json.loads(raw)
            except ValueError:
                continue
            if isinstance(v, dict):
                yield v


def last_start(path):
    """(the byte offset of the last scan_started, that event, the events in
    the stream). Only a line that names the event is parsed."""
    off, at_, event, n = 0, 0, None, 0
    try:
        fh = open(path, "rb")
    except OSError:
        return 0, None, 0
    with fh:
        for raw in fh:
            n += bool(raw.strip())
            if b"scan_started" in raw:
                try:
                    e = json.loads(raw)
                except ValueError:
                    e = None
                if isinstance(e, dict) and e.get("event") == "scan_started":
                    at_, event = off, e
            off += len(raw)
    return at_, event, n


def unescape(s):
    """A string as Rust's Debug wrote it, read back."""
    def one(m):
        c = m.group(1)
        return chr(int(c[2:-1], 16)) if c.startswith("u{") else {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}.get(c, c)
    return re.sub(r"\\(u\{[0-9a-fA-F]+\}|.)", one, s)


def outcome_words(o):
    """A layer's outcome in words, from run.json (`"Succeeded"`,
    `{"Failed": text}`, `{"TimedOut": {"budget_secs": n}}`) or from a
    layer_finished event, which writes it as Rust's Debug does."""
    if isinstance(o, dict):
        kind, why = next(iter(o.items()), ("Failed", None))
        if kind == "TimedOut":
            return "Timed out (budget %ss)" % (why or {}).get("budget_secs", "?")
        return "%s: %s" % (kind, why) if why else kind
    o = o or ""
    m = re.match(r'^Failed\("(.*)"\)$', o, re.S)
    if m:
        return "Failed: " + unescape(m.group(1))
    m = re.match(r"^TimedOut \{ budget_secs: (\d+) \}$", o)
    return "Timed out (budget %ss)" % m.group(1) if m else (o or "?")


def status_words(status):
    """A scan's status in words: `Completed`, `Cancelled`, `Running`,
    `Failed: <reason>`, or `unrecorded` where there is none. run.json holds
    it as data, a scan_finished event as Rust's Debug writes it."""
    if isinstance(status, dict):
        kind, why = next(iter(status.items()), ("Failed", None))
        reason = why.get("reason") if isinstance(why, dict) else why
        return "%s: %s" % (kind, reason) if reason else kind
    m = re.match(r'^Failed \{ reason: "(.*)" \}$', status or "", re.S)
    return "Failed: " + unescape(m.group(1)) if m else (status or "unrecorded")


# --- small arithmetic --------------------------------------------------------

def ledger():
    return {"calls": 0, "prompt": 0, "completion": 0, "cached": 0}


def spend(t, e):
    """A model call, added to a ledger."""
    t["calls"] += 1
    t["prompt"] += e.get("prompt_tokens") or 0
    t["completion"] += e.get("completion_tokens") or 0
    t["cached"] += e.get("cached_tokens") or 0


def fresh(t):
    return t["prompt"] - t["cached"] + t["completion"]


def whole(t):
    return t["prompt"] + t["completion"]


def booked(t):
    return dict(t, fresh=fresh(t), total=whole(t))


def rank(values, q):
    """The nearest-rank quantile: a value some cluster had."""
    v = sorted(values)
    return v[max(0, math.ceil(q * len(v)) - 1)] if v else None


def spread(values):
    values = [v for v in values if v is not None]
    return {"n": len(values), "min": min(values) if values else None, "median": rank(values, 0.5), "p90": rank(values, 0.9), "max": max(values) if values else None}


def union(spans):
    """The time some of the spans cover, in ms, overlaps counted once (as
    the orchestrator counts holds of two models at once)."""
    out, end = 0, None
    for a, b in sorted(s for s in spans if s[1] > s[0]):
        if end is None or a > end:
            out, end = out + b - a, b
        elif b > end:
            out, end = out + b - end, b
    return out


def overlap(spans, a, b):
    return union([(max(x, a), min(y, b)) for x, y in spans])


def tok(n):
    if n is None:
        return "-"
    return "%.1f M" % (n / 1e6) if abs(n) >= 1e6 else ("%.0f k" % (n / 1e3) if abs(n) >= 1e3 else "%d" % n)


def dur(ms):
    s = int((ms or 0) // 1000)
    if s >= 86400:
        return "%dd%02dh" % (s // 86400, s % 86400 // 3600)
    if s >= 3600:
        return "%dh%02dm" % (s // 3600, s % 3600 // 60)
    return "%dm" % (s // 60) if s >= 60 else "%ds" % s


def at(ms, day_of=None):
    """A time in local time; without its day when that is the day of `day_of`."""
    if ms is None:
        return "?"
    t = time.localtime(ms / 1000)
    if day_of is not None and time.localtime(day_of / 1000)[:3] == t[:3]:
        return time.strftime("%H:%M", t)
    return time.strftime("%m-%d %H:%M", t)


def short(s, n):
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


def counts(c):
    return ", ".join("%s %d" % kv for kv in c.items())


# --- agents ------------------------------------------------------------------

def ok(c):
    """A tool call the tool did not answer with an error (ToolResult::error)."""
    return not c["head"].startswith("error:")


def executed(c):
    """A call that ran something. A reproducer's run ran its program when the
    answer is an outcome, not a failed build or a peer that did not start;
    a campaign's call ran its build at least when the answer is no error."""
    if c["tool"] in REPRO_RUNS:
        return c["head"].startswith("outcome:")
    return (c["tool"] in RUNS or c["tool"] in FUZZ) and ok(c)


def writes(a):
    """Files the agent wrote, a campaign's harness among them."""
    return sum(1 for c in a["calls"] if (c["tool"] in WRITES or c["tool"] in FUZZ) and ok(c))


def runs(a):
    return sum(1 for c in a["calls"] if executed(c))


def tried(a):
    """Run calls the tool took, whether or not what they built ran."""
    return sum(1 for c in a["calls"] if (c["tool"] in RUNS or c["tool"] in FUZZ) and ok(c))


def fuzzed(rec):
    """Whether a record's campaigns ran: one whose harness did not build,
    or whose fuzzer did not start, ran none."""
    return any((c or {}).get("ended") not in ("build_failed", "did_not_start") for c in (rec or {}).get("fuzz") or [])


def steps_of(a):
    return a["steps"] or a["step"]


def refusal(a):
    """An agent the provider's safety layer stopped: its end is an error that
    is_content_flag (crates/ngnomes-repro/src/agent.rs) knows as a refusal."""
    o = a.get("outcome") or ""
    return o.startswith("error") and any(w in o.lower() for w in REFUSAL_WORDS)


def unavailable(a):
    """An agent that ended because its model did not answer: a provider's
    error (Error::Provider, crates/ngnomes-core/src/error.rs) or a usage
    limit that outlasted the hold, and no refusal."""
    o = a.get("outcome") or ""
    return o.startswith("error") and not refusal(a) and ("llm provider error" in o or "usage limit" in o)


def refused_by(a):
    """The model a refusal names, else the model that answered the attempt's
    other calls, else none."""
    m = NAMED.search(a.get("outcome") or "")
    if m:
        return m.group(1)
    return a["models"].most_common(1)[0][0] if a["models"] else "unnamed"


def kind_of(label):
    """An agent's kind: its label up to the first colon."""
    return (label or "?").split(":", 1)[0].strip()


def label(a):
    tags = ["cluster %s" % a["cluster"][:8]] if a.get("cluster") else []
    return "%s [%s]" % (a.get("label") or "?", ", ".join(tags + ["agent %s" % (a.get("id") or "?")[:8]]))


# --- the stream --------------------------------------------------------------

class Stream:
    """What the events of the window say, folded as they are read. A start
    (scan_started) is one process of the scan: what it left open ends with
    it. Each start in the window is a run, numbered from 1 (0 is what the
    window holds before its first start)."""

    def __init__(self, since_ms=None):
        self.since_ms = since_ms
        self.n, self.first, self.last, self.win = 0, None, None, 0
        self.starts, self.start_of, self.finished = [], {}, None
        self.stages, self.open, self.ran_here = [], {}, set()
        self.tokens = {"layer": {}, "model": {}, "tier": {}}
        # (layer, cluster) -> run -> the cluster's model calls in that run.
        self.cluster_tokens = {}
        self.agents, self.current, self.steps = {}, {}, {}
        self.holds, self.holding = [], {}
        self.paused, self.pause_from, self.paused_at_end = [], None, False
        self.waits, self.progress, self.texts = [], {}, []
        # Whatever the window: the stream's last event and whether the scan
        # stood paused after it, and, before the window, when each layer at
        # work as it begins was started.
        self.latest, self.paused_now, self.prior = None, False, {}

    def agent(self, e):
        aid = e.get("agent")
        if aid not in self.agents:
            self.agents[aid] = {"id": aid, "layer": e.get("layer") or "", "cluster": e.get("cluster"), "label": "?", "kind": "?", "max_steps": None,
                                "start": e.get("ts_ms"), "end": None, "outcome": None, "steps": 0, "step": 0, "tool_calls": 0, "reads": 0,
                                "win": self.win, "models": Counter(), "usage": ledger(), "calls": [], "seen": e.get("ts_ms")}
        a = self.agents[aid]
        ts = e.get("ts_ms") or 0
        # The time before a step, or before an end in error, is the time the
        # agent waited for its model; before a tool call, the tool's.
        if e.get("event") in ("agent_step", "agent_finished") and a["seen"] is not None and ts - a["seen"] >= LONG:
            self.waits.append((aid, a["seen"], ts))
        a["seen"] = ts
        return a

    def text(self, e, where, text):
        if text and (PANIC in text or NO_COVERAGE in text):
            self.texts.append({"ts": e.get("ts_ms"), "layer": e.get("layer") or "", "cluster": e.get("cluster"), "agent": e.get("agent"), "where": where, "text": text})

    def ended_with_process(self, at_ms):
        """A new start: the layers and holds the last process left open ended
        when it stopped recording."""
        for st in self.open.values():
            st.update(seen=at_ms, outcome="no end recorded")
        self.open, self.ran_here, self.current = {}, set(), {}
        for h in self.holding.values():
            h["end"] = at_ms
        self.holding = {}
        if self.pause_from is not None:
            self.paused.append((self.pause_from, at_ms))
            self.pause_from = None

    def stage(self, layer, start, before, budget=None):
        """A layer's run in the window. One that began before the window is
        timed from the window's start, and carries when it began where the
        events before the window say."""
        st = {"layer": layer, "start": start, "end": None, "seen": None, "outcome": None, "summary": "", "budget_secs": budget, "before": before,
              "began": self.prior.get(layer) if before else start, "win": self.win}
        self.stages.append(st)
        self.ran_here.add(layer)
        return st

    def add(self, e):
        k, ts, layer, cluster = e.get("event"), e.get("ts_ms") or 0, e.get("layer") or "", e.get("cluster")
        paused_before = self.paused_now
        self.latest = ts if self.latest is None else max(self.latest, ts)
        if k == "scan_started":
            self.paused_now = False
        elif k == "paused":
            self.paused_now = bool(e.get("paused"))
        if self.since_ms is not None and ts < self.since_ms:
            if k == "scan_started":
                self.prior = {}
            elif k == "layer_started":
                self.prior[layer] = ts
            elif k == "layer_finished":
                self.prior.pop(layer, None)
            return
        before = self.last
        if not self.n and paused_before and self.since_ms is not None and k != "scan_started":
            # Paused before the window and not resumed before it: paused from its start.
            self.pause_from = self.since_ms
        self.n += 1
        self.first = ts if self.first is None else min(self.first, ts)
        self.last = ts if self.last is None else max(self.last, ts)
        if k not in ("scan_started", "layer_started", "layer_finished") and layer and layer not in self.ran_here:
            # A layer at work that did not start in the window began before it.
            self.open[layer] = self.stage(layer, None, True)
        if k == "scan_started":
            if before is not None:
                self.ended_with_process(before)
            self.win += 1
            self.starts.append(e)
            self.start_of[self.win] = ts
            self.finished = None
        elif k == "scan_finished":
            self.finished = e
            self.text(e, "the scan's end", str(e.get("status") or ""))
        elif k == "layer_started":
            if layer in self.open:
                self.open[layer].update(seen=before, outcome="no end recorded")
            self.open[layer] = self.stage(layer, ts, False, e.get("budget_secs"))
        elif k == "layer_finished":
            st = self.open.pop(layer, None)
            if st is None:
                # Begun before the window: its time in the window runs from the window's start.
                st = self.stage(layer, None, True)
            st.update(end=ts, outcome=outcome_words(e.get("outcome")), summary=e.get("summary") or "")
            self.text(e, "its outcome", st["outcome"])
            self.text(e, "its summary", st["summary"])
        elif k == "model_call":
            model = e.get("model") or "?"
            for book, key in (("layer", layer), ("model", model), ("tier", e.get("tier") or "none")):
                spend(self.tokens[book].setdefault(key, ledger()), e)
            if cluster:
                spend(self.cluster_tokens.setdefault((layer, cluster), {}).setdefault(self.win, ledger()), e)
                # A cluster's attempts run one after the other: the call is the running one's.
                a = self.agents.get(self.current.get((layer, cluster)))
                if a is not None:
                    a["models"][model] += 1
                    spend(a["usage"], e)
        elif k == "agent_started":
            a = self.agent(e)
            a.update(label=e.get("label") or "?", kind=kind_of(e.get("label")), max_steps=e.get("max_steps"), start=ts, win=self.win)
            if cluster:
                self.current[(layer, cluster)] = a["id"]
        elif k == "agent_step":
            a = self.agent(e)
            a["step"] = max(a["step"], e.get("step") or 0)
            s = self.steps.setdefault(layer, [0, 0])
            s[0] += 1
            s[1] += e.get("tool_calls") or 0
        elif k == "tool_call":
            a, tool = self.agent(e), e.get("tool") or "?"
            if tool in RUNS or tool in WRITES or tool in FUZZ:
                # Only what is written and run is kept: a read changes nothing the report counts.
                args = e.get("args") or ""
                a["calls"].append({"tool": tool, "args": args if tool in RUNS else "", "head": (e.get("result") or "")[:24], "cut": args.endswith("…")})
            else:
                a["reads"] += 1
        elif k == "agent_finished":
            a = self.agent(e)
            a.update(end=ts, outcome=e.get("outcome") or "", steps=e.get("steps") or 0, tool_calls=e.get("tool_calls") or 0)
            if self.current.get((layer, a["cluster"])) == a["id"]:
                del self.current[(layer, a["cluster"])]
            self.text(e, "an agent's end", a["outcome"])
        elif k == "note":
            text = e.get("text") or ""
            self.text(e, "a note", text)
            m = HELD.match(text) or STILL.match(text) or LIFTED.match(text)
            if m:
                model = m.group("model")
                h = self.holding.get(model)
                if h is None:
                    # A hold whose first note is not in the window began
                    # when its notes say, as far back as the window goes.
                    begun = ts if m.re is HELD else ts - int(m.group("secs")) * 1000
                    h = self.holding[model] = {"model": model, "start": begun, "end": None, "why": m.group("why") if m.re is HELD else "", "lifted": False}
                    self.holds.append(h)
                if m.re is LIFTED:
                    h.update(end=ts, lifted=True)
                    del self.holding[model]
        elif k == "paused":
            if e.get("paused") and self.pause_from is None:
                self.pause_from = ts
            elif not e.get("paused") and self.pause_from is not None:
                self.paused.append((self.pause_from, ts))
                self.pause_from = None
        elif k == "layer_progress":
            # The layer's own count, per run: what that run set out to do.
            self.progress[(layer, e.get("what"), self.win)] = (e.get("done"), e.get("total"))

    def close(self, running):
        """The window's end: a layer still open runs on when the scan does,
        and otherwise ended with its process; a hold still open lasts to the
        window's end."""
        begin = self.since_ms if self.since_ms is not None else self.first
        for st in self.stages:
            if st["start"] is None:
                st["start"] = begin
        for st in self.open.values():
            st.update(seen=self.last, outcome="running" if running else "no end recorded")
        for h in self.holds:
            if begin is not None:
                h["start"] = max(h["start"], begin)
            if h["end"] is None:
                h["end"] = self.last
        if self.pause_from is not None:
            self.paused.append((self.pause_from, self.last))
            self.paused_at_end = True


# --- records -----------------------------------------------------------------

def unique(items):
    """The records of a file, a record the store wrote again once, as it was written last."""
    return list({r.get("id", i): r for i, r in enumerate(items)}.values())


def windowed(items, start_s):
    """(the records kept, how, how many there are): with a window, those
    created in it where the records carry a time, else all of them."""
    items = unique(items)
    if start_s is None:
        return items, "all", len(items)
    if items and not any(isinstance(r.get("created_at"), (int, float)) for r in items):
        return items, "untimed", len(items)
    return [r for r in items if not isinstance(r.get("created_at"), (int, float)) or r["created_at"] >= start_s], "by time", len(items)


def reproduced(r):
    """Reproducer::reproduced: the predicted signal in the predicted place."""
    return bool(r.get("expected_matched")) and r.get("outcome") not in (None, "NotReproduced")


def interrupted(r):
    """Reproducer::was_interrupted: cut short by the model, not reproduced."""
    return not reproduced(r) and bool(r.get("interrupted") or UNAVAILABLE in (r.get("notes") or ""))


def refused(r):
    """Reproducer::was_refused, as the scoreboard reads it (setscore.was_refused):
    never a matched record; else its flag, or for a record written before
    the flag, the notes of its refused iterations, which must name its last
    iteration: the agent ends a cluster at the second, and one is enough
    when it was every iteration there was (Reproducer::ended_by_refusals)."""
    return setscore.was_refused(r)


def accepted(v):
    """PatchValidation::is_accepted, as the scoreboard reads it (setscore.accepted)."""
    return setscore.accepted(v)


def failures(v):
    """PatchValidation::failures, in its words."""
    out = []
    if not v.get("applies"):
        out.append("does not apply to a fresh tree")
    if not v.get("compiles"):
        out.append("does not compile")
    if not v.get("repro_mitigated"):
        out.append("a reproducer still fires")
    if v.get("landmarks_still_reached") is False:
        out.append("the reproduced path no longer executes (deleted, not fixed)")
    if not v.get("no_new_signal"):
        out.append("a reproducer shows a new signal")
    if not v.get("tests_pass"):
        out.append("test suite regressed against the baseline")
    if v.get("lint_clean") is False:
        out.append("the project's lint reports new findings")
    fb, pa, req = v.get("regression_test_fails_before"), v.get("regression_test_passes_after"), v.get("regression_test_required")
    if req and fb is None and pa is None:
        out.append("no regression test")
    elif req and fb is not True:
        out.append("regression test does not fail on the unpatched tree")
    if pa is False:
        out.append("regression test fails on the patched tree")
    out += ["screen: %s" % f for f in v.get("circumvention_flags") or []]
    judge = v.get("judge")
    if isinstance(judge, dict) and judge.get("verdict") != "root_cause":
        out.append("judge: %s" % judge.get("verdict"))
    return out


# --- reproduction ------------------------------------------------------------

# A cluster's state, in words.
STATES = {"done": "done", "in progress": "in progress", "cut short": "made again and cut short", "left": "left without a record",
          "remade": "left, and clustered afresh", "gone": "no longer stored"}

ENDED = ["interrupted", "refused", "cap", "scan budget", "stopped", "non-viable", "never wrote a reproducer", "wrote but never ran", "fuzzed without a replay",
         "never built", "ran with another signal", "reached the function without a signal", "ran without reaching the candidate's function", "ran without coverage"]


def why_ended(rec, attempt):
    """Why a cluster that did not reproduce ended: the first stop from
    outside its attempts that holds (the model, the provider, a cap, the
    operator), then the agent's own (`non_viable`: the candidate's file
    never ran in the iterations reproduction.give_up_after_unreached
    allows; the layer counts it apart too), else how far its runs got. The
    runs are read from the record, which holds each run whole with its
    coverage verdict (RunRecord::reachability, what the run tools' answer
    states), a campaign's replay among them; a campaign that was replayed
    by none is read from the record's campaigns. `attempt` is the attempts
    of the run that made the record."""
    notes, outs = rec.get("notes") or "", [a["outcome"] or "" for a in attempt]
    if interrupted(rec):
        return "interrupted"
    if refused(rec):
        return "refused"
    if TASK_CAP in notes or any(TASK_CAP in o for o in outs):
        return "cap"
    if SCAN_BUDGET in notes or any(SCAN_BUDGET in o for o in outs):
        return "scan budget"
    if any(s in notes for s in STOPPED):
        return "stopped"
    if rec.get("non_viable"):
        return "non-viable"
    made = rec.get("runs") or []
    if not made and not any(runs(a) for a in attempt):
        return "wrote but never ran" if rec.get("files") or any(writes(a) for a in attempt) else "never wrote a reproducer"
    ran = [r for r in made if (r.get("executions") or 0) > 0]
    if not ran:
        return "fuzzed without a replay" if fuzzed(rec) else "never built"
    if any(r.get("outcome") not in (None, "NotReproduced") for r in ran):
        return "ran with another signal"
    reach = [r.get("reachability") or {} for r in ran]
    if any(x.get("function_reached") for x in reach):
        return "reached the function without a signal"
    if any(x.get("known") for x in reach):
        return "ran without reaching the candidate's function"
    return "ran without coverage"


def signal_of(r):
    s = r.get("signature") or {}
    tool, kind = s.get("tool") or "", s.get("kind") or ""
    return (tool if kind in ("", tool) else "%s %s" % (tool, kind)).strip() or r.get("outcome") or "?"


def same_run(a, made=None):
    """The most times an agent ran one command with nothing written since
    its first run of it, whatever else it ran between: (times, tool,
    command). A successful write starts the count again: what runs after
    it runs something new. A reproduction attempt's runs are read whole
    from its record (`made`, when they line up one for one with the calls
    that made a run): the event keeps only the head of a call's arguments,
    and two peer scripts differ past it. A campaign's replay is a run of
    the record that the fuzzing tool made, no run call, and a campaign is
    neither a command run again (the corpus carries over from one to the
    next) nor a write of the files a run builds. Otherwise a call whose
    arguments were cut is no command that can be compared."""
    made = None if made is None else [r for r in made if r.get("campaign") is None]
    making = [c for c in a["calls"] if c["tool"] in REPRO_RUNS and ok(c)]
    aligned = made is not None and len(made) == len(making)
    best, seen, k = (0, "", ""), Counter(), 0
    for c in a["calls"]:
        if c["tool"] in FUZZ:
            continue
        if c["tool"] in WRITES:
            if ok(c):
                seen.clear()
            continue
        if not ok(c):
            continue
        key, shown = (c["tool"] + "\0" + c["args"] if not c["cut"] else None), c["args"]
        if c["tool"] in REPRO_RUNS:
            if aligned:
                r = made[k]
                key = json.dumps([c["tool"], r.get("build_command"), r.get("run_command"), r.get("peer"), (r.get("observation") or {}).get("prediction")], sort_keys=True)
                shown = " ; ".join(x for x in (r.get("build_command"), r.get("run_command")) if x)
            k += 1
        if key is None:
            continue
        seen[key] += 1
        if seen[key] > best[0]:
            best = (seen[key], c["tool"], shown)
    return best


def iteration_of(a, i):
    """An attempt's iteration, 0 the first: the number its label gives (the
    reproduction agent writes it), else its place among its run's attempts."""
    m = re.search(r"\(iteration (\d+)", a.get("label") or "")
    return int(m.group(1)) - 1 if m else i


def outcome_of(rec):
    """A record's outcome, as the layer reads it."""
    return "reproduced" if reproduced(rec) else "interrupted" if interrupted(rec) else "refused" if refused(rec) else "not reproduced"


def reproduction(s, repros, every, window_clusters, all_clusters, cands, live):
    """Layer 4, cluster by cluster, from its record and its attempts.
    `repros` are the records kept to the window, `every` all the store
    holds; a cluster's figures are summed over the window's runs. A
    cluster is

      done         when a record kept to the window stands for it;
      in progress  while the run still going makes it, afresh or again: a
                   record that run is to replace counts for nothing until
                   it is replaced;
      cut short    when a run that ended made it again and wrote nothing:
                   the store keeps the record from before (one kept to the
                   window is done, and marked so);
      left         when a run that ended attempted it and there is no record;
      remade       when it was left and a later cluster of the same
                   representative candidate took its place (an earlier
                   version's resume clustered such a candidate afresh; a
                   resume now makes the cluster itself again, as stored,
                   and one stored twice under a representative goes with
                   the other);
      gone         when there is no record and the store no longer holds
                   the cluster either (an earlier run's, since replaced)."""
    layer = "reproduction"
    by_id = {c["id"]: c for c in all_clusters if c.get("id")}
    kept = {r.get("id") for r in repros}
    own, promoted = {}, []
    for r in every:
        cl = by_id.get(r.get("cluster"))
        mine = not (r.get("notes") or "").startswith(PROMOTED)
        if cl and mine:
            mine = r.get("candidate") == cl.get("representative") or r.get("candidate") in (cl.get("members") or [])
        if not mine:
            if r.get("id") in kept:
                promoted.append(r)
        elif (r.get("created_at") or 0) >= (own.get(r.get("cluster")) or {}).get("created_at", -1):
            own[r.get("cluster")] = r
    attempts = {}
    for a in s.agents.values():
        if a["layer"] == layer and a["cluster"]:
            attempts.setdefault(a["cluster"], []).append(a)
    rows = []
    for cid in sorted({c for c, r in own.items() if r.get("id") in kept} | set(attempts), key=str):
        ags = sorted(attempts.get(cid, []), key=lambda a: a["start"] or 0)
        runs_of = {}
        for a in ags:
            runs_of.setdefault(a["win"], []).append(a)
        latest = max(runs_of, default=None)
        began = {w: run[0]["start"] or 0 for w, run in runs_of.items()}
        rec = own.get(cid)
        # A record's time is in whole seconds: written by attempts that began before its second ended.
        written = (rec.get("created_at") or 0) * 1000 + 1000 if rec else None
        made_by = max((w for w in runs_of if began[w] <= written), default=None) if rec else None
        older = rec is not None and latest is not None and began[latest] > written
        making = live and latest == s.win
        cl = by_id.get(cid) or {}
        if rec is not None and older and making:
            state = "in progress"
        elif rec is not None and rec.get("id") in kept:
            state = "done"
        elif rec is not None:
            state = "cut short"
        elif cid not in by_id:
            state = "gone"
        elif making:
            state = "in progress"
        else:
            state = "left"
        cand = cands.get(cl.get("representative")) or cands.get((rec or {}).get("candidate")) or {}
        function = cand.get("function_name") or next((a["label"].split(": ", 1)[1].split(" (")[0] for a in ags if ": " in a["label"]), "?")
        usage = ledger()
        for t in (s.cluster_tokens.get((layer, cid)) or {}).values():
            for k in usage:
                usage[k] += t[k]
        notes = (rec.get("notes") or "") if rec is not None and rec.get("id") in kept else ""
        caps = [m for m in (CAP_OF.search(t) for t in [notes] + [a["outcome"] or "" for a in ags]) if m]
        bound = [iteration_of(a, i) + 1 for w in sorted(runs_of) for i, a in enumerate(runs_of[w]) if TASK_CAP in (a["outcome"] or "")]
        row = {"cluster": cid, "function": function, "family": cand.get("family"), "representative": cl.get("representative") or (rec or {}).get("candidate"),
               "state": state, "runs_of_layer": len(runs_of),
               # Taken up again: before the window's last attempts at it came a record, another run's attempts, or the cluster's own record stored before that run began.
               "again": older or len(runs_of) > 1 or (bool(cl) and s.start_of.get(latest) is not None and (cl.get("created_at") or 0) * 1000 + 1000 <= s.start_of[latest]),
               "cut_short": older and not making,
               "fresh": fresh(usage) if usage["calls"] else None, "total": whole(usage) if usage["calls"] else None, "calls": usage["calls"],
               "attempts": len(ags) if ags else (rec or {}).get("iterations"), "steps": sum(steps_of(a) for a in ags) if ags else None,
               "writes": sum(writes(a) for a in ags), "runs": sum(runs(a) for a in ags),
               "builds_failed": sum(1 for a in ags for c in a["calls"] if c["tool"] in REPRO_RUNS and c["head"].startswith("BUILD FAILED")),
               "refused_attempts": sum(1 for a in ags if refusal(a)), "models": dict(sum((a["models"] for a in ags), Counter())),
               "cap": bool(caps or bound), "cap_of": int(caps[0].group(2)) if caps else None,
               "cap_at": bound[-1] if bound else ((rec or {}).get("iterations") if caps else None),
               "agents": [{"agent": a["id"], "label": a["label"], "run": a["win"], "steps": steps_of(a), "outcome": short(a["outcome"], 200) or None,
                           "writes": writes(a), "runs": runs(a), "fresh": fresh(a["usage"])} for a in ags]}
        record_run = runs_of.get(made_by, []) if made_by is not None else []
        if state == "done":
            row.update(record=rec.get("id"), sanitizer=rec.get("sanitizer"), iterations=rec.get("iterations"), notes=short(rec.get("notes"), 300),
                       outcome=outcome_of(rec), flaky=bool(rec.get("flaky")) if reproduced(rec) else None,
                       not_self_contained=bool(rec.get("not_self_contained")) if reproduced(rec) else None, signal=signal_of(rec) if reproduced(rec) else None,
                       ended=None if reproduced(rec) else why_ended(rec, record_run), stands=None,
                       ran=row["runs"] > 0 or any((r.get("executions") or 0) > 0 for r in rec.get("runs") or []))
        else:
            row.update(outcome=None, ended=None, ran=row["runs"] > 0, stands=outcome_of(rec) if rec is not None else None)
        # The attempts the record's runs line up with, and the record.
        row["_attempt"], row["_rec"] = (record_run, rec) if state == "done" else (runs_of.get(latest, []), None)
        rows.append(row)
    # A cluster left by a run that ended, whose candidate a later cluster
    # stands for: one made after its last attempt, or one at work or done.
    made = {}
    for c in all_clusters:
        made.setdefault(c.get("representative"), []).append(((c.get("created_at") or 0) * 1000, c.get("id")))
    taken = {r["representative"] for r in rows if r["state"] not in ("left", "gone")}
    for r in rows:
        last = max((a["start"] or 0 for a in attempts.get(r["cluster"], [])), default=0)
        if r["state"] == "left" and (r["representative"] in taken or any(t > last and other != r["cluster"] for t, other in made.get(r["representative"], []))):
            r["state"] = "remade"
    done = [r for r in rows if r["state"] == "done"]
    unmatched = [r for r in done if r["outcome"] != "reproduced"]
    capped = [r for r in rows if r["cap"]]
    again = [r for r in rows if r["again"]]
    # Of how many. One run read: the layer's own count of the clusters it
    # queued, once it has counted one done; before that, the clusters
    # known so far, at least. Several runs: each cluster they made or
    # worked on once, by its representative candidate, which a copy an
    # earlier version's resume made afresh keeps; those no longer stored
    # are apart.
    in_runs = sorted({st["win"] for st in s.stages if st["layer"] == layer} | {a["win"] for run in attempts.values() for a in run})
    known = {r["representative"] or r["cluster"] for r in rows if r["state"] != "gone"} | {c.get("representative") or c.get("id") for c in window_clusters}
    counted = (s.progress.get((layer, "clusters", in_runs[0])) or (None, None))[1] if len(in_runs) == 1 else None
    if counted:
        of, by = counted, "the layer"
    else:
        of, by = len(known), "the runs" if len(in_runs) > 1 else "known so far"
    return {
        "clusters": of, "counted_by": by, "runs": len(in_runs),
        "done": len(done), "in_progress": sum(1 for r in rows if r["state"] == "in progress"), "left": sum(1 for r in rows if r["state"] == "left"),
        "cut_short": sum(1 for r in rows if r["state"] == "cut short"), "remade": sum(1 for r in rows if r["state"] == "remade"),
        "gone": sum(1 for r in rows if r["state"] == "gone"),
        "reproduced": sum(1 for r in done if r["outcome"] == "reproduced"), "flaky": sum(1 for r in done if r.get("flaky")),
        # Matched once, and its files and commands do not rebuild the driver: no replay of it can be made.
        "not_self_contained": sum(1 for r in done if r.get("not_self_contained")),
        "refused": sum(1 for r in done if r["outcome"] == "refused"), "interrupted": sum(1 for r in done if r["outcome"] == "interrupted"),
        "not_reproduced": sum(1 for r in done if r["outcome"] == "not reproduced"),
        "again": {"clusters": len(again), "done": dict(Counter(r["outcome"] for r in again if r["state"] == "done" and not r["cut_short"]).most_common()),
                  "in_progress": sum(1 for r in again if r["state"] == "in progress"),
                  "cut_short": dict(Counter(r["outcome"] or r["stands"] for r in again if r["cut_short"]).most_common())},
        "signals": dict(Counter(r["signal"] for r in done if r["signal"]).most_common()),
        "promoted": dict(Counter(signal_of(r) for r in promoted).most_common()),
        "per_cluster": {"fresh_tokens": spread([r["fresh"] for r in done]), "attempts": spread([r["attempts"] for r in done]), "steps": spread([r["steps"] for r in done])},
        "cap": {"hits": len(capped), "of": next((r["cap_of"] for r in capped if r["cap_of"]), None), "at_attempt": spread([r["cap_at"] for r in capped]),
                "clusters": [r["cluster"] for r in capped]},
        "ended": {c: [r["cluster"] for r in unmatched if r["ended"] == c] for c in ENDED if any(r["ended"] == c for r in unmatched)},
        "spent_without_running": [{k: r[k] for k in ("cluster", "function", "state", "fresh", "attempts", "steps", "ended")}
                                  for r in sorted((r for r in rows if not r["ran"] and r["fresh"]), key=lambda r: -r["fresh"])][:10],
        "rows": rows,
    }


def patching(patches, cands):
    """Layer 5: accepted, interrupted (Patch::was_interrupted), and what
    failed in the rest. A patch whose last edits were never validated
    carries an empty validation: that is "not validated", not a failure of
    every criterion (Patch::why_not_accepted)."""
    if not patches:
        return None
    good = [p for p in patches if accepted(p.get("validation") or {})]
    cut = [p for p in patches if p not in good and (p.get("interrupted") or UNAVAILABLE in (p.get("notes") or ""))]
    rest = [p for p in patches if p not in good and p not in cut]
    failing, why = Counter(), {}
    for p in rest:
        v = p.get("validation") or {}
        if not v.get("applies") and not v.get("compiles") and (p.get("notes") or "").strip():
            why[p.get("id")] = ["not validated"]
        else:
            why[p.get("id")] = failures(v) or (["never reviewed by the judge"] if v.get("judge_required") and not v.get("judge") else ["no failing criterion recorded"])
        # Each criterion once per patch, in the order PatchValidation::failures gives them.
        failing.update(list(dict.fromkeys("screen" if f.startswith("screen: ") else f for f in why[p.get("id")])))
    return {"accepted": len(good), "not_accepted": len(rest), "interrupted": len(cut), "failing": dict(failing.most_common()),
            "patches": [{"id": p.get("id"), "cluster": p.get("cluster"), "function": (cands.get(p.get("candidate")) or {}).get("function_name"),
                         "state": "accepted" if p in good else "interrupted" if p in cut else "not accepted", "failures": why.get(p.get("id"), []),
                         "notes": short(p.get("notes"), 300)} for p in patches]}


# --- the report --------------------------------------------------------------

def run_stage(st):
    """A layer's run as run.json records it once it ended: no hold, no budget."""
    a, b = (st.get("started_at") or 0) * 1000, (st.get("finished_at") or 0) * 1000
    return {"layer": st.get("stage"), "start_ms": a, "end_ms": b, "began_ms": a, "running": False, "outcome": outcome_words(st.get("outcome")),
            "began_before_window": False, "wall_ms": b - a, "held_ms": 0, "budget_secs": 0, "counted_ms": b - a, "summary": st.get("summary") or "", "from": "run.json"}


def run_tokens(t):
    """run.json's count of a layer's model calls, or the scan's, as a ledger."""
    t = t or {}
    return {"calls": t.get("calls") or 0, "prompt": t.get("prompt_tokens") or 0, "completion": t.get("completion_tokens") or 0, "cached": t.get("cached_tokens") or 0}


def build(scan_dir, since="resume", now_ms=None):
    """Everything the report says, as one record."""
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    run = read_json(os.path.join(scan_dir, "run.json")) or {}
    status = status_words(run.get("status"))
    running = status == "Running"
    path = os.path.join(scan_dir, "events.jsonl")
    offset, start, n_events = last_start(path)
    if since == "resume" and start is not None:
        s, begin = Stream(), start.get("ts_ms")
    elif since in ("resume", "all"):
        # No start recorded is everything recorded.
        s, begin, offset = Stream(), None, 0
    else:
        s, begin, offset = Stream(int(since)), int(since), 0
    for e in records(path, offset):
        s.add(e)
    s.close(running)
    start_s = None if begin is None else int(begin // 1000)

    info, kept = {}, {}
    every = {name: unique(records(os.path.join(scan_dir, name + ".jsonl"))) for name in ("reproducers", "clusters", "patches")}
    for name, items in every.items():
        kept[name], how, of = windowed(items, start_s)
        info[name] = {"kept": len(kept[name]), "of": of, "how": how}
    wanted = {c.get("representative") for c in every["clusters"]} | {r.get("candidate") for r in every["reproducers"]} | {p.get("candidate") for p in kept["patches"]}
    cands = {c["id"]: {"function_name": c.get("function_name"), "family": c.get("family")} for c in records(os.path.join(scan_dir, "candidates.jsonl")) if c.get("id") in wanted}

    held = [(h["start"], h["end"]) for h in s.holds]
    stages = []
    for st in s.stages:
        stop = st["end"] if st["end"] is not None else st["seen"]
        wall = stop - st["start"] if st["start"] is not None and stop is not None else None
        held_ms = overlap(held, st["start"], stop) if wall is not None else 0
        stages.append({"layer": st["layer"], "start_ms": st["start"], "end_ms": st["end"], "began_ms": st["began"], "running": st["outcome"] == "running", "outcome": st["outcome"],
                       "began_before_window": st["before"], "wall_ms": wall, "held_ms": held_ms, "budget_secs": st.get("budget_secs") or 0,
                       "counted_ms": wall - held_ms if wall is not None else None, "summary": st.get("summary") or "", "from": "events"})
    tokens = {book: {k: booked(t) for k, t in rows.items()} for book, rows in s.tokens.items()}
    early, before = [], ledger()
    if not s.n:
        # No events: what run.json says of the layers that ran in the window.
        for st in run.get("stages") or []:
            if start_s is None or (st.get("started_at") or 0) >= start_s:
                stages.append(run_stage(st))
                led = run_tokens(st.get("tokens"))
                if led["calls"] or whole(led):
                    prior = tokens["layer"].get(st.get("stage")) or ledger()
                    tokens["layer"][st.get("stage")] = booked({k: prior[k] + led[k] for k in led})
    elif begin is None:
        # The whole scan, and the events may begin after it did (a stream
        # kept from a later start on): run.json keeps the layer runs that
        # ended before them. Its seconds are whole, so one that began in the
        # second of the first event is the stream's.
        early = [st for st in run.get("stages") or [] if ((st.get("started_at") or 0) + 1) * 1000 <= s.first]
        stages[:0] = [run_stage(st) for st in early]
        for st in early:
            for k, v in run_tokens(st.get("tokens")).items():
                before[k] += v
    # The layers in the order they ran, then any other the calls name.
    order = list(dict.fromkeys([st["layer"] for st in stages] + list(tokens["layer"]) + [a["layer"] for a in s.agents.values()]))
    tokens["layer"] = {k: tokens["layer"][k] for k in order if k in tokens["layer"]}
    for book in ("model", "tier"):
        tokens[book] = dict(sorted(tokens[book].items(), key=lambda kv: -kv[1]["total"]))
    all_calls = dict(before)
    for t in tokens["layer"].values():
        for k in all_calls:
            all_calls[k] += t[k]
    # What run.json counts and neither the events nor its earlier layer runs do.
    unseen = fresh(run_tokens(run.get("tokens"))) - fresh(all_calls) if begin is None and s.n else 0
    tokens["before_events"] = booked(before) if early else None
    tokens["all"] = booked(all_calls)
    agents = {}
    for layer in order:
        mine = [a for a in s.agents.values() if a["layer"] == layer]
        steps, calls = s.steps.get(layer, (0, 0))
        if mine or steps:
            agents[layer] = {"agents": len(mine), "steps": steps, "tool_calls": calls, "refused": sum(refusal(a) for a in mine),
                             "capped": sum(TASK_CAP in (a["outcome"] or "") for a in mine), "unavailable": sum(unavailable(a) for a in mine)}
    refusing = [a for a in s.agents.values() if refusal(a)]
    refusals = {"attempts": len(s.agents), "refused": len(refusing), "by_layer": dict(Counter(a["layer"] for a in refusing).most_common()),
                "by_model": dict(Counter(refused_by(a) for a in refusing).most_common())}

    # The reproduction layer still at work when the window ends: what it makes is in progress.
    live = any(st["layer"] == "reproduction" and st["outcome"] == "running" for st in s.stages)
    repro = reproduction(s, kept["reproducers"], every["reproducers"], kept["clusters"], every["clusters"], cands, live)
    report = {"made_ms": now_ms,
              "scan": {"dir": os.path.abspath(scan_dir), "id": run.get("id") or os.path.basename(os.path.abspath(scan_dir)), "status": status,
                       "root": (run.get("scope") or {}).get("root"), "operator": (run.get("scope") or {}).get("operator")},
              "window": {"since": since, "start_ms": begin if begin is not None else s.first, "end_ms": s.last, "events": s.n, "of": n_events, "starts": len(s.starts),
                         "resumed": bool((start or {}).get("resumed")) if since == "resume" else None, "layers": (start or {}).get("layers") if since == "resume" else None,
                         "start_recorded": start is not None, "finished": status_words(str(s.finished.get("status"))) if s.finished else None,
                         "paused_at_end": s.paused_at_end, "stream_last_ms": s.latest,
                         "before_events": {"stages": len(early), "from_ms": (early[0].get("started_at") or 0) * 1000, "fresh": fresh(before)} if early else None,
                         "unseen_fresh": unseen if unseen > 0 else None},
              "records": info, "stages": stages,
              "holds": [{"model": h["model"], "start_ms": h["start"], "end_ms": h["end"], "held_ms": h["end"] - h["start"], "lifted": h["lifted"], "why": h["why"]} for h in s.holds],
              "held_ms": union(held), "tokens": tokens, "agents": agents, "refusals": refusals, "reproduction": repro, "patch": patching(kept["patches"], cands)}
    found = anomalies(report, s, repro, now_ms)
    report["anomalies"] = sorted(found, key=lambda a: KINDS.index(a["kind"]))
    for r in repro["rows"]:
        del r["_attempt"], r["_rec"]
    return report


def clause(text, i):
    """The part of a layer's summary around position i: one variant's of
    `variants: a | b`, up to the next clause."""
    a = max(text.rfind(" | ", 0, i) + 3 if " | " in text[:i] else 0, text.rfind("variants: ", 0, i) + 10 if "variants: " in text[:i] else 0)
    ends = [j for j in (text.find(" | ", i), text.find("; ", text.find(":", i) + 1)) if j >= 0]
    return text[a: min(ends) if ends else len(text)]


def anomalies(report, s, repro, now_ms):
    out = []

    def flag(kind, text, layer=None, cluster=None, agent=None):
        out.append({"kind": kind, "text": text, "layer": layer, "cluster": cluster, "agent": agent})

    # The scan's process ended without saying how: run.json still reads
    # Running and the stream, whatever the window, has recorded nothing for
    # hours. A pause is the operator's.
    if report["scan"]["status"] == "Running" and s.latest is not None and now_ms - s.latest >= QUIET and not s.paused_now:
        flag("quiet", "the scan reads Running but has recorded nothing for %s, since %s: its process may have ended without recording how" % (dur(now_ms - s.latest), at(s.latest)))
    for st in report["stages"]:
        if st["outcome"] == "no end recorded":
            began = ("began before the window" if st["began_ms"] is None else "started at %s, before the window," % at(st["began_ms"])) if st["began_before_window"] \
                else "started at %s" % at(st["start_ms"])
            flag("layer failed", "%s %s and has no end recorded: its process stopped first" % (st["layer"], began), st["layer"])
        elif st["outcome"] not in ("Succeeded", "running") and CANCELLED not in st["outcome"]:
            flag("layer failed", "%s ended %s (%s)" % (st["layer"], short(st["outcome"], 160), at(st["end_ms"])), st["layer"])
    seen = set()
    for t in s.texts:
        if PANIC in t["text"] and t["text"] not in seen:
            seen.add(t["text"])
            i = t["text"].find(PANIC)
            flag("panic", "%s, %s: %s%s" % (t["layer"] or "the scan", t["where"], "…" if i > 60 else "", short(t["text"][max(0, i - 60):], 150)), t["layer"], t["cluster"], t["agent"])
    # More than half of the attempts that ended in the window's last hour were refused.
    ended = [a for a in s.agents.values() if a["end"] is not None and s.last is not None and a["end"] >= s.last - HOUR]
    no = [a for a in ended if refusal(a)]
    if len(ended) >= MIN_ENDED and 2 * len(no) > len(ended):
        latest = max(no, key=lambda a: a["end"])
        flag("refusals rising", "%d of the %d attempts that ended in the last hour were refused by the provider's safeguards (%s)" % (
            len(no), len(ended), counts(Counter(refused_by(a) for a in no))), latest["layer"], latest["cluster"], latest["id"])
    told = set()
    for t in s.texts:
        i = t["text"].find(NO_COVERAGE)
        if i >= 0 and clause(t["text"], i) not in told:
            told.add(clause(t["text"], i))
            flag("no coverage", "%s: a variant image without coverage: %s" % (t["layer"] or "the scan", short(clause(t["text"], i), 170)), t["layer"])
    # A variant whose runs never knew what they reached, whatever its build said.
    variants = {}
    for r in repro["rows"]:
        for x in (r["_rec"] or {}).get("runs") or []:
            if (x.get("executions") or 0) > 0:
                v = variants.setdefault(r.get("sanitizer") or "?", [0, 0])
                v[0] += 1
                v[1] += bool((x.get("reachability") or {}).get("known"))
    for variant, (n, known) in sorted(variants.items()):
        if n >= MIN_RUNS and not known:
            flag("no coverage", "reproduction: none of the %d runs of the %s variant had coverage: no run could say what it reached" % (n, variant), "reproduction")
    # The model did not answer: attempts that ended on its provider's error,
    # and the clusters they leave to a resume.
    failed = sorted((a for a in s.agents.values() if unavailable(a)), key=lambda a: a["end"] or 0)
    cut = [r for r in repro["rows"] if r.get("outcome") == "interrupted"]
    if failed:
        first, last = failed[0], failed[-1]
        when = "at %s" % at(first["end"]) if len(failed) == 1 else "%s to %s" % (at(first["end"]), at(last["end"], first["end"]))
        # The provider's own words: what follows the innermost "error: ".
        said = Counter(short(a["outcome"].rsplit("error: ", 1)[-1], 90) for a in failed).most_common(1)[0]
        flag("model unavailable", "%d attempt(s) ended on an error of the model's provider, %s (%s)%s; %s: %s" % (
            len(failed), when, counts(Counter(a["layer"] or "?" for a in failed)), ", %d cluster(s) left to a resume" % len(cut) if cut else "",
            "it said" if said[1] == len(failed) else "%d said" % said[1], said[0]), first["layer"], first["cluster"], first["id"])
    elif cut:
        why = (cut[0]["_rec"] or {}).get("notes") or ""
        flag("model unavailable", "%d cluster(s) cut short by the model, made again on a resume; the first, %s: %s" % (
            len(cut), cut[0]["function"], short(why[why.find(UNAVAILABLE):] if UNAVAILABLE in why else why, 110)), "reproduction", cut[0]["cluster"])
    for h in report["holds"]:
        if h["held_ms"] >= LONG:
            flag("model held", "%s held on its usage limit for %s (%s to %s)%s" % (h["model"], dur(h["held_ms"]), at(h["start_ms"]), at(h["end_ms"], h["start_ms"]),
                                                                                    "" if h["lifted"] else ", not lifted when the window ends"))
    # An agent that waited an hour for its model, beyond what a hold or a
    # pause explains: the model did not answer.
    stops = [(h["start_ms"], h["end_ms"]) for h in report["holds"]] + s.paused
    for aid, a, b in s.waits:
        if (b - a) - overlap(stops, a, b) >= LONG:
            ag = s.agents[aid]
            flag("model slow", "%s: waited %s for its model (%s to %s), beyond any usage-limit hold" % (label(ag), dur(b - a), at(a), at(b, a)), ag["layer"], ag["cluster"], aid)
    for a in sorted(s.agents.values(), key=lambda a: a["start"] or 0):
        # Only read: no file written and nothing run, not even a build that
        # failed. An attempt that runs its files again with another peer
        # script writes nothing and is at work.
        if a["kind"] in MAKERS and steps_of(a) >= MANY_STEPS and not writes(a) and not tried(a):
            flag("no write", "%s: %d steps, nothing written or run" % (label(a), steps_of(a)), a["layer"], a["cluster"], a["id"])
    rows = {r["cluster"]: r for r in repro["rows"]}
    for a in sorted(s.agents.values(), key=lambda a: a["start"] or 0):
        made, row = None, rows.get(a["cluster"]) if a["layer"] == "reproduction" else None
        if row and row["_rec"] and a in row["_attempt"]:
            # The record's runs of this attempt: those of its iteration.
            i = iteration_of(a, row["_attempt"].index(a))
            made = [x for x in row["_rec"].get("runs") or [] if x.get("iteration") == i]
        times, tool, shown = same_run(a, made)
        if times >= SAME_RUN:
            flag("same run", "%s: %s %d times, nothing written between: %s" % (label(a), tool, times, short(shown, 100)), a["layer"], a["cluster"], a["id"])
    return out


# --- the screen --------------------------------------------------------------

def anomaly_lines(rep, shown=SHOWN):
    """The anomalies to show, kind by kind, the gravest first. Of a kind with
    more than PER_KIND, its first ones and how many more there are. Every
    kind has a line before any has a second, `shown` lines at most, and what
    does not fit is counted at the end. The JSON has every one."""
    groups = {}
    for a in rep["anomalies"]:
        groups.setdefault(a["kind"], []).append(short(a["text"], 200))
    entries = {}
    for kind, texts in groups.items():
        if len(texts) <= PER_KIND:
            entries[kind] = [(t, 1) for t in texts]
        else:
            entries[kind] = [(t, 1) for t in texts[: PER_KIND - 1]] + [("and %d more of this kind (%s)" % (len(texts) - PER_KIND + 1, kind), len(texts) - PER_KIND + 1)]
    picked = [(kind, i) for i in range(PER_KIND) for kind in entries if i < len(entries[kind])][:shown]
    lines = [entries[kind][i] for kind in entries for i in range(PER_KIND) if (kind, i) in picked]
    left = len(rep["anomalies"]) - sum(n for _, n in lines)
    return [t for t, _ in lines], ["… %d more in the JSON (--json)" % left] if left else []


def text(rep, quiet=False):
    if quiet:
        lines, tail = anomaly_lines(rep)
        return "".join(l + "\n" for l in lines + tail)
    out = []
    w = out.append
    sc, win = rep["scan"], rep["window"]
    w("scan %s: %s%s" % (sc["id"], sc["status"], "; operator %s, %s" % (sc["operator"], sc["root"]) if sc.get("root") else ""))
    if win["events"]:
        if win["since"] == "resume" and win["start_recorded"]:
            what = "the last start of the scan" + (" (a resume: %s)" % ", ".join(win["layers"] or []) if win["resumed"] else "")
        elif win["since"] in ("resume", "all"):
            what = "everything recorded, %d start(s)" % win["starts"]
        else:
            what = "from the time given"
        w("window: %s, %s to %s, %s; %d of %d event(s)%s" % (what, at(win["start_ms"]), at(win["end_ms"], win["start_ms"]), dur((win["end_ms"] or 0) - (win["start_ms"] or 0)),
                                                         win["events"], win["of"], "; it ended %s" % win["finished"] if win["finished"] else ""))
        early = win.get("before_events")
        if early or win.get("unseen_fresh"):
            # The events begin after the scan did, or miss what run.json counts.
            w("  the events do not hold the whole scan:%s%s" % (
                " run.json has %d layer run(s) from %s on that ended before the first event (%s fresh tokens)" % (early["stages"], at(early["from_ms"]), tok(early["fresh"])) if early else "",
                "%s run.json counts %s fresh tokens more than these hold" % (";" if early else "", tok(win["unseen_fresh"])) if win.get("unseen_fresh") else ""))
    elif win["of"]:
        w("window: no event from %s on; the last of the scan's %d event(s) was at %s" % (at(win["start_ms"]), win["of"], at(win["stream_last_ms"])))
    else:
        w("window: no event recorded%s" % ("" if os.path.exists(os.path.join(sc["dir"], "events.jsonl")) else ": the scan has no events.jsonl"))
    how = {"by time": "kept to the window by the time they carry", "all": "all of them", "untimed": "all of them, as they carry no time"}
    groups = {}
    for name, r in rep["records"].items():
        groups.setdefault(r["how"], []).append("%s %d of %d" % (name, r["kept"], r["of"]) if r["how"] == "by time" else "%s %d" % (name, r["of"]))
    w("records: " + "; ".join("%s: %s" % (how[k], ", ".join(v)) for k, v in groups.items()))

    w("")
    w("how it ended")
    # Runs of one layer one after another that ended alike are one line.
    runs_of = []
    for st in rep["stages"]:
        if runs_of and not st["running"] and not runs_of[-1][0]["running"] and (runs_of[-1][0]["layer"], runs_of[-1][0]["outcome"]) == (st["layer"], st["outcome"]):
            runs_of[-1].append(st)
        else:
            runs_of.append([st])
    if len(runs_of) > RUNS_SHOWN:
        earlier = runs_of[: len(runs_of) - RUNS_SHOWN + 1]
        w("  … %d earlier run(s) of layers, %s, in the JSON" % (sum(len(g) for g in earlier), dur(sum(x["wall_ms"] or 0 for g in earlier for x in g))))
        runs_of = runs_of[len(earlier):]
    for group in runs_of:
        st, wall, held = group[0], sum(x["wall_ms"] or 0 for x in group), sum(x["held_ms"] for x in group)
        took = dur(wall) if st["wall_ms"] is not None else "?"
        many = " %d times," % len(group) if len(group) > 1 else ","
        notes = ["%s of it held" % dur(held)] if held else []
        # The budget counts what was not held; shown once half of it is used.
        if len(group) == 1 and st["budget_secs"] and st["counted_ms"] is not None and st["counted_ms"] >= st["budget_secs"] * 500:
            notes.append("%d%% of its %s budget" % (100 * st["counted_ms"] // (st["budget_secs"] * 1000), dur(st["budget_secs"] * 1000)))
        w("  %-14s %s%s %s%s%s%s%s" % (st["layer"], short(st["outcome"], 90), many, took, " in all" if len(group) > 1 else "", " so far" if st["running"] else "",
                                       " in the window" if st["began_before_window"] else "", " (%s)" % "; ".join(notes) if notes else ""))
    if not rep["stages"]:
        w("  no layer ran in the window")
    if rep["holds"]:
        by = {}
        for h in rep["holds"]:
            by.setdefault(h["model"], []).append(h)
        w("  held on usage limits %s in all: %s" % (dur(rep["held_ms"]), short("; ".join("%s %s (%s)" % (m, dur(sum(h["held_ms"] for h in hs)), ", ".join(
            "%s to %s%s" % (at(h["start_ms"]), at(h["end_ms"], h["start_ms"]), "" if h["lifted"] else ", not lifted") for h in hs[:2])) for m, hs in by.items()), 140)))
    else:
        w("  no model call was held on a usage limit")

    w("")
    tk, ag = rep["tokens"], rep["agents"]
    if tk["all"]["calls"] or ag:
        w("%-30s %6s %9s %9s %7s %7s %10s %7s" % ("by layer", "calls", "fresh", "total", "agents", "steps", "calls/step", "refused"))
        for layer in dict.fromkeys(list(tk["layer"]) + list(ag)):
            t, g = tk["layer"].get(layer) or booked(ledger()), ag.get(layer)
            w("  %-28s %6d %9s %9s %7s %7s %10s %7s" % (short(layer or "-", 28), t["calls"], tok(t["fresh"]), tok(t["total"]), g["agents"] if g else "-", g["steps"] if g else "-",
                                                     "%.2f" % (g["tool_calls"] / g["steps"]) if g and g["steps"] else "-", g["refused"] if g else "-"))
        if tk.get("before_events"):
            t = tk["before_events"]
            w("  %-28s %6d %9s %9s" % ("before the events (run.json)", t["calls"], tok(t["fresh"]), tok(t["total"])))
        if len(tk["layer"]) > 1 or tk.get("before_events"):
            w("  %-28s %6d %9s %9s" % ("all", tk["all"]["calls"], tok(tk["all"]["fresh"]), tok(tk["all"]["total"])))
        for book, n in (("model", 3), ("tier", 3)):
            items = list(tk[book].items())
            for k, t in items[:n]:
                w("  %-28s %6d %9s %9s" % (short("%s %s" % (book, k), 28), t["calls"], tok(t["fresh"]), tok(t["total"])))
            if len(items) > n:
                rest = [t for _, t in items[n:]]
                w("  %-28s %6d %9s %9s" % ("%d other %ss" % (len(rest), book), sum(t["calls"] for t in rest), tok(sum(t["fresh"] for t in rest)), tok(sum(t["total"] for t in rest))))
        rf = rep["refusals"]
        if rf["refused"]:
            w("  refused by the provider's safeguards: %d of %d agent(s); by the model the refusal names: %s" % (rf["refused"], rf["attempts"], short(counts(rf["by_model"]), 80)))
    else:
        w("tokens: no model call in the window")

    rp = rep["reproduction"]
    w("")
    if not rp["rows"]:
        w("reproduction: nothing in the window")
    else:
        state = ["%d in progress" % rp["in_progress"]] if rp["in_progress"] else []
        state += ["%d left without a record by a run that ended" % rp["left"]] if rp["left"] else []
        state += ["%d made again and cut short" % rp["cut_short"]] if rp["cut_short"] else []
        w("reproduction: %d of %s%d cluster(s) done%s%s%s" % (rp["done"], "at least " if rp["counted_by"] == "known so far" else "", rp["clusters"],
                                                              " over %d runs" % rp["runs"] if rp["runs"] > 1 else "", "".join(", " + x for x in state),
                                                              "; %d of an earlier run no longer stored" % rp["gone"] if rp["gone"] else ""))
        apart = ["%d flaky" % rp["flaky"]] if rp["flaky"] else []
        apart += ["%d whose files and commands do not rebuild the reproducer" % rp["not_self_contained"]] if rp.get("not_self_contained") else []
        w("  reproduced %d%s, refused %d, interrupted %d, not reproduced %d" % (rp["reproduced"], " (%s)" % ", ".join(apart) if apart else "", rp["refused"], rp["interrupted"], rp["not_reproduced"]))
        ag = rp["again"]
        if ag["clusters"]:
            # Clusters an earlier run had taken up: how their retries went.
            parts = ["done %d: %s" % (sum(ag["done"].values()), counts(ag["done"]))] if ag["done"] else []
            parts += ["in progress %d" % ag["in_progress"]] if ag["in_progress"] else []
            parts += ["cut short %d, the earlier record standing: %s" % (sum(ag["cut_short"].values()), counts(ag["cut_short"]))] if ag["cut_short"] else []
            w("  made again: %d%s" % (ag["clusters"], " (%s)" % "; ".join(parts) if parts else ""))
        if rp["signals"]:
            w("  signals matched: " + short(counts(rp["signals"]), 150))
        if rp["promoted"]:
            w("  unexpected signals promoted to candidates: " + short(counts(rp["promoted"]), 120))
        pc = rp["per_cluster"]
        if pc["fresh_tokens"]["n"] or pc["attempts"]["n"]:
            parts = ["%s %s / %s / %s" % (name, f(pc[key]["median"]), f(pc[key]["p90"]), f(pc[key]["max"]))
                     for name, key, f in (("fresh tokens", "fresh_tokens", tok), ("attempts", "attempts", str), ("steps", "steps", str)) if pc[key]["n"]]
            w("  per cluster done%s, median / p90 / max: " % (" (over all its runs)" if rp["runs"] > 1 else "") + "; ".join(parts))
        cap = rp["cap"]
        if cap["hits"]:
            a = cap["at_attempt"]
            where = "" if not a["n"] else ", at attempt %s" % a["median"] if a["min"] == a["max"] else ", at attempt %s (median; %s to %s)" % (a["median"], a["min"], a["max"])
            w("  the cluster cap%s stopped %d cluster(s)%s" % (" of %s fresh tokens" % tok(cap["of"]) if cap["of"] else "", cap["hits"], where))
        if rp["ended"]:
            body = ", ".join("%s %d" % (k, len(v)) for k, v in rp["ended"].items())
            head = "  why the %d unmatched ended: " % sum(len(v) for v in rp["ended"].values())
            while len(head) + len(body) > 140 and ", " in body[: 140 - len(head)]:
                cut = body.rfind(", ", 0, 140 - len(head))
                w(head + body[: cut + 1])
                head, body = "    ", body[cut + 2:]
            w(head + body)
        if rp["spent_without_running"]:
            w("  most spent without running a reproducer: " + short("; ".join("%s %s in %s attempt(s), %s" % (r["function"], tok(r["fresh"]), r["attempts"], r["ended"] or STATES[r["state"]])
                                                                             for r in rp["spent_without_running"][:3]), 160))

    pt = rep["patch"]
    if pt is not None:
        w("")
        w("patch: %d accepted, %d not accepted, %d interrupted" % (pt["accepted"], pt["not_accepted"], pt["interrupted"]))
        if pt["failing"]:
            w("  failing: " + short(counts(pt["failing"]), 150))
    elif rep["records"]["patches"]["of"]:
        w("")
        w("patch: none of the %d patch record(s) is in the window" % rep["records"]["patches"]["of"])

    w("")
    w("anomalies: none" if not rep["anomalies"] else "anomalies (%d)" % len(rep["anomalies"]))
    # The anomalies have the room the rest left on the screen, four lines at least.
    lines, tail = anomaly_lines(rep, max(4, min(SHOWN, SCREEN - len(out) - 1)))
    out += ["  - " + l for l in lines] + ["  " + l for l in tail]
    return "\n".join(out) + "\n"


def main(argv):
    usage = "usage: runreport.py SCAN_DIR [--since resume|all|EPOCH_MS] [--json OUT] [--quiet]"
    since, out, quiet, rest, i = "resume", None, False, [], 0
    while i < len(argv):
        if argv[i] in ("--since", "--json"):
            if i + 1 >= len(argv):
                sys.exit(usage)
            since, out = (argv[i + 1], out) if argv[i] == "--since" else (since, argv[i + 1])
            i += 2
        elif argv[i] == "--quiet":
            quiet, i = True, i + 1
        elif argv[i].startswith("--"):
            sys.exit(usage)
        else:
            rest.append(argv[i])
            i += 1
    if len(rest) != 1 or not (since in ("resume", "all") or since.isdigit()):
        sys.exit(usage)
    if not os.path.isdir(rest[0]):
        sys.exit("%s is not a scan directory" % rest[0])
    rep = build(rest[0], since)
    if out:
        with open(out, "w") as fh:
            json.dump(rep, fh, indent=1, default=str)
            fh.write("\n")
    try:
        sys.stdout.write(text(rep, quiet))
        sys.stdout.flush()
    except BrokenPipeError:
        # A reader that stopped early (`| head`) is no error; nothing more is written.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


if __name__ == "__main__":
    main(sys.argv[1:])
