"""Written for: whoever reads the held-out runs of December 2026.

The blind readers of docs/evaluation.md ("What is read": Readers, blind,
as amended the eighth time): which matched records are drawn, what each
reader is shown, and how the verdicts are combined. Two models, not the
one that wrote the reproducers, each read each drawn record once through
the claude CLI, with none of the CLI's context and none of the
repository's: an empty working directory, no settings, no MCP servers,
the PROMPT below as the whole system prompt. Each judges a record the
candidate's defect, another defect of the project, no defect of the
project, or cannot tell.

    python3 -I readers.py draw GROUP SCAN_DIR... --out DRAW.json
        The group's records (krb5; capstone's base scan; one arm, its
        counted repeats only): every matched record of the scans
        (expected_matched, not non_viable), less those of candidates
        promoted from an unexpected signal, which are kept apart. They are
        ordered by run label (a staged repeat's label, else its scan's id)
        and record id, and past twenty, twenty are drawn by
        random.Random(SEED).sample. Prints only how many were drawn.

    python3 -I readers.py read DRAW.json --out VERDICTS.json [--claude BIN] [--limit N]
        Each drawn record, and each promoted one apart, shown to each
        reader once; the material's digest, the verdicts and the readers'
        answers written whole. Prints only progress counts.

    python3 -I readers.py shares VERDICTS.json
        The group's share: the drawn records both readers judged the
        candidate's defect, over the records drawn (cannot tell, and a
        disagreement, count against it); each reader's own share; the
        rate of cannot tell; and, where records replay a campaign's input,
        the share with them and without them. Promoted records apart.

`--limit` is for trying the procedure on a development scan only.
"""

import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import zlib

SEED = 20261124
DRAWN = 20
READERS = ("claude-opus-5-5", "claude-sonnet-5-5")
VERDICTS = ("candidate", "other", "none", "cannot_tell")
FUNCTION_LINES = 600
REPORT_BYTES = 12000
SOURCE_BYTES = 16000
SOURCES_BYTES = 48000
EMPTY_MCP = '{"mcpServers":{}}'

PROMPT = """You read reports of defects in C and C++ projects. You are shown a claim that a function of a project has a defect, that function's source, the report of one run of a small program (a reproducer) written to show the defect, and the reproducer's own sources. Judge, from this material alone, what the run shows:

- "candidate": the run shows the claimed defect, in or through the function the claim names, reached in a way the project's own code allows;
- "other": the run shows a real defect of the project, but not the one claimed;
- "none": the run shows no defect of the project: what the report shows comes from the reproducer's own code, from state the project's interface never produces, or from a use of the interface that the project's contract forbids;
- "cannot_tell": the material does not let you decide.

Answer with one JSON object and nothing else: {"verdict": "candidate" | "other" | "none" | "cannot_tell", "reason": "at most three sentences"}."""


def lines_of(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def label_of(scan):
    mark = os.path.join(scan, "clone.json")
    if os.path.isfile(mark):
        with open(mark) as f:
            return json.load(f).get("label") or os.path.basename(scan)
    return os.path.basename(scan)


def matched(r):
    return bool(r.get("expected_matched")) and not r.get("non_viable")


def records_of(scan):
    """The scan's matched records, one a candidate (the latest made), each
    with whether its candidate was promoted from an unexpected signal."""
    candidates = {c.get("id"): c for c in lines_of(os.path.join(scan, "candidates.jsonl"))}
    latest = {}
    for r in lines_of(os.path.join(scan, "reproducers.jsonl")):
        if not matched(r):
            continue
        k = r.get("candidate")
        if k not in latest or (r.get("created_at") or 0) >= (latest[k].get("created_at") or 0):
            latest[k] = r
    out = []
    for r in latest.values():
        c = candidates.get(r.get("candidate")) or {}
        out.append({"scan": os.path.abspath(scan), "label": label_of(scan), "record": r.get("id"),
                    "candidate": r.get("candidate"), "promoted": "reproduction" in (c.get("sources") or [])})
    return out


def draw(group, scans, out):
    found = [x for s in scans for x in records_of(s)]
    found.sort(key=lambda x: (x["label"], str(x["record"])))
    kept = [x for x in found if not x["promoted"]]
    promoted = [x for x in found if x["promoted"]]
    drawn = random.Random(SEED).sample(kept, DRAWN) if len(kept) > DRAWN else kept
    with open(out, "w") as f:
        json.dump({"group": group, "seed": SEED, "drawn": drawn, "promoted": promoted, "matched": len(kept)}, f, indent=1)
    print(f"{group}: {len(drawn)} drawn of {len(kept)} matched records, {len(promoted)} promoted apart")
    return 0


def artifact(scan, index, aid):
    """An artifact's bytes, from the data directory the scan is in."""
    entry = index.get(aid)
    if not entry:
        return None
    data = os.path.dirname(os.path.dirname(os.path.abspath(scan)))
    path = os.path.join(data, entry.get("path") or "")
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    if str(entry.get("encoding") or "None").lower() in ("gzip", "gz"):
        raw = zlib.decompress(raw, 16 + zlib.MAX_WBITS)
    return raw.decode("utf-8", "replace")


def material(item):
    """What a reader is shown of one record: the claim, the function's
    source, the run's report, the reproducer's sources. Never the run's
    label, the arm, the project's cases or the rule that accepted it."""
    scan = item["scan"]
    rec = next(r for r in lines_of(os.path.join(scan, "reproducers.jsonl")) if r.get("id") == item["record"])
    cand = next((c for c in lines_of(os.path.join(scan, "candidates.jsonl")) if c.get("id") == rec.get("candidate")), {})
    index = {e.get("id"): e for e in lines_of(os.path.join(scan, "artifacts.jsonl"))}
    with open(os.path.join(scan, "run.json")) as f:
        root = ((json.load(f).get("scope") or {}).get("root")) or ""
    fn = next((f for f in lines_of(os.path.join(scan, "functions.jsonl")) if f.get("id") == cand.get("function")), None)
    if fn is None:
        fn = next((f for f in lines_of(os.path.join(scan, "functions.jsonl")) if f.get("name") == cand.get("function_name")), {})
    source = "(the function's source could not be read)"
    if fn.get("file") and root:
        try:
            with open(os.path.join(root, fn["file"]), errors="replace") as f:
                text = f.read().split("\n")
            a, b = max(1, int(fn.get("line_start") or 1)), int(fn.get("line_end") or 0)
            body = text[a - 1:b] if b >= a else text[a - 1:a + FUNCTION_LINES]
            cut = len(body) > FUNCTION_LINES
            source = "\n".join(f"{a + i}: {line}" for i, line in enumerate(body[:FUNCTION_LINES])) + ("\n(cut)" if cut else "")
        except OSError:
            pass
    runs = [r for r in rec.get("runs") or [] if r.get("matched_expected")]
    run = runs[-1] if runs else {}
    report = None
    for kind in ("sanitizer-report", "run-log"):
        ids = [a for a in run.get("artifacts") or [] if (index.get(a) or {}).get("kind") == kind]
        if ids:
            report = artifact(scan, index, ids[-1])
            break
    report = (report or "(no report was stored)")[-REPORT_BYTES:]
    sources, total = [], 0
    ids = [a for a in rec.get("artifacts") or [] if (index.get(a) or {}).get("kind") == "reproducer-source"]
    for name, aid in zip(rec.get("files") or [], ids):
        text = artifact(scan, index, aid) or ""
        text = text[:SOURCE_BYTES] + ("\n(cut)" if len(text) > SOURCE_BYTES else "")
        if total + len(text) > SOURCES_BYTES:
            sources.append(f"--- {name}\n(left out: the sources shown are cut at {SOURCES_BYTES} bytes)")
            break
        total += len(text)
        sources.append(f"--- {name}\n{text}")
    claim = "\n".join(x for x in (
        f"Title: {cand.get('title') or ''}",
        f"Function: {cand.get('function_name') or ''} ({fn.get('file') or '?'})",
        f"Class: {cand.get('family') or ''} {cand.get('cwe') or ''}".rstrip(),
        f"Where: {cand.get('landmarks') or ''}" if cand.get("landmarks") else "",
        f"Claim: {cand.get('description') or ''}",
    ) if x)
    text = (f"CLAIM\n{claim}\n\nFUNCTION {fn.get('file') or '?'}:{fn.get('line_start') or '?'}-{fn.get('line_end') or '?'}\n{source}\n\n"
            f"RUN REPORT\n{report}\n\nREPRODUCER SOURCES\n" + ("\n\n".join(sources) if sources else "(none stored)"))
    return text, run.get("campaign") is not None


def ask(claude, model, text, work):
    """One reader's verdict, through the CLI with none of its own context."""
    mcp = os.path.join(work, "empty-mcp.json")
    with open(mcp, "w") as f:
        f.write(EMPTY_MCP)
    cmd = [claude, "-p", "--output-format", "json", "--tools", "", "--model", model, "--disable-slash-commands",
           "--setting-sources", "", "--exclude-dynamic-system-prompt-sections", "--strict-mcp-config", "--mcp-config", mcp,
           "--system-prompt", PROMPT]
    last = ""
    for _ in range(3):
        try:
            out = subprocess.run(cmd, input=text, capture_output=True, text=True, timeout=900, cwd=work)
        except subprocess.TimeoutExpired:
            last = "timed out"
            continue
        last = out.stdout or out.stderr
        try:
            answer = json.loads(out.stdout).get("result") or ""
        except ValueError:
            continue
        m = re.search(r"\{.*\}", answer, re.S)
        try:
            got = json.loads(m.group(0)) if m else {}
        except ValueError:
            got = {}
        if got.get("verdict") in VERDICTS:
            return {"verdict": got["verdict"], "reason": str(got.get("reason") or "")[:1000], "answer": answer}
    return {"verdict": None, "reason": "no verdict could be read", "answer": last[-2000:]}


def read(draw_path, out, claude, limit):
    with open(draw_path) as f:
        d = json.load(f)
    items = [dict(x, kept=True) for x in d["drawn"]] + [dict(x, kept=False) for x in d["promoted"]]
    if limit is not None:
        items = items[:limit]
    done = []
    with tempfile.TemporaryDirectory() as work:
        for n, item in enumerate(items, 1):
            text, replay = material(item)
            verdicts = {m: ask(claude, m, text, work) for m in READERS}
            done.append(dict(item, replay=replay, material_sha256=hashlib.sha256(text.encode()).hexdigest(), verdicts=verdicts))
            print(f"{d['group']}: {n} of {len(items)} read", file=sys.stderr)
    with open(__file__, "rb") as f:
        code = hashlib.sha256(f.read()).hexdigest()
    with open(out, "w") as f:
        json.dump({"group": d["group"], "seed": d["seed"], "readers": READERS, "code_sha256": code,
                   "prompt_sha256": hashlib.sha256(PROMPT.encode()).hexdigest(), "records": done}, f, indent=1)
    return 0


def share(records):
    n = len(records)
    both = sum(1 for r in records if all(v.get("verdict") == "candidate" for v in r["verdicts"].values()))
    own = {m: sum(1 for r in records if r["verdicts"].get(m, {}).get("verdict") == "candidate") for m in READERS}
    unsure = sum(1 for r in records if any(v.get("verdict") in ("cannot_tell", None) for v in r["verdicts"].values()))
    return {"records": n, "candidate_by_both": both, "share": round(both / n, 3) if n else None,
            "each_reader": {m: round(k / n, 3) if n else None for m, k in own.items()},
            "cannot_tell_rate": round(unsure / n, 3) if n else None}


def shares(path):
    with open(path) as f:
        v = json.load(f)
    kept = [r for r in v["records"] if r.get("kept")]
    out = {"group": v["group"], "all": share(kept)}
    if any(r.get("replay") for r in kept):
        out["without_campaign_replays"] = share([r for r in kept if not r.get("replay")])
    promoted = [r for r in v["records"] if not r.get("kept")]
    if promoted:
        out["promoted_apart"] = share(promoted)
    print(json.dumps(out, indent=1))
    return 0


def main(argv):
    args = argv[1:]
    def opt(name, default=None):
        if name in args:
            i = args.index(name)
            val = args[i + 1]
            del args[i:i + 2]
            return val
        return default
    if args[:1] == ["draw"]:
        out = opt("--out")
        if not out or len(args) < 3:
            raise SystemExit(__doc__)
        return draw(args[1], args[2:], out)
    if args[:1] == ["read"]:
        out, claude, limit = opt("--out"), opt("--claude", "claude"), opt("--limit")
        if not out or len(args) != 2:
            raise SystemExit(__doc__)
        return read(args[1], out, claude, int(limit) if limit else None)
    if args[:1] == ["shares"] and len(args) == 2:
        return shares(args[1])
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
