#!/usr/bin/env python3
"""The judgments of readers and maintainers on points a scan upheld.

  ledger.py add (--project P --file F --function NAME --family FAMILY --title TEXT | --from QUEUE.jsonl POINT_ID)
                [--signal TEXT] --judge maintainer|operator --outcome OUTCOME (--link URL | --note TEXT) [--date YYYY-MM-DD]
  ledger.py list [--project P] [--json]
  ledger.py match SCAN_DIR PROJECT [--json]

  Each takes --ledger FILE (default bench/ledger.json).

The scoreboard (scripts/setscore.py) counts the points a scan upheld at
no known fix and, by execution, how many of them a reproducer of their
own reproduced. Whether such a point is a real defect is a judgment: a
reader's, or a maintainer's answer to a report. This file keeps those
judgments, so that a later scan's points can be read beside them.

An entry says where the judged point was (project, file, function), its
class (family), what it said (title), the signal a reproducer gave (if
any), who judged it (`maintainer`: one of the project's; `operator`:
whoever ran or read the scan), the outcome (real, not-a-defect,
intended, duplicate, unknown), a link or a note, and the day.

`match` lists the entries a scan's upheld points meet: the same project,
file, function and family. A match says that a point stands where a
judged point stood, in its class; it is shown beside a score and never
taken for a judgment of the point, since two defects of one class may
share a function. `add --from` takes the place, class, title and signal
of a point from a line of a review queue (setscore.py --review-queue),
named by its id or the start of it.

Nothing here knows any project.
"""
import argparse, datetime, json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(ROOT, "bench", "ledger.json")
JUDGES = ("maintainer", "operator")
OUTCOMES = ("real", "not-a-defect", "intended", "duplicate", "unknown")
# The order an entry's fields are written in; signal, link and note only when given.
FIELDS = ("project", "file", "function", "family", "title", "signal", "judge", "outcome", "link", "note", "date")
UPHELD = ("confirmed", "plausible")
COMMENT = ("Judgments of points scans upheld, by readers and maintainers (scripts/ledger.py). An entry: project, file (as the scanned tree "
           "names it), function, family (the harness's class), title (what the point said), signal (what a reproducer gave, if any), "
           "judge (`maintainer`: one of the project's; `operator`: whoever ran or read the scan), outcome (real, not-a-defect, intended, "
           "duplicate, unknown), link or note (where the judgment is written down, or what it rests on), date (YYYY-MM-DD). `ledger.py "
           "match` and the scoreboard list the entries a scan's upheld points meet by project, file, function and family: a match is a "
           "place and a class judged before, never a judgment of the new point.")


class Unreadable(Exception):
    """A ledger that cannot be read as one. The scoreboard says so beside
    its proxy and goes on: the ledger decides nothing."""


def read(path):
    """The ledger as stored; an absent file is an empty ledger."""
    if not os.path.exists(path):
        return {"_comment": COMMENT, "entries": []}
    try:
        with open(path) as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        raise Unreadable("the ledger %s could not be read: %s" % (path, e))
    if not isinstance(data, dict) or not isinstance(data.setdefault("entries", []), list):
        raise Unreadable("the ledger %s is not a ledger: an object whose `entries` is a list" % path)
    wrong = [i for i, e in enumerate(data["entries"]) if not isinstance(e, dict)]
    if wrong:
        raise Unreadable("the ledger %s is not a ledger: entr%s %s %s not an object" % (
            path, "y" if len(wrong) == 1 else "ies", ", ".join(str(i) for i in wrong[:5]), "is" if len(wrong) == 1 else "are"))
    # Every field an entry gives is text: a point is met by comparing them as such.
    typed = [(i, k) for i, e in enumerate(data["entries"]) for k in FIELDS if k in e and e[k] is not None and not isinstance(e[k], str)]
    if typed:
        raise Unreadable("the ledger %s is not a ledger: %s" % (path, ", ".join("entry %d's %s is not text" % (i, k) for i, k in typed[:5])))
    return data


def write(path, data):
    with open(path, "w") as fh:
        json.dump(data, fh, indent=1)
        fh.write("\n")


def same_project(a, b):
    return (a or "").strip().lower() == (b or "").strip().lower()


def entries(path, project=None):
    """The entries of a ledger, of one project when one is named."""
    return [e for e in read(path)["entries"] if project is None or same_project(e.get("project"), project)]


def tree_path(path):
    """A path as the scanned tree names it, without a leading `./`."""
    p = (path or "").strip()
    while p.startswith("./"):
        p = p[2:]
    return p


def meets(entry, project, point):
    """Whether a judged point stood where `point` stands, in its class:
    one project, one file, one function, one family. `point` is
    {"file", "function", "family"}."""
    return (same_project(entry.get("project"), project) and tree_path(entry.get("file")) == tree_path(point.get("file"))
            and (entry.get("function") or "") == (point.get("function") or "")
            and (entry.get("family") or "").lower() == (point.get("family") or "").lower())


def matching(found, project, point):
    """The entries among `found` that `point` meets."""
    return [e for e in found if meets(e, project, point)]


def upheld(scan_dir):
    """A scan's upheld points, as {"id", "file", "function", "family", "title", "verdict"}."""
    path = os.path.join(scan_dir, "candidates.jsonl")
    if not os.path.exists(path):
        sys.exit("%s holds no candidates.jsonl: is it a scan's directory?" % scan_dir)
    out = []
    with open(path) as fh:
        for line in fh:
            if not line.strip():
                continue
            p = json.loads(line)
            verdict = (p.get("verification") or {}).get("verdict")
            if verdict in UPHELD:
                out.append({"id": p["id"], "file": (p.get("primary_location") or {}).get("file"), "function": p.get("function_name"),
                            "family": p.get("family"), "title": p.get("title", ""), "verdict": verdict})
    return out


def briefly(e):
    """An entry in one line: who said what of which point, and where it is written down."""
    where = e.get("link") or e.get("note") or ""
    return "%s %s %s, %s:%s %s %r%s%s" % (e.get("date", "?"), e.get("judge", "?"), e.get("outcome", "?"), e.get("project", "?"), e.get("file", "?"),
                                          e.get("function", "?"), (e.get("title") or "")[:70], " [%s]" % e["signal"] if e.get("signal") else "",
                                          " (%s)" % where[:100] if where else "")


def from_queue(queue, ident):
    """The line of a review queue whose point id is `ident`, or starts with it."""
    with open(queue) as fh:
        lines = [json.loads(l) for l in fh if l.strip()]
    exact = [l for l in lines if l.get("id") == ident]
    found = exact or [l for l in lines if (l.get("id") or "").startswith(ident)]
    if not found:
        sys.exit("no point %s in %s" % (ident, queue))
    if len(found) > 1:
        sys.exit("%s starts the ids of %d points of %s: give more of it" % (ident, len(found), queue))
    return found[0]


def add(path, given):
    """Check an entry and append it to the ledger; returns the entry."""
    missing = [k for k in ("project", "file", "function", "family", "title") if not (given.get(k) or "").strip()]
    if missing:
        sys.exit("an entry needs %s (or --from a review queue)" % ", ".join("--" + k for k in missing))
    if given.get("judge") not in JUDGES:
        sys.exit("--judge is %s" % " or ".join(JUDGES))
    if given.get("outcome") not in OUTCOMES:
        sys.exit("--outcome is one of %s" % ", ".join(OUTCOMES))
    if not (given.get("link") or "").strip() and not (given.get("note") or "").strip():
        sys.exit("a judgment needs --link (where it is written down) or --note (what it rests on)")
    day = given.get("date") or datetime.date.today().isoformat()
    try:
        datetime.date.fromisoformat(day)
    except ValueError:
        sys.exit("--date is a day, YYYY-MM-DD: %s" % day)
    entry = {k: (day if k == "date" else str(given[k]).strip()) for k in FIELDS if k == "date" or (given.get(k) or "").strip()}
    data = read(path)
    key = lambda e: tuple((e.get(k) or "").lower() for k in ("project", "file", "function", "family", "title", "judge", "outcome"))
    if any(key(e) == key(entry) for e in data["entries"]):
        sys.exit("the ledger already holds this judgment: %s" % briefly(entry))
    data.setdefault("_comment", COMMENT)
    data["entries"].append(entry)
    write(path, data)
    return entry


def main(argv):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--ledger", default=LEDGER, help="the ledger (default: bench/ledger.json)")
    parser = argparse.ArgumentParser(description="Judgments of points scans upheld, by readers and maintainers.")
    sub = parser.add_subparsers(dest="command", required=True)
    a = sub.add_parser("add", parents=[common], help="record a judgment of a point", description="Record a judgment of a point.")
    a.add_argument("--from", dest="queue", nargs=2, metavar=("QUEUE.jsonl", "POINT_ID"), help="take the point's place, class, title and signal from a review queue")
    for k in ("project", "file", "function", "family", "title", "signal", "link", "note", "date"):
        a.add_argument("--" + k)
    a.add_argument("--judge", choices=JUDGES, required=True)
    a.add_argument("--outcome", choices=OUTCOMES, required=True)
    l = sub.add_parser("list", parents=[common], help="print the entries", description="Print the entries.")
    l.add_argument("--project")
    l.add_argument("--json", action="store_true")
    m = sub.add_parser("match", parents=[common], help="the entries a scan's upheld points meet: reported as matches, never as a decision",
                       description="The entries a scan's upheld points meet by project, file, function and family. A match is reported, never decided on.")
    m.add_argument("scan_dir")
    m.add_argument("project")
    m.add_argument("--json", action="store_true")
    o = parser.parse_args(argv)
    if o.command == "add":
        given = {}
        if o.queue:
            point = from_queue(*o.queue)
            given = {"project": point.get("project"), "file": point.get("file"), "function": point.get("function"), "family": point.get("family"),
                     "title": point.get("title"), "signal": point.get("signal")}
        given.update({k: getattr(o, k) for k in ("project", "file", "function", "family", "title", "signal", "link", "note", "date") if getattr(o, k)})
        given.update({"judge": o.judge, "outcome": o.outcome})
        entry = add(o.ledger, given)
        print("added: %s" % briefly(entry))
        return 0
    if o.command == "list":
        found = entries(o.ledger, o.project)
        if o.json:
            print(json.dumps(found, indent=1))
        else:
            for e in found:
                print(briefly(e))
            print("%d entr%s%s" % (len(found), "y" if len(found) == 1 else "ies", " of %s" % o.project if o.project else ""))
        return 0
    found = entries(o.ledger, o.project)
    points = upheld(o.scan_dir)
    met = [(p, matching(found, o.project, p)) for p in points]
    met = [(p, es) for p, es in met if es]
    if o.json:
        print(json.dumps([{"point": p, "entries": es} for p, es in met], indent=1))
        return 0
    for p, es in met:
        print("%s %-9s %s:%s %s %r" % (p["id"][:8], p["verdict"], p["file"], p["function"], p["family"], p["title"][:70]))
        for e in es:
            print("    meets: %s" % briefly(e))
    print("%d of %d upheld point(s) stand where a judged point of %s stood, in its class (%d entr%s): a match is a place and a class "
          "judged before, not a judgment of the point" % (len(met), len(points), o.project, len(found), "y" if len(found) == 1 else "ies"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Unreadable as e:
        sys.exit(str(e))
