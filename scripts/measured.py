#!/usr/bin/env python3
"""The code that decides a bench's score, reviewed before a measured run.

  measured.py digest
  measured.py status
  measured.py mark --note TEXT
  measured.py gate [--unreviewed] [--record FILE]

  Each takes --file MEASURED.json (default bench/measured.json) and
  --root DIR (default: the repository this script is in).

A scan set runs for hours, and what it shows is decided by a few scripts
and an example of the patch crate: which sets, cases and fixes there
are, what a scan's points are scored as, what reproduction is limited
to, which reproducer an upstream fix silences. A bug there changes what
a run shows after the run was paid for. bench/measured.json lists those
paths and records the last review of them as a digest of their
contents, and a measured run starts only while the paths are as they
were reviewed.

  digest  the digest of the listed paths as they are now: sha256 over
          each path, in order of name, and its content. A listed path
          that does not exist counts as absent, so the list may name a
          file another branch adds, and adding it changes the digest.
  status  exits 0 when the digest is the one the review recorded, else
          1, and prints the listed paths whose contents differ from those
          at the review's commit (read with git).
  mark    records a review: the digest, the commit (HEAD), the day and a
          note. Run it after reading every change `status` lists, never
          to let a run start. It refuses while a listed path differs from
          HEAD: a review is of a commit.
  gate    what a script calls before it starts a measured run, before it
          builds or scans anything, stopping when the call fails:

            python3 -I scripts/measured.py gate [--unreviewed] --record FILE

          scripts/setbench.sh makes it for every run but --generate and
          --score, and the staged bench (scripts/stagebench.sh) for every
          run it starts. It prints the status and exits 1 unless the
          review holds or --unreviewed was given, in which case it says
          that the run goes ahead on unreviewed code. --record writes what
          it said to FILE, beside the run's records.

Nothing here knows any project.
"""
import argparse, datetime, hashlib, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def listed(data):
    """The measured paths, each once, in order of name. Each is a file
    under the root, named from there."""
    paths = sorted({p for p in data.get("paths") or [] if p})
    for p in paths:
        if os.path.isabs(p) or ".." in p.split("/") or "\\" in p:
            sys.exit("measured path %r: a path is relative to the checkout, with / between its parts and no `..`" % p)
    return paths


def content(root, path):
    """A path's bytes in the working tree, or None where there is no such file."""
    try:
        with open(os.path.join(root, path), "rb") as fh:
            return fh.read()
    except (FileNotFoundError, NotADirectoryError):
        return None
    except IsADirectoryError:
        sys.exit("measured path %s is a directory: list the files that decide a score" % path)


def digest_of(contents):
    """sha256 over each path, in order of name, and its content or its
    absence, each part prefixed by its length so no two lists read alike."""
    h = hashlib.sha256()
    for path in sorted(contents):
        name, data = path.encode("utf-8"), contents[path]
        h.update(b"path %d\n" % len(name) + name + b"\n")
        h.update(b"absent\n" if data is None else b"content %d\n" % len(data) + data + b"\n")
    return h.hexdigest()


def digest(root, data):
    return digest_of({p: content(root, p) for p in listed(data)})


def git(root, *args):
    try:
        return subprocess.run(["git", "-C", root, *args], capture_output=True)
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, b"", b"git is not installed")


def at_commit(root, commit, path):
    """A path's bytes at a commit, or None where the commit has no such file."""
    r = git(root, "cat-file", "blob", "%s:./%s" % (commit, path))
    return r.stdout if r.returncode == 0 else None


def changed(root, commit, paths):
    """The listed paths whose contents differ from those at `commit`,
    each with what happened to it, or None when the commit is not in the
    repository."""
    if not commit or git(root, "cat-file", "-e", "%s^{commit}" % commit).returncode != 0:
        return None
    out = []
    for path in paths:
        then, now = at_commit(root, commit, path), content(root, path)
        if then != now:
            out.append(path + (" (new since)" if then is None else " (removed since)" if now is None else ""))
    return out


def shown(root, file):
    """A file as a person reads it: under the root, from there."""
    rel = os.path.relpath(file, root)
    return file if rel.startswith("..") else rel


def status(root, file):
    """(as reviewed, what to say)."""
    name = shown(root, file)
    try:
        with open(file) as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        return False, ["measurement code: no list of measured paths could be read from %s (%s)" % (name, e)]
    paths = listed(data)
    if not paths:
        return False, ["measurement code: %s lists no paths" % name]
    mark = data.get("reviewed") or {}
    if not mark.get("digest"):
        return False, ["measurement code: never reviewed (no `reviewed` marker in %s)" % name]
    said = "%s of %s: %s" % (mark.get("date") or "?", (mark.get("commit") or "?")[:10], mark.get("note") or "")
    if mark["digest"] == digest(root, data):
        return True, ["measurement code: as reviewed (%s)" % said]
    lines = ["measurement code: changed since its review (%s)" % said]
    diff = changed(root, mark.get("commit"), paths)
    if diff is None:
        lines.append("  the review's commit is not in this repository, so what changed cannot be listed")
        return False, lines
    lines += ["  changed: %s" % p for p in diff]
    # The list is part of what was reviewed: it is read as it stood at the review's commit.
    then = at_commit(root, mark["commit"], name) if name != file else None
    try:
        reviewed = listed(json.loads(then)) if then else None
    except ValueError:
        reviewed = None
    if reviewed is not None and reviewed != paths:
        lines += ["  listed since the review: %s" % p for p in paths if p not in reviewed]
        lines += ["  no longer listed: %s" % p for p in reviewed if p not in paths]
    elif not diff:
        lines.append("  no listed path differs from the review's commit: the marker is not that commit's digest (written by hand, "
                     "or on contents that were not committed)")
    return False, lines


def mark(root, file, note):
    with open(file) as fh:
        data = json.load(fh)
    paths = listed(data)
    if not paths:
        sys.exit("%s lists no paths: nothing to review" % file)
    head = git(root, "rev-parse", "HEAD").stdout.decode().strip()
    dirty = changed(root, head, paths) if head else None
    if dirty is None:
        sys.exit("%s is not a git checkout with a commit: a review is of a commit" % root)
    if dirty:
        sys.exit("commit first: a review is of a commit, and these listed paths differ from HEAD:\n" + "\n".join("  " + p for p in dirty))
    data["reviewed"] = {"digest": digest(root, data), "commit": head, "date": datetime.date.today().isoformat(), "note": note}
    with open(file, "w") as fh:
        json.dump(data, fh, indent=1)
        fh.write("\n")
    print("reviewed: %s at %s, %s: %s" % (data["reviewed"]["digest"][:16], head[:10], data["reviewed"]["date"], note))


def gate(root, file, unreviewed, record):
    ok, lines = status(root, file)
    if not ok and unreviewed:
        lines.append("measurement code: UNREVIEWED, and this run goes ahead (--unreviewed): what it shows rests on code nobody reviewed")
    elif not ok:
        lines.append("refusing to start a measured run: read the changes listed, record the review with `scripts/measured.py mark --note TEXT`, "
                     "or run with --unreviewed, which the run's output then says")
    text = "\n".join(lines) + "\n"
    if record:
        with open(record, "w") as fh:
            fh.write(text)
    (sys.stdout if ok or unreviewed else sys.stderr).write(text)
    return 0 if ok or unreviewed else 1


def main(argv):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--file", help="the list of measured paths and its review (default: bench/measured.json under the root)")
    common.add_argument("--root", default=ROOT, help="the checkout the paths are read in (default: the one this script is in)")
    parser = argparse.ArgumentParser(description="The code that decides a bench's score, reviewed before a measured run.")
    sub = parser.add_subparsers(dest="command", required=True)
    said = {"digest": "print the digest of the measured paths as they are now",
            "status": "exit 0 when the measured paths are as reviewed, else 1 with the paths changed since the review's commit",
            "mark": "record a review of the measured paths at HEAD. Run it after reading every change `status` lists, never to let a run start",
            "gate": "what a script calls before it starts a measured run: the status, and exit 1 unless the review holds or --unreviewed is given"}
    sub.add_parser("digest", parents=[common], help=said["digest"], description=said["digest"])
    sub.add_parser("status", parents=[common], help=said["status"], description=said["status"])
    m = sub.add_parser("mark", parents=[common], help=said["mark"], description=said["mark"])
    m.add_argument("--note", required=True, help="what was reviewed, and by whom")
    g = sub.add_parser("gate", parents=[common], help=said["gate"], description=said["gate"])
    g.add_argument("--unreviewed", action="store_true", help="go ahead on code changed since its review, and say so")
    g.add_argument("--record", help="also write what was said to this file, beside the run's records")
    a = parser.parse_args(argv)
    root = os.path.abspath(a.root)
    file = os.path.abspath(a.file) if a.file else os.path.join(root, "bench", "measured.json")
    if a.command == "digest":
        try:
            with open(file) as fh:
                data = json.load(fh)
        except (OSError, ValueError) as e:
            sys.exit("no list of measured paths could be read from %s (%s)" % (file, e))
        print(digest(root, data))
        return 0
    if a.command == "status":
        ok, lines = status(root, file)
        print("\n".join(lines))
        return 0 if ok else 1
    if a.command == "mark":
        if not a.note.strip():
            sys.exit("--note says what was reviewed: it may not be empty")
        mark(root, file, a.note.strip())
        return 0
    return gate(root, file, a.unreviewed, a.record)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
