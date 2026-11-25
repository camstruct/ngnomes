#!/usr/bin/env python3
"""The code that decides a bench's score, reviewed before a measured run.

  measured.py digest
  measured.py status
  measured.py mark --note TEXT
  measured.py gate [--unreviewed] --record FILE [--check UPSTREAM_CHECK | --check-here] [--also FILE]…
  measured.py built FILE --check UPSTREAM_CHECK
  measured.py since FILE --before STEP
  measured.py said FILE

  Each takes --file MEASURED.json (default bench/measured.json) and
  --root DIR (default: the repository this script is in).

A scan set runs for hours, and what it shows is decided by a few scripts
and an example of the patch crate: which sets, cases and fixes there
are, what a scan's points are scored as, what reproduction is limited
to, which reproducer an upstream fix silences. A bug there changes what
a run shows after the run was paid for. bench/measured.json lists those
paths (this script among them) and records the last review of them as a
digest of their contents, and a measured run starts only while the
paths are as they were reviewed, and reads them only as they were when
it started.

The upstream check is a binary, and what it decides is decided by every
crate it is built from: the list names it (`check.example`), and its
code is the example, the crate it belongs to and every crate of the
workspace that one depends on, each crate's manifest and everything
under its src/, and the workspace's manifest and lock file (`closure`),
so that no file a replay goes through can be left off a list. The review
records that code's digest too (`check_digest`). A run holds it through
the check it is given, built at its pin's commit (gate --check), or,
where the run builds the check from this checkout, here (gate
--check-here); a run that runs no check (discovery alone) does not hold
it, so a change to the pipeline it measures needs no review of its own.

  digest  the digest of the listed paths as they are now: sha256 over
          each path, in order of name, and its content, and over the
          list's own entries but its comment and its marker (the paths
          and the check it names: `list_part`), so a review holds the
          list as it holds the paths, and a list that names another
          check, or none, is not the one reviewed. A listed path that
          does not exist counts as absent, so the list may name a file
          another branch adds, and adding it changes the digest.
  status  exits 0 when the digest is the one the review recorded and the
          review's commit holds those contents, else 1, and prints the
          listed paths whose contents differ from those at the review's
          commit (read with git). A marker whose digest its commit does
          not hold (pasted by hand, or taken of contents never committed)
          reviews nothing. It also says whether the check's code in this
          checkout is as reviewed, and what of it changed, which does not
          decide its exit: a run reads that code only through a check.
  mark    records a review: the digest, the commit (HEAD), the day and a
          note, and where the list names a check, the digest of its code.
          Run it after reading every change `status` lists, never to let a
          run start. It refuses while a listed path, the list, or a file of
          the check's code differs from HEAD: a review is of a commit.
  gate    what a script calls before it starts a measured run, before it
          builds or scans anything, stopping when the call fails. It
          prints the status and exits 1 unless the review holds or
          --unreviewed was given, in which case it says that the run goes
          ahead on unreviewed code. The review holds for a run only when
          it holds for what else the run is given that decides a score:
          the upstream check (--check), a binary built from the code at
          its pin's commit, which must be one whose check code (or, for a
          list that names no check, whose listed paths) is what the review
          read, from a tree that differed from that commit in none of it
          and in no file under the check's crates nor in Cargo's
          configuration or toolchain file at the root (a file the commit
          lacks is in no closure at it, yet would be built: `builds_with`;
          an unpinned check is not as reviewed), or the check's code
          in this checkout for a run that builds it here (--check-here), and the
          sets file it reads (--also), which must be a listed path or
          hold the contents of one at the review's commit. With no list
          to read, or an empty one, no run starts, --unreviewed or not:
          there is nothing to hold it to. --record writes FILE, the run's
          record of its gate: what it said, whether --unreviewed was
          given, and the hash of each listed path, of each --also file and
          of the check (or of each file of its code, with --check-here) as
          the run starts on them.
  built   what a run that builds its upstream check here (gate
          --check-here) calls once it is built: the binary's path and
          hash go into FILE, so `since` holds the binary the run checks
          with as it holds a check it is given, and a check built again
          in the checkout's target directory during the run (from code
          changed and put back, say) is a change of it.
  since   what the script calls again before each step that reads the
          listed code (a score, a check, the limit set on a later layer):
          exits 0 when the listed paths, the --also files and the check
          are as FILE recorded them at the start, else names what changed
          during the run and exits 1,
          unless the run started with --unreviewed, when the step goes
          ahead and says so. Either way what it said is added to FILE.
  said    prints FILE's account, for under the run's scoreboard: what
          the gate said, what changed during the run and which steps
          that stopped, and whether the code at the end is as at the
          start.

A run that calls them:

    python3 -I scripts/measured.py gate [--unreviewed] --record RUN.measured || exit
    python3 -I scripts/measured.py since RUN.measured --before "scoring set X" || skip the step
    python3 -I scripts/measured.py said RUN.measured

scripts/setbench.sh makes the gate call for every run but --generate and
--score, with the sets file it reads (--also) and, for a run beyond
discovery, the check it runs: a pinned one given (NGNOMES_UPSTREAM_CHECK),
that check (--check), else the one it builds from this checkout
(--check-here, and `built` once it is built); `since` before each set's scan and control, each score,
each upstream check and the limit on a scan's reproduction, and `said`
under its scoreboard. The staged bench (scripts/stagebench.sh) makes the
same calls: the gate, with its check and its sets file, once its plan
is made, before the first repeat; `since` before each repeat, each
upstream check and each score; `said` under its scoreboard. Both hand
the run's record to the scoreboard (setscore.py --gate), so each record
the run scores carries what the gate said of the code, the check and
the sets file, which a comparison reads (scripts/compare.py).

Nothing here knows any project.
"""
import argparse, datetime, hashlib, json, os, subprocess, sys

try:
    import tomllib
except ImportError:  # Python before 3.11: a list that names a check cannot be read
    tomllib = None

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
    except OSError as e:
        sys.exit("measured path %s cannot be read (%s): what it holds cannot be known, so nothing is as reviewed" % (path, e.strerror or e))


def sha(data):
    """A path's content as a run's record keeps it: its sha256, or None for an absent path."""
    return None if data is None else hashlib.sha256(data).hexdigest()


def digest_of(contents):
    """sha256 over each path, in order of name, and its content or its
    absence, each part prefixed by its length so no two lists read alike."""
    h = hashlib.sha256()
    for path in sorted(contents):
        name, data = path.encode("utf-8"), contents[path]
        h.update(b"path %d\n" % len(name) + name + b"\n")
        h.update(b"absent\n" if data is None else b"content %d\n" % len(data) + data + b"\n")
    return h.hexdigest()


# The key under which the list's own entries go into a digest: no path
# can hold a NUL, so none can take its place.
LIST_KEY = "\0the list"
# What of the list is prose or the record of a review, not what it holds a run to.
NOT_HELD = ("_comment", "reviewed")


def list_part(data):
    """The list's own entries as a digest holds them: every one but its
    comment and its marker, the paths as `listed` reads them (each once,
    in order of name), canonical JSON. What check the list names is among
    them, so dropping it, blanking it or naming another changes the
    digest."""
    held = {k: v for k, v in (data or {}).items() if k not in NOT_HELD}
    held["paths"] = listed(data or {})
    return json.dumps(held, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(root, data):
    return digest_of(dict({p: content(root, p) for p in listed(data)}, **{LIST_KEY: list_part(data)}))


def git(root, *args):
    try:
        return subprocess.run(["git", "-C", root, *args], capture_output=True)
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, b"", b"git is not installed")


def at_commit(root, commit, path):
    """A path's bytes at a commit, or None where the commit has no such file."""
    r = git(root, "cat-file", "blob", "%s:./%s" % (commit, path))
    return r.stdout if r.returncode == 0 else None


def list_at(root, commit, name):
    """The list as a commit holds it at `name` (its path in the checkout),
    or None where it holds none there that reads as a list."""
    raw = at_commit(root, commit, name) if name and not os.path.isabs(name) else None
    try:
        data = json.loads(raw) if raw else None
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def digest_at(root, commit, data, name=None):
    """The digest of the listed paths as a commit holds them, with the list
    as the commit holds it at `name` (its path in the checkout) or, where
    it holds none there, the list given (`data`); None where the commit
    cannot be read here."""
    if not commit or git(root, "cat-file", "-e", "%s^{commit}" % commit).returncode != 0:
        return None
    held = list_at(root, commit, name) or data
    return digest_of(dict({p: at_commit(root, commit, p) for p in listed(held)}, **{LIST_KEY: list_part(held)}))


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


class Tree:
    """The files of a checkout as the working tree holds them, or as a
    commit does (read with git)."""

    def __init__(self, root, commit=None):
        self.root, self.commit = root, commit

    def read(self, path):
        return content(self.root, path) if self.commit is None else at_commit(self.root, self.commit, path)

    def under(self, directory):
        """Every file under a directory, named from the checkout."""
        if self.commit is not None:
            listed_files = git(self.root, "ls-tree", "-r", "--name-only", "-z", self.commit, "--", directory + "/").stdout.decode("utf-8", "replace")
            return sorted(p for p in listed_files.split("\0") if p)
        out = []
        for here, dirs, files in os.walk(os.path.join(self.root, directory)):
            dirs.sort()
            out += [os.path.relpath(os.path.join(here, f), self.root).replace(os.sep, "/") for f in files]
        return sorted(out)


def check_example(data):
    """The upstream check whose sources are measured, as the list names it
    (`check.example`, the example's source), or None."""
    c = data.get("check")
    return c.get("example") if isinstance(c, dict) and isinstance(c.get("example"), str) and c.get("example") else None


def closure(tree, example):
    """The files the upstream check is built from: the example, the crate
    it belongs to and every crate of the workspace that crate depends on
    (its dev-dependencies too, which an example is built with), each
    crate's manifest, every file under its src/ (its sources and what they
    compile in: a script, a C file) and its build script, and the
    workspace's manifest and lock file. All of src/ counts, whether or not
    a source names a file: what is compiled is not read here. Nothing
    under a crate is left out by choice, so no file that decides a replay
    can be."""
    return built_from(tree, example)[0]


# What a build reads beside the crates, at the workspace's root: Cargo's
# configuration and the toolchain it is pinned to.
BUILD_SETTINGS = (".cargo/", "rust-toolchain", "rust-toolchain.toml", "Cargo.toml", "Cargo.lock")


def builds_with(path, crates):
    """Whether a file at `path` could change what the check is built from
    were it there: anything under a crate of its closure (a build script, a
    module a source would name), or Cargo's configuration and toolchain
    file at the workspace's root (`BUILD_SETTINGS`)."""
    return any(path.startswith(c + "/") for c in crates) or any(path == s or (s.endswith("/") and path.startswith(s)) for s in BUILD_SETTINGS)


def built_from(tree, example):
    """(closure, the crates' directories): `closure`, and the directory of
    every crate it takes in."""
    if tomllib is None:
        sys.exit("the list names an upstream check, whose crates' manifests need Python 3.11 or later (tomllib) to be read")
    def manifest(path):
        data = tree.read(path)
        if data is None:
            return {}
        try:
            return tomllib.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            sys.exit("%s cannot be read as a manifest (%s): what the upstream check is built from is not known" % (path, e))
    workspace = (manifest("Cargo.toml").get("workspace") or {}).get("dependencies") or {}
    crate = example.split("/examples/")[0]
    files, seen, todo = {example, "Cargo.toml", "Cargo.lock"}, set(), [(crate, True)]
    while todo:
        here, dev = todo.pop()
        if here in seen:
            continue
        seen.add(here)
        files.add(here + "/Cargo.toml")
        files.update(tree.under(here + "/src"))
        if tree.read(here + "/build.rs") is not None:
            files.add(here + "/build.rs")
        data = manifest(here + "/Cargo.toml")
        for table in ("dependencies", "build-dependencies") + (("dev-dependencies",) if dev else ()):
            for name, spec in (data.get(table) or {}).items():
                base, spec = here, spec if isinstance(spec, dict) else {}
                if spec.get("workspace") is True:
                    base, spec = ".", workspace.get(name) if isinstance(workspace.get(name), dict) else {}
                if isinstance(spec.get("path"), str):
                    todo.append((os.path.normpath(os.path.join(base, spec["path"])).replace(os.sep, "/"), False))
    return sorted(files), sorted(seen)


def check_files(root, data, commit=None):
    """The upstream check's source closure with each file's contents, as
    the working tree holds them or as `commit` does: {} where the list
    names no check."""
    example = check_example(data)
    if not example:
        return {}
    tree = Tree(root, commit)
    return {p: tree.read(p) for p in closure(tree, example)}


def check_digest(root, data, commit=None):
    """The digest of the upstream check's source closure, or None where the
    list names no check, or the commit cannot be read here."""
    if commit is not None and git(root, "cat-file", "-e", "%s^{commit}" % commit).returncode != 0:
        return None
    files = check_files(root, data, commit)
    return digest_of(files) if files else None


def check_here(root, data):
    """Whether the upstream check's code in this checkout is as reviewed,
    for a run that builds the check from it: (held, what to say)."""
    mark = data.get("reviewed") or {}
    if not mark.get("check_digest"):
        return False, ["the upstream check's code: never reviewed (no `check_digest` in the marker)"]
    files = check_files(root, data)
    if digest_of(files) == mark["check_digest"]:
        if check_digest(root, data, mark.get("commit")) != mark["check_digest"]:
            return False, ["the upstream check's code: the review's commit %s does not hold the digest its marker records: it reviews nothing" % (mark.get("commit") or "?")[:10]]
        return True, ["the upstream check's code in this checkout: as reviewed (%d file(s), its crates and what they depend on)" % len(files)]
    lines = ["the upstream check's code in this checkout: changed since its review"]
    then = check_files(root, data, mark.get("commit")) if git(root, "cat-file", "-e", "%s^{commit}" % mark.get("commit")).returncode == 0 else None
    if then is None:
        return False, lines + ["  the review's commit is not in this repository, so what changed cannot be listed"]
    for path in sorted(set(files) | set(then)):
        if files.get(path) != then.get(path):
            lines.append("  changed: %s%s" % (path, " (new since)" if path not in then else " (removed since)" if path not in files or files[path] is None else ""))
    return False, lines


def shown(root, file):
    """A file as a person reads it: under the root, from there."""
    rel = os.path.relpath(file, root)
    return file if rel.startswith("..") else rel


def status(root, file, with_check=True):
    """(as reviewed, what to say). As reviewed is said of the listed paths,
    what a run reads from this checkout; with `with_check`, what is said
    holds the upstream check's code in this checkout too, which a run
    reads only through a check built here (`gate --check-here`)."""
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
    ok, lines = paths_status(root, file, name, data, paths, mark, said)
    # The upstream check's code is held through the check a run is given
    # (its pin), or here for a run that builds it from this checkout: said,
    # and no part of what the scripts' review holds.
    if with_check and check_example(data):
        lines += check_here(root, data)[1]
    elif with_check and mark.get("check_digest"):
        lines.append("the upstream check's code: the list names no check, though its review recorded one's code (`check_digest`)")
    return ok, lines


def paths_status(root, file, name, data, paths, mark, said):
    """The status of the listed paths: (as reviewed, what to say)."""
    if mark["digest"] == digest(root, data):
        # A marker is a review of its commit: one whose digest that commit
        # does not hold reviewed other contents than these.
        held = digest_at(root, mark.get("commit"), data, name if name != file else None)
        if held is None:
            return False, ["measurement code: its review's commit %s cannot be read here (not in this repository, or no git), so the review "
                           "cannot be checked against it" % (mark.get("commit") or "?")[:10]]
        if held != mark["digest"]:
            return False, ["measurement code: the review's digest is not that of its commit %s's listed paths (pasted by hand, or taken of "
                           "contents that were not committed): it reviews nothing. Review the paths and mark again" % mark["commit"][:10]]
        return True, ["measurement code: as reviewed (%s)" % said]
    lines = ["measurement code: changed since its review (%s)" % said]
    diff = changed(root, mark.get("commit"), paths)
    if diff is None:
        lines.append("  the review's commit is not in this repository, so what changed cannot be listed")
        return False, lines
    lines += ["  changed: %s" % p for p in diff]
    # The list is part of what was reviewed: it is read as it stood at the review's commit.
    then = list_at(root, mark["commit"], name) if name != file else None
    reviewed = listed(then) if then is not None else None
    if reviewed is not None and reviewed != paths:
        lines += ["  listed since the review: %s" % p for p in paths if p not in reviewed]
        lines += ["  no longer listed: %s" % p for p in reviewed if p not in paths]
    entries = changed_entries(then, data) if then is not None else []
    lines += ["  changed in the list since the review: `%s` (%s, now %s)" % (k, shown_entry(a), shown_entry(b)) for k, a, b in entries]
    if not diff and (reviewed is None or reviewed == paths) and not entries:
        lines.append("  no listed path differs from the review's commit: the marker is not that commit's digest (written by hand, "
                     "or on contents that were not committed)")
    return False, lines


def changed_entries(then, now):
    """The list's own entries (but its paths, its comment and its marker)
    that differ between two lists: [(key, before, after)], None for an
    entry a list lacks."""
    a, b = json.loads(list_part(then)), json.loads(list_part(now))
    return [(k, a.get(k), b.get(k)) for k in sorted(set(a) | set(b)) if k != "paths" and a.get(k) != b.get(k)]


def shown_entry(value):
    return "absent" if value is None else json.dumps(value, sort_keys=True)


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
    # The list is part of what is reviewed: HEAD's must be the one read here,
    # its paths and the check it names.
    name = shown(root, file)
    if name != file:
        committed = list_at(root, head, name)
        if committed is None or listed(committed) != paths:
            sys.exit("commit first: a review is of a commit, and the paths %s lists differ from HEAD's" % name)
        if changed_entries(committed, data):
            sys.exit("commit first: a review is of a commit, and %s differs from HEAD's in %s" % (
                name, ", ".join("`%s`" % k for k, _, _ in changed_entries(committed, data))))
    if check_example(data):
        dirty_check = [p for p, b in check_files(root, data).items() if b != check_files(root, data, head).get(p)]
        dirty_check += [p for p in check_files(root, data, head) if p not in check_files(root, data)]
        if dirty_check:
            sys.exit("commit first: a review is of a commit, and these files of the upstream check differ from HEAD:\n" + "\n".join("  " + p for p in sorted(set(dirty_check))))
    data["reviewed"] = {"digest": digest(root, data), "commit": head, "date": datetime.date.today().isoformat(), "note": note}
    if check_example(data):
        data["reviewed"]["check_digest"] = check_digest(root, data)
    with open(file, "w") as fh:
        json.dump(data, fh, indent=1)
        fh.write("\n")
    print("reviewed: %s at %s, %s: %s" % (data["reviewed"]["digest"][:16], head[:10], data["reviewed"]["date"], note))
    if not check_example(data):
        print("the list names no upstream check: this review holds no check's code, and a run that runs one is not held to it")


def read_file(path):
    """A file's bytes, wherever it is, or None where there is none."""
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return None


def pin_of(binary):
    """The pin.json beside a binary (scripts/pin.sh), when it lists this
    very file by its hash: else None."""
    data = read_file(binary)
    if data is None:
        return None
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(binary)), "pin.json")) as fh:
            pin = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(pin, dict) or (pin.get("binaries") or {}).get(os.path.basename(binary)) != sha(data):
        return None
    return pin


def check_held(root, data, binary, name=None):
    """Whether a pinned upstream check was built from the reviewed code:
    (held, what to say). The check decides `silenced` with the code it was
    built from, not with the checkout's. It holds when its pin lists it,
    names a commit here whose listed paths are those the review read, and
    says the tree it was built from did not differ from that commit in a
    listed path (pin.sh names the paths that differed)."""
    if read_file(binary) is None:
        return False, ["measurement code: no upstream check at %s" % binary]
    return pin_held(root, data, pin_of(binary), binary, name)


def pin_held(root, data, pin, binary, name=None):
    """check_held for a pin as it was read (a manifest keeps the pin that
    listed its binary when the run was made, or "unpinned"): (held, what
    to say). Where the list names the check (`check`), what is held is the
    check's source closure at the pin's commit (`closure`), to the digest
    the review recorded of it; a list that names none holds its paths, and
    the list (at `name`, its path in the checkout: bench/measured.json
    where none is given), as the pin's commit holds them. A list that names
    no check when its review recorded one's code holds nothing of the
    check."""
    paths, mark = listed(data), data.get("reviewed") or {}
    if mark.get("check_digest") and not check_example(data):
        return False, ["measurement code: the review recorded the upstream check's code (`check_digest`), and the list names no check now, so what the "
                       "check %s was built from cannot be held to it" % binary]
    if not isinstance(pin, dict):
        return False, ["measurement code: the upstream check %s has no pin that lists it (scripts/pin.sh): what it was built from is not known, so it "
                       "is not the reviewed code" % binary]
    commit, pinned = str(pin.get("commit") or ""), pin.get("name") or "?"
    # The list as a commit holds it is read at its path in the checkout.
    where = name or os.path.join("bench", "measured.json")
    known = git(root, "cat-file", "-e", "%s^{commit}" % commit).returncode == 0 if commit else False
    held_paths = sorted(check_files(root, data, commit)) if check_example(data) and known else paths
    # A file the commit lacks is in no closure at it, yet a crate builds what lies in it (a build script, a new
    # module) and Cargo reads its configuration and toolchain file at the root: those are check code too.
    crates = built_from(Tree(root, commit), check_example(data))[1] if check_example(data) and known else []
    if pin.get("dirty"):
        named = set(pin.get("changed") or []) | set(pin.get("untracked") or [])
        if pin.get("diff_sha256") and "changed" not in pin:
            return False, ["measurement code: the upstream check %s (pin %s) was built from a tree that differed from its commit %s in files its pin does not "
                           "name, so what it was built from is not known" % (binary, pinned, commit[:10])]
        touched = sorted(p for p in named if p in held_paths or (check_example(data) and builds_with(p, crates)))
        if touched:
            return False, ["measurement code: the upstream check %s (pin %s) was built from a tree whose %s differed from its commit %s:" % (
                binary, pinned, "check code" if check_example(data) else "measured paths", commit[:10])] + ["  changed: %s" % p for p in touched]
    wanted = mark.get("check_digest") if check_example(data) else mark.get("digest")
    if not wanted:
        return False, ["measurement code: the upstream check %s cannot be held to a review: none of its code is recorded" % binary]
    if not known:
        return False, ["measurement code: the upstream check %s (pin %s) was built at %s, which this repository does not hold, so it cannot be held to "
                       "the review" % (binary, pinned, commit[:10] or "?")]
    held = check_digest(root, data, commit) if check_example(data) else digest_at(root, commit, data, where)
    if held != wanted:
        if check_example(data):
            now, then = check_files(root, data, commit), check_files(root, data, mark.get("commit"))
            differ = [p for p in sorted(set(now) | set(then)) if now.get(p) != then.get(p)]
        else:
            # The paths either list holds, and the list itself: the pin's commit's against the review's.
            built, reviewed = list_at(root, commit, where) or data, list_at(root, mark.get("commit"), where) or data
            differ = [p for p in sorted(set(listed(built)) | set(listed(reviewed))) if at_commit(root, commit, p) != at_commit(root, mark.get("commit"), p)]
            if list_part(built) != list_part(reviewed):
                differ.append("%s, the list of measured paths: its paths or its entries" % where)
        return False, ["measurement code: the upstream check %s (pin %s) was built at %s, whose measured code is not the reviewed:" % (
            binary, pinned, commit[:10])] + ["  differs from the review: %s" % p for p in differ]
    return True, ["measurement code: the upstream check %s (pin %s) was built at %s from the reviewed code" % (binary, pinned, commit[:10])]


def also_held(root, data, path):
    """Whether a file a run reads beside the listed paths (the sets file
    it is given) is one the review read: a listed path, or a file whose
    bytes are those of a listed path at the review's commit."""
    real = os.path.abspath(path)
    rel = os.path.relpath(real, root)
    paths, mark = listed(data), data.get("reviewed") or {}
    if not rel.startswith("..") and rel in paths:
        return True, []
    bytes_now = read_file(real)
    if bytes_now is None:
        return False, ["measurement code: no file %s, which the run reads" % path]
    if contents_held(root, data, sha(bytes_now)):
        return True, ["measurement code: %s, which the run reads, holds a listed path's contents as reviewed" % path]
    return False, ["measurement code: %s, which the run reads, is not what the review read: it is no listed path, and its contents are those of none at "
                   "the review's commit" % path]


def contents_held(root, data, digest):
    """Whether contents of this sha256 are those of a listed path at the
    review's commit: a file a run read, as a manifest records it by hash."""
    mark = data.get("reviewed") or {}
    if not digest or not mark.get("commit"):
        return False
    return any(sha(at_commit(root, mark["commit"], p)) == digest for p in listed(data))


def gate(root, file, unreviewed, record, check=None, also=(), here=False):
    # The check's code is held below, where the run uses a check.
    ok, lines = status(root, file, with_check=False)
    # What the run starts on, path by path, for `since` to hold it to. With
    # no list there is nothing to hold, and no run is let start, unreviewed or not.
    try:
        with open(file) as fh:
            data = json.load(fh)
        paths = listed(data)
    except (OSError, ValueError):
        data, paths = {}, []
    if not paths:
        lines.append("refusing to start a measured run: there is no list of measured paths to hold it to, so nothing it reads could be held to what it "
                     "started on (--unreviewed does not change that)")
        sys.stderr.write("\n".join(lines) + "\n")
        if record:
            try:
                keep(record, {"started": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "root": root, "list": shown(root, file),
                              "digest": None, "files": {}, "reviewed": False, "unreviewed": bool(unreviewed), "said": lines})
            except OSError:
                pass
        return 1
    if check:
        held, said = check_held(root, data, check, shown(root, file))
        ok, lines = ok and held, lines + said
    elif here and check_example(data):
        # The run builds its check from this checkout: the check's code here is what decides `silenced`.
        held, said = check_here(root, data)
        ok, lines = ok and held, lines + said
    elif here and (data.get("reviewed") or {}).get("check_digest"):
        ok, lines = False, lines + ["measurement code: the run builds its upstream check here, and the list names no check now though its review "
                                    "recorded one's code (`check_digest`): what the check is built from cannot be held to it"]
    for path in also or ():
        held, said = also_held(root, data, path)
        ok, lines = ok and held, lines + said
    if not ok and unreviewed:
        lines.append("measurement code: UNREVIEWED, and this run goes ahead (--unreviewed): what it shows rests on code nobody reviewed")
    elif not ok:
        lines.append("refusing to start a measured run: read the changes listed, record the review with `scripts/measured.py mark --note TEXT`, "
                     "or run with --unreviewed, which the run's output then says")
    if record:
        files = {p: sha(content(root, p)) for p in paths}
        kept = {"started": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "root": root, "list": shown(root, file),
                "digest": digest(root, data), "files": files, "list_sha256": sha(list_part(data)), "reviewed": ok,
                "unreviewed": bool(unreviewed), "said": lines}
        # The other files the run reads (a listed path is held already), and the check it runs, by their hashes as it starts.
        kept["also"] = {os.path.abspath(p): sha(read_file(p)) for p in also or () if os.path.relpath(os.path.abspath(p), root) not in paths}
        if check:
            kept["check"] = {"path": os.path.abspath(check), "sha256": sha(read_file(check))}
        elif here and check_example(data):
            # The files the check is built from here, as the run starts on them.
            kept["check_files"] = {p: sha(b) for p, b in check_files(root, data).items()}
        try:
            keep(record, kept)
        except OSError as e:
            sys.exit("the run's record of its gate cannot be written to %s: %s" % (record, e))
    text = "\n".join(lines) + "\n"
    (sys.stdout if ok or unreviewed else sys.stderr).write(text)
    return 0 if ok or unreviewed else 1


def keep(record, kept):
    with open(record, "w") as fh:
        json.dump(kept, fh, indent=1)
        fh.write("\n")


def started(record):
    """A run's record of its gate (`gate --record`)."""
    try:
        with open(record) as fh:
            kept = json.load(fh)
    except (OSError, ValueError) as e:
        sys.exit("measurement code: the run's record of its gate (%s) cannot be read (%s), so what the run started on is not known" % (record, e))
    if not isinstance(kept, dict) or not isinstance(kept.get("files"), dict) or not isinstance(kept.get("said"), list):
        sys.exit("measurement code: %s is not a record of a gate (`measured.py gate --record`)" % record)
    return kept


def drift(root, kept):
    """The listed paths whose contents differ from those the run started
    on, each with what happened to it, read in the checkout the gate read;
    then the other files the run reads and the upstream check it runs,
    where they changed."""
    root = kept.get("root") or root
    out = []
    # The list's own entries (its paths, the check it names), as the run started on them.
    if kept.get("list_sha256"):
        where = kept.get("list") or os.path.join("bench", "measured.json")
        try:
            with open(where if os.path.isabs(where) else os.path.join(root, where)) as fh:
                now = sha(list_part(json.load(fh)))
        except (OSError, ValueError):
            now = None
        if now != kept["list_sha256"]:
            out.append("%s, the list of measured paths: its paths or the check it names%s" % (where, " (unreadable now)" if now is None else ""))
    for path, then in sorted(kept["files"].items()):
        now = sha(content(root, path))
        if now != then:
            out.append(path + (" (new since)" if then is None else " (removed since)" if now is None else ""))
    for path, then in sorted((kept.get("also") or {}).items()):
        now = sha(read_file(path))
        if now != then:
            out.append(path + (" (removed since)" if now is None else ""))
    for path, then in sorted((kept.get("check_files") or {}).items()):
        now = sha(content(root, path))
        if now != then:
            out.append(path + (" (new since)" if then is None else " (removed since)" if now is None else ""))
    if kept.get("check_files") is not None:
        data = {}
        try:
            with open(os.path.join(root, kept.get("list") or os.path.join("bench", "measured.json"))) as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            pass
        out += ["%s (new since)" % p for p in sorted(set(check_files(root, data)) - set(kept["check_files"]))] if check_example(data) else []
    check = kept.get("check") or {}
    if check.get("path"):
        now = sha(read_file(check["path"]))
        if now != check.get("sha256"):
            out.append("the upstream check %s%s" % (check["path"], " (removed since)" if now is None else ""))
    return out


def built(record, binary):
    """After a run that holds its check's code here builds its upstream
    check: the binary's path and hash added to the run's record of its
    gate, as `gate --check` records a check it is given."""
    kept = started(record)
    if kept.get("check") and not kept["check"].get("built_here"):
        sys.exit("measurement code: the run's gate held an upstream check it was given (%s): it builds none here" % kept["check"].get("path"))
    data = read_file(binary)
    if data is None:
        sys.exit("measurement code: no upstream check at %s" % binary)
    kept["check"] = {"path": os.path.abspath(binary), "sha256": sha(data), "built_here": True}
    kept["said"] = kept["said"] + ["measurement code: the upstream check built here from that code: %s (%s)" % (os.path.abspath(binary), sha(data)[:16])]
    try:
        keep(record, kept)
    except OSError as e:
        sys.exit("the run's record of its gate cannot be written to %s: %s" % (record, e))
    print(kept["said"][-1])


def since(root, record, step):
    """Before a step of a run reads the listed code: (go ahead, what to say)."""
    kept = started(record)
    diff = drift(root, kept)
    if not diff:
        return True, []
    lines = ["measurement code: changed during the run, before %s (the run started on it at %s):" % (step, kept.get("started") or "?")]
    lines += ["  changed: %s" % p for p in diff]
    if kept.get("unreviewed"):
        lines.append("%s goes ahead (--unreviewed): what it shows rests on code changed during the run" % step)
    else:
        lines.append("refusing %s: a run is read by the code it started on. Once the change is reviewed, make the step again by hand "
                     "(for a score: setbench.sh --score), or start the run with --unreviewed" % step)
    kept["said"] = kept["said"] + lines
    try:
        keep(record, kept)
    except OSError as e:
        sys.exit("the run's record of its gate cannot be written to %s: %s" % (record, e))
    return bool(kept.get("unreviewed")), lines


def said(root, record):
    """A run's account of its measurement code, for under its scoreboard."""
    kept = started(record)
    diff = drift(root, kept)
    end = ["measurement code: at the end of the run, as at its start"] if not diff else (
        ["measurement code: at the end of the run, changed since its start:"] + ["  changed: %s" % p for p in diff])
    return kept["said"] + end


def main(argv):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--file", help="the list of measured paths and its review (default: bench/measured.json under the root)")
    common.add_argument("--root", default=ROOT, help="the checkout the paths are read in (default: the one this script is in)")
    parser = argparse.ArgumentParser(description="The code that decides a bench's score, reviewed before a measured run.")
    sub = parser.add_subparsers(dest="command", required=True)
    helps = {"digest": "print the digest of the measured paths as they are now",
             "status": "exit 0 when the measured paths are as reviewed, else 1 with the paths changed since the review's commit",
             "mark": "record a review of the measured paths at HEAD. Run it after reading every change `status` lists, never to let a run start",
             "gate": "what a script calls before it starts a measured run: the status, and exit 1 unless the review holds or --unreviewed is given",
             "since": "what a run calls before each step that reads the measured code: exit 1 when it changed since the run's gate, "
                      "unless the run started with --unreviewed",
             "said": "the run's account of its measurement code, for under its scoreboard",
             "built": "what a run that builds its upstream check here calls once it is built: its hash, for `since` to hold it to"}
    sub.add_parser("digest", parents=[common], help=helps["digest"], description=helps["digest"])
    sub.add_parser("status", parents=[common], help=helps["status"], description=helps["status"])
    m = sub.add_parser("mark", parents=[common], help=helps["mark"], description=helps["mark"])
    m.add_argument("--note", required=True, help="what was reviewed, and by whom")
    g = sub.add_parser("gate", parents=[common], help=helps["gate"], description=helps["gate"])
    g.add_argument("--unreviewed", action="store_true", help="go ahead on code changed since its review, and say so")
    g.add_argument("--record", help="the run's record of its gate, beside its records: what was said, and what the run starts on")
    g.add_argument("--check", help="the upstream check the run uses: held to the review by its pin, and by its hash to what the run started on")
    g.add_argument("--check-here", action="store_true",
                   help="the run builds its upstream check from this checkout: the check's code here is held to the review, and to what the run started on")
    g.add_argument("--also", action="append", default=[], metavar="FILE",
                   help="another file the run reads that decides a score (the sets file): held to the review and to what the run started on")
    b = sub.add_parser("built", parents=[common], help=helps["built"], description=helps["built"])
    b.add_argument("record", help="the run's record of its gate")
    b.add_argument("--check", required=True, help="the upstream check the run built from this checkout")
    n = sub.add_parser("since", parents=[common], help=helps["since"], description=helps["since"])
    n.add_argument("record", help="the run's record of its gate")
    n.add_argument("--before", required=True, help="the step about to run, in words")
    t = sub.add_parser("said", parents=[common], help=helps["said"], description=helps["said"])
    t.add_argument("record", help="the run's record of its gate")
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
    if a.command == "since":
        go, lines = since(root, a.record, a.before.strip() or "the next step")
        if lines:
            sys.stderr.write("\n".join(lines) + "\n")
        return 0 if go else 1
    if a.command == "said":
        print("\n".join(said(root, a.record)))
        return 0
    if a.command == "built":
        built(a.record, a.check)
        return 0
    return gate(root, file, a.unreviewed, a.record, a.check, a.also, a.check_here)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
