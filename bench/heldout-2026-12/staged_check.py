"""Written for: whoever resumes the held-out runs of December 2026.

The checks heldout-step2.sh makes around each staged repeat
(docs/evaluation.md, "When a run stops", as amended the eighth time).
None of them prints a result of a repeat: no scoreboard, no count of
clusters reproduced or refused, no tokens, no campaign's outcome.

    python3 -I staged_check.py settings NGNOMES_BIN ARM_OFF ARM_ON
        Each arm reads the registered settings through the pinned scanner,
        and the two differ only in reproduction.fuzz.enabled. Exit 0, or 1
        with what differs.

    python3 -I staged_check.py digest NGNOMES_BIN ARM_OFF ARM_ON USER_CONFIG
        One line: the SHA-256 of both arms' printed configurations and of
        the user's configuration file, which must not change during step 2.

    python3 -I staged_check.py busy [NAME...]
        Prints each process that is a run: one whose program is the
        scanner or the upstream check, or a shell or Python running one of
        the bench's scripts as its program, by the words of its command
        line, never by text that merely names them; this process's own
        ancestors are not counted. NAMEs replace the default names (for
        tests). Exit 0 when none is, 6 when one is.

    python3 -I staged_check.py spend SCANS_DIR BASE_ID
        Prints the fresh tokens step 2's repeats (the clones of BASE_ID
        labelled capstone-fuzz-) have spent past the base's discovery, as
        one number, for the driver to compare with its ceiling only.

    python3 -I staged_check.py fuzzing SCANS_DIR BASE_ID LABEL
        Whether the repeat set fuzzing up, in fixed words. Exit 0 when it
        set it up, 5 when its clusters offered fuzzing none (a repeat of
        arm B all the same), 3 when fuzzing was unavailable (with why, the
        setup's cost left out), 4 when no clone of BASE_ID has LABEL.

    python3 -I staged_check.py record RESULTS LABEL
        Whether the repeat's record and manifest would be compared:
        compare.py's own reasons for refusing one record by itself (no
        check with the fixes in, a manifest not observed after its run, a
        binary or the user's configuration changed while it ran, clusters
        left untried or cut short). Exit 0 when none, 1 with the reasons.

    python3 -I staged_check.py stopped SCANS_DIR BASE_ID LABEL
        How a repeat that did not finish stopped, as counts of the ways a
        cluster is left unfinished (setscore.py's outcomes) and the run's
        status, never what reproduced.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.normpath(os.path.join(HERE, "..", "..", "scripts"))

# What both arms must read (docs/evaluation.md, "The code" and "Limits").
WANT = {
    ("llm", "provider"): "claude-code",
    ("llm", "tiers", "cheap"): "claude-sonnet-5-5",
    ("llm", "tiers", "main"): "claude-sonnet-5-5",
    ("llm", "tiers", "strong"): "claude-opus-5-5",
    ("llm", "usage_limit_max_wait_secs"): 0,
    ("pipeline", "max_tokens_per_scan"): 0,
    ("pipeline", "budgets", "reproduction"): 0,
    ("reproduction", "model"): "claude-fable-5-2",
    ("reproduction", "max_clusters"): 60,
    ("reproduction", "max_tokens_per_cluster"): 2500000,
    ("reproduction", "retry_refused"): False,
}
FACTOR = ("reproduction", "fuzz", "enabled")
BEFORE_REPRODUCTION = ("inventory", "build", "context", "discovery")
STAGED_CAP = 60


def flat(table, prefix=()):
    out = {}
    for k, v in table.items():
        if isinstance(v, dict):
            out.update(flat(v, prefix + (k,)))
        else:
            out[prefix + (k,)] = v
    return out


def printed(binary, arm):
    arm = os.path.abspath(arm)
    with tempfile.TemporaryDirectory() as empty:
        out = subprocess.run([binary, empty, "--config", arm, "--print-config"], capture_output=True, text=True,
                             timeout=300, cwd=empty, stdin=subprocess.DEVNULL)
    if out.returncode != 0:
        raise SystemExit(f"--print-config through {arm} exited {out.returncode}: {out.stderr.strip()[:400]}")
    return flat(tomllib.loads(out.stdout))


def settings(binary, off, on):
    views = {"off": printed(binary, off), "on": printed(binary, on)}
    wrong = []
    for arm, got in views.items():
        for key, want in WANT.items():
            if got.get(key, "(unset)") != want:
                wrong.append(f"{arm}: {'.'.join(key)} reads {got.get(key, '(unset)')!r}, not {want!r}")
        if got.get(FACTOR) is not (arm == "on"):
            wrong.append(f"{arm}: {'.'.join(FACTOR)} reads {got.get(FACTOR)!r}")
    a, b = views["off"], views["on"]
    apart = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k) and k != FACTOR)
    wrong += [f"the arms differ in {'.'.join(k)}: {a.get(k)!r} | {b.get(k)!r}" for k in apart]
    for line in wrong:
        print(line)
    return 1 if wrong else 0


def digest(binary, off, on, user):
    views = {"off": printed(binary, off), "on": printed(binary, on)}
    canon = json.dumps({arm: sorted([".".join(k), repr(v)] for k, v in view.items()) for arm, view in views.items()}, sort_keys=True)
    with open(user, "rb") as f:
        user_sha = hashlib.sha256(f.read()).hexdigest()
    print(f"arms={hashlib.sha256(canon.encode()).hexdigest()[:16]} user={user_sha[:16]}")
    return 0


PROGRAMS = ("ngnomes", "upstream_check")
SCRIPTS = ("setbench.sh", "stagebench.sh", "stagebench.py", "heldout-step1.sh", "heldout-step1b.sh", "heldout-step2.sh",
           "reprobench.sh", "bench.sh")
SHELLS = ("sh", "bash", "dash", "zsh")
PYTHONS = re.compile(r"^python3?(\.\d+)?$")
TAKES_ARGUMENT = ("-W", "-X", "-o", "-O")


def is_run(words, programs, scripts):
    """A run by the words of its command line: its program is one of
    `programs`, or a shell's or Python's first operand, past its options, is
    one of `scripts`. A shell's -c text is no operand, so a command that
    only mentions a script is not a run."""
    if not words:
        return False
    prog = os.path.basename(words[0])
    if prog in programs:
        return True
    if prog in SHELLS or PYTHONS.match(prog):
        rest = words[1:]
        while rest and rest[0].startswith("-"):
            if rest[0] in ("-c", "-m"):
                return False
            rest = rest[2:] if rest[0] in TAKES_ARGUMENT else rest[1:]
        return bool(rest) and os.path.basename(rest[0]) in scripts
    return False


def ancestors():
    """This process and every process above it: the driver that asks is
    not a run of its own."""
    out, pid = set(), os.getpid()
    while pid > 1 and pid not in out:
        out.add(pid)
        try:
            with open(f"/proc/{pid}/stat") as f:
                pid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    return out


def busy(names):
    programs = tuple(n for n in names if "." not in n) if names else PROGRAMS
    scripts = tuple(n for n in names if "." in n) if names else SCRIPTS
    me = ancestors()
    found = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) in me:
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                words = [w.decode("utf-8", "replace") for w in f.read().split(b"\0") if w]
        except OSError:
            continue
        if is_run(words, programs, scripts):
            found.append(f"{pid}: {' '.join(words)[:200]}")
    for line in found:
        print(line)
    return 6 if found else 0


def fresh(tokens):
    t = tokens or {}
    return int(t.get("prompt_tokens") or 0) - int(t.get("cached_tokens") or 0) + int(t.get("completion_tokens") or 0)


def clones(scans, base_id):
    for name in sorted(os.listdir(scans)):
        mark = os.path.join(scans, name, "clone.json")
        if not os.path.isfile(mark):
            continue
        with open(mark) as f:
            made = json.load(f)
        if made.get("base") == base_id:
            yield os.path.join(scans, name), made


def clone_of(scans, base_id, label):
    for scan, made in clones(scans, base_id):
        if made.get("label") == label:
            return scan
    return None


def run_of(scan):
    with open(os.path.join(scan, "run.json")) as f:
        return json.load(f)


def spend(scans, base_id):
    total = 0
    for scan, made in clones(scans, base_id):
        if not str(made.get("label") or "").startswith("capstone-fuzz-"):
            continue
        run = run_of(scan)
        stages = run.get("stages") or []
        start = sum(fresh(s.get("tokens")) for s in stages if s.get("stage") in BEFORE_REPRODUCTION)
        # The ledger holds what a stage cut short spent too; the stages, what each finished one did.
        after = max(fresh(run.get("tokens")) - start, sum(fresh(s.get("tokens")) for s in stages if s.get("stage") not in BEFORE_REPRODUCTION))
        total += max(after, 0)
    print(total)
    return 0


def fuzzing(scans, base_id, label):
    scan = clone_of(scans, base_id, label)
    if scan is None:
        print(f"no clone of {base_id} is labelled {label}")
        return 4
    stages = [s for s in run_of(scan).get("stages") or [] if s.get("stage") == "reproduction"]
    summary = (stages[-1].get("summary") or "") if stages else ""
    if "; fuzzing: image " in summary:
        print("fuzzing set up")
        return 0
    m = re.search(r"; fuzzing unavailable: (.*?)(?:; fuzzing's setup took |$)", summary)
    if m:
        print("fuzzing unavailable: " + m.group(1)[:300])
        return 3
    print("no cluster of this repeat was offered a campaign")
    return 5


def record(results, label):
    sys.path.insert(0, SCRIPTS_DIR)
    import compare  # noqa: E402  (scripts/compare.py: its own per-record refusals)
    path = os.path.join(results, label + "-1.json")
    man_path = compare.manifest_of(path)
    if not os.path.isfile(path):
        print(f"no record {path}")
        return 1
    if not os.path.isfile(man_path):
        print(f"no manifest {man_path}")
        return 1
    with open(path) as f:
        rec = json.load(f)
    with open(man_path) as f:
        man = json.load(f)
    if "observed" not in man:
        print(f"the manifest {man_path} was not observed after its run")
        return 1
    reasons = compare.own_refusals(label, path, rec, man)
    for line in reasons:
        print(line[:400])
    return 1 if reasons else 0


def stopped(scans, base_id, label):
    sys.path.insert(0, SCRIPTS_DIR)
    import setscore  # noqa: E402  (scripts/setscore.py: how a scan's clusters ended)
    scan = clone_of(scans, base_id, label)
    if scan is None:
        print(f"no clone of {base_id} is labelled {label}: the repeat did not start")
        return 0
    run = run_of(scan)
    stages = {s.get("stage"): s.get("outcome") for s in run.get("stages") or []}
    o = setscore.outcomes(scan, STAGED_CAP)
    print(f"status {run.get('status')}, reproduction {stages.get('reproduction', 'not run')}; of {o['to_do']} cluster(s) to do: "
          f"{len(o['cut_short'])} cut short by the model, {o['untried']} with no record (a container or the process failed, or skipped), "
          f"{len(o['stopped'])} stopped by a deadline or the operator, {len(o['stopped_by_budget'])} stopped by the scan's budget")
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == "busy":
        return busy(argv[2:])
    if len(argv) == 5 and argv[1] == "settings":
        return settings(argv[2], argv[3], argv[4])
    if len(argv) == 6 and argv[1] == "digest":
        return digest(argv[2], argv[3], argv[4], argv[5])
    if len(argv) == 4 and argv[1] == "spend":
        return spend(argv[2], argv[3])
    if len(argv) == 5 and argv[1] == "fuzzing":
        return fuzzing(argv[2], argv[3], argv[4])
    if len(argv) == 4 and argv[1] == "record":
        return record(argv[2], argv[3])
    if len(argv) == 5 and argv[1] == "stopped":
        return stopped(argv[2], argv[3], argv[4])
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
