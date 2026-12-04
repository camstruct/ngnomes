"""Written for: whoever resumes the held-out runs of December 2026.

Capstone's runs without the limits that cut a run short (docs/evaluation.md,
"Capstone's limits", as amended the sixth time): once krb5's run has ended
and before capstone's starts, write into the user's configuration

    pipeline.budgets.discovery      21600     -> 0   (no time limit)
    discovery.verify_token_budget   150000000 -> 0   (no verification budget)
    pipeline.budgets.reproduction   21600     -> 0   (no time limit)

whatever krb5's scores show. Capstone's base scan and the staged runs read
the same file.

    python3 -I capstone_limits.py RECORD RUN_JSON CONFIG BACKUP NGNOMES_BIN

RECORD and RUN_JSON (krb5's scored record and its scan's run.json) are
taken for the caller's sake and not read: the change waits on none of
krb5's results. CONFIG is the user's configuration file the scanner reads,
BACKUP where its text is kept before the change (it must not exist yet),
NGNOMES_BIN the pinned scanner, whose --print-config is read before and
after the change.

Exit 10: changed, and --print-config reads the new values and nothing else
changed. Any other exit: nothing was changed, and the configuration is as
it was (it must read the registered values before the change).
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

WHY = "no limit for the held-out capstone runs of December 2026 (docs/evaluation.md)"
# (resolved key, table in the file, key in the table, registered value, new value)
CHANGES = [
    (("pipeline", "budgets", "discovery"), "pipeline.budgets", "discovery", 21600, 0),
    (("discovery", "verify_token_budget"), "discovery", "verify_token_budget", 150000000, 0),
    (("pipeline", "budgets", "reproduction"), "pipeline.budgets", "reproduction", 21600, 0),
]
REGISTERED = {c[0]: c[3] for c in CHANGES}
NEW = {c[0]: c[4] for c in CHANGES}


def edited(text):
    """The configuration's text with each value changed, each line found
    exactly once, in its table, in the form it has, its own comment kept."""
    lines = text.split("\n")
    found = {c[0]: [] for c in CHANGES}
    table = None
    for i, line in enumerate(lines):
        h = re.match(r"^\s*\[([^\]]+)\]", line)
        if h:
            table = h.group(1).strip()
            continue
        for resolved, in_table, key, old, _ in CHANGES:
            if table == in_table and re.match(rf"^{key}\s*=\s*{old}\s*(#.*)?$", line):
                found[resolved].append(i)
    for resolved, at in found.items():
        if len(at) != 1:
            raise SystemExit(f"{'.'.join(resolved)}: {len(at)} line(s) with the registered value, not one: nothing changed")
    for resolved, _, key, old, new in CHANGES:
        (i,) = found[resolved]
        comment = re.match(rf"^{key}\s*=\s*{old}\s*(?:#\s*(.*))?$", lines[i]).group(1)
        lines[i] = f"{key} = {new}".ljust(33) + f"# was {old}; {WHY}" + (f"; {comment}" if comment else "")
    return "\n".join(lines)


def printed(binary):
    """The configuration as the pinned scanner resolves it, for an empty
    target, so that no project's own file takes part."""
    with tempfile.TemporaryDirectory() as empty:
        out = subprocess.run([binary, empty, "--print-config"], capture_output=True, text=True, timeout=300, cwd=empty)
    if out.returncode != 0:
        raise SystemExit(f"--print-config exited {out.returncode}: {out.stderr.strip()[:400]}")
    return tomllib.loads(out.stdout)


def flat(table, prefix=()):
    out = {}
    for k, v in table.items():
        if isinstance(v, dict):
            out.update(flat(v, prefix + (k,)))
        else:
            out[prefix + (k,)] = v
    return out


def main(argv):
    if len(argv) != 6:
        raise SystemExit(__doc__)
    _record, _run_json, config, backup, binary = argv[1:]

    before = printed(binary)
    for key, want in REGISTERED.items():
        got = flat(before).get(key)
        if got != want:
            raise SystemExit(f"{'.'.join(key)} reads {got!r}, not the registered {want}: nothing changed")
    if os.path.exists(backup):
        raise SystemExit(f"{backup} exists already: nothing changed")
    with open(config) as f:
        text = f.read()
    new = edited(text)
    shutil.copy2(config, backup)
    tmp = config + ".capstone-limits.tmp"
    with open(tmp, "w") as f:
        f.write(new)
    shutil.copymode(config, tmp)
    os.replace(tmp, config)

    try:
        after = printed(binary)
    except BaseException:
        shutil.copy2(backup, config)
        os.remove(backup)
        print("the changed file did not resolve: the old file is back", file=sys.stderr)
        raise
    a, b = flat(before), flat(after)
    changed = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    wrong = [k for k, want in NEW.items() if b.get(k) != want]
    if wrong or set(changed) != set(NEW):
        shutil.copy2(backup, config)
        os.remove(backup)
        raise SystemExit(f"after the change --print-config differs in {['.'.join(k) for k in changed]}, "
                         f"not exactly in {['.'.join(k) for k in NEW]}: the old file is back")
    print(f"changed in {config}: " + ", ".join(f"{'.'.join(k)} {REGISTERED[k]} -> {NEW[k]}" for k in NEW)
          + f"; the old file is {backup}")
    return 10


if __name__ == "__main__":
    sys.exit(main(sys.argv))
