"""Written for: whoever resumes the held-out runs of December 2026.

The staged runs without the cap on clusters (docs/evaluation.md,
"Capstone's limits", as amended the seventh time): once capstone's base
scan has ended and before its first staged repeat, write into the user's
configuration

    reproduction.max_clusters   60 -> 10000   (no cap: 0 is read as 1)

Both arms read it: their own configurations do not set it. Capstone's
base scan keeps 60, as krb5's did.

    python3 -I staged_clusters.py CONFIG BACKUP NGNOMES_BIN ARM_CONFIG...

CONFIG is the user's configuration file the scanner reads, BACKUP where
its text is kept before the change (it must not exist yet), NGNOMES_BIN
the pinned scanner, whose --print-config is read before and after the
change, alone and through each ARM_CONFIG (a staged arm's configuration).
Before the change the configuration must read the registered cap and the
three limits the sixth amendment lifted (capstone_limits.py).

Exit 10: changed; --print-config reads the new value and nothing else
changed, alone and through each arm. Exit 11: changed already (the cap
reads 10000 and BACKUP exists), nothing done. Any other exit: nothing
was changed, and the configuration is as it was.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

WHY = "no cap for the staged runs of December 2026 (docs/evaluation.md)"
RESOLVED = ("reproduction", "max_clusters")
TABLE, KEY, OLD, NEW = "reproduction", "max_clusters", 60, 10000
# What the sixth amendment wrote, which must hold before and after.
LIFTED = {("pipeline", "budgets", "discovery"): 0, ("discovery", "verify_token_budget"): 0,
          ("pipeline", "budgets", "reproduction"): 0}


def edited(text):
    """The configuration's text with the cap changed: its line found exactly
    once, in its table, in the form it has, its own comment kept."""
    lines = text.split("\n")
    found = []
    table = None
    for i, line in enumerate(lines):
        h = re.match(r"^\s*\[([^\]]+)\]", line)
        if h:
            table = h.group(1).strip()
            continue
        if table == TABLE and re.match(rf"^{KEY}\s*=\s*{OLD}\s*(#.*)?$", line):
            found.append(i)
    if len(found) != 1:
        raise SystemExit(f"{TABLE}.{KEY}: {len(found)} line(s) with the registered value in [{TABLE}], not one: nothing changed")
    (i,) = found
    comment = re.match(rf"^{KEY}\s*=\s*{OLD}\s*(?:#\s*(.*))?$", lines[i]).group(1)
    lines[i] = f"{KEY} = {NEW}".ljust(33) + f"# was {OLD}; {WHY}" + (f"; {comment}" if comment else "")
    return "\n".join(lines)


def printed(binary, arm=None):
    """The configuration as the pinned scanner resolves it, for an empty
    target (so that no project's own file takes part), through an arm's
    configuration where one is given, as stagebench reads it."""
    with tempfile.TemporaryDirectory() as empty:
        cmd = [binary, empty] + (["--config", arm] if arm else []) + ["--print-config"]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=300, cwd=empty, stdin=subprocess.DEVNULL)
    if out.returncode != 0:
        raise SystemExit(f"--print-config{' through ' + arm if arm else ''} exited {out.returncode}: {out.stderr.strip()[:400]}")
    return flat(tomllib.loads(out.stdout))


def flat(table, prefix=()):
    out = {}
    for k, v in table.items():
        if isinstance(v, dict):
            out.update(flat(v, prefix + (k,)))
        else:
            out[prefix + (k,)] = v
    return out


def views(binary, arms):
    """The resolved configuration alone and through each arm."""
    return {None: printed(binary)} | {arm: printed(binary, arm) for arm in arms}


def main(argv):
    if len(argv) < 5:
        raise SystemExit(__doc__)
    config, backup, binary, arms = argv[1], argv[2], argv[3], argv[4:]
    for arm in arms:
        if not os.path.isfile(arm):
            raise SystemExit(f"{arm}: no such arm configuration: nothing changed")

    before = views(binary, arms)
    for view, got in before.items():
        where = f" through {view}" if view else ""
        for key, want in LIFTED.items():
            if got.get(key) != want:
                raise SystemExit(f"{'.'.join(key)} reads {got.get(key)!r}{where}, not the {want} the sixth amendment wrote: nothing changed")
    caps = {view: got.get(RESOLVED) for view, got in before.items()}
    if all(c == NEW for c in caps.values()) and os.path.exists(backup):
        print(f"{'.'.join(RESOLVED)} reads {NEW} already, alone and through each arm (the old file is {backup}): nothing done")
        return 11
    for view, c in caps.items():
        if c != OLD:
            raise SystemExit(f"{'.'.join(RESOLVED)} reads {c!r}{' through ' + view if view else ''}, not the registered {OLD}: nothing changed")
    if os.path.exists(backup):
        raise SystemExit(f"{backup} exists already: nothing changed")
    with open(config) as f:
        text = f.read()
    new = edited(text)
    shutil.copy2(config, backup)
    tmp = config + ".staged-clusters.tmp"
    with open(tmp, "w") as f:
        f.write(new)
    shutil.copymode(config, tmp)
    os.replace(tmp, config)

    def put_back(why):
        shutil.copy2(backup, config)
        os.remove(backup)
        raise SystemExit(f"{why}: the old file is back")

    try:
        after = views(binary, arms)
    except BaseException as e:
        shutil.copy2(backup, config)
        os.remove(backup)
        print("the changed file did not resolve: the old file is back", file=sys.stderr)
        raise e
    for view in before:
        a, b = before[view], after[view]
        changed = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
        if changed != [RESOLVED] or b.get(RESOLVED) != NEW:
            put_back(f"after the change --print-config{' through ' + view if view else ''} differs in "
                     f"{['.'.join(k) for k in changed]}, not exactly in {'.'.join(RESOLVED)} = {NEW}")
    print(f"changed in {config}: {'.'.join(RESOLVED)} {OLD} -> {NEW}, alone and through "
          f"{len(arms)} arm(s); the old file is {backup}")
    return 10


if __name__ == "__main__":
    sys.exit(main(sys.argv))
