#!/usr/bin/env sh
# Pinned binaries: the release builds a bench run uses, copied out of the
# tree with a record of what they were built from.
#
# A bench run takes hours, and a staged comparison runs one binary again
# and again over days. A binary taken from target/ is whatever the tree
# held at the last build; a pinned one stays as it was built, and the
# pin.json beside it says what that was: the commit, whether the tree
# differed from it and, when it did, the sha256 of `git diff HEAD` with the
# tracked paths it changes (`changed`) and the files git does not track
# and does not ignore (names and contents, listed), the time, and each
# binary's sha256. scripts/measured.py holds a pinned upstream check to
# the review by those: the check's code at its commit (the source closure
# of the check bench/measured.json names) as the review read it, and none
# of it changed in the tree it was built from. A file git does not track
# can be compiled (a new module, an example, a build script), so it makes
# the tree differ; a nested repository (another checkout under the tree)
# does not, since Cargo builds the workspace's members. scripts/manifest.py
# records a binary's pin in the manifest of every result made with it, and
# a comparison of two pins names them as its factor.
#
# Usage:
#   scripts/pin.sh NAME [workdir]
#
# Builds in release the ngnomes CLI, the patch crate's upstream_check
# example and the discovery examples setbench.sh uses (fix_functions,
# grade), and copies them to <workdir>/bin/NAME/ (default workdir
# ~/.cache/ngnomes-bench, setbench.sh's). Refuses a NAME that exists, and
# a tree that changed while it built. The binaries are taken from the
# target directory Cargo reports (`cargo metadata`), so CARGO_TARGET_DIR
# and a `build.target-dir` in Cargo's configuration are honoured; CARGO
# names the cargo to run.
set -eu

NAME="${1:-}"
WORK="${2:-${XDG_CACHE_HOME:-$HOME/.cache}/ngnomes-bench}"
[ -n "$NAME" ] || { echo "usage: scripts/pin.sh NAME [workdir]" >&2; exit 2; }
case "$NAME" in .*|*[!A-Za-z0-9._-]*) echo "a pin is named with letters, digits, '.', '_' and '-'" >&2; exit 2 ;; esac
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$WORK/bin/$NAME"
[ ! -e "$DEST" ] || { echo "pin $NAME exists: $DEST" >&2; exit 2; }
CARGO="${CARGO:-cargo}"
# Where Cargo puts what it builds, as it says: not always ROOT/target.
TARGET="$("$CARGO" metadata -q --format-version 1 --no-deps --manifest-path "$ROOT/Cargo.toml" | python3 -I -c 'import json, sys
print(json.load(sys.stdin)["target_directory"])')"
[ -n "$TARGET" ] || { echo "cargo metadata did not name the target directory" >&2; exit 1; }

# What the tree holds: its commit; the hash of `git diff HEAD` when its
# tracked files differ from it; and the files git does not track and does
# not ignore, by name and content, but for nested repositories (git lists
# one as a name that ends in /).
state() {
  python3 -I -c 'import hashlib, json, os, subprocess, sys
root = sys.argv[1]
git = lambda *a: subprocess.run(["git", "--no-optional-locks", "-C", root, *a], capture_output=True, check=True).stdout
diff = git("diff", "HEAD", "--binary", "--no-ext-diff", "--no-textconv")
others = sorted(n for n in git("ls-files", "--others", "--exclude-standard", "-z").split(b"\0") if n and not n.endswith(b"/"))
state = {"commit": git("rev-parse", "HEAD").decode().strip(), "dirty": bool(diff or others)}
if diff:
    state["diff_sha256"] = hashlib.sha256(diff).hexdigest()
    state["changed"] = sorted(n.decode("utf-8", "replace") for n in git("diff", "HEAD", "--name-only", "--no-renames", "-z").split(b"\0") if n)
if others:
    h = hashlib.sha256()
    for name in others:
        h.update(b"%d\0" % len(name) + name + b"\0")
        try:
            with open(os.path.join(root.encode(), name), "rb") as fh:
                data = fh.read()
        except OSError:
            data = b"(unreadable)"
        h.update(b"%d\0" % len(data) + data)
    state["untracked"] = [n.decode("utf-8", "replace") for n in others]
    state["untracked_sha256"] = h.hexdigest()
print(json.dumps(state, sort_keys=True))' "$ROOT"
}

before="$(state)"
"$CARGO" build -q --release --manifest-path "$ROOT/Cargo.toml" -p ngnomes-cli
"$CARGO" build -q --release --manifest-path "$ROOT/Cargo.toml" -p ngnomes-patch --example upstream_check
"$CARGO" build -q --release --manifest-path "$ROOT/Cargo.toml" -p ngnomes-discovery --example fix_functions --example grade
after="$(state)"
[ "$before" = "$after" ] || { echo "the tree changed while the binaries were built: pin it again" >&2; exit 1; }

# Made aside and moved into place, so a pin that failed leaves no name behind.
mkdir -p "$WORK/bin"
TMP="$WORK/bin/.$NAME.tmp"
rm -rf "$TMP"; mkdir "$TMP"
cp "$TARGET/release/ngnomes" "$TMP/ngnomes"
for example in upstream_check fix_functions grade; do
  cp "$TARGET/release/examples/$example" "$TMP/$example"
done
python3 -I -c 'import datetime, hashlib, json, os, sys
d, name, state = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
pin = {"name": name, "commit": state["commit"], "dirty": state["dirty"]}
for k in ("diff_sha256", "changed", "untracked", "untracked_sha256"):
    if k in state:
        pin[k] = state[k]
pin["time"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
pin["binaries"] = {b: sha(os.path.join(d, b)) for b in sorted(os.listdir(d))}
with open(os.path.join(d, "pin.json"), "w") as fh:
    json.dump(pin, fh, indent=1)
    fh.write("\n")
said = ["the diff %s" % state["diff_sha256"][:12]] if "diff_sha256" in state else []
said += ["%d untracked file(s)" % len(state["untracked"])] if "untracked" in state else []
print("pinned %s at %s%s" % (name, state["commit"][:10], " with changes (%s)" % ", ".join(said) if said else ""))' "$TMP" "$NAME" "$after"
mv "$TMP" "$DEST"
echo "NGNOMES_BIN=$DEST/ngnomes NGNOMES_UPSTREAM_CHECK=$DEST/upstream_check NGNOMES_GRADER=$DEST/grade scripts/setbench.sh …"
echo "scripts/stagebench.sh --bin $DEST/ngnomes --check $DEST/upstream_check …"
