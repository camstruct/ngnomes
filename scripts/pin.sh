#!/usr/bin/env sh
# Pinned binaries: the release builds a bench run uses, copied out of the
# tree with a record of what they were built from.
#
# A bench run takes hours, and a staged comparison runs one binary again
# and again over days. A binary taken from target/ is whatever the tree
# held at the last build; a pinned one stays as it was built, and the
# pin.json beside it says what that was: the commit, whether the tracked
# files differed from it and, when they did, the sha256 of `git diff HEAD`,
# the time, and each binary's sha256. scripts/manifest.py records
# a binary's pin in the manifest of every result made with it, and a
# comparison of two pins names them as its factor.
#
# Usage:
#   scripts/pin.sh NAME [workdir]
#
# Builds in release the ngnomes CLI, the patch crate's upstream_check
# example and the discovery examples setbench.sh uses (fix_functions,
# grade), and copies them to <workdir>/bin/NAME/ (default workdir
# ~/.cache/ngnomes-bench, setbench.sh's). Refuses a NAME that exists, and
# a tree that changed while it built. CARGO and CARGO_TARGET_DIR are
# honoured.
set -eu

NAME="${1:-}"
WORK="${2:-${XDG_CACHE_HOME:-$HOME/.cache}/ngnomes-bench}"
[ -n "$NAME" ] || { echo "usage: scripts/pin.sh NAME [workdir]" >&2; exit 2; }
case "$NAME" in .*|*[!A-Za-z0-9._-]*) echo "a pin is named with letters, digits, '.', '_' and '-'" >&2; exit 2 ;; esac
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$WORK/bin/$NAME"
[ ! -e "$DEST" ] || { echo "pin $NAME exists: $DEST" >&2; exit 2; }
CARGO="${CARGO:-cargo}"
TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"

# What the tree holds: its commit, and the hash of `git diff HEAD` when its
# tracked files differ from it. Files git does not track are not part of it:
# a source the build compiles is named by a tracked one, and the binaries'
# own hashes say whether two builds are the same program.
state() {
  python3 -I -c 'import hashlib, json, subprocess, sys
git = lambda *a: subprocess.run(["git", "--no-optional-locks", "-C", sys.argv[1], *a], capture_output=True, check=True).stdout
diff = git("diff", "HEAD", "--binary", "--no-ext-diff", "--no-textconv")
state = {"commit": git("rev-parse", "HEAD").decode().strip(), "dirty": bool(diff)}
if diff:
    state["diff_sha256"] = hashlib.sha256(diff).hexdigest()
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
if state["dirty"]:
    pin["diff_sha256"] = state["diff_sha256"]
pin["time"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
pin["binaries"] = {b: sha(os.path.join(d, b)) for b in sorted(os.listdir(d))}
with open(os.path.join(d, "pin.json"), "w") as fh:
    json.dump(pin, fh, indent=1)
    fh.write("\n")
print("pinned %s at %s%s" % (name, state["commit"][:10], " with changes (%s)" % state["diff_sha256"][:12] if state["dirty"] else ""))' "$TMP" "$NAME" "$after"
mv "$TMP" "$DEST"
echo "NGNOMES_BIN=$DEST/ngnomes NGNOMES_UPSTREAM_CHECK=$DEST/upstream_check NGNOMES_GRADER=$DEST/grade scripts/setbench.sh …"
echo "scripts/stagebench.sh --bin $DEST/ngnomes --check $DEST/upstream_check …"
