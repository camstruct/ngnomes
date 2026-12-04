#!/usr/bin/env sh
# Written for: whoever resumes the held-out runs of December 2026.
#
# Step 2 of the pre-registered held-out runs (docs/evaluation.md,
# "Pre-registered: the held-out runs of December 2026", as amended in
# 5bf05bc): capstone's staged repeats on the discovery output of its base
# scan, fuzzing off against fuzzing on, the arms taken in turn (off, then
# on, four times over), each a one-repeat stagebench run, then compare.py.
# The arms' configurations are ../stage/capstone-fuzz-{off,on}.toml, which
# differ only in reproduction.fuzz.enabled; do not change them meanwhile.
# Before the first repeat the cap on clusters is lifted in the user's
# configuration, which both arms read (the seventh amendment:
# staged_clusters.py; capstone's base scan kept it). Run again, the
# script finds it lifted and changes nothing.
#
#   sh heldout-step2.sh BASE_SCAN_DIR [--yes]
#
# Without --yes a repeat whose estimated cost is past stagebench's
# threshold is refused (and printed): read the estimate first.
set -u
BASE="${1:?the base scan's directory, <data>/scans/<id>}"
YES="${2:-}"
REPO=/home/cam/lab/nGnomes
W="$HOME/.cache/ngnomes-setbench"
BIN="$W/bin/r19"
H="$W/handover"
CONF="$HOME/.config/ngnomes/config.toml"
cd "$REPO" || exit 2

# Capstone's base run must be over, its scoring too: its manifest hashes
# the user's configuration again once the run is scored, and the change
# below must not fall inside it, nor inside another run.
busy="$(for f in /proc/[0-9]*/cmdline; do tr '\0' ' ' < "$f" 2>/dev/null; echo; done \
  | grep -E 'scripts/setbench\.sh|scripts/stagebench\.(sh|py)|heldout-step1b?\.sh' | grep -v grep)"
if [ -n "$busy" ]; then
  echo "== a setbench, stagebench or step 1 run is still going: no staged run starts"
  echo "$busy" | cut -c1-200
  exit 6
fi
status="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1] + "/run.json")).get("status"))' "$BASE" 2>/dev/null)"
if [ "$status" != Completed ]; then
  echo "== the base scan reads ${status:-nothing}, not Completed: no staged run starts"
  exit 6
fi

python3 -I "$H/staged_clusters.py" "$CONF" "$H/config.toml.before-staged" "$BIN/ngnomes" \
  "$W/stage/capstone-fuzz-off.toml" "$W/stage/capstone-fuzz-on.toml"
rc=$?
case "$rc" in
  10) echo "== reproduction.max_clusters lifted in $CONF for the staged runs (the old file: $H/config.toml.before-staged)" ;;
  11) echo "== reproduction.max_clusters was lifted already" ;;
  *) echo "== the cap on clusters could not be lifted (exit $rc): no staged run starts"; exit 5 ;;
esac
for i in 1 2 3 4; do
  for arm in off on; do
    echo "== capstone-fuzz-$arm-$i starts $(date -Is)"
    sh scripts/stagebench.sh --base "$BASE" --set capstone-0055d669ed --file bench/sets-capstone.json \
      --bin "$BIN/ngnomes" --check "$BIN/upstream_check" --config "$W/stage/capstone-fuzz-$arm.toml" \
      --repeats 1 --label "capstone-fuzz-$arm-$i" $YES "$W"
    rc=$?
    echo "== capstone-fuzz-$arm-$i stagebench exited $rc at $(date -Is)"
    if [ "$rc" -ne 0 ]; then
      echo "== stopping: a refused or failed staged run is read by a person before the next"
      exit "$rc"
    fi
  done
done
echo "== the eight repeats done $(date -Is); comparing"
python3 -I scripts/compare.py --factor config.reproduction.fuzz.enabled \
  "$W"/results/capstone-fuzz-off-?-1.json -- "$W"/results/capstone-fuzz-on-?-1.json
echo "== compare.py exited $? at $(date -Is)"
