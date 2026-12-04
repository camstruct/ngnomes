#!/usr/bin/env sh
# Written for: whoever resumes the held-out runs of December 2026.
#
# Step 1 of the pre-registered held-out runs (docs/evaluation.md,
# "Pre-registered: the held-out runs of December 2026", commit a19df9a):
# krb5's set to reproduction, then capstone's set to reproduction, one at
# a time, with the r19 binaries. Capstone starts only once krb5's scan was
# scored: a krb5 run that stopped without a score is left for a person to
# read (an outage, a Docker failure or a hold is resumed, never re-run for
# what it showed).
#
#   setsid nohup sh heldout-step1.sh > LOG 2>&1 < /dev/null &
set -u
REPO=/home/cam/lab/nGnomes
W="$HOME/.cache/ngnomes-setbench"
BIN="$W/bin/r19"
export NGNOMES_PROVIDER=claude-code
export NGNOMES_BIN="$BIN/ngnomes" NGNOMES_UPSTREAM_CHECK="$BIN/upstream_check" NGNOMES_GRADER="$BIN/grade"
cd "$REPO"
STAMP="$(mktemp "$W/results/.heldout-step1.XXXXXX")"

echo "== krb5-964fca1305 starts $(date -Is) at $(git -C "$REPO" rev-parse --short HEAD)"
sh scripts/setbench.sh --sets krb5-964fca1305 --until reproduction --cutoff 2026-06-30 "$W"
echo "== krb5-964fca1305 setbench exited $? at $(date -Is)"
scored="$(find "$W/results" -maxdepth 1 -name '*-sets-krb5-964fca1305.json' -newer "$STAMP" | head -1)"
if [ -z "$scored" ]; then
  echo "== krb5-964fca1305 has no scored record: capstone does not start (read the setbench log above)"
  rm -f "$STAMP"
  exit 3
fi
echo "== krb5-964fca1305 scored: $scored"

echo "== capstone-0055d669ed starts $(date -Is)"
sh scripts/setbench.sh --file bench/sets-capstone.json --sets capstone-0055d669ed --until reproduction --cutoff 2026-06-30 "$W"
echo "== capstone-0055d669ed setbench exited $? at $(date -Is)"
scored="$(find "$W/results" -maxdepth 1 -name '*-sets-capstone-0055d669ed.json' -newer "$STAMP" | head -1)"
rm -f "$STAMP"
if [ -z "$scored" ]; then
  echo "== capstone-0055d669ed has no scored record (read the setbench log above)"
  exit 4
fi
echo "== capstone-0055d669ed scored: $scored"
echo "== step 1 done $(date -Is)"
