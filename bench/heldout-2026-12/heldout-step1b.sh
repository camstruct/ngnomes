#!/usr/bin/env sh
# Written for: whoever resumes the held-out runs of December 2026.
#
# The second half of step 1, in place of heldout-step1.sh's, which was
# stopped on 3 December while krb5's setbench ran on (that setbench was
# left running): wait for krb5's setbench to end, apply by code the rule
# of the pre-registration's third amendment (docs/evaluation.md,
# "Capstone's discovery limits": capstone_limits.py), then run capstone's
# set to reproduction as heldout-step1.sh would have.
#
#   setsid nohup sh heldout-step1b.sh KRB5_SETBENCH_PID STAMP > LOG 2>&1 < /dev/null &
#
# STAMP is the file heldout-step1.sh made before krb5's run: a scored
# record counts only when it is newer.
set -u
PID="${1:?the pid of krb5's setbench.sh}"
STAMP="${2:?the stamp heldout-step1.sh made}"
REPO=/home/cam/lab/nGnomes
W="$HOME/.cache/ngnomes-setbench"
BIN="$W/bin/r19"
H="$W/handover"
CONF="$HOME/.config/ngnomes/config.toml"
KRB5_RUN="$W/data/scans/74cc5a55-73d9-412f-ae30-c1f910c94866/run.json"
export NGNOMES_PROVIDER=claude-code
export NGNOMES_BIN="$BIN/ngnomes" NGNOMES_UPSTREAM_CHECK="$BIN/upstream_check" NGNOMES_GRADER="$BIN/grade"
cd "$REPO" || exit 2
[ -f "$STAMP" ] || { echo "== no stamp at $STAMP"; exit 2; }

# The pid is krb5's setbench only while its command line says so: a pid
# the kernel hands out again later is not waited for.
krb5_running() {
  [ -r "/proc/$PID/cmdline" ] && tr '\0' ' ' < "/proc/$PID/cmdline" 2>/dev/null | grep -q 'setbench.sh --sets krb5-964fca1305 '
}
krb5_running || { echo "== pid $PID is not krb5's setbench at $(date -Is): nothing to wait for"; exit 2; }
echo "== waiting for krb5's setbench (pid $PID) from $(date -Is)"
while krb5_running; do sleep 60; done
echo "== krb5's setbench ended by $(date -Is)"

scored="$(find "$W/results" -maxdepth 1 -name '*-sets-krb5-964fca1305.json' -newer "$STAMP" | head -1)"
if [ -z "$scored" ]; then
  echo "== krb5-964fca1305 has no scored record: capstone does not start (read heldout-step1's log)"
  exit 3
fi
echo "== krb5-964fca1305 scored: $scored"

python3 -I "$H/capstone_limits.py" "$scored" "$KRB5_RUN" "$CONF" "$H/config.toml.before-capstone" "$BIN/ngnomes"
rc=$?
case "$rc" in
  0) echo "== capstone's discovery runs under the registered limits" ;;
  10) echo "== capstone's discovery limits raised in $CONF (the old file: $H/config.toml.before-capstone)" ;;
  *) echo "== the rule could not be applied (exit $rc): capstone does not start"; exit 5 ;;
esac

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
