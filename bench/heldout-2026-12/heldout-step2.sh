#!/usr/bin/env sh
# Written for: whoever resumes the held-out runs of December 2026.
#
# Step 2 of the pre-registered held-out runs (docs/evaluation.md,
# "Pre-registered: the held-out runs of December 2026", as amended the
# eighth time): capstone's staged repeats on the discovery output of its
# base scan, fuzzing off against fuzzing on, in eight slots taken in the
# order off, on, on, off, off, on, on, off, each a one-repeat stagebench
# run, then compare.py. It runs from the committed files beside it (this
# script, staged_check.py, the two arms' configurations) and refuses a
# repeat while any of them differs from HEAD.
#
#   sh bench/heldout-2026-12/heldout-step2.sh BASE_SCAN_DIR [--yes] [--from SLOT [--again]]
#
# The next slot is the first that has not counted (results/heldout-step2.state);
# --from, if given, must name it.
# --again makes that slot's repeat again under a new label, after a stop
#   the registration names, at most twice a slot; the earlier attempts'
#   files stay. A repeat that ran to a record but was not counted (the
#   driver stopped while it ran, or its record was completed by hand) is
#   taken in when the driver runs again, never made again.
# Without --yes, stagebench refuses a repeat past its cost threshold and
#   says why: read its estimate (the base scan's reproduction cost) first.
#
# Each repeat's output goes to results/heldout-step2-LABEL.log, read only
# once every repeat is scored. This prints the starts and ends, the
# estimate, whether fuzzing was set up, why a repeat was not run, not
# scored or would not be compared, and how a stopped one stopped (counts
# of the ways its clusters were left unfinished), never a result. Before
# each repeat: no other run goes on, the base scan is complete, these
# files and the readers' procedure are committed, both arms read the
# registered settings, the versions and the configuration are the first
# repeat's, the day is no later than 31 December 2026 and step 2 has spent
# less than 1 B fresh tokens. After it: the versions and the configuration
# did not change, the record would be compared, and a fuzzing-on repeat
# did not find fuzzing unavailable. compare.py's output, and every attempt
# of every slot, go to results/heldout-step2-compare.txt.
#
# The NGNOMES_STEP2_* variables are for this script's tests only.
set -u
BASE="${1:?the base scan's directory, <data>/scans/<id>}"
shift
YES=""
FROM=""
AGAIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --yes) YES=--yes; shift ;;
    --from) FROM="${2:-}"; [ $# -ge 2 ] || { echo "== --from takes a slot"; exit 2; }; shift 2 ;;
    --again) AGAIN=1; shift ;;
    *) echo "== unknown option $1"; exit 2 ;;
  esac
done
case "$FROM" in ''|[1-8]) ;; *) echo "== --from takes a slot from 1 to 8"; exit 2 ;; esac
if [ -n "$AGAIN" ] && [ -z "$FROM" ]; then echo "== --again needs --from SLOT"; exit 2; fi

REPO="${NGNOMES_STEP2_REPO:-/home/cam/lab/nGnomes}"
HERE="$REPO/bench/heldout-2026-12"
W="${NGNOMES_STEP2_WORK:-$HOME/.cache/ngnomes-setbench}"
BIN="${NGNOMES_STEP2_BIN:-$W/bin/r19}"
STAGEBENCH="${NGNOMES_STEP2_STAGEBENCH:-sh scripts/stagebench.sh}"
COMPARE="${NGNOMES_STEP2_COMPARE:-python3 -I scripts/compare.py}"
BUSY="${NGNOMES_STEP2_BUSY:-}"
CEILING="${NGNOMES_STEP2_CEILING:-1000000000}"
USER_CONFIG="${NGNOMES_STEP2_USER_CONFIG:-$HOME/.config/ngnomes/config.toml}"
GITCHECK="${NGNOMES_STEP2_GITCHECK:-1}"
LAST_DAY=20261231
MAX_AGAIN=2
R="$W/results"
STATE="$R/heldout-step2.state"
OFF="$HERE/capstone-fuzz-off.toml"
ON="$HERE/capstone-fuzz-on.toml"
CHECK="python3 -I $HERE/staged_check.py"
cd "$REPO" || exit 2
[ -f "$BASE/run.json" ] || { echo "== $BASE is not a scan (no run.json)"; exit 2; }
SCANS="$(cd "$(dirname "$BASE")" && pwd)"
BASE_ID="$(basename "$BASE")"

# One driver at a time, for its whole life.
mkdir -p "$R"
exec 9>>"$STATE.lock"
flock -n 9 || { echo "== another step-2 driver holds $STATE.lock"; exit 6; }

# The base is the one the first start recorded.
recorded="$(sed -n 's/^base //p' "$STATE" 2>/dev/null | head -1)"
if [ -z "$recorded" ]; then
  echo "base $BASE_ID" >> "$STATE"
elif [ "$recorded" != "$BASE_ID" ]; then
  echo "== step 2 was started on base $recorded, not $BASE_ID"
  exit 2
fi

slot_arm() { case "$1" in 1|4|5|8) echo off ;; *) echo on ;; esac; }
slot_n() { case "$1" in 1|2) echo 1 ;; 3|4) echo 2 ;; 5|6) echo 3 ;; *) echo 4 ;; esac; }
first_label() { echo "capstone-fuzz-$(slot_arm "$1")-$(slot_n "$1")"; }
# The label that counted for a slot, if one did.
counted() { sed -n "s/^slot $1 //p" "$STATE" 2>/dev/null | tail -1; }
next_slot() { s=1; while [ "$s" -le 8 ] && [ -n "$(counted "$s")" ]; do s=$((s + 1)); done; echo "$s"; }
# Each label a slot was attempted under (its log exists), in order.
attempts() {
  l="$(first_label "$1")"
  [ -e "$R/heldout-step2-$l.log" ] && echo "$l"
  k=1
  while [ -e "$R/heldout-step2-$l-again-$k.log" ]; do echo "$l-again-$k"; k=$((k + 1)); done
}
# Whether stagebench began making the label's clone (it says so first).
began() { grep -q "^== $1, repeat 1 of 1: scan " "$R/heldout-step2-$1.log" 2>/dev/null; }
versions() {
  c="$(claude --version 2>/dev/null | head -1)"
  d="$(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  [ -n "$c" ] && [ -n "$d" ] || return 1
  echo "claude=$c docker=$d"
}

checks() {
  # shellcheck disable=SC2086
  if ! out="$($CHECK busy $BUSY)"; then
    echo "== another run is going: no staged repeat starts"
    echo "$out"
    return 6
  fi
  status="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1] + "/run.json")).get("status"))' "$BASE" 2>/dev/null)"
  if [ "$status" != Completed ]; then
    echo "== the base scan reads ${status:-nothing}, not Completed: no staged repeat starts"
    return 6
  fi
  if python3 -I -c '
import json, sys
stages = json.load(open(sys.argv[1] + "/run.json")).get("stages") or []
d = [s for s in stages if s.get("stage") == "discovery"]
sys.exit(0 if d and any(w in (d[-1].get("summary") or "") for w in ("failed on the model", "MODEL PASSES STOPPED")) else 1)' "$BASE"; then
    echo "== note: the base scan's discovery was cut short by the model; it is kept and reported, as registered"
  fi
  if [ "$GITCHECK" = 1 ]; then
    if ! git diff --quiet HEAD -- bench/heldout-2026-12 || [ -n "$(git ls-files --others --exclude-standard -- bench/heldout-2026-12)" ]; then
      echo "== bench/heldout-2026-12 differs from HEAD: commit it before a repeat"
      return 6
    fi
    if ! git cat-file -e HEAD:bench/heldout-2026-12/readers.py 2>/dev/null; then
      echo "== the readers' procedure is not committed as code (bench/heldout-2026-12/readers.py): no staged repeat starts"
      return 6
    fi
  fi
  if ! $CHECK settings "$BIN/ngnomes" "$OFF" "$ON"; then
    echo "== the arms do not read the registered settings: no staged repeat starts"
    return 6
  fi
  NOW_VERSIONS="$(versions)" || { echo "== the claude CLI's or Docker's version could not be read: no staged repeat starts"; return 6; }
  NOW_CONFIG="$($CHECK digest "$BIN/ngnomes" "$OFF" "$ON" "$USER_CONFIG")" || { echo "== the configuration could not be read: no staged repeat starts"; return 6; }
  first_versions="$(sed -n 's/^versions //p' "$STATE" 2>/dev/null | head -1)"
  first_config="$(sed -n 's/^config //p' "$STATE" 2>/dev/null | head -1)"
  if [ -n "$first_versions" ] && [ "$first_versions" != "$NOW_VERSIONS" ]; then
    echo "== the versions are not the first repeat's ($first_versions; now $NOW_VERSIONS): put them back"
    return 6
  fi
  if [ -n "$first_config" ] && [ "$first_config" != "$NOW_CONFIG" ]; then
    echo "== the configuration is not the first repeat's ($first_config; now $NOW_CONFIG): put it back"
    return 6
  fi
  today="${NGNOMES_STEP2_TODAY:-$(date +%Y%m%d)}"
  case "$today" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;; *) echo "== the day could not be read"; return 6 ;; esac
  if [ "$today" -gt "$LAST_DAY" ]; then
    echo "== past 31 December 2026: no repeat starts; step 2 is reported incomplete"
    return 8
  fi
  spent="$($CHECK spend "$SCANS" "$BASE_ID")" || { echo "== step 2's spend could not be read"; return 6; }
  if [ "$spent" -ge "$CEILING" ]; then
    echo "== step 2's repeats have spent past $CEILING fresh tokens: no repeat starts; step 2 is reported incomplete"
    return 8
  fi
  return 0
}

# What must hold of a repeat that ran to a record before it counts; its
# exit is the driver's. Writes the slot's line when it holds.
take_in() {  # $1 = slot, $2 = label
  if ! $CHECK record "$R" "$2"; then
    echo "== $2's record would not be compared: complete it by hand on its stored scan as the registration says (the check its manifest names, scored again with --checked, annotated), then run this driver again, which takes it in"
    return 10
  fi
  if [ "$(slot_arm "$1")" = on ]; then
    $CHECK fuzzing "$SCANS" "$BASE_ID" "$2"
    f=$?
    case "$f" in
      0|5) ;;
      3)
        echo "fuzzless $1 $2" >> "$STATE"
        echo "== fuzzing was unavailable in $2: an outage's is made again (--from $1 --again); a project that does not build for fuzzing ends step 2 as not made"
        return 7
        ;;
      *) echo "== the fuzzing check could not read $2"; return 7 ;;
    esac
  fi
  if [ -z "$(sed -n 's/^versions //p' "$STATE" | head -1)" ] && [ -n "${HELD_VERSIONS:-}" ]; then
    echo "versions $HELD_VERSIONS" >> "$STATE"
    echo "config $HELD_CONFIG" >> "$STATE"
  fi
  echo "slot $1 $2" >> "$STATE"
  return 0
}

NEXT="$(next_slot)"
if [ -n "$FROM" ] && [ "$FROM" != "$NEXT" ]; then
  echo "== the next slot is $NEXT, not $FROM"
  exit 2
fi
slot="$NEXT"
while [ "$slot" -le 8 ]; do
  arm="$(slot_arm "$slot")"
  last="$(attempts "$slot" | tail -1)"
  if [ -n "$AGAIN" ] && [ "$slot" = "$FROM" ]; then
    n="$(attempts "$slot" | wc -l | tr -d ' ')"
    if [ "$n" -eq 0 ]; then echo "== slot $slot has no attempt to make again"; exit 2; fi
    # A repeat that ran to a record is made again only when fuzzing was
    # unavailable in it or its record cannot be made one that is compared.
    if [ -f "$R/$last-1.json" ] && ! grep -q "^fuzzless $slot $last\$" "$STATE" && $CHECK record "$R" "$last" > /dev/null; then
      echo "== $last ran to a record that would be compared: run the driver without --again, which takes it in"
      exit 2
    fi
    if [ "$n" -gt "$MAX_AGAIN" ]; then echo "== slot $slot was made $n times: step 2 is reported incomplete"; exit 8; fi
    label="$(first_label "$slot")-again-$n"
  else
    label="${last:-$(first_label "$slot")}"
  fi
  log="$R/heldout-step2-$label.log"
  if [ -e "$log" ]; then
    if [ -f "$R/$label-1.json" ]; then
      echo "== slot $slot, $label ran to a record before: taken in, not made again"
      take_in "$slot" "$label" || exit $?
      slot=$((slot + 1))
      AGAIN=""
      continue
    elif began "$label"; then
      echo "== $label was attempted and has no record: if its stop is one the registration names, make it again with --from $slot --again"
      exit 2
    else
      # An attempt stagebench refused before it began: not an attempt.
      mv "$log" "$log.refused-$(date +%Y%m%dT%H%M%S)"
    fi
  fi
  checks
  rc=$?
  [ "$rc" -eq 0 ] || exit "$rc"
  HELD_VERSIONS="$NOW_VERSIONS"
  HELD_CONFIG="$NOW_CONFIG"
  echo "== slot $slot, $label, starts $(date -Is)"
  # shellcheck disable=SC2086
  $STAGEBENCH --base "$BASE" --set capstone-0055d669ed --file bench/sets-capstone.json \
    --bin "$BIN/ngnomes" --check "$BIN/upstream_check" --config "$HERE/capstone-fuzz-$arm.toml" \
    --repeats 1 --label "$label" $YES "$W" > "$log" 2>&1 < /dev/null
  rc=$?
  # How the repeat went, never its scores: the estimate, warnings,
  # refusals, and why a repeat was not run, not scored or not observed.
  grep -E "^(cost|this run:|warning:|note:|stagebench:|no repeat of |$label-1: |measurement code:|refusing |Traceback|[A-Za-z]*Error: )" "$log" | cut -c1-400
  echo "== slot $slot, $label, ended $(date -Is), exit $rc"
  if [ "$rc" -ne 0 ]; then
    if began "$label"; then $CHECK stopped "$SCANS" "$BASE_ID" "$label"; fi
    echo "== stopping: a stop the registration names is made again with --from $slot --again (at most $MAX_AGAIN times a slot); any other ends step 2 as incomplete. The log waits until every repeat is scored."
    exit "$rc"
  fi
  now_v="$(versions)"
  now_c="$($CHECK digest "$BIN/ngnomes" "$OFF" "$ON" "$USER_CONFIG")"
  if [ "$now_v" != "$HELD_VERSIONS" ] || [ "$now_c" != "$HELD_CONFIG" ]; then
    echo "== the versions or the configuration changed during $label: a stop that measures nothing; put them back and make it again with --from $slot --again"
    exit 6
  fi
  take_in "$slot" "$label" || exit $?
  slot=$((slot + 1))
  AGAIN=""
done

echo "== the eight repeats counted $(date -Is); comparing"
A=""
B=""
for s in 1 2 3 4 5 6 7 8; do
  l="$(counted "$s")"
  if [ "$(slot_arm "$s")" = off ]; then A="$A $R/$l-1.json"; else B="$B $R/$l-1.json"; fi
done
OUT="$R/heldout-step2-compare.txt"
# shellcheck disable=SC2086
$COMPARE --factor config.reproduction.fuzz.enabled $A -- $B > "$OUT" 2>&1
crc=$?
{
  echo
  echo "== every attempt of every slot"
  for s in 1 2 3 4 5 6 7 8; do
    for a in $(attempts "$s"); do
      if [ "$a" = "$(counted "$s")" ]; then how=counted
      elif grep -q "^fuzzless $s $a\$" "$STATE"; then how="fuzzing unavailable"
      else how="stopped, or its record would not be compared"; fi
      echo "slot $s ($(slot_arm "$s")) $a: $how"
    done
  done
} >> "$OUT"
echo "== compare.py exited $crc at $(date -Is); its output and every attempt: $OUT"
