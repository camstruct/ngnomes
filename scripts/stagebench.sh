#!/usr/bin/env sh
# Staged bench: reproduction (and patching) measured again and again on one
# scan's discovery output.
#
# A reproduction run of one set costs tens of millions of tokens and many
# hours, and two runs of the same binary on the same input differ, since a
# model samples. Measured inside a whole scan, a change to Layer 4 is also
# measured against whatever discovery happened to find that time. This
# bench takes a completed scan's discovery output as it stands (the base)
# and runs reproduction on it N times, one run after another, each in a
# scan of its own: so two arms (two binaries, two models, two
# configurations) see the same candidates, and the spread of each arm's
# repeats says how large a difference must be before it means anything.
# scripts/compare.py reads the records it writes.
#
# Usage:
#   scripts/stagebench.sh --base SCAN_DIR --set ID [--file SETS.json] --bin BIN --check UPSTREAM_CHECK
#                         --config CFG [--repeats N] [--label TEXT] [--seed credited|at-fix]
#                         [--with-patch] [--replace] [--yes] [--unreviewed] [workdir]
#
#   --base      a stored scan whose discovery succeeded, <data>/scans/<id>:
#               the repeats are scans in the same data directory, and share
#               its build profile, its sanitizer images and the patch
#               layer's caches with the base and with each other, so no
#               repeat starts while the base or another clone of it is
#               being run. The base is only read; its tree (its run.json's
#               scope root) must be at the set's commit with nothing
#               changed. Each repeat is resumed with the paths the base's
#               discovery was given (stagebench.py says how they are read)
#   --set, --file   the scan set the base is a scan of (default file
#               bench/sets.json)
#   --bin, --check  the scanner and the upstream_check example to use:
#               pinned copies (scripts/pin.sh), so that a run that takes
#               hours does not depend on what the tree looks like later.
#               The check decides `silenced`: give every arm of a
#               comparison the same one, unless the check is what is
#               compared (compare.py treats it as measurement code). It is
#               held to the review as the scripts are: a check whose pin
#               names a commit with other measured code than the review's,
#               or one with no pin, is not as reviewed
#   --config    the configuration of the runs. Its data directory is made
#               the base's, and reproduction is limited to the seed's
#               functions (`reproduction.only_functions`, written into its
#               own [reproduction] table when it has one)
#   --repeats   how many runs (default 4: against an arm of as many, the
#               fewest that can show a difference at compare.py's level;
#               one shows nothing about spread)
#   --label     names the run's files and, with the base's id and the
#               repeat, the id of each repeat's scan (default: the time)
#   --seed      the functions reproduction covers, read from the
#               scoreboard of the base's discovery output: `credited`
#               (default) those the scoreboard can credit, as setbench.sh
#               limits a scan (the functions the set's fixes change and
#               those of the points upheld at a fix); `at-fix` only the
#               functions of the points the base upheld at a known fix
#   --with-patch    run the patch layer as well
#   --replace   make the repeats of a label that was run before again;
#               nothing of the earlier run is touched before the gate lets
#               the run start
#   --yes       run when the estimated cost is past the threshold
#               (NGNOMES_STAGE_CONFIRM_TOKENS, default 5 M tokens for the
#               whole run) or cannot be estimated, or when the scan's token
#               cap (pipeline.max_tokens_per_scan, counted from the base's
#               discovery on) would likely stop a repeat
#   --unreviewed  runs on measurement code changed since its review
#               (bench/measured.json, scripts/measured.py: the scripts, the
#               check given and the sets file read), and the run's output
#               says so. Without it such a run is refused once the plan is
#               made, before the first repeat. A run reads that
#               code as it started on it: each repeat, upstream check and
#               score checks it again, and one that would read it changed
#               is refused unless the run started with --unreviewed. What
#               the guard said is kept as <label>.measured beside the
#               run's records and printed again under the scoreboard
#
# Per repeat: a clone of the base as it stood when discovery ended
# (scripts/stagebench.py says what it holds), a manifest of what the run is
# made of (scripts/manifest.py make), the run (`BIN TREE --resume CLONE
# --only reproduction [--only patch] [--targeted PATH]…`), then, when it
# completed and tried every cluster it was to do to the end, the upstream
# check (casegen.py fixed and UPSTREAM_CHECK, as setbench.sh runs them;
# with no matched reproducer it runs nothing and says so), the scoreboard
# with what the check found (setscore.py --checked) and the run's record of
# its gate (--gate), whose verdict the record carries, what the staged
# layers spent, the run report where scripts/runreport.py exists, and what
# the run used (manifest.py observe). A repeat that left a cluster untried, cut
# short by the model or stopped by the scan's token budget is not scored.
# The repeat, its check and its score each read the code that decides a
# score, and each is made only while that code is as the run started on it
# (measured.py since), or with --unreviewed.
# Before the first repeat it prints the cost, estimated from the base's own
# reproduction records, and asks for --yes past the threshold or where the
# scan's token cap would likely stop a repeat; then the code that decides a
# score is held to its review (scripts/measured.py gate), and the run stops
# unless the review holds or --unreviewed is given.
# Needs:  git, python3 (3.11 or later), Docker and a provider login for the
#         runs.
# Output: <workdir>/results/<label>-<i>.json (scored record), beside it
#         .manifest.json, .log and, with runreport.py, .report.txt;
#         <label>.measured, what the guard said. At the end, the scoreboard
#         of every scored repeat (whose tokens count the base's discovery
#         once in each), what the staged layers alone spent in each, the
#         records to hand to compare.py, and whether the code that scored
#         them was as reviewed and as the run started on it.
set -eu

BASE=""; SET=""; FILE=""; BIN=""; CHECK=""; CFG=""; REPEATS=4; LABEL=""; SEED=credited; PATCH=""; REPLACE=""; YES=""; UNREVIEWED=""
WORK="${XDG_CACHE_HOME:-$HOME/.cache}/ngnomes-bench"
while [ $# -gt 0 ]; do
  case "$1" in
    --base) BASE="$2"; shift 2 ;;
    --set) SET="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --bin) BIN="$2"; shift 2 ;;
    --check) CHECK="$2"; shift 2 ;;
    --config) CFG="$2"; shift 2 ;;
    --repeats) REPEATS="$2"; shift 2 ;;
    --label) LABEL="$2"; shift 2 ;;
    --seed) SEED="$2"; shift 2 ;;
    --with-patch) PATCH=1; shift ;;
    --replace) REPLACE=1; shift ;;
    --yes) YES=1; shift ;;
    --unreviewed) UNREVIEWED=1; shift ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) WORK="$1"; shift ;;
  esac
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FILE="${FILE:-$ROOT/bench/sets.json}"
if [ -z "$BASE" ] || [ -z "$SET" ] || [ -z "$BIN" ] || [ -z "$CHECK" ] || [ -z "$CFG" ]; then
  echo "usage: scripts/stagebench.sh --base SCAN_DIR --set ID [--file SETS.json] --bin BIN --check UPSTREAM_CHECK --config CFG [--repeats N] [--label TEXT] [--seed credited|at-fix] [--with-patch] [--replace] [--yes] [--unreviewed] [workdir]" >&2
  exit 2
fi
case "$REPEATS" in ''|*[!0-9]*) echo "--repeats takes a number" >&2; exit 2 ;; esac
LABEL="${LABEL:-$(date +%Y%m%d-%H%M%S)-stage}"
mkdir -p "$WORK/src" "$WORK/results"
PY="$ROOT/scripts/stagebench.py"

# $1 = field: one field of the set, a list joined with spaces.
set_field() {
  python3 -I -c 'import json, sys
s = next((s for s in json.load(open(sys.argv[1]))["sets"] if s["id"] == sys.argv[2]), None)
if s is None:
    sys.exit("no set %s in %s" % (sys.argv[2], sys.argv[1]))
v = s[sys.argv[3]]
print(" ".join(v) if isinstance(v, list) else v)' "$FILE" "$SET" "$1"
}
project="$(set_field project)"
[ -d "$WORK/src/$project/.git" ] || git clone -q "$(set_field repo)" "$WORK/src/$project"

PLAN="$WORK/results/$LABEL.plan.json"
PENDING="$WORK/results/.$LABEL.plan.json.pending"
MEASURED="$WORK/results/$LABEL.measured"
# Checks everything, prints the estimated cost and writes a pending plan;
# refuses (exit 2) past the threshold without --yes.
# shellcheck disable=SC2086
python3 -I "$PY" plan --base "$BASE" --set "$SET" --file "$FILE" --bin "$BIN" --config "$CFG" --repeats "$REPEATS" --label "$LABEL" \
  --seed "$SEED" ${PATCH:+--with-patch} ${REPLACE:+--replace} ${YES:+--yes} --work "$WORK" --out "$PENDING"
# The code that decides a score is reviewed before a run is paid for: the
# run starts on it as reviewed, or with --unreviewed, and says which, before
# the first repeat. That code includes the upstream check given and the sets
# file read. The gate's record is written aside, and only once it lets the
# run start is the plan made the run's (its configuration moved into place,
# an earlier run's repeats beyond these removed) and the record put in the
# place of that run's: a refused run leaves an earlier run of the label as
# it was.
if ! python3 -I "$ROOT/scripts/measured.py" gate ${UNREVIEWED:+--unreviewed} --record "$MEASURED.pending" --check "$CHECK" --also "$FILE"; then
  python3 -I "$PY" discard "$PENDING"; rm -f "$MEASURED.pending"
  exit 2
fi
mv "$MEASURED.pending" "$MEASURED"
python3 -I "$PY" commit "$PENDING" "$PLAN"
# $1 = a step of the run that reads the code which decides a score: refused
# when that code changed since the gate let the run start, unless the run
# started with --unreviewed. Either way the run's record of the gate says
# so, and it is printed under the scoreboard.
unchanged() {
  python3 -I "$ROOT/scripts/measured.py" since "$MEASURED" --before "$1"
}
# $@ = paths: values of the plan, one a line, then a line `.`, which the
# reader checks: a value may be empty, and a last empty line would be lost.
fields() {
  python3 -I "$PY" field "$PLAN" "$@"
}
{ IFS= read -r TREE; IFS= read -r RUNCFG; IFS= read -r SRC; IFS= read -r TARGETS_JSON; IFS= read -r END; } <<EOF
$(fields tree runcfg src targets_option)
EOF
[ "$END" = . ] || { echo "stagebench: the plan $PLAN could not be read" >&2; exit 2; }
# The paths the scan is resumed as targeted at, each an argument of its own:
# each line `+PATH`, then `.`.
set --; END=""
while IFS= read -r t; do
  case "$t" in +*) set -- "$@" --targeted "${t#+}" ;; .) END=. ;; esac
done <<EOF
$(python3 -I "$PY" lines "$PLAN" targets)
EOF
[ "$END" = . ] || { echo "stagebench: the plan $PLAN could not be read" >&2; exit 2; }
LAYERS="--only reproduction${PATCH:+ --only patch}"
FIXES="$WORK/results/$LABEL.fixes.json"
rm -f "$FIXES"
# The set's fixes as file contents, for the upstream check: written once, when a repeat first needs them.
fixes() {
  [ -s "$FIXES" ] || python3 -I "$ROOT/scripts/casegen.py" fixed "$FILE" "$SET" "$WORK/src" "$FIXES"
}

i=1
while [ "$i" -le "$REPEATS" ]; do
  { IFS= read -r id; IFS= read -r dir; IFS= read -r rec; IFS= read -r man; IFS= read -r log; IFS= read -r checked; IFS= read -r report; IFS= read -r END; } <<EOF
$(fields "repeats.$i.id" "repeats.$i.dir" "repeats.$i.record" "repeats.$i.manifest" "repeats.$i.log" "repeats.$i.checked" "repeats.$i.report")
EOF
  [ "$END" = . ] || { echo "stagebench: the plan $PLAN could not be read" >&2; exit 2; }
  rm -f "$rec" "$man" "$checked" "$report"
  # A repeat is made by the measured code (its clone, its manifest), hours into a run.
  if ! unchanged "repeat $i of $LABEL"; then
    echo "$LABEL-$i: not run" >&2
    i=$((i + 1)); continue
  fi
  python3 -I "$PY" clone "$PLAN" "$i"
  echo "== $LABEL, repeat $i of $REPEATS: scan $id"
  # A result whose making is not recorded cannot be compared: no manifest, no run.
  if ! python3 -I "$ROOT/scripts/manifest.py" make --out "$man" --bin "$BIN" --check "$CHECK" --config "$RUNCFG" --tree "$TREE" \
      --set "$FILE" "$SET" --base "$BASE" --label "$LABEL-$i" --option "layers=reproduction${PATCH:+,patch}" --option "targets=$TARGETS_JSON"; then
    echo "$LABEL-$i: not run, its manifest could not be made" >&2
    i=$((i + 1)); continue
  fi
  # shellcheck disable=SC2086
  "$BIN" "$TREE" --resume "$id" $LAYERS --config "$RUNCFG" --operator bench "$@" >"$log" 2>&1 </dev/null || true
  how="$(python3 -I "$PY" ran "$PLAN" "$i")"
  if [ "$how" = Completed ]; then
    # Every completed repeat is checked, so each counts a defect as found the same way.
    if ! unchanged "the upstream check of $LABEL-$i"; then
      echo "$LABEL-$i: not checked against the upstream fixes" >&2
    elif fixes >>"$log" 2>&1; then
      "$CHECK" "$TREE" "$id" "$FIXES" "$checked" "$RUNCFG" </dev/null >>"$log" 2>&1 || echo "$LABEL-$i: the upstream fixes could not be put against the reproducers; see $log" >&2
    else
      echo "$LABEL-$i: the set's fixes could not be read; see $log" >&2
    fi
    have=""; [ ! -f "$checked" ] || have=1
    if ! unchanged "scoring $LABEL-$i"; then
      echo "$LABEL-$i: not scored; its scan is $dir, for setscore.py" >&2
    elif ! { python3 -I "$ROOT/scripts/setscore.py" "$FILE" "$SET" "$dir" "$SRC" --json "$rec" ${have:+--checked "$checked"} --gate "$MEASURED" \
             && python3 -I "$PY" annotate "$PLAN" "$i"; }; then
      rm -f "$rec"; echo "$LABEL-$i: not scored, the scoreboard could not be made" >&2
    fi
    if [ -f "$ROOT/scripts/runreport.py" ]; then
      python3 -I "$ROOT/scripts/runreport.py" "$dir" >"$report" 2>&1 || echo "$LABEL-$i: the run report failed; see $report" >&2
    fi
  else
    echo "$LABEL-$i: not scored, the run ended $how; see $log" >&2
  fi
  # After the scoring: the measurement code is digested again, as it scored the record.
  python3 -I "$ROOT/scripts/manifest.py" observe --scan "$dir" "$man" || echo "$LABEL-$i: what the run used could not be read" >&2
  i=$((i + 1))
done

# The records this run scored, each an argument of its own.
set --; END=""
while IFS= read -r r; do
  case "$r" in +*) set -- "$@" "${r#+}" ;; .) END=. ;; esac
done <<EOF
$(python3 -I "$PY" records "$PLAN")
EOF
[ "$END" = . ] || { echo "stagebench: the records of $PLAN could not be listed" >&2; exit 2; }
[ $# -gt 0 ] || { echo "no repeat of $LABEL was scored" >&2; exit 1; }
echo
echo "== $LABEL: all repeats"
python3 -I "$ROOT/scripts/setscore.py" --summary --gate "$MEASURED" "$@"
python3 -I "$PY" summary "$PLAN"
echo "records: $*"
# The repeats made and not scored: runs of the arm all the same, which compare.py counts.
python3 -I "$PY" unscored "$PLAN"
echo "compare with: scripts/compare.py [--factor PATH]… OTHER-1.json … -- $*"
# Said again beside the scoreboard: whether the code that decided it was as
# reviewed, and as the run started on it until its end.
python3 -I "$ROOT/scripts/measured.py" said "$MEASURED"
