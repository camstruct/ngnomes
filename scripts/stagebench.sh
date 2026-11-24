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
#                         [--with-patch] [--replace] [--yes] [workdir]
#
#   --base      a stored scan whose discovery succeeded, <data>/scans/<id>:
#               the repeats are scans in the same data directory, which
#               holds the build profile and the sanitizer images they use.
#               It is only read; its tree (its run.json's scope root) must
#               be at the set's commit with nothing changed
#   --set, --file   the scan set the base is a scan of (default file
#               bench/sets.json)
#   --bin, --check  the scanner and the upstream_check example to use:
#               pinned copies (scripts/pin.sh), so that a run that takes
#               hours does not depend on what the tree looks like later
#   --config    the configuration of the runs. Its data directory is made
#               the base's, and reproduction is limited to the seed's
#               functions (`reproduction.only_functions`, written into its
#               own [reproduction] table when it has one)
#   --repeats   how many runs (default 3). One shows nothing about spread
#   --label     names the run's files and, with the base's id and the
#               repeat, the id of each repeat's scan (default: the time)
#   --seed      the functions reproduction covers, read from the
#               scoreboard of the base's discovery output: `credited`
#               (default) those the scoreboard can credit, as setbench.sh
#               limits a scan (the functions the set's fixes change and
#               those of the points upheld at a fix); `at-fix` only the
#               functions of the points the base upheld at a known fix
#   --with-patch    run the patch layer as well
#   --replace   make the repeats of a label that was run before again
#   --yes       run when the estimated cost is past the threshold
#               (NGNOMES_STAGE_CONFIRM_TOKENS, default 5 M tokens for the
#               whole run) or cannot be estimated
#
# Per repeat: a clone of the base as it stood when discovery ended
# (scripts/stagebench.py says what it holds), a manifest of what the run is
# made of (scripts/manifest.py make), the run (`BIN TREE --resume CLONE
# --only reproduction [--only patch]`), then, when it completed, the
# upstream check (casegen.py fixed and UPSTREAM_CHECK, as setbench.sh runs
# them; with no matched reproducer it runs nothing and says so), the
# scoreboard with what the check found (setscore.py --checked), what the
# staged layers spent, the run report where scripts/runreport.py exists,
# and what the run used (manifest.py observe).
# Before the first repeat it prints the cost, estimated from the base's own
# reproduction records, and asks for --yes past the threshold.
# Needs:  git, python3 (3.11 or later), Docker and a provider login for the
#         runs.
# Output: <workdir>/results/<label>-<i>.json (scored record), beside it
#         .manifest.json, .log and, with runreport.py, .report.txt.
set -eu

BASE=""; SET=""; FILE=""; BIN=""; CHECK=""; CFG=""; REPEATS=3; LABEL=""; SEED=credited; PATCH=""; REPLACE=""; YES=""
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
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) WORK="$1"; shift ;;
  esac
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FILE="${FILE:-$ROOT/bench/sets.json}"
if [ -z "$BASE" ] || [ -z "$SET" ] || [ -z "$BIN" ] || [ -z "$CHECK" ] || [ -z "$CFG" ]; then
  echo "usage: scripts/stagebench.sh --base SCAN_DIR --set ID [--file SETS.json] --bin BIN --check UPSTREAM_CHECK --config CFG [--repeats N] [--label TEXT] [--seed credited|at-fix] [--with-patch] [--replace] [--yes] [workdir]" >&2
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
# Checks everything, prints the estimated cost and writes the plan; refuses (exit 2) past the threshold without --yes.
# shellcheck disable=SC2086
python3 -I "$PY" plan --base "$BASE" --set "$SET" --file "$FILE" --bin "$BIN" --config "$CFG" --repeats "$REPEATS" --label "$LABEL" \
  --seed "$SEED" ${PATCH:+--with-patch} ${REPLACE:+--replace} ${YES:+--yes} --work "$WORK" --out "$PLAN"
# $@ = paths: values of the plan, one a line.
fields() {
  python3 -I "$PY" field "$PLAN" "$@"
}
{ IFS= read -r TREE; IFS= read -r RUNCFG; IFS= read -r SRC; IFS= read -r TARGETS; } <<EOF
$(fields tree runcfg src targets)
EOF
LAYERS="--only reproduction${PATCH:+ --only patch}"
FIXES="$WORK/results/$LABEL.fixes.json"
rm -f "$FIXES"
# The set's fixes as file contents, for the upstream check: written once, when a repeat first needs them.
fixes() {
  [ -s "$FIXES" ] || python3 -I "$ROOT/scripts/casegen.py" fixed "$FILE" "$SET" "$WORK/src" "$FIXES"
}

scored=""
i=1
while [ "$i" -le "$REPEATS" ]; do
  { IFS= read -r id; IFS= read -r dir; IFS= read -r rec; IFS= read -r man; IFS= read -r log; IFS= read -r checked; IFS= read -r report; } <<EOF
$(fields "repeats.$i.id" "repeats.$i.dir" "repeats.$i.record" "repeats.$i.manifest" "repeats.$i.log" "repeats.$i.checked" "repeats.$i.report")
EOF
  rm -f "$rec" "$man" "$checked" "$report"
  python3 -I "$PY" clone "$PLAN" "$i"
  echo "== $LABEL, repeat $i of $REPEATS: scan $id"
  # A result whose making is not recorded cannot be compared: no manifest, no run.
  if ! python3 -I "$ROOT/scripts/manifest.py" make --out "$man" --bin "$BIN" --check "$CHECK" --config "$RUNCFG" --tree "$TREE" \
      --set "$FILE" "$SET" --base "$BASE" --label "$LABEL-$i" --option "layers=reproduction${PATCH:+,patch}"; then
    echo "$LABEL-$i: not run, its manifest could not be made" >&2
    i=$((i + 1)); continue
  fi
  # shellcheck disable=SC2086
  "$BIN" "$TREE" --resume "$id" $LAYERS --config "$RUNCFG" --operator bench $TARGETS >"$log" 2>&1 </dev/null || true
  how="$(python3 -I "$PY" ran "$PLAN" "$i")"
  if [ "$how" = Completed ]; then
    # Every completed repeat is checked, so each counts a defect as found the same way.
    if fixes >>"$log" 2>&1; then
      "$CHECK" "$TREE" "$id" "$FIXES" "$checked" "$RUNCFG" </dev/null >>"$log" 2>&1 || echo "$LABEL-$i: the upstream fixes could not be put against the reproducers; see $log" >&2
    else
      echo "$LABEL-$i: the set's fixes could not be read; see $log" >&2
    fi
    if [ -f "$checked" ]; then
      set -- --checked "$checked"
    else
      set --
    fi
    if python3 -I "$ROOT/scripts/setscore.py" "$FILE" "$SET" "$dir" "$SRC" --json "$rec" "$@" && python3 -I "$PY" annotate "$PLAN" "$i"; then
      scored="$scored $rec"
    else
      rm -f "$rec"; echo "$LABEL-$i: not scored, the scoreboard could not be made" >&2
    fi
    if [ -f "$ROOT/scripts/runreport.py" ]; then
      python3 -I "$ROOT/scripts/runreport.py" "$dir" >"$report" 2>&1 || echo "$LABEL-$i: the run report failed; see $report" >&2
    fi
  else
    echo "$LABEL-$i: not scored, the run ended $how; see $log" >&2
  fi
  python3 -I "$ROOT/scripts/manifest.py" observe --scan "$dir" "$man" || echo "$LABEL-$i: what the run used could not be read" >&2
  i=$((i + 1))
done

[ -n "$scored" ] || { echo "no repeat of $LABEL was scored" >&2; exit 1; }
echo
echo "== $LABEL: all repeats"
# shellcheck disable=SC2086
python3 -I "$ROOT/scripts/setscore.py" --summary $scored
echo "records:$scored"
echo "compare with: scripts/compare.py [--factor PATH]… OTHER-1.json … --$scored"
