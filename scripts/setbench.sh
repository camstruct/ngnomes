#!/usr/bin/env sh
# Scan-set bench: several known defects in one scan, and nothing that
# names a function.
#
# scripts/bench.sh asks "given the function, is the defect found". A scan
# is never given the function. This bench gives a scan what an operator
# gives it, some files of a tree, where the tree is one in which several
# known defects stand together, and reads from the store how far the
# scan got with each: raised, verified, at the place of the fix,
# reproduced, silenced by the upstream fix, patched (scripts/setscore.py
# says what each stage means and decides them by code). It also reports
# what else the scan upheld and what it cost per defect reached, so a
# change that finds more by reporting everything shows as that.
#
# A set is made by code from a case file (bench/known.json, or one
# written by scripts/selfbench.sh from a project's own fixes): per
# project, the tree before one case's fix at which the most cases' fixes
# still apply, and the files those cases name, within a size bound. A
# whole project is `dev` or `held-out`: the projects named with --dev are
# the ones the tool was tuned on, and a change is judged on the others.
#
# Usage:
#   scripts/setbench.sh --generate [--cases CASES.json] [--dev project,…] [--projects project,…]
#                       [--per-project N] [--max-files N] [--max-kib N] [--min-cases N] [-o SETS.json] [workdir]
#   NGNOMES_PROVIDER=claude-code scripts/setbench.sh [--file SETS.json] [--sets id,…] [--split dev|held-out]
#                       [--hunts N] [--max-verified N] [--challenges N] [--until LAYER] [--reproduce-all]
#                       [--control] [--grade] [--cutoff YYYY-MM-DD] [workdir]
#   scripts/setbench.sh --score SCAN_DIR --sets ID [--file SETS.json] [--grade] [--cutoff YYYY-MM-DD] [workdir]
#
#   --generate  writes the sets and runs nothing. No model.
#   --until     the last layer run: discovery (the default; no build, no
#               Docker), reproduction or patch (the tree is built in the
#               sandbox, as scripts/reprobench.sh does). Discovery is told
#               nothing in either case. Beyond it the scan runs in two
#               steps: to the end of discovery, then, resumed, the rest,
#               with reproduction limited to the functions the set's
#               fixes change and those of the points upheld at a fix
#               (`reproduction.only_functions`, read from the scoreboard
#               of the first step). The scoreboard credits a reproducer
#               only to those points, so a reproducer for anything else
#               cannot change it, and reproducing everything costs most
#               of a scan. --reproduce-all runs the scan in one step and
#               reproduces everything it upheld.
#   --control   also scans each set's control, the same tree with the
#               set's fixes applied: a defect still reported at its fix
#               there was not what the fix removed. A case whose fix does
#               not apply to the tree is left out of the control's rows.
#   --grade     has a model compare the scan's points with each fix's
#               diff, beside the code's reading. It decides no stage.
#   --cutoff    reports apart the defects fixed after this day: the ones
#               a model trained before it cannot have read the fix of.
#   --score     scores a scan that exists; nothing is scanned. A scan
#               that did not complete is scored as it stands and labelled.
#
# A run that reaches reproduction is followed by the check that makes
# "found" a matter of execution: each known fix is put into the tree in
# the sandbox and the scan's reproducers are run again
# (`upstream_check`). A reproducer the fix silences reproduced that
# defect. A scan that failed, was cancelled or stopped before the last
# layer is neither checked nor scored: its defects would read as missed
# and its tokens as spent on them.
# Needs:  git, python3, cargo; a provider login for a run; Docker for
#         --until reproduction or patch.
# A scan runs for hours. NGNOMES_BIN, NGNOMES_GRADER and
# NGNOMES_UPSTREAM_CHECK pin the three binaries a run uses, so that what
# is measured does not depend on what the tree looks like when it ends
# (scripts/pin.sh builds a set of them and says what they were built from);
# one not pinned is built from the tree before the scan starts.
# Output: <workdir>/results/<run>-<set>.json per scan and a scoreboard;
# beside each record its manifest (scripts/manifest.py), what the scan was
# made of and, once the record is scored, what it used, which
# scripts/compare.py reads.
set -eu

GEN=""; CASES_FILE=""; DEV=""; PROJECTS=""; PER=1; MAXF=12; MAXK=320; MINC=4; OUT=""
FILE=""; SETS=""; SPLIT=""; HUNTS=""; MAXV=""; CHALLENGES=""; UNTIL="discovery"; CONTROL=""; GRADE=""; CUTOFF=""; SCORE=""; ALL=""
WORK="${XDG_CACHE_HOME:-$HOME/.cache}/ngnomes-bench"
while [ $# -gt 0 ]; do
  case "$1" in
    --generate) GEN=1; shift ;;
    --cases) CASES_FILE="$2"; shift 2 ;;
    --dev) DEV="$2"; shift 2 ;;
    --projects) PROJECTS="$2"; shift 2 ;;
    --per-project) PER="$2"; shift 2 ;;
    --max-files) MAXF="$2"; shift 2 ;;
    --max-kib) MAXK="$2"; shift 2 ;;
    --min-cases) MINC="$2"; shift 2 ;;
    -o) OUT="$2"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --sets) SETS="$2"; shift 2 ;;
    --split) SPLIT="$2"; shift 2 ;;
    --hunts) HUNTS="$2"; shift 2 ;;
    --max-verified) MAXV="$2"; shift 2 ;;
    --challenges) CHALLENGES="$2"; shift 2 ;;
    --until) UNTIL="$2"; shift 2 ;;
    --reproduce-all) ALL=1; shift ;;
    --control) CONTROL=1; shift ;;
    --grade) GRADE=1; shift ;;
    --cutoff) CUTOFF="$2"; shift 2 ;;
    --score) SCORE="$2"; shift 2 ;;
    *) WORK="$1"; shift ;;
  esac
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FILE="${FILE:-$ROOT/bench/sets.json}"
mkdir -p "$WORK/src" "$WORK/trees" "$WORK/results" "$WORK/data"

if [ -n "$GEN" ]; then
  CASES_FILE="${CASES_FILE:-$ROOT/bench/known.json}"
  OPTIONS="$(python3 -I -c 'import json, sys
a = sys.argv[1:]
print(json.dumps({"dev": [p for p in a[0].split(",") if p], "projects": [p for p in a[1].split(",") if p], "per_project": int(a[2]), "max_files": int(a[3]), "max_kib": float(a[4]), "min_cases": int(a[5])}))' "$DEV" "$PROJECTS" "$PER" "$MAXF" "$MAXK" "$MINC")"
  python3 -I "$ROOT/scripts/casegen.py" sets "$CASES_FILE" "${OUT:-$FILE}" "$WORK/src" "$OPTIONS" \
    -- cargo run -q --release --manifest-path "$ROOT/Cargo.toml" -p ngnomes-discovery --example fix_functions
  exit 0
fi

PROVIDER="${NGNOMES_PROVIDER:-openrouter}"
GRADER=""
if [ -n "$GRADE" ] && [ -n "${NGNOMES_GRADER:-}" ]; then
  GRADER="$NGNOMES_GRADER"
elif [ -n "$GRADE" ]; then
  cargo build -q --manifest-path "$ROOT/Cargo.toml" -p ngnomes-discovery --example grade
  GRADER="$ROOT/target/debug/examples/grade"
fi
RUN="$(date +%Y%m%d-%H%M%S)-sets"

# $1 = set id, $2 = scan dir, $3 = control tree or empty, $4 = the record of
# the fixes in it: one scored record and its table.
score() {
  rec="$WORK/results/$RUN-$1${3:+-control}.json"
  [ -d "$WORK/src/$(set_field "$1" project)/.git" ] || git clone -q "$(set_field "$1" repo)" "$WORK/src/$(set_field "$1" project)"
  checked="$WORK/results/$(basename "$2").upstream.json"
  # shellcheck disable=SC2086
  python3 -I "$ROOT/scripts/setscore.py" "$FILE" "$1" "$2" "$WORK/src/$(set_field "$1" project)" --json "$rec" \
    ${CUTOFF:+--cutoff "$CUTOFF"} ${3:+--control-of "$3" "$4"} ${GRADER:+--grade "$GRADER" "$PROVIDER"} \
    $( [ -z "$3" ] && [ -f "$checked" ] && printf '%s' "--checked $checked" )
  report "$1" "$2" "$rec"
  SCORED=1
}
# $1 = set id, $2 = scan dir, $3 = its record, scored or not: how the run
# went, by code (scripts/runreport.py), printed and written beside the
# record as <run>-<set>.report.json. The whole scan, since a scan beyond
# discovery ran in two steps; a scan that is not scored has one too.
report() {
  echo
  python3 -I "$ROOT/scripts/runreport.py" "$2" --since all --json "${3%.json}.report.json" || echo "$1: no run report for $2" >&2
}
# $1 = scan dir, $2 = layer: how the scan ended; `Completed` only when it
# completed and ran that layer.
ended() {
  python3 -I "$ROOT/scripts/setscore.py" --status "$1" "$2"
}
# $1 = set id, $2 = scan dir, $3 = tree: run the scan's reproducers with each
# upstream fix in. By code, in the sandbox; the record is kept by scan.
upstream() {
  [ -s "$2/reproducers.jsonl" ] || return 0
  fixes="$WORK/results/$1.fixes.json"
  python3 -I "$ROOT/scripts/casegen.py" fixed "$FILE" "$1" "$WORK/src" "$fixes"
  # The binary the manifest names: pinned, or built before the scan.
  "$CHECK" "$3" "$(basename "$2")" "$fixes" "$WORK/results/$(basename "$2").upstream.json" "$CFG" </dev/null \
    || echo "$1: the upstream fixes could not be put against the reproducers" >&2
}
# $1 = make|observe, $2 = the tree or the scan's directory, $3 = control tree
# or empty: the manifest beside the scan's record, what the scan is made of
# before it runs and, once its record is scored, what it used (a scan that
# is not scored has no record to compare, and its manifest stays as made).
# It holds the configuration the scan starts with: the functions a second
# step limits reproduction to are read from the first step's output, not
# given. A scan runs without one, and compare.py refuses its record.
# Nothing is written to stdout.
manifest() {
  out="$WORK/results/$RUN-$set${3:+-control}.manifest.json"
  if [ "$1" = make ]; then
    all=no; [ -z "$ALL" ] || all=yes
    # shellcheck disable=SC2086
    python3 -I "$ROOT/scripts/manifest.py" make --out "$out" --bin "$BIN" ${CHECK:+--check "$CHECK"} \
      --config "$CFG" --tree "$2" --set "$FILE" "$set" --label "$RUN-$set${3:+-control}" --option "until=$UNTIL" --option "reproduce_all=$all" >&2
  else
    python3 -I "$ROOT/scripts/manifest.py" observe --scan "$2" "$out" >&2
  fi || echo "$set: the manifest of the scan is incomplete" >&2
}
# $1 = set id, $2 = field: one field of a set, a list joined with spaces.
set_field() {
  python3 -I -c 'import json, sys
s = next(s for s in json.load(open(sys.argv[1]))["sets"] if s["id"] == sys.argv[2])
v = s[sys.argv[3]]
print(" ".join(v) if isinstance(v, list) else v)' "$FILE" "$1" "$2"
}

if [ -n "$SCORE" ]; then
  [ -n "$SETS" ] || { echo "--score needs --sets ID: the set the scan was made of" >&2; exit 2; }
  score "$SETS" "$SCORE" "" ""
  exit 0
fi

# NGNOMES_BIN pins the binary, so runs that are compared use the same one.
if [ -n "${NGNOMES_BIN:-}" ]; then
  BIN="$NGNOMES_BIN"
else
  cargo build -q --release --manifest-path "$ROOT/Cargo.toml" -p ngnomes-cli
  BIN="$ROOT/target/release/ngnomes"
fi
# The upstream check decides `silenced`: NGNOMES_UPSTREAM_CHECK pins it, else
# it is built now, beside the scanner, so that the manifest names the binary
# that checks the scan hours later.
CHECK="${NGNOMES_UPSTREAM_CHECK:-}"
if [ -z "$CHECK" ] && [ "$UNTIL" != discovery ]; then
  cargo build -q --release --manifest-path "$ROOT/Cargo.toml" -p ngnomes-patch --example upstream_check
  CHECK="$ROOT/target/release/examples/upstream_check"
fi
CFG="$WORK/setbench.toml"
# $1 = the functions reproduction is limited to, as a JSON list, or empty:
# the configuration of a scan.
write_cfg() {
  {
    # No corpus examples: points confirmed in one scan must not be handed
    # to the hunters of the next as hints. data_dir comes before any table.
    printf 'data_dir = "%s/data"\n[llm]\nprovider = "%s"\n' "$WORK" "$PROVIDER"
    [ "$UNTIL" != discovery ] || printf '[build]\nenabled = false\n'
    printf '[discovery]\ncorpus_examples = 0\n'
    [ -z "$MAXV" ] || printf 'max_points_verified = %s\n' "$MAXV"
    [ -z "$HUNTS" ] || printf 'hunts = %s\n' "$HUNTS"
    [ -z "$CHALLENGES" ] || printf 'challenges = %s\n' "$CHALLENGES"
    [ -z "$1" ] || printf '[reproduction]\nonly_functions = %s\n' "$1"
  } > "$CFG"
}

python3 -I -c 'import json, sys
want = [s for s in sys.argv[2].split(",") if s]
for s in json.load(open(sys.argv[1]))["sets"]:
    if (not want or s["id"] in want) and (not sys.argv[3] or s["split"] == sys.argv[3]):
        print(s["id"])' "$FILE" "$SETS" "$SPLIT" > "$WORK/results/$RUN.sets"

# $1 = tree, $2 = log, $3 = control tree or empty, $4 = the record of the
# fixes in it: scan the set's files, print the scan's directory. Beyond
# discovery, unless --reproduce-all, in two steps: discovery, then, once it
# completed, the rest of the scan resumed with reproduction limited to what
# the scoreboard of the first step can credit.
scan() {
  targets=""; for t in $files; do targets="$targets --targeted $t"; done
  first="$UNTIL"
  [ "$UNTIL" = discovery ] || [ -n "$ALL" ] || first=discovery
  write_cfg ""
  manifest make "$1" "$3"
  # shellcheck disable=SC2086
  "$BIN" "$1" --operator bench --provider "$PROVIDER" --config "$CFG" $targets --until "$first" >"$2" 2>&1 </dev/null || true
  id="$(sed -n 's/^scan id *: *//p' "$2" | head -1)"
  [ -n "$id" ] || return 0
  dir="$WORK/data/scans/$id"
  if [ "$first" != "$UNTIL" ] && [ "$(ended "$dir" "$first")" = Completed ]; then
    # shellcheck disable=SC2086
    only="$(python3 -I "$ROOT/scripts/setscore.py" "$FILE" "$set" "$dir" "$src" ${3:+--control-of "$3" "$4"} --only-functions)" || only=""
    # An empty list would lift the limit: with nothing to credit, the scan stops here.
    if [ -n "$only" ] && [ "$only" != "[]" ]; then
      echo "reproduction limited to: $only" >>"$2"
      write_cfg "$only"
      # shellcheck disable=SC2086
      "$BIN" "$1" --operator bench --provider "$PROVIDER" --config "$CFG" $targets --resume "$id" --until "$UNTIL" >>"$2" 2>&1 </dev/null || true
    else
      echo "nothing for reproduction to cover: the scan stops after discovery" >>"$2"
    fi
  fi
  printf '%s' "$dir"
}

while read -r set; do
  project="$(set_field "$set" project)"; commit="$(set_field "$set" commit)"; files="$(set_field "$set" files)"
  src="$WORK/src/$project"
  [ -d "$src/.git" ] || git clone -q "$(set_field "$set" repo)" "$src"
  tree="$WORK/trees/$set"
  rm -rf "$tree"; git -C "$src" worktree prune >/dev/null 2>&1 || true
  git -C "$src" worktree add -q --detach "$tree" "$commit"
  echo "== $set ($(set_field "$set" split)): $(echo "$files" | wc -w) file(s) of $project at $(echo "$commit" | cut -c1-10)"
  scan_dir="$(scan "$tree" "$WORK/results/$RUN-$set.log" "" "")"
  if [ -z "$scan_dir" ]; then echo "$set: the scan did not start; see $WORK/results/$RUN-$set.log" >&2; continue; fi
  how="$(ended "$scan_dir" "$UNTIL")"
  if [ "$how" = Completed ]; then
    [ "$UNTIL" = discovery ] || upstream "$set" "$scan_dir" "$tree"
    score "$set" "$scan_dir" "" ""
    manifest observe "$scan_dir" ""
  else
    echo "$set: not scored, the scan ended $how; see $WORK/results/$RUN-$set.log (--score reads it as it stands)" >&2
    report "$set" "$scan_dir" "$WORK/results/$RUN-$set.json"
  fi
  if [ -n "$CONTROL" ]; then
    control="$WORK/trees/$set-control"; fixed="$WORK/results/$set.control.json"
    rm -rf "$control"; git -C "$src" worktree prune >/dev/null 2>&1 || true
    git -C "$src" worktree add -q --detach "$control" "$commit"
    made="$(python3 -I "$ROOT/scripts/casegen.py" control "$FILE" "$set" "$WORK/src" "$control" "$fixed")" || { echo "$set: the control could not be made" >&2; continue; }
    echo "== $set, control: $made"
    scan_dir="$(scan "$control" "$WORK/results/$RUN-$set-control.log" "$control" "$fixed")"
    if [ -z "$scan_dir" ]; then echo "$set: the control's scan did not start; see $WORK/results/$RUN-$set-control.log" >&2; continue; fi
    how="$(ended "$scan_dir" "$UNTIL")"
    if [ "$how" = Completed ]; then
      score "$set" "$scan_dir" "$control" "$fixed"
      manifest observe "$scan_dir" "$control"
    else
      echo "$set: the control is not scored, its scan ended $how; see $WORK/results/$RUN-$set-control.log" >&2
      report "$set" "$scan_dir" "$WORK/results/$RUN-$set-control.json"
    fi
  fi
done < "$WORK/results/$RUN.sets"
# The run reports lie beside the records, an unscored scan's too: whether a scan was scored is score()'s to say.
[ -n "${SCORED:-}" ] || { echo "no scan of this run was scored" >&2; exit 1; }

# The records this run scored, without the manifests and run reports beside them.
set --
for f in "$WORK"/results/"$RUN"-*.json; do
  case "$f" in *.manifest.json|*.report.json) ;; *) [ ! -f "$f" ] || set -- "$@" "$f" ;; esac
done
[ $# -gt 0 ] || { echo "no scan of this run was scored" >&2; exit 1; }
echo
echo "== all sets of this run"
# shellcheck disable=SC2086
python3 -I "$ROOT/scripts/setscore.py" --summary ${CUTOFF:+--cutoff "$CUTOFF"} "$@"
echo "records: $WORK/results/$RUN-*.json"
