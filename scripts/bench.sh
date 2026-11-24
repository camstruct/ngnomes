#!/usr/bin/env sh
# Specificity bench for Layer 3 (Aisle's advice: test on fixed code too).
#
# For each case in bench/cases.json: check out the vulnerable commit (parent
# of the fix) and the fixed commit, run inventory → context → discovery on
# the file that holds the defect (targeted scan; facts still cover the whole
# tree), and record whether a candidate in the target function with the
# expected family survived verification on each version.
#
# Usage:  NGNOMES_PROVIDER=claude-code scripts/bench.sh [--ensemble N] [--cases id,id] [--baseline]
#                                                       [--max-verified N] [--versions vulnerable,fixed]
#                                                       [--hunts N] [--challenges N]
#                                                       [--file cases.json] [--split dev|held-out]
#                                                       [--functions] [--grade] [workdir]
#         --baseline switches off the logic specialist, the fix-history
#         hunt, API roles, field flows, arm differences, the investigations
#         and the second look at rejections, to measure what they add. --hunts and
#         --challenges set how many investigations and second looks a
#         scan may run (0 = none).
#         --max-verified caps the strong-tier verifications of each scan;
#         --versions runs one side only. Cases that name the same commit
#         and file share one scan. --file reads the cases from another
#         file, such as one written by scripts/selfbench.sh from a
#         project's own history. --functions hunts only the function(s)
#         each case names instead of their whole file: it asks "given the
#         function, is the defect found", costs a fraction, and so lets
#         a bench have enough cases to mean something. --grade has a
#         model compare each scan's surviving points with the diff of the
#         case's fix and say which describe the defect it removes: the
#         only honest detection figure for a generated case, where "a
#         point survived in the function" is true of nearly any function.
#         It also says where each defect was lost: never raised, raised
#         and rejected, raised and not verified, or found. --split runs
#         only the cases of one half of a file written by
#         scripts/cvebench.sh.
# Needs:  git, the provider's key/login. No Docker: the build layer is skipped.
# Output: <workdir>/results/<run>.jsonl and a summary table.
set -eu

ENSEMBLE=1; CASES=""; BASELINE=""; MAXV=""; HUNTS=""; CHALLENGES=""; VERSIONS="vulnerable fixed"; CASES_FILE=""; SPLIT=""; FUNCS=""; GRADE=""; WORK="${XDG_CACHE_HOME:-$HOME/.cache}/ngnomes-bench"
while [ $# -gt 0 ]; do
  case "$1" in
    --ensemble) ENSEMBLE="$2"; shift 2 ;;
    --cases) CASES="$2"; shift 2 ;;
    --baseline) BASELINE=1; shift ;;
    --max-verified) MAXV="$2"; shift 2 ;;
    --hunts) HUNTS="$2"; shift 2 ;;
    --challenges) CHALLENGES="$2"; shift 2 ;;
    --versions) VERSIONS="$(echo "$2" | tr ',' ' ')"; shift 2 ;;
    --file) CASES_FILE="$2"; shift 2 ;;
    --split) SPLIT="$2"; shift 2 ;;
    --functions) FUNCS=1; shift ;;
    --grade) GRADE=1; shift ;;
    *) WORK="$1"; shift ;;
  esac
done
PROVIDER="${NGNOMES_PROVIDER:-openrouter}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CASES_FILE="${CASES_FILE:-$ROOT/bench/cases.json}"
mkdir -p "$WORK/src" "$WORK/trees" "$WORK/results" "$WORK/data"
# NGNOMES_BIN pins the binary, so runs that are compared (with and
# without --baseline) use the same one whatever the tree looks like since.
if [ -n "${NGNOMES_BIN:-}" ]; then
  BIN="$NGNOMES_BIN"
else
  cargo build -q --release --manifest-path "$ROOT/Cargo.toml" -p ngnomes-cli
  BIN="$ROOT/target/release/ngnomes"
fi
GRADER=""
if [ -n "$GRADE" ]; then
  cargo build -q --manifest-path "$ROOT/Cargo.toml" -p ngnomes-discovery --example grade
  GRADER="$ROOT/target/debug/examples/grade"
fi
RUN="$(date +%Y%m%d-%H%M%S)-e$ENSEMBLE${BASELINE:+-baseline}"
OUT="$WORK/results/$RUN.jsonl"
CFG="$WORK/bench-e$ENSEMBLE${BASELINE:+-baseline}.toml"
# One shared data dir: briefings/units are cached across the vulnerable and
# fixed trees (they differ in one function), which is also the point.
# data_dir is a top-level key: it must come before any [table].
# No corpus examples: points confirmed on one tree (or in one mode) must
# not be handed to the hunters of the next as few-shot hints.
# $1 = the case's functions, comma-separated, when the run is narrowed to them.
write_cfg() {
  {
    printf 'data_dir = "%s/data"\n[llm]\nprovider = "%s"\n[build]\nenabled = false\n' "$WORK" "$PROVIDER"
    printf '[discovery]\nensemble = %s\ncorpus_examples = 0\n' "$ENSEMBLE"
    [ -z "$MAXV" ] || printf 'max_points_verified = %s\n' "$MAXV"
    [ -z "$HUNTS" ] || [ -n "$BASELINE" ] || printf 'hunts = %s\n' "$HUNTS"
    [ -z "$CHALLENGES" ] || [ -n "$BASELINE" ] || printf 'challenges = %s\n' "$CHALLENGES"
    [ -z "$BASELINE" ] || printf 'logic = false\nhistory = false\nfield_flows = false\ndefinitions = false\narm_differences = false\nrules = false\nhunts = 0\nchallenges = 0\n'
    printf '[context]\n'
    [ -z "$BASELINE" ] || printf 'roles = false\n'
    [ -z "$1" ] || printf 'only_functions = [%s]\n' "$(printf '%s' "$1" | sed 's/[^,][^,]*/"&"/g')"
  } > "$CFG"
}
write_cfg ""

python3 -I - "$CASES_FILE" "$CASES" "$SPLIT" <<'PY' > "$WORK/cases.tsv"
import json, sys
cases = json.load(open(sys.argv[1]))["cases"]
want = [c for c in sys.argv[2].split(",") if c]
split = sys.argv[3]
for c in cases:
    if want and c["id"] not in want:
        continue
    if split and c.get("split") != split:
        continue
    # '|' as the separator: tab is IFS whitespace in sh and collapses empty fields.
    print("|".join([c["id"], c["project"], c["repo"], c.get("fix", ""), c.get("fix_grep", ""), c["file"], c["function"], c["family"], c.get("hint", ""), c.get("vulnerable", ""), c.get("fixed", "")]))
PY

printf '%-28s %-9s %-12s %-12s %s\n' case version detected verdict top-title
SCANS="$WORK/results/$RUN.scans"; : > "$SCANS"
while IFS='|' read -r id project repo fix fix_grep file function family hint vulnerable fixed; do
  src="$WORK/src/$project"
  [ -d "$src/.git" ] || git clone -q "$repo" "$src"
  if [ -z "$fix" ]; then
    fix=$(git -C "$src" log --format=%H -i --grep="$fix_grep" | head -1)
  fi
  [ -n "$fix" ] || { echo "$id: fix commit not found" >&2; continue; }
  for version in $VERSIONS; do
    commit="${fixed:-$fix}"; [ "$version" = vulnerable ] && commit="${vulnerable:-$fix^}"
    sha=$(git -C "$src" rev-parse "$commit")
    log="$WORK/results/$RUN-$id-$version.log"
    # Two cases in one file at one commit are one scan.
    scope="$file${FUNCS:+#$function}"
    scan_dir=$(grep -F "$sha|$scope|" "$SCANS" | head -1 | cut -d'|' -f3)
    if [ -z "$scan_dir" ]; then
    tree="$WORK/trees/$id-$version"
    rm -rf "$tree"; git -C "$src" worktree prune >/dev/null 2>&1 || true
    git -C "$src" worktree add -q --detach "$tree" "$commit"
    [ -z "$FUNCS" ] || write_cfg "$function"
    # A case may name several files, separated by commas.
    targets=""; for t in $(printf '%s' "$file" | tr ',' ' '); do targets="$targets --targeted $t"; done
    # shellcheck disable=SC2086
    "$BIN" "$tree" --operator bench \
      --provider "$PROVIDER" --config "$CFG" $targets --hint "$hint" >"$log" 2>&1 || true
    scan_dir=$(ls -t "$WORK"/data/scans/*/run.json 2>/dev/null | head -1 | xargs -r dirname)
    echo "$sha|$scope|$scan_dir" >> "$SCANS"
    fi
    python3 -I - "$scan_dir" "$id" "$version" "$CASES_FILE" "$ENSEMBLE" "$log" "$GRADER" "$src" "$fix" "$PROVIDER" "$WORK/results/$RUN-$id.diff" <<'PY' >> "$OUT"
import json, os, re, subprocess, sys, glob
scan_dir, cid, version, cases, ensemble, log, grader, src, fix, provider, diff_file = sys.argv[1:12]
scan_dir = scan_dir or None
case = next(c for c in json.load(open(cases))["cases"] if c["id"] == cid)
functions = [f.strip() for f in case["function"].split(",")]
families = [f.strip() for f in case["family"].split(",")]
match = re.compile(case["match"], re.I) if case.get("match") else None
# A generated case has no reviewed pattern: `strict` is derived from the
# identifiers its fix changed, and is reported beside the plain result.
strict = re.compile(case["strict"], re.I) if case.get("strict") else None
def text_of(c):
    return " ".join([c.get("title", ""), c.get("landmarks", ""), c.get("description", "")])
def about(c):
    return match is None or match.search(" ".join([c.get("title", ""), c.get("landmarks", ""), c.get("description", "")])) is not None
cands = []
if scan_dir and os.path.exists(os.path.join(scan_dir, "candidates.jsonl")):
    cands = [json.loads(l) for l in open(os.path.join(scan_dir, "candidates.jsonl"))]
# A hit must survive verification (confirmed/plausible), or be an unverified
# point the generator scored highly; unverified low-score points are noise by
# design and count neither as detections nor as false positives.
def counts(c):
    v = (c.get("verification") or {}).get("verdict")
    return v in ("confirmed", "plausible") or (v is None and c["score"] >= 0.5)
hits = [c for c in cands if c["function_name"] in functions and ("any" in families or c["family"] in families) and about(c) and counts(c)]
hits.sort(key=lambda c: -c["priority"])
run = json.load(open(os.path.join(scan_dir, "run.json"))) if scan_dir else {}
rec = {"case": cid, "version": version, "ensemble": int(ensemble), "detected": bool(hits), "candidates": len(cands),
       "in_function": sum(1 for c in cands if c["function_name"] in functions),
       # The same defect filed under another family, or left below the bar: seen, not detected.
       "seen": sorted({"%s:%s" % (c["family"], (c.get("verification") or {}).get("verdict") or "unverified") for c in cands if c["function_name"] in functions and about(c)}) if match else [],
       "strict_detected": any(strict.search(text_of(c)) for c in hits) if strict else None,
       "verdict": (hits[0].get("verification") or {}).get("verdict") if hits else None,
       "rank": (sorted(cands, key=lambda c: -c["priority"]).index(hits[0]) + 1) if hits else None,
       "title": hits[0]["title"] if hits else None,
       "scan": os.path.basename(scan_dir) if scan_dir else None,
       "tokens": run.get("tokens", {}).get("prompt_tokens", 0) + run.get("tokens", {}).get("completion_tokens", 0),
       "status": run.get("status")}
# Graded against the fix: which surviving points describe the flaw its diff removes.
if grader and scan_dir:
    diff = subprocess.run(["git", "-C", src, "show", "--format=%s%n%n%b", "-U8", fix, "--", "*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp"], capture_output=True).stdout.decode("utf-8", "replace")
    # A case made from a published record carries the record's own words
    # on the defect: a fix may mend more than one thing.
    said = case.get("note") if case.get("cve") else None
    open(diff_file, "w").write(("Published description of the defect this commit fixes: %s\n\n" % said if said else "") + diff)
    out = subprocess.run([grader, os.path.join(scan_dir, "candidates.jsonl"), case["function"], diff_file, provider, "--all"], capture_output=True, text=True)
    try:
        g = json.loads(out.stdout.strip().splitlines()[-1])
        rec.update({"graded": g.get("graded"), "is_defect_fix": g.get("is_defect_fix"), "found": bool(g.get("matches")), "found_titles": g.get("matches"),
                    # Where the defect was lost: found, not verified, rejected, never raised.
                    "stage": g.get("stage"), "raised": g.get("raised"), "grade_why": g.get("why")})
    except Exception:
        rec["grade_error"] = (out.stderr or out.stdout)[-300:]
print(json.dumps(rec))
PY
    tail -1 "$OUT" | python3 -I -c 'import json,sys; r=json.loads(sys.stdin.read()); g = "stage" in r; t = (r.get("found_titles") or [None])[0] if g else r["title"]; print("%-28s %-9s %-12s %-12s %s" % (r["case"], r["version"], (r["stage"] if g else ("YES" if r["detected"] else "no")), r["verdict"] or "-", (t or "")[:60]))'
  done
done < "$WORK/cases.tsv"
echo
echo "results: $OUT"
python3 -I - "$OUT" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
v = [r for r in rows if r["version"] == "vulnerable"]; f = [r for r in rows if r["version"] == "fixed"]
if any("found" in r for r in rows):
    # A case whose commit the grader does not take for a defect fix says nothing either way.
    fixes = [r for r in rows if "found" in r and r.get("is_defect_fix") is not False]
    not_fixes = {r["case"] for r in rows if r.get("is_defect_fix") is False}
    gv = [r for r in fixes if r["version"] == "vulnerable" and r["case"] not in not_fixes]; gf = [r for r in fixes if r["version"] == "fixed" and r["case"] not in not_fixes]
    print("graded against the fix: the defect found on %d/%d vulnerable tree(s), still reported on %d/%d fixed tree(s); %d case(s) set aside as not a defect fix" % (
        sum(r["found"] for r in gv), len(gv), sum(r["found"] for r in gf), len(gf), len(not_fixes)))
    stages = {}
    for r in gv:
        stages[r.get("stage") or "?"] = stages.get(r.get("stage") or "?", 0) + 1
    if stages:
        print("where it was lost on the vulnerable trees: " + ", ".join("%s %d" % (k, stages[k]) for k in ("found", "not verified", "rejected", "never raised", "?") if k in stages))
if any(r.get("strict_detected") is not None for r in rows):
    sv = [r for r in v if r.get("strict_detected") is not None]; sf = [r for r in f if r.get("strict_detected") is not None]
    print("naming what the fix changed: %d/%d on vulnerable, %d/%d on fixed" % (sum(bool(r["strict_detected"]) for r in sv), len(sv), sum(bool(r["strict_detected"]) for r in sf), len(sf)))
print("detection on vulnerable: %d/%d   false positives on fixed: %d/%d   tokens: %d" % (
    sum(r["detected"] for r in v), len(v), sum(r["detected"] for r in f), len(f), sum({r.get("scan") or i: r["tokens"] for i, r in enumerate(rows)}.values())))
PY
