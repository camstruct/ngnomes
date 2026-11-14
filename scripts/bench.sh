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
#                                                       [--file cases.json] [workdir]
#         --baseline switches off the logic specialist, the fix-history
#         hunt, API roles and field flows, to measure what they add.
#         --max-verified caps the strong-tier verifications of each scan;
#         --versions runs one side only. Cases that name the same commit
#         and file share one scan. --file reads the cases from another
#         file, such as one written by scripts/selfbench.sh from a
#         project's own history.
# Needs:  git, the provider's key/login. No Docker: the build layer is skipped.
# Output: <workdir>/results/<run>.jsonl and a summary table.
set -eu

ENSEMBLE=1; CASES=""; BASELINE=""; MAXV=""; VERSIONS="vulnerable fixed"; CASES_FILE=""; WORK="${XDG_CACHE_HOME:-$HOME/.cache}/ngnomes-bench"
while [ $# -gt 0 ]; do
  case "$1" in
    --ensemble) ENSEMBLE="$2"; shift 2 ;;
    --cases) CASES="$2"; shift 2 ;;
    --baseline) BASELINE=1; shift ;;
    --max-verified) MAXV="$2"; shift 2 ;;
    --versions) VERSIONS="$(echo "$2" | tr ',' ' ')"; shift 2 ;;
    --file) CASES_FILE="$2"; shift 2 ;;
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
RUN="$(date +%Y%m%d-%H%M%S)-e$ENSEMBLE${BASELINE:+-baseline}"
OUT="$WORK/results/$RUN.jsonl"
CFG="$WORK/bench-e$ENSEMBLE${BASELINE:+-baseline}.toml"
# One shared data dir: briefings/units are cached across the vulnerable and
# fixed trees (they differ in one function), which is also the point.
# data_dir is a top-level key: it must come before any [table].
# No corpus examples: points confirmed on one tree (or in one mode) must
# not be handed to the hunters of the next as few-shot hints.
printf 'data_dir = "%s/data"\n[llm]\nprovider = "%s"\n[build]\nenabled = false\n[discovery]\nensemble = %s\ncorpus_examples = 0\n' "$WORK" "$PROVIDER" "$ENSEMBLE" > "$CFG"
if [ -n "$MAXV" ]; then
  printf 'max_points_verified = %s\n' "$MAXV" >> "$CFG"
fi
if [ -n "$BASELINE" ]; then
  printf 'logic = false\nhistory = false\nfield_flows = false\n[context]\nroles = false\n' >> "$CFG"
fi

python3 -I - "$CASES_FILE" "$CASES" <<'PY' > "$WORK/cases.tsv"
import json, sys
cases = json.load(open(sys.argv[1]))["cases"]
want = [c for c in sys.argv[2].split(",") if c]
for c in cases:
    if want and c["id"] not in want:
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
    scan_dir=$(grep -F "$sha|$file|" "$SCANS" | head -1 | cut -d'|' -f3)
    if [ -z "$scan_dir" ]; then
    tree="$WORK/trees/$id-$version"
    rm -rf "$tree"; git -C "$src" worktree prune >/dev/null 2>&1 || true
    git -C "$src" worktree add -q --detach "$tree" "$commit"
    "$BIN" "$tree" --operator bench \
      --provider "$PROVIDER" --config "$CFG" --targeted "$file" --hint "$hint" >"$log" 2>&1 || true
    scan_dir=$(ls -t "$WORK"/data/scans/*/run.json 2>/dev/null | head -1 | xargs -r dirname)
    echo "$sha|$file|$scan_dir" >> "$SCANS"
    fi
    python3 -I - "$scan_dir" "$id" "$version" "$CASES_FILE" "$ENSEMBLE" "$log" <<'PY' >> "$OUT"
import json, os, re, sys, glob
scan_dir, cid, version, cases, ensemble, log = sys.argv[1:7]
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
print(json.dumps(rec))
PY
    tail -1 "$OUT" | python3 -I -c 'import json,sys; r=json.loads(sys.stdin.read()); print("%-28s %-9s %-12s %-12s %s" % (r["case"], r["version"], "YES" if r["detected"] else "no", r["verdict"] or "-", (r["title"] or "")[:60]))'
  done
done < "$WORK/cases.tsv"
echo
echo "results: $OUT"
python3 -I - "$OUT" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
v = [r for r in rows if r["version"] == "vulnerable"]; f = [r for r in rows if r["version"] == "fixed"]
if any(r.get("strict_detected") is not None for r in rows):
    sv = [r for r in v if r.get("strict_detected") is not None]; sf = [r for r in f if r.get("strict_detected") is not None]
    print("naming what the fix changed: %d/%d on vulnerable, %d/%d on fixed" % (sum(bool(r["strict_detected"]) for r in sv), len(sv), sum(bool(r["strict_detected"]) for r in sf), len(sf)))
print("detection on vulnerable: %d/%d   false positives on fixed: %d/%d   tokens: %d" % (
    sum(r["detected"] for r in v), len(v), sum(r["detected"] for r in f), len(f), sum({r.get("scan") or i: r["tokens"] for i, r in enumerate(rows)}.values())))
PY
