#!/usr/bin/env sh
# Specificity bench for Layer 3 (Aisle's advice: test on fixed code too).
#
# For each case in bench/cases.json: check out the vulnerable commit (parent
# of the fix) and the fixed commit, run inventory → context → discovery on
# the file that holds the defect (targeted scan; facts still cover the whole
# tree), and record whether a candidate in the target function with the
# expected family survived verification on each version.
#
# Usage:  NGNOMES_PROVIDER=claude-code scripts/bench.sh [--ensemble N] [--cases id,id] [workdir]
# Needs:  git, the provider's key/login. No Docker: the build layer is skipped.
# Output: <workdir>/results/<run>.jsonl and a summary table.
set -eu

ENSEMBLE=1; CASES=""; WORK="${XDG_CACHE_HOME:-$HOME/.cache}/ngnomes-bench"
while [ $# -gt 0 ]; do
  case "$1" in
    --ensemble) ENSEMBLE="$2"; shift 2 ;;
    --cases) CASES="$2"; shift 2 ;;
    *) WORK="$1"; shift ;;
  esac
done
PROVIDER="${NGNOMES_PROVIDER:-openrouter}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$WORK/src" "$WORK/trees" "$WORK/results" "$WORK/data"
cargo build -q --release --manifest-path "$ROOT/Cargo.toml" -p ngnomes-cli
BIN="$ROOT/target/release/ngnomes"
RUN="$(date +%Y%m%d-%H%M%S)-e$ENSEMBLE"
OUT="$WORK/results/$RUN.jsonl"
CFG="$WORK/bench-e$ENSEMBLE.toml"
# One shared data dir: briefings/units are cached across the vulnerable and
# fixed trees (they differ in one function), which is also the point.
# data_dir is a top-level key: it must come before any [table].
printf 'data_dir = "%s/data"\n[llm]\nprovider = "%s"\n[build]\nenabled = false\n[discovery]\nensemble = %s\n' "$WORK" "$PROVIDER" "$ENSEMBLE" > "$CFG"

python3 -I - "$ROOT/bench/cases.json" "$CASES" <<'PY' > "$WORK/cases.tsv"
import json, sys
cases = json.load(open(sys.argv[1]))["cases"]
want = [c for c in sys.argv[2].split(",") if c]
for c in cases:
    if want and c["id"] not in want:
        continue
    # '|' as the separator: tab is IFS whitespace in sh and collapses empty fields.
    print("|".join([c["id"], c["project"], c["repo"], c.get("fix", ""), c.get("fix_grep", ""), c["file"], c["function"], c["family"], c.get("hint", ""), c.get("vulnerable", "")]))
PY

printf '%-28s %-9s %-12s %-12s %s\n' case version detected verdict top-title
while IFS='|' read -r id project repo fix fix_grep file function family hint vulnerable; do
  src="$WORK/src/$project"
  [ -d "$src/.git" ] || git clone -q "$repo" "$src"
  if [ -z "$fix" ]; then
    fix=$(git -C "$src" log --format=%H -i --grep="$fix_grep" | head -1)
  fi
  [ -n "$fix" ] || { echo "$id: fix commit not found" >&2; continue; }
  for version in vulnerable fixed; do
    commit="$fix"; [ "$version" = vulnerable ] && commit="${vulnerable:-$fix^}"
    tree="$WORK/trees/$id-$version"
    rm -rf "$tree"; git -C "$src" worktree prune >/dev/null 2>&1 || true
    git -C "$src" worktree add -q --detach "$tree" "$commit"
    log="$WORK/results/$RUN-$id-$version.log"
    "$BIN" "$tree" --authorized "bench: public open-source project, known fixed CVE" --operator bench \
      --provider "$PROVIDER" --config "$CFG" --targeted "$file" --hint "$hint" >"$log" 2>&1 || true
    python3 -I - "$WORK/data" "$id" "$version" "$function" "$family" "$ENSEMBLE" "$log" <<'PY' >> "$OUT"
import json, os, sys, glob
data, cid, version, function, family, ensemble, log = sys.argv[1:8]
scans = sorted(glob.glob(os.path.join(data, "scans", "*", "run.json")), key=os.path.getmtime)
scan_dir = os.path.dirname(scans[-1]) if scans else None
cands = []
if scan_dir and os.path.exists(os.path.join(scan_dir, "candidates.jsonl")):
    cands = [json.loads(l) for l in open(os.path.join(scan_dir, "candidates.jsonl"))]
# A hit must survive verification (confirmed/plausible), or be an unverified
# point the generator scored highly; unverified low-score points are noise by
# design and count neither as detections nor as false positives.
def counts(c):
    v = (c.get("verification") or {}).get("verdict")
    return v in ("confirmed", "plausible") or (v is None and c["score"] >= 0.5)
hits = [c for c in cands if c["function_name"] == function and c["family"] == family and counts(c)]
hits.sort(key=lambda c: -c["priority"])
run = json.load(open(os.path.join(scan_dir, "run.json"))) if scan_dir else {}
rec = {"case": cid, "version": version, "ensemble": int(ensemble), "detected": bool(hits), "candidates": len(cands),
       "in_function": sum(1 for c in cands if c["function_name"] == function),
       "verdict": (hits[0].get("verification") or {}).get("verdict") if hits else None,
       "rank": (sorted(cands, key=lambda c: -c["priority"]).index(hits[0]) + 1) if hits else None,
       "title": hits[0]["title"] if hits else None,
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
print("detection on vulnerable: %d/%d   false positives on fixed: %d/%d   tokens: %d" % (
    sum(r["detected"] for r in v), len(v), sum(r["detected"] for r in f), len(f), sum(r["tokens"] for r in rows)))
PY
