#!/usr/bin/env sh
# Reproduction bench: does a known defect get all the way to a reproducer?
#
# scripts/bench.sh stops at verification and skips the build, so it says
# nothing about Layer 4: whether the oracles (sanitizers, driver assertions,
# states observed under the debugger or by the loopback peer) can witness a
# defect that discovery found. This script takes the same case files and
# runs each tree through build, context, discovery and reproduction
# (`--until reproduction`), then reads the store:
#
#   verified    a point in the case's function survived verification
#               (one whose trigger breaks a documented rule is set aside by
#               the pipeline and counted apart: it is never reproduced)
#   reproduced  a reproducer matched for a candidate in that function
#   by          the signal that matched (asan heap-buffer-overflow,
#               assertion, watchpoint write-outside-object, peer …)
#   fuzzed      the match replays an input a fuzzing campaign found
#
# Each record also carries the reproduction's own cost for the case's
# clusters: `repro_tokens` (fresh tokens of the reproduction agents),
# `wall_secs`, and the fuzzing `campaigns` and `fuzz_secs`. What the layer
# spends once, in no cluster's record, is beside it: `layer_secs` and
# `layer_tokens` are the whole reproduction layer's (its sanitizer builds,
# clustering and every cluster), and `fuzz_setup_secs` and
# `fuzz_setup_tokens` the fuzzing toolchain's probes and install and the
# fuzzing build with its repair. `tokens` is the whole scan's.
#
# With --fuzz on, reproduction may run bounded fuzzing campaigns
# (`reproduction.fuzz.enabled`). A run with --fuzz off beside one with
# --fuzz on, the model pinned, on cases of byte parsers, is a dev check of
# what campaigns do and cost. Whether fuzzing stays is decided on
# capstone's set (cases from its own fix history), held out for every layer: scripts/stagebench.sh on one base, a
# configuration with reproduction.fuzz.enabled = true against the same
# without, four repeats an arm, compared by
# `scripts/compare.py --factor config.reproduction.fuzz.enabled` (this
# script writes no manifest, so compare.py takes none of its records).
#
# A record counts for a case when its candidate, or a member of the
# cluster it was made for, is in the case's function: a cluster's
# reproducer stands for its members. A reproduction the provider's
# safeguards ended, or one the model cut short, concluded nothing about
# its candidate. Such records are counted apart from those tried
# (`refused`, `cut`, read as the harness and scripts/setscore.py read
# them), and a case whose only records are such is listed as refused or
# cut short, not as tried and not reproduced.
#
# The fixed tree is the control: nothing in the function should reproduce
# there. With --grade a model compares the reproduced candidates with the
# fix's diff and says whether one of them is the defect the fix removes;
# without it, "reproduced" means "something in that function reproduced".
#
# Usage:  NGNOMES_PROVIDER=claude-code scripts/reprobench.sh [--cases id,id] [--file cases.json]
#                                                            [--versions vulnerable,fixed] [--whole-file]
#                                                            [--max-verified N] [--max-clusters N]
#                                                            [--grade] [--keep-images] [--fuzz on|off] [workdir]
#         By default each scan hunts only the case's function(s); --whole-file
#         hunts their file. Case files come from bench/cases.json or
#         scripts/selfbench.sh.
# Needs:  git, Docker, the provider's key/login. Every tree is built from a
#         bare image and then again with sanitizers: allow ten minutes and a
#         few gigabytes per tree. Images are removed after each tree unless
#         --keep-images is given.
# Output: <workdir>/results/<run>.jsonl and a summary.
set -eu

CASES=""; CASES_FILE=""; VERSIONS="vulnerable fixed"; WHOLE=""; MAXV=6; MAXC=3; GRADE=""; KEEP=""; FUZZ=""; WORK="${XDG_CACHE_HOME:-$HOME/.cache}/ngnomes-reprobench"
while [ $# -gt 0 ]; do
  case "$1" in
    --cases) CASES="$2"; shift 2 ;;
    --file) CASES_FILE="$2"; shift 2 ;;
    --versions) VERSIONS="$(echo "$2" | tr ',' ' ')"; shift 2 ;;
    --whole-file) WHOLE=1; shift ;;
    --max-verified) MAXV="$2"; shift 2 ;;
    --max-clusters) MAXC="$2"; shift 2 ;;
    --grade) GRADE=1; shift ;;
    --keep-images) KEEP=1; shift ;;
    --fuzz)
      case "$2" in
        on) FUZZ=1 ;;
        off) FUZZ="" ;;
        *) echo "--fuzz takes on or off" >&2; exit 2 ;;
      esac
      shift 2 ;;
    *) WORK="$1"; shift ;;
  esac
done
PROVIDER="${NGNOMES_PROVIDER:-openrouter}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CASES_FILE="${CASES_FILE:-$ROOT/bench/cases.json}"
mkdir -p "$WORK/src" "$WORK/trees" "$WORK/results" "$WORK/data"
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
RUN="$(date +%Y%m%d-%H%M%S)"
OUT="$WORK/results/$RUN.jsonl"
CFG="$WORK/reprobench.toml"
# $1 = the case's functions, comma-separated, when the hunt is narrowed to them.
write_cfg() {
  {
    printf 'data_dir = "%s/data"\n[llm]\nprovider = "%s"\n' "$WORK" "$PROVIDER"
    printf '[discovery]\ncorpus_examples = 0\nmax_points_verified = %s\n' "$MAXV"
    printf '[reproduction]\nmax_clusters = %s\n' "$MAXC"
    [ -z "$FUZZ" ] || printf '[reproduction.fuzz]\nenabled = true\n'
    printf '[context]\n'
    [ -z "$1" ] || printf 'only_functions = [%s]\n' "$(printf '%s' "$1" | sed 's/[^,][^,]*/"&"/g')"
  } > "$CFG"
}

python3 -I - "$CASES_FILE" "$CASES" <<'PY' > "$WORK/cases.tsv"
import json, sys
cases = json.load(open(sys.argv[1]))["cases"]
want = [c for c in sys.argv[2].split(",") if c]
for c in cases:
    if want and c["id"] not in want:
        continue
    print("|".join([c["id"], c["project"], c["repo"], c.get("fix", ""), c.get("fix_grep", ""), c["file"], c["function"], c.get("vulnerable", ""), c.get("fixed", "")]))
PY

printf '%-28s %-10s %-9s %-11s %s\n' case version verified reproduced by
while IFS='|' read -r id project repo fix fix_grep file function vulnerable fixed; do
  src="$WORK/src/$project"
  [ -d "$src/.git" ] || git clone -q "$repo" "$src"
  if [ -z "$fix" ]; then
    fix=$(git -C "$src" log --format=%H -i --grep="$fix_grep" | head -1)
  fi
  [ -n "$fix" ] || { echo "$id: fix commit not found" >&2; continue; }
  for version in $VERSIONS; do
    commit="${fixed:-$fix}"; [ "$version" = vulnerable ] && commit="${vulnerable:-$fix^}"
    log="$WORK/results/$RUN-$id-$version.log"
    tree="$WORK/trees/$id-$version"
    rm -rf "$tree"; git -C "$src" worktree prune >/dev/null 2>&1 || true
    git -C "$src" worktree add -q --detach "$tree" "$commit"
    if [ -n "$WHOLE" ]; then write_cfg ""; else write_cfg "$function"; fi
    "$BIN" "$tree" --operator bench --provider "$PROVIDER" --config "$CFG" --targeted "$file" --until reproduction >"$log" 2>&1 || true
    scan_dir=$(ls -t "$WORK"/data/scans/*/run.json 2>/dev/null | head -1 | xargs -r dirname)
    python3 -I - "$scan_dir" "$id" "$version" "$CASES_FILE" "$GRADER" "$src" "$fix" "$PROVIDER" "$WORK/results/$RUN-$id" "$ROOT/scripts" <<'PY' >> "$OUT"
import json, os, subprocess, sys
scan_dir, cid, version, cases, grader, src, fix, provider, prefix, scripts = sys.argv[1:11]
# Records that concluded nothing, read as the harness reads them.
sys.path.insert(0, scripts)
from setscore import was_interrupted, was_refused
case = next(c for c in json.load(open(cases))["cases"] if c["id"] == cid)
functions = [f.strip() for f in case["function"].split(",")]
def rows(name):
    p = os.path.join(scan_dir, name) if scan_dir else ""
    return [json.loads(l) for l in open(p) if l.strip()] if p and os.path.exists(p) else []
cands = {c["id"]: c for c in rows("candidates.jsonl")}
here = [c for c in cands.values() if c["function_name"] in functions]
verified = [c for c in here if (c.get("verification") or {}).get("verdict") in ("confirmed", "plausible")]
# Confirmed, but its trigger breaks a rule the project's documentation
# states: the pipeline sets such a point aside and never reproduces it.
documented = [c for c in verified if c["verification"].get("api_misuse_only") and c["verification"].get("contract")]
# A cluster's reproducer stands for its members: those of the cluster the
# record was made for, whose representative it is, else of the last one
# stored with its candidate as representative. A record promoted from an
# unexpected signal stands for its own candidate alone.
clusters = rows("clusters.jsonl")
by_id = {cl["id"]: cl for cl in clusters}
members = {cl["representative"]: cl["members"] for cl in clusters}
def of_case(r):
    own = by_id.get(r.get("cluster"))
    ids = [r["candidate"]] + (own["members"] if own and own["representative"] == r["candidate"] else members.get(r["candidate"], []))
    return any(i in cands and cands[i]["function_name"] in functions for i in ids)
records = [r for r in rows("reproducers.jsonl") if of_case(r)]
hits = [r for r in records if r.get("expected_matched") and r.get("outcome") != "NotReproduced"]
# Ended by the provider's safeguards, or cut short by the model: nothing
# was concluded, so these count apart from what was tried.
refused = [r for r in records if was_refused(r)]
cut = [r for r in records if was_interrupted(r) and not was_refused(r)]
def by(r):
    s = r.get("signature") or {}
    return ("%s %s" % (s.get("tool", ""), s.get("kind", ""))).strip() or r.get("outcome", "")
def matched_run(r):
    # The run a replay of the record repeats, as Reproducer::matched_run picks it.
    runs = [x for x in r.get("runs", []) if x.get("matched_expected")]
    built = [x for x in runs if (x.get("build_command") or "").strip()]
    return (built or runs or [None])[-1]
def fuzzed(r):
    m = matched_run(r)
    return m is not None and m.get("campaign") is not None
# The case's records, reproduced or not: what reproducing them cost.
ours = records
campaigns = [c for r in ours for c in r.get("fuzz", [])]
run = json.load(open(os.path.join(scan_dir, "run.json"))) if scan_dir else {}
# What the reproduction layer spent once: its own record, and the fuzzing
# setup its summary states.
import re
layer = next((s for s in run.get("stages", []) if s.get("stage") == "reproduction"), {})
fresh = lambda t: max(t.get("prompt_tokens", 0) - t.get("cached_tokens", 0), 0) + t.get("completion_tokens", 0)
setup = re.search(r"fuzzing's setup took (\d+) s and (\d+) fresh token", layer.get("summary", ""))
rec = {"case": cid, "version": version, "points": len(here), "verified": len(verified), "documented": len(documented),
       "tried": sum(1 for r in records if not was_refused(r) and not was_interrupted(r)), "refused": len(refused), "cut": len(cut),
       "reproduced": bool(hits), "by": sorted({by(r) for r in hits}),
       # A state no sanitizer reports: seen under the debugger or by the loopback peer.
       "observed": any((r.get("signature") or {}).get("tool") in ("watchpoint", "breakpoint", "peer") for r in hits),
       "peer": any(r.get("peer") for r in hits),
       "fuzzed": any(fuzzed(r) for r in hits),
       "campaigns": len(campaigns),
       "fuzz_secs": sum(c.get("seconds_run", 0) for c in campaigns),
       "repro_tokens": sum(r.get("tokens", 0) for r in ours),
       "wall_secs": sum(r.get("wall_secs", 0) for r in ours),
       "layer_secs": max(layer.get("finished_at", 0) - layer.get("started_at", 0), 0),
       "layer_tokens": fresh(layer.get("tokens", {})),
       "fuzz_setup_secs": int(setup.group(1)) if setup else 0,
       "fuzz_setup_tokens": int(setup.group(2)) if setup else 0,
       "titles": [cands[r["candidate"]]["title"] for r in hits if r["candidate"] in cands],
       "scan": os.path.basename(scan_dir) if scan_dir else None,
       "tokens": run.get("tokens", {}).get("prompt_tokens", 0) + run.get("tokens", {}).get("completion_tokens", 0),
       "status": run.get("status")}
# Graded against the fix: is one of the reproduced candidates the flaw its diff removes?
if grader and scan_dir and hits:
    diff = subprocess.run(["git", "-C", src, "show", "--format=%s%n%n%b", "-U8", fix, "--", "*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp"], capture_output=True).stdout.decode("utf-8", "replace")
    open(prefix + ".diff", "w").write(diff)
    with open(prefix + "-" + version + "-reproduced.jsonl", "w") as f:
        for r in hits:
            if r["candidate"] in cands:
                f.write(json.dumps(cands[r["candidate"]]) + "\n")
    out = subprocess.run([grader, prefix + "-" + version + "-reproduced.jsonl", case["function"], prefix + ".diff", provider], capture_output=True, text=True)
    try:
        g = json.loads(out.stdout.strip().splitlines()[-1])
        rec.update({"is_defect_fix": g.get("is_defect_fix"), "found": bool(g.get("matches")), "grade_why": g.get("why")})
    except Exception:
        rec["grade_error"] = (out.stderr or out.stdout)[-300:]
elif grader:
    rec["found"] = False
print(json.dumps(rec))
PY
    tail -1 "$OUT" | python3 -I -c 'import json,sys; r=json.loads(sys.stdin.read()); idle=not r.get("tried") and not r["reproduced"]; print("%-28s %-10s %-9s %-11s %s%s" % (r["case"], r["version"], r["verified"], "YES" if r["reproduced"] else "no", ", ".join(r["by"]) or ("- (set aside: documented behaviour)" if r["verified"] and r["documented"] == r["verified"] else "- (refused by the provider: nothing concluded)" if idle and r.get("refused") else "- (cut short by the model: nothing concluded)" if idle and r.get("cut") else "-"), " (fuzzed)" if r.get("fuzzed") else ""))'
    # Each tree is its own project to the build cache: drop its images.
    if [ -z "$KEEP" ]; then
      name=$(basename "$tree" | tr '[:upper:]' '[:lower:]')
      docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E "^ngnomes/${name}(-address-undefined|-thread|-fuzz)?:" | xargs -r docker rmi >/dev/null 2>&1 || true
    fi
  done
done < "$WORK/cases.tsv"
echo
echo "results: $OUT"
python3 -I - "$OUT" <<'PY'
import collections, json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
v = [r for r in rows if r["version"] == "vulnerable"]; f = [r for r in rows if r["version"] == "fixed"]
print("vulnerable trees: a point verified in the function on %d/%d, reproduced on %d/%d" % (sum(r["verified"] > 0 for r in v), len(v), sum(r["reproduced"] for r in v), len(v)))
print("fixed trees:      reproduced on %d/%d (should be none)" % (sum(r["reproduced"] for r in f), len(f)))
if any("found" in r for r in rows):
    gv = [r for r in v if r.get("is_defect_fix") is not False]
    print("graded against the fix: the defect itself reproduced on %d/%d vulnerable tree(s)" % (sum(bool(r.get("found")) for r in gv), len(gv)))
kinds = collections.Counter(k for r in v for k in r["by"])
if kinds:
    print("by oracle: " + ", ".join("%s ×%d" % kv for kv in kinds.most_common()))
print("set aside as documented behaviour, so never tried: %s" % (", ".join(r["case"] for r in v if r["verified"] and r["documented"] == r["verified"]) or "none"))
# Every attempt there was ended by the provider's safeguards, or cut short
# by the model: no conclusion either way.
idle = [r for r in v if not r.get("tried") and not r["reproduced"]]
refused = [r for r in idle if r.get("refused")]
cut = [r for r in idle if r.get("cut") and r not in refused]
print("verified, tried and not reproduced: %s" % (", ".join(r["case"] for r in v if r["verified"] > r["documented"] and not r["reproduced"] and r not in refused and r not in cut) or "none"))
print("refused by the provider: nothing concluded: %s" % (", ".join(r["case"] for r in refused) or "none"))
print("cut short by the model: nothing concluded: %s" % (", ".join(r["case"] for r in cut) or "none"))
print("tokens: %d (reproduction: %d fresh, %d s of wall time in the clusters; the whole layer %d fresh, %d s)" % (sum(r["tokens"] for r in rows), sum(r.get("repro_tokens", 0) for r in rows), sum(r.get("wall_secs", 0) for r in rows), sum(r.get("layer_tokens", 0) for r in rows), sum(r.get("layer_secs", 0) for r in rows)))
if any(r.get("campaigns") or r.get("fuzz_setup_secs") for r in rows):
    print("fuzzing: %d campaign(s), %d s; its setup %d s and %d fresh token(s); the match replays a campaign's input on %d/%d reproduced vulnerable tree(s)" % (sum(r.get("campaigns", 0) for r in rows), sum(r.get("fuzz_secs", 0) for r in rows), sum(r.get("fuzz_setup_secs", 0) for r in rows), sum(r.get("fuzz_setup_tokens", 0) for r in rows), sum(bool(r.get("fuzzed")) for r in v if r["reproduced"]), sum(r["reproduced"] for r in v)))
PY
