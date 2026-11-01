#!/usr/bin/env sh
# Real-world Layer 1 trials: clone a few open-source C projects and run the
# build layer against each inside Docker with a real model.
#
# Usage:  <PROVIDER>_API_KEY=... [NGNOMES_PROVIDER=anthropic] [NGNOMES_MODEL=...] \
#           scripts/trials.sh [workdir] [project ...]
# Needs:  a reachable Docker daemon, git, and a key for the chosen provider
#         (openrouter by default; anthropic, claude-code (local Claude Code
#         login, no key), openai, google, groq, deepseek, ollama (no key),
#         custom). NGNOMES_API_KEY_FILE may point at a file.
# Output: <workdir>/logs/<project>.log plus a summary table on stdout.
set -eu

WORK="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/ngnomes-trials}"
shift 2>/dev/null || true
ALL="cJSON zlib libpng curl"
PROJECTS="${*:-$ALL}"

repo_for() {
  case "$1" in
    cJSON)  echo https://github.com/DaveGamble/cJSON ;;
    zlib)   echo https://github.com/madler/zlib ;;
    libpng) echo https://github.com/pnggroup/libpng ;;
    curl)   echo https://github.com/curl/curl ;;
    sqlite) echo https://github.com/sqlite/sqlite ;;
    *) echo "unknown project: $1" >&2; exit 2 ;;
  esac
}

PROVIDER="${NGNOMES_PROVIDER:-openrouter}"
case "$PROVIDER" in
  openrouter) KEYVAR=OPENROUTER_API_KEY ;; anthropic) KEYVAR=ANTHROPIC_API_KEY ;;
  claude-code) KEYVAR= ;;
  openai) KEYVAR=OPENAI_API_KEY ;;         google) KEYVAR=GEMINI_API_KEY ;;
  groq) KEYVAR=GROQ_API_KEY ;;             deepseek) KEYVAR=DEEPSEEK_API_KEY ;;
  ollama|custom) KEYVAR= ;;                *) echo "unknown NGNOMES_PROVIDER: $PROVIDER" >&2; exit 2 ;;
esac
if [ -n "$KEYVAR" ] && [ -z "$(eval "echo \${$KEYVAR:-}")" ] && [ -z "${NGNOMES_API_KEY_FILE:-}" ]; then
  echo "$KEYVAR is not set (or set NGNOMES_API_KEY_FILE)" >&2; exit 2
fi
docker version --format '{{.Server.Version}}' >/dev/null 2>&1 || { echo "Docker daemon not reachable" >&2; exit 2; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$WORK/logs"
cargo build -q --release --manifest-path "$ROOT/Cargo.toml" -p ngnomes-cli
BIN="$ROOT/target/release/ngnomes"

printf '%-8s %-8s %-7s %s\n' project status secs summary
for p in $PROJECTS; do
  dir="$WORK/$p"
  if [ ! -d "$dir/.git" ]; then
    git clone -q --depth 1 "$(repo_for "$p")" "$dir"
  fi
  start=$(date +%s)
  if "$BIN" "$dir" --authorized "trial: public open-source project, build only" \
       --operator trials --provider "$PROVIDER" ${NGNOMES_MODEL:+--model "$NGNOMES_MODEL"} \
       ${NGNOMES_API_KEY_FILE:+--api-key-file "$NGNOMES_API_KEY_FILE"} \
       >"$WORK/logs/$p.log" 2>&1; then status=ok; else status=FAIL; fi
  secs=$(( $(date +%s) - start ))
  summary=$(grep -E '^(✓|✗) build' "$WORK/logs/$p.log" | head -1 | cut -c1-110)
  printf '%-8s %-8s %-7s %s\n' "$p" "$status" "$secs" "${summary:-$(tail -1 "$WORK/logs/$p.log")}"
done
echo
echo "logs: $WORK/logs/   images: docker image ls --filter label=ngnomes"
