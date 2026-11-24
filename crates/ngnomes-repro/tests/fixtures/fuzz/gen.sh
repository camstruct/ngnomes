#!/bin/sh
# Writes the libFuzzer fixtures of ngnomes-repro's fuzzing tests: real
# campaign logs, minimizations, single-input checks, coverage passes and a
# replay (the raw logs as `.raw`), and the sections code reads of them,
# with every path rewritten to the containers' /work and /fuzz. Run by hand wherever clang has
# libFuzzer and gcc has AddressSanitizer (a build image after a scan's
# toolchain backfill, or a workstation):
#
#   sh crates/ngnomes-repro/tests/fixtures/fuzz/gen.sh [OUT_DIR]
#
# The commands are the shapes fuzz.rs runs, with this script's scratch
# directories in the place of /work and /fuzz. The tests only read what
# it wrote, and name values of the committed run (counts, hashes, sizes):
# a new run, or one on another toolchain, writes other values, and the
# tests that name them are brought to it.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../../../src" && pwd)
out=${1:-$here}
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
W=$tmp/work
F=$tmp/fuzz
mkdir -p "$W/.ngnomes-repro" "$W/.ngnomes/build-asan" "$W/.ngnomes/build-std" "$F/seeds"
cp -R "$here/rec/." "$W/"
cp "$src/fuzz_report.awk" "$src/fuzz_cov.awk" "$F/"
cp "$src/fuzz_init.c" "$W/.ngnomes-repro/ngnomes_fuzz_init.c"
cp "$src/replay.c" "$W/.ngnomes-repro/ngnomes_replay.c"
cd "$W"

# The checks gcc 16 and clang 23 both report (fuzz::parse_ubsan_probe).
CHECKS=signed-integer-overflow,shift,integer-divide-by-zero,bounds,null,vla-bound,nonnull-attribute,returns-nonnull-attribute,bool,builtin,unreachable,object-size
PROJECT="-fsanitize=address,fuzzer-no-link,$CHECKS -fno-sanitize-recover=$CHECKS -fno-omit-frame-pointer -g -O1"
HARNESS="-fsanitize=address,fuzzer,$CHECKS -fno-sanitize-recover=$CHECKS -fno-omit-frame-pointer -g -O1"
STANDARD="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=alignment -fno-omit-frame-pointer -g -O1"
RENAMES="-DLLVMFuzzerInitialize=ngnomes_harness_init -DLLVMFuzzerCustomMutator=ngnomes_unused_mutator -DLLVMFuzzerCustomCrossOver=ngnomes_unused_crossover -DLLVMFuzzerMutate=ngnomes_unused_mutate"
# The address variant's run-time options, as a campaign changes them.
ASAN="detect_leaks=0:abort_on_error=0:handle_abort=1:symbolize=1:allocator_may_return_null=1:detect_stack_use_after_return=1:print_stacktrace=1:max_allocation_size_mb=256"
export ASAN_OPTIONS="$ASAN"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=0:symbolize=1"
export LSAN_OPTIONS="exitcode=23"
# The images have no llvm-symbolizer; campaigns symbolize with addr2line.
ASAN_SYMBOLIZER_PATH=$(command -v addr2line)
export ASAN_SYMBOLIZER_PATH
export TMPDIR="$tmp"
SEED=2716

rewrite() { sed -e "s#$W#/work#g" -e "s#$F#/fuzz#g"; }

# The reading command (fuzz::sections_command).
sections() {
    echo NGNOMES-FUZZ-HEAD; grep -E '^INFO: ' "$F/fuzz.log" | head -n 40 | head -c 4000
    echo NGNOMES-FUZZ-REPORT; awk -f "$F/fuzz_report.awk" "$F/fuzz.log"
    echo NGNOMES-FUZZ-STATUS; grep -E '^#[0-9]+[[:space:]]' "$F/fuzz.log" | tail -n 2 | sed -e 's/ MS: .*//'
    echo NGNOMES-FUZZ-ARTIFACTS; for a in "$F"/artifacts/*; do [ -f "$a" ] && echo "${a##*/} $(wc -c < "$a")"; done | head -n 20
}

# campaign NAME BINARY SECONDS [OPTION...]: one campaign
# (fuzz::campaign_command), then its log and the sections read of it.
campaign() {
    name=$1 bin=$2 secs=$3
    shift 3
    rm -rf "$F/artifacts" "$F/check" && mkdir -p "$F/artifacts" "$F/corpus" "$F/check"
    (
        ulimit -f 131072
        { timeout -k 5 $((secs + 10 + 30)) "$bin" -max_total_time="$secs" -max_len=64 -timeout=10 -rss_limit_mb=1536 -seed=$SEED \
            -detect_leaks=0 -close_fd_mask=3 -print_final_stats=1 -artifact_prefix="$F/artifacts/" "$@" "$F/corpus" "$F/seeds" 2>&1
          echo "NGNOMES-FUZZ-EXIT $?"; } | grep -v 'WARNING: AddressSanitizer failed to allocate' | head -c 67108864 > "$F/fuzz.log"
    ) || true
    rewrite < "$F/fuzz.log" > "$out/$name.raw"
    sections | rewrite > "$out/$name.sections"
    echo "$name: $(tail -n 1 "$F/fuzz.log")"
}

# coverage NAME BINARY BASENAME: the coverage pass over the corpus
# (fuzz::coverage_command).
coverage() {
    timeout -k 5 30 "$2" -runs=0 -print_coverage=1 -timeout=10 -rss_limit_mb=1536 -detect_leaks=0 \
        -close_fd_mask=3 -artifact_prefix="$F/check/" "$F/corpus" "$F/seeds" > "$F/cov.log" 2>&1 || true
    rewrite < "$F/cov.log" > "$out/$1.cov.raw"
    awk -v f="$3" -f "$F/fuzz_cov.awk" "$F/cov.log" | head -c 131072 | rewrite > "$out/$1.cov"
}

# minimize NAME BINARY ARTIFACT SECONDS: shrink a crash (fuzz::minimize_command).
minimize() {
    rm -rf "$F/min" && mkdir -p "$F/min"
    ASAN_OPTIONS="$ASAN:dedup_token_length=3" timeout -k 5 "$4" "$2" -minimize_crash=1 -max_total_time=10 -runs=1000000 -timeout=10 -rss_limit_mb=1536 \
        -detect_leaks=0 -close_fd_mask=3 -artifact_prefix="$F/min/" "$F/artifacts/$3" > "$F/min.log" 2>&1 || true
    rewrite < "$F/min.log" > "$out/$1.min.raw"
    grep -E "^CRASH_MIN: '[^']+' \([0-9]+ bytes\) caused a crash|^CRASH_MIN: failed to minimize beyond|mismatch in dedup tokens" "$F/min.log" | tail -n 3 | rewrite > "$out/$1.min"
}

# kept: the input a minimization left (fuzz::parse_minimize).
kept() {
    k=$(grep -E "^CRASH_MIN: failed to minimize beyond" "$F/min.log" | tail -n 1 | sed -e 's/^CRASH_MIN: failed to minimize beyond //' -e 's/ ([0-9]* bytes), exiting$//')
    [ -n "$k" ] || k=$(grep -E "^CRASH_MIN: '[^']+' \([0-9]+ bytes\) caused a crash" "$F/min.log" | tail -n 1 | sed -e "s/^CRASH_MIN: '//" -e "s/' (.*//")
    echo "$k"
}

# check NAME BINARY INPUT: one input alone (fuzz::check_command).
check() {
    rm -rf "$F/check" && mkdir -p "$F/check"
    { timeout -k 5 40 "$2" -timeout=10 -rss_limit_mb=1536 -detect_leaks=0 -close_fd_mask=3 -artifact_prefix="$F/check/" "$3" 2>&1; echo "NGNOMES-FUZZ-EXIT $?"; } > "$F/one.log" || true
    awk -f "$F/fuzz_report.awk" "$F/one.log" | head -c 65536 | rewrite > "$out/$1.check"
}

hex() { od -An -tx1 -v "$1" | tr -d ' \n' | fold -w 64; echo; }

# replay NAME HARNESS INPUT: the input through the harness and code's main,
# against the standard build compiled by gcc (fuzz::replay_commands).
replay() {
    gcc $STANDARD ".ngnomes-repro/$2" .ngnomes-repro/ngnomes_replay.c -o ".ngnomes-repro/ngnomes_replay-$1" -Iinclude .ngnomes/build-std/librec.a
    { echo "# nGnomes fuzz input"; hex "$3"; } > ".ngnomes-repro/$1.hex"
    ASAN_OPTIONS="$ASAN_OPTIONS:detect_leaks=0:max_allocation_size_mb=256" ".ngnomes-repro/ngnomes_replay-$1" ".ngnomes-repro/$1.hex" > "$tmp/replay.out" 2> "$tmp/replay.err" && echo "exit 0" >> "$tmp/replay.err" || echo "exit $?" >> "$tmp/replay.err"
    rewrite < "$tmp/replay.err" > "$out/$1.replay"
}

clang -fsanitize=address -fno-omit-frame-pointer -g -O1 -c .ngnomes-repro/ngnomes_fuzz_init.c -o .ngnomes-repro/ngnomes_fuzz_init.o

# ---- rec: the project the tool-flow tests are about -------------------------
clang $PROJECT -Iinclude -c src/rec.c -o .ngnomes/build-asan/rec.o
clang $PROJECT -Iinclude -c src/legacy/rec.c -o .ngnomes/build-asan/legacy_rec.o
ar rcs .ngnomes/build-asan/librec.a .ngnomes/build-asan/rec.o .ngnomes/build-asan/legacy_rec.o
gcc $STANDARD -Iinclude -c src/rec.c -o .ngnomes/build-std/rec.o
gcc $STANDARD -Iinclude -c src/legacy/rec.c -o .ngnomes/build-std/legacy_rec.o
ar rcs .ngnomes/build-std/librec.a .ngnomes/build-std/rec.o .ngnomes/build-std/legacy_rec.o
h=$(sha256sum "$here/harness.c" | cut -c1-8)
a=$(sha256sum "$here/harness_avoid.c" | cut -c1-8)
cp "$here/harness.c" ".ngnomes-repro/fuzz-$h.c"
cp "$here/harness_avoid.c" ".ngnomes-repro/fuzz-$a.c"
clang $HARNESS ".ngnomes-repro/fuzz-$h.c" .ngnomes-repro/ngnomes_fuzz_init.o -o .ngnomes-repro/fuzzer-rec -Iinclude .ngnomes/build-asan/librec.a
clang $HARNESS ".ngnomes-repro/fuzz-$a.c" .ngnomes-repro/ngnomes_fuzz_init.o -o .ngnomes-repro/fuzzer-avoid -Iinclude .ngnomes/build-asan/librec.a

# From no seeds the campaign finds rec_body's overflow (inlined into rec_parse).
rm -rf "$F/corpus" "$F/seeds" && mkdir -p "$F/seeds"
campaign rec-candidate .ngnomes-repro/fuzzer-rec 60
art=$(ls "$F/artifacts" | grep '^crash-' | head -n 1)
cp "$F/artifacts/$art" "$out/rec-candidate.input"
minimize rec-candidate .ngnomes-repro/fuzzer-rec "$art" 60
k=$(kept)
cp "$k" "$out/rec-candidate.min.input"
check rec-candidate-min .ngnomes-repro/fuzzer-rec "$k"
replay rec-candidate "fuzz-$h.c" "$out/rec-candidate.min.input"
replay rec-candidate-found "fuzz-$h.c" "$out/rec-candidate.input"
# From a record that starts with X, it finds the shallow overflow in rec_other.
rm -rf "$F/corpus" "$F/seeds" && mkdir -p "$F/seeds"
printf 'X\000' > "$F/seeds/s0"
campaign rec-elsewhere .ngnomes-repro/fuzzer-rec 60
art=$(ls "$F/artifacts" | grep '^crash-' | head -n 1)
check rec-elsewhere-found .ngnomes-repro/fuzzer-rec "$F/artifacts/$art"
coverage rec-elsewhere .ngnomes-repro/fuzzer-rec rec.c
# A harness that keeps off that path, from the tree's seed: rec_body's
# overflow in seven bytes, which no shorter input has.
rm -rf "$F/corpus" "$F/seeds" && mkdir -p "$F/seeds"
cp test/data/ok.rec "$F/seeds/s0"
campaign rec-avoid .ngnomes-repro/fuzzer-avoid 60
art=$(ls "$F/artifacts" | grep '^crash-' | head -n 1)
cp "$F/artifacts/$art" "$out/rec-avoid.input"
minimize rec-avoid .ngnomes-repro/fuzzer-avoid "$art" 60
coverage rec-avoid .ngnomes-repro/fuzzer-avoid rec.c
replay rec-avoid "fuzz-$a.c" "$out/rec-avoid.input"
# An input that does not crash.
replay rec-ok "fuzz-$h.c" test/data/ok.rec
# Nothing found: a harness that hands over six bytes at most reaches
# rec_body, and never with a length past what it allocates.
cat > .ngnomes-repro/fuzz-short.c <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include "rec.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 0 && data[0] == 'X')
        return 0;
    rec_parse(data, size < 6 ? size : 6);
    rec_legacy_parse(data, size);
    return 0;
}
EOF
clang $HARNESS .ngnomes-repro/fuzz-short.c .ngnomes-repro/ngnomes_fuzz_init.o -o .ngnomes-repro/fuzzer-short -Iinclude .ngnomes/build-asan/librec.a
rm -rf "$F/corpus"
campaign rec-nothing .ngnomes-repro/fuzzer-short 5
coverage rec-nothing .ngnomes-repro/fuzzer-short rec.c
# The legacy format alone, for the campaigns that only need to run.
cat > .ngnomes-repro/fuzz-legacy.c <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include "rec.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    rec_legacy_parse(data, size);
    return 0;
}
EOF
clang $HARNESS .ngnomes-repro/fuzz-legacy.c .ngnomes-repro/ngnomes_fuzz_init.o -o .ngnomes-repro/fuzzer-legacy -Iinclude .ngnomes/build-asan/librec.a
# A harness that faults itself.
cat > .ngnomes-repro/fuzz-fault.c <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "rec.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char head[4];
    if (size > 0 && data[0] == 'X')
        return 0;
    memcpy(head, data, size);
    rec_parse(data, size);
    return head[0] == 0;
}
EOF
clang $HARNESS .ngnomes-repro/fuzz-fault.c .ngnomes-repro/ngnomes_fuzz_init.o -o .ngnomes-repro/fuzzer-fault -Iinclude .ngnomes/build-asan/librec.a
rm -rf "$F/corpus" "$F/seeds" && mkdir -p "$F/seeds"
campaign rec-harness-fault .ngnomes-repro/fuzzer-fault 60
# A project harness whose initializer sets libFuzzer's options: built
# without the renames, it runs with its own seed; with them, code's
# initializer calls it and libFuzzer keeps code's options.
t=$(sha256sum fuzz/rec_fuzzer.c | cut -c1-8)
cp fuzz/rec_fuzzer.c ".ngnomes-repro/tree-$t-rec_fuzzer.c"
clang $HARNESS -Ifuzz ".ngnomes-repro/tree-$t-rec_fuzzer.c" -o .ngnomes-repro/fuzzer-init -Iinclude .ngnomes/build-asan/librec.a
cp test/data/ok.rec "$F/seeds/s0"
rm -rf "$F/corpus"
campaign init-seed .ngnomes-repro/fuzzer-init 5
clang $HARNESS $RENAMES -Ifuzz ".ngnomes-repro/tree-$t-rec_fuzzer.c" .ngnomes-repro/ngnomes_fuzz_init.o -o .ngnomes-repro/fuzzer-renamed -Iinclude .ngnomes/build-asan/librec.a
rm -rf "$F/corpus"
campaign init-renamed .ngnomes-repro/fuzzer-renamed 5
# libFuzzer's fork mode, which no campaign runs.
rm -rf "$F/corpus"
campaign fork .ngnomes-repro/fuzzer-legacy 5 -fork=1

# ---- big: 1,200 functions in twelve files of a shared library ----------------
mkdir -p big
: > big/big.h
i=0
while [ $i -lt 1200 ]; do echo "int big_f$i(const unsigned char *d, unsigned long n);" >> big/big.h; i=$((i + 1)); done
echo "int big_dispatch(const unsigned char *d, unsigned long n);" >> big/big.h
k=0
while [ $k -lt 12 ]; do
    {
        echo '#include <stdlib.h>'
        echo '#include <string.h>'
        echo '#include "big.h"'
        i=$((k * 100))
        while [ $i -lt $(((k + 1) * 100)) ]; do
            if [ $i -eq 777 ]; then
                echo "int big_f$i(const unsigned char *d, unsigned long n) {"
                echo "    unsigned char *b = malloc(8);"
                echo "    if (!b) return -1;"
                echo "    if (n > 2 && d[2] == 'Z') memcpy(b, d, n + 6);"
                echo "    int r = b[0];"
                echo "    free(b);"
                echo "    return r;"
                echo "}"
            else
                echo "int big_f$i(const unsigned char *d, unsigned long n) { int s = $i; for (unsigned long j = 2; j < n && j < 6; j++) s += d[j] ^ $((i % 251)); return s % $((i + 3)); }"
            fi
            i=$((i + 1))
        done
        if [ $k -eq 0 ]; then
            echo "int big_dispatch(const unsigned char *d, unsigned long n) {"
            echo "    if (n < 2) return 0;"
            echo "    switch (d[0] << 8 | d[1]) {"
            i=0
            while [ $i -lt 1200 ]; do echo "    case $i: return big_f$i(d, n);"; i=$((i + 1)); done
            echo "    }"
            echo "    return 0;"
            echo "}"
        fi
    } > "big/big$k.c"
    k=$((k + 1))
done
objs=""
k=0
while [ $k -lt 12 ]; do clang $PROJECT -fPIC -Ibig -c "big/big$k.c" -o ".ngnomes/build-asan/big$k.o"; objs="$objs .ngnomes/build-asan/big$k.o"; k=$((k + 1)); done
clang $PROJECT -shared $objs -o .ngnomes/build-asan/libbig.so
cat > .ngnomes-repro/fuzz-big.c <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include "big.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    big_dispatch(data, size);
    return 0;
}
EOF
clang $HARNESS .ngnomes-repro/fuzz-big.c .ngnomes-repro/ngnomes_fuzz_init.o -o .ngnomes-repro/fuzzer-big -Ibig -L.ngnomes/build-asan -lbig -Wl,-rpath,.ngnomes/build-asan
rm -rf "$F/corpus" "$F/seeds" && mkdir -p "$F/seeds"
campaign big-crash .ngnomes-repro/fuzzer-big 60
coverage big-crash .ngnomes-repro/fuzzer-big big7.c
# Thousands of status and NEW_FUNC lines lie between the log's start and its
# end; the sections are read from those two, and the fixture keeps them.
lines=$(wc -l < "$out/big-crash.raw")
awk -v n="$lines" 'NR <= 100 || NR > n - 150' "$out/big-crash.raw" > "$tmp/big.raw" && mv "$tmp/big.raw" "$out/big-crash.raw"
# Run from another directory, the relative rpath finds no library.
(cd .ngnomes-repro && campaign big-nostart ./fuzzer-big 5)

# ---- misc: the other ways a campaign ends -------------------------------------
cat > misc.c <<'EOF'
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static char *held[16];

int misc_parse(const unsigned char *d, size_t n) {
    if (n < 4)
        return 0;
#if defined(END_HANG)
    if (memcmp(d, "HANG", 4) == 0) {
        volatile int spin = 1;
        while (spin) {
        }
    }
#elif defined(END_OOM)
    if (memcmp(d, "OOM!", 4) == 0)
        for (int i = 0; i < 16; i++) {
            held[i] = malloc(64 << 20);
            if (held[i])
                memset(held[i], 1, 64 << 20);
        }
#elif defined(END_EXIT)
    if (memcmp(d, "EXIT", 4) == 0)
        exit(0);
#elif defined(END_OVER)
    if (memcmp(d, "OVER", 4) == 0)
        ((unsigned char *)d)[0] = 0;
#elif defined(END_TRAP)
    if (memcmp(d, "TRAP", 4) == 0)
        __builtin_trap();
#elif defined(END_ABRT)
    if (memcmp(d, "ABRT", 4) == 0)
        abort();
#endif
    return d[0] + (held[0] != 0);
}
EOF
cat > .ngnomes-repro/fuzz-misc.c <<'EOF'
#include <stddef.h>
#include <stdint.h>

int misc_parse(const unsigned char *d, size_t n);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    misc_parse(data, size);
    return 0;
}
EOF
for end in HANG OOM EXIT OVER TRAP ABRT; do
    clang $PROJECT -DEND_$end -c misc.c -o ".ngnomes/build-asan/misc-$end.o"
    clang $HARNESS .ngnomes-repro/fuzz-misc.c .ngnomes-repro/ngnomes_fuzz_init.o ".ngnomes/build-asan/misc-$end.o" -o ".ngnomes-repro/fuzzer-$end"
done
rm -rf "$F/corpus" "$F/seeds" && mkdir -p "$F/seeds"
campaign end-timeout .ngnomes-repro/fuzzer-HANG 60 -timeout=2
rm -rf "$F/corpus"
campaign end-oom .ngnomes-repro/fuzzer-OOM 60 -rss_limit_mb=512
rm -rf "$F/corpus"
campaign end-exit .ngnomes-repro/fuzzer-EXIT 60
rm -rf "$F/corpus"
campaign end-overwrite .ngnomes-repro/fuzzer-OVER 60
rm -rf "$F/corpus"
campaign end-trap .ngnomes-repro/fuzzer-TRAP 60
rm -rf "$F/corpus"
campaign end-abort .ngnomes-repro/fuzzer-ABRT 60
# The fuzzer killed from outside before its time was up, as the memory
# limit's killer does: no artifact, no Done line.
rm -rf "$F/corpus"
( sleep 3; pkill -KILL -f "^.ngnomes-repro/fuzzer-legacy -max_total_time=60 " ) &
campaign end-killed .ngnomes-repro/fuzzer-legacy 60
wait
# libFuzzer with no instrumented code at all.
clang -fsanitize=address -fno-omit-frame-pointer -g -O1 -c .ngnomes-repro/fuzz-misc.c -o .ngnomes-repro/plain-harness.o
clang -fsanitize=address -fno-omit-frame-pointer -g -O1 -c misc.c -o .ngnomes/build-asan/misc-plain.o
clang -fsanitize=address,fuzzer .ngnomes-repro/plain-harness.o .ngnomes/build-asan/misc-plain.o -o .ngnomes-repro/fuzzer-plain
rm -rf "$F/corpus"
campaign end-nocoverage .ngnomes-repro/fuzzer-plain 5

# ---- drift: a minimization that would end at another defect ------------------
cat > drift.c <<'EOF'
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) int deep_f1(const uint8_t *d, size_t n) {
    char *b = malloc(8);
    memcpy(b, d, n);
    int r = b[0];
    free(b);
    return r;
}

__attribute__((noinline)) int shallow_f2(const uint8_t *d, size_t n) {
    volatile int *p = 0;
    if (n > 1 && d[1] == 'B')
        return *p;
    return 0;
}
EOF
cat > .ngnomes-repro/fuzz-drift.c <<'EOF'
#include <stddef.h>
#include <stdint.h>

int deep_f1(const uint8_t *d, size_t n);
int shallow_f2(const uint8_t *d, size_t n);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size >= 2 && data[0] == 'A') {
        if (size > 8)
            return deep_f1(data, size);
        return shallow_f2(data, size);
    }
    return 0;
}
EOF
clang $PROJECT -c drift.c -o .ngnomes/build-asan/drift.o
clang $HARNESS .ngnomes-repro/fuzz-drift.c .ngnomes-repro/ngnomes_fuzz_init.o .ngnomes/build-asan/drift.o -o .ngnomes-repro/fuzzer-drift
rm -rf "$F/artifacts" && mkdir -p "$F/artifacts"
printf 'ABBBBBBBBBBBBBBBBBBBBBBBBBBBBB' > "$F/artifacts/crash-0000000000000000000000000000000000000030"
minimize drift .ngnomes-repro/fuzzer-drift crash-0000000000000000000000000000000000000030 60
# One the inner timeout cut short.
awk 'BEGIN { printf "A"; for (i = 0; i < 1999; i++) printf "B" }' > "$F/artifacts/crash-0000000000000000000000000000000000002000"
minimize drift-cut .ngnomes-repro/fuzzer-drift crash-0000000000000000000000000000000000002000 1
rm -f "$out/drift-cut.min.raw" "$out/rec-candidate.min.raw" "$out/rec-avoid.min.raw"

echo "fixtures written to $out ($(clang --version | head -n 1); $(gcc --version | head -n 1))"
