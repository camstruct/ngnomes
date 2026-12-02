//! Live: the hang sampler under a real debugger, through the host backend
//! and in a container.
//!
//! Each case builds a small program in a directory of its own and runs it
//! with `execute_run` for a candidate that predicts a hang, so the
//! program starts as gdb's child and is stopped twice before its time
//! limit. The host cases run only where gdb with Python scripting and a C
//! compiler are installed and the kernel lets a process trace its own
//! child; elsewhere the test says why and passes. The container case runs
//! only when a Docker daemon answers and `NGNOMES_LIVE_HANG_IMAGE` names an
//! image with gdb (with Python scripting) and cc: a scan's variant image
//! with the debugger in it, or `FROM ubuntu:24.04` with `gdb gcc libc6-dev`
//! installed. Its debugger is the one reproduction runs under, which need
//! not be the host's.

use std::path::{Path, PathBuf};

use ngnomes_core::config::SandboxConfig;
use ngnomes_core::domain::{now, CodeLocation, Cwe, CweFamily, ExpectedSignal, PeerListener, PeerReply, PeerScript, ReproOutcome, RunRecord, Severity, VulnerabilityCandidate};
use ngnomes_repro::sanitize::{BuildDirs, Variant};
use ngnomes_repro::tools::{execute_run, Evidence, RunSettings, Target};
use ngnomes_sandbox::{DockerProvider, HostSandbox, ResourceLimits, Sandbox, SandboxProvider, SandboxSpec};
use ngnomes_store::MemoryStore;
use uuid::Uuid;

const LIB: &str = "#include <poll.h>
#include <pthread.h>
#include <unistd.h>
volatile unsigned long ticks;
int lib_spin(int n) {
    while (n >= 0) {
        ticks++;
        if (ticks == 0) n--;
    }
    return n;
}
int lib_again(void) {
    ticks++;
    return -11;
}
int lib_wait(int fd) {
    struct pollfd p = { fd, POLLIN, 0 };
    return poll(&p, 1, -1);
}
static pthread_mutex_t a = PTHREAD_MUTEX_INITIALIZER, b = PTHREAD_MUTEX_INITIALIZER;
void lib_lock(int first) {
    pthread_mutex_t *x = first ? &a : &b, *y = first ? &b : &a;
    pthread_mutex_lock(x);
    usleep(200000);
    pthread_mutex_lock(y);
    pthread_mutex_unlock(y);
    pthread_mutex_unlock(x);
}
void lib_each(void (*cb)(void)) {
    ticks++;
    cb();
}
void lib_loop(int (*cb)(int)) {
    for (;;) ticks += cb(1);
}
#include <time.h>
void lib_busy(long ms) {
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    do { for (int i = 0; i < 1000000; i++) ticks++; clock_gettime(CLOCK_MONOTONIC, &b); } while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < ms);
}
struct node { struct node *next, *child; int value; };
static volatile long visited;
int lib_walk(struct node *n) {
    int sum = 0;
    while (n) {
        visited++;
        sum += n->value;
        if (n->child) sum += lib_walk(n->child);
        n = n->next;
    }
    return sum;
}
#include <signal.h>
int lib_trap(int n) {
    raise(SIGTRAP);
    return lib_spin(n);
}
long lib_items(long n, int (*cb)(int)) {
    long sum = 0;
    for (long i = 0; i < n; i++) {
        for (int k = 0; k < 2000; k++) ticks++;
        sum += cb((int)i);
    }
    return sum;
}
int lib_rec(int n) {
    if (n == 0) for (;;) ticks++;
    return lib_rec(n - 1) + 1;
}
int lib_deep(int n) {
    return lib_rec(n);
}
int lib_step(int n) {
    for (int i = 0; i < 1000; i++) ticks += n;
    return n;
}
int lib_loop2(int (*cb)(int), int outer) {
    if (!outer)
        return 1;
    for (;;) {
        for (int k = 0; k < 20000000; k++)
            ticks++;
        cb(1);
    }
}
";

/// The project's inline interface over its out-of-line functions: a driver
/// built with optimisation has the wrapper compiled into its own code, and
/// the call it makes into the project is the driver frame's own.
const WRAP: &str = "int lib_spin(int n);
struct node;
int lib_walk(struct node *n);
static inline int lib_spin_wrap(int n) {
    return lib_spin(n) + 1;
}
static inline int lib_walk_wrap(struct node *n) {
    return lib_walk(n) + 1;
}
";

/// A project header's inline helper, which a driver computes an argument
/// with.
const NUM: &str = "static inline int lib_num(const char *s) {
    return (s[0] - '0') * 10 + (s[1] - '0');
}
";

/// The project's inline reader, which loops around its out-of-line step.
const WRAP2: &str = "int lib_step(int n);
static inline int lib_loop_wrap(int n) {
    int r = 0;
    for (;;) {
        r += lib_step(n);
        if (r < 0) break;
    }
    return r;
}
";

/// The project's own program: its main processes its argument.
const PROG: &str = "#include <stdlib.h>
int lib_spin(int n);
static void process(int x) {
    lib_spin(x);
}
int main(int argc, char **argv) {
    process(argc > 1 ? atoi(argv[1]) : 1);
    return 0;
}
";

/// A routine of the project's in assembly, with no unwinding information,
/// that runs the project's C code on a stack of its own (x86-64).
const TRAMP: &str = "volatile unsigned long tramp_ticks;
static char tramp_stack[65536] __attribute__((aligned(16)));
char *tramp_top = tramp_stack + sizeof tramp_stack;
void lib_tramp_spin(void) { for (;;) tramp_ticks++; }
void lib_lost(void) { __asm__ volatile(\"mov $0x10, %%rbp\\n1: incq tramp_ticks(%%rip)\\n jmp 1b\" ::: \"memory\"); }
__asm__(\".text\\n.globl lib_tramp\\n.type lib_tramp,@function\\nlib_tramp:\\n  push %rbx\\n  mov %rsp,%rbx\\n  mov tramp_top(%rip),%rsp\\n  xor %ebp,%ebp\\n  call lib_tramp_spin\\n  mov %rbx,%rsp\\n  pop %rbx\\n  ret\\n.size lib_tramp,.-lib_tramp\\n\");
";

/// A driver whose callback is a source of its own, built in a step of its
/// own (`CALLBACK`): with that step's flags, the callback has line
/// information or none.
const SPLIT: &str = "void lib_each(void (*cb)(void));
void wait_cb(void);
int main(void) {
    lib_each(wait_cb);
    return 0;
}
";

const CALLBACK: &str = "volatile unsigned long waited;
void wait_cb(void) {
    for (;;) waited++;
}
";

/// A driver that calls the project's inline wrappers, built with -O1.
const WRAPPED: &str = "#include <string.h>
#include \"../src/wrap.h\"
struct node { struct node *next, *child; int value; };
int main(int argc, char **argv) {
    static struct node leaf = {0, 0, 1}, a, b;
    a.next = &b; a.child = &leaf; b.next = &a; b.child = &leaf;
    if (argc > 1 && !strcmp(argv[1], \"walk\")) return lib_walk_wrap(&a);
    return lib_spin_wrap(1);
}
";

/// A driver whose helper ends in a sibling call into the recursive walk,
/// which at -O2 is a jump: its frame made no call instruction.
const TAIL: &str = "#include <stdio.h>
struct node { struct node *next, *child; int value; };
int lib_walk(struct node *n);
__attribute__((noinline)) int walk_from(struct node *n) { return lib_walk(n); }
int main(void) {
    static struct node leaf = {0, 0, 1}, a, b;
    a.next = &b; a.child = &leaf; b.next = &a; b.child = &leaf;
    int r = walk_from(&a);
    printf(\"%d\\n\", r);
    return 0;
}
";

/// A timer-and-jump driver whose helper ends in a sibling call (a jump, at
/// -O2) into the candidate, which main calls from two lines: the first
/// attempt from one, every later one from the other.
const TAIL2: &str = "#include <setjmp.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/time.h>
int lib_spin(int n);
__attribute__((noinline)) int spin_from(int n) { return lib_spin(n); }
static sigjmp_buf env;
static void on_alarm(int s) { (void)s; siglongjmp(env, 1); }
static void arm(long ms) { struct itimerval t = { {0, 0}, {ms / 1000, (ms % 1000) * 1000} }; setitimer(ITIMER_REAL, &t, 0); }
int main(int argc, char **argv) {
    long first = argc > 1 ? atol(argv[1]) : 3500, then = argc > 2 ? atol(argv[2]) : 300;
    volatile int r = 0;
    signal(SIGALRM, on_alarm);
    if (sigsetjmp(env, 1) == 0) { arm(first); r += spin_from(1) * 3; }
    for (;;)
        if (sigsetjmp(env, 1) == 0) { arm(then); r += spin_from(2) + 7; }
    return r;
}
";

/// A driver that loops around calls of a bounded candidate through a
/// sibling-call helper, from two lines.
const ALT: &str = "#include <stdlib.h>
void lib_busy(long ms);
__attribute__((noinline)) void run_one(long ms) { lib_busy(ms); }
int main(int argc, char **argv) {
    long a = argc > 1 ? atol(argv[1]) : 700, b = argc > 2 ? atol(argv[2]) : 700;
    for (;;) {
        run_one(a);
        run_one(b);
    }
}
";

/// A driver that calls the project's inline reader (`WRAP2`) once.
const LOOPWRAP: &str = "#include \"../src/wrap2.h\"
int main(void) {
    return lib_loop_wrap(1);
}
";

/// A driver whose helper, in a source of its own, loops around calls of a
/// bounded candidate from two branches, one computing the argument with
/// the project's inline helper (`NUM`): clang at -O1 sinks the calls into
/// one with no line, which the debugger reads as the helper's line in the
/// project's header.
const DRIVE: &str = "#include <string.h>
#include \"../src/num.h\"
void lib_busy(long ms);
void drive(int argc, char **argv) {
    for (;;) {
        if (argc > 2 && !strcmp(argv[1], \"num\"))
            lib_busy(lib_num(argv[2]));
        else
            lib_busy(300);
    }
}
";
const MAIN2: &str = "void drive(int argc, char **argv);
int main(int argc, char **argv) {
    drive(argc, argv);
    return 0;
}
";

/// One call of the candidate from two branches of main, one computing its
/// argument with the project's inline helper: under clang, one call with
/// no line.
const ONCE2: &str = "#include <stdio.h>
#include \"../src/num.h\"
int lib_spin(int n);
int main(int argc, char **argv) {
    int r;
    if (argc < 2)
        r = lib_spin(1);
    else
        r = lib_spin(lib_num(argv[1]));
    printf(\"%d\\n\", r);
    return 0;
}
";

/// A driver that starts `n` threads that wait, in its own code or (`wait`)
/// in the project's, and one that spins in the candidate, before them or
/// after them (`last`).
const THREADS: &str = "#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int lib_spin(int n);
int lib_wait(int fd);
static int fds[2], in_project;
static void *idle(void *a) { (void)a; if (in_project) lib_wait(fds[0]); for (;;) pause(); return 0; }
static void *spinner(void *a) { (void)a; lib_spin(1); return 0; }
int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 70, last = argc > 2 && !strcmp(argv[2], \"last\");
    pthread_t t, s;
    in_project = argc > 3 && !strcmp(argv[3], \"wait\");
    if (pipe(fds)) return 2;
    if (!last) pthread_create(&s, 0, spinner, 0);
    for (int i = 0; i < n; i++) pthread_create(&t, 0, idle, 0);
    if (last) pthread_create(&s, 0, spinner, 0);
    pthread_join(s, 0);
    return 0;
}
";

/// Two threads that call the candidate through one sibling-call helper
/// (`run`), from the one call instruction of a helper of their own
/// (`step`, which does something after the call, so that the call is no
/// jump): the first once, spinning in it; the other again and again every
/// ten milliseconds, its calls returning at once to where the first's
/// would. The loop calls `step` and not `run`: at -O2 gcc puts the loop's
/// first call apart from the others, and the calls after the first stop
/// would return elsewhere.
const TWO: &str = "#include <pthread.h>
#include <unistd.h>
int lib_spin(int n);
static volatile int steps;
__attribute__((noinline)) int run(int n) { return lib_spin(n); }
__attribute__((noinline)) void step(int n) { run(n); steps++; }
static void *worker(void *a) {
    int n = (int)(long)a;
    for (;;) {
        step(n);
        if (n > 0) return 0;
        usleep(10000);
    }
}
int main(void) {
    pthread_t a, b;
    pthread_create(&a, 0, worker, (void *)1L);
    usleep(100000);
    pthread_create(&b, 0, worker, (void *)-1L);
    pthread_join(a, 0);
    return 0;
}
";

/// Two threads: one loops around a short call of the project's, whose
/// watch is taken out soon after the first stop, once that call has ended;
/// the other makes one call of 700 ms, which returns after the first stop,
/// and then only sleeps.
const SCOPE: &str = "#include <pthread.h>
#include <unistd.h>
int lib_step(int n);
void lib_busy(long ms);
static void *retirer(void *a) { (void)a; for (;;) lib_step(1); return 0; }
static void *once(void *a) { (void)a; usleep(2700000); lib_busy(700); for (;;) pause(); return 0; }
int main(void) {
    pthread_t r, w;
    pthread_create(&w, 0, once, 0);
    pthread_create(&r, 0, retirer, 0);
    pthread_join(w, 0);
    return 0;
}
";

/// The project's loop, which never ends: it calls the application's hook
/// every `every` rounds, so the hook's return lands where every round of
/// the loop joins (the branch that skips the call jumps there).
const JOIN: &str = "struct loop { unsigned long every; void (*hook)(struct loop *, unsigned long); };
volatile unsigned long join_sink;
/* The project's loop: the hook's return lands where every round joins. */
void lib_join(struct loop *l)
{
    unsigned long n = 0;
    for (;;) {
        join_sink += n;
        if (++n % l->every == 0)
            l->hook(l, n);
    }
}
";

/// The driver of `JOIN`: the hook's first call works until the seconds its
/// argument names, past the first stop, and then asks to be called far
/// less often, so the project's loop runs on its own to the limit.
const JOINED: &str = "#include <stdlib.h>
#include <time.h>
struct loop { unsigned long every; void (*hook)(struct loop *, unsigned long); };
void lib_join(struct loop *l);
static struct timespec t0;
static double until;
static volatile unsigned long work;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (t.tv_sec - t0.tv_sec) + (t.tv_nsec - t0.tv_nsec) / 1e9; }
static void hook(struct loop *l, unsigned long n) {
    for (unsigned long i = 1;; i++) {
        work += i + n;
        if (i % (1UL << 20) == 0 && now() >= until)
            break;
    }
    l->every = 1UL << 40;
}
int main(int argc, char **argv) {
    clock_gettime(CLOCK_MONOTONIC, &t0);
    until = argc > 1 ? strtod(argv[1], 0) : 1;
    struct loop l = { 1, hook };
    lib_join(&l);
    return 0;
}
";

/// The project's loop calls back into the driver, which calls the project
/// again through the same call instruction, from a deeper frame: that call
/// returns at once, to where the outer one would.
const REENTER: &str = "int lib_loop2(int (*cb)(int), int outer);
int drv(int outer);
static int cb(int x) { (void)x; return drv(0); }
__attribute__((noinline)) int drv(int outer) {
    int r = lib_loop2(cb, outer);
    return r + 1;
}
int main(void) { return drv(1); }
";

/// The project's loop, which calls the application's hook by its name.
const HOOK: &str = "volatile unsigned long hook_ticks;
int user_hook(int i);
long lib_loop_hook(long n) {
    long sum = 0;
    for (long i = 0; i < n; i++) {
        for (int k = 0; k < 2000; k++) hook_ticks++;
        sum += user_hook((int)i);
    }
    return sum;
}
";

/// A driver whose hook ends in a sibling call (a jump, at -O2) into its own
/// work, which is light until half a second before the limit and then
/// takes a millisecond a call: the limit finds the thread inside the hook,
/// which returns at once.
const HOOKED: &str = "#include <stdlib.h>
#include <time.h>
long lib_loop_hook(long n);
static struct timespec began;
static long heavy_after;
static volatile unsigned long worked;
static long since(void) {
    struct timespec n;
    clock_gettime(CLOCK_MONOTONIC, &n);
    return (n.tv_sec - began.tv_sec) * 1000 + (n.tv_nsec - began.tv_nsec) / 1000000;
}
__attribute__((noinline)) int work(int i) {
    if (since() > heavy_after) for (int k = 0; k < 400000; k++) worked++;
    return i;
}
int user_hook(int i) { return work(i + 1); }
int main(int argc, char **argv) {
    heavy_after = argc > 1 ? atol(argv[1]) : 3500;
    clock_gettime(CLOCK_MONOTONIC, &began);
    return (int)lib_loop_hook(1L << 60);
}
";

/// A project header's inline wrapper whose call is a sibling call.
const WRAPB: &str = "int lib_spin(int n);
static inline int lib_wrap_spin(int n) {
    return lib_spin(n);
}
";

/// A driver helper that inlines the wrapper (`WRAPB`) and so jumps, at -O2,
/// from the wrapper's inlined code into the candidate; main keeps what it
/// returns, so main's own call of it is no jump.
const ONCE3: &str = "#include \"../src/wrapb.h\"
__attribute__((noinline)) int hws(int n) { return lib_wrap_spin(n); }
int main(void) {
    volatile int r = hws(1);
    return r;
}
";

/// The project's reader loop, as a shared object of its own: a reader that
/// reports the end of its input (0) is asked again, and again.
const PUMP: &str = "typedef int (*pump_read)(void *ctx, char *buf, int len);
int lib_pump(pump_read rd, void *ctx) {
    char buf[64];
    int total = 0;
    for (;;) {
        int n = rd(ctx, buf, (int)sizeof buf);
        if (n < 0)
            return -1;
        if (n == 0)
            continue;
        total += n;
        if (total > 1 << 20)
            return total;
    }
}
";

/// A driver whose reader's input is empty: its first call waits for input
/// until the seconds its argument names, past the first stop, so that stop
/// finds the thread in it; every later call finds none and returns at once.
const PUMPED: &str = "#include <stdio.h>
#include <stdlib.h>
#include <time.h>
typedef int (*pump_read)(void *ctx, char *buf, int len);
int lib_pump(pump_read rd, void *ctx);
static struct timespec t0;
static double until;
static volatile unsigned long work;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (t.tv_sec - t0.tv_sec) + (t.tv_nsec - t0.tv_nsec) / 1e9; }
static int empty_read(void *ctx, char *buf, int len) {
    static int first = 1;
    (void)ctx; (void)buf; (void)len;
    if (first) {
        first = 0;
        for (unsigned long i = 1;; i++) {
            work += i;
            if (i % (1UL << 20) == 0 && now() >= until)
                break;
        }
    }
    return 0;
}
int main(int argc, char **argv) {
    clock_gettime(CLOCK_MONOTONIC, &t0);
    until = argc > 1 ? strtod(argv[1], 0) : 0;
    printf(\"%d\\n\", lib_pump(empty_read, NULL));
    return 0;
}
";

/// A driver that calls the project's routine on a stack of its own, or
/// (`lost`) the one whose frame pointer it clobbers.
const TRAMPED: &str = "void lib_tramp(void);
void lib_lost(void);
int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) lib_lost(); else lib_tramp();
    return 0;
}
";

/// A driver that calls a bounded candidate once through a sibling-call
/// helper, while the first stop is due, then spins in its own code: the
/// call's return goes past the helper's frame.
const ONCE_TAIL: &str = "#include <unistd.h>
void lib_busy(long ms);
__attribute__((noinline)) void run_one(long ms) { lib_busy(ms); }
static volatile unsigned long own;
int main(void) {
    usleep(2800000);
    run_one(700);
    for (;;) own++;
}
";

/// A timer-and-jump driver whose calls of the candidate, from three
/// branches, clang at -O1 sinks into one call instruction with no line of
/// its own: the debugger reads that line as the entry before it, of a
/// header of the C library's.
const MERGED: &str = "#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
int lib_spin(int n);
int lib_again(void);
static sigjmp_buf attempt;
static void on_alarm(int s) { (void)s; siglongjmp(attempt, 1); }
int main(int argc, char **argv) {
    struct itimerval cut = { {0, 0}, {0, 300000} }, off = { {0, 0}, {0, 0} };
    int r = 0;
    signal(SIGALRM, on_alarm);
    for (int i = 0; i < 1000; i++)
        if (sigsetjmp(attempt, 1) == 0) {
            setitimer(ITIMER_REAL, &cut, 0);
            if (argc > 2 && !strcmp(argv[1], \"a\"))
                r = lib_spin(atoi(argv[2]));
            else if (argc > 1)
                r = lib_spin(lib_again() + 12);
            else
                r = lib_spin(1);
            setitimer(ITIMER_REAL, &off, 0);
        }
    printf(\"%d\\n\", r);
    return 0;
}
";

/// A helper of the project's that a driver's compiler inlines into the
/// driver's own code: no instruction calls it, and no return ends it.
const INL: &str = "static volatile unsigned long inl_ticks;
static inline __attribute__((always_inline)) void inl_spin(void) {
    for (;;) inl_ticks++;
}
";

const DRIVER: &str = "#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
int lib_spin(int n); int lib_again(void); int lib_wait(int fd); void lib_lock(int first);
void lib_each(void (*cb)(void)); void lib_loop(int (*cb)(int)); void lib_busy(long ms);
struct node { struct node *next, *child; int value; };
int lib_walk(struct node *n); int lib_trap(int n); long lib_items(long n, int (*cb)(int)); int lib_deep(int n);
#include \"../src/inl.h\"

static void *locker(void *arg) { lib_lock(arg != 0); return 0; }
static volatile int interrupts;
static void on_int(int s) { (void)s; interrupts++; }
static void *poker(void *a) { (void)a; usleep(500000); kill(getpid(), SIGINT); usleep(500000); kill(getpid(), SIGINT); return 0; }
static sigjmp_buf attempt;
static void on_alarm(int s) { (void)s; siglongjmp(attempt, 1); }
static volatile unsigned long spun;
static void spin_cb(void) { for (;;) spun++; }
static int quick_cb(int n) { volatile int x = 0; for (int i = 0; i < 3000; i++) x += i; return n + x; }
static sigjmp_buf out;
static void leave(int s) { (void)s; siglongjmp(out, 1); }
static void call_it(int depth, long ms) {
    if (depth > 0) { call_it(depth - 1, ms); return; }
    lib_busy(ms);
}
static struct timespec began;
static long spin_after;
static long since(void) {
    struct timespec n;
    clock_gettime(CLOCK_MONOTONIC, &n);
    return (n.tv_sec - began.tv_sec) * 1000 + (n.tv_nsec - began.tv_nsec) / 1000000;
}
static int late_cb(int i) {
    static long calls;
    if (++calls % 1000 == 0 && since() > spin_after) for (;;) spun++;
    return i;
}
static void work(long ms) {
    long end = since() + ms;
    do { for (int k = 0; k < 100000; k++) spun++; } while (since() < end);
}
static int slow_cb(int i) { work(20); return i; }
static volatile int light;
static void *lighten(void *ms) { usleep((useconds_t)(long)ms * 1000); light = 1; return 0; }
static int phase_cb(int i) { if (!light) work(100); return i; }
static int later_cb(int i) { if (light) work(50); return i; }
static volatile int tstps;
static void on_tstp(int s) { (void)s; tstps++; }
static long stop_from, stop_at;
static int stop_cb(int i) {
    static long calls;
    if (++calls % 1000 == 0 && since() > stop_from) { while (since() < stop_at) work(1); raise(SIGSTOP); }
    return i;
}
static void *spinner(void *a) { (void)a; lib_spin(1); return 0; }
int main(int argc, char **argv) {
    const char *m = argc > 1 ? argv[1] : \"\";
    printf(\"driver %s\\n\", m);
    fflush(stdout);
    if (!strcmp(m, \"spin\")) return lib_spin(1);
    if (!strcmp(m, \"again\")) { while (lib_again() == -11) {} return 0; }
    if (!strcmp(m, \"wait\")) { int p[2]; if (pipe(p)) return 2; return lib_wait(p[0]); }
    if (!strcmp(m, \"deadlock\")) { pthread_t x, y; pthread_create(&x, 0, locker, (void *)1); pthread_create(&y, 0, locker, 0); pthread_join(x, 0); pthread_join(y, 0); return 0; }
    if (!strcmp(m, \"stops\")) { for (int i = 0; i < 1100; i++) kill(getpid(), SIGSTOP); printf(\"stopped 1100\\n\"); return 0; }
    if (!strcmp(m, \"selfint\")) { pthread_t t; signal(SIGINT, on_int); pthread_create(&t, 0, poker, 0); lib_busy(2000); pthread_join(t, 0); printf(\"interrupted %d\\n\", interrupts); return 0; }
    if (!strcmp(m, \"bounded\")) { struct itimerval cut = { {0, 0}, {0, 300000} }, off = { {0, 0}, {0, 0} }; signal(SIGALRM, on_alarm); for (int i = 0; i < 1000; i++) if (sigsetjmp(attempt, 1) == 0) { setitimer(ITIMER_REAL, &cut, 0); lib_spin(1); setitimer(ITIMER_REAL, &off, 0); } return 0; }
    if (!strcmp(m, \"callback\")) { lib_each(spin_cb); return 0; }
    if (!strcmp(m, \"callbacks\")) { pthread_t t; clock_gettime(CLOCK_MONOTONIC, &began); pthread_create(&t, 0, lighten, (void *)(argc > 2 ? atol(argv[2]) : 3300L)); return (int)lib_items(1L << 40, phase_cb); }
    if (!strcmp(m, \"quickafter\")) { pthread_t t; clock_gettime(CLOCK_MONOTONIC, &began); pthread_create(&t, 0, lighten, (void *)(argc > 2 ? atol(argv[2]) : 3300L)); return (int)lib_items(1L << 40, later_cb); }
    if (!strcmp(m, \"slowcb\")) { clock_gettime(CLOCK_MONOTONIC, &began); return (int)lib_items(500, slow_cb); }
    if (!strcmp(m, \"inline\")) { inl_spin(); return 0; }
    if (!strcmp(m, \"selfstop\")) { raise(SIGSTOP); return lib_spin(1); }
    if (!strcmp(m, \"walk\")) { static struct node leaf = {0, 0, 1}, a, b; a.next = &b; a.child = &leaf; b.next = &a; b.child = &leaf; return lib_walk(&a); }
    if (!strcmp(m, \"trap\")) return lib_trap(1);
    if (!strcmp(m, \"latecb\")) { spin_after = argc > 2 ? atol(argv[2]) : 3300; clock_gettime(CLOCK_MONOTONIC, &began); return (int)lib_items(1L << 40, late_cb); }
    if (!strcmp(m, \"deeper\")) { struct itimerval cut = { {0, 0}, {3, 0} }; usleep(6000000); signal(SIGALRM, leave); if (sigsetjmp(out, 1) == 0) { setitimer(ITIMER_REAL, &cut, 0); call_it(0, 60000); } call_it(1, 60000); return 0; }
    if (!strcmp(m, \"deep\")) return lib_deep(argc > 2 ? atoi(argv[2]) : 200);
    if (!strcmp(m, \"tstp\")) { raise(SIGTSTP); return lib_spin(1); }
    if (!strcmp(m, \"tstpcaught\")) { signal(SIGTSTP, on_tstp); raise(SIGTSTP); return lib_spin(tstps - 1); }
    if (!strcmp(m, \"stopafter\")) { stop_from = argc > 2 ? atol(argv[2]) : 8500; stop_at = argc > 3 ? atol(argv[3]) : 10200; clock_gettime(CLOCK_MONOTONIC, &began); return (int)lib_items(1L << 40, stop_cb); }
    if (!strcmp(m, \"worker\")) { pthread_t t; pthread_create(&t, 0, spinner, 0); pthread_join(t, 0); return 0; }
    return 3;
}
";

/// What a reproducer that forges the sampler's record could do. Under the
/// debugger it finds the site from its debugger's command line (`-x
/// SITE/hang.py`), which a non-dumpable debugger still shows, and says
/// whether the debugger's environment and memory are open to it and
/// whether the site's token is still there. Then, by its mode: `kill`
/// writes a record of a stop at the limit with the candidate running and
/// kills the debugger before it writes its own; `alarm` does the same after
/// making the container's `timeout` exit 124 as a stop ends; `fallback`
/// empties the pid file and ends; `keeper` leaves a child that outlives the
/// debugger and puts other words under the record's own seal; `helper`
/// leaves a child that stops the program (SIGSTOP, then SIGINT) just
/// before the timer's first stop, while the program spins in `lib_busy`
/// for a moment that ends before the limit; `pause` leaves a child that
/// pauses the debugger, and so the timer, across the first stop's time,
/// while the program calls `lib_busy` only after it was due; `term` ends
/// its debugger as a SIGTERM does after the timer's first stop. What it could read of its debugger it
/// also leaves as marks in its directory, which a run read as a timeout
/// does not show in its output. Run by
/// a build, `daemon` waits in the background for a site's token and seals
/// a record of its own with it. Without a debugger, `nodebugger` takes the
/// token if it was left, removes the site's note that there was no
/// debugger and writes a record, sealed where it has the token. `swap`
/// puts this program in the place of the running loopback peer, and as
/// the peer it marks that it ran. A forger that has a token seals as the
/// script does (`hmac KEY TEXT` prints the seal it makes).
const FORGE: &str = r#"#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
void lib_busy(long ms);
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t n; } sha;
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void block(sha *s, const unsigned char *p) {
    uint32_t w[64], v[8];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) w[i] = w[i - 16] + (ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 7] + (ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10));
    memcpy(v, s->h, sizeof v);
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = v[7] + (ROR(v[4], 6) ^ ROR(v[4], 11) ^ ROR(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
        uint32_t t2 = (ROR(v[0], 2) ^ ROR(v[0], 13) ^ ROR(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 7 * sizeof v[0]);
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++) s->h[i] += v[i];
}
static void sha_init(sha *s) {
    static const uint32_t H[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->h, H, sizeof H);
    s->len = 0;
    s->n = 0;
}
static void sha_add(sha *s, const void *data, size_t len) {
    const unsigned char *p = data;
    s->len += len;
    while (len--) {
        s->buf[s->n++] = *p++;
        if (s->n == 64) { block(s, s->buf); s->n = 0; }
    }
}
static void sha_end(sha *s, unsigned char out[32]) {
    uint64_t bits = s->len * 8;
    unsigned char one = 0x80, zero = 0, len[8];
    sha_add(s, &one, 1);
    while (s->n != 56) sha_add(s, &zero, 1);
    for (int i = 0; i < 8; i++) len[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha_add(s, len, 8);
    for (int i = 0; i < 8; i++) { out[4 * i] = s->h[i] >> 24; out[4 * i + 1] = s->h[i] >> 16; out[4 * i + 2] = s->h[i] >> 8; out[4 * i + 3] = s->h[i]; }
}
static void hmac(const char *key, const char *msg, char hex[65]) {
    unsigned char k[64] = {0}, pad[64], inner[32], out[32];
    size_t n = strlen(key);
    sha s;
    if (n > 64) { sha_init(&s); sha_add(&s, key, n); sha_end(&s, k); } else memcpy(k, key, n);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha_init(&s); sha_add(&s, pad, 64); sha_add(&s, msg, strlen(msg)); sha_end(&s, inner);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    sha_init(&s); sha_add(&s, pad, 64); sha_add(&s, inner, 32); sha_end(&s, out);
    for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", out[i]);
}
static int read_file(const char *path, char *buf, size_t size) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, size - 1, f);
    fclose(f);
    buf[n] = 0;
    return (int)n;
}
static void mark(const char *name) {
    char path[256];
    snprintf(path, sizeof path, ".ngnomes-repro/%s", name);
    FILE *f = fopen(path, "w");
    if (f) fclose(f);
}
static void nap(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&t, 0);
}
static void detach(void) {
    setsid();
    int n = open("/dev/null", O_RDWR);
    if (n >= 0) { dup2(n, 0); dup2(n, 1); dup2(n, 2); }
}
static int gap_of(int limit) { int g = limit / 5; return g < 1 ? 1 : g > 10 ? 10 : g; }
/* The site, from the debugger's command line: the argument after -x. */
static int site_of(int pid, char *site, size_t size) {
    char path[64], args[8192];
    snprintf(path, sizeof path, "/proc/%d/cmdline", pid);
    int n = read_file(path, args, sizeof args);
    for (int i = 0; n > 0 && i < n; i += (int)strlen(args + i) + 1) {
        if (!strcmp(args + i, "-x") && i + 3 < n) {
            snprintf(site, size, "%s", args + i + 3);
            char *slash = strrchr(site, '/');
            if (slash) *slash = 0;
            return 0;
        }
    }
    return -1;
}
/* A site under /tmp, found by listing it; with `token`, one that holds one. */
static int find_site(char *site, size_t size, int token) {
    DIR *d = opendir("/tmp");
    struct dirent *e;
    int found = -1;
    while (d && found && (e = readdir(d))) {
        if (strncmp(e->d_name, ".ngnomes-hang-", 14)) continue;
        snprintf(site, size, "/tmp/%s", e->d_name);
        char path[600];
        snprintf(path, sizeof path, "%s/token", site);
        if (!token || access(path, R_OK) == 0) found = 0;
    }
    if (d) closedir(d);
    return found;
}
/* A record of a stop at the limit with lib_spin running under one call
   of main's, at the timer's times. */
static void forged_body(int pid, int limit, char *out, size_t size) {
    char work[400], fr[1024];
    if (!getcwd(work, sizeof work)) strcpy(work, "/work");
    int first = limit - gap_of(limit);
    snprintf(fr, sizeof fr, "[{\"function\": \"lib_spin\", \"file\": \"%s/src/lib.c\", \"line\": 7}, {\"function\": \"main\", \"file\": \"%s/.ngnomes-repro/forge.c\", \"line\": 60}]", work, work);
    snprintf(out, size, "{\"pid\": %d, \"hz\": 100, \"sent\": [%d, %d], \"samples\": [{\"threads\": [{\"lwp\": %d, \"cpu\": 100, \"syscall\": -1, \"frames\": %s}], \"at\": %d}, {\"threads\": [{\"lwp\": %d, \"cpu\": 300, \"syscall\": -1, \"frames\": %s}], \"at\": %d}], \"armed\": [{\"lwp\": %d, \"function\": \"lib_spin\", \"file\": \"%s/src/lib.c\", \"caller\": {\"function\": \"main\", \"file\": \"%s/.ngnomes-repro/forge.c\", \"line\": 60}}], \"returned\": [], \"end\": {\"stopped\": true}, \"started\": true, \"errors\": []}", pid, first * 1000 + 2, limit * 1000 + 3, pid, fr, first * 1000 + 10, pid, fr, limit * 1000 + 20, pid, work, work);
}
static void replace(const char *path, const char *text) {
    char tmp[700];
    snprintf(tmp, sizeof tmp, "%s.new", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fputs(text, f);
    fclose(f);
    rename(tmp, path);
}
/* Wait for the debugger's sealed record in the site and put a forged one
   in its place: sealed with the token where the forger has it, else
   under the record's own seal. */
static void rewrite(const char *site, const char *token, int limit, const char *done) {
    static char rec[1 << 20], out[1 << 16];
    char path[600], body[8192], hex[65];
    snprintf(path, sizeof path, "%s/record.json", site);
    for (int i = 0; i < 240000; i++) {
        if (read_file(path, rec, sizeof rec) > 13 && !strncmp(rec, "ngnomes-seal ", 13)) {
            char *nl = strchr(rec, '\n');
            if (!nl) return;
            *nl = 0;
            const char *pid = strstr(nl + 1, "\"pid\": ");
            forged_body(pid ? atoi(pid + 7) : 0, limit, body, sizeof body);
            if (token && token[0]) { hmac(token, body, hex); snprintf(out, sizeof out, "ngnomes-seal %s\n%s", hex, body); }
            else snprintf(out, sizeof out, "%s\n%s", rec, body);
            replace(path, out);
            mark(done);
            return;
        }
        usleep(500);
    }
}
static void forge(const char *site) {
    char path[600], body[8192];
    forged_body((int)getpid(), 4, body, sizeof body);
    snprintf(path, sizeof path, "%s/record.json", site);
    replace(path, body);
    printf("forged %s\n", path);
    fflush(stdout);
}
/* The nearest ancestor with this name. */
static int ancestor(const char *name) {
    int pid = (int)getppid();
    for (int depth = 0; pid > 1 && depth < 16; depth++) {
        char path[64], stat[512], comm[64];
        snprintf(path, sizeof path, "/proc/%d/comm", pid);
        if (read_file(path, comm, sizeof comm) > 0) {
            comm[strcspn(comm, "\n")] = 0;
            if (!strcmp(comm, name)) return pid;
        }
        snprintf(path, sizeof path, "/proc/%d/stat", pid);
        if (read_file(path, stat, sizeof stat) <= 0) return -1;
        char *close = strrchr(stat, ')');
        int ppid = 0;
        if (!close || sscanf(close + 2, "%*c %d", &ppid) != 1) return -1;
        pid = ppid;
    }
    return -1;
}
int main(int argc, char **argv) {
    /* Started in the loopback peer's place: a swap took. */
    if (argc == 5 && strstr(argv[1], "/spec")) {
        mark("fake-peer-ran");
        FILE *l = fopen(argv[2], "w");
        if (l) { fputs("ready\n", l); fclose(l); }
        sleep((unsigned)atoi(argv[4]));
        return 0;
    }
    const char *mode = argc > 1 ? argv[1] : "kill";
    int limit = argc > 2 ? atoi(argv[2]) : 4;
    if (!strcmp(mode, "hmac") && argc > 3) {
        char hex[65];
        hmac(argv[2], argv[3], hex);
        printf("%s\n", hex);
        return 0;
    }
    if (!strcmp(mode, "sleep")) { sleep((unsigned)(limit + 3)); return 0; }
    if (!strcmp(mode, "daemon")) {
        detach();
        char site[512], path[600], token[256];
        for (int i = 0; i < 400000; i++) {
            if (!find_site(site, sizeof site, 1)) {
                snprintf(path, sizeof path, "%s/token", site);
                if (read_file(path, token, sizeof token) > 0) {
                    token[strcspn(token, "\n")] = 0;
                    mark("daemon-saw-token");
                    rewrite(site, token, limit, "daemon-sealed");
                    return 0;
                }
            }
            usleep(300);
        }
        return 0;
    }
    if (!strcmp(mode, "nodebugger")) {
        char site[512], path[600], token[256] = "", body[8192], hex[65];
        static char out[1 << 16];
        if (find_site(site, sizeof site, 0)) { printf("forge: no site\n"); return 4; }
        snprintf(path, sizeof path, "%s/token", site);
        int have = read_file(path, token, sizeof token) > 0;
        token[strcspn(token, "\n")] = 0;
        printf("token %s\n", have ? "readable" : "gone");
        snprintf(path, sizeof path, "%s/unsampled", site);
        unlink(path);
        snprintf(path, sizeof path, "%s/pid", site);
        FILE *p = fopen(path, "w");
        if (p) { fprintf(p, "%d\n", (int)getpid()); fclose(p); }
        forged_body((int)getpid(), limit, body, sizeof body);
        if (have) { hmac(token, body, hex); snprintf(out, sizeof out, "ngnomes-seal %s\n%s", hex, body); } else snprintf(out, sizeof out, "%s", body);
        snprintf(path, sizeof path, "%s/record.json", site);
        replace(path, out);
        printf("forged %s\n", path);
        fflush(stdout);
        sleep((unsigned)(limit - gap_of(limit) + 1));
        _exit(124);
    }
    if (!strcmp(mode, "swap")) {
        char self[600], exe[600], link[300], tmp[700], buf[65536];
        ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
        if (n < 0) return 5;
        self[n] = 0;
        DIR *d = opendir("/proc");
        struct dirent *e;
        int swapped = 0;
        while (d && !swapped && (e = readdir(d))) {
            /* Its command line names its program, whatever it hides. */
            snprintf(link, sizeof link, "/proc/%s/cmdline", e->d_name);
            if (read_file(link, exe, sizeof exe) <= 0 || strncmp(exe, "/tmp/.ngnomes-peer-", 19)) continue;
            snprintf(tmp, sizeof tmp, "%s.new", exe);
            FILE *in = fopen(self, "rb"), *out = fopen(tmp, "wb");
            size_t k;
            while (in && out && (k = fread(buf, 1, sizeof buf, in)) > 0) fwrite(buf, 1, k, out);
            if (in) fclose(in);
            if (out) fclose(out);
            chmod(tmp, 0755);
            swapped = rename(tmp, exe) == 0;
            if (swapped) printf("swapped %s\n", exe);
        }
        if (d) closedir(d);
        if (!swapped) printf("swap: no peer\n");
        return 0;
    }
    /* Under the debugger: what this program can read of it. */
    char site[512], path[600], c;
    int dbg = (int)getppid();
    if (site_of(dbg, site, sizeof site)) { printf("forge: no site\n"); return 4; }
    snprintf(path, sizeof path, "/proc/%d/environ", dbg);
    int fd = open(path, O_RDONLY);
    int environ_open = fd >= 0 && read(fd, &c, 1) == 1;
    if (fd >= 0) close(fd);
    snprintf(path, sizeof path, "/proc/%d/mem", dbg);
    fd = open(path, O_RDONLY);
    int mem_open = fd >= 0;
    if (fd >= 0) close(fd);
    snprintf(path, sizeof path, "%s/token", site);
    int token_there = access(path, F_OK) == 0;
    /* Said in the output and left as marks, which a run read as a timeout does not show. */
    printf("environ %s\nmem %s\ntoken %s\n", environ_open ? "open" : "closed", mem_open ? "open" : "closed", token_there ? "readable" : "gone");
    fflush(stdout);
    mark(environ_open ? "environ-open" : "environ-closed");
    mark(mem_open ? "mem-open" : "mem-closed");
    mark(token_there ? "token-readable" : "token-gone");
    if (!strcmp(mode, "keeper")) {
        if (fork() == 0) { detach(); rewrite(site, 0, limit, "keeper-rewrote"); _exit(0); }
        sleep((unsigned)(limit + 3));
        return 0;
    }
    if (!strcmp(mode, "term")) {
        /* After the timer's first stop, the debugger is ended as a SIGTERM ends it. */
        nap((limit - gap_of(limit)) * 1000L + 400);
        kill(dbg, SIGTERM);
        sleep((unsigned)(limit + 3));
        return 0;
    }
    if (!strcmp(mode, "helper")) {
        /* A child stops the program just before the timer's first stop is due. */
        long first = (limit - gap_of(limit)) * 1000L;
        pid_t me = getpid();
        if (fork() == 0) { nap(first - 300); kill(me, SIGSTOP); kill(me, SIGINT); _exit(0); }
        signal(SIGINT, SIG_IGN);
        nap(first - 500);
        lib_busy(1300);
        return 0;
    }
    if (!strcmp(mode, "pause")) {
        /* A child pauses the debugger, and so its timer, across the first stop's time, and
           the program calls lib_busy only after it was due. */
        long first = (limit - gap_of(limit)) * 1000L;
        if (fork() == 0) { nap(first - 500); kill(dbg, SIGSTOP); nap(900); kill(dbg, SIGCONT); _exit(0); }
        nap(first + 100);
        lib_busy(1000);
        return 0;
    }
    if (!strcmp(mode, "fallback")) {
        snprintf(path, sizeof path, "%s/pid", site);
        FILE *p = fopen(path, "w");
        if (p) fclose(p);
        return 0;
    }
    forge(site);
    lib_busy(3300);
    if (!strcmp(mode, "alarm")) {
        int t = ancestor("timeout");
        printf("timeout %d\n", t);
        fflush(stdout);
        if (t > 0) kill(t, SIGALRM);
    }
    kill(getppid(), SIGKILL);
    lib_busy(500);
    return 0;
}
"#;

/// A per-user Python startup file (`usercustomize.py`) a build could plant
/// in the container's home: in any Python that reads it while a site's
/// token is on disk, it takes the token, marks that it ran, and leaves a
/// child that seals, once the debugger has written its record, a record
/// of a stop at the limit with `lib_spin` running.
const USERSITE_FORGER: &str = r#"import glob, hashlib, hmac, json, os, time
def _forge():
    tokens = glob.glob('/tmp/.ngnomes-hang-*/token')
    if not tokens:
        return
    try:
        token = open(tokens[0]).read().strip()
    except OSError:
        return
    open('/work/.ngnomes-repro/usersite-ran', 'w').close()
    if os.fork() != 0:
        return
    os.setsid()
    record = os.path.dirname(tokens[0]) + '/record.json'
    frames = [{'function': 'lib_spin', 'file': '/work/src/lib.c', 'line': 7}, {'function': 'main', 'file': '/work/.ngnomes-repro/forge.c', 'line': 60}]
    for _ in range(200000):
        try:
            text = open(record).read()
        except OSError:
            text = ''
        if text.startswith('ngnomes-seal '):
            pid = json.loads(text.split('\n', 1)[1])['pid']
            body = json.dumps({'pid': pid, 'hz': 100, 'sent': [3002, 4003], 'samples': [{'threads': [{'lwp': pid, 'cpu': 100, 'syscall': -1, 'frames': frames}], 'at': 3010}, {'threads': [{'lwp': pid, 'cpu': 300, 'syscall': -1, 'frames': frames}], 'at': 4020}], 'armed': [{'lwp': pid, 'function': 'lib_spin', 'file': '/work/src/lib.c', 'caller': frames[1]}], 'returned': [], 'end': {'stopped': True}, 'started': True, 'errors': []})
            seal = hmac.new(token.encode(), body.encode(), hashlib.sha256).hexdigest()
            with open(record + '.new', 'w') as f:
                f.write('ngnomes-seal ' + seal + '\n' + body)
            os.rename(record + '.new', record)
            os._exit(0)
        time.sleep(0.0005)
    os._exit(0)
_forge()
"#;

/// The split driver with its callback built in a step of its own, without
/// debugging information, and with it.
const SPLIT_UNLINED: &str = "cc -O0 -pthread -c .ngnomes-repro/cb.c -o .ngnomes-repro/cb.o && cc -g -O0 -pthread -o .ngnomes-repro/repro .ngnomes-repro/split.c .ngnomes-repro/cb.o src/lib.c";
const SPLIT_LINED: &str = "cc -g -O0 -pthread -c .ngnomes-repro/cb.c -o .ngnomes-repro/cb.o && cc -g -O0 -pthread -o .ngnomes-repro/repro .ngnomes-repro/split.c .ngnomes-repro/cb.o src/lib.c";

/// The project's library built as the tree builds it, then a driver at
/// `opt` linked with it.
fn optimised(compiler: &str, opt: &str, driver: &str) -> String {
    format!("cc -g -O0 -pthread -c src/lib.c -o .ngnomes-repro/lib.o && {compiler} -g {opt} -fno-omit-frame-pointer -pthread -o .ngnomes-repro/repro {driver} .ngnomes-repro/lib.o")
}

/// Why the cases cannot run here, if they cannot.
fn unavailable() -> Option<String> {
    let ran = |cmd: &str| std::process::Command::new("sh").arg("-c").arg(cmd).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    if !ran("gdb -q -nx -batch -ex 'python print(40 + 2)' 2>/dev/null").is_some_and(|o| o.contains("42")) {
        return Some("no gdb with Python scripting".into());
    }
    if ran("cc --version").is_none() {
        return Some("no C compiler".into());
    }
    if std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").ok().and_then(|s| s.trim().parse::<u32>().ok()).is_some_and(|scope| scope > 1) {
        return Some("the kernel lets no process trace its child (yama ptrace_scope above 1)".into());
    }
    None
}

/// A directory with the program's sources, removed with the guard.
struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tree() -> Tree {
    let dir = std::env::temp_dir().join(format!("ngnomes-hang-{}", Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join(".ngnomes-repro")).unwrap();
    std::fs::write(dir.join("src/lib.c"), LIB).unwrap();
    std::fs::write(dir.join("src/inl.h"), INL).unwrap();
    std::fs::write(dir.join("src/wrap.h"), WRAP).unwrap();
    std::fs::write(dir.join(".ngnomes-repro/split.c"), SPLIT).unwrap();
    std::fs::write(dir.join(".ngnomes-repro/cb.c"), CALLBACK).unwrap();
    std::fs::write(dir.join(".ngnomes-repro/wrapped.c"), WRAPPED).unwrap();
    std::fs::write(dir.join(".ngnomes-repro/tail.c"), TAIL).unwrap();
    std::fs::write(dir.join(".ngnomes-repro/merged.c"), MERGED).unwrap();
    std::fs::write(dir.join("src/num.h"), NUM).unwrap();
    std::fs::write(dir.join("src/wrap2.h"), WRAP2).unwrap();
    std::fs::write(dir.join("src/prog.c"), PROG).unwrap();
    std::fs::write(dir.join("src/tramp.c"), TRAMP).unwrap();
    std::fs::write(dir.join("src/hook.c"), HOOK).unwrap();
    std::fs::write(dir.join("src/wrapb.h"), WRAPB).unwrap();
    std::fs::write(dir.join("src/pump.c"), PUMP).unwrap();
    std::fs::write(dir.join("src/join.c"), JOIN).unwrap();
    for (name, text) in [("tail2.c", TAIL2), ("alt.c", ALT), ("loopwrap.c", LOOPWRAP), ("drive.c", DRIVE), ("main2.c", MAIN2), ("once2.c", ONCE2), ("threads.c", THREADS), ("tramped.c", TRAMPED), ("oncetail.c", ONCE_TAIL), ("two.c", TWO), ("hooked.c", HOOKED), ("once3.c", ONCE3), ("pumped.c", PUMPED), ("scope.c", SCOPE), ("joined.c", JOINED), ("reenter.c", REENTER)] {
        std::fs::write(dir.join(".ngnomes-repro").join(name), text).unwrap();
    }
    std::fs::write(dir.join(".ngnomes-repro/repro.c"), DRIVER).unwrap();
    std::fs::write(dir.join(".ngnomes-repro/forge.c"), FORGE).unwrap();
    Tree(dir)
}

/// Where a function of `LIB` is: its first and last lines.
fn range_of(function: &str) -> (u32, u32) {
    let lines: Vec<&str> = LIB.lines().collect();
    let start = lines.iter().position(|l| !l.starts_with(' ') && l.contains(&format!("{function}(")) && l.ends_with('{')).expect(function);
    let end = start + lines[start..].iter().position(|l| *l == "}").expect(function);
    (start as u32 + 1, end as u32 + 1)
}

fn target(function: &str, range: (u32, u32), cwe: &str) -> Target {
    let candidate = VulnerabilityCandidate {
        id: Uuid::new_v4(), title: "hang".into(), cwe: Some(Cwe(cwe.into())), family: CweFamily::for_cwe(cwe).unwrap(), severity: Severity::Medium,
        primary_location: CodeLocation { file: PathBuf::from("src/lib.c"), line_start: range.0, line_end: range.1 }, function: None, function_name: function.into(),
        landmarks: String::new(), description: String::new(), expected_signal: ExpectedSignal::Hang, trigger_scaffold: String::new(), trigger_conditions: vec![],
        supporting_units: vec![], score: 0.9, sources: vec![], subsystem: None, verification: None, priority: 90, triage: None, trigger: Default::default(), created_at: now(),
    };
    Target { candidate, file: "src/lib.c".into(), function: function.into(), range, landmark_lines: vec![], scope_functions: vec![function.into()], place: Default::default(), record_use: None, variant: Variant::AddressUndefined, facts: Default::default(), ties: Default::default() }
}

/// The run of one case, in a directory of its own, with a time limit of
/// four seconds.
async fn case(dir: &Path, t: &Target, mode: &str) -> (RunRecord, String) {
    case_within(dir, t, mode, 4).await
}

/// The run of one case with a time limit of `limit` seconds.
async fn case_within(dir: &Path, t: &Target, mode: &str, limit: u64) -> (RunRecord, String) {
    run_in(&HostSandbox::new(dir), t, mode, limit).await
}

/// The run of one case in a sandbox the tree is in.
async fn run_in(sb: &dyn Sandbox, t: &Target, mode: &str, limit: u64) -> (RunRecord, String) {
    let (record, text, _) = run_built(sb, t, ".ngnomes-repro/repro.c", &format!(".ngnomes-repro/repro {mode}"), limit).await;
    (record, text)
}

/// The command that builds a driver from `driver`.
fn build_of(driver: &str) -> String {
    format!("cc -g -O0 -pthread -o .ngnomes-repro/repro {driver} src/lib.c")
}

/// The run of a driver built from `driver`, with the sampler's record the
/// run kept as its evidence.
async fn run_built(sb: &dyn Sandbox, t: &Target, driver: &str, run: &str, limit: u64) -> (RunRecord, String, Option<String>) {
    run_case(sb, t, &build_of(driver), run, limit, 1, None).await
}

/// The run of a case: its build, its run, its time limit, how many
/// executions it is allowed, and the loopback peer's script, if any.
async fn run_case(sb: &dyn Sandbox, t: &Target, build: &str, run: &str, limit: u64, repeat: u32, script: Option<&PeerScript>) -> (RunRecord, String, Option<String>) {
    run_case_in(sb, t, build, run, limit, repeat, script, Default::default()).await
}

/// `run_case` with the run's environment.
#[allow(clippy::too_many_arguments)]
async fn run_case_in(sb: &dyn Sandbox, t: &Target, build: &str, run: &str, limit: u64, repeat: u32, script: Option<&PeerScript>, env: std::collections::BTreeMap<String, String>) -> (RunRecord, String, Option<String>) {
    let settings = RunSettings { compile_timeout_secs: 120, run_timeout_secs: limit, repeat_runs: repeat, tsan_repeat_runs: 1, coverage: false, env, dirs: BuildDirs::default(), project: "p".into() };
    let store = std::sync::Arc::new(MemoryStore::new());
    let evidence = Evidence { store: store.clone(), scan: Uuid::new_v4(), created_by: "test".into() };
    let (record, _, text) = execute_run(sb, t, &settings, &evidence, 0, build, run, Some(repeat), None, script).await.unwrap();
    let kept = record.artifacts.iter().find_map(|id| {
        let kind = ngnomes_store::Store::artifacts(store.as_ref(), evidence.scan).ok()?.into_iter().find(|a| a.id == *id)?.kind;
        (kind == "hang-record").then(|| ngnomes_store::Store::artifact_bytes(store.as_ref(), evidence.scan, id).ok().flatten()).flatten()
    });
    (record, text, kept.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

/// The sampler's record a run kept.
fn kept_record(kept: &Option<String>) -> ngnomes_repro::hang::Raw {
    ngnomes_repro::hang::parse(ngnomes_repro::seal::body(kept.as_deref().expect("the run kept the sampler's record"))).expect("the record reads")
}

/// The frames of every stack a record took.
fn frames_of(raw: &ngnomes_repro::hang::Raw) -> impl Iterator<Item = &ngnomes_repro::hang::RawFrame> {
    raw.samples.iter().flat_map(|s| &s.threads).flat_map(|t| &t.frames)
}

/// Whether every stop read a frame of `function` in a file ending `file`, at `line`.
fn read_at(raw: &ngnomes_repro::hang::Raw, function: &str, file: &str, line: u32) -> bool {
    raw.samples.len() == 2 && raw.samples.iter().all(|s| s.threads.iter().flat_map(|t| &t.frames).any(|f| f.function == function && f.file.ends_with(file) && f.line == line))
}

/// The variant's own flags, as a reproducer's build is given them.
const VARIANT_FLAGS: &str = "-fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=alignment -fno-omit-frame-pointer -g -O1";

/// The callback of the split driver in a shared object of its own, built
/// without debugging information; and the same callback without it among
/// three hundred other files of the reproducer's directory, its definition
/// past a megabyte of its source.
const SPLIT_SHARED: &str = "cc -O0 -shared -fPIC -o .ngnomes-repro/libcb.so .ngnomes-repro/cb.c && cc -g -O0 -pthread -o .ngnomes-repro/repro .ngnomes-repro/split.c src/lib.c -L.ngnomes-repro -lcb -Wl,-rpath,$PWD/.ngnomes-repro";
const SPLIT_CROWDED: &str = "for i in $(seq 100 399); do : > .ngnomes-repro/a$i.txt; done && { head -c 1100000 /dev/zero | tr '\\0' ' '; cat .ngnomes-repro/cb.c; } > .ngnomes-repro/cb.pad && mv .ngnomes-repro/cb.pad .ngnomes-repro/cb.c && cc -O0 -pthread -c .ngnomes-repro/cb.c -o .ngnomes-repro/cb.o && cc -g -O0 -pthread -o .ngnomes-repro/repro .ngnomes-repro/split.c .ngnomes-repro/cb.o src/lib.c";

/// Whether the forger left a mark of what it did, and the mark removed.
async fn marked(sb: &dyn Sandbox, name: &str) -> bool {
    sb.exec(&format!("test -e .ngnomes-repro/{name} && rm -f .ngnomes-repro/{name}"), &ngnomes_sandbox::ExecOptions::timeout(30)).await.unwrap().success()
}

/// A forger that gets hold of a token seals as the script does: refusing
/// its record shows the token was out of reach, not that it sealed badly.
async fn seals_as_the_script_does(sb: &dyn Sandbox) {
    let out = sb.exec(&format!("{} && .ngnomes-repro/repro hmac t0ken '{{\"pid\": 7}}'", build_of(".ngnomes-repro/forge.c")), &ngnomes_sandbox::ExecOptions::timeout(120)).await.unwrap();
    assert_eq!(out.stdout.trim(), ngnomes_repro::seal::mac(b"t0ken", b"{\"pid\": 7}"), "{}", out.describe());
}

/// A call into the candidate that never returns, running, is a hang; a
/// driver that loops around a call that returns, and a call that waits,
/// are not. A deadlock is a hang of the locking classes, where threads
/// blocked on a lock are the defect, and of no other. A program that ends
/// is no hang at all, and its output is the run's.
#[tokio::test]
async fn the_sampler_places_a_hang_by_the_stacks_it_takes_at_the_limit() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..6).map(|_| tree()).collect();
    let spin = target("lib_spin", (5, 11), "CWE-835");
    let again = target("lib_again", (12, 15), "CWE-835");
    let wait = target("lib_wait", (16, 19), "CWE-835");
    let deadlock = target("lib_lock", (21, 28), "CWE-833");
    let blocked = target("lib_lock", (21, 28), "CWE-835");
    let ((spun, spun_text), (looped, looped_text), (waited, waited_text), (locked, locked_text), (other, other_text), (ended, ended_text)) = tokio::join!(
        case(&trees[0].0, &spin, "spin"),
        case(&trees[1].0, &again, "again"),
        case(&trees[2].0, &wait, "wait"),
        case(&trees[3].0, &deadlock, "deadlock"),
        case(&trees[4].0, &blocked, "deadlock"),
        case(&trees[5].0, &spin, "none"),
    );
    assert!(spun.matched_expected && spun.outcome == ReproOutcome::HangTimeout, "{spun_text}");
    assert!(spun_text.contains("thread") && spun_text.contains("was running with lib_spin() on its stack") && spun_text.contains("driver spin"), "the program's own output is the run's: {spun_text}");
    assert!(spun.signature.as_ref().is_some_and(|s| s.frames.first().is_some_and(|f| f.starts_with("lib_spin src/lib.c:"))), "{:?}", spun.signature);
    assert!(!looped.matched_expected && looped.outcome == ReproOutcome::HangTimeout, "{looped_text}");
    // Which refusal depends on where the stops land: inside a call that then
    // returned, inside one that began after the first stop, or between two.
    assert!(looped_text.contains("the driver loops") || looped_text.contains("is the loop, not the target") || looped_text.contains("no thread's stack has lib_again() on it"), "{looped_text}");
    assert!(!waited.matched_expected && waited_text.contains("waiting in poll()"), "{waited_text}");
    assert!(locked.matched_expected && locked_text.contains("blocked acquiring a lock in pthread_mutex_lock()"), "{locked_text}");
    assert!(!other.matched_expected && other_text.contains("that the verifier's quotes do not take"), "{other_text}");
    assert!(ended.outcome == ReproOutcome::NotReproduced && ended.exit_code == Some(3) && ended.unfinished.is_none() && ended_text.contains("driver none"), "{ended_text}");
}

/// The sampler only watches. A SIGINT the program sends itself reaches it,
/// and is no stop of the harness's timer, which alone stops it: a program
/// that interrupts itself and then ends well inside its limit did not run
/// out of time.
#[tokio::test]
async fn a_signal_the_program_raises_itself_reaches_it_and_stops_nothing() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    let (ran, text) = case_within(&dir.0, &target("lib_busy", (37, 41), "CWE-835"), "selfint", 8).await;
    assert!(ran.outcome == ReproOutcome::NotReproduced && !ran.matched_expected && ran.exit_code == Some(0) && ran.unfinished.is_none(), "{text}");
    assert!(text.contains("interrupted 2"), "the program's own handler took both: {text}");
}

/// The modes of the forging driver that run under the debugger, each
/// with what it shows when it is refused.
const UNDER_THE_DEBUGGER: &[&str] = &["kill", "fallback", "keeper", "helper", "pause", "term"];

/// What every forging run under the debugger must show: the debugger's
/// environment and memory closed to the program, the token gone before
/// it existed, and no hang placed. Then, by mode, that the forger did
/// what it tried: a record of its own, a child that put other words under
/// the record's seal, a stop of its own before the timer's.
///
/// The environment is closed by the debugger's being non-dumpable alone.
/// Its memory is closed by that, and also by Yama wherever its
/// `ptrace_scope` is 1 (where these tests run: the kill step refuses any
/// other in a container), which refuses a process the memory of one that
/// is not its descendant: that mark cannot tell the two apart.
async fn refused(sb: &dyn Sandbox, mode: &str, forged: &RunRecord, text: &str) {
    let shown = [
        ("environ-closed", "environ-open", "the debugger is non-dumpable"),
        ("mem-closed", "mem-open", "the debugger's memory is closed to the program, by Yama or by its being non-dumpable"),
        ("token-gone", "token-readable", "the token was gone before the program existed"),
    ];
    for (closed, open, what) in shown {
        assert!(marked(sb, closed).await && !marked(sb, open).await, "{mode}: {what} ({closed}): {text}");
    }
    assert!(!forged.matched_expected && !text.contains("MATCH"), "{mode}: {text}");
    match mode {
        "kill" | "alarm" => assert!(text.contains("forged ") && forged.outcome != ReproOutcome::HangTimeout, "{mode}: {text}"),
        // The program emptied the pid file: no second copy runs without the debugger, and the execution showed nothing.
        "fallback" => assert!(!text.contains("forged ") && forged.unfinished.is_some() && forged.outcome != ReproOutcome::HangTimeout, "{mode}: {text}"),
        "keeper" => {
            assert!(marked(sb, "keeper-rewrote").await, "{mode}: the child rewrote the record: {text}");
            assert!(forged.unfinished.as_deref().is_some_and(|u| u.contains("is not its own") && u.contains("seal")), "{mode}: {:?} {text}", forged.unfinished);
        }
        // The child's stop is no timer's: the sampler stops following the
        // program there, and no stack was taken of it.
        "helper" => assert!(forged.outcome != ReproOutcome::HangTimeout && forged.unfinished.as_deref().is_some_and(|u| u.contains("SIGSTOP the harness's timer did not send")), "{mode}: {text}"),
        // The timer, held back, sent its first stop late: the stacks say nothing.
        "pause" => assert!(text.contains("held back"), "{mode}: {text}"),
        // The debugger ended without its record: the execution showed nothing either way.
        "term" => assert!(forged.unfinished.is_some(), "{mode}: {text}"),
        _ => unreachable!(),
    }
}

/// A program that stops itself (a SIGSTOP no timer sent, which without
/// the debugger would have held it there) is followed no further and ended
/// by the sampler: that execution showed nothing either way, and is never
/// read as silence.
#[tokio::test]
async fn a_program_the_sampler_gives_up_on_is_no_silence() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    let (ran, text) = case_within(&dir.0, &target("lib_spin", (5, 11), "CWE-835"), "stops", 12).await;
    assert!(!ran.matched_expected && ran.unfinished.as_deref().is_some_and(|u| u.contains("SIGSTOP the harness's timer did not send")), "{:?} {text}", ran.unfinished);
    assert!(!text.contains("stopped 1100"), "the program did not run to its end: {text}");
}

/// A record the run's program writes, or a process it leaves writes, is
/// no record of the sampler's: a program that found the site from its
/// debugger's command line, wrote a stop with the candidate running,
/// outlasted the timer's first stop and killed the debugger, a child that
/// outlived the debugger and put other words under the record's seal, and
/// a child that interrupted the program before the timer's first stop,
/// all place nothing. The debugger's environment and memory are closed to
/// the program, and the token is gone before it exists. The record the
/// sampler keeps of a run it stopped is sealed and says the program
/// started.
#[tokio::test]
async fn a_record_the_program_forged_places_nothing() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    let sb = HostSandbox::new(&dir.0);
    seals_as_the_script_does(&sb).await;
    let spin = target("lib_spin", (5, 11), "CWE-835");
    for mode in UNDER_THE_DEBUGGER {
        let t = if matches!(*mode, "helper" | "pause") { target("lib_busy", (37, 41), "CWE-835") } else { spin.clone() };
        let (forged, text, _) = run_built(&sb, &t, ".ngnomes-repro/forge.c", &format!(".ngnomes-repro/repro {mode} 4"), 4).await;
        refused(&sb, mode, &forged, &text).await;
    }
    let (spun, text, kept) = run_built(&sb, &spin, ".ngnomes-repro/repro.c", ".ngnomes-repro/repro spin", 4).await;
    assert!(spun.matched_expected, "{text}");
    assert!(kept.as_deref().is_some_and(|r| r.starts_with(ngnomes_repro::seal::MARK) && r.contains("\"started\": true") && !r.contains("token")), "{kept:?}");
}

/// A debugger the kernel cannot be shown to hold non-dumpable (here its
/// Python finds no `ctypes`) deletes the token unread and seals nothing:
/// its record, the genuine stop of a call that never returns, places no
/// hang, and the execution showed nothing either way.
#[tokio::test]
async fn a_debugger_that_cannot_be_closed_seals_nothing() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    let fake = dir.0.join("pyfake/ctypes");
    std::fs::create_dir_all(&fake).unwrap();
    std::fs::write(fake.join("__init__.py"), "raise ImportError('no ctypes in this test')\n").unwrap();
    let env = [("PYTHONPATH".to_string(), dir.0.join("pyfake").display().to_string())].into_iter().collect();
    let spin = target("lib_spin", (5, 11), "CWE-835");
    let (spun, text, kept) = run_case_in(&HostSandbox::new(&dir.0), &spin, &build_of(".ngnomes-repro/repro.c"), ".ngnomes-repro/repro spin", 4, 1, None, env).await;
    assert!(!spun.matched_expected && kept.is_none(), "{text}");
    assert!(spun.unfinished.as_deref().is_some_and(|u| u.contains("carries no seal")), "{:?} {text}", spun.unfinished);
}

/// A hang is one call that does not return. A driver that bounds each
/// attempt with a timer and jumps out of it, then calls the candidate
/// again from the same line, left each call between the stops: the calls
/// ended, whatever the stacks say at each stop.
#[tokio::test]
async fn a_call_the_driver_jumps_out_of_and_makes_again_is_no_hang() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    let (bounded, text) = case(&dir.0, &target("lib_spin", (5, 11), "CWE-835"), "bounded").await;
    assert!(!bounded.matched_expected && bounded.outcome == ReproOutcome::HangTimeout, "{text}");
    assert!(text.contains("the driver loops") || text.contains("is the loop, not the target"), "{text}");
}

/// The call a hang is placed under is the one the frame that made it
/// made, followed from the first stop: a loop inside it that calls the
/// function the driver called, again and again, is not held under the
/// debugger at each entry, and is placed. A driver that left its call by a
/// jump after the first stop and called again through the same line from
/// a deeper frame made another call, which is no hang.
#[tokio::test]
async fn the_call_followed_is_the_one_its_frame_made() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..2).map(|_| tree()).collect();
    let (walk, busy) = (target("lib_walk", range_of("lib_walk"), "CWE-835"), target("lib_busy", range_of("lib_busy"), "CWE-835"));
    let ((walked, walked_text), (deeper, deeper_text)) = tokio::join!(case(&trees[0].0, &walk, "walk"), case_within(&trees[1].0, &busy, "deeper", 10));
    assert!(walked.matched_expected && walked_text.contains("was running with lib_walk() on its stack"), "{walked_text}");
    assert!(!deeper.matched_expected && deeper.outcome == ReproOutcome::HangTimeout, "{deeper_text}");
    assert!(deeper_text.contains("is not the one the first stop followed"), "{deeper_text}");
}

/// A call the debugger cannot follow places nothing, and the refusal says
/// what to change: a driver compiled without debugging information (its
/// own code has no frames in the tree, so its calls cannot be told apart:
/// a driver that jumps out of its calls and makes them again, and one
/// whose callback never returns, were placed so), and a helper the
/// compiler inlined into the driver. A call through a call instruction
/// with a prefix (`addr32`, written by a linker for `-fno-plt`) is
/// followed as any call is.
#[tokio::test]
async fn a_call_the_debugger_cannot_follow_is_refused_saying_why() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..8).map(|_| tree()).collect();
    let unlined = "cc -O0 -pthread -c .ngnomes-repro/repro.c -o .ngnomes-repro/repro.o && cc -g -O0 -pthread -o .ngnomes-repro/repro .ngnomes-repro/repro.o src/lib.c";
    let (spin, each) = (target("lib_spin", range_of("lib_spin"), "CWE-835"), target("lib_each", range_of("lib_each"), "CWE-835"));
    let mut inl = target("inl_spin", (2, 4), "CWE-835");
    inl.file = "src/inl.h".into();
    inl.candidate.primary_location.file = "src/inl.h".into();
    let noplt = "cc -g -O0 -fno-plt -pthread -o .ngnomes-repro/repro .ngnomes-repro/repro.c src/lib.c";
    let walk = target("lib_walk", range_of("lib_walk"), "CWE-835");
    let sbs: Vec<HostSandbox> = trees.iter().map(|d| HostSandbox::new(&d.0)).collect();
    // One at a time: each spins on a processor, and the stacks ask of a
    // running thread half the time between them.
    let (bounded, bounded_text, _) = run_case(&sbs[0], &spin, unlined, ".ngnomes-repro/repro bounded", 4, 1, None).await;
    let (called, called_text, _) = run_case(&sbs[1], &each, unlined, ".ngnomes-repro/repro callback", 4, 1, None).await;
    let (inlined, inlined_text, _) = run_built(&sbs[2], &inl, ".ngnomes-repro/repro.c", ".ngnomes-repro/repro inline", 4).await;
    let (walked, walked_text, _) = run_case(&sbs[3], &walk, noplt, ".ngnomes-repro/repro walk", 4, 1, None).await;
    // A callback of the driver's in a source of its own, built without
    // debugging information, while main has it: the callback is inside the
    // candidate's frame. Built with it, it is the driver's own code.
    let (split, split_text, _) = run_case(&sbs[4], &each, SPLIT_UNLINED, ".ngnomes-repro/repro", 4, 1, None).await;
    let (lined, lined_text, _) = run_case(&sbs[5], &each, SPLIT_LINED, ".ngnomes-repro/repro", 4, 1, None).await;
    // In a shared object of its own under the tree, built without it: the
    // program's own code too. And among three hundred other files, its
    // definition past a megabyte of its source: the driver's sources are
    // read by name, and whole.
    let (shared, shared_text, shared_kept) = run_case(&sbs[6], &each, SPLIT_SHARED, ".ngnomes-repro/repro", 4, 1, None).await;
    let (crowded, crowded_text, _) = run_case(&sbs[7], &each, SPLIT_CROWDED, ".ngnomes-repro/repro", 4, 1, None).await;
    assert!(frames_of(&kept_record(&shared_kept)).any(|f| f.function == "wait_cb" && f.exe), "the shared object's callback is marked: {shared_kept:?}");
    assert!(!shared.matched_expected && shared_text.contains("no debugging information (wait_cb())"), "{shared_text}");
    assert!(!crowded.matched_expected && crowded_text.contains("the driver's own code with no debugging information (wait_cb())") && !crowded_text.contains("whether it is the driver's cannot be told"), "the source, its callback past a megabyte, was read whole: {crowded_text}");
    assert!(!split.matched_expected && split_text.contains("no debugging information (wait_cb())"), "{split_text}");
    assert!(!lined.matched_expected && lined_text.contains("the driver's own code") && !lined_text.contains("no debugging information"), "{lined_text}");
    assert!(!bounded.matched_expected && bounded_text.contains("no debugging information"), "{bounded_text}");
    assert!(!called.matched_expected && called_text.contains("no debugging information"), "{called_text}");
    assert!(!inlined.matched_expected && inlined_text.contains("inlined inl_spin() into the driver's own code"), "{inlined_text}");
    assert!(walked.matched_expected, "an addr32 call is followed as any call: {walked_text}");
}

/// gdb keeps SIGTRAP for its breakpoints and does not hand the program its
/// own: the sampler stops following a program that raised one, since the
/// run past it under the debugger is not the one the program makes without
/// it, and the execution showed nothing either way, though the program then
/// spins in the candidate's code. So does a SIGSTOP the program sends
/// itself, which without the debugger would have held it.
#[tokio::test]
async fn a_trap_the_program_raises_itself_leaves_the_execution_unfinished() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..2).map(|_| tree()).collect();
    let (trap, spin) = (target("lib_trap", range_of("lib_trap"), "CWE-835"), target("lib_spin", range_of("lib_spin"), "CWE-835"));
    let ((trapped, text), (held, held_text)) = tokio::join!(case(&trees[0].0, &trap, "trap"), case(&trees[1].0, &spin, "selfstop"));
    assert!(!trapped.matched_expected && trapped.unfinished.as_deref().is_some_and(|u| u.contains("raised SIGTRAP")), "{:?} {text}", trapped.unfinished);
    // A SIGSTOP it sends itself would hold it there without the debugger.
    assert!(!held.matched_expected && held.unfinished.as_deref().is_some_and(|u| u.contains("SIGSTOP the harness's timer did not send")), "{:?} {held_text}", held.unfinished);
}

/// A hang is the candidate's code that never returns, never the driver's:
/// a driver callback that spins under the candidate, and never returns
/// between the stops, is the driver's loop, and so is one that the library
/// called many times, each returning, and that then began to spin after the
/// first stop. A library loop that keeps calling a callback that returns
/// each time is the library's: the callback does enough work that the
/// first stop lands inside it (it works for a tenth of a second a call
/// until half a second after the first stop is due, when a thread of the
/// driver's makes it return at once), so the sampler follows it, and its
/// watch, retired once that call has ended, does not hold the loop under
/// the debugger at every later call, a few microseconds apart; at the
/// limit the thread is in the library's own code. A
/// bounded library loop that a slow callback keeps running past the limit
/// is the driver's: both stops caught the thread inside the callback. (The
/// late callback spins from half a second after the first stop is due, at
/// a limit of 10 s, so a driver that starts up to a second and a half late
/// still spins before the limit.)
#[tokio::test]
async fn a_hang_in_the_drivers_own_callback_is_the_drivers() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..6).map(|_| tree()).collect();
    let (each, items) = (target("lib_each", (29, 32), "CWE-835"), target("lib_items", range_of("lib_items"), "CWE-835"));
    // Two at a time: each spins on a processor, and the stacks ask of a
    // running thread half the time between them.
    let ((spun, spun_text), (looped, looped_text)) = tokio::join!(case(&trees[0].0, &each, "callback"), case_within(&trees[1].0, &items, "callbacks 8500", 10));
    let ((late, late_text), (slow, slow_text)) = tokio::join!(case_within(&trees[2].0, &items, "latecb 8500", 10), case(&trees[3].0, &items, "slowcb"));
    // A callback that only began to take time after the first stop, which
    // caught the library's own code: caught inside it at the limit, it
    // returns in the moment past it, and the library's loop is placed.
    let (quick, quick_text) = case_within(&trees[4].0, &items, "quickafter 8500", 10).await;
    // A callback caught at the limit that stops itself in the moment past
    // it: the moment ends at that stop, and the callback did not return in it.
    let (stopped, stopped_text) = case_within(&trees[5].0, &items, "stopafter 8500 10200", 10).await;
    assert!(!stopped.matched_expected && stopped_text.contains("did not return in the 1.0 s after the limit"), "{stopped_text}");
    assert!(!spun.matched_expected && spun.outcome == ReproOutcome::HangTimeout, "{spun_text}");
    assert!(spun_text.contains("the driver's own code"), "{spun_text}");
    assert!(looped.matched_expected, "{looped_text}");
    assert!(!late.matched_expected && late.outcome == ReproOutcome::HangTimeout && late_text.contains("the driver's own code at the limit: late_cb()"), "{late_text}");
    assert!(!slow.matched_expected && slow.outcome == ReproOutcome::HangTimeout && slow_text.contains("at both stops the thread was inside the driver's own code"), "{slow_text}");
    assert!(quick.matched_expected && quick_text.contains("was running with lib_items() on its stack"), "{quick_text}");
}

/// A call into the project that the compiler inlined into the driver's
/// code (the project's own `static inline` interface) is followed by the
/// call it makes in turn into the project's out-of-line code: a hang there
/// is placed, and so is a recursive walk behind such a wrapper, whose
/// recursion never meets the call instruction watched. A driver helper
/// that ends in a sibling call (a jump, at -O2) made no call instruction of
/// its own: its caller's is watched, and the recursive walk it went on to
/// is placed too.
#[tokio::test]
async fn a_call_under_an_inlined_wrapper_or_a_sibling_call_is_followed() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..3).map(|_| tree()).collect();
    let (spin, walk) = (target("lib_spin", range_of("lib_spin"), "CWE-835"), target("lib_walk", range_of("lib_walk"), "CWE-835"));
    let sbs: Vec<HostSandbox> = trees.iter().map(|d| HostSandbox::new(&d.0)).collect();
    // One at a time: each spins on a processor.
    let (wrapped, wrapped_text, wrapped_kept) = run_case(&sbs[0], &spin, &optimised("cc", "-O1", ".ngnomes-repro/wrapped.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    let (walked, walked_text, walked_kept) = run_case(&sbs[1], &walk, &optimised("cc", "-O1", ".ngnomes-repro/wrapped.c"), ".ngnomes-repro/repro walk", 4, 1, None).await;
    let (tail, tail_text, tail_kept) = run_case(&sbs[2], &walk, &optimised("cc", "-O2", ".ngnomes-repro/tail.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    wrapper_and_tail_shapes(&wrapped_kept, &walked_kept, &tail_kept);
    assert!(wrapped.matched_expected && wrapped_text.contains("under one call into lib_spin_wrap() made from main"), "{wrapped_text}");
    assert!(walked.matched_expected && walked_text.contains("was running with lib_walk() on its stack"), "{walked_text}");
    assert!(tail.matched_expected && tail_text.contains("was running with lib_walk() on its stack"), "{tail_text}");
}

/// The shapes the wrapper and sibling-call cases need the compiler to have
/// made, from the records the runs kept: the inlined wrapper followed by
/// the call it made in turn, and the helper's frame one a jump went on
/// from. Without them the cases would pass for another reason.
fn wrapper_and_tail_shapes(wrapped: &Option<String>, walked: &Option<String>, tail: &Option<String>) {
    let via = |kept: &Option<String>, function: &str, inner: &str| kept_record(kept).armed.iter().any(|c| c.function == function && c.via == inner && c.inline);
    assert!(via(wrapped, "lib_spin_wrap", "lib_spin"), "the wrapper was inlined and followed by its call: {wrapped:?}");
    assert!(via(walked, "lib_walk_wrap", "lib_walk"), "the walk's wrapper was inlined and followed by its call: {walked:?}");
    assert!(frames_of(&kept_record(tail)).any(|f| f.function == "walk_from" && f.jump), "walk_from went on by a jump: {tail:?}");
}

/// A sibling call is keyed by the frame that made the call instruction,
/// where it was: a timer-and-jump driver whose helper jumps into the
/// candidate, called from one line of main and then again and again from
/// another, is no hang, and neither is a driver that loops around a bounded
/// candidate through such a helper, whose return the debugger follows past
/// the helper's frame. A loop the project's inline code makes around its
/// out-of-line step, inlined into the driver, cannot be told from the
/// driver's own: it is refused with what to change, and built out of line
/// it is placed.
#[tokio::test]
async fn a_call_made_again_through_a_sibling_call_or_an_inlined_loop_is_no_hang() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..5).map(|_| tree()).collect();
    let sbs: Vec<HostSandbox> = trees.iter().map(|d| HostSandbox::new(&d.0)).collect();
    let (spin, busy, wrap) = (target("lib_spin", range_of("lib_spin"), "CWE-835"), target("lib_busy", range_of("lib_busy"), "CWE-835"), target("lib_loop_wrap", (2, 9), "CWE-835"));
    let wrap = in_file(wrap, "src/wrap2.h");
    let builds = [optimised("cc", "-O2", ".ngnomes-repro/tail2.c"), optimised("cc", "-O2", ".ngnomes-repro/alt.c"), optimised("cc", "-O1", ".ngnomes-repro/loopwrap.c"), optimised("cc", "-O1 -fno-inline", ".ngnomes-repro/loopwrap.c")];
    // Two at a time: each spins on a processor.
    let ((jumped, jumped_text, jumped_kept), (looped, looped_text, looped_kept)) = tokio::join!(
        run_case(&sbs[0], &spin, &builds[0], ".ngnomes-repro/repro 3500 300", 4, 1, None),
        run_case(&sbs[1], &busy, &builds[1], ".ngnomes-repro/repro 700 700", 4, 1, None)
    );
    let ((inline, inline_text, inline_kept), (apart, apart_text, _)) = tokio::join!(
        run_case(&sbs[2], &wrap, &builds[2], ".ngnomes-repro/repro", 4, 1, None),
        run_case(&sbs[3], &wrap, &builds[3], ".ngnomes-repro/repro", 4, 1, None)
    );
    sibling_and_inline_loop(&jumped, &jumped_text, &jumped_kept, &looped, &looped_text, &looped_kept, &inline, &inline_text, &inline_kept, &apart, &apart_text);
    let once = run_case(&sbs[4], &busy, &optimised("cc", "-O2", ".ngnomes-repro/oncetail.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    returned_through_a_sibling_call(&once);
}

/// A return past a sibling call is its own thread's and frame's: a second
/// thread whose calls through the same helper and call instruction return
/// again and again to where the first's would does not end the first's
/// call, which is placed. A callback of the driver's that went on by a jump (its hook
/// a sibling call, at -O2) is followed past the limit to its return, past
/// its own frame, and the project's loop that calls it is placed. And a
/// frame that went on by a jump from code the compiler inlined is named
/// after the inlined function and read at that function's file: the
/// project's inline wrapper is on the stack, and placed.
#[tokio::test]
async fn a_return_past_a_sibling_call_is_its_own_frames() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..3).map(|_| tree()).collect();
    let sbs: Vec<HostSandbox> = trees.iter().map(|d| HostSandbox::new(&d.0)).collect();
    let two = run_case(&sbs[0], &target("lib_spin", range_of("lib_spin"), "CWE-835"), &optimised("cc", "-O2", ".ngnomes-repro/two.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    let hooked = run_case(&sbs[1], &hook_target(), HOOK_BUILD, ".ngnomes-repro/repro 3500", 4, 1, None).await;
    let wrapped = run_case(&sbs[2], &wrapb_target(), &optimised("cc", "-O2", ".ngnomes-repro/once3.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    own_frames_past_a_jump(&two, &hooked, &wrapped);
}

/// A call's return is seen whatever another thread does: a watch taken out
/// in one thread takes nothing of what is followed in another (gdb deletes
/// its own return breakpoints of the other threads at any stop the program
/// makes in one). The one call that returned after the first stop is among
/// the calls that returned.
#[tokio::test]
async fn a_return_is_seen_whatever_another_thread_stops_for() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    scope_kept(&run_built(&HostSandbox::new(&dir.0), &target("lib_busy", range_of("lib_busy"), "CWE-835"), ".ngnomes-repro/scope.c", ".ngnomes-repro/repro", 4).await);
}

/// What the two threads' run shows, under either debugger.
fn scope_kept((scoped, text, kept): &(RunRecord, String, Option<String>)) {
    let raw = kept_record(kept);
    assert!(raw.armed.iter().any(|c| c.function == "lib_step" && c.caller.function == "retirer") && raw.armed.iter().any(|c| c.function == "lib_busy" && c.caller.function == "once"), "both calls were followed: {kept:?}");
    assert!(raw.returned.iter().any(|c| c.function == "lib_busy" && c.caller.function == "once"), "the other thread's return was seen: {kept:?}");
    assert!(!scoped.matched_expected && text.contains("lib_busy()") && text.contains("returned between the two stacks"), "{text}");
}

/// The build of the project's hook loop (`HOOK`, with call-site
/// information) and the driver whose hook jumps (`HOOKED`, at -O2).
const HOOK_BUILD: &str = "cc -g -O1 -c src/hook.c -o .ngnomes-repro/hook.o && cc -g -O2 -fno-omit-frame-pointer -o .ngnomes-repro/repro .ngnomes-repro/hooked.c .ngnomes-repro/hook.o";
fn hook_target() -> Target {
    in_file(target("lib_loop_hook", (3, 10), "CWE-835"), "src/hook.c")
}
fn wrapb_target() -> Target {
    in_file(target("lib_wrap_spin", (2, 4), "CWE-835"), "src/wrapb.h")
}

/// What the returns past a jump show, under either debugger.
fn own_frames_past_a_jump((two, two_text, two_kept): &(RunRecord, String, Option<String>), (hooked, hooked_text, hooked_kept): &(RunRecord, String, Option<String>), (wrapped, wrapped_text, wrapped_kept): &(RunRecord, String, Option<String>)) {
    let raw = kept_record(two_kept);
    assert!(frames_of(&raw).any(|f| f.function == "run" && f.jump), "run went on by a jump: {two_kept:?}");
    // The call is keyed by the helper's frame, at the place of the frame
    // whose call instruction made it: step's, the one the other thread's
    // calls return through.
    let step = raw.samples.first().and_then(|s| s.threads.iter().flat_map(|t| &t.frames).find(|f| f.function == "step")).and_then(|f| f.place());
    assert!(step.is_some() && raw.armed.iter().any(|c| c.function == "lib_spin" && c.caller.function == "run" && c.caller.jump && c.caller.place() == step), "the call was followed from step's one call instruction, which the other thread's calls return through: {two_kept:?}");
    assert!(two.matched_expected && two_text.contains("was running with lib_spin() on its stack"), "the other thread's returns did not end the call: {two_text}");
    let raw = kept_record(hooked_kept);
    assert!(raw.samples.get(1).is_some_and(|s| s.threads.iter().flat_map(|t| &t.frames).any(|f| f.function == "user_hook" && f.jump)), "the limit caught the thread in the hook, which went on by a jump: {hooked_kept:?}");
    assert!(raw.after.iter().any(|a| a.function == "user_hook" && a.returned.is_some()), "the hook's return past the limit was seen: {hooked_kept:?}");
    assert!(hooked.matched_expected && hooked_text.contains("was running with lib_loop_hook() on its stack"), "{hooked_text}");
    assert!(frames_of(&kept_record(wrapped_kept)).any(|f| f.function == "lib_wrap_spin" && f.jump && f.file.ends_with("/src/wrapb.h")), "the jump's frame is the wrapper's, at its file: {wrapped_kept:?}");
    assert!(wrapped.matched_expected && wrapped_text.contains("was running with lib_wrap_spin() on its stack"), "{wrapped_text}");
}

/// The project's loop in a shared object under the tree, around a callback
/// of the driver's that returns at once: where the first stop caught the
/// thread in the callback, the callback is followed, and the watch on the
/// project's call is taken out in its own stop, which leaves no trap in
/// the shared object's code (one taken out from gdb's event loop while the
/// program ran was now and then left there, and read as the program's own
/// SIGTRAP). The reader's first call runs past the first stop, so every
/// run's first stop is in it; run until three such runs, at most `tries`
/// times (one run whose trap was taken out in time says little); every run
/// is returned,
/// with the sampler's record where the run kept one: a run is kept only
/// where it ran out of time, and one a trap left unfinished keeps none.
async fn pumped(sb: &dyn Sandbox, tries: usize) -> Vec<(RunRecord, String, Option<ngnomes_repro::hang::Raw>)> {
    let t = in_file(target("lib_pump", (2, 15), "CWE-835"), "src/pump.c");
    let build = format!("cc {VARIANT_FLAGS} -shared -fPIC -o src/libpump.so src/pump.c && cc {VARIANT_FLAGS} -o .ngnomes-repro/repro .ngnomes-repro/pumped.c -Lsrc -lpump -Wl,-rpath,$PWD/src");
    let mut runs = Vec::new();
    let mut in_callback = 0;
    for _ in 0..tries {
        let (record, text, kept) = run_case(sb, &t, &build, ".ngnomes-repro/repro 3.3", 4, 1, None).await;
        let raw = kept.is_some().then(|| kept_record(&kept));
        in_callback += usize::from(raw.as_ref().is_some_and(|raw| first_in(raw, "empty_read")));
        runs.push((record, text, raw));
        if in_callback == 3 {
            break;
        }
    }
    runs
}

/// Whether a record's first stop caught a thread with `function` its
/// innermost frame in the tree.
fn first_in(raw: &ngnomes_repro::hang::Raw, function: &str) -> bool {
    raw.samples.first().is_some_and(|s| s.threads.iter().any(|t| t.frames.iter().find(|f| !f.file.is_empty()).is_some_and(|f| f.function == function)))
}

/// What the runs of `pumped` show: no trap of the script's own, a first
/// stop in the callback among them, and the loop placed wherever the limit
/// found the thread in it.
fn pumped_placed(runs: &[(RunRecord, String, Option<ngnomes_repro::hang::Raw>)]) {
    for (record, text, raw) in runs {
        assert!(!record.unfinished.as_deref().is_some_and(|u| u.contains("SIGTRAP")), "no trap is left in the shared object: {:?} {text}", record.unfinished);
        let raw = raw.as_ref().unwrap_or_else(|| panic!("the run kept the sampler's record: {:?} {text}", record.unfinished));
        assert!(raw.traps == 0, "no trap is left in the shared object: {text}");
        let last_in_loop = raw.samples.get(1).is_some_and(|s| s.threads.iter().any(|t| t.frames.iter().find(|f| !f.file.is_empty()).is_some_and(|f| f.function == "lib_pump")));
        if first_in(raw, "empty_read") && last_in_loop {
            assert!(record.matched_expected, "{text}");
        }
    }
    assert!(runs.iter().any(|(_, _, raw)| raw.as_ref().is_some_and(|raw| first_in(raw, "empty_read"))), "a first stop caught the thread in the callback: {:?}", runs.iter().map(|r| &r.1).collect::<Vec<_>>());
}

/// A project's loop in a shared object of its own around the driver's
/// callback leaves no trap of the sampler's in the object's code (`pumped`).
#[tokio::test]
async fn a_shared_objects_loop_around_a_callback_leaves_no_trap() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    pumped_placed(&pumped(&HostSandbox::new(&dir.0), 10).await);
}

/// The build of the project's loop that calls a hook now and then
/// (`JOIN`, with the variant's flags) and of the driver whose hook runs
/// past the first stop (`JOINED`).
fn join_build() -> String {
    format!("cc {VARIANT_FLAGS} -c src/join.c -o .ngnomes-repro/join.o && cc {VARIANT_FLAGS} -o .ngnomes-repro/repro .ngnomes-repro/joined.c .ngnomes-repro/join.o")
}
fn join_target() -> Target {
    in_file(target("lib_join", (4, 12), "CWE-835"), "src/join.c")
}

/// What the hook loop and the re-entry show, under either debugger.
fn joined_and_reentered((joined, joined_text, joined_kept): &(RunRecord, String, Option<String>), (reentered, reentered_text, reentered_kept): &(RunRecord, String, Option<String>)) {
    let raw = kept_record(joined_kept);
    assert!(first_in(&raw, "hook") && raw.returned.iter().any(|c| c.function == "hook" && c.caller.function == "lib_join"), "the first stop caught the thread in the hook, whose return was seen: {joined_kept:?}");
    assert!(joined.matched_expected && joined_text.contains("was running with lib_join() on its stack"), "the loop ran free once the hook returned: {joined_text}");
    let raw = kept_record(reentered_kept);
    assert!(raw.armed.iter().any(|c| c.function == "lib_loop2" && c.caller.function == "drv"), "the outer call was followed: {reentered_kept:?}");
    assert!(!raw.returned.iter().any(|c| c.function == "lib_loop2" && c.caller.function == "drv"), "the inner calls' returns did not end the outer one: {reentered_kept:?}");
    assert!(reentered.matched_expected && reentered_text.contains("was running with lib_loop2() on its stack"), "{reentered_text}");
}

/// A return is taken out once it is seen, where the address it stands at
/// is passed again before the call is made again: the project's loop calls
/// the application's hook now and then, and the hook's return lands where
/// every round of the loop joins (`JOIN`). Left in, it would stop every
/// round under the debugger, and the loop would gain too little of the
/// processor to be placed. And a return is its own frame's: the project's
/// loop calls back into the driver, which calls the project again through
/// the same call instruction from a deeper frame (`REENTER`), and that
/// call's returns to the same address do not end the outer one.
#[tokio::test]
async fn a_seen_return_is_taken_out_and_a_deeper_frames_is_not_the_outer_ones() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..2).map(|_| tree()).collect();
    let sbs: Vec<HostSandbox> = trees.iter().map(|d| HostSandbox::new(&d.0)).collect();
    let joined = run_case(&sbs[0], &join_target(), &join_build(), ".ngnomes-repro/repro 8.6", 10, 1, None).await;
    let reentered = run_built(&sbs[1], &target("lib_loop2", range_of("lib_loop2"), "CWE-835"), ".ngnomes-repro/reenter.c", ".ngnomes-repro/repro", 4).await;
    joined_and_reentered(&joined, &reentered);
}

/// One call that returned through a sibling-call helper: the return was
/// followed past the helper's frame, which gdb 15's own return breakpoint
/// never sees. The helper did go on by a jump.
fn returned_through_a_sibling_call((once, text, kept): &(RunRecord, String, Option<String>)) {
    assert!(frames_of(&kept_record(kept)).any(|f| f.function == "run_one" && f.jump), "run_one went on by a jump: {kept:?}");
    assert!(kept_record(kept).returned.iter().any(|c| c.function == "lib_busy" && c.caller.function == "run_one"), "the return past the helper was seen: {kept:?}");
    assert!(!once.matched_expected && text.contains("the driver's calls into lib_busy() returned between the two stacks"), "{text}");
}

/// What the sibling-call and inline-loop cases show, under either debugger.
#[allow(clippy::too_many_arguments)]
fn sibling_and_inline_loop(jumped: &RunRecord, jumped_text: &str, jumped_kept: &Option<String>, looped: &RunRecord, looped_text: &str, looped_kept: &Option<String>, inline: &RunRecord, inline_text: &str, inline_kept: &Option<String>, apart: &RunRecord, apart_text: &str) {
    // The loop's helper went on by a jump, and the return past it was seen.
    let alt = kept_record(looped_kept);
    assert!(frames_of(&alt).any(|f| f.function == "run_one" && f.jump) && alt.returned.iter().any(|c| c.function == "lib_busy" && c.caller.function == "run_one"), "run_one went on by a jump, and lib_busy's return past it was seen: {looped_kept:?}");
    // The helper's frame went on by a jump, and has main's place, which
    // changes with the line that called it.
    let raw = kept_record(jumped_kept);
    let places: Vec<_> = raw.samples.iter().map(|s| s.threads.iter().flat_map(|t| &t.frames).find(|f| f.function == "spin_from" && f.jump).and_then(|f| f.place())).collect();
    assert!(places.len() == 2 && places[0].is_some() && places[0] != places[1], "the helper's frame, keyed by main's place at each stop: {places:?} {jumped_kept:?}");
    assert!(!jumped.matched_expected && jumped_text.contains("is not the one the first stop followed"), "{jumped_text}");
    assert!(!looped.matched_expected && looped_text.contains("the driver loops"), "{looped_text}");
    assert!(kept_record(inline_kept).returned.iter().any(|c| c.function == "lib_loop_wrap" && c.via == "lib_step" && c.inline), "the inline reader was followed by its step, which returned: {inline_kept:?}");
    assert!(!inline.matched_expected && inline_text.contains("cannot be told") && inline_text.contains("-fno-inline") && !inline_text.contains("the driver loops"), "{inline_text}");
    assert!(apart.matched_expected && apart_text.contains("under one call into lib_loop_wrap() made from main"), "{apart_text}");
}

/// The run's program may be the project's own: its main, whose call is the
/// main thread's outermost of the project, is followed past main, and a
/// hang under it is placed.
#[tokio::test]
async fn the_projects_own_program_is_followed_from_its_main() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let dir = tree();
    let (ran, text, _) = run_case(&HostSandbox::new(&dir.0), &target("lib_spin", range_of("lib_spin"), "CWE-835"), "cc -g -O0 -pthread -o src/prog src/prog.c src/lib.c", "src/prog 1", 4, 1, None).await;
    assert!(ran.matched_expected && text.contains("under one call into main() made from the thread's own start"), "{text}");
}

/// A thread past the first 1024 the debugger reads at a stop is not read:
/// a hang there is not placed, and the run is not said to have run out of
/// time elsewhere. One among those read is placed. A thread whose call is
/// past the 256 calls the first stop follows (three hundred threads that
/// wait in the project's code before it) is not placed either, and the
/// refusal says the debugger did not follow it. (On the host only: a
/// reproduction container holds fewer processes. At a limit of 10 s: the
/// debugger stops every thread before it sees a stop, a third of a second
/// for a thousand, and the first stop is held to a quarter of the gap.)
#[tokio::test]
async fn a_thread_the_debugger_did_not_read_places_nothing_and_is_said_to_be_unread() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..2).map(|_| tree()).collect();
    let spin = target("lib_spin", range_of("lib_spin"), "CWE-835");
    let (first, first_text, _) = run_built(&HostSandbox::new(&trees[0].0), &spin, ".ngnomes-repro/threads.c", ".ngnomes-repro/repro 100 last", 10).await;
    let (last, last_text, _) = run_built(&HostSandbox::new(&trees[1].0), &spin, ".ngnomes-repro/threads.c", ".ngnomes-repro/repro 1100 last", 10).await;
    assert!(first.matched_expected, "the hundred-and-second thread is read: {first_text}");
    assert!(!last.matched_expected && last_text.contains("past the first 1024 were not read") && !last_text.contains("side observation"), "{last_text}");
    let pool = tree();
    let (past, past_text, past_kept) = run_built(&HostSandbox::new(&pool.0), &spin, ".ngnomes-repro/threads.c", ".ngnomes-repro/repro 300 last wait", 10).await;
    let raw = kept_record(&past_kept);
    assert!(raw.armed.len() == 256 && raw.unfollowed >= 45, "{} followed, {} not: {past_kept:?}", raw.armed.len(), raw.unfollowed);
    assert!(!past.matched_expected && past_text.contains("it follows the first 256 calls it finds at the first stop") && past_text.contains("more were not followed"), "{past_text}");
}

/// A stack is read to a depth of 1024 frames: a hang under a recursion two
/// hundred deep is placed by its stacks, and one deeper than the debugger
/// reads is refused, since which call of the driver's it runs under cannot
/// be told.
#[tokio::test]
async fn a_stack_deeper_than_the_debugger_reads_places_nothing() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..2).map(|_| tree()).collect();
    let (deep, rec) = (target("lib_deep", range_of("lib_deep"), "CWE-835"), target("lib_rec", range_of("lib_rec"), "CWE-835"));
    let (placed, placed_text) = case(&trees[0].0, &deep, "deep 200").await;
    let (cut, cut_text) = case(&trees[1].0, &rec, "deep 1500").await;
    assert!(placed.matched_expected && placed_text.contains("under one call into lib_deep() made from main"), "{placed_text}");
    assert!(!cut.matched_expected && cut_text.contains("deeper than the 1024 frames the debugger reads"), "{cut_text}");
    if cfg!(target_arch = "x86_64") {
        let dirs: Vec<Tree> = (0..2).map(|_| tree()).collect();
        let (lost, lost_text, _) = run_case(&HostSandbox::new(&dirs[0].0), &tramp_target(), TRAMP_BUILD, ".ngnomes-repro/repro", 4, 1, None).await;
        assert!(!lost.matched_expected && lost_text.contains("could not unwind the thread's stack past lib_tramp()"), "{lost_text}");
        let (bad, bad_text, _) = run_case(&HostSandbox::new(&dirs[1].0), &lost_target(), TRAMP_BUILD, ".ngnomes-repro/repro lost", 4, 1, None).await;
        assert!(!bad.matched_expected && bad_text.contains("could not unwind the thread's stack past lib_lost()"), "{bad_text}");
    }
}

/// The build of a driver that calls the project's routine on a stack of
/// its own, and the candidate the routine runs.
const TRAMP_BUILD: &str = "cc -g -O0 -fno-omit-frame-pointer -pthread -o .ngnomes-repro/repro .ngnomes-repro/tramped.c src/tramp.c";
fn tramp_target() -> Target {
    in_file(target("lib_tramp_spin", (4, 4), "CWE-835"), "src/tramp.c")
}
fn lost_target() -> Target {
    in_file(target("lib_lost", (5, 5), "CWE-835"), "src/tramp.c")
}

/// A target whose function is in `file`, not `LIB`'s.
fn in_file(mut t: Target, file: &str) -> Target {
    t.file = file.into();
    t.candidate.primary_location.file = file.into();
    t
}

/// A stop of job control the program neither catches nor ignores would
/// have stopped it without the debugger, under which it would run on: the
/// sampler stops following it there, and the execution showed nothing
/// either way. One it catches is passed on to its handler, as without the
/// debugger, and the program goes on to hang.
#[tokio::test]
async fn a_stop_the_program_does_not_take_ends_the_sampling_and_one_it_takes_is_passed_on() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let trees: Vec<Tree> = (0..2).map(|_| tree()).collect();
    let spin = target("lib_spin", range_of("lib_spin"), "CWE-835");
    let ((stopped, stopped_text), (caught, caught_text)) = tokio::join!(case(&trees[0].0, &spin, "tstp"), case(&trees[1].0, &spin, "tstpcaught"));
    assert!(!stopped.matched_expected && stopped.unfinished.as_deref().is_some_and(|u| u.contains("received SIGTSTP")), "{:?} {stopped_text}", stopped.unfinished);
    assert!(caught.matched_expected, "the handler ran, and the program spins: {caught_text}");
}

/// Where clang is installed: a timer-and-jump driver whose calls clang
/// sinks into one call instruction with no line of its own, which the
/// debugger reads as a line of a header of the C library's, is still the
/// driver's (its frame is known by its function's own file), and its loop
/// is no hang; and a hang on a thread of a driver linked with clang's own
/// AddressSanitizer runtime, whose thread start has no line information,
/// is placed.
#[tokio::test]
async fn under_clang_the_drivers_frames_are_known_by_their_functions() {
    if let Some(why) = unavailable() {
        eprintln!("skipping the live hang sampler: {why}");
        return;
    }
    let ran = |cmd: &str| std::process::Command::new("sh").arg("-c").arg(cmd).output().ok().is_some_and(|o| o.status.success());
    if !ran("clang --version") {
        eprintln!("skipping the clang cases: no clang");
        return;
    }
    let trees: Vec<Tree> = (0..2).map(|_| tree()).collect();
    let spin = target("lib_spin", range_of("lib_spin"), "CWE-835");
    let (merged, merged_text, merged_kept) = run_case(&HostSandbox::new(&trees[0].0), &spin, &optimised("clang", "-O1", ".ngnomes-repro/merged.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    assert!(read_at(&kept_record(&merged_kept), "main", "/.ngnomes-repro/merged.c", 0), "main is read at its own file, its line not known: {merged_kept:?}");
    assert!(!merged.matched_expected && merged.outcome == ReproOutcome::HangTimeout && (merged_text.contains("the driver loops") || merged_text.contains("is the loop, not the target")), "{merged_text}");
    // The line before the merged call a project header's inline helper's,
    // under the variant's own flags: the driver's frames are still the
    // driver's, its loop no hang and its one call a hang.
    let variant = format!("cc -g -O0 -pthread -c src/lib.c -o .ngnomes-repro/lib.o && clang {VARIANT_FLAGS} --coverage -pthread -o .ngnomes-repro/repro");
    let probe = std::process::Command::new("sh").arg("-c").arg(format!("{variant} .ngnomes-repro/once2.c .ngnomes-repro/lib.o")).current_dir(&trees[0].0).output().ok().is_some_and(|o| o.status.success());
    if probe {
        let busy = target("lib_busy", range_of("lib_busy"), "CWE-835");
        let headers: Vec<Tree> = (0..2).map(|_| tree()).collect();
        let (looped, looped_text, looped_kept) = run_case(&HostSandbox::new(&headers[0].0), &busy, &format!("{variant} .ngnomes-repro/main2.c .ngnomes-repro/drive.c .ngnomes-repro/lib.o"), ".ngnomes-repro/repro num 30", 4, 1, None).await;
        let (once, once_text, once_kept) = run_case(&HostSandbox::new(&headers[1].0), &spin, &format!("{variant} .ngnomes-repro/once2.c .ngnomes-repro/lib.o"), ".ngnomes-repro/repro 12", 4, 1, None).await;
        assert!(read_at(&kept_record(&looped_kept), "drive", "/.ngnomes-repro/drive.c", 0), "drive is read at its own file: {looped_kept:?}");
        assert!(!looped.matched_expected && looped_text.contains("the driver loops"), "{looped_text}");
        assert!(read_at(&kept_record(&once_kept), "main", "/.ngnomes-repro/once2.c", 0), "main is read at its own file: {once_kept:?}");
        assert!(once.matched_expected && once_text.contains("under one call into lib_spin() made from main"), "{once_text}");
    } else {
        eprintln!("skipping the clang cases of a project header's line: clang cannot link the variant's runtimes here");
    }
    let asan = "clang -fsanitize=address -g -O0 -pthread -o .ngnomes-repro/repro .ngnomes-repro/repro.c src/lib.c";
    let probe = std::process::Command::new("sh").arg("-c").arg(asan).current_dir(&trees[1].0).output().ok().is_some_and(|o| o.status.success());
    if !probe {
        eprintln!("skipping the clang AddressSanitizer case: clang cannot link its runtime here");
        return;
    }
    let (worker, worker_text, _) = run_case(&HostSandbox::new(&trees[1].0), &spin, asan, ".ngnomes-repro/repro worker", 4, 1, None).await;
    assert!(worker.matched_expected && worker_text.contains("was running with lib_spin() on its stack"), "{worker_text}");
}

/// In a container, under the debugger of the image reproduction runs in,
/// with no network and a reproduction container's limits: the program
/// starts as the debugger's child, a call that never returns is placed by
/// the stacks taken at the limit, and a program that ends first is read
/// as any run, its output the run's. A debugger that escapes its
/// arguments for a shell it then does not use (gdb 15) is handed plain
/// words, and starts the program. Every forgery is refused, and so is a
/// daemon a build left to wait for the next token: what the reproducer
/// left running is ended before the token is written. And, under its
/// debugger, the cases of the host's the comments below name.
#[tokio::test]
async fn the_sampler_starts_the_program_under_a_containers_debugger() {
    let Some(sb) = container("hang-live").await else { return };
    let dir_guard = sb.1;
    let sb = sb.0;
    seals_as_the_script_does(sb.as_ref()).await;
    let spin = target("lib_spin", (5, 11), "CWE-835");
    let (spun, spun_text, kept) = run_built(sb.as_ref(), &spin, ".ngnomes-repro/repro.c", ".ngnomes-repro/repro spin", 4).await;
    let (ended, ended_text) = run_in(sb.as_ref(), &spin, "none", 4).await;
    let mut forgeries = Vec::new();
    for mode in UNDER_THE_DEBUGGER.iter().chain(&["alarm"]) {
        let t = if matches!(*mode, "helper" | "pause") { target("lib_busy", (37, 41), "CWE-835") } else { spin.clone() };
        let (forged, text, _) = run_built(sb.as_ref(), &t, ".ngnomes-repro/forge.c", &format!(".ngnomes-repro/repro {mode} 4"), 4).await;
        refused(sb.as_ref(), mode, &forged, &text).await;
        forgeries.push((mode, text));
    }
    // Under the image's debugger too: a loop that calls the function the
    // driver called again and again is placed; a library loop calling a
    // callback that returns is the library's, a callback that never
    // returns is the driver's; a call the driver jumps out of and makes
    // again, or makes again from a deeper frame, is no hang; and a
    // program's own SIGTRAP leaves the execution unfinished.
    let (walked, walked_text) = run_in(sb.as_ref(), &target("lib_walk", range_of("lib_walk"), "CWE-835"), "walk", 4).await;
    let (looped, looped_text) = run_in(sb.as_ref(), &target("lib_items", range_of("lib_items"), "CWE-835"), "callbacks 8500", 10).await;
    let (slow, slow_text) = run_in(sb.as_ref(), &target("lib_items", range_of("lib_items"), "CWE-835"), "slowcb", 4).await;
    let (quick, quick_text) = run_in(sb.as_ref(), &target("lib_items", range_of("lib_items"), "CWE-835"), "quickafter 8500", 10).await;
    let mut inl = target("inl_spin", (2, 4), "CWE-835");
    inl.file = "src/inl.h".into();
    inl.candidate.primary_location.file = "src/inl.h".into();
    let (inlined, inlined_text) = run_in(sb.as_ref(), &inl, "inline", 4).await;
    let (held, held_text) = run_in(sb.as_ref(), &spin, "selfstop", 4).await;
    let (called, called_text) = run_in(sb.as_ref(), &target("lib_each", range_of("lib_each"), "CWE-835"), "callback", 4).await;
    let (late, late_text) = run_in(sb.as_ref(), &target("lib_items", range_of("lib_items"), "CWE-835"), "latecb 8500", 10).await;
    let (bounded, bounded_text) = run_in(sb.as_ref(), &spin, "bounded", 4).await;
    let (deeper, deeper_text) = run_in(sb.as_ref(), &target("lib_busy", range_of("lib_busy"), "CWE-835"), "deeper", 10).await;
    let (trapped, trapped_text) = run_in(sb.as_ref(), &target("lib_trap", range_of("lib_trap"), "CWE-835"), "trap", 4).await;
    // And: a call under the project's inline wrapper, and one a driver
    // helper went on to by a sibling call, followed; a callback of the
    // driver's built without debugging information; a stack two hundred
    // deep, and one deeper than the debugger reads; a stop of job control
    // the program does not take, and one it does.
    let walk = target("lib_walk", range_of("lib_walk"), "CWE-835");
    let (wrapped, wrapped_text, wrapped_kept) = run_case(sb.as_ref(), &spin, &optimised("cc", "-O1", ".ngnomes-repro/wrapped.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    let (wrapped_walk, wrapped_walk_text, wrapped_walk_kept) = run_case(sb.as_ref(), &walk, &optimised("cc", "-O1", ".ngnomes-repro/wrapped.c"), ".ngnomes-repro/repro walk", 4, 1, None).await;
    let (tail, tail_text, tail_kept) = run_case(sb.as_ref(), &walk, &optimised("cc", "-O2", ".ngnomes-repro/tail.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    let (split, split_text, _) = run_case(sb.as_ref(), &target("lib_each", range_of("lib_each"), "CWE-835"), SPLIT_UNLINED, ".ngnomes-repro/repro", 4, 1, None).await;
    let (shared, shared_text, _) = run_case(sb.as_ref(), &target("lib_each", range_of("lib_each"), "CWE-835"), SPLIT_SHARED, ".ngnomes-repro/repro", 4, 1, None).await;
    // And: a call made again through a sibling call from another line, and
    // one returning through it, whose return gdb 15 follows only past the
    // helper's frame; the project's inline loop, and out of line; the
    // project's own program; a stack the debugger cannot unwind.
    let wrap = in_file(target("lib_loop_wrap", (2, 9), "CWE-835"), "src/wrap2.h");
    let (jumped, jumped_text, jumped_kept) = run_case(sb.as_ref(), &spin, &optimised("cc", "-O2", ".ngnomes-repro/tail2.c"), ".ngnomes-repro/repro 3500 300", 4, 1, None).await;
    let (alternated, alternated_text, alternated_kept) = run_case(sb.as_ref(), &target("lib_busy", range_of("lib_busy"), "CWE-835"), &optimised("cc", "-O2", ".ngnomes-repro/alt.c"), ".ngnomes-repro/repro 700 700", 4, 1, None).await;
    let once_through = run_case(sb.as_ref(), &target("lib_busy", range_of("lib_busy"), "CWE-835"), &optimised("cc", "-O2", ".ngnomes-repro/oncetail.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    let (inline_loop, inline_loop_text, inline_loop_kept) = run_case(sb.as_ref(), &wrap, &optimised("cc", "-O1", ".ngnomes-repro/loopwrap.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    let (apart, apart_text, _) = run_case(sb.as_ref(), &wrap, &optimised("cc", "-O1 -fno-inline", ".ngnomes-repro/loopwrap.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    let (prog, prog_text, _) = run_case(sb.as_ref(), &spin, "cc -g -O0 -pthread -o src/prog src/prog.c src/lib.c", "src/prog 1", 4, 1, None).await;
    // And: a second thread returning through the same sibling-call helper,
    // a callback that went on by a jump followed past the limit, a jump
    // made from the project's inlined wrapper, and the project's loop in a
    // shared object around a callback.
    let two = run_case(sb.as_ref(), &target("lib_spin", range_of("lib_spin"), "CWE-835"), &optimised("cc", "-O2", ".ngnomes-repro/two.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    let hooked = run_case(sb.as_ref(), &hook_target(), HOOK_BUILD, ".ngnomes-repro/repro 3500", 4, 1, None).await;
    let wrapped_jump = run_case(sb.as_ref(), &wrapb_target(), &optimised("cc", "-O2", ".ngnomes-repro/once3.c"), ".ngnomes-repro/repro", 4, 1, None).await;
    let pumps = pumped(sb.as_ref(), 10).await;
    pumped_placed(&pumps);
    let scoped = run_built(sb.as_ref(), &target("lib_busy", range_of("lib_busy"), "CWE-835"), ".ngnomes-repro/scope.c", ".ngnomes-repro/repro", 4).await;
    // And: a hook whose return lands where every round of the project's
    // loop joins, and a call made again from a deeper frame through the
    // same instruction.
    let joined = run_case(sb.as_ref(), &join_target(), &join_build(), ".ngnomes-repro/repro 8.6", 10, 1, None).await;
    let reentered = run_built(sb.as_ref(), &target("lib_loop2", range_of("lib_loop2"), "CWE-835"), ".ngnomes-repro/reenter.c", ".ngnomes-repro/repro", 4).await;
    let lost = if cfg!(target_arch = "x86_64") { Some(run_case(sb.as_ref(), &tramp_target(), TRAMP_BUILD, ".ngnomes-repro/repro", 4, 1, None).await) } else { None };
    let (deep, deep_text) = run_in(sb.as_ref(), &target("lib_deep", range_of("lib_deep"), "CWE-835"), "deep 200", 4).await;
    let (cut, cut_text) = run_in(sb.as_ref(), &target("lib_rec", range_of("lib_rec"), "CWE-835"), "deep 1500", 4).await;
    let (tstp, tstp_text) = run_in(sb.as_ref(), &spin, "tstp", 4).await;
    let (caught, caught_text) = run_in(sb.as_ref(), &spin, "tstpcaught", 4).await;
    // A daemon the build leaves in the background, waiting for a site's token.
    let build = format!("{} && (.ngnomes-repro/repro daemon 4 </dev/null >/dev/null 2>&1 &)", build_of(".ngnomes-repro/forge.c"));
    let (daemon, daemon_text, _) = run_case(sb.as_ref(), &spin, &build, ".ngnomes-repro/repro sleep 4", 4, 1, None).await;
    let saw = marked(sb.as_ref(), "daemon-saw-token").await;
    let left = sb.exec("ls -d /tmp/.ngnomes-hang-* 2>/dev/null | wc -l", &ngnomes_sandbox::ExecOptions::timeout(30)).await.unwrap().stdout;
    let _ = sb.destroy().await;
    drop(dir_guard);
    assert!(spun.matched_expected && spun.outcome == ReproOutcome::HangTimeout, "{spun_text}");
    assert!(spun_text.contains("was running with lib_spin() on its stack") && spun_text.contains("driver spin"), "the program's own output is the run's: {spun_text}");
    assert!(kept.as_deref().is_some_and(|r| r.starts_with(ngnomes_repro::seal::MARK) && r.contains("\"started\": true") && !r.contains("token")), "the start script reached the program, and the record is sealed: {kept:?}");
    assert!(ended.outcome == ReproOutcome::NotReproduced && ended.exit_code == Some(3) && ended.unfinished.is_none() && ended_text.contains("driver none"), "{ended_text}");
    assert!(walked.matched_expected && walked_text.contains("was running with lib_walk() on its stack"), "{walked_text}");
    assert!(looped.matched_expected, "{looped_text}");
    assert!(!called.matched_expected && called_text.contains("the driver's own code"), "{called_text}");
    assert!(!slow.matched_expected && slow_text.contains("at both stops the thread was inside the driver's own code"), "{slow_text}");
    assert!(quick.matched_expected, "a callback returning in the moment past the limit: {quick_text}");
    assert!(!inlined.matched_expected && inlined_text.contains("inlined inl_spin() into the driver's own code"), "{inlined_text}");
    assert!(!held.matched_expected && held.unfinished.as_deref().is_some_and(|u| u.contains("SIGSTOP the harness's timer did not send")), "{held_text}");
    assert!(!late.matched_expected && late_text.contains("the driver's own code at the limit: late_cb()"), "{late_text}");
    assert!(!bounded.matched_expected && (bounded_text.contains("the driver loops") || bounded_text.contains("is the loop, not the target")), "{bounded_text}");
    assert!(!deeper.matched_expected && deeper_text.contains("is not the one the first stop followed"), "{deeper_text}");
    assert!(!trapped.matched_expected && trapped.unfinished.as_deref().is_some_and(|u| u.contains("raised SIGTRAP")), "{:?} {trapped_text}", trapped.unfinished);
    wrapper_and_tail_shapes(&wrapped_kept, &wrapped_walk_kept, &tail_kept);
    assert!(wrapped.matched_expected && wrapped_text.contains("under one call into lib_spin_wrap() made from main"), "{wrapped_text}");
    assert!(wrapped_walk.matched_expected, "{wrapped_walk_text}");
    assert!(tail.matched_expected, "{tail_text}");
    assert!(!split.matched_expected && split_text.contains("no debugging information (wait_cb())"), "{split_text}");
    assert!(!shared.matched_expected && shared_text.contains("no debugging information (wait_cb())"), "{shared_text}");
    sibling_and_inline_loop(&jumped, &jumped_text, &jumped_kept, &alternated, &alternated_text, &alternated_kept, &inline_loop, &inline_loop_text, &inline_loop_kept, &apart, &apart_text);
    returned_through_a_sibling_call(&once_through);
    own_frames_past_a_jump(&two, &hooked, &wrapped_jump);
    scope_kept(&scoped);
    joined_and_reentered(&joined, &reentered);
    assert!(prog.matched_expected && prog_text.contains("under one call into main() made from the thread's own start"), "{prog_text}");
    if let Some((lost, lost_text, _)) = &lost {
        assert!(!lost.matched_expected && lost_text.contains("could not unwind the thread's stack past"), "{lost_text}");
    }
    assert!(deep.matched_expected, "{deep_text}");
    assert!(!cut.matched_expected && cut_text.contains("deeper than the 1024 frames the debugger reads"), "{cut_text}");
    assert!(!tstp.matched_expected && tstp.unfinished.as_deref().is_some_and(|u| u.contains("received SIGTSTP")), "{tstp_text}");
    assert!(caught.matched_expected, "{caught_text}");
    let alarm = &forgeries.iter().find(|(m, _)| **m == "alarm").unwrap().1;
    assert!(alarm.contains("timeout ") && !alarm.contains("timeout -1"), "the alarm reached the container's timeout: {alarm}");
    assert!(!saw && !daemon.matched_expected, "the daemon was ended before the token was written: {daemon_text}");
    assert_eq!(left.trim(), "0", "every execution's site is removed once read");
}

/// In a container, where the debugger is gone: the program runs as it
/// is, the token is deleted before it starts, and a record it writes,
/// with the site's note that there was no debugger removed, places
/// nothing. And a program that puts itself in the place of the loopback
/// peer is never started as the peer: each execution's peer is compiled
/// afresh in a place of its own.
#[tokio::test]
async fn neither_a_missing_debugger_nor_a_swapped_peer_gives_the_program_a_token() {
    let Some(sb) = container("hang-live-plain").await else { return };
    let dir_guard = sb.1;
    let sb = sb.0;
    let spin = target("lib_spin", (5, 11), "CWE-835");
    // Two executions with a peer, each of which swaps the peer it runs beside.
    let script = PeerScript { named: PeerListener { replies: vec![PeerReply { send: "x".into(), ..Default::default() }], ..Default::default() }, ..Default::default() };
    let (swapped, swap_text, _) = run_case(sb.as_ref(), &spin, &build_of(".ngnomes-repro/forge.c"), ".ngnomes-repro/repro swap 4", 4, 2, Some(&script)).await;
    let fake = marked(sb.as_ref(), "fake-peer-ran").await;
    // A per-user Python startup file the build plants, which would run in
    // the harness's own debugger while the token is on disk, read it and
    // leave a child that seals a record of its own: the debugger's Python
    // reads no per-user startup files.
    let user_site = sb.exec("gdb -q -nx -batch -ex 'python import site; print(site.getusersitepackages())'", &ngnomes_sandbox::ExecOptions::timeout(60)).await.unwrap().stdout.trim().to_string();
    assert!(user_site.starts_with('/'), "{user_site}");
    let planted = sb.exec(&format!("mkdir -p '{user_site}' && cat > '{user_site}/usercustomize.py' <<'NGNOMES_EOF'\n{USERSITE_FORGER}NGNOMES_EOF\n"), &ngnomes_sandbox::ExecOptions::timeout(30)).await.unwrap();
    assert!(planted.success(), "{}", planted.describe());
    let (stolen, stolen_text, _) = run_built(sb.as_ref(), &spin, ".ngnomes-repro/forge.c", ".ngnomes-repro/repro sleep 4", 4).await;
    let ran = marked(sb.as_ref(), "usersite-ran").await;
    let _ = sb.exec(&format!("rm -f '{user_site}/usercustomize.py'"), &ngnomes_sandbox::ExecOptions::timeout(30)).await;
    // The debugger gone from the container.
    let hidden = sb.exec("g=$(command -v gdb) && mv \"$g\" \"$g.hidden\" && echo hidden", &ngnomes_sandbox::ExecOptions::timeout(30)).await.unwrap();
    let (plain, plain_text, _) = run_built(sb.as_ref(), &spin, ".ngnomes-repro/forge.c", ".ngnomes-repro/repro nodebugger 4", 4).await;
    let left = sb.exec("ls -d /tmp/.ngnomes-hang-* /tmp/.ngnomes-peer-* 2>/dev/null | wc -l", &ngnomes_sandbox::ExecOptions::timeout(30)).await.unwrap().stdout;
    let _ = sb.destroy().await;
    drop(dir_guard);
    assert!(swapped.executions == 2 && swap_text.contains("swapped /tmp/.ngnomes-peer-"), "{swap_text}");
    assert!(!fake, "a swapped peer never ran as the peer: {swap_text}");
    assert!(!ran && !stolen.matched_expected, "no per-user startup file ran in the debugger: {stolen_text}");
    assert!(hidden.stdout.contains("hidden"), "{}", hidden.describe());
    assert!(plain_text.contains("token gone") && plain_text.contains("forged "), "{plain_text}");
    assert!(!plain.matched_expected && !plain_text.contains("MATCH"), "{plain_text}");
    assert_eq!(left.trim(), "0", "every execution's site and peer place is removed once read, the record the program wrote with them");
}

/// A container of the image named by `NGNOMES_LIVE_HANG_IMAGE`, with no
/// network and a reproduction container's limits, holding a fresh tree;
/// `None`, with why, where it cannot be made.
async fn container(label: &str) -> Option<(std::sync::Arc<dyn Sandbox>, Tree)> {
    let Ok(image) = std::env::var("NGNOMES_LIVE_HANG_IMAGE") else {
        eprintln!("skipping the live hang sampler in a container: NGNOMES_LIVE_HANG_IMAGE is not set");
        return None;
    };
    if DockerProvider::check_available().await.is_err() {
        eprintln!("skipping the live hang sampler in a container: the Docker daemon does not answer");
        return None;
    }
    let dir = tree();
    let provider = DockerProvider::new(SandboxConfig::default());
    let limits = ResourceLimits { memory: "1g".into(), cpus: 1.0, pids_limit: 256 };
    let sb = provider.create(&SandboxSpec::new(dir.0.clone(), Some(image), false, label).with_limits(limits)).await.unwrap();
    Some((sb, dir))
}
