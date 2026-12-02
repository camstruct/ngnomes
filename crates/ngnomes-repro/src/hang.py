# nGnomes hang sampler. Run by gdb in batch mode over a reproducer whose
# candidate predicts a hang:
#
#   NGNOMES_HANG_OUT=record.json NGNOMES_HANG_PID=pid NGNOMES_HANG_WORK=/work \
#   NGNOMES_HANG_TOKEN=token NGNOMES_HANG_TIMES=FIRST_MS,LIMIT_MS \
#       gdb -q -nx -batch -x hang.py --args sh start.sh PROGRAM [ARGS] 3>&1 4>&2
#
# where start.sh is `exec "$@" >&3 2>&4 3>&- 4>&-`, so every word the
# debugger is handed is a plain word. The files sit in a directory drawn
# for the execution, which the script takes out of the program's
# environment; the record says whether the start script reached the
# program (`started`). Before the program exists, the script makes the
# debugger non-dumpable, which closes its memory and environment to every
# process of the user without a capability, and reads and deletes the
# execution's token. A debugger the kernel does not hold non-dumpable
# deletes the token unread. The token is never written again: the first
# line of the record is the HMAC-SHA256 of the rest under it, and the
# harness takes no record without a seal that matches. The program runs
# as the debugger's child, so no permission to attach is needed, with its
# own output where the run's output goes. The timer is a thread of this
# script: at each of NGNOMES_HANG_TIMES (milliseconds after the program's
# pid is given) it stops the program with a SIGSTOP, which no program can
# block or catch, and records when it sent it. A stop counts as the
# timer's only where the kernel names this debugger as its sender. Every
# other signal reaches the program without a stop but these: a SIGSTOP the
# timer did not send, which is not passed on; a job-control stop (SIGTSTP,
# SIGTTIN, SIGTTOU), which is passed on, and which stops the program
# without the debugger unless it catches or ignores it, as the kernel's
# record of its dispositions says; and a SIGTRAP, which the debugger keeps
# for its breakpoints and does not hand on (gdb reports the program's own
# as a stop of no signal and no breakpoint). The script stops following
# the program at a stop that would have held it and at a SIGTRAP, counting
# it (`held`, `traps`): under the debugger the run past it is not the one
# the program makes without it, held by the stop, or its handler or the
# default action that ends it run by the SIGTRAP.
# The program can name this debugger as the sender of a SIGSTOP it sends
# itself, and can hold the timer back or put off when a stop is taken or
# seen; the record says when each was sent and seen, and the harness
# places nothing whose stops are not at the timer's times. At each of the
# timer's stops the stack of every thread, the first MAX_THREADS by the
# debugger's number (the rest are counted), is recorded past main into the
# C library's start, to a depth of MAX_FRAMES; one deeper, one past what
# the stop's budget of MAX_STOP_FRAMES frames leaves it, and one the
# debugger could not unwind past its last frame, is marked cut, with why,
# and nothing on it is followed. Each frame is recorded with the file of
# the function it runs (a frame the compiler did not inline is its
# function's file's, which its symbol names, where that file is the
# program's and the line table names another, its line then not known, 0;
# one named after code the compiler inlined keeps the line table's) and its
# line, its stack pointer and the address it runs or resumes at (a frame
# that went on to its callee by a jump, a sibling call, has the place of
# the frame whose call instruction made the call), with the processor time
# the kernel counts for the thread, the system call it is in, and when the
# stop was seen. At the first stop, each call a frame of the driver makes
# into the project's code, each call a frame of the project makes into the
# driver's (a callback), and each thread's outermost frame of the project
# (the project's own main among them, where the program is the project's),
# the first MAX_FOLLOWED of them (the rest are counted), is followed to its
# end: a call that returns before the second stop is recorded, and so is
# one the frame that made it makes again by the same call instruction,
# which it left some other way (a jump out of it). Only that frame runs
# that instruction while the call runs, so a loop inside the call, however
# deep it recurses, is not held under the debugger; a frame that went on
# to its callee by a jump made no call instruction, and its caller's is
# watched. A return is followed to the frame whose call instruction made
# the call, past the frames that went on by a jump, where it resumes on
# its thread with its stack pointer: by a breakpoint of the script's own,
# not gdb's finish breakpoint, which gdb deletes at a stop in another
# thread and which gdb 15 puts past a jump where the return never comes.
# A call the compiler inlined into the driver's own code has no
# instruction that made it and no return: where it makes a call of its own
# into the project's code, that call is followed in its place, and where
# it makes none it is recorded as such, not followed. Every frame of the
# program's own code (its executable, or a shared object under the tree)
# with no line information (code compiled without debugging information)
# is marked. A watch is kept only until every call it follows has ended,
# so a callback called again and again does not hold the program under the
# debugger at each call, and a return only until it is seen, so a loop
# that passes the address it stands at (the join point of a loop that
# calls a hook now and then, a comparator's return in the C library's
# sort) is not held at each pass: each is taken out in its own stop, as
# gdb takes out its own finish breakpoint there, while the thread that hit
# it is stopped. One taken out from gdb's event loop while the program ran
# was now and then left in a shared object's code, and the next call there
# raised it as the program's own SIGTRAP. At the second stop, each call of
# the driver's own code that a project frame made and that is still
# running there (a callback), the first MAX_FOLLOWED of them, is followed
# for a moment past the limit to its return: one the project calls again
# and again returns at once, one that loops does not. Then the program is
# killed. A program that ends first is recorded with how it ended, and its
# exit status is the debugger's.
#
# The script records what it saw and decides nothing: whether the run hangs
# in the candidate is decided by the harness from this record. It changes no
# memory and no register of the program, passes it every signal but a
# SIGSTOP, which the timer alone uses, and a SIGTRAP, which the debugger
# keeps, and calls none of its functions. The record says under which rules
# it was made (`version`), how deep it read each stack (`walk`), how many
# frames a stop reads (`stop_frames`), how many threads (`threads_read`) and
# how many calls it follows (`follows`), with the calls past those it did not
# follow (`unfollowed`, and at the limit `after_unfollowed`).

import hashlib
import hmac
import json
import os
import signal as signals
import threading
import time

import gdb

OUT = os.environ["NGNOMES_HANG_OUT"]
PIDFILE = os.environ["NGNOMES_HANG_PID"]
# The file of the site's token, which only this script may read (absent
# when a reader runs the script by hand, whose record is then unsealed).
TOKEN = os.environ.get("NGNOMES_HANG_TOKEN")
WORK = os.environ["NGNOMES_HANG_WORK"].rstrip("/") + "/"
# When the timer stops the program: milliseconds after its pid is given.
TIMES = [int(t) for t in os.environ.get("NGNOMES_HANG_TIMES", "").split(",") if t.strip()]
DRIVER = "/.ngnomes-repro/"
# The record's version, which a reader of stored records holds it to: the
# rules its stacks were read and its calls followed under.
VERSION = 4
# How many threads are read at a stop, the first by the debugger's number;
# the record counts the rest.
MAX_THREADS = 1024
# How deep a thread's stack is read at a stop; a deeper one is marked cut,
# and no more than MAX_STOP_FRAMES frames are read at one stop in all.
MAX_FRAMES = 1024
MAX_STOP_FRAMES = 8192
MAX_FOLLOWED = 256
MAX_STOPS = 1000
# How long the program runs on past the limit for the calls of the driver's
# own code the project made, in progress there, to return (milliseconds).
AFTER_MS = 1000

res = {"version": VERSION, "pid": 0, "hz": os.sysconf("SC_CLK_TCK"), "walk": MAX_FRAMES, "stop_frames": MAX_STOP_FRAMES, "threads_read": MAX_THREADS, "follows": MAX_FOLLOWED, "unfollowed": 0, "after_unfollowed": 0, "samples": [], "armed": [], "returned": [], "inlined": [], "end": None, "errors": [], "sent": [], "traps": 0, "held": 0, "after": [], "after_ms": AFTER_MS, "after_from": None, "after_end": None}
# The token, kept in the debugger alone; and when the timer was given the
# program's pid, which its stops are timed from.
state = {"event": None, "exited": False, "between": False, "first": None, "token": None, "t0": None, "after": False, "pending": 0}
SI_USER = 0
# The watches for followed calls made again: by the call instruction that
# made them, else by the entry of the function they went into.
recalls = {}
again = {}


def note(message):
    message = str(message).strip()
    if message and message not in res["errors"] and len(res["errors"]) < 8:
        res["errors"].append(message)


def on_stop(event):
    state["event"] = event


def on_exit(event):
    state["exited"] = True
    if state["after"]:
        # It ended in the moment past the limit: what it wrote then is no
        # part of the run, which a plain run's limit would have ended.
        res["after_end"] = {"exit": getattr(event, "exit_code", None)}
    if res["end"] is None:
        res["end"] = {"exit": getattr(event, "exit_code", None)}


def program(frame):
    """A frame of the program's own code: the project's or the driver's."""
    return frame["file"].startswith(WORK)


def driver(frame):
    return DRIVER in frame["file"]


def proc(pid, lwp):
    """What the kernel says of a thread: its processor time and its system call."""
    out = {}
    try:
        with open("/proc/%d/task/%d/stat" % (pid, lwp)) as f:
            text = f.read()
        fields = text[text.rindex(")") + 2:].split()
        out["cpu"] = int(fields[11]) + int(fields[12])
    except (OSError, ValueError, IndexError) as e:
        note("the processor time of thread %d: %s" % (lwp, e))
    try:
        with open("/proc/%d/task/%d/syscall" % (pid, lwp)) as f:
            words = f.read().split()
        if words and words[0].lstrip("-").isdigit():
            out["syscall"] = int(words[0])
    except (OSError, ValueError) as e:
        note("the system call of thread %d: %s" % (lwp, e))
    return out


def place(frame):
    """Where a frame is: its stack pointer, and the address it runs at or,
    for a frame that made a call, resumes at once the call returns. A frame
    keeps both for as long as a call it made runs, and no other frame of
    the thread has them then, but those that share its code: a frame the
    compiler inlined into it, and one that went on from it by a jump (a
    sibling call), which `stack` gives the place of the frame whose call
    instruction made the call."""
    try:
        return {"sp": int(frame.read_register("sp")), "pc": int(frame.pc())}
    except (gdb.error, ValueError, RuntimeError):
        return {}


# Paths with their links resolved, kept: a stack names the same files
# again and again.
paths = {}


def real_path(path):
    if path not in paths:
        try:
            paths[path] = os.path.realpath(path)
        except (OSError, ValueError):
            paths[path] = path
    return paths[path]


def same_file(a, b):
    return a == b or (bool(a) and bool(b) and real_path(a) == real_path(b))


# The tree as the kernel reads its path (a tree at the root is the root).
REAL_WORK = (real_path(WORK.rstrip("/")) if WORK.rstrip("/") else "").rstrip("/") + "/"


def own_code(frame):
    """Whether a frame runs code of the program's own: of its executable, or
    of a shared object under the tree (one the driver's build or the
    project's made), not of a library the system has."""
    try:
        name = gdb.solib_name(int(frame.pc()))
    except (gdb.error, ValueError, RuntimeError):
        return False
    return name is None or real_path(name).startswith(REAL_WORK)


def inlined_instance(frame):
    """Whether the function a frame is named after is code the compiler
    inlined into another function's: the block it runs in lies inside
    another function's. Such a frame is an inlined one, or one that went on
    by a jump from inlined code (a sibling call the inlined function made),
    which the debugger names after the inlined function."""
    try:
        block = frame.block()
    except (RuntimeError, gdb.error):
        return False
    functions = 0
    while block is not None:
        if block.function is not None:
            functions += 1
            if functions > 1:
                return True
        block = block.superblock
    return False


def located(frame):
    """Where a frame's code is: the file and line of the line table's entry
    for it, and that entry. A frame the compiler did not inline runs the
    code of its function, whose symbol names the file that defines it:
    where the program's code defines it and the entry names another file,
    the frame is the function's file's, its line not known (0). An entry
    the compiler gave no line (a call several branches share) the debugger
    reads as the entry before it, which may be another file's: a header of
    the C library's, or of the project's whose inlined code came just
    before; code compiled from another file's text (a `#line` of a
    generator, a body a function includes) names that file. A frame named
    after code the compiler inlined (an inlined frame, or one that went on
    by a jump from inlined code) keeps the entry's file: its symbol names
    the file of the code it was inlined into."""
    sal = frame.find_sal()
    here = sal.symtab.fullname() if sal.symtab else ""
    if kind(frame) != gdb.INLINE_FRAME and not inlined_instance(frame):
        try:
            symbol = frame.function()
            own = symbol.symtab.fullname() if symbol is not None and symbol.symtab is not None else ""
        except (gdb.error, RuntimeError):
            own = ""
        if own.startswith(WORK) and not same_file(own, here):
            return own, 0, sal
    return here, int(sal.line or 0), sal


# The reasons the debugger gives for a walk it could not take further:
# registers or memory it could not read, a frame inner to or identical with
# the one before, no saved address, a memory error.
UNWIND_ERRORS = {getattr(gdb, name) for name in ("FRAME_UNWIND_UNAVAILABLE", "FRAME_UNWIND_INNER_ID", "FRAME_UNWIND_SAME_ID", "FRAME_UNWIND_NO_SAVED_PC", "FRAME_UNWIND_MEMORY_ERROR") if hasattr(gdb, name)}


def unwound_short(frame):
    """Whether a walk that ended at `frame`, its last, stopped short of the
    stack's own end: at a frame of no address (a zero pc), or where the
    debugger could not unwind further. A walk ends on its own at a thread's
    start (its outermost frame, the program's entry) and at main where the
    debugger cannot go past it into the C library's start."""
    try:
        if int(frame.pc()) == 0:
            return True
        return frame.unwind_stop_reason() in UNWIND_ERRORS and frame.name() != "main"
    except (gdb.error, ValueError, RuntimeError):
        return True


def stack(budget):
    """The selected thread's frames, innermost first, gdb's frame objects,
    and why the stack was cut, where it was: `depth` (deeper than
    MAX_FRAMES), `budget` (deeper than the `budget` of frames this stop has
    left), `unwind` (the debugger could not unwind it past its last frame)
    or `error` (it failed reading it)."""
    frames, objects = [], []
    try:
        frame = gdb.newest_frame()
    except gdb.error as e:
        note("a stack could not be read: %s" % e)
        return frames, objects, "error"
    cap = min(MAX_FRAMES, budget)
    while frame is not None and len(frames) < cap:
        try:
            file, line, sal = located(frame)
            entry = {"function": frame.name() or "?", "file": file, "line": line}
            if kind(frame) == gdb.TAILCALL_FRAME:
                # It went on to its callee by a jump: the call it is in was
                # made by the call instruction of the frame it was entered
                # from, and is that frame's, where it is.
                entry["jump"] = True
                made = real(frame)
                entry.update(place(made) if made is not None else {})
            else:
                if kind(frame) == gdb.INLINE_FRAME:
                    entry["inline"] = True
                entry.update(place(frame))
            if not file and own_code(frame):
                # Code of the program's own with no line information: a
                # source compiled without debugging information, whose
                # calls cannot be told apart.
                entry["exe"] = True
            frames.append(entry)
            objects.append(frame)
            frame = frame.older()
        except gdb.error as e:
            note("a stack could not be read past %s: %s" % (frames[-1]["function"] if frames else "its innermost frame", e))
            return frames, objects, "error"
    if frame is not None:
        return frames, objects, "depth" if len(frames) >= MAX_FRAMES else "budget"
    if objects and unwound_short(objects[-1]):
        return frames, objects, "unwind"
    return frames, objects, None


def ended(call):
    """A followed call ended between the stops: recorded once."""
    if state["between"] and not call.get("ended"):
        call["ended"] = True
        res["returned"].append({key: call[key] for key in ("lwp", "function", "file", "caller", "via", "inline") if key in call})


# Breakpoints with nothing more to say that could not be taken out in
# their own stop: taken out at the program's next stop.
to_retire = []


def take_out(bp):
    """Take a breakpoint with nothing more to say out of the program's
    code in its own stop, as gdb takes out its own finish breakpoint there:
    the thread that hit it is stopped. Whether it could not be (then it
    waits for the program's next stop, `to_retire`)."""
    try:
        bp.enabled = False
        return False
    except (RuntimeError, gdb.error) as e:
        note("a breakpoint could not be taken out in its own stop: %s" % e)
        to_retire.append(bp)
        return True


def retire():
    """Take out the breakpoints that could not be taken out in their own
    stop: the program is stopped."""
    while to_retire:
        bp = to_retire.pop()
        if not bp.is_valid():
            continue
        try:
            bp.enabled = False
        except (RuntimeError, gdb.error) as e:
            note("a breakpoint could not be taken out: %s" % e)


class Return(gdb.Breakpoint):
    """A followed call's return to the frame whose call instruction made
    it: where that frame resumes, on its thread, with the stack pointer it
    has there, which it has again at that address only once the call
    returned. gdb's own finish breakpoint is none of the script's: at each
    stop the program makes in one thread gdb deletes those of the others,
    whose frames it does not find on that thread's stack, and gdb 15 puts
    one past a frame that went on by a jump (a sibling call) where the
    jump's frame would resume, which the return never reaches. `then` says
    what the return does, and whether it stops the program in the moment
    past the limit. Once it has returned the breakpoint has nothing more to
    say, and is taken out in its own stop (`take_out`): the address it
    stands at can be passed again before its frame makes the call again,
    where it is the join point of a loop in that frame's code, or a
    comparator's return in the C library's sort, and every pass would hold
    the thread under the debugger."""

    def __init__(self, made, lwp, then):
        super().__init__("*0x%x" % int(made.pc()), internal=True)
        self.lwp, self.sp, self.then, self.done = lwp, int(made.read_register("sp")), then, False
        try:
            # Its thread's alone: gdb asks no other thread's stop of it.
            self.thread = gdb.selected_thread().global_num
        except (RuntimeError, gdb.error, AttributeError):
            pass

    def stop(self):
        if self.done:
            return False
        try:
            if gdb.selected_thread().ptid[1] != self.lwp or int(gdb.newest_frame().read_register("sp")) != self.sp:
                return False
        except (gdb.error, ValueError, RuntimeError):
            return False
        self.done = True
        stops = self.then()
        if take_out(self) and not state["after"]:
            # Taken out at a stop of the script's own instead.
            return True
        return bool(stops) and state["after"]


def returning(frame, lwp, then):
    """Follow `frame` to its return to the frame that made the call it is
    in: past the frames between them that the compiler inlined into that
    frame's code, and those that went on by a jump (sibling calls), which
    made no call instruction of their own, `frame` itself among them."""
    if kind(frame) == gdb.INLINE_FRAME:
        raise ValueError("it is code the compiler inlined into its caller's, which no call entered and no return ends")
    older = frame.older()
    while older is not None and kind(older) in (gdb.INLINE_FRAME, gdb.TAILCALL_FRAME):
        older = older.older()
    if older is None:
        raise ValueError("no frame made the call it is in")
    return Return(older, lwp, then)


def program_frame(frame):
    try:
        return located(frame)[0].startswith(WORK)
    except gdb.error:
        return False


def kind(frame):
    try:
        return frame.type()
    except gdb.error:
        return gdb.NORMAL_FRAME


def real(frame):
    """The frame whose code made the call a frame is in: past the frames a
    jump went on from (sibling calls), which made no call instruction of
    their own. A frame the compiler inlined is its caller's code, and its
    place is its caller's."""
    while frame is not None and kind(frame) == gdb.TAILCALL_FRAME:
        frame = frame.older()
    return frame


class Watch(gdb.Breakpoint):
    """A breakpoint that watches for followed calls ending: it only
    watches. Once every call it watches has ended it has nothing more to
    say, and each time it traps would hold the thread under the debugger,
    which the processor time the harness reads would show: it is taken
    out in its own stop (`take_out`). One that cannot be stops the program
    once and is taken out at that stop, a stop of the script's own, but in
    the moment past the limit, where any stop ends the moment."""

    def __init__(self, spec):
        super().__init__(spec, internal=True)
        self.calls = []
        self.retiring = False

    def stop(self):
        if self.calls and all(call.get("ended") for call, _ in self.calls):
            if self.retiring:
                return False
            self.retiring = True
            return take_out(self) and not state["after"]
        if state["between"]:
            try:
                self.seen(gdb.selected_thread().ptid[1])
            except (gdb.error, ValueError, RuntimeError):
                pass
        return False


class Recall(Watch):
    """The call instruction by which a frame made a followed call, run
    again by that frame: it has left the call (the call returned, or the
    frame was jumped back to, which no return breakpoint sees) and makes it
    again. The frame is known by its thread and the stack pointer it had at
    the call, which it has again at that instruction and no other frame of
    the thread has. A call the followed one makes, however deep it
    recurses, never runs it, so a loop inside the call is not held under
    the debugger."""

    def seen(self, lwp):
        sp = int(gdb.newest_frame().read_register("sp"))
        for call, at in self.calls:
            if call["lwp"] == lwp and at == sp:
                ended(call)


class Again(Watch):
    """A followed function entered again, where the call instruction that
    made the call could not be read: a call followed into it from the frame
    that now calls it again has ended, whether it returned or was left by a
    jump out of it. It traps every entry of the function, a recursive one
    too."""

    def seen(self, lwp):
        caller = gdb.newest_frame().older()
        while caller is not None and not program_frame(caller):
            caller = caller.older()
        if caller is None:
            return
        for call, made_from in self.calls:
            if call["lwp"] == lwp and made_from == caller:
                ended(call)


# The mnemonics of a call instruction: x86's, AArch64's; and the prefixes
# an x86 call may carry (`addr32 call`, which a linker writes for a call
# through the GOT relaxed to one inside the executable; `notrack`, `bnd`).
CALLS = ("call", "callq", "calll", "bl", "blr")
PREFIXES = ("addr32", "data16", "notrack", "bnd", "cs", "ds", "es", "ss", "fs", "gs")


def call_site(caller):
    """The address of the call instruction by which the frame `caller` made
    the call it is in: the instruction that ends where the frame resumes,
    read from the start of its line in the line table. None where that is
    not a call (a frame a signal interrupted resumes where it was)."""
    resume = int(caller.pc())
    sal = gdb.find_pc_line(resume - 1)
    if sal.symtab is None or not sal.pc or sal.pc >= resume:
        return None
    for insn in caller.architecture().disassemble(sal.pc, resume - 1):
        if insn["addr"] + insn["length"] == resume:
            words = insn["asm"].split()
            while words and words[0] in PREFIXES:
                words = words[1:]
            return insn["addr"] if words and words[0] in CALLS else None
    return None


def watch_call(frame, call, caller):
    """Watch for the frame that made a followed call making it again: the
    call instruction it made it by (`Recall`), else the entry of the
    function the call went into (`Again`): its first instruction, which a
    call alone runs (a breakpoint on the function's name sits past its
    prologue, on its first line, which may be its loop)."""
    try:
        made = real(caller)
        site = call_site(made) if made is not None else None
        if site is not None:
            at = int(made.read_register("sp"))
            spec = "*0x%x" % site
            if spec not in recalls:
                recalls[spec] = Recall(spec)
            recalls[spec].calls.append((call, at))
            return
        note("the call into %s was made by no call instruction the script reads; its entry is watched instead" % call["function"])
    except (ValueError, RuntimeError, gdb.error) as e:
        note("the call into %s could not be read: %s" % (call["function"], e))
    try:
        symbol = frame.function()
        if symbol is None or frame.type() != gdb.NORMAL_FRAME:
            return
        spec = "*0x%x" % int(symbol.value().address)
        if spec not in again:
            again[spec] = Again(spec)
        again[spec].calls.append((call, caller))
    except (ValueError, RuntimeError, gdb.error) as e:
        note("%s could not be watched for its next call: %s" % (call["function"], e))


def callers_of(frames):
    """For each frame, the index of the nearest older frame of the program's
    own code, or None."""
    older, nearest = [None] * len(frames), None
    for k in range(len(frames) - 1, -1, -1):
        older[k] = nearest
        if program(frames[k]):
            nearest = k
    return older


def follow(lwp, frames, objects):
    """Follow to its end each call a driver frame makes into the project's
    code, each call a project frame makes into the driver's, and the
    outermost frame of the project on a thread no driver frame is on."""
    older = callers_of(frames)
    for k, f in enumerate(frames):
        if not program(f):
            continue
        c = older[k]
        caller = frames[c] if c is not None else None
        if driver(f):
            # A callback: the project's frame made a call into the driver's code.
            if caller is None or driver(caller):
                continue
        elif caller is not None and not driver(caller):
            continue
        call = {"lwp": lwp, "function": f["function"], "file": f["file"], "caller": caller or {}}
        # The frame the call instruction went into: this one, or, where this
        # one is code the compiler inlined into its caller's, or one that
        # went on to another by a jump, the first frame inside it that is
        # neither. Its return is the call's.
        virtual = (gdb.INLINE_FRAME, gdb.TAILCALL_FRAME)
        j = k
        while j > 0 and kind(objects[j]) in virtual:
            j -= 1
        inline = kind(objects[k]) == gdb.INLINE_FRAME
        if kind(objects[j]) in virtual or (inline and (not program(frames[j]) or driver(frames[j]) != driver(f))):
            if inline:
                # Compiled into its caller's own code, with no call of its
                # own into the project's code running inside it: no
                # instruction made the call and no return ends it, so it
                # cannot be followed.
                if len(res["inlined"]) < MAX_FOLLOWED:
                    res["inlined"].append(call)
                else:
                    res["unfollowed"] += 1
            else:
                note("%s went on by a jump into code the compiler inlined, which cannot be followed to its return" % f["function"])
            continue
        if len(res["armed"]) >= MAX_FOLLOWED:
            # Past the calls a stop follows: counted, not followed.
            res["unfollowed"] += 1
            continue
        if j != k:
            call["via"] = frames[j]["function"]
            if inline:
                # The call's own function is code inlined into its caller's:
                # whether a loop of its own goes on around the call it made
                # cannot be told from that call's end.
                call["inline"] = True
        try:
            returning(objects[j], lwp, lambda call=call: bool(ended(call)))
            res["armed"].append(call)
        except (ValueError, RuntimeError, gdb.error) as e:
            note("%s could not be followed to its return: %s" % (f["function"], e))
            continue
        if c is not None:
            watch_call(objects[j], call, objects[c])


def returned_after(entry):
    """A callback followed past the limit returned: when, once; whether it
    was the last of them, which stops the program."""
    if entry["returned"] is None:
        entry["returned"] = int((time.monotonic() - state["t0"]) * 1000)
        state["pending"] -= 1
    return state["pending"] <= 0


def in_progress(lwp, frames, objects):
    """At the limit, follow to its return each call of the driver's own code
    that a project frame made and that is still running (a callback): one
    the project calls again and again returns at once, one that loops does
    not."""
    older = callers_of(frames)
    for k, f in enumerate(frames):
        if not (program(f) and driver(f)):
            continue
        c = older[k]
        if c is None or driver(frames[c]):
            continue
        if len(res["after"]) >= MAX_FOLLOWED:
            res["after_unfollowed"] += 1
            continue
        entry = {"lwp": lwp, "function": f["function"], "file": f["file"], "caller": frames[c], "returned": None}
        try:
            returning(objects[k], lwp, lambda entry=entry: returned_after(entry))
            res["after"].append(entry)
            state["pending"] += 1
        except (ValueError, RuntimeError, gdb.error) as e:
            note("%s could not be followed past the limit: %s" % (f["function"], e))


def follow_after():
    """Let the program run on a moment past the limit, where a call of the
    driver's own code was in progress there, for it to return: a SIGSTOP
    from this debugger's timer ends the moment. Whether one was started."""
    if state["pending"] <= 0:
        return False

    def stop_later():
        time.sleep(AFTER_MS / 1000.0)
        try:
            os.kill(res["pid"], signals.SIGSTOP)
        except OSError as e:
            note("the moment past the limit could not be ended: %s" % e)

    state["after"] = True
    res["after_from"] = int((time.monotonic() - state["t0"]) * 1000)
    threading.Thread(target=stop_later, daemon=True).start()
    return True


def sample():
    # When the stop was seen, before any thread is read.
    at = None if state["t0"] is None else int((time.monotonic() - state["t0"]) * 1000)
    inferior = gdb.selected_inferior()
    first = not res["samples"]
    last = len(res["samples"]) == 1
    taken = []
    budget = MAX_STOP_FRAMES
    threads = sorted(inferior.threads(), key=lambda t: t.num)
    for thread in threads[:MAX_THREADS]:
        try:
            thread.switch()
            lwp = thread.ptid[1]
            frames, objects, cut = stack(budget)
            budget -= len(frames)
            entry = {"lwp": lwp, "frames": frames}
            if cut:
                # Its outermost frames were not read: which call of the
                # driver's it is in is not known, and nothing is followed.
                entry["cut"] = True
                entry["cut_by"] = cut
            entry.update(proc(inferior.pid, lwp))
            taken.append(entry)
            if first and not cut:
                follow(lwp, frames, objects)
            elif last and not cut:
                in_progress(lwp, frames, objects)
        except gdb.error as e:
            note(e)
    # The threads past the first MAX_THREADS, which were not read.
    res["samples"].append({"threads": taken, "at": at, "unread": max(0, len(threads) - MAX_THREADS)})


def timer():
    """The timer: at each of TIMES, a SIGSTOP to the program from this
    debugger, which the program can neither block nor catch, though it can
    hold the timer back (by pausing the debugger) and put off when the stop
    is taken or seen; when each was sent is recorded, and the harness holds
    it to when each was seen (hang::timed)."""
    for at in TIMES:
        delay = state["t0"] + at / 1000.0 - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        try:
            os.kill(res["pid"], signals.SIGSTOP)
        except OSError as e:
            note("the timer could not stop the program: %s" % e)
            return
        res["sent"].append(int((time.monotonic() - state["t0"]) * 1000))


def timer_stop(event):
    """Whether a SIGSTOP stop is the timer's: one the kernel says this
    debugger sent. The kernel fills in the sender of a signal from another
    process, but takes whatever sender a process gives a signal it sends
    itself, so the program can make a SIGSTOP of its own read so: the
    harness places a record only where each stop was seen after the timer
    sent it, and the first soon after (hang::timed). One that cannot be
    read is no stop of the timer's."""
    try:
        info = gdb.parse_and_eval("$_siginfo")
        return int(info["si_code"]) == SI_USER and int(info["_sifields"]["_kill"]["si_pid"]) == os.getpid()
    except gdb.error as e:
        note("who sent a SIGSTOP could not be read: %s" % e)
        return False


# The stop signals of job control: without the debugger each stops the
# program unless it catches or ignores the signal; under it the program
# would run on.
JOB_STOPS = ("SIGTSTP", "SIGTTIN", "SIGTTOU")


def stops_it(name):
    """Whether a job-control stop signal would stop the program without the
    debugger: one it neither catches nor ignores, as the kernel's record of
    its dispositions says. One that cannot be read is taken to."""
    try:
        bit = 1 << (int(getattr(signals, name)) - 1)
        masks = 0
        with open("/proc/%d/status" % res["pid"]) as f:
            for line in f:
                key, _, value = line.partition(":")
                if key in ("SigIgn", "SigCgt"):
                    masks |= int(value.strip(), 16)
        return not masks & bit
    except (OSError, ValueError, AttributeError) as e:
        note("how the program takes %s could not be read: %s" % (name, e))
        return True


def secret():
    """The site's token, read and deleted before the program exists, in a
    debugger the kernel holds non-dumpable: its memory and environment are
    closed to every process of the user without a capability. A debugger
    that cannot be made so, or whose state the kernel does not confirm,
    deletes the token unread, and its record carries no seal."""
    closed = False
    try:
        import ctypes

        libc = ctypes.CDLL(None)
        # PR_SET_DUMPABLE, then PR_GET_DUMPABLE: 0 is not dumpable.
        closed = libc.prctl(4, 0, 0, 0, 0) == 0 and libc.prctl(3, 0, 0, 0, 0) == 0
    except Exception as e:
        note("the debugger could not be made non-dumpable: %s" % e)
    if not closed:
        note("the debugger could not be made non-dumpable, so the token was deleted unread")
    if not TOKEN:
        return None
    try:
        token = None
        if closed:
            with open(TOKEN) as f:
                token = f.read().strip() or None
        os.unlink(TOKEN)
        return token
    except OSError as e:
        note("the site's token: %s" % e)
        return None


def sealed(body):
    """The record as the harness takes it: the HMAC-SHA256 of the body under
    the token on the first line, then the body. Without a token, the body
    alone, which the harness takes for no record of the script's."""
    if not state["token"]:
        return body
    return "ngnomes-seal " + hmac.new(state["token"].encode(), body.encode(), hashlib.sha256).hexdigest() + "\n" + body


def main():
    state["token"] = secret()
    # A stack is read past main, into the C library's start: where main is
    # the project's own (its program is the run's), main's call is a
    # thread's outermost call of the project, which a return breakpoint
    # follows only where the debugger knows the frame it returns to.
    for setting in ("pagination off", "confirm off", "startup-with-shell off", "disable-randomization off", "print thread-events off", "print inferior-events off", "width 0", "height 0", "backtrace past-main on"):
        try:
            gdb.execute("set " + setting, to_string=True)
        except gdb.error:
            pass
    # The program is not told where the sampler's files are, and its
    # environment is the run's: the debugger's Python alone reads no
    # per-user startup files.
    for name in ("NGNOMES_HANG_OUT", "NGNOMES_HANG_PID", "NGNOMES_HANG_WORK", "NGNOMES_HANG_TOKEN", "NGNOMES_HANG_TIMES", "PYTHONNOUSERSITE"):
        gdb.execute("unset environment " + name, to_string=True)
    # Every signal of the program's reaches it without a stop; a SIGSTOP stops
    # it under the debugger and is not passed on, the timer's or another's,
    # and a job-control stop stops it so the script can read whether the
    # program takes it, and is passed on. SIGTRAP keeps gdb's own handling
    # (its breakpoints use it): one the program raises stops the debugger,
    # which does not hand it on.
    gdb.execute("handle all nostop noprint pass", to_string=True)
    gdb.execute("handle SIGINT nostop noprint pass", to_string=True)
    gdb.execute("handle SIGSTOP stop print nopass", to_string=True)
    gdb.execute("handle %s stop print pass" % " ".join(JOB_STOPS), to_string=True)
    gdb.events.stop.connect(on_stop)
    gdb.events.exited.connect(on_exit)
    gdb.execute("starti", to_string=True)
    # The start script, until it becomes the run's program.
    state["first"] = gdb.current_progspace().filename
    res["pid"] = gdb.selected_inferior().pid
    with open(PIDFILE + ".part", "w") as f:
        f.write("%d\n" % res["pid"])
    os.rename(PIDFILE + ".part", PIDFILE)
    state["t0"] = time.monotonic()
    threading.Thread(target=timer, daemon=True).start()
    stops = 0
    while not state["exited"] and stops < MAX_STOPS:
        stops += 1
        state["event"] = None
        gdb.execute("continue", to_string=True)
        # Breakpoints that could not be taken out in their own stop are
        # taken out now; one of them stopped the program for that.
        own = bool(to_retire)
        retire()
        event = state["event"]
        if state["exited"] or event is None:
            break
        if own and isinstance(event, gdb.BreakpointEvent) and not state["after"]:
            # A stop of the script's own, not the program's: it counts for
            # none of the stops the script allows.
            stops -= 1
            continue
        if state["after"]:
            # The moment past the limit ends at the timer's stop, once every
            # call followed past the limit has returned, or at anything else
            # that stops the program (a trap or a SIGSTOP of its own among
            # them, past which the run under the debugger is not the one the
            # program makes without it).
            break
        if not isinstance(event, (gdb.SignalEvent, gdb.BreakpointEvent)):
            # gdb reports the program's own SIGTRAP as a stop of no signal
            # and no breakpoint, keeps the signal for its breakpoints and
            # does not hand it on: under the debugger the run past it is not
            # the one the program makes without it (its handler, or the
            # default action that ends it, never runs). Nor does the script
            # know any other such stop. It stops following the program there.
            res["traps"] += 1
            break
        if isinstance(event, gdb.SignalEvent) and event.stop_signal in JOB_STOPS:
            if stops_it(event.stop_signal):
                # Without the debugger it would have stopped the program
                # there; under it the program would run on, so the script
                # stops following it there.
                res["held"] += 1
                res["held_by"] = event.stop_signal
                break
            # It catches or ignores it: passed on, as without the debugger.
            continue
        if isinstance(event, gdb.SignalEvent) and event.stop_signal == "SIGSTOP":
            if not timer_stop(event):
                # Not the timer's: the program's own, or one a process it
                # started sent. Without the debugger it would have held the
                # program there; under it the program would run on, so the
                # script stops following it there.
                res["held"] += 1
                res["held_by"] = "SIGSTOP"
                break
            state["between"] = False
            sample()
            if len(res["samples"]) >= 2:
                res["end"] = {"stopped": True}
                if follow_after():
                    continue
                break
            state["between"] = True


def status():
    """The exit status the run would have had without the debugger."""
    end = res["end"] or {}
    if end.get("stopped"):
        return 124
    if end.get("exit") is not None:
        return int(end["exit"]) & 0xFF
    try:
        signal = gdb.parse_and_eval("$_exitsignal")
        if signal.type.code != gdb.TYPE_CODE_VOID:
            end["signal"] = int(signal)
            res["end"] = end
            return 128 + int(signal)
    except gdb.error:
        pass
    return 125


try:
    main()
except Exception as e:  # the record is written whatever happens
    note("sampler: %s" % e)
finally:
    code = status()
    # Whether the start script reached the program: the debugger's program
    # became another, the run's.
    try:
        res["started"] = state["first"] is not None and gdb.current_progspace().filename not in (None, state["first"])
    except gdb.error as e:
        note("which program ran: %s" % e)
    try:
        if not state["exited"] and gdb.selected_inferior().pid:
            # The script's own kill is no end of the program's: a program it
            # gave up on keeps no end in the record.
            try:
                gdb.events.exited.disconnect(on_exit)
            except Exception:
                pass
            gdb.execute("kill", to_string=True)
    except gdb.error:
        pass
    with open(OUT, "w") as f:
        f.write(sealed(json.dumps(res)))
    gdb.execute("quit %d" % code)
