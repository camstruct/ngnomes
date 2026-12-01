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
# timer's stops every thread's stack is recorded, to a depth of
# MAX_FRAMES (a deeper one, or one past what the stop's budget of frames
# reads, is marked cut and nothing on it is followed), each frame with the
# file of the function it runs and its line, its stack pointer and the
# address it runs or resumes at, with the processor time the kernel counts
# for the thread, the system call it is in, and when the stop was seen. At
# the first stop, each call a frame of the
# driver makes into the project's code, each call a frame of the project
# makes into the driver's (a callback), and each thread's outermost frame
# of the project, is followed to its end: a call that returns before the
# second stop is recorded, and so is one the frame that made it makes
# again by the same call instruction, which it left some other way (a
# jump out of it). Only that frame runs that instruction while the call
# runs, so a loop inside the call, however deep it recurses, is not held
# under the debugger; a frame that went on to its callee by a jump (a
# sibling call) made no call instruction, and its caller's is watched. A
# call the compiler inlined into the driver's own code has no instruction
# that made it and no return: where it makes a call of its own into the
# project's code, that call is followed in its place, and where it makes
# none it is recorded as such, not followed. Every frame of the program's
# own executable with no line information (code compiled without
# debugging information) is marked. A watch is kept only until every call it follows
# has ended, so a callback called again and again does not hold the
# program under the debugger at each call. At the second stop, each call
# of the driver's own code that a project frame made and that is still
# running there (a callback) is followed for a moment past the limit to its
# return: one the project calls again and again returns at once, one that
# loops does not. Then the program is killed. A program that ends first is
# recorded with how it ended, and its exit status is the debugger's.
#
# The script records what it saw and decides nothing: whether the run hangs
# in the candidate is decided by the harness from this record. It changes no
# memory and no register of the program, passes it every signal but a
# SIGSTOP, which the timer alone uses, and a SIGTRAP, which the debugger
# keeps, and calls none of its functions. The record says how deep it read
# each stack (`walk`).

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
MAX_THREADS = 64
# How deep a thread's stack is read at a stop; a deeper one is marked cut,
# and no more than MAX_STOP_FRAMES frames are read at one stop in all.
MAX_FRAMES = 1024
MAX_STOP_FRAMES = 8192
MAX_FOLLOWED = 256
MAX_STOPS = 1000
# How long the program runs on past the limit for the calls of the driver's
# own code the project made, in progress there, to return (milliseconds).
AFTER_MS = 1000

res = {"pid": 0, "hz": os.sysconf("SC_CLK_TCK"), "walk": MAX_FRAMES, "samples": [], "armed": [], "returned": [], "inlined": [], "end": None, "errors": [], "sent": [], "traps": 0, "held": 0, "after": [], "after_ms": AFTER_MS, "after_from": None, "after_end": None}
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
    the thread has them then."""
    try:
        return {"sp": int(frame.read_register("sp")), "pc": int(frame.pc())}
    except (gdb.error, ValueError, RuntimeError):
        return {}


def own_code(frame):
    """Whether a frame runs code of the program's own executable, not of a
    shared library."""
    try:
        return gdb.solib_name(int(frame.pc())) is None
    except (gdb.error, ValueError, RuntimeError):
        return False


def located(frame):
    """Where a frame's code is: the file and line of the line table's entry
    for it, and that entry. An entry the compiler gave no line (a call
    several branches share) the debugger reads as the entry before it,
    which may be another file's, a header of the C library's: where the
    entry is outside the program's own code and the function the frame
    runs (not one the compiler inlined, whose symbol names the file of the
    code it was inlined into) is defined in it, the frame is that
    function's file's, its line not known (0)."""
    sal = frame.find_sal()
    here = sal.symtab.fullname() if sal.symtab else ""
    if not here.startswith(WORK) and kind(frame) != gdb.INLINE_FRAME:
        try:
            symbol = frame.function()
            own = symbol.symtab.fullname() if symbol is not None and symbol.symtab is not None else ""
        except (gdb.error, RuntimeError):
            own = ""
        if own.startswith(WORK):
            return own, 0, sal
    return here, int(sal.line or 0), sal


def stack(budget):
    """The selected thread's frames, innermost first, gdb's frame objects,
    and whether the stack was cut: deeper than MAX_FRAMES, or than the
    `budget` of frames this stop has left, or past where the debugger could
    unwind it."""
    frames, objects = [], []
    try:
        frame = gdb.newest_frame()
    except gdb.error:
        return frames, objects, True
    cap = min(MAX_FRAMES, budget)
    while frame is not None and len(frames) < cap:
        try:
            file, line, sal = located(frame)
            entry = {"function": frame.name() or "?", "file": file, "line": line}
            entry.update(place(frame))
            if not file and own_code(frame):
                # Code of the program's own executable with no line
                # information: a source compiled without debugging
                # information, whose calls cannot be told apart.
                entry["exe"] = True
            frames.append(entry)
            objects.append(frame)
            frame = frame.older()
        except gdb.error:
            return frames, objects, True
    return frames, objects, frame is not None


def ended(call):
    """A followed call ended between the stops: recorded once."""
    if state["between"] and not call.get("ended"):
        call["ended"] = True
        res["returned"].append({key: call[key] for key in ("lwp", "function", "file", "caller")})


class Back(gdb.FinishBreakpoint):
    """A followed call returns."""

    def __init__(self, frame, call):
        super().__init__(frame, internal=True)
        self.call = call

    def stop(self):
        ended(self.call)
        return False

    def out_of_scope(self):
        # Called for another thread's frame at any stop reported in a
        # different thread: it says nothing of a return.
        pass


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
    which the processor time the harness reads would show: it is retired,
    once gdb is back in its event loop, since a breakpoint may not be
    changed from its own stop."""

    def __init__(self, spec):
        super().__init__(spec, internal=True)
        self.calls = []
        self.retiring = False

    def stop(self):
        if self.calls and all(call.get("ended") for call, _ in self.calls):
            if not self.retiring:
                self.retiring = True
                gdb.post_event(self.retire)
            return False
        if state["between"]:
            try:
                self.seen(gdb.selected_thread().ptid[1])
            except (gdb.error, ValueError, RuntimeError):
                pass
        return False

    def retire(self):
        try:
            self.enabled = False
        except (RuntimeError, gdb.error) as e:
            # The next stop it traps posts the retirement again; the record
            # says why the thread may have been held.
            self.retiring = False
            note("a watch could not be retired: %s" % e)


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
        if len(res["armed"]) >= MAX_FOLLOWED:
            return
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
                note("%s went on by a jump into code the compiler inlined, which cannot be followed to its return" % f["function"])
            continue
        if j != k:
            call["via"] = frames[j]["function"]
        try:
            Back(objects[j], call)
            res["armed"].append(call)
        except (ValueError, RuntimeError, gdb.error) as e:
            note("%s could not be followed to its return: %s" % (f["function"], e))
            continue
        if c is not None:
            watch_call(objects[j], call, objects[c])


class After(gdb.FinishBreakpoint):
    """A call of the driver's own code that the project made (a callback),
    in progress at the limit, returns: when, in milliseconds after the
    program's pid was given, as the debugger saw it. The last of them to
    return stops the program, which ends the moment past the limit."""

    def __init__(self, frame, entry):
        super().__init__(frame, internal=True)
        self.entry = entry

    def stop(self):
        if self.entry["returned"] is None:
            self.entry["returned"] = int((time.monotonic() - state["t0"]) * 1000)
            state["pending"] -= 1
        return state["pending"] <= 0

    def out_of_scope(self):
        pass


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
            return
        entry = {"lwp": lwp, "function": f["function"], "file": f["file"], "caller": frames[c], "returned": None}
        try:
            After(objects[k], entry)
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
    for thread in sorted(inferior.threads(), key=lambda t: t.num)[:MAX_THREADS]:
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
            entry.update(proc(inferior.pid, lwp))
            taken.append(entry)
            if first and not cut:
                follow(lwp, frames, objects)
            elif last and not cut:
                in_progress(lwp, frames, objects)
        except gdb.error as e:
            note(e)
    res["samples"].append({"threads": taken, "at": at})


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
    for setting in ("pagination off", "confirm off", "startup-with-shell off", "disable-randomization off", "print thread-events off", "print inferior-events off", "width 0", "height 0"):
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
        event = state["event"]
        if state["exited"] or event is None:
            break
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
