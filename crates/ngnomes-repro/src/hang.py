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
# timer's only where the kernel names this debugger as its sender; a
# SIGSTOP from any other process is not passed on and takes nothing, and
# every other signal reaches the program without a stop but a SIGTRAP,
# which the debugger keeps for its breakpoints and cannot hand on: one the
# program raises is counted in the record. The program can name this
# debugger as the sender of a SIGSTOP it sends itself, and can put off
# when a stop is taken or seen; the record says when each was sent and
# seen, and the harness places nothing whose stops are not at the timer's
# times. At each of the timer's stops every thread's stack is recorded,
# with the processor time the kernel counts for the thread, the system
# call it is in, and when the stop was seen. At the first stop, each call a frame of
# the driver makes into the project's code, each call a frame of the
# project makes into the driver's (a callback), and each thread's
# outermost frame of the project, is followed to its end: a call that
# returns before the second stop is recorded, and so is one whose
# function is entered again from the frame that made the call, which left
# it some other way (a jump out of it). A function's entry is watched only
# until every call followed into it has ended, so a callback called again
# and again does not hold the program under the debugger at each call.
# After the second stop the program
# is killed. A program that ends first is recorded with how it ended, and
# its exit status is the debugger's.
#
# The script records what it saw and decides nothing: whether the run hangs
# in the candidate is decided by the harness from this record. It changes no
# memory and no register of the program, passes it every signal but a
# SIGSTOP, which the timer alone uses, and a SIGTRAP, which the debugger
# keeps, and calls none of its functions.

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
MAX_FRAMES = 96
MAX_FOLLOWED = 256
MAX_STOPS = 1000

res = {"pid": 0, "hz": os.sysconf("SC_CLK_TCK"), "samples": [], "armed": [], "returned": [], "end": None, "errors": [], "sent": [], "traps": 0}
# The token, kept in the debugger alone; and when the timer was given the
# program's pid, which its stops are timed from.
state = {"event": None, "exited": False, "between": False, "first": None, "token": None, "t0": None}
SI_USER = 0
# Entry breakpoints by function, for the calls followed into it.
again = {}


def note(message):
    message = str(message).strip()
    if message and message not in res["errors"] and len(res["errors"]) < 8:
        res["errors"].append(message)


def on_stop(event):
    state["event"] = event


def on_exit(event):
    state["exited"] = True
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


def stack():
    """The selected thread's frames, innermost first, and gdb's frame objects."""
    frames, objects = [], []
    try:
        frame = gdb.newest_frame()
    except gdb.error:
        return frames, objects
    while frame is not None and len(frames) < MAX_FRAMES:
        try:
            sal = frame.find_sal()
            frames.append({"function": frame.name() or "?", "file": sal.symtab.fullname() if sal.symtab else "", "line": int(sal.line or 0)})
            objects.append(frame)
            frame = frame.older()
        except gdb.error:
            break
    return frames, objects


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
        sal = frame.find_sal()
        return bool(sal.symtab) and sal.symtab.fullname().startswith(WORK)
    except gdb.error:
        return False


class Again(gdb.Breakpoint):
    """A followed function entered again: a call followed into it from the
    frame that now calls it again has ended, whether it returned or was
    left by a jump out of it (longjmp), which no return breakpoint sees.
    Only watches."""

    def __init__(self, spec):
        super().__init__(spec, internal=True)
        self.calls = []
        self.retiring = False

    def stop(self):
        if self.calls and all(call.get("ended") for call, _ in self.calls):
            # Every call it watches has ended, so it has nothing more to say,
            # and each entry it traps would hold the thread under the debugger,
            # which the processor time the harness reads would show. A
            # breakpoint may not be changed from its own stop: it is retired
            # once gdb is back in its event loop.
            if not self.retiring:
                self.retiring = True
                gdb.post_event(self.retire)
            return False
        if not state["between"]:
            return False
        try:
            lwp = gdb.selected_thread().ptid[1]
            caller = gdb.newest_frame().older()
            while caller is not None and not program_frame(caller):
                caller = caller.older()
            if caller is None:
                return False
            for call, made_from in self.calls:
                if call["lwp"] == lwp and made_from == caller:
                    ended(call)
        except gdb.error:
            pass
        return False

    def retire(self):
        try:
            self.enabled = False
        except (RuntimeError, gdb.error):
            pass


def watch_entry(frame, call, caller):
    """Watch the entry of the function a followed call went into, for the
    same caller frame calling it again: its first instruction, which a call
    alone runs (a breakpoint on the function's name sits past its prologue,
    on its first line, which may be its loop)."""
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


def follow(lwp, frames, objects):
    """Follow to its end each call a driver frame makes into the project's
    code, each call a project frame makes into the driver's, and the
    outermost frame of the project on a thread no driver frame is on."""
    for k, f in enumerate(frames):
        if not program(f):
            continue
        callers = [j for j in range(k + 1, len(frames)) if program(frames[j])]
        caller = frames[callers[0]] if callers else None
        if driver(f):
            # A callback: the project's frame made a call into the driver's code.
            if caller is None or driver(caller):
                continue
        elif caller is not None and not driver(caller):
            continue
        if len(res["armed"]) >= MAX_FOLLOWED:
            return
        call = {"lwp": lwp, "function": f["function"], "file": f["file"], "caller": caller or {}}
        try:
            Back(objects[k], call)
            res["armed"].append(call)
        except (ValueError, RuntimeError, gdb.error) as e:
            note("%s could not be followed to its return: %s" % (f["function"], e))
            continue
        if callers:
            watch_entry(objects[k], call, objects[callers[0]])


def sample():
    # When the stop was seen, before any thread is read.
    at = None if state["t0"] is None else int((time.monotonic() - state["t0"]) * 1000)
    inferior = gdb.selected_inferior()
    first = not res["samples"]
    taken = []
    for thread in sorted(inferior.threads(), key=lambda t: t.num)[:MAX_THREADS]:
        try:
            thread.switch()
            lwp = thread.ptid[1]
            frames, objects = stack()
            entry = {"lwp": lwp, "frames": frames}
            entry.update(proc(inferior.pid, lwp))
            taken.append(entry)
            if first:
                follow(lwp, frames, objects)
        except gdb.error as e:
            note(e)
    res["samples"].append({"threads": taken, "at": at})


def timer():
    """The timer: at each of TIMES, a SIGSTOP to the program from this
    debugger, which the program can neither block nor delay; when each was
    sent is recorded."""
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
    # it under the debugger and is not passed on, the timer's or another's.
    # SIGTRAP keeps gdb's own handling (its breakpoints use it): one the
    # program raises stops the debugger and is counted.
    gdb.execute("handle all nostop noprint pass", to_string=True)
    gdb.execute("handle SIGINT nostop noprint pass", to_string=True)
    gdb.execute("handle SIGSTOP stop print nopass", to_string=True)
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
        if isinstance(event, gdb.SignalEvent) and event.stop_signal == "SIGTRAP":
            # The program's own trap, which gdb cannot hand on: it runs on as
            # it would not have without the debugger, which the record says.
            res["traps"] += 1
            continue
        if isinstance(event, gdb.SignalEvent) and event.stop_signal == "SIGSTOP":
            if not timer_stop(event):
                # Another process's: not passed on, and nothing is taken.
                continue
            state["between"] = False
            sample()
            if len(res["samples"]) >= 2:
                res["end"] = {"stopped": True}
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
