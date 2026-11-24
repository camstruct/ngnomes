# nGnomes hang sampler. Run by gdb in batch mode over a reproducer whose
# candidate predicts a hang:
#
#   NGNOMES_HANG_OUT=record.json NGNOMES_HANG_PID=pid NGNOMES_HANG_WORK=/work \
#       gdb -q -nx -batch -x hang.py --args sh -c 'exec "$@" >&3 2>&4 3>&- 4>&-' sh PROGRAM [ARGS]
#
# The program runs as the debugger's child, so no permission to attach is
# needed, with its own output where the run's output goes. The harness's
# timer interrupts it twice (SIGINT to its process, which the program never
# receives): each time, every thread's stack is recorded, with the processor
# time the kernel counts for the thread and the system call it is in. At the
# first stop, each call a frame of the driver makes into the program's code,
# and each thread's outermost frame of that code, is followed to its return:
# a call that returns before the second stop is recorded. After the second
# stop the program is killed. A program that ends first is recorded with how
# it ended, and its exit status is the debugger's.
#
# The script records what it saw and decides nothing: whether the run hangs
# in the candidate is decided by the harness from this record. It changes no
# memory and no register of the program, passes the program every signal of
# its own, and calls none of its functions.

import json
import os

import gdb

OUT = os.environ["NGNOMES_HANG_OUT"]
PIDFILE = os.environ["NGNOMES_HANG_PID"]
WORK = os.environ["NGNOMES_HANG_WORK"].rstrip("/") + "/"
DRIVER = "/.ngnomes-repro/"
MAX_THREADS = 64
MAX_FRAMES = 96
MAX_FOLLOWED = 256
MAX_STOPS = 1000

res = {"pid": 0, "samples": [], "armed": [], "returned": [], "end": None, "errors": []}
state = {"event": None, "exited": False, "between": False}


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


class Back(gdb.FinishBreakpoint):
    """A call into the program's code returns."""

    def __init__(self, frame, call):
        super().__init__(frame, internal=True)
        self.call = call

    def stop(self):
        if state["between"]:
            res["returned"].append(self.call)
        return False

    def out_of_scope(self):
        # Called for another thread's frame at any stop reported in a
        # different thread: it says nothing of a return.
        pass


def follow(lwp, frames, objects):
    """Follow to its return each call a driver frame makes into the program's
    code, and the outermost frame of that code on a thread no driver frame is on."""
    for k, f in enumerate(frames):
        if not program(f) or driver(f):
            continue
        older = [g for g in frames[k + 1:] if program(g)]
        caller = older[0] if older else None
        if caller is not None and not driver(caller):
            continue
        if len(res["armed"]) >= MAX_FOLLOWED:
            return
        call = {"lwp": lwp, "function": f["function"], "file": f["file"], "caller": caller or {}}
        try:
            Back(objects[k], call)
            res["armed"].append(call)
        except (ValueError, RuntimeError, gdb.error) as e:
            note("%s could not be followed to its return: %s" % (f["function"], e))


def sample():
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
    res["samples"].append({"threads": taken})


def main():
    for setting in ("pagination off", "confirm off", "startup-with-shell off", "disable-randomization off", "print thread-events off", "print inferior-events off", "width 0", "height 0"):
        try:
            gdb.execute("set " + setting, to_string=True)
        except gdb.error:
            pass
    gdb.execute("handle all nostop noprint pass", to_string=True)
    gdb.execute("handle SIGINT stop print nopass", to_string=True)
    gdb.events.stop.connect(on_stop)
    gdb.events.exited.connect(on_exit)
    gdb.execute("starti", to_string=True)
    res["pid"] = gdb.selected_inferior().pid
    with open(PIDFILE + ".part", "w") as f:
        f.write("%d\n" % res["pid"])
    os.rename(PIDFILE + ".part", PIDFILE)
    stops = 0
    while not state["exited"] and stops < MAX_STOPS:
        stops += 1
        state["event"] = None
        gdb.execute("continue", to_string=True)
        event = state["event"]
        if state["exited"] or event is None:
            break
        if isinstance(event, gdb.SignalEvent) and event.stop_signal == "SIGINT":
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
    try:
        if not state["exited"] and gdb.selected_inferior().pid:
            gdb.execute("kill", to_string=True)
    except gdb.error:
        pass
    with open(OUT, "w") as f:
        json.dump(res, f)
    gdb.execute("quit %d" % code)
