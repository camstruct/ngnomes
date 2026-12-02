# nGnomes state observer. Run by gdb in batch mode over a reproducer:
#
#   NGNOMES_OBS_SPEC=spec.json NGNOMES_OBS_OUT=out.json \
#       gdb -q -nx -batch -x observer.py --args PROGRAM [ARGS]
#
# The specification names an object of the running program (a struct member,
# or a block handed out by one of the project's allocation functions) and the
# function during which it is watched. The script puts a hardware write
# watchpoint on the bytes next to that object and records every write that
# changes them, with the call stack. For a block that one of the project's
# functions releases, the watchpoint is set on the block when that function
# returns, records every read or write of it, and is lifted when the
# project's allocator hands the block out again. In its last mode the specification
# lists formatted-output functions of the C library; the script stops at
# each call and records those whose format string carries the run's canary.
# It reports what happened and nothing else: whether a recorded event is a
# defect is decided by the harness from this record and the static facts of
# the project. It changes no memory and no register of the program and calls
# none of its functions. It takes its own settings out of the program's
# environment, makes the debugger non-dumpable (which closes its memory and
# environment to every process of the user without a capability) and reads
# and deletes the run's token (NGNOMES_OBS_TOKEN) before the program exists;
# a debugger the kernel does not hold non-dumpable deletes the token unread.
# The token is never written again: the first line of the record is the
# HMAC-SHA256 of the rest under it. The record says whether the debugger
# started the program, how the program ended, and whether the script stopped
# following it before then (a resume that failed and gave the watch up, a
# stop on a fatal signal, a program it killed): what came after was never
# watched. A function's return is followed by a breakpoint of the script's
# own where the frame that made the call resumes, past the frames that went
# on to the function by a jump (sibling calls), on its thread with its stack
# pointer: gdb deletes its own finish breakpoints of the other threads at a
# stop the program makes in one, and gdb 15 puts one past a jump where the
# return never comes. The watched function's return is taken out in its own
# stop once seen, as gdb takes out its own finish breakpoint there. An
# allocation is followed only where the watched function is on the
# allocating thread's stack: once it left by a jump, or where its breakpoint
# caught a copy the compiler inlined, whose return no breakpoint follows
# (counted, `unleft`), its thread's next allocation outside it ends its
# entries. An allocator or release function inlined there has no return to
# follow, and is noted; the allocator calls whose block the script could not
# know are counted (`lost`). In block mode a watch is lifted when the
# allocator hands out a later block over the bytes it watches (`covered`),
# and a block whose edge lies in another block it handed out is not watched
# (`skipped`). The record counts the allocations and releases whose return
# the script set out to follow (`allocs`, `releases`) and the allocations
# that handed out no block (`nulls`), so a run that watched no block says
# whether any was to be watched. Every signal of the
# program's reaches it, a SIGINT of its own among them, but three kinds. A
# fatal one (SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSYS) stops it: the
# script records the signal and where it was and kills the program, so no
# handler of the program's, a sanitizer's among them, runs. A SIGTRAP the
# program raises itself, which gdb reports as a stop of no signal and no
# breakpoint and keeps for its breakpoints without handing it on, is counted,
# and the script stops following the run there, as at a fatal signal. And so
# it does at a stop that would have held the program without the debugger,
# under which it would run on: a SIGSTOP, or a job-control stop (SIGTSTP,
# SIGTTIN, SIGTTOU) the program neither catches nor ignores, as the kernel's
# record of its dispositions says; one it catches or ignores is passed on.
# The script quits with status 3 once the record is written: the harness
# reads no record of a debugger that ended otherwise, nor one whose seal does
# not match.

import hashlib
import hmac
import json
import os
import signal as signals

import gdb

SPEC = json.load(open(os.environ["NGNOMES_OBS_SPEC"]))
OUT = os.environ["NGNOMES_OBS_OUT"]
# The file of the run's token, which only this script may read (absent
# when a reader runs the script by hand, whose record is then unsealed).
TOKEN = os.environ.get("NGNOMES_OBS_TOKEN")
# The status the script ends the debugger with once its record is written,
# which no other end of the debugger gives (observe::DONE).
DONE = 3
MAX_STOPS = int(SPEC.get("max_stops", 20000))
MAX_HITS = 8
MAX_FRAMES = 48
SLOTS = 4 if SPEC["mode"] in ("block", "released") else 1
FATAL = {"SIGSEGV", "SIGABRT", "SIGBUS", "SIGFPE", "SIGILL", "SIGSYS"}
# The stop signals of job control: without the debugger each stops the
# program unless it catches or ignores the signal; a SIGSTOP always does.
JOB_STOPS = ("SIGTSTP", "SIGTTIN", "SIGTTOU")

res = {"armed": 0, "arm": None, "hits": [], "errors": [], "end": None, "stops": 0, "truncated": False, "cut": False, "started": False, "at_hits": 0, "traps": 0, "held": 0, "allocs": 0, "releases": 0, "nulls": 0, "lost": 0, "unleft": 0, "covered": 0, "skipped": 0}
# The token is kept in the debugger alone.
state = {"event": None, "exited": False, "token": None}
watches = []
# Per thread, the entries of the watched function whose return has not
# been seen (block mode): allocations are followed while any thread has one.
inside = {}
# The blocks the allocator handed out while they were followed (block
# mode), the most recent last: bytes that lie in one are that block's.
blocks = []
MAX_BLOCKS = 256
# How deep a stack is read for the watched function.
MAX_WALK = 1 << 16


def note(message):
    message = str(message).strip()
    if message and message not in res["errors"] and len(res["errors"]) < 6:
        res["errors"].append(message)


def on_stop(event):
    state["event"] = event


def on_exit(event):
    state["exited"] = True
    if res["end"] is None:
        res["end"] = {"exit": getattr(event, "exit_code", None)}


def alive():
    return not state["exited"] and gdb.selected_inferior().pid != 0


def frames(limit=MAX_FRAMES):
    out = []
    try:
        frame = gdb.newest_frame()
    except gdb.error:
        return out
    while frame is not None and len(out) < limit:
        try:
            sal = frame.find_sal()
            out.append({"function": frame.name() or "?", "file": sal.symtab.fullname() if sal.symtab else "", "line": int(sal.line or 0)})
            frame = frame.older()
        except gdb.error:
            break
    return out


def span(edge, side):
    """The bytes watched next to an object's edge: one debug register's worth."""
    if side == "before":
        n = min(edge & -edge, 8) if edge % 8 else 8
        return edge - n, n
    room = 8 - edge % 8
    n = 8
    while n > room or edge % n:
        n //= 2
    return edge, n


def read(start, n):
    return bytes(gdb.selected_inferior().read_memory(start, n))


def drop(watch):
    try:
        watch["bp"].delete()
    except (gdb.error, RuntimeError):
        pass
    if watch in watches:
        watches.remove(watch)


def arm(info):
    side = SPEC.get("side", "after")
    edge = info["address"] if side == "before" else info["address"] + info["size"]
    start, n = span(edge, side)
    info["watched"] = [start, n]
    res["armed"] += 1
    res["arm"] = info
    for watch in watches:
        if watch["start"] == start and watch["n"] == n:
            watch["arm"] = info
            return
    while len(watches) >= SLOTS:
        drop(watches[0])
    try:
        # A released block is watched for reads as well as writes.
        access = gdb.WP_ACCESS if SPEC["mode"] == "released" else gdb.WP_WRITE
        bp = gdb.Breakpoint("*(unsigned char (*)[%d]) %d" % (n, start), gdb.BP_WATCHPOINT, access)
        if bp.type not in (gdb.BP_HARDWARE_WATCHPOINT, gdb.BP_ACCESS_WATCHPOINT):
            bp.delete()
            raise gdb.error("no hardware watchpoint is available here")
        watches.append({"bp": bp, "start": start, "n": n, "snap": read(start, n), "arm": info})
    except gdb.error as e:
        note("could not watch %#x: %s" % (start, e))


def function_block(frame):
    block = frame.block()
    while block is not None and block.function is None:
        block = block.superblock
    return block


def parameter(frame, name):
    block = function_block(frame)
    names = [s.name for s in block if s.is_argument] if block is not None else []
    if name not in names:
        raise gdb.error("`%s` is not a parameter of %s (parameters: %s)" % (name, frame.name(), ", ".join(names) or "none"))
    value = frame.read_var(name)
    if value.is_optimized_out:
        raise gdb.error("parameter `%s` of %s is optimised out" % (name, frame.name()))
    if value.type.strip_typedefs().code != gdb.TYPE_CODE_INT:
        raise gdb.error("parameter `%s` of %s is not an integer" % (name, frame.name()))
    return int(value)


def layout(parent):
    """Base address, type name and members of the struct an expression is in."""
    value = gdb.parse_and_eval(parent)
    declared = value.type
    kind = declared.strip_typedefs()
    if kind.code == gdb.TYPE_CODE_PTR:
        base = int(value)
        declared = kind.target()
        kind = declared.strip_typedefs()
    else:
        base = int(value.address)
    if kind.code not in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        raise gdb.error("`%s` is not a struct" % parent)
    members = []
    for f in kind.fields():
        if not hasattr(f, "bitpos"):
            continue
        members.append({"name": f.name or "", "offset": f.bitpos // 8, "size": f.type.sizeof})
    # The struct's tag and the name its declaration uses (a typedef): the
    # static facts may know it under either.
    return {"base": base, "type": kind.tag or kind.name or str(kind), "type_alias": declared.unqualified().name or "", "type_size": kind.sizeof, "members": members}


def at_field():
    value = gdb.parse_and_eval(SPEC["expr"])
    if value.is_optimized_out or value.address is None:
        raise gdb.error("`%s` has no address here (optimised out, or not an object)" % SPEC["expr"])
    info = {"address": int(value.address), "size": int(value.type.sizeof), "expr": SPEC["expr"]}
    info.update(layout(SPEC["parent"]))
    arm(info)


def kind(frame):
    try:
        return frame.type()
    except gdb.error:
        return gdb.NORMAL_FRAME


def returned_register():
    """What a function returned, where its caller resumes: the register the
    calling convention returns it in."""
    frame = gdb.selected_frame()
    arch = frame.architecture().name()
    return frame.read_register("x0" if "aarch64" in arch else "rax")


# Returns of the watched function that came back, with nothing more to say:
# taken out of the code in their own stop, deleted at the program's next.
spent = []


class Return(gdb.Breakpoint):
    """A function's return to the frame whose call instruction made the
    call: where that frame resumes, on its thread, with the stack pointer it
    has there, which it has again at that address only once the call
    returned. gdb's own finish breakpoint is none of the script's: at each
    stop the program makes in one thread gdb deletes those of the other
    threads, whose frames it does not find on that thread's stack, and gdb
    15 puts one past a frame that went on by a jump (a sibling call) where
    the return never comes, or where the next function begins, there taking
    another call's return for this one's. What the return is for (`role`):
    `leave`, the watched function's, after which allocations are no longer
    followed; `returned`, the allocator's, whose block is watched; and
    `released`, the release function's, whose block is watched. The last
    two stop the program there, and the script watches the block and takes
    the breakpoint out; the first is taken out in its own stop, as gdb takes
    out its own finish breakpoint there (the address it stands at can be
    passed again before the call is made again, where every round of a
    loop in the caller joins), and deleted at the program's next stop."""

    def __init__(self, made, role, size=0, block=None):
        super().__init__("*0x%x" % int(made.pc()), internal=True)
        self.lwp, self.sp, self.role, self.size, self.block = gdb.selected_thread().ptid[1], int(made.read_register("sp")), role, size, block
        self.pointer, self.done = None, False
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
        if self.role == "leave":
            inside[self.lwp] = max(0, inside.get(self.lwp, 0) - 1)
            take_out(self)
            spent.append(self)
            return False
        if self.role == "returned":
            self.pointer = int(returned_register().cast(gdb.lookup_type("unsigned long")))
        return True


def following(frame, role, **found):
    """Follow `frame`, a function just entered, to its return to the frame
    that made the call: past the frames between them that went on by a jump
    (sibling calls) and those the compiler inlined into that frame's code
    (`Return`). A function the compiler inlined into its caller's code was
    entered by no call, and has no return to follow."""
    if kind(frame) == gdb.INLINE_FRAME:
        raise gdb.error("%s() is inlined into its caller there: no call entered it and no return ends it" % (frame.name() or "?"))
    older = frame.older()
    while older is not None and kind(older) in (gdb.INLINE_FRAME, gdb.TAILCALL_FRAME):
        older = older.older()
    if older is None:
        raise gdb.error("no frame made the call %s() is in" % (frame.name() or "?"))
    return Return(older, role, **found)


def take_out(bp):
    """Take a breakpoint out in its own stop, as gdb takes out its own
    finish breakpoint there, while the thread that hit it is stopped. One
    that cannot be is taken out at the program's next stop."""
    try:
        bp.enabled = False
    except (RuntimeError, gdb.error) as e:
        note("a breakpoint could not be taken out in its own stop: %s" % e)


def in_watched():
    """Whether the watched function is on the stack of the thread that
    stopped: a frame of its name, one the compiler inlined among them. A
    stack deeper than MAX_WALK frames is taken to hold it, as one whose
    reading stops short does not."""
    try:
        frame = gdb.newest_frame()
    except gdb.error:
        return False
    depth = 0
    while frame is not None:
        if frame.name() == SPEC["at"]:
            return True
        depth += 1
        if depth >= MAX_WALK:
            return True
        try:
            frame = frame.older()
        except gdb.error:
            return False
    return False


def following_allocations():
    """Allocations are followed while a thread is inside the watched
    function: its breakpoint is changed only while the program is stopped."""
    on = any(inside.values())
    if alloc_bp is not None and alloc_bp.enabled != on:
        alloc_bp.enabled = on


def at_block():
    lwp = gdb.selected_thread().ptid[1]
    inside[lwp] = inside.get(lwp, 0) + 1
    following_allocations()
    try:
        following(gdb.newest_frame(), "leave")
    except (ValueError, gdb.error):
        # Inlined where its breakpoint caught it: no call entered it and no
        # return ends it. Its thread's next allocation outside it ends its
        # entries.
        res["unleft"] += 1


def on_alloc():
    if SPEC["mode"] == "block":
        lwp = gdb.selected_thread().ptid[1]
        if not in_watched():
            # Not made while the watched function runs. On a thread that
            # entered it, its entries are over: it returned where no return
            # was seen (inlined there, or left by a jump).
            if inside.get(lwp):
                inside[lwp] = 0
                following_allocations()
            return
        # Made while the watched function runs: its block is watched once
        # the allocator returns it.
        res["allocs"] += 1
    frame = gdb.newest_frame()
    try:
        size = 1
        for name in SPEC.get("size", []):
            size *= parameter(frame, name)
        following(frame, "returned", size=size)
    except gdb.error as e:
        # A call whose block cannot be known (the allocator inlined where
        # its breakpoint caught it, its size unread): a block it hands out
        # cannot be told from a watched one.
        res["lost"] += 1
        note(e)


def overlaps(a, n, b, m):
    return a < b + m and b < a + n


def on_return(bp):
    if not bp.pointer:
        if SPEC["mode"] == "block":
            # The allocator handed out no block: nothing to watch.
            res["nulls"] += 1
        return
    if SPEC["mode"] == "released":
        # The allocator hands a watched block out again: it has a new owner.
        for watch in list(watches):
            if bp.pointer <= watch["start"] < bp.pointer + max(bp.size, 1):
                drop(watch)
        if not watches:
            alloc_bp.enabled = False
        return
    size = max(bp.size, 1)
    # A watched edge that the new block covers is that block's own memory
    # from now on: its stores are not past an earlier block.
    for watch in list(watches):
        if overlaps(watch["start"], watch["n"], bp.pointer, size):
            res["covered"] += 1
            drop(watch)
    side = SPEC.get("side", "after")
    start, n = span(bp.pointer if side == "before" else bp.pointer + bp.size, side)
    known = [b for b in blocks if overlaps(start, n, b[0], b[1])]
    blocks.append((bp.pointer, size))
    del blocks[:-MAX_BLOCKS]
    if known:
        # The edge lies in another block the allocator handed out: a store
        # there is that block's, and is not watched.
        res["skipped"] += 1
        return
    arm({"address": bp.pointer, "size": bp.size, "allocator": SPEC["allocator"]})


def on_release():
    value = gdb.parse_and_eval(SPEC["object"])
    if value.is_optimized_out:
        raise gdb.error("`%s` is optimised out at the entry of %s" % (SPEC["object"], SPEC["release"]))
    kind = value.type.strip_typedefs().code
    if kind == gdb.TYPE_CODE_ARRAY and value.address is not None:
        # An array member of the released object: the array itself.
        value = value.address
    elif kind != gdb.TYPE_CODE_PTR:
        raise gdb.error("`%s` is neither a pointer nor an array" % SPEC["object"])
    pointer = int(value.cast(gdb.lookup_type("unsigned long")))
    if pointer:
        res["releases"] += 1
        following(gdb.newest_frame(), "released", block=pointer)


def on_released(bp):
    # size 0: the watch starts at the block's first byte.
    arm({"address": bp.block, "size": 0, "release": SPEC["release"], "expr": SPEC["object"]})
    alloc_bp.enabled = True


def on_returned(bp):
    """The allocator or the release function returned (`Return`): its block
    is watched; then the breakpoint is taken out, the program being
    stopped."""
    try:
        if bp.role == "returned":
            on_return(bp)
        elif bp.role == "released":
            on_released(bp)
    finally:
        try:
            bp.delete()
        except (gdb.error, RuntimeError):
            pass


def on_hit(watch):
    now = read(watch["start"], watch["n"])
    changed = [i for i in range(watch["n"]) if now[i] != watch["snap"][i]]
    watch["snap"] = now
    res["hits"].append({"address": watch["start"], "length": watch["n"], "changed": changed, "frames": frames(), "arm": watch["arm"]})


ARGUMENT_REGISTERS = {"aarch64": ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"], "x86-64": ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]}


def argument(index):
    """Integer argument `index` of the function just entered, by the calling convention."""
    frame = gdb.newest_frame()
    arch = frame.architecture().name()
    for name, registers in ARGUMENT_REGISTERS.items():
        if name in arch:
            return int(frame.read_register(registers[index]).cast(gdb.lookup_type("unsigned long")))
    raise gdb.error("calling convention of %s is not known" % arch)


def string_at(address, limit=512):
    out = b""
    inferior = gdb.selected_inferior()
    while len(out) < limit:
        try:
            chunk = bytes(inferior.read_memory(address + len(out), 64))
        except gdb.MemoryError:
            try:
                chunk = bytes(inferior.read_memory(address + len(out), 1))
            except gdb.MemoryError:
                break
        end = chunk.find(b"\0")
        if end >= 0:
            return out + chunk[:end]
        out += chunk
    return out[:limit]


def on_sink(name, index):
    res["armed"] += 1
    text = string_at(argument(index))
    if SPEC["canary"].encode() in text:
        res["hits"].append({"sink": name, "format": text.decode("latin-1"), "frames": frames()})


def step(command):
    state["event"] = None
    try:
        gdb.execute(command, to_string=True)
        return True
    except gdb.error as e:
        note(e)
        return False


at_bp = None
alloc_bp = None


def secret():
    """The run's token, read and deleted before the program exists, in a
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
        note("the run's token: %s" % e)
        return None


def sealed(body):
    """The record as the harness takes it: the HMAC-SHA256 of the body under
    the token on the first line, then the body. Without a token, the body
    alone, which the harness takes for no record of the script's."""
    if not state["token"]:
        return body
    return "ngnomes-seal " + hmac.new(state["token"].encode(), body.encode(), hashlib.sha256).hexdigest() + "\n" + body


def stops_it(name):
    """Whether a job-control stop signal would stop the program without the
    debugger: one it neither catches nor ignores, as the kernel's record of
    its dispositions says. One that cannot be read is taken to."""
    try:
        bit = 1 << (int(getattr(signals, name)) - 1)
        masks = 0
        with open("/proc/%d/status" % gdb.selected_inferior().pid) as f:
            for line in f:
                key, _, value = line.partition(":")
                if key in ("SigIgn", "SigCgt"):
                    masks |= int(value.strip(), 16)
        return not masks & bit
    except (OSError, ValueError, AttributeError, gdb.error) as e:
        note("how the program takes %s could not be read: %s" % (name, e))
        return True


def main():
    global at_bp, alloc_bp
    state["token"] = secret()
    for setting in ("pagination off", "confirm off", "breakpoint pending on", "disable-randomization off", "startup-with-shell off", "print thread-events off", "width 0"):
        try:
            gdb.execute("set " + setting)
        except gdb.error:
            pass
    # The program is not told where the observer's files are.
    for name in ("NGNOMES_OBS_SPEC", "NGNOMES_OBS_OUT", "NGNOMES_OBS_TOKEN", "PYTHONNOUSERSITE"):
        gdb.execute("unset environment " + name, to_string=True)
    # A SIGINT of the program's own reaches it, as every other signal but a
    # fatal one, a SIGTRAP and a stop does (gdb would keep it, stop and
    # resume without it). A stop signal stops the debugger, so the script
    # can read whether it would have held the program.
    gdb.execute("handle SIGINT nostop noprint pass", to_string=True)
    gdb.execute("handle SIGSTOP %s stop print pass" % " ".join(JOB_STOPS), to_string=True)
    gdb.events.stop.connect(on_stop)
    gdb.events.exited.connect(on_exit)
    sinks = {}
    if SPEC["mode"] == "format":
        for name, index in SPEC["sinks"]:
            sinks[gdb.Breakpoint(name).number] = (name, index)
    elif SPEC["mode"] != "released":
        at_bp = gdb.Breakpoint(SPEC["at"])
    release_bp = None
    if SPEC["mode"] == "released":
        release_bp = gdb.Breakpoint(SPEC["release"])
    if SPEC["mode"] in ("block", "released"):
        alloc_bp = gdb.Breakpoint(SPEC["allocator"])
        alloc_bp.enabled = False
    if not step("run"):
        return
    res["started"] = True
    while alive():
        res["stops"] += 1
        if res["stops"] > MAX_STOPS:
            res["truncated"] = True
            break
        event = state["event"]
        if event is None:
            break
        # The watched function's returns seen since the last stop, taken out
        # of the program's code in their own stop, are deleted.
        while spent:
            try:
                spent.pop().delete()
            except (gdb.error, RuntimeError):
                pass
        if SPEC["mode"] == "block":
            following_allocations()
        if isinstance(event, gdb.SignalEvent):
            if event.stop_signal in FATAL:
                # Where the script stops following the run: the signal and its
                # frames are recorded, the program is killed, and the run is cut.
                res["end"] = {"signal": event.stop_signal, "frames": frames(8)}
                break
            if event.stop_signal == "SIGSTOP" or (event.stop_signal in JOB_STOPS and stops_it(event.stop_signal)):
                # A stop that would have held the program without the
                # debugger, under which it would run on: the script stops
                # following the run there, as at a fatal signal.
                res["held"] += 1
                res["end"] = {"signal": event.stop_signal, "frames": frames(8)}
                break
        elif not isinstance(event, gdb.BreakpointEvent):
            # gdb reports the program's own SIGTRAP as a stop of no signal and
            # no breakpoint, keeps the signal for its breakpoints and does not
            # hand it on: under the debugger the run past it is not the one the
            # program makes without it (its handler, or the default action
            # that ends it, never runs). Nor does the script know any other
            # such stop. It stops following the run there, as at a fatal
            # signal.
            res["traps"] += 1
            res["end"] = {"signal": "SIGTRAP", "frames": frames(8)}
            break
        else:
            for bp in getattr(event, "breakpoints", []):
                try:
                    if isinstance(bp, Return):
                        on_returned(bp)
                    elif not bp.is_valid():
                        continue
                    elif bp.number in sinks:
                        on_sink(*sinks[bp.number])
                    elif release_bp is not None and bp.number == release_bp.number:
                        res["at_hits"] += 1
                        on_release()
                    elif at_bp is not None and bp.number == at_bp.number:
                        res["at_hits"] += 1
                        at_field() if SPEC["mode"] == "field" else at_block()
                    elif alloc_bp is not None and bp.number == alloc_bp.number:
                        on_alloc()
                    else:
                        for watch in list(watches):
                            if watch["bp"].number == bp.number:
                                on_hit(watch)
                except gdb.error as e:
                    note(e)
            if len(res["hits"]) >= MAX_HITS:
                res["truncated"] = True
                break
        if not step("continue"):
            # A watchpoint the machine cannot hold is given up and the run goes
            # on, unwatched from here: the record says so.
            if watches:
                res["cut"] = True
                note("the watch was given up after a resume that failed, and the rest of the run was not watched")
            for watch in list(watches):
                drop(watch)
            if not alive() or not step("continue"):
                break


try:
    main()
except Exception as e:  # the record is written whatever happens
    note("observer: %s" % e)
finally:
    try:
        if alive():
            # The program still ran: what came after was never watched.
            res["cut"] = True
            gdb.execute("kill", to_string=True)
    except gdb.error:
        pass
    with open(OUT, "w") as f:
        f.write(sealed(json.dumps(res)))
    # The status the harness reads the record by: the debugger ended on its
    # own, after writing it.
    gdb.execute("quit %d" % DONE)
