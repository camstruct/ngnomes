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
# stop once seen, as gdb takes out its own finish breakpoint there. In block
# mode an allocation is followed while the watched function runs: where it
# is on the allocating thread's stack, on another stack that thread ran on
# while the function waited (a coroutine it switched to), or on another
# thread's (a worker the function waits for). Once it left by a jump, or
# where its breakpoint caught a copy the compiler inlined, whose return no
# breakpoint follows (counted, `unleft`), its thread's next allocation
# outside it ends its entries. A followed block's edge is watched while no
# other followed block holds those bytes: a store there may be that block's
# own, which nothing in a record tells from a write past the edge. A block
# handed out over a watched edge lifts that watch (`covered`), one handed
# out over a followed block ends it and its watch (`reused`), and a block
# whose edge lies in a followed block's bytes already is not watched
# (`within`); four edges are watched at a time, the oldest giving way to a
# new one. The record lists each followed block with its size, whether its
# edge was watched, and until which block's handing out and why not further
# (`blocks`), so that the harness reads a run's silence only where it was
# watched. An allocator or release function inlined where its breakpoint
# stops has no return to follow, and is noted; the allocator calls whose
# block the script could not know are counted (`lost`), and each hit says
# how many came before it. A hit that can decide nothing is counted apart
# (`aside`) and does not end the run: one with no frame of the watched
# function on its stack, or with a frame of the allocator or the release
# function before it (their own stores: a header, a free list). In released mode
# every allocation is followed while a released block is watched, so that
# its watch is lifted when the allocator hands the block out again. The
# record counts the block-mode allocations whose return the script set out
# to follow (`allocs`) and those that handed out no block (`nulls`), and the
# releases (`releases`), so a run that watched no block says whether any was
# to be watched. Function names are read as the facts give them: a C++
# function's last component, without its scope, template arguments or
# parameters. Every signal of the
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

res = {"armed": 0, "arm": None, "hits": [], "errors": [], "end": None, "stops": 0, "truncated": False, "cut": False, "started": False, "at_hits": 0, "traps": 0, "held": 0, "allocs": 0, "releases": 0, "nulls": 0, "lost": 0, "unleft": 0, "reused": 0, "covered": 0, "within": 0, "plain": 0, "aside": 0, "blocks": [], "blocks_unrecorded": 0}
# The token is kept in the debugger alone.
state = {"event": None, "exited": False, "token": None}
watches = []
# Per thread, the entries of the watched function whose return has not
# been seen (block mode): allocations are followed while a thread is inside
# it. Each entry is its own object, which the return that ends it removes.
entries = {}
# The followed blocks no later block was handed out over (block mode), by
# their first byte, the starts in order: bytes that lie in one are its own.
# The allocator hands out no live bytes twice, so a block handed out over
# one ends it. Each followed block's account, by its ordinal.
live = {}
live_starts = []
accounts = {}
# How many followed blocks the record lists; bounded by the stops a run is
# allowed, two for each followed block.
MAX_BLOCKS = 2048
# How deep a thread's stack is read for the watched function: deeper, the
# function is taken to be on it while the thread has an entry.
MAX_WALK = 32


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


def own_name(name):
    """A function's name as the facts give it: its last component, without
    a C++ scope, template arguments or parameters."""
    name = name or "?"
    depth = start = 0
    for i, c in enumerate(name):
        if c in "<(":
            depth += 1
        elif c in ">)":
            depth -= 1
        elif depth == 0 and name.startswith("::", i):
            start = i + 2
    return name[start:].split("<")[0].split("(")[0] or name


def frames(limit=MAX_FRAMES):
    out = []
    try:
        frame = gdb.newest_frame()
    except gdb.error:
        return out
    while frame is not None and len(out) < limit:
        try:
            sal = frame.find_sal()
            out.append({"function": own_name(frame.name()), "file": sal.symtab.fullname() if sal.symtab else "", "line": int(sal.line or 0)})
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


def end_watch(watch, by, how):
    """A block's watch ends at the handing out of block `by`: `covered` (a
    block handed out over the watched bytes, where its stores may lie from
    then on), `reused` (one handed out over the block itself, which is
    over) or `slots` (the watch gave its register to a newer one). Its
    account says so, and the watch is dropped."""
    account = accounts.get(watch["arm"].get("call"))
    if account is not None and account["until"] is None:
        account["until"] = by
        account["ended"] = how
    drop(watch)


def arm(info):
    """Watch the bytes next to an object's edge. In block mode `info`
    carries the block's ordinal (`call`). A watch the slots have no room for
    any more is dropped, the oldest first, and its block's account says
    when."""
    side = SPEC.get("side", "after")
    edge = info["address"] if side == "before" else info["address"] + info["size"]
    start, n = span(edge, side)
    info["watched"] = [start, n]
    res["armed"] += 1
    res["arm"] = info
    for watch in watches:
        if watch["start"] == start and watch["n"] == n:
            watch["arm"] = info
            return True
    while len(watches) >= SLOTS:
        end_watch(watches[0], info.get("call"), "slots")
    try:
        # A released block is watched for reads as well as writes.
        access = gdb.WP_ACCESS if SPEC["mode"] == "released" else gdb.WP_WRITE
        bp = gdb.Breakpoint("*(unsigned char (*)[%d]) %d" % (n, start), gdb.BP_WATCHPOINT, access)
        if bp.type not in (gdb.BP_HARDWARE_WATCHPOINT, gdb.BP_ACCESS_WATCHPOINT):
            bp.delete()
            raise gdb.error("no hardware watchpoint is available here")
        watches.append({"bp": bp, "start": start, "n": n, "snap": read(start, n), "arm": info})
        return True
    except gdb.error as e:
        note("could not watch %#x: %s" % (start, e))
        return False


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

    def __init__(self, made, role, size=0, block=None, entry=None, call=0):
        super().__init__("*0x%x" % int(made.pc()), internal=True)
        self.lwp, self.sp, self.role, self.size, self.block = gdb.selected_thread().ptid[1], int(made.read_register("sp")), role, size, block
        self.entry, self.call = entry, call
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
            mine = entries.get(self.lwp, [])
            for i, entry in enumerate(mine):
                if entry is self.entry:
                    del mine[i]
                    break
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


def thread_inside(lwp):
    """Whether the selected thread is inside the watched function: it has
    an entry whose return was not seen, and a frame of the function's name,
    one the compiler inlined among them, is on its stack within MAX_WALK
    frames (deeper, the function is taken to be on it). The stack grows
    down, so a frame shallower than every entry's (its stack pointer
    higher) holds none of them below it: a thread stopped there, or whose
    walk reaches such a frame without meeting the function, left it where
    no return was seen (inlined there, or by a jump), and its entries are
    over. A walk that reaches the outermost frame of a stack without
    passing every entry was on another stack than theirs, one the thread
    switched to while the function waits (a coroutine), and the function
    is taken to be running. One whose stack cannot be read on keeps them,
    and is not taken to be inside."""
    mine = entries.get(lwp)
    if not mine:
        return False
    top = max(entry["sp"] for entry in mine)
    try:
        frame = gdb.newest_frame()
        above = int(frame.read_register("sp")) > top
    except gdb.error:
        return False
    depth = 0
    while frame is not None and not above:
        if own_name(frame.name()) == SPEC["at"]:
            return True
        depth += 1
        if depth >= MAX_WALK:
            return True
        try:
            frame = frame.older()
            above = frame is not None and int(frame.read_register("sp")) > top
        except gdb.error:
            return False
    if frame is None:
        # The outermost frame of a stack the entries are not on.
        return True
    entries[lwp] = []
    return False


def other_inside(me):
    """Whether another thread than `me` is inside the watched function (an
    allocation made while it runs there, a worker's it waits for): `me` is
    selected again after."""
    try:
        for thread in gdb.selected_inferior().threads():
            lwp = thread.ptid[1]
            if lwp == me.ptid[1] or not entries.get(lwp):
                continue
            thread.switch()
            if thread_inside(lwp):
                return True
        return False
    finally:
        me.switch()


def following_allocations():
    """Allocations are followed while a thread has an entry of the watched
    function: its breakpoint is changed only while the program is stopped."""
    on = any(entries.values())
    if alloc_bp is not None and alloc_bp.enabled != on:
        alloc_bp.enabled = on


def at_block():
    lwp = gdb.selected_thread().ptid[1]
    frame = gdb.newest_frame()
    # Where its frame is: a frame of the thread's deeper than it has a lower
    # stack pointer.
    entry = {"sp": int(frame.read_register("sp"))}
    entries.setdefault(lwp, []).append(entry)
    following_allocations()
    try:
        following(frame, "leave", entry=entry)
    except (ValueError, gdb.error):
        # Inlined where its breakpoint caught it: no call entered it and no
        # return ends it. Its thread's next allocation outside it ends its
        # entries.
        res["unleft"] += 1


def on_alloc():
    call = 0
    if SPEC["mode"] == "block":
        me = gdb.selected_thread()
        if not thread_inside(me.ptid[1]) and not other_inside(me):
            # Not made while the watched function runs, on this thread or
            # another; an entry it found over no longer keeps following on.
            following_allocations()
            return
        # Made while the watched function runs: its block is watched once
        # the allocator returns it.
        res["allocs"] += 1
        call = res["allocs"]
    frame = gdb.newest_frame()
    try:
        size = 1
        for name in SPEC.get("size", []):
            size *= parameter(frame, name)
        following(frame, "returned", size=size, call=call)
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
    # A followed block this one is handed out over is over: the allocator
    # handed its memory out again. Its watch says nothing more.
    for block in live_in(bp.pointer, size):
        forget(block)
        res["reused"] += 1
        for watch in list(watches):
            if watch["arm"].get("call") == block["call"]:
                end_watch(watch, bp.call, "reused")
        account = accounts.get(block["call"])
        if account is not None and account["until"] is None:
            account["until"] = bp.call
            account["ended"] = "reused"
    # A watched edge whose bytes this block holds is no longer watched: a
    # store there may be this block's own from now on, and nothing tells
    # it from a write past the edge.
    for watch in list(watches):
        if overlaps(watch["start"], watch["n"], bp.pointer, size):
            res["covered"] += 1
            end_watch(watch, bp.call, "covered")
    side = SPEC.get("side", "after")
    start, n = span(bp.pointer if side == "before" else bp.pointer + bp.size, side)
    # An edge that lies in a followed block's bytes already is not watched,
    # for the same reason.
    within = [block["call"] for block in live_in(start, n)]
    remember(bp.pointer, size, bp.call)
    account = {"call": bp.call, "size": bp.size, "within": within, "until": None, "ended": None, "watched": False}
    accounts[bp.call] = account
    if len(res["blocks"]) < MAX_BLOCKS:
        res["blocks"].append(account)
    else:
        res["blocks_unrecorded"] += 1
    if within:
        res["within"] += 1
        return
    account["watched"] = arm({"address": bp.pointer, "size": bp.size, "allocator": SPEC["allocator"], "call": bp.call})


def live_in(start, n):
    """The live followed blocks that hold any of the bytes [start,
    start+n): disjoint, so those that do lie together in start order."""
    import bisect
    out = []
    i = bisect.bisect_left(live_starts, start + n) - 1
    while i >= 0:
        block = live[live_starts[i]]
        if block["start"] + block["size"] <= start:
            break
        out.append(block)
        i -= 1
    return out


def remember(start, size, call):
    import bisect
    bisect.insort(live_starts, start)
    live[start] = {"start": start, "size": size, "call": call}


def forget(block):
    import bisect
    i = bisect.bisect_left(live_starts, block["start"])
    if i < len(live_starts) and live_starts[i] == block["start"]:
        del live_starts[i]
    live.pop(block["start"], None)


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


def deciding(stack):
    """Whether a hit can decide anything: a frame of the watched function is
    on its stack, and no frame of the allocator's or of the release
    function's comes before it (their own stores and reads, a header or a
    free list, are none of the function's)."""
    own = (SPEC.get("allocator"), SPEC.get("release"))
    for frame in stack:
        if frame["function"] == SPEC["at"]:
            return True
        if frame["function"] in own:
            return False
    return False


def on_hit(watch):
    now = read(watch["start"], watch["n"])
    changed = [i for i in range(watch["n"]) if now[i] != watch["snap"][i]]
    watch["snap"] = now
    stack = frames()
    # With the allocator calls lost before it, and how many blocks had been
    # followed when it came.
    hit = {"address": watch["start"], "length": watch["n"], "changed": changed, "frames": stack, "arm": watch["arm"], "lost": res["lost"], "allocs": res["allocs"]}
    if not deciding(stack):
        # Counted apart, and the first few kept, so that it does not end
        # the run.
        hit["aside"] = True
        res["aside"] += 1
        if res["aside"] <= MAX_HITS:
            res["hits"].append(hit)
        return
    res["plain"] += 1
    res["hits"].append(hit)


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
        # Each counts toward the hits that end the run.
        res["plain"] += 1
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
        switched_off = False
        if SPEC["mode"] == "block":
            was_on = alloc_bp is not None and alloc_bp.enabled
            following_allocations()
            switched_off = was_on and not alloc_bp.enabled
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
            hit_by = getattr(event, "breakpoints", [])
            before = (res["allocs"], res["lost"])
            for bp in hit_by:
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
            if switched_off and len(hit_by) == 1 and hit_by[0] is alloc_bp and (res["allocs"], res["lost"]) == before:
                # A stop of the allocator's after the watched function
                # returned, which only turned following off: it counts for
                # none of the stops allowed. (Known by identity: a Return
                # this stop deleted has no number to read.)
                res["stops"] -= 1
            if res["plain"] >= MAX_HITS:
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
