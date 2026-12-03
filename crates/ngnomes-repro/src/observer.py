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
# outside it ends its entries. Which of the arena's bytes are handed out is
# read from its cursor (`cursor`, with the arena's start `base` where the
# cursor is an offset), as the watched function reads it at its entry:
# every hand-out of bytes moves it, the allocator's, another way into the
# arena's, a block grown in place, and a reset moves it back. While a
# thread is inside the watched function the cursor is watched, and so are
# the first bytes of the free space at it; a move is the followed call's in
# progress on that thread, or another hand-out (`others`), or a reset
# (`resets`), or another chunk (`chunks`): an offset cursor whose start
# moved, or a pointer cursor gone back to a point it was not seen at in
# its chunk. A followed block must lie where its call moved the cursor (a
# request for no bytes may leave it where it was), else the record says
# the cursor is not the arena's (`inconsistent`). Only bytes no object
# holds are decided: the free space, and a block's own padding (the bytes
# its call moved the cursor over past it, and those the next call skipped
# before its own block), which is watched (two at a time). What is known of
# a block's edge ends where the arena may have handed those bytes out
# unseen: another chunk, a block grown in place, and the function's exit,
# after which nothing watches the cursor until it runs again (`left`). A
# write into the free space is decided at the cursor's next move: covered
# by the followed call it is the write's, made first; covered by another
# hand-out of the same function's activation it was that function's to
# write (`append`), by another's it cannot be told (`other`). One left a
# write into the free space waits until a followed block of the same chunk
# has lain where its call moved the cursor, which shows the cursor to be
# the arena's; without one it decides nothing (`unproven`); nor does one
# whose move never came (`chunk`, `cut`). The record lists each followed
# block with its size, the call's site, the kind of its edge and until
# which allocation and why its edge could be decided (`blocks`): the first
# MAX_BLOCKS, and every block a write that decides names. For a replay,
# breakpoints on the lines where the watched function stood at the write
# that held (`window`) say whether one ran, or stood in progress, while
# that block's edge could not be decided, within the block's round: until
# a run of the line with the edge watched was followed by the function's
# next block from the same site, or by its leaving. An allocator or release
# function inlined where its breakpoint stops has no return to follow, and
# is noted (`lost`); in block mode its move of the cursor is another
# hand-out. A hit that can decide nothing is counted apart (`aside`) and
# does not end the run: one with no frame of the watched function on its
# stack, or with a frame of the allocator or the release function before it
# (their own stores: a header, a free list); one whose stack was not read to
# where the function stands (past the frames read, or to a frame the
# debugger does not call the stack's outermost) is `unread`, and decides
# nothing either way. The writer is the innermost frame a call made: code
# inlined into it (a fortified string function) is its. In released mode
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

res = {"armed": 0, "arm": None, "hits": [], "errors": [], "end": None, "stops": 0, "truncated": False, "cut": False, "started": False, "at_hits": 0, "traps": 0, "held": 0, "allocs": 0, "releases": 0, "nulls": 0, "lost": 0, "unleft": 0, "plain": 0, "aside": 0, "unread": 0, "claimed": 0, "undecided": 0, "unproven": 0, "others": 0, "resets": 0, "chunks": 0, "cursor": None, "cursor_lost": 0, "inconsistent": None, "window": None, "blocks": [], "blocks_unrecorded": 0, "open_dropped": 0}
# The token is kept in the debugger alone.
state = {"event": None, "exited": False, "token": None}
watches = []
# Per thread, the entries of the watched function whose return has not
# been seen (block mode): allocations are followed while a thread is inside
# it. Each entry is its own object, which the return that ends it removes.
entries = {}
# Block mode: the arena as its cursor says. The cursor's address, size and
# kind (a pointer, or an offset from `base`), where the arena keeps its start
# when that is a pointer (`base_at`, read again at each move of the cursor:
# another start is another chunk), the first free byte last read, the
# cursor's watchpoint, the account whose edge stands at the cursor, whether
# the cursor was watched at the last stop (`on`), and the points a pointer
# cursor was seen at in this chunk (`marks`): a move back to one is a reset.
arena = {"addr": None, "size": 0, "pointer": False, "base": 0, "base_at": None, "base_size": 0, "free": None, "bp": None, "last": None, "proven": False, "on": False, "marks": set()}
# The hand-outs below the cursor, in the order made: followed blocks, and
# moves no followed call made.
regions = []
# Per thread, the followed allocations in progress, innermost last (an
# allocator that calls itself): the cursor's moves on that thread are their
# hand-out.
pending = {}
# Writes into the free space not yet decided: the cursor's next move says
# whose they were. Each with who wrote and what it changed; a write the
# same activation made again to the same bytes is counted on the first.
# Past MAX_OPEN such writes between two moves the rest are counted
# (`open_dropped`), not kept.
open_hits = []
MAX_OPEN = 512
# Writes into the free space no move covered, waiting for a followed block
# of the chunk to show that the cursor is the arena's.
waiting = []
# Each followed allocation's account, by its ordinal; the first MAX_BLOCKS
# are listed in the record, and a replay's window block and every block a
# write that decides names, whatever their place (`listed`). The accounts
# whose edge can still be decided (`live`).
accounts = {}
listed = set()
live = {}
MAX_BLOCKS = 2048
# Debug registers for blocks' own padding, beside the cursor and the free
# space.
PADDING_SLOTS = 2
# A replay's window: the breakpoints on the lines where the watched function
# stood at the write that held (every line a fix wrote in that line's
# place); whether one ran with that block's edge watched (`ran`); whether
# the block's round is over (`closed`: after such a run, the function took
# another block from the window block's own site, the activation that took
# it left, or the arena took it back); and whether one ran, or stood in
# progress, while the edge could not be decided (`failed`).
window = {"bps": [], "broken": False, "failed": False, "closed": False, "ran": False}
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


def frames(limit=MAX_FRAMES, whole=None, stored=False):
    """The stack, innermost first, at most `limit` frames. `whole`, a list,
    is told whether the read reached the stack's outermost frame, as the
    debugger says of the last frame it read (`FRAME_UNWIND_OUTERMOST`): not
    the limit, a frame it could not read on, or one where its unwinder
    stopped without reaching it (from code without unwind information, whose
    walk ends in frames of no meaning). `stored`: a watchpoint's stop, which
    comes after the store: the newest frame's line is the store's, read just
    before where it resumes."""
    out = []
    try:
        frame = gdb.newest_frame()
    except gdb.error:
        if whole is not None:
            whole.append(False)
        return out
    reached = False
    while len(out) < limit:
        try:
            sal = gdb.find_pc_line(frame.pc() - 1) if stored and not out and frame.pc() > 0 else frame.find_sal()
            out.append({"function": own_name(frame.name()), "file": sal.symtab.fullname() if sal.symtab else "", "line": int(sal.line or 0)})
            older = frame.older()
            if older is None:
                reached = frame.unwind_stop_reason() == getattr(gdb, "FRAME_UNWIND_OUTERMOST", None)
                break
            frame = older
        except gdb.error:
            break
    if whole is not None:
        whole.append(reached)
    return out


def call_site(frame):
    """Where the function `frame` just entered was called from: the first
    frame older than it with source, at the line of the call, as gdb reads
    an older frame's line (not where it resumes, which follows the code
    after the call)."""
    try:
        older = frame.older()
        while older is not None:
            sal = older.find_sal()
            if sal.symtab is not None:
                return {"function": own_name(older.name()), "file": sal.symtab.fullname(), "line": int(sal.line or 0)}
            older = older.older()
    except (gdb.error, RuntimeError):
        pass
    return {}


def writer():
    """Who is writing: the selected thread and its innermost frame with
    source that a call made, by function and stack pointer, which tell one
    activation from another. Code the compiler inlined (a C library
    header's fortified string function, a helper) is the activation of the
    frame it was inlined into."""
    try:
        lwp = gdb.selected_thread().ptid[1]
        frame = gdb.newest_frame()
        while frame is not None:
            sal = frame.find_sal()
            if sal.symtab is not None and kind(frame) != gdb.INLINE_FRAME:
                return {"lwp": lwp, "function": own_name(frame.name()), "sp": int(frame.read_register("sp")), "site": {"function": own_name(frame.name()), "file": sal.symtab.fullname(), "line": int(sal.line or 0)}}
            frame = frame.older()
    except (gdb.error, RuntimeError):
        pass
    return None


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


def span_within(lo, hi, side):
    """The bytes next to an edge one debug register watches, kept within
    [lo, hi): from lo (`after`), or up to hi (`before`); (None, 0) where
    none fit."""
    if hi <= lo:
        return None, 0
    if side == "before":
        start, n = span(hi, "before")
        while n > 1 and start < lo:
            n //= 2
            start = hi - n
        return (start, n) if start >= lo else (None, 0)
    start, n = span(lo, "after")
    while n > 1 and start + n > hi:
        n //= 2
    return (start, n) if start + n <= hi else (None, 0)


def read(start, n):
    return bytes(gdb.selected_inferior().read_memory(start, n))


def drop(watch):
    try:
        watch["bp"].delete()
    except (gdb.error, RuntimeError):
        pass
    if watch in watches:
        watches.remove(watch)


def end_account(account, how):
    """A followed block's edge can no longer be decided: `covered` (the
    bytes at it were handed out), `slots` (its padding watch gave its
    register to a newer one), `reset` (the arena took it back), `chunk` (the
    arena went on in another chunk, which may be the same bytes handed out
    again), `left` (no thread is inside the watched function any more, and
    nothing watches what the arena does until one is again: `left_at` says
    after how many entries). Its account says after how many followed
    allocations, and how; its padding watch is dropped. Where it is a
    replay's window block, the window's lines are stopped at from here on,
    unless the block's round is over; and a thread that stands in one of
    them now may still write there, unseen."""
    if account is None or account.get("until") is not None:
        return
    account["until"] = res["allocs"]
    account["ended"] = how
    if how == "left":
        account["left_at"] = res["at_hits"]
    live.pop(account["call"], None)
    for watch in list(watches):
        if watch.get("kind") == "padding" and watch["arm"].get("call") == account["call"]:
            drop(watch)
    if arena["last"] is account:
        arena["last"] = None
    if window_open() and SPEC["window"]["block"] == account["call"]:
        if window["ran"] and how in ("left", "reset"):
            window["closed"] = True
        elif window_in_progress():
            window_fail()
    window_update()


def end_watch(watch, how):
    """Drop a watch; a block's padding watch ends its account too."""
    if watch.get("kind") == "padding":
        end_account(accounts.get(watch["arm"].get("call")), how)
    drop(watch)


def watch_bytes(start, n, info, kind):
    """Block mode: a hardware write watch on [start, start+n), `free` (the
    first bytes of the free space at the cursor) or `padding` (a block's own
    padding). A padding watch the slots have no room for drops the oldest
    padding watch, whose account says so."""
    res["armed"] += 1
    res["arm"] = info
    if kind == "padding":
        mine = [w for w in watches if w.get("kind") == "padding"]
        while len(mine) >= PADDING_SLOTS:
            end_watch(mine.pop(0), "slots")
    try:
        # Read first: bytes that cannot be read are not watched, and hold
        # no debug register.
        snap = read(start, n)
        bp = gdb.Breakpoint("*(unsigned char (*)[%d]) %d" % (n, start), gdb.BP_WATCHPOINT, gdb.WP_WRITE)
        if bp.type != gdb.BP_HARDWARE_WATCHPOINT:
            bp.delete()
            raise gdb.error("no hardware watchpoint is available here")
        watch = {"bp": bp, "start": start, "n": n, "snap": snap, "arm": info, "kind": kind}
        watches.append(watch)
        return watch
    except gdb.error as e:
        note("could not watch %#x: %s" % (start, e))
        return None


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
        end_watch(watches[0], "slots")
    try:
        snap = read(start, n)
        # A released block is watched for reads as well as writes.
        access = gdb.WP_ACCESS if SPEC["mode"] == "released" else gdb.WP_WRITE
        bp = gdb.Breakpoint("*(unsigned char (*)[%d]) %d" % (n, start), gdb.BP_WATCHPOINT, access)
        if bp.type not in (gdb.BP_HARDWARE_WATCHPOINT, gdb.BP_ACCESS_WATCHPOINT):
            bp.delete()
            raise gdb.error("no hardware watchpoint is available here")
        watches.append({"bp": bp, "start": start, "n": n, "snap": snap, "arm": info})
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
    function, and in block mode the arena's cursor and the free space at it
    are watched then; the breakpoints are changed only while the program is
    stopped. Once no thread is inside the function, the writes it made into
    the free space are decided, and a replay's window lines are not stopped
    at. Nothing watches the cursor then, so what the arena does until the
    function runs again (a reset, a hand-out over a block's padding, hidden
    in what the cursor reads at the next entry) is not known: every block's
    edge is decided as far as there (`left`)."""
    on = any(entries.values())
    if alloc_bp is not None and alloc_bp.enabled != on:
        alloc_bp.enabled = on
    if SPEC["mode"] != "block":
        return
    if arena["bp"] is not None and arena["bp"].enabled != on:
        arena["bp"].enabled = on
    if not on:
        close_open(None, None, None)
        for watch in [w for w in watches if w.get("kind") == "free"]:
            drop(watch)
        if arena["on"]:
            for account in list(live.values()):
                end_account(account, "left")
            del regions[:]
    arena["on"] = on
    window_update()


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
    sync_cursor()


def read_base():
    """The arena's start: where the arena keeps it in a pointer, as that
    reads now."""
    if arena["base_at"] is None:
        return arena["base"]
    return int.from_bytes(read(arena["base_at"], arena["base_size"]), "little")


def read_free():
    """The arena's first free byte, as its cursor says now."""
    raw = int.from_bytes(read(arena["addr"], arena["size"]), "little")
    return raw if arena["pointer"] else arena["base"] + raw


def place_free_watch():
    """The first bytes of the free space at the cursor watched while the
    watched function runs, and no other bytes as free space. None where the
    cursor points nowhere yet (an arena its first allocation makes), nor for
    a write before a block's start, which the free space, past every
    hand-out, cannot hold."""
    want = SPEC.get("side", "after") == "after" and bool(arena["free"]) and any(entries.values())
    start, n = span(arena["free"], "after") if want else (None, 0)
    for watch in [w for w in watches if w.get("kind") == "free"]:
        if want and watch["start"] == start and watch["n"] == n:
            return
        drop(watch)
    if want:
        watch_bytes(start, n, {"address": arena["free"], "size": 0, "allocator": SPEC["allocator"], "free": True}, "free")


def sync_cursor():
    """At an entry of the watched function, its frame selected: the cursor's
    address and the arena's start as they read there. Another address or
    another start is another chunk of the arena. A cursor that cannot be
    read there (reached through a pointer still null) is no arena yet, and
    is not followed. The cursor is then watched, and the free space at it; a
    move made while nothing watched the cursor (between entries of the
    function) is a hand-out no followed call made, or a reset, or another
    chunk."""
    try:
        value = gdb.parse_and_eval(SPEC["cursor"])
        if value.is_optimized_out or value.address is None:
            raise gdb.error("`%s` has no address here (optimised out, or not an object)" % SPEC["cursor"])
        t = value.type.strip_typedefs()
        if t.code not in (gdb.TYPE_CODE_PTR, gdb.TYPE_CODE_INT) or t.sizeof not in (1, 2, 4, 8):
            raise gdb.error("`%s` is neither a pointer nor an integer" % SPEC["cursor"])
        pointer = t.code == gdb.TYPE_CODE_PTR
        base, base_at, base_size = 0, None, 0
        if not pointer:
            if not SPEC.get("base"):
                raise gdb.error("`%s` is an offset, and the arena's start (`base`) is not named" % SPEC["cursor"])
            start = gdb.parse_and_eval(SPEC["base"])
            code = start.type.strip_typedefs().code
            if code == gdb.TYPE_CODE_ARRAY and start.address is not None:
                base = int(start.address)
            elif code == gdb.TYPE_CODE_PTR:
                base = int(start.cast(gdb.lookup_type("unsigned long")))
                if start.address is not None:
                    # Where the arena keeps its start: read again at each
                    # move of the cursor.
                    base_at, base_size = int(start.address), start.type.sizeof
            else:
                raise gdb.error("the arena's start `%s` is neither an array nor a pointer" % SPEC["base"])
        addr = int(value.address)
        # The cursor must be readable where it is.
        read(addr, t.sizeof)
        if (arena["addr"], arena["pointer"], arena["base"], arena["base_at"]) != (addr, pointer, base, base_at):
            if arena["addr"] is not None:
                new_chunk()
            if arena["bp"] is not None:
                try:
                    arena["bp"].delete()
                except (gdb.error, RuntimeError):
                    pass
                arena["bp"] = None
            bp = gdb.Breakpoint("*(unsigned char (*)[%d]) %d" % (t.sizeof, addr), gdb.BP_WATCHPOINT, gdb.WP_WRITE)
            if bp.type != gdb.BP_HARDWARE_WATCHPOINT:
                bp.delete()
                raise gdb.error("no hardware watchpoint is available for the cursor")
            arena.update(addr=addr, size=t.sizeof, pointer=pointer, base=base, base_at=base_at, base_size=base_size, bp=bp, free=None, marks=set())
            res["cursor"] = {"address": addr, "size": t.sizeof, "pointer": pointer, "base": base}
        free = read_free()
    except gdb.error as e:
        note("the cursor could not be followed: %s" % e)
        res["cursor_lost"] += 1
        return
    if arena["free"] is not None and free != arena["free"]:
        moved(arena["free"], free, None)
    arena["free"] = free
    arena["marks"].add(free)
    if not arena["pointer"]:
        arena["marks"].add(arena["base"])
    place_free_watch()


def new_chunk():
    """The arena went on in another chunk, which may be the same bytes
    handed out again from another cursor (a pool made afresh over one
    buffer, a chunk the project's cache hands out again): everything known
    of the last is over. No block's edge can be decided from here, its own
    padding's included, and the writes into the free space whose cursor
    move was not seen decide nothing."""
    res["chunks"] += 1
    for account in list(live.values()):
        end_account(account, "chunk")
    del regions[:]
    hold_open("chunk")
    unproven()
    arena["proven"] = False
    arena["marks"] = set()


def rechunk(base):
    """The arena's start moved: another chunk, handed out from its start.
    The followed calls in progress hand out from there."""
    new_chunk()
    arena["base"] = base
    free = read_free()
    arena["free"] = free
    arena["marks"] = {base, free}
    for calls in pending.values():
        for alloc in calls:
            alloc["c0"], alloc["c1"], alloc["below"] = base, free, None
    place_free_watch()


def base_now():
    """The arena's start as it reads now; None, counted as a cursor not
    followed, where it cannot be read (the arena's own record gone)."""
    try:
        return read_base()
    except gdb.error as e:
        note("the cursor could not be followed: the arena's start could not be read: %s" % e)
        res["cursor_lost"] += 1
        return None


def on_cursor():
    """The cursor's watch: the cursor changed, on the selected thread, while
    a thread is inside the watched function (once none is, the move is read
    at the next entry). An offset cursor whose arena's start moved went on
    in another chunk. A cursor that can no longer be read is not followed."""
    if arena["addr"] is None or not arena["on"]:
        return
    base = base_now()
    if base is None:
        return
    try:
        if base != arena["base"]:
            rechunk(base)
            return
        free = read_free()
    except gdb.error as e:
        note("the cursor could not be followed: %s" % e)
        res["cursor_lost"] += 1
        return
    if arena["free"] is None:
        arena["free"] = free
    elif free != arena["free"]:
        moved(arena["free"], free, gdb.selected_thread().ptid[1])
        arena["free"] = free
    arena["marks"].add(free)
    place_free_watch()


def moved(f0, f1, lwp):
    """The cursor moved from f0 to f1, on thread `lwp` (None: while nothing
    watched it). Forward, the bytes between were handed out: by the
    followed call in progress on that thread, which ends at its return the
    block whose edge stood at f0 (`below`, whose past the bytes the call
    skipped before its own block are); or by code no followed call is
    (another way into the arena, a block grown in place, an allocator call
    the debugger could not follow), which covers the block whose edge stood
    at f0, or whose hand-out ended there (grown in place over its own
    padding). Back, the arena was reset, where an offset cursor moved within
    its start or a pointer cursor went back to a point it was seen at in
    this chunk: every hand-out at or past f1 is over. Back elsewhere is
    another chunk below, which nothing tells from a reset to a point not
    seen: everything known is over."""
    calls = pending.get(lwp) if lwp is not None else None
    if f1 > f0:
        if calls:
            alloc = calls[-1]
            if alloc.get("below") is None and arena["last"] is not None:
                alloc["below"] = arena["last"]
                arena["last"] = None
            for alloc in calls:
                alloc["c1"] = max(alloc["c1"], f1)
            close_open(f0, f1, "call")
        else:
            end_account(arena["last"], "covered")
            grown = regions[-1] if regions and regions[-1]["kind"] == "block" and regions[-1]["end"] == f0 else None
            if grown is not None:
                end_account(accounts.get(grown["call"]), "covered")
            who = writer() if lwp is not None else None
            regions.append({"start": f0, "end": f1, "kind": "other", "site": who["site"] if who else None})
            res["others"] += 1
            close_open(f0, f1, who)
    elif not arena["pointer"] or f1 in arena["marks"]:
        res["resets"] += 1
        for region in [r for r in regions if r["end"] > f1]:
            regions.remove(region)
            if region["kind"] == "block":
                end_account(accounts.get(region["call"]), "reset")
        end_account(arena["last"], "reset")
        close_open(None, None, None)
    else:
        new_chunk()
        arena["marks"] = {f1}
        for allocs in pending.values():
            for alloc in allocs:
                alloc["c0"], alloc["c1"], alloc["below"] = f1, f1, None


def close_open(f0, f1, by):
    """Decide the writes into the free space made since the cursor last
    moved, now that it covers [f0, f1), or at none of its moves (f0 None: a
    reset, the watched function's exit, the end of a run followed to its
    end). A write the followed call covers (`by` "call") came first: it is
    the write's. One another hand-out covers whole, made by the activation
    that wrote it (`by`, the code that moved the cursor), was that code's to
    write (`append`); one covered in part, or by other code, cannot be told
    (`other`). One not covered was a write into the free space."""
    for hit, who, _ in open_hits:
        claim = None
        if hit["changed"] and f0 is not None and by != "call":
            lo = hit["address"] + min(hit["changed"])
            hi = hit["address"] + max(hit["changed"]) + 1
            if lo < f1 and hi > f0:
                same = by is not None and who is not None and (by["lwp"], by["function"], by["sp"]) == (who["lwp"], who["function"], who["sp"])
                claim = "append" if same and f0 <= lo and hi <= f1 else "other"
        hit["claim"] = claim
        if claim == "append":
            res["claimed"] += 1
            if res["claimed"] <= MAX_HITS:
                res["hits"].append(hit)
        elif claim == "other":
            res["undecided"] += 1
            if res["undecided"] <= MAX_HITS:
                res["hits"].append(hit)
        elif arena["proven"]:
            res["plain"] += 1
            keep_plain(hit)
        else:
            waiting.append(hit)
    del open_hits[:]


def hold_open(claim):
    """The writes into the free space not yet decided, left undecided: the
    arena went on in another chunk (`chunk`), or the script stopped
    following the run (`cut`), before the cursor's next move said whose
    they were."""
    for hit, _, _ in open_hits:
        hit["claim"] = claim
        res["undecided"] += 1
        if res["undecided"] <= MAX_HITS:
            res["hits"].append(hit)
    del open_hits[:]


def keep_plain(hit):
    """A hit that decides, counted by the caller: the first MAX_HITS are
    kept, each with the block it names listed."""
    if res["plain"] > MAX_HITS:
        return
    named = hit["free"]["call"] if hit.get("free") else (hit.get("arm") or {}).get("call")
    if named:
        name_block(named)
    res["hits"].append(hit)


def prove():
    """A followed block lay where its call moved the cursor: the cursor is
    the arena's fill mark, and the writes into the free space waiting for
    that are writes into bytes no object held."""
    arena["proven"] = True
    for hit in waiting:
        res["plain"] += 1
        keep_plain(hit)
    del waiting[:]


def unproven():
    """The writes into the free space of a chunk no followed block showed
    the cursor to be the arena's for: whether those bytes were free is not
    known."""
    for hit in waiting:
        hit["claim"] = "unproven"
        res["unproven"] += 1
        if res["unproven"] <= MAX_HITS:
            res["hits"].append(hit)
    del waiting[:]


def on_alloc():
    call = 0
    if SPEC["mode"] == "block":
        me = gdb.selected_thread()
        if not thread_inside(me.ptid[1]) and not other_inside(me):
            # Not made while the watched function runs, on this thread or
            # another; an entry it found over no longer keeps following on.
            following_allocations()
            return
        # Made while the watched function runs: the cursor's moves on this
        # thread until it returns are its hand-out.
        res["allocs"] += 1
        call = res["allocs"]
    frame = gdb.newest_frame()
    site = call_site(frame) if SPEC["mode"] == "block" else {}
    if SPEC["mode"] == "block":
        round_over(site)
    try:
        size = 1
        for name in SPEC.get("size", []):
            size *= parameter(frame, name)
        following(frame, "returned", size=size, call=call)
        if SPEC["mode"] == "block":
            pending.setdefault(gdb.selected_thread().ptid[1], []).append({"call": call, "c0": arena["free"], "c1": arena["free"], "site": site, "below": None})
    except gdb.error as e:
        # A call whose block cannot be known (the allocator inlined where
        # its breakpoint caught it, its size unread). In block mode its move
        # of the cursor is another hand-out; in released mode a block it
        # hands out cannot be told from a watched one.
        res["lost"] += 1
        note(e)


def inconsistent(why):
    if res["inconsistent"] is None:
        res["inconsistent"] = why


def keep_account(account):
    accounts[account["call"]] = account
    if len(res["blocks"]) < MAX_BLOCKS or (SPEC.get("window") or {}).get("block") == account["call"]:
        res["blocks"].append(account)
        listed.add(account["call"])
    else:
        res["blocks_unrecorded"] += 1


def name_block(call):
    """A block a write that decides names is listed, whatever its place: a
    replay's window is made from its account."""
    if call in accounts and call not in listed:
        res["blocks"].append(accounts[call])
        listed.add(call)
        res["blocks_unrecorded"] -= 1


def on_return(bp):
    if SPEC["mode"] == "released":
        if not bp.pointer:
            return
        # The allocator hands a watched block out again: it has a new owner.
        for watch in list(watches):
            if bp.pointer <= watch["start"] < bp.pointer + max(bp.size, 1):
                drop(watch)
        if not watches:
            alloc_bp.enabled = False
        return
    calls = pending.get(bp.lwp, [])
    alloc = next((a for a in calls if a["call"] == bp.call), None)
    if alloc is not None:
        calls.remove(alloc)
    # The block whose edge stood where this call began to move the cursor.
    below = alloc.get("below") if alloc else None
    account = {"call": bp.call, "size": bp.size, "address": bp.pointer or 0, "site": alloc["site"] if alloc else {}, "edge": "none", "watched": False, "until": None, "ended": None}
    keep_account(account)
    c0, c1 = (alloc["c0"], alloc["c1"]) if alloc else (None, None)
    end = (bp.pointer or 0) + bp.size
    if not any(entries.values()):
        # Called while the watched function ran, returned after it did: no
        # write it makes can be past this block.
        account["late"] = True
    elif not bp.pointer:
        # The allocator handed out no block: nothing can be written past it.
        res["nulls"] += 1
        account["null"] = True
    elif c0 is None or c1 is None:
        inconsistent("the cursor `%s` was not read when %s() handed out block #%d" % (SPEC["cursor"], SPEC["allocator"], bp.call))
    elif c0 == c1 == bp.pointer and bp.size == 0:
        # A request for no bytes, served at the cursor without moving it:
        # what lies past it is what lay past the hand-out before it.
        account["edge"] = "zero"
        account["watched"] = True
    elif c1 <= c0:
        inconsistent("%s() handed out block #%d at %#x without moving the cursor `%s` (it stayed at %#x): it is not the cursor of the arena that block came from, or the block came from a free list" % (SPEC["allocator"], bp.call, bp.pointer, SPEC["cursor"], c0))
    elif not (c0 <= bp.pointer and end <= c1):
        inconsistent("%s() handed out block #%d at [%#x, %#x), outside the bytes its call moved the cursor `%s` over, [%#x, %#x)" % (SPEC["allocator"], bp.call, bp.pointer, end, SPEC["cursor"], c0, c1))
    if account.get("late") or account.get("null") or account["edge"] == "zero" or res["inconsistent"] is not None:
        end_account(below, "covered")
        window_update()
        return
    prove()
    # A block's padding that this block lies over is no longer that block's.
    for watch in [w for w in watches if w.get("kind") == "padding" and w["start"] < c1 and w["start"] + w["n"] > bp.pointer]:
        end_watch(watch, "covered")
    regions.append({"start": c0, "end": c1, "kind": "block", "call": bp.call, "site": account["site"]})
    live[bp.call] = account
    side = SPEC.get("side", "after")
    if below is not None and below.get("until") is None:
        # The bytes the call skipped before its block (the arena aligns the
        # block's start) are no object's: they lie past the block whose
        # edge stood where the call began, as its own padding.
        start, n = span_within(c0, bp.pointer, "after") if side == "after" else (None, 0)
        if start is None:
            end_account(below, "covered")
        else:
            below["edge"] = "padding"
            below["watched"] = watch_bytes(start, n, {"address": below["address"], "size": below["size"], "allocator": SPEC["allocator"], "call": below["call"]}, "padding") is not None
    info = {"address": bp.pointer, "size": bp.size, "allocator": SPEC["allocator"], "call": bp.call}
    if side == "before":
        # The bytes before the block are its own padding where its call
        # moved the cursor over them; else they are the hand-out before it.
        start, n = span_within(c0, bp.pointer, "before")
        if start is not None:
            account["edge"] = "padding"
            account["watched"] = watch_bytes(start, n, info, "padding") is not None
    elif end < c1:
        start, n = span_within(end, c1, "after")
        if start is not None:
            account["edge"] = "padding"
            account["watched"] = watch_bytes(start, n, info, "padding") is not None
    else:
        # Its edge is the cursor: the free space's watch covers it until the
        # next hand-out.
        account["edge"] = "cursor"
        account["watched"] = arena["free"] == c1 and any(w.get("kind") == "free" for w in watches)
        if account["watched"]:
            arena["last"] = account
    window_update()


def window_lines():
    """The lines of a replay's window: where the watched function stood at
    the write that held, or every line a fix wrote in that line's place."""
    w = SPEC["window"]
    return {int(line) for line in (w.get("lines") or [w["line"]])}


def window_open():
    return bool(window["bps"]) and not window["broken"] and not window["failed"] and not window["closed"]


def window_decidable():
    """Whether the window's block's edge can be decided now: watched in its
    own padding or at the cursor, and not ended. A null return has no block
    to write past, and a block of no bytes none of its own."""
    account = accounts.get(SPEC["window"]["block"])
    if account is None or account.get("null") or account.get("edge") == "zero":
        return True
    return account["until"] is None and account["watched"] and account["edge"] in ("padding", "cursor")


def window_update():
    """A replay's window lines are stopped at while the watched function
    runs and the window's block has been handed out: until one of them ran
    with the block's edge watched, and again once that edge cannot be
    decided, while the block's round lasts."""
    if not window["bps"]:
        return
    want = window_open() and any(entries.values()) and SPEC["window"]["block"] in accounts and (not window["ran"] or not window_decidable())
    for bp in window["bps"]:
        try:
            if bp.enabled != want:
                bp.enabled = want
        except RuntimeError:
            window["broken"] = True


def window_fail():
    res["window"]["undecidable"] += 1
    res["window"]["frames"] = frames(8)
    window["failed"] = True
    window_update()


def same_file(full, relative):
    return full == relative or full.endswith("/" + relative)


def window_in_progress():
    """Whether a thread inside the watched function stands in one of the
    window's lines now: its innermost frame of the function is at that line
    (the line's own code, or a call made from it). A stack that cannot be
    read to the function is taken to."""
    try:
        me = gdb.selected_thread()
    except (gdb.error, RuntimeError):
        return True
    file, lines = SPEC["window"]["file"], window_lines()
    try:
        for thread in gdb.selected_inferior().threads():
            if not entries.get(thread.ptid[1]):
                continue
            thread.switch()
            frame, depth = gdb.newest_frame(), 0
            while frame is not None:
                if own_name(frame.name()) == SPEC["at"]:
                    sal = frame.find_sal()
                    if sal.symtab is not None and same_file(sal.symtab.fullname(), file) and int(sal.line or 0) in lines:
                        return True
                    break
                depth += 1
                if depth >= MAX_WALK:
                    return True
                frame = frame.older()
        return False
    except (gdb.error, RuntimeError):
        return True
    finally:
        try:
            me.switch()
        except (gdb.error, RuntimeError):
            pass


def round_over(site):
    """A followed allocation from `site` begins: where a replay's window line
    already ran with the window block's edge watched and that block was
    made at the same site, its round is over, and the line's later runs are
    the next block's."""
    k = (SPEC.get("window") or {}).get("block")
    if window_open() and window["ran"] and k in accounts and site and site == accounts[k].get("site"):
        window["closed"] = True
        window_update()


def on_window():
    """A window line ran, on the selected thread, while the watched function
    runs there: with the window block's edge watched, the block's round has
    reached the line; with it undecidable, a write past the block there
    would not have been seen."""
    lwp = gdb.selected_thread().ptid[1]
    if not window_open() or not thread_inside(lwp):
        return
    if window_decidable():
        window["ran"] = True
        window_update()
    else:
        window_fail()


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


def standing(stack, whole):
    """What a hit can decide: `decides` where a frame of the watched
    function is on its stack and no frame of the allocator's or of the
    release function's comes before it; `aside` where one of theirs comes
    first (their own stores and reads, a header or a free list, are none of
    the function's) or the stack, read whole, holds none of the function's;
    `unread` where the read stopped before the function was found (past the
    frames read, or at a frame the debugger could not read on), which
    decides nothing either way."""
    own = (SPEC.get("allocator"), SPEC.get("release"))
    for frame in stack:
        if frame["function"] == SPEC["at"]:
            return "decides"
        if frame["function"] in own:
            return "aside"
    return "aside" if whole else "unread"


def on_hit(watch):
    now = read(watch["start"], watch["n"])
    changed = [i for i in range(watch["n"]) if now[i] != watch["snap"][i]]
    watch["snap"] = now
    whole = []
    stack = frames(whole=whole, stored=True)
    # With the allocator calls lost before it, and how many blocks had been
    # followed when it came.
    hit = {"address": watch["start"], "length": watch["n"], "changed": changed, "frames": stack, "arm": watch["arm"], "lost": res["lost"], "allocs": res["allocs"]}
    status = standing(stack, bool(whole and whole[0]))
    if status != "decides":
        # Counted apart, and the first few kept, so that it does not end
        # the run.
        hit[status] = True
        res[status] += 1
        if res[status] <= MAX_HITS:
            res["hits"].append(hit)
        return
    if watch.get("kind") == "free":
        base = base_now()
        if base != arena["base"]:
            # The arena's start moved and its cursor did not: another chunk,
            # where these bytes may be no free space.
            hit["claim"] = "chunk"
            res["undecided"] += 1
            if res["undecided"] <= MAX_HITS:
                res["hits"].append(hit)
            if base is not None:
                rechunk(base)
            return
        # Decided at the cursor's next move: what was handed out last below
        # it, and who wrote.
        last = regions[-1] if regions and regions[-1]["end"] == arena["free"] else None
        call = last.get("call", 0) if last else 0
        hit["free"] = {"last": last["kind"] if last else "none", "call": call, "size": accounts[call]["size"] if call in accounts else 0}
        who = writer()
        key = ((who["lwp"], who["function"], who["sp"]) if who else None, watch["start"] + min(changed) if changed else 0, watch["start"] + max(changed) if changed else -1, last and (last["kind"], call))
        for _, _, seen in open_hits:
            if seen == key:
                return
        if len(open_hits) >= MAX_OPEN:
            res["open_dropped"] += 1
            return
        open_hits.append((hit, who, key))
        return
    if watch.get("kind") == "padding":
        hit["padding"] = True
    res["plain"] += 1
    keep_plain(hit)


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
    # Past main: a thread's walk ends at its outermost frame, and the
    # frames of a function inlined into main are left behind there.
    for setting in ("pagination off", "confirm off", "breakpoint pending on", "disable-randomization off", "startup-with-shell off", "print thread-events off", "width 0", "backtrace past-main on"):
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
    if SPEC["mode"] == "block" and SPEC.get("window"):
        # A replay's window: the line where the watched function stood at
        # the write that held, stopped at only while that block's edge
        # cannot be decided.
        res["window"] = {"set": False, "undecidable": 0}
        try:
            for line in sorted(window_lines()):
                bp = gdb.Breakpoint("%s:%d" % (SPEC["window"]["file"], line))
                window["bps"].append(bp)
                bp.enabled = False
        except (gdb.error, RuntimeError) as e:
            window["broken"] = True
            note("the window's line could not be stopped at: %s" % e)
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
                    elif bp is arena["bp"]:
                        on_cursor()
                    elif any(bp is w for w in window["bps"]):
                        on_window()
                    else:
                        for watch in list(watches):
                            if watch["bp"].number == bp.number:
                                on_hit(watch)
                except gdb.error as e:
                    note(e)
            if SPEC["mode"] == "block":
                # What the handlers ended is read before the program runs on.
                window_update()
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
            if watches or arena["bp"] is not None:
                res["cut"] = True
                note("the watch was given up after a resume that failed, and the rest of the run was not watched")
            for watch in list(watches):
                drop(watch)
            if arena["bp"] is not None:
                try:
                    arena["bp"].delete()
                except (gdb.error, RuntimeError):
                    pass
                arena["bp"] = None
                res["cursor_lost"] += 1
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
    # The writes into the free space still open: in a run followed to its
    # end, made into bytes no move of the cursor handed out after them; in
    # one the script stopped following, before a move it never saw could
    # say whose they were. Those of a chunk no followed block showed the
    # cursor to be the arena's for decide nothing.
    if res["cut"] or res["truncated"]:
        hold_open("cut")
    else:
        close_open(None, None, None)
    unproven()
    if res["window"] is not None:
        try:
            res["window"]["set"] = bool(window["bps"]) and not window["broken"] and all(bp.is_valid() and not bp.pending for bp in window["bps"])
        except RuntimeError:
            res["window"]["set"] = False
    with open(OUT, "w") as f:
        f.write(sealed(json.dumps(res)))
    # The status the harness reads the record by: the debugger ended on its
    # own, after writing it.
    gdb.execute("quit %d" % DONE)
