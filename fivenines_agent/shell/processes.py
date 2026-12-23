"""What a session started, and its end.

The program is a "subreaper" (kernel.py), so whatever a shell started stays
below it in the tree, even a program that went to the background by itself.
"""

import os
import signal
import time
from collections.abc import Callable, Collection
from typing import NamedTuple

from fivenines_agent.shell.kernel import signal_one

STOP_ROUNDS = 20
CATCH_ROUNDS = 200
LATE_MOST = 20
QUIET_LOOKS = 3
PARENT_ROUNDS = 5
TAKE_MOST = 256  # dead children, each time the loop looks
NO_AUDIT = 0xFFFFFFFF
# What /proc says of one that ended. Any other error says nothing of it.
GONE = (FileNotFoundError, ProcessLookupError)


def _fields(pid: int | str) -> list[bytes]:
    """What `/proc/<pid>/stat` says after the name: that one can hold anything, blanks
    and brackets too."""
    with open(f"/proc/{pid}/stat", "rb") as f:
        return f.read().rpartition(b")")[2].split()


def _is_dead(fields: list[bytes]) -> bool:
    """One whose first thread alone ended reads as dead too, and is not."""
    return fields[0] in (b"Z", b"X") and int(fields[17]) <= 1


def started_at(pid: int) -> int | None:
    """In ticks since the boot: with it, a number names one process. None: it ended."""
    try:
        fields = _fields(pid)
    except GONE:
        return None
    return None if _is_dead(fields) else int(fields[19])


def _numbers() -> set[int]:
    return {int(name) for name in os.listdir("/proc") if name.isdigit()}


class Seen(NamedTuple):
    """A process, as one read says it."""

    parent: int
    group: int
    began: int
    runs: bool


def _table() -> tuple[dict[int, Seen], bool]:
    """Every process, and whether that is all.

    They are read one after the other, and a parent can end meanwhile: its child has
    another one then, and would not be found below us. So one whose parent is not
    there, or is newer than itself (the number of an ended one is given again), is
    read again, and so is one that could not be read."""
    table: dict[int, Seen] = {}
    try:
        look = _numbers()
    except OSError:
        return {}, False
    failed: set[int] = set()
    for _ in range(PARENT_ROUNDS):
        for pid in look:
            table.pop(pid, None)
            failed.discard(pid)
            try:
                fields = _fields(pid)
            except GONE:
                continue  # it ended meanwhile
            except OSError:
                failed.add(pid)
                continue
            parent, group, began = int(fields[1]), int(fields[2]), int(fields[19])
            table[pid] = Seen(parent, group, began, not _is_dead(fields))
        look = set(failed)
        for pid, one in table.items():
            above = table.get(one.parent)
            if one.parent and (above is None or above.began > one.began):
                look |= {pid, one.parent}
        if not look:
            break
    alone = any(one.parent and one.parent not in table for one in table.values())
    return table, not failed and not alone


def children() -> set[int]:
    me = os.getpid()
    return {pid for pid, one in _table()[0].items() if one.parent == me}


def _under(table: dict[int, Seen], spare: Collection[int]) -> set[int]:
    under: dict[int, list[int]] = {}
    for pid, one in table.items():
        under.setdefault(one.parent, []).append(pid)
    below: set[int] = set()
    look = [os.getpid()]
    while look:
        more = [pid for pid in under.get(look.pop(), []) if pid not in spare]
        below.update(more)
        look += more
    return below


def _below(spare: Collection[int]) -> tuple[set[int], set[int], bool]:
    """The processes under this one, dead ones too, the groups that have no other
    member, and whether that is all. `spare` and what is under them are left out."""
    table, whole = _table()
    below = _under(table, spare)
    groups = {one.group for pid, one in table.items() if pid in below}
    groups -= {one.group for pid, one in table.items() if pid not in below}
    # The kernel says 0 or -1 for one that is about to be nothing.
    return below, {group for group in groups if group > 1}, whole


def below() -> tuple[dict[int, int], bool]:
    """Every process of this session that runs, but this one: its number, and when it
    began. And whether that is all."""
    table, whole = _table()
    ours = {pid: table[pid] for pid in _under(table, ())}
    return {pid: one.began for pid, one in ours.items() if one.runs}, whole


def _signal(pid: int, number: int) -> None:
    try:
        os.kill(pid, number)
    except ProcessLookupError:
        pass


def has_ended(pid: int) -> bool:
    """Whether this child of ours ended; it is taken away then."""
    try:
        return os.waitpid(pid, os.WNOHANG)[0] == pid
    except ChildProcessError:
        return True


def take_away_others(keep: Collection[int]) -> bool:
    """The dead children that are not in `keep`: what a program in the terminal
    left behind becomes ours, and a dead one holds its number until then.

    True: there may be more. A program can make them as fast as they are taken away,
    and the caller has limits to look at.
    """
    look = os.WEXITED | os.WNOHANG | os.WNOWAIT
    for _ in range(TAKE_MOST):
        try:
            dead = os.waitid(os.P_ALL, 0, look)
        except ChildProcessError:
            return False  # there is no child at all
        if not dead or dead.si_pid in keep:
            return False
        os.waitpid(dead.si_pid, 0)
    return True


def _take_away(pids: Collection[int]) -> None:
    """Those of them that are dead children of ours."""
    for pid in pids:
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass  # another one's


def _catch(spare: Collection[int]) -> None:
    """Kills our own children, again and again, faster than a look at every process.

    One that starts another and ends, each time in a group of its own, is gone when
    it is found in the whole table. But the one that it started is our child at that
    moment, and the kernel lists those alone in some microseconds."""
    me = os.getpid()
    try:
        fd = os.open(f"/proc/self/task/{me}/children", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return  # a kernel without this list: `end_all` looks at all of them
    try:
        for _ in range(CATCH_ROUNDS):
            ours = {int(pid) for pid in os.pread(fd, 65_536, 0).split()[:TAKE_MOST]}
            ours.difference_update(spare)
            if not ours:
                break
            for pid in ours:
                _signal(pid, signal.SIGKILL)
            _take_away(ours)
    finally:
        os.close(fd)


def _session_of(pid: int | str) -> int:
    with open(f"/proc/{pid}/sessionid") as f:
        return int(f.read())


def audit_session(pid: int | str) -> int | None:
    """The number that the kernel's audit gave when the shell took its account. Only
    root changes it, and every program that the shell starts has it, under sudo or
    in another unit too. None: this kernel gives none."""
    try:
        number = _session_of(pid)
    except GONE:
        return None
    return None if number == NO_AUDIT else number


def accounts_of(pid: int) -> list[int]:
    """The four numbers of its account: who started it, whom it acts as, the one kept
    aside, and the one for files. One that ended raises an error of `GONE`."""
    with open(f"/proc/{pid}/status", "rb") as f:
        rows = [line.split() for line in f if line.startswith(b"Uid:")]
    return [int(number) for row in rows for number in row[1:]]


def end_audit_session(number: int, limit: float) -> tuple[int, bool]:
    """For a session whose program was killed: nothing is below it any more."""
    return end_those(lambda pid: _session_of(pid) == number, limit)


def end_those(is_one: Callable[[int], bool], limit: float) -> tuple[int, bool]:
    """Those that are not below us: how many were found, and whether none is left.

    `is_one` raises an OSError for one that it cannot ask. One that only starts another
    and ends, again and again, has often ended when it is asked, but the kernel lists
    one of such a chain each time. So a look counts only when all that are new since
    the look before could be asked: those are few, and asked at once. More than one
    look, because the numbers start again from 1 one day. On a machine where no look
    counts it is not known, and that is said. A dead one is not left: only its parent,
    who may be anybody, can take it away.

    The first look goes to the end of the list however little time there is, or on a
    slow machine the last ones would never be asked. But to hold one and signal it can
    take milliseconds: after the time, no more than `LATE_MOST` of them."""
    seen: set[int] = set()
    others: set[int] = set()
    quiet, until = 0, time.monotonic() + limit
    looks = signals = 0
    while quiet < QUIET_LOOKS and (not looks or time.monotonic() < until):
        looks += 1
        try:
            there = _numbers() - {os.getpid()}  # never this program itself
        except OSError:
            quiet = 0  # that was no look
            time.sleep(0.01)
            continue
        quiet += 1
        others &= there
        for pid in sorted(there, key=others.__contains__):  # the new ones first
            late = time.monotonic() >= until
            if late and (looks > 1 or signals >= LATE_MOST):
                quiet = 0  # that was not a whole one
                break
            new = pid not in others
            try:
                found = is_one(pid)
                ended = found and started_at(pid) is None
                if found and (new or not ended):
                    quiet = 0  # what it started can be newer than this look
                if not found or ended:
                    others.add(pid)
                    continue
                signals += 1
                if signal_one(pid, signal.SIGKILL, is_one):
                    seen.add(pid)
            except GONE:
                quiet = 0 if new else quiet
            except OSError:
                quiet = 0  # the others are looked at all the same
        time.sleep(0.01)
    return len(seen), quiet == QUIET_LOOKS


def end_all(spare: Collection[int]) -> int:
    """One round: how many there were, dead ones too. 0: nothing is left, for sure.

    Each one is stopped first, until a look finds no new one: a program that
    starts others faster than they are killed cannot win. With each its group,
    which the kernel signals at once: one that starts another and ends, again
    and again, is never there any more when it is looked at, but its group is.

    The dead count because what they started may not be in the same look. A look
    that finds nobody is sure: only we take a dead one away, so none can go
    unseen while it lasts.

    It waits for nothing, so the caller comes back until nothing is left.
    """
    _catch(spare)
    seen: set[int] = set()
    below: set[int] = set()
    first = 0
    for _ in range(STOP_ROUNDS):
        # Never one of the last look: until it is taken away, nobody else gets the
        # number of a dead one.
        _take_away(below)
        below, groups, whole = _below(spare)
        first = first or len(below)
        found = below | {-group for group in groups}
        if found <= seen:
            break
        for pid in found - seen:
            _signal(pid, signal.SIGSTOP)
        seen |= found
    for pid in found:
        _signal(pid, signal.SIGKILL)
    _take_away(below)
    return first or (0 if whole else 1)
