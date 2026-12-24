"""What a session started, and its end.

The program is a "subreaper" (kernel.py), so whatever a shell started stays
below it in the tree, even a program that went to the background by itself.

But what root has put in another unit of the machine is not the session's any more, nor
what that one starts: a virtual machine (`qm start` asks systemd for a scope), a
container, `systemd-run`. The end of a session is no end for those. The manager of the
session's own account gives units too, to a window of tmux for one: what the session's
programs put there ends with it.
"""

import os
import re
import signal
import time
from collections.abc import Callable, Collection, Iterator
from typing import NamedTuple, TypeVar

from fivenines_agent.shell.kernel import signal_one

STOP_ROUNDS = 20
CATCH_ROUNDS = 200
LATE_MOST = 20
QUIET_LOOKS = 3
PARENT_ROUNDS = 5
TAKE_MOST = 256  # dead children, each time the loop looks
NO_AUDIT = 0xFFFFFFFF
T = TypeVar("T")
# What one look found on the way up, by number and start: whose it is, and its parent.
Known = dict[tuple[int, bytes], tuple[int | None, bytes]]
# What /proc says of one that ended. Any other error says nothing of it.
GONE = (FileNotFoundError, ProcessLookupError)
# In systemd's own hierarchy: the one that it names, or on newer machines the only one.
NAMED = re.compile(rb"^[0-9]+:name=systemd:(.*)$", re.MULTILINE)
UNIFIED = re.compile(rb"^0::(.*)$", re.MULTILINE)
# The unit of a session, that of a login, where `sudo -i` and `su -` go, and what the
# manager of a user holds: whose it is, is then to be asked. The root of all is no unit:
# a dead one is shown there, and one whose first thread ended.
OURS = re.compile(
    rb"/((?:[^/]+\.slice/)*fivenines-shell@[^/]+\.service(?:/.*)?"
    rb"|user\.slice/user-[0-9]+\.slice/session-[^/]+\.scope(?:/.*)?"
    rb"|user\.slice/user-([0-9]+)\.slice/user@\2\.service(?:/.*)?)?"
)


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


def _place_of(pid: int | str) -> bytes:
    with open(f"/proc/{pid}/cgroup", "rb") as f:
        rows = f.read()
    found = NAMED.search(rows) or UNIFIED.search(rows)
    return found[1] if found else b"/"


def _login_of(pid: int) -> int:
    """The account that the audit names for every program of a session, under sudo too:
    only root changes it. Without an audit no session is opened."""
    with open(f"/proc/{pid}/loginuid") as f:
        return int(f.read())


def ends_with_sessions(pid: int) -> bool:
    """Whether it is where a session puts what it starts, or where this program is. If
    not, it was put in another unit. An error of `GONE`: it ended."""
    place = _place_of(pid)
    if place == _place_of("self"):
        return True
    found = OURS.fullmatch(place)
    if found and found[2]:
        return int(found[2]) == _login_of(pid)
    return found is not None


def _numbers() -> set[int]:
    return {int(name) for name in os.listdir("/proc") if name.isdigit()}


class Seen(NamedTuple):
    """A process, as one read says it."""

    parent: int
    group: int
    began: int
    runs: bool


def _table() -> tuple[dict[int, Seen], bool, bool]:
    """Every process, whether each one could be read, and whether that is all.

    They are read one after the other, and a parent can end meanwhile: its child has
    another one then, and would not be found below us. So one whose parent is not
    there, or is newer than itself (the number of an ended one is given again), is
    read again, and so is one that could not be read."""
    table: dict[int, Seen] = {}
    try:
        look = _numbers()
    except OSError:
        return {}, False, False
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
    return table, not failed, not failed and not alone


def children() -> set[int]:
    me = os.getpid()
    return {pid for pid, one in _table()[0].items() if one.parent == me}


def _under(table: dict[int, Seen], spare: Collection[int]) -> list[int]:
    """Each one after its parent."""
    under: dict[int, list[int]] = {}
    for pid, one in table.items():
        under.setdefault(one.parent, []).append(pid)
    found = [os.getpid()]
    for above in found:  # it grows meanwhile
        found += [pid for pid in under.get(above, []) if pid not in spare]
    return found[1:]


class Below(NamedTuple):
    ours: dict[int, Seen]  # dead ones too
    others: dict[int, Seen]  # in another unit, or it cannot be told
    groups: set[int]  # that have no member but ours
    whole: bool  # whether that is all


def _below(spare: Collection[int]) -> Below:
    """The processes under this one. `spare` and what is under them are left out. What
    is under one of another unit stays with it, wherever a login has put it (`su -`)."""
    table, read, whole = _table()
    ours: dict[int, Seen] = {}
    others: dict[int, Seen] = {}
    dead, away = [], set()
    for pid in _under(table, spare):
        one = table[pid]
        stays = one.parent in away
        if not one.runs:
            dead.append(pid)
            continue
        try:
            stays = stays or not ends_with_sessions(pid)
            away |= {pid} if stays else set()
        except GONE:
            pass
        except OSError:
            stays, whole = True, False
            away.add(pid)  # what is under it can be of another unit too
        (others if stays else ours)[pid] = one
    for pid in dead:  # only its parent can take it away
        parent = table[pid].parent
        stays = parent != os.getpid() and parent not in ours
        (others if stays else ours)[pid] = table[pid]
    groups = {one.group for one in ours.values()}
    groups -= {one.group for pid, one in table.items() if pid not in ours}
    if not read:
        groups.clear()  # one that could not be read can be in any of them
    # The kernel says 0 or -1 for one that is about to be nothing.
    return Below(ours, others, {group for group in groups if group > 1}, whole)


def below() -> tuple[dict[int, int], bool]:
    """Every process under this one that runs, in whatever unit: its number, and when
    it began. And whether that is all."""
    table, _, whole = _table()
    found = {pid: table[pid] for pid in _under(table, ())}
    return {pid: one.began for pid, one in found.items() if one.runs}, whole


def _signal(pid: int, number: int) -> bool:
    """Whether it refuses: then it is still there at the next look, which says so."""
    try:
        os.kill(pid, number)
    except ProcessLookupError:
        pass
    except PermissionError:
        return True
    return False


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


def _is_another(pid: int, began: int | None) -> bool:
    """Whether the number was given again since. One that cannot be read counts as the
    same. The kernel gives none again while a group has it."""
    try:
        return started_at(pid) not in (None, began)
    except OSError:
        return False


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
    keep = set(spare)
    try:
        for _ in range(CATCH_ROUNDS):
            ours = {int(pid) for pid in os.pread(fd, 65_536, 0).split()[:TAKE_MOST]}
            for pid in ours - keep:
                try:
                    if not ends_with_sessions(pid):
                        keep.add(pid)
                except GONE:
                    pass
                except OSError:
                    keep.add(pid)  # `end_all` asks again
            if not (ours := ours - keep):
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
    in the unit of another login too. None: this kernel gives none."""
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


def end_audit_sessions(
    numbers: set[int], limit: float
) -> Iterator[tuple[int, int, bool]]:
    """For the sessions whose program was killed: nothing is below it any more. What
    is under one of another unit stays with it here too, for as long as that one runs:
    once it ended, nothing says who started whom."""

    def whose(pid: int, known: Known) -> int | None:
        number = _session_of(pid)
        if number not in numbers or not ends_with_sessions(pid):
            return None
        way: dict[tuple[int, bytes], bytes] = {}
        answer: int | None = number
        try:
            while (one := (pid, (said := _fields(pid))[19])) not in known:
                way[one] = said[1]
                if _session_of(pid := int(said[1])) != number:
                    break
                if not ends_with_sessions(pid):
                    answer = None
                    break
            else:
                answer = known[one][0]
        except GONE:
            pass
        known.update({one: (answer, parent) for one, parent in way.items()})
        return answer

    return end_those(whose, numbers, limit)


def _still_there(known: Known) -> bool:
    """Whether what stays with another unit's program still does. When one on the way
    up ends, those that it started have another parent at once, and those are here too:
    so one that is gone itself says nothing."""
    for (pid, start), (answer, parent) in known.items():
        try:
            if answer is None and (said := _fields(pid))[19] == start:
                if said[1] != parent:
                    return False
        except GONE:
            pass
        except OSError:
            return False
    return True


def end_those(
    whose: Callable[[int, Known], T | None], each: Collection[T], limit: float
) -> Iterator[tuple[T, int, bool]]:
    """Those that are not below us, of each one that `whose` names: as soon as nothing
    is left of one, how many were found and True, and at the end False for the others.
    One look at the processes is for all of them: what is known of one counts for that
    one alone, and a process that could not be asked counts for all.

    `whose` raises an OSError for one that it cannot ask. One that only starts another
    and ends, again and again, has often ended when it is asked, but the kernel lists
    one of such a chain each time. So a look counts only when all that are new since
    the look before could be asked: those are few, and asked at once. More than one
    look, because the numbers start again from 1 one day. On a machine where no look
    counts it is not known, and that is said. A dead one is not left: only its parent,
    who may be anybody, can take it away.

    The first look goes to the end of the list however little time there is, or on a
    slow machine the last ones would never be asked. But to hold one and signal it can
    take milliseconds: nobody is told twice, and after a fifth of the time a look tells
    no more than `LATE_MOST` of each, so that it leaves time for those that count."""
    seen: dict[T, set[tuple[int, int]]] = {one: set() for one in each}
    quiet = dict.fromkeys(seen, 0)  # looks in a row that found nothing of it
    signals = dict.fromkeys(seen, 0)
    others: set[int] = set()
    until = time.monotonic() + limit
    looks = 0
    while quiet and (not looks or time.monotonic() < until):
        looks += 1
        share = min(until, time.monotonic() + limit / (QUIET_LOOKS + 2))
        try:
            there = _numbers() - {os.getpid()}  # never this program itself
        except OSError:
            quiet = dict.fromkeys(quiet, 0)  # that was no look
            time.sleep(0.01)
            continue
        counts, runs = True, set()
        known: Known = {}
        others &= there
        for pid in sorted(there, key=others.__contains__):  # the new ones first
            if looks > 1 and time.monotonic() >= until:
                counts = False  # that was not a whole one
                break
            new, one = pid not in others, None
            try:
                one = whose(pid, known)
                if one is None or one not in quiet:
                    others.add(pid)
                    continue
                start = started_at(pid)
                if new or start is not None:
                    runs.add(one)  # what it started can be newer than this look
                if start is None:
                    others.add(pid)
                elif (pid, start) in seen[one]:
                    pass  # it was told: the kernel still holds it
                elif time.monotonic() < share or signals[one] < LATE_MOST:
                    signals[one] += 1
                    # Asked again, and nothing of this look is believed.
                    if signal_one(pid, signal.SIGKILL, lambda p: whose(p, {}) == one):
                        seen[one].add((pid, start))
            except OSError as error:
                if one is not None:
                    runs.add(one)
                elif new or not isinstance(error, GONE):
                    counts = False  # the others are looked at all the same
        if counts and quiet.keys() - runs:
            counts = _still_there(known)
        for one in list(quiet):
            quiet[one] = quiet[one] + 1 if counts and one not in runs else 0
            if quiet[one] == QUIET_LOOKS:
                del quiet[one]
                yield one, len(seen[one]), True
        time.sleep(0.01)
    for one in quiet:
        yield one, len(seen[one]), False


def end_all(spare: Collection[int]) -> int:
    """One round: how many there were, dead ones too. 0: nothing is left, for sure.

    Each one is stopped first, until a look finds no new one: a program that
    starts others faster than they are killed cannot win. With each its group,
    which the kernel signals at once: one that starts another and ends, again
    and again, is never there any more when it is looked at, but its group is.

    The dead count because what they started may not be in the same look. A look
    that finds nobody is sure: only we take a dead one away, so none can go
    unseen while it lasts.

    Whoever was stopped here goes on, once the others are dead: one that left for a
    unit of its own between two looks, one that refuses to be killed, and all of them
    when the last look could not be made. So nobody stays stopped when we leave.

    It waits for nothing, so the caller comes back until nothing is left.
    """
    _catch(spare)
    seen: dict[int, int | None] = {}  # when the one with this number began
    below: dict[int, Seen] = {}
    first = 0
    for _ in range(STOP_ROUNDS):
        # Never one of the last look: until it is taken away, nobody else gets the
        # number of a dead one.
        _take_away(below)
        below, others, groups, whole = _below(spare)
        first = first or len(below)
        found = below.keys() | {-group for group in groups}
        if found <= seen.keys():
            break
        for pid in found - seen.keys():
            _signal(pid, signal.SIGSTOP)
            one = below.get(abs(pid)) or others.get(abs(pid))
            seen[pid] = one.began if one else None
    refuse = {pid for pid in found if _signal(pid, signal.SIGKILL)}
    # Not one that was killed: there can be very many, and each is read again here.
    for pid in seen.keys() - found | refuse:
        if not _is_another(abs(pid), seen[pid]):
            _signal(pid, signal.SIGCONT)
    _take_away(below)
    return first or (0 if whole else 1)
