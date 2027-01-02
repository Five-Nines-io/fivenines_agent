"""What a session started, and its end.

The program is a "subreaper" (kernel.py), so whatever a shell started stays
below it in the tree, even a program that went to the background by itself.

But what root has put in another unit of the machine is not the session's any more, nor
what that one starts: a virtual machine (`qm start` asks systemd for a scope), a
container, `systemd-run`. The end of a session is no end for those. The manager of the
session's own account gives units too, to a window of tmux for one: what the session's
programs put there ends with it.
"""

import contextlib
import os
import re
import signal
import time
from collections.abc import Callable, Collection
from typing import Any, Generic, NamedTuple, TypeVar

from fivenines_agent.shell.kernel import signal_one
from fivenines_agent.shell.systems import CGROUPS

STOP_ROUNDS = 20
CATCH_ROUNDS = 200
NO_NUMBER = (
    "the shell got no number of its own in the kernel's audit: this kernel was built "
    "without audit, or this is a container that was started from somebody's login"
)
QUIET_LOOKS = 3
PARENT_ROUNDS = 5
TAKE_MOST = 256  # dead children, each time the loop looks
NO_AUDIT = 0xFFFFFFFF
PTS = 136  # the kernel's number for what is under /dev/pts
T = TypeVar("T")
# What one look found on the way up, by number and start: its session, whether it ends
# with it, and its parent.
Known = dict[tuple[int, bytes], tuple[Any, bool, bytes]]
One = tuple[int, int]  # a process: its number, and when it began
SAYS = "session"  # of an error about a process: which of the sessions it is of
# What /proc says of one that ended. Any other error says nothing of it.
GONE = (FileNotFoundError, ProcessLookupError)
# Systemd's own tree of groups. Where this file is there is one tree (version 2 alone), the
# kernel's row `0::`, and a row of another name is not read. Elsewhere it is the tree of
# that name.
ONE_TREE = CGROUPS[0]
NAMED = re.compile(rb"^[0-9]+:name=systemd:(.*)$", re.MULTILINE)
UNIFIED = re.compile(rb"^0::(.*)$", re.MULTILINE)
LIMITED = re.compile(rb"^[0-9]+:pids:(.*)$", re.MULTILINE)
# The unit of a session, that of a login, where `sudo -i` and `su -` go, and what the
# manager of a user holds: whose it is, is then to be asked. The root of all is no unit:
# with version 1 a dead one is shown there.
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


# What starts a login where PAM does not move it to user.slice: root put nothing there.
LOGINS = re.compile(
    rb"/system\.slice/(?:[^/]+\.slice/)*(?:crond?|atd|sshd?(?:@[^/]*)?)\.service(?:/.*)?"
)


def _place_in(path: str, *trees: re.Pattern[bytes]) -> bytes:
    """In the first of these trees that the kernel names there."""
    with open(path, "rb") as f:
        rows = f.read()
    found = next(filter(None, (tree.search(rows) for tree in trees)), None)
    return found[1] if found else b"/"


def _place_of(pid: int | str) -> bytes:
    if os.path.exists(ONE_TREE):
        return _place_in(f"/proc/{pid}/cgroup", UNIFIED)
    place = _place_in(f"/proc/{pid}/cgroup", NAMED, UNIFIED)
    if place != b"/":
        return place
    # One whose first thread ended is shown at the root of all, and its other threads
    # where it is. They can end while they are asked, and another come.
    for thread in os.listdir(f"/proc/{pid}/task"):
        with contextlib.suppress(*GONE):
            place = _place_in(f"/proc/{pid}/task/{thread}/cgroup", NAMED, UNIFIED)
            if place != b"/":
                return place
    fields = _fields(pid)
    if fields[0] in (b"Z", b"X") and not _is_dead(fields):
        raise OSError(f"the unit of process {pid} cannot be told")
    return b"/"


def own_group() -> str:
    """Where systemd put this program, in the tree that limits how many there may be."""
    tree = UNIFIED if os.path.exists(ONE_TREE) else LIMITED
    return os.fsdecode(_place_in("/proc/self/cgroup", tree))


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


def ends_with_logins(pid: int) -> bool:
    """The same for what an account started in a login that is no session of ours."""
    return LOGINS.fullmatch(_place_of(pid)) is not None or ends_with_sessions(pid)


def _numbers() -> set[int]:
    return {int(name) for name in os.listdir("/proc") if name.isdigit()}


class Seen(NamedTuple):
    """A process, as one read says it."""

    parent: int
    group: int
    began: int
    runs: bool
    stopped: bool = False
    session: int = 0  # the kernel's, of whoever has a terminal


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
            stopped = fields[0] == b"T"
            session = int(fields[3])
            table[pid] = Seen(
                parent, group, began, not _is_dead(fields), stopped, session
            )
        look = set(failed)
        for pid, one in table.items():
            above = table.get(one.parent)
            if one.parent and (above is None or above.began > one.began):
                look |= {pid, one.parent}
        if not look:
            break
    alone = any(one.parent and one.parent not in table for one in table.values())
    return table, not failed, not failed and not alone


def above() -> list[int]:
    """This process, then its parent, and so on. The program of a session is above all
    that was started there, whatever became of the ones between (a subreaper)."""
    table, _, _ = _table()
    line: list[int] = []
    pid = os.getpid()
    while pid:
        if pid not in table or pid in line:
            raise OSError("what started this command cannot be read")
        line.append(pid)
        pid = table[pid].parent
    return line


def _under(table: dict[int, Seen]) -> list[int]:
    """Each one after its parent."""
    under: dict[int, list[int]] = {}
    for pid, one in table.items():
        under.setdefault(one.parent, []).append(pid)
    found = [os.getpid()]
    for above in found:  # it grows meanwhile
        found += under.get(above, [])
    return found[1:]


def _members(table: dict[int, Seen]) -> dict[int, set[One]]:
    """Of each group."""
    found: dict[int, set[One]] = {}
    for pid, one in table.items():
        found.setdefault(one.group, set()).add((pid, one.began))
    return found


class Below(NamedTuple):
    ours: dict[int, Seen]  # dead ones too
    others: dict[int, Seen]  # in another unit, or it cannot be told
    groups: set[int]  # that have no member but ours
    whole: bool  # whether that is all


def _below() -> Below:
    """The processes under this one. What is under one of another unit stays with it,
    wherever a login has put it (`su -`)."""
    table, read, whole = _table()
    ours: dict[int, Seen] = {}
    others: dict[int, Seen] = {}
    dead, away = [], set()
    for pid in _under(table):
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
    found = {pid: table[pid] for pid in _under(table)}
    return {pid: one.began for pid, one in found.items() if one.runs}, whole


def _signal(pid: int, number: int) -> None:
    """For a child of ours: only we take it away, so nobody else has its number. And
    the SIGCONT of one that cannot be asked."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.kill(pid, number)


def _is_there(group: int, seen: Collection[One]) -> bool:
    """Whether this group is the one that these were seen in: its number is given to
    nobody while one is in it. A dead child of ours holds it until we take it away. One
    that is alive nearly always does: it can leave the group, or end when its parent is
    another one, and all of the group with it, between this question and the signal.
    That is some microseconds, in which the number would have to be given again too,
    and the kernel gives nothing to hold a group with. Never our own group."""
    if group == os.getpgrp():
        return False
    with contextlib.suppress(ChildProcessError):  # it is asked, never taken away here
        os.waitid(os.P_PGID, group, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        return True
    failed = None
    for pid, began in seen:
        try:
            fields = _fields(pid)
        except GONE:
            continue
        except OSError as error:
            failed = error
            continue
        if (int(fields[2]), int(fields[19])) == (group, began):
            return True
    if failed:
        raise failed
    return False


def _signal_seen(pid: int, number: int, seen: Collection[One]) -> bool:
    """To this process, or to a group (`-pid`), when it is still what was seen: the
    number of one that ended can be a stranger's by now. True: it refuses, or cannot be
    asked, and it can be there still."""

    def is_one(pid: int) -> bool:
        return (pid, int(_fields(pid)[19])) in seen

    try:
        if pid > 0:
            signal_one(pid, number, is_one, traces=False)
        elif _is_there(-pid, seen):
            os.kill(pid, number)
    except GONE:
        pass
    except OSError:
        return True
    return False


def has_ended(pid: int) -> bool:
    """Whether this child of ours ended; it is taken away then."""
    try:
        return os.waitpid(pid, os.WNOHANG)[0] == pid
    except ChildProcessError:
        return True


def take_away_others(shell: int = 0) -> bool:
    """The dead children, but not this one, whose end is asked for by itself: what a
    program in the terminal left behind becomes ours, and a dead one holds its number
    until then.

    True: there may be more. A program can make them as fast as they are taken away,
    and the caller has limits to look at.
    """
    look = os.WEXITED | os.WNOHANG | os.WNOWAIT
    for _ in range(TAKE_MOST):
        try:
            dead = os.waitid(os.P_ALL, 0, look)
        except ChildProcessError:
            return False  # there is no child at all
        if not dead or dead.si_pid == shell:
            return False
        os.waitpid(dead.si_pid, 0)
    return True


def is_stopped(one: One) -> bool:
    """No for one that ended, or that cannot be read."""
    try:
        fields = _fields(one[0])
    except OSError:
        return False
    return fields[0] == b"T" and int(fields[19]) == one[1]


def whom_to_wake(pids: Collection[int]) -> dict[int, set[One]]:
    """Whom to wake (SIGCONT) when these were stopped (Ctrl-Z): their whole group, and
    whoever is above them: a sudo that gave them a terminal of its own stops too, and
    then nothing carries their output. No other job that the person stopped, and nobody
    of another unit. Each number with those that were seen with it."""
    ours, _, groups, _ = _below()
    members = _members(ours)
    found: dict[int, set[One]] = {}
    for pid in pids:
        while one := ours.get(pid):
            if one.stopped and one.group in groups:
                found[-one.group] = members[one.group]
            elif one.stopped:
                found[pid] = {(pid, one.began)}
            pid = one.parent
    return found


def terminals_of(those: Collection[One]) -> set[int]:
    """The numbers, under /dev/pts, of the terminals where somebody above them says who
    is in front. Not that of the first one of a session, as dpkg is under apt: there is
    nobody above it there, and it asks its questions on it. One that cannot be read has
    none, nor has one that sees another /dev/pts than we do, in a chroot for one: the
    same number is another terminal here."""
    found, ours = set(), os.stat("/dev/pts").st_dev
    for pid, began in those:
        try:
            if os.stat(f"/proc/{pid}/root/dev/pts").st_dev != ours:
                continue
            fields = _fields(pid)
        except OSError:
            continue
        session, device = int(fields[3]), int(fields[4])
        if int(fields[19]) != began or session == pid:
            continue
        if os.major(device) == PTS:
            found.add(os.minor(device))
    return found


def wake(found: dict[int, set[One]]) -> None:
    for pid, seen in found.items():
        if _signal_seen(pid, signal.SIGCONT, seen):
            _signal(pid, signal.SIGCONT)  # the smaller harm, as in `end_all`


def hang_up() -> None:
    """What the kernel does for the programs of a terminal, for all that `end_all` would
    end, whatever their terminal is. Each one that is seen gets it once, but not one
    that is another unit's by now: the look can take long. Nor one that has something
    of another unit below it: a sudo that waits for its command hands the signal on."""
    ours, others, _, _ = _below()
    hands_on: set[int] = set()
    for one in others.values():
        pid = one.parent
        while pid in ours and pid not in hands_on:
            hands_on.add(pid)
            pid = ours[pid].parent
    for pid, one in ours.items():
        with contextlib.suppress(OSError):  # it ended, or cannot be asked
            if one.runs and pid not in hands_on and ends_with_sessions(pid):
                _signal_seen(pid, signal.SIGHUP, {(pid, one.began)})
                _signal_seen(pid, signal.SIGCONT, {(pid, one.began)})


def is_left() -> bool:
    """Whether anybody may be. One look, and no signal."""
    found = _below()
    return bool(found.ours) or not found.whole


def _take_away(pids: Collection[int]) -> None:
    """Those of them that are dead children of ours."""
    for pid in pids:
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass  # another one's


def _children(pid: int) -> list[int]:
    with open(f"/proc/{pid}/task/{pid}/children", "rb") as f:
        return [int(child) for child in f.read().split()]


def _hands_on(pid: int, clear: set[int]) -> list[int]:
    """This one and those below it, down to what is another unit's, or to what cannot be
    asked: each one after its parent. None when nothing there is another unit's. A sudo
    with a terminal of its own is two programs, and the second ends the command when it
    sees the first one gone.

    `clear`: those that hold nothing of the kind, for the time of one look. Each is
    asked once then: a person can start thousands, each below the one before."""
    if pid in clear:
        return []
    look, above = [pid], {pid: 0}
    found = {0}
    for one in look:  # it grows meanwhile
        holds = False
        try:
            for child in _children(one):
                if not _is_ours(child):
                    holds = True
                elif child not in above and child not in clear:
                    above[child] = one
                    look.append(child)
        except GONE:
            pass
        except OSError:
            holds = True
        while holds and one not in found:
            found.add(one)
            one = above[one]
    clear.update(one for one in look if one not in found)
    return [one for one in look if one in found]


def _is_ours(pid: int) -> bool:
    """One that ended is nobody's, and does not count."""
    try:
        return ends_with_sessions(pid)
    except GONE:
        return True


def _catch() -> None:
    """Kills our own children, again and again, faster than a look at every process.

    One that starts another and ends, each time in a group of its own, is gone when
    it is found in the whole table. But the one that it started is our child at that
    moment, and the kernel lists those alone in some microseconds. One that holds
    something of another unit is left to `end_all`, which stops all before it kills."""
    me = os.getpid()
    try:
        fd = os.open(f"/proc/self/task/{me}/children", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return  # a kernel without this list: `end_all` looks at all of them
    keep: set[int] = set()
    clear: set[int] = set()
    try:
        for _ in range(CATCH_ROUNDS):
            ours = {int(pid) for pid in os.pread(fd, 65_536, 0).split()[:TAKE_MOST]}
            for pid in ours - keep:
                try:
                    if not ends_with_sessions(pid) or _hands_on(pid, clear):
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


def gives_a_number() -> bool:
    """Whether a shell that systemd starts would have a number of its own in the
    audit. The first process says so for all that it starts: when it has none yet,
    whoever asks for one gets it, and without audit there is no such file. When it has
    one, a process of ours tries to get another. Not before: root's own login has one,
    and a machine can forbid to change that without any harm to the shell."""
    try:
        if _session_of(1) == NO_AUDIT:
            return True
    except GONE:
        return False
    pid = os.fork()
    if pid == 0:
        try:
            before = audit_session("self")
            with open("/proc/self/loginuid", "w") as f:
                f.write(str(os.getuid()))
            if audit_session("self") not in (None, before):
                os._exit(0)
        finally:
            os._exit(1)
    return os.waitpid(pid, 0)[1] == 0


def _status(pid: int, *names: bytes) -> list[int]:
    """The numbers of these lines. One that ended raises an error of `GONE`."""
    with open(f"/proc/{pid}/status", "rb") as f:
        rows = [line.split() for line in f if line.startswith(names)]
    return [int(number) for row in rows for number in row[1:]]


def accounts_of(pid: int) -> list[int]:
    """The four numbers of its account: who started it, whom it acts as, the one kept
    aside, and the one for files."""
    return _status(pid, b"Uid:")


def login_of(pid: int) -> int | None:
    """The account that the kernel's audit names for all that a login, cron or a user's
    services started, whatever number it has since: only root changes it. None: there is
    none, as for what systemd starts for the machine."""
    try:
        with open(f"/proc/{pid}/loginuid") as f:
            number = int(f.read())
    except GONE:  # or it ended, and the next question says so
        return None
    return None if number == NO_AUDIT else number


def numbers_in_use() -> set[int]:
    """Every number of an account or of a group that a process has, as this machine
    sees it: a container that maps none shows its own."""
    found: set[int] = set()
    for pid in _numbers():
        with contextlib.suppress(*GONE):
            found.update(_status(pid, b"Uid:", b"Gid:", b"Groups:"))
    return found


def one_of(is_one: Callable[[int], bool]) -> int | None:
    """One that runs, for root to look at."""
    for pid in sorted(_numbers() - {os.getpid()}):
        with contextlib.suppress(*GONE):
            if is_one(pid) and started_at(pid) is not None:
                return pid
    return None


def killed_session(pid: int, known: Known, numbers: Collection[int]) -> int | None:
    """Which of these sessions it is of, by their numbers in the audit: their program
    was killed, and nothing is below it any more. What is under one of another unit
    stays with it here too, for as long as that one runs: once it ended, nothing says
    who started whom."""
    number = _session_of(pid)
    if number not in numbers:
        return None
    try:
        return number if _ends_with_its_own(pid, number, known) else None
    except OSError as error:
        setattr(error, SAYS, number)
        raise


def _ends_with_its_own(pid: int, number: int, known: Known) -> bool:
    if not ends_with_sessions(pid):
        return False
    way: dict[tuple[int, bytes], bytes] = {}
    ends = True
    try:
        while (one := (pid, (said := _fields(pid))[19])) not in known:
            way[one] = said[1]
            if _session_of(pid := int(said[1])) != number:
                break
            if not ends_with_sessions(pid):
                ends = False
                break
        else:
            ends = known[one][1]
    except GONE:
        pass
    known.update({one: (number, ends, parent) for one, parent in way.items()})
    return ends


def of_killed(
    numbers: Collection[int],
) -> tuple[dict[int, tuple[int, int]], bool]:
    """Every process that runs and has the number of one of these sessions in the audit,
    in whatever unit: which one, and when it began. And whether that is all.

    To know who is at work, as `below` does while the program runs, never whom to end:
    `killed_session` says that."""
    found: dict[int, tuple[int, int]] = {}
    whole = True
    try:
        there = _numbers()
    except OSError:
        return found, False
    for pid in there:
        try:
            one = _session_of(pid)
            if one in numbers and (began := started_at(pid)) is not None:
                found[pid] = one, began
        except GONE:
            pass  # it ended
        except OSError:
            whole = False
    return found, whole


def _moved(known: Known) -> set[Any]:
    """The sessions of which something was left to another unit's program, and may be
    nobody's now. When one on the way up ends, those that it started have another
    parent at once, and those are here too: so one that is gone itself says nothing.
    What such a one started after the list was made, and left, is in no list: a look
    is a moment, which is why more than one has to find nothing."""
    moved = set()
    for (pid, start), (session, ends, parent) in known.items():
        try:
            if (
                not ends
                and session not in moved
                and (said := _fields(pid))[19] == start
            ):
                if said[1] != parent:
                    moved.add(session)
        except GONE:
            pass
        except OSError:
            moved.add(session)
    return moved


class Ending(Generic[T]):
    """Those that are not below us, of each one that `whose` names, look after look
    until nothing of it is left. One look at the processes is for all of them: what is
    known of one counts for that one alone, and a process that could not be asked
    counts for all.

    `whose` raises an OSError for one that it cannot ask, which says in `SAYS` whose it
    is when that is known: then it counts for that one alone. One that only starts another
    and ends, again and again, has often ended when it is asked, but the kernel lists
    one of such a chain each time. So a look counts only when all that are new since
    the look before could be asked: those are few, and asked at once. More than one
    look, because the numbers start again from 1 one day. A dead one is not left: only
    its parent, who may be anybody, can take it away.

    There is no clock here: a look goes to the end of the list."""

    def __init__(self, whose: Callable[[int, Known, Collection[T]], T | None]) -> None:
        self._whose = whose
        self._quiet: dict[T, int] = {}  # looks in a row that found nothing of it
        self._others: set[int] = set()
        self._told: set[tuple[int, int]] = set()
        self._waited = 0
        self._clear: set[int] = set()  # of this look, for `_hands_on`
        self.many: dict[T, int] = {}  # how many were told
        self.still = False  # whatever is left was told, and nothing of it ends

    def _tell(self, one: T, pid: int, start: int) -> None:
        """With each below it that would hand the signal on to another unit's command:
        these are stopped first, and nobody stays stopped."""

        def is_one(pid: int) -> bool:
            """Asked again, and nothing of this look is believed."""
            return self._whose(pid, {}, self._quiet) == one

        self.still = False
        line = [(pid, start)]
        for other in _hands_on(pid, self._clear)[1:]:
            if (began := started_at(other)) is not None:
                line.append((other, began))
        left: set[One] = set()
        refused = None
        try:
            for other, began in line if len(line) > 1 else []:
                left.add((other, began))  # before: a Ctrl-C can come right after it
                try:
                    stopped = signal_one(other, signal.SIGSTOP, is_one, False)
                except OSError:
                    left.discard((other, began))
                    raise
                if not stopped:
                    left.discard((other, began))
            for other, began in reversed(line):  # as `end_all`, and why
                try:
                    if signal_one(other, signal.SIGKILL, is_one):
                        left.discard((other, began))
                        self._told.add((other, began))
                        self.many[one] += 1
                except OSError as error:  # the others end all the same
                    refused = error
        finally:
            for other, began in left:  # it is another unit's by now, or refuses
                if _signal_seen(other, signal.SIGCONT, {(other, began)}):
                    _signal(other, signal.SIGCONT)  # as `end_all`
        if refused:
            raise refused

    def look(self, each: Collection[T]) -> set[T]:
        """Those of `each` of which nothing is left, for sure.

        SIGNAL AT ONCE IS A RULE: whoever is found is told before the next one is
        asked, never after the whole list. A chain of programs that start one another
        and end is only there for a moment: told at once, five of five were ended,
        told after the look one of four.

        One exception, for two looks in a row at most: when a place is nearly free,
        what is found of the others waits, since to hold one and signal it can take
        long, and they can be very many."""
        if set(each) - self._quiet.keys():
            self._others.clear()  # one of a session that was open until now
        quiet = self._quiet = {one: self._quiet.get(one, 0) for one in each}
        self.many = {one: self.many.get(one, 0) for one in quiet}
        near = {one for one, looks in quiet.items() if 0 < looks < QUIET_LOOKS}
        if self._waited == QUIET_LOOKS - 1:
            near.clear()
        self.still, waits = True, False
        self._clear.clear()
        counts, runs = True, set()
        known: Known = {}
        try:
            there = _numbers() - {os.getpid()}  # never this program itself
        except OSError:
            there, counts = set(), False  # that was no look
        self._others &= there
        self._told = {one for one in self._told if one[0] in there}
        # The new ones first, and of those the one that started the others.
        for pid in sorted(there, key=lambda pid: (pid in self._others, pid)):
            new, one = pid not in self._others, None
            try:
                one = self._whose(pid, known, quiet)
                if one is None:
                    self._others.add(pid)
                    continue
                start = started_at(pid)
                if new or start is not None:
                    runs.add(one)  # what it started can be newer than this look
                if start is None:
                    self._others.add(pid)
                    self.still &= not new
                elif (pid, start) in self._told:
                    pass  # the kernel still holds it
                elif near - {one}:
                    waits = True
                else:
                    self._tell(one, pid, start)
            except OSError as error:
                gone = isinstance(error, GONE)
                if one is None and (new or not gone):
                    one = getattr(error, SAYS, None)
                    counts &= one is not None  # the others are looked at all the same
                    self.still &= not gone
                if one is not None:
                    runs.add(one)
        if counts and quiet.keys() - runs:
            if moved := _moved(known):
                runs |= moved
                self.still = False
        for one in quiet:
            quiet[one] = quiet[one] + 1 if counts and one not in runs else 0
        self._waited = self._waited + 1 if waits else 0
        near = {one for one, looks in quiet.items() if 0 < looks < QUIET_LOOKS}
        self.still &= counts and not waits and not near
        return {one for one, looks in quiet.items() if looks >= QUIET_LOOKS}


def end_those(is_one: Callable[[int], bool], limit: float) -> bool:
    """For a command that waits: whether nothing is left of those that are not below us.
    The first look goes to the end of the list, however little time there is."""
    ending = Ending(lambda pid, known, each: True if is_one(pid) else None)
    until = time.monotonic() + limit
    while not ending.look({True}):
        if time.monotonic() >= until:
            return False
        time.sleep(0.01)
    return True


def _last_first(ours: dict[int, Seen], groups: Collection[int]) -> list[int]:
    """In which turn to kill them, now that they are stopped.

    When one ends, the kernel hangs up each group that it leaves alone with a stopped
    program in it, whoever else is there: the command of a sudo is in the group of that
    sudo, and can be another unit's. What ties a group to a terminal is a member whose
    parent is of another group of the same session, a job of a shell. So each one goes
    after those that are below it, and the one that ties a group after the rest of that
    group, but for the `groups` that are all ours."""
    first: dict[int, list[int]] = {}  # of each one: whom it goes after
    rest: dict[int, list[int]] = {}  # of each group
    ties = set()
    for pid, one in ours.items():
        above = ours.get(one.parent)
        if above:
            first.setdefault(one.parent, []).append(pid)
        if one.group in groups:
            continue
        if above and above.group != one.group and above.session == one.session:
            ties.add(pid)
        else:
            rest.setdefault(one.group, []).append(pid)
    turns: dict[int, None] = {}
    begun = set()
    for look in ours:
        wait = [look]
        while wait:  # a tree can be deeper than Python goes
            pid = wait[-1]
            if pid in begun:
                turns.setdefault(wait.pop())
                continue
            begun.add(pid)
            wait += [one for one in first.get(pid, ()) if one not in begun]
            if pid in ties:
                others = rest.pop(ours[pid].group, ())
                wait += [one for one in others if one not in begun]
    return [*turns]


def end_all() -> int:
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

    A number is that of the process that was seen, or it gets no signal: one that ended
    can have been taken away by its parent since the look, and its number given to
    somebody else.

    It waits for nothing, so the caller comes back until nothing is left.
    """
    _catch()
    told: set[One] = set()  # a group is its number, with a minus, and 0
    members: dict[int, set[One]] = {}
    below: dict[int, Seen] = {}

    def tell(one: One, number: int) -> bool:
        return _signal_seen(one[0], number, members[-one[0]] if one[0] < 0 else {one})

    first = 0
    for _ in range(STOP_ROUNDS):
        # Before the look, never between it and the signals: a dead child of ours holds
        # its number until then.
        _take_away(below)
        below, others, groups, whole = _below()
        first = first or len(below)
        for table in (below, others):
            for group, those in _members(table).items():
                members.setdefault(group, set()).update(those)
        found = {(pid, one.began) for pid, one in below.items()}
        found |= {(-group, 0) for group in groups}
        if found <= told:
            break
        for one in sorted(found - told):  # the groups first: that is many at once
            tell(one, signal.SIGSTOP)
        told |= found
    turns = {pid: turn for turn, pid in enumerate(_last_first(below, groups))}
    ends = sorted(found, key=lambda one: turns.get(one[0], len(turns)))
    refuse = {one for one in ends if tell(one, signal.SIGKILL)}
    for one in told - found | refuse:
        if tell(one, signal.SIGCONT):
            # It is not known whose it is now. The smaller harm: a stranger that somebody
            # had stopped goes on, or else one that we have stopped never would.
            _signal(one[0], signal.SIGCONT)
    _take_away(below)
    return first or (0 if whole else 1)
