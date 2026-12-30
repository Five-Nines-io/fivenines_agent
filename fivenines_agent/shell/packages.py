"""Who holds the package manager's lock.

Ended in the middle of its work, a package manager leaves the machine half
configured. It is told by its lock and never by its name, which the person
chooses. A lock of `fcntl` to write needs the file open to write, and that takes root
for these files. One of `flock` does not, and nobody else counts: dpkg, apt and rpm
take the first kind.
"""

import errno
import os
import re
import time
from collections.abc import Callable
from typing import NamedTuple

from fivenines_agent.shell.machine import SUDO, Machine
from fivenines_agent.shell.processes import (
    GONE,
    accounts_of,
    below,
    started_at,
)

# `1: POSIX  ADVISORY  WRITE 1234 fe:01:131097 0 EOF`. One that still waits for
# its lock has "->" after the number, and counts for nothing.
HELD = re.compile(
    rb"\d+: POSIX +\S+ +WRITE +([0-9]+) ([0-9a-f]+):([0-9a-f]+):([0-9]+) .*"
)
# What Linux 4.1 and later say of a file that a process has open.
LOCKED = re.compile(rb"^lock:\s*" + HELD.pattern + rb"$", re.MULTILINE)
PAGE = 65_536  # more than the kernel gives at once
SURE = 3  # readings of the table in a row, which count as one
TABLES_MOST = 10
# Seconds. The table can be very long, and the kernel starts again from the first
# lock for each page that it gives. What does not fit was not seen.
TABLE_LIMIT = 0.25  # one reading
LOOK_LIMIT, SURE_LIMIT = 0.5, 2.0  # after that nothing more is begun
FILES_LIMIT = 1.0  # but the files, after a first look at very many processes
TICKS = os.sysconf("SC_CLK_TCK")  # a second, where /proc says when one began

MOUNT = re.compile(rb"^mnt_id:\s*(\d+)$", re.MULTILINE)

Process = tuple[int, int]  # its number, and when it began
Row = tuple[int, int, int]  # who has a lock, and the disk and number of its file
# By the disk and number of its file, or by the number alone: the lock, and whether it is
# on this very file for sure.
Lock = tuple[str, bool]
Places = dict[tuple[int | None, int], Lock]
# By its number: the lock, when the table named it (in ticks since the boot), and the
# same. Who began before that is the one that was named; who began later has its number
# since.
Named = dict[int, tuple[str, float, bool]]


# Every process that can be the one: when it began. And whether that is all.
Ours = Callable[[], tuple[dict[int, int], bool]]


class Look(NamedTuple):
    held: dict[Process, str]  # who was seen with a lock, and which
    missed: OSError | None  # there can be another one, whoever was found


def _disk_of(path: str) -> int | None:
    """The one that the mounts say. An old kernel does not say which mount it is. Their
    names are no text: people choose them."""
    try:
        there = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            with open(f"/proc/self/fdinfo/{there}", "rb") as f:
                mount = MOUNT.search(f.read())
        finally:
            os.close(there)
        if not mount:
            return None
        with open("/proc/self/mountinfo", "rb") as f:
            for line in f:
                number, _, disk, _ = line.split(b" ", 3)
                if number == mount[1]:
                    return os.makedev(*map(int, disk.split(b":")))
    except OSError:
        pass
    return None


def _files(machine: Machine, failed: list[OSError]) -> tuple[Places, str | None]:
    """How the kernel can name the files of the locks, and one that there may be and
    cannot be read. The table has the disk of the mount. On btrfs `stat` gives
    another one, that of a part of it, and one that is no device: for those the mounts
    are asked, once for each file, however long the table is. Anybody can get a file
    with a certain number on a disk of their own, and on btrfs in a part of this one."""
    places: Places = {}
    unknown = None
    for path in machine.package_locks:
        try:
            found = os.stat(path)
        except FileNotFoundError:
            continue  # another kind of system
        except OSError as error:
            failed.append(error)
            unknown = path
            continue
        places[found.st_dev, found.st_ino] = path, True
        if not os.major(found.st_dev):
            places.setdefault((_disk_of(path), found.st_ino), (path, False))
    return places, unknown


def _late(until: float, failed: list[OSError]) -> bool:
    late = time.monotonic() >= until
    if late:
        failed.append(OSError(errno.ETIMEDOUT, "there is too much to look at"))
    return late


def _row(found: re.Match[bytes]) -> Row:
    disk = os.makedev(int(found[2], 16), int(found[3], 16))
    return int(found[1]), disk, int(found[4])


def _in_table(machine: Machine, failed: list[OSError]) -> set[Row]:
    """Who has a lock to write, and on what."""
    until, found, rest = time.monotonic() + TABLE_LIMIT, set(), b""
    try:
        with open(machine.locks, "rb", buffering=0) as f:
            while data := f.read(PAGE):
                *lines, rest = (rest + data).split(b"\n")
                rows = map(HELD.fullmatch, lines)
                found |= {_row(row) for row in rows if row}
                if _late(until, failed):
                    break
    except OSError as error:
        failed.append(error)  # the files of each process can still tell
    return found


def _lock_of(places: Places, disk: int, number: int) -> Lock | None:
    return places.get((disk, number)) or places.get((None, number))


def _in_files(
    pid: int, places: Places, until: float, failed: list[OSError]
) -> Lock | None:
    """Which of these very files it has open and holds the lock of. The kernel says
    it as in its table, and asks no disk: one that does not answer would never let a
    `stat` of what the person has open there come back."""
    names = {os.path.basename(path) for path, _ in places.values()}
    for fd in os.listdir(f"/proc/{pid}/fd"):
        if _late(until, failed):
            break
        there = f"/proc/{pid}/fd/{fd}"
        try:
            if os.path.basename(os.readlink(there)) not in names:
                continue
            with open(f"/proc/{pid}/fdinfo/{fd}", "rb") as f:
                rows = map(_row, LOCKED.finditer(f.read()))
            for _, disk, number in rows:
                if lock := _lock_of(places, disk, number):
                    return lock
        except GONE:
            continue  # closed meanwhile
        except OSError as error:
            failed.append(error)
    return None


def _ended(pid: int) -> bool:
    """A dead one has no file any more, and says so in more than one way."""
    try:
        return started_at(pid) is None
    except OSError:
        return False


def _began_after(pid: int, then: float, failed: list[OSError]) -> bool:
    """Whether the number is another one's since."""
    try:
        return (started_at(pid) or 0) > then
    except OSError as error:
        failed.append(error)
        return False


def _is_for(pid: int, certain: bool, machine: Machine, failed: list[OSError]) -> bool:
    """Whether root is one of its accounts: nobody else can write to the file of a
    lock. When it is not `certain` that this is the file, root must run it: `su` acts
    as root while it asks for a password, and has what the person gave it still open.
    When that cannot be read, it can be one."""
    try:
        numbers = accounts_of(pid)
        return machine.root in (numbers if certain else numbers[:1])
    except GONE:
        return False  # it ended
    except OSError as error:
        failed.append(error)
        return True


def may_run(one: Process) -> bool:
    """No only when it is sure."""
    try:
        return started_at(one[0]) == one[1]
    except OSError:
        return True


def repair(path: str) -> str:
    """What to do when the one that held this lock was ended in its work."""
    if "/dpkg/" in path:
        return (
            f"`{SUDO}dpkg --configure -a` finishes what was begun; if `{SUDO}dpkg "
            f"--audit` still says that a package must be reinstalled: `{SUDO}apt install "
            f"--reinstall PACKAGE`, or `{SUDO}dpkg -i` with the same file"
        )
    return (
        "the same command again installs what is missing, but it does not run again the "
        "script of a package that was cut short"
    )


def ticks() -> float:
    """Now, as /proc says when a process began."""
    return time.clock_gettime(time.CLOCK_BOOTTIME) * TICKS


def holders(
    machine: Machine,
    sure: bool = False,
    unplaced: Named | None = None,
    of: Ours | None = None,
) -> Look:
    """The processes of this session that had one, at any moment of this look: they are
    below this program, or `of` says which they are when their own one was killed. One in
    another unit counts as well: a tmux gives each of its windows a unit, and the end
    takes the terminal away from all that is in it.

    All of it takes time, and they go on meanwhile. So the kernel's table is read
    before anything else, and again at the end. One that is in it counts, even when it
    has let go since: dnf writes its history then. Who it is, is read after the table
    and in one read with whose it is; one that began later is another, with the same
    number. And the last table names nobody that was not looked at. When the number of
    a lock's file cannot be read, each lock of the table can be that one. A number that
    is given again while one table is read names the new one: it is waited for.

    The kernel gives its table a page at a time, and one that is held is missing from
    it when another goes away at that moment. To be `sure`, it is read `SURE` times in
    a row, the first time too: one that lets go after that is known by it alone. And
    the files of each process of root are looked at, which misses none.

    The limits of the session and a TERM wait meanwhile, so there is an end to it,
    whatever others do: those in the table come first, and the rest was missed.

    One that the table named while not every process could be read can be of this
    session or not. It is written in `unplaced`, which the caller gives to each look:
    the first one that can tell counts it, even when it has let go since, or drops
    it. It counts for nothing until then, and that look is not whole: it can be of
    another account, and nobody knows for how long it cannot be told."""
    unplaced = {} if unplaced is None else unplaced
    until = time.monotonic() + (SURE_LIMIT if sure else LOOK_LIMIT)
    failed: list[OSError] = []
    held: dict[Process, str] = {}
    rows: dict[Row, float] = {}  # and the time after its last table
    known: dict[int, float] = {}  # who was looked at, and the same
    for tables in range(TABLES_MOST):
        for _ in range(SURE if sure else 1):
            found = _in_table(machine, failed)
            now = ticks()  # one can begin and take a lock while the table is read
            rows.update(dict.fromkeys(found, now))
        places, unknown = _files(machine, failed)
        seen = unplaced | {
            pid: (lock[0], then, lock[1])
            for (pid, disk, number), then in rows.items()
            if (
                lock := _lock_of(places, disk, number) or (unknown and (unknown, False))
            )
            and (pid not in known or _began_after(pid, known[pid], failed))
        }
        every = sure and not tables and bool(places)
        if not every and not seen:
            break
        ours, whole = (of or below)()
        if not whole:
            failed.append(OSError(errno.EIO, "not every process can be read"))
        files_until = max(until, time.monotonic() + FILES_LIMIT)
        for pid in seen.keys() - ours.keys():
            if whole:
                known[pid] = now  # not ours, or it ended
                unplaced.pop(pid, None)
            else:
                unplaced[pid] = seen[pid]
        first = ours.keys() & seen.keys()
        for pid in [*first, *(ours.keys() - first if every else ())]:
            if pid not in first and _late(files_until, failed):
                break
            path, then, certain = seen.get(pid, (None, now, True))
            unplaced.pop(pid, None)
            if ours[pid] > then:
                path = None  # not the one of the table: the next one says more
            elif path:
                known[pid] = now
            if path and not _is_for(pid, certain, machine, failed):
                path = None  # by the table alone
            if not path and (not every or not _is_for(pid, True, machine, failed)):
                continue
            try:
                if not path and (lock := _in_files(pid, places, files_until, failed)):
                    path = lock[0] if _is_for(pid, lock[1], machine, failed) else None
            except GONE:
                continue  # it ended meanwhile
            except OSError as error:
                if not _ended(pid):
                    failed.append(error)
            if path:
                held[pid, ours[pid]] = path
        if _late(until, failed):
            break
    else:
        failed.append(OSError(errno.EAGAIN, "it goes from hand to hand"))
    return Look(held, failed[0] if failed else None)
