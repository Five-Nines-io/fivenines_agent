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
from typing import NamedTuple

from fivenines_agent.shell.processes import (
    GONE,
    accounts_of,
    below,
    started_at,
)
from fivenines_agent.shell.settings import Machine

# `1: POSIX  ADVISORY  WRITE 1234 fe:01:131097 0 EOF`. One that still waits for
# its lock has "->" after the number, and counts for nothing.
HELD = re.compile(
    rb"\d+: POSIX +\S+ +WRITE +([0-9]+) ([0-9a-f]+):([0-9a-f]+):([0-9]+) .*"
)
# What Linux 4.1 and later say of a file that a process has open.
LOCKED = re.compile(r"^lock:\s*\d+: POSIX +\S+ +WRITE ", re.MULTILINE)
PAGE = 65_536  # more than the kernel gives at once
SURE = 3  # readings of the table in a row, which count as one
TABLES_MOST = 10
# Seconds. The table can be very long, and the kernel starts again from the first
# lock for each page that it gives. What does not fit was not seen.
TABLE_LIMIT = 0.25  # one reading
LOOK_LIMIT, SURE_LIMIT = 0.5, 2.0  # after that nothing more is begun
TICKS = os.sysconf("SC_CLK_TCK")  # a second, where /proc says when one began

MOUNT = re.compile(rb"^mnt_id:\s*(\d+)$", re.MULTILINE)

Process = tuple[int, int]  # its number, and when it began
Row = tuple[int, int, int]  # who has a lock, and the disk and number of its file
Files = list[tuple[str, os.stat_result]]
# By its number: the lock, and when the table named it (in ticks since the boot). Who
# began before that is the one that was named; who began later has its number since.
Named = dict[int, tuple[str, float]]


class Look(NamedTuple):
    held: dict[Process, str]  # who was seen with a lock, and which
    missed: OSError | None  # there can be another one, whoever was found


def _files(machine: Machine, failed: list[OSError]) -> tuple[Files, str | None]:
    """The files of the locks, and one that there may be and cannot be read."""
    files: Files = []
    unknown = None
    for path in machine.package_locks:
        try:
            files.append((path, os.stat(path)))
        except FileNotFoundError:
            pass  # another kind of system
        except OSError as error:
            failed.append(error)
            unknown = path
    return files, unknown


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


def _is_on(path: str, disk: int) -> bool:
    """Whether the table can mean this file with that disk. On btrfs, `stat` gives the
    number of a part of the disk, and the table the one that the mounts have. An old
    kernel does not say which mount it is: then it can be. The names of the mounts are
    no text: people choose them."""
    try:
        there = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            with open(f"/proc/self/fdinfo/{there}", "rb") as f:
                mount = MOUNT.search(f.read())
        finally:
            os.close(there)
        with open("/proc/self/mountinfo", "rb") as f:
            rows = [line.split(b" ", 3) for line in f]
    except OSError:
        return True
    disks = [row[2] for row in rows if mount and row[0] == mount[1]]
    return not disks or disks[0] == b"%d:%d" % (os.major(disk), os.minor(disk))


def _lock_of(disk: int, number: int, files: Files) -> str | None:
    """Anybody can get a file with a certain number, on a disk of their own."""
    for path, found in files:
        if found.st_ino == number and (found.st_dev == disk or _is_on(path, disk)):
            return path
    return None


def _in_files(
    pid: int, files: Files, until: float, failed: list[OSError]
) -> str | None:
    """Which of these very files it has open and holds the lock of. Of files with
    that name alone: a look at one of a disk that does not answer would never come
    back."""
    for fd in os.listdir(f"/proc/{pid}/fd"):
        if _late(until, failed):
            break
        there = f"/proc/{pid}/fd/{fd}"
        try:
            name = os.path.basename(os.readlink(there))
            for path, wanted in files:
                if os.path.basename(path) != name:
                    continue
                if not os.path.samestat(os.stat(there), wanted):
                    continue
                with open(f"/proc/{pid}/fdinfo/{fd}") as f:
                    text = f.read()
                # Still the same: the number of one that is closed is given again.
                if LOCKED.search(text) and os.path.samestat(os.stat(there), wanted):
                    return path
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


def _is_for(pid: int, machine: Machine, failed: list[OSError]) -> bool:
    """Whether root runs it: nobody else can write to the file of a lock. A program
    that only acts as root, as `su` does while it asks for a password, does not count.
    When that cannot be read, it can be one."""
    try:
        return accounts_of(pid)[:1] == [machine.root]
    except GONE:
        return False  # it ended
    except OSError as error:
        failed.append(error)
        return True


def ticks() -> float:
    """Now, as /proc says when a process began."""
    return time.clock_gettime(time.CLOCK_BOOTTIME) * TICKS


def holders(
    machine: Machine, sure: bool = False, unplaced: Named | None = None
) -> Look:
    """The processes of this session that had one, at any moment of this look. One in
    another unit counts as well: a tmux gives each of its windows a unit, and the end
    takes the terminal away from all that is in it.

    All of it takes time, and they go on meanwhile. So the kernel's table is read
    before anything else, and again at the end. One that is in it counts, even when it
    has let go since: dnf writes its history then. Who it is, is read after the table
    and in one read with whose it is; one that began later is another, with the same
    number. And the last table names nobody that was not looked at. When the number of
    a lock's file cannot be read, each lock of the table can be that one.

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
    rows: dict[Row, float] = {}  # and the time before its last table
    known: dict[int, float] = {}  # who was looked at, and the same
    for tables in range(TABLES_MOST):
        for _ in range(SURE if sure else 1):
            now = ticks()
            rows.update(dict.fromkeys(_in_table(machine, failed), now))
        files, unknown = _files(machine, failed)
        seen = unplaced | {
            pid: (path, then)
            for (pid, disk, number), then in rows.items()
            if (path := _lock_of(disk, number, files) or unknown)
            and (pid not in known or _began_after(pid, known[pid], failed))
        }
        every = sure and not tables and bool(files)
        if not every and not seen:
            break
        ours, whole = below()
        if not whole:
            failed.append(OSError(errno.EIO, "not every process can be read"))
        for pid in seen.keys() - ours.keys():
            if whole:
                known[pid] = now  # not ours, or it ended
                unplaced.pop(pid, None)
            else:
                unplaced[pid] = seen[pid]
        first = ours.keys() & seen.keys()
        for pid in [*first, *(ours.keys() - first if every else ())]:
            if pid not in first and _late(until, failed):
                break
            path, then = seen.get(pid, (None, now))
            unplaced.pop(pid, None)
            if ours[pid] > then:
                path = None  # not the one of the table: the next one says more
            elif path:
                known[pid] = now
            if not path and not every or not _is_for(pid, machine, failed):
                continue
            try:
                path = path or _in_files(pid, files, until, failed)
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
