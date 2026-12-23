"""Who holds the package manager's lock.

Ended in the middle of its work, a package manager leaves the machine half
configured. It is told by its lock and never by its name, which the person
chooses: to write to the file of the lock takes root.
"""

import errno
import os
import re
from collections.abc import Iterable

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
    r"\d+: (?:POSIX|FLOCK) +\S+ +WRITE +([0-9]+) [0-9a-f]+:[0-9a-f]+:([0-9]+) .*"
)
FLAGS = re.compile(r"flags:\s*([0-7]+)")
# What Linux 4.1 and later say of a file that a process has open.
LOCKED = re.compile(r"^lock:\s*\d+: (?:POSIX|FLOCK) +\S+ +WRITE ", re.MULTILINE)
SURE = 3
Files = list[tuple[str, os.stat_result]]


def _writes_to(
    pid: int, files: Files, root: int, locked: bool, failed: list[OSError]
) -> str | None:
    """Which of these very files it has open for writing, and `locked`. The table
    gives a number that a file of another disk can have too, and a lock of rpm is open
    to all who can read it. Of root's processes alone: the others can have any number
    of files, and be long to look at. And of files with that name alone: a look at one
    of a disk that does not answer would never come back."""
    if accounts_of(pid)[1:2] != [root]:  # the one it acts as
        return None
    for fd in os.listdir(f"/proc/{pid}/fd"):
        there = f"/proc/{pid}/fd/{fd}"
        try:
            name = os.path.basename(os.readlink(there))
            named = [one for one in files if os.path.basename(one[0]) == name]
            for path, wanted in named:
                if os.path.samestat(os.stat(there), wanted):
                    break
            else:
                continue
            with open(f"/proc/{pid}/fdinfo/{fd}") as f:
                text = f.read()
            # Still the same: the number of one that is closed is given again.
            if not os.path.samestat(os.stat(there), wanted):
                continue
        except GONE:
            continue  # closed meanwhile
        except OSError as error:
            failed.append(error)
            continue
        flags = FLAGS.search(text)
        if flags and int(flags[1], 8) & os.O_ACCMODE:
            if not locked or LOCKED.search(text):
                return path
    return None


def _ended(pid: int) -> bool:
    """A dead one has no file any more, and says so in more than one way."""
    try:
        return started_at(pid) is None
    except OSError:
        return False


def _first(
    pids: Iterable[int], files: Files, root: int, locked: bool, failed: list[OSError]
) -> tuple[int, str] | None:
    for pid in pids:
        try:
            if path := _writes_to(pid, files, root, locked, failed):
                return pid, path
        except GONE:
            pass  # it ended meanwhile
        except OSError as error:
            if not _ended(pid):
                failed.append(error)
    return None


def _below(failed: list[OSError]) -> set[int]:
    pids, whole = below()
    if not whole:
        failed.append(OSError(errno.EIO, "not every process can be read"))
    return pids


def holder(machine: Machine, sure: bool = False) -> tuple[int, str] | None:
    """The process of this session that holds one, and which. None: nobody.

    The kernel gives its table a page at a time, and one that is held is missing from
    it when another goes away at that moment. To be `sure`, the table is read again,
    then the files of each process are looked at, which misses none. An OSError says
    that nobody was found and that not all could be looked at."""
    files: Files = []
    failed: list[OSError] = []
    for path in machine.package_locks:
        try:
            files.append((path, os.stat(path)))
        except FileNotFoundError:
            pass  # another kind of system
        except OSError as error:
            failed.append(error)
    numbers = {found.st_ino for _, found in files}
    for _ in range(SURE if sure else 1):
        if not files:
            break
        held = set()
        try:
            with open(machine.locks) as f:  # a busy machine can have very many
                rows = (HELD.fullmatch(line.rstrip("\n")) for line in f)
                held = {int(row[1]) for row in rows if row and int(row[2]) in numbers}
        except OSError as error:
            failed.append(error)  # the files of each process can still tell
        if held:
            ours = held & _below(failed)
            if found := _first(ours, files, machine.root, False, failed):
                return found
    if files and sure:
        if found := _first(_below(failed), files, machine.root, True, failed):
            return found
    if failed:
        raise failed[0]
    return None
