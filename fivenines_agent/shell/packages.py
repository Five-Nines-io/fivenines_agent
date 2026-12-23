"""Who holds the package manager's lock.

Ended in the middle of its work, a package manager leaves the machine half
configured. It is told by its lock and never by its name, which the person
chooses: to write to the file of the lock takes root.
"""

import os
import re

from fivenines_agent.shell.processes import below
from fivenines_agent.shell.settings import Machine

# `1: POSIX  ADVISORY  WRITE 1234 fe:01:131097 0 EOF`. One that still waits for
# its lock has "->" after the number, and counts for nothing.
HELD = re.compile(
    r"\d+: (?:POSIX|FLOCK) +\S+ +WRITE +([0-9]+) [0-9a-f]+:[0-9a-f]+:([0-9]+) .*"
)
FLAGS = re.compile(r"flags:\s*([0-7]+)")


def _writes_to(pid: int, wanted: os.stat_result) -> bool:
    """Whether it has this very file open for writing. The table gives a number that
    a file of another disk can have too, and a lock of rpm is open to all who can
    read it."""
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            found = os.stat(f"/proc/{pid}/fd/{fd}")
            if not os.path.samestat(found, wanted):
                continue
            with open(f"/proc/{pid}/fdinfo/{fd}") as f:
                flags = FLAGS.search(f.read())
            # Still the same: the number of one that is closed is given again.
            if not os.path.samestat(os.stat(f"/proc/{pid}/fd/{fd}"), wanted):
                continue
        except OSError:
            continue  # closed meanwhile
        if flags and int(flags[1], 8) & os.O_ACCMODE:
            return True
    return False


def holder(machine: Machine) -> tuple[int, str] | None:
    """The process of this session that holds one, and which. None: nobody."""
    files = []
    for path in machine.package_locks:
        try:
            found = os.stat(path)
        except OSError:
            continue  # another kind of system
        files.append((path, found))
    if not files:
        return None
    with open(machine.locks) as f:
        rows = [row for line in f if (row := HELD.fullmatch(line.rstrip("\n")))]
    held = [
        (int(row[1]), path, found)
        for row in rows
        for path, found in files
        if int(row[2]) == found.st_ino
    ]
    ours = below() if held else ()
    for pid, path, wanted in held:
        try:
            if pid in ours and _writes_to(pid, wanted):
                return pid, path
        except OSError:
            pass  # it ended meanwhile
    return None
