"""The places: one file for each session there may be, locked by the one that
has it. It is how `remove` finds a session that is still being opened.

`remove` can be one version older or newer than a session, so this cannot
change: the directory, a number as a name, the lock (flock), and `pid`, `key`,
`user`, `audit`, one a line, a line that is not known being ignored. A place
whose lock is free is nobody's, whatever it says. One that says something then
is that of a session that was killed: whoever finds it ends what it left,
before the place is another's.
"""

import fcntl
import os
import re
import time
from collections.abc import Callable

from fivenines_agent.shell.files import Unusable, open_directory

WAIT_TRIES, WAIT_EACH = 100, 0.01
AUDIT = re.compile(rb"^audit ([0-9]{1,10})$", re.MULTILINE)


def _lock(fd: int) -> bool:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


class Place:
    def __init__(self, fd: int) -> None:
        self._fd = fd

    def add(self, **said: str | int) -> None:
        """Lines `name value`, in one write."""
        text = "".join(f"{name} {value}\n" for name, value in said.items())
        os.write(self._fd, text.encode("ascii"))

    def leave(self) -> None:
        os.ftruncate(self._fd, 0)
        os.close(self._fd)


class Places:
    def __init__(
        self,
        run: str,
        top: str = "/",
        owner: int = 0,
        ends: Callable[[int], bool] = lambda audit: True,
    ) -> None:
        """`run` is there already: systemd made it for the socket. `ends` is called
        with the audit's number of each session that was killed, and says whether
        nothing of it is left: its place is not free before."""
        self._ends = ends
        self._path = os.path.join(run, "places")
        above = open_directory(run, top, owner)
        if above is None:
            raise Unusable(f"{run} is not there")
        try:
            os.mkdir("places", 0o700, dir_fd=above)
        except FileExistsError:
            pass
        finally:
            os.close(above)
        self._where = (self._path, top, owner)

    def _open(self) -> int:
        """The directory, locked: two sessions never count at the same time."""
        fd = open_directory(*self._where)
        if fd is None:
            raise Unusable(f"{self._path} is not there any more")
        for _ in range(WAIT_TRIES):
            if _lock(fd):
                return fd
            time.sleep(WAIT_EACH)
        os.close(fd)
        raise Unusable(f"{self._path} stays locked by another process")

    def _held(self, directory: int) -> set[int]:
        """The numbers of those that are taken. The others are empty after it."""
        held = set()
        for name in os.listdir(directory):
            if name.isascii() and name.isdigit():
                flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                fd = os.open(name, flags, dir_fd=directory)
                if not _lock(fd):
                    held.add(int(name))
                elif all(
                    [self._ends(int(n)) for n in AUDIT.findall(os.read(fd, 4096))]
                ):
                    os.ftruncate(fd, 0)
                else:  # it is looked for again the next time
                    held.add(int(name))
                os.close(fd)
        return held

    def sweep(self) -> None:
        self.has_room(0)

    def has_room(self, most: int) -> bool:
        directory = self._open()
        try:
            return len(self._held(directory)) < most
        finally:
            os.close(directory)

    def take(self, most: int, pid: int, key: str) -> Place | None:
        """A place with these two lines written in it, None when all are taken.
        Whoever takes one reads `authorized_keys` only after."""
        directory = self._open()
        try:
            held = self._held(directory)
            if len(held) >= most:
                return None
            number = next(n for n in range(1, most + 1) if n not in held)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            flags |= os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            fd = os.open(str(number), flags, 0o600, dir_fd=directory)
            fcntl.flock(fd, fcntl.LOCK_EX)
            place = Place(fd)
            place.add(pid=pid, key=key)
            return place
        finally:
            os.close(directory)
