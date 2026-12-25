"""The places: one file for each session there may be, locked by the one that
has it. It is how `remove` finds a session that is still being opened.

`remove` can be one version older or newer than a session, so this cannot
change: the directory, a number as a name, the lock (flock), and `pid`, `key`,
`user`, `session`, `audit`, one a line, a line that is not known being ignored. A place
whose lock is free is no session's any more. When it says a number of the audit
then, something of that session may still run: the place stays taken until the
cleaner (`cleaner.py`), which alone empties it, finds nothing of it any more. It
says `late` there when it is at that for long.
"""

import errno
import fcntl
import os
import re
import time
from collections.abc import Callable, Iterator
from typing import NamedTuple

from fivenines_agent.shell.files import Unusable, open_directory

WAIT_TRIES, WAIT_EACH = 100, 0.01
# A line without its end was not written whole: its number can be another's.
AUDIT = re.compile(rb"^audit ([0-9]{1,10})\n", re.MULTILINE)
SESSION = re.compile(rb"^session ([0-9a-f-]{36})\n", re.MULTILINE)
LATE = re.compile(rb"^late 1\n", re.MULTILINE)


def _lock(fd: int, how: int = fcntl.LOCK_EX) -> bool:
    try:
        fcntl.flock(fd, how | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _is_free(fd: int) -> bool:
    """For those that only look: they can be many, and one that takes the place tells
    them from its owner."""
    return _lock(fd, fcntl.LOCK_SH)


def _empty(fd: int, say: Callable[[str], None]) -> bool:
    """One that cannot be emptied stays taken, and costs the others nothing."""
    try:
        os.ftruncate(fd, 0)
    except OSError as error:
        say(f"a session's place cannot be emptied, and stays taken: {error}")
        return False
    return True


def _audits(said: bytes) -> set[int]:
    return {int(audit) for audit in AUDIT.findall(said)}


class Count(NamedTuple):
    """The places that are taken, those of them that a killed session left, and those
    of these that the cleaner says it is at for long."""

    taken: int
    left: int
    late: int


class Place:
    def __init__(self, fd: int, say: Callable[[str], None]) -> None:
        self._fd = fd
        self._say = say

    def add(self, **said: str | int) -> None:
        """Lines `name value`, in one write."""
        text = "".join(f"{name} {value}\n" for name, value in said.items())
        if os.write(self._fd, text.encode("ascii")) != len(text):
            raise OSError(errno.ENOSPC, "the place could not be written whole")

    def leave(self, clean: bool = True) -> None:
        """Not `clean`: something of it still runs, and what the place says stays for
        the cleaner, as after a kill."""
        if clean:
            _empty(self._fd, self._say)
        os.close(self._fd)


class Places:
    def __init__(
        self,
        run: str,
        top: str = "/",
        owner: int = 0,
        say: Callable[[str], None] = lambda text: None,
    ) -> None:
        """`run` is there already: systemd made it for the socket."""
        self._say = say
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

    def _directory(self) -> int:
        fd = open_directory(*self._where)
        if fd is None:
            raise Unusable(f"{self._path} is not there any more")
        return fd

    def _open(self) -> int:
        """The directory, locked: two sessions never count at the same time."""
        fd = self._directory()
        for _ in range(WAIT_TRIES):
            if _lock(fd):
                return fd
            time.sleep(WAIT_EACH)
        os.close(fd)
        raise Unusable(f"{self._path} stays locked by another process")

    def _files(self, directory: int) -> Iterator[tuple[int, int]]:
        """The number of each place, and its file."""
        for name in os.listdir(directory):
            if name.isascii() and name.isdigit():
                flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                fd = os.open(name, flags, dir_fd=directory)
                try:
                    yield int(name), fd
                finally:
                    os.close(fd)

    def _taken(self, directory: int) -> dict[int, bytes]:
        """Each one that is taken, by its number: what it says when a killed session
        left it, and nothing when its session is open."""
        taken = {}
        for number, fd in self._files(directory):
            if not _is_free(fd):
                taken[number] = b""
            elif AUDIT.search(said := os.pread(fd, 4096, 0)):
                taken[number] = said
        return taken

    def _look(self) -> dict[int, bytes]:
        directory = self._directory()
        try:
            return self._taken(directory)
        finally:
            os.close(directory)

    def count(self) -> Count:
        said = self._look().values()
        late = sum(LATE.search(one) is not None for one in said)
        return Count(len(said), sum(map(bool, said)), late)

    def has_room(self, most: int) -> bool:
        return self.count().taken < most

    def left(self) -> dict[int, set[int]]:
        """The places that killed sessions left, and their numbers in the audit."""
        return {number: _audits(said) for number, said in self._look().items() if said}

    def _of(self, number: int, does: Callable[[int], bool]) -> bool:
        """For the cleaner alone: a place that says a number of the audit is nobody
        else's to change, and nobody takes it before it is empty."""
        directory = self._directory()
        try:
            return any(does(fd) for one, fd in self._files(directory) if one == number)
        finally:
            os.close(directory)

    def free(self, number: int, audits: set[int], ends: Callable[[str], None]) -> bool:
        """Nothing is left of the session with these numbers in the audit: `ends` takes
        away what is named after it, and its place is free. Not when the place is no
        longer that one's: it is read again under its lock."""

        def frees(fd: int) -> bool:
            said = os.pread(fd, 4096, 0) if _is_free(fd) else b""
            if _audits(said) != audits:
                return False
            try:
                for session in SESSION.findall(said):
                    ends(session.decode("ascii"))
            finally:
                os.ftruncate(fd, 0)  # last: nobody takes it before
            return True

        return self._of(number, frees)

    def say_late(self, number: int) -> None:
        """For those that are told no meanwhile. A cleaner without its turn says it too:
        another one can have freed the place since it was read, and a session taken it.
        So under its lock, which that session waits for or has."""

        def says(fd: int) -> bool:
            said = os.pread(fd, 4096, 0) if _is_free(fd) else b""
            if AUDIT.search(said) and not LATE.search(said):
                os.pwrite(fd, b"late 1\n", os.fstat(fd).st_size)
            return True

        self._of(number, says)

    def turn(self) -> int | None:
        """One cleaner works, and holds what this returns until it ends. A second one
        waits for it here, and a third has nothing to do, None: the one that waits
        reads the places after it. So it must let go of its own turn to wait before it
        reads anything."""
        directory = self._directory()
        fds = []
        try:
            for name in ("work", "next"):
                flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
                fds.append(os.open(name, flags, 0o600, dir_fd=directory))
            work, after = fds
            if not _lock(work):
                if not _lock(after):
                    return None
                fcntl.flock(work, fcntl.LOCK_EX)
            fds.remove(work)
            return work
        finally:
            for fd in (directory, *fds):
                os.close(fd)

    def take(self, most: int, pid: int, key: str) -> Place | None:
        """A place with these two lines written in it, None when all are taken.
        Whoever takes one reads `authorized_keys` only after."""
        directory = self._open()
        try:
            taken = self._taken(directory)
            if len(taken) >= most:
                return None
            free = (n for n in range(1, most + 1) if n not in taken)
            places = (self._take(directory, n, pid, key) for n in free)
            return next((place for place in places if place), None)
        finally:
            os.close(directory)

    def _take(self, directory: int, number: int, pid: int, key: str) -> Place | None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(str(number), flags, 0o600, dir_fd=directory)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if not _empty(fd, self._say):  # what one left that was killed at its hello
                os.close(fd)
                return None
            place = Place(fd, self._say)
            place.add(pid=pid, key=key)
        except BaseException:
            os.close(fd)  # or it stays taken
            raise
        return place
