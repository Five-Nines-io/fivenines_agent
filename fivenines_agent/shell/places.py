"""The places: one file for each session there may be, locked by the one that
has it. It is how `remove` finds a session that is still being opened.

`remove` can be one version older or newer than a session, so this cannot
change: the directory, a number as a name, the lock (flock), and `pid`, `key`,
`user`, `audit`, one a line, a line that is not known being ignored. A place
whose lock is free is nobody's, whatever it says. One that says something then
is that of a session that was killed, or that something of still runs: whoever
finds it ends what it left, before the place is another's.
"""

import errno
import fcntl
import os
import re
import time
from collections.abc import Callable, Iterable, Iterator

from fivenines_agent.shell.files import Unusable, open_directory
from fivenines_agent.shell.processes import started_at

WAIT_TRIES, WAIT_EACH = 100, 0.01
# For all that killed sessions left. A person waits for the first; `reap` has the
# second, less than TimeoutStopSec (20 s).
OPEN_LIMIT, REAP_LIMIT = 2.0, 10.0
# A line without its end was not written whole: its number can be another's.
AUDIT = re.compile(rb"^audit ([0-9]{1,10})\n", re.MULTILINE)
PID = re.compile(rb"^pid ([0-9]{1,10})\n", re.MULTILINE)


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


def _is_passing(fd: int) -> bool:
    """Whether nobody has this place, or one that lets go of it soon: one that only
    looks, or one that ends what was left there, since the session's own process is no
    more. A number that was given to a new process reads as a session that is open, and
    so does one that cannot be read: that is the safe side, nobody waits for it."""
    if _is_free(fd):
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    pid = PID.search(os.pread(fd, 4096, 0))
    try:
        return pid is not None and started_at(int(pid[1])) is None
    except OSError:
        return False


class Place:
    def __init__(self, fd: int) -> None:
        self._fd = fd

    def add(self, **said: str | int) -> None:
        """Lines `name value`, in one write."""
        text = "".join(f"{name} {value}\n" for name, value in said.items())
        if os.write(self._fd, text.encode("ascii")) != len(text):
            raise OSError(errno.ENOSPC, "the place could not be written whole")

    def leave(self, clean: bool = True) -> None:
        """Not `clean`: something of it still runs, and what the place says stays for
        the next that looks (`sweep`), as after a kill."""
        if clean:
            os.ftruncate(self._fd, 0)
        os.close(self._fd)


class Places:
    def __init__(
        self,
        run: str,
        top: str = "/",
        owner: int = 0,
        ends: Callable[[set[int], float], Iterable[int]] = lambda audits, limit: audits,
    ) -> None:
        """`run` is there already: systemd made it for the socket. `ends` is called
        with the audit's numbers of the sessions that were killed and the seconds that
        it has, and gives each one of which nothing is left: its place is not free
        before."""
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

    def _held(self, directory: int) -> set[int]:
        """The numbers of those that are taken. The others are empty after it."""
        held = set()
        for number, fd in self._files(directory):
            # One that says a number of the audit was not free after `sweep`.
            if not _is_free(fd) or AUDIT.search(os.read(fd, 4096)):
                held.add(number)
            else:
                os.ftruncate(fd, 0)
        return held

    def _left(self, directory: int) -> Iterator[tuple[int, int, list[bytes]]]:
        """The places that say a number of the audit, and what they say: of sessions
        that are open, and of those that were killed."""
        for number, fd in self._files(directory):
            if numbers := AUDIT.findall(os.pread(fd, 4096, 0)):
                yield number, fd, numbers

    def sweep(self, limit: float) -> None:
        """Ends what is left of the sessions that were killed. It can take seconds:
        each place is kept by its own lock meanwhile, and the directory is free. All
        are ended together, and each is free as soon as nothing of it is left: one that
        cannot be ended never keeps another. For one that another program is at, it
        waits before that: a quarter of the time, or all of it with nothing else to
        do. Then it is left to that program."""
        began = time.monotonic()
        directory = self._directory()
        ours: dict[int, set[int]] = {}
        try:
            while self._lock_killed(directory, ours) and (
                time.monotonic() < began + (limit / 4 if ours else limit)
            ):
                while ours:  # or two that wait would each keep what the other needs
                    os.close(ours.popitem()[0])
                time.sleep(WAIT_EACH)
            audits = set().union(*ours.values())
            limit -= time.monotonic() - began
            for audit in self._ends(audits, limit) if audits else ():
                for fd, numbers in ours.items():
                    if numbers == {audit}:
                        os.ftruncate(fd, 0)
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    numbers.discard(audit)
        finally:
            for fd in (directory, *ours):
                os.close(fd)

    def _lock_killed(self, directory: int, ours: dict[int, set[int]]) -> bool:
        """Those of the sessions that were killed, and what they say, into `ours`.
        Whether another program is at one more."""
        waits = False
        for _, fd, _ in self._left(directory):
            if not _lock(fd):
                waits |= _is_passing(fd)
            elif said := AUDIT.findall(os.pread(fd, 4096, 0)):  # not free since
                ours[os.dup(fd)] = {int(audit) for audit in said}
        return waits

    def has_room(self, most: int) -> bool:
        self.sweep(OPEN_LIMIT)
        directory = self._open()
        try:
            return len(self._held(directory)) < most
        finally:
            os.close(directory)

    def take(self, most: int, pid: int, key: str) -> Place | None:
        """A place with these two lines written in it, None when all are taken.
        Whoever takes one reads `authorized_keys` only after. `has_room` was asked
        before, so the person does not wait a second time."""
        directory = self._open()
        try:
            held = self._held(directory)
            if len(held) >= most:
                return None
            number = next(n for n in range(1, most + 1) if n not in held)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            flags |= os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            fd = os.open(str(number), flags, 0o600, dir_fd=directory)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                place = Place(fd)
                place.add(pid=pid, key=key)
            except BaseException:
                os.close(fd)  # or it stays taken
                raise
            return place
        finally:
            os.close(directory)
