"""The places: one file for each session there may be, locked by the one that
has it. It is how `remove` finds a session that is still being opened.

`remove` can be one version older or newer than a session, so this cannot
change: the directory, a number as a name, the lock (flock), and `pid`, `key`,
`user`, `audit`, one a line, a line that is not known being ignored. A place
whose lock is free is no session's any more (we say that it was killed, also of one
that ended by itself and left something). When it says a number of the audit
then, something of that session may still run: the place stays taken until the
cleaner (`cleaner.py`), which alone empties it, finds nothing of it any more. It
says `late` there when it is at that for long, or cannot begin.

The cleaner also reads there whether a package manager may finish first. `wait yes`
is the first line, and `not` is written over `yes` before anybody of the session is
killed because of its end, whoever does it. Nothing writes `yes` again. `waits`
says since when it is waited for, on the clock of one boot: a second program goes on
from there. `births` says what a group of the machine might have before the cleaner let
nothing more start there: the last line of a group counts, and it gets that back before
the place is empty.
"""

import contextlib
import errno
import fcntl
import os
import re
import stat
import time
from collections.abc import Callable, Iterator
from typing import NamedTuple

from fivenines_agent.shell.files import Unusable, open_directory

WAIT_TRIES, WAIT_EACH = 100, 0.01
MAY_WAIT, NO_WAIT = b"wait yes\n", b"wait not\n"
PLAIN = 0o600  # the mode of a place. Any other one says `wait not` too.
# A line without its end was not written whole: its number can be another's.
AUDIT = re.compile(rb"^audit ([0-9]{1,10})\n", re.MULTILINE)
OF_KEY = re.compile(rb"^key ([\w-]{43})\n", re.MULTILINE)
LATE = re.compile(rb"^late 1\n", re.MULTILINE)
WAITS = re.compile(rb"^waits (\S{1,64}) ([0-9]{1,12}\.[0-9]{2})\n", re.MULTILINE)
BIRTHS = re.compile(rb"^births (\S{1,200}) (max|[0-9]{1,10})\n", re.MULTILINE)
MOST = 65_536  # bytes of a place: a session can have many groups
BOOT = "/proc/sys/kernel/random/boot_id"


def _lock(fd: int, how: int = fcntl.LOCK_EX) -> bool:
    try:
        fcntl.flock(fd, how | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _comes(fd: int, tries: Iterator[int]) -> bool:
    """Whether the lock can be had in the `tries` that are left."""
    while not _lock(fd):
        if next(tries, None) is None:
            return False
        time.sleep(WAIT_EACH)
    return True


def _is_free(fd: int) -> bool:
    """For those that only look: they can be many, and one that takes the place tells
    them from its owner."""
    return _lock(fd, fcntl.LOCK_SH)


class _Stuck(Unusable):
    """This place alone is nobody's: the others can be taken all the same."""


def _empty(fd: int) -> None:
    try:
        os.ftruncate(fd, 0)
    except OSError as error:
        why = f"a session's place cannot be emptied: {error}"
        raise _Stuck(why) from error


def _append(fd: int, said: bytes) -> None:
    """Whole or not at all: what comes behind a half line would be lost with it."""
    size = os.fstat(fd).st_size
    if size + len(said) > MOST:
        raise OSError(errno.EFBIG, "the place says too much already")
    if os.pwrite(fd, said, size) != len(said):
        os.ftruncate(fd, size)
        raise OSError(errno.ENOSPC, "the place could not be written whole")


@contextlib.contextmanager
def _same_time(fd: int) -> Iterator[None]:
    """For what is written after a session began: root reads in the time of the file
    when that was (`abandoned`). Nothing else depends on it: no error of it goes up."""
    found = os.fstat(fd)
    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            os.utime(fd, ns=(found.st_atime_ns, found.st_mtime_ns))


def _audits(said: bytes) -> set[int]:
    return {int(audit) for audit in AUDIT.findall(said)}


def since_boot() -> float:
    """Never the date, which can jump. The time asleep counts."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _this_boot() -> bytes:
    with open(BOOT, "rb") as f:
        return f.read().strip()


def _wait_begins(fd: int, now: float) -> None:
    with _same_time(fd):
        _append(fd, b"waits %b %.2f\n" % (_this_boot(), now))


def _say_no_wait(fd: int, say: Callable[[str], None]) -> None:
    """Over the word, so it needs no room. When that fails, the mode says it."""
    try:
        with _same_time(fd):
            if os.pwrite(fd, NO_WAIT, 0) != len(NO_WAIT):
                raise OSError(errno.EIO, "the word was not written whole")
    except OSError as error:
        say(f"a session's place cannot say that nothing is waited for: {error}")
        try:
            os.fchmod(fd, 0o700)
        except OSError as worse:
            say(f"nor can its mode: {worse}")


class Count(NamedTuple):
    """The places that are taken, those of them that a killed session left, and those
    of these that the cleaner says it is at for long."""

    taken: int
    left: int
    late: int


def _count(taken: dict[int, bytes]) -> Count:
    late = sum(LATE.search(said) is not None for said in taken.values())
    return Count(len(taken), sum(map(bool, taken.values())), late)


class Place:
    def __init__(self, fd: int, say: Callable[[str], None]) -> None:
        self._fd = fd
        self._say = say

    def add(self, **said: str | int) -> None:
        """Lines `name value`, in one write."""
        text = "".join(f"{name} {value}\n" for name, value in said.items())
        _append(self._fd, text.encode("ascii"))

    def wait_begins(self) -> None:
        """For the one that goes on when we are killed. Without it, its time is whole."""
        try:
            _wait_begins(self._fd, since_boot())
        except OSError as error:
            self._say(f"a session's place cannot say when its end began: {error}")

    def no_wait(self) -> None:
        """Before anybody is killed. It never fails: the end does not depend on it."""
        _say_no_wait(self._fd, self._say)

    def leave(self, clean: bool = True) -> None:
        """Not `clean`: something of it still runs, and what the place says stays for
        the cleaner, as after a kill."""
        try:
            if clean:
                _empty(self._fd)
        except _Stuck as stuck:
            self._say(str(stuck))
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
        if _comes(fd, iter(range(WAIT_TRIES))):
            return fd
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
            elif AUDIT.search(said := os.pread(fd, MOST, 0)):
                taken[number] = said
        return taken

    def sessions(self) -> list[dict[str, str]]:
        """What the places say whose session is open."""
        directory = self._directory()
        try:
            said = {}
            for number, fd in self._files(directory):
                if not _is_free(fd):
                    text = os.pread(fd, MOST, 0).decode("ascii", "replace")
                    rows = (line.split(" ", 1) for line in text.splitlines())
                    said[number] = {row[0]: row[1] for row in rows if len(row) == 2}
            return [said[number] for number in sorted(said)]
        finally:
            os.close(directory)

    def abandoned(self) -> list[dict[str, int]]:
        """Those that a session left, for root. `since` is when that session began,
        about."""
        directory = self._directory()
        try:
            said = []
            for number, fd in self._files(directory):
                found = AUDIT.findall(os.pread(fd, MOST, 0)) if _is_free(fd) else []
                if found:
                    since = int(os.fstat(fd).st_mtime)
                    said.append(
                        {"place": number, "since": since, "audit": int(found[-1])}
                    )
            return sorted(said, key=lambda one: one["place"])
        finally:
            os.close(directory)

    def _look(self) -> dict[int, bytes]:
        directory = self._directory()
        try:
            return self._taken(directory)
        finally:
            os.close(directory)

    def count(self) -> Count:
        return _count(self._look())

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

    def free(self, number: int, audits: set[int]) -> bool:
        """Nothing is left of the session with these numbers in the audit: its place is
        free. Not when the place is no longer that one's: it is read again under its
        lock."""

        def frees(fd: int) -> bool:
            said = os.pread(fd, MOST, 0) if _is_free(fd) else b""
            if _audits(said) != audits:
                return False
            os.ftruncate(fd, 0)
            return True

        return self._of(number, frees)

    def may_wait(self, number: int, audits: set[int]) -> str:
        """The key of this killed session when a package manager of it may finish, else
        nothing. A place without the word is one of a program that knew nothing of it.
        """
        key = ""

        def may(fd: int) -> bool:
            nonlocal key
            said = os.pread(fd, MOST, 0) if _is_free(fd) else b""
            plain = stat.S_IMODE(os.fstat(fd).st_mode) == PLAIN
            if plain and said.startswith(MAY_WAIT) and _audits(said) == audits:
                key = found[1].decode("ascii") if (found := OF_KEY.search(said)) else ""
            return True

        self._of(number, may)
        return key

    def waits_since(self, number: int, audits: set[int]) -> float:
        """On the clock of this boot. The first time that is there counts, or a cleaner
        that starts again would give all of it again. Now, when none is there, and that
        is written; a line of another boot or of a time to come is none."""
        now = since = since_boot()

        def says(fd: int) -> bool:
            nonlocal since
            said = os.pread(fd, MOST, 0) if _is_free(fd) else b""
            if _audits(said) != audits:
                return False
            boot = _this_boot()
            times = [float(at) for one, at in WAITS.findall(said) if one == boot]
            since = next((at for at in times if at <= now), now)
            if since == now:
                _wait_begins(fd, now)
            return True

        self._of(number, says)
        return since

    def no_wait(self, number: int, audits: set[int]) -> None:
        """Before anybody of it is killed, as its own program does."""

        def says(fd: int) -> bool:
            said = os.pread(fd, MOST, 0) if _is_free(fd) else b""
            if _audits(said) == audits and said.startswith(MAY_WAIT):
                _say_no_wait(fd, self._say)
            return True

        self._of(number, says)

    def births(self) -> dict[int, dict[str, str]]:
        """What the groups of killed sessions might have, by the place that says it."""
        return {
            number: {
                group.decode("ascii", "replace"): value.decode("ascii")
                for group, value in BIRTHS.findall(said)
            }
            for number, said in self._look().items()
            if said
        }

    def add_births(self, number: int, audits: set[int], group: str, value: str) -> bool:
        """Before the group is touched. Not when the place is no longer that one's."""

        def says(fd: int) -> bool:
            if _audits(os.pread(fd, MOST, 0) if _is_free(fd) else b"") != audits:
                return False
            with _same_time(fd):
                _append(fd, f"births {group} {value}\n".encode("ascii"))
            return True

        return self._of(number, says)

    def say_late(self, number: int) -> None:
        """For those that are told no meanwhile. A cleaner without its turn says it too:
        another one can have freed the place since it was read, and a session taken it.
        So under its lock, which that session waits for or has."""

        def says(fd: int) -> bool:
            said = os.pread(fd, MOST, 0) if _is_free(fd) else b""
            if AUDIT.search(said) and not LATE.search(said):
                with _same_time(fd):
                    _append(fd, b"late 1\n")
            return True

        self._of(number, says)

    def turn(
        self, wait: bool = True, began: Callable[[], None] = lambda: None
    ) -> int | None:
        """One cleaner works, and holds what this returns until it ends. A second one
        waits for it here, and a third has nothing to do, None: the one that waits
        reads the places after it. So it must let go of its own turn to wait before it
        reads anything. `began` is called once
        both locks are open: it then works, or waits, or two others do."""
        directory = self._directory()
        fds = []
        try:
            for name in ("work", "next"):
                flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
                fds.append(os.open(name, flags, 0o600, dir_fd=directory))
            work, after = fds
            began()
            if not _lock(work):
                if not wait or not _lock(after):
                    return None
                fcntl.flock(work, fcntl.LOCK_EX)
            fds.remove(work)
            return work
        finally:
            for fd in (directory, *fds):
                os.close(fd)

    def take(self, most: int, pid: int, key: str) -> Place | Count:
        """A place with the word and these two lines written in it, how many are taken when
        all are, and an error when none of the others can be. A second count could find
        none: its session can end meanwhile. Whoever takes one reads `authorized_keys`
        only after."""
        why: _Stuck | None = None
        directory = self._open()
        tries = iter(range(WAIT_TRIES))  # one time for all of them
        try:
            taken = self._taken(directory)
            if len(taken) >= most:
                return _count(taken)
            for number in range(1, most + 1):
                if number in taken:
                    continue
                try:
                    return self._take(directory, number, pid, key, tries)
                except _Stuck as stuck:
                    self._say(str(stuck))
                    why = stuck
            raise Unusable(f"no free place can be taken: {why}")
        finally:
            os.close(directory)

    def _take(
        self, directory: int, number: int, pid: int, key: str, tries: Iterator[int]
    ) -> Place:
        # Not to append: Linux would then write the word at the end, whatever it is told.
        flags = os.O_WRONLY | os.O_CREAT
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(str(number), flags, 0o600, dir_fd=directory)
        try:
            if not _comes(fd, tries):  # one that looks has it, no session
                raise _Stuck("a session's place stays locked by another process")
            _empty(fd)  # what one left that was killed at its hello
            os.fchmod(fd, PLAIN)
            place = Place(fd, self._say)
            place.add(wait="yes", pid=pid, key=key)
        except BaseException:
            os.close(fd)  # or it stays taken
            raise
        return place
