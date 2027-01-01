"""No more births in the groups of a killed session.

A chain of programs that start one another and end at once is never there any more when
it is told to. So while the cleaner ends a session, nothing may start in the groups that
systemd made for that session alone (`pids.max`). The value from before is written in the
session's place first, and a group is as it was before that place is free.

A group is found by its name, in the file system, at each look: the unit of the shell,
the login of the session's own number, and the ones that logind numbers itself, where
`sudo -i` goes. No program is asked where it is. Any other group is never touched, nor one
of these where somebody else is.
"""

import errno
import os
import re
import time
from collections.abc import Callable, Collection, Iterator

from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.places import Places
from fivenines_agent.shell.processes import GONE, audit_session, started_at

USERS, OWN = "user.slice", r"system.slice/system-fivenines\x2dshell.slice"
USER = re.compile(r"user-[0-9]{1,10}\.slice", re.ASCII)
LOGIN = re.compile(r"session-c[0-9]{1,10}\.scope", re.ASCII)
UNIT = re.compile(r"fivenines-shell@[\w:.-]{1,64}\.service", re.ASCII)
LISTS = 20  # of one group, at one look
AGAIN = 0.1  # no other list after it: the signals wait for this, and come next
STRANGER = -1
NONE = "0"


def _is_ours(group: str) -> bool:
    """Whether it is one of the three kinds: what a place says is asked too."""
    above, _, name = group.rpartition("/")
    if above == OWN:
        return UNIT.fullmatch(name) is not None
    users, _, user = above.partition("/")
    login = LOGIN.fullmatch(name) or re.fullmatch(r"session-[0-9]{1,10}\.scope", name)
    return users == USERS and bool(USER.fullmatch(user) and login)


def _is_gone(error: OSError) -> bool:
    """The kernel says ENODEV of a file that was open when its group went."""
    return isinstance(error, GONE) or error.errno == errno.ENODEV


def limit(path: str, value: str = "") -> str:
    """How many processes may be in a group. With a value, it is written."""
    how = os.O_WRONLY | os.O_TRUNC if value else os.O_RDONLY
    fd = os.open(path, how | os.O_CLOEXEC)
    try:
        if value:
            os.write(fd, value.encode("ascii"))
            return value
        return os.read(fd, 32).decode("ascii").strip()
    finally:
        os.close(fd)


class Births:
    def __init__(
        self, machine: Machine, places: Places, say: Callable[[str], None]
    ) -> None:
        self._top = os.path.dirname(machine.cgroup)
        self._places, self._say = places, say
        self._said: set[tuple[str, str]] = set()

    def _tell(self, group: str, what: str) -> None:
        """Once."""
        if (group, what) not in self._said:
            self._said.add((group, what))
            self._say(f"{os.path.basename(group)}: {what}")

    def _names(self, group: str) -> list[str]:
        try:
            return sorted(os.listdir(os.path.join(self._top, group)))
        except OSError as error:
            if not _is_gone(error):
                self._tell(group, f"nothing is limited there: {error}")
            return []

    def _named(self, audits: Collection[int]) -> Iterator[str]:
        for user in filter(USER.fullmatch, self._names(USERS)):
            for name in self._names(f"{USERS}/{user}"):
                own = name in {f"session-{audit}.scope" for audit in audits}
                if own or LOGIN.fullmatch(name):
                    yield f"{USERS}/{user}/{name}"
        for name in filter(UNIT.fullmatch, self._names(OWN)):
            yield f"{OWN}/{name}"

    def _once(self, group: str, audits: Collection[int]) -> tuple[int | None, bool]:
        """By one list of it and of all that is below it: the number of one of these
        sessions, a stranger, or nobody. And whether somebody ended meanwhile."""
        found, ended = None, False

        def fails(error: OSError) -> None:
            if not _is_gone(error):
                raise error

        for above, _, _ in os.walk(os.path.join(self._top, group), onerror=fails):
            try:
                with open(os.path.join(above, "cgroup.procs"), "rb") as f:
                    pids = f.read().split()
            except OSError as error:
                fails(error)
                continue
            for pid in map(int, pids):
                if not pid:  # one that is in no `/proc` of ours
                    return STRANGER, False
                number = audit_session(pid)
                if number in audits:
                    found = number
                elif number is None and started_at(pid) is None:
                    ended = True
                else:
                    return STRANGER, False
        return found, ended

    def _who(self, group: str, audits: Collection[int]) -> int | None:
        """The number of one of them, when everybody there is of these sessions. None:
        nobody is there, or it cannot be told at this look."""
        until = time.monotonic() + AGAIN
        for _ in range(LISTS):
            try:
                found, ended = self._once(group, audits)
            except OSError as error:
                self._tell(group, f"who is there cannot be read: {error}")
                return STRANGER
            if not ended:
                return found
            if time.monotonic() >= until:
                break
        self._tell(group, "who is there cannot be told, looked at again")
        return None

    def _limit(self, group: str, value: str = "") -> str:
        return limit(os.path.join(self._top, group, "pids.max"), value)

    def _stop(self, group: str, number: int, audits: set[int], known: str) -> str:
        """What it might have before, or nothing when nothing was written."""
        before = self._limit(group)
        if before == NONE:
            return ""
        if before != known and not self._places.add_births(
            number, audits, group, before
        ):
            return ""
        self._limit(group, NONE)
        self._tell(group, "nothing more may start there")
        return before

    def _gives_back(self, group: str, value: str) -> None:
        """Only over what we wrote."""
        try:
            if _is_ours(group) and self._limit(group) == NONE:
                self._limit(group, value)
        except OSError as error:
            if not _is_gone(error):
                raise

    def look(self, ends: dict[int, set[int]]) -> None:
        """Right before what these sessions left is told to end."""
        place_of = {audit: number for number in ends for audit in ends[number]}
        written = self._places.births()
        before = {
            group: value for one in written.values() for group, value in one.items()
        }
        for group in sorted({*before, *self._named(place_of)}):
            try:
                who = self._who(group, place_of)
                if who is not None and who != STRANGER:
                    number = place_of[who]
                    known = written.get(number, {}).get(group, "")
                    if value := self._stop(group, number, ends[number], known):
                        before[group] = value
                        who = self._who(group, place_of)  # one can have come meanwhile
                if who == STRANGER:
                    self._tell(group, "somebody else is there, nothing is limited")
                    if group in before:
                        self._gives_back(group, before[group])
            except OSError as error:
                if not _is_gone(error) or os.path.isdir(os.path.join(self._top, group)):
                    self._tell(group, f"nothing is limited there: {error}")

    def give_back(self, number: int | None = None) -> None:
        """Before this place is free. Of all, when no cleaner is there to do it."""
        for one, groups in self._places.births().items():
            if number in (None, one):
                for group, value in groups.items():
                    self._gives_back(group, value)
