"""`fivenines_agent shell reap`: ends what a killed session left, then frees its place.

systemd starts it after each session (`ExecStopPost`, and `OnFailure` when its program
was killed) and when an opening finds such a place (`ask`), in a unit of its own,
fivenines-shell-reap@.service: nobody waits for it, so a program that does not end has
no limit here. It stops when nothing is left, or when something of ours fails for too
long, for systemd to start it again. It loads no cryptography, or a burst of sessions
that end together would load it once for each.

A package manager that is at work in such a session finishes first, as at any other end
of a session, unless its place says that nothing is waited for.
"""

import contextlib
import errno
import functools
import math
import os
import re
import resource
import signal
import sys
import time
from collections.abc import Callable, Collection
from typing import TypeVar

from fivenines_agent.shell import packages, wayback
from fivenines_agent.shell.births import Births
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.kernel import wait_for
from fivenines_agent.shell.machine import Machine, log
from fivenines_agent.shell.places import Places, since_boot
from fivenines_agent.shell.processes import Ending, killed_session, of_killed

SYSTEMCTL = "/bin/systemctl"
PROOFS = "proofs"  # what `proof.py` waits for the end of
INSTANCE = re.compile(r"[\w:-][\w:.-]{0,127}", re.ASCII)
MINUTE, HOUR = 60.0, 3600.0
TRY_EVERY, TRY_MOST = 10.0, 600.0  # when a try fails
FREE_LOOKS = 10  # without a pause
PAUSE = 3.0  # as many times the processor time of the look: a quarter at most
REST, REST_MOST = 0.01, 30.0
WATCH_EVERY = 0.5  # the places alone, during a rest
NOT_STARTED = "no cleaner could be started"
NO_ANSWER = "systemd did not say in time whether it starts a cleaner"
# As the program of a session does (running.py): for a package manager at work, for the
# same when the machine stops, when it cannot be known whether there is one, and for one
# that the kernel holds after a TERM.
FINISH_LIMIT, STOP_FINISH, UNSURE_LIMIT, END_LIMIT = 600.0, 90.0, 10.0, 10.0
WAIT_REST = 1.0  # at most, between two looks at a package manager
# What a machine can run out of for a moment. Any other error at the start is for root.
SHORT = {errno.EMFILE, errno.ENFILE, errno.ENOMEM, errno.ENOSPC}
SOCKETS = -1  # beside the numbers of the places
T = TypeVar("T")


def ask(limit: float) -> str:
    """Asks systemd to start a cleaner: why none may come, or nothing when one does.
    When it says no, `systemctl` itself says why in the log. It is killed when the
    time is over; one that the kernel holds is left (`wait_for`).
    """
    unit = f"fivenines-shell-reap@{os.getpid()}.service"
    command = [SYSTEMCTL, "--no-ask-password", "start", "--no-block", unit]
    try:
        # Python ignores SIGPIPE, and what it starts would too.
        child = os.posix_spawn(
            SYSTEMCTL, command, os.environ, setsigdef=[signal.SIGPIPE]
        )
    except OSError:
        return NOT_STARTED
    answer = wait_for(child, limit)
    return NO_ANSWER if answer is None else NOT_STARTED if answer else ""


def give_back(machine: Machine, places: Places, say: Callable[[str], None]) -> None:
    """For an opening: a cleaner that was killed can have left groups where nothing may
    start, and none may come any more. While one is at work, they are its own."""
    try:
        if any(places.births().values()):
            if (turn := places.turn(wait=False)) is None:
                return
            try:
                Births(machine, places, say).give_back()
            finally:
                os.close(turn)
    except (OSError, Unusable) as error:
        say(f"what a cleaner limited is not given back: {error}")


def _processor() -> float:
    """The seconds of processor that this program had, and those of what it started."""
    both = [
        resource.getrusage(w) for w in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)
    ]
    return sum(one.ru_utime + one.ru_stime for one in both)


class _Tries:
    """What fails for one is its own: root is told, and it is tried again in the next
    turn. The others lose nothing."""

    def __init__(self, say: Callable[[str], None]) -> None:
        self._say = say
        self.since: dict[int, float] = {}  # those that fail

    def make(self, one: int, what: str, does: Callable[[], T]) -> T | None:
        """What `does` returns, None when it fails."""
        try:
            done = does()
        except Exception as error:
            if one not in self.since:
                self.since[one] = time.monotonic()
                why = f"{type(error).__name__}: {error}"
                self._say(f"{what} fails, tried again: {why}")
            return None
        if self.since.pop(one, None) is not None:
            self._say(f"{what} works now")
        return done

    def forget_all_but(self, left: Collection[int]) -> None:
        """A place that failed can have been emptied by somebody else since."""
        for one in self.since.keys() - {SOCKETS, *left}:
            del self.since[one]

    def last_too_long(self, left: Collection[int]) -> bool:
        """Ten minutes, when all that are `left` fail. An hour, when others wait."""
        since = min(self.since.values(), default=math.inf)
        most = TRY_MOST if set(left) <= self.since.keys() else HOUR
        return time.monotonic() - since >= most


class Waits:
    """The killed sessions that wait for a package manager: nobody of these is told to
    end, since what reads its output counts too. Each one waits alone. One that waits no
    more has it written in its place first, and never waits again.

    It holds a lock, or held it at the look before and still runs: dnf lets go of the
    lock before it writes what it did."""

    def __init__(
        self, machine: Machine, places: Places, say: Callable[[str], None]
    ) -> None:
        self._machine, self._places, self._say = machine, places, say
        self._held: dict[packages.Process, tuple[int, str]] = {}  # whose, which lock
        self._unplaced: packages.Named = {}
        # By its numbers in the audit, or the next one in the same place would have it.
        self._since: dict[frozenset[int], float] = {}
        self._unsure: dict[frozenset[int], float] = {}
        self._over: set[frozenset[int]] = set()
        self._missed, self._unread = False, ""
        self.told = 0  # how many TERM came
        self._stop_until = self._leave_at = math.inf

    def stop(self, *_: object) -> None:
        """A TERM: the machine stops, or root wants this one to."""
        self.told += 1
        self._stop_until = min(self._stop_until, since_boot() + STOP_FINISH)

    def must_leave(self, waiting: Collection[int]) -> bool:
        """After a TERM, once nobody waits any more and the rest had its time."""
        if self.told and not waiting:
            self._leave_at = min(self._leave_at, since_boot() + END_LIMIT)
        return since_boot() >= self._leave_at

    def _holders(
        self, asked: dict[int, set[int]]
    ) -> tuple[dict[packages.Process, tuple[int, str]], bool]:
        """Who is at work in which of these places. And whether that is all."""
        place_of = {audit: number for number in asked for audit in asked[number]}
        whose: dict[int, int] = {}

        def of() -> tuple[dict[int, int], bool]:
            found, whole = of_killed(place_of)
            whose.update({pid: place_of[one] for pid, (one, _) in found.items()})
            return {pid: began for pid, (_, began) in found.items()}, whole

        held, missed = packages.holders(self._machine, True, self._unplaced, of)
        if missed and not self._missed:
            self._say(f"the package manager's lock cannot be read: {missed}")
        self._missed = missed is not None
        still = {
            one: said
            for one, said in self._held.items()
            if said[0] in asked and packages.may_run(one)
        }
        found = {one: (whose[one[0]], path) for one, path in held.items()}
        return still | found, missed is None

    def _until(self, number: int, audits: set[int]) -> float:
        """The end of its time, which began with the end of its session: at the first
        look, when its program was killed before that."""
        one = frozenset(audits)
        if one not in self._since:
            now = since_boot()
            try:
                self._since[one] = self._places.waits_since(number, audits)
            except OSError as error:
                self._since[one] = now
                self._say(f"place {number} cannot say since when it waits: {error}")
        return min(self._since[one] + FINISH_LIMIT, self._stop_until)

    def _is_allowed(self, key: str) -> bool:
        """`off`, the uninstaller and `remove` write their file first."""
        try:
            return not self._machine.is_off() and self._machine.has_key(key)
        except (Unusable, OSError) as error:
            if str(error) != self._unread:
                self._unread = str(error)
                self._say(f"whether it may still finish cannot be known: {error}")
            return True

    def look(self, left: dict[int, set[int]]) -> set[int]:
        """The places that wait."""
        there = {frozenset(audits) for audits in left.values()}
        self._over &= there
        self._since = {one: at for one, at in self._since.items() if one in there}
        self._unsure = {one: at for one, at in self._unsure.items() if one in there}
        keys = {
            number: self._places.may_wait(number, audits)
            for number, audits in left.items()
            if frozenset(audits) not in self._over
        }
        asked = {number: left[number] for number, key in keys.items() if key}
        found, whole = self._holders(asked) if asked else ({}, True)
        now, waiting = since_boot(), set()
        for number, audits in asked.items():
            one = frozenset(audits)
            mine = {who: path for who, (of, path) in found.items() if of == number}
            until = self._until(number, audits) if mine else self._stop_until
            if whole or mine:
                self._unsure.pop(one, None)
            else:
                until = min(until, self._unsure.setdefault(one, now) + UNSURE_LIMIT)
            may = now < until and self._is_allowed(keys[number])
            if (mine or not whole) and may:
                waiting.add(number)
                for (pid, _), path in mine.items() - self._known(number):
                    self._say(f"process {pid} holds {path}: it may finish")
                continue
            for (pid, _), path in mine.items():
                repair = packages.repair(path)
                # One in a unit of its own can go on.
                what = f"process {pid} had {path} and is waited for no more"
                self._say(f"{what}: {repair}")
            self._over.add(one)
            self._places.no_wait(number, audits)
        self._held = {who: said for who, said in found.items() if said[0] in waiting}
        return waiting

    def _known(self, number: int) -> set[tuple[packages.Process, str]]:
        """Those of this place that root was told of."""
        return {(who, path) for who, (of, path) in self._held.items() if of == number}


def clean(
    places: Places,
    say: Callable[[str], None],
    sweep: Callable[[], None],
    waits: Waits,
    births: Births,
) -> bool:
    """Until nothing is left of any killed session. The places are read again before
    each look, so one that is killed meanwhile is seen too.

    Four works in each turn, one after the other: the dead sockets (`sweep`), the groups
    where nothing more may start (`births`), the look at the processes, the places. None
    can stop another, nor can what fails for one session stop another session: what is
    known of one is thrown away with its own place alone. An error of the look, or of
    the list of the places, goes up: it is everybody's. One file there that cannot be
    read is such an error, for nobody knows whose it is, and only root can make one.

    One where a package manager may finish (`waits`) is not looked at, and not late.

    False: something has failed for so long that a new program must try, or a TERM came
    and what is left had its time."""
    ending = Ending(killed_session)
    tries = _Tries(say)
    found_at: dict[int, float] = {}  # of each place
    says_at: dict[int, float] = {}  # and when root is told that it lasts
    looks, rest = 0, REST
    while True:
        looks, before, told = looks + 1, _processor(), waits.told
        tries.make(SOCKETS, "to take away the sockets of killed sessions", sweep)
        left = places.left()
        tries.forget_all_but(left)
        if not left and not tries.since:
            return True
        waiting = waits.look(left)
        ends = {n: audits for n, audits in left.items() if n not in waiting}
        now = time.monotonic()
        found_at = {number: found_at.get(number, now) for number in ends}
        says_at = {number: says_at.get(number, now + MINUTE) for number in ends}
        if ends:
            births.look(ends)  # in the same look as the signals, and before them
        ended = ending.look(set().union(*ends.values())) if ends else set()
        for number, audits in ends.items():
            many = sum(ending.many[audit] for audit in audits)
            if audits <= ended:
                frees = functools.partial(_free, places, births, number, audits)
                freed = tries.make(number, f"to empty place {number}", frees)
                if freed is not None:
                    del left[number], found_at[number], says_at[number]
                if freed:
                    say(f"a session left {many} of its processes: ended")
            elif time.monotonic() >= says_at[number]:
                says_at[number] = time.monotonic() + HOUR
                say(
                    f"what a session left does not end ({many} of its processes "
                    f"were told to): place {number} stays taken, and this goes on"
                )
        late = [n for n, at in found_at.items() if time.monotonic() - at >= MINUTE]
        _say_late(places, late)
        if tries.last_too_long(left) or waits.must_leave(waiting):
            return False
        if looks <= FREE_LOOKS:
            time.sleep(REST)
            continue
        # Of the processor, never of the clock: a machine that is slow, or a process
        # that is slow to be held, must not make the pause longer.
        time.sleep(PAUSE * (_processor() - before))
        if not left and not tries.since:
            continue
        idle = ending.still or left.keys() <= waiting
        rest = min(REST_MOST, 2 * rest) if idle else REST
        if waiting or told:
            rest = min(rest, WAIT_REST)
        until = time.monotonic() + rest
        while (wait := until - time.monotonic()) > 0 and waits.told == told:
            time.sleep(min(wait, WATCH_EVERY))
            if places.left() != left:
                rest = REST
                break


def _free(places: Places, births: Births, number: int, audits: set[int]) -> bool:
    births.give_back(number)
    return places.free(number, audits)


def _say_late(places: Places, numbers: Collection[int]) -> None:
    """One that cannot be written does not stop the others."""
    for number in numbers:
        with contextlib.suppress(Exception):
            places.say_late(number)


def _all_are_late(places: Places) -> None:
    """While nobody can clean, nobody is told that it is being done."""
    with contextlib.suppress(Exception):
        _say_late(places, places.left())


def _keep_at_it(
    machine: Machine, places: Places, say: Callable[[str], None], waits: Waits
) -> int:
    """An error that is everybody's, ours too, does not end it: each session that ends
    asks for a cleaner, and each would be one more that fails and comes back. A new try
    begins from nothing. After ten minutes systemd starts it again, for this program can
    be of a release that an update has corrected since."""
    since: float | None = None
    while True:
        began = time.monotonic()
        try:
            sweep = functools.partial(wayback.sweep, machine)
            births = Births(machine, places, say)
            if not clean(places, say, sweep, waits, births):
                why = "something fails for too long, begun again"
                say(f"what a session left: {'told to stop' if waits.told else why}")
                return 1
            if since is not None:
                say("what a session left was looked for again, and nothing is left")
            return 0
        except Exception as error:
            now = time.monotonic()
            # Never since one that began well: it can fail at the same step each time.
            if since is None or now - began >= TRY_MOST:
                since = now
                why = f"{type(error).__name__}: {error}"
                say(f"what a session left cannot be looked for, tried again: {why}")
            if now - since >= MINUTE:
                _all_are_late(places)
            if now - since >= TRY_MOST or waits.told:
                why = "ten minutes without a try that works"
                say(f"what a session left: {'told to stop' if waits.told else why}")
                return 1
        time.sleep(TRY_EVERY)


def _can_pass(error: BaseException | None) -> bool:
    if isinstance(error, Unusable):
        error = error.__context__
    short = isinstance(error, OSError) and error.errno in SHORT
    return short or isinstance(error, MemoryError)


def reap(machine: Machine, say: Callable[[str], None] = log, instance: str = "") -> int:
    """2 when a new try finds the same until root changes something: systemd does not
    start it again by itself then, the next session or opening asks for one."""
    if os.geteuid() != machine.root:
        say("this runs as root, started by fivenines-shell-reap@.service")
        return 2
    places = None

    def began() -> None:
        """Somebody can be waiting to see us come, and not for what we wait for."""
        if INSTANCE.fullmatch(instance):
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(machine.run, PROOFS, instance))

    try:
        os.chdir("/")
        places = Places(machine.run, machine.top, machine.root, say)
        turn = places.turn(began=began)
    except Exception as error:
        why = f"{type(error).__name__}: {error}"  # one that lacks memory has no text
        say(f"what a session left cannot be looked for: {why}")
        if places:
            _all_are_late(places)
        return 1 if _can_pass(error) else 2
    if turn is None:
        return 0
    waits = Waits(machine, places, say)
    before = signal.signal(signal.SIGTERM, waits.stop)
    try:
        return _keep_at_it(machine, places, say, waits)
    finally:
        signal.signal(signal.SIGTERM, before)
        os.close(turn)


def main(arguments: list[str]) -> int:
    """`reap`, and the name of the instance, that of the session which asked for it."""
    if len(arguments) > 2:
        sys.stderr.write("usage: fivenines_agent shell reap\n")
        return 2
    return reap(Machine(), instance="".join(arguments[1:]))
