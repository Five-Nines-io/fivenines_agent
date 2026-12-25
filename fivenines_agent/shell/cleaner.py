"""`fivenines_agent shell reap`: ends what a killed session left, then frees its place.

systemd starts it after each session (`ExecStopPost`) and when an opening finds such a
place (`ask`), in a unit of its own, fivenines-shell-reap@.service: nobody waits for it,
so a program that does not end has no limit here. It stops when nothing is left, or when
something of ours fails for too long, for systemd to start it again. It loads no
cryptography, or a burst of sessions that end together would load it once for each.
"""

import contextlib
import functools
import math
import os
import resource
import signal
import sys
import time
from collections.abc import Callable, Collection
from typing import TypeVar

from fivenines_agent.shell import wayback
from fivenines_agent.shell.kernel import wait_for
from fivenines_agent.shell.machine import Machine, log
from fivenines_agent.shell.places import Places
from fivenines_agent.shell.processes import Ending, killed_session

SYSTEMCTL = "/bin/systemctl"
MINUTE, HOUR = 60.0, 3600.0
TRY_EVERY, TRY_MOST = 10.0, 600.0  # when a try fails
FREE_LOOKS = 10  # without a pause
PAUSE = 3.0  # as many times the processor time of the look: a quarter at most
REST, REST_MOST = 0.01, 30.0
WATCH_EVERY = 0.5  # the places alone, during a rest
SOCKETS = -1  # beside the numbers of the places
T = TypeVar("T")


def ask(limit: float) -> bool:
    """Whether systemd starts a cleaner. Its own `systemctl` says why not in the log.
    It is killed when the time is over; one that the kernel holds is left (`wait_for`).
    """
    unit = f"fivenines-shell-reap@{os.getpid()}.service"
    command = [SYSTEMCTL, "--no-ask-password", "start", "--no-block", unit]
    try:
        # Python ignores SIGPIPE, and what it starts would too.
        child = os.posix_spawn(
            SYSTEMCTL, command, os.environ, setsigdef=[signal.SIGPIPE]
        )
    except OSError:
        return False
    return wait_for(child, limit) == 0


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


def clean(
    places: Places, say: Callable[[str], None], sweep: Callable[[], None]
) -> bool:
    """Until nothing is left of any killed session. The places are read again before
    each look, so one that is killed meanwhile is seen too.

    Three works in each turn, one after the other: the dead sockets (`sweep`), the look
    at the processes, the places. None can stop another, nor can what fails for one
    session stop another session: what is known of one is thrown away with its own
    place alone. An error of the look, or of the list of the places, goes up: it is
    everybody's. One file there that cannot be read is such an error, for nobody knows
    whose it is, and only root can make one.

    False: something has failed for so long that a new program must try."""
    ending = Ending(killed_session)
    tries = _Tries(say)
    found_at: dict[int, float] = {}  # of each place
    says_at: dict[int, float] = {}  # and when root is told that it lasts
    looks, rest = 0, REST
    while True:
        looks, before = looks + 1, _processor()
        tries.make(SOCKETS, "to take away the sockets of killed sessions", sweep)
        left = places.left()
        tries.forget_all_but(left)
        if not left and not tries.since:
            return True
        now = time.monotonic()
        found_at = {number: found_at.get(number, now) for number in left}
        says_at = {number: says_at.get(number, now + MINUTE) for number in left}
        ended = ending.look(set().union(*left.values())) if left else set()
        for number, audits in list(left.items()):
            many = sum(ending.many[audit] for audit in audits)
            if audits <= ended:
                frees = functools.partial(places.free, number, audits)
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
        _say_late(places, [n for n in left if time.monotonic() - found_at[n] >= MINUTE])
        if tries.last_too_long(left):
            return False
        if looks <= FREE_LOOKS:
            time.sleep(REST)
            continue
        # Of the processor, never of the clock: a machine that is slow, or a process
        # that is slow to be held, must not make the pause longer.
        time.sleep(PAUSE * (_processor() - before))
        if not left and not tries.since:
            continue
        rest = min(REST_MOST, 2 * rest) if ending.still or not left else REST
        until = time.monotonic() + rest
        while (wait := until - time.monotonic()) > 0:
            time.sleep(min(wait, WATCH_EVERY))
            if places.left() != left:
                rest = REST
                break


def _say_late(places: Places, numbers: Collection[int]) -> None:
    """One that cannot be written does not stop the others."""
    for number in numbers:
        with contextlib.suppress(Exception):
            places.say_late(number)


def _all_are_late(places: Places) -> None:
    """While nobody can clean, nobody is told that it is being done."""
    with contextlib.suppress(Exception):
        _say_late(places, places.left())


def _keep_at_it(machine: Machine, places: Places, say: Callable[[str], None]) -> int:
    """An error that is everybody's, ours too, does not end it: each session that ends
    asks for a cleaner, and each would be one more that fails and comes back. A new try
    begins from nothing. After ten minutes systemd starts it again, for this program can
    be of a release that an update has corrected since."""
    since: float | None = None
    while True:
        began = time.monotonic()
        try:
            if not clean(places, say, functools.partial(wayback.sweep, machine)):
                say("what a session left: something fails for too long, begun again")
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
            if now - since >= TRY_MOST:
                say("what a session left: ten minutes without a try that works")
                return 1
        time.sleep(TRY_EVERY)


def reap(machine: Machine, say: Callable[[str], None] = log) -> int:
    """2 when systemd must not start it again by itself: the next session or opening
    asks for one."""
    if os.geteuid() != machine.root:
        say("this runs as root, started by fivenines-shell-reap@.service")
        return 2
    places = None
    try:
        os.chdir("/")
        places = Places(machine.run, machine.top, machine.root, say)
        turn = places.turn()
    except Exception as error:
        say(f"what a session left cannot be looked for: {error}")
        if places:
            _all_are_late(places)
        return 2
    if turn is None:
        return 0
    try:
        return _keep_at_it(machine, places, say)
    finally:
        os.close(turn)


def main(arguments: list[str]) -> int:
    """`reap`, and the name of the instance, which says nothing."""
    if len(arguments) > 2:
        sys.stderr.write("usage: fivenines_agent shell reap\n")
        return 2
    return reap(Machine())
