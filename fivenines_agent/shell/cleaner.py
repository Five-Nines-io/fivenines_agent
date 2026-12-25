"""`fivenines_agent shell reap`: ends what a killed session left, then frees its place.

systemd starts it after each session (`ExecStopPost`) and when an opening finds such a
place (`ask`), in a unit of its own, fivenines-shell-reap@.service: nobody waits for it,
so it has no limit and stops when nothing is left. It loads no cryptography, or a burst
of sessions that end together would load it once for each.
"""

import contextlib
import functools
import os
import resource
import signal
import sys
import time
from collections.abc import Callable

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


def ask(limit: float) -> bool:
    """Whether systemd starts a cleaner. Its own `systemctl` says why not in the log,
    and none of it is left when the time is over."""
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


def clean(
    places: Places, say: Callable[[str], None], ends: Callable[[str], None]
) -> None:
    """Until nothing is left of any killed session. The places are read again before
    each look, so one that is killed meanwhile is seen too. `ends` takes away what is
    named after a session, as soon as its place is freed. An error about one place goes
    up when all the others of that look had their turn."""
    ending = Ending(killed_session)
    says_at: dict[int, float] = {}  # of each place, when root is told that it lasts
    looks, rest = 0, REST
    failed: Exception | None = None
    while left := places.left():
        looks, before = looks + 1, _processor()
        now = time.monotonic()
        says_at = {number: says_at.get(number, now + MINUTE) for number in left}
        ended = ending.look(set().union(*left.values()))
        for number, audits in list(left.items()):
            many = sum(ending.many[audit] for audit in audits)
            try:
                if audits <= ended:
                    if places.free(number, audits, ends):
                        say(f"a session left {many} of its processes: ended")
                    del left[number], says_at[number]
                elif time.monotonic() >= says_at[number]:
                    says_at[number] = time.monotonic() + HOUR
                    say(
                        f"what a session left does not end ({many} of its processes "
                        f"were told to): place {number} stays taken, and this goes on"
                    )
                    places.say_late(number)
            except Exception as error:
                failed = error
        if failed:
            raise failed
        if looks <= FREE_LOOKS:
            time.sleep(REST)
            continue
        # Of the processor, never of the clock: a machine that is slow, or a process
        # that is slow to be held, must not make the pause longer.
        time.sleep(PAUSE * (_processor() - before))
        rest = min(REST_MOST, 2 * rest) if ending.still else REST
        until = time.monotonic() + rest
        while (wait := until - time.monotonic()) > 0:
            time.sleep(min(wait, WATCH_EVERY))
            if places.left() != left:
                rest = REST
                break


def _say_late(places: Places) -> None:
    """While nobody can clean, nobody is told that it is being done."""
    with contextlib.suppress(Exception):
        for number in places.left():
            places.say_late(number)


def _keep_at_it(machine: Machine, places: Places, say: Callable[[str], None]) -> int:
    """An error, ours too, does not end it: each session that ends asks for a cleaner,
    and each would be one more that fails and comes back. A new try begins from
    nothing. After ten minutes systemd starts it again, for this program can be of a
    release that an update has corrected since."""
    since: float | None = None
    while True:
        began = time.monotonic()
        try:
            clean(places, say, functools.partial(wayback.take_away, machine))
            wayback.sweep(machine)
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
                _say_late(places)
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
            _say_late(places)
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
