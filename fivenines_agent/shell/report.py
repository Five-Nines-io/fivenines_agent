"""What this machine says of its shell: the answer to the agent's `status`, and
the half of `shell list` that people compare with it.
"""

import os
from collections.abc import Callable
from typing import Any

from fivenines_agent.shell import proof
from fivenines_agent.shell.files import Unusable, read_file
from fivenines_agent.shell.forms import fingerprint
from fivenines_agent.shell.handshake import VERSION
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.places import Places
from fivenines_agent.shell.processes import NO_NUMBER, gives_a_number
from fivenines_agent.shell.settings import (
    UNITS,
    check_domain,
    read_identity,
    read_people,
    read_settings,
    why_nobody,
)
from fivenines_agent.shell.systems import unsupported


def _off(reason: str) -> dict[str, Any]:
    return {"state": "off", "reason": reason}


def _unsupported(why: str) -> dict[str, Any]:
    """The words that the agent says by itself. The page is not told `why`."""
    return {"state": "unsupported", "reason": "system", "why": why}


def left(machine: Machine) -> list[dict[str, int]]:
    """The places taken by what a session left, not by a session."""
    if not os.path.isdir(machine.run):
        return []  # nothing listened since the machine started
    return Places(machine.run, machine.top, machine.root).abandoned()


def old_units(machine: Machine) -> list[str]:
    """Those on this machine that are not the ones of the live release: an update
    that could not write one goes on. One that cannot be compared is not the same."""
    release = os.path.join(os.path.dirname(os.path.realpath(machine.program)), "shell")
    old = []
    for name in UNITS:
        try:
            here, there = (
                read_file(os.path.join(directory, name), machine.top, machine.root)
                for directory in (machine.units, release)
            )
        except (Unusable, OSError):
            old.append(name)
        else:
            if here is not None and here != there:
                old.append(name)
    return old


def lost_units(machine: Machine) -> list[str]:
    """Those whose file is gone. What listens goes on until systemd reads its files
    again, and nothing opens after that."""
    paths = {name: os.path.join(machine.units, name) for name in UNITS}
    return [name for name, path in paths.items() if not os.path.lexists(path)]


def report(machine: Machine, say: Callable[[str], None]) -> dict[str, Any]:
    """Whether a session would open now. Root's mistake in a file is said in the
    system log: the page is not told more than that nothing listens."""
    if why := unsupported(machine.os_release, machine.cgroups, machine.pveversion):
        return _unsupported(why)
    try:
        if machine.is_off():
            return _off("turned_off")
        people, _ = read_people(machine)
        if not people:
            return _off("no_key")
        settings = read_settings(machine)
        check_domain(machine)
        if not gives_a_number():
            raise Unusable(NO_NUMBER)
        if why := why_nobody(machine, people):
            raise Unusable(why)
        changed = read_identity(machine)[1]
        if not changed and (why := proof.why_closed(machine)):
            say(f"no session can open: {why}")
            return _unsupported(why)
        taken = left(machine)
    except (Unusable, OSError) as error:
        say(f"no session can open: {error}")
        return _off("not_listening")
    if changed:
        return _off("machine_changed")
    return {
        "state": "ready",
        "reason": None,
        "protocol": VERSION,
        "name": settings.name,
        "limits": {
            "max_minutes": settings.max_minutes,
            "idle_minutes": settings.idle_minutes,
            "max_sessions": settings.max_sessions,
        },
        "keys": [
            {
                "hash": fingerprint(one.point),
                "label": one.user.removeprefix("shell-"),
                "sudo": one.sudo,
            }
            for one in people
        ],
        "old_units": old_units(machine),
        # Seconds, never a clock.
        "left": [
            {
                "place": one["place"],
                "for_s": max(0, int(machine.date()) - one["since"]),
                "audit": one["audit"],
            }
            for one in taken
        ],
    }
