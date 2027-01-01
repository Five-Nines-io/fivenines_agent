"""`fivenines_agent shell list|allow|remove|on|off`: what root types.

`off` writes first and signals after, so a session that opens meanwhile sees the
one or gets the other.
"""

import argparse
import contextlib
import os
import signal
import time
from collections.abc import Callable, Sequence
from typing import Any, NamedTuple

from fivenines_agent.shell import cleaner, people, units
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.forms import NAME
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.places import Places
from fivenines_agent.shell.report import left, lost_units, old_units, report
from fivenines_agent.shell.root import (
    LINK,
    LOG,
    Refusal,
    alone,
    ask,
    check_answer,
    check_installer,
    check_mark,
    confirm,
    mark_of,
    new_key,
    say,
    say_machine,
    say_people,
    settle,
    turn_on,
    wait_for_installer,
    write,
)
from fivenines_agent.shell.settings import (
    read_identity,
    read_people,
    read_settings,
    why_nobody,
)

# With all that `off` does twice, it still ends within 2 minutes.
BUSY_LIMIT = 5.0
TRIED = (
    "On a system that we do not run it on ourselves, the machine is tried first, "
    "which takes a few seconds."
)
LEFT_LIMIT, ASK_LIMIT = 10.0, 5.0
WHY = {
    "turned_off": f"off: root turned it off (`{LINK} on` brings it back)",
    "no_key": f"off: nobody has a key here (`{LINK} allow`)",
    "machine_changed": "off: this machine is a copy of the one its key was made on "
    f"(`{LINK} on` makes a key of its own)",
    "not_listening": "off: no session can open, see above",
}


# --- the commands -------------------------------------------------------------------


def list_all(machine: Machine, given: argparse.Namespace) -> int:
    heard: list[str] = []

    def hears(text: str) -> None:
        heard.append(text)
        say(text)

    def shows(step: Callable[[], None]) -> None:
        """A mistake of root is said once, and all the rest is shown."""
        try:
            step()
        except (Unusable, OSError) as error:
            if not any(str(error) in text for text in heard):
                hears(f"  {error}")
            say("  this cannot be shown until that is put right")

    said = report(machine, hears)
    ready = said["state"] == "ready"
    listens = units.is_listening()
    full = False
    if ready:
        say_machine(machine)
        limits = said["limits"]
        say(
            f"Limits:   {limits['max_minutes']} minutes, {limits['idle_minutes']} "
            f"without a word, {limits['max_sessions']} sessions at once"
        )
        full = len(said["left"]) >= limits["max_sessions"]
    if said["state"] == "unsupported":
        say(f"State:    unsupported: {said['why']}")
    elif ready and not listens:
        say(f"State:    off: {units.SOCKET} is not listening (`{LINK} on`)")
    elif full:
        say(
            "State:    no session can open: what others left has every place, see below"
        )
    else:
        say(f"State:    {'on' if ready else WHY[said['reason']]}")
    say("Keys:")
    shows(lambda: say_people(machine))
    shows(lambda: people.say_not_closed(machine))
    if os.path.isdir(machine.run):
        shows(lambda: _say_sessions(machine))
        shows(lambda: _say_what_is_left(left(machine)))
    for name in old_units(machine):
        say(f"{name} is not the one of this release (`{LINK} on` puts it right)")
    if ready and listens:  # else `on` was said already, and writes them
        for name in lost_units(machine):
            say(f"{name} is not there (`{LINK} on` puts it back)")
    # The person's programs write in the same log.
    say(f"What happened: {LOG}")
    say("Root can write that log. The sealed recording is what counts.")
    return 0 if ready and listens and not full else 3


def _say_sessions(machine: Machine) -> None:
    open_ = Places(machine.run, machine.top, machine.root).sessions()
    say(f"Open sessions: {len(open_)}")
    for one in open_:
        user = one.get("user", "(being opened)")
        say(f"  {user:<30}  SHA256:{one.get('key', '')}")


def _say_what_is_left(taken: list[dict[str, int]]) -> None:
    if taken:
        say("Taken by what a session left, until it ends or this machine restarts:")
    for one in taken:
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(one["since"]))
        say(f"  place {one['place']}, a session of {when}; its processes:")
        say(f"    grep -lx {one['audit']} /proc/[0-9]*/sessionid")


def _end_what_is_left(machine: Machine) -> list[dict[str, int]]:
    """The cleaner does it (`cleaner.py`), for what a session left outside of its unit.
    What is still there after a while, it goes on with."""
    until, taken = time.monotonic() + LEFT_LIMIT, left(machine)
    some = bool(taken)
    # The end of each session asks for one too: this one is for a session of before.
    why = cleaner.ask(ASK_LIMIT) if taken else ""
    while taken and time.monotonic() < until:
        time.sleep(0.1)
        taken = left(machine)
    if taken and why:
        say(why)
    if some and not taken:
        say(f"What a session had left is gone. What was ended is in the log: {LOG}")
    return taken


class _Done(NamedTuple):
    """What became of the steps of `off`."""

    wrong: list[str]  # the steps that failed
    ended: int  # the sessions, and no question of the agent
    stay: list[str]  # those that do not end
    taken: list[dict[str, int]]  # what a session left, that does not end


def _off(machine: Machine, ours: str | None) -> _Done:
    """Each step, whatever became of the one before: all but our own session."""
    wrong: list[str] = []

    def tries(step: Callable[[], Any], otherwise: Any = None) -> Any:
        try:
            return step()
        except (Unusable, OSError) as error:
            wrong.append(str(error))
            return otherwise

    tries(lambda: write(machine, "off", b""))
    ended = 0
    stay: list[str] = []
    if os.path.isdir(machine.booted):  # else nothing ever listened
        tries(units.stop_listening)
        there = tries(lambda: units.sessions(machine), set()) - {ours}
        if found := tries(lambda: units.end_sessions(but=ours)):
            stay = found[1]
            ended = len(there - {*stay})
    taken = tries(lambda: _end_what_is_left(machine), [])
    return _Done(wrong, ended, stay, taken)


def off(machine: Machine, given: argparse.Namespace) -> int:
    """The uninstaller counts on it: 0 says that nothing of any session runs any
    more, or that there was nothing to end. It reads none of root's files, so a
    mistake in one never stops it. It deletes nothing.

    Another command, at its question on some terminal, does not hold it up: it does all
    without the lock, then waits a little for that one to end, and does all again, or
    the other could have turned the shell on in between. Never 0 without the lock.

    Typed in a session, it ends with that one: so that one is the last, when all the
    others are gone and everything is said. And a login that closes does not stop it."""
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    with contextlib.suppress(Unusable, OSError):  # `_off` does it again, and says it
        write(machine, "off", b"")  # before all that takes time, or can fail
    unknown: list[str] = []
    ours = None
    try:
        ours = units.ours(machine)
    except (Unusable, OSError) as error:
        unknown.append(str(error))
    with contextlib.ExitStack() as stack:

        def lock(limit: float) -> Exception | None:
            try:
                stack.enter_context(alone(machine, limit))
            except (Refusal, Unusable, OSError) as error:
                return error
            return None

        why = lock(0.0)
        done = _off(machine, ours)
        ended = done.ended
        if why:
            why = lock(BUSY_LIMIT)
            if not why:
                done = _off(machine, ours)
                ended += done.ended
    busy = isinstance(why, Refusal)
    wrong = [*unknown, *([str(why)] if why and not busy else []), *done.wrong]
    for text in dict.fromkeys(wrong):
        say(f"error: {text}")
    say("The shell may still be on." if wrong else "The shell is off.")
    if busy:
        say("Another command of root is at work, and may turn it on again: type `off`")
        say("once more when it has ended.")
    say(f"Sessions ended: {ended}. The keys stay.")
    stay = done.stay
    for name in stay:
        say(f"{name} does not end: look at it with `systemctl status {name}`")
    _say_what_is_left(done.taken)
    if ours:
        say("This session is the last one, and ends now.")
        # Not one that another administrator's `on` let in since.
        stay = units.end_sessions(only=[ours])[1]  # nothing after it, most often
    return 1 if wrong or busy or stay or done.taken else 0


def _ask_who_enters(machine: Machine, given: argparse.Namespace, there: bool) -> None:
    """A new key: all whom the model of this machine trusted would enter here too."""
    if there:
        say(
            "This machine is a copy of the one its key was made on. Who will enter here:"
        )
    else:
        say(
            "This machine has no key: it can be made from an image. Who will enter here:"
        )
    say_people(machine)
    if given.yes and not given.name:
        raise Refusal(
            "for a new key, --yes goes with --name: how is this machine called?"
        )
    if not given.name:
        given.name = ask("The name of this machine, for its people:")
        _check_name(given.name)
    confirm("Make a new key, and let these people in?", given.yes)


def _check_name(name: str) -> None:
    if not NAME.fullmatch(name):
        raise Refusal(
            "a name is 1 to 64 characters of a-z, 0-9, point, hyphen and underscore, "
            "a letter or a digit at both ends"
        )


def _name(machine: Machine, name: str) -> None:
    """The line `name` of root's `config`, and no other."""
    text = (machine.read("config") or b"").decode("ascii")
    kept = [row for row in text.splitlines() if row.split(None, 1)[:1] != ["name"]]
    write(
        machine, "config", "".join(f"{r}\n" for r in [*kept, f"name {name}"]).encode()
    )


def on(machine: Machine, given: argparse.Namespace) -> int:
    if given.name:
        _check_name(given.name)
    wait_for_installer(machine)
    release = units.check_installation(machine)
    with alone(machine):
        mark = mark_of(machine)
        check_installer(machine)
        read_settings(machine)  # a mistake there would open nothing
        people, _ = read_people(machine)
        if not people:
            raise Refusal(f"nobody has a key here: `{LINK} allow` gives one")
        if why := why_nobody(machine, people):
            raise Refusal(why)
        there = machine.read("machine_key", private=True) is not None
        new = not there or read_identity(machine)[1] is not None
        named = f" --name {given.name}" if given.name else ""
        check_answer(machine, f"{LINK} on{named}", given.yes)
        if new:
            _ask_who_enters(machine, given, there)
        settle(machine, release, mark, given.yes)
        check_mark(machine, mark)
        if new:
            # The new key opens nothing before all is ready, though the socket listens.
            write(machine, "off", b"")
        if given.name:
            _name(machine, given.name)
        if new:
            new_key(machine)
        turn_on(machine, release)
        say("The shell is on.")
        say_machine(machine)
        say("Who can enter:")
        say_people(machine)
    return 0


def _arguments(given: Sequence[str]) -> argparse.Namespace:
    top = argparse.ArgumentParser(prog="fivenines_agent shell", allow_abbrev=False)
    each = top.add_subparsers(dest="command", required=True, metavar="COMMAND")
    each.add_parser("list", help="who can enter, and who is there").set_defaults(
        does=list_all
    )
    one = each.add_parser(
        "on", help="let sessions open again", description=TRIED, allow_abbrev=False
    )
    one.add_argument("--name", help="the name of this machine, for its people")
    one.add_argument("--yes", action="store_true", help="ask nothing")
    one.set_defaults(does=on)
    one = each.add_parser(
        "allow", help="let a key in", description=TRIED, allow_abbrev=False
    )
    one.add_argument("key", metavar="'p256:KEY PERSON'", help="as the page gives it")
    sudo = one.add_mutually_exclusive_group()
    sudo.add_argument("--sudo", action="store_true", default=None, help="as root too")
    sudo.add_argument(
        "--no-sudo", action="store_false", dest="sudo", help="take it away"
    )
    one.add_argument("--yes", action="store_true", help="ask nothing")
    one.set_defaults(does=people.allow)
    one = each.add_parser("remove", help="take a key away, or a person")
    one.add_argument("whom", metavar="PERSON|FINGERPRINT")
    one.add_argument("--purge", action="store_true", help="delete the home as well")
    one.add_argument("--yes", action="store_true", help="ask nothing")
    one.set_defaults(does=people.remove)
    one = each.add_parser("off", help="end every session, and open none")
    one.set_defaults(does=off)
    return top.parse_args(given)


def main(arguments: Sequence[str], machine: Machine | None = None) -> int:
    machine = machine or Machine()
    try:
        given = _arguments(arguments)
    except SystemExit as error:  # 2, or 0 after --help
        return int(error.code or 0)
    if os.geteuid() != machine.root:
        say("this needs root: run it with sudo")
        return 1
    os.chdir("/")
    os.umask(0o022)
    try:
        return int(given.does(machine, given))
    except KeyboardInterrupt:
        say("stopped before its end: type the same command again")
        return 1
    except (Refusal, Unusable, OSError) as error:
        say(f"{'refused' if isinstance(error, Refusal) else 'error'}: {error}")
        return 1
