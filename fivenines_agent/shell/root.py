"""What the commands of root share: what they say and ask, one at a time."""

import contextlib
import fcntl
import os
import signal
import sys
import time
from collections.abc import Callable, Iterator
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent.shell import proof, units
from fivenines_agent.shell.files import Unusable, open_lock, write_file
from fivenines_agent.shell.forms import CURVE, fingerprint, machine_code, point_of
from fivenines_agent.shell.machine import SUDO, Machine
from fivenines_agent.shell.processes import started_at
from fivenines_agent.shell.settings import (
    UNITS,
    read_identity,
    read_people,
    read_settings,
    why_not,
    write_identity,
)
from fivenines_agent.shell.systems import ours

LOG = f"{SUDO}journalctl _UID=0 -u 'fivenines-shell*'"
LINK = f"{SUDO}/opt/fivenines/fivenines_agent shell"
# The updater runs once right after an installation or an update, for a few seconds.
INSTALLER_LIMIT = 30.0
TRY_LIMIT = 30.0  # for a machine that is slow: root is there to wait


def say(text: str = "") -> None:
    """Root's files hold ASCII alone. An error of the system may not. Nothing stops in
    the middle because the terminal is gone."""
    safe = "".join(c if c.isprintable() or c == "\n" else " " for c in text)
    with contextlib.suppress(OSError):
        print(safe.encode("ascii", "backslashreplace").decode("ascii"), flush=True)


class Refusal(Exception):
    """Nothing was changed: every question comes before the first change."""


def ask(question: str) -> str:
    if not sys.stdin.isatty():
        raise Refusal(f"nobody can answer here: {question}")
    print(question, end=" ", flush=True)
    try:
        return sys.stdin.readline().strip()
    except (KeyboardInterrupt, OSError):  # an error: the terminal is gone
        say()
        raise Refusal("nothing was changed") from None


def confirm(question: str, yes: bool) -> None:
    if not yes and ask(f"{question} [y/N]").lower() not in ("y", "yes"):
        raise Refusal("nothing was changed")


@contextlib.contextmanager
def alone(machine: Machine, limit: float = 0.0) -> Iterator[None]:
    """One command at a time: each one reads a file and writes it again. `limit`: how
    long it waits for the one that is at work."""
    with contextlib.suppress(FileExistsError):
        os.mkdir(machine.settings, 0o755)
    fd = open_lock(machine.file(".lock"), machine.top, machine.root)
    until = time.monotonic() + limit
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= until:
                    raise Refusal(
                        "another `shell` command is at work: try again"
                    ) from None
            time.sleep(0.05)
        yield
    finally:
        os.close(fd)


def keep_on() -> None:
    """After the yes: a login that closes does not stop it in the middle."""
    signal.signal(signal.SIGHUP, signal.SIG_IGN)


def check_installer(machine: Machine) -> None:
    """Looked at, never taken: the uninstaller has it while it runs `off`. The link names
    the process that holds it, and one that ended holds nothing. An uninstaller that
    begins right after does not wait for us longer than `off` does: `allow` looks again
    before each thing that it gives."""
    try:
        holder = os.readlink(machine.setup_lock)
    except OSError:
        return  # there is none, or it is nothing that an installer can hold
    if holder.isascii() and holder.isdigit() and started_at(int(holder)) is not None:
        raise Refusal(
            f"an installer, an update or an uninstaller is at work (process {holder}): "
            "try again when it has ended"
        )


def wait_for_installer(machine: Machine) -> None:
    """Before the lock of our own commands, which the `off` of an uninstaller needs. The
    release that is live at the end is the one this program comes from, or it is typed
    again."""
    seen, waits, until = None, False, time.monotonic() + INSTALLER_LIMIT
    with contextlib.suppress(OSError):  # who called says what is wrong with it
        seen = mark_of(machine)
    while True:
        try:
            check_installer(machine)
            break
        except Refusal:
            if time.monotonic() >= until:
                raise
        if not waits:
            waits = True
            say(
                "An installer or an update is at work: waiting for its end, "
                f"{INSTALLER_LIMIT:.0f} seconds at most."
            )
        time.sleep(0.2)
    if waits and seen:
        check_mark(machine, seen)


class Mark(NamedTuple):
    """What an answer was given for, when it was asked."""

    off: tuple[int, int, int] | None  # which mark `off` left: each one is another file
    program: tuple[int, int, int] | None  # which release was live


def _which(path: str, follow_symlinks: bool) -> tuple[int, int, int] | None:
    try:
        found = os.stat(path, follow_symlinks=follow_symlinks)
    except FileNotFoundError:
        return None
    return found.st_ino, found.st_mtime_ns, found.st_ctime_ns


def mark_of(machine: Machine) -> Mark:
    return Mark(_which(machine.file("off"), False), _which(machine.program, True))


def check_mark(machine: Machine, seen: Mark) -> None:
    """`off` does not wait for us, nor does who takes the whole agent away or puts
    another release in its place: after the questions, right before a change."""
    check_installer(machine)
    now = mark_of(machine)
    if now.program is None or now.program != seen.program:
        raise Refusal(
            "the agent was uninstalled or updated meanwhile: type the command again"
        )
    if now.off != seen.off:
        raise Refusal("the shell was turned off meanwhile")


def write(machine: Machine, name: str, data: bytes, mode: int = 0o644) -> None:
    write_file(machine.file(name), data, mode, machine.top, machine.root)


# --- the machine's key, and its listener ----------------------------------------------


def _stop_if_off(machine: Machine, mark: Mark) -> None:
    if mark_of(machine).off != mark.off:
        units.stop_listening()


def check_answer(machine: Machine, command: str, yes: bool) -> None:
    """Before any other question: on a system that root has to say yes to, somebody can
    answer. `command`: what to type where one can."""
    system = proof.here(machine)
    if not (proof.has_agreed(machine, system) or yes or sys.stdin.isatty()):
        raise Refusal(
            f"this system, {system.called}, needs an answer of root's, and nobody can "
            f"answer here: type `{command}` at a terminal of this machine"
        )


def _whole(work: Callable[[], None], undo: Callable[[], None]) -> None:
    """All of `work`, or `undo`. A Ctrl-C, a login that closes and a TERM end it alike, as
    a no. The first of them stops all the others before it is heard: so one at most comes,
    at any instant, also right after another error, and `undo` is never cut short."""
    ends = [
        number
        for number in (signal.SIGINT, signal.SIGQUIT, signal.SIGHUP, signal.SIGTERM)
        if signal.getsignal(number) != signal.SIG_IGN  # `nohup`
    ]
    before = {number: signal.getsignal(number) for number in (*ends, signal.SIGTSTP)}

    def in_peace() -> None:
        for number in ends:
            signal.signal(number, signal.SIG_IGN)

    def stop(*_: object) -> None:
        in_peace()
        raise KeyboardInterrupt

    try:
        try:
            # A Ctrl-Z would keep the sessions that are being opened waiting.
            signal.signal(signal.SIGTSTP, signal.SIG_IGN)
            for number in ends:
                signal.signal(number, stop)
            work()
        finally:
            in_peace()
    except BaseException:
        undo()
        raise
    finally:
        for number, was in before.items():
            signal.signal(number, was)


def _try(machine: Machine) -> str:
    """Root waits longer than a session can: the first time, nothing of the program is in
    the machine's memory yet. Then it has to answer as fast as a session asks."""
    began = time.monotonic()
    why = proof.prove(machine, TRY_LIMIT)
    if why or time.monotonic() - began <= proof.LIMIT:
        return why
    try:
        return proof.prove(machine, proof.LIMIT)
    except proof.Late as error:
        limit = f"{proof.LIMIT:.0f} seconds"
        raise Unusable(f"{error} (a session has {limit})") from None


def settle(
    machine: Machine,
    release: str,
    mark: Mark,
    yes: bool,
    check: Callable[[], None] = lambda: None,
) -> None:
    """The last question, on a system that is not one of the first: the machine is tried
    as it is, for real, with nobody let in, and then root is told and asked. Whatever
    ends in a no leaves nothing behind, and an `off` that came meanwhile holds.
    `check`: what else must not have changed meanwhile."""
    system = proof.here(machine)
    if system.first:
        return
    agreed = proof.has_agreed(machine, system)
    check_mark(machine, mark)
    listened = units.is_listening()
    new = [
        name for name in UNITS if not os.path.lexists(os.path.join(machine.units, name))
    ]

    def work() -> None:
        say("Trying this machine, a few seconds.")
        try:
            units.listen(machine, release)
            if why := _try(machine):
                raise Unusable(f"this machine cannot have the shell: {why}")
        except Unusable:  # an `off` closes the socket, and cancels its start
            check_mark(machine, mark)
            raise
        if not agreed:
            say(f"This system, {system.called}, passed every check. Systems we run it")
            say(f"on ourselves, as they come: {ours()}.")
            confirm("Allow the shell here?", yes)
        check_mark(machine, mark)
        check()
        if not agreed:
            write(machine, proof.AGREED, f"{system.kind}\n".encode("ascii"))

    def undo() -> None:
        if listened:
            _stop_if_off(machine, mark)
        else:
            units.forget(machine, new)

    _whole(work, undo)


def new_key(machine: Machine) -> None:
    key = ec.generate_private_key(CURVE)
    write(machine, "machine_key", write_identity(key, machine.marks()), 0o600)


def turn_on(machine: Machine, release: str) -> None:
    """The listener, for the keys that are there. `off` holds until it is ready."""
    units.listen(machine, release)
    with contextlib.suppress(FileNotFoundError):
        os.unlink(machine.file("off"))


# --- what is said to people ---------------------------------------------------------


def say_people(machine: Machine) -> None:
    people, wrong = read_people(machine)
    for note in wrong:
        say(f"  {note}")
    for one in people:
        label = one.user.removeprefix("shell-")
        sudo = "sudo" if one.sudo else "no sudo"
        say(f"  {label:<24}  {sudo:<7}  SHA256:{fingerprint(one.point)}")
        if why := why_not(machine, one.user):
            say(f"      cannot enter: {why}")


def say_machine(machine: Machine) -> None:
    """The code is what a person compares with the one their page shows."""
    key, _ = read_identity(machine)
    point, name = point_of(key.public_key()), read_settings(machine).name
    say(f"Machine:  {name}")
    say(f"Code:     {machine_code(point, name)}")
    say(f"Its key:  SHA256:{fingerprint(point)}")
    if not machine.marks():
        say("Nothing tells this machine from a copy of it: a copy keeps its key.")
