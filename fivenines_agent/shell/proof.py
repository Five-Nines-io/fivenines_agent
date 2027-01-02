"""Whether this machine can have the shell, asked by doing.

A system that is not one of the first (`systems.SYSTEMS`) says it itself. What costs
little is asked at each opening. What a unit alone can answer is asked once, then again
after a boot, an update of the agent or of systemd, or a new SELinux policy: a session's
unit is started that opens nothing, and its end has to bring the cleaner, as the end of a session whose
program was killed. None in time opens nothing either, and is an error: it can pass.

The program of that unit leaves a file named after its instance, and the cleaner that
its end started takes it away (`cleaner.py`).
"""

import contextlib
import fcntl
import json
import os
import signal
import socket
import struct
import time
from collections.abc import Iterator

from fivenines_agent.shell import births, local
from fivenines_agent.shell.cleaner import INSTANCE, PROOFS
from fivenines_agent.shell.files import Unusable, open_lock, read_file, write_file
from fivenines_agent.shell.kernel import signal_one, wait_for
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.processes import own_group
from fivenines_agent.shell.settings import UNITS
from fivenines_agent.shell.systems import Here, unsupported, which

LIMIT = 12.0  # the agent waits 20 seconds for our answer
EVERY = 0.05
HELD_LIMIT = 2.0
AGREED = "system"  # root's file: the systems that root said yes to
NO_CLEANER = (
    "this machine is too slow now, or it cannot have the shell: the end of a session "
    "did not start in time the cleaner, which ends what a killed session leaves"
)
NO_ANSWER = "the program of a session did not answer in time"


class Late(Unusable):
    """No word about the machine: it can pass."""


def here(machine: Machine) -> Here:
    return which(machine.os_release, machine.cgroups, machine.pveversion)


def has_agreed(machine: Machine, system: Here) -> bool:
    if system.played:
        return True
    said = (machine.read(AGREED) or b"").decode("ascii", "replace")
    return system.kind in said.splitlines()


# --- what is asked each time --------------------------------------------------------


def _why_no_packages(machine: Machine) -> str:
    known = any(os.path.isdir(os.path.dirname(path)) for path in machine.package_locks)
    if known and not any(map(os.path.exists, machine.other_packages)):
        return ""
    return (
        "its packages are not installed by dpkg or rpm, so the end of a session could "
        "cut an installation in the middle"
    )


def _why_no_signal() -> str:
    """The number of a process that ended is given to another: one is held first."""
    child = os.fork()
    if child == 0:
        try:
            # Nobody is left to end it when our program is killed right here.
            signal.signal(signal.SIGALRM, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
            signal.alarm(round(HELD_LIMIT) + 3)
            signal.pause()
        finally:
            os._exit(1)
    try:
        signal_one(child, signal.SIGKILL, lambda pid: True)
        if wait_for(child, HELD_LIMIT) == -signal.SIGKILL:
            return ""
        why = "it did not end"
    except OSError as error:
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
        why = str(error)
    return f"a program cannot be held to be ended without a mistake: {why}"


def why_not(machine: Machine) -> str:
    """What any process of root can ask, or nothing."""
    return (
        unsupported(machine.os_release, machine.cgroups, machine.pveversion)
        or _why_no_packages(machine)
        or _why_no_signal()
    )


# --- what a unit alone can answer ---------------------------------------------------


def _why_births() -> str:
    try:
        child = os.fork()
    except BlockingIOError:
        return ""
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0)
    return "nothing keeps a program from starting others in the group of a session"


def _why_no_limit(machine: Machine) -> str:
    """In the group of this very unit, for the time of one try, and only where the cleaner
    looks for it (`births.py`). In another, nothing could start meanwhile: in any service
    of the machine, for one. The instance is not compared: systemd 245 names the unit
    `2`, tells it that, then names it `2-PID-UID`, its group too."""
    group = own_group()
    above, name = os.path.split(group)
    if above != f"/{births.OWN}" or not births.UNIT.fullmatch(name):
        return (
            f"systemd counts the programs of a session in {group}, and not in a group of "
            "its own: it needs DefaultTasksAccounting=yes, and no Slice= for that unit"
        )
    path = os.path.join(machine.groups_of_processes(), group[1:], "pids.max")
    try:
        before = births.limit(path)
        try:
            births.limit(path, births.NONE)
            return _why_births()
        finally:
            births.limit(path, before)
    except OSError as error:
        return f"the group of a session has no limit of processes: {error}"


def answer(machine: Machine, instance: str) -> bytes:
    """In the unit that `prove` started: what the machine says, then our end does the
    rest."""
    if INSTANCE.fullmatch(instance):
        why = why_not(machine) or _why_no_limit(machine)
    else:
        why = "the unit of a session does not know its name"
    if not why:
        directory = os.path.join(machine.run, PROOFS)
        with contextlib.suppress(FileExistsError):
            os.mkdir(directory, 0o700)
        path = os.path.join(directory, instance)
        write_file(path, b"", 0o600, machine.top, machine.root)
    return json.dumps({"why": why, "instance": instance}).encode("ascii")


# --- who asks -----------------------------------------------------------------------


def _stamp(machine: Machine) -> str:
    return os.path.join(machine.run, "proved")


def _changed(path: str) -> int:
    try:
        return os.stat(path).st_ctime_ns
    except FileNotFoundError:
        return 0


def _unit(path: str) -> list[int]:
    """A unit and what root adds to it (`systemctl edit`), each file of it too: one that
    is changed in place leaves the date of its directory as it was."""
    more = path + ".d"
    added: list[str] = []
    with contextlib.suppress(FileNotFoundError):
        added = sorted(os.listdir(more))
    names = [path, more, *(os.path.join(more, name) for name in added)]
    return [_changed(name) for name in names]


def _now(machine: Machine) -> bytes:
    """What the answers are for: the program, systemd, SELinux and the units. What root adds to
    them elsewhere than beside them is asked with the next `shell on`, or boot."""
    try:
        with open(os.path.join(os.path.dirname(machine.selinux), "status"), "rb") as f:
            _, _, enforcing, policy, _ = struct.unpack("=5I", f.read(20))
        selinux = f"{enforcing} {policy}"
    except FileNotFoundError:
        selinux = "none"
    except struct.error:
        raise Unusable("SELinux does not say which policy it has") from None
    try:  # an update that starts systemd again puts another file there
        found = os.stat(machine.systemd)
    except OSError as error:
        raise Unusable(f"which systemd runs cannot be read: {error}") from None
    systemd = f"{found.st_dev} {found.st_ino} {found.st_ctime_ns}"
    units = " ".join(str(_unit(os.path.join(machine.units, name))) for name in UNITS)
    program = os.path.realpath(machine.program)
    return f"{program}\n{systemd}\n{selinux}\n{units}\n".encode()


def is_proved(machine: Machine) -> bool:
    said = read_file(_stamp(machine), machine.top, machine.root)
    return said == _now(machine)


def _ask(machine: Machine, until: float) -> dict[str, str]:
    """A connection of root's: the program opens no session for it."""
    reader = local.Reader()
    messages: list[bytes] = []
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(max(EVERY, until - time.monotonic()))
        try:
            connection.connect(os.path.join(machine.run, "shell.sock"))
        except OSError as error:
            raise Unusable(f"the shell's socket does not listen: {error}") from None
        with contextlib.suppress(OSError):
            connection.sendall(local.pack(bytes([local.PROVE])))
            while not messages and (data := local.receive(connection)):
                messages = reader.feed(data)
                connection.settimeout(max(EVERY, until - time.monotonic()))
    if not messages:
        if time.monotonic() >= until:
            raise Late(NO_ANSWER)
        return {"why": "the program of a session does not start"}
    said: dict[str, str] = json.loads(messages[0][1:])
    return said


@contextlib.contextmanager
def _alone(machine: Machine, until: float) -> Iterator[None]:
    """After a boot, sessions and the agent's question can all come at once."""
    path = os.path.join(machine.run, "proving")
    fd = open_lock(path, machine.top, machine.root)
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= until:
                    raise Unusable(
                        "this machine is being asked whether it can have the shell, "
                        "and has not answered yet"
                    ) from None
            time.sleep(EVERY)
        yield
    finally:
        os.close(fd)


def prove(machine: Machine, limit: float = LIMIT, *, afresh: bool = True) -> str:
    """Why this machine cannot have the shell, or nothing. An error: it did not say in
    time, which can pass. What it said before counts no more, whatever it says now;
    without `afresh`, what it said to another one that asked just before us does."""
    until = time.monotonic() + limit
    with _alone(machine, until):
        if not afresh and is_proved(machine):
            return ""
        return _prove(machine, until)


def _prove(machine: Machine, until: float) -> str:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(_stamp(machine))
    now = _now(machine)
    said = _ask(machine, until)
    if said["why"]:
        return said["why"]
    left = os.path.join(machine.run, PROOFS, said["instance"])
    while os.path.exists(left):
        if time.monotonic() >= until:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(left)
            raise Late(NO_CLEANER)
        time.sleep(EVERY)
    write_file(_stamp(machine), now, 0o600, machine.top, machine.root)
    return ""


def why_closed(machine: Machine) -> str:
    """Before a session, and for whoever asks whether one would open. On the first
    systems nothing is asked."""
    system = here(machine)
    if system.first:
        return ""
    if not has_agreed(machine, system):
        raise Unusable(
            f"root did not say yes to the shell on this system, {system.called}: "
            "`fivenines_agent shell on` asks"
        )
    if why := why_not(machine):
        return why
    try:
        return "" if is_proved(machine) else prove(machine, afresh=False)
    except Late as error:
        raise Unusable(f"{error}. The next opening asks again") from None
