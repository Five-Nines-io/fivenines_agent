"""The units of the shell, and what systemd is asked. For the commands of root
alone: a session never comes here.
"""

import contextlib
import os
import re
import signal
import stat
import subprocess
import time
from collections.abc import Collection
from typing import NamedTuple

from fivenines_agent.shell import proof
from fivenines_agent.shell.files import Unusable, read_file, write_file
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.places import Places
from fivenines_agent.shell.processes import (
    GONE,
    NO_NUMBER,
    above,
    audit_session,
    gives_a_number,
)
from fivenines_agent.shell.settings import UNITS, check_domain
from fivenines_agent.shell.systems import unsupported

SOCKET, SERVICE, CLEANER = UNITS
AGENT = "fivenines-agent.service"
INSTANCE = re.compile(r"(fivenines-shell@\S+\.service)\s+\S+\s+(\S+)")
CGROUP = re.compile(rb"/(fivenines-shell@[^/\s]+\.service)(?:/|$)", re.MULTILINE)
# Nothing of ours: the build of the agent names its own libraries there.
ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
LINKS_MOST = 40
# The program leaves 10 seconds after a TERM, and 10 more are for what the kernel
# holds. The unit says the same (TimeoutStopSec).
END_LIMIT, KILL_LIMIT = 20.0, 5.0
# `off` ends within 2 minutes, and a systemd that hangs fails it. At the worst, one that
# answers `show` and hangs on `stop`, it takes 155 s: the uninstaller cuts it at 120.
RUN_LIMIT = 20.0
LATE = 124  # what `timeout` says of one that did not answer


def run(*command: str, limit: float | None = RUN_LIMIT) -> tuple[int, str]:
    """The exit status, and what it printed on its two outputs."""
    try:
        done = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=ENVIRONMENT,
            timeout=limit,
        )
    except subprocess.TimeoutExpired:
        return LATE, f"{command[0]} did not answer in {limit:.0f} seconds"
    except OSError as error:
        return 127, f"{command[0]}: {error}"
    return done.returncode, done.stdout.decode("utf-8", "replace").strip()


class Who(NamedTuple):
    number: int
    group: int
    groups: list[int]


def run_with_terminal(*command: str, who: Who) -> tuple[int, str]:
    """As `run`, as another account, with a terminal of its own as in a session: a
    sudo can ask for one (`requiretty`)."""
    ours, theirs = os.openpty()
    try:
        done = subprocess.run(
            ("setsid", "--ctty", *command),
            stdin=theirs,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=ENVIRONMENT,
            cwd="/",
            timeout=RUN_LIMIT,
            user=who.number,
            group=who.group,
            extra_groups=who.groups,
        )
    except subprocess.TimeoutExpired:
        return LATE, f"{command[0]} did not answer in {RUN_LIMIT:.0f} seconds"
    except (OSError, subprocess.SubprocessError) as error:
        return 127, f"{command[0]}: {error}"
    finally:
        os.close(ours)
        os.close(theirs)
    return done.returncode, done.stdout.decode("utf-8", "replace").strip()


def must(*command: str, limit: float | None = RUN_LIMIT) -> str:
    status, said = run(*command, limit=limit)
    if status:
        raise Unusable(f"`{' '.join(command)}` failed: {said or status}")
    return said


def _show(unit: str, *names: str) -> dict[str, str]:
    """`--value` is not in the systemd of CentOS 7."""
    options = [option for name in names for option in ("-p", name)]
    said = must("systemctl", "show", *options, unit)
    return dict(line.split("=", 1) for line in said.splitlines() if "=" in line)


# --- the installation -------------------------------------------------------------


def only_root_writes(
    path: str, top: str = "/", owner: int = 0, repair: str = "update the agent first"
) -> str:
    """The real path. Every directory and every link on the way belongs to root,
    who alone writes there: what runs from there runs as root."""
    todo = os.path.relpath(path, top).split("/")
    at, links = top, 0
    while True:
        found = os.lstat(at)
        link = stat.S_ISLNK(found.st_mode)
        if found.st_uid != owner or (not link and found.st_mode & 0o022):
            raise Unusable(f"{at} can be changed by others than root: {repair}")
        if link:
            links += 1
            if links > LINKS_MOST:
                raise Unusable(f"{path}: too many links")
            to = os.readlink(at)
            # From the root of the tree when it is absolute.
            at = top if to[:1] == "/" else os.path.dirname(at)
            todo = [name for name in to.split("/") if name] + todo
        elif not todo:
            return at
        if todo:
            name = todo.pop(0)
            if name == "..":
                at = os.path.dirname(at) if at != top else top
            elif name != ".":
                at = os.path.join(at, name)


def check_installation(machine: Machine) -> str:
    """The directory of the release, when this machine can have a shell."""
    if not os.path.isdir(machine.booted):
        raise Unusable("this machine does not run systemd, which the shell needs")
    status, said = run("systemd-detect-virt", "--container")
    if status == 0:
        raise Unusable("containers are not supported")
    # It leaves with 1 as well when it could not look.
    if status != 1 or said.splitlines()[-1:] != ["none"]:
        raise Unusable(f"nothing says whether this is a container: {said or status}")
    if why := unsupported(machine.os_release, machine.cgroups, machine.pveversion):
        raise Unusable(why)
    if not proof.here(machine).first and (why := proof.why_not(machine)):
        raise Unusable(f"this machine cannot have the shell: {why}")
    if not gives_a_number():
        raise Unusable(NO_NUMBER)
    shown = _show(AGENT, "LoadState", "User", "Group")
    # The socket is for that group. Without a Group, systemd takes the account's own.
    if (
        shown.get("LoadState") != "loaded"
        or shown.get("User") != machine.agent
        or shown.get("Group", "") not in ("", machine.agent)
    ):
        raise Unusable("this kind of installation is not supported")
    try:
        program = only_root_writes(machine.program, machine.top, machine.root)
    except OSError as error:
        raise Unusable(f"{machine.program}: {error.strerror}") from None
    check_domain(machine)
    return os.path.dirname(program)


# --- the units --------------------------------------------------------------------


def listen(machine: Machine, release: str) -> None:
    """The units of this release, and the socket open now and after a reboot."""
    changed = []
    for name in UNITS:
        source = os.path.join(release, "shell", name)
        wanted = read_file(source, machine.top, machine.root)
        if wanted is None:
            raise Unusable(f"{source} is not there: this release has no shell")
        path = os.path.join(machine.units, name)
        if read_file(path, machine.top, machine.root) != wanted:
            write_file(path, wanted, 0o644, machine.top, machine.root)
            changed.append(name)
    # Also one that an `on` wrote, and was stopped before systemd read it.
    unread = _show(SOCKET, "NeedDaemonReload").get("NeedDaemonReload") == "yes"
    if changed or unread:
        must("systemctl", "daemon-reload")
    must("systemctl", "enable", SOCKET)
    # A socket that is open keeps the file it was opened with.
    must("systemctl", "restart" if SOCKET in changed or unread else "start", SOCKET)


def is_listening() -> bool:
    return run("systemctl", "is-active", "--quiet", SOCKET)[0] == 0


def stop_listening() -> None:
    """Now, and after a reboot, each whatever became of the other. A socket whose
    unit's file was deleted listens on, and can still have its link: `disable` takes
    that away, and fails when there is none."""
    shown, wrong = _show(SOCKET, "LoadState", "ActiveState"), []
    for word, needed, counts in (
        ("stop", shown.get("ActiveState") not in ("inactive", "failed"), True),
        ("disable", True, shown.get("LoadState") != "not-found"),
    ):
        try:
            if needed:
                must("systemctl", word, SOCKET)
        except Unusable as error:
            if counts:
                wrong.append(str(error))
    if wrong:
        raise Unusable("; ".join(wrong))


def forget(machine: Machine, names: Collection[str]) -> None:
    """After a try that ends in a no: these were not there before it."""
    stop_listening()
    for name in names:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(machine.units, name))
    must("systemctl", "daemon-reload")


def instances() -> list[str]:
    """Those of the sessions, being opened included. One that failed stays in the
    list of an old systemd, and nothing of it runs."""
    said = must(
        *("systemctl", "list-units", "--all", "--full", "--no-legend"),
        *("--no-pager", "--type=service", "fivenines-shell@*"),
    )
    return [name for name, state in INSTANCE.findall(said) if state != "failed"]


def _unit_of(pid: int | str) -> str | None:
    try:
        with open(f"/proc/{pid}/cgroup", "rb") as f:
            found = CGROUP.search(f.read())
    except GONE:
        return None
    return os.fsdecode(found[1]) if found else None


def sessions(machine: Machine) -> set[str]:
    """The instances that have a place: a session, or one being opened. The one that
    answers the agent, each time it asks how things are, has none."""
    if not os.path.isdir(machine.run):
        return set()
    places = Places(machine.run, machine.top, machine.root).sessions()
    return {unit for one in places if (unit := _unit_of(one.get("pid", "")))}


def ours(machine: Machine) -> str | None:
    """The unit of the session that this command was typed in, None when it was not in
    one. sudo can move what it starts to a unit of its own, so those above us are asked
    as well, and the session whose place says our number of the audit. An error: that
    is not known."""
    pids: list[int | str] = [*above()]
    number, same = audit_session("self"), []
    if number is not None and os.path.isdir(machine.run):
        places = Places(machine.run, machine.top, machine.root).sessions()
        same = [one.get("pid", "") for one in places if one.get("audit") == str(number)]
    for pid in pids + same:  # one that ended has those above it in the list as well
        if unit := _unit_of(pid):
            return unit
    if same:
        raise Unusable("this is typed in a session whose unit cannot be found")
    return None


def _tell(name: str, number: signal.Signals, whom: str) -> None:
    # It can have ended meanwhile: the next look says.
    run("systemctl", "kill", f"--kill-who={whom}", f"--signal={number.name}", name)


def main_pid(name: str) -> str:
    return _show(name, "MainPID").get("MainPID", "")


def end_sessions(
    limit: float = END_LIMIT,
    every: float = 0.2,
    but: str | None = None,
    only: Collection[str] | None = None,
) -> tuple[int, list[str]]:
    """Every one of them, whoever's, `but` this one, or `only` these: how many there
    were, and those that do not end. By the name of the unit, which is of one session
    alone, so never a process that has taken the number of another. `systemctl stop` is
    refused on purpose (`RefuseManualStop`)."""

    def there() -> list[str]:
        return [
            name
            for name in instances()
            if name != but and (only is None or name in only)
        ]

    told: set[str] = set()
    until = time.monotonic() + limit
    while (left := there()) and time.monotonic() < until:
        for name in left:
            if name not in told:  # it says goodbye to its page, and ends the rest
                _tell(name, signal.SIGTERM, "main")
                told.add(name)
        time.sleep(every)
    told |= set(left)
    for name in left:
        _tell(name, signal.SIGKILL, "all")
    until = time.monotonic() + KILL_LIMIT
    while (left := there()) and time.monotonic() < until:
        time.sleep(every)
    return len(told), left
