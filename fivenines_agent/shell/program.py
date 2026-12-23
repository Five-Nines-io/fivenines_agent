"""`fivenines_agent shell ...`: the root side, a program of its own.

systemd starts `shell session` for each connection to its socket, which is
descriptor 3. It runs as root and trusts nothing of the agent: it imports none
of it, reads none of its files, and takes nothing from the environment
(`__main__` empties it before this module is loaded).
"""

import os
import select
import signal
import socket
import sys
import time
from collections.abc import Callable

from fivenines_agent.shell import kernel, local, wayback
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.link import Link, Wake, wait
from fivenines_agent.shell.opening import Accepted, Opening, places_of
from fivenines_agent.shell.places import REAP_LIMIT
from fivenines_agent.shell.rehearse import refuse_imports, rehearse
from fivenines_agent.shell.running import Running
from fivenines_agent.shell.settings import Machine

CONNECTION = 3
LEAVE_LIMIT = 10.0  # for the agent to take our last words


def log(text: str) -> None:
    """One line of the system log. Whatever `text` holds, it stays one line."""
    safe = "".join(c if c.isprintable() else " " for c in text)
    line = safe.encode("ascii", "backslashreplace")[:2000]
    try:
        os.write(2, b"fivenines-shell: " + line + b"\n")
    except OSError:
        pass  # a full disk ends no session


def now() -> float:
    """A clock that nobody sets, and that counts a suspended machine."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class Program:
    """One connection of the agent, one thread, one loop."""

    def __init__(
        self,
        connection: socket.socket,
        machine: Machine,
        say: Callable[[str], None] = log,
        clock: Callable[[], float] = now,
        network: int | None = None,
    ) -> None:
        self._connection = connection
        self._link: Link | None = Link(connection)
        self._machine = machine
        self._say = say
        self._clock = clock
        self._network = network
        self.wake = Wake()
        self._leave_at = float("inf")

    def _agent_connected(self) -> bool:
        """Only the agent's account may open a session. The mode of the socket
        says so too, but this one asks the kernel who is there."""
        try:
            wanted = self._machine.user(self._machine.agent).pw_uid
        except KeyError:
            self._say(f"refused: no account {self._machine.agent} on this machine")
            return False
        found = local.peer_uid(self._connection)
        if found != wanted:
            self._say(f"refused: the user {found} connected, not the agent")
            return False
        return True

    def run(self) -> None:
        try:
            if self._link and self._agent_connected():
                self._open(self._link)
                self._leave()
        finally:
            if self._link:
                self._link.close()
            self.wake.close()

    def _open(self, link: Link) -> None:
        opening = Opening(self._machine, self._say, self._clock())
        while not opening.over:
            self._wait(link, opening.next_time())
            messages = link.heard()
            while messages and not opening.accepted:
                opening.receive(self._clock(), messages.pop(0))
            if link.over:
                opening.agent_left(link.over)
            opening.tick(self._clock())
            stopped = self.wake.told_to_stop()
            if opening.accepted:
                # What came right behind the request is the session's.
                self._serve(opening.accepted, link, messages, stopped)
                return
            if stopped:
                opening.stop()
            link.say(opening.to_agent)

    def _serve(
        self, accepted: Accepted, link: Link, messages: list[bytes], stopped: bool
    ) -> None:
        running = Running(
            accepted,
            link,
            self.wake,
            self._machine,
            self._network,
            self._say,
            self._clock,
        )
        try:
            running.run(messages, stopped)
        finally:
            self._link = running.link
            self._leave_at = running.leave_at

    def _wait(self, link: Link, until: float, events: int | None = None) -> None:
        wants = {link.fileno(): link.events if events is None else events}
        wants[self.wake.fileno()] = select.POLLIN
        wait(until - self._clock(), wants)

    def _leave(self) -> None:
        """Our last words, for as long as the agent takes them."""
        limit = min(self._leave_at, self._clock() + LEAVE_LIMIT)
        while self._link and self._link.waits and self._clock() < limit:
            self._wait(self._link, limit, select.POLLOUT)
            self.wake.told_to_stop()  # it is what we do
            self._link.say([])


def serve(
    descriptor: int,
    machine: Machine,
    say: Callable[[str], None] = log,
    leave_network: Callable[[], int | None] = kernel.leave_network,
) -> int:
    """One session, from the connection that systemd accepted to its end."""
    if os.geteuid() != machine.root:
        say("this runs as root, started by fivenines-shell.socket")
        return 1
    os.chdir("/")
    os.umask(0o077)
    try:
        connection = socket.socket(fileno=descriptor)
        if connection.family != socket.AF_UNIX:
            raise ValueError("descriptor 3 is not a unix socket")
        connection.set_inheritable(False)
        rehearse()
        refuse_imports(say)
        kernel.keep_descendants()
        program = Program(connection, machine, say, network=leave_network())
        signal.signal(signal.SIGTERM, program.wake.stop)
        signal.signal(signal.SIGCHLD, program.wake.child)
        program.run()
    except Exception as error:
        # The agent sees the connection close without a word: a crash.
        say(f"stopped by an error: {type(error).__name__}: {error}")
        return 1
    return 0


def reap(machine: Machine, say: Callable[[str], None] = log) -> int:
    """systemd runs it after each session, whatever ended it: a session that ended
    by itself left nothing."""
    if os.geteuid() != machine.root:
        say("this runs as root, started by fivenines-shell@.service")
        return 1
    os.chdir("/")
    try:
        places_of(machine, say).sweep(REAP_LIMIT)
        wayback.sweep(machine)
    except (OSError, KeyError, Unusable) as error:
        say(f"what a session left cannot be looked for: {error}")
        return 1
    return 0


def main(arguments: list[str]) -> int:
    """What follows `shell` on the command line. systemd adds the name of the
    instance, which says nothing."""
    if len(arguments) <= 2 and arguments[:1] == ["session"]:
        return serve(CONNECTION, Machine())
    if len(arguments) <= 2 and arguments[:1] == ["reap"]:
        return reap(Machine())
    sys.stderr.write("usage: fivenines_agent shell session\n")
    return 2
