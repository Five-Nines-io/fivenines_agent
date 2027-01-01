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

from fivenines_agent.shell import kernel, local
from fivenines_agent.shell.link import Link, Wake, wait
from fivenines_agent.shell.machine import Machine, log
from fivenines_agent.shell.opening import Accepted, Opening
from fivenines_agent.shell.rehearse import refuse_imports, rehearse
from fivenines_agent.shell.running import Running

CONNECTION = 3
LEAVE_LIMIT = 10.0  # for the agent to take our last words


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
        instance: str = "",
    ) -> None:
        self._connection = connection
        self._link: Link | None = Link(connection)
        self._machine = machine
        self._say = say
        self._clock = clock
        self._network = network
        self._instance = instance
        self._root = False  # whether it is root who connected
        self.wake = Wake()
        self._leave_at = float("inf")

    def _may_ask(self) -> bool:
        """Only the agent's account may open a session. The mode of the socket
        says so too, but this one asks the kernel who is there. Root may ask what the
        machine can do, and nothing else."""
        try:
            wanted = self._machine.user(self._machine.agent).pw_uid
        except KeyError:
            self._say(f"refused: no account {self._machine.agent} on this machine")
            return False
        found = local.peer_uid(self._connection)
        self._root = found == self._machine.root != wanted
        if found != wanted and not self._root:
            self._say(f"refused: the user {found} connected, not the agent")
            return False
        return True

    def run(self) -> None:
        try:
            if self._link and self._may_ask():
                self._open(self._link)
                self._leave()
        finally:
            if self._link:
                self._link.close()
            self.wake.close()

    def _open(self, link: Link) -> None:
        opening = Opening(
            self._machine, self._say, self._clock(), self._instance, self._root
        )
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
        self,
        accepted: Accepted,
        link: Link,
        messages: list[bytes],
        stopped: bool,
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
    instance: str = "",
) -> int:
    """One session, from the connection that systemd accepted to its end."""
    if os.geteuid() != machine.root:
        say("this runs as root, started by fivenines-shell.socket")
        return 1
    # A TERM is how it is told to stop. These would end it without a last word.
    for number in (signal.SIGHUP, signal.SIGINT):
        signal.signal(number, signal.SIG_IGN)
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
        network = leave_network()
        program = Program(connection, machine, say, network=network, instance=instance)
        signal.signal(signal.SIGTERM, program.wake.stop)
        signal.signal(signal.SIGCHLD, program.wake.child)
        program.run()
    except Exception as error:
        # The agent sees the connection close without a word: a crash.
        say(f"stopped by an error: {type(error).__name__}: {error}")
        return 1
    return 0


def main(arguments: list[str]) -> int:
    """What follows `shell` on the command line. systemd adds the name of the
    instance."""
    if len(arguments) <= 2 and arguments[:1] == ["session"]:
        return serve(CONNECTION, Machine(), instance="".join(arguments[1:]))
    sys.stderr.write("usage: fivenines_agent shell session\n")
    return 2
