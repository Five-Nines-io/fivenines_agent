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

from fivenines_agent.shell import local
from fivenines_agent.shell.forms import Fault, fingerprint
from fivenines_agent.shell.opening import Opening, why_stopped
from fivenines_agent.shell.rehearse import refuse_imports, rehearse
from fivenines_agent.shell.settings import Machine

CONNECTION = 3
# A wait does not count the time a machine is suspended, and the limits do.
WAIT_MOST = 5.0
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
    ) -> None:
        self._connection = connection
        self._machine = machine
        self._say = say
        self._clock = clock
        self._reader = local.Reader()
        self._out = bytearray()
        self._told_to_stop, self._wakes = socket.socketpair()
        for end in (connection, self._told_to_stop, self._wakes):
            end.setblocking(False)

    def stop(self, *_: object) -> None:
        """A TERM. The loop looks at it once what it is doing is done."""
        try:
            self._wakes.send(b"x")
        except OSError:
            pass  # it was told many times already, or it is over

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
        with self._connection, self._told_to_stop, self._wakes:
            if self._agent_connected():
                self._open()

    def _open(self) -> None:
        opening = Opening(self._machine, self._say, self._clock())
        while not (opening.over or opening.accepted):
            stopped = self._wait(opening.next_time())
            for message in self._arrived(opening):
                opening.receive(self._clock(), message)
            opening.tick(self._clock())
            if stopped:
                opening.stop()
            self._out += b"".join(local.pack(m) for m in opening.to_agent)
            opening.to_agent.clear()
        if opening.accepted:
            # The terminal and its loop come with the next change. Until then
            # an accepted request opens nothing.
            key = fingerprint(opening.accepted.opened.account.point)
            opening.accepted.place.leave()
            self._say(f"no terminal yet ({why_stopped(self._machine, key)})")
        self._leave()

    def _wait(self, until: float, reads: bool = True) -> bool:
        """Until something arrives or the time comes; whether to stop."""
        wants = select.POLLIN if reads else 0
        wants |= select.POLLOUT if self._out else 0
        waits = select.poll()
        waits.register(self._connection, wants)
        waits.register(self._told_to_stop, select.POLLIN)
        left = max(0.0, min(until - self._clock(), WAIT_MOST))
        # Rounded up: a wait that is cut short would turn in circles.
        waits.poll(int(left * 1000) + 1)
        self._send()
        try:
            return bool(self._told_to_stop.recv(4096))
        except BlockingIOError:
            return False

    def _send(self) -> None:
        try:
            if self._out:
                del self._out[: self._connection.send(self._out)]
        except BlockingIOError:
            pass
        except OSError:
            self._out.clear()  # the agent is gone: its reading end says so

    def _arrived(self, opening: Opening) -> list[bytes]:
        try:
            data = local.receive(self._connection)
            if data:
                return self._reader.feed(data)
            opening.agent_left()
        except BlockingIOError:
            pass
        except (OSError, Fault) as error:
            opening.agent_left(str(error))
        return []

    def _leave(self) -> None:
        """Our last words, for as long as the agent takes them."""
        limit = self._clock() + LEAVE_LIMIT
        while self._out and self._clock() < limit:
            self._wait(limit, reads=False)


def serve(descriptor: int, machine: Machine, say: Callable[[str], None] = log) -> int:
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
        program = Program(connection, machine, say)
        signal.signal(signal.SIGTERM, program.stop)
        program.run()
    except Exception as error:
        # The agent sees the connection close without a word: a crash.
        say(f"stopped by an error: {type(error).__name__}: {error}")
        return 1
    return 0


def main(arguments: list[str]) -> int:
    """What follows `shell` on the command line. systemd adds the name of the
    instance, which says nothing."""
    if arguments[:1] != ["session"] or len(arguments) > 2:
        sys.stderr.write("usage: fivenines_agent shell session\n")
        return 2
    return serve(CONNECTION, Machine())
