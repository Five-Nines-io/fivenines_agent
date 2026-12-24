"""Our end of the agent's connection, and the one place where we wait."""

import select
import socket

from fivenines_agent.shell import local
from fivenines_agent.shell.forms import Fault

# A wait does not count the time a machine is suspended, and the limits do.
WAIT_MOST = 5.0
READS_MOST = 4  # of 64 KiB: more than the page sends before it waits for us


def wait(seconds: float, wants: dict[int, int]) -> None:
    """Until one of these descriptors is ready, or for this long."""
    waits = select.poll()
    for descriptor, events in wants.items():
        waits.register(descriptor, events)
    left = max(0.0, min(seconds, WAIT_MOST))
    # Rounded up: a wait that is cut short would turn in circles.
    waits.poll(int(left * 1000) + 1)


class Wake:
    """What a signal says to the loop, which looks at it once what it is doing is
    done."""

    def __init__(self) -> None:
        self._ours, self._theirs = socket.socketpair()
        for end in (self._ours, self._theirs):
            end.setblocking(False)
        self._stops = self._told = 0

    def _say(self, word: bytes) -> None:
        try:
            self._theirs.send(word)
        except OSError:
            pass  # it was told many times already, or it is over

    def stop(self, *_: object) -> None:
        """A TERM. It is counted too: the socket can be full, and then it wakes the
        loop but holds no word more."""
        self._stops += 1
        self._say(b"s")

    def child(self, *_: object) -> None:
        """A process of ours ended: the loop looks which one."""
        self._say(b"c")

    def fileno(self) -> int:
        return self._ours.fileno()

    @property
    def is_told(self) -> bool:
        """The same as `told_to_stop`, which will still say it."""
        return self._stops != self._told

    def told_to_stop(self) -> bool:
        """Whether a TERM came since the last time we asked."""
        try:
            self._ours.recv(1 << 20)
        except BlockingIOError:
            pass
        stops, told = self._stops, self._told
        self._told = stops
        return stops != told

    def close(self) -> None:
        self._ours.close()
        self._theirs.close()


class Link:
    def __init__(self, connection: socket.socket) -> None:
        self._connection = connection
        self._reader = local.Reader()
        self._out = bytearray()
        self.over: str | None = None  # why nothing more comes from it
        connection.setblocking(False)

    def fileno(self) -> int:
        return self._connection.fileno()

    @property
    def waits(self) -> int:
        """How many bytes the agent has not taken yet."""
        return len(self._out)

    @property
    def events(self) -> int:
        return select.POLLIN | (select.POLLOUT if self._out else 0)

    def say(self, messages: list[bytes]) -> None:
        """Takes them all, and sends what the agent takes now."""
        self._out += b"".join(local.pack(message) for message in messages)
        messages.clear()
        try:
            if self._out:
                del self._out[: self._connection.send(self._out)]
        except BlockingIOError:
            pass
        except OSError:
            self._out.clear()  # the agent is gone: the reading end says so

    def heard(self) -> list[bytes]:
        """All that came, or as much as `READS_MOST` reads take: a close can stand
        behind much typing, and it counts first."""
        messages: list[bytes] = []
        try:
            for _ in range(READS_MOST):
                if not (data := local.receive(self._connection)):
                    self.over = "it closed"
                    break
                messages += self._reader.feed(data)
        except BlockingIOError:
            pass
        except (OSError, Fault) as error:
            self.over = str(error)
        return messages

    def close(self) -> None:
        self._connection.close()
