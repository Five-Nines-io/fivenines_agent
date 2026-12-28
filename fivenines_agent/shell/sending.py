"""What the machine sends: sealed, numbered, and never more than a window."""

from collections import deque

from fivenines_agent.shell.frames import BLOCK, TAG, MachineFrames
from fivenines_agent.shell.transport import Transport

EXITED = 1


def sealed_size(body: int) -> int:
    return -(-(3 + body) // BLOCK) * BLOCK + TAG


class Sending:
    """Output waits for the window before it is sealed. A keepalive and a close do
    not: they count in the window, and never stand behind more than one."""

    def __init__(self, frames: MachineFrames, transport: Transport) -> None:
        self._frames = frames
        self._transport = transport
        self._waiting: deque[bytes] = deque()
        self._exited = False
        self.over = False

    @property
    def waits(self) -> bool:
        return bool(self._waiting)

    def output(self, now: float, data: bytes) -> list[bytes]:
        self._waiting.append(data)
        return self.go_on(now)

    def keepalive(self, now: float, idle: int, left: int) -> list[bytes]:
        return self._transport.send(now, self._frames.keepalive(idle, left))

    def go_on(self, now: float) -> list[bytes]:
        """What was waiting, as far as the window lets it leave."""
        left: list[bytes] = []
        while self._waiting and self._transport.has_room(
            sealed_size(len(self._waiting[0]))
        ):
            sealed = self._frames.output(self._waiting.popleft())
            left += self._transport.send(now, sealed)
        if self._exited and not self._waiting:
            left += self.close(now, EXITED)
        return left

    def exited(self, now: float) -> list[bytes]:
        """The shell exited: the close leaves behind the last output."""
        self._exited = True
        return self.go_on(now)

    def close(self, now: float, reason: int) -> list[bytes]:
        """The last frame. What waits is thrown away."""
        self._waiting.clear()
        self.over = True
        return self._transport.send(now, self._frames.close(reason))
