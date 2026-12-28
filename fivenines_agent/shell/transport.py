"""Frames across a connection that drops: sections 3 and 8 of the protocol."""

from collections import deque

from fivenines_agent.shell.forms import Fault

FRAME, ACK = 0x10, 0x11
HEAD = 9
MESSAGE_MAX = 65_536
WINDOW = 262_144
ACK_LIMIT = 180.0


class Transport:
    """One end: what it sealed and is not acknowledged, and how far it has read.

    The first connection is the one the request came on, so nobody says first
    what it holds. After it, `lost` and `back` follow each other.
    """

    def __init__(self) -> None:
        self._sealed = 0
        self._left = 0  # the last one that really left, on any connection
        self._kept: deque[tuple[float, bytes]] = deque()
        self._kept_bytes = 0
        self.received = 0
        self._usable = 0  # what may be acknowledged: `received`, unless it is held
        self.acknowledged = 0
        self._up = True
        self._starting = False

    @property
    def ready(self) -> bool:
        """What is sealed now leaves now."""
        return self._up and not self._starting

    @property
    def all_held(self) -> bool:
        return not self._kept

    @property
    def ends_at(self) -> float:
        """When the oldest frame has waited too long for its ack."""
        return self._kept[0][0] + ACK_LIMIT if self._kept else float("inf")

    def has_room(self, sealed_size: int) -> bool:
        return self._kept_bytes + HEAD + sealed_size <= WINDOW

    def send(self, now: float, sealed: bytes) -> list[bytes]:
        """Keeps a new frame until it is acknowledged; what leaves now."""
        self._sealed += 1
        message = bytes([FRAME]) + self._sealed.to_bytes(8, "big") + sealed
        self._kept.append((now, message))
        self._kept_bytes += len(message)
        if not self.ready:
            return []
        self._left = self._sealed
        return [message]

    def release(self) -> None:
        """All that was read may be acknowledged."""
        self._usable = self.received

    @property
    def owes_ack(self) -> bool:
        return self._usable > self.acknowledged

    def ack(self) -> bytes:
        self.acknowledged = self._usable
        return bytes([ACK]) + self.acknowledged.to_bytes(8, "big")

    def lost(self) -> None:
        self._up = False

    def back(self) -> bytes:
        """Another connection: the first message, and the other end's comes first too."""
        self._up = self._starting = True
        return self.ack()

    def read(self, message: bytes) -> tuple[bytes | None, list[bytes]]:
        """What a message brings: the sealed frame, when it is the next one, and
        the messages to send now."""
        kind = message[:1]
        number = int.from_bytes(message[1:HEAD], "big")
        if kind == bytes([ACK]) and len(message) == HEAD:
            return None, self._acknowledged(number)
        if kind != bytes([FRAME]) or not HEAD < len(message) <= MESSAGE_MAX:
            raise Fault("not a message of a session")
        if self._starting:
            raise Fault("a frame before the ack")
        if number == self.received + 1:
            self.received = number
            return message[HEAD:], []
        if 1 <= number <= self.received:
            return None, []
        raise Fault("a frame is missing")

    def _acknowledged(self, number: int) -> list[bytes]:
        held = self._sealed - len(self._kept)
        if not held <= number <= self._left:
            raise Fault("an ack that cannot be")
        for _ in range(number - held):
            self._kept_bytes -= len(self._kept.popleft()[1])
        if not self._starting:
            return []
        self._starting = False
        self._left = self._sealed
        return [message for _, message in self._kept]
