"""The sealed recording on its way to the server that keeps it: sections 3 and 10."""

from collections import deque

from fivenines_agent.shell.forms import Fault

DATA, END, STORED = 0x20, 0x21, 0x22
HEAD = 9
DATA_MAX = 65_536 - HEAD
FULL = 1_048_576
STORED_LIMIT = 180.0


class Storage:
    """Keeps each byte of the file until the server says that it is stored.

    The server speaks first on each connection. Nothing leaves before that.
    """

    def __init__(self) -> None:
        self._bytes = bytearray()
        self._stored = 0
        self._chunks: deque[tuple[float, int]] = deque()  # sealed at, where it ends
        self._ready = False
        self._reason: int | None = None
        self._end_left = False  # on this connection
        self.answered = False
        self.whole = False  # it has every byte, and the end was given to its connection

    @property
    def sealed(self) -> int:
        """The size of the file so far."""
        return self._stored + len(self._bytes)

    @property
    def stored(self) -> int:
        """How much of it the server has."""
        return self._stored

    def is_full(self, more: int = 0) -> bool:
        """Too much waits, with `more` that is not sealed yet: the terminal is not
        read."""
        return len(self._bytes) + more >= FULL

    @property
    def ends_at(self) -> float:
        """When the oldest byte has waited too long for its `stored`."""
        return self._chunks[0][0] + STORED_LIMIT if self._chunks else float("inf")

    def add(self, now: float, data: bytes) -> list[bytes]:
        """Keeps new bytes of the file; what leaves now."""
        at = self.sealed
        self._bytes += data
        self._chunks.append((now, self.sealed))
        return self._from(at) if self._ready else []

    def _from(self, at: int) -> list[bytes]:
        rest = memoryview(self._bytes)[at - self._stored :]
        return [
            bytes([DATA]) + (at + i).to_bytes(8, "big") + bytes(rest[i : i + DATA_MAX])
            for i in range(0, len(rest), DATA_MAX)
        ]

    def finish(self, reason: int) -> list[bytes]:
        """The file is whole; `reason` is why the session ended."""
        self._reason = reason
        return self._end() if self._ready else []

    def _end(self) -> list[bytes]:
        if self._reason is None:
            return []
        self._end_left = True
        size = self.sealed.to_bytes(8, "big")
        return [bytes([END]) + size + bytes([self._reason])]

    def lost(self) -> None:
        self._ready = self._end_left = False

    def read(self, message: bytes) -> list[bytes]:
        """A `stored`; what leaves now, when it is the first of its connection."""
        if message[:1] != bytes([STORED]) or len(message) != HEAD:
            raise Fault("not a message of a recording")
        number = int.from_bytes(message[1:], "big")
        if not self._stored <= number <= self.sealed:
            raise Fault("a stored that cannot be")
        del self._bytes[: number - self._stored]
        self._stored = number
        while self._chunks and self._chunks[0][1] <= number:
            self._chunks.popleft()
        self.answered = True
        if self._end_left and not self._bytes:
            self.whole = True
        if self._ready:
            return []
        self._ready = True
        return self._from(number) + self._end()
