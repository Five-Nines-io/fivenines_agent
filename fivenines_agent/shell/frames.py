"""The sealed frames of a session: section 7 of the protocol."""

from collections.abc import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from fivenines_agent.shell.forms import Fault

TYPED, ANSWER, RESIZE, STAY, ALIVE, PAGE_CLOSE = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
OUTPUT, KEEPALIVE, CLOSE = 0x81, 0x82, 0x83

BLOCK = 128
TAG = 16
BODY_MAX = 32_768
CELLS_MAX = 1000


def pad(kind: int, body: bytes) -> bytes:
    plain = bytes([kind]) + len(body).to_bytes(2, "big") + body
    return plain + bytes(-len(plain) % BLOCK)


def unpad(plain: bytes) -> tuple[int, bytes]:
    """ValueError unless it is what `pad` makes, byte for byte."""
    body = plain[3 : 3 + int.from_bytes(plain[1:3], "big")]
    if not plain or pad(plain[0], body) != plain:
        raise ValueError("padding")
    return plain[0], body


class Seal:
    """AES-256-GCM with a counter: the first is 1, and none is ever used twice."""

    def __init__(self, key: bytes) -> None:
        self._cipher = AESGCM(key)
        self._counter = 0

    def _nonce(self) -> bytes:
        self._counter += 1
        return self._counter.to_bytes(12, "big")

    def seal(self, plain: bytes) -> bytes:
        return self._cipher.encrypt(self._nonce(), plain, None)

    def open(self, sealed: bytes) -> bytes:
        return self._cipher.decrypt(self._nonce(), sealed, None)


def read_size(body: bytes) -> tuple[int, int]:
    """The columns and the rows of a resize."""
    return int.from_bytes(body[:2], "big"), int.from_bytes(body[2:], "big")


def _is_text(body: bytes) -> bool:
    return 1 <= len(body) <= BODY_MAX


def check_output(data: bytes) -> None:
    if not _is_text(data):
        raise ValueError("an output is 1 to 32,768 bytes")


def _is_size(body: bytes) -> bool:
    return len(body) == 4 and all(1 <= n <= CELLS_MAX for n in read_size(body))


def _is_empty(body: bytes) -> bool:
    return not body


FROM_PAGE: dict[int, Callable[[bytes], bool]] = {
    TYPED: _is_text,
    ANSWER: _is_text,
    RESIZE: _is_size,
    STAY: _is_empty,
    ALIVE: lambda body: len(body) == 4,
    PAGE_CLOSE: _is_empty,
}


class PageFrames:
    """Opens what the page sends, in order. Fault, once and for all, at the first
    thing that is not as the protocol says."""

    def __init__(self, key: bytes) -> None:
        self._seal = Seal(key)
        self._last: int | None = None
        self._broken = False

    def open(self, sealed: bytes) -> tuple[int, bytes]:
        if self._broken or self._last == PAGE_CLOSE:
            raise Fault("a frame after the end")
        try:
            kind, body = unpad(self._seal.open(sealed))
        except (InvalidTag, ValueError):
            self._broken = True
            raise Fault("a frame that does not open") from None
        good = FROM_PAGE.get(kind)
        if good is None or not good(body) or (self._last is None and kind != RESIZE):
            self._broken = True
            raise Fault("a frame that says nothing we know")
        self._last = kind
        return kind, body


class MachineFrames:
    """Seals what the machine sends. A mistake here is ours: ValueError."""

    def __init__(self, key: bytes) -> None:
        self._seal = Seal(key)
        self._last: int | None = None

    def _add(self, kind: int, body: bytes) -> bytes:
        if self._last == CLOSE or (self._last is None and kind != KEEPALIVE):
            raise ValueError("not the time for this frame")
        self._last = kind
        return self._seal.seal(pad(kind, body))

    def output(self, data: bytes) -> bytes:
        check_output(data)
        return self._add(OUTPUT, data)

    def keepalive(self, idle: int, left: int) -> bytes:
        return self._add(KEEPALIVE, idle.to_bytes(4, "big") + left.to_bytes(4, "big"))

    def close(self, reason: int) -> bytes:
        return self._add(CLOSE, bytes([reason]))
