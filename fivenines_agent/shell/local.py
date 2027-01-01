"""What the agent and the root side say to each other on a unix socket.

A message is its type (1 byte), the length of its content (4 bytes, big-endian)
and its content. Below 0x80 it is a message of the relay, which the agent
copies; from 0x80 up it never leaves the machine. Either end can be one version
older than the other, so none of this can change.
"""

import re
import socket
import struct
import uuid

from fivenines_agent.shell.forms import Fault

LOCAL = 0x80
START, STATUS, REPORT, CONNECTED, LOST, DIAL, HANG_UP = range(LOCAL, LOCAL + 7)
PROVE = LOCAL + 7  # never the agent's: root's own programs ask it (`proof.py`)

# The two connections of a session that the agent holds.
MACHINE, RECORDING = 1, 2

CONTENT_MAX = 65_535
HEAD = 5
REASON = re.compile(r"[a-z0-9_]{0,64}")


def pack(message: bytes) -> bytes:
    """`message` is the type, then the content: the relay's own form."""
    if not 1 <= len(message) <= 1 + CONTENT_MAX:
        raise ValueError("a message of this size cannot be sent")
    return message[:1] + (len(message) - 1).to_bytes(4, "big") + message[1:]


def dial(which: int) -> bytes:
    return bytes([DIAL, which])


def hang_up(which: int, code: int, reason: str) -> bytes:
    if not REASON.fullmatch(reason):
        raise ValueError("not a reason")
    return bytes([HANG_UP, which]) + code.to_bytes(2, "big") + reason.encode("ascii")


class Reader:
    """Cuts what arrives into messages, whatever way it was cut."""

    def __init__(self) -> None:
        self._waits = bytearray()

    def feed(self, data: bytes) -> list[bytes]:
        self._waits += data
        messages = []
        while len(self._waits) >= HEAD:
            size = int.from_bytes(self._waits[1:HEAD], "big")
            if size > CONTENT_MAX:
                raise Fault("a local message is too long")
            if len(self._waits) < HEAD + size:
                break
            messages.append(bytes(self._waits[:1] + self._waits[HEAD : HEAD + size]))
            del self._waits[: HEAD + size]
        return messages


def side(message: bytes) -> int | None:
    """Which connection a message of the relay belongs to, None for one of ours."""
    if message[0] >= LOCAL:
        return None
    return RECORDING if 0x20 <= message[0] <= 0x2F else MACHINE


def read_start(message: bytes) -> str:
    """The session's id. It comes as raw bytes and never as a text: a file is
    named after it."""
    if len(message) != 17:
        raise Fault("not the id of a session")
    return str(uuid.UUID(bytes=message[1:]))


def read_connected(message: bytes) -> int:
    if len(message) != 2 or message[1] not in (MACHINE, RECORDING):
        raise Fault("not a connection of a session")
    return message[1]


def read_lost(message: bytes) -> tuple[int, int, str]:
    """The connection, the code of its close, and its reason. The reason comes
    from the network: one that is not a plain word is left out."""
    which = read_connected(message[:2])
    if len(message) < 4:
        raise Fault("a loss without a code")
    reason = message[4:].decode("ascii", "replace")
    code = int.from_bytes(message[2:4], "big")
    return which, code, reason if REASON.fullmatch(reason) else ""


def receive(connection: socket.socket) -> bytes:
    """What has arrived, b"" at the end. The room for a file descriptor is none:
    the kernel then installs none, and says that one was dropped."""
    data, _, flags, _ = connection.recvmsg(65_536)
    if flags & socket.MSG_CTRUNC:
        raise Fault("a file descriptor was passed")
    return data


def peer_uid(connection: socket.socket) -> int:
    """The user of the process that connected, as the kernel saw it then."""
    size = struct.calcsize("3i")
    said = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size)
    return struct.unpack("3i", said)[1]
