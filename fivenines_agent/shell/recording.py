"""What the terminal showed, signed, then sealed: sections 9 and 10 of the protocol."""

import codecs
import hashlib
import math
import secrets
import uuid

from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent.shell.forms import (
    LABEL_RECORDING,
    LABEL_RECORDING_END,
    LABEL_RECORDING_KEY,
    point_of,
    to_base64url,
    write_json,
)
from fivenines_agent.shell.frames import BODY_MAX, Seal, pad
from fivenines_agent.shell.signing import sign

MAGIC = b"FNSHELL1"
MORE, LAST = 0x01, 0x02
MARKS = ("connection_lost", "connection_back", "near_limit", "output_left_out")
SUITE = hpke.Suite(hpke.KEM.P256, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


class Characters:
    """Bytes read as UTF-8, however they are cut, as a browser reads them: with a
    U+FFFD as soon as nothing that follows can make a character."""

    def __init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def read(self, data: bytes, last: bool = False) -> str:
        text = self._decoder.decode(data, last)
        held, _ = self._decoder.getstate()
        if held[:1] == b"\xed" and held[1:] >= b"\xa0":
            # The one beginning that Python keeps, and no character has.
            text += self._decoder.decode(b"", True)
        return text

    @property
    def waits(self) -> bool:
        """For the end of a character."""
        return bool(self._decoder.getstate()[0])


class Text:
    """The recording as text: asciicast v3, with the machine's signatures."""

    def __init__(
        self,
        identity: ec.EllipticCurvePrivateKey,
        session: str,
        name: str,
        user: str,
        size: tuple[int, int],
        started: float,
        timestamp: int,
    ) -> None:
        self._identity = identity
        self._started = started
        self._last_ms = 0
        self._characters = Characters()
        self._hash = hashlib.sha256()
        self._waiting: list[bytes] = []
        self._line(
            write_json(
                {
                    "version": 3,
                    "term": {
                        "cols": size[0],
                        "rows": size[1],
                        "type": "xterm-256color",
                    },
                    "timestamp": timestamp,
                    "fivenines": {
                        "v": 1,
                        "session": session,
                        "name": name,
                        "user": user,
                        "machine": to_base64url(point_of(identity.public_key())),
                    },
                }
            )
        )

    def _line(self, text: str) -> None:
        line = text.encode("utf-8") + b"\n"
        self._hash.update(line)
        self._waiting.append(line)

    def _event(self, now: float, code: str, text: str) -> None:
        # Rounded from the start, then subtracted: the errors do not add up.
        ms = max(self._last_ms, math.floor((now - self._started) * 1000 + 0.5))
        after, self._last_ms = ms - self._last_ms, ms
        self._line(f'[{after // 1000}.{after % 1000:03d},"{code}",{write_json(text)}]')

    def output(self, now: float, data: bytes) -> None:
        text = self._characters.read(data)
        if text:
            self._event(now, "o", text)

    @property
    def is_inside_a_character(self) -> bool:
        return self._characters.waits

    def resize(self, now: float, size: tuple[int, int]) -> None:
        self._event(now, "r", f"{size[0]}x{size[1]}")

    def mark(self, now: float, word: str) -> None:
        if word not in MARKS:
            raise ValueError("not a mark")
        self._event(now, "m", word)

    def _cut(self, now: float) -> None:
        """What a character that is not whole shows, now that its end is not read."""
        if rest := self._characters.read(b"", last=True):
            self._event(now, "o", rest)

    def left_out(self, now: float) -> None:
        """The two sides of what is missing never make one character."""
        self._cut(now)
        self.mark(now, "output_left_out")

    def _sign(self, now: float, label: bytes) -> None:
        signature = sign(self._identity, label + self._hash.digest())
        self._event(now, "s", to_base64url(signature))

    def sign(self, now: float) -> None:
        self._sign(now, LABEL_RECORDING)

    def end(self, now: float) -> str:
        """The last lines. The hash of the whole text, for the machine's own log."""
        self._cut(now)
        self._sign(now, LABEL_RECORDING_END)
        return self._hash.hexdigest()

    def take(self) -> bytes:
        """What was written since the last time."""
        text, self._waiting = b"".join(self._waiting), []
        return text


class SealedFile:
    """The bytes that leave the machine: only the recipient's key opens them."""

    def __init__(
        self,
        recipient: ec.EllipticCurvePublicKey,
        session: str,
        machine: bytes,
        key: bytes | None = None,
    ) -> None:
        """`key` is for the vectors: it is drawn when left out."""
        key = key or secrets.token_bytes(32)
        about = (
            MAGIC
            + hashlib.sha256(point_of(recipient)).digest()[:8]
            + uuid.UUID(session).bytes
            + hashlib.sha256(machine).digest()
        )
        self.head = about + SUITE.encrypt(key, recipient, LABEL_RECORDING_KEY + about)
        self._seal = Seal(key)
        self._over = False

    def chunk(self, text: bytes, last: bool = False) -> bytes:
        if self._over or not 1 <= len(text) <= BODY_MAX:
            raise ValueError("a chunk cannot be this")
        self._over = last
        sealed = self._seal.seal(pad(LAST if last else MORE, text))
        return len(sealed).to_bytes(2, "big") + sealed
