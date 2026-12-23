"""Everything a session needs, loaded before it begins.

A session outlives the release it was started from: an update can delete that
directory under it. So each function is used once at the start, then any import
is refused: one that is missing here fails in every test, not once a year.
"""

import hashlib
import sys
from collections.abc import Callable, Sequence
from importlib.machinery import ModuleSpec
from types import ModuleType

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent.shell.forms import (
    CURVE,
    LABEL_REQUEST,
    fingerprint,
    from_base64url,
    point_of,
    strict_json,
    to_base64url,
    write_json,
)
from fivenines_agent.shell.frames import ALIVE, PAGE_CLOSE, RESIZE, TYPED, Seal, pad
from fivenines_agent.shell.handshake import HELLO, REQUEST, Account, Offer
from fivenines_agent.shell.session import CLOSED_BY_PERSON, Session
from fivenines_agent.shell.storage import STORED
from fivenines_agent.shell.transport import FRAME
from fivenines_agent.shell.webauthn import Site

SESSION = "00000000-0000-4000-8000-000000000000"
SITE = Site("rehearsal.invalid", "https://rehearsal.invalid")


class NoMoreImports:
    """The first finder that Python asks. A module that is loaded already is
    never looked for, so only a new one comes here."""

    def __init__(self, log: Callable[[str], None]) -> None:
        self._say = log

    def find_spec(
        self,
        name: str,
        path: Sequence[str] | None = None,
        target: ModuleType | None = None,
    ) -> ModuleSpec | None:
        self._say(f"a late import was refused: {name}")
        raise ImportError(f"{name}: no import is allowed once a session began")


def refuse_imports(log: Callable[[str], None]) -> None:
    sys.meta_path.insert(0, NoMoreImports(log))


def _request(passkey: ec.EllipticCurvePrivateKey, hello: bytes) -> bytes:
    """What a page answers to a hello."""
    said = strict_json(hello)
    page_key = ec.generate_private_key(CURVE).public_key()
    text = write_json(
        {
            "v": 1,
            "action": "shell.open",
            "session": SESSION,
            "hello": fingerprint(hello),
            "nonce": said["nonce"],
            "machine": fingerprint(from_base64url(said["identity"])),
            "once_key": said["once_key"],
            "page_key": to_base64url(point_of(page_key)),
            "name": said["name"],
            "user": said["accounts"][0]["user"],
            "sudo": False,
            "max_minutes": 1,
        }
    ).encode("ascii")
    challenge = to_base64url(hashlib.sha256(LABEL_REQUEST + text).digest())
    client = write_json(
        {"type": "webauthn.get", "challenge": challenge, "origin": SITE.origin}
    ).encode("ascii")
    # The site, the person present and verified, a counter of 0.
    authenticator = hashlib.sha256(SITE.rp_id.encode("ascii")).digest()
    authenticator += b"\x05" + bytes(4)
    signed = authenticator + hashlib.sha256(client).digest()
    signature = passkey.sign(signed, ec.ECDSA(hashes.SHA256()))
    request = REQUEST + point_of(passkey.public_key())
    for part in (authenticator, client, signature, text):
        request += len(part).to_bytes(2, "big") + part
    return request


def rehearse() -> None:
    """One whole session of this program with itself, in memory: with keys made
    for it, no file, no connection and no terminal. It raises if any part of it
    does not work here."""
    identity, passkey, recipient = (ec.generate_private_key(CURVE) for _ in range(3))
    people = [Account(point_of(passkey.public_key()), "shell-rehearsal", False)]
    offer = Offer(identity, SESSION, "rehearsal", people, 1, 1, SITE)
    hello = offer.message[len(HELLO) + 64 :]
    opened = offer.answer(_request(passkey, hello), people)
    session = Session(opened, identity, recipient.public_key(), 0.0)
    page = Seal(opened.key_from_page)

    def send(number: int, kind: int, body: bytes = b"") -> None:
        head = bytes([FRAME]) + number.to_bytes(8, "big")
        session.page_message(0.0, head + page.seal(pad(kind, body)))

    send(1, RESIZE, (120 << 16 | 40).to_bytes(4, "big"))
    send(2, ALIVE, (60).to_bytes(4, "big"))
    session.store_message(0.0, bytes([STORED]) + bytes(8))
    session.terminal_started(0.0, 0)
    # A character that is cut, then one that is no character.
    for piece in (b"rehearsal \xe2\x82", b"\xac \xff\r\n"):
        session.output(0.0, piece)
    send(3, TYPED, b"exit\r")
    send(4, PAGE_CLOSE)
    session.last_output(0.0, b"bye")
    session.seal(0.0)
    if session.reason != CLOSED_BY_PERSON or not session.recording_hash:
        raise RuntimeError("the rehearsal of a session did not end as it must")
