"""The passkey's signature of a request: section 5 of the protocol, up to the challenge."""

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent.shell.forms import load_point, strict_json, to_base64url

AUTHENTICATOR_DATA_SIZE = 37
USER_PRESENT = 0x01
USER_VERIFIED = 0x04
MAY_BE_COPIED = 0x08
IS_COPIED = 0x10
MORE_FOLLOWS = 0xC0


class Refused(Exception):
    """The request is refused; `word` is what the page is told."""

    def __init__(self, word: str) -> None:
        super().__init__(word)
        self.word = word


@dataclass(frozen=True)
class Site:
    """Where the page lives: from the machine's own settings, never from the network."""

    rp_id: str
    origin: str


def _signed_by(point: bytes, signature: bytes, message: bytes) -> bool:
    try:
        # It takes the shortest DER only: the vectors hold the library to it.
        load_point(point).verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def check_assertion(
    point: bytes,
    authenticator_data: bytes,
    client_data: bytes,
    signature: bytes,
    challenge: bytes,
    site: Site,
) -> None:
    """Refused, with the first word that applies, unless `point` signed `challenge` on `site`."""
    signed = authenticator_data + hashlib.sha256(client_data).digest()
    if not _signed_by(point, signature, signed):
        raise Refused("signature")
    try:
        client = strict_json(client_data)
    except ValueError:
        raise Refused("webauthn_client_data") from None
    flags = authenticator_data[32]
    # Members that are not named here are left alone: browsers add some, on purpose.
    for word, wrong in (
        ("webauthn_type", client.get("type") != "webauthn.get"),
        ("webauthn_origin", client.get("origin") != site.origin),
        (
            "webauthn_cross_origin",
            client.get("crossOrigin", False) is not False or "topOrigin" in client,
        ),
        (
            "webauthn_rp",
            authenticator_data[:32] != hashlib.sha256(site.rp_id.encode()).digest(),
        ),
        ("webauthn_user_present", not flags & USER_PRESENT),
        ("webauthn_user_verified", not flags & USER_VERIFIED),
        (
            "webauthn_flags",
            flags & MORE_FOLLOWS or (flags & IS_COPIED and not flags & MAY_BE_COPIED),
        ),
        ("challenge", client.get("challenge") != to_base64url(challenge)),
    ):
        if wrong:
            raise Refused(word)
