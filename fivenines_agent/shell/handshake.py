"""The hello, the request and the keys: sections 4 to 6 of the protocol."""

import hashlib
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from fivenines_agent.shell.forms import (
    CURVE,
    KEYS_MAX,
    LABEL_HELLO,
    LABEL_REQUEST,
    NAME,
    SESSION,
    fingerprint,
    from_base64url,
    load_point,
    point_of,
    strict_json,
    to_base64url,
    write_json,
)
from fivenines_agent.shell.signing import sign
from fivenines_agent.shell.webauthn import (
    AUTHENTICATOR_DATA_SIZE,
    Refused,
    Site,
    check_assertion,
)

VERSION = 1
HELLO, REQUEST, REFUSAL = b"\x01", b"\x02", b"\x03"
MESSAGE_MAX = 8192
MAX_MINUTES = 1440
CLIENT_DATA_MAX, SIGNATURE_MAX, REQUEST_JSON_MAX = 2048, 72, 4096


@dataclass(frozen=True)
class Account:
    """One line of `authorized_keys`, and what root gave to its account."""

    point: bytes
    user: str
    sudo: bool


@dataclass(frozen=True)
class Opened:
    """What the person signed, and the machine accepted."""

    session: str
    name: str
    account: Account
    max_minutes: int
    idle_minutes: int
    key_from_page: bytes
    key_to_page: bytes


def refusal(word: str) -> bytes:
    return REFUSAL + word.encode("ascii")


def session_keys(shared: bytes, challenge: bytes, version: int) -> tuple[bytes, bytes]:
    """The key of what the page sends, and the key of what the machine sends."""

    def derive(way: str) -> bytes:
        info = f"fivenines-shell/{version} {way}".encode("ascii")
        return HKDF(hashes.SHA256(), 32, challenge, info).derive(shared)

    return derive("page to machine"), derive("machine to page")


def cut_request(message: bytes) -> list[bytes]:
    """The point, the authenticator data, the client data, the signature and the
    JSON of a request; ValueError when it does not cut into those."""
    if not 67 <= len(message) <= MESSAGE_MAX or message[:1] != REQUEST:
        raise ValueError("not a request")
    parts, at = [message[1:66]], 66
    for least, most in (
        (AUTHENTICATOR_DATA_SIZE, AUTHENTICATOR_DATA_SIZE),
        (1, CLIENT_DATA_MAX),
        (1, SIGNATURE_MAX),
        (1, REQUEST_JSON_MAX),
    ):
        size = int.from_bytes(message[at : at + 2], "big")
        part = message[at + 2 : at + 2 + size]
        if not least <= size <= most or len(part) != size:
            raise ValueError("a part is not of its size")
        parts.append(part)
        at += 2 + size
    if at != len(message):
        raise ValueError("something after the last part")
    return parts


class Offer:
    """One hello, and the one request it takes."""

    def __init__(
        self,
        identity: ec.EllipticCurvePrivateKey,
        session: str,
        name: str,
        accounts: Sequence[Account],
        max_minutes: int,
        idle_minutes: int,
        site: Site,
        once: ec.EllipticCurvePrivateKey | None = None,
        nonce: bytes | None = None,
    ) -> None:
        """`once` and `nonce` are for the vectors: they are drawn when left out."""
        if not (
            SESSION.fullmatch(session)
            and NAME.fullmatch(name)
            and 1 <= len(accounts) <= KEYS_MAX
            and len({account.point for account in accounts}) == len(accounts)
            and 1 <= max_minutes <= MAX_MINUTES
            and 1 <= idle_minutes <= MAX_MINUTES
        ):
            raise ValueError("a hello cannot say this")
        self.accounts = tuple(accounts)
        self._site = site
        self._once: ec.EllipticCurvePrivateKey | None = once or ec.generate_private_key(
            CURVE
        )
        machine = point_of(identity.public_key())
        self._hello: dict[str, Any] = {
            "v": VERSION,
            "session": session,
            "nonce": to_base64url(nonce or secrets.token_bytes(32)),
            "identity": to_base64url(machine),
            "once_key": to_base64url(point_of(self._once.public_key())),
            "name": name,
            "accounts": [
                {
                    "key": fingerprint(account.point),
                    "user": account.user,
                    "sudo": account.sudo,
                }
                for account in accounts
            ],
            "max_minutes": max_minutes,
            "idle_minutes": idle_minutes,
        }
        text = write_json(self._hello).encode("ascii")
        self._machine = fingerprint(machine)
        self._hash = to_base64url(hashlib.sha256(text).digest())
        self.message = HELLO + sign(identity, LABEL_HELLO + text) + text
        if len(self.message) > MESSAGE_MAX:
            raise ValueError("a hello cannot be this long")

    def answer(self, message: bytes, accounts: Sequence[Account]) -> Opened:
        """What the request opens, or Refused. Whatever the answer, no other is taken.

        `accounts` is read again now: a key taken out since the hello opens nothing.
        """
        once, self._once = self._once, None
        if once is None:
            raise Refused("error")
        try:
            point, authenticator_data, client_data, signature, text = cut_request(
                message
            )
        except ValueError:
            raise Refused("malformed") from None
        account = {one.point: one for one in accounts}.get(point)
        if account is None:
            raise Refused("key_unknown")
        challenge = hashlib.sha256(LABEL_REQUEST + text).digest()
        check_assertion(
            point, authenticator_data, client_data, signature, challenge, self._site
        )
        version, max_minutes, page = self._read(text, account)
        shared = once.exchange(ec.ECDH(), page)
        from_page, to_page = session_keys(shared, challenge, version)
        return Opened(
            session=self._hello["session"],
            name=self._hello["name"],
            account=account,
            max_minutes=max_minutes,
            idle_minutes=self._hello["idle_minutes"],
            key_from_page=from_page,
            key_to_page=to_page,
        )

    def _read(
        self, text: bytes, account: Account
    ) -> tuple[int, int, ec.EllipticCurvePublicKey]:
        hello = self._hello
        expected = {
            "action": "shell.open",
            "session": hello["session"],
            "hello": self._hash,
            "nonce": hello["nonce"],
            "machine": self._machine,
            "once_key": hello["once_key"],
            "name": hello["name"],
            "user": account.user,
            "sudo": account.sudo,
        }
        types: dict[str, type] = {k: type(value) for k, value in expected.items()}
        types |= {"v": int, "max_minutes": int, "page_key": str}
        try:
            request = strict_json(text)
        except ValueError:
            raise Refused("request_form") from None
        if {member: type(value) for member, value in request.items()} != types:
            raise Refused("request_form")
        if not 1 <= request["v"] <= hello["v"]:
            raise Refused("request_version")
        for member, value in expected.items():
            if request[member] != value:
                raise Refused("request_" + member)
        if not 1 <= request["max_minutes"] <= hello["max_minutes"]:
            raise Refused("request_max_minutes")
        try:
            page = load_point(from_base64url(request["page_key"]))
        except ValueError:
            raise Refused("request_page_key") from None
        return request["v"], request["max_minutes"], page
