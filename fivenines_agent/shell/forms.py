"""Sections 1 and 2 of the protocol: how bytes, names and keys are written."""

import base64
import hashlib
import json
import re
from collections import Counter
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

CURVE = ec.SECP256R1()

LABEL_HELLO = b"fivenines-shell/hello\0"
LABEL_REQUEST = b"fivenines-shell/request\0"
LABEL_RECORDING = b"fivenines-shell/recording\0"
LABEL_RECORDING_END = b"fivenines-shell/recording-end\0"
LABEL_CODE = b"fivenines-shell/code\0"
LABEL_RECORDING_KEY = b"fivenines-shell/recording-key\0"

PERSON = re.compile(r"[a-z][a-z0-9-]{0,23}")
USER = re.compile("shell-" + PERSON.pattern)
NAME = re.compile(r"[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?")
SESSION = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
KEY_LINE = re.compile(r"p256:([A-Za-z0-9+/]+={0,2}) (" + PERSON.pattern + ")")

KEYS_MAX = 50

CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE_ROUNDS = 600_000


class Fault(Exception):
    """The other end broke a rule of the protocol: the session is over."""


def to_base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def from_base64url(text: str) -> bytes:
    """ValueError for any spelling but the one to_base64url writes."""
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if to_base64url(data) != text:
        raise ValueError("not base64url")
    return data


def load_point(data: bytes) -> ec.EllipticCurvePublicKey:
    """ValueError unless it is 04 || X || Y, on the curve."""
    if len(data) != 65 or data[0] != 4:
        raise ValueError("not a point of 65 bytes")
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, data)


def point_of(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def _members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("a member is named twice")
    return members


def _no_constant(text: str) -> None:
    raise ValueError(text + " is not JSON")


def strict_json(data: bytes) -> dict[str, Any]:
    """The object `data` holds; ValueError for anything else.

    Its numbers keep the type they are written in: 60.0 is a float here, and
    `type(x) is int` tells it from 60 and from true.
    """
    try:
        value = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_members,
            parse_constant=_no_constant,
        )
    except RecursionError:
        raise ValueError("nested too deep") from None
    if type(value) is not dict:
        raise ValueError("not an object")
    return value


def write_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def fingerprint(point: bytes) -> str:
    return to_base64url(hashlib.sha256(point).digest())


def read_key_line(line: str) -> tuple[bytes, str]:
    """The point and the person's label of one line of `authorized_keys`."""
    parts = KEY_LINE.fullmatch(line)
    if parts is None:
        raise ValueError("not a line p256:<key> <label>")
    point = base64.b64decode(parts[1], validate=True)
    if base64.b64encode(point).decode("ascii") != parts[1]:
        raise ValueError("not base64")
    load_point(point)
    return point, parts[2]


def read_authorized_keys(data: bytes) -> tuple[list[tuple[bytes, str]], list[int]]:
    """The keys of the file, and the numbers of the lines to log. A point on two
    lines is not used: nobody can say which label is the person's."""
    found: list[tuple[int, tuple[bytes, str] | None]] = []
    for number, line in enumerate(data.split(b"\n"), 1):
        if line and line[:1] != b"#":
            try:
                found.append((number, read_key_line(line.decode("utf-8"))))
            except ValueError:
                found.append((number, None))
    times = Counter(key[0] for _, key in found if key)
    keys: list[tuple[bytes, str]] = []
    logged: list[int] = []
    for number, key in found:
        if key and times[key[0]] == 1 and len(keys) < KEYS_MAX:
            keys.append(key)
        else:
            logged.append(number)
    return keys, logged


def write_key_line(point: bytes, label: str) -> str:
    return f"p256:{base64.b64encode(point).decode('ascii')} {label}"


def machine_code(point: bytes, name: str) -> str:
    """What a person compares to know the machine: XXXX-XXXX-XXXX."""
    raw = hashlib.pbkdf2_hmac(
        "sha256", point, LABEL_CODE + name.encode("ascii"), CODE_ROUNDS, 8
    )
    number = int.from_bytes(raw, "big") >> 4
    text = "".join(CODE_ALPHABET[number >> shift & 31] for shift in range(55, -1, -5))
    return "-".join((text[:4], text[4:8], text[8:]))
