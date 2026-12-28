"""The protocol of the remote shell, written a second time, to make its vectors.

docs/remote-shell-protocol.md is the specification. This file is its plainest
translation: it builds tests/fixtures/remote_shell/protocol.json, which the
machine's side and the page are both tested with. It shares no code with the
program it judges, and is never shipped.

    poetry run python tests/remote_shell_reference.py          # writes the file

Same input, same bytes: the keys come from fixed words and the signatures are
the deterministic ones of RFC 6979, so a change of the file is a change of the
protocol. Every key here is a TEST key, used nowhere else.
"""

import hashlib
import hmac
import json
import os
import re
import struct
import sys
from base64 import b64decode, b64encode, urlsafe_b64encode
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "fixtures",
    "remote_shell",
    "protocol.json",
)

LABEL_HELLO = b"fivenines-shell/hello\0"
LABEL_REQUEST = b"fivenines-shell/request\0"
LABEL_RECORDING = b"fivenines-shell/recording\0"
LABEL_RECORDING_END = b"fivenines-shell/recording-end\0"
LABEL_CODE = b"fivenines-shell/code\0"
LABEL_SEALED = b"fivenines-shell/recording-key\0"
INFO = {
    "page": b"fivenines-shell/1 page to machine",
    "machine": b"fivenines-shell/1 machine to page",
}
CODE_ROUNDS = 600_000
CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

HELLO, REQUEST, REFUSAL, FRAME, ACK = 0x01, 0x02, 0x03, 0x10, 0x11
DATA, END, STORED = 0x20, 0x21, 0x22
KINDS = {
    "page": {
        "typed": 0x01,
        "answer": 0x02,
        "resize": 0x03,
        "stay": 0x04,
        "alive": 0x05,
        "close": 0x06,
    },
    "machine": {"output": 0x81, "keepalive": 0x82, "close": 0x83},
}
TEXT = ("typed", "answer", "output")
MAX_TEXT = 32_768
BLOCK = 128

MAGIC = b"FNSHELL1"
MORE, LAST = 0x01, 0x02
MAX_LINE = 262_144  # of a recording, its line feed included
MAX_WAIT = 1_000_000_000  # seconds, between two of its lines
MAX_SIGNATURES = 1_000  # in one recording, the last included

LABEL = r"[a-z][a-z0-9-]{0,23}"
NAME = r"[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
HELLO_MEMBERS = {
    "v": int,
    "session": str,
    "nonce": str,
    "identity": str,
    "once_key": str,
    "name": str,
    "accounts": list,
    "max_minutes": int,
    "idle_minutes": int,
}
REQUEST_MEMBERS = {
    "v": int,
    "action": str,
    "session": str,
    "hello": str,
    "nonce": str,
    "machine": str,
    "once_key": str,
    "page_key": str,
    "name": str,
    "user": str,
    "sudo": bool,
    "max_minutes": int,
}


# --- small pieces -----------------------------------------------------------


def b64u(data: bytes) -> str:
    return urlsafe_b64encode(data).decode().rstrip("=")


def un64u(text: str, size: int) -> bytes | None:
    """The bytes, or None unless `text` is their one and only spelling."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        return None
    try:
        data = b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except ValueError:
        return None
    return data if len(data) == size and b64u(data) == text else None


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def fixed_key(word: str) -> ec.EllipticCurvePrivateKey:
    number = int.from_bytes(sha(b"fivenines test vector: " + word.encode()), "big")
    return ec.derive_private_key(number, ec.SECP256R1())


def scalar(key: ec.EllipticCurvePrivateKey) -> str:
    return key.private_numbers().private_value.to_bytes(32, "big").hex()


def point(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def on_curve(data: bytes | None) -> bool:
    if data is None or len(data) != 65 or data[0] != 4:
        return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
    except ValueError:
        return False
    return True


def sign_der(key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    return key.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))


def sign_raw(key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    r, s = decode_dss_signature(sign_der(key, message))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def check_der(public: bytes, signature: bytes, message: bytes) -> bool:
    try:
        if encode_dss_signature(*decode_dss_signature(signature)) != signature:
            return False
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public).verify(
            signature, message, ec.ECDSA(hashes.SHA256())
        )
    except (ValueError, InvalidSignature):
        return False
    return True


def check_raw(public: bytes, signature: bytes, message: bytes) -> bool:
    if len(signature) != 64:
        return False
    r, s = (int.from_bytes(x, "big") for x in (signature[:32], signature[32:]))
    return check_der(public, encode_dss_signature(r, s), message)


def read_object(data: bytes) -> dict[str, Any] | None:
    """A JSON object with no member named twice, or None."""

    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len({k for k, _ in pairs}) != len(pairs):
            raise ValueError("a member named twice")
        return dict(pairs)

    def no_constant(word: str) -> None:
        raise ValueError(word)

    try:
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=once, parse_constant=no_constant
        )
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def compact(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode()


def code(identity: bytes, name: str) -> str:
    raw = hashlib.pbkdf2_hmac(
        "sha256", identity, LABEL_CODE + name.encode(), CODE_ROUNDS, 8
    )
    bits = int.from_bytes(raw, "big") >> 4
    text = "".join(CODE_ALPHABET[(bits >> 5 * i) & 31] for i in range(11, -1, -1))
    return "-".join((text[:4], text[4:8], text[8:]))


def typed_code(text: str) -> str | None:
    """What a person typed, in the printed form; None when it is no code."""
    text = re.sub(r"[ -]", "", text)
    if not re.fullmatch(r"[0-9A-Za-z]{12}", text):
        return None
    text = text.upper().replace("O", "0").replace("I", "1").replace("L", "1")
    if "U" in text:
        return None
    return "-".join((text[:4], text[4:8], text[8:]))


def key_line(line: str) -> tuple[bytes, str] | None:
    m = re.fullmatch(rf"p256:([A-Za-z0-9+/]{{87}}=) ({LABEL})", line)
    if not m:
        return None
    data = b64decode(m[1])
    if b64encode(data).decode() != m[1] or not on_curve(data):
        return None
    return data, m[2]


def authorized_keys(data: bytes) -> tuple[list[tuple[bytes, str]], list[int]]:
    """The keys of the file, and the numbers of the lines to log."""
    found, logged = [], []
    for number, line in enumerate(data.split(b"\n"), 1):
        if not line or line[:1] == b"#":
            continue
        try:
            found.append((number, key_line(line.decode())))
        except UnicodeDecodeError:
            found.append((number, None))
    points = [key[0] for _, key in found if key]
    keys: list[tuple[bytes, str]] = []
    for number, key in found:
        if key and points.count(key[0]) == 1 and len(keys) < 50:
            keys.append(key)
        else:
            logged.append(number)
    return keys, logged


# --- the messages -----------------------------------------------------------


def read_message(sender: str, when: str, message: bytes) -> dict[str, Any] | None:
    """What a message is, or None: a fault. The hello and the request are read
    further by their own rules."""
    size, kind = len(message), message[0] if message else None
    if (sender, when) == ("machine", "hello") and kind == HELLO:
        return {"type": "hello"} if 67 <= size <= 8192 else None
    if (sender, when) == ("page", "request") and kind == REQUEST:
        return {"type": "request"} if 67 <= size <= 8192 else None
    if sender == "machine" and when in ("hello", "answer") and kind == REFUSAL:
        word = re.fullmatch(rb"[a-z_]{1,64}", message[1:])
        return {"type": "refusal", "word": word[0].decode()} if word else None
    if sender in KINDS and when in ("answer", "session") and kind == FRAME:
        if sender == "page" and when == "answer" or not 10 <= size <= 65_536:
            return None
        return {"type": "frame", "number": struct.unpack_from(">Q", message, 1)[0]}
    if sender in KINDS and when == "session" and kind == ACK and size == 9:
        return {"type": "ack", "number": struct.unpack(">Q", message[1:])[0]}
    if when != "recording":
        return None
    if sender == "machine" and kind == DATA and 10 <= size <= 65_536:
        offset = struct.unpack_from(">Q", message, 1)[0]
        return {"type": "recording data", "offset": offset, "bytes": message[9:].hex()}
    if sender == "machine" and kind == END and size == 10:
        total, reason = struct.unpack(">QB", message[1:])
        return {"type": "recording end", "total": total, "reason": reason}
    if sender == "server" and kind == STORED and size == 9:
        return {"type": "stored", "bytes": struct.unpack(">Q", message[1:])[0]}
    return None


# --- the hello --------------------------------------------------------------


def hello_message(key: ec.EllipticCurvePrivateKey, text: bytes) -> bytes:
    return bytes([HELLO]) + sign_raw(key, LABEL_HELLO + text) + text


def shape(value: dict[str, Any], members: dict[str, type]) -> bool:
    return all(type(value.get(name)) is kind for name, kind in members.items())


def hello_problems(message: bytes, session: str) -> list[str]:
    """Every reason for the page to refuse this hello, in the order it looks."""
    if not 67 <= len(message) <= 8192 or message[0] != HELLO:
        return ["size"]
    signature, text = message[1:65], message[65:]
    hello = read_object(text)
    if hello is None or type(hello.get("v")) is not int:
        return ["form"]
    if hello["v"] < 1:
        return ["version"]
    if not shape(hello, HELLO_MEMBERS):
        return ["form"]
    accounts = hello["accounts"]
    if (
        un64u(hello["nonce"], 32) is None
        or not re.fullmatch(NAME, hello["name"])
        or not 1 <= hello["max_minutes"] <= 1440
        or not 1 <= hello["idle_minutes"] <= 1440
        or not 1 <= len(accounts) <= 50
        or any(
            type(a) is not dict
            or not shape(a, {"key": str, "user": str, "sudo": bool})
            or un64u(a["key"], 32) is None
            or not re.fullmatch("shell-" + LABEL, a["user"])
            for a in accounts
        )
    ):
        return ["form"]
    identity = un64u(hello["identity"], 65)
    if not on_curve(identity) or not on_curve(un64u(hello["once_key"], 65)):
        return ["key"]
    assert identity is not None
    found = []
    if not check_raw(identity, signature, LABEL_HELLO + text):
        found.append("signature")
    if hello["session"] != session:
        found.append("session")
    return found


# --- the request ------------------------------------------------------------


def request_message(
    key: bytes, authenticator: bytes, client: bytes, signature: bytes, text: bytes
) -> bytes:
    out = bytes([REQUEST]) + key
    for part in (authenticator, client, signature, text):
        out += struct.pack(">H", len(part)) + part
    return out


def request_parts(message: bytes) -> tuple[bytes, list[bytes]] | None:
    if not 67 <= len(message) <= 8192 or message[0] != REQUEST:
        return None
    parts, at = [], 66
    for least, most in ((37, 37), (1, 2048), (1, 72), (1, 4096)):
        if len(message) < at + 2:
            return None
        size = struct.unpack_from(">H", message, at)[0]
        at += 2
        if not least <= size <= most or len(message) < at + size:
            return None
        parts.append(message[at : at + size])
        at += size
    return (message[1:66], parts) if at == len(message) else None


def request_problems(message: bytes, machine: dict[str, Any]) -> list[str]:
    """Every reason for the machine to refuse, in its order. It answers with
    the first; the vectors want exactly one."""
    cut = request_parts(message)
    if cut is None:
        return ["malformed"]
    key, (authenticator, client_text, signature, text) = cut
    account = machine["keys"].get(key)
    if account is None:
        return ["key_unknown"]
    found = []
    if not check_der(key, signature, authenticator + sha(client_text)):
        found.append("signature")
    client = read_object(client_text)
    if client is None:
        return found + ["webauthn_client_data"]
    flags = authenticator[32]
    for wrong, word in (
        (client.get("type") != "webauthn.get", "webauthn_type"),
        (client.get("origin") != machine["origin"], "webauthn_origin"),
        (
            client.get("crossOrigin", False) is not False or "topOrigin" in client,
            "webauthn_cross_origin",
        ),
        (authenticator[:32] != sha(machine["rp_id"].encode()), "webauthn_rp"),
        (not flags & 0x01, "webauthn_user_present"),
        (not flags & 0x04, "webauthn_user_verified"),
        (flags & 0xC0 or flags & 0x18 == 0x10, "webauthn_flags"),
        (client.get("challenge") != b64u(sha(LABEL_REQUEST + text)), "challenge"),
    ):
        if wrong:
            found.append(word)
    request = read_object(text)
    if (
        request is None
        or set(request) != set(REQUEST_MEMBERS)
        or not shape(request, REQUEST_MEMBERS)
    ):
        return found + ["request_form"]
    hello = json.loads(machine["hello"])
    if not 1 <= request["v"] <= hello["v"]:
        found.append("request_version")
    expected = {
        "action": "shell.open",
        "session": hello["session"],
        "hello": b64u(sha(machine["hello"])),
        "nonce": hello["nonce"],
        "machine": b64u(sha(machine["identity"])),
        "once_key": hello["once_key"],
        "name": hello["name"],
        "user": account["user"],
        "sudo": account["sudo"],
    }
    for name, value in expected.items():
        if request[name] != value:
            found.append("request_" + name)
    if not 1 <= request["max_minutes"] <= hello["max_minutes"]:
        found.append("request_max_minutes")
    if not on_curve(un64u(request["page_key"], 65)):
        found.append("request_page_key")
    return found


# --- the keys and the frames ------------------------------------------------


def derive(
    mine: ec.EllipticCurvePrivateKey, theirs: bytes, challenge: bytes
) -> dict[str, bytes]:
    shared = mine.exchange(
        ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), theirs)
    )
    return {
        who: HKDF(hashes.SHA256(), 32, salt=challenge, info=info).derive(shared)
        for who, info in INFO.items()
    }


def plaintext(kind: int, body: bytes) -> bytes:
    text = struct.pack(">BH", kind, len(body)) + body
    return text + bytes(-len(text) % BLOCK)


def seal(key: bytes, counter: int, text: bytes) -> bytes:
    return AESGCM(key).encrypt(bytes(4) + struct.pack(">Q", counter), text, None)


def frame(key: bytes, number: int, text: bytes, counter: int | None = None) -> bytes:
    counter = number if counter is None else counter
    return struct.pack(">BQ", FRAME, number) + seal(key, counter, text)


def open_frame(
    key: bytes, counter: int, sender: str, sealed: bytes
) -> tuple[str, bytes] | None:
    """The kind and the body, or None: the session is over."""
    try:
        text = AESGCM(key).decrypt(bytes(4) + struct.pack(">Q", counter), sealed, None)
    except InvalidTag:
        return None
    if not text or len(text) % BLOCK:
        return None
    kind, size = struct.unpack_from(">BH", text)
    body = text[3 : 3 + size]
    name = {v: k for k, v in KINDS[sender].items()}.get(kind)
    if name is None or plaintext(kind, body) != text:
        return None
    if name in TEXT:
        return (name, body) if 1 <= size <= MAX_TEXT else None
    if name == "resize":
        fine = size == 4 and all(1 <= x <= 1000 for x in struct.unpack(">HH", body))
        return (name, body) if fine else None
    fixed = {"keepalive": 8, "close": 1} if sender == "machine" else {"alive": 4}
    return (name, body) if size == fixed.get(name, 0) else None


# --- the transport ----------------------------------------------------------


def over_at(sender: str, kinds: list[str]) -> int | None:
    """The first frame that is a fault for its place, not for what it says."""
    first = {"page": "resize", "machine": "keepalive"}[sender]
    for i, kind in enumerate(kinds):
        if kind != first if i == 0 else kinds[i - 1] == "close":
            return i
    return None


class Transport:
    """One side: what it holds of the other's, what the other holds of its.

    `resume` is the moment of the drop: what is sent before it has left."""

    def __init__(self) -> None:
        self.held = self.sent = self.acknowledged = 0
        self.left = 0  # the last one that really left, on any connection
        self.first = False

    def step(self, action: str, number: int = 0) -> str:
        if action == "send":
            self.sent += 1
            if self.first:
                return f"keeps {self.sent}"
            self.left = self.sent
            return f"sends {self.sent}"
        if action == "resume":
            self.first = True
            return f"sends ack {self.held}"
        if action == "ack":
            if not self.acknowledged <= number <= self.left:
                return "over"  # it never left, or already said to be held
            self.acknowledged, self.left = number, self.sent
            again, self.first = self.first, False
            rest = range(number + 1, self.sent + 1)
            return (
                "sends again " + (",".join(map(str, rest)) or "-")
                if again
                else (f"forgets up to {number}")
            )
        if self.first:
            return "over"  # after a drop, the other side says first what it holds
        if 1 <= number <= self.held:
            return "ignores"
        if number != self.held + 1:
            return "over"
        self.held = number
        return "delivers"


# --- the clock --------------------------------------------------------------


class Clock:
    """The machine's: how long since it SENT the newest keepalive answered."""

    LIMIT = 180

    def __init__(self) -> None:
        self.sent: dict[int, int] = {}
        self.last: int | None = None
        self.since: int | None = None

    def keepalive(self, at: int, left: int) -> None:
        self.sent.setdefault(left, at)  # said twice: the older one counts
        if self.since is None:
            self.since = at

    def reads(self, at: int) -> bool:
        """Whether a frame of the page read now is used. False: it is over."""
        ends = self.ends_at()
        return ends is not None and at < ends

    def alive(self, at: int, left: int) -> bool:
        """False: read too late, a number never sent, or going back up. The
        session is over."""
        if not self.reads(at):
            return False
        if left not in self.sent or (self.last is not None and left > self.last):
            return False
        self.last, self.since = left, self.sent[left]
        return True

    def ends_at(self) -> int | None:
        return None if self.since is None else self.since + self.LIMIT


def lateness(
    asked_at: int, max_minutes: int, keepalives: list[tuple[int, int]]
) -> list[int]:
    """The page's: how late each keepalive is, against the earliest news it had
    of the moment the session must end. The first is its own request."""
    ends = [asked_at + 60 * max_minutes] + [at + left for at, left in keepalives]
    return [end - min(ends[: i + 1]) for i, end in enumerate(ends)][1:]


class Window:
    """What one end may send now, and what waits: section 8."""

    SIZE = {"page": 65_536, "machine": 262_144}
    WAITS = ("typed", "answer", "stay", "resize", "output")
    PATIENCE = 60  # the page's: how long a frame waits to be sealed
    LIMIT = 180  # the machine's: how long a sealed frame waits for its ack
    EXIT = 1

    def __init__(self, who: str, acknowledged: int = 0) -> None:
        self.who, self.sent, self.over = who, acknowledged, False
        self.held: dict[int, tuple[int, int]] = {}  # number: sealed at, size
        self.waiting: list[tuple[int, str, int]] = []

    def seal(self, at: int, kind: str, size: int) -> int:
        self.sent += 1
        self.held[self.sent] = at, size
        self.over = kind == "close"
        return self.sent

    def leave(self, at: int) -> list[int]:
        """The numbers of what was waiting and can be sealed now."""
        left = []
        while self.waiting:
            _, kind, size = self.waiting[0]
            taken = sum(size for _, size in self.held.values())
            if kind != "close" and taken + size > self.SIZE[self.who]:
                break
            self.waiting.pop(0)
            left.append(self.seal(at, kind, size))
        return left

    def too_late(self, at: int) -> bool:
        if self.who == "page":
            return bool(self.waiting) and at - self.waiting[0][0] >= self.PATIENCE
        return any(at - sealed >= self.LIMIT for sealed, _ in self.held.values())

    def step(self, at: int, event: str, n: int = 0) -> str:
        """`n` is the size of the body of a frame, the number of an ack, or why
        the machine closes."""
        body = {"ack": 0, "time": 0, "close": 1}.get(event, n)
        size = 9 + len(plaintext(0, bytes(body))) + 16
        left = []
        exited = event == "close" and self.who == "machine" and n == self.EXIT
        if self.too_late(at) or event == "close" and not exited:
            left = [self.seal(at, "close", 153)]  # what waits is thrown away
        elif event == "ack":
            self.held = {k: v for k, v in self.held.items() if k > n}
            left = self.leave(at)
        elif event in self.WAITS or event == "close":
            self.waiting.append((at, event, size))
            left = self.leave(at)
            if self.waiting:
                return "waits"
        elif event != "time":
            left = [self.seal(at, event, size)]
        return f"sends {','.join(map(str, left)) or '-'}{', over' * self.over}"


class Typing:
    """What the machine acknowledges while typing waits for the terminal."""

    WAITS = 1_048_576
    MOST = WAITS + Window.SIZE["page"]

    def __init__(self) -> None:
        self.waiting = self.read = self.acknowledged = 0

    def step(self, event: str, n: int = 0, number: int = 0) -> str:
        """`n` is the size of the body of the frame `number`, or what the
        terminal took. After a `drop` this `ack` is the first message."""
        if event == "taken":
            self.waiting -= n
        elif event != "drop" and number <= self.read:
            return f"ignores, ack {self.acknowledged}"
        elif event != "drop":
            self.read = number
            if event in ("typed", "answer"):
                self.waiting += n
        if self.waiting > self.MOST:
            return "over"
        if self.waiting <= self.WAITS:
            self.acknowledged = self.read
        return f"ack {self.acknowledged}"


class Kept:
    """The bytes of the sealed file that wait for a `stored`: section 10."""

    FULL = 1_048_576
    LIMIT = 180

    def __init__(self) -> None:
        self.sent = self.stored = 0
        self.chunks: list[tuple[int, int]] = []  # sealed at, where it ends

    def step(self, at: int, event: str, n: int = 0) -> str:
        """`n` is how many bytes are sealed now, or the number of a `stored`."""
        if self.chunks and at - self.chunks[0][0] >= self.LIMIT:
            return "over"
        if event == "sealed":
            self.sent += n
            self.chunks.append((at, self.sent))
        elif event == "stored":
            if not self.stored <= n <= self.sent:
                return "over"
            self.stored = n
            self.chunks = [(when, end) for when, end in self.chunks if end > n]
        return "stops" if self.sent - self.stored >= self.FULL else "reads"


class Start:
    """When the terminal starts: section 7. The request was accepted at 0."""

    LIMIT = 60

    def __init__(self) -> None:
        self.there: set[str] = set()

    def step(self, at: int, event: str) -> str:
        if self.there >= {"alive", "stored"}:
            return "goes on"
        if at >= self.LIMIT:
            return f"over, close {5 if 'stored' in self.there else 9}"
        self.there.add(event)
        return "starts" if self.there >= {"alive", "stored"} else "waits"


# --- the sealed recording ---------------------------------------------------


def hpke_base(
    suite: tuple[int, int, int], shared: bytes, enc: bytes, to: bytes, info: bytes
) -> tuple[bytes, bytes]:
    """RFC 9180, base mode, DHKEM(P-256, HKDF-SHA256) and HKDF-SHA256: the key
    and the first nonce. `shared` is the ECDH of the two keys."""

    def extract(name: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
        return hmac.digest(salt, b"HPKE-v1" + name + label + ikm, "sha256")

    def expand(name: bytes, prk: bytes, label: bytes, info: bytes, size: int) -> bytes:
        info = struct.pack(">H", size) + b"HPKE-v1" + name + label + info
        return hmac.digest(prk, info + b"\1", "sha256")[:size]  # one block is enough

    kem = b"KEM" + struct.pack(">H", suite[0])
    all_ = b"HPKE" + struct.pack(">HHH", *suite)
    secret = expand(
        kem, extract(kem, b"", b"eae_prk", shared), b"shared_secret", enc + to, 32
    )
    context = b"\0" + extract(all_, b"", b"psk_id_hash", b"")
    context += extract(all_, b"", b"info_hash", info)
    prk = extract(all_, secret, b"secret", b"")
    size = {1: 16, 2: 32}[suite[2]]
    return (
        expand(all_, prk, b"key", context, size),
        expand(all_, prk, b"base_nonce", context, 12),
    )


OUR_SUITE = (0x0010, 0x0001, 0x0002)


def sealed_head(
    recipient: bytes,
    session: str,
    identity: bytes,
    once: ec.EllipticCurvePrivateKey,
    key: bytes,
) -> bytes:
    head = MAGIC + sha(recipient)[:8]
    head += bytes.fromhex(session.replace("-", "")) + sha(identity)
    shared = once.exchange(
        ec.ECDH(),
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), recipient),
    )
    info = LABEL_SEALED + head
    by, nonce = hpke_base(OUR_SUITE, shared, point(once), recipient, info)
    return head + point(once) + AESGCM(by).encrypt(nonce, key, None)


def chunk(key: bytes, counter: int, text: bytes) -> bytes:
    sealed = seal(key, counter, text)
    return struct.pack(">H", len(sealed)) + sealed


def open_sealed(
    data: bytes,
    recipient: ec.EllipticCurvePrivateKey,
    session: str,
    machine: bytes | None,
) -> tuple[str, bytes]:
    """whole, cut, changed or unknown_key; and the text up to there."""
    if data[:8] != MAGIC[: len(data)]:
        return "changed", b""
    if len(data) < 177:
        return "cut", b""
    if data[8:16] != sha(point(recipient))[:8]:
        return "unknown_key", b""
    if data[16:32] != bytes.fromhex(session.replace("-", "")):
        return "changed", b""
    if machine is not None and data[32:64] != machine:
        return "changed", b""
    enc = data[64:129]
    if not on_curve(enc):
        return "changed", b""
    shared = recipient.exchange(
        ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), enc)
    )
    info = LABEL_SEALED + data[:64]
    by, nonce = hpke_base(OUR_SUITE, shared, enc, point(recipient), info)
    try:
        key = AESGCM(by).decrypt(nonce, data[129:177], None)
    except InvalidTag:
        return "changed", b""
    at, counter, text = 177, 0, b""
    while at < len(data):
        if len(data) < at + 2:
            return "cut", text
        size = struct.unpack_from(">H", data, at)[0]
        if not BLOCK + 16 <= size <= MAX_TEXT + BLOCK + 16 or size % BLOCK != 16:
            return "changed", text
        sealed, at, counter = data[at + 2 : at + 2 + size], at + 2 + size, counter + 1
        if len(sealed) < size:
            return "cut", text
        try:
            plain = AESGCM(key).decrypt(
                bytes(4) + struct.pack(">Q", counter), sealed, None
            )
        except InvalidTag:
            return "changed", text
        kind, length = struct.unpack_from(">BH", plain)
        body = plain[3 : 3 + length]
        if (
            kind not in (MORE, LAST)
            or not 1 <= length <= MAX_TEXT
            or plaintext(kind, body) != plain
        ):
            return "changed", text
        text += body
        if kind == LAST:
            return ("whole" if at == len(data) else "changed"), text
    return "cut", text


def sealed_verdict(
    data: bytes,
    recipient: ec.EllipticCurvePrivateKey,
    session: str,
    machine: bytes | None,
) -> tuple[str, bytes, int]:
    """`session` is the one asked for, `machine` the fingerprint (32 bytes) of the
    key it must be signed with; both from elsewhere than the file."""
    outside, text = open_sealed(data, recipient, session, machine)
    if outside == "unknown_key":
        return outside, text, 0
    # The text must name the machine of the head, whether the reader has its key
    # or not.
    inside, proven = recording_verdict(text, session, data[32:64])
    if "changed" in (outside, inside):
        verdict = "changed"
    elif "cut" in (outside, inside):
        verdict = "cut"
    else:
        verdict = "whole" if machine else "unchecked"
    return verdict, text, proven if machine else 0


# --- the recording ----------------------------------------------------------


class Utf8:
    """The UTF-8 decoder of the WHATWG standard, byte by byte."""

    def __init__(self) -> None:
        self.begin()

    def begin(self) -> None:
        self.point = self.needed = 0
        self.lower, self.upper = 0x80, 0xBF

    def decode(self, data: bytes, final: bool = False) -> str:
        text = "".join(self.byte(byte) for byte in data)
        if final and self.needed:
            self.begin()
            text += "\ufffd"
        return text

    def byte(self, byte: int) -> str:
        if not self.needed:
            if byte < 0x80:
                return chr(byte)
            if 0xC2 <= byte <= 0xDF:
                self.needed, self.point = 1, byte & 0x1F
            elif 0xE0 <= byte <= 0xEF:
                self.lower = 0xA0 if byte == 0xE0 else 0x80
                self.upper = 0x9F if byte == 0xED else 0xBF
                self.needed, self.point = 2, byte & 0xF
            elif 0xF0 <= byte <= 0xF4:
                self.lower = 0x90 if byte == 0xF0 else 0x80
                self.upper = 0x8F if byte == 0xF4 else 0xBF
                self.needed, self.point = 3, byte & 0x7
            else:
                return "\ufffd"
            return ""
        if not self.lower <= byte <= self.upper:
            self.begin()
            return "\ufffd" + self.byte(byte)
        self.lower, self.upper = 0x80, 0xBF
        self.needed, self.point = self.needed - 1, self.point << 6 | byte & 0x3F
        return "" if self.needed else chr(self.point)


class Recording:
    def __init__(self, key: ec.EllipticCurvePrivateKey, header: dict[str, Any]) -> None:
        self.key, self.text, self.last = key, compact(header) + b"\n", 0
        self.characters = Utf8()

    def event(self, at: int, kind: str, data: str) -> None:
        wait, self.last = at - self.last, at
        value = json.dumps(data, ensure_ascii=False)
        self.text += f'[{wait // 1000}.{wait % 1000:03},"{kind}",{value}]\n'.encode()

    def output(self, at: int, data: bytes, final: bool = False) -> None:
        text = self.characters.decode(data, final)
        if text:
            self.event(at, "o", text)

    def sign(self, at: int, label: bytes = LABEL_RECORDING) -> None:
        message = label + sha(self.text)
        self.event(at, "s", b64u(sign_raw(self.key, message)))


def first_line(line: bytes, session: str) -> bytes | None:
    """The machine's point, when this is the first line of that session."""
    header = read_object(line)
    if header is None or header.get("version") != 3:
        return None
    term, ours = header.get("term"), header.get("fivenines")
    if (
        type(header["version"]) is not int
        or type(header.get("timestamp")) is not int
        or type(term) is not dict
        or type(term.get("type")) is not str
        or any(type(term.get(k)) is not int for k in ("cols", "rows"))
        or not (1 <= term["cols"] <= 1000 and 1 <= term["rows"] <= 1000)
        or type(ours) is not dict
        or type(ours.get("v")) is not int
        or any(type(ours.get(k)) is not str for k in ("name", "user", "machine"))
        or (ours["v"], ours.get("session")) != (1, session)
    ):
        return None
    identity = un64u(ours["machine"], 65)
    return identity if on_curve(identity) else None


def event(line: bytes) -> tuple[str, str] | None:
    """The code and the text of a line, or None when it is no event."""
    try:
        value = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if type(value) is not list or [type(x) for x in value[1:]] != [str, str]:
        return None
    after, kind, text = value
    if type(after) not in (int, float) or not 0 <= after <= MAX_WAIT:
        return None
    return (kind, text) if kind in ("o", "r", "m", "s") else None


def recording_verdict(
    text: bytes, session: str, machine: bytes | None
) -> tuple[str, int]:
    """whole, unchecked, cut or changed; and how many bytes are proven. `session`
    and `machine` (the fingerprint, 32 bytes) come from elsewhere."""
    verdict, signed = recording_problems(text, session, machine)
    if machine is None:
        return "unchecked" if verdict == "whole" else verdict, 0
    return verdict, signed


def recording_problems(
    text: bytes, session: str, machine: bytes | None
) -> tuple[str, int]:
    lines = text.split(b"\n")
    rest = lines.pop()  # nothing, or a line cut short
    if not lines:
        return "cut" if len(rest) < MAX_LINE else "changed", 0
    identity = first_line(lines[0], session) if len(lines[0]) < MAX_LINE else None
    if identity is None or (machine is not None and sha(identity) != machine):
        return "changed", 0
    at, signed, signatures = len(lines[0]) + 1, 0, 0
    for i, line in enumerate(lines[1:], 2):
        said = event(line) if len(line) < MAX_LINE else None
        if said is None:
            return "changed", signed
        after = at + len(line) + 1
        if said[0] == "s":
            signatures += 1
            if signatures > MAX_SIGNATURES:
                return "changed", signed
            signature, digest = un64u(said[1], 64) or b"", sha(text[:at])
            if check_raw(identity, signature, LABEL_RECORDING_END + digest):
                # Nothing follows the last signature.
                over = i == len(lines) and not rest
                return ("whole" if over else "changed"), after
            if not check_raw(identity, signature, LABEL_RECORDING + digest):
                return "changed", signed
            signed = after
        at = after
    return "cut" if len(rest) < MAX_LINE else "changed", signed


# --- the vectors ------------------------------------------------------------


SESSION = "0b8f3a52-6c1d-4e7a-9f20-5d3c8e1a7b64"
RP_ID, ORIGIN = "shell.example.test", "https://shell.example.test"
IDENTITY = fixed_key("the machine's lasting key")
ONCE_KEY = fixed_key("the machine's key for one session")
PAGE_KEY = fixed_key("the page's key for one session")
PASSKEY = fixed_key("the passkey of seb")
OTHER_PASSKEY = fixed_key("the passkey of ada")
STRANGER = fixed_key("a key nobody authorized")
RECIPIENT = fixed_key("the key recordings are sealed to")
SEAL_KEY = fixed_key("the one-time key of one sealing")
OFF_CURVE = b"\4" + bytes(63) + b"\1"


def hybrid(data: bytes) -> bytes:
    """The same point in the form that starts with 06 or 07, after the last bit of Y:
    OpenSSL takes it, and the protocol does not."""
    return bytes([6 + data[64] % 2]) + data[1:]


ACCOUNTS = {
    point(PASSKEY): {"user": "shell-seb", "sudo": False},
    point(OTHER_PASSKEY): {"user": "shell-ada", "sudo": True},
}
HELLO_VALUES: dict[str, Any] = {
    "v": 1,
    "session": SESSION,
    "nonce": b64u(sha(b"fivenines test vector: the nonce")),
    "identity": b64u(point(IDENTITY)),
    "once_key": b64u(point(ONCE_KEY)),
    "name": "web-1",
    "accounts": [{"key": b64u(sha(k)), **a} for k, a in ACCOUNTS.items()],
    "max_minutes": 60,
    "idle_minutes": 15,
}
HELLO_TEXT = compact(HELLO_VALUES)
MACHINE = {
    "keys": ACCOUNTS,
    "rp_id": RP_ID,
    "origin": ORIGIN,
    "identity": point(IDENTITY),
    "hello": HELLO_TEXT,
}
REQUEST_VALUES: dict[str, Any] = {
    "v": 1,
    "action": "shell.open",
    "session": SESSION,
    "hello": b64u(sha(HELLO_TEXT)),
    "nonce": HELLO_VALUES["nonce"],
    "machine": b64u(sha(point(IDENTITY))),
    "once_key": HELLO_VALUES["once_key"],
    "page_key": b64u(point(PAGE_KEY)),
    "name": "web-1",
    "user": "shell-seb",
    "sudo": False,
    "max_minutes": 60,
}


def build_request(
    values: dict[str, Any] | None = None,
    text: bytes | None = None,
    client: dict[str, Any] | None = None,
    client_text: Callable[[bytes], bytes] = lambda text: text,
    flags: int = 0x05,
    rp_id: str = RP_ID,
    count: int = 0,
    passkey: ec.EllipticCurvePrivateKey = PASSKEY,
    key: bytes | None = None,
    signature: Callable[[bytes], bytes] = lambda signature: signature,
) -> bytes:
    """A request that differs from the good one by what is given, signed after."""
    if text is None:
        text = compact({**REQUEST_VALUES, **(values or {})})
    members = {
        "type": "webauthn.get",
        "challenge": b64u(sha(LABEL_REQUEST + text)),
        "origin": ORIGIN,
        "crossOrigin": False,
        **(client or {}),
    }
    said = client_text(compact({k: v for k, v in members.items() if v is not None}))
    authenticator = sha(rp_id.encode()) + bytes([flags]) + struct.pack(">I", count)
    signed = sign_der(passkey, authenticator + sha(said))
    return request_message(
        key or point(passkey), authenticator, said, signature(signed), text
    )


def request_cases() -> tuple[list[Any], list[Any]]:
    """(name, refusal or None, message, what differs in the machine)"""
    good = build_request()
    ada = {"user": "shell-ada", "sudo": True}
    without = {k: v for k, v in REQUEST_VALUES.items() if k != "sudo"}
    twice = compact(REQUEST_VALUES)[:-1] + b',"user":"shell-seb"}'
    accepted = [
        ("the plain one", good),
        ("another person, with sudo", build_request(ada, passkey=OTHER_PASSKEY)),
        ("a shorter session", build_request({"max_minutes": 1})),
        ("crossOrigin left out", build_request(client={"crossOrigin": None})),
        (
            "a member added by the browser",
            build_request(client={"other_keys_can_be_added_here": "yes"}),
        ),
        ("a synced passkey", build_request(flags=0x1D)),
        ("a passkey that could be synced", build_request(flags=0x0D)),
        ("a signature counter", build_request(count=4711)),
        (
            "a signature shorter than most",
            min((build_request(count=n) for n in range(1500)), key=len),
        ),
        (
            "members in another order",
            build_request(text=compact(dict(reversed(REQUEST_VALUES.items())))),
        ),
    ]

    def changed(name: str, value: Any) -> bytes:
        return build_request({name: value})

    def parts(at: int, part: bytes) -> bytes:
        cut = request_parts(good)
        assert cut is not None
        four = [part if i == at else said for i, said in enumerate(cut[1])]
        return request_message(cut[0], four[0], four[1], four[2], four[3])

    stray = REQUEST_VALUES["page_key"]
    stray = stray[:-1] + chr(ord(stray[-1]) + 1)

    def longer(signature: bytes) -> bytes:
        """The same numbers, with a zero before the second that needs none."""
        r_size = signature[3]
        s_at = 4 + r_size
        assert signature[s_at + 1] == 32 and len(signature) < 72
        return (
            bytes([0x30, signature[1] + 1])
            + signature[2:s_at]
            + b"\x02\x21\0"
            + signature[s_at + 2 :]
        )

    refused = [
        ("a byte too many at the end", "malformed", good + b"\0"),
        ("a byte missing at the end", "malformed", good[:-1]),
        ("nothing after the key", "malformed", good[:67]),
        (
            "authenticator data with an extension",
            "malformed",
            request_message(
                point(PASSKEY),
                sha(RP_ID.encode()) + b"\x85" + bytes(4) + b"\xa0",
                b"{}",
                b"\0",
                b"{}",
            ),
        ),
        (
            "client data of 2,049 bytes",
            "malformed",
            build_request(client={"pad": "x" * (2049 - 180)}, client_text=pad_client),
        ),
        ("another first byte", "malformed", b"\1" + good[1:]),
        ("no client data", "malformed", parts(1, b"")),
        ("no signature", "malformed", parts(2, b"")),
        ("a signature of 73 bytes", "malformed", parts(2, bytes(73))),
        ("no request", "malformed", parts(3, b"")),
        (
            "a request of 4,097 bytes",
            "malformed",
            build_request(text=compact(REQUEST_VALUES).ljust(4097)),
        ),
        ("a key nobody authorized", "key_unknown", build_request(passkey=STRANGER)),
        (
            "the key in its short form",
            "key_unknown",
            build_request(key=b"\2" + point(PASSKEY)[1:33] + bytes(32)),
        ),
        (
            "the signature of somebody else under this key",
            "signature",
            build_request(passkey=OTHER_PASSKEY, key=point(PASSKEY)),
        ),
        (
            "one bit of the signature changed",
            "signature",
            build_request(signature=lambda s: s[:-1] + bytes([s[-1] ^ 1])),
        ),
        (
            "a signature written the long way",
            "signature",
            build_request(count=2, signature=longer),
        ),
        (
            "client data that is no JSON",
            "webauthn_client_data",
            build_request(client_text=lambda t: t[:-1]),
        ),
        (
            "client data with a member twice",
            "webauthn_client_data",
            build_request(client_text=lambda t: t[:-1] + b',"type":"webauthn.get"}'),
        ),
        (
            "client data with a byte order mark",
            "webauthn_client_data",
            build_request(client_text=lambda t: b"\xef\xbb\xbf" + t),
        ),
        (
            "client data that is not UTF-8",
            "webauthn_client_data",
            build_request(client_text=lambda t: t[:-1] + b',"a":"\xff"}'),
        ),
        (
            "client data with NaN",
            "webauthn_client_data",
            build_request(client_text=lambda t: t[:-1] + b',"a":NaN}'),
        ),
        (
            "client data that is a list",
            "webauthn_client_data",
            build_request(client_text=lambda t: b"[" + t + b"]"),
        ),
        (
            "made to create a key, not to sign",
            "webauthn_type",
            build_request(client={"type": "webauthn.create"}),
        ),
        (
            "signed on another site",
            "webauthn_origin",
            build_request(client={"origin": "https://example.test"}),
        ),
        (
            "the origin with a port",
            "webauthn_origin",
            build_request(client={"origin": ORIGIN + ":443"}),
        ),
        (
            "signed in a frame of another site",
            "webauthn_cross_origin",
            build_request(client={"crossOrigin": True}),
        ),
        (
            "a site above ours is named",
            "webauthn_cross_origin",
            build_request(client={"topOrigin": "https://example.test"}),
        ),
        (
            "crossOrigin is null",
            "webauthn_cross_origin",
            build_request(client_text=lambda t: t.replace(b"false", b"null")),
        ),
        (
            "a passkey of another site",
            "webauthn_rp",
            build_request(rp_id="example.test"),
        ),
        ("nobody touched the key", "webauthn_user_present", build_request(flags=0x04)),
        (
            "the person was not checked",
            "webauthn_user_verified",
            build_request(flags=1),
        ),
        ("synced, yet not syncable", "webauthn_flags", build_request(flags=0x15)),
        ("says an extension follows", "webauthn_flags", build_request(flags=0x85)),
        ("says a new key follows", "webauthn_flags", build_request(flags=0x45)),
        (
            "the challenge of another request",
            "challenge",
            build_request(client={"challenge": b64u(sha(b"another"))}),
        ),
        (
            "the hash without its label",
            "challenge",
            build_request(client={"challenge": b64u(sha(compact(REQUEST_VALUES)))}),
        ),
        (
            "the challenge with base64 padding",
            "challenge",
            build_request(
                client={
                    "challenge": b64u(sha(LABEL_REQUEST + compact(REQUEST_VALUES)))
                    + "="
                }
            ),
        ),
        ("a request that is no JSON", "request_form", build_request(text=b"open")),
        (
            "a request with a byte order mark",
            "request_form",
            build_request(text=b"\xef\xbb\xbf" + compact(REQUEST_VALUES)),
        ),
        ("a member missing", "request_form", build_request(text=compact(without))),
        ("a member unknown", "request_form", changed("extra", 1)),
        ("a member twice", "request_form", build_request(text=twice)),
        ("sudo as a word", "request_form", changed("sudo", "false")),
        ("minutes as true", "request_form", changed("max_minutes", True)),
        ("minutes with a point", "request_form", changed("max_minutes", 60.0)),
        ("a version never offered", "request_version", changed("v", 2)),
        ("version 0", "request_version", changed("v", 0)),
        ("another action", "request_action", changed("action", "shell.close")),
        (
            "another session",
            "request_session",
            changed("session", "1" + SESSION[1:]),
        ),
        ("another hello", "request_hello", changed("hello", b64u(sha(b"another")))),
        ("another nonce", "request_nonce", changed("nonce", b64u(bytes(32)))),
        (
            "another machine",
            "request_machine",
            changed("machine", b64u(sha(point(STRANGER)))),
        ),
        (
            "another key in the machine's place",
            "request_once_key",
            changed("once_key", b64u(point(STRANGER))),
        ),
        ("another name", "request_name", changed("name", "web-2")),
        ("the account of somebody else", "request_user", changed("user", "shell-ada")),
        ("sudo that root did not give", "request_sudo", changed("sudo", True)),
        ("longer than allowed", "request_max_minutes", changed("max_minutes", 61)),
        ("zero minutes", "request_max_minutes", changed("max_minutes", 0)),
        (
            "a page key off the curve",
            "request_page_key",
            changed("page_key", b64u(OFF_CURVE)),
        ),
        (
            "a page key in its hybrid form",
            "request_page_key",
            changed("page_key", b64u(hybrid(point(PAGE_KEY)))),
        ),
        (
            "a page key in its short form",
            "request_page_key",
            changed("page_key", b64u(b"\2" + point(PAGE_KEY)[1:33])),
        ),
        (
            "a page key with base64 padding",
            "request_page_key",
            changed("page_key", b64u(point(PAGE_KEY)) + "="),
        ),
        ("a page key with stray bits", "request_page_key", changed("page_key", stray)),
    ]
    return accepted, refused


def pad_client(text: bytes) -> bytes:
    """Exactly one byte over the limit, whatever the other members take."""
    return text[:-2] + b"x" * (2049 - len(text)) + text[-2:]


def hello_cases() -> tuple[list[Any], list[Any]]:
    def with_(**values: Any) -> bytes:
        return hello_message(IDENTITY, compact({**HELLO_VALUES, **values}))

    many = [
        {
            "key": b64u(sha(bytes([i]))),
            "user": f"shell-a-label-of-24-letters-{i:02}",
            "sudo": False,
        }
        for i in range(51)
    ]
    good = hello_message(IDENTITY, HELLO_TEXT)
    seb = HELLO_VALUES["accounts"][0]

    def starting_with_zero(at: int) -> bytes:
        found = (with_(later=n) for n in range(9999))
        return next(message for message in found if message[at] == 0)

    def text(data: bytes) -> bytes:
        return hello_message(IDENTITY, data)

    accepted = [
        ("the plain one", good),
        ("a member this version does not know", with_(later="yes")),
        ("a later version: the page answers with its own", with_(v=2)),
        ("a signature whose r starts with a zero byte", starting_with_zero(1)),
        ("a signature whose s starts with a zero byte", starting_with_zero(33)),
        (
            "the largest: fifty accounts and the longest names",
            with_(
                name="w" * 64, accounts=many[:50], max_minutes=1440, idle_minutes=1440
            ),
        ),
    ]
    refused = [
        ("too short", "size", good[:66]),
        ("longer than 8,192 bytes", "size", with_(later="x" * 8000)),
        ("another first byte", "size", b"\2" + good[1:]),
        ("no JSON", "form", text(HELLO_TEXT[:-1])),
        ("a byte order mark", "form", text(b"\xef\xbb\xbf" + HELLO_TEXT)),
        (
            "not UTF-8",
            "form",
            text(HELLO_TEXT[:-1] + b',"later":"\xff"}'),
        ),
        ("NaN", "form", text(HELLO_TEXT[:-1] + b',"later":NaN}')),
        ("a version before the first", "version", with_(v=0)),
        ("no version", "form", with_(v=None)),
        ("a name with a space", "form", with_(name="web 1")),
        ("a name with a line feed at its end", "form", with_(name="web-1\n")),
        ("a name with a capital", "form", with_(name="Web-1")),
        ("a name that ends with a point", "form", with_(name="web-1.")),
        ("a name that starts with a hyphen", "form", with_(name="-web-1")),
        ("a name of 65 characters", "form", with_(name="w" * 65)),
        ("no account", "form", with_(accounts=[])),
        ("fifty-one accounts", "form", with_(accounts=many)),
        (
            "an account that is not one of ours",
            "form",
            with_(accounts=[{**seb, "user": "root"}]),
        ),
        ("an account without sudo", "form", with_(accounts=[{**seb, "sudo": None}])),
        ("sudo as a word", "form", with_(accounts=[{**seb, "sudo": "false"}])),
        (
            "a label with a capital",
            "form",
            with_(accounts=[{**seb, "user": "shell-S"}]),
        ),
        (
            "a passkey's fingerprint of 31 bytes",
            "form",
            with_(accounts=[{**seb, "key": b64u(bytes(31))}]),
        ),
        ("a nonce of 31 bytes", "form", with_(nonce=b64u(bytes(31)))),
        ("a nonce with stray bits", "form", with_(nonce="A" * 42 + "B")),
        ("more than a day", "form", with_(max_minutes=1441)),
        ("zero minutes", "form", with_(max_minutes=0)),
        ("a day and a minute without a person", "form", with_(idle_minutes=1441)),
        ("zero minutes without a person", "form", with_(idle_minutes=0)),
        ("an identity off the curve", "key", with_(identity=b64u(OFF_CURVE))),
        ("a key off the curve", "key", with_(once_key=b64u(OFF_CURVE))),
        (
            "an identity in its hybrid form",
            "key",
            with_(identity=b64u(hybrid(point(IDENTITY)))),
        ),
        (
            "a key in its hybrid form",
            "key",
            with_(once_key=b64u(hybrid(point(ONCE_KEY)))),
        ),
        (
            "signed by another machine",
            "signature",
            hello_message(STRANGER, HELLO_TEXT),
        ),
        (
            "one byte changed after the signature",
            "signature",
            good.replace(b'"web-1"', b'"web-2"'),
        ),
        (
            "signed with the label of a recording",
            "signature",
            bytes([HELLO])
            + sign_raw(IDENTITY, LABEL_RECORDING + HELLO_TEXT)
            + HELLO_TEXT,
        ),
        ("another session", "session", with_(session="1" + SESSION[1:])),
    ]
    return accepted, refused


def frame_cases(keys: dict[str, bytes]) -> tuple[list[Any], list[Any]]:
    page, machine = KINDS["page"], KINDS["machine"]
    accepted = []
    for sender, counter, name, body in (
        ("machine", 1, "keepalive", struct.pack(">II", 900, 3600)),
        ("page", 1, "resize", struct.pack(">HH", 80, 24)),
        ("page", 2, "typed", b"l"),
        ("page", 3, "typed", "caf\u00e9 \u6f22\U0001f600\r".encode()),
        ("page", 4, "answer", b"\x1b[24;80R"),
        ("page", 5, "stay", b""),
        ("page", 6, "alive", struct.pack(">I", 3600)),
        ("page", 7, "typed", b"x" * 125),
        ("page", 8, "typed", b"x" * 126),
        ("page", 2**32 + 1, "typed", b"\3"),
        ("page", 9, "close", b""),
        ("machine", 2, "output", "Last login\r\n".encode()),
        ("machine", 3, "output", b"\xff\x00\x1b[31m$ "),
        ("machine", 4, "output", bytes(range(256)) * 128),
        ("machine", 5, "close", b"\1"),
        ("machine", 6, "close", b"\xc8"),
    ):
        text = plaintext(KINDS[sender][name], body)
        accepted.append(
            {
                "from": sender,
                "counter": counter,
                "kind": name,
                "body": body.hex(),
                # Left out of the large ones: the body and its zeros say it.
                "plaintext": text.hex() if len(text) <= 1024 else None,
                "message": frame(keys[sender], counter, text).hex(),
            }
        )

    good = frame(keys["page"], 2, plaintext(page["typed"], b"l"))

    def bad(kind: int, body: bytes, sender: str = "page") -> bytes:
        return frame(keys[sender], 2, plaintext(kind, body))

    def raw(text: bytes) -> bytes:
        return frame(keys["page"], 2, text)

    refused = [
        ("one bit changed", "page", 2, good[:-1] + bytes([good[-1] ^ 1])),
        ("sealed for another place", "page", 3, good),
        ("the page's own frame sent back to it", "machine", 2, good),
        ("no tag", "page", 2, good[:9] + b"\0"),
        ("an unknown kind", "page", 2, bad(0x7F, b"")),
        (
            "a kind of the machine, from the page",
            "page",
            2,
            bad(machine["output"], b"x"),
        ),
        ("typing, from the machine", "machine", 2, bad(page["typed"], b"x", "machine")),
        ("typing without a byte", "page", 2, bad(page["typed"], b"")),
        ("typing of 32,769 bytes", "page", 2, bad(page["typed"], b"x" * 32_769)),
        ("alive without a number", "page", 2, bad(page["alive"], b"")),
        ("alive of 5 bytes", "page", 2, bad(page["alive"], bytes(5))),
        ("the page's close with a reason", "page", 2, bad(page["close"], b"\2")),
        ("stay with a body", "page", 2, bad(page["stay"], b"x")),
        ("a resize of 3 bytes", "page", 2, bad(page["resize"], b"\0\1\0")),
        ("a resize to no column", "page", 2, bad(page["resize"], b"\0\0\0\1")),
        ("a resize to 1,001 rows", "page", 2, bad(page["resize"], b"\0\1\3\xe9")),
        (
            "a keepalive that says one time only",
            "machine",
            2,
            bad(machine["keepalive"], b"\0\0\3\x84", "machine"),
        ),
        (
            "a keepalive of three times",
            "machine",
            2,
            bad(machine["keepalive"], bytes(12), "machine"),
        ),
        (
            "close with two reasons",
            "machine",
            2,
            bad(machine["close"], b"\1\2", "machine"),
        ),
        ("close with no reason", "machine", 2, bad(machine["close"], b"", "machine")),
        ("padding that is not zero", "page", 2, raw(b"\1\0\1l" + b"\1" * 124)),
        ("one block of padding too many", "page", 2, raw(b"\1\0\1l" + bytes(252))),
        ("no padding", "page", 2, raw(b"\1\0\1l")),
        ("a length past the end", "page", 2, raw(b"\1\0\x7e" + b"x" * 125)),
        ("nothing sealed", "page", 2, raw(b"")),
    ]
    return accepted, refused


def transport_cases() -> list[Any]:
    scripts: dict[str, list[tuple[str, int]]] = {
        "in order": [("frame", 1), ("frame", 2), ("frame", 3)],
        "a frame that skips a number": [("frame", 1), ("frame", 3)],
        "a frame made before the other side said what it holds": [
            ("send", 0),
            ("resume", 0),
            ("send", 0),
            ("ack", 0),
            ("ack", 2),
            ("send", 0),
        ],
        "the first frame is not 1": [("frame", 2)],
        "a frame 0": [("frame", 1), ("frame", 0)],
        "acknowledged": [("send", 0), ("send", 0), ("ack", 1), ("ack", 2)],
        "acknowledged twice, then an ack that goes back": [
            ("send", 0),
            ("send", 0),
            ("ack", 2),
            ("ack", 2),
            ("ack", 1),
        ],
        "a frame never sent is acknowledged": [("send", 0), ("ack", 2)],
        "a frame that was only kept is acknowledged": [
            ("send", 0),
            ("resume", 0),
            ("send", 0),
            ("ack", 2),
        ],
        "a drop: each side says what it holds, then the rest again": [
            ("send", 0),
            ("send", 0),
            ("send", 0),
            ("frame", 1),
            ("resume", 0),
            ("ack", 1),
            ("frame", 1),
            ("frame", 2),
            ("ack", 3),
        ],
        "a drop with nothing on the way": [
            ("send", 0),
            ("ack", 1),
            ("resume", 0),
            ("ack", 1),
            ("frame", 1),
        ],
        "after a drop, a frame before the ack": [("resume", 0), ("frame", 1)],
        "a second drop before the first ack": [
            ("send", 0),
            ("resume", 0),
            ("resume", 0),
            ("ack", 0),
        ],
    }
    cases = []
    for name, steps in scripts.items():
        side = Transport()
        cases.append(
            {
                "name": name,
                "steps": [
                    (
                        {"event": e, "n": n, "then": side.step(e, n)}
                        if e in ("frame", "ack")
                        else {"event": e, "then": side.step(e)}
                    )
                    for e, n in steps
                ],
            }
        )
    return cases


def window_cases() -> list[Any]:
    # A body of 32,765 bytes makes a message of 32,793; one of a byte, 153.
    scripts: list[tuple[str, str, list[tuple[int, str, int]]]] = [
        (
            "an acknowledged frame makes room",
            "page",
            [
                (0, "typed", 32_637),  # 32,665
                (0, "typed", 32_637),
                (0, "typed", 125),  # 153: 65,483 in all, and 53 bytes are left
                (1, "typed", 1),
                (1, "alive", 4),
                (2, "ack", 1),
            ],
        ),
        (
            "the page, to the last byte: 128 messages, 65,536 bytes",
            "page",
            [(0, "typed", 1)] * 126
            + [(0, "typed", 32_765), (0, "typed", 13_437), (0, "typed", 1)],
        ),
        (
            "the machine, to the last byte: 128 messages, 262,144 bytes",
            "machine",
            [(0, "output", 1)] * 120
            + [(0, "output", 32_765)] * 7
            + [(0, "output", 14_205), (0, "output", 1)],
        ),
        (
            "what waits goes in order, before what comes after",
            "page",
            [
                (0, "typed", 32_765),
                (0, "typed", 32_765),
                (1, "typed", 1),
                (2, "stay", 0),
                (3, "ack", 1),
                (4, "typed", 1),
            ],
        ),
        (
            "59 seconds, then the ack",
            "page",
            [
                (0, "typed", 32_765),
                (5, "typed", 32_765),
                (10, "alive", 4),
                (64, "ack", 1),
            ],
        ),
        (
            "60 seconds",
            "page",
            [
                (0, "typed", 32_765),
                (5, "typed", 32_765),
                (10, "alive", 4),
                (60, "typed", 1),
                (65, "time", 0),
            ],
        ),
        (
            "an ack after 60 seconds is too late",
            "page",
            [(0, "typed", 32_765), (5, "typed", 32_765), (65, "ack", 1)],
        ),
        (
            "nothing waits: an hour changes nothing",
            "page",
            [(0, "typed", 32_765), (3600, "typed", 1)],
        ),
        (
            "the machine's window: output waits, a keepalive does not",
            "machine",
            [(0, "keepalive", 8)]
            + [(0, "output", 32_765)] * 7
            + [
                (1, "output", 32_765),
                (10, "keepalive", 8),
                (100, "ack", 2),
                (101, "ack", 10),
                (102, "output", 1),
            ],
        ),
        (
            "an ack after 179 seconds",
            "machine",
            [(0, "output", 32_765)] * 7
            + [(1, "output", 32_765), (1, "output", 32_765), (179, "ack", 7)]
            + [(180, "time", 0)],
        ),
        (
            "an ack after 180 seconds is too late",
            "machine",
            [(0, "output", 32_765)] * 7
            + [(1, "output", 32_765), (1, "output", 32_765), (180, "ack", 7)],
        ),
        (
            "every frame has its own 180 seconds",
            "machine",
            [
                (0, "keepalive", 8),
                (10, "keepalive", 8),
                (20, "keepalive", 8),
                (170, "ack", 1),
                (189, "ack", 2),
                (199, "output", 1),
                (200, "ack", 3),
            ],
        ),
        (
            "the shell exited: what waits leaves first, then the close",
            "machine",
            [(0, "output", 32_765)] * 7
            + [
                (1, "output", 32_765),
                (1, "output", 32_765),
                (2, "close", 1),
                (10, "keepalive", 8),
                (11, "ack", 1),
                (12, "ack", 2),
            ],
        ),
        (
            "the shell exited, and no ack comes",
            "machine",
            [(0, "output", 32_765)] * 7
            + [(1, "output", 32_765), (2, "close", 1), (180, "time", 0)],
        ),
        (
            "the shell exited, and nothing waits",
            "machine",
            [(0, "output", 32_765), (1, "close", 1)],
        ),
        (
            "the shell exited: a full window does not hold the close",
            "machine",
            [(0, "output", 32_765)] * 7 + [(1, "output", 32_509), (2, "close", 1)],
        ),
        (
            "the time limit: the close passes what waits",
            "machine",
            [(0, "output", 32_765)] * 7 + [(1, "output", 32_765), (2, "close", 3)],
        ),
        (
            "the person closes: what waits is thrown away",
            "page",
            [(0, "typed", 32_765), (1, "typed", 32_765), (2, "close", 0)],
        ),
    ]
    scripts.append(
        (
            "after four billion frames",
            "machine",
            [(0, "output", 32_765)] * 7
            + [(1, "output", 32_765), (2, "ack", 2**32), (3, "ack", 2**32 + 7)],
        )
    )
    cases = []
    for name, who, steps in scripts:
        before = 2**32 - 1 if name == "after four billion frames" else 0
        window = Window(who, before)
        cases.append(
            {
                "name": name,
                "from": who,
                "acknowledged": before,
                "steps": [
                    {"at": at, "event": e, "n": n, "then": window.step(at, e, n)}
                    for at, e, n in steps
                ],
            }
        )
    return cases


def typing_cases() -> list[Any]:
    body = 32_768
    full = [("typed", body, i) for i in range(1, 33)]
    scripts: list[tuple[str, list[tuple[str, int, int]]]] = [
        (
            "as it comes",
            [
                ("resize", 4, 1),
                ("typed", 1, 2),
                ("taken", 1, 0),
                ("answer", 9, 3),
                ("alive", 4, 4),
            ],
        ),
        (
            "the ack is held, and every frame is still read",
            full
            + [
                ("answer", 1, 33),
                ("alive", 4, 34),
                ("typed", 100, 35),
                ("taken", 100, 0),
                ("taken", 1, 0),
                ("typed", 1, 36),
                ("taken", body, 0),
            ],
        ),
        (
            "a drop while the ack is held: nothing is used twice",
            full
            + [
                ("typed", 6, 33),
                ("stay", 0, 34),
                ("drop", 0, 0),
                ("typed", 6, 33),
                ("stay", 0, 34),
                ("typed", 5, 35),
                ("taken", 11, 0),
                ("drop", 0, 0),
                ("typed", 7, 36),
            ],
        ),
        (
            "more than the page's window over it",
            full
            + [
                ("typed", body, 33),
                ("typed", body, 34),
                ("stay", 0, 35),
                ("typed", 1, 36),
            ],
        ),
    ]
    cases = []
    for name, steps in scripts:
        typing = Typing()
        cases.append(
            {
                "name": name,
                "steps": [
                    {
                        "event": e,
                        "n": n,
                        **({"number": number} if number else {}),
                        "then": typing.step(e, n, number),
                    }
                    for e, n, number in steps
                ],
            }
        )
    return cases


def kept_cases() -> list[Any]:
    chunk = 32_914  # the largest, with its size
    scripts: list[tuple[str, list[tuple[int, str, int]]]] = [
        (
            "stored as it goes",
            [
                (0, "stored", 0),
                (0, "sealed", 323),
                (1, "stored", 323),
                (5, "sealed", 146),
                (300, "stored", 469),
            ],
        ),
        (
            "stored after 179 seconds",
            [(0, "sealed", 323), (179, "stored", 323), (500, "time", 0)],
        ),
        (
            "stored after 180 seconds is too late",
            [(0, "sealed", 323), (180, "stored", 323)],
        ),
        (
            "a byte at a time: the oldest one counts",
            [
                (0, "sealed", 323),
                (99, "sealed", 146),
                (100, "stored", 1),
                (179, "stored", 2),
                (180, "stored", 3),
            ],
        ),
        (
            "every chunk has its own 180 seconds",
            [
                (0, "sealed", 323),
                (100, "sealed", 146),
                (179, "stored", 323),
                (279, "time", 0),
                (280, "stored", 469),
            ],
        ),
        (
            "1,048,576 bytes that wait stop the terminal",
            [(0, "sealed", chunk)] * 31
            + [
                (1, "sealed", 28_242 - 1),
                (2, "sealed", 1),
                (3, "stored", 1),
                (4, "stored", chunk),
            ],
        ),
        ("stored goes back", [(0, "sealed", 323), (1, "stored", 9), (2, "stored", 8)]),
        ("stored was never sent", [(0, "sealed", 323), (1, "stored", 324)]),
    ]
    cases = []
    for name, steps in scripts:
        kept = Kept()
        cases.append(
            {
                "name": name,
                "steps": [
                    {"at": at, "event": e, "n": n, "then": kept.step(at, e, n)}
                    for at, e, n in steps
                ],
            }
        )
    return cases


def start_cases() -> list[Any]:
    scripts: list[tuple[str, list[tuple[int, str]]]] = [
        ("the answer, then the server", [(1, "alive"), (2, "stored"), (70, "typed")]),
        ("the server, then the answer", [(1, "stored"), (59, "alive")]),
        ("typing is no answer", [(1, "stored"), (2, "typed"), (3, "alive")]),
        ("no server in 60 seconds", [(1, "alive"), (2, "typed"), (60, "stored")]),
        ("no answer in 60 seconds", [(1, "stored"), (60, "alive")]),
        ("neither in 60 seconds", [(1, "typed"), (60, "time")]),
    ]
    cases = []
    for name, steps in scripts:
        start = Start()
        cases.append(
            {
                "name": name,
                "steps": [
                    {"at": at, "event": e, "then": start.step(at, e)} for at, e in steps
                ],
            }
        )
    return cases


def message_cases() -> list[Any]:
    """Those the other sections have no example of, and what is a fault."""

    def number(kind: int, n: int, rest: bytes = b"") -> bytes:
        return struct.pack(">BQ", kind, n) + rest

    refusal, sealed = bytes([REFUSAL]), bytes(16)
    cases = []
    for name, sender, when, message in (
        ("a refusal in place of the hello", "machine", "hello", refusal + b"no_key"),
        ("a refusal after the request", "machine", "answer", refusal + b"key_unknown"),
        (
            "a word nobody knows yet",
            "machine",
            "answer",
            refusal + b"a_word_of_later" + b"_" * 49,
        ),
        ("a refusal after the first frame", "machine", "session", refusal + b"error"),
        ("a refusal without a word", "machine", "answer", refusal),
        ("a word of 65 characters", "machine", "answer", refusal + b"a" * 65),
        ("a word with a capital", "machine", "answer", refusal + b"Error"),
        ("a word with a line feed", "machine", "answer", refusal + b"error\n"),
        ("a refusal from the page", "page", "request", refusal + b"error"),
        ("a second hello", "machine", "answer", bytes([HELLO]) + bytes(66)),
        ("a second request", "page", "session", bytes([REQUEST]) + bytes(66)),
        (
            "a frame before the request is accepted",
            "page",
            "request",
            number(FRAME, 1, sealed),
        ),
        ("an ack", "page", "session", number(ACK, 2**32 + 7)),
        ("an ack of nothing", "machine", "session", number(ACK, 0)),
        ("an ack in answer to the request", "machine", "answer", number(ACK, 0)),
        ("an ack a byte short", "page", "session", number(ACK, 1)[:-1]),
        ("an ack a byte long", "page", "session", number(ACK, 1, b"\0")),
        ("a frame without a byte", "page", "session", number(FRAME, 1)),
        (
            "a frame of 65,537 bytes",
            "machine",
            "session",
            number(FRAME, 1, bytes(65_528)),
        ),
        ("an unknown type", "machine", "session", b"\x12" + bytes(8)),
        ("a type of the agent's own", "page", "session", b"\x85\1"),
        ("nothing", "page", "session", b""),
        ("recording data", "machine", "recording", number(DATA, 293, b"\0\x90")),
        ("recording data without data", "machine", "recording", number(DATA, 0)),
        ("the end of a recording", "machine", "recording", number(END, 1000, b"\1")),
        ("an end without its reason", "machine", "recording", number(END, 1000)),
        ("stored", "server", "recording", number(STORED, 1000)),
        ("stored of 8 bytes", "server", "recording", number(STORED, 1000)[:-1]),
        ("stored of 10 bytes", "server", "recording", number(STORED, 1000, b"\0")),
        ("stored from the machine", "machine", "recording", number(STORED, 0)),
        ("recording data on the session", "machine", "session", number(DATA, 0, b"x")),
    ):
        cases.append(
            {
                "name": name,
                "from": sender,
                "when": when,
                "message": (message.rstrip(b"\0") or message).hex(),
                "zeros_after": len(message) - len(message.rstrip(b"\0") or message),
                "size": len(message),
                "is": read_message(sender, when, message),
            }
        )
    return cases


def recording_header() -> dict[str, Any]:
    return {
        "version": 3,
        "term": {"cols": 80, "rows": 24, "type": "xterm-256color"},
        "timestamp": 1798000000,
        "fivenines": {
            "v": 1,
            "session": SESSION,
            "name": "web-1",
            "user": "shell-seb",
            "machine": b64u(point(IDENTITY)),
        },
    }


def recording_whole() -> bytes:
    r = Recording(IDENTITY, recording_header())
    r.output(200, b"$ ")
    r.output(1_300, b"ls\r\n\x1b[34mcaf\xc3")
    r.output(1_301, b'\xa9\x1b[0m "\\ \xe2\x80\xa8')
    r.output(1_400, b"\xff\xe6\xbc")
    r.event(2_000, "r", "120x40")
    r.sign(300_000)
    r.event(301_000, "m", "connection_lost")
    r.event(301_500, "m", "connection_back")
    r.output(302_000, b"", final=True)
    r.sign(302_000, LABEL_RECORDING_END)
    return r.text


def recording_with(
    line: bytes = b"",
    key: ec.EllipticCurvePrivateKey = IDENTITY,
    named: ec.EllipticCurvePrivateKey | None = None,
    **changes: Any,
) -> bytes:
    """A short recording, signed as it should be, with one thing to look at."""
    header = recording_header()
    for name in [n for n in changes if n in header]:
        header[name] = changes.pop(name)
    header["fivenines"]["machine"] = b64u(point(named or key))
    header["fivenines"].update(changes)
    r = Recording(key, header)
    r.output(200, b"$ ")
    r.text += line
    r.sign(300, LABEL_RECORDING_END)
    return r.text


OTHER_SESSION = "1" + SESSION[1:]


def recording_cases() -> list[Any]:
    whole = recording_whole()
    lines = whole.splitlines(keepends=True)
    crossed = (
        lines[0]
        + (
            '[0.000,"s","%s"]\n' % b64u(sign_raw(IDENTITY, LABEL_HELLO + sha(lines[0])))
        ).encode()
    )
    ours, small = sha(point(IDENTITY)), recording_with()
    term = recording_header()["term"]
    cases = []
    for name, text, machine in (
        ("whole", whole, ours),
        ("whole, and the reader has no key", whole, None),
        ("a short one", small, ours),
        ("a member of the first line that nobody knows", recording_with(x=1), ours),
        ("its last line gone", b"".join(lines[:-1]), ours),
        ("cut after the first signature", b"".join(lines[:7]), ours),
        ("cut after the first signature, no key", b"".join(lines[:7]), None),
        ("cut inside a line", whole[:-20], ours),
        ("one character changed", whole.replace(b"[34m", b"[35m"), ours),
        ("a line taken out", b"".join(lines[:2] + lines[3:]), ours),
        ("an earlier signature taken out", b"".join(lines[:6] + lines[7:]), ours),
        (
            "signed by another key than its first line says",
            recording_with(key=STRANGER, named=IDENTITY),
            ours,
        ),
        ("made and signed by a stranger", recording_with(key=STRANGER), ours),
        (
            "made and signed by a stranger, and the reader has no key",
            recording_with(key=STRANGER),
            None,
        ),
        ("a whole one of another session", recording_with(session=OTHER_SESSION), ours),
        ("a session that is a number", recording_with(session=5), ours),
        ("another version of the format", recording_with(version=2), ours),
        ("another version of ours", recording_with(v=2), ours),
        ("no size", recording_with(term={"type": "xterm-256color"}), ours),
        ("no columns", recording_with(term={**term, "cols": 0}), ours),
        ("1,001 rows", recording_with(term={**term, "rows": 1001}), ours),
        ("no kind of terminal", recording_with(term={"cols": 80, "rows": 24}), ours),
        ("a timestamp in words", recording_with(timestamp="now"), ours),
        ("a name that is a number", recording_with(name=5), ours),
        (
            "a first line whose machine is off the curve, and no more",
            recording_with(machine=b64u(OFF_CURVE)).splitlines(keepends=True)[0],
            None,
        ),
        (
            "a machine in its hybrid form, and the reader has no key",
            recording_with(machine=b64u(hybrid(point(IDENTITY)))),
            None,
        ),
        ("a signature with the label of a hello", crossed, ours),
        ("a line after the last signature", whole + b'[0.100,"o","x"]\n', ours),
        ("a few letters after the last signature", whole + b"[0.1", ours),
        ("nothing but its first line", lines[0], ours),
        ("empty", b"", ours),
        ("a line that is a number", recording_with(b"5\n"), ours),
        ("a line of two", recording_with(b'[1,"o"]\n'), ours),
        ("a line of four", recording_with(b'[1,"o","x","x"]\n'), ours),
        ("a line that is an object", recording_with(b'{"a":1,"b":2,"c":3}\n'), ours),
        ("a code nobody knows", recording_with(b'[1,"i","x"]\n'), ours),
        ("a time before the last", recording_with(b'[-1,"o","x"]\n'), ours),
        ("the longest time", recording_with(b'[1000000000,"o","x"]\n'), ours),
        ("a time over it", recording_with(b'[1000000000.5,"o","x"]\n'), ours),
        (
            "a time over it by less than a float can say",
            recording_with(b'[1000000000.00000001,"o","x"]\n'),
            ours,
        ),
        ("a time of 1e999", recording_with(b'[1e999,"o","x"]\n'), ours),
        (
            "a time of 400 digits",
            recording_with(b"[" + b"9" * 400 + b',"o","x"]\n'),
            ours,
        ),
        ("a time that is true", recording_with(b'[true,"o","x"]\n'), ours),
        ("a time that is NaN", recording_with(b'[NaN,"o","x"]\n'), ours),
        ("a text that is a number", recording_with(b'[1,"o",5]\n'), ours),
        ("a signature that is a number", recording_with(b'[1,"s",5]\n'), ours),
        ("a signature of 63 bytes", recording_with(SHORT_SIGNATURE), ours),
        ("an empty line", recording_with(b"\n"), ours),
        ("a line nested deep", recording_with(b"[" * 20_000 + b"\n"), ours),
    ):
        verdict, proven = recording_verdict(text, SESSION, machine)
        cases.append(
            {
                "name": name,
                "session": SESSION,
                "machine": b64u(machine) if machine else None,
                "text": text.decode(),
                "verdict": verdict,
                "proven_bytes": proven,
            }
        )
    return cases


def long_line_cases() -> list[Any]:
    """`before`, then `times` letters x, then `after`: too long to write out."""
    cases = []
    for name, line, times, ended in (
        ("the longest line", b'[1.000,"o","%b"]\n', MAX_LINE - 15, True),
        ("a line one byte longer", b'[1.000,"o","%b"]\n', MAX_LINE - 14, True),
        ("a line cut at the longest", b'[1.000,"o","%b', MAX_LINE - 13, False),
        ("a line that does not end", b'[1.000,"o","%b', MAX_LINE - 12, False),
        ("a first line that does not end", b"%b", MAX_LINE, False),
        ("a first line too long, and well signed", b"%b", MAX_LINE, True),
    ):
        text = line % (b"x" * times)
        if line == b"%b" and ended:
            text = recording_with(later="x" * times)
        elif ended:
            text = recording_with(text)
        elif len(line) > 2:
            text = recording_whole().splitlines(keepends=True)[0] + text
        verdict, proven = recording_verdict(text, SESSION, sha(point(IDENTITY)))
        before, after = text.split(b"x" * times)
        cases.append(
            {
                "name": name,
                "session": SESSION,
                "machine": b64u(sha(point(IDENTITY))),
                "before": before.decode(),
                "times": times,
                "after": after.decode(),
                "verdict": verdict,
                "proven_bytes": proven,
            }
        )
    return cases


def many_signature_cases() -> dict[str, Any]:
    """`before`, then `times` signatures: too long to write out."""
    cases = []
    for name, times, ended in (
        ("1,000 signatures, the last included", 999, True),
        ("1,000 signatures, and no last one", 1_000, False),
        ("1,001 signatures, the last included", 1_000, True),
    ):
        r = Recording(IDENTITY, recording_header())
        before = r.text
        for _ in range(times):
            r.sign(0)
        if ended:
            r.sign(0, LABEL_RECORDING_END)
        verdict, proven = recording_verdict(r.text, SESSION, sha(point(IDENTITY)))
        cases.append(
            {
                "name": name,
                "session": SESSION,
                "machine": b64u(sha(point(IDENTITY))),
                "before": before.decode(),
                "times": times,
                "ended": ended,
                "verdict": verdict,
                "proven_bytes": proven,
            }
        )
    return {
        "about": 'After `before` come `times` lines [0.000,"s",...] under the label '
        "recording, then, when `ended`, one under recording-end, each signed with the "
        "test key `identity`. Any good signature does: all have the same size.",
        "cases": cases,
    }


SHORT_SIGNATURE = b'[1,"s","' + b"A" * 84 + b'"]\n'


def as_text(data: bytes) -> dict[str, str]:
    """In hexadecimal when it is cut inside a character."""
    try:
        return {"text": data.decode()}
    except UnicodeDecodeError:
        return {"text_hex": data.hex()}


def sealed_cases() -> dict[str, Any]:
    """The recording above, sealed; and what a reader must say of each file."""
    text = recording_whole()
    key = sha(b"fivenines test vector: the key of one recording")
    head = sealed_head(point(RECIPIENT), SESSION, point(IDENTITY), SEAL_KEY, key)
    # Cut anywhere: the second cut is inside a character.
    cuts = [0, 293, text.index(b"\xc3\xa9") + 1, 521, len(text)]
    parts = [text[a:b] for a, b in zip(cuts, cuts[1:])]

    def chunks(*bodies: tuple[int, bytes]) -> list[bytes]:
        return [
            chunk(key, i, plaintext(kind, body))
            for i, (kind, body) in enumerate(bodies, 1)
        ]

    good = chunks(*[(MORE, p) for p in parts[:-1]], (LAST, parts[-1]))
    first = good[0]
    big = chunks(
        (MORE, parts[0]),
        (MORE, (b'[0.000,"o","' + b"x" * (MAX_TEXT - 15) + b'"]\n')),
    )
    ours = sha(point(IDENTITY))
    theirs = recording_with(key=STRANGER)

    def one(text: bytes, by: bytes = head) -> bytes:
        """The whole of a recording in one chunk."""
        return by + chunks((LAST, text))[0]

    def named(session: str, machine: bytes) -> bytes:
        return sealed_head(point(RECIPIENT), session, machine, SEAL_KEY, key)

    def sized(size: int) -> bytes:
        """A chunk that opens, and is as long as no chunk is."""
        return head + first + chunk(key, 2, (b"\1\0\1x" + bytes(size))[: size - 16])

    files = [
        ("whole", head + b"".join(good)),
        ("a short one, in one chunk", one(recording_with())),
        ("empty", b""),
        ("cut inside its head", head[:100]),
        ("nothing after its head", head),
        ("cut between two chunks", head + b"".join(good[:3])),
        ("cut inside a character", head + b"".join(good[:2])),
        ("cut inside a chunk", head + b"".join(good)[:-1]),
        ("cut after one byte of a size", head + first + good[1][:1]),
        ("the largest chunk, then cut", head + b"".join(big)),
        (
            "the whole recording, but no last chunk",
            head + chunks((MORE, recording_with()))[0],
        ),
        (
            "a last chunk, but the recording inside has no end",
            head + b"".join(chunks((MORE, parts[0]), (LAST, text[293:521]))),
        ),
        ("another magic", b"FNSHELL2" + head[8:] + b"".join(good)),
        ("sealed to another key", head[:8] + bytes(8) + head[16:] + b"".join(good)),
        (
            "another session in its head",
            head[:16] + b"\x1b" + head[17:] + b"".join(good),
        ),
        ("another machine in its head", head[:32] + b"\0" + head[33:] + b"".join(good)),
        ("a one-time key off the curve", head[:64] + OFF_CURVE + head[129:]),
        ("the sealed key changed", head[:-1] + b"\0" + b"".join(good)),
        ("one bit of a chunk changed", head + first + good[1][:-1] + b"\0"),
        ("two chunks in the other order", head + first + good[2] + good[1] + good[3]),
        ("a chunk missing", head + first + b"".join(good[2:])),
        ("a chunk of 401 bytes, cut", head + b"\x01\x91xx"),
        ("a chunk over the largest, cut", head + b"\x81\x10xx"),
        ("a chunk twice", head + first + first + b"".join(good[1:])),
        ("something after the last chunk", head + b"".join(good) + b"\0"),
        (
            "a chunk without text",
            head + b"".join(chunks((MORE, parts[0]), (MORE, b""))),
        ),
        ("a kind of chunk unknown", head + b"".join(chunks((3, parts[0])))),
        (
            "padding that is not zero",
            head + first + chunk(key, 2, b"\1\0\1x" + b"\1" * 124),
        ),
        ("a size that no chunk has", head + first + b"\0\x91" + bytes(145)),
        ("a chunk of 16 bytes, all of it the tag", sized(16)),
        ("a chunk of 145 bytes", sized(145)),
        ("a chunk of 33,040 bytes", sized(33_040)),
        (
            "a text of 32,769 bytes",
            head + first + chunk(key, 2, plaintext(MORE, b"x" * 32_769)),
        ),
        (
            "the recording of another session inside",
            one(recording_with(session=OTHER_SESSION)),
        ),
        ("the recording of another machine inside", one(theirs)),
        (
            "a machine off the curve, in the head and in the text",
            one(
                recording_with(machine=b64u(OFF_CURVE)),
                named(SESSION, OFF_CURVE),
            ),
        ),
        (
            "a whole file of another session",
            one(
                recording_with(session=OTHER_SESSION),
                named(OTHER_SESSION, point(IDENTITY)),
            ),
        ),
        (
            "a stranger's file, signed with their own key",
            one(theirs, named(SESSION, point(STRANGER))),
        ),
    ]
    without_key = [
        ("whole, and the reader has no key", head + b"".join(good)),
        (
            "a stranger's file, and the reader has no key",
            one(theirs, named(SESSION, point(STRANGER))),
        ),
        ("cut between two chunks, no key", head + b"".join(good[:3])),
        (
            "a head that names another machine than the text, no key",
            one(recording_with(), named(SESSION, point(STRANGER))),
        ),
    ]
    cases = []
    for name, data, machine in [(n, d, ours) for n, d in files] + [
        (n, d, None) for n, d in without_key
    ]:
        verdict, read, proven = sealed_verdict(data, RECIPIENT, SESSION, machine)
        cases.append(
            {
                "name": name,
                "session": SESSION,
                "machine": b64u(machine) if machine else None,
                "file": data.hex(),
                "verdict": verdict,
                **as_text(read),
                "proven_bytes": proven,
            }
        )
    return {
        "recipient": point(RECIPIENT).hex(),
        "info": (LABEL_SEALED + head[:64]).hex(),
        "recording_key": key.hex(),
        "files": cases,
    }


def clock_cases() -> list[Any]:
    scripts: dict[str, list[tuple[int, str, int]]] = {
        "each one answered": [
            (0, "keepalive", 3600),
            (1, "alive", 3600),
            (10, "keepalive", 3590),
            (11, "alive", 3590),
        ],
        "never answered": [(0, "keepalive", 3600), (10, "keepalive", 3590)],
        "an old answer, late: it counts from the sending": [
            (0, "keepalive", 3600),
            (10, "keepalive", 3590),
            (20, "keepalive", 3580),
            (175, "alive", 3600),
            (179, "alive", 3590),
        ],
        "the same one twice": [
            (0, "keepalive", 3600),
            (1, "alive", 3600),
            (2, "alive", 3600),
        ],
        "one missing: the newest counts": [
            (0, "keepalive", 3600),
            (10, "keepalive", 3590),
            (12, "alive", 3590),
        ],
        "the same number sent twice: the older counts": [
            (0, "keepalive", 5),
            (1, "keepalive", 4),
            (2, "keepalive", 4),
            (3, "alive", 4),
        ],
        "a number never sent": [(0, "keepalive", 3600), (1, "alive", 3599)],
        "a number going back up": [
            (0, "keepalive", 3600),
            (10, "keepalive", 3590),
            (11, "alive", 3590),
            (12, "alive", 3600),
        ],
        "an answer read after the end is not used": [
            (0, "keepalive", 3600),
            (1, "alive", 3600),
            (100, "keepalive", 3500),
            (185, "alive", 3500),
        ],
        "nor one read at the very end": [(0, "keepalive", 3600), (180, "alive", 3600)],
        "typing just before the end": [(0, "keepalive", 3600), (179, "typed", 0)],
        "typing read after the end is not used": [
            (0, "keepalive", 3600),
            (1, "alive", 3600),
            (181, "typed", 0),
        ],
    }
    cases = []
    for name, events in scripts.items():
        clock, steps = Clock(), []
        for at, event, left in events:
            fine = True
            if event == "keepalive":
                clock.keepalive(at, left)
            else:
                fine = clock.reads(at) if event == "typed" else clock.alive(at, left)
            step = {"at": at, "event": event, "left": left, "used": fine}
            ends = clock.ends_at()
            if not fine and ends is not None:
                ends = min(at, ends)
            steps.append({**step, "ends_at": ends})
        cases.append({"name": name, "steps": steps})
    return cases


def lateness_cases() -> list[Any]:
    scripts = {
        "on time": [(100, 3600), (110, 3590), (120, 3580)],
        "late by the same 40 seconds from the first": [
            (140, 3600),
            (150, 3590),
            (160, 3580),
        ],
        "asked at 100, accepted at 125": [(126, 3600), (135, 3590)],
        "the third is 40 seconds late": [(100, 3600), (110, 3590), (160, 3580)],
        "the first was late, the others not": [(150, 3600), (151, 3590), (152, 3560)],
        "a drop, then all at once": [
            (100, 3600),
            (170, 3590),
            (170, 3540),
            (170, 3530),
        ],
    }
    return [
        {
            "name": name,
            "asked_at": 100,
            "max_minutes": 60,
            "arrivals": [{"at": at, "left": left} for at, left in arrivals],
            "late_by": lateness(100, 60, arrivals),
        }
        for name, arrivals in scripts.items()
    ]


# DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, base mode, first message. The first is
# RFC 9180's A.3.1 (AES-128-GCM). The RFC prints none for our suite, with
# AES-256-GCM: the second is from the file its authors made the appendix with,
# test-vectors.json of github.com/cfrg/draft-irtf-cfrg-hpke.
HPKE_VECTORS = [
    {
        "aead_id": 1,
        "info": "4f6465206f6e2061204772656369616e2055726e",
        "skRm": "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
        "skEm": "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb",
        "pkRm": "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
        "enc": "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
        "shared_secret": "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8",
        "key": "868c066ef58aae6dc589b6cfdd18f97e",
        "base_nonce": "4e0bc5018beba4bf004cca59",
        "aad": "436f756e742d30",
        "pt": "4265617574792069732074727574682c20747275746820626561757479",
        "ct": "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
    },
    {
        "aead_id": 2,
        "info": "4f6465206f6e2061204772656369616e2055726e",
        "skRm": "317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2",
        "skEm": "90345e3a1d116c1dd39ae76d95ab858c142223a63e44f8f85318cfa91a84858e",
        "pkRm": "04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c",
        "enc": "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0",
        "shared_secret": "48893fecd82f7c3456af6a42d8f56325d21e08c10fa81299986aaff54cde7b49",
        "key": "ee16802a936d5f544771131900ee6973d0551de9e852ece2ef34bf0d5f9e1d1d",
        "base_nonce": "9bc50980832a7b4b58c40161",
        "aad": "436f756e742d30",
        "pt": "4265617574792069732074727574682c20747275746820626561757479",
        "ct": "58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f",
    },
]


def key_line_cases() -> list[Any]:
    good = b64encode(point(PASSKEY)).decode()
    return [
        {"name": name, "line": line, "valid": key_line(line) is not None}
        for name, line in (
            ("the plain one", f"p256:{good} seb"),
            ("a label of 24 characters", f"p256:{good} a23456789-123456789-1234"),
            ("a label of 25 characters", f"p256:{good} a23456789-123456789-12345"),
            ("a label that starts with a dash", f"p256:{good} -seb"),
            ("a label that starts with a digit", f"p256:{good} 1seb"),
            ("a capital", f"p256:{good} Seb"),
            ("a quote", f"p256:{good} seb'"),
            ("a line feed at the end", f"p256:{good} seb\n"),
            ("two spaces", f"p256:{good}  seb"),
            ("something after the label", f"p256:{good} seb x"),
            ("no label", f"p256:{good}"),
            ("no padding", f"p256:{good[:-1]} seb"),
            (
                "stray bits before the padding",
                f"p256:{good[:-2]}{chr(ord(good[-2]) + 1)}= seb",
            ),
            ("another curve's name", f"p384:{good} seb"),
            ("a point off the curve", f"p256:{b64encode(OFF_CURVE).decode()} seb"),
            (
                "a point in its hybrid form",
                f"p256:{b64encode(hybrid(point(PASSKEY))).decode()} seb",
            ),
        )
    ]


def order_cases() -> list[Any]:
    return [
        {
            "name": name,
            "from": sender,
            "kinds": kinds,
            "over_at": over_at(sender, kinds),
        }
        for name, sender, kinds in (
            ("the page starts with its size", "page", ["resize", "alive", "typed"]),
            ("typing before the answer: it is kept", "page", ["resize", "typed"]),
            ("the page types first", "page", ["typed"]),
            ("the page answers first", "page", ["alive"]),
            ("the page closes first", "page", ["close"]),
            (
                "the machine starts with a keepalive",
                "machine",
                ["keepalive", "output"],
            ),
            ("the machine speaks first", "machine", ["output"]),
            ("the machine closes first", "machine", ["close"]),
            (
                "something after close",
                "machine",
                ["keepalive", "output", "close", "output"],
            ),
            ("typing after close", "page", ["resize", "close", "typed"]),
        )
    ]


LATER_HELLO = compact({**HELLO_VALUES, "v": 2})
KEYS_LISTED = [{"key": k.hex(), **a} for k, a in ACCOUNTS.items()]


def authorized_keys_cases() -> list[Any]:
    def line(key: ec.EllipticCurvePrivateKey, label: str) -> str:
        return f"p256:{b64encode(point(key)).decode()} {label}"

    ada, twice = line(OTHER_PASSKEY, "ada"), line(STRANGER, "eve")
    files = {
        "comments, bad lines, and a point on two lines": [
            "# who may open a shell here",
            "",
            line(PASSKEY, "seb"),
            line(STRANGER, "seb"),
            "p256:not-a-key seb",
            ada,
            " " + ada,
            twice,
            "#" + twice,
        ],
        "51 keys: the last one is not used": [
            line(fixed_key(f"key number {n}"), "seb") for n in range(51)
        ],
    }
    cases: list[Any] = []
    for name, lines in files.items():
        keys, logged = authorized_keys("\n".join(lines).encode())
        case: Any = {
            "name": name,
            "text": "\n".join(lines),
            "used": len(keys),
            "logged_lines": logged,
        }
        if len(keys) < 50:  # the text says it all
            case["keys"] = [{"key": k.hex(), "label": label} for k, label in keys]
        cases.append(case)
    return cases


def build() -> dict[str, Any]:
    keys = derive(
        ONCE_KEY, point(PAGE_KEY), sha(LABEL_REQUEST + compact(REQUEST_VALUES))
    )
    hello_good, hello_bad = hello_cases()
    request_good, request_bad = request_cases()
    frame_good, frame_bad = frame_cases(keys)
    names = ("web-1", "web-2", "db.example.test")
    return {
        "about": "The vectors of docs/remote-shell-protocol.md, made by "
        "tests/remote_shell_reference.py. Bytes are in hex. Every key is a TEST key, "
        "used nowhere else.",
        "test_keys": {
            name: {"private": scalar(key), "public": point(key).hex()}
            for name, key in (
                ("identity", IDENTITY),
                ("once_key", ONCE_KEY),
                ("page_key", PAGE_KEY),
                ("passkey_seb", PASSKEY),
                ("passkey_ada", OTHER_PASSKEY),
                ("stranger", STRANGER),
                ("recipient", RECIPIENT),
                ("seal_key", SEAL_KEY),
            )
        },
        "key_lines": key_line_cases(),
        "authorized_keys": authorized_keys_cases(),
        "codes": {
            "about": "The code of a machine, from its lasting key and its name.",
            "printed": [
                {"identity": point(k).hex(), "name": n, "code": code(point(k), n)}
                for k, n in [(IDENTITY, n) for n in names] + [(STRANGER, "web-1")]
            ],
            "typed": [
                {"text": t, "code": typed_code(t)}
                for t in (
                    "K7QF-2MXD-9TRA",
                    " k7qf 2mxd9tra ",
                    "K7QF-2MXD-9TRAA",
                    "OIL0-1234-5678",
                    "K7QF-2MXD-9TRU",
                    "",
                )
            ],
        },
        "hello": {
            "session": SESSION,
            "accepted": [
                {"name": n, "message": m.hex(), "text": m[65:].decode()}
                for n, m in hello_good
            ],
            "refused": [
                {"name": n, "why": w, "message": m.hex()} for n, w, m in hello_bad
            ],
        },
        "request": {
            "machine": {
                "rp_id": RP_ID,
                "origin": ORIGIN,
                "hello": HELLO_TEXT.decode(),
                "keys": KEYS_LISTED,
            },
            "text": compact(REQUEST_VALUES).decode(),
            "challenge": sha(LABEL_REQUEST + compact(REQUEST_VALUES)).hex(),
            "accepted": [{"name": n, "message": m.hex()} for n, m in request_good]
            + [
                {
                    "name": "version 1, when the machine speaks 2",
                    "machine": {"hello": LATER_HELLO.decode()},
                    "message": build_request({"hello": b64u(sha(LATER_HELLO))}).hex(),
                }
            ],
            "refused": [
                {"name": n, "refusal": w, "message": m.hex()} for n, w, m in request_bad
            ]
            + [
                {
                    "name": "its key was taken out after the hello",
                    "refusal": "key_unknown",
                    "machine": {"keys": KEYS_LISTED[1:]},
                    "message": build_request().hex(),
                }
            ],
        },
        "keys": {
            "shared": ONCE_KEY.exchange(ec.ECDH(), PAGE_KEY.public_key()).hex(),
            "salt": sha(LABEL_REQUEST + compact(REQUEST_VALUES)).hex(),
            **{who + "_info": info.decode() for who, info in INFO.items()},
            **{who + "_sends_with": key.hex() for who, key in keys.items()},
        },
        "frames": {
            "accepted": frame_good,
            "refused": [
                {"name": n, "from": s, "counter": c, "message": m.hex()}
                for n, s, c, m in frame_bad
            ],
            "order": order_cases(),
        },
        "messages": message_cases(),
        "transport": transport_cases(),
        "window": window_cases(),
        "typing": typing_cases(),
        "kept": kept_cases(),
        "start": start_cases(),
        "clock": {"machine": clock_cases(), "page": lateness_cases()},
        "recording": recording_cases(),
        "long_lines": long_line_cases(),
        "many_signatures": many_signature_cases(),
        "sealed": sealed_cases(),
        "hpke": HPKE_VECTORS,
    }


def text_of(vectors: dict[str, Any]) -> str:
    return json.dumps(vectors, indent=1, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    os.makedirs(os.path.dirname(PATH), exist_ok=True)
    with open(PATH, "w", encoding="ascii", newline="\n") as f:
        f.write(text_of(build()))
    sys.stdout.write(f"{PATH}: {os.path.getsize(PATH)} bytes\n")
