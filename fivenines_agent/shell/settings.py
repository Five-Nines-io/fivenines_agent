"""What root decided for this machine: the files of /etc/fivenines_shell.

Nothing here comes from the network, and the server can name none of it.
"""

import base64
import os
import pwd
import re
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent.shell.files import Unusable, lines, read_file, read_mark
from fivenines_agent.shell.forms import (
    CURVE,
    NAME,
    USER,
    load_point,
    read_authorized_keys,
    read_key_line,
)
from fivenines_agent.shell.handshake import MAX_MINUTES, Account
from fivenines_agent.shell.webauthn import Site

# The public key that recordings are sealed to when root's config names none,
# written as in `authorized_keys`: p256:<base64 of the 65 bytes>. Empty until
# the real one exists: then only `recording_key` in root's config opens a
# shell, so no release can carry a key made for tests.
RELEASE_RECORDING_KEY = ""

SITE = Site("shell.fivenines.io", "https://shell.fivenines.io")
SHADOW_MAX = 16_777_216  # a machine can have many accounts
SESSIONS_MOST = 10  # what the relay takes from one machine
DOMAIN = re.compile(r"[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+")
NUMBER = re.compile(r"[1-9][0-9]{0,4}")


@dataclass(frozen=True)
class Machine:
    """Where things are. The caller says it: a test gives its own directory, and
    no variable of the environment changes any of it."""

    top: str = "/"
    root: int = 0
    settings: str = "/etc/fivenines_shell"
    run: str = "/run/fivenines-shell"
    machine_id: str = "/etc/machine-id"
    product_uuid: str = "/sys/class/dmi/id/product_uuid"
    shadow: str = "/etc/shadow"
    languages: tuple[str, ...] = ("/etc/locale.conf", "/etc/default/locale")
    locks: str = "/proc/locks"
    package_locks: tuple[str, ...] = (
        "/var/lib/dpkg/lock-frontend",
        "/var/lib/dpkg/lock",
        "/var/lib/rpm/.rpm.lock",
        "/usr/lib/sysimage/rpm/.rpm.lock",
    )
    agent: str = "fivenines"
    user: Callable[[str], pwd.struct_passwd] = pwd.getpwnam
    host_name: Callable[[], str] = socket.gethostname
    date: Callable[[], float] = time.time

    def file(self, name: str) -> str:
        return os.path.join(self.settings, name)

    def read(self, name: str, private: bool = False) -> bytes | None:
        return read_file(self.file(name), self.top, self.root, private)

    def is_off(self) -> bool:
        """The mark that `off` leaves, whatever it is made of. One that cannot be
        looked at is not "on"."""
        path = self.file("off")
        try:
            os.lstat(path)
        except FileNotFoundError:
            return False
        except OSError as error:
            raise Unusable(f"{path} cannot be read ({error.strerror})") from None
        return True

    def marks(self) -> dict[str, str]:
        """What tells this machine from a copy of it."""
        found = {
            "machine_id": read_mark(self.machine_id),
            "product_uuid": read_mark(self.product_uuid),
        }
        return {name: value for name, value in found.items() if value is not None}


@dataclass(frozen=True)
class Settings:
    name: str
    max_minutes: int
    idle_minutes: int
    max_sessions: int
    site: Site
    recipient: ec.EllipticCurvePublicKey


def _number(path: str, given: dict[str, str], name: str, usual: int, most: int) -> int:
    text = given.get(name, str(usual))
    if not NUMBER.fullmatch(text) or int(text) > most:
        raise Unusable(f"{path}: {name} must be a number from 1 to {most}")
    return int(text)


def _site(path: str, given: dict[str, str]) -> Site:
    if "rp_id" not in given and "origin" not in given:
        return SITE
    rp_id, origin = given.get("rp_id", ""), given.get("origin", "")
    host = re.sub(r":[1-9][0-9]{0,4}$", "", origin.removeprefix("https://"))
    if not (
        DOMAIN.fullmatch(rp_id)
        and origin.startswith("https://")
        and DOMAIN.fullmatch(host)
        and ("." + host).endswith("." + rp_id)
    ):
        raise Unusable(
            f"{path}: rp_id and origin go together, as in "
            f"`rp_id {SITE.rp_id}` and `origin {SITE.origin}`"
        )
    return Site(rp_id, origin)


def _recipient(path: str, given: dict[str, str]) -> ec.EllipticCurvePublicKey:
    text = given.get("recording_key", RELEASE_RECORDING_KEY)
    if not text:
        raise Unusable(
            f"{path}: no recording_key, and this release has none of its own: "
            "nobody could read the recording of a session"
        )
    try:
        # The same form as a person's key, which has a label after it.
        point, _ = read_key_line(text + " recording")
    except ValueError:
        raise Unusable(
            f"{path}: recording_key must be p256: and a public key"
        ) from None
    return load_point(point)


def read_settings(machine: Machine) -> Settings:
    """A name this release does not know opens nothing, as a wrong value: root
    would believe in a limit that is not there."""
    path = machine.file("config")
    given: dict[str, str] = {}
    known = {"name", "max_minutes", "idle_minutes", "max_sessions"}
    known |= {"rp_id", "origin", "recording_key"}
    for name, value in lines(path, machine.read("config") or b""):
        if name not in known:
            raise Unusable(f"{path}: {name!r} is not a setting this release knows")
        elif name in given:
            raise Unusable(f"{path}: {name} is there twice")
        else:
            given[name] = value
    name = given.get("name", machine.host_name().lower().removesuffix("."))
    if not NAME.fullmatch(name):
        raise Unusable(
            f"{path}: `name` must be 1 to 64 characters of a-z, 0-9, point, hyphen "
            "and underscore, a letter or a digit at both ends; without it the "
            "host name is used, and it must fit too"
        )
    return Settings(
        name=name,
        max_minutes=_number(path, given, "max_minutes", 60, MAX_MINUTES),
        idle_minutes=_number(path, given, "idle_minutes", 15, MAX_MINUTES),
        max_sessions=_number(path, given, "max_sessions", 3, SESSIONS_MOST),
        site=_site(path, given),
        recipient=_recipient(path, given),
    )


# --- the machine's lasting key ------------------------------------------------


def write_identity(key: ec.EllipticCurvePrivateKey, marks: dict[str, str]) -> bytes:
    """The content of `machine_key`: the key, and what the machine looked like."""
    secret = key.private_numbers().private_value.to_bytes(32, "big")
    said = {"key": "p256:" + base64.b64encode(secret).decode("ascii"), **marks}
    return "".join(f"{name} {value}\n" for name, value in said.items()).encode("ascii")


def read_identity(machine: Machine) -> tuple[ec.EllipticCurvePrivateKey, str | None]:
    """The key, and the mark that is not the one the key was made with: this
    machine is a copy then, and must not answer with its model's key."""
    path = machine.file("machine_key")
    data = machine.read("machine_key", private=True)
    if data is None:
        raise Unusable(f"{path} is not there: this machine has no key yet")
    said = dict(lines(path, data))
    try:
        kind, _, text = said.get("key", "").partition(":")
        secret = base64.b64decode(text, validate=True)
        if kind != "p256" or len(secret) != 32:
            raise ValueError
        key = ec.derive_private_key(int.from_bytes(secret, "big"), CURVE)
    except ValueError:
        # Never with the text: it holds the key.
        raise Unusable(f"{path} holds no key that can be used") from None
    now = machine.marks()
    for name in ("machine_id", "product_uuid"):
        if name in said and said[name] != now.get(name):
            return key, name
    return key, None


# --- the people ---------------------------------------------------------------


def read_people(machine: Machine) -> tuple[list[Account], list[str]]:
    """Each key with its account, and what to log. `accounts` says which accounts
    `allow` made, one a line, with `sudo` after those that have it."""
    path = machine.file("authorized_keys")
    keys, wrong = read_authorized_keys(machine.read("authorized_keys") or b"")
    sudo = _made(machine)
    said = [
        f"{path}: line {number} is not used (not `p256:<key> <label>`, a key that is "
        "there twice, or one too many)"
        for number in wrong
    ]
    people = []
    for point, label in keys:
        user = "shell-" + label
        people.append(Account(point, user, sudo.get(user, False)))
    return people, said


def _made(machine: Machine) -> dict[str, bool]:
    path, made = machine.file("accounts"), {}
    for user, more in lines(path, machine.read("accounts", private=True) or b""):
        if not USER.fullmatch(user):
            continue
        if user in made:  # which of the two lines gives sudo is not guessed
            raise Unusable(f"{path}: {user} is there twice")
        made[user] = "sudo" in more.split()
    return made


def why_not(machine: Machine, user: str) -> str | None:
    """Why this account cannot be opened, None when it can. The shell does not go
    through PAM, so what PAM would refuse is looked at here."""
    if user not in _made(machine):
        return f"{user} is not an account that `shell allow` made"
    try:
        found = machine.user(user)
    except KeyError:
        return f"{user} has no account on this machine any more"
    if found.pw_uid == 0:
        return f"{user} has the number of root"
    shadow = read_file(machine.shadow, machine.top, machine.root, most=SHADOW_MAX)
    rows = [line.split(b":") for line in (shadow or b"").split(b"\n")]
    mine = [row for row in rows if row[0] == user.encode("ascii")]
    if not mine:  # `shell allow` makes an account with its line
        return f"the account {user} has no line in {machine.shadow}"
    for row in mine:
        if len(row) > 7 and row[7]:
            if not row[7].isdigit() or machine.date() >= 86_400 * int(row[7]):
                return f"the account {user} has expired (chage -l {user})"
    return None
