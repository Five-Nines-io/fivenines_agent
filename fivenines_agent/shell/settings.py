"""What root decided for this machine: the files of /etc/fivenines_shell.

Nothing here comes from the network, and the server can name none of it.
"""

import base64
import errno
import os
import re
from dataclasses import dataclass
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent.shell.files import Unusable, lines, read_file
from fivenines_agent.shell.forms import (
    CURVE,
    NAME,
    USER,
    load_point,
    read_authorized_keys,
    read_key_line,
)
from fivenines_agent.shell.handshake import MAX_MINUTES, Account
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.webauthn import Site

# The public key that recordings are sealed to when root's config names none,
# written as in `authorized_keys`: p256:<base64 of the 65 bytes>. Only the one
# who holds its private half can read a recording.
RELEASE_RECORDING_KEY = (
    "p256:BME+DBXHgMu/FqPpQOrgXA4WfnI8dCsOzQJA75ETeCPjXsj9QjQcnZI"
    "LPz27z3CA/TNJcW90ra6koY5jhqiZqXQ="
)

SITE = Site("shell.fivenines.io", "https://shell.fivenines.io")
SHADOW_MAX = 16_777_216  # a machine can have many accounts
# The day (1970-01-03) on which our accounts have expired since they are made: nothing
# but the shell opens them. Nobody closes an account with this one.
EXPIRED = b"2"
SESSIONS_MOST = 10  # what the relay takes from one machine
DOMAIN = re.compile(r"[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+")
DOMAIN_OF_SHELL = "system_u:system_r:unconfined_service_t:s0"  # as in the units
UNITS = (
    *("fivenines-shell.socket", "fivenines-shell@.service"),
    "fivenines-shell-reap@.service",
)
NUMBER = re.compile(r"[1-9][0-9]{0,4}")
KNOWN = (
    *("name", "max_minutes", "idle_minutes", "max_sessions"),
    *("rp_id", "origin", "recording_key"),
)


def check_domain(machine: Machine) -> None:
    """systemd starts nothing in a domain that the policy does not know, and the
    socket would refuse everybody without a word."""
    try:
        fd = os.open(machine.selinux, os.O_WRONLY | os.O_CLOEXEC)
    except FileNotFoundError:
        return  # no SELinux here
    try:
        os.write(fd, DOMAIN_OF_SHELL.encode())
    except OSError as error:
        if error.errno != errno.EINVAL:
            raise
        raise Unusable(
            f"the SELinux policy of this machine does not know {DOMAIN_OF_SHELL}, "
            "the domain of the shell's unit, so no session can start: the usual "
            "policy, `targeted`, has it (`sestatus` names the one that is loaded)"
        ) from None
    finally:
        os.close(fd)


@dataclass(frozen=True)
class Settings:
    name: str
    max_minutes: int
    idle_minutes: int
    max_sessions: int
    site: Site
    recipient: ec.EllipticCurvePublicKey


# Each setting of `config`: where its line is, and its value.
Given = dict[str, tuple[str, str]]


def _number(given: Given, name: str, usual: int, most: int) -> int:
    where, text = given.get(name, ("", str(usual)))
    if not NUMBER.fullmatch(text) or int(text) > most:
        raise Unusable(
            f"{where}: {name} must be a number from 1 to {most}, as in "
            f"`{name} {usual}`"
        )
    return int(text)


def _site(given: Given) -> Site:
    if "rp_id" not in given and "origin" not in given:
        return SITE
    _, rp_id = given.get("rp_id", ("", ""))
    _, origin = given.get("origin", ("", ""))
    where, _ = given.get("origin") or given["rp_id"]
    host = re.sub(r":[1-9][0-9]{0,4}$", "", origin.removeprefix("https://"))
    if not (
        DOMAIN.fullmatch(rp_id)
        and origin.startswith("https://")
        and DOMAIN.fullmatch(host)
        and ("." + host).endswith("." + rp_id)
    ):
        raise Unusable(
            f"{where}: rp_id and origin go together, as in "
            f"`rp_id {SITE.rp_id}` and `origin {SITE.origin}`: take both lines "
            "away to have these two"
        )
    return Site(rp_id, origin)


def _recipient(path: str, given: Given) -> ec.EllipticCurvePublicKey:
    where, text = given.get("recording_key", (path, RELEASE_RECORDING_KEY))
    if not text:
        raise Unusable(
            f"{where}: no recording_key, and this release has none of its own: "
            "nobody could read the recording of a session. Write "
            "`recording_key p256:<public key>` there"
        )
    try:
        # The same form as a person's key, which has a label after it.
        point, _ = read_key_line(text + " recording")
    except ValueError:
        raise Unusable(
            f"{where}: recording_key must be p256: and a public key"
        ) from None
    return load_point(point)


def usual_name(machine: Machine) -> str:
    """Without a `name` in root's `config`."""
    return machine.host_name().lower().removesuffix(".")


def read_settings(machine: Machine) -> Settings:
    """A name this release does not know opens nothing, as a wrong value: root
    would believe in a limit that is not there."""
    path = machine.file("config")
    given: Given = {}
    for where, name, value in lines(path, machine.read("config") or b""):
        if name not in KNOWN:
            raise Unusable(
                f"{where}: {name!r} is not a setting this release knows: correct it "
                f"or take the line away (there are {', '.join(KNOWN)})"
            )
        if name in given:
            raise Unusable(f"{where}: {name} is there twice: take one line away")
        given[name] = where, value
    where, name = given.get("name", (path, usual_name(machine)))
    if not NAME.fullmatch(name):
        raise Unusable(
            f"{where}: `name` must be 1 to 64 characters of a-z, 0-9, point, hyphen "
            "and underscore, a letter or a digit at both ends; without it the "
            "host name is used, and it must fit too"
        )
    return Settings(
        name=name,
        max_minutes=_number(given, "max_minutes", 60, MAX_MINUTES),
        idle_minutes=_number(given, "idle_minutes", 15, MAX_MINUTES),
        max_sessions=_number(given, "max_sessions", 3, SESSIONS_MOST),
        site=_site(given),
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
    said = {name: value for _, name, value in lines(path, data)}
    try:
        kind, _, text = said.get("key", "").partition(":")
        secret = base64.b64decode(text, validate=True)
        if kind != "p256" or len(secret) != 32:
            raise ValueError
        key = ec.derive_private_key(int.from_bytes(secret, "big"), CURVE)
    except ValueError:
        # Never with the text: it holds the key.
        raise Unusable(
            f"{path} holds no key that can be used: put back the one it had, or "
            "take the file away and turn the shell on again, for a new key"
        ) from None
    now = machine.marks()
    for name in ("machine_id", "product_uuid"):
        if name in said and said[name] != now.get(name):
            return key, name
    return key, None


# --- the people ---------------------------------------------------------------


def read_people(machine: Machine) -> tuple[list[Account], list[str]]:
    """Each key with its account, and what to log."""
    path = machine.file("authorized_keys")
    keys, wrong = read_authorized_keys(machine.read("authorized_keys") or b"")
    made = read_accounts(machine)
    with_sudo = {one.user for one in made if one.sudo}
    said = [
        f"{path}: line {number} is not used (not `p256:<key> <label>`, a key that is "
        "there twice, or one too many)"
        for number in wrong
    ]
    people = []
    for point, label in keys:
        user = "shell-" + label
        mine = living(machine, made, user) if user in with_sudo else None
        people.append(Account(point, user, mine is not None and mine.sudo))
    return people, said


class Made(NamedTuple):
    """An account that `allow` made: its number, and whether it has sudo."""

    user: str
    number: int | None
    sudo: bool


def read_accounts(machine: Machine) -> list[Made]:
    """`shell-seb 60800 sudo`, one a line. A name alone says nothing: root can delete
    the account, and make another one of that name. A line stays after its account:
    the number was given, and a name that comes back has one line more."""
    path, made = machine.file("accounts"), dict[tuple[str, int | None], Made]()
    data = machine.read("accounts", private=True) or b""
    for where, user, more in lines(path, data):
        if not USER.fullmatch(user):
            continue
        number, _, rest = more.partition(" ")
        known = int(number) if re.fullmatch("[0-9]{1,10}", number) else None
        if (user, known) in made:  # which of the two gives sudo is not guessed
            raise Unusable(f"{where}: {user} is there twice: take one line away")
        made[user, known] = Made(user, known, "sudo" in rest.split())
    return list(made.values())


def living(machine: Machine, made: list[Made], user: str) -> Made | None:
    """The line of the account that has this name today, None when it is not ours."""
    try:
        number = machine.user(user).pw_uid
    except KeyError:
        return None
    return next((one for one in made if one[:2] == (user, number)), None)


def why_nobody(machine: Machine, people: list[Account]) -> str | None:
    """Why none of them can enter. It stops at the first who can: the agent asks every
    few minutes."""
    whys = []
    for one in people:
        why = why_not(machine, one.user)
        if why is None:
            return None
        whys.append(why)
    return f"nobody who has a key here can enter: {whys[0]}"


def why_not(machine: Machine, user: str) -> str | None:
    """Why this account cannot be opened, None when it can. The shell does not go
    through PAM, so what PAM would refuse is looked at here."""
    numbers = {one.number for one in read_accounts(machine) if one.user == user}
    if not numbers:
        return f"{user} is not an account that `shell allow` made"
    try:
        found = machine.user(user)
    except KeyError:
        return f"{user} has no account on this machine any more"
    if found.pw_uid == 0:
        return f"{user} has the number of root"
    if found.pw_uid not in numbers:
        return f"{user} is another account than the one that `shell allow` made"
    dates = dates_of(machine, user)
    if not dates:  # `shell allow` makes an account with its line
        return f"the account {user} has no line in {machine.shadow}"
    # Ours keeps it for the shell alone; any other one is root's, who closed it.
    if any(date != EXPIRED and has_passed(machine, date) for date in dates):
        return f"the account {user} has expired (chage -l {user})"
    return None


def dates_of(machine: Machine, user: str) -> list[bytes]:
    """The day on which each of its lines expires, empty when it never does."""
    shadow = read_file(machine.shadow, machine.top, machine.root, most=SHADOW_MAX)
    rows = [line.split(b":") for line in (shadow or b"").split(b"\n")]
    mine = [row for row in rows if row[0] == user.encode("ascii")]
    return [row[7] if len(row) > 7 else b"" for row in mine]


def has_passed(machine: Machine, date: bytes) -> bool:
    if not date:
        return False
    return not date.isdigit() or machine.date() >= 86_400 * int(date)


def takes_logins(machine: Machine, user: str) -> bool:
    """Whether something else than the shell can open this account: ssh, with a key that
    its person puts in their home. PAM refuses one that has expired, and so does sshd
    where it does not ask PAM."""
    return not all(has_passed(machine, date) for date in dates_of(machine, user))
