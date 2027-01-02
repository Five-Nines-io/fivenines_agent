"""Which system this is, and what the shell needs that anybody can look at. Root's
commands and the agent read it, so this imports nothing and asks no right of root.

The names below decide nothing: a machine says by itself whether it can have the shell
(`proof.py`). They are the systems that we run it on ourselves, which root is told.
"""

import os
import re
from typing import NamedTuple

# They call themselves "debian" too, with Debian's number. The end of their kernel's
# release tells them.
PROXMOX = "Proxmox VE"
NOT_VE = "a Proxmox system that is not Proxmox VE"
OTHERS = (
    (r"-pve", PROXMOX),
    (r"-rpi-[a-z0-9]+", "Raspberry Pi OS"),  # 6.6.20+rpt-rpi-v8, 6.1.0-rpi7-rpi-v8
)
# As os-release says (ID, VERSION_ID), which of OTHERS it is, and as people say.
#
# The first ones: people opened sessions on these before a machine was asked anything, so
# nothing that `proof.py` asks may refuse one there.
SYSTEMS = (
    ("debian", "12", None, "Debian 12"),
    ("debian", "13", None, "Debian 13"),
    ("ubuntu", "22.04", None, "Ubuntu 22.04"),
    ("ubuntu", "24.04", None, "Ubuntu 24.04"),
    ("ubuntu", "26.04", None, "Ubuntu 26.04"),
    ("debian", "12", PROXMOX, "Proxmox VE 8"),
    ("debian", "13", PROXMOX, "Proxmox VE 9"),
)
# Those that came after: the machine is asked, root is not. One is here when sessions
# were opened and ended on it, and they were on x86_64 alone. Another system can have
# the same name and number.
PLAYED: tuple[tuple[str, str, str | None, str], ...] = (
    ("rocky", "9", None, "Rocky Linux 9"),
    ("almalinux", "9", None, "AlmaLinux 9"),
    ("ol", "9", None, "Oracle Linux 9"),
    ("centos", "9", None, "CentOS Stream 9"),
    ("debian", "11", None, "Debian 11"),
    ("rocky", "10", None, "Rocky Linux 10"),
    ("amzn", "2023", None, "Amazon Linux 2023"),
    ("fedora", "45", None, "Fedora 45"),
)
# The same for machines that have version 1 of the groups of processes, where it is what
# the system comes with. None of the others was played that way, nor these with version 2:
# root is asked there.
OLD_GROUPS: tuple[tuple[str, str, str | None, str], ...] = (
    ("rocky", "8", None, "Rocky Linux 8"),
    ("ubuntu", "20.04", None, "Ubuntu 20.04"),
)
OS_RELEASE = ("/etc/os-release", "/usr/lib/os-release")
# There when version 2 of the groups of processes is used alone, then where version 1
# has the one of its trees that limits how many there may be (`births.py`).
CGROUPS = ("/sys/fs/cgroup/cgroup.controllers", "/sys/fs/cgroup/pids")
# Proxmox VE has it. Proxmox's Backup Server and Mail Gateway have the same kernel.
PVEVERSION = "/usr/bin/pveversion"
PROCESSORS = ("x86_64", "aarch64")
MAX_BYTES = 65536


class Here(NamedTuple):
    """The system of this machine."""

    called: str
    kind: str  # its name and the first part of its number: what root says yes to
    first: bool  # one of SYSTEMS, with the groups of processes that it comes with
    played: bool  # one of those, or of PLAYED, or of OLD_GROUPS


def _read(paths: tuple[str, ...]) -> str:
    """The first that can be read, as every program does."""
    for path in paths:
        try:
            with open(path, "rb") as f:
                return f.read(MAX_BYTES).decode("ascii", "replace")
        except OSError:
            continue
    return ""


def _value(text: str, name: str) -> str:
    found = re.findall(rf"^{name}=[\"']?([a-z0-9._-]*)", text, re.MULTILINE)
    return found[-1] if found else ""


def _other(pveversion: str) -> str | None:
    release = os.uname().release
    other = next(
        (called for end, called in OTHERS if re.search(rf"{end}\Z", release)), None
    )
    if other == PROXMOX and not os.path.exists(pveversion):
        return NOT_VE
    return other


def which(
    os_release: tuple[str, ...] = OS_RELEASE,
    cgroups: tuple[str, str] = CGROUPS,
    pveversion: str = PVEVERSION,
) -> Here:
    text, other = _read(os_release), _other(pveversion)
    name, version = _value(text, "ID"), _value(text, "VERSION_ID")
    # Proxmox makes VE for this one alone. A port to another is another system.
    x86 = os.uname().machine == "x86_64"

    def named(systems: tuple[tuple[str, str, str | None, str], ...]) -> str | None:
        for known, number, one, called in systems:
            same = name == known and f"{version}.".startswith(f"{number}.")
            if same and other == one and (x86 or one != PROXMOX):
                return called
        return None

    new = os.path.exists(cgroups[0])
    first, later = named(SYSTEMS), named(PLAYED + OLD_GROUPS) if x86 else None
    # With the groups of processes that we played it with.
    played = named(SYSTEMS + PLAYED if new else OLD_GROUPS) is not None
    major = version.partition(".")[0]
    if len(major) > 4:  # a date: one that is a little newer every day
        major = ""
    return Here(
        called=first
        or later
        or other
        or f"{name} {version}".strip()
        or "a system without a name",
        kind=f"{other or name or 'none'} {major}".strip(),
        first=new and first is not None,
        played=played and (x86 or first is not None),
    )


def ours() -> str:
    """The systems that we run it on ourselves, for root to read."""
    *most, last = [called for *_, called in SYSTEMS + PLAYED + OLD_GROUPS]
    return f"{', '.join(most)} and {last}"


def unsupported(
    os_release: tuple[str, ...] = OS_RELEASE,
    cgroups: tuple[str, str] = CGROUPS,
    pveversion: str = PVEVERSION,
) -> str | None:
    """Why this machine cannot have the shell, as anybody can see. None when nothing
    says so: the rest is asked of it (`proof.py`)."""
    if _other(pveversion) == NOT_VE:
        return f"the shell is not for {NOT_VE}"
    if not any(map(os.path.exists, cgroups)):
        return "nothing limits how many programs a session may start here (cgroups)"
    processor = os.uname().machine
    if processor not in PROCESSORS:
        known = " and ".join(PROCESSORS)
        return f"the shell is for {known} processors, and this one is {processor}"
    return None
