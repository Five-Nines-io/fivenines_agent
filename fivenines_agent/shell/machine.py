"""Where things are on this machine, and its log. For the programs that load no
cryptography too (`cleaner.py`).
"""

import base64
import contextlib
import grp
import hashlib
import os
import pwd
import shutil
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass

from fivenines_agent.shell.files import Unusable, read_file, read_mark
from fivenines_agent.shell.systems import CGROUPS, OS_RELEASE, PVEVERSION


def sudo_word(path: str = "/usr/sbin:/usr/bin:/sbin:/bin") -> str:
    """What comes before a command that we print for root to type. A machine can have no
    sudo (Proxmox VE, a Debian whose root has a password): root types the rest alone."""
    return "sudo " if shutil.which("sudo", path=path) else ""


SUDO = sudo_word()


def log(text: str) -> None:
    """One line of the system log. Whatever `text` holds, it stays one line."""
    safe = "".join(c if c.isprintable() else " " for c in text)
    line = safe.encode("ascii", "backslashreplace")[:2000]
    try:
        os.write(2, b"fivenines-shell: " + line + b"\n")
    except OSError:
        pass  # a full disk ends no session


def _groups(account: pwd.struct_passwd) -> set[str]:
    names = set()
    for number in os.getgrouplist(account.pw_name, account.pw_gid):
        with contextlib.suppress(KeyError):  # a number without a name
            names.add(grp.getgrgid(number).gr_name)
    return names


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
    subuid: str = "/etc/subuid"
    subgid: str = "/etc/subgid"
    login_defs: tuple[str, ...] = ("/etc/login.defs", "/usr/etc/login.defs")
    languages: tuple[str, ...] = ("/etc/locale.conf", "/etc/default/locale")
    locks: str = "/proc/locks"
    setup_lock: str = "/run/fivenines_setup.lock"
    package_locks: tuple[str, ...] = (
        "/var/lib/dpkg/lock-frontend",
        "/var/lib/dpkg/lock",
        "/var/lib/rpm/.rpm.lock",
        "/usr/lib/sysimage/rpm/.rpm.lock",
    )
    # Of those whose work we could not see: Arch, Gentoo, Void, NixOS, Solus.
    other_packages: tuple[str, ...] = (
        "/var/lib/pacman/local",
        "/var/db/pkg",
        "/var/db/xbps",
        "/etc/NIXOS",
        "/var/lib/eopkg",
    )
    program: str = "/opt/fivenines/fivenines_agent"
    units: str = "/etc/systemd/system"
    booted: str = "/run/systemd/system"
    os_release: tuple[str, ...] = OS_RELEASE
    cgroups: tuple[str, str] = CGROUPS
    pveversion: str = PVEVERSION
    systemd: str = "/proc/1/exe"  # the one that runs
    selinux: str = "/sys/fs/selinux/context"  # it is asked whether a domain exists
    sudoers: str = "/etc/sudoers.d"
    crontabs: tuple[str, ...] = (
        "/var/spool/cron/crontabs",
        "/var/spool/cron/tabs",
        "/var/spool/cron",
    )
    at_jobs: tuple[str, ...] = (
        "/var/spool/cron/atjobs",
        "/var/spool/atjobs",
        "/var/spool/at",
    )
    mail: str = "/var/mail"
    mounts: str = "/proc/self/mountinfo"
    agent: str = "fivenines"
    user: Callable[[str], pwd.struct_passwd] = pwd.getpwnam
    users: Callable[[], list[pwd.struct_passwd]] = pwd.getpwall
    groups: Callable[[pwd.struct_passwd], set[str]] = _groups
    host_name: Callable[[], str] = socket.gethostname
    date: Callable[[], float] = time.time

    def file(self, name: str) -> str:
        return os.path.join(self.settings, name)

    def read(self, name: str, private: bool = False) -> bytes | None:
        return read_file(self.file(name), self.top, self.root, private)

    def groups_of_processes(self) -> str:
        """Where systemd's groups are, with their limit of processes."""
        new, old = self.cgroups
        return os.path.dirname(new) if os.path.exists(new) else old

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

    def has_key(self, key: str) -> bool:
        """Whether this key, a fingerprint, is still in `authorized_keys`. It says
        nothing of whether it can open a session: it is asked of one that did."""
        for line in (self.read("authorized_keys") or b"").split(b"\n"):
            with contextlib.suppress(ValueError):
                point = line.removeprefix(b"p256:").partition(b" ")[0]
                found = hashlib.sha256(base64.b64decode(point, validate=True)).digest()
                if base64.urlsafe_b64encode(found).decode().rstrip("=") == key:
                    return True
        return False

    def marks(self) -> dict[str, str]:
        """What tells this machine from a copy of it."""
        found = {
            "machine_id": read_mark(self.machine_id),
            "product_uuid": read_mark(self.product_uuid),
        }
        return {name: value for name, value in found.items() if value is not None}
