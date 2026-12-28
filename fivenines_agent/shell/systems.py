"""The systems that the shell is for. Root's commands and the agent read the same list,
so this imports nothing, asks no right of root, and reads two files that anybody can.
"""

import os
import re

# As os-release says (ID, VERSION_ID), and as people do. One is here when sessions were
# opened and ended on it. Another system can call itself by the same name and number.
SYSTEMS = (
    ("debian", "12", "Debian 12"),
    ("ubuntu", "24.04", "Ubuntu 24.04"),
    ("ubuntu", "26.04", "Ubuntu 26.04"),
)
# They call themselves "debian 12" too. The end of their kernel's release tells them.
OTHERS = (
    (r"-pve", "Proxmox VE"),
    (r"-rpi-[a-z0-9]+", "Raspberry Pi OS"),  # 6.6.20+rpt-rpi-v8, 6.1.0-rpi7-rpi-v8
)
OS_RELEASE = ("/etc/os-release", "/usr/lib/os-release")
# There when version 2 alone is used, which the systems above start with.
CGROUP = "/sys/fs/cgroup/cgroup.controllers"
PROCESSORS = ("x86_64", "aarch64")
MAX_BYTES = 65536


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


def unsupported(
    os_release: tuple[str, ...] = OS_RELEASE, cgroup: str = CGROUP
) -> str | None:
    """Why the shell is not for this system, None when it is."""
    text = _read(os_release)
    name, version = _value(text, "ID"), _value(text, "VERSION_ID")
    kernel = os.uname()
    here = next(
        (called for end, called in OTHERS if re.search(rf"{end}\Z", kernel.release)),
        None,
    )
    if here or not any(
        name == known and f"{version}.".startswith(f"{number}.")
        for known, number, _ in SYSTEMS
    ):
        *most, last = [called for _, _, called in SYSTEMS]
        here = here or f"{name} {version}".strip() or "a system without a name"
        return f"the shell is for {', '.join(most)} and {last}, and this is {here}"
    if not os.path.exists(cgroup):
        return "the shell needs cgroup version 2, and this machine was started without"
    if kernel.machine not in PROCESSORS:
        known = " and ".join(PROCESSORS)
        return f"the shell is for {known} processors, and this one is {kernel.machine}"
    return None
