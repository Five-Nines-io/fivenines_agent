"""The uname dict sent to the server with every payload.

On Windows, ``platform.uname().release`` depends on the Python that runs the
agent. The MSI bundles Python 3.11, whose platform module answers "10" on
every Windows 10, Windows 11 and Windows Server 2016 or later: its client
table stops at 10.0 and its server table at 2012 R2. Python 3.12 answers "11"
on a Windows 11 workstation and "2025Server", "2022Server", ... on a server or
a domain controller, from the OS product type. Windows Server 2025 and
Windows 11 24H2 share NT build 10.0.26100, so the release word is the only
thing in the payload that tells the server one from the other.

``uname_dict()`` therefore recomputes ``release`` on Windows with Python
3.12's own tables and rule (``platform.win32_ver`` in CPython 3.12.13), so the
words are the same whichever Python built the binary: a later bump of the MSI
to 3.12+ changes nothing. Off Windows, and on any error, the dict is
platform's own, untouched.
"""

import platform
import sys

# CPython 3.12.13 Lib/platform.py, _WIN32_CLIENT_RELEASES and
# _WIN32_SERVER_RELEASES, verbatim: newest first, the first entry whose
# version is <= the OS version wins.
_WIN32_CLIENT_RELEASES = [
    ((10, 1, 0), "post11"),
    ((10, 0, 22000), "11"),
    ((6, 4, 0), "10"),
    ((6, 3, 0), "8.1"),
    ((6, 2, 0), "8"),
    ((6, 1, 0), "7"),
    ((6, 0, 0), "Vista"),
    ((5, 2, 3790), "XP64"),
    ((5, 2, 0), "XPMedia"),
    ((5, 1, 0), "XP"),
    ((5, 0, 0), "2000"),
]

_WIN32_SERVER_RELEASES = [
    ((10, 1, 0), "post2025Server"),
    ((10, 0, 26100), "2025Server"),
    ((10, 0, 20348), "2022Server"),
    ((10, 0, 17763), "2019Server"),
    ((6, 4, 0), "2016Server"),
    ((6, 3, 0), "2012ServerR2"),
    ((6, 2, 0), "2012Server"),
    ((6, 1, 0), "2008ServerR2"),
    ((6, 0, 0), "2008Server"),
    ((5, 2, 0), "2003Server"),
    ((5, 0, 0), "2000Server"),
]

# OSVERSIONINFOEX wProductType: VER_NT_WORKSTATION. 2 is VER_NT_DOMAIN_CONTROLLER
# and 3 VER_NT_SERVER; Python 3.12 reads every type but 1 as a server.
_VER_NT_WORKSTATION = 1


def windows_release(version, release):
    """Python 3.12's ``platform.release()`` word for this Windows.

    ``version`` is the uname dict's own (``"10.0.26100"``, from ``cmd /c ver``,
    or from ``sys.getwindowsversion().platform_version`` when ``ver`` fails):
    the build that decides the word is then the build the payload ships, so
    the two cannot disagree. ``release`` (platform's own word) is returned
    unchanged when the version does not parse, the product type cannot be
    read, or no table entry matches.
    """
    try:
        intversion = tuple(map(int, version.split(".")))
        product_type = sys.getwindowsversion().product_type  # type: ignore[attr-defined]
    except Exception:  # any failure keeps platform's own word
        return release
    is_client = product_type == _VER_NT_WORKSTATION
    releases = _WIN32_CLIENT_RELEASES if is_client else _WIN32_SERVER_RELEASES
    return next((r for v, r in releases if v <= intversion), release)


def uname_dict():
    """``platform.uname()`` as a dict, with Python 3.12's Windows release."""
    info = platform.uname()._asdict()
    if info.get("system") == "Windows" and hasattr(sys, "getwindowsversion"):
        info["release"] = windows_release(info.get("version") or "", info["release"])
    return info
