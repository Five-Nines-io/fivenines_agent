"""Three calls of the kernel that Python 3.11 does not give."""

import ctypes
import os

PR_SET_CHILD_SUBREAPER = 36
CLONE_NEWNET = 0x40000000

_libc = ctypes.CDLL(None, use_errno=True)


def _check(name: str, answer: int) -> None:
    if answer:
        number = ctypes.get_errno()
        raise OSError(number, f"{name}: {os.strerror(number)}")


def keep_descendants() -> None:
    """A process whose parent is gone becomes our child, not that of the
    machine's first process: what a session started stays below us."""
    answer = _libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    _check("prctl", answer)


def leave_network() -> int:
    """This program goes on without a network. The machine's own is returned, for
    the shell: a setting of the unit would take it from the shell too."""
    network = os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
    try:
        _check("unshare", _libc.unshare(CLONE_NEWNET))
    except OSError:
        os.close(network)
        raise
    return network


def enter_network(network: int) -> None:
    _check("setns", _libc.setns(network, CLONE_NEWNET))
