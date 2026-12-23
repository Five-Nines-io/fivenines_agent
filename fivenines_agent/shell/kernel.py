"""Calls of the kernel that our Python 3.11 does not give."""

import ctypes
import errno
import os
from collections.abc import Callable

PR_SET_CHILD_SUBREAPER = 36
CLONE_NEWNET = 0x40000000
PIDFD_SEND_SIGNAL, PIDFD_OPEN = 424, 434  # on every processor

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


def signal_one(pid: int, number: int, is_one: Callable[[int], bool]) -> bool:
    """Whether it was the one that is meant, and got the signal. The number of a
    process that ended is given to another; one that is held keeps it. A kernel
    before 5.3 holds none: it is asked right before the signal then. One that holds
    them, and not this time, has it asked again later: nobody gets a signal."""
    held = _libc.syscall(PIDFD_OPEN, pid, 0)
    if held < 0 and (failed := ctypes.get_errno()) != errno.ENOSYS:
        if failed == errno.ESRCH:
            return False
        raise OSError(failed, f"pidfd_open: {os.strerror(failed)}")
    try:
        if not is_one(pid):
            return False
        if held < 0:
            os.kill(pid, number)
        else:
            _check(
                "pidfd_send_signal",
                _libc.syscall(PIDFD_SEND_SIGNAL, held, number, None, 0),
            )
        return True
    except ProcessLookupError:
        return False
    finally:
        if held >= 0:
            os.close(held)
