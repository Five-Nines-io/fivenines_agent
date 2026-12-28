"""Calls of the kernel that our Python 3.11 does not give."""

import ctypes
import errno
import os
import signal
import time
from collections.abc import Callable

PR_SET_DUMPABLE = 4
PR_SET_CHILD_SUBREAPER = 36
CLONE_NEWNET = 0x40000000
PIDFD_SEND_SIGNAL, PIDFD_OPEN = 424, 434  # on every processor
PTRACE_SEIZE = 0x4206  # Linux 3.4
TRACE_LIMIT = 2.0  # for a process of ours that holds another one
KILL_LIMIT = 0.2

_libc = ctypes.CDLL(None, use_errno=True)


def _check(name: str, answer: int) -> None:
    if answer:
        number = ctypes.get_errno()
        raise OSError(number, f"{name}: {os.strerror(number)}")


def wait_for(child: int, limit: float) -> int | None:
    """What a child of ours answers at its end. None when it has none in time: it is
    killed then. One that the kernel holds is not waited for any longer."""
    for seconds in (limit, KILL_LIMIT):
        until = time.monotonic() + seconds
        while True:
            ended, status = os.waitpid(child, os.WNOHANG)
            if ended:
                return os.waitstatus_to_exitcode(status) if seconds == limit else None
            if time.monotonic() >= until:
                break
            time.sleep(0.001)
        os.kill(child, signal.SIGKILL)
    return None


def keep_descendants() -> None:
    """A process whose parent is gone becomes our child, not that of the
    machine's first process: what a session started stays below us."""
    answer = _libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    _check("prctl", answer)


def keep_memory() -> None:
    """Nobody but root reads the memory of this process, and a signal leaves no core
    of it, until it runs another program."""
    _check("prctl", _libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))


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


def _trace(pid: int) -> None:
    """Until we end. The kernel gives a number to nobody else while a thread of the
    one that has it is traced, whatever happened to it. The first thread can be over
    and the program still run, so any thread will do."""
    failed = errno.ESRCH
    for thread in os.listdir(f"/proc/{pid}/task"):
        if _libc.ptrace(PTRACE_SEIZE, int(thread), None, None):
            failed = ctypes.get_errno()
        elif os.path.exists(f"/proc/{pid}/task/{thread}"):  # still one of its own
            return
    raise OSError(failed, f"ptrace: {os.strerror(failed)}")


def _signal_traced(pid: int, number: int, is_one: Callable[[int], bool]) -> None:
    """A process of ours holds it, asks and signals. When that one ends the kernel
    lets go, and who is held notices nothing. It has `TRACE_LIMIT` for that."""
    helper = os.fork()
    if helper == 0:
        answer = errno.EIO
        try:
            _trace(pid)
            if is_one(pid):
                os.kill(pid, number)
                answer = 0
            else:
                answer = errno.ESRCH
        except OSError as error:
            answer = error.errno or answer
        finally:
            os._exit(answer)
    status = wait_for(helper, TRACE_LIMIT)
    if status != 0:
        text = "it could not be held to be signalled"
        raise OSError(status if status and status > 0 else errno.EIO, text)


def signal_one(
    pid: int, number: int, is_one: Callable[[int], bool], traces: bool = True
) -> bool:
    """Whether it was the one that is meant, and got the signal. The number of a
    process that ended is given to another; one that is held keeps it, so it is
    held first, then asked. One that cannot be held gets no signal.

    Before Linux 5.3 to hold one takes a process of ours for each. Without `traces` it
    is only asked there, right before the signal: some microseconds are left."""
    try:
        held = _libc.syscall(PIDFD_OPEN, pid, 0)
        if held < 0:
            if (failed := ctypes.get_errno()) != errno.ENOSYS:
                raise OSError(failed, f"pidfd_open: {os.strerror(failed)}")
            if traces:
                _signal_traced(pid, number, is_one)
            elif not is_one(pid):
                return False
            else:
                os.kill(pid, number)
            return True
        try:
            if not is_one(pid):
                return False
            answer = _libc.syscall(PIDFD_SEND_SIGNAL, held, number, None, 0)
            _check("pidfd_send_signal", answer)
            return True
        finally:
            os.close(held)
    except (FileNotFoundError, ProcessLookupError):
        return False
