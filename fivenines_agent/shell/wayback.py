"""The way back to a session: a socket named after it, where the agent finds it
again after a restart. The directory and the names are a frozen form: the
agent lists them, and can be one version older or newer. So is the file that is
locked, `sessions.lock` beside the directory, which only root opens: the programs
of two releases can be at work at the same time.
"""

import contextlib
import errno
import fcntl
import os
import socket
import time
from collections.abc import Iterator

from fivenines_agent.shell.files import Unusable, open_directory, open_lock
from fivenines_agent.shell.machine import Machine

WAIT_TRIES, WAIT_EACH = 100, 0.01
ACCEPT_MOST = 8  # each time the loop looks, twice what can wait there


@contextlib.contextmanager
def _alone(machine: Machine) -> Iterator[None]:
    path = os.path.join(machine.run, "sessions.lock")
    lock = open_lock(path, machine.top, machine.root)
    try:
        for _ in range(WAIT_TRIES):
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(WAIT_EACH)
        else:
            raise Unusable(f"{path} stays locked by another process")
        yield
    finally:
        os.close(lock)


@contextlib.contextmanager
def _sessions(machine: Machine) -> Iterator[int]:
    """The directory, under its lock: root's, and the agent's account may list it."""
    path = os.path.join(machine.run, "sessions")
    with _alone(machine):
        with contextlib.suppress(FileExistsError):
            os.mkdir(path, 0o700)
        fd = open_directory(path, machine.top, machine.root)
        if fd is None:
            raise Unusable(f"{path} is not there any more")
        try:
            os.fchown(fd, -1, machine.user(machine.agent).pw_gid)
            os.fchmod(fd, 0o750)  # nosec B103  # the agent's account lists it
            yield fd
        finally:
            os.close(fd)


def _address(directory: int, name: str) -> str:
    """Through the descriptor: it is short enough for a socket, and nothing on
    the way can be another directory."""
    return f"/proc/self/fd/{directory}/{name}"


def _answers(directory: int, name: str) -> bool:
    """Whether a session listens there. A socket whose process is gone stays, and
    refuses. We ask with a socket of another kind: a live one says that it is
    not the right one, and the session never hears of it."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as probe:
        said = probe.connect_ex(_address(directory, name))
    return said not in (errno.ENOENT, errno.ECONNREFUSED)


def is_open(machine: Machine, session: str) -> bool:
    with _sessions(machine) as directory:
        return _answers(directory, session + ".sock")


def sweep(machine: Machine) -> None:
    """Takes away the sockets that no session listens on any more. One that cannot be
    taken away raises its error when all the others had their turn."""
    failed: OSError | None = None
    with _sessions(machine) as directory:
        for name in os.listdir(directory):
            try:
                if name.endswith(".sock") and not _answers(directory, name):
                    os.unlink(name, dir_fd=directory)
            except OSError as error:
                failed = error
    if failed:
        raise failed


class WayBack:
    def __init__(self, machine: Machine, session: str) -> None:
        self._name = session + ".sock"
        self._machine = machine
        self._listener = socket.socket(socket.AF_UNIX)
        try:
            with _sessions(machine) as directory:
                self._listen(directory)
        except BaseException:
            self._listener.close()
            raise

    def _listen(self, directory: int) -> None:
        if _answers(directory, self._name):
            raise Unusable("this session is open already")
        try:
            os.unlink(self._name, dir_fd=directory)
        except FileNotFoundError:
            pass
        self._listener.bind(_address(directory, self._name))
        # Nobody can connect before it listens, and then the agent's account alone.
        agent = self._machine.user(self._machine.agent).pw_uid
        os.chown(self._name, agent, -1, dir_fd=directory, follow_symlinks=False)
        os.chmod(self._name, 0o600, dir_fd=directory)
        self._listener.listen(4)
        self._listener.setblocking(False)

    def fileno(self) -> int:
        return self._listener.fileno()

    def accept(self) -> socket.socket | None:
        """The newest connection there is, None without one. Others can come as fast as
        they are taken, and the caller has limits to look at: they wait for the next
        time."""
        newest = None
        for _ in range(ACCEPT_MOST):
            try:
                came = self._listener.accept()[0]
            except OSError:  # none is left, or it left before we came
                break
            if newest:
                newest.close()
            newest = came
        return newest

    def leave(self) -> None:
        try:
            with _sessions(self._machine) as directory:
                # Under the lock: once it refuses, the name can be another's.
                self._listener.close()
                os.unlink(self._name, dir_fd=directory)
        except (OSError, KeyError, Unusable):
            pass  # it refuses: the cleaner takes it away, or the next one of its name
        finally:
            self._listener.close()
