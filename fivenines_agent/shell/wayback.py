"""The way back to a session: a socket named after it, where the agent finds it
again after a restart. The directory and the names are a frozen form: the
agent lists them, and can be one version older or newer.
"""

import contextlib
import errno
import fcntl
import os
import socket
import time
from collections.abc import Iterator

from fivenines_agent.shell.files import Unusable, open_directory
from fivenines_agent.shell.machine import Machine

WAIT_TRIES, WAIT_EACH = 100, 0.01


@contextlib.contextmanager
def _sessions(machine: Machine) -> Iterator[int]:
    """The directory, locked: root's, and the agent's account may list it."""
    path = os.path.join(machine.run, "sessions")
    above = open_directory(machine.run, machine.top, machine.root)
    if above is None:
        raise Unusable(f"{machine.run} is not there")
    try:
        os.mkdir("sessions", 0o700, dir_fd=above)
    except FileExistsError:
        pass
    finally:
        os.close(above)
    fd = open_directory(path, machine.top, machine.root)
    if fd is None:
        raise Unusable(f"{path} is not there any more")
    try:
        for _ in range(WAIT_TRIES):
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(WAIT_EACH)
        else:
            raise Unusable(f"{path} stays locked by another process")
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


def take_away(machine: Machine, session: str) -> None:
    """The socket of this one, that was killed."""
    name = session + ".sock"
    with _sessions(machine) as directory, contextlib.suppress(FileNotFoundError):
        if not _answers(directory, name):
            os.unlink(name, dir_fd=directory)


def sweep(machine: Machine) -> None:
    """Takes away the sockets of the sessions that were killed."""
    with _sessions(machine) as directory:
        for name in os.listdir(directory):
            if name.endswith(".sock") and not _answers(directory, name):
                os.unlink(name, dir_fd=directory)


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
        """The newest connection there is, None without one."""
        newest = None
        while True:
            try:
                came = self._listener.accept()[0]
            except OSError:  # none is left, or it left before we came
                return newest
            if newest:
                newest.close()
            newest = came

    def leave(self) -> None:
        try:
            with _sessions(self._machine) as directory:
                # Under the lock: once it refuses, the name can be another's.
                self._listener.close()
                os.unlink(self._name, dir_fd=directory)
        except (OSError, KeyError, Unusable):
            pass  # it refuses: the next one of this name takes it away
        finally:
            self._listener.close()
