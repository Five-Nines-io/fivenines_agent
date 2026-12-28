"""The terminal of a session, and the shell on it.

We open it ourselves: `login`, `su` and PAM would move the shell to a unit of
its own, out of reach when the session ends.
"""

import fcntl
import grp
import os
import pwd
import re
import signal
import socket
import struct
import termios
from collections.abc import Callable

from fivenines_agent.shell import kernel
from fivenines_agent.shell.files import Unusable, read_file
from fivenines_agent.shell.machine import Machine

PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
LANG = re.compile(r"""LANG=(["']?)([A-Za-z0-9_.@-]{1,64})\1""")
READ_MOST = 32_768  # what one message of the output holds
WORD_LIMIT = 10.0  # for the new process, which has some calls of the kernel to make


def _language(machine: Machine) -> str:
    """The machine's own, as a login gives it."""
    for path in machine.languages:
        try:
            data = read_file(path, machine.top, machine.root) or b""
        except Unusable:
            continue
        for line in data.decode("ascii", "replace").split("\n"):
            found = LANG.fullmatch(line.strip())
            if found:
                return found[2]
    return "C.UTF-8"


def environment(machine: Machine, account: pwd.struct_passwd) -> dict[str, str]:
    """Built from nothing: none of our variables is for the person's programs."""
    return {
        "HOME": account.pw_dir,
        "USER": account.pw_name,
        "LOGNAME": account.pw_name,
        "SHELL": account.pw_shell or "/bin/sh",
        "TERM": "xterm-256color",
        "PATH": PATH,
        "LANG": _language(machine),
    }


def _set_size(fd: int, size: tuple[int, int]) -> None:
    columns, rows = size
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("4H", rows, columns, 0, 0))


def _give(slave: int, account: pwd.struct_passwd) -> None:
    """The terminal is the account's, and nobody else writes on it."""
    try:
        group = grp.getgrnam("tty").gr_gid
    except KeyError:
        group = account.pw_gid
    os.fchown(slave, account.pw_uid, group)
    os.fchmod(slave, 0o600)


def _signals_as_new() -> None:
    """Python ignores SIGPIPE, and a program that is started inherits that:
    `yes | head -1` would complain in the person's shell."""
    for number in signal.valid_signals() - {signal.SIGKILL, signal.SIGSTOP}:
        signal.signal(number, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_SETMASK, [])


def _name_in_the_audit(account: pwd.struct_passwd) -> None:
    """The audit then names this account, under sudo too."""
    try:
        with open("/proc/self/loginuid", "w") as f:
            f.write(str(account.pw_uid))
    except OSError:
        pass  # it has no number of its own then, and `note` refuses it


def _wait_for_the_word(gate: int) -> None:
    """The audit has a number for this process now. It runs nothing before whoever
    started it wrote that number down: one that is gone never will."""
    os.write(gate, b"1")
    if not os.read(gate, 1):
        raise ConnectionAbortedError("the program is gone")


def _become(account: pwd.struct_passwd, groups: list[int]) -> None:
    """The memory is still that of the program that was root. It is not the account's
    to read: the kernel may allow it with the change of account, so right after it."""
    os.setgroups(groups)
    os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
    os.setresuid(account.pw_uid, account.pw_uid, account.pw_uid)
    kernel.keep_memory()


def _run_shell(
    slave: int,
    account: pwd.struct_passwd,
    groups: list[int],
    variables: dict[str, str],
    network: int | None,
    gate: int,
) -> None:
    """In the new process, which becomes the shell. It never returns."""
    try:
        _signals_as_new()
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        for fd in (0, 1, 2):
            os.dup2(slave, fd)
        if network is not None:
            kernel.enter_network(network)
        _name_in_the_audit(account)
        _wait_for_the_word(gate)
        os.closerange(3, 1024)  # each is closed by the exec too
        # The account can signal it from here on. A signal waits until the memory is
        # kept.
        signal.pthread_sigmask(signal.SIG_BLOCK, signal.valid_signals())
        _become(account, groups)
        os.umask(0o022)
        try:
            os.chdir(account.pw_dir)
        except OSError:
            os.chdir("/")
        shell = variables["SHELL"]
        # With "-" before its name it is a login shell.
        name = "-" + os.path.basename(shell)
        signal.pthread_sigmask(signal.SIG_SETMASK, [])  # the shell inherits it
        os.execve(shell, [name], variables)  # nosec B606  # the account's own shell
    except BaseException as error:
        text = f"[fivenines] The shell cannot start: {error}\r\n"
        os.write(2, text.encode("ascii", "backslashreplace"))
    finally:
        os._exit(127)


class Terminal:
    """Our end of it. Nothing here waits."""

    def __init__(self, master: int, pid: int, size: tuple[int, int]) -> None:
        self._master = master
        self._size = size
        self.pid = pid
        self.over = False  # nobody has the other end any more

    def fileno(self) -> int:
        return self._master

    def resize(self, size: tuple[int, int]) -> None:
        if size != self._size:
            self._size = size
            _set_size(self._master, size)  # the kernel tells the programs

    def write(self, data: bytes) -> int:
        """How much of it the terminal took."""
        try:
            return os.write(self._master, data)
        except BlockingIOError:
            pass
        except OSError:  # EIO
            self.over = True
        return 0

    def read(self) -> bytes:
        """What was shown, b"" when nothing more is there now."""
        data = b""
        while len(data) < READ_MOST:
            try:
                more = os.read(self._master, READ_MOST - len(data))
            except BlockingIOError:
                break
            except OSError:  # EIO
                more = b""
            if not more:
                self.over = True
                break
            data += more
        return data

    def has_a_shell(self) -> bool:
        """Whether the kernel has somebody to hang up at the end of it: nobody once the
        shell has ended, or this terminal was taken from it (`leave_no_background`)."""
        return os.tcgetpgrp(self._master) > 0

    def close(self) -> None:
        """The hang-up: the kernel sends SIGHUP and SIGCONT to the shell, a shell sends
        them to its jobs, and at its end the kernel does to what is in front."""
        os.close(self._master)


def leave_no_background(number: int) -> None:
    """A program that was stopped and goes on is in the background, where the kernel
    stops it again when it sets the terminal, as apt does at its end. Only what is
    above it, the shell or a sudo, can put it in front. So the terminal of this number
    is taken from them, by a process of ours that ends at once: then nobody has a
    background there. Where none can be started, what goes on may be stopped again, and
    is waited for all the same."""
    try:
        pid = os.fork()
    except OSError:
        return
    if pid:
        os.waitpid(pid, 0)
        return
    try:
        os.setsid()
        slave = os.open(f"/dev/pts/{number}", os.O_RDWR | os.O_NOCTTY)
        fcntl.ioctl(slave, termios.TIOCSCTTY, 1)  # takes root
    finally:
        os._exit(0)


def start_shell(
    machine: Machine,
    name: str,
    size: tuple[int, int],
    network: int | None,
    note: Callable[[int, pwd.struct_passwd, list[int]], tuple[int, int]],
) -> Terminal:
    """A login shell of the account, on a terminal of its own. `network` is the
    machine's, when this program left it. `note` gets the number of the process, and
    the account and the groups that it is about to take, before that process runs
    anything, and says the size that the terminal has by then: getting there takes
    time."""
    account = machine.user(name)
    groups = os.getgrouplist(name, account.pw_gid)
    variables = environment(machine, account)
    ours, gate = socket.socketpair()
    master, slave = os.openpty()
    try:
        os.set_blocking(master, False)
        _set_size(master, size)
        _give(slave, account)
        pid = os.fork()
        if pid == 0:
            ours.close()
            _run_shell(slave, account, groups, variables, network, gate.fileno())
        gate.close()
        ours.settimeout(WORD_LIMIT)
        if ours.recv(1):  # else it ended, and the terminal shows why
            size = note(pid, account, groups)
            _set_size(master, size)
            ours.send(b"1")
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)
        ours.close()
        gate.close()
    return Terminal(master, pid, size)
