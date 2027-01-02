"""The parts under a session with a shell: the terminal, the processes, the way
back, and the three calls of the kernel."""

import contextlib
import errno
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

import resource

from fivenines_agent.shell import kernel, processes, terminal, wayback
from fivenines_agent.shell.files import Unusable
from tests import remote_shell_reference as reference
from tests.shell_agent import children, is_alive, wait_for
from tests.shell_machine import FakeMachine

SESSION = reference.SESSION


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


def as_number_40(monkeypatch):
    """This program, in a table that a test wrote: its own number can be one of the
    others there."""
    monkeypatch.setattr(processes.os, "getpid", lambda: 40)
    return 40


# --- the kernel -----------------------------------------------------------------------


class Libc:
    def __init__(self, answer=0):
        self.answer, self.calls = answer, []

    def __getattr__(self, name):
        def call(*arguments):
            self.calls.append((name, *arguments))
            kernel.ctypes.set_errno(errno.EPERM)
            return self.answer

        return call


def test_the_calls_of_the_kernel(monkeypatch):
    libc = Libc()
    monkeypatch.setattr(kernel, "_libc", libc)
    kernel.keep_descendants()
    kernel.keep_memory()
    network = kernel.leave_network()
    assert os.path.samestat(os.fstat(network), os.stat("/proc/self/ns/net"))
    assert not os.get_inheritable(network)
    kernel.enter_network(network)
    os.close(network)
    assert libc.calls == [
        ("prctl", 36, 1, 0, 0, 0),
        ("prctl", 4, 0, 0, 0, 0),
        ("unshare", 0x40000000),
        ("setns", network, 0x40000000),
    ]


def test_a_call_that_the_kernel_refuses(monkeypatch):
    monkeypatch.setattr(kernel, "_libc", Libc(-1))
    before = set(os.listdir("/proc/self/fd"))
    for call in (kernel.keep_descendants, kernel.keep_memory, kernel.leave_network):
        with pytest.raises(PermissionError):
            call()
    with pytest.raises(PermissionError, match="setns: Operation not permitted"):
        kernel.enter_network(0)
    assert set(os.listdir("/proc/self/fd")) == before


# --- the language ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "files, language",
    [
        ({}, "C.UTF-8"),
        ({"locale.conf": "LANG=fr_FR.UTF-8\n"}, "fr_FR.UTF-8"),
        ({"locale.conf": '# ours\nLC_TIME=C\n LANG="de_DE@euro" \n'}, "de_DE@euro"),
        ({"default/locale": "LANG='pt_BR.UTF-8'\n"}, "pt_BR.UTF-8"),
        ({"locale.conf": "\n", "default/locale": "LANG=C\n"}, "C"),
        ({"locale.conf": "LANG=a b\nLANG=\nLANG='x\nLANG=$(id)\n"}, "C.UTF-8"),
        ({"locale.conf": b"LANG=\xc3\xa9\n"}, "C.UTF-8"),
    ],
)
def test_the_language_of_the_machine(fake, files, language):
    os.mkdir(fake.path("etc/default"), 0o755)
    for name, content in files.items():
        fake.write("etc/" + name, content)
    account = fake.machine.user("shell-seb")
    assert terminal.environment(fake.machine, account)["LANG"] == language


def test_a_language_that_others_can_write_is_not_used(fake):
    fake.write("etc/locale.conf", "LANG=fr_FR.UTF-8\n", 0o666)
    account = fake.machine.user("shell-seb")
    assert terminal.environment(fake.machine, account)["LANG"] == "C.UTF-8"


# --- the process that becomes the shell -----------------------------------------------


class Left(BaseException):
    """In place of an exec, or of an exit, which do not return."""


def run_shell(fake, network=9):
    account = fake.machine.user("shell-seb")
    variables = terminal.environment(fake.machine, account)
    with pytest.raises(Left):
        terminal._run_shell(7, account, [1500, 4], variables, network, 11)


def test_the_new_process_gives_up_everything_in_order(fake, monkeypatch):
    calls = recorded(monkeypatch)
    run_shell(fake)
    signals = [c[1:] for c in calls if c[0] == "signal"]
    assert (signal.SIGPIPE, signal.SIG_DFL) in signals and len(signals) > 28
    rest = [c for c in calls if c[0] != "signal"]
    assert [c[0] for c in rest] == [
        "pthread_sigmask",
        "setsid",
        "ioctl",
        "dup2",
        "dup2",
        "dup2",
        "enter_network",
        "open",
        "_wait_for_the_word",
        "closerange",
        "pthread_sigmask",
        "setgroups",
        "setresgid",
        "setresuid",  # nothing of root is left from here on
        "keep_memory",  # but the memory
        "umask",
        "chdir",
        "pthread_sigmask",
        "execve",
        "_exit",
    ]
    named = {c[0]: c[1:] for c in rest}
    masks = [c[1:] for c in rest if c[0] == "pthread_sigmask"]
    none, every = (signal.SIG_SETMASK, []), (signal.SIG_BLOCK, signal.valid_signals())
    assert masks == [none, every, none]
    assert named["enter_network"] == (9,) and named["open"][0] == "/proc/self/loginuid"
    assert named["setgroups"] == ([1500, 4],)
    assert named["setresgid"] == named["setresuid"] == (1500, 1500, 1500)
    assert named["umask"] == (0o022,) and named["_exit"] == (127,)
    assert named["execve"][:2] == ("/bin/sh", ["-sh"])


def test_a_new_process_that_fails_says_so_and_ends(fake, monkeypatch):
    calls = recorded(monkeypatch, setresuid=PermissionError(1, "no"))
    run_shell(fake, network=None)
    assert "enter_network" not in [c[0] for c in calls]
    assert calls[-2:] == [
        ("write", 2, b"[fivenines] The shell cannot start: [Errno 1] no\r\n"),
        ("_exit", 127),
    ]
    assert "execve" not in [c[0] for c in calls]


def test_a_home_that_is_not_there(fake, monkeypatch):
    calls = recorded(monkeypatch)
    real = os.chdir

    def missing(path):
        real(path)
        if len([c for c in calls if c[0] == "chdir"]) == 1:
            raise FileNotFoundError(2, "gone")

    monkeypatch.setattr(os, "chdir", missing)
    run_shell(fake)
    assert [c[0] for c in calls].count("chdir") == 2 and calls[-2][0] == "execve"


def recorded(monkeypatch, **fails):
    """What the new process does, noted in this one, where none of it is done."""
    calls = []

    def note(where, name, error=None):
        def call(*arguments):
            calls.append((name, *arguments))
            if error:
                raise error

        monkeypatch.setattr(where, name, call, raising=name != "open")

    for name in ("setsid", "dup2", "closerange", "setgroups", "setresgid"):
        note(os, name)
    for name in ("setresuid", "umask", "chdir", "execve", "write"):
        note(os, name, fails.get(name))
    note(os, "_exit", Left())
    note(terminal.fcntl, "ioctl")
    note(terminal.kernel, "enter_network")
    note(terminal.kernel, "keep_memory")
    note(signal, "signal")
    note(signal, "pthread_sigmask")
    note(terminal, "_wait_for_the_word")
    note(terminal, "open", OSError(30, "no audit here"))
    return calls


def test_the_terminal_is_the_account_s_alone(fake, monkeypatch):
    calls = []
    monkeypatch.setattr(os, "fchown", lambda *a: calls.append(a))
    monkeypatch.setattr(os, "fchmod", lambda *a: calls.append(a))
    account = fake.machine.user("shell-seb")
    terminal._give(7, account)
    monkeypatch.setattr(terminal.grp, "getgrnam", lambda name: {}[name])
    terminal._give(7, account)
    assert calls[1:] == [(7, 0o600), (7, 1500, 1500), (7, 0o600)]
    assert calls[0][:2] == (7, 1500)


def same(*_):
    """The size is still the one that was asked for."""
    return 80, 24


def test_a_shell_that_cannot_be_forked_leaves_nothing_open(fake, monkeypatch):
    monkeypatch.setattr(terminal, "_give", lambda *_: None)

    def none_left():
        raise BlockingIOError(11, "no more processes")

    monkeypatch.setattr(os, "fork", none_left)
    before = set(os.listdir("/proc/self/fd"))
    with pytest.raises(BlockingIOError):
        terminal.start_shell(fake.machine, "shell-seb", (80, 24), None, same)
    assert set(os.listdir("/proc/self/fd")) == before


def test_the_new_process_never_comes_back(fake, monkeypatch):
    """What follows a fork in the program is not for the process that is new."""
    monkeypatch.setattr(terminal, "_give", lambda *_: None)
    monkeypatch.setattr(os, "fork", lambda: 0)
    calls = []

    def runs(*arguments):
        calls.append(arguments)
        raise Left

    monkeypatch.setattr(terminal, "_run_shell", runs)
    with pytest.raises(Left):
        terminal.start_shell(fake.machine, "shell-seb", (80, 24), 9, same)
    assert calls[0][1].pw_name == "shell-seb" and calls[0][4] == 9


@pytest.fixture
def as_we_are(fake, monkeypatch):
    """Without root the shell stays the user of the test. What it runs first."""
    ran = fake.path("run/ran")
    fake.write("run/.profile", f"echo ran > {ran}; exit\n")
    variables = {"HOME": fake.path("run"), "SHELL": "/bin/sh"}
    monkeypatch.setattr(terminal, "environment", lambda *_: variables)
    for name in ("_give", "_become", "_name_in_the_audit"):
        monkeypatch.setattr(terminal, name, lambda *_: None)
    return ran


def in_the_window(monkeypatch, as_we_are, does):
    """`does` in the new process, once it has changed its account. The shell says in
    `ran` what it got: the signals that wait, who owns its files in /proc, root when the
    memory is kept, and who owns those of a program that it starts."""
    with open(os.path.join(os.path.dirname(as_we_are), ".profile"), "w") as f:
        # It reads its own line without starting anything: while it does it blocks all.
        f.write(
            f"exec > {as_we_are}\nwhile read -r name value; do case $name in "
            "SigBlk:) echo $value ;; esac; done < /proc/$$/status\n"
            "stat -c %u /proc/$$/environ; sh -c 'stat -c %u /proc/$$/environ; :'; exit\n"
        )
    monkeypatch.setattr(terminal, "_become", lambda *_: kernel.keep_memory())
    parent, real = os.getpid(), os.chdir

    def chdir(path):
        if os.getpid() != parent:
            does()
        real(path)

    monkeypatch.setattr(os, "chdir", chdir)


@pytest.mark.skipif(os.getuid() == 0, reason="root owns every file of /proc then")
def test_the_memory_is_kept_until_the_shell_runs(fake, as_we_are, monkeypatch):
    """Then nothing of that is left: its programs leave cores as anywhere."""
    seen = fake.path("run/seen")

    def look():
        with open(seen, "w") as f, open("/proc/self/status") as status:
            blocked = next(x for x in status if x.startswith("SigBlk"))
            f.write(f"{os.stat('/proc/self/environ').st_uid} {blocked.split()[1]}")

    in_the_window(monkeypatch, as_we_are, look)
    ends(terminal.start_shell(fake.machine, "shell-seb", (80, 24), None, same))
    with open(seen) as f:
        owner, blocked = f.read().split()
    waiting = {n for n in signal.valid_signals() if int(blocked, 16) >> (n - 1) & 1}
    assert owner == "0"
    assert waiting == signal.valid_signals() - {signal.SIGKILL, signal.SIGSTOP}
    with open(as_we_are) as f:
        got = f.read().split()
    assert got == ["0" * 16, str(os.getuid()), str(os.getuid())]


@pytest.mark.parametrize("number", [signal.SIGABRT, signal.SIGQUIT])
def test_a_signal_before_the_shell_runs(fake, as_we_are, monkeypatch, number):
    """It ends the new process, and leaves no core of what the program knew."""
    limits = resource.getrlimit(resource.RLIMIT_CORE)

    def told():
        resource.setrlimit(resource.RLIMIT_CORE, (limits[1], limits[1]))
        os.kill(os.getpid(), number)

    in_the_window(monkeypatch, as_we_are, told)
    shown = terminal.start_shell(fake.machine, "shell-seb", (80, 24), None, same)
    _, status = os.waitpid(shown.pid, 0)
    shown.close()
    assert os.WTERMSIG(status) == number and not os.WCOREDUMP(status)
    assert not os.path.exists(as_we_are)


def ends(shown):
    os.waitpid(shown.pid, 0)
    shown.close()


def test_nothing_runs_before_the_process_is_noted(fake, as_we_are):
    noted = []

    def note(pid, *_):
        time.sleep(0.3)
        noted.append((pid, os.path.exists(as_we_are)))
        return same(pid)

    shown = terminal.start_shell(fake.machine, "shell-seb", (80, 24), None, note)
    ends(shown)
    assert noted == [(shown.pid, False)] and os.path.exists(as_we_are)


def test_nothing_runs_when_it_cannot_be_noted(fake, as_we_are):
    """As when we are killed at that moment."""
    pids, before = [], set(os.listdir("/proc/self/fd"))

    def note(pid, *_):
        pids.append(pid)
        raise OSError(28, "No space left on device")

    with pytest.raises(OSError, match="No space"):
        terminal.start_shell(fake.machine, "shell-seb", (80, 24), None, note)
    assert os.waitstatus_to_exitcode(os.waitpid(pids[0], 0)[1]) == 127
    assert not os.path.exists(as_we_are)
    assert set(os.listdir("/proc/self/fd")) == before


def test_one_that_ended_before_is_not_noted(fake, as_we_are, monkeypatch):
    monkeypatch.setattr(terminal, "_run_shell", lambda *_: os._exit(127))
    noted = []
    shown = terminal.start_shell(
        fake.machine, "shell-seb", (80, 24), None, lambda *a: noted.append(a)
    )
    ends(shown)
    assert noted == []


def test_a_new_process_that_says_nothing(fake, as_we_are, monkeypatch):
    monkeypatch.setattr(terminal, "WORD_LIMIT", 0.05)
    monkeypatch.setattr(terminal, "_run_shell", lambda *_: time.sleep(1) or os._exit(0))
    with pytest.raises(TimeoutError):
        terminal.start_shell(fake.machine, "shell-seb", (80, 24), None, same)
    os.wait()


def test_the_word_that_comes_or_never_does():
    ours, gate = socket.socketpair()
    ours.send(b"1")
    terminal._wait_for_the_word(gate.fileno())
    assert ours.recv(9) == b"1"
    ours.shutdown(socket.SHUT_WR)
    with pytest.raises(ConnectionAbortedError):
        terminal._wait_for_the_word(gate.fileno())
    ours.close(), gate.close()


def test_the_audit_names_the_account(fake, monkeypatch, tmp_path):
    recorded(monkeypatch)
    said = tmp_path / "loginuid"
    monkeypatch.setattr(terminal, "open", lambda path, mode: said.open(mode))
    run_shell(fake)
    assert said.read_text() == "1500"


def test_one_read_is_at_most_what_one_message_holds():
    ours, theirs = socket.socketpair()
    ours.setblocking(False)
    theirs.sendall(b"x" * 40_000)
    shown = terminal.Terminal(ours.fileno(), 0, (80, 24))
    assert [len(shown.read()) for _ in range(3)] == [32_768, 7_232, 0]
    ours.close(), theirs.close()


# A terminal is taken by a program that opens it by its name.
TAKES = 'exec 3<>"$(tty)"; echo on; sleep 60'


def test_a_terminal_that_nobody_has_any_more():
    master, slave = os.openpty()
    os.set_blocking(master, False)
    ours = terminal.Terminal(master, 0, (80, 24))
    assert ours.read() == b"" and not ours.over
    os.write(slave, b"last")
    os.close(slave)
    assert ours.read() == b"last" and ours.over
    ours.close()


def test_whether_the_kernel_hangs_somebody_up():
    """The shell alone has the terminal, whoever else still has it open."""
    master, slave = os.openpty()
    here = {"start_new_session": True, "stdin": slave}
    shell = subprocess.Popen(["sh", "-c", TAKES], **here, stdout=subprocess.PIPE)
    ours = terminal.Terminal(master, shell.pid, (80, 24))
    assert shell.stdout.readline() == b"on\n" and ours.has_a_shell()
    os.killpg(shell.pid, signal.SIGKILL)
    shell.wait(20)
    assert not ours.has_a_shell()
    ours.close(), os.close(slave), shell.stdout.close()


def test_typing_into_a_terminal_that_is_over(monkeypatch):
    def gone(*_):
        raise OSError(errno.EIO, "gone")

    ours = terminal.Terminal(-1, 0, (80, 24))
    monkeypatch.setattr(os, "write", gone)
    assert ours.write(b"x") == 0 and ours.over


def test_a_terminal_that_is_full():
    master, slave = os.openpty()
    os.set_blocking(master, False)
    ours = terminal.Terminal(master, 0, (80, 24))
    raw = terminal.termios.tcgetattr(slave)
    raw[3] = 0
    terminal.termios.tcsetattr(slave, terminal.termios.TCSANOW, raw)
    assert any(ours.write(b"x" * 4096) == 0 for _ in range(1000)) and not ours.over
    os.close(slave)
    ours.close()


# --- the processes ----------------------------------------------------------------------


def test_all_that_is_below_us_ends():
    mine, dead = (subprocess.Popen(one) for one in (["sleep", "60"], ["true"]))
    wait_for(lambda: not is_alive(dead.pid))
    wait_for(lambda: processes.end_all() == 0)
    assert not is_alive(mine.pid) and children() == set()
    for child in (mine, dead):
        assert processes.has_ended(child.pid)  # taken away already
        child.returncode = 0


SCOPE = "/qemu.slice/100.scope"
MANAGER = "/user.slice/user-%s.slice/user@%s.service"
SESSION_UNIT = "/system.slice/system-fivenines\\x2dshell.slice/fivenines-shell@0-1-0"


@pytest.mark.parametrize(
    "rows, ends",
    [
        (f"0::{SESSION_UNIT}.service", True),
        (f"0::{SESSION_UNIT}.service/below", True),
        ("0::/user.slice/user-0.slice/session-4.scope", True),  # `sudo -i`
        (f"12:pids:{SCOPE}\n1:name=systemd:{SESSION_UNIT}.service\n0::/", True),
        ("0::/", True),  # no unit
        ("", True),  # a kernel without them
        (f"0::{SCOPE}", False),
        (f"12:pids:/\n1:name=systemd:{SCOPE}\n0::/", False),
        ("0::/system.slice/run-r12.scope", False),
        ("0::/system.slice/run-r12.scope (deleted)", False),
        ("0::/user.slice/user-0.slice/session-c1.scope/below", True),
        ("0::/user.slice", False),
        ("0::/user.slice/user-1000.slice", False),
        # What the manager of a user holds: a window of tmux, a container of theirs.
        (f"0::{MANAGER % (1001, 1001)}/tmux-spawn-1.scope", True),
        (f"0::{MANAGER % (1001, 1001)}/app.slice/r.scope", True),
        (f"12:pids:/\n1:name=systemd:{MANAGER % (1001, 1001)}/r.scope\n0::/", True),
        (f"0::{MANAGER % (0, 0)}/tmux-spawn-1.scope", False),  # `sudo -i tmux`
        (f"0::{MANAGER % (1002, 1002)}/app.slice/r.scope", False),
        (f"0::{MANAGER % (1002, 1002)}/session-4.scope", False),
        (f"0::{MANAGER % (1001, 1002)}/r.scope", False),
        (f"0::{MANAGER % (1002, 1001)}/r.scope", False),
        (f"0::/lxc/100/ns{MANAGER % (1001, 1001)}/r.scope", False),
        ("0::/user.slice/session-4.scope", False),
        ("0::/user.slices/user-0.slice/session-4.scope", False),
        # A container has its own systemd, and it gives the same names.
        (f"0::/lxc/100/ns{SESSION_UNIT}.service", False),
        ("0::/lxc/100/ns/user.slice/user-0.slice/session-1.scope", False),
        ("0::/machine.slice/user.slice/x.scope", False),
    ],
)
def test_the_unit_of_a_process(monkeypatch, tmp_path, rows, ends):
    """In a session of the account 1001, as the audit says of each of its programs."""
    one_tree = tmp_path / "one_tree"
    if "name=systemd" not in rows:
        one_tree.touch()
    monkeypatch.setattr(processes, "ONE_TREE", str(one_tree))
    texts = {"/proc/5/cgroup": f"{rows}\n", "/proc/self/cgroup": "0::/elsewhere\n"}
    texts["/proc/5/loginuid"] = "1001"
    reads_from(monkeypatch, tmp_path, texts)
    assert processes.ends_with_sessions(5) == ends
    texts["/proc/self/cgroup"] = f"{rows}\n"  # where this program is
    assert processes.ends_with_sessions(5)


def reads_from(monkeypatch, tmp_path, texts):
    """Each of its threads too, when one is asked for."""

    def opens(path, mode="r"):
        if path not in texts:
            raise FileNotFoundError(path)
        (tmp_path / "rows").write_text(texts[path])
        return open(tmp_path / "rows", mode)

    def lists(path):
        found = [name.split("/")[4] for name in texts if name.startswith(path + "/")]
        return found or ["5"]

    monkeypatch.setattr(processes, "open", opens, raising=False)
    monkeypatch.setattr(processes.os, "listdir", lists)


def test_the_one_tree_is_read_where_there_is_one(monkeypatch, tmp_path):
    """The kernel's row 0:: is systemd's there, and a row of another name is not read."""
    rows = "1:name=systemd:/\n0::/system.slice/run-r12.scope\n"
    texts = {"/proc/5/cgroup": rows, "/proc/self/cgroup": f"0::{SESSION_UNIT}.service"}
    reads_from(monkeypatch, tmp_path, texts)
    assert processes.ONE_TREE == "/sys/fs/cgroup/cgroup.controllers"
    monkeypatch.setattr(processes, "ONE_TREE", str(tmp_path))
    assert not processes.ends_with_sessions(5)
    texts["/proc/self/cgroup"] = f"1:name=systemd:/\n0::{SESSION_UNIT}.service\n"
    assert not processes.ends_with_sessions(5)
    texts["/proc/5/cgroup"] = f"1:name=systemd:/\n0::{SESSION_UNIT}.service\n"
    assert processes.ends_with_sessions(5)


def test_the_row_of_the_kernel_is_read_where_systemd_names_no_tree(
    monkeypatch, tmp_path
):
    """Without the one tree: 0:: says the unit when no row has systemd's name."""
    texts = {
        "/proc/5/cgroup": "4:memory:/\n0::/system.slice/run-r12.scope\n",
        "/proc/self/cgroup": f"0::{SESSION_UNIT}.service\n",
    }
    reads_from(monkeypatch, tmp_path, texts)
    monkeypatch.setattr(processes, "ONE_TREE", str(tmp_path / "none"))
    assert not processes.ends_with_sessions(5)


@pytest.mark.parametrize("rows, ends", [("0::/x", False), ("0::/\n9:pids:/x", True)])
def test_an_older_tree_without_a_name(monkeypatch, tmp_path, rows, ends):
    """Nothing says that there is one tree, and the kernel has no other row of it."""
    texts = {"/proc/5/cgroup": rows, "/proc/self/cgroup": "0::/elsewhere\n"}
    texts |= {"/proc/5/task/5/cgroup": rows, "/proc/5/stat": STAT % ("S", 1)}
    reads_from(monkeypatch, tmp_path, texts)
    monkeypatch.setattr(processes, "ONE_TREE", str(tmp_path / "none"))
    assert processes.ends_with_sessions(5) == ends


STAT = f"5 (a b) %s 1 5 5 {' 0' * 13} %s 0 99"


@pytest.mark.parametrize(
    "place, ends", [(SCOPE, False), (f"{SESSION_UNIT}.service", True)]
)
def test_one_whose_first_thread_ended(monkeypatch, tmp_path, place, ends):
    """Version 1 shows it at the root of all, which is no unit. Measured on Rocky
    Linux 8. The thread in the middle ends while it is asked."""
    at_root = "7:pids:/\n1:name=systemd:/\n0::/\n"
    texts = {"/proc/5/cgroup": at_root, "/proc/5/task/5/cgroup": at_root}
    texts["/proc/self/cgroup"] = "1:name=systemd:/elsewhere\n"
    texts["/proc/5/task/7/cgroup"] = f"1:name=systemd:{place}\n0::/\n"
    texts["/proc/5/stat"] = STAT % ("Z", 2)
    threads = ["5", "6", "7"]
    reads_from(monkeypatch, tmp_path, texts)
    monkeypatch.setattr(processes.os, "listdir", lambda path: threads)
    monkeypatch.setattr(processes, "ONE_TREE", str(tmp_path / "none"))
    assert processes.ends_with_sessions(5) == ends
    threads.pop()  # and this one before it is, after it started another
    with pytest.raises(OSError, match="cannot be told"):
        processes.ends_with_sessions(5)
    texts["/proc/5/stat"] = STAT % ("Z", 1)  # all of it has ended
    assert processes.ends_with_sessions(5)


def stand_in(monkeypatch, places):
    """Which places others than the session's processes are in."""

    def ends(pid):
        found = places.get(pid, True)
        if isinstance(found, OSError):
            raise found
        return found

    monkeypatch.setattr(processes, "ends_with_sessions", ends)


def heard(monkeypatch):
    """Who is signalled, in turn; nobody hears it."""
    signals = []
    monkeypatch.setattr(
        processes, "_signal_seen", lambda pid, number, _: signals.append((pid, number))
    )
    return signals


MACHINE = f"a_virtual_machine_{os.getpid()}"
PROGRAM = f"a_program_{os.getpid()}"


@pytest.fixture
def scopes(monkeypatch):
    """What has this name is in a unit of its own, as its children are."""

    def ends(pid):
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return not f.read().startswith(MACHINE.encode())

    monkeypatch.setattr(processes, "ends_with_sessions", ends)


def of_name(name):
    done = subprocess.run(["pgrep", "-fx", f"{name} 60"], capture_output=True)
    return {int(pid) for pid in done.stdout.split()}


def state(pid):
    return processes._fields(pid)[0]


@pytest.mark.parametrize("stays", ["(exec -a %s sleep 60)", "exec -a %s sleep 60"])
def test_a_virtual_machine_goes_on(scopes, monkeypatch, stays):
    """In the group of the others, our own child or not. It is not even stopped."""
    kernel.keep_descendants()
    signals = []

    def spies(name, real):
        def spy(pid, *a):
            signals.append(pid)
            return real(pid, *a)

        monkeypatch.setattr(processes, name, spy)

    spies("_signal", processes._signal)
    spies("_signal_seen", processes._signal_seen)
    code = f"(exec -a {PROGRAM} sleep 60) & {stays % MACHINE} & wait"
    child = subprocess.Popen(["bash", "-c", code], start_new_session=True)
    child.returncode = 0
    wait_for(lambda: of_name(MACHINE) and of_name(PROGRAM))
    [machine] = of_name(MACHINE)
    assert machine in processes.below()[0]  # it can be a package manager
    try:
        wait_for(lambda: processes.end_all() == 0)
        assert not of_name(PROGRAM) and not is_alive(child.pid)
        assert state(machine) == b"S"
        assert not {machine, -machine, -child.pid} & set(signals)
        assert children() == {machine}
    finally:
        os.kill(machine, signal.SIGKILL)
    wait_for(lambda: not is_alive(machine))
    # Dead, it is only taken away.
    wait_for(lambda: processes.end_all() == 0)
    assert children() == set()


def test_who_goes_on_and_who_ends(monkeypatch):
    """What is under one of another unit stays with it, a login of `su -` too. A dead
    one goes with its parent, who alone can take it away."""
    me = as_number_40(monkeypatch)
    table = {
        1: (0, 1, True),
        me: (1, 50, True),
        51: (me, 51, True),
        52: (me, 52, True),  # in a unit of its own
        53: (52, 53, True),  # which started this one, in a login
        54: (53, 53, True),
        55: (52, 55, False),
        56: (51, 56, False),
        57: (me, 57, False),
        58: (me, 58, True),  # it ended since
        59: (58, 59, True),
    }
    seen = {
        pid: processes.Seen(*two, 1, runs, False) for pid, (*two, runs) in table.items()
    }
    monkeypatch.setattr(processes, "_table", lambda: (seen, True, True))
    places = {52: False, 55: False, 56: False, 57: False}
    places[58] = ProcessLookupError(3, "No such process")
    stand_in(monkeypatch, places)
    ours, others, groups, whole = processes._below()
    assert ours.keys() == {51, 56, 57, 58, 59}
    assert others.keys() == {52, 53, 54, 55}
    assert groups == {51, 56, 57, 58, 59} and whole
    # Who can be a package manager: every one that runs.
    assert processes.below() == (dict.fromkeys((51, 52, 53, 54, 58, 59), 1), True)
    # One that cannot be asked is left alone, with what is under it: it can be of
    # another unit. And it is not all.
    places[58] = OSError(24, "Too many open files")
    ours, others, groups, whole = processes._below()
    assert ours.keys() == {51, 56, 57} and not whole
    assert others.keys() == {52, 53, 54, 55, 58, 59}


@pytest.mark.parametrize("away", [True, False], ids=["another unit's", "the session's"])
def test_what_is_under_one_that_cannot_be_asked_waits(monkeypatch, away):
    """A login that it made (`su -`) reads as the session's by itself. Once it can be
    asked, it is known whose both are."""
    me, signals = as_number_40(monkeypatch), heard(monkeypatch)
    table = {me: (0, 1), 51: (me, 51), 52: (51, 52)}
    seen = {pid: processes.Seen(*two, 1, True, False) for pid, two in table.items()}
    monkeypatch.setattr(processes, "_table", lambda: (seen, True, True))
    monkeypatch.setattr(processes, "_catch", lambda: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    places = {51: OSError(24, "Too many open files")}
    stand_in(monkeypatch, places)
    assert processes.end_all() > 0  # so there is another round
    assert signals == []
    places[51] = not away
    left = processes.end_all()
    killed = {pid for pid, number in signals if number == signal.SIGKILL}
    assert (left, killed) == ((0, set()) if away else (2, {51, 52, -51, -52}))


def test_a_login_beside_the_session(monkeypatch):
    """Of the same person, by ssh: what is not below the session is not touched, not
    even in the unit of their manager, where the session puts things too."""
    me, signals = as_number_40(monkeypatch), heard(monkeypatch)
    table = {1: (0, 1), me: (1, 50), 51: (me, 51), 52: (me, 52), 61: (1, 61)}
    table |= {62: (61, 62), 63: (1, 52)}  # that one is in a group of ours
    seen = {pid: processes.Seen(*two, 1, True) for pid, two in table.items()}
    of_manager = f"{MANAGER % (1001, 1001)}/tmux-spawn-1.scope".encode()
    places = dict.fromkeys(table, of_manager) | {"self": b"/", 61: b"/system.slice/x"}
    monkeypatch.setattr(processes, "_table", lambda: (seen, True, True))
    monkeypatch.setattr(processes, "_place_of", places.get)
    monkeypatch.setattr(processes, "_login_of", lambda _: 1001)
    monkeypatch.setattr(processes, "_catch", lambda: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    assert processes.end_all() == 2
    assert {pid for pid, _ in signals} == {51, -51, 52}


def test_one_that_refuses_a_signal(monkeypatch):
    """The others get theirs, and whoever was stopped and left goes on. It is still
    there, so nobody says that nothing is left."""
    looks = iter([{5, 6, 7}, {5, 6}, {5, 6}])
    one, got = processes.Seen(1, 1, 1, True), []

    def below():
        return processes.Below(dict.fromkeys(next(looks), one), {}, set(), True)

    def kills(pid, number, *_, **how):
        if pid == 6:
            raise PermissionError(1, "Operation not permitted")
        got.append((pid, number))

    monkeypatch.setattr(processes, "_catch", lambda: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_below", below)
    monkeypatch.setattr(processes, "signal_one", kills)
    monkeypatch.setattr(processes.os, "kill", kills)
    assert processes.end_all() == 3
    assert set(got) == {
        (5, signal.SIGSTOP),
        (7, signal.SIGSTOP),
        (5, signal.SIGKILL),
        (7, signal.SIGCONT),
    }


def test_one_that_refuses_to_be_killed_goes_on(monkeypatch):
    """A security module can let root stop a program, and not kill it."""
    one, got = processes.Seen(1, 1, 1, True), []

    def kills(pid, number, *_, **how):
        if (pid, number) == (6, signal.SIGKILL):
            raise PermissionError(1, "Operation not permitted")
        got.append((pid, number))

    below = processes.Below({5: one, 6: one}, {}, set(), True)
    monkeypatch.setattr(processes, "_catch", lambda: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_below", lambda: below)
    monkeypatch.setattr(processes, "signal_one", kills)
    assert processes.end_all() == 2
    assert [number for pid, number in got if pid == 6] == [
        signal.SIGSTOP,
        signal.SIGCONT,
    ]
    assert (5, signal.SIGKILL) in got


def test_very_many_are_asked_once_for_each_signal(monkeypatch):
    """A session can have ten thousands, and the unit has 20 s to end."""
    one = processes.Seen(1, 7, 1, True)
    ours = dict.fromkeys(range(2, 1002), one)
    all_of_it = processes.Below(ours, {5000: one._replace(group=8)}, {7}, True)
    signals = heard(monkeypatch)
    monkeypatch.setattr(processes, "_catch", lambda: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_below", lambda: all_of_it)
    assert processes.end_all() == 1000
    each = [-7, *range(2, 1002)]  # the group first: that is all of them at once
    stopped = [(pid, signal.SIGSTOP) for pid in each]
    killed = [(pid, signal.SIGKILL) for pid in [*each[1:], -7]]
    assert signals == stopped + killed


def test_nobody_is_in_the_background_any_more(monkeypatch):
    """A process of ours takes the terminal and ends. It takes root, which the tests
    have not: then the session keeps it, and nothing breaks."""
    master, slave = os.openpty()
    try:
        number, before = os.minor(os.fstat(slave).st_rdev), children()
        terminal.leave_no_background(number)
        assert children() == before  # it was taken away
        calls = []
        monkeypatch.setattr(os, "fork", lambda: 0)
        monkeypatch.setattr(os, "setsid", lambda: calls.append("setsid"))
        monkeypatch.setattr(os, "_exit", lambda code: calls.append(code))

        def asked(fd, *how):
            calls.append((os.ttyname(fd), *how))
            os.close(fd)

        monkeypatch.setattr(terminal.fcntl, "ioctl", asked)
        terminal.leave_no_background(number)
        monkeypatch.undo()
        assert calls == [
            "setsid",
            (os.ttyname(slave), terminal.termios.TIOCSCTTY, 1),
            0,
        ]
    finally:
        os.close(master)
        os.close(slave)


def test_nobody_can_be_started_to_take_the_terminal(monkeypatch):
    """The unit is full: the session goes on to its end all the same."""

    def full():
        raise BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")

    monkeypatch.setattr(os, "fork", full)
    terminal.leave_no_background(0)


def test_whose_terminal_is_taken(monkeypatch):
    """The one that each of them has from somebody above it, once."""
    refused = PermissionError(errno.EACCES, "Permission denied")
    ended = ProcessLookupError(errno.ESRCH, "No such process")
    table = {  # its session, its terminal, and when it began
        49: refused,
        50: ended,
        51: (50, os.makedev(136, 3), 1),
        52: (50, os.makedev(136, 3), 1),
        53: (50, os.makedev(136, 300), 1),
        54: (54, os.makedev(136, 5), 1),  # dpkg, on a terminal of apt
        55: (50, 0, 1),  # it has none
        56: (50, os.makedev(4, 6), 1),  # one of the machine's own
        57: (50, os.makedev(136, 7), 2),  # another one has this number now
        58: (50, os.makedev(136, 8), 1),  # in a chroot that has terminals of its own
        59: (50, os.makedev(136, 9), 1),  # in one that has none
    }
    ours, real = os.stat("/dev/pts"), os.stat

    def stat(path, *args, **kwargs):
        found = re.fullmatch(r"/proc/(\d+)/root/dev/pts", str(path))
        if not found:
            return real(path, *args, **kwargs)
        if found[1] == "59":
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        return real("/dev") if found[1] == "58" else ours

    def fields(pid):
        if isinstance(table[pid], OSError):
            raise table[pid]
        session, device, began = table[pid]
        head = [b"T", b"1", b"%d" % pid, b"%d" % session, b"%d" % device]
        return [*head, *[b"0"] * 14, b"%d" % began]

    monkeypatch.setattr(processes, "_fields", fields)
    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", stat)
        found = processes.terminals_of([(pid, 1) for pid in table])
    assert found == {3, 300}


def test_who_goes_on_after_it_was_stopped(monkeypatch):
    """The one that is waited for, with its group, and the sudo above it that carries
    its output. No other job of the person."""
    me, signals = as_number_40(monkeypatch), heard(monkeypatch)
    table = {
        me: (0, 1, False),
        51: (me, 51, False),  # the shell
        52: (51, 52, True),  # sudo, and what is behind it in a pipe
        53: (51, 52, True),
        54: (52, 54, True),  # on a terminal of sudo
        55: (51, 55, True),  # another job
        56: (51, 56, True),  # a group with somebody of another unit
        57: (56, 56, True),
        58: (57, 58, True),
    }
    seen = {
        pid: processes.Seen(*two, 1, True, is_) for pid, (*two, is_) in table.items()
    }
    monkeypatch.setattr(processes, "_table", lambda: (seen, True, True))
    stand_in(monkeypatch, {57: False})
    who = processes.whom_to_wake([54, 7])  # and one that ended meanwhile
    assert who == {-54: {(54, 1)}, -52: {(52, 1), (53, 1)}} and signals == []
    processes.wake(who)
    assert signals == [(-54, signal.SIGCONT), (-52, signal.SIGCONT)]
    assert processes.whom_to_wake([51, 58]) == {}
    assert processes.whom_to_wake([56]) == {56: {(56, 1)}}


def test_one_is_stopped_when_it_is_that_one():
    child = subprocess.Popen(["sleep", "60"])
    try:
        one = child.pid, processes.started_at(child.pid)
        assert not processes.is_stopped(one)
        child.send_signal(signal.SIGSTOP)
        os.waitid(os.P_PID, child.pid, os.WSTOPPED)
        assert processes.is_stopped(one)
        assert not processes.is_stopped((child.pid, one[1] + 1))  # its number, later
    finally:
        child.kill()
        child.wait()
    assert not processes.is_stopped(one)


def test_one_that_leaves_while_we_look_goes_on(monkeypatch):
    """systemd can move one that we have stopped: `qm start` waits for that."""
    one = processes.Seen(1, 7, 1, True, False)
    later = processes.Below({}, {5: one, 6: one, 8: one._replace(group=8)}, set(), True)
    looks = iter([processes.Below({5: one}, {}, {7}, True), later, later])
    signals = heard(monkeypatch)
    monkeypatch.setattr(processes, "_catch", lambda: None)
    monkeypatch.setattr(processes, "_below", lambda: next(looks))
    assert processes.end_all() == 1
    assert set(signals[:2]) == {(5, signal.SIGSTOP), (-7, signal.SIGSTOP)}
    assert set(signals[2:]) == {(5, signal.SIGCONT), (-7, signal.SIGCONT)}


class Numbers:
    """Who has each number: when it began, and its group. `heard`: who got a signal, by
    its number and when it began."""

    def __init__(self, monkeypatch, *looks):
        self.has, self.heard, self._looks = {}, [], list(looks)
        self.after = {}  # which look: what happens between it and the signals
        self.done = 0
        monkeypatch.setattr(processes, "_catch", lambda: None)
        monkeypatch.setattr(processes, "_take_away", lambda pids: None)
        monkeypatch.setattr(processes, "_below", self.look)
        monkeypatch.setattr(processes, "_fields", self.fields)
        monkeypatch.setattr(processes, "signal_one", self.signal_one)
        monkeypatch.setattr(processes.os, "kill", self.kill)

    def look(self):
        self.done += 1
        self.has.update(self.after.get(self.done, {}))
        return self._looks[min(self.done, len(self._looks)) - 1]

    def fields(self, pid):
        found = self.has.get(pid)
        if isinstance(found, OSError):
            raise found
        if found is None:
            raise ProcessLookupError(errno.ESRCH, "No such process")
        began, group = found
        return [b"S", b"1", b"%d" % group, *[b"0"] * 16, b"%d" % began]

    def kill(self, pid, number):
        for one, found in self.has.items():
            if isinstance(found, OSError):
                found = (1, abs(pid))
            if found and (one == pid or found[1] == -pid):
                self.heard.append((one, found[0], number))

    def signal_one(self, pid, number, is_one, traces=True):
        assert not traces  # a process of ours for each of thousands
        if is_one(pid):
            self.kill(pid, number)


def test_who_is_hung_up(monkeypatch):
    """Of this unit alone, those that run. Each one once, never its group, and it goes
    on if it was stopped. The number of one that ended since can be a stranger's. One
    that is another unit's by now is not told, nor one that cannot be asked."""
    one = processes.Seen(1, 5, 1, True, True)
    ours = {3: one, 4: one, 5: one, 6: one, 7: one._replace(runs=False)}
    them = Numbers(monkeypatch, processes.Below(ours, {9: one}, {5}, True))
    them.has = dict.fromkeys((3, 4, 5, 6, 7, 9), (1, 5))
    them.after[1] = {6: (9, 5)}

    def ends_with_us(pid):
        if pid == 3:
            raise OSError(24, "Too many open files")
        return pid != 4

    monkeypatch.setattr(processes, "ends_with_sessions", ends_with_us)
    processes.hang_up()
    assert them.heard == [(5, 1, signal.SIGHUP), (5, 1, signal.SIGCONT)]


def test_a_job_of_a_shell_that_lives(scopes, slowly):
    """A job whose group holds something of another unit, as the command of a sudo is.
    When a shell ends and one of its jobs is stopped, the kernel hangs up the whole
    group of that job: so the job ends before its shell."""
    kernel.keep_descendants()
    job = f"(exec -a {MACHINE} sleep 60) & exec -a {PROGRAM} sleep 60"
    code = f"set -m; bash -c '{job}' & wait"
    child = subprocess.Popen(["bash", "-c", code], start_new_session=True)
    child.returncode = 0
    wait_for(lambda: of_name(MACHINE) and of_name(PROGRAM))
    [machine], [program] = of_name(MACHINE), of_name(PROGRAM)
    assert os.getpgid(machine) == program != os.getpgid(child.pid)
    try:
        wait_for(lambda: processes.end_all() == 0)
        assert not of_name(PROGRAM) and not is_alive(child.pid)
        assert goes_on(machine)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(machine, signal.SIGKILL)
    wait_for(lambda: processes.end_all() == 0)


def test_who_would_hand_the_hang_up_on(monkeypatch):
    """A sudo (10) with its second program (11), whose command (12) is in another unit,
    and the script that typed it (8). Not their neighbours."""

    def seen(parent):
        return processes.Seen(parent, 5, 1, True)

    ours = {8: seen(1), 9: seen(8), 10: seen(8), 11: seen(10), 14: seen(1)}
    others = {12: seen(11), 13: seen(12), 15: seen(1)}
    them = Numbers(monkeypatch, processes.Below(ours, others, {5}, True))
    them.has = dict.fromkeys((*ours, *others), (1, 5))
    monkeypatch.setattr(processes, "ends_with_sessions", lambda pid: True)
    processes.hang_up()
    assert [pid for pid, _, number in them.heard if number == signal.SIGHUP] == [9, 14]


@pytest.fixture
def slowly(monkeypatch):
    """Each has time to hear that another one is gone."""

    def late(real):
        def signals(pid, number, *more, **how):
            told = real(pid, number, *more, **how)
            time.sleep(0.1 * (number == signal.SIGKILL))
            return told

        return signals

    for name in ("signal_one", "_signal_seen", "_signal"):  # a group, a child of ours
        monkeypatch.setattr(processes, name, late(getattr(processes, name)))


@pytest.fixture
def waits(scopes, tmp_path):
    """Two programs, as sudo is with a terminal of its own: the second one hands a
    hang-up on, and ends the command when the first one is gone. The command."""
    kernel.keep_descendants()
    code = tmp_path / "sudo.py"
    code.write_text(
        "import os, signal, subprocess, sys\n"
        "here, there = os.pipe()\n"
        "if os.fork():\n"
        "    os.close(here)\n"
        "    signal.signal(signal.SIGHUP, lambda *_: os.write(there, b'h'))\n"
        "    while True: signal.pause()\n"
        "os.close(there)\n"
        "signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
        "command = subprocess.Popen([sys.argv[1], '60'], executable='/bin/sleep',\n"
        "    start_new_session=True)\n"
        "os.read(here, 1)\n"
        "command.kill()\n"
    )
    waits = [sys.executable, str(code), MACHINE]
    # In a group of its own: the kernel hangs up one that has a stopped program in it.
    sudo = subprocess.Popen(waits, start_new_session=True)
    sudo.returncode = 0

    def both():
        """The two that wait, the first one before the other."""
        done = subprocess.run(["pgrep", "-fx", " ".join(waits)], capture_output=True)
        found = {int(pid) for pid in done.stdout.split() if is_alive(int(pid))}
        return [sudo.pid] * (sudo.pid in found) + [*(found - {sudo.pid})]

    wait_for(lambda: of_name(MACHINE))
    [machine] = of_name(MACHINE)
    yield machine, both
    with contextlib.suppress(ProcessLookupError):
        os.kill(machine, signal.SIGKILL)
    wait_for(lambda: processes.end_all() == 0)


def goes_on(machine):
    time.sleep(0.3)  # what ends it can take a moment
    return state(machine) == b"S"


@pytest.mark.parametrize("ends", ["at once", "after a hang-up"])
def test_a_sudo_that_waits_for_its_command(waits, slowly, ends):
    machine, both = waits
    if ends == "after a hang-up":
        processes.hang_up()
        assert goes_on(machine) and len(both()) == 2
    wait_for(lambda: processes.end_all() == 0)
    assert not both() and goes_on(machine)


def test_the_cleaner_and_a_sudo_that_waits(waits, slowly):
    """Nobody is above them any more. Each is told once, and the last one first: the
    second one cannot hear then that the first is gone."""
    machine, both = waits
    there = both()
    assert processes._hands_on(there[0], set()) == there and len(there) == 2
    ending = processes.Ending(lambda pid, *_: 7 if pid in there else None)
    assert ending.look({7}) == set() and ending.many == {7: 2}
    wait_for(lambda: not both())
    assert goes_on(machine)


def test_a_job_that_another_sudo_was_left_in(scopes, slowly, tmp_path):
    """A shell that lives has two jobs. The first one is a sudo that waits. The second
    is a script at work, in whose group a sudo waits that is nobody's child any more:
    the script alone ties that group to the shell."""
    kernel.keep_descendants()
    sudo, script = tmp_path / "sudo", tmp_path / "script"
    sudo.write_text(f"(exec -a {MACHINE} sleep 60) & exec -a {PROGRAM} sleep 60\n")
    script.write_text(f"(bash {sudo} &); exec -a {PROGRAM} sleep 60\n")
    code = f"set -m; bash {sudo} & bash {script} & wait"
    child = subprocess.Popen(["bash", "-c", code], start_new_session=True)
    child.returncode = 0
    wait_for(lambda: len(of_name(MACHINE)) == 2 and len(of_name(PROGRAM)) == 3)
    machines = of_name(MACHINE)
    try:
        wait_for(lambda: processes.end_all() == 0)
        assert not of_name(PROGRAM) and not is_alive(child.pid)
        assert all(map(goes_on, machines))
    finally:
        for machine in of_name(MACHINE):
            os.kill(machine, signal.SIGKILL)
    wait_for(lambda: processes.end_all() == 0)


def test_in_which_turn_they_end():
    """A shell (2) with two jobs, 3 and 5, each in a group of its own. In the group of 5
    there is 9 too, which our program (1) has now, and below it 10."""

    def seen(parent, group, session=2):
        return processes.Seen(parent, group, 1, True, True, session)

    ours = {2: seen(1, 2), 9: seen(1, 5), 3: seen(2, 3), 5: seen(2, 5), 10: seen(9, 9)}
    for mixed, turns in (
        ({5}, [10, 9, 5, 3, 2]),
        ({2, 3, 5, 9}, [10, 9, 5, 3, 2]),
        (set(), [5, 3, 2, 10, 9]),  # nobody else is in any: from the last one up
    ):
        assert processes._last_first(ours, {2, 3, 5, 9} - mixed) == turns
    # One whose parent is of another session ties nothing to it.
    ours[5] = seen(2, 5, 5)
    assert processes._last_first(ours, set()) == [5, 3, 2, 10, 9]
    deep = {pid: seen(pid - 1, 2) for pid in range(2, 20_000)}
    assert processes._last_first(deep, set()) == [*reversed(deep)]


@pytest.mark.parametrize("ends", ["the program", "the cleaner"])
def test_a_deep_tree_is_walked_once(monkeypatch, ends):
    """Each below the one before, and each refuses a hang-up."""
    kernel.keep_descendants()
    deep, asked = 60, []
    code = (
        "import os, signal, sys\n"
        "signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
        f"for _ in range({deep - 1}):\n"
        "    if os.fork(): break\n"
        "signal.pause()\n"
    )
    top = subprocess.Popen([sys.executable, "-c", code], start_new_session=True)
    top.returncode = 0

    def chain():
        line = [top.pid]
        with contextlib.suppress(OSError):
            while under := real(line[-1]):
                line += under
        return line

    real = processes._children
    wait_for(lambda: len(chain()) == deep)
    there = set(chain())
    monkeypatch.setattr(
        processes, "_children", lambda pid: asked.append(pid) or real(pid)
    )
    if ends == "the program":
        processes._catch()
    else:
        ending = processes.Ending(lambda pid, *_: 7 if pid in there else None)
        ending.look({7})
        assert ending.many == {7: deep}
    assert len(asked) <= 2 * deep
    monkeypatch.undo()
    wait_for(lambda: processes.end_all() == 0)


def test_the_cleaner_has_no_file_left(waits, monkeypatch):
    """Both are stopped, then nothing can be opened any more: they go on, by number."""
    machine, both = waits
    first, second = both()
    real, heard = processes.signal_one, []

    def signals(pid, number, is_one, traces=True):
        if number != signal.SIGSTOP:
            raise OSError(24, "Too many open files")
        return real(pid, number, is_one, traces)

    ending = processes.Ending(lambda pid, *_: 7 if pid in (first, second) else None)
    with monkeypatch.context() as patch:
        patch.setattr(processes, "signal_one", signals)
        patch.setattr(processes, "_signal", lambda *one: heard.append(one))
        assert ending.look({7}) == set()
    assert {(first, signal.SIGCONT), (second, signal.SIGCONT)} <= set(heard)


def test_who_was_not_stopped_is_not_told_to_go_on(monkeypatch):
    """The second one is not of this session: its owner can have stopped it."""
    line, heard = {5: [6], 6: [7]}, []
    monkeypatch.setattr(processes, "_children", lambda pid: line.get(pid, []))
    stand_in(monkeypatch, {7: False})
    monkeypatch.setattr(processes, "_numbers", lambda: {5})
    monkeypatch.setattr(processes, "started_at", lambda pid: 1)
    monkeypatch.setattr(processes, "_fields", lambda pid: [b"1"] * 20)
    monkeypatch.setattr(
        processes,
        "signal_one",
        lambda pid, *a, **_: heard.append((pid, a[0])) or pid == 5,
    )
    processes.Ending(lambda pid, *_: 7 if pid == 5 else None).look({7})
    stop, end = signal.SIGSTOP, signal.SIGKILL
    assert heard == [(5, stop), (6, stop), (6, end), (5, end)]


@pytest.mark.parametrize("why", ["it is another unit's by now", "it refuses"])
def test_the_cleaner_leaves_nobody_stopped(waits, monkeypatch, why):
    """The second one is not ended, after it was stopped: it goes on."""
    machine, both = waits
    first, second = both()
    real, heard = processes.signal_one, []

    def signals(pid, number, is_one, traces=True):
        heard.append((pid, number))
        if (pid, number) == (second, signal.SIGKILL):
            if heard.count((second, signal.SIGKILL)) == 1:
                wait_for(lambda: state(second) == b"T")
            if why == "it refuses":
                raise PermissionError(1, "Operation not permitted")
            return False
        return real(pid, number, is_one, traces)

    ending = processes.Ending(lambda pid, *_: 7 if pid in (first, second) else None)
    with monkeypatch.context() as patch:
        patch.setattr(processes, "signal_one", signals)
        ending.look({7})
    assert heard[:3] == [
        (first, signal.SIGSTOP),
        (second, signal.SIGSTOP),
        (second, signal.SIGKILL),
    ]
    assert (second, signal.SIGCONT) in heard
    wait_for(lambda: first not in both() and state(second) != b"T")


def test_who_hands_a_signal_on(monkeypatch):
    """A script (2) with a sudo (3, 4) whose command (5) is another unit's; beside them
    what has nothing of the kind (6, 7), and one that cannot be asked (8)."""
    below = {1: [2, 6, 8], 2: [3, 7], 3: [4], 4: [5], 5: [9], 6: [], 7: []}

    def children(pid):
        if pid == 8:
            raise OSError(24, "Too many open files")
        if pid not in below:
            raise ProcessLookupError(3, "No such process")
        return below[pid]

    monkeypatch.setattr(processes, "_children", children)
    stand_in(monkeypatch, {5: False})
    for pid, line in {1: [1, 2, 8, 3, 4], 2: [2, 3, 4], 6: [], 8: [8]}.items():
        assert processes._hands_on(pid, set()) == line
    stand_in(monkeypatch, {5: ProcessLookupError()})
    assert processes._hands_on(2, set()) == []  # it ended meanwhile
    stand_in(monkeypatch, {5: OSError(24, "Too many open files")})
    assert processes._hands_on(2, set()) == [2, 3, 4]


def test_whether_anybody_is_left(monkeypatch):
    """One that is dead can have left another. A look that is not whole found nobody
    for sure."""
    for found, left in [
        (NOBODY, False),
        (OURS, True),
        (OURS._replace(ours={5: processes.Seen(1, 5, 1, False)}), True),
        (NOBODY._replace(whole=False), True),
        (NOBODY._replace(others=OURS.ours), False),
    ]:
        them = Numbers(monkeypatch, found)
        assert processes.is_left() == left and them.heard == [] and them.done == 1


OURS = processes.Below({5: processes.Seen(1, 5, 1, True, False)}, {}, {5}, True)
ALONE = OURS._replace(groups=set())
NOBODY = processes.Below({}, {}, set(), True)
STRANGER = (9, 5)  # it began later, and is the first of a group too


@pytest.mark.parametrize("seen", [ALONE, OURS], ids=["one", "and its group"])
@pytest.mark.parametrize("look, number", [(1, signal.SIGSTOP), (2, signal.SIGKILL)])
def test_a_number_is_another_s_right_after_the_look(monkeypatch, seen, look, number):
    """Its parent took it away, and the number was given to a stranger, who hears
    nothing at all."""
    them = Numbers(monkeypatch, seen)
    them.has[5], them.after[look] = (1, 5), {5: STRANGER}
    assert processes.end_all() == 1
    assert (5, 1, signal.SIGKILL) not in them.heard
    assert [one for one in them.heard if one[1] == 9] == [], signal.Signals(number)


def test_a_group_is_another_s_right_after_the_look(monkeypatch):
    """All of it ended. The number is of a group that nobody saw."""
    seen = {6: processes.Seen(1, 5, 1, True, False)}
    them = Numbers(monkeypatch, processes.Below(seen, {}, {5}, True))
    them.has[6], them.after[1] = (1, 5), {6: None, 7: (9, 5)}
    assert processes.end_all() == 1 and them.heard == []


@pytest.mark.parametrize("pid", [5, -5], ids=["one", "its group"])
def test_one_that_cannot_be_asked_is_woken(monkeypatch, pid):
    """A package manager would stay stopped, and be killed in the end. Not one whose
    number is another's: that one was asked."""
    them = Numbers(monkeypatch, NOBODY)
    them.has = {5: OSError(errno.EMFILE, "Too many open files"), 6: (9, 6)}
    processes.wake({pid: {(5, 1)}, 6: {(6, 1)}})
    assert them.heard == [(5, 1, signal.SIGCONT)]


def test_the_last_one_of_a_group_went_to_another_unit(monkeypatch):
    """It was stopped with the group before it was ever seen, and goes on with it."""
    one = processes.Seen(1, 7, 1, True, False)
    them = Numbers(
        monkeypatch,
        processes.Below({5: one}, {}, {7}, True),
        processes.Below({}, {6: one}, set(), True),
    )
    them.has[5], them.after[2] = (1, 7), {5: None, 6: (1, 7)}
    assert processes.end_all() == 1
    assert (6, 1, signal.SIGCONT) in them.heard


def test_one_of_the_group_is_there_still(monkeypatch):
    """Another one of it ended, or has left it, or cannot be read."""
    one = processes.Seen(1, 5, 1, True, False)
    looks = processes.Below(dict.fromkeys((6, 7, 8, 9), one), {}, {5}, True)
    them = Numbers(monkeypatch, looks)
    them.has = {7: (1, 7), 8: OSError(errno.EMFILE, "Too many open files"), 9: (1, 5)}
    assert processes._is_there(5, {(pid, 1) for pid in (6, 7, 8, 9)})
    assert not processes._is_there(5, {(6, 1), (7, 1), (9, 2)})
    with pytest.raises(OSError, match="Too many"):
        processes._is_there(5, {(6, 1), (7, 1), (8, 1)})


def test_a_dead_child_of_ours_holds_the_number_of_its_group():
    """And it is not taken away here."""
    child = subprocess.Popen(["true"], start_new_session=True)
    wait_for(lambda: not is_alive(child.pid))
    assert processes._is_there(child.pid, set())
    assert child.wait() == 0
    assert not processes._is_there(child.pid, {(child.pid, 1)})


def test_our_own_group_is_never_signalled(monkeypatch):
    """Whoever is in it, and whatever was seen."""
    signals, me = [], os.getpid()
    monkeypatch.setattr(processes.os, "kill", lambda *a: signals.append(a))
    seen = {(me, processes.started_at(me))}
    child = subprocess.Popen(["sleep", "60"])  # in it, and ours
    assert not processes._signal_seen(-os.getpgrp(), signal.SIGSTOP, seen)
    assert signals == []
    monkeypatch.undo()
    child.kill()
    child.wait()


@pytest.mark.parametrize(
    "now, goes_on",
    [
        (STRANGER, set()),  # who may have been stopped before, by somebody else
        ((1, 5), {5}),
        (None, set()),
        (OSError(errno.EMFILE, "Too many open files"), {5}),
    ],
    ids=["another's", "the same", "it ended", "cannot be read"],
)
def test_a_number_that_was_given_again(monkeypatch, now, goes_on):
    """One that we stopped ended, and somebody else has its number: not ours to wake.
    When that is not known, nobody stays stopped."""
    them = Numbers(monkeypatch, OURS, NOBODY)
    them.has[5], them.after[2] = (1, 5), {5: now}
    assert processes.end_all() == 1
    stopped, woken = (
        {pid for pid, _, number in them.heard if number == one}
        for one in (signal.SIGSTOP, signal.SIGCONT)
    )
    assert (stopped, woken) == ({5}, goes_on)
    assert signal.SIGKILL not in {number for _, _, number in them.heard}


@pytest.mark.parametrize("left", [True, False], ids=["the same", "another's"])
def test_a_kernel_that_holds_nobody(monkeypatch, left):
    """Before Linux 5.3 it is asked right before the signal. A process of ours for each
    one would take minutes, when there are thousands."""
    child, asked = subprocess.Popen(["sleep", "60"]), []

    class Old:
        def syscall(self, *_):
            kernel.ctypes.set_errno(errno.ENOSYS)
            return -1

    def is_one(pid):
        asked.append(pid)
        return left

    monkeypatch.setattr(kernel, "_libc", Old())
    monkeypatch.setattr(kernel, "_signal_traced", lambda *_: pytest.fail("a tracer"))
    try:
        assert (
            kernel.signal_one(child.pid, signal.SIGSTOP, is_one, traces=False) == left
        )
        time.sleep(0.1)
        assert (state(child.pid) == b"T") == left and asked == [child.pid]
    finally:
        monkeypatch.undo()
        child.kill()
        child.wait()


def test_a_group_whose_first_one_is_not_ours(monkeypatch):
    """It has left the group, whose number is its own still, and is of another unit."""
    one = {6: processes.Seen(1, 5, 2, True, False)}
    first = processes.Below(one, {5: processes.Seen(1, 7, 1, True, False)}, {5}, True)
    looks = iter([first, processes.Below({}, {}, set(), True)])
    signals = heard(monkeypatch)
    monkeypatch.setattr(processes, "_catch", lambda: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_below", lambda: next(looks))
    processes.end_all()
    assert {pid for pid, number in signals if number == signal.SIGCONT} == {6, -5}


@pytest.mark.parametrize("fails", ["the list", "one of them", "a group"])
def test_nobody_stays_stopped(monkeypatch, fails):
    """Only the first look sees them, and stops them. There may be no other round."""
    code = "sleep 60 & echo $!; wait"
    child = subprocess.Popen(
        ["sh", "-c", code], stdout=subprocess.PIPE, start_new_session=True
    )
    below = int(child.stdout.readline())
    fields, looks = processes._fields, []

    def numbers():
        looks.append(1)
        if len(looks) > 1 and fails != "one of them":
            raise OSError(24, "Too many open files")
        # That one began after the look, and only its group is seen.
        return {os.getpid(), child.pid} | ({below} if fails != "a group" else set())

    def reads(pid):
        if len(looks) > 1 and pid == below:
            raise OSError(24, "Too many open files")
        return fields(pid)

    monkeypatch.setattr(processes, "_catch", lambda: None)
    monkeypatch.setattr(processes, "_numbers", numbers)
    monkeypatch.setattr(processes, "_fields", reads)
    stops, signals = processes._signal_seen, []

    def signal_and_wait(pid, number, seen):
        signals.append((pid, number))
        refuses = stops(pid, number, seen)
        if number == signal.SIGSTOP:
            wait_for(lambda: fields(abs(pid))[0] == b"T")
        return refuses

    monkeypatch.setattr(processes, "_signal_seen", signal_and_wait)
    try:
        assert processes.end_all() > 0
        assert (-child.pid, signal.SIGSTOP) in signals and len(looks) == 2
        wait_for(lambda: fields(below)[0] != b"T")
        if fails != "one of them":
            wait_for(lambda: fields(child.pid)[0] != b"T")
        else:  # it was seen again: it is dead before the other goes on
            kill = signals.index((child.pid, signal.SIGKILL))
            assert kill < signals.index((below, signal.SIGCONT))
    finally:
        os.killpg(child.pid, signal.SIGKILL)
        child.stdout.close()
        child.wait()


def test_a_child_that_cannot_be_asked_is_not_killed(monkeypatch):
    child = subprocess.Popen(["sleep", "60"])
    with monkeypatch.context() as patch:
        stand_in(patch, {child.pid: OSError(24, "Too many open files")})
        processes._catch()
        assert processes.end_all() == 1 and is_alive(child.pid)
        stand_in(patch, {child.pid: ProcessLookupError(3, "No such process")})
        processes._catch()
    assert child.wait(20) == -signal.SIGKILL or child.returncode == 0


def test_a_group_is_signalled_when_all_of_it_is_ours(monkeypatch):
    """`table`: each process, its parent, its group."""
    me = as_number_40(monkeypatch)
    table = {
        1: (0, 1),
        me: (1, 50),
        51: (me, 50),  # in our own group still
        52: (51, 52),
        53: (52, 52),
        70: (me, 70),  # in the group of somebody else
        71: (1, 70),
        80: (me, -1),  # about to be nothing
        81: (me, 0),
    }
    seen = {pid: processes.Seen(*two, 1, True, False) for pid, two in table.items()}
    monkeypatch.setattr(processes, "_table", lambda: (seen, True, True))
    stand_in(monkeypatch, {})
    below = processes._below()
    assert below.ours.keys() == {51, 52, 53, 70, 80, 81} and not below.others
    assert below.groups == {52} and below.whole


def test_a_program_that_starts_others_without_end(monkeypatch):
    """The looks have a limit; what was found by then is killed all the same."""
    looks, signals = [], heard(monkeypatch)

    def below():
        looks.append(100 + len(looks))
        ours = dict.fromkeys(looks, processes.Seen(1, looks[0], 1, True, False))
        return processes.Below(ours, {}, {looks[0]}, True)

    monkeypatch.setattr(processes, "_below", below)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    assert processes.end_all() == 1
    killed = {pid for pid, number in signals if number == signal.SIGKILL}
    assert killed == {*looks, -100} and len(looks) == processes.STOP_ROUNDS


CHAIN = """
import os, time
os.setsid()
until = time.monotonic() + 30
while time.monotonic() < until:
    if os.fork():
        os._exit(0)
    %s
"""


@pytest.mark.parametrize("more", ["pass", "os.setpgid(0, 0)", "os.setsid()"])
def test_a_program_that_starts_another_and_ends_again_and_again(more, tmp_path):
    """A look at every process comes too late for it. Our own children are few, and
    asked for alone: so it is caught."""
    kernel.keep_descendants()
    proof = tmp_path / "beats"
    beat = f"open({str(proof)!r}, 'a').write('x')"
    child = subprocess.Popen([sys.executable, "-c", CHAIN % f"{more}; {beat}"])
    child.returncode = 0
    wait_for(lambda: proof.exists() and proof.stat().st_size > 20)
    wait_for(lambda: processes.end_all() == 0)
    size = proof.stat().st_size
    time.sleep(0.2)
    assert proof.stat().st_size == size


def test_our_own_children_are_caught_at_once(monkeypatch):
    """Without the look at every process, which comes too late for the one above."""
    child = subprocess.Popen(["sleep", "60"])
    child.returncode = 0
    signals, real = [], processes._signal
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    assert processes.end_all() == 1  # one that the kernel holds is not waited for
    rounds = processes.CATCH_ROUNDS
    assert signals[:rounds] == [(child.pid, signal.SIGKILL)] * rounds
    monkeypatch.setattr(processes, "_signal", real)
    wait_for(lambda: processes.end_all() == 0)
    assert not is_alive(child.pid)


def test_a_kernel_that_does_not_list_the_children(monkeypatch):
    child = subprocess.Popen(["sleep", "60"])
    child.returncode = 0
    with monkeypatch.context() as here:
        here.setattr(processes.os, "getpid", lambda: 2**22 + 1)
        processes._catch()
    assert is_alive(child.pid)
    wait_for(lambda: processes.end_all() == 0)


def test_a_program_whose_first_thread_ended():
    """The kernel shows it as dead, and it runs."""
    code = (
        "import ctypes, threading, time;"
        "threading.Thread(target=time.sleep, args=(60,)).start();"
        "ctypes.CDLL(None).pthread_exit(None)"
    )
    child = subprocess.Popen([sys.executable, "-c", code])
    wait_for(lambda: not is_alive(child.pid))
    assert not processes.has_ended(child.pid)
    wait_for(lambda: processes.end_all() == 0)
    child.returncode = 0
    assert not os.path.exists(f"/proc/{child.pid}")


def test_a_process_that_ends_while_we_look(monkeypatch):
    processes._signal(2**22 + 1, signal.SIGKILL)  # no such number
    real = os.listdir
    monkeypatch.setattr(os, "listdir", lambda path: [*real(path), "4194305"])
    table, read, whole = processes._table()
    assert 4194305 not in table and read and whole


def test_a_process_that_cannot_be_read_is_not_nobody(monkeypatch):
    """Whether it is ours is not known: `end_all` is called again."""
    real = processes._fields

    def fails(pid):
        if int(pid) == 1:
            raise OSError(24, "Too many open files")
        return real(pid)

    assert processes.end_all() == 0
    monkeypatch.setattr(processes, "_fields", fails)
    assert processes.end_all() == 1 and children() == set()
    monkeypatch.setattr(os, "listdir", lambda path: fails("1"))
    assert processes._table() == ({}, False, False)


def test_no_group_is_signalled_while_one_cannot_be_read(monkeypatch):
    """It can be in any of them, and in another unit: with its group it would end too.
    One whose parent is not there is read, and its group is known."""
    me = as_number_40(monkeypatch)
    # Each process, its parent, its group. 52 is in a unit of its own.
    table = {me: (0, 1), 51: (me, 90), 52: (51, 90), 60: (me, 91), 61: (60, 91)}
    signals, cannot = heard(monkeypatch), set()

    def fields(pid):
        if pid in cannot:
            raise OSError(24, "Too many open files")
        if pid not in table:
            raise FileNotFoundError(2, "No such file or directory")
        parent, group = table[pid]
        return f"S {parent} {group}{' 0' * 14} 1 0 5".encode().split()

    monkeypatch.setattr(processes, "_numbers", lambda: set(table))
    monkeypatch.setattr(processes, "_fields", fields)
    monkeypatch.setattr(processes, "_catch", lambda: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    stand_in(monkeypatch, {52: False})

    def killed():
        signals.clear()
        assert processes.end_all() > 0
        stopped = {pid for pid, number in signals if number == signal.SIGSTOP}
        killed = {pid for pid, number in signals if number == signal.SIGKILL}
        assert stopped == killed and len(signals) == 2 * len(killed)
        return killed

    cannot.add(52)
    assert killed() == {51, 60, 61}
    assert not processes._below().whole
    cannot.clear()
    assert killed() == {51, 60, 61, -91}
    table[70] = (999, 70)
    assert not processes._below().whole
    assert killed() == {51, 60, 61, -91}


# --- the way back -------------------------------------------------------------------------


def test_the_way_back(fake):
    back = wayback.WayBack(fake.machine, SESSION)
    assert back.accept() is None
    name = f"run/sessions/{SESSION}.sock"
    assert os.stat(fake.path("run/sessions")).st_mode & 0o7777 == 0o750
    found = os.stat(fake.path(name))
    assert (found.st_uid, found.st_mode & 0o7777) == (os.getuid(), 0o600)
    assert wayback.is_open(fake.machine, SESSION)
    assert not wayback.is_open(fake.machine, SESSION[:-1] + "0")
    assert back.accept() is None  # who asks is not taken for the agent
    with pytest.raises(Unusable, match="open already"):
        wayback.WayBack(fake.machine, SESSION)
    back.leave()
    assert os.listdir(fake.path("run/sessions")) == []
    assert not wayback.is_open(fake.machine, SESSION)


def test_a_socket_that_a_killed_session_left(fake):
    back = wayback.WayBack(fake.machine, SESSION)
    back._listener.close()
    assert not wayback.is_open(fake.machine, SESSION)
    again = wayback.WayBack(fake.machine, SESSION)
    assert wayback.is_open(fake.machine, SESSION)
    again.leave()


def test_a_way_back_answers_until_its_name_is_ours_to_remove(fake):
    """Another one that finds it closed takes the name: we would remove it then."""
    back = wayback.WayBack(fake.machine, SESSION)
    there = os.open(fake.path("run/sessions"), os.O_RDONLY)
    held = os.open(fake.path("run/sessions.lock"), os.O_RDONLY)
    wayback.fcntl.flock(held, wayback.fcntl.LOCK_EX)
    leaves = threading.Thread(target=back.leave)
    leaves.start()
    time.sleep(0.1)
    assert leaves.is_alive() and wayback._answers(there, f"{SESSION}.sock")
    os.close(held)
    leaves.join(20)
    assert os.listdir(there) == []
    os.close(there)


def test_who_lists_the_ways_back_holds_none_of_our_locks(fake):
    """The agent's account opens the directory, which is enough to lock it."""
    os.mkdir(fake.path("run/sessions"))
    held = os.open(fake.path("run/sessions"), os.O_RDONLY)
    wayback.fcntl.flock(held, wayback.fcntl.LOCK_EX)
    back = wayback.WayBack(fake.machine, SESSION)
    assert wayback.is_open(fake.machine, SESSION)
    back.leave()
    assert os.listdir(held) == []
    os.close(held)


def test_only_root_opens_the_lock_of_the_ways_back(fake):
    path = fake.path("run/sessions.lock")
    before = len(os.listdir("/proc/self/fd"))
    assert not wayback.is_open(fake.machine, SESSION)
    found = os.stat(path)
    assert (found.st_uid, found.st_mode & 0o7777) == (os.getuid(), 0o600)
    os.chmod(path, 0o644)
    with pytest.raises(Unusable, match=f"chmod 600 {path}"):
        wayback.is_open(fake.machine, SESSION)
    os.unlink(path)
    for makes, words in (
        (lambda: os.symlink("places", path), "cannot be opened"),
        (lambda: os.mkfifo(path, 0o600), "not a plain file"),
    ):
        makes()
        with pytest.raises(Unusable, match=words):
            wayback.is_open(fake.machine, SESSION)
        os.unlink(path)
    assert len(os.listdir("/proc/self/fd")) == before


def test_a_way_back_that_cannot_be_made(fake, monkeypatch):
    monkeypatch.setattr(wayback, "WAIT_EACH", 0.0)
    assert not wayback.is_open(fake.machine, SESSION)
    held = os.open(fake.path("run/sessions.lock"), os.O_RDONLY)
    wayback.fcntl.flock(held, wayback.fcntl.LOCK_EX)
    with pytest.raises(Unusable, match="stays locked by another process"):
        wayback.is_open(fake.machine, SESSION)
    os.close(held)
    os.chmod(fake.path("run/sessions"), 0o770)
    with pytest.raises(Unusable, match="can be written by others"):
        wayback.is_open(fake.machine, SESSION)
    os.rmdir(fake.path("run/sessions"))
    monkeypatch.setattr(os, "mkdir", lambda *_, **__: None)
    with pytest.raises(Unusable, match="sessions is not there any more"):
        wayback.is_open(fake.machine, SESSION)
    os.unlink(fake.path("run/sessions.lock"))
    os.rmdir(fake.path("run"))
    with pytest.raises(Unusable, match="run is not there"):
        wayback.is_open(fake.machine, SESSION)


def test_a_way_back_whose_directory_is_gone_at_the_end(fake):
    back = wayback.WayBack(fake.machine, SESSION)
    os.unlink(fake.path(f"run/sessions/{SESSION}.sock"))
    os.rmdir(fake.path("run/sessions"))
    os.unlink(fake.path("run/sessions.lock"))
    os.rmdir(fake.path("run"))
    back.leave()
    assert back.fileno() == -1


def test_a_way_back_when_the_account_is_gone_at_the_end(fake):
    back = wayback.WayBack(fake.machine, SESSION)
    del fake.accounts["fivenines"]
    back.leave()
    assert back.fileno() == -1


def test_connections_without_end_hold_up_nobody(fake, monkeypatch):
    """They come as fast as they are taken: the rest waits for the next time."""
    back, pairs = wayback.WayBack(fake.machine, SESSION), []

    class Endless:
        def accept(self):
            assert len(pairs) < 1000
            pairs.append(socket.socketpair())
            return pairs[-1][0], ""

    real = back._listener
    back._listener = Endless()
    came = back.accept()
    assert len(pairs) == wayback.ACCEPT_MOST and came is pairs[-1][0]
    assert all(ours.fileno() == -1 for ours, _ in pairs[:-1])
    for pair in pairs:
        for one in pair:
            one.close()
    back._listener = real
    back.leave()


def test_the_newest_of_two_that_came_together(fake):
    back = wayback.WayBack(fake.machine, SESSION)
    directory = os.open(fake.path("run/sessions"), os.O_RDONLY)
    first, second = socket.socket(socket.AF_UNIX), socket.socket(socket.AF_UNIX)
    for one in (first, second):
        one.connect(f"/proc/self/fd/{directory}/{SESSION}.sock")
    came = back.accept()
    came.sendall(b"x")
    assert second.recv(1) == b"x" and first.recv(1) == b""
    for one in (came, first, second):
        one.close()
    os.close(directory)
    back.leave()
