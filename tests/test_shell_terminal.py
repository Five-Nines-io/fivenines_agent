"""The parts under a session with a shell: the terminal, the processes, the way
back, and the three calls of the kernel."""

import errno
import os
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
from tests.shell_agent import is_alive, wait_for
from tests.shell_machine import FakeMachine

SESSION = reference.SESSION


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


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


def test_a_terminal_that_nobody_has_any_more():
    master, slave = os.openpty()
    os.set_blocking(master, False)
    ours = terminal.Terminal(master, 0, (80, 24))
    assert ours.read() == b"" and not ours.over
    os.write(slave, b"last")
    os.close(slave)
    assert ours.read() == b"last" and ours.over
    ours.close()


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


def test_only_ours_and_not_those_that_were_there():
    before = subprocess.Popen(["sleep", "60"])
    spare = processes.children()
    assert before.pid in spare
    mine = subprocess.Popen(["sleep", "60"])
    dead = subprocess.Popen(["true"])
    wait_for(lambda: not is_alive(dead.pid))
    try:
        wait_for(lambda: processes.end_all(spare) == 0)
        assert not is_alive(mine.pid) and is_alive(before.pid)
        assert processes.has_ended(dead.pid)  # taken away already
        assert not processes.has_ended(before.pid)
    finally:
        before.kill()
        before.wait()
        for child in (mine, dead):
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
    texts = {"/proc/5/cgroup": f"{rows}\n", "/proc/self/cgroup": "0::/elsewhere\n"}
    texts["/proc/5/loginuid"] = "1001"

    def opens(path, mode="r"):
        (tmp_path / "rows").write_text(texts[path])
        return open(tmp_path / "rows", mode)

    monkeypatch.setattr(processes, "open", opens, raising=False)
    assert processes.ends_with_sessions(5) == ends
    texts["/proc/self/cgroup"] = f"{rows}\n"  # where this program is
    assert processes.ends_with_sessions(5)


def stand_in(monkeypatch, places):
    """Which places others than the session's processes are in."""

    def ends(pid):
        found = places.get(pid, True)
        if isinstance(found, OSError):
            raise found
        return found

    monkeypatch.setattr(processes, "ends_with_sessions", ends)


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
    spare, signals, real = processes.children(), [], processes._signal
    monkeypatch.setattr(
        processes, "_signal", lambda *a: signals.append(a[0]) or real(*a)
    )
    code = f"(exec -a {PROGRAM} sleep 60) & {stays % MACHINE} & wait"
    child = subprocess.Popen(["bash", "-c", code], start_new_session=True)
    child.returncode = 0
    wait_for(lambda: of_name(MACHINE) and of_name(PROGRAM))
    [machine] = of_name(MACHINE)
    assert machine in processes.below()[0]  # it can be a package manager
    try:
        wait_for(lambda: processes.end_all(spare) == 0)
        assert not of_name(PROGRAM) and not is_alive(child.pid)
        assert state(machine) == b"S"
        assert not {machine, -machine, -child.pid} & set(signals)
        assert processes.children() == spare | {machine}
    finally:
        os.kill(machine, signal.SIGKILL)
    wait_for(lambda: not is_alive(machine))
    # Dead, it is only taken away.
    wait_for(lambda: processes.end_all(spare) == 0)
    assert processes.children() == spare


def test_who_goes_on_and_who_ends(monkeypatch):
    """What is under one of another unit stays with it, a login of `su -` too. A dead
    one goes with its parent, who alone can take it away."""
    me = os.getpid()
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
    seen = {pid: processes.Seen(*two, 1, runs) for pid, (*two, runs) in table.items()}
    monkeypatch.setattr(processes, "_table", lambda: (seen, True, True))
    places = {52: False, 55: False, 56: False, 57: False}
    places[58] = ProcessLookupError(3, "No such process")
    stand_in(monkeypatch, places)
    ours, others, groups, whole = processes._below(())
    assert ours.keys() == {51, 56, 57, 58, 59}
    assert others.keys() == {52, 53, 54, 55}
    assert groups == {51, 56, 57, 58, 59} and whole
    # Who can be a package manager: every one that runs.
    assert processes.below() == (dict.fromkeys((51, 52, 53, 54, 58, 59), 1), True)
    # One that cannot be asked is left alone, with what is under it: it can be of
    # another unit. And it is not all.
    places[58] = OSError(24, "Too many open files")
    ours, others, groups, whole = processes._below(())
    assert ours.keys() == {51, 56, 57} and not whole
    assert others.keys() == {52, 53, 54, 55, 58, 59}


@pytest.mark.parametrize("away", [True, False], ids=["another unit's", "the session's"])
def test_what_is_under_one_that_cannot_be_asked_waits(monkeypatch, away):
    """A login that it made (`su -`) reads as the session's by itself. Once it can be
    asked, it is known whose both are."""
    me, signals = os.getpid(), []
    table = {me: (0, 1), 51: (me, 51), 52: (51, 52)}
    seen = {pid: processes.Seen(*two, 1, True) for pid, two in table.items()}
    monkeypatch.setattr(processes, "_table", lambda: (seen, True, True))
    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    places = {51: OSError(24, "Too many open files")}
    stand_in(monkeypatch, places)
    assert processes.end_all(()) > 0  # so there is another round
    assert signals == []
    places[51] = not away
    left = processes.end_all(())
    killed = {pid for pid, number in signals if number == signal.SIGKILL}
    assert (left, killed) == ((0, set()) if away else (2, {51, 52, -51, -52}))


def test_a_login_beside_the_session(monkeypatch):
    """Of the same person, by ssh: what is not below the session is not touched, not
    even in the unit of their manager, where the session puts things too."""
    me, signals = os.getpid(), []
    table = {1: (0, 1), me: (1, 50), 51: (me, 51), 52: (me, 52), 61: (1, 61)}
    table |= {62: (61, 62), 63: (1, 52)}  # that one is in a group of ours
    seen = {pid: processes.Seen(*two, 1, True) for pid, two in table.items()}
    of_manager = f"{MANAGER % (1001, 1001)}/tmux-spawn-1.scope".encode()
    places = dict.fromkeys(table, of_manager) | {"self": b"/", 61: b"/system.slice/x"}
    monkeypatch.setattr(processes, "_table", lambda: (seen, True, True))
    monkeypatch.setattr(processes, "_place_of", places.get)
    monkeypatch.setattr(processes, "_login_of", lambda _: 1001)
    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    assert processes.end_all(()) == 2
    assert {pid for pid, _ in signals} == {51, -51, 52}


def test_one_that_refuses_a_signal(monkeypatch):
    """The others get theirs, and whoever was stopped and left goes on. It is still
    there, so nobody says that nothing is left."""
    looks = iter([{5, 6, 7}, {5, 6}, {5, 6}])
    one, got = processes.Seen(1, 1, 1, True), []

    def below(spare):
        return processes.Below(dict.fromkeys(next(looks), one), {}, set(), True)

    def kills(pid, number):
        if pid == 6:
            raise PermissionError(1, "Operation not permitted")
        got.append((pid, number))

    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_below", below)
    monkeypatch.setattr(processes, "started_at", lambda _: 1)
    monkeypatch.setattr(processes.os, "kill", kills)
    assert processes.end_all(()) == 3
    assert set(got) == {
        (5, signal.SIGSTOP),
        (7, signal.SIGSTOP),
        (5, signal.SIGKILL),
        (7, signal.SIGCONT),
    }


def test_one_that_refuses_to_be_killed_goes_on(monkeypatch):
    """A security module can let root stop a program, and not kill it."""
    one, got = processes.Seen(1, 1, 1, True), []

    def kills(pid, number):
        if (pid, number) == (6, signal.SIGKILL):
            raise PermissionError(1, "Operation not permitted")
        got.append((pid, number))

    below = processes.Below({5: one, 6: one}, {}, set(), True)
    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_below", lambda spare: below)
    monkeypatch.setattr(processes, "started_at", lambda _: 1)
    monkeypatch.setattr(processes.os, "kill", kills)
    assert processes.end_all(()) == 2
    assert [number for pid, number in got if pid == 6] == [
        signal.SIGSTOP,
        signal.SIGCONT,
    ]
    assert (5, signal.SIGKILL) in got


def test_very_many_are_asked_once_each(monkeypatch):
    """A session can have ten thousands, and the unit has 20 s to end."""
    asked = []

    class Counted(dict):
        def get(self, pid):
            asked.append(pid)
            return super().get(pid)

        def __or__(self, _):
            pytest.fail("a table for each signal")

    one = processes.Seen(1, 1, 1, True)
    ours = Counted(dict.fromkeys(range(2, 1002), one))
    all_of_it = processes.Below(ours, Counted({5000: one}), {7, 5000}, True)
    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_below", lambda spare: all_of_it)
    monkeypatch.setattr(processes, "_signal", lambda *_: False)
    # Nobody that was killed is read again.
    monkeypatch.setattr(processes, "started_at", lambda pid: pytest.fail(str(pid)))
    assert processes.end_all(()) == 1000
    # The group whose number is of one of another unit is looked for in both.
    assert len(asked) == 1000 + 2 + 1


def test_one_that_leaves_while_we_look_goes_on(monkeypatch):
    """systemd can move one that we have stopped: `qm start` waits for that."""
    one = processes.Seen(1, 7, 1, True)
    later = processes.Below({}, {5: one, 6: one, 8: one._replace(group=8)}, set(), True)
    looks = iter([processes.Below({5: one}, {}, {7}, True), later, later])
    signals = []
    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_below", lambda spare: next(looks))
    monkeypatch.setattr(processes, "started_at", {5: 1}.get)
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    assert processes.end_all(()) == 1
    assert set(signals[:2]) == {(5, signal.SIGSTOP), (-7, signal.SIGSTOP)}
    assert set(signals[2:]) == {(5, signal.SIGCONT), (-7, signal.SIGCONT)}


@pytest.mark.parametrize(
    "now, goes_on",
    [
        (9, set()),  # both numbers are another's, who may have been stopped before
        (1, {5, -5}),
        (None, {5, -5}),  # it ended, and others of its group may not have
        (OSError(24, "Too many open files"), {5, -5}),
    ],
    ids=["another's", "the same", "it ended", "cannot be read"],
)
def test_a_number_that_was_given_again(monkeypatch, now, goes_on):
    """One that we stopped ended, and somebody else has its number: not ours to wake.
    When that is not known, nobody stays stopped."""
    first = processes.Below({5: processes.Seen(1, 5, 1, True)}, {}, {5}, True)
    looks = iter([first, processes.Below({}, {}, set(), True)])
    signals = []

    def began(pid):
        if isinstance(now, OSError):
            raise now
        return now

    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_below", lambda spare: next(looks))
    monkeypatch.setattr(processes, "started_at", began)
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    assert processes.end_all(()) == 1
    assert {pid for pid, number in signals if number == signal.SIGSTOP} == {5, -5}
    assert {pid for pid, number in signals if number == signal.SIGCONT} == goes_on
    assert len(signals) == 2 + len(goes_on)


def test_a_group_whose_first_one_is_not_ours(monkeypatch):
    """It has left the group, whose number is its own still, and is of another unit."""
    one = {6: processes.Seen(1, 5, 2, True)}
    first = processes.Below(one, {5: processes.Seen(1, 7, 1, True)}, {5}, True)
    looks = iter([first, processes.Below({}, {}, set(), True)])
    signals = []
    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_below", lambda spare: next(looks))
    monkeypatch.setattr(processes, "started_at", {5: 1, 6: 2}.get)
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    processes.end_all(())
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

    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_numbers", numbers)
    monkeypatch.setattr(processes, "_fields", reads)
    stops, signals = processes._signal, []

    def signal_and_wait(pid, number):
        signals.append((pid, number))
        stops(pid, number)
        if number == signal.SIGSTOP:
            wait_for(lambda: fields(abs(pid))[0] == b"T")

    monkeypatch.setattr(processes, "_signal", signal_and_wait)
    try:
        assert processes.end_all(()) > 0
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
        processes._catch(())
        assert processes.end_all(()) == 1 and is_alive(child.pid)
        stand_in(patch, {child.pid: ProcessLookupError(3, "No such process")})
        processes._catch(())
    assert child.wait(20) == -signal.SIGKILL or child.returncode == 0


def test_a_group_is_signalled_when_all_of_it_is_ours(monkeypatch):
    """`table`: each process, its parent, its group."""
    me = os.getpid()
    table = {
        1: (0, 1),
        me: (1, 50),
        51: (me, 50),  # in our own group still
        52: (51, 52),
        53: (52, 52),
        60: (me, 60),  # spare, and what is under it
        61: (60, 61),
        70: (me, 70),  # in the group of somebody else
        71: (1, 70),
        80: (me, -1),  # about to be nothing
        81: (me, 0),
    }
    seen = {pid: processes.Seen(*two, 1, True) for pid, two in table.items()}
    monkeypatch.setattr(processes, "_table", lambda: (seen, True, True))
    stand_in(monkeypatch, {})
    below = processes._below({60})
    assert below.ours.keys() == {51, 52, 53, 70, 80, 81} and not below.others
    assert below.groups == {52} and below.whole


def test_a_program_that_starts_others_without_end(monkeypatch):
    """The looks have a limit; what was found by then is killed all the same."""
    looks, signals = [], []

    def below(spare):
        looks.append(100 + len(looks))
        ours = dict.fromkeys(looks, processes.Seen(1, 1, 1, True))
        return processes.Below(ours, {}, {looks[0]}, True)

    monkeypatch.setattr(processes, "_below", below)
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    assert processes.end_all(()) == 1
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
    """Nobody ever finds it alive: each look comes too late."""
    kernel.keep_descendants()
    proof = tmp_path / "beats"
    beat = f"open({str(proof)!r}, 'a').write('x')"
    child = subprocess.Popen([sys.executable, "-c", CHAIN % f"{more}; {beat}"])
    child.returncode = 0
    wait_for(lambda: proof.exists() and proof.stat().st_size > 20)
    wait_for(lambda: processes.end_all(()) == 0)
    size = proof.stat().st_size
    time.sleep(0.2)
    assert proof.stat().st_size == size


def test_our_own_children_are_caught_at_once(monkeypatch):
    """Without the look at every process, which comes too late for the one above."""
    child = subprocess.Popen(["sleep", "60"])
    spare = subprocess.Popen(["sleep", "60"])
    child.returncode = 0
    signals, real = [], processes._signal
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    processes._catch({spare.pid})  # one that the kernel holds is not waited for
    assert signals == [(child.pid, signal.SIGKILL)] * processes.CATCH_ROUNDS
    monkeypatch.setattr(processes, "_signal", real)
    wait_for(lambda: processes.end_all({spare.pid}) == 0)
    assert not is_alive(child.pid) and is_alive(spare.pid)
    spare.kill()
    spare.wait()


def test_a_kernel_that_does_not_list_the_children(monkeypatch):
    child = subprocess.Popen(["sleep", "60"])
    child.returncode = 0
    with monkeypatch.context() as here:
        here.setattr(processes.os, "getpid", lambda: 2**22 + 1)
        processes._catch(())
    assert is_alive(child.pid)
    wait_for(lambda: processes.end_all(()) == 0)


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
    wait_for(lambda: processes.end_all(()) == 0)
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

    spare = processes.children()
    assert processes.end_all(spare) == 0
    monkeypatch.setattr(processes, "_fields", fails)
    assert processes.end_all(spare) == 1 and processes.children() == spare
    monkeypatch.setattr(os, "listdir", lambda path: fails("1"))
    assert processes._table() == ({}, False, False)


def test_no_group_is_signalled_while_one_cannot_be_read(monkeypatch):
    """It can be in any of them, and in another unit: with its group it would end too.
    One whose parent is not there is read, and its group is known."""
    me = os.getpid()
    # Each process, its parent, its group. 52 is in a unit of its own.
    table = {me: (0, 1), 51: (me, 90), 52: (51, 90), 60: (me, 91), 61: (60, 91)}
    signals, cannot = [], set()

    def fields(pid):
        if pid in cannot:
            raise OSError(24, "Too many open files")
        if pid not in table:
            raise FileNotFoundError(2, "No such file or directory")
        parent, group = table[pid]
        return f"S {parent} {group}{' 0' * 14} 1 0 5".encode().split()

    monkeypatch.setattr(processes, "_numbers", lambda: set(table))
    monkeypatch.setattr(processes, "_fields", fields)
    monkeypatch.setattr(processes, "_catch", lambda spare: None)
    monkeypatch.setattr(processes, "_take_away", lambda pids: None)
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    stand_in(monkeypatch, {52: False})

    def killed():
        signals.clear()
        assert processes.end_all(()) > 0
        stopped = {pid for pid, number in signals if number == signal.SIGSTOP}
        killed = {pid for pid, number in signals if number == signal.SIGKILL}
        assert stopped == killed and len(signals) == 2 * len(killed)
        return killed

    cannot.add(52)
    assert killed() == {51, 60, 61}
    assert not processes._below(()).whole
    cannot.clear()
    assert killed() == {51, 60, 61, -91}
    table[70] = (999, 70)
    assert not processes._below(()).whole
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
    held = os.open(fake.path("run/sessions"), os.O_RDONLY)
    wayback.fcntl.flock(held, wayback.fcntl.LOCK_EX)
    leaves = threading.Thread(target=back.leave)
    leaves.start()
    time.sleep(0.1)
    assert leaves.is_alive() and wayback._answers(held, f"{SESSION}.sock")
    wayback.fcntl.flock(held, wayback.fcntl.LOCK_UN)
    leaves.join(20)
    assert os.listdir(held) == []
    os.close(held)


def test_a_way_back_that_cannot_be_made(fake, monkeypatch):
    monkeypatch.setattr(wayback, "WAIT_EACH", 0.0)
    os.mkdir(fake.path("run/sessions"), 0o750)
    held = os.open(fake.path("run/sessions"), os.O_RDONLY)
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
    os.rmdir(fake.path("run"))
    with pytest.raises(Unusable, match="run is not there"):
        wayback.is_open(fake.machine, SESSION)


def test_a_way_back_whose_directory_is_gone_at_the_end(fake):
    back = wayback.WayBack(fake.machine, SESSION)
    os.unlink(fake.path(f"run/sessions/{SESSION}.sock"))
    os.rmdir(fake.path("run/sessions"))
    os.rmdir(fake.path("run"))
    back.leave()
    assert back.fileno() == -1


def test_a_way_back_when_the_account_is_gone_at_the_end(fake):
    back = wayback.WayBack(fake.machine, SESSION)
    del fake.accounts["fivenines"]
    back.leave()
    assert back.fileno() == -1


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
