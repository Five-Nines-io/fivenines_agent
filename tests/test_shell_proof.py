"""What a machine is asked on a system that is not one of the first. The unit is played
by a thread: the program of a session for each connection, then the cleaner that its end
asks for. The real ones are in ci/remote_shell_real.py."""

import errno
import json
import os
import pathlib
import signal
import socket
import struct
import sys
import threading
import time

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

import pwd

from fivenines_agent.shell import (
    cleaner,
    local,
    opening,
    processes,
    program,
    proof,
    root,
    systems,
)
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.forms import write_key_line
from fivenines_agent.shell.places import Places
from fivenines_agent.shell.settings import UNITS
from tests import remote_shell_reference as reference
from tests import test_shell_people
from tests.shell_machine import FakeMachine, connected, start
from tests.shell_root import content, ctrl_c, types

ROCKY = 'ID="rocky"\nVERSION_ID="9.7"\n'
HERE = "0-77-0"
GROUP = rf"system.slice/system-fivenines\x2dshell.slice/fivenines-shell@{HERE}.service"
PIDS = f"{GROUP}/pids.max"
HELLO = b"\x01"
systemd = test_shell_people.systemd  # the fixture


class Units:
    """What systemd does with the socket."""

    def __init__(self, fake):
        self.fake, self.many, self.lines = fake, 0, []
        self.instance, self.cleans, self.serves = HERE, True, True
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(fake.path("run/shell.sock"))
        self.listener.listen(8)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while True:
            try:
                connection = self.listener.accept()[0]
            except OSError:
                return
            self.many += 1
            machine, say = self.fake.machine, self.lines.append
            if self.serves:
                one = program.Program(connection, machine, say, instance=self.instance)
                one.run()
            else:
                connection.close()
            if self.cleans:
                assert cleaner.reap(machine, say, self.instance) == 0

    def stop(self):
        self.listener.shutdown(socket.SHUT_RDWR)
        self.listener.close()
        self.thread.join(20)
        assert not self.thread.is_alive()


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """Rocky Linux 9 before we played on it. Its kernel refuses a birth where
    `pids.max` is 0."""
    monkeypatch.setattr(systems, "PLAYED", ())
    fake = FakeMachine(tmp_path)
    fake.write("etc/os-release", ROCKY)
    fake.accounts["fivenines"] = os.getuid() + 1  # we are root, and not the agent
    user = fake.machine.user

    def in_our_group(name):  # nobody but root can give a directory to another one
        one = user(name)
        return pwd.struct_passwd((*one[:3], os.getgid(), *one[4:]))

    object.__setattr__(fake.machine, "user", in_our_group)
    os.makedirs(fake.path(f"sys/{GROUP}"))
    fake.write(f"sys/{PIDS}", "max\n")
    fork = os.fork

    def forks():
        limits = [
            pathlib.Path(fake.path(tree + PIDS)) for tree in ("sys/", "sys/pids/")
        ]
        if any(one.exists() and one.read_text() == "0" for one in limits):
            raise BlockingIOError
        return fork()

    monkeypatch.setattr(proof, "own_group", lambda: f"/{GROUP}")
    monkeypatch.setattr(os, "fork", forks)
    real, main = signal.signal, threading.main_thread()

    def takes(*given):  # a thread cannot, and the cleaner is one here
        return real(*given) if threading.current_thread() is main else None

    monkeypatch.setattr(signal, "signal", takes)
    monkeypatch.setattr(os, "chdir", lambda to: None)  # the cleaner goes to /
    return fake


@pytest.fixture
def running(fake):
    units = Units(fake)
    yield units
    units.stop()


def agrees(fake, text="rocky 9\n"):
    fake.write("etc/shell/system", text)


# --- the proof ----------------------------------------------------------------------


def test_a_machine_that_can(fake, running):
    assert not proof.is_proved(fake.machine)
    assert proof.prove(fake.machine) == ""
    assert proof.is_proved(fake.machine)
    assert content(fake, f"sys/{PIDS}") == "max"  # as it was
    assert os.listdir(fake.path("run/proofs")) == [] and running.lines == []


def test_it_is_proved_once_until_something_changes(fake, running):
    agrees(fake)
    os.mkdir(fake.path("etc/units"))
    assert proof.why_closed(fake.machine) == proof.why_closed(fake.machine) == ""
    assert running.many == 1

    def selinux(*said):
        fake.write("sys/status", struct.pack("=5I", 1, 0, *said, 0))

    for changes in (
        lambda: selinux(1, 2),
        lambda: selinux(1, 3),  # another policy
        lambda: selinux(0, 3),
        lambda: os.symlink("another/release", fake.path("opt")),
        lambda: replaces(fake, "sys/init", "systemd"),  # an update, no boot
        lambda: fake.write(f"etc/units/{UNITS[1]}", "another one"),
        lambda: os.mkdir(fake.path(f"etc/units/{UNITS[2]}.d")),
        lambda: fake.write(f"etc/units/{UNITS[2]}.d/a.conf", "[Service]"),
        lambda: fake.write(f"etc/units/{UNITS[2]}.d/a.conf", "in place"),
    ):
        changes()
        many = running.many
        assert not proof.is_proved(fake.machine)
        assert proof.why_closed(fake.machine) == proof.why_closed(fake.machine) == ""
        assert running.many == many + 1
    fake.write("sys/status", b"short")
    with pytest.raises(Unusable, match="which policy"):
        proof.is_proved(fake.machine)
    os.unlink(fake.path("sys/init"))
    fake.write("sys/status", struct.pack("=5I", 1, 0, 1, 2, 0))
    with pytest.raises(Unusable, match="which systemd runs"):
        proof.is_proved(fake.machine)


def replaces(fake, name, text):
    fake.write(f"{name}.new", text)
    os.rename(fake.path(f"{name}.new"), fake.path(name))


def test_all_come_at_once(fake, running):
    """After a boot: one asks, and its answer is everybody's."""
    agrees(fake)
    said, all_there = [], threading.Barrier(12)

    def asks():
        all_there.wait(10)
        try:
            said.append(proof.why_closed(fake.machine))
        except Unusable as error:
            said.append(str(error))

    those = [threading.Thread(target=asks) for _ in range(12)]
    for one in those:
        one.start()
    for one in those:
        one.join(20)
    assert said == [""] * 12 and running.many == 1


def test_another_one_asks_for_too_long(fake, running):
    with proof._alone(fake.machine, 0.0):
        with pytest.raises(Unusable, match="has not answered yet"):
            proof.prove(fake.machine, 0.1)
    assert proof.prove(fake.machine) == ""


def too_late(fake, limit):
    """What is said then, which is no word about the machine."""
    with pytest.raises(Unusable) as error:
        proof.prove(fake.machine, limit)
    return str(error.value)


def test_a_cleaner_that_does_not_come(fake, running):
    """The end of the unit asks for it, and it never starts."""
    running.cleans = False
    assert too_late(fake, 1.0) == proof.NO_CLEANER
    assert not proof.is_proved(fake.machine)
    assert os.listdir(fake.path("run/proofs")) == []


def test_the_cleaner_of_another_session_proves_nothing(fake, running):
    running.cleans = False
    done = []
    asks = threading.Thread(
        target=lambda: done.append(too_late(fake, 1.0)), daemon=True
    )
    asks.start()
    for name in ("0-78-0", "", "../0-77-0", "a" * 200):
        assert cleaner.reap(fake.machine, print, name) == 0
    asks.join(20)
    assert done == [proof.NO_CLEANER]


def test_a_cleaner_that_cannot_work_proves_nothing(fake, running):
    running.cleans = False
    os.makedirs(fake.path("run/places/work"), 0o700)
    done = []
    asks = threading.Thread(
        target=lambda: done.append(too_late(fake, 1.0)), daemon=True
    )
    asks.start()
    while asks.is_alive():
        if os.path.exists(fake.path(f"run/proofs/{HERE}")):
            assert cleaner.reap(fake.machine, print, HERE) == 2
        asks.join(0.05)
    assert done == [proof.NO_CLEANER]


def test_a_cleaner_that_waits_for_another_one_has_come(fake, running):
    """It is at work for what another session left, for as long as that lasts."""
    machine = fake.machine
    at_work = Places(machine.run, machine.top, machine.root).turn()
    try:
        assert proof.prove(machine) == ""
    finally:
        os.close(at_work)


def test_a_program_that_does_not_answer(fake, running):
    running.serves = False
    assert "does not start" in proof.prove(fake.machine)


def test_one_that_answers_too_late(fake):
    with socket.socket(socket.AF_UNIX) as silent:
        silent.bind(fake.path("run/shell.sock"))
        silent.listen(1)
        assert too_late(fake, 0.1) == proof.NO_ANSWER


def test_nothing_listens(fake):
    with pytest.raises(Unusable, match="does not listen"):
        proof.prove(fake.machine)


def test_a_unit_that_does_not_say_its_name(fake, running):
    running.instance = ""
    assert "does not know its name" in proof.prove(fake.machine)


def old_groups(fake):
    """The machine has version 1: the limit is in a tree of its own."""
    os.unlink(fake.path("sys/cgroup"))
    os.makedirs(fake.path(f"sys/pids/{GROUP}"))
    fake.write(f"sys/pids/{PIDS}", "max\n")


def test_one_of_the_first_with_the_old_groups_is_asked(fake, running):
    """As Ubuntu 22.04 started with cgroup version 1. Root is asked first."""
    fake.write("etc/os-release", 'ID=debian\nVERSION_ID="12"\n')
    assert proof.why_closed(fake.machine) == "" and running.many == 0
    old_groups(fake)
    with pytest.raises(Unusable, match="did not say yes"):
        proof.why_closed(fake.machine)
    agrees(fake, "debian 12\n")
    assert proof.why_closed(fake.machine) == "" and running.many == 1
    assert content(fake, f"sys/pids/{PIDS}") == "max"


def test_one_that_comes_with_the_old_groups(fake, running, systemd, shell):
    """`on` and what tells the agent take it as they take the others."""
    fake.write("etc/os-release", 'ID="rocky"\nVERSION_ID="8.10"\n')
    old_groups(fake)
    status, said = shell("on")
    assert status == 0 and "passed every check" not in said and running.many == 1
    assert "State:    on" in shell("list")[1]
    assert content(fake, f"sys/pids/{PIDS}") == "max"


# --- each question ------------------------------------------------------------------


def test_the_group_of_this_program(monkeypatch, tmp_path):
    """In the tree that has the limit, and nowhere when that one does not say."""
    rows = tmp_path / "cgroup"
    monkeypatch.setattr(
        processes, "open", lambda path, how: rows.open(how), raising=False
    )
    monkeypatch.setattr(processes, "ONE_TREE", str(tmp_path / "one"))
    (tmp_path / "one").touch()
    rows.write_text(f"9:name=systemd:/\n4:pids:/x\n0::/{GROUP}\n")
    assert processes.own_group() == f"/{GROUP}"
    (tmp_path / "one").unlink()
    for text, group in (
        (f"4:pids:/{GROUP}\n1:name=systemd:/y\n0::/z\n", f"/{GROUP}"),
        (f"9:memory:/x\n1:name=systemd:/{GROUP}\n0::/{GROUP}\n", "/"),
    ):
        rows.write_text(text)
        assert processes.own_group() == group


def test_nobody_is_left_of_a_program_that_is_killed(monkeypatch):
    """It is killed after it made the one that it holds, and before it ends it."""
    monkeypatch.setattr(proof, "HELD_LIMIT", -2.0)  # the child has a second then
    says, told = os.pipe()

    def is_killed(child, *_):
        os.write(told, str(child).encode("ascii"))
        os.kill(os.getpid(), signal.SIGKILL)

    monkeypatch.setattr(proof, "signal_one", is_killed)
    if (program := os.fork()) == 0:
        signal.signal(signal.SIGALRM, signal.SIG_IGN)
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
        proof._why_no_signal()
        os._exit(1)
    assert os.waitpid(program, 0)[1] == signal.SIGKILL
    child = int(os.read(says, 20))
    os.close(says)
    os.close(told)
    until = time.monotonic() + 10
    while (began := processes.started_at(child)) and time.monotonic() < until:
        time.sleep(0.05)
    if began:
        os.kill(child, signal.SIGKILL)
    assert began is None


def test_births_that_go_on(fake, running, monkeypatch):
    """A kernel that has the file, and starts a program all the same."""
    monkeypatch.setattr(proof.births, "NONE", "7")
    assert "from starting others" in proof.prove(fake.machine)
    assert content(fake, f"sys/{PIDS}") == "max"


def test_where_this_program_is():
    """Asked of the real kernel, whichever version it has."""
    mine = processes.own_group()
    assert mine.startswith("/")
    if os.path.exists(processes.ONE_TREE):
        assert mine == os.fsdecode(processes._place_of(os.getpid()))


@pytest.mark.parametrize(
    "group",
    [
        "/",
        "/system.slice",  # version 1, and systemd counts nobody's programs
        f"/{GROUP}/below",
        f"/mine.slice/fivenines-shell@{HERE}.service",
        "/" + GROUP.replace("shell@", "shell-reap@"),
    ],
)
def test_a_unit_without_a_group_of_its_own(fake, running, monkeypatch, group):
    """A limit there would be one for others, and the cleaner would never find it."""
    os.makedirs(fake.path("sys" + group), exist_ok=True)
    fake.write(f"sys{group}/pids.max", "max\n")
    monkeypatch.setattr(proof, "own_group", lambda: group)
    written = []
    monkeypatch.setattr(proof.births, "limit", lambda *given: written.append(given))
    why = proof.prove(fake.machine)
    assert f"counts the programs of a session in {group}, and not in" in why
    assert written == []


def test_a_group_with_a_longer_name_than_the_unit_was_told(fake, running, monkeypatch):
    """Ubuntu 20.04 and Rocky Linux 8: the program is told 2, and is in 2-4179-0."""
    longer = GROUP.replace(HERE, f"{HERE}-4179-0")
    os.rename(fake.path(f"sys/{GROUP}"), fake.path(f"sys/{longer}"))
    monkeypatch.setattr(proof, "own_group", lambda: f"/{longer}")
    written, limit = [], proof.births.limit

    def writes(path, *value):
        if value:
            written.append((path, *value))
        return limit(path, *value)

    monkeypatch.setattr(proof.births, "limit", writes)
    monkeypatch.setattr(proof, "_why_births", lambda: "")
    assert proof.prove(fake.machine) == ""
    its = fake.path(f"sys/{longer}/pids.max")
    assert written == [(its, "0"), (its, "max")]


def test_no_limit_of_processes(fake, running):
    os.unlink(fake.path(f"sys/{PIDS}"))
    assert "has no limit of processes" in proof.prove(fake.machine)


def test_packages_that_we_cannot_see(fake):
    assert proof.why_not(fake.machine) == ""
    fake.write("etc/other-packages", "")
    assert "are not installed by dpkg or rpm" in proof.why_not(fake.machine)
    agrees(fake)  # and nothing opens, with no unit started for it
    assert "are not installed by dpkg or rpm" in proof.why_closed(fake.machine)
    os.unlink(fake.path("etc/other-packages"))
    object.__setattr__(fake.machine, "package_locks", (fake.path("none/lock"),))
    assert "are not installed by dpkg or rpm" in proof.why_not(fake.machine)


def test_a_program_that_cannot_be_held(fake, monkeypatch):
    def refuses(pid, number, is_one):
        assert is_one(pid)
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(proof, "signal_one", refuses)
    assert "without a mistake: [Errno 1]" in proof.why_not(fake.machine)
    monkeypatch.setattr(proof, "signal_one", lambda *_: True)
    monkeypatch.setattr(proof, "HELD_LIMIT", 0.05)
    assert "it did not end" in proof.why_not(fake.machine)


def test_a_child_that_is_told_to_wait_ends(monkeypatch):
    """What the child runs, on this side."""
    ends = []

    def leaves(status):
        ends.append(status)
        raise SystemExit

    monkeypatch.setattr(os, "fork", lambda: 0)
    monkeypatch.setattr(os, "_exit", leaves)
    monkeypatch.setattr(signal, "pause", lambda: None)
    monkeypatch.setattr(signal, "alarm", lambda seconds: None)
    for child in (proof._why_no_signal, proof._why_births):
        with pytest.raises(SystemExit):
            child()
    assert ends == [1, 0]


# --- who asks -----------------------------------------------------------------------


def hello(fake):
    lines = []
    one = opening.Opening(fake.machine, lines.append, 0.0)
    one.receive(0.0, start())
    one.receive(0.0, connected())
    return one.to_agent[1], lines


def report(fake):
    one = opening.Opening(fake.machine, lambda text: None, 0.0)
    one.receive(0.0, bytes([local.STATUS]))
    said = json.loads(one.to_agent[0][1:])
    return said["state"], said["reason"]


def test_no_session_without_the_yes_of_root(fake, running):
    for text in ("", "rocky 10\n", "rocky 9.7\n"):
        agrees(fake, text)
        message, lines = hello(fake)
        assert message == b"\x03error" and "did not say yes" in lines[0]
        assert report(fake) == ("off", "not_listening")
    assert running.many == 0  # the machine is not tried for that


def test_a_session_on_a_machine_that_can(fake, running, monkeypatch):
    monkeypatch.setattr("fivenines_agent.shell.report.gives_a_number", lambda: True)
    agrees(fake)
    assert hello(fake)[0][:1] == HELLO
    assert report(fake) == ("ready", None) and running.many == 1


def test_no_session_on_one_that_cannot(fake, running, monkeypatch):
    monkeypatch.setattr("fivenines_agent.shell.report.gives_a_number", lambda: True)
    monkeypatch.setattr(proof, "LIMIT", 1.0)
    monkeypatch.setattr(proof.prove, "__defaults__", (1.0,))
    agrees(fake)
    running.cleans = False
    message, lines = hello(fake)
    assert message == b"\x03error"
    assert f"{proof.NO_CLEANER}. The next opening asks again" in lines[0]
    # It was too slow now, or cannot: the app is not told that it never will.
    assert report(fake) == ("off", "not_listening")
    fake.write("etc/other-packages", "")
    assert report(fake) == ("unsupported", "system")
    message, lines = hello(fake)
    assert message == b"\x03error" and "cannot have the shell: " in lines[0]
    assert "asks again" not in lines[0]
    os.unlink(fake.path("etc/other-packages"))
    running.cleans = True
    assert report(fake) == ("ready", None)


def test_the_first_systems_are_asked_nothing_more(fake, monkeypatch):
    """A session that passed there passes: no unit answers here, nor any question."""
    monkeypatch.setattr("fivenines_agent.shell.report.gives_a_number", lambda: True)
    fake.write("etc/other-packages", "")
    monkeypatch.setattr(proof, "why_not", None)
    fake.write("etc/os-release", 'ID=debian\nVERSION_ID="12"\n')
    assert hello(fake)[0][:1] == HELLO and report(fake) == ("ready", None)


# --- what root types ----------------------------------------------------------------


@pytest.fixture
def shell(fake, systemd, capsys, monkeypatch):
    before = signal.getsignal(signal.SIGHUP)
    yield types(fake, capsys, monkeypatch)
    signal.signal(signal.SIGHUP, before)


def units_of(fake):
    return sorted(os.listdir(fake.path("etc/units")))


def test_on_asks_root_when_the_machine_can(fake, running, systemd, shell):
    status, said = shell("on", answers=["y"])
    assert status == 0 and "The shell is on." in said
    assert "This system, rocky 9.7, passed every check." in said
    assert "Debian 12, Debian 13, Ubuntu 22.04" in said
    assert content(fake, "etc/shell/system") == "rocky 9\n"
    assert systemd.listens and running.many == 1
    status, said = shell("on")  # root is asked once, the machine each time
    assert status == 0 and "passed every check" not in said and running.many == 2


def test_a_system_that_we_play_since(fake, running, systemd, shell, monkeypatch):
    """The machine is asked there, and root is not."""
    row = ("rocky", "9", None, "Rocky Linux 9")
    monkeypatch.setattr(systems, "PLAYED", (row,))
    status, said = shell("on")
    assert status == 0 and "passed every check" not in said and running.many == 1
    assert not os.path.exists(fake.path("etc/shell/system"))


def test_a_yes_on_the_command_line(fake, running, systemd, shell):
    """What an installation writes in its log is the same."""
    status, said = shell("on", "--yes")
    assert status == 0 and "Systems we run it" in said
    assert "Proxmox VE 9, Rocky Linux 8 and Ubuntu 20.04." in " ".join(said.split())
    assert content(fake, "etc/shell/system") == "rocky 9\n"


def gone():
    raise OSError(errno.EIO, "Input/output error")


@pytest.mark.parametrize("answer", ["n", ctrl_c, gone])
def test_a_no_leaves_nothing_behind(fake, running, systemd, shell, answer):
    status, said = shell("on", answers=[answer])
    assert status == 1 and "nothing was changed" in said
    assert not systemd.listens and units_of(fake) == []
    assert not os.path.exists(fake.path("etc/shell/system"))
    assert systemd.said[-1] == "daemon-reload"


@pytest.mark.parametrize("number", [signal.SIGHUP, signal.SIGTERM, signal.SIGQUIT])
@pytest.mark.parametrize("when", ["question", "try", "after a no"])
def test_a_terminal_that_closes(
    fake, running, systemd, shell, monkeypatch, number, when
):
    """An ssh that is cut while root reads the question, or before it."""
    before = [signal.getsignal(one) for one in (signal.SIGINT, number)]
    forget, seen = root.units.forget, []

    def closes(*_):
        os.kill(os.getpid(), number)
        return "y"  # it does not come to this

    def forgets(*given):
        os.kill(os.getpid(), number)  # once more, and it is not stopped
        forget(*given)
        seen.append(number)

    monkeypatch.setattr(root.units, "forget", forgets)
    if when == "try":
        monkeypatch.setattr(proof, "prove", closes)
    answer = "n" if when == "after a no" else closes
    status, said = shell("on", answers=[answer])
    assert status == 1 and seen == [number], said
    assert not systemd.listens and units_of(fake) == []
    assert not os.path.exists(fake.path("etc/shell/system"))
    assert [signal.getsignal(one) for one in (signal.SIGINT, number)] == before


@pytest.mark.parametrize("ends", ["a no", "a yes", "a terminal that is gone"])
def test_a_signal_at_any_instant(monkeypatch, ends):
    """What was opened is taken away, once and whole, wherever it comes: a terminal that
    goes away is an error, then a SIGHUP while that error is on its way."""
    names = {"_whole", "in_peace", "stop", "work", "undo"}
    numbers = (signal.SIGINT, signal.SIGQUIT, signal.SIGHUP, signal.SIGTERM)
    before = {one: signal.getsignal(one) for one in numbers}
    done: list[str] = []

    def work():
        done.append("open")
        if ends != "a yes":
            raise Unusable("no") if ends == "a no" else OSError(errno.EIO, "gone")
        done.append("kept")

    def undo():
        done.append("shut")
        done.append("whole")

    def apart():
        """A generator has its own error on its way: none of ours outlives it."""
        yield root._whole(work, undo)

    def once(instant):
        """Whether the work lasted until that instant."""
        left = [instant]

        def trace(frame, event, _):
            if frame.f_code.co_name not in names:
                return None
            frame.f_trace_opcodes = True
            if event == "opcode":
                left[0] -= 1
                if left[0] in (0, -3):  # and another one right after
                    os.kill(os.getpid(), numbers[(instant - left[0]) % 4])
            return trace

        done.clear()
        for one in numbers:
            signal.signal(one, lambda *_: None)
        measures = sys.gettrace()  # the coverage of all the tests
        sys.settrace(trace)
        try:
            next(apart())
            ended = True
        except (Unusable, OSError, KeyboardInterrupt):
            ended = False
        finally:
            sys.settrace(measures)
        if ended:
            assert done == ["open", "kept"], instant
        elif done:
            assert done[-2:] == ["shut", "whole"] and done.count("shut") == 1, instant
        return left[0] <= 0

    try:
        instants = 1
        while once(instants):
            instants += 1
    finally:
        for one, was in before.items():
            signal.signal(one, was)
    assert instants > 100 and sys.exc_info() == (None, None, None)


def test_nohup_is_left_as_it_is(fake, running, systemd, shell):
    signal.signal(signal.SIGHUP, signal.SIG_IGN)

    def closes():
        os.kill(os.getpid(), signal.SIGHUP)
        os.kill(os.getpid(), signal.SIGTSTP)  # nor does a Ctrl-Z stop it there
        return "y"

    assert shell("on", answers=[closes])[0] == 0 and systemd.listens


@pytest.mark.parametrize("second", ["", "a no", proof.NO_ANSWER])
def test_a_machine_that_is_slow_the_first_time(
    fake, running, systemd, shell, monkeypatch, second
):
    """It has to answer as fast as a session asks."""
    limits, real = [], proof.prove
    monkeypatch.setattr(proof, "LIMIT", 0.2)

    def proves(machine, limit):
        limits.append(limit)
        if len(limits) == 2 and second == proof.NO_ANSWER:
            raise proof.Late(second)
        if len(limits) == 2:
            return second
        time.sleep(0.3)
        return real(machine, limit)

    monkeypatch.setattr(proof, "prove", proves)
    status, said = shell("on", "--yes")
    assert limits == [root.TRY_LIMIT, 0.2] and status == bool(second)
    assert systemd.listens == (not second)
    assert second in said and "asks again" not in said
    told = f"{proof.NO_ANSWER} (a session has 0 seconds)" in said
    assert told == (second == proof.NO_ANSWER)


def test_a_machine_that_cannot_any_more(fake, running, systemd, shell, monkeypatch):
    """What it said before opens nothing."""
    assert shell("on", "--yes")[0] == 0 and proof.is_proved(fake.machine)
    monkeypatch.setattr(root, "TRY_LIMIT", 1.0)
    running.cleans = False
    status, said = shell("on")
    assert status == 1 and proof.NO_CLEANER in said
    assert systemd.listens and not proof.is_proved(fake.machine)


def test_a_no_where_it_listens_already(fake, running, systemd, shell):
    """A machine that was upgraded: `off` is what closes it."""
    assert shell("on", "--yes")[0] == 0
    there = units_of(fake)
    fake.write("etc/os-release", 'ID="rocky"\nVERSION_ID="10.1"\n')
    os.unlink(fake.path("run/proved"))
    assert shell("on", answers=["n"])[0] == 1
    assert systemd.listens and units_of(fake) == there
    assert content(fake, "etc/shell/system") == "rocky 9\n"


@pytest.mark.parametrize("command", ["on", "allow"])
@pytest.mark.parametrize("when", ["before", "start", "try", "question"])
@pytest.mark.parametrize("listened", [False, True])
def test_an_off_meanwhile_holds(
    fake, running, systemd, shell, monkeypatch, command, when, listened
):
    """Another terminal's: what the try opened does not outlive it."""
    line = write_key_line(reference.point(reference.STRANGER), "eve")
    given = {"on": ["on"], "allow": ["allow", line, "--no-sudo"]}[command]
    if listened:
        assert shell("on", "--yes")[0] == 0
        os.unlink(fake.path("etc/shell/system"))
    many = running.many

    def turned_off():
        fake.write("etc/shell/off", "")
        (systemd.here / "listens").unlink(missing_ok=True)

    def first(module, name):
        real = getattr(module, name)

        def does(*values):
            turned_off()
            return real(*values)

        monkeypatch.setattr(module, name, does)

    if when == "before":
        first(proof, "has_agreed")
    elif when == "start":  # the worst moment: the socket is opened after it
        first(root.units, "listen")
    elif when == "try":
        first(proof, "prove")

    def yes():
        if when == "question":
            turned_off()
        return "y"

    answers = [yes] if command == "on" else ["y", yes]
    status, said = shell(*given, answers=answers)
    assert status == 1 and "the shell was turned off meanwhile" in said, said
    assert not systemd.listens and os.path.exists(fake.path("etc/shell/off"))
    assert running.many == many + (when != "before")
    assert not os.path.exists(fake.path("etc/shell/system"))
    assert len(units_of(fake)) == listened * len(UNITS)


@pytest.mark.parametrize("fails", ["no answer", Unusable("does not listen")])
def test_an_off_that_makes_the_try_fail(
    fake, running, systemd, shell, monkeypatch, fails
):
    """The machine is not what is wrong, and root is not told so."""

    def proves(machine, limit):
        fake.write("etc/shell/off", "")
        if isinstance(fails, str):
            return fails
        raise fails

    monkeypatch.setattr(proof, "prove", proves)
    status, said = shell("on", "--yes")
    assert status == 1 and "the shell was turned off meanwhile" in said, said
    assert "cannot have" not in said and "does not listen" not in said
    assert not systemd.listens and units_of(fake) == []


def test_an_off_that_cancels_the_start(fake, running, systemd, shell, monkeypatch):
    """systemd then says that the job of `start` was canceled, and root knows why."""

    def listens(machine, release):
        fake.write("etc/shell/off", "")
        raise Unusable("Job for fivenines-shell.socket canceled.")

    monkeypatch.setattr(root.units, "listen", listens)
    status, said = shell("on", "--yes")
    assert status == 1 and "the shell was turned off meanwhile" in said, said
    assert "canceled" not in said and running.many == 0
    assert not systemd.listens and units_of(fake) == []


def test_nobody_can_answer(fake, running, systemd, shell):
    status, said = shell("on", "--name", "web-9")
    assert status == 1 and f"type `{root.LINK} on --name web-9` at a terminal" in said
    assert (
        running.many == 0 and units_of(fake) == [] and "enable" not in str(systemd.said)
    )
    line = write_key_line(reference.point(reference.STRANGER), "eve")
    status, said = shell("allow", line, "--no-sudo")
    assert status == 1 and f"type `{root.LINK} allow '{line}' --no-sudo` at" in said
    assert running.many == 0 and units_of(fake) == []
    os.unlink(fake.path("etc/shell/machine_key"))  # the other question of `on`
    status, said = shell("on")
    assert status == 1 and f"type `{root.LINK} on` at a terminal" in said


def test_an_account_that_changes_while_root_reads(
    fake, running, systemd, shell, monkeypatch
):
    """Nothing was done, as it says: what the try opened is closed."""
    line = write_key_line(reference.point(reference.STRANGER), "eve")

    def another():
        fake.accounts["shell-eve"] = 1777
        return "y"

    status, said = shell("allow", line, "--no-sudo", answers=["y", another])
    assert status == 1 and "nothing was done" in said, said
    assert not systemd.listens and units_of(fake) == []
    assert not os.path.exists(fake.path("etc/shell/system"))


def test_a_machine_that_cannot_asks_nothing(fake, running, systemd, shell, monkeypatch):
    monkeypatch.setattr(root, "TRY_LIMIT", 1.0)
    running.cleans = False
    status, said = shell("on", answers=[])
    assert status == 1 and proof.NO_CLEANER in said
    assert not systemd.listens and units_of(fake) == []


def test_allow_tries_the_machine_before_it_gives(fake, running, systemd, shell):
    line = write_key_line(reference.point(reference.STRANGER), "eve")
    given = content(fake, "etc/shell/authorized_keys")
    status, said = shell("allow", line, "--no-sudo", answers=["y", "n"])
    assert status == 1 and "passed every check" in said
    assert content(fake, "etc/shell/authorized_keys") == given
    assert "shell-eve" not in content(fake, "etc/shell/accounts")
    status, said = shell("allow", line, "--no-sudo", answers=["y", "y"])
    assert status == 0 and "eve can enter." in said, said
    assert content(fake, "etc/shell/system") == "rocky 9\n"


def test_allow_while_the_shell_is_off(fake, running, systemd, shell):
    """The socket stays closed, so `on` tries the machine, and asks."""
    fake.write("etc/shell/off", "")
    line = write_key_line(reference.point(reference.STRANGER), "eve")
    status, said = shell("allow", line, "--no-sudo", answers=["y"])
    assert status == 0 and "The shell is off" in said, said
    assert running.many == 0 and not systemd.listens
