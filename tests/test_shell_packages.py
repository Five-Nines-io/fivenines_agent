"""Who holds the package manager's lock, and what a killed session leaves."""

import os
import signal
import subprocess
import sys

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import opening, packages, processes, program, wayback
from fivenines_agent.shell.places import Places
from tests import remote_shell_reference as reference
from tests.shell_machine import WORKS, FakeMachine


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


def worker(path, mode="a", call="lockf"):
    argv = [sys.executable, "-c", WORKS, path, mode, call]
    child = subprocess.Popen(argv, stdout=subprocess.PIPE)
    assert child.stdout.readline().startswith(b"pid=")
    return child


@pytest.fixture
def lock(fake):
    path = fake.machine.package_locks[0]
    open(path, "w").close()
    return path


# --- who holds it ---------------------------------------------------------------------


def test_nobody(fake):
    assert packages.holder(fake.machine) is None  # no package manager that we know
    open(fake.machine.package_locks[0], "w").close()
    assert packages.holder(fake.machine) is None


@pytest.mark.parametrize("call", ["lockf", "flock"])
def test_a_child_that_holds_it(fake, lock, call):
    with worker(lock, call=call) as child:
        assert packages.holder(fake.machine) == (child.pid, lock)
        open(lock + ".go", "w").close()
    assert packages.holder(fake.machine) is None


def test_a_lock_of_one_that_can_only_read_it(fake, lock):
    with worker(lock, "r", "flock"):
        assert packages.holder(fake.machine) is None
        open(lock + ".go", "w").close()


def test_a_lock_of_another_file_with_the_same_number(fake, lock, tmp_path):
    with worker(str(tmp_path / "other")) as child:
        number = os.stat(lock).st_ino
        rows = [
            f"1: POSIX  ADVISORY  WRITE {pid} fe:01:{number} 0 EOF\n"
            for pid in (child.pid, 1, 2**22 + 1)
        ]
        rows.append(f"2: -> POSIX  ADVISORY  WRITE {child.pid} fe:01:{number} 0 EOF\n")
        fake.write("etc/locks", "".join(rows))
        object.__setattr__(fake.machine, "locks", fake.path("etc/locks"))
        assert packages.holder(fake.machine) is None
        open(str(tmp_path / "other.go"), "w").close()


def test_one_that_ends_while_it_is_looked_at(fake, lock, monkeypatch):
    with worker(lock) as child:

        def ended(path):
            raise FileNotFoundError(2, "No such file or directory", path)

        monkeypatch.setattr(packages.os, "listdir", ended)
        monkeypatch.setattr(packages, "below", lambda: {child.pid})
        assert packages.holder(fake.machine) is None
        monkeypatch.undo()
        monkeypatch.setattr(packages.os, "stat", lambda p, s=os.stat: _gone(p, s))
        assert packages.holder(fake.machine) is None
        monkeypatch.undo()
        open(lock + ".go", "w").close()


def _gone(path, stat):
    if path.startswith("/proc/"):
        raise FileNotFoundError(2, "No such file or directory", path)
    return stat(path)


# --- a session that was killed --------------------------------------------------------

# Never the number of these tests themselves: what has it is killed.
AUDIT = 4_000_000_001


def audits(monkeypatch, numbers):
    monkeypatch.setattr(processes, "audit_session", numbers.get)


def test_the_number_of_the_audit(tmp_path):
    before = processes.audit_session("self")
    assert before is None or 0 < before < processes.NO_AUDIT
    assert processes.audit_session(2**22 + 1) is None


def test_a_kernel_that_gives_no_number(monkeypatch, tmp_path):
    def opens(path):
        assert path == "/proc/1/sessionid"
        return open(tmp_path / "sessionid", encoding="ascii")

    (tmp_path / "sessionid").write_text("4294967295")
    monkeypatch.setattr(processes, "open", opens, raising=False)
    assert processes.audit_session(1) is None
    (tmp_path / "sessionid").write_text("12")
    assert processes.audit_session(1) == 12


def left(fake):
    """What a killed session leaves: its place, its way back, a program."""
    place = Places(fake.machine.run, fake.top, os.getuid()).take(3, 1, "A" * 43)
    place.add(user="shell-seb", audit=AUDIT)
    os.close(place._fd)
    wayback.WayBack(fake.machine, reference.SESSION)._listener.close()
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


def test_what_a_killed_session_left_is_ended(fake, monkeypatch):
    open_one = Places(fake.machine.run, fake.top, os.getuid()).take(3, 2, "B" * 43)
    open_one.add(audit=AUDIT + 1)
    child, lines = left(fake), []
    alive = wayback.WayBack(fake.machine, reference.SESSION[:-1] + "0")
    audits(monkeypatch, {child.pid: AUDIT, os.getpid(): AUDIT})
    before = os.getcwd()
    try:
        assert program.reap(fake.machine, lines.append) == 0
    finally:
        os.chdir(before)
    assert child.wait(20) == -signal.SIGKILL
    assert lines == ["a session was killed: 1 of its processes were left, and ended"]
    assert os.listdir(fake.path("run/sessions")) == [alive._name]
    assert os.stat(fake.path("run/places/1")).st_size > 0  # it is still open
    assert os.stat(fake.path("run/places/2")).st_size == 0
    alive.leave()


def test_the_next_session_ends_it_too(fake, monkeypatch):
    """`reap` did not come yet: the place must not be taken over in silence."""
    child, ended = left(fake), []
    monkeypatch.setattr(opening, "end_audit_session", lambda n: ended.append(n) or 1)
    every = opening.places_of(fake.machine, print)
    assert every.take(1, 2, "B" * 43) and every.take(1, 3, "C" * 43) is None
    with open(fake.path("run/places/1")) as f:
        assert ended == [AUDIT] and f.read() == f"pid 2\nkey {'B' * 43}\n"
    child.kill()
    child.wait()


def test_one_that_the_kernel_holds_does_not_stop_us(monkeypatch):
    signals = []
    audits(monkeypatch, {5: AUDIT})
    monkeypatch.setattr(processes, "_table", lambda: {5: (1, 5), 6: (1, 6)})
    monkeypatch.setattr(processes, "_signal", lambda *a: signals.append(a))
    assert processes.end_audit_session(AUDIT, 0.05) == 1
    assert {pid for pid, _ in signals} == {5}
    table = {5: (1, 5)}
    monkeypatch.setattr(processes, "_table", lambda: table)
    monkeypatch.setattr(processes, "_signal", lambda *_: table.clear())
    assert processes.end_audit_session(AUDIT, 20.0) == 1  # it ended: no more waiting


def test_the_dead_when_there_is_no_child(monkeypatch):
    def none(*_):
        raise ChildProcessError

    monkeypatch.setattr(os, "waitid", none)
    assert processes.take_away_others(()) is False


def test_reap_only_as_root_and_with_its_directory(fake):
    lines, before = [], os.getcwd()
    other = type(fake.machine)(root=os.getuid() + 1)
    assert program.reap(other, lines.append) == 1
    os.rmdir(fake.path("run"))
    try:
        assert program.reap(fake.machine, lines.append) == 1
    finally:
        os.chdir(before)
    assert "started by" in lines[0] and "run is not there" in lines[1]
