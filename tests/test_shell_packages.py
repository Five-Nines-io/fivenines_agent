"""Who holds the package manager's lock, and what a killed session leaves."""

import contextlib
import errno
import os
import re
import signal
import subprocess
import sys
import threading
import time

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import (
    kernel,
    opening,
    packages,
    processes,
    program,
    wayback,
)
from fivenines_agent.shell.places import Places
from tests import remote_shell_reference as reference
from tests.shell_agent import wait_for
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
    assert packages.holders(fake.machine) == {}  # no package manager that we know
    open(fake.machine.package_locks[0], "w").close()
    assert packages.holders(fake.machine) == {}


@pytest.mark.parametrize("call", ["lockf", "flock"])
def test_a_child_that_holds_it(fake, lock, call):
    with worker(lock, call=call) as child:
        assert packages.holders(fake.machine) == {child.pid: lock}
        open(lock + ".go", "w").close()
    assert packages.holders(fake.machine) == {}


@pytest.mark.parametrize("sure", [False, True])
def test_two_that_hold_two_locks(fake, lock, sure):
    other = lock + "-2"
    open(other, "w").close()
    object.__setattr__(fake.machine, "package_locks", (lock, other))
    with worker(lock) as one, worker(other) as two:
        both = {one.pid: lock, two.pid: other}
        assert packages.holders(fake.machine, sure) == both
        for path in both.values():
            open(path + ".go", "w").close()


def test_a_lock_of_one_that_can_only_read_it(fake, lock):
    with worker(lock, "r", "flock"):
        assert packages.holders(fake.machine) == {}
        open(lock + ".go", "w").close()


@pytest.mark.parametrize("call", ["lockf", "flock"])
def test_one_that_is_missing_from_the_table(fake, lock, tmp_path, call):
    """The kernel gives it a page at a time, while other locks come and go."""
    fake.write("etc/locks", "")
    object.__setattr__(fake.machine, "locks", fake.path("etc/locks"))
    readers = [worker(lock, "r", "flock"), worker(lock + ".other")]
    if call == "flock":
        open(lock + ".go", "w").close()
        readers[0].wait(20)
        os.unlink(lock + ".go")
    with worker(lock, call=call) as child:
        assert packages.holders(fake.machine) == {}
        assert packages.holders(fake.machine, sure=True) == {child.pid: lock}
        for path in (lock, lock + ".other"):
            open(path + ".go", "w").close()
    for one in readers:  # only root can look at one that is about to end
        one.wait(20)
    with open(lock, "a") as f:  # it writes to it, and has no lock
        readers.append(subprocess.Popen(["sleep", "0.5"], stdout=f))
    assert packages.holders(fake.machine, sure=True) == {}
    for one in readers:
        one.communicate()


def test_the_table_is_read_again(fake, lock, monkeypatch):
    """A kernel before 4.1 does not say it with the files of a process."""
    tables = iter(["/dev/null", "/proc/locks", "/dev/null"])
    monkeypatch.setattr(packages, "LOCKED", re.compile("nothing"))
    real = open
    monkeypatch.setattr(
        packages,
        "open",
        lambda path: real(next(tables) if path == "/proc/locks" else path),
        raising=False,
    )
    with worker(lock) as child:
        assert packages.holders(fake.machine, sure=True) == {child.pid: lock}
        assert next(tables, None) is None
        open(lock + ".go", "w").close()


def test_only_root_s_processes_are_looked_at(fake, lock, monkeypatch):
    """The person's can have so many files that a look at them never ends."""
    with worker(lock) as child:
        assert packages.holders(fake.machine) == {child.pid: lock}
        object.__setattr__(fake.machine, "root", os.getuid() + 1)
        looked, real = [], os.listdir
        monkeypatch.setattr(os, "listdir", lambda p: looked.append(p) or real(p))
        assert packages.holders(fake.machine, sure=True) == {}
        assert set(looked) == {"/proc"}
        open(lock + ".go", "w").close()


def test_a_file_with_another_name_is_not_looked_at(fake, lock, tmp_path, monkeypatch):
    """It can be on a disk that does not answer, and a look at it never comes back."""
    looked, real = [], os.stat

    def stat(path, *arguments):
        looked.append(os.path.basename(os.readlink(path)) if "/fd/" in path else "")
        return real(path, *arguments)

    with open(tmp_path / "far away", "w") as far, worker(lock) as child:
        with subprocess.Popen(["sleep", "60"], stdout=far) as other:
            monkeypatch.setattr(packages.os, "stat", stat)
            assert packages.holders(fake.machine, sure=True) == {child.pid: lock}
            other.kill()
        assert set(looked) == {"", os.path.basename(lock)}
        monkeypatch.undo()
        open(lock + ".go", "w").close()


@pytest.mark.parametrize("where", ["a file", "a process", "the list", "none"])
def test_what_cannot_be_looked_at_is_not_nobody(fake, lock, monkeypatch, where):
    """And whoever holds it is found all the same, when another one is unreadable."""
    real, below = os.readlink, packages.below

    def fails(path):
        raise OSError(5, "Input/output error")

    if where == "a file":
        monkeypatch.setattr(packages.os, "readlink", fails)
    elif where == "a process":
        monkeypatch.setattr(packages, "accounts_of", fails)
    elif where == "the list":
        monkeypatch.setattr(packages, "below", lambda: (set(), False))
    with worker(lock) as child:
        if where == "none":
            assert packages.holders(fake.machine, sure=True) == {child.pid: lock}
        else:
            with pytest.raises(OSError):
                packages.holders(fake.machine, sure=True)
        if where == "a process":  # nor can it be known whether it ended
            monkeypatch.setattr(packages, "started_at", fails)
            with pytest.raises(OSError):
                packages.holders(fake.machine, sure=True)
            monkeypatch.setattr(packages, "started_at", lambda pid: None)
            assert packages.holders(fake.machine, sure=True) == {}  # it did
        monkeypatch.setattr(packages, "below", lambda: ({1, child.pid}, False))
        monkeypatch.setattr(
            packages, "accounts_of", lambda n: fails(n) if n == 1 else [0, os.getuid()]
        )
        monkeypatch.setattr(packages.os, "readlink", real)
        assert packages.holders(fake.machine, sure=True) == {child.pid: lock}
        monkeypatch.setattr(packages, "below", below)
        open(lock + ".go", "w").close()


def test_a_lock_that_cannot_be_looked_at_is_not_another_system(fake, lock, monkeypatch):
    def fails(path, *arguments, real=os.stat):
        if path == lock:
            raise OSError(5, "Input/output error")
        return real(path, *arguments)

    with worker(lock) as child:
        monkeypatch.setattr(packages.os, "stat", fails)
        for sure in (True, False):
            with pytest.raises(OSError):
                packages.holders(fake.machine, sure)
        monkeypatch.undo()
        assert packages.holders(fake.machine, sure=True) == {child.pid: lock}
        open(lock + ".go", "w").close()


def test_the_files_tell_when_the_table_cannot_be_read(fake, lock):
    object.__setattr__(fake.machine, "locks", fake.path("etc/absent"))
    with worker(lock) as child:
        assert packages.holders(fake.machine, sure=True) == {child.pid: lock}
        with pytest.raises(OSError):
            packages.holders(fake.machine)
        open(lock + ".go", "w").close()
    with pytest.raises(OSError):
        packages.holders(fake.machine, sure=True)


def test_two_locks_with_the_same_number(fake, lock, monkeypatch):
    """On two disks: each is looked at, whichever comes last."""
    one = os.stat(lock)
    other = os.stat_result((*one[:2], one.st_dev + 1, *one[3:]))

    away = "elsewhere/" + os.path.basename(lock)

    def two(path, *arguments, real=os.stat):
        return other if path == away else real(path, *arguments)

    with worker(lock) as child:
        monkeypatch.setattr(packages.os, "stat", two)
        for paths in ((lock, away), (away, lock)):
            object.__setattr__(fake.machine, "package_locks", paths)
            assert packages.holders(fake.machine) == {child.pid: lock}
        monkeypatch.undo()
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
        assert packages.holders(fake.machine) == {}
        open(str(tmp_path / "other.go"), "w").close()


def test_a_number_of_a_file_that_is_another_s_now(fake, lock, monkeypatch):
    """Closed between the two looks, and another file has its number."""
    ours, real = [], os.stat

    def stat(path, *arguments):
        found = real(path, *arguments)
        if str(path).startswith("/proc/") and os.path.samestat(found, real(lock)):
            ours.append(path)
            return found if len(ours) % 2 else real("/dev/null")
        return found

    with worker(lock) as child:
        assert packages.holders(fake.machine) == {child.pid: lock}
        monkeypatch.setattr(packages.os, "stat", stat)
        assert packages.holders(fake.machine) == {} and ours
        monkeypatch.undo()
        open(lock + ".go", "w").close()


def test_one_that_ends_while_it_is_looked_at(fake, lock, monkeypatch):
    with worker(lock) as child:

        def ended(path):
            raise FileNotFoundError(2, "No such file or directory", path)

        monkeypatch.setattr(packages.os, "listdir", ended)
        monkeypatch.setattr(packages, "below", lambda: ({child.pid}, True))
        assert packages.holders(fake.machine) == {}
        monkeypatch.undo()
        monkeypatch.setattr(packages.os, "stat", lambda p, s=os.stat: _gone(p, s))
        assert packages.holders(fake.machine) == {}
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
    monkeypatch.setattr(processes, "_session_of", numbers.get)


def runs(monkeypatch, numbers):
    """`numbers` says who is there, each time it is asked. None of them is dead."""
    monkeypatch.setattr(processes, "_numbers", lambda: set(numbers()))
    monkeypatch.setattr(processes, "started_at", lambda pid: 1)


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
    assert lines == ["a session left 1 of its processes: ended"]
    assert os.listdir(fake.path("run/sessions")) == [alive._name]
    assert os.stat(fake.path("run/places/1")).st_size > 0  # it is still open
    assert os.stat(fake.path("run/places/2")).st_size == 0
    alive.leave()


def test_a_program_that_does_not_know_the_word(fake, capsys, monkeypatch):
    """An update was taken back. It answers 2 and touches nothing, and the next that
    knows the word finds all of it."""
    child = left(fake)
    where = fake.path("run/places/1")
    with open(where) as f:
        before = f.read()
    assert f"audit {AUDIT}" in before
    assert program.main(["a word of later", "0-12-0"]) == 2
    assert "usage" in capsys.readouterr().err
    with open(where) as f:
        assert f.read() == before
    assert child.poll() is None
    audits(monkeypatch, {child.pid: AUDIT})
    monkeypatch.chdir("/")  # where `reap` goes
    assert program.reap(fake.machine, print) == 0
    assert child.wait(20) == -signal.SIGKILL and os.stat(where).st_size == 0


def test_the_next_session_ends_it_too(fake, monkeypatch):
    """`reap` did not come yet: the place must not be taken over in silence."""
    child, ended = left(fake), []
    monkeypatch.setattr(
        opening, "end_audit_session", lambda n, _: (ended.append(n) or 1, True)
    )
    every = opening.places_of(fake.machine, print)
    assert every.take(1, 2, "B" * 43) is None and every.has_room(1)
    assert every.take(1, 2, "B" * 43) and every.take(1, 3, "C" * 43) is None
    with open(fake.path("run/places/1")) as f:
        assert ended == [AUDIT] and f.read() == f"pid 2\nkey {'B' * 43}\n"
    child.kill()
    child.wait()


def test_one_that_the_kernel_holds_does_not_stop_us(monkeypatch):
    signals, there = [], [5, 6]
    audits(monkeypatch, {5: AUDIT})
    runs(monkeypatch, lambda: there)
    monkeypatch.setattr(processes, "signal_one", lambda *a: not signals.append(a))
    assert processes.end_audit_session(AUDIT, 0.05) == (1, False)
    assert {a[:2] for a in signals} == {(5, signal.SIGKILL)}
    # It ended: no more waiting.
    monkeypatch.setattr(processes, "signal_one", lambda *_: there.remove(5) or True)
    assert processes.end_audit_session(AUDIT, 20.0) == (1, True)


@pytest.mark.parametrize("limit, most", [(1.0, 334), (0.0, 20), (-1.0, 20)])
def test_a_look_ends_when_the_time_does(monkeypatch, limit, most):
    """On an old kernel each signal takes a process of ours, and those of the next
    place have their time too."""
    clock, signals = [0.0], []
    monkeypatch.setattr(processes.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(processes, "started_at", lambda pid: 1)

    def signal_one(pid, *_):
        signals.append(pid)
        clock[0] += 0.003
        return len(signals) % 2  # one that cannot be held takes as long

    monkeypatch.setattr(processes, "signal_one", signal_one)
    monkeypatch.setattr(processes, "_numbers", lambda: set(range(5, 1006)))
    assert processes.end_those(lambda pid: True, limit) == (most // 2, False)
    assert len(signals) == most


@pytest.mark.parametrize("limit", [0.0, -1.0])
def test_a_place_without_any_time_has_one_whole_look(monkeypatch, limit):
    signals = []
    audits(monkeypatch, {999: AUDIT})
    monkeypatch.setattr(processes, "started_at", lambda pid: 1)
    monkeypatch.setattr(processes, "signal_one", lambda *a: signals.append(a[0]) or 1)
    monkeypatch.setattr(processes, "_numbers", lambda: set(range(5, 1000)))
    assert processes.end_audit_session(AUDIT, limit) == (1, False)
    assert signals == [999]

    def full():  # and one look that fails is not made again and again
        signals.append(0)
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(processes, "_numbers", full)
    assert processes.end_audit_session(AUDIT, limit) == (0, False)
    assert signals == [999, 0]


def test_a_look_that_was_cut_is_not_one_that_found_nobody(monkeypatch):
    """The last look that was missing: all those before it counted."""
    clock, asked, looks = [0.0], [], processes.QUIET_LOOKS
    monkeypatch.setattr(processes.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(processes, "_numbers", lambda: set(range(5, 105)))

    def is_one(pid):
        asked.append(pid)
        clock[0] += 1.0
        return False

    assert processes.end_those(is_one, 100.0 * looks - 10) == (0, False)
    assert len(asked) == 100 * looks - 10
    clock[0] = 0.0
    assert processes.end_those(is_one, 100.0 * looks) == (0, True)


def test_a_look_that_fails_does_not_find_nobody(monkeypatch):
    """Of the list, or of one process: what is not known is not said to have ended."""

    def full(*_, **__):
        raise OSError(24, "Too many open files")

    with monkeypatch.context() as patch:
        patch.setattr(processes, "open", full, raising=False)
        assert processes.end_audit_session(AUDIT, 0.05) == (0, False)
        for look in (
            processes.started_at,
            processes.accounts_of,
            processes.audit_session,
        ):
            with pytest.raises(OSError):
                look(5)
    # One that cannot be read does not keep the others from their end.
    signals = []
    runs(monkeypatch, lambda: [5, 6])
    monkeypatch.setattr(processes, "signal_one", lambda *a: signals.append(a[0]))
    is_one = lambda pid: full() if pid == 5 else True  # noqa: E731
    assert processes.end_those(is_one, 0.05) == (0, False) and set(signals) == {6}


def test_a_list_that_cannot_be_read_is_no_look(monkeypatch):
    """Out of files for a moment: the next look is made all the same."""
    looks, there = [], [5]

    def lists():
        looks.append(len(looks))
        if len(looks) in (1, 4):  # the first, and one after a look that found nobody
            raise OSError(24, "Too many open files")
        return set(there)

    runs(monkeypatch, None)
    monkeypatch.setattr(processes, "_numbers", lists)
    audits(monkeypatch, {5: AUDIT})
    monkeypatch.setattr(processes, "signal_one", lambda *_: there.remove(5) or True)
    assert processes.end_audit_session(AUDIT, 20.0) == (1, True)
    assert len(looks) == 4 + processes.QUIET_LOOKS


def test_one_that_ended_before_it_could_be_asked(monkeypatch):
    """A program that only starts another and ends: each look finds the number of the
    one before. That it was never asked is not that nobody is left."""
    numbers = iter(range(100, 100_000))
    runs(monkeypatch, lambda: [7, next(numbers)])

    def session_of(pid):
        if pid != 7:
            raise ProcessLookupError(3, "No such process")
        return 1

    monkeypatch.setattr(processes, "_session_of", session_of)
    assert processes.end_audit_session(AUDIT, 0.2) == (0, False)
    # It stopped by itself. One of the others that ends is not one of a chain.
    looks = []
    runs(monkeypatch, lambda: looks.append(1) or [7])
    gone = lambda pid: session_of(8) if len(looks) == 2 else False  # noqa: E731
    assert processes.end_those(gone, 20.0) == (0, True) and len(looks) == 3


def test_a_dead_one_counts_once(monkeypatch):
    """What it started may be newer than the look. Its parent may never take it."""
    looks = []
    runs(monkeypatch, lambda: looks.append(1) or [5])
    audits(monkeypatch, {5: AUDIT})
    monkeypatch.setattr(processes, "started_at", lambda pid: None)
    assert processes.end_audit_session(AUDIT, 20.0) == (0, True)
    assert len(looks) == 1 + processes.QUIET_LOOKS


def test_a_chain_outside_ends_for_sure(monkeypatch, tmp_path):
    """A real one: none of it is our child, and each lives for a moment."""
    name = "rs-chain"
    text = (
        "import os, time\n"
        f"open('/proc/self/comm', 'w').write('{name}')\n"
        "until = time.monotonic() + 30\n"
        "while time.monotonic() < until:\n"
        "    if os.fork():\n"
        "        os._exit(0)\n"
        "    os.setsid()\n"
    )

    def is_one(pid):
        with open(f"/proc/{pid}/comm") as f:
            return f.read() == name + "\n"

    def there():
        for pid in processes._numbers():
            with contextlib.suppress(*processes.GONE):
                if is_one(pid):
                    return True
        return False

    subprocess.run([sys.executable, "-c", text], timeout=20)
    wait_for(there)
    many, clean = processes.end_those(is_one, 20.0)
    assert many > 0 and clean
    assert not any(there() for _ in range(20))


# Yama lets a program that is not root trace its own children alone, but for the one
# that says yes. Root needs none of it.
SAYS_YES = "import ctypes, time; ctypes.CDLL(None).prctl(0x59616D61, -1, 0, 0, 0)"


def fails_as(number):
    def fails(*_):
        raise OSError(number, os.strerror(number))

    return fails


def traceable(does):
    argv = [sys.executable, "-c", f"{SAYS_YES}; print(flush=True); {does}"]
    child = subprocess.Popen(argv, stdout=subprocess.PIPE)
    child.stdout.read(1)
    return child


def test_a_number_is_nobody_else_s_until_the_signal_on_an_old_kernel(monkeypatch):
    """It ends right after it was asked, and its parent takes it away at once."""
    monkeypatch.setattr(kernel, "PIDFD_OPEN", 0xFFFF)
    child = traceable("time.sleep(60)")
    parent = threading.Thread(target=child.wait)
    parent.start()

    def is_one(pid):
        os.kill(pid, signal.SIGKILL)
        for _ in range(30):
            time.sleep(0.01)
            os.kill(pid, 0)  # raises once the number is free
        return True

    assert kernel.signal_one(child.pid, signal.SIGKILL, is_one)
    parent.join(20)
    assert child.returncode == -signal.SIGKILL


@pytest.mark.parametrize(
    "there, answer, code",
    [(True, True, 0), (True, False, errno.ESRCH), (False, True, errno.ESRCH)],
    ids=["it", "another", "a thread that is another's now"],
)
def test_the_one_that_holds(monkeypatch, there, answer, code):
    """What `_signal_traced` does in a process of its own, in this one."""

    def leaves(status):
        raise SystemExit(status)

    child = traceable("time.sleep(60)")
    with monkeypatch.context() as here:
        here.setattr(os, "fork", lambda: 0)
        here.setattr(os, "_exit", leaves)
        here.setattr(kernel.os.path, "exists", lambda path: there)
        with pytest.raises(SystemExit) as left_with:
            kernel._signal_traced(child.pid, signal.SIGKILL, lambda pid: answer)
    assert left_with.value.code == code
    if code:
        assert child.poll() is None
        child.kill()
    assert child.wait(20) == -signal.SIGKILL


def test_no_signal_for_one_that_cannot_be_traced(monkeypatch):
    """Nobody traces itself. And one that ended is not an error."""
    with pytest.raises(PermissionError, match="ptrace"):
        kernel._trace(os.getpid())
    monkeypatch.setattr(kernel, "PIDFD_OPEN", 0xFFFF)
    signals = []
    monkeypatch.setattr(os, "kill", lambda *a: signals.append(a))
    with pytest.raises(PermissionError, match="could not be held"):
        monkeypatch.setattr(kernel, "_trace", fails_as(errno.EPERM))
        kernel.signal_one(os.getpid(), signal.SIGKILL, lambda pid: True)
    monkeypatch.setattr(kernel, "_trace", fails_as(errno.ENOENT))
    assert not kernel.signal_one(os.getpid(), signal.SIGKILL, lambda pid: True)
    assert not signals


@pytest.mark.parametrize("held", [True, False], ids=["held", "an old kernel"])
def test_a_number_that_is_another_s_now_gets_no_signal(monkeypatch, held):
    """The one that had it ends after the look, and a stranger gets it."""
    if not held:
        monkeypatch.setattr(kernel, "PIDFD_OPEN", 0xFFFF)
    stranger = traceable("time.sleep(60)")
    before = set(os.listdir("/proc/self/fd"))
    answers = iter([True, False])
    runs(monkeypatch, lambda: [stranger.pid])
    is_one = lambda pid: next(answers, False)  # noqa: E731
    assert processes.end_those(is_one, 20.0) == (0, True)
    assert stranger.poll() is None
    assert kernel.signal_one(stranger.pid, signal.SIGKILL, lambda pid: True)
    assert stranger.wait(20) == -signal.SIGKILL
    assert not kernel.signal_one(stranger.pid, signal.SIGKILL, lambda pid: True)
    assert set(os.listdir("/proc/self/fd")) == before


def test_no_signal_when_nobody_can_be_held(monkeypatch):
    """Not an old kernel: its number can be another's when the signal comes."""
    child = subprocess.Popen(["sleep", "60"])
    for number in (errno.EMFILE, errno.ESRCH):
        monkeypatch.setattr(kernel.ctypes, "get_errno", lambda: number)
        monkeypatch.setattr(kernel, "PIDFD_OPEN", 0xFFFF)
        if number == errno.ESRCH:  # it ended already
            assert not kernel.signal_one(child.pid, signal.SIGKILL, lambda pid: True)
            continue
        with pytest.raises(OSError, match="pidfd_open"):
            kernel.signal_one(child.pid, signal.SIGKILL, lambda pid: True)
    assert child.poll() is None
    child.kill()
    child.wait()


def test_one_that_ends_before_the_signal_was_there(monkeypatch):
    """That look did not find nobody: what it started can be there."""
    looks = []
    runs(monkeypatch, lambda: looks.append(1) or [5])
    monkeypatch.setattr(processes, "signal_one", lambda *_: False)
    assert processes.end_those(lambda pid: len(looks) == 3, 20.0) == (0, True)
    assert len(looks) == 3 + processes.QUIET_LOOKS


def test_one_that_starts_another_and_ends_is_found(monkeypatch):
    """It was between two looks: the list of the first one did not have it yet."""
    there = iter([[], [], [5]])
    signals = []
    audits(monkeypatch, {5: AUDIT})
    runs(monkeypatch, lambda: next(there, []))
    monkeypatch.setattr(processes, "signal_one", lambda *a: not signals.append(a))
    assert processes.end_audit_session(AUDIT, 20.0) == (1, True) and signals


@pytest.mark.parametrize("held", [True, False], ids=["held", "an old kernel"])
def test_a_program_whose_first_thread_ended_is_not_dead(monkeypatch, held):
    """The kernel says `Z` for it, as for one that nobody took away."""
    if not held:
        monkeypatch.setattr(kernel, "PIDFD_OPEN", 0xFFFF)
    text = (
        f"{SAYS_YES}\n"
        "import platform, threading\n"
        "threading.Thread(target=time.sleep, args=(60,)).start()\n"
        "number = {'x86_64': 60, 'aarch64': 93}[platform.machine()]\n"
        "ctypes.CDLL(None).syscall(number, 0)\n"
    )
    child = subprocess.Popen([sys.executable, "-c", text])
    audits(monkeypatch, {child.pid: AUDIT})
    with open(f"/proc/{child.pid}/stat") as f:
        wait_for(lambda: f.seek(0) == 0 and ") Z " in f.read())
    assert processes.end_audit_session(AUDIT, 20.0) == (1, True)
    assert child.wait(20) == -signal.SIGKILL


def test_a_place_is_not_free_while_something_of_it_runs(fake, monkeypatch):
    child, answers, lines = left(fake), iter([(1, False), (1, True)]), []
    monkeypatch.setattr(opening, "end_audit_session", lambda *_: next(answers))
    every = opening.places_of(fake.machine, lines.append)
    assert not every.has_room(1) and every.take(1, 2, "B" * 43) is None
    assert lines == ["a session left 1 of its processes: not all of them end"]
    assert every.has_room(1) and every.take(1, 2, "B" * 43)
    child.kill()
    child.wait()


def test_one_that_the_kernel_holds_does_not_keep_the_others(fake, monkeypatch):
    """Whichever is looked at first. The person waits 2 seconds at most."""
    child, real, lines = left(fake), processes.signal_one, []
    for number, audit in ((2, AUDIT + 1), (3, AUDIT + 2)):
        with open(fake.path(f"run/places/{number}"), "w") as f:
            f.write(f"pid 1\naudit {audit}\n")
    held = {os.getppid(): AUDIT + 1, 1: AUDIT + 2}
    audits(monkeypatch, {child.pid: AUDIT, **held})
    monkeypatch.setattr(
        processes, "signal_one", lambda pid, *a: pid in held or real(pid, *a)
    )
    began = time.monotonic()
    assert opening.places_of(fake.machine, lines.append).has_room(3)
    assert time.monotonic() - began < 3.0
    assert child.wait(20) == -signal.SIGKILL
    sizes = [os.stat(fake.path(f"run/places/{n}")).st_size for n in (1, 2, 3)]
    assert sizes[0] == 0 and all(sizes[1:])
    assert sum("not all of them end" in line for line in lines) == 2


def test_the_dead_when_there_is_no_child(monkeypatch):
    def none(*_):
        raise ChildProcessError

    monkeypatch.setattr(os, "waitid", none)
    assert processes.take_away_others(()) is False


def test_whose_process_it_is():
    assert processes.accounts_of(os.getpid())[:3] == list(os.getresuid())
    with pytest.raises(processes.GONE):  # it ended meanwhile
        processes.accounts_of(2**22 + 1)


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
