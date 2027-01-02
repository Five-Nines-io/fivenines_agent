"""Who holds the package manager's lock, and what a killed session leaves."""

import errno
import gc
import io
import os
import re
import select
import signal
import subprocess
import sys
import threading
import time
import uuid

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import (
    cleaner,
    kernel,
    packages,
    processes,
    program,
    wayback,
)
from fivenines_agent.shell.machine import Machine
from fivenines_agent.shell.places import Places
from tests import remote_shell_reference as reference
from tests.shell_agent import children, wait_for
from tests.shell_machine import WORKS, FakeMachine, endless


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


def whole_look(machine, sure=False):
    """With time for all of it, however busy the computer is."""
    with pytest.MonkeyPatch.context() as more:
        for limit in ("TABLE_LIMIT", "LOOK_LIMIT", "SURE_LIMIT", "FILES_LIMIT"):
            more.setattr(packages, limit, 30.0)
        return packages.holders(machine, sure)


def held(machine, sure=False):
    """By number, when all could be looked at."""
    look = whole_look(machine, sure)
    assert not look.missed and all(
        processes.started_at(pid) in (began, None) for pid, began in look.held
    )
    return {pid: path for (pid, _), path in look.held.items()}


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


def test_where_the_locks_are():
    """Those of dpkg and apt, and that of rpm, whose place moved. One that is missing
    here is a package manager that nobody waits for."""
    assert Machine().package_locks == (
        "/var/lib/dpkg/lock-frontend",
        "/var/lib/dpkg/lock",
        "/var/lib/rpm/.rpm.lock",
        "/usr/lib/sysimage/rpm/.rpm.lock",
    )


def test_nobody(fake):
    assert held(fake.machine) == {}  # no package manager that we know
    open(fake.machine.package_locks[0], "w").close()
    assert held(fake.machine) == {}


def test_a_child_that_holds_it(fake, lock):
    with worker(lock) as child:
        fake.reads_locks_of_the_kernel(child.pid)
        assert held(fake.machine) == {child.pid: lock}
        open(lock + ".go", "w").close()
    object.__setattr__(fake.machine, "locks", "/proc/locks")
    assert held(fake.machine) == {}


def test_a_lock_that_whoever_can_read_can_take(fake, lock):
    """`flock` does not ask that the file be open to write."""
    with worker(lock, "r", "flock"):
        assert held(fake.machine) == held(fake.machine, sure=True) == {}
        open(lock + ".go", "w").close()


@pytest.mark.parametrize(
    "where", ["here", "perhaps here", "in its files", "perhaps in its files"]
)
def test_a_program_that_only_acts_as_root(fake, lock, tmp_path, monkeypatch, where):
    """`su` and `sudo` do, before they know who asks. A lock that is on the very file
    is root's all the same: with `stay_setuid`, sudo leaves the person's number to a
    package manager. Where that is not known for sure, as on btrfs by its files, root
    must run it."""
    person, root = os.getuid() + 1, os.getuid()
    is_on(monkeypatch, lock, PART)
    found = os.stat(lock)
    at = lock if where == "in its files" else str(tmp_path / "other")
    if where == "perhaps in its files":  # in a part of the disk that is the person's
        os.mkdir(tmp_path / "part")
        at = str(tmp_path / "part" / os.path.basename(lock))
    with worker(at) as child:
        disk = PART if where == "here" else MOUNTED
        table(fake, (WRITES, child.pid, disk, found.st_ino))
        mounts(monkeypatch, number=found.st_ino)
        for numbers in ([person, root, root, root], [root] * 4, [person] * 4):
            monkeypatch.setattr(
                packages, "accounts_of", lambda _, numbers=numbers: numbers
            )
            by_table = root in (numbers if where == "here" else numbers[:1])
            by_files = where == "in its files" and root in numbers[:1]
            one = {child.pid: lock}
            assert held(fake.machine) == (one if by_table else {})
            assert held(fake.machine, sure=True) == (
                one if by_table or by_files else {}
            )
        monkeypatch.undo()
        open(at + ".go", "w").close()


def test_very_many_locks_on_a_file_with_that_number(fake, lock, monkeypatch):
    """A person can have one for each byte of it. The mounts are read once a look."""
    is_on(monkeypatch, lock, PART)
    number, asked = os.stat(lock).st_ino, []
    rows = [(WRITES, 2**22 + n, os.makedev(0, 45), number) for n in range(1, 500)]
    table(fake, *rows)
    mounts(monkeypatch)
    real = packages.open
    monkeypatch.setattr(
        packages,
        "open",
        lambda path, *how, **more: asked.append(path) or real(path, *how, **more),
    )
    assert held(fake.machine) == {}
    assert asked.count("/proc/self/mountinfo") == 1


@pytest.mark.parametrize("sure", [False, True])
def test_two_that_hold_two_locks(fake, lock, sure, monkeypatch):
    """By the kernel's own table alone: the files of a process say nothing here."""
    monkeypatch.setattr(packages, "LOCKED", re.compile(b"nothing"))
    other = lock + "-2"
    open(other, "w").close()
    object.__setattr__(fake.machine, "package_locks", (lock, other))
    with worker(lock) as one, worker(other) as two:
        both = {one.pid: lock, two.pid: other}
        if not sure:  # by one reading alone
            fake.reads_locks_of_the_kernel(*both)
        assert held(fake.machine, sure) == both
        for path in both.values():
            open(path + ".go", "w").close()


def test_one_that_is_missing_from_the_table(fake, lock, tmp_path):
    """The kernel gives it a page at a time, while other locks come and go."""
    fake.write("etc/locks", "")
    object.__setattr__(fake.machine, "locks", fake.path("etc/locks"))
    readers = [worker(lock, "r", "flock"), worker(lock + ".other")]
    with worker(lock) as child:
        assert held(fake.machine) == {}
        assert held(fake.machine, sure=True) == {child.pid: lock}
        for path in (lock, lock + ".other"):
            open(path + ".go", "w").close()
    for one in readers:  # only root can look at one that is about to end
        one.wait(20)
    with open(lock, "a") as f:  # it writes to it, and has no lock
        readers.append(subprocess.Popen(["sleep", "0.5"], stdout=f))
    assert held(fake.machine, sure=True) == {}
    for one in readers:
        one.communicate()


def test_another_file_with_the_same_name(fake, lock, tmp_path):
    """Of another root: what is installed there is not this machine's."""
    fake.write("etc/locks", "")
    object.__setattr__(fake.machine, "locks", fake.path("etc/locks"))
    os.mkdir(tmp_path / "other")
    other = str(tmp_path / "other" / os.path.basename(lock))
    with worker(other):
        assert held(fake.machine, sure=True) == {}
        open(other + ".go", "w").close()


@pytest.mark.parametrize("at", range(6))
def test_the_table_is_read_again(fake, lock, monkeypatch, at):
    """Three times in a row, before the look and after it. A kernel before 4.1 does
    not say it with the files of a process."""
    says = ["/dev/null"] * (6 if at < 3 else 9)
    tables = iter(says)
    monkeypatch.setattr(packages, "LOCKED", re.compile(b"nothing"))
    real = open
    monkeypatch.setattr(
        packages,
        "open",
        lambda path, *how, **more: real(
            next(tables) if path == "/proc/locks" else path, *how, **more
        ),
        raising=False,
    )
    with worker(lock) as child:
        says[at] = fake.locks_of_the_kernel(child.pid)
        assert held(fake.machine, sure=True) == {child.pid: lock}
        assert next(tables, None) is None
        open(lock + ".go", "w").close()


def test_a_table_that_does_not_end(fake, lock, monkeypatch):
    """The look ends, and says that it is not whole; the files of a process still
    tell."""
    endless(monkeypatch, packages)
    with worker(lock) as child:
        began = time.monotonic()
        held, missed = packages.holders(fake.machine)
        assert not held and missed.errno == errno.ETIMEDOUT
        assert time.monotonic() - began < 2
        held, missed = packages.holders(fake.machine, sure=True)
        assert [pid for pid, _ in held] == [child.pid] and missed
        assert time.monotonic() - began < 6
        open(lock + ".go", "w").close()


def test_so_many_processes_that_reading_them_takes_all_the_time(
    fake, lock, monkeypatch
):
    """The files of the session's own are looked at all the same: the table can be too
    long as well on such a machine, and name nobody."""
    real = packages.below

    def below():
        time.sleep(packages.SURE_LIMIT + 0.1)
        return real()

    monkeypatch.setattr(packages, "below", below)
    monkeypatch.setattr(packages, "_in_table", lambda *_: set())
    with worker(lock) as child:
        held, missed = packages.holders(fake.machine, sure=True)
        assert [pid for pid, _ in held] == [child.pid]
        assert missed.errno == errno.ETIMEDOUT
        # And that has an end of its own.
        monkeypatch.setattr(packages, "FILES_LIMIT", 0.0, raising=False)
        assert not packages.holders(fake.machine, sure=True).held
        open(lock + ".go", "w").close()


def test_a_process_with_very_many_files(fake, lock, monkeypatch):
    """The person can start one that is root's (`su`) with all that it has open."""
    monkeypatch.setattr(packages, "SURE_LIMIT", 0.0)
    with worker(lock) as child:
        assert packages.holders(fake.machine, sure=True).missed.errno == errno.ETIMEDOUT
        real, looked = os.readlink, []
        monkeypatch.setattr(os, "readlink", lambda p: looked.append(p) or real(p))
        failed = []
        files = packages._files(fake.machine, failed)[0]
        assert packages._in_files(child.pid, files, 0.0, failed) is None
        assert failed and not looked
        open(lock + ".go", "w").close()


def test_only_root_s_processes_are_looked_at(fake, lock, monkeypatch):
    """The person's can have so many files that a look at them never ends."""
    with worker(lock) as child:
        fake.reads_locks_of_the_kernel(child.pid)
        assert held(fake.machine) == {child.pid: lock}
        object.__setattr__(fake.machine, "root", os.getuid() + 1)
        looked, real = [], os.listdir
        monkeypatch.setattr(os, "listdir", lambda p: looked.append(p) or real(p))
        assert held(fake.machine) == held(fake.machine, sure=True) == {}
        assert set(looked) == {"/proc"}
        open(lock + ".go", "w").close()


def test_no_disk_is_asked_for_what_is_open(fake, lock, tmp_path, monkeypatch):
    """It can be on one that does not answer, and a `stat` of it never comes back,
    whatever its name, and whoever has a lock on it. The kernel says all by itself,
    and only files with the name of a lock are asked about."""
    fake.write("etc/locks", "")
    object.__setattr__(fake.machine, "locks", fake.path("etc/locks"))
    os.mkdir(tmp_path / "far")
    far = str(tmp_path / "far" / os.path.basename(lock))
    asked, real, opens = [], os.stat, open

    def stat(path, *arguments, **more):
        assert "/fd/" not in str(path), "a disk was asked"
        return real(path, *arguments, **more)

    def spy(path, *how, **more):
        if "/fdinfo/" in str(path) and "/self/" not in path:
            asked.append(os.path.basename(os.readlink(path.replace("info", ""))))
        return opens(path, *how, **more)

    with open(tmp_path / "other", "w") as other, worker(far), worker(lock) as child:
        with subprocess.Popen(["sleep", "60"], stdout=other) as last:
            monkeypatch.setattr(packages.os, "stat", stat)
            monkeypatch.setattr(packages, "open", spy, raising=False)
            try:
                found = whole_look(fake.machine, sure=True)
            finally:
                monkeypatch.undo()
                last.kill()
                for path in (far, lock):
                    open(path + ".go", "w").close()
    assert [pid for pid, _ in found.held] == [child.pid] and not found.missed
    assert set(asked) == {os.path.basename(lock)} and len(asked) >= 2


@pytest.mark.parametrize("where", ["a file", "a process", "the list"])
def test_what_cannot_be_looked_at_is_not_nobody(fake, lock, monkeypatch, where):
    """Whoever is found, there can be another one."""

    def fails(path):
        raise OSError(5, "Input/output error")

    with worker(lock) as child:
        began = processes.started_at(child.pid)
        all_of_them = packages.Look({(child.pid, began): lock}, None)
        assert whole_look(fake.machine, sure=True) == all_of_them
        if where == "a file":  # nor is it in the table
            fake.write("etc/locks", "")
            object.__setattr__(fake.machine, "locks", fake.path("etc/locks"))
            monkeypatch.setattr(packages.os, "readlink", fails)
        elif where == "a process":
            monkeypatch.setattr(packages, "accounts_of", fails)
        else:
            monkeypatch.setattr(packages, "below", lambda: ({child.pid: began}, False))
        found = whole_look(fake.machine, sure=True)
        assert found.missed and found.held == (
            {} if where == "a file" else all_of_them[0]
        )
        monkeypatch.undo()
        open(lock + ".go", "w").close()


def test_one_that_is_dead_has_no_file_to_look_at(fake, lock, monkeypatch):
    """The kernel says so in more than one way."""

    def refused(*_):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(packages, "_in_files", refused)
    monkeypatch.setattr(packages, "below", lambda: ({7: 1}, True))
    monkeypatch.setattr(packages, "accounts_of", lambda _: [os.getuid()])
    for began, missed in ((None, False), (1, True)):
        monkeypatch.setattr(packages, "started_at", lambda _, began=began: began)
        found = packages.holders(fake.machine, sure=True)
        assert not found.held and bool(found.missed) is missed
    monkeypatch.setattr(packages, "started_at", refused)
    assert packages.holders(fake.machine, sure=True).missed
    assert packages._began_after(7, 0.0, failed := []) is False and failed


def test_a_lock_that_cannot_be_looked_at_is_not_another_system(fake, lock, monkeypatch):
    def fails(path, *arguments, real=os.stat):
        if path == lock:
            raise OSError(5, "Input/output error")
        return real(path, *arguments)

    with worker(lock) as child:
        monkeypatch.setattr(packages.os, "stat", fails)
        for sure in (True, False):
            assert packages.holders(fake.machine, sure).missed
        monkeypatch.undo()
        assert held(fake.machine, sure=True) == {child.pid: lock}
        open(lock + ".go", "w").close()


def test_the_files_tell_when_the_table_cannot_be_read(fake, lock):
    object.__setattr__(fake.machine, "locks", fake.path("etc/absent"))
    with worker(lock) as child:
        found = packages.holders(fake.machine, sure=True)
        assert found.missed and [pid for pid, _ in found.held] == [child.pid]
        found = packages.holders(fake.machine)
        assert found.missed and not found.held
        open(lock + ".go", "w").close()


def test_two_locks_with_the_same_number(fake, lock, monkeypatch):
    """On two disks: each is looked at, whichever comes last."""
    one = os.stat(lock)
    other = os.stat_result((*one[:2], one.st_dev + 1, *one[3:]))

    away = "elsewhere/" + os.path.basename(lock)

    def two(path, *arguments, real=os.stat):
        return other if path == away else real(path, *arguments)

    with worker(lock) as child:
        fake.reads_locks_of_the_kernel(child.pid)
        monkeypatch.setattr(packages.os, "stat", two)
        for paths in ((lock, away), (away, lock)):
            object.__setattr__(fake.machine, "package_locks", paths)
            assert held(fake.machine).keys() == {child.pid}
            assert held(fake.machine, sure=True).keys() == {child.pid}
        monkeypatch.undo()
        open(lock + ".go", "w").close()


def table(fake, *rows):
    """`rows` are who has a lock, and the disk and number of its file."""
    object.__setattr__(fake.machine, "locks", fake.path("etc/locks"))
    lines = [
        f"{n}: {kind} {pid} {os.major(disk):02x}:{os.minor(disk):02x}:{number} 0 EOF\n"
        for n, (kind, pid, disk, number) in enumerate(rows, 1)
    ]
    fake.write("etc/locks", "".join(lines))


WRITES, WAITS = "POSIX  ADVISORY  WRITE", "-> POSIX  ADVISORY  WRITE"


def test_who_is_named_for_a_lock(fake, lock, tmp_path):
    """Even when it has let go since. One that waits for its lock does not count, nor
    does one that is not of this session."""
    with worker(str(tmp_path / "other")) as child:
        found = os.stat(lock)
        this = found.st_dev, found.st_ino
        others = [(WRITES, pid, *this) for pid in (1, 2**22 + 1)]
        table(fake, (WRITES, child.pid, *this), *others)
        assert held(fake.machine) == {child.pid: lock}
        table(fake, *others, (WAITS, child.pid, *this))
        assert held(fake.machine) == held(fake.machine, sure=True) == {}
        open(str(tmp_path / "other.go"), "w").close()


PART, MOUNTED = os.makedev(0, 37), os.makedev(0, 44)  # of one btrfs


def is_on(monkeypatch, lock, disk, real=os.stat):
    """Whatever disk the tests have, `stat` gives this one for what is beside `lock`."""
    here = real(lock).st_dev

    def stat(*arguments, **more):
        found = real(*arguments, **more)
        if found.st_dev != here:
            return found
        return os.stat_result((*found[:2], disk, *found[3:]))

    monkeypatch.setattr(packages.os, "stat", stat)


def with_disk(path, disk, number=None):
    """What the kernel says of an open file, had it that disk, and that number."""
    with open(path, "rb") as f:
        says = f.read()
    there = f" {os.major(disk):02x}:{os.minor(disk):02x}:".encode()
    number = b"\\1" if number is None else str(number).encode()
    row = rb" [0-9a-f]+:[0-9a-f]+:([0-9]+)(?= )"
    return io.BytesIO(re.sub(row, lambda f: f.expand(there + number), says))


def mounts(
    monkeypatch,
    id_says=b"mnt_id:\t7\n",
    row=b"7 1 0:44 / / - btrfs x\n",
    number=None,
):
    """As a system says where a file is; `row` is None when it does not answer."""

    def opens(path, *how, **more):
        if "/fdinfo/" in str(path) and "/self/" not in path:
            return with_disk(path, MOUNTED, number)
        if str(path).startswith("/proc/self/fdinfo/"):
            return io.BytesIO(b"pos:\t0\n" + id_says)
        if path == "/proc/self/mountinfo":
            if row is None:
                raise PermissionError(13, "Permission denied")
            assert how == ("rb",)  # the name of a mount can be no text
            return io.BytesIO(b"6 1 0:43 / /home/x/\xff - fuse x\n" + row)
        return open(path, *how, **more)

    monkeypatch.setattr(packages, "open", opens, raising=False)


@pytest.mark.parametrize(
    "says, counts",
    [
        ({}, True),  # the table and the mounts say 0:44, and `stat` another number
        ({"row": b"7 1 0:45 / / - btrfs x\n"}, False),
        ({"id_says": b""}, True),  # an old kernel: it can be
        ({"row": b""}, True),
        ({"row": None}, True),
    ],
)
def test_a_disk_that_has_two_numbers(fake, lock, tmp_path, monkeypatch, says, counts):
    is_on(monkeypatch, lock, PART)
    with worker(str(tmp_path / "other")) as child:
        table(fake, (WRITES, child.pid, MOUNTED, os.stat(lock).st_ino))
        mounts(monkeypatch, **says)
        assert held(fake.machine) == ({child.pid: lock} if counts else {})
        monkeypatch.undo()
        open(str(tmp_path / "other.go"), "w").close()


def test_a_disk_that_is_a_device(fake, lock, monkeypatch):
    """It has one number, and the mounts are not asked."""
    disk, number = os.makedev(252, 0), os.stat(lock).st_ino
    is_on(monkeypatch, lock, disk)
    monkeypatch.setattr(packages, "_disk_of", lambda _: pytest.fail("it was asked"))
    monkeypatch.setattr(
        packages,
        "open",
        lambda path, *how, **more: (
            with_disk(path, disk) if "/fdinfo/" in path else open(path, *how, **more)
        ),
        raising=False,
    )
    with worker(lock) as child:
        for row, one in ((disk, {child.pid: lock}), (MOUNTED, {})):
            table(fake, (WRITES, child.pid, row, number))
            assert held(fake.machine) == one
            assert held(fake.machine, sure=True) == {child.pid: lock}  # by its files
        monkeypatch.undo()
        open(lock + ".go", "w").close()


def test_a_file_with_the_same_number_on_another_disk(fake, lock, tmp_path):
    """Anybody can make one, in a directory of their own that is in memory."""
    with worker(str(tmp_path / "other")) as child:
        found = os.stat(lock)
        table(fake, (WRITES, child.pid, found.st_dev + 1, found.st_ino))
        assert held(fake.machine) == held(fake.machine, sure=True) == {}
        open(str(tmp_path / "other.go"), "w").close()


def test_one_that_ends_while_it_is_looked_at(fake, lock, monkeypatch):
    fake.write("etc/locks", "")
    object.__setattr__(fake.machine, "locks", fake.path("etc/locks"))
    with worker(lock) as child:

        def ended(path):
            raise FileNotFoundError(2, "No such file or directory", path)

        monkeypatch.setattr(packages.os, "listdir", ended)
        monkeypatch.setattr(packages, "below", lambda: ({child.pid: 1}, True))
        assert held(fake.machine, sure=True) == {}
        monkeypatch.undo()
        monkeypatch.setattr(packages.os, "readlink", ended)
        assert held(fake.machine, sure=True) == {}
        monkeypatch.undo()
        open(lock + ".go", "w").close()


# --- a session that was killed --------------------------------------------------------

# Never the number of these tests themselves: what has it is killed.
AUDIT = 4_000_000_001


def audits(monkeypatch, numbers, elsewhere=()):
    """`elsewhere`: those that root has put in another unit."""
    monkeypatch.setattr(processes, "_session_of", numbers.get)
    monkeypatch.setattr(processes, "ends_with_sessions", lambda p: p not in elsewhere)


def runs(monkeypatch, numbers):
    """`numbers` says who is there, each time it is asked. None of them is dead."""
    monkeypatch.setattr(processes, "_numbers", lambda: set(numbers()))
    monkeypatch.setattr(processes, "started_at", lambda pid: 1)
    # None of them has the number of these tests: a look leaves that one out.
    monkeypatch.setattr(processes.os, "getpid", lambda: 0)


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


def look_after_look(whose, each, most=50):
    """Of each one: how many were told, and at which look nothing was left, or None."""
    ending, left = processes.Ending(whose), set(each)
    ended = {}
    for look in range(1, most + 1):
        gone = ending.look(left) if left else set()
        ended |= {one: (ending.many[one], look) for one in gone}
        left -= gone
    return ended | {one: (ending.many[one], None) for one in left}


def end_those(is_one, most=50):
    many, look = look_after_look(lambda pid, *_: is_one(pid) or None, {True}, most)[
        True
    ]
    return many, look is not None


def end_audit(number, most=50):
    many, look = look_after_look(processes.killed_session, {number}, most)[number]
    return many, look is not None


def test_whether_the_audit_gives_a_number(tmp_path, monkeypatch):
    """The first process has none: whoever asks for one gets it. It has one, as in a
    container that was started from a login: a process of ours tries."""
    files = {
        "/proc/1/sessionid": tmp_path / "first",
        "/proc/self/sessionid": tmp_path / "ours",
        "/proc/self/loginuid": tmp_path / "login",
    }
    first, ours, login = files.values()
    monkeypatch.setattr(
        processes, "open", lambda path, mode="r": open(files[path], mode), raising=False
    )

    def here():  # what the new process does, in this one
        codes = []

        def leaves(status):
            codes.append(status)
            raise SystemExit

        with monkeypatch.context() as patch, pytest.raises(SystemExit):
            patch.setattr(os, "fork", lambda: 0)
            patch.setattr(os, "_exit", leaves)
            processes.gives_a_number()
        return codes[0]

    assert not processes.gives_a_number()  # a kernel without audit
    first.write_text(str(processes.NO_AUDIT))
    assert processes.gives_a_number()
    first.write_text("7")
    ours.write_text("7")
    assert not processes.gives_a_number() and here() == 1  # nothing changed
    login.unlink()
    login.symlink_to(ours)
    assert processes.gives_a_number()
    ours.write_text("7")
    assert here() == 0 and ours.read_text() == str(os.getuid())
    login.unlink()
    login.mkdir()
    assert not processes.gives_a_number()  # it may not


def left(fake):
    """What a killed session leaves: its place, its way back, a program."""
    place = Places(fake.machine.run, fake.top, os.getuid()).take(3, 1, "A" * 43)
    place.add(user="shell-seb", audit=AUDIT)
    os.close(place._fd)
    wayback.WayBack(fake.machine, reference.SESSION)._listener.close()
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


@pytest.mark.parametrize("wrong", ["nothing", "one", "the list"])
def test_who_of_killed_sessions_may_be_waited_for(monkeypatch, wrong):
    """All that have the number of one, in whatever unit, with the moment they began. One
    that ended meanwhile is no error, and one that cannot be read hides no other: it
    says so. The one of another unit is not ended for all that."""
    numbers = {5: AUDIT, 6: AUDIT + 1, 7: AUDIT + 2, 8: AUDIT, 9: AUDIT, 10: AUDIT}
    audits(monkeypatch, numbers, elsewhere=[8])
    began = {5: 50, 6: 60, 7: 70, 8: 80, 10: 100}  # 9 ended

    def numbers_of(pid):
        if pid == 11:
            raise ProcessLookupError(3, "No such process")
        if pid == 5 and wrong == "one":
            raise PermissionError(13, "Permission denied")
        return numbers.get(pid)

    def there():
        if wrong == "the list":
            raise OSError(24, "Too many open files")
        return [5, 6, 7, 8, 9, 10, 11, 12]

    monkeypatch.setattr(processes, "_session_of", numbers_of)
    monkeypatch.setattr(processes, "_numbers", there)
    monkeypatch.setattr(processes, "started_at", began.get)
    all_of_them = {5: (AUDIT, 50), 6: (AUDIT + 1, 60), 8: (AUDIT, 80), 10: (AUDIT, 100)}
    if wrong == "one":
        del all_of_them[5]
    found = processes.of_killed({AUDIT, AUDIT + 1})
    assert found == ({} if wrong == "the list" else all_of_them, wrong == "nothing")
    assert processes.killed_session(8, {}, {AUDIT}) is None


def test_one_that_runs_is_found_by_the_real_table(monkeypatch):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        audits(monkeypatch, {child.pid: AUDIT})
        found = processes.of_killed({AUDIT})
        assert found == ({child.pid: (AUDIT, processes.started_at(child.pid))}, True)
    finally:
        child.kill()
        child.wait()


def test_what_a_killed_session_left_is_ended(fake, monkeypatch):
    open_one = Places(fake.machine.run, fake.top, os.getuid()).take(3, 2, "B" * 43)
    open_one.add(audit=AUDIT + 1)
    child, lines = left(fake), []
    alive = wayback.WayBack(fake.machine, reference.SESSION[:-1] + "0")
    audits(monkeypatch, {child.pid: AUDIT, os.getpid(): AUDIT})
    before = os.getcwd()
    try:
        assert cleaner.reap(fake.machine, lines.append) == 0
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
    assert cleaner.reap(fake.machine, print) == 0
    assert child.wait(20) == -signal.SIGKILL and os.stat(where).st_size == 0


def test_one_that_the_kernel_holds_does_not_stop_us(monkeypatch):
    signals, there = [], [5, 6]
    audits(monkeypatch, {5: AUDIT})
    runs(monkeypatch, lambda: there)
    monkeypatch.setattr(processes, "signal_one", lambda *a: not signals.append(a))
    assert end_audit(AUDIT, 5) == (1, False)
    assert {a[:2] for a in signals} == {(5, signal.SIGKILL)}
    # It ended: no more waiting.
    monkeypatch.setattr(processes, "signal_one", lambda *_: there.remove(5) or True)
    assert end_audit(AUDIT) == (1, True)


def test_one_in_another_unit_is_not_ended_by_its_number(monkeypatch):
    signals, there = [], [5, 6]
    audits(monkeypatch, {5: AUDIT, 6: AUDIT}, elsewhere={6})
    runs(monkeypatch, lambda: there)
    monkeypatch.setattr(
        processes,
        "signal_one",
        lambda pid, *_: signals.append(pid) or not there.remove(pid),
    )
    assert end_audit(AUDIT) == (1, True) and signals == [5]


def test_what_another_unit_started_is_not_ended_by_its_number(monkeypatch):
    """`systemd-run --scope` keeps the session's number, and a login that a script of
    it makes (`su -`) goes to a unit like that of a session. 7 is one of ours, 8 is of
    the scope, 9 its login and 10 what that one runs. When 8 has ended, nothing says
    any more who made the login."""
    signals, there = [], [7, 9, 10]
    parents = {7: 1, 8: 7, 9: 8, 10: 9, 1: 0}
    audits(monkeypatch, dict.fromkeys(range(7, 12), AUDIT), elsewhere={8})
    runs(monkeypatch, lambda: there)

    def fields(pid):
        if pid not in parents:
            raise FileNotFoundError(2, "No such file or directory")
        return [b"S", b"%d" % parents[pid], *[b"0"] * 17, b"1"]

    monkeypatch.setattr(processes, "_fields", fields)
    monkeypatch.setattr(
        processes,
        "signal_one",
        lambda pid, *_: signals.append(pid) or not there.remove(pid),
    )
    assert end_audit(AUDIT) == (1, True) and signals == [7]
    del parents[8]
    parents[9] = 1
    there.append(11)  # and one that ends while it is asked who made it
    assert end_audit(AUDIT) == (3, True) and signals == [7, 9, 10, 11]


def tree(monkeypatch, parents, elsewhere=()):
    """These processes, by number, with who started each, all of one session. The
    questions that they are asked, in a list."""
    asked = []

    def session_of(pid):
        asked.append(pid)
        return AUDIT if pid in parents else 1

    def fields(pid):
        if pid not in parents:
            raise FileNotFoundError(2, "No such file or directory")
        return [b"S", b"%d" % parents[pid], *[b"0"] * 17, b"1"]

    audits(monkeypatch, {}, elsewhere)
    runs(monkeypatch, lambda: parents)
    monkeypatch.setattr(processes, "_session_of", session_of)
    monkeypatch.setattr(processes, "_fields", fields)
    return asked


@pytest.mark.parametrize("step", [-1, 1], ids=["the oldest first", "the newest first"])
def test_a_deep_tree_of_another_unit_costs_one_way_up(monkeypatch, step):
    """1,500 programs, each started by the one before. The way up is walked once in a
    look, not once for each."""
    parents = {pid: pid + step for pid in range(100, 1600)}
    top = 99 if step < 0 else 1600
    parents[top] = 1
    asked = tree(monkeypatch, parents, {top})
    assert end_audit(AUDIT) == (0, True)
    assert len(asked) < 2.1 * 1500 * processes.QUIET_LOOKS


def test_a_deep_tree_of_ours_costs_little_more(monkeypatch):
    """Each is asked again before its signal, with all those above it. The oldest is
    told first, and those below one that ended have the first process above them.
    Around 8192, where the order of a set is not that of its numbers."""
    parents = {8000: 1, **{pid: pid - 1 for pid in range(8001, 9500)}}
    asked, told = tree(monkeypatch, parents), []

    def signal_one(pid, _, is_one):
        assert is_one(pid)
        told.append(pid)
        del parents[pid]
        if pid + 1 in parents:
            parents[pid + 1] = 1
        return True

    monkeypatch.setattr(processes, "signal_one", signal_one)
    assert end_audit(AUDIT) == (1500, True) and len(asked) < 6 * 1500
    assert told == list(range(8000, 9500))


def test_what_one_look_found_is_not_believed_by_the_next(monkeypatch):
    """8 is in another unit, and 9 below it stays with it. Then 8 ends."""
    parents, signals = {8: 1, 9: 8}, []
    tree(monkeypatch, parents, {8})
    looks = []

    def there():
        looks.append(1)
        if len(looks) == 2:
            del parents[8]
            parents[9] = 1
        return parents

    runs(monkeypatch, there)
    monkeypatch.setattr(
        processes, "signal_one", lambda pid, *_: signals.append(pid) or parents.pop(pid)
    )
    assert end_audit(AUDIT) == (1, True) and signals == [9]


@pytest.mark.parametrize("asked", [8, 9], ids=["the one above", "the one below"])
@pytest.mark.parametrize("ends", [7, 8])
def test_one_that_ends_while_the_last_look_is_made(monkeypatch, ends, asked):
    """7 is in another unit, 8 is below it, 9 below that one. What a look found first
    is what it says of the other too, but not when it ended meanwhile."""
    parents, signals, last, other = {7: 1, 8: 7, 9: 8}, [], [], 17 - asked
    tree(monkeypatch, parents, {7})
    fields, session_of = processes._fields, processes._session_of

    def there():
        last.append(0)
        return parents

    def then(pid):
        # After the first of the two was asked, which asks those above it, and before
        # the other is.
        last[-1] += pid == other
        if last[-1] == asked - 7 and len(last) == processes.QUIET_LOOKS:
            if ends in parents and pid == other:
                del parents[ends]
                parents[ends + 1] = 1
        return session_of(pid)

    runs(monkeypatch, there)
    order = [7, asked, other]
    monkeypatch.setattr(processes, "sorted", lambda some, key: order, raising=False)
    monkeypatch.setattr(processes, "_fields", fields)
    monkeypatch.setattr(processes, "_session_of", then)
    monkeypatch.setattr(
        processes, "signal_one", lambda pid, *_: signals.append(pid) or parents.pop(pid)
    )
    many, clean = end_audit(AUDIT)
    left = {7: [8, 9], 8: [9]}[ends]
    assert (many, clean, sorted(signals)) == (len(left), True, left)


@pytest.mark.parametrize("where", ["its own unit", "a login below it"])
def test_a_program_at_work_in_another_unit_costs_no_look(monkeypatch, where):
    """7 is in another unit, and starts and ends others all the time, as `dnf` does.
    That says nothing of those that stay: a place of which nothing is left is free, and
    not taken for as long as 7 works."""
    parents, looks, elsewhere = {7: 1, 8: 7}, [], {7}
    tree(monkeypatch, parents, elsewhere)

    def there():
        looks.append(100 + len(looks))
        assert len(looks) < 9, "the place is taken for as long as 7 works"
        parents[looks[-1]] = 8
        if where == "its own unit":
            elsewhere.add(looks[-1])
        return parents

    moved = processes._moved

    def at_the_end(known):
        del parents[looks[-1]]  # it was there when the look asked it
        return moved(known)

    runs(monkeypatch, there)
    monkeypatch.setattr(processes, "_moved", at_the_end)
    assert end_audit(AUDIT) == (0, True) and len(looks) == processes.QUIET_LOOKS


def test_one_that_leaves_its_child_behind_costs_one_look(monkeypatch):
    """A login below another unit's program starts one that starts one, and ends: the
    last has no parent that says whose it is. It is ended, and the place of another
    session, of which nothing is left, does not wait for it: what is not sure of one
    says nothing of the other."""
    parents, looks, signals = {7: 1, 8: 7}, [], []
    tree(monkeypatch, parents, {7})
    runs(monkeypatch, lambda: looks.append(1) or parents)
    moved = processes._moved

    def at_the_end(known):
        if len(looks) == 2:
            del parents[9]
            parents[10] = 1
        return moved(known)

    parents.update({9: 8, 10: 9})
    monkeypatch.setattr(processes, "_moved", at_the_end)
    monkeypatch.setattr(
        processes, "signal_one", lambda pid, *_: signals.append(pid) or parents.pop(pid)
    )
    free = look_after_look(processes.killed_session, {AUDIT, AUDIT + 1})
    assert signals == [10] and free == {AUDIT + 1: (0, 3), AUDIT: (1, 7)}


def test_one_that_cannot_be_asked_again_may_have_moved(monkeypatch):
    known = {(8, b"1"): (AUDIT, False, b"7"), (9, b"1"): (AUDIT, True, b"8")}
    tree(monkeypatch, {8: 7})
    assert not processes._moved(known)
    tree(monkeypatch, {8: 1})
    assert processes._moved(known) == {AUDIT}
    assert not processes._moved({(8, b"2"): (AUDIT, False, b"7")})  # that one ended

    def full(_):
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(processes, "_fields", full)
    assert processes._moved(known) == {AUDIT}


def test_who_started_it_is_asked_again_before_the_signal(monkeypatch):
    """Root puts 8 in another unit after 9, below it, was looked at."""
    elsewhere = set()
    tree(monkeypatch, {9: 8, 8: 1}, elsewhere)
    answers = []

    def signal_one(pid, _, is_one):
        elsewhere.add(8)
        answers.append((pid, is_one(pid)))
        return False

    monkeypatch.setattr(processes, "signal_one", signal_one)
    runs(monkeypatch, lambda: [9])
    assert end_audit(AUDIT) == (0, True) and answers == [(9, False)]


def test_an_error_about_one_session_is_that_one_s_alone(monkeypatch):
    """What could not be asked of 6 may be anybody's."""
    audits(monkeypatch, {5: AUDIT})
    runs(monkeypatch, lambda: [5, 6])

    def denied(*_):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(processes, "signal_one", denied)
    numbers = {AUDIT, AUDIT + 1}
    answers = look_after_look(processes.killed_session, numbers)
    assert answers == {AUDIT: (0, None), AUDIT + 1: (0, 3)}

    monkeypatch.setattr(
        processes, "_session_of", lambda pid: denied() if pid == 6 else None
    )
    answers = look_after_look(processes.killed_session, numbers)
    assert answers == {AUDIT: (0, None), AUDIT + 1: (0, None)}


def test_only_who_was_stopped_goes_on(monkeypatch):
    """One that could not be held got no signal, and may have been stopped by somebody
    else. 10 is a sudo of the session, 11 its command's, 12 the unit that it is in."""
    went_on, signals = [], []

    def signal_one(pid, number, *_):
        if pid == 11:
            raise OSError(24, "Too many open files")
        signals.append((pid, number))
        return True

    def goes_on(pid, number, _):
        went_on.append((pid, number))
        return False

    monkeypatch.setattr(processes, "signal_one", signal_one)
    monkeypatch.setattr(processes, "_signal_seen", goes_on)
    monkeypatch.setattr(processes, "_hands_on", lambda pid, _: [pid, 11, 12])
    monkeypatch.setattr(processes, "started_at", lambda pid: 7)
    ending = processes.Ending(lambda *_: AUDIT)
    with pytest.raises(OSError, match="Too many"):
        ending._tell(AUDIT, 10, 7)
    assert signals == [(10, signal.SIGSTOP)]
    assert went_on == [(10, signal.SIGCONT)]


def test_who_was_stopped_goes_on_after_a_ctrl_c(monkeypatch):
    """One that comes right after the signal, before it is known that it was sent."""
    went_on = []

    def signal_one(pid, *_):
        raise KeyboardInterrupt

    def goes_on(pid, number, _):
        went_on.append((pid, number))
        return False

    monkeypatch.setattr(processes, "signal_one", signal_one)
    monkeypatch.setattr(processes, "_signal_seen", goes_on)
    monkeypatch.setattr(processes, "_hands_on", lambda pid, _: [pid, 11])
    monkeypatch.setattr(processes, "started_at", lambda pid: 7)
    with pytest.raises(KeyboardInterrupt):
        processes.Ending(lambda *_: AUDIT)._tell(AUDIT, 10, 7)
    assert went_on == [(10, signal.SIGCONT)]


def cannot(error):
    def asked(*_):
        raise error

    return asked


@pytest.mark.parametrize("what", ["where it is", "who started it", "where that one is"])
def test_one_of_whom_not_all_can_be_read_is_its_session_s(monkeypatch, what):
    """Its number was read: whatever cannot be after that, on the way up too, says
    nothing of another session. And it is not looked at without a rest for that."""
    tree(monkeypatch, {6: 5, 5: 1})
    denied = cannot(PermissionError(13, "Permission denied"))
    if what == "who started it":
        monkeypatch.setattr(processes, "_fields", denied)
    else:
        who = 6 if what == "where it is" else 5
        monkeypatch.setattr(
            processes, "ends_with_sessions", lambda p: p != who or denied()
        )
    monkeypatch.setattr(processes, "signal_one", lambda *_: True)
    ending, each, free = (
        processes.Ending(processes.killed_session),
        {AUDIT, AUDIT + 1},
        [],
    )
    for _ in range(6):
        free.append(ending.look(each))
        each -= free[-1]
    assert free == [set(), set(), {AUDIT + 1}, set(), set(), set()]
    assert ending.still


def test_a_chain_of_one_session_delays_no_other(monkeypatch):
    """A new one in each look, that ended after its number was read. It may have
    started the next: no rest, for its own session."""
    looks = []
    tree(monkeypatch, {pid: 1 for pid in range(100, 200)})
    runs(monkeypatch, lambda: looks.append(1) or [99 + len(looks)])
    gone = cannot(ProcessLookupError(3, "No such process"))
    monkeypatch.setattr(processes, "ends_with_sessions", gone)
    ending, each, free = (
        processes.Ending(processes.killed_session),
        {AUDIT, AUDIT + 1},
        [],
    )
    for _ in range(5):
        free.append(ending.look(each))
        each -= free[-1]
        assert not ending.still
    assert free == [set(), set(), {AUDIT + 1}, set(), set()]


def test_a_place_that_is_nearly_free_does_not_wait_for_signals(monkeypatch):
    """700 programs of one, all found after nothing was found of another: to signal
    each can take long. They wait for two looks, and no longer."""
    looks, signals = [], []
    audits(monkeypatch, dict.fromkeys(range(100, 800), AUDIT))
    runs(monkeypatch, lambda: range(100, 800) if len(looks) > 1 else [])
    ending = processes.Ending(processes.killed_session)
    monkeypatch.setattr(processes, "signal_one", lambda *a: signals.append(a[0]) or 1)
    each, told = {AUDIT, AUDIT + 1}, []
    for _ in range(5):
        looks.append(1)
        each -= ending.look(each)
        told.append(len(signals))
    assert told == [0, 0, 0, 700, 700] and each == {AUDIT}
    assert signals == [*range(100, 800)]


def test_one_that_has_ended_is_not_nearly_free(monkeypatch):
    """Nothing is left of the first, and it stays in the list, for its place cannot be
    emptied: what is found of another is told at once, and there is a rest."""
    there, signals = [], []
    audits(monkeypatch, {5: AUDIT + 1})
    runs(monkeypatch, lambda: there)
    monkeypatch.setattr(processes, "signal_one", lambda *a: signals.append(a[0]) or 1)
    ending = processes.Ending(processes.killed_session)
    ended = [ending.look({AUDIT}) for _ in range(5)]
    assert ended == [set(), set(), {AUDIT}, {AUDIT}, {AUDIT}] and ending.still
    there.append(5)
    assert ending.look({AUDIT, AUDIT + 1}) == {AUDIT} and signals == [5]


def test_places_that_are_never_free_hold_up_no_signal(monkeypatch):
    """Two others, each with a new program at each second look: one of them is nearly
    free each time."""
    looks, signals = [0], []
    numbers = {5: AUDIT}
    numbers |= {1000 + n: AUDIT + 1 + n % 2 for n in range(20)}
    audits(monkeypatch, numbers)
    runs(monkeypatch, lambda: [5, 1000 + looks[0]] if looks[0] else [1000])
    ending = processes.Ending(processes.killed_session)
    monkeypatch.setattr(processes, "signal_one", lambda *a: signals.append(a[0]) or 1)
    for _ in range(8):
        assert not ending.look({AUDIT, AUDIT + 1, AUDIT + 2})
        looks[0] += 1
    assert 5 in signals


def test_who_is_found_is_told_at_once(monkeypatch):
    """A chain: each of it starts the next one and ends, a moment later. When it is
    asked it is there, and when the whole list was read it is not."""
    clock, first = [0], 1000
    many = 200  # others, that are asked too

    def lives(pid):
        """Each of the chain for as long as half of the list is read."""
        return pid < first or (pid - first) == clock[0] // (many // 2)

    def there():
        last = first + clock[0] // (many // 2)
        return [*range(100, 100 + many), last] if chain else range(100, 100 + many)

    def session_of(pid):
        clock[0] += 1
        if not lives(pid):
            raise ProcessLookupError(3, "No such process")
        return AUDIT if pid >= first else 1

    def signal_one(pid, *_):
        if lives(pid):
            chain.clear()
            return True
        return False

    chain = [1]
    audits(monkeypatch, {})
    runs(monkeypatch, there)
    monkeypatch.setattr(processes, "_session_of", session_of)
    monkeypatch.setattr(processes, "signal_one", signal_one)
    assert end_audit(AUDIT) == (1, True)


@pytest.mark.parametrize("step", [-1, 1], ids=["the oldest first", "the newest first"])
def test_one_that_the_kernel_holds_is_told_once(monkeypatch, step):
    """300 of a killed session, each started by the one before, that do not end, and
    nine places of which nothing is left."""
    parents, signals = {pid: pid + step for pid in range(100, 400)}, []
    parents[99 if step < 0 else 400] = 1
    tree(monkeypatch, parents)
    monkeypatch.setattr(
        processes,
        "signal_one",
        lambda pid, _, is_one: signals.append(pid) or is_one(pid),
    )
    ended = look_after_look(processes.killed_session, {*range(AUDIT, AUDIT + 10)}, 5)
    assert ended.pop(AUDIT) == (301, None)
    assert len(ended) == 9 and set(ended.values()) == {(0, 3)}
    assert len(signals) == len(set(signals)) == 301


def test_a_new_one_with_the_number_of_one_that_was_told(monkeypatch):
    parents, looks, signals = {5: 1}, [], []
    tree(monkeypatch, parents)

    def there():
        looks.append(1)
        if len(looks) == 5:
            parents.clear()
        return parents

    runs(monkeypatch, there)
    monkeypatch.setattr(processes, "started_at", lambda pid: 1 + len(looks) // 3)
    monkeypatch.setattr(processes, "signal_one", lambda *a: signals.append(a[0]) or 1)
    assert end_audit(AUDIT) == (2, True) and signals == [5, 5]


def test_a_look_that_fails_does_not_find_nobody(monkeypatch):
    """Of the list, or of one process: what is not known is not said to have ended."""

    def full(*_, **__):
        raise OSError(24, "Too many open files")

    with monkeypatch.context() as patch:
        patch.setattr(processes, "open", full, raising=False)
        assert end_audit(AUDIT) == (0, False)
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

    def is_one(pid):
        return full() if pid == 5 else True

    assert end_those(is_one) == (0, False) and set(signals) == {6}


@pytest.mark.parametrize("looks, gone", [(5, True), (10**9, False)])
def test_a_command_waits_for_an_end_no_longer_than_it_may(monkeypatch, looks, gone):
    """`shell remove`: it says so then, and root types it again."""
    asked = []

    def numbers():
        asked.append(1)
        return [5] if len(asked) < looks else []

    runs(monkeypatch, numbers)
    monkeypatch.setattr(processes, "signal_one", lambda *_: True)
    limit = 20 if gone else 0.1
    assert processes.end_those(lambda pid: pid == 5, limit) is gone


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
    assert end_audit(AUDIT) == (1, True)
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
    assert end_audit(AUDIT) == (0, False)
    # It stopped by itself. One of the others that ends is not one of a chain.
    looks = []
    runs(monkeypatch, lambda: looks.append(1) or [7])

    def gone(pid):
        return session_of(8) if len(looks) == 2 else False

    assert end_those(gone) == (0, True) and len(looks) == 3


@pytest.mark.parametrize("why", ["its session was killed since", "it is another"])
def test_who_was_nobody_s_is_new_again(monkeypatch, why):
    """A process was asked, and is of none of them. One of a session that was open until
    now, or a new one that has its number, can be: when it ends before it says so, that
    look found nothing for sure."""
    there, ended, each = {5, 7}, set(), {AUDIT}

    def whose(pid, *_):
        if pid in ended:
            raise ProcessLookupError(3, "No such process")

    runs(monkeypatch, lambda: there)
    ending = processes.Ending(whose)
    assert ending.look(each) == set()
    if why == "it is another":
        there.remove(5)
        assert ending.look(each) == set()
        there.add(5)
    else:
        each = {AUDIT, AUDIT + 1}
    ended.add(5)
    assert ending.look(each) == set()
    there.remove(5)
    looks = [ending.look(each) for _ in range(processes.QUIET_LOOKS)]
    assert looks == [set()] * (processes.QUIET_LOOKS - 1) + [each]


def test_a_dead_one_counts_once(monkeypatch):
    """What it started may be newer than the look. Its parent may never take it."""
    looks = []
    runs(monkeypatch, lambda: looks.append(1) or [5])
    audits(monkeypatch, {5: AUDIT})
    monkeypatch.setattr(processes, "started_at", lambda pid: None)
    assert end_audit(AUDIT) == (0, True)
    assert len(looks) == 1 + processes.QUIET_LOOKS


def test_a_chain_is_never_said_over_while_it_lives(monkeypatch):
    """A real one: none of it is our child, and each lives for a moment. It ends by
    itself after two seconds. Whether we end it before that is a race, and nothing is
    asked about it here. A test before this one can have made us keep them: the dead
    would stay, with their name."""
    kernel._libc.prctl(kernel.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
    name = f"rs-{uuid.uuid4().hex[:12]}"  # a comm has 15 characters
    text = (
        "import os, time\n"
        f"open('/proc/self/comm', 'w').write('{name}')\n"
        "until = time.monotonic() + 2\n"
        "while time.monotonic() < until:\n"
        "    if os.fork():\n"
        "        os._exit(0)\n"
        "    os.setsid()\n"
    )

    def is_one(pid, *_):
        with open(f"/proc/{pid}/comm") as f:
            return f.read() == name + "\n" or None

    # Each of them has the one end, and the kernel says when nobody has it any more.
    ours, theirs = os.pipe()
    try:
        subprocess.run(
            [sys.executable, "-c", text], timeout=20, pass_fds=(theirs,), check=True
        )
        os.close(theirs)
        lives = select.poll()
        lives.register(ours, 0)
        ending, looks = processes.Ending(is_one), 0
        while not ending.look({True}):
            looks += 1
            assert looks < 100_000  # it ended long ago
        assert lives.poll(0) == [(ours, select.POLLHUP)]
    finally:
        os.close(ours)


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


def test_a_number_is_another_s_before_the_signal(monkeypatch):
    """It ends right after it was asked, and a stranger gets its number at once. No
    test can choose who gets one: here it is a stand-in, the two are real."""
    asked, stranger = traceable("time.sleep(60)"), traceable("time.sleep(60)")
    has, syscall, kill = {4711: asked.pid}, kernel._libc.syscall, os.kill

    class Libc:
        def syscall(self, call, first, *rest):
            return syscall(call, has.get(first, first), *rest)

    monkeypatch.setattr(kernel, "_libc", Libc())
    monkeypatch.setattr(kernel.os, "kill", lambda pid, *a: kill(has.get(pid, pid), *a))

    def is_one(pid):
        asked.kill()
        asked.wait()
        has[pid] = stranger.pid
        return True

    assert not kernel.signal_one(4711, signal.SIGKILL, is_one)
    assert stranger.poll() is None
    assert kernel.signal_one(4711, signal.SIGKILL, lambda pid: True)
    assert stranger.wait(20) == -signal.SIGKILL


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


def test_one_that_holds_has_two_seconds(monkeypatch):
    """Then it is ended, the one that it held got no signal, and nobody waits."""
    assert kernel.TRACE_LIMIT == 2.0
    monkeypatch.setattr(kernel, "TRACE_LIMIT", 0.2)
    monkeypatch.setattr(kernel, "PIDFD_OPEN", 0xFFFF)
    child = traceable("time.sleep(60)")
    before = children()
    began = time.monotonic()
    with pytest.raises(OSError, match="could not be held"):
        kernel.signal_one(child.pid, signal.SIGKILL, lambda pid: time.sleep(60))
    assert 0.2 <= time.monotonic() - began < 10
    assert children() == before and child.poll() is None
    child.kill()
    child.wait()


def test_a_child_that_the_kernel_holds_is_not_waited_for(monkeypatch):
    signals = []
    monkeypatch.setattr(kernel.os, "waitpid", lambda pid, how: (0, 0))
    monkeypatch.setattr(kernel.os, "kill", lambda *a: signals.append(a))
    began = time.monotonic()
    assert kernel.wait_for(4711, 0.1) is None
    assert time.monotonic() - began < 5 and set(signals) == {(4711, signal.SIGKILL)}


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
    gc.collect()  # what earlier tests left is closed now, not in the middle
    before = set(os.listdir("/proc/self/fd"))
    answers = iter([True, False])
    runs(monkeypatch, lambda: [stranger.pid])

    def is_one(pid):
        return next(answers, False)

    assert end_those(is_one) == (0, True)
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
    assert end_those(lambda pid: len(looks) == 3) == (0, True)
    assert len(looks) == 3 + processes.QUIET_LOOKS


def test_one_that_starts_another_and_ends_is_found(monkeypatch):
    """It was between two looks: the list of the first one did not have it yet."""
    there = iter([[], [], [5]])
    signals = []
    audits(monkeypatch, {5: AUDIT})
    runs(monkeypatch, lambda: next(there, []))
    monkeypatch.setattr(processes, "signal_one", lambda *a: not signals.append(a))
    assert end_audit(AUDIT) == (1, True) and signals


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
    assert end_audit(AUDIT) == (1, True)
    assert child.wait(20) == -signal.SIGKILL


def test_the_dead_when_there_is_no_child(monkeypatch):
    def none(*_):
        raise ChildProcessError

    monkeypatch.setattr(os, "waitid", none)
    assert processes.take_away_others() is False


def test_whose_process_it_is():
    assert processes.accounts_of(os.getpid())[:3] == list(os.getresuid())
    with pytest.raises(processes.GONE):  # it ended meanwhile
        processes.accounts_of(2**22 + 1)
