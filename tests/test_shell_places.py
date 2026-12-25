"""The places of the sessions, as `remove` finds them."""

import os
import subprocess
import sys
import threading
import time

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import places as module
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.places import Places

KEY = "A" * 43
# Another process, as a session is for `remove`: it locks a file and says so.
HOLDS = """
import fcntl, sys
held = open(sys.argv[1], "a+")
fcntl.flock(held, fcntl.LOCK_EX)
print("held", flush=True)
sys.stdin.read()
"""


@pytest.fixture
def run(tmp_path):
    os.chmod(tmp_path, 0o755)
    return str(tmp_path)


def places(run):
    return Places(run, run, os.getuid())


def free(every, audit=77, ends=None):
    return every.free(1, {audit}, ends)


def text(run, number):
    with open(f"{run}/places/{number}", encoding="ascii") as f:
        return f.read()


class Holder:
    def __init__(self, path):
        self.process = subprocess.Popen(
            [sys.executable, "-c", HOLDS, path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def __enter__(self):
        assert self.process.stdout.readline() == b"held\n"

    def __exit__(self, *_):
        self.process.communicate()


def test_what_a_place_says_is_frozen(run):
    """`remove` of another version reads it."""
    place = places(run).take(3, 4711, KEY)
    assert text(run, 1) == f"pid 4711\nkey {KEY}\n"
    place.add(user="shell-seb")
    assert text(run, 1) == f"pid 4711\nkey {KEY}\nuser shell-seb\n"
    assert os.stat(f"{run}/places").st_mode & 0o777 == 0o700
    assert os.stat(f"{run}/places/1").st_mode & 0o777 == 0o600
    place.leave()
    assert text(run, 1) == ""


def test_as_many_as_there_may_be(run):
    every = places(run)
    taken = [every.take(3, n, KEY) for n in range(3)]
    assert all(taken) and every.take(3, 3, KEY) is None and not every.has_room(3)
    taken[1].leave()
    assert every.has_room(3) and every.take(3, 5, KEY)
    assert text(run, 2) == f"pid 5\nkey {KEY}\n"
    # Root allows fewer now: those above the limit count too.
    taken[0].leave()
    assert not every.has_room(2) and every.take(2, 6, KEY) is None


def test_a_place_belongs_to_the_process_that_locks_it(run):
    every = places(run)
    with Holder(f"{run}/places/1"):
        assert not every.has_room(1) and every.take(1, 1, KEY) is None
    # That process is gone, without a word: whatever the file says is nobody's.
    with open(f"{run}/places/1", "w", encoding="ascii") as f:
        f.write("pid 1\nkey left\nuser shell-old\n" * 9)
    assert every.has_room(1) and every.take(1, 2, KEY)
    assert text(run, 1) == f"pid 2\nkey {KEY}\n"


def test_two_sessions_never_count_at_the_same_time(run, monkeypatch):
    monkeypatch.setattr(module, "WAIT_EACH", 0.0001)
    every = places(run)
    held = os.open(f"{run}/places", os.O_RDONLY)
    module.fcntl.flock(held, module.fcntl.LOCK_EX)
    before = len(os.listdir("/proc/self/fd"))
    with pytest.raises(Unusable, match="stays locked by another process"):
        every.take(3, 1, KEY)
    assert len(os.listdir("/proc/self/fd")) == before
    os.close(held)
    assert every.take(3, 1, KEY)


def killed(run, number, audit, more=""):
    os.makedirs(f"{run}/places", mode=0o700, exist_ok=True)
    with open(f"{run}/places/{number}", "w", encoding="ascii") as f:
        f.write(f"pid 1\nkey {KEY}\naudit {audit}\n{more}")


def test_a_place_that_a_killed_session_left(run):
    """It stays taken until the cleaner frees it, whoever looks and whatever it says."""
    every = places(run)
    killed(run, 1, 77)
    open_one = every.take(3, 1, KEY)
    open_one.add(audit=78)
    assert every.count() == (2, 1, 0) and every.left() == {1: {77}}
    every.say_late(1)
    every.say_late(1)
    assert every.count() == (2, 1, 1) and every.left() == {1: {77}}
    assert text(run, 1) == f"pid 1\nkey {KEY}\naudit 77\nlate 1\n"
    assert not every.has_room(2) and every.take(2, 1, KEY) is None
    assert free(every) and text(run, 1) == ""
    assert every.has_room(2) and "audit 78" in text(run, 2)
    # One of which something still runs, though its program ended by itself.
    open_one.leave(clean=False)
    assert every.left() == {2: {78}}


@pytest.mark.parametrize("now", ["free", "of a session that begins", "open"])
def test_nothing_is_written_in_a_place_that_was_freed_since(run, monkeypatch, now):
    """A cleaner that could not have its turn read it, then the one that has freed it.
    A byte of ours in the line of the audit, and nobody finds what that session left."""
    every = places(run)
    killed(run, 1, 77)
    assert free(every)
    place = None if now == "free" else every.take(3, 1, KEY)
    if now == "open":
        place.add(audit=78)
    before = text(run, 1)
    monkeypatch.setattr(module.os, "pwrite", None)
    every.say_late(1)
    assert text(run, 1) == before


def test_nobody_takes_a_place_while_it_is_written_in(run, monkeypatch):
    every, real, tried = places(run), os.pwrite, []
    killed(run, 1, 77)

    def pwrite(fd, data, at):
        other = os.open(f"{run}/places/1", os.O_RDWR)
        tried.append(module._lock(other))  # as one that takes it
        os.close(other)
        return real(fd, data, at)

    monkeypatch.setattr(module.os, "pwrite", pwrite)
    every.say_late(1)
    assert tried == [False] and every.count() == (1, 1, 1)


def test_nobody_takes_a_place_while_it_is_freed(run):
    """It is emptied last: what is named after its session is taken away before, and
    until then the place is not free."""
    every, tried = places(run), []
    killed(run, 1, 77, "session 0b8f3a52-6c1d-4e7a-9f20-5d3c8e1a7b64\n")

    def ends(session):
        other = os.open(f"{run}/places/1", os.O_RDWR)
        tried.append((session, module._lock(other), every.has_room(1)))
        os.close(other)

    assert free(every, ends=ends) and every.has_room(1)
    assert tried == [("0b8f3a52-6c1d-4e7a-9f20-5d3c8e1a7b64", False, False)]


def test_one_that_only_looks_takes_no_place(run):
    """The opening that counts and the cleaner that reads, at the same moment."""
    every = places(run)
    killed(run, 1, 77)
    looks = os.open(f"{run}/places/1", os.O_RDWR)
    module.fcntl.flock(looks, module.fcntl.LOCK_SH)
    assert every.left() == {1: {77}} and every.count() == (1, 1, 0)
    assert free(every) and every.has_room(1)
    os.close(looks)


@pytest.mark.parametrize("who", ["the session", "the cleaner", "the next one"])
def test_a_place_that_cannot_be_emptied(run, monkeypatch, who):
    """A line in the log, no descriptor is kept, and the others go on."""
    real, lines = os.ftruncate, []

    def ftruncate(fd, size):
        if os.readlink(f"/proc/self/fd/{fd}").endswith("/places/1"):
            raise OSError(5, "Input/output error")
        real(fd, size)

    every = Places(run, run, os.getuid(), lines.append)
    place = every.take(3, 1, KEY)
    place.add(audit=77)
    monkeypatch.setattr(module.os, "ftruncate", ftruncate)
    before = len(os.listdir("/proc/self/fd"))
    if who == "the session":
        place.leave()
        assert every.left() == {1: {77}}
    elif who == "the cleaner":
        place.leave(clean=False)
        with pytest.raises(OSError, match="Input/output error"):
            free(every)
        assert every.left() == {1: {77}}
    else:
        os.close(place._fd)  # killed at its hello
        with open(f"{run}/places/1", "w") as f:
            f.write("pid 1\n")
        every.take(3, 2, KEY).leave()
    assert len(os.listdir("/proc/self/fd")) == before - 1
    if who != "the cleaner":  # it says so itself, and tries again
        assert "stays taken: [Errno 5] Input/output error" in lines.pop()
    assert not lines
    other = every.take(3, 5, KEY)
    assert text(run, 2) == f"pid 5\nkey {KEY}\n"
    other.leave()


def test_one_cleaner_works_and_one_waits(run):
    """The one that waits lets go of its turn before it reads: one that is killed after
    that has a cleaner of its own."""
    every, others = places(run), []
    first = every.turn()
    waits = threading.Thread(target=lambda: others.append(every.turn()))
    waits.start()
    next_ = f"{run}/places/next"

    def is_held():
        with open(next_) as f:
            return not module._lock(f.fileno())

    until = time.monotonic() + 10
    while not is_held() and time.monotonic() < until:
        time.sleep(0.01)
    before = len(os.listdir("/proc/self/fd"))
    assert every.turn() is None and not others
    assert len(os.listdir("/proc/self/fd")) == before
    os.close(first)
    waits.join(10)
    assert others and not is_held()
    assert every.left() == {} and every.has_room(1)  # these files are no places
    os.close(others[0])


def test_a_line_that_was_not_written_whole(run, monkeypatch):
    """What is there of it can be the number of somebody else's session."""
    every = places(run)
    place, real = every.take(3, 1, KEY), os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real(fd, data[:-3]))
    with pytest.raises(OSError, match="could not be written whole"):
        place.add(audit=12345)
    assert text(run, 1).endswith("\naudit 123")
    os.close(place._fd)  # killed
    assert every.left() == {} and every.has_room(1)


@pytest.mark.parametrize("fails", ["write", "flock"])
def test_a_place_that_cannot_be_taken_is_not_held(run, monkeypatch, fails):
    """The disk is full, or the lock cannot be had: the place is the next one's."""
    every, before = Places(run, run, os.getuid()), set(os.listdir("/proc/self/fd"))

    where = os if fails == "write" else module.fcntl
    real = getattr(where, fails)

    def full(fd, what):
        if fails == "flock" and what != module.fcntl.LOCK_EX:
            return real(fd, what)  # that of the directory
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(where, fails, full)
        with pytest.raises(OSError, match="No space left"):
            every.take(1, 1, KEY)
    assert set(os.listdir("/proc/self/fd")) == before
    place = every.take(1, 1, KEY)
    assert place is not None
    place.leave(clean=True)


def test_what_is_no_place_is_not_looked_at(run):
    every = places(run)
    for name in ("abc", "1.old", b"\xc2\xb2".decode()):  # the last is a digit to Python
        with Holder(f"{run}/places/{name}"):
            assert every.has_room(1)


def test_a_directory_that_is_not_there(run):
    with pytest.raises(Unusable, match="absent is not there"):
        Places(f"{run}/absent", run, os.getuid())
    every = places(run)
    os.rmdir(f"{run}/places")
    with pytest.raises(Unusable, match="is not there any more"):
        every.has_room(1)


def test_a_directory_that_others_can_write_is_refused(run):
    every = places(run)
    os.chmod(f"{run}/places", 0o770)
    with pytest.raises(Unusable, match="can be written by others"):
        every.take(3, 1, KEY)


def test_no_descriptor_is_left_behind(run):
    before = len(os.listdir("/proc/self/fd"))
    every = places(run)
    for _ in range(3):
        every.has_room(3)
        every.take(3, 1, KEY).leave()
    assert len(os.listdir("/proc/self/fd")) == before
