"""The places of the sessions, as `remove` finds them."""

import os
import stat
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


def free(every, audit=77):
    return every.free(1, {audit})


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
    assert text(run, 1) == f"wait yes\npid 4711\nkey {KEY}\n"
    place.add(user="shell-seb")
    assert text(run, 1) == f"wait yes\npid 4711\nkey {KEY}\nuser shell-seb\n"
    assert os.stat(f"{run}/places").st_mode & 0o777 == 0o700
    assert os.stat(f"{run}/places/1").st_mode & 0o777 == 0o600
    place.leave()
    assert text(run, 1) == ""


def test_as_many_as_there_may_be(run):
    every = places(run)
    taken = [every.take(3, n, KEY) for n in range(3)]
    assert all(taken) and every.take(3, 3, KEY) == (3, 0, 0) and not every.has_room(3)
    taken[1].leave()
    assert every.has_room(3) and every.take(3, 5, KEY)
    assert text(run, 2) == f"wait yes\npid 5\nkey {KEY}\n"
    # Root allows fewer now: those above the limit count too.
    taken[0].leave()
    assert not every.has_room(2) and every.take(2, 6, KEY) == (2, 0, 0)


def test_a_place_belongs_to_the_process_that_locks_it(run):
    every = places(run)
    with Holder(f"{run}/places/1"):
        assert not every.has_room(1) and every.take(1, 1, KEY) == (1, 0, 0)
    # That process is gone, without a word: whatever the file says is nobody's.
    with open(f"{run}/places/1", "w", encoding="ascii") as f:
        f.write("pid 1\nkey left\nuser shell-old\n" * 9)
    assert every.has_room(1) and every.take(1, 2, KEY)
    assert text(run, 1) == f"wait yes\npid 2\nkey {KEY}\n"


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
    os.utime(f"{run}/places/1", (0, 1000))
    abandoned = [{"place": 1, "since": 1000, "audit": 77}]
    said = {"wait": "yes", "pid": "1", "key": KEY, "audit": "78"}
    assert every.abandoned() == abandoned and every.sessions() == [said]
    every.say_late(1)
    every.say_late(1)
    assert every.abandoned() == abandoned  # still when that session began
    assert every.count() == (2, 1, 1) and every.left() == {1: {77}}
    assert text(run, 1) == f"pid 1\nkey {KEY}\naudit 77\nlate 1\n"
    assert not every.has_room(2) and every.take(2, 1, KEY) == (2, 1, 1)
    assert free(every) and text(run, 1) == ""
    assert every.has_room(2) and "audit 78" in text(run, 2)
    # One of which something still runs, though its program ended by itself.
    open_one.leave(clean=False)
    assert every.left() == {2: {78}}


@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("who", ["the program", "the cleaner"])
@pytest.mark.parametrize("what", ["the wait", "the word"])
def test_the_list_says_when_the_session_began(run, monkeypatch, who, what, fails):
    """And not when its end was written there. A time that cannot be put back is no
    word that failed."""
    said = []
    every = Places(run, run, os.getuid(), said.append)
    place = every.take(3, 1, KEY)
    place.add(audit=77)
    if who == "the cleaner":
        place.leave(clean=False)
    os.utime(f"{run}/places/1", (0, 1000))
    if fails:

        def utime(fd, ns):
            raise OSError(5, "Input/output error")

        monkeypatch.setattr(module.os, "utime", utime)
    {
        "the program": {"the wait": place.wait_begins, "the word": place.no_wait},
        "the cleaner": {
            "the wait": lambda: every.waits_since(1, {77}),
            "the word": lambda: every.no_wait(1, {77}),
        },
    }[who][what]()
    if who == "the program":
        place.leave(clean=False)
    written = text(run, 1)
    assert ("\nwaits " in written, written[:9] == "wait not\n") == (
        what == "the wait",
        what == "the word",
    )
    [one] = every.abandoned()
    assert (one["since"] == 1000) is not fails and said == []
    assert os.stat(f"{run}/places/1").st_mode & 0o777 == 0o600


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
    monkeypatch.setattr(module, "since_boot", lambda: 7.0)
    assert every.waits_since(1, {77}) == 7.0
    assert text(run, 1) == before


@pytest.mark.parametrize("fails", [False, True])
def test_the_program_says_when_its_end_began(run, monkeypatch, fails):
    """A cleaner goes on from there. When it cannot be written, root reads why, and the
    end goes on."""
    said = []
    place = Places(run, run, os.getuid(), said.append).take(3, 1, KEY)
    place.add(audit=77)
    monkeypatch.setattr(module, "since_boot", lambda: 7.0)
    if fails:

        def pwrite(*_):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(module.os, "pwrite", pwrite)
    place.wait_begins()
    place.leave(clean=False)
    monkeypatch.undo()
    assert ("\nwaits " in text(run, 1)) is not fails
    assert ["when its end began" in line for line in said] == [True] * fails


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


def test_nobody_takes_a_place_while_it_is_freed(run, monkeypatch):
    """Whose it is, is read under its lock, and until it is empty it is not free."""
    every, real, tried = places(run), os.ftruncate, []
    killed(run, 1, 77)

    def ftruncate(fd, size):
        other = os.open(f"{run}/places/1", os.O_RDWR)
        tried.append((module._lock(other), every.has_room(1)))
        os.close(other)
        real(fd, size)

    monkeypatch.setattr(module.os, "ftruncate", ftruncate)
    assert free(every) and every.has_room(1)
    assert tried == [(False, False)]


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
        with pytest.raises(
            Unusable, match="^no free place can be taken: .* be emptied: "
        ):
            every.take(1, 4, KEY)  # no count: that says that sessions are open
        assert lines.pop() == lines[0]
    assert len(os.listdir("/proc/self/fd")) == before - 1
    if who != "the cleaner":  # it says so itself, and tries again
        assert "cannot be emptied: [Errno 5] Input/output error" in lines.pop()
    assert not lines
    other = every.take(3, 5, KEY)
    assert text(run, 2) == f"wait yes\npid 5\nkey {KEY}\n"
    other.leave()


def test_one_cleaner_works_and_one_waits(run):
    """The one that waits lets go of its turn before it reads: one that is killed after
    that has a cleaner of its own."""
    every = places(run)

    def comes():
        """A cleaner, which nobody waits for without an end."""
        turns = []
        one = threading.Thread(target=lambda: turns.append(every.turn()), daemon=True)
        one.start()
        return turns, one

    def is_held(name):
        """In the kernel's own list: whoever takes the lock to know it can be the one
        that another finds there."""
        number = os.stat(f"{run}/places/{name}").st_ino
        with open("/proc/locks") as f:
            rows = [row.split() for row in f if "->" not in row]
        return any(row[5].endswith(f":{number}") for row in rows)

    works, one = comes()
    one.join(20)
    assert works[0] is not None and is_held("work") and not is_held("next")
    waits, second = comes()
    until = time.monotonic() + 20
    while not is_held("next") and time.monotonic() < until:
        time.sleep(0.01)
    before = len(os.listdir("/proc/self/fd"))
    third, one = comes()
    one.join(20)
    assert third == [None] and not waits
    assert len(os.listdir("/proc/self/fd")) == before
    os.close(works[0])
    second.join(20)
    assert waits and is_held("work") and not is_held("next")
    assert every.left() == {} and every.has_room(1)  # these files are no places
    os.close(waits[0])


def test_a_line_that_was_not_written_whole(run, monkeypatch):
    """What is there of it can be the number of somebody else's session, and what is said
    next would be lost with it: it is taken away."""
    place, real = places(run).take(3, 1, KEY), os.pwrite
    with monkeypatch.context() as patch:
        patch.setattr(module.os, "pwrite", lambda fd, b, at: real(fd, b[:4], at))
        with pytest.raises(OSError, match="could not be written whole"):
            place.add(audit=77)
    place.add(audit=78)
    assert text(run, 1) == f"wait yes\npid 1\nkey {KEY}\naudit 78\n"


@pytest.mark.parametrize("fails", ["pwrite", "flock"])
def test_a_place_that_cannot_be_taken_is_not_held(run, monkeypatch, fails):
    """The disk is full, or the lock cannot be had: the place is the next one's."""
    every, before = Places(run, run, os.getuid()), set(os.listdir("/proc/self/fd"))

    where = os if fails == "pwrite" else module.fcntl
    real = getattr(where, fails)

    def full(fd, what, *_):
        if fails == "flock" and stat.S_ISDIR(os.fstat(fd).st_mode):
            return real(fd, what)
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(where, fails, full)
        with pytest.raises(OSError, match="No space left"):
            every.take(1, 1, KEY)
    assert set(os.listdir("/proc/self/fd")) == before
    place = every.take(1, 1, KEY)
    assert isinstance(place, module.Place)
    place.leave(clean=True)


def test_a_place_whose_lock_is_kept_is_not_waited_for_without_end(run, monkeypatch):
    """By one that only looks and was stopped. The next place is taken, and all that are
    kept cost together no more than one."""
    monkeypatch.setattr(module, "WAIT_EACH", 0.002)
    said: list[str] = []
    every = Places(run, run, os.getuid(), said.append)
    how = os.O_RDWR | os.O_CREAT
    looks = [os.open(f"{run}/places/{n}", how, 0o600) for n in (1, 2)]

    def let_go():
        for fd in looks:
            module.fcntl.flock(fd, module.fcntl.LOCK_UN)

    for fd in looks:
        module.fcntl.flock(fd, module.fcntl.LOCK_SH)
    late = threading.Timer(5, let_go)  # so that a wait without an end is seen
    late.start()
    before = len(os.listdir("/proc/self/fd"))
    sleeps, real = [], time.sleep
    monkeypatch.setattr(module.time, "sleep", lambda s: sleeps.append(s) or real(s))
    why = "a session's place stays locked by another process"
    try:
        place = every.take(3, 1, KEY)
        assert late.is_alive() and said == [why, why]
        assert text(run, 3) == f"wait yes\npid 1\nkey {KEY}\n" and text(run, 1) == ""
        assert len(sleeps) == module.WAIT_TRIES
        place.leave()
        with pytest.raises(Unusable, match=f"no free place can be taken: {why}"):
            every.take(2, 1, KEY)
        assert len(os.listdir("/proc/self/fd")) == before
    finally:
        late.cancel()
        let_go()
        for fd in looks:
            os.close(fd)
    assert every.take(1, 1, KEY)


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


@pytest.mark.parametrize("who", ["its program", "the cleaner"])
@pytest.mark.parametrize("fails", ["the write", "half of it", "the mode too"])
def test_the_word_when_it_cannot_be_written(run, monkeypatch, who, fails):
    """The mode says it, and the end goes on whatever happens."""
    said = []
    every = Places(run, run, os.getuid(), said.append)
    place = every.take(3, 1, KEY)
    place.add(audit=77)

    def broken(*_):
        raise OSError(5, "Input/output error")

    if who == "the cleaner":
        place.leave(clean=False)
        assert every.may_wait(1, {77}) and not every.may_wait(1, {78})
    with monkeypatch.context() as patch:
        half = fails == "half of it"
        patch.setattr(module.os, "pwrite", (lambda *_: 4) if half else broken)
        if fails == "the mode too":
            patch.setattr(module.os, "fchmod", broken)
        place.no_wait() if who == "its program" else every.no_wait(1, {77})
    if who == "its program":
        place.leave(clean=False)
    mode = stat.S_IMODE(os.stat(f"{run}/places/1").st_mode)
    assert mode == (0o600 if fails == "the mode too" else 0o700)
    assert bool(every.may_wait(1, {77})) == (fails == "the mode too")
    assert len(said) == (2 if fails == "the mode too" else 1)
    # The next session there has nothing of it.
    assert free(every) and every.take(3, 1, KEY)
    assert stat.S_IMODE(os.stat(f"{run}/places/1").st_mode) == 0o600
    assert text(run, 1).startswith("wait yes\n")


def test_the_word_is_for_that_session_alone(run):
    every = places(run)
    every.take(3, 1, KEY).add(audit=77)
    one = every.take(3, 1, KEY)
    one.add(audit=78)
    every.no_wait(2, {78})  # it is open: its own program says it
    assert text(run, 2).startswith("wait yes\n")
    one.leave(clean=False)
    every.no_wait(2, {79})
    assert every.may_wait(2, {78})
    every.no_wait(2, {78})
    assert not every.may_wait(2, {78}) and every.left()[2] == {78}
    assert text(run, 2).startswith("wait not\npid 1\n")
