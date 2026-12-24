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
from fivenines_agent.shell import processes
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


def test_others_come_and_go_while_what_a_killed_one_left_is_ended(run):
    said = []

    def slow(audits, limit):
        # Another program, meanwhile: this place is not free, the next one is.
        said.extend(audits)
        assert places(run).take(1, 2, KEY) is None
        there = places(run).take(2, 3, KEY)
        there.leave()
        return audits

    every = Places(run, run, os.getuid(), slow)
    os.close(every.take(2, 1, KEY)._fd)
    with open(f"{run}/places/1", "a", encoding="ascii") as f:
        f.write("audit 4000000001\n")
    every.sweep(5.0)
    assert said == [4_000_000_001] and text(run, 1) == ""


def test_one_that_only_looks_takes_no_place(run):
    """Another session that counts, at the moment at which what a killed one left
    is looked for, or at which this one counts."""
    ended = []
    every = Places(
        run,
        run,
        os.getuid(),
        lambda audits, _: [one for one in audits if not ended.append(one)],
    )
    place = every.take(3, 1, KEY)
    place.leave()
    looks = os.open(f"{run}/places/1", os.O_RDWR)
    module.fcntl.flock(looks, module.fcntl.LOCK_SH)
    assert every.has_room(1) and not ended

    module.fcntl.flock(looks, module.fcntl.LOCK_UN)
    place = every.take(3, 1, KEY)
    place.add(audit=77)
    place.leave(clean=False)
    module.fcntl.flock(looks, module.fcntl.LOCK_SH)
    gone = threading.Timer(0.05, module.fcntl.flock, (looks, module.fcntl.LOCK_UN))
    gone.start()
    every.sweep(5.0)
    gone.join()
    assert ended == [77] and text(run, 1) == ""

    # One that stays has the time of the sweep, no more.
    with open(f"{run}/places/1", "a", encoding="ascii") as f:
        f.write("audit 78\n")
    module.fcntl.flock(looks, module.fcntl.LOCK_SH)
    began = time.monotonic()
    every.sweep(0.2)
    assert 0.2 <= time.monotonic() - began < 1.0 and ended == [77]
    os.close(looks)
    assert every.has_room(1) and ended == [77, 78]


@pytest.fixture
def nobody():
    """The number of a process that ended."""
    with subprocess.Popen(["true"]) as child:
        pass
    return child.pid


class Slow:
    """What is left needs `needs` seconds to end, of all that try."""

    def __init__(self, needs):
        self.needs, self.asked, self.at_work = needs, [], threading.Event()

    def __call__(self, audits, limit):
        self.asked += audits
        self.at_work.set()
        limit = max(limit, 0.0)
        time.sleep(min(limit, self.needs))
        self.needs -= min(limit, self.needs)
        return [] if self.needs else audits


def killed(run, number, pid):
    os.makedirs(f"{run}/places", mode=0o700, exist_ok=True)
    with open(f"{run}/places/{number}", "w", encoding="ascii") as f:
        f.write(f"pid {pid}\nkey {KEY}\naudit {number}\n")


def test_one_that_has_no_time_left_hands_it_on(run, nobody):
    """A person's hello ends what a killed session left, and its time is over first:
    `reap`, which has more, waits for it and goes on."""
    ends = Slow(0.6)
    killed(run, 1, nobody)
    every = Places(run, run, os.getuid(), ends)
    hello = threading.Thread(target=every.sweep, args=(0.3,))
    hello.start()
    assert ends.at_work.wait(5)
    every.sweep(10.0)
    hello.join()
    assert ends.asked == [1, 1] and text(run, 1) == ""


def test_one_that_another_ended_is_not_ended_again(run, nobody):
    ends = Slow(0.3)
    killed(run, 1, nobody)
    every = Places(run, run, os.getuid(), ends)
    other = threading.Thread(target=every.sweep, args=(10.0,))
    other.start()
    assert ends.at_work.wait(5)
    every.sweep(10.0)
    assert ends.asked == [1] and text(run, 1) == ""  # when it is back, not later
    other.join()


@pytest.mark.parametrize("moment", [0.01, 0.05])
def test_one_that_was_locked_for_a_moment_has_its_turn(
    run, nobody, monkeypatch, moment
):
    """What is left of the other needs all the time: they are ended together, once."""
    clock, asked = [0.0], []
    for number in (1, 2):
        killed(run, number, nobody)
    held = [os.open(f"{run}/places/1", os.O_RDWR)]
    module.fcntl.flock(held[0], module.fcntl.LOCK_EX)

    def sleep(seconds):
        clock[0] += seconds
        if held and clock[0] >= moment:
            os.close(held.pop())

    def ends(audits, limit):
        asked.append((set(audits), limit > 9.9))
        clock[0] += limit
        return audits & {1}

    monkeypatch.setattr(module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(module.time, "sleep", sleep)
    Places(run, run, os.getuid(), ends).sweep(10.0)
    assert asked == [({1, 2}, True)] and clock[0] == 10.0
    assert text(run, 1) == "" and "audit 2" in text(run, 2)


@pytest.mark.parametrize("many, moment", [(20_000, 0.01), (15_000, 60.0)])
def test_two_that_are_empty_on_a_machine_with_many_processes(
    run, nobody, monkeypatch, many, moment
):
    """At 20 microseconds for each process, three looks take more than half of what
    an opening has. With `moment` at 60 the first is locked for the whole of it."""
    clock = [0.0]
    for number in (1, 2):
        killed(run, number, nobody)
    held = [os.open(f"{run}/places/1", os.O_RDWR)]
    module.fcntl.flock(held[0], module.fcntl.LOCK_EX)

    def sleep(seconds):
        clock[0] += seconds
        if held and clock[0] >= moment:
            os.close(held.pop())

    def session_of(pid):
        clock[0] += 0.00002

    monkeypatch.setattr(processes, "_numbers", lambda: set(range(100, 100 + many)))
    monkeypatch.setattr(processes, "_session_of", session_of)
    monkeypatch.setattr(module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(module.time, "sleep", sleep)

    def ends(audits, limit):
        for audit, _, clean in processes.end_audit_sessions(audits, limit):
            if clean:
                yield audit

    assert Places(run, run, os.getuid(), ends).has_room(2)
    assert text(run, 2) == "" and bool(held) == bool(text(run, 1)) == (moment == 60.0)
    if held:  # nobody is told that there is room in that one
        assert not Places(run, run, os.getuid(), ends).has_room(1)
        os.close(held.pop())


def test_two_cleanups_do_not_wait_for_each_other(run, nobody, monkeypatch):
    """At the same moment, each finds one that the other has: both let go of theirs."""
    for number in (1, 2):
        killed(run, number, nobody)
    ends, meet, first = Slow(0.0), threading.Barrier(2), threading.local()
    lock_killed = Places._lock_killed

    def both(self, directory, ours):
        if not hasattr(first, "is_over"):
            first.is_over = True
            fd = os.open(str(meet.wait(5) + 1), os.O_RDWR, dir_fd=directory)
            module.fcntl.flock(fd, module.fcntl.LOCK_EX)
            ours[fd] = {0}
            meet.wait(5)
            waits = lock_killed(self, directory, {})
            meet.wait(5)
            return waits
        return lock_killed(self, directory, ours)

    monkeypatch.setattr(Places, "_lock_killed", both)
    began, every = time.monotonic(), Places(run, run, os.getuid(), ends)
    two = [threading.Thread(target=every.sweep, args=(40.0,)) for _ in range(2)]
    for one in two:
        one.start()
    for one in two:
        one.join()
    assert time.monotonic() - began < 10.0 and set(ends.asked) == {1, 2}
    assert text(run, 1) == text(run, 2) == ""


@pytest.mark.parametrize("pid", ["runs", "cannot be read", "is not said"])
def test_an_open_session_is_not_waited_for(run, nobody, monkeypatch, pid):
    def unreadable(_):
        raise PermissionError(13, "not yours")

    if pid == "cannot be read":
        monkeypatch.setattr(module, "started_at", unreadable)
    killed(run, 1, os.getpid() if pid == "runs" else nobody)
    if pid == "is not said":
        with open(f"{run}/places/1", "w", encoding="ascii") as f:
            f.write("audit 1\n")
    killed(run, 2, nobody)
    ends = Slow(0.0)
    held = os.open(f"{run}/places/1", os.O_RDWR)
    module.fcntl.flock(held, module.fcntl.LOCK_EX)
    began = time.monotonic()
    Places(run, run, os.getuid(), ends).sweep(10.0)
    assert time.monotonic() - began < 1.0
    assert ends.asked == [2] and "audit 1" in text(run, 1)
    os.close(held)


def test_one_that_another_ended_before_we_had_it_is_free(run, nobody, monkeypatch):
    """Its number was read, and it is empty at the lock: not kept while we look."""
    killed(run, 1, nobody)
    killed(run, 2, nobody)
    real, taken = module._lock, []

    def lock(fd, *how):
        if os.readlink(f"/proc/self/fd/{fd}") == f"{run}/places/2":
            os.ftruncate(fd, 0)
        return real(fd, *how)

    def ends(audits, limit):
        assert audits == {1}
        taken.append(places(run).take(2, 3, KEY))
        return audits

    monkeypatch.setattr(module, "_lock", lock)
    Places(run, run, os.getuid(), ends).sweep(10.0)
    assert taken[0] and text(run, 1) == "" and text(run, 2) == f"pid 3\nkey {KEY}\n"
    taken[0].leave()


def test_a_line_that_was_not_written_whole(run, nobody, monkeypatch):
    """What is there of it can be the number of somebody else's session."""
    ended = []
    every = Places(
        run,
        run,
        os.getuid(),
        lambda audits, _: [one for one in audits if not ended.append(one)],
    )
    place, real = every.take(3, nobody, KEY), os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real(fd, data[:-3]))
    with pytest.raises(OSError, match="could not be written whole"):
        place.add(audit=12345)
    assert text(run, 1).endswith("\naudit 123")
    os.close(place._fd)  # killed
    every.sweep(5.0)
    assert not ended and every.has_room(1)

    # The same for the process: nobody waits for a place whose owner is not known.
    with open(f"{run}/places/1", "w", encoding="ascii") as f:
        f.write(f"audit 7\npid {nobody}")
    held = os.open(f"{run}/places/1", os.O_RDWR)
    module.fcntl.flock(held, module.fcntl.LOCK_EX)
    looks = os.open(f"{run}/places/1", os.O_RDWR)
    assert not module._is_passing(looks)
    os.close(looks)
    os.close(held)


@pytest.mark.parametrize("fails", ["write", "flock"])
def test_a_place_that_cannot_be_taken_is_not_held(run, nobody, monkeypatch, fails):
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
            every.take(1, nobody, KEY)
    assert set(os.listdir("/proc/self/fd")) == before
    place = every.take(1, nobody, KEY)
    assert place is not None
    place.leave(clean=True)


def test_two_hellos_at_the_same_moment(run, nobody, monkeypatch):
    """Neither waits longer than one alone, whatever the number of places."""
    monkeypatch.setattr(module, "OPEN_LIMIT", 1.5)
    for number in range(1, 11):
        killed(run, number, nobody)
    ends, took = Slow(3600.0), []

    def hello():
        began = time.monotonic()
        assert not Places(run, run, os.getuid(), ends).has_room(10)
        took.append(time.monotonic() - began)

    both = [threading.Thread(target=hello) for _ in range(2)]
    for one in both:
        one.start()
    for one in both:
        one.join()
    assert len(took) == 2 and max(took) < 2.9
    assert set(ends.asked) == set(range(1, 11))


def test_one_that_cannot_be_ended_costs_the_others_nothing(run, monkeypatch):
    """A process that the kernel holds: the person waits a moment, whatever their
    number, and what can be freed is, wherever it stands in the directory."""
    assert module.OPEN_LIMIT == 2.0 and module.REAP_LIMIT == 10.0
    monkeypatch.setattr(module, "OPEN_LIMIT", 0.6)
    good, asked = 4_000_000_000, []

    def ends(audits, limit):
        asked.extend(audits)
        yield good
        places(run).take(10, 2, KEY).leave()  # it is free at once, not at the end
        time.sleep(limit)

    every = Places(run, run, os.getuid(), ends)
    for free in range(1, 11):
        for number in range(1, 11):
            with open(f"{run}/places/{number}", "w", encoding="ascii") as f:
                f.write(f"pid 1\naudit {good + (number != free) * number}\n")
        began = time.monotonic()
        assert every.has_room(10) and (place := every.take(10, 1, KEY))
        assert 0.4 < time.monotonic() - began < 3.0
        assert len(asked) == 10 and text(run, free) == f"pid 1\nkey {KEY}\n"
        assert all(text(run, n) for n in range(1, 11))
        place.leave()
        asked.clear()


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
