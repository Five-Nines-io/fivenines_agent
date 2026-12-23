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

    def slow(audit, limit):
        # Another program, meanwhile: this place is not free, the next one is.
        said.append(audit)
        assert places(run).take(1, 2, KEY) is None
        there = places(run).take(2, 3, KEY)
        there.leave()
        return True

    every = Places(run, run, os.getuid(), slow)
    os.close(every.take(2, 1, KEY)._fd)
    with open(f"{run}/places/1", "a", encoding="ascii") as f:
        f.write("audit 4000000001\n")
    every.sweep(5.0)
    assert said == [4_000_000_001] and text(run, 1) == ""


def test_one_that_only_looks_takes_no_place(run, monkeypatch):
    """Another session that counts, at the moment at which what a killed one left
    is looked for, or at which this one counts."""
    ended = []
    every = Places(run, run, os.getuid(), lambda audit, _: not ended.append(audit))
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

    # One that stays is not waited for: the next that looks finds it.
    with open(f"{run}/places/1", "a", encoding="ascii") as f:
        f.write("audit 78\n")
    module.fcntl.flock(looks, module.fcntl.LOCK_SH)
    monkeypatch.setattr(module, "WAIT_EACH", 0.0001)
    every.sweep(5.0)
    assert ended == [77] and not every.has_room(1)
    os.close(looks)
    assert every.has_room(1) and ended == [77, 78]


def test_one_that_cannot_be_ended_costs_the_others_nothing(run, monkeypatch):
    """A process that the kernel holds: the person waits a moment, whatever their
    number, and what can be freed is, wherever it stands in the directory."""
    assert module.OPEN_LIMIT == 2.0 and module.REAP_LIMIT == 10.0
    monkeypatch.setattr(module, "OPEN_LIMIT", 0.6)
    good, asked = 4_000_000_000, []

    def ends(audit, limit):
        asked.append(audit)
        if audit != good:
            time.sleep(max(limit, 0))  # none is left on a slow machine
        return audit == good

    every = Places(run, run, os.getuid(), ends)
    for free in range(1, 11):
        for number in range(1, 11):
            with open(f"{run}/places/{number}", "w", encoding="ascii") as f:
                f.write(f"pid 1\naudit {good + (number != free) * number}\n")
        began = time.monotonic()
        assert every.has_room(10) and (place := every.take(10, 1, KEY))
        assert 0.4 < time.monotonic() - began < 1.2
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
