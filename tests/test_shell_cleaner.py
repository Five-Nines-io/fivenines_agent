"""`shell reap`, the cleaner: how it is asked for, its turn, its pace, its end."""

import json
import os
import pwd
import subprocess
import sys
import time

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import cleaner, wayback
from fivenines_agent.shell.places import Places
from tests import remote_shell_reference as reference
from tests.shell_machine import FakeMachine

KEY = "A" * 43
# Never the number of these tests themselves: what has it is killed.
AUDIT = 4_000_000_001


@pytest.fixture
def fake(tmp_path, monkeypatch):
    monkeypatch.chdir("/")  # where the cleaner goes
    return FakeMachine(tmp_path)


@pytest.fixture
def every(fake):
    return Places(fake.machine.run, fake.top, os.getuid())


def killed(every, audit=AUDIT):
    place = every.take(3, 1, KEY)
    place.add(audit=audit)
    place.leave(clean=False)


class Looks:
    """In place of the look at the processes, with a clock and a processor of its own.
    `does(number of the look, each)` says what is ended."""

    def __init__(self, monkeypatch, does, clock=0.0, processor=0.0, still=False):
        self.now, self.used, self.made = 0.0, 0.0, 0
        self.does, self.costs, self.still = does, (clock, processor), still
        self.pauses, self.in_a_pause = [], lambda now: None
        self.many = {}
        monkeypatch.setattr(cleaner, "Ending", lambda whose: self)
        monkeypatch.setattr(cleaner, "_processor", lambda: self.used)
        monkeypatch.setattr(cleaner.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(cleaner.time, "sleep", self.sleep)

    def look(self, each):
        self.made += 1
        self.pauses.append(0.0)
        self.now += self.costs[0]
        self.used += self.costs[1]
        self.many = dict.fromkeys(each, 7)
        return self.does(self.made, each)

    def sleep(self, seconds):
        assert seconds >= 0
        self.now += seconds
        self.pauses[-1] += seconds
        self.in_a_pause(self.now)


# --- its pace ------------------------------------------------------------------------


@pytest.mark.parametrize("clock, processor", [(5.0, 0.01), (0.5, 0.5)])
def test_a_quarter_of_the_processor_whatever_the_clock_says(
    every, monkeypatch, clock, processor
):
    """A look that waits for a slow machine costs no pause, one that works does."""
    killed(every)
    looks = Looks(
        monkeypatch, lambda n, each: each if n == 40 else set(), clock, processor
    )
    cleaner.clean(every, lambda text: None)
    first, later = looks.pauses[:10], looks.pauses[10:-1]
    assert max(first) == pytest.approx(0.01)  # ten looks without a pause
    assert later == pytest.approx([3 * processor + 0.01] * 29)
    assert processor / (processor + later[0]) <= 0.25


def test_the_processor_that_it_really_has(every, monkeypatch):
    """The same with the clocks of the kernel, and a look that only works."""

    class Works:
        still, many, looks = False, {AUDIT: 0}, 0

        def look(self, each):
            until = time.process_time() + 0.004
            while time.process_time() < until:
                pass
            self.looks += 1
            if self.looks == 10:
                self.began = time.monotonic(), time.process_time()
            return each if self.looks == 60 else set()

    works = Works()
    monkeypatch.setattr(cleaner, "Ending", lambda whose: works)
    killed(every)
    cleaner.clean(every, lambda text: None)
    clock, processor = time.monotonic(), time.process_time()
    assert (processor - works.began[1]) / (clock - works.began[0]) < 0.28


def test_what_it_starts_counts_too():
    """A process that holds another one on an old kernel. The time that passes does
    not."""
    before = cleaner._processor()
    time.sleep(0.5)
    assert cleaner._processor() - before < 0.25
    text = "import time\nwhile time.process_time() < 0.2: pass"
    subprocess.run([sys.executable, "-c", text], check=True)
    assert cleaner._processor() - before >= 0.2


def test_it_rests_when_nothing_changes(every, monkeypatch):
    """What is left was told and does not end: a look every 30 seconds in the end. A
    session that is killed meanwhile does not wait for that."""
    killed(every)
    seen = []

    def does(number, each):
        seen.append(set(each))
        return each if number == 27 else set()

    looks = Looks(monkeypatch, does, still=True)

    def meanwhile(now):
        if looks.made == 25 and looks.pauses[-1] == 5.0:
            killed(every, AUDIT + 1)

    looks.in_a_pause = meanwhile
    cleaner.clean(every, lambda text: None)
    assert looks.pauses[10:14] == pytest.approx([0.02, 0.04, 0.08, 0.16])
    assert looks.pauses[23] == pytest.approx(30.0)  # never more
    assert looks.pauses[24] == pytest.approx(5.0)
    assert seen[24:26] == [{AUDIT}, {AUDIT, AUDIT + 1}] and every.left() == {}


# --- what it says, and its end -----------------------------------------------------------


def test_one_that_has_not_ended_never_looks_finished(every, monkeypatch):
    """After a minute the place says so, until a look finds nothing, and it is given
    back then and not before."""
    killed(every)
    states, lines = [], []

    def does(number, each):
        states.append((looks.now >= 60, every.count(), every.has_room(1)))
        return each if looks.now > 8000 else set()

    looks = Looks(monkeypatch, does, clock=1.0)
    cleaner.clean(every, lambda text: lines.append((looks.now // 60, text)))
    taken, late, room = zip(*[(c.taken, c.late, r) for _, c, r in states])
    assert set(taken) == {1} and not any(room)
    first = late.index(1)
    assert late == (0,) * first + (1,) * (len(late) - first)
    assert [now for now, *_ in states].index(True) in (first, first - 1)
    assert every.count() == (0, 0, 0)
    # A line after a minute, then one an hour.
    said = [when for when, text in lines if "does not end (7 of" in text]
    assert said == [1, 61, 121]
    assert lines[-1][1] == "a session left 7 of its processes: ended"


def test_a_place_that_cannot_be_emptied_does_not_hold_it(every, monkeypatch):
    """The others are freed, and it ends: the next one that is started tries again."""
    killed(every)
    killed(every, AUDIT + 1)
    real = Places.free
    monkeypatch.setattr(Places, "free", lambda self, n: n != 1 and real(self, n))
    looks, lines = Looks(monkeypatch, lambda number, each: set(each)), []
    cleaner.clean(every, lines.append)
    assert every.left() == {1: {AUDIT}} and looks.made == 1
    assert lines == ["a session left 7 of its processes: ended"]


def test_one_place_does_not_wait_for_another(every, monkeypatch):
    killed(every)
    killed(every, AUDIT + 1)
    left = []

    def does(number, each):
        left.append(every.left())
        return {AUDIT + 1} if number == 1 else each if number == 3 else set()

    Looks(monkeypatch, does)
    cleaner.clean(every, lambda text: None)
    assert left == [{1: {AUDIT}, 2: {AUDIT + 1}}, {1: {AUDIT}}, {1: {AUDIT}}]


def test_it_leaves_when_two_are_there(fake, every, monkeypatch):
    killed(every)
    first = every.turn()
    monkeypatch.setattr(Places, "turn", lambda self: None)
    monkeypatch.setattr(cleaner, "clean", None)
    assert cleaner.reap(fake.machine, None) == 0
    os.close(first)


def test_what_it_answers(fake, every, monkeypatch, capsys):
    """2 is what systemd does not try again: the next one that is asked for does. It
    is not being cleaned then, and the place says so when it can."""
    lines = []
    other = type(fake.machine)(root=os.getuid() + 1)
    assert cleaner.reap(other, lines.append) == 2 and "as root" in lines.pop()
    killed(every)

    def full(self):
        raise OSError(24, "Too many open files")

    with monkeypatch.context() as patch:
        patch.setattr(Places, "turn", full)
        assert cleaner.reap(fake.machine, lines.append) == 2
        assert "Too many open files" in lines.pop() and every.count() == (1, 1, 1)
    os.chmod(fake.path("run"), 0o777)
    assert cleaner.reap(fake.machine, lines.append) == 2
    assert "chmod go-w" in lines.pop() and not lines
    assert cleaner.main(["reap", "a", "b"]) == 2
    assert "usage" in capsys.readouterr().err
    monkeypatch.setattr(cleaner, "reap", lambda machine: machine.root + 7)
    assert cleaner.main(["reap"]) == cleaner.main(["reap", "0-12-0"]) == 7


# --- when a try fails ----------------------------------------------------------------------


@pytest.mark.parametrize("error", [OSError(5, "Input/output error"), KeyError("ours")])
def test_an_error_that_goes_away(fake, every, monkeypatch, error):
    """Nobody has to ask again. The first try had its first two looks, and nothing of
    them counts for the next one."""
    killed(every)
    made, lines, began = [], [], []

    def ending(whose):
        began.append(looks.now)
        return looks

    def does(number, each):
        made.append(looks.now)
        if number in (3, 4, 5):
            raise error
        return each if number == 7 else set()

    looks = Looks(monkeypatch, does)
    monkeypatch.setattr(cleaner, "Ending", ending)
    assert cleaner.reap(fake.machine, lines.append) == 0
    assert every.count() == (0, 0, 0)
    assert began == pytest.approx([0, 10.02, 20.02, 30.02]) and len(made) == 7
    assert "tried again: " + type(error).__name__ in lines[0]
    assert lines[1:] == [
        "a session left 7 of its processes: ended",
        "what a session left was looked for again, and nothing is left",
    ]


def test_an_error_that_stays(fake, every, monkeypatch):
    """After a minute the place says that it does not end. After ten the program
    leaves, for the one of the live release."""
    killed(every)
    late, lines = [], []

    def does(number, each):
        late.append((looks.now, every.count().late))
        raise ZeroDivisionError("ours")

    looks = Looks(monkeypatch, does)
    assert cleaner.reap(fake.machine, lines.append) == 1
    assert looks.now == 600 and late[-1][0] == 600
    assert late[:9] == [(10 * n, int(n > 6)) for n in range(9)]
    assert every.count() == (1, 1, 1)
    assert len(lines) == 2 and "ten minutes" in lines[1]


def test_a_try_that_fails_after_some_looks(fake, every, monkeypatch):
    """Always at the same step: that is no try that works, and no line for each."""
    killed(every)
    lines = []

    def does(number, each):
        if number % 5 == 0:
            raise OSError(5, "Input/output error")
        return set()

    looks = Looks(monkeypatch, does, clock=3.0)
    assert cleaner.reap(fake.machine, lines.append) == 1
    assert 600 < looks.now < 700 and every.count() == (1, 1, 1) and len(lines) == 2


def test_ten_minutes_since_the_last_one_that_worked(fake, every, monkeypatch):
    """One that worked for longer than that, and fails, has its ten minutes."""
    killed(every)
    lines = []

    def does(number, each):
        if number == 1 or 100 < number < 120:
            raise OSError(5, "Input/output error")
        return each if number == 120 else set()

    looks = Looks(monkeypatch, does, clock=10.0)
    assert cleaner.reap(fake.machine, lines.append) == 0
    assert looks.now > 1300 and sum("tried again" in line for line in lines) == 2


def test_the_ways_back_cannot_be_looked_at(fake, monkeypatch):
    """The same, when nothing is left in the places."""
    lines = []
    looks = Looks(monkeypatch, None)
    looks.pauses.append(0.0)
    agent = fake.accounts.pop("fivenines")
    looks.in_a_pause = lambda now: now < 30 or fake.accounts.update(fivenines=agent)
    assert cleaner.reap(fake.machine, lines.append) == 0
    assert "KeyError" in lines[0] and "again" in lines[1] and len(lines) == 2


def test_two_at_most_when_the_error_stays(fake, every):
    """However many are asked for: one that tries again, one that waits."""
    killed(every)
    agent = pwd.getpwuid(os.getuid()).pw_name
    argv = [sys.executable, "-c", STARTS, fake.top, fake.machine.run, "it fails", agent]
    them = [subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=2) for _ in range(6)]
    try:
        until = time.monotonic() + 20
        while time.monotonic() < until and sum(one.poll() is None for one in them) > 2:
            time.sleep(0.05)
        time.sleep(0.5)
        ends = [one.poll() for one in them]
        assert ends.count(None) == 2 and ends.count(0) == 4
        assert all(json.load(one.stdout)[0] == 0 for one in them if one.poll() == 0)
    finally:
        for one in them:
            one.kill()
            one.communicate()


HEAVY = ("cryptography", "ssl", "argparse", "json", "subprocess", "requests", "psutil")
STARTS = """
import json, os, sys
top, run, turns = sys.argv[1:4]
from fivenines_agent import __main__ as entry
before = set(sys.modules)
from fivenines_agent.shell import cleaner, machine
here = machine.Machine(top=top, root=os.getuid(), run=run, agent=sys.argv[4])
cleaner.Machine = lambda: here
if turns == "it leaves":
    cleaner.clean = None
    cleaner.Places.turn = lambda self: None
if turns == "it fails":
    cleaner.Ending = None
status = entry.shell(["reap", "0-12-0"])
print(json.dumps([status, sorted(set(sys.modules) - before)]))
"""


@pytest.mark.parametrize("turns", ["it leaves", "it works"])
def test_it_loads_nothing_heavy(fake, every, turns):
    """Not before its turn, nor after its work: many start when many sessions end."""
    killed(every)
    way_back = wayback.WayBack(fake.machine, reference.SESSION)
    way_back._listener.close()
    agent = pwd.getpwuid(os.getuid()).pw_name
    argv = [sys.executable, "-c", STARTS, fake.top, fake.machine.run, turns, agent]
    done = subprocess.run(argv, capture_output=True, text=True, check=True)
    status, loaded = json.loads(done.stdout)
    assert status == 0
    assert [name for name in loaded if name.split(".")[0] in HEAVY] == []
    ours = {name for name in loaded if name.startswith("fivenines_agent.shell.")}
    assert {name.rsplit(".", 1)[1] for name in ours} == {
        *("cleaner", "files", "kernel", "machine", "places", "processes", "wayback")
    }
    works = turns == "it works"
    assert (every.left() == {}) == works
    assert (os.listdir(fake.path("run/sessions")) == []) == works


# --- how it is asked for ------------------------------------------------------------------


@pytest.fixture
def systemctl(tmp_path, monkeypatch):
    path = tmp_path / "systemctl"

    def says(text):
        path.write_text(f"#!/bin/sh\necho $$ $* >> {path}.asked\n{text}\n")
        path.chmod(0o755)
        monkeypatch.setattr(cleaner, "SYSTEMCTL", str(path))

    def asked():
        with open(f"{path}.asked") as f:
            return [line.split(" ", 1) for line in f.read().splitlines()]

    says.asked = asked
    return says


def test_it_is_asked_for(systemctl):
    systemctl("exit 0")
    assert cleaner.ask(20.0)
    unit = f"fivenines-shell-reap@{os.getpid()}.service"
    assert systemctl.asked()[0][1] == f"--no-ask-password start --no-block {unit}"
    systemctl("exit 5")  # masked, or its file is not there
    assert not cleaner.ask(20.0)


def test_nobody_waits_for_a_systemd_that_does_not_answer(systemctl):
    systemctl("exec sleep 60")
    began = time.monotonic()
    assert not cleaner.ask(0.5)
    assert 0.5 <= time.monotonic() - began < 10
    pid = systemctl.asked()[0][0]
    assert not os.path.exists(f"/proc/{pid}")  # none is left


def test_a_machine_without_systemctl(monkeypatch):
    monkeypatch.setattr(cleaner, "SYSTEMCTL", "/nonexistent/systemctl")
    assert not cleaner.ask(20.0)
