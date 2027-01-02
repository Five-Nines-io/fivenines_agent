"""`shell reap`, the cleaner: how it is asked for, its turn, its pace, its end."""

import asyncio
import errno
import functools
import json
import os
import subprocess
import sys
import time
import types
import uuid

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

import fcntl
import pwd

from fivenines_agent import remote_shell, remote_shell_session
from fivenines_agent.shell import cleaner, processes, wayback
from fivenines_agent.shell.births import Births
from fivenines_agent.shell.machine import Machine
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


def session(fake, every, number, audit):
    """One as an opening makes it, by its number: its place, and its way back."""
    name = str(uuid.UUID(int=number))
    place = every.take(20, 1, KEY)
    place.add(user="shell-seb")
    way_back = wayback.WayBack(fake.machine, name)
    if audit:  # without, its program ends before the shell runs anything
        place.add(audit=audit)
    return place, way_back


def kill(place, way_back):
    place.leave(clean=False)
    way_back._listener.close()


def ways_back(fake):
    """The numbers of those that have one."""
    names = os.listdir(fake.path("run/sessions"))
    return {uuid.UUID(name.removesuffix(".sock")).int for name in names}


def clean(every, say=lambda text: None, fake=None):
    sweeps = functools.partial(wayback.sweep, fake.machine) if fake else lambda: None
    machine = (
        fake.machine
        if fake
        else Machine(package_locks=(), cgroups=("/none", "/none/here"))
    )
    waits, births = cleaner.Waits(machine, every, say), Births(machine, every, say)
    assert cleaner.clean(every, say, sweeps, waits, births)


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
        if self.now > 20_000:
            raise Enough  # it would never end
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
    clean(every)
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
    clean(every)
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
    clean(every)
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
    clean(every, lambda text: lines.append((looks.now // 60, text)))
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


def test_one_place_does_not_wait_for_another(every, monkeypatch):
    killed(every)
    killed(every, AUDIT + 1)
    left = []

    def does(number, each):
        left.append(every.left())
        return {AUDIT + 1} if number == 1 else each if number == 3 else set()

    Looks(monkeypatch, does)
    clean(every)
    assert left == [{1: {AUDIT}, 2: {AUDIT + 1}}, {1: {AUDIT}}, {1: {AUDIT}}]


@pytest.mark.parametrize("ends, again", [(40, 61), (60, 70)])
def test_a_place_that_is_killed_again_begins_from_nothing(
    every, monkeypatch, ends, again
):
    """The same place, given back and taken in one rest of the cleaner, while another
    session does not end. The minute of the first one is not the second one's."""
    killed(every)
    killed(every, AUDIT + 1)
    counts, lines, began = [], [], []

    def does(number, each):
        if looks.now > 200:
            return each
        return {AUDIT} if looks.now >= ends else set()

    def meanwhile(now):
        if now >= again and not began:
            # In the rest that comes right after the first one was given back.
            assert set(every.left()) == {2}
            assert any("ended" in text for _, text in lines)
            killed(every, AUDIT + 2)
            assert set(every.left()) == {1, 2}
            began.extend([now, len(lines)])
        elif began:
            counts.append((now, every.count()))

    looks = Looks(monkeypatch, does, clock=1.0, still=True)
    looks.in_a_pause = meanwhile
    clean(every, lambda text: lines.append((looks.now, text)))
    now, said = began
    late = [when for when, count in counts if count == (2, 2, 2)]
    assert now + 60 <= late[0] <= now + 95  # with the rest between two looks
    told = [when for when, text in lines[said:] if "place 1 stays taken" in text]
    assert len(told) == 1 and now + 60 <= told[0] <= now + 95


class Enough(BaseException):
    """No error, for the cleaner goes on after those."""


def is_taken_back(fake, live, monkeypatch, short):
    """By an agent that starts again: it takes ten at most (`SESSIONS_MAX`), and the
    newest is the last of its list."""
    if not short.is_symlink():  # an address has 107 characters
        short.symlink_to(fake.path("run/sessions"))
    monkeypatch.setattr(remote_shell, "SESSIONS_PATH", str(short))
    listed = remote_shell.session_ids
    monkeypatch.setattr(remote_shell, "session_ids", lambda: sorted(listed()))

    async def starts_again():
        shell = types.SimpleNamespace(settings=None, configs=0)
        worker = types.SimpleNamespace(shell=shell, until=lambda _: asyncio.sleep(60))
        watch = asyncio.create_task(remote_shell_session.Sessions(worker).watch())
        until = time.monotonic() + 2
        while not (came := live.accept()) and time.monotonic() < until:
            await asyncio.sleep(0.01)
        watch.cancel()
        return came

    if came := asyncio.run(starts_again()):
        came.close()
    return came is not None


@pytest.mark.parametrize("killed_at", ["its number is there", "before its number"])
def test_a_live_session_is_found_while_another_one_never_ends(
    fake, every, monkeypatch, tmp_path_factory, killed_at
):
    """The sockets of the dead ones cannot stay for as long as one of them does not
    end, and one that was killed before its number has no place that names it."""
    for number in range(1, 14):
        has_number = number == 13 or killed_at == "its number is there"
        kill(*session(fake, every, number, has_number and AUDIT + number))
    _, live = session(fake, every, 99, AUDIT + 99)

    def does(number, each):
        if number == 2:
            raise Enough
        return each - {AUDIT + 13}

    with monkeypatch.context() as patch, pytest.raises(Enough):
        Looks(patch, does)
        cleaner.reap(fake.machine, lambda text: None)
    short = tmp_path_factory.mktemp("s") / "s"
    assert is_taken_back(fake, live, monkeypatch, short)
    assert ways_back(fake) == {99}


# --- what fails for one session is its own -------------------------------------------------


class Table:
    """The processes of killed sessions, for the real look, with a clock and a
    processor of its own. A process of ours in these places has no such number."""

    def __init__(self, monkeypatch):
        self.of = {}  # number of a process: number in the audit
        self.held, self.unread, self.keeps = set(), set(), None
        self.now, self.used, self.looks, self.pauses = 0.0, 0.0, 0, []
        real = processes.Ending.look
        for name in ("signal_one", "ends_with_sessions", "_fields"):
            monkeypatch.setattr(processes, name, getattr(self, name.strip("_")))
        monkeypatch.setattr(processes, "_session_of", lambda pid: self.of.get(pid, 1))
        monkeypatch.setattr(processes, "_numbers", lambda: set(self.of))
        monkeypatch.setattr(processes, "started_at", lambda pid: 1)
        monkeypatch.setattr(cleaner, "_processor", lambda: self.used)
        monkeypatch.setattr(cleaner.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(cleaner.time, "sleep", self.sleep)

        def look(ending, each):
            self.looks += 1
            self.used += 0.01
            self.pauses.append(0.0)
            return real(ending, each)

        monkeypatch.setattr(processes.Ending, "look", look)

    def sleep(self, seconds):
        self.now += seconds
        if self.pauses:
            self.pauses[-1] += seconds

    def signal_one(self, pid, _, is_one):
        assert is_one(pid)
        if pid not in self.held:
            del self.of[pid]
        return True

    def ends_with_sessions(self, pid):
        if pid in self.unread:
            raise PermissionError(13, "Permission denied")
        return True

    def fields(self, pid):
        return [b"S", b"1", *[b"0"] * 17, b"1"]


def cannot_go(monkeypatch, number):
    """The socket of this one stays, whoever asks. Each time that it was tried."""
    real, name, tried = os.unlink, f"{uuid.UUID(int=number)}.sock", []

    def unlink(path, **more):
        if path == name:
            tried.append(time.monotonic())
            raise PermissionError(1, "Operation not permitted")
        real(path, **more)

    monkeypatch.setattr(os, "unlink", unlink)
    return tried


FIRST, SECOND = 4_300_001, 4_300_002  # over the highest number a process can have


def keeps_the_lock(fake, table):
    table.keeps = os.open(fake.path("run/sessions.lock"), os.O_RDONLY)
    fcntl.flock(table.keeps, fcntl.LOCK_EX)


FAILS = {
    "nothing": lambda patch, table, fake: None,
    "its place cannot be emptied": lambda patch, table, fake: fails_for(patch, 1, 999),
    "its socket cannot be taken away": lambda patch, table, fake: cannot_go(patch, 1),
    "its program does not end": lambda patch, table, fake: table.held.add(FIRST),
    "killed before its number": lambda patch, table, fake: None,
    "what is its own cannot be read": lambda patch, table, fake: table.unread.add(
        FIRST
    ),
    "the lock of the sockets is kept": lambda patch, table, fake: keeps_the_lock(
        fake, table
    ),
}


@pytest.mark.parametrize("later", [0, 1, 2, 3, 4, 8], ids=lambda n: f"{n} looks later")
@pytest.mark.parametrize("what", FAILS)
def test_what_fails_for_one_session_is_its_own(
    fake, every, monkeypatch, tmp_path_factory, what, later
):
    """Against a second one, killed some looks later, and one that is open. The place of
    the second is free after as many looks as if it were alone, four, and an agent that
    starts again finds the one that is open."""
    began, took = [], []
    with monkeypatch.context() as patch:
        table = Table(patch)
        number = 0 if what == "killed before its number" else AUDIT + 1
        first, second, (_, live) = (
            session(fake, every, 1, number),
            session(fake, every, 2, AUDIT + 2),
            session(fake, every, 99, AUDIT + 99),
        )
        kill(*first)
        if number:
            table.of[FIRST] = number
        FAILS[what](patch, table, fake)

        def killed_now():
            kill(*second)
            table.of[SECOND] = AUDIT + 2
            began.append(table.looks)

        def sleeps(seconds):
            table.now += seconds
            if not began and (table.looks == later or not every.left()):
                killed_now()
            elif began and 2 not in every.left():
                took.append(table.looks - began[0])
                raise Enough
            assert table.looks < 40, "it is not free"

        patch.setattr(cleaner.time, "sleep", sleeps)
        if not later:
            killed_now()
        with pytest.raises(Enough):
            while cleaner.reap(fake.machine, lambda text: None) == 0:
                killed_now()  # nothing was left of the first one
    stay = {
        "its socket cannot be taken away": {1},
        "the lock of the sockets is kept": {1, 2},
    }
    # Signals wait beside one that is nearly free, whether something fails for it or
    # not: until its third look that found nothing, and never after.
    assert 4 <= took[0] <= 4 + {2: 2, 3: 1}.get(later, 0)
    assert ways_back(fake) == {99} | stay.get(what, set())
    short = tmp_path_factory.mktemp("s") / "s"
    assert is_taken_back(fake, live, monkeypatch, short)
    if table.keeps:
        os.close(table.keeps)


@pytest.mark.parametrize("which", [1, 2, 3])
def test_a_socket_that_stays_stops_no_other(fake, every, monkeypatch, which):
    """Wherever the directory lists it."""
    for number in (1, 2, 3):
        kill(*session(fake, every, number, 0))
    cannot_go(monkeypatch, which)
    with pytest.raises(PermissionError):
        wayback.sweep(fake.machine)
    assert ways_back(fake) == {which}


def test_it_rests_while_a_place_always_fails(fake, every, monkeypatch):
    """Nothing is left of that session, which is no reason to look all the time: its
    pause grows to half a minute."""
    kill(*session(fake, every, 1, AUDIT + 1))
    table = Table(monkeypatch)
    fails_for(monkeypatch, 1, 999)
    assert cleaner.reap(fake.machine, lambda text: None) == 1
    assert max(table.pauses) == pytest.approx(cleaner.REST_MOST, abs=0.1)
    assert table.looks < 45


@pytest.mark.parametrize("waits", ["nobody", "one that ends", "one that never ends"])
def test_a_place_that_fails_for_ten_minutes(fake, every, monkeypatch, waits):
    """Systemd starts the program again then, for an update can have corrected it since:
    when the others wait for nothing more, and after an hour at the latest. Whoever
    finds no place is told since the first minute that it is not cleaned."""
    kill(*session(fake, every, 1, AUDIT + 1))
    second = session(fake, every, 2, AUDIT + 2)
    lines, left, late = [], [], []

    def does(number, each):
        if every.count().late == len(every.left()):
            late.append(looks.now)
        left.append((looks.now, set(every.left())))
        if looks.now > 550 and waits != "nobody" and 2 not in every.left():
            if not left[-2][1] & {2}:
                kill(*second) if not killed_at else None
                killed_at.append(looks.now)
        never = waits == "one that never ends" or looks.now < 700
        return each - ({AUDIT + 2} if never else set())

    killed_at = []
    looks = Looks(monkeypatch, does, still=True)
    fails_for(monkeypatch, 1, 9999)
    assert cleaner.reap(fake.machine, lines.append) == 1
    if waits == "nobody":
        assert 600 <= looks.now < 631
    elif waits == "one that ends":
        assert 700 <= looks.now < 731 and every.left() == {1: {AUDIT + 1}}
    else:
        assert 3600 <= looks.now < 3631 and set(every.left()) == {1, 2}
    assert 60 <= late[0] < 60 + 31 + 31  # one look says it, and the next one sees it
    assert "Input/output error" in lines[0] and "begun again" in lines[-1]
    assert sum("to empty place 1 fails" in line for line in lines) == 1


@pytest.mark.parametrize("then", ["it is open", "it was killed too"])
def test_the_place_of_another_session_is_not_touched(fake, every, monkeypatch, then):
    """The number that a look was made for is read again under the lock of the place:
    another one can have freed it since, and a session taken it."""
    kill(*session(fake, every, 1, AUDIT))
    first, lines, seen = fake.path("run/places/1"), [], []

    def does(number, each):
        if number == 1:
            os.truncate(first, 0)
            seen.append(session(fake, every, 2, AUDIT + 1))
            if then == "it was killed too":
                kill(*seen[0])
            with open(first) as f:
                seen.append(f.read())
            return {AUDIT}
        with open(first) as f:
            seen.append(f.read())
        return each

    looks = Looks(monkeypatch, does)
    clean(every, lines.append, fake)
    if then == "it is open":
        with open(first) as f:
            assert f.read() == seen[1] and "audit" in seen[1]
        assert 2 in ways_back(fake) and looks.made == 1 and not lines
        assert wayback.is_open(fake.machine, str(uuid.UUID(int=2)))
    else:
        # Only the word is another: the cleaner says that it waits for nobody.
        assert seen[2] == seen[1].replace("wait yes", "wait not")
        assert looks.made == 2 and every.left() == {}
        assert lines == ["a session left 7 of its processes: ended"]


def test_a_way_back_that_answers_stays(fake, every, monkeypatch):
    """The session of the same name that was opened since, in another place."""
    kill(*session(fake, every, 1, AUDIT))
    _, live = session(fake, every, 1, AUDIT + 1)
    Looks(monkeypatch, lambda number, each: set(each))
    clean(every, fake=fake)
    assert ways_back(fake) == {1} and every.count() == (1, 0, 0)
    live.leave()


def test_a_way_back_that_cannot_be_taken_away(fake, every, monkeypatch):
    """The place is given back all the same, and the socket has its turn later."""
    kill(*session(fake, every, 1, AUDIT))
    looks, seen, lines = Looks(monkeypatch, lambda number, each: set(each)), [], []
    agent = fake.accounts.pop("fivenines")

    def meanwhile(now):
        seen.append((every.count(), ways_back(fake)))
        fake.accounts["fivenines"] = agent

    looks.in_a_pause = meanwhile
    assert cleaner.reap(fake.machine, lines.append) == 0
    assert seen == [((0, 0, 0), {1})] and ways_back(fake) == set()
    fails, ended, works = lines
    assert "KeyError" in fails and "ended" in ended and "works now" in works


def fails_for(monkeypatch, name, times):
    """The place with this name cannot be emptied, so many times."""
    real, tried = os.ftruncate, []

    def ftruncate(fd, size):
        if os.readlink(f"/proc/self/fd/{fd}").endswith(f"/places/{name}"):
            tried.append(cleaner.time.monotonic())
            if len(tried) <= times:
                raise OSError(5, "Input/output error")
        real(fd, size)

    monkeypatch.setattr(os, "ftruncate", ftruncate)
    return tried


def test_a_place_that_could_not_be_emptied_once(fake, every, monkeypatch):
    """Nobody has to ask again: it is tried again in the next turn."""
    kill(*session(fake, every, 1, AUDIT))
    Looks(monkeypatch, lambda number, each: set(each))
    tried, lines = fails_for(monkeypatch, 1, 1), []
    assert cleaner.reap(fake.machine, lines.append) == 0
    assert every.left() == {} and ways_back(fake) == set()
    assert tried == pytest.approx([0, 0.01])
    fails, works, ended = lines
    assert "Input/output error" in fails and "works now" in works and "ended" in ended


def test_a_place_that_failed_and_that_somebody_else_emptied(fake, every, monkeypatch):
    kill(*session(fake, every, 1, AUDIT))
    looks = Looks(monkeypatch, lambda number, each: set(each), still=True)
    fails_for(monkeypatch, 1, 999)
    looks.in_a_pause = lambda now: now < 30 or os.truncate(fake.path("run/places/1"), 0)
    assert cleaner.reap(fake.machine, lambda text: None) == 0
    assert 30 <= looks.now < 32


@pytest.mark.parametrize("who", ["the look", "nobody can look"])
def test_a_place_that_cannot_be_said_late(fake, every, monkeypatch, who):
    """The others say it all the same, whichever comes first."""
    for number in (1, 2, 3):
        kill(*session(fake, every, number, AUDIT + number))
    middle, real = list(every.left())[0], Places.say_late

    def say_late(self, number):
        if number == middle:
            raise OSError(28, "No space left on device")
        real(self, number)

    monkeypatch.setattr(Places, "say_late", say_late)

    def does(number, each):
        if who == "nobody can look":
            raise KeyError("ours")
        return each if looks.now > 100 else set()

    seen = []
    looks = Looks(monkeypatch, does)
    looks.in_a_pause = lambda now: now > 90 and seen.append(every.count())
    cleaner.reap(fake.machine, lambda text: None)
    assert seen[0] == (3, 3, 2)


def test_it_leaves_when_two_are_there(fake, every, monkeypatch):
    killed(every)
    first = every.turn()
    monkeypatch.setattr(Places, "turn", lambda self, **_: None)
    monkeypatch.setattr(cleaner, "clean", None)
    assert cleaner.reap(fake.machine, None) == 0
    os.close(first)


def test_what_it_answers(fake, every, monkeypatch, capsys):
    """2 is what systemd does not try again: root has to change something first. What
    can pass by itself is 1. It is not being cleaned then, and the place says so when
    it can."""
    lines = []
    other = type(fake.machine)(root=os.getuid() + 1)
    assert cleaner.reap(other, lines.append) == 2 and "as root" in lines.pop()
    killed(every)

    for error in OSError(24, "Too many open files"), MemoryError():

        def full(self, error=error, **_):
            raise error

        with monkeypatch.context() as patch:
            patch.setattr(Places, "turn", full)
            assert cleaner.reap(fake.machine, lines.append) == 1
        said = f"{type(error).__name__}: {error}"
        assert lines.pop().endswith(said) and every.count() == (1, 1, 1)
    real = os.open

    def short(path, flags, *rest, **more):
        if path == "places":
            raise OSError(why, os.strerror(why))
        return real(path, flags, *rest, **more)

    # The same, where it is said in words for root. And one that only root can change.
    short_of = (errno.ENFILE, errno.ENOMEM, errno.ENOSPC)
    for why, answer in (*((one, 1) for one in short_of), (errno.ELOOP, 2)):
        with monkeypatch.context() as patch:
            patch.setattr(os, "open", short)
            assert cleaner.reap(fake.machine, lines.append) == answer
            assert os.strerror(why) in lines.pop()
    os.chmod(fake.path("run"), 0o777)
    assert cleaner.reap(fake.machine, lines.append) == 2
    assert "chmod go-w" in lines.pop() and not lines
    assert cleaner.main(["reap", "a", "b"]) == 2
    assert "usage" in capsys.readouterr().err
    monkeypatch.setattr(cleaner, "reap", lambda machine, instance: machine.root + 7)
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


def test_the_sockets_alone_cannot_be_looked_at(fake, monkeypatch):
    """No place is left, and nobody asks again: it goes on, without a look at the
    processes."""
    lines = []
    looks = Looks(monkeypatch, None)
    looks.pauses.append(0.0)
    agent = fake.accounts.pop("fivenines")
    looks.in_a_pause = lambda now: now < 30 or fake.accounts.update(fivenines=agent)
    assert cleaner.reap(fake.machine, lines.append) == 0
    assert "KeyError" in lines[0] and "works now" in lines[1] and len(lines) == 2


def test_a_socket_that_stays_when_no_place_is_left(fake, every, monkeypatch):
    """After ten minutes it is another program's turn, as for a place, and until then
    it is no reason to try all the time."""
    kill(*session(fake, every, 1, 0))
    looks, lines = Looks(monkeypatch, None), []
    looks.pauses.append(0.0)
    tried = cannot_go(monkeypatch, 1)
    assert cleaner.reap(fake.machine, lines.append) == 1
    assert 600 <= looks.now < 631 and ways_back(fake) == {1}
    assert len(tried) < 50
    assert "Operation not permitted" in lines[0] and "begun again" in lines[1]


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
    cleaner.Places.turn = lambda self, **_: None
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
        *("births", "cleaner", "files", "kernel", "machine", "packages"),
        *("places", "processes", "systems", "wayback"),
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
    assert cleaner.ask(20.0) == ""
    unit = f"fivenines-shell-reap@{os.getpid()}.service"
    assert systemctl.asked()[0][1] == f"--no-ask-password start --no-block {unit}"
    systemctl("exit 5")  # masked, or its file is not there
    assert cleaner.ask(20.0) == cleaner.NOT_STARTED == "no cleaner could be started"


def test_nobody_waits_for_a_systemd_that_does_not_answer(systemctl):
    systemctl("exec sleep 60")
    began = time.monotonic()
    assert cleaner.ask(3.0) == cleaner.NO_ANSWER
    assert "did not say" in cleaner.NO_ANSWER  # it can have started one
    assert 3.0 <= time.monotonic() - began < 20
    pid = systemctl.asked()[0][0]
    assert not os.path.exists(f"/proc/{pid}")  # none is left


def test_a_machine_without_systemctl(monkeypatch):
    monkeypatch.setattr(cleaner, "SYSTEMCTL", "/nonexistent/systemctl")
    assert cleaner.ask(20.0) == cleaner.NOT_STARTED
