"""The look for the package manager's lock takes time, and the others go on meanwhile.

A small false /proc, and events put between any two reads of the look, at every
place. What must hold each time, whatever the event:

- a process of the session that had the lock at any moment since the look began, and
  still runs, is not ended;
- a session where nobody had one is not held longer than `UNSURE_LIMIT`.
"""

import io
import itertools
import os
import random
import sys
import types
from collections import Counter

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import packages, processes, running

# A parent can have the higher number, and be read last: they start again at the end.
ME, SUDO, APT, DPKG, OTHER = 100, 140, 102, 103, 50
LOCKS = {"/lib/lock-frontend": 11, "/lib/lock": 12}
FRONT, LOCK = LOCKS
DISK = os.makedev(0xFE, 1)
LIMIT = 1.0
TICKS = 2
ONCE, ALWAYS = 1, 1 << 30
LOOK = 3  # as often as one look asks, in the test that has it


class One:
    def __init__(self, parent, began, lock=None, runs=True):
        self.parent, self.began, self.lock, self.runs = parent, began, lock, runs


class World:
    """Who runs. Each read of the look is counted, and `events` come before theirs:
    `{the number of the read: [an event, ...]}`. A read takes `TICKS`, and what begins
    with an event begins in the middle of it."""

    def __init__(self, held, events, locks=tuple(LOCKS)):
        self.locks = locks  # that this kind of system has
        self.all = {
            1: One(0, 0),
            OTHER: One(1, 5),
            ME: One(1, 10),
            SUDO: One(ME, 11),
            APT: One(SUDO, 12),
            DPKG: One(APT, 13),
        }
        for pid, lock in held.items():
            self.all[pid].lock = lock
        self.events, self.reads = events, 0
        self.fails = Counter()  # what cannot be read, and how often still
        self.left_out = set()  # of the next table
        self.hidden = set()  # from the reading of the table just now
        self.named = set()  # by a table
        self.had = {one for one in self.all.values() if one.lock}
        self.took = set()  # and no table said it yet: nobody can know it
        self.ever = set(self.had)
        self.seconds = 0.0  # that a slow machine takes

    # --- what happens -----------------------------------------------------------------

    def let_go(self, pid):
        if pid in self.all:
            one = self.all[pid]
            one.lock = None
            if one in self.hidden - self.named:  # between two readings in a row
                self.had.discard(one)  # nobody can know it

    def take(self, pid):
        held = {one.lock for one in self.all.values()}
        free = [lock for lock in self.locks if lock not in held]
        if pid in self.all and self.all[pid].runs and free:
            self.all[pid].lock = free[0]
            self.took.add(self.all[pid])
            self.ever.add(self.all[pid])

    def end(self, pid, taken_away=True):
        if pid not in self.all:
            return
        gone = self.all[pid]
        gone.runs, gone.lock = False, None
        if taken_away:
            del self.all[pid]
        for one in self.all.values():
            if one.parent == pid:
                one.parent = ME if self.is_ours(gone) else 1

    def give(self, pid, parent):
        """Its number is another's now."""
        self.end(pid)
        self.all[pid] = One(parent, self.now() + 1)

    def start(self, pid):
        """A new one takes a lock. The numbers start again from the first ones."""
        self.all[pid] = One(APT if APT in self.all else ME, self.now() + 1)
        self.take(pid)

    def fail(self, what, often):
        self.fails[what] += often

    def now(self):
        return 100 + TICKS * self.reads

    def is_slow(self):
        """More than any look may take."""
        self.seconds += 10.0

    def leave_out(self, pid):
        self.left_out.add(pid)

    def is_ours(self, one):
        while one.parent in self.all:
            if one.parent == ME:
                return True
            one = self.all[one.parent]
        return one.parent == ME

    # --- what is read -----------------------------------------------------------------

    def _read(self, what):
        for event, *arguments in self.events.get(self.reads, ()):
            getattr(self, event)(*arguments)
        self.reads += 1
        self.hidden.clear()
        if self.fails[what] > 0:
            self.fails[what] -= 1
            self.hidden = set(self.all.values()) if what == "the table" else set()
            raise OSError(5, "Input/output error")

    def _one(self, path):
        pid = int(path.split("/")[2])
        self._read(pid)
        if pid not in self.all:
            raise FileNotFoundError(2, "No such file or directory", path)
        return pid, self.all[pid]

    def open(self, path, mode="r", buffering=-1):
        if path == "/proc/locks":
            self._read("the table")
            rows = [
                f"{n}: POSIX  ADVISORY  WRITE {pid} fe:01:{LOCKS[one.lock]} 0 EOF\n"
                for n, (pid, one) in enumerate(self.all.items(), 1)
                if one.lock and pid not in self.left_out
            ]
            seen = {
                one
                for pid, one in self.all.items()
                if one.lock and pid not in self.left_out
            }
            self.had |= self.took & seen
            self.took -= seen
            self.named |= seen
            self.hidden = {self.all[pid] for pid in self.left_out if pid in self.all}
            self.left_out.clear()
            return io.BytesIO("".join(rows).encode())
        pid, one = self._one(path)
        what = path.split("/")[3]
        if what == "stat":
            state = "S" if one.runs else "Z"
            rest = f"{state} {one.parent} {pid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0"
            return io.BytesIO(f"{pid} (x) {rest} {one.began} 0\n".encode())
        if what == "status":
            return io.BytesIO(b"Name:\tx\nUid:\t0\t0\t0\t0\n")
        assert what == "fdinfo"
        if not one.lock:
            raise FileNotFoundError(2, "No such file or directory", path)
        row = f"1: POSIX  ADVISORY  WRITE {pid} fe:01:{LOCKS[one.lock]} 0 EOF"
        return io.BytesIO(f"pos:\t0\nflags:\t0100001\nlock:\t{row}\n".encode())

    def listdir(self, path):
        if path == "/proc":
            self._read("the list")
            return ["locks", "self", *map(str, self.all)]
        return ["7"] if self._one(path)[1].lock else []

    def readlink(self, path):
        lock = self._one(path)[1].lock
        if not lock:
            raise FileNotFoundError(2, "No such file or directory", path)
        return lock

    def stat(self, path):
        assert path in LOCKS, "a file of another can be on a disk that is dead"
        self._read("a lock's file")
        if path not in self.locks:
            raise FileNotFoundError(2, "No such file or directory", path)
        return types.SimpleNamespace(st_ino=LOCKS[path], st_dev=DISK)

    def clock_gettime(self, _):
        return self.now() / os.sysconf("SC_CLK_TCK")

    def getpid(self):
        return ME

    def __getattr__(self, name):  # as the module `os`
        return getattr(os, name)


def session(world):
    """One whose end has come."""
    here = running.Running.__new__(running.Running)
    here._machine = types.SimpleNamespace(
        locks="/proc/locks", package_locks=tuple(LOCKS), root=0
    )
    here._log = lambda text: None
    here._opened = types.SimpleNamespace(session="x")
    here._relayed = types.SimpleNamespace(all_at_once=False, leave_soon=lambda _: None)
    here._place = types.SimpleNamespace(no_wait=lambda: None)
    here._let_go_on = lambda held: None  # it signals, and is asked for nothing here
    here._clock = lambda: 0.0
    here._holds, here._seen, here._unplaced = {}, {}, {}
    here._at_work = {}
    here._unsure = here._finished = False
    here._unsure_until = here._finish_until = here._stop_until = running.NEVER
    here._clean_at = running.NEVER
    return here


def put(monkeypatch, world):
    for module in (packages, processes):
        monkeypatch.setattr(module, "os", world)
        monkeypatch.setattr(module, "open", world.open, raising=False)
    clock = types.SimpleNamespace(
        CLOCK_BOOTTIME=7,
        clock_gettime=world.clock_gettime,
        monotonic=lambda: world.seconds,
    )
    monkeypatch.setattr(packages, "time", clock, raising=False)


def wrong(monkeypatch, name, events):
    """What does not hold, or None."""
    world = World(HELD[name], events, THERE.get(name, tuple(LOCKS)))
    put(monkeypatch, world)
    here, now = session(world), 0.0

    def at_work():
        return [
            pid
            for pid, one in world.all.items()
            if one in world.had and one.runs and world.is_ours(one)
        ]

    while here._lets_finish(now):
        now += running.FINISH_EVERY
        if now > LIMIT + 2 * running.FINISH_EVERY:
            some = any(world.is_ours(one) for one in world.ever)
            return None if some else "nobody had one, and it is held"
    if at_work() and now < LIMIT:
        return f"{at_work()} had one, and is ended"
    if at_work() and not any(often > 9 for often in world.fails.values()):
        return f"{at_work()} had one, all can be read, and is ended"
    return None


HELD = {
    "nobody": {},
    "one": {APT: FRONT},
    "one, and there is no other lock": {APT: FRONT},
    "the one below": {DPKG: LOCK},
    "two": {APT: FRONT, DPKG: LOCK},
    "one that is not ours": {OTHER: FRONT},
}
THERE = {"one, and there is no other lock": (FRONT,)}
EVENTS = [
    *((name, pid) for pid in (APT, DPKG, OTHER) for name in ("let_go", "take", "end")),
    *(("end", pid, False) for pid in (APT, DPKG)),  # dead, and not taken away
    ("end", SUDO),  # the parent of one that had it
    *(("give", pid, to) for pid in (SUDO, APT, DPKG, OTHER) for to in (ME, 1)),
    *(("start", pid) for pid in (60, 200)),
    *(("leave_out", pid) for pid in (APT, DPKG, OTHER)),
    ("is_slow",),
    *(
        ("fail", what, often)
        for what in (SUDO, APT, DPKG, OTHER, "the table", "the list", "a lock's file")
        for often in (ONCE, ALWAYS)
    ),
]


# Before the first read it had no lock, or was not there. But the first table can
# leave one out, or fail, as each other one.
AT_FIRST = [event for event in EVENTS if event[0] in ("leave_out", "fail", "is_slow")]


@pytest.fixture(autouse=True)
def limit(monkeypatch):
    monkeypatch.setattr(running, "UNSURE_LIMIT", LIMIT)


def places(monkeypatch, held):
    """How many reads two looks have when nothing happens."""
    world = World(held, {})
    with monkeypatch.context() as here:
        put(here, world)
        one = session(world)
        one._lets_finish(0.0)
        one._lets_finish(running.FINISH_EVERY)
    return world.reads


def said(found):
    kinds = Counter(f"{held}: {what}" for held, _, what in found)
    return f"{len(found)}: {kinds.most_common(8)}, as {found[:6]}"


@pytest.mark.parametrize("held", HELD)
def test_an_event_between_any_two_reads(monkeypatch, held):
    found = []
    for at in range(places(monkeypatch, HELD[held]) + 1):
        for event in EVENTS if at else AT_FIRST:
            what = wrong(monkeypatch, held, {at: [event]})
            if what:
                found.append((held, (at, event), what))
    assert not found, said(found)


@pytest.mark.parametrize(
    "held, first, then",
    [
        ("one", ("leave_out", APT), ("let_go", APT)),
        ("the one below", ("leave_out", DPKG), ("let_go", DPKG)),
        ("one", ("fail", "the table", ONCE), ("let_go", APT)),
        ("one", ("fail", "the list", ONCE), ("let_go", APT)),
        ("one", ("fail", "a lock's file", ONCE), ("let_go", APT)),
        (
            "one, and there is no other lock",
            ("fail", "a lock's file", ONCE),
            ("let_go", APT),
        ),
        ("one that is not ours", ("give", OTHER, ME), ("take", OTHER)),
        ("nobody", ("start", 60), ("let_go", 60)),  # while the table is read
    ],
)
def test_two_events_that_belong_together(monkeypatch, held, first, then):
    """At every two places. What the table said is kept until somebody can say who it
    is, and a number is another's from then on."""
    found, most = [], places(monkeypatch, HELD[held]) // 2
    for one, two in itertools.combinations_with_replacement(range(most), 2):
        if not two:
            continue
        events = {one: [first]}
        events.setdefault(two, []).append(then)
        broken = wrong(monkeypatch, held, events)
        if broken:
            found.append((held, events, broken))
    assert not found, said(found)


@pytest.mark.parametrize(
    "held, first, then",
    [
        ("one", ("fail", "the list", LOOK), ("let_go", APT)),
        ("the one below", ("fail", "the list", LOOK), ("let_go", DPKG)),
        ("one", ("fail", SUDO, LOOK), ("let_go", APT)),
        ("one", ("fail", "the list", LOOK), ("give", APT, ME)),
        ("one that is not ours", ("fail", "the list", LOOK), ("let_go", OTHER)),
        ("one that is not ours", ("fail", "the list", LOOK), ("give", OTHER, ME)),
        ("one that is not ours", ("fail", "the list", ALWAYS), ("let_go", OTHER)),
    ],
)
def test_one_that_nobody_can_place(monkeypatch, held, first, then):
    """The table named it, and for a whole look nobody can say whose it is. The next
    look can, and it has let go of the lock by then: ours is waited for, and another
    account's is not, whether it can be told or not."""
    monkeypatch.setattr(packages, "TABLES_MOST", 3)
    looks = places(monkeypatch, HELD[held])
    found = []
    for one, two in itertools.combinations_with_replacement(range(looks), 2):
        events = {one: [first]}
        events.setdefault(max(two, 1), []).append(then)
        broken = wrong(monkeypatch, held, events)
        if broken:
            found.append((held, events, broken))
    assert not found, said(found)


def test_one_that_was_named_is_placed_by_the_next_look(monkeypatch):
    """Whichever the two looks are."""
    for who, sure in itertools.product((APT, OTHER), (False, True)):
        world = World({who: FRONT}, {})
        world.fails["the list"] = ALWAYS
        one, unplaced = world.all[who], {}
        put(monkeypatch, world)
        machine = session(world)._machine
        held, missed = packages.holders(machine, sure, unplaced)
        assert not held and missed and unplaced.keys() == {who}
        world.let_go(who)
        assert not packages.holders(machine, not sure, unplaced).held
        assert unplaced.keys() == {who}  # still nobody can say
        world.fails.clear()
        held, missed = packages.holders(machine, not sure, unplaced)
        assert held == ({(APT, one.began): FRONT} if who == APT else {})
        assert not missed and not unplaced


@pytest.mark.parametrize("after, waits", [(59.0, True), (61.0, False)])
def test_a_look_while_the_session_is_open_hands_it_on(monkeypatch, after, waits):
    """To the look at the end, for as long as one that was seen with a lock."""
    world, later = World({APT: FRONT}, {}), [0.0]
    put(monkeypatch, world)
    monkeypatch.setattr(running, "ticks", lambda: packages.ticks() + later[0])
    here = session(world)
    here._terminal, here._locks_at = object(), 0.0
    here._session = types.SimpleNamespace(reason=None, hold_idle=lambda *_: None)
    world.fails["the list"] = ALWAYS
    assert here._look_for_locks() and here._unplaced.keys() == {APT}
    world.let_go(APT)
    later[0], here._locks_at = after * packages.TICKS, 0.0
    assert here._look_for_locks() and bool(here._unplaced) == waits
    world.fails.clear()
    assert here._lets_finish(0.0) == waits


def test_a_number_that_is_another_s_since(monkeypatch):
    world = World({}, {})
    put(monkeypatch, world)
    unplaced = {APT: (FRONT, world.all[APT].began - 1.0, True)}
    look = packages.holders(session(world)._machine, True, unplaced)
    assert look == ({}, None) and not unplaced


def test_two_events(monkeypatch):
    """All of them take a minute or more: some, and other ones with another seed."""
    seed = int(os.environ.get("LOOK_SEED", "3257"))
    draw, found = random.Random(seed), []
    most = {name: places(monkeypatch, held) for name, held in HELD.items()}
    for _ in range(int(os.environ.get("LOOK_RUNS", "4000"))):
        name = draw.choice(list(HELD))
        events = {}
        for at in sorted(draw.randint(0, most[name]) for _ in range(2)):
            event = draw.choice(EVENTS if at else AT_FIRST)
            events.setdefault(at, []).append(event)
        what = wrong(monkeypatch, name, events)
        if what:
            found.append((name, events, what))
    assert not found, said(found)


@pytest.mark.parametrize(
    "event",
    [("end", SUDO), ("give", SUDO, 1), ("give", SUDO, ME), ("fail", DPKG, ONCE)],
)
def test_what_is_read_again_in_the_same_look(monkeypatch, event):
    """The child of a parent that ended is ours all the same."""
    for at in range(1, 9):
        world = World({}, {at: [event]})
        put(monkeypatch, world)
        ours, whole = processes.below()
        assert whole and {APT, DPKG} <= ours.keys(), at


def test_one_that_is_dead_does_not_run(monkeypatch):
    world = World({}, {0: [("end", DPKG, False)]})
    put(monkeypatch, world)
    ours, whole = processes.below()
    assert whole and APT in ours and DPKG not in ours


def test_what_is_never_read(monkeypatch):
    """The look comes to its end, and says that this is not all."""
    for what in (DPKG, SUDO, "the list"):
        world = World({}, {0: [("fail", what, ALWAYS)]})
        put(monkeypatch, world)
        assert not processes.below()[1], what
    world = World({}, {})
    world.all[APT].parent = 999  # nobody that we can see
    put(monkeypatch, world)
    assert not processes.below()[1]


def test_a_look_now_and_then(monkeypatch):
    """The table alone: what is missing from it (`leave_out`) is seen the next time."""
    for at, event in itertools.product(range(1, 40), EVENTS):
        if event[0] == "leave_out":
            continue
        world = World({APT: FRONT}, {at: [event]})
        one = world.all[APT]
        put(monkeypatch, world)
        held, missed = packages.holders(session(world)._machine)
        assert missed or not one.runs or (APT, one.began) in held, (at, event)


def test_a_lock_that_goes_from_hand_to_hand(monkeypatch):
    """There is an end to one look, and it says that it is not whole."""
    monkeypatch.setattr(packages, "TABLES_MOST", 2)
    world = World({APT: FRONT}, {1: [("take", DPKG)], 12: [("take", OTHER)]})
    put(monkeypatch, world)
    assert packages.holders(session(world)._machine).missed


def test_one_at_work_when_no_look_is_whole_any_more(monkeypatch):
    """It was seen with the lock, and from then on something cannot be read. Minutes
    later the person closes: it is waited for, for as long as it runs."""
    monkeypatch.setattr(running, "UNSURE_LIMIT", 10.0)
    world, now = World({APT: FRONT}, {}), [0.0]
    put(monkeypatch, world)
    here = session(world)
    here._clock = lambda: now[0]
    here._terminal, here._locks_at, holds = object(), 0.0, []
    here._session = types.SimpleNamespace(
        reason=None, hold_idle=lambda _, at_work: holds.append(at_work)
    )
    assert here._look_for_locks()
    world.fails["the list"] = ALWAYS
    while now[0] < 300.0:
        now[0] += running.LOCKS_EVERY
        assert here._look_for_locks()
    assert all(holds)
    for _ in range(100):
        now[0] += running.FINISH_EVERY
        assert here._lets_finish(now[0])
    del world.all[APT]
    now[0] += running.FINISH_EVERY
    assert here._lets_finish(now[0])  # who else is there cannot be known
    now[0] += 10.0
    assert not here._lets_finish(now[0]) and not here._holds


@pytest.mark.parametrize("told", [False, True], ids=["a close", "a TERM"])
def test_one_at_work_when_the_machine_was_suspended(monkeypatch, told):
    """This program did not run for an hour, the end comes at once, and that look cannot
    be made: who was at work before is not forgotten."""
    world, said = World({APT: FRONT}, {}), []
    put(monkeypatch, world)
    here = session(world)
    here._log, here._clock = said.append, lambda: 0.0
    here._terminal, here._locks_at = object(), 0.0
    here._session = types.SimpleNamespace(reason=None, hold_idle=lambda *_: None)
    assert here._look_for_locks()
    world.fails["the list"] = ALWAYS
    here._relayed.all_at_once = told  # nobody is waited for, and it says who is cut
    here._clock = lambda: 3600.0
    assert here._lets_finish(3600.0) != told
    assert [pid for pid, _ in here._holds] == [APT] * (not told)
    line = f"process {APT} had {FRONT} and still runs" if told else "it may finish"
    assert any(line in text for text in said)
