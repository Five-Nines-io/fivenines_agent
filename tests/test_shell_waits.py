"""The cleaner lets the package manager of a killed session finish: until when, for whom,
and what is written before anybody is told to end."""

import math
import os
import sys

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import cleaner, packages
from fivenines_agent.shell import places as module
from fivenines_agent.shell import processes
from fivenines_agent.shell.births import Births
from fivenines_agent.shell.forms import fingerprint
from fivenines_agent.shell.machine import SUDO
from fivenines_agent.shell.places import Places
from tests import remote_shell_reference as reference
from tests.shell_machine import FakeMachine

KEY = fingerprint(reference.point(reference.PASSKEY))
ONE, TWO = 4_000_000_001, 4_000_000_002  # the numbers of two sessions in the audit
DPKG, RPM = "/var/lib/dpkg/lock", "/var/lib/rpm/.rpm.lock"
FAILS = OSError(5, "Input/output error")


@pytest.fixture
def fake(tmp_path, monkeypatch):
    monkeypatch.chdir("/")
    return FakeMachine(tmp_path)


@pytest.fixture
def every(fake):
    return Places(fake.machine.run, fake.top, os.getuid())


def killed(every, audit, word=True, began=None):
    """The place that a killed session left, as its program wrote it."""
    place = every.take(3, 1, KEY)
    place.add(audit=audit)
    if began is not None:
        place.add(waits=f"{began[0]} {began[1]:.2f}")
    if not word:
        place.no_wait()
    place.leave(clean=False)


def text(fake, number):
    with open(fake.path(f"run/places/{number}")) as f:
        return f.read()


class World:
    """Killed sessions on a clock of ours. Each number of the audit has one program, which
    holds a lock until it lets go of it, and runs until it ends or is told to."""

    def __init__(self, fake, every, monkeypatch):
        self.fake, self.every, self.now, self.said = fake, every, 1000.0, []
        self.holds: dict[int, tuple[str, float, float]] = {}  # lock, let go, ended
        self.missed = None
        self.told: list[tuple[float, set[int], str]] = []  # what each place said then
        self.at: list[tuple[float, object]] = []  # what happens, and when
        self.many: dict[int, int] = {}
        self.still = True
        for where in (cleaner, module):
            monkeypatch.setattr(where, "since_boot", lambda: self.now)
        monkeypatch.setattr(module, "_this_boot", lambda: b"this-boot")
        monkeypatch.setattr(cleaner.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(cleaner.time, "sleep", self.sleep)
        monkeypatch.setattr(cleaner, "_processor", lambda: 0.0)
        monkeypatch.setattr(cleaner, "of_killed", self.of_killed)
        monkeypatch.setattr(cleaner, "Ending", lambda whose: self)
        monkeypatch.setattr(packages, "holders", self.holders)
        monkeypatch.setattr(packages, "may_run", lambda one: self.runs(one[0]))
        self.waits = cleaner.Waits(fake.machine, every, self.said.append)

    def sleep(self, seconds):
        self.now += seconds
        assert self.now < 20_000, "it never ends"
        for one in [one for one in self.at if one[0] <= self.now]:
            self.at.remove(one)
            one[1]()

    def runs(self, audit):
        return audit in self.holds and self.now < self.holds[audit][2]

    def of_killed(self, audits):
        return {audit: (audit, 7) for audit in audits if self.runs(audit)}, True

    def holders(self, machine, sure, unplaced, of):
        ours, _ = of()
        held = {
            (pid, began): self.holds[pid][0]
            for pid, began in ours.items()
            if self.now < self.holds[pid][1]
        }
        return packages.Look({} if self.missed else held, self.missed)

    def look(self, audits):
        """The one that tells them to end: all do, at once."""
        said = "".join(text(self.fake, n) for n in (1, 2) if self.has(n))
        self.told.append((self.now, set(audits), said))
        self.many = dict.fromkeys(audits, 1)
        for audit in audits:
            self.holds.pop(audit, None)
        return set(audits)

    def has(self, number):
        return os.path.exists(self.fake.path(f"run/places/{number}"))

    def cleans(self):
        births = Births(self.fake.machine, self.every, self.said.append)
        return cleaner.clean(
            self.every, self.said.append, lambda: None, self.waits, births
        )

    def heard(self, words):
        return [line for line in self.said if words in line]


@pytest.fixture
def world(fake, every, monkeypatch):
    return World(fake, every, monkeypatch)


def test_it_may_finish(fake, every, world):
    """dnf lets go of its lock first, and then writes what it did."""
    killed(every, ONE)
    world.holds[ONE] = RPM, 1030.0, 1040.0
    assert world.cleans() and every.left() == {}
    [(when, audits, said)] = world.told
    assert 1040.0 <= when <= 1042.0 and audits == {ONE}
    assert said.startswith("wait not\n") and "\nwaits this-boot 1000.00\n" in said
    assert len(world.heard("may finish")) == 1 and not world.heard("waited for no more")
    assert not world.heard("does not end") and "late" not in said


@pytest.mark.parametrize("lock", [DPKG, RPM])
def test_the_wait_has_an_end(every, world, lock):
    """Ten minutes, and root reads what repairs that."""
    assert cleaner.FINISH_LIMIT == 600.0
    killed(every, ONE)
    world.holds[ONE] = lock, math.inf, math.inf
    assert world.cleans() and every.left() == {}
    [(when, _, said)] = world.told
    assert 1600.0 <= when <= 1601.0 and said.startswith("wait not\n")
    [line] = world.heard(" and is waited for no more: ")
    assert f"process {ONE} " in line and line.endswith(packages.repair(lock))
    words = {
        DPKG: f"`{SUDO}dpkg --configure -a` finishes what was begun; if `{SUDO}dpkg "
        f"--audit` still says that a package must be reinstalled: `{SUDO}apt install "
        f"--reinstall PACKAGE`, or `{SUDO}dpkg -i` with the same file",
        RPM: "the same command again installs what is missing",
    }
    assert words[lock] in line


@pytest.mark.parametrize("ends", [1030.0, math.inf])
def test_one_in_another_unit_may_finish_too(every, world, monkeypatch, ends):
    """A tmux of root's gives each window a unit of root's own manager. The end takes the
    terminal away from what is in it, so it is waited for, though nobody ends it."""
    killed(every, ONE)
    world.holds[ONE] = DPKG, ends, ends
    monkeypatch.setattr(processes, "_numbers", lambda: {ONE})
    monkeypatch.setattr(processes, "_session_of", lambda pid: ONE)
    monkeypatch.setattr(processes, "ends_with_sessions", lambda pid: False)
    monkeypatch.setattr(
        processes, "started_at", lambda pid: 7 if world.runs(pid) else None
    )
    monkeypatch.setattr(cleaner, "of_killed", processes.of_killed)
    assert processes.killed_session(ONE, {}, {ONE}) is None
    assert world.cleans() and len(world.heard("it may finish")) == 1
    until, told = min(ends, 1600.0), world.told[0][0]
    assert until <= told <= until + 2.0
    lines = world.heard(f"process {ONE} had {DPKG} and is waited for no more: ")
    assert len(lines) == (ends == math.inf)
    assert all(line.endswith(packages.repair(DPKG)) for line in lines)


def test_the_time_that_its_own_program_waited_counts(every, world):
    killed(every, ONE, began=("this-boot", 500.0))
    world.holds[ONE] = DPKG, math.inf, math.inf
    assert world.cleans()
    assert 1100.0 <= world.told[0][0] <= 1101.0


@pytest.mark.parametrize("began", [("another-boot", 500.0), ("this-boot", 9999.0)])
def test_a_time_that_cannot_be_believed_begins_now(every, world, began):
    killed(every, ONE, began=began)
    world.holds[ONE] = DPKG, math.inf, math.inf
    assert world.cleans()
    assert 1600.0 <= world.told[0][0] <= 1601.0


def test_a_cleaner_that_starts_again_gives_no_more_time(fake, every, world):
    killed(every, ONE)
    world.holds[ONE] = DPKG, math.inf, math.inf
    assert world.waits.look(every.left()) == {1}
    world.now = 1400.0
    world.waits = cleaner.Waits(fake.machine, every, world.said.append)
    assert world.cleans()
    assert 1600.0 <= world.told[0][0] <= 1601.0


def test_a_time_that_cannot_be_written_begins_now(every, world, monkeypatch):
    killed(every, ONE)
    world.holds[ONE] = DPKG, math.inf, math.inf

    def full(fd, said):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(module, "_append", full)
    assert world.cleans()
    assert 1600.0 <= world.told[0][0] <= 1601.0
    assert len(world.heard("cannot say since when it waits")) == 1


@pytest.mark.parametrize("place", ["the word", "the mode", "no word"])
def test_nobody_is_waited_for(fake, every, world, place):
    """What its own program wrote, what it did when it could not write, and a place of
    a program that knew nothing of all this."""
    killed(every, ONE, word=place != "the word")
    path = fake.path("run/places/1")
    if place == "the mode":
        os.chmod(path, 0o700)
    elif place == "no word":
        with open(path, "w") as f:
            f.write(f"pid 1\nkey {KEY}\naudit {ONE}\n")
    world.holds[ONE] = DPKG, math.inf, math.inf
    assert world.cleans() and world.told[0][0] < 1001.0
    assert every.take(3, 1, KEY) and os.stat(path).st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "how", ["the shell is off", "its key is taken out", "the word"]
)
def test_a_word_that_comes_during_the_wait(fake, every, world, how):
    """`off`, which the uninstaller calls, waits ten seconds for us."""
    killed(every, ONE)
    world.holds[ONE] = DPKG, math.inf, math.inf
    does = {
        "the shell is off": lambda: fake.write("etc/shell/off", ""),
        "its key is taken out": lambda: fake.people(ada=reference.OTHER_PASSKEY),
        "the word": lambda: every.no_wait(1, {ONE}),
    }[how]
    world.at.append((1200.0, does))
    assert world.cleans()
    assert 1200.0 <= world.told[0][0] <= 1202.0
    assert world.told[0][2].startswith("wait not\n")


def test_nothing_can_be_written(fake, every, world, monkeypatch):
    """Neither the word nor the mode: once it is over, it stays so, and is said once."""
    killed(every, ONE)
    world.holds[ONE] = DPKG, math.inf, math.inf
    monkeypatch.setattr(module, "_say_no_wait", lambda fd, say: tries.append(fd))
    left, tries = every.left(), []
    assert world.waits.look(left) == {1}
    fake.people(ada=reference.OTHER_PASSKEY)
    assert world.waits.look(left) == set()
    fake.people(ada=reference.PASSKEY)
    assert world.waits.look(left) == set() and len(tries) == 1


def test_files_that_cannot_be_read_are_no_word(fake, every, world):
    """Root is told once."""
    killed(every, ONE)
    world.holds[ONE] = DPKG, 1020.0, 1020.0
    os.chmod(fake.path("etc/shell/authorized_keys"), 0o666)
    assert world.cleans() and world.told[0][0] >= 1020.0
    assert len(world.heard("authorized_keys can be written by others")) == 1


def test_one_that_waits_delays_no_other(every, world):
    killed(every, ONE)
    killed(every, TWO)
    world.holds[ONE] = DPKG, 1300.0, 1300.0
    world.holds[TWO] = DPKG, 0.0, math.inf
    assert world.cleans()
    (first, one, _), (last, other, _) = world.told
    assert first < 1002.0 and one == {TWO} and last >= 1300.0 and other == {ONE}


def test_the_machine_stops_during_the_wait(every, world):
    """90 seconds, as systemd gives a login, and then what is left is ended."""
    assert cleaner.STOP_FINISH == 90.0
    killed(every, ONE)
    world.holds[ONE] = DPKG, math.inf, math.inf
    world.at.append((1100.0, world.waits.stop))
    world.at.append((1150.0, world.waits.stop))  # a second one gives no more
    assert world.cleans()
    [(when, _, said)] = world.told
    assert 1190.0 <= when <= 1192.0 and said.startswith("wait not\n")
    assert len(world.heard("waited for no more")) == 1


def test_after_a_term_it_leaves_whatever_the_kernel_holds(every, world, monkeypatch):
    killed(every, ONE)
    world.holds[ONE] = DPKG, 1020.0, 1020.0
    world.at.append((1010.0, world.waits.stop))
    monkeypatch.setattr(
        world, "look", lambda audits: world.many.update({ONE: 1}) or set()
    )
    assert not world.cleans()
    assert 1030.0 <= world.now <= 1033.0 and every.left() == {1: {ONE}}


def test_a_term_when_nobody_waits(every, world, monkeypatch):
    killed(every, ONE)
    monkeypatch.setattr(
        world, "look", lambda audits: world.many.update({ONE: 1}) or set()
    )
    world.at.append((1100.0, world.waits.stop))
    assert not world.cleans() and 1110.0 <= world.now <= 1112.0


def test_when_it_cannot_be_known(every, world):
    """Ten seconds for a look that works again, and a word of it, once."""
    killed(every, ONE)
    world.holds[ONE] = DPKG, 0.0, math.inf
    world.missed = FAILS
    assert world.cleans()
    assert 1010.0 <= world.told[0][0] <= 1012.0
    assert len(world.heard("cannot be read")) == 1


def test_one_that_was_seen_counts_when_it_cannot_be_known_any_more(every, world):
    killed(every, ONE)
    world.holds[ONE] = DPKG, 1100.0, 1100.0
    world.at.append((1005.0, lambda: setattr(world, "missed", FAILS)))
    assert world.cleans() and 1110.0 <= world.told[0][0] <= 1112.0


def test_a_new_session_in_the_same_place(every, world):
    """It has nothing of the one before: neither its time nor its end."""
    killed(every, ONE, word=False)
    assert world.waits.look(every.left()) == set()
    every.free(1, {ONE})
    world.now = 1500.0
    killed(every, TWO)
    world.holds[TWO] = DPKG, math.inf, math.inf
    assert world.cleans()
    assert [audits for _, audits, _ in world.told] == [{TWO}]
    assert 2100.0 <= world.told[0][0] <= 2101.0
