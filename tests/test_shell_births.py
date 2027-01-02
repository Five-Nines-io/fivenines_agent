"""While the cleaner ends a session, nothing starts in the groups that are its own: which
ones, who is asked, what is written first, and that all is as before at the end."""

import errno
import os
import pathlib
import sys

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import births as module
from fivenines_agent.shell import cleaner
from fivenines_agent.shell.births import Births
from fivenines_agent.shell.places import MOST, Places
from tests.shell_machine import FakeMachine

KEY = "A" * 43
ONE, TWO, OTHER = 71, 72, 900  # numbers of the audit
USER = "user.slice/user-1001.slice"
LOGIN, AGAIN = f"{USER}/session-{ONE}.scope", f"{USER}/session-c4.scope"
SLICE = r"system.slice/system-fivenines\x2dshell.slice"
UNIT = f"{SLICE}/fivenines-shell@3-400-991.service"
DENIED = PermissionError(errno.EACCES, "Permission denied")


class Groups:
    """The tree of the machine, and the number that the audit gave each process."""

    def __init__(self, fake, monkeypatch):
        self.fake, self.said = fake, []
        self.top = pathlib.Path(fake.machine.groups_of_processes())
        self.every = Places(fake.machine.run, fake.top, os.getuid(), self.said.append)
        self.number, self.reads = {}, 0
        monkeypatch.setattr(module, "audit_session", self.audit_session)
        monkeypatch.setattr(module, "started_at", lambda pid: self.number.get(pid))
        self.births = self.starts()

    def starts(self):
        """A cleaner, or the next one."""
        return Births(self.fake.machine, self.every, self.said.append)

    def audit_session(self, pid):
        self.reads += 1
        number = self.number.get(pid)
        if isinstance(number, OSError):
            raise number
        return number or None

    def group(self, name, *numbers, value="max"):
        """With a program of each of these. Its pids begin at a round number."""
        first = 1000 * (len(self.number) + 1)
        pids = [first + n for n in range(len(numbers))]
        self.number.update(zip(pids, numbers))
        (self.top / name).mkdir(parents=True)
        self.has(name, *pids)
        self.sets(name, value)
        return pids

    def has(self, name, *pids):
        text = "".join(f"{pid}\n" for pid in pids)
        (self.top / name / "cgroup.procs").write_text(text)

    def sets(self, name, value):
        (self.top / name / "pids.max").write_text(value + "\n")

    def limit(self, name):
        return (self.top / name / "pids.max").read_text().strip()

    def killed(self, audit=ONE):
        place = self.every.take(3, 1, KEY)
        place.add(audit=audit)
        place.leave(clean=False)

    def place(self, number=1):
        with open(self.fake.path(f"run/places/{number}")) as f:
            return [line for line in f.read().splitlines() if line[:6] == "births"]

    def look(self, *audits, by=None):
        left = self.every.left()
        ends = {n: a for n, a in left.items() if not audits or a & set(audits)}
        (by or self.births).look(ends)


@pytest.fixture(params=["new", "old"])
def groups(tmp_path, monkeypatch, request):
    """Both versions: in the old one the limit is in a tree of its own."""
    monkeypatch.chdir("/")
    fake = FakeMachine(tmp_path)
    if request.param == "old":
        os.unlink(fake.path("sys/cgroup"))
        os.mkdir(fake.path("sys/pids"))
    made = Groups(fake, monkeypatch)
    made.killed()
    return made


def test_one_tree_counts_before_an_older_one(tmp_path):
    """A directory of that name is made by hand there, for a container."""
    fake = FakeMachine(tmp_path)
    os.mkdir(fake.path("sys/pids"))
    assert fake.machine.groups_of_processes() == fake.path("sys")


def test_the_three_kinds_and_no_other(groups):
    """The login of its own number, one that logind numbers itself, and our unit."""
    never = (
        f"{USER}/session-{TWO}.scope",
        f"{USER}/session-c4x.scope",
        f"{USER}/user@1001.service",
        f"{USER}/run-1.scope",
        "user.slice/other.slice/session-c5.scope",
        "system.slice/cron.service",
        f"{SLICE}/other.service",
        "machine.slice/session-c6.scope",
    )
    for name in never:
        groups.group(name, ONE)
    groups.group(LOGIN, ONE, ONE, value="4915")
    groups.group(AGAIN, ONE)
    groups.group(UNIT, ONE, value="512")
    groups.look()
    assert {groups.limit(name) for name in (LOGIN, AGAIN, UNIT)} == {"0"}
    assert {groups.limit(name) for name in never} == {"max"}
    said = [f"births {UNIT} 512", f"births {AGAIN} max", f"births {LOGIN} 4915"]
    assert sorted(groups.place()) == sorted(said)
    assert len(groups.said) == 3 and "nothing more may start there" in groups.said[0]
    groups.look()  # nothing more to write, nor to say
    assert len(groups.place()) == 3 and len(groups.said) == 3
    groups.births.give_back(1)
    limits = [groups.limit(name) for name in (LOGIN, AGAIN, UNIT)]
    assert limits == ["4915", "max", "512"]


def test_the_place_says_it_before_the_group_is_touched(groups, monkeypatch):
    groups.group(LOGIN, ONE)
    real, seen = os.write, []

    def write(fd, data):
        if os.readlink(f"/proc/self/fd/{fd}").endswith("pids.max"):
            seen.append((data, groups.place()))
        return real(fd, data)

    monkeypatch.setattr(module.os, "write", write)
    groups.look()
    assert seen == [(b"0", [f"births {LOGIN} max"])]


@pytest.mark.parametrize("why", ["it fails", "full", "another session's by now"])
def test_nothing_is_limited_when_the_place_cannot_say_it(groups, monkeypatch, why):
    groups.group(LOGIN, ONE)
    if why == "it fails":

        def pwrite(*_):
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr("fivenines_agent.shell.places.os.pwrite", pwrite)
        groups.look()
    elif why == "full":
        with open(groups.fake.path("run/places/1"), "a") as f:
            f.write("x" * (MOST - f.tell()))
        groups.look()
    else:
        groups.births.look({1: {ONE, TWO}})
    assert groups.limit(LOGIN) == "max" and groups.place() == []
    assert len(groups.said) == (0 if "another" in why else 1)


@pytest.mark.parametrize("where", [LOGIN, f"{LOGIN}/below", f"{LOGIN}/below/below"])
@pytest.mark.parametrize(
    "who", ["a session that lives", "no number", "of a container", "cannot be read"]
)
def test_nobody_else_may_be_there(groups, where, who):
    groups.group(LOGIN, ONE)
    if where != LOGIN:
        groups.group(where)
    one = 0 if who == "of a container" else 5
    groups.number[5] = {"a session that lives": OTHER, "cannot be read": DENIED}.get(
        who, 0
    )
    groups.has(where, *([1001] if where == LOGIN else []), one)
    groups.look()
    groups.look()
    assert groups.limit(LOGIN) == "max" and groups.place() == []
    assert len(groups.said) == (2 if who == "cannot be read" else 1)


def test_one_that_waits_is_somebody_else(groups):
    """Its package manager works on: its numbers are not of those that are ended."""
    groups.killed(TWO)
    groups.group(AGAIN, ONE, TWO)
    groups.group(LOGIN, ONE)
    groups.look(ONE)
    assert (groups.limit(AGAIN), groups.limit(LOGIN)) == ("max", "0")
    groups.look()  # now both are ended
    assert groups.limit(AGAIN) == "0"


@pytest.mark.parametrize("who", [OTHER, 0], ids=["another session", "no number"])
@pytest.mark.parametrize("when", ["at the next look", "right after", "next cleaner"])
def test_somebody_else_who_comes_takes_it_back(groups, monkeypatch, when, who):
    [mine] = groups.group(LOGIN, ONE, value="33")
    groups.number[5], cleans = who, groups.births
    if when == "right after":
        real = os.write

        def write(fd, data):
            groups.has(LOGIN, mine, 5)
            return real(fd, data)

        monkeypatch.setattr(module.os, "write", write)
    groups.look()
    if when != "right after":
        assert groups.limit(LOGIN) == "0"
        groups.has(LOGIN, mine, 5)
        cleans = groups.starts() if when == "next cleaner" else cleans
        groups.look(by=cleans)
    assert groups.limit(LOGIN) == "33"
    monkeypatch.undo()
    groups.has(LOGIN, 5)
    groups.sets(LOGIN, "44")  # what is not ours stays
    cleans.give_back(1)
    assert groups.limit(LOGIN) == "44"


def test_a_list_of_which_one_ended_is_read_again(groups, monkeypatch):
    """No answer is neither "nobody" nor "somebody": nothing is written at that look,
    and once it is limited it stays so."""
    [mine] = groups.group(LOGIN, ONE)
    groups.has(LOGIN, mine, 6)  # 6 ended
    monkeypatch.setattr(module, "AGAIN", 60.0)
    groups.look()
    assert groups.limit(LOGIN) == "max" and groups.reads == 2 * module.LISTS
    assert len(groups.said) == 1 and "looked at again" in groups.said[0]
    groups.has(LOGIN, mine)
    groups.look()
    assert groups.limit(LOGIN) == "0"
    groups.has(LOGIN, 6)
    groups.look()
    groups.has(LOGIN)
    groups.look()
    assert groups.limit(LOGIN) == "0"


def test_a_long_list_is_not_read_twenty_times(groups, monkeypatch):
    """Thousands run there: they are told to end first, and it is short next time."""
    [mine] = groups.group(LOGIN, ONE)
    groups.has(LOGIN, mine, 6)
    now = iter(range(100))
    monkeypatch.setattr(module.time, "monotonic", lambda: next(now) * 0.06)
    groups.look()
    assert groups.limit(LOGIN) == "max" and groups.reads == 2 * 2


def test_the_second_list_says_who_is_there(groups, monkeypatch):
    [mine] = groups.group(LOGIN, ONE)
    groups.has(LOGIN, mine, 6)
    monkeypatch.setattr(module, "started_at", lambda pid: groups.has(LOGIN, mine))
    groups.look()
    assert groups.limit(LOGIN) == "0" and groups.reads == 2 + 1 + 1


def test_an_empty_group_is_nobody_s(groups):
    groups.group(LOGIN)
    groups.look()
    assert groups.limit(LOGIN) == "max" and groups.said == []


def test_a_name_that_goes_away(groups, monkeypatch):
    """Between the list of the names and the question: that is no error."""
    monkeypatch.setattr(Births, "_named", lambda self, audits: [LOGIN, AGAIN])
    groups.group(AGAIN, ONE)
    gone = OSError(errno.ENODEV, "No such device")
    monkeypatch.setattr(Births, "_limit", lambda *_: (_ for _ in ()).throw(gone))
    os.remove(groups.top / AGAIN / "pids.max")
    monkeypatch.setattr(module.os.path, "isdir", lambda path: False)
    groups.look()
    assert groups.said == [] and groups.place() == []


@pytest.mark.parametrize("what", ["a file", "no limit there", "cannot be listed"])
def test_a_name_that_does_not_answer(groups, monkeypatch, what):
    """Root is told once, and the others are limited all the same."""
    groups.group(UNIT, ONE)
    if what == "a file":
        (groups.top / USER).mkdir(parents=True)
        (groups.top / LOGIN).write_text("")
    else:
        groups.group(LOGIN, ONE)
    if what == "no limit there":
        os.remove(groups.top / LOGIN / "pids.max")
    if what == "cannot be listed":
        real = os.listdir

        def listdir(path):
            if str(path).endswith("user.slice"):
                raise DENIED
            return real(path)

        monkeypatch.setattr(module.os, "listdir", listdir)
    groups.look()
    groups.look()
    assert groups.limit(UNIT) == "0"
    said = [line for line in groups.said if "nothing more may start" not in line]
    assert 1 <= len(said) <= 2 and len(set(said)) == len(said)


def test_a_value_that_somebody_changed(groups):
    """It is what is given back. Only what we wrote is written over."""
    groups.group(LOGIN, ONE)
    groups.look()
    groups.sets(LOGIN, "77")
    groups.look()
    assert groups.limit(LOGIN) == "0"
    said = [f"births {LOGIN} max", f"births {LOGIN} 77"]
    assert groups.place() == said
    groups.sets(LOGIN, "77")  # as when a cleaner ended between the line and the 0
    groups.look()
    assert groups.limit(LOGIN) == "0" and groups.place() == said
    groups.starts().give_back(1)
    assert groups.limit(LOGIN) == "77"


def test_a_group_that_could_have_none_before_stays_so(groups):
    groups.group(LOGIN, ONE, value="0")
    groups.look()
    groups.births.give_back()
    assert groups.limit(LOGIN) == "0" and groups.place() == []


@pytest.mark.parametrize(
    "name",
    ["system.slice/cron.service", f"{USER}/../../system.slice", f"{SLICE}/a.service"],
)
def test_only_the_three_kinds_are_given_back(groups, name):
    """What a place says is asked like a name that was found."""
    (groups.top / name).mkdir(parents=True, exist_ok=True)
    (groups.top / USER).mkdir(parents=True, exist_ok=True)
    groups.sets(name, "0")
    with open(groups.fake.path("run/places/1"), "a") as f:
        f.write(f"births {name} max\n")
    groups.births.give_back()
    assert groups.limit(name) == "0"


class NothingLeft:
    """What tells them to end: it finds nobody any more."""

    still = True

    def __init__(self, seen):
        self.many, self._seen = {}, seen

    def look(self, audits):
        self._seen()
        self.many = dict.fromkeys(audits, 1)
        return set(audits)


def cleans(groups, monkeypatch, seen):
    say, machine = groups.said.append, groups.fake.machine
    monkeypatch.setattr(cleaner, "Ending", lambda _: NothingLeft(seen))
    monkeypatch.setattr(cleaner.time, "sleep", lambda _: None)
    waits = cleaner.Waits(machine, groups.every, say)
    return cleaner.clean(groups.every, say, lambda: None, waits, groups.births)


def test_the_cleaner_limits_before_it_ends_and_gives_back_before_it_frees(
    groups, monkeypatch
):
    groups.group(LOGIN, ONE)
    looks, real = [], Places.free
    monkeypatch.setattr(
        Places, "free", lambda *a: looks.append(groups.limit(LOGIN)) or real(*a)
    )
    assert cleans(groups, monkeypatch, lambda: looks.append(groups.limit(LOGIN)))
    assert looks == ["0", "max"] and groups.every.left() == {}


def test_a_place_stays_while_a_group_is_not_given_back(groups, monkeypatch):
    groups.group(LOGIN, ONE)
    real, fails = os.write, [DENIED, DENIED]

    def write(fd, data):
        if data == b"max" and fails:
            raise fails.pop()
        return real(fd, data)

    monkeypatch.setattr(module.os, "write", write)
    seen = []
    assert cleans(groups, monkeypatch, lambda: seen.append(groups.every.left()))
    assert seen == [{1: {ONE}}] * 3 and groups.limit(LOGIN) == "max"
    assert [line for line in groups.said if "to empty place 1 fails" in line]


def test_a_group_that_is_gone_keeps_no_place(groups, monkeypatch):
    groups.group(LOGIN, ONE)

    def ends():
        for name in ("pids.max", "cgroup.procs"):
            os.remove(groups.top / LOGIN / name)
        os.rmdir(groups.top / LOGIN)

    assert cleans(groups, monkeypatch, ends) and groups.every.left() == {}


@pytest.mark.parametrize("who", ["nobody", "a cleaner", "it fails"])
def test_an_opening_gives_back_what_a_dead_cleaner_limited(groups, monkeypatch, who):
    groups.group(LOGIN, ONE)
    turn = groups.every.turn() if who == "a cleaner" else None
    args = groups.fake.machine, groups.every, groups.said.append
    cleaner.give_back(*args)
    groups.look()
    if who == "it fails":
        monkeypatch.setattr(
            module.os, "write", lambda *_: (_ for _ in ()).throw(DENIED)
        )
    before = len(os.listdir("/proc/self/fd"))
    cleaner.give_back(*args)
    assert len(os.listdir("/proc/self/fd")) == before
    assert (groups.limit(LOGIN) == "max") is (who == "nobody")
    assert len(groups.said) == (2 if who == "it fails" else 1)
    if turn is not None:
        os.close(turn)
    os.close(groups.every.turn())  # it is free again
