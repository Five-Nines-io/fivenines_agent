"""What root types: `shell list`, `on` and `off`, with a systemd of the test. The
real one is in ci/remote_shell_real.py."""

import errno
import io
import json
import os
import pathlib
import signal
import stat
import sys
import threading
from types import SimpleNamespace

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

import fcntl

from fivenines_agent import __main__ as entry
from fivenines_agent.shell import (
    cleaner,
    commands,
    files,
    local,
    machine,
    opening,
    processes,
    report,
    root,
    settings,
    units,
)
from fivenines_agent.shell.files import Unusable
from fivenines_agent.shell.forms import fingerprint, machine_code
from fivenines_agent.shell.places import Places
from tests import remote_shell_reference as reference
from tests.shell_machine import FakeMachine
from tests.shell_root import ROOT, Systemd, content, ctrl_c, types

SEB = "SHA256:" + fingerprint(reference.point(reference.PASSKEY))


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


@pytest.fixture
def systemd(fake, monkeypatch):
    return Systemd(fake, monkeypatch)


@pytest.fixture
def shell(fake, systemd, capsys, monkeypatch):
    before = signal.getsignal(signal.SIGHUP)
    yield types(fake, capsys, monkeypatch)
    signal.signal(signal.SIGHUP, before)


def code_of(fake, name):
    key, _ = report.read_identity(fake.machine)
    return machine_code(root.point_of(key.public_key()), name)


def is_a_copy(fake):
    fake.write("etc/machine-id", "5a" * 16 + "\n")


# --- the report -------------------------------------------------------------------


def asks(fake, *messages):
    lines = []
    one = opening.Opening(fake.machine, lines.append, 0.0)
    one.receive(0.0, bytes([local.STATUS]))
    assert one.over and len(one.to_agent) == 1
    message = one.to_agent[0]
    assert message[0] == local.REPORT
    return json.loads(message[1:]), lines


def test_the_agent_asks_how_it_is(fake):
    said, lines = asks(fake)
    assert said == {
        "state": "ready",
        "reason": None,
        "protocol": 1,
        "name": "web-1",
        "limits": {"max_minutes": 60, "idle_minutes": 15, "max_sessions": 3},
        "keys": [
            {"hash": SEB[7:], "label": "seb", "sudo": False},
            {
                "hash": fingerprint(reference.point(reference.OTHER_PASSKEY)),
                "label": "ada",
                "sudo": True,
            },
        ],
        "old_units": [],
        "left": [],
    }
    assert lines == []
    os.rename(
        fake.path("run"), fake.path("gone")
    )  # nothing listened since the machine started
    assert report.report(fake.machine, print)["left"] == []


@pytest.mark.parametrize(
    "breaks, reason",
    [
        (lambda fake: fake.write("etc/shell/off", ""), "turned_off"),
        (lambda fake: fake.people(), "no_key"),
        (is_a_copy, "machine_changed"),
        (lambda fake: fake.write("etc/shell/config", "more 1\n"), "not_listening"),
        (lambda fake: os.unlink(fake.path("etc/shell/machine_key")), "not_listening"),
    ],
)
def test_no_session_would_open(fake, breaks, reason):
    breaks(fake)
    said, lines = asks(fake)
    assert said == {"state": "off", "reason": reason}
    assert bool(lines) == (reason == "not_listening")  # for root, who can act on it


# --- on -----------------------------------------------------------------------------


def test_on(fake, systemd, shell):
    fake.write("etc/shell/off", "")
    status, said = shell("on")
    assert status == 0 and systemd.listens
    assert not os.path.exists(fake.path("etc/shell/off"))
    for name in units.UNITS:
        assert (
            content(fake, f"etc/units/{name}") == (ROOT / "systemd" / name).read_text()
        )
    assert systemd.said[-3:] == [
        "daemon-reload",
        "enable fivenines-shell.socket",
        "restart fivenines-shell.socket",
    ]
    assert code_of(fake, "web-1") in said and SEB in said
    # Again, with nothing new: the socket is not closed for a moment.
    before = len(systemd.said)
    assert shell("on")[0] == 0
    assert systemd.said[before + 2 :] == [
        "enable fivenines-shell.socket",
        "start fivenines-shell.socket",
    ]


def test_an_on_that_was_stopped_is_finished_by_the_next(fake, systemd, shell):
    """The units were written, and systemd did not read them."""
    assert shell("on")[0] == 0
    systemd.show("fivenines-shell.socket", LoadState="loaded", NeedDaemonReload="yes")
    before = len(systemd.said)
    assert shell("on")[0] == 0
    assert systemd.said[before + 1 :] == [
        "show -p NeedDaemonReload fivenines-shell.socket",
        "daemon-reload",
        "enable fivenines-shell.socket",
        "restart fivenines-shell.socket",
    ]


def refuses(monkeypatch, number):
    """What the kernel answers to one that writes the name of a domain."""

    def write(fd, data):
        assert data == settings.DOMAIN_OF_SHELL.encode()
        raise OSError(number, os.strerror(number))

    monkeypatch.setattr(settings.os, "write", write)


def test_a_policy_that_does_not_know_the_domain(fake, systemd, shell, monkeypatch):
    """No session could start, and the socket would refuse everybody in silence."""
    fake.write("sys/selinux", "")
    assert shell("on")[0] == 0 and shell("list")[0] == 0
    asked = pathlib.Path(fake.path("sys/selinux"))
    assert asked.read_text() == settings.DOMAIN_OF_SHELL
    before = len(systemd.said)
    with monkeypatch.context() as patch:
        refuses(patch, errno.EINVAL)
        status, said = shell("on")
        assert status == 1 and "the SELinux policy of this machine does not" in said
        assert len(systemd.said) == before + 1  # it was only asked about the agent
        status, said = shell("list")
        assert status == 3 and "does not know system_u:system_r:unconf" in said
        assert "off: no session can open, see above" in said
        refuses(patch, errno.EACCES)
        assert "Permission denied" in shell("on")[1]
    assert shell("list")[0] == 0


def test_on_makes_the_key_that_is_missing(fake, systemd, shell):
    """Who made an image can have taken its key away, and left its people there."""
    os.unlink(fake.path("etc/shell/machine_key"))
    status, said = shell("on")
    assert status == 1 and "nobody can answer" in said and not systemd.listens
    assert "This machine has no key" in said and SEB in said
    status, said = shell("on", "--yes")
    assert status == 1 and "--yes goes with --name" in said
    assert not os.path.exists(fake.path("etc/shell/machine_key"))
    status, said = shell("on", answers=["web-1", "y"])
    assert status == 0 and code_of(fake, "web-1") in said
    found = os.stat(fake.path("etc/shell/machine_key"))
    assert stat.S_IMODE(found.st_mode) == 0o600
    assert report.report(fake.machine, print)["state"] == "ready"


def test_on_a_copy_asks_who_enters_and_how_it_is_called(fake, systemd, shell):
    is_a_copy(fake)
    old = content(fake, "etc/shell/machine_key")
    status, said = shell("on")
    assert (status, systemd.listens) == (1, False) and "nobody can answer" in said
    status, said = shell("on", "--yes")
    assert status == 1 and "--name" in said
    status, said = shell("on", answers=["Web 2"])
    assert status == 1 and "a name is 1 to 64" in said
    status, said = shell("on", answers=["web-2", ""])
    assert status == 1 and "nothing was changed" in said
    assert content(fake, "etc/shell/machine_key") == old and not systemd.listens
    assert content(fake, "etc/shell/config") == fake.config()

    status, said = shell("on", answers=["web-2", "y"])
    assert status == 0 and systemd.listens
    assert "a copy" in said and "ada" in said and "sudo" in said
    assert code_of(fake, "web-2") in said
    assert content(fake, "etc/shell/machine_key") != old
    assert report.report(fake.machine, print)["name"] == "web-2"


def test_nothing_is_changed_by_a_ctrl_c(fake, systemd, shell, monkeypatch):
    is_a_copy(fake)
    old = content(fake, "etc/shell/machine_key")
    for answers in ([ctrl_c], ["web-2", ctrl_c]):
        status, said = shell("on", answers=answers)
        assert status == 1 and said.endswith("\nrefused: nothing was changed\n")
    assert content(fake, "etc/shell/machine_key") == old and not systemd.listens
    monkeypatch.setattr(units, "stop_listening", ctrl_c)
    status, said = shell("off")  # not at a question
    assert (status, said) == (
        1,
        "stopped before its end: type the same command again\n",
    )


def test_on_a_copy_from_a_script(fake, systemd, shell):
    is_a_copy(fake)
    assert shell("on", "--yes", "--name", "web-2")[0] == 0
    # The rest of root's file stays as it was.
    assert content(fake, "etc/shell/config") == fake.config() + "name web-2\n"
    assert shell("on", "--name", "web-3")[0] == 0
    assert content(fake, "etc/shell/config") == fake.config() + "name web-3\n"


def test_a_new_key_opens_nothing_before_all_is_ready(fake, systemd, shell, monkeypatch):
    """The socket of the model listens on the copy as well."""
    shell("on")
    is_a_copy(fake)
    old, marks = content(fake, "etc/shell/machine_key"), []
    write = root.write_file

    def writes(path, *more):
        marks.append((os.path.basename(path), fake.machine.is_off()))
        write(path, *more)

    monkeypatch.setattr(root, "write_file", writes)
    systemd.fails("enable")
    status, said = shell("on", "--yes", "--name", "web-2")
    assert status == 1 and "no enable" in said and systemd.listens
    assert content(fake, "etc/shell/machine_key") != old
    assert marks == [("off", False), ("config", True), ("machine_key", True)]
    assert report.report(fake.machine, print) == {
        "state": "off",
        "reason": "turned_off",
    }
    os.unlink(systemd.here / "fails-enable")
    marks.clear()
    assert shell("on")[0] == 0 and marks == []  # one that works is never closed


def test_the_name_that_is_given_is_kept(fake, systemd, shell):
    """The host can be called something else tomorrow."""
    assert "name" not in fake.config() and shell("on", "--name", "web-1")[0] == 0
    assert content(fake, "etc/shell/config") == fake.config() + "name web-1\n"


def test_nobody_can_enter(fake, systemd, shell, monkeypatch):
    """Each one has a key, and an account that is closed."""
    shell("on")
    fake.write("etc/shell/accounts", "shell-seb 1500\n", 0o600)
    status, said = shell("list")
    assert status == 0 and "State:    on" in said
    why = "cannot enter: shell-ada is not an account that `shell allow` made"
    assert said.count("cannot enter") == 1 and why in said
    asked = []
    why_not = settings.why_not

    def asks_one(machine, user):
        asked.append(user)
        return why_not(machine, user)

    monkeypatch.setattr(settings, "why_not", asks_one)
    assert asks(fake)[0]["state"] == "ready" and asked == ["shell-seb"]
    del fake.accounts["shell-seb"]
    said, lines = asks(fake)
    assert said == {"state": "off", "reason": "not_listening"}
    assert "shell-seb has no account on this machine any more" in lines[0]
    status, said = shell("list")
    assert status == 3 and said.count("cannot enter: ") == 2
    assert "off: no session can open, see above" in said
    status, said = shell("on")
    assert status == 1 and "refused: nobody who has a key here can enter" in said


def test_a_machine_that_nothing_tells_from_a_copy(fake, systemd, shell):
    os.unlink(fake.path("etc/machine-id"))
    os.unlink(fake.path("sys/product_uuid"))
    os.unlink(fake.path("etc/shell/machine_key"))
    status, said = shell("on", "--yes", "--name", "web-1")
    assert status == 0 and "Nothing tells this machine from a copy" in said


def no_program(fake, systemd):
    os.unlink(fake.path("opt/fivenines_agent"))


def links_for_ever(fake, systemd):
    no_program(fake, systemd)
    os.symlink("fivenines_agent", fake.path("opt/fivenines_agent"))


def test_a_machine_whose_audit_gives_no_number(fake, shell, systemd):
    """No session would open: `list` and the agent hear of it before anybody tries."""
    lines = []
    systemd.patch.setattr(report, "gives_a_number", lambda: False)
    said = report.report(fake.machine, lines.append)
    assert said == {"state": "off", "reason": "not_listening"}
    assert "built without audit" in lines[0] and len(lines) == 1
    status, text = shell("list")
    assert status == 3 and "built without audit" in text


REFUSED = {
    "systemd": lambda f, s: os.rmdir(f.path("run/systemd")),
    "containers are not supported": lambda f, s: s.tool(
        "systemd-detect-virt", "#!/bin/sh\nexit 0\n"
    ),
    "nothing says whether this is a container: systemd-detect-virt: ": lambda f, s: (
        s.patch.setitem(units.ENVIRONMENT, "PATH", "/nowhere")
    ),
    "nothing says whether this is a container: it hangs": lambda f, s: s.tool(
        "systemd-detect-virt", "#!/bin/sh\necho it hangs\nexit 124\n"
    ),
    "nothing says whether this is a container: Failed to check": lambda f, s: s.tool(
        "systemd-detect-virt",
        "#!/bin/sh\necho Failed to check for containers: no >&2\nexit 1\n",
    ),
    "whether this is a container: 1": lambda f, s: s.tool(
        "systemd-detect-virt", "#!/bin/sh\nexit 1\n"
    ),
    "debian 14, needs an answer of root's": lambda f, s: f.write(
        "etc/os-release", 'ID=debian\nVERSION_ID="14"\n'
    ),
    "are not installed by dpkg or rpm": lambda f, s: (
        f.write("etc/os-release", "ID=arch\n"),
        f.write("etc/other-packages", ""),
    ),
    "nothing limits how many programs": lambda f, s: os.unlink(f.path("sys/cgroup")),
    "no number of its own": lambda f, s: s.patch.setattr(
        units, "gives_a_number", lambda: False
    ),
    "this kind of installation": lambda f, s: s.agent("not-found", ""),
    "kind of installation is not supported": lambda f, s: s.agent("loaded", "root"),
    "this kind of installation is not": lambda f, s: s.agent(
        "loaded", "fivenines", "adm"
    ),
    "update the agent first": lambda f, s: os.chmod(f.path("opt"), 0o775),
    "No such file": no_program,
    "too many links": links_for_ever,
    "this release has no shell": lambda f, s: os.unlink(
        f.path(f"opt/release/shell/{units.SOCKET}")
    ),
    "`systemctl show": lambda f, s: s.fails("show"),
    "`systemctl enable": lambda f, s: s.fails("enable"),
    "nobody has a key here": lambda f, s: f.people(),
    "is not a setting": lambda f, s: f.write("etc/shell/config", "more 1\n"),
}


@pytest.mark.parametrize("words", REFUSED)
def test_on_is_refused(fake, systemd, shell, words):
    fake.write("etc/shell/off", "")
    REFUSED[words](fake, systemd)
    status, said = shell("on")
    assert status == 1 and words in said, said
    assert not systemd.listens and os.path.exists(fake.path("etc/shell/off"))


def test_the_group_of_the_agent_can_be_named(systemd, shell):
    systemd.agent("loaded", "fivenines", "fivenines")
    assert shell("on")[0] == 0


def test_the_way_to_the_program_goes_through_links(fake, tmp_path):
    """An installation on another volume: every link and directory is looked at."""
    os.makedirs(tmp_path / "srv/agent/a", mode=0o755)
    os.mkdir(tmp_path / "opt", 0o755)
    fake.write("srv/agent/a/program", "")
    os.symlink("../srv/./agent", tmp_path / "opt/agent")
    os.symlink("a/../a/program", tmp_path / "srv/agent/link")
    top, me = str(tmp_path), os.getuid()
    path = fake.path("opt/agent/link")
    real = fake.path("srv/agent/a/program")
    assert units.only_root_writes(path, top, me) == real
    os.symlink("/../srv/agent/link", tmp_path / "opt/other")  # from the top
    assert units.only_root_writes(fake.path("opt/other"), top, me) == real
    os.symlink("/", tmp_path / "opt/all")
    assert units.only_root_writes(fake.path("opt/all"), top, me) == top
    os.chmod(tmp_path / "srv", 0o757)
    with pytest.raises(Unusable, match="srv can be changed by others"):
        units.only_root_writes(path, top, me)
    with pytest.raises(Unusable, match="can be changed by others"):
        units.only_root_writes(path, top, me + 1)


# --- off ------------------------------------------------------------------------------


def test_off(fake, systemd, shell):
    shell("on")
    systemd.runs("0-1-0", "SIGTERM")
    systemd.runs("1-2-0", "SIGTERM")
    status, said = shell("off")
    assert status == 0 and "Sessions ended: 2. The keys stay." in said
    assert not systemd.listens and os.path.exists(fake.path("etc/shell/off"))
    told = [line for line in systemd.said if line.startswith("kill")]
    assert told == [
        f"kill --kill-who=main --signal=SIGTERM fivenines-shell@{name}.service"
        for name in ("0-1-0", "1-2-0")
    ]
    assert not any(line.startswith("stop fivenines-shell@") for line in systemd.said)


def test_off_does_not_count_a_question_of_the_agent(fake, systemd, shell):
    """The agent asks how things are as soon as `off` has written its mark."""
    systemd.runs("0-1-0", "SIGTERM", asks=True)
    assert "Sessions ended: 0. The keys stay." in shell("off")[1]
    systemd.runs("0-1-0", "SIGTERM", asks=True)
    systemd.runs("1-2-0", "SIGTERM")
    status, said = shell("off")
    assert status == 0 and "Sessions ended: 1. The keys stay." in said
    assert not list((systemd.here / "runs").iterdir())  # and it ends it all the same


def test_which_of_them_are_sessions(fake, systemd, monkeypatch):
    """Those whose program has a place, by the kernel's word: whoever is in the unit."""
    in_unit = (
        "0::/system.slice/system-fivenines\\x2dshell.slice/fivenines-shell@{}.service\n"
    )
    rows = {"5": in_unit.format("3-5-998"), "6": "0::/\n"}

    def read(path, how):
        if text := rows.get(path.split("/")[2]):
            return io.BytesIO(text.encode())
        raise FileNotFoundError(path)

    monkeypatch.setattr(units, "open", read, raising=False)
    assert systemd.sessions(fake.machine) == set()
    places_ = Places(fake.machine.run, fake.top, os.getuid())
    held = [places_.take(9, pid, "a key") for pid in (5, 6, 7)]  # 7 ended meanwhile
    assert systemd.sessions(fake.machine) == {"fivenines-shell@3-5-998.service"}
    held[0].leave()
    assert systemd.sessions(fake.machine) == set()
    os.rename(fake.path("run"), fake.path("run-before"))  # never on
    assert systemd.sessions(fake.machine) == set()


def test_off_typed_in_a_session(fake, systemd, shell, monkeypatch):
    """That one ends all that it started, `off` too. So it is told when the others are
    gone and all is said, whatever its name is."""
    shell("on")
    ours = "fivenines-shell@0-1-0.service"
    monkeypatch.setattr(units, "ours", lambda machine: ours)
    for name in ("0-1-0", "1-2-0", "2-3-0"):
        systemd.runs(name, "SIGTERM")
    tell, heard, said = units._tell, [], []

    def told(name, number, whom):
        there = sorted(one.name for one in (systemd.here / "runs").iterdir())
        heard.append((name, there, list(said)))
        tell(name, number, whom)

    monkeypatch.setattr(units, "_tell", told)
    monkeypatch.setattr(commands, "say", said.append)
    assert shell("off")[0] == 0  # it is killed here on a real machine
    assert [name for name, _, _ in heard[:2]] == [
        f"fivenines-shell@{name}.service" for name in ("1-2-0", "2-3-0")
    ]
    name, there, before = heard[2]
    assert name == ours and there == [ours] and len(heard) == 3
    assert "Sessions ended: 2. The keys stay." in before
    assert before[-1] == "This session is the last one, and ends now." == said[-1]


def test_off_in_a_session_leaves_one_opened_since(fake, systemd, shell, monkeypatch):
    """Another administrator typed `on` once `off` had let go of the lock."""
    shell("on")
    ours, theirs = (f"fivenines-shell@{name}.service" for name in ("0-1-0", "3-4-0"))
    monkeypatch.setattr(units, "ours", lambda machine: ours)
    systemd.runs("0-1-0", "SIGTERM")

    def meanwhile(text):
        if "the last one" in text:
            systemd.runs("3-4-0", "SIGTERM")

    monkeypatch.setattr(commands, "say", meanwhile)
    assert shell("off")[0] == 0
    assert units.instances() == [theirs]


def test_the_session_a_command_is_typed_in(fake, systemd, shell, monkeypatch):
    rows = {
        "9": "0::/user.slice/caf\xe9.scope\n",  # where sudo moved it: any name
        "7": None,  # it ended meanwhile
        "5": "3:cpu:/\n1:name=systemd:/system.slice/system-fivenines\\x2dshell.slice/"
        "fivenines-shell@3-5-998.service\n0::/\n",
    }

    def read(path, how):
        assert how == "rb"
        text = rows[path.split("/")[2]]
        if text is None:
            raise FileNotFoundError(path)
        return io.BytesIO(text.encode("latin-1"))

    monkeypatch.setattr(units, "open", read, raising=False)
    monkeypatch.setattr(units, "above", lambda: [9, 7, 5])
    monkeypatch.setattr(units, "audit_session", lambda pid: None)
    ours = "fivenines-shell@3-5-998.service"
    assert units.ours(fake.machine) == ours
    monkeypatch.setattr(units, "above", lambda: [9, 7])
    assert units.ours(fake.machine) is None
    # Nothing above says it, and the kernel's audit does.
    places_ = Places(fake.machine.run, fake.top, os.getuid())
    for pid in (6, 5):
        places_.take(3, pid, "a key").add(audit=70 + pid)
    monkeypatch.setattr(units, "audit_session", lambda pid: 75)
    assert units.ours(fake.machine) == ours
    monkeypatch.setattr(units, "audit_session", lambda pid: 74)
    assert units.ours(fake.machine) is None
    rows["5"] = "0::/"
    monkeypatch.setattr(units, "audit_session", lambda pid: 75)
    with pytest.raises(Unusable, match="whose unit cannot be found"):
        units.ours(fake.machine)
    systemd.runs("3-5-998", "SIGTERM")
    status, said = shell("off")  # it does all the same, and does not call it sure
    assert status == 1 and "whose unit cannot be found" in said
    assert "Sessions ended: 1" in said


def test_off_writes_before_it_asks_anything(fake, systemd, shell, monkeypatch):
    """What it asks takes time, and could fail in a way that nobody thought of."""
    shell("on")

    def asked(machine):
        assert os.path.exists(fake.path("etc/shell/off"))
        raise RuntimeError("nobody thought of it")

    monkeypatch.setattr(units, "ours", asked)
    with pytest.raises(RuntimeError):
        shell("off")


def test_those_above_us(monkeypatch):
    assert processes.above()[:2] == [os.getpid(), os.getppid()]
    me, one = os.getpid(), processes.Seen(7, 1, 1, True)
    monkeypatch.setattr(
        processes,
        "_table",
        lambda: ({me: one, 7: one._replace(parent=me)}, False, False),
    )
    with pytest.raises(OSError, match="cannot be read"):  # a tree that changes
        processes.above()
    monkeypatch.setattr(processes, "_table", lambda: ({me: one}, False, False))
    with pytest.raises(OSError, match="cannot be read"):
        processes.above()


def test_off_when_the_login_closes(fake, systemd, shell, monkeypatch):
    systemd.runs("0-1-0", "SIGTERM")
    stop = units.stop_listening

    def closes():
        os.kill(os.getpid(), signal.SIGHUP)
        stop()

    monkeypatch.setattr(units, "stop_listening", closes)

    def gone(*_, **__):
        raise OSError(errno.EIO, "the terminal is gone")

    monkeypatch.setattr(root, "print", gone, raising=False)
    assert shell("off") == (0, "")
    assert not list((systemd.here / "runs").iterdir())


def test_off_ends_what_does_not_leave(fake, systemd, shell, monkeypatch):
    assert units.END_LIMIT == 20.0
    monkeypatch.setattr(units.end_sessions, "__defaults__", (0.3, 0.05, None, None))
    monkeypatch.setattr(units, "KILL_LIMIT", 0.3)
    systemd.runs("0-1-0", "SIGKILL")
    status, said = shell("off")
    assert status == 0 and "Sessions ended: 1" in said
    systemd.runs("0-1-0", "NEVER")
    status, said = shell("off")
    assert status == 1 and "fivenines-shell@0-1-0.service does not end" in said


def test_off_where_it_was_never_on(fake, systemd, shell):
    systemd.show("fivenines-shell.socket", LoadState="not-found")
    os.rename(fake.path("etc/shell"), fake.path("etc/before"))
    systemd.fails("disable")  # as the real one does then
    status, said = shell("off")
    assert status == 0 and "Sessions ended: 0" in said
    assert os.path.exists(fake.path("etc/shell/off"))
    assert not any(line.startswith("stop") for line in systemd.said)


def test_off_when_the_unit_s_file_is_gone(fake, systemd, shell):
    """The socket listens on."""
    shell("on")
    systemd.show("fivenines-shell.socket", LoadState="not-found")
    status, said = shell("off")
    assert status == 0 and "The shell is off." in said and not systemd.listens
    assert systemd.said[-4:-2] == [
        "stop fivenines-shell.socket",
        "disable fivenines-shell.socket",
    ]


def test_off_is_written_first(fake, systemd, shell):
    """Whatever happens to systemd after it."""
    systemd.fails("disable")
    status, said = shell("off")
    assert status == 1 and "error: `systemctl disable" in said
    assert os.path.exists(fake.path("etc/shell/off"))


def test_off_says_when_something_still_runs(fake, systemd, shell, monkeypatch):
    """What sudo moved out of the unit: the uninstaller deletes its number after a 0."""
    assert (commands.LEFT_LIMIT, commands.ASK_LIMIT) == (10.0, 5.0)
    monkeypatch.setattr(commands, "LEFT_LIMIT", 0.2)
    answers = ["", cleaner.NOT_STARTED, ""]

    def ask(limit):
        """The third one starts the real cleaner, which finds nothing any more."""
        if len(answers) == 1:
            threading.Thread(target=cleaner.reap, args=(fake.machine,)).start()
        return answers.pop(0)

    monkeypatch.setattr(cleaner, "ask", ask)
    # Python hears a signal in the first thread alone.
    quiet = SimpleNamespace(SIGTERM=signal.SIGTERM, signal=lambda *_: None)
    monkeypatch.setattr(cleaner, "signal", quiet)
    place = Places(fake.machine.run, fake.top, os.getuid()).take(3, 1, "a key")
    place.add(audit=4_000_000_001)
    place.leave(clean=False)
    status, said = shell("off")
    assert status == 1 and "The shell is off." in said and "cleaner" not in said
    assert "grep -lx 4000000001 /proc/[0-9]*/sessionid" in said and "gone" not in said
    status, said = shell("off")
    assert status == 1 and said.count(cleaner.NOT_STARTED) == 1 and "Taken by" in said
    monkeypatch.setattr(commands, "LEFT_LIMIT", 60.0)
    status, said = shell("off")
    assert status == 0 and "Taken by" not in said and "is gone" in said
    status, said = shell("off")  # nothing is left: nobody is asked
    assert status == 0 and answers == [] and "is gone" not in said
    one, two = ({"place": n, "since": 0, "audit": n} for n in (1, 2))
    looks = [[one, two], [two]]
    monkeypatch.setattr(
        commands, "left", lambda _: looks.pop(0) if looks[1:] else looks[0]
    )
    monkeypatch.setattr(commands, "LEFT_LIMIT", 0.2)
    monkeypatch.setattr(cleaner, "ask", lambda limit: "")
    status, said = shell("off")  # one of two: what stays is said, and that alone
    assert status == 1 and "Taken by" in said and "is gone" not in said


def test_off_where_there_is_nothing(fake, systemd, shell, monkeypatch):
    """No systemd, no settings, nothing in /run."""
    for name in ("etc/shell", "run"):
        os.rename(fake.path(name), fake.path(name + "-before"))
    for _ in range(2):
        status, said = shell("off")
        assert status == 0 and "Sessions ended: 0" in said
    assert systemd.said == []


def test_off_reads_no_file_of_root(fake, systemd, shell):
    for name in ("config", "accounts", "machine_key", "authorized_keys"):
        fake.write(f"etc/shell/{name}", "\0 not what we write", 0o666)
    systemd.runs("0-1-0", "SIGTERM")
    before = {name: content(fake, f"etc/shell/{name}") for name in ("accounts",)}
    for _ in range(2):  # and it can be asked again
        status, said = shell("off")
        assert status == 0 and "The shell is off." in said
    assert {name: content(fake, f"etc/shell/{name}") for name in before} == before


@pytest.mark.parametrize("word", ["stop", "disable", "list-units", "show"])
def test_off_does_all_that_it_can(fake, systemd, shell, word):
    """And 2 is for a word that it does not know, never for what fails."""
    shell("on")
    systemd.runs("0-1-0", "SIGTERM")
    systemd.fails(word)
    status, said = shell("off")
    assert status == 1 and f"error: `systemctl {word}" in said
    assert "The shell may still be on." in said
    steps = [x.split()[0] for x in systemd.said if x.endswith(units.SOCKET)]
    assert word == "show" or steps[-3:] == ["show", "stop", "disable"]
    assert os.path.exists(fake.path("etc/shell/off"))
    assert (word == "list-units") == os.path.exists(
        fake.path("bin/runs/fivenines-shell@0-1-0.service")
    )


def test_off_where_the_settings_are_not_root_s_alone(fake, systemd, shell):
    """The mark cannot be written there: the socket is closed all the same."""
    shell("on")
    systemd.runs("0-1-0", "SIGTERM")
    os.chmod(fake.path("etc/shell"), 0o777)
    status, said = shell("off")
    assert status == 1 and said.count("error: ") == 1
    assert not systemd.listens and "Sessions ended: 1" in said


# --- list -----------------------------------------------------------------------------


def test_units_of_another_release(fake, systemd, shell):
    """An update could not write one: it is said here, and `on` puts it right."""
    shell("on")
    assert report.report(fake.machine, print)["old_units"] == []
    fake.write(f"etc/units/{units.SERVICE}", "of the release before")
    os.unlink(fake.path(f"etc/units/{units.SOCKET}"))
    os.mkdir(fake.path(f"etc/units/{units.SOCKET}"))  # it cannot be compared
    fake.write(f"etc/units/{units.CLEANER}", "of the release before")
    old = [units.SOCKET, units.SERVICE, units.CLEANER]
    assert report.report(fake.machine, print)["old_units"] == old
    said = shell("list")[1]
    wrong = f"is not the one of this release (`{root.LINK} on` puts it right)"
    assert all(f"{name} {wrong}" in said for name in old)
    os.rmdir(fake.path(f"etc/units/{units.SOCKET}"))
    assert shell("on")[0] == 0
    assert "of this release" not in shell("list")[1]


def test_units_whose_file_is_gone(fake, systemd, shell):
    """What listens goes on, until systemd reads its files again: said to root alone, and
    only where a session could open."""
    assert "is not there (`" not in shell("list")[1]  # nobody turned it on yet
    shell("on")
    os.unlink(fake.path(f"etc/units/{units.SERVICE}"))
    assert report.report(fake.machine, print)["old_units"] == []
    line = f"{units.SERVICE} is not there (`{root.LINK} on` puts it back)"
    said = shell("list")[1]
    assert line in said and said.count("is not there (`") == 1
    shell("off")
    assert line not in shell("list")[1]
    assert shell("on")[0] == 0
    assert "is not there (`" not in shell("list")[1]


@pytest.mark.parametrize("there", [True, False])
def test_the_word_before_a_command_of_root(tmp_path, there):
    """A machine can have no sudo: what is printed there can be typed as it is."""
    if there:
        (tmp_path / "sudo").write_text("")
        (tmp_path / "sudo").chmod(0o755)
    assert machine.sudo_word(str(tmp_path)) == ("sudo " if there else "")
    assert root.LINK == f"{machine.sudo_word()}/opt/fivenines/fivenines_agent shell"


def test_list(fake, systemd, shell):
    shell("on")
    status, said = shell("list")
    assert status == 0 and "State:    on" in said and "Open sessions: 0" in said
    assert code_of(fake, "web-1") in said and SEB in said
    assert "60 minutes, 15 without a word, 3 sessions" in said
    assert "journalctl _UID=0 -u 'fivenines-shell*'" in said
    places = Places(fake.machine.run, fake.top, os.getuid())
    ours = os.getpid()
    first = places.take(3, ours, SEB[7:])
    second = places.take(3, ours, "another")
    first.add(user="shell-seb")
    said = shell("list")[1]
    assert "Open sessions: 2" in said
    assert f"  shell-seb                       {SEB}\n" in said
    assert "  (being opened)                  SHA256:another\n" in said
    second.leave()
    # What is left of one that was killed is no open session.
    first.add(audit=4_000_000_001)
    assert "Taken by" not in shell("list")[1]
    os.close(first._fd)
    os.utime(fake.path("run/places/1"), (86_400 * 20_000 - 60,) * 2)
    said = shell("list")[1]
    assert "Open sessions: 0" in said and "Taken by what a session left" in said
    assert "  place 1, a session of 2024-10-03 23:59 UTC; its processes:\n" in said
    assert "    grep -lx 4000000001 /proc/[0-9]*/sessionid\n" in said
    taken = {"place": 1, "for_s": 61, "audit": 4_000_000_001}
    assert report.report(fake.machine, print)["left"] == [taken]


def test_list_with_a_mistake_of_root(fake, systemd, shell):
    """It says the mistake once, and all the rest."""
    shell("on")
    fake.write("etc/shell/accounts", "shell-seb\nshell-seb\n", 0o600)
    status, said = shell("list")
    assert status == 3 and said.count("shell-seb is there twice") == 1
    for words in ("cannot be shown until", "Open sessions: 0", "What happened: "):
        assert words in said
    fake.write("etc/shell/off", "")  # looked at first: the mistake is said all the same
    status, said = shell("list")
    assert status == 3 and "root turned it off" in said
    assert said.count("shell-seb is there twice") == 1


def test_every_place_is_taken_by_what_was_left(fake, systemd, shell):
    shell("on")
    fake.write("etc/shell/config", fake.config() + "max_sessions 2\n")
    places_ = Places(fake.machine.run, fake.top, os.getuid())
    for audit in (4_000_000_001, 4_000_000_002):
        assert shell("list")[0] == 0
        place = places_.take(2, 1, "a key")
        place.add(audit=audit)
        place.leave(clean=False)
    status, said = shell("list")
    assert status == 3 and "State:    no session can open: what others left" in said
    assert asks(fake)[0]["state"] == "ready"  # it can pass


def test_list_says_why_nothing_opens(fake, systemd, shell):
    status, said = shell("list")
    assert status == 3 and "is not listening" in said
    fake.write("etc/shell/authorized_keys", "not a key\n")
    status, said = shell("list")
    assert status == 3 and "nobody has a key here" in said and "line 1" in said
    fake.write("etc/shell/off", "")
    os.rename(fake.machine.run, fake.path("before"))
    status, said = shell("list")
    assert status == 3 and "root turned it off" in said
    assert "Open sessions" not in said


def test_a_machine_that_was_upgraded_can_close_all(fake, systemd, shell):
    """Debian 13 with the shell, that became 14: nothing opens, and all can end."""
    fake.write("etc/os-release", 'ID=debian\nVERSION_ID="13"\n')
    assert shell("on")[0] == 0
    systemd.runs("0-1-0", "SIGTERM")
    killed = Places(fake.machine.run, fake.top, os.getuid()).take(2, 1, "a key")
    killed.add(audit=2**32 - 5)  # nobody has it
    killed.leave(clean=False)
    fake.write("etc/os-release", 'ID=debian\nVERSION_ID="14"\n')
    status, said = shell("list")
    assert status == 3 and "did not say yes" in said and "debian 14" in said
    assert "State:    off: no session can open, see above" in said
    assert asks(fake)[0] == {"state": "off", "reason": "not_listening"}
    status, said = shell("on")  # and nobody to answer
    assert status == 1 and f"type `{root.LINK} on`" in said
    assert cleaner.reap(fake.machine, lambda text: None) == 0
    status, said = shell("off")
    assert status == 0 and "Sessions ended: 1." in said


def test_a_proxmox_ve(fake, systemd, shell, monkeypatch):
    kernel = SimpleNamespace(machine="x86_64", release="6.8.12-18-pve")
    monkeypatch.setattr(os, "uname", lambda: kernel)
    refused = "the shell is not for a Proxmox system that is not Proxmox VE"
    status, said = shell("on")
    assert status == 1 and refused in said
    assert f"State:    unsupported: {refused}" in shell("list")[1]
    assert asks(fake)[0] == {"state": "unsupported", "reason": "system", "why": refused}
    fake.write("etc/pveversion", "")
    assert shell("on")[0] == 0
    assert asks(fake)[0]["state"] == "ready"
    fake.write("etc/os-release", 'ID=debian\nVERSION_ID="14"\n')
    assert "on this system, Proxmox VE: " in shell("list")[1]


# --- all of them ------------------------------------------------------------------------


def test_one_command_at_a_time(fake, systemd, shell, monkeypatch):
    """But `off`: the other one can be at its question, on a terminal nobody finds."""
    assert commands.BUSY_LIMIT == 5.0
    monkeypatch.setattr(commands, "BUSY_LIMIT", 0.1)
    shell("on")
    systemd.runs("0-1-0", "SIGTERM")
    with root.alone(fake.machine):
        status, said = shell("on")
        assert status == 1 and "another `shell` command" in said
        status, said = shell("off")
        assert status == 1 and "The shell is off." in said
        assert "Another command of root is at work, and may turn it on again" in said
        assert "Sessions ended: 1" in said and not systemd.listens
        assert os.path.exists(fake.path("etc/shell/off"))
    assert shell("off")[0] == 0


def test_off_while_on_asks(fake, systemd, shell, monkeypatch):
    """The answer comes after it: nothing is changed any more."""
    shell("on")
    is_a_copy(fake)
    fake.write("etc/shell/off", "")  # of another day
    monkeypatch.setattr(commands, "BUSY_LIMIT", 0.1)
    old, seen = content(fake, "etc/shell/machine_key"), []

    def meanwhile():
        seen.append(commands.off(fake.machine, None))
        return "y"

    status, said = shell("on", "--name", "web-2", answers=[meanwhile])
    assert seen == [1] and "may turn it on again" in said
    assert status == 1 and "refused: the shell was turned off meanwhile" in said
    assert not systemd.listens and os.path.exists(fake.path("etc/shell/off"))
    assert content(fake, "etc/shell/machine_key") == old
    assert content(fake, "etc/shell/config") == fake.config()


def test_off_while_on_is_at_work(fake, systemd, shell, monkeypatch):
    """It waits for the end of that one, and does all once more."""
    systemd.runs("0-1-0", "SIGTERM")
    listen, begun, goes_on = units.listen, threading.Event(), threading.Event()
    ends = units.end_sessions

    def slow(*given):
        begun.set()
        assert goes_on.wait(10)
        listen(*given)

    def ended(**given):
        """`on` goes on when `off` has done all, for the first time."""
        found = ends(**given)
        if not goes_on.is_set():
            goes_on.set()
            systemd.runs("1-2-0", "SIGTERM")  # one that opens in between
        return found

    monkeypatch.setattr(units, "listen", slow)
    monkeypatch.setattr(units, "end_sessions", ended)
    given = commands._arguments(["on"])
    other = threading.Thread(target=commands.on, args=(fake.machine, given))
    other.start()
    assert begun.wait(10)
    status, said = shell("off")
    other.join()
    assert status == 0 and "The shell is on." in said and "The shell is off." in said
    assert "Sessions ended: 2" in said and "at work" not in said
    assert not systemd.listens and os.path.exists(fake.path("etc/shell/off"))


def test_only_root_can_hold_the_lock(fake, systemd, shell):
    """Who can read a file or a directory can lock it: root's own are read by all."""
    shell("on")
    path = fake.path("etc/shell/.lock")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    held = [os.open(fake.path(f"etc/shell{name}"), 0) for name in ("", "/config")]
    for fd in held:
        fcntl.flock(fd, fcntl.LOCK_EX)
    assert shell("on")[0] == shell("list")[0] == shell("off")[0] == 0
    for fd in held:
        os.close(fd)
    os.chmod(path, 0o644)
    status, said = shell("on")
    assert status == 1 and f"chmod 600 {path}" in said
    status, said = shell("off")
    assert status == 1 and f"chmod 600 {path}" in said and "at work" not in said
    os.unlink(path)
    for makes, words in (
        (lambda: os.symlink("config", path), "cannot be opened"),
        (lambda: os.mkfifo(path, 0o600), "not a plain file"),
    ):
        makes()
        status, said = shell("on")
        assert status == 1 and words in said
        os.unlink(path)


def test_a_directory_that_goes_away(fake, monkeypatch):
    monkeypatch.setattr(files, "open_directory", lambda *_: None)
    with pytest.raises(Unusable, match="is not there"):
        with root.alone(fake.machine):
            pass


def test_what_is_typed(fake, shell, monkeypatch):
    assert shell("on", "--help")[0] == 0
    for words in ((), ("stop",), ("on", "--nam", "x"), ("off", "now")):
        status, said = shell(*words)
        assert status == 2 and "usage: fivenines_agent shell" in said
    status, said = shell("on", "--name", "Web")
    assert status == 1 and "refused: a name is" in said
    monkeypatch.setattr(os, "geteuid", lambda: 12345)
    status, said = shell("list")
    assert status == 1 and "needs root" in said


def test_a_word_that_is_not_there(monkeypatch):
    monkeypatch.setitem(units.ENVIRONMENT, "PATH", "/nowhere")
    status, said = units.run("systemctl-of-nobody")
    assert status == 127 and "systemctl-of-nobody" in said


def test_only_the_commands_come_here(monkeypatch):
    monkeypatch.setattr(commands, "main", lambda given: ["commands", given])
    monkeypatch.setattr(entry.os, "environ", {})
    assert entry.shell(["list"]) == ["commands", ["list"]]


def test_a_file_is_written_whole_or_not_at_all(fake, monkeypatch):
    path = fake.path("etc/shell/config")
    where = (fake.top, os.getuid())
    fake.write("etc/shell/.config.new", "cut short")
    files.write_file(path, b"name web-9\n", 0o640, *where)
    assert content(fake, "etc/shell/config") == "name web-9\n"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    assert not os.path.exists(fake.path("etc/shell/.config.new"))

    def full(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(files.os, "fsync", full)
    with pytest.raises(Unusable, match="config cannot be written .No space"):
        files.write_file(path, b"other", 0o640, *where)
    assert content(fake, "etc/shell/config") == "name web-9\n"
    assert not os.path.exists(fake.path("etc/shell/.config.new"))
    with pytest.raises(Unusable, match="nowhere is not there"):
        files.write_file(fake.path("etc/nowhere/x"), b"", 0o644, *where)
