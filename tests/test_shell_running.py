"""An accepted session with a real shell on a real terminal: the loop, the
connections that drop, and the ends."""

import contextlib
import dataclasses
import errno
import os
import re
import select
import signal
import socket
import subprocess
import sys
import threading
import time
import types

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent import remote_shell_session
from fivenines_agent.shell import (
    cleaner,
    handshake,
    kernel,
    local,
    opening,
    packages,
    places,
    processes,
    program,
    relayed,
    running,
    session,
    storage,
    terminal,
)
from fivenines_agent.shell.link import Link
from fivenines_agent.shell.places import Places
from fivenines_agent.shell.session import Session
from fivenines_agent.shell.transport import WINDOW
from tests import remote_shell_fakes as fakes
from tests import remote_shell_reference as reference
from tests.shell_agent import Agent, children, here, is_alive, lost, wait_for, way_back
from tests.shell_machine import WORKS, FakeMachine, endless
from tests.shell_page import outputs

ACCOUNT = "shell-seb"
AUDIT = 4_000_000_001
FAILED = packages.Look({}, OSError(24, "Too many open files"))
HANG_UP_LIMIT = running.HANG_UP_LIMIT  # the tests have less


def audited(pid):
    """Only root can make the audit give the shell a number of its own."""
    return 7 if pid == "self" else AUDIT


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


@pytest.fixture
def agent(fake, monkeypatch):
    """Without root the shell stays the user of the test."""
    monkeypatch.setattr(terminal, "_give", lambda *_: None)
    monkeypatch.setattr(terminal, "_become", lambda *_: None)
    monkeypatch.setattr(terminal, "_name_in_the_audit", lambda *_: None)
    monkeypatch.setattr(running, "audit_session", audited)
    monkeypatch.setattr(running, "HANG_UP_LIMIT", 0.3)
    before = signal.getsignal(signal.SIGCHLD)
    kernel.keep_descendants()
    agent = here(fake)
    signal.signal(signal.SIGCHLD, agent.program.wake.child)
    yield agent
    # Nobody is there to take the rest of the recording.
    monkeypatch.setattr(relayed, "STOP_LIMIT", 0.0)
    agent.here.close()
    turned_off(agent, fake)
    agent.thread.join(20)
    signal.signal(signal.SIGCHLD, before)
    kernel._libc.prctl(kernel.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
    assert not agent.thread.is_alive()


def turned_off(agent, fake):
    """`off` writes its file, then signals. After a TERM alone the machine stops."""
    fake.write("etc/shell/off", "")
    agent.program.wake.stop()


def nothing_is_left(fake):
    assert Places(fake.machine.run, fake.top, os.getuid()).has_room(1)
    assert os.listdir(fake.path("run/sessions")) == []


@pytest.mark.parametrize(
    "shown, asked",
    [
        (b"here:~$ ", True),
        (b"here:~# ", True),
        (b"\x1b[01;34m~ $\x1b[00m ", True),
        (b"\x1b[01;34m~ $ \x1b[00m", True),
        (b"here:~$", False),
        (b"here:~$ ls\r\n", False),
        (b"\x1b[01;34m~ $\x1b[00m\r\n", False),
        (b"", False),
    ],
)
def test_when_these_tests_take_the_shell_for_ready(shown, asked):
    """Its prompt is the last thing shown, with a colour or without."""
    agent = types.SimpleNamespace(page=types.SimpleNamespace(shown=shown))
    assert Agent.is_asked(agent) is asked


def test_a_session_from_the_request_to_the_exit(fake, agent):
    agent.open(size=(100, 30))
    agent.type("typed", b"stty size; echo $((40 + 2))\n")
    agent.shows(b"30 100")
    agent.shows(b"\r\n42")
    agent.type("resize", b"\0\x50\0\x18")
    agent.type("typed", b"stty size; exit\n")
    agent.shows(b"24 80")
    agent.end()
    assert agent.page.closed == agent.store.ended == 1
    verdict = agent.store.verdict()
    assert verdict[0] == "whole"
    assert agent.dials == [local.RECORDING]
    assert agent.hung_up == [(local.MACHINE, 1000, "ended")]
    size = len(agent.store.file)
    assert agent.lines[-1].endswith(
        f"the server has {size} of the recording's {size} bytes"
    )
    assert "the recording's hash: " in agent.lines[-2]
    assert "ended: exit" in agent.lines[-3]
    nothing_is_left(fake)


def test_the_first_lines(agent):
    agent.open()
    agent.type("typed", b"echo typed; exit\n")
    agent.end()
    assert agent.page.shown.startswith(
        b"[fivenines] This session is recorded.\r\n"
        b"[fivenines] All that you start here ends with it.\r\n"
    )
    assert b"systemd-run" not in agent.page.shown


def test_the_first_lines_with_sudo(fake, agent):
    fake.write("etc/shell/accounts", "shell-seb 1500 sudo\nshell-ada 1501\n", 0o600)
    agent.open({"sudo": True})
    assert agent.page.shown.split(b"\r\n")[2] == (
        b"[fivenines] To keep a command running after it: sudo systemd-run COMMAND"
    )


def test_what_a_shell_shows_last_is_not_lost(agent):
    agent.open()
    agent.type("typed", b"seq 20000 | tail -c 60000; exec true\n")
    agent.end()
    assert agent.page.closed == 1
    assert b"\r\n20000\r\n" in agent.page.shown


# --- right behind the request ---------------------------------------------------------


def test_a_term_right_behind_the_request(fake, agent, monkeypatch):
    """In one read. The page gets its goodbye and the recording its end, and no
    shell is started for nobody."""
    monkeypatch.setattr(running, "start_shell", None)
    looks = opening.why_not

    def checks(machine, user):
        agent.program.wake.stop()
        return looks(machine, user)

    monkeypatch.setattr(opening, "why_not", checks)
    agent.send(agent.request())
    agent.end()
    assert agent.page.closed == 11
    assert "ended: machine_stopping" in agent.lines[-2]
    assert "nothing was recorded" in agent.lines[-1]
    assert (local.RECORDING, 1000, "no_recording") in agent.hung_up
    nothing_is_left(fake)


@pytest.mark.parametrize("reason", [7, 8])
def test_a_term_while_the_request_is_checked(fake, agent, monkeypatch, reason):
    """`off` and `remove` write their file, then signal. The session accepted what
    it had read; it looks at the files again, and has the reason."""

    def checks(machine, user):
        if reason == 7:
            fake.write("etc/shell/off", "")
        else:
            fake.people(ada=reference.OTHER_PASSKEY)
        agent.program.wake.stop()

    monkeypatch.setattr(opening, "why_not", checks)
    agent.send(agent.request())
    assert agent.end().page.closed == reason
    nothing_is_left(fake)


def test_a_loss_right_behind_the_request(agent):
    """In one read: the page comes back, and only then has it a shell."""
    request = agent.request()
    agent.up.discard(local.MACHINE)
    agent.send(request, lost(local.MACHINE))
    agent.until(lambda: agent.dials.count(local.MACHINE) == 1)
    assert not any("is process" in line for line in agent.lines)
    agent.type("resize", b"\0\x50\0\x18")
    agent.shows(b"is recorded")


def test_the_page_is_over_right_behind_the_request(fake, agent, monkeypatch):
    monkeypatch.setattr(running, "start_shell", None)
    agent.send(agent.request(), lost(local.MACHINE, 4003, "right_lost"))
    agent.end()
    assert any("is over: 4003 right_lost" in line for line in agent.lines)
    assert "ended: ended_by_server" in agent.lines[-2]
    nothing_is_left(fake)


# --- connections that drop ----------------------------------------------------------


def test_the_two_connections_drop_and_come_back(agent):
    agent.open()
    agent.lose(local.MACHINE)
    agent.lose(local.RECORDING, 4001)
    agent.type("typed", b"echo $((20 + 3))\n")  # the page keeps it
    agent.shows(b"\r\n23")
    agent.type("typed", b"exit\n")
    agent.end()
    assert agent.dials.count(local.MACHINE) == 1
    assert agent.dials.count(local.RECORDING) == 2
    assert agent.store.verdict()[0] == "whole"


def test_what_a_shell_left_when_it_exited_is_shown(agent, monkeypatch):
    agent.open()
    ended, has_ended, read = [], running.has_ended, running.Terminal.read

    def looked(pid):
        ended.extend([pid] if has_ended(pid) else [])
        return pid in ended

    monkeypatch.setattr(running, "has_ended", looked)
    monkeypatch.setattr(
        running.Terminal, "read", lambda t: read(t) if t.pid in ended else b""
    )
    agent.type("typed", b"echo la''st; exit\n")
    agent.end()
    assert b"\r\nlast\r\n" in agent.page.shown and agent.page.closed == 1


# --- a page that acknowledges nothing -------------------------------------------------


@pytest.fixture
def stalled(fake, agent, monkeypatch):
    """The window is full, and the program does not read the terminal any more.
    `later` moves the clock of the program."""
    clock, moved = agent.program._clock, [0.0]
    agent.program._clock = lambda: clock() + moved[0]
    made, real = [], running.Session
    monkeypatch.setattr(
        running, "Session", lambda *a: made.append(real(*a)) or made[-1]
    )
    agent.open()
    agent.acks = False
    # Without the echo of what is typed meanwhile, which falls inside the lines.
    many = b"stty -echo; yes 1234567 | head -n 200000; echo $((60 + 6))\n"
    agent.type("typed", many)
    # Not a number of bytes shown: small reads fill the window with less.
    while not made[0]._sending.waits:
        assert not agent.gone
        if agent.waiting or select.select([agent.here], [], [], 0.05)[0]:
            agent.step()
    while agent.waiting or select.select([agent.here], [], [], 0.3)[0]:
        agent.step()  # up to the last that the window lets through
    agent.later = lambda seconds: moved.__setitem__(0, seconds)
    return agent


def test_what_is_typed_into_a_stall_runs_when_it_ends(tmp_path, stalled):
    proof = tmp_path / "ran"
    stalled.type("typed", b"touch %s; exit\n" % str(proof).encode())
    stalled.later(170.0)
    stalled.type("stay")  # the loop wakes up, and nothing changed
    assert not proof.exists() and len(stalled.page.shown) < WINDOW + 40_000
    stalled.acks = True
    stalled.send(stalled.page.ack())
    stalled.end()
    assert proof.exists() and stalled.page.closed == 1
    assert stalled.page.shown.count(b"1234567\r\n") == 200_000
    assert b"\r\n66" in stalled.page.shown
    assert stalled.store.verdict()[0] == "whole"


def test_what_runs_is_seen_or_does_not_run(tmp_path, stalled):
    """A page that acknowledges nothing hides nothing: its typing waits as well."""
    proof = tmp_path / "ran"
    stalled.type("typed", b"\x03")
    stalled.type("typed", b"touch %s; exit\n" % str(proof).encode())
    stalled.later(170.0)
    for _ in range(3):
        stalled.type("stay")
        time.sleep(0.1)
    assert not proof.exists()
    stalled.type("close")
    stalled.until(lambda: stalled.page.closed)
    stalled.send(stalled.page.ack())
    stalled.end()
    assert stalled.store.verdict()[0] == "whole" and stalled.store.ended == 2
    assert not proof.exists()


@pytest.mark.parametrize("end", ["close", "term"])
def test_what_the_terminal_still_holds_at_an_end_is_recorded(
    tmp_path, agent, monkeypatch, end
):
    """What ran is in the recording, also when the page never got it."""
    proof, read, hides = tmp_path / "ran", terminal.Terminal.read, [False]
    monkeypatch.setattr(
        terminal.Terminal, "read", lambda self: b"" if hides[0] else read(self)
    )
    agent.open()
    hides[0] = True  # the loop does not come to it before the end
    agent.type("typed", b"echo la''st; touch %s; sleep 1000\n" % str(proof).encode())
    wait_for(proof.exists)
    looks = running.is_left

    def shows():
        hides[0] = False
        return looks()

    monkeypatch.setattr(running, "is_left", shows)  # right before the hang-up
    if end == "close":
        agent.type("close")
    else:
        agent.program.wake.stop()
    agent.end()
    assert (agent.program._leave_at < float("inf")) == (end == "term")
    verdict, text = agent.store.verdict()[:2]
    assert verdict == "whole" and b"last" not in agent.page.shown
    assert "last\r\n" in outputs(text)


def test_the_recording_is_sealed_once_nothing_runs(agent, monkeypatch):
    """What a program shows until it is killed is in it."""
    looks, seal = [], session.Session.seal
    ends = running.end_all

    def left():
        looks.append(ends())
        return looks[-1] or len(looks) < 4  # some of them take their time

    def seals(self, now):
        looks.append("sealed")
        seal(self, now)

    agent.open()
    monkeypatch.setattr(running, "end_all", left)
    monkeypatch.setattr(session.Session, "seal", seals)
    agent.type("close")
    agent.end()
    assert looks.index("sealed") == len(looks) - 1 >= 4
    assert agent.program._leave_at == float("inf")  # no TERM came


def test_what_is_typed_into_a_stall_never_runs_after_180_seconds(tmp_path, stalled):
    proof = tmp_path / "ran"
    stalled.type("typed", b"touch %s; exit\n" % str(proof).encode())
    stalled.later(180.5)
    stalled.type("stay")
    stalled.until(lambda: stalled.page.closed)
    stalled.send(stalled.page.ack())  # too late: only the close is acknowledged
    stalled.end()
    assert stalled.page.closed == stalled.store.ended == 5
    assert not proof.exists()
    assert len(stalled.page.shown) < WINDOW + 40_000


def test_the_time_of_a_message_is_read_after_the_message(agent, fake, monkeypatch):
    """A read that took long never makes a message look older than it is."""
    times, heard, receive = [], [], relayed.Relayed.receive
    clock = agent.program._clock  # which the session keeps from its start

    def told():
        times.append("clock")
        return clock()

    def hears(self):
        times.append("heard")
        return read(self)

    def receives(self, now, message):
        heard.append(times[-1])
        return receive(self, now, message)

    agent.program._clock = told
    agent.open()
    read = Link.heard
    monkeypatch.setattr(Link, "heard", hears)
    monkeypatch.setattr(relayed.Relayed, "receive", receives)
    agent.type("typed", b"exit\n")
    agent.end()
    assert heard and set(heard) == {"clock"}


def test_what_is_typed_is_never_late_because_we_were_slow(stalled, monkeypatch):
    """The time counts when it is written, not when the loop woke up."""
    receive, write, written = relayed.Relayed.receive, terminal.Terminal.write, []

    def writes(self, data):
        written.append(data)
        return write(self, data)

    monkeypatch.setattr(terminal.Terminal, "write", writes)

    def slow(self, now, message):
        receive(self, now, message)
        stalled.later(180.5)

    monkeypatch.setattr(relayed.Relayed, "receive", slow)
    stalled.type("typed", b"exit\n")
    stalled.until(lambda: stalled.page.closed)
    stalled.send(stalled.page.ack())
    stalled.end()
    assert stalled.page.closed == 5 and written == []


def test_what_a_program_left_and_ended_holds_no_number(agent):
    before = children()
    agent.open()
    agent.type("typed", b"for i in 1 2 3 4 5; do (true &) ; done; echo $((70 + 7))\n")
    agent.shows(b"\r\n77")
    wait_for(lambda: len(children() - before) == 1)  # the shell


@pytest.fixture
def dead():
    """A child that is there before the program begins, and ended."""
    child = subprocess.Popen(["true"])
    wait_for(lambda: not is_alive(child.pid))
    child.returncode = 0
    return child


def test_one_that_was_there_before_hides_nobody(dead, agent):
    """systemd starts the program alone: whoever is below it is its to take away."""
    before = children()
    agent.open()
    agent.type("typed", b"for i in 1 2 3 4 5; do (true &) ; done; echo $((70 + 7))\n")
    agent.shows(b"\r\n77")
    wait_for(lambda: dead.pid not in children() and len(children() - before) == 1)


@pytest.mark.parametrize("ends", ["during the session", "with it"])
def test_what_the_opening_started_and_that_ends_late(fake, agent, monkeypatch, ends):
    """A `systemctl` that the kernel held. It is ours to end and to take away, and it
    hides nobody that died after it."""
    late, before = [], children()

    def ask(limit):
        late.append(subprocess.Popen(["sleep", "60"]))
        late[0].returncode = 0  # nobody here waits for it
        return cleaner.NO_ANSWER

    monkeypatch.setattr(cleaner, "ask", ask)
    every = Places(fake.machine.run, fake.top, os.getuid())
    place = every.take(10, 1, "K" * 43)
    place.add(audit=AUDIT + 1)
    place.leave(clean=False)  # a killed session's: a cleaner is asked for
    agent.open()
    left = 2  # the shell, and it
    if ends == "during the session":
        os.kill(late[0].pid, signal.SIGKILL)
        left = 1
    agent.type("typed", b"for i in 1 2 3 4 5; do (true &) ; done; echo $((70 + 7))\n")
    agent.shows(b"\r\n77")
    wait_for(lambda: len(children() - before) == left)
    agent.type("typed", b"exit\n")
    agent.end()
    assert not os.path.exists(f"/proc/{late[0].pid}")
    assert not any("do not end" in line for line in agent.lines)
    assert every.left() == {1: {AUDIT + 1}}


def test_the_agent_starts_again(fake, agent):
    agent.open()
    agent.here.close()
    comes_back(fake, agent)
    agent.type("typed", b"echo $((30 + 3)); exit\n")
    agent.end()
    assert b"\r\n33" in agent.page.shown and agent.page.closed == 1
    assert agent.store.verdict()[0] == "whole"
    nothing_is_left(fake)


def comes_back(fake, agent):
    """The agent after a restart, which has neither of the two connections."""
    wait_for(lambda: any("the agent's connection ended" in x for x in agent.lines))
    agent.here = way_back(fake)
    agent.here.settimeout(20)
    agent.reader = local.Reader()
    agent.up.clear()


def test_a_request_and_the_end_of_the_connection_in_one_read(fake, agent, monkeypatch):
    """The session is there for the agent that comes back: the request is not sent
    again."""
    request, both, hears = agent.request(), threading.Event(), Link.heard
    monkeypatch.setattr(Link, "heard", lambda self: both.wait(20) and hears(self))
    agent.send(request)
    agent.here.close()
    both.set()
    comes_back(fake, agent)
    agent.type("resize", b"\0\x50\0\x18")
    agent.shows(b"$ ")
    agent.type("typed", b"exit\n")
    agent.end()
    assert agent.page.closed == 1 and agent.store.verdict()[0] == "whole"
    nothing_is_left(fake)


def test_the_newest_agent_counts(fake, agent):
    agent.open()
    old, agent.here = agent.here, way_back(fake)
    agent.here.settimeout(20)
    agent.up.clear()
    agent.type("typed", b"exit\n")
    agent.end()
    assert agent.page.closed == 1
    old.settimeout(20)
    try:
        while old.recv(65_536):
            pass
    except ConnectionResetError:
        pass  # it was closed, with something of ours unread
    old.close()


def test_only_the_agent_comes_back(fake, agent):
    agent.open()
    mine = fake.accounts["fivenines"]
    for changed in (mine + 1, None):
        fake.accounts.pop("fivenines")
        if changed:
            fake.accounts["fivenines"] = changed
        with way_back(fake) as other:
            other.settimeout(20)
            assert other.recv(1) == b""
        fake.accounts["fivenines"] = mine
    agent.type("typed", b"echo $((40 + 4))\n")
    agent.shows(b"\r\n44")


def test_an_agent_that_breaks_the_rules(agent):
    agent.open()
    agent.send(bytes([local.CONNECTED, local.MACHINE]))  # nobody asked for it
    agent.end()
    assert any("broke the rules between us: a connection" in x for x in agent.lines)


def test_a_second_start_of_a_session_that_is_open(fake, agent):
    agent.open()
    again = here(fake)
    again.send(b"\x80" + bytes.fromhex(reference.SESSION.replace("-", "")))
    again.end()
    again.thread.join(20)
    assert again.dials == []  # never: it would replace the one that is open
    assert again.hung_up == [(local.MACHINE, 1000, "already_open")]
    assert again.lines == [f"session {reference.SESSION}: this session is open already"]
    agent.type("typed", b"echo $((50 + 5))\n")
    agent.shows(b"\r\n55")


# --- the ends ---------------------------------------------------------------------------


def started(agent):
    """Two programs that try to stay: their numbers. A minute, when nobody ends them."""
    stays = b"i=60; while [ $i -gt 0 ]; do i=$((i-1)); sleep 1; done"
    agent.type(
        "typed",
        b"trap '' HUP TERM; (setsid sh -c 'trap \"\" HUP TERM; echo a=$$=; %s' &) ;"
        b" sh -c 'trap \"\" HUP; echo b=$$=; %s'\n" % (stays, stays),
    )
    pids = []
    for name in (b"a", b"b"):
        agent.shows(b"\n" + name + b"=")
        after = agent.page.shown.split(b"\n" + name + b"=", 1)
        agent.until(lambda: b"=" in agent.page.shown.split(b"\n" + name + b"=", 1)[1])
        after = agent.page.shown.split(b"\n" + name + b"=", 1)[1]
        pids.append(int(after.split(b"=")[0]))
    assert all(map(is_alive, pids))
    return pids


@pytest.mark.parametrize(
    "ends, reason",
    [
        (lambda agent: agent.type("close"), 2),
        (lambda agent: agent.program.wake.stop(), 11),
        (lambda agent: agent.lose(local.MACHINE, 4003, "ended"), 10),
        (lambda agent: agent.lose(local.RECORDING, 4004, "disk_full"), 9),
        (lambda agent: agent.send(b"\x10"), 12),
    ],
)
def test_nothing_is_left_of_it(fake, agent, ends, reason):
    pids = started(agent.open())
    ends(agent)
    agent.end()
    assert f"ended: {running.WORDS[reason]} " in " ".join(agent.lines)
    assert not any(map(is_alive, pids))
    nothing_is_left(fake)


def test_the_place_is_free_before_the_recording_left(fake, agent):
    agent.stores = False
    agent.open()
    agent.type("close")
    agent.until(lambda: agent.store.ended == 2)
    wait_for(lambda: Places(fake.machine.run, fake.top, os.getuid()).has_room(1))
    assert not agent.gone
    agent.send(agent.store.stored())
    agent.lose(local.RECORDING, 1000)
    agent.end()


def test_a_term_waits_ten_seconds_for_the_recording(fake, agent, monkeypatch):
    monkeypatch.setattr(relayed, "STOP_LIMIT", 1.0)
    agent.stores = False
    agent.open()
    agent.program.wake.stop()
    agent.end()
    assert agent.page.closed == 11
    assert agent.hung_up[-1] == (local.RECORDING, 1000, "stopping")
    # On a slow machine the last of them are still on their way when its time is over.
    said = re.search(
        r"the server has 0 of the recording's (\d+) bytes", agent.lines[-1]
    )
    assert said and int(said[1]) >= len(agent.store.file) > 0


def test_a_shell_that_cannot_be_started(fake, agent, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "openpty", full)
    agent.send(agent.request())
    agent.type("resize", b"\0\x50\0\x18")
    agent.end()
    assert agent.page.closed == 12
    assert any("no terminal could be opened: [Errno 28]" in x for x in agent.lines)
    nothing_is_left(fake)


def test_an_error_of_ours_leaves_nothing(fake, agent, monkeypatch):
    pids = started(agent.open())
    errors = []
    monkeypatch.setattr("threading.excepthook", lambda hook: errors.append(hook))

    def broken(*_):
        raise RuntimeError("ours")

    monkeypatch.setattr(relayed.Relayed, "tick", broken)
    agent.type("typed", b"x")
    agent.end()
    agent.thread.join(20)
    assert errors[0].exc_value.args == ("ours",)
    assert not any(map(is_alive, pids))
    nothing_is_left(fake)


# Each time one process that nobody waits for.
FLOOD = """
import os
while True:
    if os.fork() == 0:
        os.fork()
        os._exit(0)
    os.wait()
"""


def test_orphans_never_hold_the_loop(tmp_path, agent, monkeypatch):
    """More dead children than are taken away: the loop still looks at its limits."""
    monkeypatch.setattr(processes, "TAKE_MOST", 1)
    script = tmp_path / "flood.py"
    script.write_text(FLOOD)
    taken, take = [], running.take_away_others
    monkeypatch.setattr(
        running,
        "take_away_others",
        lambda *shell: taken.append(take(*shell)) or taken[-1],
    )
    agent.open()
    agent.type("typed", f"{sys.executable} {script}\n".encode())
    wait_for(lambda: sum(taken) > 20)
    agent.program.wake.stop()
    agent.end()
    assert agent.page.closed == 11 and agent.store.verdict()[0] == "whole"
    assert not any("do not end" in line for line in agent.lines)


@pytest.mark.parametrize("fails", ["the disk", "nothing"])
def test_a_place_that_cannot_be_emptied(fake, agent, monkeypatch, fails):
    """The recording leaves all the same, and the page has its end."""
    real = os.ftruncate

    def ftruncate(fd, size):
        if fails == "the disk" and "/places/" in os.readlink(f"/proc/self/fd/{fd}"):
            raise OSError(5, "Input/output error")
        return real(fd, size)

    agent.open()
    monkeypatch.setattr(places.os, "ftruncate", ftruncate)
    agent.type("typed", b"echo last words; exit\n")
    agent.end()
    assert agent.page.closed == 1 and agent.store.verdict()[0] == "whole"
    said = [line for line in agent.lines if "cannot be emptied" in line]
    assert len(said) == (fails == "the disk")
    assert has_room(fake) == (not said)


def test_the_dead_after_the_end(fake, agent):
    """A virtual machine goes on, and ends while the recording is on its way: whoever
    waits for its number must see it go."""
    agent.stores = False
    agent.open()
    agent.type("close")
    agent.until(lambda: agent.store.ended == 2)
    wait_for(lambda: Places(fake.machine.run, fake.top, os.getuid()).has_room(1))
    child = subprocess.Popen(["sleep", "60"])
    child.returncode = 0
    os.kill(child.pid, signal.SIGKILL)
    wait_for(lambda: not os.path.exists(f"/proc/{child.pid}"))
    assert not agent.gone


@pytest.mark.parametrize("broken", [False, True], ids=["a close", "an error of ours"])
def test_a_process_that_the_kernel_holds(fake, agent, monkeypatch, broken):
    """Its place is not another's yet, and says how to find it."""
    monkeypatch.setattr(running, "SEAL_LIMIT", 0.1)
    monkeypatch.setattr(running, "END_LIMIT", 0.3)
    monkeypatch.setattr(running, "end_all", lambda: 2)
    agent.open()
    shell = next(x for x in agent.lines if "is process" in x).rsplit(" ", 1)[1]
    held = os.pidfd_open(int(shell))  # its number can be another's after the end
    if broken:
        monkeypatch.setattr("threading.excepthook", lambda hook: None)
        monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
        agent.type("typed", b"x")
    else:
        agent.type("close")
    agent.end()
    agent.thread.join(20)
    assert any("2 of its processes do not end" in x for x in agent.lines)
    # It does not wait for them.
    assert broken or agent.store.verdict()[0] == "whole"
    with contextlib.suppress(ProcessLookupError):
        signal.pidfd_send_signal(held, signal.SIGKILL)
    with contextlib.suppress(ChildProcessError):
        os.waitid(os.P_PIDFD, held, os.WEXITED)
    os.close(held)
    every = Places(fake.machine.run, fake.top, os.getuid())
    assert every.left() == {1: {AUDIT}} and not every.has_room(1)


def test_a_process_that_can_never_be_read(fake, agent, monkeypatch):
    """The end has a limit, and the place says whom the next look must find."""
    monkeypatch.setattr(running, "UNSURE_LIMIT", 0.3)
    monkeypatch.setattr(running, "SEAL_LIMIT", 0.1)
    monkeypatch.setattr(running, "END_LIMIT", 1.5)
    pids, real = started(agent.open()), processes._fields

    def fails(pid):
        if pid == 1:
            raise OSError(24, "Too many open files")
        return real(pid)

    monkeypatch.setattr(processes, "_fields", fails)
    rounds, ends = [], processes.end_all
    monkeypatch.setattr(running, "end_all", lambda: rounds.append(ends()) or rounds[-1])
    agent.type("close")
    agent.end()
    assert not any(map(is_alive, pids)) and len(rounds) > 1 and all(rounds)
    assert any("1 of its processes do not end" in line for line in agent.lines)
    with open(fake.path("run/places/1")) as f:
        assert f"audit {AUDIT}" in f.read()


def test_nobody_stays_stopped_after_the_last_round(agent, monkeypatch):
    """Each round sees them and stops them, and then it sees nobody any more."""
    monkeypatch.setattr(running, "UNSURE_LIMIT", 0.3)
    monkeypatch.setattr(running, "SEAL_LIMIT", 0.1)
    monkeypatch.setattr(running, "END_LIMIT", 1.5)
    monkeypatch.setattr(processes, "_catch", lambda: None)
    pids, numbers, ends = started(agent.open()), processes._numbers, processes.end_all
    looks, rounds, stopped = [], [], []

    def list_once():
        looks.append(1)
        if len(looks) == 2:
            raise OSError(24, "Too many open files")
        return numbers()

    def ends_once():
        looks.clear()
        monkeypatch.setattr(processes, "_numbers", list_once)
        rounds.append(ends())
        monkeypatch.setattr(processes, "_numbers", numbers)
        return rounds[-1]

    signals = processes._signal_seen

    def spy(pid, number, seen):
        stopped.extend([pid] if number == signal.SIGSTOP else [])
        return signals(pid, number, seen)

    monkeypatch.setattr(processes, "_signal_seen", spy)

    def nobody():
        processes.take_away_others()
        return not children()

    monkeypatch.setattr(running, "end_all", ends_once)
    agent.type("close")
    agent.end()
    try:
        assert len(rounds) > 1 and all(rounds) and set(pids) <= set(stopped)
        assert any("of its processes do not end" in line for line in agent.lines)
        for pid in pids:
            wait_for(lambda pid=pid: processes._fields(pid)[0] != b"T")
    finally:
        for pid in pids:
            os.kill(pid, signal.SIGKILL)
        wait_for(nobody)  # what they started ends with their last `sleep`


# --- an end that does not break a package --------------------------------------------------------------


@pytest.fixture
def lock(fake):
    path = fake.machine.package_locks[0]
    open(path, "w").close()
    return path


def works(agent, lock, above=""):
    """The person started a package manager, which is at work."""
    agent.open()
    argv = f"{sys.executable} -c '{WORKS}' {lock} a lockf"
    script = lock + ".sh"
    with open(script, "w") as f:
        f.write(argv + "\n")
    agent.type("typed", f"{above}sh {script}\n".encode())
    agent.until(lambda: agent.page.shown.count(b"=") >= 2)
    return int(agent.page.shown.split(b"pid=")[1].split(b"=")[0])


def has_room(fake):
    return Places(fake.machine.run, fake.top, os.getuid()).has_room(1)


ENDS = {
    "the person closed": lambda agent: agent.type("close"),
    "our server, for the person": lambda agent: agent.lose(1, 4003, "ended"),
    "our server cannot say": lambda agent: agent.lose(1, 4003, "server_unreachable"),
    "the instance is deleted": lambda agent: agent.lose(1, 4003, "host_deleted"),
    "the plan ended": lambda agent: agent.lose(1, 4003, "plan"),
    "not stored": lambda agent: agent.lose(local.RECORDING, 4004, "disk_full"),
}


@pytest.mark.parametrize("ends", ENDS.values(), ids=ENDS)
def test_a_package_manager_finishes(fake, agent, lock, ends):
    open(lock + ".daemon", "w").close()
    pid = works(agent, lock)
    ends(agent)
    said = f"process {pid} holds {lock}: it may finish"
    wait_for(lambda: any(said in line for line in agent.lines))
    assert is_alive(pid) and not has_room(fake)
    open(lock + ".go", "w").close()
    agent.end()
    assert os.path.exists(lock + ".done")
    assert any(f"process {pid} is waited for no more" in x for x in agent.lines)
    if ends is not ENDS["not stored"]:
        verdict, text = agent.store.verdict()[:2]
        assert verdict == "whole" and "all is set up" in outputs(text)
    nothing_is_left(fake)


def test_the_agent_starts_again_while_a_package_manager_finishes(
    fake, agent, lock, monkeypatch
):
    """After the close: what it says goes into the recording all the same, and the page
    is told at the end."""
    pid = works(agent, lock)
    # A read ends anywhere, so in the middle of a word too.
    monkeypatch.setattr(terminal, "READ_MOST", 4093)
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    agent.here.close()
    comes_back(fake, agent)
    agent.until(lambda: agent.up == {local.MACHINE, local.RECORDING})
    assert is_alive(pid) and not has_room(fake)
    # More than the terminal and the last reads hold: it is read all the time.
    open(lock + ".more", "w").close()
    open(lock + ".go", "w").close()
    wait_for(lambda: os.path.exists(lock + ".done"))
    agent.end()
    verdict, text = agent.store.verdict()[:2]
    assert verdict == "whole" and "all is set up" in outputs(text)
    assert outputs(text).count("more" * 50_000) == 1 and agent.page.closed == 2
    nothing_is_left(fake)


def test_the_longest_session_is_far_from_too_many_signatures():
    longest = handshake.MAX_MINUTES * 60 + running.FINISH_LIMIT
    assert longest // session.SIGN_EVERY + 1 == 291 < reference.MAX_SIGNATURES


# As sudo with `use_pty`: a terminal of its own, somebody who looks after the program
# there, and what stops the program stops the one that carries its output.
CARRIES = """
import os, pty, signal, sys, tty
me = os.getpid()
pid, ours = pty.fork()
if not pid:
    program = os.fork()
    os.setpgid(program, program)
    if not program:
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        os.tcsetpgrp(0, os.getpid())
        signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        os.execvp(sys.argv[1], sys.argv[1:])
    while os.WIFSTOPPED(os.waitpid(program, os.WUNTRACED)[1]):
        os.kill(me, signal.SIGSTOP)
    os._exit(0)
tty.setraw(0)
keys = os.fork()
if not keys:
    signal.signal(signal.SIGTTIN, signal.SIG_IGN)  # it does not read from behind
    try:
        while data := os.read(0, 99):
            os.write(ours, data)
    finally:
        os._exit(0)
try:
    while data := os.read(ours, 9999):
        os.write(1, data)
except OSError:
    pass
os.kill(keys, signal.SIGKILL)
"""


def takes_more(pid):
    """Whether the terminal of a program takes what it writes: not after a Ctrl-S. The
    wait is for a program in the middle of a write, whose terminal still takes more."""
    its = os.open(f"/proc/{pid}/fd/1", os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        return bool(select.select([], [its], [], 0.5)[1])
    finally:
        os.close(its)


@pytest.mark.parametrize("over", ["the page", "an error"])
@pytest.mark.parametrize("key", [b"\x13", b"\x1a"], ids=["Ctrl-S", "Ctrl-Z"])
@pytest.mark.parametrize("above", ["", CARRIES], ids=["the terminal", "one in it"])
def test_a_frozen_one_goes_on(fake, agent, lock, monkeypatch, above, key, over):
    """That is when somebody closes the page."""
    if above:
        with open(lock + ".py", "w") as f:
            f.write(above)
        above = f"{sys.executable} {lock}.py "
    pid = works(agent, lock, above)
    open(lock + ".more", "w").close()
    mine, taken = os.minor(int(processes._fields(pid)[4])), []

    def takes(number):
        taken.append((number, processes._fields(pid)[0]))  # before it goes on
        terminal.leave_no_background(number)

    monkeypatch.setattr(running, "leave_no_background", takes)
    if above:  # and not the session's, which is there too
        first = int(processes._fields(pid)[3])
        sudo = int(processes._fields(first)[1])
        assert os.minor(int(processes._fields(sudo)[4])) != mine
    assert takes_more(pid)
    agent.type("typed", key)
    # The key is taken before the program is told to end, however long it was on its way.
    if key == b"\x1a":
        wait_for(lambda: processes._fields(pid)[0] == b"T")
    else:
        wait_for(lambda: not takes_more(pid))
    open(lock + ".go", "w").close()
    time.sleep(0.3)
    assert is_alive(pid) and not os.path.exists(lock + ".done")
    if over == "the page":
        agent.type("close")
    else:
        monkeypatch.setattr("threading.excepthook", lambda hook: None)
        monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
        agent.type("typed", b"x")
    agent.end()
    assert os.path.exists(lock + ".done")
    assert taken == ([(mine, b"T")] if key == b"\x1a" else [])
    nothing_is_left(fake)


@pytest.mark.parametrize("over", ["the page", "an error"])
def test_one_that_is_stopped_again_goes_on_again(fake, agent, lock, monkeypatch, over):
    """A sudo can hand a Ctrl-Z on once it is awake: the page is closed by then."""
    pid, woken = works(agent, lock), []

    def wakes(found):
        processes.wake(found)
        woken.append(found)
        if len(woken) < 4:
            os.kill(pid, signal.SIGSTOP)
        else:
            open(lock + ".go", "w").close()

    monkeypatch.setattr(running, "wake", wakes)
    monkeypatch.setattr(running, "FINISH_EVERY", 0.05)
    agent.type("typed", b"\x1a")
    wait_for(lambda: processes._fields(pid)[0] == b"T")
    if over == "the page":
        agent.type("close")
    else:
        monkeypatch.setattr("threading.excepthook", lambda hook: None)
        monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
        agent.type("typed", b"x")
    agent.end()
    assert os.path.exists(lock + ".done") and len(woken) == 4
    nothing_is_left(fake)


def test_only_the_new_one_and_one_that_is_stopped_go_on(monkeypatch):
    """Another one was woken when it was found: the person's next job is not its."""
    calls = []

    def is_called(name, answer=None):
        monkeypatch.setattr(running, name, lambda what: calls.append(what) or answer)

    is_called("whom_to_wake", {-6: {(6, 2)}})
    is_called("terminals_of", {4})
    is_called("leave_no_background")
    is_called("wake")
    one = running.Running.__new__(running.Running)
    one._terminal, one._shows, one._holds = object(), True, {(5, 1): "", (7, 3): ""}
    monkeypatch.setattr(running, "is_stopped", lambda one: one == (7, 3))
    one._let_go_on({(5, 1): "lock", (6, 2): "lock", (7, 3): "lock"})
    assert calls == [[6, 7], [(6, 2), (7, 3)], 4, {-6: {(6, 2)}}]
    del calls[:]
    one._let_go_on({(5, 1): "lock"})
    assert not calls


def test_the_last_reads_stop_when_the_recording_is_full(monkeypatch):
    """The shell ended, and what it showed is still in the terminal. Once the session
    has its reason, only the reads of its end may take any more of it out: they record
    it, or say that something was left out."""

    class Full:
        def __init__(self):
            self.reason, self.shown = None, []

        def output(self, now, data):
            assert self.reason is None, "read, and written nowhere"
            self.shown.append(data)
            if len(self.shown) == 2:
                self.reason = session.RECORDING_FULL

        def last_output(self, now, data, whole):
            assert self.reason is not None
            self.shown.append(data)

        def exited(self, now):
            self.exits = now

    class Ended:
        pid, over, left = 0, True, [b"a", b"b", b"c", b"d", b"e"]

        def read(self):
            return self.left.pop(0) if self.left else b""

    monkeypatch.setattr(running, "take_away_others", lambda pid: False)
    one = running.Running.__new__(running.Running)
    one._session, one._terminal = Full(), Ended()
    one._carry(1.0, one._terminal)
    assert one._session.shown == [b"a", b"b"] and one._session.exits == 1.0
    one._read_last(1.0, running.LAST_READS)
    assert b"".join(one._session.shown) == b"abcde"


@pytest.mark.parametrize("over", ["the page", "an error"])
def test_a_frozen_one_when_nobody_can_be_started(fake, agent, lock, monkeypatch, over):
    """The session's unit is full. The one that is waited for goes on and ends, the
    recording is sealed, and of one that is cut it is still said how to repair."""
    pid = works(agent, lock)
    agent.type("typed", b"\x1a")
    wait_for(lambda: processes._fields(pid)[0] == b"T")
    refused, fork = [], os.fork

    def full():
        refused.append(1)
        raise BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable")

    monkeypatch.setattr(os, "fork", full)
    if over == "the page":
        agent.type("close")
    else:
        monkeypatch.setattr("threading.excepthook", lambda hook: None)
        monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
        agent.type("typed", b"x")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    wait_for(lambda: refused and processes._fields(pid)[0] != b"T")
    assert is_alive(pid) and not os.path.exists(lock + ".done")
    open(lock + ".go", "w").close()
    agent.end()
    monkeypatch.setattr(os, "fork", fork)
    assert refused == [1] and os.path.exists(lock + ".done")
    if over == "the page":
        assert any("the recording's hash" in line for line in agent.lines)
    nothing_is_left(fake)


def test_the_terminal_is_told_until_it_takes_it(fake, agent, lock, monkeypatch):
    """It can be full of what the person typed."""
    monkeypatch.setattr(running, "FINISH_EVERY", 0.01)
    pid, told = works(agent, lock), []

    def writes(self, data):
        told.append(data)
        return len(told) > 2

    monkeypatch.setattr(terminal.Terminal, "write", writes)
    agent.type("close")
    wait_for(lambda: len(told) > 2)
    time.sleep(0.1)
    assert is_alive(pid) and told == [b"\x11"] * 3
    open(lock + ".go", "w").close()
    agent.end()
    nothing_is_left(fake)


AT_ONCE = {
    "off": turned_off,
    "the right is lost": lambda agent, _: agent.lose(1, 4003, "right_lost"),
    "a word we do not know": lambda agent, _: agent.lose(1, 4003, "something_new"),
    "of the other connection": lambda agent, _: agent.lose(2, 4003, "stopped"),
}


@pytest.mark.parametrize("ends", AT_ONCE.values(), ids=AT_ONCE)
def test_nothing_goes_on_without_trust(fake, agent, lock, ends):
    pid = works(agent, lock)
    ends(agent, fake)
    agent.end()
    assert not is_alive(pid) and not os.path.exists(lock + ".done")
    assert not any("may finish" in line for line in agent.lines)
    nothing_is_left(fake)


def test_what_is_not_recorded_is_still_read(fake, agent, lock, monkeypatch):
    """Or the package manager would wait for a reader, until it is killed."""
    works(agent, lock)
    monkeypatch.setattr(session, "LAST_MOST", 0)
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    open(lock + ".more", "w").close()
    open(lock + ".go", "w").close()
    agent.end()
    assert os.path.exists(lock + ".done")
    verdict, text = agent.store.verdict()[:2]
    assert verdict == "whole" and text.count(b"output_left_out") == 1
    nothing_is_left(fake)


@pytest.mark.parametrize("reads", [1, 3], ids=lambda n: f"what it held takes {n}")
def test_what_was_shown_before_the_close_is_recorded_whole(
    fake, agent, lock, monkeypatch, reads
):
    """The store is full, so nobody read the terminal when the person closed. What it
    held then is in the recording, also when that is more than one read (Linux 3.10).
    What comes after is left out, under its mark."""
    works(agent, lock)
    monkeypatch.setattr(Session, "_store_is_full", property(lambda self: True))
    open(lock + ".say", "w").close()
    wait_for(lambda: not os.path.exists(lock + ".say"))
    one = terminal.READ_MOST
    monkeypatch.setattr(terminal, "READ_MOST", one if reads == 1 else 8)
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    monkeypatch.setattr(terminal, "READ_MOST", one)
    open(lock + ".more", "w").close()
    open(lock + ".go", "w").close()
    agent.end()
    assert os.path.exists(lock + ".done")
    verdict, text = agent.store.verdict()[:2]
    text = re.sub(rb'"\]\n\[[0-9.]+,"o","', b"", text)  # of one read after another
    assert verdict == "whole" and text.count(b"said while it works") == 1
    assert text.count(b"output_left_out") == 1 and text.count(b"more") < 25_000
    assert text.index(b"said while it works") < text.index(b"output_left_out")
    nothing_is_left(fake)


@pytest.mark.parametrize("reads", [8, 12], ids=["a close", "the shell ends by itself"])
def test_the_most_that_waits_for_the_server(fake, agent, lock, monkeypatch, reads):
    """The server stores nothing, a program never stops writing, of the characters that
    take the most room, and a package manager is waited for: section 10 says how much
    is kept then, 3,650,000 bytes at most."""
    made, real, read = [], running.Session, terminal.Terminal.read
    monkeypatch.setattr(
        running, "Session", lambda *a: made.append(real(*a)) or made[-1]
    )
    works(agent, lock)
    agent.stores, full = False, bytes(terminal.READ_MOST)
    monkeypatch.setattr(terminal.Terminal, "read", lambda self: (read(self), full)[1])
    agent.type("stay")
    agent.until(lambda: made[0]._store_is_full)
    if reads == 8:
        agent.type("close")
    else:
        shell = next(line for line in agent.lines if "is process" in line)
        os.kill(int(shell.split()[-1]), signal.SIGKILL)
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    open(lock + ".go", "w").close()
    wait_for(lambda: made[0].recording_hash)
    stored, sealed = made[0].recording_sizes
    agent.stores = True
    agent.send(agent.store.stored())
    agent.end()
    before = storage.FULL + 200_000  # and one read more
    assert reads * 6 * terminal.READ_MOST < sealed - stored - storage.FULL
    assert sealed - stored < before + reads * 200_000 <= fakes.KEPT
    assert agent.store.verdict()[0] == "whole"
    nothing_is_left(fake)


def test_the_agent_lets_all_of_it_wait():
    """Two programs, two figures: what this one keeps, as the test before finds it, and
    what the agent lets wait for a relay that does not read. Whoever changes one looks
    at the other."""
    read = 200_000 * terminal.READ_MOST // 32_768  # of the test before, once sealed
    reads = 1 + 3 * running.LAST_READS
    assert storage.FULL + reads * read <= fakes.KEPT
    kept = storage.Storage()
    kept.add(0.0, bytes(fakes.KEPT))
    kept.finish(session.CLOSED_BY_PERSON)
    size = sum(map(len, kept.read(bytes([storage.STORED]) + bytes(8))))
    assert fakes.KEPT < size <= remote_shell_session.WAITING_MAX[local.RECORDING]


@pytest.mark.parametrize("broken", [False, True], ids=["a close", "an error of ours"])
def test_much_is_said_while_a_look_is_slow(fake, agent, lock, monkeypatch, broken):
    """It is read between two looks, as it comes. Or each piece waits for a look, and
    ten minutes are over before the end of the work."""
    monkeypatch.setattr(running, "FINISH_EVERY", 0.1)
    order, looks, reads = [], running.Running._holders, terminal.Terminal.read

    def look(self, now, sure=False):
        found = looks(self, now, sure)
        time.sleep(0.15 if sure else 0)
        order.append("look")
        return found

    def read(self):
        data = reads(self)
        order.append("read" if data else "nothing")
        return data

    works(agent, lock)
    monkeypatch.setattr(running.Running, "_holders", look)
    monkeypatch.setattr(terminal.Terminal, "read", read)
    if broken:
        monkeypatch.setattr("threading.excepthook", lambda hook: None)
        monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
        agent.type("typed", b"x")
    else:
        agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    order.clear()
    open(lock + ".more", "w").close()
    open(lock + ".go", "w").close()
    agent.end()
    agent.thread.join(20)
    assert os.path.exists(lock + ".done")
    between = " ".join(order).split("look")
    assert max(part.count("read") for part in between) > 3, order
    nothing_is_left(fake)


def test_much_is_said_while_it_is_not_known(fake, agent, lock, monkeypatch):
    """Whether a package manager is there cannot be read: one that is must not wait
    for a reader until the time is over."""
    monkeypatch.setattr(running, "FINISH_EVERY", 0.2)
    real, reads, order = running.holders, terminal.Terminal.read, []

    def looks(machine, sure, unplaced):
        order.append("look")
        done = os.path.exists(lock + ".done")
        return real(machine, sure, unplaced) if done else FAILED

    def read(self):
        data = reads(self)
        order.append("read" if data else "nothing")
        return data

    monkeypatch.setattr(running, "holders", looks)  # it is never seen
    pid = works(agent, lock)
    agent.type("close")
    wait_for(lambda: any("ended: " in line for line in agent.lines))
    order.clear()
    monkeypatch.setattr(terminal.Terminal, "read", read)
    open(lock + ".more", "w").close()
    open(lock + ".go", "w").close()
    # The agent says nothing meanwhile, which would wake the loop too.
    wait_for(lambda: os.path.exists(lock + ".done"))
    agent.end()
    assert not is_alive(pid)
    between = " ".join(order).split("look")
    assert max(part.count("read") for part in between) > 3, order
    nothing_is_left(fake)


@pytest.mark.parametrize("ends", ["the shell exits", "a close, then it is killed"])
def test_a_terminal_that_is_over_wakes_nobody(fake, agent, monkeypatch, ends):
    """The kernel says it at each question, and the loop would turn in circles."""
    monkeypatch.setattr(running, "UNSURE_LIMIT", 1.0)
    monkeypatch.setattr(running, "holders", lambda *_: FAILED)
    agent.open()
    agent.type("typed", b"echo pid=$$=\n")
    agent.shows(b"\npid=")
    agent.until(lambda: agent.page.shown.count(b"=") >= 4)
    shell = int(agent.page.shown.split(b"\npid=")[1].split(b"=")[0])
    began = time.monotonic()
    if ends == "the shell exits":
        agent.type("typed", b"exit\n")
    else:
        agent.type("close")
        wait_for(lambda: any("cannot be read" in line for line in agent.lines))
        os.kill(shell, signal.SIGKILL)
    waits, real = [], running.wait

    def wait(seconds, wants):
        waits.append(seconds)
        real(seconds, wants)

    monkeypatch.setattr(running, "wait", wait)
    agent.end()
    assert time.monotonic() - began > 0.5 and len(waits) < 60, len(waits)
    nothing_is_left(fake)


def in_the_place_of(name, fake):
    """The lock of this package manager, whose name is in the path of its lock."""
    path = os.path.join(fake.top, "var/lib", name, "lock")
    os.makedirs(os.path.dirname(path))
    open(path, "w").close()
    object.__setattr__(fake.machine, "package_locks", (path,))
    return path


def says_that_it_is_cut(agent, pid, lock, why):
    """One line for the one that did not finish, and what repairs it."""
    text = f"process {pid} had {lock} and still runs, and {why}: "
    text += packages.repair(lock)
    assert ("dpkg --configure" in text) == ("/dpkg/" in lock)
    said = [line for line in agent.lines if f"process {pid} " in line]
    assert len(said) == 2 and "may finish" in said[0], said
    assert said[1].endswith(text), said


@pytest.mark.parametrize("name", ["dpkg", "rpm"])
def test_off_ends_the_wait(fake, agent, name):
    lock = in_the_place_of(name, fake)
    pid = works(agent, lock)
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    turned_off(agent, fake)
    agent.end()
    assert not is_alive(pid) and not os.path.exists(lock + ".done")
    says_that_it_is_cut(agent, pid, lock, "nothing of this session may go on")
    nothing_is_left(fake)


def test_off_names_one_that_began_since_the_last_look(fake, agent, monkeypatch):
    """One more look, for the line alone. Nobody is waited for."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 1000.0)
    order, real = [], (running.holders, places.Place.no_wait)

    def holders(*args):
        order.append("look")
        return real[0](*args)

    def no_wait(place):
        order.append("no wait")
        real[1](place)

    lock = in_the_place_of("dpkg", fake)
    pid = works(agent, lock)
    monkeypatch.setattr(running, "holders", holders)
    monkeypatch.setattr(places.Place, "no_wait", no_wait)
    turned_off(agent, fake)
    agent.end()
    assert not is_alive(pid) and not os.path.exists(lock + ".done")
    said = [line for line in agent.lines if f"process {pid} " in line]
    text = f"process {pid} had {lock} and still runs, and nothing of this session may "
    assert len(said) == 1 and f"{text}go on: {packages.repair(lock)}" in said[0], said
    assert order == ["look", "no wait"]
    nothing_is_left(fake)


@pytest.mark.parametrize("ends", ["it finished", "its time is over"])
@pytest.mark.parametrize("broken", [False, True], ids=["a close", "an error of ours"])
def test_the_machine_stops(fake, agent, lock, monkeypatch, ends, broken):
    """It has as long as systemd gives a login, and then what is left ends. The page is
    told at once that nobody types any more."""
    assert running.STOP_FINISH == 90.0
    over = ends == "its time is over"
    monkeypatch.setattr(running, "STOP_FINISH", 1.5 if over else 90.0)
    monkeypatch.setattr(running, "why_stopped", lambda *_: running.MACHINE_STOPPING)
    pid = works(agent, lock)
    if broken:
        monkeypatch.setattr("threading.excepthook", lambda hook: None)
        monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
        agent.type("typed", b"x")
        wait_for(lambda: any("may finish" in line for line in agent.lines))
    began = time.monotonic()
    agent.program.wake.stop()
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    assert is_alive(pid)
    if not over:
        open(lock + ".go", "w").close()
    agent.end()
    agent.thread.join(20)
    assert not is_alive(pid) and os.path.exists(lock + ".done") != over
    if over:
        assert time.monotonic() - began >= 1.5
        says_that_it_is_cut(agent, pid, lock, "its time is over")
    nothing_is_left(fake)


def test_an_error_of_ours_while_it_finishes(fake, agent, lock, monkeypatch):
    """Its time does not begin again."""
    begins, real = [], places.Place.wait_begins
    monkeypatch.setattr(
        places.Place, "wait_begins", lambda here: begins.append(real(here))
    )
    pid, errors, breaks = works(agent, lock), [], []
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    monkeypatch.setattr("threading.excepthook", errors.append)
    monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
    monkeypatch.setattr(
        running.Running,
        "_end_after_an_error",
        lambda here, ends=running.Running._end_after_an_error: (
            breaks.append(1) or ends(here)
        ),
    )
    wait_for(lambda: breaks)
    assert is_alive(pid)
    open(lock + ".go", "w").close()
    agent.end()
    agent.thread.join(20)
    assert os.path.exists(lock + ".done") and len(begins) == 1
    assert errors[0].exc_type is ZeroDivisionError
    nothing_is_left(fake)


@pytest.mark.parametrize("name", ["dpkg", "rpm"])
def test_it_has_ten_minutes(fake, agent, name, monkeypatch):
    lock = in_the_place_of(name, fake)
    assert running.FINISH_LIMIT == 600.0
    monkeypatch.setattr(running, "FINISH_LIMIT", 0.7)
    pid = works(agent, lock)
    agent.type("close")
    agent.end()
    assert not is_alive(pid) and not os.path.exists(lock + ".done")
    says_that_it_is_cut(agent, pid, lock, "its time is over")
    nothing_is_left(fake)


def the_place(fake):
    with open(fake.path("run/places/1")) as f:
        return f.read()


@pytest.mark.parametrize(
    "how", ["it finished", "its time is over", "off", "an error of ours", "nobody"]
)
def test_it_is_written_before_anybody_is_told_to_end(
    fake, agent, lock, monkeypatch, how
):
    """Killed after that, its program is followed by a cleaner that waits for nobody."""
    said, real, looked = [], running.end_all, running.Running._holders

    def ends():
        said.append(the_place(fake))
        return real()

    def looks(self, now, sure=False):
        if sure:
            assert the_place(fake).startswith("wait yes\n") and not said
        return looked(self, now, sure)

    monkeypatch.setattr(running, "end_all", ends)
    monkeypatch.setattr(running.Running, "_holders", looks)
    if how == "nobody":
        agent.open()
    else:
        works(agent, lock)
    if how == "its time is over":
        monkeypatch.setattr(running, "FINISH_LIMIT", 0.7)
    if how == "an error of ours":
        monkeypatch.setattr("threading.excepthook", lambda hook: None)
        monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
        agent.type("typed", b"x")
    else:
        agent.type("close")
    if how != "nobody":
        wait_for(lambda: any("may finish" in line for line in agent.lines))
    if how == "off":
        turned_off(agent, fake)
    else:
        open(lock + ".go", "w").close()
    agent.end()
    agent.thread.join(20)
    assert said and said[0].startswith("wait not\n") and "\nwaits " in said[0]
    nothing_is_left(fake)


@pytest.mark.parametrize("broken", [False, True], ids=["a close", "an error of ours"])
def test_a_look_that_goes_past_the_ten_minutes(fake, agent, lock, monkeypatch, broken):
    """The next one is due at that moment, not some time after it."""
    monkeypatch.setattr(running, "FINISH_LIMIT", 0.3)
    monkeypatch.setattr(running, "FINISH_EVERY", 30.0)
    pid, looks, real = works(agent, lock), [], running.Running._holders

    def look(self, now, sure=False):
        looks.extend([1] if sure else [])
        time.sleep(0.4 if sure else 0)
        return real(self, now, sure)

    monkeypatch.setattr(running.Running, "_holders", look)
    began = time.monotonic()
    if broken:
        monkeypatch.setattr("threading.excepthook", lambda hook: None)
        monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
        agent.type("typed", b"x")
    else:
        agent.type("close")
    agent.end()
    agent.thread.join(20)
    assert time.monotonic() - began < 20 and len(looks) == 1
    assert any("may finish" in line for line in agent.lines) and not is_alive(pid)
    nothing_is_left(fake)


@pytest.mark.parametrize("told, over", [(False, False), (False, True), (True, False)])
def test_it_finishes_after_an_error_of_ours(fake, agent, lock, monkeypatch, told, over):
    open(lock + ".daemon", "w").close()
    pid = works(agent, lock)
    monkeypatch.setattr("threading.excepthook", lambda hook: None)

    def broken(*_):
        raise RuntimeError("ours")

    def ends(self):
        self.over = True
        return b""

    if over:  # nobody has the terminal any more: it is not looked at again
        monkeypatch.setattr(terminal.Terminal, "read", ends)
    monkeypatch.setattr(relayed.Relayed, "tick", broken)
    agent.type("typed", b"x")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    if told:
        turned_off(agent, fake)
    else:
        open(lock + ".go", "w").close()
    agent.end()
    agent.thread.join(20)
    assert os.path.exists(lock + ".done") is not told and not is_alive(pid)
    nothing_is_left(fake)


def test_it_has_work_to_do_after_the_lock(fake, agent, lock, monkeypatch):
    """As dnf, which writes in its history then."""
    monkeypatch.setattr(running, "FINISH_EVERY", 0.01)
    open(lock + ".after", "w").close()
    pid = works(agent, lock)
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    open(lock + ".go", "w").close()
    wait_for(lambda: running.holders(fake.machine, sure=True) == ({}, None))
    time.sleep(0.2)
    assert is_alive(pid) and not has_room(fake)
    os.unlink(lock + ".after")
    agent.end()
    assert os.path.exists(lock + ".done")
    nothing_is_left(fake)


@pytest.mark.parametrize("ago", [60.0, 0.0], ids=["just now", "long ago"])
def test_it_let_go_of_the_lock_before_the_end(fake, agent, lock, monkeypatch, ago):
    """Then its work may not be done. Long after, it is only one that once had it."""
    assert running.AFTER_LOCK == 60.0
    monkeypatch.setattr(running, "AFTER_LOCK", ago)
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.0)
    held, holds = [], Session.hold_idle

    def hold(self, now, is_held):
        held.append(is_held)
        holds(self, now, is_held)

    monkeypatch.setattr(Session, "hold_idle", hold)
    open(lock + ".after", "w").close()
    pid = works(agent, lock)
    wait_for(lambda: held[-1:] == [True])
    open(lock + ".go", "w").close()
    wait_for(lambda: held[-1:] == [False])
    agent.type("close")
    if ago:
        wait_for(lambda: any("may finish" in line for line in agent.lines))
        assert is_alive(pid) and not has_room(fake)
        os.unlink(lock + ".after")
    agent.end()
    assert os.path.exists(lock + ".done") is bool(ago) and not is_alive(pid)
    nothing_is_left(fake)


def test_two_at_work_when_the_end_comes(fake, agent, lock):
    """Each is waited for, and the log says when each is done."""
    other = lock + "-2"
    open(other, "w").close()
    object.__setattr__(fake.machine, "package_locks", (lock, other))
    one = f"{sys.executable} -c '{WORKS}'"
    with open(lock + ".sh", "w") as f:
        f.write(f"{one} {lock} a lockf &\n{one} {other} a lockf\n")
    agent.open()
    agent.type("typed", f"sh {lock}.sh\n".encode())
    agent.until(lambda: agent.page.shown.count(b"=") >= 4)

    def said(text):
        return sum(text in line for line in agent.lines)

    agent.type("close")
    wait_for(lambda: said("may finish") == 2)
    open(lock + ".go", "w").close()
    wait_for(lambda: said("is waited for no more") == 1)
    assert not os.path.exists(other + ".done") and not has_room(fake)
    open(other + ".go", "w").close()
    agent.end()
    assert os.path.exists(lock + ".done") and os.path.exists(other + ".done")
    assert said("is waited for no more") == 2 and said("may finish") == 2
    nothing_is_left(fake)


def test_another_had_the_lock_since(fake, agent, lock, monkeypatch):
    """The first still writes what it did, and the other one came and went."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.0)
    seen, looks = [], running.Running._holders

    def look(self, now, sure=False):
        found = looks(self, now, sure)
        seen.append({pid for pid, _ in found})
        return found

    monkeypatch.setattr(running.Running, "_holders", look)
    other = lock + "-2"
    open(other, "w").close()
    object.__setattr__(fake.machine, "package_locks", (lock, other))
    open(lock + ".after", "w").close()
    open(other + ".go", "w").close()  # it ends as soon as it had it
    one = f"{sys.executable} -c '{WORKS}'"
    with open(lock + ".sh", "w") as f:
        f.write(f"{one} {lock} a lockf &\nread line\n{one} {other} a lockf\n")
        f.write("exec sleep 60\n")
    agent.open()
    agent.type("typed", f"sh {lock}.sh\n".encode())
    agent.until(lambda: agent.page.shown.count(b"=") >= 2)
    pid = int(agent.page.shown.split(b"pid=")[1].split(b"=")[0])
    wait_for(lambda: seen[-1:] == [{pid}])
    open(lock + ".go", "w").close()
    wait_for(lambda: not seen[-1])
    agent.type("typed", b"\n")
    wait_for(lambda: os.path.exists(other + ".done"))
    assert seen[-1:] != [{pid}]
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    assert is_alive(pid) and not has_room(fake)
    os.unlink(lock + ".after")
    agent.end()
    assert os.path.exists(lock + ".done") and not is_alive(pid)
    nothing_is_left(fake)


def test_the_lock_is_looked_at_when_nothing_happens(agent, monkeypatch):
    """Or a quiet installation is found only when the idle limit has come."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.05)
    agent.open()
    looks = []
    monkeypatch.setattr(running.Running, "_holders", lambda *_: looks.append(1) or {})
    monkeypatch.setattr(relayed.Relayed, "next_time", lambda self: running.NEVER)
    wait_for(lambda: len(looks) > 5)


def test_what_is_typed_does_not_wait_for_each_look(fake, agent, monkeypatch):
    """A look that takes longer than the time between two: the next one counts from its
    end, and what is typed goes in meanwhile, not one piece for each look."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.2)
    agent.open()
    took, looks = fake.path("run/took"), []
    agent.type("typed", f"stty -echo; head -c 65536 > {took}\n".encode())
    wait_for(lambda: os.path.exists(took))

    def slow(*_):
        looks.append(1)
        time.sleep(0.25)
        return {}

    monkeypatch.setattr(running.Running, "_holders", slow)
    wait_for(lambda: looks)
    for _ in range(2):
        agent.type("typed", (b"x" * 63 + b"\n") * 512)
    wait_for(lambda: os.stat(took).st_size == 65536)
    assert len(looks) < 65536 // running.WRITE_MOST // 2, looks


def test_the_idle_clock_stands_still_meanwhile(agent, lock, monkeypatch):
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.0)
    held, holds = [], Session.hold_idle

    def hold(self, now, is_held):
        held.append(is_held)
        holds(self, now, is_held)

    monkeypatch.setattr(Session, "hold_idle", hold)
    works(agent, lock)
    agent.type("stay")
    wait_for(lambda: held[-1:] == [True])
    open(lock + ".go", "w").close()
    wait_for(lambda: held[-1:] == [False])
    assert held[0] is False


def test_the_idle_clock_while_no_look_is_whole(fake, agent, lock, monkeypatch):
    """The last one that was seen holds it for as long as it runs, and no longer: a
    page that somebody left open ends."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.0)
    monkeypatch.setattr(running, "AFTER_LOCK", 0.0)
    held, holds = [], Session.hold_idle

    def hold(self, now, is_held):
        held.append(is_held)
        holds(self, now, is_held)

    monkeypatch.setattr(Session, "hold_idle", hold)
    pid = works(agent, lock)
    fake.reads_locks_of_the_kernel(pid)
    wait_for(lambda: held[-1:] == [True])
    monkeypatch.setattr(running, "holders", lambda *_: FAILED)
    held.clear()
    wait_for(lambda: len(held) > 20)
    assert all(held) and is_alive(pid)
    open(lock + ".go", "w").close()
    wait_for(lambda: held[-1:] == [False])
    assert not is_alive(pid)


def test_a_table_that_cannot_be_read_for_a_moment(fake, agent, lock, monkeypatch):
    """One has ended, and whether another goes on is not known: it may."""
    works(agent, lock)
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    real, looks = running.holders, []

    def fails(machine, sure, unplaced):
        looks.append(sure)
        return FAILED if len(looks) == 1 else real(machine, sure, unplaced)

    monkeypatch.setattr(running, "holders", fails)
    open(lock + ".go", "w").close()
    agent.end()
    assert looks == [True, True]
    assert os.path.exists(lock + ".done")
    nothing_is_left(fake)


def test_a_table_that_cannot_be_read_when_the_end_comes(fake, agent, lock, monkeypatch):
    """Whether somebody is at work is not known, so nothing is ended yet."""
    pid = works(agent, lock)
    real, fails = running.holders, [1, 1]

    def holds(machine, sure, unplaced):
        if sure and fails and fails.pop():
            return FAILED
        # A busy machine can miss one of the real tables, and that is said as well.
        return packages.Look(real(machine, sure, unplaced).held, None)

    monkeypatch.setattr(running, "holders", holds)
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    assert is_alive(pid) and not fails
    open(lock + ".go", "w").close()
    agent.end()
    assert sum("lock cannot be read" in line for line in agent.lines) == 1
    assert os.path.exists(lock + ".done")
    nothing_is_left(fake)


def test_one_that_ended_is_not_waited_for(fake, agent, lock, monkeypatch):
    """Nor for ten minutes when nothing can be read any more after it."""
    monkeypatch.setattr(running, "UNSURE_LIMIT", 0.7)
    pid, late = works(agent, lock), []
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))

    def fails(machine, sure, unplaced):
        late.append(is_alive(pid))
        return FAILED

    monkeypatch.setattr(running, "holders", fails)
    open(lock + ".go", "w").close()
    agent.end()
    assert late[-1] is False
    assert any(f"process {pid} is waited for no more" in x for x in agent.lines)
    nothing_is_left(fake)


def test_one_that_ends_beside_one_that_cannot_be_read(fake, agent, monkeypatch):
    """To have found somebody says nothing of the others."""
    monkeypatch.setattr(running, "UNSURE_LIMIT", 0.7)
    agent.open()
    ends = packages.Look({(2**22 + 1, 1): "a lock"}, FAILED.missed)
    looks = []

    def fails(machine, sure, unplaced):
        looks.append(program.now())
        return FAILED if len(looks) > 1 else ends

    monkeypatch.setattr(running, "holders", fails)
    agent.type("close")
    agent.end()
    assert looks[-1] - looks[1] >= 0.7
    nothing_is_left(fake)


def test_whether_one_may_still_run(monkeypatch):
    began = processes.started_at(os.getpid())
    assert packages.may_run((os.getpid(), began))
    assert not packages.may_run((os.getpid(), began + 1))

    def fails(pid):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(packages, "started_at", fails)
    assert packages.may_run((os.getpid(), began))


@pytest.mark.parametrize("ends", ["a TERM", "a close"])
def test_a_table_that_does_not_end(fake, agent, monkeypatch, ends):
    """The session goes on, and it ends."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.0)
    monkeypatch.setattr(running, "UNSURE_LIMIT", 0.7)
    endless(monkeypatch, packages)
    pids = started(agent.open())  # what is typed runs, and shows
    began = time.monotonic()
    if ends == "a TERM":
        agent.program.wake.stop()
    else:
        agent.type("close")
    agent.end()
    assert agent.page.closed == (11 if ends == "a TERM" else 2)
    assert time.monotonic() - began < 15
    assert not any(map(is_alive, pids))
    nothing_is_left(fake)


def test_a_table_that_cannot_be_read(fake, agent, lock, monkeypatch):
    assert running.UNSURE_LIMIT == 10.0
    monkeypatch.setattr(running, "UNSURE_LIMIT", 0.7)
    object.__setattr__(fake.machine, "locks", fake.path("etc/absent"))
    pids = started(agent.open())
    agent.type("close")
    agent.end()
    assert any("the package manager's lock cannot be read" in x for x in agent.lines)
    assert not any(map(is_alive, pids))
    nothing_is_left(fake)


def test_the_place_says_the_number_of_the_audit(fake, agent, monkeypatch):
    """Before the person can run anything: a kill can come right after."""
    noted = []
    real = session.Session.terminal_started

    def started(*arguments):
        with open(fake.path("run/places/1")) as f:
            noted.extend(f.read().split("\n")[-2:])
        real(*arguments)

    monkeypatch.setattr(session.Session, "terminal_started", started)
    agent.open()
    assert noted == [f"audit {AUDIT}", ""]


def test_a_term_while_the_shell_gets_ready(fake, agent, monkeypatch, tmp_path):
    """The new process is there and waits for our word: it never gets it."""
    ran = tmp_path / "ran"

    def looks(pid):
        if pid != "self":
            agent.program.wake.stop()
        return audited(pid)

    monkeypatch.setattr(running, "audit_session", looks)
    # In the new process, right after the word.
    monkeypatch.setattr(terminal, "_become", lambda *_: ran.touch())
    agent.send(agent.request())
    agent.type("resize", b"\0\x50\0\x18")
    agent.end()
    assert not ran.exists() and agent.page.closed == 11
    assert not any("the shell of" in line for line in agent.lines)
    assert "ended: machine_stopping" in agent.lines[-2]
    assert "nothing was recorded" in agent.lines[-1]
    assert agent.store.file == b"" and agent.store.ended == 11
    nothing_is_left(fake)


@pytest.mark.parametrize("number", [None, 7], ids=["no audit", "ours"])
def test_no_session_that_could_not_be_found_again(
    fake, agent, monkeypatch, tmp_path, number
):
    """After a kill, what it started is known by its number in the audit alone."""
    ran = tmp_path / "ran"
    monkeypatch.setattr(
        running, "audit_session", lambda pid: 7 if pid == "self" else number
    )
    monkeypatch.setattr(terminal, "_become", lambda *_: ran.touch())
    agent.send(agent.request())
    agent.type("resize", b"\0\x50\0\x18")
    agent.end()
    assert not ran.exists() and agent.page.closed == session.ERROR
    assert any(running.NO_NUMBER in line for line in agent.lines)
    assert not any("the shell of" in line for line in agent.lines)
    nothing_is_left(fake)


def when_a_key_is_there(monkeypatch, then):
    """`then`, once, in the look for the locks that comes after the key: one that
    came right after a look would be typed, and rightly so. So that look has begun
    when we are back, and it waits for the key."""
    done, looks = [], threading.Event()

    def slow(self, now, sure=False):
        if not sure and not done:
            looks.set()
            while not self._session.to_terminal:
                self._listen()
            done.append(then(self))
        return {}

    monkeypatch.setattr(running.Running, "_holders", slow)
    assert looks.wait(20)
    return done


def test_a_term_while_we_looked(fake, agent, monkeypatch):
    """What waits to be typed then is never typed."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.0)
    agent.open()
    when_a_key_is_there(monkeypatch, lambda self: self._wake.stop())
    late = fake.path("run/late")
    agent.type("typed", f"touch {late}\n".encode())
    agent.end()
    assert agent.page.closed == 11 and not os.path.exists(late)
    assert (
        agent.store.verdict()[0] == "whole" and b"touch" not in agent.store.verdict()[1]
    )


def test_a_term_right_before_it_is_typed(fake, agent, monkeypatch):
    """After the loop looked for one: the last thing that is asked."""
    agent.open()
    waits, hear = [], Session.page_message

    def hears(self, now, message):
        hear(self, now, message)
        waits.extend([1] if self.to_terminal else [])

    def resize(self, size):  # the last step before
        if waits:
            agent.program.wake.stop()

    monkeypatch.setattr(Session, "page_message", hears)
    monkeypatch.setattr(terminal.Terminal, "resize", resize)
    late = fake.path("run/late")
    agent.type("typed", f"touch {late}\n".encode())
    agent.end()
    assert agent.page.closed == 11 and not os.path.exists(late)


def test_a_close_while_we_looked(fake, agent, monkeypatch):
    """The person closed the page before the look was over: that is heard first."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.0)
    agent.open()
    closes = when_a_key_is_there(monkeypatch, lambda self: agent.type("close"))
    late = fake.path("run/late")
    agent.type("typed", f"touch {late}\n".encode())
    agent.end()
    assert agent.page.closed == 2 and closes and not os.path.exists(late)


def test_a_close_behind_much_typing_while_we_looked(fake, agent, monkeypatch):
    """More than one read of the agent's connection takes. It is still heard first."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.0)
    agent.here.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 200_000)  # all at once
    agent.open()

    def types_and_closes(self):
        for size in 32_512, 32_512, 400:
            agent.type("typed", b"#" * size)
        agent.type("close")

    closes = when_a_key_is_there(monkeypatch, types_and_closes)
    late = fake.path("run/late")
    agent.type("typed", f"touch {late}\n".encode())
    agent.end()
    assert agent.page.closed == 2 and closes and not os.path.exists(late)


def test_an_account_that_was_closed_since(fake, agent, monkeypatch, tmp_path):
    """After the request was accepted, and before its shell runs."""
    ran = tmp_path / "ran"
    monkeypatch.setattr(terminal, "_become", lambda *_: ran.touch())
    agent.send(agent.request())
    wait_for(lambda: any("accepted" in line for line in agent.lines))
    fake.write("etc/shadow", "shell-seb:!:1:0:99999:7::1:\n")
    agent.type("resize", b"\0\x50\0\x18")
    agent.end()
    assert not ran.exists() and agent.page.closed == session.ERROR
    assert any("has expired" in line for line in agent.lines)
    nothing_is_left(fake)


@pytest.mark.parametrize(
    "number, group, groups, runs",
    [
        (1502, 1500, [1500, 27, 100], False),
        (1500, 27, [1500, 27, 100], False),
        (1500, 1500, [1500, 100], False),
        (1500, 1500, [1500, 27, 100, 999], False),
        (1500, 1500, [100, 1500, 27, 27], True),
    ],
    ids=["its number", "its main group", "one less", "one more", "another order"],
)
def test_an_account_whose_numbers_changed_since(
    fake, agent, monkeypatch, tmp_path, number, group, groups, runs
):
    """After its process was made ready with them, and before its shell runs."""
    ran, now = tmp_path / "ran", [1500, 1500, [1500, 27, 100]]
    real, others = running.why_not, fake.machine.user

    def user(name):
        row = others(name)
        return type(row)((*row[:2], *now[:2], *row[4:])) if name == ACCOUNT else row

    def meanwhile(*arguments):
        why = real(*arguments)
        now[:] = number, group, groups
        return why

    object.__setattr__(fake.machine, "user", user)
    monkeypatch.setattr(os, "getgrouplist", lambda *_: list(now[2]))
    monkeypatch.setattr(running, "why_not", meanwhile)
    monkeypatch.setattr(terminal, "_become", lambda *_: ran.touch())
    agent.send(agent.request())
    agent.type("resize", b"\0\x50\0\x18")
    agent.until(lambda: agent.page.closed or agent.is_asked())
    if not agent.page.closed:
        agent.type("close")
    agent.end()
    refused = f"no terminal could be opened: {ACCOUNT} has other numbers or groups now"
    assert any(refused in line for line in agent.lines) is not runs
    assert ran.exists() is runs
    assert agent.page.closed == (session.CLOSED_BY_PERSON if runs else session.ERROR)
    nothing_is_left(fake)


def test_a_file_of_root_that_cannot_be_used_since(fake, agent, monkeypatch):
    agent.send(agent.request())
    wait_for(lambda: any("accepted" in line for line in agent.lines))
    os.chmod(fake.path("etc/shell/accounts"), 0o644)
    agent.type("resize", b"\0\x50\0\x18")
    agent.end()
    assert agent.page.closed == session.ERROR
    assert any("can be read by others" in line for line in agent.lines)
    nothing_is_left(fake)


def test_a_start_that_takes_long(fake, agent, monkeypatch):
    """The recording begins when the shell does, and the limits count that time."""
    real, late = running.why_not, []

    def slow(*arguments):
        time.sleep(0.3)
        late.append(program.now())
        return real(*arguments)

    began = []
    started = session.Session.terminal_started
    monkeypatch.setattr(running, "why_not", slow)
    monkeypatch.setattr(
        session.Session,
        "terminal_started",
        lambda self, now, at: began.append(now) or started(self, now, at),
    )
    agent.open()
    assert began[0] >= late[0]


def test_a_start_that_takes_too_long(fake, agent, monkeypatch, tmp_path):
    """A limit passed while the account was looked up: its shell runs nothing."""
    ran, real, moved = tmp_path / "ran", running.why_not, [0.0]
    monkeypatch.setattr(terminal, "_become", lambda *_: ran.touch())
    clock = agent.program._clock
    agent.program._clock = lambda: clock() + moved[0]

    def slow(*arguments):
        moved[0] = session.START_LIMIT + 1
        return real(*arguments)

    monkeypatch.setattr(running, "why_not", slow)
    agent.send(agent.request())
    agent.type("resize", b"\0\x50\0\x18")
    agent.end()
    assert not ran.exists() and agent.page.closed == session.SILENT_PAGE
    assert any("ended before the shell ran" in line for line in agent.lines)
    assert any("nothing was recorded" in line for line in agent.lines)
    nothing_is_left(fake)


def test_a_shell_that_ends_before_its_word(fake, agent, monkeypatch):
    """Its recording begins when it started all the same, not with the session."""
    monkeypatch.setattr(terminal, "_run_shell", lambda *_: os._exit(127))
    clock, moved, began = agent.program._clock, [0.0], []
    real, run = session.Session.terminal_started, running.Running.run
    agent.program._clock = lambda: clock() + moved[0]

    def spy(one, now, wall):
        began.append(now)
        return real(one, now, wall)

    def later(*arguments):  # the session is there, and the page takes its time
        moved[0] = 5.0
        return run(*arguments)

    monkeypatch.setattr(session.Session, "terminal_started", spy)
    monkeypatch.setattr(running.Running, "run", later)
    first = agent.program._clock()
    agent.send(agent.request())
    agent.type("resize", b"\0\x50\0\x18")
    agent.end()
    assert len(began) == 1 and began[0] >= first + 5
    nothing_is_left(fake)


@pytest.mark.parametrize("ends", [True, False], ids=["ends at once", "goes on"])
def test_a_resize_while_the_shell_gets_ready(fake, agent, monkeypatch, ends):
    """The terminal has the size that its recording begins with, for a shell that
    asks once and ends too. One that comes after the word is in the recording."""

    def looks(pid):
        if pid != "self":
            agent.type("resize", b"\0\x64\0\x1e")
        return audited(pid)

    code = "stty size"
    if not ends:
        code += '; while [ "$(stty size)" != "24 80" ]; do sleep 0.01; done'

    def asks(*_):
        os.execv("/bin/sh", ["sh", "-c", code])

    monkeypatch.setattr(running, "audit_session", looks)
    monkeypatch.setattr(terminal, "_become", asks)
    agent.send(agent.request())
    agent.type("resize", b"\0\x50\0\x18")
    agent.shows(b"\r\n30 100\r\n")
    if not ends:
        agent.type("resize", b"\0\x50\0\x18")
    agent.end()
    verdict, text = agent.store.verdict()[:2]
    first, _, rest = text.partition(b"\n")
    assert verdict == "whole" and b"100" in first and b"30" in first, first
    assert (b'"r"' in rest and b"80x24" in rest) is not ends, rest
    nothing_is_left(fake)


# What the program does from the request to the word, in this order.
STEPS = [
    (running, "start_shell"),
    (terminal, "environment"),
    (terminal, "_set_size"),
    (terminal, "_give"),
    (running, "why_not"),
    (running, "audit_session"),
    (places.Place, "add"),
    (relayed.Relayed, "tick"),
    # From here on it runs, and what it shows is recorded.
    (session.Session, "terminal_started"),
    (session.Session, "output"),
]


@pytest.mark.parametrize("event", ["a TERM", "a limit", "a word of the server"])
@pytest.mark.parametrize("step", range(len(STEPS)), ids=[name for _, name in STEPS])
def test_an_end_before_each_step(fake, agent, monkeypatch, tmp_path, step, event):
    ran, order, moved = tmp_path / "ran", [], [0.0]
    monkeypatch.setattr(terminal, "_become", lambda *_: ran.touch())
    clock = agent.program._clock
    agent.program._clock = lambda: clock() + moved[0]

    def before(number, real):
        def does(*arguments, **more):
            if number not in order and len(order) == number:  # the first time, there
                order.append(number)
                if number == step and event == "a TERM":
                    agent.program.wake.stop()
                elif number == step and event == "a limit":
                    moved[0] = session.START_LIMIT + 1
                elif number == step:
                    agent.lose(local.MACHINE, 4003, "right_lost")
            return real(*arguments, **more)

        return does

    for number, (where, name) in enumerate(STEPS):
        monkeypatch.setattr(where, name, before(number, getattr(where, name)))
    agent.send(agent.request())
    agent.type("resize", b"\0\x50\0\x18")
    # The agent is heard and the clock is read right before `tick`, and a TERM is
    # asked for right after it. The page of the last one is not told.
    late = step > (7 if event == "a TERM" else 6)
    why = {"a TERM": 11, "a limit": session.SILENT_PAGE}.get(event)
    if late and event == "a limit":  # that one is for a start, and it has started
        agent.shows(b"$ " if os.getuid() else b"# ")
        agent.type("close")
        why = session.CLOSED_BY_PERSON
    agent.end()
    assert order[: step + 1] == list(range(step + 1))
    assert agent.page.closed == why
    said = "the recording's hash" if late else "nothing was recorded"
    assert ran.exists() is late and any(said in line for line in agent.lines)
    nothing_is_left(fake)


def test_what_grew_old_while_we_looked_is_not_typed(fake, agent, monkeypatch):
    """The look takes time on a busy machine, and the limits count that time."""
    monkeypatch.setattr(running, "LOCKS_EVERY", 0.0)
    agent.open()

    def later(self):
        self._clock = lambda: program.now() + 200.0

    when_a_key_is_there(monkeypatch, later)
    late = fake.path("run/late")
    agent.type("typed", f"touch {late}\n".encode())
    agent.end()
    assert not os.path.exists(late)


# --- what a program has to clean ------------------------------------------------------------------------

# It says each hang-up, and leaves `done` when it had the time. To one that was stopped
# bash sends a TERM as well, before it goes on. The one in front is hung up twice, and `sh`
# would clean twice.
CLEANS = """trap '' TERM
trap 'trap "" HUP; echo heard >>$1.heard; sleep '$2'; echo >$1.done; exit' HUP
echo >$1.on
while :; do sleep 0.02; done
"""


class Cleaning:
    def __init__(self, agent, top):
        self.agent, self.top = agent, top
        (top / "cleans.sh").write_text(CLEANS)
        self.began = 0.0

    def command(self, name, takes=0.3):
        return f"sh {self.top}/cleans.sh {self.top}/{name} {takes}"

    def types(self, line, *names):
        self.agent.type("typed", line.encode())
        wait_for(lambda: all((self.top / f"{name}.on").exists() for name in names))

    def bash(self):
        """What people have: it hangs up its jobs."""
        self.agent.open()
        self.agent.type("typed", b"exec bash --norc --noprofile\n")

    def heard(self, name):
        path = self.top / f"{name}.heard"
        return path.read_text().count("heard") if path.exists() else 0

    def is_done(self, name):
        return (self.top / f"{name}.done").exists()

    def ends(self, how):
        self.began = program.now()
        how(self.agent)

    def lasted(self):
        """Until the program left."""
        self.agent.end()
        self.agent.thread.join(20)
        assert not self.agent.thread.is_alive()
        return program.now() - self.began


@pytest.fixture
def cleaning(agent, tmp_path, monkeypatch):
    monkeypatch.setattr(running, "HANG_UP_LIMIT", 10.0)
    return Cleaning(agent, tmp_path)


def stops_the_machine(monkeypatch):
    monkeypatch.setattr(running, "why_stopped", lambda *_: running.MACHINE_STOPPING)
    return lambda agent: agent.program.wake.stop()


def test_how_long_a_program_has():
    assert (HANG_UP_LIMIT, running.OTHERS_AFTER) == (5.0, 2.0)


@pytest.mark.parametrize("ends", [*ENDS.values(), None], ids=[*ENDS, "the machine"])
def test_a_program_has_time_to_clean(fake, cleaning, monkeypatch, ends):
    """As under ssh: the one in front, one in the background, and one that was stopped.
    It is over as soon as nothing is left."""
    cleaning.bash()
    cleaning.types(cleaning.command("back") + " &\n", "back")
    cleaning.types(cleaning.command("stopped") + "\n", "stopped")
    cleaning.types("\x1a", "stopped")
    cleaning.types(cleaning.command("front") + "\n", "front")
    cleaning.ends(ends or stops_the_machine(monkeypatch))
    assert cleaning.lasted() < 8
    assert all(map(cleaning.is_done, ("back", "stopped", "front")))
    nothing_is_left(fake)


def test_a_program_that_the_shell_left(fake, cleaning):
    """After an `exit` the kernel tells nobody. We do."""
    cleaning.bash()
    line = f"{cleaning.command('back')} & {cleaning.command('away')} & disown\n"
    cleaning.types(line, "back", "away")
    cleaning.ends(lambda agent: agent.type("typed", b"exit\n"))
    assert cleaning.lasted() < 8
    assert cleaning.is_done("back") and cleaning.is_done("away")
    assert cleaning.heard("back") == cleaning.heard("away") == 1
    nothing_is_left(fake)


# As sudo does for a command that has a terminal of its own.
HANDS_ON = """setsid $1 &
trap "kill -HUP $!" HUP
while kill -0 $! 2>/dev/null; do wait $!; done
"""


@pytest.mark.parametrize("ends", ["close", "exit"])
def test_a_program_that_hands_the_hang_up_on(fake, cleaning, tmp_path, ends):
    """The command below it has a session of its own."""
    (tmp_path / "hands_on.sh").write_text(HANDS_ON)
    cleaning.bash()
    line = f"sh {tmp_path}/hands_on.sh '{cleaning.command('below')}'"
    cleaning.types(f"{line}{' &' if ends == 'exit' else ''}\n", "below")
    said = ("close",) if ends == "close" else ("typed", b"exit\n")
    cleaning.ends(lambda agent: agent.type(*said))
    assert cleaning.lasted() < 8 and cleaning.is_done("below")
    nothing_is_left(fake)


def tells(monkeypatch):
    """When we tell those that are left."""
    told, real = [], running.hang_up
    monkeypatch.setattr(
        running, "hang_up", lambda: told.append(program.now()) or real()
    )
    return told


@pytest.mark.parametrize("ends", ["close", "exit"])
def test_one_with_a_session_of_its_own(fake, cleaning, monkeypatch, ends):
    """No terminal tells it. We do, once, and it has time after that. At once when the
    shell had ended."""
    told = tells(monkeypatch)
    cleaning.agent.open()
    cleaning.types(f"(setsid {cleaning.command('daemon')} &)\n", "daemon")
    said = ("close",) if ends == "close" else ("typed", b"exit\n")
    cleaning.ends(lambda agent: agent.type(*said))
    lasted = cleaning.lasted()
    assert cleaning.is_done("daemon") and cleaning.heard("daemon") == len(told) == 1
    after = told[0] - cleaning.began
    assert (after < running.OTHERS_AFTER) == (ends == "exit")
    assert after + 0.3 <= lasted < 8
    nothing_is_left(fake)


def test_one_in_front_that_still_cleans(fake, cleaning, monkeypatch):
    """The shell and the kernel told it. Nobody disturbs it."""
    told = tells(monkeypatch)
    cleaning.bash()
    cleaning.types(cleaning.command("front", 1.0) + "\n", "front")
    cleaning.ends(lambda agent: agent.type("close"))
    assert 1.0 <= cleaning.lasted() < 8
    assert cleaning.is_done("front") and told == []
    nothing_is_left(fake)


def test_one_that_does_not_listen(fake, cleaning, monkeypatch):
    """It has the same time, and is ended after it. The place is taken until then."""
    monkeypatch.setattr(running, "HANG_UP_LIMIT", 1.0)
    cleaning.agent.open()
    cleaning.types(f"trap '' HUP; {cleaning.command('deaf', 30)} &\n", "deaf")
    cleaning.ends(lambda agent: agent.type("typed", b"exit\n"))
    wait_for(lambda: any("ended: exit" in line for line in cleaning.agent.lines))
    assert not has_room(fake)
    assert 1.0 <= cleaning.lasted() < 6
    assert cleaning.heard("deaf") == 0 and not cleaning.is_done("deaf")
    nothing_is_left(fake)


@pytest.mark.parametrize("how", [b"close", b"exit"])
def test_a_shell_that_left_nothing(cleaning, monkeypatch, how):
    looks, real = [], running.is_left
    monkeypatch.setattr(running, "is_left", lambda: looks.append(real()) or looks[-1])
    told = tells(monkeypatch)
    cleaning.agent.open()
    typed = how == b"exit"
    said = ("typed", b"exit\n") if typed else ("close",)
    cleaning.ends(lambda agent: agent.type(*said))
    assert cleaning.lasted() < 5
    assert not looks[-1] and not told
    assert not typed or looks == [False]


def test_the_time_to_clean_does_not_begin_again(fake, cleaning, monkeypatch):
    """One that no look found, and that `end_all` finds."""
    looks = [False]
    monkeypatch.setattr(running, "is_left", lambda: looks.pop() if looks else True)
    cleaning.bash()
    cleaning.types(cleaning.command("front", 30) + "\n", "front")
    cleaning.ends(lambda agent: agent.type("close"))
    assert cleaning.lasted() < 5 and not looks
    nothing_is_left(fake)


def test_the_machine_stops_once_all_is_ended(fake, cleaning, monkeypatch):
    """Nobody needs time any more, and the recording has its 10 seconds."""
    monkeypatch.setattr(relayed, "STOP_LIMIT", 0.2)
    agent = cleaning.agent
    agent.stores = False
    agent.open()
    agent.type("close")
    wait_for(lambda: any("recording's hash" in line for line in agent.lines))
    wait_for(lambda: has_room(fake))
    cleaning.ends(stops_the_machine(monkeypatch))
    assert cleaning.lasted() < 5


@pytest.mark.parametrize("ends", ["off", "remove", "an admin"])
@pytest.mark.parametrize("first", [False, True], ids=["at once", "in the middle"])
def test_an_end_that_leaves_no_time(fake, cleaning, monkeypatch, ends, first):
    """Neither to begin, nor to go on once it began."""
    cleaning.bash()
    cleaning.types(cleaning.command("front", 30) + "\n", "front")
    if first:
        cleaning.agent.type("close")
        wait_for(lambda: cleaning.heard("front"))
    if ends == "off":
        cleaning.ends(lambda agent: turned_off(agent, fake))
    elif ends == "remove":
        monkeypatch.setattr(running, "why_stopped", lambda *_: opening.KEY_REMOVED)
        cleaning.ends(lambda agent: agent.program.wake.stop())
    else:
        which = local.RECORDING if first else local.MACHINE
        cleaning.ends(lambda agent: agent.lose(which, 4003, "ended_by_admin"))
    assert cleaning.lasted() < 5
    if not first:
        assert cleaning.heard("front") == 0
    assert not cleaning.is_done("front")
    nothing_is_left(fake)


def test_the_machine_stops_while_a_program_cleans(fake, cleaning, monkeypatch):
    """It keeps what is left of its time, and the rest of the end has its own after."""
    asked, stops = [], opening.MACHINE_STOPPING
    monkeypatch.setattr(running, "why_stopped", lambda *_: asked.append(1) or stops)
    cleaning.bash()
    cleaning.types(cleaning.command("front", 1.0) + "\n", "front")
    cleaning.ends(lambda agent: agent.type("close"))
    wait_for(lambda: cleaning.heard("front"))
    cleaning.agent.program.wake.stop()
    wait_for(lambda: asked)
    lasted = cleaning.lasted()
    assert cleaning.is_done("front") and lasted < 8
    most = cleaning.began + lasted + relayed.STOP_LIMIT
    assert cleaning.agent.program._leave_at <= most
    nothing_is_left(fake)


def wakes_late(monkeypatch):
    """Whether we wake too late, at each round that gives time to clean."""
    late, real = [], running.Running._lets_clean

    def lets_clean(self):
        if waits := real(self):
            until = min(self._hang_up_until or running.NEVER, self._stop_until)
            late.append(self._clean_at > until)
        return waits

    monkeypatch.setattr(running.Running, "_lets_clean", lets_clean)
    return late


def test_a_machine_that_stops_gives_no_more_than_it_has(fake, cleaning, monkeypatch):
    """Cleaning is within the time of a package manager, never after it."""
    monkeypatch.setattr(running, "STOP_FINISH", 0.5)
    cleaning.bash()
    cleaning.types(cleaning.command("front", 30) + "\n", "front")
    late = wakes_late(monkeypatch)
    cleaning.ends(stops_the_machine(monkeypatch))
    assert 0.5 <= cleaning.lasted() < 5 and late and not any(late)
    assert cleaning.heard("front") and not cleaning.is_done("front")
    nothing_is_left(fake)


def test_what_runs_beside_a_package_manager(fake, cleaning, lock):
    """Nobody is hung up before that one has finished."""
    cleaning.bash()
    cleaning.types(cleaning.command("back") + " &\n", "back")
    with open(lock + ".sh", "w") as f:
        f.write(f"{sys.executable} -c '{WORKS}' {lock} a lockf\n")
    agent = cleaning.agent
    agent.type("typed", f"sh {lock}.sh\n".encode())
    agent.until(lambda: b"pid=" in agent.page.shown)
    agent.type("close")
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    time.sleep(0.5)
    assert cleaning.heard("back") == 0
    open(lock + ".go", "w").close()
    cleaning.lasted()
    assert os.path.exists(lock + ".done") and cleaning.is_done("back")
    verdict, text = agent.store.verdict()[:2]
    assert verdict == "whole" and "all is set up" in outputs(text)
    nothing_is_left(fake)


@pytest.mark.parametrize("first", [False, True], ids=["before", "in the middle"])
def test_an_error_of_ours_leaves_no_time_to_clean(fake, cleaning, monkeypatch, first):
    """Only a package manager is waited for."""
    monkeypatch.setattr("threading.excepthook", lambda hook: None)
    cleaning.bash()
    cleaning.types(cleaning.command("back", 30) + " &\n", "back")
    if first:
        cleaning.agent.type("close")
        wait_for(lambda: cleaning.heard("back"))
    told = tells(monkeypatch)
    monkeypatch.setattr(relayed.Relayed, "tick", lambda *_: 1 / 0)
    cleaning.ends(lambda agent: agent.program.wake.child())
    assert cleaning.lasted() < 5 and told == []
    assert not cleaning.is_done("back")
    nothing_is_left(fake)


def test_the_time_counts_from_the_close(fake, cleaning, monkeypatch):
    """What comes before it can be long: nobody was hung up yet."""
    monkeypatch.setattr(running, "HANG_UP_LIMIT", 0.8)
    monkeypatch.setattr(running, "OTHERS_AFTER", 0.4)
    looks, closed, killed = [], [], []
    left, close, ends = running.is_left, terminal.Terminal.close, running.end_all

    def slow():
        looks.append(1)
        time.sleep(1.0 if len(looks) == 1 else 0)
        return left()

    def closes(one):
        time.sleep(1.0)
        close(one)
        closed.append(program.now())

    monkeypatch.setattr(running, "is_left", slow)
    monkeypatch.setattr(terminal.Terminal, "close", closes)
    monkeypatch.setattr(
        running, "end_all", lambda: killed.append(program.now()) or ends()
    )
    told = tells(monkeypatch)
    cleaning.agent.open()
    cleaning.types(f"trap '' HUP; {cleaning.command('deaf', 30)} &\n", "deaf")
    cleaning.ends(lambda agent: agent.type("close"))
    cleaning.lasted()
    assert told[0] - closed[0] >= 0.4 and killed[0] - closed[0] >= 0.8
    nothing_is_left(fake)


# Under `nohup`, and it comes to its package manager when we say so.
COMES_LATE = """trap '' HUP
echo >$1.on
while [ ! -e $1.now ]; do sleep 0.02; done
$2 >$1.out
echo >$1.after
while :; do sleep 0.02; done
"""


def comes_late(cleaning, lock, monkeypatch):
    """It takes its lock while we look at who is left, the second time."""
    top, looks, left = cleaning.top, [], running.is_left
    (top / "late.sh").write_text(COMES_LATE)
    (top / "works.sh").write_text(f"{sys.executable} -c '{WORKS}' {lock} a lockf\n")
    out = top / "late.out"

    def look():
        looks.append(1)
        if len(looks) == 2:
            (top / "late.now").touch()
            wait_for(lambda: out.exists() and out.read_text().count("=") == 2)
            time.sleep(0.1)  # so our hang-up is due once this look is over
        return left()

    monkeypatch.setattr(running, "is_left", look)
    cleaning.agent.open()
    line = f"(setsid sh {top}/late.sh {top}/late 'sh {top}/works.sh' &)\n"
    cleaning.types(line, "late")
    return looks


@pytest.mark.parametrize("ends", ["close", "exit"])
@pytest.mark.parametrize("then", ["", "it let go", "the machine", "off"])
def test_a_package_manager_that_begins_meanwhile(
    fake, cleaning, lock, monkeypatch, ends, then
):
    """It finishes, whether it began before we told those that are left or after. The
    others are ended then: their time does not begin again."""
    told, agent = tells(monkeypatch), cleaning.agent
    looks = comes_late(cleaning, lock, monkeypatch)
    if ends == "close":
        monkeypatch.setattr(running, "OTHERS_AFTER", 0.05)
    else:
        monkeypatch.setattr(running, "HANG_UP_LIMIT", 0.05)
    if then == "it let go":  # right after our look, and it writes what it did
        real, found = running.holders, []

        def once(*args):
            look = real(*args) if not found else packages.Look({}, None)
            found.extend(look.held)
            return look

        monkeypatch.setattr(running, "holders", once)
    agent.type(*(("close",) if ends == "close" else ("typed", b"exit\n")))
    wait_for(lambda: any("may finish" in line for line in agent.lines))
    assert the_place(fake).startswith("wait yes\n")
    assert len(told) == (ends == "exit") and len(looks) >= 2
    before = len(looks)
    if then == "off":
        cleaning.ends(lambda agent: turned_off(agent, fake))
    else:
        if then == "the machine":
            stops_the_machine(monkeypatch)(agent)
            time.sleep(0.5)
            assert not os.path.exists(lock + ".done") and not has_room(fake)
        cleaning.ends(lambda _: open(lock + ".go", "w").close())
    assert cleaning.lasted() < 5
    assert os.path.exists(lock + ".done") == (then != "off")
    assert len(looks) == before and len(told) == (ends == "exit")
    assert (agent.program._leave_at < float("inf")) == (then in ("the machine", "off"))
    nothing_is_left(fake)


@pytest.mark.parametrize("slow", [0.0, 0.05], ids=["", "a slow look"])
def test_a_look_now_and_then(fake, cleaning, monkeypatch, slow):
    """However often something ends meanwhile: a look reads every process, and one at the
    locks reads more. Never one right after another, and we wake at the end in time."""
    looks, locks = [], []
    left, holders = running.is_left, running.holders

    def look():
        began = time.monotonic()
        time.sleep(slow)
        looks.append((began, left(), time.monotonic()))
        return looks[-1][1]

    def at_the_locks(*args):
        locks.extend([args[1]] if looks else [])
        return holders(*args)

    monkeypatch.setattr(running, "HANG_UP_LIMIT", 2.0)
    monkeypatch.setattr(running, "OTHERS_AFTER", 0.5)
    cleaning.agent.open()
    busy = f"echo >{cleaning.top}/busy.on; while :; do (sleep 0.01 &); sleep 0.01; done"
    busy = f"trap : HUP; {busy}"
    cleaning.types(f"(setsid sh -c '{busy}' &)\n", "busy")
    monkeypatch.setattr(running, "is_left", look)
    monkeypatch.setattr(running, "holders", at_the_locks)
    late = wakes_late(monkeypatch)
    cleaning.ends(lambda agent: agent.type("close"))
    assert 2.0 <= cleaning.lasted() < 8
    assert len(looks) < 60
    gaps = [after[0] - before[2] for before, after in zip(looks, looks[1:])]
    assert min(gaps) >= running.HANG_UP_EVERY
    assert late and not any(late)
    assert locks == [True, True]  # before our hang-up, and once the time is over
    nothing_is_left(fake)


# --- as a process of its own -----------------------------------------------------------

# As systemd starts it: the umask of the program, its environment, and what
# Python changes in its own signals. Without root the shell stays our user's.
WHOLE = """
import os, sys
from fivenines_agent import __main__
from tests.shell_machine import FakeMachine
from fivenines_agent.shell import program, running, terminal
os.environ.clear()
os.environ.update(__main__.SHELL_ENVIRONMENT)
terminal._give = terminal._become = terminal._name_in_the_audit = lambda *_: None
running.audit_session = lambda pid: 7 if pid == "self" else 8
fake = FakeMachine(sys.argv[1])
sys.exit(program.serve(int(sys.argv[2]), fake.machine, leave_network=lambda: None))
"""


@pytest.fixture
def alone(tmp_path):
    os.mkdir(tmp_path / "machine")
    ours, theirs = socket.socketpair()
    argv = [sys.executable, "-c", WHOLE, str(tmp_path / "machine")]
    child = subprocess.Popen(
        [*argv, str(theirs.fileno())],
        pass_fds=[theirs.fileno()],
        stderr=subprocess.PIPE,
        text=True,
    )
    theirs.close()
    agent = Agent(ours)
    agent.child = child
    yield agent
    ours.close()
    child.stderr.close()
    child.kill()
    child.wait(20)


def said_by(agent, command):
    """What a command prints in the person's shell."""
    agent.type("typed", b"echo; echo '<''<'; " + command + b"; echo '>''>'\n")
    agent.until(lambda: agent.page.shown.count(b">>") == 1)
    said = agent.page.shown.split(b"<<\r\n", 1)[1].split(b">>")[0]
    agent.page.shown = b""
    return said.decode("ascii").replace("\r\n", "\n")


def test_the_shell_has_nothing_of_the_program(alone, tmp_path):
    """Its umask, its environment, its signals, its descriptors."""
    alone.open()
    assert said_by(alone, b"umask") == "0022\n"
    variables = dict(
        line.split("=", 1)
        for line in said_by(alone, b"tr '\\0' '\\n' </proc/$$/environ").split()
    )
    assert variables == {  # before the files of /etc and of its home are read
        "HOME": str(tmp_path / "machine/home" / ACCOUNT),
        "USER": ACCOUNT,
        "LOGNAME": ACCOUNT,
        "SHELL": "/bin/sh",
        "TERM": "xterm-256color",
        "PATH": terminal.PATH,
        "LANG": "C.UTF-8",
    }
    # Python ignores SIGPIPE, and what is ignored stays so in a child.
    assert said_by(alone, b"grep SigIgn /proc/self/status").split()[1] == "0" * 16
    assert said_by(alone, b"grep SigBlk /proc/self/status").split()[1] == "0" * 16
    fds = said_by(alone, b"sh -c 'ls /proc/$$/fd'").split()
    assert set(fds) - {"10", "255"} == {"0", "1", "2"}  # those two are the shell's
    assert said_by(alone, b"test -t 0 && echo $0") == "-sh\n"
    alone.type("typed", b"exit\n")
    alone.end()
    assert alone.child.wait(20) == 0
    said = alone.child.stderr.read()
    assert "late import" not in said and "ended: exit" in said
    assert alone.store.verdict()[0] == "whole"


@pytest.mark.parametrize("held", [False, True], ids=["nobody", "one at work"])
def test_killed_while_a_program_cleans(alone, tmp_path, monkeypatch, held):
    """The place does not say yet that nobody is waited for, so the cleaner looks. All are
    ended at once when no package manager is at work."""
    alone.open()
    cleaning = Cleaning(alone, tmp_path)
    cleaning.types(f"(setsid {cleaning.command('daemon', 1.0)} &)\n", "daemon")
    alone.type("typed", b"exit\n")
    wait_for(lambda: cleaning.heard("daemon"))
    alone.child.kill()
    alone.child.wait(20)
    os.mkdir(tmp_path / "other")
    other = FakeMachine(tmp_path / "other").machine
    here = tmp_path / "machine"
    machine = dataclasses.replace(other, run=str(here / "run"), top=str(here))
    said: list[str] = []
    every = Places(machine.run, machine.top, os.getuid())
    waits = cleaner.Waits(machine, every, said.append)
    look = packages.Look({(1, 1): "a lock"} if held else {}, None)
    monkeypatch.setattr(cleaner, "of_killed", lambda _: ({1: (8, 1)}, True))
    monkeypatch.setattr(packages, "holders", lambda *a: a[3]() and look)
    monkeypatch.setattr(cleaner.Waits, "_is_allowed", lambda *_: True)
    place = here / "run/places/1"
    assert place.read_text().startswith("wait yes\n")
    assert "\nwaits " in place.read_text()
    assert waits.look(every.left()) == ({1} if held else set())
    assert place.read_text().startswith("wait yes\n" if held else "wait not\n"), said
    wait_for(lambda: cleaning.is_done("daemon"))


def test_a_term_and_the_end_of_all_it_started(alone):
    pids = started(alone.open())
    alone.child.terminate()
    alone.end()
    assert alone.child.wait(20) == 0 and alone.page.closed == 11
    assert not any(map(is_alive, pids))
    assert "late import" not in alone.child.stderr.read()
