"""The root side as a process: its socket, its signals, its environment."""

import importlib
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent import __main__ as entry
from fivenines_agent.shell import (
    cleaner,
    kernel,
    link,
    local,
    opening,
    program,
    rehearse,
)
from tests import remote_shell_reference as reference
from tests.shell_machine import FakeMachine, connected, request_for, start

HANG_UP = local.hang_up(local.MACHINE, 1000, "refused")


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


class Agent:
    """The agent's end of the socket, with the program on a thread."""

    def __init__(self, fake, clock=program.now):
        self.lines = []
        self.here, there = socket.socketpair()
        self.here.settimeout(10)
        self.program = program.Program(there, fake.machine, self.lines.append, clock)
        self.thread = threading.Thread(target=self.program.run)
        self.reader, self.came = local.Reader(), []

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.here.close()
        self.thread.join(10)
        assert not self.thread.is_alive()

    def send(self, message, size=1 << 20):
        wire = local.pack(message)
        for at in range(0, len(wire), size):
            self.here.sendall(wire[at : at + size])

    def next(self):
        while not self.came:
            data = self.here.recv(65_536)
            if not data:
                return None
            self.came += self.reader.feed(data)
        return self.came.pop(0)

    def hello(self):
        self.send(start(), 1)  # a byte at a time
        assert self.next() == local.dial(local.MACHINE)
        self.send(connected())
        return self.next()


def test_a_request_that_is_refused(fake):
    with Agent(fake) as agent:
        agent.send(request_for(agent.hello(), passkey=reference.STRANGER))
        assert agent.next() == b"\x03key_unknown"
        assert agent.next() == HANG_UP and agent.next() is None
    assert "refused (key_unknown)" in agent.lines[0]


def test_another_account_is_told_nothing(fake, monkeypatch):
    fake.accounts["fivenines"] = os.getuid() + 1
    monkeypatch.setattr(local, "peer_uid", lambda connection: os.getuid() + 2)
    with Agent(fake) as agent:
        assert agent.next() is None
    said = f"refused: the user {os.getuid() + 2} connected, not the agent"
    assert agent.lines == [said]
    del fake.accounts["fivenines"]
    with Agent(fake) as agent:
        assert agent.next() is None
    assert agent.lines == ["refused: no account fivenines on this machine"]


def test_root_opens_no_session(fake):
    """It asks what the machine can do (`proof.py`), and nothing else is heard."""
    fake.accounts["fivenines"] = os.getuid() + 1
    for message in (start(), bytes([local.STATUS])):
        with Agent(fake) as agent:
            agent.send(message)
            assert agent.next() is None
        assert agent.lines == []


def test_the_agent_does_not_ask_what_root_asks(fake):
    with Agent(fake) as agent:
        agent.send(bytes([local.PROVE]))
    assert not agent.came and not os.path.exists(fake.path("run/proofs"))


def test_an_agent_that_leaves(fake):
    with Agent(fake) as agent:
        agent.hello()
    assert agent.lines[0].endswith("the agent's connection ended: it closed")


def test_a_file_descriptor_ends_it(fake):
    with Agent(fake) as agent, open(os.devnull) as passed:
        socket.send_fds(agent.here, [local.pack(start())], [passed.fileno()])
        assert agent.next() is None
    assert agent.lines[0].endswith("ended: a file descriptor was passed")


def test_a_message_that_is_too_long_ends_it(fake):
    with Agent(fake) as agent:
        agent.here.sendall(b"\x80" + b"\xff" * 4)
        assert agent.next() is None
    assert agent.lines[0].endswith("ended: a local message is too long")


def test_a_time_limit(fake):
    passed = [0.0]
    with Agent(fake, clock=lambda: passed[0]) as agent:
        agent.hello()
        passed[0] = 120.0
        agent.send(b"\xffanything")  # it looks at the time first
        assert agent.next() == b"\x03timeout"


def test_the_first_limit_comes_by_itself(fake, monkeypatch):
    monkeypatch.setattr(opening, "FIRST_LIMIT", 0.05)
    with Agent(fake) as agent:
        assert agent.next() is None
    assert "did not say why it came" in agent.lines[0]


# --- a machine that sleeps ---------------------------------------------------------


def test_the_clock_counts_a_suspended_machine(monkeypatch):
    asked = []
    monkeypatch.setattr(time, "clock_gettime", lambda which: asked.append(which) or 7.0)
    assert program.now() == 7.0 and asked == [time.CLOCK_BOOTTIME]


def test_a_request_does_not_outlive_its_two_minutes_asleep(fake, monkeypatch):
    """A wait of the kernel stands still with the machine. The loop looks at the
    clock again after a few seconds, whatever is left until its next time."""
    assert link.WAIT_MOST <= 5.0
    monkeypatch.setattr(link, "WAIT_MOST", 0.05)
    clock = [1000.0]
    with Agent(fake, lambda: clock[0]) as agent:
        agent.hello()
        clock[0] += opening.REQUEST_LIMIT + 1  # nothing arrives
        assert agent.next() == b"\x03timeout"


# --- a TERM ----------------------------------------------------------------------


def test_many_terms_block_nothing(fake):
    agent = Agent(fake)
    for _ in range(100_000):  # more than its socket holds
        agent.program.wake.stop()
    with agent:
        assert agent.next() is None
    assert agent.lines == ["session (none): this program was told to stop"]


def test_a_close_behind_a_socket_that_was_full():
    """The smallest messages, as many as the page sends before it waits for us: one
    socket does not hold them. The agent writes the others once we have read."""
    ours, theirs = socket.socketpair()
    theirs.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 106_496)  # Linux's own size
    theirs.setblocking(False)
    end, heard = link.Link(ours), []
    left = [local.pack(b"\x10" + bytes(152))] * (65_536 // 153) + [b"\x11\0\0\0\0"]
    for is_full in True, False:
        try:
            while left:
                theirs.send(left[0])
                del left[0]
        except BlockingIOError:
            pass
        assert bool(left) == is_full
        heard += end.heard()
    assert heard[-1] == b"\x11" and len(heard) == 429
    ours.close()
    theirs.close()


def test_what_comes_with_the_close_of_the_connection_counts():
    ours, theirs = socket.socketpair()
    said = [b"\x10" + bytes(152), b"\x11\0\0\0\0"]
    theirs.sendall(b"".join(local.pack(message) for message in said) + b"\0")
    theirs.close()
    end = link.Link(ours)
    assert end.heard() == said and end.over == "it closed"
    end.close()


def test_one_that_never_stops_writing_keeps_nobody(monkeypatch):
    monkeypatch.setattr(link, "READS_MOST", 2)
    ours, theirs = socket.socketpair()
    theirs.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 200_000)
    theirs.sendall(local.pack(b"\x10" + bytes(49_999)) * 3)
    end = link.Link(ours)
    assert [len(end.heard()) for _ in range(3)] == [2, 1, 0]
    ours.close()
    theirs.close()


def test_a_term_behind_many_children_is_heard():
    """Its socket is full of them: the word of the TERM does not fit."""
    wake = link.Wake()
    for _ in range(10_000):
        wake.child()
    wake.stop()
    assert wake.told_to_stop() and not wake.told_to_stop()
    wake.child()
    assert not wake.told_to_stop()
    wake.close()


def test_a_term_that_comes_while_nothing_is_open(fake, monkeypatch):
    monkeypatch.setattr(link, "WAIT_MOST", 1000.0)  # it wakes the loop
    with Agent(fake) as agent:
        agent.hello()
        agent.program.wake.stop()
        assert agent.next() == b"\x03error"
    agent.program.wake.stop()  # it is over: a TERM that comes now says nothing


# --- an agent that does not read ----------------------------------------------------


def test_an_agent_that_does_not_read_is_left_after_10_seconds(fake, monkeypatch):
    monkeypatch.setattr(program, "LEAVE_LIMIT", 0.05)
    agent = Agent(fake)
    agent.program._link.say([bytes(60_000)] * 100)
    agent.program._leave()
    assert agent.program._link.waits
    agent.here.close()
    agent.program._leave()  # and an agent that is gone is not waited for
    assert not agent.program._link.waits


def test_after_a_term_the_last_words_have_no_time_of_their_own(fake, monkeypatch):
    monkeypatch.setattr(program, "LEAVE_LIMIT", 5.0)
    agent = Agent(fake)
    agent.program._link.say([bytes(60_000)] * 100)
    agent.program._leave_at = agent.program._clock() + 0.05
    agent.program._leave()
    assert agent.program._link.waits
    assert agent.program._clock() < agent.program._leave_at + 4.0
    agent.here.close()


def test_it_waits_and_does_not_turn_in_circles(fake, monkeypatch):
    turns = []
    waits = link.select.poll
    monkeypatch.setattr(link.select, "poll", lambda: turns.append(1) or waits())
    with Agent(fake) as agent:
        agent.hello()
        before = len(turns)
        time.sleep(0.3)
        # gstack-timing-ok: a slow machine makes fewer turns, never more
        assert len(turns) - before <= 2
    # The same when it leaves, whatever the agent still sends.
    monkeypatch.setattr(program, "LEAVE_LIMIT", 0.2)
    agent = Agent(fake)
    agent.program._link.say([bytes(60_000)] * 100)
    agent.here.sendall(b"more")
    turns.clear()
    agent.program._leave()
    assert len(turns) <= 3
    agent.here.close()


# --- the log ---------------------------------------------------------------------------


def test_a_line_of_the_log_stays_one_line(capfd):
    program.log("one\ntwo\x1b[2J " + b"\xc3\xa9\xe2\x80\xa8".decode() + "x" * 5000)
    line = capfd.readouterr().err
    assert line.startswith("fivenines-shell: one two [2J \\xe9 xxx")
    assert line.count("\n") == 1 and line.isascii() and len(line) < 2100


def test_a_log_that_cannot_be_written_ends_nothing(monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(program.os, "write", full)
    program.log("x")


# --- serve and main ---------------------------------------------------------------------


def alone():
    """In place of leaving the network, which takes root."""


@pytest.fixture
def put_back(monkeypatch):
    """What `serve` changes in its process."""
    monkeypatch.setattr(kernel, "keep_descendants", lambda: None)
    monkeypatch.chdir("/tmp")
    monkeypatch.setattr(sys, "meta_path", list(sys.meta_path))
    mask, term = os.umask(0o022), signal.getsignal(signal.SIGTERM)
    os.umask(mask)
    yield
    os.umask(mask)
    signal.signal(signal.SIGTERM, term)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    signal.signal(signal.SIGHUP, signal.SIG_DFL)
    signal.signal(signal.SIGINT, signal.default_int_handler)


def test_serve(fake, put_back):
    lines = []
    here, there = socket.socketpair()
    here.close()
    assert program.serve(there.detach(), fake.machine, lines.append, alone) == 0
    assert lines == ["session (none): the agent's connection ended: it closed"]
    assert os.getcwd() == "/" and os.umask(0o077) == 0o077
    assert isinstance(sys.meta_path[0], rehearse.NoMoreImports)
    assert signal.getsignal(signal.SIGTERM).__name__ == "stop"
    assert signal.getsignal(signal.SIGCHLD).__name__ == "child"
    for number in (signal.SIGHUP, signal.SIGINT):  # a TERM is how it is stopped
        assert signal.getsignal(number) == signal.SIG_IGN
    with pytest.raises(ImportError, match="no import is allowed"):
        importlib.import_module("this")
    assert lines[-1] == "a late import was refused: this"


def test_no_program_it_starts_has_its_connection(fake, put_back, monkeypatch):
    here, there = socket.socketpair()
    fd = there.detach()
    os.set_inheritable(fd, True)  # as systemd gives it
    seen = []
    monkeypatch.setattr(
        program, "rehearse", lambda: seen.append(os.get_inheritable(fd))
    )
    here.close()
    assert program.serve(fd, fake.machine, seen.append, alone) == 0 and seen[0] is False


def test_serve_only_as_root(fake):
    object.__setattr__(fake.machine, "root", os.getuid() + 1)
    lines = []
    assert program.serve(99, fake.machine, lines.append) == 1
    assert lines == ["this runs as root, started by fivenines-shell.socket"]


def test_serve_only_on_a_unix_socket(fake, put_back):
    lines = []
    with open(os.devnull) as nothing:
        assert program.serve(os.dup(nothing.fileno()), fake.machine, lines.append) == 1
    assert "stopped by an error: OSError" in lines[0]
    other = socket.socket()
    assert program.serve(other.detach(), fake.machine, lines.append) == 1
    assert "not a unix socket" in lines[1]


def test_a_rehearsal_that_fails_opens_nothing(fake, put_back, monkeypatch):
    monkeypatch.setattr(rehearse, "CLOSED_BY_PERSON", 99)
    lines = []
    here, there = socket.socketpair()
    with here:
        assert program.serve(there.detach(), fake.machine, lines.append, alone) == 1
        assert here.recv(1) == b""
    assert "the rehearsal of a session did not end" in lines[0]


def test_the_command_line(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(
        program, "serve", lambda *said, instance: calls.append((*said, instance)) or 0
    )
    assert program.main(["session"]) == program.main(["session", "0-12-0"]) == 0
    assert calls[0][0] == 3 and calls[0][1].top == "/" and calls[0][1].root == 0
    for wrong in ([], ["x"], ["session", "a", "b"], ["reap"]):
        assert program.main(wrong) == 2
        assert "usage" in capsys.readouterr().err
    assert [instance for *_, instance in calls] == ["", "0-12-0"]


def test_the_agent_starts_it_before_anything_else(monkeypatch):
    monkeypatch.setattr(os, "environ", {"HOSTILE": "1"})
    monkeypatch.setattr(program, "main", lambda arguments: len(arguments))
    monkeypatch.setattr(sys, "argv", ["agent", "shell", "session"])
    with pytest.raises(SystemExit) as ended:
        entry.start()
    assert ended.value.code == 1 and os.environ == entry.SHELL_ENVIRONMENT
    # Nothing of the caller, and an OpenSSL that reads no settings of a stranger.
    assert os.environ["OPENSSL_CONF"] == "/dev/null"
    monkeypatch.setattr(cleaner, "main", lambda arguments: arguments)
    monkeypatch.setattr(sys, "argv", ["agent", "shell", "reap", "0-12-0"])
    with pytest.raises(SystemExit) as ended:
        entry.start()
    assert ended.value.code == ["reap", "0-12-0"]


# --- in a fresh interpreter -------------------------------------------------------------


def test_nothing_of_the_agent_is_loaded_or_read(tmp_path):
    """Whatever is in the environment, and in the .env that the agent reads."""
    (tmp_path / ".env").write_text("HOSTILE=from-the-file\n")
    script = (
        "import sys, os\n"
        "sys.argv = ['agent', 'shell', 'session']\n"
        "opened = []\n"
        "sys.addaudithook(lambda name, args: name == 'open' and opened.append(args[0]))\n"
        "from fivenines_agent import __main__\n"
        "try:\n"
        "    __main__.start()\n"
        "except SystemExit as ended:\n"
        "    print(ended.code)\n"
        "print(dict(os.environ) == __main__.SHELL_ENVIRONMENT)\n"
        "print(' '.join(n for n in sys.modules if n.startswith('fivenines_agent')))\n"
        "print(any(str(name).endswith('.env') for name in opened))\n"
        "print([n for n in ('dotenv', 'requests', 'psutil') if n in sys.modules])\n"
    )
    hostile = {"CONFIG_DIR": str(tmp_path), "OPENSSL_CONF": "/x", "HOSTILE": "1"}
    done = subprocess.run(
        [sys.executable, "-c", script],
        env={**os.environ, **hostile},
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
    )
    code, environment, modules, read, others = done.stdout.splitlines()
    assert code == "1" and environment == "True", done.stderr  # no socket is there
    every = {
        name for name in modules.split() if not name.startswith("fivenines_agent.shell")
    }
    assert every <= {"fivenines_agent", "fivenines_agent.__main__"} | {
        "fivenines_agent.cli",
        "fivenines_agent.agent_update",
        "fivenines_agent.shutdown",
        "fivenines_agent.debug",
        "fivenines_agent.env",
    }
    assert (read, others) == ("False", "[]")
