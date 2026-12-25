"""From the agent's first message to an accepted request, or to a refusal."""

import os
import sys
import threading
import time

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import cleaner, local, opening
from fivenines_agent.shell.forms import fingerprint
from fivenines_agent.shell.opening import Opening, why_stopped
from fivenines_agent.shell.places import Places
from tests import remote_shell_reference as reference
from tests.shell_machine import FakeMachine, connected, request_for, start

SEB = fingerprint(reference.point(reference.PASSKEY))
REFUSED = local.hang_up(local.MACHINE, 1000, "refused")


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


class Agent:
    """The other end of an opening."""

    def __init__(self, fake):
        self.lines = []
        self.opening = Opening(fake.machine, self.lines.append, 0.0)

    def send(self, message, now=1.0):
        self.opening.receive(now, message)
        return self.said()

    def said(self):
        messages = list(self.opening.to_agent)
        self.opening.to_agent.clear()
        return messages

    def hello(self):
        assert self.send(start()) == [local.dial(local.MACHINE)]
        said = self.send(connected(), 2.0)
        assert [m[0] for m in said] == [reference.HELLO], (said, self.lines)
        return said[0]

    def refused(self, said, word):
        """The page has the word, and root a line that says why."""
        assert said == [b"\x03" + word.encode(), REFUSED]
        assert self.opening.over and self.opening.accepted is None
        assert self.opening.next_time() == float("inf")
        assert self.lines[-1].startswith(
            f"session {reference.SESSION}: refused ({word}): "
        )
        return self.lines[-1]


def test_a_session_that_opens(fake):
    agent = Agent(fake)
    hello = agent.hello()
    assert agent.lines == []
    assert agent.send(request_for(hello, {"max_minutes": 5})) == []
    accepted = agent.opening.accepted
    assert accepted.opened.account.user == "shell-seb"
    assert accepted.opened.max_minutes == 5
    assert accepted.settings.name == "web-1"
    assert agent.lines == [
        f"session {reference.SESSION}: accepted: seb, with the key SHA256:{SEB}"
    ]
    with open(fake.path("run/places/1"), encoding="ascii") as f:
        said = f"pid {os.getpid()}\nkey {SEB}\nuser shell-seb\n"
        assert f.read() == said
    # What comes after is the session's.
    assert agent.opening.next_time() == float("inf") and not agent.opening.over
    agent.opening.tick(1e9)
    agent.opening.stop()
    agent.opening.agent_left()
    assert agent.send(b"\x10") == [] and len(agent.lines) == 1


def test_the_person_with_sudo(fake):
    agent = Agent(fake)
    values = {"user": "shell-ada", "sudo": True}
    agent.send(request_for(agent.hello(), values, passkey=reference.OTHER_PASSKEY))
    assert agent.opening.accepted.opened.account.sudo


# --- no hello -------------------------------------------------------------------


def off(fake):
    fake.write("etc/shell/off", "")


def off_as_a_link(fake):
    os.symlink("/nowhere", fake.path("etc/shell/off"))


def full(fake):
    fake.write("etc/shell/config", fake.config(max_sessions=1))
    places = Places(fake.machine.run, fake.top, os.getuid())
    fake.held = places.take(1, 1, SEB)


@pytest.mark.parametrize(
    "change, word, why",
    [
        (off, "off", "root turned the shell off"),
        (off_as_a_link, "off", "root turned the shell off"),
        (
            lambda f: f.write(
                "etc/shell/accounts", "shell-ada\nshell-ada sudo\n", 0o600
            ),
            "error",
            "accounts: shell-ada is there twice",
        ),
        (lambda f: f.people(), "no_key", "no key in "),
        (
            lambda f: os.unlink(f.path("etc/shell/authorized_keys")),
            "no_key",
            "no key in ",
        ),
        (
            lambda f: f.write("etc/machine-id", "another"),
            "machine_changed",
            "machine_id is not the one the machine's key was made with",
        ),
        (full, "busy", "1 sessions are open already (max_sessions)"),
        (
            lambda f: f.write("etc/shell/config", f.config(recording_key=None)),
            "error",
            "no recording_key",
        ),
        (
            lambda f: f.write("etc/shell/config", f.config(max_minute=5)),
            "error",
            "'max_minute' is not a setting this release knows",
        ),
        (lambda f: os.chmod(f.path("etc/shell"), 0o777), "error", "chmod go-w"),
        (
            lambda f: os.unlink(f.path("etc/shell/machine_key")),
            "error",
            "has no key yet",
        ),
        (lambda f: os.rmdir(f.path("run")), "error", "run is not there"),
        (lambda f: os.chmod(f.path("run"), 0o777), "error", "chmod go-w"),
    ],
)
def test_no_hello(fake, change, word, why):
    change(fake)
    agent = Agent(fake)
    agent.send(start())
    assert why in agent.refused(agent.send(connected()), word)


def test_what_is_wrong_in_the_files_is_said_and_the_rest_is_used(fake):
    with open(fake.path("etc/shell/authorized_keys"), "a", encoding="ascii") as f:
        f.write("ssh-ed25519 AAAA seb\n")
    agent = Agent(fake)
    agent.hello()
    assert "line 3 is not used" in agent.lines[0] and len(agent.lines) == 1


# --- a request that is refused ----------------------------------------------------


@pytest.mark.parametrize(
    "word, values, changes",
    [
        ("key_unknown", {}, {"passkey": reference.STRANGER}),
        ("signature", {}, {"signature": lambda s: s[:-1] + bytes([s[-1] ^ 1])}),
        ("request_user", {"user": "shell-ada"}, {}),
        ("request_sudo", {"sudo": True}, {}),
        ("request_form", {"max_minutes": "60"}, {}),
    ],
)
def test_a_request_that_does_not_pass(fake, word, values, changes):
    agent = Agent(fake)
    line = agent.refused(
        agent.send(request_for(agent.hello(), values, **changes)), word
    )
    assert "(the key SHA256:" in line
    # Its place is free again.
    assert Places(fake.machine.run, fake.top, os.getuid()).has_room(1)


def test_a_request_that_is_cut(fake):
    agent = Agent(fake)
    agent.hello()
    agent.refused(agent.send(b"\x02nonsense"), "malformed")


def test_a_key_removed_since_the_hello_opens_nothing(fake):
    agent = Agent(fake)
    request = request_for(agent.hello())
    fake.people(ada=reference.OTHER_PASSKEY)
    agent.refused(agent.send(request), "key_unknown")


def test_a_shell_turned_off_since_the_hello_opens_nothing(fake):
    """Without a TERM: one can miss a session that is being opened."""
    agent = Agent(fake)
    request = request_for(agent.hello())
    off(fake)
    line = agent.refused(agent.send(request), "off")
    assert "root turned the shell off" in line and "(the key SHA256:" in line
    assert Places(fake.machine.run, fake.top, os.getuid()).has_room(1)


def test_the_place_is_taken_before_root_s_files_are_read(fake, monkeypatch):
    """`off` and `remove` write their file, then look for the sessions: one of the
    two sees the other."""
    seen = []
    read, is_off = opening.read_people, type(fake.machine).is_off

    def place():
        name = fake.path("run/places/1")
        if not os.path.exists(name):
            return None
        with open(name, encoding="ascii") as f:
            return f.read()

    def looks(machine):
        seen.append(place())
        return read(machine)

    def looks_for_off(machine):
        seen.append(place())
        return is_off(machine)

    agent = Agent(fake)
    request = request_for(agent.hello())
    monkeypatch.setattr(opening, "read_people", looks)
    monkeypatch.setattr(type(fake.machine), "is_off", looks_for_off)
    agent.send(request)
    assert seen == [f"pid {os.getpid()}\nkey {SEB}\n"] * 2


def test_the_last_place_taken_since_the_hello(fake):
    fake.write("etc/shell/config", fake.config(max_sessions=1))
    first, second = Agent(fake), Agent(fake)
    requests = [request_for(agent.hello()) for agent in (first, second)]
    first.send(requests[0])
    assert first.opening.accepted
    second.refused(second.send(requests[1]), "busy")
    assert first.opening.accepted.place


# --- a place that a killed session left -------------------------------------------------


def killed(fake, late=False):
    """All that the opening sees of it. What of it still runs is the cleaner's."""
    every = Places(fake.machine.run, fake.top, os.getuid())
    place = every.take(10, 1, "K" * 43)
    place.add(audit=4_000_000_001, **({"late": 1} if late else {}))
    place.leave(clean=False)
    return every


@pytest.fixture
def ask(monkeypatch):
    """What systemd answers, and what the cleaner does meanwhile."""
    monkeypatch.setattr(opening, "ROOM_LIMIT", 0.3)

    class Asks:
        answer, does, limits = True, staticmethod(lambda: None), []

        def __call__(self, limit):
            self.limits.append(limit)
            self.does()
            return self.answer

    Asks.limits = []
    asks = Asks()
    monkeypatch.setattr(cleaner, "ask", asks)
    return asks


@pytest.mark.parametrize("answer", [True, False])
def test_one_who_has_room_opens_whatever_becomes_of_the_cleaner(
    fake, ask, answer, monkeypatch
):
    """It is asked for all the same: nobody else may, when the end of the killed one
    could not. That it cannot be started is a line for root."""
    monkeypatch.setattr(opening, "ROOM_LIMIT", 20.0)
    killed(fake)
    ask.answer = answer
    agent = Agent(fake)
    began = time.monotonic()
    agent.hello()
    assert time.monotonic() - began < 10  # nothing to wait for
    assert ask.limits == [20.0]
    said = [line for line in agent.lines if "no cleaner could be started" in line]
    assert len(said) == (not answer)


def test_nothing_is_asked_when_every_place_is_open(fake, ask):
    fake.write("etc/shell/config", fake.config(max_sessions=1))
    place = Places(fake.machine.run, fake.top, os.getuid()).take(1, 1, "K" * 43)
    place.add(audit=4_000_000_001)
    agent = Agent(fake)
    agent.send(start())
    line = agent.refused(agent.send(connected()), "busy")
    assert "1 sessions are open already" in line and ask.limits == []
    place.leave()


def test_a_place_that_is_free_in_time(fake, ask, monkeypatch):
    monkeypatch.setattr(opening, "ROOM_LIMIT", 20.0)  # a slow machine is in time too
    fake.write("etc/shell/config", fake.config(max_sessions=1))
    every = killed(fake)
    # The cleaner needs a moment more than systemd's answer.
    timer = threading.Timer(0.1, every.free, (1, {4_000_000_001}))
    ask.does = timer.start
    Agent(fake).hello()
    timer.join()


@pytest.mark.parametrize(
    "answer, late, word",
    [
        (True, (False,), "cleaning"),
        (True, (True, False), "cleaning"),
        (True, (True,), "not_cleaned"),
        (True, (True, True), "not_cleaned"),
        (False, (False,), "not_cleaned"),
    ],
    ids=[
        *("at work", "at work, one for long", "for long", "all for long"),
        "it cannot be started",
    ],
)
def test_no_place_until_what_was_left_has_ended(fake, ask, answer, late, word):
    fake.write("etc/shell/config", fake.config(max_sessions=len(late)))
    for one in late:
        every = killed(fake, one)
    before = every.left()
    ask.answer = answer
    agent = Agent(fake)
    agent.send(start())
    began = time.monotonic()
    line = agent.refused(agent.send(connected()), word)
    assert 0.3 <= time.monotonic() - began < 5
    assert f"left {len(late)} of the {len(late)} places taken" in line
    assert every.left() == before  # an opening ends nothing


def test_nobody_cleans_when_the_places_cannot_be_opened(fake, ask):
    """The cleaner leaves at once then, so the word is not `cleaning`."""
    fake.write("etc/shell/config", fake.config(max_sessions=1))
    killed(fake)
    places = fake.path("run/places")
    os.rename(places, places + ".away")
    fake.write("run/places", "a file")
    agent = Agent(fake)
    agent.send(start())
    agent.refused(agent.send(connected()), "error")
    assert ask.limits == []


def test_a_systemd_that_takes_all_of_the_time(fake, ask):
    """One look more after it, and no time beside its own."""
    fake.write("etc/shell/config", fake.config(max_sessions=1))
    every = killed(fake)
    ask.answer = False
    ask.does = lambda: time.sleep(0.3) or every.free(1, {4_000_000_001})
    Agent(fake).hello()


def test_the_last_place_left_by_a_killed_one_since_the_hello(fake, ask):
    fake.write("etc/shell/config", fake.config(max_sessions=1))
    agent = Agent(fake)
    request = request_for(agent.hello())
    killed(fake)
    agent.refused(agent.send(request), "cleaning")
    assert ask.limits == []


@pytest.mark.parametrize(
    "change, why",
    [
        (lambda f: f.accounts.pop("shell-seb"), "no account on this machine any more"),
        (
            lambda f: f.write("etc/shadow", "shell-seb:!:1:0:99999:7::1:\n"),
            "the account shell-seb has expired (chage -l shell-seb)",
        ),
        (
            lambda f: f.write("etc/shadow", "root:!:19000::::::\n"),
            "the account shell-seb has no line in ",
        ),
        (
            lambda f: f.write("etc/shell/accounts", "", 0o600),
            "not an account that `shell allow` made",
        ),
    ],
)
def test_an_account_that_cannot_be_opened(fake, change, why):
    change(fake)
    agent = Agent(fake)
    line = agent.refused(agent.send(request_for(agent.hello())), "account")
    assert why in line
    assert Places(fake.machine.run, fake.top, os.getuid()).has_room(1)


def test_a_file_that_breaks_after_the_hello(fake):
    agent = Agent(fake)
    request = request_for(agent.hello())
    os.chmod(fake.path("etc/shell/authorized_keys"), 0o666)
    assert "chmod go-w" in agent.refused(agent.send(request), "error")


def test_places_that_break_after_the_hello(fake):
    agent = Agent(fake)
    request = request_for(agent.hello())
    os.chmod(fake.path("run/places"), 0o777)
    assert "chmod go-w" in agent.refused(agent.send(request), "error")


# --- the time -----------------------------------------------------------------------


def test_an_agent_that_says_nothing(fake):
    agent = Agent(fake)
    assert agent.opening.next_time() == 10.0
    agent.opening.tick(9.9)
    assert not agent.opening.over
    agent.opening.tick(10.0)
    assert agent.opening.over and agent.said() == []
    assert agent.lines == ["session (none): the agent did not say why it came"]


def test_a_connection_that_never_comes(fake):
    agent = Agent(fake)
    agent.send(start(), 5.0)
    assert agent.opening.next_time() == 125.0
    agent.opening.tick(125.0)
    assert agent.said() == [local.hang_up(local.MACHINE, 1000, "never_came")]
    assert agent.opening.over


def test_a_request_that_is_too_late(fake):
    agent = Agent(fake)
    request = request_for(agent.hello())
    assert agent.opening.next_time() == 122.0
    agent.refused(agent.send(request, now=122.0), "timeout")
    assert agent.send(request, now=123.0) == []


# --- an agent that breaks the rules --------------------------------------------------


@pytest.mark.parametrize(
    "messages, why",
    [
        ([connected()], "it did not begin with a start"),
        ([b"\x02x"], "it did not begin with a start"),
        ([b"\x80short"], "not the id of a session"),
        ([start(), b"\x02early"], "something before the connection"),
        ([start(), start()], "something before the connection"),
        ([start(), connected(local.RECORDING)], "a connection that was not asked for"),
        ([start(), b"\x83\x09"], "not a connection of a session"),
        ([start(), connected(), connected()], "not a request"),
        ([start(), connected(), start()], "not a request"),
        ([start(), connected(), b"\x86\x01\x03\xe8"], "not a request"),
        ([start(), connected(), b"\x22" + bytes(8)], "not a request"),
        ([start(), b"\x84\x01"], "a loss without a code"),
    ],
)
def test_an_agent_that_breaks_the_rules(fake, messages, why):
    agent = Agent(fake)
    for message in messages[:-1]:
        agent.send(message)
    assert agent.send(messages[-1]) == [] and agent.opening.over
    assert agent.lines[-1].endswith(f"the agent broke the rules between us: {why}")


def test_a_message_of_a_newer_agent_is_ignored(fake):
    agent = Agent(fake)
    assert agent.send(b"\x87more") == []
    hello = agent.hello()
    assert agent.send(b"\xffmore") == []
    agent.send(request_for(hello))
    assert agent.opening.accepted


def test_a_connection_that_is_lost(fake):
    for messages in ([start()], [start(), connected()]):
        agent = Agent(fake)
        for message in messages:
            agent.send(message)
        assert agent.send(b"\x84\x01\x0f\xa1gone") == [] and agent.opening.over
        assert "lost before a request was accepted" in agent.lines[-1]


def test_an_agent_that_leaves(fake):
    for why, said in (("", "ended"), ("Broken pipe", "ended: Broken pipe")):
        agent = Agent(fake)
        agent.opening.agent_left(why)
        agent.opening.agent_left(why)
        assert agent.opening.over
        assert agent.lines == [f"session (none): the agent's connection {said}"]


# --- a TERM --------------------------------------------------------------------------


def test_a_term_before_a_request(fake):
    agent = Agent(fake)
    agent.opening.stop()
    assert agent.opening.over and agent.said() == []

    agent = Agent(fake)
    agent.send(start())
    agent.opening.stop()
    assert agent.said() == [local.hang_up(local.MACHINE, 1000, "stopping")]

    agent = Agent(fake)
    agent.hello()
    agent.opening.stop()
    agent.refused(agent.said(), "error")

    agent = Agent(fake)
    agent.hello()
    off(fake)
    agent.opening.stop()
    agent.refused(agent.said(), "off")
    agent.opening.stop()  # it is over already
    assert agent.said() == []

    agent = Agent(fake)  # and no page is there to be told
    agent.send(start())
    agent.opening.stop()
    assert agent.said() == [local.hang_up(local.MACHINE, 1000, "stopping")]


def test_what_a_term_means(fake):
    assert why_stopped(fake.machine, SEB) == 11
    fake.people(ada=reference.OTHER_PASSKEY)
    assert why_stopped(fake.machine, SEB) == 8
    os.chmod(fake.path("etc/shell/authorized_keys"), 0o666)
    assert why_stopped(fake.machine, SEB) == 11
    off(fake)
    assert why_stopped(fake.machine, SEB) == 7


def test_a_mark_that_cannot_be_read_is_not_the_right_to_open(fake, monkeypatch):
    """At the hello, at the request, and at a TERM: `off` may be there."""
    mark, real, fails = fake.machine.file("off"), os.lstat, []

    def lstat(path, *arguments, **named):
        if path == mark and fails:
            raise OSError(5, "Input/output error")
        return real(path, *arguments, **named)

    monkeypatch.setattr(os, "lstat", lstat)
    asked = Agent(fake)
    hello = asked.hello()
    told = Agent(fake)
    told.hello()
    fails.append(1)
    assert mark in asked.refused(asked.send(request_for(hello)), "error")
    told.opening.stop()
    told.refused(told.said(), "error")
    new = Agent(fake)
    new.send(start())
    assert mark in new.refused(new.send(connected(), 2.0), "error")
    assert why_stopped(fake.machine, SEB) == 11
    fails.clear()
    assert Agent(fake).hello()


def test_no_file_can_be_opened_at_a_term(fake, monkeypatch):
    def full(machine):
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(opening, "read_people", full)
    assert why_stopped(fake.machine, SEB) == 11


def test_the_agent_s_account_goes_away_meanwhile(fake):
    """The page hears of it, and the place is free again."""
    agent = Agent(fake)
    hello = agent.hello()
    del fake.accounts["fivenines"]
    agent.refused(agent.send(request_for(hello)), "error")
    assert os.stat(fake.path("run/places/1")).st_size == 0
    agent = Agent(fake)  # nor can it be told whether the session is open
    assert agent.send(start()) == [local.dial(local.MACHINE)]
