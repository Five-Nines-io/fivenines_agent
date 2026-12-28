"""The two connections of a session, without a socket: what the agent tells of
them, and what it is told."""

import struct
import sys

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import local
from fivenines_agent.shell.forms import Fault
from fivenines_agent.shell.local import MACHINE, RECORDING
from fivenines_agent.shell.relayed import Relayed
from tests import remote_shell_reference as reference
from tests.shell_agent import lost
from tests.shell_page import Both, empty

NEVER = float("inf")


def connected(which):
    return bytes([local.CONNECTED, which])


class Relay(Both):
    """The page and the store of tests/shell_page.py, behind the agent."""

    def __init__(self, **limits):
        super().__init__(**limits)
        self.lines = []
        self.relayed = Relayed(self.session, self.lines.append, 0.0)

    def tick(self, now):
        """What the agent is told, and none of the protocol's own messages."""
        self.relayed.tick(now)
        return self.relayed.take(0)

    def begin(self):
        assert self.tick(0.0) == [local.dial(RECORDING)]
        self.relayed.receive(0.0, connected(RECORDING))
        self.start()
        return self


def test_nothing_more_is_heard_of_a_connection_that_is_over():
    both = Relay().begin()
    both.relayed.receive(1.0, lost(MACHINE, 4003))
    lines = list(both.lines)
    both.relayed.receive(1.0, both.page.make("typed", b"x"))
    both.relayed.receive(1.0, connected(MACHINE))
    both.relayed.receive(1.0, lost(MACHINE))
    assert both.lines == lines
    assert both.relayed.next_time() < NEVER and not both.relayed.over


def test_what_was_on_its_way_when_it_dropped_is_not_used():
    both = Relay().begin()
    both.relayed.receive(1.0, lost(MACHINE))
    both.relayed.receive(1.0, both.page.make("typed", b"x"))
    both.relayed.receive(1.0, lost(MACHINE))  # twice says nothing more
    assert both.session.to_terminal == b""
    assert both.tick(1.0) == [local.dial(MACHINE)]


@pytest.mark.parametrize(
    "message, fault",
    [
        (b"\x80" + bytes(16), "not a message for a session"),
        (connected(MACHINE), "not asked for"),
    ],
)
def test_what_breaks_the_rules(message, fault):
    with pytest.raises(Fault, match=fault):
        Relay().begin().relayed.receive(1.0, message)


def test_a_message_of_a_newer_agent_says_nothing():
    both = Relay().begin()
    both.relayed.receive(1.0, bytes([local.HANG_UP + 1]) + b"anything")
    assert both.lines == [] and both.session.reason is None


def test_a_connection_that_drops_at_once_is_asked_for_once_a_second():
    both = Relay().begin()
    both.relayed.receive(13.0, lost(MACHINE))
    assert both.tick(13.0) == [local.dial(MACHINE)]
    both.relayed.receive(13.1, connected(MACHINE))
    both.relayed.receive(13.1, lost(MACHINE))
    assert both.tick(13.9) == [] and both.relayed.next_time() <= 14.0
    assert both.tick(14.0) == [local.dial(MACHINE)]


def test_an_agent_that_comes_back_is_asked_again_for_both():
    both = Relay().begin()
    both.relayed.receive(5.0, lost(RECORDING))
    both.relayed.agent_gone(5.0)
    assert set(both.tick(5.0)) == {local.dial(MACHINE), local.dial(RECORDING)}
    both.relayed.agent_back(7.0)
    assert set(both.tick(7.0)) == {local.dial(MACHINE), local.dial(RECORDING)}


@pytest.mark.parametrize(
    "which, code, reason",
    [
        (MACHINE, 1000, 5),
        (MACHINE, 1008, 12),
        (MACHINE, 1009, 12),
        (MACHINE, 4003, 10),
        (MACHINE, 4004, 9),
        (MACHINE, 4005, 5),
        (MACHINE, 4999, 12),
        (RECORDING, 1000, 9),
        (RECORDING, 1009, 9),
        (RECORDING, 4003, 10),
        (RECORDING, 4004, 9),
        (RECORDING, 4999, 9),
    ],
)
def test_the_closes_that_end_a_session(which, code, reason):
    both = Relay().begin()
    both.relayed.receive(1.0, lost(which, code, "why"))
    assert both.session.reason == reason
    name = "page" if which == MACHINE else "recording"
    assert both.lines == [f"the connection of the {name} is over: {code} why"]


@pytest.mark.parametrize("code", [1000, 1008, 4003, 4004, 4005])
def test_the_agent_is_told_that_the_page_s_connection_is_over(code):
    """Once: it would take an end without a word for a crash, and forget the id."""
    both = Relay().begin()
    both.relayed.receive(1.0, lost(MACHINE, code))
    told = [local.hang_up(MACHINE, 1000, "over")]
    assert both.tick(1.0) == told and both.relayed._machine.done
    both.session.end(2.0, 7)
    assert MACHINE not in [m[5] for m in both.tick(400.0) if m[0] == local.HANG_UP]


@pytest.mark.parametrize("which", [MACHINE, RECORDING])
@pytest.mark.parametrize("code", [0, 1001, 1005, 1006, 1011, 1012, 3999, 4001, 4002])
def test_the_closes_that_are_drops(which, code):
    both = Relay().begin()
    both.relayed.receive(1.0, lost(which, code))
    assert both.session.reason is None and both.lines == []
    assert both.tick(1.0) == [local.dial(which)]


def test_ended_by_our_server_the_recording_still_leaves():
    """4003 on both, as our server does. The page's is over; the other one is
    opened again until the server has it all."""
    both = Relay().begin()
    both.session.output(1.0, b"x")
    both.relayed.receive(1.0, lost(MACHINE, 4003))
    both.relayed.receive(1.0, lost(RECORDING, 4003))
    assert both.session.reason == 10
    over = local.hang_up(MACHINE, 1000, "over")
    assert both.tick(1.0) == [over, local.dial(RECORDING)]
    both.relayed.receive(1.5, connected(RECORDING))
    both.relayed.receive(1.5, both.store.stored())
    both.carry(1.5)
    assert both.store.verdict()[0] == "whole" and both.store.ended == 10
    both.relayed.receive(1.6, lost(RECORDING, 1000))
    assert both.relayed.over
    assert len(both.lines) == 2  # the end that was expected is no news


def test_a_store_that_breaks_the_protocol_is_hung_up():
    both = Relay().begin()
    both.relayed.receive(1.0, struct.pack(">BQ", reference.STORED, 1 << 40))
    assert both.session.reason == 9
    assert local.hang_up(RECORDING, 1000, "broken") in both.tick(1.0)


def test_a_recording_that_nobody_takes_is_given_up_after_ten_minutes():
    both = Relay().begin()
    both.stores = False
    both.send(1.0, "close")
    both.carry(1.0)
    both.relayed.receive(2.0, lost(RECORDING))
    both.answers = both.acks = False
    now, said = 2.0, []
    while not both.relayed.over:
        said += both.tick(now)
        now = both.relayed.next_time()
    assert local.hang_up(RECORDING, 1000, "too_late") in said
    assert said.count(local.dial(RECORDING)) == 1  # nobody answered it


def test_an_agent_that_takes_nothing_does_not_keep_the_session():
    both = Relay().begin()
    both.session.output(1.0, b"x")
    both.relayed.receive(1.0, lost(RECORDING, 1000))
    now, ended = 1.0, []
    while not both.relayed.over:
        if local.hang_up(MACHINE, 1000, "ended") in both.tick(now):
            ended.append(now)
        elif both.session.page_over and not ended:
            assert both.session.to_page  # its last words, which nobody takes
        now = both.relayed.next_time()
    # 180 seconds for the page to say that it has them, then ten more.
    assert ended == [191.0]


def test_a_second_term_does_not_give_more_time():
    both = Relay().begin()
    both.relayed.stop(1.0, 7)
    both.relayed.stop(9.0, 11)
    assert both.session.reason == 7
    said = both.tick(11.0)
    assert local.hang_up(RECORDING, 1000, "stopping") in said and both.relayed.over


def test_the_page_and_the_recording_take_turns():
    both = Relay().begin()
    empty(both.session.to_page), empty(both.session.to_store)
    both.session.to_page += [b"\x01p"] * 4
    both.session.to_store += [b"\x10s"] * 2
    both.relayed._page_next = True
    assert both.relayed.take(0) == []
    left = [both.relayed.take(1) for _ in range(6)]
    assert [m[0][1:] for m in left] == [b"p", b"s", b"p", b"s", b"p", b"p"]
    assert both.relayed.take(1) == []
