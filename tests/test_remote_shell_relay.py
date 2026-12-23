"""The remote shell's thread, against a relay and a root side of our own
(remote_shell_fakes.py): TLS, WebSockets and the unix socket are real, the waits
are shortened."""

import asyncio
import json
import logging
import os
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import uuid
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace

import pytest
from websockets.exceptions import ConnectionClosed, ConnectionClosedOK

from fivenines_agent import dns_resolver, remote_shell
from fivenines_agent import remote_shell_relay as relay_module
from fivenines_agent import remote_shell_session
from fivenines_agent.remote_shell import (
    LineState,
    RemoteShell,
    Settings,
)
from fivenines_agent.remote_shell_relay import DialFailed, Pace, Worker
from tests import remote_shell_fakes as fakes

TOKEN = fakes.RAILS["collect"]["config_idle"]["remote_shell"]["token"]
READY = fakes.RAILS["collect"]["report_ready"]["remote_shell"]
VECTORS = {v["name"]: v for v in fakes.ENVELOPES["accepted"]}
BYE = bytes.fromhex(VECTORS["bye, come back within 30 s"]["hex"])
OPEN = bytes.fromhex(VECTORS["open"]["hex"])
SID = fakes.RAILS["collect"]["config_ringing"]["remote_shell"]["open"][0]
WATCHED = relay_module.WATCHED  # before `machine` puts its own paths there
SHARE = relay_module.SHARE  # before `alone` lifts it


class Dice:
    """The random waits: each asked for is written down, and none is taken."""

    def __init__(self):
        self.asked = []

    def uniform(self, low, high):
        assert low == 0
        self.asked.append(high)
        return 0.01


@pytest.fixture(autouse=True)
def alone(monkeypatch):
    """The thread's share of a processor counts the agent's work alone: here the
    relay and the root side run on the same thread. The tests of the share put
    it back."""
    monkeypatch.setattr(relay_module, "SHARE", 1000)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    return fakes.make_certificate(tmp_path_factory.mktemp("relay"))


@pytest.fixture
def dice(monkeypatch):
    dice = Dice()
    monkeypatch.setattr(relay_module, "_random", dice)
    return dice


@pytest.fixture
def lines(monkeypatch):
    """What is logged by both modules: (level, message)."""
    said = []
    for module in (remote_shell, relay_module, remote_shell_session):
        monkeypatch.setattr(
            module, "log", lambda m, level="info": said.append((level, m))
        )
    return said


@pytest.fixture
def trusted(certificate, monkeypatch):
    """The agent's TLS settings, with our own authority in place of certifi's."""
    context = ssl.create_default_context(cafile=str(certificate))
    monkeypatch.setattr(relay_module, "_get_ssl_context", lambda: context)


@pytest.fixture
def machine(monkeypatch):
    """The root side's paths, short enough for a unix socket."""
    directory = Path(tempfile.mkdtemp(prefix="rs"))
    paths = {
        "CONFIG_PATH": directory / "etc",
        "KEYS_PATH": directory / "etc/authorized_keys",
        "OFF_PATH": directory / "etc/off",
        "SOCKET_PATH": directory / "shell.sock",
        "SESSIONS_PATH": directory / "sessions",
    }
    (directory / "etc").mkdir()
    for name, path in paths.items():
        monkeypatch.setattr(remote_shell, name, str(path))
    watched = (paths["CONFIG_PATH"], paths["KEYS_PATH"], paths["SOCKET_PATH"])
    monkeypatch.setattr(relay_module, "WATCHED", tuple(map(str, watched)))
    yield SimpleNamespace(directory=directory, socket=str(paths["SOCKET_PATH"]))
    shutil.rmtree(directory)


def shell_for(relay, **changes):
    """What Worker reads and writes of a RemoteShell."""
    shell = SimpleNamespace(
        settings=Settings("localhost", relay.port, TOKEN) if relay else None,
        configs=1,
        answer=None,
        sessions=0,
        line=LineState("off", 0.0),
        worker=None,
    )
    for name, value in changes.items():
        setattr(shell, name, value)
    return shell


async def eventually(true, within=5):
    async with asyncio.timeout(within):
        while not true():
            await asyncio.sleep(0.005)


def run(scenario):
    async def bounded():
        async with asyncio.timeout(20):
            await scenario

    asyncio.run(bounded())


class Line:
    """A Worker that holds a line and nothing else."""

    def __init__(self, relay, **changes):
        self.shell = shell_for(relay, **changes)
        self.worker = Worker(self.shell)
        self.worker.ready = True

    async def __aenter__(self):
        self.task = asyncio.create_task(self.worker.hold_line())
        return self

    async def __aexit__(self, *_exc):
        if self.task.done():
            self.task.result()  # what ended it is the test's failure
        self.task.cancel()
        await asyncio.wait([self.task])

    def configure(self, settings):
        self.shell.settings = settings
        self.shell.configs += 1
        self.worker.wake()


def with_relay(certificate, scenario):
    async def body():
        async with fakes.FakeRelay(certificate).serve() as relay:
            await scenario(relay)

    run(body())


# --- the line


def test_the_line_says_who_it_is_and_nothing_else(certificate, trusted, lines, dice):
    async def listen(link):
        with suppress(ConnectionClosed):
            async for message in link:
                relays[0].received.append(message)

    relays = []

    async def scenario(relay):
        relays.append(relay)
        relay.scripts = [listen]
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.state == "up")
            await asyncio.sleep(0.2)
        assert relay.received == []  # it only listens
        [request] = relay.requests
        assert request.path == "/line"
        assert request.headers["Authorization"] == f"Bearer {TOKEN}"
        assert request.headers["Sec-WebSocket-Protocol"] == "fn-shell.v1"
        assert request.headers["User-Agent"] == "fivenines-agent"
        assert "Origin" not in request.headers
        assert "Sec-WebSocket-Extensions" not in request.headers  # no compression
        assert dice.asked == []  # the first time, at once
        assert not any(TOKEN in message for _, message in lines)

    with_relay(certificate, scenario)


@pytest.mark.parametrize(
    "bye, lasted, asked",
    [
        (BYE, True, [30]),
        (b"\x31\x00\x00", True, [0]),
        (b"\x31\xff\xff", True, [600]),
        (BYE, False, [30, 5]),
        (b"\x31\x00\x00", False, [0, 5]),  # never faster than the pace
    ],
)
def test_a_bye_spreads_the_return_over_what_it_says(
    certificate, trusted, dice, monkeypatch, bye, lasted, asked
):
    monkeypatch.setattr(relay_module, "STEADY", 0 if lasted else 3600)

    async def say_bye(link):
        await link.send(bye)
        await link.close(4001, "restart")

    async def scenario(relay):
        relay.scripts = [say_bye, fakes.hold]
        async with Line(relay) as line:
            await eventually(lambda: len(relay.links) == 2)
            await eventually(lambda: line.shell.line.state == "up")
        assert dice.asked == asked

    with_relay(certificate, scenario)


def test_a_bye_of_zero_again_and_again_keeps_the_pace(
    certificate, trusted, monkeypatch
):
    monkeypatch.setattr(
        relay_module, "_random", SimpleNamespace(uniform=lambda low, high: high)
    )
    waits = []

    async def pause(_worker, seconds, unless):
        waits.append(seconds)

    monkeypatch.setattr(Worker, "pause", pause)

    async def say_bye(link):
        await link.send(b"\x31\x00\x00")
        await link.close(4001, "restart")

    async def scenario(relay):
        relay.scripts = [say_bye, say_bye, say_bye, fakes.hold]
        async with Line(relay):
            await eventually(lambda: len(relay.links) == 4)
        assert waits == [5, 10, 20]

    with_relay(certificate, scenario)


def test_what_the_line_does_not_know_is_ignored(certificate, trusted, dice):
    """A type of tomorrow, text, an empty message, a bye or an open of another
    size."""
    unknown = (b"\x7fnew", "text", b"", BYE + b"x", b"\x31", OPEN[:-1], OPEN + b"x")

    async def chatty(link):
        for message in (*unknown, OPEN):
            await link.send(message)
        await link.close(1001)

    async def scenario(relay):
        relay.scripts = [chatty, fakes.hold]
        opened = []
        async with Line(relay) as line:
            line.worker.on_open = opened.append
            await eventually(lambda: len(relay.links) == 2)
            await eventually(lambda: line.shell.line.state == "up")
        assert dice.asked == [5]  # none of them was a bye
        assert opened == [str(uuid.UUID(bytes=OPEN[1:]))]

    with_relay(certificate, scenario)


@pytest.mark.parametrize("code", [1000, 1001, 4001, 4012])
def test_any_other_drop_comes_back_with_the_newest_token(
    certificate, trusted, dice, code
):
    async def scenario(relay):
        async def drop(link):
            line.configure(Settings("localhost", relay.port, "newest"))
            await link.close(code, "token_expired")

        relay.scripts = [drop, fakes.hold]
        async with Line(relay) as line:
            await eventually(lambda: len(relay.links) == 2)
        tokens = [r.headers["Authorization"] for r in relay.requests]
        assert tokens == [f"Bearer {TOKEN}", "Bearer newest"]
        assert dice.asked == [5]

    with_relay(certificate, scenario)


def test_the_drop_is_in_the_report(certificate, trusted, dice, monkeypatch):
    async def scenario(relay):
        monkeypatch.setattr(relay_module, "REPLACED_WAIT", 30)
        relay.scripts = [lambda link: link.close(4009, "replaced")]
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.error == "closed_4009")
            assert line.shell.line.state == "down"
            await asyncio.sleep(0.05)
            assert len(relay.links) == 1  # replaced: it waits, whatever the pace
            assert dice.asked == [5]  # and not all of them at the same second

    with_relay(certificate, scenario)


def test_a_replaced_line_waits_minutes_and_a_random_part(
    certificate, trusted, monkeypatch
):
    waits = []

    async def pause(_worker, seconds, unless):
        waits.append(seconds)

    monkeypatch.setattr(Worker, "pause", pause)
    monkeypatch.setattr(
        relay_module, "_random", SimpleNamespace(uniform=lambda low, high: high)
    )

    async def scenario(relay):
        relay.scripts = [lambda link: link.close(4009, "replaced"), fakes.hold]
        async with Line(relay):
            await eventually(lambda: len(relay.links) == 2)
        assert waits == [305]

    with_relay(certificate, scenario)


def test_a_wait_ends_when_the_line_is_turned_off_or_moved(
    certificate, trusted, dice, monkeypatch
):
    """Not after the minutes a relay asked for."""

    async def scenario(relay):
        monkeypatch.setattr(relay_module, "REPLACED_WAIT", 30)
        relay.scripts = [lambda link: link.close(4009, "replaced"), fakes.hold]
        async with Line(relay) as line:
            settings = line.shell.settings
            await eventually(lambda: line.shell.line.error == "closed_4009")
            line.configure(None)
            await eventually(lambda: line.shell.line.state == "off")
            line.configure(settings)
            await eventually(lambda: line.shell.line.state == "up")

    with_relay(certificate, scenario)


def test_without_a_configuration_the_line_is_off_whatever_the_root_side_does(
    certificate, trusted, dice
):
    async def scenario(relay):
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.state == "up")
            line.worker.ready = False
            line.worker.wake()
            await eventually(lambda: line.shell.line.state == "down")
            line.configure(None)
            await eventually(lambda: line.shell.line.state == "off")

    with_relay(certificate, scenario)


def test_the_time_in_a_state_counts_from_its_change(certificate, trusted, dice):
    async def scenario(relay):
        relay.statuses = [(500, []), (503, [])]
        async with Line(relay) as line:
            seen = {}

            def note():
                now = line.shell.line
                seen.setdefault((now.state, now.error), now.since)
                return now.state == "up"

            line.shell.line = LineState("off", 1.0)
            await eventually(note)
        assert seen["down", "http_500"] == seen["down", "http_503"] > 1.0
        assert seen["up", None] > seen["down", "http_503"]

    with_relay(certificate, scenario)


def test_an_error_nobody_foresaw_does_not_leave_the_line_up(
    certificate, trusted, dice, monkeypatch, lines
):
    async def scenario(relay):
        relay.scripts = [lambda link: link.send(b"\x7f")]
        line = Line(relay)

        async def broken(link):
            raise ValueError("broken")

        monkeypatch.setattr(relay_module.Link, "recv", broken)
        with pytest.raises(ValueError):
            await line.worker.hold_line()
        assert line.shell.line.state == "down"
        assert ("info", "Remote shell: line up") in lines

    with_relay(certificate, scenario)


def test_a_cut_cable_is_1006(certificate, trusted, dice):
    async def cut(link):
        link.transport.abort()

    async def scenario(relay):
        relay.scripts = [cut]
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.error == "closed_1006")

    with_relay(certificate, scenario)


def test_a_new_token_alone_never_moves_the_line(certificate, trusted, dice):
    async def scenario(relay):
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.state == "up")
            for n in range(5):
                line.configure(Settings("localhost", relay.port, f"token{n}"))
                await asyncio.sleep(0.01)
            assert line.shell.line.state == "up" and len(relay.links) == 1

    with_relay(certificate, scenario)


def test_the_line_closes_when_the_key_goes_and_comes_back_with_it(
    certificate, trusted, dice
):
    async def scenario(relay):
        async with Line(relay) as line:
            settings = line.shell.settings
            await eventually(lambda: line.shell.line.state == "up")
            line.configure(None)
            await eventually(lambda: line.shell.line.state == "off")
            assert relay.links[0].close_code == 1000
            line.configure(settings)
            await eventually(lambda: line.shell.line.state == "up")

    with_relay(certificate, scenario)


def test_the_line_closes_when_the_root_side_is_not_ready(certificate, trusted, dice):
    async def scenario(relay):
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.state == "up")
            line.worker.ready = False
            line.worker.wake()
            await eventually(lambda: line.shell.line.state == "down")
            assert relay.links[0].close_code == 1000

    with_relay(certificate, scenario)


def test_another_address_moves_the_line(certificate, trusted, dice, lines):
    async def scenario(relay):
        async with fakes.FakeRelay(certificate).serve() as other:
            async with Line(relay) as line:
                await eventually(lambda: line.shell.line.state == "up")
                line.configure(Settings("localhost", other.port, TOKEN))
                await eventually(lambda: len(other.links) == 1)
                await eventually(lambda: line.shell.line.state == "up")
                assert relay.links[0].close_code == 1000
        words = [message.split("line ")[1] for _, message in lines]
        assert words == ["down", "up", "down", "up"]  # moved: no error said

    with_relay(certificate, scenario)


def test_a_refused_token_waits_for_the_next_configuration(certificate, trusted, dice):
    async def scenario(relay):
        relay.statuses = [(401, [])]
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.error == "http_401")
            await asyncio.sleep(0.1)
            assert len(relay.requests) == 1
            line.configure(Settings("localhost", relay.port, "newest"))
            await eventually(lambda: line.shell.line.state == "up")
            assert relay.requests[1].headers["Authorization"] == "Bearer newest"

    with_relay(certificate, scenario)


def test_late_configurations_never_hurry_a_refused_token(
    certificate, trusted, monkeypatch
):
    """The ticks of an outage are answered in a burst, each with the token the
    relay just refused."""
    monkeypatch.setattr(
        relay_module, "_random", SimpleNamespace(uniform=lambda low, high: 0.6)
    )

    async def scenario(relay):
        relay.statuses = [(401, [])] * 50
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.error == "http_401")
            burst = time.monotonic() + 0.2  # far less than the pace, on any machine
            while time.monotonic() < burst:
                line.configure(line.shell.settings)
                await asyncio.sleep(0.01)
            assert len(relay.requests) == 1
            await eventually(lambda: len(relay.requests) == 2)  # one for them all
            await asyncio.sleep(0.8)
            assert len(relay.requests) == 2

    with_relay(certificate, scenario)


@pytest.mark.parametrize("paused", [True, False])
def test_a_refused_token_is_left_as_soon_as_the_line_is(
    certificate, trusted, monkeypatch, paused
):
    monkeypatch.setattr(
        relay_module,
        "_random",
        SimpleNamespace(uniform=lambda low, high: 60 if paused else 0),
    )

    async def scenario(relay):
        relay.statuses = [(401, [])]
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.error == "http_401")
            await asyncio.sleep(0.05)
            line.shell.settings = None  # and no count: the address alone
            line.worker.wake()
            await eventually(lambda: line.shell.line.state == "off")

    with_relay(certificate, scenario)


def test_a_configuration_that_lands_as_the_settings_are_read_is_a_newer_one(
    certificate, trusted, dice, monkeypatch
):
    async def scenario(relay):
        relay.statuses = [(401, [])]
        line = Line(relay)
        real, landed = Worker.wanted, []

        def wanted(worker):
            settings = real(worker)
            if not landed:  # the synchronizer's thread, right after the read
                landed.append(1)
                line.shell.settings = Settings("localhost", relay.port, "newest")
                line.shell.configs += 1
            return settings

        monkeypatch.setattr(Worker, "wanted", wanted)
        async with line:
            await eventually(lambda: line.shell.line.state == "up")
        tokens = [r.headers["Authorization"] for r in relay.requests]
        assert tokens == [f"Bearer {TOKEN}", "Bearer newest"]

    with_relay(certificate, scenario)


def test_the_relay_can_ask_for_time(certificate, trusted, monkeypatch):
    async def scenario(relay):
        waits = []

        async def pause(_worker, seconds, unless):
            waits.append(seconds)

        monkeypatch.setattr(Worker, "pause", pause)
        monkeypatch.setattr(
            relay_module, "_random", SimpleNamespace(uniform=lambda low, high: high)
        )
        relay.statuses = [
            (429, [("Retry-After", "30")]),
            (503, [("Retry-After", "2"), ("Retry-After", "9")]),
            (503, [("Retry-After", "86400")]),
            (503, [("Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT")]),
            (503, [("Retry-After", "9" * 5000)]),
            (302, [("Location", "https://localhost:1/line")]),
            (500, []),
        ]
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.state == "up")
        assert waits == [35, 12, 620, 40, 60, 60, 60]
        assert {r.path for r in relay.requests} == {"/line"}  # no redirect followed

    with_relay(certificate, scenario)


@pytest.mark.parametrize("lasted, asked", [(0, [5, 10]), (60, [5, 5])])
def test_only_a_line_that_lasted_starts_the_pace_over(
    certificate, trusted, dice, monkeypatch, lasted, asked
):
    monkeypatch.setattr(relay_module, "STEADY", 0 if lasted else 3600)

    async def scenario(relay):
        relay.scripts = [lambda link: link.close(1001)] * 2 + [fakes.hold]
        async with Line(relay):
            await eventually(lambda: len(relay.links) == 3)
        assert dice.asked == asked

    with_relay(certificate, scenario)


@pytest.mark.parametrize("moved", [True, False])
def test_a_line_turned_off_during_its_dial_never_reads_up(
    certificate, trusted, dice, monkeypatch, lines, moved
):
    async def scenario(relay):
        async with fakes.FakeRelay(certificate).serve() as other:
            line = Line(relay)
            real = relay_module.dial

            async def slow(settings, *rest):
                link = await real(settings, *rest)
                if settings.port == relay.port:
                    address = Settings("localhost", other.port, TOKEN)
                    line.configure(address if moved else None)
                return link

            monkeypatch.setattr(relay_module, "dial", slow)
            async with line:
                state = "up" if moved else "off"
                await eventually(lambda: line.shell.line.state == state)
                await eventually(lambda: relay.links)
                await relay.links[0].wait_closed()
                assert len(other.links) == (1 if moved else 0)
        words = [message.split("line ")[1] for _, message in lines]
        assert words == (["down", "up"] if moved else ["down", "off"])
        assert dice.asked == []  # no failure: nothing to wait for

    with_relay(certificate, scenario)


def test_the_pace_doubles_to_a_minute(dice):
    pace = Pace()
    for _ in range(6):
        pace.next()
    assert dice.asked == [5, 10, 20, 40, 60, 60]


def test_a_failed_line_is_said_once(certificate, trusted, dice, lines):
    async def scenario(relay):
        relay.statuses = [(500, [])] * 5
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.state == "up")

    with_relay(certificate, scenario)
    said = [m for _, m in lines if "line" in m]
    assert said == [
        "Remote shell: line down",
        "Remote shell: line down (http_500)",
        "Remote shell: line up",
    ]


# --- a relay that is silent, or hostile


def test_the_line_is_pinged_and_a_silent_relay_dropped(
    certificate, trusted, dice, monkeypatch
):
    monkeypatch.setattr(relay_module, "PING_EVERY", 0.05)
    monkeypatch.setattr(relay_module, "PING_PATIENCE", 0.2)

    async def scenario(relay):
        async def deaf_later(link):
            await asyncio.sleep(0.5)  # several pings, all answered
            states.append(line.shell.line.state)
            link.transport.pause_reading()
            await link.wait_closed()

        states = []
        relay.scripts = [deaf_later, fakes.hold]
        async with Line(relay) as line:
            await eventually(lambda: len(relay.links) == 2)
            assert states == ["up"]
            assert dice.asked == [5]
            await asyncio.sleep(0.5)
            assert len(relay.links) == 2

    with_relay(certificate, scenario)


def test_a_ping_that_cannot_even_be_written_is_silence():
    """The write buffer is full and the relay reads nothing."""

    async def stuck():
        await asyncio.Event().wait()  # for ever: run() bounds the test

    async def scenario():
        aborted = []
        link = SimpleNamespace(
            loop=asyncio.get_running_loop(),
            heard=0,
            ping=stuck,
            transport=SimpleNamespace(abort=lambda: aborted.append(1)),
        )
        await relay_module.keep_alive(link, 0.01, 0.05)
        assert aborted == [1]

    run(scenario())


def test_a_ping_leaves_every_thirty_seconds(monkeypatch):
    """The wait for its answer is part of them. On a clock of our own."""
    clock, pings = SimpleNamespace(now=0.0), []

    async def sleep(seconds):
        clock.now += seconds

    async def ping():
        if len(pings) == 3:
            raise ConnectionClosedOK(None, None)
        pings.append(clock.now)

    link = SimpleNamespace(
        loop=SimpleNamespace(time=lambda: clock.now), heard=1e9, ping=ping
    )

    async def scenario():
        monkeypatch.setattr(relay_module.asyncio, "sleep", sleep)
        await relay_module.keep_alive(
            link, relay_module.PING_EVERY, relay_module.PING_PATIENCE
        )

    run(scenario())
    assert pings == [30, 60, 90]


def test_the_pings_end_with_the_connection():
    async def closed():
        raise ConnectionClosedOK(None, None)

    async def scenario():
        link = SimpleNamespace(loop=asyncio.get_running_loop(), ping=closed)
        await relay_module.keep_alive(link, 0.01, 5)

    run(scenario())


def test_a_relay_that_floods_the_line_is_dropped(
    certificate, trusted, dice, monkeypatch
):
    monkeypatch.setattr(relay_module, "LINE_MAX_BYTES", 100_000)
    sent = []

    async def flood(link):
        for _ in range(100):
            await link.send(b"\x7f" * 60_000)
            sent.append(1)

    async def scenario(relay):
        relay.scripts = [flood, fakes.hold]
        async with Line(relay) as line:
            await eventually(lambda: len(relay.links) == 2)
            await eventually(lambda: line.shell.line.state == "up")
        assert len(sent) < 100

    with_relay(certificate, scenario)


@pytest.mark.parametrize("read", ["recv", "recv_into"])
def test_a_socket_counts_what_it_reads(read):
    """Both ways of reading: asyncio uses one or the other."""
    ours, theirs = socket.socketpair()
    with theirs, relay_module.Socket(fileno=ours.detach()) as counted:

        def take():
            if read == "recv":
                return len(counted.recv(100))
            return counted.recv_into(bytearray(100))

        theirs.sendall(bytes(300))
        assert take() == 100 and counted.budget is None  # not asked to count
        counted.count(100, 0)
        assert take() == 100 and counted.budget == 0
        counted.handed(100)  # gives nothing back
        with pytest.raises(ConnectionAbortedError):
            take()


@pytest.mark.parametrize("read", ["recv", "recv_into"])
def test_one_read_brings_little(read):
    """asyncio asks for 256 KB: the share is looked at more often than that."""
    ours, theirs = socket.socketpair()
    with theirs, relay_module.Socket(fileno=ours.detach()) as counted:
        theirs.sendall(bytes(40_000))
        theirs.shutdown(socket.SHUT_WR)
        sizes = []
        for _ in range(3):
            if read == "recv":
                sizes.append(len(counted.recv(256 * 1024)))
            else:
                sizes.append(counted.recv_into(bytearray(256 * 1024)))
    assert sizes == [16_384, 16_384, 40_000 - 2 * 16_384]


def test_what_is_handed_over_gives_back_and_never_more_than_the_budget():
    with relay_module.Socket() as counted:
        counted.count(1000, 4)
        counted._spend(900)
        counted.handed(100)
        assert counted.budget == 500
        counted.handed(1000)
        assert counted.budget == 1000


def test_the_line_is_read_through_a_socket_that_counts(certificate, trusted, dice):
    async def scenario(relay):
        links = []
        real = relay_module.Link.connection_made

        def made(link, transport):
            links.append(link)
            real(link, transport)

        with pytest.MonkeyPatch.context() as patched:
            patched.setattr(relay_module.Link, "connection_made", made)
            async with Line(relay) as line:
                await eventually(lambda: line.shell.line.state == "up")
                transport = links[0].transport.get_extra_info("socket")
                assert transport._sock.budget < relay_module.LINE_MAX_BYTES

    with_relay(certificate, scenario)


@pytest.mark.parametrize("tickets, comes_up", [(2, True), (2000, False)])
def test_what_tls_sends_of_its_own_is_counted(
    certificate, trusted, monkeypatch, tickets, comes_up
):
    """Session tickets: some hundred bytes each, and nothing the agent's side of
    TLS ever hands over."""

    async def scenario(relay):
        relay.context.num_tickets = tickets
        settings = Settings("localhost", relay.port, TOKEN)
        try:
            link = await relay_module.dial(settings, "/line", 50_000)
        except DialFailed:
            assert not comes_up
        else:
            await link.close()
            assert comes_up

    with_relay(certificate, scenario)


@pytest.fixture
def clocks(monkeypatch):
    """The two clocks Share reads, moved by hand, and its sleeps."""
    clocks = SimpleNamespace(used=5.0, now=1000.0, slept=[])
    fake = SimpleNamespace(
        thread_time=lambda: clocks.used,
        monotonic=lambda: clocks.now,
        sleep=clocks.slept.append,
    )
    monkeypatch.setattr(relay_module, "time", fake)
    monkeypatch.setattr(relay_module, "SHARE", SHARE)
    return clocks


def test_the_thread_sleeps_for_what_it_took_too_much(clocks):
    share = relay_module.Share()
    clocks.now += 3600  # an hour of rest is not kept, a burst is
    clocks.used += 0.1
    share.keep()
    assert clocks.slept == []
    clocks.used += 0.05
    share.keep()
    assert clocks.slept == [pytest.approx(0.2)]
    clocks.now += 0.2  # once slept, it owes nothing
    share.keep()
    assert share.left == pytest.approx(0)


def test_no_sleep_outlasts_the_patience_of_a_ping(clocks):
    """A debt of any size is slept in parts: what came is read in between."""
    share = relay_module.Share()
    clocks.used += 50
    share.keep()
    share.keep()
    assert clocks.slept == [relay_module.LONGEST_SLEEP] * 2
    patience = (relay_module.PING_PATIENCE, remote_shell_session.PATIENCE)
    assert relay_module.LONGEST_SLEEP * 5 <= min(patience)


def test_a_new_thread_owes_nothing_for_the_one_before(clocks):
    """Its clock starts again at 0, below what was seen last."""
    share = relay_module.Share()
    clocks.used += 0.1
    share.keep()
    clocks.used, clocks.now = 0.02, clocks.now + 60
    share.keep()
    assert share.left == pytest.approx(relay_module.SHARE_SAVED)
    clocks.used += 0.15  # and from there on it is counted
    share.keep()
    assert clocks.slept == [pytest.approx(0.2)]


def most_of_it(seconds):
    """The most a thread may take in *seconds*: its share, what is kept for a
    burst, and the last piece of work."""
    return SHARE * seconds + relay_module.SHARE_SAVED + 0.05


@pytest.mark.parametrize("read", ["recv", "recv_into"])
def test_a_thread_takes_its_share_and_no_more(monkeypatch, read):
    """Whatever the work is, with the real clocks, and in a second thread too."""
    monkeypatch.setattr(relay_module, "SHARE", SHARE)
    monkeypatch.setattr(relay_module, "_share", relay_module.Share())
    took = []

    def work():
        ours, theirs = socket.socketpair()
        with theirs, relay_module.Socket(fileno=ours.detach()) as counted:
            since, used = time.monotonic(), time.thread_time()
            while time.monotonic() - since < 1:
                theirs.send(b"x")
                getattr(counted, read)(1 if read == "recv" else bytearray(1))
                until = time.thread_time() + 0.005
                while time.thread_time() < until:
                    pass
            most = most_of_it(time.monotonic() - since)
            took.append(time.thread_time() - used < most)

    for _ in range(2):
        thread = threading.Thread(target=work)
        thread.start()
        thread.join()
    assert took == [True, True]


def test_messages_in_small_pieces_take_no_more_than_the_share(
    certificate, trusted, monkeypatch
):
    """Valid ones, eight bytes in each record of TLS: few messages, few bytes, and
    much work."""
    monkeypatch.setattr(relay_module, "SHARE", SHARE)
    monkeypatch.setattr(relay_module, "_share", relay_module.Share())
    took = []

    async def in_pieces(link):
        write = link.transport.write
        while not link.transport.is_closing():
            write(b"\x82\x7e" + struct.pack("!H", 6000))
            for number in range(6000 // 8):
                write(b"\x7f" * 8)
                if number % 200 == 0:
                    await asyncio.sleep(0)
            while link.transport.get_write_buffer_size() > 1 << 18:
                await asyncio.sleep(0.001)

    async def agent(port):
        link = await relay_module.dial(Settings("localhost", port, TOKEN), "/line")
        since, used = time.monotonic(), time.thread_time()
        messages = 0
        with suppress(TimeoutError):
            async with asyncio.timeout(1.5):
                while True:
                    await link.recv()
                    messages += 1
        most = most_of_it(time.monotonic() - since)
        took.append((messages, time.thread_time() - used, most))
        link.transport.abort()

    async def scenario(relay):
        relay.scripts = [in_pieces]
        await asyncio.to_thread(asyncio.run, agent(relay.port))

    with_relay(certificate, scenario)
    ((messages, used, most),) = took
    assert messages > 0 and used < most


def test_the_limits():
    """As they ship: the tests above shorten them."""
    assert relay_module.LINE_MAX_BYTES == 1024 * 1024
    assert relay_module.UNSENT_MAX_BYTES == 1024 * 1024
    assert relay_module.UNITS_PER_SECOND == 2000
    assert (relay_module.UNIT, relay_module.AT_ONCE) == (2048, 0.1)
    assert (SHARE, relay_module.SHARE_SAVED) == (0.25, 0.1)
    assert relay_module.READ_AT_ONCE == 16384
    assert relay_module.CONNECT_TIMEOUT == 5
    assert relay_module.TLS_TIMEOUT == 10
    assert relay_module.UPGRADE_TIMEOUT == 10
    assert relay_module.ASK_TIMEOUT == 20
    assert remote_shell.KEYS_MAX_BYTES == 65536


def test_pings_are_answered_no_faster_than_the_agent_reads(certificate, trusted, dice):
    """On the line too, where nothing else would slow them."""
    took = []

    async def ping_flood(link):
        since = time.monotonic()
        for number in range(2000):
            last = await link.ping()
            if number % 50 == 0:
                await asyncio.sleep(0)
        await last
        took.append(time.monotonic() - since)
        await link.wait_closed()

    async def scenario(relay):
        relay.scripts = [ping_flood]
        async with Line(relay) as line:
            await eventually(lambda: took)
            assert line.shell.line.state == "up"
        # Less what goes at once, and the last piece: up to 341 pings.
        assert took[0] > (2000 - 200 - 341) / 2000 - 0.05
        assert len(relay.links) == 1

    with_relay(certificate, scenario)


def test_the_allowance_does_not_pile_up():
    reading = relay_module.Reading()
    turns = [reading.turn(1000.0) for _ in range(203)]
    # A tenth of a second's worth at once after hours of silence, then in turn.
    assert sum(turn <= 1000.0 for turn in turns) in (200, 201)
    assert turns[-1] == pytest.approx(1000.001)
    reading.took(1000)  # the last one's piece held 1001 messages
    assert reading.turn(1000.0) == pytest.approx(1000.5015)


def test_a_relay_that_pings_and_reads_nothing_is_dropped(
    certificate, trusted, dice, monkeypatch
):
    """The library answers each ping: the answers must not pile up."""
    monkeypatch.setattr(relay_module, "UNSENT_MAX_BYTES", 50_000)
    monkeypatch.setattr(relay_module, "LINE_MAX_BYTES", 1 << 30)
    connected = relay_module.Link.connection_made

    def small_buffers(link, transport):  # the kernel's, megabytes otherwise
        sock = transport.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        connected(link, transport)

    monkeypatch.setattr(relay_module.Link, "connection_made", small_buffers)

    async def ping_flood(link):
        sock = link.transport.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        link.transport.pause_reading()
        while True:
            for _ in range(20):
                await link.ping(os.urandom(125))
            await asyncio.sleep(0)  # the agent's turn, on the same loop

    async def scenario(relay):
        relay.scripts = [ping_flood, fakes.hold]
        async with Line(relay):
            await eventually(lambda: len(relay.links) == 2, within=15)

    with_relay(certificate, scenario)


def test_a_message_too_big_ends_the_line(certificate, trusted, dice):
    async def too_big(link):
        await link.send(b"\x7f" * 65537)
        await link.wait_closed()

    async def scenario(relay):
        relay.scripts = [too_big, fakes.hold]
        async with Line(relay):
            await eventually(lambda: len(relay.links) == 2)
        assert relay.links[0].close_code == 1009

    with_relay(certificate, scenario)


def test_a_relay_that_closes_and_stays_is_left(certificate, trusted, dice, monkeypatch):
    """A close frame, and a TCP connection that never ends."""
    monkeypatch.setattr(relay_module, "CLOSE_TIMEOUT", 0.1)

    async def scenario(relay):
        async def half_close(link):
            link.protocol.send_close(4001, "restart")
            for data in link.protocol.data_to_send():
                link.transport.write(data)
            link.transport.pause_reading()
            await asyncio.sleep(2)

        relay.scripts = [half_close, fakes.hold]
        async with Line(relay) as line:
            await eventually(lambda: line.shell.line.error == "closed_4001", within=2)
            await eventually(lambda: line.shell.line.state == "up")

    with_relay(certificate, scenario)


# --- dialling


def dial(settings):
    """The word of the report for a dial that fails."""

    async def attempt():
        async with asyncio.timeout(10):
            await relay_module.dial(settings, "/line")

    with pytest.raises(DialFailed) as failure:
        asyncio.run(attempt())
    return failure.value.error


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_a_relay_that_is_not_there(trusted):
    assert dial(Settings("localhost", closed_port(), TOKEN)) == "tcp"


def test_a_name_that_does_not_resolve(monkeypatch):
    asked = []

    def resolve(resolver, record):
        asked.append((resolver.host, record))

    monkeypatch.setattr(relay_module.DNSResolver, "resolve", resolve)
    assert dial(Settings("relay.fivenines.io", 443, TOKEN)) == "dns"
    assert asked == [("relay.fivenines.io", "A"), ("relay.fivenines.io", "AAAA")]


def test_an_address_that_fails_is_forgotten_and_the_other_family_tried(
    trusted, monkeypatch
):
    """As for /collect: a wrong answer must not be kept until its TTL ends. The
    agent's own resolver, whose cache is what must go; only dnspython's is
    ours."""
    found = {"A": "127.0.0.1", "AAAA": "::1"}
    made = []

    class Resolver:
        def __init__(self):
            self.asked = []
            made.append(self)

        def resolve(self, _name, record, lifetime):
            self.asked.append(record)
            return [SimpleNamespace(address=found[record])]

    monkeypatch.setattr(dns_resolver.dns.resolver, "Resolver", Resolver)
    monkeypatch.setattr(dns_resolver, "_resolver", None)
    assert dial(Settings("relay.fivenines.io", closed_port(), TOKEN)) == "tcp"
    assert [resolver.asked for resolver in made] == [["A"], ["AAAA"]]
    assert dns_resolver._resolver is None


def test_a_kernel_without_ipv6_keeps_the_first_error(trusted, monkeypatch):
    found = {"A": ("127.0.0.1", None), "AAAA": ("::1", None)}
    monkeypatch.setattr(relay_module, "lookup", lambda _host, record: found[record])
    # Something listens and never speaks TLS: the first address is a timeout.
    monkeypatch.setattr(relay_module, "TLS_TIMEOUT", 0.2)
    silent = socket.create_server(("127.0.0.1", 0))
    port, made, real = silent.getsockname()[1], [], relay_module.Socket

    def without_ipv6(family, kind):
        made.append(family)
        if family == socket.AF_INET6:
            raise OSError(97, "Address family not supported by protocol")
        return real(family, kind)

    monkeypatch.setattr(relay_module, "Socket", without_ipv6)
    with silent:
        assert dial(Settings("relay.fivenines.io", port, TOKEN)) == "timeout"
    assert made == [socket.AF_INET, socket.AF_INET6]


@pytest.mark.parametrize("domain", [None, "localhost"])
def test_the_certificate_is_checked(certificate, monkeypatch, domain):
    """With the agent's own settings: our authority is not certifi's. Nor does a
    domain of the machine's own make it one."""
    monkeypatch.delenv("REMOTE_SHELL_DOMAIN", raising=False)
    if domain is not None:
        monkeypatch.setenv("REMOTE_SHELL_DOMAIN", domain)

    async def scenario(relay):
        with pytest.raises(DialFailed) as failure:
            await relay_module.dial(Settings("localhost", relay.port, TOKEN), "/line")
        assert failure.value.error == "tls"
        assert relay.requests == []  # the token never left

    with_relay(certificate, scenario)


@pytest.mark.parametrize("domain", [None, "localhost"])
def test_whose_authorities_the_relay_may_have(certificate, monkeypatch, domain):
    """The authority of a customer's own server (API_CA_FILE) is not one for the
    relay, unless this machine names another domain for the relay too."""
    monkeypatch.setenv("API_URL", "monitoring.example")
    monkeypatch.setenv("API_CA_FILE", str(certificate))
    monkeypatch.delenv("REMOTE_SHELL_DOMAIN", raising=False)
    if domain is not None:
        monkeypatch.setenv("REMOTE_SHELL_DOMAIN", domain)

    async def scenario(relay):
        settings = Settings("localhost", relay.port, TOKEN)
        if domain is None:
            with pytest.raises(DialFailed) as failure:
                await relay_module.dial(settings, "/line")
            assert failure.value.error == "tls"
            assert relay.requests == []
        else:
            link = await relay_module.dial(settings, "/line")
            await link.close()
            assert len(relay.requests) == 1

    with_relay(certificate, scenario)


def test_the_token_is_never_in_a_log(certificate, trusted, caplog):
    """Whatever the level: the library would show the request it sends."""

    async def scenario(relay):
        settings = Settings("localhost", relay.port, TOKEN)
        link = await relay_module.dial(settings, "/line")
        await link.close()
        [request] = relay.requests
        assert TOKEN in request.headers["Authorization"]

    with caplog.at_level(logging.DEBUG):
        logging.getLogger("elsewhere").debug("seen")
        # Our own relay logs what it receives: it is not the agent.
        with caplog.filtering(lambda r: not r.name.startswith("websockets.server")):
            with_relay(certificate, scenario)
    assert "seen" in caplog.text and TOKEN not in caplog.text


def test_the_certificate_must_name_the_relay(certificate, trusted, monkeypatch):
    monkeypatch.setattr(relay_module, "lookup", lambda *_: ("127.0.0.1", None))

    async def scenario(relay):
        settings = Settings("relay.fivenines.io", relay.port, TOKEN)
        with pytest.raises(DialFailed) as failure:
            await relay_module.dial(settings, "/line")
        assert failure.value.error == "tls"
        assert relay.requests == []

    with_relay(certificate, scenario)


def test_a_relay_without_our_protocol(certificate, trusted):
    async def scenario(relay):
        with pytest.raises(DialFailed) as failure:
            await relay_module.dial(Settings("localhost", relay.port, TOKEN), "/line")
        assert failure.value.error == "closed_1002"
        # Nor does the refused connection stay open: one for each try.
        await asyncio.wait_for(relay.links[0].wait_closed(), 2)

    async def body():
        relay = fakes.FakeRelay(certificate)
        relay.subprotocols = None
        async with relay.serve():
            await scenario(relay)

    run(body())


@pytest.mark.parametrize(
    "answer, error",
    [
        (b"", "closed_1006"),
        (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "closed_1002"),
        (b"nonsense\r\n\r\n", "closed_1002"),
        (None, "timeout"),
    ],
)
def test_a_server_that_is_not_a_relay(certificate, trusted, monkeypatch, answer, error):
    monkeypatch.setattr(relay_module, "UPGRADE_TIMEOUT", 0.3)

    async def scenario():
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate)

        async def serve(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            if answer is None:
                await asyncio.sleep(2)
            else:
                writer.write(answer)
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
        port = server.sockets[0].getsockname()[1]
        with pytest.raises(DialFailed) as failure:
            await relay_module.dial(Settings("localhost", port, TOKEN), "/line")
        assert failure.value.error == error
        server.close()

    run(scenario())


def test_a_connection_lost_as_the_upgrade_is_sent(certificate, trusted, monkeypatch):
    async def lost(_link, *_args):
        raise ConnectionResetError

    monkeypatch.setattr(relay_module.Link, "handshake", lost)

    async def scenario(relay):
        with pytest.raises(DialFailed) as failure:
            await relay_module.dial(Settings("localhost", relay.port, TOKEN), "/line")
        assert failure.value.error == "closed_1006"

    with_relay(certificate, scenario)


def test_a_server_that_never_ends_the_tls_handshake(trusted, monkeypatch):
    monkeypatch.setattr(relay_module, "TLS_TIMEOUT", 0.2)

    async def scenario():
        async def mute(_reader, writer):
            await asyncio.sleep(1)
            writer.close()

        server = await asyncio.start_server(mute, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        with pytest.raises(DialFailed) as failure:
            await relay_module.dial(Settings("localhost", port, TOKEN), "/line")
        assert failure.value.error == "timeout"
        server.close()

    run(scenario())


def test_an_address_that_never_answers(monkeypatch):
    monkeypatch.setattr(relay_module, "CONNECT_TIMEOUT", 0.05)

    async def scenario():
        async def never(_sock, _address):
            await asyncio.sleep(5)

        monkeypatch.setattr(asyncio.get_running_loop(), "sock_connect", never)
        with pytest.raises(DialFailed) as failure:
            await relay_module.dial(Settings("localhost", 1, TOKEN), "/line")
        assert failure.value.error == "timeout"

    run(scenario())


# --- the root side


def _root_answer():
    members = ("state", "reason", "protocol", "name", "keys", "limits")
    return {name: READY[name] for name in members}


def test_the_root_side_is_asked_with_a_status(machine):
    asked = []

    async def scenario():
        async with fakes.root_side(
            machine.socket, fakes.reports(_root_answer(), asked)
        ):
            assert await relay_module.read_root_side() == (_root_answer(), None)

    run(scenario())
    assert asked == [b"\x81\x00\x00\x00\x00"]


def test_an_unknown_local_message_is_ignored(machine):
    async def answer(reader, writer):
        await reader.readexactly(5)
        writer.write(fakes.message(0xF0, b"tomorrow") + fakes.message(0x86, b"\x01"))
        writer.write(fakes.message(0x82, b'{"state": "off", "reason": "turned_off"}'))

    async def scenario():
        async with fakes.root_side(machine.socket, answer):
            state, _problem = await relay_module.read_root_side()
            assert state == {"state": "off", "reason": "turned_off"}

    run(scenario())


@pytest.mark.parametrize(
    "answer, why",
    [
        (b"", "Refused: no answer"),
        (b"\x82\x00", "Refused: no answer"),
        (b"\x82\x00\x00\x00\x09short", "Refused: no answer"),
        (b"\x82\x00\x01\x00\x00" + b" " * 65536, "Refused: a message too long"),
        (b"\x82\xff\xff\xff\xff", "Refused: a message too long"),
        (fakes.message(0x82, b"not json"), "Refused: "),
        (None, "TimeoutError: "),
    ],
)
def test_no_whole_answer_is_unknown(machine, monkeypatch, answer, why):
    monkeypatch.setattr(relay_module, "ASK_TIMEOUT", 0.2)

    async def serve(reader, writer):
        await reader.readexactly(5)
        if answer is None:
            await asyncio.sleep(1)
        else:
            writer.write(answer)

    async def scenario():
        async with fakes.root_side(machine.socket, serve):
            state, problem = await relay_module.read_root_side()
            assert state is None and problem.startswith(why)

    run(scenario())


def test_without_a_listener_the_agent_answers_alone(machine):
    off = {"state": "off", "reason": "no_key"}
    assert asyncio.run(relay_module.read_root_side()) == (off, None)

    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(machine.socket)
        listener.listen()
    assert os.path.exists(machine.socket)  # it stays there, nobody behind it
    Path(remote_shell.KEYS_PATH).write_text("p256:AAAA seb\n")
    not_listening = {"state": "off", "reason": "not_listening"}
    assert asyncio.run(relay_module.read_root_side()) == (not_listening, None)


def test_a_socket_that_cannot_be_reached_is_unknown(machine, monkeypatch):
    async def refused(_path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(relay_module, "ask", refused)
    state, problem = asyncio.run(relay_module.read_root_side())
    assert state is None and problem == "PermissionError: [Errno 13] Permission denied"


def test_the_root_side_is_asked_again_as_soon_as_a_file_changes(machine, monkeypatch):
    monkeypatch.setattr(relay_module, "LOOK_EVERY", 0.01)
    asked = []

    async def scenario():
        shell = shell_for(None)
        worker = Worker(shell)
        async with fakes.root_side(
            machine.socket, fakes.reports(_root_answer(), asked)
        ):
            watch = asyncio.create_task(worker.watch_root_side())
            await eventually(lambda: worker.ready)
            assert shell.answer == _root_answer()
            await asyncio.sleep(0.1)
            assert len(asked) == 1  # nothing changed
            Path(remote_shell.KEYS_PATH).write_text("p256:BBBB ann\n")
            await eventually(lambda: len(asked) == 2)
            monkeypatch.setattr(relay_module, "ASK_EVERY", 0.05)
            Path(remote_shell.KEYS_PATH).write_text("p256:CCCC ann\n")
            await eventually(lambda: len(asked) >= 5)  # and at its own pace
            watch.cancel()

    run(scenario())


def test_sessions_that_cannot_be_counted_are_null(machine, monkeypatch):
    """And the root side is still asked."""
    monkeypatch.setattr(relay_module, "LOOK_EVERY", 0.01)
    looks = []
    monkeypatch.setattr(remote_shell, "session_ids", lambda: looks.append(1))

    async def scenario():
        shell = shell_for(None)
        watch = asyncio.create_task(Worker(shell).watch_root_side())
        await eventually(lambda: len(looks) > 3)
        assert shell.sessions is None and not watch.done()
        watch.cancel()

    run(scenario())


def test_what_is_watched():
    assert {path.removeprefix("/etc/fivenines_shell") for path in WATCHED} == {
        "",
        "/authorized_keys",
        "/off",
        "/config",
        "/machine_key",
        "/accounts",
        "/run/fivenines-shell/shell.sock",
    }


def test_a_change_during_the_question_asks_again(machine, monkeypatch):
    monkeypatch.setattr(relay_module, "LOOK_EVERY", 0.01)
    asked = []

    async def read():
        asked.append(1)
        if len(asked) == 1:
            Path(remote_shell.KEYS_PATH).write_text("p256:BBBB ann\n")
        return _root_answer(), None

    monkeypatch.setattr(relay_module, "read_root_side", read)

    async def scenario():
        watch = asyncio.create_task(Worker(shell_for(None)).watch_root_side())
        await eventually(lambda: len(asked) == 2)
        watch.cancel()

    run(scenario())


def test_a_question_without_an_answer_costs_no_line(machine, monkeypatch, lines):
    """The report says unknown; the line stays."""
    monkeypatch.setattr(relay_module, "LOOK_EVERY", 0.01)
    monkeypatch.setattr(relay_module, "ASK_AGAIN", 0.05)
    answers = [_root_answer(), None, None, {"state": "off", "reason": "turned_off"}]
    seen = []

    async def read():
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        return answer, None if answer else "PermissionError: denied"

    monkeypatch.setattr(relay_module, "read_root_side", read)
    monkeypatch.setattr(relay_module, "ASK_EVERY", 0.05)

    async def scenario():
        shell = shell_for(None, settings=Settings("localhost", 1, TOKEN))
        worker = Worker(shell)
        watch = asyncio.create_task(worker.watch_root_side())

        def note():
            state = (shell.answer and shell.answer["state"], worker.wanted() is None)
            if state not in seen:
                seen.append(state)
            return len(seen) == 4

        await eventually(note)
        watch.cancel()

    run(scenario())
    assert seen == [(None, True), ("ready", False), (None, False), ("off", True)]
    assert lines == [
        ("warn", "Remote shell: root side unknown: PermissionError: denied")
    ]


# --- the thread


def test_an_error_in_one_loop_never_ends_the_other(
    certificate, trusted, monkeypatch, lines
):
    monkeypatch.setattr(relay_module, "REST", 0.01)
    failed = []

    async def scenario(relay):
        shell = shell_for(None)
        worker = Worker(shell)

        async def watch_root_side():
            failed.append(1)
            raise ValueError("broken")

        monkeypatch.setattr(worker, "watch_root_side", watch_root_side)
        task = asyncio.create_task(worker.run())
        await eventually(lambda: len(failed) >= 3)
        assert not task.done() and shell.worker is worker
        # The line goes on after it: a configuration, and it is up.
        shell.settings, worker.ready = Settings("localhost", relay.port, TOKEN), True
        worker.wake()
        await eventually(lambda: shell.line.state == "up")
        before = len(failed)
        await eventually(lambda: len(failed) > before)
        assert shell.line.state == "up" and len(relay.links) == 1
        task.cancel()

    with_relay(certificate, scenario)
    assert ("error", "Remote shell: watch_root_side failed: ValueError: broken") in (
        lines
    )


def test_what_asyncio_would_print_is_a_debug_line(monkeypatch, lines):
    async def work(_worker, *_loops):
        asyncio.get_running_loop().call_exception_handler({"message": "Fatal error"})

    monkeypatch.setattr(Worker, "run", work)
    remote_shell_session.run(shell_for(None))
    assert lines == [("debug", "Remote shell: Fatal error")]


def test_a_wake_after_the_loop_ended_is_nothing():
    async def make():
        return Worker(shell_for(None))

    asyncio.run(make()).wake()


def test_from_the_configuration_to_the_line_and_the_report(
    certificate, trusted, machine, monkeypatch
):
    """The whole of it on its own thread, as the agent runs it: neither the
    configuration nor the report ever waits, even while the root side does."""
    monkeypatch.setenv("REMOTE_SHELL_DOMAIN", "localhost")
    monkeypatch.setattr(remote_shell, "unsupported_reason", lambda _user: None)
    monkeypatch.setattr(relay_module, "LOOK_EVERY", 0.01)
    asked = threading.Event()
    go_on = threading.Event()
    questions = []

    async def slow(reader, writer):
        asked.set()
        while not go_on.is_set():
            await asyncio.sleep(0.01)
        await fakes.reports(_root_answer(), questions)(reader, writer)

    async def scenario(relay):
        async with fakes.root_side(machine.socket, slow):
            os.mkdir(remote_shell.SESSIONS_PATH)
            Path(remote_shell.SESSIONS_PATH, f"{SID}.sock").touch()
            shell = RemoteShell({"groups": ["fivenines", "docker"]})
            await eventually(asked.is_set)
            section = {
                "relay": f"wss://localhost:{relay.port}",
                "token": TOKEN,
                "open": [str(uuid.UUID(int=1))],
            }
            started = time.monotonic()
            for _ in range(100):
                shell.configure({"remote_shell": section})
                assert shell.report() is None
            # gstack-timing-ok: 200 calls that wait for nothing
            assert time.monotonic() - started < 1
            go_on.set()
            await eventually(lambda: shell.line.state == "up" and shell.sessions)
            report = shell.report()
            assert report == {
                **READY,
                "agent_is_root": True,
                "sessions": 1,
                "line": {"state": "up", "for_s": 0, "error": None},
            }
            assert json.dumps(report)
            # The session it names reached the root side too.
            await eventually(lambda: b"\x80\x00\x00\x00\x10" in questions)
            shell.configure({})
            await eventually(lambda: shell.line.state == "off")
            thread = shell._thread
            monkeypatch.setattr(threading, "excepthook", lambda _args: None)
            shell.worker.loop.call_soon_threadsafe(sys.exit)
            await eventually(lambda: not thread.is_alive())

    with_relay(certificate, scenario)
