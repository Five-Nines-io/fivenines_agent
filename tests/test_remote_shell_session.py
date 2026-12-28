"""The remote shell's sessions, between a relay and a root side of our own
(remote_shell_fakes.py). The WebSockets, TLS and the unix sockets are real; the
root side is what the test says, message by message."""

import asyncio
import os
import shutil
import socket
import ssl
import struct
import tempfile
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from websockets.exceptions import ConnectionClosed

from fivenines_agent import remote_shell
from fivenines_agent import remote_shell_relay as relay_module
from fivenines_agent import remote_shell_session as session_module
from fivenines_agent.remote_shell import LineState, Settings
from fivenines_agent.remote_shell_relay import Worker
from fivenines_agent.remote_shell_session import Pace, Sessions
from fivenines_agent.shell.storage import STORED, Storage
from tests import remote_shell_fakes as fakes

RINGING = fakes.RAILS["collect"]["config_ringing"]["remote_shell"]
TOKEN = RINGING["token"]
SID = RINGING["open"][0]
MESSAGES = {v["name"]: bytes.fromhex(v["hex"]) for v in fakes.ENVELOPES["accepted"]}
START = (0x80, uuid.UUID(SID).bytes)
MACHINE, RECORDING = b"\x01", b"\x02"
CONNECTED, LOST, DIAL, HANG_UP = 0x83, 0x84, 0x85, 0x86
FRAME = MESSAGES["first frame of the page"]
ACK = MESSAGES["ack"]


def ids(count, first=1):
    return [str(uuid.UUID(int=n)) for n in range(first, first + count)]


async def eventually(true, within=5):
    async with asyncio.timeout(within):
        while not true():
            await asyncio.sleep(0.005)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    return fakes.make_certificate(tmp_path_factory.mktemp("relay"))


@pytest.fixture(autouse=True)
def place(certificate, monkeypatch):
    """The agent trusts our relay, finds our root side, and never waits long
    between two dials."""
    context = ssl.create_default_context(cafile=str(certificate))
    monkeypatch.setattr(relay_module, "_get_ssl_context", lambda: context)
    # The relay and the root side work on the agent's thread here: its share of a
    # processor, which has its own tests, would count them.
    monkeypatch.setattr(relay_module, "SHARE", 1000)
    directory = Path(tempfile.mkdtemp(prefix="rs"))  # short: a unix socket's path
    (directory / "sessions").mkdir()
    monkeypatch.setattr(remote_shell, "SOCKET_PATH", str(directory / "shell.sock"))
    monkeypatch.setattr(remote_shell, "SESSIONS_PATH", str(directory / "sessions"))
    waits = []

    def uniform(low, high):
        waits.append((low, high))
        return 0

    monkeypatch.setattr(relay_module, "_random", SimpleNamespace(uniform=uniform))
    yield SimpleNamespace(directory=directory, waits=waits)
    shutil.rmtree(directory)


@pytest.fixture
def lines(monkeypatch):
    said = []
    monkeypatch.setattr(
        session_module, "log", lambda m, level="info": said.append((level, m))
    )
    return said


class Root:
    """The root side's end of one session."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    async def read(self):
        async with asyncio.timeout(5):
            kind, size = struct.unpack("!BI", await self.reader.readexactly(5))
            return kind, await self.reader.readexactly(size)

    def write(self, kind, content=b""):
        self.writer.write(fakes.message(kind, content))

    def carry(self, message):
        """A message of the relay's envelope."""
        self.write(message[0], message[1:])

    def hang_up(self, which, code=1000, reason=b""):
        self.write(HANG_UP, which + struct.pack("!H", code) + reason)

    async def dial(self, which):
        self.write(DIAL, which)
        assert await self.read() == (CONNECTED, which)

    async def lost(self, which):
        kind, content = await self.read()
        assert (kind, content[:1]) == (LOST, which)
        return int.from_bytes(content[1:3], "big"), content[3:].decode()

    async def gone(self):
        """Read what is left, until the agent has left."""
        async with asyncio.timeout(5):
            try:
                return await self.reader.read()
            except ConnectionError:
                return b""


class World:
    """An agent's sessions, a relay and a root side."""

    def __init__(self, relay):
        self.relay = relay
        self.roots = asyncio.Queue()
        self.stopping = False
        self.shell = SimpleNamespace(
            settings=Settings("localhost", relay.port, TOKEN),
            configs=1,
            stopping=lambda: self.stopping,
            line=LineState("off", 0.0),
        )
        self.worker = Worker(self.shell)
        self.sessions = Sessions(self.worker)
        self.release = asyncio.Event()

    async def answer(self, reader, writer):
        self.roots.put_nowait(Root(reader, writer))
        await self.release.wait()

    async def root(self):
        async with asyncio.timeout(5):
            return await self.roots.get()

    async def started(self, session_id=SID):
        """A session just asked for, as the root side sees it."""
        self.sessions.open(session_id)
        root = await self.root()
        assert await root.read() == (0x80, uuid.UUID(session_id).bytes)
        return root

    async def link(self, count=1):
        """The relay's end of its newest connection, the *count*th."""
        await eventually(lambda: len(self.relay.links) == count)
        return self.relay.links[-1]

    def configure(self, settings):
        self.shell.settings = settings
        self.shell.configs += 1
        self.worker.wake()

    @property
    def paths(self):
        return [request.path for request in self.relay.requests]


@asynccontextmanager
async def open_world(certificate, at="shell.sock"):
    async with fakes.FakeRelay(certificate).serve() as relay:
        world = World(relay)
        path = str(Path(remote_shell.SOCKET_PATH).parent / at)
        async with fakes.root_side(path, world.answer):
            try:
                yield world
            finally:
                world.release.set()
                for task in list(world.sessions._tasks.values()):
                    task.cancel()
                    await asyncio.wait([task])


def play(certificate, scenario, **kwargs):
    async def body():
        async with asyncio.timeout(20):
            async with open_world(certificate, **kwargs) as world:
                await scenario(world)

    asyncio.run(body())


# --- a session, from the start to the end


def test_a_session_from_the_first_dial_to_the_end(certificate, lines):
    """The order of the contract: /machine, then /recording once the signature
    is accepted. Every message arrives as it was sent, on its own side."""

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        page = await world.link()
        root.carry(MESSAGES["hello"])
        assert await page.recv() == MESSAGES["hello"]
        await page.send(MESSAGES["request"])
        assert await root.read() == (2, MESSAGES["request"][1:])

        await root.dial(RECORDING)
        disk = await world.link(2)
        assert world.paths == [f"/machine/{SID}", f"/recording/{SID}"]
        for request in world.relay.requests:
            assert request.headers["Authorization"] == f"Bearer {TOKEN}"
            assert "Origin" not in request.headers
        await disk.send(MESSAGES["stored nothing yet"])
        assert await root.read() == (0x22, bytes(8))
        root.carry(MESSAGES["recording data"])
        root.carry(FRAME)
        assert await disk.recv() == MESSAGES["recording data"]
        assert await page.recv() == FRAME

        root.hang_up(MACHINE, 1000, b"closed")
        await page.wait_closed()
        assert (page.close_code, page.close_reason) == (1000, "closed")
        end = MESSAGES["recording end, the program exited"]
        root.carry(end)
        assert await disk.recv() == end
        await disk.close(1000)
        assert await root.lost(RECORDING) == (1000, "")
        root.hang_up(RECORDING)
        root.writer.close()
        await eventually(lambda: not world.sessions._tasks)
        world.sessions.open(SID)  # both the line and /collect name it
        assert not world.sessions._tasks

    play(certificate, scenario)
    assert lines == [
        ("info", f"Remote shell: session {SID} asked for"),
        ("info", f"Remote shell: session {SID} over"),
    ]


@pytest.mark.parametrize(
    "which, message",
    [
        (MACHINE, b"\x7f" + b"of tomorrow"),
        (MACHINE, b"\x10" + bytes(65535)),
        (MACHINE, b"\x1f"),
        (MACHINE, b"\x30"),
        (RECORDING, b"\x20" + bytes(65535)),
        (RECORDING, b"\x2f"),
    ],
)
def test_any_type_is_carried_both_ways(certificate, which, message):
    """Known or not, up to the largest message there is, down to a type alone."""

    async def scenario(world):
        root = await world.started()
        await root.dial(which)
        link = await world.link()
        await link.send(message)
        assert await root.read() == (message[0], message[1:])
        root.carry(message)
        assert await link.recv() == message

    play(certificate, scenario)


@pytest.mark.parametrize(
    "which, message",
    [
        (MACHINE, b"\x80" + START[1]),
        (MACHINE, b"\x86\x01\x03\xe8"),
        (MACHINE, b"\xff"),
        (MACHINE, MESSAGES["stored"]),
        (RECORDING, FRAME),
        (MACHINE, "text"),
        (RECORDING, b""),
    ],
)
def test_a_message_that_may_not_come_there_ends_the_connection(
    certificate, which, message
):
    """The relay can never speak for the agent on the root side's socket."""

    async def scenario(world):
        root = await world.started()
        await root.dial(which)
        link = await world.link()
        await link.send(message)
        assert await root.lost(which) == (1008, "not_allowed")
        await link.wait_closed()
        assert link.close_code == 1008

    play(certificate, scenario)


def test_a_message_too_big_is_said_as_such(certificate):
    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        await (await world.link()).send(b"\x10" + bytes(65536))
        code, _reason = await root.lost(MACHINE)
        assert code == 1009

    play(certificate, scenario)


@pytest.mark.parametrize(
    "code, reason",
    [(4003, "ended_by_admin"), (4002, ""), (1001, ""), (4999, "\u00e9" * 61)],
)
def test_the_code_and_the_reason_reach_the_root_side(certificate, code, reason):
    """Whatever the relay delivered before closing arrives first."""

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        await link.send(FRAME)
        await link.send(ACK)
        await link.close(code, reason)
        assert await root.read() == (0x10, FRAME[1:])
        assert await root.read() == (0x11, ACK[1:])
        assert await root.lost(MACHINE) == (code, reason)

    play(certificate, scenario)


# --- connections that drop


def test_nothing_waits_for_a_connection_that_is_down(certificate):
    """What the root side sent before it knew of the loss is thrown away: older
    bytes first would end the session."""

    async def scenario(world):
        root = await world.started()
        root.carry(FRAME)  # before any connection
        await root.dial(MACHINE)
        (await world.link()).transport.abort()
        assert await root.lost(MACHINE) == (1006, "")
        root.carry(FRAME)
        await root.dial(MACHINE)
        root.carry(ACK)
        assert await (await world.link(2)).recv() == ACK

    play(certificate, scenario)


def test_what_waited_for_a_connection_goes_with_it(certificate, monkeypatch):
    send = relay_module.Link.send
    waiting = []

    async def scenario(world):
        async def full(link, message):
            waiting.append(message)
            if len(world.relay.links) == 1:  # the first one reads nothing
                await asyncio.Event().wait()
            await send(link, message)

        monkeypatch.setattr(relay_module.Link, "send", full)
        root = await world.started()
        await root.dial(MACHINE)
        for _ in range(3):
            root.carry(FRAME)
        await eventually(lambda: waiting)
        (await world.link()).transport.abort()
        await root.lost(MACHINE)
        await root.dial(MACHINE)
        root.carry(ACK)
        assert await (await world.link(2)).recv() == ACK

    play(certificate, scenario)


def test_the_two_connections_do_not_drop_together(certificate):
    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        page = await world.link()
        await root.dial(RECORDING)
        await (await world.link(2)).close(4001)
        assert await root.lost(RECORDING) == (4001, "")
        root.carry(FRAME)
        assert await page.recv() == FRAME

    play(certificate, scenario)


def test_a_dial_is_tried_until_it_works(certificate, place, monkeypatch):
    """At the contract's pace. The root side hears nothing of the failures."""
    slept, sleep = [], asyncio.sleep

    async def no_sleep(seconds):
        slept.append(seconds)
        await sleep(0)

    async def scenario(world):
        world.relay.statuses = [(503, [("Retry-After", "7")]), (429, [])]
        world.relay.statuses += [(404, [("Retry-After", "9999")])] * 5
        root = await world.started()
        with monkeypatch.context() as patch:
            patch.setattr(session_module.asyncio, "sleep", no_sleep)
            await root.dial(MACHINE)
        assert len(world.paths) == 8

    play(certificate, scenario)
    assert place.waits == [
        (0, 0),
        (0.125, 0.25),
        (0.25, 0.5),
        (0.5, 1),
        (1, 2),
        (2, 4),
        (2.5, 5),
        (2.5, 5),
    ]
    assert 7 in slept and 60 in slept and max(slept) == 60


def test_the_waits_start_over_after_a_connection_that_lasted(
    certificate, place, monkeypatch
):
    """And not before: a relay that takes and drops is not dialled in a loop."""

    async def scenario(world):
        root = await world.started()
        for count, steady in ((1, 60), (2, 60), (3, 0), (4, 60)):
            monkeypatch.setattr(session_module, "STEADY", steady)
            await root.dial(MACHINE)
            await (await world.link(count)).close(4002)
            assert await root.lost(MACHINE) == (4002, "")

    play(certificate, scenario)
    assert place.waits == [(0, 0), (0.125, 0.25), (0.25, 0.5), (0, 0)]


def test_a_refused_token_waits_for_another(certificate):
    async def scenario(world):
        world.relay.statuses = [(401, [])]
        root = await world.started()
        root.write(DIAL, MACHINE)
        await eventually(lambda: len(world.paths) == 1)
        await asyncio.sleep(0.05)
        assert len(world.paths) == 1
        world.configure(world.shell.settings._replace(token="newer"))
        assert await root.read() == (CONNECTED, MACHINE)
        assert world.relay.requests[1].headers["Authorization"] == "Bearer newer"

    play(certificate, scenario)


def test_a_token_that_comes_during_the_refused_dial_is_used(certificate, monkeypatch):
    """At once: no other configuration may come before the next /collect."""
    real = relay_module.dial

    async def scenario(world):
        newer = world.shell.settings._replace(token="newer")

        async def refused(*_args):
            monkeypatch.setattr(relay_module, "dial", real)
            world.configure(newer)
            raise relay_module.DialFailed("http_401")

        monkeypatch.setattr(relay_module, "dial", refused)
        root = await world.started()
        await root.dial(MACHINE)
        [request] = world.relay.requests
        assert request.headers["Authorization"] == "Bearer newer"

    play(certificate, scenario)


def test_a_dial_that_breaks_is_tried_again(certificate, monkeypatch, lines):
    """Out of threads for the name's lookup, say: it passes. An error is said
    when it changes, not at each try."""
    real = relay_module.dial
    errors = ["no thread"] * 3 + ["no memory"] * 2

    async def scenario(world):
        async def broken(*args):
            if errors:
                raise RuntimeError(errors.pop(0))
            return await real(*args)

        monkeypatch.setattr(relay_module, "dial", broken)
        root = await world.started()
        await root.dial(MACHINE)

    play(certificate, scenario)
    said = [(level, line[-9:]) for level, line in lines if "RuntimeError" in line]
    assert said == [
        ("error", "no thread"),
        ("debug", "no thread"),
        ("debug", "no thread"),
        ("error", "no memory"),
        ("debug", "no memory"),
    ]
    assert f"Remote shell: /machine/{SID}: RuntimeError: no thread" in lines[1][1]


def test_a_session_outlives_the_configuration_it_came_from(certificate):
    """The key gone closes the line; only a 4003 ends a session."""

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        world.configure(None)
        (await world.link()).transport.abort()
        await root.lost(MACHINE)
        await root.dial(MACHINE)
        assert world.relay.requests[1].headers["Authorization"] == f"Bearer {TOKEN}"

    play(certificate, scenario)


def test_the_root_side_can_stop_a_dial(certificate, monkeypatch):
    async def scenario(world):
        never = asyncio.Event()
        dials = []

        async def dial(_settings, path, *_budget):
            dials.append(path)
            try:
                await never.wait()
            finally:
                dials.append("stopped")

        root = await world.started()
        with monkeypatch.context() as patch:
            patch.setattr(relay_module, "dial", dial)
            root.write(DIAL, MACHINE)
            root.write(DIAL, MACHINE)  # at it already
            await eventually(lambda: dials)
            root.hang_up(MACHINE)
            root.hang_up(RECORDING)  # nothing there
            await eventually(lambda: len(dials) > 1)
            assert dials == [f"/machine/{SID}", "stopped"]
        await root.dial(MACHINE)

    play(certificate, scenario)


def test_a_dial_right_behind_the_end_of_another(certificate, monkeypatch):
    """The three messages arrive together, the first dial is still at it."""
    real = relay_module.dial
    dials = []

    async def scenario(world):
        async def dial(*args):
            dials.append(args[1])
            if len(dials) == 1:
                await asyncio.Event().wait()
            return await real(*args)

        monkeypatch.setattr(relay_module, "dial", dial)
        root = await world.started()
        root.write(DIAL, MACHINE)
        await eventually(lambda: dials)
        root.hang_up(MACHINE)
        await root.dial(MACHINE)
        assert len(dials) == 2

    play(certificate, scenario)


def test_a_dial_that_is_stopped_leaves_no_connection(certificate):
    """Stopped while the relay has not answered the upgrade yet."""
    asked, left = asyncio.Event(), asyncio.Event()

    async def silent(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        asked.set()
        await reader.read()
        left.set()
        writer.close()

    async def scenario(world):
        server = await asyncio.start_server(
            silent, "127.0.0.1", 0, ssl=world.relay.context
        )
        port = server.sockets[0].getsockname()[1]
        world.configure(world.shell.settings._replace(port=port))
        root = await world.started()
        root.write(DIAL, MACHINE)
        await asyncio.wait_for(asked.wait(), 5)
        root.hang_up(MACHINE)
        await asyncio.wait_for(left.wait(), 1)
        server.close()

    play(certificate, scenario)


def test_a_connection_that_was_hung_up_can_be_opened_again(certificate, monkeypatch):
    """What ended the first one, and its last delay, are not the second one's."""
    monkeypatch.setattr(session_module, "GOODBYE", 0.05)

    async def scenario(world):
        root = await world.started()
        await root.dial(RECORDING)
        root.hang_up(RECORDING)
        await (await world.link()).wait_closed()
        await root.dial(RECORDING)
        link = await world.link(2)
        await asyncio.sleep(0.1)
        root.carry(MESSAGES["recording data"])
        assert await link.recv() == MESSAGES["recording data"]

    play(certificate, scenario)


def test_a_connection_can_be_opened_again_while_it_is_up(certificate):
    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        old = await world.link()
        await root.dial(MACHINE)  # no word of the loss of the first
        await old.wait_closed()
        root.carry(FRAME)
        assert await (await world.link(2)).recv() == FRAME

    play(certificate, scenario)


# --- what the agent holds is bounded


def slow_relay(monkeypatch):
    """The relay's end reads nothing: what is sent to it stays in the agent."""

    async def full(_link, _message):
        await asyncio.Event().wait()

    monkeypatch.setattr(relay_module.Link, "send", full)


@pytest.mark.parametrize("which, most", [(MACHINE, 1 << 19), (RECORDING, 1 << 22)])
def test_a_relay_that_reads_nothing_costs_a_bounded_memory(
    certificate, monkeypatch, which, most
):
    """Past what the root side may have on its way, the connection is dropped,
    and with it what waited."""
    slow_relay(monkeypatch)
    message = (b"\x10" if which == MACHINE else b"\x20") + bytes(65535)

    async def scenario(world):
        root = await world.started()
        await root.dial(which)
        for _ in range(most // len(message)):
            root.carry(message)
        await asyncio.sleep(0.1)
        assert world.relay.links[0].state.name == "OPEN"
        for _ in range(3):
            root.carry(message)
        assert await root.lost(which) == (1006, "")

    play(certificate, scenario)


def test_a_relay_that_reads_late_gets_the_whole_recording(certificate, monkeypatch):
    """All that the root side may keep, on a connection that reads nothing, then
    again on the next one."""
    kept, file, reads, given = Storage(), os.urandom(fakes.KEPT), asyncio.Event(), []
    kept.add(0.0, file)
    kept.finish(1)
    send, give = relay_module.Link.send, session_module.Wire.send

    async def late(link, message):
        await reads.wait()
        await send(link, message)

    monkeypatch.setattr(relay_module.Link, "send", late)
    monkeypatch.setattr(
        session_module.Wire, "send", lambda *a: given.append(a[1]) or give(*a)
    )

    async def scenario(world):
        root = await world.started()
        for count in 1, 2:
            given.clear()
            await root.dial(RECORDING)
            messages = kept.read(bytes([STORED]) + bytes(8))
            for message in messages:
                root.carry(message)
            await eventually(lambda: len(given) == len(messages))
            await asyncio.sleep(0.1)
            link = await world.link(count)
            assert link.state.name == "OPEN"
            if count == 1:
                link.transport.abort()
                assert await root.lost(RECORDING) == (1006, "")
                kept.lost()
        reads.set()
        assert [await link.recv() for _ in messages] == messages
        assert b"".join(message[9:] for message in messages[:-1]) == file

    play(certificate, scenario)


def test_what_waits_is_sent_before_the_close(certificate, monkeypatch):
    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        for _ in range(4):
            root.carry(FRAME)
        root.hang_up(MACHINE, 1000)
        root.hang_up(MACHINE, 4000)  # the first one counts
        root.carry(ACK)  # and nothing after it
        received = [message async for message in link]
        assert received == [FRAME] * 4
        assert link.close_code == 1000

    play(certificate, scenario)


def test_a_close_never_waits_for_long(certificate, monkeypatch):
    slow_relay(monkeypatch)
    monkeypatch.setattr(session_module, "GOODBYE", 0.05)

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        root.carry(FRAME)
        root.hang_up(MACHINE)
        await link.wait_closed()
        assert link.close_code == 1006

    play(certificate, scenario)


def test_nothing_the_relay_says_after_the_end_reaches_the_root_side(
    certificate, monkeypatch
):
    slow_relay(monkeypatch)
    monkeypatch.setattr(session_module, "GOODBYE", 0.2)

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        root.carry(FRAME)  # holds the close back
        root.hang_up(MACHINE)
        await asyncio.sleep(0.05)
        await link.send(FRAME)
        await link.wait_closed()
        root.write(DIAL, RECORDING)
        assert await root.read() == (CONNECTED, RECORDING)

    play(certificate, scenario)


@pytest.mark.parametrize(
    "code, reason, expected",
    [
        (4003, b"ended", (4003, "ended")),
        (1006, b"\xff", (1000, "")),
        (0, b"", (1000, "")),
        (5000, b"", (1000, "")),
        (4003, ("\u00e9" * 100).encode(), (4003, "\u00e9" * 61)),
    ],
)
def test_a_close_is_always_one_that_can_be_sent(certificate, code, reason, expected):
    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        root.hang_up(MACHINE, code, reason)
        await link.wait_closed()
        assert (link.close_code, link.close_reason) == expected

    play(certificate, scenario)


def test_what_the_agent_does_not_know_is_ignored(certificate):
    """A local type of tomorrow, a third WebSocket, contents of another size."""

    async def scenario(world):
        root = await world.started()
        for kind in (0x80, 0x81, 0x82, CONNECTED, LOST, 0x87, 0xFF):
            root.write(kind, MACHINE)
        for content in (b"", b"\x00", b"\x03", b"\x01\x01"):
            root.write(DIAL, content)
        for content in (b"", b"\x01", b"\x01\x03", b"\x03\x03\xe8"):
            root.write(HANG_UP, content)
        await root.dial(MACHINE)
        assert world.paths == [f"/machine/{SID}"]

    play(certificate, scenario)


def test_a_message_too_long_ends_the_session(certificate, lines):
    async def scenario(world):
        root = await world.started()
        root.writer.write(struct.pack("!BI", 0x10, 65536))
        await root.gone()
        await eventually(lambda: not world.sessions._tasks)

    play(certificate, scenario)
    assert lines[-1][1].endswith("over: Refused: a message too long")


def test_a_root_side_that_asks_for_nothing_is_left(certificate, monkeypatch):
    monkeypatch.setattr(session_module, "IDLE", 0.05)

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        await asyncio.sleep(0.2)
        assert world.sessions._tasks  # it holds a connection
        root.hang_up(MACHINE)
        assert await root.gone() == b""
        await eventually(lambda: not world.sessions._tasks)

    play(certificate, scenario)


# --- a relay that stopped answering


@pytest.fixture
def quick_pings(monkeypatch):
    monkeypatch.setattr(session_module, "PING_EVERY", 0.05)
    monkeypatch.setattr(session_module, "PATIENCE", 0.2)
    monkeypatch.setattr(session_module, "PATIENCE_SENDING", 1.0)


def test_a_relay_that_answers_is_kept(certificate, quick_pings):
    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        await asyncio.sleep(0.5)  # ten pings
        root.carry(FRAME)
        assert await (await world.link()).recv() == FRAME

    play(certificate, scenario)


@pytest.mark.parametrize("sending, least, most", [(False, 0.15, 0.9), (True, 0.9, 5)])
def test_a_silent_relay_is_dropped(certificate, quick_pings, sending, least, most):
    """Later when something is on its way: the ping waits behind it. The time
    counts from the last thing the relay said."""

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        link.transport.pause_reading()  # the cable is there, and nothing answers
        since = time.monotonic()
        if sending:
            root.carry(FRAME)
        assert await root.lost(MACHINE) == (1006, "")
        assert least < time.monotonic() - since < most

    play(certificate, scenario)


def test_a_ping_that_cannot_even_leave(certificate, quick_pings, monkeypatch):
    async def stuck(_link):
        await asyncio.Event().wait()

    monkeypatch.setattr(relay_module.Link, "ping", stuck)

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        assert await root.lost(MACHINE) == (1006, "")

    play(certificate, scenario)


def test_small_messages_never_cost_an_honest_relay_its_connection(
    certificate, monkeypatch
):
    """TLS adds more to an `ack` than the ack itself is."""
    monkeypatch.setattr(session_module, "TLS_MAX_BYTES", 20_000)

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        for _ in range(3000):
            await link.send(ACK)
            assert await root.read() == (ACK[0], ACK[1:])

    play(certificate, scenario)


def test_what_tls_keeps_for_itself_is_bounded(certificate, monkeypatch):
    monkeypatch.setattr(session_module, "TLS_MAX_BYTES", 50_000)

    async def scenario(world):
        world.relay.context.num_tickets = 2000
        root = await world.started()
        root.write(DIAL, MACHINE)
        with pytest.raises(TimeoutError):  # dialled again and again, never up
            async with asyncio.timeout(0.5):
                await root.read()
        world.relay.context.num_tickets = 2
        assert await root.read() == (CONNECTED, MACHINE)

    play(certificate, scenario)


def acks(count, first=0):
    return [ACK[:1] + struct.pack("!Q", n) for n in range(first, first + count)]


def least(count, connections=1):
    """The seconds *count* acks take. Not waited for: what goes at once, and the
    last piece of each connection, 186 of them at most."""
    return (count - 200 - 186 * connections) / 2000 - 0.05


async def in_a_hurry(link, messages):
    """All of them, as fast as the relay can."""
    for number, message in enumerate(messages):
        await link.send(message)
        if number % 100 == 0:
            await asyncio.sleep(0)  # the agent's turn, on the same loop


def test_a_flood_of_small_messages_is_only_slowed(certificate, quick_pings):
    """None lost, each in its turn. What waits is no silence: the connection
    stays, though the agent's pings are answered behind it."""

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        since = time.monotonic()
        flood = asyncio.create_task(in_a_hurry(link, acks(3000)))
        for message in acks(3000):
            assert await root.read() == (message[0], message[1:])
        assert time.monotonic() - since > least(3000)
        await flood
        assert len(world.relay.links) == 1

    play(certificate, scenario)


def test_the_connections_share_one_allowance(certificate):
    async def scenario(world):
        links = []
        roots = []
        for count, session_id in enumerate(ids(4), 1):
            roots.append(await world.started(session_id))
            await roots[-1].dial(MACHINE)
            links.append(await world.link(count))
        since = time.monotonic()
        floods = [asyncio.create_task(in_a_hurry(i, acks(700))) for i in links]
        for root in roots:
            for message in acks(700):
                assert await root.read() == (message[0], message[1:])
        assert time.monotonic() - since > least(4 * 700, 4)
        await asyncio.gather(*floods)

    play(certificate, scenario)


def test_a_flood_on_one_connection_does_not_hold_the_others(certificate):
    """They read in turn. Counted in messages of the flood, not in seconds: a slow
    machine changes nothing."""
    taken, passed = [], []

    async def scenario(world):
        noisy = await world.started()
        await noisy.dial(MACHINE)
        flood = asyncio.create_task(in_a_hurry(await world.link(), acks(6000)))
        quiet = await world.started(ids(1)[0])
        await quiet.dial(MACHINE)
        link = await world.link(2)

        async def swallow():
            while True:
                taken.append(await noisy.read())

        swallowing = asyncio.create_task(swallow())
        await asyncio.sleep(0.3)
        for _ in range(3):
            before = len(taken)
            await link.send(ACK)
            assert await quiet.read() == (ACK[0], ACK[1:])
            passed.append(len(taken) - before)
        assert len(taken) < 6000  # the flood still goes on
        assert max(passed) < 1000  # a few pieces of it, of 186 each
        swallowing.cancel()
        flood.cancel()

    play(certificate, scenario)


def test_a_connection_keeps_its_turn(certificate, monkeypatch):
    """What the others take while it waits does not put it off."""
    links = []
    made = relay_module.Link.connection_made

    def seen(link, transport):
        links.append(link)
        made(link, transport)

    monkeypatch.setattr(relay_module.Link, "connection_made", seen)

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        reading = relay_module.Reading()
        monkeypatch.setattr(relay_module, "_reading", reading)
        since = time.monotonic()
        reading.due = since + 0.3
        await (await world.link()).send(ACK)
        await eventually(lambda: links[0]._turn is not None)
        reading.took(4000)  # two seconds of it, for others that came after
        assert await root.read() == (ACK[0], ACK[1:])
        assert 0.25 < time.monotonic() - since < 1.5

    play(certificate, scenario)


def test_a_paste_is_not_slowed(certificate):
    """1 MB in frames of 32 KB."""

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        frames = [FRAME[:1] + bytes([n]) * 32767 for n in range(32)]
        since = time.monotonic()
        paste = asyncio.create_task(in_a_hurry(link, frames))
        for frame in frames:
            assert await root.read() == (frame[0], frame[1:])
        assert time.monotonic() - since < 1
        await paste

    play(certificate, scenario)


def test_a_root_side_that_reads_late_gets_everything(certificate, monkeypatch):
    """What came for it waits here, bounded, then in TCP."""
    links = []
    made = relay_module.Link.connection_made

    def seen(link, transport):
        links.append(link)
        made(link, transport)

    monkeypatch.setattr(relay_module.Link, "connection_made", seen)

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        root.reader._transport.pause_reading()
        frames = [FRAME[:1] + bytes([n]) * 60000 for n in range(100)]
        flood = asyncio.create_task(in_a_hurry(link, frames))
        await eventually(lambda: links[0].recv_messages.paused)
        await asyncio.sleep(0.3)
        waiting = len(links[0]._unread)
        assert waiting <= 1 << 19
        assert not links[0].transport.is_reading()
        await asyncio.sleep(0.2)
        assert len(links[0]._unread) == waiting
        root.reader._transport.resume_reading()
        for frame in frames:
            assert await root.read() == (frame[0], frame[1:])
        await flood

    play(certificate, scenario)


def test_a_root_side_that_does_not_read_is_no_silence_of_the_relay(
    certificate, quick_pings
):
    """The answers to our pings wait behind what it does not take."""

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        root.reader._transport.pause_reading()
        frames = [FRAME[:1] + bytes([n]) * 60000 for n in range(100)]
        flood = asyncio.create_task(in_a_hurry(link, frames))
        await asyncio.sleep(1)
        root.reader._transport.resume_reading()
        for frame in frames:
            assert await root.read() == (frame[0], frame[1:])
        await flood
        await asyncio.sleep(0.3)
        assert len(world.relay.links) == 1 and link.state.name == "OPEN"

    play(certificate, scenario)


def test_a_relay_has_its_time_once_the_root_side_reads_again(monkeypatch):
    """The root side did not read for longer than a relay may be silent, and
    something was sent meanwhile: the relay still gets the time to answer."""
    monkeypatch.setattr(session_module, "PING_EVERY", 0.05)
    monkeypatch.setattr(session_module, "PATIENCE_SENDING", 0.5)
    dropped = []

    async def scenario():
        loop = asyncio.get_running_loop()
        link = SimpleNamespace(
            loop=loop,
            heard=loop.time(),
            recv_messages=SimpleNamespace(paused=True),
            transport=SimpleNamespace(abort=lambda: dropped.append(loop.time())),
        )

        def answer():
            link.heard = loop.time()

        async def ping():
            if not link.recv_messages.paused:
                loop.call_later(0.1, answer)

        link.ping = ping
        wire = session_module.Wire(SimpleNamespace(id=SID), 1)
        wire._wrote = loop.time() + 0.01
        pings = asyncio.create_task(wire._keep_alive(link))
        await asyncio.sleep(0.8)
        link.recv_messages.paused = False
        await asyncio.sleep(0.4)
        pings.cancel()

    asyncio.run(scenario())
    assert dropped == []


@pytest.mark.parametrize("cut", ["reset", "closed", "dialled again"])
def test_a_connection_lost_in_the_middle_of_a_flood(
    certificate, lines, monkeypatch, cut
):
    """By the relay, in two ways, or by the root side that dials again: what was
    read arrived once and in order, what was waiting is lost with the connection,
    and nothing is given to one that is over. The agent holds after three pieces
    and the cut comes then: neither side has to be faster than the other."""
    broken, links, pieces, ends = [], [], [], []
    made = relay_module.Link.connection_made
    give = relay_module.Link._give
    recv_into = relay_module.Socket.recv_into

    def seen(link, transport):
        links.append(link)
        made(link, transport)

    def read(sock, *args):
        size = recv_into(sock, *args)
        if not size:
            ends.append(sock)
        return size

    def turn(now):
        return now if len(pieces) < 3 else now + 3600

    def given(link, data):
        pieces.append(len(data))
        give(link, data)

    monkeypatch.setattr(relay_module.Link, "connection_made", seen)
    monkeypatch.setattr(relay_module.Socket, "recv_into", read)

    async def scenario(world):
        asyncio.get_running_loop().set_exception_handler(
            lambda _loop, context: broken.append(context)
        )
        root = await world.started()
        await root.dial(MACHINE)
        link, agent = await world.link(), links[0]
        held = relay_module.Reading()
        held.turn = turn
        monkeypatch.setattr(relay_module.Link, "_give", given)
        monkeypatch.setattr(relay_module, "_reading", held)
        await in_a_hurry(link, acks(1000))  # three pieces hold 558 at most
        got = [await root.read()]
        await eventually(lambda: agent._later is not None)
        assert agent._unread
        await in_a_hurry(link, acks(1000, 1000))  # behind it, not read at all

        whole = sum(pieces) // (2 + len(ACK))  # the acks read before the cut
        held.turn = lambda now: now  # for the next connection, and for "closed"
        if cut == "dialled again":
            root.write(DIAL, MACHINE)
        elif cut == "reset":
            linger = struct.pack("ii", 1, 0)
            sock = link.transport.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
            link.transport.abort()
        else:
            link.transport.abort()
            await eventually(lambda: ends)
            agent._turn = 0  # it learns of it by reading on
            agent._feed()
        while (message := await root.read())[0] == ACK[0]:
            got.append(message)
        assert message[0] == (CONNECTED if cut == "dialled again" else LOST)
        assert got == [(ack[0], ack[1:]) for ack in acks(len(got))]
        if cut == "closed":  # what it read before it learnt of it arrived too
            assert whole <= len(got) < 2000
        elif cut == "reset":
            assert len(got) == whole
        else:  # and what was on its way to the root side is lost too
            assert len(got) <= whole

        await eventually(lambda: agent.state.name == "CLOSED")
        assert not agent._unread  # nothing of it is kept
        agent._turn = 0
        agent._feed()  # the turn it was waiting for comes all the same
        if cut != "dialled again":
            await root.dial(MACHINE)
        after = acks(1, 5000)[0]
        await (await world.link(2)).send(after)
        assert await root.read() == (after[0], after[1:])

    play(certificate, scenario)
    assert all(level == "info" for level, _ in lines)
    assert broken == []


def test_the_limits_of_a_session():
    """As they ship: the tests shorten them."""
    assert session_module.TLS_MAX_BYTES == 1024 * 1024
    assert session_module.TLS_GIVES_BACK == 4
    assert session_module.WAITING_MAX == {1: 512 * 1024, 2: 4096 * 1024}
    assert session_module.GOODBYE == session_module.JOIN_TIMEOUT == 10
    assert session_module.IDLE == 60
    assert (session_module.SESSIONS_MAX, session_module.STARTS_MAX) == (10, 64)
    assert session_module.REMEMBERED == 600
    assert (session_module.PING_EVERY, session_module.PATIENCE) == (15, 10)
    assert session_module.PATIENCE_SENDING == 60


# --- which sessions


def test_a_restarted_agent_takes_the_sessions_back(certificate, place, lines):
    """By the socket of each, without a word first, and with the token of the
    first configuration that comes."""
    (place.directory / "sessions" / "x.sock").touch()

    async def scenario(world):
        settings, world.shell.settings = world.shell.settings, None
        watching = asyncio.create_task(world.sessions.watch())
        root = await world.root()
        root.write(DIAL, MACHINE)
        await asyncio.sleep(0.05)
        assert world.paths == []  # no token yet
        world.configure(settings._replace(open=(SID,)))  # open: not started again
        assert await root.read() == (CONNECTED, MACHINE)
        assert world.paths == [f"/machine/{SID}"]
        assert len(world.sessions._tasks) == 1
        watching.cancel()

    play(certificate, scenario, at=f"sessions/{SID}.sock")
    assert lines[0] == ("info", f"Remote shell: session {SID} taken back")


@pytest.mark.parametrize("asked_for", [False, True])
def test_a_session_given_just_before_the_restart_is_taken_back(
    certificate, place, monkeypatch, asked_for
):
    """Its socket comes after the first look, and the root side refused to start it
    again. Once: one that was taken back and is over is not taken back again."""
    monkeypatch.setattr(session_module, "LOOK_EVERY", 0.01)
    path = place.directory / "sessions" / f"{SID}.sock"
    late = path.with_name("late")

    async def scenario(world):
        looks, pauses = [], []
        there, pause = remote_shell.session_ids, world.sessions.worker.pause

        async def says_how_long(limit, woken):
            pauses.append(limit)
            await pause(limit, woken)

        world.sessions.worker.pause = says_how_long
        monkeypatch.setattr(
            remote_shell, "session_ids", lambda: looks.append(1) or there()
        )
        if asked_for:
            world.sessions._known[SID] = time.monotonic()
        watching = asyncio.create_task(world.sessions.watch())
        await eventually(lambda: len(looks) > 2)
        assert world.roots.empty()
        late.rename(path)
        root = await world.root()
        await root.dial(MACHINE)
        root.writer.close()
        await eventually(lambda: not world.sessions._tasks)
        seen = len(looks)
        await eventually(lambda: len(looks) > seen + 2)
        assert world.roots.empty()
        # Then the agent knows all that it holds.
        later = SimpleNamespace(monotonic=lambda: time.monotonic() + 60)
        monkeypatch.setattr(session_module, "time", later)
        await asyncio.sleep(0.05)
        seen = len(looks)
        world.configure(world.shell.settings)
        await asyncio.sleep(0.05)
        assert len(looks) == seen and pauses[-1] is None
        watching.cancel()

    play(certificate, scenario, at="sessions/late")


def test_the_configuration_opens_a_session(certificate):
    async def scenario(world):
        watching = asyncio.create_task(world.sessions.watch())
        await asyncio.sleep(0.02)
        assert world.roots.empty()
        world.configure(world.shell.settings._replace(open=(SID,)))
        assert await (await world.root()).read() == START
        world.configure(world.shell.settings)  # level-triggered: named again
        await asyncio.sleep(0.05)
        assert world.roots.empty()
        watching.cancel()

    play(certificate, scenario)


def test_the_configuration_counts_when_the_sessions_cannot_be_listed(
    certificate, monkeypatch
):
    monkeypatch.setattr(remote_shell, "session_ids", lambda: None)

    async def scenario(world):
        world.configure(world.shell.settings._replace(open=(SID,)))
        watching = asyncio.create_task(world.sessions.watch())
        assert await (await world.root()).read() == START
        watching.cancel()

    play(certificate, scenario)


def test_the_line_opens_a_session(certificate):
    async def ring(link):
        await link.send(MESSAGES["open"])
        await link.send(MESSAGES["open"][:-1])  # not an id
        await link.wait_closed()

    async def scenario(world):
        world.relay.scripts = [ring, fakes.hold]
        world.worker.ready = True
        line = asyncio.create_task(world.worker.hold_line())
        root = await world.root()
        assert await root.read() == (0x80, MESSAGES["open"][1:])
        assert world.roots.empty()
        line.cancel()

    play(certificate, scenario)


@pytest.mark.parametrize("hung_up", [MACHINE, RECORDING, None])
def test_an_id_is_started_once_unless_the_root_side_crashed(certificate, hung_up):
    """`hang up` alone is a refusal: the id is open, or there is no room. Only
    /machine's is an end."""

    async def scenario(world):
        root = await world.started()
        if hung_up:
            root.hang_up(hung_up)
        root.writer.close()
        await eventually(lambda: not world.sessions._tasks)
        world.sessions.open(SID)
        assert bool(world.sessions._tasks) is (hung_up != MACHINE)

    play(certificate, scenario)


def test_a_crash_of_the_root_side_closes_its_connections(certificate):
    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        await root.dial(RECORDING)
        await world.link(2)
        root.writer.close()
        for link in world.relay.links:
            await link.wait_closed()
            assert link.close_code == 1000
        await eventually(lambda: not world.sessions._tasks)

    play(certificate, scenario)


def test_an_id_is_forgotten_after_a_while(certificate, monkeypatch):
    async def scenario(world):
        root = await world.started()
        root.hang_up(MACHINE)
        root.writer.close()
        await eventually(lambda: not world.sessions._tasks)
        monkeypatch.setattr(session_module, "REMEMBERED", 0)
        world.sessions.open(SID)
        assert list(world.sessions._tasks) == [SID]

    play(certificate, scenario)


def test_an_agent_that_stops_takes_no_new_session(certificate):
    """/collect gives it to the next one. What it carries goes on to the end."""

    async def scenario(world):
        root = await world.started()
        world.stopping = True
        world.sessions.open(ids(1)[0])
        assert list(world.sessions._tasks) == [SID]
        await root.dial(MACHINE)

    play(certificate, scenario)


def test_so_many_sessions_at_once_and_no_more(certificate):
    async def scenario(world):
        for session_id in ids(40):
            world.sessions.open(session_id)
        assert list(world.sessions._tasks) == ids(10)

    play(certificate, scenario)


def test_a_relay_that_rings_without_end_starts_few_sessions(
    certificate, lines, monkeypatch
):
    """Nobody answers here: without a bound each id would cost a connection and
    two lines of log."""

    async def scenario(world):
        Path(remote_shell.SOCKET_PATH).unlink()
        for session_id in ids(200):
            world.sessions.open(session_id)
            await eventually(lambda: not world.sessions._tasks)
        world.sessions.open(SID)
        assert not world.sessions._tasks
        assert len(world.sessions._known) <= 64
        said = "a session is not started, 64 were in the last 600 seconds"
        assert lines[-1] == ("error", f"Remote shell: {said}")
        world.sessions._said_full -= 600
        world.sessions.open(SID)
        monkeypatch.setattr(session_module, "REMEMBERED", 0)  # later
        world.sessions.open(SID)
        assert world.sessions._tasks
        await eventually(lambda: not world.sessions._tasks)

    play(certificate, scenario)
    assert len(lines) == 2 * 65 + 2  # it says that once in ten minutes
    assert "over: FileNotFoundError" in lines[-1][1]


def test_a_root_side_that_cannot_be_reached_in_time(certificate, monkeypatch, lines):
    monkeypatch.setattr(session_module, "JOIN_TIMEOUT", 0.01)

    async def never(_path):
        await asyncio.Event().wait()

    async def scenario(world):
        monkeypatch.setattr(session_module.asyncio, "open_unix_connection", never)
        world.sessions.open(SID)
        await eventually(lambda: not world.sessions._tasks)

    play(certificate, scenario)
    assert lines[-1][1].startswith(f"Remote shell: session {SID} over: TimeoutError")


def test_an_error_in_a_session_ends_that_one_alone(certificate, monkeypatch, lines):
    async def scenario(world):
        good = await world.started()
        with monkeypatch.context() as patch:

            async def broken(_session, _fresh):
                raise ValueError("broken\nline")

            patch.setattr(session_module.Session, "run", broken)
            world.sessions.open(ids(1)[0])
            await eventually(lambda: len(world.sessions._tasks) == 1)
        await good.dial(MACHINE)

    play(certificate, scenario)
    assert any(line.endswith("over: ValueError: broken line") for _, line in lines)


def test_a_root_side_that_leaves_while_a_message_waits_for_it(
    certificate, monkeypatch, lines
):
    """It read nothing for a while, so give() waits for room in its socket. It
    leaves with bytes unread: the wait ends with an error, always."""
    waiting, raised = [], []
    real = session_module.Session.give

    async def give(session, message):
        waiting.append(session)
        try:
            await real(session, message)
        except BaseException as e:
            raised.append(e)
            raise
        waiting.pop()

    monkeypatch.setattr(session_module.Session, "give", give)

    def is_stuck():
        return (
            waiting and waiting[0]._writer.transport.get_write_buffer_size() > 1 << 16
        )

    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        root.reader._transport.pause_reading()
        frames = [FRAME[:1] + bytes(60000)] * 20
        flood = asyncio.create_task(in_a_hurry(link, frames))
        await eventually(is_stuck)
        root.writer.transport.abort()
        await eventually(lambda: not world.sessions._tasks)
        await asyncio.wait_for(link.wait_closed(), 5)
        await asyncio.gather(flood, return_exceptions=True)

    play(certificate, scenario)
    assert raised == [] and waiting == []
    assert lines[-1] == ("info", f"Remote shell: session {SID} over")


def test_a_root_side_that_leaves_while_the_relay_speaks(certificate):
    async def scenario(world):
        root = await world.started()
        await root.dial(MACHINE)
        link = await world.link()
        root.writer.transport.abort()
        with pytest.raises(ConnectionClosed):
            while True:  # large, and in turn with the agent, on the same loop
                await link.send(FRAME + bytes(60000))
                await asyncio.sleep(0)
        await eventually(lambda: not world.sessions._tasks)

    play(certificate, scenario)


def test_the_waits_are_the_contracts(monkeypatch):
    """At once, then 0.25 s doubling to 5 s, each between half and whole."""
    monkeypatch.setattr(
        relay_module, "_random", SimpleNamespace(uniform=lambda low, high: (low, high))
    )
    pace = Pace()
    assert [high for _, high in (pace.next() for _ in range(8))] == [
        0,
        0.25,
        0.5,
        1,
        2,
        4,
        5,
        5,
    ]
