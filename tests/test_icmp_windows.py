"""icmp_windows.py against a fake iphlpapi: what the IP Helper API answers and
what the agent makes of it (#494). The real API is called by
test_icmp.test_a_real_ping_of_loopback and by the last test here, on the
Windows job."""

import ctypes
import socket
import struct
import sys
from types import SimpleNamespace

import pytest

from fivenines_agent import icmp_windows
from fivenines_agent.icmp_result import PingResult

INVALID = ctypes.c_void_p(-1).value


class FakeWindows:
    """iphlpapi and kernel32. `answers` holds, per request, (delay in s,
    status, round trip in ms, source or None for the target), or the error
    the call itself returns."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.now = 100.0
        self.error = 0
        self.events = {}
        self.sent_at = []
        self.closed = []
        self.buffers = {}
        # How many events are left, and requests whose wait fails.
        self.events_left = 99
        self.failed_waits = set()
        self.handle = 7
        for name in (
            "IcmpCreateFile",
            "Icmp6CreateFile",
            "IcmpCloseHandle",
            "IcmpSendEcho2",
            "Icmp6SendEcho2",
            "IcmpParseReplies",
            "Icmp6ParseReplies",
            "CreateEventW",
            "WaitForSingleObject",
            "CloseHandle",
        ):
            setattr(self, name, self._function(name))

    def _function(self, name):
        # A plain function takes restype and argtypes, as ctypes' do.
        def call(*args):
            return getattr(self, "_" + name)(*args)

        return call

    def _IcmpCreateFile(self):
        self.error = 5
        return self.handle

    _Icmp6CreateFile = _IcmpCreateFile

    def _IcmpCloseHandle(self, handle):
        self.closed.append(("icmp", handle))
        return 1

    def _CloseHandle(self, handle):
        self.closed.append(("event", handle))
        return 1

    def _CreateEventW(self, *_args):
        self.error = 8
        self.events_left -= 1
        return len(self.events) + 1 if self.events_left >= 0 else 0

    def _send(self, event, target, data, size, buffer, room, timeout):
        assert data[:size] == icmp_windows._PAYLOAD and room == len(buffer)
        self.timeout = timeout
        answer = self.answers.pop(0)
        self.sent_at.append(self.now)
        if isinstance(answer, int):
            self.error = answer
            return 0
        self.events[event] = (self.now + answer[0], answer, target, buffer)
        self.buffers[id(buffer)] = answer
        self.error = icmp_windows._IO_PENDING
        return 0

    def _IcmpSendEcho2(self, handle, event, _apc, _ctx, target, *rest):
        data, size, _options, buffer, room, timeout = rest
        target = socket.inet_ntoa(struct.pack("=I", target))
        return self._send(event, target, data, size, buffer, room, timeout)

    def _Icmp6SendEcho2(self, handle, event, _apc, _ctx, source, target, *rest):
        data, size, _options, buffer, room, timeout = rest
        assert source._obj.family == target._obj.family == 23
        target = socket.inet_ntop(socket.AF_INET6, bytes(target._obj.address))
        return self._send(event, target, data, size, buffer, room, timeout)

    def _WaitForSingleObject(self, event, milliseconds):
        if event in self.failed_waits:
            self.error = 6
            return 0xFFFFFFFF
        ends, answer, target, buffer = self.events[event]
        until = self.now + milliseconds / 1000
        if ends > until:
            self.now = until
            return icmp_windows._WAIT_TIMEOUT
        self.now = max(self.now, ends)
        _delay, status, round_trip, source = answer
        source = target if source in (None, "no reply") else source
        if ":" in source:
            reply = icmp_windows._Echo6Reply(status=status, round_trip=round_trip)
            reply.address.address[:] = socket.inet_pton(socket.AF_INET6, source)
        else:
            reply = icmp_windows._EchoReply(
                address=struct.unpack("=I", socket.inet_aton(source))[0],
                status=status,
                round_trip=round_trip,
            )
        ctypes.memmove(buffer, bytes(reply), ctypes.sizeof(reply))
        return 0

    def _IcmpParseReplies(self, buffer, size):
        _delay, status, _round_trip, source = self.buffers[id(buffer)]
        if source == "no reply":
            self.error = status
            return 0
        return 1

    _Icmp6ParseReplies = _IcmpParseReplies


@pytest.fixture
def windows(monkeypatch):
    def install(*answers):
        fake = FakeWindows(answers)
        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_k: fake, raising=False)
        monkeypatch.setattr(ctypes, "get_last_error", lambda: fake.error, raising=False)

        def sleep(seconds):
            fake.now += seconds

        monkeypatch.setattr(
            icmp_windows,
            "time",
            SimpleNamespace(perf_counter=lambda: fake.now, sleep=sleep),
        )
        return fake

    monkeypatch.setattr(icmp_windows, "_abandoned", [])
    return install


def ok(delay, round_trip, source=None):
    return delay, 0, round_trip, source


def test_three_replies(windows):
    fake = windows(ok(0.0004, 0), ok(0.0123, 12), ok(0.02, 12))
    result = icmp_windows.ping("10.0.0.1", 2.5)
    assert result.sent == 3 and not result.unreachable
    # The fraction the system does not give, never past its own millisecond:
    # the third was read 7 ms late.
    assert result.rtts == pytest.approx([0.4, 12.3, 13.0], abs=0.001)
    assert fake.timeout == 2500
    assert fake.sent_at == pytest.approx([100, 100.1004, 100.2127])
    assert fake.closed == [("icmp", 7), ("event", 1), ("event", 2), ("event", 3)]


def test_silence_takes_two_seconds_and_the_timeout(windows):
    silent = (5.0, 11010, 0, "no reply")
    fake = windows(silent, silent, silent)
    assert icmp_windows.ping("10.0.0.1", 5) == PingResult(3, [], False)
    assert fake.sent_at == pytest.approx([100, 101, 102])
    assert fake.now == pytest.approx(107)


@pytest.mark.parametrize("status", [11002, 11003, 11013])
def test_a_router_says_unreachable(windows, status):
    # It answers in the target's place: exit code 0 for ping.exe.
    windows(*[(0.001, status, 0, "10.0.0.254")] * 3)
    assert icmp_windows.ping("10.0.0.1", 1) == PingResult(3, [], True)


def test_a_reply_from_another_address_is_not_the_targets(windows):
    windows(*[ok(0.001, 1, "10.0.0.254")] * 3)
    assert icmp_windows.ping("10.0.0.1", 1) == PingResult(3, [], False)


def test_ipv6(windows):
    windows(ok(0.001, 1), (0.001, 11003, 0, "fd00::fe"), (1.0, 11010, 0, "no reply"))
    result = icmp_windows.ping("fd00::1", 1)
    assert (result.sent, len(result.rtts), result.unreachable) == (3, 1, True)


def test_no_route(windows):
    windows(1231, 1231, 1231)
    assert icmp_windows.ping("10.0.0.1", 1) == PingResult(0, [], True)


def test_what_breaks_on_this_machine_is_no_verdict(windows):
    fake = windows(87)
    with pytest.raises(OSError) as raised:
        icmp_windows.ping("10.0.0.1", 1)
    assert raised.value.errno == 87
    assert fake.closed == [("icmp", 7), ("event", 1)]
    # 11050 "general failure": no adapter up, a local firewall.
    windows(*[(0.001, 11050, 0, "no reply")] * 3)
    with pytest.raises(OSError):
        icmp_windows.ping("10.0.0.1", 1)
    windows((0.001, 11050, 0, "no reply"), ok(0.001, 1), ok(0.001, 1))
    assert len(icmp_windows.ping("10.0.0.1", 1).rtts) == 2


def test_no_event_left(windows):
    fake = windows()
    fake.events_left = 0
    with pytest.raises(OSError) as raised:
        icmp_windows.ping("10.0.0.1", 1)
    assert raised.value.errno == 8


def test_what_the_system_still_holds_is_never_freed(windows, capsys):
    never = (1e9, 0, 0, None)
    fake = windows(ok(0.001, 1), never, ok(0.001, 1))
    result = icmp_windows.ping("10.0.0.1", 1)
    assert (result.sent, len(result.rtts)) == (3, 2)
    assert fake.closed == []
    (kept,) = icmp_windows._abandoned
    assert len(kept.requests) == 3
    assert "still holds" in capsys.readouterr().out


@pytest.mark.parametrize("ended", [0, 2])
def test_what_the_system_never_ends_is_no_verdict(windows, ended):
    never = (1e9, 0, 0, None)
    silent = (1.0, 11010, 0, "no reply")
    windows(*[silent] * ended, *[never] * (3 - ended))
    with pytest.raises(OSError, match="never ended"):
        icmp_windows.ping("10.0.0.1", 1)
    # What a router said of the target stands.
    windows((0.001, 11003, 0, "10.0.0.254"), never, never)
    assert icmp_windows.ping("10.0.0.1", 1) == PingResult(3, [], True)


@pytest.mark.parametrize("breaks", ["event", "send", "wait", "buffer"])
def test_a_reply_wins_over_what_breaks_after_it(windows, monkeypatch, breaks):
    # The first reply comes after the second request, which breaks.
    fake = windows(ok(1.5, 1500), 87 if breaks == "send" else ok(0.5, 1))
    if breaks == "event":
        fake.events_left = 1
    if breaks == "wait":
        fake.failed_waits = {2}
    if breaks == "buffer":
        room = iter([ctypes.create_string_buffer(icmp_windows._BUFFER_BYTES)])
        monkeypatch.setattr(ctypes, "create_string_buffer", lambda _n: take(room))
    result = icmp_windows.ping("10.0.0.1", 2)
    assert result.sent == (2 if breaks == "wait" else 1)
    assert len(result.rtts) == 1 and not result.unreachable


def take(room):
    for one in room:
        return one
    raise MemoryError


def test_no_memory_for_the_buffer_leaks_no_event(windows, monkeypatch):
    fake = windows()
    monkeypatch.setattr(ctypes, "create_string_buffer", lambda _n: take([]))
    with pytest.raises(MemoryError):
        icmp_windows.ping("10.0.0.1", 1)
    made = 99 - fake.events_left
    assert fake.closed == [("icmp", 7)] + [("event", n + 1) for n in range(made)]


def test_what_the_system_gave_back_is_freed_by_the_next_ping(windows):
    # The second packet has no event, and the first is not answered.
    fake = windows(ok(7.5, 1), ok(0.001, 1), ok(0.001, 1), ok(0.001, 1))
    fake.events_left = 1
    with pytest.raises(OSError):
        icmp_windows.ping("10.0.0.1", 2)
    assert fake.closed == [] and len(icmp_windows._abandoned) == 1
    fake.now += 1
    fake.events_left = 3
    assert len(icmp_windows.ping("10.0.0.1", 2).rtts) == 3
    assert icmp_windows._abandoned == []
    assert fake.closed[:2] == [("icmp", 7), ("event", 1)]


def test_a_wait_that_fails_says_nothing_of_the_request(windows):
    fake = windows(ok(0.5, 1), ok(0.001, 1), ok(0.001, 1), ok(0.001, 1))
    fake.failed_waits = {1}
    with pytest.raises(OSError) as raised:
        icmp_windows.ping("10.0.0.1", 1)
    assert raised.value.errno == 6
    assert fake.closed == [] and len(icmp_windows._abandoned) == 1
    fake.failed_waits = set()
    fake.now += 1
    icmp_windows.ping("10.0.0.1", 1)
    assert icmp_windows._abandoned == []


def test_a_system_that_ends_nothing_is_not_asked_for_ever(windows, monkeypatch):
    monkeypatch.setattr(icmp_windows, "_MAX_ABANDONED", 2)
    never = (1e9, 0, 0, None)
    fake = windows(*[never] * 9)
    for _ in range(2):
        with pytest.raises(OSError, match="never ended"):
            icmp_windows.ping("10.0.0.1", 1)
    with pytest.raises(OSError, match="too many"):
        icmp_windows.ping("10.0.0.1", 1)
    assert len(fake.answers) == 3


@pytest.mark.parametrize("handle", [None, INVALID])
def test_the_api_that_refuses(windows, handle):
    windows().handle = handle
    assert icmp_windows.ping_refusal() == "the Windows ping API refused (error 5)"


def test_the_api_that_opens(windows):
    fake = windows()
    assert icmp_windows.ping_refusal() is None
    assert fake.closed == [("icmp", 7)]


def test_the_structures_have_windows_sizes():
    """64-bit Windows, the only one the agent is built for."""
    assert ctypes.sizeof(icmp_windows._EchoReply) == 40
    assert icmp_windows._EchoReply.data.offset == 16
    assert ctypes.sizeof(icmp_windows._Address6) == 26
    assert icmp_windows._Echo6Reply.status.offset == 28
    assert ctypes.sizeof(icmp_windows._SockAddr6) == 28


@pytest.mark.skipif(sys.platform != "win32", reason="the real IP Helper API")
def test_the_real_api_over_ipv6_and_without_a_reply():
    result = icmp_windows.ping("::1", 2)
    assert (result.sent, len(result.rtts)) == (3, 3)
    # TEST-NET-1, which nobody answers for.
    silent = icmp_windows.ping("192.0.2.1", 1)
    assert silent.rtts == []
