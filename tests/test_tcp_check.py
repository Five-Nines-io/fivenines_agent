"""tcp_connect: a real connection where one machine is enough (#494)."""

import errno
import socket
import struct

import pytest

from fivenines_agent import tcp_check
from fivenines_agent.tcp_check import ConnectResult, tcp_connect


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
def test_a_port_that_listens(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.create_server((address, 0), family=family) as server:
        result = tcp_connect(address, server.getsockname()[1], 2)
    assert result.error is None
    assert 0 <= result.rtt_ms < 2000


def test_a_port_nobody_listens_on():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
    # Windows sends the first packet three times over two seconds.
    assert tcp_connect("127.0.0.1", port, 5) == ConnectResult(error="refused")


class FakeSocket:
    def __init__(self, error=None, info=None, itself=False):
        self.error = error
        self.info = info
        self.itself = itself

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def settimeout(self, seconds):
        assert seconds == 2

    def connect(self, target):
        assert target == ("10.0.0.1", 80)
        if self.error is not None:
            raise self.error

    def getsockname(self):
        return ("10.0.0.1", 80) if self.itself else ("10.0.0.9", 40000)

    def getpeername(self):
        return ("10.0.0.1", 80)

    def getsockopt(self, *_args):
        if isinstance(self.info, Exception):
            raise self.info
        return self.info


def connect(monkeypatch, **fake):
    monkeypatch.setattr(tcp_check.socket, "socket", lambda *_a: FakeSocket(**fake))
    return tcp_connect("10.0.0.1", 80, 2)


@pytest.mark.parametrize(
    "error, expected",
    [
        (ConnectionRefusedError(), "refused"),
        (ConnectionResetError(), "refused"),
        (TimeoutError(), "timeout"),
        (OSError(errno.EHOSTUNREACH, "x"), "unreachable"),
        (OSError(errno.ENETUNREACH, "x"), "unreachable"),
    ],
)
def test_failures(monkeypatch, error, expected):
    assert connect(monkeypatch, error=error) == ConnectResult(error=expected)


def test_a_local_trouble_is_no_verdict(monkeypatch):
    with pytest.raises(OSError):
        connect(monkeypatch, error=OSError(errno.EMFILE, "x"))


def test_a_socket_connected_to_itself_is_a_closed_port(monkeypatch):
    assert connect(monkeypatch, itself=True) == ConnectResult(error="refused")


def tcp_info(rtt_us, retransmits=0):
    info = bytearray(104)
    struct.pack_into("=I", info, 68, rtt_us)
    struct.pack_into("=I", info, 100, retransmits)
    return bytes(info)


@pytest.mark.parametrize(
    "info, kernels",
    [
        (tcp_info(655), True),
        (tcp_info(0), False),
        # The first packet was lost: the kernel timed the second alone.
        (tcp_info(655, 1), False),
        (tcp_info(655)[:50], False),
        # Past what the agent saw: not this connection's.
        (tcp_info(20000), False),
        (OSError("no"), False),
    ],
)
def test_the_kernel_times_the_handshake(monkeypatch, info, kernels):
    monkeypatch.setattr(tcp_check.socket, "TCP_INFO", 11, raising=False)
    ticks = iter([5.0, 5.008])
    monkeypatch.setattr(tcp_check.time, "perf_counter", lambda: next(ticks))
    result = connect(monkeypatch, info=info)
    assert result.rtt_ms == pytest.approx(0.655 if kernels else 8.0)


def test_without_tcp_info_the_agents_clock(monkeypatch):
    monkeypatch.delattr(tcp_check.socket, "TCP_INFO", raising=False)
    ticks = iter([5.0, 5.008])
    monkeypatch.setattr(tcp_check.time, "perf_counter", lambda: next(ticks))
    assert connect(monkeypatch).rtt_ms == pytest.approx(8.0)
