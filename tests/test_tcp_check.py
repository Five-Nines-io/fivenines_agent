"""tcp_connect: a real connection where one machine is enough (#494)."""

import errno
import socket
import struct
import threading
from contextlib import suppress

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


def test_a_target_that_cuts_at_once_was_open():
    """It accepted: some connections are reset before the agent looks."""
    with socket.create_server(("127.0.0.1", 0), backlog=64) as server:

        def serve():
            with suppress(OSError):
                while True:
                    taken, _ = server.accept()
                    # Close with a reset.
                    taken.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )
                    taken.close()

        threading.Thread(target=serve, daemon=True).start()
        port = server.getsockname()[1]
        results = [tcp_connect("127.0.0.1", port, 5) for _ in range(300)]
        assert [one for one in results if one.error is not None] == []


class FakeSocket:
    def __init__(self, error=None, info=b"", itself=False, address="10.0.0.1"):
        self.address = address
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
        assert target == (self.address, 80)
        if self.error is not None:
            raise self.error

    def getsockname(self):
        # The target's own port, used by another address of this machine.
        return (self.address if self.itself else "10.0.0.9", 80, 0, 0)

    def getpeername(self):
        raise OSError(errno.ENOTCONN, "the target already cut")

    def getsockopt(self, *_args):
        if isinstance(self.info, Exception):
            raise self.info
        return self.info


def connect(monkeypatch, address="10.0.0.1", **fake):
    one = FakeSocket(address=address, **fake)
    monkeypatch.setattr(tcp_check.socket, "socket", lambda *_a: one)
    return tcp_connect(address, 80, 2)


@pytest.mark.parametrize(
    "address, error, expected",
    [
        ("10.0.0.1", ConnectionRefusedError(), "refused"),
        ("10.0.0.1", TimeoutError(), "timeout"),
        ("10.0.0.1", OSError(errno.EHOSTUNREACH, "x"), "unreachable"),
        ("10.0.0.1", OSError(errno.ENETUNREACH, "x"), "unreachable"),
        # No address of this machine to reach it from.
        ("fd00::1", OSError(errno.EADDRNOTAVAIL, "x"), "unreachable"),
        # A firewall on the way: "administratively prohibited".
        ("fd00::1", OSError(errno.EACCES, "x"), "unreachable"),
    ],
)
def test_failures(monkeypatch, address, error, expected):
    monkeypatch.setattr(tcp_check, "is_windows", lambda: False)
    result = connect(monkeypatch, address, error=error)
    assert result == ConnectResult(error=expected)


@pytest.mark.parametrize(
    "address, code",
    [
        ("10.0.0.1", errno.EMFILE),
        # Every local port is taken, or the local firewall refuses.
        ("10.0.0.1", errno.EADDRNOTAVAIL),
        ("10.0.0.1", errno.EPERM),
        ("fd00::1", errno.EPERM),
        ("10.0.0.1", errno.EACCES),
        ("10.0.0.1", errno.ENETDOWN),
        ("fd00::1", errno.EAFNOSUPPORT),
    ],
)
def test_a_local_trouble_is_no_verdict(monkeypatch, address, code):
    with pytest.raises(OSError):
        connect(monkeypatch, address, error=OSError(code, "x"))


@pytest.mark.parametrize(
    "code", [errno.EACCES, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.ETIMEDOUT]
)
def test_a_socket_that_cannot_be_made_is_no_verdict(monkeypatch, code):
    def refuse(*_args):
        raise OSError(code, "x")

    monkeypatch.setattr(tcp_check, "is_windows", lambda: False)
    monkeypatch.setattr(tcp_check.socket, "socket", refuse)
    with pytest.raises(OSError):
        tcp_connect("fd00::1", 80, 2)


def test_the_firewall_of_a_windows_host_is_no_verdict(monkeypatch):
    # Windows has one code for "your own firewall refuses", over IPv6 too.
    monkeypatch.setattr(tcp_check, "is_windows", lambda: True)
    with pytest.raises(OSError):
        connect(monkeypatch, "fd00::1", error=OSError(errno.EACCES, "x"))


@pytest.mark.parametrize("error", [ConnectionResetError(), BrokenPipeError()])
def test_a_connection_already_cut_was_open(monkeypatch, error):
    assert connect(monkeypatch, error=error).error is None


@pytest.mark.parametrize("address", ["10.0.0.1", "fd00:0::1"])
def test_a_socket_connected_to_itself_is_a_closed_port(monkeypatch, address):
    result = connect(monkeypatch, address, itself=True)
    assert result == ConnectResult(error="refused")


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
