"""icmp.py: a ping from an unprivileged account (#494).

test_a_real_ping_* send real packets to loopback, whatever the system (the
Windows job runs them through the IP Helper API). The command's outputs are
what each version really printed (iputils of Debian 11 to 13 and sid, BusyBox
1.38), run as `LC_ALL=C ping -n -c 3 -W 2 -- ADDRESS`.
"""

import errno
import socket
import struct
import subprocess
import time
from types import SimpleNamespace

import pytest

from fivenines_agent import icmp
from fivenines_agent.icmp_result import PingResult, PingUnavailable

# --- Real packets ---


def kernel_lets_us_ping():
    """Linux, with this account inside net.ipv4.ping_group_range (the CI job
    opens it)."""
    if icmp.is_windows():
        return False
    try:
        icmp._open_socket(icmp._V4).close()
    except PermissionError:
        return False
    return True


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
def test_a_real_ping_of_loopback(monkeypatch, address):
    assert icmp.ping_refusal() is None
    limit = 2000
    if kernel_lets_us_ping():
        # Through the kernel's socket and nothing else, and timed by the
        # kernel: the agent's thread runs 30 ms after each packet.
        limit = 20
        monkeypatch.setattr(icmp, "run_privileged", None)
        poll = icmp.select.poll

        class LatePoll:
            def __init__(self):
                self.poller = poll()
                self.register = self.poller.register

            def poll(self, milliseconds):
                ready = self.poller.poll(milliseconds)
                time.sleep(0.03)
                return ready

        monkeypatch.setattr(
            icmp, "select", SimpleNamespace(poll=LatePoll, POLLIN=1, POLLERR=8)
        )
    result = icmp.ping(address, 2)
    assert (result.sent, len(result.rtts), result.unreachable) == (3, 3, False)
    assert all(0 <= rtt < limit for rtt in result.rtts)


@pytest.mark.parametrize("family", [icmp._V4, icmp._V6])
def test_the_socket_hears_what_routers_say(family):
    if kernel_lets_us_ping():
        with icmp._open_socket(family) as sock:
            assert sock.getsockopt(family.level, family.recverr) == 1


# --- The kernel's socket, faked: what a LAN cannot show on demand ---


class FakeSocket:
    """An ICMP socket whose network is `answer(sequence, packet)`: a list of
    (delay, kind, value) for each request sent. Time is the test's."""

    def __init__(self, clock, answer, source="10.0.0.1", stamp=True):
        self.clock = clock
        self.answer = answer
        self.source = source
        self.stamp = stamp
        self.arrivals = []
        self.sent_at = []
        self.closed = False
        # The error the next call returns, as the kernel does once an ICMP
        # error came, until SO_ERROR is read.
        self.soft_error = None
        # The kind of datagram that never stops coming, and how many came.
        self.flood = None
        self.flooded = 0

    def sendto(self, packet, address):
        assert address == ("10.0.0.1", 0) or address == ("fd00::1", 0)
        if self.soft_error is not None:
            raise self.soft_error
        sequence = struct.unpack("!H", packet[6:8])[0]
        got = self.answer(sequence, packet)
        if isinstance(got, OSError):
            raise got
        self.sent_at.append(self.clock.now)
        for delay, kind, value in got:
            self.arrivals.append((self.clock.now + delay, kind, value))
        self.arrivals.sort(key=lambda one: one[0])

    def _next(self, *kinds):
        for one in self.arrivals:
            if one[0] <= self.clock.now and one[1] in kinds:
                self.arrivals.remove(one)
                return one
        raise BlockingIOError

    def recvmsg(self, _size, _ancillary, flags=0):
        if self.flood == flags:
            self.flooded += 1
            assert self.flooded < 100_000, "it reads for ever"
            self.clock.now += 0.0001
            return b"junk", [], flags, (self.source, 0)
        if flags == icmp._MSG_ERRQUEUE:
            _at, _kind, value = self._next("error")
            self.soft_error = OSError(errno.EHOSTUNREACH, "an earlier packet")
            return b"", [value, (99, 99, b"")], flags, ("0.0.0.0", 0)
        at, kind, value = self._next("reply", "raise")
        if kind == "raise":
            raise value
        data, source = value
        ancillary = [(1, 2, b"")]
        if self.stamp:
            wall = int((at + self.clock.wall_offset) * 1_000_000_000)
            ancillary.append(
                (
                    socket.SOL_SOCKET,
                    icmp._SO_TIMESTAMPNS,
                    struct.pack("=qq", *divmod(wall, 1_000_000_000)),
                )
            )
        return data, ancillary, 0, (source or self.source, 0)

    def getsockopt(self, level, name):
        assert (level, name) == (socket.SOL_SOCKET, socket.SO_ERROR)
        self.soft_error = None
        return 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed = True


class Clock:
    def __init__(self):
        self.now = 1000.0
        self.wall_offset = 1_700_000_000.0
        # How late the agent's thread runs once a packet arrived.
        self.late = 0.0


@pytest.fixture
def network(monkeypatch):
    """network(answer, address=...) pings through a FakeSocket."""
    clock = Clock()
    made = SimpleNamespace(clock=clock, socket=None)

    class Poll:
        def register(self, sock, _events):
            self.sock = sock

        def poll(self, milliseconds):
            arrivals = self.sock.arrivals
            if self.sock.flood is not None:
                return [1]
            until = clock.now + milliseconds / 1000
            if arrivals and arrivals[0][0] <= until:
                clock.now = max(clock.now, arrivals[0][0]) + clock.late
                return [1]
            clock.now = until
            return []

    monkeypatch.setattr(icmp, "is_windows", lambda: False)
    monkeypatch.setattr(icmp, "select", SimpleNamespace(poll=Poll, POLLIN=1, POLLERR=8))
    monkeypatch.setattr(
        icmp,
        "time",
        SimpleNamespace(
            monotonic=lambda: clock.now,
            time_ns=lambda: int((clock.now + clock.wall_offset) * 1_000_000_000),
        ),
    )

    def run(answer, address="10.0.0.1", timeout=2, flood=None, **options):
        made.socket = FakeSocket(clock, answer, source=address, **options)
        made.socket.flood = flood
        monkeypatch.setattr(icmp, "_open_socket", lambda _family: made.socket)
        result = icmp.ping(address, timeout)
        assert made.socket.closed
        return result

    made.ping = run
    return made


def reply(packet, kind=0, **changes):
    """What the target sends back for a request."""
    data = bytes([kind]) + packet[1:8] + changes.get("token", packet[8:16]) + bytes(48)
    return data, changes.get("source")


def recverr(code, origin, icmp_type, icmp_code, level=0, kind=11):
    value = struct.pack("=IBBBBII", code, origin, icmp_type, icmp_code, 0, 0, 0)
    return level, kind, value


UNREACHABLE = recverr(errno.EHOSTUNREACH, 2, 3, 1)


def test_three_replies_are_not_waited_on(network):
    result = network.ping(lambda _s, p: [(0.0004, "reply", reply(p))])
    assert result.sent == 3 and not result.unreachable
    assert result.rtts == pytest.approx([0.4, 0.4, 0.4], abs=0.001)
    first, second, third = network.socket.sent_at
    assert second - first == pytest.approx(0.1, abs=0.01)
    assert third - second == pytest.approx(0.1, abs=0.01)


def test_no_reply_takes_two_seconds_and_the_timeout(network):
    start = network.clock.now
    result = network.ping(lambda _s, _p: [], timeout=5)
    assert result == PingResult(3, [], False)
    assert network.socket.sent_at == pytest.approx([start, start + 1, start + 2])
    # The worst case of the contract: 7 s.
    assert network.clock.now - start == pytest.approx(7, abs=0.01)


def test_one_reply_of_three(network):
    result = network.ping(
        lambda s, p: [(0.002, "reply", reply(p))] if s == 2 else [], timeout=1
    )
    assert result.sent == 3
    assert result.rtts == pytest.approx([2.0], abs=0.001)


def test_a_reply_counts_until_its_own_timeout(network):
    """Each request has the whole timeout, whatever the others do."""
    late = {1: 2.5, 2: 2.9, 3: 3.1}
    result = network.ping(lambda s, p: [(late[s], "reply", reply(p))], timeout=3)
    assert result.rtts == pytest.approx([2500, 2900], abs=0.01)


def test_only_the_target_answers_for_itself(network):
    def answer(_sequence, packet):
        return [
            (0.001, "reply", reply(packet, source="10.0.0.254")),
            (0.001, "reply", reply(packet, token=b"\0" * 8)),
            (0.001, "reply", (b"\0" * 10, None)),
            (0.001, "reply", reply(packet, kind=8)),
        ]

    assert network.ping(answer, timeout=1) == PingResult(3, [], False)


def test_a_duplicate_counts_once(network):
    result = network.ping(lambda _s, p: [(0.001, "reply", reply(p))] * 2)
    assert len(result.rtts) == 3


def test_the_kernel_times_the_reply(network):
    """The agent's thread runs 8 ms late: the round trip does not show it."""
    network.clock.late = 0.008
    result = network.ping(lambda _s, p: [(0.0002, "reply", reply(p))])
    assert result.rtts == pytest.approx([0.2, 0.2, 0.2], abs=0.001)


@pytest.mark.parametrize("options", [{"stamp": False}, {}])
def test_without_a_usable_kernel_time_the_agents_clock_is_used(network, options):
    if not options:
        # The wall clock went back an hour while the packet travelled.
        def answer(_s, packet):
            network.clock.wall_offset -= 3600
            return [(0.003, "reply", reply(packet))]

    else:

        def answer(_s, packet):
            return [(0.003, "reply", reply(packet))]

    result = network.ping(answer, **options)
    assert result.rtts == pytest.approx([3.0, 3.0, 3.0], abs=0.001)


def test_a_reply_that_waited_for_the_agents_thread_still_counts(network):
    """The thread wakes up after the timeout, the packet came before it."""
    network.clock.late = 3.0
    result = network.ping(lambda s, p: [(0.5, "reply", reply(p))], timeout=1)
    assert len(result.rtts) == 3


@pytest.mark.parametrize(
    "error, told",
    [
        (UNREACHABLE, True),
        (recverr(errno.ENETUNREACH, 2, 3, 0), True),
        # Nobody answers the ARP request: this host says so.
        (recverr(errno.EHOSTUNREACH, 1, 0, 0), True),
        (recverr(errno.EHOSTUNREACH, 2, 11, 0), True),  # time to live exceeded
        (recverr(errno.EMSGSIZE, 2, 3, 4), False),  # fragmentation needed
        (recverr(errno.EMSGSIZE, 1, 0, 0), False),
        (recverr(errno.EPROTO, 2, 12, 0), False),
    ],
)
def test_what_the_network_says(network, error, told):
    start = network.clock.now
    result = network.ping(lambda _s, _p: [(0.001, "error", error)])
    assert result == PingResult(3, [], told)
    assert network.clock.now - start == pytest.approx(4, abs=0.01)


def test_an_unreachable_then_a_reply_is_a_pass(network):
    result = network.ping(
        lambda s, p: (
            [(0.001, "error", UNREACHABLE)]
            if s == 1
            else [
                (0.001, "raise", OSError(errno.EHOSTUNREACH, "x")),
                (0.001, "reply", reply(p)),
            ]
        )
    )
    assert result.unreachable and len(result.rtts) == 2


def test_ipv6(network):
    def answer(sequence, packet):
        assert packet[0] == 128
        if sequence == 3:
            return [(0.001, "error", recverr(113, 3, 1, 3, 41, 25))]
        return [(0.001, "reply", reply(packet, kind=129))]

    result = network.ping(answer, address="fd00::1")
    assert (result.sent, len(result.rtts), result.unreachable) == (3, 2, True)


def test_no_route(network):
    result = network.ping(lambda _s, _p: OSError(errno.ENETUNREACH, "no route"))
    assert result == PingResult(0, [], True)


@pytest.mark.parametrize(
    "address, code",
    [
        ("10.0.0.1", errno.EADDRNOTAVAIL),
        ("10.0.0.1", errno.ENETDOWN),
        ("fd00::1", errno.ENETDOWN),
        ("10.0.0.1", errno.ENOBUFS),
    ],
)
def test_this_machines_trouble_is_no_verdict(network, address, code):
    with pytest.raises(OSError) as raised:
        network.ping(lambda *_: OSError(code, "x"), address=address)
    assert raised.value.errno == code


def test_no_address_to_reach_an_ipv6_target_from(network):
    result = network.ping(
        lambda *_: OSError(errno.EADDRNOTAVAIL, "x"), address="fd00::1"
    )
    assert result == PingResult(0, [], True)


@pytest.mark.parametrize("flood", [0, icmp._MSG_ERRQUEUE])
def test_a_flood_does_not_hold_a_ping(network, flood):
    result = network.ping(lambda *_: [], timeout=1, flood=flood)
    assert result == PingResult(3, [], False)
    # Two seconds between the packets, one for the last, and what one read
    # takes past each end.
    assert network.clock.now - 1000 < 4


def test_the_route_goes_away_halfway(network):
    result = network.ping(
        lambda s, p: (
            [(0.001, "reply", reply(p))]
            if s == 1
            else OSError(errno.ENETUNREACH, "down")
        )
    )
    assert (result.sent, len(result.rtts), result.unreachable) == (1, 1, True)


@pytest.mark.parametrize("code", [errno.ENETDOWN, errno.EPERM])
def test_a_send_that_breaks_after_a_reply_keeps_the_reply(network, code):
    # The first reply, 2.5 s after its request, comes once sending stopped.
    result = network.ping(
        lambda s, p: [(2.5, "reply", reply(p))] if s == 1 else OSError(code, "x"),
        timeout=3,
    )
    assert (result.sent, len(result.rtts), result.unreachable) == (1, 1, False)


@pytest.mark.parametrize(
    "code", [errno.EPERM, errno.EACCES, errno.ENOMEM, errno.ENOBUFS]
)
def test_a_reply_this_machine_cannot_read_is_no_verdict(network, code):
    with pytest.raises(OSError) as raised:
        network.ping(lambda *_: [(0.001, "raise", OSError(code, "x"))])
    assert raised.value.errno == code
    # Before a reply, or after one: the reply is there.
    for broken_at, sent in ((0.001, 1), (0.5, 2)):
        result = network.ping(
            lambda s, p: (
                [
                    (broken_at, "raise", OSError(code, "x")),
                    (0.002, "reply", reply(p)),
                ]
                if s == 1
                else []
            )
        )
        assert (result.sent, len(result.rtts)) == (sent, 1)


@pytest.mark.parametrize(
    "address, code",
    [
        ("10.0.0.1", errno.ECONNREFUSED),
        ("10.0.0.1", errno.EMSGSIZE),
        ("10.0.0.1", errno.EPROTO),
        ("fd00::1", errno.EACCES),
    ],
)
def test_what_a_routers_message_leaves_on_the_socket_is_not_ours(
    network, address, code
):
    left = [(0.001, "raise", OSError(code, "x"))]
    assert network.ping(lambda *_: left, address=address) == PingResult(3, [], False)


def test_a_send_that_breaks_after_no_reply_is_no_verdict(network):
    with pytest.raises(OSError):
        network.ping(lambda s, _p: [] if s == 1 else OSError(errno.ENETDOWN, "x"))
    assert network.socket.closed


def test_a_local_firewall_is_not_the_targets_failure(network):
    with pytest.raises(PermissionError):
        network.ping(lambda _s, _p: PermissionError(errno.EPERM, "firewall"))
    assert network.socket.closed


# --- Which way a ping goes ---


@pytest.fixture
def on_linux(monkeypatch):
    monkeypatch.setattr(icmp, "is_windows", lambda: False)


def refuse_socket(monkeypatch, code):
    def refused(*_args):
        raise OSError(code, "refused")

    monkeypatch.setattr(icmp.socket, "socket", refused)


def command(monkeypatch, output, found=("ping",)):
    """The system has the commands `found`, and they print `output`."""
    ran = []

    def run(argv, **options):
        ran.append((argv, options))
        if isinstance(output, Exception):
            raise output
        return SimpleNamespace(stdout=output.encode())

    monkeypatch.setattr(
        icmp.shutil, "which", lambda name: f"/bin/{name}" if name in found else None
    )
    monkeypatch.setattr(icmp, "run_privileged", run)
    return ran


@pytest.mark.parametrize("code", [errno.EACCES, errno.EPERM, errno.EPROTONOSUPPORT])
def test_the_command_when_the_kernel_refuses_the_socket(on_linux, monkeypatch, code):
    refuse_socket(monkeypatch, code)
    ran = command(monkeypatch, IPUTILS_THREE_REPLIES)
    result = icmp.ping("127.0.0.1", 1.5)
    assert result == PingResult(3, [0.036, 0.043, 0.041], False)
    ((argv, options),) = ran
    assert argv == ["/bin/ping", "-n", "-c", "3", "-W", "2", "--", "127.0.0.1"]
    assert options["timeout"] == 6
    assert "shell" not in options and options["stdin"] == subprocess.DEVNULL


@pytest.mark.parametrize("code", ["EMFILE", "EAFNOSUPPORT", "ENETDOWN"])
@pytest.mark.parametrize("address", ["127.0.0.1", "fd00::1"])
def test_a_socket_that_breaks_is_the_agents_trouble(
    on_linux, monkeypatch, code, address
):
    # EAFNOSUPPORT: a unit whose RestrictAddressFamilies= leaves it out.
    refuse_socket(monkeypatch, getattr(errno, code))
    with pytest.raises(OSError):
        icmp.ping(address, 1)
    # Windows names it WSAENETDOWN.
    name = errno.errorcode[getattr(errno, code)]
    assert icmp.ping_refusal() == f"the ICMP socket failed ({name})"


@pytest.mark.parametrize(
    "found, expected",
    [
        (("ping", "ping6"), "/bin/ping6"),
        (("ping",), "/bin/ping"),
    ],
)
def test_ipv6_takes_ping6_where_there_is_one(on_linux, monkeypatch, found, expected):
    refuse_socket(monkeypatch, errno.EACCES)
    ran = command(monkeypatch, IPUTILS_NO_ROUTE, found)
    assert icmp.ping("fd00::1", 1) == PingResult(0, [], True)
    assert ran[0][0][0] == expected


def test_a_socket_that_cannot_be_set_up_is_closed(monkeypatch):
    closed = []

    class Broken:
        def setsockopt(self, *_args):
            raise OSError("not supported")

        def setblocking(self, _flag):
            raise OSError("no")

        def close(self):
            closed.append(True)

    monkeypatch.setattr(icmp.socket, "socket", lambda *_args: Broken())
    with pytest.raises(OSError, match="no"):
        icmp._open_socket(icmp._V4)
    assert closed == [True]


def test_windows_never_runs_a_command(monkeypatch):
    monkeypatch.setattr(icmp, "is_windows", lambda: True)
    monkeypatch.setattr(icmp.icmp_windows, "ping", lambda a, t: (a, t))
    monkeypatch.setattr(icmp.icmp_windows, "ping_refusal", lambda: "no")
    assert icmp.ping("127.0.0.1", 1) == ("127.0.0.1", 1)
    assert icmp.ping_refusal() == "no"


# --- The capability ---


def test_the_socket_is_enough(on_linux, monkeypatch):
    monkeypatch.setattr(
        icmp, "_open_socket", lambda _f: SimpleNamespace(close=lambda: None)
    )
    assert icmp.ping_refusal() is None


def test_the_command_is_tried_on_loopback(on_linux, monkeypatch):
    refuse_socket(monkeypatch, errno.EACCES)
    ran = command(monkeypatch, IPUTILS_THREE_REPLIES)
    assert icmp.ping_refusal() is None
    assert ran[0][0][1:] == ["-n", "-c", "1", "-W", "1", "--", "127.0.0.1"]


@pytest.mark.parametrize(
    "output, reason",
    [
        (
            "PING 127.0.0.1 (127.0.0.1): 56 data bytes\n"
            "ping: permission denied (are you root?)\n",
            "the ping command is not allowed to send a ping",
        ),
        (
            "ping: socktype: SOCK_RAW\nping: socket: Operation not permitted\n"
            "ping: => missing cap_net_raw+p capability or setuid?\n",
            "the ping command is not allowed to send a ping",
        ),
        # Rocky 9, Debian 13, Ubuntu 26.04.
        (
            "/usr/bin/ping: socket: Operation not permitted\n",
            "the ping command is not allowed to send a ping",
        ),
        (
            "\n--- 127.0.0.1 ping statistics ---\n"
            "0 packets transmitted, 0 received\n",
            "the ping command sent nothing",
        ),
        ("what?", "the ping command printed no statistics"),
        (PermissionError(13, "exec"), "the ping command failed (PermissionError)"),
        (
            subprocess.TimeoutExpired("ping", 1),
            "the ping command failed (TimeoutExpired)",
        ),
    ],
)
def test_why_the_command_cannot_ping(on_linux, monkeypatch, output, reason):
    refuse_socket(monkeypatch, errno.EACCES)
    command(monkeypatch, output)
    assert icmp.ping_refusal() == reason


def test_no_command_at_all(on_linux, monkeypatch):
    refuse_socket(monkeypatch, errno.EACCES)
    command(monkeypatch, "", found=())
    # The contract's own words (capability_example).
    assert icmp.ping_refusal() == "the ping command is missing"
    with pytest.raises(PingUnavailable):
        icmp.ping("127.0.0.1", 1)


# --- What the commands print ---

IPUTILS_THREE_REPLIES = """\
PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.
64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.036 ms
64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=0.043 ms
64 bytes from 127.0.0.1: icmp_seq=3 ttl=64 time=0.041 ms

--- 127.0.0.1 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2055ms
rtt min/avg/max/mdev = 0.036/0.040/0.043/0.003 ms
"""
IPUTILS_NO_ROUTE = "ping: connect: Network is unreachable\n"
STATISTICS = "\n--- ping statistics ---\n3 packets transmitted, {} received\n"


def read(output, target="10.0.0.1", timeout=2):
    return icmp._read_ping_output(output, icmp.ip_literal(target), timeout)


@pytest.mark.parametrize(
    "output, target, expected",
    [
        (
            IPUTILS_THREE_REPLIES,
            "127.0.0.1",
            PingResult(3, [0.036, 0.043, 0.041], False),
        ),
        (IPUTILS_NO_ROUTE, "10.0.0.1", PingResult(0, [], True)),
        # The same from CentOS 7's and Ubuntu 18.04's, then from the newer
        # ones, which name themselves as they were called.
        ("connect: Network is unreachable\n", "10.0.0.1", PingResult(0, [], True)),
        (
            "/usr/bin/ping: connect: Network is unreachable\n",
            "10.0.0.1",
            PingResult(0, [], True),
        ),
        (
            "/usr/bin/ping: connect: Cannot assign requested address\n",
            "fd00::1",
            PingResult(0, [], True),
        ),
        (
            "ping: sendmsg: No route to host\n" + STATISTICS.format(0),
            "10.0.0.1",
            PingResult(3, [], True),
        ),
        (
            "PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.\n"
            "From 172.18.0.1 icmp_seq=1 Time to live exceeded\n"
            "\n--- 8.8.8.8 ping statistics ---\n"
            "3 packets transmitted, 0 received, +1 errors, 100% packet loss, "
            "time 2074ms\n",
            "8.8.8.8",
            PingResult(3, [], True),
        ),
        # iputils exits 1 here, and 0 as soon as one reply came.
        (
            "From 10.0.0.9 icmp_seq=1 Destination Host Unreachable\n"
            + STATISTICS.format(0),
            "10.0.0.1",
            PingResult(3, [], True),
        ),
        # Another machine speaks, but not about reaching the target.
        (
            "From 10.0.0.9: icmp_seq=1 Redirect Host(New nexthop: 10.0.0.8)\n"
            "From 10.0.0.9 icmp_seq=2 Frag needed and DF set (mtu = 1400)\n"
            + STATISTICS.format(0),
            "10.0.0.1",
            PingResult(3, [], False),
        ),
        # A reply from another address is not the target's.
        (
            "64 bytes from 10.0.0.7: icmp_seq=1 ttl=64 time=0.4 ms\n"
            + STATISTICS.format(1),
            "10.0.0.1",
            PingResult(3, [], False),
        ),
        # A duplicate, and a reply after its timeout.
        (
            "64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.4 ms\n"
            "64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=9.4 ms (DUP!)\n"
            "64 bytes from 10.0.0.1: icmp_seq=2 ttl=64 time=2100 ms\n"
            + STATISTICS.format(2),
            "10.0.0.1",
            PingResult(3, [0.4], False),
        ),
        (
            "64 bytes from ::1: icmp_seq=1 ttl=64 time=0.050 ms\n"
            + STATISTICS.format(1),
            "::1",
            PingResult(3, [0.05], False),
        ),
        # BusyBox.
        (
            "PING 127.0.0.1 (127.0.0.1): 56 data bytes\n"
            "64 bytes from 127.0.0.1: seq=0 ttl=64 time=0.066 ms\n"
            "64 bytes from 127.0.0.1: seq=1 ttl=64 time=0.080 ms\n"
            "\n--- 127.0.0.1 ping statistics ---\n"
            "3 packets transmitted, 2 packets received, 33% packet loss\n",
            "127.0.0.1",
            PingResult(3, [0.066, 0.08], False),
        ),
        (
            "ping: warning: got ICMP 3 (Destination Unreachable)\n"
            + STATISTICS.format(0),
            "10.0.0.1",
            PingResult(3, [], True),
        ),
    ],
)
def test_the_output_of_ping(output, target, expected):
    assert read(output, target) == expected


@pytest.mark.parametrize(
    "output",
    [
        "",
        "ping: Do you want to ping broadcast? Then -b. If not, check your local "
        "firewall rules\n",
        # A local firewall: the target was never asked.
        "ping: sendmsg: Operation not permitted\n" + STATISTICS.format(0),
        "/usr/bin/ping: sendmsg: Network is down\n" + STATISTICS.format(0),
        # Nothing left, and nobody says why.
        "\n--- 10.0.0.1 ping statistics ---\n0 packets transmitted, 0 received\n",
        # Over IPv4, no local port or address left; and a unit that may not
        # open such a socket.
        "ping: connect: Cannot assign requested address\n",
        "ping: socket: Address family not supported by protocol\n",
    ],
)
def test_an_output_that_says_nothing_of_the_target(output):
    with pytest.raises(RuntimeError):
        read(output)
