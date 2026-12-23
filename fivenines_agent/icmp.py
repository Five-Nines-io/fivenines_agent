"""Send a ping (ICMP echo) from an unprivileged account.

ping(address, timeout) sends PACKETS requests to an IP address and says how
many left, the round trips of the replies and whether the network said the
target cannot be reached. How they are sent, by system:

- Linux: the kernel's unprivileged ICMP socket (SOCK_DGRAM), which needs no
  privilege when the process's group is inside net.ipv4.ping_group_range
  (closed by default in the kernel, opened by some distributions only).
  Where the kernel refuses it, the system's `ping` command, which carries the
  privilege itself (a file capability or the setuid bit).
- Windows: the IP Helper API ping.exe itself uses (icmp_windows.py), never
  ping.exe, whose output is translated and which exits 0 on "Destination host
  unreachable".

Neither works: PingUnavailable. The agent never opens a TCP connection
instead: a closed port would read as a machine that is down.

A round trip is measured by the kernel where it can be (the receive timestamp
of the socket, what `ping` prints): on the agent's threads another Python
thread at work adds 5 to 10 ms to a clock read after the packet arrived,
where a LAN answers in 0.2 ms (measured).
"""

import errno
import math
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import time
from contextlib import suppress
from typing import NamedTuple

from fivenines_agent import icmp_windows
from fivenines_agent.check_address import ip_literal
from fivenines_agent.env import is_windows
from fivenines_agent.icmp_result import (
    GAP,
    PACKETS,
    REPLY_GAP,
    PingResult,
    PingUnavailable,
)
from fivenines_agent.subprocess_utils import run_privileged

PING_MISSING = "the ping command is missing"
_PROBE_TARGET = "127.0.0.1"

# What a socket call answers when the network says the target cannot be
# reached, or this host has no route to it.
_UNREACHABLE = frozenset((errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN))


def says_unreachable(e, version):
    """Whether a socket's error speaks of the target. Everything else is this
    machine's trouble and must never read as a target that is down: no file
    descriptor, no memory, the interface down (ENETDOWN), a unit that may not
    open such a socket (EAFNOSUPPORT), and over IPv4 no local port left
    (EADDRNOTAVAIL), which over IPv6 is also how the kernel says it has no
    address to reach the target from."""
    return e.errno in _UNREACHABLE or (version == 6 and e.errno == errno.EADDRNOTAVAIL)


# What an ICMP message, whatever it says, leaves on the socket for the next
# call (the kernel's icmp_err_convert; ENONET has no name on Windows). Any
# other error of a read is this machine's.
_LEFT_BY_ICMP = _UNREACHABLE | {
    errno.ECONNREFUSED,
    errno.EMSGSIZE,
    errno.ENOPROTOOPT,
    errno.EOPNOTSUPP,
    errno.EPROTO,
    getattr(errno, "ENONET", 64),
}


def _left_by_icmp(e, version):
    # EACCES: ICMPv6 "administratively prohibited".
    return e.errno in _LEFT_BY_ICMP or (version == 6 and e.errno == errno.EACCES)


# Linux values the socket module does not name.
_SO_TIMESTAMPNS = 35
_MSG_ERRQUEUE = 0x2000
_IP_RECVERR = 11
_IPV6_RECVERR = 25
# struct sock_extended_err: errno, origin, type, code.
_EXTENDED_ERR = struct.Struct("=IBBB")
_ORIGIN_LOCAL = 1
# Datagrams read in one go, more than the socket's buffer holds: a flood must
# not keep a ping past its end.
_MAX_READS = 1000


class _Family(NamedTuple):
    """What differs between ICMP and ICMPv6."""

    family: int
    protocol: int
    request: int
    reply: int
    level: int
    recverr: int
    # The error messages that say the target cannot be reached: destination
    # unreachable and time exceeded.
    unreachable: tuple


_V4 = _Family(socket.AF_INET, socket.IPPROTO_ICMP, 8, 0, 0, _IP_RECVERR, (3, 11))
_V6 = _Family(
    socket.AF_INET6, socket.IPPROTO_ICMPV6, 128, 129, 41, _IPV6_RECVERR, (1, 3)
)
# "Fragmentation needed" is a destination unreachable (type 3) that only asks
# for smaller packets.
_FRAGMENTATION_NEEDED = (3, 4)


def ping(address, timeout):
    """Ping `address` (an IP address) and return a PingResult.

    `timeout` is what each reply has, in seconds. Raises PingUnavailable when
    this account cannot send a ping, OSError or another exception when
    something broke on this machine.
    """
    if is_windows():
        return icmp_windows.ping(address, timeout)
    family = _V6 if ip_literal(address).version == 6 else _V4
    try:
        sock = _open_socket(family)
    except OSError as e:
        if not _refused(e):
            raise
        return _ping_command(address, timeout, family)
    with sock:
        return _SocketPing(sock, family, address, timeout).run()


def ping_refusal():
    """None when this account can send a ping, else why not. It tries: a
    hardened unit (NoNewPrivileges) takes from `ping` the privilege its file
    still shows."""
    if is_windows():
        return icmp_windows.ping_refusal()
    try:
        _open_socket(_V4).close()
        return None
    except OSError as e:
        if not _refused(e):
            return "the ICMP socket failed ({})".format(_errno_name(e))
    try:
        result = _ping_command(_PROBE_TARGET, 1, _V4, count=1)
    except (PingUnavailable, RuntimeError) as e:
        return str(e)
    except (OSError, subprocess.SubprocessError) as e:
        return "the ping command failed ({})".format(type(e).__name__)
    return None if result.sent else "the ping command sent nothing"


def _errno_name(e):
    return errno.errorcode.get(e.errno, type(e).__name__)


def _refused(e):
    """Whether the kernel does not let this account open the socket, as
    opposed to having no file descriptor left."""
    return e.errno in (errno.EACCES, errno.EPERM, errno.EPROTONOSUPPORT)


def _open_socket(family):
    sock = socket.socket(family.family, socket.SOCK_DGRAM, family.protocol)
    try:
        # Without them the ping still works: replies are then timed on the
        # agent's clock, and a router's "unreachable" reads as no reply.
        with suppress(OSError):
            sock.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMPNS, 1)
        with suppress(OSError):
            sock.setsockopt(family.level, family.recverr, 1)
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


class _SocketPing:
    """One ping of one address over the unprivileged ICMP socket. The kernel
    gives the socket its identifier, so it receives the replies to its own
    requests and the errors about them only."""

    def __init__(self, sock, family, address, timeout):
        self.sock = sock
        self.family = family
        self.target = ip_literal(address)
        self.timeout = timeout
        # Random, so a reply to another ping cannot pass for one to this.
        self.token = os.urandom(8)
        self.sent = 0
        # sequence -> (monotonic, wall clock in ns) of the requests that can
        # still be answered.
        self.pending = {}
        self.rtts = []
        self.unreachable = False
        self.poller = select.poll()
        self.poller.register(sock, select.POLLIN | select.POLLERR)

    def run(self):
        # Something that breaks on this machine ends the sending. What was
        # sent may still be answered, and what the network said stands.
        broken = None
        for step in (self._send_all, self._listen_to_the_last):
            try:
                step()
            except OSError as e:
                broken = e
        if broken is not None and not self.rtts and not self.unreachable:
            raise broken
        return PingResult(self.sent, self.rtts, self.unreachable)

    def _send_all(self):
        for sequence in range(1, PACKETS + 1):
            if not self._send(sequence):
                return
            if sequence < PACKETS:
                self._listen(time.monotonic() + GAP, sequence)

    def _listen_to_the_last(self):
        self._listen(time.monotonic() + self.timeout)

    def _send(self, sequence):
        """Send one request; False when the network is not there."""
        # An error already reported for an earlier packet would be returned
        # by this send, which would then send nothing.
        self._read_errors()
        packet = struct.pack("!BBHHH", self.family.request, 0, 0, 0, sequence)
        packet += self.token + bytes(48)
        at = time.monotonic()
        wall = time.time_ns()
        try:
            self.sock.sendto(packet, (str(self.target), 0))
        except OSError as e:
            if says_unreachable(e, self.target.version):
                self.unreachable = True
                return False
            raise
        self.sent += 1
        self.pending[sequence] = (at, wall)
        return True

    def _listen(self, until, sequence=None):
        """Read replies until `until`. Ends REPLY_GAP after the answer to
        `sequence`; without one, once nothing more can be answered."""
        answered = False
        while True:
            if sequence is None and not self.pending:
                return
            if sequence is not None and not answered and sequence not in self.pending:
                answered = True
                until = min(until, time.monotonic() + REPLY_GAP)
            left = until - time.monotonic()
            self.poller.poll(max(math.ceil(left * 1000), 0))
            self._read_replies()
            self._read_errors()
            # Even with no time left, what already arrived was read, once: the
            # kernel dated it, and this thread may just have waited its turn.
            if left <= 0:
                return

    def _read_replies(self):
        for _ in range(_MAX_READS):
            try:
                data, ancillary, _flags, source = self.sock.recvmsg(2048, 512)
            except BlockingIOError:
                return
            except OSError as e:
                if not _left_by_icmp(e, self.target.version):
                    raise
                # About an earlier packet: _read_errors has the message.
                return
            self._take_reply(data, ancillary, source, time.monotonic())

    def _take_reply(self, data, ancillary, source, now):
        if len(data) < 16 or data[0] != self.family.reply:
            return
        # The target itself, not a router or another machine's address.
        if ip_literal(source[0]) != self.target or data[8:16] != self.token:
            return
        sent = self.pending.pop(struct.unpack("!H", data[6:8])[0], None)
        if sent is None:
            return
        rtt = _round_trip(sent, now, _received_at(ancillary))
        if rtt <= self.timeout:
            self.rtts.append(rtt * 1000)

    def _read_errors(self):
        """Read what the kernel holds against the socket: a router, the target
        or this host (nobody answered the ARP request) says a packet did not
        arrive. The request stays pending: the next one may be answered."""
        for _ in range(_MAX_READS):
            try:
                _data, ancillary, _flags, _source = self.sock.recvmsg(
                    512, 512, _MSG_ERRQUEUE
                )
            except OSError:
                break
            for level, kind, value in ancillary:
                if (level, kind) == (self.family.level, self.family.recverr):
                    self._take_error(value)
        # Clears the error the next call would return.
        self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)

    def _take_error(self, value):
        code, origin, icmp_type, icmp_code = _EXTENDED_ERR.unpack_from(value)
        if origin == _ORIGIN_LOCAL:
            told = code in _UNREACHABLE
        else:
            told = (
                icmp_type in self.family.unreachable
                and (icmp_type, icmp_code) != _FRAGMENTATION_NEEDED
            )
        self.unreachable = self.unreachable or told


def _received_at(ancillary):
    """The kernel's receive time in ns (wall clock), or None."""
    for level, kind, value in ancillary:
        if (level, kind) == (socket.SOL_SOCKET, _SO_TIMESTAMPNS) and len(value) >= 16:
            seconds, nanoseconds = struct.unpack_from("=qq", value)
            return seconds * 1_000_000_000 + nanoseconds
    return None


def _round_trip(sent, now, received_at):
    """Seconds from the request to its reply. The kernel's receive time is
    used when it lies between the two moments the agent saw: a wall clock set
    meanwhile puts it outside."""
    at, wall = sent
    elapsed = max(now - at, 0.0)
    if received_at is not None:
        measured = (received_at - wall) / 1_000_000_000
        if 0 <= measured <= elapsed:
            return measured
    return elapsed


# The `ping` command (iputils, BusyBox), in the C locale.

_REPLY = re.compile(
    r"^\d+ bytes from (?P<source>[0-9A-Fa-f.:]+?):? "
    r".*?\b(?:icmp_)?seq=(?P<sequence>\d+) .*?\btime[=<](?P<time>\d+(?:\.\d+)?) ms",
    re.MULTILINE,
)
_TRANSMITTED = re.compile(r"^(\d+) packets transmitted", re.MULTILINE)
# "From 10.0.0.1 icmp_seq=1 Destination Host Unreachable": a router or this
# host speaking about the target. "Redirect Host" and "Frag needed" are not.
_ICMP_ERROR = re.compile(
    r"^From .*(?:unreachable|unknown|prohibited|filtered|exceeded)",
    re.MULTILINE | re.IGNORECASE,
)
# How the command starts a line about its own trouble: its name, with its
# whole path in the newer iputils, or "connect" alone in the older ones.
_COMMAND_SAYS = r"^(?:(?:\S*/)?ping6?|connect): "
# iputils when the send itself finds no route, and BusyBox's warning for an
# ICMP error it received.
_NO_ROUTE = re.compile(
    _COMMAND_SAYS + r".*(?:unreachable|exceeded|no route to host)",
    re.MULTILINE | re.IGNORECASE,
)
# Over IPv6 only (says_unreachable).
_NO_SOURCE = re.compile(
    _COMMAND_SAYS + r".*cannot assign requested address",
    re.MULTILINE | re.IGNORECASE,
)
_NOT_PERMITTED = re.compile(
    _COMMAND_SAYS + r".*(?:not permitted|permission denied|cap_net_raw|must be root)",
    re.MULTILINE | re.IGNORECASE,
)
# A local firewall refusing the packets, not the account.
_SEND_REFUSED = re.compile(_COMMAND_SAYS + r"send\w*: ", re.MULTILINE)


def _ping_command(address, timeout, family, count=PACKETS):
    """Ping through the system's command: an argument list, no shell, `--`
    before the address."""
    command = shutil.which("ping6") if family is _V6 else None
    command = command or shutil.which("ping")
    if command is None:
        raise PingUnavailable(PING_MISSING)
    # Whole seconds: older iputils and BusyBox take nothing else.
    wait = math.ceil(timeout)
    completed = run_privileged(
        [command, "-n", "-c", str(count), "-W", str(wait), "--", address],
        # A second between two packets, then the wait, then a margin.
        # run_privileged, for a command the kernel itself holds: no kill ends
        # it, and this thread must not wait for it.
        timeout=count - 1 + wait + 2,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    output = completed.stdout.decode("utf-8", "replace")
    return _read_ping_output(output, ip_literal(address), timeout)


def _read_ping_output(output, target, timeout):
    transmitted = _TRANSMITTED.search(output)
    sent = int(transmitted.group(1)) if transmitted else 0
    unreachable = bool(
        _ICMP_ERROR.search(output)
        or _NO_ROUTE.search(output)
        or (target.version == 6 and _NO_SOURCE.search(output))
    )
    if not sent and not unreachable:
        # No packet left: nothing was learnt about the target.
        if _NOT_PERMITTED.search(output):
            raise PingUnavailable("the ping command is not allowed to send a ping")
        raise RuntimeError(
            "the ping command sent nothing"
            if transmitted
            else "the ping command printed no statistics"
        )
    rtts = {}
    for reply in _REPLY.finditer(output):
        # The exit code and the "received" count say nothing of who answered.
        if ip_literal(reply["source"]) == target:
            rtts.setdefault(reply["sequence"], float(reply["time"]))
    received = [rtt for rtt in rtts.values() if rtt <= timeout * 1000]
    if not received and not unreachable and _SEND_REFUSED.search(output):
        raise RuntimeError("the ping command could not send")
    return PingResult(max(sent, len(received)), received, unreachable)
