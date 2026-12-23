"""Open a TCP connection and time it."""

import errno
import socket
import struct
import time
from contextlib import suppress
from typing import NamedTuple, Optional

from fivenines_agent.check_address import ip_literal
from fivenines_agent.env import is_windows
from fivenines_agent.icmp import says_unreachable

# struct tcp_info: tcpi_rtt (microseconds) and tcpi_total_retrans.
_RTT_OFFSET = 68
_RETRANSMITS_OFFSET = 100
_TCP_INFO_BYTES = 104

TIMEOUT = "timeout"
REFUSED = "refused"
UNREACHABLE = "unreachable"


class ConnectResult(NamedTuple):
    """`rtt_ms` when the connection opened, else `error`."""

    rtt_ms: Optional[float] = None
    error: Optional[str] = None


def tcp_connect(address, port, timeout):
    """Connect to an IP address and close at once. Raises OSError when what
    broke is on this machine (no file descriptor left, a local firewall)."""
    target = ip_literal(address)
    family = socket.AF_INET6 if target.version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        started = time.perf_counter()
        # Of the errors here, only the connect's speak of the target.
        try:
            sock.connect((address, port))
        except (ConnectionResetError, BrokenPipeError):
            # A target that accepts and cuts at once may have done both before
            # this thread looks: the connection opened. A closed port is
            # ECONNREFUSED, never a reset.
            pass
        except ConnectionRefusedError:
            return ConnectResult(error=REFUSED)
        except TimeoutError:
            return ConnectResult(error=TIMEOUT)
        except OSError as e:
            # Over IPv6 a firewall's "administratively prohibited", which
            # firewalld answers by default, arrives as EACCES. On Windows
            # EACCES is the firewall of this machine.
            denied = target.version == 6 and e.errno == errno.EACCES
            if (denied and not is_windows()) or says_unreachable(e, target.version):
                return ConnectResult(error=UNREACHABLE)
            raise
        elapsed = (time.perf_counter() - started) * 1000
        # Not getpeername(): it fails once the target has cut.
        source, source_port = sock.getsockname()[:2]
        if source_port == port and ip_literal(source) == target:
            # Nobody listens on this local port: the kernel picked it as the
            # source port and connected the socket to itself.
            return ConnectResult(error=REFUSED)
        return ConnectResult(rtt_ms=_round_trip(sock, elapsed))


def _round_trip(sock, elapsed):
    """What the kernel measured for the handshake, in ms. The agent's own
    clock is read once its thread runs again, 5 ms late or more while a
    collector computes (measured). It is all there is on another system, and
    when the first packet was lost: the kernel then times the second."""
    if not hasattr(socket, "TCP_INFO"):
        return elapsed
    with suppress(OSError):
        info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, _TCP_INFO_BYTES)
        if len(info) >= _TCP_INFO_BYTES:
            rtt = struct.unpack_from("=I", info, _RTT_OFFSET)[0] / 1000
            retransmits = struct.unpack_from("=I", info, _RETRANSMITS_OFFSET)[0]
            if rtt and not retransmits:
                return min(rtt, elapsed)
    return elapsed
