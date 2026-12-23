"""Send a ping on Windows, through the IP Helper API (iphlpapi.dll).

IcmpSendEcho2 and Icmp6SendEcho2 are what ping.exe itself calls: they need no
administrator right and no raw socket. Each request is asynchronous, with an
event of its own: the synchronous form would hold the thread for the whole
timeout of each packet, three times over.

The system writes the reply into the request's buffer whenever it comes, so
the handle, the buffers and the events of a ping are freed only once Windows
has signalled the event of each of its requests. A ping that ends before that
(something broke halfway) is kept in _abandoned, and the next ones free it once
its requests are over.
"""

import ctypes
import socket
import struct
import threading
import time
from typing import Any

from fivenines_agent.check_address import ip_literal
from fivenines_agent.debug import log
from fivenines_agent.icmp_result import GAP, PACKETS, REPLY_GAP, PingResult

# Past a request's own timeout, how long the system has to say it is over.
_LATE = 5.0

_INVALID_HANDLE = ctypes.c_void_p(-1).value
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x102
_IO_PENDING = 997
_PAYLOAD = b"fivenines-agent ping".ljust(56, b"\0")
# The reply structure, the payload, an ICMP error (8) and an IO_STATUS_BLOCK
# (16), with room to spare.
_BUFFER_BYTES = 1024

# IP_STATUS and Win32 codes.
_SUCCESS = 0
_TIMED_OUT = 11010
_UNREACHABLE = frozenset(
    (
        11002,  # destination network unreachable (IPv6: no route)
        11003,  # destination host unreachable (IPv6: address)
        11004,  # protocol unreachable (IPv6: prohibited)
        11005,  # port unreachable
        11013,  # time to live exceeded in transit
        11014,  # time to live exceeded in reassembly
        11040,  # IPv6: destination unreachable
        11041,  # IPv6: time exceeded
        11045,  # IPv6: scope mismatch
        1231,  # ERROR_NETWORK_UNREACHABLE
        1232,  # ERROR_HOST_UNREACHABLE
    )
)

# The pings the system still holds (module docstring), under _abandoned_lock.
_abandoned: list = []
_abandoned_lock = threading.Lock()
# Past it no ping is sent: each would leak one more.
_MAX_ABANDONED = 100


class _Options(ctypes.Structure):
    _fields_ = [
        ("ttl", ctypes.c_ubyte),
        ("tos", ctypes.c_ubyte),
        ("flags", ctypes.c_ubyte),
        ("options_size", ctypes.c_ubyte),
        ("options_data", ctypes.c_void_p),
    ]


class _EchoReply(ctypes.Structure):
    """ICMP_ECHO_REPLY."""

    _fields_ = [
        ("address", ctypes.c_uint32),
        ("status", ctypes.c_uint32),
        ("round_trip", ctypes.c_uint32),
        ("data_size", ctypes.c_ushort),
        ("reserved", ctypes.c_ushort),
        ("data", ctypes.c_void_p),
        ("options", _Options),
    ]

    def source(self):
        return socket.inet_ntoa(struct.pack("=I", self.address))


class _Address6(ctypes.Structure):
    """IPV6_ADDRESS_EX, which the SDK packs to one byte."""

    _pack_ = 1
    _fields_ = [
        ("port", ctypes.c_uint16),
        ("flow", ctypes.c_uint32),
        ("address", ctypes.c_ubyte * 16),
        ("scope", ctypes.c_uint32),
    ]


class _Echo6Reply(ctypes.Structure):
    """ICMPV6_ECHO_REPLY."""

    _fields_ = [
        ("address", _Address6),
        ("status", ctypes.c_uint32),
        ("round_trip", ctypes.c_uint32),
    ]

    def source(self):
        return socket.inet_ntop(socket.AF_INET6, bytes(self.address.address))


class _SockAddr6(ctypes.Structure):
    _fields_ = [
        ("family", ctypes.c_ushort),
        ("port", ctypes.c_ushort),
        ("flow", ctypes.c_uint32),
        ("address", ctypes.c_ubyte * 16),
        ("scope", ctypes.c_uint32),
    ]


def _libraries():
    """(iphlpapi, kernel32), with the types of every function used here."""
    load: Any = getattr(ctypes, "WinDLL")
    iphlpapi = load("iphlpapi", use_last_error=True)
    kernel32 = load("kernel32", use_last_error=True)
    handle, dword, pointer = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p
    word, integer = ctypes.c_ushort, ctypes.c_int
    for library, name, result, arguments in (
        (iphlpapi, "IcmpCreateFile", handle, []),
        (iphlpapi, "Icmp6CreateFile", handle, []),
        (iphlpapi, "IcmpCloseHandle", integer, [handle]),
        (
            iphlpapi,
            "IcmpSendEcho2",
            dword,
            [handle, handle, pointer, pointer, dword]
            + [pointer, word, pointer, pointer, dword, dword],
        ),
        (
            iphlpapi,
            "Icmp6SendEcho2",
            dword,
            [handle, handle, pointer, pointer, pointer, pointer]
            + [pointer, word, pointer, pointer, dword, dword],
        ),
        (iphlpapi, "IcmpParseReplies", dword, [pointer, dword]),
        (iphlpapi, "Icmp6ParseReplies", dword, [pointer, dword]),
        (
            kernel32,
            "CreateEventW",
            handle,
            [pointer, integer, integer, ctypes.c_wchar_p],
        ),
        (kernel32, "WaitForSingleObject", dword, [handle, dword]),
        (kernel32, "CloseHandle", integer, [handle]),
    ):
        function = getattr(library, name)
        function.restype = result
        function.argtypes = arguments
    return iphlpapi, kernel32


def _last_error():
    return getattr(ctypes, "get_last_error")()


class _Request:
    """One echo request the system has, or had."""

    def __init__(self, kernel32):
        # The buffer first: an event made before it would have no owner to
        # close it when there is no memory left.
        self.buffer = ctypes.create_string_buffer(_BUFFER_BYTES)
        self.event = kernel32.CreateEventW(None, 1, 0, None)
        if not self.event:
            raise OSError(_last_error(), "CreateEvent")
        self.sent_at = 0.0
        self.over = False


class _WindowsPing:
    """One ping of one address."""

    def __init__(self, address, timeout):
        self.iphlpapi, self.kernel32 = _libraries()
        self.target = ip_literal(address)
        self.timeout = timeout
        self.requests = []
        self.sent = 0
        self.rtts = []
        self.unreachable = False
        # What broke on this machine: no word about the target.
        self.broken = None
        if self.target.version == 6:
            self.reply_type = _Echo6Reply
            self.parse = self.iphlpapi.Icmp6ParseReplies
            self.handle = self.iphlpapi.Icmp6CreateFile()
        else:
            self.reply_type = _EchoReply
            self.parse = self.iphlpapi.IcmpParseReplies
            self.handle = self.iphlpapi.IcmpCreateFile()
        if self.handle in (None, _INVALID_HANDLE):
            raise OSError(_last_error(), "IcmpCreateFile")

    def run(self):
        # Something that breaks on this machine ends the sending. What was
        # sent may still be answered, and what the network said stands.
        try:
            self._try(self._send_all)
            for request in self.requests:
                self._try(self._wait, request, self._left(request))
            if not all(request.over for request in self.requests):
                self.broken = self.broken or OSError(0, "a request never ended")
        finally:
            self._close()
        if self.broken is not None and not self.rtts and not self.unreachable:
            raise self.broken
        return PingResult(self.sent, self.rtts, self.unreachable)

    def _try(self, step, *args):
        try:
            step(*args)
        except (OSError, MemoryError) as e:
            self.broken = e

    def _send_all(self):
        for number in range(1, PACKETS + 1):
            request = self._send()
            if number < PACKETS:
                self._wait(request, GAP)
                if request.over:
                    time.sleep(REPLY_GAP)

    def _left(self, request):
        return request.sent_at + self.timeout + _LATE - time.perf_counter()

    def _send(self):
        request = _Request(self.kernel32)
        self.requests.append(request)
        common = (
            _PAYLOAD,
            len(_PAYLOAD),
            None,
            request.buffer,
            _BUFFER_BYTES,
            int(self.timeout * 1000),
        )
        request.sent_at = time.perf_counter()
        if self.target.version == 6:
            source = _SockAddr6(family=23)
            target = _SockAddr6(family=23)
            target.address[:] = self.target.packed
            replies = self.iphlpapi.Icmp6SendEcho2(
                self.handle,
                request.event,
                None,
                None,
                ctypes.byref(source),
                ctypes.byref(target),
                *common,
            )
        else:
            replies = self.iphlpapi.IcmpSendEcho2(
                self.handle,
                request.event,
                None,
                None,
                struct.unpack("=I", self.target.packed)[0],
                *common,
            )
        if not replies:
            error = _last_error()
            if error != _IO_PENDING:
                request.over = True
                self._not_sent(error)
                return request
        self.sent += 1
        return request

    def _not_sent(self, error):
        if error not in _UNREACHABLE:
            raise OSError(error, "IcmpSendEcho2")
        self.unreachable = True

    def _wait(self, request, seconds):
        """Read the request's answer if it is over within `seconds`."""
        if request.over:
            return
        milliseconds = max(int(seconds * 1000), 0)
        waited = self.kernel32.WaitForSingleObject(request.event, milliseconds)
        if waited == _WAIT_TIMEOUT:
            return
        if waited != _WAIT_OBJECT_0:
            # The wait failed: the request may well be running still.
            raise OSError(_last_error(), "WaitForSingleObject")
        elapsed = (time.perf_counter() - request.sent_at) * 1000
        request.over = True
        if not self.parse(request.buffer, _BUFFER_BYTES):
            self._take_status(_last_error())
            return
        reply = self.reply_type.from_buffer(request.buffer)
        if reply.status != _SUCCESS:
            self._take_status(reply.status)
        elif ip_literal(reply.source()) == self.target:
            # The system counts whole milliseconds; the agent's clock has the
            # fraction, and may have been read late.
            rtt = min(max(elapsed, reply.round_trip), reply.round_trip + 1)
            if rtt <= self.timeout * 1000 + 1:
                self.rtts.append(rtt)

    def _take_status(self, status):
        if status in _UNREACHABLE:
            self.unreachable = True
        elif status != _TIMED_OUT:
            # 11050 "general failure" and its like: no adapter up, a local
            # firewall.
            self.broken = OSError(int(status), "the ping did not leave this machine")

    def _close(self):
        if self.free():
            return
        log("Ping: Windows still holds a request, kept until it is over", "error")
        with _abandoned_lock:
            _abandoned.append(self)

    def free(self):
        """Give everything back if the system holds no request any more."""
        for request in self.requests:
            if not request.over:
                waited = self.kernel32.WaitForSingleObject(request.event, 0)
                request.over = waited == _WAIT_OBJECT_0
        if not all(request.over for request in self.requests):
            return False
        self.iphlpapi.IcmpCloseHandle(self.handle)
        for request in self.requests:
            self.kernel32.CloseHandle(request.event)
        return True


def _free_abandoned():
    with _abandoned_lock:
        _abandoned[:] = [one for one in _abandoned if not one.free()]
        if len(_abandoned) >= _MAX_ABANDONED:
            raise OSError(0, "Windows holds too many pings that never ended")


def ping(address, timeout):
    """icmp.ping on Windows."""
    _free_abandoned()
    return _WindowsPing(address, timeout).run()


def ping_refusal():
    """icmp.ping_refusal on Windows: it opens what a ping opens."""
    try:
        ping_handle = _WindowsPing("127.0.0.1", 1)
    except OSError as e:
        return "the Windows ping API refused (error {})".format(e.errno)
    ping_handle._close()
    return None
