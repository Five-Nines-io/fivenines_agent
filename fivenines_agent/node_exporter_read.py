"""Read one node_exporter: the address judged, the page fetched and cut down to
the families the server asked for, or the code that says why there is none.

What a target is and how it is read, nothing of when: node_exporters.py decides
that. The contract is docs/designs/node-exporter.md in the server repo.

The request is made with http.client on a socket opened here, to the very
address that was judged: a name could lead elsewhere the second time it is
asked. The name still goes in the Host header, in SNI and in the certificate's
check. Nothing of the environment (a proxy, a netrc) applies, and a redirect is
a status like another. A pinned certificate is compared before one byte of the
request leaves.

ONE DEADLINE for the whole read: each wait of the socket is given what is left
of it, so an exporter that trickles, headers included, ends on time.

Nothing here logs, and no error carries a message: a code leaves, or the
exception the scheduler reports by its type alone (check_scheduler), when what
broke is on this machine. Such a trouble is never said of the target.
"""

import base64
import errno
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import time
from functools import cached_property
from typing import Any, NamedTuple, Optional

import certifi

from fivenines_agent.check_address import address_refusal, ip_literal
from fivenines_agent.cli import VERSION
from fivenines_agent.env import is_windows
from fivenines_agent.exposition import iter_samples
from fivenines_agent.http_body import BodyOverBudget, BodyTooLarge, iter_capped_body
from fivenines_agent.icmp import says_unreachable
from fivenines_agent.scrub import scrub_str

SCRAPED = "scraped"
FAILED = "failed"
NOT_SCRAPED = "not_scraped"

# Nothing answers: silence, or no route to it. A machine that is off on this
# network answers the second after some 3 seconds, and so does a firewall.
TIMEOUT = "timeout"
# The machine answers, and nothing listens on that port.
REFUSED = "refused"
TLS_ERROR = "tls_error"
AUTH_FAILED = "auth_failed"
# Another status than 200, or an answer cut before its end, or before its start.
HTTP_ERROR = "http_error"
# A page without a node_ family, or no HTTP at all.
NOT_NODE_EXPORTER = "not_node_exporter"
TOO_LARGE = "too_large"
INVALID_TARGET = "invalid_target"

MAX_PAGE_BYTES = 8 * 1024 * 1024
# What one answer may bring in all, its headers and what frames its chunks
# included: http.client reads a chunk of size -1 up to the connection's end.
MAX_ANSWER_BYTES = MAX_PAGE_BYTES + 1024 * 1024
MAX_FAMILIES = 100
MAX_SAMPLES = 10_000
# What the names and labels of one read may weigh in JSON. With the numbers,
# and as much again for `before`, a read always fits in a payload.
MAX_LABEL_BYTES = 2 * 1024 * 1024
MIN_TIMEOUT = 1
MAX_TIMEOUT = 30

# check_address refuses what is not one machine. A GET that can carry a header
# is also what a cloud's metadata service answers to, so here, and for a lookup
# in a Prometheus, the link-local range is refused, with the metadata addresses
# outside it (Alibaba Cloud and Azure; AWS, Google Cloud, Oracle Cloud and
# Scaleway over IPv6), and the two ranges that are nobody's.
_METADATA_IPV4 = [
    ipaddress.ip_network(network)
    for network in ("169.254.0.0/16", "100.100.100.200/32", "168.63.129.16/32")
]
_REFUSED = _METADATA_IPV4 + [
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "240.0.0.0/4",
        "fe80::/10",
        "fd00:ec2::23/128",
        "fd00:ec2::254/128",
        "fd00:c1::a9fe:a9fe/128",
        "fd00:42::42/128",
        "fd00:a9fe:a9fe::1/128",
        "fd20:ce::254/128",
    )
]
# IPv6 addresses that lead to the IPv4 address they hold, and the bits after it:
# NAT64's well-known prefix and 6to4.
_EMBEDDED = (
    (ipaddress.ip_network("64:ff9b::/96"), 0),
    (ipaddress.ip_network("2002::/16"), 80),
)
# NAT64's local block (RFC 8215), for private addresses too. Its addresses do
# not say how long their prefix is, so where the IPv4 address stands.
_LOCAL_NAT64 = ipaddress.ip_network("64:ff9b:1::/48")

_FAMILY = re.compile(r"node_[a-zA-Z0-9_:]{1,200}")
_PATH = re.compile(r"/[!-~]{0,1023}")
_PIN = re.compile(r"[0-9a-fA-F]{64}")
_PRINTABLE = re.compile(r"[ -~]{0,4096}")
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,255}")
# They frame the request, which is written here.
_RESERVED_HEADERS = frozenset(
    (
        "host",
        "connection",
        "content-length",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
        "accept-encoding",
    )
)


class Answer(NamedTuple):
    """What one read found, in the payload's words."""

    outcome: str
    error: Optional[str] = None
    # With tls_error: the SHA-256 of the certificate presented, or None.
    presented: Optional[str] = None
    samples: Optional[dict] = None
    truncated: bool = False


class Target:
    """What to read and how. No repr of its own: it holds the credentials."""

    __slots__ = (
        "scheme",
        "host",
        "port",
        "path",
        "timeout",
        "headers",
        "verify",
        "pin",
        "families",
    )


def refusal(value):
    """None when `value`, a name or an address, may be read, else why not."""
    refused = address_refusal(value)
    address = ip_literal(value)
    if refused is None and address is not None:
        if any(address in network for network in _REFUSED):
            return "a link-local, metadata or reserved address"
        for network, after in _EMBEDDED:
            if address in network:
                inside = ipaddress.IPv4Address(int(address) >> after & 0xFFFFFFFF)
                if inside.is_loopback:
                    # Whose machine that is, the translator decides.
                    return "a loopback address inside an IPv6 one"
                return refusal(str(inside))
        # The metadata addresses alone: the other ranges would refuse ordinary
        # machines, by the bytes that the places without an address hold.
        if address in _LOCAL_NAT64 and any(
            inside in network
            for inside in _local_nat64_ipv4s(address)
            for network in _METADATA_IPV4
        ):
            return "a metadata address inside an IPv6 one"
    return refused


def _local_nat64_ipv4s(address):
    """What stands at each place RFC 6052 (section 2.2) gives the IPv4 address
    in _LOCAL_NAT64: behind a prefix of 48, 56 or 64 bits, bits 64 to 71 left
    out, or of 96."""
    bits = int(address)
    without = bits >> 64 << 56 | bits & (1 << 56) - 1
    places = (without >> 40, without >> 32, without >> 24, bits)
    return [ipaddress.IPv4Address(place & 0xFFFFFFFF) for place in places]


def families(value):
    """The names of `value` that may be asked for, the first MAX_FAMILIES."""
    if not isinstance(value, list):
        return ()
    names = (name for name in value if isinstance(name, str))
    good = dict.fromkeys(name for name in names if _FAMILY.fullmatch(name))
    return tuple(good)[:MAX_FAMILIES]


def target(entry, common_families):
    """The Target an entry of the config describes, or None when it cannot be
    read, or may not."""
    one = endpoint(entry, "text/plain;version=0.0.4")
    if one is not None:
        own = entry.get("families")
        one.families = common_families if own is None else families(own)
    return one if one is not None and one.families else None


def endpoint(entry, accept):
    """The Target an entry describes, whatever is asked there: its families
    alone are not set. None when nothing may be asked: a credential goes over
    TLS only, to a certificate that is verified or pinned."""
    one = Target()
    one.scheme = entry.get("scheme")
    one.host = entry.get("host")
    one.port = entry.get("port")
    one.path = entry.get("path")
    one.timeout = entry.get("timeout")
    if (
        one.scheme not in ("http", "https")
        or refusal(one.host) is not None
        or not number(one.port, 1, 65535)
        or not isinstance(one.port, int)
        or not _matches(_PATH, one.path)
        or not number(one.timeout, MIN_TIMEOUT, MAX_TIMEOUT)
    ):
        return None
    # A switch of security: an explicit false alone turns it off.
    one.verify = entry.get("verify_ssl") is not False
    pin = entry.get("fingerprint")
    if pin is not None:
        pin = pin.replace(":", "") if isinstance(pin, str) else pin
        if not _matches(_PIN, pin):
            return None
        pin = bytes.fromhex(pin)
    one.pin = pin
    credentials = _credentials(entry.get("basic_auth"), entry.get("header"))
    if credentials is None:
        return None
    if credentials and (one.scheme != "https" or not (one.verify or one.pin)):
        return None
    one.headers = {
        "accept": accept,
        "accept-encoding": "identity",
        "connection": "close",
        "user-agent": f"fivenines-agent/{VERSION}",
        **credentials,
    }
    return one


def number(value, low, high):
    # NaN compares false with everything, and a bool is not a number here.
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and low <= value <= high
    )


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _credentials(basic_auth, header):
    """The headers that carry them, {} without any, None when unusable."""
    headers = {}
    if basic_auth is not None:
        if not isinstance(basic_auth, dict):
            return None
        username, password = basic_auth.get("username"), basic_auth.get("password")
        if (
            not _matches(_PRINTABLE, username)
            or not _matches(_PRINTABLE, password)
            or ":" in username
        ):
            return None
        pair = base64.b64encode(f"{username}:{password}".encode()).decode()
        headers["authorization"] = f"Basic {pair}"
    if header is not None:
        if not isinstance(header, dict):
            return None
        name, value = header.get("name"), header.get("value")
        if not _matches(_HEADER_NAME, name) or not _matches(_PRINTABLE, value):
            return None
        name = name.lower()
        if name in _RESERVED_HEADERS or name in headers:
            return None
        headers[name] = value
    return headers


class Failed(Exception):
    """The read failed, and it is the target's doing."""

    def __init__(self, error, presented=None):
        super().__init__(error)
        self.error = error
        self.presented = presented


class _Timed:
    """A socket whose waits all end at `deadline` (time.monotonic()), and that
    brings `most` bytes at most, MAX_ANSWER_BYTES without one."""

    deadline = math.inf
    most: Optional[int] = None
    brought = 0
    settimeout: Any

    def hurry(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self.settimeout(left)

    def recv_into(self, *args):
        # What http.client reads through, whatever it reads.
        self.hurry()
        if self.brought > (self.most or MAX_ANSWER_BYTES):
            raise Failed(TOO_LARGE)
        count = super().recv_into(*args)  # type: ignore[misc]  # diff-guard-ok: a mixin, always before a socket class, which has recv_into
        self.brought += count
        return count


class _Socket(_Timed, socket.socket):
    pass


class _TlsSocket(_Timed, ssl.SSLSocket):
    pass


# Python 3.11.0 to 3.11.2 (Debian 12's) sets it, with OpenSSL 3: a connection
# closed without TLS's own goodbye then passes for one that ended well, and so
# does a page whose end is the connection's. An older OpenSSL has no such option.
_HIDES_A_CUT = int(getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0))


def _prepared(context):
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options &= ~_HIDES_A_CUT
    context.sslsocket_class = _TlsSocket
    return context


def _cut_in_tls(error):
    # The reason alone says it on those same Pythons, in a plain SSLError.
    return (
        isinstance(error, (ssl.SSLEOFError, ssl.SSLZeroReturnError))
        or getattr(error, "reason", None) == "UNEXPECTED_EOF_WHILE_READING"
    )


class Reader:
    """Reads targets, from any thread. It holds the two TLS contexts, which
    take some 20 ms to build: at the first read over https."""

    def read(self, target, address):
        """Read `target` at `address`, an IP address its host resolved to."""
        # Again: a name can resolve to an address that is refused.
        if refusal(address) is not None:
            return Answer(NOT_SCRAPED, INVALID_TARGET)
        deadline = time.monotonic() + target.timeout
        try:
            return self.ask(target, address, deadline, lambda sock: _get(sock, target))
        except Failed as e:
            return Answer(FAILED, e.error, e.presented)

    def ask(self, target, address, deadline, get, most=None):
        """What `get` returns, given a connection to `target` at `address`,
        which the caller judged: in TLS where it has to be, its certificate
        accepted, every wait over at `deadline`, `most` bytes at most. Raises
        Failed for what is the target's doing."""
        if target.scheme == "https":
            # Here, so that a list of authorities that cannot be loaded is
            # this machine's trouble.
            self._verified, self._unverified
        sock = _connect(address, target.port, deadline)
        try:
            if target.scheme == "https":
                sock = self._secure(sock, target, address, deadline)
            sock.most = most
            return get(sock)
        except TimeoutError:
            raise Failed(TIMEOUT) from None
        except ssl.SSLError as e:
            # Once TLS was set up: a connection cut, or a refusal (it wants a
            # certificate of ours, say). The one it presented is not at fault,
            # so it is not named.
            raise Failed(HTTP_ERROR if _cut_in_tls(e) else TLS_ERROR) from None
        except (ConnectionError, http.client.IncompleteRead):
            # http.client's word for no answer at all is a ConnectionError too.
            raise Failed(HTTP_ERROR) from None
        except http.client.HTTPException:
            raise Failed(NOT_NODE_EXPORTER) from None
        except OSError as e:
            if says_unreachable(e, ip_literal(address).version):
                raise Failed(TIMEOUT) from None
            raise
        finally:
            sock.close()

    @cached_property
    def _verified(self):
        # certifi's list, as for every other service the agent reads.
        return _prepared(ssl.create_default_context(cafile=certifi.where()))

    @cached_property
    def _unverified(self):
        """For a pinned certificate, compared here, and for a target whose
        owner turned the check off: no credential is sent to that one."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return _prepared(context)

    def _secure(self, sock, target, address, deadline):
        """`sock` in TLS, its certificate accepted."""
        checked = target.pin is None and target.verify
        try:
            context = self._verified if checked else self._unverified
            secured = _handshake(context, sock, target.host, deadline)
        except OSError as e:
            # ENOTCONN: cut before the handshake began.
            its_doing = isinstance(e, (ssl.SSLError, ConnectionError))
            if not its_doing and e.errno != errno.ENOTCONN:
                raise
            presented = None
            if checked:
                presented = self._presented(target, address, deadline)
            raise Failed(TLS_ERROR, presented) from None
        if target.pin is not None:
            presented = secured.getpeercert(binary_form=True)
            if _sha256(presented) != target.pin:
                secured.close()
                raise Failed(TLS_ERROR, _colons(presented))
        return secured

    def _presented(self, target, address, deadline):
        """The certificate a handshake refused: Python keeps nothing of it, so
        it is asked again, accepting any, and nothing is sent."""
        try:
            with _connect(address, target.port, deadline) as sock:
                with _handshake(
                    self._unverified, sock, target.host, deadline
                ) as secured:
                    return _colons(secured.getpeercert(binary_form=True))
        except (OSError, Failed):
            return None


def _sha256(der):
    return hashlib.sha256(der).digest()


def _colons(der):
    return _sha256(der).hex(":").upper()


def _connect(address, port, deadline):
    version = ip_literal(address).version
    family = socket.AF_INET6 if version == 6 else socket.AF_INET
    sock = _Socket(family, socket.SOCK_STREAM)
    sock.deadline = deadline
    try:
        sock.hurry()
        sock.connect((address, port))
    except BaseException as e:
        sock.close()
        if isinstance(e, TimeoutError):
            raise Failed(TIMEOUT) from None
        if isinstance(e, ConnectionRefusedError):
            raise Failed(REFUSED) from None
        if isinstance(e, ConnectionError):
            # Accepted, then cut at once.
            raise Failed(HTTP_ERROR) from None
        if isinstance(e, OSError):
            # tcp_check's reading: over IPv6 a firewall on the way answers
            # EACCES, which on Windows is the firewall of this machine.
            denied = version == 6 and e.errno == errno.EACCES
            if (denied and not is_windows()) or says_unreachable(e, version):
                raise Failed(TIMEOUT) from None
        raise
    return sock


def _handshake(context, sock, host, deadline):
    secured = context.wrap_socket(
        sock,
        server_hostname=host,
        do_handshake_on_connect=False,
        # An end that TLS did not announce is a cut, not the page's end.
        suppress_ragged_eofs=False,
    )
    try:
        secured.deadline = deadline
        secured.hurry()
        secured.do_handshake()
    except BaseException:
        secured.close()
        raise
    return secured


def send(sock, target, path):
    """The response to a GET of `path`, its body not read yet."""
    connection = http.client.HTTPConnection(target.host, target.port)
    connection.default_port = 443 if target.scheme == "https" else 80
    connection.auto_open = 0
    connection.sock = sock
    sock.hurry()
    connection.request("GET", path, headers=target.headers)
    return connection.getresponse()


def _get(sock, target):
    response = send(sock, target, target.path)
    try:
        if response.status in (401, 403):
            raise Failed(AUTH_FAILED)
        # As Prometheus: a 206 is a part of a page, and would pass for one.
        if response.status != 200:
            raise Failed(HTTP_ERROR)
        if end_unread(response):
            raise Failed(HTTP_ERROR)
        left = sock.deadline - time.monotonic()
        page = _Page(response)
        found = parse(iter_capped_body(page, MAX_PAGE_BYTES, left), target.families)
    except BodyTooLarge:
        raise Failed(TOO_LARGE) from None
    except BodyOverBudget:
        raise Failed(TIMEOUT) from None
    finally:
        response.close()
    if page.short:
        raise Failed(HTTP_ERROR)
    # Before its last line is judged: a web page need not end that one.
    if found is None:
        raise Failed(NOT_NODE_EXPORTER)
    if page.unfinished:
        raise Failed(HTTP_ERROR)
    return found


def end_unread(response):
    """Whether the answer says, or may say, where its page ends in words that
    http.client passes over. It then takes the end of the connection for the
    page's, and a page cut between two lines for a whole one.

    A header line it cannot read is left out (`defects`), or ends the headers
    there, that line and those after it kept as their payload: the length can
    be in what it left. It also passes over "chunked " with a blank after it and
    "Content-Length: 88, 88", and of two lengths believes the first."""
    headers = response.headers
    if headers.defects or headers.get_payload():
        return True
    if response.chunked:
        return False
    return "transfer-encoding" in headers or any(
        not _is_number(value, response.length)
        for value in headers.get_all("content-length", ())
    )


def _is_number(value, number):
    """Whether `value` is `number` as http.client reads one: 013 is 13."""
    try:
        return int(value) == number
    except ValueError:
        return False


class _Page:
    """A response as iter_capped_body reads one. Once it is read, two signs of
    a cut: `short`, it stopped before its Content-Length (http.client says
    nothing of that), and `unfinished`, in the middle of a line, which every
    exporter ends. A chunked page that stops early raises.

    Inside TLS, a connection that ends without TLS's own goodbye raises until
    the whole page is there, and always with neither a length nor chunks. In
    plain HTTP, or after that goodbye, three cuts are not seen. Of a chunked
    page: one after http.client has read a "0" as the last chunk, be it in what
    follows that chunk or in a longer size that only began with a 0. Of a page
    with neither a length nor chunks: one exactly between two lines, and one
    before its first node_ line can be read, number included, which reads as no
    exporter's."""

    def __init__(self, response):
        self._response = response
        self._last = b"\n"

    def iter_content(self, chunk_size):
        while chunk := self._read(chunk_size):
            self._last = chunk[-1:]
            yield chunk

    def _read(self, chunk_size):
        try:
            return self._response.read(chunk_size)
        except (ValueError, OverflowError, http.client.LineTooLong):
            # A chunk whose size is below -1 (http.client asks for that many),
            # below what the platform's integer holds, or on a line without end.
            raise Failed(HTTP_ERROR) from None

    @property
    def short(self):
        return bool(self._response.length)

    @property
    def unfinished(self):
        return self._last != b"\n"


def parse(chunks, asked):
    """The Answer a page gives to the families `asked`, None when it has no
    sample of a node_ family at all."""
    samples = _Samples(asked)
    for name, labels, value in iter_samples(chunks, samples.wanted):
        samples.add(name, labels, value)
    if not samples.any_node:
        return None
    return Answer(SCRAPED, samples=samples.whole(), truncated=bool(samples.left_out))


class _Family:
    def __init__(self):
        self.names = set()
        self.rows = []
        # What its names and labels weigh in JSON, an absent label not counted.
        self.text = 0

    def weight(self):
        # Each row has a cell per label name of the family: a page that names
        # its labels differently on every line must not multiply.
        return self.text + 4 * len(self.rows) * len(self.names)


class _Samples:
    """The samples of the families asked for, each family whole or left out."""

    def __init__(self, asked):
        self.any_node = False
        self.left_out = set()
        self._asked = frozenset(asked)
        self._held = {}
        self._rows = 0
        self._weight = 0
        # Each text of the page once, cleaned, with its weight: a mode or a
        # device is repeated on hundreds of lines.
        self._texts = {}

    def wanted(self, name):
        # Any of them until one is read: "node_exporter is unavailable" is no
        # page of an exporter.
        if not self.any_node and name.startswith("node_"):
            return True
        return name in self._asked and name not in self.left_out

    def add(self, name, labels, value):
        self.any_node = self.any_node or labels is not None
        if name not in self._asked or name in self.left_out:
            return
        if labels is None:
            # One line of it is lost.
            self._leave_out(name)
            return
        family = self._held.setdefault(name, _Family())
        self._weight -= family.weight()
        row = {}
        for label, text in labels.items():
            label, weight = self._clean(label)
            if label not in family.names:
                family.names.add(label)
                family.text += weight
            row[label], weight = self._clean(text)
            family.text += weight
        # JSON has no word for the others.
        if math.isfinite(value):
            family.rows.append((row, value))
            self._rows += 1
        self._weight += family.weight()
        while self._rows > MAX_SAMPLES or self._weight > MAX_LABEL_BYTES:
            # The largest one: the most room for one family lost. The CPU of a
            # large machine is far from the interfaces of a container host.
            size = (
                (lambda family: len(family.rows))
                if self._rows > MAX_SAMPLES
                else _Family.weight
            )
            self._leave_out(max(self._held, key=lambda held: size(self._held[held])))

    def _leave_out(self, name):
        self.left_out.add(name)
        family = self._held.pop(name, None)
        if family is not None:
            self._rows -= len(family.rows)
            self._weight -= family.weight()

    def _clean(self, text):
        known = self._texts.get(text)
        if known is None:
            # Never shortened: a mount point cut is another mount point.
            clean = scrub_str(text, len(text))
            known = self._texts[text] = (clean, len(json.dumps(clean)) + 2)
        return known

    def whole(self):
        """{family: {labels, rows}}, the contract's shape. In tuples: `before`
        shares them with the read that already left."""
        samples = {}
        for name, family in self._held.items():
            names = sorted(family.names)
            samples[name] = {
                "labels": names,
                "rows": [
                    (*(row.get(label, "") for label in names), _plain(value))
                    for row, value in family.rows
                ],
            }
        return samples


def _plain(value):
    # 1e+300 stays as it is: 301 digits say nothing more.
    return int(value) if value.is_integer() and abs(value) < 1e21 else value
