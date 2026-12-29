"""One read of a node_exporter, against real little servers."""

import base64
import errno
import hashlib
import io
import json
import math
import re
import socket
import ssl
import threading
import time
from contextlib import suppress
from pathlib import Path

import pytest

from fivenines_agent import node_exporter_read as reading
from fivenines_agent.node_exporter_read import Reader, parse, target
from tests.exporter_server import ExporterServer, certificate, ok, reset

CONTRACT = json.loads(
    (
        Path(__file__).parent / "fixtures" / "node_exporter_contract_payload.json"
    ).read_text("utf-8")
)
FAMILIES = reading.families(CONTRACT["config"]["node_exporter_families"])
PAGE = b'node_load1 0.42\nnode_uname_info{nodename="web-02"} 1\n'
NAME = "web-02.lan"


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    """(PEM file, DER) of a certificate for NAME that nobody signed."""
    path = tmp_path_factory.mktemp("tls") / "server.pem"
    return path, certificate(path, NAME)


@pytest.fixture
def trusted(cert, monkeypatch):
    """That certificate is in the list of authorities."""
    monkeypatch.setattr(reading.certifi, "where", lambda: str(cert[0]))


def entry(port, **changes):
    return {
        "id": "a",
        "version": "1",
        "scheme": "http",
        "host": NAME,
        "port": port,
        "path": "/metrics",
        "timeout": 5,
        "verify_ssl": True,
        "families": ["node_load1", "node_uname_info"],
        **changes,
    }


def read(port, address="127.0.0.1", **changes):
    what = target(entry(port, **changes), ())
    assert what is not None
    return Reader().read(what, address)


def read_from(answer, **changes):
    with ExporterServer(answer) as server:
        return read(server.port, **changes)


def failed(error, presented=None):
    return reading.Answer("failed", error, presented)


# --- The page ----------------------------------------------------------------


@pytest.mark.parametrize("name", ["first_read", "normal", "test_answer"])
def test_the_contracts_pages_give_the_contracts_samples(name):
    scenario = CONTRACT["scenarios"][name]
    families = FAMILIES
    if scenario.get("families") == "once":
        once = CONTRACT["config"]["node_exporter_targets"][1]
        families = reading.families(once["families"])
    page = CONTRACT["pages"][scenario["page"]].encode()
    # Whatever the pieces it arrives in.
    body = io.BytesIO(page)
    answer = parse(iter(lambda: body.read(97), b""), families)
    (expected,) = scenario["payload"]["node_exporters"]
    assert json.loads(json.dumps(answer.samples)) == expected["samples"]
    assert answer.truncated is expected["truncated"]


def test_a_family_that_lost_a_line_is_left_out_whole():
    page = b'node_a{x="1"} 1\nnode_a{x="2" 2\nnode_a{x="3"} 3\nnode_b 4\n'
    answer = parse([page], ("node_a", "node_b"))
    assert answer.samples == {"node_b": {"labels": [], "rows": [(4,)]}}
    assert answer.truncated is True


@pytest.mark.parametrize(
    "page, samples",
    [
        # A page of words that starts like a metric, asked for or not.
        (b"node_exporter is temporarily unavailable\n", None),
        (b"node_a is temporarily unavailable\n", None),
        (b'node_exporter{ 1\nnode_b\nnode_a{x="1" 1\n', None),
        # One line that reads, of a family nobody asked for: an exporter.
        (b"node_exporter is\nnode_b 4\n", {}),
        (b"node_b NaN\n", {}),
        (b"node_b 4\nnode_a 5\n", {"node_a": {"labels": [], "rows": [(5,)]}}),
        (b"go_goroutines 7\nnode_b oops\n", None),
    ],
)
def test_a_page_is_an_exporters_when_one_of_its_lines_reads(page, samples):
    answer = parse([page], ("node_a",))
    assert (answer and answer.samples) == samples


def test_the_largest_family_goes_first_when_there_are_too_many_samples():
    small = [b'node_small{n="%d"} 1\n' % n for n in range(100)]
    large = [b'node_large{n="%d"} 1\n' % n for n in range(reading.MAX_SAMPLES)]
    for page in (small + large, large + small):
        answer = parse(page, ("node_small", "node_large"))
        assert list(answer.samples) == ["node_small"]
        assert len(answer.samples["node_small"]["rows"]) == 100
        assert answer.truncated is True
    whole = parse(large, ("node_large",))
    assert len(whole.samples["node_large"]["rows"]) == reading.MAX_SAMPLES
    assert whole.truncated is False


def test_the_text_of_a_read_is_bounded():
    # A value of 60 kB on 40 lines, and another family beside.
    lines = [b'node_a{n="%d%s"} 1\n' % (n, b"x" * 60_000) for n in range(40)]
    answer = parse([*lines, b"node_b 1\n"], ("node_a", "node_b"))
    assert list(answer.samples) == ["node_b"]
    # A new label name on each line: a cell per line and per name.
    lines = [b'node_a{l%d="1"} 1\n' % n for n in range(3000)]
    answer = parse([*lines, b"node_b 1\n"], ("node_a", "node_b"))
    assert list(answer.samples) == ["node_b"]


def test_values_and_labels_as_they_leave():
    page = (
        b'node_a{b="1",a="x\\\\y\\"z"} 3.0\n'
        b'node_a{a="\xff\x00"} 0.5\n'
        b"node_a NaN\nnode_a +Inf\nnode_a 1e300\n"
        b"node_b NaN\n"
    )
    answer = parse([page], ("node_a", "node_b", "node_absent"))
    assert answer.samples == {
        "node_a": {
            "labels": ["a", "b"],
            "rows": [('x\\y"z', "1", 3), ("\ufffd", "", 0.5), ("", "", 1e300)],
        },
        "node_b": {"labels": [], "rows": []},
    }
    assert isinstance(answer.samples["node_a"]["rows"][0][2], int)
    assert isinstance(answer.samples["node_a"]["rows"][2][2], float)
    assert answer.truncated is False


# --- The request -------------------------------------------------------------


def test_a_read_over_http():
    with ExporterServer(ok(PAGE)) as server:
        answer = read(server.port, path="/metrics?collect[]=cpu")
    assert answer.outcome == "scraped"
    assert answer.samples["node_uname_info"]["rows"] == [("web-02", 1)]
    head, *headers = server.requests[0].split("\r\n")
    assert head == "GET /metrics?collect[]=cpu HTTP/1.1"
    # The name, though the connection went to the address.
    assert f"Host: {NAME}:{server.port}" in headers
    lowered = [line.lower() for line in headers]
    assert "accept-encoding: identity" in lowered
    assert not any("authorization" in line for line in lowered)


def test_nothing_of_the_environment_applies(monkeypatch, tmp_path):
    netrc = tmp_path / ".netrc"
    netrc.write_text("machine 127.0.0.1 login someone password secret\n")
    monkeypatch.setenv("NETRC", str(netrc))
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    with ExporterServer(ok(PAGE)) as server:
        assert read(server.port, host="127.0.0.1").outcome == "scraped"
    assert "authorization" not in server.requests[0].lower()


def test_a_page_in_chunks_and_one_that_ends_with_the_connection():
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    chunked = b"%x\r\n%s\r\n" % (len(PAGE), PAGE)
    assert read_from(head + chunked + b"0\r\n\r\n").outcome == "scraped"
    # Cut before its last chunk, and in the middle of one.
    assert read_from(head + chunked) == failed("http_error")
    assert read_from(head + chunked[:-20]) == failed("http_error")
    old = b"HTTP/1.0 200 OK\r\n\r\n"
    assert read_from(old + PAGE).outcome == "scraped"
    assert read_from(old + PAGE[:-1]) == failed("http_error")


@pytest.mark.parametrize("whole", [True, False])
@pytest.mark.parametrize(
    "header",
    [
        "Transfer-Encoding: chunked ",
        "Transfer-Encoding: gzip, chunked",
        "Transfer-Encoding: chun",
        "Transfer-Encoding:",
        "Content-Length: {0}, {0}",
        "Content-Length: -{0}",
        "Content-Length:",
        # The first is not read as chunks, so the second is not the page's.
        "Transfer-Encoding: x\r\nContent-Length: {0}",
        # Two that differ: a page cut at the first would pass for whole.
        "Content-Length: 1\r\nContent-Length: {0}",
        # A line that is no header, and all that follows it is not seen.
        "Content-Length : {0}",
        "Transfer-Encoding : chunked",
        "X Powered: 1\r\nContent-Length: {0}",
        "no header\r\nContent-Length: {0}",
        "X: 1\r\r\nContent-Length: {0}",
        "X: 1\r\r2\r\nContent-Length: {0}",
        # A line passed over, alone: one that continues no other, or no name.
        " Content-Length: {0}",
        ": 1\r\nContent-Length: {0}",
    ],
)
def test_a_page_whose_end_is_not_understood(header, whole):
    """http.client passes over such a header: the page would end with the
    connection, wherever it is cut."""
    head = "HTTP/1.1 200 OK\r\n" + header.format(len(PAGE)) + "\r\n\r\n"
    page = PAGE if whole else PAGE.split(b"\n")[0] + b"\n"
    assert read_from(head.encode() + page) == failed("http_error")


@pytest.mark.parametrize(
    "header",
    [
        "Transfer-Encoding: Chunked\r\nContent-Length: 1",
        "Content-Length: {0} ",
        "content-length: {0}\r\nContent-Length: {0}",
        "Content-Length: {0}\r\nContent-Length: 0{0}",
        # Old ways to write a header, which http.client reads.
        "X:\r\n folded\r\nY: \xe9\r\nContent-Length: {0}",
    ],
)
def test_a_page_whose_end_is_said_another_way(header):
    head = "HTTP/1.1 200 OK\r\n" + header.format(len(PAGE)) + "\r\n\r\n"
    page = PAGE
    if "Chunked" in header:
        page = b"%x\r\n%s\r\n0\r\n\r\n" % (len(PAGE), PAGE)
    assert read_from(head.encode() + page).outcome == "scraped"


def test_an_answer_cut_inside_its_headers():
    answer = ok(PAGE)
    length = answer.index(b"Content-Length: ")
    # Its length is not all there, or not at all.
    for cut in (len("Content-Length:"), len("Content-Length: 1")):
        assert read_from(answer[: length + cut]) == failed("http_error")
    head = b"HTTP/1.1 200 OK\r\n"
    # In a header's name, which may be the length's.
    assert read_from(head + b"Content-Ty") == failed("http_error")
    # Nothing says that a page was to come.
    assert read_from(head + b"Content-Type: te") == failed("not_node_exporter")


@pytest.mark.parametrize("page", [b"node_load", b"<html>Hello</html>\n", PAGE])
@pytest.mark.parametrize("line", [b"Bad header", b": 1"])
def test_headers_not_read_whole_are_an_error_whatever_the_page(line, page):
    head = b"HTTP/1.1 200 OK\r\n" + line + b"\r\nContent-Length: 100\r\n\r\n"
    assert read_from(head + page) == failed("http_error")
    # In chunks too, though they say where the page ends.
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n" + line + b"\r\n\r\n"
    page = b"%x\r\n%s\r\n0\r\n\r\n" % (len(page), page)
    assert read_from(head + page) == failed("http_error")


def test_a_page_in_chunks_whose_last_line_is_not_ended():
    def chunked(page):
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        return read_from(head + b"%x\r\n%s\r\n0\r\n\r\n" % (len(page), page))

    assert chunked(b"<html>Hello</html>") == failed("not_node_exporter")
    assert chunked(b"node_load1 1\nnode_loa") == failed("http_error")


def test_the_last_line_is_looked_at_on_the_last_piece_of_a_page():
    # Longer than one read, and no read ends where a line does.
    page = b"node_load1 1\n" * 20_000
    assert read_from(ok(page)).outcome == "scraped"
    assert read_from(ok(page + b"node_load5 0.")) == failed("http_error")


@pytest.mark.parametrize(
    "size, error",
    [
        (b"-1", "too_large"),
        (b"-2", "http_error"),
        # More than the platform's integer holds.
        (b"-10000000000000000", "http_error"),
        # A longer line than http.client reads.
        (b"a" * 70_000, "http_error"),
    ],
    ids=["-1", "-2", "overflow", "long line"],
)
def test_a_chunk_of_a_broken_size(monkeypatch, size, error):
    """http.client reads the first up to the end of the connection, whatever
    comes, before the page's own limit sees one byte of it."""
    monkeypatch.setattr(reading, "MAX_ANSWER_BYTES", 1024 * 1024)
    sent = []

    def endless(connection):
        connection.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        connection.sendall(size + b"\r\n")
        while len(sent) < 1000:
            connection.sendall(b"node_load1 1\n" * 5000)
            sent.append(65_000)

    assert read_from(endless) == failed(error)
    assert sum(sent) < 20_000_000


def test_a_page_shorter_than_it_said_is_cut():
    # Between two lines: the length alone tells.
    first_line = PAGE.split(b"\n")[0] + b"\n"
    answer = ok(PAGE).replace(PAGE, first_line)
    assert read_from(answer) == failed("http_error")


@pytest.mark.parametrize(
    "answer, error",
    [
        (b"HTTP/1.1 401 Unauthorized\r\n\r\n", "auth_failed"),
        (b"HTTP/1.1 403 Forbidden\r\n\r\n", "auth_failed"),
        (b"HTTP/1.1 500 Oops\r\n\r\n", "http_error"),
        # Half a page, whole by its length and its last line: a Range header of
        # the customer's, or a proxy. Its families would replace whole ones.
        (
            ok(b"node_load1 1\n").replace(b"200 OK", b"206 Partial Content"),
            "http_error",
        ),
        (b"HTTP/1.1 204 No Content\r\n\r\n", "http_error"),
        (ok(b"go_goroutines 7\n"), "not_node_exporter"),
        (ok(b""), "not_node_exporter"),
        (ok(b"<html>Hello</html>\n"), "not_node_exporter"),
        # A web page need not end its last line; a page of an exporter does.
        (ok(b"<html>Hello</html>"), "not_node_exporter"),
        (b"HTTP/1.0 200 OK\r\n\r\n<html>Hello</html>", "not_node_exporter"),
        (ok(b"go_goroutines 7\nnode_load1 1\nnode_load5 0."), "http_error"),
        (b"HTTP/1.0 200 OK\r\n\r\nnode_load1 1\nnode_loa", "http_error"),
        (ok(b"node_load1 1"), "http_error"),
        # Shorter than it said: nobody knows what the rest was.
        (ok(b"<html>Hello</html>")[:-3], "http_error"),
        (ok(b"node_exporter is temporarily unavailable\n"), "not_node_exporter"),
        (b"SSH-2.0-OpenSSH_9.6\r\n", "not_node_exporter"),
        # Closed without a byte.
        (b"", "http_error"),
        # Long lines: it is the size that counts, and short ones take seconds.
        (
            ok(b"node_load1 1\n" + (b"# " + b"x" * 1_000 + b"\n") * 9_000),
            "too_large",
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_what_is_not_a_good_page(answer, error):
    assert read_from(answer) == failed(error)


def test_a_redirect_is_not_followed():
    with ExporterServer(ok(PAGE)) as other:
        there = f"Location: http://127.0.0.1:{other.port}/metrics"
        found = f"HTTP/1.1 302 Found\r\n{there}\r\nContent-Length: 0\r\n\r\n"
        assert read_from(found.encode()) == failed("http_error")
    assert other.requests == []


def test_a_connection_that_is_cut():
    def cut(connection):
        connection.sendall(ok(PAGE)[:-30])
        # Read by then: an RST throws away what the other side did not read.
        time.sleep(0.2)
        reset(connection)

    assert read_from(cut) == failed("http_error")


def test_one_deadline_for_headers_and_page():
    def trickle(connection):
        with suppress(OSError):
            for byte in ok(PAGE * 100):
                connection.sendall(bytes([byte]))
                time.sleep(0.05)

    started = time.monotonic()
    assert read_from(trickle, timeout=1) == failed("timeout")
    # (1e-6: (started + 1) - started is rounded.)
    assert 1 - 1e-6 <= time.monotonic() - started < 3

    def silent(connection):
        connection.recv(1)

    assert read_from(silent, timeout=1) == failed("timeout")


def test_a_deadline_passed_between_two_waits(monkeypatch):
    def late(body, _max_bytes, _timeout):
        raise reading.BodyOverBudget("late")

    monkeypatch.setattr(reading, "iter_capped_body", late)
    assert read_from(ok(PAGE)) == failed("timeout")
    sock = reading._Socket()
    with sock:
        sock.deadline = 0
        with pytest.raises(TimeoutError):
            sock.hurry()


def test_a_closed_port_is_refused():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
    assert read(port, timeout=10) == failed("refused")


@pytest.mark.parametrize(
    "address, raised, error",
    [
        ("10.0.0.1", TimeoutError(), "timeout"),
        ("10.0.0.1", ConnectionRefusedError(), "refused"),
        ("10.0.0.1", ConnectionResetError(), "http_error"),
        # Nothing answers there, whoever says so.
        ("10.0.0.1", OSError(errno.EHOSTUNREACH, "no route"), "timeout"),
        ("10.0.0.1", OSError(errno.ENETUNREACH, "no route"), "timeout"),
        ("fd00::1", OSError(errno.EACCES, "denied"), "timeout"),
    ],
)
def test_what_connecting_says(monkeypatch, address, raised, error):
    monkeypatch.setattr(reading, "is_windows", lambda: False)

    def connect(_self, _address):
        raise raised

    monkeypatch.setattr(reading._Socket, "connect", connect, raising=False)
    assert read(9100, address) == failed(error)


@pytest.mark.parametrize(
    "address, windows", [("10.0.0.1", False), ("10.0.0.1", True), ("fd00::1", True)]
)
def test_the_firewall_of_this_machine_is_not_the_targets(monkeypatch, address, windows):
    monkeypatch.setattr(reading, "is_windows", lambda: windows)

    def connect(_self, _address):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(reading._Socket, "connect", connect, raising=False)
    with pytest.raises(PermissionError):
        read(9100, address)


def test_a_read_over_ipv6():
    try:
        server = ExporterServer(ok(PAGE), address="::1")
    except OSError:
        pytest.skip("no IPv6 on this machine")
    with server:
        assert read(server.port, "::1", host="::1").outcome == "scraped"
    assert f"Host: [::1]:{server.port}\r\n" in server.requests[0]


def test_a_route_lost_while_reading(monkeypatch):
    def lose(*_args):
        raise OSError(errno.EHOSTUNREACH, "no route")

    monkeypatch.setattr(reading, "_get", lose)
    assert read_from(b"") == failed("timeout")


def test_a_trouble_of_this_machine_is_never_the_targets(monkeypatch):
    def full(*_args):
        raise OSError(errno.EMFILE, "too many open files")

    for name in ("_get", "_handshake"):
        with monkeypatch.context() as patched:
            patched.setattr(reading, name, full)
            with ExporterServer(b"") as server:
                with pytest.raises(OSError) as raised:
                    scheme = "http" if name == "_get" else "https"
                    read(server.port, scheme=scheme)
        assert raised.value.errno == errno.EMFILE

    def local(_self, _address):
        raise OSError(errno.EADDRNOTAVAIL, "no port left")

    monkeypatch.setattr(reading._Socket, "connect", local, raising=False)
    with pytest.raises(OSError):
        read(9100, "10.0.0.1")


# --- TLS ---------------------------------------------------------------------


def _colons(der):
    return hashlib.sha256(der).digest().hex(":").upper()


def test_a_verified_certificate_and_its_credentials(cert, trusted):
    login = {"username": "fivenines", "password": "s3cret with space"}
    with ExporterServer(ok(PAGE), cert[0]) as server:
        answer = read(
            server.port,
            scheme="https",
            basic_auth=login,
            header={"name": "X-Scope", "value": "a b"},
        )
    assert answer.outcome == "scraped"
    assert server.names == [NAME]
    pair = base64.b64encode(b"fivenines:s3cret with space").decode()
    lines = server.requests[0].lower().split("\r\n")
    assert f"authorization: basic {pair}".lower() in lines
    assert "x-scope: a b" in lines


def test_a_certificate_nobody_signed_is_named_and_gets_nothing(cert):
    with ExporterServer(ok(PAGE), cert[0]) as server:
        answer = read(
            server.port, scheme="https", basic_auth={"username": "a", "password": "b"}
        )
    assert answer == failed("tls_error", _colons(cert[1]))
    assert server.requests == []
    assert re.fullmatch("([0-9A-F]{2}:){31}[0-9A-F]{2}", answer.presented)


def test_a_certificate_for_another_name(cert, trusted):
    with ExporterServer(ok(PAGE), cert[0]) as server:
        answer = read(server.port, scheme="https", host="db-3.lan")
    assert answer == failed("tls_error", _colons(cert[1]))


@pytest.mark.parametrize("verify", [True, False])
def test_a_pinned_certificate(cert, verify):
    pin = _colons(cert[1]).lower()
    login = {"username": "a", "password": "b"}
    with ExporterServer(ok(PAGE), cert[0]) as server:
        how = {"scheme": "https", "basic_auth": login, "verify_ssl": verify}
        assert read(server.port, fingerprint=pin, **how).outcome == "scraped"
        assert len(server.requests) == 1
        # The wrong pin: said, whatever verify_ssl says, and nothing is sent.
        answer = read(server.port, fingerprint="00" * 32, **how)
        assert answer == failed("tls_error", _colons(cert[1]))
        assert len(server.requests) == 1


def test_a_check_turned_off(cert):
    with ExporterServer(ok(PAGE), cert[0]) as server:
        answer = read(server.port, scheme="https", verify_ssl=False)
    assert answer.outcome == "scraped"


def test_what_does_not_speak_tls(cert):
    def plain(connection):
        connection.recv(4096)
        connection.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    with socket.create_server(("127.0.0.1", 0)) as server:

        def serve():
            for _ in range(3):
                connection, _address = server.accept()
                with connection:
                    plain(connection)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        port = server.getsockname()[1]
        assert read(port, scheme="https") == failed("tls_error")
        assert read(port, scheme="https", verify_ssl=False) == failed("tls_error")
        thread.join(5)


def test_a_handshake_that_never_ends():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        answer = read(port, scheme="https", timeout=1)
    assert answer == failed("timeout")


def test_a_connection_cut_before_the_handshake(monkeypatch):
    def cut(*_args):
        raise OSError(errno.ENOTCONN, "not connected")

    monkeypatch.setattr(reading, "_handshake", cut)
    with ExporterServer(b"") as server:
        assert read(server.port, scheme="https") == failed("tls_error")


def test_a_server_that_wants_a_certificate_of_ours(cert, trusted):
    with ExporterServer(ok(PAGE), cert[0], client_ca=cert[0]) as server:
        answer = read(server.port, scheme="https")
    assert answer == failed("tls_error")
    assert server.requests == []


class SslThatHidesACut:
    """The ssl module as Python 3.11.0 to 3.11.2 (Debian 12's) has it: every
    context made takes a connection closed without TLS's own goodbye for one
    that ended well."""

    def __getattr__(self, name):
        return getattr(ssl, name)

    @staticmethod
    def _hiding(context):
        context.options |= getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
        return context

    def create_default_context(self, **how):
        return self._hiding(ssl.create_default_context(**how))

    def SSLContext(self, protocol):
        return self._hiding(ssl.SSLContext(protocol))


CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n" % (
    len(PAGE),
    PAGE,
)


@pytest.mark.parametrize(
    "sent, outcome",
    [
        (b"HTTP/1.0 200 OK\r\n\r\n" + PAGE, failed("http_error")),
        (CHUNKED + b"0", failed("http_error")),
        (CHUNKED + b"0\r\n", failed("http_error")),
        (CHUNKED + b"0\r\nExpires: 0\r\n", failed("http_error")),
        # The whole page is there.
        (CHUNKED + b"0\r\n\r\n", None),
    ],
)
@pytest.mark.parametrize("verify", [True, False])
@pytest.mark.parametrize("hidden", [False, True])
def test_a_page_cut_inside_tls(
    cert, trusted, monkeypatch, hidden, verify, sent, outcome
):
    if hidden:
        monkeypatch.setattr(reading, "ssl", SslThatHidesACut())

    def cut(connection):
        connection.sendall(sent)
        # Closed without TLS's own goodbye.
        raise OSError

    with ExporterServer(cut, cert[0]) as server:
        answer = read(server.port, scheme="https", verify_ssl=verify)
    if outcome is None:
        assert answer.outcome == "scraped"
    else:
        assert answer == outcome


@pytest.mark.parametrize(
    "kind, reason, error",
    [
        # How those same Pythons name a cut: no SSLEOFError.
        (ssl.SSLError, "UNEXPECTED_EOF_WHILE_READING", "http_error"),
        # OpenSSL 1.1.1 gives no such reason.
        (ssl.SSLEOFError, None, "http_error"),
        (ssl.SSLZeroReturnError, None, "http_error"),
        (ssl.SSLError, "TLSV13_ALERT_CERTIFICATE_REQUIRED", "tls_error"),
        (ssl.SSLError, None, "tls_error"),
    ],
)
def test_what_tls_says_once_it_is_set_up(
    cert, trusted, monkeypatch, kind, reason, error
):
    def get(_sock, _target):
        said = kind(1, "said by OpenSSL")
        if reason is not None:
            said.reason = reason
        raise said

    monkeypatch.setattr(reading, "_get", get)
    with ExporterServer(b"", cert[0]) as server:
        assert read(server.port, scheme="https") == failed(error)


def test_authorities_that_cannot_be_loaded_are_our_trouble(monkeypatch):
    monkeypatch.setattr(reading.certifi, "where", lambda: "/nowhere.pem")
    with pytest.raises(OSError):
        read(9100, scheme="https")


# --- What may be read --------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0",
        "0.1.2.3",
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "::ffff:100.100.100.200",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::23",
        "fd00:ec2::254",
        "fd00:c1::a9fe:a9fe",
        "fd00:42::42",
        "fd00:a9fe:a9fe::1",
        "fd20:ce::254",
        "64:ff9b::169.254.169.254",
        "64:ff9b::e000:1",
        "2002:a9fe:a9fe::1",
        # A loopback carried to another machine, not this one's own.
        "64:ff9b::7f00:1",
        "64:ff9b::127.8.9.10",
        "2002:7f00:1::1",
        "::ffff:127.0.0.1",
        # NAT64's local block, behind a prefix of 48, 56, 64 and 96 bits.
        "64:ff9b:1:a9fe:1:200::",
        "64:ff9b:1:64:64:64c8::",
        "64:ff9b:1:0:a8:3f81:1000:0",
        "64:ff9b:1::a9fe:a9fe",
        "fe80::1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "ff02::1",
    ],
)
def test_addresses_that_are_refused(address):
    assert reading.refusal(address) is not None
    assert target(entry(9100, host=address), ()) is None
    # The same behind a name.
    refused = reading.Answer("not_scraped", "invalid_target")
    assert read(9100, address) == refused


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "::1",
        "10.0.0.12",
        "fd00::1",
        "100.100.100.201",
        "64:ff9b::10.0.0.12",
        "2002:a00:c::1",
        "64:ff9b:1::a00:c",
        "64:ff9b:1:0:a:0:7f00:0",
        "db-3.lan",
    ],
)
def test_addresses_that_are_not(host):
    assert reading.refusal(host) is None
    assert target(entry(9100, host=host), ()) is not None


def test_both_lists_of_the_contract():
    lists = CONTRACT["config_contract"]
    refused, taken = lists["addresses_refused"], lists["addresses_taken"]
    assert refused and taken
    assert [one for one in refused if reading.refusal(one) is None] == []
    assert [one for one in taken if reading.refusal(one) is not None] == []


LOGIN = {"username": "a", "password": "b"}


@pytest.mark.parametrize(
    "changes",
    [
        {"scheme": "ftp"},
        {"scheme": ["http"]},
        {"scheme": None},
        {"host": None},
        {"host": "a b"},
        {"host": {}},
        {"port": 0},
        {"port": 65536},
        {"port": 9100.0},
        {"port": True},
        {"port": "9100"},
        {"path": "metrics"},
        {"path": "/a b"},
        {"path": "/a\r\nX: y"},
        {"path": None},
        {"path": "/" + "a" * 2000},
        {"timeout": 0},
        {"timeout": math.nan},
        {"timeout": math.inf},
        {"timeout": 31},
        {"timeout": "5"},
        {"families": []},
        {"families": "node_load1"},
        {"families": ["go_goroutines", 3, None]},
        {"fingerprint": "00"},
        {"fingerprint": 7},
        {"basic_auth": "a:b"},
        {"basic_auth": {"username": "a"}},
        {"basic_auth": {"username": "a:b", "password": "c"}},
        {"basic_auth": {"username": "a", "password": "\n"}},
        {"header": ["X-A", "b"]},
        {"header": {"name": "X-A", "value": "b\r\nc: d"}},
        {"header": {"name": "X A", "value": "b"}},
        {"header": {"name": "Host", "value": "b"}},
        {"header": {"name": "Connection", "value": "b"}},
        {"header": {"name": "Content-Length", "value": "5"}},
        {"header": {"name": "transfer-encoding", "value": "chunked"}},
        {"header": {"name": "Upgrade", "value": "h2c"}},
        {"header": {"name": "TE", "value": "trailers"}},
        {"header": {"name": "Trailer", "value": "X-A"}},
        {"header": {"name": "Accept-Encoding", "value": "gzip"}},
        {"header": {"name": "X-A"}},
        {"header": {"name": "Authorization", "value": "b"}, "basic_auth": LOGIN},
        # A credential where anybody could read it, or anybody could answer.
        {"scheme": "http", "basic_auth": LOGIN},
        {"scheme": "http", "header": {"name": "X-A", "value": "b"}},
        {"scheme": "http", "basic_auth": LOGIN, "fingerprint": "00" * 32},
        {"verify_ssl": False, "basic_auth": LOGIN},
    ],
)
def test_entries_that_cannot_be_read(changes):
    assert (
        target(entry(**{"port": 9100, "scheme": "https", **changes}), FAMILIES) is None
    )


def test_verify_ssl_is_off_only_when_it_says_so():
    for value in (None, 0, "", "false"):
        assert target(entry(9100, verify_ssl=value), ()).verify is True


def test_the_families_that_are_asked():
    asked = ["node_a", "node_a", "go_b", None, "node_\n", "node_c"]
    assert reading.families(asked) == ("node_a", "node_c")
    many = [f"node_{n}" for n in range(200)]
    assert reading.families(many) == tuple(many[:100])
    assert reading.families(None) == ()
    # Its own list, then the common one.
    assert target(entry(9100), ("node_c",)).families[0] == "node_load1"
    assert target(entry(9100, families=None), ("node_c",)).families == ("node_c",)


def test_a_target_never_shows_its_credentials():
    what = target(entry(9100, scheme="https", basic_auth=LOGIN), ())
    assert NAME not in repr(what) and "uthorization" not in repr(what)
    assert ssl.CERT_NONE == Reader()._unverified.verify_mode
