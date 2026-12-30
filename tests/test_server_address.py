"""API_URL and API_CA_FILE: a customer's own Fivenines server.

The TLS tests run a real server on a loopback port with certificates made here
by an authority of their own, through the real Synchronizer.get_conn: only the
name lookup is replaced (a test cannot write /etc/hosts; ci/test-distro.sh does
it with the built binary).
"""

import datetime
import errno
import http.server
import ipaddress
import os
import socket
import ssl
import subprocess
import sys
import threading
import traceback
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from dotenv import load_dotenv

from fivenines_agent import __main__ as main_module
from fivenines_agent import server_address
from fivenines_agent.log_lines_door import NO_ANSWER, Door
from fivenines_agent.server_address import (
    ServerAddress,
    SettingError,
    check_settings,
    load_env_file,
    parse_address,
)
from fivenines_agent.synchronizer import Synchronizer

HINDI = ("xn--j2bd4cyah0f.example", 443, True)

# --- API_URL ------------------------------------------------------------------


@pytest.mark.parametrize(
    "value, expected",
    [
        # What every agent without API_URL gets.
        ("api.fivenines.io", ("api.fivenines.io", 443, True)),
        ("mon.corp", ("mon.corp", 443, True)),
        ("mon.corp:8443", ("mon.corp", 8443, True)),
        ("mon.corp/", ("mon.corp", 443, True)),
        ("https://mon.corp", ("mon.corp", 443, True)),
        ("https://mon.corp/", ("mon.corp", 443, True)),
        ("HTTPS://mon.corp:8443/", ("mon.corp", 8443, True)),
        ("  mon.corp\t", ("mon.corp", 443, True)),
        ("mon.corp.", ("mon.corp", 443, True)),
        ("monitoring", ("monitoring", 443, True)),
        ("mon_1.corp", ("mon_1.corp", 443, True)),
        ("m\u00fcnchen.example", ("xn--mnchen-3ya.example", 443, True)),
        ("\u0939\u093f\u0928\u094d\u0926\u0940.example", HINDI),
        ("m\u00fcnchen.EXAMPLE", ("xn--mnchen-3ya.example", 443, True)),
        ("3com.example", ("3com.example", 443, True)),
        ("10.0.0.5", ("10.0.0.5", 443, True)),
        ("https://10.0.0.5:8443", ("10.0.0.5", 8443, True)),
        ("fd00::1", ("fd00::1", 443, True)),
        ("[fd00::1]", ("fd00::1", 443, True)),
        ("[fd00::1]:8443", ("fd00::1", 8443, True)),
        ("https://[fd00::1]:8443/", ("fd00::1", 8443, True)),
        # This machine: plain http, unless https is asked for.
        ("localhost", ("localhost", 80, False)),
        ("localhost:3000", ("localhost", 3000, False)),
        ("http://localhost:3000/", ("localhost", 3000, False)),
        ("http://127.0.0.1:3000", ("127.0.0.1", 3000, False)),
        ("http://[::1]:3000", ("::1", 3000, False)),
        ("https://localhost:8443", ("localhost", 8443, True)),
        # Only that name goes without the word http, as before API_URL took
        # more than a name.
        ("127.0.0.1:8443", ("127.0.0.1", 8443, True)),
        ("[::1]", ("::1", 443, True)),
        # Only the exact name is this machine.
        ("localhost.example", ("localhost.example", 443, True)),
        ("localhosted:3000", ("localhosted", 3000, True)),
    ],
)
def test_an_address_is_read(value, expected):
    assert parse_address(value) == expected


@pytest.mark.parametrize(
    "value, why",
    [
        ("", "is empty"),
        ("  ", "is empty"),
        ("http://mon.corp", "plain http"),
        ("http://10.0.0.5:3000", "plain http"),
        ("http://localhost.example", "plain http"),
        ("ftp://mon.corp", "is not an https address"),
        ("https://", "host name that cannot be read"),
        ("https:///", "host name that cannot be read"),
        (":8443", "host name that cannot be read"),
        ("mon..corp", "host name that cannot be read"),
        ("mon corp", "host name that cannot be read"),
        ("mon.corp\nX: y", "host name that cannot be read"),
        ("-mon.corp", "host name that cannot be read"),
        ("a" * 64 + ".corp", "host name that cannot be read"),
        ("\u00fc" * 80, "host name that cannot be read"),
        # The codec would read it as strasse.example, another name.
        ("stra\u00dfe.example", "xn-- form"),
        # Curly quotes, pasted from a document.
        ("\u201cmon.corp\u201d", "cannot be read"),
        ("mon\u2013corp.example", "cannot be read"),
        (".".join(["a" * 60] * 4 + ["a" * 12]), "host name that cannot be read"),
        ("a." * 200, "is too long"),
        ("https://mon.corp/api", "must not hold a path"),
        ("mon.corp?x=1", "must not hold a path"),
        ("mon.corp//", "must not hold a path"),
        ("mon.corp:", "between 1 and 65535"),
        ("mon.corp:0", "between 1 and 65535"),
        ("mon.corp:65536", "between 1 and 65535"),
        ("mon.corp:443x", "between 1 and 65535"),
        ("mon.corp:\u0664\u0664\u0663", "between 1 and 65535"),
        ("mon.corp:8443:1", "IPv6 address goes in brackets"),
        ("[mon.corp]:443", "brackets around"),
        ("[10.0.0.5]", "brackets around"),
        ("[fd00::1", "brackets around"),
        ("[fd00::1]443", "is not an address"),
        ("fe80::1%eth0", "network interface"),
        ("10.0.0.256", "not a valid IP address"),
        ("127.1", "not a valid IP address"),
        ("2130706433", "not a valid IP address"),
        ("0x7f.0x1", "not a valid IP address"),
    ],
)
def test_a_bad_address_is_refused_in_one_clear_line(value, why):
    with pytest.raises(SettingError) as refused:
        parse_address(value)
    message = str(refused.value)
    assert message.startswith("API_URL")
    assert why in message
    assert "expected host, host:port or https://host:port" in message
    assert "\n" not in message and message.isascii()


@pytest.mark.parametrize(
    "value",
    [
        # A user name or a password.
        "https://hunter2@mon.corp",
        "hunter2@mon.corp",
        "ftp://hunter2@h",
        # What follows the host.
        "https://mon.corp/hunter2",
        "mon.corp/hunter2/",
        "https://mon.corp/?key=hunter2",
        "mon.corp?key=hunter2",
        "mon.corp#hunter2",
        "mon.corp\\hunter2",
        "[fd00::1]/hunter2",
        "http://mon.corp/hunter2",
        # Refused before the path is looked at.
        "ftp://mon.corp/hunter2",
        "hunter2://mon.corp",
        "https://mon.corp/hunter2" + ".a" * 150,
        "hunter2." + "a." * 150,
        # Not a port, not a host.
        "mon.corp:hunter2",
        "admin:hunter2:x",
        "mon.corp:443 hunter2",
        "mon.corp hunter2",
        "mon.corp\nhunter2",
        "[hunter2]",
        "[fd00::1]hunter2",
        "fe80::1%hunter2",
        "hunter2-",
        "hunter2" + "-a" * 30,
        "hunter2.\u00fc.\u201c",
        "hunter2.stra\u00dfe",
    ],
)
def test_what_may_be_a_secret_is_never_shown(value):
    with pytest.raises(SettingError) as refused:
        parse_address(value)
    message = str(refused.value)
    assert "hunter2" not in message
    # The reason stays, and what to write.
    assert message.startswith("API_URL ")
    assert message.endswith("; expected host, host:port or https://host:port")


@pytest.mark.parametrize(
    "value",
    [
        "http://mon.corp",
        "http://mon.corp/",
        "HTTP://my_server:3000",
        "mon.corp:65536",
        "10.0.0.256",
    ],
)
def test_a_refused_scheme_host_and_port_are_shown(value):
    with pytest.raises(SettingError) as refused:
        parse_address(value)
    assert str(refused.value).startswith(f"API_URL '{value}' ")


def test_an_address_prints_as_a_url():
    assert str(ServerAddress("fd00::1", 8443, True)) == "https://[fd00::1]:8443"
    assert str(ServerAddress("localhost", 3000, False)) == "http://localhost:3000"


# --- A real server with an authority of its own -------------------------------


def _certificate(subject, issuer=None, names=(), authority=False):
    """(certificate, key) signed by *issuer*, or by itself."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    issuer_cert, issuer_key = issuer or (None, key)
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_cert.subject if issuer_cert else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(authority, None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=authority,
                crl_sign=authority,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(list(names)), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256()), key


def _pem(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM)


@pytest.fixture(scope="module")
def authority(tmp_path_factory):
    """A customer's authority: its files, and a server certificate for
    mon.corp and 127.0.0.1."""
    root = tmp_path_factory.mktemp("authority")
    ca = _certificate("Corp Root", authority=True)
    leaf, key = _certificate(
        "mon.corp",
        issuer=ca,
        names=(
            x509.DNSName("mon.corp"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ),
    )
    (root / "ca.pem").write_bytes(_pem(ca[0]))
    (root / "ca.der").write_bytes(ca[0].public_bytes(serialization.Encoding.DER))
    other = _certificate("Another Root", authority=True)
    (root / "other.pem").write_bytes(_pem(other[0]))
    (root / "server.pem").write_bytes(
        _pem(leaf)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return root


@pytest.fixture
def tls_server(authority):
    """A TLS server on a loopback port; (port, Host headers it read)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(authority / "server.pem")
    hosts = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            hosts.append(self.headers["Host"])
            # An unread body can reset the connection when it closes, and the
            # client then loses the answer (#528: suspected, not proved).
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(204)
            self.end_headers()

        def log_request(self, *args):
            pass

    class Server(http.server.HTTPServer):
        def get_request(self):
            sock, address = super().get_request()
            sock.settimeout(5)
            try:
                return context.wrap_socket(sock, server_side=True), address
            except OSError:
                # socketserver drops it without a word. A client that refuses
                # the certificate is expected; pytest shows this only when the
                # test fails.
                traceback.print_exc()
                raise

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_port, hosts
    server.shutdown()
    server.server_close()
    thread.join(5)


@pytest.fixture
def no_system_store(monkeypatch):
    monkeypatch.setattr(server_address, "is_windows", lambda: False)
    monkeypatch.setattr(server_address, "SYSTEM_CA_FILES", ())


@pytest.fixture
def mon_corp():
    """mon.corp is 127.0.0.1 for the system resolver (/etc/hosts); DNS, which
    would not know it, is never asked."""

    def lookup(host, *args, **kwargs):
        assert host == "mon.corp"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]

    with patch.object(server_address.socket, "getaddrinfo", lookup), patch(
        "fivenines_agent.synchronizer.DNSResolver"
    ) as dns:
        dns.return_value.resolve.side_effect = AssertionError("asked DNS")
        yield


def _connect():
    return Synchronizer("token", MagicMock(), {}).get_conn()


def _post_works(conn):
    conn.request("POST", "/collect", b"{}")
    return conn.getresponse().status == 204


def test_a_name_from_etc_hosts_and_the_customer_s_authority(
    monkeypatch, authority, tls_server, no_system_store, mon_corp
):
    port, hosts = tls_server
    monkeypatch.setenv("API_URL", f"https://mon.corp:{port}/")
    monkeypatch.setenv("API_CA_FILE", str(authority / "ca.pem"))
    conn = _connect()
    assert _post_works(conn)
    conn.close()
    # The port belongs in the Host header when it is not the default one.
    assert hosts == [f"mon.corp:{port}"]


def test_an_ip_address_needs_no_lookup(
    monkeypatch, authority, tls_server, no_system_store
):
    port, _ = tls_server
    monkeypatch.setenv("API_URL", f"https://127.0.0.1:{port}")
    monkeypatch.setenv("API_CA_FILE", str(authority / "ca.der"))
    with patch.object(server_address.socket, "getaddrinfo") as lookup, patch(
        "fivenines_agent.synchronizer.DNSResolver"
    ) as dns:
        conn = _connect()
    assert _post_works(conn)
    conn.close()
    lookup.assert_not_called()
    dns.return_value.resolve.assert_not_called()


def test_the_system_s_store_is_enough(
    monkeypatch, authority, tls_server, no_system_store, mon_corp
):
    port, _ = tls_server
    monkeypatch.setattr(
        server_address,
        "SYSTEM_CA_FILES",
        (str(authority / "missing"), str(authority / "ca.pem")),
    )
    monkeypatch.setenv("API_URL", f"mon.corp:{port}")
    conn = _connect()
    assert _post_works(conn)
    conn.close()


@pytest.mark.parametrize("ca_file", [None, "other.pem"])
def test_an_unknown_authority_is_refused_and_said(
    monkeypatch, capsys, authority, tls_server, no_system_store, mon_corp, ca_file
):
    port, hosts = tls_server
    monkeypatch.setenv("API_URL", f"mon.corp:{port}")
    if ca_file:
        monkeypatch.setenv("API_CA_FILE", str(authority / ca_file))
    assert _connect() is None
    assert hosts == []
    out = capsys.readouterr().out
    assert "[ERROR]" in out and "CERTIFICATE_VERIFY_FAILED" in out
    assert "name its file in API_CA_FILE" in out


def test_the_hint_is_for_a_customer_s_server_alone(monkeypatch):
    error = ssl.SSLCertVerificationError("unknown")
    error.verify_code = 20
    assert server_address.certificate_hint(error) == ""
    monkeypatch.setenv("API_URL", "mon.corp")
    assert "API_CA_FILE" in server_address.certificate_hint(error)


def test_the_connection_builds_no_context_of_its_own(
    monkeypatch, authority, tls_server, no_system_store, mon_corp
):
    """http.client's default one loads every Windows store whole: a bad entry
    there would fail a connection that was already checked."""
    port, hosts = tls_server
    monkeypatch.setenv("API_URL", f"mon.corp:{port}")
    monkeypatch.setenv("API_CA_FILE", str(authority / "ca.pem"))
    with patch(
        "http.client.ssl._create_default_https_context", side_effect=ssl.SSLError
    ):
        conn = _connect()
    assert _post_works(conn)
    conn.close()


def test_a_certificate_for_another_name_is_refused(
    monkeypatch, capsys, authority, tls_server, no_system_store
):
    port, hosts = tls_server
    monkeypatch.setenv("API_URL", f"other.corp:{port}")
    monkeypatch.setenv("API_CA_FILE", str(authority / "ca.pem"))
    answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
    with patch.object(server_address.socket, "getaddrinfo", return_value=answer):
        assert _connect() is None
    assert hosts == []
    out = capsys.readouterr().out
    assert "Hostname mismatch" in out
    # The authority is known: the hint would point at the wrong thing.
    assert "API_CA_FILE" not in out


# --- Another address than API_URL's: the journal's lines ------------------------


def _send_lines(port):
    door = Door(Synchronizer("token", MagicMock(), {}).lines_conn)
    return door.post(b"x", "made-up", ServerAddress("mon.corp", port, True))


def test_the_lines_go_to_their_own_address(
    monkeypatch, authority, tls_server, no_system_store, mon_corp
):
    """By the resolver and the authorities of API_URL, which is asked nothing:
    its name is unknown to mon_corp."""
    port, hosts = tls_server
    monkeypatch.setenv("API_URL", "api.corp")
    monkeypatch.setenv("API_CA_FILE", str(authority / "ca.pem"))
    assert _send_lines(port).status == 204
    assert hosts == [f"mon.corp:{port}"]


def test_the_lines_wait_for_a_certificate_that_is_good(
    monkeypatch, capsys, tls_server, no_system_store
):
    """Without API_URL: DNS alone, certifi alone, and no byte of a request."""
    port, hosts = tls_server
    monkeypatch.delenv("API_URL", raising=False)
    with patch("fivenines_agent.synchronizer.DNSResolver") as dns:
        dns.return_value.resolve.side_effect = lambda family: (
            [MagicMock(address="127.0.0.1")] if family == "A" else []
        )
        assert _send_lines(port) == NO_ANSWER
    dns.assert_called_once_with("mon.corp")
    assert hosts == []


@pytest.mark.parametrize("own", [False, True])
def test_the_log_never_takes_the_lines_address_for_api_url_s(monkeypatch, capsys, own):
    """The two can have one name. With a server of the customer's own the reason
    is said, for its certificate or its firewall is theirs to put right."""
    monkeypatch.setenv("LOG_LEVEL", "debug")
    monkeypatch.delenv("API_URL", raising=False)
    if own:
        monkeypatch.setenv("API_URL", "mon.corp")
    known = {socket.AF_INET: "127.0.0.1"}
    with patch(
        "fivenines_agent.synchronizer.known_addresses", return_value=(known, None)
    ), patch("fivenines_agent.synchronizer.socket.socket") as made:
        made.return_value.connect.side_effect = ConnectionRefusedError("refused")
        assert _send_lines(443) == NO_ANSWER
        said = capsys.readouterr().out.splitlines()
        assert _connect() is None
    level = "[ERROR]" if own else "[DEBUG]"
    (why,) = [line for line in said if "Failed to connect" in line]
    assert why.startswith(level)
    assert "Failed to connect to the address of the log lines via A: refused" in why
    (end,) = [line for line in said if "Could not connect" in line]
    assert end.startswith("[DEBUG]") and "the address of the log lines: mon.corp" in end
    assert "API host" not in "".join(said)
    # /collect's own words.
    ours = capsys.readouterr().out
    assert "Failed to connect via A: refused" in ours and "log lines" not in ours
    (end,) = [line for line in ours.splitlines() if "Could not connect" in line]
    assert end.startswith("[ERROR]") and "Could not connect to API host: " in end


# --- Without API_URL ----------------------------------------------------------


def test_without_api_url_the_trust_and_the_lookup_are_the_bundled_ones(
    monkeypatch, capsys, authority
):
    """What every fivenines.io agent runs: DNS alone, certifi alone, no word
    in the log, even where the system trusts more."""
    monkeypatch.setattr(server_address, "SYSTEM_CA_FILES", (str(authority / "ca.pem"),))
    built = []
    real = ssl.create_default_context

    def build(**kwargs):
        built.append((kwargs, real(**kwargs)))
        return built[-1][1]

    dns = MagicMock()
    dns.return_value.resolve.return_value = []
    with patch("fivenines_agent.synchronizer.DNSResolver", dns), patch(
        "fivenines_agent.synchronizer.ssl.create_default_context", build
    ), patch.object(server_address.socket, "getaddrinfo") as lookup:
        check_settings()
        assert capsys.readouterr().out == ""
        assert _connect() is None
    lookup.assert_not_called()
    dns.assert_called_once_with("api.fivenines.io")
    # No timeout of ours: dnspython's own 5 s a family.
    assert dns.return_value.resolve.call_args_list == [call("A"), call("AAAA")]
    import certifi

    ((kwargs, context),) = built
    assert kwargs == {"cafile": certifi.where()}
    assert len(context.get_ca_certs()) == len(
        real(cafile=certifi.where()).get_ca_certs()
    )
    assert not any("Corp Root" in str(c["subject"]) for c in context.get_ca_certs())


def test_without_api_url_a_failed_connection_stays_at_debug(monkeypatch, capsys):
    dns = MagicMock()
    dns.return_value.resolve.return_value = [MagicMock(address="192.0.2.1")]
    refused = MagicMock()
    refused.return_value.connect.side_effect = ConnectionRefusedError("refused")
    with patch("fivenines_agent.synchronizer.DNSResolver", dns), patch(
        "fivenines_agent.synchronizer.socket.socket", refused
    ):
        assert _connect() is None
        assert "Failed to connect via" not in capsys.readouterr().out
        monkeypatch.setenv("LOG_LEVEL", "debug")
        assert _connect() is None
    assert "Failed to connect via A: refused" in capsys.readouterr().out


def test_without_api_url_the_request_names_the_bare_host():
    """Port 443, and no port in the Host header, which a customer's server on
    another port gets."""
    dns = MagicMock()
    dns.return_value.resolve.return_value = [MagicMock(address="192.0.2.1")]
    with patch("fivenines_agent.synchronizer.DNSResolver", dns), patch(
        "fivenines_agent.synchronizer.socket.socket"
    ) as sockets, patch("fivenines_agent.synchronizer._get_ssl_context") as context:
        conn = _connect()
    sockets.return_value.connect.assert_called_once_with(("192.0.2.1", 443))
    wrap = context.return_value.wrap_socket
    wrap.assert_called_once_with(
        sockets.return_value, server_hostname="api.fivenines.io"
    )
    conn.request("POST", "/collect", b"{}")
    sent = b"".join(c.args[0] for c in wrap.return_value.sendall.call_args_list)
    assert b"\r\nHost: api.fivenines.io\r\n" in sent


# --- The lookup ---------------------------------------------------------------


def test_each_family_keeps_its_first_address(monkeypatch):
    monkeypatch.setenv("API_URL", "mon.corp")
    v4, v6 = socket.AF_INET, socket.AF_INET6
    answers = [
        (v6, 1, 6, "", ("fd00::1", 0, 0, 0)),
        (v4, 1, 6, "", ("10.0.0.5", 0)),
        (v4, 1, 6, "", ("10.0.0.6", 0)),
    ]
    with patch.object(server_address.socket, "getaddrinfo", return_value=answers):
        known, timeout = server_address.known_addresses(parse_address("mon.corp"))
    assert known == {v4: "10.0.0.5", v6: "fd00::1"}
    assert timeout == pytest.approx(5, abs=0.5)


def test_a_family_without_an_address_is_not_tried(monkeypatch, capsys):
    """IPv6 only: no A lookup, and DNS is not asked for what the system said."""
    monkeypatch.setenv("API_URL", "mon.corp")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    answers = [(socket.AF_INET6, 1, 6, "", ("fd00::1", 0, 0, 0))]
    refused = MagicMock()
    refused.return_value.connect.side_effect = ConnectionRefusedError("refused")
    with patch.object(
        server_address.socket, "getaddrinfo", return_value=answers
    ), patch("fivenines_agent.synchronizer.socket.socket", refused), patch(
        "fivenines_agent.synchronizer.forget_after_connect_failure"
    ) as forget:
        assert _connect() is None
    out = capsys.readouterr().out
    assert "Trying AAAA (fd00::1)" in out and "Trying A (" not in out
    # DNS gave nothing, so it has nothing to forget.
    forget.assert_not_called()


@pytest.mark.parametrize(
    "error", [socket.gaierror(-2, "unknown"), RuntimeError("can't start new thread")]
)
def test_dns_is_asked_when_the_system_does_not_know(monkeypatch, error):
    monkeypatch.setenv("API_URL", "mon.corp")
    dns = MagicMock()
    dns.return_value.resolve.return_value = []
    with patch.object(server_address.socket, "getaddrinfo", side_effect=error), patch(
        "fivenines_agent.synchronizer.DNSResolver", dns
    ):
        assert _connect() is None
    assert [c.args for c in dns.return_value.resolve.call_args_list] == [
        ("A",),
        ("AAAA",),
    ]
    for c in dns.return_value.resolve.call_args_list:
        assert c.kwargs == {"timeout": pytest.approx(5, abs=0.5)}


@pytest.mark.parametrize("spent, left", [(4.5, 2.75), (5.0, 2.5)])
def test_dns_gets_the_time_the_system_left(monkeypatch, spent, left):
    """A lookup that fails late costs as much as one that never answers."""
    monkeypatch.setenv("API_URL", "mon.corp")
    clock = MagicMock(side_effect=[100.0, 100.0 + spent])
    monkeypatch.setattr(server_address.time, "monotonic", clock)
    monkeypatch.setattr(server_address, "system_lookup", lambda host: {})
    known = server_address.known_addresses(parse_address("mon.corp"))
    assert known == (None, left)


def test_a_stuck_lookup_is_abandoned_once(monkeypatch):
    monkeypatch.setenv("API_URL", "mon.corp")
    monkeypatch.setattr(server_address, "SYSTEM_LOOKUP_TIMEOUT", 0.05)
    release = threading.Event()
    calls = []

    def stuck(*args, **kwargs):
        calls.append(args)
        release.wait(10)
        return []

    dns = MagicMock()
    dns.return_value.resolve.return_value = []
    try:
        with patch.object(server_address.socket, "getaddrinfo", stuck), patch(
            "fivenines_agent.synchronizer.DNSResolver", dns
        ):
            assert _connect() is None
            # The first still runs: no second thread behind it.
            assert _connect() is None
            assert len(calls) == 1
            assert dns.return_value.resolve.call_count == 4
            release.set()
            for worker in server_address._stalled_lookups:
                worker.join(5)
            assert _connect() is None
            assert len(calls) == 2
    finally:
        release.set()


def test_two_threads_never_forget_a_stuck_lookup(monkeypatch):
    """Two that connect together may each start one; the one that ends must
    not hide the one that does not."""
    stuck, ended = threading.Event(), MagicMock()
    ended.is_alive.return_value = False
    worker = threading.Thread(target=stuck.wait, args=(10,), daemon=True)
    worker.start()
    monkeypatch.setattr(server_address, "_stalled_lookups", [worker, ended])
    try:
        with patch.object(server_address.socket, "getaddrinfo") as lookup:
            assert server_address.system_lookup("mon.corp") == {}
            lookup.assert_not_called()
            assert server_address._stalled_lookups == [worker]
    finally:
        stuck.set()


# --- API_CA_FILE --------------------------------------------------------------


def _context():
    return ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def test_every_certificate_of_the_file_is_trusted(authority, tmp_path):
    """Two of them, Windows line ends, and what else a bundle can hold."""
    both = (authority / "ca.pem").read_bytes() + b"\nsubject=caf\xc3\xa9\n"
    both += b"-----BEGIN X509 CRL-----\nMIIB\n-----END X509 CRL-----\n---------\n"
    both += (authority / "other.pem").read_bytes()
    path = tmp_path / "both.pem"
    path.write_bytes(both.replace(b"\n", b"\r\n"))
    context = _context()
    server_address.add_ca_file(context, str(path))
    assert len(context.get_ca_certs()) == 2


def test_a_file_that_is_not_one_is_refused(monkeypatch, authority, tmp_path):
    good = (authority / "ca.pem").read_bytes()
    der = (authority / "ca.der").read_bytes()
    damaged = good.replace(b"\nMI", b"\nAA", 1)
    assert damaged != good
    files = {
        "empty": (b"", "is not a certificate file"),
        "text": (b"hello\n", "is not a certificate file"),
        "utf16": (good.decode().encode("utf-16"), "is not a certificate file"),
        "cut": (good + good[: len(good) // 2], "is cut or damaged"),
        "cut_first_line": (good + b"-----BEGIN CERTIFIC", "is cut or damaged"),
        "mark_then_cut": (
            b"\xef\xbb\xbf-----BEGIN CERTIFIC\n" + good,
            "is cut or damaged",
        ),
        "utf16_appended": (good + good.decode().encode("utf-16"), "is cut or damaged"),
        "second_on_a_line": (good + b"x -----BEGIN CERTIFICATE-----", "is cut"),
        "no_dash": (good + good[1:], "is cut or damaged"),
        "damaged": (damaged, "is not a certificate file"),
        "cut_der": (der[:-10], "is not a certificate file"),
    }
    for name, (content, why) in files.items():
        path = tmp_path / name
        path.write_bytes(content)
        with pytest.raises(SettingError, match=why) as refused:
            server_address.add_ca_file(_context(), str(path))
        assert name in str(refused.value)
    with pytest.raises(SettingError, match="cannot be read: No such file"):
        server_address.add_ca_file(_context(), str(tmp_path / "missing"))
    with pytest.raises(SettingError, match="cannot be read"):
        server_address.add_ca_file(_context(), str(tmp_path))
    with pytest.raises(SettingError, match="is not an absolute path"):
        server_address.add_ca_file(_context(), "ca.pem")
    monkeypatch.setattr(server_address, "CA_FILE_MAX_BYTES", 10)
    with pytest.raises(SettingError, match="is too large"):
        server_address.add_ca_file(_context(), str(authority / "ca.pem"))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX")
def test_a_fifo_is_refused_without_waiting(tmp_path):
    path = tmp_path / "fifo"
    os.mkfifo(path)
    with pytest.raises(SettingError, match="is not a file"):
        server_address.add_ca_file(_context(), str(path))


def test_a_bad_file_never_makes_a_context(monkeypatch, tmp_path):
    """A file that went bad after the start: no connection, never one checked
    by the lists that are left."""
    monkeypatch.setenv("API_URL", "mon.corp")
    monkeypatch.setenv("API_CA_FILE", str(tmp_path / "gone.pem"))
    with pytest.raises(SettingError):
        _connect()


# --- The system's list --------------------------------------------------------


def test_a_system_list_that_cannot_be_read_is_said(monkeypatch, capsys, tmp_path):
    broken = tmp_path / "bundle.pem"
    broken.write_text("not a certificate\n")
    monkeypatch.setattr(server_address, "is_windows", lambda: False)
    monkeypatch.setattr(server_address, "SYSTEM_CA_FILES", (str(broken),))
    context = _context()
    server_address.add_system_store(context)
    assert "[ERROR]" in capsys.readouterr().out
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_the_windows_stores_lose_only_a_bad_certificate(monkeypatch, authority):
    good = (authority / "ca.der").read_bytes()
    other = ssl.PEM_cert_to_DER_cert((authority / "other.pem").read_text())
    server_auth = ssl.Purpose.SERVER_AUTH.oid
    stores = {
        "ROOT": [
            (b"junk", "x509_asn", True),
            (good, "x509_asn", True),
            (other, "pkcs_7_asn", True),
            (other, "x509_asn", {ssl.Purpose.CLIENT_AUTH.oid}),
        ],
        "CA": [],
    }
    monkeypatch.setattr(server_address, "is_windows", lambda: True)
    monkeypatch.setattr(
        server_address.ssl, "enum_certificates", stores.__getitem__, raising=False
    )
    context = _context()
    server_address.add_system_store(context)
    assert len(context.get_ca_certs()) == 1
    stores["CA"] = [(other, "x509_asn", {server_auth})]
    server_address.add_system_store(context)
    assert len(context.get_ca_certs()) == 2


def test_the_real_system_store_is_read(monkeypatch):
    """The runner's own: the Windows job reads the real certificate stores."""
    if not server_address.is_windows() and not any(
        os.path.isfile(path) for path in server_address.SYSTEM_CA_FILES
    ):
        pytest.skip("no certificate list on this machine")
    context = _context()
    server_address.add_system_store(context)
    assert context.get_ca_certs()


# --- The start ----------------------------------------------------------------


@pytest.fixture
def agent_class(monkeypatch):
    agent = MagicMock()
    monkeypatch.setattr("fivenines_agent.agent.Agent", agent)
    monkeypatch.setattr(
        "fivenines_agent.agent_update.acquire_agent_lock",
        MagicMock(return_value=("error", None)),
    )
    monkeypatch.setattr(main_module.signal, "signal", MagicMock())
    return agent


@pytest.mark.parametrize(
    "name, value",
    [
        ("API_URL", "http://mon.corp"),
        ("API_URL", ""),
        ("API_CA_FILE", "/no/such.pem"),
    ],
)
def test_the_agent_does_not_start_on_a_bad_setting(
    monkeypatch, capsys, agent_class, name, value
):
    value = os.path.abspath(value) if name == "API_CA_FILE" else value
    monkeypatch.setenv("API_URL", "mon.corp")
    monkeypatch.setenv(name, value)
    monkeypatch.setattr("sys.argv", ["fivenines-agent"])
    with pytest.raises(SystemExit) as exit_info:
        main_module.start()
    assert exit_info.value.code == 1
    agent_class.assert_not_called()
    lines = [line for line in capsys.readouterr().out.splitlines() if name in line]
    assert len(lines) == 1 and lines[0].startswith("[CRITICAL]")

    # A dry run sends nothing: it says so and goes on.
    monkeypatch.setattr("sys.argv", ["fivenines-agent", "--dry-run"])
    main_module.start()
    agent_class.return_value.run.assert_called_once_with()
    assert name in capsys.readouterr().out


def test_the_agent_says_where_it_reports(monkeypatch, capsys, authority, agent_class):
    monkeypatch.setenv("API_URL", "mon.corp")
    monkeypatch.setenv("API_CA_FILE", str(authority / "ca.pem"))
    monkeypatch.setattr("sys.argv", ["fivenines-agent"])
    main_module.start()
    agent_class.return_value.run.assert_called_once_with()
    assert "Reporting to https://mon.corp:443 (API_URL)" in capsys.readouterr().out


@pytest.mark.parametrize("address", ["mon.corp", None])
def test_only_a_customer_s_agent_writes_each_line_at_once(
    monkeypatch, agent_class, address
):
    """The frozen binary ignores PYTHONUNBUFFERED: its lines wait for 8 KB."""
    out = MagicMock(errors="backslashreplace")
    monkeypatch.setattr("sys.stdout", out)
    monkeypatch.setattr("sys.argv", ["fivenines-agent"])
    if address:
        monkeypatch.setenv("API_URL", address)
    main_module.start()
    expected = [call(line_buffering=True)] if address else []
    assert out.reconfigure.call_args_list == expected


def test_without_a_server_of_its_own_an_agent_ignores_the_file(
    monkeypatch, capsys, tmp_path, agent_class
):
    """fivenines.io's agents ran whatever these said before: they still do,
    and trust no more than they did."""
    monkeypatch.setenv("API_CA_FILE", str(tmp_path / "gone.pem"))
    monkeypatch.setattr("sys.argv", ["fivenines-agent"])
    main_module.start()
    agent_class.return_value.run.assert_called_once_with()
    assert "[WARN]" in capsys.readouterr().out
    context = MagicMock()
    server_address.add_authorities(context)
    assert context.mock_calls == []

    monkeypatch.delenv("API_CA_FILE")
    path = tmp_path / ".env"
    path.write_text("API_CA_FILE: /x\n")
    load_env_file(path)
    check_settings()


def test_an_empty_ca_file_is_an_unset_one(monkeypatch):
    monkeypatch.setenv("API_CA_FILE", " ")
    assert server_address.ca_file() is None


def _start_with_env_file(tmp_path, content):
    """What start() of a new process does with this `.env`: a stub Agent says
    which server it would report to."""
    (tmp_path / ".env").write_bytes(content)
    env = {k: v for k, v in os.environ.items() if k != "DRY_RUN"}
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys\n"
            "import fivenines_agent.agent as agent\n"
            "from fivenines_agent.env import api_url\n"
            "class Agent:\n"
            "    def run(self):\n"
            "        print('server', api_url())\n"
            "agent.Agent = Agent\n"
            "from fivenines_agent.__main__ import start\n"
            "sys.argv = ['fivenines_agent']\n"
            "start()\n",
        ],
        env={**env, "CONFIG_DIR": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.parametrize(
    "content, server",
    [
        (b"API_URL=mon.corp\n", "mon.corp"),
        (b"export API_URL = 'mon.corp:8443' # ours\n", "mon.corp:8443"),
        # Windows PowerShell 5.1's `-Encoding UTF8` starts the file with a byte
        # order mark, which hides the name of the first line.
        (b"\xef\xbb\xbfAPI_URL=mon.corp\r\n", "mon.corp"),
        # Nobody asked for another server: fivenines.io's, whatever else is
        # wrong with the file.
        (b"# API_URL: mon.corp\nLOG_LEVEL: x\n", "api.fivenines.io"),
    ],
)
def test_the_env_file_names_the_server(tmp_path, content, server):
    result = _start_with_env_file(tmp_path, content)
    assert result.stdout.splitlines()[-1] == f"server {server}", result.stderr


@pytest.mark.parametrize(
    "line",
    [
        b'API_URL="hunter2',
        b"API_URL: hunter2",
        b"API_URL",
        b"API_URL=a\nAPI_CA_FILE: /x",
    ],
)
def test_a_line_of_the_env_file_that_cannot_be_read_stops_the_agent(tmp_path, line):
    """python-dotenv skips such a line: the agent would report to fivenines.io
    with the customer's token."""
    result = _start_with_env_file(tmp_path, b"LOG_LEVEL=info\n" + line + b"\n")
    assert result.returncode == 1
    (said,) = result.stdout.splitlines()
    assert said.startswith("[CRITICAL]") and "without a value" in said
    assert "hunter2" not in said


@pytest.fixture
def own_environ(monkeypatch):
    """What a .env puts in the environment goes away with the test."""
    monkeypatch.setattr(os, "environ", os.environ.copy())


@pytest.fixture
def load(own_environ, tmp_path):
    def _load(content):
        path = tmp_path / ".env"
        path.write_text(content, encoding="utf-8", newline="")
        load_env_file(path)

    return _load


@pytest.mark.parametrize(
    "content",
    [
        "API_URL: mon.corp",
        "API_URL:https://mon.corp/?a=b",
        '"API_URL"=mon.corp',
        "API_URL mon.corp",
        "API_URL",
        "  export API_URL",
        'API_URL="mon.corp',
        "\ufeffAPI_URL: mon.corp",
        # The open quote of another key hides the line from python-dotenv.
        'LOG_LEVEL="info\nAPI_URL=mon.corp\nAPI_CA_FILE="/etc/ca.crt"',
        # Even when the quote closes later: python-dotenv reads one value.
        'API_CA_FILE="/etc/ca.crt\nAPI_URL=mon.corp"',
        'LOG_LEVEL="info\nAPI_URL=mon.corp\nNAME="',
        # The whole line in quotes is a name without a value.
        "'API_URL=mon.corp'",
        "export 'API_URL=mon.corp'",
        "'API_URL: mon.corp'",
        "'API_URL mon.corp'",
        "NOTE='Hints:\n  \"API_URL\" : mon.corp\nend'",
        '"API_URL=mon.corp"',
        "API_URL=mon.corp\n'API_CA_FILE=/x'",
        "API_URL=mon.corp\r\nAPI_CA_FILE: /x\r\n",
        # The last line that names it is the one python-dotenv keeps.
        "API_URL=old.corp\nAPI_URL: mon.corp",
    ],
)
def test_a_setting_without_a_value_is_refused(load, content):
    load(content)
    with pytest.raises(SettingError, match="without a value"):
        check_settings()


@pytest.mark.parametrize(
    "content",
    [
        "API_URL.bak=old.corp",
        "API_URL-OLD=old.corp",
        "API_URL_OLD: old.corp",
        "\ufeffAPI_URL.bak=old.corp",
        "#API_URL: old.corp",
        "'API_URL:backup'=old.corp",
        # A quoted name ends at its own quote.
        "'API_URL \"old\"'=retired",
        "'API_URL: \"old\"'=retired",
        # Text in the value of another key.
        'NOTE="Hints:\nAPI_URL is optional\nend"',
        "NOTE='API_URL\nAPI_URL\nAPI_CA_FILE'",
        '"API_URL:backup"=old.corp',
        "LOG_LEVEL: info\nDRY_RUN",
    ],
)
def test_another_line_never_names_the_server(load, content):
    """Most of all a line put out of use by renaming it."""
    load(content + "\n")
    check_settings()
    assert "API_URL" not in os.environ


@pytest.mark.parametrize(
    "content, server, path",
    [
        ("\ufeffAPI_URL=mon.corp", "mon.corp", None),
        ("\ufeff# ours\r\nAPI_URL=mon.corp\r\n", "mon.corp", None),
        ("\ufeffAPI_URL=a.corp\nAPI_URL=b.corp", "b.corp", None),
        ("\ufeffAPI_URL: a.corp\nAPI_URL=b.corp", "b.corp", None),
        # `${NAME}` reads the file's own first line and the environment.
        ("\ufeffD=corp\nAPI_URL=mon.${D}", "mon.corp", None),
        ("\ufeffAPI_URL=m\nAPI_CA_FILE=${HERE}/${API_URL}", "m", "/ca/m"),
    ],
)
def test_the_byte_order_mark_hides_neither_setting(
    monkeypatch, load, content, server, path
):
    monkeypatch.setenv("HERE", "/ca")
    load(content)
    assert os.environ["API_URL"] == server
    assert server_address.ca_file() == path


@pytest.mark.parametrize(
    "content",
    [
        "LOG_LEVEL=debug\nA='x y'\nB=${A}-1\nbad line\nC\n",
        "\ufeffLOG_LEVEL=debug\nA=1\n",
        "\ufeffLOG_LEVEL=debug\nAPI_CA_FILE=/x\n",
        "API_URL=mon.corp\nA=1\n",
        "",
    ],
)
def test_every_other_variable_is_loaded_as_before(
    monkeypatch, own_environ, tmp_path, content
):
    """fivenines.io's agents read the same names and values as they did with
    python-dotenv alone, the first name behind a byte order mark included."""
    path = tmp_path / ".env"
    path.write_text(content, encoding="utf-8")
    before = os.environ.copy()
    load_dotenv(dotenv_path=path)
    expected = os.environ.copy()
    monkeypatch.setattr(os, "environ", before)
    load_env_file(path)
    assert os.environ == expected


@pytest.mark.parametrize("content", ["API_URL: b.corp\n", "\ufeffAPI_URL=b.corp\n"])
def test_the_environment_wins_over_the_env_file(monkeypatch, load, content):
    monkeypatch.setenv("API_URL", "mon.corp")
    load(content)
    check_settings()
    assert os.environ["API_URL"] == "mon.corp"


def test_windows_reads_the_names_in_any_case(monkeypatch, load):
    monkeypatch.setattr(server_address, "is_windows", lambda: False)
    load("api_url: mon.corp\n")
    check_settings()
    monkeypatch.setattr(server_address, "is_windows", lambda: True)
    load("\ufeffapi_url=mon.corp\n")
    assert os.environ["API_URL"] == "mon.corp"
    del os.environ["API_URL"]
    load("api_url: mon.corp\n")
    with pytest.raises(SettingError, match="API_URL without a value"):
        check_settings()


@pytest.mark.parametrize("value", ["1", "True", "t", "YES", "y", "0", "", "on"])
def test_python_dotenv_s_own_switch_still_leaves_the_file_alone(
    monkeypatch, own_environ, tmp_path, value
):
    """With it, python-dotenv never opened a file the account cannot read."""
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", value)
    path = tmp_path / ".env"
    path.write_text("A=1\n")
    load_dotenv(dotenv_path=path)
    read = os.environ.pop("A", None)
    load_env_file(path)
    assert os.environ.get("A") == read
    path.write_bytes(b"API_URL: caf\xe9\n")
    if read is None:
        load_env_file(path)
        check_settings()


def test_without_an_env_file_there_is_nothing_to_read(capsys, tmp_path):
    load_env_file(tmp_path / ".env")
    load_env_file(tmp_path)
    check_settings()
    assert "API_URL" not in os.environ
    assert capsys.readouterr().out == ""


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs and links are POSIX")
def test_an_env_file_that_is_a_pipe_or_a_dead_link(own_environ, capsys, tmp_path):
    pipe, link = tmp_path / "pipe", tmp_path / "link"
    os.mkfifo(pipe)
    writer = threading.Thread(target=pipe.write_text, args=("API_URL=mon.corp\n",))
    writer.start()
    load_env_file(pipe)
    writer.join(timeout=10)
    assert os.environ["API_URL"] == "mon.corp"
    assert capsys.readouterr().out == ""
    link.symlink_to(tmp_path / "gone")
    load_env_file(link)
    assert "[ERROR]" in capsys.readouterr().out


# Value: protects=an agent that may not read its .env stops and says which file and which account, so a host of a customer's own server never reports to fivenines.io instead; fails_when=the unreadable file (or a link or directory the account cannot look through) is taken for an absent one, the line loses the path or the account, or the exit code reads as a clean stop; why_new=only an unreadable .env's traceback was known, and a link to one went on; seam=os.stat/open refuse as Windows and POSIX do for a missing right, since CI can run as root; no_claim=the rights themselves
@pytest.mark.parametrize("refused", ["open", "stat"])
@pytest.mark.parametrize("known", [True, False])
def test_an_env_file_the_account_may_not_read_stops_the_agent(
    own_environ, monkeypatch, capsys, tmp_path, refused, known
):
    path = tmp_path / ".env"
    path.write_text("API_URL=mon.corp\n")

    def refuse(*args, **kwargs):
        raise PermissionError(errno.EACCES, "Permission denied", str(path))

    def user():
        if known:
            return "fivenines-agent"
        raise OSError("no username set in the environment")

    with monkeypatch.context() as patched:
        if refused == "open":
            patched.setattr(server_address, "open", refuse, raising=False)
        else:
            # os.path.isfile() reads a refused stat as "no such file".
            patched.setattr(server_address.os.path, "isfile", lambda p: False)
            patched.setattr(server_address.os, "stat", refuse)
        patched.setattr(server_address.getpass, "getuser", user)
        with pytest.raises(SystemExit) as stopped:
            load_env_file(str(path))
    assert stopped.value.code == 1
    out = capsys.readouterr().out
    assert out.startswith("[CRITICAL]") and out.count("\n") == 1
    assert str(path) in out
    assert ("fivenines-agent" if known else "unknown") in out
    assert "API_URL" not in os.environ


@pytest.mark.parametrize(
    "caller", ["ci/test-distro.sh", ".github/workflows/windows.yml"]
)
def test_the_built_binary_is_tested_against_a_customer_s_server(caller):
    """These tests run the source: only ci/test-server-address.py shows the
    frozen binary reading a system's hosts file and certificate list."""
    root = Path(__file__).resolve().parent.parent
    lines = (root / caller).read_text(encoding="utf-8").splitlines()
    commands = [line for line in lines if not line.lstrip().startswith("#")]
    assert any("ci/test-server-address.py" in line for line in commands)
