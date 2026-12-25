"""A relay and a root side of our own, for the remote shell's tests: a real TLS
WebSocket server on 127.0.0.1 with a certificate made here, and a script on a
unix socket."""

import asyncio
import datetime
import http
import ipaddress
import json
import ssl
import struct
from contextlib import asynccontextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _vectors(path):
    """Vectors copied as they are from the server's repository."""
    root = Path(__file__).parents[1]
    return json.loads((root / path).read_text(encoding="ascii"))


RAILS = _vectors("tests/fixtures/remote_shell/relay/rails.json")
ENVELOPES = _vectors("tests/fixtures/remote_shell/relay/envelopes.json")


def make_certificate(directory, name="localhost"):
    """A self-signed certificate for *name*: (path of certificate and key)."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    names = [x509.DNSName(name), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path = Path(directory) / f"{name}.pem"
    path.write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


# The most that the root side keeps of a recording, in bytes: section 10 of the
# protocol. All of it is sent again on each new connection.
KEPT = 3_650_000


class FakeRelay:
    """Serves each connection with the next of `scripts` (coroutines taking the
    connection; the last one repeats), after `statuses`, the answers that refuse
    an upgrade."""

    def __init__(self, certificate):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate)
        self.scripts = [hold]
        self.statuses = []
        self.requests = []
        self.received = []
        self.links = []
        self.subprotocols = ["fn-shell.v1"]
        self.port = None

    @asynccontextmanager
    async def serve(self):
        from websockets.asyncio.server import serve

        async with serve(
            self._handle,
            "127.0.0.1",
            0,
            ssl=self.context,
            subprotocols=self.subprotocols,
            process_request=self._process,
            ping_interval=None,
            compression="deflate",
            close_timeout=0.5,
        ) as server:
            self.port = server.sockets[0].getsockname()[1]
            yield self

    def _process(self, connection, request):
        self.requests.append(request)
        if not self.statuses:
            return None
        status, headers = self.statuses.pop(0)
        response = connection.respond(http.HTTPStatus(status), "refused\n")
        for name, value in headers:
            response.headers[name] = value  # adds: a name can come twice
        return response

    async def _handle(self, link):
        self.links.append(link)
        script = self.scripts.pop(0) if len(self.scripts) > 1 else self.scripts[0]
        await script(link)


async def hold(link):
    """Stay until the other side leaves."""
    await link.wait_closed()


def message(kind, content=b""):
    return struct.pack("!BI", kind, len(content)) + content


@asynccontextmanager
async def root_side(path, answer):
    """The root side's listener: `answer(reader, writer)` for each connection."""

    async def serve(reader, writer):
        try:
            await answer(reader, writer)
        finally:
            writer.close()

    server = await asyncio.start_unix_server(serve, path)
    try:
        yield server
    finally:
        server.close()


def reports(report, asked=None):
    """An answer() that gives *report* to each `status`."""

    async def answer(reader, writer):
        question = await reader.readexactly(5)
        if asked is not None:
            asked.append(question)
        writer.write(message(0x82, json.dumps(report).encode("utf-8")))
        await writer.drain()

    return answer
