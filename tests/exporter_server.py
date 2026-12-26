"""A little server on loopback that answers what a test tells it to, byte for
byte, for the tests of node_exporter_read.py and node_exporters.py."""

import datetime
import socket
import ssl
import struct
import threading
from contextlib import suppress
from urllib.parse import unquote

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def ok(page, *headers, status=200):
    """An answer with its Content-Length."""
    lines = [f"HTTP/1.1 {status} OK", f"Content-Length: {len(page)}", *headers]
    return "\r\n".join([*lines, "", ""]).encode() + page


class ExporterServer:
    """`answer` is the bytes sent to each request, or a function of the
    connection that sends them itself, or a dict of these by path, with its query
    or without: any other path is a 404. `requests` holds what arrived, `names`
    the SNI names, `connections` how many came."""

    def __init__(self, answer, certificate=None, client_ca=None, address="127.0.0.1"):
        self.answer = answer
        self.requests = []
        self.names = []
        self.connections = 0
        self.stopping = threading.Event()
        self.context = None
        if certificate is not None:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(certificate)
            self.context.sni_callback = lambda _s, name, _c: self.names.append(name)
            if client_ca is not None:
                self.context.verify_mode = ssl.CERT_REQUIRED
                self.context.load_verify_locations(client_ca)
        self.address = address
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        self.socket = socket.create_server((address, 0), family=family, backlog=500)
        self.port = self.socket.getsockname()[1]
        self.accepting = threading.Thread(target=self._accept, daemon=True)
        self.accepting.start()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.stopping.set()
        # close() alone does not wake the accept() of another thread.
        with suppress(OSError):
            socket.create_connection((self.address, self.port), 1).close()
        self.socket.close()
        # Its accept() keeps the port open until it returns.
        self.accepting.join(5)

    def _accept(self):
        while True:
            try:
                connection, _address = self.socket.accept()
            except OSError:
                # Closed before the last connection was taken.
                return
            if self.stopping.is_set():
                connection.close()
                return
            self.connections += 1
            threading.Thread(
                target=self._serve, args=(connection,), daemon=True
            ).start()

    def _answer_to(self, request):
        if not isinstance(self.answer, dict):
            return self.answer
        path = unquote(request.split(" ")[1])
        alone = path.split("?")[0]
        return self.answer.get(path, self.answer.get(alone, ok(b"", status=404)))

    def _serve(self, connection):
        with suppress(OSError):
            connection.settimeout(20)
            if self.context is not None:
                connection = self.context.wrap_socket(
                    connection, server_side=True, do_handshake_on_connect=False
                )
                try:
                    connection.do_handshake()
                except ssl.SSLError:
                    # What the client already sent is read first, without TLS:
                    # closing over it would throw away the alert we just sent.
                    while socket.socket.recv(connection, 65536):
                        pass
                    connection.close()
                    raise
            with connection:
                request = b""
                while b"\r\n\r\n" not in request:
                    data = connection.recv(65536)
                    if not data:
                        return
                    request += data
                request = request.decode()
                self.requests.append(request)
                answer = self._answer_to(request)
                if callable(answer):
                    answer(connection)
                else:
                    connection.sendall(answer)
                if self.context is not None:
                    connection.unwrap()


def reset(connection):
    """Cut `connection` with an RST, not a FIN."""
    connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


def certificate(path, name):
    """A self-signed certificate for `name`, with its key, at `path`. Returns
    its DER."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    made = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
        .add_extension(x509.BasicConstraints(True, None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(
        made.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return made.public_bytes(serialization.Encoding.DER)
