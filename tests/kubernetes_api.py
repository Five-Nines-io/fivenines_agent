"""A Kubernetes API server for tests: HTTPS, with a CA of its own, and the few
lists the Kubernetes agent reads. Every name and address in it is invented.
"""

import contextlib
import datetime
import ipaddress
import json
import socket
import ssl
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from fivenines_agent.cluster import kubelet
from fivenines_agent.cluster.api import ApiServer
from fivenines_agent.cluster.reading import KUBE_SYSTEM, PATHS, VERSION_PATH

HANDSHAKE, IDLE = 10, 60  # seconds
TOKEN = "example.service-account.token"
CERTIFICATE_END = datetime.datetime(2099, 9, 14, 8, 12, 29, tzinfo=datetime.UTC)


def uid(name):
    """The same made-up uid for the same name."""
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, name))


def _key_usage(*allowed):
    names = (
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "key_cert_sign",
        "crl_sign",
        "encipher_only",
        "decipher_only",
    )
    return x509.KeyUsage(**{name: name in allowed for name in names})


def certificates(directory, *addresses):
    """A CA and a server certificate for `addresses`, in `directory`, with all
    that Python checks from 3.13 on (VERIFY_X509_STRICT)."""
    ca_key, key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example-ca")])
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example-api")])
    start = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)

    def certificate(subject, public_key, *extensions):
        builder = x509.CertificateBuilder(
            issuer_name=ca_name,
            subject_name=subject,
            public_key=public_key,
            serial_number=x509.random_serial_number(),
            not_valid_before=start,
            not_valid_after=CERTIFICATE_END,
        )
        by = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
        its = x509.SubjectKeyIdentifier.from_public_key(public_key)
        for extension in (*extensions, its, by):
            critical = isinstance(extension, (x509.BasicConstraints, x509.KeyUsage))
            builder = builder.add_extension(extension, critical)
        return builder.sign(ca_key, hashes.SHA256()).public_bytes(
            serialization.Encoding.PEM
        )

    (directory / "ca.crt").write_bytes(
        certificate(
            ca_name,
            ca_key.public_key(),
            x509.BasicConstraints(ca=True, path_length=None),
            _key_usage("key_cert_sign", "crl_sign"),
        )
    )
    names = [
        x509.IPAddress(ipaddress.ip_address(it)) for it in addresses or ["127.0.0.1"]
    ]
    (directory / "server.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + certificate(
            name,
            key.public_key(),
            x509.BasicConstraints(ca=False, path_length=None),
            _key_usage("digital_signature"),
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            x509.SubjectAlternativeName(names),
        )
    )
    (directory / "token").write_text(TOKEN + "\n", encoding="ascii")


def over_tls(server, *certificate):
    """Have `server` answer over TLS. The handshake of a connection is made on
    the thread of that connection, in a limited time, and so is each wait for the
    client after it. The end of the server is that of every connection. So a
    client that says nothing, before the handshake or after it, holds neither the
    others, nor that end, nor a thread."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    server.socket = context.wrap_socket(
        server.socket, server_side=True, do_handshake_on_connect=False
    )
    answer = server.finish_request
    take, leave = server.process_request, server.shutdown_request
    close, connections = server.server_close, set()

    def process_request(request, address):
        connections.add(request)
        take(request, address)

    def shutdown_request(request):
        connections.discard(request)
        leave(request)

    def server_close():
        for request in list(connections):
            with contextlib.suppress(OSError):  # the client left first
                # Not SSLSocket's, which takes its TLS away from the thread that
                # reads.
                socket.socket.shutdown(request, socket.SHUT_RDWR)
        close()

    def finish_request(request, address):
        request.settimeout(HANDSHAKE)
        request.do_handshake()
        request.settimeout(IDLE)
        answer(request, address)

    server.finish_request = finish_request
    server.process_request = process_request
    server.shutdown_request = shutdown_request
    server.server_close = server_close
    # Of a client that left, or that refused the certificate.
    server.handle_error = lambda *_args: None


def _in_bytes(answer):
    """`answer`, its body as it goes on the wire."""
    if callable(answer):
        return answer
    status, body, *headers = answer
    if not isinstance(body, (bytes, str)):
        body = json.dumps(body)
    if isinstance(body, str):
        body = body.encode("utf-8")
    return (status, body, *headers)


class KubernetesApi:
    """A context manager. It is also the kubelet of any node made with
    `**its.kubelet`, and answers `summary` as such.

    lists     {a name of reading.PATHS: the objects of that list}
    answers   {path: [answer]}: given first, in order, the last one for good
              when `forever` holds the path. An answer is (status, body), body
              being bytes, a str or JSON; or a callable taking the handler
    requests  (method, path, {query}, {headers}) of each request, in order
    """

    def __init__(self, directory, address="127.0.0.1"):
        self.directory = directory
        self.lists = {name: [] for name in PATHS}
        self.answers = {}
        self.summary = {"node": {"nodeName": "shop-1"}}
        self.forever = set()
        self.requests = []
        self._server = ThreadingHTTPServer((address, 0), _Handler)
        self._server.daemon_threads = True
        self._server.api = self
        over_tls(self._server, directory / "server.pem")
        self._thread = threading.Thread(
            target=self._server.serve_forever, args=(0.02,), daemon=True
        )

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    @property
    def url(self):
        return f"https://127.0.0.1:{self.port}"

    @property
    def server(self):
        """What the agent is told of it."""
        return ApiServer(
            self.url, str(self.directory / "token"), str(self.directory / "ca.crt")
        )

    @property
    def port(self):
        return self._server.server_address[1]

    @property
    def kubelet(self):
        """What a node's object says of where its kubelet is."""
        return {
            "status": {
                "addresses": [{"type": "InternalIP", "address": "127.0.0.1"}],
                "daemonEndpoints": {"kubeletEndpoint": {"Port": self.port}},
            }
        }

    def asked(self, name):
        """The queries made to a list."""
        return [query for _m, path, query, _h in self.requests if path == PATHS[name]]

    def fail(self, name, *answers, forever=True):
        """Answer the list `name` with `answers`. Their bytes are made here: made
        at the request, on the server's thread, they would count as the reader's
        in a measure of memory, until that thread is done with them."""
        path = PATHS.get(name, name)
        self.answers[path] = [_in_bytes(answer) for answer in answers]
        if forever:
            self.forever.add(path)

    def respond(self, path, query):
        answers = self.answers.get(path)
        if answers:
            if len(answers) == 1 and path in self.forever:
                return answers[0]
            return answers.pop(0)
        if path == KUBE_SYSTEM:
            return 200, {"metadata": {"name": "kube-system", "uid": uid("cluster")}}
        if path == VERSION_PATH:
            return 200, {"gitVersion": "v1.37.4+k3s1"}
        if path == kubelet.PATH:
            return 200, self.summary
        for name, known in PATHS.items():
            if path == known:
                return 200, self._page(self.lists[name], query)
        return 404, {"kind": "Status"}

    @staticmethod
    def _page(items, query):
        start = int(query.get("continue", 0))
        end = start + int(query.get("limit", len(items)))
        following = str(end) if end < len(items) else ""
        # Go writes an empty list as null.
        return {
            "metadata": {"continue": following},
            "items": items[start:end] or None,
        }


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Headers and body are two writes: 40 ms an answer otherwise.
    disable_nagle_algorithm = True

    def do_GET(self):
        api = self.server.api
        url = urlsplit(self.path)
        query = dict(parse_qsl(url.query))
        api.requests.append((self.command, url.path, query, dict(self.headers)))
        answer = _in_bytes(api.respond(url.path, query))
        if callable(answer):
            answer(self)
            return
        status, body, *headers = answer
        self.send_response(status)
        for key, value in dict(*headers).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass
