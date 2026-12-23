"""The network of ci/test-own-server.sh: every host an installer may ask.

One HTTPS server on loopback answers for a server of your own and for the
hosts of the hosted product, each name with its own certificate, and logs
every request; a name server on loopback logs every lookup of any other name
and answers that it does not exist. With no route out of the container, what
is not in the log was not asked.

usage: own_server_lab.py DIR PORT [DNS_ADDRESS]

DIR/releases/<X.Y.Z>/ holds the releases, DIR/latest the one latest/ serves,
DIR/down the names that answer 503 (one per line), DIR/requests the log.
DIR/<own|public>.pem: the certificate and key for a server of your own, and
for the hosted names.
"""

import http.server
import pathlib
import socket
import ssl
import struct
import sys
import threading

LAB = pathlib.Path(sys.argv[1])
PORT = int(sys.argv[2])
HOSTED = {
    "releases.fivenines.io": ("/latest/", "/v"),
    "github.com": (
        "/Five-Nines-io/fivenines_agent/releases/latest/download/",
        "/Five-Nines-io/fivenines_agent/releases/download/v",
    ),
}
OWN = ("/agent/latest/", "/agent/v")
LOCK = threading.Lock()


def record(line):
    with LOCK, open(LAB / "requests", "a", encoding="ascii") as log:
        log.write(line.encode("ascii", "backslashreplace").decode() + "\n")


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def answer(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        host = (self.headers.get("Host") or "?").rsplit(":", 1)[0]
        if self.path.startswith("/@"):  # LAB_SANDBOX: no names of its own
            host, _, rest = self.path[2:].partition("/")
            self.path = "/" + rest
        record(f"GET {host} {self.path}")
        down = LAB / "down"
        if down.exists() and host in down.read_text().split():
            return self.answer(503)
        if host.endswith(".fivenines.io") and self.path == "/health":
            return self.answer(200, b"ok\n")
        if host not in HOSTED and self.path == "/up":
            return self.answer(200, b"ok\n")
        latest, versioned = HOSTED.get(host, OWN)
        if self.path.startswith(latest):
            version = (LAB / "latest").read_text().strip()
            name = self.path[len(latest) :]
        elif self.path.startswith(versioned):
            version, _, name = self.path[len(versioned) :].partition("/")
        else:
            return self.answer(404)
        file = LAB / "releases" / version / name
        if "/" in name or ".." in version or not file.is_file():
            return self.answer(404)
        return self.answer(200, file.read_bytes())


def dns(address):
    """Every lookup /etc/hosts does not answer: logged, and refused."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((address, 53))
    while True:
        query, client = server.recvfrom(512)
        labels, at = [], 12
        while at < len(query) and query[at]:
            labels.append(query[at + 1 : at + 1 + query[at]].decode("latin-1"))
            at += 1 + query[at]
        record("DNS " + ".".join(labels))
        header = query[:2] + struct.pack(">HHHHH", 0x8183, 1, 0, 0, 0)
        server.sendto(header + query[12 : at + 5], client)


class Server(http.server.ThreadingHTTPServer):
    """The handshake in the connection's own thread, and a refusal logged."""

    daemon_threads = True

    def finish_request(self, request, client_address):
        try:
            request.settimeout(20)
            wrapped = self.tls.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError):
            record("TLS refused by the client")
            return
        with wrapped:
            super().finish_request(wrapped, client_address)


def context(name):
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    made.load_cert_chain(LAB / f"{name}.pem")
    return made


if __name__ == "__main__":
    own, public = context("own"), context("public")

    def choose(connection, name, _context):
        hosted = name and (name in HOSTED or name.endswith("fivenines.io"))
        connection.context = public if hosted else own

    own.sni_callback = choose
    if len(sys.argv) > 3:
        threading.Thread(target=dns, args=(sys.argv[3],), daemon=True).start()
    Server.tls = own
    Server(("127.0.0.1", PORT), Handler).serve_forever()
