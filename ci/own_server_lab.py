"""The network of ci/test-own-server.sh and ci/windows-own-server.ps1: every
host an installer may ask.

One HTTPS server on loopback answers for a server of your own and for the
hosts of the hosted product, each name with its own certificate, and logs
every request; a name server on loopback logs every lookup of any other name
and answers that it does not exist. With no route out of the container, what
is not in the log was not asked.

usage: own_server_lab.py DIR PORT [DNS_ADDRESS] [--agents PORT] [--also PORT]

DIR/releases/<X.Y.Z>/ holds the releases, DIR/latest the one latest/ serves,
DIR/down the names that answer 503 (one per line), DIR/moved those that
answer every request with a page and a redirect to github.com, as a proxy's
sign-in page does, DIR/requests the log.
DIR/<own|public>.pem: the certificate and key for a server of your own, and
for the hosted names. With --agents, what an agent sends to a server of your
own is passed on to ci/windows_mock_api.py, on that port of loopback. --also:
one more port that answers the same, and logs every connection.
"""

import argparse
import http.client
import http.server
import ipaddress
import pathlib
import socket
import ssl
import struct
import threading

parser = argparse.ArgumentParser()
parser.add_argument("lab", type=pathlib.Path)
parser.add_argument("port", type=int)
parser.add_argument("dns", nargs="?")
parser.add_argument("--agents", type=int)
parser.add_argument("--also", type=int)
ARGS = parser.parse_args()
LAB = ARGS.lab
HOSTED = {
    "releases.fivenines.io": ("/latest/", "/v"),
    "github.com": (
        "/Five-Nines-io/fivenines_agent/releases/latest/download/",
        "/Five-Nines-io/fivenines_agent/releases/download/v",
    ),
}
OWN = ("/agent/latest/", "/agent/v")
# What an agent posts to.
AGENT_PATHS = ("/collect", "/packages", "/logs", "/systemd_inventory")
AGENT_PATHS += ("/image_packages", "/apt_state")
LOCK = threading.Lock()
ASKED = threading.local()


def record(line):
    with LOCK, open(LAB / "requests", "a", encoding="ascii") as log:
        log.write(line.encode("ascii", "backslashreplace").decode() + "\n")


def is_hosted(name):
    ours = name == "fivenines.io" or name.endswith(".fivenines.io")
    return ours or name in HOSTED


def listed(file, name):
    file = LAB / file
    return file.exists() and name in file.read_text().split()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def answer(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def host(self):
        asked = self.headers.get("Host") or "?"
        if asked.startswith("["):
            # .NET Framework writes the eight groups out: one spelling for all.
            try:
                return f"[{ipaddress.IPv6Address(asked[1:].partition(']')[0])}]"
            except ValueError:
                return asked
        return asked.rsplit(":", 1)[0]

    def do_POST(self):
        """An agent: only a server of your own has anybody to answer it."""
        host = self.host()
        record(f"POST {host} {self.path}")
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        paths = [path for path in AGENT_PATHS if path == self.path]
        if is_hosted(host) or not ARGS.agents or not paths:
            return self.answer(404)
        api = http.client.HTTPConnection("127.0.0.1", ARGS.agents, timeout=20)
        names = ("Authorization", "Content-Type", "Content-Encoding")
        sent = {n: self.headers[n] for n in names if self.headers[n]}
        try:
            api.request("POST", paths[0], body, sent)
            reply = api.getresponse()
            return self.answer(reply.status, reply.read())
        except OSError:
            return self.answer(502)
        finally:
            api.close()

    def do_GET(self):
        host = self.host()
        if self.path.startswith("/@"):  # LAB_SANDBOX: no names of its own
            host, _, rest = self.path[2:].partition("/")
            self.path = "/" + rest
        record(f"GET {host} {self.path}")
        if listed("down", host):
            return self.answer(503)
        if listed("moved", host) or (host not in HOSTED and self.path == "/moved"):
            page = b"<html>Sign in</html>\n"
            self.send_response(302)
            self.send_header("Location", "https://github.com/moved")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            return self.wfile.write(page)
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
    also = False

    def finish_request(self, request, client_address):
        ASKED.name = None
        if self.also:
            record(f"PORT {ARGS.also}")
        try:
            request.settimeout(20)
            wrapped = self.tls.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError):
            record(f"TLS refused by the client: {ASKED.name}")
            return
        with wrapped:
            super().finish_request(wrapped, client_address)


class SixServer(Server):
    address_family = socket.AF_INET6


def context(name):
    made = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    made.load_cert_chain(LAB / f"{name}.pem")
    return made


if __name__ == "__main__":
    own, public = context("own"), context("public")

    def choose(connection, name, _context):
        ASKED.name = name
        connection.context = public if name and is_hosted(name) else own

    own.sni_callback = choose
    if ARGS.dns:
        threading.Thread(target=dns, args=(ARGS.dns,), daemon=True).start()
    Server.tls = own
    if ARGS.agents:
        six = SixServer(("::1", ARGS.port), Handler)
        threading.Thread(target=six.serve_forever, daemon=True).start()
    if ARGS.also:
        also = Server(("127.0.0.1", ARGS.also), Handler)
        also.also = True
        threading.Thread(target=also.serve_forever, daemon=True).start()
    Server(("127.0.0.1", ARGS.port), Handler).serve_forever()
