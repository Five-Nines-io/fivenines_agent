#!/usr/bin/env python3
"""The built agent against a customer's own server (API_URL, API_CA_FILE).

Usage: FIVENINES_TEST_MODE=1 python3 ci/test-server-address.py AGENT_EXECUTABLE

On a throwaway machine only (a CI container or runner, as root or
administrator): it writes the hosts file and adds an authority to the
system's certificate list, and puts back only the first and, on Windows, the
second. Python 3.6 (CentOS 7) and the openssl command are enough.

An HTTPS server on a loopback port, whose certificate comes from an authority
made here, plays Fivenines. The agent reads its settings from the `.env` of a
configuration directory of its own, and each case says whether its first
request must arrive. What the unit tests cannot show is whether the frozen
binary, with its own OpenSSL and libc, reads this system's hosts file and its
certificate list.
"""

import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


NAME = "fivenines-ci.internal"
TOKEN = "ci-server-address-dummy-token"
WINDOWS = os.name == "nt"
# How long an agent has to send its first request or say why it cannot.
WAIT = 60

OPENSSL_CONFIG = """
[req]
distinguished_name = dn
prompt = no
[dn]
CN = Fivenines CI authority
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:FALSE
subjectAltName = DNS:%s,IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
""" % NAME


def openssl(*args):
    subprocess.run(
        ("openssl",) + args,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def make_certificates(root):
    """ca.crt, and server.pem with the server's certificate and key."""
    config, ca, ca_key, request, key, cert = (
        os.path.join(root, name)
        for name in ("cnf", "ca.crt", "ca.key", "server.csr", "server.key", "server")
    )
    with open(config, "w") as f:
        f.write(OPENSSL_CONFIG)
    openssl(
        *("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2"),
        *("-config", config, "-extensions", "ca", "-keyout", ca_key, "-out", ca),
    )
    openssl(
        *("req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", config),
        *("-subj", "/CN=" + NAME, "-keyout", key, "-out", request),
    )
    openssl(
        *("x509", "-req", "-sha256", "-days", "2", "-in", request, "-CA", ca),
        *("-CAkey", ca_key, "-set_serial", "2", "-extfile", config),
        *("-extensions", "server", "-out", cert),
    )
    server = os.path.join(root, "server.pem")
    with open(server, "w") as out:
        for part in (cert, key):
            with open(part) as f:
                out.write(f.read())
    return ca, server


class Handler(BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.seen.append(
            (self.path, self.headers["Host"], self.headers["Authorization"])
        )
        body = b'{"config": {"enabled": false, "interval": 60}}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def start_server(certificate):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)

    class Server(HTTPServer):
        def get_request(self):
            sock, address = super().get_request()
            sock.settimeout(10)
            return context.wrap_socket(sock, server_side=True), address

    # A refused handshake raises in get_request, which HTTPServer ignores.
    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_port


def run_agent(agent, settings, until, ends):
    """Start the agent with *settings* as its .env, until its end or, unless
    it *ends* by itself, until(log): (what until said, exit code or None, log)."""
    Handler.seen.clear()
    config = tempfile.mkdtemp()
    log_path = os.path.join(config, "agent.log")
    with open(os.path.join(config, "TOKEN"), "w") as f:
        f.write(TOKEN)
    # With the byte order mark Windows PowerShell writes.
    encoding = "utf-8-sig" if WINDOWS else "utf-8"
    with open(os.path.join(config, ".env"), "w", encoding=encoding) as f:
        f.write("".join("%s=%s\n" % item for item in settings.items()))
    drop = ("API_URL", "API_CA_FILE", "LOG_LEVEL", "DRY_RUN")
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env.update(CONFIG_DIR=config, PYTHONUNBUFFERED="1")  # as the units do

    def read():
        with open(log_path, errors="replace") as f:
            return f.read()

    with open(log_path, "w") as out:
        process = subprocess.Popen(
            [agent], stdin=subprocess.DEVNULL, stdout=out, stderr=out, env=env
        )
    deadline = time.time() + WAIT
    done = False
    while time.time() < deadline:
        code = process.poll()
        done = until(read())
        if code is not None or (done and not ends):
            break
        time.sleep(0.2)
    code = process.poll()
    if code is None:
        # KILL: a stop waits for the start-up config fetch, which goes on.
        process.kill()
        process.wait()
    log = read()
    shutil.rmtree(config, ignore_errors=True)
    return done, code, log


def arrives(host):
    expected = ("/collect", host, "Bearer " + TOKEN)
    return lambda log: expected in Handler.seen


def says(*texts):
    return lambda log: all(text in log for text in texts)


def trust(ca):
    """Add *ca* to the system's list as its administrator does."""
    if WINDOWS:
        subprocess.run(["certutil", "-addstore", "-f", "Root", ca], check=True)
    elif shutil.which("update-ca-trust"):
        shutil.copy(ca, "/etc/pki/ca-trust/source/anchors/fivenines-ci.crt")
        subprocess.run(["update-ca-trust", "extract"], check=True)
    else:
        os.makedirs("/usr/local/share/ca-certificates", exist_ok=True)
        shutil.copy(ca, "/usr/local/share/ca-certificates/fivenines-ci.crt")
        subprocess.run(["update-ca-certificates"], check=True)


def main():
    if os.environ.get("FIVENINES_TEST_MODE") != "1" or len(sys.argv) != 2:
        sys.exit(__doc__)
    agent = os.path.abspath(sys.argv[1])
    root = tempfile.mkdtemp()
    ca, certificate = make_certificates(root)
    broken = os.path.join(root, "broken.crt")
    with open(ca) as whole, open(broken, "w") as f:
        f.write(whole.read()[:400])
    port = start_server(certificate)
    named, numbered = "%s:%d" % (NAME, port), "127.0.0.1:%d" % port
    unknown = says("[ERROR]", "CERTIFICATE_VERIFY_FAILED", "API_CA_FILE")

    hosts = "/etc/hosts"
    if WINDOWS:
        hosts = os.path.join(
            os.environ["SystemRoot"], "System32", "drivers", "etc", "hosts"
        )
    with open(hosts, "rb") as f:
        hosts_before = f.read()
    failures = []

    def case(what, settings, until, request, exit_code=None):
        started = time.time()
        done, code, log = run_agent(agent, settings, until, exit_code is not None)
        ok = done and code == exit_code and bool(Handler.seen) == request
        print(
            "%s %s (%.1f s)" % ("ok  " if ok else "FAIL", what, time.time() - started)
        )
        if not ok:
            failures.append(what)
            print("  exit code %s, requests %d" % (code, len(Handler.seen)))
            print("  " + "\n  ".join(log.replace(TOKEN, "[TOKEN]").splitlines()[-40:]))
        sys.stdout.flush()

    try:
        # In place: a container's hosts file is a mount, never replaced.
        with open(hosts, "ab") as f:
            f.write(("\n127.0.0.1 %s\n" % NAME).encode())
        case(
            "a name of the hosts file, with API_CA_FILE",
            {"API_URL": "https://%s/" % named, "API_CA_FILE": ca},
            arrives(named),
            True,
        )
        case(
            "an IP address, with API_CA_FILE",
            {"API_URL": "https://" + numbered, "API_CA_FILE": ca},
            arrives(numbered),
            True,
        )
        case("an unknown authority is refused", {"API_URL": named}, unknown, False)
        case(
            "a damaged API_CA_FILE stops the agent",
            {"API_URL": named, "API_CA_FILE": broken},
            says("[CRITICAL]", "API_CA_FILE", "cut or damaged"),
            False,
            exit_code=1,
        )
        case(
            "plain http to another machine stops the agent",
            {"API_URL": "http://" + named},
            says("[CRITICAL]", "API_URL", "plain http"),
            False,
            exit_code=1,
        )
        trust(ca)
        try:
            case(
                "the authority in the system's list",
                {"API_URL": named},
                arrives(named),
                True,
            )
        finally:
            if WINDOWS:
                subprocess.run(
                    ["certutil", "-delstore", "Root", "Fivenines CI authority"],
                    check=False,
                )
    finally:
        with open(hosts, "r+b") as f:
            f.write(hosts_before)
            f.truncate()
        shutil.rmtree(root, ignore_errors=True)
    print("server address: %d failed" % len(failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
