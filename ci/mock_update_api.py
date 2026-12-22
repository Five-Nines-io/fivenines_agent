#!/usr/bin/env python
"""Mock fivenines API for ci/test-updater-real.sh (Python 2.7 and 3).

Every POST is answered with a config whose top-level agent_update names the
version in TARGET_FILE (none when the file is empty), unless the payload's
own version is listed in REFUSE_FILE: that agent gets HTTP 500 for its metric
payloads (its config fetch is still answered, as the server does, so it
collects), which are answer-class failures, and the updater rolls it back.

The last agent_update block a payload carried is kept in STATE_DIR/agent_update
(JSON): what the agent reports of the updater.

Usage: mock_update_api.py PORT STATE_DIR (port 0: any free one; prints the
port it listens on)
"""

import gzip
import io
import json
import os
import sys

try:
    from http.server import BaseHTTPRequestHandler, HTTPServer
except ImportError:  # Python 2 (CentOS 7)
    from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer

STATE_DIR = sys.argv[2]


def read_state(name):
    try:
        with open(os.path.join(STATE_DIR, name)) as f:
            return f.read().split()
    except (IOError, OSError):
        return []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        version = None
        config_fetch = False
        try:
            if self.headers.get("Content-Encoding") == "gzip":
                body = gzip.GzipFile(fileobj=io.BytesIO(body)).read()
            parsed = json.loads(body.decode("utf-8"))
            version = parsed.get("version")
            config_fetch = bool(parsed.get("get_config"))
            if parsed.get("agent_update") is not None:
                with open(os.path.join(STATE_DIR, "agent_update"), "w") as f:
                    f.write(json.dumps(parsed["agent_update"], sort_keys=True))
        except (ValueError, AttributeError, IOError, OSError):
            # A body that is not gzip JSON is answered like any other.
            version = None
        with open(os.path.join(STATE_DIR, "seen"), "a") as f:
            f.write("%s\n" % version)
        if version in read_state("refuse") and not config_fetch:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"refused")
            return
        config = {
            "enabled": True,
            "interval": 3,
            "cpu": True,
            "memory": True,
            "load_average": True,
            "request_options": {"timeout": 5, "retry": 1, "retry_interval": 1},
        }
        target = read_state("target")
        if target:
            config["agent_update"] = {"version": target[0]}
        payload = json.dumps({"config": config}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    sys.stdout.write("%d\n" % server.server_port)
    sys.stdout.flush()
    server.serve_forever()
