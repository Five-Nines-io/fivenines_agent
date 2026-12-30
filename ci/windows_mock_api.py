#!/usr/bin/env python
"""Mock fivenines API for the Windows E2E (the smoke-msi jobs in windows.yml).

The installed agent reaches it through API_URL=localhost:PORT in its .env
(plain HTTP, synchronizer.get_conn). Every POST is answered with a config
that turns on the collectors a Windows agent runs, at a 10s interval, and,
while the request does not carry it yet, the per-host token SWAPPED_VALUE (the
agent writes it to its TOKEN file and uses it from then on).

Each request is appended to STATE_DIR/requests.jsonl as one JSON object:
path, the bearer token, whether it is a config fetch, its top-level keys
(each with whether its value is non-null), its capabilities, the agent's
version, its agent_update block and, for /apt_state, its status and
manager, and the status of its `helper` section and whether it carries a
`pending` section (WIN.3), and its uptime_checks results as they came: the
config asks for a ping of each loopback address and a connection to this
server and to a closed port (#494). Of the updates' history it keeps the
entries and whether more wait, and answers that they are stored. Nothing else
of the payload is kept.

STATE_DIR/control.json, when present, is read at each request (the
updater E2E writes it): {"agent_update": {...}} is added to the config, and
a metrics payload of the agent version "refuse_version" names is answered
HTTP 500 (an answer failure, which the updater holds against a release),
and the keys of {"config": {...}} are added to the config (the helper E2E's
windows_update_pending, the updates' history).

Usage: windows_mock_api.py PORT STATE_DIR SWAPPED_VALUE
"""

import gzip
import io
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE_DIR = sys.argv[2]
SWAPPED_VALUE = sys.argv[3]
LOCK = threading.Lock()


def uptime_check(name, protocol, host, **port):
    return {
        "id": name,
        "version": "1",
        "protocol": protocol,
        "host": host,
        "interval": 60,
        "timeout": 5,
        **port,
    }


CONFIG = {
    "enabled": True,
    "interval": 10,
    "request_options": {"timeout": 5, "retry": 3, "retry_interval": 2},
    "cpu": True,
    "memory": True,
    "load_average": True,
    "network": True,
    "partitions": True,
    "io": True,
    "processes": True,
    "ports": True,
    "temperatures": True,
    "fans": True,
    "disk_health": True,
    "windows_services": True,
    "windows_update": True,
    "packages": {"scan": True},
    "uptime_checks": [
        uptime_check("ping", "icmp", "127.0.0.1"),
        uptime_check("ping6", "icmp", "::1"),
        uptime_check("open", "tcp", "127.0.0.1", port=int(sys.argv[1])),
        uptime_check("closed", "tcp", "127.0.0.1", port=1),
    ],
}


def read_control():
    try:
        with open(os.path.join(STATE_DIR, "control.json")) as f:
            control = json.load(f)
    except (OSError, ValueError):
        return {}
    return control if isinstance(control, dict) else {}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        header = self.headers.get("Authorization", "")
        token = header.removeprefix("Bearer ") if header.startswith("Bearer ") else None
        record = {"t": time.time(), "path": self.path, "token": token}
        try:
            if self.headers.get("Content-Encoding") == "gzip":
                body = gzip.GzipFile(fileobj=io.BytesIO(body)).read()
            parsed = json.loads(body.decode("utf-8"))
            if isinstance(parsed, dict):
                record["get_config"] = bool(parsed.get("get_config"))
                record["keys"] = {k: v is not None for k, v in parsed.items()}
                record["capabilities"] = parsed.get("capabilities")
                record["version"] = parsed.get("version")
                record["agent_update"] = parsed.get("agent_update")
                record["uptime_checks"] = parsed.get("uptime_checks")
                if self.path == "/apt_state":
                    record["status"] = parsed.get("status")
                    record["manager"] = parsed.get("manager")
                    record["unchanged"] = parsed.get("unchanged")
                    helper = parsed.get("helper")
                    if isinstance(helper, dict):
                        record["helper_status"] = helper.get("status")
                        record["helper_reason"] = helper.get("reason")
                    record["pending"] = isinstance(parsed.get("pending"), dict)
                    if "history_events" in parsed:
                        record["asked_history"] = True
                        record["history"] = parsed["history_events"]
                        record["history_cut"] = parsed["truncated"]["history_events"]
        except (ValueError, OSError) as e:
            record["error"] = str(e)
        with LOCK:
            with open(os.path.join(STATE_DIR, "requests.jsonl"), "a") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
        control = read_control()
        config = dict(CONFIG)
        if isinstance(control.get("agent_update"), dict):
            config["agent_update"] = control["agent_update"]
        if isinstance(control.get("config"), dict):
            config.update(control["config"])
        refused = (
            self.path == "/collect"
            and not record.get("get_config")
            and control.get("refuse_version") is not None
            and record.get("version") == control.get("refuse_version")
        )
        if refused:
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        answer = {"config": config}
        if record.get("asked_history"):
            answer.update(status="ok", history_events="stored")
        if token != SWAPPED_VALUE:
            answer["token"] = SWAPPED_VALUE
        payload = json.dumps(answer).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1])
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
