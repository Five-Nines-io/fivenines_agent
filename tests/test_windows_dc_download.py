"""ci/windows-dc/download-iso.sh against a local server, well-behaved or not.

The domain-controller job downloads Microsoft's evaluation ISO with it, and
runs this file first: the script needs bash and GNU tools, so the Windows test
job skips it.
"""

import hashlib
import http.server
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "ci/windows-dc/download-iso.sh"
CONTENT = bytes(range(256)) * 4099 + b"end"

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("curl") is None,
    reason="the script runs on a Linux runner, with curl",
)


class _Server(http.server.BaseHTTPRequestHandler):
    """`mode`: ranges (a clean server), ignores (200 and the whole file),
    ignores-later (only the first probe answered with a range), no-length
    (the same, without a length), cuts-once (each range cut the first time),
    stalls-once (each range stopped half-way the first time, its connection
    kept open), twice (the size's header sent twice), cuts (every range cut),
    short (every range answered with less than asked, its headers saying so),
    elsewhere (another range of the same length) or silent-once (the first
    request of each kind never answered)."""

    def log_message(self, *args):
        pass

    def _silent(self):
        kind = (self.command, self.path, self.headers.get("Range"))
        first = kind not in self.server.kinds
        self.server.kinds.append(kind)
        if self.server.mode == "silent-once" and first:
            time.sleep(90)
            return True
        return False

    def _redirected(self):
        if self.path != "/link":
            return False
        body = b"<a href='/file'>Moved</a>"
        self.send_response(302)
        self.send_header("Location", "/file")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "GET":
            self._write(body)
        return True

    def do_HEAD(self):
        if not self._silent() and not self._redirected():
            self.send_response(200)
            self.send_header("Content-Length", str(len(CONTENT)))
            self.end_headers()

    def do_GET(self):
        self.server.asked.append(self.headers.get("Range"))
        if self._silent() or self._redirected():
            return
        mode = self.server.mode
        asked = re.match(r"bytes=(\d+)-(\d+)$", self.headers.get("Range") or "")
        probe = asked is not None and asked.group(0) == "bytes=0-0"
        later = mode in ("ignores-later", "no-length") and not probe
        if asked is None or mode == "ignores" or later:
            self.send_response(200)
            if mode != "no-length" or asked is None:
                self.send_header("Content-Length", str(len(CONTENT)))
            self.end_headers()
            self._write(CONTENT)
            return
        first, last = int(asked.group(1)), int(asked.group(2))
        if mode == "short" and not probe:
            last -= 1
        if mode == "elsewhere" and first > 0:
            first, last = first - 1, last - 1
        self.send_response(206)
        for _ in range(2 if mode == "twice" and probe else 1):
            self.send_header("Content-Range", f"bytes {first}-{last}/{len(CONTENT)}")
        self.send_header("Content-Length", str(last - first + 1))
        self.end_headers()
        body = CONTENT[slice(first, last + 1)]
        again = self.server.asked.count(self.headers["Range"]) > 1
        once = mode in ("cuts-once", "stalls-once") and not again
        if not probe and (mode == "cuts" or once):
            body = body[: len(body) // 2]
        self._write(body)
        if not probe and mode == "stalls-once" and once:
            time.sleep(90)

    def _write(self, body):
        try:
            self.wfile.write(body)
        except OSError:  # curl left before the body, as it should
            pass


def _download(tmp_path, mode, digest=None, limit="600"):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    server.mode, server.asked, server.kinds = mode, [], []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    out = tmp_path / "file.iso"
    out.write_bytes(b"left by an earlier try" * 100000)
    try:
        run = subprocess.run(
            [
                "bash",
                str(SCRIPT),
                f"http://127.0.0.1:{server.server_address[1]}/link",
                digest or hashlib.sha256(CONTENT).hexdigest(),
                str(out),
            ],
            env={
                "PATH": "/usr/bin:/bin",
                "FN_ISO_RANGES": "4",
                "FN_ISO_STALL": "2",
                "FN_ISO_PAUSE": "0",
                "FN_ISO_RANGES_LIMIT": limit,
                "TMPDIR": str(tmp_path),
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        server.shutdown()
        server.server_close()
    return run, out, server.asked


@pytest.mark.parametrize(
    "mode, answered",
    [
        ("ranges", 1),
        ("twice", 1),
        ("cuts-once", 2),
        ("stalls-once", 2),
        ("silent-once", 2),
    ],
)
def test_ranges_make_the_file(tmp_path, mode, answered):
    run, out, asked = _download(tmp_path, mode)
    assert run.returncode == 0, run.stderr
    # The log says which try answered, so a flaky source stays visible.
    tries = re.findall(r"^range \S+: try (\d) answered", run.stdout, re.M)
    assert tries == [str(answered)] * 4
    assert out.read_bytes() == CONTENT
    assert "Downloaded in 4 ranges" in run.stdout
    assert None not in asked


@pytest.mark.parametrize(
    "mode", ["ignores", "ignores-later", "no-length", "cuts", "short", "elsewhere"]
)
def test_a_server_without_clean_ranges_gets_one_plain_download(tmp_path, mode):
    run, out, asked = _download(tmp_path, mode)
    assert run.returncode == 0, run.stderr
    assert out.read_bytes() == CONTENT
    assert "::warning::" in run.stdout
    assert "one plain download instead" in run.stdout
    assert "Downloaded whole" in run.stdout
    assert None in asked
    assert "whole file: try 1 answered" in run.stdout
    # The ranges log side by side: each line whole, and naming its range.
    errors = [line for line in run.stdout.splitlines() if "curl: (" in line]
    assert all(re.match(r"range \d+-\d+: [^:]*curl: ", line) for line in errors)
    assert all(line.count("range ") == 1 for line in errors)
    assert all(asked.count(r) <= 3 for r in asked if r != "bytes=0-0")


def test_ranges_out_of_time_get_one_plain_download(tmp_path):
    run, out, asked = _download(tmp_path, "ranges", limit="0")
    assert run.returncode == 0, run.stderr
    assert out.read_bytes() == CONTENT
    assert "Downloaded whole" in run.stdout
    assert set(asked) == {None}


@pytest.mark.parametrize("mode", ["ranges", "ignores"])
def test_the_digest_decides_alone(tmp_path, mode):
    run, _, _ = _download(tmp_path, mode, digest="0" * 64)
    assert run.returncode != 0
    assert "FAILED" in run.stdout
