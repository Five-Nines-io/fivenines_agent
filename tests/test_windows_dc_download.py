"""ci/windows-dc/download-iso.sh against a local server, well-behaved or not.

The domain-controller job downloads Microsoft's evaluation ISO with it. The
script needs bash and GNU tools, so these run on Linux (the job's runner).
"""

import hashlib
import http.server
import re
import shutil
import subprocess
import sys
import threading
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
    (the same, without a length), cuts-once (each range cut the first time)
    or cuts (every range cut)."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.asked.append(self.headers.get("Range"))
        if self.path == "/link":
            self.send_response(302)
            self.send_header("Location", "/file")
            self.send_header("Content-Length", "0")
            self.end_headers()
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
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {first}-{last}/{len(CONTENT)}")
        self.send_header("Content-Length", str(last - first + 1))
        self.end_headers()
        body = CONTENT[slice(first, last + 1)]
        again = self.server.asked.count(self.headers["Range"]) > 1
        if not probe and (mode == "cuts" or (mode == "cuts-once" and not again)):
            body = body[: len(body) // 2]
        self._write(body)

    def _write(self, body):
        try:
            self.wfile.write(body)
        except OSError:  # curl left before the body, as it should
            pass


def _download(tmp_path, mode, digest=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    server.mode, server.asked = mode, []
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


@pytest.mark.parametrize("mode", ["ranges", "cuts-once"])
def test_ranges_make_the_file(tmp_path, mode):
    run, out, asked = _download(tmp_path, mode)
    assert run.returncode == 0, run.stderr
    assert out.read_bytes() == CONTENT
    assert "Downloaded in 4 ranges" in run.stdout
    assert None not in asked


@pytest.mark.parametrize("mode", ["ignores", "ignores-later", "no-length", "cuts"])
def test_a_server_without_clean_ranges_gets_one_plain_download(tmp_path, mode):
    run, out, asked = _download(tmp_path, mode)
    assert run.returncode == 0, run.stderr
    assert out.read_bytes() == CONTENT
    assert "one plain download instead" in run.stderr
    assert "Downloaded whole" in run.stdout
    assert None in asked


@pytest.mark.parametrize("mode", ["ranges", "ignores"])
def test_the_digest_decides_alone(tmp_path, mode):
    run, _, _ = _download(tmp_path, mode, digest="0" * 64)
    assert run.returncode != 0
    assert "FAILED" in run.stdout
