"""ci/mock_update_api.py, the server ci/test-updater-real.sh drives an agent with."""

import gzip
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from fivenines_agent.agent import Agent

MOCK = Path(__file__).resolve().parent.parent / "ci" / "mock_update_api.py"


def _post(port, payload):
    request = urllib.request.Request(
        "http://127.0.0.1:%d/collect" % port,
        data=gzip.compress(json.dumps(payload).encode("utf-8")),
        headers={"Content-Encoding": "gzip"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())["config"]
    except urllib.error.HTTPError as error:
        return error.code, None


# Value: protects=the replies the real updater test rests on: a short interval the agent takes as it is, the version asked for, and a refused version whose metrics fail while its config fetch works; fails_when=the interval becomes one the agent reads as 60 s (the test then waits a minute a tick) or a refused version is answered; why_new=only the root-only real updater test runs the mock; seam=none; no_claim=what the agent does with the config (ci/test-updater-real.sh)
def test_the_mock_api_answers_as_the_updater_test_needs(tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    (tmp_path / "target").write_text("9.0.1\n", encoding="utf-8")
    (tmp_path / "refuse").write_text("9.0.2\n", encoding="utf-8")
    server = subprocess.Popen([sys.executable, str(MOCK), str(port), str(tmp_path)])
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        status, config = _post(port, {"version": "9.0.0"})
        assert status == 200
        assert config["agent_update"] == {"version": "9.0.1"}
        interval = Agent._collection_interval(None, config)
        assert interval == config["interval"] <= 5
        assert _post(port, {"version": "9.0.2"}) == (500, None)
        assert _post(port, {"version": "9.0.2", "get_config": True})[0] == 200
    finally:
        server.kill()
        server.wait()
