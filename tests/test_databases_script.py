"""ci/test-databases.sh: the servers the MySQL and PostgreSQL tests need are
there, or the job is red with the reason. A stand-in docker plays the failures
a good day never shows."""

import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "ci/test-databases.sh"
pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="runs a shell script with a stand-in docker"
)
MIRROR = "public.ecr.aws/docker/library/"
# FAIL_PULL holds what no download succeeds for, DEAD the containers that stop.
DOCKER = """#!/bin/sh
echo "$*" >> "$CALLS"
case $1 in
  pull) sleep "${SLOW:-0}"; case $3 in $FAIL_PULL) echo "toomanyrequests: $3" >&2; exit 1 ;; esac ;;
  run) echo 0123abc ;;
  exec) case $2 in $DEAD) exit 1 ;; esac ;;
  inspect) echo false ;;
  logs) echo "the last words of $4" ;;
esac
"""
CHILD = (
    "import os; names = ('MYSQL_HOST', 'MYSQL_PORT', 'MYSQL_USER', 'PG_PORT',"
    " 'RUN_MYSQL_INTEGRATION', 'RUN_PG_INTEGRATION');"
    " print('child', [os.environ[n] for n in names]);"
    " same = os.environ['MYSQL_PASSWORD'] == os.environ['PG_PASSWORD'];"
    " accent = os.environ['MYSQL_UTF8_PASSWORD'];"
    " print('child', same, len(os.environ['PG_PASSWORD']), ascii(accent[:2]))"
)


@pytest.fixture
def servers(tmp_path):
    """Runs both modes, and returns the exit code, what each said, the calls to
    docker and the password."""

    def play(fail_pull="none", dead="none", command=(sys.executable, "-c", CHILD)):
        stub = tmp_path / "docker"
        stub.write_text(DOCKER)
        stub.chmod(0o755)
        calls = tmp_path / "calls"
        calls.touch()
        env = {
            **os.environ,
            "PATH": "%s:%s" % (tmp_path, os.environ["PATH"]),
            "PYTHONUTF8": "1",
            "CALLS": str(calls),
            "FAIL_PULL": fail_pull,
            "DEAD": dead,
        }
        base = ["sh", str(SCRIPT)]
        folder = str(tmp_path / "databases")
        began = time.monotonic()
        start, run = (
            subprocess.run(
                args, capture_output=True, text=True, encoding="utf-8", env=env
            )
            for args in (base + ["start", folder], base + ["run", folder, *command])
        )
        assert time.monotonic() - began < 30
        assert start.returncode == 0, start.stderr
        password = (tmp_path / "databases/password").read_text()
        # GitHub hides it from the first line on, and no other line has it.
        assert start.stdout == "::add-mask::%s\n" % password
        assert re.fullmatch("[0-9a-f]{32}", password)
        assert password not in start.stderr + run.stdout + run.stderr
        assert password not in calls.read_text()
        return run.returncode, run.stdout, calls.read_text()

    return play


def test_both_servers_there_run_the_command_with_what_the_tests_read(servers):
    code, out, calls = servers()
    assert code == 0, out
    assert "child ['127.0.0.1', '33306', 'root', '55432', '1', '1']\n" in out
    assert "child True 32 '\\xe9\\xf6'\n" in out
    assert "::error" not in out and MIRROR not in calls
    # Images by digest only, and never one the run fetches by itself.
    pulled = re.findall(r"(?m)^pull -q (\S+)$", calls)
    assert len(pulled) == 2
    assert all(re.fullmatch(r"\w+@sha256:[0-9a-f]{64}", name) for name in pulled)
    runs = re.findall(r"(?m)^run .*$", calls)
    assert len(runs) == 2
    assert all("--pull=never" in r and " -p 127.0.0.1:" in r for r in runs)


def test_the_commands_failure_is_the_scripts(servers):
    assert servers(command=("sh", "-c", "exit 7"))[0] == 7


def test_a_refused_download_is_tried_from_the_mirror_with_the_same_digest(servers):
    code, out, calls = servers(fail_pull="mysql@*")
    assert code == 0, out
    first, second = [
        c.split()[-1] for c in calls.splitlines() if "pull -q" in c and "mysql" in c
    ]
    assert second == MIRROR + first
    assert re.search(r"(?m)^run .* %s$" % re.escape(second), calls)


def test_no_download_is_red_and_says_so(servers):
    code, out, calls = servers(fail_pull="*postgres@*")
    assert code == 1 and "child" not in out
    assert (
        "::error::postgresql: its image could not be downloaded, from Docker Hub "
        "nor from Amazon's mirror. The agent is not at fault" in out
    )
    assert "toomanyrequests" in out
    assert "::error::postgresql is not there: its tests did not run" in out
    assert "::error::mysql" not in out


def test_a_server_that_stops_is_red_with_its_log(servers):
    code, out, _ = servers(dead="test-mysql")
    assert code == 1 and "child" not in out
    assert "::error::mysql: the server did not answer within 60s, or stopped." in out
    assert "the last words of test-mysql" in out
    assert "could not be downloaded" not in out


def test_an_unknown_mode_is_refused(tmp_path):
    for args in ([], ["start"], ["stop", str(tmp_path)]):
        done = subprocess.run(["sh", str(SCRIPT), *args], capture_output=True)
        assert done.returncode == 2


def test_the_start_is_not_held_by_the_downloads(tmp_path, monkeypatch):
    """GitHub waits 5 seconds for a step whose output something still holds."""
    stub = tmp_path / "docker"
    stub.write_text(DOCKER)
    stub.chmod(0o755)
    for name, value in (("CALLS", str(tmp_path / "calls")), ("SLOW", "4")):
        monkeypatch.setenv(name, value)
    for name in ("FAIL_PULL", "DEAD"):
        monkeypatch.setenv(name, "none")
    monkeypatch.setenv("PATH", "%s:%s" % (tmp_path, os.environ["PATH"]))
    folder = tmp_path / "databases"
    began = time.monotonic()
    # Returns once the output is closed, not only when the script has ended.
    subprocess.run(["sh", str(SCRIPT), "start", str(folder)], capture_output=True)
    assert time.monotonic() - began < 3
    done = subprocess.run(["sh", str(SCRIPT), "run", str(folder), "true"])
    assert done.returncode == 0
