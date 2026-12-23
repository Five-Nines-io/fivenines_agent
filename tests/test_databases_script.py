"""ci/test-databases.sh: the servers the MySQL and PostgreSQL tests need are
there, or the job is red with the reason. A stand-in docker plays the failures
a good day never shows."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "ci/test-databases.sh"
pytestmark = pytest.mark.skipif(
    sys.platform != "linux",
    reason="runs a shell script that needs GNU timeout, with a stand-in docker",
)
MIRROR = "public.ecr.aws/docker/library/"
# What no download succeeds for, and which containers do not start, never answer,
# or answer at the second try only. STATE is what docker says of one that does not
# answer, nothing when docker itself fails. A download waits for the file GATE.
PLAY = {"FAIL_PULL": "", "FAIL_RUN": "", "DEAD": "", "LATE": "", "STATE": "false"}
DOCKER = """#!/bin/sh
echo "$*" >> "$CALLS"
case $1 in
  pull)
    while [ -n "${GATE:-}" ] && [ ! -e "$GATE" ]; do sleep 0.1; done
    case $3 in $FAIL_PULL) echo "toomanyrequests: $3" >&2; exit 1 ;; esac ;;
  run)
    case $5 in $FAIL_RUN) echo "port is already allocated" >&2; exit 125 ;; esac
    echo 0123abc ;;
  exec)
    case $2 in
      $DEAD) exit 1 ;;
      $LATE) [ -e "$CALLS.late" ] || { : > "$CALLS.late"; exit 1; } ;;
    esac ;;
  inspect) [ -n "$STATE" ] || { echo "Cannot connect" >&2; exit 1; }; echo "$STATE" ;;
  logs) echo "the last words of $4" ;;
esac
"""
# A clock 25 seconds later each time it is read, by either server's process.
DATE = """#!/bin/sh
echo >> "$CALLS.clock"
echo $(($(wc -l < "$CALLS.clock") * 25))
"""
CHILD = (
    "import os; names = ('MYSQL_HOST', 'MYSQL_PORT', 'MYSQL_USER', 'PG_PORT',"
    " 'RUN_MYSQL_INTEGRATION', 'RUN_PG_INTEGRATION');"
    " print('child', [os.environ[n] for n in names]);"
    " same = os.environ['MYSQL_PASSWORD'] == os.environ['PG_PASSWORD'];"
    " accent = os.environ['MYSQL_UTF8_PASSWORD'];"
    " print('child', same, len(os.environ['PG_PASSWORD']), ascii(accent[:2]))"
)


def _stand_ins(folder, **others):
    for name, text in {"docker": DOCKER, **others}.items():
        (folder / name).write_text(text)
        (folder / name).chmod(0o755)
    calls = folder / "calls"
    calls.touch()
    path = "%s:%s" % (folder, os.environ["PATH"])
    return {**os.environ, "PATH": path, "PYTHONUTF8": "1", "CALLS": str(calls), **PLAY}


@pytest.fixture
def servers(tmp_path):
    """Runs both modes, and returns the exit code, what each said, the calls to
    docker and the password."""

    def play(command=(sys.executable, "-c", CHILD), stand_ins=None, **what):
        env = {**_stand_ins(tmp_path, **(stand_ins or {})), **what}
        calls = tmp_path / "calls"
        base = ["sh", str(SCRIPT)]
        folder = str(tmp_path / "databases")
        start, run = (
            subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=120,
            )
            for args in (base + ["start", folder], base + ["run", folder, *command])
        )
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
    assert "child ['127.0.0.1', '13306', 'root', '15432', '1', '1']\n" in out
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
    code, out, calls = servers(FAIL_PULL="mysql@*")
    assert code == 0, out
    first, second = [
        c.split()[-1] for c in calls.splitlines() if "pull -q" in c and "mysql" in c
    ]
    assert second == MIRROR + first
    assert re.search(r"(?m)^run .* %s$" % re.escape(second), calls)


def test_no_download_is_red_and_says_so(servers):
    code, out, calls = servers(FAIL_PULL="*postgres@*")
    assert code == 1 and "child" not in out
    assert (
        "::error::postgresql: its image could not be downloaded, from Docker Hub "
        "nor from Amazon's mirror. The agent is not at fault" in out
    )
    assert "toomanyrequests" in out
    assert "::error::postgresql is not there: its tests did not run" in out
    assert "::error::mysql" not in out


def test_a_server_that_stops_is_red_with_its_log(servers):
    code, out, _ = servers(DEAD="test-mysql")
    assert code == 1 and "child" not in out
    assert "::error::mysql: the server stopped. Its log:" in out
    assert "the last words of test-mysql" in out
    assert "could not be downloaded" not in out


@pytest.mark.parametrize("state", ["true", ""])
def test_a_server_that_never_answers_is_red_with_its_log(servers, state):
    code, out, _ = servers(DEAD="test-mysql", STATE=state, stand_ins={"date": DATE})
    assert code == 1 and "child" not in out
    assert "::error::mysql: the server did not answer within 60s. Its log:" in out
    assert "the last words of test-mysql" in out


def test_docker_not_saying_whether_a_server_runs_is_not_a_stopped_one(servers):
    code, out, calls = servers(LATE="test-mysql", STATE="")
    assert code == 0, out
    assert "inspect" in calls and "::error" not in out


def test_a_container_that_does_not_start_is_red_and_says_so(servers):
    code, out, _ = servers(FAIL_RUN="test-postgresql")
    assert code == 1 and "child" not in out
    assert "::error::postgresql: its container could not be started, or not" in out
    assert "port is already allocated" in out


def test_a_wrong_use_is_refused(tmp_path):
    folder = str(tmp_path)
    for args in ([], ["start"], ["stop", folder], ["run", folder]):
        done = subprocess.run(
            ["sh", str(SCRIPT), *args], capture_output=True, timeout=30
        )
        assert done.returncode == 2 and b"usage: " in done.stderr


def test_the_start_is_not_held_by_the_downloads(tmp_path):
    """GitHub waits 5 seconds for a step whose output something still holds."""
    gate = tmp_path / "gate"
    env = {**_stand_ins(tmp_path), "GATE": str(gate)}
    base = ["sh", str(SCRIPT)]
    folder = str(tmp_path / "databases")
    try:
        # Returns once the output is closed, not only when the script has ended,
        # and no download can end before the gate is there.
        subprocess.run(
            base + ["start", folder], capture_output=True, env=env, timeout=30
        )
        assert not list(Path(folder).glob("*.verdict"))
    finally:
        gate.touch()
    done = subprocess.run(base + ["run", folder, "true"], env=env, timeout=120)
    assert done.returncode == 0
