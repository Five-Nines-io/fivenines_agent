"""What the units of the shell must say, and must never say. A real systemd runs
them in ci/remote_shell_real.py."""

import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOCKET = ROOT / "systemd/fivenines-shell.socket"
SERVICE = ROOT / "systemd/fivenines-shell@.service"
REAL = ROOT / "ci/remote_shell_real.py"


def settings(path, section):
    text = path.read_text().partition(f"[{section}]\n")[2].partition("\n[")[0]
    lines = re.findall(r"^(\w+)=(.*)$", text, re.MULTILINE)
    assert len(lines) == len(dict(lines))
    return dict(lines)


def test_only_the_agent_connects_to_the_socket():
    said = settings(SOCKET, "Socket")
    assert (said["SocketUser"], said["SocketGroup"]) == ("root", "fivenines")
    assert (said["SocketMode"], said["Accept"]) == ("0660", "yes")


def test_a_burst_of_connections_has_room_and_never_closes_the_socket():
    said = settings(SOCKET, "Socket")
    # 10 sessions, a question, and the 10 of an agent that starts again.
    assert int(said["MaxConnections"]) > 21
    assert said["TriggerLimitIntervalSec"] == "0"


def test_the_person_inherits_no_restriction():
    """Every line of the service, so that a new one is looked at here: what a unit
    sets for its program, the shell of the person has too."""
    assert set(settings(SERVICE, "Service")) == {
        "ExecStart",
        "ExecStopPost",
        "WorkingDirectory",
        "Environment",
        "StandardInput",
        "StandardOutput",
        "StandardError",
        "KillMode",
        "TimeoutStopSec",
        "OOMPolicy",
    }


@pytest.mark.skipif(sys.platform != "linux", reason="the remote shell is for Linux")
def test_the_program_of_the_same_release_knows_each_word(monkeypatch, capsys):
    """`-` alone hides that one is not known, and only for what comes after an end."""
    from fivenines_agent.shell import program

    monkeypatch.setattr(program, "serve", lambda *_: 0)
    monkeypatch.setattr(program, "reap", lambda *_: 0)
    said = settings(SERVICE, "Service")
    known = {}
    for name in ("ExecStart", "ExecStopPost"):
        path, shell, *words = said[name].split()
        known[name] = path, words
        assert shell == "shell" and words[1:] == ["%i"]
        assert program.main(words) == 0
    live = "/opt/fivenines/fivenines_agent"
    assert known == {
        "ExecStart": (live, ["session", "%i"]),
        "ExecStopPost": ("-" + live, ["reap", "%i"]),
    }
    assert capsys.readouterr().err == ""


def test_the_program_ends_what_it_started_itself():
    said = settings(SERVICE, "Service")
    assert said["KillMode"] == "mixed"
    # It leaves 10 seconds after the TERM at the latest.
    assert 10 < int(said["TimeoutStopSec"]) <= 30
    assert settings(SERVICE, "Unit")["After"] == "fivenines-agent.service"


def test_both_run_on_a_real_machine_in_ci():
    text = REAL.read_text()
    assert SOCKET.name in text and SERVICE.name in text
    workflow = (ROOT / ".github/workflows/build-release.yml").read_text()
    assert " -m ci.remote_shell_real\n" in workflow
