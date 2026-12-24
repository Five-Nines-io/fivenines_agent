"""What the units of the shell must say, and must never say. A real systemd runs
them in ci/remote_shell_real.py."""

import pathlib
import re
import sys

import pytest

from fivenines_agent.cli import parse_args

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOCKET = ROOT / "systemd/fivenines-shell.socket"
SERVICE = ROOT / "systemd/fivenines-shell@.service"
CLEANER = ROOT / "systemd/fivenines-shell-reap@.service"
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
    from fivenines_agent import __main__ as entry
    from fivenines_agent.shell import cleaner, program

    monkeypatch.setattr(program, "serve", lambda *_: 0)
    monkeypatch.setattr(cleaner, "reap", lambda *_: 0)
    monkeypatch.setattr(entry.os, "environ", {})
    known = {}
    for unit in (SERVICE, CLEANER):
        path, shell, *words = settings(unit, "Service")["ExecStart"].split()
        assert (path, shell) == ("/opt/fivenines/fivenines_agent", "shell")
        known[unit.name] = words
        assert entry.shell(words) == 0
    assert known == {
        "fivenines-shell@.service": ["session", "%i"],
        "fivenines-shell-reap@.service": ["reap", "%i"],
    }
    assert capsys.readouterr().err == ""


def test_the_end_of_a_session_only_asks_for_the_cleaner():
    """As an opening does (`cleaner.ask`). "-": it is no failure of the session."""
    said = settings(SERVICE, "Service")["ExecStopPost"]
    unit = CLEANER.name.replace("@", "@%i")
    assert said == f"-/bin/systemctl start --no-block {unit}"


def test_the_cleaner_has_no_limit_and_no_start_for_nothing(monkeypatch, capsys):
    """Every line of it. A program that does not know `reap`, after an update was
    taken back, answers as it does to any word: not again every ten seconds."""
    said = settings(CLEANER, "Service")
    assert set(said) == {
        "ExecStart",
        "WorkingDirectory",
        "Environment",
        "StandardInput",
        "StandardOutput",
        "StandardError",
        "Restart",
        "RestartSec",
        "RestartPreventExitStatus",
    }
    assert (said["Restart"], said["RestartSec"]) == ("on-failure", "10")
    assert settings(CLEANER, "Unit")["StartLimitIntervalSec"] == "0"
    with pytest.raises(SystemExit) as unknown:  # a release without the shell
        monkeypatch.setattr(sys, "argv", ["agent", "shell", "reap", "0-12-0"])
        parse_args()
    assert said["RestartPreventExitStatus"] == str(unknown.value.code) == "2"
    capsys.readouterr()


def test_the_program_ends_what_it_started_itself():
    said = settings(SERVICE, "Service")
    assert said["KillMode"] == "mixed"
    # It leaves 10 seconds after the TERM at the latest.
    assert 10 < int(said["TimeoutStopSec"]) <= 30
    assert settings(SERVICE, "Unit")["After"] == "fivenines-agent.service"


def test_both_run_on_a_real_machine_in_ci():
    text = REAL.read_text()
    assert all(unit.name in text for unit in (SOCKET, SERVICE, CLEANER))
    workflow = (ROOT / ".github/workflows/build-release.yml").read_text()
    assert " -m ci.remote_shell_real\n" in workflow
