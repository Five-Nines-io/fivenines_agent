"""What the units of the shell must say, and must never say. A real systemd runs
them in ci/remote_shell_real.py."""

import pathlib
import re
import subprocess
import sys

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from ci import remote_shell_releases
from fivenines_agent.cli import parse_args
from fivenines_agent.shell.settings import DOMAIN_OF_SHELL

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


def test_each_file_says_that_its_program_can_be_another_release_s():
    """An update writes every unit of the shell that the release has, by its name."""
    units = sorted((ROOT / "systemd").iterdir())
    assert {SOCKET, SERVICE} <= set(units)
    for unit in units:
        assert re.fullmatch(r"fivenines-shell(-\w+)?@?\.(service|socket)", unit.name)
        first = unit.read_text().partition("\n")[0]
        assert "can run above an older or a newer program" in first


SCRIPTS = [path for path in sorted(ROOT.glob("*.sh")) if "fivenines_" in path.name]


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda path: path.name)
def test_no_installer_nor_update_turns_the_shell_on(script):
    """Only `shell on` and `shell allow` do, typed by root: they are what refuses a
    system that the shell was not played on. So an update of such a system, or one that
    left the list when it was upgraded, is refused by nothing. The installer runs
    `shell allow` in one place, for the key that root gave with `--shell-key`, and
    prints it in another, for root to type."""
    text = script.read_text()
    if script.name == "fivenines_setup.sh":
        text, taken = re.subn(r"(?ms)^allow_shell_key\(\) \{$.*?^\}$", "", text)
        given = 'if [ "$SHELL_KEY_COUNT" = "1" ]; then\n  allow_shell_key || exit 1\nfi'
        assert (taken, text.count("allow_shell_key"), text.count(given)) == (1, 1, 1)
        printed = '\n  echo "  $suw_sudo/opt/fivenines/fivenines_agent shell allow '
        assert text.count(printed) == 1
        text = text.replace(printed, "\n")
    lines = [
        line
        for line in text.replace("\\\n", " ").splitlines()
        if not line.lstrip().startswith("#")
    ]
    asks = re.compile(r"(fivenines_agent|_agent\}?)\"? shell \"?(on|allow)\b")
    starts = re.compile(r"systemctl [^|;&]* (enable|start|restart) [^|;&]*-shell")
    assert [line for line in lines if asks.search(line) or starts.search(line)] == []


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
        "SELinuxContext",
        "KillMode",
        "TimeoutStopSec",
        "OOMPolicy",
    }


@pytest.mark.skipif(sys.platform != "linux", reason="the remote shell is for Linux")
def test_the_program_of_the_same_release_knows_each_word(monkeypatch, capsys):
    from fivenines_agent import __main__ as entry
    from fivenines_agent.shell import cleaner, program

    monkeypatch.setattr(program, "serve", lambda *_, instance: 0)
    monkeypatch.setattr(cleaner, "reap", lambda *_, instance: 0)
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
    """As an opening does (`cleaner.ask`). "-": it is no failure of the session. And
    `sh`, which SELinux lets systemd start in the domain of the unit."""
    said = settings(SERVICE, "Service")["ExecStopPost"]
    unit = CLEANER.name.replace("@", "@%i")
    assert said == f"-/bin/sh -c 'exec /bin/systemctl start --no-block {unit}'"


def test_a_program_that_is_killed_has_a_second_way_to_the_cleaner():
    """The same unit, so that both ways start one cleaner, not two."""
    asked = settings(SERVICE, "Service")["ExecStopPost"].split()[-1].rstrip("'")
    assert settings(SERVICE, "Unit")["OnFailure"] == asked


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
        "SELinuxContext",
        "TimeoutStopSec",
        "Restart",
        "RestartSec",
        "RestartPreventExitStatus",
    }
    assert (said["Restart"], said["RestartSec"]) == ("on-failure", "10")
    assert settings(CLEANER, "Unit")["StartLimitIntervalSec"] == "0"
    if sys.platform == "linux":
        from fivenines_agent.shell import cleaner

        assert cleaner.STOP_FINISH + cleaner.END_LIMIT < int(said["TimeoutStopSec"])
    with pytest.raises(SystemExit) as unknown:  # a release without the shell
        monkeypatch.setattr(sys, "argv", ["agent", "shell", "reap", "0-12-0"])
        parse_args()
    assert said["RestartPreventExitStatus"] == str(unknown.value.code) == "2"
    capsys.readouterr()


def test_the_domain_restrains_nothing():
    """A "-" before it would let the session open in another one. Never `unconfined_t`,
    the domain of a login: the socket gets the domain of its service, and the policy
    lets it be made with this one alone, so `on` would fail."""
    context = settings(SERVICE, "Service")["SELinuxContext"]
    assert context == "system_u:system_r:unconfined_service_t:s0" == DOMAIN_OF_SHELL


def test_the_cleaner_starts_without_that_domain_too():
    """The two lines are NOT the same: a session in another domain is worse than none,
    and a cleaner that does not start leaves every place taken."""
    assert settings(CLEANER, "Service")["SELinuxContext"] == "-" + DOMAIN_OF_SHELL


@pytest.mark.skipif(sys.platform != "linux", reason="the remote shell is for Linux")
def test_the_program_ends_what_it_started_itself():
    """And the cleaner what a killed program leaves, so systemd signals nobody else: a
    package manager of a killed session finishes first. An update gives this file to
    the sessions that older releases started, and systemd ends them by it at once:
    what changes here must be right for every release that carries the shell."""
    from fivenines_agent.shell import program, relayed, running

    said = settings(SERVICE, "Service")
    assert said["KillMode"] == "process"
    # A package manager first, then what the kernel holds, then our last words.
    longest = running.STOP_FINISH + max(running.END_LIMIT, relayed.STOP_LIMIT)
    assert longest + program.LEAVE_LIMIT <= int(said["TimeoutStopSec"]) <= 110


def test_the_session_stops_before_what_carries_the_end_of_its_recording():
    """Systemd stops them in the other order. The agent's own unit does not name the
    network, so this one must."""
    after = settings(SERVICE, "Unit")["After"].split()
    assert sorted(after) == ["fivenines-agent.service", "network.target"]


def test_no_unit_names_a_type_of_our_own_policy():
    """A machine can have these units without our SELinux module, or with another
    release's: a type it does not know, and the socket does not start."""
    policy = (ROOT / "selinux/fivenines_agent.te").read_text()
    types = re.findall(r"^type (\w+)", policy, re.MULTILINE)
    assert "fivenines_agent_t" in types
    for unit in (SOCKET, SERVICE):
        assert not [name for name in types if name in unit.read_text()]


def tagged(root, tag, files):
    """A commit of these files alone, with a tag."""
    for name, text in files.items():
        (root / name).parent.mkdir(exist_ok=True)
        (root / name).write_text(text)
    author = ("-c", "user.name=a", "-c", "user.email=a@example.com")
    for command in (["init", "-q"], ["add", "."], [*author, "commit", "-qm", tag]):
        subprocess.run(["git", "-C", root, *command], check=True)
    subprocess.run(["git", "-C", root, "tag", tag], check=True)


def test_the_releases_played_with_this_build(tmp_path):
    """Those that carry the shell, from the oldest version still accepted on."""
    lowest = tmp_path / "MIN_VERSION"
    tagged(tmp_path, "v1.9.0", {"MIN_VERSION": "0.0.0\n"})
    assert remote_shell_releases.releases(tmp_path) == []
    tagged(tmp_path, "v1.10.0", {f"systemd/{SERVICE.name}": "a"})
    tagged(tmp_path, "v1.10.1-rc1", {f"systemd/{SERVICE.name}": "b"})
    tagged(tmp_path, "v1.11.0", {f"systemd/{SERVICE.name}": "c"})
    tagged(tmp_path, "v1.12.0", {f"systemd/{SERVICE.name}": "d"})
    # The last one is this build: its release is not there yet.
    assert remote_shell_releases.releases(tmp_path) == ["v1.11.0", "v1.10.0"]
    lowest.write_text("1.11.0\n")
    assert remote_shell_releases.releases(tmp_path) == ["v1.11.0"]


def test_the_releases_that_were_not_published_are_not_played(monkeypatch, capsys):
    monkeypatch.setattr(remote_shell_releases.os, "geteuid", lambda: 0)
    monkeypatch.setattr(remote_shell_releases, "releases", lambda: ["v1.25.0"])
    monkeypatch.setattr(sys, "argv", ["releases", "/nowhere"])
    remote_shell_releases.main()  # it installs nothing
    assert "No release" in capsys.readouterr().out


def test_a_checkout_without_its_tags_is_no_answer(tmp_path):
    with pytest.raises(SystemExit):
        remote_shell_releases.releases(tmp_path)


def test_all_run_on_a_real_machine_in_ci():
    text = REAL.read_text()
    assert all(unit.name in text for unit in (SOCKET, SERVICE, CLEANER))
    script = (ROOT / "ci/test-remote-shell.sh").read_text()
    # The last one takes the agent off the machine.
    places = [
        script.find(f'\n"$2" -m ci.remote_shell_{name} || failed=1\n')
        for name in ("real", "releases releases", "removal")
    ]
    assert -1 < places[0] < places[1] < places[2]
    assert "\nfailed=0\n" in script and script.endswith('\nexit "$failed"\n')
    # On each system, by its name (tests/test_shell_systems.py), and in the machine.
    workflow = (ROOT / ".github/workflows/build-release.yml").read_text()
    machine = (ROOT / "ci/test-remote-shell-vm.sh").read_text()
    assert " sudo sh ci/test-remote-shell.sh " in workflow
    assert " bash ci/test-remote-shell-vm.sh " in workflow
    assert " sh ci/test-remote-shell.sh " in machine
    # What the trial reads of ours is taken into the machine.
    read = set(re.findall(r'ROOT / "(\w+\.sh)"', REAL.read_text()))
    copied = machine.partition("\ntar -cz ")[2].partition("| inside")[0].split()
    assert len(read) > 1 and read <= set(copied)
