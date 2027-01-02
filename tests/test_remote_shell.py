"""The remote shell as the agent holds it: what of the server's configuration is
read, the report, and that none of it can harm the monitoring.

The thread's own work (the relay, the root side) is in test_remote_shell_relay.py
and test_remote_shell_session.py.
"""

import json
import os
import subprocess
import sys
import threading
import time
from collections import namedtuple
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from fivenines_agent import remote_shell
from fivenines_agent.remote_shell import (
    LineState,
    Refused,
    RemoteShell,
    Settings,
    make_remote_shell,
    read_answer,
    read_relay,
    read_settings,
)
from fivenines_agent.shell import systems

REPO_ROOT = Path(__file__).resolve().parent.parent
RAILS = json.loads(
    (REPO_ROOT / "tests/fixtures/remote_shell/relay/rails.json").read_text()
)["collect"]
READY = RAILS["report_ready"]["remote_shell"]
SID = "0b8f3a52-6c1d-4e7a-9f20-5d3c8e1a7b64"
Kernel = namedtuple("Kernel", "sysname nodename release version machine")
ACCOUNT = {
    "is_user_install": False,
    "is_root": False,
    "groupname": "fivenines",
    "groups": ["fivenines", "systemd-journal"],
}


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A system installation on systemd, without the shell: every path the
    module looks at is under tmp_path."""
    root = tmp_path / "root"
    for name, path in {
        "CONFIG_PATH": "etc",
        "KEYS_PATH": "etc/authorized_keys",
        "OFF_PATH": "etc/off",
        "SESSIONS_PATH": "run/sessions",
    }.items():
        monkeypatch.setattr(remote_shell, name, str(root / path))
    systemd, launcher = root / "run/systemd/system", root / "opt/fivenines_agent"
    systemd.mkdir(parents=True)
    launcher.parent.mkdir()
    launcher.write_text("")
    os_release, cgroup = root / "os-release", root / "cgroup"
    os_release.write_text("ID=debian\nVERSION_ID=12\n")
    cgroup.touch()
    monkeypatch.setattr(systems, "OS_RELEASE", (str(os_release),))
    monkeypatch.setattr(systems, "CGROUPS", (str(cgroup), "/none/here"))
    monkeypatch.setattr(systems, "PVEVERSION", str(root / "pveversion"))
    # Windows, where these tests run too, has no os.uname.
    kernel = Kernel("Linux", "host", "6.1.0-13-amd64", "#1 SMP", "x86_64")
    monkeypatch.setattr(systems.os, "uname", lambda: kernel, raising=False)
    container = root / "run/systemd/container"
    monkeypatch.setattr(remote_shell, "SYSTEMD_PATH", str(systemd))
    monkeypatch.setattr(remote_shell, "LAUNCHER_PATH", str(launcher))
    monkeypatch.setattr(remote_shell, "CONTAINER_PATHS", (str(container),))
    monkeypatch.delenv("REMOTE_SHELL_DOMAIN", raising=False)

    def shell_set_up(keys="p256:AAAA seb\n"):
        os.makedirs(remote_shell.CONFIG_PATH)
        Path(remote_shell.KEYS_PATH).write_text(keys)

    return SimpleNamespace(
        root=root,
        systemd=systemd,
        launcher=launcher,
        container=container,
        os_release=os_release,
        cgroup=cgroup,
        shell_set_up=shell_set_up,
    )


@pytest.fixture
def no_thread(monkeypatch):
    """Threads that are counted and never run."""
    made = []

    class Thread:
        def __init__(self, **kwargs):
            made.append(kwargs)

        def start(self):
            pass

    monkeypatch.setattr(remote_shell.threading, "Thread", Thread)
    return made


# --- the server's configuration


@pytest.mark.parametrize("name", ["config_idle", "config_ringing"])
def test_the_servers_configuration_is_read(name):
    section = RAILS[name]["remote_shell"]
    assert read_settings(section, "fivenines.io") == Settings(
        "relay.fivenines.io", 443, section["token"], tuple(section["open"])
    )


def test_no_key_is_no_settings():
    assert read_settings(None, "fivenines.io") is None


@pytest.mark.parametrize(
    "relay",
    [
        None,
        7,
        ["wss://relay.fivenines.io"],
        "",
        "relay.fivenines.io",
        "ws://relay.fivenines.io",
        "https://relay.fivenines.io",
        "WSS://relay.fivenines.io",
        "wss://relay.fivenines.io/",
        "wss://relay.fivenines.io/line",
        "wss://relay.fivenines.io?x=1",
        "wss://relay.fivenines.io#x",
        "wss://user@relay.fivenines.io",
        "wss://user:password@relay.fivenines.io",
        "wss://relay.fivenines.io:443",
        "wss://relay.fivenines.io:22",
        "wss://relay.fivenines.io\n",
        " wss://relay.fivenines.io",
        "wss://relay.fivenines.io.",
        "wss://.fivenines.io",
        "wss://-relay.fivenines.io",
        "wss://relay..fivenines.io",
        "wss://fivenines.io",
        "wss://x.fivenines.io",
        "wss://a.relay.fivenines.io",
        "wss://relay.a.fivenines.io",
        "wss://relayed.fivenines.io",
        "wss://relay-.fivenines.io",
        "wss://relay-a-.fivenines.io",
        "wss://relay-" + "a" * 58 + ".fivenines.io",
        "wss://relay_1.fivenines.io",
        "wss://relay-1.fivenines.io:8443",
        "wss://relayxfivenines.io",
        "wss://relay.example.com",
        "wss://fivenines.io.example.com",
        "wss://relay.notfivenines.io",
        "wss://localhost",
        "wss://127.0.0.1",
        "wss://10.0.0.5",
        "wss://[::1]",
        "wss://169.254.169.254",
        "wss://rel\u00e1y.fivenines.io",
        "wss://" + "a" * 64 + ".fivenines.io",
        "wss://" + "a." * 200 + "fivenines.io",
    ],
)
def test_a_relay_that_is_not_ours_is_refused(relay):
    with pytest.raises(Refused) as refusal:
        read_relay(relay, "fivenines.io")
    assert "example" not in str(refusal.value) and "10.0" not in str(refusal.value)


@pytest.mark.parametrize(
    "name", ["relay", "relay-2", "relay-eu", "relay-eu-west-1", "relay-" + "a" * 57]
)
def test_the_relays_own_names(name):
    host = f"{name}.fivenines.io"
    assert read_relay(f"wss://{host}", "fivenines.io") == (host, 443)


def test_settings_never_show_the_token():
    settings = Settings("relay.fivenines.io", 443, "s3cret")
    for said in (repr(settings), str(settings), f"{settings}", f"{[settings]}"):
        assert "s3cret" not in said and "relay.fivenines.io:443" in said


@pytest.mark.parametrize(
    "relay, domain, expected",
    [
        ("wss://relay.example.test", "example.test", ("relay.example.test", 443)),
        ("wss://relay.example.test:8443", "example.test", ("relay.example.test", 8443)),
        ("wss://example.test", "example.test", ("example.test", 443)),
        ("wss://localhost:9000", "localhost", ("localhost", 9000)),
    ],
)
def test_the_machine_can_name_another_domain(relay, domain, expected):
    assert read_relay(relay, domain) == expected


@pytest.mark.parametrize(
    "relay, domain",
    [
        ("wss://relay.fivenines.io", "example.test"),
        ("wss://relay.example.test:0", "example.test"),
        ("wss://relay.example.test:65536", "example.test"),
        ("wss://relay.example.test", ""),
    ],
)
def test_another_domain_is_as_strict(relay, domain):
    with pytest.raises(Refused):
        read_relay(relay, domain)


@pytest.mark.parametrize(
    "token", [None, 5, "", "a b", "a\r\nHost: x", "a" * 4097, "caf\u00e9", ["a"]]
)
def test_a_token_that_is_not_one_is_refused(token):
    with pytest.raises(Refused):
        read_settings(
            {"relay": "wss://relay.fivenines.io", "token": token}, "fivenines.io"
        )


@pytest.mark.parametrize("section", [True, "on", [], 1])
def test_a_section_that_is_not_an_object_is_refused(section):
    with pytest.raises(Refused):
        read_settings(section, "fivenines.io")


@pytest.mark.parametrize(
    "asked", [SID, {}, None, 1, [1], [SID.upper()], [SID + "\n"], ["../" + SID]]
)
def test_what_to_open_is_a_list_of_ids(asked):
    section = {**RAILS["config_idle"]["remote_shell"], "open": asked}
    with pytest.raises(Refused):
        read_settings(section, "fivenines.io")


def test_a_long_list_to_open_is_cut_before_it_is_read():
    section = {**RAILS["config_idle"]["remote_shell"], "open": [SID] * 10 + [1] * 1000}
    assert read_settings(section, "fivenines.io").open == (SID,) * 10


def test_an_older_server_names_nothing_to_open():
    section = dict(RAILS["config_idle"]["remote_shell"])
    del section["open"]
    assert read_settings(section, "fivenines.io").open == ()


def test_an_unknown_member_is_ignored():
    section = {**RAILS["config_idle"]["remote_shell"], "command": "id", "path": "/x"}
    assert read_settings(section, "fivenines.io") is not None


# --- the root side's answer


def _answer(**changes):
    members = ("state", "reason", "protocol", "name", "keys", "limits")
    answer = {name: READY[name] for name in members}
    answer.update(changes)
    return answer


def _read(answer):
    return read_answer(json.dumps(answer).encode())


def test_a_ready_answer_is_kept_as_it_is():
    assert _read(_answer()) == _answer()


def test_only_the_members_of_the_contract_are_kept():
    key = {**READY["keys"][0], "home": "/home/seb"}
    limits = {**READY["limits"], "other": 1}
    answer = _answer(line={"state": "up"}, extra="x", keys=[key], limits=limits)
    assert _read(answer) == _answer()


@pytest.mark.parametrize("state", ["off", "unsupported"])
def test_an_answer_that_is_not_ready_is_a_state_and_a_reason(state):
    answer = _answer(state=state, reason="machine_changed")
    assert _read(answer) == {"state": state, "reason": "machine_changed"}


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"{",
        b"\xff",
        b"[]",
        b"null",
        # Named: pytest puts the id in the environment, which Windows bounds.
        pytest.param(b"[" * 60000, id="deep"),
    ],
)
def test_an_answer_that_is_not_an_object_is_refused(content):
    with pytest.raises(Refused):
        read_answer(content)


@pytest.mark.parametrize(
    "changes",
    [
        {"state": "open"},
        {"state": None},
        {"reason": 5},
        {"reason": "Not A Slug"},
        {"protocol": "1"},
        {"protocol": True},
        {"protocol": -1},
        {"name": None},
        {"name": ""},
        {"name": "a" * 254},
        {"keys": None},
        {"keys": ["x"]},
        {"keys": [READY["keys"][0]] * 51},
        {"keys": [{**READY["keys"][0], "sudo": 1}]},
        {"keys": [{**READY["keys"][0], "hash": "short"}]},
        {"keys": [{**READY["keys"][0], "label": "a" * 65}]},
        {"limits": None},
        {"limits": {**READY["limits"], "max_minutes": 1.5}},
        {"limits": {}},
    ],
)
def test_an_answer_of_another_shape_is_refused(changes):
    with pytest.raises(Refused):
        _read(_answer(**changes))


PLANTED = "Planted Value 7"


@pytest.mark.parametrize(
    "read",
    [
        lambda: read_settings(PLANTED, "fivenines.io"),
        lambda: read_relay([PLANTED], "fivenines.io"),
        lambda: read_relay(PLANTED, "fivenines.io"),
        lambda: read_relay("wss://planted.example.com", "fivenines.io"),
        lambda: read_relay("wss://relay-planted.fivenines.io:7", "fivenines.io"),
        lambda: read_settings(
            {"relay": "wss://relay.fivenines.io", "token": PLANTED}, "fivenines.io"
        ),
        lambda: read_answer(PLANTED.encode()),
        lambda: read_answer(json.dumps([PLANTED]).encode()),
        lambda: _read(_answer(state=PLANTED)),
        lambda: _read(_answer(reason=PLANTED)),
        lambda: _read(_answer(protocol=PLANTED)),
        lambda: _read(_answer(name=[PLANTED])),
        lambda: _read(_answer(keys=PLANTED)),
        lambda: _read(_answer(keys=[PLANTED])),
        lambda: _read(_answer(keys=[{**READY["keys"][0], "hash": PLANTED * 9}])),
        lambda: _read(_answer(keys=[{**READY["keys"][0], "label": PLANTED * 9}])),
        lambda: _read(_answer(limits=PLANTED)),
        lambda: _read(_answer(limits={**READY["limits"], "max_minutes": PLANTED})),
    ],
)
def test_a_refusal_never_quotes_what_it_refuses(read):
    """Its message is logged, and an address or a token has no place there."""
    with pytest.raises(Refused) as refusal:
        read()
    said = str(refusal.value)
    assert said and "planted" not in said.lower() and "7" not in said


# --- the report


def test_a_machine_with_the_old_groups_can_have_it(machine, monkeypatch):
    machine.cgroup.unlink()
    assert remote_shell.unsupported_reason(False) == "system"
    monkeypatch.setattr(systems, "CGROUPS", ("/none/here", str(machine.root)))
    assert remote_shell.unsupported_reason(False) is None


@pytest.mark.parametrize(
    "change, reason",
    [
        (lambda m: m.container.write_text("lxc"), "container"),
        (lambda m: m.systemd.rmdir(), "init_system"),
        (lambda m: m.launcher.unlink(), "not_installed"),
        (lambda m: m.cgroup.unlink(), "system"),
    ],
)
def test_a_machine_that_cannot_have_the_shell(machine, no_thread, change, reason):
    machine.shell_set_up()
    change(machine)
    shell = RemoteShell(ACCOUNT)
    assert shell.report() == {"state": "unsupported", "reason": reason}
    assert no_thread == []


def test_a_proxmox_ve_can_have_the_shell(machine, monkeypatch):
    kernel = Kernel("Linux", "host", "6.8.12-18-pve", "#1 SMP", "x86_64")
    monkeypatch.setattr(systems.os, "uname", lambda: kernel, raising=False)
    assert remote_shell.unsupported_reason(False) == "system"  # another of Proxmox's
    (machine.root / "pveversion").touch()
    assert remote_shell.unsupported_reason(False) is None


def test_a_user_installation_cannot_have_the_shell(machine, no_thread):
    shell = RemoteShell({**ACCOUNT, "is_user_install": True})
    assert shell.report() == RAILS["report_not_supported"]["remote_shell"]


def test_without_the_shell_there_is_no_thread(machine, no_thread):
    shell = RemoteShell(ACCOUNT)
    assert shell.report() == RAILS["report_no_key"]["remote_shell"]
    assert no_thread == []


def test_the_thread_starts_once_root_sets_the_shell_up(machine, no_thread):
    shell = RemoteShell(ACCOUNT)
    machine.shell_set_up()
    assert shell.report() is None  # the root side was not asked yet
    shell.report()
    assert [(t["name"], t["daemon"]) for t in no_thread] == [("remote-shell", True)]


def test_a_thread_that_cannot_start_is_tried_again(machine, monkeypatch):
    machine.shell_set_up()
    starts = []

    def start(_thread):
        starts.append(1)
        if len(starts) == 1:
            raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", start)
    shell = RemoteShell(ACCOUNT)
    assert starts == [1]
    assert shell.report() is None and len(starts) == 2


def test_without_room_for_a_thread_the_state_is_unknown(machine, monkeypatch):
    """Not `no_key`: there may be one."""
    machine.shell_set_up()

    def start(_thread):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", start)
    assert RemoteShell(ACCOUNT).report() is None


def test_the_ready_report_has_the_shape_of_the_contract(machine, no_thread):
    machine.shell_set_up()
    shell = RemoteShell(ACCOUNT)
    shell.answer = _answer()
    shell.line = LineState("up", time.monotonic() - 3541.5)
    assert shell.report() == READY
    shell.line = LineState("down", time.monotonic() - 120.5, "tls")
    assert shell.report() == RAILS["report_line_down"]["remote_shell"]


@pytest.mark.parametrize(
    "name, reason", [("report_off", "turned_off"), ("report_no_key", "no_key")]
)
def test_a_report_that_is_not_ready_says_only_why(machine, no_thread, name, reason):
    said = RAILS[name]["remote_shell"]
    assert said == {"state": "off", "reason": reason}
    machine.shell_set_up()
    shell = RemoteShell(ACCOUNT)
    shell.answer = remote_shell.read_answer(json.dumps(said).encode())
    assert shell.report() == said


@pytest.mark.parametrize(
    "context, root",
    [
        (ACCOUNT, False),
        ({**ACCOUNT, "is_root": True}, True),
        ({**ACCOUNT, "groups": ["docker"]}, True),
        ({**ACCOUNT, "groups": ["libvirt"]}, True),
        ({**ACCOUNT, "groups": ["lxd"]}, True),
        ({**ACCOUNT, "groupname": "disk"}, True),
        ({"username": "unknown"}, False),
    ],
)
def test_an_account_that_is_root_already_is_said(context, root):
    assert remote_shell.is_root_already(context) is root


def test_the_answer_when_nothing_listens(machine):
    no_key = RAILS["report_no_key"]["remote_shell"]
    assert remote_shell.answer_alone() == no_key
    machine.shell_set_up(keys="\n")
    assert remote_shell.answer_alone() == no_key
    Path(remote_shell.KEYS_PATH).write_text("p256:AAAA seb\n")
    assert remote_shell.answer_alone() == {"state": "off", "reason": "not_listening"}
    Path(remote_shell.OFF_PATH).write_text("")
    assert remote_shell.answer_alone() == RAILS["report_off"]["remote_shell"]


def test_the_keys_file_is_read_up_to_its_limit(machine):
    machine.shell_set_up(keys=" " * (remote_shell.KEYS_MAX_BYTES - 1) + "k")
    assert remote_shell.answer_alone()["reason"] == "not_listening"
    Path(remote_shell.KEYS_PATH).write_text(" " * remote_shell.KEYS_MAX_BYTES + "k")
    assert remote_shell.answer_alone()["reason"] == "no_key"


def test_keys_that_cannot_be_read_are_not_no_key(machine):
    os.makedirs(remote_shell.KEYS_PATH)  # open() fails, whoever runs the test
    with pytest.raises(OSError):
        remote_shell.answer_alone()


def test_the_open_sessions_are_listed(machine):
    assert remote_shell.session_ids() == []
    sessions = Path(remote_shell.SESSIONS_PATH)
    sessions.mkdir(parents=True)
    for name in (f"{SID}.sock", "x.sock", SID, f".{SID}.sock"):
        (sessions / name).write_text("")
    assert remote_shell.session_ids() == [SID]


def test_sessions_that_cannot_be_listed_are_not_none(machine, monkeypatch):
    def refused(_path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(remote_shell.os, "listdir", refused)
    assert remote_shell.session_ids() is None


# --- the monitoring is never harmed


def test_a_configuration_reaches_the_thread_at_once(machine, no_thread):
    shell = RemoteShell(ACCOUNT)
    shell.configure(RAILS["config_idle"])  # before the thread's loop runs
    shell.worker = MagicMock()
    shell.configure(RAILS["config_idle"])
    assert shell.settings.host == "relay.fivenines.io"
    assert shell.configs == 2
    shell.worker.wake.assert_called_once_with()
    shell.configure({"enabled": True})
    assert shell.settings is None


def test_a_refused_configuration_is_said_once_and_never_quoted(
    machine, no_thread, monkeypatch
):
    """Returned, and not logged: configure() runs under the synchronizer's
    lock."""
    monkeypatch.setattr(remote_shell, "log", lambda *_: pytest.fail("logged"))
    shell = RemoteShell(ACCOUNT)
    assert shell.configure(RAILS["config_idle"]) is None
    hostile = {"remote_shell": {"relay": "wss://10.1.2.3", "token": "s3cret"}}
    said = []
    for _ in range(3):
        said.append(shell.configure(hostile))
        assert shell.settings is None
    assert said == [
        "Remote shell: configuration refused: relay is not a name this machine allows",
        None,
        None,
    ]
    assert shell.configure(RAILS["config_idle"]) is None
    assert shell.configure(hostile) == said[0]


def test_an_error_on_the_thread_stays_there(machine, monkeypatch):
    """Whatever ends the asyncio side is logged, once at error, and the thread
    starts over; the report says it does not know meanwhile."""
    relay = pytest.importorskip("fivenines_agent.remote_shell_session")
    machine.shell_set_up()
    lines, rests = [], []
    monkeypatch.setattr(
        remote_shell, "log", lambda m, level="info": lines.append((level, m))
    )

    class Enough(BaseException):
        pass

    def sleep(seconds):
        rests.append(seconds)
        assert shell.report() is None and shell.worker is None
        if len(rests) == 3:
            raise Enough

    def run(shell):
        shell.answer, shell.worker = _answer(), object()
        raise ValueError("broken")

    monkeypatch.setattr(relay, "run", run)
    monkeypatch.setattr(threading.Thread, "start", lambda _thread: None)
    monkeypatch.setattr(remote_shell.time, "sleep", sleep)
    shell = RemoteShell(ACCOUNT)
    with pytest.raises(Enough):
        shell._run()
    assert rests == [60, 60, 60]
    assert [level for level, _ in lines] == ["error", "debug", "debug"]
    assert "ValueError: broken" in lines[0][1]


def test_the_shell_never_stops_the_agents_start(monkeypatch):
    monkeypatch.setattr(remote_shell, "os_family", lambda: "linux")
    monkeypatch.setattr(remote_shell, "RemoteShell", MagicMock(side_effect=OSError))
    assert make_remote_shell(ACCOUNT, bool) is None


@pytest.mark.parametrize("family", ["windows", "darwin"])
def test_only_linux_has_the_shell(monkeypatch, family):
    monkeypatch.setattr(remote_shell, "os_family", lambda: family)
    assert make_remote_shell(ACCOUNT, bool) is None


def test_linux_has_the_shell(machine, no_thread, monkeypatch):
    monkeypatch.setattr(remote_shell, "os_family", lambda: "linux")
    shell = make_remote_shell(ACCOUNT, lambda: "stopping")
    assert isinstance(shell, RemoteShell)
    assert shell.stopping() == "stopping"


def test_importing_the_agent_loads_nothing_for_the_shell():
    """A machine without the shell pays for neither asyncio nor websockets."""
    probe = (
        "import sys\n"
        "import fivenines_agent.agent\n"
        "print([m for m in ('asyncio', 'websockets', "
        "'fivenines_agent.remote_shell_relay') if m in sys.modules])\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=REPO_ROOT,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[]"
