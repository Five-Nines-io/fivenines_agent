"""log_lines.py in the agent: its thread, what the loop tells it and what the
payload says of it."""

import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import agent as agent_module
from fivenines_agent import log_lines, shutdown
from fivenines_agent.agent import Agent
from fivenines_agent.log_lines_door import NO_ANSWER
from fivenines_agent.log_lines_journal import Moment
from fivenines_agent.signal_flag import SignalFlag
from tests.log_lines_world import ALL_ON

ON = {"log_lines": ALL_ON}


def make(tmp_path, **kwargs):
    return log_lines.LogLines(
        kwargs.pop("connect", lambda address: None),
        lambda: "made-up",
        str(tmp_path / "log_lines_cursor"),
        lambda: False,
        **kwargs,
    )


def test_a_clock_set_back_makes_no_wait_longer(tmp_path):
    """An Event's would: its limit is a time of the wall clock in our builds."""
    assert isinstance(make(tmp_path)._wake, SignalFlag)


def test_the_thread_runs_and_stops(tmp_path):
    journal = MagicMock()
    journal.now.return_value = Moment(1_800_000_000_000_000, "ab", 5)
    journal.after.side_effect = lambda *a: (entry for entry in ())
    journal.before.side_effect = lambda *a: (entry for entry in ())
    lines = make(tmp_path, journal=journal, door=MagicMock())
    assert lines.daemon and lines.name == "log-lines"
    lines.start()
    time.sleep(0.05)
    # Before the switch, the journal is not read: only the time is asked.
    assert {call[0] for call in journal.method_calls} <= {"now"}
    lines.configure(ON)
    lines.update(True)
    end = time.monotonic() + 5
    while not journal.after.called and time.monotonic() < end:
        time.sleep(0.01)
    assert journal.after.called
    lines.stop()
    assert shutdown.join_all([lines], 5) == []


def test_a_stop_does_not_wait_for_a_send(tmp_path):
    """The one under way is left: the process ends without it."""
    free = threading.Event()
    door = MagicMock()
    door.post.side_effect = lambda *a: free.wait(20) and NO_ANSWER
    lines = make(tmp_path, journal=MagicMock(), door=door)
    lines._holes = [[1, 2, "rate"]]
    journal = lines._journal
    journal.now.return_value = Moment(1_800_000_000_000_000, "ab", 5)
    journal.after.side_effect = lambda *a: (entry for entry in ())
    journal.before.side_effect = lambda *a: (entry for entry in ())
    lines.configure(ON)
    lines.update(True)
    lines.start()
    end = time.monotonic() + 5
    while not door.post.called and time.monotonic() < end:
        time.sleep(0.01)
    lines.stop()
    assert shutdown.join_all([lines], 0.2) == [lines]
    free.set()
    assert shutdown.join_all([lines], 5) == []


# --- The agent's loop ----------------------------------------------------------


@pytest.fixture
def agent():
    agent = Agent.__new__(Agent)
    agent.log_lines = MagicMock()
    agent.config = {"enabled": True, **ON}
    agent.permissions = MagicMock()
    agent.permissions.get_all.return_value = {"journald": False}
    agent._telemetry = {}
    return agent


def test_what_the_payload_says(agent):
    agent.remote_shell = None
    agent.user_install = None
    agent.config = {"enabled": True}
    agent.log_lines.report.return_value = {"state": "ok"}
    with (
        patch.object(agent_module, "load_average"),
        patch.object(agent_module, "ubuntu_pro_status"),
        patch.object(agent_module, "updater_status"),
        patch.object(agent_module, "collect_metrics"),
        patch.object(agent_module, "mqtt_metrics", return_value=None),
        patch.object(Agent, "_collect_file_handles"),
        patch.object(Agent, "_forget_snmp_targets"),
    ):
        for on in (True, False):
            agent.log_lines.is_on.return_value = on
            data = {}
            agent._telemetry = {}
            agent._collect_metrics(data, 0)
            assert ("log_lines" in data) is on
            assert ("log_lines" in agent._telemetry) is on
        agent.log_lines = None
        agent._collect_metrics(data, 0)
        assert "log_lines" not in data


def test_a_journal_that_may_not_be_read_is_pending(agent):
    agent.log_lines.is_on.return_value = True
    assert agent._pending_capabilities({}) == ["journald"]
    agent.log_lines.is_on.return_value = False
    assert agent._pending_capabilities({}) == []
    agent.log_lines = None
    assert agent._pending_capabilities({}) == []


@pytest.mark.parametrize("enabled", [True, False, None])
def test_the_loop_says_whether_the_journal_can_be_read(agent, monkeypatch, enabled):
    config = {"enabled": enabled, **ON}
    agent.synchronizer = MagicMock()
    agent.synchronizer.get_config.return_value = config
    agent.update_request = agent.health_records = None
    agent.log_uploader = agent.image_inventory_uploader = None
    agent.apt_state_worker = None
    agent.permissions.get.side_effect = lambda name: name == "journald"
    agent._last_recheck_token = agent_module._RECHECK_UNSET
    agent.queue = MagicMock()
    agent.static_data = {}
    stop = MagicMock()
    # Asked to stop once it was told: no round begins.
    stop.is_set.side_effect = lambda: agent.log_lines.update.called
    monkeypatch.setattr(agent_module, "exit_event", stop)
    monkeypatch.setattr(agent_module, "systemd_watchdog", None)
    monkeypatch.setattr(agent_module, "shutdown_mqtt", MagicMock())
    monkeypatch.setattr(Agent, "_apply_config_driven_refresh", MagicMock())
    with pytest.raises(SystemExit):
        agent.run()
    if enabled:
        agent.log_lines.update.assert_called_once_with(True)
    else:
        agent.log_lines.update.assert_called_once_with(False, paused=True)
    # Stopped with the others, within their one deadline.
    agent.log_lines.stop.assert_called_once_with()
    (timeout,) = agent.log_lines.join.call_args.args
    assert 0 < timeout <= shutdown.JOIN_TIMEOUT + 1e-6


@pytest.mark.parametrize("windows, dry", [(False, False), (True, False), (False, True)])
def test_where_it_runs(tmp_path, monkeypatch, windows, dry):
    """Nowhere on Windows, which has no journal, nor in a dry run."""
    made = []

    class Fake:
        def __init__(self, *args):
            made.append(args)

        def configure(self, config):
            pass

        def start(self):
            made.append("started")

    synchronizer = MagicMock(token="made-up")
    monkeypatch.setattr(agent_module, "LogLines", Fake)
    monkeypatch.setattr(agent_module, "CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(agent_module, "is_windows", lambda: windows)
    monkeypatch.setattr(agent_module, "dry_run", lambda: dry)
    monkeypatch.setattr(agent_module, "Synchronizer", lambda *a, **k: synchronizer)
    monkeypatch.setattr(Agent, "_load_file", lambda self, name: None)
    monkeypatch.setattr(Agent, "token", "made-up", raising=False)
    for name in ("setup_signals", "print_capabilities_banner", "make_remote_shell"):
        monkeypatch.setattr(agent_module, name, MagicMock())
    for name in ("LogUploader", "ImageInventoryUploader", "PackageStateWorker"):
        monkeypatch.setattr(agent_module, name, MagicMock())
    monkeypatch.setattr(agent_module, "WindowsUpdateWorker", MagicMock())
    permissions = MagicMock()
    permissions.get_all.return_value = {}
    monkeypatch.setattr(agent_module, "get_permissions", lambda: permissions)
    agent = Agent()
    if windows or dry:
        assert agent.log_lines is None and made == []
        return
    # Told of each answer as it is read, the first one included.
    assert agent.log_lines.configure in synchronizer.on_config
    (connect, token, path, stopping), started = made
    assert started == "started" and isinstance(agent.log_lines, Fake)
    assert connect == synchronizer.lines_conn
    assert path == str(tmp_path / "log_lines_cursor")
    assert stopping() is False
    synchronizer.token = "made-up-2"
    assert token() == "made-up-2"
