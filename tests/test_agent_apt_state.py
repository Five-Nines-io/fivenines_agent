"""Agent wiring of the package state worker (agent #347, DNF.3): built and
started only with a synchronizer, handed the tick's config, read once in
--dry-run, and stopped at shutdown."""

import sys
from unittest.mock import MagicMock, patch

import pytest

# Mock libvirt before any fivenines_agent imports that transitively need it.
sys.modules.setdefault("libvirt", MagicMock())

import fivenines_agent.agent as agent_module  # noqa: E402
from fivenines_agent.agent import _DRY_RUN_CONFIG, Agent  # noqa: E402
from fivenines_agent.apt_state import AptStateWorker  # noqa: E402
from fivenines_agent.synchronizer import Synchronizer  # noqa: E402


def _bare_agent(config, journald=True):
    agent = Agent.__new__(Agent)
    agent.config = config
    agent.permissions = MagicMock()
    agent.permissions.get.side_effect = lambda key: (
        journald if key == "journald" else None
    )
    agent._telemetry = {}
    return agent


def test_dry_run_config_requests_the_apt_state():
    assert _DRY_RUN_CONFIG.get("apt") is True
    assert _DRY_RUN_CONFIG.get("dnf") is True
    assert _DRY_RUN_CONFIG.get("windows_update") is True
    assert _DRY_RUN_CONFIG.get("windows_update_pending") is True
    assert _DRY_RUN_CONFIG.get("windows_update_events") is True


def test_dry_run_on_windows_reads_windows_update(monkeypatch):
    """On Windows the dry run prints the Windows Update read under the same
    key, never an apt or dnf read."""
    monkeypatch.setattr(agent_module, "is_windows", lambda: True)
    monkeypatch.setattr(
        agent_module, "dry_run_payload", MagicMock(side_effect=AssertionError)
    )
    monkeypatch.setattr(
        agent_module,
        "windows_update_dry_run",
        lambda config: {"status": "ok", "manager": "windows_update", "config": config},
    )
    config = {"windows_update": True, "apt": True}
    agent = _bare_agent(config)
    data = {}
    agent._handle_apt_state(data)
    assert data == {
        "apt_state": {"status": "ok", "manager": "windows_update", "config": config}
    }
    assert "apt_state" in agent._telemetry
    # Without the key, nothing (apt's key alone does not read apt on Windows).
    agent = _bare_agent({"apt": True})
    data = {}
    agent._handle_apt_state(data)
    assert data == {}


def test_tick_hands_the_config_to_the_worker():
    agent = _bare_agent({"apt": True, "apt_state_hash": "h"}, journald=False)
    agent.apt_state_worker = MagicMock()
    data = {}
    agent._handle_apt_state(data)
    agent.apt_state_worker.update.assert_called_once_with(
        {"apt": True, "apt_state_hash": "h"}, False
    )
    assert data == {}


def test_dry_run_reads_once_into_the_tick_data(monkeypatch):
    monkeypatch.setattr(agent_module, "is_windows", lambda: False)
    seen = []

    def payload(journal_readable, config):
        seen.append((journal_readable, config))
        return {"status": "ok", "hash": "h"}

    monkeypatch.setattr(agent_module, "dry_run_payload", payload)
    agent = _bare_agent({"apt": True})
    data = {}
    agent._handle_apt_state(data)
    assert data == {"apt_state": {"status": "ok", "hash": "h"}}
    assert seen == [(True, {"apt": True})]
    assert "apt_state" in agent._telemetry
    # The dnf key alone asks for the read too (DNF.3).
    agent = _bare_agent({"dnf": True})
    agent._handle_apt_state(data)
    assert seen[-1] == (True, {"dnf": True})


def test_nothing_without_the_apt_key(monkeypatch):
    monkeypatch.setattr(agent_module, "is_windows", lambda: False)
    monkeypatch.setattr(
        agent_module, "dry_run_payload", MagicMock(side_effect=AssertionError)
    )
    agent = _bare_agent({})
    data = {}
    agent._handle_apt_state(data)
    assert data == {}


def _construct_agent(tmp_path, synchronizer, windows=False):
    (tmp_path / "TOKEN").write_text("token\n")
    perms = MagicMock()
    perms.get_all.return_value = {}
    perms.get_reasons.return_value = {}
    with patch("fivenines_agent.agent.setup_signals"), patch(
        "fivenines_agent.agent.get_permissions", return_value=perms
    ), patch("fivenines_agent.agent.print_capabilities_banner"), patch(
        "fivenines_agent.agent.CONFIG_DIR", str(tmp_path)
    ), patch(
        "fivenines_agent.agent.dry_run", return_value=synchronizer is None
    ), patch(
        "fivenines_agent.agent.Synchronizer", return_value=synchronizer
    ), patch(
        "fivenines_agent.agent.get_user_context", return_value={}
    ), patch(
        "fivenines_agent.agent.get_machine_id", return_value="machine"
    ), patch(
        "fivenines_agent.agent.is_windows", return_value=windows
    ), patch(
        "fivenines_agent.agent.WindowsUpdateWorker"
    ) as windows_class, patch(
        "fivenines_agent.agent.PackageStateWorker"
    ) as worker_class:
        agent = Agent()
        if windows:
            worker_class.assert_not_called()
            return agent, windows_class
        windows_class.assert_not_called()
        return agent, worker_class


def _stop_uploaders(agent):
    for uploader, queue in (
        (agent.image_inventory_uploader, agent.image_inventory_queue),
        (agent.log_uploader, agent.log_queue),
    ):
        if uploader is not None:
            uploader.stop()
            queue.put(None)
            uploader.join(timeout=2)


def test_init_starts_the_worker_with_the_synchronizer(tmp_path):
    sync = MagicMock()
    agent, worker_class = _construct_agent(tmp_path, sync)
    try:
        worker_class.assert_called_once_with(sync.send_apt_state)
        assert agent.apt_state_worker is worker_class.return_value
        agent.apt_state_worker.start.assert_called_once_with()
    finally:
        _stop_uploaders(agent)


def test_init_starts_the_windows_update_worker_on_windows(tmp_path):
    """One package-state worker per host: on Windows the slot holds the
    Windows Update reader (WIN.1), never the apt/dnf one."""
    sync = MagicMock()
    agent, worker_class = _construct_agent(tmp_path, sync, windows=True)
    try:
        worker_class.assert_called_once_with(sync.send_apt_state)
        assert agent.apt_state_worker is worker_class.return_value
        agent.apt_state_worker.start.assert_called_once_with()
    finally:
        _stop_uploaders(agent)


def test_init_has_no_worker_in_dry_run(tmp_path):
    agent, worker_class = _construct_agent(tmp_path, None)
    assert agent.apt_state_worker is None
    worker_class.assert_not_called()


def test_cleanup_stops_the_worker_with_a_bounded_join():
    agent = Agent.__new__(Agent)
    agent.queue = MagicMock()
    agent.synchronizer = None
    agent.log_uploader = None
    agent.image_inventory_uploader = None
    worker = MagicMock()
    agent.apt_state_worker = worker
    with patch("fivenines_agent.agent.shutdown_mqtt"), pytest.raises(SystemExit):
        agent._cleanup(0)
    worker.stop.assert_called_once_with()
    (timeout,) = worker.join.call_args.args
    # (1e-6: (now + timeout) - now is rounded.)
    assert 0 < timeout <= agent_module.shutdown.JOIN_TIMEOUT + 1e-6


def test_cleanup_without_a_worker():
    agent = Agent.__new__(Agent)
    agent.queue = MagicMock()
    agent.synchronizer = None
    agent.log_uploader = None
    agent.image_inventory_uploader = None
    with patch("fivenines_agent.agent.shutdown_mqtt"), pytest.raises(SystemExit):
        agent._cleanup(0)


@patch.object(Synchronizer, "_post")
def test_send_apt_state_posts_to_its_endpoint(mock_post):
    sync = Synchronizer("token", MagicMock())
    mock_post.return_value = {"ok": True}
    message = {"hash": "h", "unchanged": True}
    assert sync.send_apt_state(message) == {"ok": True}
    mock_post.assert_called_once_with("/apt_state", message)


def test_worker_class_is_the_real_one():
    # The agent's import loaded the module: no import of our own after the
    # libvirt mock.
    package_state = sys.modules["fivenines_agent.package_state"]
    assert agent_module.PackageStateWorker is package_state.PackageStateWorker
    assert issubclass(package_state.PackageStateWorker, AptStateWorker)


def test_a_host_switched_off_turns_the_worker_off():
    """The worker schedules itself: the disabled branch must tell it, or it
    keeps reading and posting /apt_state for a host the server turned off."""
    agent = Agent.__new__(Agent)
    agent.config = {}
    agent.synchronizer = MagicMock()
    agent.log_uploader = None
    agent.image_inventory_uploader = None
    agent.permissions = MagicMock()
    agent.permissions.get_all.return_value = {}
    agent.permissions.refresh_due.return_value = False
    agent._last_recheck_token = agent_module._RECHECK_UNSET
    agent.queue = MagicMock()
    agent.static_data = {"version": "test"}
    agent._telemetry = {}
    agent.apt_state_worker = MagicMock()

    agent.synchronizer.get_config.return_value = {"enabled": False, "apt": True}
    # Stopped while it waits for the next pass.
    exit_event = MagicMock()
    exit_event.is_set.side_effect = lambda: exit_event.wait.called
    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        with patch("fivenines_agent.agent.shutdown_mqtt"), patch.object(
            agent_module, "exit_event", exit_event
        ), pytest.raises(SystemExit):
            agent.run()
    finally:
        agent_module.systemd_watchdog = original
    agent.apt_state_worker.update.assert_called_once_with({}, False)


def test_a_host_without_apt_get_posts_unavailable(monkeypatch):
    """The Windows path (and any host without apt): no read, one
    {status: unavailable} a day."""
    from fivenines_agent import apt_state

    monkeypatch.setattr(apt_state.shutil, "which", lambda name, path=None: None)
    sent = []
    worker = AptStateWorker(lambda message: sent.append(message) or {})
    worker.update({"apt": True}, False)
    assert worker.cycle({"apt": True}, False) is True
    assert worker.cycle({"apt": True}, False) is True
    assert sent == [{"status": "unavailable"}]
