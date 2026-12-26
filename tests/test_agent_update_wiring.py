"""How the agent loop drives auto-update step 1: the request follows the
server's config in both branches, `progress` is written only after a tick
whose payload was queued, and the payload carries the updater's block."""

import sys
from unittest.mock import MagicMock, patch

import pytest

sys.modules.setdefault("libvirt", MagicMock())

import fivenines_agent.agent as agent_module  # noqa: E402  # diff-guard-ok: libvirt is stubbed before the agent import

Agent = agent_module.Agent


def make_agent(config):
    agent = Agent.__new__(Agent)
    agent.config = config
    agent.synchronizer = MagicMock()
    agent.synchronizer.get_config.return_value = config
    agent.log_uploader = None
    agent.image_inventory_uploader = None
    agent.permissions = MagicMock()
    agent.permissions.get_all.return_value = {}
    agent.permissions.get_reasons.return_value = {}
    agent.permissions.refresh_due.return_value = False
    agent._last_recheck_token = agent_module._RECHECK_UNSET
    agent._systemd_force_resend = False
    agent.queue = MagicMock()
    agent.static_data = {"version": "test"}
    agent._telemetry = {}
    agent.update_request = MagicMock()
    agent.health_records = MagicMock()
    return agent


def run_one_tick(agent):
    agent._wait_interval = lambda _t: agent_module.exit_event.set()

    def wait(timeout=None):
        agent_module.exit_event.set()
        return True

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        agent_module.exit_event.clear()
        with patch.object(agent_module.exit_event, "wait", wait):
            with pytest.raises(SystemExit):
                agent.run()
    finally:
        agent_module.systemd_watchdog = original
        agent_module.exit_event.clear()


@patch("fivenines_agent.agent.updater_status", return_value={"updater": "systemd"})
@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_an_enabled_tick_relays_the_request_and_records_progress(*_mocks):
    config = {"enabled": True, "interval": 60, "agent_update": {"version": "9.9.9"}}
    agent = make_agent(config)
    order = []
    agent.queue.put.side_effect = lambda item: order.append("queued")
    agent.health_records.tick_completed.side_effect = lambda interval: order.append(
        ("progress", interval)
    )
    run_one_tick(agent)
    agent.update_request.apply.assert_called_once_with(config)
    assert order[:2] == ["queued", ("progress", 60)]
    # The status file is the one for the directory the agent's state files
    # use (read before .env), not whatever config_dir() says later.
    agent_module.updater_status.assert_called_with(
        directory=agent_module.CONFIG_DIR, install=None
    )
    agent.health_records.tick_idle.assert_not_called()


@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_a_disabled_host_relays_the_request_without_progress(_dr):
    config = {"enabled": False, "agent_update": {"version": "9.9.9"}}
    agent = make_agent(config)
    run_one_tick(agent)
    agent.update_request.apply.assert_called_once_with(config)
    agent.health_records.tick_completed.assert_not_called()
    agent.health_records.tick_idle.assert_called_once_with(60)


@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_no_idle_tick_before_the_first_config(_dr):
    config = {"enabled": None}
    agent = make_agent(config)
    run_one_tick(agent)
    agent.health_records.tick_idle.assert_not_called()


@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_a_disabled_host_without_health_records(_dr):
    agent = make_agent({"enabled": False})
    agent.health_records = None
    run_one_tick(agent)


@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_a_dropped_tick_records_no_progress(_ps, mock_cm, _dr, _sis):
    mock_cm.side_effect = lambda config, data, *a, **kw: data.update(bad=object())
    agent = make_agent({"enabled": True, "interval": 60})
    run_one_tick(agent)
    agent.health_records.tick_completed.assert_not_called()


@patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True)
@patch("fivenines_agent.agent.dry_run", return_value=False)
@patch("fivenines_agent.agent.collect_metrics")
@patch("fivenines_agent.agent.packages_sync")
def test_an_agent_built_without_them_still_ticks(*_mocks):
    agent = make_agent({"enabled": True, "interval": 60})
    del agent.update_request
    del agent.health_records
    run_one_tick(agent)
    payload_calls = [c for c in agent.queue.put.call_args_list if c.args[0] is not None]
    assert len(payload_calls) == 1


@patch("fivenines_agent.agent.collect_metrics")
def test_the_payload_carries_the_updater_block(_cm):
    agent = make_agent({"enabled": True})
    data = {}
    with patch("fivenines_agent.agent.updater_status", return_value=None):
        agent._collect_metrics(data)
    assert "agent_update" in data and data["agent_update"] is None
    with patch(
        "fivenines_agent.agent.updater_status", return_value={"updater": "openrc"}
    ):
        agent._collect_metrics(data)
    assert data["agent_update"] == {"updater": "openrc"}


def _construct(tmp_path, dry):
    (tmp_path / "TOKEN").write_text("token\n")
    perms = MagicMock()
    perms.get_all.return_value = {}
    perms.get_reasons.return_value = {}
    with patch("fivenines_agent.agent.setup_signals"), patch(
        "fivenines_agent.agent.get_permissions", return_value=perms
    ), patch("fivenines_agent.agent.print_capabilities_banner"), patch(
        "fivenines_agent.agent.CONFIG_DIR", str(tmp_path)
    ), patch(
        "fivenines_agent.agent.dry_run", return_value=dry
    ), patch(
        "fivenines_agent.agent.Synchronizer"
    ) as sync_class, patch(
        "fivenines_agent.agent.get_user_context", return_value={}
    ), patch(
        "fivenines_agent.agent.get_machine_id", return_value="machine"
    ), patch(
        "fivenines_agent.agent.PackageStateWorker"
    ), patch(
        "fivenines_agent.agent.LogUploader"
    ), patch(
        "fivenines_agent.agent.ImageInventoryUploader"
    ):
        return Agent(), sync_class


def test_init_hands_the_health_records_to_the_synchronizer(tmp_path):
    agent, sync_class = _construct(tmp_path, dry=False)
    assert agent.health_records.progress_path == str(tmp_path / "progress")
    assert agent.update_request.path == str(tmp_path / "update_request")
    assert sync_class.call_args.kwargs == {
        "health": agent.health_records,
        "link": agent.uptime_checks.link,
    }


def test_init_writes_no_health_record_in_dry_run(tmp_path):
    agent, sync_class = _construct(tmp_path, dry=True)
    assert agent.health_records is None
    sync_class.assert_not_called()


# Generated by gstack /ship coverage audit
# Value: protects=a --dry-run tick never touches update_request (module
# docstring: nothing here is written under --dry-run); fails_when=the
# update_request.apply call moves out of the synchronizer branch, so the
# dry run's _DRY_RUN_CONFIG (enabled, no agent_update key) removes the
# request the running service relayed to the updater; why_new=every wiring
# test runs with a synchronizer, and _construct only checks __init__;
# seam=none; no_claim=what the service itself writes.
def test_a_dry_run_tick_leaves_the_services_request_alone(tmp_path):
    from fivenines_agent.agent_update import UpdateRequest

    request_file = tmp_path / "update_request"
    request_file.write_text("version=9.9.9\nretry=\n")
    agent = make_agent(None)
    agent.synchronizer = None
    agent.health_records = None
    agent.update_request = UpdateRequest("1.0.0", str(tmp_path))
    with patch("fivenines_agent.agent.dry_run", return_value=True), patch(
        "fivenines_agent.agent.dry_run_payload", return_value=None
    ), patch("fivenines_agent.agent.systemd_inventory_sync", return_value=True), patch(
        "fivenines_agent.agent.collect_metrics"
    ), patch(
        "fivenines_agent.agent.packages_sync"
    ):
        run_one_tick(agent)
    assert agent.config is agent_module._DRY_RUN_CONFIG
    assert request_file.read_text() == "version=9.9.9\nretry=\n"


@patch("fivenines_agent.agent.dry_run", return_value=False)
@pytest.mark.parametrize("enabled", [False, None])
def test_each_pass_gives_the_user_updater_a_look(_dr, enabled):
    agent = make_agent({"enabled": enabled})
    agent.update_request.apply.return_value = True
    agent.update_request.asked = False
    agent.user_updater = MagicMock()
    run_one_tick(agent)
    agent.user_updater.poll.assert_called_once_with(
        True, asked=False, leftover=agent.update_request.leftover
    )


def test_init_starts_no_user_updater_outside_a_user_installation(tmp_path):
    agent, _sync = _construct(tmp_path, dry=False)
    assert agent.user_install is None and agent.user_updater is None


def test_init_builds_the_user_updater_of_a_user_installation(tmp_path):
    with patch("fivenines_agent.agent.user_install_dir", return_value="/home/u/inst"):
        agent, _sync = _construct(tmp_path, dry=False)
    assert agent.user_install == "/home/u/inst"
    assert agent.user_updater.install == "/home/u/inst"
    assert agent.user_updater.request_path == agent.update_request.path


def test_init_starts_no_user_updater_in_dry_run(tmp_path):
    with patch("fivenines_agent.agent.user_install_dir", return_value="/home/u/inst"):
        agent, _sync = _construct(tmp_path, dry=True)
    assert agent.user_install == "/home/u/inst"
    assert agent.user_updater is None
