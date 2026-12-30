"""Tests for the disabled-host branch of agent.run().

The queued get_config poll must only fire once a config fetch has succeeded
(enabled is False, not still None): while enabled is None the token may
still be an enrollment token, and a queued request drains on the
synchronizer thread OUTSIDE the single-flight fetch guard -- during an API
outage at install time it could race the direct fetch and enroll the host
twice.
"""

import sys
from unittest.mock import MagicMock, call, patch

import pytest

# Mock libvirt before any fivenines_agent imports that transitively need it
sys.modules.setdefault("libvirt", MagicMock())

import fivenines_agent.agent as agent_module  # noqa: E402
from fivenines_agent.agent import Agent  # noqa: E402
from fivenines_agent.mqtt import (  # noqa: E402  # diff-guard-ok: libvirt is stubbed before the agent import
    mqtt_metrics,
)


def make_agent(config):
    """Create an Agent-like object without __init__ side effects."""
    agent = Agent.__new__(Agent)
    agent.config = config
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
    return agent


def run_one_tick(agent, config):
    """Drive agent.run() through exactly one loop iteration then shut down:
    the stop comes while it waits for the next pass."""
    agent.synchronizer.get_config.return_value = config
    exit_event = MagicMock()
    exit_event.is_set.side_effect = lambda: exit_event.wait.called

    original = agent_module.systemd_watchdog
    try:
        agent_module.systemd_watchdog = None
        with patch.object(agent_module, "exit_event", exit_event), pytest.raises(
            SystemExit
        ):
            agent.run()
    finally:
        agent_module.systemd_watchdog = original


def queued_get_config_calls(queue):
    """The queue.put calls that carry a get_config payload (excludes the
    shutdown sentinel None enqueued by _cleanup)."""
    return [
        c
        for c in queue.put.call_args_list
        if isinstance(c.args[0], dict) and c.args[0].get("get_config")
    ]


@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_disabled_host_polls_config_through_queue(mock_dr):
    """enabled False (a fetched config): the 25s queue poll fires; by then
    the token is a per-host token, so the queued request is safe."""
    config = {"enabled": False}
    agent = make_agent(config)
    run_one_tick(agent, config)
    assert len(queued_get_config_calls(agent.queue)) == 1


@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_no_queued_poll_before_first_successful_fetch(mock_dr):
    """enabled None (startup fetch failed): no get_config payload may reach
    the queue -- get_config() on the next pass is the only retry path."""
    config = {
        "enabled": None,
        "request_options": {"timeout": 5, "retry": 3, "retry_interval": 5},
    }
    agent = make_agent(config)
    run_one_tick(agent, config)
    assert queued_get_config_calls(agent.queue) == []


@patch("fivenines_agent.agent.log")
@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_a_disabled_host_forgets_its_network_devices(mock_dr, log):
    """Value: protects=a host switched off drops the state of its device
    polls, so an answer still on its way is not read as fresh once it is back;
    a failure to do so changes nothing else of the pass; fails_when=the
    disabled pass leaves the polls as they are, or ends the loop; why_new=no
    pass of a disabled host reached the SNMP collector; seam=snmp's
    forget_targets, whose effect tests/test_snmp.py holds; no_claim=a poll
    already sent to a device."""
    config = {"enabled": False, "snmp_targets": [{"device_id": "dev-a"}]}
    agent = make_agent(config)
    with patch(
        "fivenines_agent.snmp.forget_targets", side_effect=RuntimeError("boom")
    ) as forget:
        run_one_tick(agent, config)
    forget.assert_called_once_with()
    assert log.call_args_list.count(call("SNMP state reset failed: boom", "error")) == 1
    assert len(queued_get_config_calls(agent.queue)) == 1


@patch("fivenines_agent.agent.dry_run", return_value=False)
def test_a_disabled_host_closes_its_broker_connections(mock_dr):
    """Value: protects=a host switched off reads no topic any more, and reads
    them again once it is back; fails_when=the connections opened by an
    earlier round outlive the disabled pass, or the next round opens none;
    why_new=no pass of a disabled host reached the MQTT collector; seam=paho's
    client; no_claim=what the server says of the topics meanwhile."""
    broker = {
        "broker_id": "b-1",
        "host": "broker.example",
        "monitors": [{"id": "m-1", "topic_filter": "site/+/state"}],
    }
    with patch("fivenines_agent.mqtt.mqtt_client.Client") as client:
        mqtt_metrics([broker])
        opened = client.return_value
        opened.loop_start.assert_called_once_with()
        opened.loop_stop.assert_not_called()

        config = {"enabled": False, "mqtt": [broker]}
        agent = make_agent(config)
        # Not the exit's own shutdown: it closes them too.
        with patch.object(agent, "_cleanup", side_effect=SystemExit):
            run_one_tick(agent, config)
        opened.disconnect.assert_called_once_with()
        opened.loop_stop.assert_called_once_with()

        assert list(mqtt_metrics([broker])["brokers"]) == ["b-1"]
        assert client.call_count == 2
        mqtt_metrics(None)
