"""Where the remote shell meets the agent: the synchronizer hands each
configuration over as it comes, the tick carries the report, and neither is
stopped by an error there."""

import json
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent.agent import exit_event
from fivenines_agent.synchronizer import Synchronizer
from tests.test_agent_update_wiring import _construct, make_agent
from tests.test_synchronizer_request_options import _sync

ANSWER = {"config": {"enabled": True, "remote_shell": {"relay": "x"}}}


def test_each_configuration_is_handed_over_once_installed():
    sync = _sync()
    seen = []

    def listen(config):
        # Under the lock: two answers read at once are told in the order they
        # are installed, never the older one last.
        seen.append((config, sync.config is config and sync.config_lock.locked()))

    sync.on_config = (listen,)
    with patch.object(sync, "_post", return_value=ANSWER):
        sync.send_metrics({})
    [(config, installed)] = seen
    assert installed and config["remote_shell"] == {"relay": "x"}


def test_an_answer_without_a_configuration_is_not_handed_over():
    sync = _sync()
    sync.on_config = (MagicMock(),)
    for answer in (None, [], {"status": "ok"}):
        with patch.object(sync, "_post", return_value=answer):
            sync.send_metrics({})
    sync.on_config[0].assert_not_called()


def test_a_listener_that_fails_stops_nothing(capsys):
    """send_metrics also runs on the collection loop, which nothing guards."""
    sync = _sync()
    other = MagicMock(return_value=None)
    sync.on_config = (MagicMock(side_effect=ValueError("broken\nline")), other)
    sync.health = MagicMock()
    with patch.object(sync, "_post", return_value=ANSWER):
        sync.send_metrics({})
    other.assert_called_once_with(sync.config)
    assert sync.config["remote_shell"] == {"relay": "x"}
    assert "config listener failed: broken line" in capsys.readouterr().out


def test_what_a_listener_wants_said_is_logged_without_the_lock():
    sync = _sync()
    sync.on_config = (lambda _config: "Remote shell: refused",)
    said = []

    def log(line, level):
        said.append((line, level, sync.config_lock.locked()))

    with patch.object(sync, "_post", return_value=ANSWER):
        with patch("fivenines_agent.synchronizer.log", log):
            sync.send_metrics({})
    assert ("Remote shell: refused", "error", False) in said


def test_no_listener_is_the_default():
    assert Synchronizer.on_config == ()


@patch("fivenines_agent.agent.collect_metrics")
def test_the_tick_carries_the_report(_cm):
    agent = make_agent({"enabled": True})
    agent.remote_shell = MagicMock()
    agent.remote_shell.report.return_value = {"state": "off", "reason": "no_key"}
    data = {}
    agent._collect_metrics(data)
    assert data["remote_shell"] == {"state": "off", "reason": "no_key"}
    assert json.dumps(data["remote_shell"])


@patch("fivenines_agent.agent.collect_metrics")
def test_a_report_that_fails_is_a_null(_cm):
    agent = make_agent({"enabled": True})
    agent.remote_shell = MagicMock()
    agent.remote_shell.report.side_effect = ValueError("broken")
    data = {}
    agent._collect_metrics(data)
    assert data["remote_shell"] is None


@patch("fivenines_agent.agent.collect_metrics")
def test_a_machine_without_a_shell_side_says_nothing(_cm):
    """Windows, and a dry run: the key is absent, which is not a null."""
    agent = make_agent({"enabled": True})
    data = {}
    agent._collect_metrics(data)
    assert "remote_shell" not in data


@pytest.mark.parametrize("there", [True, False])
def test_init_hands_the_configurations_to_the_shell(tmp_path, there):
    shell = MagicMock() if there else None
    with patch("fivenines_agent.agent.make_remote_shell", return_value=shell) as make:
        agent, sync_class = _construct(tmp_path, dry=False)
    make.assert_called_once_with({}, exit_event.is_set)
    assert agent.remote_shell is shell
    synchronizer = sync_class.return_value
    synchronizer.start.assert_called_once_with()
    if there:
        assert synchronizer.on_config[0] is shell.configure


def test_a_dry_run_has_no_shell(tmp_path):
    with patch("fivenines_agent.agent.make_remote_shell") as make:
        agent, _sync_class = _construct(tmp_path, dry=True)
    assert agent.remote_shell is None
    make.assert_not_called()
