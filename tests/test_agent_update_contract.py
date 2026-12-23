"""Cross-repo agent auto-update contract (design agent-auto-upgrade, step 1).

SHARED FIXTURE: fixtures/agent_update_contract_payload.json, vendored by the
server. The agent is the source of truth: each scenario's status_file (what
the updater writes) goes through the real updater_status() and must produce
scenario["payload"]; each request scenario's config goes through the real
UpdateRequest and must produce the update_request file the updater reads.
"""

import json
import os

import pytest

from fivenines_agent.agent_update import UpdateRequest, updater_status

_FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "agent_update_contract_payload.json"
)

with open(_FIXTURE_PATH) as _f:
    FIXTURE = json.load(_f)

SCENARIOS = [
    "no_updater",
    "idle",
    "in_progress",
    "installed",
    "kept_unconfirmed",
    "rolled_back",
    "refused",
    "refused_migration_hook",
    "refused_below_min_version",
    "rolled_back_below_min_version",
    "failed_download",
    "disabled_locally",
    "updater_not_running",
    "user_install",
    "status_unreadable",
]


def test_fixture_lists_exactly_these_scenarios():
    assert list(FIXTURE["scenarios"]) == SCENARIOS


@pytest.mark.parametrize("name", SCENARIOS)
def test_status_file_produces_the_payload(tmp_path, name):
    scenario = FIXTURE["scenarios"][name]
    path = tmp_path / "status"
    if scenario["status_file"] is not None:
        path.write_text(scenario["status_file"])
    assert updater_status(str(path), now=FIXTURE["now_epoch"]) == scenario["payload"]


@pytest.mark.parametrize(
    "scenario", FIXTURE["request_scenarios"], ids=lambda s: s["description"][:40]
)
def test_config_produces_the_request_file(tmp_path, scenario):
    request = UpdateRequest(scenario["own_version"], str(tmp_path))
    request.apply({"enabled": True, "agent_update": scenario["config_agent_update"]})
    path = tmp_path / "update_request"
    if scenario["update_request"] is None:
        assert not path.exists()
    else:
        assert path.read_text() == scenario["update_request"]


def test_payload_block_keys_are_stable():
    keys = {
        "updater",
        "updater_version",
        "enabled",
        "last_run_age_s",
        "high_water",
        "min_version",
        "on_disk",
        "last",
        "error",
    }
    for name, scenario in FIXTURE["scenarios"].items():
        if scenario["payload"] is not None:
            assert set(scenario["payload"]) == keys, name
