"""Cross-repo apk_state contract round-trip (server #3248).

SHARED FIXTURE: fixtures/apk_state_contract_payload.json, which the server
copies byte for byte. The agent repo is the source of truth; the two copies
change only in lockstep.

Each scenario's recorded inputs (fixtures/apk_state/<scenario>/: apk's own
outputs by exact argv, the host files with their times, the mirrors' answers)
are replayed through the real reader, which must produce the scenario's
payload exactly; so are the failures laid over one of them.
"""

import json
import os
import sys

import pytest

from fivenines_agent import apk_state, apt_state
from tests.apk_state_replay import (
    BASE,
    CONTRACT_PATH,
    FAILURES,
    FIXTURE_DIR,
    collect,
    difference,
    failed,
    load_contract,
    load_inputs,
)

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="apk_state reads Alpine hosts"
)

CONTRACT = load_contract()
SCENARIOS = CONTRACT["scenarios"]


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_round_trip(name, tmp_path):
    assert collect(name, tmp_path) == SCENARIOS[name]["payload"]
    assert load_inputs(name)["about"] == SCENARIOS[name]["about"]


def test_every_recording_and_every_failure_is_in_the_contract():
    assert sorted(SCENARIOS) == sorted(os.listdir(FIXTURE_DIR))
    assert {n: f["what"] for n, f in CONTRACT["failures"].items()} == {
        name: what for name, (what, _change) in FAILURES.items()
    }


@pytest.mark.parametrize("name", sorted(FAILURES))
def test_failure_round_trip(name, tmp_path):
    message = failed(name, tmp_path)
    written = CONTRACT["failures"][name]
    assert message["manager"] == "apk"
    if "message" in written:
        assert message == written["message"]
    else:
        base = SCENARIOS[BASE]["payload"]
        assert difference(message, base) == written["differs"]
        assert message["hash"] != base["hash"]


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_the_commands_run_are_those_recorded(name, tmp_path):
    seen = []
    collect(name, tmp_path, seen)
    assert sorted(seen) == sorted(load_inputs(name)["commands"])
    for command in seen:
        assert not any(
            word in command
            for word in ("sudo", "--no-network", "--no-cache", "--force", "update")
        )


@pytest.mark.parametrize("name", ["apk2_no_index", "apk3_no_index"])
def test_without_an_index_no_list_is_asked(name, tmp_path):
    """apk 3 would download it, apk 2.14 would answer an empty list."""
    seen = []
    payload = collect(name, tmp_path, seen)
    assert seen == ["apk --version"]
    assert payload["upgrade"] is None and payload["policy"] is None
    assert [r["has_index"] for r in payload["repositories"]] == [False, False]


def test_section_hashes_cover_their_section():
    for scenario in SCENARIOS.values():
        for section in ("upgrade", "policy"):
            value = scenario["payload"][section]
            if value is not None:
                rest = {k: v for k, v in value.items() if k != "hash"}
                assert value["hash"] == apt_state.section_hash(rest)


def test_no_address_and_no_path_is_sent():
    with open(CONTRACT_PATH, encoding="utf-8") as f:
        document = json.load(f)
    text = json.dumps([document["scenarios"], document["failures"]])
    for word in ("https://", "/alpine/", "/var/", "APKINDEX"):
        assert word not in json.dumps([s["payload"] for s in SCENARIOS.values()])
    assert "dl-cdn.alpinelinux.org" in text
    assert document["messages"]["unavailable"] == {
        "status": "unavailable",
        **apk_state.naming(),
    }
