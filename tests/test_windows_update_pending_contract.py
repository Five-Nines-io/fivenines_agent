"""Cross-repo windows_update pending contract round-trip (WIN.3,
fivenines_server#3247).

SHARED FIXTURE: fixtures/windows_update_pending_contract_payload.json, which
the server copies byte for byte (WIN.4). The agent repo is the source of
truth; the two copies change only in lockstep.

Each scenario's inputs (fixtures/windows_update_pending/<scenario>.json) are
replayed through the real reader, which must produce the scenario's payload
exactly; the helper runs a scenario names are replayed through the real
helper, which must write the committed snapshot.
"""

import copy
import json

import pytest

import fivenines_agent.windows_update as wu
from fivenines_agent import windows_update_common as common
from tests import windows_update_pending_build as build

CONTRACT = build.read_json(build.CONTRACT_PATH)
SCENARIOS = CONTRACT["scenarios"]
WIN1 = build.read_json(build.FIXTURES / "windows_update_contract_payload.json")
SPECS = build.scenario_specs()


def _committed_bytes(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def test_the_fixtures_are_canonical_ascii_json():
    """WIN.4 vendors the contract byte for byte and compares its sha256."""
    assert _committed_bytes(build.CONTRACT_PATH) == build.canonical(CONTRACT).encode(
        "ascii"
    )
    for path in sorted(build.INPUTS.glob("*.json")):
        assert _committed_bytes(path) == build.canonical(build.read_json(path)).encode(
            "ascii"
        )


def test_the_contract_names_its_first_release():
    assert CONTRACT["agent_min_version"] == "1.24.12"
    assert CONTRACT["_agent_min_version_note"].startswith("1.24.12 is the first")


def test_every_inputs_file_is_a_scenario_and_the_brief_s_cases_are_there():
    used = {build.ROOT / s["inputs"] for s in SCENARIOS.values()}
    assert used == set(build.INPUTS.glob("*.json"))
    statuses = {
        (s["payload"].get("helper") or {}).get("status") for s in SCENARIOS.values()
    }
    assert statuses == {None, "absent", "ok", "error", "stale", "untrusted"}
    assert any(
        s["payload"].get("pending") and s["payload"]["pending"]["truncated"]["updates"]
        for s in SCENARIOS.values()
    )
    assert any(
        (s["payload"].get("check") or {}).get("outcome") == "error"
        for s in SCENARIOS.values()
    )


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_each_scenario_replays_through_the_reader(name):
    scenario = SCENARIOS[name]
    spec = build.read_json(build.ROOT / scenario["inputs"])
    payload, backend = build.payload(spec, scenario["config"])
    assert payload == scenario["payload"]
    gated = wu.pending_requested(scenario["config"])
    assert backend.calls.count("snapshot") == (1 if gated else 0)


@pytest.mark.parametrize("name", sorted(n for n, s in SPECS.items() if s.get("runs")))
def test_each_snapshot_is_what_the_helper_s_runs_write(name):
    spec = SPECS[name]
    assert "synthetic" not in spec
    assert json.loads(build.build_snapshot(spec)) == spec["snapshot"][1]


@pytest.mark.parametrize("name", sorted(SPECS))
def test_each_snapshot_is_the_helper_s_format(name):
    spec = SPECS[name]
    kind, value = spec["snapshot"]
    assert ("runs" in spec) != ("synthetic" in spec) or kind == "absent"
    if kind == "data":
        common.check_snapshot(value)
    if "synthetic" in spec:
        assert "SYNTHETIC" in spec["about"]


def test_without_the_gate_the_payload_is_win1_s():
    """G3: with no key, a snapshot there to read is never opened and the
    payload is WIN.1's server2025_baseline, hash included."""
    assert SCENARIOS["gate_off"]["config"] == {"windows_update": True}
    assert SCENARIOS["gate_off"]["payload"] == (
        WIN1["scenarios"]["server2025_baseline"]["payload"]
    )
    assert SPECS["server2025_pending"]["snapshot"][0] == "data"


def test_every_win1_scenario_is_unchanged_without_the_gate():
    """The gate byte for byte, on every WIN.1 recording: no snapshot read."""
    from tests.windows_update_replay import ReplayBackend

    for name, scenario in WIN1["scenarios"].items():
        inputs = build.read_json(build.ROOT / scenario["inputs"])["inputs"]
        backend = ReplayBackend(inputs)
        assert wu.collect(backend) == scenario["payload"], name
        assert "snapshot" not in backend.calls


def test_the_pending_unchanged_message():
    example = CONTRACT["messages"]["pending_unchanged"]["example"]
    assert example == build.pending_unchanged(CONTRACT)
    full = SCENARIOS["server2025_pending"]["payload"]
    assert example["pending"] == {"hash": full["pending"]["hash"], "unchanged": True}
    assert example["hash"] == full["hash"]


def test_payload_wide_unchanged_needs_the_pending_section_stored():
    full = copy.deepcopy(SCENARIOS["server2025_pending"]["payload"])
    config = dict(
        SCENARIOS["server2025_pending"]["config"],
        apt_state_hash=full["hash"],
        apt_upgrade_hash=full["pending"]["hash"],
    )
    assert wu.unchanged_message(full, config) == {
        "hash": full["hash"],
        "unchanged": True,
        "manager": "windows_update",
    }
    config["apt_upgrade_hash"] = "0" * 64
    assert wu.unchanged_message(full, config) is full


def test_the_deadline_ages_are_signed():
    rows = SCENARIOS["server2025_deadlines_and_cuts"]["payload"]["pending"]["updates"]
    ages = [row["deadline_age_s"] for row in rows]
    assert ages[0] is None and ages[1] > 0 and ages[2] < 0
    assert rows[3]["cut"] is True and len(rows[3]["kb"]) == common.MAX_KBS


def test_the_contract_names_every_status_and_reason():
    text = CONTRACT["field_contract"]["helper"]
    for word in (
        "'ok'",
        "'absent'",
        "'untrusted'",
        "'stale'",
        "'old'",
        "'ahead'",
        "'error'",
        "'unreadable'",
        "'too_large'",
        "'malformed'",
        "'search_failed'",
        "'timeout'",
    ):
        assert word in text
    for reason in (
        "reparse_point",
        "owner",
        "write_grant",
        "null_dacl",
        "unknown_ace",
        "hard_link",
        "not_a_directory",
        "not_a_file",
        "path",
        "security",
    ):
        assert reason in text
    assert set(wu.HELPER_FIELDS) <= set(
        text.replace(",", " ").replace("{", " ").split()
    )


def test_the_contract_states_the_numbers_the_reader_uses():
    contract = json.dumps(CONTRACT)
    assert f"{common.STALE_AFTER:,}" in contract
    assert f" {common.FUTURE_TOLERANCE} s" in contract
    assert f"{wu.BODY_BUDGET:,}" in contract
    assert f"{common.MAX_UPDATES:,}" in contract and f" {common.MAX_HIDDEN}" in contract
    assert wu.PENDING_KEY in CONTRACT["config_contract"]
    assert wu.PENDING_HASH_KEY in CONTRACT["field_contract"]["pending.hash"]
