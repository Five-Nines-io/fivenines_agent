"""Cross-repo SNMP template reads contract round-trip (agent #361, SNMP.3).

SHARED FIXTURE: fixtures/snmp_reads_contract_payload.json, which the server
copies byte for byte (SNMP.8, design docs/designs/snmp-templates.md section
2.7 in the server repo). The agent repo is the source of truth; the two
copies change only in lockstep.

Every scenario's commands were recorded from net-snmp 5.9.3 against a lab
snmpd (the fixture's `lab` key) and are replayed through the real collector,
which must build each argv itself and produce the scenario's result exactly.
"""

import json
import os
import re

import pytest

from fivenines_agent import snmp
from tests.snmp_reads_replay import replay


FIXTURE = os.path.join(
    os.path.dirname(__file__), "fixtures", "snmp_reads_contract_payload.json"
)
with open(FIXTURE, encoding="ascii") as f:
    CONTRACT = json.load(f)
SCENARIOS = {s["name"]: s for s in CONTRACT["scenarios"]}
TARGET = {k: v for k, v in CONTRACT["target_example"].items() if k != "reads"}
POLL = CONTRACT["poll_commands"]


def _target(reads, **fields):
    return dict(TARGET, reads=reads, **fields)


@pytest.mark.parametrize(
    "name", sorted(n for n, s in SCENARIOS.items() if "result" in s)
)
def test_scenario_round_trip(name):
    scenario = SCENARIOS[name]
    read = scenario["read"]
    devices = replay(
        _target([read]),
        POLL + scenario["commands"],
        poll_seconds=scenario.get("poll_seconds", 0),
    )[0]
    assert len(devices) == 1
    entry = devices[0]
    assert entry["reads"] == {read["id"]: scenario["result"]}
    # A read's outcome, failed or not, never costs the device's poll.
    assert "error" not in entry
    assert entry["system"]["sys_object_id"] == ".1.3.6.1.4.1.8072.3.2.10"


def test_replay_entry_carries_no_reads():
    scenario = SCENARIOS["replay_without_reads"]
    ticks = replay(
        _target([scenario["read"]], interval=scenario["interval"]),
        POLL + scenario["commands"],
        ticks=tuple(scenario["ticks"]),
    )
    entries = [devices[0] for devices in ticks]
    assert entries == scenario["entries"]
    fresh, cached = entries
    assert "reads" in fresh and "cached" not in fresh
    assert cached["cached"] is True and "reads" not in cached
    assert {k: v for k, v in cached.items() if k != "cached"} == {
        k: v for k, v in fresh.items() if k != "reads"
    }


def test_payload_example_round_trip():
    devices = replay(CONTRACT["target_example"], POLL + CONTRACT["payload_commands"])[0]
    assert devices == [CONTRACT["payload_example"]]


def test_contract_covers_the_required_cases():
    """Design 2.7's list, each by the shape that proves it."""
    results = {n: s.get("result") for n, s in SCENARIOS.items()}
    assert None in results["get_with_no_such"]["values"].values()
    assert results["walk_with_rows"]["truncated"] is False
    assert results["walk_with_rows"]["rows"]
    assert "1.1" in results["multi_part_index"]["rows"]
    assert results["walk_no_such_object"] == {"rows": {}, "truncated": False}
    truncated = results["walk_truncated"]
    assert truncated["truncated"] is True
    assert len(truncated["rows"]) == SCENARIOS["walk_truncated"]["read"]["max_rows"]
    assert results["timeout"]["error"]["type"] == "timeout"
    assert results["hex_printable_octet"]["rows"]["1"]["2"] == "40"
    assert results["printable_octet_without_hex"]["rows"]["1"]["2"] == "@"
    # An Opaque Float ships as net-snmp prints it (the lab's live load).
    assert re.fullmatch(r"[0-9]+\.[0-9]{6}", results["opaque_float"]["rows"]["1"]["6"])
    # A Hex-STRING over 16 bytes, which net-snmp breaks, ships whole.
    (descr,) = results["hex_wrapped_octet"]["values"].values()
    assert re.fullmatch(r"[0-9A-F]{2}( [0-9A-F]{2}){16,}", descr)
    assert results["negative_integer_get"]["values"] == {
        "1.3.6.1.2.1.43.11.1.1.9.1.2": "-3"
    }
    assert results["deadline"]["error"]["type"] == "deadline"
    assert results["config_error"]["error"]["type"] == "config_error"
    assert "entries" in SCENARIOS["replay_without_reads"]
    # The five standard MIBs and a Synology table.
    ids = {s["read"]["id"].split(".")[0] for s in SCENARIOS.values()}
    assert {
        "host_resources",
        "ucd_snmp",
        "entity_sensor",
        "ups",
        "printer",
        "synology",
        "detect",
    } <= ids


def test_example_matches_the_design():
    """target_example is section 2.6's config entry; payload_example the
    collector's answer to it, with every read the target lists."""
    target = CONTRACT["target_example"]
    assert target["device_id"] == "0b6a3c52-7f4e-4f7e-9d0a-2f6f1c1e9a11"
    ids = [r["id"] for r in target["reads"]]
    assert ids == [
        "detect.1",
        "host_resources.storage",
        "ucd_snmp.memory",
        "ups.status",
        "entity_sensor.sensors",
        "synology.disks",
    ]
    assert list(CONTRACT["payload_example"]["reads"]) == ids


def test_agent_min_version_is_the_release_that_reads():
    assert CONTRACT["agent_min_version"] == "1.24.4"


def test_fixture_is_ascii_and_bounded_by_the_agents_limits():
    with open(FIXTURE, "rb") as f:
        f.read().decode("ascii")
    for scenario in CONTRACT["scenarios"]:
        read = scenario["read"]
        assert len(read.get("get", ())) <= snmp.MAX_GET_OIDS
        assert len(read.get("columns", ())) <= snmp.MAX_WALK_COLUMNS
