"""Cross-repo windows_update contract round-trip (WIN.1, fivenines_server#3247).

SHARED FIXTURE: fixtures/windows_update_contract_payload.json, which the
server copies byte for byte (WIN.2). The agent repo is the source of truth;
the two copies change only in lockstep.

Each scenario's recorded inputs (fixtures/windows_update/<scenario>.json:
every answer the reader's WindowsBackend gave on a Windows Server runner, as
the agent's account) are replayed through the real reader, which must produce
the scenario's payload exactly; the messages the worker posts in the other
cases are produced here too, and the key examples recomputed.
"""

import json
import pathlib
from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.windows_update as wu
from tests.windows_update_replay import ReplayBackend

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
CONTRACT_PATH = FIXTURES / "windows_update_contract_payload.json"
CONTRACT = json.loads(CONTRACT_PATH.read_text(encoding="ascii"))
SCENARIOS = CONTRACT["scenarios"]
KINDS = (
    "baseline",
    "offline",
    "wsus_empty",
    "wsus_dead",
    "reboot_pending",
    "turned_off",
)
WSUS = "3da21691-e39d-4da6-8a4b-b43877bcb1b7"
WINDOWS_UPDATE = "9482f4b4-e343-43b6-b170-9a65bc822c77"
MICROSOFT_UPDATE = "7971f918-a847-4430-9279-4a52d1efe18d"


def load_inputs(name):
    path = pathlib.Path(__file__).parent.parent / SCENARIOS[name]["inputs"]
    return json.loads(path.read_text(encoding="ascii"))


def replay(name):
    backend = ReplayBackend(load_inputs(name)["inputs"])
    return wu.collect(backend), backend


def test_the_fixture_is_canonical_ascii_json():
    """WIN.2 vendors the file byte for byte and compares its sha256: it is
    written in exactly one way. Line endings are compared as committed: a
    Windows checkout (core.autocrlf) turns them into CRLF on disk."""
    raw = _committed_bytes(CONTRACT_PATH)
    assert raw == (json.dumps(CONTRACT, indent=2, ensure_ascii=True) + "\n").encode(
        "ascii"
    )
    for name in SCENARIOS:
        path = pathlib.Path(__file__).parent.parent / SCENARIOS[name]["inputs"]
        data = json.loads(path.read_text(encoding="ascii"))
        assert (
            _committed_bytes(path)
            == (json.dumps(data, indent=2, ensure_ascii=True) + "\n").encode()
        )


def _committed_bytes(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def test_committed_bytes_undo_a_crlf_checkout(tmp_path):
    path = tmp_path / "fixture.json"
    path.write_bytes(b'{\r\n  "a": 1\r\n}\r\n')
    assert _committed_bytes(path) == b'{\n  "a": 1\n}\n'


def test_scenarios_cover_both_server_releases():
    assert sorted(SCENARIOS) == sorted(
        f"{release}_{kind}"
        for release in ("server2022", "server2025")
        for kind in KINDS
    )


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_round_trip(name):
    payload, _ = replay(name)
    assert payload == SCENARIOS[name]["payload"]


CALL_NAMES = {
    "au_results",
    "computer_rename_pending",
    "operational",
    "product_type",
    "qfe",
    "system_info_reboot",
    "wuauserv_start",
}


def _call_name(call):
    if isinstance(call, tuple) and call[0] == "key":
        return f"keys:{call[1]}"
    if isinstance(call, tuple):
        return f"multi_sz:{call[1]}|{call[2]}"
    return call


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_makes_exactly_the_recorded_reads(name):
    _, backend = replay(name)
    recorded = load_inputs(name)
    # On the runner computer_rename_pending read the two computer-name keys
    # through the backend's own key(); the replay answers it whole.
    names = [f"keys:{wu.ACTIVE_COMPUTER_NAME}", f"keys:{wu.COMPUTER_NAME}"]
    calls = recorded["recorded"]["calls"]
    assert set(names) <= set(calls)
    runner = [c for c in calls if c not in names]
    assert sorted({_call_name(c) for c in backend.calls}) == runner
    assert recorded["about"] == SCENARIOS[name]["about"]
    # The account read everything, and its capability probe said so.
    assert recorded["recorded"]["account_probe"] == [True, None]


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_no_scenario_ships_a_path_a_url_or_a_computer_name(name):
    text = json.dumps(SCENARIOS[name]["payload"])
    for leak in ("\\\\", "http", "C:", "runner", "FNPROBE", "fivenines-agent"):
        assert leak not in text
    assert "runner" not in json.dumps(load_inputs(name)["inputs"]).lower()


def test_each_scenario_shows_what_it_was_recorded_for():
    for release in ("server2022", "server2025"):
        base = SCENARIOS[f"{release}_baseline"]["payload"]
        assert base["os"]["product_type"] == 3 and base["os"]["hotpatch"] is None
        assert base["source"]["wu_server_set"] is False
        assert base["installed_kbs"] and base["scans"]["events"]["services"]
        offline = SCENARIOS[f"{release}_offline"]["payload"]
        failing = [
            s
            for s in offline["scans"]["events"]["services"]
            if s["failure_streak_age_s"] is not None
        ]
        assert failing and all(
            s["last_failure"]["hresult"].startswith("0x8024") for s in failing
        )
        wsus = SCENARIOS[f"{release}_wsus_empty"]["payload"]
        assert wsus["source"]["wu_server"] == "localhost:8530"
        assert wsus["source"]["use_wu_server"] == 1
        assert wsus["source"]["defer_quality_updates_days"] == 7
        [served] = [
            s for s in wsus["scans"]["events"]["services"] if s["service_id"] == WSUS
        ]
        assert served["last_success"]["found"] == 0
        dead = SCENARIOS[f"{release}_wsus_dead"]["payload"]
        [served] = [
            s for s in dead["scans"]["events"]["services"] if s["service_id"] == WSUS
        ]
        assert served["failure_streak_age_s"] is not None
        reboot = SCENARIOS[f"{release}_reboot_pending"]["payload"]["reboot"]
        assert reboot["wu_reboot_required"] is True
        assert reboot["cbs_reboot_pending"] is True
        assert reboot["computer_rename_pending"] is True
        assert reboot["pending_file_renames"] == 2
        off = SCENARIOS[f"{release}_turned_off"]["payload"]
        assert off["source"]["wuauserv_start"] == "disabled"
        for kind in KINDS:
            payload = SCENARIOS[f"{release}_{kind}"]["payload"]
            assert payload["manager"] == "windows_update"
            assert payload["truncated"] == {
                "installed_kbs": False,
                "scan_services": False,
                "scan_records": False,
            }


def test_the_recorded_automatic_searches_and_their_events():
    """Windows' date is its automatic search's alone: every scenario was read
    after an administrator's searches days later, and none moved it.
    Server 2022 logged the event 3.8 s after the date, Server 2025 5.2 s
    before it."""
    services = {"server2022": (WINDOWS_UPDATE, 3), "server2025": (MICROSOFT_UPDATE, 0)}
    for name, scenario in SCENARIOS.items():
        service_id, found = services[name.split("_")[0]]
        inputs = load_inputs(name)["inputs"]
        scans = scenario["payload"]["scans"]
        [entry] = [
            s for s in scans["events"]["services"] if s["service_id"] == service_id
        ]
        date_age = scans["automatic"]["last_search_success_age_s"]
        assert date_age > 4 * 86400
        assert entry["automatic_success"]["found"] == found
        assert abs(entry["automatic_success"]["age_s"] - date_age) <= 6
        base = load_inputs(name.split("_")[0] + "_baseline")["inputs"]
        assert inputs["au_results"] == base["au_results"]
        assert any(
            s["last_success"] and s["last_success"]["age_s"] < 3600
            for s in scans["events"]["services"]
        )
    # Hidden until this key: the later search found 1, Windows' own 3.
    [entry] = [
        s
        for s in SCENARIOS["server2022_baseline"]["payload"]["scans"]["events"][
            "services"
        ]
        if s["service_id"] == WINDOWS_UPDATE
    ]
    assert entry["last_success"]["found"] == 1


def test_the_contract_says_what_the_automatic_search_is():
    fields = CONTRACT["field_contract"]
    assert "automatic_success" in fields["scans.events"]
    assert f"within {wu.AUTOMATIC_WITHIN} s" in fields["scans.events"]
    assert "every client's searches" not in fields["scans.automatic"]
    assert "automatic_success" in CONTRACT["recording"]


def test_key_examples():
    for example in CONTRACT["key_examples"]:
        assert wu.wu_server(example["policy"]) == {
            "label": example["wu_server"],
            "key": example["key"],
        }


def test_messages_are_what_the_worker_posts(monkeypatch):
    messages = CONTRACT["messages"]
    original_read = wu.read
    worker = wu.WindowsUpdateWorker(MagicMock())
    config = {"windows_update": True}
    worker.update(config, False)
    monkeypatch.setattr(wu, "available", lambda: False)
    assert worker.message(config, False) == messages["unavailable"]["example"]
    monkeypatch.setattr(wu, "available", lambda: True)
    stored = SCENARIOS["server2022_baseline"]["payload"]
    monkeypatch.setattr(wu, "read", lambda pending=False: dict(stored))
    unchanged = worker.message({**config, "apt_state_hash": stored["hash"]}, False)
    assert unchanged == {**messages["unchanged"]["example"], "hash": stored["hash"]}
    assert worker.message(config, False) == stored
    error = messages["error"]["example"]
    monkeypatch.setattr(wu, "read", lambda pending=False: dict(error))
    assert worker.message(config, False) == error
    # read() answers it when the pass outlives its bound.
    with patch.object(wu, "call_bounded", side_effect=wu.WorkerTimeout(None, 60)):
        assert original_read(ReplayBackend({})) == error


def test_the_hash_ignores_ages_across_a_recorded_scenario():
    inputs = load_inputs("server2022_reboot_pending")["inputs"]
    first = wu.collect(ReplayBackend(inputs))
    inputs["now"] += 3600
    later = wu.collect(ReplayBackend(inputs))
    assert (
        later["reboot"]["cbs_reboot_pending_age_s"]
        == first["reboot"]["cbs_reboot_pending_age_s"] + 3600
    )
    assert later["hash"] == first["hash"]
