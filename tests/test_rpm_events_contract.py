"""Cross-repo rpm step 3 contract round-trip (DNF.7, fivenines_server#3246).

SHARED FIXTURE: fixtures/rpm_events_contract_payload.json, which the server
copies byte for byte (DNF.8). The agent repo is the source of truth; the two
copies change only in lockstep.

Each scenario's recorded inputs (fixtures/dnf_state/<scenario>/) are replayed
through the real dnf reader with `dnf_events` on, which must produce the
scenario's payload exactly; the step 3 replays the contract does not carry
are checked against the expected payload beside their inputs. The gate (G2)
is checked on the same recordings: without the key, not one step 3 command
runs, the rpm log is not read and neither key is sent; with it, step 3 adds
exactly its own reads, whatever `dnf_pending` says.
"""

import hashlib
import json
import os
import sys

import pytest

from fivenines_agent import dnf_events, dnf_state
from tests.dnf_state_replay import FIXTURE_DIR, collect, load_inputs

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="dnf_state reads Red Hat-family hosts"
)

CONTRACT_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "rpm_events_contract_payload.json"
)
with open(CONTRACT_PATH) as f:
    CONTRACT = json.load(f)
SCENARIOS = CONTRACT["scenarios"]

SYSTEMS = (
    "al2023",
    "alma9",
    "fedora",
    "oracle9",
    "rocky8",
    "rocky9",
    "stream10",
    "stream9",
    "ubi9",
)
RECORDED = tuple(s + "_events" for s in SYSTEMS) + (
    "fedora_events_pending",
    "fedora_events_running",
    "rocky9_events_pending",
    "rocky9_events_rotated",
    "rocky9_events_running",
)
DERIVED = ("fedora_events_empty", "fedora_events_null", "rocky9_events_truncated")
# One per dnf generation (4.7, 4.14 on EL9 and AL2023, 4.20, dnf5), plus the
# edges.
CONTRACT_SET = (
    "al2023_events",
    "fedora_events",
    "fedora_events_running",
    "rocky8_events",
    "rocky9_events",
    "rocky9_events_rotated",
    "rocky9_events_running",
    "stream10_events",
) + DERIVED
OUTSIDE = tuple(n for n in RECORDED if n not in SCENARIOS)
HISTORY_INFO = "dnf5 -C -q --setopt=skip_if_unavailable=True history info"
# The reads a derived scenario's change leaves unrun.
NOT_RUN = {"fedora_events_empty": HISTORY_INFO, "fedora_events_null": HISTORY_INFO}


def is_step3(argv):
    """A step 3 command: dnf5's history (dnf 4's step 3 runs none)."""
    return " history " in f" {argv} "


def is_step2(argv):
    words = argv.split()
    return any(
        w in words for w in ("check-update", "check-upgrade", "updateinfo", "advisory")
    ) or ("list" in words and ("--extras" in words or "--obsoletes" in words))


def expected(name):
    if name in SCENARIOS:
        return SCENARIOS[name]["payload"]
    with open(os.path.join(FIXTURE_DIR, name, "expected.json")) as f:
        return json.load(f)


def summary(events):
    return [(e["action"], e["name"], e["arch"], e["from"], e["to"]) for e in events]


def by_name(events, name):
    return [e for e in events if e["name"] == name]


def test_scenarios_cover_the_probed_systems():
    assert sorted(SCENARIOS) == sorted(CONTRACT_SET)
    on_disk = {
        n for n in os.listdir(FIXTURE_DIR) if "_events" in n and not n.startswith(".")
    }
    assert on_disk == set(RECORDED) | set(DERIVED)
    for name in OUTSIDE:
        assert os.path.exists(os.path.join(FIXTURE_DIR, name, "expected.json"))
    assert CONTRACT["agent_min_version"] == "1.24.11"


@pytest.mark.parametrize("name", sorted(RECORDED + DERIVED))
def test_scenario_round_trip(name, tmp_path):
    assert collect(name, tmp_path) == expected(name)


@pytest.mark.parametrize("name", sorted(RECORDED + DERIVED))
def test_scenario_runs_exactly_the_recorded_commands(name, tmp_path):
    seen = []
    collect(name, tmp_path, seen)
    recorded = {
        k
        for k in load_inputs(name)["commands"]
        if not (name in NOT_RUN and k.startswith(NOT_RUN[name]))
    }
    assert len(seen) == len(set(seen))
    assert set(seen) == recorded
    if name in SCENARIOS:
        assert load_inputs(name)["about"] == SCENARIOS[name]["about"]


def _read(name, tmp_path, pending, events):
    seen, opened = [], []
    root = tmp_path / f"{pending}-{events}"
    root.mkdir()
    payload = collect(name, root, seen, opened, pending=pending, events=events)
    return payload, seen, opened


@pytest.mark.parametrize("name", ["fedora_events_pending", "rocky9_events_pending"])
def test_the_gate_in_all_four_combinations(name, tmp_path):
    """G2: `dnf_events` and `dnf_pending` are independent. Without
    `dnf_events` the read runs no history command, asks for no rpm log and
    sends neither key; with it, exactly those reads are added."""
    full = expected(name)
    recorded = set(load_inputs(name)["commands"])
    dnf5 = name.startswith("fedora")
    reads = {}
    for pending in (False, True):
        for events in (False, True):
            payload, seen, opened = _read(name, tmp_path, pending, events)
            reads[pending, events] = (payload, seen, opened)
            assert len(seen) == len(set(seen))
            want = {
                k
                for k in recorded
                if (pending or not is_step2(k)) and (events or not is_step3(k))
            }
            assert set(seen) == want
            assert ("package_events" in payload) is events
            assert ("package_events" in payload["truncated"]) is events
            assert ("upgrade" in payload) is pending
            assert (dnf_events.RPM_LOG in opened) is (events and not dnf5)
    for pending in (False, True):
        without, seen_without, opened_without = reads[pending, False]
        with_, seen_with, opened_with = reads[pending, True]
        # Step 3 adds its own reads and nothing else.
        added = set(seen_with) - set(seen_without)
        assert added == ({k for k in recorded if is_step3(k)} if dnf5 else set())
        assert set(seen_without) <= set(seen_with)
        assert set(opened_with) - set(opened_without) == (
            set() if dnf5 else {dnf_events.RPM_LOG}
        )
        assert sorted(opened_without) == sorted(
            p for p in opened_with if p != dnf_events.RPM_LOG
        )
        # The payload without the key is the same read minus step 3's keys
        # (and the hash, which covers them).
        strip = {k: v for k, v in with_.items() if k not in ("package_events", "hash")}
        strip["truncated"] = {
            k: v for k, v in with_["truncated"].items() if k != "package_events"
        }
        assert {k: v for k, v in without.items() if k != "hash"} == strip
        assert with_["package_events"] == full["package_events"]
    assert reads[True, True][0] == full
    # Step 1 alone and steps 1 and 2 are the earlier readers' payloads: the
    # step 2 sections and hashes do not move with step 3.
    assert reads[True, False][0]["upgrade"] == full["upgrade"]
    assert reads[True, False][0]["policy"] == full["policy"]


@pytest.mark.parametrize("name", RECORDED)
def test_without_the_key_no_step_3_read_runs(name, tmp_path):
    payload, seen, opened = _read(name, tmp_path, load_inputs(name)["pending"], False)
    assert not any(is_step3(k) for k in seen)
    assert dnf_events.RPM_LOG not in opened
    assert "package_events" not in payload
    assert "package_events" not in payload["truncated"]
    assert list(payload["truncated"]) == [
        "repositories",
        "repo_errors",
        "excluded",
        "reboot_pkgs",
    ]


def test_no_cursor_file_without_a_cursor_path(tmp_path):
    collect("rocky9_events", tmp_path)
    collect("fedora_events", tmp_path / "f")
    for _dirpath, _dirnames, filenames in os.walk(tmp_path):
        assert dnf_events.CURSOR_FILE not in filenames
        assert dnf_events.CURSOR_FILE + ".tmp" not in filenames


def test_the_key_examples():
    for example in CONTRACT["key_examples"]:
        digest = hashlib.sha256(example["key_string"].encode("utf-8")).hexdigest()
        assert example["key"] == digest
    keys = {
        e["key"]
        for s in SCENARIOS.values()
        for e in s["payload"].get("package_events") or []
    }
    assert all(e["key"] in keys for e in CONTRACT["key_examples"])


def test_the_ack():
    ack = CONTRACT["ack"]
    assert json.loads(ack["bytes"]) == {"status": "ok", "package_events": "stored"}
    assert dnf_events.acknowledged(json.loads(ack["bytes"]))
    for example in ack["examples"]:
        assert dnf_events.acknowledged(example["answer"]) is example["moves"]


def test_every_scenario_the_brief_names():
    assert sorted(CONTRACT["scenario_map"]) == sorted(
        [
            "dnf4 upgrade pair",
            "obsolete",
            "erase",
            "reinstall",
            "+0100 line",
            "dnf5 Replaced",
            "dnf5 running",
            "dnf5 failed",
            "rotation",
            "truncated batch",
            "null read",
            "empty list",
            "ack bytes",
        ]
    )
    for case, (where, _what) in CONTRACT["scenario_map"].items():
        assert where == "ack" or where in SCENARIOS, case
    rocky9 = SCENARIOS["rocky9_events"]["payload"]["package_events"]
    assert summary(by_name(rocky9, "p9-epoch")) == [
        ("install", "p9-epoch", "noarch", None, "3:1.0-1"),
        ("upgrade", "p9-epoch", "noarch", "3:1.0-1", "3:2.0-1"),
    ]
    assert summary(by_name(rocky9, "p9-up")) == [
        ("install", "p9-up", "noarch", None, "1.0-1"),
        ("upgrade", "p9-up", "noarch", "1.0-1", "3.0-1"),
        ("downgrade", "p9-up", "noarch", "3.0-1", "2.0-1"),
        ("reinstall", "p9-up", "noarch", "2.0-1", "2.0-1"),
    ]
    assert summary(by_name(rocky9, "p9-rm"))[-1] == (
        "remove",
        "p9-rm",
        "noarch",
        "1.0-1",
        None,
    )
    # The obsolete: p9-old was installed by rpm -i (never seen), then
    # obsoleted by dnf (seen).
    assert summary(by_name(rocky9, "p9-new") + by_name(rocky9, "p9-old")) == [
        ("install", "p9-new", "noarch", None, "1.0-1"),
        ("remove", "p9-old", "noarch", "1.0-1", None),
    ]
    tz = by_name(rocky9, "p9-tz")[0]
    assert tz["time"] == "2026-12-21T19:44:06Z"
    # F2: p9-fail's %pre failed, p9-post's %post failed after the install.
    assert by_name(rocky9, "p9-fail") == []
    assert len(by_name(rocky9, "p9-ok")) == len(by_name(rocky9, "p9-post")) == 1
    fedora = SCENARIOS["fedora_events"]["payload"]["package_events"]
    assert summary(by_name(fedora, "p9-up")) == summary(by_name(rocky9, "p9-up"))
    assert summary(by_name(fedora, "p9-new") + by_name(fedora, "p9-old")) == [
        ("install", "p9-new", "noarch", None, "1.0-1"),
        ("remove", "p9-old", "noarch", "1.0-1", None),
    ]
    # F3: id 12 (Error, rpmdb changed): p9-ok proven, p9-fail not; id 13
    # (Error, %post): p9-post proven.
    assert by_name(fedora, "p9-fail") == []
    assert len(by_name(fedora, "p9-ok")) == len(by_name(fedora, "p9-post")) == 1
    for name in ("fedora_events_running", "rocky9_events_running"):
        slow = by_name(SCENARIOS[name]["payload"]["package_events"], "p9-slow")
        # The running upgrade holds: only the earlier install is sent.
        assert summary(slow) == [("install", "p9-slow", "noarch", None, "1.0-1")]
    rotated = SCENARIOS["rocky9_events_rotated"]["payload"]["package_events"]
    assert [e["name"] for e in rotated[-6:]] == [f"p9-rot{i}" for i in range(1, 7)]
    assert summary(by_name(rotated, "p9-slow"))[-1] == (
        "upgrade",
        "p9-slow",
        "noarch",
        "1.0-1",
        "2.0-1",
    )
    truncated = SCENARIOS["rocky9_events_truncated"]["payload"]
    assert truncated["package_events"] == rocky9[:10]
    assert truncated["truncated"]["package_events"] is True
    null = SCENARIOS["fedora_events_null"]["payload"]
    assert null["package_events"] is None and null["status"] == "ok"
    assert null["truncated"]["package_events"] is False
    base = SCENARIOS["fedora_events"]["payload"]
    assert {k: v for k, v in null.items() if k not in ("package_events", "hash")} == {
        k: v for k, v in base.items() if k not in ("package_events", "hash")
    }
    assert SCENARIOS["fedora_events_empty"]["payload"]["package_events"] == []


def test_nothing_but_the_event_fields_leaves_the_host():
    """Privacy (G2): the scriptlets' CANARY output is in the recorded logs,
    the command lines and user ids in dnf5's history; none of it, nor any
    field but the event's, is in a payload."""
    canary = False
    for name in RECORDED:
        for dirpath, _dirnames, filenames in os.walk(os.path.join(FIXTURE_DIR, name)):
            for filename in filenames:
                with open(os.path.join(dirpath, filename), "rb") as f:
                    canary = canary or b"CANARY" in f.read()
    assert canary
    fields = {"key", "time", "transaction", "action", "name", "arch", "from", "to"}
    for name in RECORDED + DERIVED:
        payload = expected(name)
        text = json.dumps(payload)
        assert "CANARY" not in text
        assert "dnf5 -y" not in text and '"user_id"' not in text
        for event in payload["package_events"] or []:
            assert set(event) == fields


def test_package_events_are_outside_the_body_budget(tmp_path, monkeypatch):
    """fit_budget never cuts the events: a budget smaller than the events
    alone still sends them all."""
    monkeypatch.setattr(dnf_state, "BODY_BUDGET_BYTES", 10)
    payload = collect("rocky9_events_pending", tmp_path)
    assert (
        payload["package_events"] == expected("rocky9_events_pending")["package_events"]
    )
    assert payload["truncated"]["package_events"] is False
    assert payload["upgrade"]["truncated"]["advisories"] is True
