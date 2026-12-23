"""The reader's helper sections (WIN.3, gate G3): `helper`, `check` and
`pending` from the snapshot the SYSTEM helper writes, their hashes, their
cuts, the unchanged forms and the worker's wake."""

import copy
import json
import time
from unittest.mock import MagicMock

import pytest

import fivenines_agent.windows_update as wu
from fivenines_agent import payload_json
from fivenines_agent import windows_update_common as common
from fivenines_agent import windows_update_files as files
from tests.windows_update_files_fake import FakeApi
from tests.windows_update_replay import ReplayBackend


NOW = 1797619603.0
RUN = "a" * 32
CHECK_RUN = "b" * 32
UPDATE_ID = "e4f5eb5c-650d-416a-ba4b-dcb9d640bcf7"
WSUS = "0" * 64


def _row(**fields):
    row = {
        "update_id": UPDATE_ID,
        "revision": 200,
        "kb": ["KB4052623"],
        "title": "Update for Microsoft Defender Antivirus antimalware platform",
        "categories": [
            {
                "id": "e0789628-ce08-4437-be74-2495b842f43b",
                "name": "Definition Updates",
                "type": "UpdateClassification",
            }
        ],
        "cut": False,
        "msrc_severity": None,
        "type": "software",
        "reboot_behavior": "never_reboots",
        "downloaded": False,
        "mandatory": False,
        "browse_only": False,
        "auto_select": True,
        "deadline": None,
        "max_download_bytes": 32236168,
    }
    row.update(fields)
    return row


def _check(**fields):
    check = {
        "run_id": CHECK_RUN,
        "checked_at": NOW - 7200,
        "outcome": "ok",
        "hresult": None,
        "found": 1,
        "duration_s": 36.8,
        "service_id": None,
        "server_selection": 0,
        "source_key": "microsoft",
    }
    check.update(fields)
    return check


def _snapshot(updates=(), hidden=(), check=None, written=NOW - 600, **fields):
    snapshot = {
        "format": 1,
        "run_id": RUN,
        "written_at": written,
        "source_key": "microsoft",
        "search": {
            "outcome": "ok",
            "duration_s": 1.5,
            "updates": list(updates),
            "hidden": list(hidden),
            "truncated": {"updates": False, "hidden": False},
        },
        "check": check,
    }
    snapshot.update(fields)
    common.check_snapshot(snapshot)
    return snapshot


def _data(snapshot):
    return ("data", json.dumps(snapshot).encode("ascii"))


def _inputs(snapshot=None):
    path = "tests/fixtures/windows_update/server2025_baseline.json"
    with open(path, encoding="ascii") as f:
        inputs = json.load(f)["inputs"]
    inputs["now"] = NOW
    if snapshot is not None:
        inputs["snapshot"] = snapshot
    return inputs


def _collect(snapshot=None, pending=True):
    backend = ReplayBackend(_inputs(snapshot))
    return wu.collect(backend, pending), backend


@pytest.fixture(autouse=True)
def _reset_module_state():
    wu._stalled_pass = None
    yield
    wu._stalled_pass = None


# --- helper_sections -------------------------------------------------------------------


def test_no_snapshot_reads_absent_with_nothing_else():
    helper, check, pending, deadlines = wu.helper_sections(("absent", None), NOW)
    assert helper == dict.fromkeys(wu.HELPER_FIELDS) | {"status": "absent"}
    assert (check, pending, deadlines) == (None, None, None)


@pytest.mark.parametrize(
    "raw, status, reason",
    [
        (("untrusted", "owner"), "untrusted", "owner"),
        (("untrusted", "reparse"), "untrusted", "reparse"),
        (("unreadable", None), "error", "unreadable"),
        (("too_large", None), "error", "too_large"),
        (("data", b"{not json"), "error", "malformed"),
        (("data", b'{"format": 1}'), "error", "malformed"),
        (("data", b"[" * 100000 + b"]" * 100000), "error", "malformed"),
        (("data", b"\xff\xfe"), "error", "malformed"),
    ],
)
def test_a_snapshot_that_cannot_be_used_names_why(raw, status, reason):
    helper, check, pending, _ = wu.helper_sections(raw, NOW)
    assert (helper["status"], helper["reason"]) == (status, reason)
    assert helper["run_id"] is None and helper["age_s"] is None
    assert check is None and pending is None


def test_a_fresh_snapshot_ships_its_pending_and_hidden_updates():
    snapshot = _snapshot([_row()], [_row(revision=201, kb=[])], _check())
    helper, check, pending, deadlines = wu.helper_sections(_data(snapshot), NOW)
    assert helper == {
        "status": "ok",
        "reason": None,
        "hresult": None,
        "age_s": 600,
        "run_id": RUN,
        "source_key": "microsoft",
    }
    assert check == {
        "run_id": CHECK_RUN,
        "age_s": 7200,
        "outcome": "ok",
        "hresult": None,
        "found": 1,
        "duration_s": 36.8,
        "service_id": None,
        "server_selection": 0,
        "source_key": "microsoft",
    }
    assert [row["revision"] for row in pending["updates"]] == [200]
    assert [row["revision"] for row in pending["hidden"]] == [201]
    assert pending["truncated"] == {"updates": False, "hidden": False}
    assert "deadline" not in pending["updates"][0]
    assert pending["updates"][0]["deadline_age_s"] is None
    assert deadlines == {"updates": [None], "hidden": [None]}


def test_deadline_age_is_signed():
    """R4: a deadline behind the reader's clock is a positive age, one
    ahead of it negative."""
    rows = [_row(deadline=NOW - 90.5), _row(deadline=NOW + 86400), _row(deadline=NOW)]
    _, _, pending, deadlines = wu.helper_sections(_data(_snapshot(rows)), NOW)
    assert [row["deadline_age_s"] for row in pending["updates"]] == [90, -86400, 0]
    assert deadlines["updates"] == [NOW - 90.5, NOW + 86400, NOW]


def test_strings_are_scrubbed_on_the_way_out():
    row = _row(title="caf\u00e9 \x01update", msrc_severity="Critical")
    _, _, pending, _ = wu.helper_sections(_data(_snapshot([row])), NOW)
    assert pending["updates"][0]["msrc_severity"] == "Critical"
    assert pending["updates"][0]["title"] == wu._scrub(row["title"])


def test_stale_snapshots_ship_nothing_of_their_content():
    old = _snapshot(written=NOW - common.STALE_AFTER - 1, check=_check())
    helper, check, pending, _ = wu.helper_sections(_data(old), NOW)
    assert (helper["status"], helper["reason"]) == ("stale", "old")
    assert helper["age_s"] == common.STALE_AFTER + 1 and helper["run_id"] == RUN
    assert check is None and pending is None
    ahead = _snapshot(written=NOW + common.FUTURE_TOLERANCE + 1)
    helper, check, pending, _ = wu.helper_sections(_data(ahead), NOW)
    assert (helper["status"], helper["reason"], helper["age_s"]) == (
        "stale",
        "ahead",
        None,
    )
    assert check is None and pending is None
    # Generated by the ship coverage audit (WIN.3).
    # Value: protects=an old snapshot whose cached search failed reads stale,
    # never error/search_failed with its old check; fails_when=the search
    # outcome is read before the staleness bounds; why_new=the stale cases
    # above carry an ok search only; seam=none; no_claim=none beyond protects
    failed = _snapshot(written=NOW - common.STALE_AFTER - 1, check=_check())
    failed["search"] = {
        "outcome": "error",
        "reason": "search_failed",
        "hresult": "0x80248014",
        "duration_s": 0.1,
    }
    helper, check, pending, _ = wu.helper_sections(_data(failed), NOW)
    assert (helper["status"], helper["reason"], helper["hresult"]) == (
        "stale",
        "old",
        None,
    )
    assert check is None and pending is None


def test_the_staleness_bounds_are_inclusive():
    edge = _snapshot(written=NOW - common.STALE_AFTER)
    assert wu.helper_sections(_data(edge), NOW)[0]["status"] == "ok"
    edge = _snapshot(written=NOW + common.FUTURE_TOLERANCE)
    helper = wu.helper_sections(_data(edge), NOW)[0]
    assert helper["status"] == "ok" and helper["age_s"] is None


@pytest.mark.parametrize(
    "reason, hresult", [("search_failed", "0x80248014"), ("timeout", None)]
)
def test_a_failed_search_ships_its_reason_and_the_check(reason, hresult):
    search = {
        "outcome": "error",
        "reason": reason,
        "hresult": hresult,
        "duration_s": 0.1,
    }
    snapshot = _snapshot(
        check=_check(outcome="error", hresult="0x80240438", found=None)
    )
    snapshot["search"] = search
    helper, check, pending, deadlines = wu.helper_sections(_data(snapshot), NOW)
    assert (helper["status"], helper["reason"], helper["hresult"]) == (
        "error",
        reason,
        hresult,
    )
    assert helper["run_id"] == RUN
    assert check["outcome"] == "error" and check["hresult"] == "0x80240438"
    assert pending is None and deadlines is None


# Generated by the ship coverage audit (WIN.3).
# Value: protects=a snapshot with any field of any wrong type reads helper
# ok, stale or error/malformed and never raises out of helper_sections (the
# WIN.1 sections ship whatever the file holds); fails_when=a validator check
# reads a value before testing its type (a TypeError, KeyError or
# AttributeError escapes collect and the whole read fails); why_new=the
# BAD_* lists of test_windows_update_common name chosen values, not every
# field with every type; seam=none; no_claim=JSON-shaped values only (what
# json.loads can return), not a byte-level fuzz of the decoder
_WRONG_VALUES: tuple = (
    None,
    True,
    0,
    -1,
    2**70,
    1.5,
    float("inf"),
    "",
    "x",
    [],
    [None],
    {},
    {"a": 1},
)


def _paths(value, path=()):
    """Every path below `value` (dict keys and list indexes)."""
    items = (
        value.items()
        if isinstance(value, dict)
        else enumerate(value) if isinstance(value, list) else ()
    )
    for key, child in items:
        yield path + (key,)
        yield from _paths(child, path + (key,))


def _replaced(value, path, new):
    value = copy.deepcopy(value)
    holder = value
    for key in path[:-1]:
        holder = holder[key]
    holder[path[-1]] = new
    return value


def test_no_field_of_the_wrong_type_raises_past_the_validator():
    searched = _snapshot(
        [_row(deadline=NOW + 60, msrc_severity="Critical")],
        [_row(revision=201)],
        _check(service_id="3da21691-e39d-4da6-8a4b-b43877bcb1b7"),
    )
    failed = _snapshot(check=_check(outcome="error", hresult="0x80240438", found=None))
    failed["search"] = {
        "outcome": "error",
        "reason": "search_failed",
        "hresult": "0x80248014",
        "duration_s": 0.1,
    }
    seen = set()
    for base in (searched, failed):
        for path in _paths(base):
            for new in _WRONG_VALUES:
                raw = ("data", json.dumps(_replaced(base, path, new)).encode("ascii"))
                helper, check, pending, _ = wu.helper_sections(raw, NOW)
                status = (helper["status"], helper["reason"])
                seen.add(status)
                assert helper["status"] in ("ok", "stale", "error"), (path, new)
                if helper["status"] == "error":
                    assert helper["reason"] in ("malformed", "search_failed")
                # What ships always serializes as the server reads it.
                json.dumps([helper, check, pending], allow_nan=False)
    assert ("error", "malformed") in seen and ("stale", "old") in seen


# --- The pending hash ---------------------------------------------------------------------


def _pending(snapshot, now=NOW):
    _, _, pending, deadlines = wu.helper_sections(_data(snapshot), now)
    return wu.pending_hash(pending, deadlines)


def test_pending_hash_ignores_ages_and_run_ids():
    snapshot = _snapshot([_row(deadline=NOW + 3600)])
    first = _pending(snapshot)
    assert _pending(snapshot, NOW + 1800) == first
    assert _pending(dict(snapshot, run_id="c" * 32)) == first


def test_pending_hash_moves_with_the_content():
    first = _pending(_snapshot([_row(deadline=NOW + 3600)]))
    assert _pending(_snapshot([_row(deadline=NOW + 3601)])) != first
    assert _pending(_snapshot([_row(revision=201, deadline=NOW + 3600)])) != first
    assert _pending(_snapshot([], [_row(deadline=NOW + 3600)])) != first
    cut = _snapshot([_row(deadline=NOW + 3600)])
    cut["search"]["truncated"]["updates"] = True
    assert _pending(cut) != first


# --- collect under the gate ---------------------------------------------------------------


def test_without_the_gate_nothing_is_read_and_nothing_ships():
    payload, backend = _collect(_data(_snapshot([_row()])), pending=False)
    assert "snapshot" not in backend.calls
    assert not {"helper", "check", "pending"} & set(payload)


def test_under_the_gate_the_sections_come_in_size_order():
    payload, backend = _collect(_data(_snapshot([_row()], check=_check())))
    assert backend.calls.count("snapshot") == 1
    assert list(payload) == [
        "hash",
        "status",
        "manager",
        "os",
        "source",
        "scans",
        "reboot",
        "helper",
        "check",
        "installed_kbs",
        "pending",
        "truncated",
    ]
    assert payload["pending"]["hash"] == _pending(_snapshot([_row()]))
    assert list(payload["pending"]) == ["hash", "updates", "hidden", "truncated"]
    assert list(payload["truncated"]) == [
        "installed_kbs",
        "scan_services",
        "scan_records",
    ]


def test_under_the_gate_helper_is_an_object_and_the_others_null():
    """R2: no snapshot is helper {status: absent}, check and pending null."""
    payload, _ = _collect()
    assert payload["helper"]["status"] == "absent"
    assert payload["check"] is None and payload["pending"] is None


def test_a_snapshot_read_that_raises_is_unreadable():
    class Raising(ReplayBackend):
        def snapshot(self):
            raise RuntimeError("handle")

    payload = wu.collect(Raising(_inputs()), True)
    assert (payload["helper"]["status"], payload["helper"]["reason"]) == (
        "error",
        "unreadable",
    )


def test_the_payload_hash_follows_run_ids_not_ages():
    snapshot = _snapshot([_row(deadline=NOW + 60)], check=_check())
    first = _collect(_data(snapshot))[0]["hash"]
    later = _snapshot([_row(deadline=NOW + 60)], check=_check(), written=NOW - 1200)
    assert _collect(_data(later))[0]["hash"] == first
    rerun = dict(snapshot, run_id="c" * 32)
    assert _collect(_data(rerun))[0]["hash"] != first
    rechecked = _snapshot([_row(deadline=NOW + 60)], check=_check(run_id="d" * 32))
    assert _collect(_data(rechecked))[0]["hash"] != first
    moved = _snapshot([_row(deadline=NOW + 61)], check=_check())
    assert _collect(_data(moved))[0]["hash"] != first


def test_the_payload_hash_without_the_gate_is_win1s():
    without = _collect(pending=False)[0]
    payload, backend = _collect(pending=False)
    assert payload == without
    assert payload["hash"] == wu.collect(ReplayBackend(_inputs()))["hash"]


def test_fit_budget_cuts_hidden_then_pending_then_installed_kbs():
    rows = [_row(revision=n) for n in range(40)]
    snapshot = _snapshot(rows, rows)
    payload, _ = _collect(_data(snapshot))
    size = len(json.dumps(payload, separators=(",", ":")))
    hidden_only = copy.deepcopy(payload)
    wu.fit_budget(hidden_only, size - 2000)
    assert hidden_only["pending"]["truncated"] == {"updates": False, "hidden": True}
    assert len(hidden_only["pending"]["updates"]) == 40
    assert len(hidden_only["pending"]["hidden"]) < 40
    both = copy.deepcopy(payload)
    wu.fit_budget(both, size - 20000)
    assert both["pending"]["truncated"] == {"updates": True, "hidden": True}
    assert both["pending"]["hidden"] == [] and both["pending"]["updates"] != []
    assert both["truncated"]["installed_kbs"] is False
    everything = copy.deepcopy(payload)
    wu.fit_budget(everything, 100)
    assert everything["pending"]["updates"] == []
    assert (
        everything["installed_kbs"] == [] and everything["truncated"]["installed_kbs"]
    )


@pytest.mark.parametrize("over", [0, 1, 500])
def test_the_body_as_sent_fits_the_budget(monkeypatch, over):
    # The message the worker posts (hashes included) is encoded by
    # payload_json.encode: at the budget exactly nothing is cut, past it
    # the cut leaves a body within it.
    rows = [_row(revision=n) for n in range(40)]
    whole, _ = _collect(_data(_snapshot(rows, rows)))
    budget = len(payload_json.encode(whole)) - over
    original = wu.fit_budget
    monkeypatch.setattr(wu, "fit_budget", lambda payload: original(payload, budget))
    sent, _ = _collect(_data(_snapshot(rows, rows)))
    assert len(payload_json.encode(sent)) <= budget
    assert (sent == whole) is (over == 0)
    assert sent["pending"]["truncated"]["hidden"] is (over > 0)


def test_a_cut_pending_section_hashes_what_ships(monkeypatch):
    rows = [_row(revision=n) for n in range(40)]
    whole, _ = _collect(_data(_snapshot(rows)))
    monkeypatch.setattr(wu, "BODY_BUDGET", 1)
    original = wu.fit_budget
    monkeypatch.setattr(
        wu,
        "fit_budget",
        lambda payload: original(payload, len(json.dumps(whole)) - 3000),
    )
    cut, _ = _collect(_data(_snapshot(rows)))
    assert cut["pending"]["truncated"]["updates"] is True
    kept = _snapshot(rows[: len(cut["pending"]["updates"])])
    kept["search"]["truncated"]["updates"] = True
    assert cut["pending"]["hash"] == _pending(kept)


# --- What the worker posts ------------------------------------------------------------------


def test_unchanged_message_forms():
    payload, _ = _collect(_data(_snapshot([_row()])))
    digest, section = payload["hash"], payload["pending"]["hash"]
    base = {"windows_update": True, "windows_update_pending": True}
    # Nothing stored: the payload.
    assert wu.unchanged_message(payload, base) is payload
    # Both stored: the payload-wide unchanged.
    stored = dict(base, apt_state_hash=digest, apt_upgrade_hash=section)
    assert wu.unchanged_message(payload, stored) == {
        "hash": digest,
        "unchanged": True,
        "manager": "windows_update",
    }
    # A server that stores no section: the payload-wide unchanged too.
    assert wu.unchanged_message(payload, dict(base, apt_state_hash=digest))["unchanged"]
    # The payload stored under another pending hash: never skipped.
    other = dict(base, apt_state_hash=digest, apt_upgrade_hash="f" * 64)
    assert wu.unchanged_message(payload, other) is payload
    # Only the section stored: the payload, its pending section unchanged.
    sent = wu.unchanged_message(payload, dict(base, apt_upgrade_hash=section))
    assert sent["pending"] == {"hash": section, "unchanged": True}
    assert {k: v for k, v in sent.items() if k != "pending"} == {
        k: v for k, v in payload.items() if k != "pending"
    }


def test_unchanged_message_with_no_pending_section():
    payload, _ = _collect()
    config = {"apt_state_hash": payload["hash"], "apt_upgrade_hash": "f" * 64}
    assert wu.unchanged_message(payload, config)["unchanged"]
    assert wu.unchanged_message(payload, {"apt_upgrade_hash": "f" * 64}) is payload


def _worker():
    return wu.WindowsUpdateWorker(MagicMock(return_value={"status": "ok"}))


def test_the_gate_alone_turns_nothing_on():
    worker = _worker()
    worker.update({"windows_update_pending": True}, False)
    assert not worker._enabled and not worker._pending and not worker._wake.is_set()
    assert not wu.pending_requested({"windows_update_pending": True})
    assert not wu.pending_requested(None)
    assert wu.pending_requested({"windows_update": 1, "windows_update_pending": 1})


def test_the_gate_appearing_wakes_the_worker_once():
    worker = _worker()
    worker.update({"windows_update": True}, False)
    worker._wake.clear()
    worker._next_run = time.monotonic() + 3600
    config = {"windows_update": True, "windows_update_pending": True}
    worker.update(config, False)
    assert worker._pending and worker._next_run == 0.0
    assert worker._wakes == 2 and worker._wake.is_set()
    worker._wake.clear()
    worker.update(config, False)
    assert worker._wakes == 2 and not worker._wake.is_set()
    # The gate going wakes it too: a read made under it is posted by none.
    worker._wake.clear()
    worker.update({"windows_update": True}, False)
    assert not worker._pending and worker._wakes == 3 and worker._wake.is_set()


def test_a_read_made_under_a_gate_that_changed_meanwhile_posts_nothing(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: True)
    payload, _ = _collect(_data(_snapshot([_row()])))
    worker = _worker()
    gated = {"windows_update": True, "windows_update_pending": True}
    asked = []

    def read_then_switch(pending=False):
        asked.append(pending)
        worker.update({"windows_update": True} if pending else gated, False)
        return copy.deepcopy(payload)

    monkeypatch.setattr(wu, "read", read_then_switch)
    worker.update(gated, False)
    assert worker.message(gated, False) is None
    assert worker._next_run == 0.0 and worker._wake.is_set()
    # And the other way: the gate appearing during a read made without it.
    plain = {"windows_update": True}
    assert worker.message(plain, False) is None
    assert asked == [True, False]
    monkeypatch.setattr(wu, "read", lambda pending=False: copy.deepcopy(payload))
    assert worker.message(gated, False)["pending"] == payload["pending"]


def test_the_worker_reads_the_sections_only_under_the_gate(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: True)
    asked = []
    payload, _ = _collect(_data(_snapshot([_row()])))

    def read(pending=False):
        asked.append(pending)
        return copy.deepcopy(payload)

    monkeypatch.setattr(wu, "read", read)
    worker = _worker()
    config = {"windows_update": True}
    worker.update(config, False)
    worker.message(config, False)
    gated = dict(config, windows_update_pending=True)
    worker.update(gated, False)
    stored = dict(gated, apt_upgrade_hash=payload["pending"]["hash"])
    assert worker.message(stored, False)["pending"]["unchanged"] is True
    assert asked == [False, True]


def test_read_passes_the_gate_to_the_pass(monkeypatch):
    seen = []
    monkeypatch.setattr(
        wu, "_pass", lambda backend, pending: seen.append(pending) or {}
    )
    wu.read(backend=object(), pending=True)
    wu.read(backend=object())
    assert seen == [True, False]


def test_dry_run_reads_the_sections_when_the_config_asks(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: True)
    monkeypatch.setattr(wu, "read", lambda pending=False: {"pending": pending})
    assert wu.dry_run_payload() == {"pending": False}
    assert wu.dry_run_payload({"windows_update": True}) == {"pending": False}
    config = {"windows_update": True, "windows_update_pending": True}
    assert wu.dry_run_payload(config) == {"pending": True}


# --- WindowsBackend.snapshot over the trusted directory --------------------------------------


@pytest.fixture
def helper_dir(monkeypatch):
    api = FakeApi()
    monkeypatch.setattr(files, "Api", lambda: api)
    return api


def test_the_backend_reads_the_snapshot_through_handles(helper_dir):
    helper_dir.add_file(common.SNAPSHOT_NAME, b'{"format": 1}')
    assert wu.WindowsBackend().snapshot() == ("data", b'{"format": 1}')


def test_the_backend_maps_each_refusal(helper_dir, monkeypatch):
    backend = wu.WindowsBackend()
    assert backend.snapshot() == ("absent", None)  # no snapshot.json
    helper_dir.add_file(common.SNAPSHOT_NAME, b"x" * (common.SNAPSHOT_MAX_BYTES + 1))
    assert backend.snapshot() == ("too_large", None)

    def refuse(self):
        raise files.Refused("owner")

    monkeypatch.setattr(files.HelperDirectory, "open", refuse)
    assert backend.snapshot() == ("untrusted", "owner")

    def missing(self):
        raise files.Missing()

    monkeypatch.setattr(files.HelperDirectory, "open", missing)
    assert backend.snapshot() == ("absent", None)

    def fails(self):
        raise OSError(5, "denied")

    monkeypatch.setattr(files.HelperDirectory, "open", fails)
    assert backend.snapshot() == ("unreadable", None)
