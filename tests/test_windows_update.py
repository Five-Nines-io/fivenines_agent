"""Tests for the Windows Update reader (fivenines_agent/windows_update.py, WIN.1).

On Linux the reads replay recorded answers (tests/windows_update_replay.py)
and the pywin32 modules are fakes; the contract fixture's scenarios were
recorded on Windows Server runners (tests/test_windows_update_contract.py).
"""

import copy
import ctypes
import json
import sys
import threading
import time
import types
import weakref
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

import fivenines_agent.windows_update as wu
from fivenines_agent import payload_json
from fivenines_agent.apt_state import AptStateWorker
from tests.windows_update_replay import ReplayBackend, ReplayError


NOW = 1797619000.0
WU = "9482f4b4-e343-43b6-b170-9a65bc822c77"
WSUS = "3da21691-e39d-4da6-8a4b-b43877bcb1b7"
OTHER = "855e8a7c-ecb4-4ca3-b045-1dfa50104289"
# 2026-12-18T18:35:51Z as a FILETIME (the CBS key of probe run 50360253170).
CBS_FILETIME = 134420925510913902


def _event(record_id, event_id, when, **data):
    return {"record_id": record_id, "event_id": event_id, "time": when, "data": data}


def _inputs():
    """A Server 2022 runner as the account read it (probe run 50360253170,
    windows-2022, step 6), shortened."""
    return {
        "now": NOW,
        "product_type": 3,
        "keys": {
            wu.CURRENT_VERSION: {
                "exists": True,
                "last_write": 134420914232596518,
                "values": {
                    "CurrentBuild": "20348",
                    "UBR": 6019,
                    "EditionID": "ServerDatacenter",
                    "InstallationType": "Server",
                    "DisplayVersion": "21H2",
                },
            },
            wu.POLICY: {
                "exists": True,
                "last_write": 134420924905987526,
                "values": {"WUServer": "http://localhost:8530"},
            },
            wu.POLICY_AU: {
                "exists": True,
                "last_write": 134420924877026367,
                "values": {"UseWUServer": 1},
            },
            wu.UPDATE_POLICY: {
                "exists": True,
                "last_write": 134373982275337954,
                "values": {"PausedFeatureStatus": 0, "PausedQualityStatus": 0},
            },
            wu.CBS_REBOOT_PENDING: {
                "exists": True,
                "last_write": CBS_FILETIME,
                "values": {},
            },
        },
        "multi_sz": {
            wu.SESSION_MANAGER + "|PendingFileRenameOperations": 3,
            wu.SESSION_MANAGER + "|PendingFileRenameOperations2": None,
        },
        "computer_rename_pending": True,
        "au_results": {
            "last_search": "2026-12-13T21:14:25",
            "last_install": "1601-01-01T00:00:00",
        },
        "system_info_reboot": False,
        "wuauserv_start": 3,
        "operational": {
            "records": [
                _event(
                    41,
                    25,
                    "2026-12-18T18:35:22.1Z",
                    errorCode="0x80240438",
                    serviceGuid="{%s}" % WSUS,
                ),
                _event(
                    40,
                    26,
                    "2026-12-18T18:35:00.4345134Z",
                    updateCount="0",
                    serviceGuid="{%s}" % WSUS,
                ),
                _event(
                    39,
                    25,
                    "2026-12-18T18:34:50.6182591Z",
                    errorCode="0x8024043a",
                    serviceGuid="{%s}" % WSUS,
                ),
                _event(
                    37,
                    25,
                    "2026-12-18T18:31:31.1246775Z",
                    errorCode="0x8024402c",
                    serviceGuid="{%s}" % WU,
                ),
                _event(36, 41, "2026-12-18T18:30:55.0Z"),
                _event(
                    35,
                    26,
                    "2026-12-18T18:30:44.4390495Z",
                    updateCount="1",
                    serviceGuid="{%s}" % WU,
                ),
                _event(
                    1,
                    26,
                    "2026-12-13T21:14:25.0Z",
                    updateCount="2",
                    serviceGuid="{%s}" % WU,
                ),
            ],
            "truncated": False,
        },
        "qfe": [
            {
                "id": "KB5143584",
                "description": "Security Update",
                "installed_on": "12/14/2026",
            },
            {"id": "KB5011048", "description": "Update", "installed_on": "12/13/2026"},
        ],
    }


def _collect(inputs=None):
    return wu.collect(ReplayBackend(inputs if inputs is not None else _inputs()))


@pytest.fixture(autouse=True)
def _reset_module_state():
    wu._stalled_pass = None
    wu._stalled_qfe = None
    wu._stalled_probe = None
    yield
    wu._stalled_pass = None
    wu._stalled_qfe = None
    wu._stalled_probe = None


# --- Helpers -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, label",
    [
        ("http://wsus01:8530", "wsus01:8530"),
        ("HTTP://WSUS01.Example.Net:8530/", "wsus01.example.net:8530"),
        ("https://wsus01", "wsus01:443"),
        ("http://wsus01", "wsus01:80"),
        ("http://svc_user@wsus01:8530/ClientWebService?token=x#f", "wsus01:8530"),
        ("http://[FE80::1]:8531", "[fe80::1]:8531"),
        (" http://10.0.0.5:8530 ", "10.0.0.5:8530"),
    ],
)
def test_wu_server_keeps_only_the_host_and_port(raw, label):
    server = wu.wu_server(raw)
    assert server["label"] == label
    scheme = raw.strip().split(":", 1)[0].lower()
    expected = __import__("hashlib").sha256(f"{scheme}://{label}".encode()).hexdigest()
    assert server["key"] == expected
    for secret in ("svc_user", "token", "ClientWebService", "#f"):
        assert secret not in json.dumps(server)


@pytest.mark.parametrize(
    "raw",
    [
        None,
        5,
        "",
        "wsus01:8530",
        "ftp://wsus01",
        "http://",
        "http://wsus 01:8530",
        "http://wsus01:99999",
        "http://[zz::1]:80",
        "http://[fe80::1%25eth0]:80",
        "http://w%2Fs:80",
        "http://[::1",
    ],
)
def test_wu_server_refuses_what_is_not_a_plain_http_host(raw):
    assert wu.wu_server(raw) is None


def test_the_same_server_keys_alike_whatever_its_spelling():
    assert (
        wu.wu_server("http://WSUS01:80/")["key"] == wu.wu_server("http://wsus01")["key"]
    )
    assert (
        wu.wu_server("http://wsus01")["key"] != wu.wu_server("https://wsus01:80")["key"]
    )


@pytest.mark.parametrize(
    "raw, day",
    [
        ("12/14/2026", "2026-12-14"),
        ("1/2/2026", "2026-01-02"),
        (" 10/25/2026 ", "2026-10-25"),
        ("01d0c47ef3d3c400", "2015-07-22"),
        ("2/30/2026", None),
        ("13/1/2026", None),
        ("", None),
        ("2026-12-14", None),
        (None, None),
        (20261214, None),
        ("ffffffffffffffff", None),
    ],
)
def test_qfe_date(raw, day):
    assert wu.qfe_date(raw) == day


@pytest.mark.parametrize(
    "raw, hresult",
    [
        ("0x8024402c", "0x8024402C"),
        ("0x80240438", "0x80240438"),
        ("-2145123272", "0x80240438"),
        (-2145123272, "0x80240438"),
        (0x80240438, "0x80240438"),
        ("0", "0x00000000"),
        ("0xZZ", None),
        ("nope", None),
        (None, None),
        (True, None),
        (2**32, None),
        (-(2**31) - 1, None),
    ],
)
def test_hresult(raw, hresult):
    assert wu._hresult(raw) == hresult


def test_guid_int_and_times():
    assert wu._guid("{3DA21691-E39D-4DA6-8A4B-B43877BCB1B7}") == WSUS
    assert wu._guid(WSUS.upper()) == WSUS
    assert wu._guid("not-a-guid") is None
    assert wu._guid(None) is None
    assert wu._int(4) == 4
    assert wu._int(" 7 ") == 7
    assert wu._int(True) is None
    assert wu._int("7d") is None
    assert wu._int(None) is None
    assert wu._iso_epoch("2026-12-18T18:35:00.5Z") == 1797618900.5
    assert wu._iso_epoch("2026-12-13T21:14:25") == 1797196465.0
    assert wu._iso_epoch("2026-02-30T00:00:00Z") is None
    assert wu._iso_epoch("yesterday") is None
    assert wu._iso_epoch(None) is None
    assert wu._age(NOW + 50, NOW) == 0
    assert wu._filetime_epoch(CBS_FILETIME) == pytest.approx(1797618951.09, abs=0.01)
    assert wu.vt_date(None) is None
    moment = types.SimpleNamespace(
        year=2026, month=12, day=13, hour=21, minute=4, second=5
    )
    assert wu.vt_date(moment) == "2026-12-13T21:04:05"


@pytest.mark.parametrize(
    "raw, count",
    [
        ("a\0b\0\0".encode("utf-16-le"), 2),
        ("a\0\0b\0\0\0".encode("utf-16-le"), 4),
        # W10's shape: one rename, recorded as src, dst, then the terminator.
        ("*1\\??\\C:\\m.txt\0*1\\??\\C:\\n.txt\0\0".encode("utf-16-le"), 2),
        ("\0\0".encode("utf-16-le"), 0),
        ("\0".encode("utf-16-le"), 0),
        (b"", 0),
        ("a\0b".encode("utf-16-le"), 2),
        ("a\0".encode("utf-16-le") + b"\x00", 1),
    ],
)
def test_multi_sz_strings_counts_empty_strings(raw, count):
    assert wu.multi_sz_strings(raw) == count


def test_event_record_reads_the_rendered_xml():
    xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='Microsoft-Windows-WindowsUpdateClient'/><EventID>25</EventID>"
        "<TimeCreated SystemTime='2026-12-18T18:31:31.1246775Z'/>"
        "<EventRecordID>37</EventRecordID></System><EventData>"
        "<Data Name='errorCode'>0x8024402c</Data>"
        "<Data Name='serviceGuid'>{9482f4b4-e343-43b6-b170-9a65bc822c77}</Data>"
        "<Data Name='other'>x</Data></EventData></Event>"
    )
    assert wu.event_record(xml) == {
        "event_id": 25,
        "record_id": 37,
        "time": "2026-12-18T18:31:31.1246775Z",
        "data": {"errorCode": "0x8024402c", "serviceGuid": "{%s}" % WU},
    }
    # Another event keeps no data (a title is never read).
    other = xml.replace("<EventID>25<", "<EventID>41<")
    assert wu.event_record(other)["data"] == {}
    assert wu.event_record(xml.replace("SystemTime", "X"))["time"] is None
    assert wu.event_record(xml.replace("<EventRecordID>37</EventRecordID>", "")) is None
    assert wu.event_record(None) is None
    # Value: protects=an EventID carrying attributes (Qualifiers) and attributes
    # in double quotes read like Windows' usual rendering; fails_when=a pattern
    # is narrowed to the bare single-quoted form and every such event is lost;
    # why_new=the XML above has neither spelling; seam=none; no_claim=that
    # EvtRender emits these spellings for this channel (hand-written XML)
    spelled = (
        xml.replace("<EventID>25<", "<EventID Qualifiers='0'>25<")
        .replace(
            "SystemTime='2026-12-18T18:31:31.1246775Z'",
            'SystemTime="2026-12-18T18:31:31.1246775Z"',
        )
        .replace("<Data Name='errorCode'>", '<Data Name="errorCode">')
    )
    assert wu.event_record(spelled) == wu.event_record(xml)


def test_requested_only_by_the_top_level_key():
    assert wu.windows_update_requested({"windows_update": True})
    assert not wu.windows_update_requested({"windows_update": False})
    assert not wu.windows_update_requested({"apt": {"windows_update": True}})
    assert not wu.windows_update_requested(None)


# --- The payload ---------------------------------------------------------------------


def test_payload_from_the_account_read():
    payload = _collect()
    assert payload["status"] == "ok"
    assert payload["manager"] == "windows_update"
    assert payload["os"] == {
        "build": "20348",
        "ubr": 6019,
        "edition_id": "ServerDatacenter",
        "installation_type": "Server",
        "display_version": "21H2",
        "product_type": 3,
        "hotpatch": None,
    }
    source = payload["source"]
    assert source["wu_server"] == "localhost:8530"
    assert source["wu_server_set"] is True
    assert source["use_wu_server"] == 1
    assert source["paused_quality_status"] == 0
    assert source["defer_quality_updates"] is None
    assert source["wuauserv_start"] == "manual"
    automatic = payload["scans"]["automatic"]
    assert automatic == {
        "last_search_success_age_s": int(NOW - 1797196465),
        "last_installation_success_age_s": None,
    }
    events = payload["scans"]["events"]
    assert events["records"] == 7
    assert events["oldest_age_s"] == int(NOW - 1797196465)
    wsus, microsoft = events["services"]
    assert wsus == {
        "service_id": WSUS,
        "last_success": {"age_s": 99, "found": 0},
        "automatic_success": None,
        "last_failure": {"age_s": 77, "hresult": "0x80240438"},
        "failure_streak_age_s": 77,
        "successes_24h": 1,
        "failures_24h": 2,
    }
    # A success older than a day counts in no 24 h count; the newest one wins.
    assert microsoft["last_success"] == {"age_s": 355, "found": 1}
    # What Windows' own automatic search found, behind a later client's.
    assert microsoft["automatic_success"] == {
        "age_s": int(NOW - 1797196465),
        "found": 2,
    }
    assert microsoft["successes_24h"] == 1
    assert microsoft["failure_streak_age_s"] == 308
    assert payload["reboot"] == {
        "system_info": False,
        "wu_reboot_required": False,
        "wu_reboot_required_age_s": None,
        "cbs_reboot_pending": True,
        "cbs_reboot_pending_age_s": 48,
        "pending_file_renames": 2,
        "computer_rename_pending": True,
    }
    assert payload["installed_kbs"] == [
        {"id": "KB5011048", "description": "Update", "installed_on": "2026-12-13"},
        {
            "id": "KB5143584",
            "description": "Security Update",
            "installed_on": "2026-12-14",
        },
    ]
    assert payload["truncated"] == {
        "installed_kbs": False,
        "scan_services": False,
        "scan_records": False,
    }


def test_a_rename_list_sends_its_count_never_a_path():
    inputs = _inputs()
    payload = _collect(inputs)
    text = json.dumps(payload)
    assert payload["reboot"]["pending_file_renames"] == 2
    assert "\\??\\" not in text and "C:" not in text
    inputs["multi_sz"][wu.SESSION_MANAGER + "|PendingFileRenameOperations"] = None
    assert _collect(inputs)["reboot"]["pending_file_renames"] == 0
    inputs["multi_sz"][wu.SESSION_MANAGER + "|PendingFileRenameOperations2"] = 4
    assert _collect(inputs)["reboot"]["pending_file_renames"] == 2
    # Each value is its own list of pairs, each ending in a delete whose empty
    # target Windows left out: 2 + 2 operations, never (3 + 3 + 1) // 2.
    for name in wu.RENAME_VALUES:
        inputs["multi_sz"][wu.SESSION_MANAGER + "|" + name] = 3
    assert _collect(inputs)["reboot"]["pending_file_renames"] == 4


def test_wu_server_path_query_and_userinfo_never_leave_the_host():
    inputs = _inputs()
    inputs["keys"][wu.POLICY]["values"][
        "WUServer"
    ] = "https://svcacct@wsus01.example.net:8531/ClientWebService/client.asmx?tok=s3"
    text = json.dumps(_collect(inputs))
    for leak in ("svcacct", "ClientWebService", "asmx", "tok=", "s3"):
        assert leak not in text
    assert "wsus01.example.net:8531" in text


def test_a_wu_server_that_is_no_url_is_set_but_unnamed():
    inputs = _inputs()
    inputs["keys"][wu.POLICY]["values"]["WUServer"] = "wsus01:8530"
    source = _collect(inputs)["source"]
    assert source["wu_server_set"] is True
    assert source["wu_server"] is None and source["wu_server_key"] is None


def test_no_policy_key_reads_microsoft_defaults():
    inputs = _inputs()
    for path in (wu.POLICY, wu.POLICY_AU, wu.UPDATE_POLICY):
        del inputs["keys"][path]
    source = _collect(inputs)["source"]
    assert source["wu_server_set"] is False
    assert source["wu_server"] is None
    assert all(
        value is None
        for field, value in source.items()
        if field not in ("wu_server_set", "wuauserv_start")
    )


def test_policy_values_of_another_type_read_null():
    inputs = _inputs()
    inputs["keys"][wu.POLICY]["values"].update(
        {
            "WUServer": None,
            "DeferQualityUpdatesPeriodInDays": "14",
            "TargetReleaseVersion": 1,
            "TargetReleaseVersionInfo": " 23H2 ",
            "DisableWindowsUpdateAccess": None,
        }
    )
    source = _collect(inputs)["source"]
    assert source["wu_server_set"] is False
    assert source["defer_quality_updates_days"] == 14
    assert source["target_release_version"] == 1
    assert source["target_release_version_info"] == "23H2"
    assert source["disable_windows_update_access"] is None


def test_strings_are_scrubbed_and_capped():
    inputs = _inputs()
    inputs["keys"][wu.CURRENT_VERSION]["values"]["EditionID"] = "Server\x00" + "x" * 300
    inputs["qfe"].append(
        {"id": "KB1\x00", "description": "y" * 100, "installed_on": None}
    )
    payload = _collect(inputs)
    # Capped first, then the NUL removed (scrub_str's order).
    assert payload["os"]["edition_id"] == "Server" + "x" * 57
    kb = next(row for row in payload["installed_kbs"] if row["id"] == "KB1")
    assert kb["description"] == "y" * 64 and kb["installed_on"] is None


# --- Each field's null / absent / [] / truncated rule ---------------------------------


@pytest.mark.parametrize(
    "broken, section",
    [
        ("au_results", ("scans", "automatic")),
        ("operational", ("scans", "events")),
        ("qfe", ("installed_kbs",)),
    ],
)
def test_a_denied_read_is_null_never_empty(broken, section):
    inputs = _inputs()
    inputs[broken] = {"error": "com_error", "message": "Access is denied. (0x80070005)"}
    payload = _collect(inputs)
    value = payload
    for name in section:
        value = value[name]
    assert value is None
    # The rest ships.
    assert payload["os"] is not None and payload["reboot"] is not None


def test_os_null_when_its_key_is_unreadable_or_missing():
    inputs = _inputs()
    inputs["keys"][wu.CURRENT_VERSION] = {"error": "PermissionError"}
    assert _collect(inputs)["os"] is None
    del inputs["keys"][wu.CURRENT_VERSION]
    assert _collect(inputs)["os"] is None


def test_source_null_when_a_policy_key_is_unreadable():
    inputs = _inputs()
    inputs["keys"][wu.POLICY_AU] = {"error": "PermissionError"}
    assert _collect(inputs)["source"] is None


def test_wuauserv_start_alone_null_when_unread():
    inputs = _inputs()
    inputs["wuauserv_start"] = {"error": "error", "message": "Access is denied"}
    source = _collect(inputs)["source"]
    assert source["wuauserv_start"] is None and source["wu_server"] == "localhost:8530"
    inputs["wuauserv_start"] = 4
    assert _collect(inputs)["source"]["wuauserv_start"] == "disabled"


def test_no_kb_installed_is_an_empty_list():
    inputs = _inputs()
    inputs["qfe"] = []
    payload = _collect(inputs)
    assert payload["installed_kbs"] == []
    assert payload["truncated"]["installed_kbs"] is False


def test_an_empty_log_reads_no_service():
    inputs = _inputs()
    inputs["operational"] = {"records": [], "truncated": False}
    assert _collect(inputs)["scans"]["events"] == {
        "records": 0,
        "oldest_age_s": None,
        "services": [],
    }


def test_never_is_null_for_windows_own_dates():
    inputs = _inputs()
    inputs["au_results"] = {"last_search": None, "last_install": "garbage"}
    assert _collect(inputs)["scans"]["automatic"] == {
        "last_search_success_age_s": None,
        "last_installation_success_age_s": None,
    }


def test_events_without_a_service_or_a_time():
    # Value: protects=services are ordered by id with the null service id last
    # (the payload's order, which the hash covers); fails_when=the sort key is
    # simplified and None sorts first or raises (events null); why_new=no other
    # test mixes a null service id with a real one; seam=none; no_claim=none
    # beyond protects
    inputs = _inputs()
    inputs["operational"]["records"] = [
        _event(10, 26, "2026-12-18T18:10:00Z", updateCount="3", serviceGuid=WU),
        _event(9, 26, "2026-12-18T18:00:00Z", updateCount="x"),
        _event(8, 25, None, errorCode="0x1"),
        _event(7, 25, "2026-12-18T17:00:00Z", errorCode="junk", serviceGuid="nope"),
    ]
    events = _collect(inputs)["scans"]["events"]
    assert events["records"] == 4
    microsoft, service = events["services"]
    assert microsoft["service_id"] == WU
    assert microsoft["last_success"] == {"age_s": int(NOW - 1797617400), "found": 3}
    assert service["service_id"] is None
    assert service["last_success"] == {"age_s": int(NOW - 1797616800), "found": None}
    assert service["last_failure"]["hresult"] is None
    # The failure is older than the success: no streak.
    assert service["failure_streak_age_s"] is None
    # The search event without a time may be a search the section misses: a
    # floor, never complete.
    assert _collect(inputs)["truncated"]["scan_records"] is True
    inputs["operational"]["records"][2]["event_id"] = 41
    assert _collect(inputs)["truncated"]["scan_records"] is False


def _ago(seconds):
    moment = datetime.fromtimestamp(NOW - seconds, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.0Z")


def _searches(*events, date=_ago(3600)):
    """The per-service entries, by id, of a log holding `events` (seconds
    ago, event id, service, count), newest first, beside Windows' automatic
    search `date`."""
    inputs = _inputs()
    inputs["au_results"]["last_search"] = date
    inputs["operational"]["records"] = [
        _event(
            len(events) - index,
            event_id,
            _ago(ago),
            serviceGuid="{%s}" % service,
            **({"updateCount": count} if event_id == 26 else {"errorCode": "0x1"}),
        )
        for index, (ago, event_id, service, count) in enumerate(events)
    ]
    services = _collect(inputs)["scans"]["events"]["services"]
    return {service["service_id"]: service for service in services}


def test_each_service_s_automatic_search_is_the_event_at_windows_date():
    # Another client searched both services since: each keeps its own count of
    # the automatic one, and one the automatic search left out has none.
    services = _searches(
        (60, 26, WU, "0"),
        (50, 26, WSUS, "0"),
        (3598, 26, WU, "4"),
        (3604, 26, WSUS, "7"),
        (4000, 26, OTHER, "9"),
    )
    assert services[WU]["automatic_success"] == {"age_s": 3598, "found": 4}
    assert services[WSUS]["automatic_success"] == {"age_s": 3604, "found": 7}
    assert services[OTHER]["automatic_success"] is None
    assert services[WU]["last_success"] == {"age_s": 60, "found": 0}
    assert services[WU]["successes_24h"] == 2


@pytest.mark.parametrize(
    "ago, matches",
    [(3610, True), (3590, True), (3611, False), (3589, False)],
    ids=["10s_before", "10s_after", "11s_before", "11s_after"],
)
def test_the_automatic_search_s_event_is_within_ten_seconds(ago, matches):
    entry = _searches((ago, 26, WU, "4"))[WU]
    search = {"age_s": ago, "found": 4}
    assert entry["automatic_success"] == (search if matches else None)
    # No other client searched since: the same event is the newest one too.
    assert entry["last_success"] == search


@pytest.mark.parametrize(
    "agos, nearest",
    [((3593, 3602), 3602), ((3598, 3607), 3598), ((3597, 3603), 3597)],
    ids=["the_older", "the_newer", "as_near_the_newer"],
)
def test_the_nearest_of_two_events_that_found_as_many_is_the_automatic_search_s(
    agos, nearest
):
    services = _searches(*((ago, 26, WU, "4") for ago in agos))
    assert services[WU]["automatic_success"] == {"age_s": nearest, "found": 4}


@pytest.mark.parametrize(
    "newer, older, kept",
    [
        ((3597, "2"), (3601, "0"), {"age_s": 3597, "found": 2}),
        ((3599, "0"), (3605, "2"), {"age_s": 3605, "found": 2}),
        ((3599, "0"), (3605, "x"), {"age_s": 3605, "found": None}),
        ((3599, "0"), (3611, "2"), {"age_s": 3599, "found": 0}),
        ((3597, "0"), (3601, "0"), {"age_s": 3601, "found": 0}),
    ],
    ids=["other_before", "other_after", "unread", "too_far", "both_none"],
)
def test_another_client_s_search_in_the_same_seconds_never_makes_a_zero(
    newer, older, kept
):
    services = _searches(*((ago, 26, WSUS, count) for ago, count in (newer, older)))
    assert services[WSUS]["automatic_success"] == kept
    assert services[WSUS]["last_success"]["age_s"] == newer[0]


def test_no_automatic_search_without_its_event():
    # A failure at that time found nothing, and a count that does not read is
    # unknown, never 0.
    services = _searches((3600, 25, WU, None), (3600, 26, WSUS, "x"))
    assert services[WU]["automatic_success"] is None
    assert services[WU]["last_failure"]["age_s"] == 3600
    assert services[WSUS]["automatic_success"] == {"age_s": 3600, "found": None}


@pytest.mark.parametrize(
    "date", [None, "garbage", "1601-01-01T00:00:00"], ids=["unset", "garbage", "never"]
)
def test_no_automatic_search_without_windows_date(date):
    services = _searches((3600, 26, WU, "4"), date=date)
    assert services[WU]["automatic_success"] is None
    assert services[WU]["last_success"] == {"age_s": 3600, "found": 4}


def test_an_unread_windows_date_leaves_the_events_read():
    inputs = _inputs()
    inputs["au_results"] = {"error": "com_error"}
    payload = _collect(inputs)
    assert payload["scans"]["automatic"] is None
    wsus, microsoft = payload["scans"]["events"]["services"]
    assert wsus["automatic_success"] is None
    assert microsoft["automatic_success"] is None
    assert microsoft["last_success"] == {"age_s": 355, "found": 1}


def test_the_failure_streak_starts_at_the_oldest_failure_since_the_last_success():
    # Value: protects=failure_streak_age_s is the age of the OLDEST failure
    # since the newest success, or of the oldest failure read when there is no
    # success (S-A5); fails_when=it keeps the newest failure, or counts one
    # older than the success; why_new=every other test and recorded scenario
    # has at most one failure before a success; seam=none; no_claim=none
    # beyond protects
    inputs = _inputs()
    wu_guid, wsus_guid = "{%s}" % WU, "{%s}" % WSUS
    inputs["operational"]["records"] = [
        _event(9, 25, _ago(30), errorCode="0x8024401c", serviceGuid=wsus_guid),
        _event(8, 25, _ago(60), errorCode="0x8024402c", serviceGuid=wu_guid),
        _event(7, 25, _ago(90), errorCode="0x8024401c", serviceGuid=wsus_guid),
        _event(6, 25, _ago(120), errorCode="0x8024402f", serviceGuid=wu_guid),
        _event(5, 25, _ago(150), errorCode="0x8024401c", serviceGuid=wsus_guid),
        _event(4, 26, _ago(180), updateCount="1", serviceGuid=wu_guid),
        _event(3, 25, _ago(240), errorCode="0x80072ee2", serviceGuid=wu_guid),
    ]
    wsus, microsoft = _collect(inputs)["scans"]["events"]["services"]
    assert microsoft["last_failure"] == {"age_s": 60, "hresult": "0x8024402C"}
    assert microsoft["last_success"] == {"age_s": 180, "found": 1}
    assert microsoft["failure_streak_age_s"] == 120
    assert microsoft["failures_24h"] == 3 and microsoft["successes_24h"] == 1
    # No success in the log: the streak runs from the oldest failure read.
    assert wsus["last_success"] is None
    assert wsus["last_failure"] == {"age_s": 30, "hresult": "0x8024401C"}
    assert wsus["failure_streak_age_s"] == 150
    assert wsus["failures_24h"] == 3


def test_caps_name_what_they_cut():
    inputs = _inputs()
    inputs["qfe"] = [
        {"id": f"KB{n:07d}", "description": "Update", "installed_on": "1/1/2026"}
        for n in range(wu.MAX_INSTALLED_KBS + 5)
    ] + [{"id": "KB0000001", "description": "dup", "installed_on": None}, {"id": None}]
    inputs["operational"] = {
        "records": [
            _event(
                n,
                26,
                "2026-12-18T18:00:00Z",
                updateCount="0",
                serviceGuid="{%08x-0000-0000-0000-000000000000}" % n,
            )
            for n in range(wu.MAX_SERVICES + 2)
        ],
        "truncated": True,
    }
    payload = _collect(inputs)
    assert len(payload["installed_kbs"]) == wu.MAX_INSTALLED_KBS
    assert payload["installed_kbs"][1]["description"] == "Update"
    assert len(payload["scans"]["events"]["services"]) == wu.MAX_SERVICES
    assert payload["truncated"] == {
        "installed_kbs": True,
        "scan_services": True,
        "scan_records": True,
    }


def test_a_qfe_row_without_an_id_makes_the_list_a_floor():
    # A row with no usable id cannot be shipped: the list no longer holds every
    # installed update, so it reads truncated and the server prunes nothing.
    inputs = _inputs()
    # An id over the cap is unreadable too: cut, two ids could merge into one.
    for unreadable in (None, "", 12, "KB" + "1" * wu.SHORT_MAX):
        inputs["qfe"] = [
            {"id": "KB5034439", "description": "Update", "installed_on": None},
            {"id": unreadable, "description": "Update", "installed_on": None},
        ]
        payload = _collect(inputs)
        assert [row["id"] for row in payload["installed_kbs"]] == ["KB5034439"]
        assert payload["truncated"]["installed_kbs"] is True
    inputs["qfe"] = [{"id": " KB" + "1" * (wu.SHORT_MAX - 2) + " "}]
    payload = _collect(inputs)
    assert payload["installed_kbs"][0]["id"] == "KB" + "1" * (wu.SHORT_MAX - 2)
    assert payload["truncated"]["installed_kbs"] is False


def test_the_operational_read_is_capped(monkeypatch):
    monkeypatch.setattr(wu, "MAX_RECORDS", 3)
    payload = _collect()
    assert payload["scans"]["events"]["records"] == 3
    assert payload["truncated"]["scan_records"] is True


def test_fit_budget_cuts_installed_kbs_from_its_end():
    payload = _collect()
    payload.pop("hash")
    # Measured as the synchronizer encodes it, with the payload hash's room.
    size = len(payload_json.encode(payload)) + wu.HASH_ROOM
    wu.fit_budget(payload, budget=size)
    assert payload["truncated"]["installed_kbs"] is False
    wu.fit_budget(payload, budget=size - 1)
    assert [row["id"] for row in payload["installed_kbs"]] == ["KB5011048"]
    assert payload["truncated"]["installed_kbs"] is True
    wu.fit_budget(payload, budget=10)
    assert payload["installed_kbs"] == []
    untouched = _collect()
    untouched.pop("hash")
    wu.fit_budget(untouched)
    assert untouched["truncated"]["installed_kbs"] is False
    untouched["installed_kbs"] = None
    assert wu.fit_budget(untouched, budget=1)["installed_kbs"] is None


# --- The reboot: null kept apart from false --------------------------------------------


def test_each_reboot_signal_is_null_when_unread_never_false():
    inputs = _inputs()
    inputs["system_info_reboot"] = {"error": "com_error"}
    inputs["keys"][wu.WU_REBOOT_REQUIRED] = {"error": "PermissionError"}
    inputs["computer_rename_pending"] = {"error": "OSError"}
    reboot = _collect(inputs)["reboot"]
    assert reboot["system_info"] is None
    assert reboot["wu_reboot_required"] is None
    assert reboot["wu_reboot_required_age_s"] is None
    assert reboot["computer_rename_pending"] is None
    # What was read still says so.
    assert reboot["cbs_reboot_pending"] is True
    assert reboot["pending_file_renames"] == 2


def test_reboot_null_when_every_read_failed():
    inputs = _inputs()
    for name in ("system_info_reboot", "computer_rename_pending"):
        inputs[name] = {"error": "x"}
    for path in (wu.WU_REBOOT_REQUIRED, wu.CBS_REBOOT_PENDING):
        inputs["keys"][path] = {"error": "x"}
    for name in wu.RENAME_VALUES:
        inputs["multi_sz"][wu.SESSION_MANAGER + "|" + name] = {"error": "x"}
    assert _collect(inputs)["reboot"] is None


def test_the_reboot_keys_read_true_with_their_ages():
    inputs = _inputs()
    inputs["keys"][wu.WU_REBOOT_REQUIRED] = {
        "exists": True,
        "last_write": CBS_FILETIME - 3600 * 10**7,
        "values": {},
    }
    inputs["system_info_reboot"] = True
    reboot = _collect(inputs)["reboot"]
    assert reboot["system_info"] is True
    assert reboot["wu_reboot_required"] is True
    assert reboot["wu_reboot_required_age_s"] == 3648


# --- The hash: clock identities, never ages ---------------------------------------------


def test_the_hash_moves_when_the_automatic_search_s_event_is_logged_late():
    # Windows can write a search's date before its event: a read in between
    # says null, and the next one must be sent.
    inputs = _inputs()
    late = _event(20, 41, "2026-12-13T21:14:27Z")
    inputs["operational"]["records"][-1] = late
    inputs["operational"]["records"].append(_event(1, 41, "2026-12-13T21:10:00Z"))
    before = _collect(inputs)
    late.update(event_id=26, data={"updateCount": "2", "serviceGuid": "{%s}" % WU})
    after = _collect(inputs)
    [_, was] = before["scans"]["events"]["services"]
    [_, now] = after["scans"]["events"]["services"]
    assert was["automatic_success"] is None
    assert now["automatic_success"]["found"] == 2
    assert after["hash"] != before["hash"]
    # Nothing else moved: this key alone changed the hash.
    now["automatic_success"] = None
    assert {**after, "hash": before["hash"]} == before


def test_the_hash_ignores_an_age_that_only_grew():
    inputs = _inputs()
    first = _collect(inputs)
    inputs["now"] = NOW + 30
    second = _collect(inputs)
    assert second["scans"]["automatic"] != first["scans"]["automatic"]
    assert second["hash"] == first["hash"]


@pytest.mark.parametrize(
    "change",
    [
        lambda i: i["au_results"].update(last_search="2026-12-18T09:00:00"),
        lambda i: i["keys"][wu.CBS_REBOOT_PENDING].update(
            last_write=CBS_FILETIME + 10**7
        ),
        lambda i: i["operational"]["records"].insert(
            0, _event(42, 41, "2026-12-18T18:36:00Z")
        ),
        lambda i: i["operational"]["records"].__setitem__(
            -1,
            _event(
                2,
                26,
                "2026-12-13T21:14:25.0Z",
                updateCount="2",
                serviceGuid="{%s}" % WU,
            ),
        ),
        # A cleared log restarts its RecordIds: the same id, another event.
        lambda i: i["operational"]["records"][0].update(time="2026-12-18T18:35:22.9Z"),
    ],
    ids=[
        "last_search_success_date",
        "key_last_write_time",
        "newest_record_id",
        "oldest_record_id",
        "record_ids_reused_after_a_clear",
    ],
)
def test_the_hash_moves_on_a_new_clock_identity(change):
    inputs = _inputs()
    before = _collect(inputs)["hash"]
    change(inputs)
    after = _collect(inputs)
    assert after["hash"] != before


def test_the_hash_moves_with_the_content():
    inputs = _inputs()
    before = _collect(inputs)["hash"]
    inputs["keys"][wu.CURRENT_VERSION]["values"]["UBR"] = 6100
    assert _collect(inputs)["hash"] != before


# --- The bounds ------------------------------------------------------------------------


def test_qfe_past_its_bound_is_null_and_the_rest_ships(monkeypatch):
    monkeypatch.setattr(wu, "QFE_TIMEOUT", 0.05)
    inputs = _inputs()
    release = threading.Event()
    backend = ReplayBackend(inputs)
    calls = []

    def slow_qfe():
        calls.append(1)
        release.wait(5)
        return []

    backend.qfe = slow_qfe
    payload = wu.collect(backend)
    assert payload["installed_kbs"] is None
    assert payload["os"]["ubr"] == 6019 and payload["reboot"] is not None
    # No second read while the abandoned one runs.
    assert wu.collect(backend)["installed_kbs"] is None
    assert calls == [1]
    release.set()
    wu._stalled_qfe.join(2)
    assert wu.collect(ReplayBackend(inputs))["installed_kbs"] is not None


def _fake_pythoncom():
    module = types.ModuleType("pythoncom")
    module.COINIT_MULTITHREADED = 0
    module.inits = []
    module.CoInitializeEx = lambda flags: module.inits.append(flags)
    module.CoUninitialize = lambda: module.inits.append("un")
    return module


def test_read_runs_one_pass_with_com_initialised():
    pythoncom = _fake_pythoncom()
    with patch.dict(sys.modules, {"pythoncom": pythoncom}):
        payload = wu.read(ReplayBackend(_inputs()))
    assert payload["status"] == "ok"
    assert pythoncom.inits == [0, "un"]


def test_read_past_its_bound_is_an_error_and_no_second_pass_starts(monkeypatch):
    monkeypatch.setattr(wu, "PASS_TIMEOUT", 0.05)
    release = threading.Event()
    started = []

    def slow_collect(backend, pending=False):
        started.append(1)
        release.wait(5)

    monkeypatch.setattr(wu, "collect", slow_collect)
    pythoncom = _fake_pythoncom()
    with patch.dict(sys.modules, {"pythoncom": pythoncom}):
        assert wu.read(ReplayBackend(_inputs())) == {
            "status": "error",
            "reason": "timeout",
            "manager": "windows_update",
        }
        assert wu.read(ReplayBackend(_inputs()))["reason"] == "timeout"
        assert started == [1]
        release.set()
        wu._stalled_pass.join(2)
        monkeypatch.setattr(
            wu, "collect", lambda backend, pending=False: {"status": "ok"}
        )
        assert wu.read(ReplayBackend(_inputs())) == {"status": "ok"}
    assert wu._stalled_pass is None


def test_read_builds_the_windows_backend(monkeypatch):
    seen = []
    monkeypatch.setattr(
        wu,
        "collect",
        lambda backend, pending=False: seen.append(backend) or {"status": "ok"},
    )
    with patch.dict(sys.modules, {"pythoncom": _fake_pythoncom()}):
        wu.read()
    assert isinstance(seen[0], wu.WindowsBackend)


# --- The pywin32 side -------------------------------------------------------------------


def _fake_modules():
    """pythoncom, win32com.client, win32evtlog, win32service and winreg."""
    win32com = types.ModuleType("win32com")
    client = types.ModuleType("win32com.client")
    win32com.client = client
    return {
        "pythoncom": _fake_pythoncom(),
        "win32com": win32com,
        "win32com.client": client,
        "win32evtlog": types.ModuleType("win32evtlog"),
        "win32service": types.ModuleType("win32service"),
        "winreg": types.ModuleType("winreg"),
    }


def test_available_needs_every_pywin32_module(monkeypatch):
    with patch.dict(sys.modules, _fake_modules()):
        assert wu.available() is True
    modules = _fake_modules()
    modules["win32evtlog"] = None
    with patch.dict(sys.modules, modules):
        assert wu.available() is False

    # A pywin32 DLL that does not initialise raises OSError, not ImportError:
    # still False, never an exception out of the capability probe.
    def broken(name):
        raise OSError("DLL load failed")

    monkeypatch.setattr(wu.importlib, "import_module", broken)
    assert wu.available() is False
    assert wu.probe_access()[0] is False


class FakeWinreg(types.ModuleType):
    HKEY_LOCAL_MACHINE = "HKLM"
    REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = (
        1,
        2,
        3,
        4,
        7,
        11,
    )

    def __init__(self, keys):
        super().__init__("winreg")
        self.keys = keys
        self.closed = []

    def OpenKey(self, root, path, reserved, access):
        assert (root, reserved, access) == ("HKLM", 0, 0x20019 | 0x0100)
        if path not in self.keys:
            raise FileNotFoundError(2, "missing")
        entry = self.keys[path]
        if entry == "denied":
            raise PermissionError(5, "denied")
        return path

    def QueryValueEx(self, handle, name):
        values = self.keys[handle]["values"]
        if name not in values:
            raise FileNotFoundError(2, "missing")
        return values[name]

    def QueryInfoKey(self, handle):
        return (0, len(self.keys[handle]["values"]), self.keys[handle]["last_write"])

    def CloseKey(self, handle):
        self.closed.append(handle)


def test_backend_key_reads_values_and_last_write():
    winreg = FakeWinreg(
        {
            "K": {
                "last_write": 7,
                "values": {
                    "Sz": ("v", 1),
                    "Exp": ("%x%", 2),
                    "Dw": (4, 4),
                    "Qw": (5, 11),
                    "Bin": (b"\x00", 3),
                    "Multi": (["a"], 7),
                },
            },
            "D": "denied",
        }
    )
    backend = wu.WindowsBackend()
    with patch.dict(sys.modules, {"winreg": winreg}):
        assert backend.key("K", ("Sz", "Exp", "Dw", "Qw", "Bin", "Multi", "Unset")) == {
            "exists": True,
            "last_write": 7,
            "values": {
                "Sz": "v",
                "Exp": "%x%",
                "Dw": 4,
                "Qw": 5,
                "Bin": None,
                "Multi": None,
            },
        }
        assert backend.key("Nope", ("x",)) == {"exists": False}
        with pytest.raises(PermissionError):
            backend.key("D", ())
    assert winreg.closed == ["K"]


def test_backend_computer_rename_pending():
    def winreg(active, pending):
        keys = {}
        if active is not None:
            keys[wu.ACTIVE_COMPUTER_NAME] = {
                "last_write": 1,
                "values": {"ComputerName": (active, 1)},
            }
        if pending is not None:
            keys[wu.COMPUTER_NAME] = {
                "last_write": 1,
                "values": {"ComputerName": (pending, 1)},
            }
        return FakeWinreg(keys)

    backend = wu.WindowsBackend()
    with patch.dict(sys.modules, {"winreg": winreg("RUNNER", "runner")}):
        assert backend.computer_rename_pending() is False
    with patch.dict(sys.modules, {"winreg": winreg("RUNNER", "FNPROBE1")}):
        assert backend.computer_rename_pending() is True
    with patch.dict(sys.modules, {"winreg": winreg("RUNNER", None)}):
        with pytest.raises(OSError):
            backend.computer_rename_pending()


class _Date:
    def __init__(self, *parts):
        self.year, self.month, self.day, self.hour, self.minute, self.second = parts


def test_backend_com_reads():
    modules = _fake_modules()
    results = types.SimpleNamespace(
        LastSearchSuccessDate=_Date(2026, 12, 13, 21, 14, 25),
        LastInstallationSuccessDate=_Date(1601, 1, 1, 0, 0, 0),
    )
    objects = {
        "Microsoft.Update.AutoUpdate": types.SimpleNamespace(Results=results),
        "Microsoft.Update.SystemInfo": types.SimpleNamespace(RebootRequired=1),
    }
    modules["win32com.client"].Dispatch = objects.__getitem__
    backend = wu.WindowsBackend()
    with patch.dict(sys.modules, modules):
        assert backend.au_results() == {
            "last_search": "2026-12-13T21:14:25",
            "last_install": "1601-01-01T00:00:00",
        }
        assert backend.system_info_reboot() is True


def test_backend_wuauserv_start():
    modules = _fake_modules()
    service = modules["win32service"]
    closed = []
    service.OpenSCManager = lambda machine, database, access: ("scm", access)
    service.OpenService = lambda scm, name, access: (name, access)
    service.QueryServiceConfig = lambda handle: (32, 4, 1)
    service.CloseServiceHandle = closed.append
    with patch.dict(sys.modules, modules):
        assert wu.WindowsBackend().wuauserv_start() == 4
    assert closed == [("wuauserv", 1), ("scm", 1)]


def _xml(record_id, event_id, when="2026-12-18T18:00:00.0Z"):
    return (
        f"<Event><System><EventID>{event_id}</EventID><TimeCreated SystemTime='{when}'/>"
        f"<EventRecordID>{record_id}</EventRecordID></System><EventData>"
        "<Data Name='updateCount'>1</Data></EventData></Event>"
    )


def test_backend_operational_reads_newest_first_and_caps():
    modules = _fake_modules()
    log = modules["win32evtlog"]
    log.EvtQueryChannelPath, log.EvtQueryReverseDirection, log.EvtRenderEventXml = (
        1,
        512,
        1,
    )
    queried = []
    batches = [[_xml(5, 26), "<Event>broken</Event>", _xml(4, 41)], [_xml(3, 26)], []]
    log.EvtQuery = (
        lambda path, flags, query: queried.append((path, flags, query)) or "q"
    )
    log.EvtNext = lambda handle, count: batches.pop(0)
    log.EvtRender = lambda event, flags: event
    with patch.dict(sys.modules, modules):
        answer = wu.WindowsBackend().operational(10)
    assert queried == [(wu.OPERATIONAL_LOG, 513, "*")]
    assert [r["record_id"] for r in answer["records"]] == [5, 4, 3]
    assert answer["records"][0]["data"] == {"updateCount": "1"}
    # A record that does not parse may be a search: the read is a floor.
    assert answer["truncated"] is True
    batches[:] = [[_xml(5, 26), _xml(4, 41)], []]
    with patch.dict(sys.modules, modules):
        answer = wu.WindowsBackend().operational(10)
    assert [r["record_id"] for r in answer["records"]] == [5, 4]
    assert answer["truncated"] is False
    batches[:] = [[_xml(n, 26) for n in range(9, 0, -1)], [_xml(0, 26)]]
    with patch.dict(sys.modules, modules):
        answer = wu.WindowsBackend().operational(2)
    assert [r["record_id"] for r in answer["records"]] == [9, 8]
    assert answer["truncated"] is True
    # An event that does not parse counts against the limit too.
    batches[:] = [["<Event>broken</Event>"] * 2 + [_xml(3, 26)], [_xml(2, 26)], []]
    with patch.dict(sys.modules, modules):
        answer = wu.WindowsBackend().operational(2)
    assert answer == {"records": [], "truncated": True}
    batches[:] = [["<Event>broken</Event>", _xml(3, 26)], []]
    with patch.dict(sys.modules, modules):
        answer = wu.WindowsBackend().operational(2)
    assert [r["record_id"] for r in answer["records"]] == [3]
    assert answer["truncated"] is True


def test_backend_qfe_initialises_com_in_its_thread():
    modules = _fake_modules()
    rows = [
        types.SimpleNamespace(
            HotFixID="KB1", Description="Update", InstalledOn="1/2/2026"
        )
    ]
    queries = []

    class Service:
        def ExecQuery(self, query):
            queries.append(query)
            return rows

    monikers = []
    modules["win32com.client"].GetObject = (
        lambda moniker: monikers.append(moniker) or Service()
    )
    with patch.dict(sys.modules, modules):
        assert wu.WindowsBackend().qfe() == [
            {"id": "KB1", "description": "Update", "installed_on": "1/2/2026"}
        ]
    assert monikers == [r"winmgmts:\\.\root\cimv2"]
    assert queries == [
        "SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering"
    ]
    assert modules["pythoncom"].inits == [0, "un"]


@pytest.mark.parametrize("fail", [False, True])
def test_backend_qfe_releases_every_com_reference_before_uninitialize(fail):
    # A Release after CoUninitialize is undefined behaviour: the service, the
    # query's result and its last row are gone before it, on an error too.
    modules = _fake_modules()
    pythoncom = modules["pythoncom"]
    alive = weakref.WeakSet()

    class Row:
        HotFixID, Description, InstalledOn = "KB1", "Update", None

        def __getattribute__(self, name):
            if fail and name == "InstalledOn":
                raise RuntimeError("com_error")
            return object.__getattribute__(self, name)

    class Rows:
        def __iter__(self):
            row = Row()
            alive.add(row)
            yield row

    class Service:
        def ExecQuery(self, query):
            rows = Rows()
            alive.add(rows)
            return rows

    def get_object(moniker):
        service = Service()
        alive.add(service)
        return service

    seen = []
    pythoncom.CoUninitialize = lambda: seen.append(len(alive))
    modules["win32com.client"].GetObject = get_object
    with patch.dict(sys.modules, modules):
        if fail:
            with pytest.raises(RuntimeError):
                wu.WindowsBackend().qfe()
        else:
            assert wu.WindowsBackend().qfe() == [
                {"id": "KB1", "description": "Update", "installed_on": None}
            ]
    assert seen == [0]


def test_backend_product_type_and_now(monkeypatch):
    monkeypatch.setattr(
        sys,
        "getwindowsversion",
        lambda: types.SimpleNamespace(product_type=2),
        raising=False,
    )
    backend = wu.WindowsBackend()
    assert backend.product_type() == 2
    assert abs(backend.now() - time.time()) < 5


class FakeAdvapi:
    """RegOpenKeyExW / RegQueryValueExW / RegCloseKey over a {name: bytes} map."""

    def __init__(self, values, open_rc=0, query_rc=None, kinds=None):
        self.values = values
        self.open_rc = open_rc
        self.query_rc = query_rc
        self.kinds = kinds or {}
        self.closed = 0

    def RegOpenKeyExW(self, root, path, options, access, handle):
        assert path == wu.SESSION_MANAGER and access == 0x20119
        return self.open_rc

    def RegQueryValueExW(self, handle, name, reserved, kind, data, size):
        if name not in self.values:
            return 2
        raw = self.values[name]
        if self.query_rc is not None and data is not None:
            return self.query_rc
        size._obj.value = len(raw)
        if kind is not None:
            kind._obj.value = self.kinds.get(name, wu.WindowsBackend.REG_MULTI_SZ)
        if data is not None:
            ctypes.memmove(data, raw, len(raw))
        return 0

    def RegCloseKey(self, handle):
        self.closed += 1


def test_backend_multi_sz_count_reads_the_raw_value():
    raw = "*1\\??\\C:\\a\0*1\\??\\C:\\b\0\0".encode("utf-16-le")
    advapi = FakeAdvapi({"PendingFileRenameOperations": raw})
    backend = wu.WindowsBackend()
    with patch.object(ctypes, "WinDLL", create=True, return_value=advapi):
        assert (
            backend.multi_sz_count(wu.SESSION_MANAGER, "PendingFileRenameOperations")
            == 2
        )
        assert (
            backend.multi_sz_count(wu.SESSION_MANAGER, "PendingFileRenameOperations2")
            is None
        )
    assert advapi.closed == 2
    with patch.object(
        ctypes, "WinDLL", create=True, return_value=FakeAdvapi({}, open_rc=5)
    ):
        with pytest.raises(OSError):
            backend.multi_sz_count(wu.SESSION_MANAGER, "PendingFileRenameOperations")
    failing = FakeAdvapi({"PendingFileRenameOperations": raw}, query_rc=5)
    with patch.object(ctypes, "WinDLL", create=True, return_value=failing):
        with pytest.raises(OSError):
            backend.multi_sz_count(wu.SESSION_MANAGER, "PendingFileRenameOperations")
    assert failing.closed == 1
    # Any type but REG_MULTI_SZ is unread (the signal null), never a count
    # made of its bytes: a REG_DWORD 1 is not one pending rename.
    dword = FakeAdvapi(
        {"PendingFileRenameOperations": (1).to_bytes(4, "little")},
        kinds={"PendingFileRenameOperations": 4},
    )
    with patch.object(ctypes, "WinDLL", create=True, return_value=dword):
        with pytest.raises(OSError, match="not REG_MULTI_SZ"):
            backend.multi_sz_count(wu.SESSION_MANAGER, "PendingFileRenameOperations")
    assert dword.closed == 1


# --- The capability probe ----------------------------------------------------------------


def test_probe_without_pywin32():
    with patch.object(wu, "available", return_value=False):
        assert wu.probe_access() == (False, "pywin32 not installed")


def test_probe_reads_the_registry_and_com(monkeypatch):
    calls = []

    class Backend:
        def key(self, path, names):
            calls.append(path)
            return {"exists": True, "values": {}, "last_write": 1}

        def au_results(self):
            calls.append("au")
            return {}

    monkeypatch.setattr(wu, "WindowsBackend", Backend)
    pythoncom = _fake_pythoncom()
    with patch.object(wu, "available", return_value=True), patch.dict(
        sys.modules, {"pythoncom": pythoncom}
    ):
        assert wu.probe_access() == (True, None)
    assert calls == [wu.CURRENT_VERSION, "au"]
    assert pythoncom.inits == [0, "un"]
    # N4: with the windows_update key off, no COM read (an AutoUpdate read
    # may demand-start a manual wuauserv); the registry open still runs.
    calls.clear()
    with patch.object(wu, "available", return_value=True), patch.dict(
        sys.modules, {"pythoncom": pythoncom}
    ):
        assert wu.probe_access(com=False) == (True, None)
    assert calls == [wu.CURRENT_VERSION]


def test_probe_failures(monkeypatch):
    class Missing:
        def key(self, path, names):
            return {"exists": False}

    monkeypatch.setattr(wu, "WindowsBackend", Missing)
    with patch.object(wu, "available", return_value=True), patch.dict(
        sys.modules, {"pythoncom": _fake_pythoncom()}
    ):
        available, reason = wu.probe_access()
    assert available is False and "CurrentVersion key missing" in reason


def test_probe_past_its_bound(monkeypatch):
    monkeypatch.setattr(wu, "PROBE_TIMEOUT", 0.05)
    release = threading.Event()

    class Slow:
        def key(self, path, names):
            release.wait(5)
            return {"exists": True}

        def au_results(self):
            return {}

    monkeypatch.setattr(wu, "WindowsBackend", Slow)
    with patch.object(wu, "available", return_value=True), patch.dict(
        sys.modules, {"pythoncom": _fake_pythoncom()}
    ):
        assert wu.probe_access() == (
            False,
            "Windows Update did not answer within 0.05s",
        )
        assert wu.probe_access() == (
            False,
            "an earlier Windows Update probe is still blocked",
        )
        release.set()
        wu._stalled_probe.join(2)
        assert wu.probe_access() == (True, None)


def test_dry_run_payload(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: False)
    assert wu.dry_run_payload() == {
        "status": "unavailable",
        "manager": "windows_update",
    }
    monkeypatch.setattr(wu, "available", lambda: True)
    monkeypatch.setattr(wu, "read", lambda pending=False: {"status": "ok"})
    assert wu.dry_run_payload() == {"status": "ok"}


# --- The worker ------------------------------------------------------------------------------


def _worker(send=None):
    return wu.WindowsUpdateWorker(send or MagicMock(return_value={"status": "ok"}))


def test_worker_is_the_apt_state_skeleton_under_its_own_name():
    worker = _worker()
    assert isinstance(worker, AptStateWorker)
    assert worker.name == "windows-update"
    assert worker.daemon


def test_worker_wakes_on_the_windows_update_key_only():
    worker = _worker()
    worker.update({"apt": True}, True)
    assert not worker._enabled and not worker._wake.is_set()
    worker.update({"windows_update": True}, False)
    assert worker._enabled and worker._wake.is_set() and worker._wakes == 1
    worker._wake.clear()
    worker.update({"windows_update": True, "apt_state_hash": "h"}, False)
    assert worker._wakes == 1 and not worker._wake.is_set()
    assert worker._config == {"windows_update": True, "apt_state_hash": "h"}
    worker.update({}, False)
    assert not worker._enabled
    # Value: protects=a key turned off then on again reads at once (the
    # schedule reset and a wake), not an hour after the last read;
    # fails_when=the re-enable leaves _next_run or the wake count alone;
    # why_new=the lines above enable only once; seam=none; no_claim=the
    # thread's own wait (AptStateWorker.run, tested with apt)
    worker._next_run = time.monotonic() + 3600
    worker.update({"windows_update": True}, False)
    assert worker._enabled and worker._next_run == 0.0
    assert worker._wakes == 2 and worker._wake.is_set()


def test_worker_unavailable_once_a_day(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: False)
    worker = _worker()
    worker.update({"windows_update": True}, False)
    assert worker.message(worker._config, False) == {
        "status": "unavailable",
        "manager": "windows_update",
    }
    worker._unavailable_sent_at = time.monotonic()
    assert worker.message(worker._config, False) is None
    worker._unavailable_sent_at = time.monotonic() - wu.UNAVAILABLE_INTERVAL - 1
    assert worker.message(worker._config, False)["status"] == "unavailable"


def test_worker_unavailable_only_while_requested(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: False)
    worker = _worker()
    # Switched off (or never on): nothing, not even the unavailable message.
    assert worker.message({}, False) is None
    worker.update({"windows_update": True}, False)
    worker._stop_event.set()
    assert worker.message(worker._config, False) is None
    assert worker._unavailable_sent_at is None


def test_worker_switched_off_during_the_availability_check(monkeypatch):
    worker = _worker()
    worker.update({"windows_update": True}, False)

    def off_then_unavailable():
        worker.update({}, False)
        return False

    monkeypatch.setattr(wu, "available", off_then_unavailable)
    assert worker.message({"windows_update": True}, False) is None
    assert worker._unavailable_sent_at is None


def test_worker_messages(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: True)
    payload = _collect()
    monkeypatch.setattr(wu, "read", lambda pending=False: copy.deepcopy(payload))
    worker = _worker()
    worker._unavailable_sent_at = 1.0
    config = {"windows_update": True}
    worker.update(config, False)
    assert worker.message(config, False) == payload
    assert worker._unavailable_sent_at is None
    stored = {"windows_update": True, "apt_state_hash": payload["hash"]}
    assert worker.message(stored, False) == {
        "hash": payload["hash"],
        "unchanged": True,
        "manager": "windows_update",
    }
    error = {"status": "error", "reason": "timeout", "manager": "windows_update"}
    monkeypatch.setattr(wu, "read", lambda pending=False: dict(error))
    assert worker.message(stored, False) == error


def test_worker_posts_nothing_once_switched_off_or_stopped(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: True)
    worker = _worker()

    def read_then_off(pending=False):
        worker.update({}, False)
        return {"status": "ok", "hash": "h"}

    monkeypatch.setattr(wu, "read", read_then_off)
    worker.update({"windows_update": True}, False)
    assert worker.message({"windows_update": True}, False) is None
    monkeypatch.setattr(wu, "read", lambda pending=False: {"status": "ok", "hash": "h"})
    worker.update({"windows_update": True}, False)
    worker.stop()
    assert worker.message({"windows_update": True}, False) is None


def test_worker_cycle_posts_and_never_commits_the_dpkg_cursor(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: True)
    monkeypatch.setattr(
        wu,
        "read",
        lambda pending=False: {
            "status": "ok",
            "hash": "h",
            "manager": "windows_update",
        },
    )
    send = MagicMock(return_value={"status": "ok", "dpkg_events": "stored"})
    worker = _worker(send)
    worker._dpkg_log = MagicMock(more=False)
    worker.update({"windows_update": True}, False)
    assert worker.cycle({"windows_update": True}, False) is True
    send.assert_called_once_with(
        {"status": "ok", "hash": "h", "manager": "windows_update"}
    )
    worker._dpkg_log.commit.assert_not_called()


def test_worker_thread_reads_and_stops(monkeypatch):
    monkeypatch.setattr(wu, "available", lambda: True)
    sent = threading.Event()
    monkeypatch.setattr(
        wu,
        "read",
        lambda pending=False: {
            "status": "ok",
            "hash": "h",
            "manager": "windows_update",
        },
    )
    worker = _worker(lambda message: sent.set() or {"status": "ok"})
    worker.start()
    try:
        worker.update({"windows_update": True}, False)
        assert sent.wait(5)
    finally:
        worker.stop()
        worker.join(5)
    assert not worker.is_alive()


def test_replay_backend_surfaces_recorded_errors():
    backend = ReplayBackend({"au_results": {"error": "com_error"}})
    with pytest.raises(ReplayError):
        backend.au_results()
