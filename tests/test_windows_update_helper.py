"""The Windows Update helper, `--windows-update-snapshot` (WIN.3): its
conversions over searches recorded as SYSTEM on Server 2022 and 2025, its
schedule, its watchdog and its writes."""

import ctypes
import json
import sys
import threading
import time
import types
from datetime import datetime, timezone
from decimal import Decimal
from unittest.mock import MagicMock, patch

import pytest

from fivenines_agent import windows_update_common as common
from fivenines_agent import windows_update_files as files
from fivenines_agent import windows_update_helper as helper
from tests.windows_update_files_fake import FakeApi
from tests.windows_update_helper_replay import (
    HIDDEN,
    PENDING,
    Collection,
    FakeComError,
    Object,
    RecordedCom,
    RecordedUpdate,
    load,
    recorded_com,
)


S2022 = load("server2022")
S2025 = load("server2025")
NOW = 1766400000.0
DEFENDER = {
    "update_id": "e4f5eb5c-650d-416a-ba4b-dcb9d640bcf7",
    "revision": 200,
    "kb": ["KB4052623"],
    "title": "Update for Microsoft Defender Antivirus antimalware platform - KB4052623 "
    "(Version 4.18.26110.10) - Current Channel (Broad)",
    "categories": [
        {
            "id": "e0789628-ce08-4437-be74-2495b842f43b",
            "name": "Definition Updates",
            "type": "UpdateClassification",
        },
        {
            "id": "8c3fcc84-7410-4a95-8b89-a166a0190486",
            "name": "Microsoft Defender Antivirus",
            "type": "Product",
        },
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


class Clock:
    def __init__(self, start=0.0, step=0.0):
        self.value = start
        self.step = step

    def __call__(self):
        self.value += self.step
        return self.value


class Events:
    def __init__(self):
        self.lines = []

    def info(self, event_id, message):
        self.lines.append(("info", event_id, message))

    def warning(self, event_id, message):
        self.lines.append(("warning", event_id, message))

    def error(self, event_id, message):
        self.lines.append(("error", event_id, message))


class NoWatchdog:
    def __init__(self):
        self.phases = []

    def phase(self, name, budget, on_timeout=None):
        self.phases.append((name, budget))


def directory(api=None):
    d = files.HelperDirectory(api or FakeApi(), write=True, sleep=lambda _: None)
    d.open()
    return d


def written(api):
    return json.loads(api.file("snapshot.json"))


# --- Late-bound COM ---------------------------------------------------------------


class PyIDispatch:
    """Named as pythoncom's type, which `wrap` tells apart by name."""

    def __init__(self, properties):
        self.properties = properties
        self.invokes = []

    def GetIDsOfNames(self, name):
        return name

    def Invoke(self, dispid, lcid, flags, result, *args):
        self.invokes.append((dispid, flags, result, args))
        if flags == helper.DISPATCH_PROPERTYPUT:
            self.properties[dispid] = args[0]
            return None
        if dispid == 0:
            return self.properties["items"][args[0]]
        answer = self.properties[dispid]
        return answer(*args) if callable(answer) else answer


def test_late_binding_calls_idispatch_by_name():
    child = PyIDispatch({"Name": "child"})
    disp = PyIDispatch(
        {
            "Count": 3,
            "items": ["a", child, "c"],
            "Child": child,
            "Search": lambda c: "found " + c,
        }
    )
    late = helper.Late(disp)
    assert late.get("Count") == 3
    items = late.items()
    assert items[0] == "a" and items[2] == "c"
    assert isinstance(items[1], helper.Late) and items[1]._disp is child
    assert late.items(2)[0] == "a" and len(late.items(2)) == 2
    assert late.get("Child").get("Name") == "child"
    assert late.call("Search", "x") == "found x"
    late.put("Online", True)
    assert disp.properties["Online"] is True
    assert (
        0,
        helper.DISPATCH_PROPERTYGET | helper.DISPATCH_METHOD,
        True,
        (0,),
    ) in disp.invokes
    assert ("Search", helper.DISPATCH_METHOD, True, ("x",)) in disp.invokes
    assert ("Online", helper.DISPATCH_PROPERTYPUT, False, (True,)) in disp.invokes


def test_com_creates_a_session_per_searcher():
    searcher = PyIDispatch({})
    session = PyIDispatch({"CreateUpdateSearcher": searcher})
    pythoncom = types.SimpleNamespace(
        CLSCTX_INPROC_SERVER=1,
        CLSCTX_LOCAL_SERVER=4,
        IID_IDispatch="IDispatch",
        COINIT_MULTITHREADED=0,
        CoCreateInstance=MagicMock(return_value=session),
        CoInitializeEx=MagicMock(),
        CoUninitialize=MagicMock(),
    )
    pywintypes = types.SimpleNamespace(
        IID=lambda progid: ("IID", progid), com_error=FakeComError
    )
    com = helper.Com(pythoncom, pywintypes)
    assert com.com_error is FakeComError
    late = com.searcher(True)
    assert late._disp is searcher
    pythoncom.CoCreateInstance.assert_called_once_with(
        ("IID", "Microsoft.Update.Session"), None, 5, "IDispatch"
    )
    assert session.properties["ClientApplicationID"] == helper.CLIENT_ID
    assert searcher.properties["Online"] is True
    com.initialize()
    pythoncom.CoInitializeEx.assert_called_once_with(0)
    com.uninitialize()
    pythoncom.CoUninitialize.assert_called_once()


@pytest.mark.parametrize(
    "error, hresult",
    [
        (
            FakeComError(
                -2147352567,
                "Exception occurred.",
                (0, None, None, None, 0, -2145091564),
                None,
            ),
            "0x80248014",
        ),
        (
            FakeComError(
                -2147352567, "Exception occurred.", (0, None, None, None, 0, 0), None
            ),
            "0x80020009",
        ),
        (FakeComError(-2147352567, "Exception occurred.", None, None), "0x80020009"),
        (FakeComError(-2147352567), "0x80020009"),
        (FakeComError(-2147024891, "Access is denied.", None, None), "0x80070005"),
        (FakeComError("text"), None),
        (FakeComError(), None),
        (FakeComError(True), None),
    ],
)
def test_hresult_of_reads_the_servers_scode(error, hresult):
    assert helper.hresult_of(error) == hresult


# --- One update, from the recorded searches -----------------------------------------


def test_the_recorded_defender_update_converts_field_by_field():
    record = S2025["after_online_pending"]["updates"][0]
    assert helper.update_record(RecordedUpdate(record)) == DEFENDER
    common.check_update(DEFENDER)


def test_every_recorded_update_converts_to_the_schema():
    seen = []
    for fixture in (S2022, S2025):
        for name, run in fixture.items():
            for record in run.get("updates", []) if isinstance(run, dict) else []:
                row = helper.update_record(RecordedUpdate(record))
                common.check_update(row)
                seen.append(row)
    assert len(seen) == 17
    severities = {row["msrc_severity"] for row in seen}
    assert {"Critical", "Important", None} <= severities
    assert {row["reboot_behavior"] for row in seen} >= {
        "never_reboots",
        "can_request_reboot",
    }
    assert all(row["kb"] and row["kb"][0].startswith("KB") for row in seen)


def _update(**properties):
    base = {
        "Identity": Object(
            {"UpdateID": "{E4F5EB5C-650D-416A-BA4B-DCB9D640BCF7}", "RevisionNumber": 1}
        ),
        "KBArticleIDs": Collection(["5143584", "KB5143580"]),
        "Categories": Collection(
            [
                Object(
                    {
                        "CategoryID": "0fa1201d-4330-4fa8-8ae9-b877473b6441",
                        "Name": "Security Updates",
                        "Type": "UpdateClassification",
                    }
                )
            ]
        ),
        "Title": "t",
        "MsrcSeverity": "Important",
        "Type": 2,
        "InstallationBehavior": Object({"RebootBehavior": 1}),
        "IsDownloaded": True,
        "IsMandatory": True,
        "BrowseOnly": False,
        "AutoSelectOnWebSites": False,
        "Deadline": datetime(2026, 12, 25, tzinfo=timezone.utc),
        "MaxDownloadSize": Decimal("12.0"),
    }
    base.update(properties)
    return Object(base)


def test_update_record_fields_and_cuts():
    row = helper.update_record(_update())
    assert row["update_id"] == "e4f5eb5c-650d-416a-ba4b-dcb9d640bcf7"
    assert row["kb"] == ["KB5143584", "KB5143580"] and row["cut"] is False
    assert (
        row["type"] == "driver" and row["reboot_behavior"] == "always_requires_reboot"
    )
    assert row["deadline"] == datetime(2026, 12, 25, tzinfo=timezone.utc).timestamp()
    assert row["max_download_bytes"] == 12
    # More KBs than the cap, a KB that is not one, the same KB twice.
    many = helper.update_record(
        _update(KBArticleIDs=Collection([str(n) for n in range(20)]))
    )
    assert len(many["kb"]) == common.MAX_KBS and many["cut"] is True
    odd = helper.update_record(_update(KBArticleIDs=Collection(["12", "12", "x1", 7])))
    assert odd["kb"] == ["KB12"] and odd["cut"] is True
    # Past the 10 digits the reader takes, a KB is cut, never written.
    long = helper.update_record(_update(KBArticleIDs=Collection(["12345678901", "1"])))
    assert long["kb"] == ["KB1"] and long["cut"] is True
    categories = helper.update_record(
        _update(
            Categories=Collection(
                [
                    Object({"CategoryID": None, "Name": str(n), "Type": "Product"})
                    for n in range(9)
                ]
            )
        )
    )
    assert (
        len(categories["categories"]) == common.MAX_CATEGORIES
        and categories["cut"] is True
    )


def test_update_record_unreadable_fields():
    error = FakeComError(-2147352567)
    row = helper.update_record(
        _update(
            KBArticleIDs=error,
            Categories=error,
            Title=error,
            MsrcSeverity="",
            Type=9,
            InstallationBehavior=error,
            IsDownloaded=1,
            Deadline="soon",
            MaxDownloadSize=Decimal("NaN"),
        )
    )
    assert row["kb"] == [] and row["categories"] == [] and row["cut"] is True
    assert row["title"] is None and row["msrc_severity"] is None
    assert (
        row["type"] is None
        and row["reboot_behavior"] is None
        and row["downloaded"] is None
    )
    assert row["deadline"] is None and row["max_download_bytes"] is None
    common.check_update(row)
    one_name = helper.update_record(
        _update(
            Categories=Collection(
                [Object({"CategoryID": None, "Name": "n", "Type": error})]
            )
        )
    )
    assert one_name["categories"] == [{"id": None, "name": "n", "type": None}]


@pytest.mark.parametrize(
    "category_id, shipped",
    [
        ("0FA1201D-4330-4FA8-8AE9-B877473B6441", True),
        ("{0fa1201d-4330-4fa8-8ae9-b877473b6441}", True),
        (FakeComError(-2147352567), False),
        ("Security Updates", False),
        ("", False),
        (None, False),
        (7, False),
    ],
)
def test_update_record_category_id(category_id, shipped):
    """The id is what tells a category (Microsoft documents the name as
    localized): read lowercased, null when unread or not a GUID, which
    leaves the name, the type and `cut` as they are."""
    row = helper.update_record(
        _update(
            Categories=Collection(
                [
                    Object(
                        {
                            "CategoryID": category_id,
                            "Name": "Security Updates",
                            "Type": "UpdateClassification",
                        }
                    )
                ]
            )
        )
    )
    assert row["categories"] == [
        {
            "id": "0fa1201d-4330-4fa8-8ae9-b877473b6441" if shipped else None,
            "name": "Security Updates",
            "type": "UpdateClassification",
        }
    ]
    assert row["cut"] is False
    common.check_update(row)


class Stamp:
    def __init__(self, value):
        self.value = value

    def timestamp(self):
        if isinstance(self.value, BaseException):
            raise self.value
        return self.value


@pytest.mark.parametrize(
    "value, epoch",
    [
        (Stamp(5.0), 5.0),
        (Stamp(OverflowError()), None),
        (Stamp(float("nan")), None),
        (Stamp(1e13), None),
        (None, None),
    ],
)
def test_epoch(value, epoch):
    assert helper._epoch(value) == epoch


@pytest.mark.parametrize(
    "value, size",
    [(Decimal("5"), 5), (-1, None), (2**63, None), ("x", None), (None, None)],
)
def test_size(value, size):
    assert helper._size(value) == size


def test_an_update_without_identity_is_left_out_and_flagged():
    for identity in (
        FakeComError(-1),
        Object({"UpdateID": "nope", "RevisionNumber": 1}),
        Object(
            {"UpdateID": "e4f5eb5c-650d-416a-ba4b-dcb9d640bcf7", "RevisionNumber": True}
        ),
        Object(
            {
                "UpdateID": "e4f5eb5c-650d-416a-ba4b-dcb9d640bcf7",
                "RevisionNumber": 2**31,
            }
        ),
    ):
        assert helper.update_record(_update(Identity=identity)) is None
    rows, truncated = helper._rows([_update(), _update(Identity=FakeComError(-1))], 5)
    assert len(rows) == 1 and truncated is True
    rows, truncated = helper._rows([_update()] * 3, 2)
    assert len(rows) == 2 and truncated is True


# --- The searches ----------------------------------------------------------------------


def test_cached_search_on_server_2025():
    com = recorded_com(S2025, "after_online_pending", "after_online_hidden")
    search = helper.cached_search(com, Clock(step=0.5))
    assert search == {
        "outcome": "ok",
        "duration_s": 0.5,
        "updates": [DEFENDER],
        "hidden": [],
        "truncated": {"updates": False, "hidden": False},
    }
    assert com.searches == [(PENDING, False), (HIDDEN, False)]
    common.check_search(search)


def test_cached_search_after_an_administrator_hid_the_update():
    search = helper.cached_search(
        recorded_com(S2025, "after_hide_pending", "after_hide_hidden"), Clock()
    )
    assert search["updates"] == [] and search["hidden"] == [DEFENDER]


def test_cold_cached_search_on_server_2022_fails_with_the_servers_hresult():
    search = helper.cached_search(
        recorded_com(S2022, "cold_pending", "cold_hidden"), Clock(step=1.469)
    )
    assert search == {
        "outcome": "error",
        "reason": "search_failed",
        "hresult": "0x80248014",
        "duration_s": 1.469,
    }
    common.check_search(search)


def test_cached_search_caps_its_lists():
    run = {
        "updates": [S2025["after_online_pending"]["updates"][0]] * 3,
        "searcher_after": {},
    }
    com = RecordedCom({(PENDING, False): [run], (HIDDEN, False): [run]})
    with patch.object(common, "MAX_UPDATES", 2), patch.object(common, "MAX_HIDDEN", 1):
        search = helper.cached_search(com, Clock())
    assert len(search["updates"]) == 2 and len(search["hidden"]) == 1
    assert search["truncated"] == {"updates": True, "hidden": True}


def test_cached_search_that_succeeded_with_errors_marks_both_lists_truncated():
    # Its rows are real but not all of them: the server must not prune.
    partial = dict(S2025["after_online_pending"], result_code=3)
    com = RecordedCom(
        {(PENDING, False): [partial], (HIDDEN, False): [S2025["after_online_hidden"]]}
    )
    search = helper.cached_search(com, Clock())
    assert search["outcome"] == "ok" and search["updates"] == [DEFENDER]
    assert search["truncated"] == {"updates": True, "hidden": True}
    common.check_search(search)


@pytest.mark.parametrize("code", [4, 5, 0, None])
@pytest.mark.parametrize("which", ["pending", "hidden"])
def test_cached_search_whose_result_code_is_a_failure_fails(code, which):
    failed = {"updates": [], "searcher_after": {}, "result_code": code}
    runs = {
        (PENDING, False): [
            failed if which == "pending" else S2025["after_online_pending"]
        ],
        (HIDDEN, False): [failed],
    }
    search = helper.cached_search(RecordedCom(runs), Clock(step=2))
    assert search == {
        "outcome": "error",
        "reason": "search_failed",
        "hresult": "0x80004005",
        "duration_s": 2,
    }
    common.check_search(search)


@pytest.mark.parametrize("code", [3, 4, 5, None])
def test_online_check_whose_result_code_is_not_succeeded_is_an_error(code):
    run = dict(S2025["online"], result_code=code)
    check = helper.online_check(
        RecordedCom({(PENDING, True): [run]}), "microsoft", lambda: NOW, Clock()
    )
    assert check["outcome"] == "error" and check["hresult"] == "0x80004005"
    assert check["found"] is None
    common.check_check(check)


def test_online_check_finds_what_the_service_offers():
    check = helper.online_check(
        recorded_com(S2025, [], [], "online"),
        "microsoft",
        lambda: NOW,
        Clock(step=18.4),
    )
    assert check["outcome"] == "ok" and check["found"] == 1 and check["hresult"] is None
    assert check["service_id"] is None  # the zero GUID the searcher keeps
    assert check["server_selection"] == 0 and check["duration_s"] == 18.4
    assert check["checked_at"] == NOW and check["source_key"] == "microsoft"
    assert len(check["run_id"]) == 32
    common.check_check(check)
    assert (
        helper.online_check(
            recorded_com(S2022, [], [], "online"), "microsoft", lambda: NOW, Clock()
        )["found"]
        == 0
    )


def test_online_check_against_a_dead_wsus():
    check = helper.online_check(
        recorded_com(S2025, [], [], "online_dead_wsus"),
        WSUS,
        lambda: NOW,
        Clock(step=10.375),
    )
    assert (
        check["outcome"] == "error"
        and check["hresult"] == "0x80240438"
        and check["found"] is None
    )
    assert check["source_key"] == WSUS
    common.check_check(check)


WSUS = common.wu_server("http://127.0.0.1:8530")["key"]


def test_online_check_odd_answers():
    run = {
        "updates": [],
        "searcher_after": {
            "ServiceID": {"value": "{3DA21691-E39D-4DA6-8A4B-B43877BCB1B7}"},
            "ServerSelection": {"value": 9},
        },
    }
    check = helper.online_check(
        RecordedCom({(PENDING, True): [run]}), "microsoft", lambda: NOW, Clock()
    )
    assert check["service_id"] == "3da21691-e39d-4da6-8a4b-b43877bcb1b7"
    assert check["server_selection"] is None
    # A count that is not one reads 0 found; an error without an HRESULT E_FAIL.
    weird = RecordedCom(
        {
            (PENDING, True): [
                lambda: Object({"Updates": Object({"Count": "many"}), "ResultCode": 2})
            ]
        }
    )
    assert helper.online_check(weird, "microsoft", lambda: NOW, Clock())["found"] == 0

    def no_code():
        raise FakeComError("broken")

    failed = helper.online_check(
        RecordedCom({(PENDING, True): [no_code]}), "microsoft", lambda: NOW, Clock()
    )
    assert failed["outcome"] == "error" and failed["hresult"] == "0x80004005"

    class NoSearcher(RecordedCom):
        def searcher(self, online):
            raise FakeComError(-2147221164)  # REGDB_E_CLASSNOTREG

    none = helper.online_check(NoSearcher({}), "microsoft", lambda: NOW, Clock())
    assert (
        none["hresult"] == "0x80040154"
        and none["service_id"] is None
        and none["server_selection"] is None
    )


def test_timeouts():
    assert helper.timed_out_search(120.0004) == {
        "outcome": "error",
        "reason": "timeout",
        "hresult": None,
        "duration_s": 120.0,
    }
    check = helper.timed_out_check("microsoft", NOW, 600.2)
    assert check["outcome"] == "error" and check["hresult"] == helper.TIMEOUT_HRESULT
    common.check_check(check)


# --- The schedule ---------------------------------------------------------------------


def test_check_due():
    day = helper.DAY
    midnight = 1766361600.0  # 2026-12-22T00:00:00Z
    offset = 3600 * 5
    assert helper.check_due(None, offset, midnight)
    last = {"checked_at": midnight + offset + 600}
    assert not helper.check_due(last, offset, midnight + offset + 3000)
    assert not helper.check_due(last, offset, midnight + day + offset - 1)
    assert helper.check_due(last, offset, midnight + day + offset)
    assert helper.check_due(last, offset, midnight + 5 * day)
    # A first check just before the offset: the next is a day later, not an hour.
    early = {"checked_at": midnight + offset - 1800}
    assert not helper.check_due(early, offset, midnight + offset + 60)
    assert helper.check_due(early, offset, midnight + day + offset + 60)
    # A check dated ahead of the clock (the clock moved back) runs again.
    assert helper.check_due({"checked_at": midnight + 3600}, offset, midnight)
    assert not helper.check_due({"checked_at": midnight + 60}, offset, midnight)


def test_read_offset_draws_once_and_keeps_it():
    api = FakeApi()
    d = directory(api)
    assert helper.read_offset(d, draw=lambda: 1234) == 1234
    assert json.loads(api.file("schedule.json")) == {"format": 1, "offset_s": 1234}
    assert helper.read_offset(d, draw=lambda: 99) == 1234
    for bad in (
        b"[]",
        b"{}",
        b'{"format":1,"offset_s":86400}',
        b'{"format":2,"offset_s":5}',
        b"not json",
        b'{"offset_s":5,"format":1}',
    ):
        api.helper.entries["schedule.json"].data = bad
        assert helper.read_offset(d, draw=lambda: 7) == 7
    api.fail["rename"] = OSError(5, "denied")
    api.helper.entries["schedule.json"].data = b"broken"
    assert helper.read_offset(d, draw=lambda: 8) == 8
    del api.fail["rename"]
    assert 0 <= helper.read_offset(directory(FakeApi())) < helper.DAY


def test_read_previous():
    api = FakeApi()
    d = directory(api)
    assert helper.read_previous(d) is None
    api.add_file("snapshot.json", b"{")
    assert helper.read_previous(d) is None
    value = helper.snapshot(
        "microsoft",
        helper.timed_out_search(1),
        helper.timed_out_check("microsoft", NOW, 1),
        NOW,
    )
    api.helper.entries["snapshot.json"].data = helper.encode_snapshot(value)
    assert helper.read_previous(d) == value["check"]
    value["format"] = 9
    api.helper.entries["snapshot.json"].data = helper.encode_snapshot(value)
    assert helper.read_previous(d) is None


def test_read_source():
    class Winreg:
        HKEY_LOCAL_MACHINE = "HKLM"
        KEY_READ = 1
        KEY_WOW64_64KEY = 2
        REG_DWORD, REG_QWORD, REG_SZ, REG_EXPAND_SZ, REG_BINARY = 4, 11, 1, 2, 3

        def __init__(self, values, missing=()):
            self.values = values
            self.missing = missing
            self.closed = 0

        def OpenKey(self, root, path, reserved, access):
            assert root == "HKLM" and access == 3
            if path in self.missing:
                raise FileNotFoundError(path)
            return path

        def QueryValueEx(self, handle, name):
            if (handle, name) not in self.values:
                raise FileNotFoundError(name)
            return self.values[(handle, name)]

        def CloseKey(self, handle):
            self.closed += 1

    wsus = {
        (common.POLICY, "WUServer"): ("http://127.0.0.1:8530", 1),
        (common.POLICY_AU, "UseWUServer"): (1, 4),
    }
    assert helper.read_source(Winreg(wsus)) == WSUS
    assert helper.read_source(Winreg({})) == "microsoft"
    assert helper.read_source(Winreg(wsus, missing=(common.POLICY_AU,))) == "microsoft"
    binary = dict(wsus)
    binary[(common.POLICY_AU, "UseWUServer")] = (b"\1", 3)
    assert helper.read_source(Winreg(binary)) == "microsoft"


# --- The snapshot's bound --------------------------------------------------------------


def test_encode_snapshot_cuts_hidden_then_pending():
    row = dict(DEFENDER)
    search = {
        "outcome": "ok",
        "duration_s": 1.0,
        "updates": [dict(row) for _ in range(10)],
        "hidden": [dict(row) for _ in range(10)],
        "truncated": {"updates": False, "hidden": False},
    }
    value = helper.snapshot("microsoft", search, None, NOW)
    whole = len(helper.encode_snapshot(json.loads(json.dumps(value))))
    one = len(json.dumps(row, separators=(",", ":")))
    data = helper.encode_snapshot(json.loads(json.dumps(value)), whole - one)
    cut = json.loads(data)
    assert len(cut["search"]["hidden"]) == 9 and len(cut["search"]["updates"]) == 10
    assert cut["search"]["truncated"] == {"updates": False, "hidden": True}
    data = helper.encode_snapshot(json.loads(json.dumps(value)), whole - 15 * one)
    cut = json.loads(data)
    assert cut["search"]["hidden"] == [] and len(cut["search"]["updates"]) < 10
    assert cut["search"]["truncated"] == {"updates": True, "hidden": True}
    common.check_snapshot(cut)
    with pytest.raises(ValueError):
        helper.encode_snapshot(json.loads(json.dumps(value)), 50)
    assert data.isascii()


# --- The run -----------------------------------------------------------------------------


def _run(com, api=None, now=NOW, source="microsoft", watchdog=None):
    api = api or FakeApi()
    events = Events()
    watchdog = watchdog or NoWatchdog()
    # The test process may have loaded win32com (other tests import it on a
    # Windows runner); the helper's own process is the E2E's to read.
    with patch.object(helper, "win32com_loaded", return_value=""):
        code = helper.run(
            com, directory(api), source, events, watchdog, lambda: now, Clock(step=0.25)
        )
    return code, api, events, watchdog


class WritesApi(FakeApi):
    """A FakeApi that keeps every snapshot.json the run renamed into place."""

    def __init__(self):
        super().__init__()
        self.snapshots = []

    def rename(self, *args, **kwargs):
        before = self.file("snapshot.json")
        result = super().rename(*args, **kwargs)
        after = self.file("snapshot.json")
        if after != before:
            self.snapshots.append(json.loads(after))
        return result


def _first_run_2025():
    """A first run in the order the runner recorded it: the data store is
    empty before the online check, which finds one update."""
    return recorded_com(
        S2025,
        ["cold_pending", "after_online_pending"],
        ["cold_hidden", "after_online_hidden"],
    )


# Value: protects=the lists written beside an online check that succeeded were read after it; fails_when=the run keeps, or writes even for a moment, the lists read before the check: the update it found then reads as not offered; why_new=the first-run test served the later answer to the earlier search; seam=recorded COM answers; no_claim=an update hidden or shown between the two cached searches
def test_no_snapshot_holds_a_successful_check_beside_earlier_lists():
    api = WritesApi()
    _run(_first_run_2025(), api)
    assert [(s["check"], s["search"]["updates"]) for s in api.snapshots] == [
        (None, []),
        (written(api)["check"], [DEFENDER]),
    ]
    assert written(api)["check"]["found"] == 1


def test_a_second_search_that_fails_is_written_beside_the_new_check():
    api = WritesApi()
    com = _first_run_2025()
    com.runs[(PENDING, False)][1] = S2022["cold_pending"]
    _, _, events, _ = _run(com, api)
    assert [s["check"] and s["check"]["outcome"] for s in api.snapshots] == [None, "ok"]
    search = api.snapshots[-1]["search"]
    assert (search["outcome"], search["hresult"]) == ("error", "0x80248014")
    assert events.lines == [("warning", 3, "the cached search failed: 0x80248014")]


def test_a_second_search_past_its_bound_is_written_beside_the_new_check():
    class Late(NoWatchdog):
        """Runs the second cached search's timeout, as the watchdog would."""

        def phase(self, name, budget, on_timeout=None):
            super().phase(name, budget)
            if [p[0] for p in self.phases].count("cached search") == 2 and on_timeout:
                on_timeout()
                raise Killed()

    api = WritesApi()
    with pytest.raises(Killed):
        _run(_first_run_2025(), api, watchdog=Late())
    snap = written(api)
    assert snap["search"]["reason"] == "timeout" and snap["check"]["outcome"] == "ok"
    assert len(api.snapshots) == 2


def test_a_first_run_on_server_2025_searches_then_checks():
    com = _first_run_2025()
    code, api, events, watchdog = _run(com)
    assert code == 0
    snap = written(api)
    common.check_snapshot(snap)
    assert snap["search"]["updates"] == [DEFENDER]
    assert snap["check"]["outcome"] == "ok" and snap["check"]["found"] == 1
    assert com.searches == [
        (PENDING, False),
        (HIDDEN, False),
        (PENDING, True),
        (PENDING, False),
        (HIDDEN, False),
    ]
    assert [p[0] for p in watchdog.phases] == [
        "read",
        "cached search",
        "write",
        "online check",
        "cached search",
        "write",
    ]
    assert (
        dict(watchdog.phases)["cached search"] == 120
        and dict(watchdog.phases)["online check"] == 600
    )
    assert events.lines == [
        (
            "info",
            1,
            "snapshot written: 1 pending, 0 hidden, online check ok; win32com: none",
        )
    ]
    assert (
        api.file("snapshot.json.tmp") is None and api.file("schedule.json") is not None
    )


def test_a_fresh_server_2022_reads_again_after_its_first_online_scan():
    """Ruling 3: with no check yet the online check runs in the same run,
    and a cached search that failed before it is read again after it."""
    # The failed pending search stops the first read before its hidden one.
    com = recorded_com(
        S2022, ["cold_pending", "after_online_pending"], "after_online_hidden"
    )
    code, api, events, _ = _run(com)
    snap = written(api)
    assert snap["search"]["outcome"] == "ok" and snap["search"]["updates"] == []
    assert snap["check"]["outcome"] == "ok"
    assert com.searches == [
        (PENDING, False),
        (PENDING, True),
        (PENDING, False),
        (HIDDEN, False),
    ]
    assert events.lines[-1][0] == "info"


def test_a_search_that_keeps_failing_is_written_as_failed():
    com = recorded_com(S2022, "cold_pending", "cold_hidden")
    code, api, events, _ = _run(com)
    snap = written(api)
    assert (
        snap["search"]["reason"] == "search_failed"
        and snap["search"]["hresult"] == "0x80248014"
    )
    assert events.lines == [("warning", 3, "the cached search failed: 0x80248014")]
    timed = helper.snapshot("microsoft", helper.timed_out_search(5), None, NOW)
    api.helper.entries["snapshot.json"].data = helper.encode_snapshot(timed)


def test_the_check_is_carried_between_daily_runs():
    api = FakeApi()
    _run(recorded_com(S2025, "after_online_pending", "after_online_hidden"), api)
    first = written(api)
    com = recorded_com(S2025, "after_hide_pending", "after_hide_hidden")
    _, api, events, _ = _run(com, api, now=NOW + 3600)
    second = written(api)
    assert second["check"] == first["check"]  # carried verbatim
    assert second["run_id"] != first["run_id"]
    assert second["search"]["hidden"] == [DEFENDER]
    assert (PENDING, True) not in com.searches
    assert events.lines == [
        ("info", 1, "snapshot written: 0 pending, 1 hidden; win32com: none")
    ]


def test_an_unparsable_previous_snapshot_carries_nothing_and_checks_again():
    api = FakeApi()
    api.add_file("snapshot.json", b'{"format": 1}')
    com = recorded_com(S2025, "after_online_pending", "after_online_hidden")
    _run(com, api)
    assert (PENDING, True) in com.searches
    assert written(api)["check"]["found"] == 1


def test_a_failed_online_check_is_written_with_its_hresult():
    com = recorded_com(
        S2025, "cached_dead_wsus_pending", "after_online_hidden", "online_dead_wsus"
    )
    _, api, _, _ = _run(com, source=WSUS)
    snap = written(api)
    assert snap["search"]["outcome"] == "ok" and snap["source_key"] == WSUS
    assert (
        snap["check"]["outcome"] == "error" and snap["check"]["hresult"] == "0x80240438"
    )
    assert snap["check"]["source_key"] == WSUS
    # A check that failed changed nothing: the lists read before it stand.
    assert com.searches == [(PENDING, False), (HIDDEN, False), (PENDING, True)]


# --- The watchdog ------------------------------------------------------------------------


class Killed(BaseException):
    pass


def _watchdog(events, exits, released):
    def exit_now(code):
        exits.append(code)
        released.set()

    return helper.Watchdog(events, exit_now=exit_now, poll=0.01)


def test_a_cached_search_past_its_bound_writes_timeout_and_ends_the_process():
    released = threading.Event()
    exits = []
    events = Events()

    def stuck():
        released.wait(5)
        raise Killed()  # os._exit ends the stuck call with the process

    com = RecordedCom(
        {(PENDING, False): [stuck], (HIDDEN, False): [stuck], (PENDING, True): [stuck]}
    )
    watchdog = _watchdog(events, exits, released)
    watchdog.start()
    api = FakeApi()
    with patch.object(helper, "CACHED_TIMEOUT", 0.05), pytest.raises(Killed):
        helper.run(com, directory(api), "microsoft", events, watchdog, lambda: NOW)
    watchdog.stop()
    assert exits == [helper.EXIT_TIMEOUT]
    snap = written(api)
    assert (
        snap["search"]["outcome"] == "error" and snap["search"]["reason"] == "timeout"
    )
    assert snap["check"] is None
    assert ("error", 4, "timed out in phase cached search") in events.lines
    assert api.file("snapshot.json.tmp") is None


def test_an_online_check_past_its_bound_writes_its_timeout():
    released = threading.Event()
    exits = []
    events = Events()

    def stuck():
        released.wait(5)
        raise Killed()

    fixture_pending = S2025["after_online_pending"]
    com = RecordedCom(
        {
            (PENDING, False): [fixture_pending],
            (HIDDEN, False): [S2025["after_online_hidden"]],
            (PENDING, True): [stuck],
        }
    )
    watchdog = _watchdog(events, exits, released)
    watchdog.start()
    api = FakeApi()
    with patch.object(helper, "ONLINE_TIMEOUT", 0.05), pytest.raises(Killed):
        helper.run(com, directory(api), "microsoft", events, watchdog, lambda: NOW)
    watchdog.stop()
    snap = written(api)
    assert snap["search"]["updates"] == [DEFENDER]
    assert (
        snap["check"]["hresult"] == helper.TIMEOUT_HRESULT
        and snap["check"]["outcome"] == "error"
    )
    assert ("error", 4, "timed out in phase online check") in events.lines


def test_a_timeout_whose_write_fails_still_ends_the_process():
    released = threading.Event()
    exits = []
    events = Events()
    watchdog = _watchdog(events, exits, released)

    def boom():
        raise OSError(28, "no space")

    watchdog.phase("write", 0, boom)
    watchdog.start()
    assert released.wait(2)
    watchdog.stop()
    assert exits == [helper.EXIT_TIMEOUT]
    assert ("error", 5, "writing the write timeout failed: OSError") in events.lines
    assert ("error", 4, "timed out in phase write") in events.lines


def test_the_watchdog_waits_and_stops():
    exits = []
    watchdog = helper.Watchdog(Events(), exit_now=exits.append, poll=0.01)
    watchdog.start()
    time.sleep(0.05)
    watchdog.phase("read", 60)
    # gstack-timing-ok: the sleep only lets the poll loop turn; the test proves the watchdog does not fire on entering a phase
    time.sleep(0.05)
    watchdog.stop()
    watchdog.thread.join(1)
    assert not watchdog.thread.is_alive() and exits == []
    assert helper.Watchdog(Events()).exit_now is __import__("os")._exit


# --- The event log and the process ----------------------------------------------------


def test_event_log_writes_and_never_fails():
    evtlog = MagicMock()
    evtlog.RegisterEventSource.return_value = "h"
    log = helper.EventLog(evtlog)
    log.info(1, "a")
    log.warning(3, "b")
    log.error(4, "c")
    evtlog.RegisterEventSource.assert_called_with(None, helper.EVENT_SOURCE)
    assert [c.args for c in evtlog.ReportEvent.call_args_list] == [
        ("h", 4, 0, 1, None, ["a"], None),
        ("h", 2, 0, 3, None, ["b"], None),
        ("h", 1, 0, 4, None, ["c"], None),
    ]
    assert evtlog.DeregisterEventSource.call_count == 3
    evtlog.ReportEvent.side_effect = RuntimeError("full")
    log.info(1, "a")
    assert evtlog.DeregisterEventSource.call_count == 4
    helper.EventLog().info(1, "no win32evtlog here")  # ImportError swallowed


def test_harden_dll_search():
    kernel32 = MagicMock()
    kernel32.SetDefaultDllDirectories.return_value = 1
    assert helper.harden_dll_search(kernel32) is True
    kernel32.SetDefaultDllDirectories.assert_called_once_with(0x1000)
    kernel32.SetDefaultDllDirectories.return_value = 0
    assert helper.harden_dll_search(kernel32) is False
    # kernel32 cannot be loaded (off Windows there is no ctypes.WinDLL).
    with patch("ctypes.WinDLL", create=True, side_effect=OSError("no kernel32")):
        assert helper.harden_dll_search() is False
    with patch("ctypes.WinDLL", create=True) as dll:
        dll.return_value.SetDefaultDllDirectories.return_value = 1
        assert helper.harden_dll_search() is True
        dll.assert_called_once_with("kernel32", use_last_error=True)


def test_main_off_windows(capsys):
    with patch.object(sys, "platform", "linux"):
        assert helper.main() == 1
    assert "Windows only" in capsys.readouterr().err


@pytest.fixture
def windows(monkeypatch):
    """main()'s Windows modules, faked."""
    pythoncom = types.ModuleType("pythoncom")
    pywintypes = types.ModuleType("pywintypes")
    pywintypes.com_error = FakeComError
    winreg = types.ModuleType("winreg")
    for module in (pythoncom, pywintypes, winreg):
        monkeypatch.setitem(sys.modules, module.__name__, module)
    monkeypatch.setattr(sys, "platform", "win32")
    events = Events()
    monkeypatch.setattr(helper, "EventLog", lambda: events)
    monkeypatch.setattr(helper, "harden_dll_search", lambda: True)
    monkeypatch.setattr(helper, "read_source", lambda winreg_: "microsoft")
    monkeypatch.setattr(helper.Com, "initialize", lambda self: None)
    monkeypatch.setattr(helper.Com, "uninitialize", lambda self: None)
    api = FakeApi()
    monkeypatch.setattr(helper, "Api", lambda: api)
    started = []
    monkeypatch.setattr(helper.Watchdog, "start", lambda self: started.append(self))
    return types.SimpleNamespace(events=events, api=api, started=started)


def test_main_runs_over_the_trusted_directory(windows, monkeypatch):
    seen = []

    def run(com, directory, source, events, watchdog):
        seen.append((com, directory.handle, source))
        return 0

    monkeypatch.setattr(helper, "run", run)
    assert helper.main() == 0
    assert seen[0][1] is not None and seen[0][2] == "microsoft"
    assert isinstance(seen[0][0], helper.Com)
    assert windows.api.handles == {}  # the directory closed after the run
    assert windows.started[0].stopped.is_set()


def test_main_refuses_a_missing_or_untrusted_directory(windows, monkeypatch):
    del windows.api.root.entries["fivenines_update_helper"]
    assert helper.main() == 1
    assert windows.events.lines == [
        ("error", 2, "fivenines_update_helper does not exist")
    ]
    windows.api.add_directory(
        "fivenines_update_helper", FakeApi().helper.sd, attributes=0x410
    )
    assert helper.main() == 1
    assert windows.events.lines[-1] == (
        "error",
        2,
        "fivenines_update_helper refused: reparse_point",
    )


def test_main_logs_a_failure_and_a_refused_dll_hardening(windows, monkeypatch):
    def run(*args):
        raise RuntimeError("caf\u00e9")

    monkeypatch.setattr(helper, "run", run)
    monkeypatch.setattr(helper, "harden_dll_search", lambda: False)
    assert helper.main() == 1
    assert windows.events.lines == [
        ("warning", 5, "SetDefaultDllDirectories failed"),
        ("error", 5, "failed: RuntimeError: 'caf\\xe9'"),
    ]


def test_win32com_loaded_names_what_the_process_loaded():
    assert helper.win32com_loaded({"pythoncom": 1, "win32com_x": 1}) == ""
    assert (
        helper.win32com_loaded({"win32com.client": 1, "win32com": 1, "os": 1})
        == "win32com,win32com.client"
    )
    # By default, what this process has loaded (other tests may have loaded
    # win32com and its submodules into this one).
    loaded = {n: m for n, m in sys.modules.items() if not n.startswith("win32com")}
    with patch.dict(sys.modules, loaded, clear=True):
        assert helper.win32com_loaded() == ""
        sys.modules["win32com"] = types.ModuleType("win32com")
        assert helper.win32com_loaded() == "win32com"


# Value: protects=the helper's COM calls never load win32com, which pythoncom imports for its VARIANT class at its first argument conversion (gencache, gen_py under SYSTEM's TEMP); fails_when=a call with arguments runs without the stand-in, the stand-in covers win32com.client but not the package PyImport_ImportModule imports with it, a stand-in outlives its call, or it replaces a real module; why_new=pythoncom's lookup runs only on Windows, and the E2E reads only the frozen run's list; seam=a fake IDispatch that looks the class up through the C function pythoncom calls (PyImport_ImportModule), and a dummy win32com package on sys.path; no_claim=that pythoncom keeps the class it found, which the frozen E2E's "win32com: none" proves


def pyimport_import_module(name):
    """What pythoncom calls: an import with an empty fromlist, then the
    module from sys.modules (so the parent package is imported too)."""
    call = ctypes.pythonapi.PyImport_ImportModule
    call.restype = ctypes.py_object
    call.argtypes = [ctypes.c_char_p]
    return call(name.encode("ascii"))


class PythoncomLikeDispatch:
    """Converts its arguments as pythoncom does: the first one makes it
    import win32com.client for its VARIANT class, kept once found."""

    def __init__(self):
        self.variant = None
        self.calls = []

    def GetIDsOfNames(self, name):
        return 7

    def Invoke(self, dispid, lcid, flags, result, *args):
        self.calls.append((dispid, flags, result, args))
        if args and self.variant is None:
            self.variant = pyimport_import_module(helper.VARIANT_MODULE).VARIANT
        if args and any(isinstance(a, self.variant) for a in args):
            raise AssertionError("a value read as a VARIANT")
        return 3


def _without_win32com():
    return {n: m for n, m in sys.modules.items() if not n.startswith("win32com")}


@pytest.fixture
def dummy_win32com(tmp_path, monkeypatch):
    """A win32com first on sys.path that does what pywin32's does when it is
    imported: its __init__ puts win32com.gen_py in sys.modules."""
    package = tmp_path / "win32com"
    package.mkdir()
    (package / "__init__.py").write_text(
        "import sys, types\n"
        "gen_py = types.ModuleType('win32com.gen_py')\n"
        "sys.modules[gen_py.__name__] = gen_py\n"
    )
    (package / "client.py").write_text("class VARIANT:\n    pass\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    with patch.dict(sys.modules, _without_win32com(), clear=True):
        yield package


def test_the_dummy_package_loads_as_pythoncoms_lookup_would(dummy_win32com):
    # Without a stand-in, the lookup loads all three names: the seam works.
    module = pyimport_import_module(helper.VARIANT_MODULE)
    assert module.__file__ == str(dummy_win32com / "client.py")
    assert helper.win32com_loaded() == "win32com,win32com.client,win32com.gen_py"


def test_com_calls_with_arguments_answer_pythoncoms_variant_lookup(dummy_win32com):
    disp = PythoncomLikeDispatch()
    late = helper.Late(disp)
    assert late.get("Count") == 3  # no argument: nothing converted
    assert disp.variant is None
    late.put("ClientApplicationID", helper.CLIENT_ID)
    late.call("Search", "IsInstalled=0")
    assert late.items(limit=2) == [3, 3]
    assert disp.variant is helper._NoVariant
    assert helper.VARIANT_MODULE not in sys.modules
    assert helper.win32com_loaded() == ""
    assert [c[3] for c in disp.calls] == [
        (),
        (helper.CLIENT_ID,),
        ("IsInstalled=0",),
        (),
        (0,),
        (1,),
    ]


def test_the_variant_stand_in_lasts_one_call_and_leaves_a_module_there():
    ours = helper._VARIANT_STAND_INS
    names = {"win32com", "win32com.client"}
    assert set(ours) == names
    modules = {}
    with helper.variant_lookup_stand_in(modules):
        assert modules == ours
        with helper.variant_lookup_stand_in(modules):  # nested: kept
            assert modules == ours
        assert modules == ours
    assert modules == {}
    # Gone even when the call raises.
    with pytest.raises(RuntimeError):
        with helper.variant_lookup_stand_in(modules):
            raise RuntimeError("com_error")
    assert modules == {}
    for name in names:
        # A module already there under either name (a real one) is left as it
        # is, the other name covered for the call.
        real = types.ModuleType(name)
        modules = {name: real}
        with helper.variant_lookup_stand_in(modules):
            assert modules == {**ours, name: real}
        assert modules == {name: real}
        # One another thread put there meanwhile is not removed.
        modules = {}
        with helper.variant_lookup_stand_in(modules):
            modules[name] = real
        assert modules == {name: real}
    # By default, the process's modules.
    with patch.dict(sys.modules, _without_win32com(), clear=True):
        with helper.variant_lookup_stand_in():
            assert {n: sys.modules[n] for n in names} == ours
        assert not names & set(sys.modules)
    assert not isinstance("x", helper._NoVariant)
