"""What the reader and the SYSTEM helper share (WIN.3): the source key, the
trust verdict, the snapshot's schema."""

import copy

import pytest

from fivenines_agent import windows_update_common as common


SYSTEM, ADMINS, USERS = "S-1-5-18", "S-1-5-32-544", "S-1-5-32-545"
WSUS_KEY = common.wu_server("http://wsus01.corp.example:8530")["key"]


@pytest.mark.parametrize(
    "server, use, key",
    [
        (None, None, "microsoft"),
        ("http://wsus01.corp.example:8530", 0, "microsoft"),
        ("http://wsus01.corp.example:8530", None, "microsoft"),
        ("   ", 1, "microsoft"),
        (7, 1, "microsoft"),
        ("http://wsus01.corp.example:8530", 1, WSUS_KEY),
        ("http://wsus01.corp.example:8530", "1", WSUS_KEY),
        ("not a url", 1, "wsus"),
        ("http://wsus01.corp.example:8530", True, "microsoft"),
    ],
)
def test_source_key_is_the_servers_rule(server, use, key):
    assert common.source_key(server, use) == key


def test_clean_text():
    assert common.clean_text("  a\x00b\x1fc\x7f  ", 10) == "a b c"
    assert common.clean_text("abcdef", 3) == "abc"
    assert common.clean_text("ab   cd", 3) == "ab"
    assert common.clean_text(" \x01 ", 5) is None
    assert common.clean_text(5, 5) is None
    assert common.clean_text("Ma\u00efs", 10) == "Ma\u00efs"


def test_trust_refusal():
    aces = [
        (0, 0x1F01FF, SYSTEM),
        (0, 0x1F01FF, ADMINS),
        (0, 0x1200A9, USERS),
        (1, 0x1F01FF, USERS),
    ]
    assert common.trust_refusal(0x10, ADMINS, aces, True) is None
    assert common.trust_refusal(0x80, SYSTEM, aces, False) is None
    assert common.trust_refusal(0x410, ADMINS, aces, True) == "reparse_point"
    assert common.trust_refusal(0x80, ADMINS, aces, True) == "not_a_directory"
    assert common.trust_refusal(0x10, ADMINS, aces, False) == "not_a_file"
    assert common.trust_refusal(0x80, ADMINS, aces, False, links=2) == "hard_link"
    assert common.trust_refusal(0x10, USERS, aces, True) == "owner"
    assert common.trust_refusal(0x10, ADMINS, None, True) == "null_dacl"
    assert common.trust_refusal(0x10, ADMINS, [(5, None, None)], True) == "unknown_ace"
    for mask in (
        0x2,
        0x4,
        0x10000,
        0x40000,
        0x80000,
        0x10000000,
        0x40000000,
        0x02000000,
        0x40,
        0x100,
    ):
        assert (
            common.trust_refusal(0x10, ADMINS, [(0, mask, USERS)], True)
            == "write_grant"
        )


# --- The schema -----------------------------------------------------------------


# The classification's id, as the category probe recorded it.
SECURITY_UPDATES = "0fa1201d-4330-4fa8-8ae9-b877473b6441"


def update(**changes):
    row = {
        "update_id": "e4f5eb5c-650d-416a-ba4b-dcb9d640bcf7",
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
    row.update(changes)
    return row


def check(**changes):
    block = {
        "run_id": "a" * 32,
        "checked_at": 1766000000.5,
        "outcome": "ok",
        "hresult": None,
        "found": 1,
        "duration_s": 36.8,
        "service_id": None,
        "server_selection": 0,
        "source_key": "microsoft",
    }
    block.update(changes)
    return block


def snapshot(**changes):
    value = {
        "format": 1,
        "run_id": "b" * 32,
        "written_at": 1766000000,
        "source_key": "microsoft",
        "search": {
            "outcome": "ok",
            "duration_s": 1.1,
            "updates": [update()],
            "hidden": [],
            "truncated": {"updates": False, "hidden": False},
        },
        "check": check(),
    }
    value.update(changes)
    return value


def test_a_valid_snapshot_passes():
    common.check_snapshot(snapshot())
    common.check_snapshot(snapshot(check=None))
    common.check_snapshot(snapshot(source_key=WSUS_KEY))
    common.check_snapshot(
        snapshot(
            search={
                "outcome": "error",
                "reason": "search_failed",
                "hresult": "0x80248014",
                "duration_s": 1.4,
            }
        )
    )
    common.check_snapshot(
        snapshot(
            search={
                "outcome": "error",
                "reason": "timeout",
                "hresult": None,
                "duration_s": 120,
            }
        )
    )
    common.check_update(
        update(
            deadline=1766000000,
            title=None,
            msrc_severity="Critical",
            kb=[],
            categories=[],
        )
    )
    common.check_update(
        update(
            categories=[
                {"id": SECURITY_UPDATES, "name": None, "type": None},
                {"id": None, "name": "Security Updates", "type": None},
            ]
        )
    )
    common.check_check(
        check(
            outcome="error",
            hresult="0x80240438",
            found=None,
            service_id="3da21691-e39d-4da6-8a4b-b43877bcb1b7",
        )
    )


BAD_UPDATES = [
    ["not a dict"],
    update(extra=1),
    update(update_id="E4F5EB5C-650D-416A-BA4B-DCB9D640BCF7"),
    update(revision=-1),
    update(revision=True),
    update(kb="KB1"),
    update(kb=["KB1"] * 17),
    update(kb=[""]),
    update(update_id=None),
    update(update_id=5),
    update(kb=["not a KB"]),
    update(kb=["kb5034441"]),
    update(kb=["KB"]),
    update(kb=["KB12345678901"]),
    update(kb=["KB5034441\n"]),
    update(title=""),
    update(title="x" * 257),
    update(categories={}),
    update(categories=[{"id": None, "name": "a", "type": None}] * 9),
    update(categories=["a"]),
    update(categories=[{"name": "Security Updates", "type": None}]),
    update(categories=[{"id": "Security Updates", "name": None, "type": None}]),
    update(categories=[{"id": SECURITY_UPDATES.upper(), "name": None, "type": None}]),
    update(categories=[{"id": "{%s}" % SECURITY_UPDATES, "name": None, "type": None}]),
    update(categories=[{"id": 5, "name": None, "type": None}]),
    update(categories=[{"id": "", "name": None, "type": None}]),
    update(categories=[{"id": None, "name": "x" * 65, "type": None}]),
    update(categories=[{"id": None, "name": None, "type": 5}]),
    update(downloaded="yes"),
    update(cut=None),
    update(msrc_severity=3),
    update(type="firmware"),
    update(reboot_behavior="sometimes"),
    update(deadline="tomorrow"),
    update(deadline=float("nan")),
    update(max_download_bytes=-1),
    update(max_download_bytes=1.5),
]


@pytest.mark.parametrize("row", BAD_UPDATES)
def test_check_update_refuses(row):
    with pytest.raises(common.Malformed):
        common.check_update(row)


BAD_CHECKS = [
    "not a dict",
    check(run_id="A" * 32),
    check(run_id=5),
    check(checked_at=None),
    check(outcome="maybe"),
    check(outcome="error", hresult=None, found=None),
    check(outcome="error", hresult="0x80240438", found=0),
    check(hresult="0x80240438"),
    check(found=-1),
    check(found=None),
    check(duration_s=-1),
    check(service_id="{3DA21691-E39D-4DA6-8A4B-B43877BCB1B7}"),
    check(server_selection=4),
    check(source_key="Microsoft"),
    check(run_id="a" * 32 + "\n"),
    check(source_key="wsus\n"),
    check(outcome="error", hresult="0x80240438\n", found=None),
]


@pytest.mark.parametrize("block", BAD_CHECKS)
def test_check_check_refuses(block):
    with pytest.raises(common.Malformed):
        common.check_check(block)


def _search(**changes):
    value = copy.deepcopy(snapshot()["search"])
    value.update(changes)
    return value


BAD_SEARCHES = [
    "not a dict",
    {"outcome": "error", "reason": "timeout", "hresult": None},
    {"outcome": "error", "reason": "crashed", "hresult": None, "duration_s": 1},
    {
        "outcome": "error",
        "reason": "search_failed",
        "hresult": "80248014",
        "duration_s": 1,
    },
    {"outcome": "error", "reason": "timeout", "hresult": None, "duration_s": -1},
    {
        "outcome": "error",
        "reason": "search_failed",
        "hresult": "0x80248014\n",
        "duration_s": 1,
    },
    {"outcome": "ok"},
    _search(outcome="fine"),
    _search(duration_s="1"),
    _search(updates={}),
    _search(hidden=[update()] * 501),
    _search(updates=[update(revision=None)]),
    _search(truncated={"updates": False}),
    _search(truncated={"updates": 0, "hidden": False}),
]


@pytest.mark.parametrize("search", BAD_SEARCHES)
def test_check_search_refuses(search):
    with pytest.raises(common.Malformed):
        common.check_search(search)


BAD_SNAPSHOTS = [
    [],
    {**snapshot(), "extra": 1},
    snapshot(format=2),
    snapshot(run_id="b" * 31),
    snapshot(written_at="now"),
    snapshot(written_at=1e13),
    snapshot(source_key="wsus01"),
    snapshot(run_id="b" * 32 + "\n"),
    snapshot(source_key="microsoft\n"),
    snapshot(source_key="a" * 64 + "\n"),
    snapshot(search=None),
    snapshot(check={"run_id": "a" * 32}),
]


@pytest.mark.parametrize("value", BAD_SNAPSHOTS)
def test_check_snapshot_refuses(value):
    with pytest.raises(common.Malformed):
        common.check_snapshot(value)
