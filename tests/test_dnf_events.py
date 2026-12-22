"""Unit tests for fivenines_agent/dnf_events.py (DNF.7, dnf step 3).

The payloads read from real hosts are pinned by the replay scenarios
(tests/test_rpm_events_contract.py) and the contract
(tests/fixtures/rpm_events_contract_payload.json); these tests cover each
rule on its own: dnf 4's transactions (F1), rpm's error lines (F2), the
settle hold, dnf5's statuses (R2, E29, F3), the cursor of each source, the
caps, every failure that makes the events null, and what never leaves the
host.
"""

import gzip
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from fivenines_agent import dnf_events, dnf_state, dpkg_events

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="dnf's history is read on rpm hosts"
)

# 2026-12-21 12:00:00 UTC
NOW = int(datetime(2026, 12, 21, 12, tzinfo=timezone.utc).timestamp())
DAY = 86400
OPEN_HOLD_S = dnf_events.OPEN_HOLD
MARKER = "--- logging initialized ---"


def iso(at):
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def logged(at, offset_minutes=0):
    local = datetime.fromtimestamp(at, timezone.utc) + timedelta(minutes=offset_minutes)
    sign = "+" if offset_minutes >= 0 else "-"
    hours, minutes = divmod(abs(offset_minutes), 60)
    return local.strftime("%Y-%m-%dT%H:%M:%S") + f"{sign}{hours:02d}{minutes:02d}"


def line(at, level, message, offset_minutes=0):
    return f"{logged(at, offset_minutes)} {level} {message}\n"


def marker(at):
    return line(at, "INFO", MARKER)


def change(at, word, nevra, offset_minutes=0):
    return line(at, "SUBDEBUG", f"{word}: {nevra}", offset_minutes)


def error(at, message):
    return line(at, "ERROR", message)


def key(*parts):
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


class Host:
    """A log directory, its dnf.rpm.log, a cursor path and the DnfRpmLog."""

    def __init__(self, tmp_path, cursor=True):
        self.dir = tmp_path / "log"
        self.dir.mkdir()
        self.log = str(self.dir / "dnf.rpm.log")
        self.cursor = str(tmp_path / "cfg" / "dnf_events_cursor")
        os.makedirs(os.path.dirname(self.cursor))
        self.reader = dnf_events.DnfRpmLog(
            self.cursor if cursor else None, log_path=self.log
        )

    def write(self, name, text, mtime=None, compress=False):
        path = self.dir / name
        data = text.encode()
        if compress:
            data = gzip.compress(data, mtime=0)
        path.write_bytes(data)
        if mtime is not None:
            os.utime(path, (mtime, mtime))
        return path

    def append(self, text):
        with open(self.log, "a") as f:
            f.write(text)

    def read(self, now=NOW):
        return self.reader.read(now)

    def commit(self):
        self.reader.commit()


def summary(events):
    return [(e["action"], e["name"], e["arch"], e["from"], e["to"]) for e in events]


# --- Shared ------------------------------------------------------------------


@pytest.mark.parametrize(
    "response,expected",
    [
        ({"status": "ok", "package_events": "stored"}, True),
        ({"status": "ok", "dpkg_events": "stored"}, False),
        ({"status": "ok"}, False),
        ({"status": "ok", "package_events": "ignored"}, False),
        ({"status": "error", "package_events": "stored"}, False),
        (None, False),
        ("stored", False),
    ],
)
def test_only_the_stored_answer_acknowledges(response, expected):
    assert dnf_events.acknowledged(response) is expected


def test_event_key_vectors():
    assert dnf_events.event_key(
        "2026-12-21T19:21:02+0000",
        "Upgrade",
        "p7-up-3.0-1.noarch",
        "p7-up-1.0-1.noarch",
    ) == key(
        "dnf",
        "2026-12-21T19:21:02+0000",
        "Upgrade",
        "p7-up-3.0-1.noarch",
        "p7-up-1.0-1.noarch",
    )
    assert dnf_events.event_key("1797881630", "Install", "a-0:1-1.noarch") == key(
        "dnf", "1797881630", "Install", "a-0:1-1.noarch"
    )


@pytest.mark.parametrize(
    "nevra,expected",
    [
        ("p7-up-3.0-1.noarch", ("p7-up", "noarch", "3.0-1")),
        ("p7-epoch-3:1.0-1.noarch", ("p7-epoch", "noarch", "3:1.0-1")),
        ("p8-ok-0:1.0-1.noarch", ("p8-ok", "noarch", "1.0-1")),
        (
            "kernel-core-5.14.0-570.el9.x86_64",
            ("kernel-core", "x86_64", "5.14.0-570.el9"),
        ),
        ("noarch", None),
        ("a-1-1.x-86", None),
        ("a-1.noarch", None),
        ("-1-1.noarch", None),
        ("a-x:1-1.noarch", None),
        ("a-1:-1.noarch", None),
        ("a-1-1.", None),
        ("a b-1-1.noarch", None),
        ("", None),
        (None, None),
    ],
)
def test_split_nevra(nevra, expected):
    assert dnf_events.split_nevra(nevra) == expected


def test_make_event_scrubs_and_orders_fields():
    event = dnf_events.make_event(
        "k", NOW, NOW - 5, "install", "a\x00b", "", None, "1-1"
    )
    assert list(event) == [
        "key",
        "time",
        "transaction",
        "action",
        "name",
        "arch",
        "from",
        "to",
    ]
    assert event["name"] == "ab" and event["arch"] is None and event["from"] is None
    assert event["time"] == iso(NOW) and event["transaction"] == iso(NOW - 5)


def test_events_keep_a_key_once_and_stop_at_the_caps():
    events = dnf_events._Events(False)
    one = dnf_events.make_event("k1", NOW, NOW, "install", "a", "noarch", None, "1")
    assert events.add(one) and events.add(dict(one))
    assert len(events.items) == 1
    with mock.patch.object(dnf_events, "MAX_EVENTS", 1):
        assert not events.add(dict(one, key="k2"))
    size = len(json.dumps(one)) + 4
    with mock.patch.object(dnf_events, "MAX_EVENTS_BYTES", size + 1):
        fresh = dnf_events._Events(False)
        assert fresh.add(one)
        assert not fresh.add(dict(one, key="k3"))


def test_newest_events_keep_the_last_transactions():
    events = dnf_events._Events(True)
    for i in range(8):
        events.add(
            dnf_events.make_event(
                f"k{i}", NOW + i, NOW + i, "install", "a", "x", None, "1"
            )
        )
    shown, truncated = events.shown()
    assert [e["key"] for e in shown] == ["k3", "k4", "k5", "k6", "k7"]
    assert truncated
    with mock.patch.object(dnf_events, "MAX_EVENTS", 2):
        events = dnf_events._Events(True)
        for i in range(3):
            events.add(
                dnf_events.make_event(f"k{i}", NOW, NOW, "install", "a", "x", None, "1")
            )
        shown, truncated = events.shown()
        assert [e["key"] for e in shown] == ["k1", "k2"] and truncated


# --- The cursor --------------------------------------------------------------


def rpm_cursor(**over):
    cursor = {
        "version": 1,
        "dnf_version": 4,
        "dev": 1,
        "ino": 2,
        "head": None,
        "offset": 0,
        "time": NOW,
        "transaction": None,
    }
    cursor.update(over)
    return cursor


def history_cursor(**over):
    cursor = {
        "version": 1,
        "dnf_version": 5,
        "id": 3,
        "start_time": NOW,
        "first_start_time": NOW - DAY,
        "sent": None,
    }
    cursor.update(over)
    return cursor


def write_cursor(path, cursor):
    with open(path, "w") as f:
        f.write(json.dumps(cursor) if not isinstance(cursor, str) else cursor)


def test_load_cursor_round_trip(tmp_path):
    path = str(tmp_path / "c")
    dnf_events.save_cursor(path, rpm_cursor(head="a" * 64, transaction=NOW))
    assert dnf_events.load_cursor(path, 4) == rpm_cursor(head="a" * 64, transaction=NOW)
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    dnf_events.save_cursor(path, history_cursor(sent="b" * 64))
    assert dnf_events.load_cursor(path, 5) == history_cursor(sent="b" * 64)
    assert not os.path.exists(path + ".tmp")


def test_a_cursor_of_the_other_dnf_version_is_ignored_quietly(tmp_path):
    path = str(tmp_path / "c")
    write_cursor(path, history_cursor())
    with mock.patch.object(dnf_events, "log") as log:
        assert dnf_events.load_cursor(path, 4) is None
    log.assert_not_called()


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        json.dumps(rpm_cursor(version=2)),
        json.dumps(rpm_cursor(dnf_version=3)),
        json.dumps(rpm_cursor(dnf_version=[])),
        json.dumps(rpm_cursor(dnf_version={})),
        json.dumps(rpm_cursor(dnf_version=4.0)),
        json.dumps(rpm_cursor(dnf_version=True)),
        json.dumps(rpm_cursor(offset=-1)),
        json.dumps(rpm_cursor(time=None)),
        json.dumps(rpm_cursor(dev=True)),
        json.dumps(rpm_cursor(transaction="x")),
        json.dumps(rpm_cursor(head="xyz")),
        json.dumps(rpm_cursor(head=5)),
        json.dumps({k: v for k, v in rpm_cursor().items() if k != "head"}),
        json.dumps({k: v for k, v in rpm_cursor().items() if k != "transaction"}),
        "{" + " " * 5000 + "}",
    ],
)
def test_an_unreadable_rpm_log_cursor_is_ignored(tmp_path, content):
    path = str(tmp_path / "c")
    write_cursor(path, content)
    with mock.patch.object(dnf_events, "log") as log:
        assert dnf_events.load_cursor(path, 4) is None
    assert log.call_args[0] == ("dnf_events: ignoring an unreadable cursor", "error")


@pytest.mark.parametrize(
    "over",
    [
        {"id": None},
        {"start_time": "1"},
        {"first_start_time": -1},
        {"sent": 2},
        {"sent": "B" * 64},
    ],
)
def test_an_unreadable_history_cursor_is_ignored(tmp_path, over):
    path = str(tmp_path / "c")
    write_cursor(path, history_cursor(**over))
    assert dnf_events.load_cursor(path, 5) is None


def test_a_cursor_missing_a_key_is_ignored_and_the_read_backfills(tmp_path):
    """F7 (p1/outside-voice#7): a cursor without `sent` (dnf5) or without
    `head` / `transaction` (dnf 4) is rejected, never a KeyError on every
    read: the read backfills and its commit writes a whole cursor."""
    history = History(tx(1, NOW - 900, ("Install", "a-0:1-1.noarch")))
    reader = dnf5(tmp_path)
    cursor = history_cursor(id=1, start_time=NOW - 900, first_start_time=NOW - 900)
    del cursor["sent"]
    write_cursor(reader.cursor_path, cursor)
    events, _ = reader.read(NOW, history)
    assert [e["name"] for e in events] == ["a"]
    reader.commit()
    assert dnf_events.load_cursor(reader.cursor_path, 5)["sent"] is None
    (tmp_path / "4").mkdir()
    host = Host(tmp_path / "4")
    host.append(marker(NOW - 900) + change(NOW - 900, "Installed", "b-1-1.noarch"))
    write_cursor(host.cursor, {k: v for k, v in rpm_cursor().items() if k != "head"})
    events, _ = host.read()
    assert [e["name"] for e in events] == ["b"]


def test_load_cursor_absent_unopenable_and_not_a_file(tmp_path):
    assert dnf_events.load_cursor(str(tmp_path / "none"), 4) is None
    with mock.patch.object(
        dnf_events.os, "open", side_effect=PermissionError(13, "Permission denied")
    ), mock.patch.object(dnf_events, "log") as log:
        assert dnf_events.load_cursor(str(tmp_path / "c"), 4) is None
    assert "cannot open the cursor" in log.call_args[0][0]
    fifo = str(tmp_path / "fifo")
    os.mkfifo(fifo)
    with mock.patch.object(dnf_events, "log") as log:
        assert dnf_events.load_cursor(fifo, 4) is None
    assert "not a regular file" in log.call_args[0][0]


def test_a_partner_pairs_the_newest_waiting_primary(tmp_path):
    """F2 (p1/outside-voice#5): a killed dnf's Upgrade waits; within the
    hour another run upgrades the same package. Its Upgraded pairs its own
    Upgrade (the newest), and the killed one is sent with `from` null once
    OPEN_HOLD passed."""
    host = Host(tmp_path, cursor=False)
    t0, t1 = NOW - 1800, NOW - 1200
    host.append(
        marker(t0)
        + change(t0 + 1, "Upgrade", "foo-2-1.x86_64")
        + marker(t1)
        + change(t1 + 1, "Upgrade", "foo-3-1.x86_64")
        + change(t1 + 2, "Upgraded", "foo-2-1.x86_64")
    )
    events, _ = host.read(NOW)
    assert summary(events) == []
    events, _ = host.read(NOW + 3600)
    assert summary(events) == [
        ("upgrade", "foo", "x86_64", None, "2-1"),
        ("upgrade", "foo", "x86_64", "2-1", "3-1"),
    ]


def test_a_partner_never_pairs_across_multilib_arches(tmp_path):
    """F3 (p1/outside-voice#2): a cut between an x86_64 and an i686
    Upgrade; the resumed read meets the x86_64 Upgraded with only the i686
    primary waiting, and never pairs them: the i686 Upgraded pairs it."""
    host = Host(tmp_path)
    t = NOW - 900
    host.append(
        marker(t)
        + change(t + 1, "Upgrade", "lib-2-1.x86_64")
        + change(t + 1, "Upgrade", "lib-2-1.i686")
        + change(t + 2, "Upgraded", "lib-1-1.x86_64")
        + change(t + 2, "Upgraded", "lib-1-1.i686")
        + marker(t + 60)
    )
    with mock.patch.object(dnf_events, "MAX_EVENTS", 1):
        events, truncated = host.read()
        assert summary(events) == [("upgrade", "lib", "x86_64", "1-1", "2-1")]
        assert truncated
        host.commit()
        events, _ = host.read()
    assert summary(events) == [("upgrade", "lib", "i686", "1-1", "2-1")]
    assert events[0]["key"] == dnf_events.event_key(
        logged(t + 1), "Upgrade", "lib-2-1.i686", "lib-1-1.i686"
    )


def test_a_partner_of_another_arch_pairs_only_through_noarch(tmp_path):
    host = Host(tmp_path, cursor=False)
    t = NOW - 900
    host.append(
        marker(t)
        + change(t + 1, "Upgrade", "a-2-1.noarch")
        + change(t + 2, "Upgraded", "a-1-1.x86_64")
        + change(t + 3, "Downgrade", "b-1-1.x86_64")
        + change(t + 4, "Downgraded", "b-2-1.noarch")
        + marker(t + 60)
    )
    events, _ = host.read()
    assert summary(events) == [
        ("upgrade", "a", "noarch", "1-1", "2-1"),
        ("downgrade", "b", "x86_64", "2-1", "1-1"),
    ]


def test_an_error_line_after_a_concurrent_marker_still_drops_its_change(tmp_path):
    """F4 (p1/outside-voice#3): a concurrent dnf's marker between an
    Installed line and rpm's PREIN error for it closes the transaction
    (nothing waits); the closed transaction's changes stay held until the
    next change line, so the error still drops the install."""
    host = Host(tmp_path, cursor=False)
    t = NOW - 900
    host.append(
        marker(t)
        + change(t + 1, "Installed", "ok-1-1.noarch")
        + change(t + 2, "Installed", "bad-1-1.noarch")
        + marker(t + 2)
        + error(t + 2, "Error in PREIN scriptlet in rpm package bad")
        + change(t + 3, "Installed", "next-1-1.noarch")
        + marker(t + 60)
    )
    events, _ = host.read()
    assert [(e["name"], e["transaction"]) for e in events] == [
        ("ok", iso(t)),
        ("next", iso(t + 2)),
    ]


def test_the_closed_transaction_is_released_by_the_next_change_line(tmp_path):
    """Held only until the next change line: an error line after one no
    longer reaches the closed transaction (the limit)."""
    host = Host(tmp_path, cursor=False)
    t = NOW - 900
    host.append(
        marker(t)
        + change(t + 1, "Installed", "a-1-1.noarch")
        + marker(t + 2)
        + change(t + 3, "Installed", "b-1-1.noarch")
        + error(t + 3, "Error in PREIN scriptlet in rpm package a")
        + marker(t + 60)
    )
    events, _ = host.read()
    assert [e["name"] for e in events] == ["a", "b"]


@pytest.mark.parametrize("markers", [2, 3])
def test_markers_in_a_row_keep_the_closed_transaction_held(tmp_path, markers):
    """p2/outside-voice#3: a marker that closes nothing (no change since the
    last one) keeps the closed transaction's changes held, so rpm's PREIN
    error after two or more concurrent markers still drops the install."""
    host = Host(tmp_path, cursor=False)
    t = NOW - 900
    host.append(
        marker(t)
        + change(t + 1, "Installed", "a-1-1.noarch")
        + change(t + 1, "Installed", "ok-1-1.noarch")
        + "".join(marker(t + 2) for _ in range(markers))
        + error(t + 3, "Error in PREIN scriptlet in rpm package a")
        + change(t + 4, "Installed", "b-1-1.noarch")
        + marker(t + 60)
    )
    events, _ = host.read()
    assert [e["name"] for e in events] == ["ok", "b"]


def test_held_changes_are_released_at_the_end_of_the_read(tmp_path):
    """A closed transaction held by markers in a row is sent at the end of
    the read once settled: nothing else releases it."""
    host = Host(tmp_path, cursor=False)
    t = NOW - 900
    host.append(
        marker(t)
        + change(t + 1, "Installed", "a-1-1.noarch")
        + marker(t + 2)
        + marker(t + 3)
    )
    events, _ = host.read()
    assert [e["name"] for e in events] == ["a"]


@pytest.mark.parametrize(
    "logdir, read",
    [
        (None, True),
        ("/var/log", True),
        ("/var/log/", True),
        ("/srv/log", False),
        ("", False),
    ],
)
def test_a_logdir_other_than_var_log_reads_null(tmp_path, logdir, read):
    """F12 (p1/adversarial-native#1/2#2): dnf.conf's [main] logdir moves
    dnf's log; the agent never follows it, and the default path would read
    as no change: null, reason logdir."""
    host = Host(tmp_path)
    host.append(marker(NOW - 900) + change(NOW - 900, "Installed", "a-1-1.noarch"))
    main = {"gpgcheck": "1"} if logdir is None else {"logdir": logdir}
    with mock.patch.object(dnf_events, "log") as log:
        events, _ = host.reader.read(NOW, None, None, main)
    if read:
        assert [e["name"] for e in events] == ["a"]
    else:
        assert events is None
        assert log.call_args[0] == ("dnf_events: dnf.rpm.log not read: logdir", "error")


def test_a_dnf_conf_not_read_reads_null(tmp_path):
    """p2 A: dnf.conf there but not read or parsed, so where dnf 4 logs is
    unknown: null, reason logdir, never the default path read as a log."""
    host = Host(tmp_path)
    host.append(marker(NOW - 900) + change(NOW - 900, "Installed", "a-1-1.noarch"))
    with mock.patch.object(dnf_events, "log") as log:
        events, _ = host.reader.read(NOW, None, None, {}, False)
    assert events is None
    assert log.call_args[0] == ("dnf_events: dnf.rpm.log not read: logdir", "error")


def test_commit_keeps_the_cursor_in_memory_when_it_cannot_be_written(tmp_path):
    host = Host(tmp_path)
    host.append(marker(NOW - 3600) + change(NOW - 3600, "Installed", "a-1-1.noarch"))
    events, _ = host.read()
    assert summary(events) == [("install", "a", "noarch", None, "1-1")]
    with mock.patch.object(
        dnf_events, "replace_file", side_effect=OSError(28, "No space left on device")
    ), mock.patch.object(dnf_events, "log") as log:
        host.commit()
        assert log.call_args[0][1] == "error"
        host.append(change(NOW - 3000, "Installed", "b-1-1.noarch"))
        events, _ = host.read()
        assert summary(events) == [("install", "b", "noarch", None, "1-1")]
        host.commit()
        assert log.call_args[0][1] == "debug"
    host.append(change(NOW - 2900, "Installed", "c-1-1.noarch"))
    events, _ = host.read()
    host.commit()
    assert summary(events) == [("install", "c", "noarch", None, "1-1")]
    assert dnf_events.load_cursor(host.cursor, 4)["offset"] == os.path.getsize(host.log)


def test_commit_without_a_read_or_a_cursor_path_writes_nothing(tmp_path):
    host = Host(tmp_path, cursor=False)
    host.commit()
    host.append(marker(NOW - 3600) + change(NOW - 3600, "Installed", "a-1-1.noarch"))
    host.read()
    host.commit()
    assert not os.path.exists(host.cursor)


# --- dnf 4: lines ------------------------------------------------------------


def test_parse_line():
    parsed = dnf_events.parse_line(
        b"2026-12-21T20:21:03+0100 SUBDEBUG Installed: a-1-1.x"
    )
    at = int(datetime(2026, 12, 21, 19, 21, 3, tzinfo=timezone.utc).timestamp())
    assert parsed == (at, "2026-12-21T20:21:03+0100", "SUBDEBUG", "Installed: a-1-1.x")
    assert dnf_events.parse_line(b"2026-12-21T18:21:03-0100 INFO x")[0] == at
    # A literal Z is UTC (p3/adversarial-native#1/2#2); the time as logged
    # keeps it.
    assert dnf_events.parse_line(b"2026-12-21T19:21:03Z SUBDEBUG Installed: a") == (
        at,
        "2026-12-21T19:21:03Z",
        "SUBDEBUG",
        "Installed: a",
    )
    for raw in (
        None,
        b"error: %prein(p7-fail-1.0-1.noarch) scriptlet failed, exit status 1",
        b"",
        b"2026-12-21T20:21:03+2400 INFO x",
        b"2026-12-21T20:21:03+0060 INFO x",
        b"2026-02-30T20:21:03+0000 INFO x",
        b"1970-01-01T00:00:00+0000 INFO x",
        b"2026-12-21T20:21:03+0000 info x",
        b"2026-12-21T20:21:03z INFO x",
        b"2026-12-21T20:21:03Z+0000 INFO x",
        b"2026-12-21T20:21:03 INFO x",
    ):
        assert dnf_events.parse_line(raw) is None


def test_a_log_written_in_utc_with_z_is_read(tmp_path):
    """p3/adversarial-native#1/2#2: a dnf.rpm.log whose times end in a
    literal Z is read, not skipped as no change ([])."""
    host = Host(tmp_path)
    t = NOW - 900
    host.append(
        iso(t) + f" INFO {MARKER}\n" + iso(t) + " SUBDEBUG Installed: a-1-1.noarch\n"
    )
    events, _ = host.read()
    assert summary(events) == [("install", "a", "noarch", None, "1-1")]
    assert events[0]["time"] == iso(t)


def test_every_action_of_a_dnf4_log(tmp_path):
    host = Host(tmp_path)
    t = NOW - 3600
    host.append(
        marker(t)
        + change(t, "Installed", "p7-up-1.0-1.noarch")
        + change(t, "Installed", "p7-epoch-3:1.0-1.noarch")
        + marker(t + 10)
        + change(t + 10, "Upgrade", "p7-up-3.0-1.noarch")
        + change(t + 10, "Upgrade", "p7-epoch-3:2.0-1.noarch")
        + change(t + 11, "Upgraded", "p7-up-1.0-1.noarch")
        + change(t + 11, "Upgraded", "p7-epoch-3:1.0-1.noarch")
        + marker(t + 20)
        + change(t + 20, "Downgrade", "p7-up-2.0-1.noarch")
        + change(t + 20, "Downgraded", "p7-up-3.0-1.noarch")
        + marker(t + 30)
        + change(t + 30, "Reinstall", "p7-up-2.0-1.noarch")
        + change(t + 30, "Reinstalled", "p7-up-2.0-1.noarch")
        + marker(t + 40)
        + change(t + 40, "Erase", "p7-rm-1.0-1.noarch")
        + marker(t + 50)
        + change(t + 50, "Obsolete", "p7-new-1.0-1.noarch")
        + change(t + 50, "Installed", "p8-new-1.0-1.noarch")
        + change(t + 50, "Obsoleted", "p8-old-1.0-1.noarch")
        + line(t + 50, "INFO", "CANARY-SCRIPTLET-OUTPUT")
        + "error: %prein(x) scriptlet failed\n\n"
        + change(t + 50, "Verified", "p8-old-1.0-1.noarch")
        + line(t + 50, "SUBDEBUG", "Not a change line at all")
    )
    events, truncated = host.read()
    assert not truncated
    assert summary(events) == [
        ("install", "p7-up", "noarch", None, "1.0-1"),
        ("install", "p7-epoch", "noarch", None, "3:1.0-1"),
        ("upgrade", "p7-up", "noarch", "1.0-1", "3.0-1"),
        ("upgrade", "p7-epoch", "noarch", "3:1.0-1", "3:2.0-1"),
        ("downgrade", "p7-up", "noarch", "3.0-1", "2.0-1"),
        ("reinstall", "p7-up", "noarch", "2.0-1", "2.0-1"),
        ("remove", "p7-rm", "noarch", "1.0-1", None),
        ("install", "p7-new", "noarch", None, "1.0-1"),
        ("install", "p8-new", "noarch", None, "1.0-1"),
        ("remove", "p8-old", "noarch", "1.0-1", None),
    ]
    assert [e["transaction"] for e in events] == [iso(t)] * 2 + [iso(t + 10)] * 2 + [
        iso(t + 20),
        iso(t + 30),
        iso(t + 40),
    ] + [iso(t + 50)] * 3
    assert events[2]["time"] == iso(t + 10)
    assert events[2]["key"] == key(
        "dnf", logged(t + 10), "Upgrade", "p7-up-3.0-1.noarch", "p7-up-1.0-1.noarch"
    )
    assert events[6]["key"] == key("dnf", logged(t + 40), "Erase", "p7-rm-1.0-1.noarch")


def test_a_line_with_an_offset_is_sent_in_utc_and_keyed_as_logged(tmp_path):
    host = Host(tmp_path)
    t = NOW - 3600
    host.append(marker(t) + change(t + 1, "Installed", "p7-tz-1.0-1.noarch", 60))
    events, _ = host.read()
    assert events[0]["time"] == iso(t + 1)
    assert events[0]["key"] == key(
        "dnf", logged(t + 1, 60), "Installed", "p7-tz-1.0-1.noarch"
    )


def test_a_log_starting_inside_a_transaction(tmp_path):
    host = Host(tmp_path)
    host.append(change(NOW - 3600, "Installed", "a-1-1.noarch"))
    events, _ = host.read()
    assert events[0]["transaction"] == iso(NOW - 3600)


def test_an_unreadable_nevra_gives_nothing(tmp_path):
    host = Host(tmp_path)
    t = NOW - 3600
    host.append(
        marker(t)
        + change(t, "Installed", "noarch")
        + change(t, "Upgrade", "bad")
        + change(t, "Upgraded", "bad2")
        + change(t, "Installed", "a-1-1.noarch")
        + ("x" * (dpkg_events.LINE_MAX + 10))
        + "\n"
    )
    events, _ = host.read()
    assert summary(events) == [("install", "a", "noarch", None, "1-1")]


# --- dnf 4: pairs and transactions (R1, F1) ----------------------------------


def test_a_partner_pairs_by_name_alone_when_only_one_could(tmp_path):
    host = Host(tmp_path)
    t = NOW - 3600
    host.append(
        marker(t)
        + change(t, "Upgrade", "a-2-1.x86_64")
        + change(t, "Upgraded", "a-1-1.noarch")
        + change(t, "Upgraded", "orphan-1-1.noarch")
    )
    events, _ = host.read()
    assert summary(events) == [("upgrade", "a", "x86_64", "1-1", "2-1")]


def test_two_primaries_of_a_name_pair_by_arch_or_not_at_all(tmp_path):
    host = Host(tmp_path)
    t = NOW - 3 * 3600
    host.append(
        marker(t)
        + change(t, "Upgrade", "a-2-1.x86_64")
        + change(t, "Upgrade", "a-2-1.i686")
        + change(t, "Upgraded", "a-1-1.i686")
        + change(t, "Upgraded", "a-1-1.noarch")
    )
    events, _ = host.read()
    # i686 pairs by arch; the noarch partner then has one candidate left.
    assert summary(events) == [
        ("upgrade", "a", "x86_64", "1-1", "2-1"),
        ("upgrade", "a", "i686", "1-1", "2-1"),
    ]


def test_a_partner_with_two_candidates_pairs_with_neither(tmp_path):
    host = Host(tmp_path)
    t = NOW - 3 * 3600
    host.append(
        marker(t)
        + change(t, "Upgrade", "a-2-1.x86_64")
        + change(t, "Upgrade", "a-2-1.i686")
        + change(t, "Upgraded", "a-1-1.noarch")
    )
    events, _ = host.read()
    # Both wait past OPEN_HOLD by the read's clock: sent with `from` null.
    assert summary(events) == [
        ("upgrade", "a", "x86_64", None, "2-1"),
        ("upgrade", "a", "i686", None, "2-1"),
    ]


def test_a_waiting_primary_holds_until_open_hold_then_goes_with_from_null(tmp_path):
    host = Host(tmp_path)
    t = NOW - 1800
    host.append(
        marker(t - 60)
        + change(t - 60, "Installed", "before-1-1.noarch")
        + marker(t)
        + change(t, "Upgrade", "p7-kill-2.0-1.noarch")
        + change(t, "Installed", "after-1-1.noarch")
    )
    events, _ = host.read()
    assert summary(events) == [("install", "before", "noarch", None, "1-1")]
    cursor = host.reader.pending
    assert cursor["time"] == t and cursor["transaction"] == t
    host.commit()
    events, _ = host.read(now=NOW + 1800)
    assert events == []  # exactly OPEN_HOLD old: still waiting
    events, _ = host.read(now=NOW + 1801)
    assert summary(events) == [
        ("upgrade", "p7-kill", "noarch", None, "2.0-1"),
        ("install", "after", "noarch", None, "1-1"),
    ]
    assert events[0]["key"] == key("dnf", logged(t), "Upgrade", "p7-kill-2.0-1.noarch")


def test_a_waiting_primary_dated_far_ahead_goes(tmp_path):
    host = Host(tmp_path)
    host.append(marker(NOW + 7200) + change(NOW + 7200, "Upgrade", "a-2-1.noarch"))
    events, _ = host.read()
    assert summary(events) == [("upgrade", "a", "noarch", None, "2-1")]


def test_a_concurrent_marker_inside_a_waiting_transaction_is_ignored(tmp_path):
    """F1: the probe's lines (a root `dnf list` during an upgrade)."""
    host = Host(tmp_path)
    t = NOW - 3600
    host.append(
        marker(t)
        + change(t, "Upgrade", "p7-up-3.0-1.noarch")
        + marker(t + 20)
        + line(t + 40, "INFO", "CANARY-SCRIPTLET-OUTPUT")
        + change(t + 40, "Upgraded", "p7-up-2.0-1.noarch")
        + marker(t + 60)
        + change(t + 60, "Erase", "b-1-1.noarch")
    )
    events, _ = host.read()
    assert summary(events) == [
        ("upgrade", "p7-up", "noarch", "2.0-1", "3.0-1"),
        ("remove", "b", "noarch", "1-1", None),
    ]
    assert [e["transaction"] for e in events] == [iso(t), iso(t + 60)]


def test_a_concurrent_marker_splits_an_install_only_transaction(tmp_path):
    """F1's cost: the grouping splits, no event lost or repeated."""
    host = Host(tmp_path)
    t = NOW - 3600
    host.append(
        marker(t)
        + change(t, "Installed", "a-1-1.noarch")
        + marker(t + 20)
        + change(t + 40, "Installed", "b-1-1.noarch")
    )
    events, _ = host.read()
    assert summary(events) == [
        ("install", "a", "noarch", None, "1-1"),
        ("install", "b", "noarch", None, "1-1"),
    ]
    assert [e["transaction"] for e in events] == [iso(t), iso(t + 20)]


def test_a_live_transaction_over_an_hour_keeps_its_primary_waiting(tmp_path):
    """p3/adversarial-native#1/2#1: rpm logs the old versions last, so a dnf
    4 upgrade running more than an hour logs its Upgraded line more than
    OPEN_HOLD after its Upgrade line. While the transaction logs changes it
    is running: neither the read's clock nor a concurrent marker (makecache)
    times its primary out."""
    host = Host(tmp_path)
    t = NOW - 7200
    host.append(
        marker(t)
        + change(t + 100, "Upgrade", "foo-2-1.noarch")
        + change(t + 3000, "Installed", "bar-1-1.noarch")
        + marker(t + 3800)
        + change(NOW - 300, "Installed", "baz-1-1.noarch")
    )
    events, _ = host.read()
    assert events == []
    host.append(change(NOW - 200, "Upgraded", "foo-1-1.noarch"))
    events, _ = host.read()
    assert summary(events) == [
        ("upgrade", "foo", "noarch", "1-1", "2-1"),
        ("install", "bar", "noarch", None, "1-1"),
        ("install", "baz", "noarch", None, "1-1"),
    ]
    assert {e["transaction"] for e in events} == {iso(t)}


def test_markers_never_keep_a_killed_primary_waiting(tmp_path):
    """Markers are not the transaction's changes: makecache writes one every
    hour, and a killed dnf's primary would otherwise wait for ever."""
    host = Host(tmp_path)
    t = NOW - 3700
    host.append(
        marker(t)
        + change(t, "Upgrade", "p7-kill-2.0-1.noarch")
        + marker(t + 1800)
        + marker(NOW - 200)
    )
    events, _ = host.read()
    assert summary(events) == [("upgrade", "p7-kill", "noarch", None, "2.0-1")]


def test_a_marker_past_open_hold_closes_a_killed_transaction(tmp_path):
    """The marker comes more than OPEN_HOLD after the killed transaction's
    newest change line (a's, at t + 600)."""
    host = Host(tmp_path)
    t = NOW - 3 * 3600
    host.append(
        marker(t)
        + change(t, "Upgrade", "p7-kill-2.0-1.noarch")
        + marker(t + 600)
        + change(t + 600, "Installed", "a-1-1.noarch")
        + marker(t + 4300)
        + change(t + 4300, "Upgraded", "p7-kill-1.0-1.noarch")
        + change(t + 4300, "Installed", "b-1-1.noarch")
    )
    events, _ = host.read()
    assert summary(events) == [
        ("upgrade", "p7-kill", "noarch", None, "2.0-1"),
        ("install", "a", "noarch", None, "1-1"),
        ("install", "b", "noarch", None, "1-1"),
    ]
    # Until the closing marker, the next transaction's lines group under
    # the killed one.
    assert [e["transaction"] for e in events] == [iso(t), iso(t), iso(t + 4300)]


# --- dnf 4: rpm's error lines (F2) and the settle hold -----------------------


def test_rpm_error_lines_drop_what_rpm_did_not_do(tmp_path):
    """Probe 2's lines (Rocky 8, 9, Stream 10)."""
    host = Host(tmp_path)
    t = NOW - 3600
    host.append(
        marker(t)
        + change(t, "Installed", "p8-ok-1.0-1.noarch")
        + change(t, "Installed", "p8-fail-1.0-1.noarch")
        + line(
            t,
            "INFO",
            "error: %prein(p8-fail-1.0-1.noarch) scriptlet failed, exit status 1",
        )
        + error(t, "Error in PREIN scriptlet in rpm package p8-fail")
        + marker(t + 1)
        + change(t + 1, "Upgrade", "p8-up-2.0-1.noarch")
        + error(t + 1, "Error in PREIN scriptlet in rpm package p8-up")
        + marker(t + 2)
        + change(t + 2, "Erase", "p8-preun-1.0-1.noarch")
        + error(t + 2, "Error in PREUN scriptlet in rpm package p8-preun")
        + marker(t + 3)
        + change(t + 3, "Installed", "p8-post-1.0-1.noarch")
        + line(t + 4, "INFO", "warning: %post(p8-post-1.0-1.noarch) scriptlet failed")
        + error(t + 4, "Error in POSTIN scriptlet in rpm package p8-post")
        + marker(t + 5)
        + change(t + 5, "Installed", "p8-unpack-1.0-1.noarch")
        + error(t + 5, "Error unpacking rpm package p8-unpack-1.0-1.noarch")
        + error(t + 5, "Error in PREIN scriptlet in rpm package nobody")
        + error(t + 5, "Error in PREUN scriptlet in rpm package p8-ok")
    )
    events, _ = host.read()
    assert summary(events) == [
        ("install", "p8-ok", "noarch", None, "1.0-1"),
        ("install", "p8-post", "noarch", None, "1.0-1"),
    ]


def test_a_dropped_primarys_partner_gives_nothing(tmp_path):
    host = Host(tmp_path)
    t = NOW - 3600
    host.append(
        marker(t)
        + change(t, "Upgrade", "a-2-1.noarch")
        + error(t, "Error in PREIN scriptlet in rpm package a")
        + change(t, "Upgraded", "a-1-1.noarch")
        + change(t, "Installed", "a-3-1.noarch")
        + change(t, "Installed", "a-4-1.noarch")
        + error(t, "Error unpacking rpm package a-3-1.noarch")
    )
    events, _ = host.read()
    # The unpack error names a-3 by its nevra: the newest a (a-4) stays.
    assert summary(events) == [("install", "a", "noarch", None, "4-1")]


def test_an_error_line_drops_the_newest_line_of_its_package(tmp_path):
    """rpm's error line names the package rpm was working on, the last one
    logged under that name (a second arch of it here)."""
    host = Host(tmp_path)
    t = NOW - 3600
    host.append(
        marker(t)
        + change(t, "Installed", "a-1-1.x86_64")
        + change(t, "Installed", "a-1-1.i686")
        + error(t, "Error in PREIN scriptlet in rpm package a")
    )
    events, _ = host.read()
    assert summary(events) == [("install", "a", "x86_64", None, "1-1")]


def test_an_installed_line_30s_old_waits_for_its_error_line(tmp_path):
    """Settle (ruling F2, test 1)."""
    host = Host(tmp_path)
    t = NOW - 30
    host.append(marker(t) + change(t, "Installed", "p8-fail-1.0-1.noarch"))
    events, _ = host.read()
    assert events == [] and host.reader.pending["offset"] == len(marker(t))
    host.commit()
    host.append(error(t, "Error in PREIN scriptlet in rpm package p8-fail"))
    events, _ = host.read(now=NOW + 600)
    assert events == []


def test_an_installed_line_130s_old_is_sent(tmp_path):
    """Settle (ruling F2, test 2)."""
    host = Host(tmp_path)
    t = NOW - 130
    host.append(marker(t) + change(t, "Installed", "p8-ok-1.0-1.noarch"))
    events, _ = host.read()
    assert summary(events) == [("install", "p8-ok", "noarch", None, "1.0-1")]


def test_a_line_dated_past_open_hold_ahead_is_settled(tmp_path):
    """Settle (ruling F2, test 3): the clock moved back."""
    for ahead, sent in ((dnf_events.OPEN_HOLD + 60, True), (600, False)):
        directory = tmp_path / str(ahead)
        directory.mkdir(parents=True)
        host = Host(directory)
        t = NOW + ahead
        host.append(marker(t) + change(t, "Installed", "a-1-1.noarch"))
        events, _ = host.read()
        assert bool(events) is sent


def test_a_recent_line_holds_the_lines_after_it(tmp_path):
    host = Host(tmp_path)
    old = NOW - 3600
    host.append(
        marker(old)
        + change(old, "Installed", "a-1-1.noarch")
        + marker(NOW - 10)
        + change(NOW - 10, "Installed", "b-1-1.noarch")
        + marker(NOW - 9 - 3 * DAY)
        + change(NOW - 9 - 3 * DAY, "Installed", "c-1-1.noarch")
    )
    events, _ = host.read()
    assert summary(events) == [("install", "a", "noarch", None, "1-1")]
    host.commit()
    events, _ = host.read(now=NOW + 300)
    assert summary(events) == [
        ("install", "b", "noarch", None, "1-1"),
        ("install", "c", "noarch", None, "1-1"),
    ]


# --- dnf 4: the cursor, rotations, the caps ----------------------------------


def test_a_second_read_resumes_past_what_was_acknowledged(tmp_path):
    host = Host(tmp_path)
    t = NOW - 7200
    host.append(marker(t) + change(t, "Installed", "a-1-1.noarch"))
    events, _ = host.read()
    assert len(events) == 1
    host.commit()
    events, _ = host.read()
    assert events == []
    host.append(change(t + 5, "Installed", "b-1-1.noarch"))
    events, _ = host.read()
    assert summary(events) == [("install", "b", "noarch", None, "1-1")]
    assert events[0]["transaction"] == iso(t)


def test_an_unacknowledged_read_is_read_again(tmp_path):
    host = Host(tmp_path)
    host.append(marker(NOW - 7200) + change(NOW - 7200, "Installed", "a-1-1.noarch"))
    first, _ = host.read()
    second, _ = host.read()
    assert first == second


def test_an_empty_or_missing_log(tmp_path):
    host = Host(tmp_path)
    assert host.read() == ([], False) and host.reader.pending is None
    host.write("dnf.rpm.log", "")
    assert host.read() == ([], False) and host.reader.pending is None
    missing = dnf_events.DnfRpmLog(log_path=str(tmp_path / "nodir" / "dnf.rpm.log"))
    assert missing.read(NOW) == ([], False)


def test_a_rotation_by_rename_resumes_in_the_renamed_file(tmp_path):
    host = Host(tmp_path)
    t = NOW - 7200
    host.append(marker(t) + change(t, "Installed", "a-1-1.noarch"))
    host.read()
    host.commit()
    with open(host.log, "a") as f:
        f.write(change(t + 1, "Installed", "b-1-1.noarch"))
    os.rename(host.log, host.log + ".1")
    host.write(
        "dnf.rpm.log", marker(t + 10) + change(t + 10, "Installed", "c-1-1.noarch")
    )
    events, _ = host.read()
    assert summary(events) == [
        ("install", "b", "noarch", None, "1-1"),
        ("install", "c", "noarch", None, "1-1"),
    ]


def test_a_compressed_rotation_rereads_from_the_cursors_time(tmp_path):
    host = Host(tmp_path)
    t = NOW - 7200
    text = marker(t) + change(t, "Installed", "a-1-1.noarch")
    host.append(text)
    host.read()
    host.commit()
    text += change(t + 1, "Installed", "b-1-1.noarch")
    # Compressed before the live file goes: no inode to reuse.
    host.write("dnf.rpm.log.1.gz", text, mtime=t + 1, compress=True)
    os.remove(host.log)
    host.write(
        "dnf.rpm.log.2",
        marker(t - 99) + change(t - 99, "Installed", "z-1-1.noarch"),
        mtime=t - 99,
    )
    host.write(
        "dnf.rpm.log", marker(t + 10) + change(t + 10, "Installed", "c-1-1.noarch")
    )
    events, _ = host.read()
    # From the cursor's second: a repeats under its key, z is older.
    assert summary(events) == [
        ("install", "a", "noarch", None, "1-1"),
        ("install", "b", "noarch", None, "1-1"),
        ("install", "c", "noarch", None, "1-1"),
    ]


@pytest.mark.parametrize("ahead, sent", [(OPEN_HOLD_S + 1, ["a"]), (OPEN_HOLD_S, [])])
def test_a_lost_cursor_dated_ahead_of_the_clock_is_no_floor(tmp_path, ahead, sent):
    """F6 (p1/outside-voice#6): the cursor's place is gone (another inode)
    and its time is more than OPEN_HOLD ahead (the clock moved back since):
    the read backfills instead of dropping every line below that time."""
    host = Host(tmp_path)
    host.append(marker(NOW - 900) + change(NOW - 900, "Installed", "a-1-1.noarch"))
    write_cursor(host.cursor, rpm_cursor(dev=0, ino=0, time=NOW + ahead))
    events, _ = host.read()
    assert [e["name"] for e in events] == sent


@pytest.mark.parametrize("ahead, sent", [(OPEN_HOLD_S + 1, ["a"]), (OPEN_HOLD_S, [])])
def test_a_rebuilt_history_cursor_dated_ahead_is_no_floor(tmp_path, ahead, sent):
    history = History(tx(1, NOW - 900, ("Install", "a-0:1-1.noarch")))
    reader = dnf5(tmp_path)
    write_cursor(
        reader.cursor_path,
        history_cursor(id=7, start_time=NOW + ahead, first_start_time=NOW - DAY),
    )
    events, _ = reader.read(NOW, history)
    assert [e["name"] for e in events] == sent


def test_rotated_files_are_read_by_mtime_plain_and_compressed(tmp_path):
    host = Host(tmp_path)
    t = NOW - 5 * 3600
    # dnf's log_compress keeps a plain .1 from before beside the .gz ones.
    host.write(
        "dnf.rpm.log.1", marker(t) + change(t, "Installed", "a-1-1.noarch"), mtime=t
    )
    host.write(
        "dnf.rpm.log.2.gz",
        marker(t + 10) + change(t + 10, "Installed", "b-1-1.noarch"),
        mtime=t + 10,
        compress=True,
    )
    host.write(
        "dnf.rpm.log.1.gz",
        marker(t + 20) + change(t + 20, "Installed", "c-1-1.noarch"),
        mtime=t + 20,
        compress=True,
    )
    host.write("dnf.rpm.log.x", "junk")
    host.append(marker(t + 30) + change(t + 30, "Installed", "d-1-1.noarch"))
    events, _ = host.read()
    assert [e["name"] for e in events] == ["a", "b", "c", "d"]


def test_old_rotated_files_and_old_lines_are_not_sent(tmp_path):
    host = Host(tmp_path)
    old = NOW - 9 * DAY
    host.write(
        "dnf.rpm.log.1",
        marker(old) + change(old, "Installed", "a-1-1.noarch"),
        mtime=old,
    )
    host.append(
        marker(NOW - 8 * DAY)
        + change(NOW - 8 * DAY, "Installed", "b-1-1.noarch")
        + marker(NOW - DAY)
        + change(NOW - DAY, "Installed", "c-1-1.noarch")
    )
    with mock.patch.object(dnf_events, "lines", wraps=dnf_events.lines) as read:
        events, _ = host.read()
    assert summary(events) == [("install", "c", "noarch", None, "1-1")]
    assert read.call_count == 1


def test_a_partner_before_the_floor_pairs_without_an_event(tmp_path):
    host = Host(tmp_path)
    old = NOW - 7 * DAY - 10
    host.append(
        marker(old)
        + change(old, "Upgrade", "a-2-1.noarch")
        + change(old + 20, "Upgraded", "a-1-1.noarch")
    )
    events, _ = host.read()
    assert events == []
    assert host.reader.pending["offset"] == os.path.getsize(host.log)


def test_the_cap_cuts_at_an_event_and_the_next_read_resumes_there(tmp_path):
    host = Host(tmp_path)
    t = NOW - 7200
    host.append(
        marker(t)
        + "".join(change(t + i, "Installed", f"p{i}-1-1.noarch") for i in range(5))
    )
    with mock.patch.object(dnf_events, "MAX_EVENTS", 2):
        events, truncated = host.read()
        assert truncated and [e["name"] for e in events] == ["p0", "p1"]
        host.commit()
        assert host.reader.more
        events, truncated = host.read()
        assert truncated and [e["name"] for e in events] == ["p2", "p3"]
        assert events[0]["transaction"] == iso(t)
        host.commit()
        events, truncated = host.read()
        assert not truncated and [e["name"] for e in events] == ["p4"]
        host.commit()
        assert not host.reader.more


def test_the_cap_at_the_end_of_the_read(tmp_path):
    host = Host(tmp_path)
    t = NOW - 7200
    host.append(
        marker(t)
        + change(t, "Upgrade", "a-2-1.noarch")
        + change(t, "Upgrade", "b-2-1.noarch")
        + change(t, "Upgraded", "a-1-1.noarch")
        + change(t, "Upgraded", "b-1-1.noarch")
    )
    with mock.patch.object(dnf_events, "MAX_EVENTS", 1):
        events, truncated = host.read()
    assert truncated and [e["name"] for e in events] == ["a"]
    assert host.reader.pending["offset"] == len(marker(t)) + len(
        change(t, "Upgrade", "a-2-1.noarch")
    )


def test_the_dry_run_shows_the_last_transactions_without_a_cursor(tmp_path):
    host = Host(tmp_path)
    write_cursor(host.cursor, rpm_cursor())
    reader = dnf_events.DnfRpmLog(host.cursor, newest=True, log_path=host.log)
    host.append(
        "".join(
            marker(NOW - 7200 + i * 10)
            + change(NOW - 7200 + i * 10, "Installed", f"p{i}-1-1.noarch")
            for i in range(7)
        )
    )
    events, truncated = reader.read(NOW)
    assert [e["name"] for e in events] == ["p2", "p3", "p4", "p5", "p6"]
    assert truncated and reader.pending is None
    reader.commit()
    assert json.loads(open(host.cursor).read()) == rpm_cursor()


def test_the_dnf4_dry_run_counts_runs_by_marker_not_by_second(tmp_path):
    """p2/outside-voice#11: seven runs whose markers share one second are
    seven runs to the dry run, which shows the last five."""
    host = Host(tmp_path)
    reader = dnf_events.DnfRpmLog(host.cursor, newest=True, log_path=host.log)
    host.append(
        "".join(
            marker(NOW - 7200) + change(NOW - 7200, "Installed", f"p{i}-1-1.noarch")
            for i in range(7)
        )
    )
    events, truncated = reader.read(NOW)
    assert [e["name"] for e in events] == ["p2", "p3", "p4", "p5", "p6"]
    assert truncated


def test_a_rotation_during_the_read_reads_null(tmp_path):
    host = Host(tmp_path)
    host.append(marker(NOW - 7200) + change(NOW - 7200, "Installed", "a-1-1.noarch"))
    real = dnf_events._identities

    def rotated(path):
        found = real(path)
        found["dnf.rpm.log.1"] = (0, 0)
        return found

    with mock.patch.object(dnf_events, "_identities", rotated), mock.patch.object(
        dnf_events, "log"
    ) as log:
        assert host.read() == (None, False)
    assert log.call_args[0] == ("dnf_events: dnf.rpm.log not read: rotated", "info")


def test_unreadable_logs_read_null_and_log_once(tmp_path):
    host = Host(tmp_path)
    host.write("dnf.rpm.log.1", "x")
    with mock.patch.object(
        dnf_events.os, "listdir", side_effect=PermissionError(13, "x")
    ), mock.patch.object(dnf_events, "log") as log:
        assert host.read() == (None, False)
        assert host.read() == (None, False)
    assert [c[0][1] for c in log.call_args_list] == ["error", "debug"]
    assert "unreadable" in log.call_args[0][0]
    with mock.patch.object(dnf_events, "log") as log:
        host.write("dnf.rpm.log.1.gz", "not gzip")
        assert host.read() == (None, False)
        assert "BadGzipFile" in log.call_args[0][0]
    os.remove(host.dir / "dnf.rpm.log.1.gz")
    assert host.read()[0] == []


# Value: protects=a failure that comes back after a read that worked is
# logged at error again (once per streak, not once per process);
# fails_when=_EventLog.read stops clearing its last failure on a read that
# worked, so the same reason after a recovery is logged at debug only;
# why_new=the existing test changes the reason (unreadable, then
# BadGzipFile) before the recovery and never fails again after it;
# seam=none; no_claim=which reasons share a streak
def test_a_failure_after_a_read_that_worked_is_logged_at_error_again(tmp_path):
    host = Host(tmp_path)
    denied = mock.patch.object(
        dnf_events.os, "listdir", side_effect=PermissionError(13, "x")
    )
    with mock.patch.object(dnf_events, "log") as log:
        with denied:
            assert host.read() == (None, False)
        assert host.read() == ([], False)
        with denied:
            assert host.read() == (None, False)
    assert [c[0][1] for c in log.call_args_list] == ["error", "error"]


def test_a_fifo_at_the_log_reads_null(tmp_path):
    host = Host(tmp_path)
    os.mkfifo(host.log)
    with mock.patch.object(dnf_events, "log") as log:
        assert host.read() == (None, False)
    assert "not_a_file" in log.call_args[0][0]


def test_find_cursor(tmp_path):
    host = Host(tmp_path)
    host.append(marker(NOW - 7200))
    logs = dnf_events.open_logs(host.log)
    try:
        st = logs[0].st
        good = rpm_cursor(dev=st.st_dev, ino=st.st_ino, head=logs[0].head())
        assert dnf_events.find_cursor(logs, good) == 0
        assert dnf_events.find_cursor(logs, dict(good, offset=10**6)) is None
        assert dnf_events.find_cursor(logs, dict(good, head="0" * 64)) is None
        assert dnf_events.find_cursor(logs, dict(good, ino=st.st_ino + 1)) is None
    finally:
        dnf_events.close_logs(logs)


# --- dnf5 --------------------------------------------------------------------


class History:
    """A fake dnf5 history: transactions and the commands the reader ran."""

    def __init__(self, *transactions, rpm=None):
        self.transactions = list(transactions)
        self.rpm = rpm
        self.calls = []

    def list_json(self):
        return json.dumps(
            [
                {
                    "id": t["id"],
                    "command_line": "CANARY-COMMAND-LINE",
                    "start_time": t["start"],
                    "end_time": t.get("end", t["start"]),
                    "user_id": 4242,
                    "status": t.get("status", "Ok"),
                    "releasever": "45",
                    "altered_count": len(t.get("packages", [])),
                }
                for t in reversed(self.transactions)
            ]
        )

    def info_json(self, ids):
        out = []
        for t in self.transactions:
            if t["id"] not in ids:
                continue
            out.append(
                {
                    "id": t["id"],
                    "start_time": t.get("info_start", t["start"]),
                    "end_time": t.get("info_end", t.get("end", t["start"])),
                    "rpmdb_version_begin": "a",
                    "rpmdb_version_end": "a" if t.get("unchanged") else "b",
                    "user_id": 4242,
                    "user_name": "CANARY-USER",
                    "status": t.get("info_status", t.get("status", "Ok")),
                    "releasever": "45",
                    "description": "CANARY-DESCRIPTION",
                    "comment": "CANARY-COMMENT",
                    "packages": [
                        {
                            "nevra": nevra,
                            "action": action,
                            "reason": "CANARY-REASON",
                            "repository": "CANARY-REPOSITORY",
                        }
                        for action, nevra in t.get("packages", [])
                    ],
                    "groups": [],
                    "environments": [],
                }
            )
        return json.dumps(out)

    def __call__(self, argv):
        self.calls.append(list(argv))
        if argv[0] == "rpm":
            if self.rpm is None:
                return 1, "", "error"
            return 0, "".join(f"{n}|{a}|{e}|{t}\n" for n, a, e, t in self.rpm), ""
        assert argv[:4] == ["dnf5", "-C", "-q", "--setopt=skip_if_unavailable=True"]
        if argv[4:7] == ["history", "list", "--json"]:
            return 0, self.list_json(), ""
        assert argv[4:6] == ["history", "info"] and argv[-1] == "--json"
        return 0, self.info_json({int(i) for i in argv[6:-1]}), ""

    def infos(self):
        return [c for c in self.calls if c[4:6] == ["history", "info"]]


def tx(tid, start, *packages, **over):
    return dict(id=tid, start=start, packages=list(packages), **over)


def dnf5(tmp_path=None, newest=False):
    path = None if tmp_path is None else str(tmp_path / "dnf_events_cursor")
    return dnf_events.Dnf5History(path, newest=newest)


@pytest.mark.parametrize(
    "over",
    [
        {"info_start": NOW - 899},
        {"info_end": 0},
        {"info_status": "Started"},
        {"info_start": None},
        {"info_end": "x"},
        {"info_status": 5},
    ],
)
def test_a_transaction_info_does_not_match_reads_null(tmp_path, over):
    """p2/outside-voice#6: an id whose `history info` start differs from the
    list's (a history rebuilt between the two commands reused it), or that
    info calls running, is not the transaction listed: null, read again."""
    history = History(
        tx(1, NOW - 900, ("Install", "a-0:1-1.noarch"), **over),
    )
    events, truncated = dnf5(tmp_path).read(NOW, history)
    assert events is None and truncated is False


def test_info_s_end_and_status_are_the_fresher_read(tmp_path):
    """p2/outside-voice#6: info's status and end are used, not the list's:
    a list that read Error and info Ok (the same transaction, start equal)
    gives the Ok transaction's events."""
    history = History(
        tx(
            1,
            NOW - 900,
            ("Install", "a-0:1-1.noarch"),
            status="Error",
            info_status="Ok",
            info_end=NOW - 890,
        ),
    )
    events, _ = dnf5(tmp_path).read(NOW, history)
    assert [e["name"] for e in events] == ["a"]


def _pairs(*packages):
    return [
        (e["action"], e["arch"], e["from"], e["to"])
        for e in dnf_events.transaction_events(NOW, list(packages))
    ]


@pytest.mark.parametrize("action", ["Upgrade", "Replaced", "Install", "Remove"])
def test_a_dnf5_known_action_whose_nevra_does_not_parse_reads_null(action):
    """p3/outside-voice#4: an Upgrade with an unreadable nevra was skipped
    and its Replaced became a false removal; a known action whose nevra
    does not parse now makes the read null, the cursor kept."""
    packages = [("Upgrade", "m-0:2-1.x86_64"), ("Replaced", "m-0:1-1.x86_64")]
    packages.append((action, ""))
    with pytest.raises(dnf_events.Unreadable) as raised:
        dnf_events.transaction_events(NOW, packages)
    assert raised.value.reason == "parse_failed"
    history = History(
        tx(1, NOW - 900, ("Install", "a-0:1-1.noarch")),
        tx(2, NOW - 800, (action, "not a nevra"), ("Replaced", "m-0:1-1.x86_64")),
    )
    reader = dnf5()
    with mock.patch.object(dnf_events, "log") as log:
        assert reader.read(NOW, history) == (None, False)
    assert reader.pending is None
    assert log.call_args[0][0].endswith("not read: parse_failed")


def test_an_unknown_dnf5_action_word_stays_skipped():
    assert _pairs(
        ("Upgrade", "m-0:2-1.x86_64"), ("Frobbed", ""), ("Replaced", "m-0:1-1.x86_64")
    ) == [("upgrade", "x86_64", "1-1", "2-1")]


def test_dnf5_pairs_the_exact_arch_before_any_name_only_match():
    """p2/outside-voice#8: an x86_64 Upgrade with an i686 Replaced listed
    before the x86_64 one pairs with the x86_64; the i686 is a removal."""
    assert _pairs(
        ("Upgrade", "m-0:2-1.x86_64"),
        ("Replaced", "m-0:1-1.i686"),
        ("Replaced", "m-0:1-1.x86_64"),
    ) == [
        ("upgrade", "x86_64", "1-1", "2-1"),
        ("remove", "i686", "1-1", None),
    ]


def test_dnf5_pairs_the_exact_arch_before_a_noarch_listed_first():
    """The exact-arch pass runs over every Replaced before any name-only
    match: a noarch Replaced listed first does not take the x86_64 Upgrade
    from its exact partner."""
    assert _pairs(
        ("Upgrade", "m-0:2-1.x86_64"),
        ("Replaced", "m-0:1-1.noarch"),
        ("Replaced", "m-0:1-1.x86_64"),
    ) == [
        ("upgrade", "x86_64", "1-1", "2-1"),
        ("remove", "noarch", "1-1", None),
    ]


def test_dnf5_never_pairs_across_multilib_arches():
    """F3 on dnf5: the name alone pairs only to or from noarch."""
    assert _pairs(("Upgrade", "m-0:2-1.x86_64"), ("Replaced", "m-0:1-1.i686")) == [
        ("upgrade", "x86_64", None, "2-1"),
        ("remove", "i686", "1-1", None),
    ]
    assert _pairs(("Upgrade", "m-0:2-1.noarch"), ("Replaced", "m-0:1-1.i686")) == [
        ("upgrade", "noarch", "1-1", "2-1"),
    ]


def test_an_ok_dnf5_transaction_gives_its_events_paired():
    history = History(
        tx(
            1,
            NOW - 9000,
            ("Install", "p7-up-0:1.0-1.noarch"),
            ("Install", "p7-epoch-3:1.0-1.noarch"),
        ),
        tx(
            2,
            NOW - 8000,
            ("Replaced", "p7-up-0:1.0-1.noarch"),
            ("Upgrade", "p7-up-0:3.0-1.noarch"),
            ("Upgrade", "p7-epoch-3:2.0-1.noarch"),
            ("Replaced", "p7-epoch-3:1.0-1.noarch"),
            ("Downgrade", "p7-arch-0:1.0-1.x86_64"),
            ("Replaced", "p7-arch-0:2.0-1.noarch"),
            ("Reinstall", "p7-r-0:1-1.noarch"),
            ("Replaced", "p7-r-0:1-1.noarch"),
            ("Upgrade", "p7-lone-0:2-1.noarch"),
            ("Replaced", "p7-old-0:1.0-1.noarch"),
            ("Remove", "p7-rm-0:1.0-1.noarch"),
            ("Reason Change", "p7-x-0:1-1.noarch"),
        ),
    )
    reader = dnf5()
    events, truncated = reader.read(NOW, history)
    assert not truncated
    assert summary(events) == [
        ("install", "p7-up", "noarch", None, "1.0-1"),
        ("install", "p7-epoch", "noarch", None, "3:1.0-1"),
        ("upgrade", "p7-up", "noarch", "1.0-1", "3.0-1"),
        ("upgrade", "p7-epoch", "noarch", "3:1.0-1", "3:2.0-1"),
        ("downgrade", "p7-arch", "x86_64", "2.0-1", "1.0-1"),
        ("reinstall", "p7-r", "noarch", "1-1", "1-1"),
        ("upgrade", "p7-lone", "noarch", None, "2-1"),
        ("remove", "p7-old", "noarch", "1.0-1", None),
        ("remove", "p7-rm", "noarch", "1.0-1", None),
    ]
    assert events[2]["key"] == key(
        "dnf",
        str(NOW - 8000),
        "Upgrade",
        "p7-up-0:3.0-1.noarch",
        "p7-up-0:1.0-1.noarch",
    )
    assert events[2]["time"] == events[2]["transaction"] == iso(NOW - 8000)
    assert reader.pending == history_cursor(
        id=2, start_time=NOW - 8000, first_start_time=NOW - 9000
    )
    assert len(history.infos()) == 1


def test_a_running_dnf5_transaction_holds_only_while_it_is_the_newest():
    """R2."""
    history = History(
        tx(1, NOW - 900, ("Install", "a-0:1-1.noarch")),
        tx(2, NOW - 800, ("Install", "b-0:1-1.noarch"), end=0, status="Started"),
    )
    reader = dnf5()
    events, _ = reader.read(NOW, history)
    assert [e["name"] for e in events] == ["a"]
    assert reader.pending["id"] == 1
    history.transactions.append(tx(3, NOW - 100, ("Install", "c-0:1-1.noarch")))
    events, _ = reader.read(NOW, history)
    assert [e["name"] for e in events] == ["a", "c"]
    assert reader.pending["id"] == 3


def test_a_running_first_transaction_leaves_no_cursor():
    history = History(tx(1, NOW - 900, end=0, status="Started"))
    reader = dnf5()
    assert reader.read(NOW, history) == ([], False)
    assert reader.pending is None


def test_a_dnf5_error_transaction_whose_rpmdb_did_not_change_gives_nothing():
    history = History(
        tx(
            7,
            NOW - 900,
            ("Upgrade", "p8-up-0:2.0-1.noarch"),
            ("Replaced", "p8-up-0:1.0-1.noarch"),
            status="Error",
            unchanged=True,
        )
    )
    events, _ = dnf5().read(NOW, history)
    assert events == [] and history.rpm is None
    assert not [c for c in history.calls if c[0] == "rpm"]


def installed(rows, taken_at=NOW):
    return dnf_events.Installed(rows, taken_at)


def test_id_5s_shape_sends_the_package_rpm_installed():
    """F3 test 1: p8-ok sent, p8-fail not."""
    start = NOW - 900
    history = History(
        tx(
            5,
            start,
            ("Install", "p8-ok-0:1.0-1.noarch"),
            ("Install", "p8-fail-0:1.0-1.noarch"),
            status="Error",
        )
    )
    events, _ = dnf5().read(
        NOW,
        history,
        installed(
            [("p8-ok", "noarch", "1.0-1", start), ("other", "noarch", "1-1", start)]
        ),
    )
    assert summary(events) == [("install", "p8-ok", "noarch", None, "1.0-1")]


def test_id_10s_shape_is_sent():
    """F3 test 2: a failed %post, the package installed."""
    start = NOW - 900
    history = History(
        tx(
            10,
            start,
            ("Install", "p8-post-0:1.0-1.noarch"),
            end=start + 2,
            status="Error",
        )
    )
    events, _ = dnf5().read(
        NOW, history, installed([("p8-post", "noarch", "0:1.0-1", start + 2)])
    )
    assert summary(events) == [("install", "p8-post", "noarch", None, "1.0-1")]


def test_an_installtime_outside_the_window_is_not_sent():
    """F3 test 4."""
    start = NOW - 900
    history = History(
        tx(
            10,
            start,
            ("Install", "p8-post-0:1.0-1.noarch"),
            end=start + 2,
            status="Error",
        )
    )
    for at in (start - 1, start + 3):
        events, _ = dnf5().read(
            NOW, history, installed([("p8-post", "noarch", "1.0-1", at)])
        )
        assert events == []


def test_a_snapshot_older_than_the_end_holds_the_cursor():
    """F3 test 5 (precision 1)."""
    start = NOW - 900
    history = History(
        tx(1, start - 100, ("Install", "a-0:1-1.noarch")),
        tx(
            2,
            start,
            ("Install", "p8-post-0:1.0-1.noarch"),
            end=start + 2,
            status="Error",
        ),
        tx(3, start + 50, ("Install", "c-0:1-1.noarch")),
    )
    reader = dnf5()
    rows = [("p8-post", "noarch", "1.0-1", start + 1)]
    for taken_at in (start + 1, start + 2.9):
        events, _ = reader.read(NOW, history, installed(rows, taken_at))
        assert [e["name"] for e in events] == ["a"] and reader.pending["id"] == 1
    events, _ = reader.read(NOW, history, installed(rows, start + 3))
    assert [e["name"] for e in events] == ["a", "p8-post", "c"]


def test_a_remove_in_an_error_transaction_is_not_sent():
    """F3 test 6."""
    start = NOW - 900
    history = History(
        tx(
            9,
            start,
            ("Remove", "p8-rm-0:1.0-1.noarch"),
            ("Upgrade", "p8-up-0:2-1.noarch"),
            ("Replaced", "p8-up-0:1-1.noarch"),
            ("Replaced", "p8-obs-0:1-1.noarch"),
            status="Error",
        )
    )
    events, _ = dnf5().read(
        NOW, history, installed([("p8-up", "noarch", "2-1", start)])
    )
    assert summary(events) == [("upgrade", "p8-up", "noarch", "1-1", "2-1")]


def test_without_step_1s_rpm_read_step_3_runs_its_own_only_when_needed():
    """F3 precision 2: one rpm -qa, only for an Error transaction whose
    rpmdb changed."""
    start = NOW - 900
    ok_only = History(tx(1, start, ("Install", "a-0:1-1.noarch")))
    dnf5().read(NOW, ok_only, dnf_events.Installed())
    assert [c[0] for c in ok_only.calls] == ["dnf5", "dnf5"]
    error = History(
        tx(1, start, ("Install", "a-0:1-1.noarch"), status="Error"),
        tx(2, start + 10, ("Install", "b-0:1-1.noarch"), status="Error"),
        rpm=[("a", "noarch", "1-1", start), ("b", "noarch", "1-1", start + 10)],
    )
    with mock.patch.object(dnf_state, "_now", return_value=NOW):
        events, _ = dnf5().read(NOW, error, dnf_events.Installed())
    assert [e["name"] for e in events] == ["a", "b"]
    assert [c for c in error.calls if c[0] == "rpm"] == [
        ["rpm", "-qa", "--qf", dnf_state.RPM_QA_QF]
    ]


def test_an_rpm_read_that_fails_makes_the_events_null():
    """F9 (p1/red-team#1/2#2): rpm cannot be read for an Error transaction
    whose rpmdb changed: the events read null (unknown, logged once), never
    [] with the cursor silently held, which kept every later transaction
    unsent."""
    history = History(
        tx(1, NOW - 900, ("Install", "a-0:1-1.noarch"), status="Error"),
        tx(2, NOW - 800, ("Install", "b-0:1-1.noarch")),
    )
    reader = dnf5()
    with mock.patch.object(dnf_events, "log") as log:
        assert reader.read(NOW, history) == (None, False)
        assert reader.pending is None
        assert log.call_args[0] == (
            "dnf_events: dnf5 history not read: rpm_unreadable",
            "error",
        )
        bad = dnf_events.Installed()
        with mock.patch.object(dnf_state, "parse_rpm_qa", return_value=None):
            history.rpm = [("a", "noarch", "1-1", NOW - 900)]
            assert reader.read(NOW, history, bad) == (None, False)
        assert log.call_args[0][1] == "debug"
    with mock.patch.object(dnf_state, "_now", return_value=NOW):
        events, _ = reader.read(NOW, history, dnf_events.Installed())
    assert [e["name"] for e in events] == ["a", "b"]


def test_an_empty_rpm_listing_makes_the_events_null():
    """p3/targeted#1/2#1: `rpm -qa` exiting 0 with no row proves nothing;
    read as rpm unreadable (null, the cursor kept), never [] with the Error
    transaction passed."""
    history = History(
        tx(1, NOW - 900, ("Install", "a-0:1-1.noarch"), status="Error"),
        tx(2, NOW - 800, ("Install", "b-0:1-1.noarch")),
    )
    reader = dnf5()
    with mock.patch.object(dnf_events, "log") as log:
        assert reader.read(NOW, history, installed([])) == (None, False)
    assert reader.pending is None
    assert log.call_args[0] == (
        "dnf_events: dnf5 history not read: rpm_unreadable",
        "error",
    )
    with mock.patch.object(dnf_state, "_now", return_value=NOW):
        history.rpm = []
        assert reader.read(NOW, history, dnf_events.Installed()) == (None, False)


def test_an_rpm_read_taken_before_the_end_holds_the_error_transaction():
    history = History(tx(1, NOW - 900, ("Install", "a-0:1-1.noarch"), status="Error"))
    rows = [("a", "noarch", "1-1", NOW - 900)]
    reader = dnf5()
    assert reader.read(NOW, history, dnf_events.Installed(rows, NOW - 900)) == (
        [],
        False,
    )
    assert reader.pending is None


@pytest.mark.parametrize(
    "ahead, passed", [(OPEN_HOLD_S + 1, True), (OPEN_HOLD_S, False)]
)
def test_an_error_transaction_dated_ahead_passes_with_no_event(ahead, passed):
    """p2/outside-voice#7: an Error transaction whose end is more than
    OPEN_HOLD past the clock (the clock moved back) passes with no event,
    logged once, instead of holding every later transaction; at OPEN_HOLD
    it is still held for an rpm read after its end."""
    history = History(
        tx(
            1,
            NOW - 900,
            ("Install", "a-0:1-1.noarch"),
            status="Error",
            end=NOW + ahead,
        ),
        tx(2, NOW - 800, ("Install", "b-0:1-1.noarch")),
    )
    rows = [("a", "noarch", "1-1", NOW - 900)]
    reader = dnf5()
    with mock.patch.object(dnf_events, "log") as log:
        for _ in range(2):
            events, _ = reader.read(NOW, history, dnf_events.Installed(rows, NOW))
    if passed:
        assert [e["name"] for e in events] == ["b"]
        assert reader.pending["id"] == 2
        assert log.call_args_list == [
            mock.call(
                "dnf_events: an Error transaction dated ahead of the clock "
                "passed with no event",
                "error",
            )
        ]
    else:
        assert events == [] and reader.pending is None
        assert log.call_args_list == []


def test_the_dated_ahead_log_set_is_bounded():
    reader = dnf5()
    reader._ahead_logged = set(range(dnf_events.MAX_EVENTS))
    history = History(
        tx(1, NOW - 900, ("Install", "a-0:1-1.noarch"), status="Error", end=NOW * 2)
    )
    with mock.patch.object(dnf_events, "log"):
        reader.read(NOW, history, dnf_events.Installed([], NOW))
    assert reader._ahead_logged == {NOW - 900}


def test_a_finished_status_other_than_ok_or_error_gives_nothing():
    """F10: only an Error transaction is judged under F3."""
    history = History(
        tx(1, NOW - 900, ("Install", "a-0:1-1.noarch"), status="Aborted"),
        rpm=[("a", "noarch", "1-1", NOW - 900)],
    )
    reader = dnf5()
    with mock.patch.object(dnf_state, "_now", return_value=NOW):
        assert reader.read(NOW, history, dnf_events.Installed()) == ([], False)
    assert reader.pending["id"] == 1
    assert [c for c in history.calls if c[0] == "rpm"] == []


def test_dnf5_cursor_resume_rebuild_and_backfill(tmp_path):
    history = History(
        tx(1, NOW - 8 * DAY, ("Install", "old-0:1-1.noarch")),
        tx(2, NOW - 900, ("Install", "a-0:1-1.noarch")),
        tx(3, NOW - 800, ("Install", "b-0:1-1.noarch"), status="Error", unchanged=True),
    )
    reader = dnf5(tmp_path)
    events, _ = reader.read(NOW, history)
    assert [e["name"] for e in events] == ["a"]
    reader.commit()
    cursor = dnf_events.load_cursor(str(tmp_path / "dnf_events_cursor"), 5)
    assert cursor == history_cursor(
        id=3, start_time=NOW - 800, first_start_time=NOW - 8 * DAY
    )
    assert reader.read(NOW, history) == ([], False)
    assert reader.pending is None
    history.transactions.append(tx(4, NOW - 100, ("Install", "c-0:1-1.noarch")))
    events, _ = reader.read(NOW, history)
    assert [e["name"] for e in events] == ["c"]
    # Rebuilt: ids restart, the first start differs: from the cursor's time.
    rebuilt = History(
        tx(1, NOW - 850, ("Install", "x-0:1-1.noarch")),
        tx(2, NOW - 800, ("Install", "y-0:1-1.noarch")),
    )
    events, _ = reader.read(NOW, rebuilt)
    assert [e["name"] for e in events] == ["y"]
    # The cursor's id gone (same first start): from its time too.
    gone = History(
        tx(1, NOW - 8 * DAY), tx(5, NOW - 800, ("Install", "z-0:1-1.noarch"))
    )
    events, _ = reader.read(NOW, gone)
    assert [e["name"] for e in events] == ["z"]


def test_dnf5_cap_cuts_inside_a_transaction_and_resumes(tmp_path):
    history = History(
        tx(1, NOW - 900, *[("Install", f"p{i}-0:1-1.noarch") for i in range(5)]),
        tx(2, NOW - 800, ("Install", "q-0:1-1.noarch")),
    )
    reader = dnf5(tmp_path)
    with mock.patch.object(dnf_events, "MAX_EVENTS", 2):
        names = []
        for _ in range(4):
            events, truncated = reader.read(NOW, history)
            names.append([e["name"] for e in events])
            reader.commit()
    assert names == [["p0", "p1"], ["p2", "p3"], ["p4", "q"], []]
    assert not reader.more


def test_dnf5_resumes_past_the_last_key_sent_when_rpm_shows_fewer(tmp_path):
    """F1 (p1/outside-voice#1): an Error transaction cut after a; a is then
    removed, so rpm proves only b and c. The next reads send b, then c:
    the resume goes by the key of the last event sent, never an index into
    a list that shrank."""
    start = NOW - 7200
    history = History(
        tx(1, start, *[("Install", f"{n}-0:1-1.x86_64") for n in "abc"], status="Error")
    )

    def installed(names):
        rows = [(n, "x86_64", "1-1", start) for n in names]
        return dnf_events.Installed(rows, NOW)

    reader = dnf5(tmp_path)
    sent = []
    with mock.patch.object(dnf_events, "MAX_EVENTS", 1):
        for names in ("abc", "bc", "bc", "bc"):
            events, _ = reader.read(NOW, history, installed(names))
            sent += [e["name"] for e in events]
            reader.commit()
    assert sent == ["a", "b", "c"]
    cursor = dnf_events.load_cursor(str(tmp_path / "dnf_events_cursor"), 5)
    assert cursor["id"] == 1 and cursor["sent"] is None


def test_dnf5_resumes_at_the_start_when_the_last_key_sent_is_gone(tmp_path):
    """The key the cursor names is no longer built (its package left rpm):
    the transaction is sent again whole, the keys drop the repeats."""
    start = NOW - 7200
    history = History(
        tx(1, start, *[("Install", f"{n}-0:1-1.x86_64") for n in "abc"], status="Error")
    )
    reader = dnf5(tmp_path)
    rows = [(n, "x86_64", "1-1", start) for n in "abc"]
    with mock.patch.object(dnf_events, "MAX_EVENTS", 1):
        events, _ = reader.read(NOW, history, dnf_events.Installed(rows, NOW))
        assert [e["name"] for e in events] == ["a"]
        reader.commit()
        events, _ = reader.read(NOW, history, dnf_events.Installed(rows[1:], NOW))
    assert [e["name"] for e in events] == ["b"]
    assert reader.pending["sent"] == events[0]["key"]


def test_a_cut_at_a_transactions_first_event_stops_past_the_one_before(tmp_path):
    history = History(
        tx(1, NOW - 900, ("Install", "a-0:1-1.noarch")),
        tx(2, NOW - 800, ("Install", "b-0:1-1.noarch")),
    )
    reader = dnf5(tmp_path)
    with mock.patch.object(dnf_events, "MAX_EVENTS", 1):
        events, truncated = reader.read(NOW, history)
    assert [e["name"] for e in events] == ["a"] and truncated
    assert reader.pending == history_cursor(
        id=1, start_time=NOW - 900, first_start_time=NOW - 900
    )


def test_dnf5_info_is_read_in_batches():
    history = History(
        *[tx(i, NOW - 900 + i, ("Install", f"p{i}-0:1-1.noarch")) for i in range(1, 6)]
    )
    with mock.patch.object(dnf_events, "INFO_BATCH", 2):
        events, _ = dnf5().read(NOW, history)
    assert len(events) == 5
    assert [c[6:-1] for c in history.infos()] == [["1", "2"], ["3", "4"], ["5"]]


def test_a_later_info_batch_out_of_time_sends_the_earlier_ones(tmp_path):
    """p3/outside-voice#3: a `history info` batch timing out after earlier
    batches were read keeps what they gave, truncated, with the cursor past
    the last transaction sent: the drain goes on from there. The first
    batch timing out, or a later one failing otherwise, reads null."""
    history = History(
        *[tx(i, NOW - 900 + i, ("Install", f"p{i}-0:1-1.noarch")) for i in range(1, 6)]
    )
    real = history.__call__

    def slow_from(first_id, reason="timeout"):
        def run(argv):
            if argv[4:6] == ["history", "info"] and argv[6] == str(first_id):
                raise dnf_state.DnfStateError(reason)
            return real(argv)

        return run

    reader = dnf5(tmp_path)
    with mock.patch.object(dnf_events, "INFO_BATCH", 2):
        events, truncated = reader.read(NOW, slow_from(3))
        assert [e["name"] for e in events] == ["p1", "p2"] and truncated
        assert reader.pending["id"] == 2 and reader.pending["sent"] is None
        reader.commit()
        assert reader.more
        events, truncated = reader.read(NOW, history)
        assert [e["name"] for e in events] == ["p3", "p4", "p5"] and not truncated
        with mock.patch.object(dnf_events, "log") as log:
            assert dnf5().read(NOW, slow_from(1)) == (None, False)
            assert log.call_args[0][0].endswith("not read: timeout")
            assert dnf5().read(NOW, slow_from(3, "command_failed")) == (None, False)
            assert log.call_args[0][0].endswith("not read: command_failed")
        shown, truncated = dnf5(newest=True).read(NOW, slow_from(3))
        assert [e["name"] for e in shown] == ["p1", "p2"] and truncated


def test_an_empty_dnf5_history():
    assert dnf5().read(NOW, History()) == ([], False)


def test_the_dnf5_dry_run_shows_the_last_transactions(tmp_path):
    history = History(
        *[tx(i, NOW - 900 + i, ("Install", f"p{i}-0:1-1.noarch")) for i in range(1, 8)]
    )
    reader = dnf5(tmp_path, newest=True)
    events, truncated = reader.read(NOW, history)
    assert [e["name"] for e in events] == ["p3", "p4", "p5", "p6", "p7"] and truncated
    assert reader.pending is None


def test_the_dnf5_dry_run_counts_its_transactions_by_id(tmp_path):
    """Two dnf5 runs can start in the same second (the fedora recording's
    ids 8 to 10): the dry run's last DRY_RUN_TRANSACTIONS are counted by
    id, not by the start time they share."""
    history = History(
        *[tx(i, NOW - 900, ("Install", f"p{i}-0:1-1.noarch")) for i in range(1, 8)]
    )
    events, truncated = dnf5(tmp_path, newest=True).read(NOW, history)
    assert [e["name"] for e in events] == ["p3", "p4", "p5", "p6", "p7"] and truncated


@pytest.mark.parametrize(
    "answer",
    [
        (1, "", "Failed to open database"),
        (0, "not json", ""),
        (0, "{}", ""),
        (0, "[1]", ""),
        (
            0,
            json.dumps([{"id": 0, "start_time": 1, "end_time": 1, "status": "Ok"}]),
            "",
        ),
        (
            0,
            json.dumps([{"id": 1, "start_time": 1, "end_time": None, "status": "Ok"}]),
            "",
        ),
        (0, json.dumps([{"id": 1, "start_time": 1, "end_time": 1, "status": 3}]), ""),
    ],
)
def test_a_history_list_that_does_not_read_is_null(answer):
    reader = dnf5()
    with mock.patch.object(dnf_events, "log") as log:
        assert reader.read(NOW, lambda argv: answer) == (None, False)
    assert log.call_args[0][1] == "error"


def info_answer(entries):
    listing = json.dumps(
        [{"id": 1, "start_time": NOW - 900, "end_time": NOW - 900, "status": "Ok"}]
    )

    def run(argv):
        if argv[5] == "list":
            return 0, listing, ""
        return entries

    return run


@pytest.mark.parametrize(
    "answer",
    [
        (1, "", "x"),
        (0, "nope", ""),
        (0, "{}", ""),
        (0, "[1]", ""),
        (0, json.dumps([{"id": 1}]), ""),
        (
            0,
            json.dumps(
                [
                    {
                        "id": 1,
                        "packages": [],
                        "rpmdb_version_begin": 1,
                        "rpmdb_version_end": "a",
                    }
                ]
            ),
            "",
        ),
        (
            0,
            json.dumps(
                [
                    {
                        "id": 1,
                        "packages": [1],
                        "rpmdb_version_begin": "a",
                        "rpmdb_version_end": "a",
                    }
                ]
            ),
            "",
        ),
        (
            0,
            json.dumps(
                [
                    {
                        "id": 1,
                        "packages": [{"action": 1, "nevra": "a"}],
                        "rpmdb_version_begin": "a",
                        "rpmdb_version_end": "a",
                    }
                ]
            ),
            "",
        ),
        (0, "[]", ""),
    ],
)
def test_a_history_info_that_does_not_read_is_null(answer):
    assert dnf5().read(NOW, info_answer(answer)) == (None, False)


def test_a_history_command_that_times_out_is_null_and_logged_once():
    def run(argv):
        raise dnf_state.DnfStateError("timeout")

    reader = dnf5()
    with mock.patch.object(dnf_events, "log") as log:
        assert reader.read(NOW, run) == (None, False)
        assert reader.read(NOW, run) == (None, False)
    assert [c[0] for c in log.call_args_list] == [
        ("dnf_events: dnf5 history not read: timeout", "error"),
        ("dnf_events: dnf5 history not read: timeout", "debug"),
    ]


# --- Privacy -----------------------------------------------------------------


def test_nothing_but_the_event_fields_leaves_the_host(tmp_path):
    """Canaries in every field dnf writes beside an event (user, command
    line, comment, reason, repository, scriptlet output): none reaches the
    events or a log line."""
    lines = []
    with mock.patch.object(dnf_events, "log", side_effect=lambda *a: lines.append(a)):
        history = History(tx(1, NOW - 900, ("Install", "a-0:1-1.noarch")))
        events5, _ = dnf5().read(NOW, history)
        host = Host(tmp_path)
        host.append(
            marker(NOW - 900)
            + line(NOW - 900, "INFO", "CANARY-SCRIPTLET-OUTPUT")
            + "CANARY-BARE-OUTPUT\n"
            + change(NOW - 900, "Installed", "a-1-1.noarch")
            + error(NOW - 900, "Error in POSTIN scriptlet in rpm package CANARY-POSTIN")
        )
        events4, _ = host.read()
    text = json.dumps([events5, events4, lines])
    assert "CANARY" not in text
    assert len(events5) == len(events4) == 1
    for event in events5 + events4:
        assert set(event) == {
            "key",
            "time",
            "transaction",
            "action",
            "name",
            "arch",
            "from",
            "to",
        }


def test_the_cap_cuts_inside_the_scan_at_a_closed_transaction(tmp_path):
    host = Host(tmp_path)
    t = NOW - 7200
    host.append(
        "".join(
            marker(t + i) + change(t + i, "Installed", f"p{i}-1-1.noarch")
            for i in range(3)
        )
    )
    with mock.patch.object(dnf_events, "MAX_EVENTS", 1):
        events, truncated = host.read()
        assert truncated and [e["name"] for e in events] == ["p0"]
        assert host.reader.pending["transaction"] == t + 1
        host.commit()
        events, truncated = host.read()
        assert truncated and [e["name"] for e in events] == ["p1"]


def test_a_file_gone_between_the_listing_and_its_stat_has_no_identity(tmp_path):
    host = Host(tmp_path)
    host.append(marker(NOW - 7200))
    names = [("dnf.rpm.log.1", 1, False), ("dnf.rpm.log", 0, False)]
    with mock.patch.object(dnf_events, "_names", return_value=names):
        found = dnf_events._identities(host.log)
    assert list(found) == ["dnf.rpm.log"]


def test_a_compressed_rotation_on_the_same_inode_resumes_at_the_offset(tmp_path):
    """The .gz took the cursor's inode and holds the same first line: the
    same log, compressed, so its decompressed offset is the cursor's. The
    cursor is pointed at the .gz's identity, since whether a file system
    reuses the inode is its own choice (F11, p1/targeted#2/2#1)."""
    host = Host(tmp_path)
    t = NOW - 7200
    text = marker(t) + change(t, "Installed", "a-1-1.noarch")
    host.append(text)
    host.read()
    host.commit()
    text += change(t + 1, "Installed", "b-1-1.noarch")
    os.remove(host.log)
    gz = host.write("dnf.rpm.log.1.gz", text, mtime=t + 1, compress=True)
    host.write(
        "dnf.rpm.log", marker(t + 10) + change(t + 10, "Installed", "c-1-1.noarch")
    )
    st = os.stat(gz)
    host.reader._committed.update(dev=st.st_dev, ino=st.st_ino)
    events, _ = host.read()
    assert [e["name"] for e in events] == ["b", "c"]


# --- In the dnf reader (dnf_state) --------------------------------------------


def test_step3_commands_have_their_own_stall_slot(monkeypatch):
    """A step 3 command still running holds back step 3's next commands,
    never step 1's or step 2's, and theirs never hold back step 3 (R7)."""
    import threading

    release = threading.Event()
    stuck = threading.Thread(target=release.wait, daemon=True)
    stuck.start()
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return dnf_state.subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(dnf_state.subprocess, "run", run)
    reader = dnf_state._Reader()
    monkeypatch.setattr(dnf_state, "_stalled_events", stuck)
    with pytest.raises(dnf_state.DnfStateError):
        reader.run(["three"], events=True)
    assert reader.run(["one"]) == (0, "", "")
    assert reader.run(["two"], pending=True) == (0, "", "")
    monkeypatch.setattr(dnf_state, "_stalled_events", None)
    monkeypatch.setattr(dnf_state, "_stalled_command", stuck)
    monkeypatch.setattr(dnf_state, "_stalled_pending", stuck)
    assert reader.run(["three"], events=True) == (0, "", "")
    assert calls == [["one"], ["two"], ["three"]]
    release.set()
    stuck.join(5)


def test_a_stalled_step3_command_takes_the_step3_slot(monkeypatch):
    class Stuck:
        def is_alive(self):
            return True

    stuck = Stuck()

    def bounded(fn, timeout, name=None):
        raise dnf_state.WorkerTimeout(stuck, timeout)

    monkeypatch.setattr(dnf_state, "call_bounded", bounded)
    with pytest.raises(dnf_state.DnfStateError):
        dnf_state._Reader().run(["x"], events=True)
    assert dnf_state._stalled_events is stuck
    assert dnf_state._stalled_command is None and dnf_state._stalled_pending is None


def test_a_stalled_step3_leaves_steps_1_and_2_whole(tmp_path, monkeypatch):
    """A history command still running from an earlier read: package_events
    null, every other key the full read's, status ok (never dnf_failed)."""
    from tests.dnf_state_replay import collect
    from tests.test_rpm_events_contract import expected

    class Stuck:
        def is_alive(self):
            return True

    monkeypatch.setattr(dnf_state, "_stalled_events", Stuck())
    seen = []
    payload = collect("fedora_events_pending", tmp_path, seen)
    full = expected("fedora_events_pending")
    assert payload["status"] == "ok"
    assert payload["package_events"] is None
    assert payload["truncated"]["package_events"] is False
    assert {
        k: v for k, v in payload.items() if k not in ("package_events", "hash")
    } == {k: v for k, v in full.items() if k not in ("package_events", "hash")}
    assert not any(" history " in k for k in seen)


def test_the_dnf4_read_passes_dnf_confs_logdir(tmp_path):
    from tests.dnf_state_replay import collect

    config_dnf4 = dnf_state._config_dnf4

    def moved(repo_files):
        config = config_dnf4(repo_files)
        config.main["logdir"] = "/srv/log"
        return config

    with mock.patch.object(dnf_state, "_config_dnf4", moved):
        payload = collect("rocky9_events", tmp_path, [])
    assert payload["status"] == "ok" and payload["package_events"] is None


@pytest.mark.parametrize("absent, read", [(False, False), (True, True)])
def test_the_dnf4_read_passes_whether_dnf_conf_was_read(tmp_path, absent, read):
    """p2 A: a dnf.conf that could not be read makes the events null; one
    that is not there at all is dnf's defaults (its log at /var/log)."""
    from tests.dnf_state_replay import collect

    config_dnf4 = dnf_state._config_dnf4
    is_absent = dnf_state._absent

    def unread(repo_files):
        config = config_dnf4(repo_files)
        config.readable = False
        return config

    def absent_conf(path):
        if path.endswith(dnf_state.DNF4_CONF):
            return absent
        return is_absent(path)

    with mock.patch.object(dnf_state, "_config_dnf4", unread), mock.patch.object(
        dnf_state, "_absent", absent_conf
    ):
        payload = collect("rocky9_events", tmp_path, [])
    assert payload["status"] == "ok"
    assert (payload["package_events"] is not None) is read


def _failing_first_rpm_qa():
    """The replay's commands, step 1's rpm -qa failing: [rpm -qa runs]."""
    run = dnf_state.subprocess.run
    rpm_runs = []

    def wrapped(argv, **kwargs):
        if argv[:2] == ["rpm", "-qa"]:
            rpm_runs.append(argv)
            if len(rpm_runs) == 1:
                return dnf_state.subprocess.CompletedProcess(
                    argv, 1, stdout=b"", stderr=b"error: rpmdb open failed\n"
                )
        return run(argv, **kwargs)

    return wrapped, rpm_runs


def test_step3_reuses_step_1s_rpm_read(tmp_path):
    """F3 precision 2: the Error transactions are judged against step 1's
    rpm -qa, taken after their end: one rpm -qa in the read."""
    from tests.dnf_state_replay import collect

    seen = []
    payload = collect("fedora_events", tmp_path, seen)
    assert len([k for k in seen if k.startswith("rpm -qa")]) == 1
    assert [e["name"] for e in payload["package_events"] if e["name"] == "p9-ok"]


@pytest.mark.parametrize(
    "name,runs", [("fedora_events", 2), ("fedora_events_empty", 1)]
)
def test_without_step_1s_rpm_read_step3_runs_one_only_for_an_error_batch(
    tmp_path, name, runs
):
    """Step 1's rpm -qa failing: step 3 runs one of its own only when its
    batch holds an Error transaction whose rpmdb changed (fedora_events: ids
    12 and 13), none otherwise (fedora_events_empty: nothing to judge)."""
    from tests import dnf_state_replay

    with dnf_state_replay.replayed(name, tmp_path) as inputs:
        wrapped, rpm_runs = _failing_first_rpm_qa()
        # Nested in the replay's own patch, so both unwind in order (a
        # monkeypatch here would put the replay's fake back for good).
        with mock.patch.object(dnf_state.subprocess, "run", wrapped):
            payload = dnf_state.collect(
                dnf_state.RepositoryChecks(),
                inputs["version"],
                run_checks=False,
                events=dnf_state_replay.events_reader(inputs, tmp_path),
            )
    assert len(rpm_runs) == runs
    names = [e["name"] for e in payload["package_events"]]
    assert ("p9-ok" in names) is (name == "fedora_events")
    assert "p9-fail" not in names


def test_the_replay_puts_the_real_subprocess_run_back():
    import subprocess

    assert dnf_state.subprocess.run is subprocess.run
    assert subprocess.run.__module__ == "subprocess"


def test_every_file_this_module_names_exists():
    # p3/specialist-batched#2/2#1: the docstring named a replay file that
    # never existed.
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    named = re.findall(r"tests/[\w/.]+\.(?:py|json)", __doc__)
    assert named
    for path in named:
        assert os.path.isfile(os.path.join(root, path)), path
