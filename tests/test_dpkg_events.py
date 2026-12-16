"""Unit tests for fivenines_agent/dpkg_events.py (agent #351, apt_state step 3).

The end-to-end payload (rotated files, a DST night, history.log never read)
is pinned by the dpkg_dst_rotation scenario of
tests/test_apt_state_contract.py; these tests cover each rule on its own: the
cursor across reads, rotations and a loss, the cap, the time conversion and
every failure that makes the events null.
"""

import gzip
import json
import os
import stat
import sys
from datetime import datetime, timezone
from unittest import mock

import pytest

from fivenines_agent import dpkg_events

# dpkg.log exists on Debian-family hosts only (the agent never reads it
# elsewhere: apt_state runs only where apt-get exists); these tests use
# inodes, FIFOs and file modes.
pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="dpkg.log is read on Debian-family hosts"
)

PARIS = "/usr/share/zoneinfo/Europe/Paris"
# 2026-12-16 12:00:00 UTC
NOW = int(datetime(2026, 12, 16, 12, tzinfo=timezone.utc).timestamp())
DAY = 86400


def epoch(text):
    return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())


def stamp(at):
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def apt_run(at, *changes):
    """The lines of one apt command at `at` (UTC epoch, read in UTC): an
    unpack run and a configure run, each change one second apart."""
    out = [f"{stamp(at)} startup archives unpack\n"]
    for i, (action, package, old, new) in enumerate(changes, 1):
        out.append(f"{stamp(at + i)} {action} {package} {old} {new}\n")
        out.append(f"{stamp(at + i)} status unpacked {package} {new}\n")
    end = at + len(changes) + 1
    out.append(f"{stamp(end)} startup packages configure\n")
    out.append(f"{stamp(end)} status installed {changes[0][1]} {changes[0][3]}\n")
    return "".join(out)


def install(name, version="1.0-1"):
    return ("install", f"{name}:amd64", "<none>", version)


class Host:
    """A log directory, its dpkg.log, a cursor path and the DpkgLog."""

    def __init__(self, tmp_path, localtime=None):
        self.dir = tmp_path / "log"
        self.dir.mkdir()
        self.log = str(self.dir / "dpkg.log")
        self.cursor = str(tmp_path / "cfg" / "dpkg_log_cursor")
        os.makedirs(os.path.dirname(self.cursor))
        self.localtime = localtime or str(tmp_path / "no-localtime")
        self.dpkg = dpkg_events.DpkgLog(self.cursor)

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

    def read(self, now=NOW, dpkg=None):
        return (dpkg or self.dpkg).read(now, self.log, self.localtime)

    def read_commit(self, now=NOW):
        events, truncated = self.read(now)
        self.dpkg.commit()
        return events, truncated

    def rotate(self, compress_first=False):
        """logrotate with delaycompress: .N.gz shift, .1 compressed to .2.gz
        (a new inode), dpkg.log renamed .1 (same inode), a new dpkg.log."""
        names = sorted(
            (n for n in os.listdir(self.dir) if n.startswith("dpkg.log.")),
            key=lambda n: -int(n.split(".")[2]),
        )
        for name in names:
            number = int(name.split(".")[2])
            if name.endswith(".gz"):
                os.rename(self.dir / name, self.dir / f"dpkg.log.{number + 1}.gz")
            else:
                data = (self.dir / name).read_bytes()
                self.write(f"dpkg.log.{number + 1}.gz", data.decode(), compress=True)
                os.unlink(self.dir / name)
        os.rename(self.log, self.dir / "dpkg.log.1")
        open(self.log, "w").close()


def keys(events):
    return [e["key"] for e in events]


# --- events -------------------------------------------------------------------


def test_event_key_is_the_documented_recipe():
    import hashlib

    fields = ("2026-12-16 07:25:02", "upgrade", "nginx:amd64", "1.0", "1.1")
    assert (
        dpkg_events.event_key(*fields)
        == hashlib.sha256("\n".join(fields).encode()).hexdigest()
    )


def test_make_event_actions():
    t = epoch("2026-12-16 06:25:02")
    tx = epoch("2026-12-16 06:25:00")
    # Logged at 07:25:02 local (UTC+1): the key reads the time as logged.
    logged = "2026-12-16 07:25:02"
    ev = dpkg_events.make_event(
        logged, t, tx, "install", "jq:amd64", "<none>", "1.6-2.1"
    )
    assert ev == {
        "key": dpkg_events.event_key(
            logged, "install", "jq:amd64", "<none>", "1.6-2.1"
        ),
        "time": "2026-12-16T06:25:02Z",
        "transaction": "2026-12-16T06:25:00Z",
        "action": "install",
        "name": "jq",
        "arch": "amd64",
        "from": None,
        "to": "1.6-2.1",
    }
    # An install over leftover conffiles logs their version: not installed.
    leftover = dpkg_events.make_event(
        logged, t, tx, "install", "jq:amd64", "1.5", "1.6"
    )
    assert leftover["from"] is None
    assert leftover["key"] != ev["key"]

    def action(old, new):
        return dpkg_events.make_event(logged, t, tx, "upgrade", "p:all", old, new)[
            "action"
        ]

    assert action("1:1.0-1", "1:1.0-2") == "upgrade"
    assert action("2.0", "1:1.0") == "upgrade"
    assert action("1.0-2", "1.0-1") == "downgrade"
    assert action("1.0~rc1", "1.0~rc1") == "reinstall"
    assert action("<none>", "1.0") == "upgrade"
    removed = dpkg_events.make_event(
        logged, t, tx, "remove", "libfoo1", "2.0", "<none>"
    )
    assert (removed["action"], removed["arch"], removed["from"], removed["to"]) == (
        "remove",
        None,
        "2.0",
        None,
    )
    purged = dpkg_events.make_event(
        logged, t, tx, "purge", "libfoo1:i386", "2.0", "<none>"
    )
    assert (purged["action"], purged["arch"]) == ("purge", "i386")


def test_make_event_scrubs_and_caps():
    t = epoch("2026-12-16 06:25:02")
    ev = dpkg_events.make_event(
        "2026-12-16 06:25:02",
        t,
        t,
        "install",
        "x" * 300 + ":" + "a" * 100,
        "<none>",
        "1\x00",
    )
    assert len(ev["name"]) == dpkg_events.FIELD_MAX
    assert len(ev["arch"]) == dpkg_events.ARCH_MAX
    assert ev["to"] == "1"
    assert dpkg_events._scrub("\x00") is None


# --- time ---------------------------------------------------------------------


def test_load_zone(tmp_path):
    assert dpkg_events.load_zone(str(tmp_path / "missing")) is timezone.utc
    with pytest.raises(dpkg_events.Unreadable):
        dpkg_events.load_zone(str(tmp_path))
    junk = tmp_path / "junk"
    junk.write_bytes(b"not a tzif file")
    with pytest.raises(dpkg_events.Unreadable):
        dpkg_events.load_zone(str(junk))
    big = tmp_path / "big"
    big.write_bytes(b"x" * (dpkg_events.ZONE_MAX_BYTES + 1))
    with pytest.raises(dpkg_events.Unreadable):
        dpkg_events.load_zone(str(big))
    # open() on a FIFO would wait for a writer: refused unread.
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(dpkg_events.Unreadable):
        dpkg_events.load_zone(str(fifo))
    with mock.patch.object(dpkg_events.os, "open", side_effect=PermissionError):
        with pytest.raises(dpkg_events.Unreadable):
            dpkg_events.load_zone(str(junk))
    # A cut TZif raises struct.error, not ValueError: still unreadable.
    cut = tmp_path / "cut"
    cut.write_bytes(b"TZif2" + b"\0" * 10)
    with pytest.raises(dpkg_events.Unreadable):
        dpkg_events.load_zone(str(cut))


@pytest.fixture
def paris():
    if not os.path.exists(PARIS):
        pytest.skip("no tzdata")
    return PARIS


def test_to_utc_reads_a_repeated_hour_in_order(paris):
    zone = dpkg_events.load_zone(paris)

    def utc(text, prev):
        return dpkg_events.to_utc(zone, datetime.fromisoformat(text), prev)

    # 25 October 2026: 03:00 CEST goes back to 02:00 CET.
    first = utc("2026-10-25 02:50:11", None)
    assert first == epoch("2026-10-25 00:50:11")
    second = utc("2026-10-25 02:10:06", first)
    assert second == epoch("2026-10-25 01:10:06")
    assert utc("2026-10-25 02:20:00", second) == epoch("2026-10-25 01:20:00")
    assert utc("2026-10-25 03:00:00", second) == epoch("2026-10-25 02:00:00")
    # A lone line of the repeated hour reads as the first pass.
    assert utc("2026-10-25 02:10:06", None) == epoch("2026-10-25 00:10:06")
    # A clock stepped back outside a repeated hour keeps its own time.
    assert utc("2026-10-20 10:00:00", epoch("2026-10-20 08:00:05")) == epoch(
        "2026-10-20 08:00:00"
    )
    # Summer time: +2.
    assert utc("2026-07-01 12:00:00", None) == epoch("2026-07-01 10:00:00")


# Value: protects=a dpkg.log crossing a DST fall-back keeps its order and
# its transactions; fails_when=fold handling goes or the transaction gap is
# measured on local time; why_new=agent #351 done-when; seam=the zone file;
# no_claim=a zone changed between two lines.
def test_read_across_a_dst_change(tmp_path, paris):
    host = Host(tmp_path, localtime=paris)
    host.write(
        "dpkg.log",
        "2026-10-25 02:50:10 startup archives unpack\n"
        "2026-10-25 02:50:11 upgrade tzdata:all 2025b-1 2025b-2\n"
        "2026-10-25 02:50:12 startup packages configure\n"
        "2026-10-25 02:10:05 startup archives unpack\n"
        "2026-10-25 02:10:06 install htop:amd64 <none> 3.2.2-2\n"
        "2026-10-25 02:10:07 startup packages configure\n"
        "2026-10-25 02:11:00 startup packages configure\n"
        "2026-10-25 02:11:01 trigproc man-db:amd64 2.11.2-2 <none>\n",
    )
    events, truncated = host.read(now=epoch("2026-10-26 12:00:00"))
    assert truncated is False
    assert [(e["time"], e["transaction"]) for e in events] == [
        ("2026-10-25T00:50:11Z", "2026-10-25T00:50:10Z"),
        # 40 minutes later in UTC: a new transaction, not 40 minutes earlier.
        ("2026-10-25T01:10:06Z", "2026-10-25T01:10:05Z"),
    ]
    assert host.dpkg.pending["time"] == epoch("2026-10-25 01:11:01")
    assert host.dpkg.pending["transaction"] == epoch("2026-10-25 01:10:05")


# --- files and lines ----------------------------------------------------------


def test_names_order_and_choice(tmp_path):
    host = Host(tmp_path)
    for name in (
        "dpkg.log",
        "dpkg.log.1",
        "dpkg.log.2.gz",
        "dpkg.log.2",
        "dpkg.log.10.gz",
        "dpkg.log.3.gz",
        "dpkg.log.0",
        "dpkg.log.4.xz",
        "dpkg.log.old",
        "history.log",
        "dpkg.log.1.gz.tmp",
    ):
        (host.dir / name).write_bytes(b"")
    assert dpkg_events._names(host.log) == [
        ("dpkg.log.10.gz", True),
        ("dpkg.log.3.gz", True),
        # Mid-compression: the plain one is whole.
        ("dpkg.log.2", False),
        ("dpkg.log.1", False),
        ("dpkg.log", False),
    ]
    with mock.patch.object(dpkg_events, "MAX_ROTATED", 2):
        assert [n for n, _c in dpkg_events._names(host.log)] == [
            "dpkg.log.2",
            "dpkg.log.1",
            "dpkg.log",
        ]
    assert dpkg_events._names(str(tmp_path / "nowhere" / "dpkg.log")) is None
    assert dpkg_events.open_logs(str(tmp_path / "nowhere" / "dpkg.log")) == []
    with mock.patch.object(dpkg_events.os, "listdir", side_effect=PermissionError):
        with pytest.raises(dpkg_events.Unreadable):
            dpkg_events._names(host.log)


def test_open_logs_failures(tmp_path):
    host = Host(tmp_path)
    host.write("dpkg.log.2.gz", "", compress=True)
    os.mkfifo(host.dir / "dpkg.log.1")
    host.write("dpkg.log", "")
    with mock.patch.object(
        dpkg_events, "close_logs", wraps=dpkg_events.close_logs
    ) as close:
        with pytest.raises(dpkg_events.Unreadable) as e:
            dpkg_events.open_logs(host.log)
    assert e.value.reason == "not_a_file"
    # The .2.gz already opened is closed.
    assert len(close.call_args[0][0]) == 1
    assert close.call_args[0][0][0].handle.closed
    os.unlink(host.dir / "dpkg.log.1")
    real_open = os.open

    def refuse(path, flags, *args):
        if str(path).endswith("dpkg.log"):
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args)

    with mock.patch.object(dpkg_events.os, "open", refuse):
        with pytest.raises(dpkg_events.Unreadable) as e:
            dpkg_events.open_logs(host.log)
    assert e.value.reason == "unreadable"

    def vanish(path, flags, *args):
        if str(path).endswith("dpkg.log.2.gz"):
            raise FileNotFoundError(2, "No such file")
        return real_open(path, flags, *args)

    with mock.patch.object(dpkg_events.os, "open", vanish):
        logs = dpkg_events.open_logs(host.log)
    assert [f.name for f in logs] == ["dpkg.log"]
    dpkg_events.close_logs(logs)


def lines_of(data, start=0):
    import io

    return list(dpkg_events.lines(io.BytesIO(data), start))


def test_lines():
    assert lines_of(b"a\nbb\nccc") == [(0, 2, b"a"), (2, 5, b"bb")]
    assert lines_of(b"a\nbb\n", start=2) == [(2, 5, b"bb")]
    long = b"x" * (dpkg_events.LINE_MAX + 10)
    assert lines_of(b"a\n" + long + b"\nb\n") == [
        (0, 2, b"a"),
        (2, 2 + len(long) + 1, None),
        (2 + len(long) + 1, 2 + len(long) + 3, b"b"),
    ]
    # An overlong line still being written: nothing past it.
    assert lines_of(b"a\n" + long) == [(0, 2, b"a")]
    huge = b"y" * (dpkg_events.LINE_MAX * 3) + b"\n"
    assert lines_of(huge) == [(0, len(huge), None)]
    with mock.patch.object(dpkg_events, "LOG_MAX_BYTES", 5):
        with pytest.raises(dpkg_events.Unreadable):
            lines_of(b"a\nbb\nccc\n")
        with pytest.raises(dpkg_events.Unreadable):
            lines_of(long + b"\n")
    with mock.patch.object(dpkg_events, "LOG_MAX_BYTES", dpkg_events.LINE_MAX + 5):
        with pytest.raises(dpkg_events.Unreadable):
            lines_of(long + b"\n")


def test_parse_line():
    assert dpkg_events.parse_line(None) is None
    assert dpkg_events.parse_line(b"garbage") is None
    assert dpkg_events.parse_line(b"2026-13-45 10:00:00 startup x") is None
    assert dpkg_events.parse_line(b"2026-12-16 10:00:00  ") is None
    local, words, logged = dpkg_events.parse_line(
        b"2026-12-16 10:00:00 upgrade p:amd64 1.0 1.\xff1"
    )
    assert local == datetime(2026, 12, 16, 10)
    assert words == ["upgrade", "p:amd64", "1.0", "1.\ufffd1"]
    assert logged == "2026-12-16 10:00:00"


def test_acknowledged():
    assert dpkg_events.acknowledged({"status": "ok", "dpkg_events": "stored"})
    for answer in (
        None,
        {},
        [],
        {"status": "ok"},
        {"status": "ok", "changed": True},
        {"status": "ignored", "reason": "too_large", "dpkg_events": "stored"},
        {"status": "ok", "dpkg_events": "ignored"},
        {"status": "ok", "dpkg_events": True},
    ):
        assert not dpkg_events.acknowledged(answer), answer


# --- the cursor ---------------------------------------------------------------


GOOD = {
    "version": 1,
    "dev": 1,
    "ino": 2,
    "head": "a" * 64,
    "offset": 3,
    "time": 4,
    "transaction": 5,
}


@pytest.mark.parametrize(
    "change, valid",
    [
        ({}, True),
        ({"time": None, "transaction": None}, True),
        # One without the other is no cursor a read writes.
        ({"time": None}, False),
        ({"transaction": None}, False),
        ({"version": 2}, False),
        ({"dev": -1}, False),
        ({"offset": True}, False),
        ({"ino": "2"}, False),
        ({"time": 1.5}, False),
        ({"transaction": "x"}, False),
        ({"head": None}, True),
        ({"head": 7}, False),
        ({"head": "A" * 64}, False),
    ],
)
def test_valid_cursor(change, valid):
    assert dpkg_events.valid_cursor(dict(GOOD, **change)) is valid


def test_valid_cursor_needs_an_object():
    assert dpkg_events.valid_cursor([GOOD]) is False


def test_load_and_save_cursor(tmp_path, capsys):
    path = str(tmp_path / "dpkg_log_cursor")
    assert dpkg_events.load_cursor(path) is None
    # A temp file an older run left world-readable is healed.
    with open(path + ".tmp", "w") as f:
        f.write("stale")
    os.chmod(path + ".tmp", 0o644)
    dpkg_events.save_cursor(path, GOOD)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert not os.path.exists(path + ".tmp")
    assert dpkg_events.load_cursor(path) == GOOD
    with open(path, "w") as f:
        f.write("{not json")
    assert dpkg_events.load_cursor(path) is None
    with open(path, "w") as f:
        json.dump(dict(GOOD, version=7), f)
    assert dpkg_events.load_cursor(path) is None
    with open(path, "w") as f:
        f.write(" " * (dpkg_events.CURSOR_MAX_BYTES + 1))
    assert dpkg_events.load_cursor(path) is None
    os.unlink(path)
    os.mkfifo(path)
    assert dpkg_events.load_cursor(path) is None
    with mock.patch.object(
        dpkg_events.os, "open", side_effect=PermissionError(13, "Permission denied")
    ):
        assert dpkg_events.load_cursor(path) is None
    out = capsys.readouterr().out
    assert "ignoring an unreadable cursor" in out
    assert "not a regular file" in out
    assert "cannot open the cursor: Permission denied" in out


# --- reads --------------------------------------------------------------------


def test_first_read_backfills_seven_days(tmp_path):
    host = Host(tmp_path)
    host.write(
        "dpkg.log",
        apt_run(NOW - 8 * DAY, install("old"))
        + apt_run(
            NOW - 6 * DAY, install("recent"), ("remove", "gone:amd64", "1", "<none>")
        )
        + "garbage line\n"
        + f"{stamp(NOW - DAY)} remove bad:amd64 1\n",
    )
    events, truncated = host.read()
    assert [(e["action"], e["name"]) for e in events] == [
        ("install", "recent"),
        ("remove", "gone"),
    ]
    assert truncated is False
    # Nothing is written before commit.
    assert not os.path.exists(host.cursor)
    host.dpkg.commit()
    cursor = dpkg_events.load_cursor(host.cursor)
    assert cursor["offset"] == os.path.getsize(host.log)
    assert cursor["ino"] == os.stat(host.log).st_ino
    assert host.read() == ([], False)


# Value: protects=a read resumes at the cursor in the same file and in the
# file a rotation renamed, and only past what was committed; fails_when=the
# cursor moves before commit, or resumes in the wrong file; why_new=agent
# #351 done-when (a rotation); seam=the log directory; no_claim=copytruncate.
def test_resume_and_rotation(tmp_path):
    host = Host(tmp_path)
    host.write("dpkg.log", apt_run(NOW - 3 * DAY, install("a")))
    first, _ = host.read()
    assert [e["name"] for e in first] == ["a"]
    # Not committed (the POST failed): the next read sends it again.
    host.append(apt_run(NOW - 2 * DAY, install("b")))
    again, _ = host.read_commit()
    assert [e["name"] for e in again] == ["a", "b"]
    host.append(apt_run(NOW - DAY, install("c")))
    host.rotate()
    host.append(apt_run(NOW - 3600, install("d")))
    events, _ = host.read_commit()
    assert [e["name"] for e in events] == ["c", "d"]
    assert host.read() == ([], False)
    # A second rotation compresses .1 (a new inode): the cursor, in the new
    # dpkg.log, is still found.
    host.append(apt_run(NOW - 600, install("e")))
    host.rotate()
    events, _ = host.read_commit()
    assert [e["name"] for e in events] == ["e"]


# Value: protects=a cursor whose file is gone (compressed, truncated, its
# inode reused) falls back to its time, never losing an event, and repeats
# only lines of its own second; fails_when=the fallback reads from the
# horizon (duplicates) or from the end (losses); why_new=agent #351 (.gz
# rotation, lost cursor); seam=the log directory; no_claim=a clock stepped
# back past the cursor.
def test_a_cursor_whose_file_is_gone_falls_back_to_its_time(tmp_path):
    host = Host(tmp_path)
    host.write("dpkg.log", apt_run(NOW - 3 * DAY, install("a"), install("b")))
    sent, _ = host.read_commit()
    # Compressed while the agent was down: the cursor's inode is gone.
    host.append(apt_run(NOW - 2 * DAY, install("c")))
    host.rotate()
    host.rotate()
    host.append(apt_run(NOW - DAY, install("d")))
    events, _ = host.read_commit()
    assert [e["name"] for e in events] == ["c", "d"]
    # Truncated in place (copytruncate): offset past the end.
    host.write("dpkg.log", apt_run(NOW - 3600, install("e")))
    events, _ = host.read_commit()
    assert [e["name"] for e in events] == ["e"]
    # The same inode with another first line (inode reused).
    cursor = dpkg_events.load_cursor(host.cursor)
    with open(host.log, "r+") as f:
        f.write("1999")
    host.append(apt_run(NOW - 60, install("f")))
    events, _ = host.read_commit()
    assert [e["name"] for e in events] == ["f"]
    assert cursor["ino"] == os.stat(host.log).st_ino


def test_the_cursor_time_fallback_repeats_its_own_second(tmp_path):
    host = Host(tmp_path)
    at = NOW - DAY
    host.write(
        "dpkg.log",
        f"{stamp(at)} startup archives unpack\n"
        f"{stamp(at)} install a:amd64 <none> 1\n"
        f"{stamp(at)} install b:amd64 <none> 1\n",
    )
    with mock.patch.object(dpkg_events, "MAX_EVENTS", 1):
        first, truncated = host.read_commit()
    assert [e["name"] for e in first] == ["a"] and truncated
    host.rotate()
    host.rotate()
    events, _ = host.read_commit()
    # b is new; a comes again (same second as the cursor) under its key.
    assert [e["name"] for e in events] == ["a", "b"]
    assert events[0]["key"] == first[0]["key"]


# Value: protects=a lost cursor (agent reinstall, deleted config dir) sends
# the same keys again, never new ones, so the server's unique index drops
# them; fails_when=the key covers anything a re-read changes (the
# transaction, a counter, the read time); why_new=agent #351 (a reinstall
# gives the same key twice); seam=the cursor file; no_claim=a DST hour.
def test_a_lost_cursor_sends_the_same_keys(tmp_path):
    host = Host(tmp_path)
    host.write(
        "dpkg.log",
        apt_run(NOW - 5 * DAY, install("a"), ("upgrade", "b:all", "1", "2"))
        + apt_run(NOW - 2 * DAY, ("purge", "c:amd64", "3", "<none>")),
    )
    first, _ = host.read_commit()
    os.unlink(host.cursor)
    reinstalled = dpkg_events.DpkgLog(host.cursor)
    second, _ = host.read(dpkg=reinstalled)
    assert keys(second) == keys(first)
    assert second == first
    assert len(set(keys(first))) == 3


# Value: protects=a host whose zone changed between two reads (a lost
# cursor, a reinstall) sends the same keys for the same lines, while `time`
# follows the zone; fails_when=the key hashes the converted UTC time;
# why_new=controller decision on the APT.11 contract (key on the time as
# logged); seam=the zone file; no_claim=a line logged twice in one second.
def test_a_zone_change_keeps_the_keys(tmp_path, paris):
    host = Host(tmp_path)
    host.write(
        "dpkg.log",
        apt_run(NOW - 2 * DAY, install("a"), ("remove", "b:all", "1", "<none>")),
    )
    utc, _ = host.read()
    host.localtime = paris
    local, _ = host.read()
    assert keys(local) == keys(utc)
    assert [e["time"] for e in local] != [e["time"] for e in utc]


# Value: protects=a backfill or a dist-upgrade larger than the cap is sent
# in order, cut after MAX_EVENTS, and drained over the next reads with no
# event lost or repeated and its transaction id kept; fails_when=the cursor
# moves past unsent events, or the split restarts the transaction;
# why_new=agent #351 (the cap); seam=MAX_EVENTS; no_claim=the 10-minute
# drain cadence (tests/test_apt_state.py).
def test_the_cap_is_drained_in_order(tmp_path):
    host = Host(tmp_path)
    changes = [install(f"p{i}") for i in range(7)]
    host.write("dpkg.log", apt_run(NOW - DAY, *changes))
    host.rotate()
    host.append(apt_run(NOW - 3600, install("q0"), install("q1")))
    seen = []
    with mock.patch.object(dpkg_events, "MAX_EVENTS", 3):
        for _ in range(2):
            events, truncated = host.read_commit()
            assert len(events) == 3 and truncated and host.dpkg.more
            seen += events
        # Exactly the cap left: not cut.
        events, truncated = host.read_commit()
        assert len(events) == 3 and not truncated and not host.dpkg.more
        seen += events
        assert host.read() == ([], False)
    assert [e["name"] for e in seen] == [f"p{i}" for i in range(7)] + ["q0", "q1"]
    assert len({e["transaction"] for e in seen[:7]}) == 1


# Value: protects=the events never add more than MAX_EVENTS_BYTES of JSON
# to the /apt_state body, whatever their fields' length, and the rest is
# drained like the count cap; fails_when=the byte budget is dropped or
# counted on another serialization than the synchronizer's; why_new=
# controller decision on the APT.11 contract (cap.bytes_at_cap, the server's
# 6 MB body cap); seam=MAX_EVENTS_BYTES; no_claim=the gzip size.
def test_the_byte_budget_cuts_like_the_count(tmp_path):
    host = Host(tmp_path)
    long = "v" * 300
    host.write(
        "dpkg.log",
        apt_run(
            NOW - DAY, *[("upgrade", f"p{i}:amd64", long, long + "1") for i in range(5)]
        ),
    )
    whole, _ = host.read()
    sizes = [len(json.dumps(e)) for e in whole]
    budget = 2 + sizes[0] + sizes[1] + 4
    seen = []
    with mock.patch.object(dpkg_events, "MAX_EVENTS_BYTES", budget):
        for expected in (2, 2, 1):
            events, truncated = host.read_commit()
            assert len(events) == expected
            assert len(json.dumps(events)) <= budget
            seen += events
    assert truncated is False
    assert seen == whole


def test_a_cap_stop_inside_a_compressed_file_resumes_there(tmp_path):
    host = Host(tmp_path)
    host.write(
        "dpkg.log.2.gz",
        apt_run(NOW - 2 * DAY, *[install(f"p{i}") for i in range(4)]),
        compress=True,
    )
    host.write("dpkg.log", apt_run(NOW - DAY, install("q")))
    with mock.patch.object(dpkg_events, "MAX_EVENTS", 2):
        a, _ = host.read_commit()
        b, _ = host.read_commit()
        c, truncated = host.read_commit()
    assert [e["name"] for e in a + b + c] == ["p0", "p1", "p2", "p3", "q"]
    assert truncated is False


def test_transactions(tmp_path):
    host = Host(tmp_path)
    at = NOW - DAY
    gap = dpkg_events.TRANSACTION_GAP
    host.write(
        "dpkg.log",
        # The log starts mid-run: the first line opens a transaction.
        f"{stamp(at)} install a:amd64 <none> 1\n"
        # A debconf prompt inside one run: no startup, the same transaction.
        f"{stamp(at + 600)} install b:amd64 <none> 1\n"
        # apt's next dpkg run within the gap: the same transaction.
        f"{stamp(at + 600 + gap)} startup packages configure\n"
        f"{stamp(at + 600 + gap)} install c:amd64 <none> 1\n"
        # A run past the gap: a new one.
        f"{stamp(at + 601 + 2 * gap)} startup archives unpack\n"
        f"{stamp(at + 601 + 2 * gap)} install d:amd64 <none> 1\n",
    )
    events, _ = host.read()
    tx = [e["transaction"] for e in events]
    assert tx[0] == tx[1] == tx[2] != tx[3]
    assert tx[3] == events[3]["time"]


def test_old_rotated_files_are_not_read(tmp_path):
    host = Host(tmp_path)
    old = host.write(
        "dpkg.log.2.gz", apt_run(NOW - 20 * DAY, install("ancient")), compress=True
    )
    os.utime(old, (NOW - 20 * DAY, NOW - 20 * DAY))
    host.write("dpkg.log.1", apt_run(NOW - 3 * DAY, install("a")), mtime=NOW - 3 * DAY)
    host.write("dpkg.log", "")
    with mock.patch.object(dpkg_events, "lines", wraps=dpkg_events.lines) as read:
        events, _ = host.read()
    assert [e["name"] for e in events] == ["a"]
    # dpkg.log.1 and dpkg.log only.
    assert read.call_count == 2
    # An empty dpkg.log leaves the cursor at the end of dpkg.log.1.
    assert host.dpkg.pending["ino"] == os.stat(host.dir / "dpkg.log.1").st_ino


def test_no_log_is_no_change(tmp_path):
    host = Host(tmp_path)
    assert host.read() == ([], False)
    assert host.dpkg.pending is None
    # A cursor is kept as it is.
    dpkg_events.save_cursor(host.cursor, GOOD)
    host.read_commit()
    assert dpkg_events.load_cursor(host.cursor) == GOOD
    os.rmdir(host.dir)
    assert host.read() == ([], False)


def test_a_log_whose_first_line_is_overlong(tmp_path):
    host = Host(tmp_path)
    host.write("dpkg.log", "x" * (dpkg_events.LINE_MAX + 1) + "\n")
    host.append(apt_run(NOW - DAY, install("a")))
    events, _ = host.read_commit()
    assert [e["name"] for e in events] == ["a"]
    assert dpkg_events.load_cursor(host.cursor)["head"] is None
    host.append(apt_run(NOW - 60, install("b")))
    events, _ = host.read_commit()
    assert [e["name"] for e in events] == ["b"]


def test_a_log_of_lines_dpkg_never_writes(tmp_path):
    host = Host(tmp_path)
    host.write("dpkg.log", "garbage\n")
    assert host.read_commit() == ([], False)
    cursor = dpkg_events.load_cursor(host.cursor)
    assert (cursor["time"], cursor["transaction"], cursor["offset"]) == (None, None, 8)
    host.append(apt_run(NOW - 60, install("a")))
    events, _ = host.read_commit()
    assert [e["name"] for e in events] == ["a"]


def test_dry_run_keeps_the_last_transactions(tmp_path):
    host = Host(tmp_path)
    text = "".join(
        apt_run(NOW - DAY + i * 1000, install(f"p{i}"), install(f"q{i}"))
        for i in range(7)
    )
    host.write("dpkg.log", text)
    dpkg_events.save_cursor(host.cursor, GOOD)
    dry = dpkg_events.DpkgLog(newest=True)
    events, truncated = dry.read(NOW, host.log, host.localtime)
    assert [e["name"] for e in events] == [
        n for i in range(2, 7) for n in (f"p{i}", f"q{i}")
    ]
    assert truncated is True
    assert dry.pending is None
    with mock.patch.object(dpkg_events, "MAX_EVENTS", 3):
        events, truncated = dry.read(NOW, host.log, host.localtime)
    assert [e["name"] for e in events] == ["q5", "p6", "q6"]
    assert truncated is True
    host.write("dpkg.log", apt_run(NOW - DAY, install("only")))
    assert dry.read(NOW, host.log, host.localtime)[1] is False
    # The cursor was neither read nor written.
    assert dpkg_events.load_cursor(host.cursor) == GOOD


# --- failures -----------------------------------------------------------------


# Value: protects=an unreadable log is null (unknown), never [] (no
# change), and the cursor does not move; fails_when=a failure reads as an
# empty list or commits; why_new=agent #351 failure contract; seam=the files;
# no_claim=a real EIO.
@pytest.mark.parametrize(
    "breakage, reason",
    [
        ("damaged_gz", "BadGzipFile"),
        ("cut_gz", "EOFError"),
        ("zone", "timezone_unreadable"),
        ("fifo", "not_a_file"),
        ("too_large", "too_large"),
        ("too_large_gz", "too_large"),
    ],
)
def test_an_unreadable_log_is_null(tmp_path, capsys, breakage, reason):
    host = Host(tmp_path)
    host.write("dpkg.log", apt_run(NOW - DAY, install("a")))
    host.read_commit()
    before = dpkg_events.load_cursor(host.cursor)
    host.append(apt_run(NOW - 60, install("b")))
    if breakage == "damaged_gz":
        host.write("dpkg.log.2.gz", "not gzip at all\n")
    elif breakage == "cut_gz":
        data = gzip.compress(apt_run(NOW - 2 * DAY, install("c")).encode())
        (host.dir / "dpkg.log.2.gz").write_bytes(data[:-12])
    elif breakage == "zone":
        os.mkdir(host.localtime)
    elif breakage == "fifo":
        os.mkfifo(host.dir / "dpkg.log.1")
    elif breakage == "too_large_gz":
        # A .gz's size is known only read: past the cap, the read stops.
        many = [install(f"c{i}") for i in range(20)]
        host.write("dpkg.log.2.gz", apt_run(NOW - 2 * DAY, *many), compress=True)
    if breakage in ("damaged_gz", "cut_gz", "too_large_gz"):
        # Its cursor gone (an agent restarted after losing it), the read
        # goes through every file.
        os.unlink(host.cursor)
        host.dpkg = dpkg_events.DpkgLog(host.cursor)
    cap = {"too_large": 10, "too_large_gz": os.path.getsize(host.log)}
    patch = mock.patch.object(dpkg_events, "LOG_MAX_BYTES", cap.get(breakage, 1 << 30))
    with patch:
        assert host.read() == (None, False)
        assert host.dpkg.pending is None
        host.dpkg.commit()
        assert host.read() == (None, False)
    if breakage not in ("damaged_gz", "cut_gz", "too_large_gz"):
        assert dpkg_events.load_cursor(host.cursor) == before
    out = capsys.readouterr().out
    # Once at error, then at debug while the same failure lasts.
    assert out.count("[ERROR]") == 1
    assert f"dpkg.log not read: {reason}" in out


def test_a_rotation_during_the_read_is_null(tmp_path, capsys):
    host = Host(tmp_path)
    host.write("dpkg.log", apt_run(NOW - DAY, install("a")))
    with mock.patch.object(dpkg_events, "_identities", return_value={}):
        assert host.read() == (None, False)
    assert "dpkg.log not read: rotated" in capsys.readouterr().out
    events, _ = host.read()
    assert [e["name"] for e in events] == ["a"]


def test_an_uncompressed_log_over_the_cap_is_refused_unread(tmp_path):
    host = Host(tmp_path)
    host.write("dpkg.log", apt_run(NOW - DAY, install("a")))
    size = os.path.getsize(host.log)
    with mock.patch.object(dpkg_events, "LOG_MAX_BYTES", size - 1):
        with mock.patch.object(dpkg_events._LogFile, "stream") as stream:
            with pytest.raises(dpkg_events.Unreadable) as raised:
                dpkg_events.open_logs(host.log)
    assert raised.value.reason == "too_large"
    stream.assert_not_called()
    with mock.patch.object(dpkg_events, "LOG_MAX_BYTES", size):
        logs = dpkg_events.open_logs(host.log)
    dpkg_events.close_logs(logs)
    assert [f.name for f in logs] == ["dpkg.log"]


# Value: protects=an exception the read did not expect (a parser bug, a
# value no rule covers) makes the events null, never the whole apt_state
# read failed, and is logged at error once a streak; fails_when=it escapes
# or is logged every read; why_new=review F3; seam=to_utc; no_claim=which
# exceptions a real log can raise.
def test_an_unexpected_exception_is_null(tmp_path, capsys):
    host = Host(tmp_path)
    host.write("dpkg.log", apt_run(NOW - DAY, install("a")))
    with mock.patch.object(dpkg_events, "to_utc", side_effect=ValueError("x")):
        assert host.read() == (None, False)
        assert host.dpkg.pending is None
        assert host.read() == (None, False)
    events, _ = host.read()
    assert [e["name"] for e in events] == ["a"]
    with mock.patch.object(dpkg_events, "to_utc", side_effect=ValueError("x")):
        assert host.read() == (None, False)
    out = capsys.readouterr().out
    # At error, at debug while it lasts (not printed at the default level),
    # at error again after a good read.
    assert out.count("[ERROR]") == 2
    assert out.count("dpkg.log not read: ValueError") == 2


# Value: protects=a cursor file with one of time/transaction null (no read
# writes one) is ignored, the read backfilling, instead of crashing every
# read on `epoch - None`; fails_when=valid_cursor accepts it; why_new=review
# T1; seam=the cursor file; no_claim=how such a file came to be.
def test_a_half_null_cursor_is_ignored(tmp_path, capsys):
    host = Host(tmp_path)
    host.write("dpkg.log", apt_run(NOW - DAY, install("a")))
    st = os.stat(host.log)
    with open(host.log, "rb") as f:
        head = dpkg_events.hashlib.sha256(f.readline()).hexdigest()
    cursor = dict(GOOD, dev=st.st_dev, ino=st.st_ino, head=head, offset=0)
    with open(host.cursor, "w") as f:
        json.dump(dict(cursor, time=None), f)
    events, _ = host.read()
    assert [e["name"] for e in events] == ["a"]
    assert "not read" not in capsys.readouterr().out


def test_a_lost_cursor_without_a_time_backfills(tmp_path):
    host = Host(tmp_path)
    host.write(
        "dpkg.log",
        apt_run(NOW - 8 * DAY, install("old")) + apt_run(NOW - DAY, install("a")),
    )
    # Its file is gone (another inode): the read starts at the 7-day floor.
    dpkg_events.save_cursor(
        host.cursor, dict(GOOD, dev=0, ino=0, time=None, transaction=None)
    )
    events, _ = host.read()
    assert [e["name"] for e in events] == ["a"]


def test_identities(tmp_path):
    host = Host(tmp_path)
    host.write("dpkg.log", "")
    st = os.stat(host.log)
    assert dpkg_events._identities(host.log) == {"dpkg.log": (st.st_dev, st.st_ino)}
    with mock.patch.object(dpkg_events.os, "stat", side_effect=FileNotFoundError):
        assert dpkg_events._identities(host.log) == {}


def test_commit_without_a_cursor_path_or_a_writable_dir(tmp_path, capsys):
    host = Host(tmp_path)
    host.write("dpkg.log", apt_run(NOW - DAY, install("a")))
    dry = dpkg_events.DpkgLog()
    dry.read(NOW, host.log, host.localtime)
    assert dry.pending is not None
    dry.commit()
    assert dry.pending is None and not os.path.exists(host.cursor)
    broken = dpkg_events.DpkgLog(str(tmp_path / "missing-dir" / "cursor"))
    for _ in range(2):
        broken.read(NOW, host.log, host.localtime)
        broken.commit()
    out = capsys.readouterr().out
    assert out.count("[ERROR]") == 1
    assert "cannot save the cursor" in out
    # The acknowledged cursor is kept in memory: the next read resumes past
    # the events it covers, never sends them again.
    host.append(apt_run(NOW - 60, install("b")))
    events, _ = broken.read(NOW, host.log, host.localtime)
    assert [e["name"] for e in events] == ["b"]
    broken.cursor_path = host.cursor
    broken.commit()
    assert broken._save_failed is False
    assert os.path.exists(host.cursor)
