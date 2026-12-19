import datetime
import io
import subprocess
import time
from unittest.mock import MagicMock, mock_open, patch

import pytest

from fivenines_agent import cache as cache_mod
from fivenines_agent import raid_storage


class _FakeClock:
    def __init__(self):
        self.t = 1000.0

    def monotonic(self):
        return self.t


@pytest.fixture
def clock(monkeypatch):
    c = _FakeClock()
    monkeypatch.setattr(cache_mod, "time", c)
    raid_storage._cache._entries.clear()
    yield c
    raid_storage._cache._entries.clear()


def test_health_unavailable_returns_empty(clock):
    # mdadm unusable surfaces as no devices parsed from /proc/mdstat (or a
    # failed read); there is no separate availability spawn anymore.
    with patch.multiple(raid_storage, list_raid_devices=lambda: []):
        assert raid_storage.raid_storage_health() == []


def test_health_no_devices_returns_empty(clock):
    with patch.multiple(
        raid_storage,
        get_mdadm_version=lambda: "4.1",
        list_raid_devices=lambda: [],
    ):
        assert raid_storage.raid_storage_health() == []


def test_health_adds_the_mdadm_version_to_every_array(clock):
    with patch.multiple(
        raid_storage,
        get_mdadm_version=lambda: "4.1",
        list_raid_devices=lambda: ["/dev/md0", "/dev/md1"],
        get_raid_info=lambda dev: {"device": dev.split("/")[-1]},
    ):
        result = raid_storage.raid_storage_health()

    assert result == [
        {"device": "md0", "mdadm_version": "4.1"},
        {"device": "md1", "mdadm_version": "4.1"},
    ]


@pytest.mark.parametrize(
    "failure",
    [
        subprocess.TimeoutExpired(["mdadm"], 30),
        subprocess.CalledProcessError(1, ["mdadm"]),
    ],
    ids=["timeout", "mdadm failed"],
)
@pytest.mark.parametrize(
    "failing",
    [("/dev/md1",), ("/dev/md0", "/dev/md1")],
    ids=["one array", "every array"],
)
def test_an_array_whose_read_fails_fails_the_collection(
    clock, monkeypatch, failure, failing
):
    """Value: protects=when the read of an array /proc/mdstat lists fails
    (a timeout, mdadm or sudo exiting non-zero), the collection fails (null),
    which the server reads as "keep every array", and nothing is cached, so
    the next tick reads again; fails_when=the array is left out of the list
    (the server deletes it and resolves its raid_status incident: a dying
    array is exactly the one whose read fails), or every array is and []
    ships (the server deletes them all); why_new=#329; seam=run_privileged;
    no_claim=the server side (null keeps the rows since server #1837)."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    failing = list(failing)

    def run(cmd, **_kwargs):
        if cmd[-1] in failing:
            raise failure
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", run)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.1")
    monkeypatch.setattr(
        raid_storage, "list_raid_devices", lambda: ["/dev/md0", "/dev/md1"]
    )

    with pytest.raises(type(failure)):
        raid_storage.raid_storage_health()
    assert raid_storage._cache._entries == {}

    failing.clear()
    assert [r["device"] for r in raid_storage.raid_storage_health()] == ["md0", "md1"]


def test_health_cache_hit_within_ttl(clock):
    calls = []

    def fake_info(dev):
        calls.append(dev)
        return {"device": dev.split("/")[-1]}

    with patch.multiple(
        raid_storage,
        get_mdadm_version=lambda: "4.1",
        list_raid_devices=lambda: ["/dev/md0"],
        get_raid_info=fake_info,
    ):
        first = raid_storage.raid_storage_health()
        clock.t += 30  # inside 60s TTL
        second = raid_storage.raid_storage_health()

    assert first == second == [{"device": "md0", "mdadm_version": "4.1"}]
    assert calls == ["/dev/md0"]  # computed once


def test_health_recomputes_after_ttl(clock):
    calls = []

    def fake_info(dev):
        calls.append(dev)
        return {"device": dev.split("/")[-1]}

    with patch.multiple(
        raid_storage,
        get_mdadm_version=lambda: "4.1",
        list_raid_devices=lambda: ["/dev/md0"],
        get_raid_info=fake_info,
    ):
        raid_storage.raid_storage_health()
        clock.t += 60  # TTL elapsed
        raid_storage.raid_storage_health()

    assert calls == ["/dev/md0", "/dev/md0"]  # recomputed


def test_get_mdadm_version_cached_after_first_success(monkeypatch):
    """The version fetch is one sudo spawn; it only changes on upgrade, so the
    first successful read is cached for the process lifetime."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)

        class P:
            stdout = "mdadm - v4.2 - 2021-12-30\nextra\n"

        return P()

    monkeypatch.setattr(raid_storage.subprocess, "run", fake_run)
    assert raid_storage.get_mdadm_version() == "mdadm - v4.2 - 2021-12-30"
    assert raid_storage.get_mdadm_version() == "mdadm - v4.2 - 2021-12-30"
    assert len(calls) == 1
    # sudo -n (non-interactive) and a timeout: a wedged sudo/mdadm must not
    # stall the collection loop.
    assert calls[0][:3] == ["sudo", "-n", "mdadm"]


def test_get_mdadm_version_failure_not_cached(monkeypatch):
    def boom(cmd, **kwargs):
        raise OSError("no sudo")

    monkeypatch.setattr(raid_storage.subprocess, "run", boom)
    assert raid_storage.get_mdadm_version() is None

    def ok(cmd, **kwargs):
        class P:
            stdout = "mdadm - v4.2\n"

        return P()

    monkeypatch.setattr(raid_storage.subprocess, "run", ok)
    assert raid_storage.get_mdadm_version() == "mdadm - v4.2"  # retried


def test_get_raid_info_passes_timeout(monkeypatch):
    """mdadm --detail is bounded: unbounded, a dying member disk could park the
    whole collection loop in uninterruptible I/O past the systemd watchdog."""
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["timeout"] = kwargs.get("timeout")

        class P:
            stdout = "/dev/md0:\n        Raid Level : raid1\n"

        return P()

    monkeypatch.setattr(raid_storage.subprocess, "run", fake_run)
    info = raid_storage.get_raid_info("/dev/md0")
    assert info["raid_level"] == "raid1"
    assert captured["timeout"] == raid_storage._DATA_SUBPROCESS_TIMEOUT
    assert captured["cmd"][:3] == ["sudo", "-n", "mdadm"]


def test_get_raid_info_timeout_propagates(monkeypatch):
    """A timed-out mdadm --detail must FAIL the collection (propagate), not be
    swallowed into None: filtering the wedged array out of an otherwise-healthy
    list would report the dying array as removed exactly when it matters."""
    def boom(cmd, **kwargs):
        raise raid_storage.subprocess.TimeoutExpired(cmd=cmd, timeout=30)

    monkeypatch.setattr(raid_storage.subprocess, "run", boom)
    with pytest.raises(raid_storage.subprocess.TimeoutExpired):
        raid_storage.get_raid_info("/dev/md0")


# --- realistic mdadm / mdstat output ---------------------------------------

MDSTAT = (
    "Personalities : [raid1] [raid6] [raid5] [raid4] [linear] [multipath]"
    " [raid0] [raid10]\n"
    "md127 : active raid5 sdd1[3] sdc1[1] sdb1[0]\n"
    "      1953260544 blocks super 1.2 level 5, 512k chunk, algorithm 2"
    " [3/3] [UUU]\n"
    "      bitmap: 0/8 pages [0KB], 65536KB chunk\n"
    "\n"
    "md0 : active raid1 sdb2[2] sda2[0]\n"
    "      976630464 blocks super 1.2 [2/1] [U_]\n"
    "      [====>................]  recovery = 21.4% (209715200/976630464)"
    " finish=63.2min speed=202216K/sec\n"
    "\n"
    "unused devices: <none>\n"
)

# `mdadm --detail /dev/md0` for a RAID1 rebuilding onto a replacement disk,
# with the slot it replaces still listed as "removed".
DETAIL_RAID1_REBUILDING = """\
/dev/md0:
           Version : 1.2
     Creation Time : Mon Jan  8 09:15:42 2024
        Raid Level : raid1
        Array Size : 976630464 (931.39 GiB 1000.07 GB)
     Used Dev Size : 976630464 (931.39 GiB 1000.07 GB)
      Raid Devices : 2
     Total Devices : 2
       Persistence : Superblock is persistent

     Intent Bitmap : Internal

       Update Time : Tue Feb 13 08:15:30 2024
             State : clean, degraded, recovering
    Active Devices : 1
   Working Devices : 2
    Failed Devices : 0
     Spare Devices : 1

Consistency Policy : bitmap

    Rebuild Status : 21% complete

              Name : host1:0  (local to host host1)
              UUID : 3b5c9f2e:1a2b3c4d:5e6f7a8b:9c0d1e2f
            Events : 48211

    Number   Major   Minor   RaidDevice State
       0       8        2        0      active sync   /dev/sda2
       2       8       18        1      spare rebuilding   /dev/sdb2
       -       0        0        2      removed
"""


@pytest.fixture(autouse=True)
def _arrays_have_nodes(monkeypatch):
    """Every array /proc/mdstat lists has its /dev node unless a test says
    otherwise (the runner has no /dev/md*), and no read or failure is
    remembered."""
    monkeypatch.setattr(raid_storage, "_has_node", lambda device: True)
    monkeypatch.setattr(raid_storage, "_last_failure", {})
    monkeypatch.setattr(raid_storage, "_read_arrays", set())
    monkeypatch.setattr(raid_storage, "_refused_arrays", set())


# The real lookup, which the autouse fixture above replaces.
HAS_NODE = raid_storage._has_node


def _completed(stdout):
    proc = MagicMock()
    proc.returncode = 0
    proc.stdout = stdout
    return proc


# --- list_raid_devices ------------------------------------------------------


def test_list_raid_devices_reads_array_names_from_mdstat(monkeypatch):
    """Every `mdN :` line is an array; the Personalities header, member
    detail lines and the `unused devices` footer are not."""
    fake_open = mock_open(read_data=MDSTAT)
    monkeypatch.setattr(raid_storage, "open", fake_open, raising=False)

    assert raid_storage.list_raid_devices() == ["/dev/md127", "/dev/md0"]
    fake_open.assert_called_once_with("/proc/mdstat", "r")


def test_list_raid_devices_empty_without_mdstat(monkeypatch):
    """No /proc/mdstat (md module not loaded) reads as zero arrays, the
    server's "no array"."""
    missing = FileNotFoundError(2, "No such file or directory", "/proc/mdstat")
    monkeypatch.setattr(
        raid_storage, "open", MagicMock(side_effect=missing), raising=False
    )
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)

    assert raid_storage.list_raid_devices() == []
    message, level = log.call_args.args
    assert level == "debug"
    assert "/proc/mdstat" in message


def test_an_unreadable_mdstat_fails_the_collection(clock, monkeypatch):
    """Value: protects=a /proc/mdstat that exists but cannot be read (an
    SELinux denial, an I/O error) fails the collection (null, every array
    kept) with an error line; fails_when=it reads as zero arrays and [] ships,
    which the server reads as "no array" and deletes every array; why_new=
    #329; seam=open; no_claim=none beyond protects."""
    denied = PermissionError(13, "Permission denied", "/proc/mdstat")
    monkeypatch.setattr(
        raid_storage, "open", MagicMock(side_effect=denied), raising=False
    )
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)

    with pytest.raises(PermissionError):
        raid_storage.raid_storage_health()
    message, level = log.call_args.args
    assert level == "error"
    assert "/proc/mdstat" in message


# --- value parsers ----------------------------------------------------------


def test_parse_size_with_units_takes_the_leading_number():
    parse = raid_storage._parse_size_with_units
    assert parse("976630464 (931.39 GiB 1000.07 GB)") == 976630464
    assert parse("512K") == 512
    assert parse("") is None
    assert parse(None) is None
    assert parse("unknown") is None


def test_parse_timestamp_reads_mdadm_format():
    """mdadm prints asctime-style time (day padded with a space); anything
    else is unparseable."""
    expected = int(datetime.datetime(2024, 1, 8, 9, 15, 42).timestamp())
    assert raid_storage._parse_timestamp("Mon Jan  8 09:15:42 2024") == expected
    assert raid_storage._parse_timestamp("") is None
    assert raid_storage._parse_timestamp(None) is None
    assert raid_storage._parse_timestamp("2024-01-08T09:15:42") is None


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="needs time.tzset (POSIX)")
def test_parse_timestamp_reads_the_host_zone_not_utc(monkeypatch):
    """mdadm writes LOCAL time. CI hosts run in UTC, where local and UTC
    agree, so the zone is pinned to one that differs: 09:15:42 EST is
    14:15:42 UTC. EST5 is a POSIX zone string, so no tzdata is needed (an
    unknown zone name silently falls back to UTC)."""
    try:
        with monkeypatch.context() as m:
            m.setenv("TZ", "EST5")
            time.tzset()
            ts = raid_storage._parse_timestamp("Mon Jan  8 09:15:42 2024")
            assert ts == 1704723342
    finally:
        time.tzset()


# --- get_raid_info ----------------------------------------------------------


def test_get_raid_info_parses_rebuilding_raid1(monkeypatch):
    run = MagicMock(return_value=_completed(DETAIL_RAID1_REBUILDING))
    monkeypatch.setattr(raid_storage, "run_privileged", run)

    info = raid_storage.get_raid_info("/dev/md0")

    assert run.call_args.args[0] == ["sudo", "-n", "mdadm", "--detail", "/dev/md0"]
    assert info["device"] == "md0"
    assert info["version"] == "1.2"
    assert info["raid_level"] == "raid1"
    assert info["state"] == ["clean", "degraded", "recovering"]
    assert info["active_devices"] == 1
    assert info["total_devices"] == 2
    assert info["working_devices"] == 2
    assert info["failed_devices"] == 0
    assert info["spare_devices"] == 1
    assert info["creation_time"] == "Mon Jan  8 09:15:42 2024"
    assert info["creation_time_epoch"] == int(
        datetime.datetime(2024, 1, 8, 9, 15, 42).timestamp()
    )
    assert info["update_time"] == "Tue Feb 13 08:15:30 2024"
    assert info["update_time_epoch"] == int(
        datetime.datetime(2024, 2, 13, 8, 15, 30).timestamp()
    )
    assert info["array_size"] == "976630464 (931.39 GiB 1000.07 GB)"
    assert info["array_size_num"] == 976630464
    assert info["used_dev_size_num"] == 976630464
    assert info["persistence"] == "Superblock is persistent"
    assert info["consistency_policy"] == "bitmap"
    assert info["rebuild_status"] == "21% complete"
    assert info["rebuild_status_percent"] == 21
    assert info["resync_status"] is None
    assert info["check_status"] is None
    assert info["name"] == "host1:0  (local to host host1)"
    assert info["uuid"] == "3b5c9f2e:1a2b3c4d:5e6f7a8b:9c0d1e2f"
    assert info["events"] == "48211"
    assert info["events_num"] == 48211
    # The header row is not a device; the "-" removed slot carries no device
    # (the array-level counts above already say it is degraded).
    assert info["component_devices"] == [
        {
            "number": 0,
            "major": 8,
            "minor": 2,
            "raid_device": 0,
            "state": ["active", "sync"],
            "device": "/dev/sda2",
        },
        {
            "number": 2,
            "major": 8,
            "minor": 18,
            "raid_device": 1,
            "state": ["spare", "rebuilding"],
            "device": "/dev/sdb2",
        },
    ]


def test_get_raid_info_parses_raid5_resync_and_check_fields(monkeypatch):
    """Chunk size, each sync-action status line into its own field, and a
    faulty member whose RaidDevice column is "-"."""
    detail = """\
/dev/md127:
           Version : 1.2
        Raid Level : raid5
        Array Size : 1953260544 (1862.77 GiB 2000.14 GB)
             State : active, resyncing
        Chunk Size : 512K
     Resync Status : 37% complete
      Check Status : 5% complete
            Events : 0.9047

    Number   Major   Minor   RaidDevice State
       0       8       17        0      active sync   /dev/sdb1
       3       8       49        -      faulty   /dev/sdd1
"""
    monkeypatch.setattr(
        raid_storage, "run_privileged", MagicMock(return_value=_completed(detail))
    )

    info = raid_storage.get_raid_info("/dev/md127")

    assert info["device"] == "md127"
    assert info["state"] == ["active", "resyncing"]
    assert info["chunk_size"] == "512K"
    assert info["chunk_size_num"] == 512
    assert info["resync_status_percent"] == 37
    assert info["check_status"] == "5% complete"
    assert info["check_status_percent"] == 5
    # A non-integer event count (0.90-era "major.minor") keeps the string only.
    assert info["events"] == "0.9047"
    assert info["events_num"] is None
    assert info["component_devices"][1] == {
        "number": 3,
        "major": 8,
        "minor": 49,
        "raid_device": None,
        "state": ["faulty"],
        "device": "/dev/sdd1",
    }


def test_get_raid_info_status_without_percent_leaves_percent_unset(monkeypatch):
    detail = (
        "/dev/md1:\n"
        "     Resync Status : DELAYED\n"
        "      Check Status : PENDING\n"
        "    Rebuild Status : DELAYED\n"
    )
    monkeypatch.setattr(
        raid_storage, "run_privileged", MagicMock(return_value=_completed(detail))
    )

    info = raid_storage.get_raid_info("/dev/md1")

    assert info["resync_status"] == "DELAYED"
    assert info["check_status"] == "PENDING"
    assert info["rebuild_status"] == "DELAYED"
    assert info["resync_status_percent"] is None
    assert info["check_status_percent"] is None
    assert info["rebuild_status_percent"] is None
    # No device table in the output -> the default empty list.
    assert info["component_devices"] == []


def test_get_raid_info_legacy_and_container_fields(monkeypatch):
    """The less common Preferred Minor (0.90 metadata) and Physical Disks
    fields, and a device table header without the State column (containers).
    Short table rows are tolerated: four columns give a row with no device,
    fewer are not a row."""
    detail = """\
/dev/md126:
           Version : 0.90
   Preferred Minor : 126
    Physical Disks : 2

    Number   Major   Minor   RaidDevice

       0       8        0        0
       1       8
"""
    monkeypatch.setattr(
        raid_storage, "run_privileged", MagicMock(return_value=_completed(detail))
    )

    info = raid_storage.get_raid_info("/dev/md126")

    assert info["version"] == "0.90"
    assert info["preferred_minor"] == 126
    assert info["physical_disks"] == 2
    assert info["component_devices"] == [
        {
            "number": 0,
            "major": 8,
            "minor": 0,
            "raid_device": 0,
            "state": [],
            "device": None,
        }
    ]


def test_get_raid_info_raises_and_logs_when_mdadm_fails(monkeypatch):
    """A non-zero mdadm exit (check=True) fails the read with an error line,
    like a timeout (#329): the array is never left out of the list."""
    failed = subprocess.CalledProcessError(
        1, ["sudo", "-n", "mdadm", "--detail", "/dev/md9"]
    )
    monkeypatch.setattr(raid_storage, "run_privileged", MagicMock(side_effect=failed))
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)

    with pytest.raises(subprocess.CalledProcessError):
        raid_storage.get_raid_info("/dev/md9")
    message, level = log.call_args.args
    assert level == "error"
    assert "/dev/md9" in message


def test_get_raid_info_raises_when_a_count_is_not_an_integer(monkeypatch):
    """An unparseable count fails that array's read (and so the collection,
    #329) rather than shipping a half-parsed record."""
    detail = "/dev/md0:\n    Active Devices : two\n"
    monkeypatch.setattr(
        raid_storage, "run_privileged", MagicMock(return_value=_completed(detail))
    )
    monkeypatch.setattr(raid_storage, "log", MagicMock())

    with pytest.raises(ValueError):
        raid_storage.get_raid_info("/dev/md0")


# --- raid_storage_health end to end ----------------------------------------


def test_health_end_to_end_from_mdstat_and_mdadm(clock, monkeypatch):
    """mdstat lists two arrays; mdadm answers the version once and --detail
    per array, each shipped with the mdadm version stamped on it; when an
    array's --detail fails, the collection fails (#329)."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd == ["sudo", "-n", "mdadm", "--version"]:
            return _completed("mdadm - v4.2 - 2021-12-30\n")
        if cmd[-1] == "/dev/md0" or not failing:
            return _completed(DETAIL_RAID1_REBUILDING)
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)
    failing = True

    with pytest.raises(subprocess.CalledProcessError):
        raid_storage.raid_storage_health()
    assert calls == [
        ["sudo", "-n", "mdadm", "--version"],
        ["sudo", "-n", "mdadm", "--detail", "/dev/md127"],
    ]

    calls.clear()
    failing = False
    result = raid_storage.raid_storage_health()

    assert len(result) == 2
    assert result[1]["device"] == "md0"
    assert result[1]["mdadm_version"] == "mdadm - v4.2 - 2021-12-30"
    assert result[1]["rebuild_status_percent"] == 21
    assert calls == [
        ["sudo", "-n", "mdadm", "--detail", "/dev/md127"],
        ["sudo", "-n", "mdadm", "--detail", "/dev/md0"],
    ]


# --- arrays that are not this host's to read, mdstat sanity, log noise ----


SUDO_REFUSED = (
    "sudo: a password is required\n",
    "sudo: interactive authentication is required\n",
)


@pytest.mark.parametrize("refusal", SUDO_REFUSED, ids=["sudo", "sudo-rs"])
def test_an_array_sudo_refuses_is_left_out_and_the_others_report(
    clock, monkeypatch, refusal
):
    """Value: protects=an array whose `mdadm --detail` sudo refuses (it
    never ran: a rule naming only the arrays of install time, under sudo-rs)
    is left out, as before #329, and the arrays sudo lets mdadm read still
    report; the refusal is logged at error once with sudo's line and the
    --with-sudoers hint, then at debug; fails_when=one refused array makes
    the whole collection null, so a degrading md0 is never reported, or the
    refusal logs an error every tick; why_new=lead decision on #329 (a sudo
    refusal is "not monitored"); seam=run_privileged; no_claim=sudo's real
    wording, taken from sudo_refusals.REFUSAL_MESSAGES."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)

    def fake_run(cmd, **kwargs):
        if cmd[-1] == "/dev/md127":
            raise subprocess.CalledProcessError(1, cmd, "", refusal)
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    for tick in range(2):
        raid_storage._cache._entries.clear()
        result = raid_storage.raid_storage_health()
        assert [r["device"] for r in result] == ["md0"]
        refused = [c.args for c in log.call_args_list if "md127" in c.args[0]]
        assert refused[-1][1] == ("error" if tick == 0 else "debug")
        assert refusal.strip() in refused[-1][0]
        assert "--with-sudoers" in refused[-1][0]


def test_a_failure_of_mdadm_itself_still_fails_the_collection(clock, monkeypatch):
    """Value: protects=a non-zero exit whose stderr is mdadm's, not sudo's
    refusal (sudo ran it), still fails the whole collection (#329), and its
    log line quotes mdadm's last stderr line, at error once, then debug;
    fails_when=any non-zero exit is read as a refusal and the array left out
    (the server deletes it), or the line hides mdadm's words; why_new=lead
    decision on #329; seam=run_privileged; no_claim=none beyond protects."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)
    said = "mdadm: md127 does not appear to be active.\n"

    def fake_run(cmd, **kwargs):
        raise subprocess.CalledProcessError(1, cmd, "", said)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    for level in ("error", "debug"):
        with pytest.raises(subprocess.CalledProcessError):
            raid_storage.raid_storage_health()
        message, logged = log.call_args.args
        assert logged == level
        assert said.strip() in message


def test_a_read_that_works_logs_the_next_failure_at_error(clock, monkeypatch):
    """Value: protects=once an array reads again, its next failure is an
    error line again; fails_when=the failure memory outlives a good read and
    a new outage is logged at debug only; why_new=the log throttle of this
    change; seam=run_privileged; no_claim=none beyond protects."""
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    run = MagicMock(
        side_effect=[
            subprocess.TimeoutExpired(["mdadm"], 30),
            _completed(DETAIL_RAID1_REBUILDING),
            subprocess.TimeoutExpired(["mdadm"], 30),
        ]
    )
    monkeypatch.setattr(raid_storage, "run_privileged", run)

    levels = []
    for _ in range(3):
        try:
            raid_storage.get_raid_info("/dev/md0")
        except subprocess.TimeoutExpired:
            levels.append(raid_storage.log.call_args.args[1])
    assert levels == ["error", "error"]


def test_an_array_without_a_device_node_is_not_read(clock, monkeypatch):
    """Value: protects=an array /proc/mdstat lists without a /dev node (a
    container sees the host's mdstat, not its devices) is left out without
    running mdadm, as before #329, so a container ships [] rather than
    null; fails_when=mdadm runs on a node that is not there and the
    collection fails on every tick; why_new=lead decision on #329;
    seam=_has_node; no_claim=a real container."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "_has_node", lambda device: False)
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    run = MagicMock()
    monkeypatch.setattr(raid_storage, "run_privileged", run)

    assert raid_storage.raid_storage_health() == []
    run.assert_not_called()


@pytest.mark.parametrize(
    "content",
    [
        "",
        "md0 : active raid1 sda1[0] sdb1[1]\n",
        "Personalities : [raid1]\n",
        MDSTAT.split("unused devices")[0],
    ],
    ids=["empty", "no header", "header only", "cut before its footer"],
)
def test_an_incomplete_mdstat_fails_the_collection(clock, monkeypatch, content):
    """Value: protects=a /proc/mdstat read without the Personalities line
    the md driver always writes first or the unused devices line it always
    writes last (empty, cut) fails the collection; fails_when=it reads as
    the arrays it shows, [] when empty or header-only, and the server
    deletes the arrays it does not name; why_new=the Codex reviews of #329;
    seam=open; no_claim=a real cut read."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=content), raising=False
    )
    monkeypatch.setattr(raid_storage, "log", MagicMock())

    with pytest.raises(ValueError):
        raid_storage.raid_storage_health()


def test_has_node_tells_a_missing_node_from_an_unreadable_one(tmp_path):
    """Value: protects=only a node that is not there reads as no node; any
    other error (EACCES on /dev) raises, so the array is never left out on
    a lookup that failed; fails_when=os.path.exists-style lookups read every
    error as absent and the server deletes the array; why_new=the Codex
    review of #329; seam=os.stat; no_claim=a real /dev."""
    present = tmp_path / "md0"
    present.write_text("")
    assert HAS_NODE(str(present)) is True
    assert HAS_NODE(str(tmp_path / "md1")) is False
    with patch.object(raid_storage.os, "stat", side_effect=PermissionError):
        with pytest.raises(PermissionError):
            HAS_NODE(str(present))


def test_an_array_read_before_is_never_left_out(clock, monkeypatch):
    """Value: protects=an array this process has read (the server holds it)
    fails the collection when sudo later refuses its read (a rule removed,
    an sssd backend down) or its node goes, instead of being left out and
    deleted; an array never read is still left out; fails_when=a refusal or
    a missing node drops an array the server stores, and its raid_status
    incident is resolved; why_new=the review of #329; seam=run_privileged,
    _has_node; no_claim=none beyond protects."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)
    refused = set()

    def fake_run(cmd, **kwargs):
        if cmd[-1] in refused:
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    assert len(raid_storage.raid_storage_health()) == 2

    refused.add("/dev/md127")
    raid_storage._cache._entries.clear()
    with pytest.raises(subprocess.CalledProcessError):
        raid_storage.raid_storage_health()
    assert "it was read before" in log.call_args.args[0]

    refused.clear()
    monkeypatch.setattr(raid_storage, "_has_node", lambda d: d != "/dev/md127")
    raid_storage._cache._entries.clear()
    with pytest.raises(FileNotFoundError):
        raid_storage.raid_storage_health()
    assert log.call_args.args[1] == "error"


@pytest.mark.parametrize("node", [True, False], ids=["refused", "and no node"])
def test_sudo_refusing_every_array_fails_the_collection(clock, monkeypatch, node):
    """Value: protects=when sudo refuses every array it is asked to read
    and none is read (a policy backend down after a restart), the
    collection fails rather than ship [], which the server reads as no
    array; an array without a node beside them changes nothing; a read that
    works again forgets the refusal; fails_when=[] ships and every stored
    array is deleted; why_new=the review of #329; seam=run_privileged;
    no_claim=none beyond protects."""
    monkeypatch.setattr(
        raid_storage, "open", mock_open(read_data=MDSTAT), raising=False
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    monkeypatch.setattr(
        raid_storage, "_has_node", lambda d: node or d != "/dev/md0"
    )
    refusing = True

    def fake_run(cmd, **kwargs):
        if refusing:
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[1])
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    with pytest.raises(PermissionError):
        raid_storage.raid_storage_health()

    refusing = False
    raid_storage._cache._entries.clear()
    assert len(raid_storage.raid_storage_health()) == (2 if node else 1)
    assert raid_storage._refused_arrays == set()


MDSTAT_EMPTY = "Personalities : [raid1]\nunused devices: <none>\n"
MDSTAT_MD127 = MDSTAT.split("md0 :")[0] + "unused devices: <none>\n"


def test_an_array_mdstat_dropped_is_forgotten(clock, monkeypatch):
    """Value: protects=an array /proc/mdstat no longer lists is forgotten,
    so a new array reusing its name is left out like any array never read
    (sudo refuses it) while the others report; fails_when=the old array's
    read history makes the newcomer's refusal fail every collection, and
    md127 is never reported again; why_new=the Codex fix-check of #329;
    seam=open, run_privileged; no_claim=none beyond protects."""
    mdstat = {"content": MDSTAT}
    monkeypatch.setattr(
        raid_storage, "open", lambda *a, **k: io.StringIO(mdstat["content"]),
        raising=False,
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "log", MagicMock())
    refused = set()

    def fake_run(cmd, **kwargs):
        if cmd[-1] in refused:
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    assert len(raid_storage.raid_storage_health()) == 2
    mdstat["content"] = MDSTAT_EMPTY
    raid_storage._cache._entries.clear()
    assert raid_storage.raid_storage_health() == []

    mdstat["content"] = MDSTAT
    refused.add("/dev/md0")
    raid_storage._cache._entries.clear()
    assert [r["device"] for r in raid_storage.raid_storage_health()] == ["md127"]


def test_a_refusal_counts_in_its_own_collection_only(clock, monkeypatch):
    """Value: protects=a refusal of an earlier collection does not fail a
    later one where no array was refused (md127 refused beside a readable
    md0, then mdstat lists md127 alone, without a node: []); fails_when=the
    refusal is remembered across collections and the server never hears
    md0 is gone; why_new=the Codex fix-check of #329; seam=open,
    run_privileged, _has_node; no_claim=none beyond protects."""
    mdstat = {"content": MDSTAT}
    monkeypatch.setattr(
        raid_storage, "open", lambda *a, **k: io.StringIO(mdstat["content"]),
        raising=False,
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    monkeypatch.setattr(raid_storage, "log", MagicMock())

    def fake_run(cmd, **kwargs):
        if cmd[-1] == "/dev/md127":
            raise subprocess.CalledProcessError(1, cmd, "", SUDO_REFUSED[0])
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    assert len(raid_storage.raid_storage_health()) == 1
    mdstat["content"] = MDSTAT_MD127
    monkeypatch.setattr(raid_storage, "_has_node", lambda device: False)
    raid_storage._cache._entries.clear()
    assert raid_storage.raid_storage_health() == []


def test_a_failed_collection_forgets_no_array(clock, monkeypatch):
    """Value: protects=an array read before stays remembered across a
    collection that fails (null: the server still holds it), even one whose
    mdstat did not list it (reassembling), so its missing node later fails
    the collection instead of leaving it out; a collection that ships
    forgets an unlisted array's failure log state too, so a new array
    reusing its name logs its refusal at error; fails_when=the read history
    is pruned before the collection ships and the array is deleted, or a
    newcomer's first refusal is logged at debug; why_new=the Codex
    fix-check of #329; seam=open, run_privileged, _has_node; no_claim=none
    beyond protects."""
    mdstat = {"content": MDSTAT}
    monkeypatch.setattr(
        raid_storage, "open", lambda *a, **k: io.StringIO(mdstat["content"]),
        raising=False,
    )
    monkeypatch.setattr(raid_storage, "get_mdadm_version", lambda: "4.2")
    log = MagicMock()
    monkeypatch.setattr(raid_storage, "log", log)
    timing_out = set()

    def fake_run(cmd, **kwargs):
        if cmd[-1] in timing_out:
            raise subprocess.TimeoutExpired(cmd, 30)
        return _completed(DETAIL_RAID1_REBUILDING)

    monkeypatch.setattr(raid_storage, "run_privileged", fake_run)

    assert len(raid_storage.raid_storage_health()) == 2

    mdstat["content"] = MDSTAT_MD127
    timing_out.add("/dev/md127")
    raid_storage._cache._entries.clear()
    with pytest.raises(subprocess.TimeoutExpired):
        raid_storage.raid_storage_health()

    mdstat["content"] = MDSTAT
    timing_out.clear()
    monkeypatch.setattr(raid_storage, "_has_node", lambda d: d != "/dev/md0")
    raid_storage._cache._entries.clear()
    with pytest.raises(FileNotFoundError):
        raid_storage.raid_storage_health()

    raid_storage._last_failure["/dev/md0"] = ("refused", "sudo: x")
    mdstat["content"] = MDSTAT_MD127
    raid_storage._cache._entries.clear()
    assert len(raid_storage.raid_storage_health()) == 1
    assert "/dev/md0" not in raid_storage._last_failure
    assert "/dev/md0" not in raid_storage._read_arrays
