import os
import re
import subprocess
import time
from collections import Counter
from unittest import mock
from unittest.mock import patch

import pytest

from fivenines_agent import cache as cache_mod
from fivenines_agent import collectors, smart_storage


@pytest.fixture(autouse=True)
def _reset_cache():
    """Reset the shared TTL cache before AND after each test.

    Symmetric teardown (matching the autouse convention in test_packages.py)
    stops a test that stamps the cache with the real clock from leaking a stale
    entry into a later test that exercises the real collectors.
    """
    smart_storage._cache._entries.clear()
    yield
    smart_storage._cache._entries.clear()


@pytest.fixture(autouse=True)
def _reset_disk_state(monkeypatch):
    """No pass count, health pass or identification left by another test."""
    monkeypatch.setattr(smart_storage, "_passes", {"identification": 0, "health": 0})
    monkeypatch.setattr(smart_storage, "_last_health_start", [None])
    monkeypatch.setattr(smart_storage, "_kept_health", [None, []])
    monkeypatch.setattr(smart_storage, "_whole_pass", [False])
    monkeypatch.setattr(smart_storage, "_last_disks", [None])
    monkeypatch.setattr(smart_storage, "_known_figures", {})
    monkeypatch.setattr(smart_storage, "_missing_passes", {})
    monkeypatch.setattr(smart_storage, "_identified", [False])
    monkeypatch.setattr(smart_storage, "_health_read", [True])
    monkeypatch.setattr(smart_storage, "_last_identification", [[]])
    monkeypatch.setattr(smart_storage, "_jbod", smart_storage._JbodPairs())
    monkeypatch.setattr(smart_storage, "_stalled_sysfs", [None])
    monkeypatch.setattr(smart_storage, "_last_failed_read", {})
    # sysfs names no SCSI host unless a test says so (_jbod_hosts): the
    # runner's own /sys/block must not decide a test.
    monkeypatch.setattr(smart_storage, "_scsi_host", lambda name: None)
    monkeypatch.setattr(smart_storage, "_disks_state", lambda: {})


@pytest.fixture(autouse=True)
def _tools_installed(monkeypatch):
    """smartctl and nvme-cli on PATH: _sudo_probe skips a command that is not."""
    monkeypatch.setattr(smart_storage.shutil, "which", lambda name: f"/usr/sbin/{name}")


class _FakeClock:
    def __init__(self):
        self.t = 1000.0

    def monotonic(self):
        return self.t


@pytest.fixture
def clock(monkeypatch):
    """Deterministic clock for TTL expiry tests (patches the cache's time)."""
    c = _FakeClock()
    monkeypatch.setattr(cache_mod, "time", c)
    monkeypatch.setattr(smart_storage, "time", c)
    yield c


def _dev(path):
    """A disk smartctl --scan lists without a controller option."""
    return smart_storage.plain_device(path)


def _proc(returncode=0, stdout="", stderr=""):
    proc = mock.Mock()
    proc.returncode = returncode
    proc.stdout = stdout
    proc.stderr = stderr
    return proc


def _bproc(returncode=0, stdout="", stderr=""):
    """A sudo call as sudo_refusals.run_checked makes it: bytes, not text."""
    proc = mock.Mock()
    proc.returncode = returncode
    proc.stdout = stdout.encode()
    proc.stderr = stderr.encode()
    return proc


def _nvme_smartctl_proc():
    return _proc(
        stdout=(
            "=== START OF SMART DATA SECTION ===\n"
            "SMART overall-health self-assessment test result: PASSED\n"
            "Critical Warning: 0x0c\n"
        )
    )


def _ata_smartctl_proc():
    return _proc(
        stdout=(
            "=== START OF READ SMART DATA SECTION ===\n"
            "  9 Power_On_Hours        0x0032   100   100   000    Old_age   1234\n"
        )
    )


# --- safe_int_conversion --------------------------------------------------


def test_safe_int_conversion_parses_hex_and_decimal():
    """Hex Critical Warning values with a-f must not be silently zeroed.

    Regression for the bug where '0x0c' was stripped to '00' and read as a
    healthy drive. int(value, 16) parses the 0x prefix directly.
    """
    assert smart_storage.safe_int_conversion("0x00", 16) == 0
    assert smart_storage.safe_int_conversion("0x0c", 16) == 12
    assert smart_storage.safe_int_conversion("0x0f", 16) == 15
    assert smart_storage.safe_int_conversion("0x1a", 16) == 26
    # Base-10 path is unchanged, including trailing-text and signed values.
    assert smart_storage.safe_int_conversion("1234") == 1234
    assert smart_storage.safe_int_conversion("100 (raw)") == 100
    assert smart_storage.safe_int_conversion("-5") == -5
    assert smart_storage.safe_int_conversion("") is None
    assert smart_storage.safe_int_conversion("nonsense") is None
    # Annotated values take only the LEADING valid run -- a trailing annotation
    # must not inject digits into the result (the fallback path).
    assert smart_storage.safe_int_conversion("12 (200)") == 12  # not 12200
    assert smart_storage.safe_int_conversion("0c foo", 16) == 12  # not 0x0cf=207
    # Radix-prefixed + annotated hex: strip the 0x, then leading run -- must NOT
    # collapse to 0 (a dangerous "healthy" critical_warning).
    assert smart_storage.safe_int_conversion("0x04 (foo)", 16) == 4
    assert smart_storage.safe_int_conversion("0x0c (A)", 16) == 12


# --- get_smartctl_version / get_nvme_cli_version (self-checking) ----------


def test_get_smartctl_version_parses_first_line(monkeypatch):
    monkeypatch.setattr(
        smart_storage.subprocess,
        "run",
        lambda *_a, **_k: _bproc(0, "smartctl 7.2 2020-12-30 r5155\nCopyright\n"),
    )
    assert smart_storage.get_smartctl_version() == "smartctl 7.2 2020-12-30 r5155"


def test_get_smartctl_version_none_when_unavailable(monkeypatch):
    """Non-zero exit (no smartctl / no passwordless sudo) -> None, quietly."""
    monkeypatch.setattr(
        smart_storage.subprocess, "run", lambda *_a, **_k: _bproc(1, "")
    )
    assert smart_storage.get_smartctl_version() is None


def test_get_nvme_cli_version_parses_first_line(monkeypatch):
    monkeypatch.setattr(
        smart_storage.subprocess,
        "run",
        lambda *_a, **_k: _bproc(0, "nvme version 2.1\n"),
    )
    assert smart_storage.get_nvme_cli_version() == "nvme version 2.1"


def test_get_nvme_cli_version_none_when_unavailable(monkeypatch):
    monkeypatch.setattr(
        smart_storage.subprocess, "run", lambda *_a, **_k: _bproc(1, "")
    )
    assert smart_storage.get_nvme_cli_version() is None


def test_version_fetchers_none_on_empty_stdout(monkeypatch):
    """rc=0 but empty stdout -> None (honors the 'unreadable -> emit nothing' contract)."""
    monkeypatch.setattr(
        smart_storage.subprocess, "run", lambda *_a, **_k: _bproc(0, "\n")
    )
    assert smart_storage.get_smartctl_version() is None
    assert smart_storage.get_nvme_cli_version() is None


def test_nvme_cli_available_reflects_probe(monkeypatch):
    """nvme_cli_available is True only when the sudo -n probe exits 0."""
    monkeypatch.setattr(
        smart_storage.subprocess, "run", lambda *_a, **_k: _bproc(0, "nvme 2.1\n")
    )
    assert smart_storage.nvme_cli_available() is True
    monkeypatch.setattr(
        smart_storage.subprocess, "run", lambda *_a, **_k: _bproc(1, "")
    )
    assert smart_storage.nvme_cli_available() is False


def test_version_fetchers_none_on_timeout(monkeypatch):
    """A stuck sudo (TimeoutExpired) returns None instead of stalling the loop."""

    def boom(*_a, **_k):
        raise smart_storage.subprocess.TimeoutExpired(cmd="x", timeout=5)

    monkeypatch.setattr(smart_storage.subprocess, "run", boom)
    assert smart_storage.get_smartctl_version() is None
    assert smart_storage.get_nvme_cli_version() is None


def test_version_fetchers_none_on_unexpected_error(monkeypatch):
    """Any other subprocess failure returns None quietly."""

    def boom(*_a, **_k):
        raise RuntimeError("nope")

    monkeypatch.setattr(smart_storage.subprocess, "run", boom)
    assert smart_storage.get_smartctl_version() is None
    assert smart_storage.get_nvme_cli_version() is None


# --- smart_storage_identification -----------------------------------------


def test_identification_no_nvme_device_does_not_fetch_nvme_version(monkeypatch):
    """REGRESSION: with only ATA devices, `nvme version` must never run.

    get_nvme_cli_version IS the `sudo -n nvme version` call now, so asserting it
    is never invoked pins 'no nvme shell-out on ATA-only hosts'.
    """
    monkeypatch.setattr(
        smart_storage, "get_smartctl_version", lambda *_: "smartctl 7.2"
    )
    monkeypatch.setattr(
        smart_storage,
        "list_storage_devices",
        lambda *_: [_dev("/dev/sda"), _dev("/dev/sdb")],
    )
    monkeypatch.setattr(
        smart_storage,
        "get_storage_identification",
        lambda dev, *_: {"device": dev.name},
    )

    nvme_version = mock.Mock(return_value="nvme 2.1")
    monkeypatch.setattr(smart_storage, "get_nvme_cli_version", nvme_version)

    data = smart_storage.smart_storage_identification()

    nvme_version.assert_not_called()
    assert len(data) == 2
    for device_info in data:
        assert device_info["smartctl_version"] == "smartctl 7.2"
        # Key stays present (shape stable for the backend), value is null.
        assert device_info["nvme_cli_version"] is None


def test_identification_with_nvme_device_fetches_nvme_version_once(monkeypatch):
    """An NVMe device present -> nvme version fetched once and reported."""
    monkeypatch.setattr(
        smart_storage, "get_smartctl_version", lambda *_: "smartctl 7.2"
    )
    monkeypatch.setattr(
        smart_storage,
        "list_storage_devices",
        lambda *_: [_dev("/dev/sda"), _dev("/dev/nvme0")],
    )
    monkeypatch.setattr(
        smart_storage,
        "get_storage_identification",
        lambda dev, *_: {"device": dev.name},
    )

    nvme_version = mock.Mock(return_value="nvme 2.1")
    monkeypatch.setattr(smart_storage, "get_nvme_cli_version", nvme_version)

    data = smart_storage.smart_storage_identification()

    nvme_version.assert_called_once()
    assert len(data) == 2
    for device_info in data:
        assert device_info["nvme_cli_version"] == "nvme 2.1"


def test_identification_nvme_present_but_cli_unavailable(monkeypatch):
    """NVMe device present but nvme-cli unusable -> version fetch returns None."""
    monkeypatch.setattr(
        smart_storage, "get_smartctl_version", lambda *_: "smartctl 7.2"
    )
    monkeypatch.setattr(
        smart_storage, "list_storage_devices", lambda *_: [_dev("/dev/nvme0")]
    )
    monkeypatch.setattr(
        smart_storage,
        "get_storage_identification",
        lambda dev, *_: {"device": dev.name},
    )

    nvme_version = mock.Mock(return_value=None)
    monkeypatch.setattr(smart_storage, "get_nvme_cli_version", nvme_version)

    data = smart_storage.smart_storage_identification()

    nvme_version.assert_called_once()
    assert data[0]["nvme_cli_version"] is None


def test_identification_smartctl_unavailable_returns_empty(monkeypatch):
    """smartctl unusable (get_smartctl_version returns None) -> empty data.

    Covers both 'smartctl not installed / no sudo' and 'version unreadable':
    both now manifest as get_smartctl_version() returning None. Device
    discovery and the nvme fetch must not run.
    """
    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda *_: None)
    list_devices = mock.Mock()
    monkeypatch.setattr(smart_storage, "list_storage_devices", list_devices)
    nvme_version = mock.Mock()
    monkeypatch.setattr(smart_storage, "get_nvme_cli_version", nvme_version)

    assert smart_storage.smart_storage_identification() == []
    list_devices.assert_not_called()
    nvme_version.assert_not_called()


def test_identification_no_devices_returns_empty(monkeypatch):
    """smartctl present but zero devices -> empty data, no nvme fetch."""
    monkeypatch.setattr(
        smart_storage, "get_smartctl_version", lambda *_: "smartctl 7.2"
    )
    monkeypatch.setattr(smart_storage, "list_storage_devices", lambda *_: [])
    nvme_version = mock.Mock()
    monkeypatch.setattr(smart_storage, "get_nvme_cli_version", nvme_version)

    assert smart_storage.smart_storage_identification() == []
    nvme_version.assert_not_called()


def test_identification_cache_hit_skips_all_work(monkeypatch):
    """Fresh cache (<600s) returns cached data without touching subprocess paths."""
    smart_storage._cache._entries["identification"] = (
        time.monotonic(),
        [{"device": "cached"}],
        600,
    )

    smartctl_version = mock.Mock()
    monkeypatch.setattr(smart_storage, "get_smartctl_version", smartctl_version)

    assert smart_storage.smart_storage_identification() == [{"device": "cached"}]
    smartctl_version.assert_not_called()


def test_identification_cache_hit_within_ttl(clock):
    calls = []

    def fake_id(dev, deadline=None):
        calls.append(dev.path)
        return {"device": dev.name}

    with patch.multiple(
        smart_storage,
        get_smartctl_version=lambda *_: "7.0",
        get_nvme_cli_version=lambda *_: None,
        list_storage_devices=lambda *_: [_dev("/dev/sda")],
        get_storage_identification=fake_id,
    ):
        smart_storage.smart_storage_identification()
        clock.t += 300  # inside 600s TTL
        smart_storage.smart_storage_identification()

    assert calls == ["/dev/sda"]  # computed once


# --- smart_storage_health / get_storage_info ------------------------------


def test_health_probes_nvme_availability_once_for_multi_nvme(monkeypatch):
    """End-to-end: several NVMe devices share a single memoized `nvme version`.

    Devices are gated by PARSED output (current_section == nvme), and the probe
    is consulted once even though every device enriches.
    """
    monkeypatch.setattr(
        smart_storage,
        "list_storage_devices",
        lambda *_: [_dev("/dev/nvme0"), _dev("/dev/nvme1"), _dev("/dev/nvme2")],
    )
    monkeypatch.setattr(
        smart_storage.subprocess, "run", lambda *_a, **_k: _nvme_smartctl_proc()
    )
    monkeypatch.setattr(
        smart_storage, "calculate_percentage_used", lambda *_a, **_k: None
    )
    nvme_available = mock.Mock(return_value=True)
    monkeypatch.setattr(smart_storage, "nvme_cli_available", nvme_available)
    enhanced = mock.Mock(return_value={"percent_used": 7})
    monkeypatch.setattr(smart_storage, "get_nvme_enhanced_info", enhanced)

    data = smart_storage.smart_storage_health()

    nvme_available.assert_called_once()  # memoized across all 3 devices
    assert enhanced.call_count == 3  # but each NVMe device still enriched
    assert len(data) == 3
    for device_info in data:
        assert device_info["device_type"] == "nvme"
        assert device_info["critical_warning"] == 12  # 0x0c parsed correctly
        assert device_info["percent_used"] == 7  # enrichment merged in


def test_health_no_nvme_section_never_probes(monkeypatch):
    """REGRESSION: devices whose PARSED output is ATA never probe nvme-cli.

    Gating needs the parsed current_section to be NVMe (and, since the nvme
    sudoers rule, the device to be an NVMe controller): an ATA device never
    triggers a probe.
    """
    monkeypatch.setattr(
        smart_storage,
        "list_storage_devices",
        lambda *_: [_dev("/dev/sda"), _dev("/dev/sdb")],
    )
    monkeypatch.setattr(
        smart_storage.subprocess, "run", lambda *_a, **_k: _ata_smartctl_proc()
    )
    monkeypatch.setattr(
        smart_storage, "calculate_percentage_used", lambda *_a, **_k: None
    )
    nvme_available = mock.Mock(return_value=True)
    monkeypatch.setattr(smart_storage, "nvme_cli_available", nvme_available)

    data = smart_storage.smart_storage_health()

    nvme_available.assert_not_called()
    assert all(device_info["device_type"] == "ata" for device_info in data)


def test_memoized_nvme_probe_runs_underlying_check_once(monkeypatch):
    """The probe factory caches the first nvme_cli_available() result."""
    underlying = mock.Mock(return_value=True)
    monkeypatch.setattr(smart_storage, "nvme_cli_available", underlying)

    probe = smart_storage._memoized_nvme_probe()
    assert probe() is True
    assert probe() is True
    assert probe() is True

    underlying.assert_called_once()


def test_health_smartctl_unavailable_returns_empty(monkeypatch):
    """No smartctl -> device discovery fails -> empty health data. There is no
    separate smartctl_available() spawn anymore: the scan's own failure is the
    availability signal."""
    list_devices = mock.Mock(return_value=[])
    monkeypatch.setattr(smart_storage, "list_storage_devices", list_devices)

    assert smart_storage.smart_storage_health() == []
    list_devices.assert_called_once()


def test_health_no_devices_returns_empty(monkeypatch):
    """smartctl present but zero devices -> empty health data, nvme never probed."""
    monkeypatch.setattr(smart_storage, "list_storage_devices", lambda *_: [])
    nvme_available = mock.Mock()
    monkeypatch.setattr(smart_storage, "nvme_cli_available", nvme_available)

    assert smart_storage.smart_storage_health() == []
    nvme_available.assert_not_called()


def test_a_disk_whose_read_failed_is_listed_without_a_verdict(monkeypatch):
    """Value: protects=a disk the scan lists whose read failed keeps its
    entry, with nothing but its name, so the server keeps the verdict it last
    stored for it; fails_when=the entry is dropped, and the server, which
    reads a non-empty list as every disk the host has, drops the disk and its
    FAILED verdict (resolving its incident); why_new=the lead's round-3 rule
    (before, a failed read was left out); seam=none; no_claim=the server side
    (read in lib/ingesters/agent.rb)."""

    def fake_info(dev, nvme_available=None, deadline=None, facts=None):
        return (
            None
            if dev.path == "/dev/sdb"
            else {"device": "sda", "smart_overall_health": "PASSED"}
        )

    with patch.multiple(
        smart_storage,
        list_storage_devices=lambda *_: [_dev("/dev/sda"), _dev("/dev/sdb")],
        get_storage_info=fake_info,
    ):
        assert smart_storage.smart_storage_health() == [
            {"device": "sda", "smart_overall_health": "PASSED"},
            {"device": "sdb"},
        ]


def test_health_cache_hit_skips_all_work(monkeypatch):
    """A health pass started less than HEALTH_MIN_INTERVAL ago: [] (the
    server keeps what it has), with no scan and no read."""
    smart_storage._last_health_start[0] = time.monotonic()

    list_devices = mock.Mock()
    monkeypatch.setattr(smart_storage, "list_storage_devices", list_devices)

    assert smart_storage.smart_storage_health() == []
    list_devices.assert_not_called()


def test_health_cache_hit_within_ttl(clock):
    calls = []

    def fake_info(dev, nvme_available=None, deadline=None, facts=None):
        calls.append(dev.path)
        return {"device": dev.name}

    with patch.multiple(
        smart_storage,
        list_storage_devices=lambda *_: [_dev("/dev/sda")],
        get_storage_info=fake_info,
    ):
        first = smart_storage.smart_storage_health()
        clock.t += smart_storage.HEALTH_MIN_INTERVAL - 1
        second = smart_storage.smart_storage_health()

    assert first == [{"device": "sda"}]
    assert second == []
    assert calls == ["/dev/sda"]  # computed exactly once


def test_health_recomputes_after_ttl(clock):
    calls = []

    def fake_info(dev, nvme_available=None, deadline=None, facts=None):
        calls.append(dev.path)
        return {"device": dev.name}

    with patch.multiple(
        smart_storage,
        list_storage_devices=lambda *_: [_dev("/dev/sda")],
        get_storage_info=fake_info,
    ):
        smart_storage.smart_storage_health()
        clock.t += smart_storage.HEALTH_READ_INTERVAL
        smart_storage.smart_storage_health()

    assert calls == ["/dev/sda", "/dev/sda"]  # recomputed


# What the kernel's disks are, as smart_storage itself reads them: the fixture
# above puts a fixed answer in its place.
_real_disks_state = smart_storage._disks_state


def _health_every_minute(clock, ticks):
    """The verdicts each of ticks sends, a minute apart ({} for []), as the
    loop collects: identification, then health. Each tick is half a second
    early, as a loop's can be: a wait of exactly 5 minutes would take 6."""
    sent = []
    for _tick in range(ticks):
        started = clock.t
        smart_storage.smart_storage_identification()
        health = smart_storage.smart_storage_health()
        sent.append({e["device"]: e.get("smart_overall_health") for e in health})
        clock.t = started + 59.5
    return sent


TWO_DISKS = "".join(
    f"/dev/{n} -d scsi # /dev/{n}, SCSI device\n" for n in ("sda", "sdb")
)


def test_the_disks_are_read_every_5_minutes_and_sent_every_minute(monkeypatch, clock):
    """Value: protects=with ticks a minute apart, the health pass reads each
    disk once in 5 minutes (each smartctl is a line, or three, in the host's
    journal) while every tick sends every disk, so no window of the server
    sees less than before (a tick whose identification pass read, one in ten
    or less, sends [] as it did); fails_when=the pass reads every minute again,
    reads every 6 minutes because a tick came a little early, or the ticks
    between two reads send []; why_new=server #4644; seam=run_privileged; no_claim=
    what sudo writes."""
    calls = _timed_host(monkeypatch, clock, TWO_DISKS, lambda t: (1, PASSED_SSD))
    health_reads = []
    real_info = smart_storage.get_storage_info

    def info(device, *args, **kwargs):
        health_reads.append((device.name, clock.t))
        return real_info(device, *args, **kwargs)

    monkeypatch.setattr(smart_storage, "get_storage_info", info)

    sent = _health_every_minute(clock, 60)

    nothing = [tick for tick, disks in enumerate(sent) if not disks]
    assert nothing[0] == 0  # the first tick is identification's
    assert min(b - a for a, b in zip(nothing, nothing[1:])) >= 10
    assert [disks for disks in sent if disks] == [
        {"sda": "PASSED", "sdb": "PASSED"}
    ] * (60 - len(nothing))
    for name in ("sda", "sdb"):
        read_at = [at for device, at in health_reads if device == name]
        gaps = [round((b - a) / 60) for a, b in zip(read_at, read_at[1:])]
        assert set(gaps) <= {5, 6} and gaps.count(6) <= len(nothing) - 1
    # A scan and two disks for each health pass, and for each identification.
    assert len(calls) <= 3 * (12 + 6)


def test_a_kept_list_goes_at_most_once_in_45_seconds(monkeypatch, clock):
    """Value: protects=under the 5s interval the server can push, the list read
    last is sent again every 45s, not every 5s; fails_when=every tick sends it,
    nine times the writes on the server; why_new=server #4644; seam=run_privileged;
    no_claim=none beyond protects."""
    _timed_host(monkeypatch, clock, TWO_DISKS, lambda t: (0.1, PASSED_SSD))
    start, sent = clock.t, []
    for tick in range(49):  # 4 minutes
        clock.t = start + 5 * tick
        if smart_storage.smart_storage_health():
            sent.append(5 * tick)
    assert sent == [0, 45, 90, 135, 180, 225]


def test_a_change_of_verdict_is_sent_from_the_next_read_on(monkeypatch, clock):
    """Value: protects=a disk that starts to fail is sent FAILED within 5
    minutes, and from then on at every tick; fails_when=the list read first is
    sent for longer than that; why_new=server #4644; seam=run_privileged; no_claim=
    when the server opens the incident."""
    failed_from = clock.t + 90

    def answer(target):
        failed = target == "/dev/sdb" and clock.t >= failed_from
        return 1, FAILED_SATA_SSD if failed else PASSED_SSD

    _timed_host(monkeypatch, clock, TWO_DISKS, answer)
    sdb = [sent.get("sdb") for sent in _health_every_minute(clock, 11)]
    assert sdb == [None] + ["PASSED"] * 5 + ["FAILED!"] * 5


@pytest.mark.parametrize("slow", [60, 29.5], ids=["times out", "answers late"])
def test_a_pass_that_ran_out_of_time_is_made_again_on_the_next_tick(
    monkeypatch, clock, slow
):
    """Value: protects=when the 30s of a pass are spent before its last disk,
    the next minute reads again, starting one disk further, so every disk is
    read within as many minutes as there are disks, as before server #4644; fails_when=
    such a pass is kept 5 minutes, and a FAILED disk behind a slow one waits
    for hours; why_new=server #4644; seam=run_privileged; no_claim=none beyond
    protects."""
    seconds = {"/dev/sda": slow, "/dev/sdb": 2}
    calls = _timed_host(
        monkeypatch, clock, TWO_DISKS, lambda t: (seconds[t], FAILED_SATA_SSD)
    )
    sent = _health_every_minute(clock, 5)
    assert [t.get("sdb") for t in sent[1:]] == [None, "FAILED!", None, "FAILED!"]
    calls.clear()
    seconds["/dev/sda"] = 2
    _health_every_minute(clock, 3)
    # Answered in time: read once, then sent again.
    assert [target for target, _at, _timeout in calls].count("--scan") == 1


OPEN_FAILED = "smartctl 7.4\nSmartctl open device: /dev/sdb failed: No such device\n"


@pytest.mark.parametrize(
    "outcome", ["no data", "killed", "left out of the scan", "scan cut short"]
)
def test_a_disk_a_pass_did_not_read_is_read_on_the_next_tick(
    monkeypatch, clock, outcome
):
    """Value: protects=when a pass, or two in a row, did not read sdb (a failed
    read, smartctl killed, a scan without it), the next minute reads it, so each
    failure is sent once, as before server #4644; fails_when=the list without its verdict is
    sent for 5 minutes: three failed reads then make the 15 minutes that open an
    alert, and a FAILED disk a scan left out reads as gone; why_new=server
    #4644; seam=run_privileged; no_claim=the server side."""
    _timed_host(monkeypatch, clock, TWO_DISKS, lambda t: (1, FAILED_SATA_SSD))
    real_run, failing = smart_storage.run_privileged, [False]

    def run(cmd, **kwargs):
        scan, sdb = cmd[-1] == "--scan", cmd[-1] == "/dev/sdb"
        if failing[0] and scan and outcome == "left out of the scan":
            return _proc(0, TWO_DISKS.splitlines()[0].encode())
        if failing[0] and scan and outcome == "scan cut short":
            return _proc(1, TWO_DISKS.splitlines()[0].encode())
        if failing[0] and sdb and outcome == "no data":
            return _proc(2, OPEN_FAILED)
        if failing[0] and sdb and outcome == "killed":
            return _proc(-9, "")
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    sdb = [sent.get("sdb") for sent in _health_every_minute(clock, 6)]
    assert sdb == [None] + ["FAILED!"] * 5
    failing[0] = True
    assert [sent.get("sdb") for sent in _health_every_minute(clock, 2)] == [None] * 2
    failing[0] = False
    assert _health_every_minute(clock, 1)[0].get("sdb") == "FAILED!"


def test_a_disk_the_first_pass_did_not_read_is_read_on_the_next_tick(
    monkeypatch, clock
):
    """Value: protects=when smartctl is killed on sdb at the first pass of all,
    with nothing read of it yet to miss, the next minute reads it; fails_when=
    sdb is sent by its name alone for 5 minutes after a start; why_new=server
    #4644; seam=run_privileged; no_claim=none beyond protects."""
    _timed_host(monkeypatch, clock, TWO_DISKS, lambda t: (1, FAILED_SATA_SSD))
    real_run, killed = smart_storage.run_privileged, [True]

    def run(cmd, **kwargs):
        if killed[0] and cmd[-1] == "/dev/sdb":
            return _proc(-9, "")
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    monkeypatch.setattr(smart_storage, "smart_storage_identification", lambda: [])
    assert _health_every_minute(clock, 1) == [{"sda": "FAILED!", "sdb": None}]
    killed[0] = False
    assert _health_every_minute(clock, 1) == [{"sda": "FAILED!", "sdb": "FAILED!"}]


def test_a_figure_sent_empty_is_a_missing_one():
    """Value: protects=a figure that was a number and comes back null counts as
    missing, like one that is not there; fails_when=a list with a null
    temperature is sent for 5 minutes; why_new=server #4644; seam=none;
    no_claim=what makes a figure null."""
    assert smart_storage._whole([{"device": "sda", "temperature_celsius": 40}], True)
    assert not smart_storage._whole(
        [{"device": "sda", "temperature_celsius": None}], True
    )


def test_an_nvme_drives_temperature_is_read_again_on_the_next_tick(monkeypatch, clock):
    """Value: protects=a drive whose nvme-cli read failed once is without its
    temperature and wear for that tick alone; fails_when=the entry, which holds
    smartctl's verdict and no read_error, is sent for 5 minutes: an alert on the
    temperature finds no value and closes; why_new=server #4644;
    seam=run_privileged; no_claim=the server side."""
    monkeypatch.setattr(smart_storage, "time", clock)
    monkeypatch.setattr(smart_storage, "_sudo_probe", lambda args: "nvme version 2.8")
    fails = [False]

    def run(cmd, **_kwargs):
        if cmd[-1] == "--scan":
            return _proc(0, b"/dev/nvme0 -d nvme # /dev/nvme0, NVMe device\n")
        if "smart-log" in cmd:
            if fails[0]:
                raise subprocess.CalledProcessError(1, cmd)
            return _proc(0, '{"temperature": 313.15, "percent_used": 7}')
        return _nvme_smartctl_proc()

    monkeypatch.setattr(smart_storage, "run_privileged", run)

    def temperatures(ticks):
        sent = []
        for _tick in range(ticks):
            sent += [
                entry.get("temperature_celsius")
                for entry in smart_storage.smart_storage_health()
            ]
            clock.t += 59.5
        return sent

    assert temperatures(5) == [40.0] * 5
    fails[0] = True
    assert temperatures(1) == [None]
    fails[0] = False
    assert temperatures(5) == [40.0] * 5


def test_a_disk_that_never_answers_does_not_have_the_others_read_every_minute(
    monkeypatch, clock
):
    """Value: protects=a disk whose read failed 20 passes in a row, past the 15
    minutes the server waits, is read every 5 minutes with the others, and one
    that starts to fail beside it is read every minute; fails_when=a USB bridge
    that never answers keeps every disk read each minute, or hides the first
    failures of another; why_new=server #4644; seam=run_privileged; no_claim=
    none beyond protects."""
    calls = _timed_host(monkeypatch, clock, TWO_DISKS, lambda t: (1, PASSED_SSD))
    real_run, failing = smart_storage.run_privileged, {"/dev/sdb"}

    def run(cmd, **kwargs):
        answer = real_run(cmd, **kwargs)
        return _proc(2, OPEN_FAILED) if cmd[-1] in failing else answer

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    monkeypatch.setattr(smart_storage, "smart_storage_identification", lambda: [])

    def scans(ticks):
        calls.clear()
        _health_every_minute(clock, ticks)
        return [target for target, _at, _timeout in calls].count("--scan")

    assert scans(20) == 20
    assert scans(20) == 4
    failing.add("/dev/sda")
    _health_every_minute(clock, 5)  # up to the next read, which finds it
    assert scans(5) == 5
    # An answer starts the count of its failures again, each time.
    for _round in range(3):
        failing.clear()
        _health_every_minute(clock, 5)
        assert scans(5) == 1
        failing.add("/dev/sdb")
        _health_every_minute(clock, 5)
        assert scans(5) == 5
        _health_every_minute(clock, 20)
        assert scans(5) == 1


def test_a_disk_replaced_is_read_on_the_next_tick(monkeypatch, clock):
    """Value: protects=a disk that comes under the name of another is read at
    the next tick; fails_when=the FAILED of the disk taken out is sent for 5
    minutes in its place, also after its alert was closed by turning the
    collector off and on between two ticks; why_new=server
    #4644; seam=_disks_state; no_claim=a disk behind a RAID controller."""
    verdict, disks = [FAILED_SATA_SSD], {"sda": 101, "sdb": 102}
    _timed_host(monkeypatch, clock, TWO_DISKS, lambda t: (1, verdict[0]))
    monkeypatch.setattr(smart_storage, "_disks_state", lambda: dict(disks))
    assert _health_every_minute(clock, 3)[-1]["sdb"] == "FAILED!"
    verdict[0], disks["sdb"] = PASSED_SSD, 140
    assert _health_every_minute(clock, 1)[-1]["sdb"] == "PASSED"


def test_a_new_disk_does_not_take_over_the_failures_of_the_one_before(
    monkeypatch, clock
):
    """Value: protects=a disk that comes in the place of one that had not
    answered for long is read again a minute after a failed read, and one taken
    out for good does not have the others read every minute; fails_when=the count
    of the old disk's failures is kept under its name; why_new=
    server #4644; seam=_disks_state, run_privileged; no_claim=a disk
    behind a RAID controller."""
    disks, failing, scan = {"sda": 101, "sdb": 102}, {"/dev/sdb"}, [TWO_DISKS]
    calls = _timed_host(monkeypatch, clock, TWO_DISKS, lambda t: (1, PASSED_SSD))
    real_run = smart_storage.run_privileged

    def run(cmd, **kwargs):
        answer = real_run(cmd, **kwargs)
        if cmd[-1] == "--scan":
            return _proc(0, scan[0].encode())
        return _proc(2, OPEN_FAILED) if cmd[-1] in failing else answer

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    monkeypatch.setattr(smart_storage, "_disks_state", lambda: dict(disks))
    monkeypatch.setattr(smart_storage, "smart_storage_identification", lambda: [])
    _health_every_minute(clock, 30)
    disks["sdb"] = 140  # the new disk, not ready at the tick that sees it
    assert _health_every_minute(clock, 1)[0]["sdb"] is None
    failing.clear()
    assert _health_every_minute(clock, 1)[0]["sdb"] == "PASSED"

    del disks["sdb"]
    scan[0] = TWO_DISKS.splitlines()[0]
    calls.clear()
    assert _health_every_minute(clock, 5) == [{"sda": "PASSED"}] * 5
    assert [target for target, _at, _timeout in calls].count("--scan") == 1


def test_the_kernels_disks_are_told_apart_by_their_sysfs_number(monkeypatch):
    """Value: protects=the disks smartctl reads are named with a number that
    changes when one is replaced, nothing else of /sys/block is, and a /sys/block
    that cannot be read is None, never an error; fails_when=a container starting
    (a loop or dm device) has the disks read again, or the collector fails where
    /sys is hidden; why_new=server #4644; seam=os; no_claim=none beyond
    protects."""
    numbers = {"sda": 7, "nvme0n1": 9, "loop3": 11, "dm-0": 12, "md0": 13}
    monkeypatch.setattr(smart_storage.os, "listdir", lambda path: list(numbers))
    monkeypatch.setattr(
        smart_storage.os,
        "lstat",
        lambda path: mock.Mock(st_ino=numbers[path.rsplit("/", 1)[1]]),
    )
    assert _real_disks_state() == {"sda": 7, "nvme0n1": 9}

    def hidden(path):
        raise FileNotFoundError(path)

    monkeypatch.setattr(smart_storage.os, "listdir", hidden)
    assert _real_disks_state() is None


@pytest.mark.parametrize(
    "outcome, scans",
    [("empty", 1), ("timed out", 5), ("refused", 5)],
)
def test_a_scan_that_lists_no_disk_waits_5_minutes_only_if_it_answered(
    monkeypatch, clock, outcome, scans
):
    """Value: protects=a host with no disk to read is scanned once in 5
    minutes, a scan that failed is tried again at the next tick; fails_when=an
    empty scan is asked again every minute, or a failed one is taken for "no
    disk" and the disks wait 5 minutes; why_new=server #4644; seam=run_privileged;
    no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    asked = []

    def run(cmd, timeout, **_kwargs):
        asked.append(cmd[-1])
        if outcome == "timed out":
            raise subprocess.TimeoutExpired(cmd, timeout)
        return _proc(1 if outcome == "refused" else 0, b"")

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    for _tick in range(5):
        assert smart_storage.smart_storage_health() == []
        clock.t += 60
    assert asked == ["--scan"] * scans


def test_the_disks_are_read_again_once_the_collector_was_off(monkeypatch, clock):
    """Value: protects=after a tick with the collector off, the first list is
    a new read; fails_when=the list kept before is sent again: the server, which
    forgot every verdict at the toggle, gets back the FAILED of a disk replaced
    meanwhile; why_new=server #4644; seam=collect_metrics, run_privileged; no_claim=
    the server side."""
    verdict = [FAILED_SATA_SSD]
    _timed_host(monkeypatch, clock, TWO_DISKS, lambda t: (1, verdict[0]))
    monkeypatch.setattr(
        collectors,
        "COLLECTORS",
        [
            entry
            for entry in collectors.COLLECTORS
            if entry[0] == "smart_storage_health"
        ],
    )

    def tick(on):
        data = {}
        collectors.collect_metrics({"smart_storage_health": on}, data)
        clock.t += 60
        return [
            e.get("smart_overall_health") for e in data.get("smart_storage_health", [])
        ]

    assert [tick(True) for _ in range(3)] == [[], ["FAILED!"] * 2, ["FAILED!"] * 2]
    verdict[0] = PASSED_SSD
    assert tick(True) == ["FAILED!"] * 2  # still the read before
    assert tick(False) == []
    assert tick(True) == ["PASSED"] * 2


def test_get_storage_info_honors_nvme_available_flag(monkeypatch):
    """get_storage_info enriches an NVMe device only when told nvme-cli is usable,
    and the parsed/derived fields are actually written into the result."""
    monkeypatch.setattr(
        smart_storage.subprocess,
        "run",
        lambda *_a, **_k: _proc(
            stdout=(
                "=== START OF SMART DATA SECTION ===\n"
                "SMART overall-health self-assessment test result: PASSED\n"
                "Critical Warning: 0x0c\n"
            )
        ),
    )
    monkeypatch.setattr(
        smart_storage, "calculate_percentage_used", lambda *_a, **_k: 95
    )

    enhanced = mock.Mock(return_value={"percent_used": 5})
    monkeypatch.setattr(smart_storage, "get_nvme_enhanced_info", enhanced)

    # Probe says nvme-cli is usable -> enhanced info is fetched AND merged.
    res = smart_storage.get_storage_info(
        _dev("/dev/nvme0"), nvme_available=lambda *_: True
    )
    enhanced.assert_called_once_with(
        "/dev/nvme0", smart_storage._DATA_SUBPROCESS_TIMEOUT
    )
    assert res["device"] == "nvme0"
    assert res["device_type"] == "nvme"
    assert res["critical_warning"] == 12  # 0x0c, not silently zeroed
    assert res["percent_used"] == 5  # results.update(nvme_info) ran
    assert res["percentage_used"] == 95  # percentage_used write path ran

    # Probe says nvme-cli is not usable -> enhanced info is skipped, but the
    # smartctl-parsed fields are still present.
    enhanced.reset_mock()
    res2 = smart_storage.get_storage_info(
        _dev("/dev/nvme0"), nvme_available=lambda *_: False
    )
    enhanced.assert_not_called()
    assert "percent_used" not in res2
    assert res2["critical_warning"] == 12


def test_get_storage_info_needs_an_nvme_section_on_an_nvme_controller(monkeypatch):
    """Both conditions hold the nvme-cli read: a /dev/nvmeN whose smartctl
    output is not NVMe (ATA, or no SMART section) is never enriched."""
    monkeypatch.setattr(
        smart_storage.subprocess, "run", lambda *_a, **_k: _ata_smartctl_proc()
    )
    monkeypatch.setattr(
        smart_storage, "calculate_percentage_used", lambda *_a, **_k: None
    )
    enhanced = mock.Mock(return_value={"percent_used": 5})
    monkeypatch.setattr(smart_storage, "get_nvme_enhanced_info", enhanced)
    nvme_available = mock.Mock(return_value=True)

    res = smart_storage.get_storage_info(
        _dev("/dev/nvme0"), nvme_available=nvme_available
    )

    assert res["device_type"] == "ata"
    enhanced.assert_not_called()
    nvme_available.assert_not_called()


def test_get_storage_info_never_runs_nvme_cli_on_a_usb_enclosure(monkeypatch):
    """A USB enclosure smartctl reads as NVMe through its bridge is /dev/sdX:
    nvme-cli is neither probed nor run on it (it cannot reach the drive, and
    the sudoers rule names only /dev/nvmeN, so sudo would refuse the argv and
    mail root every collection); smartctl's fields are still reported."""
    monkeypatch.setattr(
        smart_storage.subprocess,
        "run",
        lambda *_a, **_k: _proc(
            stdout=(
                "=== START OF SMART DATA SECTION ===\n"
                "SMART overall-health self-assessment test result: PASSED\n"
                "Critical Warning: 0x00\n"
            )
        ),
    )
    monkeypatch.setattr(
        smart_storage, "calculate_percentage_used", lambda *_a, **_k: None
    )
    enhanced = mock.Mock(return_value={"percent_used": 5})
    monkeypatch.setattr(smart_storage, "get_nvme_enhanced_info", enhanced)
    nvme_available = mock.Mock(return_value=True)

    for device in ("/dev/sdb", "/dev/nvme0n1", "/dev/nvme100"):
        res = smart_storage.get_storage_info(
            _dev(device), nvme_available=nvme_available
        )
        assert res["device_type"] == "nvme"
        assert res["smart_overall_health"] == "PASSED"
        assert "percent_used" not in res
    enhanced.assert_not_called()
    nvme_available.assert_not_called()

    res = smart_storage.get_storage_info(
        _dev("/dev/nvme12"), nvme_available=nvme_available
    )
    enhanced.assert_called_once_with(
        "/dev/nvme12", smart_storage._DATA_SUBPROCESS_TIMEOUT
    )
    assert res["percent_used"] == 5


# --- data-path timeouts (a wedged drive must not stall the loop) ----------


def test_data_path_subprocess_calls_set_timeout(monkeypatch):
    """Every data-collection smartctl/nvme call passes a timeout, so a wedged
    drive cannot block the single-threaded collection loop forever."""
    seen = []

    def spy(cmd, *_a, **kwargs):
        seen.append(kwargs.get("timeout"))
        proc = mock.Mock()
        proc.returncode = 0
        if "--scan" in cmd:
            proc.stdout = b""  # list_storage_devices does .decode()
        elif "smart-log" in cmd:
            proc.stdout = "{}"  # get_nvme_enhanced_info does json.loads
        else:
            proc.stdout = ""  # -A -H / -i do .splitlines()
        return proc

    monkeypatch.setattr(smart_storage.subprocess, "run", spy)
    monkeypatch.setattr(
        smart_storage, "calculate_percentage_used", lambda *_a, **_k: None
    )

    smart_storage.list_storage_devices()
    smart_storage.get_storage_info(_dev("/dev/sda"))
    smart_storage.get_storage_identification(_dev("/dev/sda"))
    smart_storage.get_nvme_enhanced_info("/dev/nvme0")

    assert seen, "no subprocess calls were made"
    # Pin the value with a literal (NOT the constant -- that would move with a
    # mutation): a regression shrinking the cap below the slow-but-healthy-drive
    # budget must fail here. And confirm every call uses the shared constant.
    assert smart_storage._DATA_SUBPROCESS_TIMEOUT == 30
    assert all(
        t == smart_storage._DATA_SUBPROCESS_TIMEOUT for t in seen
    ), f"a data-path call did not use the shared timeout: {seen}"


def test_identification_runs_smartctl_in_the_c_locale(monkeypatch):
    """#172: smartctl formats `User Capacity` with the locale's thousands
    separator and total_capacity ships that string as is, so the same disk read
    "500,107,862,016 bytes" or "500.107.862.016 bytes" depending on the host's
    LANG. Under C smartctl falls back to its own ",", the en_US spelling. The
    stand-in answers like smartctl does -- the de_DE "." unless the child runs
    in C -- so losing the pin fails the total_capacity assertion itself."""
    monkeypatch.setenv("LC_ALL", "de_DE.UTF-8")

    def locale_aware_smartctl(cmd, **kwargs):
        sep = "," if kwargs["env"].get("LC_ALL") == "C" else "."
        return _proc(
            stdout=f"User Capacity:    500{sep}107{sep}862{sep}016 bytes [500 GB]\n"
        )

    monkeypatch.setattr(smart_storage.subprocess, "run", locale_aware_smartctl)
    info = smart_storage.get_storage_identification(_dev("/dev/sda"))
    assert info["total_capacity"] == "500,107,862,016 bytes [500 GB]"


def test_data_path_degrades_on_timeout(monkeypatch):
    """A timed-out data call degrades to a safe value instead of propagating:
    the health read of a disk that did not answer in its full 30s is a
    failed read (#252), named as such."""

    def boom(*_a, **_k):
        raise smart_storage.subprocess.TimeoutExpired(cmd="smartctl", timeout=30)

    monkeypatch.setattr(smart_storage.subprocess, "run", boom)

    assert smart_storage.list_storage_devices() is None
    assert smart_storage.get_storage_info(_dev("/dev/sda")) == {
        "device": "sda",
        "read_error": "timeout",
    }
    assert smart_storage.get_storage_identification(_dev("/dev/sda")) is None
    assert smart_storage.get_nvme_enhanced_info("/dev/nvme0") == {}


def test_sudo_probe_passes_timeout(monkeypatch):
    """The availability/version probe must also pass a timeout, so a wedged tool
    at probe time cannot hang the loop either."""
    seen = []

    def spy(cmd, *_a, **kwargs):
        seen.append(kwargs.get("timeout"))
        return _bproc(0, "smartctl 7.2\n")

    monkeypatch.setattr(smart_storage.subprocess, "run", spy)

    smart_storage.get_smartctl_version()
    smart_storage.nvme_cli_available()

    assert seen, "no probe calls were made"
    assert all(t is not None for t in seen), f"a probe call had no timeout: {seen}"


# --- realistic smartctl / nvme-cli output ---------------------------------

SMARTCTL_BANNER = (
    "smartctl 7.3 2022-02-28 r5338 [x86_64-linux-6.1.0-18-amd64] (local build)\n"
    "Copyright (C) 2002-22, Bruce Allen, Christian Franke, www.smartmontools.org\n"
    "\n"
)

# `smartctl -A -H /dev/sda` on a Samsung SATA SSD.
SMARTCTL_AH_SAMSUNG_SSD = SMARTCTL_BANNER + (
    "=== START OF READ SMART DATA SECTION ===\n"
    "SMART overall-health self-assessment test result: PASSED\n"
    "\n"
    "SMART Attributes Data Structure revision number: 1\n"
    "Vendor Specific SMART Attributes with Thresholds:\n"
    "ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED"
    "  WHEN_FAILED RAW_VALUE\n"
    "  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always"
    "       -       0\n"
    "  9 Power_On_Hours          0x0032   095   095   000    Old_age   Always"
    "       -       21567\n"
    " 12 Power_Cycle_Count       0x0032   099   099   000    Old_age   Always"
    "       -       512\n"
    "177 Wear_Leveling_Count     0x0013   097   097   000    Pre-fail  Always"
    "       -       42\n"
    "179 Used_Rsvd_Blk_Cnt_Tot   0x0013   100   100   010    Pre-fail  Always"
    "       -       0\n"
    "194 Temperature_Celsius     0x0022   067   052   000    Old_age   Always"
    "       -       33 (Min/Max 18/48)\n"
    "241 Total_LBAs_Written      0x0032   099   099   000    Old_age   Always"
    "       -       28745830212\n"
    "\n"
)

# `smartctl -A -H /dev/nvme0`.
SMARTCTL_AH_NVME = SMARTCTL_BANNER + (
    "=== START OF SMART DATA SECTION ===\n"
    "SMART overall-health self-assessment test result: PASSED\n"
    "\n"
    "SMART/Health Information (NVMe Log 0x02)\n"
    "Critical Warning:                   0x00\n"
    "Temperature:                        36 Celsius\n"
    "Available Spare:                    100%\n"
    "Percentage Used:                    3%\n"
    "Power On Hours:                     7,890\n"
)

# `nvme smart-log /dev/nvme0 -o json` (nvme-cli 1.x key names).
NVME_SMART_LOG_JSON = """{
  "critical_warning" : 0,
  "temperature" : 310,
  "avail_spare" : 100,
  "spare_thresh" : 10,
  "percent_used" : 3,
  "endurance_grp_critical_warning_summary" : 0,
  "data_units_read" : 12345678,
  "data_units_written" : 23456789,
  "host_read_commands" : 345678901,
  "host_write_commands" : 456789012,
  "controller_busy_time" : 1234,
  "power_cycles" : 56,
  "power_on_hours" : 7890,
  "unsafe_shutdowns" : 12,
  "media_errors" : 0,
  "num_err_log_entries" : 34,
  "warning_temp_time" : 0,
  "critical_comp_time" : 0,
  "temperature_sensor_1" : 310,
  "thm_temp1_trans_count" : 0
}
"""

NVME_ENHANCED_EXPECTED = {
    "temperature_celsius": 36.9,  # 310 K
    "avail_spare": 100,
    "spare_thresh": 10,
    "percent_used": 3,
    "data_units_read": 12345678,
    "data_units_written": 23456789,
    "host_read_commands": 345678901,
    "host_write_commands": 456789012,
    "controller_busy_time": 1234,
    "power_cycles": 56,
    "power_on_hours": 7890,
    "unsafe_shutdowns": 12,
    "media_errors": 0,
    "num_err_log_entries": 34,
    "warning_temp_time": 0,
    "critical_comp_time": 0,
}

# `smartctl -i /dev/sda`.
SMARTCTL_I_SAMSUNG_SSD = SMARTCTL_BANNER + (
    "=== START OF INFORMATION SECTION ===\n"
    "Model Family:     Samsung based SSDs\n"
    "Device Model:     Samsung SSD 860 EVO 500GB\n"
    "Serial Number:    S3Z2NB0K123456A\n"
    "LU WWN Device Id: 5 002538 e40a1b2c3\n"
    "Firmware Version: RVT03B6Q\n"
    "User Capacity:    500,107,862,016 bytes [500 GB]\n"
    "Sector Size:      512 bytes logical/physical\n"
    "Rotation Rate:    Solid State Device\n"
    "Form Factor:      2.5 inches\n"
    "Local Time is:    Tue Feb 13 08:15:30 2024 UTC\n"
    "SMART support is: Enabled\n"
    "\n"
)


# --- get_life_attribute_for_drive / calculate_percentage_used -------------


def test_life_attribute_matches_vendor_in_family_or_model_case_insensitively():
    life = smart_storage.get_life_attribute_for_drive
    assert life("Samsung based SSDs", None) == "177"
    assert life(None, "INTEL SSDSC2KB480G8") == "233"
    assert life("Crucial/Micron Client SSDs", "CT500MX500SSD1") == "202"
    assert life(None, "WDC WDS500G2B0A-00SM50") == "231"
    assert life("Unknown family", "ACME SSD 1TB") is None
    assert life(None, None) is None


def test_percentage_used_nvme_reads_percent_used_verbatim():
    calc = smart_storage.calculate_percentage_used
    assert calc({"device_type": "nvme", "percent_used": 3}) == 3
    assert calc({"device_type": "nvme"}) is None


def test_percentage_used_none_for_rotational_drive():
    """A spinning disk has no wear figure, whatever life-like attribute it
    happens to expose."""
    results = {
        "device_type": "ata",
        "rotation_rate": "7200 rpm",
        "data_address_mark_errors_pct": 100,
    }
    assert smart_storage.calculate_percentage_used(results) is None


def test_percentage_used_vendor_attribute_wins_over_fallback_order():
    """An Intel SSD exposes 232 (Available_Reservd_Space) AND 233
    (Media_Wearout_Indicator); its vendor entry picks 233 although 232
    comes first in the fallback order."""
    results = {
        "device_type": "ata",
        "rotation_rate": "Solid State Device",
        "endurance_remaining_pct": 100,
        "media_wearout_indicator_pct": 20,
    }
    assert (
        smart_storage.calculate_percentage_used(
            results, model_family="Intel 730 and DC S35x0/3610/3700 Series SSDs"
        )
        == 80
    )


def test_percentage_used_falls_back_when_vendor_attribute_unread():
    """Samsung maps to 177; when that value is missing the fallback order
    still finds 231."""
    results = {"wear_leveling_count_pct": None, "life_left_pct": 90}
    assert (
        smart_storage.calculate_percentage_used(
            results, model_family="Samsung based SSDs"
        )
        == 10
    )


def test_percentage_used_fallback_clamps_and_none_without_attributes():
    calc = smart_storage.calculate_percentage_used
    # Unknown vendor: first fallback attribute present is used.
    assert calc({"endurance_remaining_pct": 0}, device_model="ACME SSD") == 100
    # A normalized VALUE above 100 clamps to 0, never a negative percentage.
    assert calc({"endurance_remaining_pct": 120}) == 0
    assert calc({"device_type": "ata"}) is None


# --- is_partition / list_storage_devices ----------------------------------


@pytest.mark.parametrize(
    "device, expected",
    [
        ("/dev/nvme0n1p1", True),
        ("/dev/sda1", True),
        ("/dev/sda", False),
        ("/dev/nvme0", False),
        ("/dev/nvme0n1", False),
        ("/dev/bus/0", False),
    ],
)
def test_is_partition(device, expected):
    assert smart_storage.is_partition(device) is expected


def test_list_storage_devices_parses_scan_and_drops_partitions(monkeypatch):
    scan = (
        b"/dev/sda -d sat # /dev/sda [SAT], ATA device\n"
        b"/dev/sda1 -d sat # /dev/sda1 [SAT], ATA device\n"
        b"/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
        b"/dev/nvme0 -d nvme # /dev/nvme0, NVMe device\n"
    )
    run = mock.Mock(return_value=_proc(0, scan))
    monkeypatch.setattr(smart_storage, "run_privileged", run)

    assert smart_storage.list_storage_devices() == [
        _dev("/dev/sda"),
        _dev("/dev/sdb"),
        _dev("/dev/nvme0"),
    ]
    cmd = run.call_args.args[0]
    assert cmd[0] == "sudo"
    assert cmd[-2:] == ["smartctl", "--scan"]


# --- get_nvme_enhanced_info -----------------------------------------------


def test_nvme_enhanced_info_maps_smart_log_json(monkeypatch):
    """Whitelisted keys only, temperature converted from Kelvin."""
    run = mock.Mock(return_value=_proc(0, NVME_SMART_LOG_JSON))
    monkeypatch.setattr(smart_storage, "run_privileged", run)

    assert smart_storage.get_nvme_enhanced_info("/dev/nvme0") == NVME_ENHANCED_EXPECTED
    cmd = run.call_args.args[0]
    assert cmd[0] == "sudo"
    assert cmd[-5:] == ["nvme", "smart-log", "/dev/nvme0", "-o", "json"]


def test_nvme_enhanced_info_empty_and_logged_on_bad_json(monkeypatch):
    monkeypatch.setattr(
        smart_storage, "run_privileged", mock.Mock(return_value=_proc(0, "{trunc"))
    )
    log = mock.Mock()
    monkeypatch.setattr(smart_storage, "log", log)

    assert smart_storage.get_nvme_enhanced_info("/dev/nvme0") == {}
    message, level = log.call_args.args
    assert level == "error"
    assert "/dev/nvme0" in message


# --- get_storage_info on real output ---------------------------------------


def test_get_storage_info_parses_ata_attribute_table(monkeypatch):
    """The banner before the section is skipped, the table header and blank
    lines are not rows, every row maps by ID (unknown IDs as smart_attr_N),
    life attributes also keep their normalized VALUE, and percentage_used is
    derived from it."""
    run = mock.Mock(return_value=_proc(0, SMARTCTL_AH_SAMSUNG_SSD))
    monkeypatch.setattr(smart_storage, "run_privileged", run)

    info = smart_storage.get_storage_info(_dev("/dev/sda"))

    cmd = run.call_args.args[0]
    assert cmd[0] == "sudo"
    assert cmd[-7:] == ["smartctl", "-i", "-A", "-H", "-l", "ssd", "/dev/sda"]
    # Wire names are spelled out. Row 9 is Power_On_Hours (#229: up to 1.24.7
    # the table was shifted by one for ids 6-10 and it shipped as
    # spin_retry_count).
    assert info == {
        "device": "sda",
        "device_type": "ata",
        "smart_overall_health": "PASSED",
        "reallocated_sector_ct": 0,
        "power_on_hours": 21567,
        "power_cycle_count": 512,
        "wear_leveling_count": 42,
        "wear_leveling_count_pct": 97,
        "smart_attr_179": 0,
        "temperature_celsius": 33,
        "total_lbas_written": 28745830212,
        "percentage_used": 3,
    }


def test_get_storage_info_bad_attribute_row_is_skipped_and_logged(monkeypatch):
    """One attribute row that fails to parse is logged and skipped; the
    rest of the table and the device itself still ship."""
    monkeypatch.setattr(
        smart_storage,
        "run_privileged",
        mock.Mock(return_value=_proc(0, SMARTCTL_AH_SAMSUNG_SSD)),
    )
    real_convert = smart_storage.safe_int_conversion

    def convert(value, base=10):
        if value == "512":  # Power_Cycle_Count's raw value
            raise RuntimeError("unparseable row")
        return real_convert(value, base)

    monkeypatch.setattr(smart_storage, "safe_int_conversion", convert)
    log = mock.Mock()
    monkeypatch.setattr(smart_storage, "log", log)

    info = smart_storage.get_storage_info(_dev("/dev/sda"))

    assert "power_cycle_count" not in info
    assert info["reallocated_sector_ct"] == 0
    assert info["total_lbas_written"] == 28745830212
    assert info["wear_leveling_count_pct"] == 97
    log.assert_called_once()
    message, level = log.call_args.args
    assert level == "error"
    assert "unparseable row" in message


def test_get_storage_info_nvme_end_to_end_with_nvme_cli(monkeypatch):
    """smartctl's NVMe section plus nvme-cli's smart-log, both through the
    sudo boundary; percentage_used is nvme-cli's percent_used."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "smart-log" in cmd:
            return _proc(0, NVME_SMART_LOG_JSON)
        return _proc(0, SMARTCTL_AH_NVME)

    monkeypatch.setattr(smart_storage, "run_privileged", fake_run)

    info = smart_storage.get_storage_info(
        _dev("/dev/nvme0"), nvme_available=lambda *_: True
    )

    assert info == {
        "device": "nvme0",
        "device_type": "nvme",
        "smart_overall_health": "PASSED",
        "critical_warning": 0,
        **NVME_ENHANCED_EXPECTED,
        "percentage_used": 3,
    }
    assert len(calls) == 2


def test_get_storage_info_maps_identification_keys_in_section(monkeypatch):
    """Identification keys are mapped wherever they appear after the section
    header, and a rotational Rotation Rate keeps a life attribute from being
    read as SSD wear."""
    out = (
        "=== START OF READ SMART DATA SECTION ===\n"
        "Device Model:     ST2000DM008-2FR102\n"
        "Rotation Rate:    7200 rpm\n"
        "177 Wear_Leveling_Count     0x0013   097   097   000    Pre-fail  Always"
        "       -       42\n"
    )
    monkeypatch.setattr(
        smart_storage, "run_privileged", mock.Mock(return_value=_proc(0, out))
    )

    info = smart_storage.get_storage_info(_dev("/dev/sdb"))

    assert info["device_model"] == "ST2000DM008-2FR102"
    assert info["rotation_rate"] == "7200 rpm"
    assert info["wear_leveling_count_pct"] == 97
    assert "percentage_used" not in info


# --- get_storage_identification on real output -----------------------------


def test_get_storage_identification_parses_information_section(monkeypatch):
    """Mapped keys only; the banner, the section header and blank lines carry
    no colon-separated pair and are skipped."""
    run = mock.Mock(return_value=_proc(0, SMARTCTL_I_SAMSUNG_SSD))
    monkeypatch.setattr(smart_storage, "run_privileged", run)

    info = smart_storage.get_storage_identification(_dev("/dev/sda"))

    cmd = run.call_args.args[0]
    assert cmd[0] == "sudo"
    assert cmd[-3:] == ["smartctl", "-i", "/dev/sda"]
    assert info == {
        "device": "sda",
        "model_family": "Samsung based SSDs",
        "device_model": "Samsung SSD 860 EVO 500GB",
        "serial_number": "S3Z2NB0K123456A",
        "firmware_version": "RVT03B6Q",
        "total_capacity": "500,107,862,016 bytes [500 GB]",
        "sector_size": "512 bytes logical/physical",
        "rotation_rate": "Solid State Device",
    }


# --- safe_temperature_conversion --------------------------------------------


def test_safe_temperature_conversion():
    convert = smart_storage.safe_temperature_conversion
    assert convert("36 Celsius") == 36
    assert convert("36") == 36
    assert convert("") is None
    assert convert(None) is None
    assert convert("n/a") is None
    # Undecoded output (bytes) is not text: None, never a TypeError.
    assert convert(b"36 Celsius") is None


# --- real worn SSDs: the wear figure the dashboard shows (#230) -----------
#
# `smartctl -i -A -H -l ssd` on two SATA SSDs from a field report, rebuilt
# from their `smartctl -x` (serial numbers and WWNs replaced). Before #230 the
# agent read neither identity nor Device Statistics, the fallback order picked
# 232 Available_Reservd_Space, and the dashboard showed 99% and 100% life for
# drives at 1% and 72% by their Media_Wearout_Indicator.

SMARTCTL_74_BANNER = (
    "smartctl 7.4 2023-08-01 r5530 [x86_64-linux-6.8.0-147-generic] (local build)\n"
    "Copyright (C) 2002-23, Bruce Allen, Christian Franke, www.smartmontools.org\n"
    "\n"
)

# In smartctl's drive database: Model Family names the vendor.
INTEL_S4510_INFO = (
    "=== START OF INFORMATION SECTION ===\n"
    "Model Family:     Intel S4510/S4610/S4500/S4600 Series SSDs\n"
    "Device Model:     INTEL SSDSC2KB480G8\n"
    "Serial Number:    TESTSERIAL0000001\n"
    "LU WWN Device Id: 5 5cd2e4 000000001\n"
    "Firmware Version: XCV10100\n"
    "User Capacity:    480,103,981,056 bytes [480 GB]\n"
    "Sector Sizes:     512 bytes logical, 4096 bytes physical\n"
    "Rotation Rate:    Solid State Device\n"
    "Form Factor:      2.5 inches\n"
    "TRIM Command:     Available, deterministic, zeroed\n"
    "Device is:        In smartctl database 7.3/5528\n"
    "ATA Version is:   ACS-3 T13/2161-D revision 5\n"
    "SATA Version is:  SATA 3.2, 6.0 Gb/s (current: 6.0 Gb/s)\n"
    "Local Time is:    Sat Oct 31 21:26:22 2026 UTC\n"
    "SMART support is: Available - device has SMART capability.\n"
    "SMART support is: Enabled\n"
    "\n"
)

# Rated endurance used up: 233 is at its floor (001) while 232, spare blocks,
# still reads 099.
INTEL_S4510_ATTRIBUTES = (
    "=== START OF READ SMART DATA SECTION ===\n"
    "SMART overall-health self-assessment test result: PASSED\n"
    "\n"
    "SMART Attributes Data Structure revision number: 1\n"
    "Vendor Specific SMART Attributes with Thresholds:\n"
    "ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE\n"
    "  5 Reallocated_Sector_Ct   0x0032   099   099   000    Old_age   Always       -       2\n"
    "  9 Power_On_Hours          0x0032   100   100   000    Old_age   Always       -       67155\n"
    " 12 Power_Cycle_Count       0x0032   100   100   000    Old_age   Always       -       31\n"
    "170 Available_Reservd_Space 0x0033   099   099   010    Pre-fail  Always       -       0\n"
    "171 Program_Fail_Count      0x0032   100   100   000    Old_age   Always       -       1\n"
    "172 Erase_Fail_Count        0x0032   100   100   000    Old_age   Always       -       0\n"
    "174 Unsafe_Shutdown_Count   0x0032   100   100   000    Old_age   Always       -       29\n"
    "175 Power_Loss_Cap_Test     0x0033   100   100   010    Pre-fail  Always       -       2693 (31 65535)\n"
    "183 SATA_Downshift_Count    0x0032   100   100   000    Old_age   Always       -       0\n"
    "184 End-to-End_Error_Count  0x0033   100   100   090    Pre-fail  Always       -       0\n"
    "187 Uncorrectable_Error_Cnt 0x0032   100   100   000    Old_age   Always       -       0\n"
    "190 Drive_Temperature       0x0022   060   056   000    Old_age   Always       -       40 (Min/Max 31/44)\n"
    "192 Unsafe_Shutdown_Count   0x0032   100   100   000    Old_age   Always       -       29\n"
    "194 Temperature_Celsius     0x0022   100   100   000    Old_age   Always       -       40\n"
    "197 Pending_Sector_Count    0x0012   100   100   000    Old_age   Always       -       0\n"
    "199 CRC_Error_Count         0x003e   100   100   000    Old_age   Always       -       0\n"
    "225 Host_Writes_32MiB       0x0032   100   100   000    Old_age   Always       -       135420975\n"
    "226 Workld_Media_Wear_Indic 0x0032   100   100   000    Old_age   Always       -       102390\n"
    "227 Workld_Host_Reads_Perc  0x0032   100   100   000    Old_age   Always       -       1\n"
    "228 Workload_Minutes        0x0032   100   100   000    Old_age   Always       -       4029179\n"
    "232 Available_Reservd_Space 0x0033   099   099   010    Pre-fail  Always       -       0\n"
    "233 Media_Wearout_Indicator 0x0032   001   001   000    Old_age   Always       -       0\n"
    "234 Thermal_Throttle_Status 0x0032   100   100   000    Old_age   Always       -       0/0\n"
    "235 Power_Loss_Cap_Test     0x0033   100   100   010    Pre-fail  Always       -       2693 (31 65535)\n"
    "241 Host_Writes_32MiB       0x0032   100   100   000    Old_age   Always       -       135420975\n"
    "242 Host_Reads_32MiB        0x0032   100   100   000    Old_age   Always       -       2326984\n"
    "243 NAND_Writes_32MiB       0x0032   100   100   000    Old_age   Always       -       184610382\n"
    "\n"
)

# The drive's own figure: 104% of its rated endurance used.
INTEL_S4510_DEVSTAT = (
    "Device Statistics (GP Log 0x04)\n"
    "Page  Offset Size        Value Flags Description\n"
    "0x07  =====  =               =  ===  == Solid State Device Statistics (rev 1) ==\n"
    "0x07  0x008  1             104  ---  Percentage Used Endurance Indicator\n"
    "                                |||_ C monitored condition met\n"
    "                                ||__ D supports DSN\n"
    "                                |___ N normalized value\n"
    "\n"
)

# NOT in smartctl's drive database: no Model Family line, every attribute
# under its generic name; only the Device Model names the vendor.
TOSHIBA_HK6_INFO = (
    "=== START OF INFORMATION SECTION ===\n"
    "Device Model:     TOSHIBA KHK61RSE960G\n"
    "Serial Number:    TESTSERIAL0000002\n"
    "LU WWN Device Id: 5 8ce38e 000000002\n"
    "Firmware Version: 1DET6102\n"
    "User Capacity:    960,197,124,096 bytes [960 GB]\n"
    "Sector Sizes:     512 bytes logical, 4096 bytes physical\n"
    "Rotation Rate:    Solid State Device\n"
    "Form Factor:      2.5 inches\n"
    "TRIM Command:     Available, deterministic, zeroed\n"
    "Device is:        Not in smartctl database 7.3/5528\n"
    "ATA Version is:   ACS-3 (minor revision not indicated)\n"
    "SATA Version is:  SATA 3.2, 6.0 Gb/s (current: 6.0 Gb/s)\n"
    "Local Time is:    Sat Oct 31 22:32:20 2026 CET\n"
    "SMART support is: Available - device has SMART capability.\n"
    "SMART support is: Enabled\n"
    "\n"
)

TOSHIBA_HK6_ATTRIBUTES = (
    "=== START OF READ SMART DATA SECTION ===\n"
    "SMART overall-health self-assessment test result: PASSED\n"
    "\n"
    "SMART Attributes Data Structure revision number: 4258\n"
    "Vendor Specific SMART Attributes with Thresholds:\n"
    "ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE\n"
    "  5 Reallocated_Sector_Ct   0x0013   100   100   010    Pre-fail  Always       -       0\n"
    "  9 Power_On_Hours          0x0012   100   100   000    Old_age   Always       -       56260\n"
    " 12 Power_Cycle_Count       0x0032   100   100   000    Old_age   Always       -       3\n"
    "173 Unknown_Attribute       0x0012   172   172   000    Old_age   Always       -       28\n"
    "175 Program_Fail_Count_Chip 0x0033   100   100   099    Pre-fail  Always       -       10084583211008\n"
    "179 Used_Rsvd_Blk_Cnt_Tot   0x0013   100   100   010    Pre-fail  Always       -       0\n"
    "181 Program_Fail_Cnt_Total  0x0032   100   100   000    Old_age   Always       -       0\n"
    "182 Erase_Fail_Count_Total  0x0032   100   100   000    Old_age   Always       -       0\n"
    "183 Runtime_Bad_Block       0x0032   100   100   000    Old_age   Always       -       0\n"
    "184 End-to-End_Error        0x0033   100   100   090    Pre-fail  Always       -       0\n"
    "187 Reported_Uncorrect      0x0032   100   100   000    Old_age   Always       -       0\n"
    "190 Airflow_Temperature_Cel 0x0022   076   071   000    Old_age   Always       -       24 (Min/Max 18/29)\n"
    "192 Power-Off_Retract_Count 0x0032   100   100   000    Old_age   Always       -       0\n"
    "194 Temperature_Celsius     0x0022   073   068   000    Old_age   Always       -       27 (Min/Max 21/32)\n"
    "197 Current_Pending_Sector  0x0012   100   100   000    Old_age   Always       -       0\n"
    "199 UDMA_CRC_Error_Count    0x000a   100   100   000    Old_age   Always       -       0\n"
    "232 Available_Reservd_Space 0x0013   100   100   010    Pre-fail  Always       -       0\n"
    "233 Media_Wearout_Indicator 0x0012   072   072   000    Old_age   Always       -       28\n"
    "234 Unknown_Attribute       0x0032   100   100   000    Old_age   Always       -       0\n"
    "241 Total_LBAs_Written      0x0032   100   100   000    Old_age   Always       -       111407976\n"
    "242 Total_LBAs_Read         0x0032   100   100   000    Old_age   Always       -       6581295\n"
    "243 Unknown_Attribute       0x0012   100   100   000    Old_age   Always       -       0\n"
    "249 Unknown_Attribute       0x0032   100   100   000    Old_age   Always       -       3885064\n"
    "\n"
)

TOSHIBA_HK6_DEVSTAT = (
    "Device Statistics (GP Log 0x04)\n"
    "Page  Offset Size        Value Flags Description\n"
    "0x07  =====  =               =  ===  == Solid State Device Statistics (rev 1) ==\n"
    "0x07  0x008  1              28  N--  Percentage Used Endurance Indicator\n"
    "                                |||_ C monitored condition met\n"
    "                                ||__ D supports DSN\n"
    "                                |___ N normalized value\n"
    "\n"
)


def _run_health(monkeypatch, *parts):
    run = mock.Mock(return_value=_proc(0, SMARTCTL_74_BANNER + "".join(parts)))
    monkeypatch.setattr(smart_storage, "run_privileged", run)
    return smart_storage.get_storage_info(_dev("/dev/sdb")), run.call_args.args[0]


@pytest.mark.parametrize(
    "parts, expected",
    [
        # Today's read: Device Statistics win, passing 100 like NVMe's figure.
        ((INTEL_S4510_INFO, INTEL_S4510_ATTRIBUTES, INTEL_S4510_DEVSTAT), 104),
        ((TOSHIBA_HK6_INFO, TOSHIBA_HK6_ATTRIBUTES, TOSHIBA_HK6_DEVSTAT), 28),
        # No Device Statistics page: the identity picks the vendor attribute
        # (Intel and Toshiba: 233), found by Model Family or by Device Model.
        ((INTEL_S4510_INFO, INTEL_S4510_ATTRIBUTES), 99),
        ((TOSHIBA_HK6_INFO, TOSHIBA_HK6_ATTRIBUTES), 28),
        # Neither (the pre-#230 read): 232 is named Available_Reservd_Space,
        # so the fallback order skips it for 233. It used to ship 1 and 0.
        ((INTEL_S4510_ATTRIBUTES,), 99),
        ((TOSHIBA_HK6_ATTRIBUTES,), 28),
    ],
    ids=[
        "intel-devstat",
        "toshiba-devstat",
        "intel-vendor-family",
        "toshiba-vendor-model",
        "intel-names-only",
        "toshiba-names-only",
    ],
)
def test_worn_ssd_reports_its_real_wear(monkeypatch, parts, expected):
    info, cmd = _run_health(monkeypatch, *parts)

    assert cmd == ["sudo", "-n", "smartctl", "-i", "-A", "-H", "-l", "ssd", "/dev/sdb"]
    assert info["percentage_used"] == expected


def test_worn_ssd_entry_keeps_its_wire_shape(monkeypatch):
    """The identity and the Device Statistics rows only feed percentage_used:
    no identity key ships in the health entry, no Device Statistics row is
    read as an attribute (they have ten tokens or more too), and the life
    attributes still ship their normalized VALUE."""
    info, _ = _run_health(
        monkeypatch, INTEL_S4510_INFO, INTEL_S4510_ATTRIBUTES, INTEL_S4510_DEVSTAT
    )

    assert info["device"] == "sdb"
    assert info["device_type"] == "ata"
    assert info["smart_overall_health"] == "PASSED"
    assert info["media_wearout_indicator"] == 0
    assert info["media_wearout_indicator_pct"] == 1
    assert info["endurance_remaining_pct"] == 99
    assert info["smart_attr_243"] == 184610382
    assert not set(smart_storage.STORAGE_IDENTIFICATION_ATTRIBUTES.values()) & set(info)
    assert not [key for key in info if key.startswith("smart_attr_0x")]


def test_endurance_indicator_flagged_invalid_falls_back_to_attributes(monkeypatch):
    """smartctl prints '-' in the value column when the drive flags the
    indicator invalid: the attribute heuristics decide instead."""
    invalid = TOSHIBA_HK6_DEVSTAT.replace(
        "  28  N--  Percentage", "   -  N--  Percentage"
    )
    assert invalid != TOSHIBA_HK6_DEVSTAT

    info, _ = _run_health(
        monkeypatch, TOSHIBA_HK6_INFO, TOSHIBA_HK6_ATTRIBUTES, invalid
    )

    assert info["percentage_used"] == 28  # 233 by Device Model, not 104 or 0


def test_spinning_disk_identity_from_info_section_drops_wear(monkeypatch):
    """-i's Rotation Rate reaches the spinning-disk check, so a life-like
    attribute on an HDD ships no percentage_used (and no rotation_rate)."""
    info, _ = _run_health(
        monkeypatch,
        "=== START OF INFORMATION SECTION ===\n"
        "Device Model:     ST2000DM008-2FR102\n"
        "Rotation Rate:    7200 rpm\n"
        "\n",
        "=== START OF READ SMART DATA SECTION ===\n"
        "177 Wear_Leveling_Count     0x0013   097   097   000    Pre-fail  Always"
        "       -       42\n",
    )

    assert info["wear_leveling_count_pct"] == 97
    assert "percentage_used" not in info
    assert "rotation_rate" not in info


def test_percentage_used_endurance_indicator_wins_verbatim():
    calc = smart_storage.calculate_percentage_used
    results = {"device_type": "ata", "media_wearout_indicator_pct": 1}
    # Wins over the vendor attribute (which would say 99), and passes 100.
    assert calc(results, device_model="INTEL SSDSC2KB480G8", endurance_used=104) == 104
    assert calc(results, endurance_used=0) == 0
    # A spinning disk still reports no wear, whatever it claims.
    hdd = {"device_type": "ata", "rotation_rate": "7200 rpm"}
    assert calc(hdd, endurance_used=5) is None


def test_percentage_used_skips_attributes_named_as_something_else():
    calc = smart_storage.calculate_percentage_used
    # OCZ SandForce: the OCZ vendor entry says 233, which smartctl names
    # SandForce_Internal (VALUE 000) there; 231 SSD_Life_Left is the wear.
    sandforce = {
        "device_type": "ata",
        "media_wearout_indicator_pct": 0,
        "life_left_pct": 90,
    }
    names = {"233": "SandForce_Internal", "231": "SSD_Life_Left"}
    assert calc(sandforce, device_model="OCZ-VERTEX3", attribute_names=names) == 10
    # Every candidate named as something else: unknown, not 0% used.
    dell = {
        "device_type": "ata",
        "endurance_remaining_pct": 100,
        "media_wearout_indicator_pct": 100,
    }
    dell_names = {"232": "Available_Reservd_Space", "233": "Total_LBAs_Written"}
    assert (
        calc(
            dell,
            model_family="Dell Certified Intel S4x00/D3-S4x10 Series SSDs",
            attribute_names=dell_names,
        )
        is None
    )


def test_not_wear_names_leave_wear_and_generic_names_alone():
    """The deny list never holds a wear name, nor the generic names an older
    smartctl gives 231/202 on a drive it does not know (they keep counting)."""
    keep = {
        "Media_Wearout_Indicator",
        "Wear_Leveling_Count",
        "SSD_Life_Left",
        "Percent_Lifetime_Remain",
        "Remaining_Lifetime_Perc",
        "Temperature_Celsius",
        "Data_Address_Mark_Errs",
    }
    assert not keep & smart_storage.NOT_WEAR_ATTRIBUTE_NAMES


def test_nvme_identity_from_info_section_ships_unchanged_entry(monkeypatch):
    # Value: protects=NVMe health entry with -i output keeps pre-#230 keys and nvme-cli percentage_used; fails_when=info parse leaks identity keys or swallows the NVMe section; why_new=NVMe e2e test has no INFORMATION section; seam=none; no_claim=Device Statistics on NVMe
    def fake_run(cmd, **kwargs):
        if "smart-log" in cmd:
            return _proc(0, NVME_SMART_LOG_JSON)
        return _proc(
            0,
            SMARTCTL_BANNER + "=== START OF INFORMATION SECTION ===\n"
            "Model Number:                       Samsung SSD 980 PRO 1TB\n"
            "Serial Number:                      TESTSERIAL0000003\n"
            "Firmware Version:                   5B2QGXA7\n"
            "\n" + SMARTCTL_AH_NVME.removeprefix(SMARTCTL_BANNER),
        )

    monkeypatch.setattr(smart_storage, "run_privileged", fake_run)

    info = smart_storage.get_storage_info(
        _dev("/dev/nvme0"), nvme_available=lambda *_: True
    )

    assert info == {
        "device": "nvme0",
        "device_type": "nvme",
        "smart_overall_health": "PASSED",
        "critical_warning": 0,
        **NVME_ENHANCED_EXPECTED,
        "percentage_used": 3,
    }


# A Plextor M6S as smartctl's drive database names it: 177 Wear_Leveling_Count
# (the vendor wear attribute), 232 Available_Reservd_Space, 233
# Media_Wearout_Indicator. The vendor id and the fallback order disagree here.
PLEXTOR_M6S_INFO = (
    "=== START OF INFORMATION SECTION ===\n"
    "Model Family:     Plextor M3/M5/M6/M7 Series SSDs\n"
    "Device Model:     PLEXTOR PX-256M6S\n"
    "Rotation Rate:    Solid State Device\n"
    "\n"
)

PLEXTOR_M6S_ATTRIBUTES = (
    "=== START OF READ SMART DATA SECTION ===\n"
    "SMART overall-health self-assessment test result: PASSED\n"
    "\n"
    "ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE\n"
    "177 Wear_Leveling_Count     0x0003   091   091   000    Pre-fail  Always       -       256\n"
    "232 Available_Reservd_Space 0x0003   100   100   010    Pre-fail  Always       -       0\n"
    "233 Media_Wearout_Indicator 0x0003   096   096   000    Pre-fail  Always       -       0\n"
    "\n"
)


def test_identity_picks_the_vendor_attribute_over_the_fallback_order(monkeypatch):
    """The -i identity decides which attribute is the wear figure: Plextor's
    177 (VALUE 091 -> 9 used) wins over the fallback order's 233 (VALUE 096
    -> 4 used), which is what the same attributes read without an identity."""
    with_identity, _ = _run_health(
        monkeypatch, PLEXTOR_M6S_INFO, PLEXTOR_M6S_ATTRIBUTES
    )
    without_identity, _ = _run_health(monkeypatch, PLEXTOR_M6S_ATTRIBUTES)

    assert with_identity["percentage_used"] == 9
    assert without_identity["percentage_used"] == 4


# smartctl 6.2 and 6.3 (CentOS 7.0-7.4, Debian 8, Ubuntu 14.04) print Device
# Statistics with a DECIMAL page number and mark a normalized value with a '~'
# suffix; the rows below use smartmontools RELEASE_6_2 ataprint.cpp's own
# format strings.
OLD_SMARTCTL_DEVSTAT = (
    "Device Statistics (GP Log 0x04)\n"
    "Page Offset Size         Value  Description\n"
    + "%3d%s%s (rev %d) ==\n"
    % (7, "  =====  =                =  == ", "Solid State Device Statistics", 1)
    + "%3d  0x%03x  %d%c %15s%c %s\n"
    % (7, 8, 1, " ", "104", "~", "Percentage Used Endurance Indicator")
    + "%30s|_ ~ normalized value\n" % ""
    + "\n"
)


def test_old_smartctl_decimal_device_statistics_are_read_not_parsed_as_attributes(
    monkeypatch,
):
    """The decimal page title has ten tokens and starts with "7": it must not
    become SMART attribute 7 (a new seek_time_performance key, or an
    overwritten real one), and the decimal value row still feeds the
    endurance indicator (104, where the attributes would say 99)."""
    info, _ = _run_health(
        monkeypatch, INTEL_S4510_INFO, INTEL_S4510_ATTRIBUTES, OLD_SMARTCTL_DEVSTAT
    )

    assert info["percentage_used"] == 104
    assert "seek_time_performance" not in info


def test_unknown_rotation_rate_is_not_a_spinning_disk():
    """smartctl prints "Unknown (0x....)" for a reserved rotation value, which
    some SSDs and USB bridges report: only "<N> rpm" means a spinning disk."""
    calc = smart_storage.calculate_percentage_used
    ssd = {"device_type": "ata", "rotation_rate": "Unknown (0x0005)"}
    assert calc(ssd, endurance_used=12) == 12
    assert calc({**ssd, "media_wearout_indicator_pct": 90}) == 10


# --- the sudo -n probes on every tick (Debian/Ubuntu mail each refusal) ---


def test_sudo_probe_never_reaches_sudo_for_a_missing_tool(monkeypatch):
    """sudo authenticates before it reports "command not found", so `sudo -n
    nvme version` on an NVMe host without nvme-cli was a refusal every tick."""
    monkeypatch.setattr(smart_storage.shutil, "which", lambda _name: None)
    run = mock.Mock()
    monkeypatch.setattr(smart_storage.subprocess, "run", run)
    assert smart_storage.nvme_cli_available() is False
    assert smart_storage.get_nvme_cli_version() is None
    run.assert_not_called()


def test_nvme_probe_refused_once_is_not_asked_every_tick(monkeypatch, tmp_path):
    """nvme-cli installed, no sudoers rule for it: the listing is refused once,
    and the next ticks do not ask sudo again."""
    from fivenines_agent import sudo_refusals

    monkeypatch.setattr(sudo_refusals, "POLICY_FILES", ())
    monkeypatch.setattr(sudo_refusals, "POLICY_DIR", str(tmp_path))
    run = mock.Mock(return_value=_bproc(1, stderr="sudo: a password is required"))
    monkeypatch.setattr(smart_storage.subprocess, "run", run)
    for _ in range(5):
        assert smart_storage.nvme_cli_available() is False
    assert [call.args[0] for call in run.call_args_list] == [
        ["sudo", "-n", "-v"],
        ["sudo", "-n", "-l"],
    ]


@pytest.mark.parametrize(
    "collect, argv",
    [
        (smart_storage.list_storage_devices, ["sudo", "-n", "smartctl", "--scan"]),
        (
            lambda *_: smart_storage.get_nvme_enhanced_info("/dev/nvme0"),
            ["sudo", "-n", "nvme", "smart-log", "/dev/nvme0", "-o", "json"],
        ),
        (
            lambda *_: smart_storage.get_storage_identification(_dev("/dev/sda")),
            ["sudo", "-n", "smartctl", "-i", "/dev/sda"],
        ),
        (
            lambda *_: smart_storage.get_storage_info(_dev("/dev/sda")),
            ["sudo", "-n", "smartctl", "-i", "-A", "-H", "-l", "ssd", "/dev/sda"],
        ),
    ],
    ids=["scan", "nvme-smart-log", "identification", "health"],
)
def test_data_reads_never_prompt(monkeypatch, collect, argv):
    """Every data read passes -n: without it a refusal goes through sudo's
    password path, which mails root even for a user absent from sudoers."""
    run = mock.Mock(return_value=_proc(0, "{}"))
    monkeypatch.setattr(smart_storage, "run_privileged", run)
    collect()
    assert run.call_args.args[0] == argv


def test_sudo_probe_none_when_the_listed_tool_fails(monkeypatch):
    """sudoers allows it, the tool itself exits non-zero: unusable, and not
    a refusal (the next tick runs it again)."""
    run = mock.Mock(
        side_effect=[
            _bproc(0),  # the account question, once
            _bproc(0),  # nvme version listed, once (sudo allowed it)
            _bproc(2, "", "nvme: error"),
            _bproc(2),
        ]
    )
    monkeypatch.setattr(smart_storage.subprocess, "run", run)
    assert smart_storage.nvme_cli_available() is False
    assert smart_storage.nvme_cli_available() is False
    assert run.call_count == 4


# --- SAS (SCSI) drives (server #3010, agent #253) --------------------------
#
# The smartctl outputs in fixtures/smartctl_sas/ are NOT captures of real
# drives: they are built from the strings smartmontools' scsiprint.cpp and
# scsicmds.cpp print, in their order (the directory's README cites each one).
# Before #3010 a SAS drive shipped its name and device_type "ata" only: no
# verdict, so the server's smart_disk_health alert could never fire for one,
# no temperature and no wear.

SAS_FIXTURES_DIR = "tests/fixtures/smartctl_sas"
SAS_FIXTURES = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), SAS_FIXTURES_DIR
)


def _sas_output(name):
    with open(os.path.join(SAS_FIXTURES, name)) as f:
        return f.read()


def _run_sas(monkeypatch, output, returncode=0):
    run = mock.Mock(return_value=_proc(returncode, output))
    monkeypatch.setattr(smart_storage, "run_privileged", run)
    return smart_storage.get_storage_info(_dev("/dev/sdc")), run.call_args.args[0]


@pytest.mark.parametrize(
    "fixture, expected",
    [
        (
            "hdd_ok.out",
            {"smart_overall_health": "PASSED", "temperature_celsius": 34},
        ),
        (
            "hdd_failed.out",
            {"smart_overall_health": "FAILED", "temperature_celsius": 41},
        ),
        (
            "ssd_ok.out",
            {
                "smart_overall_health": "PASSED",
                "temperature_celsius": 31,
                "percentage_used": 3,
            },
        ),
        (
            # Past its rated endurance: shipped as read, like NVMe's.
            "ssd_failed.out",
            {
                "smart_overall_health": "FAILED",
                "temperature_celsius": 38,
                "percentage_used": 103,
            },
        ),
        (
            # smartctl 6.2 names the endurance figure "SS Media used".
            "ssd_ok_smartctl62.out",
            {
                "smart_overall_health": "PASSED",
                "temperature_celsius": 29,
                "percentage_used": 7,
            },
        ),
        (
            # asc 5d ascq ff: the TEST bit's exception, not a prediction.
            "hdd_test_bit.out",
            {"smart_overall_health": "WARNING", "temperature_celsius": 36},
        ),
        (
            # asc 0b: a warning, not a failure the drive predicts.
            "hdd_warning_selftest.out",
            {"smart_overall_health": "WARNING", "temperature_celsius": 37},
        ),
        (
            # asc 35, which no smartctl up to 7.5 names: WARNING, not the
            # text, whose "failure" the server would read as FAILED.
            "hdd_asc35.out",
            {"smart_overall_health": "WARNING", "temperature_celsius": 39},
        ),
    ],
)
def test_sas_drive_ships_verdict_temperature_and_wear(monkeypatch, fixture, expected):
    """The whole entry, exactly: the ATA keys the server reads, nothing from
    the identity, the start-stop, grown defect or Seagate vendor lines."""
    # smartctl exits with bit 3 (8) set for every informational exception:
    # the read is the same whatever the exit status.
    exception = expected["smart_overall_health"] != "PASSED"
    info, cmd = _run_sas(monkeypatch, _sas_output(fixture), 8 if exception else 0)

    assert cmd == ["sudo", "-n", "smartctl", "-i", "-A", "-H", "-l", "ssd", "/dev/sdc"]
    assert info == {"device": "sdc", "device_type": "scsi", **expected}


@pytest.mark.parametrize(
    "status",
    [
        # smartmontools 7.4 scsicmds.cpp scsiGetIEString, asc 0x5d
        "Failure prediction threshold exceeded [asc=5d, ascq=0]",
        "Hardware impending failure general hard drive failure [asc=5d, ascq=10]",
        "spare area exhaustion failure prediction threshold exceeded [asc=5d, ascq=3]",
        "Media impending failure endurance limit met [asc=5d, ascq=73]",
        # up to 7.3 (strs_for_asc_5d), one with a colon
        "MEDIA FAILURE PREDICTION THRESHOLD EXCEEDED [asc=5d, ascq=1]",
        "FAILURE PREDICTION THRESHOLD EXCEEDED: ascq=0x4 [asc=5d, ascq=4]",
        # an ascq no table names, the one just below the TEST bit's
        "FAILURE PREDICTION THRESHOLD EXCEEDED: ascq=0xfe [asc=5d, ascq=fe]",
    ],
)
def test_a_predicted_sas_failure_ships_failed(monkeypatch, status):
    """asc 0x5D is the drive predicting its own failure: the one SAS status
    that raises the Disk Health alert (the server alerts on FAILED only)."""
    output = _sas_output("hdd_ok.out").replace(
        "SMART Health Status: OK", f"SMART Health Status: {status}"
    )
    assert status in output

    info, _ = _run_sas(monkeypatch, output, 8)

    assert info["smart_overall_health"] == "FAILED"


@pytest.mark.parametrize(
    "status",
    [
        # asc 0x5d ascq 0xff: the IE mode page TEST bit (7.4, then <= 7.3)
        "Failure prediction threshold exceeded (false) [asc=5d, ascq=ff]",
        "FAILURE PREDICTION THRESHOLD EXCEEDED (FALSE) [asc=5d, ascq=ff]",
        # asc 0x0b warnings (7.4, then <= 7.3), two whose text says "failure"
        "Warning - specified temperature exceeded [asc=b, ascq=1]",
        "Warning - background self-test failed [asc=b, ascq=3]",
        "Warning - high critical temperature limit exceeded [asc=b, ascq=a]",
        "Warning - microcode digital signature validation failure [asc=b, ascq=13]",
        "WARNING - ENCLOSURE DEGRADED [asc=b, ascq=2]",
        # an asc no smartctl up to 7.5 names (enclosure services failure)
        "Enclosure services failure [asc=35, ascq=0]",
    ],
)
def test_any_other_sas_exception_ships_warning(monkeypatch, status):
    """Anything but a predicted failure ships the word WARNING, which the
    server keeps without alerting. Never the drive's text: the server maps any
    verdict containing FAIL to FAILED, so "... failure" would alert."""
    output = _sas_output("hdd_ok.out").replace(
        "SMART Health Status: OK", f"SMART Health Status: {status}"
    )
    assert status in output

    info, _ = _run_sas(monkeypatch, output, 8)

    assert info["smart_overall_health"] == "WARNING"


@pytest.mark.parametrize(
    "status",
    [
        "",
        "O",
        "Failure prediction threshold exceeded",
        "Failure prediction [asc=5d",
        "Failure prediction threshold exceeded [asc=5d, ascq=0",
    ],
)
def test_an_empty_or_cut_sas_verdict_ships_no_verdict(monkeypatch, status):
    """smartctl writes OK or "<text> [asc=.., ascq=..]" (6.2 to 7.5); any
    other value is a line it did not finish, which proves no failure and
    must not raise the Disk Health alert."""
    output = _sas_output("hdd_ok.out").replace(
        "SMART Health Status: OK", f"SMART Health Status: {status}"
    )

    info, _ = _run_sas(monkeypatch, output)

    assert "smart_overall_health" not in info
    assert info["device_type"] == "scsi"


def test_sas_temperature_not_available_ships_no_temperature(monkeypatch):
    output = _sas_output("hdd_ok.out").replace(
        "Current Drive Temperature:     34 C",
        "Current Drive Temperature:     <not available>",
    )
    assert "<not available>" in output

    info, _ = _run_sas(monkeypatch, output)

    assert "temperature_celsius" not in info
    assert info["smart_overall_health"] == "PASSED"


def test_sas_drive_without_smart_is_still_scsi(monkeypatch):
    """No informational exceptions page and no temperature: smartctl prints
    neither a verdict nor a temperature, and the information section's
    Vendor line alone names the drive SCSI. No verdict ships (the server
    keeps the one it had)."""
    info, _ = _run_sas(
        monkeypatch,
        SMARTCTL_74_BANNER + "=== START OF INFORMATION SECTION ===\n"
        "Vendor:               HP\n"
        "Product:              EG0300FBDBR\n"
        "Rotation Rate:        10000 rpm\n"
        "SMART support is:     Unavailable - device lacks SMART capability.\n"
        "\n"
        "=== START OF READ SMART DATA SECTION ===\n"
        "Elements in grown defect list: 0\n"
        "\n",
    )

    assert info == {"device": "sdc", "device_type": "scsi"}


def test_virtual_disk_ships_no_zero_temperature(monkeypatch):
    """A QEMU, VMware or Hyper-V disk has neither an informational exceptions
    nor a Temperature log page: smartctl 6.5+ prints scsiCheckIE's default,
    0 C (smartmontools 7.4 scsicmds.cpp line 2038, scsiprint.cpp 406-417).
    Shipped, every virtual disk would read 0 C."""
    info, _ = _run_sas(
        monkeypatch,
        SMARTCTL_74_BANNER + "=== START OF INFORMATION SECTION ===\n"
        "Vendor:               QEMU\n"
        "Product:              QEMU HARDDISK\n"
        "Revision:             2.5+\n"
        "Device type:          disk\n"
        "Local Time is:        Thu Dec 17 17:00:00 2026 UTC\n"
        "SMART support is:     Unavailable - device lacks SMART capability.\n"
        "\n"
        "=== START OF READ SMART DATA SECTION ===\n"
        "Current Drive Temperature:     0 C\n"
        "Drive Trip Temperature:        0 C\n"
        "\n"
        "Error Counter logging not supported\n"
        "\n"
        "Device does not support Self Test logging\n",
    )

    assert info == {"device": "sdc", "device_type": "scsi"}


@pytest.mark.parametrize(
    "fixture, marker",
    [
        ("hdd_ok.out", "SMART Health Status: OK"),
        ("hdd_ok.out", "Current Drive Temperature:     34 C"),
        ("ssd_ok.out", "Percentage used endurance indicator: 3%"),
    ],
)
def test_one_scsi_data_line_alone_names_the_drive_scsi(monkeypatch, fixture, marker):
    """Value: protects=a read whose only SCSI marker is one data line is still
    scsi; fails_when=a data branch stops setting the flag; why_new=every other
    SAS input carries Vendor; seam=none; no_claim=none beyond protects."""
    kept = [
        line
        for line in _sas_output(fixture).splitlines(keepends=True)
        if line.split(":")[0].strip()
        not in smart_storage.SCSI_INFORMATION_KEYS
        | {
            smart_storage.SCSI_HEALTH_STATUS,
            smart_storage.SCSI_TEMPERATURE,
            *smart_storage.SCSI_ENDURANCE,
        }
        or line.startswith(marker)
    ]
    assert sum(line.startswith(marker) for line in kept) == 1

    info, _ = _run_sas(monkeypatch, "".join(kept))

    assert info["device_type"] == "scsi"


def test_scsi_information_without_a_data_section_names_no_type(monkeypatch):
    """smartctl stopped after the information section: no data section, so
    no device_type at all (as for an ATA drive in the same case), and the
    read is a failed one (#252)."""
    info, _ = _run_sas(
        monkeypatch,
        SMARTCTL_74_BANNER + "=== START OF INFORMATION SECTION ===\n"
        "Vendor:               SEAGATE\n"
        "Product:              ST4000NM0025\n",
    )

    assert info == {"device": "sdc", "read_error": "no_smart_data"}


def test_ata_and_nvme_reads_stay_ata_and_nvme(monkeypatch):
    """The SCSI words are SCSI only: an ATA read keeps its type, and so does
    an NVMe read, whose "Temperature:" is not "Current Drive Temperature"."""
    info, _ = _run_health(
        monkeypatch, INTEL_S4510_INFO, INTEL_S4510_ATTRIBUTES, INTEL_S4510_DEVSTAT
    )
    assert info["device_type"] == "ata"

    nvme = mock.Mock(
        return_value=_proc(
            0,
            "=== START OF INFORMATION SECTION ===\n"
            "Model Number:                       Samsung SSD 980 PRO 1TB\n"
            "PCI Vendor/Subsystem ID:            0x144d\n"
            "\n"
            "=== START OF SMART DATA SECTION ===\n"
            "SMART overall-health self-assessment test result: PASSED\n"
            "Temperature:                        41 Celsius\n",
        )
    )
    monkeypatch.setattr(smart_storage, "run_privileged", nvme)
    info = smart_storage.get_storage_info(_dev("/dev/nvme0"))
    assert info == {
        "device": "nvme0",
        "device_type": "nvme",
        "smart_overall_health": "PASSED",
    }


def test_percentage_used_scsi_ssd_and_hdd():
    calc = smart_storage.calculate_percentage_used
    ssd = {"device_type": "scsi", "rotation_rate": "Solid State Device"}
    assert calc(ssd, endurance_used=3) == 3
    assert calc(ssd, endurance_used=255) == 255
    assert calc(ssd) is None
    hdd = {"device_type": "scsi", "rotation_rate": "10000 rpm"}
    assert calc(hdd, endurance_used=3) is None


def test_every_sas_fixture_names_its_source():
    """Each fixture is built, not captured: its README row says from which
    smartctl version, so a reader never mistakes one for a real drive."""
    outputs = sorted(n for n in os.listdir(SAS_FIXTURES) if n.endswith(".out"))
    readme = _sas_output("README.md")

    assert len(outputs) == 8
    assert "NOT captured from real drives" in readme
    for name in outputs:
        assert f"| `{name}` |" in readme


# --- disks behind a MegaRAID controller (#376) -----------------------------
#
# smartctl --scan lists each disk behind a MegaRAID controller (Dell PERC and
# others) on the controller's node, named only by its -d option:
# `/dev/bus/0 -d megaraid,8`. Before #376 the agent kept the first word: every
# such disk was read without its option (smartctl cannot find it alone) and
# named `0`, an entry with nothing in it. The files in
# fixtures/smartctl_megaraid/ are real captures (see its README).

MEGARAID_FIXTURES = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "tests/fixtures/smartctl_megaraid",
)

# What smartctl prints for /dev/bus/0 without -d (smartmontools os_linux.cpp
# autodetect_smart_device knows no "bus/" form) and for a PERC virtual disk
# (a real capture, smartctl 6.6, henrygd/beszel#1396).
NO_DEVICE_TYPE = (
    "smartctl 7.1 2020-04-05 r5049 [x86_64-linux-4.18.0-394.el8.x86_64] (local build)\n"
    "Copyright (C) 2002-19, Bruce Allen, Christian Franke, www.smartmontools.org\n"
    "\n"
    "/dev/bus/0: Unable to detect device type\n"
    "Please specify device type with the -d option.\n"
)
PERC_VIRTUAL_DISK = (
    "smartctl 6.6 2017-11-05 r4594 [x86_64-linux-4.19.0-16-amd64] (local build)\n"
    "Copyright (C) 2002-17, Bruce Allen, Christian Franke, www.smartmontools.org\n"
    "\n"
    "Smartctl open device: /dev/sda failed: DELL or MegaRaid controller, "
    "please try adding '-d megaraid,N'\n"
)


def _megaraid_output(name):
    with open(os.path.join(MEGARAID_FIXTURES, name)) as f:
        return f.read()


def _megaraid(bus, disk):
    return smart_storage.StorageDevice(
        f"/dev/bus/{bus}", f"bus{bus}-megaraid{disk}", f"megaraid,{disk}"
    )


def _scan(monkeypatch, output):
    run = mock.Mock(return_value=_proc(0, output.encode()))
    monkeypatch.setattr(smart_storage, "run_privileged", run)
    logged = []
    monkeypatch.setattr(
        smart_storage, "log", lambda msg, level="info": logged.append((level, msg))
    )
    return smart_storage.list_storage_devices(), logged


def test_scan_of_a_perc_keeps_each_megaraid_disk_with_its_option(monkeypatch):
    """The real scan of a PERC H730P: each disk behind it keeps its -d option
    and gets its own name; the virtual disk and the NVMe drives off the
    controller read as before (sda, nvme0, nvme1, no option)."""
    devices, logged = _scan(monkeypatch, _megaraid_output("scan_perc_h730p.out"))

    assert devices == [
        smart_storage.StorageDevice("/dev/sda", "sda", None),
        smart_storage.StorageDevice("/dev/bus/0", "bus0-megaraid0", "megaraid,0"),
        smart_storage.StorageDevice("/dev/bus/0", "bus0-megaraid1", "megaraid,1"),
        smart_storage.StorageDevice("/dev/nvme0", "nvme0", None),
        smart_storage.StorageDevice("/dev/nvme1", "nvme1", None),
    ]
    assert logged == []


def test_scan_of_one_controller_with_24_disks_names_each_once(monkeypatch):
    """A real scan with 24 disks on one controller (device ids 30 to 74, with
    gaps): 24 distinct names, each one the server keeps, none of them `0`."""
    devices, logged = _scan(monkeypatch, _megaraid_output("scan_megaraid_24_disks.out"))

    names = [device.name for device in devices]
    assert names[:2] == ["sda", "sdb"]
    controller = devices[2:]
    assert len(controller) == 24 == len({device.name for device in controller})
    assert controller[0] == _megaraid(0, 30)
    assert controller[-1] == _megaraid(0, 74)
    assert all(
        device.smartctl_target() == ["-d", device.smartctl_type, "/dev/bus/0"]
        for device in controller
    )
    # The server's IoDeviceFilter::NAME_FORMAT, written in Ruby's terms.
    assert all(re.fullmatch(r"[\w.:+-]{1,64}", name, re.ASCII) for name in names)
    assert "0" not in names
    assert logged == []


def test_the_same_disk_id_on_two_controllers_gets_two_names(monkeypatch):
    """A device id is unique per controller only: the bus keeps two
    controllers' disk 8 apart."""
    devices, _ = _scan(
        monkeypatch,
        "/dev/bus/0 -d megaraid,8 # /dev/bus/0 [megaraid_disk_08], SCSI device\n"
        "/dev/bus/1 -d megaraid,8 # /dev/bus/1 [megaraid_disk_08], SCSI device\n"
        "/dev/bus/12 -d megaraid,65535 # /dev/bus/12 [megaraid_disk_65535], SCSI device\n",
    )

    assert devices == [_megaraid(0, 8), _megaraid(1, 8), _megaraid(12, 65535)]


@pytest.mark.parametrize(
    "line",
    [
        "/dev/sda -d scsi # /dev/sda, SCSI device",
        "/dev/sdb -d sat # /dev/sdb [SAT], ATA device",
        "/dev/sdc -d sntjmicron # /dev/sdc [USB NVMe JMicron], NVMe device",
        "/dev/nvme0 -d nvme # /dev/nvme0, NVMe device",
        "/dev/sdd",
    ],
)
def test_a_disk_off_any_controller_is_read_by_its_path_alone(monkeypatch, line):
    """Plain --scan prints a type it has not checked: `-d scsi` for every
    SATA disk (its SAT layer is found only when smartctl opens it), and
    `smartctl -d scsi` would read a SATA disk as SCSI, without its attributes.
    Such a disk is read as before #376, by its path alone."""
    devices, _ = _scan(monkeypatch, line + "\n")

    path = line.split()[0]
    assert devices == [smart_storage.StorageDevice(path, path.split("/")[-1], None)]
    assert devices[0].smartctl_target() == [path]


def test_an_sssraid_disk_is_left_as_it_was(monkeypatch):
    """3SNIC sssraid disks (smartmontools 7.4+: `/dev/bsg/sssraidN -d
    sssraid,E,S`) are not read: no fixture, and no agreed name. They keep
    their pre-#376 entry, named after the controller's node."""
    devices, logged = _scan(
        monkeypatch,
        "/dev/bsg/sssraid0 -d sssraid,0,3 # /dev/bsg/sssraid0 [sssraid_disk_00_03], SCSI device\n",
    )

    assert devices == [
        smart_storage.StorageDevice("/dev/bsg/sssraid0", "sssraid0", None)
    ]
    assert logged == []


@pytest.mark.parametrize(
    "line",
    [
        # a controller node without its option, or with another one
        "/dev/bus/0",
        "/dev/bus/0 # /dev/bus/0, SCSI device",
        "/dev/bus/0 -d scsi # /dev/bus/0, SCSI device",
        "/dev/bus/0 -d",
        # a MegaRAID option in a shape smartctl does not print (%d)
        "/dev/bus/0 -d megaraid # /dev/bus/0, SCSI device",
        "/dev/bus/0 -d megaraid,08 # /dev/bus/0 [megaraid_disk_08], SCSI device",
        "/dev/bus/0 -d megaraid,8,1 # /dev/bus/0 [megaraid_disk_08], SCSI device",
        "/dev/bus/0 -d megaraid,-8 # /dev/bus/0 [megaraid_disk_08], SCSI device",
        "/dev/bus/0 -d megaraid,123456 # /dev/bus/0 [megaraid_disk_123456], SCSI device",
        "/dev/bus/00 -d megaraid,8 # /dev/bus/00 [megaraid_disk_08], SCSI device",
        "/dev/bus/0/1 -d megaraid,8 # /dev/bus/0/1 [megaraid_disk_08], SCSI device",
        "/dev/bus/x -d megaraid,8 # /dev/bus/x [megaraid_disk_08], SCSI device",
        # a MegaRAID option on a node that is not a controller's
        "/dev/sdb -d megaraid,8 # /dev/sdb [megaraid_disk_08], SCSI device",
        "/dev/sdb -d megaraid,08 # /dev/sdb [megaraid_disk_08], SCSI device",
        "/dev/sdb -d sat+megaraid,8 # /dev/sdb [megaraid_disk_08], SCSI device",
        "/dev/bus -d scsi # /dev/bus, SCSI device",
        # a first word that is not a device (smartctl's glob warning goes to
        # stdout), and names the server would not keep
        "glob(3) found 1100 > MAX=1024 devices matching pattern /dev/sd[a-z][a-z]: ignoring 76 paths",
        "Warning: /dev/sdz is not a device",
        "sda -d scsi # sda, SCSI device",
        "/dev/disk/by-id/" + "x" * 65 + " -d scsi # SCSI device",
        "/dev/sd\u00e9 -d scsi # SCSI device",
        "/dev/sd(a) -d scsi # SCSI device",
        "/dev/ -d scsi # SCSI device",
    ],
)
def test_an_unreadable_scan_line_is_skipped_with_an_error(monkeypatch, line):
    """Left out with an error logged, never an entry with nothing in it (what
    every MegaRAID disk was before #376: `0`). The lines around it still
    count."""
    devices, logged = _scan(
        monkeypatch,
        "/dev/sda -d scsi # /dev/sda, SCSI device\n"
        + line
        + "\n/dev/bus/0 -d megaraid,9 # /dev/bus/0 [megaraid_disk_09], SCSI device\n",
    )

    assert devices == [_dev("/dev/sda"), _megaraid(0, 9)]
    assert len(logged) == 1
    level, message = logged[0]
    assert level == "error"
    assert message.startswith("smartctl --scan: skipped")


def test_blank_and_comment_scan_lines_name_no_disk(monkeypatch):
    """Not a disk, and not an error. (Before #376 a blank line became an
    entry named ``.)"""
    devices, logged = _scan(
        monkeypatch,
        "\n   \n# /dev/sdb -d scsi # /dev/sdb, SCSI device open failed\n"
        "/dev/sda -d scsi # /dev/sda, SCSI device\n",
    )

    assert devices == [_dev("/dev/sda")]
    assert logged == []


@pytest.mark.parametrize(
    "fixture, disk, expected",
    [
        (
            "sas_hdd_megaraid.out",
            45,
            {"smart_overall_health": "PASSED", "temperature_celsius": 29},
        ),
        (
            "sas_ssd_megaraid.out",
            5,
            {
                "smart_overall_health": "PASSED",
                "temperature_celsius": 33,
                "percentage_used": 0,
            },
        ),
    ],
)
def test_a_sas_disk_behind_a_megaraid_ships_its_verdict(
    monkeypatch, fixture, disk, expected
):
    """The whole entry, exactly, under the disk's own name: smartctl reads a
    SAS disk behind the controller in its SCSI words (#380's rules)."""
    run = mock.Mock(return_value=_proc(0, _megaraid_output(fixture)))
    monkeypatch.setattr(smart_storage, "run_privileged", run)

    info = smart_storage.get_storage_info(_megaraid(0, disk))

    assert run.call_args.args[0] == [
        "sudo",
        "-n",
        "smartctl",
        "-i",
        "-A",
        "-H",
        "-l",
        "ssd",
        "-d",
        f"megaraid,{disk}",
        "/dev/bus/0",
    ]
    assert info == {"device": f"bus0-megaraid{disk}", "device_type": "scsi", **expected}


def test_a_sata_ssd_behind_a_perc_ships_its_verdict(monkeypatch):
    """A SATA SSD behind a PERC H730P is read through its SAT layer. The PERC
    answers no SMART RETURN STATUS, so smartctl decides the verdict from the
    attribute thresholds and says so on two lines that are not the verdict."""
    run = mock.Mock(return_value=_proc(0, _megaraid_output("sata_ssd_perc_h730p.out")))
    monkeypatch.setattr(smart_storage, "run_privileged", run)

    info = smart_storage.get_storage_info(_megaraid(0, 0))

    assert run.call_args.args[0][-3:] == ["-d", "megaraid,0", "/dev/bus/0"]
    assert info["device"] == "bus0-megaraid0"
    assert info["device_type"] == "ata"
    assert info["smart_overall_health"] == "PASSED"
    assert info["temperature_celsius"] == 27
    # The Device Statistics endurance indicator (0), not attribute 233 or 202.
    assert info["percentage_used"] == 0
    assert info["reallocated_sector_ct"] == 0


@pytest.mark.parametrize(
    "status, verdict",
    [
        ("Failure prediction threshold exceeded [asc=5d, ascq=0]", "FAILED"),
        ("Warning - background self-test failed [asc=b, ascq=3]", "WARNING"),
    ],
)
def test_a_failing_sas_disk_behind_a_megaraid_raises_its_verdict(
    monkeypatch, status, verdict
):
    """#380's SAS rule applies behind the controller: only a failure the
    drive predicts (asc 0x5D) is FAILED."""
    output = _megaraid_output("sas_hdd_megaraid.out").replace(
        "SMART Health Status: OK", f"SMART Health Status: {status}"
    )
    run = mock.Mock(return_value=_proc(8, output))
    monkeypatch.setattr(smart_storage, "run_privileged", run)

    info = smart_storage.get_storage_info(_megaraid(0, 45))

    assert info["device"] == "bus0-megaraid45"
    assert info["smart_overall_health"] == verdict
    assert info["temperature_celsius"] == 29


def test_a_failing_sata_disk_behind_a_perc_ships_failed(monkeypatch):
    """smartctl's attribute-check failure (ataprint.cpp, with -A: no Failed
    Attributes table) ships as SATA's -H verdict always has, `FAILED!`, which
    the server reads as FAILED."""
    output = (
        _megaraid_output("sata_ssd_perc_h730p.out")
        .replace(
            "SMART overall-health self-assessment test result: PASSED\n",
            "SMART overall-health self-assessment test result: FAILED!\n"
            "Drive failure expected in less than 24 hours. SAVE ALL DATA.\n",
        )
        .replace(
            "Warning: This result is based on an Attribute check.\n",
            "Warning: This result is based on an Attribute check.\n"
            "See vendor-specific Attribute list for failed Attributes.\n",
        )
    )
    run = mock.Mock(return_value=_proc(24, output))
    monkeypatch.setattr(smart_storage, "run_privileged", run)

    info = smart_storage.get_storage_info(_megaraid(0, 1))

    assert info["device"] == "bus0-megaraid1"
    assert info["smart_overall_health"] == "FAILED!"


def test_a_megaraid_disk_is_identified_with_its_option(monkeypatch):
    run = mock.Mock(return_value=_proc(0, _megaraid_output("sata_ssd_perc_h730p.out")))
    monkeypatch.setattr(smart_storage, "run_privileged", run)

    info = smart_storage.get_storage_identification(_megaraid(0, 1))

    assert run.call_args.args[0] == [
        "sudo",
        "-n",
        "smartctl",
        "-i",
        "-d",
        "megaraid,1",
        "/dev/bus/0",
    ]
    assert info["device"] == "bus0-megaraid1"
    assert info["device_model"] == "MTFDDAK480TDS"
    assert info["serial_number"] == "TESTSERIAL000001"


def test_a_megaraid_disk_never_reaches_nvme_cli(monkeypatch):
    """An NVMe drive behind a PERC 12 is read through the controller: nvme-cli
    cannot reach it, and the sudoers rule names only /dev/nvmeN."""
    run = mock.Mock(return_value=_nvme_smartctl_proc())
    monkeypatch.setattr(smart_storage, "run_privileged", run)
    nvme_available = mock.Mock(return_value=True)

    info = smart_storage.get_storage_info(_megaraid(0, 0), nvme_available)

    assert info["device"] == "bus0-megaraid0"
    nvme_available.assert_not_called()
    run.assert_called_once()


def _perc_answer(cmd):
    if cmd[-1] == "--scan":
        return _proc(0, _megaraid_output("scan_perc_h730p.out").encode())
    if cmd[-1] == "/dev/bus/0":
        if cmd[-3] == "-d" and cmd[-2] in ("megaraid,0", "megaraid,1"):
            return _proc(0, _megaraid_output("sata_ssd_perc_h730p.out"))
        return _proc(1, NO_DEVICE_TYPE)
    if cmd[-1] == "/dev/sda":
        return _proc(2, PERC_VIRTUAL_DISK)
    return _nvme_smartctl_proc()


def _perc_host(cmd, check=False, **_kwargs):
    """A PERC H730P host as smartctl answers it: the real scan, the real SATA
    SSD read for a disk named with its -d option, and what smartctl prints
    for the controller's node without one. A non-zero exit raises under
    check=True, as subprocess.run does."""
    result = _perc_answer(cmd)
    if check and result.returncode:
        raise subprocess.CalledProcessError(result.returncode, cmd, result.stdout)
    return result


def test_a_perc_host_reports_each_disk_behind_it(monkeypatch):
    """End to end: each disk behind the PERC ships its own entry with its
    verdict; the virtual disk and the NVMe drives keep their names. Before
    #376 the two disks were two entries named `0`, with nothing in them."""
    monkeypatch.setattr(smart_storage, "run_privileged", _perc_host)
    monkeypatch.setattr(smart_storage, "nvme_cli_available", lambda *_: False)

    health = smart_storage.smart_storage_health()

    assert [entry["device"] for entry in health] == [
        "sda",
        "bus0-megaraid0",
        "bus0-megaraid1",
        "nvme0",
        "nvme1",
    ]
    assert health[0] == {"device": "sda"}
    for entry in health[1:3]:
        assert entry["smart_overall_health"] == "PASSED"
        assert entry["temperature_celsius"] == 27
        assert entry["percentage_used"] == 0

    monkeypatch.setattr(
        smart_storage, "get_smartctl_version", lambda *_: "smartctl 7.1"
    )
    monkeypatch.setattr(smart_storage, "get_nvme_cli_version", lambda *_: None)
    identification = smart_storage.smart_storage_identification()
    # smartctl exits 2 for the virtual disk, which the identification read
    # (check=True) fails: listed with nothing but its name.
    assert [entry["device"] for entry in identification] == [
        "sda",
        "bus0-megaraid0",
        "bus0-megaraid1",
        "nvme0",
        "nvme1",
    ]
    assert identification[0] == {
        "device": "sda",
        "smartctl_version": "smartctl 7.1",
        "nvme_cli_version": None,
    }
    assert identification[1]["device_model"] == "MTFDDAK480TDS"


def _read_target(cmd):
    """The disk a smartctl read names: its path, after its -d option if any."""
    if cmd[-3] == "-d":
        return f"{cmd[-2]} {cmd[-1]}"
    return cmd[-1]


def _host(monkeypatch, scan, answer):
    """A host whose smartctl --scan prints scan and whose read of each disk
    is answer(target): a CompletedProcess-like mock, or an exception to raise.
    Returns the list of the targets read, in order, and the lines logged."""
    reads = []

    def run(cmd, **_kwargs):
        if cmd[-1] == "--scan":
            return _proc(0, scan.encode())
        reads.append(_read_target(cmd))
        result = answer(_read_target(cmd))
        if isinstance(result, Exception):
            raise result
        return result

    logged = []
    monkeypatch.setattr(smart_storage, "run_privileged", run)
    monkeypatch.setattr(
        smart_storage, "log", lambda msg, level="info": logged.append((level, msg))
    )
    monkeypatch.setattr(
        smart_storage, "get_smartctl_version", lambda *_: "smartctl 7.1"
    )
    return reads, logged


FAILED_SATA_SSD = _megaraid_output("sata_ssd_perc_h730p.out").replace(
    "test result: PASSED", "test result: FAILED!"
)


def test_a_disk_passed_through_is_reported_under_both_names(monkeypatch):
    """Value: protects=a disk the controller passes through (JBOD), listed by
    --scan as /dev/sdb and behind the controller, ships one entry under each
    name, each with the verdict its own read found, so a FAILED either read
    finds reaches the server; fails_when=one of the two entries is dropped,
    or one read's verdict is copied over the other's; why_new=round 4 moved
    the JBOD dedup to its own issue; seam=run_privileged; no_claim=a disk
    counted once (the dedup issue)."""
    scan = (
        "/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
        "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    )
    _host(
        monkeypatch,
        scan,
        lambda t: _proc(
            0,
            (
                FAILED_SATA_SSD
                if t == "megaraid,0 /dev/bus/0"
                else _megaraid_output("sata_ssd_perc_h730p.out")
            ),
        ),
    )

    health = smart_storage._compute_storage_health()

    assert [(e["device"], e["smart_overall_health"]) for e in health] == [
        ("sdb", "PASSED"),
        ("bus0-megaraid0", "FAILED!"),
    ]


def test_a_disk_listed_twice_by_the_scan_is_read_once(monkeypatch):
    """Value: protects=two scan lines naming one disk (two 3SNIC sssraid disks
    on one /dev/bsg node, read without their option) give one entry, read
    once; fails_when=the name is listed and read twice, and the rotation
    counts one disk as two; why_new=round-3 codex blocker 3; seam=run_privileged;
    no_claim=sssraid disks read with their option (still not, as before #376)."""
    scan = (
        "/dev/bsg/sssraid0 -d sssraid,0,1 # /dev/bsg/sssraid0 [sssraid_disk_00_01], SCSI device\n"
        "/dev/bsg/sssraid0 -d sssraid,0,2 # /dev/bsg/sssraid0 [sssraid_disk_00_02], SCSI device\n"
        "/dev/sda -d scsi # /dev/sda, SCSI device\n"
    )
    reads, _logged = _host(
        monkeypatch, scan, lambda t: _proc(0, _megaraid_output("sas_hdd_megaraid.out"))
    )

    health = smart_storage._compute_storage_health()

    assert [entry["device"] for entry in health] == ["sssraid0", "sda"]
    assert reads == ["/dev/sda", "/dev/bsg/sssraid0"]


def test_every_megaraid_fixture_names_its_source():
    """Each fixture is a real capture: its README row names where it was
    published, and the README says what was cut."""
    outputs = sorted(n for n in os.listdir(MEGARAID_FIXTURES) if n.endswith(".out"))
    readme = _megaraid_output("README.md")

    assert len(outputs) == 5
    for name in outputs:
        assert f"| `{name}` |" in readme


def _timed_host(monkeypatch, clock, scan, answer, scan_seconds=0.1):
    """A host on clock where each call takes time: answer(target) is (seconds,
    output) for a disk read, and the scan takes scan_seconds. A call slower
    than its timeout raises TimeoutExpired at its timeout + 2s, as
    run_privileged does. The sudo probes answer at once (they run before the
    read deadline, see TODOS.md). Returns the calls, as (target, start,
    timeout)."""
    monkeypatch.setattr(smart_storage, "time", clock)
    monkeypatch.setattr(cache_mod, "time", clock)
    monkeypatch.setattr(smart_storage, "_sudo_probe", lambda args: "smartctl 7.1")
    calls = []

    def run(cmd, timeout, text=False, **_kwargs):
        target = "--scan" if cmd[-1] == "--scan" else _read_target(cmd)
        calls.append((target, clock.t, timeout))
        if target == "--scan":
            seconds, output = scan_seconds, scan
        else:
            seconds, output = answer(target)
        if seconds > timeout:
            clock.t += timeout + 2
            raise subprocess.TimeoutExpired(cmd, timeout)
        clock.t += seconds
        # A read asks for text (text=True), the scan for bytes, as each does.
        return _proc(0, output if text else output.encode())

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    return calls


TWO_CONTROLLERS = (
    "/dev/sdz -d scsi # /dev/sdz, SCSI device\n"
    "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    "/dev/bus/0 -d megaraid,1 # /dev/bus/0 [megaraid_disk_01], SCSI device\n"
    "/dev/bus/0 -d megaraid,2 # /dev/bus/0 [megaraid_disk_02], SCSI device\n"
    "/dev/bus/1 -d megaraid,0 # /dev/bus/1 [megaraid_disk_00], SCSI device\n"
)
TWO_CONTROLLERS_NAMES = [
    "sdz",
    "bus0-megaraid0",
    "bus0-megaraid1",
    "bus0-megaraid2",
    "bus1-megaraid0",
]
# The order the passes read them in: by name.
TWO_CONTROLLERS_ORDER = sorted(TWO_CONTROLLERS_NAMES)
PASSED_SSD = _megaraid_output("sata_ssd_perc_h730p.out")


@pytest.mark.parametrize("scan_seconds", [29, 60], ids=["slow scan", "scan times out"])
def test_when_every_read_times_out_a_pass_ends_within_64s(
    monkeypatch, clock, scan_seconds
):
    """Value: protects=with every disk read timing out (four disks behind two
    MegaRAID controllers and a /dev/sdX), and the scan slow or timing out,
    each identification and health pass ends within its scan's 32s plus
    READ_DEADLINE + 2s (64s, under WatchdogSec=90), every read started with a
    timeout that ends by then, and every disk the scan saw is listed;
    fails_when=a read keeps its own 30s timeout (five disks: 160s), or a
    pass reads past the deadline; why_new=the lead's round-4 bound;
    seam=run_privileged; no_claim=the sudo probes, which run before the
    deadline as on main (TODOS.md)."""
    calls = _timed_host(
        monkeypatch, clock, TWO_CONTROLLERS, lambda t: (60, ""), scan_seconds
    )
    bound = 32 + smart_storage.READ_DEADLINE + 2

    # Each tick runs identification then health, as collectors.py does: the
    # first tick's identification pass reads (health sends []), the next
    # ticks' health passes read (identification comes from its cache).
    for tick in range(3):
        start = clock.t
        calls.clear()
        smart_storage.smart_storage_identification()
        health = smart_storage.smart_storage_health()

        assert calls
        assert clock.t - start <= bound
        for _target, started, timeout in calls:
            assert started + timeout + 2 <= start + bound
        if tick and scan_seconds < 30:
            assert [entry["device"] for entry in health] == TWO_CONTROLLERS_NAMES
            # The disk read first had its full 30s: a failed read (#252);
            # the deadline left the others unread, listed by name alone.
            assert [entry for entry in health if len(entry) > 1] == [
                {"device": TWO_CONTROLLERS_ORDER[tick - 1], "read_error": "timeout"}
            ]
        clock.t = start + 60


def test_a_disk_not_read_before_the_deadline_is_listed_without_a_verdict(
    monkeypatch, clock
):
    """Value: protects=a disk the deadline leaves unread is listed with its
    name alone (the server keeps its last verdict), and the others keep their
    verdicts; fails_when=an unread disk is left out of the list, which the
    server reads as the whole set and drops its stored FAILED; why_new=the
    lead's round-4 rule; seam=run_privileged; no_claim=none beyond protects."""
    calls = _timed_host(monkeypatch, clock, TWO_CONTROLLERS, lambda t: (14, PASSED_SSD))
    logged = []
    monkeypatch.setattr(
        smart_storage, "log", lambda msg, level="info": logged.append((level, msg))
    )

    health = smart_storage.smart_storage_health()

    # Read in name order from the first: two 14s reads fit in 30s, a third
    # gets the 1.9s left and times out, the last two are not started.
    assert [(e["device"], e.get("smart_overall_health")) for e in health] == [
        ("sdz", None),
        ("bus0-megaraid0", "PASSED"),
        ("bus0-megaraid1", "PASSED"),
        ("bus0-megaraid2", None),
        ("bus1-megaraid0", None),
    ]
    # The two disks past the deadline are not started, and the log says so.
    assert len(calls) == 1 + 3
    assert (
        "error",
        "smartctl: the 30s to read the disks are spent:"
        " 2 disk(s) not read this time, from bus1-megaraid0",
    ) in logged


def test_each_pass_starts_one_disk_further_in_name_order(monkeypatch, clock):
    """Value: protects=pass k starts at the disk at k mod N of the disks
    sorted by name, whatever the scan's order, and each disk then gets the
    full 30s; fails_when=passes start at the scan's first disk, follow the
    scan's order, or move by what the last pass read; why_new=the lead's
    round-4 fairness rule; seam=run_privileged; no_claim=none beyond
    protects."""
    calls = _timed_host(monkeypatch, clock, TWO_CONTROLLERS, lambda t: (60, ""))
    firsts = []
    for _tick in range(2 * len(TWO_CONTROLLERS_NAMES)):
        calls.clear()
        smart_storage.smart_storage_health()
        target, _started, timeout = calls[1]
        firsts.append(target)
        assert timeout == pytest.approx(30)
        clock.t += 60

    targets = {
        "sdz": "/dev/sdz",
        "bus0-megaraid0": "megaraid,0 /dev/bus/0",
        "bus0-megaraid1": "megaraid,1 /dev/bus/0",
        "bus0-megaraid2": "megaraid,2 /dev/bus/0",
        "bus1-megaraid0": "megaraid,0 /dev/bus/1",
    }
    assert firsts == [targets[name] for name in TWO_CONTROLLERS_ORDER] * 2


@pytest.mark.parametrize(
    "others, shuffle",
    [
        (lambda t: (60, ""), False),
        (lambda t: (60, ""), True),
        (lambda t: (29, PASSED_SSD), False),
    ],
    ids=["others time out", "others time out, scan order changes", "others slow"],
)
def test_a_failing_disk_is_read_within_as_many_passes_as_there_are_disks(
    monkeypatch, clock, others, shuffle
):
    """Value: protects=the FAILED disk behind the second controller, which
    needs 5s, is read within 5 passes (5 disks) whatever the four others do,
    even when the scan lists them in another order every pass; fails_when=
    the start follows what the last pass reached, the scan's order, or a read
    clipped by the deadline counts as read, so the FAILED disk is never
    first (round-3 blockers 1 and 4); why_new=the lead's round-4 fairness
    rule; seam=run_privileged; no_claim=none beyond protects."""
    lines = TWO_CONTROLLERS.splitlines(keepends=True)

    def answer(target):
        if target == "megaraid,0 /dev/bus/1":
            return 5, FAILED_SATA_SSD
        return others(target)

    _timed_host(monkeypatch, clock, "", answer)
    verdicts = []
    for tick in range(len(lines)):
        scan = "".join(lines[tick:] + lines[:tick]) if shuffle else "".join(lines)
        monkeypatch.setattr(
            smart_storage, "list_storage_devices", lambda s=scan: _parse_scan(s)
        )
        health = smart_storage.smart_storage_health()
        assert sorted(e["device"] for e in health) == TWO_CONTROLLERS_ORDER
        verdicts += [
            e.get("smart_overall_health")
            for e in health
            if e["device"] == "bus1-megaraid0"
        ]
        clock.t += 60

    assert "FAILED!" in verdicts
    # Slow reads that answer give their verdicts (text, as smartctl prints).
    others_read = {
        e.get("smart_overall_health") for e in health if e["device"] != "bus1-megaraid0"
    }
    assert ("PASSED" in others_read) == (others("x")[0] < 30)


def _parse_scan(scan):
    return [d for d in map(smart_storage.parse_scan_line, scan.splitlines()) if d]


def test_a_disk_after_a_slow_one_is_read_with_its_full_timeout(monkeypatch, clock):
    """Value: protects=a FAILED disk needing 15s, read after a 20s disk on
    most passes (so with 10s left, a timeout), is first once every 3 passes
    and then read; fails_when=the start skips a disk whose read the deadline
    clipped (round-3 Claude reviewer blocker); why_new=the lead's round-4
    fairness rule; seam=run_privileged; no_claim=none beyond protects."""
    scan = "".join(
        f"/dev/{n} -d scsi # /dev/{n}, SCSI device\n" for n in ("sda", "sdb", "sdc")
    )
    seconds = {"/dev/sda": 20, "/dev/sdb": 15, "/dev/sdc": 1}

    def answer(target):
        return seconds[target], FAILED_SATA_SSD if target == "/dev/sdb" else PASSED_SSD

    _timed_host(monkeypatch, clock, scan, answer)
    verdicts = []
    for _tick in range(3):
        health = smart_storage.smart_storage_health()
        verdicts.append(health[1].get("smart_overall_health"))
        clock.t += 60

    assert verdicts.count("FAILED!") >= 1


def test_the_health_pass_does_not_read_in_a_tick_identification_read(
    monkeypatch, clock
):
    """Value: protects=in a tick whose identification pass read the disks
    (its 600s cache expired), the health pass sends [] without a scan or a
    read, so the tick stays within one pass's 64s; the next tick reads, and
    so does every tick where identification came from its cache;
    fails_when=identification and health both read in one tick (128s with
    every read timing out); why_new=the lead's round-4 bound; seam=
    run_privileged; no_claim=none beyond protects."""
    calls = _timed_host(monkeypatch, clock, TWO_CONTROLLERS, lambda t: (1, PASSED_SSD))

    smart_storage.smart_storage_identification()
    calls.clear()
    assert smart_storage.smart_storage_health() == []
    assert calls == []

    clock.t += 60
    smart_storage.smart_storage_identification()  # from its cache
    health = smart_storage.smart_storage_health()
    assert {e["smart_overall_health"] for e in health} == {"PASSED"}


def test_the_health_pass_is_paced_from_its_start(monkeypatch, clock):
    """Value: protects=the health pass reads at most once in 45s, measured
    from one pass's START, and sends [] in between; a pass that took its
    whole 64s is read again on the next 60s tick; fails_when=the pace counts
    from the end of the pass, so a slow pass skips every other tick, or the
    pass reads on every 5s tick; why_new=the lead's round-4 rules;
    seam=run_privileged; no_claim=none beyond protects."""
    calls = _timed_host(monkeypatch, clock, TWO_CONTROLLERS, lambda t: (60, ""), 29)

    smart_storage.smart_storage_health()
    clock.t = 1000.0 + 44
    calls.clear()
    assert smart_storage.smart_storage_health() == []
    assert calls == []

    clock.t = 1000.0 + 60
    smart_storage.smart_storage_health()
    assert calls[0][0] == "--scan"


def test_the_nvme_probe_runs_before_the_read_deadline(monkeypatch, clock):
    """Value: protects=on a host whose scan lists an NVMe controller, the
    `nvme version` probe runs before the read deadline opens, so the time it
    takes is not taken from the reads; a host without one never probes;
    fails_when=the probe runs inside the reads (its sudo questions are not
    bounded by the deadline); why_new=the lead's round-4 rule on the sudo
    probes; seam=nvme_cli_available; no_claim=the probe's own time (TODOS.md)."""
    _timed_host(
        monkeypatch,
        clock,
        "/dev/nvme0 -d nvme # /dev/nvme0, NVMe device\n",
        lambda t: (1, _nvme_smartctl_proc().stdout),
    )
    opened = []
    real_read_pass = smart_storage._read_pass
    monkeypatch.setattr(
        smart_storage,
        "_read_pass",
        lambda *a: opened.append(clock.t) or real_read_pass(*a),
    )

    def probe():
        clock.t += 20
        return False

    monkeypatch.setattr(smart_storage, "nvme_cli_available", probe)
    start = clock.t
    smart_storage.smart_storage_health()
    assert opened == [start + 0.1 + 20]

    probe_calls = []
    monkeypatch.setattr(
        smart_storage, "nvme_cli_available", lambda: probe_calls.append(1)
    )
    _timed_host(
        monkeypatch,
        clock,
        "/dev/sda -d scsi # /dev/sda, SCSI device\n",
        lambda t: (1, PASSED_SSD),
    )
    smart_storage._compute_storage_health()
    assert probe_calls == []


@pytest.mark.parametrize(
    "left, expected", [(None, 30), (45, 30), (12, 12), (1, 1), (0.9, None)]
)
def test_a_call_gets_what_is_left_before_the_deadline(
    monkeypatch, clock, left, expected
):
    """Value: protects=a call gets min(30s, what is left) and none starts with
    under a second left; fails_when=a call keeps its 30s past the deadline, or
    starts with a sliver of time and times out for nothing; why_new=the lead's
    round-4 bound; seam=time.monotonic; no_claim=none beyond protects."""
    deadline = None if left is None else [clock.t + left]

    assert smart_storage._timeout(deadline) == expected


def test_the_first_call_opens_the_deadline_with_its_full_30s(monkeypatch, clock):
    """Value: protects=the deadline opens at a pass's first call, which gets
    exactly 30s however long the pass took to reach it, and the calls after it
    get what is left of those 30s; fails_when=the deadline opens before the
    first call and the disk read first, the one each pass gives its full
    time, gets a little less (a disk needing 29.99s then never answers);
    why_new=round-4 codex finding 4; seam=time.monotonic; no_claim=none
    beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    timeouts = []

    def read(device, deadline):
        clock.t += 1
        timeouts.append(smart_storage._timeout(deadline))
        return {"device": device.name}

    smart_storage._read_pass("health", [_dev("/dev/sda"), _dev("/dev/sdb")], read)

    assert timeouts == [30, 29]


def test_no_read_starts_past_the_deadline(monkeypatch, clock):
    """Value: protects=the smartctl reads and nvme smart-log are not run with
    under a second left before the deadline; fails_when=they run with their
    own 30s; why_new=the lead's round-4 bound; seam=run_privileged;
    no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    monkeypatch.setattr(
        smart_storage, "run_privileged", mock.Mock(side_effect=AssertionError)
    )
    spent = [clock.t + 0.5]

    assert smart_storage.get_storage_info(_dev("/dev/sda"), deadline=spent) is None
    assert smart_storage.get_storage_identification(_dev("/dev/sda"), spent) is None

    enhanced = mock.Mock(return_value={})
    monkeypatch.setattr(smart_storage, "get_nvme_enhanced_info", enhanced)

    def run(cmd, timeout, **_kwargs):
        clock.t += 25
        return _nvme_smartctl_proc()

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    smart_storage.get_storage_info(_dev("/dev/nvme0"), lambda: True, [clock.t + 30])
    smart_storage.get_storage_info(_dev("/dev/nvme0"), lambda: True, [clock.t + 25.5])

    enhanced.assert_called_once_with("/dev/nvme0", 5)


def test_a_tick_whose_identification_scan_failed_reads_no_health(monkeypatch, clock):
    """Value: protects=a tick whose identification pass refreshed (its scan
    timed out) sends [] from health, so the tick runs one scan, not a second
    scan and a full read window; fails_when=only an identification pass that
    reached the reads keeps health from reading: a 32s scan timeout, a 29s
    health scan and 32s of reads make 93s, past WatchdogSec=90;
    why_new=round-4 review blocker (Claude and codex); seam=run_privileged;
    no_claim=none beyond protects."""
    scans = iter([60, 29])
    calls = _timed_host(monkeypatch, clock, TWO_CONTROLLERS, lambda t: (60, ""))
    real_run = smart_storage.run_privileged

    def run(cmd, timeout, **kwargs):
        if cmd[-1] == "--scan":
            seconds = next(scans)
            if seconds > timeout:
                clock.t += timeout + 2
                raise subprocess.TimeoutExpired(cmd, timeout)
        return real_run(cmd, timeout, **kwargs)

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    start = clock.t

    assert smart_storage.smart_storage_identification() == []
    assert smart_storage.smart_storage_health() == []
    assert clock.t - start <= 32 + smart_storage.READ_DEADLINE + 2
    assert calls == []


def test_health_reads_every_other_tick_under_a_long_interval(monkeypatch, clock):
    """Value: protects=under a 900s interval, where the identification cache
    (600s) expires every tick, identification refreshes only once a health
    pass has read since its last refresh, sending its last entries meanwhile,
    so health reads every other tick; fails_when=identification refreshes
    every tick and health never reads (round-4 codex finding 5);
    why_new=round-4 review blocker; seam=run_privileged; no_claim=none beyond
    protects."""
    calls = _timed_host(monkeypatch, clock, TWO_CONTROLLERS, lambda t: (1, PASSED_SSD))
    read = []
    for _tick in range(4):
        calls.clear()
        identification = smart_storage.smart_storage_identification()
        health = smart_storage.smart_storage_health()
        read.append((bool(calls) and health == [], bool(health)))
        assert [e["device"] for e in identification] == TWO_CONTROLLERS_NAMES
        clock.t += 900

    # (identification refreshed, health read), tick after tick.
    assert read == [(True, False), (False, True), (True, False), (False, True)]


def test_health_reads_under_a_long_interval_when_every_other_scan_times_out(
    monkeypatch, clock
):
    """Value: protects=under a 900s interval with scans that answer and time
    out in turn, a health pass whose scan timed out does not count as a read,
    so identification waits and the next health scan, which answers, reads
    the disks, and in turn an identification refresh whose scan timed out
    keeps its turn until its scan answers; fails_when=the health pass counts
    as read before its scan answered, identification takes every scan that
    answers and health never reads a disk (round-4 targeted codex finding 1);
    why_new=the epic owner's round-4 decision, then #385's identification
    starvation fix (each pass keeps its turn until its scan lists disks);
    seam=run_privileged; no_claim=none beyond protects."""
    scans = iter([1, 60] * 5)
    _timed_host(monkeypatch, clock, TWO_CONTROLLERS, lambda t: (1, PASSED_SSD))
    real_run = smart_storage.run_privileged

    def run(cmd, timeout, **kwargs):
        if cmd[-1] == "--scan" and next(scans) > timeout:
            clock.t += timeout + 2
            raise subprocess.TimeoutExpired(cmd, timeout)
        return real_run(cmd, timeout, **kwargs)

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    verdicts = []
    for _tick in range(8):
        smart_storage.smart_storage_identification()
        health = smart_storage.smart_storage_health()
        verdicts.append({e.get("smart_overall_health") for e in health})
        clock.t += 900

    # Tick 1 identification scans; tick 2 health's scan times out; tick 3
    # health reads; tick 4 identification's refresh times out, tick 5 it
    # reads; tick 6 health's scan times out; tick 7 health reads.
    assert verdicts == [
        set(),
        set(),
        {"PASSED"},
        set(),
        set(),
        set(),
        {"PASSED"},
        set(),
    ]


def test_identification_is_not_starved_by_scans_that_time_out_two_in_three(
    monkeypatch, clock
):
    """Value: protects=under a 900s interval, where the identification cache
    expires every tick, with scans that answer, time out, time out, in turn,
    both passes keep reading: identification on ticks 1, 7 and 13, health on
    4 and 10, never both in one tick; fails_when=identification hands the
    turn to health before its own scan answered, so every refresh after the
    first meets a timed-out scan and identification reads on tick 1 only
    (the #383 follow-up, reproduced by codex on d2c423c); why_new=#385 brief,
    identification starvation; seam=run_privileged; no_claim=the rate of
    either pass under other patterns."""
    scans = iter([1, 60, 60] * 5)
    _timed_host(monkeypatch, clock, TWO_CONTROLLERS, lambda t: (1, PASSED_SSD))
    real_run = smart_storage.run_privileged
    identified = []

    def run(cmd, timeout, **kwargs):
        if cmd[-1] == "--scan" and next(scans) > timeout:
            clock.t += timeout + 2
            raise subprocess.TimeoutExpired(cmd, timeout)
        if cmd[3] == "-i" and cmd[4] != "-A":
            identified.append(tick)
        return real_run(cmd, timeout, **kwargs)

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    health_read = []
    for tick in range(1, 14):
        smart_storage.smart_storage_identification()
        if any(
            e.get("smart_overall_health") for e in smart_storage.smart_storage_health()
        ):
            health_read.append(tick)
        clock.t += 900

    assert sorted(set(identified)) == [1, 7, 13]
    assert health_read == [4, 10]


def test_health_reads_while_identification_cannot_probe_smartctl(monkeypatch, clock):
    """Value: protects=under a 900s interval, an identification pass whose
    smartctl version probe fails hands the turn to the health pass, which
    reads on the next tick (every other tick: the refresh still takes its
    tick); fails_when=identification keeps the turn without reading and the
    health pass never reads a disk; why_new=#385 identification starvation
    fix (ship Codex review, finding 11); seam=get_smartctl_version;
    no_claim=none beyond protects."""
    _timed_host(monkeypatch, clock, TWO_CONTROLLERS, lambda t: (1, PASSED_SSD))
    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda: None)
    read = []
    for _tick in range(4):
        assert smart_storage.smart_storage_identification() == []
        health = smart_storage.smart_storage_health()
        read.append(any(e.get("smart_overall_health") for e in health))
        clock.t += 900

    assert read == [False, True, False, True]


# --- One disk, two names: the JBOD dedup (#385) ----------------------------

JBOD_FIXTURES = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "tests/fixtures/smartctl_jbod",
)


def _jbod_output(name):
    with open(os.path.join(JBOD_FIXTURES, name)) as f:
        return f.read()


JBOD_SCAN = _jbod_output("scan_perc_jbod.out")
SATA_TWIN = _megaraid_output("sata_ssd_perc_h730p.out")
SAS_TWIN = _megaraid_output("sas_hdd_megaraid.out")
RAID_MEMBER = _jbod_output("sata_ssd_second_disk.out")
READ_FAILED = _jbod_output("megaraid_inquiry_failed.out")
FAILED_SAS = SAS_TWIN.replace(
    "SMART Health Status: OK",
    "SMART Health Status: FAILURE PREDICTION THRESHOLD EXCEEDED [asc=5d, ascq=10]",
)
WARNING_SAS = SAS_TWIN.replace(
    "SMART Health Status: OK",
    "SMART Health Status: Warning - specified temperature exceeded [asc=b, ascq=1]",
)
# The SATA twin's read through the controller with no verdict line (a read
# that printed its identity but no verdict).
NO_VERDICT_SATA = "\n".join(
    line
    for line in SATA_TWIN.splitlines()
    if not line.startswith("SMART overall-health")
)
JBOD_NAMES = ["sda", "sdb", "sdc", "bus0-megaraid2", "nvme0"]
UNMERGED_NAMES = [
    "sda",
    "sdb",
    "sdc",
    "bus0-megaraid0",
    "bus0-megaraid1",
    "bus0-megaraid2",
    "nvme0",
]


def _jbod_reads(**changed):
    """What each read of the JBOD PERC prints (target -> output, or an
    exception to raise): the virtual disk /dev/sda refused, /dev/sdb the
    SATA SSD passed through as megaraid,0, /dev/sdc the SAS HDD passed
    through as megaraid,1, megaraid,2 a RAID member, nvme0 off the
    controller. changed overrides one, keyed sdb, sdc, m0, m1, m2."""
    reads = {
        "sda": PERC_VIRTUAL_DISK,
        "sdb": SATA_TWIN,
        "sdc": SAS_TWIN,
        "m0": SATA_TWIN,
        "m1": SAS_TWIN,
        "m2": RAID_MEMBER,
    }
    reads.update(changed)
    return {
        "/dev/sda": reads["sda"],
        "/dev/sdb": reads["sdb"],
        "/dev/sdc": reads["sdc"],
        "megaraid,0 /dev/bus/0": reads["m0"],
        "megaraid,1 /dev/bus/0": reads["m1"],
        "megaraid,2 /dev/bus/0": reads["m2"],
    }


def _jbod_host(monkeypatch, scan=JBOD_SCAN, hosts=None):
    """A PERC host whose reads a test changes pass by pass: returns run(reads)
    running one health pass (reads as _jbod_reads returns them) and giving
    [(device, verdict or None)], the entries kept in host.entries. sysfs puts
    every /dev/sdX on SCSI host 0 unless hosts says otherwise. Each host is a
    new agent process: nothing remembered from an earlier host."""
    hosts = {"sda": 0, "sdb": 0, "sdc": 0} if hosts is None else hosts
    monkeypatch.setattr(smart_storage, "_jbod", smart_storage._JbodPairs())
    current = {}

    def answer(target):
        if target == "/dev/nvme0":
            return _nvme_smartctl_proc()
        output = current["reads"][target]
        if isinstance(output, Exception):
            return output
        return _proc(0, output)

    reads, logged = _host(monkeypatch, current.get("scan", scan), answer)
    monkeypatch.setattr(smart_storage, "_scsi_host", lambda name: hosts.get(name))

    class Host:
        entries: list = []

        def run(self, reads=None, scan_text=None):
            current["reads"] = _jbod_reads() if reads is None else reads
            if scan_text is not None:
                monkeypatch.setattr(
                    smart_storage,
                    "list_storage_devices",
                    lambda: _parse_scan(scan_text),
                )
            self.entries = smart_storage._compute_storage_health()
            return [(e["device"], e.get("smart_overall_health")) for e in self.entries]

    host = Host()
    host.logged = logged
    host.hosts = hosts
    return host


def _timeout_error():
    return subprocess.TimeoutExpired(["smartctl"], 30)


def test_a_disk_passed_through_is_reported_once_under_its_sdx_name(monkeypatch):
    """Value: protects=a disk the controller passes through (JBOD), listed as
    /dev/sdb and behind the controller, ships one entry named sdb with its
    read's data and verdict, SATA and SAS alike, while the RAID member, the
    virtual disk and the NVMe drive keep theirs, in scan order; fails_when=
    the merged entry is named bus0-megaraid0 (a name change, where a stored
    FAILED is lost), or both names stay; why_new=#385, the merged entry keeps
    the /dev/sdX name; seam=run_privileged and sysfs; no_claim=none beyond
    protects."""
    host = _jbod_host(monkeypatch)

    assert host.run() == [
        ("sda", None),
        ("sdb", "PASSED"),
        ("sdc", "PASSED"),
        ("bus0-megaraid2", "PASSED"),
        ("nvme0", "PASSED"),
    ]
    sdb = host.entries[1]
    assert sdb["temperature_celsius"] == 27 and sdb["percentage_used"] == 0
    assert host.entries[2]["temperature_celsius"] == 29
    assert host.entries[2]["device_type"] == "scsi"
    assert (
        "info",
        "smartctl: sdb and bus0-megaraid0 are one disk: reported as sdb",
    ) in host.logged


def test_the_whole_health_collector_reports_a_passed_through_disk_once(monkeypatch):
    """Value: protects=through smart_storage_health (the collector the server
    reads), the JBOD disks ship once; fails_when=the dedup runs only in a
    helper the collector does not call; why_new=#385; seam=run_privileged;
    no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    host.run()  # sets the reads

    health = smart_storage.smart_storage_health()

    assert [e["device"] for e in health] == JBOD_NAMES


@pytest.mark.parametrize(
    "later",
    [READ_FAILED, _timeout_error(), NO_VERDICT_SATA],
    ids=["read failed", "read timed out", "no verdict printed"],
)
def test_a_failed_verdict_found_behind_the_controller_is_not_cleared_by_sdx_alone(
    monkeypatch, later
):
    """Value: protects=requirement 1: when the controller read found FAILED
    and the /dev/sdb read PASSED, a later pass where only the /dev/sdb read
    gives a verdict (the controller read failed, timed out or printed none)
    still ships FAILED under sdb, until a read through the controller finds
    PASSED; fails_when=the merged entry takes this pass's verdicts only
    (sdb PASSED, the open incident resolved); why_new=#385 requirement 1
    (#383 round 3, finding 5); seam=run_privileged; no_claim=none beyond
    protects."""
    host = _jbod_host(monkeypatch)
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))

    for _pass in range(3):
        verdicts = host.run(_jbod_reads(m0=later))
        assert ("sdb", "FAILED!") in verdicts
        assert "bus0-megaraid0" not in dict(verdicts)

    assert ("sdb", "PASSED") in host.run()


def test_a_failed_verdict_found_through_sdx_is_not_cleared_by_the_controller_alone(
    monkeypatch,
):
    """Value: protects=requirement 1 the other way: a FAILED the /dev/sdc read
    found (a SAS drive's asc 0x5D) stays while only the controller read gives
    a verdict, and the worse of the two wins over a WARNING; fails_when=the
    merged verdict follows the controller read alone; why_new=#385
    requirement 1; seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert ("sdc", "FAILED") in host.run(_jbod_reads(sdc=FAILED_SAS))
    assert ("sdc", "FAILED") in host.run(_jbod_reads(sdc=_timeout_error()))
    assert ("sdc", "WARNING") in host.run(_jbod_reads(m1=WARNING_SAS))
    assert ("sdc", "PASSED") in host.run()


def test_the_pass_that_first_merges_carries_a_failed_verdict_stored_under_the_dropped_name(
    monkeypatch,
):
    """Value: protects=requirement 2: bus0-megaraid0 was reported FAILED on
    its own (the /dev/sdb read failed, so nothing could be proven); the pass
    that first proves the two one disk and drops bus0-megaraid0, where the
    controller read printed no verdict, ships that FAILED under sdb;
    fails_when=the first merged entry takes this pass's verdicts only (sdb
    PASSED, the FAILED the server stored under bus0-megaraid0 gone with the
    name); why_new=#385 requirement 2 (#383 round 3, finding 6);
    seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    first = host.run(_jbod_reads(m0=FAILED_SATA_SSD, sdb=_timeout_error()))
    assert [name for name, _ in first] == UNMERGED_NAMES
    assert ("bus0-megaraid0", "FAILED!") in first

    merged = host.run(_jbod_reads(m0=NO_VERDICT_SATA))

    assert [name for name, _ in merged] == JBOD_NAMES
    assert ("sdb", "FAILED!") in merged


def test_two_names_stay_listed_while_a_path_has_no_verdict_in_this_process(
    monkeypatch,
):
    """Value: protects=requirement 2 after a restart: when the controller
    path has given no verdict since the agent started (the server may hold
    one under bus0-megaraid0 that this process never saw), the pass that
    proves the pair keeps both names listed, and merges once that path has
    a verdict; fails_when=a merge starts on one path's verdict (sdb PASSED,
    bus0-megaraid0 dropped with what the server stored); why_new=#385
    requirement 2, the restart case; seam=run_privileged; no_claim=none
    beyond protects."""
    host = _jbod_host(monkeypatch)
    verdicts = host.run(_jbod_reads(m0=NO_VERDICT_SATA))
    assert [name for name, _ in verdicts] == [
        "sda",
        "sdb",
        "sdc",
        "bus0-megaraid0",
        "bus0-megaraid2",
        "nvme0",
    ]
    assert ("bus0-megaraid0", None) in verdicts

    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))


@pytest.mark.parametrize(
    "reads,hosts",
    [
        (_jbod_reads(m2=READ_FAILED), None),
        (_jbod_reads(m2=_timeout_error()), None),
        (_jbod_reads(m2=_jbod_output("sata_ssd_no_identity.out")), None),
        (_jbod_reads(sdc=_timeout_error()), None),
        (_jbod_reads(), {"sda": 0, "sdb": 0, "sdc": None}),
    ],
    ids=[
        "RAID member read failed",
        "RAID member timed out",
        "RAID member read without identity",
        "another JBOD sdX timed out",
        "sysfs names no host for one sdX",
    ],
)
def test_no_merge_without_every_disk_of_the_controller_read(monkeypatch, reads, hosts):
    """Value: protects=requirement 3: two names are merged only when every
    disk on that controller, behind it and as /dev/sdX on its SCSI host, was
    read with an identity in the same pass, and sysfs named the host of every
    /dev/sdX; else both names stay, each with its read's verdict; fails_when=
    uniqueness is decided among the reads that answered (a disk whose read
    failed can hide a duplicate serial); why_new=#385 requirement 3 (#383
    round 3, finding 7); seam=run_privileged and sysfs; no_claim=the PERC's
    own virtual disk, which smartctl refuses, is not a disk (it does not
    block, see the first test)."""
    host = _jbod_host(monkeypatch, hosts=hosts)

    names = [name for name, _ in host.run(reads)]

    assert "bus0-megaraid0" in names and "sdb" in names


@pytest.mark.parametrize(
    "sd_output,mega_output,third",
    [
        (
            _jbod_output("sas_hdd_zero_serial.out"),
            _jbod_output("sas_hdd_zero_serial.out"),
            RAID_MEMBER,
        ),
        (
            _jbod_output("sata_ssd_no_identity.out"),
            _jbod_output("sata_ssd_no_identity.out"),
            RAID_MEMBER,
        ),
        (
            _jbod_output("sas_hdd_shared_serial.out"),
            _jbod_output("sas_hdd_shared_serial.out"),
            _jbod_output("sas_hdd_shared_serial.out"),
        ),
        (SAS_TWIN, SAS_TWIN, SAS_TWIN),
        (
            SAS_TWIN,
            SAS_TWIN.replace("0x5000cca000000002", "0x5000cca000000009"),
            RAID_MEMBER,
        ),
    ],
    ids=[
        "placeholder serial, no WWN",
        "empty serial, no WWN",
        "serial held by a third disk",
        "WWN held by a third disk, serial too",
        "same serial, two WWNs",
    ],
)
def test_no_merge_on_an_empty_placeholder_or_shared_identity(
    monkeypatch, sd_output, mega_output, third
):
    """Value: protects=requirement 3: world wide name first, then serial
    number, never an empty or placeholder value (0000000000000000,
    [No Information Found]) nor one a third disk read this pass also holds,
    and two drives reporting two WWNs are two drives whatever their serial;
    fails_when=a placeholder, a shared value or the serial alone merges two
    disks (and a wrong merge drops a name whose FAILED the server stored);
    why_new=#385 requirement 3; seam=run_privileged; no_claim=none beyond
    protects."""
    host = _jbod_host(monkeypatch)

    names = [
        name
        for name, _ in host.run(_jbod_reads(sdc=sd_output, m1=mega_output, m2=third))
    ]

    assert "sdc" in names and "bus0-megaraid1" in names


def test_a_serial_number_matches_when_neither_read_has_a_wwn(monkeypatch):
    """Value: protects=two reads with no WWN line but the same serial number,
    held by no other disk, are one drive; fails_when=the serial fallback is
    never used; why_new=#385 (WWN first, then serial); seam=run_privileged;
    no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    shared = _jbod_output("sas_hdd_shared_serial.out")

    names = [name for name, _ in host.run(_jbod_reads(sdc=shared, m1=shared))]

    assert names == JBOD_NAMES


def test_a_sysfs_read_that_does_not_answer_merges_nothing_and_is_not_repeated(
    monkeypatch,
):
    """Value: protects=requirement 4: the sysfs read runs on a bounded worker
    abandoned at SYSFS_TIMEOUT (within the read deadline): a read that does
    not answer leaves the names unmerged with an error logged, and while it
    is still blocked no other starts (single flight); once it ends, the next
    pass merges; fails_when=sysfs is read on the collection thread (the pass
    waits for it) or a new read starts behind a blocked one; why_new=#385
    requirement 4 (#383 round 3, finding 9); seam=_scsi_host; no_claim=none
    beyond protects."""
    import threading

    host = _jbod_host(monkeypatch)
    monkeypatch.setattr(smart_storage, "SYSFS_TIMEOUT", 0.2)
    release = threading.Event()
    calls = []

    def blocked(name):
        calls.append(name)
        release.wait(5)
        return 0

    monkeypatch.setattr(smart_storage, "_scsi_host", blocked)
    started = time.monotonic()
    first = host.run()
    # gstack-timing-ok: the bound is the contract (the pass never waits for a
    # blocked sysfs read: 0.2s timeout, 5s block, 1s bound)
    assert time.monotonic() - started < 1
    assert [name for name, _ in first] == UNMERGED_NAMES
    assert any(
        "sysfs did not answer" in msg for level, msg in host.logged if level == "error"
    )

    calls.clear()
    assert [name for name, _ in host.run()] == UNMERGED_NAMES
    assert calls == []

    release.set()
    smart_storage._stalled_sysfs[0].join(5)
    monkeypatch.setattr(smart_storage, "_scsi_host", lambda name: 0)
    assert [name for name, _ in host.run()] == JBOD_NAMES


def test_the_sysfs_read_gets_what_is_left_of_the_read_deadline(monkeypatch, clock):
    """Value: protects=requirement 4: the sysfs read is given what is left of
    READ_DEADLINE (at most SYSFS_TIMEOUT), and none when too little is left,
    so a pass still ends within the scan plus READ_DEADLINE + 2s (64s, under
    WatchdogSec=90); fails_when=sysfs gets its own SYSFS_TIMEOUT after reads
    that used the whole deadline; why_new=#385 requirement 4 and the lead's
    bound; seam=call_bounded; no_claim=none beyond protects."""
    timeouts = []

    def bounded(fn, timeout, name=None):
        timeouts.append(timeout)
        return fn()

    monkeypatch.setattr(smart_storage, "call_bounded", bounded)
    monkeypatch.setattr(smart_storage, "_scsi_host", lambda name: 0)
    calls = _timed_host(monkeypatch, clock, JBOD_SCAN, lambda t: (4.2, SATA_TWIN))

    smart_storage._compute_storage_health()
    # Seven disk reads of 4.2s: 29.4s of the 30s, 0.6s left for sysfs.
    assert len(calls) == 8 and timeouts == [pytest.approx(0.6)]

    timeouts.clear()
    clock.t += 100
    calls = _timed_host(monkeypatch, clock, JBOD_SCAN, lambda t: (5, SATA_TWIN))
    second = clock.t
    smart_storage._compute_storage_health()
    # Six reads of 5s use the 30s: no sysfs read, and the pass ends in time.
    assert timeouts == []
    assert clock.t - second <= 32 + smart_storage.READ_DEADLINE + 2


def test_sysfs_names_the_scsi_host_of_a_disk(monkeypatch):
    """Value: protects=/sys/block/<sdX>/device resolves to H:C:T:L, H the
    number smartctl puts in /dev/bus/<H>; a link that names none (a missing
    disk) is no host, and an error reading sysfs is no answer; fails_when=
    the host is read from another field; why_new=#385; seam=os.path.realpath;
    no_claim=none beyond protects."""
    monkeypatch.undo()
    links = {
        "/sys/block/sdb/device": "/sys/devices/pci0000:00/0000:02:00.0/host3/target3:0:7/3:0:7:0",
        "/sys/block/sdq/device": "/sys/block/sdq/device",
    }
    monkeypatch.setattr(smart_storage.os.path, "realpath", lambda path: links[path])

    assert smart_storage._scsi_host("sdb") == 3
    assert smart_storage._scsi_host("sdq") is None
    assert smart_storage._scsi_hosts(["sdb", "sdq"], [None]) == {"sdb": 3, "sdq": None}

    logged = []
    monkeypatch.setattr(
        smart_storage, "log", lambda msg, level="info": logged.append((level, msg))
    )
    monkeypatch.setattr(
        smart_storage.os.path, "realpath", mock.Mock(side_effect=OSError("EIO"))
    )
    assert smart_storage._scsi_hosts(["sdb"], [None]) is None
    assert logged[0][0] == "error" and "sysfs read failed" in logged[0][1]


def test_a_pairing_stays_across_passes_that_cannot_prove_it(monkeypatch):
    """Value: protects=a merged pair stays merged on passes whose evidence is
    incomplete (the RAID member's read failed, the /dev/sdb read timed out,
    sysfs not read, the controller's disk missing from one scan), so the
    disk does not flap between one name and two; fails_when=the pair is
    proven again on every pass and dropped when it cannot be (every flap is
    a name the server stops receiving); why_new=#385, a stable pairing;
    seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert [name for name, _ in host.run()] == JBOD_NAMES

    assert [name for name, _ in host.run(_jbod_reads(m2=READ_FAILED))] == JBOD_NAMES
    after_timeout = host.run(_jbod_reads(sdb=_timeout_error()))
    assert [name for name, _ in after_timeout] == JBOD_NAMES
    # The /dev/sdb read failed: the entry carries the controller read's data.
    assert host.entries[1]["temperature_celsius"] == 27
    assert ("sdb", "PASSED") in after_timeout

    both_failed = host.run(_jbod_reads(sdb=_timeout_error(), m0=READ_FAILED))
    assert [name for name, _ in both_failed] == JBOD_NAMES
    # Neither path read: the worst verdict the two last found ships, beside
    # the /dev/sdb read's failure (#252).
    assert host.entries[1] == {
        "device": "sdb",
        "read_error": "timeout",
        "smart_overall_health": "PASSED",
    }

    monkeypatch.setattr(
        smart_storage, "_scsi_host", mock.Mock(side_effect=OSError("EIO"))
    )
    assert [name for name, _ in host.run()] == JBOD_NAMES

    no_m0 = "".join(
        line for line in JBOD_SCAN.splitlines(True) if "megaraid,0" not in line
    )
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(), scan_text=no_m0)


def test_a_pair_a_read_contradicts_is_split_and_keeps_its_failed_verdict(monkeypatch):
    """Value: protects=when a read shows the two names are no longer one
    disk (another drive now answers as /dev/sdb), the names are reported
    apart, and bus0-megaraid0, whose FAILED lived under sdb and whose read
    failed this pass, is listed with that FAILED; fails_when=the relisted
    name ships no verdict (the server holds none under it, and sdb's PASSED
    resolves the incident); why_new=#385 requirement 2 (a name change either
    way); seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))

    split = host.run(
        _jbod_reads(
            sdb=RAID_MEMBER.replace("000000011", "000000012").replace(
                "TESTSERIAL000011", "TESTSERIAL000012"
            ),
            m0=READ_FAILED,
        )
    )

    assert ("sdb", "PASSED") in split
    assert ("bus0-megaraid0", "FAILED!") in split
    assert (
        "info",
        "smartctl: sdb and bus0-megaraid0 are no longer known as one disk: reported apart",
    ) in host.logged


def test_a_pair_is_split_when_sysfs_moves_the_sdx_or_the_controller_disproves_it(
    monkeypatch,
):
    """Value: protects=a merged pair is split when sysfs puts the /dev/sdX on
    another SCSI host, or when the controller is read whole and the two no
    longer match; fails_when=only an identity mismatch splits; why_new=#385;
    seam=sysfs and run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    host.run()
    host.hosts["sdb"] = 1
    # The RAID member's read failed: only sysfs tells the two apart.
    assert "bus0-megaraid0" in dict(host.run(_jbod_reads(m2=READ_FAILED)))

    host = _jbod_host(monkeypatch)
    host.run()
    shared = _jbod_output("sas_hdd_shared_serial.out")
    # The SAS pair proven by serial, then a third disk reads that serial.
    host.run(_jbod_reads(sdc=shared, m1=shared))
    assert "bus0-megaraid1" not in dict(host.run(_jbod_reads(sdc=shared, m1=shared)))
    assert "bus0-megaraid1" in dict(
        host.run(_jbod_reads(sdc=shared, m1=shared, m2=shared))
    )


def test_a_controller_disk_whose_sdx_left_the_scan_keeps_its_failed_verdict(
    monkeypatch,
):
    """Value: protects=when the /dev/sdX name of a merged pair leaves the scan,
    the controller name is listed again with the last verdict read through
    it, even if its read failed this pass; fails_when=it is listed with no
    verdict (the server holds none under it); why_new=#385 requirement 2;
    seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    host.run(_jbod_reads(m0=FAILED_SATA_SSD))
    no_sdb = "".join(line for line in JBOD_SCAN.splitlines(True) if "sdb" not in line)

    verdicts = host.run(_jbod_reads(m0=READ_FAILED), scan_text=no_sdb)

    assert ("bus0-megaraid0", "FAILED!") in verdicts


def test_after_a_restart_an_sdx_ships_no_passed_until_its_twin_was_read(monkeypatch):
    """Value: protects=after a restart, the server may hold under sdb the
    merged verdict of the previous process (a FAILED found behind the
    controller): until the disk behind the controller that may be its twin
    has had a verdict read in this process, sdb ships no verdict but a
    failing one, so the server keeps what it holds; a disk proven another
    drive is no twin, and a /dev/sdX on a host with no controller disk is
    never held; fails_when=sdb's PASSED replaces the stored FAILED while the
    controller read fails (the incident resolved without a read of that
    path); why_new=#385, the restart case; seam=run_privileged;
    no_claim=once the process has shipped a verdict under sdb it is not held
    again."""
    host = _jbod_host(monkeypatch)
    held = host.run(_jbod_reads(m0=READ_FAILED))
    assert ("sdb", None) in held and ("bus0-megaraid0", None) in held
    assert "temperature_celsius" in host.entries[1]
    # sdc's twin (its identity, behind the controller) was read: its verdict
    # is the server's under bus0-megaraid1, whatever bus0-megaraid0 is.
    assert ("sdc", "PASSED") in held
    # A failing verdict always ships.
    assert ("sdb", "FAILED!") in host.run(
        _jbod_reads(m0=READ_FAILED, sdb=FAILED_SATA_SSD)
    )

    # sdb is another drive than any behind the controller: bus0-megaraid0
    # reads a third identity with no verdict, so it is no twin; every other
    # disk on that host has a verdict.
    host = _jbod_host(monkeypatch)
    another = RAID_MEMBER.replace("000000011", "000000012").replace(
        "TESTSERIAL000011", "TESTSERIAL000012"
    )
    third = "\n".join(
        line
        for line in _jbod_output("sata_ssd_no_identity.out")
        .replace("[No Information Found]", "TESTSERIAL000099")
        .splitlines()
        if not line.startswith("SMART overall-health")
    )
    assert ("sdb", "PASSED") in host.run(_jbod_reads(sdb=another, m0=third))

    host = _jbod_host(monkeypatch, hosts={"sda": 0, "sdb": 1, "sdc": 0})
    assert ("sdb", "PASSED") in host.run(_jbod_reads(m0=READ_FAILED))


def test_a_pair_stays_when_the_scan_leaves_out_its_twin_but_lists_others(
    monkeypatch,
):
    """Value: protects=a merged pair whose controller disk the scan leaves out
    for a pass stays merged with its FAILED, although every other disk behind
    that controller and every /dev/sdX on its host is read whole; fails_when=
    a controller read whole without the twin counts as disproving the pair
    (sdb ships its own PASSED, the FAILED found behind the controller is lost
    and comes back on the next merge: flapping); why_new=#385 requirement 1
    and stable pairing (ship red team); seam=list_storage_devices;
    no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))
    without_twin = "".join(
        line for line in JBOD_SCAN.splitlines(True) if "megaraid,0" not in line
    )

    shipped = host.run(scan_text=without_twin)

    assert ("sdb", "FAILED!") in shipped and ("sdc", "PASSED") in shipped


@pytest.mark.parametrize(
    "sysfs",
    [mock.Mock(side_effect=OSError("EIO")), lambda name: None],
    ids=["sysfs read failed", "sysfs names no host"],
)
def test_after_a_restart_an_sdx_with_no_known_host_is_held(monkeypatch, sysfs):
    """Value: protects=after a restart, a /dev/sdX whose SCSI host sysfs does
    not give may be the twin of any disk behind the controller: while one of
    them has had no verdict read, sdb ships none; fails_when=an unknown host
    is read as no controller disk on it (sdb's PASSED replaces a FAILED the
    server holds from the previous process); why_new=#385 restart hold
    (ship review coverage audit G4); seam=_scsi_host; no_claim=none beyond
    protects."""
    host = _jbod_host(monkeypatch)
    monkeypatch.setattr(smart_storage, "_scsi_host", sysfs)

    assert ("sdb", None) in host.run(_jbod_reads(m0=READ_FAILED))


def test_a_pair_keeps_its_verdict_when_the_scan_lists_no_controller_disk(
    monkeypatch,
):
    """Value: protects=once sdb and bus0-megaraid0 are one disk with a FAILED
    found behind the controller, a scan that lists no disk behind any
    controller still ships sdb FAILED until a read of that path says
    otherwise; fails_when=a host whose scan lists no controller disk skips
    the dedup although a pair is remembered (sdb's own PASSED clears the
    FAILED); why_new=#385 requirement 1, the early return (coverage audit
    G1); seam=list_storage_devices; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))
    no_controller = "".join(
        line for line in JBOD_SCAN.splitlines(True) if "megaraid" not in line
    )

    assert ("sdb", "FAILED!") in host.run(scan_text=no_controller)


def test_a_merge_waits_for_a_verdict_read_through_the_sdx_path(monkeypatch):
    """Value: protects=a proven pair whose /dev/sdX read prints its identity
    but no verdict stays two names (the server keeps what it holds for sdb)
    and merges on the next pass with a verdict; fails_when=a merge starts
    without a verdict read through the sdX path (the collector fails whole,
    or a FAILED the server holds under sdb is replaced); why_new=#385
    requirement 2, the sdX side of the merge guard (coverage audit G2);
    seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)

    first = host.run(_jbod_reads(sdb=NO_VERDICT_SATA))

    assert ("sdb", None) in first and ("bus0-megaraid0", "PASSED") in first
    assert ("sdb", "PASSED") in host.run()
    assert "bus0-megaraid0" not in [name for name, _ in host.run()]


def test_a_wwn_spelled_the_ata_or_the_scsi_way_is_one_identity():
    """Value: protects=a SATA disk read as SCSI on one path (Logical Unit id
    0x...) and through SAT on the other (LU WWN Device Id with spaces) holds
    one WWN, and an all-zero WWN is none; fails_when=the 0x prefix, the
    spaces or the case are kept (the pair is never proven) or a zero WWN is
    an identity two different drives share (they merge); why_new=#385
    requirement 3 (coverage audit G3, G6); seam=none; no_claim=none beyond
    protects."""
    scsi = smart_storage._disk_identity({"wwn": "0x500A075000000001"})
    ata = smart_storage._disk_identity({"wwn": "5 00a075 000000001"})

    assert scsi == ata == ("500a075000000001", None)
    assert smart_storage._disk_identity({"wwn": "0x0000000000000000"}) == (None, None)
    assert smart_storage._disk_identity({"wwn": "0xffffffffffffffff"}) == (None, None)
    assert smart_storage._disk_identity({"wwn": "not a wwn"}) == (None, None)
    assert smart_storage._disk_identity({"wwn": "0x5000cca0"}) == (None, None)


def test_two_drives_with_a_zero_wwn_stay_two_names(monkeypatch):
    """Value: protects=two different drives that both print an all-zero WWN
    are not one disk; fails_when=the zero WWN counts as an identity held by
    exactly two disks (bus0-megaraid1 is dropped with any FAILED stored under
    it); why_new=#385 requirement 3, placeholders (coverage audit G3);
    seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    zero = SAS_TWIN.replace("0x5000cca000000002", "0x0000000000000000")
    other = zero.replace("TESTSERIAL000002", "TESTSERIAL000077")

    names = [name for name, _ in host.run(_jbod_reads(sdc=zero, m1=other))]

    assert "sdc" in names and "bus0-megaraid1" in names


def test_a_wwn_on_one_side_only_falls_back_to_the_serial(monkeypatch):
    """Value: protects=when one read prints a WWN and the other none, the
    same serial number, held by no third disk, proves one drive; fails_when=
    a merge needs a WWN on both sides (the disk stays two names); why_new=
    #385 requirement 3, WWN then serial (coverage audit G7); seam=
    run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    no_wwn = _jbod_output("sas_hdd_shared_serial.out")

    names = [name for name, _ in host.run(_jbod_reads(sdc=SAS_TWIN, m1=no_wwn))]

    assert names == JBOD_NAMES


# The SATA twin's identity alone: a read whose output ends before its SMART
# data section (no data, no verdict).
INFO_ONLY_SATA = SATA_TWIN.split("=== START OF READ SMART DATA SECTION ===")[0]
# Another drive than every disk of the JBOD PERC, read through either path.
REPLACEMENT_SATA = SATA_TWIN.replace("000000001", "000000077").replace(
    "TESTSERIAL000001", "TESTSERIAL000077"
)


def _scan_without(*needles):
    return "".join(
        line
        for line in JBOD_SCAN.splitlines(True)
        if not any(needle in line for needle in needles)
    )


def test_a_first_merge_with_no_data_carries_the_worst_verdict(monkeypatch):
    """Value: protects=a first merge where neither path's read has data this
    pass still ships the worst verdict the two paths last found (the server
    holds the sdX path's alone, and the twin's FAILED would be pruned with
    its name); fails_when=a merge with no data ships the name alone;
    why_new=#385 requirement 2 (ship Codex review, finding 1);
    seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    first = host.run(_jbod_reads(m0=FAILED_SATA_SSD, m2=READ_FAILED))
    assert ("sdb", "PASSED") in first and ("bus0-megaraid0", "FAILED!") in first

    merged = host.run(_jbod_reads(sdb=INFO_ONLY_SATA, m0=INFO_ONLY_SATA))

    assert ("sdb", "FAILED!") in merged
    assert "bus0-megaraid0" not in [name for name, _ in merged]


def test_a_failing_sdx_read_does_not_end_the_restart_hold(monkeypatch):
    """Value: protects=after a restart, an sdX read that fails ships its
    FAILED but leaves the hold on: a later PASSED through the sdX path does
    not ship while its twin still has no verdict in this process;
    fails_when=shipping a FAILED marks the sdX as accounted for (the FAILED
    the controller path found is cleared by the sdX path alone); why_new=
    #385 requirement 1 (ship Codex review finding 3, native adversarial);
    seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert ("sdb", "FAILED!") in host.run(
        _jbod_reads(sdb=FAILED_SATA_SSD, m0=READ_FAILED)
    )

    assert ("sdb", None) in host.run(_jbod_reads(m0=READ_FAILED))


def test_a_serial_another_drive_shares_does_not_name_the_twin(monkeypatch):
    """Value: protects=after a restart, a controller disk whose serial only
    matches the sdX's (no WWN on its side) is not taken for its twin: the
    unread disk behind the controller still holds the sdX's PASSED;
    fails_when=a serial match with a WWN on one side narrows the possible
    twins to that disk; why_new=#385 requirement 1 (ship Codex review,
    finding 4); seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    same_serial = "\n".join(
        line
        for line in RAID_MEMBER.replace(
            "TESTSERIAL000011", "TESTSERIAL000001"
        ).splitlines()
        if not line.startswith("LU WWN Device Id")
    )

    assert ("sdb", None) in host.run(_jbod_reads(m0=READ_FAILED, m2=same_serial))


def test_verdicts_stay_current_while_the_scan_lists_no_controller_disk(
    monkeypatch,
):
    """Value: protects=a verdict read while the scan lists no controller disk
    is remembered, so a later merge carries it (sdb FAILED, then the merge
    with a PASSED twin ships FAILED); fails_when=the pass with no controller
    disk skips the dedup and the merge uses sdb's older PASSED (the server's
    FAILED cleared without a read); why_new=#385 requirement 2 (ship Codex
    review, finding 5); seam=list_storage_devices; no_claim=none beyond
    protects."""
    host = _jbod_host(monkeypatch)
    host.run(_jbod_reads(m2=READ_FAILED))
    only_sdb = "".join(
        line for line in JBOD_SCAN.splitlines(True) if line.startswith("/dev/sdb ")
    )
    assert host.run(_jbod_reads(sdb=FAILED_SATA_SSD), scan_text=only_sdb) == [
        ("sdb", "FAILED!")
    ]

    merged = host.run(_jbod_reads(sdb=NO_VERDICT_SATA), scan_text=JBOD_SCAN)

    assert ("sdb", "FAILED!") in merged


def test_a_split_twin_ships_its_verdict_until_a_read_finds_one(monkeypatch):
    """Value: protects=a twin split off its pair ships its last verdict on
    every pass until a read through it finds one, not only on the pass of
    the split (a payload that never reached the server would otherwise lose
    the FAILED); fails_when=the remembered verdict ships once; why_new=#385
    requirement 2 (ship Codex review, finding 7); seam=_scsi_host;
    no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))
    host.hosts["sdb"] = 1

    for _pass in range(2):
        shipped = host.run(_jbod_reads(m0=READ_FAILED))
        assert ("bus0-megaraid0", "FAILED!") in shipped

    assert ("bus0-megaraid0", "PASSED") in host.run()


def test_an_sdx_two_controller_disks_claim_merges_with_neither(monkeypatch):
    """Value: protects=an sdX that one controller disk matches by WWN and
    another by serial (contradictory identities) is merged with neither;
    fails_when=the first pair in name order wins (the WWN twin is hidden or
    the wrong disk is dropped); why_new=#385 requirement 3 (ship Codex
    review, finding 8); seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    serial_only = "\n".join(
        line for line in SATA_TWIN.splitlines() if not line.startswith("LU WWN")
    )
    wwn_only = SATA_TWIN.replace("TESTSERIAL000001", "TESTSERIAL000099")

    names = [name for name, _ in host.run(_jbod_reads(m0=serial_only, m1=wwn_only))]

    assert {"sdb", "bus0-megaraid0", "bus0-megaraid1"} <= set(names)


def test_a_replaced_drive_does_not_inherit_the_old_drives_verdict(monkeypatch):
    """Value: protects=a drive replaced under the same two names merges only
    on verdicts read through the new drive (the old one's FAILED behind the
    controller is not carried onto it); fails_when=a name keeps the verdict
    of the drive it named before; why_new=#385 (ship Codex review, finding
    10); seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    host.run(_jbod_reads(m0=FAILED_SATA_SSD, m2=READ_FAILED))
    host.run(scan_text=_scan_without("megaraid,0"))
    new_info_only = REPLACEMENT_SATA.split("=== START OF READ SMART DATA SECTION ===")[
        0
    ]

    shipped = host.run(
        _jbod_reads(sdb=REPLACEMENT_SATA, m0=new_info_only), scan_text=JBOD_SCAN
    )

    assert ("sdb", "PASSED") in shipped


def test_a_volume_reusing_the_sdx_name_splits_a_pair_whose_twin_is_gone(
    monkeypatch,
):
    """Value: protects=a merged pair whose twin left the scan splits when the
    sdX name now reads a PERC virtual disk (no drive identity); the FAILED
    the pulled drive's path found stays under sdb, since no read through
    that path settled it (the server would carry it forward under a blank
    verdict anyway); fails_when=a controller read whole without the twin
    always keeps the pair; why_new=#385 pass-2 red team on the pair-kept
    fix; seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))

    shipped = host.run(
        _jbod_reads(sdb=PERC_VIRTUAL_DISK), scan_text=_scan_without("megaraid,0")
    )

    assert "sdb" not in smart_storage._jbod.pairs
    assert ("sdb", "FAILED!") in shipped


def test_a_pair_follows_its_twin_to_another_device_id(monkeypatch):
    """Value: protects=a twin the scan now lists under another device id is
    merged again under the sdX name in the same pass; fails_when=the pair
    with the absent device id is kept and the disk is reported twice for the
    life of the process; why_new=#385 pass-2 specialist on the pair-kept
    fix; seam=list_storage_devices; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    host.run()
    reads = _jbod_reads()
    reads["megaraid,3 /dev/bus/0"] = SATA_TWIN

    shipped = host.run(reads, scan_text=JBOD_SCAN.replace("megaraid,0", "megaraid,3"))

    names = [name for name, _ in shipped]
    assert "sdb" in names and "bus0-megaraid3" not in names


def _drop(text, *prefixes):
    """text without its lines starting with any of prefixes."""
    return "".join(
        line for line in text.splitlines(True) if not line.startswith(prefixes)
    )


def _info_only(text):
    return text.split("=== START OF READ SMART DATA SECTION ===")[0]


REPLACEMENT_INFO_ONLY = _info_only(REPLACEMENT_SATA)


def test_a_failed_twin_leaving_the_scan_keeps_the_failed_under_sdx(monkeypatch):
    """Value: protects=a pair merged on its serial (the WWN on the sdX side
    only) whose twin path found FAILED keeps shipping that FAILED under sdb
    once the scan no longer lists the twin, whatever the sdX read finds;
    fails_when=the pair splits and sdb's PASSED replaces the FAILED no read
    through the twin's path settled; why_new=#385 requirement 1 (ship Codex
    verification, finding 1); seam=list_storage_devices; no_claim=none
    beyond protects."""
    host = _jbod_host(monkeypatch)
    no_wwn = _drop(SATA_TWIN, "LU WWN Device Id")
    host.run(_jbod_reads(m0=no_wwn))
    assert ("sdb", "FAILED!") in host.run(
        _jbod_reads(m0=_drop(FAILED_SATA_SSD, "LU WWN Device Id"))
    )

    shipped = host.run(_jbod_reads(), scan_text=_scan_without("megaraid,0"))

    assert ("sdb", "FAILED!") in shipped


def test_a_failed_twin_renumbered_keeps_the_failed_under_sdx(monkeypatch):
    """Value: protects=a twin that found FAILED and comes back under another
    device id with its identity but no verdict leaves the FAILED under sdb;
    fails_when=the old pair splits, the new one cannot form without a
    verdict, and sdb's PASSED resolves the incident; why_new=#385
    requirement 1 (ship Codex verification, finding 2); seam=
    list_storage_devices; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    host.run()
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))
    reads = _jbod_reads()
    reads["megaraid,3 /dev/bus/0"] = NO_VERDICT_SATA

    shipped = host.run(reads, scan_text=JBOD_SCAN.replace("megaraid,0", "megaraid,3"))

    assert ("sdb", "FAILED!") in shipped


def test_a_failed_read_with_no_identity_is_not_forgotten_on_a_replacement(
    monkeypatch,
):
    """Value: protects=a FAILED the twin path found without an identity (so
    on which drive is unknown) stays under sdb when both paths later find a
    replacement drive and only the sdX read finds a verdict; fails_when=the
    identity change forgets the twin's FAILED and sdb ships PASSED; why_new=
    #385 requirement 1 (ship Codex verification, finding 3); seam=
    run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    host.run()
    anonymous = _drop(FAILED_SATA_SSD, "LU WWN Device Id", "Serial Number")
    assert ("sdb", "FAILED!") in host.run(
        _jbod_reads(sdb=_timeout_error(), m0=anonymous)
    )

    shipped = host.run(_jbod_reads(sdb=REPLACEMENT_SATA, m0=REPLACEMENT_INFO_ONLY))

    assert ("sdb", "FAILED!") in shipped


def test_a_scan_without_controller_disks_still_keeps_the_sdx_verdict(
    monkeypatch,
):
    """Value: protects=once a scan listed a controller disk, a later scan that
    lists none still runs the dedup, so a FAILED the sdX path finds then is
    kept when the pair is read again and only the twin finds a verdict;
    fails_when=the pass skips the dedup when nothing is remembered and the
    pair later ships the twin's PASSED; why_new=#385 requirement 1 (ship
    Codex verification, finding 4); seam=list_storage_devices; no_claim=none
    beyond protects."""
    pair_only = "".join(
        line
        for line in JBOD_SCAN.splitlines(True)
        if line.startswith(("/dev/sdb", "/dev/bus/0 -d megaraid,0"))
    )
    host = _jbod_host(monkeypatch, scan=pair_only, hosts={"sdb": 0})
    assert host.run() == [("sdb", "PASSED")]
    # Both paths find another drive with no verdict: nothing is remembered.
    host.run(_jbod_reads(sdb=REPLACEMENT_INFO_ONLY, m0=REPLACEMENT_INFO_ONLY))
    failed = REPLACEMENT_SATA.replace("test result: PASSED", "test result: FAILED!")
    assert host.run(
        _jbod_reads(sdb=failed),
        scan_text=_scan_without("megaraid", "sda", "sdc", "nvme"),
    ) == [("sdb", "FAILED!")]

    shipped = host.run(
        _jbod_reads(sdb=REPLACEMENT_INFO_ONLY, m0=REPLACEMENT_SATA),
        scan_text=pair_only,
    )

    assert shipped == [("sdb", "FAILED!")]


def test_a_serial_names_no_twin_while_a_controller_disk_was_never_identified(
    monkeypatch,
):
    """Value: protects=after a restart, an sdX whose serial another controller
    disk shares (two drives, one serial) stays held while the disk that may
    be its twin was never read with an identity; fails_when=the shared serial
    names the other disk as the twin and sdb's PASSED replaces a FAILED the
    earlier process stored; why_new=#385 restart hold (ship Codex
    verification, finding 5); seam=run_privileged; no_claim=none beyond
    protects."""
    host = _jbod_host(monkeypatch)
    namesake = _drop(RAID_MEMBER, "LU WWN Device Id").replace(
        "TESTSERIAL000011", "TESTSERIAL000001"
    )

    shipped = host.run(
        _jbod_reads(
            sdb=_drop(SATA_TWIN, "LU WWN Device Id"),
            m0=_timeout_error(),
            m2=namesake,
        )
    )

    assert ("sdb", None) in shipped


def test_a_controller_disk_matching_two_sdx_disks_proves_no_pair(monkeypatch):
    """Value: protects=a controller disk that matches /dev/sdb by WWN and
    /dev/sdc by serial makes /dev/sdb no proof for another controller disk
    matching it by serial: nothing merges; fails_when=the doubly matching
    disk is set aside before the claims are counted and sdb merges with the
    other one; why_new=#385 requirement 3 (ship Codex verification, finding
    6); seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)

    shipped = host.run(
        _jbod_reads(
            sdc=_drop(SAS_TWIN, "Logical Unit id"),
            m0=SATA_TWIN.replace("TESTSERIAL000001", "TESTSERIAL000002"),
            m1=_drop(SATA_TWIN, "LU WWN Device Id"),
        )
    )

    names = [name for name, _ in shipped]
    assert "bus0-megaraid0" in names and "bus0-megaraid1" in names


def test_naming_a_twin_reads_no_identity_list_and_a_known_sdx_names_none():
    """Value: protects=naming a twin by serial reads the serial counts the
    pass took once, never every identity remembered, and a known sdX is
    released without naming one, so no comparison grows with the identities
    remembered; fails_when=each serial comparison walks every identity (a
    host of hundreds of disks spent seconds per pass, past WatchdogSec);
    why_new=#385 watchdog bound (ship Codex verification, finding 7); seam=
    _JbodPairs; no_claim=none beyond protects."""

    class Unwalkable(dict):
        def items(self):
            raise AssertionError("walked every identity")

        def values(self):
            raise AssertionError("walked every identity")

    pairs = smart_storage._JbodPairs()
    pairs.identities = Unwalkable({"sdb": (None, "S1"), "bus0-megaraid0": (None, "S1")})
    pairs._serials = Counter({"S1": 2})
    assert pairs._twin_of("sdb", "bus0-megaraid0")

    def named(*_):
        raise AssertionError("named a twin")

    pairs._twin_of = named
    pairs.known.add("sdb")
    entry = {"device": "sdb", "smart_overall_health": "PASSED"}
    controller = smart_storage.StorageDevice(
        "/dev/bus/0", "bus0-megaraid0", "megaraid,0"
    )
    assert pairs._held("sdb", {"sdb": entry}, [controller], {"sdb": 0}) == entry


def test_a_replacement_read_in_part_settles_the_old_drives_failed(monkeypatch):
    """Value: protects=a read finding only a WWN keeps the serial known for
    that drive, so a replacement whose reads find only its other serial
    settles the old drive's FAILED and sdb ships its own PASSED; fails_when=
    the partial read replaces the identity, nothing compares, and the
    replacement inherits the old drive's FAILED; why_new=#385 (ship Codex
    verification, finding 8); seam=run_privileged; no_claim=none beyond
    protects."""
    host = _jbod_host(monkeypatch)
    host.run()
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))
    host.run(
        _jbod_reads(sdb=_timeout_error(), m0=_drop(INFO_ONLY_SATA, "Serial Number"))
    )
    serial_only = _drop(REPLACEMENT_SATA, "LU WWN Device Id")

    shipped = host.run(_jbod_reads(sdb=serial_only, m0=_info_only(serial_only)))

    assert ("sdb", "PASSED") in shipped


def test_a_failed_read_on_a_partly_read_replacement_stays_owed(monkeypatch):
    """Value: protects=a FAILED the twin path found on a replacement read in
    part (its serial only) stays under sdb when that drive is later read
    whole with no verdict through the twin: an identity is never put
    together from two reads, so the old drive's WWN never makes the
    replacement look like a third drive; fails_when=the WWN of the drive
    before and the replacement's serial are merged and the whole read
    settles the FAILED; why_new=#385 requirement 1 (ship Codex second
    verification, finding 1); seam=run_privileged; no_claim=none beyond
    protects."""
    host = _jbod_host(monkeypatch)
    wwn_only = _drop(SATA_TWIN, "Serial Number")
    assert ("sdb", "PASSED") in host.run(_jbod_reads(sdb=wwn_only, m0=wwn_only))
    serial_only = _drop(REPLACEMENT_SATA, "LU WWN Device Id")
    failed = serial_only.replace("test result: PASSED", "test result: FAILED!")
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(sdb=serial_only, m0=failed))

    shipped = host.run(_jbod_reads(sdb=REPLACEMENT_SATA, m0=REPLACEMENT_INFO_ONLY))

    assert ("sdb", "FAILED!") in shipped


def test_a_controller_disk_read_without_its_serial_keeps_the_restart_hold(
    monkeypatch,
):
    """Value: protects=after a restart, a controller disk whose read found its
    WWN but no serial may still hold the sdX's serial, so another disk
    sharing that serial does not name the twin and sdb stays held; fails_when=
    any identity read counts as known and the shared serial releases sdb's
    PASSED over a FAILED an earlier process stored; why_new=#385 restart
    hold (ship Codex second verification, finding 2); seam=run_privileged;
    no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    namesake = _drop(RAID_MEMBER, "LU WWN Device Id").replace(
        "TESTSERIAL000011", "TESTSERIAL000001"
    )

    shipped = host.run(
        _jbod_reads(
            sdb=_drop(SATA_TWIN, "LU WWN Device Id"),
            sdc=_timeout_error(),
            m0=_drop(INFO_ONLY_SATA, "Serial Number"),
            m2=namesake,
        )
    )

    assert ("sdb", None) in shipped


def test_a_merge_is_proven_by_this_passs_reads_alone(monkeypatch):
    """Value: protects=a pair is proven by what this pass's reads found: an
    sdX read without its serial is not matched by the serial an earlier
    read found, while a third disk shares it; fails_when=the remembered
    serial counts against this pass's and sdb merges with a controller disk
    that is another drive; why_new=#385 requirement 3 (ship Codex second
    verification, finding 3); seam=run_privileged; no_claim=none beyond
    protects."""
    host = _jbod_host(monkeypatch)
    reads = dict(
        m0=_drop(SATA_TWIN, "LU WWN Device Id"),
        m2=RAID_MEMBER.replace("TESTSERIAL000011", "TESTSERIAL000001"),
    )
    assert "bus0-megaraid0" in [name for name, _ in host.run(_jbod_reads(**reads))]

    shipped = host.run(_jbod_reads(sdb=_drop(SATA_TWIN, "Serial Number"), **reads))

    assert "bus0-megaraid0" in [name for name, _ in shipped]


def test_a_controller_id_now_failing_on_another_drive_settles_the_first(
    monkeypatch,
):
    """Value: protects=when the controller device id whose FAILED sdb carries
    now reads another drive that fails too, the first drive's FAILED is
    settled (its read found another drive), sdb ships its new twin's PASSED
    and the new FAILED goes with the drive it was found on; fails_when=the
    new failing read is noted before the old one is settled, and sdb ships
    FAILED for good; why_new=#385 (ship Codex second verification, finding
    4); seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    host.run()
    assert ("sdb", "FAILED!") in host.run(_jbod_reads(m0=FAILED_SATA_SSD))

    for _pass in range(2):
        shipped = dict(host.run(_jbod_reads(m0=FAILED_SAS, m1=SATA_TWIN)))

        assert shipped["sdb"] == "PASSED"
        assert "FAIL" in shipped["sdc"]


def test_a_serial_proves_no_pair_while_a_disk_there_was_read_without_one(
    monkeypatch,
):
    """Value: protects=a serial match between /dev/sdb and a controller disk
    proves nothing while another disk behind that controller was read with
    its WWN but no serial (it may hold that serial: the real twin), so after
    a restart sdb is neither merged with the namesake nor released; fails_when=
    the serial counts of this pass ignore the disk read without its serial
    and sdb merges with the other drive and ships its PASSED; why_new=#385
    requirement 3 (ship Codex third verification, finding 1); seam=
    run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    namesake = RAID_MEMBER.replace("TESTSERIAL000011", "TESTSERIAL000001")
    assert ("sdb", None) in host.run(_jbod_reads(m0=INFO_ONLY_SATA, m2=namesake))

    shipped = host.run(
        _jbod_reads(
            sdb=_drop(SATA_TWIN, "LU WWN Device Id"),
            m0=_drop(INFO_ONLY_SATA, "Serial Number"),
            m2=namesake,
        )
    )

    names = [name for name, _ in shipped]
    assert "bus0-megaraid2" in names
    assert ("sdb", None) in shipped


def test_a_failed_version_probe_replays_no_earlier_identification(monkeypatch):
    """Value: protects=once identification cannot probe smartctl, its
    deferred passes send nothing, not the disks an earlier refresh listed;
    fails_when=a deferred pass replays a removed disk's identification
    for as long as the probe fails; why_new=#385 identification hand-over
    (ship Codex verification, finding 9); seam=get_smartctl_version;
    no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "_last_identification", [[{"device": "sdb"}]])
    monkeypatch.setattr(smart_storage, "_health_read", [True])
    monkeypatch.setattr(smart_storage, "_identified", [False])
    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda: None)

    assert smart_storage._compute_storage_identification() == []
    assert smart_storage._compute_storage_identification() == []


def test_a_host_without_a_controller_disk_is_left_as_it_was(monkeypatch):
    """Value: protects=a host whose scan lists no disk behind a MegaRAID
    controller never reads sysfs and ships its reads unchanged; fails_when=
    the dedup runs (and reads sysfs) on every host; why_new=#385 blast
    radius; seam=_scsi_hosts; no_claim=none beyond protects."""
    scan = "/dev/sda -d scsi # /dev/sda, SCSI device\n/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
    _host(monkeypatch, scan, lambda t: _proc(0, SATA_TWIN))
    hosts = mock.Mock()
    monkeypatch.setattr(smart_storage, "_scsi_hosts", hosts)

    health = smart_storage._compute_storage_health()

    assert [(e["device"], e["smart_overall_health"]) for e in health] == [
        ("sda", "PASSED"),
        ("sdb", "PASSED"),
    ]
    hosts.assert_not_called()


def test_verdict_rank_reads_verdicts_as_the_server_does():
    assert smart_storage._verdict_rank(None) == 0
    assert smart_storage._verdict_rank("PASSED") == 1
    assert smart_storage._verdict_rank("WARNING") == 2
    assert smart_storage._verdict_rank("FAILED!") == 3
    assert smart_storage._worst("PASSED", "PASSED") == "PASSED"
    assert smart_storage._worst(None, "WARNING") == "WARNING"
    assert smart_storage._verdict({"smart_overall_health": "  "}) is None


def test_every_jbod_fixture_names_its_source():
    outputs = sorted(n for n in os.listdir(JBOD_FIXTURES) if n.endswith(".out"))
    readme = _jbod_output("README.md")

    assert len(outputs) == 6
    for name in outputs:
        assert f"| `{name}` |" in readme


# --- Attribute names (#229) -------------------------------------------------


def test_a_real_ata_read_ships_power_on_hours_under_its_name(monkeypatch):
    """Value: protects=a real smartctl read (the Micron SSD behind a PERC,
    fixtures/smartctl_megaraid) ships attribute 9 Power_On_Hours as
    power_on_hours and 13 Read_Soft_Error_Rate as read_soft_error_rate;
    fails_when=the id table is shifted again (up to 1.24.7 power-on hours
    shipped as spin_retry_count); why_new=#229; seam=run_privileged;
    no_claim=the server, which reads none of these keys."""
    monkeypatch.setattr(
        smart_storage,
        "run_privileged",
        mock.Mock(return_value=_proc(0, _megaraid_output("sata_ssd_perc_h730p.out"))),
    )

    info = smart_storage.get_storage_info(_megaraid(0, 0))

    assert info["power_on_hours"] == 7129
    assert info["read_soft_error_rate"] == 0
    assert info["power_cycle_count"] == 21
    assert "spin_retry_count" not in info


def test_attribute_names_follow_smartmontools_generic_names():
    """The ids 1-13 carry smartmontools' generic names (drivedb.h DEFAULT,
    lowercased), and no two ids share a key:
    a later row would overwrite an earlier one (13 and 201, 191 and 221, 193
    and 225 did)."""
    names = smart_storage.SMART_ATTRIBUTE_NAMES
    assert [names[str(i)] for i in range(1, 14)] == [
        "raw_read_error_rate",
        "throughput_performance",
        "spin_up_time",
        "start_stop_count",
        "reallocated_sector_ct",
        "read_channel_margin",
        "seek_error_rate",
        "seek_time_performance",
        "power_on_hours",
        "spin_retry_count",
        "calibration_retry_count",
        "power_cycle_count",
        "read_soft_error_rate",
    ]
    assert names["201"] == "soft_read_error_rate"
    assert (names["191"], names["221"]) == (
        "g_sense_error_rate",
        "g_sense_error_rate_221",
    )
    assert (names["193"], names["225"]) == ("load_cycle_count", "load_cycle_count_225")
    assert len(set(names.values())) == len(names)


# --- Failed reads (#252) ------------------------------------------------------

DISK_GONE = SMARTCTL_74_BANNER + (
    "Smartctl open device: /dev/sdb failed: No such device\n"
)
SUDO_REFUSED = "sudo: a password is required\n"
SUDO_ARGV_NOT_ALLOWED = (
    "Sorry, user fivenines is not allowed to execute '/usr/sbin/smartctl -i -A"
    " -H -l ssd /dev/sdb' as root on host.\n"
)


@pytest.mark.parametrize(
    "returncode, stdout, stderr, reason",
    [
        (2, DISK_GONE, "", "open_failed"),
        (2, READ_FAILED, "", "open_failed"),
        (1, "", SUDO_REFUSED, "refused"),
        (1, "", SUDO_ARGV_NOT_ALLOWED, "refused"),
        (1, "", "sudo: smartctl: command not found\n", "refused"),
        (1, NO_DEVICE_TYPE, "", "no_smart_data"),
        (0, SMARTCTL_74_BANNER, "", "no_smart_data"),
    ],
    ids=[
        "disk gone",
        "controller disk gone",
        "sudo refused",
        "argv not allowed",
        "smartctl gone",
        "unknown usb bridge",
        "nothing printed",
    ],
)
def test_a_read_that_found_no_smart_data_says_why(
    monkeypatch, returncode, stdout, stderr, reason
):
    """Value: protects=a disk whose smartctl read printed no SMART data
    section (pulled, dead, refused by sudo, a bridge smartctl cannot read)
    ships its name and read_error, never a verdict, with the cause logged;
    fails_when=it ships its name alone, which the server reads as no news
    and keeps the dead disk's PASSED, or ships a made-up verdict, which
    would replace a stored FAILED; why_new=#252 (founder decision: a closed
    read_error set, no verdict); seam=run_privileged; no_claim=the server's
    reading of read_error (to be done there)."""
    run = mock.Mock(return_value=_proc(returncode, stdout, stderr))
    monkeypatch.setattr(smart_storage, "run_privileged", run)
    log = mock.Mock()
    monkeypatch.setattr(smart_storage, "log", log)

    assert smart_storage.get_storage_info(_dev("/dev/sdb")) == {
        "device": "sdb",
        "read_error": reason,
    }
    message, level = log.call_args.args
    assert level == "error"
    assert f"sdb ({reason}, exit status {returncode})" in message
    assert (stdout.strip() or stderr.strip()).splitlines()[-1] in message


def test_a_failed_read_that_printed_nothing_is_still_logged(monkeypatch):
    monkeypatch.setattr(
        smart_storage, "run_privileged", mock.Mock(return_value=_proc(1, "", ""))
    )
    log = mock.Mock()
    monkeypatch.setattr(smart_storage, "log", log)

    assert smart_storage.get_storage_info(_dev("/dev/sdb"))["read_error"] == "refused"
    assert log.call_args.args[0].endswith("exit status 1): ")


def test_a_failing_disk_is_read_whatever_smartctl_exits_with(monkeypatch):
    """smartctl's exit status is a bit mask: a read that printed its data
    section (bit 3, DISK FAILING; bit 2, a SMART command failed) is a read,
    with its verdict, never a read_error."""
    failing = FAILED_SATA_SSD
    monkeypatch.setattr(
        smart_storage,
        "run_privileged",
        mock.Mock(return_value=_proc(0x08 | 0x04, failing)),
    )

    info = smart_storage.get_storage_info(_megaraid(0, 0))

    assert info["smart_overall_health"] == "FAILED!"
    assert "read_error" not in info


def test_a_perc_virtual_disk_ships_its_name_alone(monkeypatch):
    """smartctl refuses a PERC virtual disk (exit 2, an open failure): not a
    disk, so not a failed read either; listed by name as before #252."""
    monkeypatch.setattr(
        smart_storage,
        "run_privileged",
        mock.Mock(return_value=_proc(2, PERC_VIRTUAL_DISK)),
    )
    facts = {}

    assert smart_storage.get_storage_info(_dev("/dev/sda"), facts=facts) == {
        "device": "sda"
    }
    assert facts["volume"] is True


def test_a_failed_read_still_tells_the_jbod_dedup_what_it_found(monkeypatch):
    """facts are filled whenever smartctl answered (as before #252), so the
    JBOD dedup (#385) sees a read without identity."""
    monkeypatch.setattr(
        smart_storage, "run_privileged", mock.Mock(return_value=_proc(2, DISK_GONE))
    )
    facts = {}

    smart_storage.get_storage_info(_dev("/dev/sdb"), facts=facts)

    assert facts == {"wwn": None, "serial": None, "volume": False}


@pytest.mark.parametrize(
    "left, expected",
    [
        (14.5, None),
        (15, {"device": "sdb", "read_error": "timeout"}),
    ],
    ids=["cut short by the pass", "15s"],
)
def test_a_timeout_is_a_failed_read_only_with_15s_or_more(
    monkeypatch, clock, left, expected
):
    """Value: protects=a disk that did not answer in 15s or more is a failed
    read, while one the pass deadline gave less time (other disks were slow)
    is not read this time, listed by name alone; fails_when=a disk read with
    a sliver of the deadline is reported unreadable, or a dead disk's
    timeout ships its name alone (its PASSED kept); why_new=#252;
    seam=run_privileged; no_claim=none beyond protects."""
    seen = []

    def run(cmd, timeout, **_kwargs):
        seen.append(timeout)
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    monkeypatch.setattr(smart_storage, "log", mock.Mock())

    assert (
        smart_storage.get_storage_info(_dev("/dev/sdb"), deadline=[clock.t + left])
        == expected
    )
    assert seen == [left]


@pytest.mark.parametrize(
    "sdb, expected",
    [
        (_proc(2, DISK_GONE), {"device": "sdb", "read_error": "open_failed"}),
        (OSError(11, "Resource temporarily unavailable"), {"device": "sdb"}),
    ],
    ids=["disk gone", "error of the agent"],
)
def test_a_dead_disk_ships_its_read_error_through_the_collector(
    monkeypatch, sdb, expected
):
    """End to end through smart_storage_health: the disk smartctl can no
    longer open is listed with its read_error, the others with their reads,
    in scan order.

    Value: protects=a read that failed on the agent's side (sudo could not
    be spawned: a fork refused under a pids limit) lists the disk by name
    alone, never with a read_error; fails_when=the agent's own exception is
    reported as the disk's failed read (one fork failure would mark every
    disk of the host unreadable on the server); why_new=the except Exception
    path of get_storage_info was reached only by a Mock stderr that is not a
    string; seam=run_privileged; no_claim=what the server does with an
    entry carrying its name alone (no news, as before #252)."""

    def run(cmd, **_kwargs):
        if cmd[-1] == "--scan":
            return _proc(
                0,
                b"/dev/sda -d scsi # /dev/sda, SCSI device\n"
                b"/dev/sdb -d scsi # /dev/sdb, SCSI device\n",
            )
        if cmd[-1] == "/dev/sdb":
            if isinstance(sdb, Exception):
                raise sdb
            return sdb
        return _proc(0, SMARTCTL_AH_SAMSUNG_SSD)

    monkeypatch.setattr(smart_storage, "run_privileged", run)
    monkeypatch.setattr(smart_storage, "log", mock.Mock())

    health = smart_storage.smart_storage_health()

    assert [e["device"] for e in health] == ["sda", "sdb"]
    assert health[0]["smart_overall_health"] == "PASSED"
    assert health[1] == expected


@pytest.mark.parametrize(
    "sdb_read",
    [
        _timeout_error(),
        OSError(11, "Resource temporarily unavailable"),
        SATA_TWIN.replace(
            "self-assessment test result: PASSED",
            "self-assessment test result: UNKNOWN!",
        ),
    ],
    ids=["sdb read failed", "sdb not read", "sdb verdict unknown"],
)
def test_a_merged_disk_whose_sdx_read_failed_ships_the_controller_read(
    monkeypatch, sdb_read
):
    """Value: protects=a JBOD disk (#385) whose /dev/sdb read failed, or was
    not read at all (its entry is its name alone), but whose read through
    the controller worked ships that read's data, with no read_error: the
    disk was read; fails_when=the merged entry takes the failed /dev/sdb
    entry for a read (it has more than its name since #252) and reports a
    readable disk unreadable, without its temperature, or takes the bare
    /dev/sdb name for a read (the base choice keeps only its read_error
    test); why_new=#252 rewrote the base choice, and no other test reads
    the controller's data under a /dev/sdb entry with its name alone;
    seam=run_privileged; no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert [name for name, _ in host.run()] == JBOD_NAMES

    host.run(_jbod_reads(sdb=sdb_read))

    assert host.entries[1]["device"] == "sdb"
    assert host.entries[1]["temperature_celsius"] == 27
    assert host.entries[1]["smart_overall_health"] == "PASSED"
    assert "read_error" not in host.entries[1]


def test_a_merged_disk_read_through_neither_path_carries_the_failed_read(
    monkeypatch,
):
    """Value: protects=a JBOD disk (#385) whose /dev/sdb path was not read
    (an error of the agent's own) and whose read through the controller
    failed ships that failure's read_error under sdb, beside the remembered
    verdict; fails_when=the merged entry keeps the bare /dev/sdb name, and
    the server reads a disk no path could read as no news; why_new=#252,
    found by the ship coverage audit; seam=run_privileged; no_claim=none
    beyond protects."""
    host = _jbod_host(monkeypatch)
    assert [name for name, _ in host.run()] == JBOD_NAMES

    host.run(
        _jbod_reads(sdb=OSError(11, "Resource temporarily unavailable"), m0=READ_FAILED)
    )

    assert host.entries[1] == {
        "device": "sdb",
        "read_error": "no_smart_data",
        "smart_overall_health": "PASSED",
    }


def test_a_merged_disk_both_of_whose_reads_failed_keeps_what_one_read(
    monkeypatch,
):
    """Value: protects=a JBOD disk (#385) whose /dev/sdb read failed bare
    and whose read through the controller failed too but still printed data
    (UNKNOWN!, its temperature) ships that read: its read_error and its
    temperature, beside the remembered verdict; fails_when=the first failed
    path is taken whatever it holds and the temperature the controller read
    is dropped; why_new=the Codex review of #252; seam=run_privileged;
    no_claim=none beyond protects."""
    host = _jbod_host(monkeypatch)
    assert [name for name, _ in host.run()] == JBOD_NAMES

    unknown = SATA_TWIN.replace(
        "self-assessment test result: PASSED",
        "self-assessment test result: UNKNOWN!",
    )
    host.run(_jbod_reads(sdb=READ_FAILED, m0=unknown))

    assert host.entries[1]["device"] == "sdb"
    assert host.entries[1]["read_error"] == "no_smart_data"
    assert host.entries[1]["temperature_celsius"] == 27
    assert host.entries[1]["smart_overall_health"] == "PASSED"

    # The /dev/sdb read found the same drive and a data section, but nothing
    # in it: its entry carries device_type, still no measurement.
    bare = (
        unknown.split("=== START OF READ SMART DATA SECTION ===")[0]
        + "=== START OF READ SMART DATA SECTION ===\n"
        "SMART overall-health self-assessment test result: UNKNOWN!\n"
    )
    host.run(_jbod_reads(sdb=bare, m0=unknown))

    assert host.entries[1]["device"] == "sdb"
    assert host.entries[1]["read_error"] == "no_smart_data"
    assert host.entries[1]["temperature_celsius"] == 27


# --- Failed reads that printed a data section, signals, log noise --------

ATA_STATUS_FAILED = (
    SMARTCTL_74_BANNER + "=== START OF INFORMATION SECTION ===\n"
    "Device Model:     WDC WD40EFRX-68N32N0\n"
    "Serial Number:    WD-WCC7K0000000\n"
    "\n"
    "=== START OF READ SMART DATA SECTION ===\n"
    "SMART Status command failed: Input/output error\n"
    "SMART overall-health self-assessment test result: UNKNOWN!\n"
    "SMART Status, Attributes and Thresholds cannot be read.\n"
)
ATA_READ_DATA_FAILED = (
    SMARTCTL_74_BANNER + "=== START OF READ SMART DATA SECTION ===\n"
    "Read SMART Data failed: Input/output error\n"
    "194 Temperature_Celsius     0x0022   114   100   000    Old_age   Always"
    "       -       33\n"
)


@pytest.mark.parametrize(
    "returncode, stdout, expected",
    [
        (
            0x04 | 0x08,
            ATA_STATUS_FAILED,
            {"device": "sdb", "device_type": "ata", "read_error": "no_smart_data"},
        ),
        (
            0x04,
            ATA_READ_DATA_FAILED,
            {
                "device": "sdb",
                "device_type": "ata",
                "temperature_celsius": 33,
                "read_error": "no_smart_data",
            },
        ),
        (
            0x02,
            ATA_READ_DATA_FAILED,
            {
                "device": "sdb",
                "device_type": "ata",
                "temperature_celsius": 33,
                "read_error": "open_failed",
            },
        ),
        (
            0x04,
            ATA_READ_DATA_FAILED
            + "SMART overall-health self-assessment test result:   \n",
            {
                "device": "sdb",
                "device_type": "ata",
                "temperature_celsius": 33,
                "read_error": "no_smart_data",
            },
        ),
        (
            0,
            ATA_READ_DATA_FAILED,
            {"device": "sdb", "device_type": "ata", "temperature_celsius": 33},
        ),
    ],
    ids=[
        "unknown verdict",
        "command failed",
        "open failed",
        "blank verdict, command failed",
        "no verdict, exit 0",
    ],
)
def test_a_data_section_without_a_verdict_is_a_failed_read(
    monkeypatch, returncode, stdout, expected
):
    """Value: protects=a read that printed the SMART data section but no
    verdict (none, or a blank one), smartctl saying a command failed (exit
    bit 1, open_failed, or 2) or that it cannot read one (UNKNOWN!), ships
    read_error beside what it did read, never a verdict; one with no verdict and no failure bit ships as before;
    fails_when=a dying disk whose SMART status no longer reads ships without
    read_error (the server keeps its PASSED), or UNKNOWN! ships as a verdict
    and replaces a stored FAILED; why_new=the Codex review of #252;
    seam=run_privileged; no_claim=a capture from a dying drive (the lines
    are smartctl's ataprint.cpp strings)."""
    monkeypatch.setattr(
        smart_storage,
        "run_privileged",
        mock.Mock(return_value=_proc(returncode, stdout)),
    )
    monkeypatch.setattr(smart_storage, "log", mock.Mock())

    assert smart_storage.get_storage_info(_dev("/dev/sdb")) == expected


def test_a_read_a_signal_ended_is_not_a_failed_read(monkeypatch):
    """Value: protects=a smartctl a signal ended (a negative exit status, the
    OOM killer) ships the disk's name alone, an error of the agent's own;
    fails_when=the exit status bit mask is read off -9 and the disk ships
    open_failed or refused, blaming the disk or sudo; why_new=the Codex
    review of #252; seam=run_privileged; no_claim=none beyond protects."""
    monkeypatch.setattr(
        smart_storage,
        "run_privileged",
        mock.Mock(return_value=_proc(-9, SMARTCTL_74_BANNER)),
    )
    log = mock.Mock()
    monkeypatch.setattr(smart_storage, "log", log)

    assert smart_storage.get_storage_info(_dev("/dev/sdb")) is None
    assert "signal 9" in log.call_args.args[0]


def test_a_disk_failing_the_same_way_is_logged_at_error_once(monkeypatch):
    """Value: protects=a disk whose read fails the same way on every pass (a
    USB bridge smartctl cannot read, a refused argv, a timeout) is logged at
    error once, then at debug; a failure of another kind, or the next
    failure after a read that worked, is an error again; read_error ships
    on every pass; fails_when=such a disk writes an error line every pass
    for the life of the process, or a new outage after a recovery is logged
    at debug only; why_new=the specialist review of #252; seam=run_privileged;
    no_claim=none beyond protects."""
    answers = [
        _proc(1, NO_DEVICE_TYPE),
        _proc(1, NO_DEVICE_TYPE),
        _timeout_error(),
        _timeout_error(),
        _proc(0, SATA_TWIN),
        _proc(1, NO_DEVICE_TYPE),
    ]
    monkeypatch.setattr(smart_storage, "run_privileged", mock.Mock(side_effect=answers))
    log = mock.Mock()
    monkeypatch.setattr(smart_storage, "log", log)

    levels = []
    for _ in answers:
        log.reset_mock()
        smart_storage.get_storage_info(_dev("/dev/sdb"), deadline=None)
        levels.append(log.call_args.args[1] if log.called else None)

    assert levels == ["error", "debug", "error", "debug", None, "error"]
