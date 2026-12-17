import os
import re
import subprocess
import time
from unittest import mock
from unittest.mock import patch

import pytest

from fivenines_agent import cache as cache_mod
from fivenines_agent import smart_storage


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


REAL_SCSI_HOST = smart_storage._scsi_host


@pytest.fixture(autouse=True)
def _reset_disk_state(monkeypatch):
    """No disk or controller noted as slow or stalled by another test, and no
    /dev/sdX on a SCSI host (the test machine's own /sys is never read)."""
    for name in (
        "_stalled_controllers",
        "_slow_disks",
        "_timed_out",
        "_pass_controllers",
        "_identities",
    ):
        monkeypatch.setattr(smart_storage, name, {})
    for name in ("_pass_answered", "_pass_read"):
        monkeypatch.setattr(smart_storage, name, set())
    monkeypatch.setattr(smart_storage, "_pass_timed_out", [False])
    for name in ("_pass_earlier", "_tick_carry"):
        monkeypatch.setattr(smart_storage, name, {"timed_out": False, "read": set()})
    monkeypatch.setattr(smart_storage, "_scsi_host", lambda path: None)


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
    yield c


def _dev(path):
    """A disk smartctl --scan lists without a controller option."""
    return smart_storage.plain_device(path)


def _proc(returncode=0, stdout=""):
    proc = mock.Mock()
    proc.returncode = returncode
    proc.stdout = stdout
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
    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda: "smartctl 7.2")
    monkeypatch.setattr(
        smart_storage,
        "list_storage_devices",
        lambda: [_dev("/dev/sda"), _dev("/dev/sdb")],
    )
    monkeypatch.setattr(
        smart_storage,
        "get_storage_identification",
        lambda dev: {"device": dev.name},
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
    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda: "smartctl 7.2")
    monkeypatch.setattr(
        smart_storage,
        "list_storage_devices",
        lambda: [_dev("/dev/sda"), _dev("/dev/nvme0")],
    )
    monkeypatch.setattr(
        smart_storage,
        "get_storage_identification",
        lambda dev: {"device": dev.name},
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
    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda: "smartctl 7.2")
    monkeypatch.setattr(
        smart_storage, "list_storage_devices", lambda: [_dev("/dev/nvme0")]
    )
    monkeypatch.setattr(
        smart_storage,
        "get_storage_identification",
        lambda dev: {"device": dev.name},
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
    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda: None)
    list_devices = mock.Mock()
    monkeypatch.setattr(smart_storage, "list_storage_devices", list_devices)
    nvme_version = mock.Mock()
    monkeypatch.setattr(smart_storage, "get_nvme_cli_version", nvme_version)

    assert smart_storage.smart_storage_identification() == []
    list_devices.assert_not_called()
    nvme_version.assert_not_called()


def test_identification_no_devices_returns_empty(monkeypatch):
    """smartctl present but zero devices -> empty data, no nvme fetch."""
    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda: "smartctl 7.2")
    monkeypatch.setattr(smart_storage, "list_storage_devices", lambda: [])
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

    def fake_id(dev):
        calls.append(dev.path)
        return {"device": dev.name}

    with patch.multiple(
        smart_storage,
        get_smartctl_version=lambda: "7.0",
        get_nvme_cli_version=lambda: None,
        list_storage_devices=lambda: [_dev("/dev/sda")],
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
        lambda: [_dev("/dev/nvme0"), _dev("/dev/nvme1"), _dev("/dev/nvme2")],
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
        lambda: [_dev("/dev/sda"), _dev("/dev/sdb")],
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
    monkeypatch.setattr(smart_storage, "list_storage_devices", lambda: [])
    nvme_available = mock.Mock()
    monkeypatch.setattr(smart_storage, "nvme_cli_available", nvme_available)

    assert smart_storage.smart_storage_health() == []
    nvme_available.assert_not_called()


def test_health_happy_filters_none(monkeypatch):
    """A device whose info collection failed (None) is dropped from the payload."""

    def fake_info(dev, nvme_available=None):
        return None if dev.path == "/dev/sdb" else {"device": "sda"}

    with patch.multiple(
        smart_storage,
        list_storage_devices=lambda: [_dev("/dev/sda"), _dev("/dev/sdb")],
        get_storage_info=fake_info,
    ):
        assert smart_storage.smart_storage_health() == [{"device": "sda"}]


def test_health_cache_hit_skips_all_work(monkeypatch):
    """Fresh health cache (<60s) returns cached data without re-collecting."""
    smart_storage._cache._entries["health"] = (
        time.monotonic(),
        [{"device": "cached"}],
        60,
    )

    list_devices = mock.Mock()
    monkeypatch.setattr(smart_storage, "list_storage_devices", list_devices)

    assert smart_storage.smart_storage_health() == [{"device": "cached"}]
    list_devices.assert_not_called()


def test_health_cache_hit_within_ttl(clock):
    calls = []

    def fake_info(dev, nvme_available=None):
        calls.append(dev.path)
        return {"device": dev.name}

    with patch.multiple(
        smart_storage,
        list_storage_devices=lambda: [_dev("/dev/sda")],
        get_storage_info=fake_info,
    ):
        first = smart_storage.smart_storage_health()
        clock.t += 30  # inside 60s TTL
        second = smart_storage.smart_storage_health()

    assert first == second == [{"device": "sda"}]
    assert calls == ["/dev/sda"]  # computed exactly once


def test_health_recomputes_after_ttl(clock):
    calls = []

    def fake_info(dev, nvme_available=None):
        calls.append(dev.path)
        return {"device": dev.name}

    with patch.multiple(
        smart_storage,
        list_storage_devices=lambda: [_dev("/dev/sda")],
        get_storage_info=fake_info,
    ):
        smart_storage.smart_storage_health()
        clock.t += 60  # TTL elapsed
        smart_storage.smart_storage_health()

    assert calls == ["/dev/sda", "/dev/sda"]  # recomputed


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
        _dev("/dev/nvme0"), nvme_available=lambda: True
    )
    enhanced.assert_called_once_with("/dev/nvme0")
    assert res["device"] == "nvme0"
    assert res["device_type"] == "nvme"
    assert res["critical_warning"] == 12  # 0x0c, not silently zeroed
    assert res["percent_used"] == 5  # results.update(nvme_info) ran
    assert res["percentage_used"] == 95  # percentage_used write path ran

    # Probe says nvme-cli is not usable -> enhanced info is skipped, but the
    # smartctl-parsed fields are still present.
    enhanced.reset_mock()
    res2 = smart_storage.get_storage_info(
        _dev("/dev/nvme0"), nvme_available=lambda: False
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
    enhanced.assert_called_once_with("/dev/nvme12")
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
    """A timed-out data call degrades to a safe value instead of propagating."""

    def boom(*_a, **_k):
        raise smart_storage.subprocess.TimeoutExpired(cmd="smartctl", timeout=30)

    monkeypatch.setattr(smart_storage.subprocess, "run", boom)

    assert smart_storage.list_storage_devices() == []
    assert smart_storage.get_storage_info(_dev("/dev/sda")) is None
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
    # Wire names are spelled out. Row 9 pins TODAY's bug: SMART_ATTRIBUTE_NAMES
    # is shifted by one for ids 6-10 against smartmontools (9 is
    # Power_On_Hours, 10 Spin_Retry_Count), so power-on hours ship as
    # spin_retry_count (#229). A fix must change this line.
    assert info == {
        "device": "sda",
        "device_type": "ata",
        "smart_overall_health": "PASSED",
        "reallocated_sector_ct": 0,
        "spin_retry_count": 21567,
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
        _dev("/dev/nvme0"), nvme_available=lambda: True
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
        _dev("/dev/nvme0"), nvme_available=lambda: True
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
            lambda: smart_storage.get_nvme_enhanced_info("/dev/nvme0"),
            ["sudo", "-n", "nvme", "smart-log", "/dev/nvme0", "-o", "json"],
        ),
        (
            lambda: smart_storage.get_storage_identification(_dev("/dev/sda")),
            ["sudo", "-n", "smartctl", "-i", "/dev/sda"],
        ),
    ],
    ids=["scan", "nvme-smart-log", "identification"],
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
    no device_type at all (as for an ATA drive in the same case)."""
    info, _ = _run_sas(
        monkeypatch,
        SMARTCTL_74_BANNER + "=== START OF INFORMATION SECTION ===\n"
        "Vendor:               SEAGATE\n"
        "Product:              ST4000NM0025\n",
    )

    assert info == {"device": "sdc"}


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
    monkeypatch.setattr(smart_storage, "nvme_cli_available", lambda: False)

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

    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda: "smartctl 7.1")
    monkeypatch.setattr(smart_storage, "get_nvme_cli_version", lambda: None)
    identification = smart_storage.smart_storage_identification()
    # smartctl exits 2 for the virtual disk, which the identification read
    # (check=True) leaves out, as before #376.
    assert [entry["device"] for entry in identification] == [
        "bus0-megaraid0",
        "bus0-megaraid1",
        "nvme0",
        "nvme1",
    ]
    assert identification[0]["device_model"] == "MTFDDAK480TDS"


def _read_target(cmd):
    """The disk a smartctl read names: its path, after its -d option if any."""
    if cmd[-3] == "-d":
        return f"{cmd[-2]} {cmd[-1]}"
    return cmd[-1]


def _host(monkeypatch, scan, answer, hosts=None):
    """A host whose smartctl --scan prints scan and whose read of each disk
    is answer(target): a CompletedProcess-like mock, or an exception to raise.
    hosts maps a /dev/sdX to the SCSI host sysfs puts it on (none otherwise).
    Returns the list of the targets read, in order, and the lines logged."""
    reads = []
    monkeypatch.setattr(smart_storage, "_scsi_host", (hosts or {}).get)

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
    monkeypatch.setattr(smart_storage, "get_smartctl_version", lambda: "smartctl 7.1")
    return reads, logged


STALL_SCAN = (
    "/dev/sda -d scsi # /dev/sda, SCSI device\n"
    "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    "/dev/bus/0 -d megaraid,1 # /dev/bus/0 [megaraid_disk_01], SCSI device\n"
    "/dev/bus/0 -d megaraid,2 # /dev/bus/0 [megaraid_disk_02], SCSI device\n"
    "/dev/bus/1 -d megaraid,0 # /dev/bus/1 [megaraid_disk_00], SCSI device\n"
)


def _stalled_bus0(target):
    if target.endswith("/dev/bus/0"):
        return subprocess.TimeoutExpired(["smartctl"], 30)
    if target.endswith("/dev/bus/1"):
        return _proc(0, _megaraid_output("sas_hdd_megaraid.out"))
    return _proc(2, PERC_VIRTUAL_DISK)


def test_a_controller_that_stops_answering_costs_one_read(monkeypatch, clock):
    """Value: protects=one timed-out read through /dev/bus/H stops the reads
    through every controller for the pass, and those of the other disks
    behind H for CONTROLLER_STALL_BACKOFF, health and identification alike;
    fails_when=each disk behind a stalled controller waits its own 30s + 2s
    timeout (24 disks: past WatchdogSec=90);
    why_new=new behaviour; seam=none; no_claim=a real controller stall (the
    timeout is raised by a mock)."""
    monkeypatch.setattr(smart_storage, "time", clock)
    reads, logged = _host(monkeypatch, STALL_SCAN, _stalled_bus0)

    health = smart_storage._compute_storage_health()

    assert reads == ["/dev/sda", "megaraid,0 /dev/bus/0"]
    assert [entry["device"] for entry in health] == ["sda"]
    stalls = [m for level, m in logged if "did not answer in time" in m]
    assert stalls == [
        "smartctl: /dev/bus/0 did not answer in time: the disks behind it"
        " are not read for 120s"
    ]
    assert ("error", stalls[0]) in logged

    # The identification pass of the same minute does not read them either.
    clock.t += 60
    reads.clear()
    smart_storage._compute_storage_identification()
    assert reads == ["/dev/sda", "megaraid,0 /dev/bus/1"]

    # Once the backoff has passed, one read tells whether it answers again:
    # the read of another disk than the one that timed out.
    clock.t += smart_storage.CONTROLLER_STALL_BACKOFF - 60 + 1
    reads.clear()
    smart_storage._compute_storage_health()
    assert reads == ["/dev/sda", "megaraid,1 /dev/bus/0"]


def test_an_identification_read_that_times_out_stops_the_health_reads(
    monkeypatch, clock
):
    """Value: protects=the identification pass, which can reach a stalled
    controller first (at start, or every 600s when its cache expires), marks
    it as the health pass does; fails_when=only the health read trips the
    breaker, so the identification pass waits 30s + 2s for each disk behind
    the controller; why_new=every other stall test times out in the health
    pass first; seam=none; no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    reads, _logged = _host(monkeypatch, STALL_SCAN, _stalled_bus0)

    smart_storage._compute_storage_identification()
    assert reads == ["/dev/sda", "megaraid,0 /dev/bus/0"]

    # The health pass of the same tick reads through no controller...
    reads.clear()
    smart_storage._compute_storage_health()
    assert reads == ["/dev/sda"]

    # ...and the next one through every controller but the stalled one.
    clock.t += 60
    reads.clear()
    smart_storage._compute_storage_health()
    assert reads == ["/dev/sda", "megaraid,0 /dev/bus/1"]


def test_a_controller_that_answers_again_is_read_whole(monkeypatch, clock):
    """Value: protects=after the backoff, a controller that answers has every
    disk behind it read again; fails_when=the stall mark is never cleared, or
    is checked against the wrong clock; why_new=new behaviour; seam=none;
    no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    stalled = {"bus0": True}

    def answer(target):
        if target.endswith("/dev/bus/0") and stalled["bus0"]:
            return subprocess.TimeoutExpired(["smartctl"], 30)
        return _stalled_bus0(target.replace("/dev/bus/0", "/dev/bus/1"))

    reads, _logged = _host(monkeypatch, STALL_SCAN, answer)
    smart_storage._compute_storage_health()
    stalled["bus0"] = False
    clock.t += smart_storage.CONTROLLER_STALL_BACKOFF
    reads.clear()

    health = smart_storage._compute_storage_health()

    assert [entry["device"] for entry in health] == [
        "sda",
        "bus0-megaraid0",
        "bus0-megaraid1",
        "bus0-megaraid2",
        "bus1-megaraid0",
    ]
    assert smart_storage._stalled_controllers == {}


def test_a_disk_off_any_controller_that_times_out_stops_no_other_read(
    monkeypatch, clock
):
    """Value: protects=a timed-out read of a disk read by its path leaves the
    other disks, and its own next read, as before #376; fails_when=the
    breaker keys on any timeout, so one slow /dev/sdX would hide other disks;
    why_new=new behaviour; seam=none; no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    scan = "/dev/sda -d scsi # /dev/sda, SCSI device\n/dev/sdb -d scsi # /dev/sdb, SCSI device\n"

    def answer(target):
        if target == "/dev/sda":
            return subprocess.TimeoutExpired(["smartctl"], 30)
        return _proc(0, _megaraid_output("sata_ssd_perc_h730p.out"))

    reads, logged = _host(monkeypatch, scan, answer)
    assert [e["device"] for e in smart_storage._compute_storage_health()] == ["sdb"]
    smart_storage._compute_storage_health()

    assert reads == ["/dev/sda", "/dev/sdb", "/dev/sda", "/dev/sdb"]
    assert smart_storage._stalled_controllers == {}
    assert not [m for _level, m in logged if "did not answer in time" in m]


def test_a_controller_read_that_fails_otherwise_stops_no_other_read(monkeypatch, clock):
    """Value: protects=only a timeout trips the breaker: a read behind the
    controller that fails otherwise (sudo refusal, a crash) leaves the other
    disks behind it read; fails_when=any failure marks the controller
    stalled; why_new=new behaviour; seam=none; no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)

    def answer(target):
        if target == "megaraid,0 /dev/bus/0":
            return OSError("sudo: a password is required")
        return _stalled_bus0(target.replace("/dev/bus/0", "/dev/bus/1"))

    reads, _logged = _host(monkeypatch, STALL_SCAN, answer)

    health = smart_storage._compute_storage_health()

    assert [entry["device"] for entry in health] == [
        "sda",
        "bus0-megaraid1",
        "bus0-megaraid2",
        "bus1-megaraid0",
    ]
    assert smart_storage._stalled_controllers == {}


JBOD_HOSTS = {"/dev/sdb": "0", "/dev/sdc": "0"}

JBOD_SCAN = (
    "/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
    "/dev/sdc -d scsi # /dev/sdc, SCSI device\n"
    "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    "/dev/bus/0 -d megaraid,1 # /dev/bus/0 [megaraid_disk_01], SCSI device\n"
    "/dev/bus/0 -d megaraid,2 # /dev/bus/0 [megaraid_disk_02], SCSI device\n"
)


def _jbod(target):
    """sdb is the SATA SSD behind megaraid,0, sdc the SAS disk behind
    megaraid,1 (the same serial numbers); megaraid,2 is in a RAID volume."""
    if target in ("/dev/sdb", "megaraid,0 /dev/bus/0"):
        return _proc(0, _megaraid_output("sata_ssd_perc_h730p.out"))
    if target in ("/dev/sdc", "megaraid,1 /dev/bus/0"):
        return _proc(0, _megaraid_output("sas_hdd_megaraid.out"))
    return _proc(0, _megaraid_output("sas_ssd_megaraid.out"))


@pytest.mark.parametrize(
    "compute",
    [
        smart_storage._compute_storage_health,
        smart_storage._compute_storage_identification,
    ],
)
def test_a_disk_passed_through_to_the_system_is_reported_once(monkeypatch, compute):
    """Value: protects=a JBOD/HBA disk listed both as /dev/sdX and behind the
    controller ships one entry, under its /dev/sdX name (ATA and SCSI serial
    spellings); fails_when=both entries ship (two disks, two alerts when it
    fails), or the plain one is dropped; why_new=new behaviour; seam=none;
    no_claim=a real JBOD scan (built from the PERC captures: smartd's
    "same identity" check is what shows smartctl lists such a disk twice)."""
    _host(monkeypatch, JBOD_SCAN, _jbod, JBOD_HOSTS)

    entries = compute()

    assert [entry["device"] for entry in entries] == ["sdb", "sdc", "bus0-megaraid2"]


@pytest.mark.parametrize(
    "sdb, expected",
    [
        # sdb's read printed no serial number: nothing tells it is the same disk.
        (_proc(2, PERC_VIRTUAL_DISK), ["sdb", "bus0-megaraid0"]),
        # sdb's read failed: the disk behind the controller is its only entry.
        (RuntimeError("smartctl crashed"), ["bus0-megaraid0"]),
        # Another disk: another serial number.
        (_proc(0, _megaraid_output("sas_hdd_megaraid.out")), ["sdb", "bus0-megaraid0"]),
    ],
)
def test_a_disk_behind_the_controller_is_kept_unless_proven_the_same(
    monkeypatch, sdb, expected
):
    """Value: protects=the MegaRAID entry is left out only when a disk read by
    its path printed the same serial number; fails_when=a missing or failed
    plain read hides the disk behind the controller; why_new=new behaviour;
    seam=none; no_claim=none beyond protects."""
    scan = (
        "/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
        "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    )

    def answer(target):
        if target == "/dev/sdb":
            return sdb
        return _proc(0, _megaraid_output("sata_ssd_perc_h730p.out"))

    _host(monkeypatch, scan, answer, JBOD_HOSTS)

    health = smart_storage._compute_storage_health()

    assert [entry["device"] for entry in health] == expected


def test_a_serial_number_counts_for_the_pass_that_read_it(monkeypatch):
    """Value: protects=each pass compares the identities its own reads
    printed; fails_when=a serial number from an earlier pass leaves out a
    disk behind the controller (a replaced disk whose read prints none);
    why_new=new behaviour; seam=none; no_claim=none beyond protects."""
    scan = (
        "/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
        "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    )
    serial = {"printed": True}

    def answer(target):
        out = _megaraid_output("sata_ssd_perc_h730p.out")
        if target != "/dev/sdb" and not serial["printed"]:
            out = out.replace("Serial Number:    TESTSERIAL000001\n", "")
            out = out.replace("LU WWN Device Id: 5 00a075 000000001\n", "")
        return _proc(0, out)

    _host(monkeypatch, scan, answer, JBOD_HOSTS)
    assert [e["device"] for e in smart_storage._compute_storage_health()] == ["sdb"]
    serial["printed"] = False

    health = smart_storage._compute_storage_health()

    assert [entry["device"] for entry in health] == ["sdb", "bus0-megaraid0"]


BUS0_SCAN = (
    "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    "/dev/bus/0 -d megaraid,1 # /dev/bus/0 [megaraid_disk_01], SCSI device\n"
    "/dev/bus/0 -d megaraid,2 # /dev/bus/0 [megaraid_disk_02], SCSI device\n"
)

FAILED_SATA_SSD = _megaraid_output("sata_ssd_perc_h730p.out").replace(
    "test result: PASSED", "test result: FAILED!"
)


def _one_disk_never_answers(slow, verdicts=None):
    """Every disk on bus 0 answers but slow, which times out; verdicts maps a
    target to the output it answers (the PASSED SATA SSD otherwise)."""

    def answer(target):
        if target == slow:
            return subprocess.TimeoutExpired(["smartctl"], 30)
        return _proc(
            0, (verdicts or {}).get(target, _megaraid_output("sata_ssd_perc_h730p.out"))
        )

    return answer


def test_a_slow_disk_on_an_answering_controller_hides_no_other_disk(monkeypatch, clock):
    """Value: protects=a disk that times out while its controller answered
    other reads is the only one left out, for CONTROLLER_STALL_BACKOFF, and is
    read after the others once it is retried; fails_when=one dying drive in
    error recovery makes the whole controller read as stalled, so the healthy
    disks behind it go unreported for as long as it stays slow; why_new=pass-2
    review finding (red team, Codex); seam=none; no_claim=none beyond
    protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    reads, logged = _host(
        monkeypatch, BUS0_SCAN, _one_disk_never_answers("megaraid,1 /dev/bus/0")
    )

    first = smart_storage._compute_storage_health()
    # The pass stops reading through the controller at its first timeout.
    assert reads == ["megaraid,0 /dev/bus/0", "megaraid,1 /dev/bus/0"]
    assert [entry["device"] for entry in first] == ["bus0-megaraid0"]
    assert (
        "error",
        "smartctl: bus0-megaraid1 did not answer in time while /dev/bus/0"
        " answered other reads: it is not read for 120s",
    ) in logged
    assert smart_storage._stalled_controllers == {}

    clock.t += 60
    reads.clear()
    second = smart_storage._compute_storage_health()
    assert reads == ["megaraid,0 /dev/bus/0", "megaraid,2 /dev/bus/0"]
    assert [entry["device"] for entry in second] == ["bus0-megaraid0", "bus0-megaraid2"]

    clock.t += smart_storage.CONTROLLER_STALL_BACKOFF
    reads.clear()
    smart_storage._compute_storage_health()
    assert reads == [
        "megaraid,0 /dev/bus/0",
        "megaraid,2 /dev/bus/0",
        "megaraid,1 /dev/bus/0",
    ]


def test_a_slow_disk_that_answers_again_is_read_in_its_place(monkeypatch, clock):
    """Value: protects=a disk that timed out and then answers is read in scan
    order again; fails_when=it stays at the end for good, behind every disk
    its controller reads; why_new=pass-2 review fix; seam=none; no_claim=none
    beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    slow = {"on": True}
    healthy = _one_disk_never_answers(None)

    def answer(target):
        if slow["on"] and target == "megaraid,0 /dev/bus/0":
            return subprocess.TimeoutExpired(["smartctl"], 30)
        return healthy(target)

    reads, _logged = _host(monkeypatch, BUS0_SCAN, answer)
    smart_storage._compute_storage_health()
    slow["on"] = False
    clock.t += smart_storage.CONTROLLER_STALL_BACKOFF
    smart_storage._compute_storage_health()
    clock.t += 60
    reads.clear()

    smart_storage._compute_storage_health()

    assert reads == [
        "megaraid,0 /dev/bus/0",
        "megaraid,1 /dev/bus/0",
        "megaraid,2 /dev/bus/0",
    ]


def test_a_read_smartctl_answered_with_an_error_counts_as_an_answer(monkeypatch, clock):
    """Value: protects=a controller that answered a read with an error (the
    identification read raises on a non-zero exit) is not taken for stalled
    when another disk behind it then times out; fails_when=only a clean
    answer counts, so one dying disk next to a disk smartctl cannot read
    stops every read through the controller; why_new=pass-2 review fix;
    seam=none; no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    slow = _one_disk_never_answers("megaraid,1 /dev/bus/0")

    def answer(target):
        if target == "megaraid,0 /dev/bus/0":
            return subprocess.CalledProcessError(2, ["smartctl"], PERC_VIRTUAL_DISK)
        return slow(target)

    _host(monkeypatch, BUS0_SCAN, answer)

    smart_storage._compute_storage_identification()

    assert smart_storage._stalled_controllers == {}
    assert list(smart_storage._slow_disks) == [
        smart_storage.parse_scan_line("/dev/bus/0 -d megaraid,1")
    ]


def test_a_slow_first_disk_does_not_hide_a_failing_one_for_good(monkeypatch, clock):
    """Value: protects=when the first disk behind a controller never answers,
    the retry after the backoff reads the others first, so a FAILED verdict
    behind it reaches the server; fails_when=the retry reads the slow disk
    first again and takes the controller for stalled every time (Codex
    reproduced 7 retries over 912s that never read the failing disk);
    why_new=pass-2 review finding; seam=none; no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    answer = _one_disk_never_answers(
        "megaraid,0 /dev/bus/0", {"megaraid,1 /dev/bus/0": FAILED_SATA_SSD}
    )
    reads, _logged = _host(monkeypatch, BUS0_SCAN, answer)

    assert smart_storage._compute_storage_health() == []
    assert reads == ["megaraid,0 /dev/bus/0"]
    assert "/dev/bus/0" in smart_storage._stalled_controllers

    clock.t += smart_storage.CONTROLLER_STALL_BACKOFF
    reads.clear()
    health = smart_storage._compute_storage_health()

    assert reads == [
        "megaraid,1 /dev/bus/0",
        "megaraid,2 /dev/bus/0",
        "megaraid,0 /dev/bus/0",
    ]
    assert [(e["device"], e["smart_overall_health"]) for e in health] == [
        ("bus0-megaraid1", "FAILED!"),
        ("bus0-megaraid2", "PASSED"),
    ]
    # The controller answered: only the slow disk is left out now.
    assert "/dev/bus/0" not in smart_storage._stalled_controllers
    clock.t += 60
    reads.clear()
    smart_storage._compute_storage_health()
    assert reads == ["megaraid,1 /dev/bus/0", "megaraid,2 /dev/bus/0"]


def test_a_dying_disk_passed_through_costs_one_timeout_a_pass(monkeypatch, clock):
    """Value: protects=a passed-through disk read both as /dev/sdX and behind
    its controller, which times out on both paths, costs at most one timed-out
    read per pass, and the tick that reads identification and health together
    one; fails_when=the /dev/sdX on the controller's SCSI host is not counted
    as behind it, so the start-up tick waits 32s three times (sdb, its
    MegaRAID path, sdb again: 96s, past WatchdogSec=90, Codex's finding);
    why_new=pass-2 review finding; seam=none; no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)

    def answer(target):
        if target in ("/dev/sdb", "megaraid,0 /dev/bus/0"):
            return subprocess.TimeoutExpired(["smartctl"], 30)
        return _jbod(target)

    reads, _logged = _host(monkeypatch, JBOD_SCAN, answer, JBOD_HOSTS)
    timeouts = []
    for _tick in range(8):
        smart_storage.smart_storage_identification()
        smart_storage.smart_storage_health()
        timeouts.append(sum(r in ("/dev/sdb", "megaraid,0 /dev/bus/0") for r in reads))
        reads.clear()
        clock.t += 60

    assert max(timeouts) == 1
    # The other disks keep being read, and identified once the
    # identification cached at the start-up stall expires.
    health = smart_storage._compute_storage_health()
    assert [entry["device"] for entry in health] == ["sdc", "bus0-megaraid2"]
    clock.t += 600 - 8 * 60
    identification = smart_storage.smart_storage_identification()
    assert [entry["device"] for entry in identification] == ["sdc", "bus0-megaraid2"]


@pytest.mark.parametrize(
    "plain",
    [
        # The same SAS SSD read both ways: no serial number, its world wide name.
        _megaraid_output("sas_ssd_megaraid.out"),
        # A SATA SSD read through a SCSI translation layer by its path: its
        # world wide name in the SCSI words.
        _megaraid_output("sas_ssd_megaraid.out").replace(
            "0x5002538000000003", "0x500a075000000001"
        ),
    ],
)
def test_a_disk_with_no_serial_number_is_known_by_its_world_wide_name(
    monkeypatch, plain
):
    """Value: protects=a passed-through disk whose reads print no serial
    number is still reported once, matched on its LU WWN (ATA) / Logical Unit
    id (SCSI); fails_when=the real Samsung SAS SSD capture, which prints no
    serial, ships twice (Codex replayed it); why_new=pass-2 review finding;
    seam=none; no_claim=none beyond protects."""
    scan = (
        "/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
        "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    )
    behind = (
        _megaraid_output("sas_ssd_megaraid.out")
        if "0x5002538000000003" in plain
        else _megaraid_output("sata_ssd_perc_h730p.out").replace(
            "Serial Number:    TESTSERIAL000001\n", ""
        )
    )

    _host(
        monkeypatch,
        scan,
        lambda t: _proc(0, plain if t == "/dev/sdb" else behind),
        JBOD_HOSTS,
    )

    health = smart_storage._compute_storage_health()

    assert [entry["device"] for entry in health] == ["sdb"]


@pytest.mark.parametrize(
    "hosts, scan_extra",
    [
        # sdb is on no SCSI host sysfs shows (an NVMe namespace, a USB disk).
        ({}, ""),
        # sdb is on another MegaRAID controller.
        (
            {"/dev/sdb": "1"},
            "/dev/bus/1 -d megaraid,0 # /dev/bus/1 [megaraid_disk_00], SCSI device\n",
        ),
    ],
)
def test_a_serial_number_on_another_controller_proves_nothing(
    monkeypatch, hosts, scan_extra
):
    """Value: protects=only a disk on the same controller can stand for a
    MegaRAID entry; fails_when=an unrelated disk printing the same (or a
    placeholder) serial number hides a FAILED disk behind the controller
    (Codex reproduced it with /dev/nvme0); why_new=pass-2 review finding;
    seam=none; no_claim=none beyond protects."""
    scan = (
        "/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
        "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
        + scan_extra
    )

    def answer(target):
        if target == "megaraid,0 /dev/bus/0":
            return _proc(0, FAILED_SATA_SSD)
        return _proc(0, _megaraid_output("sata_ssd_perc_h730p.out"))

    _host(monkeypatch, scan, answer, hosts)

    health = smart_storage._compute_storage_health()

    assert ("bus0-megaraid0", "FAILED!") in [
        (e["device"], e["smart_overall_health"]) for e in health
    ]


def test_a_verdict_only_the_controller_read_found_is_kept(monkeypatch):
    """Value: protects=when the path read of a passed-through disk printed its
    identity but no SMART data, the entry under its /dev/sdX name carries
    what the read through the controller found, a FAILED verdict included;
    fails_when=the MegaRAID entry is dropped whole and the only failure
    verdict with it (Codex's finding); why_new=pass-2 review finding;
    seam=none; no_claim=a real path read that stops after its information
    section (built by cutting the capture there)."""
    scan = (
        "/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
        "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    )
    info_only = _megaraid_output("sata_ssd_perc_h730p.out").split(
        "=== START OF READ SMART DATA SECTION ==="
    )[0]

    _host(
        monkeypatch,
        scan,
        lambda t: _proc(0, info_only if t == "/dev/sdb" else FAILED_SATA_SSD),
        JBOD_HOSTS,
    )

    health = smart_storage._compute_storage_health()

    assert [(e["device"], e["smart_overall_health"]) for e in health] == [
        ("sdb", "FAILED!")
    ]
    assert health[0]["temperature_celsius"] == 27


def test_a_timeout_in_identification_holds_for_the_health_pass_of_its_tick(
    monkeypatch, clock
):
    """Value: protects=the health pass right after an identification pass
    that timed out reads, through any controller, only the disks that
    identification just read (a FAILED one included), and a later health
    pass, or one after a cached identification, reads them all;
    fails_when=a tick waits on a second timeout (the other path of a dying
    passed-through disk, another stalled controller), a FAILED disk read
    seconds earlier is left out of health (the fresh reviewer's B1), or the
    hold outlives its tick; why_new=off-panel review finding; seam=none;
    no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    scan = BUS0_SCAN + (
        "/dev/bus/1 -d megaraid,0 # /dev/bus/1 [megaraid_disk_00], SCSI device\n"
    )
    answer = _one_disk_never_answers(
        "megaraid,1 /dev/bus/0", {"megaraid,0 /dev/bus/0": FAILED_SATA_SSD}
    )
    reads, _logged = _host(monkeypatch, scan, answer)

    smart_storage._compute_storage_identification()
    assert reads == ["megaraid,0 /dev/bus/0", "megaraid,1 /dev/bus/0"]
    reads.clear()
    health = smart_storage._compute_storage_health()

    assert reads == ["megaraid,0 /dev/bus/0"]
    assert [(e["device"], e["smart_overall_health"]) for e in health] == [
        ("bus0-megaraid0", "FAILED!")
    ]

    # The next tick (identification cached): every disk but the slow one.
    clock.t += 60
    reads.clear()
    smart_storage._compute_storage_health()
    assert reads == [
        "megaraid,0 /dev/bus/0",
        "megaraid,2 /dev/bus/0",
        "megaraid,0 /dev/bus/1",
    ]


def test_a_timeout_ends_the_reads_through_every_controller(monkeypatch, clock):
    """Value: protects=once a read through one controller timed out, no read
    through another starts in that pass, so stalled controllers cost one
    timeout per pass, not one each; fails_when=three stalled controllers cost
    96s in one identification pass (both reviewers' finding); why_new=off-panel
    review finding; seam=none; no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    scan = "".join(
        f"/dev/bus/{h} -d megaraid,0 # /dev/bus/{h} [megaraid_disk_00], SCSI device\n"
        for h in range(3)
    )
    reads, _logged = _host(
        monkeypatch, scan, lambda t: subprocess.TimeoutExpired(["smartctl"], 30)
    )

    smart_storage._compute_storage_identification()
    smart_storage._compute_storage_health()

    assert reads == ["megaraid,0 /dev/bus/0"]
    # The next passes reach the other controllers, one timeout at a time.
    clock.t += 60
    reads.clear()
    smart_storage._compute_storage_health()
    assert reads == ["megaraid,0 /dev/bus/1"]


def test_two_slow_disks_do_not_keep_a_third_unread(monkeypatch, clock):
    """Value: protects=disks whose reads timed out are retried the one that
    timed out longest ago first, so a disk that timed out once and recovered
    is read again even while another keeps timing out first; fails_when=two
    suspects keep their scan order, the first stalls the controller at every
    retry and the recovered FAILED disk behind it is never read again (Codex
    reproduced 6 retries over 1260s); why_new=off-panel review finding;
    seam=none; no_claim=none beyond protects."""
    monkeypatch.setattr(smart_storage, "time", clock)
    scan = (
        "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
        "/dev/bus/0 -d megaraid,1 # /dev/bus/0 [megaraid_disk_01], SCSI device\n"
    )
    hung = {"megaraid,0 /dev/bus/0", "megaraid,1 /dev/bus/0"}

    def answer(target):
        if target in hung:
            return subprocess.TimeoutExpired(["smartctl"], 30)
        return _proc(0, FAILED_SATA_SSD)

    reads, _logged = _host(monkeypatch, scan, answer)
    smart_storage._compute_storage_health()  # disk 0 times out first
    clock.t += smart_storage.CONTROLLER_STALL_BACKOFF
    smart_storage._compute_storage_health()  # disk 1, read first, times out
    hung.discard("megaraid,1 /dev/bus/0")
    seen = []
    for _tick in range(6):
        clock.t += smart_storage.CONTROLLER_STALL_BACKOFF
        seen += [e["device"] for e in smart_storage._compute_storage_health()]

    assert "bus0-megaraid1" in seen


def _sata(serial="TESTSERIAL000001", wwn="5 00a075 000000001", verdict="PASSED"):
    """The PERC SATA SSD capture with its identity and verdict replaced."""
    return (
        _megaraid_output("sata_ssd_perc_h730p.out")
        .replace("TESTSERIAL000001", serial)
        .replace("5 00a075 000000001", wwn)
        .replace("test result: PASSED", f"test result: {verdict}")
    )


@pytest.mark.parametrize("failed", ["/dev/sdb", "megaraid,0 /dev/bus/0"])
def test_a_failure_either_path_reads_is_the_disk_s_verdict(monkeypatch, failed):
    """Value: protects=when the read by path says PASSED and the read through
    the controller says FAILED for the same disk, its entry says FAILED;
    fails_when=the merge keeps the path read's verdict and the failure never
    reaches the server (both off-panel reviewers); why_new=off-panel review
    finding; seam=none; no_claim=none beyond protects."""
    scan = (
        "/dev/sdb -d scsi # /dev/sdb, SCSI device\n"
        "/dev/bus/0 -d megaraid,0 # /dev/bus/0 [megaraid_disk_00], SCSI device\n"
    )
    _host(
        monkeypatch,
        scan,
        lambda t: _proc(0, _sata(verdict="FAILED!") if t == failed else _sata()),
        JBOD_HOSTS,
    )

    health = smart_storage._compute_storage_health()

    assert [(e["device"], e["smart_overall_health"]) for e in health] == [
        ("sdb", "FAILED!")
    ]


@pytest.mark.parametrize(
    "outputs, expected",
    [
        # A placeholder serial number shared by two drives behind the
        # controller: only the world wide name tells sdb's twin.
        (
            {
                "/dev/sdb": _sata("PLACEHOLDER", "5 00a075 000000001"),
                "megaraid,0 /dev/bus/0": _sata("PLACEHOLDER", "5 00a075 000000001"),
                "megaraid,1 /dev/bus/0": _sata(
                    "PLACEHOLDER", "5 00a075 000000002", "FAILED!"
                ),
            },
            [("sdb", "PASSED"), ("bus0-megaraid1", "FAILED!")],
        ),
        # The same serial number, another world wide name: another drive.
        (
            {
                "/dev/sdb": _sata("SAME", "5 00a075 000000001"),
                "megaraid,0 /dev/bus/0": _sata("SAME", "5 00a075 000000002", "FAILED!"),
                "megaraid,1 /dev/bus/0": _sata("OTHER", "5 00a075 000000003"),
            },
            [
                ("sdb", "PASSED"),
                ("bus0-megaraid0", "FAILED!"),
                ("bus0-megaraid1", "PASSED"),
            ],
        ),
        # Two drives read by path print the serial number megaraid,0 does.
        (
            {
                "/dev/sdb": _sata("SAME", "5 00a075 000000001"),
                "/dev/sdc": _sata("SAME", "5 00a075 000000002"),
                "megaraid,0 /dev/bus/0": _sata("SAME", "", "FAILED!"),
                "megaraid,1 /dev/bus/0": _sata("OTHER", "5 00a075 000000003"),
            },
            [
                ("sdb", "PASSED"),
                ("sdc", "PASSED"),
                ("bus0-megaraid0", "FAILED!"),
                ("bus0-megaraid1", "PASSED"),
            ],
        ),
        # Two drives behind the controller print the serial number sdb does
        # and no world wide name.
        (
            {
                "/dev/sdb": _sata("SAME", ""),
                "megaraid,0 /dev/bus/0": _sata("SAME", ""),
                "megaraid,1 /dev/bus/0": _sata("SAME", "", "FAILED!"),
            },
            [
                ("sdb", "PASSED"),
                ("bus0-megaraid0", "PASSED"),
                ("bus0-megaraid1", "FAILED!"),
            ],
        ),
        # megaraid,0's serial number names sdb and its world wide name sdc.
        (
            {
                "/dev/sdb": _sata("SAME", ""),
                "/dev/sdc": _sata("OTHER", "5 00a075 000000009"),
                "megaraid,0 /dev/bus/0": _sata("SAME", "5 00a075 000000009", "FAILED!"),
            },
            [("sdb", "PASSED"), ("sdc", "PASSED"), ("bus0-megaraid0", "FAILED!")],
        ),
    ],
)
def test_an_identity_two_drives_share_proves_nothing(monkeypatch, outputs, expected):
    """Value: protects=a MegaRAID entry is merged into a /dev/sdX only on an
    identity each side alone printed on the controller, and never against a
    differing world wide name; fails_when=a placeholder serial number folds a
    distinct FAILED drive into a healthy one (Codex reproduced it);
    why_new=off-panel review finding; seam=none; no_claim=none beyond
    protects."""
    scan = "".join(
        (
            f"{t.split()[-1]} -d {t.split()[0]} # x, SCSI device\n"
            if " " in t
            else f"{t} -d scsi # {t}, SCSI device\n"
        )
        for t in outputs
    )
    _host(
        monkeypatch,
        scan,
        lambda t: _proc(0, outputs[t]),
        {"/dev/sdb": "0", "/dev/sdc": "0"},
    )

    health = smart_storage._compute_storage_health()

    assert [(e["device"], e["smart_overall_health"]) for e in health] == expected


def test_a_disk_is_on_the_controller_its_scsi_host_is(monkeypatch):
    """Value: protects=a /dev/sdX is read as behind /dev/bus/<H> exactly when
    sysfs puts it on SCSI host H and the scan lists that controller;
    fails_when=a disk on another host, or one sysfs does not place, is taken
    for one behind the controller; why_new=new behaviour; seam=none;
    no_claim=a real sysfs (realpath is mocked)."""
    links = {
        "/sys/block/sdb/device": (
            "/sys/devices/pci0000:00/0000:00:02.0/0000:03:00.0/host0/target0:0:8/0:0:8:0"
        ),
        "/sys/block/sdc/device": (
            "/sys/devices/pci0000:00/0000:00:1f.2/ata1/host3/target3:0:0/3:0:0:0"
        ),
    }
    monkeypatch.setattr(smart_storage, "_scsi_host", REAL_SCSI_HOST)
    monkeypatch.setattr(
        smart_storage.os.path, "realpath", lambda path: links.get(path, path)
    )
    devices = [
        smart_storage.plain_device("/dev/sdb"),
        smart_storage.plain_device("/dev/sdc"),
        smart_storage.plain_device("/dev/nvme0"),
        smart_storage.parse_scan_line("/dev/bus/0 -d megaraid,0"),
    ]

    smart_storage._begin_pass(devices)

    assert smart_storage._pass_controllers == {
        devices[0]: "/dev/bus/0",
        devices[3]: "/dev/bus/0",
    }
    # With no controller listed, sysfs is not read at all.
    monkeypatch.setattr(smart_storage.os.path, "realpath", None)
    smart_storage._begin_pass(devices[:3])
    assert smart_storage._pass_controllers == {}


def test_every_megaraid_fixture_names_its_source():
    """Each fixture is a real capture: its README row names where it was
    published, and the README says what was cut."""
    outputs = sorted(n for n in os.listdir(MEGARAID_FIXTURES) if n.endswith(".out"))
    readme = _megaraid_output("README.md")

    assert len(outputs) == 5
    for name in outputs:
        assert f"| `{name}` |" in readme
