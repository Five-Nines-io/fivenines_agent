"""Tests for the Windows disk-health collector.

The collector shells out to PowerShell with a hard timeout (D11). These tests
cover the parsing/normalization, the DiskNumber join (MSFT_PhysicalDisk to
MSFT_Disk), the reliability-counter merge, the shared contract fixture, and
every failure path (timeout, non-zero exit, PowerShell missing, malformed
JSON, non-Windows host). The real WMI classes are exercised by the Windows CI
step that attaches VHDX disks (ci/windows-disk-number-check.py)."""

import json
import os
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import fivenines_agent.disk_health_windows as dhw
from fivenines_agent.collectors import collect_metrics
from fivenines_agent.disk_health_windows import (
    DEFAULT_BOUNDS,
    WMI_TIMEOUT_SECONDS,
    Bounds,
    _rows,
    _run_powershell,
    disk_health_windows,
)

_FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "disk_health_contract_payload.json"
)


@pytest.fixture(autouse=True)
def _no_disk_read_before():
    dhw._last_confirmed.clear()
    dhw._reset_backoff()


def _completed(stdout="", stderr="", returncode=0):
    return SimpleNamespace(
        stdout=stdout.encode("utf-8"),
        stderr=stderr.encode("utf-8"),
        returncode=returncode,
    )


def _collect(physical, counters=None):
    """disk_health_windows() on 'Windows', each query served its JSON."""

    def fake_run(query, timeout):
        # The reliability query walks MSFT_PhysicalDisk too: test it first.
        if "MSFT_StorageReliabilityCounter" in query:
            return counters
        return physical

    with patch.object(dhw, "is_windows", return_value=True), patch.object(
        dhw, "_run_powershell", side_effect=fake_run
    ):
        return disk_health_windows()


def _pd(device_id, unique_id, **extra):
    row = {
        "FriendlyName": "Disk",
        "BusType": 17,
        "ObjectId": f"obj-{device_id}",
        "SerialNumber": f"SN{device_id}",
        "DeviceId": device_id,
        "UniqueId": unique_id,
    }
    row.update(extra)
    return row


# --- _run_powershell ---


def test_run_powershell_runs_windows_powershell_with_the_timeout():
    with patch.object(
        dhw.subprocess, "run", return_value=_completed(stdout="[]")
    ) as run:
        _run_powershell("dummy", WMI_TIMEOUT_SECONDS)
    args, kwargs = run.call_args
    assert args[0] == [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "dummy",
    ]
    assert kwargs["timeout"] == WMI_TIMEOUT_SECONDS


def test_run_powershell_returns_the_parsed_json_as_is():
    """The combined query's object comes back as an object, not a list."""
    payload = {"PhysicalDisk": [], "Disk": None}
    with patch.object(
        dhw.subprocess, "run", return_value=_completed(stdout=json.dumps(payload))
    ):
        assert _run_powershell("dummy", WMI_TIMEOUT_SECONDS) == payload


def test_run_powershell_passes_list_through():
    payload = json.dumps([{"FriendlyName": "SSD"}, {"FriendlyName": "HDD"}])
    with patch.object(dhw.subprocess, "run", return_value=_completed(stdout=payload)):
        assert len(_run_powershell("dummy", WMI_TIMEOUT_SECONDS)) == 2


def test_run_powershell_empty_output_returns_empty_list():
    with patch.object(dhw.subprocess, "run", return_value=_completed(stdout="")):
        assert _run_powershell("dummy", WMI_TIMEOUT_SECONDS) == []


class _Clock:
    """time.monotonic() for the collector: `now`, moved by the test."""

    now = 1000.0

    def monotonic(self):
        return self.now


@pytest.fixture
def slow_provider():
    """A provider that answers no read of the disks, each one cut at its
    bound: (clock, run)."""
    clock = _Clock()

    def cut(*args, timeout, **kwargs):
        clock.now += timeout
        raise subprocess.TimeoutExpired(cmd="powershell", timeout=timeout)

    with patch.object(dhw, "is_windows", return_value=True), patch.object(
        dhw, "time", clock
    ), patch.object(dhw.subprocess, "run", side_effect=cut) as run:
        yield clock, run


# Value: protects=a provider that never answers holds the collection loop 15s every third minute, not at every tick, and is asked again;
#   fails_when=a read cut at its bound is tried again at the next tick, or never again; why_new=the bound went from 5s to 15s (#479)
def test_a_read_cut_at_its_bound_waits_before_the_next_one(slow_provider):
    clock, run = slow_provider
    started = []
    for minute in range(12):
        clock.now, before = 1000.0 + 60 * minute, run.call_count
        assert disk_health_windows() is None
        if run.call_count > before:
            started.append(minute)
    assert started == [0, 2, 5, 8, 11]


def test_a_read_in_time_ends_the_wait(slow_provider):
    clock, run = slow_provider
    disk_health_windows()
    clock.now += dhw.FIRST_WAIT_SECONDS
    cut, run.side_effect = run.side_effect, None
    run.return_value = _completed(stdout='{"PhysicalDisk": [], "Disk": []}')
    assert [disk_health_windows(), disk_health_windows()] == [[], []]

    # The next slow read is the first of a new streak: the short wait.
    run.side_effect = cut
    disk_health_windows()
    clock.now += dhw.FIRST_WAIT_SECONDS
    run.side_effect = None
    assert disk_health_windows() == []


def test_a_slow_provider_is_said_once(slow_provider):
    clock, _ = slow_provider
    with patch.object(dhw, "log") as log:
        for _ in range(3):
            disk_health_windows()
            clock.now += dhw.NEXT_WAIT_SECONDS
    said = [c.args for c in log.call_args_list if "not read within" in c.args[0]]
    assert [level for _, level in said] == ["error", "debug", "debug"]
    assert "not read within 15s, next try in 60s" in said[0][0]
    assert "next try in 120s" in said[1][0]


def test_reliability_counters_cut_short_cost_no_disk():
    def fake_run(query, timeout):
        if "MSFT_StorageReliabilityCounter" in query:
            raise subprocess.TimeoutExpired(cmd="powershell", timeout=timeout)
        return {"PhysicalDisk": [_pd("0", "u0")], "Disk": None}

    with patch.object(dhw, "is_windows", return_value=True), patch.object(
        dhw, "_run_powershell", side_effect=fake_run
    ):
        rows = disk_health_windows()
        assert [row["SerialNumber"] for row in rows] == ["SN0"]
        assert "reliability" not in rows[0]
        assert disk_health_windows() is not None


def test_run_powershell_missing_powershell_returns_none():
    with patch.object(
        dhw.subprocess, "run", side_effect=FileNotFoundError("powershell not found")
    ):
        assert _run_powershell("dummy", WMI_TIMEOUT_SECONDS) is None


def test_run_powershell_nonzero_exit_returns_none():
    with patch.object(
        dhw.subprocess, "run", return_value=_completed(stderr="oops", returncode=1)
    ):
        assert _run_powershell("dummy", WMI_TIMEOUT_SECONDS) is None


def test_run_powershell_invalid_json_returns_none():
    with patch.object(
        dhw.subprocess, "run", return_value=_completed(stdout="{not json")
    ):
        assert _run_powershell("dummy", WMI_TIMEOUT_SECONDS) is None


# --- _rows ---


def test_rows_wraps_a_single_row_collapsed_into_an_object():
    """ConvertTo-Json returns a dict for a single row; normalized to a list."""
    assert _rows({"FriendlyName": "SSD"}) == [{"FriendlyName": "SSD"}]


def test_rows_passes_a_list_through():
    assert _rows([{"a": 1}, {"a": 2}]) == [{"a": 1}, {"a": 2}]


@pytest.mark.parametrize("value", [None, 42, "text", True])
def test_rows_rejects_what_is_not_row_shaped(value):
    assert _rows(value) is None


# --- the query ---


def test_query_never_reads_location():
    """MSFT_Disk.Location is a file path holding a user name for a profile
    container: never selected, so it cannot be sent or logged."""
    q = dhw._physical_disk_query(DEFAULT_BOUNDS)
    assert "Location" not in q
    assert "Path" not in q


def test_query_reads_both_classes_in_one_process():
    """One process for MSFT_PhysicalDisk and MSFT_Disk: its bound covers
    both, the tick's worst case stays two processes (this one, reliability)."""
    q = dhw._physical_disk_query(DEFAULT_BOUNDS)
    assert "-ClassName MSFT_PhysicalDisk" in q and "-ClassName MSFT_Disk " in q
    assert "$ErrorActionPreference = 'Stop'" in q
    assert "catch { $disks = $null }" in q


def test_query_never_lets_msft_disk_cost_the_rows():
    """MSFT_Disk is skipped once MSFT_PhysicalDisk has used the budget, asked
    for its two properties only, under a 1s operation timeout: a slow read
    leaves Disk null rather than pushing the process past its bound."""
    q = dhw._physical_disk_query(DEFAULT_BOUNDS)
    assert dhw.MSFT_DISK_SKIP_AFTER_MS < WMI_TIMEOUT_SECONDS * 1000
    assert f"if ($sw.ElapsedMilliseconds -lt {dhw.MSFT_DISK_SKIP_AFTER_MS})" in q
    assert "-Property Number, UniqueId -OperationTimeoutSec 1" in q
    assert q.index("$disks = $null;") < q.index("if ($sw.")


def test_default_bounds_are_the_agents():
    assert DEFAULT_BOUNDS == Bounds(
        process_seconds=15,
        msft_disk_skip_after_ms=9000,
        reliability_budget_ms=2500,  # pregate-literal: MSFT_DISK_SKIP_AFTER_MS=2500 another bound, unchanged
        operation_seconds=1,
        reliability_seconds=5,
    )


def _run_calls(collect):
    """The (query, timeout) of each PowerShell process collect() spawns."""
    with patch.object(dhw, "is_windows", return_value=True), patch.object(
        dhw.subprocess,
        "run",
        return_value=_completed(stdout='{"PhysicalDisk": [], "Disk": []}'),
    ) as run:
        collect()
    return [(call.args[0][-1], call.kwargs["timeout"]) for call in run.call_args_list]


def test_given_bounds_reach_both_processes():
    """Every bound is a parameter, so the Windows CI check can lift them all."""
    physical, reliability = _run_calls(
        lambda: disk_health_windows(Bounds(71, 72, 73, 74, 75))
    )
    assert (physical[1], reliability[1]) == (71, 75)
    assert "if ($sw.ElapsedMilliseconds -lt 72)" in physical[0]
    assert "if ($sw.ElapsedMilliseconds -ge 73) { break }" in reliability[0]
    for query in (physical[0], reliability[0]):
        assert query.count("-OperationTimeoutSec 74") == 1
        assert query.count("-OperationTimeoutSec") == 1


@pytest.mark.parametrize(
    "config", [True, {"bounds": [71, 72, 73, 74]}, {"process_seconds": 71}]
)
def test_the_server_config_never_reaches_the_bounds(config):
    calls = _run_calls(lambda: collect_metrics({"disk_health": config}, {}, {}))
    assert calls == [
        (dhw._physical_disk_query(DEFAULT_BOUNDS), WMI_TIMEOUT_SECONDS),
        (dhw._reliability_query(DEFAULT_BOUNDS), dhw.RELIABILITY_TIMEOUT_SECONDS),
    ]


def test_collector_spawns_two_processes_at_most():
    with patch.object(dhw, "is_windows", return_value=True), patch.object(
        dhw.subprocess,
        "run",
        return_value=_completed(stdout='{"PhysicalDisk": [], "Disk": []}'),
    ) as run:
        assert disk_health_windows() == []
    assert run.call_count == 2


# --- disk_health_windows: failures ---


def test_disk_health_windows_returns_none_on_non_windows():
    with patch.object(dhw, "is_windows", return_value=False):
        assert disk_health_windows() is None


def test_disk_health_windows_returns_none_on_physical_query_failure():
    """If the MSFT_PhysicalDisk query fails, return None."""
    assert _collect(None) is None


@pytest.mark.parametrize("physical", [[], [{"FriendlyName": "SSD"}], 42])
def test_disk_health_windows_returns_none_when_the_output_is_not_the_object(physical):
    """The query always prints one object; anything else (an empty output
    included) is a failure, not an empty disk list."""
    assert _collect(physical) is None


@pytest.mark.parametrize("value", [None, "text", 42])
def test_disk_health_windows_returns_none_when_physical_disks_are_not_rows(value):
    assert _collect({"PhysicalDisk": value, "Disk": []}) is None


def test_disk_health_windows_reports_no_disks_as_an_empty_list():
    assert _collect({"PhysicalDisk": [], "Disk": []}, []) == []


# --- DiskNumber ---


def test_disk_number_joins_device_id_to_number_confirmed_by_unique_id():
    physical = [_pd("1", "eui.B"), _pd("0", "eui.A"), _pd("2", "6002248A", BusType=15)]
    disks = [
        {"Number": 2, "UniqueId": "6002248A"},
        {"Number": 0, "UniqueId": "eui.A"},
        {"Number": 1, "UniqueId": "eui.B"},
    ]
    result = _collect({"PhysicalDisk": physical, "Disk": disks}, [])
    assert [(r["BusType"], r["DiskNumber"]) for r in result] == [
        (17, 1),
        (17, 0),
        (15, 2),
    ]


def test_disk_number_join_keys_are_never_sent():
    result = _collect(
        {
            "PhysicalDisk": [_pd("0", "eui.A")],
            "Disk": [{"Number": 0, "UniqueId": "eui.A"}],
        },
        [],
    )
    assert "DeviceId" not in result[0] and "UniqueId" not in result[0]
    assert set(result[0]) == {
        "FriendlyName",
        "BusType",
        "ObjectId",
        "SerialNumber",
        "DiskNumber",
    }


def test_single_rows_collapsed_into_objects():
    """ConvertTo-Json may collapse a one-element list into an object: both
    lists are accepted in either form."""
    result = _collect(
        {"PhysicalDisk": _pd("0", "eui.A"), "Disk": {"Number": 0, "UniqueId": "eui.A"}},
        [],
    )
    assert len(result) == 1 and result[0]["DiskNumber"] == 0


def test_disk_number_is_null_for_a_pool_member():
    """A Storage Spaces pool member keeps its MSFT_PhysicalDisk row (and its
    DeviceId) but has no MSFT_Disk row: unknown, not guessed."""
    physical = [
        _pd("0", "eui.A"),
        _pd("2", "6002248A", BusType=15),
        _pd("3", "6002248B", BusType=15),
    ]
    disks = [{"Number": 0, "UniqueId": "eui.A"}, {"Number": 4, "UniqueId": "C0EE"}]
    result = _collect({"PhysicalDisk": physical, "Disk": disks}, [])
    assert [r["DiskNumber"] for r in result] == [0, None, None]


def test_disk_number_is_null_for_every_disk_when_msft_disk_failed():
    result = _collect(
        {"PhysicalDisk": [_pd("0", "eui.A"), _pd("1", "eui.B")], "Disk": None}, []
    )
    assert [r["DiskNumber"] for r in result] == [None, None]


# Value: protects=the disk numbers of a slow host on a tick whose MSFT_Disk was not read; fails_when=they are forgotten, or kept for a disk that has moved, was replaced or appeared since, or for one that left and came back, or outlive a read that no longer lists the disk; why_new=every number read null on such a tick; seam=_run_powershell; no_claim=a skip on the real classes, which ci/windows-disk-number-check.py plays
def test_a_disk_keeps_its_number_on_a_tick_without_msft_disk():
    disks = [("0", "eui.A"), ("1", "eui.B"), ("2", "image.C")]

    def numbers(physical, read=None):
        rows = [_pd(device_id, unique_id) for device_id, unique_id in physical]
        result = _collect({"PhysicalDisk": rows, "Disk": read}, [])
        return [row["DiskNumber"] for row in result]

    read = [{"Number": int(n), "UniqueId": unique_id} for n, unique_id in disks]
    assert numbers(disks) == [None, None, None]
    assert numbers(disks, read) == [0, 1, 2]
    # More than one such tick in a row.
    assert numbers(disks) == numbers(disks) == [0, 1, 2]
    # Another image took number 2, the disk that had 1 has 3, one is new.
    changed = [("0", "eui.A"), ("2", "image.D"), ("3", "eui.B"), ("4", "eui.E")]
    assert numbers(changed) == [0, None, None, None]
    # Back since, but not confirmed again.
    assert numbers(disks) == [0, None, None]
    assert numbers(disks, read) == [0, 1, 2]
    # A read replaces the whole of the one before.
    assert numbers(disks, read[:1]) == [0, None, None]
    assert numbers(disks) == [0, None, None]
    assert numbers(disks, []) == numbers(disks) == [None, None, None]


def test_disk_number_is_null_when_the_unique_ids_disagree():
    """DeviceId 1 names disk 1, but disk 1 is another disk: not confirmed."""
    result = _collect(
        {
            "PhysicalDisk": [_pd("1", "eui.X")],
            "Disk": [{"Number": 1, "UniqueId": "eui.B"}],
        },
        [],
    )
    assert result[0]["DiskNumber"] is None


@pytest.mark.parametrize("unique_id", [None, ""])
def test_disk_number_is_null_without_a_unique_id_to_confirm(unique_id):
    result = _collect(
        {
            "PhysicalDisk": [_pd("0", unique_id)],
            "Disk": [{"Number": 0, "UniqueId": unique_id}],
        },
        [],
    )
    assert result[0]["DiskNumber"] is None


@pytest.mark.parametrize("device_id", [0, None, ["0"], "007", "1001", " 0", "0x0"])
def test_disk_number_is_null_when_device_id_does_not_spell_the_number(device_id):
    """DeviceId is a string spelling exactly the number: "0". An integer, a
    list, padding or another spelling is not a match (and cannot raise)."""
    disks = [{"Number": 0, "UniqueId": "eui.A"}, {"Number": 7, "UniqueId": "eui.A7"}]
    result = _collect({"PhysicalDisk": [_pd(device_id, "eui.A")], "Disk": disks}, [])
    assert result[0]["DiskNumber"] is None


@pytest.mark.parametrize("number", [True, -1, "0", 0.0, None])
def test_msft_disk_rows_with_an_unusable_number_are_ignored(number):
    result = _collect(
        {
            "PhysicalDisk": [_pd("0", "eui.A")],
            "Disk": [{"Number": number, "UniqueId": "eui.A"}],
        },
        [],
    )
    assert result[0]["DiskNumber"] is None


def test_a_number_held_by_two_msft_disk_rows_is_not_trusted():
    disks = [{"Number": 0, "UniqueId": "eui.A"}, {"Number": 0, "UniqueId": "eui.A"}]
    result = _collect({"PhysicalDisk": [_pd("0", "eui.A")], "Disk": disks}, [])
    assert result[0]["DiskNumber"] is None


def test_non_dict_msft_disk_rows_are_skipped():
    disks = ["not-a-dict", {"Number": 0, "UniqueId": "eui.A"}]
    result = _collect({"PhysicalDisk": [_pd("0", "eui.A")], "Disk": disks}, [])
    assert result[0]["DiskNumber"] == 0


def test_cloned_images_sharing_a_unique_id_keep_their_own_numbers():
    """A copied VHDX keeps the virtual disk id its UniqueId derives from: the
    number comes from DeviceId, the UniqueId only confirms it."""
    physical = [_pd("2", "6002248A", BusType=15), _pd("3", "6002248A", BusType=15)]
    disks = [
        {"Number": 3, "UniqueId": "6002248A"},
        {"Number": 2, "UniqueId": "6002248A"},
    ]
    result = _collect({"PhysicalDisk": physical, "Disk": disks}, [])
    assert [r["DiskNumber"] for r in result] == [2, 3]


# --- reliability merge ---


def _pair(object_id, **counter):
    return {"ObjectId": object_id, "Counter": counter}


def test_reliability_query_walks_the_association_per_disk():
    """Enumerating MSFT_StorageReliabilityCounter returns no row on Windows:
    the counters are read through each physical disk's association, image
    disks skipped, inside a budget, a disk's failure skipping that disk only."""
    q = dhw._reliability_query(DEFAULT_BOUNDS)
    assert "-ClassName MSFT_StorageReliabilityCounter" not in q
    assert "Get-CimAssociatedInstance -InputObject $pd" in q
    assert "-ResultClassName MSFT_StorageReliabilityCounter -OperationTimeoutSec 1" in q
    assert "if ($pd.BusType -eq 15) { continue }" in q
    assert dhw.RELIABILITY_BUDGET_MS < dhw.RELIABILITY_TIMEOUT_SECONDS * 1000
    assert (
        f"if ($sw.ElapsedMilliseconds -ge {dhw.RELIABILITY_BUDGET_MS}) {{ break }}" in q
    )
    assert "catch { }" in q
    assert "ObjectId = $pd.ObjectId" in q


def test_reliability_counter_keys_are_unchanged():
    """The nested reliability dict keeps the keys earlier agents selected."""
    assert dhw._COUNTER_FIELDS == (
        "DeviceId, Temperature, TemperatureMax, PowerOnHours, "
        "ReadErrorsTotal, ReadErrorsCorrected, ReadErrorsUncorrected, "
        "WriteErrorsTotal, WriteErrorsCorrected, WriteErrorsUncorrected, Wear"
    )


def test_disk_health_windows_returns_disks_without_reliability_when_counters_fail():
    """If reliability query fails, disks still come back without the merge."""
    result = _collect({"PhysicalDisk": [_pd("0", "eui.A")], "Disk": []}, None)
    assert len(result) == 1
    assert "reliability" not in result[0]


def test_disk_health_windows_merges_reliability_by_object_id():
    """A counter's own DeviceId is the short disk id ("0"): the join is the
    disk's ObjectId the association walk emitted next to it."""
    counters = [
        _pair("obj-1", DeviceId="1", Temperature=50),
        _pair("obj-0", DeviceId="0", Temperature=45, PowerOnHours=1234, Wear=5),
    ]
    result = _collect(
        {"PhysicalDisk": [_pd("0", "eui.A"), _pd("1", "eui.B")], "Disk": []}, counters
    )
    assert result[0]["reliability"] == {
        "DeviceId": "0",
        "Temperature": 45,
        "PowerOnHours": 1234,
        "Wear": 5,
    }
    assert result[1]["reliability"]["Temperature"] == 50


def test_disk_health_windows_merges_a_single_counter_collapsed_into_an_object():
    counters = _pair("obj-0", DeviceId="0", Temperature=41)
    result = _collect({"PhysicalDisk": [_pd("0", "eui.A")], "Disk": []}, counters)
    assert result[0]["reliability"]["Temperature"] == 41


def test_a_counter_met_twice_for_one_disk_is_not_attached():
    counters = [_pair("obj-0", Temperature=41), _pair("obj-0", Temperature=99)]
    result = _collect({"PhysicalDisk": [_pd("0", "eui.A")], "Disk": []}, counters)
    assert "reliability" not in result[0]


@pytest.mark.parametrize(
    "pair",
    [
        "not-a-dict",
        {"ObjectId": None, "Counter": {"Temperature": 1}},
        {"ObjectId": "", "Counter": {"Temperature": 1}},
        {"ObjectId": ["obj-0"], "Counter": {"Temperature": 1}},
        {"ObjectId": "obj-0", "Counter": None},
        {"ObjectId": "obj-0", "Counter": [{"Temperature": 1}]},
    ],
)
def test_malformed_counter_pairs_are_skipped(pair):
    result = _collect({"PhysicalDisk": [_pd("0", "eui.A")], "Disk": []}, [pair])
    assert "reliability" not in result[0]


def test_a_disk_with_an_unhashable_object_id_gets_no_counter():
    disk = _pd("0", "eui.A", ObjectId=["obj-0"])
    result = _collect(
        {"PhysicalDisk": [disk], "Disk": []}, [_pair("obj-0", Temperature=1)]
    )
    assert "reliability" not in result[0]


def test_disk_health_windows_ignores_non_dict_disk_entries():
    """Defensive: a malformed disk entry doesn't crash the merge loop."""
    counters = [_pair("obj-0", Temperature=40)]
    result = _collect(
        {"PhysicalDisk": ["not-a-dict", _pd("0", "eui.A")], "Disk": []}, counters
    )
    assert len(result) == 2
    assert result[1]["reliability"]["Temperature"] == 40


def test_disk_health_windows_handles_no_counter_match():
    """A disk with no matching reliability entry stays bare, no error."""
    counters = [_pair("obj-other", Temperature=50)]
    result = _collect({"PhysicalDisk": [_pd("0", "eui.A")], "Disk": []}, counters)
    assert "reliability" not in result[0]


# --- cross-repo contract (fivenines-server) ----------------------------------


def _load_fixture():
    with open(_FIXTURE_PATH) as f:
        return json.load(f)


def _serve(wmi):
    """subprocess.run serving a scenario's 'wmi' outputs: null is a failed
    process (exit 1), anything else is what ConvertTo-Json printed."""

    def fake_run(argv, **kwargs):
        query = argv[-1]
        key = "reliability" if "MSFT_StorageReliabilityCounter" in query else "physical"
        value = wmi[key]
        if value is None:
            return _completed(stderr="Get-CimInstance : Access denied", returncode=1)
        return _completed(stdout=json.dumps(value))

    return fake_run


@pytest.mark.parametrize("name", [s["name"] for s in _load_fixture()["scenarios"]])
def test_contract_fixture_round_trip(name):
    """SHARED FIXTURE (cross-repo contract): fixtures/disk_health_contract_payload.json.

    Asserted on both sides:
    - here: each scenario's 'wmi' outputs are served to the collector's two
      PowerShell processes, and the dispatcher's output for config
      {'disk_health': true} must equal scenario['payload'];
    - fivenines-server: its collect spec posts payload['disk_health'] under
      data['disk_health'].

    Change the payload shape only in lockstep with the server spec and its
    byte-identical fixture copy.
    """
    scenario = next(s for s in _load_fixture()["scenarios"] if s["name"] == name)
    data = {}
    with patch.object(dhw, "is_windows", return_value=True), patch.object(
        dhw.subprocess, "run", side_effect=_serve(scenario["wmi"])
    ):
        collect_metrics({"disk_health": True}, data, {})
    assert data == scenario["payload"]


def test_contract_rows_keep_every_existing_key_and_add_disk_number():
    """ADDITIVE: the keys agents sent before DiskNumber, unchanged, plus it."""
    keys = {
        "FriendlyName",
        "MediaType",
        "HealthStatus",
        "OperationalStatus",
        "Size",
        "SerialNumber",
        "BusType",
        "SpindleSpeed",
        "ObjectId",
        "DiskNumber",
    }
    seen_file_backed = False
    for scenario in _load_fixture()["scenarios"]:
        for row in scenario["payload"]["disk_health"] or []:
            assert set(row) - {"reliability"} == keys, row
            assert type(row["BusType"]) is int
            assert row["DiskNumber"] is None or type(row["DiskNumber"]) is int
            seen_file_backed |= row["BusType"] == 15 and row["DiskNumber"] is not None
    assert seen_file_backed, "the fixture shows a numbered File Backed Virtual disk"


def test_contract_fixture_has_the_single_row_case():
    """One scenario serves ConvertTo-Json's collapsed single-row objects."""
    assert any(
        isinstance(s["wmi"]["physical"], dict)
        and isinstance(s["wmi"]["physical"]["PhysicalDisk"], dict)
        for s in _load_fixture()["scenarios"]
    )


def test_contract_fixture_never_holds_a_location():
    with open(_FIXTURE_PATH) as f:
        text = f.read()
    assert '"Location"' not in text


def test_fixture_is_ascii():
    with open(_FIXTURE_PATH, "rb") as f:
        f.read().decode("ascii")
