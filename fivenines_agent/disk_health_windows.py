"""Windows disk-health collector via WMI MSFT_PhysicalDisk + reliability counters.

Subprocess-isolated PowerShell ``Get-CimInstance`` with a hard timeout (D11):
a wedged WMI service can't stall the collection tick, and the agent doesn't
need to pull pywin32 into this collector to make WMI calls. Reliability
counters (``MSFT_StorageReliabilityCounter``) are merged into each physical
disk record so the backend sees temperature, power-on hours, error counts,
and wear in one structure. The provider serves them to administrators only.

Each disk also carries ``DiskNumber``, the N of the ``PhysicalDriveN`` key its
``io`` row is reported under (psutil's ``disk_io_counters(perdisk=True)``), so
the server can tell which ``io`` row an attached VHD/VHDX disk (``BusType``
15, File Backed Virtual) is. The number is ``MSFT_Disk.Number``, read in the
same PowerShell process as ``MSFT_PhysicalDisk`` so its bound still covers
both. ``MSFT_Disk.Location`` is never read: for a profile container it is a
file path holding a user name.
"""

import json
import subprocess
import time
from typing import NamedTuple

from fivenines_agent.debug import debug, log
from fivenines_agent.env import is_windows
from fivenines_agent.subprocess_utils import get_clean_env

# The disks' own read. A cold or busy Storage provider answers late (the first
# read after a boot, a slow host: over 5s in 4 of 50 runs on GitHub's Windows
# machines, #479), and a read cut short costs every disk.
WMI_TIMEOUT_SECONDS = 15

# The wait after a read cut at that bound, from its end: the first, then the one
# after each further cut read in a row (qemu.py's numbers). The disks read null
# meanwhile. A provider that never answers holds the collection loop 15s every
# third minute; one that answers just in time, that long at every tick, and up
# to RELIABILITY_TIMEOUT_SECONDS more.
FIRST_WAIT_SECONDS = 60
NEXT_WAIT_SECONDS = 120

# The reliability walk's process, which runs once the disks were read.
RELIABILITY_TIMEOUT_SECONDS = 5

# One process, two classes. MSFT_PhysicalDisk failing is the collector failing
# (Stop turns it into a non-zero exit). MSFT_Disk must never cost the rows:
# it is skipped when MSFT_PhysicalDisk has already used MSFT_DISK_SKIP_AFTER_MS
# of the script (a cold or busy Storage provider), it is asked for its two
# properties only with a 1s operation timeout, and its failure is caught; each
# case leaves Disk null: the last read confirms what it can (_last_confirmed),
# any other DiskNumber reads unknown, and the rows still go out. DeviceId and UniqueId are read for the join and dropped before the
# rows are sent; MSFT_Disk.Location is never requested. Both lists are built
# with @() so a single row stays a list, but the parser accepts the collapsed
# form too.
MSFT_DISK_SKIP_AFTER_MS = 9000

# The reliability walk stops after this much of its own process (see
# _reliability_query).
RELIABILITY_BUDGET_MS = 2500

# One MSFT_Disk read, or one disk's counters.
OPERATION_TIMEOUT_SECONDS = 1


class Bounds(NamedTuple):
    """The collector's time bounds. The agent always runs the defaults: the
    collector is registered with pass_kwargs=False, so no config value reaches
    them. Only ci/windows-disk-number-check.py passes others, to test the
    numbering whatever the speed of the runner."""

    process_seconds: int = WMI_TIMEOUT_SECONDS
    msft_disk_skip_after_ms: int = MSFT_DISK_SKIP_AFTER_MS
    reliability_budget_ms: int = RELIABILITY_BUDGET_MS
    operation_seconds: int = OPERATION_TIMEOUT_SECONDS
    reliability_seconds: int = RELIABILITY_TIMEOUT_SECONDS


DEFAULT_BOUNDS = Bounds()

# Whether the last read of the disks was cut, and when the next one may start.
_was_cut = False
_next_read = 0.0


def _back_off(seconds):
    """The wait after a read of the disks cut at `seconds`, said once a streak."""
    global _was_cut, _next_read
    wait = NEXT_WAIT_SECONDS if _was_cut else FIRST_WAIT_SECONDS
    log(
        f"disk_health_windows: the disks were not read within {seconds}s, "
        f"next try in {wait}s",
        "debug" if _was_cut else "error",
    )
    _was_cut = True
    _next_read = time.monotonic() + wait


def _reset_backoff():
    global _was_cut, _next_read
    _was_cut, _next_read = False, 0.0


def _physical_disk_query(bounds):
    return (
        "$ErrorActionPreference = 'Stop'; "
        "$sw = [Diagnostics.Stopwatch]::StartNew(); "
        "$ns = 'root/Microsoft/Windows/Storage'; "
        "$physical = @(Get-CimInstance -Namespace $ns -ClassName MSFT_PhysicalDisk | "
        "Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus, "
        "Size, SerialNumber, BusType, SpindleSpeed, ObjectId, DeviceId, UniqueId); "
        "$disks = $null; "
        f"if ($sw.ElapsedMilliseconds -lt {bounds.msft_disk_skip_after_ms}) {{ "
        "try { $disks = @(Get-CimInstance -Namespace $ns -ClassName MSFT_Disk "
        f"-Property Number, UniqueId -OperationTimeoutSec {bounds.operation_seconds} | "
        "Select-Object Number, UniqueId) } catch { $disks = $null } }; "
        "@{ PhysicalDisk = $physical; Disk = $disks } | "
        "ConvertTo-Json -Compress -Depth 4"
    )


# Read for the join only, never sent.
_JOIN_KEYS = ("DeviceId", "UniqueId")

_COUNTER_FIELDS = (
    "DeviceId, Temperature, TemperatureMax, PowerOnHours, "
    "ReadErrorsTotal, ReadErrorsCorrected, ReadErrorsUncorrected, "
    "WriteErrorsTotal, WriteErrorsCorrected, WriteErrorsUncorrected, Wear"
)


# The counters are reached through the MSFT_PhysicalDiskToStorageReliabilityCounter
# association, one physical disk at a time: enumerating the class directly
# returns no row (checked on Windows Server 2025, as an administrator), and a
# counter's own DeviceId is the short disk id ("0"), which names no disk row.
# Each counter is emitted next to its disk's ObjectId, the join key. Image disks
# (BusType 15) are skipped: a session host attaches dozens and they carry no
# counters worth reading. The walk stops after RELIABILITY_BUDGET_MS and each
# association call has a 1s operation timeout, so it ends inside its 5s bound
# with what it has; one disk's failure skips that disk only. A non-administrator
# (the MSI's service account) is refused the counters by the provider: the
# association returns nothing and no row carries reliability.
def _reliability_query(bounds):
    return (
        "$ErrorActionPreference = 'Stop'; "
        "$sw = [Diagnostics.Stopwatch]::StartNew(); "
        "$ns = 'root/Microsoft/Windows/Storage'; "
        "$pairs = New-Object System.Collections.ArrayList; "
        "foreach ($pd in @(Get-CimInstance -Namespace $ns -ClassName MSFT_PhysicalDisk)) { "
        f"if ($sw.ElapsedMilliseconds -ge {bounds.reliability_budget_ms}) {{ break }}; "
        "if ($pd.BusType -eq 15) { continue }; "
        "try { foreach ($rc in @(Get-CimAssociatedInstance -InputObject $pd "
        "-ResultClassName MSFT_StorageReliabilityCounter "
        f"-OperationTimeoutSec {bounds.operation_seconds})) {{ "
        "[void]$pairs.Add([pscustomobject]@{ ObjectId = $pd.ObjectId; "
        f"Counter = ($rc | Select-Object {_COUNTER_FIELDS}) }}) }} }} "
        "catch { } }; "
        "@($pairs) | ConvertTo-Json -Compress -Depth 4"
    )


def _run_powershell(query, timeout):
    """Run a PowerShell command with a hard timeout; return parsed JSON or None.

    Returns the parsed JSON as is ([] for an empty output). Returns None on
    non-zero exit, PowerShell-not-found, or unparseable output. Raises
    subprocess.TimeoutExpired at the timeout.
    """
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", query],
            capture_output=True,
            timeout=timeout,
            env=get_clean_env(),
        )
    except (FileNotFoundError, OSError) as e:
        log(f"disk_health_windows: PowerShell not found: {e}", "debug")
        return None

    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="ignore").strip()
        log(
            f"disk_health_windows: PowerShell exit {result.returncode}: {stderr[:200]}",
            "debug",
        )
        return None

    stdout = result.stdout.decode("utf-8", errors="ignore").strip()
    if not stdout:
        return []
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as e:
        log(f"disk_health_windows: JSON parse failed: {e}", "debug")
        return None


def _rows(value):
    """A list of rows from ConvertTo-Json output, or None if not row-shaped.

    ConvertTo-Json returns a single object if the result is one row, a list
    otherwise. Normalize to always be a list.
    """
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return value
    return None


def _confirmed_numbers(disk_rows):
    """Index MSFT_Disk rows by Number spelled as a DeviceId ("3"), keeping
    only the rows that can confirm a match: an integer Number held by exactly
    one row, with a non-empty UniqueId. Value: (Number, UniqueId)."""
    seen = {}
    for row in disk_rows:
        if not isinstance(row, dict):
            continue
        number = row.get("Number")
        if type(number) is not int or number < 0:
            continue
        seen.setdefault(number, []).append(row.get("UniqueId"))
    return {
        str(number): (number, ids[0])
        for number, ids in seen.items()
        if len(ids) == 1 and isinstance(ids[0], str) and ids[0]
    }


# _confirmed_numbers() of the last MSFT_Disk read, for the ticks without one. A
# disk is given its number only while its row of this tick still has that
# DeviceId and that UniqueId, and had them on each tick since: a number that
# went to another disk meanwhile waits for the next read.
_last_confirmed: dict[str, tuple[int, str]] = {}


def _disk_number(disk, confirmed):
    """The PhysicalDriveN index of a MSFT_PhysicalDisk row, or None.

    MSFT_PhysicalDisk.DeviceId is the disk number for a disk the OS exposes
    (the Storage module's own Get-PhysicalDisk | Get-Disk binds DeviceId to
    Number), but it is not documented as such, so the number is reported only
    when the MSFT_Disk row with that Number carries the same UniqueId. A
    Storage Spaces pool member has no MSFT_Disk row: None.
    """
    device_id = disk.get("DeviceId")
    if not isinstance(device_id, str) or device_id not in confirmed:
        return None
    number, unique_id = confirmed[device_id]
    return number if disk.get("UniqueId") == unique_id else None


def _counters_by_object_id(pairs):
    """Map a physical disk's ObjectId to its reliability counter row.

    Each pair is {ObjectId, Counter} from the association walk. An ObjectId
    met twice is ambiguous and left out, rather than giving a disk another
    disk's counters.
    """
    seen = {}
    for pair in pairs:
        if not isinstance(pair, dict):
            continue
        object_id, counter = pair.get("ObjectId"), pair.get("Counter")
        if not isinstance(object_id, str) or not object_id:
            continue
        if not isinstance(counter, dict):
            continue
        seen.setdefault(object_id, []).append(counter)
    return {oid: rows[0] for oid, rows in seen.items() if len(rows) == 1}


@debug("disk_health_windows")
def disk_health_windows(bounds=DEFAULT_BOUNDS):
    """Collect Windows disk health + reliability counters.

    Returns None on non-Windows hosts, on a hard WMI failure, and between two
    reads of a provider too slow to answer (see FIRST_WAIT_SECONDS). On success,
    returns a list of dicts (one per physical disk) with MSFT_PhysicalDisk
    fields plus ``DiskNumber`` (int, or None when it cannot be confirmed),
    augmented by a ``reliability`` sub-dict, the disk's
    MSFT_StorageReliabilityCounter row, when one was read for its ObjectId.
    """
    if not is_windows() or time.monotonic() < _next_read:
        return None

    try:
        result = _run_powershell(_physical_disk_query(bounds), bounds.process_seconds)
    except subprocess.TimeoutExpired:
        _back_off(bounds.process_seconds)
        return None
    _reset_backoff()
    if not isinstance(result, dict):
        if result is not None:
            log("disk_health_windows: unexpected JSON shape", "debug")
        return None
    disks = _rows(result.get("PhysicalDisk"))
    if disks is None:
        log("disk_health_windows: unexpected PhysicalDisk shape", "debug")
        return None
    disk_rows = _rows(result.get("Disk"))
    if disk_rows is not None:
        _last_confirmed.clear()
        _last_confirmed.update(_confirmed_numbers(disk_rows))

    try:
        pairs = _run_powershell(_reliability_query(bounds), bounds.reliability_seconds)
    except subprocess.TimeoutExpired:
        log("disk_health_windows: the reliability counters were cut short", "debug")
        pairs = None
    counter_by_object_id = _counters_by_object_id(_rows(pairs) or [])

    for disk in disks:
        if not isinstance(disk, dict):
            continue
        disk["DiskNumber"] = _disk_number(disk, _last_confirmed)
        for key in _JOIN_KEYS:
            disk.pop(key, None)
        object_id = disk.get("ObjectId")
        if isinstance(object_id, str) and object_id in counter_by_object_id:
            disk["reliability"] = counter_by_object_id[object_id]

    given = [disk["DiskNumber"] for disk in disks if isinstance(disk, dict)]
    for device_id, (number, _) in list(_last_confirmed.items()):
        if number not in given:
            del _last_confirmed[device_id]

    return disks
