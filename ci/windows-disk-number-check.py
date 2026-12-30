"""Check disk_health_windows() against the real host (Windows CI only).

Run from the repository root with the disk images the workflow attached:

    python ci/windows-disk-number-check.py <number> [<number> ...]

Each <number> is a disk number Get-DiskImage reported for an attached VHD or
VHDX. The collector's output must carry, for each, a row with BusType 15 (an
integer) and DiskNumber equal to it, and psutil's per-disk I/O must have a
PhysicalDrive<number> row for it: the join the server relies on. Every disk
must be numbered (the runner has no Storage Spaces pool), and every row must
carry exactly the keys agents sent before DiskNumber existed, plus DiskNumber.
The rows carrying reliability counters must be exactly the non-image disks
the Storage cmdlets (Get-StorageReliabilityCounter) give counters to.

The collector's own bounds leave the numbers and the counters out on a host
whose Storage provider is slow, which a runner sometimes is, so three
collections run here, the last one twice:

- with the agent's bounds, timed: whatever the runner's speed, its rows are the
  same, or numbers (all of them) or counters are missing, or there is no
  answer at all, and whatever is missing is a warning on the run;
- with UNHURRIED, wide enough for any runner: everything above is checked on
  this one;
- with the MSFT_Disk read skipped, as on a slow host: the same rows, the images
  included, and each disk keeps the number the read before confirmed; then the
  same once those are forgotten: no disk is numbered, so the read was skipped.
"""

import json
import subprocess
import sys
import time

import psutil

from fivenines_agent.disk_health_windows import (
    DEFAULT_BOUNDS,
    Bounds,
    _last_confirmed,
    _reset_backoff,
    disk_health_windows,
)

FILE_BACKED_VIRTUAL = 15
# Every bound is given, so the agent's defaults play no part. A provider that
# cannot answer inside these is broken, not slow: that fails the check.
UNHURRIED = Bounds(
    process_seconds=180,
    msft_disk_skip_after_ms=90_000,
    reliability_budget_ms=90_000,
    operation_seconds=30,
    reliability_seconds=180,
)
# What the collector does once MSFT_PhysicalDisk used its whole budget.
SKIPPING = UNHURRIED._replace(msft_disk_skip_after_ms=0)
KEYS = {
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


def _disks_with_counters():
    """ObjectIds of the non-image disks Get-StorageReliabilityCounter serves."""
    script = (
        "Get-PhysicalDisk | Where-Object { $_.BusType -ne 'File Backed Virtual' } | "
        "ForEach-Object { if ($_ | Get-StorageReliabilityCounter "
        "-ErrorAction SilentlyContinue) { $_.ObjectId } } | ConvertTo-Json -Compress"
    )
    out = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    if not out:
        return set()
    parsed = json.loads(out)
    return {parsed} if isinstance(parsed, str) else set(parsed)


def _collect(label, bounds):
    _reset_backoff()  # a read cut before must not make this one wait
    started = time.monotonic()
    rows = disk_health_windows(bounds)
    elapsed = time.monotonic() - started
    if rows is None:
        outcome = "None"
    else:
        numbered = sum(row["DiskNumber"] is not None for row in rows)
        counters = len(_with_counters(rows))
        outcome = f"{len(rows)} disks, {numbered} numbered, {counters} with counters"
    print(f"{label}: {elapsed:.2f}s, {outcome}")
    return rows, elapsed


def _unnumbered(rows):
    return all(row["DiskNumber"] is None for row in rows)


def _left_out(rows, whole):
    """What a slow provider cost an answer under the agent's bounds, '' for nothing."""
    if rows is None:
        return "disk"
    left_out = []
    if _unnumbered(rows):
        left_out.append("disk number")
    # Of the disks it did report: a missing disk is a failure, said as one.
    reported = {row.get("ObjectId") for row in rows}
    lost = (_with_counters(whole) & reported) - _with_counters(rows)
    if lost:
        left_out.append(f"reliability counters on {len(lost)} of {len(rows)} disks")
    return " and no ".join(left_out)


def _facts(rows, *left_out):
    """The rows whole, duplicates kept, in an order two collections share. The
    reliability counters are compared apart: their values move between reads."""
    left_out += ("reliability",)
    return sorted(
        json.dumps({k: v for k, v in row.items() if k not in left_out}, sort_keys=True)
        for row in rows
    )


def _agent_bounds_failures(rows, numbered):
    """A slow provider costs the whole answer (None), every number, or
    counters: never a disk, another field, or one number and not the others."""
    if rows is None:
        return []
    failures = []
    left_out = ("DiskNumber",) if _unnumbered(rows) else ()
    if _facts(rows, *left_out) != _facts(numbered, *left_out):
        failures.append(f"agent's bounds: the rows differ: {rows}")
    if not _with_counters(rows) <= _with_counters(numbered):
        failures.append("agent's bounds: reliability on a disk that has none")
    return failures


def _skipped_failures(rows, numbered, forgotten=False):
    """A skipped MSFT_Disk read costs nothing after one that was made, and the
    numbers alone once that one is forgotten."""
    if rows is None:
        return ["MSFT_Disk skipped: the collector returned None"]
    failures = []
    if forgotten and not _unnumbered(rows):
        failures.append("MSFT_Disk skipped: numbered without a read")
    left_out = ("DiskNumber",) if forgotten else ()
    if _facts(rows, *left_out) != _facts(numbered, *left_out):
        failures.append(f"MSFT_Disk skipped: the rows differ: {rows}")
    if _with_counters(rows) != _with_counters(numbered):
        failures.append("MSFT_Disk skipped: the reliability counters differ")
    return failures


def _with_counters(rows):
    return {row["ObjectId"] for row in rows if "reliability" in row}


def main(expected):
    # First, so that it also times a provider no one has queried yet.
    agent_rows, elapsed = _collect("agent's bounds", DEFAULT_BOUNDS)
    rows, _ = _collect("unhurried", UNHURRIED)
    missing = _left_out(agent_rows, rows or [])
    if missing:
        # Not a failure, but said on the run's page: were it on every run, the
        # agent's bounds would no longer suffice on Windows.
        print(
            f"::warning title=disk_health under the agent's bounds::no {missing} "
            f"after {elapsed:.2f}s within {DEFAULT_BOUNDS}: a slow Storage provider?"
        )
    if rows is None:
        sys.exit("disk_health_windows() returned None")
    skipped, _ = _collect("MSFT_Disk skipped", SKIPPING)
    _last_confirmed.clear()
    forgotten, _ = _collect("MSFT_Disk skipped, no number known", SKIPPING)
    io_keys = set(psutil.disk_io_counters(perdisk=True))
    for row in rows:
        shown = {
            k: row.get(k) for k in ("FriendlyName", "BusType", "DiskNumber", "Size")
        }
        print(json.dumps(shown, sort_keys=True))
    print("psutil:", sorted(io_keys))

    failures = []
    for row in rows:
        keys = set(row) - {"reliability"}
        if keys != KEYS:
            failures.append(f"row keys {sorted(keys)} != {sorted(KEYS)}")
        if type(row["BusType"]) is not int:
            failures.append(
                f"BusType is {type(row['BusType']).__name__}: {row['BusType']!r}"
            )
        number = row["DiskNumber"]
        if type(number) is not int:
            # No Storage Spaces pool on the runner: every disk is confirmed.
            failures.append(f"DiskNumber is {number!r} for {row['FriendlyName']}")
        elif f"PhysicalDrive{number}" not in io_keys and number <= 32:
            # psutil probes PhysicalDrive0 to PhysicalDrive32 only.
            failures.append(f"DiskNumber {number} has no PhysicalDrive{number} io row")
    numbers = [row["DiskNumber"] for row in rows]
    if len(numbers) != len(set(numbers)):
        failures.append(f"a DiskNumber is reported twice: {numbers}")
    for n in expected:
        match = [r for r in rows if r["DiskNumber"] == n]
        if len(match) != 1 or match[0]["BusType"] != FILE_BACKED_VIRTUAL:
            failures.append(
                f"attached image disk {n}: expected one BusType 15 row, got {match}"
            )
    # Reliability counters: every disk the Storage cmdlets give counters to
    # (images aside) must carry them, and no other. A runner whose virtual
    # disks have no counters checks the "none" side only.
    expected_counters = _disks_with_counters()
    got_counters = _with_counters(rows)
    print(
        f"reliability: cmdlets {len(expected_counters)}, collector {len(got_counters)}"
    )
    if got_counters != expected_counters:
        failures.append(
            f"reliability on {sorted(got_counters)}, cmdlets give {sorted(expected_counters)}"
        )
    failures += _agent_bounds_failures(agent_rows, rows)
    failures += _skipped_failures(skipped, rows)
    failures += _skipped_failures(forgotten, rows, forgotten=True)
    if failures:
        sys.exit("\n".join(failures))
    print(
        f"OK: {len(rows)} disks, images {expected} reported as BusType 15 with their numbers"
    )


if __name__ == "__main__":
    main([int(a) for a in sys.argv[1:]])
