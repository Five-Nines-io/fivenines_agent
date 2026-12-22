"""ci/windows-disk-number-check.py, the test-windows step that reads the
runner's real disks: its verdict on a collector that obeys its bounds on a
host of a given speed, and on collectors that are wrong. It must be red for
every wrong one, however slow the host, and green for a slow host alone."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "ci/windows-disk-number-check.py"
IMAGE = 2


@pytest.fixture
def check():
    spec = importlib.util.spec_from_file_location("disk_number_check", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _collector(check, host_ms, breaks=None):
    """disk_health_windows() on a host whose every Storage read ends host_ms
    after the process started: two disks with counters and one image."""

    def collect(bounds):
        if host_ms >= bounds.process_seconds * 1000:
            return None
        skipped = host_ms >= bounds.msft_disk_skip_after_ms
        numbers = {"a": 0, "b": 1, "image": IMAGE}
        agents = bounds == check.DEFAULT_BOUNDS
        if agents and breaks == "wrong with the agent's bounds":
            numbers = {"a": 1, "b": 0, "image": IMAGE}
        if breaks == "wrong image":
            numbers = {"a": 0, "b": IMAGE, "image": 1}
        if breaks == "never numbered" or (skipped and breaks != "skip ignored"):
            numbers = dict.fromkeys(numbers)
        rows = []
        for name, number in numbers.items():
            row = dict.fromkeys(check.KEYS, "x")
            row.update(ObjectId=name, DiskNumber=number)
            row["BusType"] = 15 if name == "image" else 17
            counted = name != "image" and breaks != "no counters"
            if counted and host_ms < bounds.reliability_budget_ms:
                row["reliability"] = {"Wear": 0}
            rows.append(row)
        if skipped and breaks == "skip loses the image":
            rows.pop()
        return rows

    return collect


def _run(check, monkeypatch, collector):
    """The check's failure text, None when it passes."""
    monkeypatch.setattr(check, "disk_health_windows", collector)
    monkeypatch.setattr(check, "_disks_with_counters", lambda: {"a", "b"})
    io_rows = {f"PhysicalDrive{n}": object() for n in range(3)}
    monkeypatch.setattr(
        check, "psutil", SimpleNamespace(disk_io_counters=lambda perdisk: io_rows)
    )
    try:
        check.main([IMAGE])
    except SystemExit as failed:
        return str(failed)
    return None


@pytest.mark.parametrize(
    "host_ms, warned",
    [
        (900, None),
        # Over the 2.5 s after which the agent leaves the numbers out.
        (3_000, "no disk number after"),
        # Over the 5 s after which the agent reports no disk at all.
        (20_000, "no disk after"),
    ],
)
def test_a_slow_host_is_a_warning_never_a_failure(
    check, monkeypatch, capsys, host_ms, warned
):
    assert _run(check, monkeypatch, _collector(check, host_ms)) is None
    warnings = [
        line
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("::warning ")
    ]
    assert len(warnings) == (warned is not None)
    assert warned is None or warned in warnings[0]


@pytest.mark.parametrize("host_ms", [900, 3_000])
@pytest.mark.parametrize(
    "breaks, message",
    [
        ("wrong image", "attached image disk 2"),
        ("never numbered", "DiskNumber is None"),
        ("no counters", "reliability on []"),
        ("skip ignored", "a disk is still numbered"),
        ("skip loses the image", "the rows differ"),
    ],
)
def test_a_wrong_collector_fails_at_any_speed(
    check, monkeypatch, host_ms, breaks, message
):
    failure = _run(check, monkeypatch, _collector(check, host_ms, breaks))
    assert failure is not None and message in failure


def test_wrong_numbers_under_the_agents_bounds_alone_fail(check, monkeypatch):
    collector = _collector(check, 900, "wrong with the agent's bounds")
    failure = _run(check, monkeypatch, collector)
    assert failure is not None and failure.startswith("with the agent's bounds:")


def test_a_provider_that_never_answers_fails(check, monkeypatch):
    failure = _run(check, monkeypatch, _collector(check, 10**9))
    assert failure == "disk_health_windows() returned None"
