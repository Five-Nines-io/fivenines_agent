"""ci/windows-disk-number-check.py, the test-windows step that reads the
runner's real disks: its verdict on a collector that obeys its bounds on a
host of a given speed, and on collectors that are wrong. It must be red for
every wrong one, however slow the host, and green for a slow host alone."""

import importlib.util
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import fivenines_agent.disk_health_windows as dhw

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "ci/windows-disk-number-check.py"
IMAGE = 2


@pytest.fixture(autouse=True)
def _no_wait_left_behind():
    yield
    dhw._reset_backoff()


@pytest.fixture
def check():
    spec = importlib.util.spec_from_file_location("disk_number_check", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _collector(check, host_ms, spoil=None, only=None):
    """disk_health_windows() on a host whose every Storage read ends host_ms
    after the process started: two disks with counters and one image. spoil
    makes its rows wrong, in the one collection only names or in all of them.
    A read cut at its bound makes the next one wait, as the agent's does."""
    check._last_confirmed.clear()
    dhw._reset_backoff()

    def collect(bounds):
        if time.monotonic() < dhw._next_read:
            return None
        if host_ms >= bounds.process_seconds * 1000:
            dhw._back_off(bounds.process_seconds)
            return None
        rows = []
        for number, name in enumerate(["a", "b", "image"]):
            row = dict.fromkeys(check.KEYS, "x")
            row.update(ObjectId=name, DiskNumber=number)
            row["BusType"] = 15 if name == "image" else 17
            if host_ms < bounds.msft_disk_skip_after_ms:
                check._last_confirmed[str(number)] = (number, name)
            elif str(number) not in check._last_confirmed:
                row["DiskNumber"] = None
            if name != "image" and host_ms < bounds.reliability_budget_ms:
                row["reliability"] = {"Wear": 0}
            rows.append(row)
        if spoil and only in (None, bounds):
            spoil(rows)
        return rows

    return collect


def _swap(rows):
    rows[1]["DiskNumber"], rows[2]["DiskNumber"] = 2, 1


def _set(index, **fields):
    return lambda rows: rows[index].update(fields)


def _no_number(rows):
    for row in rows:
        row["DiskNumber"] = None


def _no_counters(rows):
    for row in rows:
        row.pop("reliability", None)


def _first_without_counters(rows):
    del rows[0]["reliability"]


def _twice(rows):
    rows.insert(0, dict(rows[0], DiskNumber=rows[1]["DiskNumber"]))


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


def _warnings(capsys):
    lines = capsys.readouterr().out.splitlines()
    return [line for line in lines if line.startswith("::warning ")]


@pytest.mark.parametrize(
    "host_ms, spoil, warned",
    [
        (900, None, None),
        (900, _no_number, "no disk number after"),
        # The counters are read in a process of their own, with its own bounds.
        (900, _no_counters, "no reliability counters on 2 of 3 disks after"),
        (900, _first_without_counters, "no reliability counters on 1 of 3 disks after"),
        # Over the 9 s after which the agent leaves the numbers out.
        (
            9_500,
            None,
            "no disk number and no reliability counters on 2 of 3 disks after",
        ),
        # Over the 15 s after which the agent reports no disk at all.
        (20_000, None, "no disk after"),
    ],
)
def test_a_slow_host_is_a_warning_never_a_failure(
    check, monkeypatch, capsys, host_ms, spoil, warned
):
    collector = _collector(check, host_ms, spoil, check.DEFAULT_BOUNDS)
    assert _run(check, monkeypatch, collector) is None
    warnings = _warnings(capsys)
    assert len(warnings) == (warned is not None)
    assert warned is None or warned in warnings[0]


@pytest.mark.parametrize("host_ms", [900, 3_000])
@pytest.mark.parametrize(
    "spoil, message",
    [
        (_swap, "attached image disk 2"),
        (_no_number, "DiskNumber is None"),
        (_set(0, DiskNumber=None), "DiskNumber is None"),
        (_no_counters, "reliability on []"),
        (_set(2, BusType="15"), "BusType is str"),
        (_set(0, Extra=1), "row keys"),
        (_twice, "a DiskNumber is reported twice"),
        (list.pop, "attached image disk 2"),
    ],
)
def test_a_wrong_collector_fails_at_any_speed(
    check, monkeypatch, host_ms, spoil, message
):
    failure = _run(
        check, monkeypatch, _collector(check, host_ms, spoil, check.UNHURRIED)
    )
    assert failure is not None and message in failure


@pytest.mark.parametrize("host_ms", [900, 3_000])
@pytest.mark.parametrize(
    "spoil, message",
    [
        (_no_number, "the rows differ"),
        (_set(0, DiskNumber=None), "the rows differ"),
        (_swap, "the rows differ"),
        (_no_counters, "the reliability counters differ"),
        (_set(2, SerialNumber=None), "the rows differ"),
        (_set(0, Extra=1), "the rows differ"),
        (_twice, "the rows differ"),
        (list.pop, "the rows differ"),
    ],
)
def test_a_skipped_read_costs_nothing_after_one_that_was_made(
    check, monkeypatch, host_ms, spoil, message
):
    collector = _collector(check, host_ms, spoil, check.SKIPPING)
    failure = _run(check, monkeypatch, collector)
    assert failure is not None and f"MSFT_Disk skipped: {message}" in failure


def test_a_collector_that_never_skips_the_read_fails(check, monkeypatch):
    collector = _collector(check, 900)
    failure = _run(
        check,
        monkeypatch,
        lambda bounds: collector(
            check.UNHURRIED if bounds == check.SKIPPING else bounds
        ),
    )
    assert failure == "MSFT_Disk skipped: numbered without a read"


@pytest.mark.parametrize(
    "host_ms, spoil, message",
    [
        (900, _swap, "the rows differ"),
        (900, lambda rows: rows[2].pop("ObjectId"), "the rows differ"),
        (900, _set(0, DiskNumber=None), "the rows differ"),
        (900, _set(1, DiskNumber=True), "the rows differ"),
        (900, _set(2, BusType=17), "the rows differ"),
        (900, _twice, "the rows differ"),
        (900, _set(2, reliability={}), "reliability on a disk that has none"),
        # What a slow host leaves out never takes a disk with it.
        (3_000, list.pop, "the rows differ"),
        (3_000, list.clear, "the rows differ"),
    ],
)
def test_a_wrong_answer_under_the_agents_bounds_alone_fails(
    check, monkeypatch, host_ms, spoil, message
):
    collector = _collector(check, host_ms, spoil, check.DEFAULT_BOUNDS)
    failure = _run(check, monkeypatch, collector)
    assert failure is not None and f"agent's bounds: {message}" in failure


def test_a_missing_disk_is_not_said_to_have_lost_its_counters(
    check, monkeypatch, capsys
):
    collector = _collector(check, 900, lambda rows: rows.pop(0), check.DEFAULT_BOUNDS)
    assert "agent's bounds: the rows differ" in _run(check, monkeypatch, collector)
    assert _warnings(capsys) == []


def test_a_provider_that_never_answers_fails(check, monkeypatch, capsys):
    failure = _run(check, monkeypatch, _collector(check, 10**9))
    assert failure == "disk_health_windows() returned None"
    assert "no disk after" in _warnings(capsys)[0]
