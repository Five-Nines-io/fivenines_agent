"""Tests for the temperatures collector.

psutil only provides sensors_temperatures() on Linux and FreeBSD; on Windows
and macOS the attribute does not exist at all, and the collector must report
an empty map rather than raise.
"""

from typing import NamedTuple, Optional

import psutil

from fivenines_agent.temperatures import temperatures


class shwtemp(NamedTuple):
    label: str
    current: float
    high: Optional[float]
    critical: Optional[float]


def test_temperatures_without_psutil_support_is_empty(monkeypatch):
    monkeypatch.delattr(psutil, "sensors_temperatures", raising=False)
    assert temperatures() == {}


def test_temperatures_returns_the_psutil_reading(monkeypatch):
    reading = {
        "coretemp": [
            shwtemp(label="Package id 0", current=48.0, high=80.0, critical=100.0),
            shwtemp(label="Core 0", current=45.0, high=80.0, critical=100.0),
        ],
        "nvme": [shwtemp(label="Composite", current=37.85, high=None, critical=None)],
    }
    monkeypatch.setattr(psutil, "sensors_temperatures", lambda: reading, raising=False)
    assert temperatures() == reading


def test_a_threshold_psutil_divided_too_often_is_unknown(monkeypatch):
    """psutil divides a thermal zone's threshold by 1000 once more for each
    trip point it reads after it, in an order that changes with each start:
    95 degrees come as 0.095, which any reading is above."""

    def read(high, critical):
        sensor = shwtemp(label="", current=42.0, high=high, critical=critical)
        monkeypatch.setattr(
            psutil, "sensors_temperatures", lambda: {"cpu": [sensor]}, raising=False
        )
        ((only,),) = temperatures().values()
        assert (only.label, only.current) == ("", 42.0)
        return only.high, only.critical

    assert read(0.095, 0.095) == (None, None)
    assert read(70.0, 0.000095) == (70.0, None)
    assert read(-5.0, 95.0) == (-5.0, 95.0)
    assert read(None, 0.0) == (None, 0.0)
