"""Tests for the shared bounded streamed-body reader."""

import time
from unittest.mock import MagicMock

import pytest

from fivenines_agent.http_body import (
    BodyOverBudget,
    BodyTooLarge,
    iter_capped_body,
    read_capped_body,
)


def _resp(chunks):
    resp = MagicMock()
    resp.iter_content = lambda chunk_size=65536: iter(chunks)
    return resp


def test_reads_body_and_closes():
    resp = _resp([b"hello ", b"", b"world"])  # empty keep-alive chunk skipped
    assert read_capped_body(resp, 1024, 5) == b"hello world"
    resp.close.assert_called_once()


def test_byte_cap_raises_and_closes():
    resp = _resp([b"x" * 100])
    with pytest.raises(BodyOverBudget):
        read_capped_body(resp, 64, 5)
    resp.close.assert_called_once()


def test_wall_clock_deadline_raises(monkeypatch):
    """requests' timeout is per-socket-op; a trickling endpoint never trips
    it, so the reader enforces its own wall-clock deadline."""
    clock = iter([0.0, 100.0])  # deadline computation, then first chunk check
    monkeypatch.setattr(time, "monotonic", lambda: next(clock))
    # An empty chunk counts too: a stream of them would never end.
    resp = _resp([b"", b"b"])
    with pytest.raises(BodyOverBudget):
        read_capped_body(resp, 1024, 5)
    resp.close.assert_called_once()


def test_transport_error_propagates_but_still_closes():
    def broken(chunk_size=65536):
        yield b"partial"
        raise OSError("connection reset")

    resp = MagicMock()
    resp.iter_content = broken
    with pytest.raises(OSError):
        read_capped_body(resp, 1024, 5)
    resp.close.assert_called_once()


def test_over_budget_is_a_value_error():
    """Callers map ValueError (tsdb) or any Exception (rabbitmq/php_fpm) onto
    their module contracts; BodyOverBudget must stay a ValueError subclass."""
    assert issubclass(BodyOverBudget, ValueError)


def test_iter_yields_chunks_and_never_a_byte_past_the_cap():
    resp = _resp([b"abc", b"", b"def", b"g"])
    chunks = iter_capped_body(resp, 6, 5)
    assert [next(chunks), next(chunks)] == [b"abc", b"def"]
    with pytest.raises(BodyTooLarge):
        next(chunks)
    # The response is the caller's to close.
    resp.close.assert_not_called()


def test_iter_does_not_count_the_time_the_caller_takes(monkeypatch):
    """A slow machine parsing a large page is not a slow endpoint."""
    now = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    def content(chunk_size):
        for wait in (1.0, 1.0, 1.0, 3.0):
            now[0] += wait
            yield b"x"

    resp = MagicMock()
    resp.iter_content = content
    read = 0
    with pytest.raises(BodyOverBudget) as raised:
        for _ in iter_capped_body(resp, 1024, 5):
            read += 1
            now[0] += 60.0
    # 3 seconds of reading for the first three, 6 for the fourth.
    assert read == 3
    assert not isinstance(raised.value, BodyTooLarge)
