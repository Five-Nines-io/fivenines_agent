"""The `acked` health record (auto-update step 1): each METRICS payload's
outcome reaches HealthRecords, the start-up get_config never does."""

import socket
from threading import Event, Lock, local
from unittest.mock import MagicMock

import pytest

import fivenines_agent.synchronizer as synchronizer_module
from fivenines_agent.synchronizer import QueuedPayload, Synchronizer


def _sync(retry=1):
    sync = Synchronizer.__new__(Synchronizer)
    sync._stop_event = Event()
    sync.config_lock = Lock()
    sync._config_fetch_lock = Lock()
    sync.token = "t"
    sync.config = {
        "enabled": True,
        "request_options": {"timeout": 5, "retry": retry, "retry_interval": 0},
    }
    sync.queue = MagicMock()
    sync.static_data = {}
    sync._conn_local = local()
    sync.health = MagicMock()
    return sync


def _conn(status, body):
    response = MagicMock()
    response.status = status
    response.read.return_value = body
    conn = MagicMock()
    conn.getresponse.return_value = response
    return conn


METRICS = QueuedPayload(b"blob", 1.0)


def test_a_metrics_payload_answered_with_a_config_is_ok(monkeypatch):
    sync = _sync()
    monkeypatch.setattr(sync, "get_conn", lambda: _conn(200, b'{"config": {"a": 1}}'))
    sync.send_metrics(METRICS)
    sync.health.metrics_sent.assert_called_once_with("ok")
    assert sync.config == {"a": 1}


def test_the_startup_config_fetch_never_counts(monkeypatch):
    sync = _sync()
    monkeypatch.setattr(sync, "get_conn", lambda: _conn(500, b"down"))
    sync.send_metrics({"get_config": True})
    monkeypatch.setattr(sync, "get_conn", lambda: _conn(200, b'{"config": {"a": 1}}'))
    sync.send_metrics({"get_config": True})
    sync.health.metrics_sent.assert_not_called()


@pytest.mark.parametrize(
    "status, body",
    [(500, b"oops"), (200, b"<html>"), (200, b"\xff\xfe"), (200, b'{"status": "ok"}')],
)
def test_an_unusable_answer_is_answer_class(monkeypatch, status, body):
    sync = _sync()
    monkeypatch.setattr(sync, "get_conn", lambda: _conn(status, body))
    sync.send_metrics(METRICS)
    sync.health.metrics_sent.assert_called_once_with("answer")


def test_no_connection_is_network_class(monkeypatch):
    sync = _sync()
    monkeypatch.setattr(sync, "get_conn", lambda: None)
    sync.send_metrics(METRICS)
    sync.health.metrics_sent.assert_called_once_with("network")


def test_a_dropped_connection_is_network_class(monkeypatch):
    sync = _sync()
    conn = MagicMock()
    conn.request.side_effect = socket.timeout("timed out")
    monkeypatch.setattr(sync, "get_conn", lambda: conn)
    sync.send_metrics(METRICS)
    sync.health.metrics_sent.assert_called_once_with("network")


def test_the_last_attempts_class_wins(monkeypatch):
    sync = _sync(retry=2)
    conns = iter([None, _conn(503, b"busy")])
    monkeypatch.setattr(sync, "get_conn", lambda: next(conns))
    sync.send_metrics(METRICS)
    sync.health.metrics_sent.assert_called_once_with("answer")


def test_no_attempt_at_all_is_network_class(monkeypatch):
    sync = _sync(retry=0)
    sync.send_metrics(METRICS)
    sync.health.metrics_sent.assert_called_once_with("network")


def test_without_health_records_nothing_is_recorded(monkeypatch):
    sync = _sync()
    sync.health = None
    monkeypatch.setattr(sync, "get_conn", lambda: _conn(200, b'{"config": {}}'))
    sync.send_metrics(METRICS)


def test_the_constructor_keeps_the_health_records():
    health = object()
    sync = Synchronizer("t", MagicMock(), {}, health=health)
    assert sync.health is health
    assert Synchronizer("t", MagicMock()).health is None


def test_failure_class():
    assert (
        synchronizer_module._failure_class(
            synchronizer_module._HTTPStatusError("HTTP 500")
        )
        == "answer"
    )
    assert synchronizer_module._failure_class(ValueError("json")) == "answer"
    assert synchronizer_module._failure_class(OSError("reset")) == "network"
