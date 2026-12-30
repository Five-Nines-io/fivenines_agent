"""Tests for the shared bounded streamed-body reader."""

import gzip
import json
import socket
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import MagicMock

import pytest
import requests

from fivenines_agent import http_body
from fivenines_agent.apache import apache_metrics
from fivenines_agent.caddy import caddy_metrics
from fivenines_agent.http_body import (
    BodyOverBudget,
    BodyTooLarge,
    iter_capped_body,
    read_capped_body,
)
from fivenines_agent.nginx import nginx_metrics


def _resp(chunks):
    resp = MagicMock()
    resp.iter_content = lambda chunk_size=65536: iter(chunks)
    return resp


def test_reads_body_and_closes():
    resp = _resp([b"hello ", b"", b"world"])  # empty keep-alive chunk skipped
    assert read_capped_body(resp, 1024, 5) == b"hello world"
    resp.close.assert_called_once()


def test_a_page_read_without_requests_does_not_load_it(monkeypatch):
    # node_exporter reads through http.client, and its time is counted.
    monkeypatch.delitem(sys.modules, "requests")
    assert read_capped_body(_resp([b"page"]), 1024, 5) == b"page"
    assert "requests" not in sys.modules


def test_a_page_read_while_another_thread_loads_requests(monkeypatch):
    # The module is there, its Response not yet.
    monkeypatch.setitem(sys.modules, "requests", types.ModuleType("requests"))
    assert read_capped_body(_resp([b"page"]), 1024, 5) == b"page"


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


# --- a body that comes a byte at a time, from a real server ---

TEXT = b"".join(b"metric_%d %d\n" % (n, n * n) for n in range(60))
ZIPPED = gzip.compress(TEXT)
DRIPS = {
    "plain": (b"Content-Length: %d" % len(TEXT), TEXT),
    "no length": (b"Connection: close", TEXT),
    "one chunk": (b"Transfer-Encoding: chunked", b"%x\r\n%s\r\n0\r\n\r\n"),
    "small chunks": (
        b"Transfer-Encoding: chunked",
        b"".join(b"1\r\n%c\r\n" % c for c in TEXT) + b"0\r\n\r\n",
    ),
    "gzip": (
        b"Content-Encoding: gzip\r\nContent-Length: %d" % len(ZIPPED),
        ZIPPED,
    ),
}
DRIPS["one chunk"] = (DRIPS["one chunk"][0], DRIPS["one chunk"][1] % (len(TEXT), TEXT))


@pytest.fixture
def dripping():
    """dripping(head, body, wait): the response to one request, whose body
    comes a byte at a time, `wait` seconds apart."""
    server, over = socket.create_server(("127.0.0.1", 0)), threading.Event()
    responses, threads = [], []

    def answer(head, body, wait):
        connection, _ = server.accept()
        with connection:
            connection.recv(65536)
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            connection.sendall(b"HTTP/1.1 200 OK\r\n" + head + b"\r\n\r\n")
            for at in range(len(body)):
                if over.wait(wait) if wait else over.is_set():
                    return
                try:
                    connection.sendall(body[at : at + 1])
                except OSError:
                    return  # the reader left before the end

    def ask(head, body, wait):
        thread = threading.Thread(target=answer, args=(head, body, wait), daemon=True)
        thread.start()
        threads.append(thread)
        url = f"http://127.0.0.1:{server.getsockname()[1]}/"
        responses.append(requests.get(url, stream=True, timeout=5))
        return responses[-1]

    yield ask
    over.set()
    for response in responses:
        response.close()
    for thread in threads:
        thread.join(10)
    server.close()


@pytest.mark.parametrize("kind", DRIPS)
def test_a_body_in_pieces_is_read_whole(dripping, kind):
    assert read_capped_body(dripping(*DRIPS[kind], 0), len(TEXT), 30) == TEXT


@pytest.mark.parametrize("kind", DRIPS)
def test_a_body_that_drips_is_given_up_at_the_deadline(dripping, kind):
    """No wait of the socket is long: only the reader's own clock ends it."""
    head, body = DRIPS[kind]
    response = dripping(head, body, 0.02)
    before = time.monotonic()
    with pytest.raises(BodyOverBudget):
        read_capped_body(response, 1 << 20, 0.5)
    # The whole body takes more than 4 seconds.
    assert len(body) * 0.02 > 4
    assert time.monotonic() - before < 3


@pytest.mark.parametrize("kind", ["plain", "one chunk"])
def test_a_body_cut_before_its_end_is_an_error(dripping, kind):
    head, body = DRIPS[kind]
    with pytest.raises(requests.exceptions.ChunkedEncodingError):
        read_capped_body(dripping(head, body[:100], 0), 1 << 20, 30)


# --- the local status pages (nginx, Apache, Caddy) ---

NGINX_PAGE = (
    b"Active connections: 7 \nserver accepts handled requests\n"
    b" 5 5 5%s \nReading: 0 Writing: 1 Waiting: 6 \n"
)


def _page(name, padding):
    """A page its collector reads, *padding* bytes longer than it need be."""
    if name == "nginx":
        return NGINX_PAGE % (b" 5" * (padding // 2))
    if name == "apache":
        return b"BusyWorkers: 7\nX: " + b"y" * padding + b"\n"
    return json.dumps({"apps": {}}).encode() + b" " * padding


STATUS_PAGES = [
    ("nginx", nginx_metrics, "active_connections", 7),
    ("apache", apache_metrics, "busy_workers", 7),
    ("caddy", caddy_metrics, "config_loaded", True),
]


@pytest.fixture
def status_server():
    """A loopback server that answers every path with `server.page`, but /old,
    which redirects."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            moved = self.path.startswith("/old")
            self.send_response(302 if moved else 200)
            if moved:
                self.send_header("Location", self.path.replace("/old", "/new"))
            body = b"" if moved else server.page
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass  # the reader left before the end

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.url = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(10)
    server.server_close()


@pytest.mark.parametrize("name, collect, key, value", STATUS_PAGES)
def test_a_status_page_past_its_size_is_not_read(
    status_server, name, collect, key, value
):
    """A page of the usual size is read, one past the collector's cap is not:
    what a status URL answers never grows the agent without limit (#452)."""
    status_server.page = _page(name, 100)
    assert collect(status_server.url)[key] == value
    status_server.page = _page(name, 9 * 1024 * 1024)
    assert collect(status_server.url) is None


@pytest.mark.parametrize("name, collect, key, value", STATUS_PAGES)
def test_a_status_page_past_its_deadline_is_not_read(
    status_server, monkeypatch, name, collect, key, value
):
    """A page that arrives too slowly is given up at the deadline, however
    steadily it comes: it never holds the collection round (#452)."""
    status_server.page = _page(name, 100)
    clock = MagicMock()
    clock.monotonic.side_effect = range(0, 1000, 6)  # 6 s between two looks
    monkeypatch.setattr(http_body, "time", clock)
    assert collect(status_server.url) is None


@pytest.mark.parametrize("name, collect, key, value", STATUS_PAGES)
def test_a_status_url_that_redirects_is_still_read(
    status_server, name, collect, key, value
):
    status_server.page = _page(name, 100)
    assert collect(status_server.url + "/old")[key] == value
