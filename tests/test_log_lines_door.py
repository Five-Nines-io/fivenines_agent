"""log_lines_door.py, against a small server of the tests."""

import gzip
import http.client
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fivenines_agent import log_lines_door
from fivenines_agent.log_lines_door import NO_ANSWER, Answer, Door
from fivenines_agent.server_address import ServerAddress

DATA = gzip.compress(b'{"v": 1}')
HERE = ServerAddress("logs.fivenines.io", 443, True)
THERE = ServerAddress("logs-2.fivenines.io", 443, True)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.seen = []
        self.peers = set()
        self.asked = []
        self.answer = (200, {}, b'{"seq": 1, "wait_s": 2}')
        self.before = None
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def connect(self, address):
        self.asked.append(address)
        return http.client.HTTPConnection("127.0.0.1", self.server_port)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.path, dict(self.headers), body))
        self.server.peers.add(self.client_address)
        if self.server.before is not None:
            self.server.before(self)
        status, headers, answer = self.server.answer
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    server = Server()
    yield server
    server.shutdown()
    server.server_close()


def test_a_send(server):
    assert Door(server.connect).post(DATA, "made-up", HERE) == Answer(
        200, {"seq": 1, "wait_s": 2}, None
    )
    ((path, headers, body),) = server.seen
    assert path == "/logs/v1/lines" and body == DATA
    contract = {
        "Authorization": 'Token token="made-up"',
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
    }
    assert {name: headers[name] for name in contract} == contract
    assert "Transfer-Encoding" not in headers


def test_a_large_body_goes_whole(server):
    data = bytes(range(256)) * 5000
    Door(server.connect).post(data, "made-up", HERE)
    assert server.seen[0][2] == data


def test_one_connection_for_several_sends(server):
    door = Door(server.connect)
    for _ in range(3):
        assert door.post(DATA, "made-up", HERE).status == 200
    assert len(server.peers) == 1


def test_a_connection_closed_meanwhile_is_made_again(server):
    door = Door(server.connect)
    door.post(DATA, "made-up", HERE)
    door._kept[0].sock.shutdown(socket.SHUT_RDWR)
    assert door.post(DATA, "made-up", HERE).status == 200
    assert len(server.peers) == 2


@pytest.mark.parametrize(
    "said, seconds",
    [(None, None), ("20", 20), (" 7 ", 7), ("-1", None), ("soon", None), ("1.5", None)],
)
def test_retry_after(server, said, seconds):
    headers = {} if said is None else {"Retry-After": said}
    server.answer = (429, headers, b'{"error": "rate"}')
    assert Door(server.connect).post(DATA, "x", HERE) == Answer(
        429, {"error": "rate"}, seconds
    )


DEEP = pytest.param(b"[" * 60_000, id="deep nesting")


@pytest.mark.parametrize("body", [b"", b"<html>", b"[1]", b"null", DEEP])
def test_a_body_that_says_nothing(server, body):
    server.answer = (503, {}, body)
    assert Door(server.connect).post(DATA, "x", HERE) == Answer(503, {}, None)


def test_a_body_too_long_is_not_read_whole(server):
    server.answer = (200, {}, json.dumps({"x": "y" * 200_000}).encode())
    door = Door(server.connect)
    assert door.post(DATA, "x", HERE) == Answer(200, {}, None)
    assert door._kept == []


def test_no_connection():
    assert Door(lambda address: None).post(DATA, "x", HERE) == NO_ANSWER

    def refused(address):
        raise ConnectionRefusedError

    assert Door(refused).post(DATA, "x", HERE) == NO_ANSWER


def test_a_server_that_hangs_up(server):
    server.before = lambda handler: handler.connection.shutdown(socket.SHUT_RDWR)
    assert Door(server.connect).post(DATA, "x", HERE) == NO_ANSWER


def test_a_server_that_does_not_answer(server, monkeypatch):
    """On the connection of an earlier send, too: not asked twice."""
    monkeypatch.setattr(log_lines_door, "ANSWER_WAIT", 0.2)
    door = Door(server.connect)
    door.post(DATA, "x", HERE)
    free = threading.Event()
    server.before = lambda handler: free.wait(10)
    began = time.monotonic()
    assert door.post(DATA, "x", HERE) == NO_ANSWER
    assert time.monotonic() - began < 5
    free.set()
    assert len(server.seen) == 2


def test_an_answer_that_trickles_in_is_left(server, monkeypatch):
    monkeypatch.setattr(log_lines_door, "WHOLE_WAIT", 0.3)
    free = threading.Event()
    server.before = lambda handler: free.wait(10)
    door = Door(server.connect)
    old = door._kept
    assert door.post(DATA, "x", HERE) == NO_ANSWER
    # What the one that was left still keeps is never used.
    assert door._kept is not old
    # One at a time: no other begins while it lives.
    for _ in range(5):
        assert door.post(DATA, "x", HERE) == NO_ANSWER
    assert [t.name for t in threading.enumerate()].count("log-lines-send") == 1
    free.set()
    door._left.join(5)
    server.before = lambda handler: None
    assert door.post(DATA, "x", HERE).status == 200


def test_another_address_has_a_connection_of_its_own(server):
    """The one kept is closed, and never asked again."""
    door = Door(server.connect)
    door.post(DATA, "x", HERE)
    (kept,) = door._kept
    assert door.post(DATA, "x", HERE).status == 200 and door._kept == [kept]
    assert door.post(DATA, "x", THERE).status == 200
    assert kept.sock is None and door._kept != [kept]
    assert door.post(DATA, "x", THERE).status == 200
    assert server.asked == [HERE, THERE] and len(server.peers) == 2


def test_no_send_to_an_address_while_one_to_another_is_under_way(server, monkeypatch):
    monkeypatch.setattr(log_lines_door, "WHOLE_WAIT", 0.3)
    free = threading.Event()
    server.before = lambda handler: free.wait(10)
    door = Door(server.connect)
    assert door.post(DATA, "x", HERE) == NO_ANSWER
    assert door.post(DATA, "x", THERE) == NO_ANSWER
    assert server.asked == [HERE]
    free.set()
    door._left.join(5)
    assert door.post(DATA, "x", THERE).status == 200
    assert server.asked == [HERE, THERE]


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_a_redirect_is_not_followed(server, status):
    to = f"http://127.0.0.1:{server.server_port}/elsewhere"
    server.answer = (status, {"Location": to}, b"")
    assert Door(server.connect).post(DATA, "x", HERE) == Answer(status, {}, None)
    assert [path for path, _, _ in server.seen] == ["/logs/v1/lines"]
