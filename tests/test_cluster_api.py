"""fivenines_agent/cluster/api.py against a real HTTPS server."""

import gc
import json
import socket
import ssl
import sys
import threading
import time
import weakref

import pytest
import requests
import urllib3

from fivenines_agent import http_body
from fivenines_agent.cluster import api
from fivenines_agent.cluster.api import ApiClient, ApiServer, ReadError
from tests import kubernetes_api
from tests.kubernetes_api import CERTIFICATE_END, TOKEN, KubernetesApi, certificates

PODS = "/api/v1/pods"


@pytest.fixture(scope="module")
def directory(tmp_path_factory):
    path = tmp_path_factory.mktemp("api")
    certificates(path)
    return path


@pytest.fixture
def kubernetes(directory):
    with KubernetesApi(directory) as running:
        yield running


def client(server, budget=10):
    return ApiClient(server, time.monotonic() + budget)


def failure(server, path=PODS, budget=10):
    with client(server, budget) as reader:
        with pytest.raises(ReadError) as raised:
            reader.get(path)
        return raised.value.error, raised.value.cause, reader.state


def test_a_get_says_who_asks_and_reads_json(kubernetes):
    with client(kubernetes.server) as reader:
        assert reader.get("/version") == {"gitVersion": "v1.37.4+k3s1"}
        assert reader.state == {"status": "ok", "error": None}
        assert reader.certificate_end == int(CERTIFICATE_END.timestamp())
        assert not reader.silent
        reader.get("/version")
    method, path, query, headers = kubernetes.requests[0]
    assert (method, path, query) == ("GET", "/version", {})
    assert headers["Authorization"] == f"Bearer {TOKEN}"
    assert headers["Accept"] == "application/json"
    assert headers["User-Agent"].startswith("fivenines-kubernetes-agent/")


def test_a_client_that_says_nothing_holds_nobody(directory):
    """The server of these tests: its handshake is on the thread of the
    connection, not on the one that takes them."""
    running = KubernetesApi(directory)
    running.__enter__()
    with socket.create_connection(("127.0.0.1", running.port)):
        with client(running.server, budget=5) as reader:
            assert reader.get("/version")
        end = threading.Thread(target=running.__exit__, daemon=True)
        end.start()
        end.join(10)
        assert not end.is_alive()


def test_a_client_that_says_nothing_is_let_go(kubernetes, monkeypatch):
    monkeypatch.setattr(kubernetes_api, "HANDSHAKE", 0.1)
    with socket.create_connection(("127.0.0.1", kubernetes.port), 10) as silent:
        assert silent.recv(1) == b""


def _handshake(running):
    """A client that is over the handshake and says nothing."""
    context = ssl.create_default_context(cafile=running.directory / "ca.crt")
    raw = socket.create_connection(("127.0.0.1", running.port), 10)
    return context.wrap_socket(raw, server_hostname="127.0.0.1")


# There, the end of the server does not wake a thread that waits for its client: it
# goes on until IDLE. No other test waits for that thread.
@pytest.mark.skipif(sys.platform == "win32", reason="a shutdown wakes nobody there")
def test_a_client_that_stops_after_the_handshake_holds_nobody(directory):
    running = KubernetesApi(directory)
    # So that the end waits for the thread of each connection.
    running._server.daemon_threads = False
    running.__enter__()
    with _handshake(running) as silent:
        with client(running.server, budget=5) as reader:
            assert reader.get("/version")
        end = threading.Thread(target=running.__exit__, daemon=True)
        end.start()
        end.join(10)
        assert not end.is_alive()
        assert silent.recv(1) == b""


def test_a_client_that_stops_after_the_handshake_is_let_go(kubernetes, monkeypatch):
    monkeypatch.setattr(kubernetes_api, "IDLE", 0.1)
    with _handshake(kubernetes) as silent:
        assert silent.recv(1) == b""


def test_the_token_is_read_again_at_each_call(directory, tmp_path):
    for name in ("ca.crt", "server.pem", "token"):
        (tmp_path / name).write_bytes((directory / name).read_bytes())
    with KubernetesApi(tmp_path) as kubernetes, client(kubernetes.server) as reader:
        reader.get("/version")
        (tmp_path / "token").write_text("the.next.one", encoding="ascii")
        reader.get("/version")
        sent = [headers["Authorization"] for *_rest, headers in kubernetes.requests]
    assert sent == [f"Bearer {TOKEN}", "Bearer the.next.one"]


# Windows refuses a test's name, which pytest puts in its environment, past 32767
# characters.
@pytest.mark.parametrize(
    "content",
    [b"", b"two words", b"x\r\nHost: y", b"a" * 65537],
    ids=["empty", "blank", "header", "long"],
)
def test_a_file_that_holds_no_token_sends_nothing(kubernetes, tmp_path, content):
    (tmp_path / "token").write_bytes(content)
    server = kubernetes.server
    server.token_file = str(tmp_path / "token")
    assert failure(server) == (
        "forbidden",
        "token file: not a token",
        {"status": "refused", "error": "forbidden"},
    )
    assert kubernetes.requests == []


def test_a_missing_token_sends_nothing(kubernetes, tmp_path):
    server = kubernetes.server
    server.token_file = str(tmp_path / "none")
    assert failure(server)[:2] == ("forbidden", "token file: FileNotFoundError")
    assert kubernetes.requests == []


OK = {"status": "ok", "error": None}


@pytest.mark.parametrize(
    "status, error, state",
    [
        (401, "forbidden", {"status": "refused", "error": "forbidden"}),
        (403, "forbidden", OK),
        (404, "not_found", OK),
        (408, "timeout", OK),
        (410, "expired", OK),
        (418, "http_error", OK),
        (429, "throttled", OK),
        (500, "http_error", {"status": "unreachable", "error": "http_error"}),
        (504, "timeout", {"status": "unreachable", "error": "timeout"}),
    ],
)
def test_each_status_has_its_word(kubernetes, status, error, state):
    kubernetes.fail(PODS, (status, {"message": "planted"}))
    assert failure(kubernetes.server) == (error, f"HTTP {status}", state)


def test_a_redirect_is_never_followed(kubernetes):
    kubernetes.fail(PODS, (302, "", {"Location": kubernetes.url + "/elsewhere"}))
    assert failure(kubernetes.server)[:2] == ("http_error", "HTTP 302")
    assert [path for _m, path, _q, _h in kubernetes.requests] == [PODS]


@pytest.mark.parametrize(
    "body",
    [b"{", b"[]", b"\xff", b"[" * 200_000, b'"planted"'],
    ids=["cut", "list", "bytes", "deep", "text"],
)
def test_an_answer_that_is_not_a_json_object(kubernetes, body):
    kubernetes.fail(PODS, (200, body))
    error, cause, state = failure(kubernetes.server)
    assert (error, state) == ("bad_json", OK)
    assert "planted" not in cause


def test_an_answer_that_cannot_be_inflated(kubernetes):
    kubernetes.fail(PODS, (200, b"not gzip", {"Content-Encoding": "gzip"}))
    assert failure(kubernetes.server)[0] == "bad_json"


def test_an_answer_past_the_cap(kubernetes, monkeypatch):
    monkeypatch.setattr(api, "BODY_MAX", 100)
    kubernetes.fail(PODS, (200, json.dumps({"items": ["x" * 200]})))
    assert failure(kubernetes.server)[:2] == ("bad_json", "too large")


def test_the_certificate_is_checked_against_the_clusters_ca(kubernetes, tmp_path):
    certificates(tmp_path)
    server = kubernetes.server
    server.ca_file = str(tmp_path / "ca.crt")
    unreachable = {"status": "unreachable", "error": "tls_error"}
    assert failure(server) == ("tls_error", "SSLError", unreachable)
    assert kubernetes.requests == []


@pytest.mark.parametrize(
    "address, code",
    [
        ("127.0.0.1", None),
        ("192.0.2.77", 64),  # X509_V_ERR_IP_ADDRESS_MISMATCH
        ("another CA", 20),  # X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
    ],
)
def test_the_certificates_have_no_other_fault(tmp_path, address, code):
    """The checks of Python 3.13, whatever the one that runs this: what is
    refused in these tests is for the reason they name."""
    known = code == 20
    certificates(tmp_path, *[] if known else [address])
    with KubernetesApi(tmp_path) as running:
        if known:
            certificates(tmp_path)
        context = ssl.create_default_context(cafile=tmp_path / "ca.crt")
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        found = None
        with socket.create_connection(("127.0.0.1", running.port), 10) as here:
            try:
                context.wrap_socket(here, server_hostname="127.0.0.1").close()
            except ssl.SSLCertVerificationError as e:
                found = e.verify_code
        assert found == code


def test_without_the_clusters_ca_nothing_is_sent(kubernetes, tmp_path):
    server = kubernetes.server
    server.ca_file = str(tmp_path / "none.crt")
    assert failure(server)[0] == "tls_error"
    assert kubernetes.requests == []


def test_the_environment_changes_nothing(kubernetes, monkeypatch):
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/nowhere")
    with client(kubernetes.server) as reader:
        assert reader.get("/version")


def test_nobody_listens(directory):
    server = ApiServer(
        "https://127.0.0.1:1", str(directory / "token"), str(directory / "ca.crt")
    )
    error, _cause, state = failure(server)
    assert (error, state) == (
        "unreachable",
        {"status": "unreachable", "error": "unreachable"},
    )


def test_no_answer_in_time(kubernetes, monkeypatch):
    monkeypatch.setattr(api, "READ_TIMEOUT", 0.1)
    released = threading.Event()
    kubernetes.fail(PODS, lambda _handler: released.wait(10))
    try:
        assert failure(kubernetes.server)[:2] == ("timeout", "ReadTimeout")
    finally:
        released.set()


def test_an_answer_that_stops_in_the_middle_is_a_timeout():
    cut = requests.exceptions.ConnectionError(
        urllib3.exceptions.ReadTimeoutError(None, "/", "Read timed out.")
    )
    assert api._error_of(cut) == "timeout"


def trickle(released, status=200, **headers):
    def answer(handler):
        handler.send_response(status)
        for name, value in headers.items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", "100000")
        handler.end_headers()
        while not released.wait(0.05):
            handler.wfile.write(b" ")
            handler.wfile.flush()

    return answer


def test_the_budget_cuts_a_call_that_trickles_in(kubernetes):
    """Nothing else ends this one: each byte of a header starts the timeout of
    requests again. The read of a body ends by itself at the same moment."""
    released = threading.Event()

    def endless_header(handler):
        handler.wfile.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
        while not released.wait(0.05):
            handler.wfile.write(b"a")
        handler.close_connection = True

    kubernetes.fail(PODS, endless_header)
    try:
        # Long enough for the first byte on a slow machine: requests is given
        # what is left as its own timeout.
        with client(kubernetes.server, budget=3) as reader:
            started = time.monotonic()
            with pytest.raises(ReadError) as raised:
                reader.get(PODS)
            assert time.monotonic() - started < 8
            assert (raised.value.error, raised.value.cause) == ("deadline", "cut")
            assert reader.abandoned.is_alive()
            # Windows can wake a little before the time is up.
            reader._deadline += 10
            with pytest.raises(ReadError) as raised:
                reader.get("/version")
            assert (raised.value.error, raised.value.cause) == ("deadline", "not asked")
            abandoned = reader.abandoned
        assert len(kubernetes.requests) == 1
    finally:
        released.set()
    abandoned.join(10)
    assert not abandoned.is_alive()


def test_the_body_of_a_redirect_is_not_read(kubernetes):
    released = threading.Event()
    kubernetes.fail(PODS, trickle(released, 302, Location="/version"))
    try:
        assert failure(kubernetes.server, budget=3)[:2] == ("http_error", "HTTP 302")
    finally:
        released.set()


def test_the_budget_ends_while_the_body_is_read(kubernetes, monkeypatch):
    def late(_response, _cap, _left):
        reader._deadline = 0
        raise api.BodyOverBudget("late")

    monkeypatch.setattr(api, "read_capped_body", late)
    with client(kubernetes.server) as reader:
        with pytest.raises(ReadError) as raised:
            reader.get("/version")
    assert (raised.value.error, raised.value.cause) == ("deadline", "cut")


def test_nothing_is_asked_once_the_budget_is_spent(kubernetes):
    unreachable = {"status": "unreachable", "error": "deadline"}
    assert failure(kubernetes.server, budget=0) == (
        "deadline",
        "not asked",
        unreachable,
    )
    assert kubernetes.requests == []


def test_a_list_is_read_page_by_page(kubernetes, monkeypatch):
    monkeypatch.setattr(api, "PAGE_LIMIT", 2)
    kubernetes.lists["pods"] = [{"n": n} for n in range(5)]
    with client(kubernetes.server) as reader:
        found = list(reader.objects(PODS, {"fieldSelector": "a=b"}, "application/x"))
    assert found == [{"n": n} for n in range(5)]
    assert kubernetes.asked("pods") == [
        {"fieldSelector": "a=b", "limit": "2"},
        {"fieldSelector": "a=b", "limit": "2", "continue": "2"},
        {"fieldSelector": "a=b", "limit": "2", "continue": "4"},
    ]
    assert {h["Accept"] for *_rest, h in kubernetes.requests} == {"application/x"}


def test_an_empty_list_has_no_object(kubernetes):
    with client(kubernetes.server) as reader:
        assert list(reader.objects(PODS)) == []


def test_a_page_past_the_cap_is_asked_for_with_fewer_objects(kubernetes, monkeypatch):
    monkeypatch.setattr(api, "PAGE_LIMIT", 8)
    monkeypatch.setattr(api, "BODY_MAX", 300)
    sizes = [1, 1, 200, 200, 1, 1, 1, 1, 1, 1, 1, 1]
    kubernetes.lists["pods"] = [{"n": n, "x": "x" * s} for n, s in enumerate(sizes)]
    with client(kubernetes.server) as reader:
        found = [item["n"] for item in reader.objects(PODS)]
    assert found == list(range(12))
    asked = [(q.get("continue"), q["limit"]) for q in kubernetes.asked("pods")]
    # Down to what fits, at the same place, then up again.
    assert asked == [
        (None, "8"),
        (None, "4"),
        (None, "2"),
        ("2", "3"),
        ("2", "1"),
        ("3", "2"),
        ("5", "3"),
        ("8", "4"),
    ]


def test_a_page_past_the_cap_does_not_stay_in_memory(kubernetes, monkeypatch):
    """Not until the next collection either: a list can hold many."""
    made = []

    class Buffer(bytearray):
        def __init__(self):
            super().__init__()
            made.append(weakref.ref(self))

    monkeypatch.setattr(http_body, "bytearray", Buffer, raising=False)
    monkeypatch.setattr(api, "PAGE_LIMIT", 4)
    monkeypatch.setattr(api, "BODY_MAX", 300)
    kubernetes.lists["pods"] = [{"x": "x" * 200} for _ in range(6)]
    gc.disable()
    try:
        with client(kubernetes.server) as reader:
            for _item in reader.objects(PODS):
                # One at most, the page in hand.
                assert sum(buffer() is not None for buffer in made) <= 1
        assert len(made) > 6
        assert not [buffer for buffer in made if buffer() is not None]
    finally:
        gc.enable()


def test_the_cap_on_an_answer():
    """An answer weighs up to 16 times its text once parsed: a quarter of the
    pod's 256 MB. No memory is measured here."""
    assert api.BODY_MAX * 16 <= 64 * 1024 * 1024


def test_one_object_past_the_cap(kubernetes, monkeypatch):
    monkeypatch.setattr(api, "BODY_MAX", 300)
    kubernetes.lists["pods"] = [{"x": "x" * 400}]
    with client(kubernetes.server) as reader:
        with pytest.raises(ReadError) as raised:
            list(reader.objects(PODS))
    assert (raised.value.error, raised.value.cause) == ("bad_json", "too large")
    assert kubernetes.asked("pods")[-1]["limit"] == "1"
    # Where a limit is ignored, fewer objects is not a question to ask.
    kubernetes.requests.clear()
    with client(kubernetes.server) as reader:
        with pytest.raises(ReadError, match="too large"):
            list(reader.objects(PODS, whole=True))
    assert kubernetes.asked("pods") == [{}]


def test_a_pod_that_may_not_start_a_thread(kubernetes, monkeypatch):
    def start(_thread):
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patched:
        patched.setattr(threading.Thread, "start", start)
        with client(kubernetes.server) as reader:
            with pytest.raises(ReadError) as raised:
                reader.get(PODS)
            assert reader.no_thread is True
            patched.undo()
            reader.get(PODS)
            assert reader.no_thread is False
            # One call without a thread is not a pod without one.
            patched.setattr(threading.Thread, "start", start)
            with pytest.raises(ReadError):
                reader.get(PODS)
            assert reader.no_thread is False
    assert (raised.value.error, raised.value.cause) == ("unreachable", "no thread")


class Watched(dict):
    """A dict that a WeakSet can hold."""

    __hash__ = object.__hash__


def test_a_page_is_forgotten_before_the_next_is_asked_for(kubernetes, monkeypatch):
    held = weakref.WeakSet()
    seen = []

    def get(self, _path, params, _accept):
        gc.collect()
        seen.append(len(held))
        page = [Watched(n=n) for n in range(3)]
        held.update(page)
        following = "more" if "continue" not in params else ""
        return {"metadata": {"continue": following}, "items": page}

    monkeypatch.setattr(ApiClient, "get", get)
    with client(kubernetes.server) as reader:
        for item in reader.objects(PODS):
            assert item["n"] in range(3)
    # The last one, still in the hands of whoever reads.
    assert seen == [0, 1]


def test_the_budget_ends_between_two_objects(kubernetes):
    kubernetes.lists["pods"] = [{"n": n} for n in range(3)]
    with client(kubernetes.server) as reader:
        found = reader.objects(PODS)
        assert next(found) == {"n": 0}
        reader._deadline = 0
        with pytest.raises(ReadError) as raised:
            next(found)
    assert (raised.value.error, raised.value.cause) == ("deadline", "cut")


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"items": {}},
        {"items": [1]},
        {"items": [{}], "metadata": {"continue": False}},
        {"items": [{}], "metadata": {"continue": 0}},
        {"items": [{}], "metadata": ["x"]},
        {"items": [{}]},
    ],
    ids=repr,
)
def test_an_answer_that_is_not_a_list(kubernetes, body):
    kubernetes.fail(PODS, (200, body))
    with client(kubernetes.server) as reader:
        with pytest.raises(ReadError) as raised:
            list(reader.objects(PODS))
    assert raised.value.error == "bad_json"


def test_the_token_never_travels_in_clear():
    with pytest.raises(ValueError):
        ApiServer("http://192.0.2.1", "token", "ca.crt")
