"""What nodes, pods and volumes use: the kubelets, over real connections, and
metrics.k8s.io."""

import json
import pathlib
import re
import socket
import threading
import time
import types

import pytest

from fivenines_agent.cluster import kubelet, reading, usage
from fivenines_agent.cluster.api import ApiServer, ReadError
from fivenines_agent.cluster.kubelet import KubeletClient, KubeletError, Summary, Volume
from fivenines_agent.cluster.reading import PATHS
from tests import kubernetes_objects as k
from tests.kubernetes_api import TOKEN, KubernetesApi, certificates, uid
from tests.test_cluster_reading import (  # noqa: F401 (fixtures)
    directory,
    kubernetes,
    lines,
    memory_after,
    outcome,
    read,
    reader_of,
)

GIB = 2**30
# A minute after the objects of kubernetes_objects are made.
SAMPLED = "2026-12-19T14:21:55Z"
CERTIFICATE_END = "2099-09-14T08:12:29Z"
ROOT = pathlib.Path(__file__).parent.parent


def as_it_is(_node, summary):
    return summary


def ask(server, port, verify=True, budget=5, address="127.0.0.1"):
    client = KubeletClient(server, verify)
    return client.summary("shop-1", address, port, time.monotonic() + budget)


def failed(*args, **kwargs):
    with pytest.raises(ReadError) as raised:
        ask(*args, **kwargs)
    assert TOKEN not in str(raised.value)
    return raised.value


def failure(*args, **kwargs):
    return failed(*args, **kwargs).error


# One kubelet


def test_a_verified_kubelet(kubernetes):  # noqa: F811
    kubernetes.summary = k.summary(
        k.pod_stats(
            "postgres-0",
            k.used(100, GIB),
            k.used(50, 7),
            claims=[("data-postgres-0", k.disk(GIB, 21 * GIB))],
        )
    )
    found = ask(kubernetes.server, kubernetes.port)
    assert found.usage == {
        "cpu_millis": 412,
        "memory_bytes": 3 * GIB,
        "disk_used_bytes": 20 * GIB,
        "disk_capacity_bytes": 80 * GIB,
        "image_disk_used_bytes": 5 * GIB,
        "image_disk_capacity_bytes": 300 * GIB,
    }
    # The containers' sum, as kubectl top shows it, not the pod's own figure.
    assert found.pods == {uid("shop/postgres-0"): (150, GIB + 7)}
    assert found.volumes == {("shop", "data-postgres-0"): Volume(GIB, 21 * GIB, False)}
    assert found.certificate_end == CERTIFICATE_END
    ((method, path, query, headers),) = kubernetes.requests
    assert (method, path, query) == ("GET", "/stats/summary", {})
    assert headers["Authorization"] == f"Bearer {TOKEN}"
    assert headers["Host"] == f"127.0.0.1:{kubernetes.port}"


@pytest.fixture(scope="module")
def stranger(tmp_path_factory):
    """Another CA's directory: what a kubelet that signs for itself shows."""
    path = tmp_path_factory.mktemp("stranger")
    certificates(path)
    return path


def test_the_token_never_reaches_a_kubelet_that_is_not_verified(
    directory, stranger  # noqa: F811
):
    trusted = ApiServer(
        "https://127.0.0.1", str(directory / "token"), str(directory / "ca.crt")
    )
    with KubernetesApi(stranger) as running:
        assert failure(trusted, running.port) == "tls_error"
        assert running.requests == []
        # Unless whoever installed the agent asked for that.
        running.summary = k.summary()
        found = ask(trusted, running.port, verify=False)
        assert found.usage["cpu_millis"] == 412
        assert found.certificate_end is None
        assert len(running.requests) == 1


def test_a_certificate_for_another_address(tmp_path):
    certificates(tmp_path, "192.0.2.77")
    with KubernetesApi(tmp_path) as running:
        assert failure(running.server, running.port) == "tls_error"
        assert running.requests == []


def test_an_ipv6_address(tmp_path, monkeypatch):
    certificates(tmp_path, "2001:db8::7")
    with KubernetesApi(tmp_path) as running:
        here = socket.create_connection
        monkeypatch.setattr(
            kubelet.socket,
            "create_connection",
            lambda _address, timeout: here(("127.0.0.1", running.port), timeout),
        )
        ask(running.server, 10250, address="2001:db8::7")
        assert running.requests[0][3]["Host"] == "[2001:db8::7]:10250"


def test_a_ca_that_cannot_be_read(directory, tmp_path):  # noqa: F811
    for ca in ("absent", "empty"):
        (tmp_path / "empty").write_text("")
        server = ApiServer("https://h", str(directory / "token"), str(tmp_path / ca))
        assert failure(server, 1) == "tls_error"
        found, unread, _next = usage.ask_kubelets(
            server, True, {"a": ("127.0.0.1", 1)}, "", time.monotonic() + 5, as_it_is
        )
        assert (found, unread["a"].error) == ({}, "tls_error")


@pytest.mark.parametrize(
    "answer, error",
    [
        ((401, "Unauthorized"), "forbidden"),
        ((403, ""), "forbidden"),
        ((404, ""), "not_found"),
        ((500, ""), "http_error"),
        ((302, "", {"Location": "https://192.0.2.9/"}), "http_error"),
        ((200, "nothing"), "bad_json"),
        ((200, []), "bad_json"),
        ((200, {"pods": []}), "bad_json"),
        ((200, "[" * 100_000), "bad_json"),
    ],
    ids=lambda value: str(value)[:20],
)
def test_an_answer_that_is_no_summary(kubernetes, answer, error):  # noqa: F811
    kubernetes.fail(kubelet.PATH, answer)
    raised = failed(kubernetes.server, kubernetes.port)
    # The certificate was verified, whatever came after.
    assert (raised.error, raised.certificate_end) == (error, CERTIFICATE_END)
    assert len(kubernetes.requests) == 1


def pour(send, start, piece):
    """Send without end, for as long as somebody listens."""
    until = time.monotonic() + 5
    try:
        send(start)
        while time.monotonic() < until:
            send(piece)
    except OSError:
        pass


@pytest.mark.parametrize(
    "start",
    [
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n",
        # http.client reads that size as "to the end".
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n",
    ],
    ids=["endless", "a length", "a chunk of -1"],
)
def test_no_more_is_taken_than_an_answer_can_be(kubernetes, start):  # noqa: F811
    kubernetes.fail(
        kubelet.PATH, lambda handler: pour(handler.wfile.write, start, b"x" * 65536)
    )
    assert (
        str(failed(kubernetes.server, kubernetes.port)) == "bad_json (answer over 4 MB)"
    )


def test_a_handshake_that_never_ends(kubernetes):  # noqa: F811
    """Records of empty messages, which OpenSSL drops without a word."""
    record = b"\x16\x03\x03\x40\x00" + b"\0" * 16384
    port = listening(lambda connection: pour(connection.sendall, b"", record * 16))
    assert str(failed(kubernetes.server, port)) == "bad_json (answer over 4 MB)"


def test_a_failure_does_not_keep_the_answer(kubernetes):  # noqa: F811
    kubernetes.fail(kubelet.PATH, (200, {"pods": ["x" * 1000]}))
    _found, unread, _next = usage.ask_kubelets(
        kubernetes.server,
        True,
        {"shop-1": ("127.0.0.1", kubernetes.port)},
        "",
        time.monotonic() + 5,
        as_it_is,
    )
    error = unread["shop-1"]
    assert str(error) == "bad_json (not a summary)"
    assert (error.__traceback__, error.__context__) == (None, None)


def test_the_kubelet_of_another_node(kubernetes):  # noqa: F811
    """An address given to a new machine while the old node is still listed."""
    kubernetes.summary = k.summary()
    kubernetes.summary["node"]["nodeName"] = "shop-2"
    raised = failed(kubernetes.server, kubernetes.port)
    # Nor is that certificate the one of the node asked for.
    assert (raised.error, raised.certificate_end) == ("unreachable", None)
    del kubernetes.summary["node"]["nodeName"]
    assert ask(kubernetes.server, kubernetes.port).usage["cpu_millis"] == 412


def test_nobody_waits_for_another_answer_past_its_time(kubernetes):  # noqa: F811
    client = KubeletClient(kubernetes.server)
    start = time.monotonic()
    with client._parsing, pytest.raises(KubeletError) as raised:
        client.summary("shop-1", "127.0.0.1", kubernetes.port, start + 0.5)
    assert raised.value.error == "timeout"
    assert time.monotonic() - start < 1.5


def test_a_kubelet_that_hangs_up(kubernetes):  # noqa: F811
    kubernetes.fail(kubelet.PATH, lambda handler: handler.wfile.write(b"nonsense\n"))
    assert failure(kubernetes.server, kubernetes.port) == "unreachable"


WHOLE = b'{"node": {"nodeName": "shop-1"}}'


def head(length):
    return f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n".encode()


@pytest.mark.parametrize("politely", [True, False])
def test_an_answer_cut_short(kubernetes, politely):  # noqa: F811
    """With TLS' own goodbye, or the connection lost."""

    for begun in (b'{"node"', WHOLE):

        def answer(handler):
            handler.wfile.write(head(999) + b"\r\n" + begun)
            if politely:
                handler.connection.unwrap()

        kubernetes.fail(kubelet.PATH, answer)
        assert failure(kubernetes.server, kubernetes.port) == "bad_json"


CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"


def nested(levels):
    """Headers that the email package reads as parts within parts."""
    return b"".join(
        b"Content-Type:multipart/mixed;boundary=b%d%s--b%d%s" % (n, b"\r" * 2, n, b"\r")
        for n in range(levels)
    )


@pytest.mark.parametrize(
    "answer",
    [
        head(9) + nested(100) + b"\r\n" + (b"\r" * 60_000 + b"\r\n") * 50 + b"\r\n",
        head(len(WHOLE)) + b"X-B: " + b"b" * 17_000 + b"\r\n\r\n" + WHOLE,
        # Long ones: a recent Python stops by itself at the hundredth.
        b"HTTP/1.1 100 Continue\r\nX-A: %s\r\n\r\n" % (b"a" * 1000) * 3000,
        CHUNKED + b"-5\r\n{}\r\n",
    ],
    ids=["parts", "long", "continue", "chunk"],
)
def test_what_is_no_http_answer(kubernetes, answer):  # noqa: F811
    """Its headers, handed to the email package, would take minutes."""
    kubernetes.fail(kubelet.PATH, lambda handler: handler.wfile.write(answer))
    start = time.monotonic()
    error = failed(kubernetes.server, kubernetes.port)
    assert time.monotonic() - start < 1.5
    assert (error.error, error.certificate_end) == ("bad_json", CERTIFICATE_END)


def test_an_answer_in_many_pieces(kubernetes):  # noqa: F811
    body = json.dumps(k.summary()).encode() + b" " * 5000
    pieces = b"".join(b"1\r\n%c\r\n" % byte for byte in body) + b"0\r\n\r\n"
    kubernetes.fail(kubelet.PATH, lambda h: h.wfile.write(CHUNKED + pieces))
    assert ask(kubernetes.server, kubernetes.port).usage["cpu_millis"] == 412


def listening(serve):
    """The port of a server that does serve(connection), once."""
    server = socket.create_server(("127.0.0.1", 0))

    def run():
        with server, server.accept()[0] as connection:
            serve(connection)

    threading.Thread(target=run, daemon=True).start()
    return server.getsockname()[1]


def trickle(send, *start):
    """Send a byte now and then, for as long as somebody listens."""
    try:
        for part in (*start, *([b" "] * 200)):
            send(part)
            time.sleep(0.05)
    except OSError:
        pass


def test_a_peer_that_ends_the_handshake(kubernetes):  # noqa: F811
    port = listening(lambda connection: connection.recv(9999))
    assert failure(kubernetes.server, port) == "unreachable"


def test_nobody_there(kubernetes):  # noqa: F811
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
    assert failure(kubernetes.server, port) == "unreachable"


@pytest.mark.parametrize(
    "answer",
    [
        lambda handler: time.sleep(3),
        lambda handler: trickle(handler.wfile.write, head(9), b"X-A: "),
        lambda handler: trickle(handler.wfile.write, head(999) + b"\r\n"),
    ],
    ids=["silent", "trickling headers", "trickling body"],
)
def test_a_slow_kubelet_never_holds_a_call_past_its_time(
    kubernetes, answer  # noqa: F811
):
    kubernetes.fail(kubelet.PATH, answer)
    start = time.monotonic()
    assert failure(kubernetes.server, kubernetes.port, budget=0.5) == "timeout"
    assert time.monotonic() - start < 1.5


def test_a_handshake_never_holds_a_call_past_its_time(kubernetes):  # noqa: F811
    for serve in (
        lambda c: time.sleep(3),
        lambda c: trickle(c.sendall, b"\x16\x03\x03\x40\x00", b"\x02"),
    ):
        port = listening(serve)
        began = time.monotonic()
        assert failure(kubernetes.server, port, budget=0.5) == "timeout"
        assert time.monotonic() - began < 1.5


def test_no_call_begins_past_its_time(kubernetes):  # noqa: F811
    assert failure(kubernetes.server, kubernetes.port, budget=-1) == "timeout"
    assert kubernetes.requests == []


# What a summary says


def reduced(*found, **node):
    return kubelet._reduced(k.summary(*found, **node), "shop-1", None)


def test_a_figure_left_out_is_unknown_and_never_0():
    found = reduced(cpu=None, fs=None, runtime=None)
    assert found.usage == dict.fromkeys(found.usage) | {"memory_bytes": 3 * GIB}


@pytest.mark.parametrize(
    "containers, expected",
    [
        ([], (None, None)),
        ([{}], (None, None)),
        # One of them ended.
        ([k.used(1, 2), {}], (1, 2)),
        ([k.used(1, 2), k.used(1, 2) | {"memory": {}}], (2, None)),
        ([k.used(1, 2), k.used(1, 2) | {"cpu": None}], (None, 4)),
        ([k.used(0, 0)], (0, 0)),
        ([k.used(1, -2)], (1, None)),
        # A part of a thousandth counts for one.
        ([{"cpu": {"usageNanoCores": 1}, "memory": {"workingSetBytes": 1}}], (1, 1)),
        ([k.used(2**31, 2**62), k.used(1, 2**62)], (None, None)),
    ],
)
def test_a_pod_is_the_sum_of_its_containers(containers, expected):
    assert reduced(k.pod_stats("a", *containers)).pods == {uid("shop/a"): expected}


def test_a_static_pod_goes_by_its_name():
    """Its uid is another one for the kubelet than for the API server."""
    found = reduced(
        k.pod_stats("etcd-shop-1", k.used(1, 2), uid="0123456789abcdef" * 2)
    )
    assert found.pods == {("shop", "etcd-shop-1"): (1, 2)}


def test_noise_makes_no_volume():
    pod = k.pod_stats("a", claims=[("empty", {}), ("half", {"usedBytes": 5})])
    assert reduced(pod).volumes == {("shop", "half"): Volume(5, None, False)}


@pytest.mark.parametrize("size", [80, 300, 200])
def test_a_volume_on_any_disk_of_the_node(size):
    pod = k.pod_stats("a", claims=[("data", k.disk(5, size * GIB))])
    assert reduced(pod).volumes[("shop", "data")].on_node_disk


# All of them


def servers_and_endpoints(count):
    return {f"shop-{n}": ("127.0.0.1", 1000 + n) for n in range(count)}


@pytest.fixture
def scripted(monkeypatch, directory):  # noqa: F811
    """ask_kubelets() with summary(port, deadline) in the place of a call."""

    def run(summary, endpoints, first="", budget=20):
        monkeypatch.setattr(
            KubeletClient,
            "summary",
            lambda _self, _name, _address, port, deadline: summary(port, deadline),
        )
        server = ApiServer("https://h", "", str(directory / "ca.crt"))
        return usage.ask_kubelets(
            server, True, endpoints, first, time.monotonic() + budget, as_it_is
        )

    return run


def test_eight_at_a_time_and_every_thread_ends(scripted):
    together, most, lock = [0], [0], threading.Lock()
    eight = threading.Barrier(8, timeout=10)

    def summary(port, _deadline):
        with lock:
            together[0] += 1
            most[0] = max(most[0], together[0])
        eight.wait()
        with lock:
            together[0] -= 1
        return port

    found, failed, _next = scripted(summary, servers_and_endpoints(40))
    assert (len(found), failed, most[0]) == (40, {}, 8)
    assert not [t for t in threading.enumerate() if t.name.startswith("kubelet")]


@pytest.mark.parametrize("allowed", [0, 1, 3])
def test_a_pod_that_may_start_few_threads(scripted, monkeypatch, allowed):
    """The figures come all the same, fewer nodes at a time."""
    start, started = threading.Thread.start, []

    def refuse(thread):
        if len(started) == allowed:
            raise RuntimeError("can't start new thread")
        started.append(thread)
        start(thread)

    monkeypatch.setattr(threading.Thread, "start", refuse)

    def summary(port, _deadline):
        time.sleep(0.01)
        return port

    found, failed, _next = scripted(summary, servers_and_endpoints(40))
    assert (len(found), failed, len(started)) == (40, {}, allowed)


def test_a_node_whose_kubelet_is_nowhere(scripted):
    endpoints = {"a": (None, 10250), "b": ("192.0.2.1", None)}
    found, failed, _next = scripted(None, endpoints)
    assert (found, {e.error for e in failed.values()}) == ({}, {"unreachable"})


@pytest.fixture
def slow(scripted, monkeypatch):
    """scripted(), one kubelet at a time, on a clock of its own: slow(seconds,
    endpoints, first) for kubelets that each take `seconds` to answer."""
    now, asked = [time.monotonic()], []
    monkeypatch.setattr(usage, "time", types.SimpleNamespace(monotonic=lambda: now[0]))
    monkeypatch.setattr(usage, "AT_ONCE", 1)

    def run(seconds, endpoints, first):
        def summary(port, deadline):
            asked.append(port - 1000)
            now[0] += min(seconds, deadline - now[0])
            if now[0] >= deadline:
                raise KubeletError("timeout", kubelet.NO_ANSWER)
            return port

        asked.clear()
        return (*scripted(summary, endpoints, first, budget=10**6), list(asked))

    return run


def test_the_next_read_begins_where_the_time_ran_out(slow):
    endpoints = servers_and_endpoints(8)
    found, failed, first, asked = slow(4.5, endpoints, "")
    assert (asked, first) == ([0, 1, 2, 3, 4], "shop-4")
    assert len(found) == 4
    assert [str(failed[f"shop-{n}"]) for n in (4, 5)] == [
        "deadline (cut)",
        "deadline (not asked)",
    ]
    _found, _failed, first, asked = slow(4.5, endpoints, first)
    assert (asked, first) == ([4, 5, 6, 7, 0], "shop-0")
    # That node is gone: from the next one.
    del endpoints["shop-0"]
    assert slow(4.5, endpoints, first)[3][0] == 1


def test_no_kubelet_is_cut_at_every_read(slow):
    """Not the same slow ones each time, the last that there is time to ask."""
    first, seen = "", set()
    for _ in range(4):
        found, _failed, first, _asked = slow(4.5, servers_and_endpoints(10), first)
        seen |= set(found)
    assert len(seen) == 10


@pytest.mark.parametrize(
    "stuck, following",
    [
        # Cut after the first eight: it comes first.
        ({9}, "shop-9"),
        # The first eight had all the time there was: others before them.
        ({0, 1, 9}, "shop-9"),
        ({3}, "shop-3"),
        (set(), "shop-0"),
    ],
)
def test_which_kubelet_comes_first(scripted, stuck, following):
    def summary(port, _deadline):
        if port - 1000 in stuck:
            raise KubeletError("timeout", kubelet.NO_ANSWER)
        return port

    endpoints = servers_and_endpoints(10)
    found, _failed, first = scripted(summary, endpoints, "shop-0", budget=2)
    assert (len(found), first) == (10 - len(stuck), following)


def test_a_read_without_time_for_a_kubelet_skips_none(scripted):
    found, failed, first = scripted(None, servers_and_endpoints(20), "shop-0", -1)
    assert (found, len(failed), first) == ({}, 20, "shop-0")


def test_a_slow_kubelet_is_a_timeout_and_a_cut_one_a_deadline(scripted):
    cause = kubelet.NO_ANSWER

    def summary(_port, _deadline):
        raise KubeletError("timeout", cause, CERTIFICATE_END)

    def said(**budget):
        error = scripted(summary, servers_and_endpoints(1), **budget)[1]["shop-0"]
        assert error.certificate_end == CERTIFICATE_END
        return error.error

    assert said() == "timeout"
    assert said(budget=2) == "deadline"
    # An answer, however little time was left.
    cause = "HTTP 504"
    assert said(budget=2) == "timeout"


def test_an_answer_cut_before_it_is_parsed_is_let_go(
    kubernetes, monkeypatch  # noqa: F811
):
    """With no help of the garbage collector."""
    kept = []

    def late(*_args):
        raise TimeoutError

    class Error(KubeletError):
        def __init__(self, *args):
            super().__init__(*args)
            kept.append(self)

    monkeypatch.setattr(kubelet, "KubeletError", Error)
    monkeypatch.setattr(KubeletClient, "_parsed", late)

    _found, unread, _next = usage.ask_kubelets(
        kubernetes.server,
        True,
        {"shop-1": ("127.0.0.1", kubernetes.port)},
        "",
        time.monotonic() + 2,
        as_it_is,
    )
    assert str(unread["shop-1"]) == "deadline (cut)"
    assert [error.__traceback__ for error in kept] == [None]


def test_a_defect_in_one_answer_costs_that_node_alone(scripted):
    def summary(port, _deadline):
        if port == 1001:
            raise ValueError(k.PLANTED)
        return port

    found, failed, _next = scripted(summary, servers_and_endpoints(3))
    assert set(found) == {"shop-0", "shop-2"}
    assert re.fullmatch(
        r"bad_json \(ValueError at \w+\.py:\d+\)", str(failed["shop-1"])
    )


# In a reading


def cluster(running, **more):
    """A node, a pod with a claim, whose kubelet `running` is too."""
    mounts = [
        {"name": "data", "persistentVolumeClaim": {"claimName": "data-postgres-0"}}
    ]
    running.lists.update(
        nodes=[k.node(**running.kubelet)],
        pods=[k.pod("postgres-0", spec={"volumes": mounts}), k.pod("etcd-shop-1")],
        volumes=[k.claim(), k.claim("spare")],
        node_metrics=[
            {
                "metadata": {"name": "shop-1", "labels": {"a": k.PLANTED}},
                "timestamp": SAMPLED,
                "usage": {"cpu": "123456789n", "memory": "1024Ki"},
            }
        ],
        pod_metrics=[
            {
                "metadata": {"name": "postgres-0", "namespace": "shop"},
                "timestamp": SAMPLED,
                "containers": [
                    {"name": "a", "usage": {"cpu": "1500u", "memory": "1Mi"}},
                    {"name": "b", "usage": {"cpu": "1m", "memory": "1Ki"}},
                ],
            },
            {
                "metadata": {"name": "etcd-shop-1", "namespace": "shop"},
                "timestamp": SAMPLED,
                "containers": None,
            },
            # Not a pod that is sent: it succeeded.
            {
                "metadata": {"name": "nightly-1", "namespace": "shop"},
                "timestamp": SAMPLED,
                "containers": [{"name": "a", "usage": {"cpu": "1m"}}],
            },
        ],
        **more,
    )


def figures(found):
    (node,) = found["nodes"]["items"]
    used = {row["name"]: row["usage"] for row in found["pods"]["items"]}
    claims = {
        row["name"]: (row["node"], row["usage"], row["usage_missing"])
        for row in found["volumes"]["items"]
    }
    return node, used, claims


def test_what_the_kubelets_say_is_in_the_rows(kubernetes, lines):  # noqa: F811
    cluster(kubernetes)
    kubernetes.summary = k.summary(
        k.pod_stats(
            "postgres-0",
            k.used(1, 2),
            claims=[("data-postgres-0", k.disk(GIB, 21 * GIB))],
        ),
        k.pod_stats("etcd-shop-1", k.used(3, 4), uid="0123456789abcdef" * 2),
    )
    node, used, claims = figures(read(kubernetes))
    assert (node["usage"]["source"], node["usage"]["error"]) == ("kubelet", None)
    assert node["usage"]["disk_used_bytes"] == 20 * GIB
    assert node["kubelet_cert_not_after"] == CERTIFICATE_END
    assert used == {
        "postgres-0": {"cpu_millis": 1, "memory_bytes": 2},
        "etcd-shop-1": {"cpu_millis": 3, "memory_bytes": 4},
    }
    own = {"used_bytes": GIB, "capacity_bytes": 21 * GIB, "space": "own"}
    assert claims == {
        "data-postgres-0": ("shop-1", own, None),
        "spare": (None, None, "not_mounted"),
    }
    assert kubernetes.asked("node_metrics") == []
    assert lines == []


def test_what_a_kubelet_does_not_say(kubernetes):  # noqa: F811
    cluster(kubernetes)
    kubernetes.summary = k.summary(k.pod_stats("postgres-0"))
    _node, used, claims = figures(read(kubernetes))
    assert used == {"postgres-0": None, "etcd-shop-1": None}
    assert claims["data-postgres-0"] == ("shop-1", None, "not_reported")


def test_metrics_stand_in_for_a_kubelet(kubernetes, lines):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail(kubelet.PATH, (403, ""))
    reader = reader_of(kubernetes)
    node, used, claims = figures(read(kubernetes, reader))
    assert node["usage"] == dict.fromkeys(node["usage"]) | {
        "source": "metrics_api",
        "error": "forbidden",
        "cpu_millis": 124,
        "memory_bytes": 1024 * 1024,
    }
    # No limit, which metrics-server ignores.
    assert kubernetes.asked("node_metrics") == kubernetes.asked("pod_metrics") == [{}]
    assert node["kubelet_cert_not_after"] == CERTIFICATE_END
    assert used == {
        "postgres-0": {"cpu_millis": 3, "memory_bytes": 1025 * 1024},
        "etcd-shop-1": None,
    }
    assert claims["data-postgres-0"] == ("shop-1", None, "kubelet_unread")
    read(kubernetes, reader)
    assert [level for level, _line in lines] == ["error", "debug"]
    assert "forbidden (HTTP 403): 1 node(s), shop-1 for one" in lines[0][1]


def test_metrics_of_nodes_that_are_not_known_are_not_asked(kubernetes):  # noqa: F811
    """They would take the time of the pods' ones."""
    cluster(kubernetes)
    kubernetes.fail("nodes", (500, ""))
    found = read(kubernetes)
    used = {row["name"]: row["usage"] for row in found["pods"]["items"]}
    assert used["postgres-0"]["cpu_millis"] == 3
    assert kubernetes.asked("node_metrics") == []


def test_metrics_stand_in_for_a_kubelet_that_says_too_much(
    kubernetes, lines  # noqa: F811
):
    cluster(kubernetes)
    start = b"HTTP/1.1 200 OK\r\n\r\n"
    kubernetes.fail(
        kubelet.PATH, lambda handler: pour(handler.wfile.write, start, b"x" * 65536)
    )
    node, used, claims = figures(read(kubernetes))
    assert (node["usage"]["source"], node["usage"]["error"]) == (
        "metrics_api",
        "bad_json",
    )
    assert node["usage"]["cpu_millis"] == 124
    assert used["postgres-0"] == {"cpu_millis": 3, "memory_bytes": 1025 * 1024}
    assert claims["data-postgres-0"] == ("shop-1", None, "kubelet_unread")
    ((level, line),) = lines
    assert level == "error"
    assert line.endswith("bad_json (answer over 4 MB): 1 node(s), shop-1 for one")


def test_each_reason_names_a_node():
    late, big = kubelet.KubeletError("timeout", "b"), kubelet.KubeletError(
        "bad_json", "a"
    )
    assert usage.describe({"n-3": late, "n-2": late, "n-9": big}) == (
        "bad_json (a), timeout (b)",
        "bad_json (a): 1 node(s), n-9 for one; timeout (b): 2 node(s), n-2 for one",
    )


@pytest.mark.parametrize("answer", [(404, ""), (503, ""), (403, "")], ids=str)
def test_neither_kubelet_nor_metrics(kubernetes, lines, answer):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail(kubelet.PATH, (500, ""))
    kubernetes.fail("node_metrics", answer)
    kubernetes.fail("pod_metrics", answer)
    found = read(kubernetes)
    node, used, _claims = figures(found)
    assert node["usage"] == dict.fromkeys(node["usage"]) | {"error": "http_error"}
    assert set(used.values()) == {None}
    assert found["cluster"]["api"]["status"] == "ok"
    assert "the nodes of metrics.k8s.io not read" in lines[1][1]
    assert "the pods of metrics.k8s.io not read" in lines[2][1]


@pytest.mark.parametrize("lost", ["node_metrics", "pod_metrics"])
def test_one_list_of_metrics_without_the_other(kubernetes, lost):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail(kubelet.PATH, (500, ""))
    kubernetes.fail(lost, (503, ""))
    node, used, _claims = figures(read(kubernetes))
    there = (node["usage"]["source"], used["postgres-0"] is not None)
    assert (
        there
        == {
            "node_metrics": (None, True),
            "pod_metrics": ("metrics_api", False),
        }[lost]
    )


def test_a_node_metrics_do_not_know(kubernetes):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail(kubelet.PATH, (500, ""))
    kubernetes.lists["node_metrics"] = []
    node, used, _claims = figures(read(kubernetes))
    assert node["usage"]["source"] is None
    assert used["postgres-0"] is not None


@pytest.mark.parametrize(
    "timestamp, known",
    [
        ("2026-12-19T14:20:55Z", True),
        # That of the pod it replaces, or of the node: they have the same name.
        ("2026-12-19T14:20:54Z", False),
        (None, False),
        ("yesterday", False),
    ],
)
def test_a_sample_from_before_the_pod(kubernetes, timestamp, known):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail(kubelet.PATH, (500, ""))
    for name in ("node_metrics", "pod_metrics"):
        for item in kubernetes.lists[name]:
            item["timestamp"] = timestamp
    node, used, _claims = figures(read(kubernetes))
    assert (node["usage"]["source"] is not None, used["postgres-0"] is not None) == (
        known,
        known,
    )


def test_without_the_nodes_no_kubelet_is_asked(kubernetes, lines):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail(kubelet.PATH, (403, ""))
    reader = reader_of(kubernetes)
    read(kubernetes, reader)
    kubernetes.requests.clear()
    kubernetes.fail("nodes", (403, ""))
    found = read(kubernetes, reader)
    assert found["pods"]["items"][0]["usage"]["cpu_millis"] == 3
    assert kubelet.PATH not in [path for _m, path, *_rest in kubernetes.requests]
    # Nor said to answer again.
    assert not [line for _level, line in lines if "again" in line]


def test_no_volume_figure_without_the_pods(kubernetes):  # noqa: F811
    """Nothing tells then which nodes mount it, so which one to believe."""
    cluster(kubernetes)
    kubernetes.fail("pods", (403, ""))
    kubernetes.summary = k.summary(
        k.pod_stats("a", claims=[("data-postgres-0", k.disk(1, 80 * GIB))])
    )
    row = read(kubernetes)["volumes"]["items"][0]
    assert (row["node"], row["usage"], row["usage_missing"]) == (
        None,
        None,
        "kubelet_unread",
    )


@pytest.mark.parametrize(
    "requested, capacity, space",
    [
        ("10Gi", 12 * GIB, "own"),
        # The size of the node's own disk, whatever was asked for.
        ("10Gi", 80 * GIB, "node_disk"),
        ("80Gi", 80 * GIB, "node_disk"),
        ("10Gi", 12 * GIB + 1, "shared"),
        ("10Gi", None, None),
        (None, 12 * GIB, None),
    ],
)
def test_whose_space_it_is(kubernetes, requested, capacity, space):  # noqa: F811
    cluster(kubernetes)
    size = {"resources": {"requests": {"storage": requested}}}
    kubernetes.lists["volumes"] = [k.claim(spec=size)]
    figures_of_it = {"usedBytes": 1, "capacityBytes": capacity}
    kubernetes.summary = k.summary(
        k.pod_stats("postgres-0", claims=[("data-postgres-0", figures_of_it)])
    )
    (row,) = read(kubernetes)["volumes"]["items"]
    assert row["usage"]["space"] == space


@pytest.mark.parametrize(
    "mounts, expected",
    [
        (("shop-3", "shop-2"), "shop-3"),
        # That one's kubelet says nothing: another of its nodes.
        (("shop-9", "shop-3", "shop-2"), "shop-2"),
        # Nobody who mounts it says anything, whatever the others say.
        (("shop-9",), None),
        ((), None),
        # The pods were not read.
        (None, None),
    ],
)
@pytest.mark.parametrize("order", [("shop-2", "shop-3"), ("shop-3", "shop-2")])
def test_the_node_that_speaks_for_a_volume(mounts, expected, order):
    claim = ("shop", "a")
    row = {
        "namespace": "shop",
        "name": "a",
        "requested_bytes": 2,
        "node": mounts[0] if mounts else None,
        "usage": None,
    }
    before = dict(row)
    measures = usage.Measures([], [row], None if mounts is None else {claim: mounts})
    for node in order:
        # Whichever comes first.
        measures.keep(node, Summary({}, {}, {claim: Volume(1, 2, False)}, None))
    usage.fill_volume(row, {}, measures)
    if expected is None:
        assert row == before
    else:
        assert (row["node"], row["usage"]["used_bytes"]) == (expected, 1)


def test_what_is_kept_of_an_answer():
    """The rows, on their node, and one measure a volume: not what each of 500
    nodes says of 3,000 volumes."""
    uids = [uid("a"), uid("static")]
    row = dict(namespace="shop", node="n-1")
    pods = [dict(row, name="a", uid=uids[0]), dict(row, name="static", uid=uids[1])]
    claims = [("shop", "a"), ("shop", "not a row")]
    volumes = [dict(namespace="shop", name="a", node="n-1", requested_bytes=None)]
    mounts = {claim: {"n-1": True, "n-2": True} for claim in claims}
    measures = usage.Measures(pods, volumes, mounts)
    said = Summary(
        {"cpu_millis": 1},
        {uids[0]: 1, ("shop", "static"): 2, uid("other"): 3, ("shop", "b"): 4},
        dict.fromkeys(claims, Volume(1, 2, False)),
        None,
    )
    kept = {node: measures.keep(node, said) for node in ("n-1", "n-2")}
    assert kept["n-1"].pods == {uids[0]: 1, ("shop", "static"): 2}
    assert kept["n-2"].pods == {}
    assert {summary.volumes for summary in kept.values()} == {None}
    assert list(measures.volumes) == claims[:1]


def test_a_defect_costs_the_figures_alone(kubernetes, lines, monkeypatch):  # noqa: F811
    def broken(*_args):
        raise ValueError(k.PLANTED)

    cluster(kubernetes)
    monkeypatch.setattr(usage, "fill_node", broken)
    found = read(kubernetes)
    assert {outcome(found[name]) for name in reading.SECTIONS} == {("ok", None)}
    assert found["nodes"]["items"][0]["usage"]["error"] == "deadline"
    ((level, line),) = lines
    assert (level, k.PLANTED in line) == ("error", False)
    assert "the usage not read" in line


@pytest.mark.parametrize(
    "value, verify", [(None, True), ("false", True), ("1", True), ("True ", False)]
)
def test_the_setting_that_takes_any_kubelet(
    kubernetes, lines, monkeypatch, value, verify  # noqa: F811
):
    monkeypatch.setattr(reading, "_reader", None)
    monkeypatch.setattr(reading.ApiServer, "in_cluster", lambda: kubernetes.server)
    if value is not None:
        monkeypatch.setenv(reading.SKIP_VERIFY, value)
    for _ in range(2):
        reading.read(time.monotonic() + 30)
    assert reading._reader.verify_kubelets is verify
    warned = [line for level, line in lines if level == "warn"]
    assert len(warned) == (0 if verify else 1)
    # What that token opens is not only reading.
    assert all("changes the Secret" in line for line in warned)


def test_the_document_names_every_right_a_read_needs():
    text = (ROOT / "docs" / "kubernetes-contract.md").read_text(encoding="utf-8")
    granted = set()
    for groups, resources, verbs in re.findall(
        r"apiGroups: \[(.*?)\], resources: \[(.*?)\], verbs: \[(.*?)\]", text
    ):
        if verbs == "get, list":
            for group in groups.replace('""', "").split(", "):
                granted |= {(group, resource) for resource in resources.split(", ")}
    for path in PATHS.values():
        group, _v1, resource = path.split("/")[-3:]
        group = "" if group == "api" else group
        assert (group, resource) in granted, path
    assert "resources: [nodes/stats], verbs: [get]}" in text


@pytest.mark.parametrize("name", ["node_metrics", "pod_metrics"])
@pytest.mark.parametrize(
    "body",
    [
        '{"items": [], "x": "%s',
        '["%s"]',
        '{"items": [1, "%s"]}',
        '{"items": [], "metadata": {"continue": ["%s"]}}',
    ],
)
def test_metrics_of_no_use_do_not_stay_in_memory(kubernetes, name, body):  # noqa: F811
    size = 2 * 1024 * 1024
    cluster(kubernetes)
    # No kubelet to ask: the figures are asked there.
    kubernetes.lists["nodes"] = [k.node()]
    kubernetes.fail(name, (200, body % ("x" * size)))
    asked = len(kubernetes.requests)
    _found, kept = memory_after(reader_of(kubernetes))
    assert any(PATHS[name] in str(request) for request in kubernetes.requests[asked:])
    assert kept < size / 2
