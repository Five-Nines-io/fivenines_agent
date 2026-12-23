"""What nodes, pods and volumes use: the kubelets, over real connections, and
metrics.k8s.io."""

import pathlib
import re
import socket
import threading
import time

import pytest

from fivenines_agent.cluster import kubelet, reading, usage
from fivenines_agent.cluster.api import ApiServer, ReadError
from fivenines_agent.cluster.kubelet import KubeletClient, Volume
from fivenines_agent.cluster.reading import PATHS
from tests import kubernetes_objects as k
from tests.kubernetes_api import TOKEN, KubernetesApi, certificates, uid
from tests.test_cluster_reading import (  # noqa: F401 (fixtures)
    directory,
    kubernetes,
    lines,
    outcome,
    read,
    reader_of,
)

GIB = 2**30
ROOT = pathlib.Path(__file__).parent.parent


def ask(server, port, verify=True, budget=5, address="127.0.0.1"):
    client = KubeletClient(server, verify)
    return client.summary(address, port, time.monotonic() + budget)


def failure(*args, **kwargs):
    with pytest.raises(ReadError) as raised:
        ask(*args, **kwargs)
    assert TOKEN not in str(raised.value)
    return raised.value.error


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
    assert found.certificate_end == "2099-09-14T08:12:29Z"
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
        found, failed, _next = usage.ask_kubelets(
            server, True, {"a": ("127.0.0.1", 1)}, "", time.monotonic() + 5
        )
        assert (found, failed["a"].error) == ({}, "tls_error")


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
    assert failure(kubernetes.server, kubernetes.port) == error
    assert len(kubernetes.requests) == 1


def test_an_answer_too_large(kubernetes, monkeypatch):  # noqa: F811
    monkeypatch.setattr(kubelet, "BODY_MAX", 10)
    assert failure(kubernetes.server, kubernetes.port) == "bad_json"


def test_a_kubelet_that_hangs_up(kubernetes):  # noqa: F811
    kubernetes.fail(kubelet.PATH, lambda handler: handler.wfile.write(b"nonsense\n"))
    assert failure(kubernetes.server, kubernetes.port) == "unreachable"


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


def head(length):
    return f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n".encode()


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
    for start in ([], [b"\x16\x03\x03\x40\x00", b"\x02"]):
        port = listening(lambda c, start=start: trickle(c.sendall, *start))
        if not start:
            port = listening(lambda c: time.sleep(3))
        began = time.monotonic()
        assert failure(kubernetes.server, port, budget=0.5) == "timeout"
        assert time.monotonic() - began < 1.5


def test_no_call_begins_past_its_time(kubernetes):  # noqa: F811
    assert failure(kubernetes.server, kubernetes.port, budget=-1) == "timeout"
    assert kubernetes.requests == []


# What a summary says


def reduced(*found, **node):
    return kubelet._reduced(k.summary(*found, **node), None)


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
            lambda _self, _address, port, deadline: summary(port, deadline),
        )
        server = ApiServer("https://h", "", str(directory / "ca.crt"))
        return usage.ask_kubelets(
            server, True, endpoints, first, time.monotonic() + budget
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


def test_a_node_whose_kubelet_is_nowhere(scripted):
    endpoints = {"a": (None, 10250), "b": ("192.0.2.1", None)}
    found, failed, _next = scripted(None, endpoints)
    assert (found, {e.error for e in failed.values()}) == ({}, {"unreachable"})


def test_the_next_read_begins_where_the_time_ran_out(scripted, monkeypatch):
    monkeypatch.setattr(usage, "AT_ONCE", 1)
    monkeypatch.setattr(usage, "ALL_TIMEOUT", 0.25)
    asked = []

    def summary(port, deadline):
        asked.append(port - 1000)
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))
        if time.monotonic() >= deadline:
            raise ReadError("timeout", "x")
        return port

    endpoints, first = servers_and_endpoints(5), ""
    for _ in range(5):
        _found, failed, following = scripted(summary, endpoints, first)
        assert {e.error for e in failed.values()} == {"deadline"}
        assert following != first
        first = following
    assert set(asked) == {0, 1, 2, 3, 4}
    # The node it stopped at is gone: from the next one.
    del endpoints["shop-2"]
    asked.clear()
    scripted(summary, endpoints, "shop-2")
    assert asked[0] == 3


def test_a_slow_kubelet_is_a_timeout_and_a_cut_one_a_deadline(scripted, monkeypatch):
    def summary(_port, _deadline):
        raise ReadError("timeout", "x")

    one = servers_and_endpoints(1)
    assert scripted(summary, one)[1]["shop-0"].error == "timeout"
    assert scripted(summary, one, budget=2)[1]["shop-0"].error == "deadline"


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
                "usage": {"cpu": "123456789n", "memory": "1024Ki"},
            }
        ],
        pod_metrics=[
            {
                "metadata": {"name": "postgres-0", "namespace": "shop"},
                "containers": [
                    {"name": "a", "usage": {"cpu": "1500u", "memory": "1Mi"}},
                    {"name": "b", "usage": {"cpu": "1m", "memory": "1Ki"}},
                ],
            },
            {
                "metadata": {"name": "etcd-shop-1", "namespace": "shop"},
                "containers": None,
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
    assert node["kubelet_cert_not_after"] == "2099-09-14T08:12:29Z"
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
    assert node["kubelet_cert_not_after"] is None
    assert used == {
        "postgres-0": {"cpu_millis": 3, "memory_bytes": 1025 * 1024},
        "etcd-shop-1": None,
    }
    assert claims["data-postgres-0"] == ("shop-1", None, "kubelet_unread")
    read(kubernetes, reader)
    assert [level for level, _line in lines] == ["error", "debug"]
    assert "forbidden (HTTP 403): 1 node(s), shop-1 for one" in lines[0][1]


@pytest.mark.parametrize("answer", [(404, ""), (503, ""), (403, "")], ids=str)
def test_neither_kubelet_nor_metrics(kubernetes, lines, answer):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail(kubelet.PATH, (500, ""))
    kubernetes.fail("pod_metrics", answer)
    found = read(kubernetes)
    node, used, _claims = figures(found)
    assert node["usage"] == dict.fromkeys(node["usage"]) | {"error": "http_error"}
    assert set(used.values()) == {None}
    assert found["cluster"]["api"]["status"] == "ok"
    assert "metrics.k8s.io not read" in lines[1][1]


def test_a_node_metrics_do_not_know(kubernetes):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail(kubelet.PATH, (500, ""))
    kubernetes.lists["node_metrics"] = []
    node, used, _claims = figures(read(kubernetes))
    assert node["usage"]["source"] is None
    assert used["postgres-0"] is not None


def test_without_the_nodes_no_kubelet_is_asked(kubernetes):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail("nodes", (403, ""))
    found = read(kubernetes)
    assert found["pods"]["items"][0]["usage"]["cpu_millis"] == 3
    assert kubelet.PATH not in [path for _m, path, *_rest in kubernetes.requests]


def test_a_volume_is_found_without_the_pods(kubernetes):  # noqa: F811
    cluster(kubernetes)
    kubernetes.fail("pods", (403, ""))
    kubernetes.summary = k.summary(
        k.pod_stats("a", claims=[("data-postgres-0", k.disk(1, 80 * GIB))])
    )
    row = read(kubernetes)["volumes"]["items"][0]
    assert (row["node"], row["usage"]["space"]) == ("shop-1", "node_disk")


@pytest.mark.parametrize(
    "requested, capacity, space",
    [
        ("10Gi", 12 * GIB, "own"),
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


def test_a_volume_mounted_on_two_nodes():
    seen = {("shop", "a"): {n: Volume(1, 2, False) for n in ("shop-3", "shop-2")}}
    row = {"namespace": "shop", "name": "a", "requested_bytes": 2, "node": "shop-3"}
    usage.fill_volume(row, {}, seen)
    assert row["node"] == "shop-3"
    row["node"] = "shop-9"
    usage.fill_volume(row, {}, seen)
    assert row["node"] == "shop-2"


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
